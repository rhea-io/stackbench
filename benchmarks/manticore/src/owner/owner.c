/* Caladan defines _GNU_SOURCE on the command line. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "mso_owner.h"
#include <socket_mux.h>
#include <socket_mux_worker.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

_Static_assert(MSO_IN == EPOLLIN && MSO_OUT == EPOLLOUT && MSO_ERR == EPOLLERR && MSO_HUP == EPOLLHUP,
               "MSO_ readiness bits are epoll's");
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2, "lock-free counters");

#define EVENT_BATCH 256
#define ACCEPT_BATCH 64
#define LISTENER_TOKEN (UINT64_C(1) << 63)

struct mso_owner {
    _Alignas(64) unsigned index;
    struct stack_worker *worker;
    int epoll, warned;
    int *listeners; /* one per listen address, -1 once closed */
    EPOLL_EVENT_TYPE events[EVENT_BATCH];
    _Atomic int startup;
    char error[256];
    /* Written by the owner only (relaxed), read by the statistics writer. */
    _Alignas(64) _Atomic uint64_t accepted, received_bytes, sent_bytes;
};

static struct {
    struct mso_config config;
    struct mso_listen *listen;
    char *stats_path;
    struct mso_hooks hooks;
    void *arg;
    struct mso_owner *owners;
    struct stack_worker_group *group;
    _Atomic int stop;
    pthread_t stats_thread;
    int stats_running, stats_warned;
    _Atomic int stats_stop;
} net;

static int error(void) { int e = mux_errno(); return -(e > 0 ? e : EIO); }
static void add_stat(_Atomic uint64_t *counter, uint64_t amount)
{
    atomic_store_explicit(counter, atomic_load_explicit(counter, memory_order_relaxed) + amount,
                          memory_order_relaxed);
}

/* ---- process entry ---- */

static cpu_set_t application_cpus;
static int (*application_entry)(int, char **);

static int enter_application(int argc, char **argv)
{
    /* Backend bootstrap may pin its controller; searchd's threads inherit the
     * caller's full CPU budget, not that temporary affinity. */
    if (sched_setaffinity(0, sizeof(application_cpus), &application_cpus))
        return -errno;
    return application_entry(argc, argv);
}

int mso_run(int argc, char **argv, int (*entry)(int, char **))
{
    if (!entry) return -EINVAL;
    if (sched_getaffinity(0, sizeof(application_cpus), &application_cpus)) return -errno;
    application_entry = entry;
    return stack_controller_run(argc, argv, enter_application);
}

const char *mso_backend(void)
{
#if defined(USE_LINUX)
    return "linux";
#elif defined(USE_IX)
    return "ix";
#elif defined(USE_MTCP)
    return "mtcp";
#elif defined(USE_TAS)
    return "tas";
#elif defined(USE_CALADAN)
    return "caladan";
#elif defined(USE_SEASTAR)
    return "seastar";
#elif defined(USE_VPP)
    return "vpp";
#elif defined(USE_IIP)
    return "iip";
#elif defined(USE_FSTACK)
    return "fstack";
#elif defined(USE_DEMIKERNEL)
    return "demikernel";
#elif defined(USE_GVISOR)
    return "gvisor";
#elif defined(USE_NTCP)
    return "ntcp";
#else
#error Unsupported socket-mux backend
#endif
}

/* ---- statistics ---- */

static int write_stats(void)
{
    size_t length = strlen(net.stats_path);
    char *temporary = malloc(length + 8);
    if (!temporary) return -ENOMEM;
    memcpy(temporary, net.stats_path, length);
    memcpy(temporary + length, ".XXXXXX", 8);
    int rc = 0, fd = mkstemp(temporary);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    if (!f) {
        rc = -errno;
        if (fd >= 0) { close(fd); unlink(temporary); }
        free(temporary);
        return rc;
    }
    fchmod(fd, 0644);
    fprintf(f, "{\"backend\": \"%s\", \"owners\": [", mso_backend());
    for (unsigned i = 0; i < net.config.owners; ++i) {
        const struct mso_owner *o = &net.owners[i];
        fprintf(f, "%s{\"accepted\": %" PRIu64 ", \"received_bytes\": %" PRIu64 ", \"sent_bytes\": %" PRIu64 "}",
                i ? ", " : "",
                atomic_load_explicit(&o->accepted, memory_order_relaxed),
                atomic_load_explicit(&o->received_bytes, memory_order_relaxed),
                atomic_load_explicit(&o->sent_bytes, memory_order_relaxed));
    }
    fputs("]}\n", f);
    int failed = ferror(f);
    if (fclose(f)) failed = 1;
    /* Readers see the old or the new file, never a partial one. */
    if (failed || rename(temporary, net.stats_path)) {
        rc = errno ? -errno : -EIO;
        unlink(temporary);
    }
    free(temporary);
    if (rc && !net.stats_warned) {
        net.stats_warned = 1;
        fprintf(stderr, "socket-mux owners: cannot write %s: %s\n", net.stats_path, strerror(-rc));
    }
    return rc;
}

static void *stats_main(void *unused)
{
    (void)unused;
    while (!atomic_load(&net.stats_stop)) {
        write_stats();
        struct timespec period = { .tv_sec = 0, .tv_nsec = 500 * 1000000L };
        syscall(SYS_futex, &net.stats_stop, FUTEX_WAIT_PRIVATE, 0, &period, NULL, 0);
    }
    return NULL;
}

/* ---- owners ---- */

static void close_listeners(struct mso_owner *o)
{
    for (unsigned i = 0; i < net.config.listen_count; ++i) {
        if (o->listeners[i] < 0) continue;
        mux_epoll_ctl(o->epoll, EPOLL_CTL_DEL, o->listeners[i], NULL);
        mux_close(o->listeners[i]);
        o->listeners[i] = -1;
    }
}

static int open_listener(struct mso_owner *o, unsigned i)
{
    const struct mso_listen *l = &net.listen[i];
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = l->ip;
    address.sin_port = htons(l->port);
    char text[INET_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET, &address.sin_addr, text, sizeof(text));

    int fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        int rc = error();
        snprintf(o->error, sizeof(o->error), "owner %u: socket for %s:%u: %s", o->index, text, l->port, strerror(-rc));
        return rc;
    }
    int one = 1, rc = 0;
    const char *step = "";
    mux_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (net.config.owners > 1 && mux_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0)
        rc = error(), step = "SO_REUSEPORT";
    if (!rc && mux_bind(fd, (const struct sockaddr *)&address, sizeof(address)) < 0) rc = error(), step = "bind";
    if (!rc && mux_listen(fd, net.config.backlog) < 0) rc = error(), step = "listen";
    if (!rc && mux_fcntl(fd, F_SETFL, O_NONBLOCK) < 0) rc = error(), step = "O_NONBLOCK";
    if (!rc && (rc = stack_worker_listen_epoll(o->worker, fd, o->epoll))) step = "listen_epoll";
    if (!rc) {
        EPOLL_EVENT_TYPE ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u64 = LISTENER_TOKEN | i;
        if (mux_epoll_ctl(o->epoll, EPOLL_CTL_ADD, fd, &ev) < 0) rc = error(), step = "epoll_ctl";
    }
    if (rc) {
        mux_close(fd);
        if (rc > 0) rc = -EIO;
        snprintf(o->error, sizeof(o->error), "owner %u: %s on %s:%u: %s", o->index, step, text, l->port, strerror(-rc));
        return rc;
    }
    o->listeners[i] = fd;
    return 0;
}

static int owner_setup(struct mso_owner *o)
{
    o->epoll = mux_epoll_create(EVENT_BATCH);
    if (o->epoll < 0) {
        int rc = error();
        snprintf(o->error, sizeof(o->error), "owner %u: mux_epoll_create: %s", o->index, strerror(-rc));
        return rc;
    }
    for (unsigned i = 0; i < net.config.listen_count; ++i) {
        int rc = open_listener(o, i);
        if (rc) return rc;
    }
    return 0;
}

static void worker_main(struct stack_worker *worker, void *arg)
{
    struct mso_owner *o = arg;
    o->worker = worker;
    int rc = owner_setup(o);
    atomic_store_explicit(&o->startup, rc ? rc : 1, memory_order_release);
    stack_worker_ready(worker);
    if (!rc) net.hooks.main(o, o->index, net.arg);
    /* Connections are closed by their sessions; what is left is ours. */
    close_listeners(o);
    if (o->epoll >= 0) mux_close(o->epoll);
    o->epoll = -1;
}

static void accept_ready(struct mso_owner *o, void *ctx, unsigned i)
{
    /* Bounded so that connection floods cannot starve the sessions. */
    for (unsigned batch = 0; batch < ACCEPT_BATCH && o->listeners[i] >= 0; ++batch) {
        struct sockaddr_storage peer;
        socklen_t length = sizeof(peer);
        memset(&peer, 0, sizeof(peer));
        int fd = mux_accept(o->listeners[i], (struct sockaddr *)&peer, &length);
        if (fd < 0) {
            int rc = error();
            if (rc != -EAGAIN && rc != -EWOULDBLOCK && rc != -EINTR && rc != -ECONNABORTED && !o->warned) {
                o->warned = 1;
                fprintf(stderr, "socket-mux owner %u: accept: %s\n", o->index, strerror(-rc));
            }
            return;
        }
        int one = 1;
        if (mux_fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
            mux_close(fd);
            continue;
        }
        if (peer.ss_family == AF_INET || peer.ss_family == AF_INET6)
            mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        add_stat(&o->accepted, 1);
        net.hooks.accepted(ctx, i, fd, &peer);
    }
}

void mso_loop(struct mso_owner *o, void *ctx)
{
    /* Busy-poll engines advance only while polled: never wait there. Where
     * owners are green threads (Caladan, Seastar), mux_epoll_wait yields to
     * the runtime on every call, so ready work starves no other thread. */
    const int busy = (stack_worker_capabilities() & STACK_WORKER_BUSY_POLL) != 0;
    int stopping = 0;
    for (;;) {
        if (!stopping && atomic_load_explicit(&net.stop, memory_order_acquire)) {
            stopping = 1;
            close_listeners(o);
        }
        int state = net.hooks.run(ctx, stopping);
        if (state == MSO_RUN_DONE && stopping) break;
        int n = mux_epoll_wait(o->epoll, o->events, EVENT_BATCH, state == MSO_RUN_MORE || busy ? 0 : 1);
        if (n < 0) {
            int rc = error();
            if (rc != -EINTR && !o->warned) {
                o->warned = 1;
                fprintf(stderr, "socket-mux owner %u: mux_epoll_wait: %s\n", o->index, strerror(-rc));
            }
            continue;
        }
        for (int i = 0; i < n; ++i) {
            uint64_t token = o->events[i].data.u64;
            if (token & LISTENER_TOKEN) {
                unsigned listener = (unsigned)(token & ~LISTENER_TOKEN);
                if (listener < net.config.listen_count) accept_ready(o, ctx, listener);
            } else
                net.hooks.event(ctx, token, o->events[i].events);
        }
    }
}

ssize_t mso_recv(struct mso_owner *o, int fd, void *buffer, size_t length)
{
    ssize_t got = mux_recv(fd, buffer, length, 0);
    if (got < 0) return error();
    add_stat(&o->received_bytes, (uint64_t)got);
    return got;
}

ssize_t mso_send(struct mso_owner *o, int fd, const void *buffer, size_t length)
{
    ssize_t sent = mux_send(fd, buffer, length, MSG_NOSIGNAL);
    if (sent < 0) return error();
    add_stat(&o->sent_bytes, (uint64_t)sent);
    return sent;
}

int mso_watch(struct mso_owner *o, int fd, uint64_t token, unsigned events, int registered)
{
    EPOLL_EVENT_TYPE ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.u64 = token;
    return mux_epoll_ctl(o->epoll, registered ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, fd, &ev) < 0 ? error() : 0;
}

int mso_unwatch(struct mso_owner *o, int fd)
{
    return mux_epoll_ctl(o->epoll, EPOLL_CTL_DEL, fd, NULL) < 0 ? error() : 0;
}

int mso_close(struct mso_owner *o, int fd, int registered)
{
    if (registered) mso_unwatch(o, fd);
    return mux_close(fd) < 0 ? error() : 0;
}

/* ---- lifecycle ---- */

static void release(void)
{
    if (net.owners)
        for (unsigned i = 0; i < net.config.owners; ++i) free(net.owners[i].listeners);
    free(net.owners);
    free(net.listen);
    free(net.stats_path);
    net.owners = NULL;
    net.listen = NULL;
    net.stats_path = NULL;
    net.group = NULL;
}

int mso_start(const struct mso_config *config, const struct mso_hooks *hooks, void *arg,
              char *message, size_t message_size)
{
    if (message && message_size) message[0] = '\0';
    if (!config || !hooks || !hooks->main || !hooks->run || !hooks->event || !hooks->accepted ||
        !config->owners || config->owners > MSO_MAX_OWNERS || config->backlog <= 0 || config->cpu_base < -1 ||
        (config->listen_count && !config->listen) || net.owners)
        return -EINVAL;
#if defined(USE_FSTACK) || defined(USE_DEMIKERNEL)
    /* One engine instance, one network owner. (ntcp's owners share one
     * address, each listening on searchd's addresses, SO_REUSEPORT.) */
    if (config->owners != 1) {
        if (message && message_size)
            snprintf(message, message_size, "the %s backend runs exactly one network owner: net_workers must be 1, not %u",
                     mso_backend(), config->owners);
        return -EINVAL;
    }
#endif
    memset(&net, 0, sizeof(net));
    net.config = *config;
    net.hooks = *hooks;
    net.arg = arg;
    int rc = -ENOMEM;
    struct stack_worker_config *configs = calloc(config->owners, sizeof(*configs));
    net.listen = calloc(config->listen_count ? config->listen_count : 1, sizeof(*net.listen));
    if (posix_memalign((void **)&net.owners, 64, config->owners * sizeof(*net.owners))) net.owners = NULL;
    if (!configs || !net.listen || !net.owners) goto fail;
    memset(net.owners, 0, config->owners * sizeof(*net.owners));
    memcpy(net.listen, config->listen, config->listen_count * sizeof(*net.listen));
    net.config.listen = net.listen;
    net.config.stats_path = NULL;
    if (config->stats_path && *config->stats_path && !(net.stats_path = strdup(config->stats_path))) goto fail;
    unsigned caps = stack_worker_capabilities();
    for (unsigned i = 0; i < config->owners; ++i) {
        struct mso_owner *o = &net.owners[i];
        o->index = i;
        o->epoll = -1;
        o->listeners = malloc((config->listen_count ? config->listen_count : 1) * sizeof(int));
        if (!o->listeners) goto fail;
        for (unsigned k = 0; k < config->listen_count; ++k) o->listeners[k] = -1;
        configs[i] = (struct stack_worker_config){ .index = i, .cpu = -1, .arg = o };
        if (config->cpu_base >= 0 && (caps & STACK_WORKER_THREAD_AFFINITY)) {
            if (i > (unsigned)(INT_MAX - config->cpu_base)) { rc = -EINVAL; goto fail; }
            configs[i].cpu = config->cpu_base + (int)i;
        }
        /* Where owners otherwise share their kthread's block (Caladan), each
         * takes one of its own: searchd's thread-locals are then the owner's. */
        if (caps & STACK_WORKER_NATIVE_TLS_ON_REQUEST) configs[i].flags = STACK_WORKER_REQUIRE_NATIVE_TLS;
    }
    rc = stack_workers_start(&net.group, config->owners, configs, worker_main);
    if (!rc)
        for (unsigned i = 0; i < config->owners; ++i) {
            int status = atomic_load_explicit(&net.owners[i].startup, memory_order_acquire);
            if (status != 1) {
                rc = status ? status : -EIO;
                if (message && message_size) snprintf(message, message_size, "%s", net.owners[i].error);
                break;
            }
        }
    else if (message && message_size)
        snprintf(message, message_size, "starting %u owners: %s", config->owners, strerror(-rc));
    if (!rc && net.stats_path) {
        rc = -pthread_create(&net.stats_thread, NULL, stats_main, NULL);
        net.stats_running = !rc;
        if (rc && message && message_size) snprintf(message, message_size, "statistics thread: %s", strerror(-rc));
    }
    if (rc) {
        atomic_store(&net.stop, 1);
        if (net.group) stack_workers_join(net.group);
        goto fail;
    }
    free(configs);
    return 0;
fail:
    free(configs);
    release();
    return rc;
}

void mso_stop(void)
{
    atomic_store_explicit(&net.stop, 1, memory_order_release);
}

int mso_join(void)
{
    if (!net.owners) return -EINVAL;
    mso_stop();
    int rc = stack_workers_join(net.group);
    if (net.stats_running) {
        atomic_store(&net.stats_stop, 1);
        syscall(SYS_futex, &net.stats_stop, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
        pthread_join(net.stats_thread, NULL);
        net.stats_running = 0;
    }
    if (net.stats_path) {
        int e = write_stats();
        if (!rc) rc = e;
    }
    release();
    return rc;
}
