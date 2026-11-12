#define _GNU_SOURCE
#include "owner.h"
#include <socket_mux.h>
#include <socket_mux_worker.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <limits.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>

_Static_assert(ATOMIC_POINTER_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2,
               "owner queues require lock-free atomics");
_Static_assert(sizeof(_Atomic int) == sizeof(int), "Linux futex word size");

/* Only ordinary callers wait. Owners use wake (a control-plane syscall), never
 * Linux descriptors or pthread synchronization for command delivery. */
static void wake(_Atomic int *word)
{
    syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}
static void wait_word(_Atomic int *word, int value, const struct timespec *timeout)
{
    syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, value, timeout, NULL, 0);
}
static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
enum operation { RECEIVE, SEND, POLL, SETOPT, GETOPT, SHUTDOWN, CLOSE, RELEASE,
                 STOP_ACCEPT, CLOSE_CLIENTS };
struct command {
    struct command *next;
    struct ch_conn *conn;
    enum operation op;
    void *buffer;
    size_t length;
    int flags, level, option;
    socklen_t *optlen;
    int64_t deadline;
    ssize_t result;
    _Atomic int done;
};
struct owner;
struct ch_conn {
    struct owner *owner;
    struct ch_conn *accepted_next;
    struct ch_conn_info info;
    uint32_t generation;
    int used, closed;
    struct command *read, *write, *poll;
};
struct owner {
    struct ch_net *net;
    unsigned index, capacity;
    struct ch_conn *conns;
    EPOLL_EVENT_TYPE *events;
    int listener, epoll;
    uint64_t accepted_count, received_bytes, sent_bytes, command_count, poll_count;
    _Atomic int stop, startup;
    _Atomic(struct command *) commands;
};
struct ch_net {
    struct ch_net_config config;
    struct owner *owners;
    struct stack_worker_group *group;
    _Atomic(struct ch_conn *) accepted;
    _Atomic int notification, accepting, references;
    pthread_mutex_t accept_lock;
};
static int error(void) { int e = ch_backend_errno(); return -(e > 0 ? e : EIO); }
static void complete(struct command *c, ssize_t result)
{
    c->result = result;
    atomic_store_explicit(&c->done, 1, memory_order_release);
    wake(&c->done);
}
static ssize_t submit(struct owner *o, struct command *c)
{
    atomic_init(&c->done, 0);
    struct command *head = atomic_load_explicit(&o->commands, memory_order_relaxed);
    do { c->next = head; }
    while (!atomic_compare_exchange_weak_explicit(&o->commands, &head, c,
               memory_order_release, memory_order_relaxed));
    while (!atomic_load_explicit(&c->done, memory_order_acquire)) wait_word(&c->done, 0, NULL);
    return c->result;
}
static void notify(struct ch_net *n)
{
    atomic_fetch_add_explicit(&n->notification, 1, memory_order_release);
    wake(&n->notification);
}
static uint64_t token(struct ch_conn *c)
{
    return ((uint64_t)c->generation << 32) | (uint32_t)(c - c->owner->conns + 1);
}
static void cancel(struct command **slot, int result)
{
    struct command *c = *slot;
    *slot = NULL;
    if (c) complete(c, result);
}
static int close_conn(struct ch_conn *c)
{
    if (c->closed) return 0;
    c->closed = 1;
    cancel(&c->read, -ECANCELED);
    cancel(&c->write, -ECANCELED);
    cancel(&c->poll, -ECANCELED);
    mux_epoll_ctl(c->owner->epoll, EPOLL_CTL_DEL, c->info.native_fd, NULL);
    return mux_close(c->info.native_fd) < 0 ? error() : 0;
}
static int interest(struct ch_conn *c)
{
    EPOLL_EVENT_TYPE ev = {0};
    ev.data.u64 = token(c);
    ev.events = (c->read ? EPOLLIN : 0) | (c->write ? EPOLLOUT : 0);
    if (c->poll) ev.events |= (unsigned)c->poll->flags;
    if (mux_epoll_ctl(c->owner->epoll, EPOLL_CTL_MOD, c->info.native_fd, &ev) < 0)
        return error();
    return 0;
}
static void io_progress(struct ch_conn *c, struct command **slot, int writing)
{
    struct command *r = *slot;
    if (!r) return;
    ssize_t ret = writing ? mux_send(c->info.native_fd, r->buffer, r->length, r->flags)
                          : mux_recv(c->info.native_fd, r->buffer, r->length, r->flags);
    if (ret < 0) {
        ret = error();
        if (ret == -EINTR || ret == -EAGAIN || ret == -EWOULDBLOCK) {
            if (r->deadline < 0 || now_ms() < r->deadline) return;
            ret = -EAGAIN;
        }
    }
    if (ret > 0) {
        if (writing) c->owner->sent_bytes += (uint64_t)ret;
        else c->owner->received_bytes += (uint64_t)ret;
    }
    *slot = NULL;
    complete(r, ret); /* Return partial prefixes; never retry already sent bytes. */
}
static void progress(struct ch_conn *c, unsigned events)
{
    io_progress(c, &c->read, 0);
    io_progress(c, &c->write, 1);
    if (c->poll) {
        unsigned ready = events & ((unsigned)c->poll->flags | EPOLLERR | EPOLLHUP);
        if (ready) cancel(&c->poll, (int)ready);
        else if (c->poll->deadline >= 0 && now_ms() >= c->poll->deadline)
            cancel(&c->poll, 0);
    }
    int rc = interest(c);
    if (rc) { cancel(&c->read, rc); cancel(&c->write, rc); cancel(&c->poll, rc); }
}
static int stop_listener(struct owner *o)
{
    int rc = 0;
    if (o->listener >= 0) {
        mux_epoll_ctl(o->epoll, EPOLL_CTL_DEL, o->listener, NULL);
        if (mux_close(o->listener) < 0) rc = error();
        o->listener = -1;
    }
    return rc;
}
static void execute(struct owner *o, struct command *r)
{
    ++o->command_count;
    struct ch_conn *c = r->conn;
    int rc = 0;
    if (r->op == STOP_ACCEPT) rc = stop_listener(o);
    else if (r->op == CLOSE_CLIENTS) {
        for (unsigned i = 0; i < o->capacity; ++i) if (o->conns[i].used) {
            int e = close_conn(&o->conns[i]);
            if (e && !rc) rc = e;
        }
    } else if (!c->used) rc = -EBADF;
    else if (r->op == CLOSE || r->op == RELEASE) {
        rc = close_conn(c);
        if (r->op == RELEASE) {
            c->used = 0;
            atomic_fetch_sub_explicit(&o->net->references, 1, memory_order_release);
        }
    } else if (c->closed) rc = -EBADF;
    else switch (r->op) {
    case RECEIVE: case SEND: case POLL: {
        struct command **slot = r->op == RECEIVE ? &c->read : r->op == SEND ? &c->write : &c->poll;
        if (*slot) { rc = -EBUSY; break; }
        *slot = r;
        if (r->op == POLL) {
            rc = interest(c);
            if (rc) cancel(slot, rc);
        } else progress(c, 0);
        return;
    }
    case SETOPT: rc = mux_setsockopt(c->info.native_fd, r->level, r->option, r->buffer, r->length); if (rc < 0) rc = error(); break;
    case GETOPT: rc = mux_getsockopt(c->info.native_fd, r->level, r->option, r->buffer, r->optlen); if (rc < 0) rc = error(); break;
    case SHUTDOWN: rc = mux_shutdown(c->info.native_fd, r->flags); if (rc < 0) rc = error(); break;
    default: rc = -EINVAL;
    }
    complete(r, rc);
}
static void drain(struct owner *o)
{
    struct command *r = atomic_exchange_explicit(&o->commands, NULL, memory_order_acquire), *list = NULL;
    while (r) { struct command *next = r->next; r->next = list; list = r; r = next; }
    while (list) { struct command *next = list->next; execute(o, list); list = next; }
}
static void accept_ready(struct owner *o)
{
    /* Bound each batch so connection floods cannot starve control commands. */
    for (unsigned batch = 0; batch < 64; ++batch) {
        struct ch_conn *c = NULL;
        for (unsigned i = 0; i < o->capacity; ++i) if (!o->conns[i].used) { c = &o->conns[i]; break; }
        if (!c) return;
        struct ch_conn_info info = { .owner = o->index, .peer_length = sizeof(info.peer), .local_length = sizeof(info.local) };
        int fd = mux_accept(o->listener, (struct sockaddr *)&info.peer, &info.peer_length);
        if (fd < 0) return;
        info.native_fd = fd;
        if (mux_fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ||
            mux_getsockname(fd, (struct sockaddr *)&info.local, &info.local_length) < 0) { mux_close(fd); continue; }
        c->info = info;
        c->closed = 0;
        if (++c->generation == 0) ++c->generation;
        EPOLL_EVENT_TYPE ev = {0}; ev.data.u64 = token(c);
        if (mux_epoll_ctl(o->epoll, EPOLL_CTL_ADD, fd, &ev) < 0) { mux_close(fd); continue; }
        c->used = 1;
        ++o->accepted_count;
        atomic_fetch_add_explicit(&o->net->references, 1, memory_order_relaxed);
        struct ch_conn *head = atomic_load_explicit(&o->net->accepted, memory_order_relaxed);
        do { c->accepted_next = head; }
        while (!atomic_compare_exchange_weak_explicit(&o->net->accepted, &head, c, memory_order_release, memory_order_relaxed));
        notify(o->net);
    }
}
static int setup(struct owner *o, struct stack_worker *worker)
{
    struct ch_net_config *cfg = &o->net->config;
    o->epoll = mux_epoll_create((int)o->capacity + 1);
    if (o->epoll < 0) return error();
    o->listener = mux_socket(cfg->address.ss_family, SOCK_STREAM, 0);
    if (o->listener < 0) return error();
    int one = 1;
    if (cfg->workers > 1 && mux_setsockopt(o->listener, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) return error();
    if (mux_fcntl(o->listener, F_SETFL, O_NONBLOCK) < 0 ||
        mux_bind(o->listener, (const struct sockaddr *)&cfg->address, cfg->address_length) < 0 ||
        mux_listen(o->listener, cfg->backlog) < 0) return error();
    EPOLL_EVENT_TYPE ev = {0}; ev.events = EPOLLIN;
    if (mux_epoll_ctl(o->epoll, EPOLL_CTL_ADD, o->listener, &ev) < 0) return error();
    return stack_worker_listen_epoll(worker, o->listener, o->epoll);
}
static void run_owner(struct stack_worker *worker, void *arg)
{
    struct owner *o = arg;
    /* Busy-poll owners must keep advancing native I/O. Other runtimes retain
     * their scheduling point, including Caladan and Seastar cooperative yields. */
    const int yield_after_poll = !(stack_worker_capabilities() & STACK_WORKER_BUSY_POLL);
    int rc = setup(o, worker);
    atomic_store_explicit(&o->startup, rc ? rc : 1, memory_order_release);
    stack_worker_ready(worker);
    while (!rc && !atomic_load_explicit(&o->stop, memory_order_acquire)) {
        drain(o);
        int n = mux_epoll_wait(o->epoll, o->events, (int)o->capacity + 1, o->net->config.wait_ms);
        ++o->poll_count;
        if (n < 0) {
            int e = error();
            if (e != -EINTR) { rc = e; break; }
        }
        for (int i = 0; i < n; ++i) {
            uint64_t id = o->events[i].data.u64;
            if (!id) { if (o->listener >= 0 && atomic_load(&o->net->accepting)) accept_ready(o); continue; }
            unsigned index = (uint32_t)id - 1;
            if (index < o->capacity) {
                struct ch_conn *c = &o->conns[index];
                if (c->used && !c->closed && c->generation == id >> 32) progress(c, o->events[i].events);
            }
        }
        for (unsigned i = 0; i < o->capacity; ++i) {
            struct ch_conn *c = &o->conns[i];
            if (c->used && !c->closed && (c->read || c->write || c->poll)) progress(c, 0);
        }
        if (yield_after_poll) stack_worker_yield();
    }
    /* A failed poller remains a command executor until the controller joins. */
    if (rc) {
        atomic_store_explicit(&o->startup, rc, memory_order_release);
        notify(o->net);
    }
    stop_listener(o);
    for (unsigned i = 0; i < o->capacity; ++i) if (o->conns[i].used) close_conn(&o->conns[i]);
    while (rc && !atomic_load_explicit(&o->stop, memory_order_acquire)) { drain(o); stack_worker_yield(); }
    drain(o);
    if (o->epoll >= 0) mux_close(o->epoll);
}
static void free_net(struct ch_net *n)
{
    if (n->owners) for (unsigned i = 0; i < n->config.workers; ++i) {
        free(n->owners[i].conns); free(n->owners[i].events);
    }
    free(n->owners);
    pthread_mutex_destroy(&n->accept_lock);
    free(n);
}
int ch_net_create(struct ch_net **out, const struct ch_net_config *cfg)
{
    if (!out) return -EINVAL;
    *out = NULL;
    if (!cfg || !cfg->workers || cfg->workers > INT_MAX ||
        cfg->max_connections < cfg->workers || cfg->max_connections >= INT_MAX ||
        cfg->address_length > sizeof(cfg->address) || !cfg->address_length ||
        cfg->backlog <= 0 || cfg->wait_ms < 0 || cfg->wait_ms > 1000) return -EINVAL;
    if (cfg->address.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const void *)&cfg->address;
        if (cfg->address_length < sizeof(*a) || (cfg->workers > 1 && !a->sin_port)) return -EINVAL;
    } else if (cfg->address.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const void *)&cfg->address;
        if (cfg->address_length < sizeof(*a) || (cfg->workers > 1 && !a->sin6_port)) return -EINVAL;
    } else return -EAFNOSUPPORT;
    struct ch_net *n = calloc(1, sizeof(*n));
    if (!n) return -ENOMEM;
    n->config = *cfg;
    pthread_mutex_init(&n->accept_lock, NULL);
    atomic_init(&n->accepting, 1);
    n->owners = calloc(cfg->workers, sizeof(*n->owners));
    struct stack_worker_config *configs = calloc(cfg->workers, sizeof(*configs));
    int rc = -ENOMEM;
    if (!n->owners || !configs) goto fail;
    unsigned caps = stack_worker_capabilities();
    for (unsigned i = 0; i < cfg->workers; ++i) {
        struct owner *o = &n->owners[i];
        o->net = n; o->index = i; o->listener = o->epoll = -1;
        o->capacity = cfg->max_connections / cfg->workers + (i < cfg->max_connections % cfg->workers);
        o->conns = calloc(o->capacity, sizeof(*o->conns));
        o->events = calloc(o->capacity + 1, sizeof(*o->events));
        if (!o->conns || !o->events) goto fail;
        for (unsigned j = 0; j < o->capacity; ++j) o->conns[j].owner = o;
        configs[i] = (struct stack_worker_config){ .index = i, .cpu = -1, .arg = o };
        if (cfg->cpu_base >= 0 && (caps & STACK_WORKER_THREAD_AFFINITY)) {
            if (i > (unsigned)(INT_MAX - cfg->cpu_base)) { rc = -EINVAL; goto fail; }
            configs[i].cpu = cfg->cpu_base + (int)i;
        }
    }
    rc = stack_workers_start(&n->group, cfg->workers, configs, run_owner);
    if (!rc) for (unsigned i = 0; i < cfg->workers; ++i) {
        int status = atomic_load_explicit(&n->owners[i].startup, memory_order_acquire);
        if (status != 1) { rc = status ? status : -EIO; break; }
    }
    if (rc) {
        for (unsigned i = 0; i < cfg->workers; ++i) atomic_store(&n->owners[i].stop, 1);
        if (n->group) stack_workers_join(n->group);
        goto fail;
    }
    free(configs); *out = n; return 0;
fail:
    free(configs); free_net(n); return rc;
}
/* One line per connection taken from the owners, on the caller's thread (the
 * frontend's accept loop), never an owner's: which owner serves which peer. */
static void report_accept(const struct ch_conn_info *info)
{
    char host[INET6_ADDRSTRLEN] = "?";
    unsigned port = 0;
    if (info->peer.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const void *)&info->peer;
        inet_ntop(AF_INET, &a->sin_addr, host, sizeof(host));
        port = ntohs(a->sin_port);
    } else if (info->peer.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const void *)&info->peer;
        inet_ntop(AF_INET6, &a->sin6_addr, host, sizeof(host));
        port = ntohs(a->sin6_port);
    }
    fprintf(stderr, "CH_NATIVE_ACCEPT {\"backend\":\"%s\",\"owner\":%u,\"peer\":\"%s:%u\"}\n",
            ch_backend_name(), info->owner, host, port);
}
int ch_net_accept(struct ch_net *n, struct ch_conn **out, struct ch_conn_info *info, int timeout_ms)
{
    if (!n || !out) return -EINVAL;
    *out = NULL;
    int64_t deadline = timeout_ms < 0 ? -1 : now_ms() + timeout_ms;
    for (;;) {
        int seq = atomic_load_explicit(&n->notification, memory_order_acquire);
        pthread_mutex_lock(&n->accept_lock);
        struct ch_conn *c = atomic_load_explicit(&n->accepted, memory_order_acquire);
        while (c && !atomic_compare_exchange_weak_explicit(&n->accepted, &c, c->accepted_next,
                    memory_order_acquire, memory_order_acquire)) {}
        pthread_mutex_unlock(&n->accept_lock);
        if (c) { *out = c; if (info) *info = c->info; report_accept(&c->info); return 0; }
        if (!atomic_load(&n->accepting)) return -ECANCELED;
        for (unsigned i = 0; i < n->config.workers; ++i) {
            int status = atomic_load_explicit(&n->owners[i].startup, memory_order_acquire);
            if (status < 0) return status;
        }
        int64_t left = deadline < 0 ? -1 : deadline - now_ms();
        if (deadline >= 0 && left <= 0) return -EAGAIN;
        struct timespec ts = { .tv_sec = left / 1000, .tv_nsec = (left % 1000) * 1000000 };
        wait_word(&n->notification, seq, deadline < 0 ? NULL : &ts);
    }
}
static int broadcast(struct ch_net *n, enum operation op)
{
    if (!n) return -EINVAL;
    int rc = 0;
    for (unsigned i = 0; i < n->config.workers; ++i) {
        struct command r = { .op = op };
        int e = (int)submit(&n->owners[i], &r);
        if (e && !rc) rc = e;
    }
    return rc;
}
int ch_net_stop_accept(struct ch_net *n)
{
    if (!n) return -EINVAL;
    atomic_store(&n->accepting, 0); notify(n);
    return broadcast(n, STOP_ACCEPT);
}
int ch_net_close_clients(struct ch_net *n) { return broadcast(n, CLOSE_CLIENTS); }
int ch_net_destroy(struct ch_net *n)
{
    if (!n) return -EINVAL;
    int rc = ch_net_stop_accept(n);
    int e = ch_net_close_clients(n);
    if (!rc) rc = e;
    struct ch_conn *c;
    while (!ch_net_accept(n, &c, NULL, 0)) ch_conn_release(c);
    /* Unreleased frontend references keep their owner alive; retry after release. */
    if (atomic_load_explicit(&n->references, memory_order_acquire)) return -EBUSY;
    for (unsigned i = 0; i < n->config.workers; ++i) atomic_store(&n->owners[i].stop, 1);
    e = stack_workers_join(n->group);
    if (!rc) rc = e;
    for (unsigned i = 0; i < n->config.workers; ++i) {
        const struct owner *o = &n->owners[i];
        fprintf(stderr, "CH_NATIVE_OWNER {\"backend\":\"%s\",\"owner\":%u,\"accepted\":%" PRIu64
                ",\"received_bytes\":%" PRIu64 ",\"sent_bytes\":%" PRIu64
                ",\"commands\":%" PRIu64 ",\"polls\":%" PRIu64 "}\n",
                ch_backend_name(), i, o->accepted_count, o->received_bytes,
                o->sent_bytes, o->command_count, o->poll_count);
    }
    free_net(n);
    return rc;
}
static ssize_t conn_submit(struct ch_conn *c, struct command *r)
{
    if (!c) return -EINVAL;
    r->conn = c;
    return submit(c->owner, r);
}
ssize_t ch_conn_recv(struct ch_conn *c, void *buffer, size_t length, int flags, int timeout_ms)
{
    if ((!buffer && length) || length > SSIZE_MAX) return -EINVAL;
    struct command r = { .op = RECEIVE, .buffer = buffer, .length = length, .flags = flags,
        .deadline = timeout_ms < 0 ? -1 : now_ms() + timeout_ms };
    return conn_submit(c, &r);
}
ssize_t ch_conn_send(struct ch_conn *c, const void *buffer, size_t length, int flags, int timeout_ms)
{
    if ((!buffer && length) || length > SSIZE_MAX) return -EINVAL;
    struct command r = { .op = SEND, .buffer = (void *)buffer, .length = length, .flags = flags,
        .deadline = timeout_ms < 0 ? -1 : now_ms() + timeout_ms };
    return conn_submit(c, &r);
}
int ch_conn_poll(struct ch_conn *c, unsigned events, int timeout_ms)
{
    if (!events || events & ~(EPOLLIN | EPOLLOUT | EPOLLPRI | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) return -EINVAL;
    struct command r = { .op = POLL, .flags = (int)events,
        .deadline = timeout_ms < 0 ? -1 : now_ms() + timeout_ms };
    return (int)conn_submit(c, &r);
}
int ch_conn_setsockopt(struct ch_conn *c, int level, int option, const void *value, socklen_t length)
{
    if (!value && length) return -EINVAL;
    struct command r = { .op = SETOPT, .level = level, .option = option, .buffer = (void *)value, .length = length };
    return (int)conn_submit(c, &r);
}
int ch_conn_getsockopt(struct ch_conn *c, int level, int option, void *value, socklen_t *length)
{
    if (!length || (!value && *length)) return -EINVAL;
    struct command r = { .op = GETOPT, .level = level, .option = option, .buffer = value, .optlen = length };
    return (int)conn_submit(c, &r);
}
int ch_conn_shutdown(struct ch_conn *c, int how)
{
    struct command r = { .op = SHUTDOWN, .flags = how }; return (int)conn_submit(c, &r);
}
int ch_conn_close(struct ch_conn *c)
{
    struct command r = { .op = CLOSE }; return (int)conn_submit(c, &r);
}
int ch_conn_release(struct ch_conn *c)
{
    struct command r = { .op = RELEASE }; return (int)conn_submit(c, &r);
}
