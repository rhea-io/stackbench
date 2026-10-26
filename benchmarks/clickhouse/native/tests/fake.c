#define _GNU_SOURCE
#include "owner.h"
#include <socket_mux.h>
#include <stack_exec_backend.h>
#include <assert.h>
#include <stdatomic.h>
#include <pthread.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <netinet/in.h>

/* The test backend, not the runtime, validates every native operation against
 * the creating pthread. Every owner deliberately reuses native fd zero. */
#define OWNERS 4
struct fake_owner {
    pthread_t thread;
    _Atomic int active;
    int live[3], accepted, epolls;
    struct epoll_event connection, stale;
    int inject_stale;
    unsigned calls;
};
static struct fake_owner owners[OWNERS];
static _Atomic int fail_reuseport, failure_owner, stall_send;
int mux_backend = MUX_BACKEND_LINUX;
static struct fake_owner *current(void)
{
    for (unsigned i = 0; i < OWNERS; ++i)
        if (atomic_load_explicit(&owners[i].active, memory_order_acquire) && pthread_equal(pthread_self(), owners[i].thread)) return &owners[i];
    assert(!"socket operation on ordinary frontend/control thread"); return NULL;
}
static struct fake_owner *check(int fd)
{
    struct fake_owner *o = current();
    assert(fd >= 0 && fd < 3 && o->live[fd]); ++o->calls;
    return o;
}
static int fail(int e) { errno = e; return -1; }
int stack_exec_backend_init(const char *p, int argc, char **argv) { (void)p; (void)argc; (void)argv; return 0; }
int stack_exec_backend_thread_init(const struct stack_worker_config *cfg)
{
    assert(cfg->index < OWNERS && cfg->cpu == -1);
    struct fake_owner *o = &owners[cfg->index];
    assert(!atomic_load(&o->active)); memset(o, 0, sizeof(*o));
    o->thread = pthread_self(); atomic_store_explicit(&o->active, 1, memory_order_release); return 0;
}
int stack_exec_backend_thread_fini(void)
{
    struct fake_owner *o = current();
    for (unsigned fd = 0; fd < 3; ++fd) assert(!o->live[fd]);
    atomic_store_explicit(&o->active, 0, memory_order_release); return 0;
}
int stack_exec_backend_listen(int listener, int epoll, const struct stack_worker_config *cfg)
{
    assert(current() == &owners[cfg->index]); assert(listener == 1 && epoll == 2); return 0;
}
int stack_exec_backend_errno(void) { return errno; }
int mux_socket(int domain, int type, int protocol)
{
    assert(domain == AF_INET && type == SOCK_STREAM && protocol == 0);
    struct fake_owner *o = current(); assert(!o->live[1]); o->live[1] = 1; return 1;
}
int mux_close(int fd)
{
    struct fake_owner *o = check(fd); o->live[fd] = 0;
    if (fd == 0) o->accepted = 0;
    return 0;
}
int mux_epoll_create(int size)
{
    struct fake_owner *o = current(); assert(size > 0 && !o->epolls++);
    o->live[2] = 1; return 2;
}
int mux_epoll_ctl(int epoll, int op, int fd, struct epoll_event *event)
{
    struct fake_owner *o = check(epoll); check(fd); assert(epoll == 2 && fd != epoll);
    if (fd == 0) {
        if (op == EPOLL_CTL_DEL) {
            o->stale = o->connection;
            memset(&o->connection, 0, sizeof(o->connection));
        } else {
            assert(event && event->data.u64);
            if (op == EPOLL_CTL_ADD && o->stale.data.u64) o->inject_stale = 1;
            o->connection = *event;
        }
    } else { assert(fd == 1); if (event) assert(event->data.u64 == 0); }
    return 0;
}
int mux_epoll_wait(int epoll, struct epoll_event *events, int max, int timeout)
{
    struct fake_owner *o = check(epoll); assert(epoll == 2 && max > 0 && (timeout == 0 || timeout == 1));
    if (atomic_load(&failure_owner) == (int)(o - owners) + 1) return fail(EIO);
    if (o->live[1] && !o->accepted) { events[0] = (struct epoll_event){ .events = EPOLLIN }; return 1; }
    if (o->inject_stale && (o->connection.events & EPOLLIN)) {
        o->inject_stale = 0; events[0] = o->stale; events[0].events = EPOLLIN; return 1;
    }
    if (o->live[0] && (o->connection.events & EPOLLOUT)) { events[0] = o->connection; events[0].events = EPOLLOUT; return 1; }
    return 0;
}
int mux_accept(int listener, struct sockaddr *addr, socklen_t *length)
{
    struct fake_owner *o = check(listener); assert(listener == 1);
    if (o->accepted) return fail(EAGAIN);
    assert(!o->live[0]); o->accepted = 1; o->live[0] = 1;
    memset(addr, 0, *length); addr->sa_family = AF_INET; return 0;
}
int mux_fcntl(int fd, int cmd, ...)
{
    check(fd); va_list ap; va_start(ap, cmd); int value = va_arg(ap, int); va_end(ap);
    assert(cmd == F_SETFL && value == O_NONBLOCK); return 0;
}
int mux_bind(int fd, const struct sockaddr *addr, socklen_t length)
{
    check(fd); assert(fd == 1 && addr->sa_family == AF_INET && length); return 0;
}
int mux_listen(int fd, int backlog) { check(fd); assert(fd == 1 && backlog > 0); return 0; }
int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *length)
{
    check(fd); assert(fd == 0); memset(addr, 0, *length); addr->sa_family = AF_INET; return 0;
}
int mux_setsockopt(int fd, int level, int option, const void *value, socklen_t length)
{
    struct fake_owner *o = check(fd); assert(level == SOL_SOCKET && value && length == sizeof(int));
    if (fd == 1) {
        assert(option == SO_REUSEPORT && *(const int *)value == 1);
        if (atomic_load(&fail_reuseport) && o == &owners[1]) return fail(ENOPROTOOPT);
    } else assert(fd == 0 && option == SO_SNDBUF);
    return 0;
}
int mux_getsockopt(int fd, int level, int option, void *value, socklen_t *length)
{
    check(fd); assert(fd == 0 && level == SOL_SOCKET && option == SO_SNDBUF && *length == sizeof(int)); *(int *)value = 4096; return 0;
}
int mux_shutdown(int fd, int how) { check(fd); assert(fd == 0 && how == SHUT_WR); return fail(ENOTSUP); }
ssize_t mux_recv(int fd, void *buffer, size_t length, int flags)
{
    check(fd); assert(fd == 0 && buffer && length && flags == 0); return fail(EAGAIN);
}
ssize_t mux_send(int fd, const void *buffer, size_t length, int flags)
{
    check(fd); assert(fd == 0 && buffer && length >= 3 && flags == 0);
    assert(!memcmp(buffer, "abc", 3));
    if (atomic_load(&stall_send)) return fail(EAGAIN);
    return 3;
}
static void *blocked_send(void *arg)
{
    assert(ch_conn_send(arg, "abcdef", 6, 0, -1) == -ECANCELED);
    return NULL;
}
struct sender { struct ch_conn *conn; };
static void *send_many(void *arg)
{
    struct sender *s = arg;
    for (unsigned i = 0; i < 100; ++i) assert(ch_conn_send(s->conn, "abcdef", 6, 0, 1000) == 3);
    return NULL;
}
static int entry(int argc, char **argv)
{
    (void)argc; (void)argv;
    /* Linux file fd 0/1/2 deliberately collide with all fake native handles. */
    int files[3];
    for (int i = 0; i < 3; ++i) { files[i] = fcntl(i, F_GETFD); assert(files[i] >= 0); }
    struct ch_net_config cfg = { .workers = OWNERS, .max_connections = 16,
        .backlog = 16, .cpu_base = -1, .address_length = sizeof(struct sockaddr) };
    cfg.address.ss_family = AF_INET;
    ((struct sockaddr_in *)&cfg.address)->sin_port = htons(19472);
    struct ch_net *net;
    atomic_store(&fail_reuseport, 1);
    assert(ch_net_create(&net, &cfg) == -ENOPROTOOPT && !net);
    atomic_store(&fail_reuseport, 0);
    assert(ch_net_create(&net, &cfg) == 0);
    struct ch_conn *conns[OWNERS]; unsigned mask = 0;
    for (unsigned i = 0; i < OWNERS; ++i) {
        struct ch_conn_info info;
        assert(ch_net_accept(net, &conns[i], &info, 1000) == 0);
        assert(info.native_fd == 0); mask |= 1u << info.owner;
        assert(ch_conn_poll(conns[i], EPOLLOUT, 0) & EPOLLOUT);
        char byte;
        assert(ch_conn_recv(conns[i], &byte, 1, 0, 1) == -EAGAIN);
        assert(ch_conn_shutdown(conns[i], SHUT_WR) == -ENOTSUP);
        int size = 4096; socklen_t length = sizeof(size);
        assert(ch_conn_setsockopt(conns[i], SOL_SOCKET, SO_SNDBUF, &size, length) == 0);
        assert(ch_conn_getsockopt(conns[i], SOL_SOCKET, SO_SNDBUF, &size, &length) == 0);
    }
    assert(mask == 15);
    pthread_t threads[32]; struct sender senders[32];
    for (unsigned i = 0; i < 32; ++i) {
        senders[i].conn = conns[i % OWNERS]; assert(!pthread_create(&threads[i], NULL, send_many, &senders[i]));
    }
    for (unsigned i = 0; i < 32; ++i) assert(!pthread_join(threads[i], NULL));
    atomic_store(&stall_send, 1);
    assert(ch_conn_send(conns[0], "abcdef", 6, 0, 1) == -EAGAIN);
    pthread_t blocked; assert(!pthread_create(&blocked, NULL, blocked_send, conns[0]));
    usleep(10000);
    assert(ch_conn_send(conns[0], "abcdef", 6, 0, 0) == -EBUSY);
    assert(ch_conn_close(conns[0]) == 0);
    assert(!pthread_join(blocked, NULL));
    atomic_store(&stall_send, 0);
    assert(ch_conn_release(conns[0]) == 0);
    assert(ch_net_accept(net, &conns[0], NULL, 1000) == 0);
    /* A delayed old-generation readable event must not satisfy the new poll. */
    assert(ch_conn_poll(conns[0], EPOLLIN, 5) == 0);
    atomic_store(&failure_owner, 2);
    struct ch_conn *none;
    assert(ch_net_accept(net, &none, NULL, 1000) == -EIO);
    assert(ch_net_stop_accept(net) == 0);
    assert(ch_net_close_clients(net) == 0);
    assert(ch_net_destroy(net) == -EBUSY);
    for (unsigned i = 0; i < OWNERS; ++i) {
        assert(ch_conn_close(conns[i]) == 0); assert(ch_conn_close(conns[i]) == 0);
        assert(ch_conn_release(conns[i]) == 0);
    }
    assert(ch_net_destroy(net) == 0);
    for (int i = 0; i < 3; ++i) assert(fcntl(i, F_GETFD) == files[i]);
    puts("PASS fake owners=4 same_native_fd=0 linux_collisions=0,1,2 producers=32 sends=3200 rollback=pass stale_generation=pass poller_failure=pass");
    return 0;
}
int main(int argc, char **argv) { alarm(30); return ch_backend_run(argc, argv, entry); }
