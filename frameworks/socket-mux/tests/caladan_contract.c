/* Contract check with real public headers and poll.c, modeled scheduler/timers
 * and TCP. No hardware: this does not prove actual scheduler or TCP races. */
#include "socket_mux.h"
#include <runtime/runtime.h>
#include <runtime/tcp.h>
#include <runtime/timer.h>
#include <setjmp.h>
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

struct tcpconn {
    poll_notif_fn_t set, clear;
    unsigned long data;
    unsigned int mask;
    int status;
    struct netaddr local, remote;
};
struct tcpqueue {
    poll_notif_fn_t set, clear;
    unsigned long data;
    unsigned int mask;
    struct netaddr local;
};
struct lport_entry { struct netaddr addr; };
static tcpconn_t *last_conn;
static tcpqueue_t *last_queue;
static int init_error;
static int dial_error, listen_error, accept_error, reserve_error, io_error;
static int polls, dial_calls, tokens, closes, qcloses, reservations;
static bool nonblock, peeked;
static void (*poll_hook)(void);


_Thread_local thread_t *test_current;
_Thread_local unsigned int test_preempt_depth;
uint64_t test_now;
static thread_t first_task, second_task;
static initializer_fn_t membership_hook;
static struct timer_entry *active_timer;
static int parks, wakes;
static bool alloc_failure, fd_failure, close_failure, cpu_failure, clobber_errno;
void test_preempt_enable(void)
{
    assert(test_preempt_depth);
    --test_preempt_depth;
    if (clobber_errno) errno = EDOM; /* Model another task's libc error. */
}
void *__real_calloc(size_t, size_t);
void *__wrap_calloc(size_t n, size_t size)
{
    if (alloc_failure) {
        assert(test_preempt_depth); errno = ENOMEM; return NULL;
    }
    return __real_calloc(n, size);
}
int __real_eventfd(unsigned int, int);
int __wrap_eventfd(unsigned int count, int flags)
{
    if (fd_failure) {
        assert(test_preempt_depth); errno = EMFILE; return -1;
    }
    return __real_eventfd(count, flags);
}
int __real_close(int);
int __wrap_close(int fd)
{
    int ret = __real_close(fd);
    if (close_failure) {
        assert(test_preempt_depth); errno = EIO; return -1;
    }
    return ret;
}
int __real_sched_getcpu(void);
int __wrap_sched_getcpu(void)
{
    if (cpu_failure) {
        assert(test_preempt_depth); errno = ENOSYS; return -1;
    }
    return __real_sched_getcpu();
}
static jmp_buf boot;
void logk_bug(bool fatal, const char *expr, const char *file, int line, const char *func)
{ (void)fatal; fprintf(stderr, "%s:%d %s: %s\n", file, line, func, expr); abort(); }
int runtime_set_initializers(initializer_fn_t global, initializer_fn_t perthread,
                             initializer_fn_t late)
{
    assert(!global && !late);
    if (membership_hook) return -EBUSY;
    membership_hook = perthread;
    return 0;
}
int runtime_init(const char *config, thread_fn_t fn, void *arg)
{
    assert(!strcmp(config, "/test.config"));
    if (init_error) return init_error;
    assert(!membership_hook());
    test_current = &first_task;
    fn(arg);
    abort();
}
static void boot_main(void *arg) { (void)arg; longjmp(boot, 1); }
void thread_yield(void) { assert(!test_preempt_depth); polls++; }
void thread_ready(thread_t *th) { assert(th == test_current); wakes++; }
void thread_park_and_unlock_np(spinlock_t *lock)
{
    spin_unlock_np(lock);
    assert(!test_preempt_depth);
    parks++;
    if (poll_hook) poll_hook();
    else {
        assert(active_timer);
        struct timer_entry *t = active_timer;
        active_timer = NULL;
        t->armed = false;
        t->executing = true;
        test_now++;
        t->fn(t->arg);
        t->executing = false;
    }
}
void timer_start(struct timer_entry *t, uint64_t deadline)
{ assert(!active_timer); active_timer = t; t->armed = true; test_now = deadline - 1; }
bool __timer_cancel(struct timer_entry *t)
{ assert(active_timer == t); active_timer = NULL; t->armed = false; return true; }
void tcp_close(tcpconn_t *c)
{ assert(!test_preempt_depth && !c->set && !c->clear); closes++; free(c); }
void tcp_qclose(tcpqueue_t *q)
{ assert(!test_preempt_depth && !q->set && !q->clear); qcloses++; free(q); }
int trans_reserve_port(struct netaddr *addr, uint8_t proto, bool reuse, bind_token_t **out)
{
    assert(proto == IPPROTO_TCP);
    (void)reuse;
    if (reserve_error) return reserve_error;
    *out = malloc(sizeof(**out)); assert(*out);
    if (!addr->port) addr->port = 10000;
    (*out)->addr = *addr; tokens++; reservations++;
    return 0;
}
void trans_release_port(bind_token_t *token) { assert(tokens > 0); tokens--; free(token); }
struct netaddr get_netaddr(bind_token_t *token) { return token->addr; }
int __tcp_listen(struct netaddr addr, int backlog, tcpqueue_t **out, bind_token_t *token)
{
    assert(backlog > 0);
    if (listen_error) return listen_error;
    if (token) { addr = token->addr; trans_release_port(token); }
    *out = calloc(1, sizeof(**out)); assert(*out);
    (*out)->local = addr; last_queue = *out;
    return 0;
}
int __tcp_dial(struct netaddr local, struct netaddr remote, tcpconn_t **out, bool nb, bind_token_t *token)
{
    assert(!token && nb && !local.ip && !local.port);
    dial_calls++;
    if (dial_error) return dial_error;
    *out = calloc(1, sizeof(**out)); assert(*out);
    (*out)->local = (struct netaddr){0x0a000001, 10001};
    (*out)->remote = remote;
    (*out)->status = -EINPROGRESS;
    last_conn = *out;
    return -EINPROGRESS;
}
int tcp_accept(tcpqueue_t *q, tcpconn_t **out)
{
    if (accept_error) return accept_error;
    *out = calloc(1, sizeof(**out)); assert(*out);
    (*out)->local = q->local;
    (*out)->remote = (struct netaddr){0x0a000002, 20000};
    (*out)->mask = POLLOUT | POLLIN; /* Ready before epoll ADD. */
    last_conn = *out;
    return 0;
}
void tcp_set_nonblocking(tcpconn_t *c, bool nb) { (void)c; assert(nb); }
void tcpq_set_nonblocking(tcpqueue_t *q, bool nb) { (void)q; assert(nb); }
void tcp_poll_install_cb(tcpconn_t *c, poll_notif_fn_t set, poll_notif_fn_t clear, unsigned long data)
{ c->set = set; c->clear = clear; c->data = data; if (set) set(data, c->mask); }
void tcpq_poll_install_cb(tcpqueue_t *q, poll_notif_fn_t set, poll_notif_fn_t clear, unsigned long data)
{ q->set = set; q->clear = clear; q->data = data; if (set) set(data, q->mask); }
struct netaddr tcp_local_addr(tcpconn_t *c) { return c->local; }
struct netaddr tcp_remote_addr(tcpconn_t *c) { return c->remote; }
struct netaddr tcpq_local_addr(tcpqueue_t *q) { return q->local; }
int tcp_get_status(tcpconn_t *c) { return c->status; }
int tcp_shutdown(tcpconn_t *c, int how) { (void)c; (void)how; return io_error; }
ssize_t tcp_readv2(tcpconn_t *c, const struct iovec *iov, int count, bool peek, bool nb)
{
    (void)c; peeked = peek; nonblock = nb;
    if (io_error) return io_error;
    ssize_t total = 0;
    for (int i = 0; i < count; i++) { memset(iov[i].iov_base, 'x', iov[i].iov_len); total += iov[i].iov_len; }
    return total;
}
ssize_t tcp_writev2(tcpconn_t *c, const struct iovec *iov, int count, bool nb)
{
    (void)c; nonblock = nb;
    if (io_error) return io_error;
    ssize_t total = 0;
    for (int i = 0; i < count; i++) total += iov[i].iov_len;
    return total;
}
#define ERR(expr, error) do { errno = 0; assert((expr) == -1); assert(mux_errno() == (error)); } while (0)
static int new_socket(void) { int fd = mux_socket(AF_INET, SOCK_STREAM, 0); assert(fd >= 0); return fd; }
static struct sockaddr_in addr = { .sin_family = AF_INET };
static void set_conn(tcpconn_t *c, unsigned int mask)
{ c->mask |= mask; assert(c->set); c->set(c->data, mask); }
static void clear_conn(tcpconn_t *c, unsigned int mask)
{ c->mask &= ~mask; assert(c->clear); c->clear(c->data, mask); }
static void make_ready(void) { set_conn(last_conn, POLLIN); }
static void *foreign(void *arg)
{
    int fd = *(int *)arg;
    assert(!mux_caladan_in_runtime());
    ERR(mux_close(fd), EPERM);
    ERR(mux_fcntl(fd, F_GETFL), EPERM);
    ERR(mux_read(fd, NULL, 0), EPERM);
    /* Callback can run on another worker, without owner TLS or reverse locks. */
    make_ready();
    return NULL;
}
static void *migrate(void *arg)
{
    assert(!membership_hook());
    test_current = arg;
    assert(mux_getcpu_index() == 0);
    assert(mux_errno() == EBADF);
    assert(!mux_caladan_worker_fini());
    return NULL;
}
static int get_error(int fd)
{
    int value = -1; socklen_t len = sizeof(value);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len));
    assert(len == sizeof(value)); return value;
}
int main(void)
{
    assert(!mux_caladan_in_runtime());
    ERR(mux_init(NULL), EINVAL);
    char *args[] = {"--config", "/test.config"};
    struct mux_initializer init = {.argc = 2, .argv = args};

    assert(!mux_init(&init) && mux_backend == MUX_BACKEND_CALADAN);
    ERR(mux_socket(AF_INET, SOCK_STREAM, 0), EPERM);
    ERR(mux_sync(), EPERM);
    struct caladan_thread_initializer ti = {0};
    assert(mux_thread_init(NULL) == -EINVAL);
    assert(mux_thread_init(&ti) == -EPERM);
    ERR(mux_caladan_run(NULL, NULL), EINVAL);
    membership_hook = (initializer_fn_t)1;
    ERR(mux_caladan_run(boot_main, NULL), EBUSY);
    membership_hook = NULL;
    if (!setjmp(boot)) mux_caladan_run(boot_main, NULL);
    ERR(mux_caladan_run(boot_main, NULL), EALREADY);
    set_uthread_specific(123);
    assert(mux_thread_init(&ti) == -EBUSY);
    set_uthread_specific(0);
    clobber_errno = alloc_failure = true;
    assert(mux_thread_init(&ti) == -ENOMEM);
    assert(!get_uthread_specific());
    alloc_failure = clobber_errno = false;
    assert(!mux_thread_init(&ti));
    assert(mux_thread_init(&ti) == -EBUSY);
    assert(mux_getcpu_index() == 0);
    ERR(mux_fini(), ENOTSUP);
    ERR(mux_socket(AF_INET6, SOCK_STREAM, 0), EAFNOSUPPORT);
    ERR(mux_socket(AF_INET, SOCK_DGRAM, 0), EPROTOTYPE);
    ERR(mux_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    clobber_errno = true;
    alloc_failure = true;
    ERR(mux_socket(AF_INET, SOCK_STREAM, 0), ENOMEM);
    alloc_failure = false;
    fd_failure = true;
    ERR(mux_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    fd_failure = false;
    int doomed = new_socket();
    close_failure = true;
    ERR(mux_close(doomed), EIO);
    close_failure = false;
    cpu_failure = true;
    ERR(mux_getcpu(), ENOSYS);
    cpu_failure = clobber_errno = false;
    int s = new_socket();
    assert((fcntl(s, F_GETFD) & FD_CLOEXEC) && (mux_fcntl(s, F_GETFL) & O_NONBLOCK));
    assert(!mux_fcntl(s, F_SETFL, O_RDWR | O_NONBLOCK));
    ERR(mux_fcntl(s, F_SETFL, 0), EOPNOTSUPP);
    ERR(mux_fcntl(s, F_DUPFD, 0), EOPNOTSUPP);
    ERR(mux_fcntl(s, F_SETFD, 0), EOPNOTSUPP);
    int one = 1;
    ERR(mux_setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)), ENOPROTOOPT);
    assert(!mux_setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)));
    ERR(mux_bind(s, NULL, sizeof(addr)), EFAULT);
    ERR(mux_bind(s, (void *)&addr, 1), EINVAL);
    addr.sin_family = AF_INET6; ERR(mux_bind(s, (void *)&addr, sizeof(addr)), EAFNOSUPPORT);
    addr.sin_family = AF_INET; addr.sin_port = htons(9000);
    reserve_error = -EADDRINUSE;
    ERR(mux_bind(s, (void *)&addr, sizeof(addr)), EADDRINUSE); reserve_error = 0;
    assert(!mux_bind(s, (void *)&addr, sizeof(addr)) && tokens == 1);
    ERR(mux_connect(s, (void *)&addr, sizeof(addr)), EOPNOTSUPP);
    assert(tokens == 1 && dial_calls == 0);
    ERR(mux_bind(s, (void *)&addr, sizeof(addr)), EINVAL);
    struct sockaddr_in got; socklen_t len = sizeof(got);
    assert(!mux_getsockname(s, (void *)&got, &len) && got.sin_port == addr.sin_port);
    assert(!mux_close(s) && tokens == 0);

    int listener = new_socket();
    assert(!mux_bind(listener, (void *)&addr, sizeof(addr)));
    listen_error = -ENOMEM; ERR(mux_listen(listener, 2), ENOMEM); listen_error = 0;
    assert(tokens == 1);
    assert(!mux_listen(listener, 2) && tokens == 0);
    assert(last_queue->set);
    ERR(mux_listen(listener, 3), EOPNOTSUPP);
    int ep = mux_epoll_create1(EPOLL_CLOEXEC); assert(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 1}, out[4];
    ERR(mux_epoll_create1(EPOLLET), EINVAL);
    ERR(mux_epoll_create(0), EINVAL);
    last_queue->mask = POLLIN; last_queue->set(last_queue->data, POLLIN);
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, listener, &ev));
    assert(mux_epoll_wait(ep, out, 4, 0) == 1 && out[0].data.u64 == 1);
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_DEL, listener, NULL));
    ERR(mux_epoll_ctl(ep, EPOLL_CTL_DEL, listener, NULL), ENOENT);
    /* Cleanup's close error must not replace the original TCP accept error. */
    accept_error = -EAGAIN; close_failure = clobber_errno = true;
    ERR(mux_accept(listener, NULL, NULL), EAGAIN);
    accept_error = 0; close_failure = clobber_errno = false;
    int accepted = mux_accept(listener, (void *)&got, &len); assert(accepted >= 0);
    assert(got.sin_port == htons(20000));
    tcpconn_t *accepted_conn = last_conn;
    ev.data.u64 = 2;
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, accepted, &ev));
    assert(mux_epoll_wait(ep, out, 4, 0) == 1 && out[0].data.u64 == 2);
    ERR(mux_epoll_ctl(ep, EPOLL_CTL_ADD, accepted, &ev), EEXIST);
    ev.events = EPOLLIN | EPOLLET; ERR(mux_epoll_ctl(ep, EPOLL_CTL_MOD, accepted, &ev), EOPNOTSUPP);
    ev.events = EPOLLONESHOT; ERR(mux_epoll_ctl(ep, EPOLL_CTL_MOD, accepted, &ev), EOPNOTSUPP);
    ev.events = EPOLLOUT; ev.data.u64 = 22;
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_MOD, accepted, &ev));
    assert(mux_epoll_wait(ep, out, 4, 0) == 1 && out[0].data.u64 == 22);

    s = new_socket();
    dial_error = -ENOMEM; ERR(mux_connect(s, (void *)&addr, sizeof(addr)), ENOMEM); dial_error = 0;
    ERR(mux_connect(s, (void *)&addr, sizeof(addr)), EINPROGRESS);
    assert(last_conn->set && get_error(s) == EINPROGRESS);
    ERR(mux_connect(s, (void *)&addr, sizeof(addr)), EALREADY);
    ERR(mux_getpeername(s, (void *)&got, &len), ENOTCONN);
    ev.events = EPOLLOUT; ev.data.u64 = 3;
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev));
    last_conn->status = 0; set_conn(last_conn, POLLOUT);
    assert(!get_error(s));
    assert(!mux_getpeername(s, (void *)&got, &len) && got.sin_port == addr.sin_port);
    ERR(mux_connect(s, (void *)&addr, sizeof(addr)), EISCONN);
    assert(mux_epoll_wait(ep, out, 1, 0) == 1); uint64_t first = out[0].data.u64;
    assert(mux_epoll_wait(ep, out, 1, 0) == 1 && out[0].data.u64 != first);
    assert(mux_epoll_wait(ep, out, 1, 0) == 1 && out[0].data.u64 == first);
    last_conn->status = -ECONNREFUSED; set_conn(last_conn, POLLHUP);
    assert(get_error(s) == ECONNREFUSED);
    ERR(mux_socket_process_error(s), ECONNREFUSED);
    assert(mux_epoll_wait(ep, out, 4, 0) == 2);
    bool saw_error = false;
    for (int i = 0; i < 2; i++) if (out[i].data.u64 == 3) saw_error = !!(out[i].events & EPOLLERR);
    assert(saw_error);
    last_conn->status = 0;

    char a[2], b[3]; struct iovec iov[] = {{a, 2}, {b, 3}};
    assert(mux_readv(s, iov, 2) == 5 && a[0] == 'x' && nonblock);
    assert(mux_writev(s, iov, 2) == 5 && nonblock);
    assert(mux_recv(s, a, 2, MSG_PEEK | MSG_DONTWAIT) == 2 && peeked);
    assert(mux_send(s, a, 2, MSG_NOSIGNAL) == 2);
    ERR(mux_recv(s, a, 2, MSG_WAITALL), EOPNOTSUPP);
    ERR(mux_send(s, a, 2, MSG_MORE), EOPNOTSUPP);
    ERR(mux_readv(s, iov, -1), EINVAL);
    ERR(mux_read(s, NULL, 1), EFAULT);
    assert(mux_writev(s, NULL, 0) == 0);
    struct iovec huge[] = {{a, SSIZE_MAX}, {a, 1}};
    ERR(mux_writev(s, huge, 2), EINVAL);
    io_error = -EAGAIN; ERR(mux_read(s, a, 1), EAGAIN); ERR(mux_shutdown(s, SHUT_WR), EAGAIN);
    io_error = 0;
    assert(!mux_shutdown(s, SHUT_RD)); ERR(mux_shutdown(s, 200), EINVAL);
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    assert(mux_recvmsg(s, &msg, 0) == 5 && !msg.msg_flags);
    assert(mux_sendmsg(s, &msg, 0) == 5);
    msg.msg_controllen = 1; ERR(mux_recvmsg(s, &msg, 0), EOPNOTSUPP);
    ERR(mux_sendto(s, a, 1, 0, (void *)&addr, sizeof(addr)), EOPNOTSUPP);
    assert(mux_recvfrom(s, a, 1, 0, (void *)&got, &len) == 1);

    int native = eventfd(0, EFD_CLOEXEC); assert(native >= 0 && native != s);
    ERR(mux_close(native), EBADF);
    ERR(mux_epoll_ctl(ep, EPOLL_CTL_ADD, native, &ev), EBADF);
    assert(!close(native));
    pthread_t thread; assert(!pthread_create(&thread, NULL, foreign, &s));
    assert(!pthread_join(thread, NULL));
    ERR(mux_remote_getsockname(1, s, (void *)&got, &len), EOPNOTSUPP);

    clear_conn(last_conn, POLLOUT | POLLIN | POLLHUP);
    ev.events = EPOLLIN; assert(!mux_epoll_ctl(ep, EPOLL_CTL_MOD, s, &ev));
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_DEL, accepted, NULL));
    int before = polls, parked_before = parks;
    assert(mux_epoll_wait(ep, out, 4, 0) == 0 && polls == before + 1);
    assert(parks == parked_before);
    ERR(mux_epoll_wait(ep, out, 0, 0), EINVAL);
    ERR(mux_epoll_wait(ep, out, 4, -2), EINVAL);
    ERR(mux_epoll_wait(ep, NULL, 4, 0), EFAULT);
    before = parks; assert(mux_epoll_wait(ep, out, 4, 2) == 0 && parks > before);
    before = parks; assert(mux_epoll_wait(ep, out, 4, 2) == 0 && parks > before);
    poll_hook = make_ready;
    assert(mux_epoll_wait(ep, out, 4, -1) == 1); poll_hook = NULL;
    clear_conn(last_conn, POLLIN);
    poll_hook = make_ready;
    assert(mux_epoll_wait(ep, out, 4, -1) == 1); poll_hook = NULL;
    clear_conn(last_conn, POLLIN);
    set_conn(last_conn, POLLRDHUP); /* Empty EOF remains readable. */
    assert(mux_epoll_wait(ep, out, 4, 0) == 1 && (out[0].events & EPOLLIN));
    assert(!mux_close(s));
    assert(mux_epoll_wait(ep, out, 4, 0) == 0);
    ERR(mux_close(s), EBADF);
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, accepted, &ev));
    assert(!mux_close(accepted)); (void)accepted_conn;
    assert(mux_epoll_wait(ep, out, 4, 0) == 0);
    ev.events = EPOLLIN;
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, listener, &ev));
    assert(!mux_close(listener));
    assert(mux_epoll_wait(ep, out, 4, 0) == 0);
    assert(!mux_close(ep));
    assert(tokens == 0 && reservations == 2 && closes == 2 && qcloses == 1);
    /* Two logical tasks alternate on one pthread, retaining disjoint handles. */
    int owned = new_socket();
    ERR(mux_socket(AF_INET6, SOCK_STREAM, 0), EAFNOSUPPORT);
    test_current = &second_task;
    struct caladan_thread_initializer second = {17};
    assert(!mux_thread_init(&second));
    ERR(mux_close(owned), EBADF);
    int other = new_socket();
    thread_yield();
    assert(mux_errno() == EBADF);
    test_current = &first_task;
    thread_yield();
    assert(mux_errno() == EAFNOSUPPORT);
    ERR(mux_close(other), EBADF);
    assert(mux_getcpu_index() == 0);
    assert(mux_fcntl(owned, F_GETFL) & O_NONBLOCK);
    /* Move the same task context to another kthread; no pthread-local handles. */
    assert(!pthread_create(&thread, NULL, migrate, &first_task));
    assert(!pthread_join(thread, NULL));
    assert(!first_task.tlsvar);
    test_current = &second_task;
    assert(mux_getcpu_index() == 17);
    assert(!mux_caladan_worker_fini());
    assert(!second_task.tlsvar && !test_preempt_depth && parks && wakes);
    ERR(mux_socket(AF_INET, SOCK_STREAM, 0), EPERM);
    puts("caladan adapter contract: PASS");
    return 0;
}
