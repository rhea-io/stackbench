#if defined(USE_CALADAN)
#include "socket_mux.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <runtime/runtime.h>
#include <runtime/poll.h>
#include <runtime/timer.h>
#include <runtime/tcp.h>

/* No TCP calls or application locks in callbacks: another worker can invoke
 * them with the TCP lock held. Callback removal takes that same TCP lock. */
_Static_assert(POLLIN == EPOLLIN && POLLOUT == EPOLLOUT && POLLERR == EPOLLERR &&
               POLLHUP == EPOLLHUP && POLLRDHUP == EPOLLRDHUP, "Linux poll masks required");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "readiness callbacks require lock-free atomics");
struct registration;
struct worker_context;
struct handle {
    int fd;
    struct worker_context *owner;
    bool epoll, reuseport;
    tcpconn_t *c;
    tcpqueue_t *q;
    bind_token_t *token;
    struct netaddr local;
    atomic_uint ready;
    struct registration *regs;
    struct handle *next, *global_next;
    int native_ep, native_count;
    bool native_first;
};
struct registration {
    struct handle *socket;
    int native_fd;
    struct epoll_event event;
    struct registration *next;
};
struct worker_context {
    struct handle *handles;
    unsigned int index;
    int last_error;
    void *execution_worker;
    poll_waiter_t waiter;
    poll_trigger_t wake;
};
/* Only membership in a runtime kthread is pthread-local, never ownership. */
static _Thread_local bool runtime_member;
static char *config;
static bool run_started;
/* ponytail: process-wide O(n) registry; index it if connection counts require it.
 * Never call TCP, allocate, or park under this short preemption-safe lock. */
static struct worker_context *context(void);
static atomic_flag registry_lock = ATOMIC_FLAG_INIT;
static struct handle *registry;
static bool registry_enter(void)
{
    bool green = mux_caladan_in_runtime();
    if (green) preempt_disable();
    while (atomic_flag_test_and_set_explicit(&registry_lock, memory_order_acquire)) {}
    return green;
}
static void registry_leave(bool green)
{
    atomic_flag_clear_explicit(&registry_lock, memory_order_release);
    if (green) preempt_enable();
}
int mux_fd_kind(int fd)
{
    struct worker_context *w = context();
    int kind = 0;
    bool green = registry_enter();
    for (struct handle *h = registry; h; h = h->global_next)
        if (h->fd == fd) {
            kind = h->owner && h->owner == w ? (h->epoll ? 2 : 1) : -EXDEV;
            break;
        }
    registry_leave(green);
    return kind;
}

int mux_caladan_in_runtime(void)
{
    return runtime_member && thread_self() != NULL;
}
static struct worker_context *context(void)
{
    if (!mux_caladan_in_runtime()) return NULL;
    return (void *)(uintptr_t)get_uthread_specific();
}
void *mux_caladan_execution_worker(void)
{
    struct worker_context *w = context();
    return w ? w->execution_worker : NULL;
}
void mux_caladan_set_execution_worker(void *worker)
{
    context()->execution_worker = worker;
}
int mux_errno(void)
{
    struct worker_context *w = context();
    return w ? w->last_error : errno;
}
static int fail(int error)
{
    struct worker_context *w = context();
    if (w) w->last_error = error;
    errno = error; /* Best effort only: libc errno belongs to the kthread. */
    return -1;
}
int mux_caladan_error(int error) { return fail(error); }
static ssize_t result(ssize_t ret) { return ret < 0 ? fail((int)-ret) : ret; }
static int worker(void) { return context() ? 0 : fail(EPERM); }
static void *worker_alloc(size_t size, int *error)
{
    preempt_disable();
    void *p = calloc(1, size);
    int saved = p ? 0 : errno;
    preempt_enable();
    if (!p) {
        if (error) *error = saved; /* Initialization has no context yet. */
        else fail(saved);
    }
    return p;
}
static void worker_free(void *p)
{
    preempt_disable();
    free(p);
    preempt_enable();
}

/* ponytail: O(n) owner-local handle/registration scans; use indexed tables if
 * large connection sets matter. Real reserved fds prevent cross-owner aliases. */
static struct handle *lookup(int fd)
{
    if (worker()) return NULL;
    for (struct handle *h = context()->handles; h; h = h->next)
        if (h->fd == fd) return h;
    fail(EBADF); /* Includes foreign workers and all native kernel fds. */
    return NULL;
}
static struct handle *socket_handle(int fd)
{
    struct handle *h = lookup(fd);
    if (h && h->epoll) { fail(ENOTSOCK); return NULL; }
    return h;
}
static struct handle *connection(int fd)
{
    struct handle *h = socket_handle(fd);
    if (h && !h->c) { fail(ENOTCONN); return NULL; }
    return h;
}
static struct handle *allocate(bool epoll)
{
    if (worker()) return NULL;
    struct handle *h = worker_alloc(sizeof(*h), NULL);
    if (!h) return NULL;
    preempt_disable();
    h->fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    int error = h->fd < 0 ? errno : 0;
    preempt_enable();
    if (h->fd < 0) { worker_free(h); fail(error); return NULL; }
    atomic_init(&h->ready, 0);
    h->epoll = epoll;
    h->native_ep = -1;
    h->owner = context();
    h->next = h->owner->handles;
    h->owner->handles = h;
    bool green = registry_enter();
    h->global_next = registry;
    registry = h;
    registry_leave(green);
    return h;
}
static void ready_set(unsigned long data, unsigned int mask)
{
    struct handle *h = (void *)data;
    atomic_fetch_or_explicit(&h->ready, mask, memory_order_release);
    poll_trigger(&h->owner->waiter, &h->owner->wake);
}
static void ready_clear(unsigned long data, unsigned int mask)
{
    atomic_fetch_and_explicit(&((struct handle *)data)->ready, ~mask, memory_order_relaxed);
}
static void callbacks(struct handle *h, bool install)
{
    poll_notif_fn_t set = install ? ready_set : NULL;
    poll_notif_fn_t clear = install ? ready_clear : NULL;
    if (h->c) tcp_poll_install_cb(h->c, set, clear, (unsigned long)h);
    if (h->q) tcpq_poll_install_cb(h->q, set, clear, (unsigned long)h);
}

int mux_socket_release(int fd, struct mux_socket_transfer **out)
{
    if (!out) return fail(EFAULT);
    *out = NULL;
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    for (struct handle *e = context()->handles; e; e = e->next)
        for (struct registration *r = e->regs; r; r = r->next)
            if (r->socket == h) return fail(EBUSY);
    callbacks(h, false); /* TCP lock joins all callbacks before owner detaches. */
    struct handle **p = &context()->handles;
    while (*p != h) p = &(*p)->next;
    *p = h->next;
    h->next = NULL;
    bool green = registry_enter();
    h->owner = NULL;
    registry_leave(green);
    *out = (struct mux_socket_transfer *)h;
    return 0;
}
int mux_socket_acquire(struct mux_socket_transfer *token)
{
    if (worker()) return -1;
    if (!token) return fail(EINVAL);
    struct handle *h = (struct handle *)token;
    bool green = registry_enter();
    /* Token is single-owner; use after consumption is not a valid operation. */
    h->owner = context();
    registry_leave(green);
    h->next = h->owner->handles;
    h->owner->handles = h;
    atomic_store_explicit(&h->ready, 0, memory_order_relaxed);
    callbacks(h, true); /* Installation snapshots current readiness. */
    return h->fd;
}
int mux_socket_discard(struct mux_socket_transfer *token)
{
    int fd = mux_socket_acquire(token);
    return fd < 0 ? -1 : mux_close(fd);
}

int mux_init(struct mux_initializer *init)
{
    if (!init || init->argc != 2 || !init->argv || !init->argv[0] ||
        strcmp(init->argv[0], "--config") || !init->argv[1] || !init->argv[1][0])
        return fail(EINVAL);
    if (config) return fail(EALREADY);
    config = strdup(init->argv[1]);
    if (!config) return fail(errno);
    mux_backend = MUX_BACKEND_CALADAN;
    return 0;
}
static int runtime_membership_init(void)
{
    runtime_member = true;
    return 0;
}
int mux_caladan_run(void (*main_fn)(void *), void *arg)
{
    if (!config || !main_fn) return fail(EINVAL);
    if (run_started) return fail(EALREADY);
    /* The packaged runtime rejects any existing hooks with -EBUSY. Never
     * overwrite an application's hook: GS must only be read on our kthreads. */
    int ret = runtime_set_initializers(NULL, runtime_membership_init, NULL);
    if (ret) return result(ret);
    run_started = true;
    ret = runtime_init(config, main_fn, arg);
    return ret ? result(ret) : fail(EIO); /* Native success never returns. */
}
int mux_thread_init(struct caladan_thread_initializer *init)
{
    if (!init || init->index > INT_MAX) return -EINVAL;
    if (!mux_caladan_in_runtime()) return -EPERM;
    /* The sole runtime task-local slot is reserved for this adapter. */
    if (get_uthread_specific()) return -EBUSY;
    int error;
    struct worker_context *w = worker_alloc(sizeof(*w), &error);
    if (!w) return -error;
    w->index = init->index;
    poll_init(&w->waiter);
    poll_trigger_init(&w->wake);
    poll_arm(&w->waiter, &w->wake, 0);
    set_uthread_specific((uintptr_t)w);
    return 0;
}
int mux_caladan_worker_fini(void)
{
    if (worker()) return -1;
    struct worker_context *w = context();
    while (w->handles)
        if (mux_close(w->handles->fd)) return -1;
    poll_disarm(&w->wake);
    set_uthread_specific(0);
    worker_free(w);
    return 0;
}
int mux_fini(void) { return fail(ENOTSUP); }
int mux_sync(void)
{
    if (worker()) return -1;
    thread_yield();
    return 0;
}
int mux_getcpu_index(void) { return worker() ? -1 : (int)context()->index; }
int mux_getcpu(void)
{
    if (worker()) return -1;
    preempt_disable();
    int cpu = sched_getcpu();
    int error = cpu < 0 ? errno : 0;
    preempt_enable();
    return cpu < 0 ? fail(error) : cpu;
}
int mux_setport_affinity(int cpu, int port)
{
    (void)cpu; (void)port;
    return fail(EOPNOTSUPP);
}
int mux_epoll_timeout(int timeout) { return timeout; }
int mux_listen_postprocess(int fd)
{
    struct handle *h = socket_handle(fd);
    return !h ? -1 : h->q ? 0 : fail(EINVAL);
}
int mux_listen_epoll_postprocess(int fd, int epfd, struct caladan_thread_initializer *init)
{
    (void)init;
    struct handle *e = lookup(epfd);
    if (!e) return -1;
    if (!e->epoll) return fail(EINVAL);
    return mux_listen_postprocess(fd);
}
int mux_socket(int domain, int type, int protocol)
{
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    struct handle *h = allocate(false);
    return h ? h->fd : -1;
}
int mux_close(int fd)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    callbacks(h, false);
    /* Native close may park: never disable preemption around it. Removing
     * callbacks synchronizes with any callback still holding the TCP lock. */
    if (h->c) tcp_close(h->c);
    if (h->q) tcp_qclose(h->q);
    if (h->token) tcp_release_port(h->token);
    for (struct handle *e = context()->handles; e; e = e->next) {
        struct registration **p = &e->regs;
        while (*p) {
            struct registration *r = *p;
            if (e == h || r->socket == h) { *p = r->next; worker_free(r); }
            else p = &r->next;
        }
    }
    struct handle **p = &context()->handles;
    while (*p != h) p = &(*p)->next;
    *p = h->next;
    bool green = registry_enter();
    struct handle **g = &registry;
    while (*g != h) g = &(*g)->global_next;
    *g = h->global_next;
    registry_leave(green);
    preempt_disable();
    if (h->native_ep >= 0) syscall(SYS_close, h->native_ep);
    int ret = close(h->fd);
    int error = ret < 0 ? errno : 0;
    preempt_enable();
    worker_free(h);
    return ret < 0 ? fail(error) : ret;
}
static int address_in(const struct sockaddr *addr, socklen_t len, struct netaddr *out)
{
    if (!addr) return fail(EFAULT);
    if (len != sizeof(struct sockaddr_in)) return fail(EINVAL);
    struct sockaddr_in in;
    memcpy(&in, addr, sizeof(in));
    if (in.sin_family != AF_INET) return fail(EAFNOSUPPORT);
    out->ip = ntohl(in.sin_addr.s_addr);
    out->port = ntohs(in.sin_port);
    return 0;
}
static int address_out(struct netaddr a, struct sockaddr *addr, socklen_t *len)
{
    if (!addr || !len) return fail(EFAULT);
    struct sockaddr_in out = { .sin_family = AF_INET,
        .sin_port = htons(a.port), .sin_addr.s_addr = htonl(a.ip) };
    memcpy(addr, &out, *len < sizeof(out) ? *len : sizeof(out));
    *len = sizeof(out);
    return 0;
}
int mux_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    struct handle *h = socket_handle(fd);
    struct netaddr local;
    if (!h) return -1;
    if (h->token || h->c || h->q) return fail(EINVAL);
    if (address_in(addr, len, &local)) return -1;
    int ret = tcp_reserve_port(&local, h->reuseport, &h->token);
    if (ret) return result(ret);
    h->local = get_netaddr(h->token);
    return 0;
}
int mux_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    struct handle *h = socket_handle(fd);
    struct netaddr remote;
    if (!h) return -1;
    if (h->token) return fail(EOPNOTSUPP); /* Never pass bind tokens to dial. */
    if (h->q) return fail(EOPNOTSUPP);
    if (h->c) {
        int status = tcp_get_status(h->c);
        return status == -EINPROGRESS ? fail(EALREADY) :
               status ? result(status) : fail(EISCONN);
    }
    if (address_in(addr, len, &remote)) return -1;
    int ret = tcp_dial_nonblocking((struct netaddr){0}, remote, &h->c);
    if (ret == 0 || ret == -EINPROGRESS) {
        tcp_set_nonblocking(h->c, true);
        callbacks(h, true);
    }
    else h->c = NULL;
    return result(ret);
}
int mux_listen(int fd, int backlog)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (backlog <= 0) return fail(EINVAL);
    if (h->c || h->q) return fail(EOPNOTSUPP); /* No backlog update API. */
    int ret = __tcp_listen(h->local, backlog, &h->q, h->token);
    if (ret) return result(ret);
    h->token = NULL;
    tcpq_set_nonblocking(h->q, true);
    callbacks(h, true);
    return 0;
}
int mux_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (!h->q) return fail(EINVAL);
    if (addr && !len) return fail(EFAULT);
    /* Allocate before accepting: allocation failure cannot strand a TCP conn. */
    struct handle *c = allocate(false);
    if (!c) return -1;
    int ret = tcp_accept(h->q, &c->c);
    if (ret) { c->c = NULL; mux_close(c->fd); return result(ret); }
    tcp_set_nonblocking(c->c, true);
    callbacks(c, true);
    if (addr) address_out(tcp_remote_addr(c->c), addr, len);
    return c->fd;
}
int mux_shutdown(int fd, int how)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) return fail(EINVAL);
    return result(tcp_shutdown(h->c, how));
}
int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    return address_out(h->c ? tcp_local_addr(h->c) :
                       h->q ? tcpq_local_addr(h->q) : h->local, addr, len);
}
int mux_remote_getsockname(int core, int fd, struct sockaddr *addr, socklen_t *len)
{
    if (worker()) return -1;
    if (core != (int)context()->index) return fail(EOPNOTSUPP);
    return mux_getsockname(fd, addr, len);
}
int mux_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    int ret = tcp_get_status(h->c);
    if (ret) return result(ret == -EINPROGRESS ? -ENOTCONN : ret);
    return address_out(tcp_remote_addr(h->c), addr, len);
}
int mux_fcntl(int fd, int cmd, ...)
{
    if (!lookup(fd)) return -1;
    if (cmd == F_GETFL) return O_RDWR | O_NONBLOCK;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap;
    va_start(ap, cmd);
    int value = va_arg(ap, int);
    va_end(ap);
    if (cmd == F_SETFD) return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    if (!(value & O_NONBLOCK) || (value & ~(O_NONBLOCK | O_RDWR))) return fail(EOPNOTSUPP);
    return 0;
}
int mux_getsockopt(int fd, int level, int option, void *value, socklen_t *len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (level != SOL_SOCKET) return fail(ENOPROTOOPT);
    if (!value || !len) return fail(EFAULT);
    if (*len < sizeof(int)) return fail(EINVAL);
    int v;
    switch (option) {
    case SO_ERROR: v = h->c ? -tcp_get_status(h->c) : 0; break;
    case SO_TYPE: v = SOCK_STREAM; break;
    case SO_DOMAIN: v = AF_INET; break;
    case SO_PROTOCOL: v = IPPROTO_TCP; break;
    case SO_ACCEPTCONN: v = !!h->q; break;
    case SO_REUSEPORT: v = h->reuseport; break;
    default: return fail(ENOPROTOOPT);
    }
    memcpy(value, &v, sizeof(v));
    *len = sizeof(v);
    return 0;
}
int mux_setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (level != SOL_SOCKET || option != SO_REUSEPORT) return fail(ENOPROTOOPT);
    if (!value) return fail(EFAULT);
    if (len != sizeof(int)) return fail(EINVAL);
    if (h->token || h->c || h->q) return fail(EOPNOTSUPP);
    int v;
    memcpy(&v, value, sizeof(v));
    h->reuseport = !!v;
    return 0;
}
int mux_socket_process_error(int fd)
{
    struct handle *h = connection(fd);
    return h ? result(tcp_get_status(h->c)) : -1;
}

static ssize_t vector_io(int fd, const struct iovec *iov, size_t count, int flags, bool write)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    int allowed = MSG_DONTWAIT | (write ? MSG_NOSIGNAL : MSG_PEEK);
    if (flags & ~allowed) return fail(EOPNOTSUPP);
    if (count > IOV_MAX) return fail(EINVAL);
    if (count && !iov) return fail(EFAULT);
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        if (iov[i].iov_len && !iov[i].iov_base) return fail(EFAULT);
        if (iov[i].iov_len > (size_t)SSIZE_MAX - total) return fail(EINVAL);
        total += iov[i].iov_len;
    }
    if (!total) return 0; /* Also avoids Caladan's empty-writev undefined ret. */
    return result(write ? tcp_writev2(h->c, iov, (int)count, true) :
                  tcp_readv2(h->c, iov, (int)count, !!(flags & MSG_PEEK), true));
}
ssize_t mux_readv(int fd, const struct iovec *iov, int count)
{ return vector_io(fd, iov, (size_t)count, 0, false); }
ssize_t mux_writev(int fd, const struct iovec *iov, int count)
{ return vector_io(fd, iov, (size_t)count, 0, true); }
ssize_t mux_recv(int fd, void *buf, size_t len, int flags)
{
    struct iovec iov = {buf, len};
    return vector_io(fd, &iov, 1, flags, false);
}
ssize_t mux_send(int fd, const void *buf, size_t len, int flags)
{
    struct iovec iov = {(void *)buf, len};
    return vector_io(fd, &iov, 1, flags, true);
}
ssize_t mux_read(int fd, void *buf, size_t len) { return mux_recv(fd, buf, len, 0); }
ssize_t mux_write(int fd, const void *buf, size_t len) { return mux_send(fd, buf, len, 0); }
ssize_t mux_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (addr && !addrlen) return fail(EFAULT);
    ssize_t ret = mux_recv(fd, buf, len, flags);
    if (ret >= 0 && addr) address_out(tcp_remote_addr(h->c), addr, addrlen);
    return ret;
}
ssize_t mux_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t addrlen)
{
    if (!connection(fd)) return -1;
    if (addr || addrlen) return fail(EOPNOTSUPP);
    return mux_send(fd, buf, len, flags);
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (!msg) return fail(EFAULT);
    if (msg->msg_controllen) return fail(EOPNOTSUPP);
    ssize_t ret = vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, false);
    if (ret >= 0) {
        if (msg->msg_name) address_out(tcp_remote_addr(h->c), msg->msg_name, &msg->msg_namelen);
        else msg->msg_namelen = 0;
        msg->msg_flags = 0;
        msg->msg_controllen = 0;
    }
    return ret;
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!connection(fd)) return -1;
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen || msg->msg_controllen) return fail(EOPNOTSUPP);
    return vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, true);
}
int mux_epoll_create1(int flags)
{
    if (flags & ~EPOLL_CLOEXEC) return fail(EINVAL);
    struct handle *h = allocate(true);
    return h ? h->fd : -1;
}
int mux_epoll_create(int size) { return size > 0 ? mux_epoll_create1(0) : fail(EINVAL); }
int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    struct handle *e = lookup(epfd), *h = socket_handle(fd);
    if (!e || !h) return -1;
    if (!e->epoll) return fail(EINVAL);
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) return fail(EINVAL);
    if (op != EPOLL_CTL_DEL) {
        if (!event) return fail(EFAULT);
        if (event->events & ~(EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP))
            return fail(EOPNOTSUPP);
    }
    struct registration **p = &e->regs;
    while (*p && (*p)->socket != h) p = &(*p)->next;
    if (op == EPOLL_CTL_ADD) {
        if (*p) return fail(EEXIST);
        *p = worker_alloc(sizeof(**p), NULL);
        if (!*p) return -1;
        (*p)->socket = h;
    } else if (!*p) return fail(ENOENT);
    if (op == EPOLL_CTL_DEL) {
        struct registration *r = *p;
        *p = r->next;
        worker_free(r);
    } else (*p)->event = *event;
    return 0;
}
int mux_epoll_ctl_native(int epfd, int op, int fd, struct epoll_event *event)
{
    struct handle *e = lookup(epfd);
    if (!e) return -1;
    if (!e->epoll) return fail(EINVAL);
    int kind = mux_fd_kind(fd);
    if (kind) return fail(kind < 0 ? -kind : EINVAL);
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL)
        return fail(EINVAL);
    if (op != EPOLL_CTL_DEL) {
        if (!event) return fail(EFAULT);
        if (event->events & ~(EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP))
            return fail(EOPNOTSUPP);
    }
    struct registration **p = &e->regs;
    while (*p && ((*p)->socket || (*p)->native_fd != fd)) p = &(*p)->next;
    struct registration *fresh = NULL;
    if (op == EPOLL_CTL_ADD && !*p) {
        fresh = worker_alloc(sizeof(*fresh), NULL);
        if (!fresh) return -1;
        fresh->native_fd = fd;
    }
    preempt_disable();
    int ret = syscall(SYS_fcntl, fd, F_GETFD);
    if (ret >= 0) {
        if (e->native_ep < 0) e->native_ep = syscall(SYS_epoll_create1, EPOLL_CLOEXEC);
        ret = e->native_ep < 0 ? -1 : syscall(SYS_epoll_ctl, e->native_ep, op, fd, event);
    }
    int error = ret < 0 ? errno : 0;
    preempt_enable();
    if (ret < 0) { worker_free(fresh); return fail(error); }
    if (fresh) { *p = fresh; ++e->native_count; }
    if (op == EPOLL_CTL_DEL && *p) {
        struct registration *r = *p;
        *p = r->next;
        worker_free(r);
        --e->native_count;
    }
    return 0;
}
static int native_ready(struct handle *e, struct epoll_event *events, int count)
{
    if (e->native_ep < 0 || !count) return 0;
    preempt_disable();
    int n = syscall(SYS_epoll_wait, e->native_ep, events, count, 0);
    int error = n < 0 ? errno : 0;
    preempt_enable();
    return n < 0 ? fail(error) : n;
}
static void timeout_wake(unsigned long arg)
{
    struct worker_context *w = (void *)arg;
    poll_trigger(&w->waiter, &w->wake);
}
int mux_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{
    struct handle *e = lookup(epfd);
    if (!e) return -1;
    if (!e->epoll || maxevents <= 0 || timeout < -1 || maxevents > INT_MAX / (int)sizeof(*events))
        return fail(EINVAL);
    if (!events) return fail(EFAULT);
    struct worker_context *w = context();
    struct timer_entry timer;
    uint64_t deadline = 0;
    /* Even an always-ready worker must let runtime networking make progress. */
    thread_yield();
    if (timeout > 0) deadline = microtime() + (uint64_t)timeout * 1000;
    for (;;) {
        e->native_first = !e->native_first;
        int n = e->native_first ? native_ready(e, events, maxevents) : 0;
        if (n < 0) return -1;
        struct registration *r = e->regs, *last = NULL;
        while (r && n < maxevents) {
            if (!r->socket) { last = r; r = r->next; continue; }
            unsigned int mask = atomic_load_explicit(&r->socket->ready, memory_order_acquire);
            /* Installation reports RDHUP but not IN on an already empty EOF.
             * Preserve readable EOF even after TCP clears POLLIN while draining. */
            if (mask & POLLRDHUP) mask |= POLLIN;
            if (r->socket->c && (mask & (POLLOUT | POLLHUP))) {
                int status = tcp_get_status(r->socket->c);
                if (status && status != -EINPROGRESS) mask |= POLLERR;
            }
            mask &= r->event.events | EPOLLERR | EPOLLHUP;
            if (mask) { events[n] = r->event; events[n++].events = mask; }
            last = r;
            r = r->next;
        }
        /* Rotate past the scanned prefix, including unready entries. */
        if (r && last) {
            struct registration *tail = r;
            while (tail->next) tail = tail->next;
            tail->next = e->regs;
            e->regs = r;
            last->next = NULL;
        }
        if (!e->native_first && n < maxevents) {
            int extra = native_ready(e, events + n, maxevents - n);
            if (extra < 0) return -1;
            n += extra;
        }
        if (n || timeout == 0 || (timeout > 0 && microtime() >= deadline)) {
            return n;
        }
        /* Armed for the worker's entire lifetime: events between the snapshot
         * and this wait remain queued. No TCP call holds the waiter lock. */
        bool timed = timeout > 0 || e->native_count;
        if (timed) {
            uint64_t next = deadline;
            uint64_t tick = microtime() + 1000;
            if (e->native_count && (timeout < 0 || tick < next)) next = tick;
            timer_init(&timer, timeout_wake, (unsigned long)w);
            timer_start(&timer, next);
        }
        poll_wait(&w->waiter);
        if (timed) timer_cancel(&timer); /* joins expiry races */
    }
}
#endif
