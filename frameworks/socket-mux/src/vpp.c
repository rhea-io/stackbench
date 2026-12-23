#if defined(USE_VPP)
#include "socket_mux.h"
#ifdef MUX_LATENCY_TRACE
#include "mux_trace.h"
#endif
#include <vcl/vppcom.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/uio.h>

static atomic_int initialized;
static atomic_uint workers;
static pthread_t controller;
static _Thread_local int worker_index = -1;
static _Thread_local int registered;
#ifdef MUX_LATENCY_TRACE
static _Thread_local struct mux_trace_worker *mux_trace_tls;
static _Thread_local int mux_trace_suppress;
#endif

static int fail(int error) { errno = error; return -1; }
static int result(int rv) { return rv < 0 ? fail(-rv) : rv; }
static int ready(void)
{
    if (!atomic_load(&initialized) || vppcom_worker_index() < 0) return fail(EPERM);
    /* VCL's int return value cannot distinguish these handles from errors. */
    if (vppcom_worker_index() >= 128) return fail(EOVERFLOW);
    return 0;
}
static int owner(int fd)
{
    if (ready()) return -1;
    if (fd < 0) return fail(EBADF);
    if (vppcom_session_worker((uint32_t)fd) != vppcom_worker_index()) return fail(EXDEV);
    return 0;
}
static int attr(int fd, unsigned op, void *value, uint32_t size)
{
    if (owner(fd)) return -1;
    return result(vppcom_session_attr(fd, op, value, &size));
}

int mux_init(struct mux_initializer *init)
{
    if (!init || !init->program || init->argc < 0) return fail(EINVAL);
    if (init->argc) return fail(EOPNOTSUPP);
    if (atomic_load(&initialized)) return fail(EALREADY);
    int rv = result(vppcom_app_create(init->program));
    if (rv) return rv;
    controller = pthread_self();
    atomic_store(&initialized, 1);
    mux_backend = MUX_BACKEND_VPP;
    return 0;
}
int mux_fini(void)
{
    if (!atomic_load(&initialized)) return 0;
    if (!pthread_equal(controller, pthread_self())) return fail(EPERM);
    if (atomic_load(&workers)) return fail(EBUSY);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_worker_fini(mux_trace_tls);
        mux_trace_tls = NULL;
        errno = saved_errno;
    }
    mux_trace_suppress = 0;
#endif
    /* VCL resets its worker pool; its registered atexit handler then no-ops. */
    vppcom_app_destroy();
    atomic_store(&initialized, 0);
    worker_index = -1;
    return 0;
}
int mux_thread_init(BACKEND_THREAD_INITIALIZER *init)
{
    if (!init || init->index < 0) return fail(EINVAL);
    if (!atomic_load(&initialized)) return fail(EPERM);
    if (worker_index >= 0) return worker_index == init->index ? 0 : fail(EBUSY);
    /* app_create already registered worker 0 on the controller pthread. */
    if (vppcom_worker_index() < 0) {
        int rv = vppcom_worker_register();
        if (rv < 0) {
            /* Registration can fail after VCL allocated the TLS worker. */
            if (vppcom_worker_index() >= 0) vppcom_worker_unregister();
            return result(rv);
        }
        registered = 1;
    }
    if (ready()) {
        if (registered) vppcom_worker_unregister();
        registered = 0;
        return -1;
    }
    worker_index = init->index;
    atomic_fetch_add(&workers, 1);
#ifdef MUX_LATENCY_TRACE
    int saved_errno = errno;
    mux_trace_tls = mux_trace_worker_init((uint32_t)init->index, "vpp");
    errno = saved_errno;
#endif
    return 0;
}
int mux_vpp_worker_fini(void)
{
    if (worker_index < 0) return 0;
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_worker_fini(mux_trace_tls);
        mux_trace_tls = NULL;
        errno = saved_errno;
    }
    mux_trace_suppress = 0;
#endif
    /* TLS, not stack_worker_local: executor frees locals before this hook.
     * Native unregister releases resources; it does not confirm TCP drain. */
    if (registered) vppcom_worker_unregister();
    registered = 0;
    worker_index = -1;
    atomic_fetch_sub(&workers, 1);
    return 0;
}
int mux_getcpu_index(void) { return worker_index; }
int mux_getcpu(void) { return sched_getcpu(); }
int mux_setport_affinity(int cpu, int port) { (void)cpu; (void)port; return fail(EOPNOTSUPP); }
int mux_sync(void) { return fail(EOPNOTSUPP); }
int mux_epoll_timeout(int timeout) { return timeout; }
int mux_listen_postprocess(int fd) { int flags; return attr(fd, VPPCOM_ATTR_GET_FLAGS, &flags, sizeof(flags)); }
int mux_listen_epoll_postprocess(int fd, int ep, BACKEND_THREAD_INITIALIZER *init)
{
    if (!init || init->index != worker_index) return fail(EINVAL);
    if (owner(ep)) return -1;
    return mux_listen_postprocess(fd);
}
int mux_socket_process_error(int fd)
{
    if (owner(fd)) return -1;
    return result(vppcom_session_get_error(fd));
}
int mux_socket(int domain, int type, int protocol)
{
    if (domain != AF_INET && domain != AF_INET6) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(ESOCKTNOSUPPORT);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    if (ready()) return -1;
    int fd = result(vppcom_session_create(VPPCOM_PROTO_TCP, !!(type & SOCK_NONBLOCK)));
    if (fd < 0) return -1;
    uint8_t ip[16] = {0};
    vppcom_endpt_t ep = {.is_ip4 = domain == AF_INET, .ip = ip};
    if (attr(fd, VPPCOM_ATTR_SET_LCL_ADDR, &ep, sizeof(ep))) {
        int error = errno;
        vppcom_session_close(fd);
        return fail(error);
    }
    return fd;
}
int mux_close(int fd)
{
    if (owner(fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    int rc = result(vppcom_session_close(fd));
    if (rc == 0 && mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_on_close(mux_trace_tls, fd);
        errno = saved_errno;
    }
    return rc;
#else
    return result(vppcom_session_close(fd));
#endif
}
int mux_shutdown(int fd, int how)
{
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) return fail(EINVAL);
    return owner(fd) ? -1 : result(vppcom_session_shutdown(fd, how));
}
static int endpoint(const struct sockaddr *addr, socklen_t len, vppcom_endpt_t *ep, uint8_t ip[16])
{
    if (!addr) return fail(EFAULT);
    if (len < sizeof(sa_family_t)) return fail(EINVAL);
    sa_family_t family;
    memcpy(&family, addr, sizeof(family));
    memset(ep, 0, sizeof(*ep));
    ep->ip = ip;
    if (family == AF_INET) {
        struct sockaddr_in a;
        if (len < sizeof(a)) return fail(EINVAL);
        memcpy(&a, addr, sizeof(a));
        ep->is_ip4 = 1; ep->port = a.sin_port;
        memcpy(ip, &a.sin_addr, 4);
    } else if (family == AF_INET6) {
        struct sockaddr_in6 a;
        if (len < sizeof(a)) return fail(EINVAL);
        memcpy(&a, addr, sizeof(a));
        if (a.sin6_scope_id || a.sin6_flowinfo) return fail(EOPNOTSUPP);
        ep->port = a.sin6_port;
        memcpy(ip, &a.sin6_addr, 16);
    } else return fail(EAFNOSUPPORT);
    return 0;
}
static void address(const vppcom_endpt_t *ep, struct sockaddr *addr, socklen_t *len)
{
    struct sockaddr_storage storage = {0};
    socklen_t size;
    if (ep->is_ip4) {
        struct sockaddr_in *a = (void *)&storage;
        a->sin_family = AF_INET; a->sin_port = ep->port;
        memcpy(&a->sin_addr, ep->ip, 4);
        size = sizeof(*a);
    } else {
        struct sockaddr_in6 *a = (void *)&storage;
        a->sin6_family = AF_INET6; a->sin6_port = ep->port;
        memcpy(&a->sin6_addr, ep->ip, 16);
        size = sizeof(*a);
    }
    memcpy(addr, &storage, *len < size ? *len : size);
    *len = size;
}
int mux_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    uint8_t ip[16]; vppcom_endpt_t ep;
    if (endpoint(addr, len, &ep, ip) || owner(fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    int rc = result(vppcom_session_bind(fd, &ep));
    if (rc == 0 && mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_on_bind(mux_trace_tls, fd, addr, len);
        errno = saved_errno;
    }
    return rc;
#else
    return result(vppcom_session_bind(fd, &ep));
#endif
}
int mux_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    uint8_t ip[16]; vppcom_endpt_t ep;
    if (endpoint(addr, len, &ep, ip) || owner(fd)) return -1;
    return result(vppcom_session_connect(fd, &ep));
}
int mux_listen(int fd, int backlog)
{
    return owner(fd) ? -1 : result(vppcom_session_listen(fd, backlog < 0 ? 0 : backlog));
}
int mux_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    if (addr && !len) return fail(EFAULT);
    if (owner(fd)) return -1;
    uint8_t ip[16]; vppcom_endpt_t ep = {.ip = ip};
    /* Accepted reactor sockets are nonblocking, like other userspace backends. */
#ifdef MUX_LATENCY_TRACE
    int want_peer = (addr != NULL) || (mux_trace_tls != NULL);
    if (want_peer) memset(ip, 0, sizeof(ip));
    int accepted = result(vppcom_session_accept(fd, want_peer ? &ep : NULL, O_NONBLOCK));
    if (accepted >= 0) {
        if (addr) address(&ep, addr, len);
        if (mux_trace_tls) {
            int saved_errno = errno;
            struct sockaddr_storage peer_ss = {0}, local_ss = {0};
            socklen_t peer_len = sizeof(peer_ss), local_len = sizeof(local_ss);
            address(&ep, (struct sockaddr *)&peer_ss, &peer_len);
            const struct sockaddr *local_p = NULL;
            uint8_t lip[16] = {0};
            vppcom_endpt_t lep = {.ip = lip};
            uint32_t lsize = sizeof(lep);
            if (vppcom_session_attr(accepted, VPPCOM_ATTR_GET_LCL_ADDR, &lep, &lsize) == 0) {
                address(&lep, (struct sockaddr *)&local_ss, &local_len);
                local_p = (const struct sockaddr *)&local_ss;
            }
            mux_trace_on_accept(mux_trace_tls, fd, accepted,
                                (const struct sockaddr *)&peer_ss, peer_len,
                                local_p, local_p ? local_len : 0);
            errno = saved_errno;
        }
    }
    return accepted;
#else
    int accepted = result(vppcom_session_accept(fd, addr ? &ep : NULL, O_NONBLOCK));
    if (accepted >= 0 && addr) address(&ep, addr, len);
    return accepted;
#endif
}
static int getname(int fd, struct sockaddr *addr, socklen_t *len, unsigned op)
{
    if (!addr || !len) return fail(EFAULT);
    uint8_t ip[16]; vppcom_endpt_t ep = {.ip = ip};
    if (attr(fd, op, &ep, sizeof(ep))) return -1;
    address(&ep, addr, len);
    return 0;
}
int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *len) { return getname(fd, addr, len, VPPCOM_ATTR_GET_LCL_ADDR); }
int mux_getpeername(int fd, struct sockaddr *addr, socklen_t *len) { return getname(fd, addr, len, VPPCOM_ATTR_GET_PEER_ADDR); }
int mux_remote_getsockname(int core, int fd, struct sockaddr *addr, socklen_t *len)
{
    if (core != worker_index) return fail(EXDEV);
    return mux_getsockname(fd, addr, len);
}
int mux_fcntl(int fd, int cmd, ...)
{
    int flags;
    if (attr(fd, VPPCOM_ATTR_GET_FLAGS, &flags, sizeof(flags))) return -1;
    if (cmd == F_GETFL) return flags;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap; va_start(ap, cmd); int value = va_arg(ap, int); va_end(ap);
    if (cmd == F_SETFD) return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    if (value & ~(O_NONBLOCK | O_ACCMODE)) return fail(EOPNOTSUPP);
    return attr(fd, VPPCOM_ATTR_SET_FLAGS, &value, sizeof(value));
}
static int tcp_socket(int fd)
{
    int protocol;
    if (attr(fd, VPPCOM_ATTR_GET_PROTOCOL, &protocol, sizeof(protocol))) return -1;
    /* Epoll pseudo-sessions also report TCP. Connection errors are not bad fds. */
    if (protocol != VPPCOM_PROTO_TCP || vppcom_session_get_error(fd) == VPPCOM_EBADFD)
        return fail(EOPNOTSUPP);
    return 0;
}
int mux_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
    if (!value) return fail(EFAULT);
    if (level == SOL_SOCKET && opt == SO_LINGER) {
        if (len < sizeof(struct linger)) return fail(EINVAL);
        struct linger linger;
        memcpy(&linger, value, sizeof(linger));
        if (linger.l_onoff) return fail(EOPNOTSUPP);
        return tcp_socket(fd);
    }
    if (len < sizeof(int)) return fail(EINVAL);
    int v; memcpy(&v, value, sizeof(v));
    int flags;
    if (attr(fd, VPPCOM_ATTR_GET_FLAGS, &flags, sizeof(flags))) return -1;
    /* Sharing belongs to the VPP application listener, not these VCL bits.
     * Only accept the intrinsic sharing/read-readiness settings. */
    if (level == SOL_SOCKET && ((opt == SO_REUSEADDR || opt == SO_REUSEPORT) ? v != 0 :
                               opt == SO_RCVLOWAT && v == 1)) return 0;
    if (level == IPPROTO_TCP && opt == TCP_NODELAY) {
        int protocol;
        if (attr(fd, VPPCOM_ATTR_GET_PROTOCOL, &protocol, sizeof(protocol))) return -1;
        if (protocol != VPPCOM_PROTO_TCP) return fail(ENOTSOCK);
        /* Native session TX sends sub-MSS data without waiting for an ACK;
         * VCL's NODELAY attribute is only a placeholder, not transport config. */
        return v == 1 ? 0 : fail(EOPNOTSUPP);
    }
    return fail(ENOPROTOOPT);
}
int mux_getsockopt(int fd, int level, int opt, void *value, socklen_t *len)
{
    if (!value || !len) return fail(EFAULT);
    if (level == SOL_SOCKET && opt == SO_LINGER) {
        if (*len < sizeof(struct linger)) return fail(EINVAL);
        if (tcp_socket(fd)) return -1;
        struct linger linger = {0};
        memcpy(value, &linger, sizeof(linger));
        *len = sizeof(linger);
        return 0;
    }
    if (*len < sizeof(int)) return fail(EINVAL);
    int v, rv;
    if (owner(fd)) return -1;
    if (level == IPPROTO_TCP && opt == TCP_NODELAY) {
        if (attr(fd, VPPCOM_ATTR_GET_PROTOCOL, &v, sizeof(v))) return -1;
        if (v != VPPCOM_PROTO_TCP) return fail(ENOTSOCK);
        v = 1;
        memcpy(value, &v, sizeof(v)); *len = sizeof(v);
        return 0;
    }
    if (level != SOL_SOCKET) return fail(ENOPROTOOPT);
    switch (opt) {
    case SO_ERROR:
        rv = vppcom_session_get_error(fd);
        if (rv == VPPCOM_EBADFD) return result(rv);
        v = rv < 0 ? -rv : rv;
        break;
    case SO_TYPE:
        if (attr(fd, VPPCOM_ATTR_GET_PROTOCOL, &v, sizeof(v))) return -1;
        if (v != VPPCOM_PROTO_TCP) return fail(ENOTSOCK);
        v = SOCK_STREAM; break;
    case SO_ACCEPTCONN:
        if (attr(fd, VPPCOM_ATTR_GET_LISTEN, &v, sizeof(v))) return -1;
        break;
    default: return fail(ENOPROTOOPT);
    }
    memcpy(value, &v, sizeof(v)); *len = sizeof(v);
    return 0;
}
static int io_check(int fd, const void *buf, size_t len, int flags, int allowed)
{
    if (len > INT_MAX) return fail(EINVAL); /* Native I/O returns int. */
    if (len && !buf) return fail(EFAULT);
    if (flags & ~allowed) return fail(EOPNOTSUPP);
    if (owner(fd)) return -1;
    if (flags & MSG_DONTWAIT) {
        int mode;
        if (attr(fd, VPPCOM_ATTR_GET_FLAGS, &mode, sizeof(mode))) return -1;
        if (!(mode & O_NONBLOCK)) return fail(EOPNOTSUPP);
    }
    return 0;
}
ssize_t mux_recv(int fd, void *buf, size_t len, int flags)
{
    if (io_check(fd, buf, len, flags & ~MSG_DONTWAIT, MSG_PEEK)) return -1;
    if (!len) return 0;
#ifdef MUX_LATENCY_TRACE
    int do_trace = mux_trace_tls && !mux_trace_suppress && !(flags & MSG_PEEK);
    uint64_t t_enter = do_trace ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(vppcom_session_recvfrom(fd, buf, len, flags, NULL));
    if (do_trace && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return result(vppcom_session_recvfrom(fd, buf, len, flags, NULL));
#endif
}
ssize_t mux_send(int fd, const void *buf, size_t len, int flags)
{
    if (io_check(fd, buf, len, flags, MSG_DONTWAIT | MSG_NOSIGNAL)) return -1;
    if (!len) return 0;
#ifdef MUX_LATENCY_TRACE
    int do_trace = mux_trace_tls && !mux_trace_suppress;
    uint64_t t_enter = do_trace ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(vppcom_session_write(fd, (void *)buf, len));
    if (do_trace && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return result(vppcom_session_write(fd, (void *)buf, len));
#endif
}
ssize_t mux_read(int fd, void *buf, size_t len) { return mux_recv(fd, buf, len, 0); }
ssize_t mux_write(int fd, const void *buf, size_t len) { return mux_send(fd, buf, len, 0); }
/* Queues all of a message of two or more parts with one native write and at
 * most one event to VPP, or none of it (0). VCL's segment write is all or
 * nothing: it would refuse a message above the free TX space, or wait for the
 * whole of it on a blocking socket, forever above FIFO capacity. Only VPP
 * frees TX space, so what fits now still fits in the write. */
static ssize_t write_whole(int fd, const struct iovec *iov, int count, size_t length)
{
    if (count < 2) return 0;
    vppcom_data_segment_t segments[count]; /* At most IOV_MAX. */
    uint32_t used = 0;
    /* VCL takes an empty first segment for an empty message. */
    for (int i = 0; i < count; ++i)
        if (iov[i].iov_len)
            segments[used++] = (vppcom_data_segment_t){iov[i].iov_base, iov[i].iov_len};
    if (used < 2) return 0;
    int space = vppcom_session_attr(fd, VPPCOM_ATTR_GET_NWRITE, NULL, NULL);
    if (space < 0 || (size_t)space < length) return 0;
    /* An error queued nothing; the caller's plain writes report it. */
    int rc = vppcom_session_write_segments(fd, segments, used);
    return rc > 0 ? rc : 0;
}
static ssize_t vector_io(int fd, const struct iovec *iov, int count, int flags, int writing)
{
    if (count < 0 || count > IOV_MAX) return fail(EINVAL);
    if (count && !iov) return fail(EFAULT);
    size_t length = 0;
    for (int i = 0; i < count; ++i) {
        if (iov[i].iov_len > INT_MAX - length) return fail(EINVAL);
        if (iov[i].iov_len && !iov[i].iov_base) return fail(EFAULT);
        length += iov[i].iov_len;
    }
    if (io_check(fd, iov, 0, writing ? flags : flags & ~MSG_DONTWAIT,
                 MSG_DONTWAIT | (writing ? MSG_NOSIGNAL : 0))) return -1;
#ifdef MUX_LATENCY_TRACE
    int do_trace = mux_trace_tls && !mux_trace_suppress && (writing || !(flags & MSG_PEEK));
    uint64_t t_enter = do_trace ? mux_trace_rdtsc() : 0;
    int prev_suppress = mux_trace_suppress;
    if (mux_trace_tls) mux_trace_suppress = 1;
#endif
    ssize_t total = writing ? write_whole(fd, iov, count, length) : 0;
    for (int i = 0; i < count && (size_t)total < length; ++i) {
        if (!iov[i].iov_len) continue;
        ssize_t n = writing ? mux_send(fd, iov[i].iov_base, iov[i].iov_len, flags) :
                              mux_recv(fd, iov[i].iov_base, iov[i].iov_len,
                                       flags | (total ? MSG_DONTWAIT : 0));
        if (n < 0) {
#ifdef MUX_LATENCY_TRACE
            mux_trace_suppress = prev_suppress;
            if (do_trace && total > 0) {
                int saved_errno = errno;
                if (writing) mux_trace_on_send(mux_trace_tls, fd, total, t_enter);
                else mux_trace_on_recv(mux_trace_tls, fd, total, t_enter);
                errno = saved_errno;
            }
#endif
            return total ? total : -1;
        }
        total += n;
        if ((size_t)n < iov[i].iov_len) break;
    }
#ifdef MUX_LATENCY_TRACE
    mux_trace_suppress = prev_suppress;
    if (do_trace && total > 0) {
        int saved_errno = errno;
        if (writing) mux_trace_on_send(mux_trace_tls, fd, total, t_enter);
        else mux_trace_on_recv(mux_trace_tls, fd, total, t_enter);
        errno = saved_errno;
    }
#endif
    return total;
}
ssize_t mux_readv(int fd, const struct iovec *iov, int count) { return vector_io(fd, iov, count, 0, 0); }
ssize_t mux_writev(int fd, const struct iovec *iov, int count) { return vector_io(fd, iov, count, 0, 1); }
ssize_t mux_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t addrlen)
{
    if (addr || addrlen) return fail(EOPNOTSUPP);
    return mux_send(fd, buf, len, flags);
}
ssize_t mux_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen)
{
    if (addr && !addrlen) return fail(EFAULT);
    if (addr && mux_getpeername(fd, addr, addrlen)) return -1;
    return mux_recv(fd, buf, len, flags);
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen || msg->msg_controllen) return fail(EOPNOTSUPP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EINVAL);
    return vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, 1);
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags)
{
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen || msg->msg_controllen) return fail(EOPNOTSUPP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EINVAL);
    ssize_t rv = vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, 0);
    if (rv >= 0) { msg->msg_flags = 0; msg->msg_controllen = 0; }
    return rv;
}
int mux_epoll_create1(int flags)
{
    if (flags & ~EPOLL_CLOEXEC) return fail(EINVAL);
    return ready() ? -1 : result(vppcom_epoll_create());
}
int mux_epoll_create(int size) { return size <= 0 ? fail(EINVAL) : mux_epoll_create1(0); }
int mux_epoll_ctl(int ep, int op, int fd, struct epoll_event *event)
{
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) return fail(EINVAL);
    if (op != EPOLL_CTL_DEL && !event) return fail(EFAULT);
    if (owner(ep) || owner(fd)) return -1;
    return result(vppcom_epoll_ctl(ep, op, fd, event));
}
int mux_epoll_wait(int ep, struct epoll_event *events, int maxevents, int timeout)
{
    if (maxevents <= 0 || maxevents > INT_MAX / (int)sizeof(*events)) return fail(EINVAL);
    if (!events) return fail(EFAULT);
    if (owner(ep)) return -1;
    /* Native timeout is milliseconds. Zero without use-mq-eventfd polls FIFOs;
     * no Linux descriptor or secondary poller is added by this adapter. */
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && timeout != 0) {
        int saved_errno = errno;
        mux_trace_idle_enter(mux_trace_tls);
        errno = saved_errno;
    }
#endif
    int n = result(vppcom_epoll_wait(ep, events, maxevents, timeout < 0 ? -1 : timeout));
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) {
        int saved_errno = errno;
        if (timeout != 0) {
            mux_trace_idle_exit(mux_trace_tls);
            if (n > 0) mux_trace_on_epoll_ret(mux_trace_tls, n);
        } else if (n >= 0) {
            mux_trace_on_epoll_poll_ret(mux_trace_tls, n);
        }
        errno = saved_errno;
    }
#endif
    /* VCL (stacks/vpp vppcom.c) reports per registered interest:
     * - Peer FIN while we can still send (half-closed, vppcom.c:3023-3028):
     *   EPOLLIN|EPOLLRDHUP, never HUP, nothing with OUT-only interest. The
     *   registration stays armed: TX dequeues still report EPOLLOUT, and an
     *   EPOLL_CTL_MOD adding EPOLLIN reports EOF again while RX is empty, for
     *   LT through the rescan below (vppcom.c:3208-3231, 3419-3437,
     *   3714-3725).
     * - Peer FIN after our SHUT_WR: RDHUP|HUP with RDHUP interest, else bare
     *   HUP, without EPOLLIN (vppcom.c:3438-3455). In FIN_WAIT_2 VPP notifies
     *   the FIN before its segment's RX event, which the disarm below drops
     *   (vppcom.c:3340), so the FIFO data gets no EPOLLIN of its own. A peer
     *   FIN that arrives before our FIN is ACKed (crossing ours, CLOSING, or
     *   while our data is still queued) is notified only once our FIN is
     *   ACKed, when the CLOSING timeout ends the connection without a reset,
     *   or when the connection ends otherwise (Reset below)
     *   (tcp_input.c:2258-2265, 2305-2319, 2430-2446; tcp.c:1349-1355).
     * - Reset: ERR|HUP, adding EPOLLIN/RDHUP per interest only with
     *   RD_SHUTDOWN, which a session reset before accept lacks
     *   (vppcom.c:1949-1950, 3478-3491). VPP notifies a reset only for a
     *   peer RST while ESTABLISHED (tcp_input.c:128-131) and for its own
     *   reset of a half-closed session whose FIN reached the retransmission
     *   limit unacknowledged before the peer's FIN arrived (tcp.c:1307-1311,
     *   1319-1322). After the peer's FIN, still unreported in FIN_WAIT_1
     *   (above), that FIN-limit reset notifies only the end of the peer's
     *   stream and keeps the transport until the app's close (tcp.c:450-461,
     *   1312-1318); a peer RST in a closing state and VPP's retransmission
     *   abort notify only a close (tcp_input.c:132-137,
     *   tcp_output.c:1365-1375). Each is reported as the peer's FIN above,
     *   or not at all once that was reported. VPP bounds the drain of data
     *   still queued, with or without the peer's FIN, only from the app's
     *   close (tcp.c:398-407, 418-438; tcp_input.c:2092-2100) and resets at
     *   that bound (tcp.c:1228-1256, 1280-1287, 1324-1341); a half-closed
     *   session the app holds only re-arms it while data is queued
     *   (tcp.c:1268-1274). So no drain-bound reset is reported to the app.
     *   Failed connect: OUT|HUP (3392-3397).
     * - EPOLL_CTL_ADD of a session that is already closing (accepted after
     *   the peer's FIN or reset, or added again after DEL) first checks
     *   EPOLLOUT interest with TX space and EPOLLIN interest with RX data:
     *   with EPOLLET it queues a TX or RX event for each that applies,
     *   without EPOLLET it only lists the session for the LT rescan
     *   (vppcom.c:3030-3039, 3130-3153). Only when neither applies does it
     *   queue the FIN or reset report above (vppcom.c:3154-3164); for a
     *   half-closed LT registration without EPOLLONESHOT that FIN report
     *   again only lists it (vppcom.c:3426-3432). A reset session's read and
     *   write readiness is ECONNRESET, never positive, even with RX data
     *   still in the FIFO (vcl_private.c:437-440, 514-517), so it always gets
     *   the reset report.
     * - LT rescan (vppcom.c:3700-3732), per interest: EPOLLIN while RX holds
     *   data, EPOLLOUT while TX has space; only if neither applies, a
     *   half-closed session's EOF per IN/RDHUP interest (without it, the
     *   session leaves the list still armed), else HUP|RDHUP for any other
     *   state past READY (fully closed, reset, UPDATED). A reset session's
     *   read and write readiness is ECONNRESET (vcl_private.c:437-440,
     *   514-517), and an UPDATED one (below) is unreadable (ENOTCONN) and
     *   not writable (vcl_private.c:510-513); the rescan reports both as
     *   HUP|RDHUP without EPOLLIN (vppcom.c:3703, 3709, 3726-3731).
     * Every HUP result disarms the registration (vppcom.c:3397, 3454, 3491,
     * 3739-3740). Those HUP paths are why EPOLLIN is still added to every
     * RDHUP or HUP result: after a FIN, callers drain FIFO data to EOF, as on
     * Linux, instead of treating HUP as the end (readable until VPP frees the
     * transport, below). Half-close results already carry EPOLLIN when it is
     * registered. Not Linux-equivalent; this loop cannot fix the rest:
     * - Only data.u64 reaches us, no interest mask, so EPOLLIN is added even
     *   without EPOLLIN interest, which Linux masks out; LT rescans also
     *   report RDHUP without RDHUP interest.
     * - A disarmed registration leaves the LT list (vppcom.c:3695-3698) and
     *   later RX/TX events are dropped (vppcom.c:3340, 3356); we cannot
     *   re-arm. An LT consumer gets one HUP report and stalls if it reads a
     *   bounded amount (EPOLL_CTL_MOD reports reads again only while the FIFO
     *   holds data, vppcom.c:3209-3213). Linux keeps reporting until drained.
     * - The LT rescan reports the EOF or HUP of a VPP_CLOSING session (not
     *   reset) only when nothing else is ready (vppcom.c:3700-3732):
     *   EPOLLIN without RDHUP or HUP while RX holds data, EPOLLOUT alone
     *   while writable with OUT interest. A reset session's HUP is reported
     *   at once. VCL still counts a session with our SHUT_WR plus the peer's
     *   FIN as open (VPP_CLOSING, vcl_private.h:599-610), so its TX space
     *   stays writable (vcl_private.c:487-501): listed with OUT interest and
     *   RX empty, it reports EPOLLOUT alone on every wait, never EOF, and HUP
     *   only once VPP frees the transport (UPDATED, below), never while the
     *   app holds a session the FIN limit ended after the peer's FIN (Reset
     *   above). A FIN arriving while the session is listed is left to that
     *   rescan (vppcom.c:3313-3319), so an LT consumer that keeps EPOLLOUT
     *   registered while writable sees no EOF readiness. Linux reports
     *   EPOLLIN|EPOLLRDHUP on every wait after the FIN, plus EPOLLHUP once
     *   both directions are closed.
     * - A reset while the session is listed is reported only by the rescan,
     *   as HUP|RDHUP without EPOLLERR: the MQ reset report, the only one that
     *   carries EPOLLERR, is skipped while listed (vppcom.c:3472). recv then
     *   fails with ECONNRESET. Linux reports EPOLLERR until the error is read.
     * - A peer FIN that arrives before our FIN is ACKed is reported only once
     *   our FIN is ACKed or the connection ends (Peer FIN after our SHUT_WR
     *   above). Linux reports EPOLLIN|EPOLLRDHUP|EPOLLHUP on its arrival.
     * - A peer RST in a closing state, VPP's retransmission abort and, after
     *   the peer's FIN, its FIN-limit reset read as the peer's FIN, then
     *   EOF (while VPP keeps the transport, below), or go unreported (Reset
     *   above), without EPOLLERR. SO_ERROR stays 0 after these as after any
     *   reset: VCL sets it only for a failed connect or bind
     *   (vppcom.c:422-429, 545-554, 4986-5008). Linux reports EPOLLERR and
     *   the error in SO_ERROR (ETIMEDOUT for the FIN limit and the
     *   retransmission abort) and fails a write with it, and a read once the
     *   queued data is read, unless the peer's FIN arrived: then reads return
     *   the data, then EOF.
     * - Reads of a reset session fail with ECONNRESET at once, even with RX
     *   data unread (vppcom.c:2117-2123); Linux returns queued data first,
     *   then the error, which for the FIN-limit reset is ETIMEDOUT where VCL
     *   has only ECONNRESET (vcl_private.h:633-637). An end reported as the
     *   peer's FIN (VPP_CLOSING) reads RX data, then EOF (vppcom.c:2143-2157),
     *   as on Linux, but only until VPP frees the transport of the session
     *   the app still holds. VCL then marks a closing session UPDATED
     *   (vppcom.c:852-861): reads fail with ENOTCONN, also with RX data
     *   unread, where Linux still returns data and then EOF or the error; a
     *   listed LT registration reports HUP|RDHUP, and EPOLL_CTL_ADD reports
     *   nothing, as UPDATED is not closing (vcl_private.h:612-617). Without
     *   the peer's FIN, VPP frees it after its cleanup delay (100 ms by
     *   default, tcp.c:342-351, 1808) following a reset, a peer RST in a
     *   closing state or the retransmission abort. After the peer's FIN, it
     *   frees it at the end of TIME_WAIT (entered on the peer's FIN in
     *   FIN_WAIT_2 or our FIN's ACK in CLOSING, tcp_input.c:2305-2319,
     *   2448-2456), or after the cleanup delay following the CLOSING timeout,
     *   our FIN's ACK in FIN_WAIT_1 (tcp_input.c:2258-2265), a peer RST or
     *   the retransmission abort. It keeps it until the app's close only in
     *   CLOSE_WAIT and after the FIN-limit end (tcp.c:450-461, 1228-1233,
     *   1312-1318), whose RX data stays readable, then EOF, as on Linux.
     * - EPOLL_CTL_ADD of an already half-closed or fully closed session with
     *   EPOLLOUT registered and TX space, or EPOLLIN registered and RX data,
     *   reports EPOLLOUT or EPOLLIN without RDHUP or HUP. With EPOLLET the
     *   queued TX/RX event replaces the FIN report (vppcom.c:3130-3164,
     *   3349-3361) and nothing reports the EOF afterwards, so with RX empty
     *   an ET consumer sees EPOLLOUT alone and never EOF or HUP readiness,
     *   and with RX data it finds EOF only by reading to recv() == 0. Without
     *   EPOLLET the session is only listed and the rescan rule above
     *   applies. Linux reports EPOLLIN|EPOLLOUT|EPOLLRDHUP on ADD, plus
     *   EPOLLHUP if both directions are closed.
     * - An MQ event reports only its own condition: the FIN report has no
     *   EPOLLOUT, full closes and resets never report EPOLLOUT, a failed
     *   connect has no EPOLLERR and a reset before accept no RDHUP. Linux
     *   reports the whole ready mask.
     * Fixing these needs per-descriptor adapter state or further VCL changes,
     * neither among the approved costs; the late FIN report also needs a VPP
     * TCP change. */
    for (int i = 0; i < n; ++i)
        if (events[i].events & (EPOLLRDHUP | EPOLLHUP)) events[i].events |= EPOLLIN;
    return n;
}
#endif
