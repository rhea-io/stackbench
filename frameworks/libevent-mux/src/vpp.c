#define _GNU_SOURCE
#include "native.h"
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <string.h>
#include <sys/uio.h>

static int fail(int error) { errno = error; return -1; }
int lem_errno(void) { return errno; }
int lem_vpp_owner(int fd)
{
    int worker = vppcom_worker_index();
    if (worker < 0) return fail(EPERM);
    if (fd < 0) return fail(EBADF);
    /* Native VCL only ASSERTs this and otherwise aliases another worker's slot. */
    if ((unsigned)fd >> 24 != (unsigned)worker) return fail(EXDEV);
    return 0;
}
static int attr(int fd, int op, void *value, uint32_t *len)
{
    return lem_vpp_owner(fd) ? -1 :
        lem_vpp_result(vppcom_session_attr(fd, op, value, len));
}
static int integer(int fd, int op)
{
    int value;
    uint32_t len = sizeof(value);
    return attr(fd, op, &value, &len) < 0 ? -1 : value;
}
static int tcp_socket(int fd)
{
    int protocol = integer(fd, VPPCOM_ATTR_GET_PROTOCOL);
    if (protocol < 0) return -1;
    /* Epoll pseudo-sessions also report TCP. Connection errors are not bad fds. */
    if (protocol != VPPCOM_PROTO_TCP || vppcom_session_get_error(fd) == VPPCOM_EBADFD)
        return fail(EOPNOTSUPP);
    return 0;
}
int lem_socket(int domain, int type, int protocol)
{
    if (vppcom_worker_index() < 0) return fail(EPERM);
    if (domain != AF_INET && domain != AF_INET6) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    return lem_vpp_result(vppcom_session_create(VPPCOM_PROTO_TCP, !!(type & SOCK_NONBLOCK)));
}
int lem_close(int fd)
{ return lem_vpp_owner(fd) ? -1 : lem_vpp_result(vppcom_session_close(fd)); }
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    vppcom_endpt_t ep = {0};
    struct sockaddr_storage storage;
    if (lem_vpp_owner(fd)) return -1;
    if (!addr) return fail(EFAULT);
    if (len < sizeof(sa_family_t)) return fail(EINVAL);
    if (addr->sa_family == AF_INET) {
        if (len < sizeof(struct sockaddr_in)) return fail(EINVAL);
        memcpy(&storage, addr, sizeof(struct sockaddr_in));
        struct sockaddr_in *in = (void *)&storage;
        ep.is_ip4 = 1; ep.ip = (void *)&in->sin_addr; ep.port = in->sin_port;
    } else if (addr->sa_family == AF_INET6) {
        if (len < sizeof(struct sockaddr_in6)) return fail(EINVAL);
        memcpy(&storage, addr, sizeof(struct sockaddr_in6));
        struct sockaddr_in6 *in = (void *)&storage;
        if (in->sin6_scope_id || in->sin6_flowinfo) return fail(EOPNOTSUPP);
        ep.ip = (void *)&in->sin6_addr; ep.port = in->sin6_port;
    } else return fail(EAFNOSUPPORT);
    return lem_vpp_result(vppcom_session_bind(fd, &ep));
}
int lem_listen(int fd, int backlog)
{
    if (lem_vpp_owner(fd)) return -1;
    if (backlog < 0) return fail(EINVAL);
    return lem_vpp_result(vppcom_session_listen(fd, backlog));
}
static void address(const vppcom_endpt_t *ep, struct sockaddr *addr, socklen_t *len)
{
    struct sockaddr_storage storage = {0};
    socklen_t size;
    if (ep->is_ip4) {
        struct sockaddr_in *in = (void *)&storage;
        in->sin_family = AF_INET; in->sin_port = ep->port;
        memcpy(&in->sin_addr, ep->ip, sizeof(in->sin_addr));
        size = sizeof(*in);
    } else {
        struct sockaddr_in6 *in = (void *)&storage;
        in->sin6_family = AF_INET6; in->sin6_port = ep->port;
        memcpy(&in->sin6_addr, ep->ip, sizeof(in->sin6_addr));
        size = sizeof(*in);
    }
    memcpy(addr, &storage, *len < size ? *len : size);
    *len = size;
}
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    unsigned char ip[16];
    vppcom_endpt_t ep = {.ip = ip};
    if (lem_vpp_owner(fd)) return -1;
    if (addr && !len) return fail(EFAULT);
    int rc = lem_vpp_result(vppcom_session_accept(fd, addr ? &ep : NULL, 0));
    if (rc >= 0 && addr) address(&ep, addr, len);
    return rc;
}
static int getname(int fd, struct sockaddr *addr, socklen_t *len, int op)
{
    unsigned char ip[16];
    vppcom_endpt_t ep = {.ip = ip};
    uint32_t size = sizeof(ep);
    if (!addr || !len) return fail(EFAULT);
    if (attr(fd, op, &ep, &size) < 0) return -1;
    address(&ep, addr, len);
    return 0;
}
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{ return getname(fd, addr, len, VPPCOM_ATTR_GET_LCL_ADDR); }
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{ return getname(fd, addr, len, VPPCOM_ATTR_GET_PEER_ADDR); }
int lem_fcntl(int fd, int cmd, ...)
{
    int flags = integer(fd, VPPCOM_ATTR_GET_FLAGS);
    if (flags < 0) return -1;
    if (cmd == F_GETFL) return flags;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap;
    va_start(ap, cmd);
    flags = va_arg(ap, int);
    va_end(ap);
    if (cmd == F_SETFD) return flags == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    if (flags & ~(O_NONBLOCK | O_ACCMODE)) return fail(EOPNOTSUPP);
    uint32_t len = sizeof(flags);
    return attr(fd, VPPCOM_ATTR_SET_FLAGS, &flags, &len);
}
int lem_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
    if (!value || !len) return fail(EFAULT);
    if (level == SOL_SOCKET && name == SO_LINGER) {
        if (*len < sizeof(struct linger)) return fail(EINVAL);
        if (tcp_socket(fd)) return -1;
        struct linger linger = {0};
        memcpy(value, &linger, sizeof(linger));
        *len = sizeof(linger);
        return 0;
    }
    int result;
    if (level == SOL_SOCKET && name == SO_REUSEPORT) {
        if (tcp_socket(fd)) return -1;
        result = 1;
    } else {
        int protocol = integer(fd, VPPCOM_ATTR_GET_PROTOCOL);
        if (protocol < 0) return -1;
        if (level == IPPROTO_TCP && name == TCP_NODELAY && protocol == VPPCOM_PROTO_TCP)
            result = 1; /* Native TCP sends sub-MSS data; Nagle is not implemented. */
        else if (level == SOL_SOCKET && name == SO_TYPE) result = SOCK_STREAM;
        else if (level == SOL_SOCKET && name == SO_ACCEPTCONN) {
            result = integer(fd, VPPCOM_ATTR_GET_LISTEN);
            if (result < 0) return -1;
        } else return fail(ENOPROTOOPT);
    }
    socklen_t size = sizeof(result);
    memcpy(value, &result, *len < size ? *len : size);
    *len = size;
    return 0;
}
int lem_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
    if (!value) return fail(EFAULT);
    if (level == SOL_SOCKET && name == SO_REUSEPORT) {
        int enabled;
        if (len < sizeof(enabled)) return fail(EINVAL);
        /* Validate a native TCP socket, including excluding epoll sessions. */
        if (tcp_socket(fd)) return -1;
        memcpy(&enabled, value, sizeof(enabled));
        /* Listener sharing is intrinsic between workers of the same VPP
         * application, not Linux independent-process SO_REUSEPORT semantics. */
        return enabled ? 0 : fail(EOPNOTSUPP);
    }
    if (level == SOL_SOCKET && name == SO_LINGER) {
        if (len < sizeof(struct linger)) return fail(EINVAL);
        struct linger linger;
        memcpy(&linger, value, sizeof(linger));
        if (linger.l_onoff) return fail(EOPNOTSUPP);
        return tcp_socket(fd);
    }
    int protocol = integer(fd, VPPCOM_ATTR_GET_PROTOCOL);
    if (protocol < 0) return -1;
    if (level == IPPROTO_TCP && name == TCP_NODELAY && protocol == VPPCOM_PROTO_TCP) {
        int enabled;
        if (len < sizeof(enabled)) return fail(EINVAL);
        memcpy(&enabled, value, sizeof(enabled));
        return enabled == 1 ? 0 : fail(EOPNOTSUPP);
    }
    /* VCL's reuse/buffer/error/keepalive attributes are placeholders, not
     * Linux socket semantics. */
    return fail(ENOPROTOOPT);
}
static int buffer(int fd, const void *buf, size_t len)
{
    if (lem_vpp_owner(fd)) return -1;
    if (!buf && len) return fail(EFAULT);
    if (len > INT_MAX) return fail(EMSGSIZE);
    return 0;
}
ssize_t lem_read(int fd, void *buf, size_t len)
{ return buffer(fd, buf, len) ? -1 : lem_vpp_result(vppcom_session_read(fd, buf, len)); }
ssize_t lem_write(int fd, const void *buf, size_t len)
{ return buffer(fd, buf, len) ? -1 : lem_vpp_result(vppcom_session_write(fd, (void *)buf, len)); }
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen)
{
    if (buffer(fd, buf, len)) return -1;
    if (flags & ~(MSG_PEEK | MSG_DONTWAIT)) return fail(EOPNOTSUPP);
    if (addr && !addrlen) return fail(EFAULT);
    unsigned char ip[16];
    vppcom_endpt_t ep = {.ip = ip};
    /* VPP v26.10's vppcom_session_recvfrom rejects MSG_DONTWAIT with
     * EAFNOSUPPORT and ignores it with MSG_PEEK. Emulate per-call MSG_DONTWAIT
     * via the session's nonblocking flag. */
    int mode = O_NONBLOCK;
    if (flags & MSG_DONTWAIT) {
        mode = integer(fd, VPPCOM_ATTR_GET_FLAGS);
        if (mode < 0) return -1;
        if (!(mode & O_NONBLOCK)) {
            int nonblock = mode | O_NONBLOCK;
            uint32_t size = sizeof(nonblock);
            if (attr(fd, VPPCOM_ATTR_SET_FLAGS, &nonblock, &size) < 0) return -1;
        }
    }
    int rv = vppcom_session_recvfrom(fd, buf, len, flags & ~MSG_DONTWAIT, addr ? &ep : NULL);
    if ((flags & MSG_DONTWAIT) && !(mode & O_NONBLOCK)) {
        uint32_t size = sizeof(mode);
        vppcom_session_attr(fd, VPPCOM_ATTR_SET_FLAGS, &mode, &size);
    }
    int rc = lem_vpp_result(rv);
    if (rc > 0 && addr) address(&ep, addr, addrlen);
    return rc;
}
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (lem_vpp_owner(fd)) return -1;
    if (!msg || (msg->msg_iovlen && !msg->msg_iov)) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen || msg->msg_controllen ||
        (flags & ~(MSG_NOSIGNAL | MSG_DONTWAIT))) return fail(EOPNOTSUPP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EMSGSIZE);
    /* Keep the first nonempty part for scalar progress on FIFO refusal. */
    const struct iovec *first = NULL;
    size_t total = 0;
    for (size_t i = 0; i < msg->msg_iovlen; ++i) {
        const struct iovec *iov = &msg->msg_iov[i];
        if (!iov->iov_base && iov->iov_len) return fail(EFAULT);
        if (iov->iov_len > INT_MAX - total) return fail(EMSGSIZE);
        total += iov->iov_len;
        if (!first && iov->iov_len) first = iov;
    }
    int gather = first && total > first->iov_len;
    if ((flags & MSG_DONTWAIT) || gather) {
        int mode = integer(fd, VPPCOM_ATTR_GET_FLAGS);
        if (mode < 0) return -1;
        if (!(mode & O_NONBLOCK)) {
            if (flags & MSG_DONTWAIT) return fail(EOPNOTSUPP);
            /* A blocking vector larger than the FIFO would wait forever. */
        } else if (gather) {
            vppcom_data_segment_t segments[msg->msg_iovlen];
            unsigned n = 0;
            for (size_t i = 0; i < msg->msg_iovlen; ++i) {
                const struct iovec *iov = &msg->msg_iov[i];
                if (iov->iov_len)
                    segments[n++] = (vppcom_data_segment_t){iov->iov_base, iov->iov_len};
            }
            int rc = vppcom_session_write_segments(fd, segments, n);
            if (rc != VPPCOM_EAGAIN && rc != VPPCOM_EWOULDBLOCK) return lem_vpp_result(rc);
        }
    }
    return lem_vpp_result(vppcom_session_write(fd, first ? first->iov_base : NULL,
                                               first ? first->iov_len : 0));
}
int lem_listen_postprocess(int fd) { return lem_vpp_owner(fd); }
int lem_socket_release(int fd, struct lem_socket_transfer **out)
{
    (void)fd;
    if (!out) return fail(EFAULT);
    *out = NULL;
    return fail(EOPNOTSUPP);
}
int lem_socket_acquire(struct lem_socket_transfer *token)
{ (void)token; return fail(EOPNOTSUPP); }
int lem_socket_discard(struct lem_socket_transfer *token)
{ (void)token; return fail(EOPNOTSUPP); }
