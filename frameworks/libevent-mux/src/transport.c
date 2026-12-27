#define _GNU_SOURCE
#include "native.h"
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(USE_IX)
#define RAW(name, ...) ix_##name(__VA_ARGS__)
#elif defined(USE_MTCP)
#define RAW(name, ...) mtcp_##name(lem_mctx, __VA_ARGS__)
#elif defined(USE_TAS)
#define RAW(name, ...) tas_##name(__VA_ARGS__)
#else
#define RAW(name, ...) name(__VA_ARGS__)
#endif

#if defined(USE_MTCP)
#define USED(fd, event, rc) lem_event_used(fd, event, rc)
#else
#define USED(fd, event, rc) (rc)
#endif

static int fail(int error) { errno = error; return -1; }
static int owner(void)
{
#if defined(USE_IX) || defined(USE_MTCP)
    if (lem_context_index() < 0) return fail(EPERM);
#elif defined(USE_TAS)
    if (!stack_worker_active()) return fail(EPERM);
#endif
    return 0;
}
int lem_errno(void) { return errno < 0 ? -errno : errno; }
int lem_socket(int domain, int type, int protocol)
{
    if (owner()) return -1;
#if defined(USE_IX)
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM)
        return fail(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    return ix_socket(domain, type & ~SOCK_CLOEXEC, protocol);
#elif defined(USE_MTCP)
    int fd = mtcp_socket(lem_mctx, domain, type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC), protocol);
    if (fd >= 0 && (type & SOCK_NONBLOCK) && mtcp_setsock_nonblock(lem_mctx, fd)) {
        int error = lem_errno();
        mtcp_close(lem_mctx, fd);
        return fail(error);
    }
    return fd;
#else
    return RAW(socket, domain, type, protocol);
#endif
}
int lem_close(int fd)
{
    if (owner()) return -1;
#if defined(USE_MTCP)
    if (fd >= 0 && fd < lem_interest_count) lem_interests[fd].unused = 0;
    if (fd == lem_network_epoll && fd >= 0) {
        struct mtcp_conf conf;
        if (mtcp_getconf(&conf)) return -1;
        for (int i = 0; i < conf.max_concurrency; ++i)
            if (i != fd) mtcp_epoll_ctl(lem_mctx, fd, MTCP_EPOLL_CTL_DEL, i, NULL);
        lem_network_epoll = -1;
        free(lem_interests);
        lem_interests = NULL;
        lem_interest_count = 0;
        return 0;
    }
    /* mTCP's thread uses each listener and the epoll object until it ends, after
     * mtcp_destroy_context_wait() returned, but mtcp_close() frees them at once:
     * leave them open, without events. mtcp_connect() without an address changes
     * nothing and says ENOTSOCK of all that is no connection. */
    if (mtcp_connect(lem_mctx, fd, NULL, 0) && errno == ENOTSOCK) {
        if (lem_network_epoll >= 0)
            mtcp_epoll_ctl(lem_mctx, lem_network_epoll, MTCP_EPOLL_CTL_DEL, fd, NULL);
        return 0;
    }
    if (mtcp_getsock_abort(lem_mctx, fd) > 0) {
        int rc = mtcp_abort(lem_mctx, fd);
        if (!rc || (errno != ENOTCONN && errno != ENOTSOCK)) return rc;
    }
#endif
    return RAW(close, fd);
}
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len)
{ return owner() ? -1 : RAW(bind, fd, addr, len); }
int lem_listen(int fd, int backlog)
{
    if (owner()) return -1;
#if defined(USE_MTCP)
    struct mtcp_conf conf;
    if (backlog > 0 && mtcp_getconf(&conf) == 0 && backlog > conf.max_concurrency)
        backlog = conf.max_concurrency;
#endif
    return RAW(listen, fd, backlog);
}
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    if (owner()) return -1;
    int rc = RAW(accept, fd, addr, len);
#if defined(USE_MTCP)
    /* mTCP enters the client's address as the new socket's own, and
     * mtcp_getsockname() returns it: enter the listener's. This fails only
     * once the context has ended (EPERM). */
    struct sockaddr_in local;
    socklen_t length = sizeof(local);
    if (rc >= 0 && (mtcp_getsockname(lem_mctx, fd, (struct sockaddr *)&local, &length) ||
                    mtcp_bind(lem_mctx, rc, (struct sockaddr *)&local, length)))
        rc = -1;
#endif
    (void)USED(fd, EPOLLIN, rc < 0 ? rc : 1);
    return rc;
}
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{ return owner() ? -1 : RAW(getsockname, fd, addr, len); }
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{ return owner() ? -1 : RAW(getpeername, fd, addr, len); }
int lem_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{ return owner() ? -1 : RAW(getsockopt, fd, level, name, value, len); }
int lem_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
    if (owner()) return -1;
#if defined(USE_IX)
    if (level == SOL_SOCKET && name == SO_REUSEPORT) {
        int enabled;
        if (!value) return fail(EFAULT);
        if (len < sizeof(enabled)) return fail(EINVAL);
        memcpy(&enabled, value, sizeof(enabled));
        if (!enabled) return fail(ENOTSUP);
    }
#elif defined(USE_MTCP)
    if (!value) return fail(EFAULT);
    if ((level == SOL_SOCKET && (name == SO_REUSEPORT || name == SO_REUSEADDR || name == SO_RCVLOWAT)) ||
        (level == IPPROTO_TCP && name == TCP_NODELAY)) {
        int enabled;
        if (len < sizeof(enabled)) return fail(EINVAL);
        memcpy(&enabled, value, sizeof(enabled));
        if (!enabled || (level == SOL_SOCKET && name == SO_RCVLOWAT && enabled != 1))
            return fail(ENOTSUP);
    } else if (level == SOL_SOCKET && name == SO_LINGER) {
        struct linger linger;
        if (len < sizeof(linger)) return fail(EINVAL);
        memcpy(&linger, value, sizeof(linger));
        if (!linger.l_onoff) {
            int abort = mtcp_getsock_abort(lem_mctx, fd);
            if (abort < 0) return -1;
            return abort ? fail(ENOTSUP) : 0;
        }
        if (linger.l_linger) return fail(ENOTSUP);
    } else return fail(ENOTSUP);
#endif
    return RAW(setsockopt, fd, level, name, value, len);
}
int lem_fcntl(int fd, int cmd, ...)
{
    if (owner()) return -1;
    va_list args;
    va_start(args, cmd);
    int rc;
#if defined(USE_TAS)
    rc = tas_vfcntl(fd, cmd, args);
#elif defined(USE_IX)
    if (cmd == F_SETFD) {
        int flags = va_arg(args, int);
        rc = flags == FD_CLOEXEC ? ix_fcntl(fd, F_GETFD, args) : fail(ENOTSUP);
    } else {
        rc = ix_fcntl(fd, cmd, args);
        if (cmd == F_GETFD && rc >= 0) rc = FD_CLOEXEC;
    }
#elif defined(USE_MTCP)
    rc = -1;
    if (cmd == F_GETFD || cmd == F_GETFL) {
        rc = mtcp_getsock_nonblock(lem_mctx, fd);
        if (rc >= 0) rc = cmd == F_GETFD ? FD_CLOEXEC : O_RDWR | (rc ? O_NONBLOCK : 0);
    } else if (cmd == F_SETFD) {
        if (va_arg(args, int) != FD_CLOEXEC) rc = fail(ENOTSUP);
        else { rc = mtcp_getsock_nonblock(lem_mctx, fd); if (rc >= 0) rc = 0; }
    } else if (cmd == F_SETFL) {
        int flags = va_arg(args, int);
        rc = (flags & ~(O_NONBLOCK | O_ACCMODE)) || !(flags & O_NONBLOCK) ?
            fail(ENOTSUP) : mtcp_setsock_nonblock(lem_mctx, fd);
    } else rc = fail(ENOTSUP);
#else
    if (cmd == F_GETFD || cmd == F_GETFL) rc = fcntl(fd, cmd);
    else if (cmd == F_SETFD || cmd == F_SETFL) rc = fcntl(fd, cmd, va_arg(args, int));
    else rc = fail(ENOTSUP);
#endif
    va_end(args);
    return rc;
}
/* I/O stays on the owning executor, as required by the native stack API.
 * Keep its descriptor validation rather than adding a second hot-path check. */
ssize_t lem_read(int fd, void *buf, size_t len)
{ return USED(fd, EPOLLIN, RAW(read, fd, buf, len)); }
ssize_t lem_write(int fd, const void *buf, size_t len)
{ return USED(fd, EPOLLOUT, RAW(write, fd, buf, len)); }
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen)
{
#if defined(USE_MTCP)
    (void)fd; (void)buf; (void)len; (void)flags; (void)addr; (void)addrlen;
    return fail(ENOTSUP);
#else
    return RAW(recvfrom, fd, buf, len, flags, addr, addrlen);
#endif
}
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags)
{
#if defined(USE_MTCP)
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_controllen || (flags & ~(MSG_NOSIGNAL | MSG_DONTWAIT)))
        return fail(ENOTSUP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EMSGSIZE);
    return USED(fd, EPOLLOUT, mtcp_writev(lem_mctx, fd, msg->msg_iov, (int)msg->msg_iovlen));
#else
    return RAW(sendmsg, fd, msg, flags);
#endif
}
int lem_listen_postprocess(int fd)
{
    (void)fd;
    /* Admission is established by the raw listen() call. */
    return owner();
}

struct lem_socket_transfer { int fd; };
int lem_socket_release(int fd, struct lem_socket_transfer **out)
{
    if (!out) return fail(EFAULT);
    *out = NULL;
#if defined(USE_LINUX)
    if (fcntl(fd, F_GETFD) < 0) return -1;
    struct lem_socket_transfer *token = malloc(sizeof(*token));
    if (!token) return -1;
    token->fd = fd;
    *out = token;
    return 0;
#else
    (void)fd;
    return fail(ENOTSUP);
#endif
}
int lem_socket_acquire(struct lem_socket_transfer *token)
{
#if defined(USE_LINUX)
    if (!token) return fail(EINVAL);
    int fd = token->fd;
    free(token);
    return fd;
#else
    (void)token;
    return fail(ENOTSUP);
#endif
}
int lem_socket_discard(struct lem_socket_transfer *token)
{
    int fd = lem_socket_acquire(token);
    return fd < 0 ? -1 : lem_close(fd);
}
