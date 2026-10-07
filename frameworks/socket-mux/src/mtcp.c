#if defined (USE_MTCP)
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <limits.h>

#include <mtcp_api.h>
#include <mtcp_epoll.h>

#include "mtcp.h"
#include "socket_profile.h"
#include "socket_mux.h"
#include "owned_fd.h"

__thread mctx_t mtcp_context;

int mux_init(struct mux_initializer* initializer) {
    printf("use mTCP backend\n");
    mux_backend = MUX_BACKEND_MTCP;
    pin_control_thread();
    construct_argv(initializer);
    return mtcp_init_main(backend_argc, backend_argv);
}

int mux_fini() {
    return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER* initializer) {
    struct mtcp_conf conf;
    if (!initializer || initializer->index < 0) { errno = EINVAL; return -1; }
    if (mtcp_getconf(&conf)) return -1;
    if (initializer->index >= conf.num_cores) { errno = EINVAL; return -1; }
    if (mux_owned_thread_index() >= 0) {
        if (mux_owned_thread_index() == initializer->index) return 0;
        errno = EBUSY;
        return -1;
    }
    if (mux_owned_thread_init(initializer->index)) return -1;
    mtcp_context = mtcp_create_context(initializer->index);
    if (!mtcp_context) {
        int error = errno < 0 ? -errno : errno ? errno : EIO;
        mux_owned_thread_fini();
        errno = error;
        return -1;
    }
    if (mtcp_core_affinitize(initializer->index)) {
        int error = errno < 0 ? -errno : errno ? errno : EIO;
        mux_owned_thread_fini();
        errno = error;
        return -1;
    }
    /* Do not promote the app above its same-core mTCP network thread. */
    return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer) {
    if (mux_owned_socket(listenfd) < 0) return -1;
    int kind = mux_owned_kind(epollfd);
    if (kind != 2) { errno = kind < 0 ? -kind : EBADF; return -1; }
    return 0;
}

int mux_listen_postprocess(int sockfd) {
    return mux_owned_socket(sockfd) < 0 ? -1 : 0;
}

int mux_epoll_timeout(int timeout) {
    return timeout;
}

int mux_sync() {
    return 0;
}

int mux_socket_process_error(int fd) {
    return mux_owned_socket(fd) < 0 ? -1 : 1;
}

int mux_socket(int domain, int type, int protocol) {
    if (mux_owned_thread_index() < 0) { errno = EPERM; return -1; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_socket(mtcp_context, domain, type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC), protocol);
    if (rc >= 0 && (type & SOCK_NONBLOCK) && mtcp_setsock_nonblock(mtcp_context, rc)) {
        int error = errno;
        mtcp_close(mtcp_context, rc);
        errno = error;
        rc = -1;
    }
    LIKWID_EXIT_FROM_STACK_REGION;
    return mux_owned_wrap(rc, 1, type & SOCK_CLOEXEC);
}

int mux_close(int sockfd) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mux_owned_close(sockfd);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_shutdown(int sockfd, int how) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    errno = ENOTSUP;
    return -1;
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_bind(mtcp_context, backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_connect(mtcp_context, backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_listen(int sockfd, int backlog) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_listen(mtcp_context, backend_fd, backlog);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_accept(mtcp_context, backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return mux_owned_wrap(rc, 1, 0);
}

int mux_fcntl(int sockfd, int cmd, ...) {
    int kind = mux_owned_kind(sockfd);
    if (kind != 1 && kind != 2) { errno = kind < 0 ? -kind : EBADF; return -1; }
    if (cmd == F_GETFD) return fcntl(sockfd, cmd);
    va_list args;
    va_start(args, cmd);
    if (cmd == F_SETFD) {
        int flags = va_arg(args, int);
        va_end(args);
        return fcntl(sockfd, cmd, flags);
    }
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) { va_end(args); return -1; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = -1;
    if (cmd == F_GETFL) {
        rc = mtcp_getsock_nonblock(mtcp_context, backend_fd);
        if (rc >= 0) rc = O_RDWR | (rc ? O_NONBLOCK : 0);
    } else if (cmd == F_SETFL) {
        int flags = va_arg(args, int);
        if ((flags & ~(O_NONBLOCK | O_ACCMODE)) || !(flags & O_NONBLOCK))
            errno = ENOTSUP;
        else rc = mtcp_setsock_nonblock(mtcp_context, backend_fd);
    } else errno = ENOTSUP;
    va_end(args);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;

    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getsockopt(mtcp_context, backend_fd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    if (!optval) { errno = EFAULT; return -1; }
    if (level == SOL_SOCKET && optname == SO_REUSEPORT) {
        if (optlen < sizeof(int)) { errno = EINVAL; return -1; }
        int enabled;
        memcpy(&enabled, optval, sizeof(enabled));
        /* mTCP's listener hash is per-context: the same address/port can be
         * bound on distinct owners, never twice in one context. Sharing is
         * intrinsic, so disabling it cannot promise exclusive ownership. */
        if (!enabled) { errno = ENOTSUP; return -1; }
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_LINGER) {
        if (optlen < sizeof(struct linger)) { errno = EINVAL; return -1; }
        struct linger linger;
        memcpy(&linger, optval, sizeof(linger));
        /* The backend implements abort-on-close only, not timed linger. */
        if (linger.l_onoff && !linger.l_linger)
            return mtcp_setsockopt(mtcp_context, backend_fd, level, optname, optval, optlen);
        if (!linger.l_onoff && !mtcp_getsock_abort(mtcp_context, backend_fd)) return 0;
    }
    errno = ENOTSUP;
    return -1;
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    if (mux_owned_socket(sockfd) < 0) return -1;
    if (core != mux_owned_thread_index()) { errno = EXDEV; return -1; }
    return mux_getsockname(sockfd, addr, addrlen);
}

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getsockname(mtcp_context, backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getpeername(mtcp_context, backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_read(int fd, void *buf, size_t count) {
    int backend_fd = mux_owned_socket(fd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_read(mtcp_context, backend_fd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_readv(int fd, const struct iovec *iov, int iovcnt) {
    int backend_fd = mux_owned_socket(fd);
    if (backend_fd < 0) return -1;
    int len = 0, ret = 0, i;
    for (i = 0; i < iovcnt; i++) {
        ret = mtcp_read(mtcp_context, backend_fd, iov[i].iov_base, iov[i].iov_len);
        if (ret > 0)
            len += ret;
        if (ret != iov[i].iov_len)
            break;
    }

    if (len > 0)
        return len;
    if (ret < 0)
        return ret;
    return 0;
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_recv(mtcp_context, backend_fd, buf, len, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    errno = ENOTSUP;
    return -1;
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    errno = ENOTSUP;
    return -1;
}

ssize_t mux_write(int fd, const void *buf, size_t count) {
    int backend_fd = mux_owned_socket(fd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_write(mtcp_context, backend_fd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_writev(int fd, const struct iovec *iov, int iovcnt) {
    int backend_fd = mux_owned_socket(fd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_writev(mtcp_context, backend_fd, iov, iovcnt);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_write(mtcp_context, backend_fd, buf, len);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    errno = ENOTSUP;
    return -1;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    int len = 0, ret = 0, i;
    for (i = 0; i < msg->msg_iovlen; i++) {
        ret = mux_send(sockfd, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len, flags);
        if (ret < 0 || ret == 0) {
            break;
        }
        len += ret;
    }
    if (len > 0)
        return len;
    if (ret < 0)
        return ret;
    return 0;
}

int mux_epoll_create(int size) {
    if (size <= 0) { errno = EINVAL; return -1; }
    return mux_epoll_create1(0);
}

int mux_epoll_create1(int flags) {
    struct mtcp_conf conf;
    if (mtcp_getconf(&conf)) return -1;
    if (conf.max_concurrency <= 0 || conf.max_concurrency > INT_MAX / 3) {
        errno = EINVAL; return -1;
    }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mux_owned_epoll_create(conf.max_concurrency * 3, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mux_owned_epoll_ctl(epfd, op, fd, event);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mux_owned_epoll_wait(epfd, events, maxevents, timeout);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getcpu_index() {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getcpu_index(mtcp_context);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getcpu() {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getcpu(mtcp_context);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_setport_affinity(int core, int port) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_set_port_affinity(core, port);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}


#endif
