#if defined (USE_IX)

#define _GNU_SOURCE
#define NO_DUNE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#include <unistd.h>
#include <ix_socket.h>

#include "socket_mux.h"
#include "backend_context.h"
#include "socket_profile.h"
#include "socket_mux_tp.h"

int mux_init(struct mux_initializer *initializer) {
    printf("use IX backend\n");
    mux_backend = MUX_BACKEND_IX;
    construct_argv(initializer);
    return ix_init_global(backend_argc, backend_argv);
}

int mux_fini() {
    mux_context_fini();
    return 0;
}

int mux_ix_worker_fini(void) {
    if (mux_context_index() < 0) {
        errno = ENOTSUP;
        return -1;
    }
    int rc = ix_close_wait(MUX_IX_CLOSE_WAIT_MS);
    int fini = mux_context_fini();
    if (rc) {
        errno = -rc;
        return -1;
    }
    return fini ? -1 : 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER *initializer) {
    if (!initializer || initializer->index < 0 || initializer->batch_depth <= 0) {
        errno = EINVAL;
        return -1;
    }
    if (mux_context_index() >= 0) {
        if (mux_context_index() == initializer->index) return 0;
        errno = EBUSY;
        return -1;
    }
    if (mux_context_init(initializer->index)) return -1;
    int ret = ix_init_thread(initializer->batch_depth, initializer->index);
    if (ret) {
        mux_context_fini();
        errno = ret < 0 ? -ret : ret;
        return -1;
    }
    int cpu = ix_get_coreid();
    if (cpu < 0 || cpu >= CPU_SETSIZE) {
        mux_context_fini();
        errno = EINVAL;
        return -1;
    }
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    if (sched_setaffinity(0, sizeof(mask), &mask)) {
        int error = errno;
        mux_context_fini();
        errno = error;
        return -1;
    }
    return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer) {
    return 0;
}

 int mux_epoll_timeout(int timeout) {
    return timeout;
}

int mux_listen_postprocess(int sockfd) {
    return 0;
}

int mux_sync() {
    return 0;
}

int mux_socket_process_error(int fd) {
    return 1;
}

int mux_socket(int domain, int type, int protocol) {
    if (mux_context_index() < 0) { errno = EPERM; return -1; }
    if (domain != AF_INET) { errno = EAFNOSUPPORT; return -1; }
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) {
        errno = EPROTOTYPE; return -1;
    }
    if (protocol && protocol != IPPROTO_TCP) { errno = EPROTONOSUPPORT; return -1; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_socket(domain, type & ~SOCK_CLOEXEC, protocol);
    if (rc < 0 && errno < 0) errno = -errno;
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_close(int sockfd) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_close(sockfd);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_shutdown(int sockfd, int how) {
    /* IX has a native write half-close only (its FIN follows all accepted
     * data); never substitute a full close for the other directions. */
    if (how == SHUT_RD || how == SHUT_RDWR) { errno = EOPNOTSUPP; return -1; }
    if (how != SHUT_WR) { errno = EINVAL; return -1; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_shutdown(sockfd, SHUT_WR);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_bind(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_connect(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_listen(int sockfd, int backlog) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_listen(sockfd, backlog);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_accept(sockfd, addr, addrlen);
    if (rc < 0 && errno < 0) errno = -errno;
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_fcntl(int sockfd, int cmd, ...) {
    va_list args;
    va_start(args, cmd);
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc;
    /* Engine-local handles cannot survive exec; no kernel fd flags to set. */
    if (cmd == F_SETFD) {
        int flags = va_arg(args, int);
        if (flags != FD_CLOEXEC) { errno = ENOTSUP; rc = -1; }
        else rc = ix_fcntl(sockfd, F_GETFD, args);
    } else {
        rc = ix_fcntl(sockfd, cmd, args);
        if (cmd == F_GETFD && rc >= 0) rc = FD_CLOEXEC;
    }
    va_end(args);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_getsockopt(sockfd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    if (level == SOL_SOCKET && optname == SO_REUSEPORT) {
        if (!optval) { errno = EFAULT; return -1; }
        if (optlen < sizeof(int)) { errno = EINVAL; return -1; }
        int enabled;
        memcpy(&enabled, optval, sizeof(enabled));
        /* IX listeners are installed in the owning CPU's listener list. Its
         * socket API can enable reuseport but cannot clear the option. */
        if (!enabled) { errno = ENOTSUP; return -1; }
    }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_setsockopt(sockfd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_getsockname(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    if (core != mux_context_index()) { errno = EXDEV; return -1; }
    return mux_getsockname(sockfd, addr, addrlen);
}

int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_getpeername(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_read(int sockfd, void *buf, size_t count) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_read(sockfd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_readv(int sockfd, const struct iovec *iov, int iovcnt) {
    struct msghdr msg;
    msg.msg_name = NULL;
    msg.msg_namelen = 0;
    msg.msg_iov = (struct iovec*)iov;
    msg.msg_iovlen = iovcnt;
    msg.msg_control = NULL;
    msg.msg_controllen = 0;
    msg.msg_flags = 0;

    ssize_t rc = ix_recvmsg(sockfd, &msg, 0);
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_recv(sockfd, buf, len, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_recvmsg(sockfd, msg, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_write(int sockfd, const void *buf, size_t count) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_write(sockfd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_writev(int sockfd, const struct iovec *iov, int iovcnt) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_writev(sockfd, iov, iovcnt);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_send(sockfd, buf, len, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    ssize_t rc = ix_sendmsg(sockfd, msg, flags);
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

int mux_epoll_create(int size) {
    if (mux_context_index() < 0) { errno = EPERM; return -1; }
    if (size <= 0) { errno = EINVAL; return -1; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_epoll_create(size);
    if (rc < 0 && errno < 0) errno = -errno;
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_create1(int flags) {
    if (flags & ~EPOLL_CLOEXEC) { errno = EINVAL; return -1; }
    return mux_epoll_create(1024);
}

int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event) {
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) {
        errno = EINVAL; return -1;
    }
    if (op != EPOLL_CTL_DEL && !event) { errno = EFAULT; return -1; }
    /* IX masks ET in place; preserve the caller's event. */
    struct epoll_event copy = event ? *event : (struct epoll_event){0};
    /* IX reports only registered events plus ERR; Linux always reports HUP
     * too, which IX raises once both directions are closed or on failure. */
    if (op != EPOLL_CTL_DEL) copy.events |= EPOLLHUP;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_epoll_ctl(epfd, op, fd, &copy);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout) {
    if (maxevents <= 0 || maxevents > INT_MAX / (int)sizeof(*events)) {
        errno = EINVAL; return -1;
    }
    if (!events) { errno = EFAULT; return -1; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_epoll_wait(epfd, events, maxevents, timeout);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getcpu() {
    return ix_get_coreid();
}

#endif
