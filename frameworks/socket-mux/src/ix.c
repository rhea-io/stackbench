#if defined (USE_IX)

#define _GNU_SOURCE
#define NO_DUNE

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#include <unistd.h>
#include <ix_socket.h>

#include "socket_mux.h"
#include "owned_fd.h"
#include "socket_profile.h"
#include "socket_mux_tp.h"

int mux_init(struct mux_initializer *initializer) {
    printf("use IX backend\n");
    mux_backend = MUX_BACKEND_IX;
    construct_argv(initializer);
    return ix_init_global(backend_argc, backend_argv);
}

int mux_fini() {
    ix_fini();
    return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER *initializer) {
    if (!initializer || initializer->index < 0 || initializer->batch_depth <= 0) {
        errno = EINVAL;
        return -1;
    }
    if (mux_owned_thread_index() >= 0) {
        if (mux_owned_thread_index() == initializer->index) return 0;
        errno = EBUSY;
        return -1;
    }
    if (mux_owned_thread_init(initializer->index)) return -1;
    int ret = ix_init_thread(initializer->batch_depth, initializer->index);
    if (ret) {
        mux_owned_thread_fini();
        errno = ret < 0 ? -ret : ret;
        return -1;
    }
    int cpu = ix_get_coreid();
    if (cpu < 0 || cpu >= CPU_SETSIZE) {
        mux_owned_thread_fini();
        errno = EINVAL;
        return -1;
    }
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    if (sched_setaffinity(0, sizeof(mask), &mask)) {
        int error = errno;
        mux_owned_thread_fini();
        errno = error;
        return -1;
    }
    return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer) {
    if (mux_owned_socket(listenfd) < 0) return -1;
    int kind = mux_owned_kind(epollfd);
    if (kind != 2) { errno = kind < 0 ? -kind : EBADF; return -1; }
    return 0;
}

 int mux_epoll_timeout(int timeout) {
    return timeout;
}

int mux_listen_postprocess(int sockfd) {
    return mux_owned_socket(sockfd) < 0 ? -1 : 0;
}

int mux_sync() {
    return 0;
}

int mux_socket_process_error(int fd) {
    return mux_owned_socket(fd) < 0 ? -1 : 1;
}

int mux_socket(int domain, int type, int protocol) {
    if (mux_owned_thread_index() < 0) { errno = EPERM; return -1; }
    if (domain != AF_INET) { errno = EAFNOSUPPORT; return -1; }
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) {
        errno = EPROTOTYPE; return -1;
    }
    if (protocol && protocol != IPPROTO_TCP) { errno = EPROTONOSUPPORT; return -1; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_socket(domain, type & ~SOCK_CLOEXEC, protocol);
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
    if (how != SHUT_RDWR) { errno = ENOTSUP; return -1; }
    return ix_shutdown(backend_fd, how);
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_bind(backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_connect(backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_listen(int sockfd, int backlog) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_listen(backend_fd, backlog);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_accept(backend_fd, addr, addrlen);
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
    int rc = ix_fcntl(backend_fd, cmd, args);
    va_end(args);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_getsockopt(backend_fd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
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
    int rc = ix_setsockopt(backend_fd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_getsockname(backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    if (mux_owned_socket(sockfd) < 0) return -1;
    if (core != mux_owned_thread_index()) { errno = EXDEV; return -1; }
    return mux_getsockname(sockfd, addr, addrlen);
}

int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_getpeername(backend_fd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_read(int sockfd, void *buf, size_t count) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_read(backend_fd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_readv(int sockfd, const struct iovec *iov, int iovcnt) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    struct msghdr msg;
    msg.msg_name = NULL;
    msg.msg_namelen = 0;
    msg.msg_iov = (struct iovec*)iov;
    msg.msg_iovlen = iovcnt;
    msg.msg_control = NULL;
    msg.msg_controllen = 0;
    msg.msg_flags = 0;

    ssize_t rc = ix_recvmsg(backend_fd, &msg, 0);
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_recv(backend_fd, buf, len, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_recvfrom(backend_fd, buf, len, flags, src_addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_recvmsg(backend_fd, msg, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_write(int sockfd, const void *buf, size_t count) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_write(backend_fd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_writev(int sockfd, const struct iovec *iov, int iovcnt) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_writev(backend_fd, iov, iovcnt);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_send(backend_fd, buf, len, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_sendto(backend_fd, buf, len, flags, dest_addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    int backend_fd = mux_owned_socket(sockfd);
    if (backend_fd < 0) return -1;
    ssize_t rc = ix_sendmsg(backend_fd, msg, flags);
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

int mux_epoll_create(int size) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mux_owned_epoll_create(size, 0);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_create1(int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mux_owned_epoll_create(1024, flags);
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

int mux_getcpu() {
    return ix_get_coreid();
}

#endif
