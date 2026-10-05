#if defined (USE_IX)

#define _GNU_SOURCE
#define NO_DUNE

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#include <unistd.h>
#include <ix_socket.h>

#include "socket_mux.h"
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
    ix_init_thread(initializer->batch_depth, initializer->index);

    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(ix_get_coreid(), &mask);
    int ret = sched_setaffinity(0, sizeof(mask), &mask);

    printf("schedule thread %d to core %d\n", gettid(), ix_get_coreid());
    if (ret < 0) {
            printf("FAIL to shecdule worker thread.");
            exit(-1);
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
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_socket(domain, type, protocol);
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
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc;
    if (how == SHUT_RDWR) {
        rc = ix_shutdown(sockfd, how);
    }
    rc = 0;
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
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_fcntl(int sockfd, int cmd, ...) {
    LIKWID_SWITCH_TO_STACK_REGION;
    va_list args;
    va_start(args, cmd);
    int rc = ix_fcntl(sockfd, cmd, args);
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
  return -1;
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
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_epoll_create(size);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_create1(int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc;
    if (flags != 0) {
        errno = ENOTSUP;
        rc = -1;
    } else {
        rc = ix_epoll_create(1024);
    }
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_epoll_ctl(epfd, op, fd, event);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = ix_epoll_wait(epfd, events, maxevents, timeout);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getcpu() {
    return ix_get_coreid();
}

#endif
