#if defined (USE_MTCP)
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <fcntl.h>

#include <mtcp_api.h>
#include <mtcp_epoll.h>

#include "mtcp.h"
#include "socket_profile.h"
#include "socket_mux.h"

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
    printf("initialize thread %d\n", initializer->index);
    fflush(stdout);

    if (mtcp_context != NULL) {
        return 0;
    }

    mtcp_context = mtcp_create_context(initializer->index);

    if (mtcp_context == NULL) {
        return -1;
    }

    mtcp_core_affinitize(initializer->index);

	struct sched_param param = {
		.sched_priority = 99
	};
	sched_setscheduler(0, SCHED_RR, &param);

    return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer) {
    return 0;
}

int mux_listen_postprocess(int sockfd) {
    return 0;
}

int mux_epoll_timeout(int timeout) {
    return timeout;
}

int mux_sync() {
    return 0;
}

int mux_socket_process_error(int fd) {
  return 1;
}

int mux_socket(int domain, int type, int protocol) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int socket = mtcp_socket(mtcp_context, domain, type & (~SOCK_NONBLOCK), protocol);
    if ((socket != -1) && (type & SOCK_NONBLOCK)) {
        mtcp_setsock_nonblock(mtcp_context, socket);
    }
    LIKWID_EXIT_FROM_STACK_REGION;
    return socket;
}

int mux_close(int sockfd) {
    int rc;
    LIKWID_SWITCH_TO_STACK_REGION;
    if (mtcp_getsock_abort(mtcp_context, sockfd)) {
        rc = mtcp_abort(mtcp_context, sockfd);
    } else {
        rc = mtcp_close(mtcp_context, sockfd);
    }
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_shutdown(int sockfd, int how) {
    errno = ENOTSUP;
    return -1;
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_bind(mtcp_context, sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_connect(mtcp_context, sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_listen(int sockfd, int backlog) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_listen(mtcp_context, sockfd, backlog);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_accept(mtcp_context, sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_fcntl(int sockfd, int cmd, ...) {
    va_list args;
    int rc;

    LIKWID_SWITCH_TO_STACK_REGION;

    switch (cmd) {
        case F_GETFL:
            rc = mtcp_getsock_nonblock(mtcp_context, sockfd) ? O_NONBLOCK : 0;
            break;
        case F_SETFL:
            va_start(args, cmd);
            int iarg = va_arg(args, int);
            if ((iarg & ~(O_NONBLOCK)) != 0) {
                errno = ENOTSUP;
                rc = -1;
                break;
            }
            va_end(args);
            rc = mtcp_setsock_nonblock(mtcp_context, sockfd);
            break;
        default:
            errno = ENOTSUP;
            rc = -1;
            break;
    }

    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    if ((level != SOL_SOCKET) || (optname != SO_ERROR)) {
        return 0;
    }

    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getsockopt(mtcp_context, sockfd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    return mtcp_setsockopt(mtcp_context, sockfd, level, optname, optval, optlen);
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    return mtcp_remote_getsockname(core, sockfd, addr, addrlen);
}

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getsockname(mtcp_context, sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getpeername(mtcp_context, sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_read(int fd, void *buf, size_t count) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_read(mtcp_context, fd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_readv(int fd, const struct iovec *iov, int iovcnt) {
    int len = 0, ret = 0, i;
    for (i = 0; i < iovcnt; i++) {
        ret = mtcp_read(mtcp_context, fd, iov[i].iov_base, iov[i].iov_len);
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
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_recv(mtcp_context, sockfd, buf, len, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    errno = ENOTSUP;
    return -1;
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    errno = ENOTSUP;
    return -1;
}

ssize_t mux_write(int fd, const void *buf, size_t count) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_write(mtcp_context, fd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_writev(int fd, const struct iovec *iov, int iovcnt) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_writev(mtcp_context, fd, iov, iovcnt);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_write(mtcp_context, sockfd, buf, len);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    errno = ENOTSUP;
    return -1;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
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
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_epoll_create1(mtcp_context, 0);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

// XXX: returns a error if the flag is non-zero.
int mux_epoll_create1(int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_epoll_create1(mtcp_context, flags);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_epoll_ctl(mtcp_context, epfd, op, fd, event);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_epoll_wait(mtcp_context, epfd, events, maxevents, timeout);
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
