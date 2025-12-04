/*
 * Lyco backend for socket-mux
 *
 * This backend uses the lyco kernel module to bind NIC queues directly
 * to threads, enabling low-latency networking with queue-to-thread affinity.
 *
 * Unlike the linux backend, lyco is always enabled here - no runtime flags needed.
 */

#if defined(USE_LYCO)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <syscall.h>
#include <unistd.h>
#include <string.h>
#include <sched.h>
#include <net/if.h>
#include <netinet/in.h>

#include "socket_mux.h"
#include "socket_profile.h"
#include "internal.h"
#include "socket_mux_tp.h"

static char lyco_interface[IFNAMSIZ] = "data0";

static int lyco_init_global(int argc, char **argv) {
    char c;
    int option_index = 0;

    static struct option long_options[] = {
        {"lyco-interface", 1, NULL, 'i'},
        {NULL, 0, NULL, 0}
    };
    static const char *optstring = "i:";

    optind = 0;
    while (1) {
        c = getopt_long(argc, argv, optstring, long_options, &option_index);
        if (c == -1)
            break;
        switch (c) {
            case 'i':
                strncpy(lyco_interface, optarg, IFNAMSIZ - 1);
                lyco_interface[IFNAMSIZ - 1] = '\0';
                printf("lyco: using interface %s\n", lyco_interface);
                break;
            default:
                break;
        }
    }

    return 0;
}

int mux_init(struct mux_initializer *initializer) {
    printf("use Lyco backend (interface: %s)\n", lyco_interface);
    mux_backend = MUX_BACKEND_LYCO;
    construct_argv(initializer);
    return lyco_init_global(backend_argc, backend_argv);
}

int mux_fini() {
    return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER *initializer) {
    return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer) {
    int ret = 0;
    int ifindex = if_nametoindex(lyco_interface);

    if (ifindex == 0) {
        fprintf(stderr, "lyco: interface %s not found\n", lyco_interface);
        return -ENODEV;
    }

    struct lyco_bind_request lyco = {
        .ifindex = ifindex,
        .rx_queue = initializer->index,
        .tx_queue = initializer->index
    };

    ret = mux_setsockopt(listenfd, SOL_SOCKET, SO_LYCO_BIND, &lyco, sizeof(lyco));
    if (ret < 0) {
        fprintf(stderr, "lyco: fail to bind socket to queue %d, ret: %d, errno: %d\n",
                initializer->index, ret, errno);
        return ret;
    }

    ret = ioctl(epollfd, FIOLYCO, &listenfd);
    if (ret < 0) {
        fprintf(stderr, "lyco: fail to enable on epollfd, ret: %d, errno: %d\n", ret, errno);
        return ret;
    }

    printf("lyco: bound thread %d to queue %d on %s\n",
           initializer->index, initializer->index, lyco_interface);

    return 0;
}

int mux_listen_postprocess(int sockfd) {
    return 0;
}

int mux_epoll_timeout(int timeout) {
    /* Always busy poll with lyco */
    return 0;
}

int mux_sync() {
    return 0;
}

int mux_socket(int domain, int type, int protocol) {
    return socket(domain, type, protocol);
}

int mux_close(int sockfd) {
    return close(sockfd);
}

int mux_shutdown(int sockfd, int how) {
    return shutdown(sockfd, how);
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    return bind(sockfd, addr, addrlen);
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    return connect(sockfd, addr, addrlen);
}

int mux_listen(int sockfd, int backlog) {
    return listen(sockfd, backlog);
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    return accept(sockfd, addr, addrlen);
}

int mux_fcntl(int sockfd, int cmd, ...) {
    unsigned long arg;
    va_list ap;
    va_start(ap, cmd);
    arg = va_arg(ap, unsigned long);
    va_end(ap);
    return syscall(SYS_fcntl, sockfd, cmd, arg);
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval,
                   socklen_t *optlen) {
    return getsockopt(sockfd, level, optname, optval, optlen);
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval,
                   socklen_t optlen) {
    if ((level == SOL_SOCKET) && (optname == SO_RCVLOWAT) && (*(int *)optval == 1)) {
        return 0;
    }
    return setsockopt(sockfd, level, optname, optval, optlen);
}

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    return getsockname(sockfd, addr, addrlen);
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    return -1;
}

int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    return getpeername(sockfd, addr, addrlen);
}

int mux_socket_process_error(int fd) {
    return 0;
}

ssize_t mux_read(int sockfd, void *buf, size_t count) {
    ssize_t rc = read(sockfd, buf, count);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_readv(int sockfd, const struct iovec *iov, int iovcnt) {
    ssize_t rc = readv(sockfd, iov, iovcnt);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    ssize_t rc = recv(sockfd, buf, len, flags);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags,
                     struct sockaddr *src_addr, socklen_t *addrlen) {
    ssize_t rc = recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    ssize_t rc = recvmsg(sockfd, msg, flags);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_write(int sockfd, const void *buf, size_t count) {
    ssize_t rc = write(sockfd, buf, count);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_writev(int sockfd, const struct iovec *iov, int iovcnt) {
    ssize_t rc = writev(sockfd, iov, iovcnt);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    ssize_t rc = send(sockfd, buf, len, flags);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags,
                   const struct sockaddr *dest_addr, socklen_t addrlen) {
    ssize_t rc = sendto(sockfd, buf, len, flags, dest_addr, addrlen);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    ssize_t rc = sendmsg(sockfd, msg, flags);
#if defined(TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

int mux_epoll_create(int size) {
    return epoll_create(size);
}

int mux_epoll_create1(int flags) {
    return epoll_create1(flags);
}

int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
    return epoll_ctl(epfd, op, fd, event);
}

int mux_epoll_wait(int epfd, struct epoll_event *events, int maxevents,
                   int timeout) {
    /* Always use 0 timeout for busy polling */
    return epoll_wait(epfd, events, maxevents, 0);
}

#endif /* USE_LYCO */
