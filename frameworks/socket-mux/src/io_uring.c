#if defined(USE_IO_URING)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>

#include <liburing.h>

#include "socket_mux.h"

struct mux_ring {
    struct io_uring ring;
};

int lyco_enabled = 0;

int io_uring_init_global(int argc, char **argv) {
    char c;
    int option_index = 0;

    static struct option long_options[] = {
        {"enable-lyco", 0, NULL, 0},
        {NULL, 0, NULL, 0}
    };
    static const char *optstring = "";

    optind = 0;
    while (1) {
        c = getopt_long(argc, argv, optstring, long_options, &option_index);
        if (c == -1)
            break;
        if (c != 0) {
            perror("unrecognized argument");
        }
        switch (option_index) {
            case 0:
                printf("enable lyco\n");
                lyco_enabled = 1;
                break;
            default:
                perror("unrecognized argument");
        }
    }

    return 0;
}

int mux_init(struct mux_initializer *initializer) {
    printf("use io_uring backend\n");
    mux_backend = MUX_BACKEND_IO_URING;
    construct_argv(initializer);
    return io_uring_init_global(backend_argc, backend_argv);
}

int mux_fini(void) {
    return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER *initializer) {
    return 0;
}

int mux_listen_postprocess(int sockfd) {
    return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER *initializer) {
    int ret = 0;
    if (lyco_enabled) {
        int ifindex = if_nametoindex("data0");
        struct lyco_bind_request lyco = {
            .ifindex = ifindex,
            .rx_queue = initializer->index,
            .tx_queue = initializer->index
        };
        ret = mux_setsockopt(listenfd, SOL_SOCKET, SO_LYCO_BIND, &lyco, sizeof(lyco));
        if (ret < 0) {
            fprintf(stderr, "fail to bind lyco socket, ret: %d, errno: %d\n", ret, errno);
            return ret;
        }

        ret = ioctl(epollfd, FIOLYCO, &listenfd);
        if (ret < 0) {
            fprintf(stderr, "fail to enable lyco on epollfd, ret: %d, errno: %d\n", ret, errno);
            return ret;
        }
    }
    return ret;
}

int mux_epoll_timeout(int timeout) {
    return timeout;
}

int mux_sync(void) {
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
    return fcntl(sockfd, cmd, arg);
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    return getsockopt(sockfd, level, optname, optval, optlen);
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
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

int mux_getcpu_index(void) {
    return sched_getcpu();
}

int mux_getcpu(void) {
    return sched_getcpu();
}

int mux_setport_affinity(int cpu, int port) {
    return 0;
}

int mux_epoll_create(int size) {
    return epoll_create(size);
}

int mux_epoll_create1(int flags) {
    return epoll_create1(flags);
}

int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event) {
    return epoll_ctl(epfd, op, fd, event);
}

int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout) {
    return epoll_wait(epfd, events, maxevents, timeout);
}

int mux_socket_process_error(int fd) {
    return 0;
}

ssize_t mux_read(int fd, void *buf, size_t count) {
    return read(fd, buf, count);
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    return recv(sockfd, buf, len, flags);
}

ssize_t mux_readv(int fd, const struct iovec *iov, int iovcnt) {
    return readv(fd, iov, iovcnt);
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags,
                     struct sockaddr *src_addr, socklen_t *addrlen) {
    return recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    return recvmsg(sockfd, msg, flags);
}

ssize_t mux_write(int fd, const void *buf, size_t count) {
    return write(fd, buf, count);
}

ssize_t mux_writev(int fd, const struct iovec *iov, int iovcnt) {
    return writev(fd, iov, iovcnt);
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    return send(sockfd, buf, len, flags);
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags,
                   const struct sockaddr *dest_addr, socklen_t addrlen) {
    return sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    return sendmsg(sockfd, msg, flags);
}

struct mux_ring *mux_ring_create(unsigned entries, unsigned flags) {
    struct mux_ring *ring = calloc(1, sizeof(*ring));
    if (!ring)
        return NULL;

    unsigned io_uring_flags = 0;
    if (flags & MUX_RING_SINGLE_THREAD) {
        io_uring_flags |= IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_COOP_TASKRUN;
    }
    if (flags & MUX_RING_LOW_LATENCY) {
        io_uring_flags |= IORING_SETUP_TASKRUN_FLAG | IORING_SETUP_DEFER_TASKRUN;
    }

    int err = io_uring_queue_init(entries, &ring->ring, io_uring_flags);
    if (err < 0) {
        fprintf(stderr, "io_uring_queue_init failed: %d\n", err);
        free(ring);
        return NULL;
    }

    return ring;
}

void mux_ring_destroy(struct mux_ring *ring) {
    if (ring) {
        io_uring_queue_exit(&ring->ring);
        free(ring);
    }
}

int mux_ring_register_files(struct mux_ring *ring, unsigned nr_files) {
    return io_uring_register_files_sparse(&ring->ring, nr_files);
}

int mux_ring_update_file(struct mux_ring *ring, unsigned index, int fd) {
    int ret = io_uring_register_files_update(&ring->ring, index, &fd, 1);
    return (ret == 1) ? 0 : ret;
}

int mux_submit_recv(struct mux_ring *ring, int fd, void *buf, size_t len,
                    int flags, void *user_data, int fixed_file) {
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring->ring);
    if (!sqe)
        return -EAGAIN;

    io_uring_prep_recv(sqe, fd, buf, len, flags);
    if (fixed_file)
        sqe->flags |= IOSQE_FIXED_FILE;
    io_uring_sqe_set_data(sqe, user_data);
    return 0;
}

int mux_submit_send(struct mux_ring *ring, int fd, const void *buf, size_t len,
                    int flags, void *user_data, int fixed_file) {
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring->ring);
    if (!sqe)
        return -EAGAIN;

    io_uring_prep_send(sqe, fd, buf, len, flags);
    if (fixed_file)
        sqe->flags |= IOSQE_FIXED_FILE;
    io_uring_sqe_set_data(sqe, user_data);
    return 0;
}

int mux_submit_accept(struct mux_ring *ring, int fd,
                      struct sockaddr *addr, socklen_t *addrlen,
                      int flags, void *user_data) {
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring->ring);
    if (!sqe)
        return -EAGAIN;

    io_uring_prep_accept(sqe, fd, addr, addrlen, flags);
    io_uring_sqe_set_data(sqe, user_data);
    return 0;
}

int mux_ring_submit(struct mux_ring *ring) {
    return io_uring_submit(&ring->ring);
}

int mux_ring_poll(struct mux_ring *ring, struct mux_cqe *cqes, unsigned max_cqes) {
    struct io_uring_cqe *cqe;
    unsigned head;
    unsigned count = 0;

    io_uring_for_each_cqe(&ring->ring, head, cqe) {
        if (count >= max_cqes)
            break;
        cqes[count].user_data = io_uring_cqe_get_data(cqe);
        cqes[count].res = cqe->res;
        cqes[count].flags = cqe->flags;
        count++;
    }

    return count;
}

int mux_ring_wait(struct mux_ring *ring, struct mux_cqe *cqes, unsigned max_cqes) {
    struct io_uring_cqe *cqe;
    int ret = io_uring_wait_cqe(&ring->ring, &cqe);
    if (ret < 0)
        return ret;

    return mux_ring_poll(ring, cqes, max_cqes);
}

void mux_ring_cq_advance(struct mux_ring *ring, unsigned n) {
    io_uring_cq_advance(&ring->ring, n);
}

unsigned mux_ring_sq_pending(struct mux_ring *ring) {
    return io_uring_sq_ready(&ring->ring);
}

unsigned mux_ring_cq_ready(struct mux_ring *ring) {
    return io_uring_cq_ready(&ring->ring);
}

#endif
