#if defined(USE_EPOLL_URING)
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
#include <syscall.h>
#include <sched.h>
#include <linux/bpf.h>
#include <linux/filter.h>

#include <liburing.h>

#include "socket_mux.h"

struct mux_ring {
    struct io_uring ring;
};

int perfect_locality_enabled = 0;
int busy_polling_enabled = 0;
int bpf_loaded = 0;
int portreuse_map = 0;
const char *lyco_nic = NULL;

int create_perfect_locality_map() {
    union bpf_attr map_create_attr;
    memset(&map_create_attr, 0, sizeof(map_create_attr));
    map_create_attr.map_type = BPF_MAP_TYPE_REUSEPORT_SOCKARRAY;
    map_create_attr.key_size = sizeof(__u32);
    map_create_attr.value_size = sizeof(__u64);
    map_create_attr.max_entries = 128;
    portreuse_map = syscall(__NR_bpf, BPF_MAP_CREATE, &map_create_attr,
                            sizeof(map_create_attr));
    if (portreuse_map < 0) {
        fprintf(stderr, "fail to create a REUSEPORT_SOCKARRAY: %d\n", portreuse_map);
    }
    printf("set up reuse port sockarray %d\n", portreuse_map);
    return 0;
}

int insert_locality_bpf_program(int sockfd) {
    static char bpf_log_buf[65536];
    static const char bpf_license[] = "";
    struct bpf_insn prog[] = {
        {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_6, BPF_REG_1, 0, 0},
        {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_smp_processor_id},
        {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_1, BPF_REG_6, 0, 0},
        {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_4, 0, 0, 0},
        {BPF_MEM | BPF_W | BPF_STX, BPF_REG_10, BPF_REG_0, -4, 0},
        {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_3, BPF_REG_10, 0, 0},
        {BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_3, 0, 0, -4},
        {BPF_LD | BPF_DW | BPF_IMM, BPF_REG_2, BPF_PSEUDO_MAP_FD, 0,
         portreuse_map},
        {0, 0, 0, 0, 0},
        {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_sk_select_reuseport},
        {BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 2, 0},
        {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0},
        {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
        {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1},
        {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
    };

    size_t prog_size = sizeof(prog) / sizeof(prog[0]);
    union bpf_attr attr;
    int bpf_fd;

    memset(&attr, 0, sizeof(attr));
    attr.prog_type = BPF_PROG_TYPE_SK_REUSEPORT;
    attr.insn_cnt = prog_size;
    attr.insns = (unsigned long)prog;
    attr.license = (unsigned long)&bpf_license;
    attr.log_buf = (unsigned long)&bpf_log_buf;
    attr.log_size = sizeof(bpf_log_buf);
    attr.log_level = 1;

    bpf_fd = syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    if (bpf_fd < 0)
        printf("syscall BPF_PROG_LOAD failed with errno %d, %s\n", errno, bpf_log_buf);

    if (setsockopt(sockfd, SOL_SOCKET, SO_ATTACH_REUSEPORT_EBPF, &bpf_fd,
                   sizeof(bpf_fd)) == -1)
        fprintf(stderr, "SO_ATTACH_REUSEPORT_EBPF on %d failed with errno %d\n", sockfd, errno);

    close(bpf_fd);

    return 0;
}

int epoll_uring_init_perfect_locality() {
    create_perfect_locality_map();
    return 0;
}

int epoll_uring_init_global(int argc, char **argv) {
    char c;
    int option_index = 0;

    static struct option long_options[] = {
        {"enable-perfect-locality", 0, NULL, 0},
        {"enable-busy-polling", 0, NULL, 0},
        {"enable-lyco", 1, NULL, 0},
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
                printf("enable eBPF-based perfect locality\n");
                perfect_locality_enabled = 1;
                epoll_uring_init_perfect_locality();
                break;
            case 1:
                printf("enable epoll busy polling\n");
                busy_polling_enabled = 1;
                break;
            case 2:
                printf("enable lyco on %s\n", optarg);
                lyco_nic = optarg;
                break;
            default:
                perror("unrecognized argument");
        }
    }

    return 0;
}

int mux_init(struct mux_initializer *initializer) {
    printf("use epoll_uring backend\n");
    mux_backend = MUX_BACKEND_EPOLL_URING;
    construct_argv(initializer);
    return epoll_uring_init_global(backend_argc, backend_argv);
}

int mux_fini(void) {
    return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER *initializer) {
    (void)initializer;
    return 0;
}

int mux_listen_postprocess(int sockfd) {
    if (perfect_locality_enabled) {
        // Only the first socket in the SO_REUSEPORT group needs the BPF program
        // The program is shared across all sockets in the group
        if (!bpf_loaded) {
            insert_locality_bpf_program(sockfd);
            bpf_loaded = 1;
        }

        __u32 current_cpu = sched_getcpu();
        __u64 socket = sockfd;

        fprintf(stderr, "[thread %d] assign cpu %u to socket %llu\n", gettid(), current_cpu,
                socket);

        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));

        attr.map_fd = portreuse_map;
        attr.key = (__u64)(&current_cpu);
        attr.value = (__u64)(&socket);
        attr.flags = BPF_ANY;
        int ret = syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
        if (ret < 0) {
            fprintf(stderr, "fail to update the SOCKARRAY map %d: ret: %d, errno: %d\n", portreuse_map, ret, errno);
            return ret;
        }
    }
    return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER *initializer) {
    int ret = 0;
    if (lyco_nic) {
        int ifindex = if_nametoindex(lyco_nic);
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
    if (busy_polling_enabled) {
        return 0;
    } else {
        return timeout;
    }
}

int mux_sync(void) {
    return 0;
}

int mux_socket(int domain, int type, int protocol) {
    return socket(domain, type, protocol);
}

int mux_close(int sockfd) {
    int rc = close(sockfd);
    return rc;
}

int mux_shutdown(int sockfd, int how) {
    return shutdown(sockfd, how);
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int rc = bind(sockfd, addr, addrlen);
    return rc;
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
    int effective_timeout = busy_polling_enabled ? 0 : timeout;
    int rc = epoll_wait(epfd, events, maxevents, effective_timeout);
    return rc;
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
    int ret = io_uring_register_files_sparse(&ring->ring, nr_files);
    return ret;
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
        void *raw = io_uring_cqe_get_data(cqe);
        cqes[count].user_data = raw;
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
