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
#include "mux_trace.h"

#ifdef MUX_LATENCY_TRACE
static uint32_t epoll_uring_trace_next_wid = 0;
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
static _Thread_local int mux_trace_tls_attempted = 0;

static inline struct mux_trace_worker *epoll_uring_trace_worker(void) {
    if (__builtin_expect(!mux_trace_tls_attempted, 0)) {
        mux_trace_tls_attempted = 1;
        if (mux_trace_enabled()) {
            uint32_t wid = __atomic_fetch_add(&epoll_uring_trace_next_wid, 1U, __ATOMIC_RELAXED);
            mux_trace_tls = mux_trace_worker_init(wid, "epoll_uring");
        }
    }
    return mux_trace_tls;
}

#define URING_TRACE_FREE_END UINT32_MAX

enum uring_trace_op_kind {
    URING_TRACE_RECV = 1,
    URING_TRACE_ACCEPT = 2,
    URING_TRACE_SEND = 3,
};

struct uring_trace_op {
    void *user_data;
    struct sockaddr *accept_addr;
    socklen_t *accept_addrlen;
    int real_fd;
    int listen_fd;
    int flags;
    uint32_t next_free;
    uint8_t kind;
    uint8_t reaped;
    uint8_t pad[2];
    uint32_t send_len;  /* URING_TRACE_SEND: the bytes the send hook counted at SQE prep */
    uint8_t pad2[16];
};

_Static_assert(sizeof(struct uring_trace_op) == 64,
               "uring_trace_op must be 64 bytes");
#endif

struct mux_ring {
    struct io_uring ring;
#ifdef MUX_LATENCY_TRACE
    int *fixed_fds;
    unsigned nr_fixed_files;
    struct uring_trace_op *ops;
    uint32_t ops_cap;
    uint32_t ops_free_head;
    uint32_t pending_sends;
#endif
};

#ifdef MUX_LATENCY_TRACE
static inline struct uring_trace_op *uring_trace_op_alloc(struct mux_ring *ring) {
    if (!ring->ops || ring->ops_free_head == URING_TRACE_FREE_END)
        return NULL;
    uint32_t idx = ring->ops_free_head;
    struct uring_trace_op *op = &ring->ops[idx];
    ring->ops_free_head = op->next_free;
    op->next_free = URING_TRACE_FREE_END;
    op->reaped = 0;
    return op;
}

static inline void uring_trace_op_free(struct mux_ring *ring, struct uring_trace_op *op) {
    uint32_t idx = (uint32_t)(op - ring->ops);
    op->kind = 0;
    op->reaped = 0;
    op->next_free = ring->ops_free_head;
    ring->ops_free_head = idx;
}

static inline struct uring_trace_op *uring_trace_op_from_ptr(struct mux_ring *ring, void *ptr) {
    if (!ring->ops || !ptr)
        return NULL;
    uintptr_t p = (uintptr_t)ptr;
    uintptr_t base = (uintptr_t)ring->ops;
    uintptr_t end = (uintptr_t)(ring->ops + ring->ops_cap);
    if (p >= base && p < end && ((p - base) & (sizeof(*ring->ops) - 1U)) == 0)
        return (struct uring_trace_op *)ptr;
    return NULL;
}

static uint64_t uring_trace_send_untracked;

static inline int uring_trace_resolve_fd(struct mux_ring *ring, int fd, int fixed_file) {
    if (!fixed_file)
        return fd;
    if (ring->fixed_fds && fd >= 0 && (unsigned)fd < ring->nr_fixed_files)
        return ring->fixed_fds[fd];
    return -1;
}
#endif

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
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) {
        mux_trace_worker_fini(mux_trace_tls);
        mux_trace_tls = NULL;
    }
#endif
    return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER *initializer) {
#ifdef MUX_LATENCY_TRACE
    if (!mux_trace_tls_attempted && mux_trace_enabled()) {
        mux_trace_tls_attempted = 1;
        uint32_t wid = (initializer && initializer->index >= 0)
            ? (uint32_t)initializer->index
            : __atomic_fetch_add(&epoll_uring_trace_next_wid, 1U, __ATOMIC_RELAXED);
        uint32_t cur = __atomic_load_n(&epoll_uring_trace_next_wid, __ATOMIC_RELAXED);
        while (cur <= wid &&
               !__atomic_compare_exchange_n(&epoll_uring_trace_next_wid, &cur, wid + 1U,
                                            1, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
        }
        mux_trace_tls = mux_trace_worker_init(wid, "epoll_uring");
    }
#else
    (void)initializer;
#endif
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
#ifdef MUX_LATENCY_TRACE
    if (rc == 0 && mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_on_close(mux_trace_tls, sockfd);
        errno = saved_errno;
    }
#endif
    return rc;
}

int mux_shutdown(int sockfd, int how) {
    return shutdown(sockfd, how);
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int rc = bind(sockfd, addr, addrlen);
#ifdef MUX_LATENCY_TRACE
    if (rc == 0) {
        int saved_errno = errno;
        struct mux_trace_worker *tw = epoll_uring_trace_worker();
        if (tw) {
            mux_trace_on_bind(tw, sockfd, addr, addrlen);
        }
        errno = saved_errno;
    }
#endif
    return rc;
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    return connect(sockfd, addr, addrlen);
}

int mux_listen(int sockfd, int backlog) {
    return listen(sockfd, backlog);
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    struct sockaddr_storage peer_ss;
    socklen_t peer_len = sizeof(peer_ss);
    struct sockaddr *use_addr = addr ? addr : (tw ? (struct sockaddr *)&peer_ss : NULL);
    socklen_t *use_len = addr ? addrlen : (tw ? &peer_len : NULL);
    int rc = accept(sockfd, use_addr, use_len);
    if (rc >= 0 && tw) {
        int saved_errno = errno;
        struct sockaddr_storage local_ss;
        socklen_t local_len = sizeof(local_ss);
        const struct sockaddr *local_p = NULL;
        if (getsockname(rc, (struct sockaddr *)&local_ss, &local_len) == 0) {
            local_p = (const struct sockaddr *)&local_ss;
        }
        mux_trace_on_accept(tw, sockfd, rc, use_addr, use_len ? *use_len : 0,
                            local_p, local_len);
        errno = saved_errno;
    }
    return rc;
#else
    return accept(sockfd, addr, addrlen);
#endif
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
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    if (tw && effective_timeout != 0) {
        mux_trace_idle_enter(tw);
    }
#endif
    int rc = epoll_wait(epfd, events, maxevents, effective_timeout);
#ifdef MUX_LATENCY_TRACE
    if (tw) {
        if (effective_timeout != 0) {
            int saved_errno = errno;
            mux_trace_idle_exit(tw);
            if (rc > 0) {
                mux_trace_on_epoll_ret(tw, rc);
            }
            errno = saved_errno;
        } else if (rc >= 0) {
            mux_trace_on_epoll_poll_ret(tw, rc);
        }
    }
#endif
    return rc;
}

int mux_socket_process_error(int fd) {
    return 0;
}

ssize_t mux_read(int fd, void *buf, size_t count) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
    ssize_t rc = read(fd, buf, count);
    if (tw && rc > 0) {
        mux_trace_on_recv(tw, fd, rc, t_enter);
    }
    return rc;
#else
    return read(fd, buf, count);
#endif
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
    ssize_t rc = recv(sockfd, buf, len, flags);
    if (tw && rc > 0 && !(flags & MSG_PEEK)) {
        mux_trace_on_recv(tw, sockfd, rc, t_enter);
    }
    return rc;
#else
    return recv(sockfd, buf, len, flags);
#endif
}

ssize_t mux_readv(int fd, const struct iovec *iov, int iovcnt) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
    ssize_t rc = readv(fd, iov, iovcnt);
    if (tw && rc > 0) {
        mux_trace_on_recv(tw, fd, rc, t_enter);
    }
    return rc;
#else
    return readv(fd, iov, iovcnt);
#endif
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags,
                     struct sockaddr *src_addr, socklen_t *addrlen) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
    ssize_t rc = recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
    if (tw && rc > 0 && !(flags & MSG_PEEK)) {
        mux_trace_on_recv(tw, sockfd, rc, t_enter);
    }
    return rc;
#else
    return recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
#endif
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
    ssize_t rc = recvmsg(sockfd, msg, flags);
    if (tw && rc > 0 && !(flags & MSG_PEEK)) {
        mux_trace_on_recv(tw, sockfd, rc, t_enter);
    }
    return rc;
#else
    return recvmsg(sockfd, msg, flags);
#endif
}

ssize_t mux_write(int fd, const void *buf, size_t count) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
    ssize_t rc = write(fd, buf, count);
    if (tw && rc > 0) {
        mux_trace_on_send(tw, fd, rc, t_enter);
    }
    return rc;
#else
    return write(fd, buf, count);
#endif
}

ssize_t mux_writev(int fd, const struct iovec *iov, int iovcnt) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
    ssize_t rc = writev(fd, iov, iovcnt);
    if (tw && rc > 0) {
        mux_trace_on_send(tw, fd, rc, t_enter);
    }
    return rc;
#else
    return writev(fd, iov, iovcnt);
#endif
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
    ssize_t rc = send(sockfd, buf, len, flags);
    if (tw && rc > 0) {
        mux_trace_on_send(tw, sockfd, rc, t_enter);
    }
    return rc;
#else
    return send(sockfd, buf, len, flags);
#endif
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags,
                   const struct sockaddr *dest_addr, socklen_t addrlen) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
    ssize_t rc = sendto(sockfd, buf, len, flags, dest_addr, addrlen);
    if (tw && rc > 0) {
        mux_trace_on_send(tw, sockfd, rc, t_enter);
    }
    return rc;
#else
    return sendto(sockfd, buf, len, flags, dest_addr, addrlen);
#endif
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
    ssize_t rc = sendmsg(sockfd, msg, flags);
    if (tw && rc > 0) {
        mux_trace_on_send(tw, sockfd, rc, t_enter);
    }
    return rc;
#else
    return sendmsg(sockfd, msg, flags);
#endif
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

#ifdef MUX_LATENCY_TRACE
    if (mux_trace_enabled()) {
        uint32_t cap = ring->ring.cq.ring_entries ? ring->ring.cq.ring_entries * 2U : entries * 4U;
        if (cap < 4096U)
            cap = 4096U;
        ring->ops = calloc(cap, sizeof(*ring->ops));
        if (ring->ops) {
            for (uint32_t i = 0; i + 1 < cap; ++i)
                ring->ops[i].next_free = i + 1;
            ring->ops[cap - 1].next_free = URING_TRACE_FREE_END;
            ring->ops_cap = cap;
            ring->ops_free_head = 0;
        }
    }
#endif

    return ring;
}

void mux_ring_destroy(struct mux_ring *ring) {
    if (ring) {
#ifdef MUX_LATENCY_TRACE
        free(ring->fixed_fds);
        free(ring->ops);
#endif
        io_uring_queue_exit(&ring->ring);
        free(ring);
    }
}

int mux_ring_register_files(struct mux_ring *ring, unsigned nr_files) {
    int ret = io_uring_register_files_sparse(&ring->ring, nr_files);
#ifdef MUX_LATENCY_TRACE
    if (ret == 0 && mux_trace_enabled() && nr_files > 0) {
        free(ring->fixed_fds);
        ring->fixed_fds = malloc((size_t)nr_files * sizeof(int));
        if (ring->fixed_fds) {
            for (unsigned i = 0; i < nr_files; ++i)
                ring->fixed_fds[i] = -1;
            ring->nr_fixed_files = nr_files;
        } else {
            ring->nr_fixed_files = 0;
        }
    }
#endif
    return ret;
}

int mux_ring_update_file(struct mux_ring *ring, unsigned index, int fd) {
    int ret = io_uring_register_files_update(&ring->ring, index, &fd, 1);
#ifdef MUX_LATENCY_TRACE
    if (ret == 1 && ring->fixed_fds && index < ring->nr_fixed_files) {
        ring->fixed_fds[index] = fd;
    }
#endif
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
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = ring->ops ? epoll_uring_trace_worker() : NULL;
    struct uring_trace_op *op = tw ? uring_trace_op_alloc(ring) : NULL;
    if (op) {
        op->user_data = user_data;
        op->accept_addr = NULL;
        op->accept_addrlen = NULL;
        op->real_fd = uring_trace_resolve_fd(ring, fd, fixed_file);
        op->listen_fd = -1;
        op->flags = flags;
        op->kind = URING_TRACE_RECV;
        io_uring_sqe_set_data(sqe, op);
    } else {
        io_uring_sqe_set_data(sqe, user_data);
    }
#else
    io_uring_sqe_set_data(sqe, user_data);
#endif
    return 0;
}

int mux_submit_send(struct mux_ring *ring, int fd, const void *buf, size_t len,
                    int flags, void *user_data, int fixed_file) {
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring->ring);
    if (!sqe)
        return -EAGAIN;

#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = ring->ops ? epoll_uring_trace_worker() : NULL;
    uint64_t t_enter = (tw && len > 0) ? mux_trace_rdtsc() : 0;
#endif
    io_uring_prep_send(sqe, fd, buf, len, flags);
    if (fixed_file)
        sqe->flags |= IOSQE_FIXED_FILE;
#ifdef MUX_LATENCY_TRACE
    /* The send hook counts len now; the completion takes back what a short or failed send left unsent
     * (the application resubmits it, counted again then). */
    struct uring_trace_op *op = (tw && len > 0 && len <= UINT32_MAX) ? uring_trace_op_alloc(ring) : NULL;
    if (op) {
        op->user_data = user_data;
        op->accept_addr = NULL;
        op->accept_addrlen = NULL;
        op->real_fd = uring_trace_resolve_fd(ring, fd, fixed_file);
        op->listen_fd = -1;
        op->flags = flags;
        op->kind = URING_TRACE_SEND;
        op->send_len = (uint32_t)len;
        io_uring_sqe_set_data(sqe, op);
    } else {
        io_uring_sqe_set_data(sqe, user_data);
        if (tw && len > 0 && !uring_trace_send_untracked++)
            fprintf(stderr, "epoll_uring: no trace slot for a send: a short send of it would leave "
                    "the tracer's TX count %zu bytes high\n", len);
    }
    if (tw && len > 0) {
        int real_fd = uring_trace_resolve_fd(ring, fd, fixed_file);
        if (real_fd >= 0) {
            mux_trace_on_send(tw, real_fd, (ssize_t)len, t_enter);
        }
        ring->pending_sends++;
    }
#else
    io_uring_sqe_set_data(sqe, user_data);
#endif
    return 0;
}

int mux_submit_accept(struct mux_ring *ring, int fd,
                      struct sockaddr *addr, socklen_t *addrlen,
                      int flags, void *user_data) {
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring->ring);
    if (!sqe)
        return -EAGAIN;

    io_uring_prep_accept(sqe, fd, addr, addrlen, flags);
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = ring->ops ? epoll_uring_trace_worker() : NULL;
    struct uring_trace_op *op = tw ? uring_trace_op_alloc(ring) : NULL;
    if (op) {
        op->user_data = user_data;
        op->accept_addr = addr;
        op->accept_addrlen = addrlen;
        op->real_fd = -1;
        op->listen_fd = fd;
        op->flags = flags;
        op->kind = URING_TRACE_ACCEPT;
        io_uring_sqe_set_data(sqe, op);
    } else {
        io_uring_sqe_set_data(sqe, user_data);
    }
#else
    io_uring_sqe_set_data(sqe, user_data);
#endif
    return 0;
}

int mux_ring_submit(struct mux_ring *ring) {
#ifdef MUX_LATENCY_TRACE
    if (ring->pending_sends > 0 && ring->ops) {
        struct mux_trace_worker *tw = epoll_uring_trace_worker();
        if (tw) {
            uint64_t t_enter = mux_trace_rdtsc();
            int rc = io_uring_submit(&ring->ring);
            ring->pending_sends = 0;
            if (rc > 0)
                mux_trace_on_tx_submit(tw, t_enter, (uint32_t)rc);
            return rc;
        }
    }
    ring->pending_sends = 0;
#endif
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
#ifdef MUX_LATENCY_TRACE
        struct uring_trace_op *op = uring_trace_op_from_ptr(ring, raw);
        if (op) {
            if (!op->reaped) {
                op->reaped = 1;
                struct mux_trace_worker *tw = epoll_uring_trace_worker();
                if (tw) {
                    if (op->kind == URING_TRACE_RECV) {
                        if (cqe->res > 0 && !(op->flags & MSG_PEEK)) {
                            uint64_t t_reap = mux_trace_rdtsc();
                            mux_trace_on_recv(tw, op->real_fd, cqe->res, t_reap);
                        }
                    } else if (op->kind == URING_TRACE_SEND) {
                        if (op->real_fd >= 0 && cqe->res < (int32_t)op->send_len)
                            mux_trace_on_send_unsent(tw, op->real_fd,
                                                     op->send_len - (uint32_t)(cqe->res > 0 ? cqe->res : 0));
                    } else if (op->kind == URING_TRACE_ACCEPT) {
                        if (cqe->res >= 0) {
                            struct sockaddr_storage peer_ss, local_ss;
                            socklen_t peer_len = sizeof(peer_ss);
                            socklen_t local_len = sizeof(local_ss);
                            const struct sockaddr *peer_p = op->accept_addr;
                            socklen_t use_peer_len = (op->accept_addr && op->accept_addrlen)
                                ? *op->accept_addrlen : 0;
                            if (!peer_p && getpeername(cqe->res, (struct sockaddr *)&peer_ss, &peer_len) == 0) {
                                peer_p = (const struct sockaddr *)&peer_ss;
                                use_peer_len = peer_len;
                            }
                            const struct sockaddr *local_p = NULL;
                            if (getsockname(cqe->res, (struct sockaddr *)&local_ss, &local_len) == 0) {
                                local_p = (const struct sockaddr *)&local_ss;
                            }
                            mux_trace_on_accept(tw, op->listen_fd, cqe->res,
                                                peer_p, use_peer_len, local_p, local_len);
                        }
                    }
                }
            }
            cqes[count].user_data = op->user_data;
        } else {
            cqes[count].user_data = raw;
        }
#else
        cqes[count].user_data = raw;
#endif
        cqes[count].res = cqe->res;
        cqes[count].flags = cqe->flags;
        count++;
    }

    return count;
}

int mux_ring_wait(struct mux_ring *ring, struct mux_cqe *cqes, unsigned max_cqes) {
    struct io_uring_cqe *cqe;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = epoll_uring_trace_worker();
    int blocked = (tw != NULL && io_uring_cq_ready(&ring->ring) == 0);
    if (blocked) {
        mux_trace_idle_enter(tw);
    }
#endif
    int ret = io_uring_wait_cqe(&ring->ring, &cqe);
#ifdef MUX_LATENCY_TRACE
    if (blocked) {
        mux_trace_idle_exit(tw);
    }
#endif
    if (ret < 0)
        return ret;

    return mux_ring_poll(ring, cqes, max_cqes);
}

void mux_ring_cq_advance(struct mux_ring *ring, unsigned n) {
#ifdef MUX_LATENCY_TRACE
    if (ring && ring->ops && n > 0) {
        struct io_uring_cqe *cqe;
        unsigned head;
        unsigned seen = 0;
        io_uring_for_each_cqe(&ring->ring, head, cqe) {
            if (seen >= n)
                break;
            void *raw = io_uring_cqe_get_data(cqe);
            struct uring_trace_op *op = uring_trace_op_from_ptr(ring, raw);
            if (op && op->kind != 0) {
                uring_trace_op_free(ring, op);
            }
            seen++;
        }
    }
#endif
    io_uring_cq_advance(&ring->ring, n);
}

unsigned mux_ring_sq_pending(struct mux_ring *ring) {
    return io_uring_sq_ready(&ring->ring);
}

unsigned mux_ring_cq_ready(struct mux_ring *ring) {
    return io_uring_cq_ready(&ring->ring);
}

#endif
