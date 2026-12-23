#if defined (USE_TAS)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include<errno.h>
#include<sched.h>
#include<stdarg.h>
#include<stdio.h>
#include<tas_sockets.h>
#include<rte_eal.h>
#include<rte_lcore.h>

#include "socket_mux.h"
#include "socket_profile.h"
#include "internal.h"
#ifdef STACKBENCH_USEFUL_CPU
#include <useful_app.h>
#endif
#ifdef MUX_LATENCY_TRACE
#include <netinet/in.h>
#include <pthread.h>
#include "mux_trace.h"

static uint32_t tas_trace_next_wid = 0;
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
static _Thread_local int mux_trace_tls_attempted = 0;
static pthread_key_t tas_trace_key;
static pthread_once_t tas_trace_key_once = PTHREAD_ONCE_INIT;
static int tas_trace_key_ready = 0;

static void tas_trace_thread_fini(void *arg) {
    struct mux_trace_worker *tw = (struct mux_trace_worker *)arg;
    if (tw) {
        mux_trace_worker_fini(tw);
        if (mux_trace_tls == tw) {
            mux_trace_tls = NULL;
            mux_trace_tls_attempted = 0;
        }
    }
}

static void tas_trace_key_init(void) {
    if (pthread_key_create(&tas_trace_key, tas_trace_thread_fini) == 0) {
        tas_trace_key_ready = 1;
    }
}

static inline struct mux_trace_worker *tas_trace_worker(void) {
    if (__builtin_expect(!mux_trace_tls_attempted, 0)) {
        int saved_errno = errno;
        mux_trace_tls_attempted = 1;
        if (mux_trace_enabled()) {
            uint32_t wid = __atomic_fetch_add(&tas_trace_next_wid, 1U, __ATOMIC_RELAXED);
            mux_trace_tls = mux_trace_worker_init(wid, "tas");
            if (mux_trace_tls) {
                pthread_once(&tas_trace_key_once, tas_trace_key_init);
                if (tas_trace_key_ready) {
                    pthread_setspecific(tas_trace_key, mux_trace_tls);
                }
            }
        }
        errno = saved_errno;
    }
    return mux_trace_tls;
}

static void tas_trace_fini_tls(void) {
    if (mux_trace_tls) {
        if (tas_trace_key_ready) {
            pthread_setspecific(tas_trace_key, NULL);
        }
        mux_trace_worker_fini(mux_trace_tls);
        mux_trace_tls = NULL;
    }
    mux_trace_tls_attempted = 0;
}
#endif

void* mux_context = NULL;

/* EAL init pins the calling thread, its main lcore, to the lowest CPU of the
 * -c mask; orig_cpuset is the caller's affinity before that. */
static int tas_eal_init(struct mux_initializer *initializer, cpu_set_t *orig_cpuset) {
    printf("use TAS backend\n");
    mux_backend = MUX_BACKEND_TAS;
    construct_argv(initializer);

    int ret = tas_init();
    if (ret != 0) {
        return ret;
    }

    cpu_set_t cpuset;
    char hex_string[20];

    if (sched_getaffinity(0, sizeof(*orig_cpuset), orig_cpuset) < 0) {
        perror("sched_getaffinity");
        exit(-1);
    }

    cpuset = *orig_cpuset;
    if (CPU_COUNT(&cpuset) > 1) {
        CPU_CLR(0, &cpuset);
    }
    cpu_set_to_hex_string(&cpuset, hex_string, sizeof(hex_string));

    int dpdk_argc = 6;
    char* dpdk_argv[] = {
        "tas",
        "--no-pci",
        "--proc-type",
        "secondary",
        "-c",
        hex_string,
    };
    return rte_eal_init(dpdk_argc, dpdk_argv);
}

/* SPDK calls this directly and runs its main reactor on the calling thread:
 * keep it on the main lcore's CPU. */
int mux_init(struct mux_initializer *initializer) {
    cpu_set_t orig_cpuset;
    int ret = tas_eal_init(initializer, &orig_cpuset);
    if (ret < 0) {
        return ret;
    }

    rte_cpuset_t main_cpuset = rte_lcore_cpuset(rte_get_main_lcore());
    if (sched_setaffinity(0, sizeof(main_cpuset), &main_cpuset) < 0) {
        perror("sched_setaffinity");
        return -1;
    }

    return ret;
}

/* The executor's controller: workers it creates without a CPU inherit its
 * affinity, so it gets back the one it had before EAL init. */
int mux_tas_executor_init(struct mux_initializer *initializer) {
    cpu_set_t orig_cpuset;
    int ret = tas_eal_init(initializer, &orig_cpuset);
    if (ret < 0) {
        return ret;
    }

    if (sched_setaffinity(0, sizeof(orig_cpuset), &orig_cpuset) < 0) {
        perror("sched_setaffinity");
        return -1;
    }

    return ret;
}

int mux_fini() {
#ifdef MUX_LATENCY_TRACE
    tas_trace_fini_tls();
#endif
#ifdef STACKBENCH_USEFUL_CPU
    useful_app_print();
#endif
    return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER* initializer) {
    if (initializer->context_opaque) {
        tas_import_context(initializer->context_opaque);
    }
#ifdef MUX_LATENCY_TRACE
    (void)tas_trace_worker();
#endif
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
    tas_sync();
    return 0;
}

int mux_socket_process_error(int fd) {
  return 1;
}

int mux_socket(int domain, int type, int protocol) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_socket(domain, type, protocol);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_close(int sockfd) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_close(sockfd);
#ifdef MUX_LATENCY_TRACE
    if (rc == 0 && mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_on_close(mux_trace_tls, sockfd);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_shutdown(int sockfd, int how) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_shutdown(sockfd, how);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_bind(sockfd, addr, addrlen);
#ifdef MUX_LATENCY_TRACE
    if (rc == 0) {
        struct mux_trace_worker *tw = tas_trace_worker();
        if (tw) {
            int saved_errno = errno;
            mux_trace_on_bind(tw, sockfd, addr, addrlen);
            errno = saved_errno;
        }
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_connect(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_listen(int sockfd, int backlog) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_listen(sockfd, backlog);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    struct sockaddr_storage peer_ss;
    socklen_t peer_len = sizeof(peer_ss);
    struct sockaddr *use_addr = addr ? addr : (tw ? (struct sockaddr *)&peer_ss : NULL);
    socklen_t *use_len = addr ? addrlen : (tw ? &peer_len : NULL);
    int rc = tas_accept(sockfd, use_addr, use_len);
    if (rc >= 0 && tw) {
        int saved_errno = errno;
        const struct sockaddr *peer_p = (use_addr && use_len) ? use_addr : NULL;
        socklen_t p_len = (use_addr && use_len) ? *use_len : 0;
        if (!peer_p || p_len < (socklen_t)sizeof(struct sockaddr_in)) {
            peer_len = sizeof(peer_ss);
            if (tas_getpeername(rc, (struct sockaddr *)&peer_ss, &peer_len) == 0) {
                peer_p = (const struct sockaddr *)&peer_ss;
                p_len = peer_len;
            }
        }
        struct sockaddr_storage local_ss;
        socklen_t local_len = sizeof(local_ss);
        const struct sockaddr *local_p = NULL;
        if (tas_getsockname(rc, (struct sockaddr *)&local_ss, &local_len) == 0) {
            local_p = (const struct sockaddr *)&local_ss;
        }
        mux_trace_on_accept(tw, sockfd, rc, peer_p, p_len, local_p, local_len);
        errno = saved_errno;
    }
#else
    int rc = tas_accept(sockfd, addr, addrlen);
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_fcntl(int sockfd, int cmd, ...) {
    va_list args;
    int ret;
    LIKWID_SWITCH_TO_STACK_REGION;

    va_start(args, cmd);
    ret = tas_vfcntl(sockfd, cmd, args);
    va_end(args);

    LIKWID_EXIT_FROM_STACK_REGION;
    return ret;
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_getsockopt(sockfd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_setsockopt(sockfd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_getsockname(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
  return -1;
}

int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_getpeername(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_read(int fd, void *buf, size_t count) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_read(fd, buf, count);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_recv(tw, fd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_readv(int fd, const struct iovec *iov, int iovcnt) {
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
    ssize_t rc = tas_readv(fd, iov, iovcnt);
    if (tw && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_recv(tw, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return tas_readv(fd, iov, iovcnt);
#endif
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_recv(sockfd, buf, len, flags);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0 && !(flags & MSG_PEEK)) {
        int saved_errno = errno;
        mux_trace_on_recv(tw, sockfd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0 && !(flags & MSG_PEEK)) {
        int saved_errno = errno;
        mux_trace_on_recv(tw, sockfd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_recvmsg(sockfd, msg, flags);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0 && !(flags & MSG_PEEK)) {
        int saved_errno = errno;
        mux_trace_on_recv(tw, sockfd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_write(int fd, const void *buf, size_t count) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_write(fd, buf, count);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(tw, fd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_writev(int fd, const struct iovec *iov, int iovcnt) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_writev(fd, iov, iovcnt);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(tw, fd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_send(sockfd, buf, len, flags);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(tw, sockfd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(tw, sockfd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
    int rc = tas_sendmsg(sockfd, msg, flags);
#ifdef MUX_LATENCY_TRACE
    if (tw && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(tw, sockfd, rc, t_enter);
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_epoll_create(int size) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_epoll_create(size);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_epoll_create1(int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_epoll_create1(flags);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_epoll_ctl(epfd, op, fd, event);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = tas_trace_worker();
    if (tw && timeout != 0) {
        int saved_errno = errno;
        mux_trace_idle_enter(tw);
        errno = saved_errno;
    }
#endif
    int rc = tas_epoll_wait(epfd, events, maxevents, timeout);
#ifdef MUX_LATENCY_TRACE
    if (tw) {
        int saved_errno = errno;
        if (timeout != 0) {
            mux_trace_idle_exit(tw);
            if (rc > 0) {
                mux_trace_on_epoll_ret(tw, rc);
            }
        } else if (rc >= 0) {
            mux_trace_on_epoll_poll_ret(tw, rc);
        }
        errno = saved_errno;
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_import_context(void *opaque) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_import_context(opaque);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

void* mux_export_context(void) {
    return tas_export_context();
}
#endif
