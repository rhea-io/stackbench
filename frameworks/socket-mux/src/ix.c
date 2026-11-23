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
#ifdef MUX_LATENCY_TRACE
#include <pthread.h>
#include "mux_trace.h"
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
static pthread_key_t ix_trace_key;
static pthread_once_t ix_trace_key_once = PTHREAD_ONCE_INIT;
static int ix_trace_key_ready = 0;

static void ix_trace_thread_fini(void *arg) {
    struct mux_trace_worker *tw = (struct mux_trace_worker *)arg;
    if (tw) {
        mux_trace_worker_fini(tw);
        if (mux_trace_tls == tw) mux_trace_tls = NULL;
    }
}

static void ix_trace_key_init(void) {
    if (pthread_key_create(&ix_trace_key, ix_trace_thread_fini) == 0) {
        ix_trace_key_ready = 1;
    }
}

static void ix_trace_fini_tls(void) {
    if (mux_trace_tls) {
        if (ix_trace_key_ready) pthread_setspecific(ix_trace_key, NULL);
        mux_trace_worker_fini(mux_trace_tls);
        mux_trace_tls = NULL;
    }
}
#endif

int mux_init(struct mux_initializer *initializer) {
    printf("use IX backend\n");
    mux_backend = MUX_BACKEND_IX;
    construct_argv(initializer);
    return ix_init_global(backend_argc, backend_argv);
}

int mux_fini() {
#ifdef MUX_LATENCY_TRACE
    ix_trace_fini_tls();
#endif
    mux_context_fini();
    return 0;
}

int mux_ix_worker_fini(void) {
    if (mux_context_index() < 0) {
        errno = ENOTSUP;
        return -1;
    }
#ifdef MUX_LATENCY_TRACE
    ix_trace_fini_tls();
#endif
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
#ifdef MUX_LATENCY_TRACE
    mux_trace_tls = mux_trace_worker_init((uint32_t)initializer->index, "ix");
    if (mux_trace_tls) {
        pthread_once(&ix_trace_key_once, ix_trace_key_init);
        if (ix_trace_key_ready) pthread_setspecific(ix_trace_key, mux_trace_tls);
    }
#endif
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
#ifdef MUX_LATENCY_TRACE
    if (rc == 0 && mux_trace_tls) mux_trace_on_close(mux_trace_tls, sockfd);
#endif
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
#ifdef MUX_LATENCY_TRACE
    if (rc == 0 && mux_trace_tls) mux_trace_on_bind(mux_trace_tls, sockfd, addr, addrlen);
#endif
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
#ifdef MUX_LATENCY_TRACE
    struct sockaddr_storage peer_ss;
    socklen_t peer_len = sizeof(peer_ss);
    struct sockaddr *use_addr = addr ? addr : (mux_trace_tls ? (struct sockaddr *)&peer_ss : NULL);
    socklen_t *use_len = addr ? addrlen : (mux_trace_tls ? &peer_len : NULL);
    int rc = ix_accept(sockfd, use_addr, use_len);
    if (rc < 0 && errno < 0) errno = -errno;
    if (rc >= 0 && mux_trace_tls) {
        const struct sockaddr *peer_p = (use_addr && use_len) ? use_addr : NULL;
        socklen_t p_len = (use_addr && use_len) ? *use_len : 0;
        if (!peer_p || p_len < (socklen_t)sizeof(struct sockaddr_in)) {
            peer_len = sizeof(peer_ss);
            if (ix_getpeername(rc, (struct sockaddr *)&peer_ss, &peer_len) == 0) {
                peer_p = (const struct sockaddr *)&peer_ss;
                p_len = peer_len;
            }
        }
        struct sockaddr_storage local_ss;
        socklen_t local_len = sizeof(local_ss);
        const struct sockaddr *local_p = NULL;
        if (ix_getsockname(rc, (struct sockaddr *)&local_ss, &local_len) == 0) {
            local_p = (const struct sockaddr *)&local_ss;
        }
        mux_trace_on_accept(mux_trace_tls, sockfd, rc, peer_p, p_len, local_p, local_len);
    }
#else
    int rc = ix_accept(sockfd, addr, addrlen);
    if (rc < 0 && errno < 0) errno = -errno;
#endif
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = ix_read(sockfd, buf, count);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_recv(mux_trace_tls, sockfd, rc, t_enter);
#endif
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

#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    ssize_t rc = ix_recvmsg(sockfd, &msg, 0);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_recv(mux_trace_tls, sockfd, rc, t_enter);
#endif
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (mux_trace_tls && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    int rc = ix_recv(sockfd, buf, len, flags);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0 && !(flags & MSG_PEEK)) {
        mux_trace_on_recv(mux_trace_tls, sockfd, rc, t_enter);
    }
#endif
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (mux_trace_tls && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    int rc = ix_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0 && !(flags & MSG_PEEK)) {
        mux_trace_on_recv(mux_trace_tls, sockfd, rc, t_enter);
    }
#endif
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (mux_trace_tls && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    int rc = ix_recvmsg(sockfd, msg, flags);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0 && !(flags & MSG_PEEK)) {
        mux_trace_on_recv(mux_trace_tls, sockfd, rc, t_enter);
    }
#endif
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = ix_write(sockfd, buf, count);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, sockfd, rc, t_enter);
#endif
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = ix_writev(sockfd, iov, iovcnt);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, sockfd, rc, t_enter);
#endif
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = ix_send(sockfd, buf, len, flags);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, sockfd, rc, t_enter);
#endif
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = ix_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, sockfd, rc, t_enter);
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
        lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
    }
#endif
    return rc;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    ssize_t rc = ix_sendmsg(sockfd, msg, flags);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, sockfd, rc, t_enter);
#endif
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
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && timeout != 0) {
        mux_trace_idle_enter(mux_trace_tls);
    }
#endif
    int rc = ix_epoll_wait(epfd, events, maxevents, timeout);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) {
        if (timeout != 0) {
            mux_trace_idle_exit(mux_trace_tls);
            if (rc > 0) {
                mux_trace_on_epoll_ret(mux_trace_tls, rc);
            }
        } else if (rc >= 0) {
            mux_trace_on_epoll_poll_ret(mux_trace_tls, rc);
        }
    }
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getcpu() {
    return ix_get_coreid();
}

#endif
