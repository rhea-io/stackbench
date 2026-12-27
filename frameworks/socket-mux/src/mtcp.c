#if defined (USE_MTCP)
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <limits.h>
#include <signal.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include <mtcp_api.h>
#include <mtcp_epoll.h>

#include "mtcp.h"
#include "socket_profile.h"
#include "socket_mux.h"
#include "backend_context.h"
#ifdef MUX_LATENCY_TRACE
#include <pthread.h>
#include "mux_trace.h"
#endif

_Static_assert(EPOLL_CTL_ADD == (uint32_t)MTCP_EPOLL_CTL_ADD &&
               EPOLL_CTL_DEL == (uint32_t)MTCP_EPOLL_CTL_DEL &&
               EPOLL_CTL_MOD == (uint32_t)MTCP_EPOLL_CTL_MOD &&
               EPOLLIN == (uint32_t)MTCP_EPOLLIN && EPOLLOUT == (uint32_t)MTCP_EPOLLOUT &&
               EPOLLERR == (uint32_t)MTCP_EPOLLERR && EPOLLHUP == (uint32_t)MTCP_EPOLLHUP &&
               EPOLLRDHUP == (uint32_t)MTCP_EPOLLRDHUP && EPOLLPRI == (uint32_t)MTCP_EPOLLPRI &&
               EPOLLRDNORM == (uint32_t)MTCP_EPOLLRDNORM && EPOLLRDBAND == (uint32_t)MTCP_EPOLLRDBAND &&
               EPOLLWRNORM == (uint32_t)MTCP_EPOLLWRNORM && EPOLLWRBAND == (uint32_t)MTCP_EPOLLWRBAND &&
               EPOLLMSG == (uint32_t)MTCP_EPOLLMSG && EPOLLONESHOT == (uint32_t)MTCP_EPOLLONESHOT &&
               EPOLLET == (uint32_t)MTCP_EPOLLET, "mTCP epoll values differ");

__thread mctx_t mtcp_context;
static _Thread_local int network_epoll = -1;

/* mTCP reports a level-triggered condition once. It queues it again when
 * mtcp_recv(), mtcp_write() or mtcp_accept() leaves some of it, but not when the
 * application makes no such call: the socket then stays silent for ever.
 * mux_epoll_wait() asks again for those sockets alone; EPOLL_CTL_MOD looks at
 * their buffers. The engine's event data is the descriptor, the application's
 * stays here. */
enum { MAX_EVENTS = 512 };
struct interest {
    uint64_t data;
    uint32_t events;
    uint32_t unused; /* reported and not acted on since */
};
static _Thread_local struct interest *interests; /* by descriptor */
static _Thread_local int interest_count;
static _Thread_local int reported[MAX_EVENTS], reported_count;

/* An empty or full buffer (EAGAIN) is reported by the engine when it changes. */
static inline void event_used(int fd, uint32_t event, ssize_t rc) {
    if (fd >= 0 && fd < interest_count && (rc > 0 || (rc < 0 && errno == EAGAIN)))
        interests[fd].unused &= ~event;
}

static int ask_again(int epfd) {
    int count = reported_count;
    reported_count = 0;
    for (int i = 0; i < count; ++i) {
        struct interest *interest = &interests[reported[i]];
        if (!interest->unused) continue;
        interest->unused = 0;
        struct mtcp_epoll_event event = {.events = interest->events, .data.u64 = (uint64_t)reported[i]};
        if (mtcp_epoll_ctl(mtcp_context, epfd, MTCP_EPOLL_CTL_MOD, reported[i], &event)) return -1;
    }
    return 0;
}
#ifdef MUX_LATENCY_TRACE
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
static pthread_key_t mtcp_trace_key;
static pthread_once_t mtcp_trace_key_once = PTHREAD_ONCE_INIT;
static int mtcp_trace_key_ready = 0;

static void mtcp_trace_thread_fini(void *arg) {
    struct mux_trace_worker *tw = (struct mux_trace_worker *)arg;
    if (tw) {
        mux_trace_worker_fini(tw);
        if (mux_trace_tls == tw) mux_trace_tls = NULL;
    }
}

static void mtcp_trace_key_init(void) {
    if (pthread_key_create(&mtcp_trace_key, mtcp_trace_thread_fini) == 0) {
        mtcp_trace_key_ready = 1;
    }
}

static void mtcp_trace_fini_tls(void) {
    if (mux_trace_tls) {
        if (mtcp_trace_key_ready) pthread_setspecific(mtcp_trace_key, NULL);
        mux_trace_worker_fini(mux_trace_tls);
        mux_trace_tls = NULL;
    }
}
#endif

int mux_init(struct mux_initializer* initializer) {
    struct sigaction saved_sigint;
    int has_sigint;
    int rc;

    printf("use mTCP backend\n");
    mux_backend = MUX_BACKEND_MTCP;
    pin_control_thread();
    construct_argv(initializer);
    has_sigint = sigaction(SIGINT, NULL, &saved_sigint) == 0;
    rc = mtcp_init_main(backend_argc, backend_argv);
    if (rc == 0 && has_sigint)
        sigaction(SIGINT, &saved_sigint, NULL);
    return rc;
}

int mux_fini() {
#ifdef MUX_LATENCY_TRACE
    mtcp_trace_fini_tls();
#endif
    return mux_context_fini();
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER* initializer) {
    struct mtcp_conf conf;
    if (!initializer || initializer->index < 0) { errno = EINVAL; return -1; }
    if (mtcp_getconf(&conf)) return -1;
    if (initializer->index >= conf.num_cores) { errno = EINVAL; return -1; }
    if (mux_context_index() >= 0) {
        if (mux_context_index() == initializer->index) return 0;
        errno = EBUSY;
        return -1;
    }
    if (mux_context_init(initializer->index)) return -1;
    mtcp_context = mtcp_create_context(initializer->index);
    if (!mtcp_context) {
        int error = errno < 0 ? -errno : errno ? errno : EIO;
        mux_context_fini();
        errno = error;
        return -1;
    }
    if (mtcp_core_affinitize(initializer->index)) {
        int error = errno < 0 ? -errno : errno ? errno : EIO;
        mux_context_fini();
        errno = error;
        return -1;
    }
    /* Do not promote the app above its same-core mTCP network thread. */
#ifdef MUX_LATENCY_TRACE
    mux_trace_tls = mux_trace_worker_init((uint32_t)initializer->index, "mtcp");
    if (mux_trace_tls) {
        pthread_once(&mtcp_trace_key_once, mtcp_trace_key_init);
        if (mtcp_trace_key_ready) pthread_setspecific(mtcp_trace_key, mux_trace_tls);
    }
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
    return 0;
}

int mux_socket_process_error(int fd) {
    return 1;
}

int mux_socket(int domain, int type, int protocol) {
    if (mux_context_index() < 0) { errno = EPERM; return -1; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_socket(mtcp_context, domain, type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC), protocol);
    if (rc >= 0 && (type & SOCK_NONBLOCK) && mtcp_setsock_nonblock(mtcp_context, rc)) {
        int error = errno;
        mtcp_close(mtcp_context, rc);
        errno = error;
        rc = -1;
    }
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_close(int sockfd) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc;
    if (sockfd >= 0 && sockfd < interest_count) interests[sockfd].unused = 0;
    if (network_epoll >= 0 && sockfd == network_epoll) {
        /* Interests live on native sockets, not on the mTCP epoll object. */
        struct mtcp_conf conf;
        if (mtcp_getconf(&conf)) { rc = -1; goto out; }
        for (int fd = 0; fd < conf.max_concurrency; ++fd)
            if (fd != sockfd) mtcp_epoll_ctl(mtcp_context, sockfd, MTCP_EPOLL_CTL_DEL, fd, NULL);
        network_epoll = -1;
        free(interests);
        interests = NULL;
        interest_count = reported_count = 0;
        rc = 0;
        goto out;
    }
    /* mTCP's thread uses each listener and the epoll object until it ends, after
     * mtcp_destroy_context_wait() returned, but mtcp_close() frees them at once:
     * leave them open, without events. mtcp_connect() without an address changes
     * nothing and says ENOTSOCK of all that is no connection. */
    if (mtcp_connect(mtcp_context, sockfd, NULL, 0) && errno == ENOTSOCK) {
        if (network_epoll >= 0)
            mtcp_epoll_ctl(mtcp_context, network_epoll, MTCP_EPOLL_CTL_DEL, sockfd, NULL);
        rc = 0;
        goto out;
    }
    if (mtcp_getsock_abort(mtcp_context, sockfd) > 0) {
        /* SO_LINGER {1,0}: in every connection state, also after SHUT_WR or a
         * reset, the engine resets a connection the peer may still use and
         * the call releases the descriptor, even when the engine queue is
         * full (EAGAIN). Only a socket without a connection (ENOTCONN) or a
         * non-stream one (ENOTSOCK) keeps its descriptor for mtcp_close. */
        rc = mtcp_abort(mtcp_context, sockfd);
        if (!rc || (errno != ENOTCONN && errno != ENOTSOCK)) goto out;
    }
    rc = mtcp_close(mtcp_context, sockfd);
out:
#ifdef MUX_LATENCY_TRACE
    if (rc == 0 && mux_trace_tls) mux_trace_on_close(mux_trace_tls, sockfd);
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_shutdown(int sockfd, int how) {
    LIKWID_SWITCH_TO_STACK_REGION;
    /* Native write half-close: FIN follows all data accepted for sending,
     * later writes fail with EPIPE, received data stays readable until the
     * peer's FIN, and a repeated SHUT_WR returns 0. SHUT_RD and SHUT_RDWR
     * fail with EOPNOTSUPP, other values with EINVAL, and a socket without
     * a live connection (connecting, listening, reset or refused) with
     * ENOTCONN. */
    int rc = mtcp_shutdown(mtcp_context, sockfd, how);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_bind(mtcp_context, sockfd, addr, addrlen);
#ifdef MUX_LATENCY_TRACE
    if (rc == 0 && mux_trace_tls) mux_trace_on_bind(mux_trace_tls, sockfd, addr, addrlen);
#endif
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
    struct mtcp_conf conf;
    LIKWID_SWITCH_TO_STACK_REGION;
    if (backlog > 0 && mtcp_getconf(&conf) == 0 && backlog > conf.max_concurrency)
        backlog = conf.max_concurrency;
    int rc = mtcp_listen(mtcp_context, sockfd, backlog);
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
    int rc = mtcp_accept(mtcp_context, sockfd, use_addr, use_len);
#else
    int rc = mtcp_accept(mtcp_context, sockfd, addr, addrlen);
#endif
    /* mTCP enters the client's address as the new socket's own, and
     * mtcp_getsockname() returns it: enter the listener's. This fails only
     * once the context has ended (EPERM). */
    struct sockaddr_in local;
    socklen_t length = sizeof(local);
    if (rc >= 0 && (mtcp_getsockname(mtcp_context, sockfd, (struct sockaddr *)&local, &length) ||
                    mtcp_bind(mtcp_context, rc, (struct sockaddr *)&local, length)))
        rc = -1;
#ifdef MUX_LATENCY_TRACE
    if (rc >= 0 && mux_trace_tls) {
        const struct sockaddr *peer_p = (use_addr && use_len) ? use_addr : NULL;
        socklen_t p_len = (use_addr && use_len) ? *use_len : 0;
        if (!peer_p || p_len < (socklen_t)sizeof(struct sockaddr_in)) {
            peer_len = sizeof(peer_ss);
            if (mtcp_getpeername(mtcp_context, rc, (struct sockaddr *)&peer_ss, &peer_len) == 0) {
                peer_p = (const struct sockaddr *)&peer_ss;
                p_len = peer_len;
            }
        }
        struct sockaddr_storage local_ss;
        socklen_t local_len = sizeof(local_ss);
        const struct sockaddr *local_p = NULL;
        if (mtcp_getsockname(mtcp_context, rc, (struct sockaddr *)&local_ss, &local_len) == 0) {
            local_p = (const struct sockaddr *)&local_ss;
        }
        mux_trace_on_accept(mux_trace_tls, sockfd, rc, peer_p, p_len, local_p, local_len);
    }
#endif
    event_used(sockfd, EPOLLIN, rc < 0 ? rc : 1);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_fcntl(int sockfd, int cmd, ...) {
    va_list args;
    va_start(args, cmd);
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = -1;
    /* Engine-local handles do not survive exec. */
    if (cmd == F_GETFD) {
        rc = mtcp_getsock_nonblock(mtcp_context, sockfd);
        if (rc >= 0) rc = FD_CLOEXEC;
    } else if (cmd == F_SETFD) {
        int flags = va_arg(args, int);
        if (flags != FD_CLOEXEC) errno = ENOTSUP;
        else { rc = mtcp_getsock_nonblock(mtcp_context, sockfd); if (rc >= 0) rc = 0; }
    } else if (cmd == F_GETFL) {
        rc = mtcp_getsock_nonblock(mtcp_context, sockfd);
        if (rc >= 0) rc = O_RDWR | (rc ? O_NONBLOCK : 0);
    } else if (cmd == F_SETFL) {
        int flags = va_arg(args, int);
        if ((flags & ~(O_NONBLOCK | O_ACCMODE)) || !(flags & O_NONBLOCK))
            errno = ENOTSUP;
        else rc = mtcp_setsock_nonblock(mtcp_context, sockfd);
    } else errno = ENOTSUP;
    va_end(args);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {

    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_getsockopt(mtcp_context, sockfd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    if (!optval) { errno = EFAULT; return -1; }
    if ((level == SOL_SOCKET && (optname == SO_REUSEPORT ||
            optname == SO_REUSEADDR || optname == SO_RCVLOWAT)) ||
        (level == IPPROTO_TCP && optname == TCP_NODELAY)) {
        if (optlen < sizeof(int)) { errno = EINVAL; return -1; }
        int value;
        memcpy(&value, optval, sizeof(value));
        /* mTCP has per-context listener sharing, sends without Nagle, and
         * signals read readiness for any buffered byte. Accept only these
         * intrinsic settings, not unsupported attempts to change them. */
        if (!value || (optname == SO_RCVLOWAT && level == SOL_SOCKET && value != 1)) {
            errno = ENOTSUP;
            return -1;
        }
        /* The native call validates both the descriptor and socket type. */
        return mtcp_setsockopt(mtcp_context, sockfd, level, optname, optval, optlen);
    }
    if (level == SOL_SOCKET && optname == SO_LINGER) {
        if (optlen < sizeof(struct linger)) { errno = EINVAL; return -1; }
        struct linger linger;
        memcpy(&linger, optval, sizeof(linger));
        /* The backend implements abort-on-close only, not timed linger. */
        if (linger.l_onoff && !linger.l_linger)
            return mtcp_setsockopt(mtcp_context, sockfd, level, optname, optval, optlen);
        if (!linger.l_onoff && !mtcp_getsock_abort(mtcp_context, sockfd)) return 0;
    }
    errno = ENOTSUP;
    return -1;
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    if (core != mux_context_index()) { errno = EXDEV; return -1; }
    return mux_getsockname(sockfd, addr, addrlen);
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = mtcp_read(mtcp_context, fd, buf, count);
    event_used(fd, EPOLLIN, rc);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_readv(int fd, const struct iovec *iov, int iovcnt) {
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int len = 0, ret = 0, i;
    for (i = 0; i < iovcnt; i++) {
        ret = mtcp_read(mtcp_context, fd, iov[i].iov_base, iov[i].iov_len);
        event_used(fd, EPOLLIN, ret);
        if (ret > 0)
            len += ret;
        if (ret != iov[i].iov_len)
            break;
    }

    if (len > 0) {
#ifdef MUX_LATENCY_TRACE
        if (mux_trace_tls) mux_trace_on_recv(mux_trace_tls, fd, len, t_enter);
#endif
        return len;
    }
    if (ret < 0)
        return ret;
    return 0;
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (mux_trace_tls && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    int rc = mtcp_recv(mtcp_context, sockfd, buf, len, flags);
    event_used(sockfd, EPOLLIN, rc);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0 && !(flags & MSG_PEEK)) {
        mux_trace_on_recv(mux_trace_tls, sockfd, rc, t_enter);
    }
#endif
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
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = mtcp_write(mtcp_context, fd, buf, count);
    event_used(fd, EPOLLOUT, rc);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_writev(int fd, const struct iovec *iov, int iovcnt) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = mtcp_writev(mtcp_context, fd, iov, iovcnt);
    event_used(fd, EPOLLOUT, rc);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    int rc = mtcp_write(mtcp_context, sockfd, buf, len);
    event_used(sockfd, EPOLLOUT, rc);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, sockfd, rc, t_enter);
#endif
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    errno = ENOTSUP;
    return -1;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    if (!msg || (msg->msg_iovlen > 0 && !msg->msg_iov)) {
        errno = EFAULT;
        return -1;
    }

    if (msg->msg_iovlen > INT_MAX) { errno = EMSGSIZE; return -1; }
    const struct iovec *iov = msg->msg_iov;
    int count = msg->msg_iovlen;
    while (count && !iov->iov_len) { ++iov; --count; }
    if (!count) return 0;
    if (count > 1) {
        ssize_t rc = mux_writev(sockfd, iov, count);
        /* mTCP hides a first-buffer allocation failure as EAGAIN or zero.
         * Only retry if nothing moved. Scalar write reports ENOMEM. */
        if (rc > 0 || (rc < 0 && errno != EAGAIN)) return rc;
    }
    return mux_send(sockfd, iov->iov_base, iov->iov_len, flags);
}

int mux_epoll_create(int size) {
    if (size <= 0) { errno = EINVAL; return -1; }
    return mux_epoll_create1(0);
}

int mux_epoll_create1(int flags) {
    if (flags & ~EPOLL_CLOEXEC) { errno = EINVAL; return -1; }
    if (!mtcp_context) { errno = EPERM; return -1; }
    if (network_epoll >= 0) { errno = EOPNOTSUPP; return -1; }
    struct mtcp_conf conf;
    if (mtcp_getconf(&conf)) return -1;
    if (conf.max_concurrency <= 0 || conf.max_concurrency > INT_MAX / 3) {
        errno = EINVAL; return -1;
    }
    struct interest *table = calloc((size_t)conf.max_concurrency, sizeof(*table));
    if (!table) return -1;
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_epoll_create(mtcp_context, conf.max_concurrency * 3);
    if (rc >= 0) {
        network_epoll = rc;
        interests = table;
        interest_count = conf.max_concurrency;
        reported_count = 0;
    } else free(table);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event) {
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) {
        errno = EINVAL; return -1;
    }
    if (op != EPOLL_CTL_DEL && !event) { errno = EFAULT; return -1; }
    struct mtcp_epoll_event copy = {0};
    if (event) { copy.events = event->events; copy.data.u64 = (uint64_t)fd; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_epoll_ctl(mtcp_context, epfd, op, fd, &copy);
    if (rc == 0)
        interests[fd] = op == EPOLL_CTL_DEL ? (struct interest){0} :
            (struct interest){.data = event->data.u64, .events = event->events};
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout) {
    if (maxevents <= 0 || maxevents > INT_MAX / (int)sizeof(*events)) {
        errno = EINVAL; return -1;
    }
    if (!events) { errno = EFAULT; return -1; }
    /* Bounded stack conversion: mTCP's event layout differs from Linux's. */
    struct mtcp_epoll_event batch[MAX_EVENTS];
    if (maxevents > MAX_EVENTS) maxevents = MAX_EVENTS;
    LIKWID_SWITCH_TO_STACK_REGION;
    if (ask_again(epfd)) { LIKWID_EXIT_FROM_STACK_REGION; return -1; }
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && timeout != 0) {
        mux_trace_idle_enter(mux_trace_tls);
    }
#endif
    int rc = mtcp_epoll_wait(mtcp_context, epfd, batch, maxevents, timeout);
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
    /* An empty poll hands the core to mTCP's engine, a thread on this core
     * that never sleeps: wait for it in mtcp_epoll_wait(), at most 1 ms, its
     * shortest wait. The engine ends the wait when it has published events,
     * with no stream's buffer lock held. A blind sleep ends on a timer
     * anywhere in the engine's turn. If the engine holds one of those spin
     * locks then (mtcp.h SBUF_LOCK), this thread spins on it in mtcp_recv()
     * or mtcp_write() until its slice is over, about 3 ms.
     * The caller asked for no wait, so a signal that ends this one is an
     * empty poll to it, not EINTR. */
    if (rc == 0 && timeout == 0) {
        rc = mtcp_epoll_wait(mtcp_context, epfd, batch, maxevents, 1);
        if (rc < 0 && errno == EINTR) rc = 0;
#ifdef MUX_LATENCY_TRACE
        /* Idle since the empty poll; events end it here. */
        if (mux_trace_tls && rc >= 0) mux_trace_on_epoll_poll_ret(mux_trace_tls, rc);
#endif
    }
    /* Native readiness, passed through unchanged (stacks/mtcp eventpoll.c,
     * mtcp_shutdown in api.c, TCPTerminalEvents in tcp_in.h). ERR and HUP
     * are always registered; IN, OUT and RDHUP only when requested.
     * - After our SHUT_WR: OUT, also with a full send buffer, as on Linux
     *   (writes fail with EPIPE). In FIN_WAIT_1/2: IN for data, never HUP.
     * - Peer FIN while we can still send (CLOSE_WAIT): IN|RDHUP, no HUP.
     * - Both directions closed (CLOSING, LAST_ACK, TIME_WAIT, or CLOSED
     *   after an orderly end): IN|RDHUP|HUP.
     * - Reset, refused or timed out (CLOSED with an error): IN|RDHUP|HUP|ERR.
     *   SO_ERROR reports the error without consuming it; recv returns
     *   buffered data first, then the error (0 after an orderly end); sends
     *   fail with ECONNRESET after a reset, else EPIPE.
     * A connection that ended stays allocated and ready until mux_close. A
     * new end condition reports all current end bits once per registration;
     * EPOLL_CTL_ADD/MOD and every level-triggered delivery rescan them,
     * adding IN for buffered data and OUT while the send buffer has room or
     * after SHUT_WR; mtcp_shutdown itself raises OUT, one edge for an
     * edge-triggered registration. Unlike Linux, a reset, refusal or timeout
     * does not raise OUT by itself: without our SHUT_WR, the rescan adds OUT
     * only while the send buffer has room. */
    for (int i = 0; i < rc; ++i) {
        int fd = (int)batch[i].data.u64;
        struct interest *interest = &interests[fd];
        events[i].events = batch[i].events;
        events[i].data.u64 = interest->data;
        if (!(interest->events & (EPOLLET | EPOLLONESHOT)))
            interest->unused |= batch[i].events & (EPOLLIN | EPOLLOUT);
        reported[i] = fd;
    }
    if (rc > 0) reported_count = rc;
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
