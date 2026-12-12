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
#include <netinet/tcp.h>

#include <mtcp_api.h>
#include <mtcp_epoll.h>

#include "mtcp.h"
#include "socket_profile.h"
#include "socket_mux.h"
#include "backend_context.h"
#ifdef MUX_LATENCY_TRACE
#include <netinet/in.h>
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
    printf("use mTCP backend\n");
    mux_backend = MUX_BACKEND_MTCP;
    pin_control_thread();
    construct_argv(initializer);
    return mtcp_init_main(backend_argc, backend_argv);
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
    if (network_epoll >= 0 && sockfd == network_epoll) {
        /* Interests live on native sockets, not on the mTCP epoll object. */
        struct mtcp_conf conf;
        if (mtcp_getconf(&conf)) { rc = -1; goto out; }
        for (int fd = 0; fd < conf.max_concurrency; ++fd)
            if (fd != sockfd) mtcp_epoll_ctl(mtcp_context, sockfd, MTCP_EPOLL_CTL_DEL, fd, NULL);
        network_epoll = -1;
    } else if (mtcp_getsock_abort(mtcp_context, sockfd) > 0) {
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
    LIKWID_SWITCH_TO_STACK_REGION;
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
#else
    int rc = mtcp_accept(mtcp_context, sockfd, addr, addrlen);
#endif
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

#ifdef MUX_LATENCY_TRACE
    (void)flags;
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    ssize_t len = 0, ret = 0;
    size_t i;
    for (i = 0; i < msg->msg_iovlen; i++) {
        if (msg->msg_iov[i].iov_len == 0) {
            continue;
        }
#ifdef MUX_LATENCY_TRACE
        LIKWID_SWITCH_TO_STACK_REGION;
        ret = mtcp_write(mtcp_context, sockfd, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
        LIKWID_EXIT_FROM_STACK_REGION;
#else
        ret = mux_send(sockfd, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len, flags);
#endif
        if (ret <= 0) {
            break;
        }
        len += ret;
        if ((size_t)ret < msg->msg_iov[i].iov_len) {
            break;
        }
    }
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && len > 0) {
        mux_trace_on_send(mux_trace_tls, sockfd, len, t_enter);
    }
#endif
    return len > 0 ? len : (ret < 0 ? ret : 0);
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
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_epoll_create(mtcp_context, conf.max_concurrency * 3);
    if (rc >= 0) network_epoll = rc;
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event) {
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) {
        errno = EINVAL; return -1;
    }
    if (op != EPOLL_CTL_DEL && !event) { errno = EFAULT; return -1; }
    struct mtcp_epoll_event copy = {0};
    if (event) { copy.events = event->events; copy.data.u64 = event->data.u64; }
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = mtcp_epoll_ctl(mtcp_context, epfd, op, fd, &copy);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout) {
    if (maxevents <= 0 || maxevents > INT_MAX / (int)sizeof(*events)) {
        errno = EINVAL; return -1;
    }
    if (!events) { errno = EFAULT; return -1; }
    /* Bounded stack conversion: mTCP's event layout differs from Linux's. */
    struct mtcp_epoll_event batch[64];
    if (maxevents > 64) maxevents = 64;
    LIKWID_SWITCH_TO_STACK_REGION;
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
        events[i].events = batch[i].events;
        events[i].data.u64 = batch[i].data.u64;
    }
    LIKWID_EXIT_FROM_STACK_REGION;
    /* An empty poll gives the core to this core's mTCP engine thread. Both
     * spin on it: the engine never sleeps (ENFORCE_RX_IDLE undefined:
     * stacks/mtcp/mtcp/core.c:995-1115, dpdk_module.c:638-650), and with
     * timeout 0 (SPDK's reactor, userspace_tcp.c:116) mtcp_epoll_wait skips
     * its wait (eventpoll.c:596-598), so otherwise they trade it only by
     * preemption. This side of the spin is our port (lead's ruling).
     * Only a real sleep hands over under EEVDF. sched_yield only pushes this
     * thread's deadline (yield_task_fair), pick_eevdf takes eligible tasks
     * only, and the engine, back from a full slice, is not eligible while
     * this thread is. A nanosleep(0) at a 1 ns timer slack is already due
     * when armed, so this thread is queued again before the engine is
     * picked. At the default 50 us slack it sleeps, and the engine runs.
     * Two pinned spinners on Guava (Linux 6.12), share of calls during which
     * the engine ran: sched_yield 0.01-0.03%; nanosleep(0) at 1 ns slack
     * 0.12% (back in 6.5 us); nanosleep(0) at the default slack 100% (back
     * in 52.7 us). Known cost: the reactor is off the core ~53 us after
     * each empty poll; report it if that dominates latency. Risk: Linux 6.8
     * (r650) has no delayed dequeue, and RUN_TO_PARITY may defer this
     * thread's wakeup until the engine stops being eligible. */
    if (rc == 0 && timeout == 0) nanosleep(&(struct timespec){0}, NULL);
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
