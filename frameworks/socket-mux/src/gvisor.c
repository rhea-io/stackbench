#if defined(USE_GVISOR)
#define _GNU_SOURCE
#include <gvisor_netstack.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdlib.h>
#include "stack_exec.h"
#ifdef MUX_LATENCY_TRACE
#include "mux_trace.h"
#endif

static int initialized;
static pthread_t controller;
static atomic_uint workers;
static _Thread_local int worker_index = -1;
#ifdef MUX_LATENCY_TRACE
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
#endif
static int fail(int error) { errno = error; return -1; }
static ssize_t result(ssize_t rc)
{ if (rc < 0) { errno = (int)-rc; return -1; } return rc; }
static int owner(void)
{ return initialized && worker_index >= 0 ? 0 : fail(EPERM); }
static int global_fini(void)
{
    if (!initialized) return 0;
    if (!pthread_equal(controller, pthread_self())) return fail(EPERM);
    if (atomic_load(&workers)) return fail(EBUSY);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_worker_fini(mux_trace_tls);
        mux_trace_tls = NULL;
        errno = saved_errno;
    }
#endif
    int rc = result(gvisor_fini());
    if (!rc) initialized = 0;
    return rc;
}
/* For exits that skip the executor's cleanup: exit() in the entry, or no executor. */
static void destroy(void) { (void)global_fini(); }
static int global_init(int argc)
{
    if (argc) return fail(EINVAL);
    if (initialized) return fail(EALREADY);
    char *device = getenv("GVISOR_INTERFACE");
    char *address = getenv("GVISOR_ADDRESS");
    if (!device || !*device || !address || !*address) return fail(EINVAL);
    if (result(gvisor_set_send_buffer(getenv("GVISOR_SEND_BUFFER"))) < 0) return -1;
    if (result(gvisor_set_receive_buffer(getenv("GVISOR_RECEIVE_BUFFER"))) < 0) return -1;
    if (result(gvisor_init(device, address, getenv("GVISOR_GATEWAY"))) < 0) return -1;
    controller = pthread_self();
    initialized = 1;
    if (atexit(destroy)) { global_fini(); return fail(ENOMEM); }
    return 0;
}
static int worker_init(unsigned index)
{
    if (!initialized) return fail(EPERM);
    if (index > INT_MAX) return fail(EINVAL);
    if (worker_index >= 0) return worker_index == (int)index ? 0 : fail(EBUSY);
    worker_index = (int)index;
    atomic_fetch_add(&workers, 1);
#ifdef MUX_LATENCY_TRACE
    int saved_errno = errno;
    mux_trace_tls = mux_trace_worker_init(index, "gvisor");
    errno = saved_errno;
#endif
    return 0;
}
static int worker_fini(void)
{
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_worker_fini(mux_trace_tls);
        mux_trace_tls = NULL;
        errno = saved_errno;
    }
#endif
    if (worker_index >= 0) {
        worker_index = -1;
        atomic_fetch_sub(&workers, 1);
    }
    return 0;
}
#define CALL(expression) (owner() ? -1 : result(expression))
#include "socket_mux.h"
int mux_socket(int domain, int type, int protocol)
{ return CALL(gvisor_socket(domain, type, protocol)); }
int mux_close(int fd)
{
#ifdef MUX_LATENCY_TRACE
    int rc = CALL(gvisor_close(fd));
    if (rc == 0 && mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_on_close(mux_trace_tls, fd);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_close(fd));
#endif
}
int mux_shutdown(int fd, int how)
{ return CALL(gvisor_shutdown(fd, how)); }
int mux_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
#ifdef MUX_LATENCY_TRACE
    int rc = CALL(gvisor_bind(fd, (struct sockaddr *)addr, len));
    if (rc == 0 && mux_trace_tls) {
        int saved_errno = errno;
        mux_trace_on_bind(mux_trace_tls, fd, addr, len);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_bind(fd, (struct sockaddr *)addr, len));
#endif
}
int mux_connect(int fd, const struct sockaddr *addr, socklen_t len)
{ return CALL(gvisor_connect(fd, (struct sockaddr *)addr, len)); }
int mux_listen(int fd, int backlog)
{ return CALL(gvisor_listen(fd, backlog)); }
int mux_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    struct sockaddr_storage peer_ss = {0};
    socklen_t peer_ss_len = sizeof(peer_ss);
    struct sockaddr *use_addr = addr;
    socklen_t *use_len = len;
    if (!addr && mux_trace_tls) {
        use_addr = (struct sockaddr *)&peer_ss;
        use_len = &peer_ss_len;
    }
    int rc = result(gvisor_accept(fd, use_addr, use_len));
    if (rc >= 0 && mux_trace_tls) {
        int saved_errno = errno;
        const struct sockaddr *peer_p = NULL;
        socklen_t peer_len = 0;
        if (use_addr && use_len && *use_len >= (socklen_t)sizeof(sa_family_t) &&
            use_addr->sa_family != AF_UNSPEC) {
            peer_p = use_addr;
            peer_len = *use_len;
        } else {
            peer_ss_len = sizeof(peer_ss);
            if (gvisor_getpeername(rc, (struct sockaddr *)&peer_ss, &peer_ss_len) == 0) {
                peer_p = (const struct sockaddr *)&peer_ss;
                peer_len = peer_ss_len;
            }
        }
        struct sockaddr_storage local_ss = {0};
        socklen_t local_len = sizeof(local_ss);
        const struct sockaddr *local_p = NULL;
        if (gvisor_getsockname(rc, (struct sockaddr *)&local_ss, &local_len) == 0) {
            local_p = (const struct sockaddr *)&local_ss;
        } else {
            local_len = 0;
        }
        mux_trace_on_accept(mux_trace_tls, fd, rc, peer_p, peer_len, local_p, local_len);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_accept(fd, addr, len));
#endif
}
int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{ return CALL(gvisor_getsockname(fd, addr, len)); }
int mux_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{ return CALL(gvisor_getpeername(fd, addr, len)); }
int mux_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{ return CALL(gvisor_getsockopt(fd, level, name, value, len)); }
int mux_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{ return CALL(gvisor_setsockopt(fd, level, name, (void *)value, len)); }
ssize_t mux_read(int fd, void *buf, size_t len)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_recv(fd, buf, len, 0));
    if (mux_trace_tls && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_recv(fd, buf, len, 0));
#endif
}
ssize_t mux_write(int fd, const void *buf, size_t len)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_send(fd, (void *)buf, len, 0));
    if (mux_trace_tls && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_send(fd, (void *)buf, len, 0));
#endif
}
ssize_t mux_recv(int fd, void *buf, size_t len, int flags)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    int do_trace = mux_trace_tls && !(flags & MSG_PEEK);
    uint64_t t_enter = do_trace ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_recv(fd, buf, len, flags));
    if (do_trace && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_recv(fd, buf, len, flags));
#endif
}
ssize_t mux_send(int fd, const void *buf, size_t len, int flags)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_send(fd, (void *)buf, len, flags));
    if (mux_trace_tls && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_send(fd, (void *)buf, len, flags));
#endif
}
ssize_t mux_readv(int fd, const struct iovec *iov, int count)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_readv(fd, (struct iovec *)iov, count));
    if (mux_trace_tls && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_readv(fd, (struct iovec *)iov, count));
#endif
}
ssize_t mux_writev(int fd, const struct iovec *iov, int count)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_writev(fd, (struct iovec *)iov, count));
    if (mux_trace_tls && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_writev(fd, (struct iovec *)iov, count));
#endif
}
ssize_t mux_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    int do_trace = mux_trace_tls && !(flags & MSG_PEEK);
    uint64_t t_enter = do_trace ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_recvfrom(fd, buf, len, flags, addr, addrlen));
    if (do_trace && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_recvfrom(fd, buf, len, flags, addr, addrlen));
#endif
}
ssize_t mux_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t addrlen)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_sendto(fd, (void *)buf, len, flags, (struct sockaddr *)addr, addrlen));
    if (mux_trace_tls && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_sendto(fd, (void *)buf, len, flags, (struct sockaddr *)addr, addrlen));
#endif
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    int do_trace = mux_trace_tls && !(flags & MSG_PEEK);
    uint64_t t_enter = do_trace ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_recvmsg(fd, msg, flags));
    if (do_trace && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_recvmsg(fd, msg, flags));
#endif
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(gvisor_sendmsg(fd, (struct msghdr *)msg, flags));
    if (mux_trace_tls && rc > 0) {
        int saved_errno = errno;
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        errno = saved_errno;
    }
    return rc;
#else
    return CALL(gvisor_sendmsg(fd, (struct msghdr *)msg, flags));
#endif
}
int mux_fcntl(int fd, int cmd, ...)
{
    if (owner()) return -1;
    int value = 0;
    if (cmd == F_SETFL || cmd == F_SETFD) {
        va_list args; va_start(args, cmd); value = va_arg(args, int); va_end(args);
    } else if (cmd != F_GETFL && cmd != F_GETFD) return fail(ENOTSUP);
    return result(gvisor_fcntl(fd, cmd, value));
}

int mux_init(struct mux_initializer *init)
{
    if (!init) return fail(EINVAL);
    if (global_init(init->argc)) return -1;
    mux_backend = MUX_BACKEND_GVISOR;
    return 0;
}
int mux_fini(void) { return global_fini(); }
int mux_thread_init(BACKEND_THREAD_INITIALIZER *init)
{ return !init || init->index < 0 ? fail(EINVAL) : worker_init((unsigned)init->index); }
int mux_gvisor_worker_fini(void) { return worker_fini(); }
int mux_listen_postprocess(int fd) { (void)fd; return owner(); }
int mux_listen_epoll_postprocess(int fd, int epfd, BACKEND_THREAD_INITIALIZER *init)
{ (void)fd; (void)epfd; (void)init; return owner(); }
int mux_epoll_timeout(int timeout) { return timeout < 0 || timeout > 10 ? 10 : timeout; }
int mux_sync(void) { return owner(); }
int mux_getcpu_index(void) { return owner() ? -1 : worker_index; }
int mux_getcpu(void) { return mux_getcpu_index(); }
int mux_setport_affinity(int cpu, int port)
{ (void)cpu; (void)port; return fail(ENOTSUP); }
int mux_remote_getsockname(int core, int fd, struct sockaddr *addr, socklen_t *len)
{ (void)core; return mux_getsockname(fd, addr, len); }
int mux_socket_process_error(int fd)
{
    int e; socklen_t n = sizeof(e);
    if (mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n)) return -1;
    return e ? fail(e) : 0;
}
int mux_epoll_create(int size)
{ return size <= 0 ? fail(EINVAL) : CALL(gvisor_epoll_create(0)); }
int mux_epoll_create1(int flags) { return CALL(gvisor_epoll_create(flags)); }
int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{ return CALL(gvisor_epoll_ctl(epfd, op, fd, event)); }
/* An empty poll lets the netstack run. An owner that polls with timeout 0 and
 * never waits (SPDK's reactor, userspace_tcp.c utcp_poller_poll()) otherwise
 * keeps Go's P, one per owner, between its calls until sysmon takes it, which is
 * 10 ms or more: a 64-byte round trip took 50 ms (tests/gvisor_poll_veth.c), and
 * takes 0.15 ms with the yield, which costs 5 us per empty poll. This side of
 * the spin is our port, as for mTCP (mtcp.c). gvisor_epoll_wait() can't say it:
 * its shortest wait, 1 ms, keeps an idle owner from its other work for 1.08 ms. */
static int polled(int rc, int timeout)
{
    if (rc == 0 && timeout == 0) gvisor_yield();
    return rc;
}
int mux_epoll_wait(int epfd, struct epoll_event *events, int count, int timeout)
{
    /* C signals cannot interrupt cgo waits; bound them to revisit shutdown/control planes. */
#ifdef MUX_LATENCY_TRACE
    if (owner()) return -1;
    int eff_timeout = mux_epoll_timeout(timeout);
    if (mux_trace_tls && eff_timeout != 0) {
        int saved_errno = errno;
        mux_trace_idle_enter(mux_trace_tls);
        errno = saved_errno;
    }
    int rc = result(gvisor_epoll_wait(epfd, events, count, eff_timeout));
    if (mux_trace_tls) {
        int saved_errno = errno;
        if (eff_timeout != 0) {
            mux_trace_idle_exit(mux_trace_tls);
            if (rc > 0) mux_trace_on_epoll_ret(mux_trace_tls, rc);
        } else if (rc >= 0) {
            mux_trace_on_epoll_poll_ret(mux_trace_tls, rc);
        }
        errno = saved_errno;
    }
    return polled(rc, timeout);
#else
    return polled(CALL(gvisor_epoll_wait(epfd, events, count, mux_epoll_timeout(timeout))), timeout);
#endif
}
#endif
