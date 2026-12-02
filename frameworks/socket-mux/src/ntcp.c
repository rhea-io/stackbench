#if defined(USE_NTCP)
#include "socket_mux.h"
#include "mux_trace.h"
#include <ntcp_mux.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>

/* The shim (stacks/ntcp/include/ntcp_mux.h) returns -errno and never sets
 * errno; socket-mux returns -1 with errno. It has no stack thread: every call
 * drives the calling owner's Network only, on its thread, and epoll_wait and
 * sync flush pending writes first. Its descriptors are its own, local to the
 * owner thread, and passed through unchanged. */
static _Thread_local int owner = -1;
#ifdef MUX_LATENCY_TRACE
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
#endif

static int fail(int e) { errno = e; return -1; }
static int result(int rc) { return rc < 0 ? fail(-rc) : rc; }
static ssize_t result_size(ssize_t rc) { return rc < 0 ? fail((int)-rc) : rc; }

int mux_init(struct mux_initializer *init)
{
    if (!init || init->argc < 0 || (init->argc && !init->argv)) return fail(EINVAL);
    if (init->argc) {
        fprintf(stderr, "socket-mux ntcp: backend arguments are not supported; "
                "NTCP_MUX_CONFIG names the configuration\n");
        return fail(EINVAL);
    }
    const char *config = getenv("NTCP_MUX_CONFIG");
    if (!config || !*config) {
        fprintf(stderr, "socket-mux ntcp: NTCP_MUX_CONFIG is not set; "
                "it names ntcp's JSON configuration file\n");
        return fail(EINVAL);
    }
    /* The shim describes its own failures on stderr. */
    int rc = ntcp_mux_init(config);
    if (rc < 0) return fail(-rc);
    mux_backend = MUX_BACKEND_NTCP;
    return 0;
}
int mux_fini(void) { return result(ntcp_mux_fini()) < 0 ? -1 : 0; }

/* The configured owners share one address whose flows ntcp divides among them
 * by hash: a flow belongs to its owner whether or not that owner runs, so every
 * configured owner runs (one per port queue), and no other. */
static int every_configured_owner(const char *what, long requested, int configured)
{
    fprintf(stderr, "socket-mux ntcp: %s %ld with %d configured owners: "
            "ntcp runs exactly its configured owners, which share one address\n",
            what, requested, configured);
    return fail(ENOTSUP);
}
int mux_ntcp_owners(unsigned count)
{
    int owners = ntcp_mux_owner_count();
    if (!owners) {
        fprintf(stderr, "socket-mux ntcp: %u owners requested before mux_init succeeded\n", count);
        return fail(ENOTSUP);
    }
    return count == (unsigned)owners ? 0 : every_configured_owner("owner count", count, owners);
}
/* The shim pins the owner to its configured CPU and builds its Network. */
int mux_thread_init(BACKEND_THREAD_INITIALIZER *init)
{
    if (!init || init->index < 0) return fail(EINVAL);
    if (owner >= 0) return owner == init->index ? 0 : fail(EBUSY);
    int owners = ntcp_mux_owner_count();
    if (owners && init->index >= owners) return every_configured_owner("owner", init->index, owners);
    int rc = ntcp_mux_thread_init(init->index);
    if (rc < 0) return fail(-rc);
    owner = init->index;
#ifdef MUX_LATENCY_TRACE
    mux_trace_tls = mux_trace_worker_init((uint32_t)owner, "ntcp");
#endif
    return 0;
}
int mux_ntcp_worker_fini(void)
{
#ifdef MUX_LATENCY_TRACE
    mux_trace_worker_fini(mux_trace_tls);
    mux_trace_tls = NULL;
#endif
    if (result(ntcp_mux_thread_fini()) < 0) return -1;
    owner = -1;
    return 0;
}
int mux_listen_postprocess(int fd) { (void)fd; return owner < 0 ? fail(ENOTSUP) : 0; }
int mux_listen_epoll_postprocess(int fd, int ep, BACKEND_THREAD_INITIALIZER *init)
{
    (void)ep;
    if (!init) return fail(EINVAL);
    if (owner >= 0 && init->index != owner) return fail(EINVAL);
    return mux_listen_postprocess(fd);
}
int mux_epoll_timeout(int timeout) { return timeout; }
int mux_sync(void) { return result(ntcp_mux_sync()) < 0 ? -1 : 0; }

int mux_socket(int domain, int type, int protocol) { return result(ntcp_mux_socket(domain, type, protocol)); }
int mux_close(int fd)
{
    int rc = result(ntcp_mux_close(fd));
#ifdef MUX_LATENCY_TRACE
    if (rc == 0 && mux_trace_tls) mux_trace_on_close(mux_trace_tls, fd);
#endif
    return rc;
}
int mux_shutdown(int fd, int how) { return result(ntcp_mux_shutdown(fd, how)); }
int mux_bind(int fd, const struct sockaddr *a, socklen_t n)
{
    int rc = result(ntcp_mux_bind(fd, a, n));
#ifdef MUX_LATENCY_TRACE
    if (rc == 0 && mux_trace_tls) mux_trace_on_bind(mux_trace_tls, fd, a, n);
#endif
    return rc;
}
int mux_connect(int fd, const struct sockaddr *a, socklen_t n) { return result(ntcp_mux_connect(fd, a, n)); }
int mux_listen(int fd, int backlog) { return result(ntcp_mux_listen(fd, backlog)); }
int mux_accept(int fd, struct sockaddr *a, socklen_t *n)
{
    if (a && !n) return fail(EFAULT);
#ifdef MUX_LATENCY_TRACE
    struct sockaddr_storage peer_ss;
    socklen_t peer_len = sizeof(peer_ss);
    struct sockaddr *use_a = a ? a : (mux_trace_tls ? (struct sockaddr *)&peer_ss : NULL);
    socklen_t *use_n = a ? n : (mux_trace_tls ? &peer_len : NULL);
    int rc = result(ntcp_mux_accept(fd, use_a, use_n, 0));
    if (rc >= 0 && mux_trace_tls) {
        struct sockaddr_storage local_ss;
        socklen_t local_len = sizeof(local_ss);
        const struct sockaddr *local_p = NULL;
        if (ntcp_mux_getsockname(rc, (struct sockaddr *)&local_ss, &local_len) == 0)
            local_p = (const struct sockaddr *)&local_ss;
        mux_trace_on_accept(mux_trace_tls, fd, rc, use_a, use_n ? *use_n : 0, local_p, local_len);
    }
    return rc;
#else
    return result(ntcp_mux_accept(fd, a, n, 0));
#endif
}
int mux_fcntl(int fd, int cmd, ...)
{
    int value = 0, rc;
    if (cmd == F_SETFL || cmd == F_SETFD) {
        va_list ap; va_start(ap, cmd); value = va_arg(ap, int); va_end(ap);
    }
    switch (cmd) {
    case F_GETFL:
        rc = ntcp_mux_get_nonblocking(fd);
        return rc < 0 ? fail(-rc) : O_RDWR | (rc ? O_NONBLOCK : 0);
    case F_SETFL:
        /* Linux ignores the access mode here; ntcp has no other status flag. */
        if (value & ~(O_NONBLOCK | O_ACCMODE)) return fail(EOPNOTSUPP);
        return result(ntcp_mux_set_nonblocking(fd, !!(value & O_NONBLOCK)));
    case F_GETFD:
    case F_SETFD:
        /* ntcp's sockets are not process descriptors: no exec inherits them.
         * ponytail: validated as sockets; epoll instances give ENOTSOCK. */
        rc = ntcp_mux_get_nonblocking(fd);
        if (rc < 0) return fail(-rc);
        if (cmd == F_GETFD) return FD_CLOEXEC;
        return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    default:
        return fail(EOPNOTSUPP);
    }
}
int mux_getsockopt(int fd, int level, int name, void *v, socklen_t *n)
{ return result(ntcp_mux_getsockopt(fd, level, name, v, n)); }
int mux_setsockopt(int fd, int level, int name, const void *v, socklen_t n)
{ return result(ntcp_mux_setsockopt(fd, level, name, v, n)); }
int mux_getsockname(int fd, struct sockaddr *a, socklen_t *n) { return result(ntcp_mux_getsockname(fd, a, n)); }
int mux_getpeername(int fd, struct sockaddr *a, socklen_t *n) { return result(ntcp_mux_getpeername(fd, a, n)); }
int mux_remote_getsockname(int core, int fd, struct sockaddr *a, socklen_t *n)
{
    if (owner < 0) return fail(ENOTSUP);
    return core == owner ? mux_getsockname(fd, a, n) : fail(EXDEV);
}
int mux_getcpu_index(void) { return owner < 0 ? fail(ENOTSUP) : owner; }
int mux_getcpu(void) { return owner < 0 ? fail(ENOTSUP) : sched_getcpu(); }
int mux_setport_affinity(int cpu, int port) { (void)cpu; (void)port; return fail(EOPNOTSUPP); }
int mux_socket_process_error(int fd)
{
    int e; socklen_t n = sizeof(e);
    if (mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n)) return -1;
    return e ? fail(e) : 0;
}

int mux_epoll_create(int size) { return size <= 0 ? fail(EINVAL) : result(ntcp_mux_epoll_create()); }
int mux_epoll_create1(int flags)
{
    /* No exec inherits an ntcp epoll instance either. */
    return flags & ~EPOLL_CLOEXEC ? fail(EINVAL) : result(ntcp_mux_epoll_create());
}
int mux_epoll_ctl(int ep, int op, int fd, struct epoll_event *e) { return result(ntcp_mux_epoll_ctl(ep, op, fd, e)); }
int mux_epoll_wait(int ep, struct epoll_event *events, int count, int timeout)
{
    if (count <= 0) return fail(EINVAL);
    int rc = result(ntcp_mux_epoll_wait(ep, events, count, timeout));
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc >= 0) mux_trace_on_epoll_poll_ret(mux_trace_tls, rc);
#endif
    return rc;
}

/* recv/send map onto read/write where ntcp honours the flags: MSG_DONTWAIT
 * (a blocking socket turns nonblocking for this call alone) and MSG_NOSIGNAL
 * (ntcp never raises SIGPIPE). Others are refused. */
static int io_begin(int fd, int flags, int *restore)
{
    *restore = 0;
    if (flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL)) return fail(EOPNOTSUPP);
    if (!(flags & MSG_DONTWAIT)) return 0;
    int rc = ntcp_mux_get_nonblocking(fd);
    if (rc < 0) return fail(-rc);
    if (rc) return 0;
    rc = ntcp_mux_set_nonblocking(fd, 1);
    if (rc < 0) return fail(-rc);
    *restore = 1;
    return 0;
}
static ssize_t io_end(int fd, int restore, ssize_t rc)
{
    if (restore) ntcp_mux_set_nonblocking(fd, 0);
    return result_size(rc);
}
ssize_t mux_read(int fd, void *b, size_t n)
{
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result_size(ntcp_mux_read(fd, b, n));
    if (mux_trace_tls && rc > 0) mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    return result_size(ntcp_mux_read(fd, b, n));
#endif
}
ssize_t mux_readv(int fd, const struct iovec *v, int c)
{
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result_size(ntcp_mux_readv(fd, v, c));
    if (mux_trace_tls && rc > 0) mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    return result_size(ntcp_mux_readv(fd, v, c));
#endif
}
ssize_t mux_write(int fd, const void *b, size_t n)
{
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result_size(ntcp_mux_write(fd, b, n));
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    return result_size(ntcp_mux_write(fd, b, n));
#endif
}
ssize_t mux_writev(int fd, const struct iovec *v, int c)
{
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = result_size(ntcp_mux_writev(fd, v, c));
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    return result_size(ntcp_mux_writev(fd, v, c));
#endif
}
/* Flags 0 and MSG_NOSIGNAL alone are read/write; keep the others' saved
 * arguments and nonblocking restoration off the ordinary path. */
static ssize_t __attribute__((cold, noinline))
recv_flags(int fd, void *b, size_t n, int flags)
{
    int restore;
    if (io_begin(fd, flags, &restore)) return -1;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = io_end(fd, restore, ntcp_mux_read(fd, b, n));
    if (mux_trace_tls && rc > 0) mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    return io_end(fd, restore, ntcp_mux_read(fd, b, n));
#endif
}
ssize_t mux_recv(int fd, void *b, size_t n, int flags)
{
    return flags & ~MSG_NOSIGNAL ? recv_flags(fd, b, n, flags) : mux_read(fd, b, n);
}
static ssize_t __attribute__((cold, noinline))
send_flags(int fd, const void *b, size_t n, int flags)
{
    int restore;
    if (io_begin(fd, flags, &restore)) return -1;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = io_end(fd, restore, ntcp_mux_write(fd, b, n));
    if (mux_trace_tls && rc > 0) mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    return io_end(fd, restore, ntcp_mux_write(fd, b, n));
#endif
}
ssize_t mux_send(int fd, const void *b, size_t n, int flags)
{
    return flags & ~MSG_NOSIGNAL ? send_flags(fd, b, n, flags) : mux_write(fd, b, n);
}
/* As Linux's TCP, no source address (*len becomes 0); a destination is
 * refused rather than ignored. */
ssize_t mux_recvfrom(int fd, void *b, size_t n, int flags, struct sockaddr *a, socklen_t *len)
{
    if (a && !len) return fail(EFAULT);
    ssize_t rc = mux_recv(fd, b, n, flags);
    if (rc >= 0 && a) *len = 0;
    return rc;
}
ssize_t mux_sendto(int fd, const void *b, size_t n, int flags, const struct sockaddr *a, socklen_t len)
{
    if (a || len) return fail(EOPNOTSUPP);
    return mux_send(fd, b, n, flags);
}
static ssize_t message(int fd, struct msghdr *msg, int flags, int sending)
{
    if (!msg) return fail(EFAULT);
    if (msg->msg_control && msg->msg_controllen) return fail(EOPNOTSUPP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EMSGSIZE);
    if (sending && msg->msg_name) return fail(EOPNOTSUPP);
    int restore;
    if (io_begin(fd, flags, &restore)) return -1;
    int count = (int)msg->msg_iovlen;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
#endif
    ssize_t rc = io_end(fd, restore, sending ? ntcp_mux_writev(fd, msg->msg_iov, count)
                                             : ntcp_mux_readv(fd, msg->msg_iov, count));
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) {
        if (sending) mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        else mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
    }
#endif
    if (rc >= 0 && !sending) { msg->msg_namelen = 0; msg->msg_controllen = 0; msg->msg_flags = 0; }
    return rc;
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!msg) return fail(EFAULT);
    struct msghdr copy = *msg; return message(fd, &copy, flags, 1);
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags) { return message(fd, msg, flags, 0); }
#endif
