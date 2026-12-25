/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#if defined(USE_RDMA)
#include "socket_mux.h"
#include <rdma_mux.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>

/* The shim (stacks/rdma/include/rdma_mux.h) returns -errno; socket-mux returns
 * -1 with errno. It has no stack thread: the engine runs only inside the
 * worker's calls. Its descriptors are its own and passed through unchanged. */
static _Thread_local bool worker;

static int fail(int e) { errno = e; return -1; }
static int result(int rc) { return rc < 0 ? fail(-rc) : rc; }
static ssize_t result_size(ssize_t rc) { return rc < 0 ? fail((int)-rc) : rc; }

int mux_init(struct mux_initializer *init)
{
    if (!init || init->argc < 0 || (init->argc && !init->argv)) return fail(EINVAL);
    if (init->argc) {
        fprintf(stderr, "socket-mux rdma: backend arguments are not supported; "
                "RDMA_MUX_CONFIG names the configuration\n");
        return fail(EINVAL);
    }
    const char *config = getenv("RDMA_MUX_CONFIG");
    if (!config || !*config) {
        fprintf(stderr, "socket-mux rdma: RDMA_MUX_CONFIG is not set; "
                "it names the JSON configuration file\n");
        return fail(EINVAL);
    }
    /* The shim describes its own failures on stderr. */
    if (result(rdma_mux_init(config)) < 0) return -1;
    mux_backend = MUX_BACKEND_RDMA;
    return 0;
}
int mux_fini(void) { return result(rdma_mux_fini()); }

/* xylem-rdma's listener serves one context, so one worker has the port. */
int mux_rdma_owners(unsigned count)
{
    if (count == 1) return 0;
    fprintf(stderr, "socket-mux rdma: %u workers requested; one worker serves a port\n", count);
    return fail(ENOTSUP);
}
int mux_thread_init(BACKEND_THREAD_INITIALIZER *init)
{
    if (!init || init->index < 0) return fail(EINVAL);
    if (init->index) return mux_rdma_owners((unsigned)init->index + 1);
    if (worker) return 0;
    if (result(rdma_mux_thread_init()) < 0) return -1;
    worker = true;
    return 0;
}
int mux_rdma_worker_fini(void)
{
    /* The worker is gone even if a close did not complete. */
    worker = false;
    return result(rdma_mux_thread_fini());
}
int mux_listen_postprocess(int fd) { (void)fd; return worker ? 0 : fail(ENOTSUP); }
int mux_listen_epoll_postprocess(int fd, int ep, BACKEND_THREAD_INITIALIZER *init)
{
    (void)ep;
    if (!init || init->index) return fail(EINVAL);
    return mux_listen_postprocess(fd);
}
int mux_epoll_timeout(int timeout) { return timeout; }
int mux_sync(void) { return result(rdma_mux_sync()); }

int mux_socket(int domain, int type, int protocol) { return result(rdma_mux_socket(domain, type, protocol)); }
int mux_close(int fd) { return result(rdma_mux_close(fd)); }
int mux_shutdown(int fd, int how) { return result(rdma_mux_shutdown(fd, how)); }
int mux_bind(int fd, const struct sockaddr *a, socklen_t n) { return result(rdma_mux_bind(fd, a, n)); }
int mux_connect(int fd, const struct sockaddr *a, socklen_t n)
{
    (void)fd; (void)a; (void)n;
    fprintf(stderr, "socket-mux rdma: the backend serves only; nothing connects\n");
    return fail(EOPNOTSUPP);
}
int mux_listen(int fd, int backlog) { return result(rdma_mux_listen(fd, backlog)); }
int mux_accept(int fd, struct sockaddr *a, socklen_t *n) { return result(rdma_mux_accept(fd, a, n, 0)); }
int mux_fcntl(int fd, int cmd, ...)
{
    int value = 0;
    if (cmd == F_SETFL || cmd == F_SETFD) {
        va_list ap; va_start(ap, cmd); value = va_arg(ap, int); va_end(ap);
    }
    int nonblocking = rdma_mux_get_nonblocking(fd);
    if (nonblocking < 0) return fail(-nonblocking);
    switch (cmd) {
    case F_GETFL:
        return O_RDWR | (nonblocking ? O_NONBLOCK : 0);
    case F_SETFL:
        /* Linux ignores the access mode here; there is no other status flag. */
        if (value & ~(O_NONBLOCK | O_ACCMODE)) return fail(EOPNOTSUPP);
        return result(rdma_mux_set_nonblocking(fd, !!(value & O_NONBLOCK)));
    case F_GETFD:
        /* No process descriptor: no exec inherits it. */
        return FD_CLOEXEC;
    case F_SETFD:
        return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    default:
        return fail(EOPNOTSUPP);
    }
}
int mux_getsockopt(int fd, int level, int name, void *v, socklen_t *n)
{ return result(rdma_mux_getsockopt(fd, level, name, v, n)); }
int mux_setsockopt(int fd, int level, int name, const void *v, socklen_t n)
{ return result(rdma_mux_setsockopt(fd, level, name, v, n)); }
int mux_getsockname(int fd, struct sockaddr *a, socklen_t *n) { return result(rdma_mux_getsockname(fd, a, n)); }
int mux_getpeername(int fd, struct sockaddr *a, socklen_t *n) { return result(rdma_mux_getpeername(fd, a, n)); }
int mux_remote_getsockname(int core, int fd, struct sockaddr *a, socklen_t *n)
{
    if (!worker) return fail(ENOTSUP);
    return core == 0 ? mux_getsockname(fd, a, n) : fail(EXDEV);
}
int mux_getcpu_index(void) { return worker ? 0 : fail(ENOTSUP); }
int mux_getcpu(void) { return worker ? sched_getcpu() : fail(ENOTSUP); }
int mux_setport_affinity(int cpu, int port) { (void)cpu; (void)port; return fail(EOPNOTSUPP); }
int mux_socket_process_error(int fd)
{
    int e; socklen_t n = sizeof(e);
    if (mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n)) return -1;
    return e ? fail(e) : 0;
}

int mux_epoll_create(int size) { return size <= 0 ? fail(EINVAL) : result(rdma_mux_epoll_create()); }
int mux_epoll_create1(int flags)
{
    return flags & ~EPOLL_CLOEXEC ? fail(EINVAL) : result(rdma_mux_epoll_create());
}
int mux_epoll_ctl(int ep, int op, int fd, struct epoll_event *e) { return result(rdma_mux_epoll_ctl(ep, op, fd, e)); }
int mux_epoll_wait(int ep, struct epoll_event *events, int count, int timeout)
{ return result(rdma_mux_epoll_wait(ep, events, count, timeout)); }

ssize_t mux_read(int fd, void *b, size_t n) { return result_size(rdma_mux_read(fd, b, n)); }
ssize_t mux_readv(int fd, const struct iovec *v, int c) { return result_size(rdma_mux_readv(fd, v, c)); }
ssize_t mux_write(int fd, const void *b, size_t n) { return result_size(rdma_mux_write(fd, b, n)); }
ssize_t mux_writev(int fd, const struct iovec *v, int c) { return result_size(rdma_mux_writev(fd, v, c)); }

/* One vectored call with flags: MSG_DONTWAIT (a blocking socket turns
 * nonblocking for this call alone) and MSG_NOSIGNAL (there is no SIGPIPE).
 * Others are refused. */
static ssize_t __attribute__((cold, noinline))
vectored(int fd, const struct iovec *v, int c, int flags, bool sending)
{
    if (flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL)) return fail(EOPNOTSUPP);
    int nonblocking = rdma_mux_get_nonblocking(fd);
    if (nonblocking < 0) return fail(-nonblocking);
    bool restore = (flags & MSG_DONTWAIT) && !nonblocking;
    if (restore) rdma_mux_set_nonblocking(fd, 1);
    ssize_t rc = sending ? rdma_mux_writev(fd, v, c) : rdma_mux_readv(fd, v, c);
    if (restore) rdma_mux_set_nonblocking(fd, 0);
    return result_size(rc);
}
ssize_t mux_recv(int fd, void *b, size_t n, int flags)
{
    if (!(flags & ~MSG_NOSIGNAL)) return mux_read(fd, b, n);
    struct iovec v = {b, n};
    return vectored(fd, &v, 1, flags, false);
}
ssize_t mux_send(int fd, const void *b, size_t n, int flags)
{
    if (!(flags & ~MSG_NOSIGNAL)) return mux_write(fd, b, n);
    struct iovec v = {(void *)b, n};
    return vectored(fd, &v, 1, flags, true);
}
/* As Linux's TCP, no source address (*len becomes 0); a destination is refused
 * rather than ignored. */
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
static int check_message(const struct msghdr *msg)
{
    if (!msg) return fail(EFAULT);
    if (msg->msg_control && msg->msg_controllen) return fail(EOPNOTSUPP);
    return msg->msg_iovlen > IOV_MAX ? fail(EMSGSIZE) : 0;
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (check_message(msg)) return -1;
    if (msg->msg_name) return fail(EOPNOTSUPP);
    return vectored(fd, msg->msg_iov, (int)msg->msg_iovlen, flags, true);
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags)
{
    if (check_message(msg)) return -1;
    ssize_t rc = vectored(fd, msg->msg_iov, (int)msg->msg_iovlen, flags, false);
    if (rc >= 0) { msg->msg_namelen = 0; msg->msg_controllen = 0; msg->msg_flags = 0; }
    return rc;
}
#endif
