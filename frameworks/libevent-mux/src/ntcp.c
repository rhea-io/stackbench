#define _GNU_SOURCE
#include "native.h"
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>

/* The shim (stacks/ntcp/include/ntcp_mux.h) has no stack thread: each worker
 * is one owner, made so by thread_init, and every call drives that owner's
 * Network only, on its thread. The event base's dispatch makes one
 * ntcp_mux_epoll_wait pass (native_event.c), which first flushes the owner's
 * pending writes. The shim returns -errno and never sets errno; lem_* return
 * -1 with errno. Its descriptors are its own, local to the owner thread, and
 * passed through unchanged; calls from a thread that is no owner fail in the
 * shim with ENOTSUP. */
static _Thread_local int owner = -1;

static int fail(int error) { errno = error; return -1; }
static int result(int rc) { return rc < 0 ? fail(-rc) : rc; }
static ssize_t result_size(ssize_t rc) { return rc < 0 ? fail((int)-rc) : rc; }
/* The executor's hooks return negative errno, and read -1 (-EPERM) as errno. */
static int direct(int rc) { if (rc < 0) errno = -rc; return rc; }
int lem_errno(void) { return errno; }
int stack_exec_backend_errno(void) { return errno; }
int lem_ntcp_owner(void) { return owner < 0 ? fail(EPERM) : 0; }

int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    (void)program;
    if (argc < 0 || (argc && !argv)) return direct(-EINVAL);
    if (argc) {
        fprintf(stderr, "libevent-mux ntcp: backend arguments are not supported; "
                "NTCP_MUX_CONFIG names the configuration\n");
        return direct(-EINVAL);
    }
    const char *config = getenv("NTCP_MUX_CONFIG");
    if (!config || !*config) {
        fprintf(stderr, "libevent-mux ntcp: NTCP_MUX_CONFIG is not set; "
                "it names ntcp's JSON configuration file\n");
        return direct(-EINVAL);
    }
    /* The shim describes its own failures on stderr. */
    return direct(ntcp_mux_init(config));
}
/* The configured owners share one address whose flows ntcp divides among them
 * by hash: a flow belongs to its owner whether or not that owner runs, so a
 * group runs every configured owner thread (loopback-pair's peer included),
 * and no other. */
int stack_exec_backend_owners(unsigned count)
{
    int owners = ntcp_mux_owner_count();
    if (owners > 0 && count == (unsigned)owners) return 0;
    fprintf(stderr, "libevent-mux ntcp: %u workers with %d configured owner threads: "
            "ntcp runs exactly its configured owners, which share one address\n", count, owners);
    return direct(-ENOTSUP);
}
/* Worker index i is owner i; the shim pins it to cpus[i] when the
 * configuration names CPUs, and builds its Network. */
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
    if (!config || config->index > INT_MAX) return direct(-EINVAL);
    if (owner >= 0) return direct(-EBUSY);
    int rc = ntcp_mux_thread_init((int)config->index);
    if (rc < 0) return direct(rc);
    owner = (int)config->index;
    return 0;
}
/* After the worker's last call: the shim records its counters. */
int stack_exec_backend_thread_fini(void)
{
    if (owner < 0) return direct(-EPERM);
    int rc = ntcp_mux_thread_fini();
    if (rc < 0) return direct(rc);
    owner = -1;
    return 0;
}
int stack_exec_backend_listen(int fd, int eventfd, const struct stack_worker_config *config)
{
    (void)eventfd;
    if (!config) return fail(EINVAL);
    if (lem_ntcp_owner()) return -1;
    if (config->index != (unsigned)owner) return fail(EXDEV);
    return lem_listen_postprocess(fd);
}

int lem_socket(int domain, int type, int protocol)
{ return result(ntcp_mux_socket(domain, type, protocol)); }
int lem_close(int fd) { return result(ntcp_mux_close(fd)); }
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len)
{ return result(ntcp_mux_bind(fd, addr, len)); }
int lem_listen(int fd, int backlog) { return result(ntcp_mux_listen(fd, backlog)); }
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    if (addr && !len) return fail(EFAULT);
    return result(ntcp_mux_accept(fd, addr, len, 0));
}
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{ return result(ntcp_mux_getsockname(fd, addr, len)); }
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{ return result(ntcp_mux_getpeername(fd, addr, len)); }
int lem_fcntl(int fd, int cmd, ...)
{
    int value = 0, rc;
    if (cmd == F_SETFL || cmd == F_SETFD) {
        va_list ap;
        va_start(ap, cmd);
        value = va_arg(ap, int);
        va_end(ap);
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
         * Validated as sockets; epoll instances give ENOTSOCK. */
        rc = ntcp_mux_get_nonblocking(fd);
        if (rc < 0) return fail(-rc);
        if (cmd == F_GETFD) return FD_CLOEXEC;
        return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    default:
        return fail(EOPNOTSUPP);
    }
}
/* ntcp's own options only (ntcp_mux.h); every other one is ENOPROTOOPT. */
int lem_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{ return result(ntcp_mux_getsockopt(fd, level, name, value, len)); }
int lem_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{ return result(ntcp_mux_setsockopt(fd, level, name, value, len)); }
ssize_t lem_read(int fd, void *buf, size_t len) { return result_size(ntcp_mux_read(fd, buf, len)); }
ssize_t lem_write(int fd, const void *buf, size_t len) { return result_size(ntcp_mux_write(fd, buf, len)); }

/* The flags ntcp honours: MSG_DONTWAIT (a blocking socket turns nonblocking
 * for this call alone) and MSG_NOSIGNAL (ntcp never raises SIGPIPE). */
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
/* As Linux's TCP, no source address (*addrlen becomes 0). */
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags,
                     struct sockaddr *addr, socklen_t *addrlen)
{
    if (addr && !addrlen) return fail(EFAULT);
    int restore;
    if (io_begin(fd, flags, &restore)) return -1;
    ssize_t rc = io_end(fd, restore, ntcp_mux_read(fd, buf, len));
    if (rc >= 0 && addr) *addrlen = 0;
    return rc;
}
/* A destination or control data is refused rather than ignored. */
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen || (msg->msg_control && msg->msg_controllen))
        return fail(EOPNOTSUPP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EMSGSIZE);
    int restore;
    if (io_begin(fd, flags, &restore)) return -1;
    return io_end(fd, restore, ntcp_mux_writev(fd, msg->msg_iov, (int)msg->msg_iovlen));
}
/* The listener is the owner's alone: there is nothing to attach. */
int lem_listen_postprocess(int fd)
{
    if (lem_ntcp_owner()) return -1;
    int rc = ntcp_mux_get_nonblocking(fd);
    return rc < 0 ? fail(-rc) : 0;
}
/* Descriptors are local to their owner thread: none moves to another. */
int lem_socket_release(int fd, struct lem_socket_transfer **out)
{
    (void)fd;
    if (!out) return fail(EFAULT);
    *out = NULL;
    return fail(EOPNOTSUPP);
}
int lem_socket_acquire(struct lem_socket_transfer *token) { (void)token; return fail(EOPNOTSUPP); }
int lem_socket_discard(struct lem_socket_transfer *token) { (void)token; return fail(EOPNOTSUPP); }
