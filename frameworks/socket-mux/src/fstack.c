#if defined(USE_FSTACK)
#include "socket_mux.h"
#include "mux_trace.h"
#include <pthread.h>
#include <ff_api.h>
#include <ff_epoll.h>
#include <ff_config.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>

_Static_assert(sizeof(void *) == sizeof(uint64_t), "native epoll userdata requires 64-bit pointers");

/* No descriptor translation: only lifecycle accounting for adapter handles. */
static atomic_int phase; /* 0: fresh, 1: claimed, 2: ready, 3: terminal */
static _Thread_local struct thread *owner_context;
static _Thread_local int worker, used;
static _Thread_local unsigned handles;
#ifdef MUX_LATENCY_TRACE
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
#endif
static int fail(int error) { errno = error; return -1; }
static int result(int rv) { return rv < 0 ? fail(-rv) : rv; }
static int owner(void)
{
    int state = atomic_load(&phase);
    if (state == 3) return fail(ESHUTDOWN);
    if (state != 2) return fail(ENODEV);
    if (!owner_context || pcurthread != owner_context) return fail(EPERM);
    return 0;
}
static int ready(void)
{
    if (owner()) return -1;
    return worker ? 0 : fail(EPERM);
}
static int descriptor(int fd)
{
    if (ready()) return -1;
    return fd < 0 ? fail(EBADF) : 0;
}
static int created(int fd) { if (fd >= 0) ++handles; return fd; }

int mux_init(struct mux_initializer *init)
{
    if (!init || !init->program || init->argc < 0 || init->argc == INT_MAX ||
        (init->argc && !init->argv)) return fail(EINVAL);
    for (int i = 0; i < init->argc; ++i) if (!init->argv[i]) return fail(EINVAL);
    /* Native getopt may rearrange argv. Never mutate the caller's array, and
     * retain a NULL sentinel independently of construct_argv. */
    char **args = calloc((size_t)init->argc + 2, sizeof(*args));
    if (!args) return -1;
    args[0] = init->program;
    for (int i = 0; i < init->argc; ++i) args[i + 1] = init->argv[i];
    int fresh = 0;
    if (!atomic_compare_exchange_strong(&phase, &fresh, 1)) {
        free(args); return fail(EALREADY);
    }
    int rc = ff_init_single(init->argc + 1, args);
    free(args);
    if (rc) return result(rc); /* Native failed init is claimed, not retryable. */
#ifdef NETSTACKBENCH_FIXED /* F-Stack only prints a line when it refuses a setting. This one is a repair, so read it back. */
    int mib[24], ms = 0; size_t n = sizeof(mib), size = sizeof(ms); const struct ff_freebsd_cfg *set = ff_global_cfg.freebsd.sysctl;
    while (set && strcmp(set->name, "net.inet.tcp.persmin")) set = set->next;
    if (ff_sysctl((int[]){0, 3}, 2, mib, &n, "net.inet.tcp.persmin", 20) || ff_sysctl(mib, n / sizeof(int), &ms, &size, NULL, 0) || !set || ms != atoi(set->str))
        return fprintf(stderr, "F-Stack: net.inet.tcp.persmin is %d ms, the launcher set %s\n", ms, set ? set->str : "nothing"), fail(EINVAL);
#endif
    owner_context = pcurthread;
    mux_backend = MUX_BACKEND_FSTACK;
    atomic_store(&phase, 2);
    return 0;
}
int mux_thread_init(BACKEND_THREAD_INITIALIZER *init)
{
    if (!init || init->index != 0) return fail(EINVAL);
    if (owner()) return -1;
    if (used) return fail(EALREADY);
    worker = used = 1;
#ifdef MUX_LATENCY_TRACE
    mux_trace_tls = mux_trace_worker_init((uint32_t)init->index, "fstack");
#endif
    return 0;
}
int mux_fstack_worker_fini(void)
{
    if (owner()) return -1;
    if (handles) return fail(EBUSY);
#ifdef MUX_LATENCY_TRACE
    mux_trace_worker_fini(mux_trace_tls);
    mux_trace_tls = NULL;
#endif
    worker = 0;
    return 0;
}
int stack_exec_fstack_global_fini(void)
{
    if (owner()) return -errno;
    if (worker || handles) return -EBUSY;
    ff_stop_run();
    /* Leave EAL's possibly aliased arguments to process exit, not free(). */
    dpdk_argc = 0;
    int rc = ff_run_fini();
    /* EIO means native EAL cleanup failed after terminal transition. Other
     * errors reject cleanup without changing native lifecycle state. */
    if (rc >= 0 || rc == -EIO) atomic_store(&phase, 3);
    return rc;
}
int mux_fini(void) { return result(stack_exec_fstack_global_fini()); }
int mux_sync(void) { return ready() ? -1 : result(ff_run_once()); }
int mux_getcpu_index(void) { return ready() ? -1 : 0; }
int mux_getcpu(void) { return ready() ? -1 : sched_getcpu(); }
int mux_setport_affinity(int cpu, int port) { (void)cpu; (void)port; return fail(ENOTSUP); }
int mux_epoll_timeout(int timeout) { (void)timeout; return 0; }
int mux_listen_postprocess(int fd)
{
    if (descriptor(fd)) return -1;
    return ff_fcntl(fd, F_GETFL, (uintptr_t)0) < 0 ? -1 : 0;
}
int mux_listen_epoll_postprocess(int fd, int ep, BACKEND_THREAD_INITIALIZER *init)
{
    if (!init || init->index != 0) return fail(EINVAL);
    if (descriptor(ep)) return -1;
    if (ff_fcntl(ep, F_GETFD, (uintptr_t)0) < 0) return -1;
    return mux_listen_postprocess(fd);
}
int mux_socket(int domain, int type, int protocol)
{
    if (domain != AF_INET && domain != AF_INET6) return fail(EAFNOSUPPORT);
    int base = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (base != SOCK_STREAM && base != SOCK_DGRAM) return fail(ESOCKTNOSUPPORT);
    if (protocol && protocol != (base == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP))
        return fail(EPROTONOSUPPORT);
    return ready() ? -1 : created(ff_socket(domain, type | SOCK_NONBLOCK, protocol));
}
int mux_close(int fd)
{
    if (descriptor(fd)) return -1;
    int rc = ff_close(fd);
    if (!rc && handles) --handles;
#ifdef MUX_LATENCY_TRACE
    if (!rc && mux_trace_tls) mux_trace_on_close(mux_trace_tls, fd);
#endif
    return rc;
}
int mux_shutdown(int fd, int how)
{
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) return fail(EINVAL);
    return descriptor(fd) ? -1 : ff_shutdown(fd, how);
}
static int address_input(const struct sockaddr *addr, socklen_t len)
{
    if (!addr) return fail(EFAULT);
    if (len < sizeof(sa_family_t) || len > sizeof(struct sockaddr_storage)) return fail(EINVAL);
    sa_family_t family;
    memcpy(&family, addr, sizeof(family));
    if (family != AF_INET && family != AF_INET6) return fail(EAFNOSUPPORT);
    if (len != (family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6)))
        return fail(EINVAL);
    return 0;
}
static void address_output(struct sockaddr *addr, socklen_t *len,
                           const struct sockaddr_storage *storage, socklen_t size)
{
    size_t n = *len < size ? *len : size;
    if (n > sizeof(*storage)) n = sizeof(*storage);
    memcpy(addr, storage, n);
    *len = size;
}
int mux_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (address_input(addr, len) || descriptor(fd)) return -1;
    int rc = ff_bind(fd, (const struct linux_sockaddr *)addr, len);
#ifdef MUX_LATENCY_TRACE
    if (!rc && mux_trace_tls) mux_trace_on_bind(mux_trace_tls, fd, addr, len);
#endif
    return rc;
}
int mux_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (address_input(addr, len) || descriptor(fd)) return -1;
    return ff_connect(fd, (const struct linux_sockaddr *)addr, len);
}
int mux_listen(int fd, int backlog) { return descriptor(fd) ? -1 : ff_listen(fd, backlog); }
int mux_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    if (addr && !len) return fail(EFAULT);
    if (descriptor(fd)) return -1;
    struct sockaddr_storage storage = {0};
    socklen_t size = sizeof(storage);
#ifdef MUX_LATENCY_TRACE
    int want_peer = (addr != NULL) || (mux_trace_tls != NULL);
    int accepted = ff_accept4(fd, want_peer ? (struct linux_sockaddr *)&storage : NULL,
                              want_peer ? &size : NULL, SOCK_NONBLOCK);
    if (accepted >= 0) {
        if (addr) address_output(addr, len, &storage, size);
        if (mux_trace_tls) {
            struct sockaddr_storage local_ss = {0};
            socklen_t local_len = sizeof(local_ss);
            const struct sockaddr *local_p = NULL;
            if (ff_getsockname(accepted, (void *)&local_ss, &local_len) == 0)
                local_p = (const struct sockaddr *)&local_ss;
            mux_trace_on_accept(mux_trace_tls, fd, accepted,
                                (const struct sockaddr *)&storage, size,
                                local_p, local_len);
        }
    }
    return created(accepted);
#else
    int accepted = ff_accept4(fd, addr ? (struct linux_sockaddr *)&storage : NULL,
                             addr ? &size : NULL, SOCK_NONBLOCK);
    if (accepted >= 0 && addr) address_output(addr, len, &storage, size);
    return created(accepted);
#endif
}
static int getname(int fd, struct sockaddr *addr, socklen_t *len, int peer)
{
    if (!addr || !len) return fail(EFAULT);
    if (descriptor(fd)) return -1;
    struct sockaddr_storage storage = {0};
    socklen_t size = sizeof(storage);
    int rc = peer ? ff_getpeername(fd, (void *)&storage, &size) :
                    ff_getsockname(fd, (void *)&storage, &size);
    if (!rc) address_output(addr, len, &storage, size);
    return rc;
}
int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *len) { return getname(fd, addr, len, 0); }
int mux_getpeername(int fd, struct sockaddr *addr, socklen_t *len) { return getname(fd, addr, len, 1); }
int mux_remote_getsockname(int core, int fd, struct sockaddr *addr, socklen_t *len)
{
    if (core != 0) return fail(EXDEV);
    return mux_getsockname(fd, addr, len);
}
int mux_fcntl(int fd, int cmd, ...)
{
    uintptr_t arg = 0; /* ff_fcntl unconditionally consumes its third argument. */
    if (cmd == F_SETFL || cmd == F_SETFD) {
        va_list ap; va_start(ap, cmd); int value = va_arg(ap, int); va_end(ap);
        if (cmd == F_SETFL && (!(value & O_NONBLOCK) || (value & ~(O_NONBLOCK | O_ACCMODE))))
            return fail(EOPNOTSUPP);
        if (cmd == F_SETFD && (value & ~FD_CLOEXEC)) return fail(EOPNOTSUPP);
        arg = (uintptr_t)value;
    } else if (cmd != F_GETFL && cmd != F_GETFD) return fail(EOPNOTSUPP);
    if (descriptor(fd)) return -1;
    int rc = ff_fcntl(fd, cmd, arg);
    return rc >= 0 && (cmd == F_SETFL || cmd == F_SETFD) ? 0 : rc;
}
/* Forward only options whose native payload ABI is known to match Linux.
 * In particular TCP_INFO and ancillary-enabling options are not portable. */
static int option_size(int level, int opt)
{
    if (level == SOL_SOCKET) {
        switch (opt) {
        case SO_LINGER: return sizeof(struct linger);
        case SO_REUSEADDR: case SO_REUSEPORT: case SO_KEEPALIVE:
        case SO_SNDBUF: case SO_RCVBUF: case SO_SNDLOWAT: case SO_RCVLOWAT:
        case SO_ERROR: case SO_ACCEPTCONN: case SO_BROADCAST:
        case SO_DONTROUTE: case SO_OOBINLINE: return sizeof(int);
        }
    } else if (level == IPPROTO_TCP) {
        switch (opt) {
        case TCP_NODELAY: case TCP_MAXSEG: case TCP_KEEPIDLE:
        case TCP_KEEPINTVL: case TCP_KEEPCNT: return sizeof(int);
        }
    } else if (level == IPPROTO_IPV6 && opt == IPV6_V6ONLY) return sizeof(int);
    else if (level == IPPROTO_IP && (opt == IP_TOS || opt == IP_TTL)) return sizeof(int);
    return fail(ENOTSUP);
}
int mux_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
    if (!value) return fail(EFAULT);
    int size = option_size(level, opt);
    if (size < 0) return -1;
    if (len < (socklen_t)size) return fail(EINVAL);
    if (level == SOL_SOCKET && opt == SO_LINGER) {
        if (len != sizeof(struct linger)) return fail(EINVAL);
        struct linger linger; memcpy(&linger, value, sizeof(linger));
        if (linger.l_onoff && linger.l_linger) return fail(EOPNOTSUPP);
    }
    return descriptor(fd) ? -1 : ff_setsockopt(fd, level, opt, value, len);
}
int mux_getsockopt(int fd, int level, int opt, void *value, socklen_t *len)
{
    if (!value || !len) return fail(EFAULT);
    if (option_size(level, opt) < 0) return -1;
    if (descriptor(fd)) return -1;
    if (level != SOL_SOCKET || opt != SO_ERROR) return ff_getsockopt(fd, level, opt, value, len);
    /* Use FreeBSD SOL_SOCKET/SO_ERROR in both builds; never translate twice. */
    extern void ff_os_errno(int);
    int error, saved = errno;
    socklen_t size = sizeof(error);
    if ((int)*len < 0) return fail(EINVAL);
    if (ff_getsockopt_freebsd(fd, 0xffff, 0x1007, &error, &size)) return -1;
    ff_os_errno(error);
    error = errno;
    errno = saved;
    if (*len > sizeof(error)) *len = sizeof(error);
    memcpy(value, &error, *len);
    return 0;
}
int mux_socket_process_error(int fd)
{
    int error = 0; socklen_t len = sizeof(error);
    if (mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len)) return -1;
    return error ? fail(error) : 0;
}
/* Pinned FreeBSD sys/socket.h, not Linux MSG_* bit values. */
static int message_flags(int flags, int sending)
{
    int allowed = MSG_DONTWAIT | (sending ? MSG_NOSIGNAL : MSG_PEEK);
    if (flags & ~allowed) return fail(EOPNOTSUPP);
    return ((flags & MSG_DONTWAIT) ? 0x80 : 0) |
           ((flags & MSG_NOSIGNAL) ? 0x20000 : 0) |
           ((flags & MSG_PEEK) ? 2 : 0);
}
/* A full so_snd drains only when the stack runs: on EAGAIN run it once, so
 * the send can be retried once; a failed run leaves its own errno. */
static int drained(ssize_t rc) { return rc < 0 && errno == EAGAIN && !mux_sync(); }
static int buffer(const void *buf, size_t len)
{
    if (len > INT_MAX) return fail(EINVAL);
    return len && !buf ? fail(EFAULT) : 0;
}
ssize_t mux_recv(int fd, void *buf, size_t len, int flags)
{
    int native = message_flags(flags, 0);
    if (native < 0 || buffer(buf, len) || descriptor(fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (mux_trace_tls && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
    ssize_t rc = ff_recv(fd, buf, len, native);
    if (mux_trace_tls && rc > 0 && !(flags & MSG_PEEK))
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    return ff_recv(fd, buf, len, native);
#endif
}
ssize_t mux_send(int fd, const void *buf, size_t len, int flags)
{
    int native = message_flags(flags, 1);
    if (native < 0 || buffer(buf, len) || descriptor(fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = ff_send(fd, buf, len, native);
    if (drained(rc)) rc = ff_send(fd, buf, len, native);
    if (mux_trace_tls && rc > 0)
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    ssize_t rc = ff_send(fd, buf, len, native);
    return drained(rc) ? ff_send(fd, buf, len, native) : rc;
#endif
}
ssize_t mux_read(int fd, void *buf, size_t len)
{
    if (buffer(buf, len) || descriptor(fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = ff_read(fd, buf, len);
    if (mux_trace_tls && rc > 0)
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    return ff_read(fd, buf, len);
#endif
}
ssize_t mux_write(int fd, const void *buf, size_t len)
{
    if (buffer(buf, len) || descriptor(fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = ff_write(fd, buf, len);
    if (drained(rc)) rc = ff_write(fd, buf, len);
    if (mux_trace_tls && rc > 0)
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    ssize_t rc = ff_write(fd, buf, len);
    return drained(rc) ? ff_write(fd, buf, len) : rc;
#endif
}
static int vectors(const struct iovec *iov, size_t count)
{
    if (count > IOV_MAX) return fail(EINVAL);
    if (count && !iov) return fail(EFAULT);
    size_t total = 0;
    for (size_t i = 0; i < count; ++i) {
        if (iov[i].iov_len > INT_MAX - total) return fail(EINVAL);
        if (buffer(iov[i].iov_base, iov[i].iov_len)) return -1;
        total += iov[i].iov_len;
    }
    return 0;
}
static ssize_t vector_io(int fd, const struct iovec *iov, int count, int sending)
{
    if (count < 0) return fail(EINVAL);
    if (vectors(iov, count)) return -1;
    if (descriptor(fd)) return -1;
    /* Native kern I/O may advance vectors, including on an error. */
    struct iovec copy[IOV_MAX];
    if (count) memcpy(copy, iov, count * sizeof(*iov));
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = sending ? ff_writev(fd, copy, count) : ff_readv(fd, copy, count);
    if (sending && drained(rc)) {
        if (count) memcpy(copy, iov, count * sizeof(*iov));
        rc = ff_writev(fd, copy, count);
    }
    if (mux_trace_tls && rc > 0) {
        if (sending) mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        else mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
    }
    return rc;
#else
    if (!sending) return ff_readv(fd, copy, count);
    ssize_t rc = ff_writev(fd, copy, count);
    if (!drained(rc)) return rc;
    if (count) memcpy(copy, iov, count * sizeof(*iov));
    return ff_writev(fd, copy, count);
#endif
}
ssize_t mux_readv(int fd, const struct iovec *iov, int count) { return vector_io(fd, iov, count, 0); }
ssize_t mux_writev(int fd, const struct iovec *iov, int count) { return vector_io(fd, iov, count, 1); }
ssize_t mux_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t size)
{
    int native = message_flags(flags, 1);
    if (native < 0 || buffer(buf, len)) return -1;
    if (!addr && size) return fail(EINVAL);
    if (addr && address_input(addr, size)) return -1;
    if (descriptor(fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = mux_trace_tls ? mux_trace_rdtsc() : 0;
    ssize_t rc = ff_sendto(fd, buf, len, native, (const struct linux_sockaddr *)addr, size);
    if (drained(rc)) rc = ff_sendto(fd, buf, len, native, (const struct linux_sockaddr *)addr, size);
    if (mux_trace_tls && rc > 0)
        mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
    return rc;
#else
    ssize_t rc = ff_sendto(fd, buf, len, native, (const struct linux_sockaddr *)addr, size);
    return drained(rc) ? ff_sendto(fd, buf, len, native, (const struct linux_sockaddr *)addr, size) : rc;
#endif
}
ssize_t mux_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *size)
{
    if (addr && !size) return fail(EFAULT);
    int native = message_flags(flags, 0);
    if (native < 0 || buffer(buf, len) || descriptor(fd)) return -1;
    struct sockaddr_storage storage = {0};
    socklen_t actual = sizeof(storage);
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (mux_trace_tls && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    ssize_t rc = ff_recvfrom(fd, buf, len, native, addr ? (void *)&storage : NULL,
                             addr ? &actual : NULL);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0 && !(flags & MSG_PEEK))
        mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
#endif
    if (rc >= 0 && addr) address_output(addr, size, &storage, actual);
    return rc;
}
static ssize_t message_io(int fd, struct msghdr *msg, int flags, int sending)
{
    if (!msg) return fail(EFAULT);
    /* Ancillary ABI/option conversion is not safe to forward blindly. */
    if (msg->msg_control || msg->msg_controllen) return fail(ENOTSUP);
    if (!msg->msg_name && msg->msg_namelen) return fail(EINVAL);
    if (sending && msg->msg_name && address_input(msg->msg_name, msg->msg_namelen)) return -1;
    int native = message_flags(flags, sending);
    if (native < 0 || vectors(msg->msg_iov, msg->msg_iovlen) || descriptor(fd)) return -1;
    struct iovec iov[IOV_MAX];
    if (msg->msg_iovlen) memcpy(iov, msg->msg_iov, msg->msg_iovlen * sizeof(*iov));
    struct sockaddr_storage storage = {0};
    struct msghdr copy = *msg;
    copy.msg_iov = iov;
    copy.msg_flags = 0;
    if (!sending && msg->msg_name) {
        copy.msg_name = &storage;
        copy.msg_namelen = sizeof(storage);
    }
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (mux_trace_tls && (sending || !(flags & MSG_PEEK))) ? mux_trace_rdtsc() : 0;
#endif
    ssize_t rc = sending ? ff_sendmsg(fd, &copy, native) : ff_recvmsg(fd, &copy, native);
    if (sending && drained(rc)) {
        if (msg->msg_iovlen) memcpy(iov, msg->msg_iov, msg->msg_iovlen * sizeof(*iov));
        rc = ff_sendmsg(fd, &copy, native);
    }
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc > 0) {
        if (sending) mux_trace_on_send(mux_trace_tls, fd, rc, t_enter);
        else if (!(flags & MSG_PEEK)) mux_trace_on_recv(mux_trace_tls, fd, rc, t_enter);
    }
#endif
    if (rc >= 0 && !sending) {
        if (msg->msg_name) address_output(msg->msg_name, &msg->msg_namelen, &storage, copy.msg_namelen);
        /* FreeBSD reports these receive-result flags; never leak BSD bits.
         * DONTWAIT/PEEK/NBIO are request/internal state, not Linux outputs. */
        msg->msg_flags = ((copy.msg_flags & 1) ? MSG_OOB : 0) |
                         ((copy.msg_flags & 8) ? MSG_EOR : 0) |
                         ((copy.msg_flags & 0x10) ? MSG_TRUNC : 0) |
                         ((copy.msg_flags & 0x20) ? MSG_CTRUNC : 0);
        msg->msg_controllen = 0;
    }
    return rc;
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!msg) return fail(EFAULT);
    struct msghdr copy = *msg;
    return message_io(fd, &copy, flags, 1);
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags) { return message_io(fd, msg, flags, 0); }
int mux_epoll_create(int size)
{
    if (size <= 0) return fail(EINVAL);
    return ready() ? -1 : created(ff_epoll_create(size));
}
int mux_epoll_create1(int flags)
{
    if (flags & ~EPOLL_CLOEXEC) return fail(EINVAL);
    int ep = mux_epoll_create(1);
    if (ep >= 0 && flags && ff_fcntl(ep, F_SETFD, (uintptr_t)FD_CLOEXEC) < 0) {
        int error = errno; mux_close(ep); return fail(error);
    }
    return ep;
}
int mux_epoll_ctl(int ep, int op, int fd, struct epoll_event *event)
{
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) return fail(EINVAL);
    if (op != EPOLL_CTL_DEL && !event) return fail(EFAULT);
    if (op != EPOLL_CTL_DEL && (event->events & ~(EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLERR | EPOLLHUP | EPOLLET | EPOLLONESHOT)))
        return fail(EOPNOTSUPP);
    /* Refuse every ADD or MOD mask with EPOLLRDHUP and without EPOLLIN, alone
     * or with EPOLLOUT, EPOLLERR, EPOLLHUP, EPOLLET or EPOLLONESHOT: only the
     * native read filter, enabled by EPOLLIN, sees a peer FIN, and only its
     * EV_EOF becomes EPOLLRDHUP (kevent_to_epoll); the write filter's EV_EOF
     * marks only that this side cannot send. Such RDHUP interest could never
     * fire, so fail rather than accept it silently. DEL ignores the event. */
    if (op != EPOLL_CTL_DEL && (event->events & (EPOLLIN | EPOLLRDHUP)) == EPOLLRDHUP)
        return fail(EOPNOTSUPP);
    if (descriptor(ep) || descriptor(fd)) return -1;
    /* EPOLLRDHUP is never forwarded: the read filter's EV_EOF reports peer
     * FIN, see mux_epoll_wait. Native DEL never reads its event. */
    if (op == EPOLL_CTL_DEL) return ff_epoll_ctl(ep, op, fd, NULL);
    struct epoll_event native = *event;
    native.events &= ~(uint32_t)EPOLLRDHUP;
    return ff_epoll_ctl(ep, op, fd, &native);
}
/* One native kevent per enabled filter, so one descriptor may appear twice in
 * a single wait (EVFILT_READ and EVFILT_WRITE entries); never merged here.
 * EV_EOF marks only the event's own direction (SBS_CANTRCVMORE for read,
 * SBS_CANTSENDMORE for write) and fflags then holds so_error. */
static void kevent_to_epoll(void **cursor, struct kevent *kev)
{
    struct epoll_event *ev = *cursor;
    uint32_t events = kev->filter == EVFILT_READ ?
        EPOLLIN | ((kev->flags & EV_EOF) ? EPOLLRDHUP : 0) :
        kev->filter == EVFILT_WRITE ? EPOLLOUT : 0;
    if ((kev->flags & EV_EOF) && kev->fflags) events |= EPOLLERR | EPOLLHUP;
    if (kev->flags & EV_ERROR) events = EPOLLERR; /* data is an errno, not readiness */
    ev->events = events;
    /* Zero is valid epoll userdata too; never substitute the descriptor. */
    ev->data.u64 = (uint64_t)(uintptr_t)kev->udata;
    *cursor = ev + 1;
}
/* Linux-compatible half-close readiness from one native wait, with no
 * per-descriptor state:
 * - EVFILT_READ  -> EPOLLIN (data, EOF, or a pending datagram so_error that
 *   recv() returns); on EV_EOF also EPOLLRDHUP (peer FIN, never EPOLLHUP).
 * - EVFILT_WRITE -> EPOLLOUT; EV_EOF alone (local SHUT_WR, or both
 *   directions closed) adds nothing, and the next send reports EPIPE.
 * - EV_EOF with nonzero fflags (so_error: ECONNREFUSED, ECONNRESET,
 *   ETIMEDOUT) on either filter -> also EPOLLERR | EPOLLHUP.
 * - EV_ERROR (registration failure; this wait has no changelist) -> EPOLLERR.
 * - data.u64 carries the registered userdata unchanged.
 * Documented deviations from Linux: EPOLLRDHUP is reported on peer FIN even
 * when it was not requested (callers that do not want it ignore the bit), and
 * a graceful full close reports no EPOLLHUP (HUP only accompanies an error);
 * EOF is still visible as EPOLLRDHUP plus recv() == 0, or as EPIPE on send.
 * A reset, refused or timed-out TCP socket has both directions shut
 * (soisdisconnected), so every send path (send, write, writev, sendmsg)
 * fails with EPIPE before it looks at so_error and leaves it set
 * (sosend_generic). Only a receive (recv, read, readv, recvmsg; not
 * MSG_PEEK) that finds no buffered data, getsockopt(SO_ERROR), or a repeated
 * connect() consumes it (soreceive_generic, sogetopt, soconnectat):
 * soconnectat clears it before the dropped connection fails that connect()
 * with ECONNREFUSED (tcp_usr_connect, tcp6_usr_connect: INP_DROPPED), so the
 * original error is lost. Until then every event of an enabled filter
 * carries EPOLLERR | EPOLLHUP; afterwards the socket's events carry neither
 * and recv() ends with 0 (EOF) after any buffered data, as after a graceful
 * full close.
 * The interest mask only enables native filters (ff_epoll_ctl): EPOLLRDHUP
 * needs EPOLLIN (mux_epoll_ctl refuses it otherwise with EOPNOTSUPP), and a
 * registration with neither EPOLLIN nor EPOLLOUT reports nothing, not even
 * the EPOLLERR | EPOLLHUP that Linux always reports. */
int mux_epoll_wait(int ep, struct epoll_event *events, int count, int timeout)
{
    (void)timeout; /* Busy poll: native wait ignores timeout, never kernel wait. */
    if (count <= 0 || count > INT_MAX / (int)sizeof(*events)) return fail(EINVAL);
    if (!events) return fail(EFAULT);
    if (descriptor(ep) || mux_sync()) return -1;
    int rc = ff_kevent_do_each(ep, NULL, 0, events, count, NULL, kevent_to_epoll);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && rc >= 0) mux_trace_on_epoll_poll_ret(mux_trace_tls, rc);
#endif
    return rc;
}
#endif
