#define _GNU_SOURCE
#include "native.h"
#include <ff_config.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <rte_lcore.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>

static int fail(int error) { errno = error; return -1; }
int lem_errno(void) { return errno; }
int stack_exec_backend_errno(void) { return errno; }

enum { UNINITIALIZED, INITIALIZING, READY, TERMINAL };
static atomic_int lifecycle;
static _Thread_local struct thread *native_thread;
static _Thread_local int registered;
static pthread_t init_owner;

static int owner(void)
{
    int state = atomic_load(&lifecycle);
    if (state == TERMINAL) return fail(ESHUTDOWN);
    if (state != READY) return fail(ENODEV);
    if (!native_thread || native_thread != pcurthread ||
        !pthread_equal(init_owner, pthread_self()) ||
        rte_lcore_id() != rte_get_main_lcore()) return fail(EPERM);
    return 0;
}
int lem_fstack_owner(void)
{
    if (owner()) return -1;
    return registered ? 0 : fail(EPERM);
}
int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    if (!program || argc < 0 || argc == INT_MAX || (argc && !argv)) return fail(EINVAL);
    for (int i = 0; i < argc; ++i) if (!argv[i]) return fail(EINVAL);
    int expected = UNINITIALIZED;
    if (!atomic_compare_exchange_strong(&lifecycle, &expected, INITIALIZING))
        return fail(EALREADY);
    /* getopt can reorder the vector. v2.0 copies the option strings it keeps. */
    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args) { atomic_store(&lifecycle, UNINITIALIZED); return -1; }
    args[0] = (char *)program;
    for (int i = 0; i < argc; ++i) args[i + 1] = argv[i];
    int rc = ff_init_single(argc + 1, args);
    free(args);
    if (rc) { atomic_store(&lifecycle, TERMINAL); return fail(rc < 0 ? -rc : EIO); }
#ifdef NETSTACKBENCH_FIXED /* F-Stack only prints a line when it refuses a setting. This one is a repair, so read it back. */
    int mib[24], ms = 0; size_t n = sizeof(mib), size = sizeof(ms); const struct ff_freebsd_cfg *set = ff_global_cfg.freebsd.sysctl;
    while (set && strcmp(set->name, "net.inet.tcp.persmin")) set = set->next;
    if (ff_sysctl((int[]){0, 3}, 2, mib, &n, "net.inet.tcp.persmin", 20) || ff_sysctl(mib, n / sizeof(int), &ms, &size, NULL, 0) || !set || ms != atoi(set->str))
        return fprintf(stderr, "F-Stack: net.inet.tcp.persmin is %d ms, the launcher set %s\n", ms, set ? set->str : "nothing"), fail(EINVAL);
    int stream = -1;
    n = sizeof(mib), size = sizeof(stream);
    if (!ff_sysctl((int[]){0, 3}, 2, mib, &n, "net.inet.tcp.soreceive_stream", 29)) ff_sysctl(mib, n / sizeof(int), &stream, &size, NULL, 0);
    fprintf(stderr, "sb: setting soreceive_stream=%d\n", stream);
#endif
    init_owner = pthread_self();
    native_thread = pcurthread;
    atomic_store(&lifecycle, READY);
    return 0;
}
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
    if (!config) return -EINVAL;
    if (owner()) return -errno;
    if (config->index != 0 || config->cpu != -1) return -ENOTSUP;
    if (registered) return -EBUSY;
    registered = 1;
    return 0;
}
int stack_exec_backend_thread_fini(void)
{
    if (owner()) return -errno;
    registered = 0;
    return 0;
}
int stack_exec_fstack_global_fini(void)
{
    if (owner()) return -errno;
    if (registered) return -EBUSY;
    /* Submit staged packets once before terminal cleanup, not a TCP drain. */
    ff_stop_run();
    /* Leave EAL's possibly aliased arguments to process exit, not free(). */
    dpdk_argc = 0;
    int rc = ff_run_fini();
    if (rc >= 0 || rc == -EIO) atomic_store(&lifecycle, TERMINAL);
    return rc;
}

int lem_socket(int domain, int type, int protocol)
{
    if (lem_fstack_owner()) return -1;
    if (domain != AF_INET && domain != AF_INET6) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    return ff_socket(domain, type | SOCK_NONBLOCK, protocol);
}
int lem_close(int fd) { return lem_fstack_owner() ? -1 : ff_close(fd); }
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (lem_fstack_owner()) return -1;
    if (!addr) return fail(EFAULT);
    if (len < sizeof(sa_family_t)) return fail(EINVAL);
    sa_family_t family;
    memcpy(&family, addr, sizeof(family));
    socklen_t size;
    if (family == AF_INET) size = sizeof(struct sockaddr_in);
    else if (family == AF_INET6) size = sizeof(struct sockaddr_in6);
    else return fail(EAFNOSUPPORT);
    if (len < size) return fail(EINVAL);
    struct sockaddr_storage storage;
    memcpy(&storage, addr, size);
    return ff_bind(fd, (const struct linux_sockaddr *)&storage, size);
}
int lem_listen(int fd, int backlog)
{ return lem_fstack_owner() ? -1 : ff_listen(fd, backlog); }
static void address_out(const struct sockaddr_storage *storage, socklen_t size,
                        struct sockaddr *addr, socklen_t *len)
{
    socklen_t copied = *len < size ? *len : size;
    if (copied > sizeof(*storage)) copied = sizeof(*storage);
    memcpy(addr, storage, copied);
    *len = size;
}
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    if (lem_fstack_owner()) return -1;
    if (addr && !len) return fail(EFAULT);
    struct sockaddr_storage storage = {0};
    socklen_t size = sizeof(storage);
    int rc = ff_accept4(fd, addr ? (struct linux_sockaddr *)&storage : NULL,
                       addr ? &size : NULL, SOCK_NONBLOCK);
    if (rc >= 0 && addr) address_out(&storage, size, addr, len);
    return rc;
}
static int getname(int fd, struct sockaddr *addr, socklen_t *len, int peer)
{
    if (lem_fstack_owner()) return -1;
    if (!addr || !len) return fail(EFAULT);
    struct sockaddr_storage storage = {0};
    socklen_t size = sizeof(storage);
    int rc = peer ? ff_getpeername(fd, (struct linux_sockaddr *)&storage, &size) :
                    ff_getsockname(fd, (struct linux_sockaddr *)&storage, &size);
    if (!rc) address_out(&storage, size, addr, len);
    return rc;
}
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{ return getname(fd, addr, len, 0); }
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{ return getname(fd, addr, len, 1); }
int lem_fcntl(int fd, int cmd, ...)
{
    if (lem_fstack_owner()) return -1;
    if (cmd == F_GETFL || cmd == F_GETFD) return ff_fcntl(fd, cmd, (uintptr_t)0);
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap;
    va_start(ap, cmd);
    int flags = va_arg(ap, int);
    va_end(ap);
    if (cmd == F_SETFL && (!(flags & O_NONBLOCK) ||
        (flags & ~(O_NONBLOCK | O_ACCMODE)))) return fail(EOPNOTSUPP);
    if (cmd == F_SETFD && (flags & ~FD_CLOEXEC)) return fail(EOPNOTSUPP);
    return ff_fcntl(fd, cmd, (uintptr_t)flags) < 0 ? -1 : 0;
}
/* Option numbers are translated natively, but structured payloads such as
 * TCP_INFO are not. Forward only verified Linux-compatible payloads. */
static int option_size(int level, int name)
{
    if (level == SOL_SOCKET) {
        switch (name) {
        case SO_LINGER: return sizeof(struct linger);
        case SO_REUSEADDR: case SO_REUSEPORT: case SO_KEEPALIVE:
        case SO_SNDBUF: case SO_RCVBUF: case SO_SNDLOWAT: case SO_RCVLOWAT:
        case SO_ERROR: case SO_ACCEPTCONN: case SO_BROADCAST:
        case SO_DONTROUTE: case SO_OOBINLINE: return sizeof(int);
        }
    } else if (level == IPPROTO_TCP) {
        switch (name) {
        case TCP_NODELAY: case TCP_MAXSEG: case TCP_KEEPIDLE:
        case TCP_KEEPINTVL: case TCP_KEEPCNT: return sizeof(int);
        }
    } else if (level == IPPROTO_IPV6 && name == IPV6_V6ONLY) return sizeof(int);
    else if (level == IPPROTO_IP && (name == IP_TOS || name == IP_TTL)) return sizeof(int);
    return fail(ENOTSUP);
}
int lem_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
    if (option_size(level, name) < 0 || lem_fstack_owner()) return -1;
    if (!value || !len) return fail(EFAULT);
    if (level != SOL_SOCKET || name != SO_ERROR) return ff_getsockopt(fd, level, name, value, len);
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
int lem_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
    int size = option_size(level, name);
    if (size < 0 || lem_fstack_owner()) return -1;
    if (!value) return fail(EFAULT);
    if (len < (socklen_t)size) return fail(EINVAL);
    if (level == SOL_SOCKET && name == SO_LINGER) {
        if (len < sizeof(struct linger)) return fail(EINVAL);
        struct linger linger;
        memcpy(&linger, value, sizeof(linger));
        if (linger.l_onoff && linger.l_linger) return fail(EOPNOTSUPP);
    }
    return ff_setsockopt(fd, level, name, value, len);
}
static int buffer(const void *buf, size_t len)
{
    if (lem_fstack_owner()) return -1;
    if (!buf && len) return fail(EFAULT);
    if (len > INT_MAX) return fail(EMSGSIZE);
    return 0;
}
ssize_t lem_read(int fd, void *buf, size_t len)
{ return buffer(buf, len) ? -1 : ff_read(fd, buf, len); }
ssize_t lem_write(int fd, const void *buf, size_t len)
{ return buffer(buf, len) ? -1 : ff_write(fd, buf, len); }
/* ff_sendmsg/recvfrom take BSD message flags, unlike the socket/option APIs. */
static int message_flags(int flags, int receive)
{
    int supported = MSG_DONTWAIT | (receive ? MSG_PEEK : MSG_NOSIGNAL);
    if (flags & ~supported) return fail(EOPNOTSUPP);
    return ((flags & MSG_DONTWAIT) ? 0x80 : 0) |
           ((flags & MSG_PEEK) ? 0x2 : 0) |
           ((flags & MSG_NOSIGNAL) ? 0x20000 : 0);
}
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags,
                     struct sockaddr *addr, socklen_t *addrlen)
{
    if (buffer(buf, len)) return -1;
    int native_flags = message_flags(flags, 1);
    if (native_flags < 0) return -1;
    if (addr && !addrlen) return fail(EFAULT);
    struct sockaddr_storage storage = {0};
    socklen_t size = sizeof(storage);
    ssize_t rc = ff_recvfrom(fd, buf, len, native_flags,
        addr ? (struct linux_sockaddr *)&storage : NULL, addr ? &size : NULL);
    if (rc >= 0 && addr) address_out(&storage, size, addr, addrlen);
    return rc;
}
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (lem_fstack_owner()) return -1;
    if (!msg || (msg->msg_iovlen && !msg->msg_iov)) return fail(EFAULT);
    int native_flags = message_flags(flags, 0);
    if (native_flags < 0) return -1;
    if (msg->msg_name || msg->msg_namelen || msg->msg_control || msg->msg_controllen)
        return fail(EOPNOTSUPP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EMSGSIZE);
    struct iovec iov[IOV_MAX];
    size_t total = 0;
    for (size_t i = 0; i < msg->msg_iovlen; ++i) {
        iov[i] = msg->msg_iov[i];
        if (!iov[i].iov_base && iov[i].iov_len) return fail(EFAULT);
        if (iov[i].iov_len > INT_MAX - total) return fail(EMSGSIZE);
        total += iov[i].iov_len;
    }
    /* Native sendit can advance iovecs even on error; never lend caller vectors. */
    struct msghdr copy = *msg;
    copy.msg_iov = iov;
    copy.msg_flags = 0;
    return ff_sendmsg(fd, &copy, native_flags);
}
int lem_listen_postprocess(int fd)
{
    if (lem_fstack_owner()) return -1;
    int listening = 0;
    socklen_t len = sizeof(listening);
    if (ff_getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len)) return -1;
    return listening ? 0 : fail(EINVAL);
}
int stack_exec_backend_listen(int fd, int eventfd, const struct stack_worker_config *config)
{
    (void)eventfd;
    if (!config || config->index != 0) return fail(EINVAL);
    return lem_listen_postprocess(fd);
}
int lem_socket_release(int fd, struct lem_socket_transfer **out)
{
    (void)fd;
    if (!out) return fail(EFAULT);
    *out = NULL;
    return lem_fstack_owner() ? -1 : fail(EOPNOTSUPP);
}
int lem_socket_acquire(struct lem_socket_transfer *token)
{ (void)token; return lem_fstack_owner() ? -1 : fail(EOPNOTSUPP); }
int lem_socket_discard(struct lem_socket_transfer *token)
{ (void)token; return lem_fstack_owner() ? -1 : fail(EOPNOTSUPP); }
