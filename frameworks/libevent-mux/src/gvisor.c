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

static int initialized;
static pthread_t controller;
static atomic_uint workers;
static _Thread_local int worker_index = -1;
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
    int rc = result(gvisor_fini());
    if (!rc) initialized = 0;
    return rc;
}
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
    return 0;
}
static int worker_fini(void)
{
    if (worker_index >= 0) {
        worker_index = -1;
        atomic_fetch_sub(&workers, 1);
    }
    return 0;
}
#define CALL(expression) (owner() ? -1 : result(expression))
#include "native.h"
int lem_socket(int domain, int type, int protocol)
{ return CALL(gvisor_socket(domain, type, protocol)); }
int lem_close(int fd)
{ return CALL(gvisor_close(fd)); }
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len)
{ return CALL(gvisor_bind(fd, (struct sockaddr *)addr, len)); }
int lem_listen(int fd, int backlog)
{ return CALL(gvisor_listen(fd, backlog)); }
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{ return CALL(gvisor_accept(fd, addr, len)); }
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{ return CALL(gvisor_getsockname(fd, addr, len)); }
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{ return CALL(gvisor_getpeername(fd, addr, len)); }
int lem_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{ return CALL(gvisor_getsockopt(fd, level, name, value, len)); }
int lem_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{ return CALL(gvisor_setsockopt(fd, level, name, (void *)value, len)); }
ssize_t lem_read(int fd, void *buf, size_t len)
{ return CALL(gvisor_recv(fd, buf, len, 0)); }
ssize_t lem_write(int fd, const void *buf, size_t len)
{ return CALL(gvisor_send(fd, (void *)buf, len, 0)); }
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen)
{ return CALL(gvisor_recvfrom(fd, buf, len, flags, addr, addrlen)); }
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags)
{ return CALL(gvisor_sendmsg(fd, (struct msghdr *)msg, flags)); }
int lem_fcntl(int fd, int cmd, ...)
{
    if (owner()) return -1;
    int value = 0;
    if (cmd == F_SETFL || cmd == F_SETFD) {
        va_list args; va_start(args, cmd); value = va_arg(args, int); va_end(args);
    } else if (cmd != F_GETFL && cmd != F_GETFD) return fail(ENOTSUP);
    return result(gvisor_fcntl(fd, cmd, value));
}

int lem_errno(void) { return errno; }
int lem_gvisor_owner(void) { return owner(); }
int lem_listen_postprocess(int fd) { (void)fd; return owner(); }
int stack_exec_backend_init(const char *program, int argc, char **argv)
{ (void)program; (void)argv; return global_init(argc) ? -errno : 0; }
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{ return !config ? -EINVAL : worker_init(config->index) ? -errno : 0; }
int stack_exec_backend_thread_fini(void) { return worker_fini(); }
int stack_exec_backend_errno(void) { return errno; }
int stack_exec_backend_listen(int fd, int epfd, const struct stack_worker_config *config)
{ (void)fd; (void)epfd; (void)config; return owner() ? -errno : 0; }
struct lem_socket_transfer { int fd; };
int lem_socket_release(int fd, struct lem_socket_transfer **out)
{
    if (!out) return fail(EFAULT);
    *out = NULL;
    if (lem_fcntl(fd, F_GETFD) < 0) return -1;
    struct lem_socket_transfer *token = malloc(sizeof(*token));
    if (!token) return -1;
    token->fd = fd;
    *out = token;
    return 0;
}
int lem_socket_acquire(struct lem_socket_transfer *token)
{
    if (owner()) return -1;
    if (!token) return fail(EINVAL);
    int fd = token->fd;
    free(token);
    return fd;
}
int lem_socket_discard(struct lem_socket_transfer *token)
{ int fd = lem_socket_acquire(token); return fd < 0 ? -1 : lem_close(fd); }
