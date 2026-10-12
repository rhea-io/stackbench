/* Installed real-library contract: never initialize EAL or network devices. */
#include "socket_mux.h"
#include "stack_exec_backend.h"
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/uio.h>
#define ERROR(call, e) do { errno = 0; assert((call) == -1); assert(errno == (e)); } while (0)
static void *foreign(void *arg)
{
    (void)arg;
    struct mux_initializer init = {.program = "foreign"};
    ERROR(mux_init(&init), EPERM); /* Reject before native initialization. */
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), ENODEV);
    ERROR(mux_sync(), ENODEV);
    ERROR(mux_fini(), ENODEV);
    return NULL;
}
int main(void)
{
    ERROR(mux_init(NULL), EINVAL);
    assert(stack_exec_backend_init(NULL, 0, NULL) == -EINVAL);
    struct mux_initializer init = {.program = "invalid", .argc = INT_MAX};
    ERROR(mux_init(&init), EINVAL);
    struct stack_worker_config config = {.index = 0, .cpu = -1};
    assert(stack_exec_backend_thread_init(&config) == -ENODEV);
    config.cpu = 0;
    assert(stack_exec_backend_thread_init(&config) == -EINVAL);
    assert(stack_exec_backend_thread_fini() == -ENODEV);
    assert(stack_exec_demikernel_global_fini() == -ENODEV);
    ERROR(mux_socket(AF_UNIX, SOCK_STREAM, 0), EAFNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_DGRAM, 0), ESOCKTNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), ENODEV);
    ERROR(mux_fcntl(500, F_GETFL), ENODEV);
    ERROR(mux_bind(500, NULL, 0), EFAULT);
    ERROR(mux_getsockname(500, NULL, NULL), EFAULT);
    ERROR(mux_recv(500, NULL, 1, 0), EFAULT);
    ERROR(mux_send(500, NULL, 0, MSG_MORE), EOPNOTSUPP);
    struct iovec iov[] = {{(void *)"x", SSIZE_MAX}, {(void *)"y", 1}};
    ERROR(mux_writev(500, iov, 2), EINVAL);
    ERROR(mux_readv(500, NULL, -1), EINVAL);
    struct msghdr msg = {.msg_control = &msg};
    ERROR(mux_recvmsg(500, &msg, 0), EOPNOTSUPP);
    struct epoll_event ev = {.events = EPOLLET};
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_ADD, 500, &ev), EOPNOTSUPP);
    ERROR(mux_epoll_wait(0, &ev, 1, 0), ENODEV);
    ERROR(mux_close(500), ENODEV);
    ERROR(mux_fini(), ENODEV);
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, foreign, NULL));
    assert(!pthread_join(thread, NULL));
    return 0;
}
