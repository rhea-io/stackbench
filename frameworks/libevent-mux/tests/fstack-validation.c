/* Link with the real F-Stack and libevent-mux archives. No EAL/NIC initialization. */
#define _GNU_SOURCE
#include "../src/backend.h"
#include "../src/native.h"
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdio.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)

static void *preinit(void *unused)
{
    (void)unused;
    struct stack_worker_config config = {.index = 0, .cpu = -1};
    assert(!stack_worker_active());
    assert(ff_run_once() == -ENODEV);
    assert(ff_run_fini() == -ENODEV);
    ERROR(lem_fstack_owner(), ENODEV);
    ERROR(lem_socket(AF_INET, SOCK_STREAM, 0), ENODEV);
    ERROR(lem_close(0), ENODEV);
    ERROR(lem_bind(0, NULL, 0), ENODEV);
    ERROR(lem_listen(0, 1), ENODEV);
    ERROR(lem_accept(0, NULL, NULL), ENODEV);
    ERROR(lem_getsockname(0, NULL, NULL), ENODEV);
    ERROR(lem_getpeername(0, NULL, NULL), ENODEV);
    ERROR(lem_fcntl(0, F_GETFL), ENODEV);
    ERROR(lem_fcntl(0, F_GETFD), ENODEV);
    ERROR(lem_fcntl(0, F_SETFL, 0), ENODEV);
    ERROR(lem_getsockopt(0, SOL_SOCKET, SO_ERROR, NULL, NULL), ENODEV);
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_LINGER, NULL, 0), ENODEV);
    /* ABI-incompatible options must fail before entering the native stack. */
    struct tcp_info info = {0};
    socklen_t info_len = sizeof(info);
    ERROR(lem_getsockopt(0, IPPROTO_TCP, TCP_INFO, &info, &info_len), ENOTSUP);
    ERROR(lem_setsockopt(0, IPPROTO_TCP, TCP_INFO, &info, sizeof(info)), ENOTSUP);
    int value = 0;
    ERROR(lem_setsockopt(0, SOL_SOCKET, -1, &value, sizeof(value)), ENOTSUP);
    ERROR(lem_read(0, NULL, 0), ENODEV);
    ERROR(lem_write(0, NULL, 0), ENODEV);
    ERROR(lem_recvfrom(0, NULL, 0, MSG_DONTWAIT, NULL, NULL), ENODEV);
    struct msghdr msg = {0};
    ERROR(lem_sendmsg(0, &msg, MSG_NOSIGNAL | MSG_DONTWAIT), ENODEV);
    struct lem_socket_transfer *token = (void *)1;
    ERROR(lem_socket_release(0, &token), ENODEV);
    assert(!token);
    ERROR(lem_socket_acquire(NULL), ENODEV);
    ERROR(lem_socket_discard(NULL), ENODEV);
    ERROR(lem_listen_postprocess(0), ENODEV);
    ERROR(stack_exec_backend_listen(0, 0, &config), ENODEV);
    assert(stack_exec_backend_thread_init(&config) == -ENODEV);
    assert(stack_exec_backend_thread_fini() == -ENODEV);
    assert(stack_exec_fstack_global_fini() == -ENODEV);
    errno = 0;
    assert(lem_backend_init(NULL) == NULL && errno == ENODEV);
    /* Rejections must leave the real native lifecycle untouched. */
    assert(ff_run_once() == -ENODEV && ff_run_fini() == -ENODEV);
    return NULL;
}
int main(void)
{
    ERROR(stack_exec_backend_init(NULL, 0, NULL), EINVAL);
    ERROR(stack_exec_backend_init("check", -1, NULL), EINVAL);
    ERROR(stack_exec_backend_init("check", INT_MAX, NULL), EINVAL);
    ERROR(stack_exec_backend_init("check", 1, NULL), EINVAL);
    char *args[] = {NULL};
    ERROR(stack_exec_backend_init("check", 1, args), EINVAL);
    preinit(NULL);
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, preinit, NULL));
    assert(!pthread_join(thread, NULL));
    preinit(NULL);
    puts("F-Stack adapter: real-library preinit guards on main and foreign pthread passed (no EAL/NIC)");
    return 0;
}
