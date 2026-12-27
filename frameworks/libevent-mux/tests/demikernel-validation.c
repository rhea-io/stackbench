/* Installed real-library contract checks. No Catnip/EAL/network initialization. */
#define _GNU_SOURCE
#include <libevent_mux.h>
#include <stack_exec_backend.h>
#include <stack_exec_demikernel.h>
#include <demi/libos.h>
#include <demi/wait.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)
static int native_poll(void)
{
    const struct timespec no_wait = {0};
    demi_qresult_t qr;
    int count = 0;
    return demi_wait_next_n(&qr, 1, &count, &no_wait);
}
static void *preinit(void *unused)
{
    (void)unused;
    struct stack_worker_config config = {.cpu = -1};
    assert(native_poll() == ENOSYS);
    ERROR(lem_socket(AF_INET, SOCK_STREAM, 0), ENODEV);
    ERROR(lem_close(500), ENODEV);
    ERROR(lem_bind(500, NULL, 0), ENODEV);
    ERROR(lem_listen(500, 1), ENODEV);
    ERROR(lem_accept(500, NULL, NULL), ENODEV);
    ERROR(lem_getsockname(500, NULL, NULL), ENODEV);
    ERROR(lem_getpeername(500, NULL, NULL), ENODEV);
    ERROR(lem_fcntl(500, F_GETFL), ENODEV);
    ERROR(lem_getsockopt(500, SOL_SOCKET, SO_ERROR, NULL, NULL), ENODEV);
    ERROR(lem_setsockopt(500, SOL_SOCKET, SO_LINGER, NULL, 0), ENODEV);
    ERROR(lem_read(500, NULL, 0), ENODEV);
    ERROR(lem_write(500, NULL, 0), ENODEV);
    ERROR(lem_recvfrom(500, NULL, 0, MSG_PEEK, NULL, NULL), ENODEV);
    ERROR(lem_sendmsg(500, NULL, 0), ENODEV);
    ERROR(lem_listen_postprocess(500), ENODEV);
    struct lem_socket_transfer *token = (void *)1;
    ERROR(lem_socket_release(500, &token), ENODEV);
    assert(!token);
    ERROR(lem_socket_acquire(NULL), ENODEV);
    ERROR(lem_socket_discard(NULL), ENODEV);
    assert(stack_exec_backend_thread_init(&config) == -ENODEV);
    assert(stack_exec_backend_thread_fini() == -ENODEV);
    assert(stack_exec_demikernel_global_fini() == -ENODEV);
    ERROR(stack_exec_backend_listen(500, -1, &config), ENODEV);
    assert(native_poll() == ENOSYS);
    return NULL;
}
static void *foreign(void *unused)
{
    preinit(unused);
    ERROR(stack_exec_backend_init("check", 0, NULL), EPERM);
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
    assert(!pthread_create(&thread, NULL, foreign, NULL));
    assert(!pthread_join(thread, NULL));
    preinit(NULL);
    puts("real installed Demikernel libevent-mux: no-init and foreign-thread guards passed; no native runtime claim");
}
