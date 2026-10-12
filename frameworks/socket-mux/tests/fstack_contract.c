#include "socket_mux.h"
#include "stack_exec_backend.h"
#include <assert.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)

static void *wrong_thread(void *initialized)
{
    int error = initialized ? EPERM : ENODEV;
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), error);
    ERROR(mux_fcntl(0, F_GETFL), error);
    ERROR(mux_sync(), error);
    ERROR(mux_fstack_worker_fini(), error);
    ERROR(mux_fini(), error);
    assert(stack_exec_fstack_global_fini() == -error);
    return NULL;
}
static void check_thread(void *initialized)
{
    pthread_t thread;
    assert(pthread_create(&thread, NULL, wrong_thread, initialized) == 0);
    assert(pthread_join(thread, NULL) == 0);
}

/* Optional real-engine check, never invoked by CTest:
 * fstack_contract --live LOCAL_IPV4 --conf=... --proc-type=primary ...
 * Requires an isolated configured engine (single lcore, idle_sleep=0), native
 * local-address routing, and the native recvmsg condition-order fix. */
static int live(int argc, char **argv)
{
    alarm(30);
    struct mux_initializer init = {.program = argv[0], .argc = argc - 3, .argv = argv + 3};
    assert(mux_init(&init) == 0);
    struct fstack_thread_initializer worker = {.index = 0};
    assert(mux_thread_init(&worker) == 0);
    check_thread(&worker);
    ERROR(mux_thread_init(&worker), EALREADY);
    int listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    assert(mux_fcntl(listener, F_GETFL) & O_NONBLOCK);
    ERROR(mux_fcntl(listener, F_SETFL, 0), EOPNOTSUPP);
    int one = 1;
    assert(mux_setsockopt(listener, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == 0);
    assert(mux_setsockopt(listener, SOL_SOCKET, SO_RCVLOWAT, &one, sizeof(one)) == 0);
    assert(mux_setsockopt(listener, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    assert(inet_pton(AF_INET, argv[2], &addr.sin_addr) == 1);
    assert(mux_bind(listener, (void *)&addr, sizeof(addr)) == 0);
    socklen_t size = sizeof(addr);
    assert(mux_getsockname(listener, (void *)&addr, &size) == 0);
    assert(mux_listen(listener, 4) == 0);
    int client = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(client >= 0);
    int rc = mux_connect(client, (void *)&addr, size);
    assert(rc == 0 || (rc == -1 && errno == EINPROGRESS));
    int accepted;
    struct { unsigned char address; unsigned char canary; } small = {0, 0xa5};
    size = 1;
    while ((accepted = mux_accept(listener, (void *)&small, &size)) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(mux_sync() == 0);
    }
    assert(small.canary == 0xa5 && size == sizeof(addr));
    assert(mux_fcntl(accepted, F_GETFL) & O_NONBLOCK);
    ERROR(mux_fstack_worker_fini(), EBUSY);
    assert(stack_exec_fstack_global_fini() == -EBUSY);
    char data[] = "AB", received[2] = {0};
    struct iovec out[2] = {{data, 1}, {data + 1, 1}};
    struct iovec saved[2]; memcpy(saved, out, sizeof(saved));
    struct msghdr message = {.msg_iov = out, .msg_iovlen = 2};
    while ((rc = mux_sendmsg(client, &message, MSG_DONTWAIT | MSG_NOSIGNAL)) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOTCONN);
        assert(memcmp(saved, out, sizeof(saved)) == 0);
        assert(mux_sync() == 0);
    }
    assert(rc == 2 && memcmp(saved, out, sizeof(saved)) == 0);
    char peek;
    while (mux_recv(accepted, &peek, 1, MSG_PEEK | MSG_DONTWAIT) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(mux_sync() == 0);
    }
    assert(peek == 'A');
    struct iovec in[2] = {{received, 1}, {received + 1, 1}};
    message = (struct msghdr){.msg_iov = in, .msg_iovlen = 2};
    assert(mux_recvmsg(accepted, &message, MSG_DONTWAIT) == 2);
    assert(!memcmp(received, "AB", 2));
    memcpy(saved, in, sizeof(saved));
    ERROR(mux_readv(accepted, in, 2), EAGAIN);
    assert(memcmp(saved, in, sizeof(saved)) == 0);
    int ep = mux_epoll_create1(EPOLL_CLOEXEC);
    assert(ep >= 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.u64 = 0};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_ADD, client, &ev) == 0);
    assert(mux_epoll_wait(ep, &ev, 1, -1) == 1 && ev.data.u64 == 0);
    ev = (struct epoll_event){.events = EPOLLOUT, .data.u64 = UINT64_C(0xfedcba9876543210)};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_MOD, client, &ev) == 0);
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 1 && ev.data.u64 == UINT64_C(0xfedcba9876543210));
    assert(mux_close(ep) == 0);
    /* UDP preserves sender length while bounding output, and BSD TRUNC must
     * become Linux MSG_TRUNC (the two constants have different bit values). */
    int datagram = mux_socket(AF_INET, SOCK_DGRAM, 0);
    assert(datagram >= 0);
    addr.sin_port = 0;
    assert(mux_bind(datagram, (void *)&addr, sizeof(addr)) == 0);
    size = sizeof(addr);
    assert(mux_getsockname(datagram, (void *)&addr, &size) == 0);
    assert(mux_sendto(datagram, data, 2, MSG_DONTWAIT, (void *)&addr, size) == 2);
    small.canary = 0xa5;
    message = (struct msghdr){.msg_name = &small, .msg_namelen = 1,
                             .msg_iov = in, .msg_iovlen = 1};
    while ((rc = mux_recvmsg(datagram, &message, MSG_DONTWAIT)) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(message.msg_namelen == 1 && small.canary == 0xa5);
        assert(mux_sync() == 0);
    }
    assert(rc == 1 && received[0] == 'A');
    assert(message.msg_flags == MSG_TRUNC);
    assert(message.msg_namelen == sizeof(addr) && small.canary == 0xa5);
    assert(mux_close(datagram) == 0);
    assert(mux_close(accepted) == 0);
    assert(mux_close(client) == 0);
    assert(mux_close(listener) == 0);
    assert(mux_fstack_worker_fini() == 0);
    ERROR(mux_thread_init(&worker), EALREADY);
    assert(stack_exec_fstack_global_fini() == 0);
    ERROR(mux_sync(), ESHUTDOWN);
    ERROR(mux_fini(), ESHUTDOWN);
    alarm(0);
    return 0;
}

/* Link the real provider/native archive, but never initialize EAL/NICs. */
int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--live")) return live(argc, argv);
    assert(argc == 1);
    ERROR(mux_init(NULL), EINVAL);
    assert(stack_exec_backend_init(NULL, 0, NULL) == -EINVAL);
    struct mux_initializer init = {.program = "contract", .argc = -1};
    ERROR(mux_init(&init), EINVAL);
    init.argc = INT_MAX; ERROR(mux_init(&init), EINVAL);
    init.argc = 1; ERROR(mux_init(&init), EINVAL);
    char *missing[] = {NULL}; init.argv = missing; ERROR(mux_init(&init), EINVAL);
    struct fstack_thread_initializer worker = {.index = 1};
    ERROR(mux_thread_init(&worker), EINVAL);
    worker.index = 0; ERROR(mux_thread_init(&worker), ENODEV);
    struct stack_worker_config config = {.index = 1, .cpu = -1};
    assert(stack_exec_backend_thread_init(&config) == -EINVAL);
    config.index = 0; config.cpu = 0;
    assert(stack_exec_backend_thread_init(&config) == -EINVAL);
    config.cpu = -1;
    assert(stack_exec_backend_thread_init(&config) == -ENODEV);
    assert(stack_exec_backend_listen(0, 1, &config) == -ENODEV);
    assert(stack_exec_backend_listen(0, 1, NULL) == -EINVAL);
    assert(stack_exec_backend_thread_fini() == -ENODEV);
    ERROR(mux_fini(), ENODEV);
    assert(stack_exec_fstack_global_fini() == -ENODEV);
    check_thread(NULL);
    ERROR(mux_socket(AF_UNIX, SOCK_STREAM, 0), EAFNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_RAW, 0), ESOCKTNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), ENODEV);
    ERROR(mux_close(0), ENODEV);
    ERROR(mux_fcntl(0, F_GETFL), ENODEV);
    ERROR(mux_fcntl(0, F_SETFL, 0), EOPNOTSUPP);
    ERROR(mux_fcntl(0, F_SETFL, O_NONBLOCK), ENODEV);
    ERROR(mux_shutdown(0, 3), EINVAL);
    ERROR(mux_bind(0, NULL, 0), EFAULT);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_bind(0, (void *)&addr, 1), EINVAL);
    ERROR(mux_bind(0, (void *)&addr, sizeof(struct sockaddr_storage) + 1), EINVAL);
    ERROR(mux_connect(0, (void *)&addr, sizeof(addr)), ENODEV);
    ERROR(mux_accept(0, (void *)&addr, NULL), EFAULT);
    ERROR(mux_accept(0, NULL, NULL), ENODEV);
    ERROR(mux_getsockname(0, NULL, NULL), EFAULT);
    ERROR(mux_remote_getsockname(1, 0, NULL, NULL), EXDEV);
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, NULL, sizeof(int)), EFAULT);
    int value = 1;
    ERROR(mux_setsockopt(0, IPPROTO_TCP, TCP_NODELAY, &value, 1), EINVAL);
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, &value, sizeof(value)), ENODEV);
    struct linger linger = {.l_onoff = 1, .l_linger = 1};
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_linger = 0;
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), ENODEV);
    ERROR(mux_getsockopt(0, SOL_SOCKET, SO_ERROR, &value, NULL), EFAULT);
    char byte = 0;
    ERROR(mux_read(0, &byte, (size_t)INT_MAX + 1), EINVAL);
    ERROR(mux_write(0, NULL, 1), EFAULT);
    ERROR(mux_recv(0, &byte, 1, MSG_WAITALL), EOPNOTSUPP);
    ERROR(mux_recv(0, &byte, 1, MSG_PEEK | MSG_DONTWAIT), ENODEV);
    ERROR(mux_send(0, &byte, 1, MSG_MORE), EOPNOTSUPP);
    ERROR(mux_send(0, &byte, 1, MSG_DONTWAIT | MSG_NOSIGNAL), ENODEV);
    ERROR(mux_readv(0, NULL, -1), EINVAL);
    ERROR(mux_writev(0, NULL, 1), EFAULT);
    struct iovec iov[2] = {{&byte, INT_MAX}, {&byte, 1}};
    ERROR(mux_writev(0, iov, 2), EINVAL);
    ERROR(mux_sendmsg(0, NULL, 0), EFAULT);
    struct msghdr msg = {.msg_iovlen = SIZE_MAX};
    ERROR(mux_recvmsg(0, &msg, 0), EINVAL);
    msg = (struct msghdr){.msg_control = &byte};
    ERROR(mux_sendmsg(0, &msg, 0), ENOTSUP);
    ERROR(mux_recvmsg(0, &msg, 0), ENOTSUP);
    msg = (struct msghdr){.msg_iov = iov, .msg_iovlen = 2};
    ERROR(mux_recvmsg(0, &msg, 0), EINVAL);
    iov[0].iov_len = 1;
    struct iovec original[2]; memcpy(original, iov, sizeof(iov));
    ERROR(mux_recvmsg(0, &msg, MSG_PEEK), ENODEV);
    ERROR(mux_sendmsg(0, &msg, MSG_NOSIGNAL), ENODEV);
    assert(memcmp(original, iov, sizeof(iov)) == 0);
    ERROR(mux_sendto(0, &byte, 1, 0, NULL, 1), EINVAL);
    ERROR(mux_recvfrom(0, &byte, 1, 0, (void *)&addr, NULL), EFAULT);
    ERROR(mux_epoll_create(0), EINVAL);
    ERROR(mux_epoll_create1(1), EINVAL);
    ERROR(mux_epoll_ctl(0, -1, 1, NULL), EINVAL);
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_ADD, 1, NULL), EFAULT);
    ERROR(mux_epoll_wait(0, NULL, 0, 0), EINVAL);
    ERROR(mux_epoll_wait(0, NULL, 1, 0), EFAULT);
    struct epoll_event event = {.data.u64 = UINT64_MAX};
    ERROR(mux_epoll_wait(0, &event, 1, 0), ENODEV);
    assert(event.data.u64 == UINT64_MAX);
    ERROR(mux_poll(NULL, 0, 0), ENOTSUP);
    ERROR(mux_select(0, NULL, NULL, NULL, NULL), ENOTSUP);
    ERROR(mux_sync(), ENODEV);
    return 0;
}
