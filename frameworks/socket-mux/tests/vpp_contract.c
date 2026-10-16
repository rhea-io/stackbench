#include "socket_mux.h"
#include <assert.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/uio.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)

/* Optional live check: configured VPP plus a Linux peer sending one 'A' byte
 * to address:2119. Peer must wait for 'AP' before sending anything else.
 * No CTest invocation uses this mode. */
static int live(const char *host)
{
    alarm(15);
    struct mux_initializer init = {.program = "vpp-contract"};
    struct vpp_thread_initializer worker = {.index = 0};
    assert(mux_init(&init) == 0);
    assert(mux_thread_init(&worker) == 0);
    int listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(2119)};
    assert(inet_pton(AF_INET, host, &addr.sin_addr) == 1);
    assert(mux_bind(listener, (void *)&addr, sizeof(addr)) == 0);
    struct linger linger = {.l_onoff = 1};
    ERROR(mux_setsockopt(listener, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_onoff = 0;
    assert(mux_setsockopt(listener, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
    assert(mux_listen(listener, 4) == 0);
    puts("live listener ready"); fflush(stdout);
    int fd = mux_accept(listener, NULL, NULL);
    assert(fd >= 0);
    socklen_t linger_len = sizeof(linger);
    linger.l_onoff = 0;
    assert(mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, &linger_len) == 0);
    assert(linger.l_onoff == 0 && linger.l_linger == 0);
    linger.l_onoff = 0;
    assert(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
    assert(mux_fcntl(fd, F_SETFL, O_RDWR) == 0);
    int value = 1;
    socklen_t len = sizeof(value);
    assert(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, len) == 0);
    value = 0;
    assert(mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) == 0 && value == 1);
    value = 0;
    ERROR(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)), EOPNOTSUPP);
    char bytes[2] = {0, 'Z'};
    struct iovec iov[2] = {{bytes, 1}, {bytes + 1, 1}};
    assert(mux_readv(fd, iov, 2) == 1);
    assert(bytes[0] == 'A' && bytes[1] == 'Z');
    assert(mux_write(fd, bytes, 1) == 1);
    int ep = mux_epoll_create1(0);
    assert(ep >= 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.u64 = UINT64_C(0xfedcba9876543210)};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 1);
    struct timespec start, end;
    assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
    assert(mux_epoll_wait(ep, &ev, 1, -1) == 1);
    assert(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
    assert((end.tv_sec - start.tv_sec) * 1000000000LL + end.tv_nsec - start.tv_nsec < 1000000000LL);
    assert((ev.events & EPOLLOUT) && ev.data.u64 == UINT64_C(0xfedcba9876543210));
    assert(mux_write(fd, "P", 1) == 1);
    assert(mux_close(ep) == 0);
    assert(mux_close(fd) == 0);
    assert(mux_close(listener) == 0);
    assert(mux_vpp_worker_fini() == 0);
    assert(mux_fini() == 0);
    alarm(0);
    return 0;
}

/* Real-library pre-attachment checks; no daemon or kernel-fd fallback. */
int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--live")) return live(argv[2]);
    assert(argc == 1);
    assert(mux_fini() == 0);
    assert(mux_vpp_worker_fini() == 0);
    ERROR(mux_init(NULL), EINVAL);
    struct mux_initializer init = {.program = "contract", .argc = 1};
    ERROR(mux_init(&init), EOPNOTSUPP);
    struct vpp_thread_initializer worker = {.index = 0};
    ERROR(mux_thread_init(&worker), EPERM);
    ERROR(mux_socket(AF_UNIX, SOCK_STREAM, 0), EAFNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_DGRAM, 0), ESOCKTNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), EPERM);
    ERROR(mux_close(0), EPERM);
    ERROR(mux_fcntl(0, F_GETFL), EPERM);
    ERROR(mux_shutdown(0, 3), EINVAL);
    ERROR(mux_bind(0, NULL, 0), EFAULT);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_bind(0, (void *)&addr, 1), EINVAL);
    ERROR(mux_connect(0, (void *)&addr, sizeof(addr)), EPERM);
    struct sockaddr_in6 addr6 = {.sin6_family = AF_INET6, .sin6_scope_id = 1};
    ERROR(mux_bind(0, (void *)&addr6, sizeof(addr6)), EOPNOTSUPP);
    ERROR(mux_accept(0, (void *)&addr, NULL), EFAULT);
    ERROR(mux_getsockname(0, NULL, NULL), EFAULT);
    ERROR(mux_getpeername(0, NULL, NULL), EFAULT);
    ERROR(mux_remote_getsockname(1, 0, NULL, NULL), EXDEV);
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, NULL, sizeof(int)), EFAULT);
    int value = 1;
    ERROR(mux_setsockopt(0, IPPROTO_TCP, TCP_NODELAY, &value, 1), EINVAL);
    struct linger linger = {.l_onoff = 1};
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_linger = 1;
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_onoff = 0;
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EPERM);
    ERROR(mux_getsockopt(0, SOL_SOCKET, SO_ERROR, &value, NULL), EFAULT);
    char byte = 0;
    ERROR(mux_read(0, &byte, (size_t)INT_MAX + 1), EINVAL);
    ERROR(mux_write(0, NULL, 1), EFAULT);
    ERROR(mux_recv(0, &byte, 1, MSG_WAITALL), EOPNOTSUPP);
    ERROR(mux_send(0, &byte, 1, MSG_MORE), EOPNOTSUPP);
    ERROR(mux_readv(0, NULL, -1), EINVAL);
    ERROR(mux_writev(0, NULL, 1), EFAULT);
    struct iovec iov[2] = {{.iov_base = &byte, .iov_len = INT_MAX}, {.iov_base = &byte, .iov_len = 1}};
    ERROR(mux_writev(0, iov, 2), EINVAL);
    ERROR(mux_sendmsg(0, NULL, 0), EFAULT);
    struct msghdr msg = {.msg_iovlen = SIZE_MAX};
    ERROR(mux_recvmsg(0, &msg, 0), EINVAL);
    ERROR(mux_sendto(0, &byte, 1, 0, (void *)&addr, sizeof(addr)), EOPNOTSUPP);
    ERROR(mux_recvfrom(0, &byte, 1, 0, (void *)&addr, NULL), EFAULT);
    ERROR(mux_epoll_create(0), EINVAL);
    ERROR(mux_epoll_create1(1), EINVAL);
    ERROR(mux_epoll_ctl(0, -1, 1, NULL), EINVAL);
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_ADD, 1, NULL), EFAULT);
    ERROR(mux_epoll_wait(0, NULL, 0, 0), EINVAL);
    ERROR(mux_epoll_wait(0, NULL, 1, 0), EFAULT);
    struct epoll_event event = {.data.u64 = UINT64_MAX};
    ERROR(mux_epoll_wait(0, &event, 1, 0), EPERM);
    assert(event.data.u64 == UINT64_MAX);
    ERROR(mux_poll(NULL, 0, 0), ENOTSUP);
    ERROR(mux_select(0, NULL, NULL, NULL, NULL), ENOTSUP);
    ERROR(mux_sync(), EOPNOTSUPP);
    return 0;
}
