/* Link with libevent-mux, stack-executor and the matching real libvppcom.
 * Default: preattachment only. --options: native option checks, no peer.
 * --live ADDRESS: use an already-running VPP
 * configured without mq eventfd; a real peer must connect to ADDRESS:2120
 * and drain data. This test never starts a daemon. */
#define _GNU_SOURCE
#include "../src/backend.h"
#include "../src/native.h"
#include <event2/event.h>
#include <assert.h>
#include <arpa/inet.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)

static void preattachment(void)
{
    assert(vppcom_worker_index() < 0);
    ERROR(lem_socket(AF_INET, SOCK_STREAM, 0), EPERM);
    ERROR(lem_close(0), EPERM);
    ERROR(lem_read(0, NULL, 0), EPERM);
    ERROR(lem_write(0, NULL, 0), EPERM);
    struct msghdr msg = {0};
    ERROR(lem_sendmsg(0, &msg, 0), EPERM);
    errno = 0;
    assert(lem_backend_init(NULL) == NULL && errno == EPERM);
    /* Invalid linger arguments must not reach native session attributes. */
    struct linger linger = {0};
    socklen_t len = sizeof(linger) - 1;
    ERROR(lem_getsockopt(0, SOL_SOCKET, SO_LINGER, &linger, &len), EINVAL);
    ERROR(lem_getsockopt(0, SOL_SOCKET, SO_LINGER, NULL, &len), EFAULT);
    ERROR(lem_getsockopt(0, SOL_SOCKET, SO_LINGER, &linger, NULL), EFAULT);
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, len), EINVAL);
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_LINGER, NULL, sizeof(linger)), EFAULT);
    linger = (struct linger){1, 0};
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_linger = 1;
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger = (struct linger){0, 0};
    len = sizeof(linger);
    ERROR(lem_getsockopt(0, SOL_SOCKET, SO_LINGER, &linger, &len), EPERM);
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, len), EPERM);
    int enabled = 1;
    len = sizeof(enabled);
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, NULL, len), EFAULT);
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, &enabled, len - 1), EINVAL);
    ERROR(lem_getsockopt(0, SOL_SOCKET, SO_REUSEPORT, NULL, &len), EFAULT);
    ERROR(lem_getsockopt(0, SOL_SOCKET, SO_REUSEPORT, &enabled, NULL), EFAULT);
    ERROR(lem_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, &enabled, len), EPERM);
    ERROR(lem_getsockopt(0, SOL_SOCKET, SO_REUSEPORT, &enabled, &len), EPERM);
}

static void options(void)
{
    assert(stack_worker_active() && vppcom_worker_index() >= 0);
    int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int enabled = 1, got = 0;
    socklen_t len = sizeof(got);
    assert(lem_getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &got, &len) == 0);
    assert(got == 1 && len == sizeof(got)); /* Intrinsic even before setting. */
    const int values[] = {1, 2, -1, INT_MIN, INT_MAX};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        assert(lem_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &values[i], sizeof(int)) == 0);
    enabled = 0;
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &enabled, sizeof(enabled)), EOPNOTSUPP);
    /* Zero, short, exact and oversized getters copy only the available int. */
    for (socklen_t size = 0; size <= sizeof(int) + 1; ++size) {
        unsigned char bytes[sizeof(int) + 1], expected[sizeof(bytes)];
        memset(bytes, 0xa5, sizeof(bytes));
        memset(expected, 0xa5, sizeof(expected));
        got = 1;
        memcpy(expected, &got, size < sizeof(got) ? size : sizeof(got));
        len = size;
        assert(lem_getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, bytes, &len) == 0);
        assert(len == sizeof(got) && !memcmp(bytes, expected, sizeof(bytes)));
    }
    enabled = 1;
    len = sizeof(enabled);
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, NULL, len), EFAULT);
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &enabled, len - 1), EINVAL);
    ERROR(lem_getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, NULL, &len), EFAULT);
    ERROR(lem_getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &got, NULL), EFAULT);
    ERROR(lem_setsockopt(fd, IPPROTO_TCP, SO_REUSEPORT, &enabled, len), ENOPROTOOPT);
    ERROR(lem_getsockopt(fd, IPPROTO_TCP, SO_REUSEPORT, &got, &len), ENOPROTOOPT);
    /* A foreign worker's namespace must be rejected before native lookup. */
    int foreign = fd ^ (1 << 24);
    ERROR(lem_setsockopt(foreign, SOL_SOCKET, SO_REUSEPORT, &enabled, len), EXDEV);
    ERROR(lem_getsockopt(foreign, SOL_SOCKET, SO_REUSEPORT, &got, &len), EXDEV);
    ERROR(lem_setsockopt(-1, SOL_SOCKET, SO_REUSEPORT, &enabled, len), EBADF);
    ERROR(lem_getsockopt(-1, SOL_SOCKET, SO_REUSEPORT, &got, &len), EBADF);
    int epfd = vppcom_epoll_create();
    assert(epfd >= 0);
    ERROR(lem_setsockopt(epfd, SOL_SOCKET, SO_REUSEPORT, &enabled, len), ENOTSUP);
    ERROR(lem_getsockopt(epfd, SOL_SOCKET, SO_REUSEPORT, &got, &len), ENOTSUP);
    /* Epoll close frees synchronously. Check before another allocation can
     * reuse this slot; ordinary unconnected TCP close need not reclaim it. */
    assert(lem_close(epfd) == 0);
    ERROR(lem_setsockopt(epfd, SOL_SOCKET, SO_REUSEPORT, &enabled, len), -VPPCOM_EBADFD);
    ERROR(lem_getsockopt(epfd, SOL_SOCKET, SO_REUSEPORT, &got, &len), -VPPCOM_EBADFD);
    int udp = vppcom_session_create(VPPCOM_PROTO_UDP, 1);
    assert(udp >= 0);
    ERROR(lem_setsockopt(udp, SOL_SOCKET, SO_REUSEPORT, &enabled, len), ENOTSUP);
    ERROR(lem_getsockopt(udp, SOL_SOCKET, SO_REUSEPORT, &got, &len), ENOTSUP);
    assert(lem_close(udp) == 0);
    assert(lem_close(fd) == 0);
    puts("real VCL SO_REUSEPORT option checks passed");
}

static int options_main(int argc, char **argv)
{
    (void)argc; (void)argv;
    options();
    return 0;
}

static int live(int argc, char **argv)
{
    assert(argc == 3 && stack_worker_active() && vppcom_worker_index() >= 0);
    options();
    struct event_base *base = event_base_new();
    assert(base && !strcmp(event_base_get_method(base), "raw-stack"));
    errno = 0;
    assert(event_base_new() == NULL && errno == EOPNOTSUPP);
    event_base_free(base);
    base = event_base_new();
    assert(base && !strcmp(event_base_get_method(base), "raw-stack"));

    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    struct linger linger = {.l_onoff = 1};
    socklen_t len = sizeof(linger);
    ERROR(lem_setsockopt(listener, SOL_SOCKET, SO_LINGER, &linger, len), EOPNOTSUPP);
    linger.l_onoff = 0;
    assert(lem_setsockopt(listener, SOL_SOCKET, SO_LINGER, &linger, len) == 0);
    assert(lem_getsockopt(listener, SOL_SOCKET, SO_LINGER, &linger, &len) == 0);
    assert(len == sizeof(linger) && linger.l_onoff == 0 && linger.l_linger == 0);
    struct linger timed = {1, 1};
    ERROR(lem_setsockopt(listener, SOL_SOCKET, SO_LINGER, &timed, sizeof(timed)), EOPNOTSUPP);

    int epfd = vppcom_epoll_create();
    assert(epfd >= 0);
    ERROR(lem_setsockopt(epfd, SOL_SOCKET, SO_LINGER, &linger, len), ENOTSUP);
    ERROR(lem_getsockopt(epfd, SOL_SOCKET, SO_LINGER, &linger, &len), ENOTSUP);
    assert(lem_close(epfd) == 0);
    /* No intervening allocation: this native epoll slot is actually free. */
    ERROR(lem_getsockopt(epfd, SOL_SOCKET, SO_LINGER, &linger, &len), -VPPCOM_EBADFD);
    ERROR(lem_setsockopt(epfd, SOL_SOCKET, SO_LINGER, &linger, len), -VPPCOM_EBADFD);
    struct msghdr msg = {0};
    ERROR(lem_sendmsg(epfd, &msg, 0), -VPPCOM_EBADFD);
    int udp = vppcom_session_create(VPPCOM_PROTO_UDP, 1);
    assert(udp >= 0);
    ERROR(lem_setsockopt(udp, SOL_SOCKET, SO_LINGER, &linger, len), ENOTSUP);
    ERROR(lem_getsockopt(udp, SOL_SOCKET, SO_LINGER, &linger, &len), ENOTSUP);
    assert(lem_close(udp) == 0);
    assert(lem_sendmsg(listener, &msg, 0) == 0);
    struct iovec empty[2] = {{0}, {0}};
    msg.msg_iov = empty; msg.msg_iovlen = 2;
    assert(lem_sendmsg(listener, &msg, 0) == 0);
    ERROR(lem_sendmsg(listener, &msg, MSG_DONTWAIT), EOPNOTSUPP);
    ERROR(lem_sendmsg(listener, &msg, MSG_OOB), EOPNOTSUPP);

    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(2120)};
    assert(inet_pton(AF_INET, argv[2], &addr.sin_addr) == 1);
    assert(lem_bind(listener, (void *)&addr, sizeof(addr)) == 0);
    assert(lem_listen(listener, 4) == 0);
    puts("live listener ready on port 2120"); fflush(stdout);
    int fd = lem_accept(listener, NULL, NULL);
    assert(fd >= 0);
    linger.l_onoff = 0;
    assert(lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, &len) == 0);
    assert(linger.l_onoff == 0 && linger.l_linger == 0);
    linger = (struct linger){0, 42}; /* Disabled linger ignores the timeout. */
    assert(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
    assert(lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, &len) == 0);
    assert(linger.l_onoff == 0 && linger.l_linger == 0);
    assert(lem_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    assert(lem_sendmsg(fd, &msg, MSG_DONTWAIT) == 0);

    char byte = 'Z';
    struct iovec iov[3] = {{NULL, 0}, {&byte, 1}, {NULL, 1}};
    msg.msg_iov = iov; msg.msg_iovlen = 3;
    ERROR(lem_sendmsg(fd, &msg, 0), EFAULT); /* Validate beyond the first vector. */
    iov[2] = (struct iovec){&byte, INT_MAX};
    ERROR(lem_sendmsg(fd, &msg, 0), EMSGSIZE);
    iov[2].iov_len = (size_t)INT_MAX + 1;
    ERROR(lem_sendmsg(fd, &msg, 0), EMSGSIZE);
    msg.msg_iovlen = IOV_MAX + 1;
    ERROR(lem_sendmsg(fd, &msg, 0), EMSGSIZE);
    msg.msg_iovlen = 3;

    /* No buffer-size setter has run: native TX_FIFO_LEN is actual capacity. */
    uint32_t capacity, size = sizeof(capacity);
    assert(vppcom_session_attr(fd, VPPCOM_ATTR_GET_TX_FIFO_LEN, &capacity, &size) == 0);
    assert(capacity > 0 && capacity < INT_MAX / 2);
    size_t large = (size_t)capacity * 2;
    char *data = malloc(large);
    assert(data);
    memset(data, 'A', large);
    iov[1] = (struct iovec){data, large};
    iov[2] = (struct iovec){&byte, 1};
    ssize_t sent = lem_sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
    assert(sent > 0 && (size_t)sent < large);
    printf("native partial write: %zd of %zu bytes (FIFO %u)\n", sent, large, capacity);
    free(data);
    assert(lem_close(fd) == 0);
    assert(lem_close(listener) == 0);
    event_base_free(base);
    return 0;
}

int main(int argc, char **argv)
{
    preattachment();
    if ((argc == 3 && !strcmp(argv[1], "--live")) ||
        (argc == 2 && !strcmp(argv[1], "--options"))) {
        alarm(30);
        int rc = stack_worker_run(argc, argv, argc == 2 ? options_main : live);
        alarm(0);
        return rc;
    }
    assert(argc == 1);
    puts("real VCL preattachment checks passed (live checks not requested)");
    return 0;
}
