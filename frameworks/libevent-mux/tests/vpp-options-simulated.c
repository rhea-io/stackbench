/* Offline option and write tests, not a VCL lifecycle simulation.
 * cc -std=gnu11 -DUSE_VPP -ffunction-sections -fdata-sections \
 *   -I stacks/vpp/src -I frameworks/socket-mux/src/include \
 *   -I frameworks/libevent-mux/include -I frameworks/stack-executor/include \
 *   frameworks/{socket-mux,libevent-mux}/src/vpp.c \
 *   frameworks/libevent-mux/tests/vpp-options-simulated.c \
 *   -Wl,--gc-sections -pthread -o /tmp/vpp-options && /tmp/vpp-options
 */
#include "socket_mux.h"
#include "libevent_mux.h"
#include <vcl/vppcom.h>
#include <assert.h>
#include <limits.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <string.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)
enum { TCP, UDP, EPOLL, FREED };
static int connection_error, mode = O_NONBLOCK;
static int set_flags_calls, get_flags_calls;
int mux_backend;
int vppcom_app_create(const char *name) { assert(name); return 0; }
int vppcom_worker_index(void) { return 0; }
int vppcom_session_worker(uint32_t fd) { return fd >> 24; }
int vppcom_session_attr(uint32_t fd, uint32_t op, void *value, uint32_t *len)
{
    assert(fd <= FREED); /* Foreign/negative handles must not reach native VCL. */
    assert(*len == sizeof(int));
    if (op == VPPCOM_ATTR_GET_FLAGS) {
        ++get_flags_calls;
        if (fd == FREED) return VPPCOM_EBADFD;
        *(int *)value = mode;
        return 0;
    }
    if (op == VPPCOM_ATTR_SET_FLAGS) {
        ++set_flags_calls;
        if (fd == FREED) return VPPCOM_EBADFD;
        mode = (*(int *)value & O_NONBLOCK) ? (O_RDWR | O_NONBLOCK) : O_RDWR;
        return 0;
    }
    assert(op == VPPCOM_ATTR_GET_PROTOCOL);
    if (fd == FREED) return VPPCOM_EBADFD;
    *(int *)value = fd == UDP ? VPPCOM_PROTO_UDP : VPPCOM_PROTO_TCP;
    return 0;
}
int vppcom_session_get_error(uint32_t fd)
{
    assert(fd == TCP || fd == EPOLL);
    return fd == EPOLL ? VPPCOM_EBADFD : connection_error;
}

static char wire[16];
static size_t used, room;
static int scalar, gathered, write_error;
int vppcom_session_write(uint32_t fd, void *buf, size_t len)
{
    ++scalar;
    if (write_error) return write_error;
    if (!len) return 0;
    if (!room) return -EAGAIN;
    if (len > room) len = room;
    assert(used + len <= sizeof(wire));
    memcpy(wire + used, buf, len);
    used += len;
    room -= len;
    return len;
}
int vppcom_session_write_segments(uint32_t fd, vppcom_data_segment_t *ds, uint32_t count)
{
    ++gathered;
    assert(mode & O_NONBLOCK);
    if (write_error) return write_error;
    size_t len = 0;
    for (unsigned i = 0; i < count; ++i) {
        assert(ds[i].len);
        len += ds[i].len;
    }
    if (len > room) return -EWOULDBLOCK;
    assert(used + len <= sizeof(wire));
    for (unsigned i = 0; i < count; ++i) {
        memcpy(wire + used, ds[i].data, ds[i].len);
        used += ds[i].len;
    }
    room -= len;
    return len;
}
static char rx_wire[16];
static size_t rx_pos, rx_len;
static int rx_blocked_waits;
int vppcom_session_recvfrom(uint32_t fd, void *buf, uint32_t len, int flags, vppcom_endpt_t *ep)
{
    if (fd == FREED) return VPPCOM_EBADFD;
    /* Match VPP v26.10's vppcom_session_recvfrom: only 0 or MSG_PEEK,
     * ignoring MSG_DONTWAIT on peek and rejecting MSG_DONTWAIT alone. */
    if (flags != 0 && !(flags & MSG_PEEK)) return VPPCOM_EAFNOSUPPORT;
    if (rx_pos == rx_len) {
        if (!(mode & O_NONBLOCK)) {
            ++rx_blocked_waits;
            return -EPIPE; /* Distinct sentinel: blocking wait entered. */
        }
        return VPPCOM_EWOULDBLOCK;
    }
    size_t avail = rx_len - rx_pos;
    size_t n = len < avail ? len : avail;
    memcpy(buf, rx_wire + rx_pos, n);
    if (!(flags & MSG_PEEK)) rx_pos += n;
    if (ep && n > 0) {
        ep->is_ip4 = 1;
        ep->port = 0x1234;
        ep->ip[0] = 127; ep->ip[1] = 0; ep->ip[2] = 0; ep->ip[3] = 1;
    }
    return (int)n;
}
int vppcom_session_shutdown(uint32_t fd, int how)
{ assert(how == SHUT_WR); write_error = -EPIPE; return 0; }

static void queue_rx(const char *data)
{
    rx_pos = 0;
    rx_len = strlen(data);
    assert(rx_len <= sizeof(rx_wire));
    memcpy(rx_wire, data, rx_len);
}

static void check_recvs(void)
{
    char buf[8];
    struct sockaddr_in peer;
    socklen_t peerlen;

    /* Nonblocking socket: MSG_DONTWAIT must not trigger EAFNOSUPPORT or SET_FLAGS. */
    mode = O_RDWR | O_NONBLOCK;
    set_flags_calls = rx_blocked_waits = 0;
    queue_rx("");
    ERROR(mux_recv(TCP, buf, 1, MSG_DONTWAIT), EWOULDBLOCK);
    ERROR(mux_recv(TCP, buf, 1, MSG_PEEK | MSG_DONTWAIT), EWOULDBLOCK);
    ERROR(lem_recvfrom(TCP, buf, 1, MSG_DONTWAIT, NULL, NULL), EWOULDBLOCK);
    ERROR(lem_recvfrom(TCP, buf, 1, MSG_PEEK | MSG_DONTWAIT, NULL, NULL), EWOULDBLOCK);
    assert(set_flags_calls == 0 && rx_blocked_waits == 0);

    queue_rx("ab");
    struct iovec iov[2] = {{buf, 1}, {buf + 1, 1}};
    assert(mux_readv(TCP, iov, 2) == 2 && !memcmp(buf, "ab", 2));
    assert(set_flags_calls == 0);

    /* Blocking socket: per-call MSG_DONTWAIT avoids blocking and restores mode. */
    mode = O_RDWR;
    set_flags_calls = get_flags_calls = rx_blocked_waits = 0;
    queue_rx("");
    ERROR(mux_recv(TCP, buf, 1, MSG_DONTWAIT), EWOULDBLOCK);
    assert(!(mode & O_NONBLOCK) && rx_blocked_waits == 0);
    ERROR(mux_recv(TCP, buf, 1, MSG_PEEK | MSG_DONTWAIT), EWOULDBLOCK);
    assert(!(mode & O_NONBLOCK) && rx_blocked_waits == 0);
    ERROR(lem_recvfrom(TCP, buf, 1, MSG_DONTWAIT, NULL, NULL), EWOULDBLOCK);
    assert(!(mode & O_NONBLOCK) && rx_blocked_waits == 0);
    ERROR(lem_recvfrom(TCP, buf, 1, MSG_PEEK | MSG_DONTWAIT, NULL, NULL), EWOULDBLOCK);
    assert(!(mode & O_NONBLOCK) && rx_blocked_waits == 0);
    assert(set_flags_calls == 8);

    /* Blocking socket with queued bytes: peek, read, peer address, two-part readv. */
    queue_rx("xy");
    assert(mux_recv(TCP, buf, 2, MSG_PEEK | MSG_DONTWAIT) == 2 && !memcmp(buf, "xy", 2));
    assert(!(mode & O_NONBLOCK));
    memset(&peer, 0, sizeof(peer));
    peerlen = sizeof(peer);
    assert(lem_recvfrom(TCP, buf, 1, MSG_PEEK | MSG_DONTWAIT, (struct sockaddr *)&peer, &peerlen) == 1);
    assert(buf[0] == 'x' && peer.sin_family == AF_INET && peer.sin_port == 0x1234 && !(mode & O_NONBLOCK));
    assert(lem_recvfrom(TCP, buf, 1, MSG_DONTWAIT, NULL, NULL) == 1 && buf[0] == 'x' && !(mode & O_NONBLOCK));
    assert(mux_recv(TCP, buf, 1, MSG_DONTWAIT) == 1 && buf[0] == 'y' && !(mode & O_NONBLOCK));

    queue_rx("pq");
    memset(buf, 0, sizeof(buf));
    assert(mux_readv(TCP, iov, 2) == 2 && !memcmp(buf, "pq", 2) && !(mode & O_NONBLOCK));

    queue_rx("r");
    buf[0] = 0; buf[1] = 'Z';
    assert(mux_readv(TCP, iov, 2) == 1 && buf[0] == 'r' && buf[1] == 'Z' && !(mode & O_NONBLOCK));
    assert(rx_blocked_waits == 0);

    /* Without MSG_DONTWAIT, zero extra flag queries/sets and blocking path stays intact. */
    queue_rx("");
    get_flags_calls = set_flags_calls = 0;
    ERROR(mux_recv(TCP, buf, 1, 0), EPIPE);
    ERROR(lem_recvfrom(TCP, buf, 1, 0, NULL, NULL), EPIPE);
    assert(get_flags_calls == 0 && set_flags_calls == 0 && rx_blocked_waits == 2);

    /* Freed handle with MSG_DONTWAIT fails with EBADFD. */
    ERROR(mux_recv(FREED, buf, 1, MSG_DONTWAIT), -VPPCOM_EBADFD);
    ERROR(lem_recvfrom(FREED, buf, 1, MSG_DONTWAIT, NULL, NULL), -VPPCOM_EBADFD);
    mode = O_NONBLOCK;
}

static void check_writes(ssize_t (*sendmsg_fn)(int, const struct msghdr *, int))
{
    struct iovec v[] = {{0}, {"abc", 3}, {0}, {"de", 2}, {"f", 1}};
    struct msghdr msg = {.msg_iov = v, .msg_iovlen = 5};
    room = 6;
    used = scalar = gathered = write_error = 0;
    assert(sendmsg_fn(TCP, &msg, 0) == 6);
    assert(gathered == 1 && !scalar && used == 6 && !memcmp(wire, "abcdef", 6));
    ERROR(sendmsg_fn(TCP, &msg, MSG_DONTWAIT), EAGAIN);
    assert(used == 6);
    used = 0;
    room = 2;
    assert(sendmsg_fn(TCP, &msg, 0) == 2);
    v[1] = (struct iovec){"c", 1};
    room = 4;
    assert(sendmsg_fn(TCP, &msg, MSG_DONTWAIT) == 4);
    assert(used == 6 && !memcmp(wire, "abcdef", 6));
    room = 1;
    assert(sendmsg_fn(TCP, &msg, 0) == 1);
    int before_error = scalar;
    assert(!mux_shutdown(TCP, SHUT_WR));
    room = 3;
    ERROR(sendmsg_fn(TCP, &msg, 0), EPIPE);
    write_error = -ECONNRESET;
    ERROR(sendmsg_fn(TCP, &msg, 0), ECONNRESET);
    assert(scalar == before_error && used == 7 && wire[6] == 'c');
    write_error = 0;
    msg.msg_iovlen = 1;
    assert(sendmsg_fn(TCP, &msg, 0) == 0);
    mode = 0;
    msg.msg_iovlen = 5;
    ERROR(sendmsg_fn(TCP, &msg, MSG_DONTWAIT), EOPNOTSUPP);
    room = 1;
    assert(sendmsg_fn(TCP, &msg, 0) == 1 && used == 8);
    mode = O_NONBLOCK;
}

int main(void)
{
    struct mux_initializer init = {.program = "simulated-options"};
    assert(mux_init(&init) == 0);
    check_recvs();
    check_writes(mux_sendmsg);
    check_writes(lem_sendmsg);
    int (*set[])(int, int, int, const void *, socklen_t) = {mux_setsockopt, lem_setsockopt};
    int (*get[])(int, int, int, void *, socklen_t *) = {mux_getsockopt, lem_getsockopt};
    const int errors[] = {0, VPPCOM_EADDRINUSE, VPPCOM_ECONNREFUSED, VPPCOM_EFAULT};
    for (size_t api = 0; api < 2; ++api) {
        struct linger linger = {0, 42};
        socklen_t len = sizeof(linger);
        ERROR(set[api](TCP, SOL_SOCKET, SO_LINGER, NULL, len), EFAULT);
        ERROR(set[api](TCP, SOL_SOCKET, SO_LINGER, &linger, len - 1), EINVAL);
        ERROR(get[api](TCP, SOL_SOCKET, SO_LINGER, NULL, &len), EFAULT);
        ERROR(get[api](TCP, SOL_SOCKET, SO_LINGER, &linger, NULL), EFAULT);
        len--;
        ERROR(get[api](TCP, SOL_SOCKET, SO_LINGER, &linger, &len), EINVAL);
        assert(len == sizeof(linger) - 1 && linger.l_linger == 42);
        for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
            connection_error = errors[i];
            linger = (struct linger){0, 42};
            assert(set[api](TCP, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
            unsigned char bytes[sizeof(linger) + 1], expected[sizeof(bytes)];
            memset(bytes, 0xa5, sizeof(bytes));
            memset(expected, 0xa5, sizeof(expected));
            linger = (struct linger){0};
            memcpy(expected, &linger, sizeof(linger));
            len = sizeof(bytes);
            assert(get[api](TCP, SOL_SOCKET, SO_LINGER, bytes, &len) == 0);
            assert(len == sizeof(linger) && !memcmp(bytes, expected, sizeof(bytes)));
        }
        const int handles[] = {-1, 1 << 24, UDP, EPOLL, FREED};
        const int failures[] = {EBADF, EXDEV, EOPNOTSUPP, EOPNOTSUPP, -VPPCOM_EBADFD};
        len = sizeof(linger);
        for (size_t i = 0; i < sizeof(handles) / sizeof(handles[0]); ++i) {
            ERROR(set[api](handles[i], SOL_SOCKET, SO_LINGER, &linger, len), failures[i]);
            ERROR(get[api](handles[i], SOL_SOCKET, SO_LINGER, &linger, &len), failures[i]);
        }
        for (int enabled = -1; enabled <= 1; enabled += 2) {
            linger = (struct linger){enabled, 0};
            ERROR(set[api](TCP, SOL_SOCKET, SO_LINGER, &linger, len), EOPNOTSUPP);
            linger.l_linger = 1;
            ERROR(set[api](TCP, SOL_SOCKET, SO_LINGER, &linger, len), EOPNOTSUPP);
        }
    }
    int enabled = 1, got;
    socklen_t len = sizeof(got);
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
        connection_error = errors[i];
        assert(lem_setsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, &enabled, len) == 0);
        assert(lem_getsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, &got, &len) == 0 && got == 1);
    }
    const int handles[] = {-1, 1 << 24, UDP, EPOLL, FREED};
    const int failures[] = {EBADF, EXDEV, EOPNOTSUPP, EOPNOTSUPP, -VPPCOM_EBADFD};
    for (size_t i = 0; i < sizeof(handles) / sizeof(handles[0]); ++i) {
        ERROR(lem_setsockopt(handles[i], SOL_SOCKET, SO_REUSEPORT, &enabled, len), failures[i]);
        ERROR(lem_getsockopt(handles[i], SOL_SOCKET, SO_REUSEPORT, &got, &len), failures[i]);
    }
    ERROR(lem_setsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, NULL, len), EFAULT);
    ERROR(lem_setsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, &enabled, len - 1), EINVAL);
    ERROR(lem_getsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, NULL, &len), EFAULT);
    ERROR(lem_getsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, &got, NULL), EFAULT);
    const int values[] = {0, 1, 2, -1, INT_MIN, INT_MAX};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        if (values[i]) assert(lem_setsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, &values[i], len) == 0);
        else ERROR(lem_setsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, &values[i], len), EOPNOTSUPP);
    }
    for (socklen_t size = 0; size <= sizeof(int) + 1; ++size) {
        unsigned char bytes[sizeof(int) + 1], expected[sizeof(bytes)];
        memset(bytes, 0xa5, sizeof(bytes));
        memset(expected, 0xa5, sizeof(expected));
        got = 1;
        memcpy(expected, &got, size < sizeof(got) ? size : sizeof(got));
        len = size;
        assert(lem_getsockopt(TCP, SOL_SOCKET, SO_REUSEPORT, bytes, &len) == 0);
        assert(len == sizeof(got) && !memcmp(bytes, expected, sizeof(bytes)));
    }
    return 0;
}
