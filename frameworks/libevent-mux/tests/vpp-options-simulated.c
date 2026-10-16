/* Offline option-boundary test, not a VCL lifecycle simulation.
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
#include <string.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)
enum { TCP, UDP, EPOLL, FREED };
static int connection_error;
int mux_backend;
int vppcom_app_create(const char *name) { assert(name); return 0; }
int vppcom_worker_index(void) { return 0; }
int vppcom_session_worker(uint32_t fd) { return fd >> 24; }
int vppcom_session_attr(uint32_t fd, uint32_t op, void *value, uint32_t *len)
{
    assert(fd <= FREED); /* Foreign/negative handles must not reach native VCL. */
    assert(op == VPPCOM_ATTR_GET_PROTOCOL && *len == sizeof(int));
    if (fd == FREED) return VPPCOM_EBADFD;
    *(int *)value = fd == UDP ? VPPCOM_PROTO_UDP : VPPCOM_PROTO_TCP;
    return 0;
}
int vppcom_session_get_error(uint32_t fd)
{
    assert(fd == TCP || fd == EPOLL);
    return fd == EPOLL ? VPPCOM_EBADFD : connection_error;
}

int main(void)
{
    struct mux_initializer init = {.program = "simulated-options"};
    assert(mux_init(&init) == 0);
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
