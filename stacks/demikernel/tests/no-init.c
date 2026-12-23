#include <assert.h>
#include <errno.h>
#include <string.h>
#include <demi/libos.h>

/* Link the public C ABI without initializing Demikernel, EAL, or hardware. */
int main(void)
{
    int qd = -1;
    demi_qtoken_t qt = 0;

    assert(demi_socket(&qd, AF_INET, SOCK_STREAM, 0) == ENOSYS);
    assert(qd == -1);
    assert(demi_pop(&qt, 0) == ENOSYS);
    assert(qt == 0);
    assert(demi_close(0) == ENOSYS);
    /* Write shutdown and abortive close are reachable through the C ABI. */
    int directions[] = {SHUT_WR, SHUT_RD, SHUT_RDWR, 42};
    for (size_t i = 0; i < sizeof(directions) / sizeof(directions[0]); ++i)
        assert(demi_shutdown(0, directions[i]) == ENOSYS);
    struct linger abort_on_close = {1, 0};
    assert(demi_setsockopt(0, SOL_SOCKET, SO_LINGER, NULL, sizeof(abort_on_close)) == EINVAL);
    assert(demi_setsockopt(0, SOL_SOCKET, SO_LINGER, &abort_on_close, sizeof(abort_on_close)) == ENOSYS);
    assert(demi_poll() == ENOSYS);
    demi_qresult_t qr;
    assert(demi_try_wait(NULL, 0) == EINVAL);
    assert(demi_try_wait(&qr, 0) == ENOSYS);
    demi_qtoken_t ready_qt = 0;
    size_t ready_count = 0;
    assert(demi_ready_qtokens(NULL, 1, &ready_count) == EINVAL);
    assert(demi_ready_qtokens(&ready_qt, 1, NULL) == EINVAL);
    assert(demi_ready_qtokens(&ready_qt, 1, &ready_count) == ENOSYS);
    size_t mss = 123;
    assert(demi_tcp_mss(0, NULL) == EINVAL);
    assert(demi_tcp_mss(0, &mss) == ENOSYS);
    assert(mss == 123);
    size_t room = 123;
    assert(demi_tcp_send_room(0, NULL) == EINVAL);
    assert(demi_tcp_send_room(0, &room) == ENOSYS);
    assert(room == 123);
    struct sockaddr_storage addr, before;
    memset(&addr, 0xa5, sizeof(addr));
    before = addr;
    int (*queries[])(int, struct sockaddr *, socklen_t *) = {
        demi_getsockname, demi_getpeername
    };
    for (size_t i = 0; i < sizeof(queries) / sizeof(queries[0]); ++i) {
        socklen_t len = sizeof(addr);
        assert(queries[i](0, NULL, &len) == EINVAL);
        assert(queries[i](0, (struct sockaddr *)&addr, NULL) == EINVAL);
        assert(queries[i](0, NULL, NULL) == EINVAL);
        for (socklen_t n = 0; n <= sizeof(addr); ++n) {
            len = n;
            assert(queries[i](0, (struct sockaddr *)&addr, &len) == ENOSYS);
            assert(len == n);
            assert(memcmp(&addr, &before, sizeof(addr)) == 0);
        }
    }
    return 0;
}
