/* Reuse the completion doubles and actual adapter, not a second implementation. */
#define main completion_suite_main
#include "demikernel_async_simulated.c"
#undef main

int main(int argc, char **argv)
{
    (void)argv;
    atomic_store(&phase, 2); is_owner = worker = worker_used = 1;
    int first = mux_socket(AF_INET, SOCK_STREAM, 0);
    int second = mux_socket(AF_INET, SOCK_STREAM, 0);
    /* Each CTest process starts with cursor zero: exercise both scan orders. */
    int listener = argc == 1 ? first : second;
    int client = argc == 1 ? second : first;
    assert(!mux_listen(listener, 4));
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_connect(client, (void *)&addr, sizeof(addr)), EINPROGRESS);
    finish(&sockets[client].connect, 0);
    assert(!mux_sync());
    char byte;
    ERROR(mux_read(client, &byte, 1), EAGAIN);
    finish(&sockets[client].pop, 0);
    fake[sockets[client].pop.qt].qr.qr_value.sga = demi_sgaalloc(1);
    *(char *)fake[sockets[client].pop.qt].qr.qr_value.sga.sga_buf = 'x';
    for (int fd = QBASE + 2; fd < QLIMIT; ++fd)
        assert(mux_socket(AF_INET, SOCK_STREAM, 0) == fd);
    assert(admitted == QLIMIT - QBASE);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    int ep = mux_epoll_create1(0);
    assert(ep >= 0);
    struct epoll_event lev = {.events = EPOLLIN, .data.u64 = UINT64_C(0x123456789abcdef0)};
    struct epoll_event cev = {.events = EPOLLIN, .data.u64 = UINT64_C(0xfedcba9876543210)};
    if (argc == 1) {
        assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, listener, &lev));
        assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, client, &cev));
    } else {
        assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, client, &cev));
        assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, listener, &lev));
    }
    struct epoll_event events[2];
    /* count=2 forces scanning past an already-found client event to listener. */
    for (int i = 0; i < 2; ++i) {
        assert(mux_epoll_wait(ep, events, 2, 0) == 1);
        assert(events[0].events == EPOLLIN);
        assert(events[0].data.u64 == cev.data.u64);
        assert(accepts == 0);
        ERROR(mux_accept(listener, NULL, NULL), EMFILE);
        assert(accepts == 0);
    }
    assert(mux_read(client, &byte, 1) == 1 && byte == 'x');
    assert(!mux_epoll_wait(ep, events, 2, 0));
    assert(accepts == 0 && allocs == frees);
    /* Native close frees connection and inactive qds, and their records are
     * released; a listener keeps its qd and record. */
    assert(!mux_close(client));
    assert(!mux_close(listener));
    for (int fd = QBASE + 2; fd < QLIMIT; ++fd) assert(!mux_close(fd));
    assert(!mux_sync() && admitted == 1);
    for (int fd = QBASE; fd < QLIMIT; ++fd) {
        assert(close_calls[fd] == 1 && sockets[fd].used == (fd == listener));
        assert(native_open[fd] == (fd == listener));
    }
    assert(sockets[listener].closing);
    /* After QLIMIT - QBASE distinct qds native hands out the oldest freed one. */
    int allocated = next_fd;
    int fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(fd == client && next_fd == allocated && admitted == 2);
    assert(!sockets[fd].closing && !sockets[fd].connected && !close_calls[fd]);
    assert(!mux_close(fd) && !sockets[fd].used && admitted == 1);
    assert(!mux_close(ep));
    return 0;
}
