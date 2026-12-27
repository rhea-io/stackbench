/* SIMULATED completions, not native transport/DPDK proof. Compile the actual
 * adapter with link-local C ABI doubles; no native init or devices accessed. */
#include "../src/demikernel.c"
#include <assert.h>
#include <pthread.h>
#define ERROR(call, e) do { errno = 0; assert((call) == -1); assert(errno == (e)); } while (0)
int mux_backend;
static int forbid_native_cleanup;
static int next_fd = QBASE, allocs, frees, accepts, pops, pushes, connects;
static int push_submit_error, accept_submit_error, native_poll_error, free_error;
static int close_error[QLIMIT], close_calls[QLIMIT];
/* Native close releases the address. It frees the qd of an inactive or
 * connected socket and ends its pending pop with ECANCELED; a listener keeps
 * its qd and pending accepts; a connecting socket cannot be closed. Freed qds
 * are handed out again oldest first once NATIVE_FRESH_QDS distinct qds were
 * handed out, the native reuse threshold this run sets. */
#define NATIVE_FRESH_QDS (QLIMIT - QBASE)
static unsigned short bound_port[QLIMIT];
static int native_open[QLIMIT], native_linger[QLIMIT], shutdown_calls[QLIMIT];
static int freed[QLIMIT], freed_head, freed_tail;
static int polled, bind_calls;
static unsigned next_token;
static struct {
    int fd, ready, consumed, wait_error, waits;
    demi_opcode_t op;
    demi_qresult_t qr;
} fake[256];
static int native_qd(void)
{
    int qd = next_fd - QBASE >= NATIVE_FRESH_QDS && freed_head != freed_tail ?
             freed[freed_head++ % QLIMIT] : next_fd++;
    assert(qd < QLIMIT && !native_open[qd]);
    native_open[qd] = 1;
    close_error[qd] = close_calls[qd] = native_linger[qd] = shutdown_calls[qd] = 0;
    bound_port[qd] = 0;
    return qd;
}
static int submit(demi_qtoken_t *qt, int fd, demi_opcode_t op)
{
    assert(is_owner && native_open[fd]);
    *qt = ++next_token;
    assert(next_token < 256);
    fake[*qt].fd = fd; fake[*qt].op = op;
    return 0;
}
static void complete(demi_qtoken_t qt, int error)
{
    fake[qt].ready = 1;
    fake[qt].qr = (demi_qresult_t){.qr_qd = fake[qt].fd, .qr_qt = qt,
        .qr_opcode = error ? DEMI_OPC_FAILED : fake[qt].op, .qr_ret = error};
}
static void finish(struct token *t, int error)
{
    assert(t->pending && !fake[t->qt].consumed);
    complete(t->qt, error);
}
int demi_try_wait(demi_qresult_t *qr, demi_qtoken_t qt)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && qr != NULL);
    assert(qt && qt <= next_token && !fake[qt].consumed);
    ++fake[qt].waits;
    if (fake[qt].wait_error) return fake[qt].wait_error;
    if (!fake[qt].ready) return EAGAIN;
    *qr = fake[qt].qr; fake[qt].consumed = 1; return 0;
}
int demi_ready_qtokens(demi_qtoken_t *qts_out, size_t max_qts, size_t *count_out)
{
    assert(!forbid_native_cleanup);
    assert(is_owner);
    if (!count_out || (max_qts && !qts_out)) return EINVAL;
    size_t count = 0;
    for (unsigned t = 1; t <= next_token && count < max_qts; ++t)
        if (fake[t].ready && !fake[t].consumed) qts_out[count++] = t;
    *count_out = count;
    return 0;
}
int demi_init(int argc, char *const argv[]) { (void)argc; (void)argv; abort(); }
int demi_poll(void)
{
    assert(!forbid_native_cleanup);
    assert(is_owner); ++polled;
    return native_poll_error;
}
int demi_close(int fd)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && fd >= QBASE && fd < QLIMIT && native_open[fd] && !close_calls[fd]);
    assert(!sockets[fd].tx_accepted && !sockets[fd].tx_uncertain);
    ++close_calls[fd];
    if (close_error[fd]) return close_error[fd];
    if (sockets[fd].connect.pending) return ENOTSUP;
    bound_port[fd] = 0;
    if (sockets[fd].listener) return 0;
    native_open[fd] = 0;
    freed[freed_tail++ % QLIMIT] = fd;
    for (unsigned t = 1; t <= next_token; ++t)
        if (fake[t].fd == fd && fake[t].op == DEMI_OPC_POP && !fake[t].ready && !fake[t].consumed)
            complete(t, ECANCELED);
    return 0;
}
/* Native SHUT_WR queues a FIN behind every push it accepted; repeats succeed. */
int demi_shutdown(int fd, int how)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && native_open[fd] && !close_calls[fd]);
    assert(!sockets[fd].tx_accepted && !sockets[fd].tx_uncertain);
    ++shutdown_calls[fd];
    if (how == SHUT_RD || how == SHUT_RDWR) return ENOTSUP;
    if (how != SHUT_WR) return EINVAL;
    return sockets[fd].connected ? 0 : ENOTCONN;
}
/* Only SOL_SOCKET/SO_LINGER, off or {1, 0}: close then aborts with a reset. */
int demi_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && native_open[fd] && !close_calls[fd] && value);
    if (level != SOL_SOCKET || opt != SO_LINGER) return ENOPROTOOPT;
    if (len < sizeof(struct linger)) return EINVAL;
    struct linger v; memcpy(&v, value, sizeof(v));
    if (v.l_onoff < 0 || v.l_linger < 0) return EINVAL;
    if (v.l_onoff && v.l_linger) return ENOTSUP;
    native_linger[fd] = !!v.l_onoff;
    return 0;
}
int demi_socket(int *fd, int domain, int type, int protocol)
{
    assert(is_owner && domain == AF_INET && type == SOCK_STREAM); (void)protocol;
    *fd = native_qd();
    return 0;
}
int demi_bind(int fd, const struct sockaddr *a, socklen_t n)
{
    assert(is_owner && native_open[fd] && n == sizeof(struct sockaddr_in)); ++bind_calls;
    unsigned short port = ((const struct sockaddr_in *)a)->sin_port;
    for (int i = QBASE; port && i < QLIMIT; ++i)
        if (bound_port[i] == port) return EADDRINUSE;
    bound_port[fd] = port;
    return 0;
}
int demi_listen(int fd, int backlog) { (void)backlog; assert(is_owner && native_open[fd]); return 0; }
int demi_accept(demi_qtoken_t *qt, int fd)
{
    ++accepts;
    /* Native allocates the child before scheduling the accept. */
    if (accept_submit_error) { (void)native_qd(); return accept_submit_error; }
    return submit(qt, fd, DEMI_OPC_ACCEPT);
}
int demi_connect(demi_qtoken_t *qt, int fd, const struct sockaddr *a, socklen_t n)
{ (void)a; (void)n; ++connects; return submit(qt, fd, DEMI_OPC_CONNECT); }
int demi_pop(demi_qtoken_t *qt, int fd) { ++pops; return submit(qt, fd, DEMI_OPC_POP); }
int demi_push(demi_qtoken_t *qt, int fd, const demi_sgarray_t *sga)
{
    assert(!close_calls[fd]);
    assert(sga->sga_buf && sga->sga_segs[0].sgaseg_len <= 3);
    ++pushes;
    if (push_submit_error) return push_submit_error;
    return submit(qt, fd, DEMI_OPC_PUSH);
}
int demi_tcp_mss(int fd, size_t *mss) { (void)fd; assert(is_owner); *mss = 3; return 0; }
int demi_tcp_send_room(int fd, size_t *room) { (void)fd; assert(is_owner); *room = 0; return 0; }
int demi_getsockname(int fd, struct sockaddr *a, socklen_t *n)
{
    (void)fd; assert(is_owner);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    memcpy(a, &addr, *n < sizeof(addr) ? *n : sizeof(addr)); *n = sizeof(addr); return 0;
}
int demi_getpeername(int fd, struct sockaddr *a, socklen_t *n) { return demi_getsockname(fd, a, n); }
demi_sgarray_t demi_sgaalloc(size_t n)
{
    assert(is_owner); ++allocs;
    void *p = malloc(n ? n : 1); assert(p);
    return (demi_sgarray_t){.sga_buf = p, .sga_numsegs = 1, .sga_segs = {{p, n}}};
}
int demi_sgafree(demi_sgarray_t *sga)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && sga->sga_buf);
    if (free_error) return free_error;
    ++frees; free(sga->sga_buf); return 0;
}
static void nodelay(int fd)
{
    int value = 0; socklen_t len = sizeof(value);
    assert(!mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len));
    assert(value == 1 && len == sizeof(value));
    for (int v = -1; v <= 1; ++v) {
        if (v) assert(!mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, sizeof(v)));
        else ERROR(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, sizeof(v)), EOPNOTSUPP);
    }
    ERROR(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, NULL, sizeof(value)), EFAULT);
    ERROR(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, 1), EINVAL);
    ERROR(mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, NULL), EFAULT);
    ERROR(mux_setsockopt(fd, IPPROTO_UDP, TCP_NODELAY, &value, sizeof(value)), ENOPROTOOPT);
    ERROR(mux_getsockopt(fd, IPPROTO_UDP, TCP_NODELAY, &value, &len), ENOPROTOOPT);
    ERROR(mux_setsockopt(499, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)), EBADF);
    value = 0; len = sizeof(value);
    assert(!mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) && value == 1);
}
static void *foreign(void *arg)
{
    int fd = *(int *)arg;
    ERROR(mux_read(fd, NULL, 0), EPERM);
    ERROR(mux_close(fd), EPERM);
    ERROR(mux_sync(), EPERM);
    int one = 1;
    ERROR(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)), EPERM);
    ERROR(mux_demikernel_worker_fini(), EPERM);
    assert(stack_exec_demikernel_global_fini() == -EPERM);
    return NULL;
}
static void token_lookup(void)
{
    const demi_qtoken_t last = QT_MAP_CAP - 1;
    qt_map_add(0, QBASE);
    qt_map_add(last, QLIMIT - 1);
    assert(qt_map_find(0) == QBASE && qt_map_find(last) == QLIMIT - 1);
    /* Ordinary slab keys must not occupy any hash slots. */
    for (size_t i = 0; i < QT_MAP_CAP; ++i) assert(!qt_map[i].used);

    /* The high bit alone and UINT64_MAX collide in the overflow hash. */
    const demi_qtoken_t high = UINT64_C(1) << 63;
    qt_map_add(high, QBASE + 1);
    qt_map_add(QT_MAP_CAP, QBASE + 2);
    qt_map_add(UINT64_MAX, QBASE + 3);
    assert(qt_map_find(high) == QBASE + 1 && qt_map_find(QT_MAP_CAP) == QBASE + 2);
    assert(qt_map_find(UINT64_MAX) == QBASE + 3 && qt_map_find(last) == QLIMIT - 1);
    qt_map_del(high);
    qt_map_del(high);
    assert(qt_map_find(high) == -1 && qt_map_find(UINT64_MAX) == QBASE + 3);
    assert(qt_map_find(0) == QBASE);
    qt_map_add(UINT64_MAX, QBASE + 4);
    assert(qt_map_find(UINT64_MAX) == QBASE + 4);
    qt_map_del(UINT64_MAX);
    qt_map_del(QT_MAP_CAP);
    qt_map_del(last);
    qt_map_del(0);
    assert(qt_map_find(0) == -1 && qt_map_find(last) == -1);
    qt_map_add(0, QBASE + 5);
    assert(qt_map_find(0) == QBASE + 5);
    qt_map_del(0);
}
int main(void)
{
    token_lookup();
    /* Test-only owner setup, not a substitute for native init. */
    atomic_store(&phase, 2); is_owner = worker = worker_used = 1;
    int listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(listener == 500 && !mux_listen(listener, 4));
    ERROR(mux_accept(listener, NULL, NULL), EAGAIN);
    demi_qtoken_t accept_qt = sockets[listener].accept.qt;
    ERROR(mux_accept(listener, NULL, NULL), EAGAIN);
    assert(accepts == 1 && sockets[listener].accept.qt == accept_qt);
    finish(&sockets[listener].accept, 0);
    fake[accept_qt].qr.qr_value.ares.qd = native_qd();
    int fd = mux_accept(listener, NULL, NULL);
    assert(fd == 501 && accepts == 1);
    nodelay(listener); nodelay(fd);
    struct socket_state *s = &sockets[fd];
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, foreign, &fd));
    assert(!pthread_join(thread, NULL));
    char out[8] = {0};
    ERROR(mux_read(fd, out, sizeof(out)), EAGAIN);
    ERROR(mux_read(fd, out, sizeof(out)), EAGAIN);
    assert(pops == 1);
    finish(&s->pop, 0);
    demi_sgarray_t rx = demi_sgaalloc(5); memcpy(rx.sga_buf, "ABCDE", 5);
    fake[s->pop.qt].qr.qr_value.sga = rx;
    struct iovec iov[] = {{out, 1}, {out + 1, 2}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    assert(mux_recvmsg(fd, &msg, MSG_PEEK) == 3 && !memcmp(out, "ABC", 3));
    assert(!s->offset && frees == 0);
    assert(mux_read(fd, out, 2) == 2 && !memcmp(out, "AB", 2));
    assert(s->offset == 2 && frees == 0);
    assert(mux_readv(fd, iov, 2) == 3 && !memcmp(out, "CDE", 3));
    assert(frees == 1 && !s->rx.sga_buf && pops == 1);
    char a[] = "ab", b[] = "cdef";
    struct iovec tx[] = {{a, 2}, {b, 4}}, saved[2]; memcpy(saved, tx, sizeof(tx));
    assert(mux_writev(fd, tx, 2) == 3); /* actual queried MSS prefix */
    assert(!memcmp(tx, saved, sizeof(tx)) && !memcmp(s->tx.sga_buf, "abc", 3));
    a[0] = 'X';
    ERROR(mux_write(fd, b, 1), EAGAIN);
    assert(pushes == 1);
    demi_qtoken_t first_push = s->push.qt;
    finish(&s->push, EBUSY);
    assert(!mux_sync());
    assert(pushes == 2 && s->push.qt != first_push && fake[first_push].consumed);
    assert(!memcmp(s->tx.sga_buf, "abc", 3) && frees == 1);
    ERROR(mux_write(fd, b, 1), EAGAIN);
    finish(&s->push, 0); assert(!mux_sync());
    assert(frees == 2 && !s->tx.sga_buf);
    int ep = mux_epoll_create1(EPOLL_CLOEXEC); assert(ep == 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.u64 = UINT64_C(0xfedcba9876543210)};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    for (int i = 0; i < 2; ++i) {
        assert(mux_epoll_wait(ep, &ev, 1, 0) == 1);
        assert(ev.events == EPOLLOUT && ev.data.u64 == UINT64_C(0xfedcba9876543210));
    }
    ev.data.u64 = 0; assert(!mux_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev));
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 1 && !ev.data.u64);
    ev.events = EPOLLET; ERROR(mux_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev), EOPNOTSUPP);
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL));
    uint64_t start = now_ms(); assert(!mux_epoll_wait(ep, &ev, 1, 3)); assert(now_ms() - start >= 3);
    /* EOF SGA is freed exactly once and remains level-triggered. */
    ERROR(mux_read(fd, out, 1), EAGAIN);
    /* A single epoll wait with a pending unready pop polls once and skips demi_try_wait. */
    ev = (struct epoll_event){.events = EPOLLIN, .data.fd = fd};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    int polls_before = polled, waits_before = fake[s->pop.qt].waits;
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 0);
    assert(polled == polls_before + 1 && fake[s->pop.qt].waits == waits_before);
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL));
    finish(&s->pop, 0);
    fake[s->pop.qt].qr.qr_value.sga = demi_sgaalloc(0);
    assert(mux_read(fd, out, 1) == 0 && frees == 3);
    assert(mux_read(fd, out, 1) == 0 && pops == 2 && frees == 3);
    assert(mux_write(fd, "z", 1) == 1); finish(&s->push, ECONNRESET);
    int error = 0; socklen_t len = sizeof(error);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == ECONNRESET);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    /* Linux: a reset is one sk_err, which SO_ERROR consumed: recv sees end of
     * input, send EPIPE, and readiness HUP without ERR. */
    ERROR(mux_write(fd, "z", 1), EPIPE);
    assert(mux_read(fd, out, 1) == 0 && mux_read(fd, out, 1) == 0);
    ERROR(mux_write(fd, "z", 1), EPIPE);
    ev.events = EPOLLIN; assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 1 && ev.events == (EPOLLIN | EPOLLHUP));
    int client = mux_socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_connect(client, (void *)&addr, sizeof(addr)), EINPROGRESS);
    ERROR(mux_connect(client, (void *)&addr, sizeof(addr)), EALREADY);
    assert(connects == 1);
    finish(&sockets[client].connect, 0); assert(!mux_sync());
    ERROR(mux_connect(client, (void *)&addr, sizeof(addr)), EISCONN);
    /* Submission EBUSY is not completion EBUSY: never resubmit. */
    push_submit_error = EBUSY;
    ERROR(mux_write(client, "x", 1), EBUSY);
    int submissions = pushes; assert(!mux_sync()); assert(pushes == submissions);
    ERROR(mux_shutdown(fd, SHUT_RDWR), EOPNOTSUPP);
    ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN); /* A reset connection is not connected. */
    assert(!shutdown_calls[fd]);
    ERROR(mux_demikernel_worker_fini(), EBUSY);
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    int one = 1;
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)), ENOPROTOOPT);
    assert(!mux_close(fd));
    assert(!sockets[fd].used && !native_open[fd] && close_calls[fd] == 1);
    ERROR(mux_read(fd, out, 1), EBADF);
    assert(!epolls[ep].member[fd]);
    assert(!mux_close(ep));
    for (int i = 0; i < EP_COUNT; ++i) assert(mux_epoll_create(1) == i);
    ERROR(mux_epoll_create(1), EMFILE);
    for (int i = 0; i < EP_COUNT; ++i) assert(!mux_close(i));
    /* O(K) epoll: idle armed sockets never incur demi_try_wait; SO_ERROR clearing
     * updates readiness; closing an epoll clears ep_mask so fd reuse sees no ghosts. */
    {
        int ep_ok = mux_epoll_create1(0); assert(ep_ok == 0);
        int socks[8], idle_waits[8];
        for (int i = 0; i < 8; ++i) {
            socks[i] = mux_socket(AF_INET, SOCK_STREAM, 0);
            ERROR(mux_connect(socks[i], (void *)&addr, sizeof(addr)), EINPROGRESS);
            finish(&sockets[socks[i]].connect, 0);
            assert(!mux_sync() && sockets[socks[i]].connected);
            ev = (struct epoll_event){.events = EPOLLIN, .data.fd = socks[i]};
            assert(!mux_epoll_ctl(ep_ok, EPOLL_CTL_ADD, socks[i], &ev));
            assert(sockets[socks[i]].ep_mask == (UINT64_C(1) << ep_ok));
        }
        struct epoll_event ready_evs[8];
        assert(mux_epoll_wait(ep_ok, ready_evs, 8, 0) == 0);
        assert(epolls[ep_ok].unarmed_count == 0 && epolls[ep_ok].ready_count == 0);
        for (int i = 0; i < 8; ++i) {
            assert(sockets[socks[i]].pop.pending);
            idle_waits[i] = fake[sockets[socks[i]].pop.qt].waits;
        }
        demi_qtoken_t ready_qt = sockets[socks[5]].pop.qt;
        finish(&sockets[socks[5]].pop, 0);
        demi_sgarray_t msg_sga = demi_sgaalloc(2); memcpy(msg_sga.sga_buf, "ok", 2);
        fake[ready_qt].qr.qr_value.sga = msg_sga;
        polls_before = polled;
        assert(mux_epoll_wait(ep_ok, ready_evs, 8, 0) == 1);
        assert(polled == polls_before + 1);
        assert(ready_evs[0].data.fd == socks[5] && ready_evs[0].events == EPOLLIN);
        for (int i = 0; i < 8; ++i) {
            if (i == 5) assert(fake[ready_qt].waits == idle_waits[5] + 1);
            else assert(fake[sockets[socks[i]].pop.qt].waits == idle_waits[i]);
        }
        assert(mux_read(socks[5], out, sizeof(out)) == 2 && !memcmp(out, "ok", 2));
        assert(epolls[ep_ok].ready_count == 0 && epolls[ep_ok].unarmed_count == 1);
        assert(mux_epoll_wait(ep_ok, ready_evs, 8, 0) == 0);
        assert(epolls[ep_ok].unarmed_count == 0 && sockets[socks[5]].pop.pending);
        /* SO_ERROR clearing drops EPOLLERR while preserving EPOLLIN | EPOLLHUP. */
        finish(&sockets[socks[5]].pop, ECONNRESET);
        assert(mux_epoll_wait(ep_ok, ready_evs, 8, 0) == 1);
        assert(ready_evs[0].data.fd == socks[5] &&
               ready_evs[0].events == (EPOLLIN | EPOLLERR | EPOLLHUP));
        int so_err = 0; socklen_t so_len = sizeof(so_err);
        assert(!mux_getsockopt(socks[5], SOL_SOCKET, SO_ERROR, &so_err, &so_len) &&
               so_err == ECONNRESET);
        assert(mux_epoll_wait(ep_ok, ready_evs, 8, 0) == 1);
        assert(ready_evs[0].data.fd == socks[5] && ready_evs[0].events == (EPOLLIN | EPOLLHUP));
        /* Closing ep_ok clears ep_mask on all members; reusing ep == 0 sees no stale events. */
        assert(!mux_close(ep_ok));
        for (int i = 0; i < 8; ++i) assert(sockets[socks[i]].ep_mask == 0);
        int ep_reused = mux_epoll_create1(0); assert(ep_reused == 0);
        finish(&sockets[socks[1]].pop, ECONNRESET);
        assert(!mux_sync());
        assert(mux_epoll_wait(ep_reused, ready_evs, 8, 0) == 0);
        assert(epolls[ep_reused].ready_count == 0 && epolls[ep_reused].unarmed_count == 0);
        assert(!mux_close(ep_reused));
        for (int i = 0; i < 8; ++i) assert(!mux_close(socks[i]));
        assert(!mux_sync());
        for (int i = 0; i < 8; ++i) assert(!sockets[socks[i]].used);
    }
    /* Completion identity is checked before state transitions. */
    int bad = mux_socket(AF_INET, SOCK_STREAM, 0);
    ERROR(mux_connect(bad, (void *)&addr, sizeof(addr)), EINPROGRESS);
    finish(&sockets[bad].connect, 0);
    fake[sockets[bad].connect.qt].qr.qr_qd = fd;
    assert(!mux_sync());
    assert(sockets[bad].terminal == EPROTO && !sockets[bad].connected);
    assert(!mux_getsockopt(bad, SOL_SOCKET, SO_ERROR, &error, &len) && error == EPROTO);
    assert(!mux_getsockopt(bad, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    /* A malformed result quarantines only the submitted key, even when its
     * reported token shares the low bits and belongs to another owner. */
    int other = mux_socket(AF_INET, SOCK_STREAM, 0);
    ERROR(mux_connect(other, (void *)&addr, sizeof(addr)), EINPROGRESS);
    struct token *t = &sockets[other].connect;
    demi_qtoken_t opaque = t->qt | (UINT64_C(1) << 63);
    qt_map_add(opaque, bad);
    finish(t, 0);
    fake[t->qt].qr.qr_qt = opaque;
    assert(!mux_sync() && t->quarantined && sockets[other].terminal == EPROTO);
    assert(qt_map_find(t->qt) == -1 && qt_map_find(opaque) == bad);
    qt_map_del(opaque);
    /* Deliberately retained terminal TX is owned, not a retry/free candidate. */
    assert(allocs == frees + 1);
    assert(!free_sga(&sockets[client].tx)); /* Test cleanup, never production fini. */
    return 0;
}
