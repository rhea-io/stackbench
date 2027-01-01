/* SIMULATED completions, not native transport/DPDK proof. Compile the actual
 * adapter with link-local C ABI doubles; no native init or devices accessed. */
#include "../src/demikernel.c"
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <sys/wait.h>
#define ERROR(call, e) do { errno = 0; assert((call) == -1); assert(errno == (e)); } while (0)
int mux_backend;
static int forbid_native_cleanup;
static int next_fd = QBASE, allocs, frees, accepts, pops, pushes, connects;
static int push_submit_error, accept_submit_error, native_poll_error, free_error;
static int close_error[QLIMIT], close_calls[QLIMIT];
/* Native demi_async_close releases the address, ends the socket's pending
 * operations with EBADF and frees its qd, the last of which is handed out
 * again first. Here the peer has always ended its side already. */
static unsigned short bound_port[QLIMIT];
static int native_open[QLIMIT], shutdown_calls[QLIMIT];
static int freed[QLIMIT], freed_count;
static int polled, bind_calls;
static unsigned next_token;
static struct {
    int fd, ready, consumed;
    demi_opcode_t op;
    demi_qresult_t qr;
} fake[QLIMIT];
static int native_qd(void)
{
    int qd = freed_count ? freed[--freed_count] : next_fd++;
    assert(qd < QLIMIT && !native_open[qd]);
    native_open[qd] = 1;
    close_error[qd] = close_calls[qd] = shutdown_calls[qd] = 0;
    bound_port[qd] = 0;
    return qd;
}
static int submit(demi_qtoken_t *qt, int fd, demi_opcode_t op)
{
    assert(is_owner && native_open[fd]);
    *qt = ++next_token;
    assert(next_token < QLIMIT);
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
/* These cases submit one push, which a failed free can leave in its slot. */
static struct push *only_push(int fd)
{
    struct socket_state *s = &sockets[fd];
    struct push *p = NULL;
    for (size_t i = 0; i < s->tx_capacity; ++i) if (s->pushes[i].tx.sgaseg_md) {
        assert(!p);
        p = &s->pushes[i];
    }
    assert(p && s->tx_count == (size_t)p->token.pending);
    return p;
}
/* Runs the stack once and hands over every result once, by its token. */
int demi_wait_next_n(demi_qresult_t *qr, int most, int *count, const struct timespec *timeout)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && most > 0 && timeout && !timeout->tv_sec && !timeout->tv_nsec);
    ++polled;
    *count = 0;
    /* As native places them: 448 bytes apart, not the 444 of types.h. */
    for (unsigned t = 1; t <= next_token && *count < most; ++t)
        if (fake[t].ready && !fake[t].consumed) { *(demi_qresult_t *)((char *)qr + 448 * (*count)++) = fake[t].qr; fake[t].consumed = 1; }
    return native_poll_error ? native_poll_error : *count ? 0 : ETIMEDOUT;
}
int demi_init(const struct demi_args *args) { (void)args; abort(); }
int demi_async_close(demi_qtoken_t *qt, int fd)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && fd >= QBASE && fd < QLIMIT && native_open[fd] && !close_calls[fd]);
    assert(!sockets[fd].tx_count && !sockets[fd].tx_uncertain.sgaseg_md && !sockets[fd].connect.pending);
    ++close_calls[fd];
    if (close_error[fd]) return close_error[fd];
    bound_port[fd] = 0;
    submit(qt, fd, DEMI_OPC_CLOSE);
    complete(*qt, 0);
    for (unsigned t = 1; t < *qt; ++t)
        if (fake[t].fd == fd && !fake[t].ready && !fake[t].consumed) complete(t, EBADF);
    native_open[fd] = 0;
    freed[freed_count++] = fd;
    return 0;
}
/* Native SHUT_WR queues a FIN behind every push it accepted; repeats succeed. */
int demi_shutdown(int fd, int how)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && native_open[fd] && !close_calls[fd]);
    assert(!sockets[fd].tx_count && !sockets[fd].tx_uncertain.sgaseg_md);
    ++shutdown_calls[fd];
    if (how == SHUT_RD || how == SHUT_RDWR) return ENOTSUP;
    if (how != SHUT_WR) return EINVAL;
    return sockets[fd].connected ? 0 : ENOTCONN;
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
    if (accept_submit_error) return accept_submit_error;
    return submit(qt, fd, DEMI_OPC_ACCEPT);
}
int demi_connect(demi_qtoken_t *qt, int fd, const struct sockaddr *a, socklen_t n)
{ (void)a; (void)n; ++connects; return submit(qt, fd, DEMI_OPC_CONNECT); }
int demi_pop(demi_qtoken_t *qt, int fd) { ++pops; return submit(qt, fd, DEMI_OPC_POP); }
int demi_push(demi_qtoken_t *qt, int fd, const demi_sgarray_t *sga)
{
    assert(!close_calls[fd]);
    assert(sga->sga_numsegs == 1 && sga->segments[0].sgaseg_md && sga->segments[0].data_len_bytes <= 3);
    ++pushes;
    if (push_submit_error) return push_submit_error;
    return submit(qt, fd, DEMI_OPC_PUSH);
}
int demi_tcp_mss(int fd, size_t *mss) { (void)fd; assert(is_owner); *mss = 3; return 0; }
int demi_tcp_send_room(int fd, size_t *room) { (void)fd; assert(is_owner); *room = 3; return 0; }
int demi_getsockname(int fd, struct sockaddr *a, socklen_t *n)
{
    (void)fd; assert(is_owner && *n == sizeof(struct sockaddr_in)); /* Native errs with a larger one. */
    struct sockaddr_in addr = {.sin_family = AF_INET};
    memcpy(a, &addr, *n < sizeof(addr) ? *n : sizeof(addr)); *n = sizeof(addr); return 0;
}
int demi_getpeername(int fd, struct sockaddr *a, socklen_t *n) { return demi_getsockname(fd, a, n); }
demi_sgarray_t demi_sgaalloc(size_t n)
{
    assert(is_owner); ++allocs;
    void *p = malloc(n ? n : 1); assert(p);
    return (demi_sgarray_t){.sga_numsegs = 1, .segments = {{p, p, (uint32_t)n}}};
}
int demi_sgafree(demi_sgarray_t *sga)
{
    assert(!forbid_native_cleanup);
    assert(is_owner && sga->sga_numsegs && sga->sga_numsegs <= DEMI_SGARRAY_MAXSIZE);
    if (free_error) return free_error;
    ++frees;
    for (uint32_t i = 0; i < sga->sga_numsegs; ++i) free(sga->segments[i].sgaseg_md);
    return 0;
}
static char *bytes_of(demi_sgarray_t *sga) { return sga->segments[0].data_buf_ptr; }
/* A pop's result: frames of these lengths with the bytes of `data`, 0 for the FIN. */
static demi_sgarray_t frames(const char *data, int count, const size_t *lengths)
{
    demi_sgarray_t sga = {.sga_numsegs = (uint32_t)count};
    ++allocs;
    for (int i = 0; i < count; data += lengths[i++]) {
        void *p = malloc(lengths[i] ? lengths[i] : 1); assert(p);
        memcpy(p, data, lengths[i]);
        sga.segments[i] = (demi_sgaseg_t){p, p, (uint32_t)lengths[i]};
    }
    return sga;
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
/* What one pop brings is one stream, whatever its frames; the FIN is an empty
 * frame, alone or behind the last data. */
static void frame_checks(int fd)
{
    struct socket_state *s = &sockets[fd];
    char out[64], a[3], b[2], c[40];
    const size_t lengths[] = {1, 7, 2, 20, 3};
    const char text[] = "0123456789abcdefghijklmnopqrstuvw";
    for (size_t step = 1; step <= 34; ++step) {
        ERROR(mux_read(fd, out, 1), EAGAIN);
        finish(&s->pop, 0);
        fake[s->pop.qt].qr.qr_value.sga = frames(text, 5, lengths);
        ERROR(mux_read(fd, out, 1), EAGAIN); /* Only a poll brings it. */
        assert(!mux_sync());
        int before = frees;
        for (size_t at = 0; at < 33; ) {
            size_t n = 33 - at < step ? 33 - at : step;
            memset(out, 0, sizeof(out));
            assert(mux_recv(fd, out, step, MSG_PEEK) == (ssize_t)n && !memcmp(out, text + at, n));
            memset(out, 0, sizeof(out));
            assert(frees == before && mux_read(fd, out, step) == (ssize_t)n && !memcmp(out, text + at, n));
            at += n;
        }
        assert(frees == before + 1 && !s->rx.sga_numsegs && allocs == frees);
    }
    ERROR(mux_read(fd, out, 1), EAGAIN);
    finish(&s->pop, 0);
    fake[s->pop.qt].qr.qr_value.sga = frames(text, 5, lengths);
    struct iovec iov[] = {{a, 3}, {NULL, 0}, {b, 2}, {c, 40}};
    assert(!mux_sync() && mux_readv(fd, iov, 4) == 33);
    assert(!memcmp(a, text, 3) && !memcmp(b, text + 3, 2) && !memcmp(c, text + 5, 28) && allocs == frees);
    /* The FIN behind data: end of input is known at once, read after the data. */
    const size_t last[] = {4, 5, 0};
    ERROR(mux_read(fd, out, 1), EAGAIN);
    finish(&s->pop, 0);
    fake[s->pop.qt].qr.qr_value.sga = frames(text, 3, last);
    assert(!mux_sync() && s->eof && readiness(s) == (EPOLLIN | EPOLLRDHUP | EPOLLOUT));
    assert(mux_read(fd, out, 6) == 6 && mux_read(fd, out, 64) == 3 && !memcmp(out, text + 6, 3));
    assert(allocs == frees && mux_read(fd, out, 1) == 0 && mux_read(fd, out, 1) == 0 && !s->pop.pending);
}
int main(void)
{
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
    ERROR(mux_accept(listener, NULL, NULL), EAGAIN); /* Only a poll brings it. */
    assert(!mux_sync());
    /* The name fits any buffer, and its full size is reported. */
    struct { struct sockaddr_in name; char behind[4]; } small;
    memset(&small, 0x55, sizeof(small));
    socklen_t name_len = 4;
    int fd = mux_accept(listener, (void *)&small, &name_len);
    assert(fd == 501 && accepts == 1 && name_len == sizeof(small.name));
    assert(small.name.sin_family == AF_INET && small.name.sin_addr.s_addr == 0x55555555);
    struct sockaddr_storage large;
    memset(&large, 0x55, sizeof(large));
    name_len = sizeof(large);
    assert(!mux_getpeername(fd, (void *)&large, &name_len) && name_len == sizeof(struct sockaddr_in));
    assert(large.ss_family == AF_INET && ((char *)&large)[sizeof(struct sockaddr_in)] == 0x55);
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
    demi_sgarray_t rx = demi_sgaalloc(5); memcpy(bytes_of(&rx), "ABCDE", 5);
    fake[s->pop.qt].qr.qr_value.sga = rx;
    assert(!mux_sync());
    struct iovec iov[] = {{out, 1}, {out + 1, 2}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    assert(mux_recvmsg(fd, &msg, MSG_PEEK) == 3 && !memcmp(out, "ABC", 3));
    assert(!s->offset && frees == 0);
    assert(mux_read(fd, out, 2) == 2 && !memcmp(out, "AB", 2));
    assert(s->offset == 2 && frees == 0);
    assert(mux_readv(fd, iov, 2) == 3 && !memcmp(out, "CDE", 3));
    assert(frees == 1 && !s->rx.sga_numsegs && pops == 1);
    char a[] = "ab", b[] = "cdef";
    struct iovec tx[] = {{a, 2}, {b, 4}}, saved[2]; memcpy(saved, tx, sizeof(tx));
    assert(mux_writev(fd, tx, 2) == 3); /* actual queried MSS prefix */
    assert(!memcmp(tx, saved, sizeof(tx)) && !memcmp(only_push(fd)->tx.data_buf_ptr, "abc", 3));
    a[0] = 'X';
    ERROR(mux_write(fd, b, 1), EAGAIN);
    assert(pushes == 1);
    demi_qtoken_t first_push = only_push(fd)->token.qt;
    finish(&only_push(fd)->token, EBUSY);
    assert(!mux_sync());
    struct push *retry = only_push(fd);
    assert(pushes == 2 && retry->token.qt != first_push && fake[first_push].consumed);
    assert(!memcmp(retry->tx.data_buf_ptr, "abc", 3) && frees == 1);
    ERROR(mux_write(fd, b, 1), EAGAIN);
    finish(&retry->token, 0); assert(!mux_sync());
    assert(frees == 2 && !retry->tx.sgaseg_md);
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
    /* A single epoll wait with a pending unready pop polls once. */
    ev = (struct epoll_event){.events = EPOLLIN, .data.fd = fd};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    int polls_before = polled;
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 0);
    assert(polled == polls_before + 1 && s->pop.pending);
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL));
    finish(&s->pop, 0);
    fake[s->pop.qt].qr.qr_value.sga = demi_sgaalloc(0);
    assert(!mux_sync() && mux_read(fd, out, 1) == 0 && frees == 3);
    assert(mux_read(fd, out, 1) == 0 && pops == 2 && frees == 3);
    assert(mux_write(fd, "z", 1) == 1); finish(&only_push(fd)->token, ECONNRESET); assert(!mux_sync());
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
    assert(!mux_close(fd) && sockets[fd].used && !mux_sync());
    assert(!sockets[fd].used && !native_open[fd] && close_calls[fd] == 1);
    ERROR(mux_read(fd, out, 1), EBADF);
    assert(!epolls[ep].member[fd]);
    assert(!mux_close(ep));
    for (int i = 0; i < EP_COUNT; ++i) assert(mux_epoll_create(1) == i);
    ERROR(mux_epoll_create(1), EMFILE);
    for (int i = 0; i < EP_COUNT; ++i) assert(!mux_close(i));
    /* Epoll: a round costs one poll, however many sockets idle; SO_ERROR clearing
     * updates readiness; closing an epoll clears ep_mask so fd reuse sees no ghosts. */
    {
        int ep_ok = mux_epoll_create1(0); assert(ep_ok == 0);
        int socks[8];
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
        for (int i = 0; i < 8; ++i) assert(sockets[socks[i]].pop.pending);
        demi_qtoken_t ready_qt = sockets[socks[5]].pop.qt;
        finish(&sockets[socks[5]].pop, 0);
        demi_sgarray_t msg_sga = demi_sgaalloc(2); memcpy(bytes_of(&msg_sga), "ok", 2);
        fake[ready_qt].qr.qr_value.sga = msg_sga;
        polls_before = polled;
        assert(mux_epoll_wait(ep_ok, ready_evs, 8, 0) == 1);
        assert(polled == polls_before + 1);
        assert(ready_evs[0].data.fd == socks[5] && ready_evs[0].events == EPOLLIN);
        for (int i = 0; i < 8; ++i) assert(sockets[socks[i]].pop.pending == (i != 5));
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
    int framed = mux_socket(AF_INET, SOCK_STREAM, 0);
    ERROR(mux_connect(framed, (void *)&addr, sizeof(addr)), EINPROGRESS);
    finish(&sockets[framed].connect, 0);
    assert(!mux_sync());
    ++frees; /* The retained TX below. */
    frame_checks(framed);
    --frees;
    /* A result that no token of its socket waits for, or of another kind than
     * its token, ends the process: native and the adapter disagree. */
    for (int kind = 0; kind < 3; ++kind) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            (void)!freopen("/dev/null", "w", stderr);
            int bad = mux_socket(AF_INET, SOCK_STREAM, 0);
            ERROR(mux_connect(bad, (void *)&addr, sizeof(addr)), EINPROGRESS);
            demi_qtoken_t qt = sockets[bad].connect.qt;
            finish(&sockets[bad].connect, 0);
            if (kind == 0) fake[qt].qr.qr_qd = framed;
            if (kind == 1) fake[qt].qr.qr_qt = qt | (UINT64_C(1) << 63);
            if (kind == 2) fake[qt].qr.qr_opcode = DEMI_OPC_POP;
            (void)mux_sync();
            _exit(0);
        }
        int status;
        assert(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    }
    /* Deliberately retained terminal TX is owned, not a retry/free candidate. */
    assert(allocs == frees + 1);
    assert(!free_tx(&sockets[client].tx_uncertain)); /* Test cleanup, never production fini. */
    free(sockets[client].pushes);
    return 0;
}
