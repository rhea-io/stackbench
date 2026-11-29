/* SIMULATED write half-close, readiness, release and pipelined sends, NOT
 * real-backend evidence: the actual adapter compiled against link-local doubles of the
 * native C ABI. The doubles model the native close/shutdown semantics (close
 * frees a connection's qd and ends its pop with ECANCELED, a listener keeps
 * its qd, SHUT_WR queues a FIN, SO_LINGER {1, 0} aborts at close, and freed
 * qds are handed out again oldest first once 16384 distinct qds were handed
 * out). No native stack, EAL or device is started. */
#include "../src/demikernel.c"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#define ERROR(call, e) do { errno = 0; assert((call) == -1); assert(errno == (e)); } while (0)
#define NATIVE_QDS (QLIMIT + 512)
#define NATIVE_FRESH_QDS (QLIMIT - QBASE) /* The native reuse threshold this run sets. */
#define TOKENS 524288
#define MSS 4
int mux_backend;
static int allocs, frees, pushes, socket_calls;
/* forced_qd: test hook handing out one given qd next, e.g. one beyond the table. */
static int push_submit_error, shutdown_error, forced_qd, cancel_on_close = 1;
static int next_qd = QBASE, free_qds[NATIVE_QDS], free_head, free_tail;
/* Native per-qd state; gen tells a reused qd's connections apart, and log
 * records what reached the wire, in order. */
static unsigned generation;
static struct {
    int open, listener, connected, shut, linger, close_error;
    int closes, shutdowns, last_how, setsockopts;
    unsigned gen;
    char log[64];
} native[NATIVE_QDS];
static unsigned next_token, first_live_token = 1;
static struct {
    int fd, ready, consumed, wait_error;
    unsigned gen;
    demi_opcode_t op;
    demi_qresult_t qr;
    char data[MSS + 1];
} fake[TOKENS];
static void note(int qd, const char *what)
{
    assert(strlen(native[qd].log) + strlen(what) < sizeof(native[qd].log));
    strcat(native[qd].log, what);
}
static int live(int fd) { return fd >= QBASE && fd < NATIVE_QDS && native[fd].open; }
static int submit(demi_qtoken_t *qt, int fd, demi_opcode_t op)
{
    assert(is_owner && live(fd));
    *qt = ++next_token;
    assert(next_token < TOKENS);
    fake[*qt].fd = fd; fake[*qt].op = op; fake[*qt].gen = native[fd].gen;
    return 0;
}
static void advance_live_tokens(void)
{
    while (first_live_token <= next_token && fake[first_live_token].consumed)
        ++first_live_token;
}
/* Operations are bound to the connection, not to its qd number. */
static int outstanding(int fd, demi_opcode_t op)
{
    for (unsigned t = first_live_token; t <= next_token; ++t)
        if (fake[t].gen == native[fd].gen && fake[t].op == op && !fake[t].consumed) return 1;
    return 0;
}
static void complete(demi_qtoken_t qt, int error)
{
    assert(!fake[qt].ready && !fake[qt].consumed);
    fake[qt].ready = 1;
    fake[qt].qr = (demi_qresult_t){.qr_qd = fake[qt].fd, .qr_qt = qt,
        .qr_opcode = error ? DEMI_OPC_FAILED : fake[qt].op, .qr_ret = error};
}
int demi_init(int argc, char *const argv[]) { (void)argc; (void)argv; abort(); }
/* Pipeline cases: demi_poll, the only call that runs the stack, completes
 * every outstanding push, with poll_push_error as its result. */
static int poll_completes_pushes, poll_push_error, polls;
int demi_poll(void)
{
    assert(is_owner);
    ++polls;
    for (unsigned t = first_live_token; poll_completes_pushes && t <= next_token; ++t)
        if (fake[t].op == DEMI_OPC_PUSH && !fake[t].ready && !fake[t].consumed) {
            if (!poll_push_error) note(fake[t].fd, fake[t].data);
            complete(t, poll_push_error);
        }
    return 0;
}
int demi_try_wait(demi_qresult_t *qr, demi_qtoken_t qt)
{
    assert(is_owner && qr != NULL);
    assert(qt && qt <= next_token && !fake[qt].consumed);
    if (fake[qt].wait_error) return fake[qt].wait_error;
    if (!fake[qt].ready) return EAGAIN;
    *qr = fake[qt].qr; fake[qt].consumed = 1;
    advance_live_tokens();
    return 0;
}
int demi_ready_qtokens(demi_qtoken_t *qts_out, size_t max_qts, size_t *count_out)
{
    assert(is_owner);
    if (!count_out || (max_qts && !qts_out)) return EINVAL;
    size_t count = 0;
    for (unsigned t = first_live_token; t <= next_token && count < max_qts; ++t)
        if (fake[t].ready && !fake[t].consumed) qts_out[count++] = t;
    *count_out = count;
    return 0;
}
/* Native hands out NATIVE_FRESH_QDS distinct qds, then reuses freed ones
 * oldest first, and hands out fresh ones only while none is free. */
static int native_alloc(void)
{
    int qd = forced_qd;
    if (qd) forced_qd = 0;
    else if (next_qd - QBASE >= NATIVE_FRESH_QDS && free_head != free_tail)
        qd = free_qds[free_head++ % NATIVE_QDS];
    else qd = next_qd++;
    assert(qd >= QBASE && qd < NATIVE_QDS && !native[qd].open);
    memset(&native[qd], 0, sizeof(native[qd]));
    native[qd].open = 1;
    native[qd].gen = ++generation;
    return qd;
}
int demi_socket(int *fd, int domain, int type, int protocol)
{
    assert(is_owner && domain == AF_INET && type == SOCK_STREAM); (void)protocol;
    ++socket_calls;
    *fd = native_alloc();
    return 0;
}
int demi_close(int fd)
{
    assert(is_owner && live(fd));
    /* The FIN must follow every accepted push; connecting sockets have no close. */
    assert(!outstanding(fd, DEMI_OPC_PUSH) && !outstanding(fd, DEMI_OPC_CONNECT));
    ++native[fd].closes;
    if (native[fd].close_error) return native[fd].close_error;
    if (native[fd].connected) note(fd, native[fd].linger ? "|RST" : native[fd].shut ? "" : "|FIN");
    note(fd, "|close");
    if (native[fd].listener) return 0; /* Keeps its qd and pending accepts. */
    native[fd].open = 0;
    free_qds[free_tail++ % NATIVE_QDS] = fd;
    /* Pops are bound to the closed connection and end with ECANCELED. */
    for (unsigned t = first_live_token; cancel_on_close && t <= next_token; ++t)
        if (fake[t].gen == native[fd].gen && fake[t].op == DEMI_OPC_POP && !fake[t].ready && !fake[t].consumed)
            complete(t, ECANCELED);
    return 0;
}
int demi_shutdown(int fd, int how)
{
    assert(is_owner && live(fd));
    ++native[fd].shutdowns; native[fd].last_how = how;
    if (how == SHUT_RD || how == SHUT_RDWR) return ENOTSUP;
    if (how != SHUT_WR) return EINVAL;
    if (shutdown_error) return shutdown_error;
    if (!native[fd].connected) return ENOTCONN;
    assert(!outstanding(fd, DEMI_OPC_PUSH)); /* No push result may be unknown. */
    if (!native[fd].shut) note(fd, "|FIN");
    native[fd].shut = 1;
    return 0;
}
int demi_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
    assert(is_owner && live(fd));
    assert(level == SOL_SOCKET && opt == SO_LINGER && len == sizeof(struct linger));
    struct linger v; memcpy(&v, value, sizeof(v));
    assert(v.l_onoff == 1 && !v.l_linger); /* The adapter only requests an abort. */
    ++native[fd].setsockopts; native[fd].linger = 1;
    return 0;
}
int demi_bind(int fd, const struct sockaddr *a, socklen_t n) { (void)a; (void)n; assert(live(fd)); return 0; }
int demi_listen(int fd, int backlog) { (void)backlog; assert(live(fd)); native[fd].listener = 1; return 0; }
int demi_accept(demi_qtoken_t *qt, int fd) { assert(native[fd].listener); return submit(qt, fd, DEMI_OPC_ACCEPT); }
int demi_connect(demi_qtoken_t *qt, int fd, const struct sockaddr *a, socklen_t n)
{ (void)a; (void)n; return submit(qt, fd, DEMI_OPC_CONNECT); }
int demi_pop(demi_qtoken_t *qt, int fd) { assert(native[fd].connected); return submit(qt, fd, DEMI_OPC_POP); }
int demi_push(demi_qtoken_t *qt, int fd, const demi_sgarray_t *sga)
{
    assert(live(fd) && native[fd].connected && !native[fd].shut); /* No data after our FIN. */
    assert(sga->sga_buf && sga->sga_numsegs == 1 && sga->sga_segs[0].sgaseg_len <= MSS);
    ++pushes;
    if (push_submit_error) return push_submit_error;
    submit(qt, fd, DEMI_OPC_PUSH);
    memcpy(fake[*qt].data, sga->sga_segs[0].sgaseg_buf, sga->sga_segs[0].sgaseg_len);
    return 0;
}
int demi_tcp_mss(int fd, size_t *mss) { assert(native[fd].connected); *mss = MSS; return 0; }
int demi_getsockname(int fd, struct sockaddr *a, socklen_t *n)
{
    assert(live(fd));
    struct sockaddr_in addr = {.sin_family = AF_INET};
    memcpy(a, &addr, *n < sizeof(addr) ? *n : sizeof(addr)); *n = sizeof(addr);
    return 0;
}
int demi_getpeername(int fd, struct sockaddr *a, socklen_t *n) { return demi_getsockname(fd, a, n); }
demi_sgarray_t demi_sgaalloc(size_t n)
{
    ++allocs;
    void *p = malloc(n ? n : 1); assert(p);
    return (demi_sgarray_t){.sga_buf = p, .sga_numsegs = 1, .sga_segs = {{p, n}}};
}
int demi_sgafree(demi_sgarray_t *sga)
{
    assert(is_owner && sga->sga_buf);
    ++frees; free(sga->sga_buf);
    return 0;
}
/* The stack accepted (0) or refused a push; accepted bytes reach the wire. */
static void finish_push(int fd, int error)
{
    assert(sockets[fd].push.pending);
    demi_qtoken_t qt = sockets[fd].push.qt;
    if (!error) note(fd, fake[qt].data);
    complete(qt, error);
}
/* Data, "" for the peer's FIN, or NULL with an error. */
static void finish_pop(int fd, const char *data, int error)
{
    assert(sockets[fd].pop.pending);
    demi_qtoken_t qt = sockets[fd].pop.qt;
    complete(qt, error);
    if (error) return;
    fake[qt].qr.qr_value.sga = demi_sgaalloc(strlen(data));
    memcpy(fake[qt].qr.qr_value.sga.sga_buf, data, strlen(data));
}
static void finish_connect(int fd, int error)
{
    assert(sockets[fd].connect.pending);
    native[fd].connected = !error;
    complete(sockets[fd].connect.qt, error);
}
/* Returns the child's native qd, allocated like any other. */
static int finish_accept(int listener, int error)
{
    assert(sockets[listener].accept.pending);
    demi_qtoken_t qt = sockets[listener].accept.qt;
    complete(qt, error);
    if (error) return -1;
    int child = native_alloc();
    native[child].connected = 1;
    fake[qt].qr.qr_value.ares.qd = child;
    return child;
}
static int connected(void)
{
    int fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EINPROGRESS);
    finish_connect(fd, 0);
    assert(!mux_sync() && sockets[fd].connected);
    return fd;
}
/* One registration, one level-triggered scan. */
static uint32_t poll_events(int fd, uint32_t interest)
{
    int ep = mux_epoll_create1(0);
    struct epoll_event ev = {.events = interest, .data.fd = fd};
    assert(ep >= 0 && !mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    ev = (struct epoll_event){0};
    int n = mux_epoll_wait(ep, &ev, 1, 0);
    assert(n == 0 || (n == 1 && ev.data.fd == fd));
    assert(!mux_close(ep));
    return n ? ev.events : 0;
}
static int so_error(int fd)
{
    int e = -1; socklen_t n = sizeof(e);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n) && n == sizeof(e));
    return e;
}
/* A native failure is reported once, as Linux's single sk_err: the first of
 * recv (first == 0), send (1) or SO_ERROR (2) consumes it for all three, so
 * recv then sees end of input, send EPIPE, SO_ERROR 0, and readiness keeps
 * HUP, IN, RDHUP and OUT without ERR. Shutdown never consumes it. */
static void reported_once(int fd, int first, int e)
{
    const uint32_t closed = EPOLLHUP | EPOLLIN | EPOLLRDHUP | EPOLLOUT;
    char buf[4];
    assert(poll_events(fd, closed) == (EPOLLERR | closed));
    ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
    assert(poll_events(fd, 0) == (EPOLLERR | EPOLLHUP));
    if (first == 0) ERROR(mux_read(fd, buf, sizeof(buf)), e);
    else if (first == 1) ERROR(mux_send(fd, "x", 1, MSG_NOSIGNAL), e);
    else assert(so_error(fd) == e);
    for (int i = 0; i < 2; ++i) {
        assert(poll_events(fd, closed) == closed && poll_events(fd, 0) == EPOLLHUP);
        assert(mux_read(fd, buf, sizeof(buf)) == 0);
        ERROR(mux_send(fd, "x", 1, MSG_NOSIGNAL), EPIPE);
        assert(!so_error(fd) && !mux_socket_process_error(fd));
    }
    ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
}
static void *foreign(void *arg)
{
    ERROR(mux_shutdown(*(int *)arg, SHUT_WR), EPERM);
    return NULL;
}
static void shutdown_cases(void)
{
    char buf[8];
    int fd = connected();
    /* Only write shutdown exists natively: the rest is rejected here. */
    ERROR(mux_shutdown(fd, SHUT_RD), EOPNOTSUPP);
    ERROR(mux_shutdown(fd, SHUT_RDWR), EOPNOTSUPP);
    ERROR(mux_shutdown(fd, -1), EINVAL);
    ERROR(mux_shutdown(fd, SHUT_RDWR + 1), EINVAL);
    ERROR(mux_shutdown(QBASE - 1, SHUT_WR), EBADF);
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, foreign, &fd) && !pthread_join(thread, NULL));
    assert(!native[fd].shutdowns && !sockets[fd].wr_shut);

    /* Nothing queued: SHUT_WR is forwarded at once, and only once. */
    assert(!mux_shutdown(fd, SHUT_WR));
    assert(native[fd].shutdowns == 1 && native[fd].last_how == SHUT_WR && !strcmp(native[fd].log, "|FIN"));
    assert(!mux_shutdown(fd, SHUT_WR) && native[fd].shutdowns == 1);
    int submissions = pushes;
    struct iovec iov = {(void *)"y", 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ERROR(mux_write(fd, "y", 1), EPIPE);
    ERROR(mux_send(fd, "y", 0, MSG_NOSIGNAL), EPIPE);
    ERROR(mux_writev(fd, &iov, 1), EPIPE);
    ERROR(mux_sendmsg(fd, &msg, MSG_NOSIGNAL), EPIPE);
    assert(pushes == submissions && !so_error(fd));
    /* Received data is still delivered until the peer's FIN. */
    ERROR(mux_read(fd, buf, sizeof(buf)), EAGAIN);
    finish_pop(fd, "ab", 0);
    assert(mux_read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "ab", 2));
    ERROR(mux_read(fd, buf, sizeof(buf)), EAGAIN);
    finish_pop(fd, "", 0);
    assert(mux_read(fd, buf, sizeof(buf)) == 0 && mux_read(fd, buf, sizeof(buf)) == 0);
    /* Close after SHUT_WR sends no second FIN. */
    assert(!mux_close(fd) && native[fd].shutdowns == 1 && native[fd].closes == 1);
    assert(!strcmp(native[fd].log, "|FIN|close") && !sockets[fd].used);

    /* A push whose result is unknown holds the FIN back. */
    fd = connected();
    assert(mux_write(fd, "abcdef", 6) == MSS);
    assert(!mux_shutdown(fd, SHUT_WR) && sockets[fd].wr_shut && !native[fd].shutdowns);
    ERROR(mux_write(fd, "ef", 2), EPIPE);
    assert(!mux_sync() && !native[fd].shutdowns);
    finish_push(fd, 0);
    assert(!mux_sync() && native[fd].shutdowns == 1 && !strcmp(native[fd].log, "abcd|FIN"));
    assert(!mux_shutdown(fd, SHUT_WR) && native[fd].shutdowns == 1);
    assert(!mux_close(fd) && !strcmp(native[fd].log, "abcd|FIN|close"));

    /* An available push result is collected first, so SHUT_WR goes at once. */
    fd = connected();
    assert(mux_write(fd, "ab", 2) == 2);
    finish_push(fd, 0);
    assert(!mux_shutdown(fd, SHUT_WR) && native[fd].shutdowns == 1 && !strcmp(native[fd].log, "ab|FIN"));
    assert(!mux_close(fd));

    /* EBUSY data was not accepted: the FIN waits for the accepted retry. */
    fd = connected();
    assert(mux_write(fd, "wxyz", 4) == 4);
    finish_push(fd, EBUSY);
    submissions = pushes;
    assert(!mux_shutdown(fd, SHUT_WR) && !native[fd].shutdowns);
    assert(pushes == submissions + 1 && sockets[fd].push.pending);
    finish_push(fd, EBUSY);
    assert(!mux_sync() && !native[fd].shutdowns && pushes == submissions + 2);
    finish_push(fd, 0);
    assert(!mux_sync() && native[fd].shutdowns == 1 && !strcmp(native[fd].log, "wxyz|FIN"));
    assert(!mux_close(fd));

    /* Closing while the native shutdown is deferred: the close sends the FIN. */
    fd = connected();
    assert(mux_write(fd, "ab", 2) == 2);
    assert(!mux_shutdown(fd, SHUT_WR) && !mux_close(fd) && !native[fd].closes);
    finish_push(fd, 0);
    assert(!mux_sync() && !native[fd].shutdowns && native[fd].closes == 1);
    assert(!strcmp(native[fd].log, "ab|FIN|close") && !sockets[fd].used);

    /* A failure only the native shutdown finds: ENOTCONN, as Linux
     * inet_shutdown, with the error latched for one report. Found by the
     * deferred native shutdown instead, it is latched the same way. */
    for (int first = 0; first < 3; ++first) {
        fd = connected();
        shutdown_error = ECONNRESET;
        ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
        shutdown_error = 0;
        assert(native[fd].shutdowns == 1);
        reported_once(fd, first, ECONNRESET);
        assert(native[fd].shutdowns == 1 && !mux_close(fd) && !sockets[fd].used);

        fd = connected();
        assert(mux_write(fd, "ab", 2) == 2);
        assert(!mux_shutdown(fd, SHUT_WR) && !native[fd].shutdowns);
        shutdown_error = ETIMEDOUT;
        finish_push(fd, 0);
        assert(!mux_sync() && native[fd].shutdowns == 1);
        shutdown_error = 0;
        reported_once(fd, first, ETIMEDOUT);
        assert(native[fd].shutdowns == 1 && !mux_close(fd) && !sockets[fd].used);
    }

    /* Unconnected, listening, connecting or refused: ENOTCONN, nothing native. */
    struct sockaddr_in addr = {.sin_family = AF_INET};
    int fresh = mux_socket(AF_INET, SOCK_STREAM, 0);
    int listening = mux_socket(AF_INET, SOCK_STREAM, 0);
    int connecting = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(!mux_listen(listening, 4));
    ERROR(mux_connect(connecting, (void *)&addr, sizeof(addr)), EINPROGRESS);
    ERROR(mux_shutdown(fresh, SHUT_WR), ENOTCONN);
    ERROR(mux_shutdown(listening, SHUT_WR), ENOTCONN);
    ERROR(mux_shutdown(connecting, SHUT_WR), ENOTCONN);
    finish_connect(connecting, ECONNREFUSED);
    ERROR(mux_shutdown(connecting, SHUT_WR), ENOTCONN);
    assert(!native[fresh].shutdowns && !native[listening].shutdowns && !native[connecting].shutdowns);
    assert(!mux_close(fresh) && !mux_close(listening) && !mux_close(connecting));

    /* A submission in doubt never lets the FIN or the close through. */
    fd = connected();
    assert(mux_write(fd, "ab", 2) == 2);
    assert(!mux_shutdown(fd, SHUT_WR));
    finish_push(fd, EBUSY);
    push_submit_error = EIO;
    assert(!mux_sync());
    push_submit_error = 0;
    assert(sockets[fd].tx_uncertain && sockets[fd].terminal == EIO);
    ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
    /* An adapter-side failure is no end of input: recv and send keep
     * failing, and ERR stays, even after SO_ERROR reported it. */
    ERROR(mux_read(fd, buf, 1), EIO);
    assert(so_error(fd) == EIO && !so_error(fd));
    ERROR(mux_read(fd, buf, 1), EIO);
    ERROR(mux_write(fd, "x", 1), EIO);
    assert(poll_events(fd, 0) == (EPOLLERR | EPOLLHUP));
    assert(!mux_close(fd) && !mux_sync());
    assert(!native[fd].shutdowns && !native[fd].closes && sockets[fd].used && sockets[fd].tx.sga_buf);
    assert(allocs == frees + 1); /* The TX in doubt stays owned. */
}
static void readiness_cases(void)
{
    const uint32_t all = EPOLLIN | EPOLLOUT | EPOLLRDHUP, reset = EPOLLERR | EPOLLHUP | all;
    char buf[4];
    /* Peer FIN only: IN, RDHUP only when requested, OUT; no HUP. */
    int fd = connected();
    assert(poll_events(fd, all) == EPOLLOUT);
    finish_pop(fd, "", 0);
    assert(poll_events(fd, all) == all);
    assert(poll_events(fd, EPOLLIN | EPOLLOUT) == (EPOLLIN | EPOLLOUT));
    assert(poll_events(fd, EPOLLRDHUP) == EPOLLRDHUP);
    assert(!poll_events(fd, 0));
    /* Both directions closed: HUP, also when not requested. */
    assert(!mux_shutdown(fd, SHUT_WR));
    assert(poll_events(fd, all) == (all | EPOLLHUP));
    assert(poll_events(fd, EPOLLIN) == (EPOLLIN | EPOLLHUP));
    assert(poll_events(fd, 0) == EPOLLHUP);
    assert(!mux_close(fd));

    /* Our SHUT_WR only: OUT (sends fail at once), IN only with data; no HUP. */
    fd = connected();
    assert(mux_write(fd, "ab", 2) == 2);
    assert(!poll_events(fd, EPOLLOUT));
    assert(!mux_shutdown(fd, SHUT_WR));
    assert(poll_events(fd, all) == EPOLLOUT);
    ERROR(mux_write(fd, "c", 1), EPIPE);
    finish_pop(fd, "q", 0);
    assert(poll_events(fd, all) == (EPOLLIN | EPOLLOUT));
    assert(mux_read(fd, buf, sizeof(buf)) == 1 && buf[0] == 'q');
    finish_push(fd, 0);
    assert(poll_events(fd, all) == EPOLLOUT && native[fd].shutdowns == 1);
    finish_pop(fd, "", 0);
    assert(poll_events(fd, all) == (all | EPOLLHUP));
    assert(!mux_close(fd) && !strcmp(native[fd].log, "ab|FIN|close"));

    /* Each native failure, reported first by each of recv, send and
     * SO_ERROR: ERR|HUP|IN|RDHUP|OUT until then, RDHUP only when requested. */
    struct sockaddr_in addr = {.sin_family = AF_INET};
    for (int first = 0; first < 3; ++first) {
        /* Reset with a receive pending. */
        fd = connected();
        assert(poll_events(fd, all) == EPOLLOUT);
        finish_pop(fd, NULL, ECONNRESET);
        assert(poll_events(fd, all) == reset);
        assert(poll_events(fd, EPOLLIN | EPOLLOUT) == (reset & ~EPOLLRDHUP));
        reported_once(fd, first, ECONNRESET);
        assert(!mux_close(fd) && !sockets[fd].used);

        /* Reset after our SHUT_WR: a send reports the error before EPIPE. */
        fd = connected();
        assert(!mux_shutdown(fd, SHUT_WR) && poll_events(fd, all) == EPOLLOUT);
        finish_pop(fd, NULL, ECONNRESET);
        assert(poll_events(fd, all) == reset);
        reported_once(fd, first, ECONNRESET);
        assert(!mux_close(fd) && !sockets[fd].used);

        /* Reset reported by a push, with only OUT requested. */
        fd = connected();
        assert(mux_write(fd, "ab", 2) == 2);
        finish_push(fd, ECONNRESET);
        assert(poll_events(fd, EPOLLOUT) == (EPOLLERR | EPOLLHUP | EPOLLOUT));
        reported_once(fd, first, ECONNRESET);
        assert(!mux_close(fd) && !sockets[fd].used);

        /* Refused connect. */
        fd = mux_socket(AF_INET, SOCK_STREAM, 0);
        ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EINPROGRESS);
        assert(!poll_events(fd, all));
        finish_connect(fd, ECONNREFUSED);
        assert(poll_events(fd, EPOLLOUT) == (EPOLLERR | EPOLLHUP | EPOLLOUT));
        assert(poll_events(fd, all) == reset);
        reported_once(fd, first, ECONNREFUSED);
        assert(!mux_close(fd) && !sockets[fd].used);
    }
    assert(allocs == frees && !admitted);
}
static void close_cases(void)
{
    char buf[4];
    /* Native close ends the pending pop (ECANCELED): collected, and the
     * record and its admission are released at once. */
    int fd = connected();
    ERROR(mux_read(fd, buf, 1), EAGAIN);
    demi_qtoken_t pop = sockets[fd].pop.qt;
    assert(admitted == 1 && !mux_close(fd));
    assert(native[fd].closes == 1 && !native[fd].setsockopts && !native[fd].open);
    assert(!strcmp(native[fd].log, "|FIN|close"));
    assert(fake[pop].consumed && fake[pop].qr.qr_ret == ECANCELED);
    assert(!sockets[fd].used && !admitted);
    ERROR(mux_read(fd, buf, 1), EBADF);
    ERROR(mux_close(fd), EBADF);
    assert(!mux_sync() && native[fd].closes == 1);

    /* A pop ending after close, with ECANCELED, an error or data, raises no
     * socket error and then releases the record. */
    cancel_on_close = 0;
    for (int outcome = 0; outcome < 3; ++outcome) {
        fd = connected();
        ERROR(mux_read(fd, buf, 1), EAGAIN);
        assert(!mux_close(fd) && native[fd].closes == 1 && sockets[fd].used && sockets[fd].closing);
        if (outcome == 2) finish_pop(fd, "zz", 0);
        else finish_pop(fd, NULL, outcome ? ECONNRESET : ECANCELED);
        progress(fd);
        assert(!sockets[fd].terminal && !sockets[fd].error && !sockets[fd].pop.pending);
        assert(!mux_sync() && !sockets[fd].used && !admitted);
    }
    cancel_on_close = 1;

    /* Unread data is freed on close. */
    fd = connected();
    ERROR(mux_read(fd, buf, 1), EAGAIN);
    finish_pop(fd, "abc", 0);
    assert(mux_read(fd, buf, 1) == 1 && sockets[fd].rx.sga_buf);
    int before = frees;
    assert(!mux_close(fd) && frees == before + 1 && !sockets[fd].used);

    /* Accepted TX precedes the FIN: close waits for the push and its retry. */
    fd = connected();
    assert(mux_write(fd, "abcd", 4) == 4);
    assert(!mux_close(fd) && !native[fd].closes && sockets[fd].used);
    ERROR(mux_write(fd, "x", 1), EBADF);
    finish_push(fd, EBUSY);
    assert(!mux_sync() && !native[fd].closes && sockets[fd].push.pending);
    finish_push(fd, 0);
    assert(!mux_sync() && native[fd].closes == 1 && !strcmp(native[fd].log, "abcd|FIN|close"));
    assert(!sockets[fd].used && !admitted);

    /* Close during connect waits for the result, then aborts: Linux resets
     * the SYN-ACK of a socket closed while connecting. */
    for (int refused = 0; refused <= 1; ++refused) {
        struct sockaddr_in addr = {.sin_family = AF_INET};
        fd = mux_socket(AF_INET, SOCK_STREAM, 0);
        ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EINPROGRESS);
        assert(!mux_close(fd) && !native[fd].closes && sockets[fd].used);
        ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EBADF);
        assert(!mux_sync() && !native[fd].closes);
        finish_connect(fd, refused ? ECONNREFUSED : 0);
        assert(!mux_sync() && native[fd].closes == 1 && native[fd].setsockopts == 1);
        assert(!strcmp(native[fd].log, refused ? "|close" : "|RST|close"));
        assert(!sockets[fd].used && !admitted);
    }

    /* SO_LINGER {1, 0} is applied at close as an abort; a timeout is refused. */
    fd = connected();
    struct linger v = {1, 5};
    socklen_t n = sizeof(v);
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EOPNOTSUPP);
    v = (struct linger){1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)));
    v = (struct linger){9, 9};
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &n) && n == sizeof(v));
    assert(v.l_onoff == 1 && !v.l_linger && !native[fd].setsockopts);
    assert(!mux_close(fd) && native[fd].setsockopts == 1 && native[fd].closes == 1);
    assert(!strcmp(native[fd].log, "|RST|close") && !sockets[fd].used);
    fd = connected();
    v = (struct linger){1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)));
    v = (struct linger){0, 3};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)));
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &n) && !v.l_onoff && !v.l_linger);
    assert(!mux_close(fd) && !native[fd].setsockopts && !strcmp(native[fd].log, "|FIN|close"));

    /* A failed native close keeps the record and its admission, unretried. */
    fd = connected();
    native[fd].close_error = EIO;
    ERROR(mux_close(fd), EIO);
    assert(sockets[fd].used && sockets[fd].closing && admitted == 1);
    assert(!mux_sync() && native[fd].closes == 1);
    ERROR(mux_read(fd, buf, 1), EBADF);

    /* An unresolved pop keeps the record after the native qd was freed; a
     * native reuse of that qd is closed and refused, never aliased. */
    int held = connected();
    ERROR(mux_read(held, buf, 1), EAGAIN);
    fake[sockets[held].pop.qt].wait_error = EINVAL;
    assert(!mux_close(held) && native[held].closes == 1 && !native[held].open);
    assert(sockets[held].used && sockets[held].pop.quarantined && admitted == 2);
    forced_qd = held;
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    assert(native[held].closes == 1 && !native[held].open && !native[held].setsockopts);
    assert(admitted == 2 && allocs == frees);
}
static void capacity_cases(void)
{
    const int slots = QLIMIT - QBASE;
    for (int i = 0; i < slots; ++i) assert(mux_socket(AF_INET, SOCK_STREAM, 0) == QBASE + i);
    int calls = socket_calls;
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    assert(socket_calls == calls);
    for (int i = 0; i < slots; ++i) assert(!mux_close(QBASE + i));
    assert(!admitted);
    for (int i = 0; i < slots; ++i) assert(!sockets[QBASE + i].used && native[QBASE + i].closes == 1);
    /* After 16384 distinct qds native hands freed ones back, oldest first:
     * released records serve them again, every slot. */
    for (int i = 0; i < slots; ++i) assert(mux_socket(AF_INET, SOCK_STREAM, 0) == QBASE + i);
    calls = socket_calls;
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    assert(socket_calls == calls && next_qd == QLIMIT);
    /* A reused slot carries nothing of its predecessor. */
    int fd = QBASE;
    assert(!sockets[fd].closing && !sockets[fd].close_attempted && !sockets[fd].qd_freed);
    assert(!sockets[fd].wr_shut && sockets[fd].accepted == -1);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EINPROGRESS);
    finish_connect(fd, 0);
    assert(!mux_sync() && mux_write(fd, "ab", 2) == 2);
    finish_push(fd, 0);
    assert(!mux_shutdown(fd, SHUT_WR) && !strcmp(native[fd].log, "ab|FIN"));
    for (int i = 0; i < slots; ++i) assert(!mux_close(QBASE + i));
    assert(!admitted);

    /* An accepted child the table cannot hold is reset natively, and accept
     * reports EMFILE once. */
    int listening = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(listening == QBASE && !mux_listen(listening, 4));
    ERROR(mux_accept(listening, NULL, NULL), EAGAIN);
    assert(admitted == 2);
    forced_qd = QLIMIT + 76;
    int dropped = finish_accept(listening, 0);
    assert(dropped == QLIMIT + 76);
    assert(!mux_sync() && admitted == 1 && sockets[listening].dropped);
    assert(native[dropped].setsockopts == 1 && native[dropped].closes == 1 && !native[dropped].open);
    assert(!strcmp(native[dropped].log, "|RST|close"));
    assert(poll_events(listening, EPOLLIN) == EPOLLIN);
    ERROR(mux_accept(listening, NULL, NULL), EMFILE);
    ERROR(mux_accept(listening, NULL, NULL), EAGAIN);
    assert(!poll_events(listening, EPOLLIN));
    int child = finish_accept(listening, 0);
    assert(child == QBASE + 1 && mux_accept(listening, NULL, NULL) == child && admitted == 2);
    assert(!mux_close(child) && admitted == 1 && !strcmp(native[child].log, "|FIN|close"));

    /* Children delivered after the listener closed are reset and released;
     * the listener keeps its native qd and record. */
    ERROR(mux_accept(listening, NULL, NULL), EAGAIN);
    assert(!mux_close(listening) && native[listening].closes == 1 && native[listening].open);
    child = finish_accept(listening, 0);
    assert(!mux_sync() && native[child].closes == 1 && !strcmp(native[child].log, "|RST|close"));
    assert(!sockets[child].used && sockets[listening].used && admitted == 1);

    /* A native qd beyond the table is still closed natively and refused. */
    forced_qd = QLIMIT;
    calls = socket_calls;
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    assert(socket_calls == calls + 1 && native[QLIMIT].closes == 1 && !native[QLIMIT].open);
    assert(!native[QLIMIT].setsockopts && admitted == 1 && allocs == frees);
}
/* A free record has neither a live native qd nor an outstanding token. */
static void check_records(void)
{
    static char pending[NATIVE_QDS];
    memset(pending, 0, sizeof(pending));
    for (unsigned t = first_live_token; t <= next_token; ++t) if (!fake[t].consumed) pending[fake[t].fd] = 1;
    for (int fd = QBASE; fd < QLIMIT; ++fd)
        if (!sockets[fd].used) assert(!native[fd].open && !pending[fd]);
}
/* Opens a socket, uses it one of three ways, closes it: released at once. */
static void churn(int i)
{
    char buf[4];
    int fd = i % 3 ? connected() : mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= QBASE && fd < QLIMIT && native[fd].open);
    if (i % 3 == 1) ERROR(mux_read(fd, buf, sizeof(buf)), EAGAIN); /* Close ends this pop. */
    if (i % 3 == 2) {
        assert(mux_write(fd, "ab", 2) == 2);
        finish_push(fd, 0);
        assert(!mux_shutdown(fd, SHUT_WR));
    }
    assert(!mux_close(fd) && !sockets[fd].used && !native[fd].open);
    assert(!strcmp(native[fd].log, i % 3 == 2 ? "ab|FIN|close" : i % 3 ? "|FIN|close" : "|close"));
    check_records();
}
static void reuse_cases(void)
{
    enum { HELD = 1000 };
    static int held[HELD];
    const int slots = QLIMIT - QBASE;
    char buf[4];
    /* More than 16384 sockets churn one at a time through the rest of the
     * table while 1000 stay open: every adopt succeeds, with native qds
     * handed back inside the table. */
    for (int i = 0; i < HELD; ++i) held[i] = connected();
    for (int i = 0; i < 3 * slots; ++i) churn(i);
    assert(next_qd == QLIMIT && admitted == HELD);
    for (int i = 0; i < HELD; ++i) assert(!mux_close(held[i]));
    assert(!admitted);
    /* With nothing open, every qd comes back from the native free list. */
    for (int i = 0; i < slots + 7; ++i) churn(i);
    assert(next_qd == QLIMIT && !admitted);

    /* A failed native close keeps the qd natively open and the record held;
     * native never hands that qd out. */
    int stuck = connected();
    native[stuck].close_error = EIO;
    ERROR(mux_close(stuck), EIO);
    assert(sockets[stuck].used && native[stuck].open);
    /* A pop still outstanding after native close holds the record: when
     * native hands that qd back, it is closed natively and refused. */
    cancel_on_close = 0;
    int fd = connected();
    ERROR(mux_read(fd, buf, sizeof(buf)), EAGAIN);
    assert(!mux_close(fd) && !native[fd].open && sockets[fd].used && sockets[fd].pop.pending);
    cancel_on_close = 1;
    struct socket_state kept;
    memcpy(&kept, &sockets[fd], sizeof(kept));
    int refused = 0;
    for (int i = 0; i < slots + 1; ++i) {
        int calls = socket_calls;
        errno = 0;
        int other = mux_socket(AF_INET, SOCK_STREAM, 0);
        assert(socket_calls == calls + 1 && other != stuck);
        if (other < 0) {
            assert(errno == EMFILE && native[fd].closes == 1 && !native[fd].open);
            ++refused;
        } else {
            assert(other != fd && other < QLIMIT && !mux_close(other));
        }
        assert(!memcmp(&kept, &sockets[fd], sizeof(kept)));
        assert(sockets[stuck].used && native[stuck].open);
        check_records();
    }
    assert(refused == 1 && admitted == 2);
    /* Once the pop is back the record is released and serves the qd again. */
    finish_pop(fd, "zz", 0);
    assert(!mux_sync() && !sockets[fd].used && admitted == 1);
    check_records();
    int reused = 0;
    for (int i = 0; i < slots + 1 && !reused; ++i) {
        int other = mux_socket(AF_INET, SOCK_STREAM, 0);
        assert(other >= QBASE && other < QLIMIT && other != stuck);
        reused = other == fd;
        assert(!mux_close(other));
    }
    assert(reused && next_qd == QLIMIT && admitted == 1 && allocs == frees);
}
enum { VIA_SEND, VIA_WRITE, VIA_WRITEV, VIA_SENDTO, VIA_SENDMSG, VIAS };
static const char *const via_names[VIAS] = {"send", "write", "writev", "sendto", "sendmsg"};
static ssize_t send_via(int fd, int via, const char *data, size_t len)
{
    struct iovec iov[2] = {{(void *)data, len / 2}, {(void *)(data + len / 2), len - len / 2}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    switch (via) {
    case VIA_SEND: return mux_send(fd, data, len, MSG_NOSIGNAL);
    case VIA_WRITE: return mux_write(fd, data, len);
    case VIA_WRITEV: return mux_writev(fd, iov, 2);
    case VIA_SENDTO: return mux_sendto(fd, data, len, MSG_NOSIGNAL, NULL, 0);
    default: return mux_sendmsg(fd, &msg, MSG_NOSIGNAL);
    }
}
/* mtd's kvflush: on EAGAIN only retry, with nothing else driving the stack.
 * Every retry that cannot make progress is the livelock. */
static void flush(int fd, int via, const char *data, size_t len)
{
    enum { RETRIES = 100000 };
    for (int retries = 0; len; ) {
        ssize_t rc = send_via(fd, via, data, len);
        if (rc < 0) {
            assert(errno == EAGAIN);
            if (++retries == RETRIES) {
                fprintf(stderr, "SIMULATED livelock: mux_%s still EAGAIN after %d retries\n",
                        via_names[via], RETRIES);
                abort();
            }
            continue;
        }
        data += rc; len -= (size_t)rc;
    }
}
/* Two responses back to back on one connection, as for two pipelined
 * requests in one recv. Each takes two MSS-sized pushes, and the adapter
 * holds one push at a time: every push after the first needs a poll. */
static void pipeline_cases(void)
{
    poll_completes_pushes = 1;
    int fd = connected();
    for (int via = 0; via < VIAS; ++via) {
        native[fd].log[0] = 0;
        int before = polls;
        flush(fd, via, "resp-one", 8);
        flush(fd, via, "resp-two", 8);
        assert(polls == before + 3); /* one poll, one retry per busy push slot */
        assert(!mux_sync() && !sockets[fd].push.pending && !sockets[fd].tx.sga_buf);
        assert(!strcmp(native[fd].log, "resp-oneresp-two"));
    }
    /* A poll that does not complete the push still ends the send with EAGAIN. */
    poll_completes_pushes = 0;
    native[fd].log[0] = 0;
    assert(mux_write(fd, "abcd", 4) == MSS);
    int before = polls;
    ERROR(mux_write(fd, "efgh", 4), EAGAIN);
    assert(polls == before + 1 && sockets[fd].push.pending);
    finish_push(fd, 0); /* A completion already there needs no poll. */
    assert(mux_write(fd, "efgh", 4) == MSS && polls == before + 1);
    finish_push(fd, 0);
    assert(!mux_sync() && !strcmp(native[fd].log, "abcdefgh"));
    /* A push the poll fails is the connection's error, reported once. */
    poll_completes_pushes = 1; poll_push_error = ECONNRESET;
    assert(mux_write(fd, "ijkl", 4) == MSS);
    ERROR(mux_write(fd, "mnop", 4), ECONNRESET);
    ERROR(mux_write(fd, "mnop", 4), EPIPE);
    poll_completes_pushes = poll_push_error = 0;
    assert(!mux_close(fd) && !strcmp(native[fd].log, "abcdefgh|FIN|close"));
    assert(allocs == frees);
}
int main(int argc, char **argv)
{
    const char *name = argc > 1 ? argv[1] : "";
    printf("SIMULATED: Demikernel socket-mux adapter, %s cases, on native C ABI doubles; "
           "not real-backend evidence\n", name);
    fflush(stdout);
    /* Test-only owner setup, not a substitute for native init. */
    atomic_store(&phase, 2); is_owner = worker = worker_used = 1;
    if (!strcmp(name, "shutdown")) shutdown_cases();
    else if (!strcmp(name, "readiness")) readiness_cases();
    else if (!strcmp(name, "close")) close_cases();
    else if (!strcmp(name, "capacity")) capacity_cases();
    else if (!strcmp(name, "reuse")) reuse_cases();
    else if (!strcmp(name, "pipeline")) pipeline_cases();
    else return 2;
    printf("SIMULATED: %s cases passed\n", name);
    return 0;
}
