/* SIMULATED write half-close, readiness, release, pipelined and long sends, NOT
 * real-backend evidence: the actual adapter compiled against link-local doubles of the
 * native C ABI. The doubles model the native semantics: only demi_wait_next_n
 * runs the stack and brings results, each once; an asynchronous close ends the
 * pending operations with EBADF and sends a FIN, and its end frees the qd, the
 * last of which is handed out again first; SHUT_WR queues a FIN. With a send
 * buffer size a push is taken or refused (EBUSY) at once, by the bytes held,
 * and releases those bytes on completion. Without that size the send buffer
 * holds one segment.
 * No native stack, EAL or device is started. */
#include "../src/demikernel.c"
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#define ERROR(call, e) do { errno = 0; assert((call) == -1); assert(errno == (e)); } while (0)
#define NATIVE_QDS (QLIMIT + 512)
#define TOKENS 524288
#define MSS 4
int mux_backend;
static int allocs, frees, pushes, socket_calls, mss_calls, room_calls;
/* Test hooks: the allocation and the push from now on that fail, 1 the next. */
static int alloc_fails, push_fails, lie_about_room;
/* forced_qd: test hook handing out one given qd next, e.g. one beyond the table. */
/* close_lasts: a native close takes until the test ends it with finish_close. */
static int push_submit_error, shutdown_error, forced_qd, close_lasts;
static int next_qd = QBASE, free_qds[NATIVE_QDS], free_count;
/* Native per-qd state; gen tells a reused qd's connections apart, and log
 * records what reached the wire, in order. */
static unsigned generation;
static struct {
    int open, listener, connected, shut, close_error;
    int closes, shutdowns, last_how;
    demi_qtoken_t close;
    unsigned gen;
    char log[64];
    /* The send buffer, 0 for none, and what it holds; bytes taken so far. */
    size_t sndbuf, held, taken;
} native[NATIVE_QDS];
static unsigned next_token, first_live_token = 1;
static struct {
    int fd, ready, consumed;
    unsigned gen;
    demi_opcode_t op;
    demi_qresult_t qr;
    char data[MSS + 1];
    int refused;
    size_t len;
} fake[TOKENS];
/* Byte `at` of every stream of the long sends: no two neighbours alike. */
static char pattern(size_t at) { return (char)(at * 7 + at / 251); }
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
    if (fake[qt].op == DEMI_OPC_PUSH) native[fake[qt].fd].held -= fake[qt].len;
    fake[qt].ready = 1;
    fake[qt].qr = (demi_qresult_t){.qr_qd = fake[qt].fd, .qr_qt = qt,
        .qr_opcode = error ? DEMI_OPC_FAILED : fake[qt].op, .qr_ret = error};
}
#ifdef NETSTACKBENCH_FIXED
static int init_error;
int demi_init(const struct demi_args *args) { (void)args; if (init_error) return -init_error; abort(); }
#else
int demi_init(const struct demi_args *args) { (void)args; abort(); }
#endif
/* Pipeline cases: a poll completes every outstanding push, with
 * poll_push_error as its result. */
static int poll_completes_pushes, poll_push_error, polls;
static int poll_resets; /* The connection whose pop the next poll fails. */
int demi_wait_next_n(demi_qresult_t *qr, int most, int *count, const struct timespec *timeout)
{
    assert(is_owner && most > 0 && timeout && !timeout->tv_sec && !timeout->tv_nsec);
    ++polls;
    for (unsigned t = first_live_token; poll_completes_pushes && t <= next_token; ++t)
        if (fake[t].op == DEMI_OPC_PUSH && !fake[t].ready && !fake[t].consumed) {
            if (!poll_push_error && !native[fake[t].fd].sndbuf) note(fake[t].fd, fake[t].data);
            complete(t, poll_push_error ? poll_push_error : fake[t].refused);
        }
    if (poll_resets) complete(sockets[poll_resets].pop.qt, ECONNRESET);
    poll_resets = 0;
    *count = 0;
    /* As native places them: 448 bytes apart, not the 444 of types.h. */
    for (unsigned t = first_live_token; t <= next_token && *count < most; ++t)
        if (fake[t].ready && !fake[t].consumed) { *(demi_qresult_t *)((char *)qr + 448 * (*count)++) = fake[t].qr; fake[t].consumed = 1; }
    advance_live_tokens();
    return *count ? 0 : ETIMEDOUT;
}
static int native_alloc(void)
{
    int qd = forced_qd;
    if (qd) forced_qd = 0;
    else if (free_count) qd = free_qds[--free_count];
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
/* The end of a close: the qd is free, and what was pending on it has failed. */
static void finish_close(int fd)
{
    assert(native[fd].open && native[fd].close);
    complete(native[fd].close, 0);
    native[fd].open = 0;
    free_qds[free_count++] = fd;
}
int demi_async_close(demi_qtoken_t *qt, int fd)
{
    assert(is_owner && live(fd) && !native[fd].close);
    /* The FIN must follow every accepted push, and a connect must have ended. */
    assert(!outstanding(fd, DEMI_OPC_PUSH) && !outstanding(fd, DEMI_OPC_CONNECT));
    ++native[fd].closes;
    if (native[fd].close_error) return native[fd].close_error;
    for (unsigned t = first_live_token; t <= next_token; ++t)
        if (fake[t].gen == native[fd].gen && !fake[t].ready && !fake[t].consumed) complete(t, EBADF);
    submit(qt, fd, DEMI_OPC_CLOSE);
    native[fd].close = *qt;
    if (native[fd].connected) note(fd, native[fd].shut ? "" : "|FIN");
    note(fd, "|close");
    if (!close_lasts) finish_close(fd);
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
int demi_bind(int fd, const struct sockaddr *a, socklen_t n) { (void)a; (void)n; assert(live(fd)); return 0; }
int demi_listen(int fd, int backlog) { (void)backlog; assert(live(fd)); native[fd].listener = 1; return 0; }
int demi_accept(demi_qtoken_t *qt, int fd) { assert(native[fd].listener); return submit(qt, fd, DEMI_OPC_ACCEPT); }
int demi_connect(demi_qtoken_t *qt, int fd, const struct sockaddr *a, socklen_t n)
{ (void)a; (void)n; return submit(qt, fd, DEMI_OPC_CONNECT); }
int demi_pop(demi_qtoken_t *qt, int fd) { assert(native[fd].connected); return submit(qt, fd, DEMI_OPC_POP); }
int demi_push(demi_qtoken_t *qt, int fd, const demi_sgarray_t *sga)
{
    assert(live(fd) && native[fd].connected && !native[fd].shut); /* No data after our FIN. */
    assert(sga->sga_numsegs == 1 && sga->segments[0].sgaseg_md && sga->segments[0].data_len_bytes <= MSS);
    ++pushes;
    if (push_submit_error) return push_submit_error;
    if (push_fails && !--push_fails) return EIO;
    submit(qt, fd, DEMI_OPC_PUSH);
    const char *data = sga->segments[0].data_buf_ptr;
    size_t n = sga->segments[0].data_len_bytes;
    memcpy(fake[*qt].data, data, n);
    if (!native[fd].sndbuf) return 0;
    assert(lie_about_room || native[fd].held + n <= native[fd].sndbuf);
    if (native[fd].held + n > native[fd].sndbuf) { fake[*qt].refused = EBUSY; return 0; }
    for (size_t i = 0; i < n; ++i) assert(lie_about_room || data[i] == pattern(native[fd].taken + i));
    fake[*qt].len = n;
    native[fd].held += n;
    native[fd].taken += n;
    return 0;
}
int demi_tcp_mss(int fd, size_t *mss) { ++mss_calls; assert(native[fd].connected); *mss = MSS; return 0; }
int demi_tcp_send_room(int fd, size_t *room)
{
    ++room_calls;
    assert(native[fd].connected);
    *room = lie_about_room ? (size_t)lie_about_room
          : native[fd].sndbuf ? native[fd].sndbuf - native[fd].held : MSS;
    return 0;
}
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
    if (alloc_fails && !--alloc_fails) return (demi_sgarray_t){0};
    ++allocs;
    void *p = malloc(n ? n : 1); assert(p);
    return (demi_sgarray_t){.sga_numsegs = 1, .segments = {{p, p, (uint32_t)n}}};
}
int demi_sgafree(demi_sgarray_t *sga)
{
    assert(is_owner && sga->sga_numsegs == 1);
    ++frees; free(sga->segments[0].sgaseg_md);
    return 0;
}
/* The nth unconsumed push in submission order, independent of adapter slots. */
static demi_qtoken_t push_token(int fd, int n)
{
    for (unsigned t = first_live_token; t <= next_token; ++t)
        if (fake[t].fd == fd && fake[t].op == DEMI_OPC_PUSH && !fake[t].consumed && !n--) return t;
    abort();
}
/* The stack accepted (0) or refused a push; accepted bytes reach the wire. */
static void finish_push(int fd, int error)
{
    assert(sockets[fd].tx_count == 1);
    demi_qtoken_t qt = push_token(fd, 0);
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
    memcpy(fake[qt].qr.qr_value.sga.segments[0].data_buf_ptr, data, strlen(data));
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
/* Closed, and released by the poll that brings the end of the close. */
static int released(int fd) { return !mux_close(fd) && !mux_sync() && !sockets[fd].used; }
/* One registration, one level-triggered scan. */
static uint32_t poll_events(int fd, uint32_t interest)
{
    int ep = mux_epoll_create1(0);
    struct epoll_event ev = {.events = interest, .data.fd = fd};
    assert(!mux_sync()); /* The results that are there already. */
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
    assert(!mux_sync() && mux_read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "ab", 2));
    ERROR(mux_read(fd, buf, sizeof(buf)), EAGAIN);
    finish_pop(fd, "", 0);
    assert(!mux_sync() && mux_read(fd, buf, sizeof(buf)) == 0 && mux_read(fd, buf, sizeof(buf)) == 0);
    /* Close after SHUT_WR sends no second FIN. */
    assert(released(fd) && native[fd].shutdowns == 1 && native[fd].closes == 1);
    assert(!strcmp(native[fd].log, "|FIN|close"));

    /* A push whose result is unknown holds the FIN back. */
    fd = connected();
    assert(mux_write(fd, "abcdef", 6) == MSS);
    assert(!mux_shutdown(fd, SHUT_WR) && sockets[fd].wr_shut && !native[fd].shutdowns);
    ERROR(mux_write(fd, "ef", 2), EPIPE);
    assert(!mux_sync() && !native[fd].shutdowns);
    finish_push(fd, 0);
    assert(!mux_sync() && native[fd].shutdowns == 1 && !strcmp(native[fd].log, "abcd|FIN"));
    assert(!mux_shutdown(fd, SHUT_WR) && native[fd].shutdowns == 1);
    assert(released(fd) && !strcmp(native[fd].log, "abcd|FIN|close"));

    /* With the push completed SHUT_WR goes at once. */
    fd = connected();
    assert(mux_write(fd, "ab", 2) == 2);
    finish_push(fd, 0);
    assert(!mux_sync() && !mux_shutdown(fd, SHUT_WR) && native[fd].shutdowns == 1 && !strcmp(native[fd].log, "ab|FIN"));
    assert(released(fd));

    /* EBUSY data was not accepted: the FIN waits for the accepted retry. */
    fd = connected();
    assert(mux_write(fd, "wxyz", 4) == 4);
    finish_push(fd, EBUSY);
    submissions = pushes;
    assert(!mux_shutdown(fd, SHUT_WR) && !mux_sync() && !native[fd].shutdowns);
    assert(pushes == submissions + 1 && sockets[fd].tx_count == 1);
    finish_push(fd, EBUSY);
    assert(!mux_sync() && !native[fd].shutdowns && pushes == submissions + 2);
    finish_push(fd, 0);
    assert(!mux_sync() && native[fd].shutdowns == 1 && !strcmp(native[fd].log, "wxyz|FIN"));
    assert(released(fd));

    /* Closing while the native shutdown is deferred: the close sends the FIN. */
    fd = connected();
    assert(mux_write(fd, "ab", 2) == 2);
    assert(!mux_shutdown(fd, SHUT_WR) && !mux_close(fd) && !native[fd].closes);
    finish_push(fd, 0);
    assert(!mux_sync() && !native[fd].shutdowns && native[fd].closes == 1);
    assert(!strcmp(native[fd].log, "ab|FIN|close") && !mux_sync() && !sockets[fd].used);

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
        assert(native[fd].shutdowns == 1 && released(fd));

        fd = connected();
        assert(mux_write(fd, "ab", 2) == 2);
        assert(!mux_shutdown(fd, SHUT_WR) && !native[fd].shutdowns);
        shutdown_error = ETIMEDOUT;
        finish_push(fd, 0);
        assert(!mux_sync() && native[fd].shutdowns == 1);
        shutdown_error = 0;
        reported_once(fd, first, ETIMEDOUT);
        assert(native[fd].shutdowns == 1 && released(fd));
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
    assert(!mux_sync());
    ERROR(mux_shutdown(connecting, SHUT_WR), ENOTCONN);
    assert(!native[fresh].shutdowns && !native[listening].shutdowns && !native[connecting].shutdowns);
    assert(released(fresh) && released(listening) && released(connecting));

    /* A submission in doubt never lets the FIN or the close through. */
    fd = connected();
    assert(mux_write(fd, "ab", 2) == 2);
    assert(!mux_shutdown(fd, SHUT_WR));
    finish_push(fd, EBUSY);
    push_submit_error = EIO;
    assert(!mux_sync());
    push_submit_error = 0;
    assert(sockets[fd].tx_uncertain.sgaseg_md && sockets[fd].terminal == EIO);
    ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
    /* An adapter-side failure is no end of input: recv and send keep
     * failing, and ERR stays, even after SO_ERROR reported it. */
    ERROR(mux_read(fd, buf, 1), EIO);
    assert(so_error(fd) == EIO && !so_error(fd));
    ERROR(mux_read(fd, buf, 1), EIO);
    ERROR(mux_write(fd, "x", 1), EIO);
    assert(poll_events(fd, 0) == (EPOLLERR | EPOLLHUP));
    assert(!mux_close(fd) && !mux_sync());
    assert(!native[fd].shutdowns && !native[fd].closes && sockets[fd].used && sockets[fd].tx_uncertain.sgaseg_md);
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
    assert(released(fd));

    /* Our SHUT_WR only: OUT (sends fail at once), IN only with data; no HUP. */
    fd = connected();
    assert(mux_write(fd, "abcd", 4) == MSS);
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
    assert(released(fd) && !strcmp(native[fd].log, "abcd|FIN|close"));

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
        assert(released(fd));

        /* Reset after our SHUT_WR: a send reports the error before EPIPE. */
        fd = connected();
        assert(!mux_shutdown(fd, SHUT_WR) && poll_events(fd, all) == EPOLLOUT);
        finish_pop(fd, NULL, ECONNRESET);
        assert(poll_events(fd, all) == reset);
        reported_once(fd, first, ECONNRESET);
        assert(released(fd));

        /* Reset reported by a push, with only OUT requested. */
        fd = connected();
        assert(mux_write(fd, "ab", 2) == 2);
        finish_push(fd, ECONNRESET);
        assert(poll_events(fd, EPOLLOUT) == (EPOLLERR | EPOLLHUP | EPOLLOUT));
        reported_once(fd, first, ECONNRESET);
        assert(released(fd));

        /* Refused connect. */
        fd = mux_socket(AF_INET, SOCK_STREAM, 0);
        ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EINPROGRESS);
        assert(!poll_events(fd, all));
        finish_connect(fd, ECONNREFUSED);
        assert(poll_events(fd, EPOLLOUT) == (EPOLLERR | EPOLLHUP | EPOLLOUT));
        assert(poll_events(fd, all) == reset);
        reported_once(fd, first, ECONNREFUSED);
        assert(released(fd));
    }
    assert(allocs == frees && !admitted);
}
static void close_cases(void)
{
    char buf[4];
    /* Native close ends the pending pop (EBADF), which is no socket error. The
     * record and its admission last until the poll that brings both. */
    int fd = connected();
    ERROR(mux_read(fd, buf, 1), EAGAIN);
    assert(admitted == 1 && !mux_close(fd) && sockets[fd].used && admitted == 1);
    assert(native[fd].closes == 1 && !native[fd].open && !strcmp(native[fd].log, "|FIN|close"));
    ERROR(mux_read(fd, buf, 1), EBADF);
    ERROR(mux_close(fd), EBADF);
    assert(!mux_sync() && !sockets[fd].used && !admitted);
    ERROR(mux_read(fd, buf, 1), EBADF);
    assert(!mux_sync() && native[fd].closes == 1);

    /* Closing never waits for the peer: another connection goes on meanwhile. */
    close_lasts = 1;
    fd = connected();
    int other = connected();
    ERROR(mux_read(fd, buf, 1), EAGAIN);
    ERROR(mux_read(other, buf, 1), EAGAIN);
    assert(!mux_close(fd) && native[fd].open);
    for (int i = 0; i < 5; ++i) {
        assert(!mux_sync() && sockets[fd].used && sockets[fd].closing && !sockets[fd].terminal);
        finish_pop(other, "ab", 0);
        assert(!mux_sync() && mux_read(other, buf, sizeof(buf)) == 2);
        assert(mux_write(other, "xy", 2) == 2);
        finish_push(other, 0);
        ERROR(mux_read(other, buf, 1), EAGAIN);
    }
    assert(admitted == 2 && native[fd].closes == 1);
    finish_close(fd);
    assert(!mux_sync() && !sockets[fd].used && admitted == 1);
    close_lasts = 0;
    assert(released(other) && !admitted);

    /* A pop that ended before the close with an error or data raises no
     * socket error afterwards, and its buffer is freed. */
    for (int outcome = 0; outcome < 2; ++outcome) {
        fd = connected();
        ERROR(mux_read(fd, buf, 1), EAGAIN);
        finish_pop(fd, outcome ? "zz" : NULL, outcome ? 0 : ECONNRESET);
        assert(!mux_close(fd) && sockets[fd].used && !mux_sync() && !sockets[fd].used && !admitted);
        assert(allocs == frees);
    }

    /* Unread data is freed on close. */
    fd = connected();
    ERROR(mux_read(fd, buf, 1), EAGAIN);
    finish_pop(fd, "abc", 0);
    assert(!mux_sync() && mux_read(fd, buf, 1) == 1 && sockets[fd].rx.sga_numsegs);
    int before = frees;
    assert(!mux_close(fd) && frees == before + 1 && !mux_sync() && !sockets[fd].used);

    /* Accepted TX precedes the FIN: close waits for the push and its retry. */
    fd = connected();
    assert(mux_write(fd, "abcd", 4) == 4);
    assert(!mux_close(fd) && !native[fd].closes && sockets[fd].used);
    ERROR(mux_write(fd, "x", 1), EBADF);
    finish_push(fd, EBUSY);
    assert(!mux_sync() && !native[fd].closes && sockets[fd].tx_count == 1);
    finish_push(fd, 0);
    assert(!mux_sync() && native[fd].closes == 1 && !strcmp(native[fd].log, "abcd|FIN|close"));
    assert(!mux_sync() && !sockets[fd].used && !admitted);

    /* Close during connect waits for the result, then sends a FIN. */
    for (int refused = 0; refused <= 1; ++refused) {
        struct sockaddr_in addr = {.sin_family = AF_INET};
        fd = mux_socket(AF_INET, SOCK_STREAM, 0);
        ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EINPROGRESS);
        assert(!mux_close(fd) && !native[fd].closes && sockets[fd].used);
        ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EBADF);
        assert(!mux_sync() && !native[fd].closes);
        finish_connect(fd, refused ? ECONNREFUSED : 0);
        assert(!mux_sync() && native[fd].closes == 1);
        assert(!strcmp(native[fd].log, refused ? "|close" : "|FIN|close"));
        assert(!mux_sync() && !sockets[fd].used && !admitted);
    }

    /* There is no reset: an enabled linger is refused, and the close is orderly. */
    fd = connected();
    struct linger v = {1, 0};
    socklen_t n = sizeof(v);
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EOPNOTSUPP);
    v = (struct linger){1, 5};
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EOPNOTSUPP);
    v = (struct linger){0, 3};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)));
    v = (struct linger){9, 9};
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &n) && n == sizeof(v));
    assert(!v.l_onoff && !v.l_linger && released(fd) && !strcmp(native[fd].log, "|FIN|close"));

    /* A failed native close keeps the record and its admission, unretried. */
    fd = connected();
    native[fd].close_error = EIO;
    ERROR(mux_close(fd), EIO);
    assert(sockets[fd].used && sockets[fd].closing && admitted == 1);
    assert(!mux_sync() && native[fd].closes == 1 && allocs == frees);
    ERROR(mux_read(fd, buf, 1), EBADF);
}
static void capacity_cases(void)
{
    const int slots = QLIMIT - QBASE;
    for (int i = 0; i < slots; ++i) assert(mux_socket(AF_INET, SOCK_STREAM, 0) == QBASE + i);
    int calls = socket_calls;
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    assert(socket_calls == calls);
    for (int i = 0; i < slots; ++i) assert(!mux_close(QBASE + i));
    for (int i = 0; i < slots; i += BATCH) assert(!mux_sync());
    assert(!admitted);
    for (int i = 0; i < slots; ++i) assert(!sockets[QBASE + i].used && native[QBASE + i].closes == 1);
    /* Native hands freed qds back, the last first: released records serve them
     * again, every slot. */
    for (int i = 0; i < slots; ++i) assert(mux_socket(AF_INET, SOCK_STREAM, 0) == QLIMIT - 1 - i);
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
    assert(!mux_sync() && !mux_shutdown(fd, SHUT_WR) && !strcmp(native[fd].log, "ab|FIN"));
    for (int i = 0; i < slots; ++i) assert(!mux_close(QLIMIT - 1 - i));
    for (int i = 0; i < slots; i += BATCH) assert(!mux_sync());
    assert(!admitted);

    /* An accepted child the table cannot hold is closed natively, and accept
     * reports EMFILE once. */
    int listening = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(listening == QBASE && !mux_listen(listening, 4));
    ERROR(mux_accept(listening, NULL, NULL), EAGAIN);
    assert(admitted == 2);
    forced_qd = QLIMIT + 76;
    int dropped = finish_accept(listening, 0);
    assert(dropped == QLIMIT + 76);
    assert(!mux_sync() && admitted == 1 && sockets[listening].dropped && refused_closes == 1);
    assert(native[dropped].closes == 1 && !native[dropped].open);
    assert(!strcmp(native[dropped].log, "|FIN|close") && !mux_sync() && !refused_closes);
    --free_count; /* Native would go on with that qd; the rest is about others. */
    assert(poll_events(listening, EPOLLIN) == EPOLLIN);
    ERROR(mux_accept(listening, NULL, NULL), EMFILE);
    ERROR(mux_accept(listening, NULL, NULL), EAGAIN);
    assert(!poll_events(listening, EPOLLIN));
    int child = finish_accept(listening, 0);
    assert(child == QBASE + 1 && !mux_sync() && mux_accept(listening, NULL, NULL) == child && admitted == 2);
    assert(released(child) && admitted == 1 && !strcmp(native[child].log, "|FIN|close"));

    /* A child that came just before the listener closed is closed with it. */
    ERROR(mux_accept(listening, NULL, NULL), EAGAIN);
    child = finish_accept(listening, 0);
    assert(!mux_close(listening) && native[listening].closes == 1 && !native[listening].open);
    assert(!mux_sync() && native[child].closes == 1 && !strcmp(native[child].log, "|FIN|close"));
    assert(!mux_sync() && !sockets[child].used && !sockets[listening].used && !admitted);

    /* A native qd beyond the table is still closed natively and refused. */
    forced_qd = QLIMIT;
    calls = socket_calls;
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    assert(socket_calls == calls + 1 && native[QLIMIT].closes == 1 && !native[QLIMIT].open);
    assert(!admitted && allocs == frees && !mux_sync() && !refused_closes);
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
/* Opens a socket, uses it one of three ways, closes it: released by a poll. */
static void churn(int i)
{
    char buf[4];
    int fd = i % 3 ? connected() : mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= QBASE && fd < QLIMIT && native[fd].open);
    if (i % 3 == 1) ERROR(mux_read(fd, buf, sizeof(buf)), EAGAIN); /* Close ends this pop. */
    if (i % 3 == 2) {
        assert(mux_write(fd, "ab", 2) == 2);
        finish_push(fd, 0);
        assert(!mux_sync() && !mux_shutdown(fd, SHUT_WR));
    }
    assert(released(fd) && !native[fd].open);
    assert(!strcmp(native[fd].log, i % 3 == 2 ? "ab|FIN|close" : i % 3 ? "|FIN|close" : "|close"));
    check_records();
}
static void reuse_cases(void)
{
    enum { HELD = 1000 };
    static int held[HELD];
    const int slots = QLIMIT - QBASE;
    char buf[4];
    /* More sockets than the table has places come and go one at a time while
     * 1000 stay open: every adopt succeeds, on the qd freed last. */
    for (int i = 0; i < HELD; ++i) held[i] = connected();
    for (int i = 0; i < 3 * slots; ++i) churn(i);
    assert(next_qd == QBASE + HELD + 1 && admitted == HELD);
    for (int i = 0; i < HELD; ++i) assert(!mux_close(held[i]));
    while (admitted) assert(!mux_sync());
    for (int i = 0; i < slots + 7; ++i) churn(i);
    assert(next_qd == QBASE + HELD + 1 && !admitted);

    /* A failed native close keeps the qd natively open and the record held;
     * native never hands that qd out. */
    int stuck = connected();
    native[stuck].close_error = EIO;
    ERROR(mux_close(stuck), EIO);
    assert(sockets[stuck].used && native[stuck].open);
    /* A close that lasts holds the qd and the record; others come and go. */
    close_lasts = 1;
    int fd = connected();
    ERROR(mux_read(fd, buf, sizeof(buf)), EAGAIN);
    assert(!mux_close(fd) && !mux_sync() && native[fd].open && sockets[fd].used);
    close_lasts = 0;
    struct socket_state kept;
    memcpy(&kept, &sockets[fd], sizeof(kept));
    for (int i = 0; i < 100; ++i) {
        churn(i);
        assert(!memcmp(&kept, &sockets[fd], sizeof(kept)) && sockets[stuck].used && native[stuck].open);
    }
    finish_close(fd);
    /* The qd is free natively before its result is in: the new socket on it
     * polls for that first and starts with a clean record. */
    int again = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(again == fd && !sockets[fd].closing && !sockets[fd].connected && admitted == 2);
    assert(released(again) && admitted == 1 && allocs == frees);
    check_records();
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
 * requests in one recv. Each takes two MSS-sized pushes, and this socket
 * has one MSS of credit: every push after the first needs a poll. */
static void pipeline_cases(void)
{
    poll_completes_pushes = 1;
    int fd = connected();
    for (int via = 0; via < VIAS; ++via) {
        native[fd].log[0] = 0;
        int before = polls;
        flush(fd, via, "resp-one", 8);
        flush(fd, via, "resp-two", 8);
        assert(polls == before + 3); /* one poll each time credit runs out */
        assert(!mux_sync() && !tx_open(&sockets[fd]) && allocs == frees);
        assert(!strcmp(native[fd].log, "resp-oneresp-two"));
    }
    /* A poll that does not complete the push still ends the send with EAGAIN. */
    poll_completes_pushes = 0;
    native[fd].log[0] = 0;
    assert(mux_write(fd, "abcd", 4) == MSS);
    int before = polls;
    ERROR(mux_write(fd, "efgh", 4), EAGAIN);
    assert(polls == before + 1 && sockets[fd].tx_count == 1);
    finish_push(fd, 0); /* A completion already there comes with the send's own poll. */
    assert(mux_write(fd, "efgh", 4) == MSS && polls == before + 2);
    finish_push(fd, 0);
    assert(!mux_sync() && !strcmp(native[fd].log, "abcdefgh"));
    /* A push the poll fails is the connection's error, reported once. */
    poll_completes_pushes = 1; poll_push_error = ECONNRESET;
    assert(mux_write(fd, "ijkl", 4) == MSS);
    ERROR(mux_write(fd, "mnop", 4), ECONNRESET);
    ERROR(mux_write(fd, "mnop", 4), EPIPE);
    poll_completes_pushes = poll_push_error = 0;
    assert(released(fd) && !strcmp(native[fd].log, "abcdefgh|FIN|close"));
    assert(allocs == frees);
}
static int open_pushes(int fd)
{
    int n = 0;
    for (unsigned t = first_live_token; t <= next_token; ++t)
        n += fake[t].fd == fd && fake[t].op == DEMI_OPC_PUSH && !fake[t].consumed;
    assert((size_t)n == sockets[fd].tx_count);
    return n;
}
static int buffered(size_t sndbuf)
{
    int fd = connected();
    native[fd].sndbuf = sndbuf;
    return fd;
}
/* The next `len` bytes of the stream, in iovecs that no segment lines up with,
 * empty ones between them; what lies behind them must not be sent. */
static ssize_t send_next(int fd, size_t len)
{
    static char data[8192];
    struct iovec iov[256];
    int count = 0;
    assert(len <= sizeof(data));
    for (size_t i = 0; i < len; ++i) data[i] = pattern(native[fd].taken + i);
    for (size_t at = 0, piece = 1; at < len; piece = piece % 97 + 5) {
        size_t n = piece < len - at ? piece : len - at;
        iov[count++] = (struct iovec){data + at, n};
        iov[count++] = (struct iovec){NULL, 0};
        assert(count < 255);
        at += n;
    }
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = (size_t)count};
    ssize_t rc = mux_sendmsg(fd, &msg, MSG_NOSIGNAL);
    memset(data, 0x55, sizeof(data)); /* The caller has its buffer back. */
    return rc;
}
static void long_cases(void)
{
    enum { SEGMENTS = 128, MOST = SEGMENTS * MSS };
    poll_completes_pushes = 1;
    /* A long send is taken by one call and completes in one poll. */
    int fd = buffered(MOST);
    int before = pushes, polled = polls;
    assert(send_next(fd, 299) == 299 && native[fd].taken == 299);
    assert(pushes == before + 75 && open_pushes(fd) == 75 && polls == polled);
    assert(!mux_sync() && polls == polled + 1 && poll_events(fd, EPOLLOUT) == EPOLLOUT);
    assert(!tx_open(&sockets[fd]) && allocs == frees);
    /* One call takes so much and no more; the next one polls once first. */
    polled = polls;
    assert(send_next(fd, 2 * MOST) == MOST && open_pushes(fd) == SEGMENTS && polls == polled);
    assert(send_next(fd, MOST) == MOST && open_pushes(fd) == SEGMENTS && polls == polled + 1);
    assert(!mux_sync() && allocs == frees);

    /* Full buffer: not writable, and EAGAIN after one poll. */
    poll_completes_pushes = 0;
    assert(send_next(fd, MOST) == MOST);
    assert(!poll_events(fd, EPOLLOUT));
    ERROR(send_next(fd, 1), EAGAIN);
    assert(open_pushes(fd) == SEGMENTS);
    poll_completes_pushes = 1;
    assert(poll_events(fd, EPOLLOUT) == EPOLLOUT && allocs == frees);

    /* There is room for 12 segments of these 100 bytes and for 2 bytes of the
     * 13th. Without room nothing is pushed: each send polls once and says
     * EAGAIN, until the peer makes room. */
    assert(released(fd));
    fd = buffered(50);
    poll_completes_pushes = 0;
    before = pushes;
    assert(send_next(fd, 100) == 50 && pushes == before + 13);
    polled = polls;
    for (int i = 0; i < 5; ++i) {
        ERROR(send_next(fd, 100), EAGAIN);
        ERROR(send_next(fd, 1), EAGAIN);
    }
    assert(pushes == before + 13 && polls == polled + 10 && open_pushes(fd) == 13);
    poll_completes_pushes = 1;
    assert(poll_events(fd, EPOLLOUT) == EPOLLOUT);
    assert(send_next(fd, 100) == 50 && !mux_sync() && allocs == frees);
    assert(released(fd) && !strcmp(native[fd].log, "|FIN|close"));

    /* With room for one segment a send takes one. */
    fd = connected();
    assert(mux_write(fd, "abcdefghij", 10) == MSS && open_pushes(fd) == 1);
    assert(!mux_close(fd) && !mux_sync() && !strcmp(native[fd].log, "abcd|FIN|close") && !mux_sync());

    /* One room query per socket, one call of each other kind per send. */
    fd = buffered(4096);
    int rooms = room_calls;
    int calls[] = {allocs, frees, pushes, polls, mss_calls};
    for (int i = 0; i < 10; ++i) assert(send_next(fd, 1 + i % MSS) == 1 + i % MSS && !mux_sync());
    int now[] = {allocs, frees, pushes, polls, mss_calls};
    assert(room_calls == rooms + 1);
    for (int i = 0; i < 5; ++i) assert(now[i] - calls[i] == 10);
    assert(released(fd));

    /* One socket takes all 704 extras. Fresh sockets still get one push each
     * until all 960 slots are occupied. */
    int fds[257];
    for (int i = 0; i <= 256; ++i) fds[i] = buffered(4096);
    poll_completes_pushes = 0;
    assert(send_next(fds[0], 4096) == (1 + 704) * MSS);
    ERROR(send_next(fds[0], MSS), EAGAIN);
    polled = polls;
    for (int i = 1; i < 256; ++i) assert(send_next(fds[i], MOST) == MSS && polls == polled);
    assert(allocs == frees + 960);
    ERROR(send_next(fds[256], MSS), EAGAIN);
    /* A completion on another socket wakes an already registered writer. */
    int ep = mux_epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.fd = fds[1]};
    assert(ep >= 0 && !mux_epoll_ctl(ep, EPOLL_CTL_ADD, fds[1], &ev));
    assert(!mux_epoll_wait(ep, &ev, 1, 0));
    complete(push_token(fds[0], 0), 0);
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 1 && ev.events == EPOLLOUT && ev.data.fd == fds[1]);
    assert(send_next(fds[1], MOST) == MSS && open_pushes(fds[1]) == 2);
    assert(!mux_close(ep));
    poll_completes_pushes = 1;
    for (int n = allocs - frees; n > 0; n -= BATCH) assert(!mux_sync());
    assert(allocs == frees);
    for (int i = 20; i <= 256; ++i) assert(!mux_close(fds[i]));
    assert(!mux_sync());
    /* Completing one socket leaves the other sockets' pushes outstanding. */
    polled = polls;
    for (int i = 0; i < 20; ++i) assert(send_next(fds[i], 7 * MSS - 1) == 7 * MSS - 1 && open_pushes(fds[i]) == 7);
    assert(polls == polled && allocs == frees + 140);
    for (int i = 0; i < 7; ++i) complete(push_token(fds[3], i), 0);
    poll_completes_pushes = 0;
    assert(!mux_sync() && !tx_open(&sockets[fds[3]]) && allocs == frees + 133);
    for (int i = 0; i < 20; ++i) assert(i == 3 || open_pushes(fds[i]) == 7);
    poll_completes_pushes = 1;
    polled = polls;
    assert(send_next(fds[3], 14 * MSS) == 14 * MSS && polls == polled && open_pushes(fds[3]) == 14);
    fd = buffered(4096); /* Its connect polled: all of those are done. */
    assert(allocs == frees && send_next(fd, 100) == 100 && send_next(fds[0], 103 * MSS) == 103 * MSS);
    polled = polls;
    assert(allocs == frees + 128 && send_next(fds[1], 3 * MSS) == 3 * MSS && polls == polled && allocs == frees + 131);
    assert(!mux_close(fd));
    for (int i = 0; i < 20; ++i) assert(!mux_close(fds[i]));
    assert(!mux_sync() && !mux_sync() && !admitted && allocs == frees);

    /* The poll before a long send finds this connection reset: no push. */
    fd = buffered(100);
    int other = buffered(4096);
    char byte;
    ERROR(mux_read(fd, &byte, 1), EAGAIN);
    assert(send_next(other, MOST) == MOST && send_next(fd, 100) == 100);
    before = pushes;
    polled = polls;
    poll_resets = fd;
    ERROR(send_next(fd, 100), ECONNRESET);
    assert(pushes == before && polls == polled + 1 && send_next(other, 100) == 100 && !mux_close(fd) && !mux_close(other));
    assert(!mux_sync() && !mux_sync() && !admitted && allocs == frees);

    /* No buffer for the fourth segment: three are taken, nothing is lost. */
    fd = buffered(4096);
    alloc_fails = 4;
    assert(send_next(fd, 100) == 3 * MSS && !alloc_fails);
    assert(send_next(fd, 100) == 100 && !mux_sync() && allocs == frees);

    /* One completion restores one segment of credit while the rest wait. */
    assert(released(fd));
    fd = buffered(100);
    poll_completes_pushes = 0;
    assert(send_next(fd, 100) == 100);
    ERROR(send_next(fd, 1), EAGAIN);
    complete(push_token(fd, 0), 0);
    assert(poll_events(fd, EPOLLOUT) == EPOLLOUT && open_pushes(fd) == 24);
    assert(send_next(fd, 100) == MSS);
    /* The peer acknowledges in steps, and not always the oldest first. */
    for (int left = 25; left > 5; left -= 5) {
        for (int i = 0; i < 5; ++i) complete(push_token(fd, left % 2 ? i : left - 1 - i), 0);
        assert(!mux_sync() && open_pushes(fd) == left - 5 && sockets[fd].tx_room + (left - 5) * MSS == 100);
    }
    poll_completes_pushes = 1;
    assert(poll_events(fd, EPOLLOUT) == EPOLLOUT && !open_pushes(fd));

    /* The FIN and the close wait for every push. */
    poll_completes_pushes = 0;
    assert(send_next(fd, 100) == 100 && !mux_shutdown(fd, SHUT_WR) && !native[fd].shutdowns);
    complete(push_token(fd, 0), 0);
    assert(!mux_sync() && !native[fd].shutdowns && open_pushes(fd) == 24);
    assert(!mux_close(fd) && !native[fd].closes);
    complete(push_token(fd, 0), 0);
    assert(!mux_sync() && !native[fd].closes && open_pushes(fd) == 23);
    poll_completes_pushes = 1;
    assert(!mux_sync() && !strcmp(native[fd].log, "|FIN|close") && !mux_sync() && !sockets[fd].used);
    fd = buffered(4096);
    assert(send_next(fd, 100) == 100 && !mux_shutdown(fd, SHUT_WR) && !native[fd].shutdowns);
    assert(!mux_sync() && native[fd].shutdowns == 1 && released(fd) && !admitted);

    /* A reset with pushes open: reported once, every buffer back, close at once. */
    for (int first = 0; first < 3; ++first) {
        fd = buffered(4096);
        assert(send_next(fd, 100) == 100);
        poll_push_error = ECONNRESET;
        assert(!mux_sync() && !open_pushes(fd) && allocs == frees);
        poll_push_error = 0;
        reported_once(fd, first, ECONNRESET);
        assert(released(fd));
        /* The same with the socket closed first. */
        fd = buffered(4096);
        assert(send_next(fd, 100) == 100 && !mux_close(fd) && sockets[fd].used);
        poll_push_error = first ? ECONNRESET : 0;
        assert(!mux_sync() && !mux_sync() && !sockets[fd].used && allocs == frees);
        poll_push_error = 0;
    }
    assert(!admitted);

    /* The third push fails at submission, in doubt: two are reported, then
     * the error; its buffer is never freed and the FIN never sent. */
    fd = buffered(4096);
    push_fails = 3;
    assert(send_next(fd, 100) == 2 * MSS);
    ERROR(send_next(fd, 100), EIO);
    assert(!mux_sync() && !mux_close(fd) && !mux_sync() && !native[fd].closes && sockets[fd].used);
    assert(allocs == frees + 1 && !open_pushes(fd));

    /* A push refused although native had room, the first or a later one, would
     * be a hole in the stream. */
    fflush(stdout);
    for (int i = 0; i < 2; ++i) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            fd = buffered(i ? 10 : 3);
            lie_about_room = 100;
            (void)!freopen("/dev/null", "w", stderr);
            assert(send_next(fd, 6) == 6 && (!i || send_next(fd, 6) == 6));
            mux_sync();
            _exit(0);
        }
        int status;
        assert(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    }
}
/* Sends of any length against a peer that reads when it likes: the double
 * checks every byte, and the adapter must neither lose nor hold one. */
static void random_cases(void)
{
    enum { CONNECTIONS = 24 };
    int fds[CONNECTIONS];
    size_t offered[CONNECTIONS] = {0}, partial[CONNECTIONS] = {0};
    unsigned x = 12345;
    poll_completes_pushes = 0;
    for (int i = 0; i < CONNECTIONS; ++i) fds[i] = buffered(MSS + 211u * (unsigned)i);
    for (int step = 0; step < 12000; ++step) {
        x = x * 1103515245u + 12345u;
        int i = (int)((x >> 8) % CONNECTIONS), fd = fds[i];
        unsigned what = (x >> 16) % 16;
        size_t room = native[fd].sndbuf - native[fd].held, len = 1 + (x >> 20) % (what & 1 ? 12 : 900);
        if (what < 8) {
            /* Each live SGA is a push here. With 24 sockets, only extras can run out. */
            int extras = allocs - frees;
            for (int j = 0; j < CONNECTIONS; ++j) extras -= !!native[fds[j]].held;
#ifdef NETSTACKBENCH_FIXED
            int extra_limit = (int)tx_extra_limit;
#else
            int extra_limit = TX_EXTRA_LIMIT;
#endif
            assert(extras >= 0 && extras <= extra_limit);
            size_t slots = (size_t)(extra_limit - extras) + !native[fd].held;
            if (room > slots * MSS) room = slots * MSS;
            ssize_t rc = send_next(fd, len);
            if (rc < 0) assert(errno == EAGAIN && !room);
            else {
                assert(rc > 0 && (size_t)rc == (len < room ? len : room));
                offered[i] += (size_t)rc;
            }
        } else if (what < 12) {
            /* A partial ACK leaves the whole push charged until its last byte. */
            size_t unread = native[fd].held - partial[i];
            if (!unread) continue;
            partial[i] += 1 + (x >> 20) % unread;
            int ready = 0;
            for (unsigned t = first_live_token; t <= next_token; ++t) {
                if (fake[t].fd != fd || fake[t].op != DEMI_OPC_PUSH || fake[t].consumed) continue;
                if (fake[t].len > partial[i]) break;
                partial[i] -= fake[t].len;
                complete(t, 0);
                ++ready;
            }
            for (; ready > 0; ready -= BATCH) assert(!mux_sync());
        } else {
            assert(!mux_sync());
            for (int j = 0; j < CONNECTIONS; ++j) {
                int other = fds[j];
                assert(offered[j] == native[other].taken && tx_open(&sockets[other]) == !!native[other].held);
                if (offered[j]) assert(sockets[other].tx_room + native[other].held == native[other].sndbuf);
            }
        }
    }
    poll_completes_pushes = 1;
    for (int n = allocs - frees; n > 0; n -= BATCH) assert(!mux_sync());
    for (int i = 0; i < CONNECTIONS; ++i) {
        assert(offered[i] == native[fds[i]].taken && offered[i] > 100 && !open_pushes(fds[i]));
        assert(!mux_close(fds[i]));
    }
    assert(!mux_sync() && !admitted && allocs == frees);
}
#ifdef NETSTACKBENCH_FIXED
static void tx_limit_refused(const char *val)
{
    int p[2];
    assert(pipe(p) == 0);
    fflush(NULL);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(p[0]);
        assert(dup2(p[1], STDERR_FILENO) >= 0);
        close(p[1]);
        atomic_store(&phase, 0);
        assert(!setenv("LIBOS", "catnip", 1));
        assert(!setenv("CONFIG_PATH", "/unused", 1));
        assert(!setenv("SB_SET_TX_LIMIT", val, 1));
        struct mux_initializer init = {.program = "demi"};
        mux_init(&init);
        _exit(0);
    }
    close(p[1]);
    char buf[1024];
    size_t n = 0;
    for (ssize_t r; n + 1 < sizeof(buf) && (r = read(p[0], buf + n, sizeof(buf) - 1 - n)) > 0; )
        n += (size_t)r;
    buf[n] = '\0';
    close(p[0]);
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 1);
    assert(strstr(buf, "SB_SET_TX_LIMIT") != NULL);
    if (*val) assert(strstr(buf, val) != NULL);
    else assert(strstr(buf, "SB_SET_TX_LIMIT=:") != NULL);
}
static void tx_limit_parsed(const char *val, unsigned want)
{
    int p[2];
    assert(pipe(p) == 0);
    fflush(NULL);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(p[0]);
        assert(dup2(p[1], STDERR_FILENO) >= 0);
        close(p[1]);
        atomic_store(&phase, 0);
        init_error = ENOMEM;
        assert(!setenv("LIBOS", "catnip", 1));
        assert(!setenv("CONFIG_PATH", "/unused", 1));
        assert(val ? !setenv("SB_SET_TX_LIMIT", val, 1) : !unsetenv("SB_SET_TX_LIMIT"));
        struct mux_initializer init = {.program = "demi"};
        assert(mux_init(&init) == -1 && errno == ENOMEM);
        assert(tx_limit == want && tx_extra_limit == want - 256);
        _exit(0);
    }
    close(p[1]);
    char buf[256];
    size_t n = 0;
    for (ssize_t r; n + 1 < sizeof(buf) && (r = read(p[0], buf + n, sizeof(buf) - 1 - n)) > 0; )
        n += (size_t)r;
    buf[n] = '\0';
    close(p[0]);
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(strstr(buf, "sb: setting ") == NULL);
}
static void tx_limit_cases(void)
{
    const char *bad[] = {"479", "961", "", "abc", "480x"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) tx_limit_refused(bad[i]);
    tx_limit_parsed(NULL, TX_LIMIT);
    tx_limit_parsed("480", 480);
    tx_limit_parsed("960", 960);

    /* At tx_limit 480, 256 reserved slots stay intact and 224 extras are shared. */
    tx_limit = 480;
    tx_extra_limit = tx_limit - 256;
    int fds[257];
    for (int i = 0; i <= 256; ++i) fds[i] = buffered(4096);
    poll_completes_pushes = 0;
    assert(send_next(fds[0], 4096) == (1 + 224) * MSS);
    ERROR(send_next(fds[0], MSS), EAGAIN);
    int polled = polls;
    for (int i = 1; i < 256; ++i) assert(send_next(fds[i], 4096) == MSS && polls == polled);
    assert(allocs == frees + 480);
    ERROR(send_next(fds[256], MSS), EAGAIN);
    poll_completes_pushes = 1;
    for (int n = allocs - frees; n > 0; n -= BATCH) assert(!mux_sync());
    assert(allocs == frees);
    for (int i = 0; i <= 256; ++i) assert(!mux_close(fds[i]));
    for (int tries = 0; admitted && tries < 10; ++tries) assert(!mux_sync());
    assert(!admitted && allocs == frees);

    random_cases();
    tx_limit = TX_LIMIT;
    tx_extra_limit = TX_EXTRA_LIMIT;
}
#endif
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
    else if (!strcmp(name, "long")) long_cases();
    else if (!strcmp(name, "random")) random_cases();
#ifdef NETSTACKBENCH_FIXED
    else if (!strcmp(name, "tx_limit")) tx_limit_cases();
#endif
    else return 2;
    printf("SIMULATED: %s cases passed\n", name);
    return 0;
}
