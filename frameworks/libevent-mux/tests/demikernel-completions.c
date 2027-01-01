/* SIMULATED native completions, real libevent eventop/callback bookkeeping.
 * No EAL, NIC, native socket, or native completion executes in this test. */
#define clock_gettime fake_clock_gettime
#define demi_async_close fake_async_close
#define demi_init fake_init
#define demi_socket fake_socket
#define demi_bind fake_bind
#define demi_listen fake_listen
#define demi_accept fake_accept
#define demi_pop fake_pop
#define demi_push fake_push
#define demi_wait_next_n fake_wait_next_n
#define demi_sgaalloc fake_alloc
#define demi_sgafree fake_free
#define demi_getsockname fake_sockname
#define demi_getpeername fake_peername
#define demi_tcp_mss fake_mss
#define demi_tcp_send_room fake_room
#include "../src/demikernel.c"
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#undef clock_gettime

static bool fast_clock;
static uint64_t ticks;
int fake_clock_gettime(clockid_t clock, struct timespec *ts)
{
    if (!fast_clock) return syscall(SYS_clock_gettime, clock, ts);
    assert(clock == CLOCK_MONOTONIC);
    *ts = (struct timespec){.tv_sec = ++ticks};
    return 0;
}

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)
struct fake_op {
    bool live, ready;
    unsigned collected;
    demi_qresult_t result;
    void *tx_buffer;
};
static struct fake_op ops[16384];
static unsigned issued, pushed, popped, accepted_calls, freed, allocated, polled;
static int next_qd = QD_FIRST, accept_error, push_error;
static bool native_allowed, auto_busy;
static size_t send_room = SIZE_MAX; /* Of the send buffer; no push may go beyond it. */
static int close_error[QD_END], free_error;
static bool begun[QD_END];
static unsigned closes[QD_END];
/* Native demi_async_close releases the address, ends the socket's pending
 * operations with EBADF and frees its qd, the last of which is handed out
 * again first. The peer has always ended its side already, unless close_lasts:
 * then finish_close ends it. Only demi_wait_next_n runs the stack. */
static unsigned short bound_port[QD_END];
static int native_poll_error, bind_calls;
static int free_qds[QD_COUNT];
static unsigned free_count, reused;
static bool close_lasts;
static demi_qtoken_t close_tokens[QD_END];
static void complete(demi_qtoken_t token, int error);
static int issue(demi_qtoken_t *token, int fd, demi_opcode_t opcode);
static void finish_close(int fd)
{
    complete(close_tokens[fd], 0);
    free_qds[free_count++] = fd;
}
int fake_async_close(demi_qtoken_t *token, int fd)
{
    assert(native_allowed && !worker());
    assert(fd >= QD_FIRST && fd < QD_END && !closes[fd]);
    assert(!sockets[fd].tx_open);
    ++closes[fd];
    begun[fd] = true;
    if (close_error[fd]) return close_error[fd];
    bound_port[fd] = 0;
    for (unsigned i = 1; i <= issued; ++i)
        if (ops[i].live && !ops[i].ready && ops[i].result.qr_qd == fd) complete(i, EBADF);
    issue(token, fd, DEMI_OPC_CLOSE);
    close_tokens[fd] = *token;
    if (!close_lasts) finish_close(fd);
    return 0;
}
static int fake_qd(void)
{
    if (!free_count) return next_qd++;
    int fd = free_qds[--free_count];
    closes[fd] = 0; begun[fd] = false; close_error[fd] = 0; bound_port[fd] = 0;
    ++reused;
    return fd;
}
static void native_check(void) { assert(native_allowed && !worker()); }
int __wrap_stack_worker_active(void) { return registered; }
unsigned __wrap_stack_worker_capabilities(void) { return 0; }
int fake_init(const struct demi_args *args)
{ (void)args; assert(0); return ENOSYS; }
int fake_socket(int *fd, int domain, int type, int protocol)
{
    native_check();
    assert(domain == AF_INET && type == SOCK_STREAM && (!protocol || protocol == IPPROTO_TCP));
    *fd = fake_qd(); return 0;
}
int fake_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    native_check(); assert(fd >= QD_FIRST && len == sizeof(struct sockaddr_in));
    ++bind_calls;
    unsigned short port = ((const struct sockaddr_in *)addr)->sin_port;
    for (int i = QD_FIRST; port && i < QD_END; ++i)
        if (bound_port[i] == port) return EADDRINUSE;
    bound_port[fd] = port;
    return 0;
}
int fake_listen(int fd, int backlog)
{ native_check(); assert(fd >= QD_FIRST && backlog > 0); return 0; }
static int issue(demi_qtoken_t *token, int fd, demi_opcode_t opcode)
{
    native_check();
    assert(++issued < sizeof(ops) / sizeof(ops[0]));
    *token = issued;
    ops[issued] = (struct fake_op){.live = true,
        .result = {.qr_opcode = opcode, .qr_qd = fd, .qr_qt = issued}};
    return 0;
}
int fake_accept(demi_qtoken_t *token, int fd)
{ ++accepted_calls; return accept_error ? accept_error : issue(token, fd, DEMI_OPC_ACCEPT); }
int fake_pop(demi_qtoken_t *token, int fd)
{ ++popped; return issue(token, fd, DEMI_OPC_POP); }
int fake_push(demi_qtoken_t *token, int fd, const demi_sgarray_t *sga)
{
    assert(sga->sga_numsegs == 1 && sga->segments[0].data_len_bytes <= 7);
    assert(sga->segments[0].data_len_bytes <= send_room);
    assert(!begun[fd]);
    ++pushed;
    if (push_error) return push_error;
    int rc = issue(token, fd, DEMI_OPC_PUSH);
    if (!rc) {
        ops[*token].tx_buffer = sga->segments[0].sgaseg_md;
        if (auto_busy) {
            ops[*token].ready = true;
            ops[*token].result.qr_opcode = DEMI_OPC_FAILED;
            ops[*token].result.qr_ret = EBUSY;
        }
    }
    return rc;
}
/* Runs the stack once and hands over every result once, by its token, in the
 * order of the submissions. */
int fake_wait_next_n(demi_qresult_t *qr, int most, int *count, const struct timespec *timeout)
{
    native_check(); ++polled;
    assert(most > 0 && timeout && !timeout->tv_sec && !timeout->tv_nsec);
    *count = 0;
    static unsigned first = 1; /* All before it are collected. */
    while (first <= issued && !ops[first].live) ++first;
    for (unsigned i = first; i <= issued && *count < most; ++i)
        if (ops[i].live && ops[i].ready) {
            /* As native places them: 448 bytes apart, not the 444 of types.h. */
            *(demi_qresult_t *)((char *)qr + 448 * (*count)++) = ops[i].result;
            ops[i].live = false;
            assert(++ops[i].collected == 1);
        }
    return native_poll_error ? native_poll_error : *count ? 0 : ETIMEDOUT;
}
demi_sgarray_t fake_alloc(size_t len)
{
    native_check(); ++allocated;
    void *p = malloc(len ? len : 1);
    assert(p);
    return (demi_sgarray_t){.sga_numsegs = 1, .segments = {{p, p, (uint32_t)len}}};
}
int fake_free(demi_sgarray_t *sga)
{
    native_check(); assert(sga->sga_numsegs && sga->sga_numsegs <= DEMI_SGARRAY_MAXSIZE);
    for (unsigned i = 1; i <= issued; ++i)
        assert(!ops[i].live || ops[i].tx_buffer != sga->segments[0].sgaseg_md);
    if (free_error) return free_error;
    ++freed;
    for (uint32_t i = 0; i < sga->sga_numsegs; ++i) free(sga->segments[i].sgaseg_md);
    return 0;
}
int fake_sockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    native_check(); assert(fd >= QD_FIRST && *len == sizeof(struct sockaddr_in)); /* Native errs with more. */
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(8080)};
    memcpy(addr, &a, *len < sizeof(a) ? *len : sizeof(a));
    *len = sizeof(a); return 0;
}
int fake_peername(int fd, struct sockaddr *addr, socklen_t *len)
{ return fake_sockname(fd, addr, len); }
int fake_mss(int fd, size_t *mss)
{ native_check(); assert(fd >= QD_FIRST); *mss = 7; return 0; }
int fake_room(int fd, size_t *room)
{ native_check(); assert(fd >= QD_FIRST); *room = send_room; return 0; }
/* The next poll brings the token's result: this error, or success. */
static void complete(demi_qtoken_t token, int error)
{
    assert(ops[token].live && !ops[token].ready);
    ops[token].ready = true;
    if (error) { ops[token].result.qr_opcode = DEMI_OPC_FAILED; ops[token].result.qr_ret = error; }
}
/* A pop's result: frames of these lengths with the bytes of `data`, 0 for the FIN. */
static void receive_frames(int fd, const char *data, int count, const size_t *lengths)
{
    struct socket_state *s = lookup(fd);
    assert(s && s->rx_pending);
    demi_sgarray_t sga = {.sga_numsegs = (uint32_t)count};
    ++allocated;
    for (int i = 0; i < count; data += lengths[i++]) {
        void *p = malloc(lengths[i] ? lengths[i] : 1);
        assert(p);
        memcpy(p, data, lengths[i]);
        sga.segments[i] = (demi_sgaseg_t){p, p, (uint32_t)lengths[i]};
    }
    ops[s->rx_token].result.qr_value.sga = sga;
    complete(s->rx_token, 0);
}
static void receive(int fd, const char *data)
{
    const size_t length = strlen(data);
    receive_frames(fd, data, 1, &length);
}
static void progress(void) { assert(!poll_native()); }
/* What a round of the event loop does before its callbacks. */
static int settle(void)
{
    int rc = poll_native();
    return rc ? fail(rc) : drain_retired();
}
static void completion_drain_checks(void)
{
    char buf[8];
    int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    struct socket_state *s = &sockets[fd];
    s->kind = CONNECTION;
    ERROR(lem_read(fd, buf, 1), EAGAIN);
    assert(lem_write(fd, "x", 1) == 1);
    demi_qtoken_t rx = s->rx_token, tx = s->tx[0].token;
    complete(tx, ECONNRESET);
    unsigned before = freed, submissions = issued;
    progress(); /* RX still pending, TX failed. */
    assert(s->error == ECONNRESET && s->rx_pending && ops[tx].collected == 1 && !ops[rx].collected);
    assert(freed == before + 1);
    int error; socklen_t len = sizeof(error);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == ECONNRESET);
    receive(fd, "tail");
    progress();
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    assert(ops[rx].collected == 1 && s->rx.sga_numsegs);
    assert(lem_recvfrom(fd, buf, 2, MSG_PEEK, NULL, NULL) == 2 && !memcmp(buf, "ta", 2));
    assert(lem_read(fd, buf, 2) == 2 && !memcmp(buf, "ta", 2));
    assert(lem_read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "il", 2));
    ERROR(lem_read(fd, buf, 1), ECONNRESET);
    ERROR(lem_write(fd, "x", 1), ECONNRESET);
    assert(!arm_read(fd, s) && issued == submissions && freed == before + 2);

    /* Actual EBUSY completion must be freed, not retried, after RX terminal. */
    for (int later = 0; later < 2; ++later) {
        fd = lem_socket(AF_INET, SOCK_STREAM, 0);
        s = &sockets[fd]; s->kind = CONNECTION;
        ERROR(lem_read(fd, buf, 1), EAGAIN);
        assert(lem_write(fd, "x", 1) == 1);
        rx = s->rx_token; tx = s->tx[0].token;
        complete(rx, ECONNRESET);
        if (!later) complete(tx, EBUSY);
        before = freed; submissions = issued;
        progress();
        if (later) {
            assert(s->tx[0].pending && freed == before);
            complete(tx, EBUSY);
            progress();
        }
        assert(!s->tx_held && !s->tx_open && freed == before + 1);
        assert(ops[rx].collected == 1 && ops[tx].collected == 1);
        progress();
        ERROR(lem_write(fd, "x", 1), ECONNRESET);
        ERROR(lem_read(fd, buf, 1), ECONNRESET);
        assert(!arm_read(fd, s) && issued == submissions && freed == before + 1);
    }

    /* A result that no token of its socket waits for, or of another kind than
     * its token, ends the process: native and the adapter disagree. */
    fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    sockets[fd].kind = CONNECTION;
    ERROR(lem_read(fd, buf, 1), EAGAIN);
    rx = sockets[fd].rx_token;
    for (int kind = 0; kind < 3; ++kind) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            (void)!freopen("/dev/null", "w", stderr);
            receive(fd, "bad");
            if (kind == 0) ++ops[rx].result.qr_qd;
            if (kind == 1) ++ops[rx].result.qr_qt;
            if (kind == 2) ops[rx].result.qr_opcode = DEMI_OPC_PUSH;
            (void)poll_native();
            _exit(0);
        }
        int status;
        assert(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    }
    /* An array without a segment is the connection's error. */
    receive_frames(fd, "", 0, NULL);
    --allocated;
    ERROR(lem_read(fd, buf, 1), EPROTO);
    assert(freed == allocated);
}
/* What one pop brings is one stream, whatever its frames; the FIN is an empty
 * frame, alone or behind the last data. */
static void frame_checks(void)
{
    int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    struct socket_state *s = &sockets[fd];
    s->kind = CONNECTION;
    char out[64];
    const size_t lengths[] = {1, 7, 2, 20, 3}, last[] = {4, 5, 0};
    const char text[] = "0123456789abcdefghijklmnopqrstuvw";
    for (size_t step = 1; step <= 34; ++step) {
        ERROR(lem_read(fd, out, 1), EAGAIN);
        receive_frames(fd, text, 5, lengths);
        unsigned before = freed;
        for (size_t at = 0; at < 33; ) {
            size_t n = 33 - at < step ? 33 - at : step;
            memset(out, 0, sizeof(out));
            assert(lem_recvfrom(fd, out, step, MSG_PEEK, NULL, NULL) == (ssize_t)n && !memcmp(out, text + at, n));
            memset(out, 0, sizeof(out));
            assert(freed == before && lem_read(fd, out, step) == (ssize_t)n && !memcmp(out, text + at, n));
            at += n;
        }
        assert(freed == before + 1 && !s->rx.sga_numsegs);
    }
    ERROR(lem_read(fd, out, 1), EAGAIN);
    receive_frames(fd, text, 3, last);
    assert(lem_read(fd, out, 6) == 6 && s->eof && lem_read(fd, out, 64) == 3 && !memcmp(out, text + 6, 3));
    assert(freed == allocated && lem_read(fd, out, 1) == 0 && lem_read(fd, out, 1) == 0 && !s->rx_pending);
    /* Names: the full size is reported, and no more than fits is written. */
    struct { struct sockaddr_in name; char behind[4]; } small;
    memset(&small, 0x55, sizeof(small));
    socklen_t len = 4;
    assert(!lem_getpeername(fd, (void *)&small, &len) && len == sizeof(small.name));
    assert(small.name.sin_port == htons(8080) && small.name.sin_addr.s_addr == 0x55555555);
    struct sockaddr_storage large;
    memset(&large, 0x55, sizeof(large));
    len = sizeof(large);
    assert(!lem_getpeername(fd, (void *)&large, &len) && len == sizeof(struct sockaddr_in));
    assert(large.ss_family == AF_INET && ((char *)&large)[sizeof(struct sockaddr_in)] == 0x55);
}
/* Only what the send buffer has room for is pushed. Without room a write
 * runs the stack once and says EAGAIN, holding nothing. */
static void room_checks(void)
{
    int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    struct socket_state *s = &sockets[fd];
    s->kind = CONNECTION;
    const size_t rooms[] = {0, 3, 7, 100, 0}, taken[] = {0, 3, 7, 7, 0};
    for (int i = 0; i < 5; ++i) {
        send_room = rooms[i];
        unsigned pushes = pushed, polls = polled, buffers = allocated;
        if (!send_room) {
            ERROR(lem_write(fd, "abcdefghij", 10), EAGAIN);
            assert(pushed == pushes && polled == polls + 1 && allocated == buffers && !s->tx_held);
            continue;
        }
        assert(lem_write(fd, "abcdefghij", 10) == (ssize_t)taken[i]);
        assert(pushed == pushes + 1 && polled == polls);
        complete(s->tx[0].token, 0);
        progress();
        assert(!s->tx_held);
    }
    send_room = SIZE_MAX;
    assert(freed == allocated);
}
static unsigned callbacks;
static struct event *delete_peer;
static void callback(evutil_socket_t fd, short events, void *arg)
{
    (void)fd;
    assert(events & EV_READ);
    ++callbacks;
    if (delete_peer) { event_free(delete_peer); delete_peer = NULL; }
    if (arg) event_del(arg);
}
static void admission_checks(void)
{
    char buf[8];
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    sockets[fd].kind = CONNECTION;
    ERROR(lem_read(fd, buf, 1), EAGAIN);
    receive(fd, "full");
    struct event_base *base = event_base_new();
    assert(base);
    struct event *listen_event = event_new(base, listener, EV_READ, callback, NULL);
    struct event *read_event = event_new(base, fd, EV_READ, callback, NULL);
    assert(listen_event && read_event);
    assert(!event_add(listen_event, NULL) && !event_add(read_event, NULL));
    unsigned saved = admitted, calls = accepted_calls, count = callbacks;
    admitted = QD_COUNT - reserved; /* Deterministic bounded-admission fixture. */
    ERROR(lem_accept(listener, NULL, NULL), EMFILE);
    assert(!event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE));
    assert(callbacks == count + 1 && accepted_calls == calls);
    assert(!sockets[listener].error && !sockets[listener].rx_pending);
    assert(lem_read(fd, buf, sizeof(buf)) == 4 && !memcmp(buf, "full", 4));
    admitted = saved;
    /* Native submission errors still become terminal readiness, not capacity. */
    accept_error = ENOMEM;
    assert(!event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE));
    assert(callbacks == count + 2 && accepted_calls == calls + 1);
    ERROR(lem_accept(listener, NULL, NULL), ENOMEM);
    assert(sockets[listener].pending_error == ENOMEM);
    accept_error = 0;
    event_free(listen_event); event_free(read_event); event_base_free(base);
}
static void nodelay(int fd)
{
    int value = 0; socklen_t len = sizeof(value);
    assert(!lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len));
    assert(value == 1 && len == sizeof(value));
    for (int v = -1; v <= 1; ++v) {
        if (v) assert(!lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, sizeof(v)));
        else ERROR(lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, sizeof(v)), EOPNOTSUPP);
    }
    ERROR(lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, NULL, sizeof(value)), EFAULT);
    ERROR(lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, 1), EINVAL);
    ERROR(lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, NULL), EFAULT);
    ERROR(lem_setsockopt(fd, IPPROTO_UDP, TCP_NODELAY, &value, sizeof(value)), ENOPROTOOPT);
    ERROR(lem_getsockopt(fd, IPPROTO_UDP, TCP_NODELAY, &value, &len), ENOPROTOOPT);
    ERROR(lem_setsockopt(499, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)), EBADF);
    value = 0; len = sizeof(value);
    assert(!lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) && value == 1);
}
static void *foreign(void *arg)
{
    int fd = *(int *)arg;
    ERROR(lem_socket(AF_INET, SOCK_STREAM, 0), EPERM);
    ERROR(lem_write(fd, "x", 1), EPERM);
    ERROR(lem_read(fd, arg, 1), EPERM);
    ERROR(lem_close(fd), EPERM);
    int one = 1;
    ERROR(lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)), EPERM);
    ERROR(free_sga(&sockets[fd].rx), EPERM);
    assert(stack_exec_backend_thread_fini() == -EPERM);
    assert(stack_exec_demikernel_global_fini() == -EPERM);
    return NULL;
}
static void original_close_checks(void);
static void lifecycle_checks(void);
static void quarantine_checks(void);
static void release_checks(void);
static void round_checks(void);
int main(int argc, char **argv)
{
    /* Test-only injection of owner state, not a call to native initialization. */
    init_owner = pthread_self();
    RTE_PER_LCORE(_lcore_id) = rte_get_main_lcore();
    atomic_store(&lifecycle, 2);
    registered = true; native_allowed = true;
    if (argc == 2) {
        fast_clock = true;
        if (!strcmp(argv[1], "--original-close")) original_close_checks();
        else if (!strcmp(argv[1], "--lifecycle")) lifecycle_checks();
        else if (!strcmp(argv[1], "--release")) release_checks();
        else if (!strcmp(argv[1], "--rounds")) round_checks();
        else { assert(!strcmp(argv[1], "--quarantine")); quarantine_checks(); }
        return 0;
    }
    int l = lem_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert(l == QD_FIRST);
    struct sockaddr_in a = {.sin_family = AF_INET};
    assert(!lem_bind(l, (struct sockaddr *)&a, sizeof(a)) && !lem_listen(l, 8));
    ERROR(lem_accept(l, (struct sockaddr *)&a, NULL), EFAULT);
    ERROR(lem_accept(l, NULL, NULL), EAGAIN);
    assert(reserved == 1 && accepted_calls == 1);
    demi_qtoken_t accept_token = sockets[l].rx_token;
    for (int i = 0; i < 4; ++i) ERROR(lem_accept(l, NULL, NULL), EAGAIN);
    assert(accepted_calls == 1 && sockets[l].rx_token == accept_token && ops[accept_token].live);
    int fd = next_qd++;
    ops[accept_token].result.qr_value.ares.qd = fd;
    complete(accept_token, 0);
    assert(lem_accept(l, NULL, NULL) == fd && !reserved && admitted == 2);
    struct socket_state *s = &sockets[fd];
    assert(s->kind == CONNECTION && !ops[accept_token].live);
    nodelay(l); nodelay(fd);
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, foreign, &fd));
    assert(!pthread_join(thread, NULL));
    ERROR(lem_socket(AF_INET6, SOCK_STREAM, 0), EAFNOSUPPORT);
    ERROR(lem_socket(AF_INET, SOCK_DGRAM, 0), EPROTOTYPE);
    ERROR(lem_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    ERROR(lem_read(fd, NULL, 1), EFAULT);
    ERROR(lem_write(fd, NULL, 1), EFAULT);
    ERROR(lem_write(fd, "x", (size_t)SSIZE_MAX + 1), EINVAL);
    ERROR(lem_sendmsg(fd, NULL, 0), EFAULT);
    struct msghdr invalid = {.msg_controllen = 1};
    ERROR(lem_sendmsg(fd, &invalid, 0), EOPNOTSUPP);
    ERROR(lem_sendmsg(fd, &invalid, MSG_OOB), EOPNOTSUPP);
    struct iovec oversized[] = {{"x", SSIZE_MAX}, {"x", 1}};
    invalid = (struct msghdr){.msg_iov = oversized, .msg_iovlen = 2};
    ERROR(lem_sendmsg(fd, &invalid, 0), EINVAL);
    int one = 1;
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)), ENOPROTOOPT);
    struct linger linger = {1, 1};
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    assert(!lem_setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &one, sizeof(one)));
    ERROR(lem_fcntl(fd, F_SETFL, 0), EOPNOTSUPP);
    ERROR(lem_fcntl(fd, F_DUPFD, 0), EOPNOTSUPP);
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    char buf[16] = {0};
    ERROR(lem_read(fd, buf, sizeof(buf)), EAGAIN);
    demi_qtoken_t pop_token = s->rx_token;
    for (int i = 0; i < 4; ++i) ERROR(lem_read(fd, buf, sizeof(buf)), EAGAIN);
    assert(popped == 1 && s->rx_token == pop_token);
    receive(fd, "abcdef");
    assert(lem_recvfrom(fd, buf, 2, MSG_PEEK, NULL, NULL) == 2 && !memcmp(buf, "ab", 2));
    assert(s->rx.sga_numsegs && !s->rx_offset && !freed);
    assert(lem_read(fd, buf, 2) == 2 && !memcmp(buf, "ab", 2));
    assert(lem_read(fd, buf, sizeof(buf)) == 4 && !memcmp(buf, "cdef", 4));
    assert(!s->rx.sga_numsegs && freed == 1 && popped == 1);

    struct iovec iov[] = {{"abc", 3}, {"defghijkl", 9}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    send_room = 7; /* This one push fills the send buffer, including during retry. */
    assert(lem_sendmsg(fd, &msg, MSG_NOSIGNAL) == 7);
    assert(s->tx_held && s->tx[0].pending && pushed == 1 && !(readiness(s) & EV_WRITE));
    assert(!memcmp(s->tx[0].segment.data_buf_ptr, "abcdefg", 7));
    for (int i = 0; i < 4; ++i) ERROR(lem_write(fd, "z", 1), EAGAIN);
    assert(pushed == 1 && freed == 1);
    complete(s->tx[0].token, EBUSY);
    ERROR(lem_write(fd, "z", 1), EAGAIN);
    assert(pushed == 2 && s->tx_held && s->tx[0].pending && freed == 1);
    complete(s->tx[0].token, 0);
    progress();
    assert(!s->tx_held && !s->tx_open && freed == 2 && (readiness(s) & EV_WRITE));
    send_room = SIZE_MAX;

    /* Two bases, actual evmap delivery, one-shot removal, persistent events,
     * deletion of another active callback, and retained token after event_del. */
    struct event_base *base = event_base_new(), *other = event_base_new();
    assert(base && other && !strcmp(event_base_get_method(base), "raw-stack"));
    assert(!event_base_priority_init(base, 2));
    struct event *once = event_new(base, fd, EV_READ, callback, NULL);
    struct event *persist = event_new(other, fd, EV_READ | EV_PERSIST, callback, NULL);
    assert(once && persist && !event_add(once, NULL) && !event_add(persist, NULL));
    assert(!event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE));
    assert(s->rx_pending && callbacks == 0);
    pop_token = s->rx_token;
    assert(!event_del(once));
    assert(s->rx_pending && s->rx_token == pop_token && ops[pop_token].live);
    assert(!event_add(once, NULL));
    receive(fd, "event");
    assert(!event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE) && callbacks == 1);
    assert(event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE) == 1 && callbacks == 1);
    assert(!event_base_loop(other, EVLOOP_NONBLOCK | EVLOOP_ONCE) && callbacks == 2);
    assert(!event_base_loop(other, EVLOOP_NONBLOCK | EVLOOP_ONCE) && callbacks == 3);
    assert(lem_read(fd, buf, sizeof(buf)) == 5 && !memcmp(buf, "event", 5));
    assert(!event_base_loop(other, EVLOOP_NONBLOCK | EVLOOP_ONCE) && callbacks == 3);
    event_free(once); event_free(persist);
    struct event *self = event_new(base, fd, EV_READ | EV_PERSIST, callback, NULL);
    assert(self);
    event_assign(self, base, fd, EV_READ | EV_PERSIST, callback, self);
    delete_peer = event_new(base, fd, EV_READ | EV_PERSIST, callback, NULL);
    assert(delete_peer && !event_priority_set(self, 0) && !event_priority_set(delete_peer, 1));
    assert(!event_add(self, NULL) && !event_add(delete_peer, NULL));
    receive(fd, "");
    assert(!event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE) && callbacks == 4 && !delete_peer);
    assert(s->eof && !s->rx.sga_numsegs && lem_read(fd, buf, 1) == 0);
    assert(event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE) == 1 && callbacks == 4);
    assert(!event_add(self, NULL));
    assert(!event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE) && callbacks == 5); /* EOF remains readable. */
    ERROR(lem_backend_add(base, fd, 0, EV_READ | EV_ET, NULL), EOPNOTSUPP);
    event_free(self);
    event_base_free(base); event_base_free(other);
    assert(!bases && !base_count);

    assert(lem_write(fd, "x", 1) == 1);
    complete(s->tx[0].token, ECONNRESET);
    progress();
    int error = 0; socklen_t len = sizeof(error);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == ECONNRESET);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    ERROR(lem_write(fd, "x", 1), ECONNRESET);
    ERROR(lem_read(fd, buf, 1), ECONNRESET);
    assert(readiness(s) == (EV_READ | EV_WRITE));
    assert(freed == allocated);
    /* A later TX failure must not erase already-completed RX bytes. */
    int buffered = lem_socket(AF_INET, SOCK_STREAM, 0);
    sockets[buffered].kind = CONNECTION; /* Simulated established connection. */
    ERROR(lem_read(buffered, buf, 1), EAGAIN);
    receive(buffered, "tail");
    assert(lem_recvfrom(buffered, buf, 1, MSG_PEEK, NULL, NULL) == 1);
    assert(lem_write(buffered, "x", 1) == 1);
    complete(sockets[buffered].tx[0].token, ECONNRESET);
    progress();
    assert(lem_read(buffered, buf, 2) == 2 && !memcmp(buf, "ta", 2));
    assert(lem_read(buffered, buf, sizeof(buf)) == 2 && !memcmp(buf, "il", 2));
    ERROR(lem_read(buffered, buf, 1), ECONNRESET);
    assert(freed == allocated);
    admission_checks();
    completion_drain_checks();
    room_checks();
    frame_checks();
    printf("SIMULATED completion/eventop checks passed: %u tokens, %u polls, %u SGAs freed; no native runtime claim\n",
           issued, polled, freed);
}

static int connected(void)
{
    int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= QD_FIRST);
    sockets[fd].kind = CONNECTION;
    return fd;
}
static struct event_base *nested_base;
static unsigned closed_callbacks;
static void close_callback(evutil_socket_t fd, short events, void *arg)
{
    (void)arg;
    assert(events & EV_WRITE);
    ++closed_callbacks;
    if (close_error[fd]) ERROR(lem_close(fd), close_error[fd]);
    else assert(!lem_close(fd));
    ERROR(lem_close(fd), EBADF);
    ERROR(lem_write(fd, "x", 1), EBADF);
    assert(sockets[fd].retiring && closes[fd] == 1);
    assert(stack_exec_backend_thread_fini() == -EBUSY);
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    struct timeval zero = {0};
    assert(!lem_backend_dispatch(nested_base, &zero));
    /* Even a nested drain releases a freed qd's record; a failed close retains it. */
    assert(!sockets[fd].kind == !close_error[fd] && closes[fd] == 1);
}
static void stale_callback(evutil_socket_t fd, short events, void *arg)
{ (void)fd; (void)events; (void)arg; assert(!"stale callback after close"); }
static void callback_close_checks(void)
{
    for (int error = 0; error < 2; ++error) {
        int fd = connected();
        unsigned admissions = admitted, count = closed_callbacks;
        struct event_base *base = event_base_new();
        nested_base = event_base_new();
        assert(base && nested_base && !event_base_priority_init(base, 2));
        struct event *self = event_new(base, fd, EV_WRITE | EV_PERSIST, close_callback, NULL);
        struct event *peer = event_new(base, fd, EV_WRITE, stale_callback, NULL);
        struct event *other = event_new(nested_base, fd, EV_WRITE | EV_PERSIST, stale_callback, NULL);
        assert(self && peer && other && !event_priority_set(peer, 1));
        assert(!event_priority_set(self, 0));
        assert(!event_add(self, NULL) && !event_add(peer, NULL) && !event_add(other, NULL));
        struct event *active = event_new(nested_base, fd, EV_WRITE, stale_callback, NULL);
        assert(active); event_active(active, EV_WRITE, 1);
        close_error[fd] = error ? ENOMEM : 0;
        assert(!event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK));
        assert(closed_callbacks == count + 1 && closes[fd] == 1);
        assert(error ? sockets[fd].retiring : !sockets[fd].kind);
        assert(!event_pending(self, EV_WRITE, NULL) && !event_pending(peer, EV_WRITE, NULL));
        assert(!event_pending(other, EV_WRITE, NULL) && !event_pending(active, EV_WRITE, NULL));
        assert(readiness(&sockets[fd]) == 0);
        ERROR(lem_backend_add(base, fd, 0, EV_WRITE, NULL), EBADF);
        struct timeval zero = {0};
        assert(!lem_backend_dispatch(base, &zero) && !lem_backend_dispatch(nested_base, &zero));
        assert(closed_callbacks == count + 1 && admitted == admissions - !error);
        assert(!sockets[fd].kind == !error);
        event_free(self); event_free(peer); event_free(other); event_free(active);
        assert(stack_exec_backend_thread_fini() == -EBUSY);
        event_base_free(base); event_base_free(nested_base); nested_base = NULL;
        assert(!settle() && admitted == admissions - !error && closes[fd] == 1);
    }
}
struct finalizer_check {
    int fd;
    unsigned calls;
    struct event_base *base, *other;
};
static void finalize_closed_event(struct event *ev, void *arg)
{
    struct finalizer_check *check = arg;
    int fd = check->fd;
    assert(event_get_fd(ev) == fd && ++check->calls == 1);
    /* Real libevent deliberately clears current_event for finalizers. */
    assert(!check->base->current_event);
    /* The first drain after close released the record; its finalizer still runs. */
    assert(!sockets[fd].kind && closes[fd] == 1);
    assert(!settle());
    struct timeval zero = {0};
    assert(!lem_backend_dispatch(check->other, &zero));
    /* Direct recursive entry is not a real between-callback boundary, even
     * though libevent has cleared current_event for this finalizer. */
    assert(!lem_backend_dispatch(check->base, &zero));
    assert(!sockets[fd].kind && closes[fd] == 1);
}
static void finalizer_close_checks(void)
{
    for (int mode = 0; mode < 3; ++mode) {
        int fd = connected();
        struct event_base *base = event_base_new(), *other = event_base_new();
        assert(base && other);
        struct finalizer_check check = {.fd = fd, .base = base, .other = other};
        struct event *finalizing = event_new(base, fd, EV_READ | EV_WRITE | EV_PERSIST,
                                             stale_callback, &check);
        struct event *ordinary = event_new(base, fd, EV_READ | EV_WRITE | EV_PERSIST,
                                           stale_callback, NULL);
        struct event *peer = event_new(other, fd, EV_READ | EV_PERSIST, stale_callback, NULL);
        struct event *active = event_new(base, fd, EV_WRITE, stale_callback, NULL);
        assert(finalizing && ordinary && peer && active);
        assert(!event_add(finalizing, NULL) && !event_add(ordinary, NULL) && !event_add(peer, NULL));
        if (mode == 0) assert(!event_finalize(0, finalizing, finalize_closed_event));
        else assert(!event_free_finalize(0, finalizing, finalize_closed_event));
        event_active(active, EV_WRITE, 1); /* Queued after the required finalizer. */
        assert(finalizing->ev_flags & EVLIST_FINALIZING);
        alarm(3); /* The former repeated event_del no-op must terminate. */
        assert(!lem_close(fd));
        alarm(0);
        assert(sockets[fd].detached && closes[fd] == 1 && !check.calls);
        assert(!event_pending(ordinary, EV_READ | EV_WRITE, NULL));
        assert(!event_pending(peer, EV_READ, NULL) && !(active->ev_flags & EVLIST_ACTIVE));
        assert(finalizing->ev_flags & EVLIST_ACTIVE);
        ERROR(lem_write(fd, "x", 1), EBADF);
        struct timeval zero = {0};
        assert(!settle() && !lem_backend_dispatch(other, &zero));
        assert(!lem_backend_dispatch(base, &zero)); /* Pending is not an error. */
        assert(closes[fd] == 1 && !check.calls && !sockets[fd].kind);
        if (mode == 2) {
            event_free(ordinary); event_free(active);
            event_base_free(base); /* This also runs finalizers without current_event. */
            base = NULL;
        } else {
            alarm(3);
            assert(!event_base_loop(base, EVLOOP_ONCE));
            alarm(0);
            if (mode == 0) event_free(finalizing);
        }
        assert(check.calls == 1 && closes[fd] == 1 && !sockets[fd].kind);
        assert(!lem_backend_dispatch(base ? base : other, &zero));
        assert(!sockets[fd].kind && closes[fd] == 1);
        assert(!lem_backend_dispatch(other, &zero));
        if (base) {
            assert(!lem_backend_dispatch(base, &zero));
            assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) == 1);
            event_free(ordinary); event_free(active); event_base_free(base);
        }
        assert(check.calls == 1); /* Neither the old callback nor finalizer repeats. */
        event_free(peer); event_base_free(other);
        assert(!settle() && !sockets[fd].kind && closes[fd] == 1);
    }
    puts("real libevent finalizers: bounded close, exactly-once delivery and released qds passed; native results controlled");
}
static void tick_callback(evutil_socket_t fd, short events, void *arg)
{
    assert(fd == -1 && (events & EV_TIMEOUT));
    ++*(unsigned *)arg;
}
static void public_tick(struct event_base *base)
{
    unsigned calls = 0;
    const struct timeval zero = {0};
    assert(!event_base_once(base, -1, EV_TIMEOUT, tick_callback, &calls, &zero));
    for (int i = 0; i < 8 && !calls; ++i)
        assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) >= 0);
    assert(calls == 1);
}
struct boundary_check {
    int fd;
    unsigned calls;
    bool free_event;
    struct event *chain;
    struct boundary_check *next;
    struct event_base *other;
};
static void boundary_finalizer(struct event *ev, void *arg)
{
    struct boundary_check *check = arg;
    assert(event_get_fd(ev) == check->fd && ++check->calls == 1);
    /* Dispatch drains before finalizers run, so the freed qd's record is released. */
    assert(!sockets[check->fd].kind && closes[check->fd] == 1);
    if (check->chain) {
        /* Chained finalizers must still run without a reclamation timer. */
        if (check->next->free_event)
            assert(!event_free_finalize(0, check->chain, boundary_finalizer));
        else assert(!event_finalize(0, check->chain, boundary_finalizer));
        assert(!lem_close(check->next->fd));
    }
    public_tick(check->other); /* Public nested loop, while current_event is NULL. */
    assert(!sockets[check->fd].kind && closes[check->fd] == 1);
    if (check->chain) assert(closes[check->next->fd] == 1);
}
static void finalizer_boundary_checks(void)
{
    for (int free_event = 0; free_event < 2; ++free_event) {
        struct event_base *a = event_base_new(), *b = event_base_new();
        assert(a && b && !event_base_priority_init(a, 4));
        struct boundary_check later = {.fd = connected(), .free_event = free_event, .other = b};
        struct boundary_check first = {.fd = connected(), .free_event = free_event,
                                       .next = &later, .other = b};
        struct event *second = event_new(a, later.fd, EV_WRITE | EV_PERSIST, stale_callback, &later);
        struct event *event = event_new(a, first.fd, EV_WRITE | EV_PERSIST, stale_callback, &first);
        assert(event && second && !event_priority_set(event, 0) && !event_priority_set(second, 3));
        first.chain = second;
        assert(!event_add(event, NULL) && !event_add(second, NULL));
        if (free_event) assert(!event_free_finalize(0, event, boundary_finalizer));
        else assert(!event_finalize(0, event, boundary_finalizer));
        alarm(3);
        assert(!lem_close(first.fd));
        int rc = 0;
        for (int i = 0; i < 8 && rc != 1; ++i) {
            rc = event_base_loop(a, EVLOOP_ONCE | EVLOOP_NONBLOCK);
            assert(rc >= 0);
        }
        alarm(0);
        assert(rc == 1 && first.calls == 1 && later.calls == 1); /* A stays alive, empty. */
        if (!free_event) { event_free(event); event_free(second); }
        public_tick(b);
        assert(!sockets[first.fd].kind && !sockets[later.fd].kind);
        assert(closes[first.fd] == 1 && closes[later.fd] == 1);
        int unrelated = connected();
        struct event *ordinary = event_new(b, unrelated, EV_WRITE | EV_PERSIST, stale_callback, NULL);
        assert(ordinary && !event_add(ordinary, NULL) && !lem_close(unrelated));
        public_tick(b);
        assert(!sockets[unrelated].kind && closes[unrelated] == 1);
        assert(event_base_loop(a, EVLOOP_ONCE | EVLOOP_NONBLOCK) == 1);
        assert(first.calls == 1 && later.calls == 1);
        event_free(ordinary); event_base_free(a); event_base_free(b);
    }
    puts("public-loop finalizer boundaries: empty live base, priorities, chained finalizers and unrelated closes passed");
}
struct priority_ready_check { struct event_base *base; unsigned calls; };
static void priority_ready_callback(evutil_socket_t fd, short events, void *arg)
{
    struct priority_ready_check *check = arg;
    assert(lookup(fd) && (events & EV_WRITE));
    ++check->calls;
    /* One public loop turn at a time, without disabling persistent readiness. */
    assert(!event_base_loopbreak(check->base));
}
static void finalizer_progress_checks(void)
{
    for (int free_event = 0; free_event < 2; ++free_event) {
        struct event_base *a = event_base_new(), *b = event_base_new();
        assert(a && b && !event_base_priority_init(a, 4));
        int ready_fd = connected();
        struct priority_ready_check ready = {.base = a};
        struct event *io = event_new(a, ready_fd, EV_WRITE | EV_PERSIST, priority_ready_callback, &ready);
        struct boundary_check final = {.fd = connected(), .other = b};
        struct event *ev = event_new(a, final.fd, EV_WRITE | EV_PERSIST, stale_callback, &final);
        assert(io && ev && !event_priority_set(io, 0) && !event_priority_set(ev, 0));
        assert(!event_add(io, NULL) && !event_add(ev, NULL));
        if (free_event) assert(!event_free_finalize(0, ev, boundary_finalizer));
        else assert(!event_finalize(0, ev, boundary_finalizer));
        assert(!lem_close(final.fd));
        alarm(3);
        assert(!event_base_loop(a, EVLOOP_ONCE | EVLOOP_NONBLOCK));
        assert(final.calls == 1 && ready.calls == 1 && closes[final.fd] == 1);
        for (int i = 0; i < 4; ++i) {
            unsigned before = ready.calls;
            assert(!event_base_loop(a, EVLOOP_ONCE | EVLOOP_NONBLOCK));
            assert(ready.calls == before + 1);
        }
        alarm(0);
        assert(!sockets[final.fd].kind && closes[final.fd] == 1);
        int unrelated = connected();
        assert(!lem_close(unrelated));
        public_tick(b);
        assert(!sockets[unrelated].kind && closes[unrelated] == 1);
        unsigned before = ready.calls;
        for (int i = 0; i < 2; ++i)
            assert(!event_base_loop(a, EVLOOP_ONCE | EVLOOP_NONBLOCK));
        assert(ready.calls == before + 2 && final.calls == 1);
        printf("public-loop finalizer starvation: %s, %u continuing priority-0 callbacks; released close passed\n",
               free_event ? "event_free_finalize" : "event_finalize", ready.calls);
        if (!free_event) event_free(ev);
        event_free(io);
        assert(!lem_close(ready_fd));
        public_tick(b);
        assert(!sockets[ready_fd].kind && closes[ready_fd] == 1);
        event_base_free(a); event_base_free(b);
    }
}
static void linger_checks(int fd)
{
    struct linger v; socklen_t len = sizeof(v);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &len));
    assert(!v.l_onoff && !v.l_linger && len == sizeof(v));
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, NULL, sizeof(v)), EFAULT);
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v) - 1), EINVAL);
    len = sizeof(v) - 1;
    ERROR(lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &len), EINVAL);
    v = (struct linger){1, -1};
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EINVAL);
    v = (struct linger){1, 1};
    ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EOPNOTSUPP);
    v = (struct linger){0, 9};
    assert(!lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)));
    len = sizeof(v); memset(&v, 0, sizeof(v));
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &len) && !v.l_onoff && v.l_linger == 9);
    for (int on = 1; on <= 2; ++on) {
        v = (struct linger){on, 0};
        ERROR(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EOPNOTSUPP);
    }
    len = sizeof(v);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &len) && !v.l_onoff && v.l_linger == 9);
}
static void accept_close_checks(void)
{
    /* A child that came before the close, collected or not, is closed after
     * the listener; without one its reservation comes back. */
    for (int mode = 0; mode < 3; ++mode) {
        unsigned admissions = admitted;
        int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
        linger_checks(listener);
        assert(!lem_listen(listener, 8));
        ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
        demi_qtoken_t token = sockets[listener].rx_token;
        int child = -1;
        if (mode) {
            child = fake_qd();
            ops[token].result.qr_value.ares.qd = child;
            complete(token, 0);
            if (mode == 2) progress();
            close_error[child] = ENOMEM;
        }
        assert(reserved == (mode < 2) && admitted == admissions + 1 + (mode == 2));
        assert(!lem_close(listener) && closes[listener] == 1);
        if (mode) ERROR(settle(), ENOMEM); else assert(!settle());
        assert(!reserved && ops[token].collected == 1 && !sockets[listener].kind);
        assert(admitted == admissions + !!mode);
        if (!mode) continue;
        assert(sockets[child].orphan && sockets[child].retiring && closes[child] == 1);
        ERROR(lem_read(child, NULL, 0), EBADF);
        assert(!sockets[child].linger.l_onoff && sockets[child].linger.l_linger == 9);
        assert(!settle() && ops[token].collected == 1 && closes[child] == 1);
    }
    /* Delivered children inherit disabled linger and outlive their listener. */
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    linger_checks(listener);
    assert(!lem_listen(listener, 8));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    demi_qtoken_t token = sockets[listener].rx_token;
    int child = fake_qd();
    ops[token].result.qr_value.ares.qd = child; complete(token, 0);
    assert(lem_accept(listener, NULL, NULL) == child);
    struct linger v; socklen_t len = sizeof(v);
    assert(!lem_getsockopt(child, SOL_SOCKET, SO_LINGER, &v, &len) && !v.l_onoff && v.l_linger == 9);
    assert(!lem_close(listener) && !settle() && !sockets[listener].kind && lookup(child));
    assert(!lem_close(child) && !settle() && !sockets[child].kind && closes[child] == 1);
    /* A failed accept is the listener's error and gives back its place. */
    listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    token = sockets[listener].rx_token;
    complete(token, ECONNABORTED);
    ERROR(lem_accept(listener, NULL, NULL), ECONNABORTED);
    assert(!reserved && ops[token].collected == 1);
    assert(!lem_close(listener) && !settle() && !sockets[listener].kind);
}
static void io_close_checks(void)
{
    char buf;
    for (int early = 0; early < 2; ++early) {
        int fd = connected();
        unsigned admissions = admitted;
        struct socket_state *s = &sockets[fd];
        ERROR(lem_read(fd, &buf, 1), EAGAIN);
        assert(lem_write(fd, "x", 1) == 1);
        demi_qtoken_t rx = s->rx_token, tx = s->tx[0].token;
        receive(fd, "late");
        if (early) complete(tx, 0);
        unsigned before = freed;
        assert(!lem_close(fd) && freed == before && !closes[fd]);
        /* The bytes go first, then the FIN; a failed free is repeated, also
         * after the last result. */
        free_error = ENOMEM;
        ERROR(settle(), ENOMEM);
        ERROR(settle(), ENOMEM);
        assert(s->rx.sga_numsegs && s->tx_held && closes[fd] == (unsigned)early);
        free_error = 0;
        if (!early) {
            complete(tx, 0);
            assert(!settle() && closes[fd] == 1 && s->kind);
        }
        assert(!settle() && !s->kind && freed == before + 2 && admitted == admissions - 1);
        assert(ops[rx].collected == 1 && ops[tx].collected == 1);
        assert(!settle() && freed == before + 2 && closes[fd] == 1);
    }
    int fd = connected();
    ERROR(lem_read(fd, &buf, 1), EAGAIN); receive(fd, "buffered");
    assert(lem_recvfrom(fd, &buf, 1, MSG_PEEK, NULL, NULL) == 1);
    assert(!lem_close(fd) && sockets[fd].rx.sga_numsegs);
    ERROR(lem_read(fd, &buf, 1), EBADF);
    assert(!settle() && !sockets[fd].kind && freed == allocated);
    /* One deferred close error must not starve another qd's completion. */
    int blocked = connected(), good = connected();
    assert(lem_write(blocked, "x", 1) == 1);
    ERROR(lem_read(good, &buf, 1), EAGAIN); receive(good, "tail");
    demi_qtoken_t rx = sockets[good].rx_token;
    assert(!lem_close(blocked) && !lem_close(good));
    complete(sockets[blocked].tx[0].token, 0); close_error[blocked] = EIO;
    ERROR(settle(), EIO);
    assert(sockets[blocked].retiring && !sockets[good].kind && ops[rx].collected == 1);
    assert(freed == allocated && closes[blocked] == 1 && closes[good] == 1);
    assert(!settle()); /* Never retry an ambiguously effective close. */
}
static void deferred_close_checks(void);
static void terminal_io_checks(int fd, int error)
{
    char buf;
    struct event_base base = {0};
    struct timeval zero = {0};
    ERROR(lem_socket(AF_INET, SOCK_STREAM, 0), error);
    ERROR(lem_read(fd, &buf, 1), error);
    ERROR(lem_write(fd, "x", 1), error);
    ERROR(lem_accept(fd, NULL, NULL), error);
    ERROR(lem_close(fd), error);
    ERROR(lem_bind(fd, NULL, 0), error);
    ERROR(lem_backend_dispatch(&base, &zero), error);
    errno = 0;
    assert(!lem_backend_init(&base) && errno == error);
    ERROR(free_sga(&sockets[fd].rx), error);
}
static void terminal_handoff_checks(int fd)
{
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, foreign, &fd));
    assert(!pthread_join(thread, NULL));
    unsigned core = RTE_PER_LCORE(_lcore_id);
    RTE_PER_LCORE(_lcore_id) = LCORE_ID_ANY;
    assert(stack_exec_backend_thread_fini() == -EPERM);
    assert(stack_exec_demikernel_global_fini() == -EPERM);
    RTE_PER_LCORE(_lcore_id) = core;
    assert(!terminal_handoff); /* Wrong-owner fini must not seal the adapter. */

    struct event_base *base = event_base_new();
    assert(base && bases && base_count == 1);
    native_allowed = false; /* Any native poll/wait/free/close/fini is a failure. */
    assert(stack_exec_backend_thread_fini() == -EBUSY && registered);
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    registered = false; /* Independently exercise the global base guards. */
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    base_count = 0;
    assert(stack_exec_backend_thread_fini() == -EBUSY);
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    base_count = 1; registered = true;
    event_base_free(base);
    base_count = 1;
    assert(stack_exec_backend_thread_fini() == -EBUSY);
    registered = false;
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    base_count = 0; registered = true;
    assert(!terminal_handoff); /* Neither base guard may seal the adapter. */
    struct stack_worker_config config = {.cpu = -1};
    assert(stack_exec_backend_thread_init(&config) == -EBUSY);

    /* Fixture models argument ownership from init; production must retain it. */
    native_args = calloc(2, sizeof(*native_args));
    assert(native_args && (native_args[0] = strdup("retained-native-argv")));
    native_argc = 1;
    char **args = native_args;
    struct socket_state before[QD_END];
    memcpy(before, sockets, sizeof(before));
    unsigned admissions = admitted, reservations = reserved;
    unsigned polls = polled, releases = freed, submissions = issued;
    int failure = fatal;
    assert(admitted && reserved && allocated > freed);
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    assert(!stack_exec_backend_thread_fini() && !registered);
    assert(terminal_handoff && atomic_load(&lifecycle) == 2);
    assert(stack_exec_backend_thread_init(&config) == -ESHUTDOWN && !registered);
    assert(!stack_exec_backend_thread_fini());
    assert(stack_exec_backend_thread_init(&config) == -ESHUTDOWN && !registered);
    terminal_io_checks(fd, EPERM);
    assert(!memcmp(before, sockets, sizeof(before))); /* Retained SGAs and tokens. */
    assert(admitted == admissions && reserved == reservations && fatal == failure);
    assert(polled == polls && freed == releases && issued == submissions);
    assert(!stack_exec_demikernel_global_fini() && atomic_load(&lifecycle) == 3);
    terminal_io_checks(fd, ESHUTDOWN);
    assert(stack_exec_backend_thread_fini() == -ESHUTDOWN);
    assert(stack_exec_demikernel_global_fini() == -ESHUTDOWN);
    assert(stack_exec_backend_thread_init(&config) == -ESHUTDOWN);
    assert(!setenv("LIBOS", "catnip", 1) && !setenv("CONFIG_PATH", "unused", 1));
    ERROR(stack_exec_backend_init("test", 0, NULL), EALREADY);
    assert(native_args == args && native_argc == 1 && !strcmp(args[0], "retained-native-argv"));
    assert(!memcmp(before, sockets, sizeof(before)));
    assert(admitted == admissions && reserved == reservations && fatal == failure);
    assert(polled == polls && freed == releases && issued == submissions);
}
static void lifecycle_checks(void)
{
    callback_close_checks();
    finalizer_close_checks();
    finalizer_boundary_checks();
    finalizer_progress_checks();
    deferred_close_checks();
    accept_close_checks();
    io_close_checks();
    assert(!settle() && freed == allocated && admitted && !reserved);
    for (unsigned i = 1; i <= issued; ++i) assert(ops[i].collected == 1);

    /* Uncollected ACCEPT/POP/PUSH plus buffered RX and accepted-but-deferred TX
     * deliberately survive terminal handoff, even with native errors pending. */
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    int fd = connected(), buffered = connected();
    char buf;
    ERROR(lem_read(fd, &buf, 1), EAGAIN);
    assert(lem_write(fd, "x", 1) == 1);
    ERROR(lem_read(buffered, &buf, 1), EAGAIN);
    receive(buffered, "retained");
    assert(lem_recvfrom(buffered, &buf, 1, MSG_PEEK, NULL, NULL) == 1);
    assert(lem_write(buffered, "prefix", 6) == 6);
    complete(sockets[buffered].tx[0].token, EBUSY);
    assert(!lem_close(buffered) && !sockets[buffered].close_started);
    close_error[fd] = ENOMEM; native_poll_error = EIO; free_error = ENOMEM;
    terminal_handoff_checks(fd);
    puts("SIMULATED lifecycle/eventop checks passed; controlled native results, NOT native proof");
}
static void quarantine_checks(void)
{
    char buf;
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    /* A submission that failed may have sent something: the buffer and the qd
     * stay, unsent and unclosed, whatever else completes. */
    int submission = connected();
    ERROR(lem_read(submission, &buf, 1), EAGAIN);
    push_error = EIO;
    ERROR(lem_write(submission, "unclear", 7), EIO);
    int retry = connected();
    push_error = 0;
    assert(lem_write(retry, "x", 1) == 1);
    complete(sockets[retry].tx[0].token, EBUSY);
    push_error = EIO;
    assert(!lem_close(submission) && !lem_close(retry) && !settle());
    push_error = 0;
    for (int i = 0; i < 3; ++i) assert(!settle());
    assert(sockets[submission].tx_held && !sockets[submission].tx[0].pending && !closes[submission]);
    assert(sockets[retry].tx_held && !sockets[retry].tx[0].pending && !closes[retry]);
    unsigned submissions = pushed, releases = freed;
    assert(!settle() && pushed == submissions && freed == releases);
    /* Others come and go meanwhile, and never get those qds. */
    for (int i = 0; i < 100; ++i) {
        int fd = connected();
        assert(fd != submission && fd != retry && !lem_close(fd) && !settle() && !sockets[fd].kind);
    }
    assert(admitted == 3 && reserved == 1 && !fatal);
    terminal_handoff_checks(retry);
    assert(!closes[submission] && !closes[retry]);
    /* Test process exits holding both; deliberately no fake production cancellation. */
    puts("SIMULATED quarantine retention checks passed; NOT native proof");
}

static demi_qtoken_t deferred_tx;
static void buffered_close_callback(evutil_socket_t fd, short events, void *arg)
{
    (void)arg;
    assert(events & EV_WRITE);
    assert(lem_write(fd, "prefix", 6) == 6);
    deferred_tx = sockets[fd].tx[0].token;
    complete(deferred_tx, EBUSY);
    assert(!lem_close(fd));
    assert(sockets[fd].retiring && !sockets[fd].close_started && !closes[fd]);
    assert(sockets[fd].tx_held && ops[deferred_tx].live);
    ERROR(lem_write(fd, "new", 3), EBADF);
}
static void deferred_close_checks(void)
{
    int fd = connected();
    struct event_base *base = event_base_new();
    assert(base);
    struct event *self = event_new(base, fd, EV_WRITE | EV_PERSIST, buffered_close_callback, NULL);
    struct event *peer = event_new(base, fd, EV_WRITE, stale_callback, NULL);
    assert(self && peer && !event_base_priority_init(base, 2));
    assert(!event_priority_set(self, 0) && !event_priority_set(peer, 1));
    assert(!event_add(self, NULL) && !event_add(peer, NULL));
    unsigned before = freed, submissions = pushed;
    assert(!event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE));
    assert(!closes[fd] && pushed == submissions + 1 && freed == before);
    struct timeval zero = {0};
    assert(!lem_backend_dispatch(base, &zero));
    assert(ops[deferred_tx].collected == 1 && pushed == submissions + 2);
    assert(sockets[fd].tx_held && sockets[fd].tx[0].pending && !closes[fd] && freed == before);
    demi_qtoken_t retry = sockets[fd].tx[0].token;
    assert(retry != deferred_tx && !memcmp(sockets[fd].tx[0].segment.data_buf_ptr, "prefix", 6));
    complete(retry, EBUSY);
    assert(!lem_backend_dispatch(base, &zero));
    assert(ops[retry].collected == 1 && pushed == submissions + 3 && !closes[fd] && freed == before);
    retry = sockets[fd].tx[0].token;
    complete(retry, 0);
    close_error[fd] = ENOMEM;
    ERROR(lem_backend_dispatch(base, &zero), ENOMEM);
    assert(sockets[fd].retiring && sockets[fd].close_started && closes[fd] == 1);
    assert(ops[retry].collected == 1 && !sockets[fd].tx_held && freed == before + 1);
    ERROR(lem_read(fd, NULL, 0), EBADF);
    event_free(self); event_free(peer); event_base_free(base);
    assert(!settle() && sockets[fd].kind && closes[fd] == 1);
    assert(freed == before + 1 && pushed == submissions + 3);
}


/* Errors of the native close, and every place of the table in use. */
static void original_close_checks(void)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(9000)};
    int unbound = lem_socket(AF_INET, SOCK_STREAM, 0);
    int bound = lem_socket(AF_INET, SOCK_STREAM, 0);
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_bind(bound, (void *)&addr, sizeof(addr)));
    addr.sin_port = htons(9001);
    assert(!lem_bind(listener, (void *)&addr, sizeof(addr)) && !lem_listen(listener, 4));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    demi_qtoken_t accept = sockets[listener].rx_token;
    struct event_base *base = event_base_new();
    assert(base);
    struct event *ev = event_new(base, listener, EV_READ | EV_PERSIST, stale_callback, NULL);
    assert(ev && !event_add(ev, NULL));
    event_active(ev, EV_READ, 1);
    assert(!lem_close(listener));
    assert(!bound_port[listener] && sockets[listener].retiring && closes[listener] == 1);
    assert(!event_pending(ev, EV_READ, NULL) && !(ev->ev_flags & EVLIST_ACTIVE));
    ERROR(lem_accept(listener, NULL, NULL), EBADF);
    ERROR(lem_listen(listener, 4), EBADF);
    ERROR(lem_bind(listener, (void *)&addr, sizeof(addr)), EBADF);
    ERROR(lem_close(listener), EBADF);
    ERROR(event_add(ev, NULL), EBADF);
    assert(!lem_close(unbound) && !lem_close(bound) && !bound_port[bound]);
    assert(!settle() && !sockets[unbound].kind && !sockets[bound].kind && !sockets[listener].kind);
    assert(!admitted && !reserved && ops[accept].collected == 1);
    event_free(ev); event_base_free(base);
    /* Error values pass through unchanged, including unsupported native states. */
    const int errors[] = {EIO, ENOMEM, ENOTSUP, EBUSY, EBADF};
    for (unsigned i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
        int fd = connected();
        close_error[fd] = errors[i];
        ERROR(lem_close(fd), errors[i]);
        assert(sockets[fd].error == errors[i] && sockets[fd].retiring && closes[fd] == 1);
        ERROR(lem_close(fd), EBADF);
        assert(!settle() && sockets[fd].kind && closes[fd] == 1);
    }
    /* No bind-time polling, reclaim, or implicit cancellation. */
    int candidate = lem_socket(AF_INET, SOCK_STREAM, 0);
    unsigned polls = polled;
    int binds = bind_calls;
    native_poll_error = EIO;
    addr.sin_port = htons(9002);
    assert(!lem_bind(candidate, (void *)&addr, sizeof(addr)));
    assert(polled == polls && bind_calls == binds + 1);
    native_poll_error = 0;
    /* A refused submission starts nothing and reserves nothing. */
    assert(!lem_listen(candidate, 4));
    accept_error = EAGAIN;
    ERROR(lem_accept(candidate, NULL, NULL), EAGAIN);
    accept_error = 0;
    assert(!reserved && !sockets[candidate].rx_pending && admitted == 6);
    assert(!lem_close(candidate) && !settle() && admitted == 5);
    /* Closes that last fill the table: an explicit error, and every place is
     * back once they end, a batch a poll. */
    close_lasts = true;
    static int slow[QD_COUNT];
    int count = 0;
    while (admitted < QD_COUNT) {
        slow[count] = lem_socket(AF_INET, SOCK_STREAM, 0);
        assert(slow[count] >= QD_FIRST && !lem_close(slow[count]));
        ++count;
    }
    int next = next_qd;
    ERROR(lem_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    assert(next_qd == next && next_qd <= QD_END && !settle() && admitted == QD_COUNT);
    close_lasts = false;
    for (int i = 0; i < count; ++i) finish_close(slow[i]);
    for (int left = count; left > 0; left -= BATCH) assert(!settle());
    assert(admitted == 5);
    int again = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(again == slow[count - 1] && sockets[again].kind == SOCKET);
    assert(!sockets[again].retiring && !sockets[again].error && admitted == 6);
    puts("SIMULATED close errors, lasting closes and capacity passed; NOT native proof");
}

/* Model the native close, not a real stack: it ends a connection's pending POP
 * with EBADF, and its end frees the qd, which is handed out again first. */
static unsigned release_callbacks;
static void release_callback(evutil_socket_t fd, short events, void *arg)
{
    (void)arg;
    char buf[8];
    assert(lookup(fd) && (events & EV_READ));
    ++release_callbacks;
    assert(lem_read(fd, buf, sizeof(buf)) == 1 && buf[0] == 'q');
    assert(lem_write(fd, "r", 1) == 1);
    assert(!lem_close(fd) && !closes[fd]); /* Accepted bytes precede the FIN. */
}
static void release_checks(void)
{
    char buf;
    struct timeval zero = {0};
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    struct event_base *base = event_base_new();
    assert(base);
    unsigned admissions = admitted;
    /* A closed record is released once its PUSH, FIN and cancelled POP completed. */
    int fd = connected();
    ERROR(lem_read(fd, &buf, 1), EAGAIN);
    assert(lem_write(fd, "x", 1) == 1);
    demi_qtoken_t rx = sockets[fd].rx_token, tx = sockets[fd].tx[0].token;
    assert(!lem_close(fd) && !closes[fd]);
    assert(!settle() && !closes[fd] && sockets[fd].kind && admitted == admissions + 1);
    complete(tx, 0);
    assert(!settle() && closes[fd] == 1 && sockets[fd].kind); /* Neither has ended yet. */
    assert(!lem_backend_dispatch(base, &zero));
    assert(!sockets[fd].kind && admitted == admissions);
    assert(ops[rx].collected == 1 && ops[rx].result.qr_ret == EBADF && ops[tx].collected == 1);
    /* Never earlier: the record outlives an outstanding POP and a close that
     * lasts, and the others go on meanwhile. */
    for (int pop_last = 0; pop_last < 2; ++pop_last) {
        close_lasts = !pop_last;
        fd = connected();
        int other = connected();
        ERROR(lem_read(fd, &buf, 1), EAGAIN);
        rx = sockets[fd].rx_token;
        assert(!lem_close(fd) && closes[fd] == 1);
        close_lasts = false;
        if (pop_last) ops[rx].ready = false;
        for (int i = 0; i < 3; ++i) {
            assert(!settle() && sockets[fd].kind && admitted == admissions + 2);
            ERROR(lem_read(other, &buf, 1), EAGAIN);
            receive(other, "o");
            assert(lem_read(other, &buf, 1) == 1 && buf == 'o');
        }
        if (pop_last) ops[rx].ready = true;
        else finish_close(fd);
        assert(!settle() && !sockets[fd].kind && ops[rx].collected == 1 && admitted == admissions + 1);
        assert(!lem_close(other) && !settle() && admitted == admissions);
    }

    /* Native reuses a freed qd before any drain. A POP that ended with EBADF
     * or failed before close ends the closed record; it is not an error of the
     * socket or ACCEPT child that reuses the qd. */
    for (int mode = 0; mode < 3; ++mode) {
        fd = connected();
        ERROR(lem_read(fd, &buf, 1), EAGAIN);
        rx = sockets[fd].rx_token;
        if (mode == 1) complete(rx, ECONNRESET); /* Completed before close, uncollected. */
        assert(!lem_close(fd) && closes[fd] == 1 && ops[rx].live);
        int again;
        if (mode < 2) {
            again = lem_socket(AF_INET, SOCK_STREAM, 0);
            assert(again >= QD_FIRST && sockets[again].kind == SOCKET);
            sockets[again].kind = CONNECTION; /* Simulated established connection. */
        } else {
            ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
            /* That poll brought the old results: put a new close beside the child. */
            assert(!settle() && !sockets[fd].kind);
            fd = connected();
            ERROR(lem_read(fd, &buf, 1), EAGAIN);
            rx = sockets[fd].rx_token;
            assert(!lem_close(fd));
            demi_qtoken_t accept = sockets[listener].rx_token;
            ops[accept].result.qr_value.ares.qd = fake_qd();
            complete(accept, 0);
            closes[fd] = 0;
            again = lem_accept(listener, NULL, NULL);
            assert(again >= QD_FIRST && sockets[again].kind == CONNECTION);
            assert(!reserved && !sockets[listener].error && !fatal);
        }
        struct socket_state *s = &sockets[again];
        assert(again == fd && ops[rx].collected == 1 && admitted == admissions + 1);
        assert(!s->retiring && !s->error && !s->pending_error && !s->rx_pending && !closes[fd]);
        int error = -1; socklen_t len = sizeof(error);
        assert(!lem_getsockopt(again, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
        ERROR(lem_read(again, &buf, 1), EAGAIN);
        assert(s->rx_token != rx);
        receive(again, "n");
        assert(lem_read(again, &buf, 1) == 1 && buf == 'n');
        assert(!lem_close(again) && !settle() && !s->kind && admitted == admissions);
    }

    /* More socket lifetimes than QD_COUNT through real libevent, half of them
     * ACCEPT children, on the few qds that native hands out. */
    unsigned lifetimes = QD_COUNT + 512, reuses = reused, callbacks_before = release_callbacks;
    int highest = next_qd;
    for (unsigned i = 0; i < lifetimes; ++i) {
        if (i % 2) {
            ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
            demi_qtoken_t accept = sockets[listener].rx_token;
            int child = fake_qd();
            ops[accept].result.qr_value.ares.qd = child;
            complete(accept, 0);
            fd = lem_accept(listener, NULL, NULL);
            assert(fd == child);
        } else fd = connected();
        struct event *ev = event_new(base, fd, EV_READ | EV_PERSIST, release_callback, NULL);
        assert(ev && !event_add(ev, NULL));
        assert(!event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK)); /* Arms the POP. */
        rx = sockets[fd].rx_token;
        assert(sockets[fd].rx_pending && ops[rx].live);
        if (i % 3) {
            receive(fd, "q");
            assert(!event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK));
            assert(sockets[fd].retiring && !closes[fd]);
            complete(sockets[fd].tx[0].token, 0);
            assert(!lem_backend_dispatch(base, &zero) && closes[fd] == 1);
        } else assert(!lem_close(fd)); /* Native cancels the outstanding POP. */
        event_free(ev);
        assert(!lem_backend_dispatch(base, &zero));
        assert(!sockets[fd].kind && closes[fd] == 1 && ops[rx].collected == 1);
        assert(admitted == admissions && !reserved && !fatal);
    }
    assert(release_callbacks - callbacks_before == lifetimes - (lifetimes + 2) / 3);
    assert(next_qd == highest && reused - reuses == lifetimes && freed == allocated);

    /* A child on a qd whose old record still waits for a result can't be kept
     * apart from it: the adapter fails terminally instead. */
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    fd = connected();
    ERROR(lem_read(fd, &buf, 1), EAGAIN);
    rx = sockets[fd].rx_token;
    assert(!lem_close(fd));
    ops[rx].ready = false;
    demi_qtoken_t accept = sockets[listener].rx_token;
    ops[accept].result.qr_value.ares.qd = fake_qd();
    complete(accept, 0);
    ERROR(lem_accept(listener, NULL, NULL), EOVERFLOW);
    assert(fatal == EOVERFLOW && sockets[fd].kind == CONNECTION && sockets[fd].rx_pending);
    assert(ops[rx].live && admitted == admissions + 1);
    event_base_free(base);
    printf("SIMULATED release checks passed: %u socket lifetimes over %d distinct qds (%u reused), %u callbacks; NOT native proof\n",
           lifetimes, next_qd - QD_FIRST, reused, release_callbacks);
}

/* Many connections, few of them ready: what one round of the event loop costs
 * the stack, and that nothing waits for a poll that nobody makes. */
enum { ROUND_CONNECTIONS = 256 };
static unsigned round_reads, round_errors;
static void round_callback(evutil_socket_t fd, short events, void *arg)
{
    char buf[8];
    (void)arg;
    assert(events & EV_READ);
    ssize_t n = lem_read(fd, buf, sizeof(buf));
    if (n < 0) {
        assert(errno == ECONNRESET);
        ++round_errors;
        assert(!lem_close(fd));
        return;
    }
    assert(n == 3 && !memcmp(buf, "get", 3));
    ++round_reads;
    assert(lem_write(fd, "value", 5) == 5);
    complete(sockets[fd].tx[0].token, 0);
}
static void one_round(struct event_base *base, unsigned reads, unsigned errors)
{
    unsigned polls = polled, read = round_reads, failed = round_errors;
    assert(!event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK));
    if (polled != polls + 1) {
        fprintf(stderr, "SIMULATED: %u stack polls in one round, not 1\n", polled - polls);
        abort();
    }
    assert(round_reads == read + reads && round_errors == failed + errors);
}
static void round_checks(void)
{
    struct event_base *base = event_base_new();
    assert(base);
    static int fds[ROUND_CONNECTIONS];
    static struct event *events[ROUND_CONNECTIONS];
    for (int i = 0; i < ROUND_CONNECTIONS; ++i) {
        fds[i] = connected();
        events[i] = event_new(base, fds[i], EV_READ | EV_PERSIST, round_callback, NULL);
        assert(events[i] && !event_add(events[i], NULL));
    }
    unsigned admissions = admitted;
    one_round(base, 0, 0); /* Arms every POP. */
    for (int i = 0; i < ROUND_CONNECTIONS; ++i) assert(sockets[fds[i]].rx_pending);

    /* Few ready among many, first and last qd included, over several rounds. */
    const int few[] = {0, 100, ROUND_CONNECTIONS - 1};
    for (int round = 0; round < 4; ++round) {
        for (int i = 0; i < 3; ++i) receive(fds[few[i]], "get");
        one_round(base, 3, 0);
        for (int i = 0; i < 3; ++i) assert(sockets[fds[few[i]]].tx[0].pending);
        one_round(base, 0, 0); /* Collects each PUSH and arms the next POP. */
        for (int i = 0; i < 3; ++i) {
            assert(!sockets[fds[few[i]]].tx_held && sockets[fds[few[i]]].rx_pending);
        }
    }
    /* All of them at once. */
    for (int i = 0; i < ROUND_CONNECTIONS; ++i) receive(fds[i], "get");
    one_round(base, ROUND_CONNECTIONS, 0);

    /* More results than one batch holds, the POPs behind the PUSHes of other
     * connections: a batch a round, in order, and none is missed. */
    static int extra[600];
    for (int i = 0; i < 600; ++i) {
        extra[i] = connected();
        assert(lem_write(extra[i], "x", 1) == 1);
        complete(sockets[extra[i]].tx[0].token, 0);
    }
    one_round(base, 0, 0); /* Collects the PUSHes of fds, submitted first, and arms their POPs. */
    for (int i = 0; i < ROUND_CONNECTIONS; ++i) assert(sockets[fds[i]].rx_pending);
    assert(sockets[extra[0]].tx_held);
    for (int i = 0; i < ROUND_CONNECTIONS; ++i) receive(fds[i], "get");
    unsigned reads = round_reads, polls_before = polled;
    while (round_reads < reads + ROUND_CONNECTIONS) assert(!event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK));
    assert(round_reads == reads + ROUND_CONNECTIONS && polled - polls_before == (600 + ROUND_CONNECTIONS + BATCH - 1) / BATCH);
    for (int i = 0; i < 600; ++i) {
        assert(!sockets[extra[i]].tx_held);
        assert(!lem_close(extra[i]));
    }
    for (int left = 600 + ROUND_CONNECTIONS; left > 0; left -= BATCH) one_round(base, 0, 0);
    for (int i = 0; i < 600; ++i) assert(!sockets[extra[i]].kind);
    /* A failed poll ends the wait with its error and loses nothing. */
    receive(fds[5], "get");
    native_poll_error = EIO;
    assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) == -1);
    native_poll_error = 0;
    one_round(base, 1, 0);
    one_round(base, 0, 0);

    /* A peer's reset reaches its own connection alone, whose record goes. */
    complete(sockets[fds[7]].rx_token, ECONNRESET);
    receive(fds[8], "get");
    one_round(base, 1, 1);
    one_round(base, 0, 0);
    assert(!sockets[fds[7]].kind && closes[fds[7]] == 1 && admitted == admissions - 1);

    /* Close with a pending POP: native ends it in the next poll. */
    demi_qtoken_t rx = sockets[fds[9]].rx_token;
    assert(sockets[fds[9]].rx_pending && !lem_close(fds[9]) && closes[fds[9]] == 1);
    one_round(base, 0, 0);
    assert(!sockets[fds[9]].kind && ops[rx].collected == 1 && admitted == admissions - 2);

    /* Close with a pending PUSH too: the bytes go first, then the FIN. */
    rx = sockets[fds[10]].rx_token;
    assert(lem_write(fds[10], "last", 4) == 4);
    demi_qtoken_t tx = sockets[fds[10]].tx[0].token;
    assert(!lem_close(fds[10]) && !closes[fds[10]]);
    one_round(base, 0, 0);
    assert(!closes[fds[10]] && ops[tx].live); /* Not completed: not closed. */
    complete(tx, 0);
    one_round(base, 0, 0);
    assert(closes[fds[10]] == 1 && ops[tx].collected == 1);
    one_round(base, 0, 0);
    assert(!sockets[fds[10]].kind && ops[rx].collected == 1 && admitted == admissions - 3);

    /* Callers that only repeat a call, with no event loop between: each call
     * that would say EAGAIN for a pending token runs the stack once. */
    char buf[8];
    int fd = connected();
    unsigned polls = polled;
    ERROR(lem_read(fd, buf, sizeof(buf)), EAGAIN); /* Arms the POP, nothing to run. */
    assert(polled == polls);
    receive(fd, "get");
    assert(lem_read(fd, buf, sizeof(buf)) == 3 && !memcmp(buf, "get", 3) && polled == polls + 1);
    send_room = 6;
    assert(lem_write(fd, "one", 3) == 3 && polled == polls + 1);
    assert(lem_write(fd, "two", 3) == 3 && polled == polls + 1);
    ERROR(lem_write(fd, "end", 3), EAGAIN);
    assert(polled == polls + 2);
    complete(sockets[fd].tx[0].token, 0);
    assert(lem_write(fd, "end", 3) == 3 && polled == polls + 3);
    complete(sockets[fd].tx[0].token, 0);
    complete(sockets[fd].tx[1].token, ECONNRESET);
    ERROR(lem_write(fd, "three", 5), ECONNRESET);
    assert(polled == polls + 4 && !sockets[fd].tx_held);
    send_room = SIZE_MAX;
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    assert(polled == polls + 5);
    int child = fake_qd();
    ops[sockets[listener].rx_token].result.qr_value.ares.qd = child;
    complete(sockets[listener].rx_token, 0);
    assert(lem_accept(listener, NULL, NULL) == child && polled == polls + 6);
    native_poll_error = EIO; /* A failed poll is the call's error. */
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    ERROR(lem_accept(listener, NULL, NULL), EIO);
    native_poll_error = 0;

    for (int i = 0; i < ROUND_CONNECTIONS; ++i) event_free(events[i]);
    event_base_free(base);
    assert(freed == allocated);
    printf("SIMULATED round checks passed: 1 stack poll per round at %d connections; NOT native proof\n",
           ROUND_CONNECTIONS);
}
