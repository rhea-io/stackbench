/* SIMULATED native completions, real libevent eventop/callback bookkeeping.
 * No EAL, NIC, native socket, or native completion executes in this test. */
#define clock_gettime fake_clock_gettime
#define demi_close fake_close
#define demi_init fake_init
#define demi_socket fake_socket
#define demi_bind fake_bind
#define demi_listen fake_listen
#define demi_accept fake_accept
#define demi_pop fake_pop
#define demi_push fake_push
#define demi_poll fake_poll
#define demi_wait fake_wait
#define demi_try_wait fake_try_wait
#define demi_ready_qtokens fake_ready
#define demi_sgaalloc fake_alloc
#define demi_sgafree fake_free
#define demi_getsockname fake_sockname
#define demi_getpeername fake_peername
#define demi_tcp_mss fake_mss
#define demi_tcp_send_room fake_room
#include "../src/demikernel.c"
#include <assert.h>
#include <stdio.h>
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
    bool live, ready, scheduled;
    int wait_error;
    unsigned waits, collected;
    demi_qresult_t result;
    void *tx_buffer;
};
static struct fake_op ops[16384];
static unsigned issued, waited, pushed, popped, accepted_calls, freed, allocated, polled;
static int next_qd = QD_FIRST, accept_error, push_error;
static bool native_allowed, auto_busy;
static size_t send_room = SIZE_MAX; /* Of the send buffer; no push may go beyond it. */
static int close_error[QD_END], free_error;
static demi_qtoken_t scheduled[16384];
static unsigned schedule_count;
static bool begun[QD_END];
static unsigned closes[QD_END];
/* Native do_close removes inactive/listener bindings and keeps listener qds
 * (upstream rejected that close with ENOTSUP; now it returns 0). It frees
 * other qds, reused oldest first once fresh_qds distinct qds were handed out;
 * with native_cancel it ends their pending POP with ECANCELED. Tasks, also
 * those that end a POP or a PUSH, run in demi_poll and demi_wait alone. */
static unsigned short bound_port[QD_END];
static int native_poll_error, native_ready_error, bind_calls, listener_close = ENOTSUP;
static int fresh_qds = QD_COUNT, free_qds[QD_COUNT];
static unsigned free_head, free_tail, reused;
static bool native_cancel;
static void complete(demi_qtoken_t token, int error);
/* The token completes in the next poll, with this error or successfully. */
static void schedule(demi_qtoken_t token, int error);
int fake_close(int fd)
{
    assert(native_allowed && !worker());
    assert(fd >= QD_FIRST && fd < QD_END && !closes[fd]);
    assert(!sockets[fd].tx_held || sockets[fd].tx_releasable);
    ++closes[fd];
    begun[fd] = true;
    if (close_error[fd]) return close_error[fd];
    if (sockets[fd].kind != CONNECTION) bound_port[fd] = 0;
    if (sockets[fd].kind == LISTENER) return listener_close;
    free_qds[free_tail++ % QD_COUNT] = fd;
    for (unsigned i = 1; native_cancel && i <= issued; ++i)
        if (ops[i].live && !ops[i].ready && ops[i].result.qr_qd == fd &&
            ops[i].result.qr_opcode == DEMI_OPC_POP) schedule(i, ECANCELED);
    return 0;
}
static int fake_qd(void)
{
    if (next_qd - QD_FIRST < fresh_qds || free_head == free_tail) return next_qd++;
    int fd = free_qds[free_head++ % QD_COUNT];
    closes[fd] = 0; begun[fd] = false; close_error[fd] = 0; bound_port[fd] = 0;
    ++reused;
    return fd;
}
static void native_check(void) { assert(native_allowed && !worker()); }
int __wrap_stack_worker_active(void) { return registered; }
unsigned __wrap_stack_worker_capabilities(void) { return 0; }
int fake_init(int argc, char *const argv[])
{ (void)argc; (void)argv; assert(0); return ENOSYS; }
int fake_socket(int *fd, int domain, int type, int protocol)
{
    native_check();
    assert(domain == AF_INET && type == SOCK_STREAM && (!protocol || protocol == IPPROTO_TCP));
    *fd = fake_qd(); return 0;
}
int fake_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    native_check(); assert(fd >= QD_FIRST && addr && len == sizeof(struct sockaddr_in));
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
    assert(sga->sga_numsegs == 1 && sga->sga_segs[0].sgaseg_len <= 7);
    assert(sga->sga_segs[0].sgaseg_len <= send_room);
    assert(!begun[fd]);
    ++pushed;
    if (push_error) return push_error;
    int rc = issue(token, fd, DEMI_OPC_PUSH);
    if (!rc) {
        ops[*token].tx_buffer = sga->sga_buf;
        if (auto_busy) {
            ops[*token].ready = true;
            ops[*token].result.qr_opcode = DEMI_OPC_FAILED;
            ops[*token].result.qr_ret = EBUSY;
        }
    }
    return rc;
}
int fake_poll(void)
{
    native_check(); ++polled;
    if (native_poll_error) return native_poll_error;
    while (schedule_count) {
        demi_qtoken_t token = scheduled[--schedule_count];
        ops[token].scheduled = false;
        ops[token].ready = true;
    }
    return 0;
}
int fake_try_wait(demi_qresult_t *qr, demi_qtoken_t token)
{
    native_check(); ++waited;
    assert(qr && token <= issued && ops[token].live);
    ++ops[token].waits;
    if (ops[token].wait_error) return ops[token].wait_error;
    if (!ops[token].ready) return EAGAIN;
    *qr = ops[token].result;
    ops[token].live = false;
    assert(++ops[token].collected == 1);
    return 0;
}
/* Native lists completed tokens in slab order until they are consumed. */
int fake_ready(demi_qtoken_t *tokens, size_t max, size_t *count)
{
    native_check(); assert(tokens && max && count);
    *count = 0;
    if (native_ready_error) return native_ready_error;
    for (unsigned i = 1; i <= issued && *count < max; ++i)
        if (ops[i].live && (ops[i].ready || ops[i].wait_error)) tokens[(*count)++] = i;
    return 0;
}
/* Unused by the adapter: it would run the whole stack for one token. */
int fake_wait(demi_qresult_t *qr, demi_qtoken_t token, const struct timespec *timeout)
{
    assert(timeout && !timeout->tv_sec && !timeout->tv_nsec);
    int rc = fake_poll();
    if (!rc) rc = fake_try_wait(qr, token);
    return rc == EAGAIN ? ETIMEDOUT : rc;
}
demi_sgarray_t fake_alloc(size_t len)
{
    native_check(); ++allocated;
    void *p = malloc(len ? len : 1);
    assert(p);
    return (demi_sgarray_t){.sga_buf = p, .sga_numsegs = 1,
        .sga_segs = {{.sgaseg_buf = p, .sgaseg_len = len}}};
}
int fake_free(demi_sgarray_t *sga)
{
    native_check(); assert(sga->sga_buf);
    for (unsigned i = 1; i <= issued; ++i)
        assert(!ops[i].live || ops[i].tx_buffer != sga->sga_buf);
    if (free_error) return free_error;
    ++freed;
    free(sga->sga_buf); sga->sga_buf = NULL; return 0;
}
int fake_sockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    native_check(); assert(fd >= QD_FIRST);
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
static void complete(demi_qtoken_t token, int error)
{
    schedule(token, error);
    --schedule_count;
    ops[token].scheduled = false;
    ops[token].ready = true;
}
static void schedule(demi_qtoken_t token, int error)
{
    assert(ops[token].live && !ops[token].ready && !ops[token].scheduled);
    ops[token].scheduled = true;
    scheduled[schedule_count++] = token;
    if (error) { ops[token].result.qr_opcode = DEMI_OPC_FAILED; ops[token].result.qr_ret = error; }
}
static void receive_on(int fd, const char *data, bool in_poll)
{
    struct socket_state *s = lookup(fd);
    assert(s && s->rx_pending);
    size_t n = strlen(data);
    demi_sgarray_t sga = fake_alloc(n);
    memcpy(sga.sga_segs[0].sgaseg_buf, data, n);
    ops[s->rx_token].result.qr_value.sga = sga;
    if (in_poll) schedule(s->rx_token, 0);
    else complete(s->rx_token, 0);
}
static void receive(int fd, const char *data) { receive_on(fd, data, false); }
/* A poll advances the whole runtime; looking at one token advances nothing. */
static void completion_drain_checks(void)
{
    char buf[8];
    int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    struct socket_state *s = &sockets[fd];
    s->kind = CONNECTION;
    ERROR(lem_read(fd, buf, 1), EAGAIN);
    assert(lem_write(fd, "x", 1) == 1);
    demi_qtoken_t rx = s->rx_token, tx = s->tx_token;
    receive_on(fd, "tail", true);
    complete(tx, ECONNRESET);
    unsigned before = freed, submissions = issued, rx_waits = ops[rx].waits;
    progress_socket(fd, s); /* RX still pending, TX failed. */
    assert(ops[rx].waits == rx_waits + 1 && !ops[rx].collected);
    assert(s->error == ECONNRESET && s->rx_pending && ops[tx].collected == 1);
    assert(freed == before + 1);
    int error; socklen_t len = sizeof(error);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == ECONNRESET);
    assert(!ops[rx].collected && !fake_poll()); /* The next poll makes RX ready. */
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    assert(ops[rx].collected == 1 && s->rx_valid);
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
        rx = s->rx_token; tx = s->tx_token;
        complete(rx, ECONNRESET);
        if (!later) complete(tx, EBUSY);
        before = freed; submissions = issued;
        progress_socket(fd, s);
        if (later) {
            assert(s->tx_pending && freed == before);
            complete(tx, EBUSY);
            progress_socket(fd, s);
        }
        assert(!s->tx_held && !s->tx_pending && !s->tx_retry && freed == before + 1);
        assert(ops[rx].collected == 1 && ops[tx].collected == 1);
        progress_socket(fd, s);
        ERROR(lem_write(fd, "x", 1), ECONNRESET);
        ERROR(lem_read(fd, buf, 1), ECONNRESET);
        assert(!arm_read(fd, s) && issued == submissions && freed == before + 1);
    }

    /* An ambiguous wait or corrupt consumed identity quarantines only its
     * own resources. The other token can complete on a subsequent pass. */
    for (int corrupt = 0; corrupt < 2; ++corrupt) {
        for (int bad_tx = 0; bad_tx < 2; ++bad_tx) {
            fd = lem_socket(AF_INET, SOCK_STREAM, 0);
            s = &sockets[fd]; s->kind = CONNECTION;
            ERROR(lem_read(fd, buf, 1), EAGAIN);
            assert(lem_write(fd, "x", 1) == 1);
            rx = s->rx_token; tx = s->tx_token;
            demi_qtoken_t bad = bad_tx ? tx : rx, good = bad_tx ? rx : tx;
            if (corrupt) {
                complete(bad, EBUSY);
                ++ops[bad].result.qr_qt; /* Cannot interpret even claimed EBUSY. */
            } else ops[bad].wait_error = EIO;
            before = freed; submissions = issued;
            progress_socket(fd, s);
            unsigned bad_waits = ops[bad].waits;
            assert(s->error == (corrupt ? EPROTO : EIO));
            assert(ops[bad].collected == (unsigned)corrupt && !ops[good].collected);
            if (bad_tx) receive(fd, "ok");
            else complete(tx, EBUSY);
            progress_socket(fd, s);
            assert(ops[bad].waits == bad_waits && ops[good].collected == 1);
            if (bad_tx) {
                assert(lem_read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "ok", 2));
                assert(s->tx_held); /* Ambiguous TX ownership must not be freed. */
            } else assert(!s->tx_held);
            ERROR(lem_read(fd, buf, 1), s->error);
            ERROR(lem_write(fd, "x", 1), s->error);
            assert(!arm_read(fd, s) && issued == submissions && freed == before + 1);
            assert(ops[bad].waits == bad_waits);
            /* Test-only teardown of fake allocation; production must retain it. */
            if (bad_tx) {
                ops[bad].tx_buffer = NULL; /* Fixture alone releases quarantined ownership. */
                assert(!fake_free(&s->tx)); s->tx_held = false;
            }
            fatal = 0; /* Isolate deliberately corrupt ABI cases. */
        }
    }
    assert(freed == allocated);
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
        complete(s->tx_token, 0);
        progress_socket(fd, s);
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
    assert(s->rx_held && !s->rx_offset && !freed);
    assert(lem_read(fd, buf, 2) == 2 && !memcmp(buf, "ab", 2));
    assert(lem_read(fd, buf, sizeof(buf)) == 4 && !memcmp(buf, "cdef", 4));
    assert(!s->rx_held && freed == 1 && popped == 1);

    struct iovec iov[] = {{"abc", 3}, {"defghijkl", 9}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    assert(lem_sendmsg(fd, &msg, MSG_NOSIGNAL) == 7);
    assert(s->tx_held && s->tx_pending && pushed == 1 && !(readiness(s) & EV_WRITE));
    assert(!memcmp(s->tx.sga_segs[0].sgaseg_buf, "abcdefg", 7));
    for (int i = 0; i < 4; ++i) ERROR(lem_write(fd, "z", 1), EAGAIN);
    assert(pushed == 1 && freed == 1);
    complete(s->tx_token, EBUSY);
    ERROR(lem_write(fd, "z", 1), EAGAIN);
    assert(pushed == 2 && s->tx_held && s->tx_pending && freed == 1);
    complete(s->tx_token, 0);
    progress_socket(fd, s);
    assert(!s->tx_held && !s->tx_pending && freed == 2 && (readiness(s) & EV_WRITE));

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
    assert(s->eof && !s->rx_held && lem_read(fd, buf, 1) == 0);
    assert(event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE) == 1 && callbacks == 4);
    assert(!event_add(self, NULL));
    assert(!event_base_loop(base, EVLOOP_NONBLOCK | EVLOOP_ONCE) && callbacks == 5); /* EOF remains readable. */
    ERROR(lem_backend_add(base, fd, 0, EV_READ | EV_ET, NULL), EOPNOTSUPP);
    event_free(self);
    event_base_free(base); event_base_free(other);
    assert(!bases && !base_count);

    assert(lem_write(fd, "x", 1) == 1);
    complete(s->tx_token, ECONNRESET);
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
    complete(sockets[buffered].tx_token, ECONNRESET);
    assert(lem_read(buffered, buf, 2) == 2 && !memcmp(buf, "ta", 2));
    assert(lem_read(buffered, buf, sizeof(buf)) == 2 && !memcmp(buf, "il", 2));
    ERROR(lem_read(buffered, buf, 1), ECONNRESET);
    assert(freed == allocated);
    admission_checks();
    completion_drain_checks();
    room_checks();
    /* Malformed result identity is consumed once and quarantined, never retried. */
    ERROR(lem_accept(l, NULL, NULL), EAGAIN);
    accept_token = sockets[l].rx_token;
    complete(accept_token, 0);
    ops[accept_token].result.qr_qd++;
    ERROR(lem_accept(l, NULL, NULL), EPROTO);
    unsigned issued_before = issued;
    ERROR(lem_accept(l, NULL, NULL), EPROTO);
    assert(issued == issued_before && fatal == EPROTO && !ops[accept_token].live);
    printf("SIMULATED completion/eventop checks passed: %u tokens, %u waits, %u polls, %u SGAs freed; no native runtime claim\n",
           issued, waited, polled, freed);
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
        assert(!drain_retired() && admitted == admissions - !error && closes[fd] == 1);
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
    assert(!drain_retired());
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
        assert(!drain_retired() && !lem_backend_dispatch(other, &zero));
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
        assert(!drain_retired() && !sockets[fd].kind && closes[fd] == 1);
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
    for (int late = 0; late < 2; ++late) {
        unsigned admissions = admitted;
        int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
        linger_checks(listener);
        assert(!lem_listen(listener, 8));
        ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
        demi_qtoken_t token = sockets[listener].rx_token;
        int child = next_qd++;
        ops[token].result.qr_value.ares.qd = child;
        if (!late) { complete(token, 0); progress_socket(listener, &sockets[listener]); }
        assert(reserved == (unsigned)late && admitted == admissions + 2 - late);
        ERROR(lem_close(listener), ENOTSUP);
        if (late) {
            assert(!drain_retired() && closes[listener] == 1 && reserved == 1);
            complete(token, 0);
        }
        close_error[child] = ENOMEM;
        ERROR(drain_retired(), ENOMEM);
        assert(!reserved && admitted == admissions + 2 && ops[token].collected == 1);
        assert(sockets[child].orphan && sockets[child].retiring && closes[child] == 1);
        ERROR(lem_read(child, NULL, 0), EBADF);
        assert(!sockets[child].linger.l_onoff && sockets[child].linger.l_linger == 9);
        assert(!drain_retired() && ops[token].collected == 1 && closes[child] == 1);
    }
    /* Delivered children inherit disabled linger and outlive their listener. */
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    linger_checks(listener);
    assert(!lem_listen(listener, 8));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    demi_qtoken_t token = sockets[listener].rx_token;
    int child = next_qd++;
    ops[token].result.qr_value.ares.qd = child; complete(token, 0);
    assert(lem_accept(listener, NULL, NULL) == child);
    struct linger v; socklen_t len = sizeof(v);
    assert(!lem_getsockopt(child, SOL_SOCKET, SO_LINGER, &v, &len) && !v.l_onoff && v.l_linger == 9);
    ERROR(lem_close(listener), ENOTSUP);
    assert(!drain_retired() && lookup(child));
    assert(!lem_close(child) && !drain_retired() && !sockets[child].kind && closes[child] == 1);
    /* A genuine failed accept frees its child in the native coroutine. */
    listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    token = sockets[listener].rx_token;
    ERROR(lem_close(listener), ENOTSUP); complete(token, ECONNABORTED);
    assert(!drain_retired() && !reserved && sockets[listener].kind && ops[token].collected == 1);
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
        demi_qtoken_t rx = s->rx_token, tx = s->tx_token;
        receive(fd, "late"); ops[rx].ready = false;
        if (early) complete(tx, 0);
        unsigned before = freed, submissions = issued;
        assert(!lem_close(fd) && freed == before && !closes[fd]);
        assert(!drain_retired() && closes[fd] == (unsigned)early && s->rx_pending);
        assert(s->tx_held == !early && s->tx_pending == !early);
        assert(freed == before + (unsigned)early && issued == submissions);
        ops[rx].ready = true;
        if (!early) complete(tx, 0);
        free_error = ENOMEM;
        ERROR(drain_retired(), ENOMEM);
        assert(s->rx_held && s->tx_held == !early && closes[fd] == 1);
        free_error = 0;
        assert(!drain_retired() && !s->kind && freed == before + 2 && admitted == admissions - 1);
        assert(ops[rx].collected == 1 && ops[tx].collected == 1 && issued == submissions);
        assert(!drain_retired() && freed == before + 2 && closes[fd] == 1);
    }
    int fd = connected();
    ERROR(lem_read(fd, &buf, 1), EAGAIN); receive(fd, "buffered");
    assert(lem_recvfrom(fd, &buf, 1, MSG_PEEK, NULL, NULL) == 1);
    assert(!lem_close(fd) && sockets[fd].rx_held);
    ERROR(lem_read(fd, &buf, 1), EBADF);
    assert(!drain_retired() && !sockets[fd].kind && freed == allocated);
    /* One deferred close error must not starve another qd's completion. */
    int blocked = connected(), good = connected();
    assert(lem_write(blocked, "x", 1) == 1);
    ERROR(lem_read(good, &buf, 1), EAGAIN); receive(good, "tail");
    demi_qtoken_t rx = sockets[good].rx_token;
    assert(!lem_close(blocked) && !lem_close(good));
    complete(sockets[blocked].tx_token, 0); close_error[blocked] = EIO;
    ERROR(drain_retired(), EIO);
    assert(sockets[blocked].retiring && !sockets[good].kind && ops[rx].collected == 1);
    assert(freed == allocated && closes[blocked] == 1 && closes[good] == 1);
    assert(!drain_retired()); /* Never retry an ambiguously effective close. */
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
    ERROR(free_sga(&sockets[fd].tx), error);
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
    unsigned polls = polled, waits = waited, releases = freed, submissions = issued;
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
    assert(polled == polls && waited == waits && freed == releases && issued == submissions);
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
    assert(polled == polls && waited == waits && freed == releases && issued == submissions);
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
    assert(freed == allocated && admitted && !reserved);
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
    complete(sockets[buffered].tx_token, EBUSY);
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
    demi_qtoken_t accept = sockets[listener].rx_token;
    ops[accept].wait_error = EIO;
    int fd = connected();
    ERROR(lem_read(fd, &buf, 1), EAGAIN);
    assert(lem_write(fd, "x", 1) == 1);
    demi_qtoken_t rx = sockets[fd].rx_token, tx = sockets[fd].tx_token;
    receive(fd, "tail"); ops[tx].wait_error = EIO;
    int bad_rx = connected(), submission = connected();
    ERROR(lem_read(bad_rx, &buf, 1), EAGAIN);
    receive(bad_rx, "malformed");
    demi_qtoken_t malformed = sockets[bad_rx].rx_token;
    ops[malformed].result.qr_value.sga.sga_numsegs = 0;
    push_error = EIO;
    ERROR(lem_write(submission, "unclear", 7), EIO);
    push_error = 0;
    int corrupt = connected();
    assert(lem_write(corrupt, "x", 1) == 1);
    demi_qtoken_t bad = sockets[corrupt].tx_token;
    complete(bad, EBUSY); ++ops[bad].result.qr_qt;
    ERROR(lem_close(listener), ENOTSUP);
    assert(!lem_close(fd) && !lem_close(corrupt) && !lem_close(bad_rx) && !lem_close(submission));
    assert(!drain_retired());
    assert(sockets[listener].rx_quarantined && reserved == 1);
    assert(sockets[fd].tx_quarantined && sockets[fd].tx_held && ops[rx].collected == 1);
    assert(sockets[corrupt].tx_quarantined && sockets[corrupt].tx_held && ops[bad].collected == 1);
    assert(sockets[bad_rx].rx_held && sockets[bad_rx].rx_quarantined && ops[malformed].collected == 1);
    assert(sockets[submission].tx_held && !sockets[submission].tx_pending && !closes[submission]);
    unsigned waits = waited, submissions = pushed, releases = freed;
    assert(!drain_retired() && waited == waits && pushed == submissions && freed == releases);
    assert(fatal == EPROTO && admitted == 5 && reserved == 1);
    terminal_handoff_checks(fd);
    assert(!closes[fd] && closes[listener] == 1 && !closes[corrupt]);
    /* Test process exits holding quarantine; deliberately no fake production cancellation. */
    puts("SIMULATED quarantine retention checks passed; NOT native proof");
}

static demi_qtoken_t deferred_tx;
static void buffered_close_callback(evutil_socket_t fd, short events, void *arg)
{
    (void)arg;
    assert(events & EV_WRITE);
    assert(lem_write(fd, "prefix", 6) == 6);
    deferred_tx = sockets[fd].tx_token;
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
    assert(sockets[fd].tx_held && sockets[fd].tx_pending && !closes[fd] && freed == before);
    demi_qtoken_t retry = sockets[fd].tx_token;
    assert(retry != deferred_tx && !memcmp(sockets[fd].tx.sga_segs[0].sgaseg_buf, "prefix", 6));
    complete(retry, EBUSY);
    assert(!lem_backend_dispatch(base, &zero));
    assert(ops[retry].collected == 1 && pushed == submissions + 3 && !closes[fd] && freed == before);
    retry = sockets[fd].tx_token;
    complete(retry, 0);
    close_error[fd] = ENOMEM;
    ERROR(lem_backend_dispatch(base, &zero), ENOMEM);
    assert(sockets[fd].retiring && sockets[fd].close_started && closes[fd] == 1);
    assert(ops[retry].collected == 1 && !sockets[fd].tx_held && freed == before + 1);
    ERROR(lem_read(fd, NULL, 0), EBADF);
    event_free(self); event_free(peer); event_base_free(base);
    assert(!drain_retired() && sockets[fd].kind && closes[fd] == 1);
    assert(freed == before + 1 && pushed == submissions + 3);
}


/* Model original positive native errno and retained queues, not a real stack. */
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
    ERROR(lem_close(listener), ENOTSUP);
    assert(!bound_port[listener] && sockets[listener].retiring && closes[listener] == 1);
    assert(!event_pending(ev, EV_READ, NULL) && !(ev->ev_flags & EVLIST_ACTIVE));
    ERROR(lem_accept(listener, NULL, NULL), EBADF);
    ERROR(lem_listen(listener, 4), EBADF);
    ERROR(lem_bind(listener, (void *)&addr, sizeof(addr)), EBADF);
    ERROR(lem_close(listener), EBADF);
    ERROR(event_add(ev, NULL), EBADF);
    assert(!lem_close(unbound) && !lem_close(bound) && !bound_port[bound]);
    for (int i = 0; i < 3; ++i) assert(!drain_retired());
    assert(!sockets[unbound].kind && !sockets[bound].kind && sockets[listener].kind);
    assert(admitted == 1 && reserved == 1 && ops[accept].live && !ops[accept].collected);
    event_free(ev); event_base_free(base);
    /* Error values pass through unchanged, including unsupported native states. */
    const int errors[] = {EIO, ENOMEM, ENOTSUP, EBUSY, EBADF};
    for (unsigned i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
        int fd = connected();
        close_error[fd] = errors[i];
        ERROR(lem_close(fd), errors[i]);
        assert(sockets[fd].error == errors[i] && sockets[fd].retiring && closes[fd] == 1);
        ERROR(lem_close(fd), EBADF);
        assert(!drain_retired() && sockets[fd].kind && closes[fd] == 1);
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
    /* Native scheduler insertion can fail after allocating an unknown child. */
    assert(!lem_listen(candidate, 4));
    accept_error = EAGAIN;
    ERROR(lem_accept(candidate, NULL, NULL), EAGAIN);
    accept_error = 0;
    assert(reserved == 2 && !sockets[candidate].rx_pending);
    ERROR(lem_close(candidate), ENOTSUP);
    /* Undrained closed records, retained qds and unresolved/uncertain accepts
     * exhaust admission explicitly. */
    while (admitted + reserved < QD_COUNT) {
        int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
        assert(fd >= QD_FIRST && !lem_close(fd));
    }
    int next = next_qd;
    ERROR(lem_socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    assert(next_qd == next && next_qd == QD_END && admitted + reserved == QD_COUNT);
    /* Draining releases only the freed qds; native then reuses the oldest. */
    assert(!drain_retired() && admitted == 7 && reserved == 2);
    int again = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(again == unbound && reused == 1 && sockets[again].kind == SOCKET);
    assert(!sockets[again].retiring && !sockets[again].error && admitted == 8);
    assert(reserved == 2 && ops[accept].live && closes[listener] == 1);
    puts("SIMULATED original-close errors, retained and released queues/reservation and capacity passed; NOT native proof");
}

/* Model the current native close, not a real stack: it frees a connection's qd
 * and ends its pending POP with ECANCELED, keeps listener qds, and reuses freed
 * qds once fresh_qds distinct qds were handed out. */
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
    listener_close = 0; native_cancel = true;
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    struct event_base *base = event_base_new();
    assert(base);
    unsigned admissions = admitted;
    /* A closed record is released once its PUSH, FIN and cancelled POP completed. */
    int fd = connected();
    ERROR(lem_read(fd, &buf, 1), EAGAIN);
    assert(lem_write(fd, "x", 1) == 1);
    demi_qtoken_t rx = sockets[fd].rx_token, tx = sockets[fd].tx_token;
    assert(!lem_close(fd) && !closes[fd]);
    assert(!drain_retired() && !closes[fd] && sockets[fd].kind && admitted == admissions + 1);
    complete(tx, 0);
    assert(!drain_retired() && closes[fd] == 1 && sockets[fd].kind); /* POP not ended yet. */
    assert(!lem_backend_dispatch(base, &zero));
    assert(!sockets[fd].kind && admitted == admissions);
    assert(ops[rx].collected == 1 && ops[rx].result.qr_ret == ECANCELED && ops[tx].collected == 1);
    /* Never earlier: a freed qd's record outlives its outstanding POP. */
    native_cancel = false;
    fd = connected();
    ERROR(lem_read(fd, &buf, 1), EAGAIN);
    rx = sockets[fd].rx_token;
    assert(!lem_close(fd) && closes[fd] == 1);
    for (int i = 0; i < 3; ++i) assert(!drain_retired());
    assert(sockets[fd].kind && sockets[fd].rx_pending && admitted == admissions + 1);
    complete(rx, ECANCELED);
    assert(!drain_retired() && !sockets[fd].kind && ops[rx].collected == 1 && admitted == admissions);
    native_cancel = true;

    /* A full native table reuses a freed qd before any drain. A POP that ended
     * with ECANCELED or failed before close ends the closed record; it is not
     * an error of the socket or ACCEPT child that reuses the qd. */
    fresh_qds = 0; free_head = free_tail; /* Only the next closed qd is free. */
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
            demi_qtoken_t accept = sockets[listener].rx_token;
            ops[accept].result.qr_value.ares.qd = fake_qd(); /* Allocated at submission. */
            complete(accept, 0);
            again = lem_accept(listener, NULL, NULL);
            assert(again >= QD_FIRST && sockets[again].kind == CONNECTION);
            assert(!reserved && !sockets[listener].error);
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
        assert(!lem_close(again) && !drain_retired() && !s->kind && admitted == admissions);
    }

    /* More socket lifetimes than QD_COUNT through real libevent, at the
     * current native reuse threshold, half of them ACCEPT children. */
    fresh_qds = 1024;
    unsigned lifetimes = QD_COUNT + 512, reuses = reused, callbacks_before = release_callbacks;
    int highest = 0;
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
        if (fd > highest) highest = fd;
        struct event *ev = event_new(base, fd, EV_READ | EV_PERSIST, release_callback, NULL);
        assert(ev && !event_add(ev, NULL));
        assert(!event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK)); /* Arms the POP. */
        rx = sockets[fd].rx_token;
        assert(sockets[fd].rx_pending && ops[rx].live);
        if (i % 3) {
            receive(fd, "q");
            assert(!event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK));
            assert(sockets[fd].retiring && !closes[fd]);
            complete(sockets[fd].tx_token, 0);
        } else assert(!lem_close(fd)); /* Native cancels the outstanding POP. */
        event_free(ev);
        assert(!lem_backend_dispatch(base, &zero));
        assert(!sockets[fd].kind && closes[fd] == 1 && ops[rx].collected == 1);
        assert(admitted == admissions && !reserved && !fatal);
    }
    assert(release_callbacks - callbacks_before == lifetimes - (lifetimes + 2) / 3);
    assert(highest < QD_FIRST + fresh_qds && reused - reuses >= lifetimes - (unsigned)fresh_qds);
    assert(freed == allocated);

    /* Quarantined RX ownership (a failed wait, a malformed SGA) defers native
     * close: native keeps those qds and never hands them out again, so churn
     * past the reuse threshold never meets their retained records. */
    int kept[2];
    for (int i = 0; i < 2; ++i) {
        kept[i] = connected();
        ERROR(lem_read(kept[i], &buf, 1), EAGAIN);
        rx = sockets[kept[i]].rx_token;
        if (i) {
            receive(kept[i], "m");
            ops[rx].result.qr_value.sga.sga_numsegs = 0;
        } else ops[rx].wait_error = EIO;
        ERROR(lem_read(kept[i], &buf, 1), i ? EPROTO : EIO);
        assert(sockets[kept[i]].rx_quarantined && !lem_close(kept[i]));
    }
    /* Enough lifetimes to hand out every free qd, so also a freed kept one. */
    unsigned churn = 2 * (unsigned)fresh_qds, churn_reuses = reused;
    assert(churn > free_tail - free_head + 2);
    for (unsigned i = 0; i < churn; ++i) {
        fd = connected();
        assert(fd != kept[0] && fd != kept[1]);
        ERROR(lem_read(fd, &buf, 1), EAGAIN);
        rx = sockets[fd].rx_token;
        assert(!lem_close(fd)); /* Native cancels the outstanding POP. */
        assert(!lem_backend_dispatch(base, &zero));
        assert(!sockets[fd].kind && closes[fd] == 1 && ops[rx].collected == 1);
        assert(admitted == admissions + 2 && !fatal);
    }
    assert(reused - churn_reuses == churn);
    for (int i = 0; i < 2; ++i) {
        struct socket_state *s = &sockets[kept[i]];
        assert(s->kind == CONNECTION && s->retiring && s->rx_quarantined);
        assert(!s->close_started && !closes[kept[i]]);
    }
    printf("SIMULATED quarantined close checks passed: %u lifetimes past the reuse threshold, qds %d and %d never reused; NOT native proof\n",
           churn, kept[0], kept[1]);
    admissions = admitted; /* Quarantined records stay reserved until exit. */

    /* Native keeps a closed listener's qd: its record and ACCEPT reservation stay. */
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    assert(!lem_close(listener) && closes[listener] == 1);
    for (int i = 0; i < 3; ++i) assert(!drain_retired());
    assert(sockets[listener].kind == LISTENER && sockets[listener].retiring);
    assert(reserved == 1 && admitted == admissions);
    /* Never earlier, even if native reuses the qd: a record still owning a
     * token is retained and the adapter fails terminally instead. */
    native_cancel = false; fresh_qds = 0; free_head = free_tail;
    fd = connected();
    ERROR(lem_read(fd, &buf, 1), EAGAIN);
    rx = sockets[fd].rx_token;
    assert(!lem_close(fd));
    ERROR(lem_socket(AF_INET, SOCK_STREAM, 0), EOVERFLOW);
    assert(fatal == EOVERFLOW && sockets[fd].kind == CONNECTION && sockets[fd].rx_pending);
    assert(ops[rx].live && admitted == admissions + 1);
    event_base_free(base);
    printf("SIMULATED release checks passed: %u socket lifetimes over %d distinct qds (%u reused), %u callbacks; NOT native proof\n",
           lifetimes, next_qd - QD_FIRST, reused, release_callbacks);
}

/* Many connections, few of them ready: what one round of the event loop costs
 * the stack, and that nothing waits for a poll that nobody makes. */
enum { ROUND_CONNECTIONS = 256 };
static unsigned round_reads, round_errors, extra_waits;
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
    schedule(sockets[fd].tx_token, 0);
}
static void one_round(struct event_base *base, unsigned reads, unsigned errors)
{
    unsigned completions = 0, waits = waited;
    for (unsigned i = 1; i <= issued; ++i)
        completions += ops[i].live && (ops[i].ready || ops[i].scheduled);
    unsigned polls = polled, read = round_reads, failed = round_errors;
    assert(!event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK));
    if (polled != polls + 1) {
        fprintf(stderr, "SIMULATED: %u stack polls in one round, not 1\n", polled - polls);
        abort();
    }
    assert(round_reads == read + reads && round_errors == failed + errors);
    /* Pending tokens aren't looked at, but for the extra ones a case expects. */
    assert(waited - waits >= completions && waited - waits <= completions + extra_waits);
}
static void round_checks(void)
{
    listener_close = 0; native_cancel = true;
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
        for (int i = 0; i < 3; ++i) receive_on(fds[few[i]], "get", true);
        one_round(base, 3, 0);
        for (int i = 0; i < 3; ++i) assert(sockets[fds[few[i]]].tx_pending);
        one_round(base, 0, 0); /* Collects each PUSH and arms the next POP. */
        for (int i = 0; i < 3; ++i) {
            assert(!sockets[fds[few[i]]].tx_held && sockets[fds[few[i]]].rx_pending);
        }
    }
    /* All of them at once. */
    for (int i = 0; i < ROUND_CONNECTIONS; ++i) receive_on(fds[i], "get", true);
    one_round(base, ROUND_CONNECTIONS, 0);
    one_round(base, 0, 0);

    /* More completed tokens than one list holds, POPs and PUSHes of other
     * connections among them: none is missed. */
    static int extra[600];
    for (int i = 0; i < 600; ++i) {
        extra[i] = connected();
        assert(lem_write(extra[i], "x", 1) == 1);
        schedule(sockets[extra[i]].tx_token, 0);
    }
    for (int i = 0; i < ROUND_CONNECTIONS; ++i) receive_on(fds[i], "get", true);
    one_round(base, ROUND_CONNECTIONS, 0);
    for (int i = 0; i < 600; ++i) {
        assert(!sockets[extra[i]].tx_held);
        assert(!lem_close(extra[i]));
    }
    one_round(base, 0, 0);
    for (int i = 0; i < 600; ++i) assert(!sockets[extra[i]].kind);
    /* Tokens with the same low bits are told apart. */
    demi_qtoken_t low = sockets[fds[5]].rx_token;
    while ((issued + 2) % TOKEN_BITS != low % TOKEN_BITS) { /* A PUSH, then the POP. */
        demi_qtoken_t unused;
        assert(!issue(&unused, 0, DEMI_OPC_INVALID));
        ops[unused].live = false;
    }
    extra_waits = 1; /* The other token of a pair is looked at too. */
    receive_on(fds[6], "get", true);
    one_round(base, 1, 0);
    one_round(base, 0, 0);
    demi_qtoken_t alias = sockets[fds[6]].rx_token;
    assert(alias != low && alias % TOKEN_BITS == low % TOKEN_BITS);
    for (int i = 5; i < 7; ++i) {
        receive_on(fds[i], "get", true);
        one_round(base, 1, 0);
        one_round(base, 0, 0);
    }
    /* A failed look ends the wait with its error and loses nothing. */
    receive_on(fds[5], "get", true);
    native_ready_error = EIO;
    assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) == -1);
    native_ready_error = 0;
    one_round(base, 1, 0);
    one_round(base, 0, 0);

    /* A peer's reset reaches its own connection alone, whose record goes. */
    schedule(sockets[fds[7]].rx_token, ECONNRESET);
    receive_on(fds[8], "get", true);
    one_round(base, 1, 1);
    one_round(base, 0, 0);
    assert(!sockets[fds[7]].kind && closes[fds[7]] == 1 && admitted == admissions - 1);

    /* Close with a pending POP: native ends it in the next poll. */
    demi_qtoken_t rx = sockets[fds[9]].rx_token;
    assert(sockets[fds[9]].rx_pending && !lem_close(fds[9]) && closes[fds[9]] == 1);
    one_round(base, 0, 0);
    assert(!sockets[fds[9]].kind && ops[rx].collected == 1 && admitted == admissions - 2);

    /* Close with a pending PUSH too: the bytes go first, then the FIN. Closed
     * records are looked at in every round. */
    extra_waits += 2;
    rx = sockets[fds[10]].rx_token;
    assert(lem_write(fds[10], "last", 4) == 4);
    demi_qtoken_t tx = sockets[fds[10]].tx_token;
    assert(!lem_close(fds[10]) && !closes[fds[10]]);
    one_round(base, 0, 0);
    assert(!closes[fds[10]] && ops[tx].live); /* Not completed: not closed. */
    schedule(tx, 0);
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
    receive_on(fd, "get", true);
    assert(lem_read(fd, buf, sizeof(buf)) == 3 && !memcmp(buf, "get", 3) && polled == polls + 1);
    assert(lem_write(fd, "one", 3) == 3 && polled == polls + 1);
    ERROR(lem_write(fd, "two", 3), EAGAIN);
    assert(polled == polls + 2);
    schedule(sockets[fd].tx_token, 0);
    assert(lem_write(fd, "two", 3) == 3 && polled == polls + 3);
    schedule(sockets[fd].tx_token, ECONNRESET);
    ERROR(lem_write(fd, "three", 5), ECONNRESET);
    assert(polled == polls + 4 && !sockets[fd].tx_held);
    int listener = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(!lem_listen(listener, 8));
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    assert(polled == polls + 5);
    int child = fake_qd();
    ops[sockets[listener].rx_token].result.qr_value.ares.qd = child;
    schedule(sockets[listener].rx_token, 0);
    assert(lem_accept(listener, NULL, NULL) == child && polled == polls + 6);
    native_poll_error = EIO; /* A failed poll is the call's error. */
    ERROR(lem_accept(listener, NULL, NULL), EAGAIN);
    ERROR(lem_accept(listener, NULL, NULL), EIO);
    native_poll_error = 0;

    for (int i = 0; i < ROUND_CONNECTIONS; ++i) event_free(events[i]);
    event_base_free(base);
    assert(freed == allocated);
    printf("SIMULATED round checks passed: 1 stack poll per round, tokens looked at only once completed, at %d connections; NOT native proof\n",
           ROUND_CONNECTIONS);
}
