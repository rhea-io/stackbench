/* SIMULATED mTCP socket-mux contract, NOT native transport, DPDK or mTCP
 * engine evidence. Compiles the real adapter source (src/mtcp.c, with
 * src/backend_context.c linked beside it) against test doubles for the mTCP
 * API: one context whose socket table models the native error order, the
 * engine's state transitions and level-triggered readiness after native write
 * half-close (stacks/mtcp api.c, eventpoll.c RaisePendingStreamEvents and
 * tcp_in.h TCPTerminalEvents). The native engine itself is covered by
 * stacks.mtcp.tests.half-close; this checks that the adapter forwards each
 * call once and unchanged and passes native results and errno through. The
 * extra calls are the wait after an empty poll, a scalar retry when writev
 * hides an allocation failure, EPOLL_CTL_MOD for a socket that was reported
 * and not used, and the local address an accepted socket gets
 * (check_empty_poll, check_sendmsg, check_unread, check_names). A listener and
 * the epoll object are never closed natively: engine_ends. */
#include "../src/mtcp.c"
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)
#define UDATA UINT64_C(0xfedcba9876543210)
#define CTX ((mctx_t)(void *)&context_marker)
#define CALL(name) (++calls.name, ++calls.total)
enum { MAXC = 16 };
enum { IN = EPOLLIN, OUT = EPOLLOUT, RDHUP = EPOLLRDHUP, HUP = EPOLLHUP, ERR = EPOLLERR };
/* Native tcp_in.h state values. */
enum { CLOSED = 0, SYN_SENT = 2, ESTABLISHED = 4, FIN_WAIT_1, FIN_WAIT_2, CLOSE_WAIT,
       CLOSING, LAST_ACK, TIME_WAIT };

/* socket_mux.c helpers used by mux_init. */
int mux_backend, backend_argc;
char **backend_argv;
void pin_control_thread() {}
int construct_argv(struct mux_initializer *initializer)
{
    static char *argv[2];
    argv[0] = initializer->program;
    backend_argv = argv;
    backend_argc = 1;
    return 0;
}

/* ---- mTCP API doubles ------------------------------------------------------ */
static char context_marker;
static struct sim {
    int type, stream, state, error;     /* error: close reason as errno, 0 if orderly */
    int nonblock, abort_on_close, shut_wr, room, pending_accept;
    size_t accepted, fin_at;            /* bytes accepted for sending; FIN position */
    int no_memory, refill;
    size_t tx_cap;                      /* when > 0, max bytes before send buffer fills */
    int fins;                           /* FIN requests the engine acted on */
    char rx[32];
    size_t rx_len;
    char tx[64];
    size_t tx_len;
    int registered, reported;           /* reported: only used with reports_once */
    uint32_t interest;
    uint64_t data;
    struct sockaddr_in local;           /* socket_map.saddr */
    int bound;                          /* MTCP_ADDR_BIND */
} sim[MAXC];
/* The memory of each listener and epoll object, by descriptor. */
static struct { int type, freed, port; } engine_object[MAXC];
static int context_ended;
static struct {
    int init, getconf, create, affinitize, destroy, socket, nonblock, bind, connect, listen;
    int accept, close, getabort, abort, shutdown, getsockopt, setsockopt, name, read, recv;
    int write, writev, epoll_create, epoll_ctl, epoll_wait, total;
} calls;
static int last_fd = -1, last_how, abort_queue_full, rst_sent, released, flood, wait_error;
static int ctl_op, wait_maxevents, wait_timeout, wait_timeout_before;
/* What happens during the next wait, not at a poll with timeout 0. */
static int arrives_on = -1, interrupted_by;
static uint32_t ctl_events;
static uint64_t ctl_data;
static int flood_fd;
/* The authors' engine: a condition is reported once, until EPOLL_CTL_MOD or
 * new data. Without it, every wait looks at the buffers again. */
static int reports_once;

static int fail(int error) { errno = error; return -1; }
static void failed(const char *what, int fd)
{
    printf("FAILED: %s (descriptor %d, port %d)\n", what, fd, engine_object[fd].port);
    exit(1);
}
static struct sim *slot(mctx_t mctx, int fd)
{
    /* It frees the handle and leaves nothing that a call could still close. */
    if (context_ended && fd >= 0 && fd < MAXC)
        failed("mTCP was called with the context that mtcp_destroy_context_wait() freed", fd);
    assert(mctx == CTX);
    if (fd < 0 || fd >= MAXC || sim[fd].type == MTCP_SOCK_UNUSED) { errno = EBADF; return NULL; }
    return &sim[fd];
}
static int allocate(int type)
{
    for (int fd = 0; fd < MAXC; ++fd)
        if (sim[fd].type == MTCP_SOCK_UNUSED) {
            memset(&sim[fd], 0, sizeof(sim[fd]));
            sim[fd].type = type;
            sim[fd].room = 1;
            return fd;
        }
    return fail(ENFILE);
}
/* FreeSocket also drops the registration. */
static void release(int fd)
{
    if (sim[fd].type == MTCP_SOCK_STREAM && sim[fd].stream) ++released;
    memset(&sim[fd], 0, sizeof(sim[fd]));
}
/* RunMainLoop's end, once mtcp_destroy_context_wait() returned: InterruptApplication
 * locks the epoll object and looks at every listener that was ever installed. */
static void engine_ends(void)
{
    for (int fd = 0; fd < MAXC; ++fd)
        if (engine_object[fd].freed)
            failed(engine_object[fd].type == MTCP_SOCK_EPOLL ?
                   "mTCP's thread uses the epoll object that mux_close() freed" :
                   "mTCP's thread uses the listener that mux_close() freed", fd);
}
static int peer_finished(int state)
{
    return state == CLOSE_WAIT || state == CLOSING || state == LAST_ACK || state == TIME_WAIT;
}
/* TCPTerminalEvents. */
static uint32_t terminal_events(const struct sim *s)
{
    switch (s->state) {
    case CLOSE_WAIT: return MTCP_EPOLLIN | MTCP_EPOLLRDHUP;
    case CLOSING: case LAST_ACK: case TIME_WAIT: return MTCP_EPOLLIN | MTCP_EPOLLRDHUP | MTCP_EPOLLHUP;
    case CLOSED:
        return MTCP_EPOLLIN | MTCP_EPOLLRDHUP | MTCP_EPOLLHUP | (s->error ? MTCP_EPOLLERR : 0);
    default: return 0;
    }
}
/* RaisePendingStreamEvents, the level-triggered rescan; the interest always
 * includes ERR and HUP. OUT while the send buffer has room or once the
 * sending direction is shut down, whatever the room. The first edge of a
 * new end condition carries only its end bits, and mtcp_shutdown's OUT edge
 * is the same OUT; neither is modeled separately. */
static uint32_t readiness(const struct sim *s)
{
    if (s->type == MTCP_SOCK_LISTENER) return s->pending_accept ? s->interest & MTCP_EPOLLIN : 0;
    if (s->type != MTCP_SOCK_STREAM || !s->stream || (s->state < ESTABLISHED && s->state != CLOSED))
        return 0;
    uint32_t end = terminal_events(s), ready = s->interest & end & ~MTCP_EPOLLIN;
    if ((s->interest & MTCP_EPOLLIN) && (s->rx_len || (end & MTCP_EPOLLIN))) ready |= MTCP_EPOLLIN;
    if ((s->interest & MTCP_EPOLLOUT) && (s->room || s->shut_wr)) ready |= MTCP_EPOLLOUT;
    return ready;
}

static void fake_mtcp_sigint(int sig) { (void)sig; }
static void app_sigint(int sig) { (void)sig; }

int mtcp_init_main(int argc, char *argv[])
{
    CALL(init);
    assert(argc == 1 && argv && argv[0]);
    signal(SIGINT, fake_mtcp_sigint);
    return 0;
}
int mtcp_getconf(struct mtcp_conf *conf)
{
    CALL(getconf);
    memset(conf, 0, sizeof(*conf));
    conf->num_cores = 1;
    conf->max_concurrency = MAXC;
    return 0;
}
mctx_t mtcp_create_context(int cpu) { CALL(create); assert(cpu == 0); return CTX; }
int mtcp_core_affinitize(int cpu) { CALL(affinitize); assert(cpu == 0); return 0; }
int mtcp_destroy_context_wait(mctx_t mctx, unsigned timeout_ms)
{
    CALL(destroy);
    assert(mctx == CTX && timeout_ms == 5000);
    context_ended = 1;
    return 0;
}
int mtcp_getcpu(mctx_t mctx) { assert(mctx == CTX); return 0; }
int mtcp_getcpu_index(mctx_t mctx) { assert(mctx == CTX); return 0; }
int mtcp_set_port_affinity(int core, int16_t port) { (void)core; (void)port; return fail(ENOSYS); }

int mtcp_socket(mctx_t mctx, int domain, int type, int protocol)
{
    CALL(socket);
    assert(mctx == CTX);
    (void)protocol;
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    /* mTCP takes no SOCK_NONBLOCK or SOCK_CLOEXEC flags. */
    if (type != SOCK_STREAM) return fail(EINVAL);
    return allocate(MTCP_SOCK_STREAM);
}
int mtcp_setsock_nonblock(mctx_t mctx, int fd)
{
    CALL(nonblock);
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    s->nonblock = 1;
    return 0;
}
int mtcp_getsock_nonblock(mctx_t mctx, int fd)
{
    CALL(nonblock);
    struct sim *s = slot(mctx, fd);
    return s ? s->nonblock : -1;
}
int mtcp_bind(mctx_t mctx, int fd, const struct sockaddr *addr, socklen_t len)
{
    CALL(bind);
    assert(addr && len == sizeof(struct sockaddr_in));
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->bound || addr->sa_family != AF_INET) return fail(EINVAL);
    s->local = *(const struct sockaddr_in *)addr;
    s->bound = 1;
    return 0;
}
static int last_backlog;
int mtcp_listen(mctx_t mctx, int fd, int backlog)
{
    CALL(listen);
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (backlog <= 0 || backlog > MAXC) return fail(EINVAL);
    assert(s->type == MTCP_SOCK_STREAM && !s->stream);
    last_backlog = backlog;
    s->type = MTCP_SOCK_LISTENER;
    engine_object[fd].type = MTCP_SOCK_LISTENER;
    engine_object[fd].port = ntohs(s->local.sin_port);
    return 0;
}
static const struct sockaddr_in client = {.sin_family = AF_INET, .sin_port = 0x50c3 /* 50000 */,
                                          .sin_addr.s_addr = 0x02010a0a /* 10.10.1.2 */};
int mtcp_accept(mctx_t mctx, int fd, struct sockaddr *addr, socklen_t *len)
{
    CALL(accept);
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    assert(s->type == MTCP_SOCK_LISTENER);
    if (!s->pending_accept) return fail(EAGAIN);
    int child = allocate(MTCP_SOCK_STREAM);
    if (child < 0) return -1;
    --s->pending_accept;
    sim[child].stream = 1;
    sim[child].state = ESTABLISHED;
    /* As mTCP: the client's address, also as the socket's own. */
    sim[child].local = client;
    if (addr && len) {
        memcpy(addr, &client, sizeof(client));
        *len = sizeof(client);
    }
    return child;
}
int mtcp_connect(mctx_t mctx, int fd, const struct sockaddr *addr, socklen_t len)
{
    CALL(connect);
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->type != MTCP_SOCK_STREAM) return fail(ENOTSOCK);
    if (!addr) return fail(EFAULT);
    assert(len == sizeof(struct sockaddr_in));
    if (s->stream) return fail(s->state >= ESTABLISHED || s->state == CLOSED ? EISCONN : EALREADY);
    assert(s->nonblock); /* blocking connect is not modeled */
    s->stream = 1;
    s->state = SYN_SENT;
    return fail(EINPROGRESS);
}
int mtcp_getsockname(mctx_t mctx, int fd, struct sockaddr *addr, socklen_t *len)
{
    CALL(name);
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->type != MTCP_SOCK_STREAM && s->type != MTCP_SOCK_LISTENER) return fail(ENOTSOCK);
    memcpy(addr, &s->local, sizeof(s->local));
    *len = sizeof(s->local);
    return 0;
}
int mtcp_getpeername(mctx_t mctx, int fd, struct sockaddr *addr, socklen_t *len)
{
    CALL(name);
    (void)addr; (void)len;
    return slot(mctx, fd) ? fail(ENOSYS) : -1;
}
int mtcp_getsockopt(mctx_t mctx, int fd, int level, int optname, void *optval, socklen_t *optlen)
{
    CALL(getsockopt);
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->type != MTCP_SOCK_STREAM && s->type != MTCP_SOCK_LISTENER) return fail(ENOTSOCK);
    if (level != SOL_SOCKET || optname != SO_ERROR || s->type != MTCP_SOCK_STREAM) return fail(ENOSYS);
    /* GetSocketError: EINPROGRESS while connecting, the end error once
     * CLOSED, without consuming it. */
    if (!s->stream) return fail(EBADF);
    *(int *)optval = s->state == SYN_SENT ? EINPROGRESS : s->state == CLOSED ? s->error : 0;
    *optlen = sizeof(int);
    return 0;
}
int mtcp_setsockopt(mctx_t mctx, int fd, int level, int optname, const void *optval, socklen_t optlen)
{
    CALL(setsockopt);
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->type != MTCP_SOCK_STREAM && s->type != MTCP_SOCK_LISTENER) return fail(ENOTSOCK);
    if (level == SOL_SOCKET && optname == SO_LINGER && s->type == MTCP_SOCK_STREAM) {
        assert(optlen >= sizeof(struct linger));
        if (((const struct linger *)optval)->l_onoff) s->abort_on_close = 1;
    }
    return 0;
}
int mtcp_getsock_abort(mctx_t mctx, int fd)
{
    CALL(getabort);
    struct sim *s = slot(mctx, fd);
    return s ? s->abort_on_close : -1;
}
int mtcp_abort(mctx_t mctx, int fd)
{
    CALL(abort);
    last_fd = fd;
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->type != MTCP_SOCK_STREAM) return fail(ENOTSOCK);
    if (!s->stream) return fail(ENOTCONN);
    /* AbortStream resets a connection the peer may still use. */
    if (s->state >= ESTABLISHED && s->state <= CLOSE_WAIT) ++rst_sent;
    /* The descriptor is freed even if the engine handoff then fails. */
    release(fd);
    return abort_queue_full ? fail(EAGAIN) : 0;
}
int mtcp_close(mctx_t mctx, int fd)
{
    CALL(close);
    last_fd = fd;
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    int rc = 0;
    if (s->type == MTCP_SOCK_LISTENER || s->type == MTCP_SOCK_EPOLL) engine_object[fd].freed = 1;
    if (s->type == MTCP_SOCK_STREAM && !s->stream) {
        rc = fail(ENOTCONN); /* CloseStreamSocket; FreeSocket still runs */
    } else if (s->type == MTCP_SOCK_STREAM && !s->shut_wr &&
               (s->state == ESTABLISHED || s->state == CLOSE_WAIT)) {
        s->fin_at = s->accepted;
        ++s->fins;
    }
    release(fd);
    return rc;
}
int mtcp_shutdown(mctx_t mctx, int fd, int how)
{
    CALL(shutdown);
    last_fd = fd;
    last_how = how;
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->type != MTCP_SOCK_STREAM && s->type != MTCP_SOCK_LISTENER) return fail(ENOTSOCK);
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) return fail(EINVAL);
    if (how != SHUT_WR) return fail(EOPNOTSUPP);
    if (s->type != MTCP_SOCK_STREAM || !s->stream || s->state < ESTABLISHED) return fail(ENOTCONN);
    if (s->shut_wr) return 0;
    s->shut_wr = 1;
    /* The engine: FIN after all data accepted so far. */
    s->fin_at = s->accepted;
    ++s->fins;
    if (s->state == ESTABLISHED) s->state = FIN_WAIT_1;
    else if (s->state == CLOSE_WAIT) s->state = LAST_ACK;
    return 0;
}
/* StreamSendError, then the send buffer. */
static ssize_t accept_data(mctx_t mctx, int fd, const char *buf, size_t len)
{
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->type != MTCP_SOCK_STREAM) return fail(ENOTSOCK);
    if (!s->stream) return fail(ENOTCONN);
    if (s->state == CLOSED) return fail(s->error == ECONNRESET ? ECONNRESET : EPIPE);
    if (s->shut_wr) return fail(EPIPE);
    if (s->state != ESTABLISHED && s->state != CLOSE_WAIT) return fail(ENOTCONN);
    if (!s->room) return fail(EAGAIN);
    if (s->no_memory) return fail(ENOMEM);
    if (s->tx_cap) {
        if (len > s->tx_cap) len = s->tx_cap;
        s->tx_cap -= len;
        if (!s->tx_cap) s->room = 0;
    }
    if (buf && s->tx_len + len <= sizeof(s->tx)) {
        memcpy(s->tx + s->tx_len, buf, len);
        s->tx_len += len;
    }
    s->accepted += len;
    return len;
}
ssize_t mtcp_write(mctx_t mctx, int fd, const char *buf, size_t len)
{
    CALL(write);
    assert(buf && len);
    return accept_data(mctx, fd, buf, len);
}
int mtcp_writev(mctx_t mctx, int fd, const struct iovec *iov, int count)
{
    CALL(writev);
    int total = 0;
    for (int i = 0; i < count; ++i) {
        if (!iov[i].iov_len) continue;
        int n = accept_data(mctx, fd, iov[i].iov_base, iov[i].iov_len);
        if (n < 0) {
            if (total) break;
            if (errno == ENOMEM) return sim[fd].nonblock ? fail(EAGAIN) : 0;
            if (errno == EAGAIN && sim[fd].refill) sim[fd].room = 1;
            return -1;
        }
        total += n;
        if ((size_t)n < iov[i].iov_len) break;
    }
    return total;
}
/* Buffered data first, then end of input: 0 after the peer's FIN or an
 * orderly end, the error after a failure. */
static ssize_t take(mctx_t mctx, int fd, char *buf, size_t len)
{
    struct sim *s = slot(mctx, fd);
    if (!s) return -1;
    if (s->type != MTCP_SOCK_STREAM) return fail(ENOTSOCK);
    if (!s->stream || !((s->state >= ESTABLISHED && s->state <= TIME_WAIT) || s->state == CLOSED))
        return fail(ENOTCONN);
    if (!s->rx_len) {
        if (peer_finished(s->state)) return 0;
        if (s->state == CLOSED) return s->error ? fail(s->error) : 0;
        assert(s->nonblock); /* blocking reads are not modeled */
        return fail(EAGAIN);
    }
    size_t n = len < s->rx_len ? len : s->rx_len;
    memcpy(buf, s->rx, n);
    memmove(s->rx, s->rx + n, s->rx_len - n);
    s->rx_len -= n;
    return n;
}
ssize_t mtcp_read(mctx_t mctx, int fd, char *buf, size_t len) { CALL(read); return take(mctx, fd, buf, len); }
ssize_t mtcp_recv(mctx_t mctx, int fd, char *buf, size_t len, int flags)
{
    CALL(recv);
    assert(!flags);
    return take(mctx, fd, buf, len);
}
int mtcp_epoll_create(mctx_t mctx, int size)
{
    CALL(epoll_create);
    assert(mctx == CTX);
    /* Room for every event of every descriptor of the context. */
    assert(size == MAXC * 3);
    int fd = allocate(MTCP_SOCK_EPOLL);
    if (fd >= 0) engine_object[fd].type = MTCP_SOCK_EPOLL;
    return fd;
}
int mtcp_epoll_ctl(mctx_t mctx, int ep, int op, int fd, struct mtcp_epoll_event *event)
{
    CALL(epoll_ctl);
    assert(mctx == CTX);
    if (ep < 0 || ep >= MAXC || fd < 0 || fd >= MAXC || sim[ep].type == MTCP_SOCK_UNUSED)
        return fail(EBADF);
    if (sim[ep].type != MTCP_SOCK_EPOLL || (!event && op != MTCP_EPOLL_CTL_DEL)) return fail(EINVAL);
    struct sim *s = &sim[fd];
    ctl_op = op;
    if (op == MTCP_EPOLL_CTL_DEL) {
        if (!s->registered) return fail(ENOENT);
        s->registered = 0;
        s->interest = 0;
        return 0;
    }
    if (op == MTCP_EPOLL_CTL_ADD ? s->registered : !s->registered)
        return fail(op == MTCP_EPOLL_CTL_ADD ? EEXIST : ENOENT);
    ctl_events = event->events;
    ctl_data = event->data.u64;
    s->registered = 1;
    s->interest = event->events | MTCP_EPOLLERR | MTCP_EPOLLHUP;
    s->data = event->data.u64;
    s->reported = 0;
    return 0;
}
static void peer_data(int fd, const char *data);
int mtcp_epoll_wait(mctx_t mctx, int ep, struct mtcp_epoll_event *events, int maxevents, int timeout)
{
    static const uint32_t bits[] = {MTCP_EPOLLIN, MTCP_EPOLLOUT | MTCP_EPOLLERR | MTCP_EPOLLHUP,
                                    MTCP_EPOLLIN | MTCP_EPOLLRDHUP, MTCP_EPOLLHUP};
    CALL(epoll_wait);
    assert(mctx == CTX);
    wait_maxevents = maxevents;
    wait_timeout_before = wait_timeout;
    wait_timeout = timeout;
    if (wait_error) return fail(wait_error);
    if (timeout && interrupted_by) {
        int error = interrupted_by;
        interrupted_by = 0;
        return fail(error);
    }
    if (timeout && arrives_on >= 0) {
        peer_data(arrives_on, "abc");
        arrives_on = -1;
    }
    if (ep < 0 || ep >= MAXC || sim[ep].type != MTCP_SOCK_EPOLL) return fail(EBADF);
    if (flood) {
        for (int i = 0; i < maxevents; ++i) {
            events[i].events = bits[i % 4];
            events[i].data.u64 = (uint64_t)flood_fd;
        }
        return maxevents;
    }
    int n = 0;
    for (int fd = 0; fd < MAXC && n < maxevents; ++fd) {
        uint32_t ready = sim[fd].registered ? readiness(&sim[fd]) : 0;
        if (!ready || (reports_once && sim[fd].reported)) continue;
        sim[fd].reported = 1;
        events[n].events = ready;
        events[n].data.u64 = sim[fd].data;
        ++n;
    }
    return n;
}

/* ---- the simulated peer, as the engine sees its segments --------------------- */
static void peer_establish(int fd) { assert(sim[fd].state == SYN_SENT); sim[fd].state = ESTABLISHED; }
static void peer_data(int fd, const char *data)
{
    size_t n = strlen(data);
    assert(sim[fd].state == ESTABLISHED || sim[fd].state == FIN_WAIT_1 || sim[fd].state == FIN_WAIT_2);
    assert(sim[fd].rx_len + n <= sizeof(sim[fd].rx));
    memcpy(sim[fd].rx + sim[fd].rx_len, data, n);
    sim[fd].rx_len += n;
    sim[fd].reported = 0;
}
static void peer_fin(int fd)
{
    int *state = &sim[fd].state;
    *state = *state == ESTABLISHED ? CLOSE_WAIT : *state == FIN_WAIT_1 ? CLOSING :
             *state == FIN_WAIT_2 ? TIME_WAIT : -1;
    assert(*state >= 0);
}
static void peer_ack_fin(int fd)
{
    int *state = &sim[fd].state;
    assert(sim[fd].fins == 1);
    *state = *state == FIN_WAIT_1 ? FIN_WAIT_2 : *state == CLOSING ? TIME_WAIT :
             *state == LAST_ACK ? CLOSED : -1;
    assert(*state >= 0);
}
/* A reset; while connecting, a refusal. The stream stays held until close. */
static void peer_rst(int fd)
{
    assert(sim[fd].stream && sim[fd].state != CLOSED);
    sim[fd].error = sim[fd].state == SYN_SENT ? ECONNREFUSED : ECONNRESET;
    sim[fd].state = CLOSED;
}

/* ---- checks through the adapter ------------------------------------------------ */
static int so_error(int fd)
{
    int error = -1;
    socklen_t len = sizeof(error);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && len == sizeof(error));
    return error;
}
static int connecting(void)
{
    int fd = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    assert(fd >= 0 && sim[fd].nonblock);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_connect(fd, (struct sockaddr *)&addr, sizeof(addr)), EINPROGRESS);
    assert(so_error(fd) == EINPROGRESS);
    return fd;
}
static int connected(void)
{
    int fd = connecting();
    peer_establish(fd);
    assert(!so_error(fd));
    return fd;
}
static void watch(int ep, int fd, uint32_t interest)
{
    struct epoll_event ev = {.events = interest, .data.u64 = UDATA ^ (uint64_t)fd};
    int before = calls.epoll_ctl;
    int op = sim[fd].registered ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
    assert(!mux_epoll_ctl(ep, op, fd, &ev));
    assert(calls.epoll_ctl == before + 1 && ctl_op == op);
    /* The engine gets the descriptor; the caller's data comes back in ready(). */
    assert(ctl_events == interest && ctl_data == (uint64_t)fd);
}
/* Readiness of the only registered descriptor, 0 if none. */
static uint32_t ready(int ep, int fd)
{
    struct epoll_event out[2];
    int n = mux_epoll_wait(ep, out, 2, 0);
    assert(n == 0 || n == 1);
    if (!n) return 0;
    assert(out[0].data.u64 == (UDATA ^ (uint64_t)fd));
    return out[0].events;
}
/* One native close releases the connection; no abort replaces it. */
static void close_released(int ep, int fd)
{
    int closes = calls.close, aborts = calls.abort, before = released;
    assert(!mux_close(fd));
    assert(calls.close == closes + 1 && calls.abort == aborts && last_fd == fd);
    assert(sim[fd].type == MTCP_SOCK_UNUSED && released == before + 1);
    assert(!ready(ep, fd));
    struct epoll_event ev = {.events = EPOLLIN};
    ERROR(mux_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev), ENOENT);
    ERROR(mux_write(fd, "x", 1), EBADF);
    ERROR(mux_shutdown(fd, SHUT_WR), EBADF);
    ERROR(mux_close(fd), EBADF);
}

static int setup(void)
{
    static char program[] = "simulated";
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EPERM); /* no owner context yet */
    ERROR(mux_epoll_create1(0), EPERM);
    assert(!calls.total);
    struct sigaction prev_int, cur_int;
    assert(sigaction(SIGINT, NULL, &prev_int) == 0);
    assert(signal(SIGINT, app_sigint) != SIG_ERR);
    struct mux_initializer init = {.program = program};
    assert(!mux_init(&init) && calls.init == 1 && mux_backend == MUX_BACKEND_MTCP);
    assert(sigaction(SIGINT, NULL, &cur_int) == 0 && cur_int.sa_handler == app_sigint);
    assert(sigaction(SIGINT, &prev_int, NULL) == 0);
    struct mtcp_thread_initializer worker = {.index = 0};
    assert(!mux_thread_init(&worker) && mtcp_context == CTX && mux_context_index() == 0);
    assert(calls.create == 1 && calls.affinitize == 1);
    int ep = mux_epoll_create1(EPOLL_CLOEXEC);
    assert(ep >= 0 && sim[ep].type == MTCP_SOCK_EPOLL && calls.epoll_create == 1);
    return ep;
}

/* SHUT_WR: one native mtcp_shutdown per call, FIN after the data accepted
 * before it, EPIPE on every send path, reception until the peer's FIN. */
static void check_shutdown(int ep)
{
    char buf[16], a[2], b[8];
    struct iovec tx[2] = {{.iov_base = "wor", .iov_len = 3}, {.iov_base = "ld", .iov_len = 2}};
    struct iovec rx[2] = {{.iov_base = a, .iov_len = sizeof(a)}, {.iov_base = b, .iov_len = sizeof(b)}};
    struct msghdr msg = {.msg_iov = tx, .msg_iovlen = 2};
    int fd = connected();
    watch(ep, fd, IN | OUT | RDHUP);
    assert(ready(ep, fd) == OUT);
    assert(mux_write(fd, "hello", 5) == 5 && mux_writev(fd, tx, 2) == 5);
    int total = calls.total;
    assert(!mux_shutdown(fd, SHUT_WR));
    assert(calls.total == total + 1 && calls.shutdown == 1 && last_fd == fd && last_how == SHUT_WR);
    /* Not substituted by a close or abort: the connection stays open. */
    assert(!calls.close && !calls.abort && sim[fd].type == MTCP_SOCK_STREAM);
    assert(sim[fd].state == FIN_WAIT_1 && sim[fd].fins == 1 && sim[fd].fin_at == 10);
    /* A repeat is forwarded once as well and succeeds without another FIN. */
    assert(!mux_shutdown(fd, SHUT_WR));
    assert(calls.total == total + 2 && calls.shutdown == 2 && sim[fd].fins == 1);
    ERROR(mux_write(fd, "x", 1), EPIPE);
    ERROR(mux_send(fd, "x", 1, 0), EPIPE);
    ERROR(mux_writev(fd, tx, 2), EPIPE);
    ERROR(mux_sendmsg(fd, &msg, 0), EPIPE);
    assert(sim[fd].accepted == 10);
    /* FIN_WAIT_1: OUT, IN for data, never HUP. */
    assert(ready(ep, fd) == OUT);
    ERROR(mux_recv(fd, buf, sizeof(buf), 0), EAGAIN);
    peer_data(fd, "abc");
    assert(ready(ep, fd) == (IN | OUT));
    assert(mux_recv(fd, buf, sizeof(buf), 0) == 3 && !memcmp(buf, "abc", 3));
    /* FIN_WAIT_2 once the peer acknowledged our FIN: still no HUP. */
    peer_ack_fin(fd);
    assert(sim[fd].state == FIN_WAIT_2 && ready(ep, fd) == OUT);
    peer_data(fd, "defg");
    assert(ready(ep, fd) == (IN | OUT));
    assert(mux_readv(fd, rx, 2) == 4 && !memcmp(a, "de", 2) && !memcmp(b, "fg", 2));
    ERROR(mux_read(fd, buf, sizeof(buf)), EAGAIN);
    /* The peer's FIN closes both directions (TIME_WAIT): HUP now. */
    peer_fin(fd);
    assert(sim[fd].state == TIME_WAIT && ready(ep, fd) == (IN | RDHUP | HUP | OUT));
    assert(!mux_read(fd, buf, sizeof(buf)) && !so_error(fd));
    assert(!mux_shutdown(fd, SHUT_WR) && sim[fd].fins == 1);
    close_released(ep, fd);
    puts("SIMULATED: SHUT_WR forwarded once per call to mtcp_shutdown(ctx, fd, SHUT_WR) with no "
         "close or abort in its place, repeat returns 0 without a second FIN, FIN after all "
         "accepted data, EPIPE on write/send/writev/sendmsg, data received in FIN_WAIT_1/2 (OUT, "
         "IN for data, no HUP), end of input with HUP after the peer's FIN, close releases");
}

/* Everything but SHUT_WR on a live connection is rejected explicitly. */
static void check_rejections(int ep)
{
    static const int invalid[] = {-1, 3, 4, INT_MAX, INT_MIN};
    struct sockaddr_in addr = {.sin_family = AF_INET};
    int fd = connected(), total = calls.total, shutdowns = calls.shutdown, closes = calls.close;
    ERROR(mux_shutdown(fd, SHUT_RD), EOPNOTSUPP);
    assert(last_fd == fd && last_how == SHUT_RD);
    ERROR(mux_shutdown(fd, SHUT_RDWR), EOPNOTSUPP);
    assert(last_how == SHUT_RDWR);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        ERROR(mux_shutdown(fd, invalid[i]), EINVAL);
        assert(last_how == invalid[i]);
    }
    assert(calls.total == total + 7 && calls.shutdown == shutdowns + 7 && calls.close == closes);
    assert(!sim[fd].shut_wr && !sim[fd].fins && sim[fd].state == ESTABLISHED);
    assert(mux_write(fd, "ok", 2) == 2);
    /* Native descriptor and connection checks pass through. */
    ERROR(mux_shutdown(-1, SHUT_WR), EBADF);
    ERROR(mux_shutdown(MAXC, SHUT_WR), EBADF);
    ERROR(mux_shutdown(ep, SHUT_WR), ENOTSOCK);
    int idle = mux_socket(AF_INET, SOCK_STREAM, 0);
    ERROR(mux_shutdown(idle, SHUT_WR), ENOTCONN);
    int pending = connecting();
    ERROR(mux_shutdown(pending, SHUT_WR), ENOTCONN);
    int listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(!mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)) && !mux_listen(listener, MAXC * 4));
    assert(last_backlog == MAXC);
    ERROR(mux_shutdown(listener, SHUT_WR), ENOTCONN);
    /* An accepted connection half-closes like a connected one. */
    sim[listener].pending_accept = 1;
    int child = mux_accept(listener, NULL, NULL);
    assert(child >= 0 && !mux_shutdown(child, SHUT_WR) && sim[child].state == FIN_WAIT_1);
    assert(sim[child].fins == 1 && !sim[child].fin_at);
    assert(!mux_close(child) && sim[child].type == MTCP_SOCK_UNUSED);
    /* Native close reports ENOTCONN for a socket that never connected, after
     * releasing it. */
    ERROR(mux_close(idle), ENOTCONN);
    assert(!mux_close(pending) && !mux_close(listener));
    assert(sim[idle].type == MTCP_SOCK_UNUSED && sim[pending].type == MTCP_SOCK_UNUSED);
    close_released(ep, fd);
    puts("SIMULATED: SHUT_RD/SHUT_RDWR rejected with EOPNOTSUPP and other values with EINVAL, each "
         "forwarded once without changing the connection; EBADF/ENOTSOCK/ENOTCONN passed through");
}

/* The native readiness table, as each delivery reports it. */
static void check_readiness(int ep)
{
    char buf[8];
    /* RDHUP only when requested; HUP only once both directions are closed. */
    int fd = connected();
    watch(ep, fd, IN | OUT);
    peer_fin(fd);
    assert(sim[fd].state == CLOSE_WAIT && ready(ep, fd) == (IN | OUT));
    assert(!mux_read(fd, buf, sizeof(buf)));
    assert(mux_write(fd, "late", 4) == 4);
    assert(!mux_shutdown(fd, SHUT_WR) && sim[fd].state == LAST_ACK && sim[fd].fin_at == 4);
    assert(ready(ep, fd) == (IN | HUP | OUT));
    peer_ack_fin(fd);
    /* Orderly CLOSED, held until close: HUP without ERR. */
    assert(sim[fd].state == CLOSED && ready(ep, fd) == (IN | HUP | OUT));
    assert(!mux_read(fd, buf, sizeof(buf)) && !so_error(fd));
    ERROR(mux_write(fd, "x", 1), EPIPE);
    watch(ep, fd, IN | RDHUP);
    assert(ready(ep, fd) == (IN | RDHUP | HUP));
    watch(ep, fd, RDHUP);
    assert(ready(ep, fd) == (RDHUP | HUP));
    watch(ep, fd, 0);
    assert(ready(ep, fd) == HUP);
    close_released(ep, fd);

    /* FIN_WAIT_1 then the peer's FIN (CLOSING), then TIME_WAIT. */
    fd = connected();
    watch(ep, fd, IN | OUT | RDHUP);
    assert(!mux_shutdown(fd, SHUT_WR) && ready(ep, fd) == OUT);
    peer_fin(fd);
    assert(sim[fd].state == CLOSING && ready(ep, fd) == (IN | RDHUP | HUP | OUT));
    peer_ack_fin(fd);
    assert(sim[fd].state == TIME_WAIT && ready(ep, fd) == (IN | RDHUP | HUP | OUT));
    close_released(ep, fd);

    /* A full send buffer: no OUT, and the adapter adds none. Our SHUT_WR
     * makes it writable on every wait, as on Linux, while writes fail with
     * EPIPE. */
    fd = connected();
    watch(ep, fd, OUT);
    assert(ready(ep, fd) == OUT);
    sim[fd].room = 0;
    assert(!ready(ep, fd));
    ERROR(mux_write(fd, "x", 1), EAGAIN);
    assert(!mux_shutdown(fd, SHUT_WR) && sim[fd].state == FIN_WAIT_1);
    assert(ready(ep, fd) == OUT && ready(ep, fd) == OUT);
    ERROR(mux_write(fd, "x", 1), EPIPE);
    close_released(ep, fd);

    /* Reset, with and without our SHUT_WR: ERR|HUP, data, then ECONNRESET. */
    for (int shut = 0; shut < 2; ++shut) {
        fd = connected();
        watch(ep, fd, IN | RDHUP);
        if (shut) assert(!mux_shutdown(fd, SHUT_WR));
        peer_data(fd, "abc");
        assert(ready(ep, fd) == IN);
        peer_rst(fd);
        assert(ready(ep, fd) == (IN | RDHUP | HUP | ERR));
        assert(so_error(fd) == ECONNRESET && so_error(fd) == ECONNRESET); /* not consumed */
        assert(mux_recv(fd, buf, sizeof(buf), 0) == 3 && !memcmp(buf, "abc", 3));
        ERROR(mux_recv(fd, buf, sizeof(buf), 0), ECONNRESET);
        ERROR(mux_read(fd, buf, sizeof(buf)), ECONNRESET);
        ERROR(mux_write(fd, "x", 1), ECONNRESET);
        ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
        watch(ep, fd, 0);
        assert(ready(ep, fd) == (HUP | ERR)); /* always registered */
        close_released(ep, fd);
    }

    /* Refused connect: ERR|HUP, SO_ERROR and recv report ECONNREFUSED. */
    fd = connecting();
    watch(ep, fd, IN | RDHUP);
    assert(!ready(ep, fd));
    peer_rst(fd);
    assert(ready(ep, fd) == (IN | RDHUP | HUP | ERR));
    watch(ep, fd, OUT); /* a connect-completion registration */
    assert((ready(ep, fd) & (ERR | HUP)) == (ERR | HUP));
    assert(so_error(fd) == ECONNREFUSED);
    ERROR(mux_recv(fd, buf, sizeof(buf), 0), ECONNREFUSED);
    ERROR(mux_write(fd, "x", 1), EPIPE);
    ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
    close_released(ep, fd);
    puts("SIMULATED: readiness passed through: no OUT with a full send buffer, then OUT on every "
         "wait after SHUT_WR with it still full; no HUP in FIN_WAIT_1 or CLOSE_WAIT, HUP once "
         "both directions closed (LAST_ACK, CLOSING, TIME_WAIT, orderly CLOSED), RDHUP only when "
         "requested, ERR|HUP on reset (with and without SHUT_WR; SO_ERROR not consumed, recv "
         "returning buffered data before ECONNRESET) and on refusal (SO_ERROR and recv "
         "ECONNREFUSED)");
}

/* SO_LINGER {1,0}: one native abort, which releases the descriptor itself. */
static void check_abort(int ep)
{
    struct linger abort_close = {1, 0}, timed = {1, 5}, off = {0, 0};
    int fd = connected();
    watch(ep, fd, IN | OUT | RDHUP);
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &abort_close, sizeof(abort_close)));
    assert(sim[fd].abort_on_close);
    assert(mux_write(fd, "data", 4) == 4 && !mux_shutdown(fd, SHUT_WR));
    int closes = calls.close, aborts = calls.abort, resets = rst_sent, before = released;
    assert(!mux_close(fd));
    assert(calls.abort == aborts + 1 && calls.close == closes && rst_sent == resets + 1);
    assert(sim[fd].type == MTCP_SOCK_UNUSED && released == before + 1 && !ready(ep, fd));
    /* A second close reaches native close, which reports EBADF. */
    ERROR(mux_close(fd), EBADF);
    assert(calls.close == ++closes);

    /* After a reset: released, no second reset. */
    fd = connected();
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &abort_close, sizeof(abort_close)));
    peer_rst(fd);
    assert(!mux_close(fd));
    assert(calls.abort == aborts + 2 && calls.close == closes && rst_sent == resets + 1);
    assert(sim[fd].type == MTCP_SOCK_UNUSED);

    /* A failed engine handoff (EAGAIN) still released the descriptor: no
     * close follows on a descriptor the engine may hand out again. */
    fd = connected();
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &abort_close, sizeof(abort_close)));
    abort_queue_full = 1;
    ERROR(mux_close(fd), EAGAIN);
    abort_queue_full = 0;
    assert(calls.abort == aborts + 3 && calls.close == closes && sim[fd].type == MTCP_SOCK_UNUSED);

    /* Without a connection (ENOTCONN) native close releases the socket. */
    fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &abort_close, sizeof(abort_close)));
    ERROR(mux_close(fd), ENOTCONN);
    assert(calls.abort == aborts + 4 && calls.close == closes + 1 && last_fd == fd);
    assert(sim[fd].type == MTCP_SOCK_UNUSED);

    /* Timed linger is not implemented; linger off without abort is a no-op. */
    fd = connected();
    int total = calls.total, sets = calls.setsockopt;
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &timed, sizeof(timed)), ENOTSUP);
    assert(calls.total == total);
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &off, sizeof(off)) && !sim[fd].abort_on_close);
    assert(calls.setsockopt == sets);
    close_released(ep, fd);
    puts("SIMULATED: SO_LINGER {1,0} close: one mtcp_abort (RST unless already reset), descriptor "
         "released also on EAGAIN without a following mtcp_close; ENOTCONN falls back to mtcp_close");
}

/* Interest and events are copied field by field, at most 512 per wait. */
static void check_events(int ep)
{
    static const uint32_t bits[] = {EPOLLIN, EPOLLOUT | EPOLLERR | EPOLLHUP, EPOLLIN | EPOLLRDHUP, EPOLLHUP};
    static const int limits[] = {64, 65, 256, 511, 512, 513};
    struct epoll_event out[513], sentinel;
    memset(&sentinel, 0xa5, sizeof(sentinel));
    flood_fd = connected();
    watch(ep, flood_fd, IN);
    flood = 1;
    for (size_t j = 0; j < sizeof(limits) / sizeof(limits[0]); ++j) {
        int waits = calls.epoll_wait;
        int n = limits[j] > 512 ? 512 : limits[j];
        memset(out, 0xa5, sizeof(out));
        assert(mux_epoll_wait(ep, out, limits[j], 7) == n);
        assert(calls.epoll_wait == waits + 1 && wait_maxevents == n && wait_timeout == 7);
        for (int i = 0; i < n; ++i)
            assert(out[i].events == bits[i % 4] && out[i].data.u64 == (UDATA ^ (uint64_t)flood_fd));
        assert(!memcmp(&out[n], &sentinel, sizeof(sentinel)));
    }
    flood = 0;
    assert(!mux_close(flood_fd));
    wait_error = EINTR;
    ERROR(mux_epoll_wait(ep, out, 4, -1), EINTR);
    wait_error = 0;
    assert(wait_timeout == -1 && wait_maxevents == 4);
    int total = calls.total;
    ERROR(mux_epoll_wait(ep, out, 0, 0), EINVAL);
    ERROR(mux_epoll_wait(ep, NULL, 1, 0), EFAULT);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET | EPOLLONESHOT,
                             .data.u64 = UDATA};
    ERROR(mux_epoll_ctl(ep, 99, 0, &ev), EINVAL);
    ERROR(mux_epoll_ctl(ep, EPOLL_CTL_ADD, 0, NULL), EFAULT);
    assert(calls.total == total);
    int fd = connected();
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) && ctl_op == EPOLL_CTL_ADD);
    assert(ctl_events == ev.events && ctl_data == (uint64_t)fd);
    ERROR(mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev), EEXIST);
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL) && ctl_op == EPOLL_CTL_DEL && !sim[fd].registered);
    close_released(ep, fd);
    puts("SIMULATED: epoll interest forwarded unchanged; events and data.u64 converted field by "
         "field, at most 512 per native wait; native wait errors passed through");
}

/* A poll with timeout 0 that finds nothing waits once, 1 ms, for the engine on
 * this core and hands on what the wait finds. No other call waits twice. */
static void check_empty_poll(int ep)
{
    struct epoll_event out[2];
    char buf[8];
    int fd = connected();
    watch(ep, fd, IN);

    int waits = calls.epoll_wait;
    assert(!mux_epoll_wait(ep, out, 2, 0));
    assert(calls.epoll_wait == waits + 2 && !wait_timeout_before && wait_timeout == 1);
    assert(wait_maxevents == 2);

    /* Data arrives during the wait: the same call returns it. */
    waits = calls.epoll_wait;
    arrives_on = fd;
    assert(mux_epoll_wait(ep, out, 2, 0) == 1);
    assert(out[0].events == IN && out[0].data.u64 == (UDATA ^ (uint64_t)fd));
    assert(calls.epoll_wait == waits + 2 && !wait_timeout_before && wait_timeout == 1);

    /* Ready at the poll: no wait. */
    waits = calls.epoll_wait;
    assert(mux_epoll_wait(ep, out, 2, 0) == 1 && out[0].events == IN);
    assert(calls.epoll_wait == waits + 1 && !wait_timeout);
    assert(mux_recv(fd, buf, sizeof(buf), 0) == 3);

    /* A signal ends the wait, which the caller didn't ask for: an empty poll.
     * Any other error is the caller's. */
    waits = calls.epoll_wait;
    interrupted_by = EINTR;
    assert(!mux_epoll_wait(ep, out, 2, 0) && calls.epoll_wait == waits + 2);
    interrupted_by = EINVAL;
    ERROR(mux_epoll_wait(ep, out, 2, 0), EINVAL);
    assert(calls.epoll_wait == waits + 4);

    /* A failed poll and the caller's own waits are one call each. */
    waits = calls.epoll_wait;
    wait_error = EBADF;
    ERROR(mux_epoll_wait(ep, out, 2, 0), EBADF);
    wait_error = 0;
    assert(calls.epoll_wait == waits + 1 && !wait_timeout);
    assert(!mux_epoll_wait(ep, out, 2, 1) && calls.epoll_wait == waits + 2 && wait_timeout == 1);
    assert(!mux_epoll_wait(ep, out, 2, 10) && calls.epoll_wait == waits + 3 && wait_timeout == 10);
    interrupted_by = EINTR;
    ERROR(mux_epoll_wait(ep, out, 2, 10), EINTR);
    assert(calls.epoll_wait == waits + 4);
    close_released(ep, fd);
    puts("SIMULATED: an empty poll with timeout 0 waits once for 1 ms and returns what the wait "
         "finds; a poll with events, a failed one and a caller's own wait are one native call");
}

/* An engine that reports a condition once: what the application didn't read is
 * asked for again before the next wait, and nothing else is. */
static void check_unread(int ep)
{
    char buf[8];
    int fd = connected(), ctls;
    reports_once = 1;
    watch(ep, fd, IN);
    peer_data(fd, "abc");
    ctls = calls.epoll_ctl;
    assert(ready(ep, fd) == IN && calls.epoll_ctl == ctls);
    /* As memcached: the first event is taken without a read. */
    assert(ready(ep, fd) == IN && calls.epoll_ctl == ctls + 1);
    assert(ctl_op == EPOLL_CTL_MOD && ctl_events == IN && ctl_data == (uint64_t)fd);
    assert(mux_read(fd, buf, sizeof(buf)) == 3);
    assert(!ready(ep, fd) && calls.epoll_ctl == ctls + 1);

    /* An application that reads at every event never pays for a question. */
    for (int i = 0; i < 4; ++i) {
        peer_data(fd, "abc");
        assert(ready(ep, fd) == IN && mux_recv(fd, buf, sizeof(buf), 0) == 3);
    }
    assert(!ready(ep, fd) && calls.epoll_ctl == ctls + 1);

    /* The same for OUT, until the application writes. */
    watch(ep, fd, OUT);
    ctls = calls.epoll_ctl;
    assert(ready(ep, fd) == OUT && ready(ep, fd) == OUT && calls.epoll_ctl == ctls + 1);
    assert(mux_write(fd, "x", 1) == 1);
    assert(!ready(ep, fd) && calls.epoll_ctl == ctls + 1);

    /* Edge-triggered: once is right. */
    watch(ep, fd, IN | EPOLLET);
    peer_data(fd, "abc");
    ctls = calls.epoll_ctl;
    assert(ready(ep, fd) == IN && !ready(ep, fd) && calls.epoll_ctl == ctls);

    /* Closed with data unread: the descriptor may belong to another socket. */
    watch(ep, fd, IN);
    ctls = calls.epoll_ctl;
    assert(ready(ep, fd) == IN && !mux_close(fd));
    assert(!ready(ep, fd) && calls.epoll_ctl == ctls);
    reports_once = 0;
    puts("SIMULATED: a socket reported and not read or written is asked for again with one "
         "EPOLL_CTL_MOD before the next wait; none after a read or write, for EPOLLET or a close");
}

/* mux_sendmsg: stop on partial write, skip zero-length iovecs, propagate errors. */
static void check_sendmsg(int ep)
{
    int fd = connected();
    int writes = calls.write, vectors = calls.writev;

    /* NULL msghdr or non-empty NULL msg_iov fails with EFAULT without calling mtcp_write. */
    struct msghdr bad = {.msg_iov = NULL, .msg_iovlen = 1};
    ERROR(mux_sendmsg(fd, NULL, 0), EFAULT);
    ERROR(mux_sendmsg(fd, &bad, 0), EFAULT);
    assert(calls.write == writes);

    /* Empty msg_iovlen or all-zero-length iovecs return 0 without calling mtcp_write. */
    struct msghdr empty = {.msg_iov = NULL, .msg_iovlen = 0};
    assert(mux_sendmsg(fd, &empty, 0) == 0);
    struct iovec zeroes[] = {{NULL, 0}, {(void *)"x", 0}};
    struct msghdr zero_msg = {.msg_iov = zeroes, .msg_iovlen = 2};
    assert(mux_sendmsg(fd, &zero_msg, 0) == 0);
    assert(calls.write == writes && calls.writev == vectors);

    /* Partial write on first iovec stops immediately: next iovec is not sent. */
    struct iovec partial_iov[] = {{(void *)"hello", 5}, {(void *)"world", 5}};
    struct msghdr partial_msg = {.msg_iov = partial_iov, .msg_iovlen = 2};
    sim[fd].no_memory = 1;
    ERROR(mux_sendmsg(fd, &partial_msg, 0), ENOMEM);
    sim[fd].nonblock = 0;
    ERROR(mux_sendmsg(fd, &partial_msg, 0), ENOMEM);
    assert(calls.writev == vectors + 2 && calls.write == writes + 2 && !sim[fd].accepted);
    sim[fd].nonblock = 1;
    sim[fd].no_memory = 0;
    sim[fd].tx_cap = 3;
    assert(mux_sendmsg(fd, &partial_msg, 0) == 3);
    assert(calls.writev == vectors + 3 && calls.write == writes + 2);
    assert(sim[fd].accepted == 3 && sim[fd].tx_len == 3 && !memcmp(sim[fd].tx, "hel", 3));
    vectors = calls.writev;
    writes = calls.write;

    /* Partial write on a later iovec returns accumulated bytes and stops before the tail iovec. */
    sim[fd].room = 1;
    sim[fd].tx_cap = 5;
    sim[fd].tx_len = 0;
    struct iovec partial_mid_iov[] = {{(void *)"ab", 2}, {(void *)"cdefg", 5}, {(void *)"hij", 3}};
    struct msghdr partial_mid_msg = {.msg_iov = partial_mid_iov, .msg_iovlen = 3};
    assert(mux_sendmsg(fd, &partial_mid_msg, 0) == 5);
    assert(calls.writev == vectors + 1 && calls.write == writes);
    assert(sim[fd].tx_len == 5 && !memcmp(sim[fd].tx, "abcde", 5));
    vectors = calls.writev;

    /* Leading, middle, and trailing zero-length iovecs are skipped; non-empty iovecs are sent. */
    sim[fd].room = 1;
    sim[fd].tx_cap = 0;
    sim[fd].tx_len = 0;
    struct iovec skip_iov[] = {
        {NULL, 0},
        {(void *)"foo", 3},
        {NULL, 0},
        {(void *)"bar", 3},
        {(void *)"ignored", 0},
    };
    struct msghdr skip_msg = {.msg_iov = skip_iov, .msg_iovlen = 5};
    assert(mux_sendmsg(fd, &skip_msg, 0) == 6);
    assert(calls.writev == vectors + 1 && calls.write == writes);
    assert(sim[fd].tx_len == 6 && !memcmp(sim[fd].tx, "foobar", 6));
    vectors = calls.writev;

    /* First non-empty iovec fails: returns -1 with errno preserved and stops. */
    sim[fd].room = 0;
    struct iovec fail_first_iov[] = {{NULL, 0}, {(void *)"ab", 2}, {(void *)"cd", 2}};
    struct msghdr fail_first_msg = {.msg_iov = fail_first_iov, .msg_iovlen = 3};
    ERROR(mux_sendmsg(fd, &fail_first_msg, 0), EAGAIN);
    assert(calls.writev == vectors + 1 && calls.write == writes + 1 && sim[fd].tx_len == 6);
    sim[fd].refill = 1;
    sim[fd].tx_cap = 1;
    assert(mux_sendmsg(fd, &fail_first_msg, 0) == 1);
    assert(sim[fd].tx_len == 7 && !memcmp(sim[fd].tx, "foobara", 7));
    sim[fd].refill = 0;
    vectors = calls.writev;
    writes = calls.write;

    /* Later iovec fails with EAGAIN after earlier bytes were sent: returns accumulated len. */
    sim[fd].room = 1;
    sim[fd].tx_cap = 2;
    sim[fd].tx_len = 0;
    struct iovec fail_later_iov[] = {{(void *)"xy", 2}, {(void *)"zw", 2}};
    struct msghdr fail_later_msg = {.msg_iov = fail_later_iov, .msg_iovlen = 2};
    assert(mux_sendmsg(fd, &fail_later_msg, 0) == 2);
    assert(calls.writev == vectors + 1 && calls.write == writes);
    assert(sim[fd].tx_len == 2 && !memcmp(sim[fd].tx, "xy", 2));

    /* Error propagation after SHUT_WR (EPIPE) on first non-empty iovec. */
    assert(!mux_shutdown(fd, SHUT_WR));
    ERROR(mux_sendmsg(fd, &fail_first_msg, 0), EPIPE);
    assert(calls.write == writes && sim[fd].tx_len == 2);
    peer_rst(fd);
    ERROR(mux_sendmsg(fd, &fail_first_msg, 0), ECONNRESET);
    assert(calls.write == writes && sim[fd].tx_len == 2);

    close_released(ep, fd);
    puts("SIMULATED: mux_sendmsg stops on partial writes, skips zero-length iovecs, returns -1 "
         "with errno on first error, and returns accumulated bytes when a later iovec hits EAGAIN");
}

/* An accepted connection's own address is that of the listener it came through,
 * not the client's, and stays so once the listener is closed. A closed listener
 * reports nothing. */
static struct sockaddr_in address(const char *ip, int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    assert(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    return a;
}
static void expect_name(int fd, struct sockaddr_in want)
{
    char got_ip[INET_ADDRSTRLEN], want_ip[INET_ADDRSTRLEN];
    struct sockaddr_in got = {0};
    socklen_t len = sizeof(got);
    assert(!mux_getsockname(fd, (struct sockaddr *)&got, &len) && len == sizeof(got));
    if (got.sin_family == AF_INET && got.sin_port == want.sin_port && got.sin_addr.s_addr == want.sin_addr.s_addr)
        return;
    inet_ntop(AF_INET, &got.sin_addr, got_ip, sizeof(got_ip));
    inet_ntop(AF_INET, &want.sin_addr, want_ip, sizeof(want_ip));
    printf("FAILED: a connection accepted on %s:%d has the local address %s:%d (family %d)\n", want_ip,
           ntohs(want.sin_port), got_ip, ntohs(got.sin_port), got.sin_family);
    exit(1);
}
static void check_names(int ep)
{
    const struct sockaddr_in at[] = {address("10.10.1.1", 4420), address("10.10.1.9", 4421), address("0.0.0.0", 53)};
    enum { N = sizeof(at) / sizeof(at[0]) };
    int listener[N], fd[N];
    for (int i = 0; i < N; ++i) {
        listener[i] = mux_socket(AF_INET, SOCK_STREAM, 0);
        assert(!mux_bind(listener[i], (const struct sockaddr *)&at[i], sizeof(at[i])) && !mux_listen(listener[i], 4));
    }
    for (int i = 0; i < N; ++i) {
        struct sockaddr_in peer = {0};
        socklen_t len = sizeof(peer);
        sim[listener[i]].pending_accept = 1;
        fd[i] = mux_accept(listener[i], (struct sockaddr *)&peer, &len);
        assert(fd[i] >= 0 && len == sizeof(peer) && !memcmp(&peer, &client, sizeof(peer)));
    }
    for (int i = 0; i < N; ++i) {
        expect_name(listener[i], at[i]);
        expect_name(fd[i], at[i]);
    }
    watch(ep, listener[0], IN);
    sim[listener[0]].pending_accept = 1;
    assert(ready(ep, listener[0]) == IN);
    for (int i = 0; i < N; ++i) assert(!mux_close(listener[i]));
    struct epoll_event out;
    if (mux_epoll_wait(ep, &out, 1, 0)) failed("a closed listener still reports a connection", listener[0]);
    for (int i = 0; i < N; ++i) {
        expect_name(fd[i], at[i]);
        assert(!mux_close(fd[i]));
    }
    puts("SIMULATED: an accepted connection has its listener's address and port; a closed listener reports nothing");
}

/* Closing the network epoll clears every native interest; fini waits for
 * the engine's pending closes. The engine keeps its objects to its end. */
static void teardown(int ep)
{
    int fd = connected();
    watch(ep, fd, IN);
    int ctls = calls.epoll_ctl, closes = calls.close;
    assert(!mux_close(ep));
    assert(calls.epoll_ctl == ctls + MAXC - 1 && !sim[fd].registered);
    int again = mux_epoll_create1(0);
    assert(again >= 0 && !mux_close(again));
    assert(!mux_close(fd));
    for (int i = 0; i < MAXC; ++i) assert(sim[i].type != MTCP_SOCK_STREAM);
    assert(!mux_fini() && calls.destroy == 1 && !mtcp_context && mux_context_index() < 0);
    engine_ends();
    assert(calls.close == closes + 1);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), EPERM);
}

int main(int argc, char **argv)
{
    (void)argv;
    assert(argc == 1);
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("SIMULATED: mTCP socket-mux adapter (src/mtcp.c) against mTCP API test doubles modeled "
         "on native write half-close; no mTCP engine, DPDK, NIC or packets");
    int ep = setup();
    check_shutdown(ep);
    check_rejections(ep);
    check_readiness(ep);
    check_abort(ep);
    check_events(ep);
    check_empty_poll(ep);
    check_unread(ep);
    check_sendmsg(ep);
    check_names(ep);
    teardown(ep);
    puts("SIMULATED: mTCP socket-mux half-close contract checks passed");
    return 0;
}
