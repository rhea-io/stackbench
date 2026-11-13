/* SIMULATED write half-close and readiness contract, not IX, DPDK or NIC
 * evidence. Compiles the real adapter source against doubles of the IX
 * socket-layer calls it forwards to; IX is never initialized. The doubles
 * keep each connection's state and readiness bits as stacks/ix/sockets does
 * with its native SHUT_WR (sock.c ix_sock_shutdown, send_errno, recv_eof,
 * ix_sock_fail, ix_sock_close; events.c on_tcp_sent, on_tcp_dead) and, as
 * epoll.c ix_sock_epoll_ctl and ix_sock_poll do, report only the registered
 * events plus ERR. They show what the adapter must add or leave untouched;
 * the native behavior itself is covered by stacks.ix.default.tests.half-close.
 * Expected readiness is Linux's tcp_poll result for the same state and
 * interest, with ERR and HUP always reported (reference values written here,
 * not measured). */
#include "../src/ix.c"
#include <assert.h>
#include <stdio.h>
#include <sys/uio.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)
/* Engine-local IX descriptors: a slot plus coreid * 32768. */
enum { CORE = 1, BASE = CORE * 32768, SLOTS = 8 };
enum { UNUSED, EPOLL, CONN };

int mux_backend;
int backend_argc;
char **backend_argv;
int construct_argv(struct mux_initializer *initializer) { abort(); }
int mux_context_init(int index) { abort(); }
int mux_context_fini(void) { abort(); }
int mux_context_index(void) { return 0; } /* an initialized owner */

/* One socket-layer object (struct socket); conn.status is split into flags. */
static struct sim {
    int type, connecting, connected, failed;
    int rx_closed, tx_closed, fin_pending; /* CONN_RX_CLOSED, CONN_TX_CLOSED, CONN_TX_SHUT_PENDING */
    int released;                          /* FD_RELEASED: closed, still draining */
    int error;                             /* reported once by SO_ERROR, recv or send */
    size_t unacked, unread;                /* send_buf_len, receive queue */
    char rx[64];
    uint32_t ep_events;                    /* raised by the native state */
    int registered, epoll;
    uint32_t mask;                         /* registered events | EPOLLERR */
    epoll_data_t data;
} sim[SLOTS];
/* Calls into IX, native FIN-only segments and native full closes. */
static int shutdowns, last_how, last_fd, fins, closes, tcp_closes, ctl_op;
static uint32_t ctl_events; /* events as the adapter passed them */
static char trace[64];      /* connection calls in order */

static int fail(int error) { errno = error; return -1; }
static void log_call(char call, int fd)
{
    size_t n = strlen(trace);
    assert(n + 1 < sizeof(trace));
    trace[n] = call;
    trace[n + 1] = '\0';
    last_fd = fd;
}
static struct sim *lookup(int fd, int type)
{
    if (fd < BASE || fd >= BASE + SLOTS) return NULL;
    struct sim *s = &sim[fd - BASE];
    return s->type == type && !s->released ? s : NULL;
}
static struct sim *conn(int fd) { struct sim *s = lookup(fd, CONN); assert(s); return s; }
static int alloc(int type)
{
    for (int i = 0; i < SLOTS; ++i)
        if (sim[i].type == UNUSED) { sim[i] = (struct sim){.type = type}; return BASE + i; }
    return fail(ENOMEM);
}
/* ix_epoll_set; polling is level-triggered on ep_events. */
static void raise_events(struct sim *s, uint32_t events) { s->ep_events |= events; }
/* ix_sock_fail: buffered data stays readable, then the error. */
static void native_fail(struct sim *s, int error)
{
    s->connecting = s->connected = 0;
    s->failed = s->rx_closed = s->tx_closed = 1;
    s->fin_pending = 0;
    s->error = error;
    raise_events(s, EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP);
}

/* Dataplane events. on_tcp_connected(RET_OK): */
static void net_established(int fd)
{
    struct sim *s = conn(fd);
    assert(s->connecting);
    s->connecting = 0; s->connected = 1;
    raise_events(s, EPOLLOUT);
}
/* on_tcp_recv: */
static void net_data(int fd, const char *data)
{
    struct sim *s = conn(fd);
    size_t n = strlen(data);
    assert(s->connected && !s->rx_closed && s->unread + n <= sizeof(s->rx));
    memcpy(s->rx + s->unread, data, n);
    s->unread += n;
    raise_events(s, EPOLLIN);
}
/* on_tcp_sent: all accepted data acknowledged; a pending SHUT_WR sends its
 * FIN, a closed socket's drain ends in the native close. */
static void net_ack(int fd)
{
    struct sim *s = &sim[fd - BASE];
    assert(s->type == CONN && s->unacked);
    s->unacked = 0;
    if (s->released) { ++tcp_closes; *s = (struct sim){0}; return; }
    if (s->fin_pending) { s->fin_pending = 0; ++fins; }
}
/* on_tcp_dead(rst=0): end of input; HUP only once both directions are closed. */
static void net_fin(int fd)
{
    struct sim *s = conn(fd);
    assert(s->connected && !s->rx_closed);
    s->rx_closed = 1;
    raise_events(s, EPOLLIN | EPOLLRDHUP | (s->tx_closed ? EPOLLHUP : 0));
}
/* on_tcp_dead(rst=1): a reset answering the SYN refuses the connection. */
static void net_reset(int fd)
{
    struct sim *s = conn(fd);
    assert(s->connecting || s->connected);
    native_fail(s, s->connecting ? ECONNREFUSED : ECONNRESET);
}

/* Native socket-layer doubles. IX itself never starts. */
int ix_init_global(int argc, char *argv[]) { abort(); }
int ix_init_thread(int batch_depth, int index) { abort(); }
int ix_close_wait(long timeout_ms) { abort(); }
int ix_get_coreid(void) { return CORE; }
int ix_bind(int fd, const struct sockaddr *addr, socklen_t len) { abort(); }
int ix_listen(int fd, int backlog) { abort(); }
int ix_accept(int fd, struct sockaddr *addr, socklen_t *len) { abort(); }
int ix_fcntl(int fd, int cmd, va_list args) { abort(); }
int ix_setsockopt(int fd, int level, int name, const void *val, socklen_t len) { abort(); }
int ix_getsockname(int fd, struct sockaddr *addr, socklen_t *len) { abort(); }
int ix_getpeername(int fd, struct sockaddr *addr, socklen_t *len) { abort(); }
ssize_t ix_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *src, socklen_t *n) { abort(); }
ssize_t ix_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *dst,
                  socklen_t n) { abort(); }

int ix_socket(int domain, int type, int protocol)
{
    assert(domain == AF_INET && type == (SOCK_STREAM | SOCK_NONBLOCK) && !protocol);
    return alloc(CONN);
}
int ix_epoll_create(int size) { assert(size > 0); return alloc(EPOLL); }
int ix_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    log_call('c', fd);
    struct sim *s = lookup(fd, CONN);
    if (!s) return fail(EBADF);
    assert(addr && len == sizeof(struct sockaddr_in) && !s->connecting && !s->connected);
    s->connecting = 1;
    return fail(EINPROGRESS);
}
/* ix_sock_shutdown: native write half-close only. */
int ix_shutdown(int fd, int how)
{
    ++shutdowns; last_how = how;
    log_call('S', fd);
    struct sim *s = lookup(fd, CONN);
    if (!s) return fail(EBADF);
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) return fail(EINVAL);
    if (how != SHUT_WR) return fail(EOPNOTSUPP);
    if (!s->connected) return fail(ENOTCONN);
    if (s->tx_closed) return 0;
    s->tx_closed = 1;
    raise_events(s, EPOLLOUT | (s->rx_closed ? EPOLLHUP : 0));
    /* The FIN follows every accepted byte, as its own segment. */
    if (s->unacked) s->fin_pending = 1; else ++fins;
    return 0;
}
/* send_simple, sendmsg_simple: accepted data waits for its ACK. */
static ssize_t native_send(int fd, size_t len)
{
    log_call('s', fd);
    struct sim *s = lookup(fd, CONN);
    if (!s) return fail(EBADF);
    if (s->failed) { int error = s->error; s->error = 0; return fail(error ? error : EPIPE); }
    if (!s->connected) return fail(ENOTCONN);
    if (s->tx_closed) return fail(EPIPE);
    s->unacked += len;
    return len;
}
ssize_t ix_send(int fd, const void *buf, size_t len, int flags)
{
    assert(buf && flags == MSG_NOSIGNAL);
    return native_send(fd, len);
}
ssize_t ix_write(int fd, const void *buf, size_t count) { assert(buf); return native_send(fd, count); }
ssize_t ix_writev(int fd, const struct iovec *iov, int iovcnt)
{
    size_t len = 0;
    for (int i = 0; i < iovcnt; ++i) len += iov[i].iov_len;
    return native_send(fd, len);
}
ssize_t ix_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    assert(flags == MSG_NOSIGNAL);
    return ix_writev(fd, msg->msg_iov, msg->msg_iovlen);
}
/* recv_simple: buffered data, then the pending error once, then 0. */
static ssize_t native_recv(int fd, void *buf, size_t len)
{
    log_call('r', fd);
    struct sim *s = lookup(fd, CONN);
    if (!s) return fail(EBADF);
    if (!s->connected && !s->failed) return fail(ENOTCONN);
    if (!len) return 0;
    if (!s->unread) {
        if (!s->rx_closed) return fail(EAGAIN);
        int error = s->error;
        s->error = 0;
        return error ? fail(error) : 0;
    }
    size_t n = len < s->unread ? len : s->unread;
    memcpy(buf, s->rx, n);
    memmove(s->rx, s->rx + n, s->unread - n);
    s->unread -= n;
    /* EPOLLIN stays raised once the receive side is closed. */
    if (!s->unread && !s->rx_closed) s->ep_events &= ~EPOLLIN;
    return n;
}
ssize_t ix_recv(int fd, void *buf, size_t len, int flags) { assert(!flags); return native_recv(fd, buf, len); }
ssize_t ix_read(int fd, void *buf, size_t count) { return native_recv(fd, buf, count); }
ssize_t ix_recvmsg(int fd, struct msghdr *msg, int flags)
{
    assert(!flags && msg->msg_iovlen == 1);
    return native_recv(fd, msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len);
}
int ix_getsockopt(int fd, int level, int name, void *val, socklen_t *len)
{
    log_call('o', fd);
    struct sim *s = lookup(fd, CONN);
    if (!s) return fail(EBADF);
    assert(level == SOL_SOCKET && name == SO_ERROR && *len >= sizeof(int));
    int error = s->error;
    s->error = 0;
    memcpy(val, &error, sizeof(error));
    *len = sizeof(error);
    return 0;
}
/* ix_fd_close: the descriptor is released at once. ix_sock_close drops the
 * registrations, supersedes a pending SHUT_WR and closes natively once the
 * data in flight is acknowledged. */
int ix_close(int fd)
{
    ++closes;
    log_call('X', fd);
    struct sim *s = lookup(fd, EPOLL);
    if (s) {
        for (int i = 0; i < SLOTS; ++i)
            if (sim[i].registered && sim[i].epoll == fd) sim[i].registered = 0;
        *s = (struct sim){0};
        return 0;
    }
    if (!(s = lookup(fd, CONN))) return fail(EBADF);
    s->registered = s->fin_pending = 0;
    if (!s->failed && s->unacked) { s->released = 1; return 0; }
    ++tcp_closes;
    *s = (struct sim){0};
    return 0;
}
/* ix_sock_epoll_ctl: strips ET in place and forces ERR into the mask. */
int ix_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    struct sim *s = lookup(fd, CONN);
    if (!s || !lookup(epfd, EPOLL)) return fail(EBADF);
    assert(event);
    ctl_op = op; ctl_events = event->events;
    assert(op != EPOLL_CTL_ADD || !s->registered); /* IX raises SIGABRT */
    if (op != EPOLL_CTL_ADD && !s->registered) return fail(ENOENT);
    if (op == EPOLL_CTL_DEL) { s->registered = 0; return 0; }
    event->events &= ~EPOLLET;
    if (event->events & ~(EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP)) return fail(EINVAL);
    s->registered = 1; s->epoll = epfd;
    s->mask = event->events | EPOLLERR;
    s->data = event->data;
    return 0;
}
/* ix_sock_poll: level-triggered, registered events plus ERR only. */
int ix_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{
    if (!lookup(epfd, EPOLL)) return fail(EBADF);
    assert(!timeout);
    int n = 0;
    for (int i = 0; i < SLOTS && n < maxevents; ++i) {
        struct sim *s = &sim[i];
        if (s->type == CONN && s->registered && s->epoll == epfd && (s->ep_events & s->mask))
            events[n++] = (struct epoll_event){.events = s->ep_events & s->mask, .data = s->data};
    }
    return n;
}

static int ep;
/* A nonblocking client connection driven through @steps in order:
 * e established, d peer data, u send unacknowledged data, w SHUT_WR,
 * a peer ACK of everything sent, f peer FIN, r reset (refusal if connecting). */
static int connection(const char *steps)
{
    int fd = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    assert(fd >= BASE);
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(8080)};
    ERROR(mux_connect(fd, (struct sockaddr *)&peer, sizeof(peer)), EINPROGRESS);
    for (const char *p = steps; *p; ++p) {
        switch (*p) {
        case 'e': net_established(fd); break;
        case 'd': net_data(fd, "data"); break;
        case 'u': assert(mux_send(fd, "req", 3, MSG_NOSIGNAL) == 3); break;
        case 'w': assert(!mux_shutdown(fd, SHUT_WR)); break;
        case 'a': net_ack(fd); break;
        case 'f': net_fin(fd); break;
        case 'r': net_reset(fd); break;
        default: abort();
        }
    }
    return fd;
}
static void reset_counts(void)
{
    shutdowns = last_how = last_fd = fins = closes = tcp_closes = 0;
    trace[0] = '\0';
}
static int slots_in_use(void)
{
    int n = 0;
    for (int i = 0; i < SLOTS; ++i) n += sim[i].type != UNUSED;
    return n;
}

static void check_shutdown(void)
{
    char buf[32];
    reset_counts();
    /* Forwarded before the connection exists; IX's ENOTCONN passes through. */
    int fd = connection("");
    ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
    assert(shutdowns == 1 && last_how == SHUT_WR && last_fd == fd && !fins);
    assert(!mux_close(fd));

    reset_counts();
    fd = connection("e");
    /* Other directions and invalid values are refused before reaching IX. */
    static const struct { int how, error; } refused[] = {
        {SHUT_RD, EOPNOTSUPP}, {SHUT_RDWR, EOPNOTSUPP}, {-1, EINVAL}, {3, EINVAL}, {INT_MAX, EINVAL}};
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); ++i)
        ERROR(mux_shutdown(fd, refused[i].how), refused[i].error);
    assert(!shutdowns && !closes && !fins && !strcmp(trace, "c"));
    /* Accepted data, then SHUT_WR: one native SHUT_WR on the same engine
     * descriptor, after the sends and with no close of any kind. */
    assert(mux_send(fd, "GET / ", 6, MSG_NOSIGNAL) == 6);
    assert(mux_write(fd, "HTTP/1.0\r\n\r\n", 12) == 12);
    assert(!mux_shutdown(fd, SHUT_WR));
    assert(shutdowns == 1 && last_how == SHUT_WR && last_fd == fd);
    assert(!strcmp(trace, "cssS") && !closes && !tcp_closes);
    /* As natively, the FIN waits until the accepted data is acknowledged. */
    assert(!fins && conn(fd)->fin_pending && conn(fd)->unacked == 18);
    /* Received data is still delivered after SHUT_WR. */
    net_data(fd, "HTTP/1.0 200");
    assert(mux_recv(fd, buf, sizeof(buf), 0) == 12 && !memcmp(buf, "HTTP/1.0 200", 12));
    ERROR(mux_recv(fd, buf, sizeof(buf), 0), EAGAIN);
    net_ack(fd);
    assert(fins == 1);
    /* A repeat is forwarded and succeeds without a second FIN. */
    assert(!mux_shutdown(fd, SHUT_WR));
    assert(shutdowns == 2 && last_how == SHUT_WR && fins == 1);
    /* Every send path fails with EPIPE after SHUT_WR. */
    char x[] = "x";
    struct iovec iov = {.iov_base = x, .iov_len = 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ERROR(mux_send(fd, x, 1, MSG_NOSIGNAL), EPIPE);
    ERROR(mux_write(fd, x, 1), EPIPE);
    ERROR(mux_writev(fd, &iov, 1), EPIPE);
    ERROR(mux_sendmsg(fd, &msg, MSG_NOSIGNAL), EPIPE);
    /* Every receive path keeps delivering until the peer's FIN, then 0. */
    net_data(fd, "body");
    assert(mux_read(fd, buf, 2) == 2 && !memcmp(buf, "bo", 2));
    iov = (struct iovec){.iov_base = buf, .iov_len = sizeof(buf)};
    assert(mux_readv(fd, &iov, 1) == 2 && !memcmp(buf, "dy", 2));
    net_fin(fd);
    assert(mux_recv(fd, buf, sizeof(buf), 0) == 0);
    assert(mux_recvmsg(fd, &msg, 0) == 0 && mux_read(fd, buf, sizeof(buf)) == 0);
    ERROR(mux_shutdown(fd, SHUT_RD), EOPNOTSUPP);
    ERROR(mux_shutdown(fd, SHUT_RDWR), EOPNOTSUPP);
    assert(shutdowns == 2 && fins == 1 && !closes && !tcp_closes);
    assert(!mux_close(fd));
    assert(closes == 1 && tcp_closes == 1 && shutdowns == 2);
    puts("SIMULATED: SHUT_WR forwarded once as the native ix_shutdown(SHUT_WR) after the accepted "
         "data, repeat succeeds without a second FIN, SHUT_RD/SHUT_RDWR refused EOPNOTSUPP and "
         "invalid values EINVAL before IX, EPIPE on every send path, data received until the "
         "peer FIN, no close substituted");
}

static const struct readiness {
    const char *state, *steps;
    uint32_t interest, linux_events;
} readiness[] = {
    {"connecting", "", EPOLLIN | EPOLLOUT | EPOLLRDHUP, 0},
    {"established", "e", EPOLLIN | EPOLLOUT | EPOLLRDHUP, EPOLLOUT},
    {"established, no interest", "e", 0, 0},
    {"unread data", "ed", EPOLLIN | EPOLLRDHUP, EPOLLIN},
    {"local SHUT_WR", "ew", EPOLLIN | EPOLLOUT | EPOLLRDHUP, EPOLLOUT},
    {"local SHUT_WR, IN|RDHUP only", "ew", EPOLLIN | EPOLLRDHUP, 0},
    {"local SHUT_WR, FIN awaiting ACK", "euw", EPOLLOUT, EPOLLOUT},
    {"local SHUT_WR, unread data", "edw", EPOLLIN | EPOLLOUT | EPOLLRDHUP, EPOLLIN | EPOLLOUT},
    {"peer FIN, RDHUP requested", "ef", EPOLLIN | EPOLLRDHUP, EPOLLIN | EPOLLRDHUP},
    {"peer FIN, RDHUP not requested", "ef", EPOLLIN, EPOLLIN},
    {"peer FIN, OUT only", "ef", EPOLLOUT, EPOLLOUT},
    {"peer FIN, unread data", "edf", EPOLLIN | EPOLLOUT | EPOLLRDHUP, EPOLLIN | EPOLLOUT | EPOLLRDHUP},
    {"both closed, SHUT_WR first", "ewf", EPOLLIN | EPOLLOUT | EPOLLRDHUP,
     EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLHUP},
    {"both closed, FIN first", "efw", EPOLLIN | EPOLLRDHUP, EPOLLIN | EPOLLRDHUP | EPOLLHUP},
    {"both closed, RDHUP not requested", "efw", EPOLLIN, EPOLLIN | EPOLLHUP},
    {"both closed after the FIN's ACK, OUT only", "euwaf", EPOLLOUT, EPOLLOUT | EPOLLHUP},
    {"both closed, no interest", "ewf", 0, EPOLLHUP},
    {"both closed, EPOLLET", "efw", EPOLLIN | EPOLLRDHUP | EPOLLET, EPOLLIN | EPOLLRDHUP | EPOLLHUP},
    {"reset, IN only", "er", EPOLLIN, EPOLLIN | EPOLLERR | EPOLLHUP},
    {"reset, unread data", "edr", EPOLLIN | EPOLLOUT | EPOLLRDHUP,
     EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLERR | EPOLLHUP},
    {"reset after SHUT_WR, OUT only", "ewr", EPOLLOUT, EPOLLOUT | EPOLLERR | EPOLLHUP},
    {"refused, OUT only", "r", EPOLLOUT, EPOLLOUT | EPOLLERR | EPOLLHUP},
    {"refused, IN|OUT|RDHUP", "r", EPOLLIN | EPOLLOUT | EPOLLRDHUP,
     EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLERR | EPOLLHUP},
    {"refused, no interest", "r", 0, EPOLLERR | EPOLLHUP},
};

/* Registers @interest with @op and returns what one wait reports. */
static uint32_t wait_once(int fd, int op, uint32_t interest, uint64_t tag)
{
    struct epoll_event ev = {.events = interest, .data.u64 = tag}, out[2];
    assert(!mux_epoll_ctl(ep, op, fd, &ev));
    /* HUP added for IX, the caller's event untouched. */
    assert(ctl_op == op && ctl_events == (interest | EPOLLHUP) && ev.events == interest);
    int n = mux_epoll_wait(ep, out, 2, 0);
    assert(n == 0 || (n == 1 && out[0].data.u64 == tag));
    return n ? out[0].events : 0;
}

static void check_readiness(void)
{
    int mismatches = 0;
    for (size_t i = 0; i < sizeof(readiness) / sizeof(readiness[0]); ++i) {
        const struct readiness *r = &readiness[i];
        reset_counts();
        int fd = connection(r->steps);
        uint32_t added = wait_once(fd, EPOLL_CTL_ADD, r->interest, 0x1000 + i);
        uint32_t modified = wait_once(fd, EPOLL_CTL_MOD, r->interest, UINT64_C(0xfedcba9876543210));
        printf("SIMULATED readiness: %-42s interest 0x%04x: ADD 0x%04x, MOD 0x%04x, Linux 0x%04x\n",
               r->state, r->interest, added, modified, r->linux_events);
        if (added != r->linux_events || modified != r->linux_events) {
            fprintf(stderr, "SIMULATED mismatch: %s\n", r->state);
            ++mismatches;
        }
        struct epoll_event out[2];
        assert(!mux_epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL) && ctl_op == EPOLL_CTL_DEL && !ctl_events);
        assert(!mux_epoll_wait(ep, out, 2, 0));
        assert(!mux_close(fd));
        if (sim[fd - BASE].released) net_ack(fd); /* IX drains, then closes */
        assert(sim[fd - BASE].type == UNUSED);
    }
    assert(!mismatches);
    puts("SIMULATED: readiness matches Linux: RDHUP only when requested, no HUP before both "
         "directions are closed, ERR|HUP on reset and refusal, OUT after the local SHUT_WR");
}

static void check_errors(void)
{
    char buf[16], x[] = "x";
    int error;
    socklen_t len = sizeof(error);
    reset_counts();
    /* Reset with unread data: the data, ECONNRESET once, then end of input. */
    int fd = connection("edr");
    assert(mux_recv(fd, buf, sizeof(buf), 0) == 4 && !memcmp(buf, "data", 4));
    ERROR(mux_recv(fd, buf, sizeof(buf), 0), ECONNRESET);
    assert(mux_recv(fd, buf, sizeof(buf), 0) == 0);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error && len == sizeof(error));
    ERROR(mux_send(fd, x, 1, MSG_NOSIGNAL), EPIPE);
    assert(!mux_close(fd));
    /* SO_ERROR reports and clears the reset; recv then sees end of input. */
    fd = connection("er");
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == ECONNRESET);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    assert(mux_read(fd, buf, sizeof(buf)) == 0);
    assert(!mux_close(fd));
    /* Reset after SHUT_WR: the next send reports it, then EPIPE. */
    fd = connection("euwr");
    ERROR(mux_send(fd, x, 1, MSG_NOSIGNAL), ECONNRESET);
    ERROR(mux_send(fd, x, 1, MSG_NOSIGNAL), EPIPE);
    ERROR(mux_shutdown(fd, SHUT_WR), ENOTCONN);
    assert(!mux_close(fd));
    /* Refusal: ECONNREFUSED through SO_ERROR or recv, once. */
    fd = connection("r");
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == ECONNREFUSED);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    assert(mux_recv(fd, buf, sizeof(buf), 0) == 0);
    assert(!mux_close(fd));
    fd = connection("r");
    ERROR(mux_recv(fd, buf, sizeof(buf), 0), ECONNREFUSED);
    assert(mux_recv(fd, buf, sizeof(buf), 0) == 0);
    assert(!mux_close(fd));
    puts("SIMULATED: ECONNRESET and ECONNREFUSED surfaced once through SO_ERROR, recv or send, "
         "after buffered data, then end of input and EPIPE");
}

static void check_close(void)
{
    char buf[4];
    int error;
    socklen_t len = sizeof(error);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLRDHUP, .data.u64 = 7}, out[2];
    reset_counts();
    /* Closed while the FIN still waits for the ACK of its data: the
     * descriptor and registration go at once, IX drains, then closes. */
    int fd = connection("euwf");
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    assert(mux_epoll_wait(ep, out, 2, 0) == 1 && out[0].events == (EPOLLIN | EPOLLRDHUP | EPOLLHUP));
    assert(!mux_close(fd));
    assert(closes == 1 && shutdowns == 1 && !fins && !tcp_closes);
    assert(!mux_epoll_wait(ep, out, 2, 0));
    ERROR(mux_recv(fd, buf, sizeof(buf), 0), EBADF);
    ERROR(mux_send(fd, buf, 1, MSG_NOSIGNAL), EBADF);
    ERROR(mux_shutdown(fd, SHUT_WR), EBADF);
    ERROR(mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len), EBADF);
    ERROR(mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev), EBADF);
    ERROR(mux_close(fd), EBADF);
    net_ack(fd);
    assert(tcp_closes == 1 && !fins && slots_in_use() == 1);
    /* Reset and refused connections are released by their close too. */
    int reset = connection("er"), refused = connection("r");
    assert(!mux_close(reset) && !mux_close(refused));
    assert(tcp_closes == 3 && slots_in_use() == 1);
    assert(shutdowns == 2 && !strcmp(trace, "csSXrsSoXccXX"));
    puts("SIMULATED: close releases the descriptor and its registration at once, also with the "
         "FIN pending, after a reset and after a refusal; no shutdown or second close issued");
}

int main(void)
{
    puts("SIMULATED: IX socket-mux adapter against IX socket-layer doubles; IX, DPDK and the "
         "NIC never start. Not real-backend evidence.");
    ep = mux_epoll_create(1);
    assert(ep == BASE);
    check_shutdown();
    check_readiness();
    check_errors();
    check_close();
    assert(!mux_close(ep) && !slots_in_use());
    puts("SIMULATED: IX socket-mux write half-close contract passed");
    return 0;
}
