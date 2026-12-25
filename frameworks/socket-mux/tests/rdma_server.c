/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* The rdma backend through mux_* calls, as a server in a VM with software RDMA
 * (stacks/rdma/tests/vm); its clients are peer.rs there.
 *
 *   rdma_server PORT [edge]    checks every refusal, then serves until a client
 *                              asks it to stop; edge: with EPOLLET, asked for
 *                              once per connection. Every other one of those reads
 *                              64 bytes per event at most, and never to EAGAIN.
 *
 * A connection's first byte chooses what the server does with it:
 *
 *   e  echo, EPOLLOUT when a write is refused; closes at the peer's end
 *   s  sends as many pattern bytes as the next 4 say, repeating refused sends
 *      without epoll_wait in between as mtd does, and closes at once
 *   h  reads to the peer's end, answers with the number of bytes, closes
 *   d  sends "bye", shuts down, reads to the peer's end
 *   l  closes with SO_LINGER {1, 0}
 *   n  level only: answers "n", takes one event at a time and handles none until
 *      the listener and then this connection were reported again and again,
 *      and answers "!"
 *   b  edge only: sends as many pattern bytes as the next 4 say, and expects
 *      that a send after an EPOLLOUT is never refused; closes after them
 *   o  edge only: sends until it is refused, then as many bytes more (0 or 1)
 *      as the next one says, and closes at the EPOLLOUT that has to follow
 *   p  answers "p"; both sides end, or the peer breaks off, with the interest and
 *      in the order the next byte stands for, and epoll has to say what it says
 *      on Linux TCP
 *   w  answers "w" and expects the peer to break the connection off
 *   q  stops the server, which closes everything
 *
 * What it finds wrong ends it with a line on stderr and status 1. */
#include <socket_mux.h>
#include <socket_mux_worker.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: %s failed (errno %d: %s)\n", __FILE__,     \
                    __LINE__, #cond, errno, strerror(errno));                  \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)
/* A mux_* call that fails with exactly `error`. */
#define FAILS(call, error)                                                     \
    do {                                                                       \
        errno = 0;                                                             \
        long got_ = (long)(call);                                              \
        if (got_ != -1 || errno != (error)) {                                  \
            fprintf(stderr, "%s:%d: %s = %ld, errno %d (%s), not -1 and %s\n", \
                    __FILE__, __LINE__, #call, got_, errno, strerror(errno),   \
                    #error);                                                   \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

#define ADDRESS "10.0.0.2"
#define LISTENER 0xfeedfacecafebeefull /* all 64 bits come back */
#define EVENTS 32

struct connection {
    int fd;
    char mode;
    uint32_t received;
    /* Read and not yet sent */
    char buffer[16384];
    size_t from, to;
    /* Pattern bytes sent, and all there are to send */
    uint32_t sent, bytes;
    /* Edge-triggered: nothing to do until the next event */
    bool idle;
    /* Edge-triggered: it broke, which is reported once */
    bool dead;
};

static int port;
/* EPOLLET or 0 */
static uint32_t edge;
static int listener;

static unsigned char pattern(uint32_t number, uint32_t at)
{
    uint32_t x = at * 2654435761u ^ number * 0x9e3779b9u;
    return (unsigned char)(x >> 24 ^ x >> 11 ^ x);
}

static struct sockaddr_in address(const char *ip, int p)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(p)};
    CHECK(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    return a;
}

/* What the backend doesn't do is refused, never ignored. */
static void refusals(int ep)
{
    char b[8];
    int value = 0, zero = 0, one = 1;
    socklen_t length = sizeof value;
    struct sockaddr_in a = address("10.0.0.9", port);
    struct epoll_event ev = {.events = EPOLLIN}, events[2];

    FAILS(mux_socket(AF_INET6, SOCK_STREAM, 0), EAFNOSUPPORT);
    FAILS(mux_socket(AF_INET, SOCK_DGRAM, 0), ESOCKTNOSUPPORT);
    FAILS(mux_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    int s = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
    CHECK(s >= 0 && s != ep);
    CHECK(mux_fcntl(s, F_GETFL) == (O_RDWR | O_NONBLOCK));

    FAILS(mux_read(-1, b, 1), EBADF);
    FAILS(mux_read(4096, b, 1), EBADF);
    FAILS(mux_close(4096), EBADF);
    FAILS(mux_fcntl(4096, F_GETFL), EBADF);
    FAILS(mux_listen(ep, 1), ENOTSOCK);
    FAILS(mux_read(s, b, 1), ENOTCONN);
    FAILS(mux_write(s, b, 1), ENOTCONN);
    FAILS(mux_accept(s, NULL, NULL), EINVAL);
    FAILS(mux_getpeername(s, (struct sockaddr *)&a, &length), ENOTCONN);

    FAILS(mux_bind(s, NULL, sizeof a), EFAULT);
    FAILS(mux_bind(s, (struct sockaddr *)&a, 2), EINVAL);
    FAILS(mux_bind(s, (struct sockaddr *)&a, sizeof a), EADDRNOTAVAIL);
    FAILS(mux_connect(s, (struct sockaddr *)&a, sizeof a), EOPNOTSUPP);

    length = sizeof value;
    CHECK(mux_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
    CHECK(mux_getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &value, &length) == 0 && value == 1);
    FAILS(mux_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &zero, sizeof zero), EOPNOTSUPP);
    struct linger linger = {1, 5};
    FAILS(mux_setsockopt(s, SOL_SOCKET, SO_LINGER, &linger, sizeof linger), EOPNOTSUPP);
    FAILS(mux_setsockopt(s, SOL_SOCKET, SO_LINGER, &linger, sizeof linger - 1), EINVAL);
    linger = (struct linger){0, 0};
    CHECK(mux_setsockopt(s, SOL_SOCKET, SO_LINGER, &linger, sizeof linger) == 0);
    FAILS(mux_setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one), ENOPROTOOPT);
    FAILS(mux_setsockopt(s, SOL_SOCKET, SO_RCVBUF, &one, sizeof one), ENOPROTOOPT);
    FAILS(mux_getsockopt(s, SOL_SOCKET, SO_SNDBUF, &value, &length), ENOPROTOOPT);
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_ERROR, &value, &length) == 0 && value == 0);
    FAILS(mux_fcntl(s, F_SETFL, O_NONBLOCK | O_ASYNC), EOPNOTSUPP);
    FAILS(mux_shutdown(s, SHUT_RDWR), EOPNOTSUPP);
    FAILS(mux_shutdown(s, 7), EINVAL);

    FAILS(mux_epoll_create1(0), EMFILE);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, NULL), EFAULT);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_DEL, s, NULL), ENOENT);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, ep, &ev), EINVAL);
    FAILS(mux_epoll_ctl(s, EPOLL_CTL_ADD, s, &ev), EINVAL);
    static const uint32_t refused[] = {EPOLLIN | EPOLLONESHOT, EPOLLIN | EPOLLEXCLUSIVE};
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; ++i) {
        ev.events = refused[i];
        FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev), EINVAL);
    }
    ev.events = EPOLLIN;
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev) == 0);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev), EEXIST);
    FAILS(mux_epoll_wait(ep, events, 0, 0), EINVAL);
    FAILS(mux_epoll_wait(ep, NULL, 1, 0), EFAULT);
    FAILS(mux_epoll_wait(s, events, 1, 0), EINVAL);
    FAILS(mux_recv(s, b, 1, MSG_PEEK), EOPNOTSUPP);
    FAILS(mux_send(s, b, 1, MSG_OOB), EOPNOTSUPP);
    struct pollfd pfd = {.fd = s, .events = POLLIN};
    FAILS(mux_poll(&pfd, 1, 0), ENOTSUP);
    CHECK(mux_close(s) == 0);
    FAILS(mux_close(s), EBADF);
}

static void set_epoll_watches(const char *most)
{
    FILE *f = fopen("/proc/sys/fs/epoll/max_user_watches", "w");
    CHECK(f && fputs(most, f) >= 0 && fclose(f) == 0);
}

/* The kernel lets the backend watch no more descriptors: that listener fails,
 * alone, and can be tried again. */
static void unwatched_listener(void)
{
    char most[32];
    FILE *f = fopen("/proc/sys/fs/epoll/max_user_watches", "r");
    CHECK(f && fgets(most, sizeof most, f) && fclose(f) == 0);
    int s = mux_socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = address(ADDRESS, port + 1000);
    CHECK(s >= 0 && mux_bind(s, (struct sockaddr *)&a, sizeof a) == 0);
    set_epoll_watches("0");
    FAILS(mux_listen(s, 1), EIO);
    set_epoll_watches(most);
    CHECK(mux_listen(s, 1) == 0);
    CHECK(mux_close(s) == 0);
}

static int listen_on(int ep)
{
    int l = mux_socket(AF_INET, SOCK_STREAM, 0), one = 1;
    CHECK(l >= 0);
    CHECK(mux_fcntl(l, F_SETFL, O_NONBLOCK) == 0);
    CHECK(mux_setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
    struct sockaddr_in a = address("0.0.0.0", port), got;
    socklen_t length = sizeof got;
    CHECK(mux_bind(l, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(mux_listen(l, 4096) == 0);
    CHECK(mux_getsockname(l, (struct sockaddr *)&got, &length) == 0);
    CHECK(got.sin_addr.s_addr == inet_addr(ADDRESS) && got.sin_port == htons(port));
    FAILS(mux_accept(l, NULL, NULL), EAGAIN);
    struct epoll_event ev = {.events = EPOLLIN | edge, .data.u64 = LISTENER};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, l, &ev) == 0);
    return l;
}

static void interest(int ep, struct connection *c, uint32_t events)
{
    if (edge) return;
    struct epoll_event ev = {.events = events, .data.ptr = c};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &ev) == 0);
}

static void end(struct connection *c)
{
    CHECK(mux_close(c->fd) == 0);
    free(c);
}

static void send_all(int fd, const char *data, size_t n)
{
    while (n) {
        ssize_t rc = mux_send(fd, data, n, MSG_NOSIGNAL);
        if (rc < 0) {
            CHECK(errno == EAGAIN);
            continue;
        }
        CHECK(rc > 0 && (size_t)rc <= n);
        data += rc;
        n -= (size_t)rc;
    }
}

/* Send what was read: 1 once all is sent, 0 while some is left. -1 if the
 * connection has broken since the event: a write tells of that as a read does,
 * once. The counts at the end say how many may break. */
static int flush(struct connection *c)
{
    while (c->from < c->to) {
        ssize_t rc = mux_write(c->fd, c->buffer + c->from, c->to - c->from);
        if (rc < 0) {
            CHECK(errno == EAGAIN || errno == ECONNRESET);
            return errno == EAGAIN ? 0 : -1;
        }
        c->from += (size_t)rc;
    }
    c->from = c->to = 0;
    return 1;
}

/* With room for one event, neither a listener nobody accepts from nor a
 * connection nobody reads from keeps the other from being reported. */
static void in_turn(int ep, const struct connection *c)
{
    unsigned listener = 0, connection = 0;
    time_t limit = time(NULL) + 20; /* less than the client's patience */
    while (listener < 10 || connection < 10) {
        struct epoll_event event;
        int n = mux_epoll_wait(ep, &event, 1, 100);
        CHECK(n == 0 || n == 1);
        if (n && event.data.u64 == LISTENER) ++listener;
        if (n && event.data.ptr == c && listener) ++connection;
        if (time(NULL) > limit) {
            fprintf(stderr, "listener reported %u times, then the connection %u times\n",
                    listener, connection);
            exit(EXIT_FAILURE);
        }
    }
}

/* epoll comes to report `wanted` for the connection, and nothing beyond it on
 * the way there: again and again by level, once by edge. 0: nothing at all. */
static void expect(int ep, const struct connection *c, uint32_t wanted)
{
    struct epoll_event events[EVENTS];
    unsigned times = !wanted ? 0 : edge ? 1 : 10;
    time_t limit = time(NULL) + 20; /* less than the client's patience */
    while (times) {
        int n = mux_epoll_wait(ep, events, EVENTS, 100);
        CHECK(n >= 0);
        for (int i = 0; i < n; ++i) {
            if (events[i].data.ptr != c) continue;
            CHECK(!(events[i].events & ~wanted));
            if (events[i].events == wanted && times) --times;
        }
        if (time(NULL) > limit) {
            fprintf(stderr, "events %#x were not reported\n", wanted);
            exit(EXIT_FAILURE);
        }
    }
    for (int round = 0; round < 2 && (edge || !wanted); ++round) {
        int n = mux_epoll_wait(ep, events, EVENTS, 50);
        CHECK(n >= 0);
        for (int i = 0; i < n; ++i) CHECK(events[i].data.ptr != c);
    }
}

static void ctl(int ep, int op, const struct connection *c, uint32_t events)
{
    struct epoll_event ev = {.events = events | edge, .data.ptr = (void *)c};
    CHECK(mux_epoll_ctl(ep, op, c->fd, &ev) == 0);
}

/* What epoll says of both ends, the bytes before the peer's still unread. The
 * masks are those of the same calls on Linux TCP. */
static void ends(int ep, const struct connection *c, unsigned how)
{
    static const uint32_t interests[] = {0, EPOLLRDHUP, EPOLLIN, EPOLLIN | EPOLLRDHUP};
    uint32_t asked = interests[how % 4], all = asked | EPOLLHUP;
    char data[8];
    CHECK(how < 16);
    ctl(ep, EPOLL_CTL_MOD, c, asked);
    send_all(c->fd, "p", 1);
    switch (how / 4) {
    case 0: /* the peer ends first */
        expect(ep, c, asked);
        CHECK(mux_shutdown(c->fd, SHUT_WR) == 0);
        break;
    case 1: /* the server does */
        CHECK(mux_shutdown(c->fd, SHUT_WR) == 0);
        break;
    case 2: /* both end while epoll doesn't have the connection */
        ctl(ep, EPOLL_CTL_DEL, c, 0);
        CHECK(mux_shutdown(c->fd, SHUT_WR) == 0);
        expect(ep, c, 0);
        ctl(ep, EPOLL_CTL_ADD, c, asked);
        break;
    case 3: /* the peer breaks off */
        all |= EPOLLERR;
        break;
    }
    expect(ep, c, all);
    if (how / 4 != 3) {
        CHECK(mux_read(c->fd, data, sizeof data) == 3);
        CHECK(mux_read(c->fd, data, sizeof data) == 0);
        if (!edge) expect(ep, c, all);
        /* EPOLLHUP is for everybody who is registered, and nobody else */
        ctl(ep, EPOLL_CTL_MOD, c, 0);
        expect(ep, c, EPOLLHUP);
    }
    ctl(ep, EPOLL_CTL_DEL, c, 0);
    expect(ep, c, 0);
    ctl(ep, EPOLL_CTL_ADD, c, asked);
    expect(ep, c, all);
    /* The next client's arrival may have been reported meanwhile */
    struct epoll_event ev = {.events = EPOLLIN | edge, .data.u64 = LISTENER};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_MOD, listener, &ev) == 0);
}

/* Send pattern bytes until all are sent or a send is refused. False if the
 * first one was. */
static bool fill(struct connection *c)
{
    uint32_t before = c->sent;
    while (c->sent < c->bytes) {
        char data[4096];
        uint32_t n = c->bytes - c->sent;
        if (n > sizeof data) n = sizeof data;
        for (uint32_t i = 0; i < n; ++i) data[i] = (char)pattern(0, c->sent + i);
        ssize_t rc = mux_write(c->fd, data, n);
        if (rc < 0) {
            CHECK(errno == EAGAIN);
            break;
        }
        c->sent += (uint32_t)rc;
    }
    return c->sent > before;
}

/* The connection is broken: each way to learn of it, once. */
static void broken(struct connection *c)
{
    int error = 0;
    socklen_t length = sizeof error;
    if (c->mode == 'w') {
        /* A call that is refused doesn't take the error */
        length = (socklen_t)-1;
        FAILS(mux_getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &error, &length), EINVAL);
        length = sizeof error;
        CHECK(mux_getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0);
        CHECK(error == ECONNRESET);
        CHECK(mux_socket_process_error(c->fd) == 0);
        while (mux_read(c->fd, c->buffer, sizeof c->buffer) > 0) {}
        CHECK(mux_read(c->fd, c->buffer, sizeof c->buffer) == 0);
        FAILS(mux_send(c->fd, "x", 1, 0), EPIPE);
    } else {
        FAILS(mux_socket_process_error(c->fd), ECONNRESET);
    }
}

/* False if the connection is gone. */
static bool serve(int ep, struct connection *c, uint32_t events, bool *stop)
{
    CHECK(!c->dead);
    c->idle = false;
    if (events & EPOLLERR) {
        CHECK(events & EPOLLHUP);
        broken(c);
        if (edge) {
            c->dead = c->idle = true;
            return true;
        }
        /* Reported on, but not as an error any more */
        struct epoll_event again[EVENTS];
        int n = mux_epoll_wait(ep, again, EVENTS, 0);
        for (int i = 0; i < n; ++i)
            CHECK(again[i].data.ptr != c || (again[i].events & (EPOLLERR | EPOLLHUP)) == EPOLLHUP);
        end(c);
        return false;
    }
    if (edge && c->mode == 'b') {
        CHECK(events & EPOLLOUT);
        CHECK(fill(c));
        c->idle = true;
        if (c->sent < c->bytes) return true;
        end(c);
        return false;
    }
    if (edge && c->mode == 'o') {
        /* A send was refused before, and there is room now */
        CHECK(events & EPOLLOUT);
        char next = (char)pattern(0, c->sent);
        CHECK(mux_write(c->fd, &next, 1) == 1);
        end(c);
        return false;
    }
    if (edge || events & EPOLLOUT) {
        int sent = flush(c);
        if (sent < 0) {
            end(c);
            return false;
        }
        if (edge && !sent) c->idle = true;
        if (!edge && sent) interest(ep, c, EPOLLIN | EPOLLRDHUP);
        if (!edge || !sent) return true;
    } else {
        CHECK(events & EPOLLIN);
    }
    ssize_t n = mux_recv(c->fd, c->buffer, edge && c->fd % 2 ? 64 : sizeof c->buffer, 0);
    if (n < 0 && edge && errno == EAGAIN) {
        c->idle = true;
        return true;
    }
    if (n < 0) {
        /* Broken since the event */
        CHECK(errno == ECONNRESET);
        end(c);
        return false;
    }
    if (n == 0) {
        CHECK(edge || events & EPOLLRDHUP);
        CHECK(mux_recv(c->fd, c->buffer, sizeof c->buffer, 0) == 0);
        if (c->mode == 'h') {
            uint32_t count = c->received - 1;
            send_all(c->fd, (char *)&count, sizeof count);
        }
        end(c);
        return false;
    }
    if (!c->mode) c->mode = c->buffer[0];
    bool first = !c->received;
    c->received += (uint32_t)n;
    switch (c->mode) {
    case 'e':
        c->from = first;
        c->to = (size_t)n;
        switch (flush(c)) {
        case 0: interest(ep, c, EPOLLOUT); break;
        case -1: end(c); return false;
        }
        return true;
    case 'h':
        return true;
    case 's': {
        uint32_t bytes;
        CHECK(n == 1 + sizeof bytes);
        memcpy(&bytes, c->buffer + 1, sizeof bytes);
        char *data = malloc(bytes);
        CHECK(data);
        for (uint32_t i = 0; i < bytes; ++i) data[i] = (char)pattern(0, i);
        send_all(c->fd, data, bytes);
        free(data);
        end(c);
        return false;
    }
    case 'd':
        if (first) {
            send_all(c->fd, "bye", 3);
            CHECK(mux_shutdown(c->fd, SHUT_WR) == 0);
            FAILS(mux_send(c->fd, "x", 1, 0), EPIPE);
        }
        return true;
    case 'l': {
        struct linger linger = {1, 0};
        CHECK(mux_setsockopt(c->fd, SOL_SOCKET, SO_LINGER, &linger, sizeof linger) == 0);
        end(c);
        return false;
    }
    case 'n':
        if (first) {
            CHECK(!edge);
            send_all(c->fd, "n", 1);
            in_turn(ep, c);
            send_all(c->fd, "!", 1);
        }
        return true;
    case 'b':
        CHECK(edge && n == 1 + sizeof c->bytes);
        memcpy(&c->bytes, c->buffer + 1, sizeof c->bytes);
        fill(c);
        c->idle = true;
        CHECK(c->sent < c->bytes);
        return true;
    case 'o': {
        CHECK(edge && n == 2);
        size_t more = (size_t)c->buffer[1];
        c->bytes = UINT32_MAX;
        fill(c);
        /* Each refused one does a round of the engine's work */
        char next = (char)pattern(0, c->sent);
        ssize_t rc;
        while ((rc = mux_write(c->fd, &next, more)) < 0) CHECK(errno == EAGAIN);
        CHECK((size_t)rc == more);
        c->sent += (uint32_t)more;
        c->idle = true;
        return true;
    }
    case 'p':
        CHECK(n == 2);
        ends(ep, c, (unsigned char)c->buffer[1]);
        end(c);
        return false;
    case 'w':
        if (first) send_all(c->fd, "w", 1);
        return true;
    case 'q':
        *stop = true;
        return true;
    default:
        fprintf(stderr, "no mode %d\n", c->mode);
        exit(EXIT_FAILURE);
    }
}

static void run(struct stack_worker *worker, void *arg)
{
    (void)arg;
    int ep = mux_epoll_create(1);
    CHECK(ep >= 0);
    refusals(ep);
    unwatched_listener();
    int l = listener = listen_on(ep);
    CHECK(stack_worker_listen_epoll(worker, l, ep) == 0);
    stack_worker_ready(worker);
    printf("listening\n");
    fflush(stdout);
    unsigned accepted = 0;
    bool stop = false;
    while (!stop) {
        struct epoll_event events[EVENTS];
        int n = mux_epoll_wait(ep, events, EVENTS, 100);
        CHECK(n >= 0 && n <= EVENTS);
        for (int i = 0; i < n; ++i) {
            if (events[i].data.u64 != LISTENER) {
                struct connection *c = events[i].data.ptr;
                bool again = edge && c->fd % 2 == 0;
                while (serve(ep, c, events[i].events, &stop) && again && !c->idle) {}
                continue;
            }
            struct sockaddr_in peer, name;
            socklen_t length = sizeof peer;
            int fd = mux_accept(l, (struct sockaddr *)&peer, &length);
            CHECK(fd >= 0 && length == sizeof peer);
            CHECK(peer.sin_addr.s_addr == inet_addr("10.0.0.1") && peer.sin_port);
            CHECK(mux_getpeername(fd, (struct sockaddr *)&name, &length) == 0);
            CHECK(!memcmp(&name, &peer, sizeof name));
            CHECK(mux_getsockname(fd, (struct sockaddr *)&name, &length) == 0);
            CHECK(name.sin_addr.s_addr == inet_addr(ADDRESS) && name.sin_port == htons(port));
            CHECK(mux_fcntl(fd, F_GETFL) == O_RDWR);
            CHECK(mux_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
            struct connection *c = calloc(1, sizeof *c);
            CHECK(c);
            c->fd = fd;
            struct epoll_event ev = {.events = EPOLLIN | EPOLLRDHUP | (edge ? EPOLLOUT | EPOLLET : 0),
                                     .data.ptr = c};
            CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
            ++accepted;
        }
    }
    /* What is still open is left to the backend's fini. */
    printf("stopping after %u connections\n", accepted);
    fflush(stdout);
}

static void never(struct stack_worker *worker, void *arg) { (void)worker; (void)arg; abort(); }

static int entry(int argc, char **argv)
{
    CHECK(argc == 2 || (argc == 3 && !strcmp(argv[2], "edge")));
    port = atoi(argv[1]);
    edge = argc == 3 ? EPOLLET : 0;
    CHECK(mux_backend == MUX_BACKEND_RDMA);
    unsigned capabilities = stack_worker_capabilities();
    CHECK(capabilities & STACK_WORKER_BUSY_POLL && capabilities & STACK_WORKER_THREAD_AFFINITY);
    /* Not the worker */
    FAILS(mux_socket(AF_INET, SOCK_STREAM, 0), ENOTSUP);
    struct stack_worker_config configs[2] = {{.cpu = -1}, {.index = 1, .cpu = -1}};
    struct stack_worker_group *group = NULL;
    CHECK(stack_workers_start(&group, 2, configs, never) == -ENOTSUP && !group);
    configs[0].cpu = 1;
    CHECK(stack_workers_start(&group, 1, configs, run) == 0);
    CHECK(stack_workers_join(group) == 0);
    CHECK(mux_fini() == 0);
    return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
    int rc = stack_controller_run(argc, argv, entry);
    if (rc < 0) fprintf(stderr, "stack_controller_run: %s\n", strerror(-rc));
    return rc ? EXIT_FAILURE : EXIT_SUCCESS;
}
