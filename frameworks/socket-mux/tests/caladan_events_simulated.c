/* SIMULATED readiness conversion, not Caladan, DPDK or NIC evidence. Caladan
 * never starts: the adapter's own caladan_epoll_events() runs on the native
 * masks stacks/caladan/runtime/net/tcp.c and tcp_in.c publish in each state,
 * with a double of tcp_get_status() returning what tcp.c returns there.
 * Linux reference masks are measured on real kernel loopback sockets in the
 * same states, with interest IN|OUT|RDHUP. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "caladan_events.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum { IN = EPOLLIN, OUT = EPOLLOUT, ERR = EPOLLERR, HUP = EPOLLHUP, RDHUP = EPOLLRDHUP,
       RW = IN | OUT | RDHUP, FAILED = IN | OUT | RDHUP | HUP | ERR };

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

struct tcpconn { int status; }; /* opaque to the adapter */
static int status_calls;
int tcp_get_status(tcpconn_t *c) { ++status_calls; return c->status; }

/* The conversion before HUP was tied to a shut receive side and before a
 * clean local SHUT_WR (-EPIPE) stopped counting as an error. */
static unsigned int previous(unsigned int mask, tcpconn_t *c, unsigned int interest)
{
    if (mask & POLLRDHUP) mask |= POLLIN;
    if (c && (mask & (POLLOUT | POLLHUP))) {
        int status = tcp_get_status(c);
        if (status && status != -EINPROGRESS) mask |= POLLERR;
    }
    return mask & (interest | EPOLLERR | EPOLLHUP);
}

static const char *bits(unsigned int m, char *buf)
{
    static const struct { unsigned int bit; const char *name; } names[] = {
        {IN, "IN"}, {OUT, "OUT"}, {RDHUP, "RDHUP"}, {HUP, "HUP"}, {ERR, "ERR"}};
    buf[0] = '\0';
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (m & names[i].bit) strcat(strcat(buf, buf[0] ? "|" : ""), names[i].name);
    return buf[0] ? buf : "-";
}

enum state { L_IDLE, L_SHUT_WR, L_SHUT_WR_DATA, L_PEER_FIN, L_BOTH, L_SHUT_RD, L_SHUT_RDWR,
             L_RESET, L_RESET_SHUT_WR, L_REFUSED, L_STATES, L_NONE = L_STATES };
static const char *const state_names[L_STATES] = {
    "established", "own SHUT_WR", "own SHUT_WR, unread data", "peer FIN",
    "own SHUT_WR and peer FIN", "own SHUT_RD", "own SHUT_RDWR", "reset",
    "reset after own SHUT_WR", "refused"};
/* Linux tcp_poll() for interest IN|OUT|RDHUP: HUP once both directions are
 * shut (SHUTDOWN_MASK or TCP_CLOSE); OUT whenever the send side is shut. */
static const unsigned int linux_ref[L_STATES] = {
    [L_IDLE] = OUT, [L_SHUT_WR] = OUT, [L_SHUT_WR_DATA] = IN | OUT,
    [L_PEER_FIN] = IN | OUT | RDHUP, [L_BOTH] = IN | OUT | RDHUP | HUP,
    [L_SHUT_RD] = IN | OUT | RDHUP, [L_SHUT_RDWR] = IN | OUT | RDHUP | HUP,
    [L_RESET] = FAILED, [L_RESET_SHUT_WR] = FAILED, [L_REFUSED] = FAILED};

static void loopback(struct sockaddr_in *a, socklen_t *len, int listener)
{
    *a = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    *len = sizeof(*a);
    CHECK(!bind(listener, (struct sockaddr *)a, *len));
    CHECK(!getsockname(listener, (struct sockaddr *)a, len));
}
/* Waits up to one second for <until>, then returns all ready events. */
static unsigned int linux_events(int fd, unsigned int until)
{
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = RW}, out = {0};
    CHECK(ep >= 0 && !epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    for (int i = 0; i < 100; ++i) {
        out.events = 0;
        CHECK(epoll_wait(ep, &out, 1, 10) >= 0);
        if ((out.events & until) == until) break;
    }
    close(ep);
    return out.events;
}
static unsigned int measure(enum state s)
{
    struct sockaddr_in a;
    socklen_t len;
    int l = socket(AF_INET, SOCK_STREAM, 0), c, p = -1;
    unsigned int until = OUT;
    CHECK(l >= 0);
    loopback(&a, &len, l);
    if (s == L_REFUSED) {
        close(l); /* bound, never listened: the port refuses */
        c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        CHECK(c >= 0 && connect(c, (struct sockaddr *)&a, len) == -1 && errno == EINPROGRESS);
        until = ERR;
    } else {
        CHECK(!listen(l, 1));
        c = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(c >= 0 && !connect(c, (struct sockaddr *)&a, len));
        p = accept(l, NULL, NULL);
        CHECK(p >= 0);
        close(l);
    }
    struct linger abort_close = {1, 0};
    switch (s) {
    case L_SHUT_WR_DATA:
        CHECK(write(p, "x", 1) == 1 && linux_events(c, IN) & IN);
        until = IN; /* fall through */
    case L_SHUT_WR: CHECK(!shutdown(c, SHUT_WR)); break;
    case L_PEER_FIN: CHECK(!shutdown(p, SHUT_WR)); until = RDHUP; break;
    case L_BOTH: CHECK(!shutdown(c, SHUT_WR) && !shutdown(p, SHUT_WR)); until = HUP; break;
    case L_SHUT_RD: CHECK(!shutdown(c, SHUT_RD)); until = RDHUP; break;
    case L_SHUT_RDWR: CHECK(!shutdown(c, SHUT_RDWR)); until = HUP; break;
    case L_RESET_SHUT_WR: CHECK(!shutdown(c, SHUT_WR)); /* fall through */
    case L_RESET:
        CHECK(!setsockopt(p, SOL_SOCKET, SO_LINGER, &abort_close, sizeof(abort_close)));
        close(p);
        p = -1;
        until = ERR;
        break;
    default: break;
    }
    unsigned int got = linux_events(c, until);
    close(c);
    if (p >= 0) close(p);
    return got;
}

static const struct row {
    const char *name;
    unsigned int native;   /* published by Caladan's poll_set() calls */
    int status;            /* tcp_get_status() in that state */
    unsigned int interest;
    unsigned int expected; /* adapter result */
    enum state reference;  /* the same state on Linux */
    unsigned int differs;  /* bits where the adapter differs from Linux */
} rows[] = {
    /* tcp_conn_set_state() publishes OUT on reaching ESTABLISHED. */
    {"established", OUT, 0, RW, OUT, L_IDLE, 0},
    /* tcp_conn_shutdown_tx() publishes HUP; tcp_get_status() is -EPIPE with
     * no error recorded (c->err is 0): neither HUP nor ERR. */
    {"own SHUT_WR", OUT | HUP, -EPIPE, RW, OUT, L_SHUT_WR, 0},
    {"own SHUT_WR, unread data", IN | OUT | HUP, -EPIPE, RW, IN | OUT, L_SHUT_WR_DATA, 0},
    /* Caladan clears OUT while the send window is full, also after SHUT_WR,
     * until an ACK opens it again; Linux reports OUT once the send side is shut. */
    {"own SHUT_WR, send window full", HUP, -EPIPE, RW, 0, L_SHUT_WR, OUT},
    {"own SHUT_WR, IN|RDHUP interest", OUT | HUP, -EPIPE, IN | RDHUP, 0, L_SHUT_WR, 0},
    {"own SHUT_WR, OUT interest", OUT | HUP, -EPIPE, OUT, OUT, L_SHUT_WR, 0},
    /* A FIN is queued as readable data; tcp_read_wait() shuts the receive
     * side (RDHUP) only when the reader reaches it, then clears IN. */
    {"peer FIN, unread", IN | OUT, 0, RW, IN | OUT, L_PEER_FIN, RDHUP},
    {"peer FIN, read", OUT | RDHUP, 0, RW, IN | OUT | RDHUP, L_PEER_FIN, 0},
    /* Also once LAST_ACK or TIME_WAIT ends in CLOSED: that publishes nothing. */
    {"own SHUT_WR, peer FIN unread", IN | OUT | HUP, -EPIPE, RW, IN | OUT, L_BOTH, RDHUP | HUP},
    {"own SHUT_WR, peer FIN read", OUT | HUP | RDHUP, -EPIPE, RW, RW | HUP, L_BOTH, 0},
    {"both shut, IN interest", OUT | HUP | RDHUP, -EPIPE, IN, IN | HUP, L_BOTH, 0},
    {"both shut, OUT interest", OUT | HUP | RDHUP, -EPIPE, OUT, OUT | HUP, L_BOTH, 0},
    {"both shut, no interest", OUT | HUP | RDHUP, -EPIPE, 0, HUP, L_BOTH, 0},
    {"both shut, send window full", HUP | RDHUP, -EPIPE, RW, IN | RDHUP | HUP, L_BOTH, OUT},
    /* tcp_shutdown(SHUT_RD) is tcp_conn_shutdown_rx(): RDHUP|IN. */
    {"own SHUT_RD", IN | OUT | RDHUP, 0, RW, IN | OUT | RDHUP, L_SHUT_RD, 0},
    {"own SHUT_RD, OUT interest", IN | OUT | RDHUP, 0, OUT, OUT, L_SHUT_RD, 0},
    /* SHUT_RDWR: tcp_conn_shutdown_tx() then tcp_conn_shutdown_rx(). */
    {"own SHUT_RDWR", IN | OUT | HUP | RDHUP, -EPIPE, RW, RW | HUP, L_SHUT_RDWR, 0},
    {"own SHUT_RDWR, OUT interest", IN | OUT | HUP | RDHUP, -EPIPE, OUT, OUT | HUP, L_SHUT_RDWR, 0},
    /* tcp_conn_fail(ECONNRESET) shuts the receive side (RDHUP|IN), then the
     * send side (HUP); the earlier OUT stays published. */
    {"reset", IN | OUT | HUP | RDHUP, -ECONNRESET, RW, FAILED, L_RESET, 0},
    {"reset, OUT interest", IN | OUT | HUP | RDHUP, -ECONNRESET, OUT, OUT | HUP | ERR, L_RESET, 0},
    {"reset, no interest", IN | OUT | HUP | RDHUP, -ECONNRESET, 0, HUP | ERR, L_RESET, 0},
    {"reset after own SHUT_WR", IN | OUT | HUP | RDHUP, -ECONNRESET, IN | RDHUP, IN | RDHUP | HUP | ERR, L_RESET_SHUT_WR, 0},
    /* A refused or timed-out dial: tcp_conn_fail() from SYN_SENT publishes
     * OUT (tcp_conn_set_state to CLOSED), RDHUP|IN and HUP. Caladan reports
     * a refusal as ECONNRESET, Linux as ECONNREFUSED. */
    {"refused", IN | OUT | HUP | RDHUP, -ECONNRESET, OUT, OUT | HUP | ERR, L_REFUSED, 0},
    {"refused, full interest", IN | OUT | HUP | RDHUP, -ECONNRESET, RW, FAILED, L_REFUSED, 0},
    {"connect timeout", IN | OUT | HUP | RDHUP, -ETIMEDOUT, OUT, OUT | HUP | ERR, L_REFUSED, 0},
    /* tcp_abort(), or SHUT_WR before ESTABLISHED: tcp_conn_fail(ECONNABORTED)
     * publishes what a reset does; Linux has no such state, a reset is closest. */
    {"abort", IN | OUT | HUP | RDHUP, -ECONNABORTED, RW, FAILED, L_RESET, 0},
    /* A listener (no connection): tcpq shutdown publishes IN|RDHUP|HUP. */
    {"listener shut down", IN | RDHUP | HUP, 0, IN | RDHUP, IN | RDHUP | HUP, L_NONE, 0},
};

int main(void)
{
    char a[64], b[64], d[64];
    unsigned int measured[L_STATES];
    int failures = 0;
    setvbuf(stdout, NULL, _IOLBF, 0); /* keep every line before an assertion */
    printf("SIMULATED: Caladan never starts; native masks follow its tcp.c, tcp_get_status is a double\n");
    for (int s = 0; s < L_STATES; ++s) {
        measured[s] = measure(s);
        printf("LINUX reference (real kernel loopback socket): %-26s %s\n", state_names[s], bits(measured[s], a));
        if (measured[s] != linux_ref[s]) {
            printf("  FAIL: expected %s\n", bits(linux_ref[s], a));
            ++failures;
        }
    }

    static struct tcpconn conn;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i) {
        const struct row *r = &rows[i];
        conn.status = r->status;
        unsigned int got = caladan_epoll_events(r->native, r->reference == L_NONE ? NULL : &conn, r->interest);
        unsigned int lin = r->reference == L_NONE ? got : linux_ref[r->reference] & (r->interest | ERR | HUP);
        printf("SIMULATED caladan: %-31s native=%-20s adapter=%-20s linux=%s", r->name,
               bits(r->native, a), bits(got, b), r->reference == L_NONE ? "n/a" : bits(lin, d));
        if (got ^ lin) printf("  (differs: %s)", bits(got ^ lin, a));
        printf("\n");
        /* HUP may lag Linux until the FIN is read, but is never invented. */
        if (got != r->expected || (got ^ lin) != r->differs || (r->differs & got & HUP)) {
            printf("  FAIL: expected adapter=%s differing in %s\n", bits(r->expected, a), bits(r->differs, b));
            ++failures;
        }
    }

    /* Every native mask, status and interest: HUP requires native HUP and
     * RDHUP on connections, ERR is dropped only for a clean local SHUT_WR,
     * nothing else changes, and the status is read as before. The failures
     * are every c->err tcp_conn_fail records; tcp_conn_shutdown_tx passes
     * tcp_tx_ctl's -ENOMEM, so tcp_get_status returns +ENOMEM. */
    static const int statuses[] = {0, -EINPROGRESS, -EPIPE, -ECONNRESET, -ETIMEDOUT, -ECONNABORTED,
                                   -EHOSTUNREACH, ENOMEM};
    static const unsigned int all[] = {IN, OUT, ERR, HUP, RDHUP};
    unsigned int masks = 1u << (sizeof(all) / sizeof(all[0]));
    long checked = 0;
    for (unsigned int nm = 0; nm < masks; ++nm)
        for (unsigned int im = 0; im < masks; ++im)
            for (size_t si = 0; si < sizeof(statuses) / sizeof(statuses[0]); ++si)
                for (int listener = 0; listener < 2; ++listener) {
                    unsigned int native = 0, interest = 0;
                    for (size_t k = 0; k < sizeof(all) / sizeof(all[0]); ++k) {
                        if (nm & (1u << k)) native |= all[k];
                        if (im & (1u << k)) interest |= all[k];
                    }
                    tcpconn_t *c = listener ? NULL : &conn;
                    conn.status = statuses[si];
                    status_calls = 0;
                    unsigned int old = previous(native, c, interest);
                    int old_calls = status_calls;
                    status_calls = 0;
                    unsigned int got = caladan_epoll_events(native, c, interest);
                    unsigned int hup = listener ? native & HUP :
                                       (native & (HUP | RDHUP)) == (HUP | RDHUP) ? HUP : 0;
                    unsigned int err = c && conn.status == -EPIPE ? native & ERR : old & ERR;
                    assert((got & ~(HUP | ERR)) == (old & ~(HUP | ERR)));
                    assert((got & HUP) == hup);
                    assert((got & ERR) == err);
                    assert(!(got & HUP) || (native & HUP));
                    assert(status_calls == old_calls);
                    ++checked;
                }
    printf("SIMULATED caladan: %ld native/status/interest combinations: only HUP and the "
           "clean SHUT_WR ERR changed, never invented\n", checked);

    if (failures) {
        printf("SIMULATED: %d caladan readiness cases FAILED\n", failures);
        return 1;
    }
    printf("SIMULATED: caladan readiness cases passed\n");
    return 0;
}
