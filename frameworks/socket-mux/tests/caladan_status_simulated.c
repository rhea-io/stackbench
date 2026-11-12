/* SIMULATED connection status, not Caladan, DPDK or NIC evidence. Caladan
 * never starts: the adapter's own caladan_conn_status() and
 * caladan_peer_status() run on a double of tcp_get_status() returning what
 * stacks/caladan/runtime/net/tcp.c returns in each state. Linux references
 * are measured on real kernel loopback sockets in the same states. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "caladan_status.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

struct tcpconn { int status; }; /* opaque to the adapter */
static int status_calls;
int tcp_get_status(tcpconn_t *c) { ++status_calls; return c->status; }

/* What Linux reports for one socket: getpeername() (0 or errno), SO_ERROR
 * and a second connect() (0 or errno). */
struct linux_ref { int peer, so_error, connect; };
enum ref { R_ACCEPTED, R_DIALED, R_SYN_SENT, R_REFS, R_NONE = R_REFS };
static const char *const ref_names[R_REFS] = {
    "accepted, established", "own dial, established", "own dial, SYN_SENT"};
static const struct linux_ref linux_expected[R_REFS] = {
    [R_ACCEPTED] = {0, 0, EISCONN}, [R_DIALED] = {0, 0, EISCONN},
    [R_SYN_SENT] = {ENOTCONN, 0, EALREADY}};

static struct linux_ref observe(int fd, const struct sockaddr_in *peer, const struct sockaddr_in *dest)
{
    struct linux_ref r;
    struct sockaddr_in a;
    socklen_t len = sizeof(a);
    r.peer = getpeername(fd, (struct sockaddr *)&a, &len) ? errno : 0;
    if (!r.peer) CHECK(len == sizeof(a) && a.sin_port == peer->sin_port &&
                       a.sin_addr.s_addr == peer->sin_addr.s_addr);
    len = sizeof(r.so_error);
    CHECK(!getsockopt(fd, SOL_SOCKET, SO_ERROR, &r.so_error, &len));
    r.connect = connect(fd, (const struct sockaddr *)dest, sizeof(*dest)) ? errno : 0;
    return r;
}
static int tcp_state(int fd)
{
    struct tcp_info info;
    socklen_t len = sizeof(info);
    CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len));
    return info.tcpi_state;
}
static void measure(struct linux_ref out[R_REFS])
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in c_addr;
    socklen_t len = sizeof(a);
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(l >= 0 && c >= 0 && !bind(l, (struct sockaddr *)&a, len));
    CHECK(!getsockname(l, (struct sockaddr *)&a, &len));
    /* Backlog 0 queues one connection: the next SYN is dropped while the
     * accept queue is full, so that dial stays in SYN_SENT. */
    CHECK(!listen(l, 0) && !connect(c, (struct sockaddr *)&a, len));
    len = sizeof(c_addr);
    CHECK(!getsockname(c, (struct sockaddr *)&c_addr, &len));
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(s >= 0 && connect(s, (struct sockaddr *)&a, sizeof(a)) == -1 && errno == EINPROGRESS);
    usleep(50000);
    CHECK(tcp_state(s) == TCP_SYN_SENT);
    out[R_SYN_SENT] = observe(s, &a, &a);
    CHECK(tcp_state(s) == TCP_SYN_SENT);
    close(s);
    int p = accept(l, NULL, NULL);
    CHECK(p >= 0);
    out[R_ACCEPTED] = observe(p, &c_addr, &a);
    out[R_DIALED] = observe(c, &a, &a);
    close(p);
    close(c);
    close(l);
}

static const struct row {
    const char *name;
    int status;     /* tcp_get_status() in that state */
    bool accepted;
    int conn, peer; /* adapter results: caladan_conn_status, caladan_peer_status */
    enum ref reference;
    bool so_error_differs;
} rows[] = {
    /* tcp_rx_listener() answers the SYN and sets SYN_RECEIVED; tcp_queue_recv()
     * queues the connection for tcp_accept() right then. */
    {"accepted, SYN_RECEIVED", -EINPROGRESS, true, 0, 0, R_ACCEPTED, false},
    {"accepted, established", 0, true, 0, 0, R_ACCEPTED, false},
    /* __tcp_dial() returns -EINPROGRESS after the SYN, in SYN_SENT. Linux's
     * SO_ERROR is 0 there; the adapter keeps reporting EINPROGRESS. */
    {"own dial, SYN_SENT", -EINPROGRESS, false, -EINPROGRESS, -ENOTCONN, R_SYN_SENT, true},
    {"own dial, established", 0, false, 0, 0, R_DIALED, false},
    /* tcp_conn_fail() from SYN_RECEIVED: a reset, or the handshake timed out. */
    {"accepted, reset in SYN_RECEIVED", -ECONNRESET, true, -ECONNRESET, -ECONNRESET, R_NONE, false},
    {"accepted, handshake timeout", -ETIMEDOUT, true, -ETIMEDOUT, -ETIMEDOUT, R_NONE, false},
    {"own dial, refused", -ECONNRESET, false, -ECONNRESET, -ECONNRESET, R_NONE, false},
};

static const char *err(int e) { return e ? strerrorname_np(e < 0 ? -e : e) : "0"; }

int main(void)
{
    struct linux_ref measured[R_REFS];
    int failures = 0;
    setvbuf(stdout, NULL, _IOLBF, 0); /* keep every line before an assertion */
    printf("SIMULATED: Caladan never starts; tcp_get_status is a double following its tcp.c\n");
    measure(measured);
    for (int r = 0; r < R_REFS; ++r) {
        const struct linux_ref *m = &measured[r], *e = &linux_expected[r];
        printf("LINUX reference (real kernel loopback socket): %-24s getpeername=%s SO_ERROR=%s connect=%s\n",
               ref_names[r], err(m->peer), err(m->so_error), err(m->connect));
        if (m->peer != e->peer || m->so_error != e->so_error || m->connect != e->connect) {
            printf("  FAIL: expected getpeername=%s SO_ERROR=%s connect=%s\n",
                   err(e->peer), err(e->so_error), err(e->connect));
            ++failures;
        }
    }

    static struct tcpconn conn;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i) {
        const struct row *r = &rows[i];
        conn.status = r->status;
        int got = caladan_conn_status(&conn, r->accepted), peer = caladan_peer_status(&conn, r->accepted);
        printf("SIMULATED caladan: %-32s status=%-12s getpeername=%-12s SO_ERROR=%s", r->name,
               err(r->status), err(peer), err(got));
        bool bad = got != r->conn || peer != r->peer;
        if (r->reference != R_NONE) {
            const struct linux_ref *m = &measured[r->reference];
            printf("  linux: getpeername=%s SO_ERROR=%s", err(m->peer), err(m->so_error));
            bad |= -peer != m->peer || (-got != m->so_error) != r->so_error_differs;
            /* mux_connect: EALREADY while in progress, else EISCONN. */
            bad |= (got == -EINPROGRESS ? EALREADY : EISCONN) != m->connect;
        }
        printf("\n");
        if (bad) {
            printf("  FAIL: expected getpeername=%s SO_ERROR=%s\n", err(r->peer), err(r->conn));
            ++failures;
        }
    }

    /* Every status and origin: only an accepted connection's -EINPROGRESS
     * changes, and the native status is read exactly once. */
    static const int statuses[] = {0, -EINPROGRESS, -EPIPE, -ECONNRESET, -ETIMEDOUT, -ECONNABORTED,
                                   -EHOSTUNREACH, ENOMEM};
    for (size_t si = 0; si < sizeof(statuses) / sizeof(statuses[0]); ++si)
        for (int accepted = 0; accepted < 2; ++accepted) {
            conn.status = statuses[si];
            int conn_status = accepted && conn.status == -EINPROGRESS ? 0 : conn.status;
            status_calls = 0;
            assert(caladan_conn_status(&conn, accepted) == conn_status && status_calls == 1);
            status_calls = 0;
            assert(caladan_peer_status(&conn, accepted) ==
                   (conn_status == -EINPROGRESS ? -ENOTCONN : conn_status) && status_calls == 1);
        }

    if (failures) {
        printf("SIMULATED: %d caladan status cases FAILED\n", failures);
        return 1;
    }
    printf("SIMULATED: caladan status cases passed\n");
    return 0;
}
