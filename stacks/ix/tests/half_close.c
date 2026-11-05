/*
 * SIMULATED test of IX's native TCP write half-close through its socket
 * layer. The real lwIP TCP sources, pbuf.c, tcp_api.c, the batched syscall
 * dispatch, the timer wheel and sockets/{kern,events,sock,epoll,fd,socket}.c
 * run against a scripted peer on an in-memory network with a manual clock.
 * Cases 14 and 15 also exhaust the descriptor table of either of two
 * socket-layer CPUs. This is not evidence of behaviour on a NIC or against
 * a real TCP stack.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>

#include <ix/bitmap.h>

#include "../sockets/internal.h"
#include "../sockets/bsyscall.h"
#include "../sockets/include/ix_socket.h"
#include "sim.h"

int ix_sock_poll(struct epoll *epoll, struct epoll_event *events, int max_events);
void ix_flush(void);

/* Case 11: the existing batched call, event and return numbers are ABI. */
_Static_assert(KSYS_UDP_SEND == 0 && KSYS_UDP_SENDV == 1 && KSYS_UDP_RECV_DONE == 2 &&
               KSYS_TCP_CONNECT == 3 && KSYS_TCP_ACCEPT == 4 && KSYS_TCP_REJECT == 5 &&
               KSYS_TCP_SEND == 6 && KSYS_TCP_SENDV == 7 && KSYS_TCP_RECV_DONE == 8 &&
               KSYS_TCP_CLOSE == 9 && KSYS_TCP_LISTEN == 10, "KSYS numbers changed");
_Static_assert(KSYS_TCP_SHUTDOWN == 11 && KSYS_NR == 12, "KSYS_TCP_SHUTDOWN must be appended");
_Static_assert(USYS_UDP_RECV == 0 && USYS_UDP_SENT == 1 && USYS_TCP_CONNECTED == 2 &&
               USYS_TCP_KNOCK == 3 && USYS_TCP_RECV == 4 && USYS_TCP_SENT == 5 &&
               USYS_TCP_DEAD == 6 && USYS_TIMER == 7 && USYS_NR == 8, "USYS numbers changed");
_Static_assert(RET_OK == 0 && RET_NOMEM == 1 && RET_NOBUFS == 2 && RET_INVAL == 3 &&
               RET_AGAIN == 4 && RET_FAULT == 5 && RET_NOSYS == 6 && RET_NOTSUP == 7 &&
               RET_BADH == 8 && RET_CLOSED == 9 && RET_CONNREFUSED == 10, "RET values changed");
_Static_assert(SYS_BPOLL == 0 && SYS_BCALL == 1 && SYS_COREID == 10 && SYS_NR == 11,
               "SYS numbers changed");

#define IX_PORT 80
#define IX_PORT1 81
#define IX_PORT2 82 /* case 15's listeners */
#define ALL_EV (EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLHUP)

static const char *current_case = "setup";
static int epfd; /* fd 0, the descriptor value HAProxy's epoll often has */
static int lfd;
/* The socket layer's CPU 1: its epoll and its listener on IX_PORT1. */
static int ep1, lfd1;
/* One idle connection stays established for the whole run; flush_full_batch()
 * fills batches with calls on it. */
static struct sim_peer keeper;
static int keeper_fd;
static struct sim_allocs baseline;
static unsigned char buf[SIM_RX_MAX];

#define CHECK(cond)                                                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            fprintf(stderr, "SIMULATED %s: check failed at %s:%d: %s\n", current_case,  \
                    __FILE__, __LINE__, #cond);                                         \
            abort();                                                                    \
        }                                                                               \
    } while (0)

#define WAIT(cond)                                                                      \
    do {                                                                                \
        int wait_steps_ = 0;                                                            \
        while (!(cond)) {                                                               \
            CHECK(++wait_steps_ < 10000);                                               \
            ix_loop();                                                                  \
        }                                                                               \
    } while (0)

static void run(int n)
{
    while (n-- > 0)
        ix_loop();
}

static void fill(unsigned char *data, size_t len, unsigned seed)
{
    size_t i;

    for (i = 0; i < len; i++)
        data[i] = (unsigned char) (seed * 31 + i * 7 + (i >> 8));
}

static int fcntl_va(int fd, int cmd, ...)
{
    va_list ap;
    int ret;

    va_start(ap, cmd);
    ret = ix_fcntl(fd, cmd, ap);
    va_end(ap);
    return ret;
}

static struct socket *sock_of(int fd)
{
    struct socket *s;

    CHECK(ix_fd_slookup(fd, &s, 0) == 0);
    ix_fd_srelease(s);
    return s;
}

static void watch(int ep, int fd, uint32_t events)
{
    struct epoll_event ev = { .events = events, .data.fd = fd };

    CHECK(ix_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
}

/* Readiness without running the stack. */
static uint32_t ready(int ep, int fd)
{
    struct epoll_event ev[64];
    struct epoll *e;
    uint32_t events = 0;
    int i, n;

    CHECK(ix_fd_elookup(ep, &e) == 0);
    n = ix_sock_poll(e, ev, 64);
    ix_fd_erelease(e);
    for (i = 0; i < n; i++)
        if (ev[i].data.fd == fd)
            events |= ev[i].events;
    return events;
}

static int so_error(int fd)
{
    int value = -1;
    socklen_t len = sizeof(value);

    CHECK(ix_getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len) == 0);
    return value;
}

static int is_state(const struct sim_peer *p, const char *state)
{
    return !strcmp(sim_pcb_state(p), state);
}

static void send_all(int fd, const unsigned char *data, size_t len)
{
    size_t off = 0;
    int spins = 0;

    while (off < len) {
        ssize_t n = ix_send(fd, (void *) (data + off), len - off, 0);

        if (n < 0) {
            CHECK(errno == EAGAIN && ++spins < 10000);
            continue;
        }
        off += n;
    }
}

/* Reads exactly @len bytes, at most @chunk per pass, then checks them. */
static void recv_exact(int fd, const unsigned char *expect, size_t len, size_t chunk)
{
    size_t got = 0;
    int spins = 0;

    while (got < len) {
        size_t want = len - got < chunk ? len - got : chunk;
        ssize_t n = ix_recv(fd, buf + got, want, 0);

        if (n < 0) {
            CHECK(errno == EAGAIN && ++spins < 10000);
            continue;
        }
        CHECK(n > 0);
        got += n;
        ix_loop();
    }
    CHECK(!memcmp(buf, expect, len));
}

static void expect_eof(int fd)
{
    CHECK(ix_recv(fd, buf, 1, 0) == 0);
    CHECK(ix_recv(fd, buf, 1, 0) == 0);
}

/* Fills the batch until the next command flushes it from the application,
 * as many calls between two epoll_waits do. */
static void flush_full_batch(void)
{
    hid_t handle = sock_of(keeper_fd)->data.conn.handle;

    CHECK(karr->len > 0);
    while (karr->len < karr->max_len)
        ix_tcp_recv_done(handle, 0);
    ix_tcp_recv_done(handle, 0);
    CHECK(karr->len == 1);
}

static int accept_conn(struct sim_peer *p, uint16_t port)
{
    int fd, spins = 0;

    sim_peer_init(p, port);
    sim_peer_connect(p, IX_PORT);
    while ((fd = ix_accept(lfd, NULL, NULL)) < 0) {
        CHECK(errno == EAGAIN && ++spins < 100);
        ix_loop();
    }
    CHECK(fcntl_va(fd, F_SETFL, O_NONBLOCK) == 0);
    watch(epfd, fd, ALL_EV);
    WAIT(p->established && (ready(epfd, fd) & EPOLLOUT));
    return fd;
}

static int connect_to(struct sim_peer *p, uint16_t port, int listen)
{
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(port) };
    int fd;

    sim_peer_init(p, port);
    p->listen = listen;
    dst.sin_addr.s_addr = htonl(SIM_PEER_IP);
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd > 0);
    CHECK(ix_connect(fd, (struct sockaddr *) &dst, sizeof(dst)) == -1 && errno == EINPROGRESS);
    CHECK(ix_shutdown(fd, SHUT_WR) == -1 && errno == ENOTCONN);
    watch(epfd, fd, ALL_EV);
    return fd;
}

/* Lets lwIP's timers retire TIME_WAIT and closing PCBs (2 MSL), then
 * checks that every dataplane and socket object was released. */
static void check_released(void)
{
    struct sim_allocs a;

    sim_set_step_us(250 * 1000);
    run(600);
    sim_set_step_us(1000);
    CHECK(sim_pcbs() == 1 && is_state(&keeper, "ESTABLISHED"));
    sim_dp_allocs(&a);
    CHECK(a.tcp_pcb == baseline.tcp_pcb && a.tcp_pcb_listen == baseline.tcp_pcb_listen);
    CHECK(a.tcp_seg == baseline.tcp_seg && a.pbuf == baseline.pbuf);
    CHECK(a.pbuf_payload == baseline.pbuf_payload);
    CHECK(a.api == baseline.api && a.id == baseline.id);
    CHECK(a.sockets == baseline.sockets);
}

static void begin(const char *name)
{
    current_case = name;
}

static void pass(void)
{
    printf("SIMULATED %s: ok\n", current_case);
}

/* Case 1: the FIN follows every accepted byte, also across a ring wrap,
 * and goes out as one FIN-only segment once all of them are ACKed. */
static void case_fin_after_all_data(void)
{
    static unsigned char data[12000];
    struct sim_peer p;
    struct socket *s;
    int fd;

    begin("case 1 (FIN only after all data is ACKed, across a ring wrap)");
    fd = accept_conn(&p, 40001);
    fill(data, sizeof(data), 1);
    p.wnd = 2 * SIM_MSS;
    send_all(fd, data, 6000);
    s = sock_of(fd);
    WAIT(s->data.conn.send_buf_len == 0);
    CHECK(ix_send(fd, data + 6000, 6000, 0) == 6000);
    CHECK(s->data.conn.send_buf_off + s->data.conn.send_buf_len > SND_BUF_SIZE);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    CHECK(s->data.conn.flags & CONN_TX_SHUT_PENDING);
    CHECK(ready(epfd, fd) == EPOLLOUT);
    WAIT(p.got_fin);
    CHECK(p.rx_len == sizeof(data) && !memcmp(p.rx, data, sizeof(data)));
    CHECK(p.fin_segs == 1 && p.fin_data_segs == 0 && p.fin_early_segs == 0);
    CHECK(p.beyond_window == 0 && !p.got_rst);
    WAIT(is_state(&p, "FIN_WAIT_2"));
    CHECK(ready(epfd, fd) == EPOLLOUT);

    sim_peer_fin(&p);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    CHECK(ready(epfd, fd) == ALL_EV);
    expect_eof(fd);
    CHECK(is_state(&p, "TIME_WAIT"));
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

/* Case 2: after SHUT_WR the socket keeps receiving, over more than one
 * receive window with window updates, until the peer's FIN. */
static void case_receive_after_shut_wr(void)
{
    static unsigned char data[3 * SIM_RCV_WND + 1000];
    struct sim_peer p;
    int fd;

    begin("case 2 (receive after SHUT_WR across several windows)");
    fd = accept_conn(&p, 40002);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(p.got_fin);
    CHECK(p.fin_segs == 1 && p.fin_data_segs == 0);
    WAIT(is_state(&p, "FIN_WAIT_2"));

    fill(data, sizeof(data), 2);
    sim_peer_send(&p, data, sizeof(data));
    sim_peer_fin(&p);
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == EPIPE);
    recv_exact(fd, data, sizeof(data), 1000);
    CHECK(p.wnd_updates >= 3);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    CHECK(ready(epfd, fd) == ALL_EV);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

/* Case 3: Linux readiness: local SHUT_WR reports OUT (and IN with data),
 * a peer FIN reports IN|RDHUP, HUP only once both directions are closed,
 * a reset adds ERR; RDHUP is reported only when it was requested. */
static void case_readiness(void)
{
    struct sim_peer a, b, c;
    int ep2, fd;

    begin("case 3 (readiness table, RDHUP only when requested)");
    ep2 = ix_epoll_create(8);
    CHECK(ep2 > 0);

    fd = accept_conn(&a, 40031);
    watch(ep2, fd, EPOLLIN | EPOLLOUT | EPOLLHUP);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(a.got_fin);
    CHECK(ready(epfd, fd) == EPOLLOUT && ready(ep2, fd) == EPOLLOUT);
    sim_peer_send(&a, "abc", 3);
    WAIT(ready(epfd, fd) & EPOLLIN);
    CHECK(ready(epfd, fd) == (EPOLLIN | EPOLLOUT));
    sim_peer_fin(&a);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    CHECK(ready(epfd, fd) == ALL_EV);
    CHECK(ready(ep2, fd) == (EPOLLIN | EPOLLOUT | EPOLLHUP));
    CHECK(ix_recv(fd, buf, sizeof(buf), 0) == 3 && !memcmp(buf, "abc", 3));
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);

    fd = accept_conn(&b, 40032);
    watch(ep2, fd, EPOLLIN | EPOLLOUT | EPOLLHUP);
    sim_peer_fin(&b);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    CHECK(ready(epfd, fd) == (EPOLLIN | EPOLLOUT | EPOLLRDHUP));
    CHECK(ready(ep2, fd) == (EPOLLIN | EPOLLOUT));
    expect_eof(fd);
    CHECK(ready(epfd, fd) == (EPOLLIN | EPOLLOUT | EPOLLRDHUP));
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    CHECK(ready(epfd, fd) == ALL_EV);
    CHECK(ready(ep2, fd) == (EPOLLIN | EPOLLOUT | EPOLLHUP));
    WAIT(b.got_fin && is_state(&b, "NONE"));
    CHECK(ready(epfd, fd) == ALL_EV);
    CHECK(ix_close(fd) == 0);

    fd = accept_conn(&c, 40033);
    watch(ep2, fd, EPOLLIN | EPOLLOUT | EPOLLHUP);
    sim_peer_rst(&c);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(ready(ep2, fd) == (EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLERR));
    CHECK(ix_close(fd) == 0);

    CHECK(ix_close(ep2) == 0);
    sim_peer_fini(&a);
    sim_peer_fini(&b);
    sim_peer_fini(&c);
    check_released();
    pass();
}

/* Case 4: the peer closes first (LAST_ACK), and both close at once
 * (CLOSING); the application still holds the descriptor when lwIP
 * retires the PCB. */
static void case_peer_first_and_simultaneous(void)
{
    static unsigned char req[500], resp[3000];
    struct sim_peer p, q;
    int fd;

    begin("case 4a (peer FIN first: response after it, LAST_ACK)");
    fd = accept_conn(&p, 40041);
    fill(req, sizeof(req), 41);
    fill(resp, sizeof(resp), 42);
    sim_peer_send(&p, req, sizeof(req));
    sim_peer_fin(&p);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    CHECK(!(ready(epfd, fd) & EPOLLHUP));
    recv_exact(fd, req, sizeof(req), sizeof(req));
    expect_eof(fd);
    CHECK(is_state(&p, "CLOSE_WAIT"));
    send_all(fd, resp, sizeof(resp));
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    CHECK(ready(epfd, fd) == ALL_EV);
    WAIT(p.got_fin && is_state(&p, "NONE"));
    CHECK(p.rx_len == sizeof(resp) && !memcmp(p.rx, resp, sizeof(resp)));
    CHECK(p.fin_segs == 1 && p.fin_data_segs == 0 && p.fin_early_segs == 0 && !p.got_rst);
    run(5);
    CHECK(ready(epfd, fd) == ALL_EV);
    expect_eof(fd);
    CHECK(ix_send(fd, resp, 1, 0) == -1 && errno == EPIPE);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();

    begin("case 4b (simultaneous close: CLOSING, then TIME_WAIT expiry while held)");
    fd = accept_conn(&q, 40042);
    q.auto_ack = 0;
    sim_peer_fin(&q);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(is_state(&q, "CLOSING"));
    CHECK(q.got_fin && q.fin_data_segs == 0);
    CHECK(ready(epfd, fd) == ALL_EV);
    q.auto_ack = 1;
    sim_peer_ack(&q);
    WAIT(is_state(&q, "TIME_WAIT"));
    sim_set_step_us(250 * 1000);
    run(600);
    sim_set_step_us(1000);
    CHECK(is_state(&q, "NONE"));
    CHECK(ready(epfd, fd) == ALL_EV);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&q);
    check_released();
    pass();
}

/* Case 5: lwIP frees the TIME_WAIT PCB of a write-half-closed connection
 * without a callback; reading and closing afterwards must not use it. */
static void case_hold_past_time_wait(void)
{
    static unsigned char data[2000];
    struct sim_peer p;
    int fd;

    begin("case 5 (descriptor held past TIME_WAIT expiry, then read and closed)");
    fd = accept_conn(&p, 40005);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(p.got_fin && is_state(&p, "FIN_WAIT_2"));
    fill(data, sizeof(data), 5);
    sim_peer_send(&p, data, sizeof(data));
    sim_peer_fin(&p);
    WAIT(is_state(&p, "TIME_WAIT"));
    CHECK(ready(epfd, fd) == ALL_EV);
    sim_set_step_us(250 * 1000);
    run(600);
    sim_set_step_us(1000);
    CHECK(is_state(&p, "NONE"));
    recv_exact(fd, data, sizeof(data), 700);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

/* Case 6: data with a FIN, or a reset, before accept is delivered after
 * the accept, also when the application's full batch flushes the accept;
 * the event never goes to cookie 0, here an epoll. */
static void case_end_before_accept(void)
{
    static unsigned char req[500], data[300];
    struct sim_peer p, q, r, t;
    int fd;

    begin("case 6a (data and FIN before accept: data then EOF; fd 0 untouched)");
    sim_peer_init(&p, 40061);
    sim_peer_connect(&p, IX_PORT);
    fill(req, sizeof(req), 61);
    sim_peer_send(&p, req, sizeof(req));
    sim_peer_fin(&p);
    WAIT(p.fin_sent && p.snd_una == p.snd_nxt);
    run(5);
    CHECK(!p.got_rst && is_state(&p, "CLOSE_WAIT"));
    CHECK(fds[epfd].type == FD_EPOLL && (ready(epfd, lfd) & EPOLLIN));
    fd = ix_accept(lfd, NULL, NULL);
    CHECK(fd > 0);
    CHECK(fcntl_va(fd, F_SETFL, O_NONBLOCK) == 0);
    watch(epfd, fd, ALL_EV);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    CHECK(ready(epfd, fd) == (EPOLLIN | EPOLLOUT | EPOLLRDHUP));
    recv_exact(fd, req, sizeof(req), sizeof(req));
    expect_eof(fd);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(p.got_fin && is_state(&p, "NONE"));
    CHECK(!p.got_rst && fds[epfd].type == FD_EPOLL);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();

    begin("case 6b (data and reset before accept: data, ECONNRESET once, then 0)");
    sim_peer_init(&q, 40062);
    sim_peer_connect(&q, IX_PORT);
    fill(data, sizeof(data), 62);
    sim_peer_send(&q, data, sizeof(data));
    WAIT(q.tx_off == q.tx_len && q.snd_una == q.snd_nxt);
    sim_peer_rst(&q);
    run(3);
    CHECK(is_state(&q, "NONE"));
    fd = ix_accept(lfd, NULL, NULL);
    CHECK(fd > 0);
    CHECK(fcntl_va(fd, F_SETFL, O_NONBLOCK) == 0);
    watch(epfd, fd, ALL_EV);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    recv_exact(fd, data, sizeof(data), sizeof(data));
    CHECK(ix_recv(fd, buf, 1, 0) == -1 && errno == ECONNRESET);
    expect_eof(fd);
    CHECK(so_error(fd) == 0);
    CHECK(fds[epfd].type == FD_EPOLL);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&q);
    check_released();
    pass();

    begin("case 6c (data and FIN before an accept run by a full batch's flush)");
    sim_peer_init(&r, 40063);
    sim_peer_connect(&r, IX_PORT);
    fill(req, sizeof(req), 63);
    sim_peer_send(&r, req, sizeof(req));
    sim_peer_fin(&r);
    WAIT(r.fin_sent && r.snd_una == r.snd_nxt);
    run(5);
    CHECK(!r.got_rst && is_state(&r, "CLOSE_WAIT"));
    fd = ix_accept(lfd, NULL, NULL);
    CHECK(fd > 0);
    CHECK(fcntl_va(fd, F_SETFL, O_NONBLOCK) == 0);
    watch(epfd, fd, ALL_EV);
    flush_full_batch();
    /* The flush handled the accept's events right after its returns. */
    CHECK(ready(epfd, fd) == (EPOLLIN | EPOLLOUT | EPOLLRDHUP));
    run(5);
    CHECK(ready(epfd, fd) == (EPOLLIN | EPOLLOUT | EPOLLRDHUP));
    recv_exact(fd, req, sizeof(req), sizeof(req));
    expect_eof(fd);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(r.got_fin && is_state(&r, "NONE"));
    CHECK(!r.got_rst && fds[epfd].type == FD_EPOLL);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&r);
    check_released();
    pass();

    begin("case 6d (data and reset before an accept run by a full batch's flush)");
    sim_peer_init(&t, 40064);
    sim_peer_connect(&t, IX_PORT);
    fill(data, sizeof(data), 64);
    sim_peer_send(&t, data, sizeof(data));
    WAIT(t.tx_off == t.tx_len && t.snd_una == t.snd_nxt);
    sim_peer_rst(&t);
    run(3);
    CHECK(is_state(&t, "NONE"));
    fd = ix_accept(lfd, NULL, NULL);
    CHECK(fd > 0);
    CHECK(fcntl_va(fd, F_SETFL, O_NONBLOCK) == 0);
    watch(epfd, fd, ALL_EV);
    flush_full_batch();
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    run(5);
    recv_exact(fd, data, sizeof(data), sizeof(data));
    CHECK(ix_recv(fd, buf, 1, 0) == -1 && errno == ECONNRESET);
    expect_eof(fd);
    CHECK(so_error(fd) == 0);
    CHECK(fds[epfd].type == FD_EPOLL);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&t);
    check_released();
    pass();
}

/* Case 7: the peer's window closes as it ACKs the last data and the
 * FIN-only segment is lost; its window update brings the FIN back. */
static void case_zero_window_lost_fin(void)
{
    static unsigned char data[2000];
    struct sim_peer p;
    int fd;

    begin("case 7 (zero window and a lost FIN, recovered by the window update)");
    fd = accept_conn(&p, 40007);
    fill(data, sizeof(data), 7);
    p.wnd = 0;
    p.drop_fin = 1;
    send_all(fd, data, sizeof(data));
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(p.fins_dropped == 1);
    CHECK(p.rx_len == sizeof(data) && !memcmp(p.rx, data, sizeof(data)));
    CHECK(p.fin_data_segs == 0 && p.fin_early_segs == 0);
    run(3000);
    CHECK(!p.got_fin && !p.got_rst && is_state(&p, "FIN_WAIT_1"));
    CHECK(ready(epfd, fd) == EPOLLOUT);
    p.wnd = 65535;
    sim_peer_ack(&p);
    WAIT(p.got_fin);
    CHECK(p.fin_data_segs == 0 && p.fin_early_segs == 0 && p.beyond_window == 0);
    WAIT(is_state(&p, "FIN_WAIT_2"));
    sim_peer_fin(&p);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

/* Case 8: the FIN cannot be allocated; the socket layer retries it once
 * per loop, and a close while it waits on the retry list is safe. */
static void case_fin_allocation_failure(void)
{
    struct sim_peer p, q;
    struct socket *s;
    int fd;

    begin("case 8a (FIN allocation failure, retried once per loop)");
    fd = accept_conn(&p, 40081);
    s = sock_of(fd);
    sim_fail_payload_allocs(3);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    run(1);
    CHECK((s->data.conn.flags & CONN_TX_SHUT_RETRY) && p.fin_segs == 0);
    run(2);
    CHECK((s->data.conn.flags & CONN_TX_SHUT_RETRY) && p.fin_segs == 0);
    WAIT(p.got_fin);
    CHECK(!(s->data.conn.flags & CONN_TX_SHUT_RETRY));
    CHECK(p.fin_segs == 1 && p.fin_data_segs == 0 && !p.got_rst);
    WAIT(is_state(&p, "FIN_WAIT_2"));
    CHECK(ready(epfd, fd) == EPOLLOUT);
    sim_peer_fin(&p);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();

    begin("case 8b (close while the FIN waits on the retry list)");
    fd = accept_conn(&q, 40082);
    s = sock_of(fd);
    sim_fail_payload_allocs(1);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    run(1);
    CHECK(s->data.conn.flags & CONN_TX_SHUT_RETRY);
    CHECK(ix_close(fd) == 0);
    /* As when the batch is full: the close completes and frees the socket
     * before the next loop walks the retry list. */
    ix_flush();
    CHECK(sim_socket_allocs() == baseline.sockets);
    WAIT(q.got_fin);
    CHECK(q.fin_segs == 1 && q.fin_data_segs == 0 && !q.got_rst);
    sim_peer_fin(&q);
    run(5);
    sim_peer_fini(&q);
    check_released();
    pass();
}

/* Case 9: close after SHUT_WR still drains first; SO_LINGER still resets;
 * SHUT_WR repeats; writing after SHUT_WR fails with EPIPE. */
static void case_close_after_shut_wr(void)
{
    static unsigned char data[8000];
    struct sim_peer p, q;
    struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    int fd;

    begin("case 9a (close after SHUT_WR with data pending; repeat; EPIPE)");
    fd = accept_conn(&p, 40091);
    p.wnd = SIM_MSS;
    fill(data, sizeof(data), 9);
    CHECK(ix_send(fd, data, sizeof(data), 0) == sizeof(data));
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == EPIPE);
    CHECK(ix_shutdown(fd, SHUT_RD) == -1 && errno == EOPNOTSUPP);
    CHECK(ix_shutdown(fd, SHUT_RDWR) == -1 && errno == EOPNOTSUPP);
    CHECK(ix_shutdown(fd, 7) == -1 && errno == EINVAL);
    CHECK(p.fin_segs == 0);
    CHECK(ix_close(fd) == 0);
    WAIT(p.got_fin);
    CHECK(p.rx_len == sizeof(data) && !memcmp(p.rx, data, sizeof(data)));
    CHECK(p.fin_segs == 1 && p.fin_data_segs == 0 && p.fin_early_segs == 0 && !p.got_rst);
    sim_peer_fin(&p);
    run(5);
    sim_peer_fini(&p);
    check_released();
    pass();

    begin("case 9b (SO_LINGER close after SHUT_WR resets)");
    fd = accept_conn(&q, 40092);
    CHECK(ix_setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(q.got_fin && is_state(&q, "FIN_WAIT_2"));
    CHECK(ix_close(fd) == 0);
    WAIT(q.got_rst);
    CHECK(is_state(&q, "NONE"));
    sim_peer_fini(&q);
    check_released();
    pass();
}

/* Case 10: a refused connect and a reset are errors the application sees:
 * SO_ERROR (returned once), recv after buffered data, send. */
static void case_errors(void)
{
    static unsigned char data[200];
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(9001) };
    struct sim_peer p, q, r;
    int fd;

    begin("case 10a (refused connect: SO_ERROR is ECONNREFUSED once)");
    fd = connect_to(&p, 9001, SIM_PEER_REFUSE);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(p.refused == 1);
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(so_error(fd) == ECONNREFUSED);
    CHECK(so_error(fd) == 0);
    dst.sin_addr.s_addr = htonl(SIM_PEER_IP);
    CHECK(ix_connect(fd, (struct sockaddr *) &dst, sizeof(dst)) == -1 && errno == ECONNABORTED);
    expect_eof(fd);
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == EPIPE);
    CHECK(ix_shutdown(fd, SHUT_WR) == -1 && errno == ENOTCONN);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();

    begin("case 10b (reset of a connected socket: data, ECONNRESET once, then 0)");
    fd = connect_to(&q, 9002, SIM_PEER_ACCEPT);
    WAIT(q.established && (ready(epfd, fd) & EPOLLOUT));
    CHECK(!(ready(epfd, fd) & EPOLLERR) && so_error(fd) == 0);
    fill(data, sizeof(data), 10);
    sim_peer_send(&q, data, sizeof(data));
    WAIT(ready(epfd, fd) & EPOLLIN);
    sim_peer_rst(&q);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    recv_exact(fd, data, sizeof(data), sizeof(data));
    CHECK(ix_recv(fd, buf, 1, 0) == -1 && errno == ECONNRESET);
    expect_eof(fd);
    CHECK(so_error(fd) == 0);
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == EPIPE);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&q);
    check_released();
    pass();

    begin("case 10c (reset of an accepted socket: SO_ERROR is ECONNRESET once)");
    fd = accept_conn(&r, 40103);
    sim_peer_rst(&r);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(so_error(fd) == ECONNRESET);
    CHECK(so_error(fd) == 0);
    expect_eof(fd);
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == EPIPE);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&r);
    check_released();
    pass();
}

/* Takes RTT samples until lwIP's estimate settles, as earlier traffic
 * would: from the initial 1 s variance, the doubling RTO takes far longer
 * to reach TCP_MAXRTX than this test runs. */
static void settle_rtt(int fd)
{
    struct socket *s = sock_of(fd);
    int i;

    for (i = 0; i < 32; i++) {
        CHECK(ix_send(fd, buf, 100, 0) == 100);
        WAIT(s->data.conn.send_buf_len == 0);
    }
}

/* Case 13: as on Linux, a connection that lwIP's timers end reports
 * ETIMEDOUT: the peer loses every segment until TCP_SYNMAXRTX (a SYN) or
 * TCP_MAXRTX (data or a FIN) retransmissions, or past tcp_slowtmr's
 * 2*TCP_MSL limit in LAST_ACK. */
static void case_timeouts(void)
{
    static unsigned char data[3000], req[300];
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(9131) };
    struct sim_peer p, q, r, t, u;
    uint32_t fin_tick;
    unsigned sent;
    int fd;

    begin("case 13a (every SYN lost until TCP_SYNMAXRTX: SO_ERROR is ETIMEDOUT once)");
    fd = connect_to(&p, 9131, SIM_PEER_ACCEPT);
    p.blackhole = 1;
    sim_set_step_us(10 * 1000);
    WAIT(p.dropped == 1 + sim_tcp_synmaxrtx);
    CHECK(is_state(&p, "SYN_SENT") && ready(epfd, fd) == 0);
    WAIT(ready(epfd, fd) & EPOLLERR);
    sim_set_step_us(1000);
    CHECK(p.dropped == 1 + sim_tcp_synmaxrtx && is_state(&p, "NONE"));
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(so_error(fd) == ETIMEDOUT);
    CHECK(so_error(fd) == 0);
    dst.sin_addr.s_addr = htonl(SIM_PEER_IP);
    CHECK(ix_connect(fd, (struct sockaddr *) &dst, sizeof(dst)) == -1 && errno == ECONNABORTED);
    expect_eof(fd);
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == EPIPE);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();

    begin("case 13b (data lost until TCP_MAXRTX: buffered data, ETIMEDOUT once, then 0)");
    fd = accept_conn(&q, 40132);
    settle_rtt(fd);
    fill(req, sizeof(req), 132);
    sim_peer_send(&q, req, sizeof(req));
    WAIT(q.tx_off == q.tx_len && q.snd_una == q.snd_nxt);
    q.blackhole = 1;
    fill(data, sizeof(data), 133);
    CHECK(ix_send(fd, data, sizeof(data), 0) == sizeof(data));
    run(20);
    sent = q.dropped;
    CHECK(sent > 0);
    sim_set_step_us(50 * 1000);
    WAIT(q.dropped == sent + sim_tcp_maxrtx);
    CHECK(is_state(&q, "ESTABLISHED") && !(ready(epfd, fd) & EPOLLERR));
    WAIT(ready(epfd, fd) & EPOLLERR);
    sim_set_step_us(1000);
    CHECK(q.dropped == sent + sim_tcp_maxrtx && is_state(&q, "NONE"));
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    recv_exact(fd, req, sizeof(req), sizeof(req));
    CHECK(ix_recv(fd, buf, 1, 0) == -1 && errno == ETIMEDOUT);
    expect_eof(fd);
    CHECK(so_error(fd) == 0);
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == EPIPE);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&q);
    check_released();
    pass();

    begin("case 13c (FIN lost until TCP_MAXRTX in FIN_WAIT_1: send is ETIMEDOUT once, then EPIPE)");
    fd = connect_to(&r, 9133, SIM_PEER_ACCEPT);
    WAIT(r.established && (ready(epfd, fd) & EPOLLOUT));
    settle_rtt(fd);
    r.blackhole = 1;
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    run(20);
    CHECK(r.dropped == 1 && is_state(&r, "FIN_WAIT_1"));
    sim_set_step_us(50 * 1000);
    WAIT(r.dropped == 1 + sim_tcp_maxrtx);
    CHECK(is_state(&r, "FIN_WAIT_1") && ready(epfd, fd) == EPOLLOUT);
    WAIT(ready(epfd, fd) & EPOLLERR);
    sim_set_step_us(1000);
    CHECK(r.dropped == 1 + sim_tcp_maxrtx && is_state(&r, "NONE"));
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == ETIMEDOUT);
    CHECK(ix_send(fd, data, 1, 0) == -1 && errno == EPIPE);
    CHECK(so_error(fd) == 0);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&r);
    check_released();
    pass();

    begin("case 13d (FIN lost until TCP_MAXRTX in LAST_ACK: SO_ERROR is ETIMEDOUT once)");
    fd = accept_conn(&t, 40134);
    settle_rtt(fd);
    sim_peer_fin(&t);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    expect_eof(fd);
    t.blackhole = 1;
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    run(20);
    CHECK(t.dropped == 1 && is_state(&t, "LAST_ACK"));
    CHECK(ready(epfd, fd) == ALL_EV);
    sim_set_step_us(50 * 1000);
    WAIT(t.dropped == 1 + sim_tcp_maxrtx);
    CHECK(is_state(&t, "LAST_ACK") && ready(epfd, fd) == ALL_EV);
    WAIT(ready(epfd, fd) & EPOLLERR);
    sim_set_step_us(1000);
    CHECK(t.dropped == 1 + sim_tcp_maxrtx && is_state(&t, "NONE"));
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(so_error(fd) == ETIMEDOUT);
    CHECK(so_error(fd) == 0);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&t);
    check_released();
    pass();

    /* Without settle_rtt(), the RTO doubles from the initial 1 s variance
     * and is far from TCP_MAXRTX when the LAST_ACK limit, counted in
     * tcp_slowtmr ticks from the peer's FIN (its last segment), expires. */
    begin("case 13e (FIN lost past the 2*TCP_MSL LAST_ACK limit: tcp_slowtmr's removal is ETIMEDOUT once)");
    fd = accept_conn(&u, 40135);
    sim_peer_fin(&u);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    fin_tick = sim_tcp_ticks();
    expect_eof(fd);
    u.blackhole = 1;
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    run(20);
    CHECK(u.dropped == 1 && is_state(&u, "LAST_ACK"));
    CHECK(ready(epfd, fd) == ALL_EV);
    sim_set_step_us(50 * 1000);
    WAIT(sim_tcp_ticks() - fin_tick == sim_tcp_last_ack_ticks - 1);
    CHECK(is_state(&u, "LAST_ACK") && ready(epfd, fd) == ALL_EV);
    CHECK(u.dropped > 1 && u.dropped < 1 + sim_tcp_maxrtx);
    WAIT(ready(epfd, fd) & EPOLLERR);
    sim_set_step_us(1000);
    /* Removed at the limit with retransmissions left: by tcp_slowtmr, not
     * by the retransmission timer. */
    CHECK(sim_tcp_ticks() - fin_tick >= sim_tcp_last_ack_ticks);
    CHECK(sim_tcp_ticks() - fin_tick <= sim_tcp_last_ack_ticks + 1);
    CHECK(u.dropped < 1 + sim_tcp_maxrtx && is_state(&u, "NONE"));
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(so_error(fd) == ETIMEDOUT);
    CHECK(so_error(fd) == 0);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&u);
    check_released();
    pass();
}

/* The slots and bitmaps of both socket-layer CPUs, as they were. */
static struct ix_file_handle fds_snap[2 * CORE_MAX_SOCKS];
static unsigned long bitmap_snap[2][BITMAP_LONG_SIZE(CORE_MAX_SOCKS)];
static int fillers[CORE_MAX_SOCKS];

static void snap_tables(void)
{
    memcpy(fds_snap, fds, sizeof(fds_snap));
    memcpy(bitmap_snap[0], fds_bitmap[0], sizeof(bitmap_snap[0]));
    memcpy(bitmap_snap[1], fds_bitmap[1], sizeof(bitmap_snap[1]));
}

static int tables_unchanged(void)
{
    return !memcmp(fds_snap, fds, sizeof(fds_snap)) &&
           !memcmp(bitmap_snap[0], fds_bitmap[0], sizeof(bitmap_snap[0])) &&
           !memcmp(bitmap_snap[1], fds_bitmap[1], sizeof(bitmap_snap[1]));
}

static int fds_used(int cpu)
{
    int i, n = 0;

    for (i = 0; i < BITMAP_LONG_SIZE(CORE_MAX_SOCKS); i++)
        n += __builtin_popcountl(fds_bitmap[cpu][i]);
    return n;
}

/* Fills @cpu's descriptor table, then: socket(), epoll_create() and
 * accept() fail with EMFILE and change no slot or bitmap word of either
 * CPU; the connection accept() found no descriptor for is reset and
 * released; one close makes room for accept() and socket() again. */
static void exhaust_cpu(int cpu, int ep, int listener, uint16_t port, uint16_t peer_port,
                        uint16_t refuse_port)
{
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(refuse_port) };
    struct sim_allocs before, after;
    struct sim_peer p, q, r;
    struct socket *l;
    long objects;
    int used, n, i, fd, freed, err;

    coreid = cpu;
    used = fds_used(cpu);
    /* The rest of the table holds epolls, which close releases. */
    for (n = 0; n < CORE_MAX_SOCKS - used; n++) {
        fillers[n] = ix_epoll_create(1);
        CHECK(fillers[n] >= cpu * CORE_MAX_SOCKS && fillers[n] < (cpu + 1) * CORE_MAX_SOCKS);
    }
    CHECK(fds_used(cpu) == CORE_MAX_SOCKS);
    snap_tables();

    errno = 0;
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    err = errno;
    CHECK(tables_unchanged());
    CHECK(fd == -1 && err == EMFILE);
    errno = 0;
    fd = ix_epoll_create(1);
    err = errno;
    CHECK(tables_unchanged());
    CHECK(fd == -1 && err == EMFILE);

    sim_dp_allocs(&before);
    objects = sim_socket_allocs();
    sim_peer_init(&p, peer_port);
    sim_peer_connect(&p, port);
    WAIT(p.established && (ready(ep, listener) & EPOLLIN));
    l = sock_of(listener);
    CHECK(l->data.listener.pend_cnt == 1);
    ix_flush();
    CHECK(karr->len == 0);
    errno = 0;
    CHECK(ix_accept(listener, NULL, NULL) == -1 && errno == EMFILE);
    /* Neither queued any more nor owned by a socket... */
    CHECK(l->data.listener.pend_cnt == 0 && STAILQ_EMPTY(&l->data.listener.pendings));
    CHECK(ready(ep, listener) == 0);
    CHECK(sim_socket_allocs() == objects);
    /* ...but reset, its close return naming no descriptor: cookie 0, the
     * cookie before accept, is descriptor 0 (CPU 0's epoll here). */
    CHECK(karr->len == 1 && karr->descs[0].sysnr == KSYS_TCP_CLOSE);
    ix_flush();
    CHECK(karr->len == 0 && ((struct bsys_ret *) &karr->descs[0])->cookie == (uint64_t) -1);
    CHECK(tables_unchanged());
    WAIT(p.got_rst);
    CHECK(is_state(&p, "NONE"));
    sim_dp_allocs(&after);
    CHECK(after.tcp_pcb == before.tcp_pcb && after.api == before.api && after.id == before.id);
    CHECK(ix_accept(listener, NULL, NULL) == -1 && errno == EAGAIN);
    CHECK(tables_unchanged() && fds[0].type == FD_EPOLL);

    /* One close makes room for accept()... */
    freed = fillers[n / 2];
    CHECK(ix_close(freed) == 0);
    CHECK(fds[freed].type == FD_UNUSED && fds_used(cpu) == CORE_MAX_SOCKS - 1);
    sim_peer_init(&q, peer_port + 1);
    sim_peer_connect(&q, port);
    WAIT(q.established && (ready(ep, listener) & EPOLLIN));
    fd = ix_accept(listener, NULL, NULL);
    CHECK(fd == freed && fds[fd].owner == cpu);
    errno = 0;
    CHECK(ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) == -1 && errno == EMFILE);
    CHECK(fcntl_va(fd, F_SETFL, O_NONBLOCK) == 0);
    watch(ep, fd, ALL_EV);
    WAIT(ready(ep, fd) & EPOLLOUT);
    sim_peer_send(&q, "abc", 3);
    WAIT(ready(ep, fd) & EPOLLIN);
    CHECK(ix_recv(fd, buf, sizeof(buf), 0) == 3 && !memcmp(buf, "abc", 3));
    CHECK(ix_close(fd) == 0);
    /* The close return releases the descriptor on its own CPU. */
    ix_flush();
    CHECK(fds[freed].type == FD_UNUSED);

    /* ...and for socket(), connected so that close releases it. */
    sim_peer_init(&r, refuse_port);
    r.listen = SIM_PEER_REFUSE;
    dst.sin_addr.s_addr = htonl(SIM_PEER_IP);
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd == freed && fds[fd].owner == cpu);
    CHECK(ix_connect(fd, (struct sockaddr *) &dst, sizeof(dst)) == -1 && errno == EINPROGRESS);
    watch(ep, fd, ALL_EV);
    WAIT(ready(ep, fd) & EPOLLERR);
    CHECK(so_error(fd) == ECONNREFUSED);
    CHECK(ix_close(fd) == 0);
    ix_flush();
    CHECK(fds[freed].type == FD_UNUSED);

    for (i = 0; i < n; i++)
        if (fillers[i] != freed)
            CHECK(ix_close(fillers[i]) == 0);
    CHECK(fds_used(cpu) == used);
    coreid = 0;

    sim_peer_fin(&q);
    run(5);
    sim_peer_fini(&p);
    sim_peer_fini(&q);
    sim_peer_fini(&r);
    check_released();
}

enum { LISTENER_IDLE, LISTENER_PENDING, LISTENER_HANDSHAKE };

/* @cpu has one free descriptor, @freed: a listener on @port is closed idle,
 * with a connection accept() has not taken, or while IX's SYN-ACK of a
 * handshake is lost. The connection is reset, the native listener freed,
 * and the return of its close, the last to name the descriptor, releases
 * it. */
static void close_listener(int cpu, int ep, int freed, uint16_t port, uint16_t peer_port,
                           int mode)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
    struct sim_allocs before, after;
    struct sim_peer p, q;
    long objects;
    int fd;

    sim_dp_allocs(&before);
    objects = sim_socket_allocs();
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd == freed && fds[fd].owner == cpu);
    CHECK(ix_bind(fd, (struct sockaddr *) &addr, sizeof(addr)) == 0);
    CHECK(ix_listen(fd, 64) == 0);
    watch(ep, fd, EPOLLIN);
    sim_peer_init(&p, peer_port);
    if (mode == LISTENER_PENDING) {
        sim_peer_connect(&p, port);
        WAIT(p.established && (ready(ep, fd) & EPOLLIN));
        CHECK(sock_of(fd)->data.listener.pend_cnt == 1);
    } else if (mode == LISTENER_HANDSHAKE) {
        /* In SYN_RCVD lwIP's callback argument is the listener's. */
        p.blackhole = 1;
        sim_peer_connect(&p, port);
        WAIT(p.dropped == 1);
        CHECK(is_state(&p, "SYN_RCVD"));
    }

    CHECK(ix_close(fd) == 0);
    CHECK(fds[fd].type == FD_RELEASED);
    errno = 0;
    CHECK(ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) == -1 && errno == EMFILE);
    ix_flush();
    CHECK(karr->len == 0);
    CHECK(fds[fd].type == FD_UNUSED && fds_used(cpu) == CORE_MAX_SOCKS - 1);
    CHECK(sim_socket_allocs() == objects);
    CHECK(is_state(&p, "NONE"));
    if (mode == LISTENER_PENDING) {
        WAIT(p.got_rst);
    } else if (mode == LISTENER_HANDSHAKE) {
        /* The reset was lost too; the peer's ACK finds no connection. */
        p.blackhole = 0;
        sim_peer_ack(&p);
        WAIT(p.got_rst);
    }
    /* No native listener is left: a new connection never gets a SYN-ACK. */
    sim_peer_init(&q, peer_port + 3);
    sim_peer_connect(&q, port);
    WAIT(q.got_rst);
    CHECK(q.rcv_nxt == 0);
    sim_dp_allocs(&after);
    CHECK(after.tcp_pcb == before.tcp_pcb && after.tcp_pcb_listen == before.tcp_pcb_listen);
    CHECK(after.api == before.api && after.id == before.id);
    sim_peer_fini(&p);
    sim_peer_fini(&q);

    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd == freed);
    CHECK(ix_close(fd) == 0);
    CHECK(fds[fd].type == FD_UNUSED);
}

/* Leaves @cpu one free descriptor: a socket never connected gives it back
 * when closed, and so do listeners (close_listener()). */
static void close_releases(int cpu, int ep, uint16_t port, uint16_t peer_port)
{
    int used, n, i, fd, freed;
    long objects;

    coreid = cpu;
    used = fds_used(cpu);
    for (n = 0; n < CORE_MAX_SOCKS - used; n++) {
        fillers[n] = ix_epoll_create(1);
        CHECK(fillers[n] >= cpu * CORE_MAX_SOCKS && fillers[n] < (cpu + 1) * CORE_MAX_SOCKS);
    }
    freed = fillers[n / 2];
    CHECK(ix_close(freed) == 0);
    CHECK(fds_used(cpu) == CORE_MAX_SOCKS - 1);

    /* socket(), then close() before connect(), then socket() again. */
    objects = sim_socket_allocs();
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd == freed && fds[fd].owner == cpu);
    CHECK(ix_close(fd) == 0);
    CHECK(fds[freed].type == FD_UNUSED && fds_used(cpu) == CORE_MAX_SOCKS - 1);
    CHECK(sim_socket_allocs() == objects);
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd == freed);
    CHECK(ix_close(fd) == 0);

    close_listener(cpu, ep, freed, port, peer_port, LISTENER_IDLE);
    close_listener(cpu, ep, freed, port, peer_port + 1, LISTENER_PENDING);
    close_listener(cpu, ep, freed, port, peer_port + 2, LISTENER_HANDSHAKE);

    for (i = 0; i < n; i++)
        if (fillers[i] != freed)
            CHECK(ix_close(fillers[i]) == 0);
    CHECK(fds_used(cpu) == used);
    coreid = 0;
    check_released();
}

/* Case 15: closes that release descriptors on a CPU out of them. */
static void case_close_releases(void)
{
    begin("case 15a (socket-layer CPU 1 with one free descriptor: socket() closed before "
          "connect(), and listeners closed idle, with a pending connection or mid-handshake, "
          "give it back)");
    close_releases(1, ep1, IX_PORT2, 40151);
    pass();

    begin("case 15b (socket-layer CPU 0 with one free descriptor: the same)");
    close_releases(0, epfd, IX_PORT2, 40161);
    pass();
}

/* Case 14: an IX CPU out of descriptors. The two CPUs are the socket
 * layer's descriptor tables (its coreid), taking turns on this thread over
 * the one simulated dataplane CPU. */
static void case_descriptor_exhaustion(void)
{
    begin("case 14a (socket-layer CPU 1 without a free descriptor: EMFILE, no slot of CPU 0 "
          "written, the refused connection reset and released, room after one close)");
    exhaust_cpu(1, ep1, lfd1, IX_PORT1, 40141, 9141);
    pass();

    begin("case 14b (socket-layer CPU 0 without a free descriptor: the same, no slot of CPU 1 "
          "written)");
    exhaust_cpu(0, epfd, lfd, IX_PORT, 40144, 9144);
    pass();
}

static const struct {
    const char *name;
    void (*run)(void);
} cases[] = {
    { "1", case_fin_after_all_data },
    { "2", case_receive_after_shut_wr },
    { "3", case_readiness },
    { "4", case_peer_first_and_simultaneous },
    { "5", case_hold_past_time_wait },
    { "6", case_end_before_accept },
    { "7", case_zero_window_lost_fin },
    { "8", case_fin_allocation_failure },
    { "9", case_close_after_shut_wr },
    { "10", case_errors },
    { "13", case_timeouts },
    { "14", case_descriptor_exhaustion },
    { "15", case_close_releases },
};

/* Without arguments every case runs; otherwise only the numbered ones. */
int main(int argc, char **argv)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(IX_PORT) };
    size_t i;
    int j;

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("SIMULATED: IX write half-close test. Real lwIP TCP, tcp_api.c, batched "
           "syscalls, timer wheel and socket layer; scripted peer, in-memory network, "
           "manual clock; no NIC, EAL or real TCP peer.\n");

    sim_dp_init();
    sim_socket_init();

    epfd = ix_epoll_create(64);
    CHECK(epfd == 0);
    lfd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(lfd > 0);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    CHECK(ix_bind(lfd, (struct sockaddr *) &addr, sizeof(addr)) == 0);
    CHECK(ix_listen(lfd, 64) == 0);
    watch(epfd, lfd, EPOLLIN);
    keeper_fd = accept_conn(&keeper, 40000);
    /* The socket layer's CPU 1, on this thread: an epoll and a listener in
     * its own descriptor range. */
    coreid = 1;
    ep1 = ix_epoll_create(64);
    CHECK(ep1 == CORE_MAX_SOCKS);
    lfd1 = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(lfd1 == CORE_MAX_SOCKS + 1);
    addr.sin_port = htons(IX_PORT1);
    CHECK(ix_bind(lfd1, (struct sockaddr *) &addr, sizeof(addr)) == 0);
    CHECK(ix_listen(lfd1, 64) == 0);
    watch(ep1, lfd1, EPOLLIN);
    coreid = 0;
    /* The listeners and the keeper stay open; every case returns to this. */
    sim_dp_allocs(&baseline);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int selected = argc < 2;

        for (j = 1; j < argc; j++)
            selected |= !strcmp(argv[j], cases[i].name);
        if (selected)
            cases[i].run();
    }
    begin("case 11 (KSYS/USYS/RET/SYS numbers unchanged)");
    pass(); /* checked by the _Static_asserts above */
    begin("case 12 (allocation counters back at the baseline after every case)");
    pass(); /* checked by check_released() after every case */

    CHECK(ready(epfd, keeper_fd) == EPOLLOUT && !keeper.got_rst);
    printf("SIMULATED: %s IX half-close cases passed\n", argc < 2 ? "all" : "the selected");
    return 0;
}
