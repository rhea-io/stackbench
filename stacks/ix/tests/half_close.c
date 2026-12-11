/*
 * SIMULATED test of IX's native TCP write half-close through its socket
 * layer. The real lwIP TCP sources, pbuf.c, tcp_api.c, the batched syscall
 * dispatch, the timer wheel and sockets/{kern,events,sock,epoll,fd,socket}.c
 * run against a scripted peer on an in-memory network with a manual clock.
 * Cases 14 and 15 also exhaust the descriptor table of either of two
 * socket-layer CPUs. Cases 16 and 17 close and reopen the peer's window,
 * which for most of them is scaled as Linux scales it, on accepted and on
 * outbound connections, also with timestamps. Case 18 waits for the
 * closes of a thread (ix_close_wait). Case 19 fills the send ring with a
 * writev's first iovec. Cases 20 and 21 count the ooseq nodes each insert
 * visits (ix/test_hooks.h) and check the queue and its tail hint after
 * each one. Cases 22 and 23 keep segments unacked and check that
 * tcp_output() finds the unacked queue's last segment without a walk, and
 * the queue and its tail hint after each step. Case 24 uses the socket
 * layer's tables of the highest CPU id IX accepts and checks that a CPU id
 * beyond them aborts. Case 25 lets tcp_slowtmr() drop an ooseq queue
 * the peer stopped filling. This is not evidence of
 * behaviour on a NIC or against a real TCP stack.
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
#include <sys/wait.h>
#include <unistd.h>

#include <ix/bitmap.h>
#include <ix/test_hooks.h>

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

/* Writes what the socket takes now from @data at *@off, as an application
 * woken by EPOLLOUT would. */
static void write_some(int fd, const unsigned char *data, size_t len, size_t *off)
{
    ssize_t n;

    while (*off < len) {
        n = ix_send(fd, (void *) (data + *off), len - *off, 0);
        if (n < 0) {
            CHECK(errno == EAGAIN);
            return;
        }
        *off += n;
    }
}

/* The application keeps writing @len bytes for at most @steps loops;
 * returns whether the peer received them all. */
static int stream(int fd, struct sim_peer *p, const unsigned char *data, size_t len, size_t *off,
                  int steps)
{
    while (p->rx_len < len && steps-- > 0) {
        write_some(fd, data, len, off);
        ix_loop();
    }
    return p->rx_len == len && !memcmp(p->rx, data, len);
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

/* Accepts a connection from @p; its SYN offers window scale @wscale if not 0,
 * and timestamps if @timestamps. */
static int accept_with(struct sim_peer *p, uint16_t port, int wscale, int timestamps)
{
    int fd, spins = 0;

    sim_peer_init(p, port);
    p->wscale = wscale;
    p->timestamps = timestamps;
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

static int accept_peer(struct sim_peer *p, uint16_t port, int wscale)
{
    return accept_with(p, port, wscale, 0);
}

static int accept_conn(struct sim_peer *p, uint16_t port)
{
    return accept_peer(p, port, 0);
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

/* Connects to @p, which answers with window scale @wscale if not 0, and
 * accepts timestamps if @timestamps and IX's SYN offers them. */
static int connect_with(struct sim_peer *p, uint16_t port, int wscale, int timestamps)
{
    int fd = connect_to(p, port, SIM_PEER_ACCEPT);

    /* The connect, and so the SYN, leaves with the next loop's batch. */
    CHECK(p->ix_port == 0);
    p->wscale = wscale;
    p->timestamps = timestamps;
    WAIT(p->established && (ready(epfd, fd) & EPOLLOUT));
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
 * would: the RTO falls from the initial 6 tcp_slowtmr ticks (3 s) to 3
 * (1.5 s), so the doubling RTO, capped at a shift of 7, reaches TCP_MAXRTX
 * after about 1340 s rather than 2240. */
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
    sim_set_step_us(250 * 1000);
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
    sim_set_step_us(250 * 1000);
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

    /* Even with a settled RTT, TCP_MAXRTX retransmissions take far longer
     * than the LAST_ACK limit (2*TCP_MSL, 120 s), counted in tcp_slowtmr
     * ticks from the peer's FIN (its last segment): with a silent peer,
     * tcp_slowtmr ends LAST_ACK, never the retransmission timer. */
    begin("case 13d (FIN lost in LAST_ACK with a settled RTT: the 2*TCP_MSL limit comes before "
          "TCP_MAXRTX; SO_ERROR is ETIMEDOUT once)");
    fd = accept_conn(&t, 40134);
    settle_rtt(fd);
    sim_peer_fin(&t);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    fin_tick = sim_tcp_ticks();
    expect_eof(fd);
    t.blackhole = 1;
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    run(20);
    CHECK(t.dropped == 1 && is_state(&t, "LAST_ACK"));
    CHECK(ready(epfd, fd) == ALL_EV);
    sim_set_step_us(50 * 1000);
    WAIT(sim_tcp_ticks() - fin_tick == sim_tcp_last_ack_ticks - 1);
    CHECK(is_state(&t, "LAST_ACK") && ready(epfd, fd) == ALL_EV);
    CHECK(t.dropped > 1 && t.dropped < 1 + sim_tcp_maxrtx);
    WAIT(ready(epfd, fd) & EPOLLERR);
    sim_set_step_us(1000);
    CHECK(sim_tcp_ticks() - fin_tick >= sim_tcp_last_ack_ticks);
    CHECK(sim_tcp_ticks() - fin_tick <= sim_tcp_last_ack_ticks + 1);
    CHECK(t.dropped < 1 + sim_tcp_maxrtx && is_state(&t, "NONE"));
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(so_error(fd) == ETIMEDOUT);
    CHECK(so_error(fd) == 0);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&t);
    check_released();
    pass();

    /* Without settle_rtt(), the RTO doubles from the initial 3 s variance
     * and is further still from TCP_MAXRTX when the LAST_ACK limit
     * expires. */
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

static unsigned char zw_data[100000];

/* Ends a connection whose data all arrived: the peer's FIN, then close. */
static void finish(int fd, struct sim_peer *p)
{
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(p->got_fin && is_state(p, "FIN_WAIT_2"));
    sim_peer_fin(p);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(p);
    check_released();
}

/* Lets the peer close its window to zero after @first bytes; returns when
 * IX knows it, which is when IX starts its persist timer. */
static void close_window(int fd, struct sim_peer *p, size_t first)
{
    struct socket *s = sock_of(fd);

    fill(zw_data, sizeof(zw_data), p->port);
    p->wnd = 0;
    CHECK(ix_send(fd, zw_data, first, 0) == (ssize_t) first);
    WAIT(p->rx_len == first && s->data.conn.send_buf_len == 0 && sim_pcb_snd_wnd(p) == 0);
}

/*
 * Case 16: the peer's window closes while the application keeps writing,
 * and reopens: by a pure window update (also one that is lost), in small
 * steps, or while tcp_write() fails. The peers of 16a-16e, 16g, 16h and
 * 16j-16m use window scale 7, as Linux does. 16j-16m repeat 16a and 16g on
 * an outbound connection, and with timestamps.
 *
 * Persist intervals are tcp_persist_backoff[] RTO_UNITS (500 ms): 1.5 s up
 * to 60 s. Cases that wait for probes step the clock by PROBE_STEP_US until
 * check_released() returns it to 1 ms.
 */
#define PROBE_STEP_US (50 * 1000)

/* The peer's application stops reading: it leaves IX a scaled window
 * smaller than a segment, which IX cannot fill, with nothing in flight.
 * The persist timer runs, and the peer answers its probes with that
 * window. Returns the bytes the peer received. */
static size_t stall_small_window(int fd, struct sim_peer *p, size_t *off)
{
    const size_t len = sizeof(zw_data);
    struct socket *s = sock_of(fd);
    unsigned segs, probes;
    size_t got;
    long wnd;

    p->stalled = 1;
    CHECK(!stream(fd, p, zw_data, len, off, 3000));
    got = p->rx_len;
    wnd = sim_pcb_snd_wnd(p);
    CHECK(wnd > 0 && wnd < SIM_MSS && wnd % 128 == 0);
    CHECK(got < len && s->data.conn.send_buf_len > 0 && sim_pcb_persist(p));
    segs = p->data_segs;
    probes = p->probes;
    /* Longer than the longest backoff step. */
    CHECK(!stream(fd, p, zw_data, len, off, 1500) && p->rx_len == got);
    CHECK(p->probes_ts == (p->ts_ok ? p->probes : 0) && p->ts_missing == 0);
    CHECK(p->probes > probes && p->probes_answered == p->probes && p->data_segs == segs);
    CHECK(sim_pcb_snd_wnd(p) == wnd && sim_pcb_persist(p) && is_state(p, "ESTABLISHED"));
    return got;
}

/* Cases 16a, 16g and 16j-16m: the stall, then the peer's drain, after
 * which its window update is delivered or @lost. */
static void stall_and_drain(int fd, struct sim_peer *p, unsigned seed, int lost)
{
    const size_t len = sizeof(zw_data);
    size_t off = 0, got;

    sim_set_step_us(PROBE_STEP_US);
    fill(zw_data, len, seed);
    got = stall_small_window(fd, p, &off);
    /* Its window update: at most 128 times the window IX holds, as after
     * the drain of a Linux buffer of moderate size. */
    p->stalled = 0;
    p->wnd = 16384;
    if (lost) {
        /* The drain's window update is lost. */
        CHECK(stream(fd, p, zw_data, len, &off, 5000));
        CHECK(!sim_pcb_persist(p) && p->probes_answered == p->probes);
    } else {
        sim_peer_ack(p);
        run(3);
        CHECK(p->rx_len > got && !sim_pcb_persist(p));
        CHECK(stream(fd, p, zw_data, len, &off, 5000));
    }
    CHECK(p->probes_ts == (p->ts_ok ? p->probes : 0) && p->ts_missing == 0);
    CHECK(p->beyond_window == 0 && !p->got_rst);
    finish(fd, p);
}

static void case_small_window(void)
{
    struct sim_peer p;

    begin("case 16a (a stalled peer leaves a scaled window smaller than a segment: persist "
          "probes; the pure window update after its drain reopens it)");
    stall_and_drain(accept_peer(&p, 40201, 7), &p, 161, 0);
    pass();
}

static void case_window_steps(void)
{
    static const uint32_t steps[] = { 500, 1000, 2000, 4000, 8000, 16000 };
    const size_t len = sizeof(zw_data);
    struct sim_peer q;
    size_t off = 0, got;
    int fd, k;

    begin("case 16b (a zero scaled window reopened in steps of less than a segment)");
    fd = accept_peer(&q, 40202, 7);
    fill(zw_data, len, 162);
    q.wnd = 0;
    CHECK(!stream(fd, &q, zw_data, len, &off, 300));
    got = q.rx_len;
    CHECK(sim_pcb_snd_wnd(&q) == 0);
    for (k = 0; k < (int) (sizeof(steps) / sizeof(steps[0])); k++) {
        q.wnd = steps[k];
        sim_peer_ack(&q);
        stream(fd, &q, zw_data, len, &off, 20);
        if (k == 0)
            CHECK(sim_pcb_snd_wnd(&q) == 384 && q.rx_len == got && sim_pcb_persist(&q));
    }
    CHECK(stream(fd, &q, zw_data, len, &off, 5000));
    CHECK(q.beyond_window == 0 && !q.got_rst);
    finish(fd, &q);
    pass();
}

static void case_lost_window_update(void)
{
    const size_t len = sizeof(zw_data);
    struct sim_peer r;
    size_t off = 1000;
    int fd;

    begin("case 16c (zero window, its update lost: a persist probe finds the window)");
    fd = accept_peer(&r, 40203, 7);
    sim_set_step_us(PROBE_STEP_US);
    close_window(fd, &r, off);
    CHECK(!stream(fd, &r, zw_data, len, &off, 300));
    CHECK(r.rx_len == 1000 && sim_pcb_snd_wnd(&r) == 0 && sim_pcb_persist(&r));
    CHECK(r.probes > 0 && r.probes_answered == r.probes);
    r.wnd = 65535;
    CHECK(stream(fd, &r, zw_data, len, &off, 5000));
    CHECK(!sim_pcb_persist(&r) && r.beyond_window == 0 && !r.got_rst);
    finish(fd, &r);
    pass();
}

static void case_probes_answered(void)
{
    const size_t len = sizeof(zw_data);
    struct sim_peer t;
    struct socket *s;
    size_t off = 1000, buffered;
    uint64_t t0, elapsed;
    unsigned segs;
    int fd, k;

    begin("case 16d (the peer answers more than TCP_MAXRTX probes: the connection stays, the "
          "probes follow the backoff and carry no data, nothing is credited; then the update)");
    fd = accept_peer(&t, 40204, 7);
    s = sock_of(fd);
    close_window(fd, &t, off);
    t0 = sim_now();
    CHECK(sim_pcb_persist(&t) && t.probes == 0);
    write_some(fd, zw_data, len, &off);
    buffered = s->data.conn.send_buf_len;
    segs = t.data_segs;
    CHECK(buffered == SIM_SND_BUF);
    sim_set_step_us(10 * 1000);
    for (k = 1; k <= 8; k++) {
        WAIT(t.probes == (unsigned) k);
        elapsed = sim_now() - t0;
        CHECK(elapsed >= sim_persist_us(k) && elapsed <= sim_persist_us(k) + 2 * k * 10 * 1000);
    }
    sim_set_step_us(250 * 1000);
    WAIT(t.probes >= 2 * sim_tcp_maxrtx + 2);
    sim_set_step_us(1000);
    CHECK(t.probes_answered == t.probes && is_state(&t, "ESTABLISHED"));
    CHECK(ready(epfd, fd) == 0 && so_error(fd) == 0);
    CHECK(t.rx_len == 1000 && t.data_segs == segs && t.fin_segs == 0 && t.beyond_window == 0);
    CHECK(s->data.conn.send_buf_len == buffered && sim_pcb_persist(&t));
    t.wnd = 65535;
    sim_peer_ack(&t);
    CHECK(stream(fd, &t, zw_data, len, &off, 5000));
    CHECK(!sim_pcb_persist(&t) && t.beyond_window == 0 && !t.got_rst);
    finish(fd, &t);
    pass();
}

static void case_probes_unanswered(void)
{
    const size_t len = sizeof(zw_data);
    struct sim_peer u;
    size_t off = 1000;
    uint64_t t0, elapsed;
    int fd;

    begin("case 16e (the peer stops answering at a zero window: ETIMEDOUT after TCP_MAXRTX "
          "unanswered probes)");
    fd = accept_peer(&u, 40205, 7);
    close_window(fd, &u, off);
    t0 = sim_now();
    write_some(fd, zw_data, len, &off);
    u.blackhole = 1;
    sim_set_step_us(100 * 1000);
    WAIT(ready(epfd, fd) & EPOLLERR);
    sim_set_step_us(1000);
    elapsed = sim_now() - t0;
    CHECK(u.probes == sim_tcp_maxrtx && u.probes_answered == 0 && is_state(&u, "NONE"));
    CHECK(elapsed >= sim_persist_us(sim_tcp_maxrtx + 1));
    CHECK(elapsed <= sim_persist_us(sim_tcp_maxrtx + 1) + 2 * 100 * 1000);
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(so_error(fd) == ETIMEDOUT);
    CHECK(so_error(fd) == 0);
    expect_eof(fd);
    CHECK(ix_send(fd, zw_data, 1, 0) == -1 && errno == EPIPE);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&u);
    check_released();
    pass();
}

static void case_update_during_err_mem(void)
{
    struct sim_peer v;
    struct socket *s;
    int fd;

    begin("case 16f (the window update arrives while tcp_write() fails on a full ring nothing "
          "of which was submitted)");
    fd = accept_conn(&v, 40206);
    s = sock_of(fd);
    close_window(fd, &v, 1000);
    v.wnd = 65535;
    sim_peer_ack(&v);
    sim_fail_payload_allocs(1);
    CHECK(ix_send(fd, zw_data + 1000, SIM_SND_BUF, 0) == SIM_SND_BUF);
    CHECK(s->data.conn.send_buf_len == SIM_SND_BUF);
    run(1);
    CHECK(sim_failures_pending() == 0 && sim_pcb_snd_wnd(&v) > 0 && v.rx_len == 1000);
    /* Nothing was submitted: the whole ring still is to be. */
    CHECK(s->entry.tqe_prev != NULL && s->data.conn.send_buf_len == SIM_SND_BUF);
    WAIT(v.rx_len == 1000 + SIM_SND_BUF);
    CHECK(!memcmp(v.rx, zw_data, v.rx_len) && !v.got_rst);
    finish(fd, &v);
    pass();
}

static void case_small_window_lost_update(void)
{
    struct sim_peer w;

    begin("case 16g (a stalled peer leaves a scaled window smaller than a segment; the window "
          "update after its drain is lost: a persist probe finds the window)");
    stall_and_drain(accept_peer(&w, 40207, 7), &w, 167, 1);
    pass();
}

static void case_window_steps_lost(void)
{
    /* Steps of less than a segment, then one that opens it; the windows
     * IX sees, scaled as Linux scales a new one. */
    static const uint32_t steps[] = { 500, 1000, 16000 };
    static const long seen[] = { 384, 896 };
    const size_t len = sizeof(zw_data);
    struct sim_peer x;
    size_t off = 0, got;
    unsigned probes;
    int fd, k;

    begin("case 16h (a zero scaled window reopened in steps of less than a segment, every "
          "update lost: persist probes find each step)");
    fd = accept_peer(&x, 40208, 7);
    sim_set_step_us(PROBE_STEP_US);
    fill(zw_data, len, 168);
    x.wnd = 0;
    CHECK(!stream(fd, &x, zw_data, len, &off, 300));
    got = x.rx_len;
    CHECK(sim_pcb_snd_wnd(&x) == 0 && sim_pcb_persist(&x));
    for (k = 0; k < 2; k++) {
        x.wnd = steps[k];
        probes = x.probes;
        CHECK(!stream(fd, &x, zw_data, len, &off, 1500));
        CHECK(sim_pcb_snd_wnd(&x) == seen[k] && x.rx_len == got && sim_pcb_persist(&x));
        CHECK(x.probes > probes && x.probes_answered == x.probes);
    }
    x.wnd = steps[2];
    CHECK(stream(fd, &x, zw_data, len, &off, 5000));
    CHECK(!sim_pcb_persist(&x) && x.beyond_window == 0 && !x.got_rst);
    finish(fd, &x);
    pass();
}

static void case_small_window_in_flight(void)
{
    static unsigned char data[2500];
    struct sim_peer y;
    unsigned segs;
    int fd;

    begin("case 16i (a window smaller than a segment with data in flight: retransmissions, "
          "no probes; once it is acknowledged, probes find the lost update)");
    fd = accept_conn(&y, 40209);
    sim_set_step_us(PROBE_STEP_US);
    fill(data, sizeof(data), 169);
    /* The window comes with the ACK of new data. */
    y.wnd = 1000;
    CHECK(ix_send(fd, data, 100, 0) == 100);
    WAIT(y.rx_len == 100 && sim_pcb_snd_wnd(&y) == 1000);
    CHECK(sim_pcb_persist(&y));
    segs = y.data_segs;
    y.blackhole = 1;
    CHECK(ix_send(fd, data + 100, 400, 0) == 400);
    run(1500);
    CHECK(y.rx_len == 100 && y.data_segs >= segs + 2 && y.probes == 0 && sim_pcb_persist(&y));
    y.blackhole = 0;
    WAIT(y.rx_len == 500);
    /* A segment of SIM_MSS bytes first, which the window cannot take. */
    CHECK(ix_send(fd, data + 500, 2000, 0) == 2000);
    run(1500);
    CHECK(y.rx_len == 500 && y.probes > 0 && y.probes_answered == y.probes);
    /* Its update is lost. */
    y.wnd = 65535;
    WAIT(y.rx_len == sizeof(data));
    CHECK(!memcmp(y.rx, data, sizeof(data)) && !sim_pcb_persist(&y));
    CHECK(y.beyond_window == 0 && !y.got_rst);
    finish(fd, &y);
    pass();
}

/* IX's own connection to a server whose application stops reading, as a
 * proxy's to its backend. */
static void case_small_window_outbound(void)
{
    struct sim_peer p;
    int fd;

    begin("case 16j (16a on an outbound connection: the peer listens with window scale 7)");
    fd = connect_with(&p, 9211, 7, 0);
    CHECK(p.scaled && !p.ts_ok);
    stall_and_drain(fd, &p, 1611, 0);
    pass();
}

static void case_small_window_outbound_lost(void)
{
    struct sim_peer w;
    int fd;

    begin("case 16k (16g on an outbound connection: the peer listens with window scale 7)");
    fd = connect_with(&w, 9212, 7, 0);
    CHECK(w.scaled && !w.ts_ok);
    stall_and_drain(fd, &w, 1612, 1);
    pass();
}

/* A peer that negotiated timestamps drops IX's segments without them, as
 * FreeBSD does: only probes that carry them find the window. */
static void case_small_window_timestamps(void)
{
    struct sim_peer t;
    int fd;

    begin("case 16l (16g with timestamps offered by the peer's SYN, which it requires on "
          "every segment: each probe carries IX's current TSval and echoes the peer's)");
    fd = accept_with(&t, 40215, 7, 1);
    CHECK(t.scaled && t.ts_ok);
    stall_and_drain(fd, &t, 1613, 1);
    pass();
}

static void case_small_window_outbound_timestamps(void)
{
    struct sim_peer u;
    int fd;

    begin("case 16m (16l on an outbound connection: IX's SYN offers timestamps as its "
          "\"timestamp\" setting asks, the peer's SYN-ACK accepts them)");
    sim_set_timestamps(1);
    fd = connect_with(&u, 9214, 7, 1);
    sim_set_timestamps(0);
    CHECK(u.scaled && u.ts_ok);
    stall_and_drain(fd, &u, 1614, 1);
    pass();
}

/* Case 17: write half-close at a zero window: a FIN-only segment after it,
 * and a SHUT_WR pending on data the window holds back. */
static void case_zero_window_fin(void)
{
    static unsigned char data[2000];
    struct sim_peer p;
    int fd;

    begin("case 17a (FIN-only segment after a zero window lost, and the window update lost)");
    fd = accept_conn(&p, 40211);
    sim_set_step_us(PROBE_STEP_US);
    fill(data, sizeof(data), 171);
    p.wnd = 0;
    p.drop_fin = 1;
    send_all(fd, data, sizeof(data));
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(p.fins_dropped == 1);
    CHECK(p.rx_len == sizeof(data) && !memcmp(p.rx, data, sizeof(data)));
    run(500);
    CHECK(!p.got_fin && !p.got_rst && is_state(&p, "FIN_WAIT_1"));
    CHECK(p.probes > 0 && p.probes_answered == p.probes && p.fin_segs == 1);
    CHECK(ready(epfd, fd) == EPOLLOUT);
    p.wnd = 65535;
    WAIT(p.got_fin);
    CHECK(p.fin_segs == 2 && p.fin_data_segs == 0 && p.fin_early_segs == 0);
    CHECK(p.beyond_window == 0);
    WAIT(is_state(&p, "FIN_WAIT_2"));
    sim_peer_fin(&p);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

static void case_zero_window_shut_pending(void)
{
    static unsigned char data[6000];
    struct sim_peer q;
    struct socket *s;
    int fd;

    begin("case 17b (SHUT_WR pending on data a zero window holds back, its update lost)");
    fd = accept_conn(&q, 40212);
    sim_set_step_us(PROBE_STEP_US);
    s = sock_of(fd);
    fill(data, sizeof(data), 172);
    q.wnd = 0;
    CHECK(ix_send(fd, data, sizeof(data), 0) == sizeof(data));
    WAIT(q.rx_len > 0 && sim_pcb_snd_wnd(&q) == 0);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    CHECK(s->data.conn.flags & CONN_TX_SHUT_PENDING);
    run(500);
    CHECK(q.rx_len < sizeof(data) && !q.got_fin && q.fin_segs == 0);
    CHECK(q.probes > 0 && q.probes_answered == q.probes);
    CHECK(is_state(&q, "ESTABLISHED") && ready(epfd, fd) == EPOLLOUT);
    q.wnd = 65535;
    WAIT(q.got_fin);
    CHECK(q.rx_len == sizeof(data) && !memcmp(q.rx, data, sizeof(data)));
    CHECK(q.fin_segs == 1 && q.fin_data_segs == 0 && q.fin_early_segs == 0);
    CHECK(q.beyond_window == 0 && !q.got_rst);
    WAIT(is_state(&q, "FIN_WAIT_2"));
    sim_peer_fin(&q);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&q);
    check_released();
    pass();
}

static void case_zero_window_fin_timeout(void)
{
    struct sim_peer r;
    unsigned probes;
    int fd;

    begin("case 17c (FIN in flight at a zero window, the peer gone: send is ETIMEDOUT once "
          "after TCP_MAXRTX unanswered probes)");
    fd = accept_conn(&r, 40213);
    close_window(fd, &r, 1000);
    probes = r.probes;
    r.blackhole = 1;
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    run(5);
    CHECK(r.dropped == 1 && is_state(&r, "FIN_WAIT_1"));
    sim_set_step_us(100 * 1000);
    WAIT(ready(epfd, fd) & EPOLLERR);
    sim_set_step_us(1000);
    CHECK(r.probes - probes == sim_tcp_maxrtx && is_state(&r, "NONE"));
    CHECK(ready(epfd, fd) == (ALL_EV | EPOLLERR));
    CHECK(ix_send(fd, zw_data, 1, 0) == -1 && errno == ETIMEDOUT);
    CHECK(ix_send(fd, zw_data, 1, 0) == -1 && errno == EPIPE);
    CHECK(so_error(fd) == 0);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&r);
    check_released();
    pass();
}

static void case_zero_window_time_wait(void)
{
    struct sim_peer t;
    unsigned probes;
    int fd;

    begin("case 17d (zero window from FIN_WAIT_2 into TIME_WAIT: no probe without anything to "
          "send, no persist timer outlives the PCB)");
    fd = accept_conn(&t, 40214);
    close_window(fd, &t, 1000);
    CHECK(sim_pcb_persist(&t));
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(t.got_fin && is_state(&t, "FIN_WAIT_2"));
    CHECK(sim_pcb_snd_wnd(&t) == 0 && sim_pcb_persist(&t));
    probes = t.probes;
    /* 150 s: at least six persist expiries (1.5 s to 94.5 s after the start). */
    sim_set_step_us(50 * 1000);
    run(3000);
    sim_set_step_us(1000);
    CHECK(t.probes == probes && sim_pcb_persist(&t) && is_state(&t, "FIN_WAIT_2"));
    sim_peer_fin(&t);
    WAIT(is_state(&t, "TIME_WAIT"));
    run(5);
    CHECK(!sim_pcb_persist(&t));
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&t);
    /* lwIP frees TIME_WAIT PCBs without stopping their timer. */
    check_released();
    pass();
}

/* Case 18: ix_close_wait() polls until every descriptor this thread closed
 * is released: a close waiting for the peer to acknowledge its data, then
 * the native close's return. */
static void case_close_wait(void)
{
    static unsigned char data[1000];
    struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(IX_PORT2) };
    struct sim_peer p, q;
    int fd, listener;

    begin("case 18a (nothing closed: ix_close_wait returns at once, open connections stay)");
    CHECK(ix_close_wait(0) == 0);
    CHECK(ready(epfd, keeper_fd) == EPOLLOUT && is_state(&keeper, "ESTABLISHED"));
    pass();

    begin("case 18b (SO_LINGER close with unacknowledged data: open until the peer's ACK, "
          "-ETIMEDOUT before it, then the reset)");
    fd = accept_conn(&p, 40221);
    CHECK(ix_setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
    p.auto_ack = 0;
    fill(data, sizeof(data), 18);
    CHECK(ix_send(fd, data, sizeof(data), 0) == sizeof(data));
    WAIT(p.rx_len == sizeof(data));
    CHECK(ix_close(fd) == 0);
    CHECK(fds[fd].type == FD_RELEASED);
    /* A stopped clock: nothing retransmits, and the peer never acknowledges. */
    sim_set_step_us(0);
    CHECK(ix_close_wait(20) == -ETIMEDOUT);
    sim_set_step_us(1000);
    CHECK(fds[fd].type == FD_RELEASED && !p.got_rst);
    sim_peer_ack(&p);
    CHECK(ix_close_wait(1000) == 0);
    CHECK(fds[fd].type == FD_UNUSED);
    WAIT(p.got_rst && is_state(&p, "NONE"));
    sim_peer_fini(&p);
    check_released();
    pass();

    begin("case 18c (close with unacknowledged data: open until the peer's ACK, then the FIN)");
    fd = accept_conn(&q, 40222);
    q.auto_ack = 0;
    CHECK(ix_send(fd, data, sizeof(data), 0) == sizeof(data));
    WAIT(q.rx_len == sizeof(data));
    CHECK(ix_close(fd) == 0);
    CHECK(fds[fd].type == FD_RELEASED);
    q.auto_ack = 1;
    sim_peer_ack(&q);
    CHECK(ix_close_wait(1000) == 0);
    CHECK(fds[fd].type == FD_UNUSED);
    WAIT(q.got_fin);
    CHECK(!q.got_rst && q.fin_segs == 1);
    sim_peer_fin(&q);
    run(5);
    sim_peer_fini(&q);
    check_released();
    pass();

    begin("case 18d (a closed listener: released by its close's return, which ix_close_wait "
          "issues)");
    listener = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(listener > 0);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    CHECK(ix_bind(listener, (struct sockaddr *) &addr, sizeof(addr)) == 0);
    CHECK(ix_listen(listener, 64) == 0);
    CHECK(ix_close(listener) == 0);
    CHECK(fds[listener].type == FD_RELEASED);
    CHECK(ix_close_wait(1000) == 0);
    CHECK(fds[listener].type == FD_UNUSED);
    check_released();
    pass();
}

/* Case 19: a writev whose later iovec meets a full send ring returns the
 * bytes its earlier iovecs put in the ring, as Linux's writev does; -1 and
 * EAGAIN only when it put none. A caller that retries from the returned
 * count sends no byte twice. */
static void case_writev_partial(void)
{
    static unsigned char data[SIM_SND_BUF + 3000];
    struct iovec iov[2];
    struct sim_peer p;
    size_t off, half;
    ssize_t n;
    int fd, spins = 0;

    begin("case 19 (writev after a full ring: the earlier iovecs' bytes, -1 only with none)");
    fd = accept_conn(&p, 40191);
    fill(data, sizeof(data), 191);
    /* Nothing is ACKed, so the ring stays full. */
    p.blackhole = 1;
    iov[0] = (struct iovec) { data, SND_BUF_SIZE };
    iov[1] = (struct iovec) { data + SND_BUF_SIZE, 100 };
    CHECK(ix_writev(fd, iov, 2) == SND_BUF_SIZE);
    CHECK(sock_of(fd)->data.conn.send_buf_len == SND_BUF_SIZE);
    iov[0] = (struct iovec) { data + SND_BUF_SIZE, 100 };
    iov[1] = (struct iovec) { data + SND_BUF_SIZE + 100, 100 };
    CHECK(ix_writev(fd, iov, 2) == -1 && errno == EAGAIN);
    p.blackhole = 0;
    off = SND_BUF_SIZE;
    while (off < sizeof(data)) {
        half = (sizeof(data) - off) / 2;
        iov[0] = (struct iovec) { data + off, half };
        iov[1] = (struct iovec) { data + off + half, sizeof(data) - off - half };
        n = ix_writev(fd, iov, 2);
        if (n < 0) {
            CHECK(errno == EAGAIN && ++spins < 10000);
            ix_loop();
            continue;
        }
        off += n;
    }
    WAIT(p.rx_len == sizeof(data));
    CHECK(!memcmp(p.rx, data, sizeof(data)) && !p.got_rst);
    CHECK(ix_shutdown(fd, SHUT_WR) == 0);
    WAIT(p.got_fin);
    CHECK(p.rx_len == sizeof(data));
    WAIT(is_state(&p, "FIN_WAIT_2"));
    sim_peer_fin(&p);
    WAIT(ready(epfd, fd) & EPOLLRDHUP);
    expect_eof(fd);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

#define OOSEQ_N 1000
#define OOSEQ_MAX (OOSEQ_N + 8)
static int32_t oq_off[OOSEQ_MAX];
static uint16_t oq_len[OOSEQ_MAX];
static int oq_fin[OOSEQ_MAX];

/* The ooseq queue of @p into oq_*; its tail hint is the last segment. */
static int ooseq_of(const struct sim_peer *p)
{
    int tail, n = sim_pcb_ooseq(p, oq_off, oq_len, oq_fin, OOSEQ_MAX, &tail);

    CHECK(n >= 0 && n <= OOSEQ_MAX);
    CHECK(tail == n - 1);
    return n;
}

/* Checks that ooseq segment @i is [@off, @off + @len), with a FIN if @fin. */
static void ooseq_seg(int i, int32_t off, uint16_t len, int fin)
{
    CHECK(oq_off[i] == off && oq_len[i] == len && oq_fin[i] == fin);
}

/* ooseq nodes visited since *@mark, which moves on. */
static unsigned long walked(unsigned long *mark)
{
    unsigned long now = ix_test_counts.ooseq_walk, d = now - *mark;

    *mark = now;
    return d;
}

/* Case 20: behind a hole, each of OOSEQ_N consecutive segments lands after
 * the last one on ooseq and visits only that one (the head walk visited
 * every segment queued, N(N-1)/2 in all). A duplicate of a mid-queue
 * segment still walks from the head; one overlapping the last trims it.
 * Filling the hole delivers everything in order. */
static void case_ooseq_tail(void)
{
    static unsigned char data[5 + 5 * OOSEQ_N + 3];
    struct sim_peer p;
    unsigned long mark, w;
    unsigned acks;
    int fd, i, n;

    begin("case 20 (out-of-order segments behind a hole: ooseq tail appends visit one node)");
    fd = accept_conn(&p, 40021);
    fill(data, sizeof(data), 22);
    CHECK(ooseq_of(&p) == 0);
    acks = p.acks;
    mark = ix_test_counts.ooseq_walk;

    /* [0, 5) is the hole; [5 + 5i, 10 + 5i) wait behind it. */
    for (i = 0; i < OOSEQ_N; i++)
        sim_peer_emit_at(&p, 5 + 5 * i, data + 5 + 5 * i, 5);
    run(2);
    w = walked(&mark);
    printf("SIMULATED case 20: %d after-hole inserts visited %lu ooseq nodes\n", OOSEQ_N, w);
    /* Each is out of sequence: IX answers it with an empty ACK. */
    CHECK(p.acks == acks + OOSEQ_N);
    /* The first starts the queue without a visit. */
    CHECK(w == OOSEQ_N - 1);
    n = ooseq_of(&p);
    CHECK(n == OOSEQ_N);
    for (i = 0; i < n; i++)
        ooseq_seg(i, 5 + 5 * i, 5, 0);

    /* A retransmit of segment 500 walks to it and is dropped. */
    sim_peer_emit_at(&p, 5 + 5 * 500, data + 5 + 5 * 500, 5);
    run(2);
    w = walked(&mark);
    printf("SIMULATED case 20: duplicate of segment 500 visited %lu ooseq nodes\n", w);
    CHECK(w == 501);
    CHECK(ooseq_of(&p) == OOSEQ_N);
    for (i = 0; i < OOSEQ_N; i++)
        ooseq_seg(i, 5 + 5 * i, 5, 0);

    /* [5002, 5008) overlaps the last, [5000, 5005), which is trimmed. */
    sim_peer_emit_at(&p, 5002, data + 5002, 6);
    run(2);
    w = walked(&mark);
    printf("SIMULATED case 20: segment overlapping the last visited %lu ooseq nodes\n", w);
    CHECK(w == 1);
    CHECK(ooseq_of(&p) == OOSEQ_N + 1);
    for (i = 0; i < OOSEQ_N - 1; i++)
        ooseq_seg(i, 5 + 5 * i, 5, 0);
    ooseq_seg(OOSEQ_N - 1, 5000, 2, 0);
    ooseq_seg(OOSEQ_N, 5002, 6, 0);

    /* Filling the hole delivers [0, 5008) in order and empties ooseq. */
    sim_peer_emit_at(&p, 0, data, 5);
    p.snd_nxt += sizeof(data);
    recv_exact(fd, data, sizeof(data), sizeof(data));
    CHECK(ooseq_of(&p) == 0);
    CHECK(walked(&mark) == 0);

    sim_peer_rst(&p);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

/* Case 21: inserts that free the last ooseq segment (a segment covering
 * the whole queue, a longer one at the last one's seqno) leave the hint on
 * the new last one, which the next append dereferences (AddressSanitizer
 * catches a stale one); appends trimmed to the receive window, a FIN at
 * the end that drops what follows, and a reset that frees the PCB with
 * segments on ooseq. */
static void case_ooseq_tail_hint(void)
{
    static unsigned char data[SIM_RCV_WND + 10];
    struct sim_peer p;
    unsigned long mark, total;
    int fd;

    begin("case 21 (ooseq tail hint across frees, window trims, a FIN and a reset)");
    fd = accept_conn(&p, 40022);
    fill(data, sizeof(data), 23);
    CHECK(ooseq_of(&p) == 0);
    mark = total = ix_test_counts.ooseq_walk;

    sim_peer_emit_at(&p, 10, data + 10, 5);
    run(2);
    CHECK(walked(&mark) == 0);
    CHECK(ooseq_of(&p) == 1);
    ooseq_seg(0, 10, 5, 0);

    sim_peer_emit_at(&p, 20, data + 20, 5);
    run(2);
    CHECK(walked(&mark) == 1);
    CHECK(ooseq_of(&p) == 2);
    ooseq_seg(1, 20, 5, 0);

    /* [8, 30) goes first and frees both. */
    sim_peer_emit_at(&p, 8, data + 8, 22);
    run(2);
    CHECK(walked(&mark) == 1);
    CHECK(ooseq_of(&p) == 1);
    ooseq_seg(0, 8, 22, 0);

    sim_peer_emit_at(&p, 40, data + 40, 5);
    run(2);
    CHECK(walked(&mark) == 1);
    CHECK(ooseq_of(&p) == 2);
    ooseq_seg(1, 40, 5, 0);

    /* [40, 50) replaces [40, 45). */
    sim_peer_emit_at(&p, 40, data + 40, 10);
    run(2);
    CHECK(walked(&mark) == 2);
    CHECK(ooseq_of(&p) == 2);
    ooseq_seg(1, 40, 10, 0);

    sim_peer_emit_at(&p, 55, data + 55, 5);
    run(2);
    CHECK(walked(&mark) == 1);
    CHECK(ooseq_of(&p) == 3);
    ooseq_seg(2, 55, 5, 0);

    /* [5830, 5850) ends past the window's right edge, 5840. */
    sim_peer_emit_at(&p, SIM_RCV_WND - 10, data + SIM_RCV_WND - 10, 20);
    run(2);
    CHECK(walked(&mark) == 1);
    CHECK(ooseq_of(&p) == 4);
    ooseq_seg(3, SIM_RCV_WND - 10, 10, 0);

    /* [5836, 5839) and its FIN end at the edge; [5830, 5840) is trimmed. */
    sim_peer_emit_fin_at(&p, SIM_RCV_WND - 4, data + SIM_RCV_WND - 4, 3);
    run(2);
    CHECK(walked(&mark) == 1);
    CHECK(ooseq_of(&p) == 5);
    ooseq_seg(3, SIM_RCV_WND - 10, 6, 0);
    ooseq_seg(4, SIM_RCV_WND - 4, 3, 1);

    /* Nothing goes after a FIN. */
    sim_peer_emit_at(&p, SIM_RCV_WND - 1, data + SIM_RCV_WND - 1, 1);
    run(2);
    CHECK(walked(&mark) == 1);
    CHECK(ooseq_of(&p) == 5);
    ooseq_seg(0, 8, 22, 0);
    ooseq_seg(1, 40, 10, 0);
    ooseq_seg(2, 55, 5, 0);
    ooseq_seg(3, SIM_RCV_WND - 10, 6, 0);
    ooseq_seg(4, SIM_RCV_WND - 4, 3, 1);
    printf("SIMULATED case 21: 9 inserts visited %lu ooseq nodes\n", mark - total);
    CHECK(mark - total == 9);

    /* A reset frees the PCB with all five on ooseq; check_released()
     * finds their segments and pbufs back. */
    sim_peer_rst(&p);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(is_state(&p, "NONE"));
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

#define UNACKED_N 1000
#define UNACKED_MAX (UNACKED_N + 16)
static uint32_t uq_seq[UNACKED_MAX];
static uint16_t uq_len[UNACKED_MAX];

/* The unacked queue of @p into uq_*, seqnos from @base; its tail hint is
 * the last segment (NULL when empty). */
static int unacked_of(const struct sim_peer *p, uint32_t base)
{
    int i, tail, n = sim_pcb_unacked(p, uq_seq, uq_len, UNACKED_MAX, &tail);

    CHECK(n >= 0 && n <= UNACKED_MAX);
    CHECK(tail == n - 1);
    for (i = 0; i < n; i++)
        uq_seq[i] -= base;
    return n;
}

/* Checks that uq_* holds the @n 2-byte segments from segment @first on. */
static void unacked_segs(int n, int first)
{
    int i;

    for (i = 0; i < n; i++)
        CHECK(uq_seq[i] == 2 * (uint32_t) (first + i) && uq_len[i] == 2);
}

/* unacked nodes tcp_output() visited since *@mark, which moves on. */
static unsigned long unacked_walked(unsigned long *mark)
{
    unsigned long now = ix_test_counts.unacked_walk, d = now - *mark;

    *mark = now;
    return d;
}

/* Sends 2-byte segment @i of @data, alone: Nagle is off and the loop
 * sends what it queued. */
static void send_seg(int fd, const unsigned char *data, int i)
{
    CHECK(ix_send(fd, (void *) (data + 2 * i), 2, 0) == 2);
    run(1);
}

/* Case 22: the peer withholds ACKs for UNACKED_N segments; each send's
 * tcp_output() finds the unacked queue's last segment without a walk (the
 * head walk visited every unacked segment, N(N-1)/2 in all). ACKs of half
 * and then of all, a fast retransmit that goes back before the tail (the
 * sorted insert) and a retransmission timeout that requeues the rest
 * before new sends keep the queue in order and the hint on its last
 * segment. */
static void case_unacked_tail(void)
{
    static unsigned char data[2 * (UNACKED_N + 10)];
    struct sim_peer p;
    unsigned long mark, total, w;
    unsigned ds;
    uint32_t base;
    int fd, i;

    begin("case 22 (1000 unacked segments: tcp_output finds the tail without a walk)");
    fd = accept_conn(&p, 40023);
    fill(data, sizeof(data), 24);
    p.auto_ack = 0;
    base = p.rcv_nxt;
    CHECK(unacked_of(&p, base) == 0);
    mark = total = ix_test_counts.unacked_walk;

    /* cwnd (2 MSS) takes them all; 1 us steps keep the RTO away. */
    sim_set_step_us(1);
    for (i = 0; i < UNACKED_N; i++) {
        send_seg(fd, data, i);
        CHECK(unacked_of(&p, base) == i + 1);
        unacked_segs(i + 1, 0);
    }
    sim_set_step_us(1000);
    w = unacked_walked(&mark);
    printf("SIMULATED case 22: %d sends with up to %d unacked visited %lu unacked nodes\n",
           UNACKED_N, UNACKED_N, w);
    CHECK(w == 0);
    CHECK(p.rx_len == 2 * UNACKED_N && !memcmp(p.rx, data, 2 * UNACKED_N));
    CHECK(unacked_of(&p, base) == UNACKED_N);
    unacked_segs(UNACKED_N, 0);

    /* The first half is ACKed: its segments leave the head. */
    sim_peer_ack_at(&p, base + UNACKED_N);
    run(1);
    CHECK(unacked_of(&p, base) == UNACKED_N / 2);
    unacked_segs(UNACKED_N / 2, UNACKED_N / 2);
    CHECK(unacked_walked(&mark) == 0);

    /* Three duplicate ACKs: segment 500 leaves the head for unsent and
     * goes back before the tail, at the head. The ACK of half reset nrtx:
     * one fast retransmit, the only segment sent. */
    CHECK(sim_pcb_nrtx(&p) == 0);
    ds = p.data_segs;
    for (i = 0; i < 3; i++) {
        sim_peer_ack_at(&p, base + UNACKED_N);
        run(1);
        CHECK(unacked_of(&p, base) == UNACKED_N / 2);
        unacked_segs(UNACKED_N / 2, UNACKED_N / 2);
    }
    CHECK(sim_pcb_nrtx(&p) == 1);
    CHECK(p.data_segs == ds + 1);
    CHECK(unacked_walked(&mark) == 0);

    /* The timeout requeues all of them on unsent and sends them again
     * (cwnd 1 MSS: 1000 bytes fit), then 10 new ones follow. */
    ds = p.data_segs;
    WAIT(sim_pcb_nrtx(&p) == 2);
    CHECK(p.data_segs == ds + UNACKED_N / 2);
    CHECK(unacked_of(&p, base) == UNACKED_N / 2);
    unacked_segs(UNACKED_N / 2, UNACKED_N / 2);
    for (i = UNACKED_N; i < UNACKED_N + 10; i++) {
        send_seg(fd, data, i);
        CHECK(unacked_of(&p, base) == i + 1 - UNACKED_N / 2);
        unacked_segs(i + 1 - UNACKED_N / 2, UNACKED_N / 2);
    }
    CHECK(unacked_walked(&mark) == 0);
    CHECK(p.rx_len == sizeof(data) && !memcmp(p.rx, data, sizeof(data)));

    /* All ACKed: unacked is empty and its hint NULL. */
    sim_peer_ack(&p);
    run(1);
    CHECK(unacked_of(&p, base) == 0);
    w = unacked_walked(&mark);
    CHECK(w == 0);
    printf("SIMULATED case 22: %lu unacked nodes visited in all\n",
           ix_test_counts.unacked_walk - total);

    sim_peer_rst(&p);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

/* Case 23: the SYN-ACK of an outbound connection takes the SYN off
 * unacked; a fast retransmit of the only unacked segment empties the queue
 * and the segment goes back on it alone; a reset frees the PCB with
 * segments unacked. */
static void case_unacked_tail_hint(void)
{
    static unsigned char data[2 * 8];
    struct sim_peer p;
    unsigned long mark;
    unsigned ds;
    uint32_t base;
    int fd, i;

    begin("case 23 (unacked tail hint across a SYN-ACK, a fast retransmit of the only segment and a reset)");
    fd = connect_with(&p, 40124, 0, 0);
    CHECK(unacked_of(&p, p.rcv_nxt) == 0);
    sim_peer_rst(&p);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);

    fd = accept_conn(&p, 40024);
    fill(data, sizeof(data), 25);
    p.auto_ack = 0;
    base = p.rcv_nxt;
    mark = ix_test_counts.unacked_walk;

    send_seg(fd, data, 0);
    CHECK(unacked_of(&p, base) == 1);
    unacked_segs(1, 0);

    /* One fast retransmit, the only segment sent. */
    CHECK(sim_pcb_nrtx(&p) == 0);
    ds = p.data_segs;
    for (i = 0; i < 3; i++) {
        sim_peer_ack_at(&p, base);
        run(1);
        CHECK(unacked_of(&p, base) == 1);
        unacked_segs(1, 0);
    }
    CHECK(sim_pcb_nrtx(&p) == 1);
    CHECK(p.data_segs == ds + 1);

    for (i = 1; i < 5; i++) {
        send_seg(fd, data, i);
        CHECK(unacked_of(&p, base) == i + 1);
        unacked_segs(i + 1, 0);
    }
    CHECK(unacked_walked(&mark) == 0);

    /* The reset frees the PCB and its five unacked segments;
     * check_released() finds their segments and pbufs back. */
    sim_peer_rst(&p);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(is_state(&p, "NONE"));
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
    pass();
}

/* Runs ix_set_coreid(cpu) in a child, which must exit with a message naming
 * the CPU id and the bound instead of returning. */
static void expect_coreid_refused(int cpu)
{
    char out[4096], expect[128];
    size_t got = 0;
    ssize_t n;
    int pipefd[2], status;
    pid_t pid;

    snprintf(expect, sizeof(expect), "CPU id %d is outside the socket layer's per-CPU tables [0, %d)",
             cpu, MAX_CORES);
    CHECK(pipe(pipefd) == 0);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDERR_FILENO);
        ix_set_coreid(cpu);
        fprintf(stderr, "returned with coreid %d\n", coreid);
        _exit(0);
    }
    close(pipefd[1]);
    while (got < sizeof(out) - 1 && (n = read(pipefd[0], out + got, sizeof(out) - 1 - got)) > 0)
        got += n;
    out[got] = 0;
    close(pipefd[0]);
    CHECK(waitpid(pid, &status, 0) == pid);
    if ((WIFEXITED(status) && WEXITSTATUS(status) == 0) || !strstr(out, expect)) {
        fprintf(stderr, "SIMULATED %s: CPU id %d not refused with \"%s\"; the child printed:\n%s",
                current_case, cpu, expect, out);
        abort();
    }
}

/* Case 24: the per-CPU tables are indexed by the Linux CPU id, so the
 * highest one IX accepts (NCPU - 1) has its own descriptor range and
 * listener chain; a CPU id outside them aborts naming it and the bound. */
static void case_coreid_bounds(void)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(IX_PORT2),
                                .sin_addr.s_addr = htonl(INADDR_ANY) };
    int top = NCPU - 1, ep, l;

    begin("case 24 (per-CPU tables cover every CPU id below NCPU; others abort)");
    CHECK(MAX_CORES == NCPU);
    ix_set_coreid(top);
    CHECK(coreid == top);
    ep = ix_epoll_create(1);
    CHECK(ep == top * CORE_MAX_SOCKS);
    l = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(l == top * CORE_MAX_SOCKS + 1 && l < MAX_SOCKS);
    CHECK(ix_bind(l, (struct sockaddr *) &addr, sizeof(addr)) == 0);
    CHECK(ix_listen(l, 64) == 0);
    CHECK(TAILQ_FIRST(&listen_chain[top]) == sock_of(l) && !TAILQ_NEXT(sock_of(l), entry));
    CHECK(ix_close(ep) == 0 && fds[ep].type == FD_UNUSED);
    CHECK(ix_close(l) == 0);
    CHECK(ix_close_wait(1000) == 0);
    CHECK(TAILQ_EMPTY(&listen_chain[top]) && fds[l].type == FD_UNUSED);
    ix_set_coreid(0);

    expect_coreid_refused(NCPU);
    expect_coreid_refused(-1);
    CHECK(coreid == 0);
    check_released();
    pass();
}

/* Case 25: an out-of-order segment waits behind a hole the peer never
 * fills. tcp_slowtmr() drops ooseq once TCP_OOSEQ_TIMEOUT RTOs, both in
 * its ticks, passed since the last segment; the peer's retransmission then
 * delivers everything in order. */
static void case_ooseq_timeout(void)
{
    static unsigned char data[10];
    struct sim_peer p;
    uint32_t last, limit;
    int fd, rto;

    begin("case 25 (ooseq behind a hole the peer stops filling: tcp_slowtmr drops it after "
          "TCP_OOSEQ_TIMEOUT RTOs; the retransmission delivers in order)");
    fd = accept_conn(&p, 40025);
    fill(data, sizeof(data), 25);
    sim_peer_emit_at(&p, 5, data + 5, 5);
    run(2);
    last = sim_tcp_ticks();
    CHECK(ooseq_of(&p) == 1);
    ooseq_seg(0, 5, 5, 0);
    rto = sim_pcb_rto(&p);
    CHECK(rto > 0);
    limit = rto * sim_tcp_ooseq_timeout;
    sim_set_step_us(250 * 1000);
    WAIT(sim_tcp_ticks() - last == limit - 1);
    CHECK(ooseq_of(&p) == 1);
    WAIT(ooseq_of(&p) == 0);
    sim_set_step_us(1000);
    printf("SIMULATED case 25: rto %d ticks, ooseq dropped %u ticks after the last segment\n", rto,
           sim_tcp_ticks() - last);
    CHECK(sim_tcp_ticks() - last >= limit && sim_tcp_ticks() - last <= limit + 1);
    CHECK(is_state(&p, "ESTABLISHED") && sim_pcb_rto(&p) == rto);

    sim_peer_emit_at(&p, 0, data, sizeof(data));
    p.snd_nxt += sizeof(data);
    recv_exact(fd, data, sizeof(data), sizeof(data));
    CHECK(ooseq_of(&p) == 0);

    sim_peer_rst(&p);
    WAIT(ready(epfd, fd) & EPOLLERR);
    CHECK(ix_close(fd) == 0);
    sim_peer_fini(&p);
    check_released();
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
    { "16a", case_small_window },
    { "16b", case_window_steps },
    { "16c", case_lost_window_update },
    { "16d", case_probes_answered },
    { "16e", case_probes_unanswered },
    { "16f", case_update_during_err_mem },
    { "16g", case_small_window_lost_update },
    { "16h", case_window_steps_lost },
    { "16i", case_small_window_in_flight },
    { "16j", case_small_window_outbound },
    { "16k", case_small_window_outbound_lost },
    { "16l", case_small_window_timestamps },
    { "16m", case_small_window_outbound_timestamps },
    { "17a", case_zero_window_fin },
    { "17b", case_zero_window_shut_pending },
    { "17c", case_zero_window_fin_timeout },
    { "17d", case_zero_window_time_wait },
    { "18", case_close_wait },
    { "19", case_writev_partial },
    { "20", case_ooseq_tail },
    { "21", case_ooseq_tail_hint },
    { "22", case_unacked_tail },
    { "23", case_unacked_tail_hint },
    { "24", case_coreid_bounds },
    { "25", case_ooseq_timeout },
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
    /* Each CPU's listeners are on its own list, which only it walks. */
    CHECK(TAILQ_FIRST(&listen_chain[1]) == sock_of(lfd1) && !TAILQ_NEXT(sock_of(lfd1), entry));
    coreid = 0;
    CHECK(TAILQ_FIRST(&listen_chain[0]) == sock_of(lfd) && !TAILQ_NEXT(sock_of(lfd), entry));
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
