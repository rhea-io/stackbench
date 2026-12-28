/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: test F6 (the window of a segment sent again).
 * The client has offered 65,536 bytes, and the server has sent as many. The
 * client's segment A gets lost; B, behind the gap, brings an ACK and a window.
 * Then A comes again, with an older sequence number than B, a newer ACK and the
 * window left by then. Original IX takes A's ACK but not its window, so B's
 * window counts from A's ACK and ends beyond what the client has offered, or
 * stays closed for good although A opens it. The other way round, an ACK sent
 * before A may arrive after it: it must not bring its window back. The harness
 * checks every segment against the edge. Each case runs a second time with the
 * sequence numbers of both sides going through 0 between A and B. And an ACK of
 * data that IX has never sent must not make all later ones look old.
 */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <ix_socket.h>

#include "sim.h"

#define OFFERED 65536u
#define WARM_UP 80 /* writes of two segments */
/* What is left of it after @ack bytes, in the units of the window. */
#define LEFT(ack) ((OFFERED - (ack)) & ~1023u)

extern void ix_loop(void);

static char out[OFFERED];

static int call_fcntl(int fd, int cmd, ...)
{
    va_list ap;
    int ret;

    va_start(ap, cmd);
    ret = ix_fcntl(fd, cmd, ap);
    va_end(ap);
    return ret;
}

static void loops(int n)
{
    while (n--)
        ix_loop();
}

/* A segment of the client's at @off, with the ACK for @ack bytes from @base on. */
static void segment(struct sim_peer *peer, int off, int len, uint32_t base, uint32_t ack, uint32_t wnd)
{
    peer->rcv_nxt = base + ack;
    peer->wnd = wnd;
    sim_peer_emit_at(peer, off, out, len);
    loops(3);
}

static int open_connection(int lfd, struct sim_peer *peer)
{
    int fd = -1, i;

    peer->wscale = 10;
    peer->wnd = OFFERED;
    peer->rx_discard = 1;
    sim_peer_connect(peer, 8080);
    for (i = 0; i < 16 && fd < 0; i++) {
        ix_loop();
        fd = ix_accept(lfd, NULL, NULL);
    }
    if (fd < 0 || call_fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
        fprintf(stderr, "FAIL: setup, no connection\n");
        exit(1);
    }
    return fd;
}

enum order { B_THEN_A, A_THEN_OLD_ACK };
static int wrap; /* the sequence numbers go through 0 */

/* Returns whether it failed. @wait is the longest time in ms after which the
 * server may go on when A makes room for a segment. */
static int run(int lfd, const char *name, enum order order, int b_len, uint32_t b_ack, uint32_t b_wnd, uint32_t a_ack,
               uint32_t a_wnd, int wait)
{
    static uint16_t port = 42000;
    struct sim_peer peer;
    int fd, i, ms = 0, failed = 0, room = a_ack + a_wnd >= OFFERED + SIM_MSS;
    unsigned before;
    uint32_t base, end, edge, middle = (b_ack + a_ack) / 2;

    sim_set_step_us(100);
    sim_peer_init(&peer, port++);
    if (wrap) {
        peer.iss = peer.snd_nxt = peer.snd_una = -51; /* A at -50 */
        sim_set_iss(0 - middle - WARM_UP * 2 * SIM_MSS - 1);
    }
    fd = open_connection(lfd, &peer);
    for (i = 0; i < WARM_UP; i++) { /* until the congestion window is larger */
        ix_write(fd, out, 2 * SIM_MSS);
        loops(3);
    }
    loops(10);
    peer.auto_ack = 0;
    peer.blackhole = 1; /* the test answers by hand */
    base = peer.rcv_nxt;
    ix_write(fd, out, OFFERED);
    loops(5);
    if (sim_pcb_unacked_bytes(&peer) != OFFERED || sim_pcb_cwnd(&peer) < OFFERED || peer.beyond_window ||
        (wrap && base + middle != 0)) {
        fprintf(stderr, "FAIL [%s]: setup, %ld bytes under way, cwnd %ld, %u beyond the window\n", name,
                sim_pcb_unacked_bytes(&peer), sim_pcb_cwnd(&peer), peer.beyond_window);
        exit(1);
    }

    if (order == B_THEN_A) {
        segment(&peer, 100, b_len, base, b_ack, b_wnd);
        while (ix_write(fd, out, OFFERED) > 0)
            loops(1);
    }
    before = peer.data_segs;
    segment(&peer, 0, 100, base, a_ack, a_wnd);
    if (order == A_THEN_OLD_ACK) {
        peer.adv_edge = base + a_ack + a_wnd;
        segment(&peer, 200, 0, base, b_ack, b_wnd);
        peer.rcv_nxt = base + a_ack;
    }
    while (ix_write(fd, out, OFFERED) > 0)
        loops(1);
    loops(3);
    edge = peer.ix_edge - base;
    end = a_ack + sim_pcb_unacked_bytes(&peer);
    if (room && peer.data_segs == before) {
        /* The client says no more by itself; it only answers what arrives. */
        peer.snd_nxt += 100 + b_len;
        peer.blackhole = 0;
        peer.auto_ack = 1;
        sim_set_step_us(1000);
        for (ms = 1; ms < 60000 && peer.data_segs == before; ms++)
            ix_loop();
    }
    printf("case %-31s%-11s: B acks %5u, offers %5u; A acks %5u, offers %5u; offered up to %6u, sent up to %6u, "
           "%u segments beyond, went on after %d ms\n",
           name, wrap ? "(through 0)" : "", b_ack, b_wnd, a_ack, a_wnd, edge, end, peer.beyond_window, ms);
    if (peer.beyond_window) {
        fprintf(stderr, "FAIL [%s]: %u segments up to %u bytes beyond the window offered\n", name, peer.beyond_window,
                peer.beyond_by);
        failed = 1;
    }
    if (ms > wait) {
        fprintf(stderr, "FAIL [%s]: sent nothing for %d ms into a window of %u bytes\n", name, ms, a_wnd);
        failed = 1;
    } else if (room && ms == 0 && edge >= SIM_MSS + end) {
        fprintf(stderr, "FAIL [%s]: stopped %u bytes before the end of the window\n", name, edge - end);
        failed = 1;
    }

    peer.blackhole = 0;
    peer.auto_ack = 1;
    ix_close(fd);
    loops(8);
    sim_peer_fini(&peer);
    loops(2);
    return failed;
}

/* An ACK @ahead of what IX has sent, with the sequence number @off, as a packet
 * of an earlier connection on the same ports may have it. Then the client goes
 * on: it asks, takes and acknowledges as if nothing had been. */
static int run_unsent(int lfd, uint32_t ahead, uint32_t wnd, int off)
{
    static uint16_t port = 43000;
    static char in[4096];
    struct sim_peer peer;
    size_t sent = 0;
    ssize_t n;
    uint32_t next;
    int fd, ms;

    sim_set_step_us(100);
    sim_peer_init(&peer, port++);
    fd = open_connection(lfd, &peer);
    loops(4);
    next = peer.rcv_nxt;
    segment(&peer, off, 0, next, ahead, wnd);
    peer.rcv_nxt = next;
    peer.wnd = OFFERED;
    sim_set_step_us(1000);
    for (ms = 0; ms < 20000 && peer.rx_len < 60000; ms++) {
        if (ms < 100)
            sim_peer_send(&peer, out, 50);
        while (sent < 60000 && (n = ix_write(fd, out, 60000 - sent)) > 0)
            sent += n;
        ix_loop();
        while (ix_read(fd, in, sizeof(in)) > 0)
            ;
    }
    printf("case ACK %10u ahead, offers %5u, sequence number %5d: %zu of 60000 bytes after %d ms\n", ahead, wnd, off,
           peer.rx_len, ms);
    if (peer.rx_len < 60000 || ms > 100)
        fprintf(stderr, "FAIL [ACK of data never sent]: %zu of 60000 bytes after %d ms\n", peer.rx_len, ms);
    n = peer.rx_len < 60000 || ms > 100;
    ix_close(fd);
    loops(8);
    sim_peer_fini(&peer);
    loops(2);
    return n;
}

int main(void)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(8080) };
    int lfd, len, i, fails = 0;

    sim_dp_init();
    sim_socket_init();
    sa.sin_addr.s_addr = htonl(SIM_IX_IP);
    lfd = ix_socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0 || ix_bind(lfd, (struct sockaddr *) &sa, sizeof(sa)) != 0 || ix_listen(lfd, 16) != 0) {
        fprintf(stderr, "FAIL: no listener\n");
        return 1;
    }
    ix_loop();

    for (i = 0; i < 4; i++) { /* B is an ACK alone, or has data */
        len = i % 2 * 100;
        wrap = i / 2;
        fails += run(lfd, "nothing read", B_THEN_A, len, 2920, LEFT(2920), 29200, LEFT(29200), 0);
        fails += run(lfd, "nothing read, closed", B_THEN_A, len, 2920, LEFT(2920), 65536, 0, 0);
        fails += run(lfd, "half read", B_THEN_A, len, 2920, LEFT(2920), 65536, 32768, 0);
        fails += run(lfd, "all read", B_THEN_A, len, 2920, LEFT(2920), 65536, 65536, 0);
        fails += run(lfd, "closed at B, open at A", B_THEN_A, len, 64240, 0, 65536, 65536, 0);
        /* A acknowledges nothing new, so its older sequence number counts: the
         * probe of F5 has to find the window open. */
        fails += run(lfd, "the same with one ACK number", B_THEN_A, len, 65536, 0, 65536, 65536, 2000);
        if (len == 0) {
            fails += run(lfd, "older ACK after A, A closed", A_THEN_OLD_ACK, 0, 2920, LEFT(2920), 65536, 0, 0);
            fails += run(lfd, "older ACK after A, A half read", A_THEN_OLD_ACK, 0, 2920, LEFT(2920), 65536, 32768, 0);
        }
    }
    fails += run_unsent(lfd, 100000, 0, -5000);
    fails += run_unsent(lfd, 100000, 0, 0);
    fails += run_unsent(lfd, 1u << 30, 1024, 5000);

    if (fails) {
        fprintf(stderr, "FAIL: window_on_resend (%d of 31 cases failed)\n", fails);
        return 1;
    }
    printf("PASS: window_on_resend (all 31 cases)\n");
    return 0;
}
