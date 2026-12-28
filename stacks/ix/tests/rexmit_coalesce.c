/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * Regression test for retransmitted segments on pcb->unsent:
 *  1. Fast retransmit: tcp_write() must not coalesce new data onto a
 *     retransmitted segment at the tail of pcb->unsent (which would overwrite
 *     earlier sequence space), while still coalescing subsequent new writes
 *     onto a fresh non-retransmitted tail segment.
 *  2. RTO retransmit: tcp_rexmit_rto() must mark every moved segment with
 *     TF_SEG_REXMIT so tcp_write() does not coalesce onto the tail.
 *  3. tcp_send_fin(): must not attach TCP_FIN to a retransmitted segment at
 *     the tail of pcb->unsent (which would truncate the stream before unacked
 *     segments).
 *  4. RTO after fast retransmit: tcp_rexmit_rto() must merge unacked and
 *     unsent in sequence order; prepending higher-sequence unacked segments
 *     ahead of lower-sequence unsent segments permanently deadlocks output.
 */

#include <arpa/inet.h>
/* The checks of the tests stay on where the code under test has no assertions. */
#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <ix_socket.h>

#include "sim.h"

extern void ix_loop(void);

static int call_fcntl(int fd, int cmd, ...)
{
    va_list ap;
    int ret;

    va_start(ap, cmd);
    ret = ix_fcntl(fd, cmd, ap);
    va_end(ap);
    return ret;
}

static int make_listener(uint16_t port)
{
    struct sockaddr_in sa;
    int fd = ix_socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    assert(call_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(SIM_IX_IP);
    sa.sin_port = htons(port);
    assert(ix_bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(ix_listen(fd, 16) == 0);
    ix_loop();
    return fd;
}

static int accept_one(int lfd, struct sim_peer *peer, uint16_t ix_port, uint16_t peer_port)
{
    int fd = -1;
    sim_peer_init(peer, peer_port);
    peer->wscale = 0;
    peer->wnd = 65535;
    sim_peer_connect(peer, ix_port);
    for (int i = 0; i < 16 && fd < 0; i++) {
        ix_loop();
        fd = ix_accept(lfd, NULL, NULL);
    }
    assert(fd >= 0);
    assert(call_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    ix_loop();
    return fd;
}

static int check_fill(const unsigned char *buf, size_t off, size_t len, unsigned char ch)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[off + i] != ch)
            return 0;
    }
    return 1;
}

static void test_fast_rexmit_coalesce(void)
{
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 51001);
    unsigned char segA[200], segB[200], segC[100], segD[140];
    uint32_t base_seq = peer.rcv_nxt;
    char c;

    memset(segA, 'A', sizeof(segA));
    memset(segB, 'B', sizeof(segB));
    memset(segC, 'C', sizeof(segC));
    memset(segD, 'D', sizeof(segD));

    /* Lose A and B so both sit on pcb->unacked. */
    peer.blackhole = 1;
    assert(ix_write(fd, segA, sizeof(segA)) == (ssize_t)sizeof(segA));
    ix_loop();
    assert(ix_write(fd, segB, sizeof(segB)) == (ssize_t)sizeof(segB));
    ix_loop();

    /* Shrink peer window below A's length and trigger fast retransmit of A. */
    peer.blackhole = 0;
    peer.wnd = 100;
    sim_peer_send(&peer, "x", 1);
    ix_loop();
    assert(ix_read(fd, &c, 1) == 1);
    ix_loop();
    for (int i = 0; i < 4; i++) {
        sim_peer_ack_at(&peer, base_seq);
        ix_loop();
    }

    /* Write C (must NOT coalesce onto retransmitted A), then D (MUST coalesce
     * onto fresh C to form a single 240-byte segment). */
    assert(ix_write(fd, segC, sizeof(segC)) == (ssize_t)sizeof(segC));
    ix_loop();
    assert(ix_write(fd, segD, sizeof(segD)) == (ssize_t)sizeof(segD));
    ix_loop();

    /* Reopen window and deliver everything (allowing RTO for lost B). */
    peer.wnd = 65535;
    sim_peer_send(&peer, "y", 1);
    sim_set_step_us(100000);
    for (int i = 0; i < 80 && peer.rx_len < 640; i++)
        ix_loop();
    sim_set_step_us(1000);

    int ok = peer.rx_len == 640 &&
             check_fill(peer.rx, 0, 200, 'A') &&
             check_fill(peer.rx, 200, 200, 'B') &&
             check_fill(peer.rx, 400, 100, 'C') &&
             check_fill(peer.rx, 500, 140, 'D') &&
             peer.max_data_seg == 240;

    printf("fast_rexmit_coalesce: rx=%zu/640 max_seg=%u a=%d b=%d c=%d d=%d\n",
           peer.rx_len, peer.max_data_seg,
           peer.rx_len >= 200 && check_fill(peer.rx, 0, 200, 'A'),
           peer.rx_len >= 400 && check_fill(peer.rx, 200, 200, 'B'),
           peer.rx_len >= 500 && check_fill(peer.rx, 400, 100, 'C'),
           peer.rx_len >= 640 && check_fill(peer.rx, 500, 140, 'D'));

    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
    if (!ok)
        exit(1);
}

static void test_rto_rexmit_coalesce(void)
{
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 51002);
    unsigned char segA[200], segB[200], segC[150];
    char c;

    memset(segA, 'A', sizeof(segA));
    memset(segB, 'B', sizeof(segB));
    memset(segC, 'C', sizeof(segC));

    /* Lose A and B so unacked = [A, B]. */
    peer.blackhole = 1;
    assert(ix_write(fd, segA, sizeof(segA)) == (ssize_t)sizeof(segA));
    ix_loop();
    assert(ix_write(fd, segB, sizeof(segB)) == (ssize_t)sizeof(segB));
    ix_loop();

    /* Shrink peer window to 100 B (single ACK advances seqno past snd_wl1
     * without reaching 3 dupacks, so fast retransmit does not run). */
    peer.blackhole = 0;
    peer.wnd = 100;
    sim_peer_send(&peer, "x", 1);
    ix_loop();
    assert(ix_read(fd, &c, 1) == 1);
    sim_peer_ack_at(&peer, peer.rcv_nxt);
    ix_loop();
    assert(sim_pcb_snd_wnd(&peer) == 100);

    /* Advance until RTO moves [A, B] from unacked to unsent. */
    sim_set_step_us(100000);
    for (int i = 0; i < 50 && sim_pcb_nrtx(&peer) == 0; i++)
        ix_loop();
    sim_set_step_us(1000);
    assert(sim_pcb_nrtx(&peer) >= 1);
    assert(peer.rx_len == 0);

    /* Write C (150 B): must NOT coalesce onto retransmitted tail B (200 B). */
    assert(ix_write(fd, segC, sizeof(segC)) == (ssize_t)sizeof(segC));
    ix_loop();

    /* Reopen window and deliver all 550 bytes. */
    peer.wnd = 65535;
    sim_peer_send(&peer, "y", 1);
    sim_set_step_us(100000);
    for (int i = 0; i < 60 && peer.rx_len < 550; i++)
        ix_loop();
    sim_set_step_us(1000);

    int ok = peer.rx_len == 550 &&
             check_fill(peer.rx, 0, 200, 'A') &&
             check_fill(peer.rx, 200, 200, 'B') &&
             check_fill(peer.rx, 400, 150, 'C') &&
             peer.max_data_seg == 200;

    printf("rto_rexmit_coalesce: rx=%zu/550 max_seg=%u nrtx=%d\n",
           peer.rx_len, peer.max_data_seg, sim_pcb_nrtx(&peer));

    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
    if (!ok)
        exit(1);
}

static void test_send_fin_on_rexmit(void)
{
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 51003);
    unsigned char segA[200], segB[200];
    uint32_t base_seq = peer.rcv_nxt;
    char c;

    memset(segA, 'A', sizeof(segA));
    memset(segB, 'B', sizeof(segB));

    peer.blackhole = 1;
    assert(ix_write(fd, segA, sizeof(segA)) == (ssize_t)sizeof(segA));
    ix_loop();
    assert(ix_write(fd, segB, sizeof(segB)) == (ssize_t)sizeof(segB));
    ix_loop();

    /* Fast retransmit A onto unsent while B remains on unacked. */
    peer.blackhole = 0;
    peer.wnd = 100;
    sim_peer_send(&peer, "x", 1);
    ix_loop();
    assert(ix_read(fd, &c, 1) == 1);
    ix_loop();
    for (int i = 0; i < 4; i++) {
        sim_peer_ack_at(&peer, base_seq);
        ix_loop();
    }

    /* Enqueue FIN: must NOT piggyback onto retransmitted A at offset 200. */
    assert(sim_pcb_send_fin(&peer) == 0);

    peer.wnd = 65535;
    sim_peer_send(&peer, "y", 1);
    sim_set_step_us(100000);
    for (int i = 0; i < 80 && (!peer.got_fin || peer.rx_len < 400); i++)
        ix_loop();
    sim_set_step_us(1000);

    uint32_t fin_off = peer.got_fin ? (peer.fin_seq - base_seq) : 0u;
    int ok = peer.rx_len == 400 &&
             peer.got_fin == 1 &&
             fin_off == 400 &&
             check_fill(peer.rx, 0, 200, 'A') &&
             check_fill(peer.rx, 200, 200, 'B');

    printf("send_fin_on_rexmit: rx=%zu/400 got_fin=%d fin_off=%u\n",
           peer.rx_len, peer.got_fin, fin_off);

    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
    if (!ok)
        exit(1);
}

static void test_rto_unsent_order(void)
{
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 51004);
    unsigned char segA[1460], segB[1460];
    uint32_t base_seq = peer.rcv_nxt;
    char c;

    memset(segA, 'A', sizeof(segA));
    memset(segB, 'B', sizeof(segB));

    /* Lose both MSS segments (cwnd starts at 2 * MSS = 2920). */
    peer.blackhole = 1;
    assert(ix_write(fd, segA, sizeof(segA)) == (ssize_t)sizeof(segA));
    ix_loop();
    assert(ix_write(fd, segB, sizeof(segB)) == (ssize_t)sizeof(segB));
    ix_loop();

    /* Fast-retransmit segA onto unsent while segB stays on unacked; window
     * 500 B prevents immediate retransmission of segA. */
    peer.blackhole = 0;
    peer.wnd = 500;
    sim_peer_send(&peer, "x", 1);
    ix_loop();
    assert(ix_read(fd, &c, 1) == 1);
    ix_loop();
    for (int i = 0; i < 4; i++) {
        sim_peer_ack_at(&peer, base_seq);
        ix_loop();
    }

    /* Let RTO fire (~3 s): tcp_rexmit_rto() drops cwnd to 1460 and merges
     * unacked ([segB]) with unsent ([segA]). */
    sim_set_step_us(500000);
    for (int i = 0; i < 12; i++)
        ix_loop();

    /* Reopen window: segA must be at the head of unsent so transmission
     * resumes instead of deadlocking on segB (2920 > cwnd 1460). */
    peer.wnd = 65535;
    sim_peer_send(&peer, "y", 1);
    sim_set_step_us(100000);
    for (int i = 0; i < 80 && peer.rx_len < 2920; i++)
        ix_loop();
    sim_set_step_us(1000);

    int ok = peer.rx_len == 2920 &&
             check_fill(peer.rx, 0, 1460, 'A') &&
             check_fill(peer.rx, 1460, 1460, 'B');

    printf("rto_unsent_order: rx=%zu/2920 nrtx=%d\n",
           peer.rx_len, sim_pcb_nrtx(&peer));

    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
    if (!ok)
        exit(1);
}

static int run_case(const char *name, void (*fn)(void))
{
    fflush(stdout);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sim_dp_init();
        sim_socket_init();
        fn();
        exit(0);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: %s (status=%d)\n", name, status);
        return 1;
    }
    return 0;
}

int main(void)
{
    int failed = 0;
    failed += run_case("fast_rexmit_coalesce", test_fast_rexmit_coalesce);
    failed += run_case("rto_rexmit_coalesce", test_rto_rexmit_coalesce);
    failed += run_case("send_fin_on_rexmit", test_send_fin_on_rexmit);
    failed += run_case("rto_unsent_order", test_rto_unsent_order);
    return failed ? 1 : 0;
}
