/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: test F2 (old F4) -- tcp_output_segment() must arm
 * pcb->timer_retransmit_expires (and schedule unified_timer) only when it is
 * not already armed, so sending subsequent segments does not keep postponing
 * loss recovery for an earlier unacknowledged segment.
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

    if (fd < 0) {
        fprintf(stderr, "FAIL: ix_socket failed\n");
        exit(1);
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(SIM_IX_IP);
    sa.sin_port = htons(port);
    if (ix_bind(fd, (struct sockaddr *) &sa, sizeof(sa)) != 0 ||
        ix_listen(fd, 16) != 0) {
        fprintf(stderr, "FAIL: bind/listen failed\n");
        exit(1);
    }
    ix_loop();
    return fd;
}

static int accept_one(int lfd, struct sim_peer *peer, uint16_t peer_port)
{
    int fd = -1;
    int i;

    sim_peer_init(peer, peer_port);
    sim_peer_connect(peer, 8080);
    for (i = 0; i < 16 && fd < 0; i++) {
        ix_loop();
        fd = ix_accept(lfd, NULL, NULL);
    }
    if (fd < 0) {
        fprintf(stderr, "FAIL: accept timed out\n");
        exit(1);
    }
    call_fcntl(fd, F_SETFL, O_NONBLOCK);
    /* Wait past the 3 s SYN-ACK retransmit deadline: tcp_recompute_timers()
     * leaves a pending unified_timer in place when first == -1ul, so we must
     * let that handshake timer expire before testing a fresh RTO arm. */
    sim_set_step_us(100000);
    for (i = 0; i < 40; i++)
        ix_loop();
    sim_set_step_us(1000);
    return fd;
}

/* Case 1: single lost segment with no other timer armed must schedule
 * unified_timer via tcp_recompute_timers() and retransmit at 3 s. */
static int test_single_arm(int lfd)
{
    struct sim_peer peer;
    unsigned char msg[128];
    int fd = accept_one(lfd, &peer, 43001);
    int i, nrtx;

    memset(msg, 'S', sizeof(msg));
    peer.blackhole = 1;
    if (ix_write(fd, msg, sizeof(msg)) != (ssize_t) sizeof(msg)) {
        fprintf(stderr, "FAIL [single_arm]: ix_write failed\n");
        exit(1);
    }
    sim_set_step_us(100000); /* 100 ms per poll */
    for (i = 0; i < 40; i++) /* 4.0 s > 3.0 s initial RTO */
        ix_loop();
    sim_set_step_us(1000);

    nrtx = sim_pcb_nrtx(&peer);
    printf("case rto_single_arm    : elapsed=4s dropped=%u nrtx=%d\n", peer.dropped, nrtx);

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);

    if (nrtx < 1) {
        fprintf(stderr, "FAIL [rto_single_arm]: RTO timer never scheduled (nrtx=%d after 4 s)\n", nrtx);
        return 1;
    }
    return 0;
}

/* Case 2: drop all segments and write a new segment every 1 s for 5 s
 * (initial RTO is 3 s); then restore link and check delivery. */
static int test_sustained_writes(int lfd)
{
    struct sim_peer peer;
    unsigned char expected[5 * 128];
    int fd = accept_one(lfd, &peer, 43002);
    int i, j, nrtx, failed = 0;

    for (i = 0; i < 5; i++)
        memset(expected + i * 128, 'A' + i, 128);

    peer.blackhole = 1;
    sim_set_step_us(100000); /* 100 ms per poll */
    for (i = 0; i < 5; i++) {
        if (ix_write(fd, expected + i * 128, 128) != 128) {
            fprintf(stderr, "FAIL [rto_reset]: ix_write failed at step %d\n", i);
            exit(1);
        }
        for (j = 0; j < 10; j++)
            ix_loop();
    }

    nrtx = sim_pcb_nrtx(&peer);
    printf("case rto_sustained     : elapsed=5s dropped=%u nrtx=%d\n", peer.dropped, nrtx);
    if (nrtx < 1) {
        fprintf(stderr,
                "FAIL [rto_sustained]: RTO timer was repeatedly overwritten by new sends (nrtx=%d after 5 s, initial RTO is 3 s)\n",
                nrtx);
        failed = 1;
    } else {
        /* Restore link and confirm all 5 segments arrive intact on next RTO. */
        peer.blackhole = 0;
        for (i = 0; i < 120 && peer.rx_len < sizeof(expected); i++)
            ix_loop();
        if (peer.rx_len != sizeof(expected) || memcmp(peer.rx, expected, sizeof(expected)) != 0) {
            fprintf(stderr, "FAIL [rto_sustained]: recovery delivered %zu/%zu bytes\n",
                    peer.rx_len, sizeof(expected));
            failed = 1;
        }
    }
    sim_set_step_us(1000);

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);
    return failed;
}

int main(void)
{
    int lfd, fails = 0;

    sim_dp_init();
    sim_socket_init();

    lfd = make_listener(8080);
    fails += test_single_arm(lfd);
    fails += test_sustained_writes(lfd);

    ix_close(lfd);
    ix_loop();

    if (fails) {
        fprintf(stderr, "FAIL: rto_reset (%d of 2 cases failed)\n", fails);
        return 1;
    }
    printf("PASS: rto_reset (all 2 cases)\n");
    return 0;
}
