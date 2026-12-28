/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: test F1 (scaled pure window updates in tcp_receive()).
 * A peer that scales its window by 1,024 leaves exactly 1,024 bytes of it, less
 * than a segment, and then opens it with an ACK that acknowledges nothing new.
 * Original IX compares the header's unscaled value with pcb->snd_wnd in bytes,
 * ignores every opening up to 1 MiB and sends nothing more.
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

/* @iss: the peer's first sequence number, or 0 for the harness's own. */
static int accept_peer(int lfd, struct sim_peer *peer, uint16_t peer_port, int wscale, uint32_t iss)
{
    int fd = -1;
    int i;

    sim_peer_init(peer, peer_port);
    peer->wscale = wscale;
    if (iss)
        peer->iss = peer->snd_nxt = peer->snd_una = iss;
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
    ix_loop();
    return fd;
}

/* Case 1: wscale=10, peer shrinks window to 1024 B (< MSS), then opens via
 * pure window update to 65536 B (wire value 64 < 1024). */
static int test_sub_mss_update_ws10(int lfd)
{
    struct sim_peer peer;
    unsigned char tx[16384];
    int fd = accept_peer(lfd, &peer, 41001, 10, 0);
    int i;
    size_t i_b;

    for (i_b = 0; i_b < sizeof(tx); i_b++)
        tx[i_b] = (unsigned char) ((i_b * 37 + 5) & 0xff);

    /* First data byte sets snd_wl1; second data byte has seqno > snd_wl1 so
     * IX accepts the smaller advertised window (1024 B = 1 << 10, < MSS). */
    sim_peer_send(&peer, "a", 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    peer.wnd = 1024;
    sim_peer_send(&peer, "b", 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    /* Bring snd_wl1 up to peer.snd_nxt so later pure updates test clause 3. */
    sim_peer_ack(&peer);
    ix_loop();
    {
        char c[2];
        ix_read(fd, c, 2);
        ix_loop();
    }

    /* Queue 16 KiB: cannot send while snd_wnd=1024 < 1460. */
    if (ix_write(fd, tx, sizeof(tx)) != (ssize_t) sizeof(tx)) {
        fprintf(stderr, "FAIL [sub_mss_ws10]: ix_write failed\n");
        exit(1);
    }
    for (i = 0; i < 4; i++)
        ix_loop();

    if (peer.rx_len != 0 || sim_pcb_snd_wnd(&peer) != 1024) {
        fprintf(stderr, "FAIL [sub_mss_ws10]: setup expected rx=0 snd_wnd=1024, got rx=%zu snd_wnd=%ld\n",
                peer.rx_len, sim_pcb_snd_wnd(&peer));
        exit(1);
    }

    /* Pure window update to 65536 (wire wnd=64 << 10 = 65536). */
    peer.wnd = 65536;
    sim_peer_ack(&peer);
    for (i = 0; i < 32 && peer.rx_len < sizeof(tx); i++)
        ix_loop();

    printf("case sub_mss_ws10      : delivered=%zu/%zu snd_wnd=%ld nrtx=%d\n",
           peer.rx_len, sizeof(tx), sim_pcb_snd_wnd(&peer), sim_pcb_nrtx(&peer));

    int failed = 0;
    if (peer.rx_len != sizeof(tx) || memcmp(peer.rx, tx, sizeof(tx)) != 0) {
        fprintf(stderr,
                "FAIL [sub_mss_ws10]: scaled pure window update ignored (delivered %zu/%zu, snd_wnd=%ld)\n",
                peer.rx_len, sizeof(tx), sim_pcb_snd_wnd(&peer));
        failed = 1;
    }

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);
    return failed;
}

/* Case 2: stale reordered segment with seqno < snd_wl1 (same ackno, larger wnd)
 * must not overwrite snd_wnd; and a smaller pure update must not shrink snd_wnd. */
static int test_stale_and_shrink_updates(int lfd, uint32_t iss)
{
    struct sim_peer peer;
    int fd = accept_peer(lfd, &peer, 41003, 10, iss);
    int i, failed = 0;

    /* Advance snd_wl1 by sending "a" then "b" carrying wnd=2048. */
    sim_peer_send(&peer, "a", 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    peer.wnd = 2048;
    sim_peer_send(&peer, "b", 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    sim_peer_ack(&peer);
    ix_loop();
    {
        char c[2];
        ix_read(fd, c, 2);
        ix_loop();
    }

    /* Emit a stale segment at seqno = snd_nxt - 2 (< snd_wl1) with larger wnd=65536. */
    peer.wnd = 65536;
    sim_peer_emit_at(&peer, -2, "", 0);
    ix_loop();
    long wnd_after_stale = sim_pcb_snd_wnd(&peer);

    /* Legitimate pure window update at current seqno: 2048 -> 65536. */
    peer.wnd = 65536;
    sim_peer_ack(&peer);
    ix_loop();
    long wnd_after_open = sim_pcb_snd_wnd(&peer);

    /* Out-of-order older pure window update with smaller wnd=4096 must not shrink snd_wnd. */
    peer.wnd = 4096;
    sim_peer_ack(&peer);
    ix_loop();
    long wnd_after_smaller = sim_pcb_snd_wnd(&peer);

    printf("case stale_and_shrink  : after_stale=%ld after_open=%ld after_smaller=%ld\n",
           wnd_after_stale, wnd_after_open, wnd_after_smaller);

    if (wnd_after_stale != 2048) {
        fprintf(stderr, "FAIL [stale_seqno]: stale segment (seqno < snd_wl1) overwrote snd_wnd to %ld (expected 2048)\n",
                wnd_after_stale);
        failed = 1;
    }
    if (wnd_after_open != 65536) {
        fprintf(stderr, "FAIL [stale_and_shrink]: valid pure update failed (snd_wnd=%ld, expected 65536)\n",
                wnd_after_open);
        failed = 1;
    }
    if (wnd_after_smaller != 65536) {
        fprintf(stderr, "FAIL [stale_and_shrink]: smaller pure update shrank snd_wnd to %ld (expected 65536)\n",
                wnd_after_smaller);
        failed = 1;
    }

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);
    return failed;
}

/* Case 3: the peer leaves 1,024 bytes of its window, then opens it, and that one
 * ACK is lost. The server has its answer only 5 s later, when no timer of the
 * connection runs any more: it has to ask for the window. The answer to its first
 * question is lost, too; the second comes 3 s later, and none once the window is open. */
static int test_opening_lost_late_answer(int lfd)
{
    struct sim_peer peer;
    unsigned char tx[16384];
    int fd = accept_peer(lfd, &peer, 41004, 10, 0);
    int i, waited, first = 0, failed = 0;
    char c[2];

    for (i = 0; i < (int) sizeof(tx); i++)
        tx[i] = (unsigned char) ((i * 41 + 3) & 0xff);
    sim_peer_send(&peer, "a", 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    peer.wnd = 1024;
    sim_peer_send(&peer, "b", 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    ix_read(fd, c, 2);
    peer.wnd = 65536; /* lost: IX hears of it only when the peer answers */
    for (i = 0; i < 5000; i++)
        ix_loop();

    if (sim_pcb_snd_wnd(&peer) != 1024 || ix_write(fd, tx, sizeof(tx)) != (ssize_t) sizeof(tx)) {
        fprintf(stderr, "FAIL [opening_lost_late_answer]: setup, snd_wnd=%ld\n", sim_pcb_snd_wnd(&peer));
        exit(1);
    }
    peer.auto_ack = 0;
    for (waited = 0; waited < 60000 && peer.rx_len < sizeof(tx); waited++) {
        ix_loop();
        if (waited == 2000) {
            first = peer.rx_len;
            peer.auto_ack = 1;
        }
    }
    printf("case late_answer       : delivered=%zu/%zu after %d ms\n", peer.rx_len, sizeof(tx), waited);
    if (peer.rx_len != sizeof(tx) || memcmp(peer.rx, tx, sizeof(tx)) != 0 || first != 1 || waited > 5000 ||
        sim_pcb_persist(&peer)) {
        fprintf(stderr, "FAIL [opening_lost_late_answer]: %zu of %zu bytes after %d ms (snd_wnd=%ld, %d by the first question)\n",
                peer.rx_len, sizeof(tx), waited, sim_pcb_snd_wnd(&peer), first);
        failed = 1;
    }

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);
    return failed;
}

/* Case 4: two segments fill 1,960 of 2,048 bytes. The ACK of the first offers 0,
 * as less than 1,024 bytes are left, and the one ACK is lost that covers the
 * second and opens the window. IX sends nothing again at a window of 0. */
static int test_opening_lost_with_data_in_flight(int lfd)
{
    enum { FIRST = SIM_MSS + 500 };
    struct sim_peer peer;
    unsigned char tx[16384];
    int fd = accept_peer(lfd, &peer, 41005, 10, 0);
    int i, waited, failed = 0;
    uint32_t base;

    for (i = 0; i < (int) sizeof(tx); i++)
        tx[i] = (unsigned char) ((i * 43 + 7) & 0xff);
    peer.exact_edge = 1;
    peer.frames = 1 << 30;
    peer.auto_ack = 0;
    base = peer.rcv_nxt;
    peer.adv_edge = base + 2048;
    sim_peer_send(&peer, "a", 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    if (ix_write(fd, tx, FIRST) != FIRST)
        exit(1);
    ix_loop();
    if (ix_write(fd, tx + FIRST, sizeof(tx) - FIRST) != (ssize_t) sizeof(tx) - FIRST)
        exit(1);
    for (i = 0; i < 4; i++)
        ix_loop();
    sim_peer_ack_at(&peer, base + SIM_MSS);
    ix_loop();
    if (peer.rx_len != FIRST || sim_pcb_snd_wnd(&peer) != 0 || sim_pcb_unacked_bytes(&peer) != 500) {
        fprintf(stderr, "FAIL [opening_lost_in_flight]: setup, rx=%zu snd_wnd=%ld unacked=%ld\n", peer.rx_len,
                sim_pcb_snd_wnd(&peer), sim_pcb_unacked_bytes(&peer));
        exit(1);
    }
    peer.adv_edge = peer.rcv_nxt + 65536; /* lost: IX hears of it only when the peer answers */
    peer.auto_ack = 1;
    for (waited = 0; waited < 60000 && peer.rx_len < sizeof(tx); waited++)
        ix_loop();
    printf("case lost_in_flight    : delivered=%zu/%zu after %d ms\n", peer.rx_len, sizeof(tx), waited);
    if (peer.rx_len != sizeof(tx) || memcmp(peer.rx, tx, sizeof(tx)) != 0 || peer.rx_wrong || peer.beyond_window ||
        waited > 2000 || sim_pcb_persist(&peer)) {
        fprintf(stderr, "FAIL [opening_lost_in_flight]: %zu of %zu bytes after %d ms (snd_wnd=%ld)\n",
                peer.rx_len, sizeof(tx), waited, sim_pcb_snd_wnd(&peer));
        failed = 1;
    }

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
    fails += test_sub_mss_update_ws10(lfd);
    fails += test_stale_and_shrink_updates(lfd, 0);
    fails += test_stale_and_shrink_updates(lfd, -2); /* the stale segment at -1, the newest at 1 */
    fails += test_opening_lost_late_answer(lfd);
    fails += test_opening_lost_with_data_in_flight(lfd);

    ix_close(lfd);
    ix_loop();

    if (fails) {
        fprintf(stderr, "FAIL: window_update (%d of 5 cases failed)\n", fails);
        return 1;
    }
    printf("PASS: window_update (all 5 cases)\n");
    return 0;
}
