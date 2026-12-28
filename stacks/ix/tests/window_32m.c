/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * Regression test for M1 (32 MiB send/receive buffers and 32-bit TCP paths):
 *  1. 32 MiB offered (wscale=10), and every byte up to the highest edge ever
 *     offered accepted, though the window is rounded down.
 *  2. Non-window-scaling peer offered at most 65,535 bytes across > 65,535 B
 *     (passive and active open) with zero 16-bit wrap and zero shrinks.
 *  3. Incoming SYN and SYN-ACK windows are NOT scaled (RFC 7323 §2.2), and
 *     active open respects the peer's offered window from the first byte on.
 *  4. Full 32 MiB (33,554,432 B) genuinely unacked in flight on the wire,
 *     O(1) unacked_tail/unsent_tail consistency, single > 65,535 B write,
 *     and single 32 MiB cumulative ACK crediting every byte.
 *  5. Congestion avoidance grows strictly past the 2.03 MiB (mss*mss) cap
 *     after loss, and active open grows past 4 MiB without 10*MSS ssthresh cap.
 *  6. snd_queuelen > 65,535 (32-bit, no u16 wrap), SO_SNDBUF/SO_RCVBUF == 32M,
 *     and maximum_flow send rings of 32 MiB in IX's own pool.
 *  7. Bidirectional 512 KiB (> 65,535 B) byte-for-byte integrity.
 *  8. The authors' sizes without the configuration's tcp_buffer.
 */

#include <arpa/inet.h>
/* The checks of the tests stay on where the code under test has no assertions. */
#undef NDEBUG
#include <assert.h>
#include <errno.h>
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
#include <ix/cfg.h>

#include "sim.h"

#define TARGET_32M (32u * 1024u * 1024u)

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

static int accept_one(int lfd, struct sim_peer *peer, uint16_t ix_port, uint16_t peer_port,
                      int wscale, uint32_t wnd)
{
    int fd = -1;
    sim_peer_init(peer, peer_port);
    peer->wscale = wscale;
    peer->wnd = wnd;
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

static int connect_one(struct sim_peer *peer, uint16_t peer_port, int wscale, uint32_t wnd)
{
    struct sockaddr_in sa;
    int fd = ix_socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    assert(call_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);

    sim_peer_init(peer, peer_port);
    peer->listen = SIM_PEER_ACCEPT;
    peer->wscale = wscale;
    peer->wnd = wnd;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(SIM_PEER_IP);
    sa.sin_port = htons(peer_port);
    int rc = ix_connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    assert(rc == 0 || (rc == -1 && errno == EINPROGRESS));
    for (int i = 0; i < 32 && !peer->established; i++)
        ix_loop();
    assert(peer->established);
    ix_loop();
    return fd;
}

/* Warm cwnd above target_cwnd using discarded writes on a scaled peer. */
static void warm_cwnd(int fd, struct sim_peer *peer, long target_cwnd)
{
    static unsigned char chunk[256 * 1024];
    memset(chunk, 0x5A, sizeof(chunk));

    for (int iter = 0; iter < 400 && sim_pcb_cwnd(peer) < target_cwnd; iter++) {
        ssize_t n = ix_write(fd, chunk, sizeof(chunk));
        (void)n;
        ix_loop();
    }
    /* Drain all in-flight segments so unacked == 0 before measuring. */
    for (int i = 0; i < 64 && sim_pcb_unacked_bytes(peer) > 0; i++)
        ix_loop();
}

/* The peer fills the whole window while nobody reads, one segment and one ACK at
 * a time near its end. IX rounds the window it offers down, so its right edge
 * moves back by less than 1,024 bytes; what the peer sends up to the highest
 * edge ever offered must be accepted all the same. */
static void test_32m_up_to_the_highest_edge(void)
{
    static unsigned char data[TARGET_32M + 1], in[65536];
    static const size_t sizes[] = { SIM_MSS, 100, 1000, 1, 1459 };
    int lfd = make_listener(8080), i, wrong = 0;
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 53001, 10, TARGET_32M);
    size_t sent = 0, got = 0, n, step = 0;
    uint32_t offered;
    ssize_t r;

    for (n = 0; n < sizeof(data); n++)
        data[n] = (unsigned char) (n * 31 + (n >> 11));
    sim_peer_send(&peer, data, 1);
    sent = 1;
    for (i = 0; i < 4; i++)
        ix_loop();
    offered = peer.right_edge - peer.snd_una;
    while ((n = peer.right_edge - peer.snd_nxt) > 0 && sent < sizeof(data)) {
        if (sent + 65536 < TARGET_32M && n > 32768)
            n = 32768;
        else if (n > sizes[step % 5])
            n = sizes[step++ % 5];
        if (n > sizeof(data) - sent)
            n = sizeof(data) - sent;
        sim_peer_send(&peer, data + sent, n);
        sent += n;
        for (i = 0; i < 3; i++)
            ix_loop();
    }
    while ((r = ix_read(fd, in, sizeof(in))) > 0) {
        wrong |= memcmp(in, data + got, r) != 0;
        got += r;
    }

    printf("up_to_the_highest_edge: syn=%u scale=%d offered=%u sent=%zu read=%zu wrong=%d edge back %u times, by %u at most\n",
           peer.ix_syn_wnd, peer.ix_wscale, offered, sent, got, wrong, peer.wnd_shrinks, peer.max_wnd_shrink);
    if (peer.ix_syn_wnd != 65535 || peer.ix_wscale != 10 || offered < TARGET_32M - 1024 ||
        sent < TARGET_32M - 1024 || got != sent || wrong || peer.wnd_shrinks == 0 || peer.max_wnd_shrink > 1023)
        exit(1);
    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
}

/* Without the configuration's tcp_buffer every connection has the authors' sizes,
 * and so has the pool its send ring comes from. In both versions. */
static void test_authors_sizes(void)
{
    static unsigned char data[2 * 65536];
    int lfd = make_listener(8080), i;
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 53011, 10, TARGET_32M);
    struct sim_datastore rings;
    int sndbuf = 0, rcvbuf = 0;
    socklen_t len = sizeof(int);
    uint32_t offered;
    ssize_t took;
    long taken;

    sim_peer_send(&peer, "x", 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    assert(ix_read(fd, data, 1) == 1);
    for (i = 0; i < 4; i++)
        ix_loop();
    offered = (uint32_t) peer.ix_wnd << peer.ix_wscale;
    assert(ix_getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, &len) == 0);
    assert(ix_getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, &len) == 0);
    took = ix_write(fd, data, sizeof(data));
    sim_send_rings(&rings, &taken);

    printf("authors_sizes: scale=%d offered=%u sndbuf=%d rcvbuf=%d ring=%zu one write takes %zd, %u event pages\n",
           peer.ix_wscale, offered, sndbuf, rcvbuf, rings.elem_len, took, sim_event_pages);
    if (peer.ix_wscale != 7 || offered < 2990080 - 128 || offered > 2990080 || sndbuf != 65536 || rcvbuf != 2990080 ||
        rings.elem_len != 65536 || took != 65536 || sim_event_pages != 1)
        exit(1);
    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
}

static void test_non_ws_peer_cap(void)
{
    /* Passive open to a non-WS peer: must offer <= 65535 and never wrap. */
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 53002, 0, 65535);
    unsigned char buf[4096], rbuf[4096];
    memset(buf, 'N', sizeof(buf));

    uint32_t syn_wnd = peer.ix_syn_wnd;
    uint32_t min_wnd = 0xffffffffu, max_wnd = 0;
    size_t sent = 0, got = 0;
    const size_t total = 100000;

    while (got < total) {
        if (sent < total) {
            size_t n = total - sent > sizeof(buf) ? sizeof(buf) : total - sent;
            sim_peer_send(&peer, buf, n);
            sent += n;
        }
        ix_loop();
        sim_advance_us(2000);
        ix_loop();
        if (peer.wnd_known) {
            uint32_t w = peer.right_edge - peer.snd_una;
            if (w < min_wnd) min_wnd = w;
            if (w > max_wnd) max_wnd = w;
        }
        for (;;) {
            ssize_t r = ix_read(fd, rbuf, sizeof(rbuf));
            if (r <= 0)
                break;
            got += (size_t)r;
        }
        ix_loop();
    }

    int passive_ok = (syn_wnd == 65535 && max_wnd <= 65535 && min_wnd > 0 &&
                      peer.wnd_shrinks == 0 && got == total);
    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);

    /* Active open to a non-WS peer: SYN and first ACK must also cap at 65535. */
    struct sim_peer peer2;
    int fd2 = connect_one(&peer2, 53003, 0, 65535);
    int active_ok = (peer2.ix_syn_wnd == 65535 && peer2.ix_wnd == 65535 &&
                     (peer2.right_edge - peer2.snd_una) == 65535);

    printf("non_ws_peer_cap: passive_syn=%u min=%u max=%u shrinks=%u got=%zu active_syn=%u active_ack=%u\n",
           syn_wnd, min_wnd, max_wnd, peer.wnd_shrinks, got,
           peer2.ix_syn_wnd, peer2.ix_wnd);

    sim_peer_fini(&peer2);
    ix_close(fd2);
    if (!passive_ok || !active_ok)
        exit(1);
}

static void test_syn_window_unscaled(void)
{
    /* Passive open: SYN offers wnd=16384 with wscale=10; drop IX's SYN-ACK so
     * we inspect pcb->snd_wnd directly in SYN_RCVD before any 3rd ACK. */
    int lfd = make_listener(8080);
    struct sim_peer peer1;
    sim_peer_init(&peer1, 53004);
    peer1.wscale = 10;
    peer1.wnd = 16384;
    peer1.blackhole = 1;
    sim_peer_connect(&peer1, 8080);
    ix_loop();
    long syn_rcvd_wnd = sim_pcb_snd_wnd(&peer1);
    sim_peer_fini(&peer1);
    ix_close(lfd);

    /* Active open: peer's SYN-ACK offers wnd=2000 with wscale=10; peer does
     * not send any further ACKs (auto_ack=0). IX must keep its first flight
     * within 2,000 bytes (not 2,000 << 10 = 2,048,000 B, which lets initial
     * cwnd=2920 overrun the offered window on the very first flight!). */
    struct sim_peer peer2;
    int fd2 = connect_one(&peer2, 53005, 10, 2000);
    long synack_wnd = sim_pcb_snd_wnd(&peer2);
    peer2.auto_ack = 0;

    static unsigned char payload[131072];
    memset(payload, 'F', sizeof(payload));
    ssize_t w = ix_write(fd2, payload, sizeof(payload));
    for (int i = 0; i < 8; i++)
        ix_loop();

    int ok = (syn_rcvd_wnd == 16384 &&
              synack_wnd == 2000 &&
              w == (ssize_t)sizeof(payload) &&
              peer2.beyond_window == 0 &&
              peer2.rx_len > 0 && peer2.rx_len <= 2000);

    printf("syn_window_unscaled: syn_rcvd_wnd=%ld synack_wnd=%ld rx=%zu beyond=%u\n",
           syn_rcvd_wnd, synack_wnd, peer2.rx_len, peer2.beyond_window);

    sim_peer_fini(&peer2);
    ix_close(fd2);
    if (!ok)
        exit(1);
}

static void test_tx_32m_inflight_and_large_ack(void)
{
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 53006, 10, TARGET_32M);
    peer.rx_discard = 1;

    /* Warm cwnd above 32 MiB so all 32 MiB can actually enter the wire. */
    warm_cwnd(fd, &peer, (long)TARGET_32M);
    long warmed_cwnd = sim_pcb_cwnd(&peer);

    /* Stop ACKing and send a single 128 KiB write first (> 65,535 B) plus the
     * remaining bytes to reach an exact 32 MiB unacked flight on the wire. */
    peer.auto_ack = 0;
    size_t rx_before = peer.rx_len;

    static unsigned char big[1024 * 1024];
    memset(big, 'T', sizeof(big));

    /* First write: 128 KiB in one call, must all queue in one ix_loop(). */
    ssize_t w0 = ix_write(fd, big, 128 * 1024);
    ix_loop();
    long after_128k = sim_pcb_unacked_bytes(&peer);

    size_t written = (w0 > 0) ? (size_t)w0 : 0;
    while (written < TARGET_32M) {
        size_t n = TARGET_32M - written > sizeof(big) ? sizeof(big) : TARGET_32M - written;
        ssize_t w = ix_write(fd, big, n);
        if (w <= 0)
            break;
        written += (size_t)w;
        ix_loop();
    }
    for (int i = 0; i < 4; i++)
        ix_loop();

    long inflight = sim_pcb_unacked_bytes(&peer);
    size_t wire_rx = peer.rx_len - rx_before;
    uint32_t seq_tmp[4];
    uint16_t len_tmp[4];
    int tail = -99;
    int nunacked = sim_pcb_unacked(&peer, seq_tmp, len_tmp, 4, &tail);
    int tail_ok = (nunacked > 0 && tail == nunacked - 1);
    int unsent_tail_ok = sim_pcb_unsent_tail_ok(&peer);

    /* Single cumulative ACK acknowledging all 32 MiB at once (> 65,535 B). */
    sim_peer_ack(&peer);
    ix_loop();
    ix_loop();
    long after_ack_unacked = sim_pcb_unacked_bytes(&peer);
    long after_ack_sndbuf = sim_pcb_snd_buf(&peer);

    /* Confirm socket layer also credited all 32 MiB by writing 128 KiB again. */
    peer.auto_ack = 1;
    ssize_t w_after = ix_write(fd, big, 128 * 1024);
    ix_loop();
    ix_loop();

    int ok = (warmed_cwnd >= (long)TARGET_32M &&
              after_128k == 128 * 1024 &&
              written == TARGET_32M &&
              inflight == (long)TARGET_32M &&
              wire_rx == TARGET_32M &&
              tail_ok && unsent_tail_ok &&
              after_ack_unacked == 0 &&
              after_ack_sndbuf == (long)TARGET_32M &&
              w_after == 128 * 1024);

    printf("tx_32m_inflight: warmed_cwnd=%ld after_128k=%ld inflight=%ld wire_rx=%zu tail_ok=%d(%d/%d) after_ack_sndbuf=%ld\n",
           warmed_cwnd, after_128k, inflight, wire_rx, tail_ok, tail, nunacked, after_ack_sndbuf);

    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
    if (!ok)
        exit(1);
}

static void test_cwnd_past_2m_and_active_open(void)
{
    /* Part A: post-loss congestion avoidance above mss*mss = 2,131,600 B. */
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 53007, 10, TARGET_32M);
    peer.rx_discard = 1;

    /* Warm cwnd past 4.5 MiB so halving on loss leaves ssthresh > 2.03 MiB. */
    warm_cwnd(fd, &peer, 4600000L);

    /* Drop one segment and trigger 3 dupacks -> fast retransmit halves
     * ssthresh to ~2.3 MiB, exits fast recovery in congestion avoidance. */
    uint32_t drop_seq = peer.rcv_nxt;
    unsigned char seg[SIM_MSS];
    memset(seg, 'L', sizeof(seg));
    peer.blackhole = 1;
    assert(ix_write(fd, seg, sizeof(seg)) == (ssize_t)sizeof(seg));
    ix_loop();
    peer.blackhole = 0;
    for (int i = 0; i < 4; i++) {
        sim_peer_ack_at(&peer, drop_seq);
        ix_loop();
    }
    ix_loop();
    ix_loop();

    long cwnd_after_loss = sim_pcb_cwnd(&peer);
    static unsigned char chunk[512 * 1024];
    memset(chunk, 'C', sizeof(chunk));

    /* Send ~24 MiB (~10 RTTs at 2.3 MiB cwnd): cwnd must grow past 2.03 MiB. */
    for (int i = 0; i < 48; i++) {
        ssize_t w = ix_write(fd, chunk, sizeof(chunk));
        (void)w;
        ix_loop();
        ix_loop();
    }
    long cwnd_after_ca = sim_pcb_cwnd(&peer);

    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);

    /* Part B: active open ssthresh must NOT cap slow start at 10*MSS (14.6 KiB). */
    struct sim_peer peer2;
    int fd2 = connect_one(&peer2, 53008, 10, TARGET_32M);
    peer2.rx_discard = 1;
    /* One ACK from peer2 after initial 1-byte exchange opens scaled 32 MiB window. */
    assert(ix_write(fd2, "a", 1) == 1);
    ix_loop();
    ix_loop();
    warm_cwnd(fd2, &peer2, 4 * 1024 * 1024L);
    long active_cwnd = sim_pcb_cwnd(&peer2);

    int ok = (cwnd_after_loss > 2131600L &&
              cwnd_after_ca >= cwnd_after_loss + 8 * SIM_MSS &&
              active_cwnd >= 4 * 1024 * 1024L);

    printf("cwnd_past_2m: after_loss=%ld after_ca=%ld (delta=%ld) active_cwnd=%ld\n",
           cwnd_after_loss, cwnd_after_ca, cwnd_after_ca - cwnd_after_loss, active_cwnd);

    sim_peer_fini(&peer2);
    ix_close(fd2);
    if (!ok)
        exit(1);
}

static void test_queuelen_32bit_and_rings(void)
{
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 53009, 10, TARGET_32M);
    peer.rx_discard = 1;

    int sndbuf = 0, rcvbuf = 0;
    socklen_t optlen = sizeof(int);
    assert(ix_getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, &optlen) == 0);
    assert(ix_getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, &optlen) == 0);

    /* Warm cwnd above 4 MiB so 33,000 x 100 B = 3.3 MiB all transmit onto unacked. */
    warm_cwnd(fd, &peer, 4 * 1024 * 1024L);

    peer.auto_ack = 0;
    sim_set_step_us(1);
    unsigned char small[100];
    memset(small, 'Q', sizeof(small));

    /* 33,000 segments x 2 pbufs = 66,000 pbufs (> 65,535 u16_t max!). */
    const int nsegs = 33000;
    int sent = 0;
    for (int i = 0; i < nsegs; i++) {
        if (ix_write(fd, small, sizeof(small)) != (ssize_t)sizeof(small))
            break;
        ix_loop();
        sent++;
    }
    sim_set_step_us(1000);

    int qlen = 0, mss = 0;
    long queued = sim_pcb_queued(&peer, &qlen, &mss);
    struct sim_datastore rings;
    long taken;
    sim_send_rings(&rings, &taken);
    int ok = (rings.elem_len == TARGET_32M && rings.nr_elems == CFG.maximum_flow && taken == 1 &&
              sndbuf == (int)TARGET_32M &&
              rcvbuf == (int)TARGET_32M &&
              sent == nsegs &&
              qlen >= 66000 &&
              queued == (long)nsegs * 100);

    printf("queuelen_and_rings: %d rings of %zu, sndbuf=%d rcvbuf=%d sent=%d qlen=%d queued=%ld\n",
           rings.nr_elems, rings.elem_len, sndbuf, rcvbuf, sent, qlen, queued);

    /* Cleanly ACK so cleanup has no leftover huge queue. */
    sim_peer_ack(&peer);
    ix_loop();
    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
    if (!ok)
        exit(1);
}

static void test_bidir_512k_integrity(void)
{
    int lfd = make_listener(8080);
    struct sim_peer peer;
    int fd = accept_one(lfd, &peer, 8080, 53010, 10, TARGET_32M);
    const size_t total = 512 * 1024;
    unsigned char *tx = malloc(total);
    unsigned char *ptx = malloc(total);
    unsigned char *rx = malloc(total);
    assert(tx && ptx && rx);

    for (size_t i = 0; i < total; i++) {
        tx[i] = (unsigned char)((i * 31u + 7u) & 0xffu);
        ptx[i] = (unsigned char)((i * 17u + 13u) & 0xffu);
    }

    sim_peer_send(&peer, ptx, total);
    size_t tx_off = 0, rx_off = 0;
    for (int i = 0; i < 400 && (peer.rx_len < total || rx_off < total); i++) {
        if (tx_off < total) {
            ssize_t w = ix_write(fd, tx + tx_off, total - tx_off);
            if (w > 0)
                tx_off += (size_t)w;
        }
        ix_loop();
        for (;;) {
            ssize_t r = ix_read(fd, rx + rx_off, total - rx_off);
            if (r <= 0)
                break;
            rx_off += (size_t)r;
        }
        ix_loop();
    }

    int tx_ok = (peer.rx_len == total && memcmp(peer.rx, tx, total) == 0);
    int rx_ok = (rx_off == total && memcmp(rx, ptx, total) == 0);
    int ok = tx_ok && rx_ok && peer.beyond_window == 0;

    printf("bidir_512k: tx=%zu/%zu(ok=%d) rx=%zu/%zu(ok=%d) beyond=%u\n",
           peer.rx_len, total, tx_ok, rx_off, total, rx_ok,
           peer.beyond_window);

    free(tx);
    free(ptx);
    free(rx);
    sim_peer_fini(&peer);
    ix_close(fd);
    ix_close(lfd);
    if (!ok)
        exit(1);
}

static int run_case(const char *name, void (*fn)(void), int buffer)
{
    fflush(stdout);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
#ifdef NETSTACKBENCH_FIXED
        CFG.tcp_buffer = buffer;
#endif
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
    failed += run_case("up_to_the_highest_edge", test_32m_up_to_the_highest_edge, TARGET_32M);
    failed += run_case("non_ws_peer_cap", test_non_ws_peer_cap, TARGET_32M);
    failed += run_case("syn_window_unscaled", test_syn_window_unscaled, TARGET_32M);
    failed += run_case("tx_32m_inflight_and_large_ack", test_tx_32m_inflight_and_large_ack, TARGET_32M);
    failed += run_case("cwnd_past_2m_and_active_open", test_cwnd_past_2m_and_active_open, TARGET_32M);
    failed += run_case("queuelen_32bit_and_rings", test_queuelen_32bit_and_rings, TARGET_32M);
    failed += run_case("bidir_512k_integrity", test_bidir_512k_integrity, TARGET_32M);
    failed += run_case("authors_sizes", test_authors_sizes, 0);
    return failed ? 1 : 0;
}
