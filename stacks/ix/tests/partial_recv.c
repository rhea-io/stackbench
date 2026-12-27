/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: the socket layer tells IX what was read only once nothing is left
 * unread, whatever the reads' sizes. Then every packet buffer comes back, also
 * those joined after a loss, none before the application has read it, and a
 * peer that has filled the window goes on. The peers offer window scaling, as
 * Linux does.
 */
#include <arpa/inet.h>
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
#include <lwip/lwipopts.h>

#include "sim.h"

extern void ix_loop(void);

/* IX's receive window. */
#define IX_WND ((size_t) TCP_WND)

static int make_listener(uint16_t port)
{
    struct sockaddr_in sa;
    int fd;

    fd = ix_socket(AF_INET, SOCK_STREAM, 0);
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

static int call_fcntl(int fd, int cmd, ...)
{
    va_list ap;
    int ret;

    va_start(ap, cmd);
    ret = ix_fcntl(fd, cmd, ap);
    va_end(ap);
    return ret;
}

static int accept_one(int lfd, struct sim_peer *peer, uint16_t ix_port)
{
    int fd = -1;
    int i;

    sim_peer_connect(peer, ix_port);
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

static int test_partial_pattern(const char *name, int lfd, uint16_t ix_port,
                                uint16_t peer_port, size_t total_bytes,
                                const size_t *read_sizes, size_t nr_sizes)
{
    struct sim_peer peer;
    struct sim_allocs before, after;
    unsigned char *tx, *rx;
    size_t got = 0, step = 0, i;
    int fd, polls = 0;
    long leaked;

    sim_peer_init(&peer, peer_port);
    peer.wscale = 7;
    fd = accept_one(lfd, &peer, ix_port);
    sim_dp_allocs(&before);

    tx = malloc(total_bytes);
    rx = malloc(total_bytes);
    for (i = 0; i < total_bytes; i++)
        tx[i] = (unsigned char) ((i * 131 + 17) & 0xff);

    sim_peer_send(&peer, tx, total_bytes);
    ix_loop();

    while (got < total_bytes && polls < 4000) {
        size_t req = read_sizes[step % nr_sizes];
        ssize_t n;

        if (req > total_bytes - got)
            req = total_bytes - got;
        n = ix_read(fd, rx + got, req);
        if (n > 0) {
            got += (size_t) n;
            step++;
            ix_loop();
        } else if (n < 0 && errno == EAGAIN) {
            ix_loop();
            polls++;
        } else {
            fprintf(stderr, "FAIL [%s]: ix_read returned %zd (errno=%d)\n",
                    name, n, errno);
            exit(1);
        }
    }
    /* Flush any final KSYS_TCP_RECV_DONE. */
    ix_loop();
    ix_loop();

    if (got != total_bytes || memcmp(tx, rx, total_bytes) != 0) {
        fprintf(stderr, "FAIL [%s]: data mismatch (got %zu of %zu bytes)\n",
                name, got, total_bytes);
        exit(1);
    }

    sim_dp_allocs(&after);
    leaked = (after.pbuf_payload - before.pbuf_payload) + (after.pbuf - before.pbuf);

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);
    free(tx);
    free(rx);

    printf("case %-24s: bytes=%zu segs=%zu reads=%zu leaked_pbufs=%ld\n",
           name, total_bytes, (total_bytes + SIM_MSS - 1) / SIM_MSS, step, leaked);
    if (leaked != 0) {
        fprintf(stderr,
                "FAIL [%s]: partial reads leaked %ld packet buffers (pbufs) while connection remained open\n",
                name, leaked);
        return 1;
    }
    return 0;
}

static long buffers_held(const struct sim_allocs *before)
{
    struct sim_allocs now;

    sim_dp_allocs(&now);
    return (now.pbuf_payload - before->pbuf_payload) + (now.pbuf - before->pbuf);
}

/* Requests of 64 bytes, a segment each, read as a header and a body. */
static int test_small_requests(int lfd, uint16_t ix_port, uint16_t peer_port)
{
    enum { REQUESTS = 1000, HEADER = 24, REQUEST = 64 };
    struct sim_peer peer;
    struct sim_allocs before;
    unsigned char tx[REQUEST], rx[REQUEST];
    long held;
    int fd, i, j;

    sim_peer_init(&peer, peer_port);
    peer.wscale = 7;
    fd = accept_one(lfd, &peer, ix_port);
    sim_dp_allocs(&before);

    for (i = 0; i < REQUESTS; i++) {
        for (j = 0; j < REQUEST; j++)
            tx[j] = (unsigned char) (i + j);
        sim_peer_send(&peer, tx, REQUEST);
        ix_loop();
        if (ix_read(fd, rx, HEADER) != HEADER) {
            fprintf(stderr, "FAIL [small_requests]: no header of request %d\n", i);
            exit(1);
        }
        ix_loop();
        if (ix_read(fd, rx + HEADER, REQUEST - HEADER) != REQUEST - HEADER ||
            memcmp(tx, rx, REQUEST) != 0) {
            fprintf(stderr, "FAIL [small_requests]: wrong bytes in request %d\n", i);
            exit(1);
        }
    }
    ix_loop();
    held = buffers_held(&before);

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);

    printf("case %-24s: requests=%d leaked_pbufs=%ld\n", "small_requests_24+40", REQUESTS, held);
    if (held != 0) {
        fprintf(stderr, "FAIL [small_requests]: %ld of %d packet buffers held after every request was read\n",
                held, REQUESTS);
        return 1;
    }
    return 0;
}

/* An application that always reads less than is waiting, and a peer that fills
 * the window: it closes, nothing more arrives until the last byte is read, and
 * then the peer goes on, three windows long. */
static int test_full_window(int lfd, uint16_t ix_port, uint16_t peer_port)
{
    const size_t total = 3 * IX_WND, part = 4000;
    struct sim_peer peer;
    struct sim_allocs before;
    unsigned char *tx, *rx;
    size_t got = 0, sent, i;
    int fd, windows = 0, early = 0;
    long held;

    sim_peer_init(&peer, peer_port);
    peer.wscale = 7;
    fd = accept_one(lfd, &peer, ix_port);
    sim_dp_allocs(&before);

    tx = malloc(total);
    rx = malloc(total);
    for (i = 0; i < total; i++)
        tx[i] = (unsigned char) ((i * 131 + (i >> 11)) & 0xff);
    sim_peer_send(&peer, tx, total);

    while (got < total) {
        for (i = 0; i < 64; i++)
            ix_loop();
        sent = peer.tx_off;
        if (sent == got) {
            fprintf(stderr, "FAIL [full_window]: the peer stands still after %zu of %zu bytes\n", got, total);
            exit(1);
        }
        if (windows == 0 && (sent > IX_WND || sent + SIM_MSS < IX_WND)) {
            fprintf(stderr, "FAIL [full_window]: the peer sent %zu bytes into a window of %zu\n", sent, IX_WND);
            exit(1);
        }
        windows++;
        while (got < sent) {
            ssize_t ret = ix_read(fd, rx + got, sent - got < part ? sent - got : part);

            if (ret <= 0) {
                fprintf(stderr, "FAIL [full_window]: ix_read returned %zd (errno=%d)\n", ret, errno);
                exit(1);
            }
            got += (size_t) ret;
            if (got < sent) {
                ix_loop();
                early |= peer.tx_off != sent;
            }
        }
    }
    ix_loop();
    held = buffers_held(&before);

    printf("case %-24s: windows=%d bytes=%zu/%zu leaked_pbufs=%ld\n", "full_window", windows, got, total, held);
    if (memcmp(tx, rx, total) != 0) {
        fprintf(stderr, "FAIL [full_window]: wrong bytes\n");
        exit(1);
    }

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);
    free(tx);
    free(rx);

    if (early)
        fprintf(stderr, "FAIL [full_window]: IX was told of data before all of it was read\n");
    if (held != 0)
        fprintf(stderr, "FAIL [full_window]: %ld packet buffers held after every byte was read\n", held);
    return early || held != 0;
}

/* Three segments of which the first arrives last, as after a loss: IX joins
 * them. Two more arrive while the second is unread. */
static int test_lost_segment(int lfd, uint16_t ix_port, uint16_t peer_port, size_t part)
{
    enum { JOINED = 3, SEGMENTS = 5 };
    static unsigned char tx[SEGMENTS * SIM_MSS], rx[SEGMENTS * SIM_MSS];
    struct sim_peer peer;
    struct sim_allocs before;
    size_t got = 0, sent = JOINED * SIM_MSS, i;
    long held;
    int fd;

    sim_peer_init(&peer, peer_port);
    peer.wscale = 7;
    fd = accept_one(lfd, &peer, ix_port);
    sim_dp_allocs(&before);

    for (i = 0; i < sizeof(tx); i++)
        tx[i] = (unsigned char) ((i * 131 + (i >> 9)) & 0xff);
    memset(rx, 0, sizeof(rx));
    sim_peer_emit_at(&peer, SIM_MSS, tx + SIM_MSS, SIM_MSS);
    sim_peer_emit_at(&peer, 2 * SIM_MSS, tx + 2 * SIM_MSS, SIM_MSS);
    ix_loop();
    sim_peer_emit_at(&peer, 0, tx, SIM_MSS);
    peer.snd_nxt += sent;
    ix_loop();

    while (got < sizeof(tx)) {
        size_t unread = (sent - got + SIM_MSS - 1) / SIM_MSS;
        ssize_t ret;

        held = buffers_held(&before);
        if (held < (long) unread) {
            fprintf(stderr, "FAIL [lost_segment_%zu]: IX freed packet buffers not read yet: %zu unread, %ld held\n",
                    part, unread, held);
            /* The data is gone: reading on would read freed memory. */
            ix_close(fd);
            for (i = 0; i < 8; i++)
                ix_loop();
            sim_peer_fini(&peer);
            return 1;
        }
        ret = ix_read(fd, rx + got, part);
        if (ret <= 0) {
            fprintf(stderr, "FAIL [lost_segment_%zu]: ix_read returned %zd (errno=%d)\n", part, ret, errno);
            exit(1);
        }
        got += (size_t) ret;
        if (sent < sizeof(tx) && got >= SIM_MSS) {
            sim_peer_send(&peer, tx + sent, sizeof(tx) - sent);
            sent = sizeof(tx);
        }
        ix_loop();
    }
    ix_loop();
    held = buffers_held(&before);

    ix_close(fd);
    for (i = 0; i < 8; i++)
        ix_loop();
    sim_peer_fini(&peer);

    printf("case lost_segment_%-11zu: bytes=%zu right=%d leaked_pbufs=%ld\n", part, got,
           memcmp(tx, rx, sizeof(tx)) == 0, held);
    if (memcmp(tx, rx, sizeof(tx)) != 0) {
        fprintf(stderr, "FAIL [lost_segment_%zu]: wrong bytes\n", part);
        return 1;
    }
    if (held != 0) {
        fprintf(stderr, "FAIL [lost_segment_%zu]: %ld packet buffers held after every byte was read\n", part, held);
        return 1;
    }
    return 0;
}

static int run_all(void)
{
    int lfd, fails = 0;
    const size_t split_one[] = { 64, SIM_MSS - 64 };
    const size_t read_4k[] = { 4096 };
    const size_t read_2k[] = { 2048 };
    const size_t read_hdr_body[] = { 24, 4096 };

    sim_dp_init();
    sim_socket_init();

    lfd = make_listener(8080);

    fails += test_partial_pattern("split_1460_64+1396", lfd, 8080, 40001, SIM_MSS,
                                  split_one, 2);
    fails += test_partial_pattern("h2o_spdk_4096B_reads", lfd, 8080, 40002, 65536,
                                  read_4k, 1);
    fails += test_partial_pattern("memcached_2048B_reads", lfd, 8080, 40003, 65536,
                                  read_2k, 1);
    fails += test_partial_pattern("spdk_24B_hdr+4096B", lfd, 8080, 40004, 65536,
                                  read_hdr_body, 2);
    fails += test_small_requests(lfd, 8080, 40005);
    fails += test_full_window(lfd, 8080, 40006);
    fails += test_lost_segment(lfd, 8080, 40007, SIM_MSS);
    fails += test_lost_segment(lfd, 8080, 40008, 1000);

    ix_close(lfd);
    ix_loop();

    if (fails) {
        fprintf(stderr, "partial_recv: %d of 8 cases failed\n", fails);
        return 1;
    }
    printf("PASS: partial_recv (all 8 cases), window %zu\n", IX_WND);
    return 0;
}

int main(void)
{
    int status;

#ifdef NETSTACKBENCH_FIXED
    /* First with SPDK's buffers, then with the authors'. */
    if (fork() == 0) {
        CFG.tcp_buffer = 32 << 20;
        exit(run_all());
    }
    if (wait(&status) < 0 || status != 0)
        return 1;
#endif
    (void) status;
    return run_all();
}
