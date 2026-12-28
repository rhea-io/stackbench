/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: "the SPDK case". One connection with 4 open requests of 128 KiB,
 * reads and writes, against a client that offers its receive window as ours
 * (xylem over ntcp) does:
 *  - 65,536 bytes at first, always a multiple of 1,024, growing as it reads;
 *  - an ACK only to announce room when that at least doubles the window left
 *    (or adds a segment to less than 1,024), sent ONCE, never repeated;
 *  - nothing at all while its thread is away; then up to 64 segments at a time,
 *    one ACK for them, before or after a read of up to 65,536 bytes;
 *  - an answer to every byte it already has or can't take, so to a probe.
 * Many connections, each with a client thread that is away at other times, in
 * these networks: nothing lost; ACKs that overtake each other; 1 to 4 data
 * segments lost; the one ACK lost that reopens a window too small for a
 * segment, on every other connection one that acknowledges nothing new; the
 * client's own segments lost, one after the other, and sent again with the ACK
 * and window of that moment, also to a window that stays at 64 KiB. Every byte
 * is compared, also those sent twice, none may lie beyond the window offered,
 * and without a loss nothing may wait for a timer.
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
#include <ix/cfg.h>

#include "sim.h"

#define CONNECTIONS 80
#define MIXED       12                 /* requests, reads and writes by chance */
#define COMMANDS    90                 /* or so many commands without data, then READS reads */
#define READS       3
#define OPEN        4
#define COMMAND     72u                /* a request's header */
#define PDU         (24u + 128 * 1024) /* 128 KiB behind their header */
#define SMALL       24u                /* any other answer; a write has two */
#define STEP_US     100                /* a round trip */
#define SECOND      1000000ull

enum network { LOSSLESS, REORDERED, DATA_LOST, OPENING_LOST, REQUEST_LOST, REQUEST_LOST_64K, NETWORKS };
enum kind { READ, WRITE, PLAIN };

extern void ix_loop(void);

static unsigned char bytes[MIXED * PDU];
static unsigned rnd;

#define TCP_REACHED(seq, edge) ((int32_t) ((seq) - (edge)) >= 0)

static unsigned below(unsigned n)
{
    rnd = rnd * 1103515245u + 12345u;
    return (rnd >> 16) % n;
}

/* ntcp's receive window: @capacity and @growth limit it, and every segment
 * not read yet takes 1,448 bytes of it, a short one, too. peer->adv_edge is the
 * highest edge offered. */
struct client {
    struct sim_peer *peer;
    uint32_t capacity, growth, limit; /* the capacity grows up to limit */
    unsigned segs, segs_read; /* of peer->rx_segs: seen, read */
    size_t taken;             /* bytes read */
    uint64_t round_trip;      /* the shortest time to fill a window, or 0 */
    uint64_t timed_from, grown_at, due;
    uint32_t timed_edge, read_before, read_now;
    uint32_t old_ack, old_edge;
    int lose_opening, lost;
    uint64_t resend; /* when it sends its lost segment again, or 0 */
};

static uint32_t offer_room(const struct client *c)
{
    uint32_t held = (c->peer->rx_segs - c->segs_read) * 1448;
    uint32_t room = c->capacity > held ? c->capacity - held : 0;

    return room < c->growth ? room : c->growth;
}

/* The window left and, moved to where the next ACK puts it, the edge. */
static uint32_t offer(struct client *c)
{
    uint32_t left = c->peer->adv_edge - c->peer->rcv_nxt, next = offer_room(c) >> 10;

    if (next <= left >> 10)
        return left;
    c->peer->adv_edge = c->peer->rcv_nxt +
                        ((next << 10) - left >= SIM_MSS ? next << 10 : (left + 1023) & ~1023u);
    return left;
}

static void client_ack(struct client *c, enum network net)
{
    uint32_t left = offer(c), ack = c->peer->rcv_nxt, edge = c->peer->adv_edge;

    c->peer->ack_due = 0;
    c->due = 0;
    if (c->lose_opening && left < SIM_MSS && edge - ack >= SIM_MSS && (c->lose_opening == 1 || ack == c->old_ack)) {
        c->lose_opening = 0;
        c->lost = 1;
        return;
    }
    sim_peer_ack(c->peer);
    if (net == REORDERED && below(3) == 0) {
        /* The ACK before this one arrives after it. */
        c->peer->adv_edge = c->old_edge;
        sim_peer_ack_at(c->peer, c->old_ack);
        c->peer->adv_edge = edge;
    }
    c->old_ack = ack;
    c->old_edge = edge;
}

/* One recv() of xylem's, and the ACK that announces its room, if any. */
static void client_read(struct client *c, enum network net, int announce)
{
    struct sim_peer *p = c->peer;
    uint32_t left = p->adv_edge - p->rcv_nxt, most, room;
    size_t n = p->rx_len - c->taken, i;

    if (n > 65536)
        n = 65536;
    for (i = 0; i < n; i++)
        c->segs_read += p->rx_have[c->taken + i] == 2;
    c->taken += n;
    c->read_now += n;
    if (c->round_trip && sim_now() - c->grown_at >= c->round_trip) {
        uint64_t was = c->read_before, now = c->read_now, want;

        if (now > was) {
            want = 2 * now + (c->round_trip < 1000 ? 2 * now * c->round_trip / 1000 : 4 * now * (now - was) / was);
            if (want > c->limit)
                want = c->limit;
            if (want > c->capacity)
                c->capacity = want;
            c->read_before = now;
        }
        c->read_now = 0;
        c->grown_at = sim_now();
    }
    most = (c->capacity < c->growth ? c->capacity : c->growth) / 2;
    room = offer_room(c) & ~1023u;
    if (announce && n && left <= (most > 1023 ? most : 1023) && room >= left + (left < 1024 ? 1448 : left))
        client_ack(c, net);
}

/* What the client's thread does when it comes by. */
static void client_run(struct client *c, enum network net)
{
    struct sim_peer *p = c->peer;
    unsigned fresh = p->rx_segs - c->segs;

    for (; c->segs != p->rx_segs; c->segs++) {
        uint32_t held = (c->segs + 1 - c->segs_read) * 1448;

        if (c->capacity > held + c->growth)
            c->growth += c->capacity - held - c->growth < 2 * SIM_MSS ? c->capacity - held - c->growth : 2 * SIM_MSS;
    }
    if (TCP_REACHED(p->rcv_nxt, c->timed_edge)) {
        if (!c->round_trip || sim_now() - c->timed_from < c->round_trip)
            c->round_trip = sim_now() - c->timed_from;
        c->timed_from = sim_now();
        c->timed_edge = p->adv_edge;
    }
    if (p->lost_len && !c->resend)
        c->resend = sim_now() + (2 + below(20)) * STEP_US;
    if (c->resend && c->resend <= sim_now()) {
        /* Before it reads, with the ACK for what has arrived. */
        offer(c);
        sim_peer_resend(p);
        c->resend = 0;
        c->lost++;
        p->lose_next = 1 + below(40);
        p->ack_due = 0;
        c->due = 0;
    }
    if (below(2))
        client_read(c, net, 0);
    if (p->ack_due) {
        if (fresh == 1 && p->adv_edge - p->rcv_nxt >= SIM_MSS && !c->due) {
            /* One segment alone: within 40 ms. */
            p->ack_due = 0;
            c->due = sim_now() + 40000;
        } else {
            client_ack(c, net);
        }
    }
    if (c->due && c->due <= sim_now())
        client_ack(c, net);
    client_read(c, net, 1);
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

struct result {
    int stalled, wrong, beyond, waited, lost;
    uint32_t beyond_by;
    long stalled_window;
    uint64_t longest;
};

static void run(int lfd, unsigned seed, enum network net, struct result *res)
{
    struct sim_peer peer;
    struct client c = { .peer = &peer, .capacity = 65536, .growth = 65536, .limit = net == REQUEST_LOST_64K ? 65536 : 32 << 20,
                        .read_before = 14480 };
    static unsigned char request[COMMAND + PDU], in[65536];
    size_t asked[COMMANDS + READS], answer[COMMANDS + READS], want = 0, got = 0, answers = 0, sent = 0, whole = 0;
    int kind[COMMANDS + READS], requests = seed % 2 ? COMMANDS + READS : MIXED, fd = -1, i, opened = 0, served = 0, finished = 0, away = 0, retransmitted = 0;
    uint64_t moved, limit = res->stalled ? 30 * SECOND : 600 * SECOND;
    size_t before = 0;

    rnd = seed;
    sim_set_step_us(STEP_US);
    sim_peer_init(&peer, 20000 + seed);
    peer.wscale = 10;
    peer.wnd = 65535;
    peer.exact_edge = 1;
    peer.auto_ack = 0;
    peer.frames = 64;
    sim_peer_connect(&peer, 8080);
    for (i = 0; i < 16 && (fd < 0 || !peer.established); i++) {
        ix_loop();
        if (fd < 0)
            fd = ix_accept(lfd, NULL, NULL);
        if (peer.established && !peer.adv_edge)
            abort();
        /* The first field after the SYN: 64. */
        if (peer.established && peer.adv_edge - peer.rcv_nxt < 65536)
            peer.adv_edge = peer.rcv_nxt + 65536;
    }
    for (; i < 32 && fd < 0; i++) {
        ix_loop();
        fd = ix_accept(lfd, NULL, NULL);
    }
    assert(fd >= 0 && call_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    c.old_ack = peer.rcv_nxt;
    c.old_edge = c.timed_edge = peer.adv_edge;
    c.timed_from = c.grown_at = sim_now();
    for (i = 0; i < requests; i++) {
        kind[i] = seed % 2 ? (i < COMMANDS ? PLAIN : READ) : below(2) ? READ : WRITE;
        asked[i] = want += kind[i] == WRITE ? COMMAND + PDU : COMMAND;
        answer[i] = whole += kind[i] == READ ? PDU : kind[i] == WRITE ? 2 * SMALL : SMALL;
    }
    c.lose_opening = net == OPENING_LOST ? 1 + seed / 2 % 2 : 0;
    if (net == DATA_LOST) {
        peer.drop_data_skip = below(1 + whole / SIM_MSS);
        peer.drop_data_count = 1 + below(4);
    }
    if (net >= REQUEST_LOST)
        peer.lose_next = 1 + below(40);

    moved = sim_now();
    while (c.taken < whole) {
        /* SPDK: read what is there, answer what is complete. */
        ssize_t n;

        while ((n = ix_read(fd, in, sizeof(in))) > 0)
            got += n;
        while (served < requests && got >= asked[served])
            answers = answer[served++];
        if (served < requests && kind[served] == WRITE && got >= asked[served] - PDU)
            answers = answer[served] - SMALL;
        while (sent < answers && (n = ix_write(fd, bytes + sent, answers - sent)) > 0)
            sent += n;
        ix_loop();
        if (sim_pcb_nrtx(&peer) > 0)
            retransmitted = 1;

        peer.frames = 0;
        if (away > 0) {
            away--;
        } else {
            peer.frames = below(2) ? 64 : 1 + below(64);
            while (finished < requests && c.taken >= answer[finished])
                finished++;
            if (opened < requests && opened < finished + OPEN) {
                offer(&c);
                sim_peer_send(&peer, request, kind[opened] == WRITE ? COMMAND + PDU : COMMAND);
                opened++;
            }
            client_run(&c, net);
            if (below(8) == 0)
                away = 1 + below(30);
        }

        if (peer.rx_len + c.taken + got != before) {
            before = peer.rx_len + c.taken + got;
            moved = sim_now();
            sim_set_step_us(STEP_US);
        } else if (sim_now() - moved > limit) {
            if (!res->stalled++)
                res->stalled_window = sim_pcb_snd_wnd(&peer);
            break;
        } else if (sim_now() - moved > 60000) {
            sim_set_step_us(sim_now() - moved > 10 * SECOND ? 50000 : 1000);
        }
        if (sim_now() - moved > res->longest)
            res->longest = sim_now() - moved;
    }
    res->lost += c.lost + peer.dropped;
    res->wrong += peer.rx_wrong || memcmp(peer.rx, bytes, peer.rx_len) != 0;
    res->beyond += peer.beyond_window != 0;
    if (peer.beyond_by > res->beyond_by)
        res->beyond_by = peer.beyond_by;
    res->waited += retransmitted || peer.byte_probes || peer.probes;
    ix_close(fd);
    ix_loop();
    sim_peer_fini(&peer);
    ix_loop();
}

static int run_network(enum network net, const char *name)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(8080) };
    struct result res = { 0 };
    int lfd, timers;
    unsigned i;

    sim_dp_init();
    sim_socket_init();
    sa.sin_addr.s_addr = htonl(SIM_IX_IP);
    lfd = ix_socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0 && call_fcntl(lfd, F_SETFL, O_NONBLOCK) == 0);
    assert(ix_bind(lfd, (struct sockaddr *) &sa, sizeof(sa)) == 0 && ix_listen(lfd, 16) == 0);
    ix_loop();
    rnd = 1;
    for (i = 0; i < sizeof(bytes); i++)
        bytes[i] = below(256);
    for (i = 0; i < CONNECTIONS; i++)
        run(lfd, i + 1, net, &res);

    timers = net == LOSSLESS || net == REORDERED ? res.waited : 0;
    printf("case %-16s: %d connections, %d lost, %d stand still (first with a window of %ld), %d wrong, "
           "%d beyond the window by up to %u bytes, %d probed or sent again, longest wait %.1f ms\n",
           name, CONNECTIONS, res.lost, res.stalled, res.stalled_window, res.wrong, res.beyond, res.beyond_by, res.waited,
           res.longest / 1000.0);
    if (res.stalled)
        fprintf(stderr, "FAIL [%s]: %d of %d connections stand still for good\n", name, res.stalled, CONNECTIONS);
    if (res.wrong)
        fprintf(stderr, "FAIL [%s]: wrong bytes on %d connections\n", name, res.wrong);
    if (res.beyond)
        fprintf(stderr, "FAIL [%s]: bytes beyond the window on %d connections\n", name, res.beyond);
    if (timers)
        fprintf(stderr, "FAIL [%s]: %d connections waited for a timer without a loss\n", name, timers);
    if (net >= DATA_LOST && !res.lost)
        fprintf(stderr, "FAIL [%s]: nothing was lost\n", name);
    if (net >= OPENING_LOST && res.longest > 2 * SECOND && !res.stalled)
        fprintf(stderr, "FAIL [%s]: the first probe came after %.1f ms\n", name, res.longest / 1000.0);
    return res.stalled || res.wrong || res.beyond || timers || (net >= DATA_LOST && !res.lost) ||
           (net >= OPENING_LOST && res.longest > 2 * SECOND);
}

int main(void)
{
    static const char *const names[NETWORKS] = { "lossless", "reordered", "data_lost", "opening_lost", "request_lost",
                                                 "request_lost_64k" };
    int net, status, failed = 0;

#ifdef NETSTACKBENCH_FIXED
    CFG.tcp_buffer = 32 << 20;
#endif
    for (net = LOSSLESS; net < NETWORKS; net++) {
        fflush(stdout);
        if (fork() == 0)
            exit(run_network(net, names[net]));
        assert(wait(&status) > 0);
        failed += status != 0;
    }
    if (failed)
        fprintf(stderr, "FAIL: spdk_window (%d of %d networks)\n", failed, NETWORKS);
    else
        printf("PASS: spdk_window (all %d networks)\n", NETWORKS);
    return failed != 0;
}
