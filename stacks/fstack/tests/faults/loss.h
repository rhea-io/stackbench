/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* The library's own TCP and F-Stack's own poll loop answer simulated clients.
 * The card, its packet pool and the clock are simulated as well. The clients
 * compare every byte and refuse data beyond their window. */
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_timer.h>
#include <sys/socket.h>

#define must(x) ((x) ? (void)0 : (fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x), exit(2)))
#define POOL 16384
#define RING 1024
#define MSS 1448u

static uint64_t now = 1000000000, tick_period, dice = 88172645463325252; /* now: in ns, and cycles */
static uint64_t cycles(void) { return now; }
static uint64_t cycles_hz(void) { return 1000000000; }
static uint32_t draw(uint32_t n) { dice ^= dice << 13; dice ^= dice >> 7; dice ^= dice << 17; return (dice >> 32) % n; }
/* FreeBSD's secrets and first sequence numbers, the same in every run. */
int RAND_bytes(unsigned char *b, int n) { while (n-- > 0) *b++ = draw(256); return 1; }

/* As DPDK's periodic timer: due at most once a pass, moved on by its period. */
static struct rte_timer *tick;
static rte_timer_cb_t tick_job;
static int timer_reset(struct rte_timer *t, uint64_t n, enum rte_timer_type, unsigned, rte_timer_cb_t job, void *)
{
    tick = t; tick_period = n; tick_job = job; t->expire = now + n; return 0;
}
static void timer_manage(void) { if (tick->expire <= now) { tick->expire += tick_period; tick_job(tick, NULL); } }

static struct { struct rte_mbuf m; char room[2176]; } pool[POOL];
static struct rte_mbuf *unused[POOL], *ring[RING];
static unsigned nunused, head, tail;
static struct rte_mbuf *take(struct rte_mempool *)
{
    must(nunused);
    struct rte_mbuf *m = unused[--nunused];
    m->next = NULL; m->nb_segs = 1; m->data_off = 128; m->ol_flags = 0; m->vlan_tci = 0; m->tx_offload = 0;
    return m;
}
static int empty, spare; /* no buffer left for F-Stack, but for so many */
static struct rte_mbuf *allocate(struct rte_mempool *p) { return empty && spare-- <= 0 ? NULL : take(p); }
static void give(struct rte_mbuf *m) { must(nunused < POOL && !m->next); unused[nunused++] = m; }
static uint16_t receive(uint16_t, uint16_t, struct rte_mbuf **m, uint16_t n)
{
    uint16_t i = 0;
    while (i < n && head != tail) m[i++] = ring[head++ % RING];
    return i;
}
static uint16_t transmit(uint16_t, uint16_t, struct rte_mbuf **m, uint16_t n);
static unsigned nothing(void) { return 0; }

#define rte_rdtsc cycles
#define rte_get_tsc_hz cycles_hz
#define rte_get_timer_hz cycles_hz
#define rte_timer_subsystem_init nothing
#define rte_timer_reset timer_reset
#define rte_timer_manage timer_manage
#define rte_pktmbuf_alloc allocate
#define rte_pktmbuf_free give
#define rte_pktmbuf_free_seg give
#define rte_eth_rx_burst receive
#define rte_eth_tx_burst transmit
#define rte_ring_dequeue_burst(...) nothing()
#define rte_lcore_id nothing
#define rte_get_main_lcore nothing
#define rte_lcore_count() 1
#define rte_lcore_is_enabled(core) (!(core))
#define rte_eal_process_type() RTE_PROC_PRIMARY
#define ff_dpdk_init native_dpdk_init
#include "ff_dpdk_if.c"
#undef ff_dpdk_init

/* What the native function sets after the EAL, for one port with checksum offload. */
int ff_dpdk_init(int, char **)
{
    static struct rte_ring *none[1];
    struct ff_port_cfg *port = ff_global_cfg.dpdk.port_cfgs;
    pkt_tx_delay = ff_global_cfg.dpdk.pkt_tx_delay;
    nb_dev_ports = 1;
    port->mac[0] = 2;
    init_lcore_conf();
    dispatch_ring[0] = none;
    port->hw_features.rx_csum = port->hw_features.tx_csum_ip = port->hw_features.tx_csum_l4 = 1;
    return init_clock();
}
#ifndef SETTINGS
#define SETTINGS "" /* a test's own */
#endif
/* The launcher's settings for SPDK, as far as they touch TCP. */
static const char config[] = "[dpdk]\nlcore_mask=1\nchannel=4\npkt_tx_delay=100\nport_list=0\n[port0]\naddr=10.0.0.1\n"
    "netmask=255.255.255.0\nbroadcast=10.0.0.255\ngateway=10.0.0.2\n[freebsd.boot]\nhz=100\nkern.ncallout=262144\n"
    SETTINGS
    "[freebsd.sysctl]\nkern.ipc.maxsockbuf=67108864\nnet.inet.tcp.sendspace=16384\nnet.inet.tcp.recvspace=8192\n"
    "net.inet.tcp.sendbuf_max=33554432\nnet.inet.tcp.recvbuf_max=33554432\nnet.inet.tcp.cc.algorithm=cubic\n"
    "net.inet.tcp.sack.enable=1\nnet.inet.tcp.delayed_ack=1\nnet.inet.tcp.rfc1323=1\nnet.inet.tcp.blackhole=1\n"
#ifdef NETSTACKBENCH_FIXED
    "net.inet.tcp.persmin=230\n" /* FSTACK_PERSMIN of the launcher */
#endif
    ;

#define SPDK 16  /* connections with SPDK's requests, 4 open on each */
#define CONNS 29 /* the others are played by hand: reads, 1,024 bytes a segment, a window of 10 of them */
#define ITEMS 120u
struct range { uint32_t from, to; };
static struct conn {
    int fd, by_hand, dup, closed, reopened, fin, ended, reset;
    uint64_t in, out, items, taken, owed;         /* the server: bytes and requests */
    uint32_t iss, una, nxt, max, recover, window; /* the client's data, counted from 1 */
    uint32_t irs, rcv, edge, cap, held, recent;   /* the server's: next byte, window, unread, time stamp */
    struct range gap[4];                          /* what lies behind a gap, newest first */
    uint32_t top, asked, done, want, down;        /* top: the highest byte seen */
    uint64_t timer, at[64], again_at;             /* by hand: when data arrives, */
    int arrived, again;                           /* and how much of it came before */
} conns[CONNS];
static struct frame { struct frame *next; uint64_t at; int up, len; uint8_t b[1514]; } *first, **last = &first;
static int losing, listener, right, reopened;

/* A read has 72 bytes up and 131,120 down; a write 72 and 24, then 131,096 and 24. */
static uint32_t kind(int c, uint32_t k) { return c < SPDK ? ((k + 1) * 2654435761u ^ (c + 7) * 40503u) >> 13 & 3 : 0; }
static uint32_t up(int c, uint32_t k) { return kind(c, k) == 3 ? 131096 : 72; }
static uint32_t down(int c, uint32_t k) { return kind(c, k) < 2 ? 131120 : 24; }
static uint8_t byte(int c, uint32_t at) { return (at * 2654435761u >> 24) ^ (at >> 11) ^ c * 29; }
static uint32_t get(const void *p) { return ntohl(*(const unaligned_uint32_t *)p); }
static uint8_t *put(uint8_t *p, uint32_t v) { *(unaligned_uint32_t *)p = htonl(v); return p + 4; }
/* 10 us each way. While losing, 1 % is lost and 2 % comes up to 0.3 ms late. */
static void wire(int isup, const uint8_t *b, int len)
{
    if (losing && !draw(100)) return;
    struct frame *w = malloc(sizeof(*w));
    must(w && len <= (int)sizeof(w->b));
    *w = (struct frame){ .up = isup, .len = len, .at = now + 10000 + (losing && !draw(50) ? draw(300000) : 0) };
    memcpy(w->b, b, len);
    *last = w; last = &w->next;
}
/* One segment of the client's, with time stamp and up to three SACK blocks. */
static void say(int c, uint32_t seq, uint32_t len)
{
    struct conn *q = &conns[c];
    uint8_t b[1514] = {2, [6] = 2, [11] = 9, [12] = 8}, *o = b + 54;
    struct rte_ipv4_hdr *ip = (void *)(b + 14);
    struct rte_tcp_hdr *t = (void *)(b + 34);
    int syn = !seq, n = 0;
    if (syn) o = put(put(put(o, 0x02040000 + (c < SPDK ? 1460 : 1036)), 0x04020303), 0x0a010101); /* MSS, SACK, scale 10 */
    o = put(put(put(o, 0x0101080a), now / 1000000), q->recent);
    while (n < 3 && q->gap[n].to) n++;
    if (n) o = put(o, 0x01010502 + 8 * n);
    for (int i = 0; i < n; i++) o = put(put(o, q->irs + q->gap[i].from), q->irs + q->gap[i].to);
    len = RTE_MIN(len, (uint32_t)(b + sizeof(b) - o));
    for (uint32_t i = 0; i < len; i++) o[i] = byte(c, seq - 1 + i);
    /* The window has units of 1,024, and its edge moves back by less than one. */
    uint32_t field = RTE_MAX(q->cap - q->held, q->edge - q->rcv) >> 10;
    if (syn) field = RTE_MIN(q->cap, 65535u);
    else q->edge = RTE_MAX(q->edge, q->rcv + (field << 10));
    t->src_port = htons(10000 + c); t->dst_port = htons(4420); t->rx_win = htons(field);
    t->sent_seq = htonl(q->iss + seq); t->recv_ack = htonl(syn ? 0 : q->irs + q->rcv);
    t->data_off = (o - b - 34) << 2; t->tcp_flags = syn ? RTE_TCP_SYN_FLAG : RTE_TCP_ACK_FLAG | q->fin;
    ip->version_ihl = 0x45; ip->total_length = htons(o - b - 14 + len); ip->time_to_live = 64; ip->next_proto_id = 6;
    ip->src_addr = htonl(0x0a000002 + c % 8); ip->dst_addr = htonl(0x0a000001); ip->hdr_checksum = rte_ipv4_cksum(ip);
    q->nxt = RTE_MAX(q->nxt, seq + len); q->max = RTE_MAX(q->max, q->nxt);
    /* Once a connection, the ACK that opens a closed window again is lost. */
    if (losing && !len && q->closed && field && !q->reopened) q->reopened = 1, reopened++;
    else wire(1, b, o - b + len);
    q->closed = !field;
}
static uint16_t transmit(uint16_t, uint16_t, struct rte_mbuf **m, uint16_t n)
{
    for (uint16_t i = 0; i < n; give(m[i++])) {
        uint8_t *f = rte_pktmbuf_mtod(m[i], uint8_t *), reply[42];
        if (f[12] == 8 && !f[13]) wire(0, f, m[i]->pkt_len);
        if (f[12] != 8 || f[13] != 6 || f[21] != 1 || f[41] < 2) continue;
        memcpy(reply, f, 42); memcpy(reply, f + 6, 6); memcpy(reply + 32, f + 22, 10); /* who has a client's address? */
        memcpy(reply + 28, f + 38, 4); memcpy(reply + 6, "\2\0\0\0\0\11", 6); memcpy(reply + 22, reply + 6, 6);
        reply[21] = 2; wire(1, reply, 42);
    }
    return n;
}
static void client_input(const uint8_t *b)
{
    const struct rte_tcp_hdr *t = (const void *)(b + 34);
    int c = ntohs(t->dst_port) - 10000, off = 34 + (t->data_off >> 4) * 4, n = 1;
    struct conn *q = &conns[c];
    uint32_t len = ntohs(*(const uint16_t *)(b + 16)) + 14 - off, ack = get(&t->recv_ack) - q->iss;
    if (t->tcp_flags & RTE_TCP_RST_FLAG) { must(q->by_hand); q->reset = 1; return; }
    if (t->tcp_flags & RTE_TCP_SYN_FLAG) {
        must(b[59] == 3 && b[60] == 3 && b[61] == 11); /* scale 11: 32 MiB */
        q->irs = get(&t->sent_seq); q->recent = get(b + 66); q->rcv = q->una = q->nxt = 1; q->edge = 1 + q->cap;
        q->window = 65535; return say(c, 1, 0);
    }
    uint32_t seq = get(&t->sent_seq) - q->irs, stamp = get(b + 58);
    if ((int32_t)(stamp - q->recent) < 0) return; /* RFC 7323, 5.3 */
    if (seq <= q->rcv) q->recent = stamp;
    q->window = ntohs(t->rx_win) << 11;
    if (ack > q->una) { q->una = ack; q->nxt = RTE_MAX(q->nxt, ack); q->dup = 0; q->timer = now; }
    else if (!len && ack < q->max && ++q->dup == 3 && ack >= q->recover) q->recover = q->max, q->dup = -1;
    if (ack < q->recover && q->dup <= 0) { q->dup = 1; say(c, ack, RTE_MIN(MSS, q->max - ack)); }
    if (!len) return;
    for (uint32_t i = 0; i < len; i++) must(b[off + i] == byte(c, seq - 1 + i));
    if (q->by_hand && q->arrived < 64) { q->at[q->arrived++] = now; if (seq < q->top && !q->again++) q->again_at = now; }
    q->top = RTE_MAX(q->top, seq + len);
    if (seq + len > q->edge) { /* only a question about the window goes beyond it */
        must(len == 1);
        if (!q->by_hand) say(c, q->nxt, 0);
        return;
    }
    struct range r = {seq, seq + len}, keep[5] = {0};
    for (int i = 0; i < 4 && q->gap[i].to; i++) {
        if (q->gap[i].from > r.to || r.from > q->gap[i].to) { keep[n++] = q->gap[i]; continue; }
        r.from = RTE_MIN(r.from, q->gap[i].from); r.to = RTE_MAX(r.to, q->gap[i].to);
    }
    keep[0] = r;
    if (r.from <= q->rcv && r.to > q->rcv) { q->held += r.to - q->rcv; q->rcv = r.to; }
    memcpy(q->gap, keep + (r.from <= q->rcv), sizeof(q->gap));
    if (!q->by_hand) say(c, q->nxt, 0);
}
static void client_turn(int c)
{
    struct conn *q = &conns[c];
    while (q->done < q->asked && q->rcv > q->down + down(c, q->done)) { q->down += down(c, q->done++); right++; }
    while (q->asked < RTE_MIN(q->done + 4, ITEMS)) q->want += up(c, q->asked++);
    if (q->held && !draw(200)) { /* reads all or a part, and tells it once the window has doubled */
        uint32_t old = q->edge - q->rcv, n = draw(2) ? q->held : 1 + draw(q->held);
        q->held -= n; q->cap = RTE_MIN(q->cap + n, 1u << 20);
        if (q->cap - q->held >= old + RTE_MAX(old, MSS)) say(c, q->nxt, 0);
    }
    if (q->una < q->max && now > q->timer + 200000000) { q->nxt = q->una; q->recover = 0; q->timer = now; }
    for (int n = 0; n < 16 && q->nxt <= q->want && q->nxt - q->una < RTE_MIN(q->window, 40 * MSS); n++) {
        if (q->nxt == q->una) q->timer = now;
        say(c, q->nxt, RTE_MIN(MSS, q->want + 1 - q->nxt));
    }
}
/* One pass of the stack's loop, and an application that answers complete requests. */
static void server_turn(void)
{
    static uint8_t b[131120];
    struct sockaddr_in peer;
    socklen_t size = sizeof(peer);
    must(!ff_run_once());
    for (int fd; (fd = ff_accept(listener, (void *)&peer, &size)) >= 0;) conns[ntohs(peer.sin_port) - 10000].fd = fd;
    for (int c = 0; c < CONNS; c++) {
        struct conn *q = &conns[c];
        ssize_t n;
        if (!q->fd || q->ended == 2) continue;
        while ((n = ff_read(q->fd, b, sizeof(b))) > 0) for (ssize_t i = 0; i < n; i++) must(b[i] == byte(c, q->in++));
        if (!n || errno != EAGAIN) q->ended = n ? 2 : 1; /* by the client, or by the server */
        while (q->in >= q->taken + up(c, q->items)) { q->taken += up(c, q->items); q->owed += down(c, q->items++); }
        while (q->out < q->owed) {
            n = RTE_MIN(q->owed - q->out, sizeof(b));
            for (ssize_t i = 0; i < n; i++) b[i] = byte(c, q->out + i);
            if ((n = ff_write(q->fd, b, n)) <= 0) break;
            q->out += n;
        }
    }
}
static void pass(void)
{
    now += 10000;
    for (struct frame **p = &first, *w; (w = *p);) {
        if (w->at > now) { p = &w->next; continue; }
        if (!(*p = w->next)) last = p;
        if (!w->up) client_input(w->b);
        else if (tail - head < RING) {
            struct rte_mbuf *m = ring[tail++ % RING] = take(NULL);
            memcpy(rte_pktmbuf_mtod(m, void *), w->b, m->pkt_len = m->data_len = w->len);
        }
        free(w);
    }
    for (int c = 0; c < CONNS; c++) if (!conns[c].by_hand) client_turn(c);
    server_turn();
}
static void passes(int n) { while (n--) pass(); }

/* Start F-Stack, and let all clients connect at once, from eight addresses. */
static void start(void)
{
    char *argv[] = { "loss", "--conf=loss.ini", "--proc-id=0", "--proc-type=primary" };
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(4420) };
    int size = 32 << 20;
    FILE *f = fopen("loss.ini", "w");
    must(f && fputs(config, f) >= 0 && !fclose(f));
    for (; nunused < POOL; give(&pool[nunused].m)) pool[nunused].m.buf_addr = pool[nunused].room;
    must(!ff_init_single(4, argv));
    must((listener = ff_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)) >= 0);
    for (int o = SO_SNDBUF; o <= SO_RCVBUF; o++) must(!ff_setsockopt(listener, SOL_SOCKET, o, &size, sizeof(size)));
    must(!ff_bind(listener, (void *)&a, sizeof(a)) && !ff_listen(listener, 512));
    for (int c = 0; c < CONNS; c++) {
        conns[c] = (struct conn){ .by_hand = 1, .iss = draw(~0u), .cap = c < SPDK ? 65535 : 10240 };
        say(c, 0, 0);
    }
    passes(500);
}
