#if defined(USE_IIP)
#define _GNU_SOURCE
#include "iip.h"
#include "socket_mux.h"
#ifdef MUX_LATENCY_TRACE
#include "mux_trace.h"
#endif
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define __iip_memcpy memcpy
#define __iip_memset memset
#define __iip_memcmp memcmp
#define __iip_memmove memmove
#define __iip_assert assert
#define IIP_OPS_DEBUG_PRINTF(...) ((void)0)
/* The MSS native iip advertises, clamps the peer's to and counts its receive
 * window in: iip's own 1460 until iip-dpdk's -m MTU sets it to MTU - 40. */
static unsigned iip_tcp_mss = 1460U;
#define IIP_CONF_TCP_OPT_MSS iip_tcp_mss
#define IIP_DPDK_TCP_MSS iip_tcp_mss
/* Free PBs a newly arriving out-of-order segment may not take: what TX
 * admission keeps (ooo_pb_reserve, below). */
static uint32_t ooo_pb_reserve(void);
#define IIP_CONF_TCP_OOO_PB_RESERVE ooo_pb_reserve()
/* A peer's FIN does not end our side while the connection's send buffer holds
 * data the application was told is taken. */
struct iip_tcp_conn;
static bool tx_unsent(const struct iip_tcp_conn *conn);
#define IIP_CONF_TCP_HOLD_FIN(conn) tx_unsent(conn)
/* Native iip is an include-based engine, not a socket library. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#ifdef SOCKET_IIP_SELFTEST
#define iip_ops_l2_flush selftest_flush
#endif
#include <iip/main.c>
#ifdef SOCKET_IIP_SELFTEST
#undef iip_ops_l2_flush
#endif
static void *__app_init(int argc, char *const *argv);
static void *__app_thread_init(void *workspace, uint16_t core, void *opaque);
static void __app_loop(void *, uint8_t [], uint32_t, uint32_t *, void *);
static uint8_t __app_should_stop(void *opaque);
static void __app_exit(void *opaque);
/* Unread RX payload pins at most this many mbufs per owner (a clone and its
 * RX buffer per segment); past it payload is copied. The DPDK glue adds it to
 * the pool, so a reader that falls behind cannot starve native TX clones. */
#define RX_HOLD_MBUFS 1024
#define IIP_DPDK_APP_MBUFS RX_HOLD_MBUFS
#include <iip-dpdk/main.c>
#pragma GCC diagnostic pop
/* The engine above keeps iip.pc's assertions (its -UNDEBUG); the adapter's own
 * code below follows the build type's NDEBUG, as every other adapter does. */
#ifdef IIP_ADAPTER_NDEBUG
#define NDEBUG
#include <assert.h>
#endif
#ifdef SOCKET_IIP_SELFTEST
static uint64_t selftest_poll(struct iip_dpdk_engine *engine, uint32_t *next_us);
#define iip_dpdk_poll(engine, next_us) selftest_poll(engine, next_us)
static uint64_t selftest_clock(void);
#define rte_rdtsc() selftest_clock()
#endif

#define HANDLE_COUNT 32768
/* Emergency slots keep rejected handshakes owned until native close completes. */
#define SLOT_COUNT (HANDLE_COUNT + NUM_NETSTACK_TCP_CONN)
/* Room for pipelined small writes while their buffers await native ACKs.
 * The shared PB/mbuf reserve below still bounds aggregate admission. */
#define TX_LIMIT 256
/* Each admitted TX PB can need a recovery PB: native SACK recovery clones
 * every unSACKed sent PB in one run, and an empty PB pool is an assert.
 * Admission keeps that many free PBs for the TX PBs held, plus three urgent
 * control PBs per connection (capped at 512 so TIME_WAIT capacity above 512
 * cannot push the reserve past NUM_NETSTACK_PB) and one RX burst. Other held
 * PBs (out-of-order RX, retransmit clones) need no recovery PB of their own,
 * and native RX drops an arriving out-of-order segment rather than take one
 * of the reserve's PBs, or of the TX_SHAREs' below (ooo_pb_reserve). */
#define TX_CONTROL_CONNS (NUM_NETSTACK_TCP_CONN < 512 ? NUM_NETSTACK_TCP_CONN : 512)
#define TX_CONTROL_PBS (3 * TX_CONTROL_CONNS + ETH_RX_BATCH)
/* The frames one sync moves from the NIC's RX ring into connections before
 * the caller runs, as Linux's net_rx_action polls NAPI until netdev_budget
 * (300) is spent: polls of one ETH_RX_BATCH burst per port, again while the
 * last received a whole burst, so the last may pass it (ten polls, 320
 * frames on one port). A backlog so moves into the connections' receive
 * queues, which TCP's window bounds, instead of overflowing the ring while
 * the caller runs or waits for TX capacity. Ring and burst sizes stay
 * iip-dpdk's own. */
#define SYNC_RX_BUDGET 300
/* A recv or send syncs first once this long passed since the last sync's
 * start: a caller that runs long on what one sync handed out (mtd on many
 * pipelined requests a segment, ~1 us each, one reply flushed per request)
 * would otherwise leave the RX ring unpolled for milliseconds. The ring
 * (iip-dpdk's NUM_RX_DESC, 1024 descriptors) fills in 1024/f_rx: 1.02 ms at
 * 1M frames/s, one frame per request at mtd's whole rate. 200 us is a fifth
 * of that, and holds the ring for any f_rx under 1024/200 us = 5.1M
 * frames/s. One gated sync per 200 us alone takes in up to SYNC_RX_BUDGET
 * frames, 1.5M/s. */
#define SYNC_GAP_NS 200000
/* IIP_SOCKET_BUFFERS, in bytes, is what a connection holds in each direction;
 * SPDK's launcher alone sets it. Unset (0), a send takes what fits iip's own
 * limits above and no more. Set, those limits stay, a send that fits them goes
 * the same way, and the rest is copied into the connection's tx_buffer, which
 * mux_sync() hands to iip in order as ACKs free PBs: a socket with data there
 * stays on the blocked list. */
static size_t socket_buffers;
/* With it, admission keeps TX_SHARE PBs for each of TX_SHARES connections,
 * open yet or not, and for each open one beyond them, so that peers which stop
 * reading cannot hold every PB: 16 segments a round trip are left to any
 * other. They are 1,024 of the 3,312 admission has to give. */
#define TX_SHARE 16
#define TX_SHARES 64
/* A malloc chunk of 64 KiB. Blocks follow the data; an owner keeps up to
 * TX_SPARE_BLOCKS of them (4 MiB) for the next backlog. */
#define TX_BLOCK_DATA (65536 - 2 * sizeof(size_t) - sizeof(void *))
#ifndef TX_SPARE_BLOCKS
#define TX_SPARE_BLOCKS 64
#endif
/* The PBs one sync hands to iip from all send buffers together. RX is not
 * polled meanwhile: 16 full connections took 2,430 PBs in one sync, over 1 ms,
 * and the ring lasts 0.5 ms at 25 Gb/s. 128 take 0.06 ms, and iip's next run
 * has as few to send. The rest waits for the next sync, which starts behind
 * the connection that took the last PB: one may hold TX_LIMIT, two budgets,
 * and would else keep every turn. No wait here sleeps: each one syncs until
 * it returns. */
#define SYNC_TX_BUDGET 128
struct tx_block {
    struct tx_block *next;
    char data[TX_BLOCK_DATA];
};
struct tx_buffer {
    struct tx_block *head, *tail;
    uint32_t start, end; /* of the data: offsets in head and in tail */
    size_t used;         /* bytes in the blocks */
    size_t native;       /* bytes in the PBs of tx_pending */
    size_t limit;        /* SO_SNDBUF: what both may come to */
};
enum slot_kind { FREE, SOCKET, LISTENER, CONNECTION, EPOLL, CLOSING };
struct rx_packet {
    struct rx_packet *next;
    struct rte_mbuf *mbuf; /* NULL: the payload was copied into data */
    uint32_t offset, length;
    char data[];
};
struct slot {
    enum slot_kind kind;
    int next_free, flags, error;
    struct iip_tcp_conn *conn;
    void *io;
    struct sockaddr_in local, peer;
    struct rx_packet *rx_head, *rx_tail;
    unsigned tx_pending;
    bool eof, shut;
    struct linger linger;
    int accept_head, accept_tail, accept_next, backlog, pending;
    int ep, ready_prev, ready_next;
    bool queued;
    struct epoll_event interest;
    int blocked_prev, blocked_next; /* a ring, from the owner's blocked_head */
    bool blocked;
    bool has_tx_buffer, tx_full; /* a connection with a tx_buffer; no room there */
};
struct owner {
    struct iip_dpdk_engine engine;
    struct slot slots[SLOT_COUNT];
    /* Direct owner-local port lookup, not a process-global descriptor map. */
    uint16_t bound_ports[UINT16_MAX + 1U];
    int free_head, reserve_head, blocked_head;
    unsigned rx_held; /* mbufs pinned by unread RX clones, <= RX_HOLD_MBUFS */
    unsigned tx_pbs; /* native PBs held by admitted, unACKed sends */
    unsigned tx_open;     /* connections with a send buffer */
    unsigned tx_reserved; /* of their shares, the PBs not taken: all, without send buffers */
    struct tx_buffer *tx_buffers; /* by slot; NULL without IIP_SOCKET_BUFFERS */
    struct tx_block *tx_spare;
    unsigned tx_spares;
    bool stopping;
    uint64_t sync_quiet_until; /* last TSC tick before the SYNC_GAP_NS gate is due */
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *trace;
    bool trace_suppress;
#endif
};
static struct owner *owners[RTE_MAX_LCORE];
static _Thread_local struct owner *current;
static bool initialized;
static uint64_t sync_gap; /* SYNC_GAP_NS in TSC cycles, set by mux_init */
static int fail(int error) { errno = error; return -1; }
static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}
static void iip_ops_util_now_ns(uint32_t t[3], void *opaque)
{
    struct timespec ts;
    (void)opaque;
    /* Never in an assert: IIP_ADAPTER_NDEBUG compiles those out, and without a
     * clock iip's timers (RTO, TIME_WAIT) never expire. */
    if (clock_gettime(CLOCK_REALTIME, &ts)) { perror("iip: clock_gettime"); abort(); }
    t[0] = (uint64_t)ts.tv_sec >> 32;
    t[1] = ts.tv_sec;
    t[2] = ts.tv_nsec;
}
static struct slot *lookup(int fd)
{
    if (!current) { fail(EPERM); return NULL; }
    if (fd < 0 || fd >= HANDLE_COUNT || current->slots[fd].kind == FREE ||
        current->slots[fd].kind == CLOSING) { fail(EBADF); return NULL; }
    return &current->slots[fd];
}
static int number(struct slot *s) { return s - current->slots; }
/* What TX keeps, and what the shares not taken yet need, of TX_SHARES at most:
 * else peers that never send what is missing could fill the pool to where
 * admission ends, and no other connection could send any more. */
static uint32_t ooo_pb_reserve(void)
{
    unsigned left = current->tx_reserved < TX_SHARE * TX_SHARES ? current->tx_reserved : TX_SHARE * TX_SHARES;
    return current->tx_pbs + 2 * left + TX_CONTROL_PBS;
}
static int allocate(enum slot_kind kind)
{
    int *head = &current->free_head;
    if (*head < 0 && kind == CONNECTION) head = &current->reserve_head;
    int fd = *head;
    if (fd < 0) return fail(EMFILE);
    struct slot *s = &current->slots[fd];
    *head = s->next_free;
    memset(s, 0, sizeof(*s));
    s->kind = kind;
    s->ep = s->ready_prev = s->ready_next = -1;
    s->accept_head = s->accept_tail = s->accept_next = -1;
    s->blocked_prev = s->blocked_next = -1;
    if (current->tx_buffers) current->tx_buffers[fd].limit = socket_buffers;
    return fd;
}
static void unready(struct slot *s)
{
    if (!s->queued) return;
    struct slot *ep = &current->slots[s->ep];
    if (s->ready_prev >= 0) current->slots[s->ready_prev].ready_next = s->ready_next;
    else ep->ready_next = s->ready_next;
    if (s->ready_next >= 0) current->slots[s->ready_next].ready_prev = s->ready_prev;
    else ep->ready_prev = s->ready_prev;
    s->queued = false;
    s->ready_prev = s->ready_next = -1;
}
static void unblock(struct slot *s)
{
    if (!s->blocked) return;
    current->slots[s->blocked_prev].blocked_next = s->blocked_next;
    current->slots[s->blocked_next].blocked_prev = s->blocked_prev;
    if (current->blocked_head == number(s))
        current->blocked_head = s->blocked_next == number(s) ? -1 : s->blocked_next;
    s->blocked = false;
    s->blocked_prev = s->blocked_next = -1;
}
static void block_tx(struct slot *s)
{
    if (s->blocked) return;
    int fd = number(s), head = current->blocked_head;
    s->blocked = true;
    if (head < 0) current->blocked_head = head = s->blocked_prev = fd;
    else s->blocked_prev = current->slots[head].blocked_prev;
    s->blocked_next = head;
    current->slots[s->blocked_prev].blocked_next = current->slots[head].blocked_prev = fd;
}
/* Whether more than n mbufs are free: rte_mempool_avail_count(pool) > n. That
 * adds the cache of each of RTE_MAX_LCORE lcores, a cache line apiece, to the
 * common ring's count. None is negative, so where a part of the sum is above n
 * the whole of the same reads is too, also while other lcores use the pool:
 * first our own cache, which this thread alone changes, then the ring with it.
 * Only near the limit is all of it read. DPDK's shared library does not export
 * rte_mempool_ops_get_count(), so the ring's count goes through the ops table. */
static bool mbufs_above(struct rte_mempool *pool, unsigned n)
{
    const struct rte_mempool_cache *own = rte_mempool_default_cache(pool, rte_lcore_id());
    unsigned part = own ? own->len : 0;
    return part > n || part + rte_mempool_get_ops(pool->ops_index)->get_count(pool) > n ||
        rte_mempool_avail_count(pool) > n;
}
static bool capacity(struct slot *s)
{
    struct workspace *w = current->engine.workspace;
    struct io_opaque *io = s->io;
    return io && w->pool.p_cnt > 64 &&
        mbufs_above(pktmbuf_pool[io->socketid], 64);
}
/* Admission of a PB once `sent` more one-segment PBs are sent: native send
 * takes one pool PB and one header mbuf for each, and each adds one to tx_pbs. */
static bool tx_capacity_after(struct slot *s, unsigned sent)
{
    struct workspace *w = current->engine.workspace;
    struct io_opaque *io = s->io;
    /* After this PB: free >= (tx_pbs + 1) recovery PBs + control PBs. */
    return io && w->pool.p_cnt > current->tx_pbs + 2 * sent + 1 + TX_CONTROL_PBS &&
        mbufs_above(pktmbuf_pool[io->socketid], 64 + sent);
}
static bool tx_capacity(struct slot *s) { return tx_capacity_after(s, 0); }
/* A PB fills one native segment of the connection: its MSS, the smaller of
 * both sides' (536 when the peer sent none or less), less the timestamp
 * option, as __iip_tcp_push cuts data (it sends SACK blocks on pure ACKs
 * alone). One PB per segment, never a split one. */
static size_t tx_chunk(const struct iip_tcp_conn *conn)
{
    return (conn->mss < 536 ? 536 : conn->mss) -
        __iip_round_up(IIP_CONF_TCP_TIMESTAMP_ENABLE ? 10 : 0, 4);
}
/* The bytes of payload a full segment to us carries, all with timestamps, and
 * the segments a connection's window counts: iip's own number, or as many more
 * as hold IIP_SOCKET_BUFFERS (iip counts a segment as a whole MSS, so that its
 * own falls 0.8% short of 32 MiB at MTU 1500). */
static unsigned rx_chunk(void)
{
    return iip_tcp_mss - __iip_round_up(IIP_CONF_TCP_TIMESTAMP_ENABLE ? 10 : 0, 4);
}
static unsigned rx_segments(void)
{
    unsigned own = IIP_CONF_TCP_RX_BUF_CNT, needed = (socket_buffers + rx_chunk() - 1) / rx_chunk();
    return needed > own ? needed : own;
}
static void use_io(struct slot *s) { current->engine.opaque[0] = s->io; }
static struct tx_buffer *tx_buffer(const struct slot *s) { return &current->tx_buffers[s - current->slots]; }
static bool tx_buffered(const struct slot *s) { return s->has_tx_buffer && tx_buffer(s)->used; }
static bool tx_unsent(const struct iip_tcp_conn *conn)
{
    /* No slot before the accepted callback. */
    return conn->opaque && conn->opaque != conn && tx_buffered(conn->opaque);
}
/* What a send may take now: SO_SNDBUF less what was taken and is not ACKed. */
static size_t tx_room(const struct slot *s)
{
    const struct tx_buffer *b = tx_buffer(s);
    size_t held = b->used + b->native;
    return held < b->limit ? b->limit - held : 0;
}
/* Whether iip would send n more bytes of the connection at once: its own tests
 * of the congestion and the peer's window, for a PB behind all it was given.
 * What waits for either stays in the send buffer, tried again at every sync,
 * because data iip holds unsent spoils its pure ACKs: they carry the sequence
 * number behind it, and a peer drops a segment beyond its window with the ACK
 * in it; they also queue behind it. A peer with two gaps in what it sent then
 * resends the first one forever, and iip takes no ACK from beyond a gap. The
 * window's edge itself is outside, too (RFC 9293 3.10.7.4). With nothing in
 * iip one PB always goes: iip's timer probes a closed window with it. */
static bool tx_sendable(const struct slot *s, size_t n)
{
    const struct iip_tcp_conn *conn = s->conn;
    uint32_t end = ntohl(conn->seq_be) - conn->acked_seq + (uint32_t)n;
    return !s->tx_pending ||
        (end <= conn->cc.win * (uint32_t)n && end < (uint32_t)conn->peer_win << conn->ws);
}
/* Admission of one more PB from a connection with a send buffer. Within
 * TX_SHARE it needs what any PB does. Above, it also holds fewer than are left
 * once every share is kept, so that full connections divide the rest as ACKs
 * return PBs, whoever came first: up to 8 have TX_LIMIT each, 16 have 149. */
static bool tx_admitted(struct slot *s)
{
    struct workspace *w = current->engine.workspace;
    if (s->tx_pending >= TX_LIMIT || !tx_capacity(s)) return false;
    /* Each PB takes itself and its recovery PB. */
    unsigned left = (w->pool.p_cnt - current->tx_pbs - TX_CONTROL_PBS) / 2;
    return s->tx_pending < TX_SHARE || s->tx_pending + current->tx_reserved < left;
}
static void iov_read(const struct iovec **iov, size_t *offset, char *to, size_t n)
{
    while (n) {
        while (*offset == (*iov)->iov_len) { ++*iov; *offset = 0; }
        size_t k = (*iov)->iov_len - *offset < n ? (*iov)->iov_len - *offset : n;
        memcpy(to, (const char *)(*iov)->iov_base + *offset, k);
        to += k;
        *offset += k;
        n -= k;
    }
}
static void tx_put(struct tx_buffer *b, const struct iovec *iov, size_t offset, size_t n)
{
    b->used += n;
    while (n) {
        if (!b->tail || b->end == TX_BLOCK_DATA) {
            struct tx_block *block = current->tx_spare;
            if (block) {
                current->tx_spare = block->next;
                current->tx_spares--;
            } else if (!(block = malloc(sizeof(*block)))) {
                fprintf(stderr, "iip: no memory for a connection's send buffer: %zu of %zu bytes in use\n",
                        b->used - n, b->limit);
                abort();
            }
            block->next = NULL;
            if (b->tail) b->tail->next = block;
            else b->head = block;
            b->tail = block;
            b->end = 0;
        }
        size_t k = TX_BLOCK_DATA - b->end < n ? TX_BLOCK_DATA - b->end : n;
        iov_read(&iov, &offset, b->tail->data + b->end, k);
        b->end += k;
        n -= k;
    }
}
static void tx_drop_head(struct tx_buffer *b)
{
    struct tx_block *block = b->head;
    b->head = block->next;
    b->start = 0;
    if (!b->head) b->tail = NULL;
    if (current->tx_spares + 1 <= TX_SPARE_BLOCKS) {
        block->next = current->tx_spare;
        current->tx_spare = block;
        current->tx_spares++;
    } else free(block);
}
static void tx_take(struct tx_buffer *b, char *to, size_t n)
{
    b->used -= n;
    while (n) {
        size_t left = (b->head == b->tail ? b->end : TX_BLOCK_DATA) - b->start;
        size_t k = left < n ? left : n;
        memcpy(to, b->head->data + b->start, k);
        to += k;
        b->start += k;
        n -= k;
        if (k == left) tx_drop_head(b);
    }
}
static void tx_discard(struct tx_buffer *b)
{
    while (b->head) tx_drop_head(b);
    b->used = b->native = 0;
}
static void tx_send(struct slot *s, struct rte_mbuf *m, size_t n, bool last)
{
    iip_ops_pkt_set_len(m, n, current->engine.opaque);
    iip_tcp_send(current->engine.workspace, s->conn, m, last ? 0x08 /* PSH */ : 0, current->engine.opaque);
    tx_buffer(s)->native += n;
    if (s->tx_pending < TX_SHARE) current->tx_reserved--;
    s->tx_pending++;
    current->tx_pbs++;
}
/* Hands iip what it can send, as far as admission and the sync's budget let it
 * take of the blocked socket's buffer, in full segments, PSH on the one that
 * empties it. Whether nothing is left. */
static bool tx_drain(struct slot *s, unsigned *budget)
{
    struct tx_buffer *b = tx_buffer(s);
    struct rte_mbuf *m;
    if (!b->used) return true;
    use_io(s);
    for (size_t chunk = tx_chunk(s->conn), n; *budget && (n = b->used < chunk ? b->used : chunk) &&
         tx_sendable(s, n) && tx_admitted(s) && (m = iip_ops_pkt_alloc(current->engine.opaque));) {
        tx_take(b, rte_pktmbuf_mtod(m, char *), n);
        tx_send(s, m, n, !b->used);
        if (!--*budget) current->blocked_head = s->blocked_next; /* the next sync's first */
    }
    return !b->used;
}
/* The ACK callback's part for a tx_buffer, out of the others' way. */
static void __attribute__((noinline)) tx_acked(struct slot *s, size_t n)
{
    struct tx_buffer *b = tx_buffer(s);
    assert(b->native >= n);
    b->native -= n;
    if (s->tx_pending < TX_SHARE) current->tx_reserved++;
    s->tx_full = !tx_room(s);
}
static uint32_t readiness(struct slot *s)
{
    uint32_t r = s->error ? EPOLLERR : 0;
    if (s->kind == LISTENER) return r | (s->accept_head >= 0 ? EPOLLIN : 0);
    if (s->kind != CONNECTION) return r;
    if (s->rx_head || s->eof || s->shut) r |= EPOLLIN;
    if (s->eof || s->shut) r |= EPOLLRDHUP | EPOLLHUP;
    if (!s->shut && s->conn && s->conn->state == __IIP_TCP_STATE_ESTABLISHED &&
        (unlikely(s->has_tx_buffer) ? !s->tx_full : s->tx_pending < TX_LIMIT && !s->blocked)) r |= EPOLLOUT;
    return r;
}
static void ready(struct slot *s)
{
    if (s->ep < 0) return;
    if (!(readiness(s) & (s->interest.events | EPOLLERR | EPOLLHUP))) {
        unready(s);
        return;
    }
    if (s->queued) return;
    struct slot *ep = &current->slots[s->ep];
    s->ready_prev = ep->ready_prev;
    s->ready_next = -1;
    if (ep->ready_prev >= 0) current->slots[ep->ready_prev].ready_next = number(s);
    else ep->ready_next = number(s);
    ep->ready_prev = number(s);
    s->queued = true;
}
static void release(struct slot *s)
{
    assert(!s->conn && !s->rx_head && !s->tx_pending && !tx_buffered(s));
    unready(s);
    unblock(s);
    s->kind = FREE;
    int *head = number(s) < HANDLE_COUNT ? &current->free_head : &current->reserve_head;
    s->next_free = *head;
    *head = number(s);
}
static unsigned rx_pinned(const struct rx_packet *p) { return p->mbuf ? 2u * p->mbuf->nb_segs : 0; }
static void rx_free(struct rx_packet *p)
{
    if (p->mbuf) {
        assert(current->rx_held >= rx_pinned(p));
        current->rx_held -= rx_pinned(p);
        rte_pktmbuf_free(p->mbuf);
    }
    free(p);
}
static const void *rx_read(const struct rx_packet *p, size_t n, void *buf)
{
    return p->mbuf ? rte_pktmbuf_read(p->mbuf, p->offset, n, buf) : p->data + p->offset;
}
static void discard_rx(struct slot *s)
{
    while (s->rx_head) {
        struct rx_packet *p = s->rx_head;
        s->rx_head = p->next;
        if (s->conn) iip_tcp_rxbuf_consumed(current->engine.workspace, s->conn, 1, current->engine.opaque);
        rx_free(p);
    }
    s->rx_tail = NULL;
}
static void close_native(struct slot *s)
{
    /* This helper also runs in native callbacks: abort only after poll returns. */
    if (s->conn && s->kind == CLOSING && s->linger.l_onoff) {
        block_tx(s);
        return;
    }
    if (tx_buffered(s)) { block_tx(s); return; } /* mux_sync() sends it, then comes back for the FIN */
    if (s->conn && (s->conn->state == __IIP_TCP_STATE_ESTABLISHED || s->conn->state == __IIP_TCP_STATE_CLOSE_WAIT)) {
        if (!capacity(s)) { block_tx(s); return; }
        use_io(s);
        iip_tcp_close(current->engine.workspace, s->conn, current->engine.opaque);
    }
    unblock(s);
}
static struct slot *listener_for(void *m, void *opaque)
{
    void *data = iip_ops_pkt_get_data(m, opaque);
    unsigned n = current->bound_ports[PB_TCP(data)->dst_be];
    if (!n || current->stopping) return NULL;
    struct slot *s = &current->slots[n - 1];
    if (s->kind != LISTENER || (s->local.sin_addr.s_addr &&
        s->local.sin_addr.s_addr != PB_IP4(data)->dst_be)) return NULL;
    return s;
}
static uint8_t iip_ops_tcp_accept(void *mem, void *m, void *opaque)
{
    struct workspace *w = mem;
    struct slot *s = listener_for(m, opaque);
    return s && s->pending < s->backlog && current->free_head >= 0 &&
        w->pool.conn[0] && w->pool.p_cnt > 64;
}
static void *iip_ops_tcp_accepted(void *mem, void *handle, void *m, void *opaque)
{
    (void)mem;
    struct slot *listener = listener_for(m, opaque);
    int fd = allocate(CONNECTION);
    /* At most NUM_NETSTACK_TCP_CONN native connections can own reserve slots. */
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = handle;
    if (listener) s->linger = listener->linger;
    if (current->tx_buffers) {
        if (listener) tx_buffer(s)->limit = tx_buffer(listener)->limit;
        s->has_tx_buffer = true;
        if (++current->tx_open > TX_SHARES) current->tx_reserved += TX_SHARE;
        s->conn->rx_buf_cnt.limit = rx_segments();
    }
    s->io = ((void **)opaque)[0];
    s->local = (struct sockaddr_in){ .sin_family = AF_INET,
        .sin_addr.s_addr = s->conn->local_ip4_be, .sin_port = s->conn->local_port_be };
    s->peer = (struct sockaddr_in){ .sin_family = AF_INET,
        .sin_addr.s_addr = s->conn->peer_ip4_be, .sin_port = s->conn->peer_port_be };
    if (fd >= HANDLE_COUNT || !listener || listener->pending >= listener->backlog) {
        s->kind = CLOSING;
        close_native(s);
    } else {
        if (listener->accept_tail >= 0) current->slots[listener->accept_tail].accept_next = fd;
        else listener->accept_head = fd;
        listener->accept_tail = fd;
        listener->pending++;
        ready(listener);
    }
    return s;
}
static void *iip_ops_tcp_connected(void *mem, void *handle, void *m, void *opaque)
{ (void)mem; (void)handle; (void)m; (void)opaque; return NULL; }
static void iip_ops_tcp_payload(void *mem, void *handle, void *m, void *tcp_opaque,
                               uint16_t head, uint16_t tail, void *opaque)
{
    struct slot *s = tcp_opaque;
    if (!s || tcp_opaque == handle || s->kind == CLOSING || s->shut || s->error) {
        iip_tcp_rxbuf_consumed(mem, handle, 1, opaque);
        return;
    }
    uint8_t *data = iip_ops_pkt_get_data(m, opaque);
    uint32_t length = PB_TCP_PAYLOAD_LEN(data) - head - tail;
    if (!length) { iip_tcp_rxbuf_consumed(mem, handle, 1, opaque); return; }
    uint32_t offset = (uint8_t *)PB_TCP_PAYLOAD(data) - data + head;
    bool zero_copy = current->rx_held + 2u * ((struct rte_mbuf *)m)->nb_segs <= RX_HOLD_MBUFS;
    struct rx_packet *p = malloc(sizeof(*p) + (zero_copy ? 0 : length));
    struct rte_mbuf *clone = p && zero_copy ? iip_ops_pkt_clone(m, opaque) : NULL;
    const void *copied = p && !zero_copy ? rte_pktmbuf_read(m, offset, length, p->data) : NULL;
    if (!clone && !copied) {
        s->error = p && !zero_copy ? EIO : ENOBUFS;
        free(p);
        s->shut = true; /* Terminal intent survives clear-on-read SO_ERROR. */
        iip_tcp_rxbuf_consumed(mem, handle, 1, opaque);
        close_native(s);
    } else {
        if (copied && copied != p->data) memcpy(p->data, copied, length);
        *p = (struct rx_packet){ .mbuf = clone, .offset = clone ? offset : 0, .length = length };
        current->rx_held += rx_pinned(p);
        if (s->rx_tail) s->rx_tail->next = p;
        else s->rx_head = p;
        s->rx_tail = p;
    }
    ready(s);
}
static void iip_ops_tcp_acked(void *mem, void *handle, void *m, void *tcp_opaque, void *opaque)
{
    (void)mem; (void)handle; (void)m; (void)opaque;
    struct slot *s = tcp_opaque;
    if (!s || tcp_opaque == handle) return;
    if (s->tx_pending) {
        assert(current->tx_pbs);
        s->tx_pending--;
        current->tx_pbs--;
        if (unlikely(s->has_tx_buffer)) tx_acked(s, iip_ops_pkt_get_len(m, opaque));
    }
    ready(s);
}
static void iip_ops_tcp_closed(void *handle, uint8_t local_mac[], uint32_t local_ip,
                              uint16_t local_port, uint8_t peer_mac[], uint32_t peer_ip,
                              uint16_t peer_port, void *tcp_opaque, void *opaque)
{
    (void)handle; (void)local_mac; (void)local_ip; (void)local_port;
    (void)peer_mac; (void)peer_ip; (void)peer_port; (void)opaque;
    struct slot *s = tcp_opaque;
    if (!s || tcp_opaque == handle) return;
    s->conn = NULL; /* engine returns this connection to its pool after callback */
    /* ...and frees its unACKed TX PBs without acked callbacks. */
    assert(current->tx_pbs >= s->tx_pending);
    current->tx_pbs -= s->tx_pending;
    if (s->has_tx_buffer) {
        current->tx_reserved += s->tx_pending < TX_SHARE ? s->tx_pending : TX_SHARE;
        if (current->tx_open-- > TX_SHARES) current->tx_reserved -= TX_SHARE;
        tx_discard(tx_buffer(s));
    }
    s->tx_pending = 0;
    s->eof = true;
    /* iip gave up on a peer that stopped answering: not an orderly end. */
    if (((struct iip_tcp_conn *)handle)->flags & __IIP_TCP_CONN_FLAGS_TIMED_OUT) s->error = ETIMEDOUT;
    unblock(s);
    if (s->kind == CLOSING) { discard_rx(s); release(s); }
    else ready(s);
}
static void iip_ops_arp_reply(void *mem, void *m, void *opaque)
{ (void)mem; (void)m; (void)opaque; }
static void iip_ops_icmp_reply(void *mem, void *m, void *opaque)
{ (void)mem; (void)m; (void)opaque; }
static void iip_ops_udp_payload(void *mem, void *m, void *opaque)
{ (void)mem; (void)m; (void)opaque; }
static void *__app_init(int argc, char *const *argv)
{ (void)argc; (void)argv; return NULL; }
static void *__app_thread_init(void *workspace, uint16_t core, void *opaque)
{ (void)workspace; (void)core; (void)opaque; return current; }
static uint8_t __app_should_stop(void *opaque) { (void)opaque; return 0; }
static void __app_exit(void *opaque) { (void)opaque; }
static void __app_loop(void *workspace, uint8_t mac[], uint32_t ip, uint32_t *next, void *opaque)
{
    (void)workspace; (void)mac; (void)ip; (void)opaque;
    *next = 0;
}
int mux_sync(void)
{
    if (!current) return fail(EPERM);
    /* Every sync polls RX, so every sync restarts the gap. */
    current->sync_quiet_until = rte_rdtsc() + sync_gap - 1;
    uint32_t next;
    uint64_t received = 0, burst;
    do {
        burst = iip_dpdk_poll(&current->engine, &next);
        received += burst;
    } while (burst >= ETH_RX_BATCH && received < SYNC_RX_BUDGET);
    /* Only resource-blocked sockets, never the full slot array: once around,
     * also when the budget is spent, as those that close need none of it. */
    int fd = current->blocked_head;
    if (fd < 0) return 0;
    unsigned budget = SYNC_TX_BUDGET;
    bool more = true;
    for (int last = current->slots[fd].blocked_prev, next_fd; more; fd = next_fd) {
        struct slot *s = &current->slots[fd];
        next_fd = s->blocked_next;
        more = fd != last;
        if (s->kind == CLOSING && s->linger.l_onoff) {
            use_io(s);
            int rc = iip_tcp_abort(current->engine.workspace, s->conn, current->engine.opaque);
            if (rc >= 0) unblock(s); /* Native closed callback releases the slot. */
            else if (rc == IIP_TCP_ABORT_INVALID) s->error = EINVAL;
        } else {
            if (s->has_tx_buffer && !tx_drain(s, &budget)) continue;
            /* CLOSE_WAIT: the peer's FIN came while the buffer held data. */
            bool terminal = s->kind == CLOSING || s->shut || s->error ||
                s->conn->state == __IIP_TCP_STATE_CLOSE_WAIT;
            if (terminal ? capacity(s) : tx_capacity(s)) {
                unblock(s);
                if (terminal) close_native(s);
                ready(s);
            }
        }
    }
    return 0;
}
static void __attribute__((cold, noinline)) sync_now(void) { mux_sync(); }
/* A recv or send syncs first once SYNC_GAP_NS passed since the last sync.
 * The TSC, not now_ns()'s vDSO clock_gettime (about 2.4x its cost), so that
 * the path that is not due stays one TSC read, a load, a compare and a
 * branch. Callers re-read all slot state after it, as after any sync. */
static inline void sync_between(void)
{
    if (rte_rdtsc() > current->sync_quiet_until) sync_now();
}
int mux_init(struct mux_initializer *init)
{
    if (!init || init->argc < 0 || (init->argc && !init->argv)) return fail(EINVAL);
    if (initialized) return fail(EALREADY);
    if (construct_argv(init)) return -1;
    int argc = backend_argc;
    char *const *argv = backend_argv;
    const char *buffers = getenv("IIP_SOCKET_BUFFERS");
    if (buffers) {
        char *end;
        errno = 0;
        socket_buffers = strtoul(buffers, &end, 10);
        if (errno || *buffers < '0' || *buffers > '9' || *end || !socket_buffers ||
            socket_buffers > IIP_CONF_TCP_RX_BUF_BYTES) {
            fprintf(stderr, "iip: IIP_SOCKET_BUFFERS=%s: a connection holds 1 to %u bytes in each direction\n",
                    buffers, IIP_CONF_TCP_RX_BUF_BYTES);
            abort();
        }
    }
    iip_dpdk_init(&argc, &argv);
    fprintf(stderr, "iip: a connection holds %zu bytes to send and %u received\n",
            socket_buffers ? socket_buffers : (size_t)TX_LIMIT * rx_chunk(), rx_segments() * rx_chunk());
    sync_gap = (uint64_t)SYNC_GAP_NS * rte_get_tsc_hz() / 1000000000U;
    assert(sync_gap);
    initialized = true;
    mux_backend = MUX_BACKEND_IIP;
    return 0;
}
int mux_thread_init(BACKEND_THREAD_INITIALIZER *init)
{
    unsigned lcore = rte_lcore_id();
    if (!initialized || !init || lcore >= RTE_MAX_LCORE ||
        !rte_lcore_is_enabled(lcore) || init->index != rte_lcore_index(lcore)) return fail(EINVAL);
    if (current || owners[lcore]) return fail(EBUSY);
    struct owner *o = calloc(1, sizeof(*o));
    if (!o) return fail(ENOMEM);
    if (socket_buffers && !(o->tx_buffers = calloc(SLOT_COUNT, sizeof(*o->tx_buffers)))) {
        free(o);
        return fail(ENOMEM);
    }
    o->tx_reserved = TX_SHARE * TX_SHARES;
    o->blocked_head = -1;
    for (int i = 0; i < SLOT_COUNT; i++) o->slots[i].next_free = i + 1;
    o->slots[HANDLE_COUNT - 1].next_free = -1;
    o->slots[SLOT_COUNT - 1].next_free = -1;
    o->reserve_head = HANDLE_COUNT;
    owners[lcore] = current = o;
    iip_dpdk_engine_init(&o->engine, o);
#ifdef MUX_LATENCY_TRACE
    o->trace = mux_trace_worker_init((uint32_t)init->index, "iip");
#endif
    return 0;
}
/* Finalization only, between native runs. The callback, not abort, releases
 * adapter ownership; CLOSED handles must not be submitted again before it. */
static int abort_remaining(void)
{
    if (!current || !current->stopping || current->engine.lcore_id != rte_lcore_id())
        return -EPERM;
    unsigned queue = current->engine.queue_id;
    if (queue >= RTE_MAX_LCORE) return -EINVAL;
    int result = 0;
    for (int i = 0; i < SLOT_COUNT; ++i) {
        struct slot *s = &current->slots[i];
        if (!s->conn) continue;
        struct io_opaque *io = s->io;
        if (s->kind != CLOSING || s->conn->opaque != s || !io ||
            io->portid >= RTE_MAX_ETHPORTS || io != &io_opaque[queue][io->portid] ||
            io->queueid != queue || io->socketid >= RTE_MAX_LCORE || !pktmbuf_pool[io->socketid] ||
            s->conn->local_ip4_be != ip4_addr_be[io->portid] ||
            memcmp(s->conn->local_mac, ports_eth_addr[io->portid].addr_bytes, 6))
            return -EINVAL;
        if (s->conn->state == __IIP_TCP_STATE_CLOSED) continue;
        use_io(s);
        int rc = iip_tcp_abort(current->engine.workspace, s->conn, current->engine.opaque);
        if (rc == IIP_TCP_ABORT_NO_MEMORY) result = -ENOMEM;
        else if (rc < 0) return -EINVAL;
    }
    return result;
}
int mux_iip_worker_fini(void)
{
    if (!current) return 0;
    struct owner *o = current;
    if (o->engine.lcore_id != rte_lcore_id()) return fail(EPERM);
    o->stopping = true;
    /* Lifecycle scans are deliberately outside the I/O path. */
    for (int i = 0; i < SLOT_COUNT; i++)
        if (o->slots[i].kind != FREE && o->slots[i].kind != CLOSING) mux_close(i);
    uint64_t deadline = now_ns() + 5000000000ULL;
    /* Read before a successful destroy frees the workspace. */
    struct workspace *w = o->engine.workspace;
    uint64_t ooo_reserve_drops;
    int rc;
    do {
        mux_sync();
        ooo_reserve_drops = w->pool.ooo_reserve_drops;
        rc = iip_dpdk_engine_destroy(&o->engine);
        if (rc != -EBUSY) break;
    } while (now_ns() < deadline);
    if (rc == -EBUSY) {
        deadline = now_ns() + 1000000000ULL;
        do {
            rc = abort_remaining();
            if (rc && rc != -ENOMEM) break;
            mux_sync();
            ooo_reserve_drops = w->pool.ooo_reserve_drops;
            rc = iip_dpdk_engine_destroy(&o->engine);
            if (rc != -EBUSY) break;
        } while (now_ns() < deadline);
    }
    fprintf(stderr, "iip: lcore %u ooo_reserve_drops=%" PRIu64 "\n", rte_lcore_id(), ooo_reserve_drops);
    current = NULL;
#ifdef MUX_LATENCY_TRACE
    mux_trace_worker_fini(o->trace);
    o->trace = NULL;
#endif
    if (!rc) {
        owners[rte_lcore_id()] = NULL;
        for (struct tx_block *block; (block = o->tx_spare);) { o->tx_spare = block->next; free(block); }
        free(o->tx_buffers);
        free(o);
    }
    /* On EBUSY stable provider-owned objects remain; no worker/config pointers. */
    return rc ? fail(-rc) : 0;
}
int stack_exec_iip_global_fini(void)
{
    if (!initialized || rte_lcore_id() != rte_get_main_lcore()) return -EPERM;
    for (unsigned i = 0; i < RTE_MAX_LCORE; i++) if (owners[i]) return -EBUSY;
    return iip_dpdk_cleanup();
}
int mux_fini(void) { return fail(ENOTSUP); } /* controller is not EAL main */
int mux_getcpu(void) { return current ? (int)rte_lcore_id() : fail(EPERM); }
int mux_getcpu_index(void) { return current ? current->engine.queue_id : fail(EPERM); }
int mux_setport_affinity(int cpu, int port) { (void)cpu; (void)port; return fail(ENOTSUP); }
int mux_epoll_timeout(int timeout) { return timeout; }
int mux_listen_postprocess(int fd) { return lookup(fd) ? 0 : -1; }
int mux_listen_epoll_postprocess(int fd, int ep, BACKEND_THREAD_INITIALIZER *init)
{ (void)ep; (void)init; return mux_listen_postprocess(fd); }
int mux_socket(int domain, int type, int protocol)
{
    if (!current) return fail(EPERM);
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTONOSUPPORT);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    int fd = allocate(SOCKET);
    if (fd >= 0) current->slots[fd].flags = (type & SOCK_NONBLOCK) ? O_NONBLOCK : 0;
    return fd;
}
int mux_close(int fd)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    unready(s);
    s->ep = -1;
    if (s->kind == EPOLL) {
        for (int i = 0; i < SLOT_COUNT; i++) if (current->slots[i].ep == fd) {
            unready(&current->slots[i]); current->slots[i].ep = -1;
        }
    }
    if ((s->kind == SOCKET || s->kind == LISTENER) && s->local.sin_port)
        current->bound_ports[s->local.sin_port] = 0;
    if (s->kind == LISTENER) {
        for (int child = s->accept_head, next; child >= 0; child = next) {
            next = current->slots[child].accept_next;
            mux_close(child);
        }
    }
    discard_rx(s);
#ifdef MUX_LATENCY_TRACE
    if (current->trace) mux_trace_on_close(current->trace, fd);
#endif
    s->kind = CLOSING;
    if (s->conn) close_native(s);
    else release(s);
    return 0;
}
int mux_shutdown(int fd, int how)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (how != SHUT_RDWR) return fail(ENOTSUP);
    if (s->kind != CONNECTION) return fail(ENOTCONN);
    s->shut = true;
    discard_rx(s);
    close_native(s);
    ready(s);
    return 0;
}
int mux_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (!addr) return fail(EFAULT);
    if (len < sizeof(struct sockaddr_in)) return fail(EINVAL);
    if (addr->sa_family != AF_INET) return fail(EAFNOSUPPORT);
    if (s->kind != SOCKET || s->local.sin_port) return fail(EINVAL);
    struct sockaddr_in a;
    memcpy(&a, addr, sizeof(a));
    if (!a.sin_port) return fail(ENOTSUP);
    bool found = !a.sin_addr.s_addr;
    uint16_t port;
    RTE_ETH_FOREACH_DEV(port) if (ip4_addr_be[port] == a.sin_addr.s_addr) found = true;
    if (!found) return fail(EADDRNOTAVAIL);
    if (current->bound_ports[a.sin_port]) return fail(EADDRINUSE);
    current->bound_ports[a.sin_port] = fd + 1;
    s->local = a;
#ifdef MUX_LATENCY_TRACE
    if (current->trace) mux_trace_on_bind(current->trace, fd, addr, len);
#endif
    return 0;
}
int mux_connect(int fd, const struct sockaddr *addr, socklen_t len)
{ (void)addr; (void)len; return lookup(fd) ? fail(ENOTSUP) : -1; }
int mux_listen(int fd, int backlog)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (s->kind != SOCKET && s->kind != LISTENER) return fail(EINVAL);
    if (!s->local.sin_port || backlog <= 0) return fail(EINVAL);
    unsigned old = current->bound_ports[s->local.sin_port];
    if (old && old != (unsigned)fd + 1) return fail(EADDRINUSE);
    current->bound_ports[s->local.sin_port] = fd + 1;
    s->backlog = backlog < 4096 ? backlog : 4096;
    s->kind = LISTENER;
    return 0;
}
static int address_copy(const struct sockaddr_in *src, struct sockaddr *dst, socklen_t *len)
{
    if (!dst || !len) return fail(EFAULT);
    size_t n = *len < sizeof(*src) ? *len : sizeof(*src);
    memcpy(dst, src, n);
    *len = sizeof(*src);
    return 0;
}
int mux_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (s->kind != LISTENER) return fail(EINVAL);
    if (addr && !len) return fail(EFAULT);
    while (s->accept_head < 0) {
        mux_sync();
        if (s->accept_head >= 0) break;
        if (s->flags & O_NONBLOCK) return fail(EAGAIN);
    }
    int child = s->accept_head;
    struct slot *c = &current->slots[child];
    s->accept_head = c->accept_next;
    if (s->accept_head < 0) s->accept_tail = -1;
    c->accept_next = -1;
    s->pending--;
    if (addr) address_copy(&c->peer, addr, len);
    ready(s);
#ifdef MUX_LATENCY_TRACE
    if (current->trace) {
        mux_trace_on_accept_ip4(current->trace, fd, child,
                                ntohl(c->peer.sin_addr.s_addr), ntohs(c->peer.sin_port),
                                ntohl(c->local.sin_addr.s_addr), ntohs(c->local.sin_port));
    }
#endif
    return child;
}
int mux_fcntl(int fd, int cmd, ...)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (cmd == F_GETFL) return O_RDWR | s->flags;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(ENOTSUP);
    va_list args;
    va_start(args, cmd);
    int flags = va_arg(args, int);
    va_end(args);
    if (cmd == F_SETFD) return flags == FD_CLOEXEC ? 0 : fail(ENOTSUP);
    if (flags & ~(O_NONBLOCK | O_RDWR)) return fail(ENOTSUP);
    s->flags = flags & O_NONBLOCK;
    return 0;
}
/* REUSEPORT acknowledges independent per-RSS-owner listener namespaces, not
 * POSIX global multi-listener sharing; same-owner duplicate binds still fail.
 * Native TCP queues sends immediately and has no Nagle coalescing. Both
 * properties are intrinsic: nonzero enables, zero cannot disable them.
 * RX readability has a fixed one-byte threshold; RCVLOWAT accepts only 1. */
static bool intrinsic_option(int level, int option)
{
    return (level == SOL_SOCKET && (option == SO_REUSEPORT || option == SO_RCVLOWAT)) ||
        (level == IPPROTO_TCP && option == TCP_NODELAY);
}
/* Only with IIP_SOCKET_BUFFERS. SO_SNDBUF sizes the socket's send buffer, and
 * those of the connections a listener accepts, within the setting; the window
 * is the setting's, so SO_RCVBUF takes what it covers and changes nothing.
 * More than either is refused, never cut. */
static bool buffer_option(int level, int option)
{
    return socket_buffers && level == SOL_SOCKET && (option == SO_SNDBUF || option == SO_RCVBUF);
}
int mux_getsockopt(int fd, int level, int option, void *value, socklen_t *len)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (intrinsic_option(level, option)) {
        if (s->kind == EPOLL) return fail(ENOTSOCK);
        if (!value || !len) return fail(EFAULT);
        if (*len < sizeof(int)) return fail(EINVAL);
        int enabled = 1;
        memcpy(value, &enabled, sizeof(enabled));
        *len = sizeof(enabled);
        return 0;
    }
    if (level == SOL_SOCKET && option == SO_LINGER) {
        if (!value || !len) return fail(EFAULT);
        if (*len < sizeof(s->linger)) return fail(EINVAL);
        memcpy(value, &s->linger, sizeof(s->linger));
        *len = sizeof(s->linger);
        return 0;
    }
    bool buffer = buffer_option(level, option);
    if (level != SOL_SOCKET || (option != SO_ERROR && option != SO_TYPE && !buffer)) return fail(ENOPROTOOPT);
    if (buffer && s->kind == EPOLL) return fail(ENOTSOCK);
    if (!value || !len) return fail(EFAULT);
    if (*len < sizeof(int)) return fail(EINVAL);
    int v = option == SO_TYPE ? SOCK_STREAM : option == SO_ERROR ? s->error :
        option == SO_SNDBUF ? (int)tx_buffer(s)->limit : (int)(rx_segments() * rx_chunk());
    memcpy(value, &v, sizeof(v));
    *len = sizeof(v);
    if (option == SO_ERROR) { s->error = 0; ready(s); }
    return 0;
}
int mux_setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (intrinsic_option(level, option)) {
        if (s->kind == EPOLL) return fail(ENOTSOCK);
        if (!value) return fail(EFAULT);
        if (len < sizeof(int)) return fail(EINVAL);
        int enabled;
        memcpy(&enabled, value, sizeof(enabled));
        return (option == SO_RCVLOWAT ? enabled == 1 : enabled != 0) ? 0 : fail(ENOTSUP);
    }
    if (buffer_option(level, option)) {
        if (s->kind == EPOLL) return fail(ENOTSOCK);
        if (!value) return fail(EFAULT);
        int bytes;
        if (len < sizeof(bytes)) return fail(EINVAL);
        memcpy(&bytes, value, sizeof(bytes));
        if (bytes <= 0) return fail(EINVAL);
        if ((size_t)bytes > (option == SO_SNDBUF ? socket_buffers : rx_segments() * rx_chunk())) return fail(ENOBUFS);
        if (option == SO_SNDBUF) { tx_buffer(s)->limit = bytes; s->tx_full = !tx_room(s); ready(s); }
        return 0;
    }
    if (level != SOL_SOCKET || option != SO_LINGER) return fail(ENOPROTOOPT);
    if (!value) return fail(EFAULT);
    if (len < sizeof(struct linger)) return fail(EINVAL);
    struct linger linger;
    memcpy(&linger, value, sizeof(linger));
    if (linger.l_onoff && linger.l_linger) return fail(ENOTSUP);
    s->linger = linger;
    return 0;
}
int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (s->kind == EPOLL) return fail(ENOTSOCK);
    struct sockaddr_in a = s->local;
    a.sin_family = AF_INET;
    return address_copy(&a, addr, len);
}
int mux_remote_getsockname(int core, int fd, struct sockaddr *addr, socklen_t *len)
{
    if (!current) return fail(EPERM);
    if (core != current->engine.queue_id) return fail(EXDEV);
    return mux_getsockname(fd, addr, len);
}
int mux_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (s->kind != CONNECTION) return fail(ENOTCONN);
    return address_copy(&s->peer, addr, len);
}
int mux_socket_process_error(int fd)
{
    struct slot *s = lookup(fd);
    return s ? (s->error ? fail(s->error) : 0) : -1;
}
/* Keep peek dispatch and its non-consuming walk off ordinary receive's path. */
static ssize_t __attribute__((cold, noinline))
peek_recv(struct slot *s, void *buf, size_t len, int flags)
{
    if (flags & ~(MSG_PEEK | MSG_DONTWAIT)) return fail(ENOTSUP);
    if (len && !buf) return fail(EFAULT);
    if (!len) return 0;
    while (!s->rx_head) {
        if (s->error) return fail(s->error);
        if (s->eof || s->shut) return 0;
        mux_sync();
        if (s->rx_head || s->eof || s->shut || s->error) continue;
        if ((s->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT)) return fail(EAGAIN);
    }
    size_t done = 0;
    for (const struct rx_packet *p = s->rx_head; p && done < len; p = p->next) {
        size_t n = p->length < len - done ? p->length : len - done;
        const void *data = rx_read(p, n, (char *)buf + done);
        if (!data) return done ? (ssize_t)done : fail(EIO);
        if (data != (char *)buf + done) memcpy((char *)buf + done, data, n);
        done += n;
    }
    return done;
}
ssize_t mux_recv(int fd, void *buf, size_t len, int flags)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (s->kind != CONNECTION) return fail(ENOTCONN);
    if (flags & ~MSG_DONTWAIT) {
        return peek_recv(s, buf, len, flags);
    }
    if (len && !buf) return fail(EFAULT);
    if (!len) return 0;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (current->trace && !current->trace_suppress) ? mux_trace_rdtsc() : 0;
#endif
    sync_between();
    while (!s->rx_head) {
        if (s->error) return fail(s->error);
        if (s->eof || s->shut) return 0;
        mux_sync();
        if (s->rx_head || s->eof || s->shut || s->error) continue;
        if ((s->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT)) return fail(EAGAIN);
    }
    size_t done = 0;
    while (s->rx_head && done < len) {
        struct rx_packet *p = s->rx_head;
        size_t n = p->length < len - done ? p->length : len - done;
        const void *data = rx_read(p, n, (char *)buf + done);
        if (!data) {
#ifdef MUX_LATENCY_TRACE
            if (current->trace && !current->trace_suppress && done > 0)
                mux_trace_on_recv(current->trace, fd, (ssize_t)done, t_enter);
#endif
            return done ? (ssize_t)done : fail(EIO);
        }
        if (data != (char *)buf + done) memcpy((char *)buf + done, data, n);
        done += n; p->offset += n; p->length -= n;
        if (!p->length) {
            s->rx_head = p->next;
            if (!s->rx_head) s->rx_tail = NULL;
            if (s->conn) iip_tcp_rxbuf_consumed(current->engine.workspace, s->conn, 1, current->engine.opaque);
            rx_free(p);
        }
    }
    ready(s);
#ifdef MUX_LATENCY_TRACE
    if (current->trace && !current->trace_suppress && done > 0)
        mux_trace_on_recv(current->trace, fd, (ssize_t)done, t_enter);
#endif
    return done;
}
ssize_t mux_read(int fd, void *buf, size_t len) { return mux_recv(fd, buf, len, 0); }
static ssize_t send_buffered(struct slot *s, const struct iovec *iov, size_t len, int flags);
/* Sends len bytes of iov (validated by the caller) as native PBs of one full
 * segment each, the last partial, filled across iovec boundaries: iip's cwnd
 * admits a PB's own payload times its window, so a small PB (a header iovec)
 * would cap the bytes in flight. Never more than one segment per PB, so each
 * PB stays one TX_LIMIT slot and one recovery PB. Accepts PBs while
 * admission allows and returns the bytes taken: EAGAIN only when none.
 * The last PB of the call alone carries PSH, the end of the application's
 * write, as Linux's tcp_sendmsg pushes once at its end, short or not.
 * NULL iov with a nonzero len is a fault. */
static ssize_t send_iov(int fd, const struct iovec *iov, size_t len, int flags)
{
    struct slot *s = lookup(fd);
    if (!s) return -1;
    if (s->kind != CONNECTION) return fail(ENOTCONN);
    if (flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL)) return fail(ENOTSUP);
    if (len && !iov) return fail(EFAULT);
    if (!len) return 0;
    if (unlikely(s->has_tx_buffer)) return send_buffered(s, iov, len, flags);
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (current->trace && !current->trace_suppress) ? mux_trace_rdtsc() : 0;
#endif
    sync_between();
    for (;;) {
        if (s->error) return fail(s->error);
        if (s->shut || !s->conn || s->conn->state != __IIP_TCP_STATE_ESTABLISHED) return fail(EPIPE);
        if (s->tx_pending < TX_LIMIT && tx_capacity(s)) break;
        if (!tx_capacity(s)) block_tx(s);
        ready(s);
        mux_sync();
        if ((s->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT)) return fail(EAGAIN);
    }
    use_io(s);
    size_t chunk = tx_chunk(s->conn);
    size_t done = 0, offset = 0; /* offset into *iov */
    struct rte_mbuf *m = iip_ops_pkt_alloc(current->engine.opaque);
    if (!m) block_tx(s);
    while (m) {
        size_t n = len - done < chunk ? len - done : chunk;
        char *data = rte_pktmbuf_mtod(m, char *);
        for (size_t filled = 0; filled < n;) {
            while (offset == iov->iov_len) { ++iov; offset = 0; }
            size_t k = iov->iov_len - offset < n - filled ? iov->iov_len - offset : n - filled;
            memcpy(data + filled, (const char *)iov->iov_base + offset, k);
            filled += k;
            offset += k;
        }
        iip_ops_pkt_set_len(m, n, current->engine.opaque);
        /* The next PB is admitted and taken before m is sent, so m carries
         * PSH exactly when it is the call's last. */
        struct rte_mbuf *next = NULL;
        if (done + n < len && s->tx_pending + 1 < TX_LIMIT && tx_capacity_after(s, 1) &&
            !(next = iip_ops_pkt_alloc(current->engine.opaque)))
            block_tx(s);
        /* Native send consumes m only in ESTABLISHED; checked above on this owner. */
        iip_tcp_send(current->engine.workspace, s->conn, m, next ? 0 : 0x08 /* PSH */,
                     current->engine.opaque);
        s->tx_pending++;
        current->tx_pbs++;
        done += n;
        m = next;
    }
    /* A short count for want of PBs leaves the socket unwritable until a sync. */
    if (done < len && !tx_capacity(s)) block_tx(s);
    ready(s);
    if (!done) return fail(EAGAIN);
#ifdef MUX_LATENCY_TRACE
    if (current->trace && !current->trace_suppress)
        mux_trace_on_send(current->trace, fd, (ssize_t)done, t_enter);
#endif
    return done;
}
/* send_iov() with IIP_SOCKET_BUFFERS: takes what the send buffer has room for,
 * EAGAIN without any. It goes into PBs as above while nothing waits before it
 * and iip admits them; the rest, or all of it, goes behind what waits. */
static ssize_t __attribute__((noinline))
send_buffered(struct slot *s, const struct iovec *iov, size_t len, int flags)
{
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (current->trace && !current->trace_suppress) ? mux_trace_rdtsc() : 0;
#endif
    sync_between();
    size_t room, done = 0, offset = 0;
    for (;;) {
        if (s->error) return fail(s->error);
        if (s->shut || !s->conn || s->conn->state != __IIP_TCP_STATE_ESTABLISHED) return fail(EPIPE);
        if ((room = tx_room(s))) break;
        ready(s);
        mux_sync();
        if ((s->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT)) return fail(EAGAIN);
    }
    if (len > room) len = room;
    if (!tx_buffer(s)->used) {
        use_io(s);
        struct rte_mbuf *m;
        for (size_t chunk = tx_chunk(s->conn), n; (n = len - done < chunk ? len - done : chunk) &&
             tx_sendable(s, n) && tx_admitted(s) && (m = iip_ops_pkt_alloc(current->engine.opaque));) {
            iov_read(&iov, &offset, rte_pktmbuf_mtod(m, char *), n);
            done += n;
            tx_send(s, m, n, done == len);
        }
    }
    if (done < len) {
        tx_put(tx_buffer(s), iov, offset, len - done);
        block_tx(s);
    }
    s->tx_full = !tx_room(s);
    ready(s);
#ifdef MUX_LATENCY_TRACE
    if (current->trace && !current->trace_suppress)
        mux_trace_on_send(current->trace, number(s), (ssize_t)len, t_enter);
#endif
    return len;
}
ssize_t mux_send(int fd, const void *buf, size_t len, int flags)
{
    struct iovec iov = { (void *)buf, len };
    return send_iov(fd, buf ? &iov : NULL, len, flags);
}
ssize_t mux_write(int fd, const void *buf, size_t len) { return mux_send(fd, buf, len, 0); }
static ssize_t vector_io(int fd, const struct iovec *iov, size_t count, int flags, bool send)
{
    if (count > IOV_MAX) return fail(EINVAL);
    if (count && !iov) return fail(EFAULT);
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        if (iov[i].iov_len > SSIZE_MAX - total) return fail(EINVAL);
        if (iov[i].iov_len && !iov[i].iov_base) return fail(EFAULT);
        total += iov[i].iov_len;
    }
    /* Sends coalesce across iovecs into full segments, one native call. */
    if (send) return send_iov(fd, total ? iov : NULL, total, flags);
    if (!total) return mux_recv(fd, NULL, 0, flags);
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *tw = current ? current->trace : NULL;
    uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
    if (tw) current->trace_suppress = true;
#endif
    size_t done = 0;
    for (size_t i = 0; i < count; i++) {
        if (!iov[i].iov_len) continue;
        ssize_t rc = mux_recv(fd, iov[i].iov_base, iov[i].iov_len, flags | (done ? MSG_DONTWAIT : 0));
        if (rc < 0) {
#ifdef MUX_LATENCY_TRACE
            if (tw) {
                current->trace_suppress = false;
                if (done > 0 && !(flags & MSG_PEEK)) mux_trace_on_recv(tw, fd, (ssize_t)done, t_enter);
            }
#endif
            return done ? (ssize_t)done : rc;
        }
        done += rc;
        if ((size_t)rc != iov[i].iov_len) break;
    }
#ifdef MUX_LATENCY_TRACE
    if (tw) {
        current->trace_suppress = false;
        if (done > 0 && !(flags & MSG_PEEK)) mux_trace_on_recv(tw, fd, (ssize_t)done, t_enter);
    }
#endif
    return done;
}
ssize_t mux_readv(int fd, const struct iovec *iov, int count)
{ return count < 0 ? fail(EINVAL) : vector_io(fd, iov, count, 0, false); }
ssize_t mux_writev(int fd, const struct iovec *iov, int count)
{ return count < 0 ? fail(EINVAL) : vector_io(fd, iov, count, 0, true); }
ssize_t mux_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *alen)
{
    if (addr && mux_getpeername(fd, addr, alen)) return -1;
    return mux_recv(fd, buf, len, flags);
}
ssize_t mux_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t alen)
{
    if (addr || alen) return fail(EISCONN);
    return mux_send(fd, buf, len, flags);
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags)
{
    if (!msg) return fail(EFAULT);
    if (flags & MSG_PEEK) return fail(ENOTSUP);
    if (msg->msg_name && mux_getpeername(fd, msg->msg_name, &msg->msg_namelen)) return -1;
    ssize_t rc = vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, false);
    if (rc >= 0) { msg->msg_flags = 0; msg->msg_controllen = 0; }
    return rc;
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen) return fail(EISCONN);
    if (msg->msg_controllen) return fail(ENOTSUP);
    return vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, true);
}
int mux_epoll_create(int size)
{
    if (!current) return fail(EPERM);
    if (size <= 0) return fail(EINVAL);
    return allocate(EPOLL);
}
int mux_epoll_create1(int flags)
{ return flags & ~EPOLL_CLOEXEC ? fail(EINVAL) : mux_epoll_create(1); }
int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event)
{
    struct slot *ep = lookup(epfd), *s = lookup(fd);
    if (!ep || !s) return -1;
    if (ep->kind != EPOLL || s->kind == EPOLL || ep == s) return fail(EINVAL);
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) return fail(EINVAL);
    if (op != EPOLL_CTL_DEL) {
        if (!event) return fail(EFAULT);
        /* Level-triggered only: reject rather than silently emulate ET/ONESHOT. */
        if (event->events & ~(EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) return fail(ENOTSUP);
    }
    if (op == EPOLL_CTL_ADD && s->ep >= 0) return fail(s->ep == epfd ? EEXIST : ENOTSUP);
    if (op != EPOLL_CTL_ADD && s->ep != epfd) return fail(ENOENT);
    unready(s);
    if (op == EPOLL_CTL_DEL) s->ep = -1;
    else { s->ep = epfd; s->interest = *event; ready(s); }
    return 0;
}
int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout)
{
    struct slot *ep = lookup(epfd);
    if (!ep) return -1;
    if (ep->kind != EPOLL || maxevents <= 0) return fail(EINVAL);
    if (!events) return fail(EFAULT);
    uint64_t start = now_ns();
    do {
        mux_sync();
        int count = 0, last = ep->ready_prev;
        while (ep->ready_next >= 0 && count < maxevents) {
            int fd = ep->ready_next;
            struct slot *s = &current->slots[fd];
            unready(s);
            uint32_t mask = readiness(s) & (s->interest.events | EPOLLERR | EPOLLHUP);
            if (mask) {
                events[count] = s->interest;
                events[count++].events = mask;
                ready(s);
            }
            if (fd == last) break; /* one pass over this ready batch */
        }
#ifdef MUX_LATENCY_TRACE
        if (current->trace) mux_trace_on_epoll_poll_ret(current->trace, count);
#endif
        if (count) return count;
    } while (timeout < 0 || (timeout > 0 && now_ns() - start < (uint64_t)timeout * 1000000ULL));
#ifdef MUX_LATENCY_TRACE
    if (current->trace && timeout != 0) mux_trace_idle_exit(current->trace);
#endif
    return 0;
}
#endif
