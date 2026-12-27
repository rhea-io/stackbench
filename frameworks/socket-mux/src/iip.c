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

/* Native iip is an include-based engine, not a socket library. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#define IIP_OPS_DEBUG_PRINTF(...) ((void)0)
#define IIP_TCP_CONN_STRUCT_EXTRA void *opaque
#define SKIP_IOSUB_IMPLEMENTATION
#include <iip-dpdk/main.c>
#undef SKIP_IOSUB_IMPLEMENTATION
#define SKIP_IIP_IMPLEMENTATION
#include <iip/main.c>
#undef SKIP_IIP_IMPLEMENTATION
static void *__app_init(int argc, char *const *argv);
static void *__app_thread_init(void *workspace, uint16_t core, void *opaque);
static void __app_loop(void *, uint8_t [], uint32_t, uint32_t *, void *);
static uint8_t __app_should_stop(void *opaque);
static void __app_exit(void *opaque);
static void iip_ops_util_now_ns(uint32_t t[3], void *opaque);
/* Unread RX payload pins at most this many mbufs per owner (a clone and its
 * RX buffer per segment); past it payload is copied. The DPDK glue adds it to
 * the pool, so a reader that falls behind cannot starve native TX clones. */
#define RX_HOLD_MBUFS 1024
#define IIP_DPDK_APP_MBUFS RX_HOLD_MBUFS
#define SKIP_IOSUB_DEFINITION
#include <iip-dpdk/main.c>
#undef SKIP_IOSUB_DEFINITION
static void iip_tcp_conn_init_cb(IIP_TCP_CONN_P conn_id);
static bool iip_tcp_accept_cb(uint32_t dst_ipv4_be, II_PB_P pb_id, uint8_t l4_hdr_off);
static int iip_tcp_accepted_cb(IIP_MEM_P w, IIP_TCP_CONN_P conn_id, IIP_OPAQUE_P opaque);
static int iip_tcp_payload_cb(IIP_MEM_P w, IIP_TCP_CONN_P conn_id, II_PB_P pb_id, IIP_OPAQUE_P opaque);
static int iip_tcp_close_wait_cb(IIP_TCP_CONN_P conn_id);
static void iip_tcp_acked_cb(IIP_TCP_CONN_P conn_id, II_PB_P pb_id);
static int iip_tcp_closed_cb(IIP_TCP_CONN_P conn_id);
#define IIP_OPS_TCP_CONN_INIT() do { iip_tcp_conn_init_cb(conn_id); } while (0)
#define IIP_OPS_TCP_ACCEPT() do { iip_ret_bool = iip_tcp_accept_cb(dst_ipv4_be, pb_id, l4_hdr_off); } while (0)
#define IIP_OPS_TCP_ACCEPTED() do { iip_ret_int = iip_tcp_accepted_cb(w, conn_id, opaque); } while (0)
#define IIP_OPS_TCP_PAYLOAD() do { iip_ret_int = iip_tcp_payload_cb(w, conn_id, pb_id, opaque); } while (0)
#define IIP_OPS_TCP_STATE_CLOSE_WAIT() do { iip_ret_int = iip_tcp_close_wait_cb(conn_id); } while (0)
#define IIP_OPS_TCP_ACKED() do { iip_tcp_acked_cb(conn_id, pb_id); } while (0)
#define IIP_OPS_TCP_CLOSED() do { iip_ret_int = iip_tcp_closed_cb(conn_id); } while (0)
#ifdef SOCKET_IIP_SELFTEST
static void selftest_flush(void *opaque);
#undef IIP_OPS_ETHERNET_FLUSH
#define IIP_OPS_ETHERNET_FLUSH() do { selftest_flush(opaque); iip_ret_int = 0; } while (0)
#endif
#define SKIP_IIP_DEFINITION
#include <iip/main.c>
#undef SKIP_IIP_DEFINITION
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
#define SLOT_COUNT (HANDLE_COUNT + II_CONF_POOL_NUM_TCP_CONN)
/* Combined tx_ring and sent_ring occupancy must not exceed a ring's capacity:
 * ii_tcp_conn_xmit_queued_data() requires sent_ring space for the whole queue. */
#define TX_RING_MAX (II_CONF_TCP_RING_SLOT_LEN - 1U)
/* The largest value IIP_SOCKET_BUFFERS may have: the 32 MiB SPDK's launcher
 * asks for on every stack. */
#define SOCKET_BUFFERS_MAX (32U << 20)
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
/* IIP_SOCKET_BUFFERS, in bytes: up to iip's 1 MiB default, rx_capacity sizes
 * each connection's receive window via IIP_OPS_TCP_CONN_INIT while keeping
 * iip's 7-slot send queue. More (SPDK's 32 MiB) changes nothing: iip's window
 * scale of 7 covers less than 8 MiB, so SPDK is served with the authors' 1 MiB
 * window and 7-slot send queue. */
static size_t rx_capacity;
/* What a connection may hold to send, beyond iip's queue in a tx_buffer on the
 * heap, and to receive. No setting reaches it: 0 but in tests/iip_send_buffer.c. */
static size_t socket_buffers;
/* A malloc chunk of 64 KiB. Blocks follow the data; an owner keeps up to
 * TX_SPARE_BLOCKS of them (4 MiB) for the next backlog. */
#define TX_BLOCK_DATA (65536 - 2 * sizeof(size_t) - sizeof(void *))
#ifndef TX_SPARE_BLOCKS
#define TX_SPARE_BLOCKS 64
#endif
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
    struct ii_tcp_conn *conn;
    void *io;
    struct sockaddr_in local, peer;
    struct rx_packet *rx_head, *rx_tail;
    unsigned tx_pending;
    bool eof, shut, nodelay;
    struct linger linger;
    int accept_head, accept_tail, accept_next, backlog, pending;
    int ep, ready_prev, ready_next;
    bool queued;
    struct epoll_event interest;
    int blocked_prev, blocked_next;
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
    struct tx_buffer *tx_buffers; /* by slot; NULL without socket_buffers */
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
static uint32_t free_pbs(const struct iip_workspace *w) { return II_CONF_POOL_NUM_PB - w->pbs.used_cnt; }
static unsigned tx_ring_used(struct ii_tcp_conn *conn)
{
    return ii_pb_ring_num_used(&conn->tx_ring) + ii_pb_ring_num_used(&conn->sent_ring);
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
    if (s->blocked_prev >= 0) current->slots[s->blocked_prev].blocked_next = s->blocked_next;
    else current->blocked_head = s->blocked_next;
    if (s->blocked_next >= 0) current->slots[s->blocked_next].blocked_prev = s->blocked_prev;
    s->blocked = false;
    s->blocked_prev = s->blocked_next = -1;
}
static void block_tx(struct slot *s)
{
    if (s->blocked) return;
    s->blocked = true;
    s->blocked_next = current->blocked_head;
    if (current->blocked_head >= 0) current->slots[current->blocked_head].blocked_prev = number(s);
    current->blocked_head = number(s);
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
/* Data and FIN submission both need combined ring room and keep 64 PBs and 64
 * mbufs free for native RX bursts, control packets and two-segment TX frames. */
static bool capacity(struct slot *s)
{
    struct iip_workspace *w = current->engine.workspace;
    struct io_opaque *io = s->io;
    return io && s->conn && tx_ring_used(s->conn) < TX_RING_MAX &&
        free_pbs(w) > 64 && mbufs_above(pktmbuf_pool[io->socketid], 64);
}
/* Effective MSS of one native segment: matches ii_tcp_ipv4_ethernet_emss so
 * one PB stays one wire segment on zero-copy TX, or 0 if iip cannot transmit. */
static size_t tx_chunk(struct ii_tcp_conn *conn)
{
    uint16_t opt = (II_CONF_TCP_OPT_TS_OK && (conn->flags & II_TCP_CONN_FLAGS_OPT_SET_TS)) ? 12 : 0;
    uint16_t emss = 0;
    return ii_tcp_ipv4_ethernet_emss(conn, opt, &emss) == IIP_ERR_OK ? emss : 0;
}
static void use_io(struct slot *s) { current->engine.opaque[0] = s->io; }
static struct tx_buffer *tx_buffer(const struct slot *s) { return &current->tx_buffers[s - current->slots]; }
static bool tx_buffered(const struct slot *s) { return s->has_tx_buffer && tx_buffer(s)->used; }
/* What a send may take now: SO_SNDBUF less what was taken and is not ACKed. */
static size_t tx_room(const struct slot *s)
{
    const struct tx_buffer *b = tx_buffer(s);
    size_t held = b->used + b->native;
    return held < b->limit ? b->limit - held : 0;
}
/* Whether n more bytes, behind all iip was given, fit within the peer's
 * window. With nothing in iip one PB always goes so iip's timer probes a
 * closed window with it. */
static bool tx_in_window(const struct slot *s, size_t n)
{
    const struct ii_tcp_conn *conn = s->conn;
    return !s->tx_pending ||
        (uint64_t)(uint32_t)(conn->seq - conn->acked_seq) + n <= conn->flow_win;
}
/* Whether iip would send n more bytes of the connection at once: both peer
 * flow window and congestion window. What waits for either stays in the send
 * buffer, tried again at every sync. */
static bool tx_sendable(const struct slot *s, size_t n)
{
    const struct ii_tcp_conn *conn = s->conn;
    uint64_t end = (uint64_t)(uint32_t)(conn->seq - conn->acked_seq) + n;
    return !s->tx_pending || (end <= conn->flow_win && end <= (uint64_t)conn->cc.win * conn->mss);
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
static void tx_peek(const struct tx_buffer *b, char *to, size_t n)
{
    const struct tx_block *block = b->head;
    uint32_t start = b->start;
    while (n) {
        size_t left = (block == b->tail ? b->end : TX_BLOCK_DATA) - start;
        size_t k = left < n ? left : n;
        memcpy(to, block->data + start, k);
        to += k;
        n -= k;
        if (k == left) { block = block->next; start = 0; }
        else start += k;
    }
}
static void tx_consume(struct tx_buffer *b, size_t n)
{
    b->used -= n;
    while (n) {
        size_t left = (b->head == b->tail ? b->end : TX_BLOCK_DATA) - b->start;
        size_t k = left < n ? left : n;
        b->start += k;
        n -= k;
        if (k == left) tx_drop_head(b);
    }
}
static void ready(struct slot *s);
static void close_native(struct slot *s);
static void tx_discard(struct tx_buffer *b)
{
    while (b->head) tx_drop_head(b);
    b->used = b->native = 0;
}
static bool tx_send(struct slot *s, struct rte_mbuf *m, size_t n)
{
    rte_pktmbuf_data_len(m) = n;
    rte_pktmbuf_pkt_len(m) = n;
    if (iip_tcp_send(current->engine.workspace, s->conn, &m, 1, current->engine.opaque)) {
        rte_pktmbuf_free(m);
        tx_discard(tx_buffer(s));
        if (!s->error) s->error = EIO;
        s->shut = true;
        close_native(s);
        ready(s);
        return false;
    }
    tx_buffer(s)->native += n;
    s->tx_pending++;
    return true;
}
/* Hands iip what it can send and admission lets it take of the socket's
 * buffer, in full segments. Whether nothing is left. */
static bool tx_drain(struct slot *s)
{
    struct tx_buffer *b = tx_buffer(s);
    struct rte_mbuf *m;
    if (!b->used) return true;
    size_t chunk = tx_chunk(s->conn);
    if (!chunk) {
        tx_discard(b);
        if (!s->error) s->error = EIO;
        s->shut = true;
        close_native(s);
        ready(s);
        return true;
    }
    use_io(s);
    for (size_t n; (n = b->used < chunk ? b->used : chunk);) {
        if (!s->tx_pending && s->conn->flow_win && n > s->conn->flow_win) n = s->conn->flow_win;
        if (!tx_sendable(s, n) || !capacity(s) || !(m = dpdk_iip_ops_pkt_alloc(current->engine.opaque))) break;
        tx_peek(b, rte_pktmbuf_mtod(m, char *), n);
        if (!tx_send(s, m, n)) break;
        tx_consume(b, n);
    }
    return !b->used;
}
/* The ACK callback's part for a tx_buffer, out of the others' way. */
static void __attribute__((noinline)) tx_acked(struct slot *s, size_t n)
{
    struct tx_buffer *b = tx_buffer(s);
    assert(b->native >= n);
    b->native -= n;
    s->tx_full = !tx_room(s);
}
static uint32_t readiness(struct slot *s)
{
    uint32_t r = s->error ? EPOLLERR : 0;
    if (s->kind == LISTENER) return r | (s->accept_head >= 0 ? EPOLLIN : 0);
    if (s->kind != CONNECTION) return r;
    if (s->rx_head || s->eof || s->shut) r |= EPOLLIN;
    if (s->eof || s->shut) r |= EPOLLRDHUP | EPOLLHUP;
    if (!s->shut && s->conn && s->conn->state == II_TCP_STATE_ESTABLISHED &&
        (unlikely(s->has_tx_buffer) ? !s->tx_full : !s->blocked && tx_ring_used(s->conn) < TX_RING_MAX)) r |= EPOLLOUT;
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
static void rx_consumed(struct slot *s, IIP_MEM_P w, IIP_TCP_CONN_P conn,
                        uint32_t bytes, IIP_OPAQUE_P opaque)
{
    if (!bytes || !conn) return;
    if (iip_tcp_rxbuf_consumed(w, conn, bytes, opaque)) {
        if (s) {
            if (!s->error) s->error = EIO;
            s->shut = true;
            close_native(s);
            ready(s);
        }
    }
}
static void discard_rx(struct slot *s)
{
    uint32_t dropped = 0;
    while (s->rx_head) {
        struct rx_packet *p = s->rx_head;
        s->rx_head = p->next;
        dropped += p->length;
        rx_free(p);
    }
    s->rx_tail = NULL;
    if (dropped && s->conn) {
        use_io(s);
        rx_consumed(s, current->engine.workspace, s->conn, dropped, current->engine.opaque);
    }
}
static void close_native(struct slot *s)
{
    /* This helper also runs in native callbacks: abort only after poll returns. */
    if (s->conn && s->kind == CLOSING && s->linger.l_onoff) {
        block_tx(s);
        return;
    }
    if (tx_buffered(s)) { block_tx(s); return; } /* mux_sync() sends it, then comes back for the FIN */
    if (s->conn && (s->conn->state == II_TCP_STATE_ESTABLISHED || s->conn->state == II_TCP_STATE_CLOSE_WAIT)) {
        if (!capacity(s)) { block_tx(s); return; }
        use_io(s);
        if (iip_tcp_close(current->engine.workspace, s->conn, current->engine.opaque)) {
            if (!s->error) s->error = EIO;
            s->shut = true;
            if (s->kind == CLOSING) {
                /* iip_tcp_close already moved state past ESTABLISHED/CLOSE_WAIT
                 * without queueing a FIN; abort on next sync so it cannot wedge. */
                s->linger = (struct linger){ 1, 0 };
                block_tx(s);
            } else {
                unblock(s);
                ready(s);
            }
            return;
        }
    }
    unblock(s);
}
static struct slot *listener_for(uint32_t dst_ipv4_be, uint16_t dst_port_be)
{
    unsigned n = current->bound_ports[dst_port_be];
    if (!n || current->stopping) return NULL;
    struct slot *s = &current->slots[n - 1];
    if (s->kind != LISTENER || (s->local.sin_addr.s_addr &&
        s->local.sin_addr.s_addr != dst_ipv4_be)) return NULL;
    return s;
}
static void iip_tcp_conn_init_cb(IIP_TCP_CONN_P conn_id)
{
    conn_id->opaque = NULL;
    size_t cap = socket_buffers ? socket_buffers : rx_capacity;
    if (cap) conn_id->buf.capacity = cap;
}
static bool iip_tcp_accept_cb(uint32_t dst_ipv4_be, II_PB_P pb_id, uint8_t l4_hdr_off)
{
    uint16_t dst_port_be;
    memcpy(&dst_port_be, &pb_id->part_pkt[0].head[l4_hdr_off + 2], sizeof(dst_port_be));
    struct slot *s = listener_for(dst_ipv4_be, dst_port_be);
    struct iip_workspace *w = current->engine.workspace;
    return s && s->pending < s->backlog && current->free_head >= 0 &&
        w && w->tcp_conns.used_cnt < II_CONF_POOL_NUM_TCP_CONN && free_pbs(w) > 64;
}
static int iip_tcp_accepted_cb(IIP_MEM_P w, IIP_TCP_CONN_P conn_id, IIP_OPAQUE_P opaque)
{
    (void)w;
    uint32_t local_ip_be = htonl(conn_id->src_ip[0]);
    uint16_t local_port_be = htons(conn_id->src_port);
    struct slot *listener = listener_for(local_ip_be, local_port_be);
    int fd = allocate(CONNECTION);
    /* At most II_CONF_POOL_NUM_TCP_CONN native connections can own reserve slots. */
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = conn_id;
    conn_id->opaque = s;
    if (listener) {
        s->linger = listener->linger;
        s->nodelay = listener->nodelay;
        if (s->nodelay) conn_id->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
    }
    if (current->tx_buffers) {
        if (listener) tx_buffer(s)->limit = tx_buffer(listener)->limit;
        s->has_tx_buffer = true;
    }
    s->io = ((void **)opaque)[0];
    s->local = (struct sockaddr_in){ .sin_family = AF_INET,
        .sin_addr.s_addr = local_ip_be, .sin_port = local_port_be };
    s->peer = (struct sockaddr_in){ .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(conn_id->dst_ip[0]), .sin_port = htons(conn_id->dst_port) };
    if (fd >= HANDLE_COUNT || !listener || listener->pending >= listener->backlog) {
        /* Defer close so piggybacked payload/FIN still fall through cleanly. */
        s->kind = CLOSING;
        block_tx(s);
    } else {
        if (listener->accept_tail >= 0) current->slots[listener->accept_tail].accept_next = fd;
        else listener->accept_head = fd;
        listener->accept_tail = fd;
        listener->pending++;
        ready(listener);
    }
    return 0;
}
static bool copy_pb_payload(II_PB_P pb_id, uint32_t skip, char *dst, uint32_t length)
{
    if (pb_id->cnt > II_CONF_IPV4_FRAG_CNT_MAX) return false;
    uint32_t copied = 0;
    for (uint16_t i = 0; i < pb_id->cnt && copied < length; i++) {
        const uint8_t *ip = &pb_id->part_pkt[i].head[II_ETH_HDR_LEN];
        uint16_t ip_hdr = ii_extract_ipv4_hdr_len(ip);
        uint16_t ip_tot = ii_extract_ipv4_tot_len(ip);
        if (ip_tot < ip_hdr) return false;
        uint16_t ip_payload = ip_tot - ip_hdr;
        if (skip >= ip_payload) { skip -= ip_payload; continue; }
        uint32_t avail = ip_payload - skip;
        uint32_t n = avail < length - copied ? avail : length - copied;
        const void *src = rte_pktmbuf_read(pb_id->part_pkt[i].p,
                                           II_ETH_HDR_LEN + ip_hdr + skip, n, dst + copied);
        if (!src) return false;
        if (src != dst + copied) memcpy(dst + copied, src, n);
        copied += n;
        skip = 0;
    }
    return copied == length;
}
static int iip_tcp_payload_cb(IIP_MEM_P w, IIP_TCP_CONN_P conn_id, II_PB_P pb_id, IIP_OPAQUE_P opaque)
{
    uint32_t trimmed = pb_id->tcp.inc_head + pb_id->tcp.dec_tail;
    uint32_t length = pb_id->tcp.payload_len > trimmed ? pb_id->tcp.payload_len - trimmed : 0;
    if (!length) return 0;
    struct slot *s = conn_id->opaque;
    if (!s || s->kind == CLOSING || s->shut || s->error) {
        rx_consumed(s, w, conn_id, length, opaque);
        return 0;
    }
    uint32_t skip = ii_pb_tcp_hdr_len(pb_id) + pb_id->tcp.inc_head;
    struct rte_mbuf *m = pb_id->cnt == 1 ? pb_id->part_pkt[0].p : NULL;
    bool zero_copy = m && current->rx_held + 2u * m->nb_segs <= RX_HOLD_MBUFS;
    struct rx_packet *p = malloc(sizeof(*p) + (zero_copy ? 0 : length));
    struct rte_mbuf *clone = p && zero_copy ? dpdk_iip_ops_pkt_clone(m, opaque) : NULL;
    bool copied = p && !zero_copy && copy_pb_payload(pb_id, skip, p->data, length);
    if (!clone && !copied) {
        s->error = p && !zero_copy ? EIO : ENOBUFS;
        free(p);
        s->shut = true; /* Terminal intent survives clear-on-read SO_ERROR. */
        rx_consumed(s, w, conn_id, length, opaque);
        close_native(s);
    } else {
        uint32_t offset = clone ? II_ETH_HDR_LEN +
            ii_extract_ipv4_hdr_len(&pb_id->part_pkt[0].head[II_ETH_HDR_LEN]) + skip : 0;
        *p = (struct rx_packet){ .mbuf = clone, .offset = offset, .length = length };
        current->rx_held += rx_pinned(p);
        if (s->rx_tail) s->rx_tail->next = p;
        else s->rx_head = p;
        s->rx_tail = p;
    }
    ready(s);
    return 0;
}
static int iip_tcp_close_wait_cb(IIP_TCP_CONN_P conn_id)
{
    struct slot *s = conn_id->opaque;
    if (!s) return 0;
    s->eof = true;
    close_native(s);
    ready(s);
    return 0;
}
static void iip_tcp_acked_cb(IIP_TCP_CONN_P conn_id, II_PB_P pb_id)
{
    struct slot *s = conn_id->opaque;
    if (!s) return;
    if (s->tx_pending) {
        s->tx_pending--;
        if (unlikely(s->has_tx_buffer)) tx_acked(s, pb_id->tcp.payload_len);
    }
    ready(s);
}
static int iip_tcp_closed_cb(IIP_TCP_CONN_P conn_id)
{
    struct slot *s = conn_id->opaque;
    if (!s) return 0;
    conn_id->opaque = NULL;
    s->conn = NULL; /* engine frees rings and returns this connection after callback */
    if (s->has_tx_buffer) tx_discard(tx_buffer(s));
    s->tx_pending = 0;
    s->eof = true;
    if (!s->error) {
        if (conn_id->flags & II_TCP_CONN_FLAGS_CLOSE_RST) {
            s->error = ECONNRESET;
        } else if (conn_id->retrans_r2 && conn_id->retrans_cnt >= conn_id->retrans_r2 &&
                   ii_seq_ordered(conn_id->acked_seq, conn_id->sent_seq)) {
            s->error = ETIMEDOUT;
        }
    }
    unblock(s);
    if (s->kind == CLOSING) { discard_rx(s); release(s); }
    else ready(s);
    return 0;
}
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
    /* Only resource-blocked sockets, never the full slot array. */
    for (int fd = current->blocked_head, next_fd; fd >= 0; fd = next_fd) {
        struct slot *s = &current->slots[fd];
        next_fd = s->blocked_next;
        if (s->kind == CLOSING && s->linger.l_onoff) {
            use_io(s);
            int rc = iip_tcp_abort(current->engine.workspace, s->conn, current->engine.opaque);
            if (rc >= 0) unblock(s); /* Native closed callback releases the slot. */
            else if (rc == IIP_TCP_ABORT_INVALID) s->error = EINVAL;
        } else {
            if (s->has_tx_buffer && !tx_drain(s)) continue;
            /* CLOSE_WAIT: the peer's FIN came while the buffer or ring held data. */
            bool terminal = s->kind == CLOSING || s->shut || s->error ||
                s->conn->state == II_TCP_STATE_CLOSE_WAIT;
            size_t chunk = terminal || s->has_tx_buffer ? 0 : tx_chunk(s->conn);
            if (!terminal && !s->has_tx_buffer && !chunk) {
                s->error = EIO;
                s->shut = true;
                unblock(s);
                close_native(s);
                ready(s);
            } else if (terminal ? capacity(s) : s->has_tx_buffer ||
                (capacity(s) && tx_in_window(s, chunk))) {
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
        size_t requested = strtoul(buffers, &end, 10);
        if (errno || *buffers < '0' || *buffers > '9' || *end || !requested ||
            requested > SOCKET_BUFFERS_MAX) {
            fprintf(stderr, "iip: IIP_SOCKET_BUFFERS=%s: a connection holds 1 to %u bytes in each direction\n",
                    buffers, SOCKET_BUFFERS_MAX);
            abort();
        }
        if (requested <= IIP_CONF_TCP_RX_BUF_CAPACITY) {
            rx_capacity = requested;
        }
    }
    iip_dpdk_init(&argc, &argv);
    size_t default_seg = 1360U - II_IPV4_HDR_LEN_MINIMAL - II_TCP_HDR_LEN_MINIMAL -
        (II_CONF_TCP_OPT_TS_OK ? 12U : 0U);
    fprintf(stderr, "iip: a connection holds %zu bytes to send and %u received\n",
            (size_t)TX_RING_MAX * default_seg,
            rx_capacity ? (unsigned)rx_capacity : (unsigned)IIP_CONF_TCP_RX_BUF_CAPACITY);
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
            htonl(s->conn->src_ip[0]) != ip4_addr_be[io->portid] ||
            memcmp(s->conn->src_mac, ports_eth_addr[io->portid].addr_bytes, 6))
            return -EINVAL;
        if (s->conn->state == II_TCP_STATE_CLOSED) continue;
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
    int rc;
    do {
        mux_sync();
        rc = iip_dpdk_engine_destroy(&o->engine);
        if (rc != -EBUSY) break;
    } while (now_ns() < deadline);
    if (rc == -EBUSY) {
        deadline = now_ns() + 1000000000ULL;
        do {
            rc = abort_remaining();
            if (rc && rc != -ENOMEM) break;
            mux_sync();
            rc = iip_dpdk_engine_destroy(&o->engine);
            if (rc != -EBUSY) break;
        } while (now_ns() < deadline);
    }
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
 * RX readability has a fixed one-byte threshold; RCVLOWAT accepts only 1. */
static bool intrinsic_option(int level, int option)
{
    return level == SOL_SOCKET && (option == SO_REUSEPORT || option == SO_RCVLOWAT);
}
/* Only with socket_buffers. SO_SNDBUF sizes the socket's send buffer, and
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
    if (level == IPPROTO_TCP && option == TCP_NODELAY) {
        if (s->kind == EPOLL) return fail(ENOTSOCK);
        if (!value || !len) return fail(EFAULT);
        if (*len < sizeof(int)) return fail(EINVAL);
        int enabled = s->conn ? !!(s->conn->flags & II_TCP_CONN_FLAGS_NAGLE_DISABLED) : s->nodelay;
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
        option == SO_SNDBUF ? (int)tx_buffer(s)->limit : (int)socket_buffers;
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
    if (level == IPPROTO_TCP && option == TCP_NODELAY) {
        if (s->kind == EPOLL) return fail(ENOTSOCK);
        if (!value) return fail(EFAULT);
        if (len < sizeof(int)) return fail(EINVAL);
        int enabled;
        memcpy(&enabled, value, sizeof(enabled));
        s->nodelay = enabled != 0;
        if (s->conn) {
            if (s->nodelay) s->conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
            else s->conn->flags &= ~II_TCP_CONN_FLAGS_NAGLE_DISABLED;
        }
        return 0;
    }
    if (buffer_option(level, option)) {
        if (s->kind == EPOLL) return fail(ENOTSOCK);
        if (!value) return fail(EFAULT);
        int bytes;
        if (len < sizeof(bytes)) return fail(EINVAL);
        memcpy(&bytes, value, sizeof(bytes));
        if (bytes <= 0) return fail(EINVAL);
        if ((size_t)bytes > socket_buffers) return fail(ENOBUFS);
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
            if (done && s->conn) {
                use_io(s);
                rx_consumed(s, current->engine.workspace, s->conn, (uint32_t)done, current->engine.opaque);
            }
            ready(s);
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
            rx_free(p);
        }
    }
    if (done && s->conn) {
        use_io(s);
        rx_consumed(s, current->engine.workspace, s->conn, (uint32_t)done, current->engine.opaque);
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
 * segment each, the last partial, filled across iovec boundaries. Never more
 * than one segment per PB, so each PB stays one ring slot and eligible for
 * zero-copy TX. Accepts PBs while admission allows and returns the bytes
 * taken: EAGAIN only when none. NULL iov with a nonzero len is a fault. */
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
    size_t chunk;
    for (;;) {
        if (s->error) return fail(s->error);
        if (s->shut || !s->conn || s->conn->state != II_TCP_STATE_ESTABLISHED) return fail(EPIPE);
        if (!(chunk = tx_chunk(s->conn))) {
            s->error = EIO;
            s->shut = true;
            close_native(s);
            ready(s);
            return fail(EIO);
        }
        if (capacity(s) && tx_in_window(s, chunk)) break;
        block_tx(s);
        ready(s);
        mux_sync();
        if ((s->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT)) return fail(EAGAIN);
    }
    use_io(s);
    size_t done = 0, offset = 0; /* offset into *iov */
    while (done < len && capacity(s) && tx_in_window(s, chunk)) {
        size_t n = len - done < chunk ? len - done : chunk;
        struct rte_mbuf *m = dpdk_iip_ops_pkt_alloc(current->engine.opaque);
        if (!m) { block_tx(s); break; }
        iov_read(&iov, &offset, rte_pktmbuf_mtod(m, char *), n);
        rte_pktmbuf_data_len(m) = n;
        rte_pktmbuf_pkt_len(m) = n;
        if (iip_tcp_send(current->engine.workspace, s->conn, &m, 1, current->engine.opaque)) {
            rte_pktmbuf_free(m);
            if (!s->error) s->error = EIO;
            s->shut = true;
            close_native(s);
            ready(s);
            return done ? (ssize_t)done : fail(s->error);
        }
        s->tx_pending++;
        done += n;
    }
    /* Keep the socket on the blocked list whenever ring, pool or window stops
     * further writes: sent_ring.tail updates only after ACKED callbacks run. */
    if (!(capacity(s) && tx_in_window(s, chunk))) block_tx(s);
    ready(s);
    if (!done) return fail(EAGAIN);
#ifdef MUX_LATENCY_TRACE
    if (current->trace && !current->trace_suppress)
        mux_trace_on_send(current->trace, fd, (ssize_t)done, t_enter);
#endif
    return done;
}
/* send_iov() with socket_buffers: takes what the send buffer has room for,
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
        if (s->shut || !s->conn || s->conn->state != II_TCP_STATE_ESTABLISHED) return fail(EPIPE);
        if ((room = tx_room(s))) break;
        ready(s);
        mux_sync();
        if ((s->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT)) return fail(EAGAIN);
    }
    size_t chunk = tx_chunk(s->conn);
    if (!chunk) {
        tx_discard(tx_buffer(s));
        s->error = EIO;
        s->shut = true;
        close_native(s);
        ready(s);
        return fail(EIO);
    }
    if (len > room) len = room;
    if (!tx_buffer(s)->used) {
        use_io(s);
        struct rte_mbuf *m;
        for (size_t n; (n = len - done < chunk ? len - done : chunk);) {
            if (!s->tx_pending && s->conn->flow_win && n > s->conn->flow_win) n = s->conn->flow_win;
            if (!tx_sendable(s, n) || !capacity(s) || !(m = dpdk_iip_ops_pkt_alloc(current->engine.opaque))) break;
            const struct iovec *cur_iov = iov;
            size_t cur_offset = offset;
            iov_read(&cur_iov, &cur_offset, rte_pktmbuf_mtod(m, char *), n);
            if (!tx_send(s, m, n)) break;
            iov = cur_iov;
            offset = cur_offset;
            done += n;
        }
    }
    if (s->error) return done ? (ssize_t)done : fail(s->error);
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
    if (op != EPOLL_CTL_ADD) unready(s);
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
