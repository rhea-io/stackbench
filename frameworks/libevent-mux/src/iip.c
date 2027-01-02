#if defined(USE_IIP)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "event2/event-config.h"
#include "evconfig-private.h"
#include "backend.h"
#include "stack_exec_backend.h"
#include "stack_exec_iip.h"
#include "event-internal.h"
#include "evmap-internal.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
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

/* Unread segments that stay in their mbufs, two each; past it their payload is
 * copied. TCP's window alone bounds what a connection may leave unread. */
#define LEM_RX_LIMIT 8192
#define IIP_DPDK_APP_MBUFS (2 * LEM_RX_LIMIT)
#define IIP_OPS_DEBUG_PRINTF(...) ((void)0)
#define IIP_TCP_CONN_STRUCT_EXTRA void *opaque

/* Include the real DPDK backend and protocol engine in the authors' order. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#define SKIP_IOSUB_IMPLEMENTATION
#include <iip-dpdk/main.c>
#undef SKIP_IOSUB_IMPLEMENTATION

#define SKIP_IIP_IMPLEMENTATION
#include <iip/main.c>
#undef SKIP_IIP_IMPLEMENTATION

static void iip_ops_util_now_ns(uint32_t t[3], void *opaque);
static void *__app_init(int, char *const *);
static void *__app_thread_init(void *, uint16_t, void *);
static void __app_loop(void *, uint8_t [], uint32_t, uint32_t *, void *);
static uint8_t __app_should_stop(void *);
static void __app_exit(void *);
#define SKIP_IOSUB_DEFINITION
#include <iip-dpdk/main.c>
#undef SKIP_IOSUB_DEFINITION

static void on_tcp_conn_init(struct ii_tcp_conn *conn);
static bool on_tcp_accept(uint32_t dst_ipv4_be, struct ii_pb *pb, uint8_t l4_hdr_off);
static int on_tcp_accepted(struct ii_tcp_conn *conn, void *opaque);
static int on_tcp_payload(struct ii_tcp_conn *conn, struct ii_pb *pb, void *opaque);
static void on_tcp_acked(struct ii_tcp_conn *conn);
static int on_tcp_close_wait(struct ii_tcp_conn *conn);
static int on_tcp_closed(struct ii_tcp_conn *conn);
#define IIP_OPS_TCP_CONN_INIT() do { on_tcp_conn_init(conn_id); } while (0)
#define IIP_OPS_TCP_ACCEPT() do { iip_ret_bool = on_tcp_accept(dst_ipv4_be, pb_id, l4_hdr_off); } while (0)
#define IIP_OPS_TCP_ACCEPTED() do { iip_ret_int = on_tcp_accepted(conn_id, opaque); } while (0)
#define IIP_OPS_TCP_PAYLOAD() do { iip_ret_int = on_tcp_payload(conn_id, pb_id, opaque); } while (0)
#define IIP_OPS_TCP_ACKED() do { on_tcp_acked(conn_id); } while (0)
#define IIP_OPS_TCP_STATE_CLOSE_WAIT() do { iip_ret_int = on_tcp_close_wait(conn_id); } while (0)
#define IIP_OPS_TCP_CLOSED() do { iip_ret_int = on_tcp_closed(conn_id); } while (0)
#ifdef LEM_IIP_SELFTEST
static int selftest_flush(void *opaque);
#define dpdk_iip_ops_ethernet_flush selftest_flush
#endif
#define SKIP_IIP_DEFINITION
#include <iip/main.c>
#undef SKIP_IIP_DEFINITION
#ifdef LEM_IIP_SELFTEST
#undef dpdk_iip_ops_ethernet_flush
#endif
#pragma GCC diagnostic pop
/* The engine above keeps iip.pc's assertions (its -UNDEBUG); the adapter's own
 * code below follows the build type's NDEBUG, as every other adapter does. */
#ifdef IIP_ADAPTER_NDEBUG
#define NDEBUG
#include <assert.h>
#endif
#ifdef NETSTACKBENCH_FIXED
#include "sb_settings.h"
#endif

#define LEM_SLOTS 1024
/* Combined tx_ring and sent_ring capacity demanded by ii_tcp_conn_xmit_queued_data. */
#define LEM_TX_LIMIT (II_CONF_TCP_RING_SLOT_LEN - 1)
#define LEM_SOCKET_BUFFERS_MAX (32U << 20)
/* A dispatch takes one burst of ETH_RX_BATCH frames, with a request each a
 * short pass. But the application serves every ready connection before it comes
 * back, and many requests of each once they have piled up: milliseconds, which
 * the ring's NUM_RX_DESC frames don't last. So a read or write receives, too,
 * when the last receive is SYNC_GAP_NS ago: up to SYNC_RX_BUDGET frames, and
 * the rest of the burst, as socket-mux's adapter does.
 * It looks at the clock only in a pass that has come to SYNC_WORK, in bytes
 * moved and SYNC_CALL for each call, refused ones included: after a stall most
 * writes are refused and move nothing. A burst of 32 requests of 16 bytes with
 * answers of 94 stays below that. */
#define SYNC_GAP_NS 200000
#define SYNC_RX_BUDGET 300
#ifdef NETSTACKBENCH_FIXED
static uint64_t sync_gap_ns = SYNC_GAP_NS;
static uint64_t sync_rx_budget = SYNC_RX_BUDGET;
#endif
#define SYNC_WORK 8192
#define SYNC_CALL 64
struct owner;
struct native_base;
struct handle;
struct interest {
    struct native_base *base;
    struct handle *handle;
    short events;
    struct interest *socket_next, *base_next;
    struct interest *ready_prev, *ready_next;
    bool queued;
};
struct native_base {
    struct event_base *base;
    struct owner *owner;
    struct native_base *next;
    struct interest *interests, *ready, *ready_tail;
};
struct rx_packet {
    struct rx_packet *next;
    struct rte_mbuf *mbuf; /* NULL: the payload was copied into data */
    uint32_t offset, length;
    char data[];
};
enum kind { FREE, SOCKET, LISTENER, CONNECTION, CLOSING };
struct handle {
    enum kind kind;
    int next_free, error; /* Sticky terminal failure for existing I/O guards. */
    int pending_error;   /* Clear-on-read SO_ERROR, independent of close intent. */
    struct ii_tcp_conn *conn;
    struct io_opaque *io;
    struct sockaddr_in local, peer;
    struct rx_packet *rx_head, *rx_tail;
    struct handle *accept_head, *accept_tail, *accept_next;
    struct handle *close_next;
    struct interest *interests;
    unsigned pending, backlog, tx_pending;
    bool bound, eof, close_queued, orphan, nodelay;
    struct linger linger;
};
struct owner {
    struct iip_dpdk_engine engine;
    struct handle handles[LEM_SLOTS];
    /* A completed handshake can outlive its listener or exhaust app slots.
     * Reserve independent closing objects for all possible native connections. */
    struct handle orphans[NUM_NETSTACK_TCP_CONN];
    /* Direct native TCP port lookup; never a process-global fd namespace. */
    uint16_t listeners[UINT16_MAX + 1U];
    struct native_base *bases;
    struct handle *closing;
    unsigned rx_count; /* unread segments in mbufs, <= LEM_RX_LIMIT */
    size_t work;       /* of reads and writes since the last receive (SYNC_WORK) */
    uint64_t sync_due; /* when the last receive is SYNC_GAP_NS ago */
    int free_head, orphan_free;
    bool stopping;
};
static struct owner *owners[RTE_MAX_LCORE];
static _Thread_local struct owner *current;
static bool initialized;
static size_t rx_capacity;
static char **native_argv, **native_strings;
static int native_argc;

static int fail(int error) { errno = error; return -1; }
int lem_errno(void) { return errno; }
int stack_exec_backend_errno(void) { return errno; }
static uint64_t now_ns(void)
{
    struct timespec ts;
    /* Never in an assert: IIP_ADAPTER_NDEBUG compiles those out, and without a
     * clock iip's timers (RTO, TIME_WAIT) and the event loop's never expire. */
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) { perror("iip: clock_gettime"); abort(); }
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}
static void iip_ops_util_now_ns(uint32_t t[3], void *opaque)
{
    (void)opaque;
    uint64_t now = now_ns();
    uint64_t seconds = now / 1000000000ULL;
    t[0] = seconds >> 32;
    t[1] = seconds;
    t[2] = now % 1000000000ULL;
}
static struct handle *lookup(int fd)
{
    if (!current || current->engine.lcore_id != rte_lcore_id()) {
        fail(EPERM); return NULL;
    }
    if (fd < 0 || fd >= LEM_SLOTS || current->handles[fd].kind == FREE ||
        current->handles[fd].kind == CLOSING) { fail(EBADF); return NULL; }
    return &current->handles[fd];
}
static int number(struct handle *h) { return (int)(h - current->handles); }
static unsigned free_pbs(struct iip_workspace *w) { return II_CONF_POOL_NUM_PB - w->pbs.used_cnt; }
static unsigned tx_used(struct ii_tcp_conn *c)
{ return ii_pb_ring_num_used(&c->tx_ring) + ii_pb_ring_num_used(&c->sent_ring); }
static struct handle *allocate(enum kind kind)
{
    if (!current || current->stopping) { fail(EPERM); return NULL; }
    if (current->free_head < 0) { fail(EMFILE); return NULL; }
    struct handle *h = &current->handles[current->free_head];
    current->free_head = h->next_free;
    memset(h, 0, sizeof(*h));
    h->kind = kind;
    h->local.sin_family = h->peer.sin_family = AF_INET;
    return h;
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
static bool capacity(struct handle *h)
{
    struct iip_workspace *w = current->engine.workspace;
    return h->io && free_pbs(w) > 64 &&
        mbufs_above(pktmbuf_pool[h->io->socketid], 64);
}
static short readiness(struct handle *h)
{
    if (h->kind == FREE || h->kind == CLOSING) return 0;
    if (h->error) return EV_READ | EV_CLOSED | (h->pending_error ? EV_WRITE : 0);
    if (h->kind == LISTENER) return h->accept_head ? EV_READ : 0;
    if (h->kind != CONNECTION) return 0;
    short events = h->rx_head || h->eof ? EV_READ : 0;
    if (h->eof) events |= EV_CLOSED;
    /* Pool pressure may produce a spurious writable level; write still checks
     * the actual pools. Poll runs on every dispatch, including writable loops. */
    if (h->conn && (h->conn->state == II_TCP_STATE_ESTABLISHED ||
                    h->conn->state == II_TCP_STATE_CLOSE_WAIT) &&
        h->tx_pending < LEM_TX_LIMIT) events |= EV_WRITE;
    return events;
}
static void unready(struct interest *i)
{
    if (!i->queued) return;
    if (i->ready_prev) i->ready_prev->ready_next = i->ready_next;
    else i->base->ready = i->ready_next;
    if (i->ready_next) i->ready_next->ready_prev = i->ready_prev;
    else i->base->ready_tail = i->ready_prev;
    i->ready_prev = i->ready_next = NULL;
    i->queued = false;
}
static void ready(struct handle *h)
{
    short events = readiness(h);
    for (struct interest *i = h->interests; i; i = i->socket_next) {
        if (!(events & i->events)) { unready(i); continue; }
        if (!i->queued) {
            /* At the tail: first come, first served, as with epoll. */
            i->ready_prev = i->base->ready_tail;
            if (i->ready_prev) i->ready_prev->ready_next = i;
            else i->base->ready = i;
            i->base->ready_tail = i;
            i->queued = true;
        }
    }
}
static void remove_interest(struct interest *i)
{
    unready(i);
    struct interest **p = &i->handle->interests;
    while (*p != i) p = &(*p)->socket_next;
    *p = i->socket_next;
    p = &i->base->interests;
    while (*p != i) p = &(*p)->base_next;
    *p = i->base_next;
    free(i);
}
static void use_io(struct handle *h) { current->engine.opaque[0] = h->io; }
static void rx_free(struct rx_packet *p)
{
    if (p->mbuf) {
        rte_pktmbuf_free(p->mbuf);
        current->rx_count--;
    }
    free(p);
}
static void discard_rx(struct handle *h)
{
    while (h->rx_head) {
        struct rx_packet *p = h->rx_head;
        h->rx_head = p->next;
        rx_free(p);
    }
    h->rx_tail = NULL;
    /* Discarding on close is not an application drain/window credit. */
}
static void release(struct handle *h)
{
    assert(!h->conn && !h->rx_head && !h->interests && !h->close_queued);
    h->kind = FREE;
    if (h->orphan) {
        h->next_free = current->orphan_free;
        current->orphan_free = (int)(h - current->orphans);
    } else {
        h->next_free = current->free_head;
        current->free_head = number(h);
    }
}
static void queue_close(struct handle *h)
{
    if (!h->conn || h->close_queued) return;
    h->close_queued = true;
    h->close_next = current->closing;
    current->closing = h;
}
static struct handle *listener(uint32_t dst_ip_be, uint16_t dst_port_be)
{
    uint16_t slot = current->listeners[ntohs(dst_port_be)];
    if (!slot) return NULL;
    struct handle *h = &current->handles[slot - 1];
    return h->kind == LISTENER && (!h->local.sin_addr.s_addr ||
        h->local.sin_addr.s_addr == dst_ip_be) ? h : NULL;
}
static void on_tcp_conn_init(struct ii_tcp_conn *conn)
{
    conn->opaque = NULL;
    if (rx_capacity) conn->buf.capacity = rx_capacity;
}
static bool on_tcp_accept(uint32_t dst_ipv4_be, struct ii_pb *pb, uint8_t l4_hdr_off)
{
    struct iip_workspace *w = current ? current->engine.workspace : NULL;
    if (!w) return false;
    struct handle *h = listener(dst_ipv4_be, ii_extract_tcp_dst_be(&pb->part_pkt[0].head[l4_hdr_off]));
    return !current->stopping && h && h->pending < h->backlog &&
        current->free_head >= 0 && w->tcp_conns.used_cnt < II_CONF_POOL_NUM_TCP_CONN &&
        free_pbs(w) > 64;
}
static int on_tcp_accepted(struct ii_tcp_conn *conn, void *opaque)
{
    uint32_t local_ip_be = htonl(conn->src_ip[0]);
    uint16_t local_port_be = htons(conn->src_port);
    struct handle *l = listener(local_ip_be, local_port_be);
    struct handle *h = allocate(CONNECTION);
    if (!h) {
        assert(current->orphan_free >= 0);
        h = &current->orphans[current->orphan_free];
        current->orphan_free = h->next_free;
        memset(h, 0, sizeof(*h));
        h->orphan = true;
        h->kind = CLOSING;
        h->local.sin_family = h->peer.sin_family = AF_INET;
    }
    h->conn = conn;
    conn->opaque = h;
    if (l) {
        h->linger = l->linger;
        h->nodelay = l->nodelay;
        if (h->nodelay) conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
    }
    h->io = ((void **)opaque)[0];
    h->local.sin_addr.s_addr = local_ip_be;
    h->local.sin_port = local_port_be;
    h->peer.sin_addr.s_addr = htonl(conn->dst_ip[0]);
    h->peer.sin_port = htons(conn->dst_port);
    if (h->orphan || !l || l->pending >= l->backlog) {
        h->kind = CLOSING;
        queue_close(h);
    } else {
        if (l->accept_tail) l->accept_tail->accept_next = h;
        else l->accept_head = h;
        l->accept_tail = h;
        l->pending++;
        ready(l);
    }
    return 0;
}
static bool copy_payload(const struct ii_pb *pb, uint32_t skip, char *dst, uint32_t length)
{
    uint32_t copied = 0;
    for (uint16_t i = 0; i < pb->cnt && copied < length; ++i) {
        const uint8_t *ip = &pb->part_pkt[i].head[II_ETH_HDR_LEN];
        uint16_t ihl = ii_extract_ipv4_hdr_len(ip), tot = ii_extract_ipv4_tot_len(ip);
        if (tot < ihl) return false;
        uint32_t frag_len = (uint32_t)(tot - ihl);
        if (skip >= frag_len) { skip -= frag_len; continue; }
        uint32_t take = frag_len - skip;
        if (take > length - copied) take = length - copied;
        const void *src = rte_pktmbuf_read(pb->part_pkt[i].p, II_ETH_HDR_LEN + ihl + skip,
                                           take, dst + copied);
        if (!src) return false;
        if (src != dst + copied) memcpy(dst + copied, src, take);
        copied += take;
        skip = 0;
    }
    return copied == length;
}
static int on_tcp_payload(struct ii_tcp_conn *conn, struct ii_pb *pb, void *opaque)
{
    struct handle *h = conn->opaque;
    if (!h || h->kind == CLOSING || h->error) return 0;
    if (!pb->cnt || pb->cnt > II_CONF_IPV4_FRAG_CNT_MAX ||
        pb->tcp.inc_head > pb->tcp.payload_len ||
        pb->tcp.dec_tail > pb->tcp.payload_len - pb->tcp.inc_head) {
        h->error = h->pending_error = EPROTO; queue_close(h); ready(h); return 0;
    }
    uint32_t length = pb->tcp.payload_len - pb->tcp.inc_head - pb->tcp.dec_tail;
    if (!length) return 0;
    uint32_t skip = ii_pb_tcp_hdr_len(pb) + pb->tcp.inc_head;
    uint32_t offset = II_ETH_HDR_LEN + ii_extract_ipv4_hdr_len(&pb->part_pkt[0].head[II_ETH_HDR_LEN]) + skip;
    bool pin = pb->cnt == 1 && current->rx_count < LEM_RX_LIMIT;
    struct rx_packet *p = malloc(sizeof(*p) + (pin ? 0 : length));
    struct rte_mbuf *clone = p && pin ? dpdk_iip_ops_pkt_clone(pb->part_pkt[0].p, opaque) : NULL;
    bool copied = p && !pin && copy_payload(pb, skip, p->data, length);
    if (!clone && !copied) {
        free(p);
        h->error = h->pending_error = (!p || pin) ? ENOBUFS : EPROTO;
        queue_close(h);
        ready(h);
        return 0;
    }
    p->next = NULL;
    p->mbuf = clone;
    p->offset = clone ? offset : 0;
    p->length = length;
    if (h->rx_tail) h->rx_tail->next = p;
    else h->rx_head = p;
    h->rx_tail = p;
    if (clone) current->rx_count++;
    ready(h);
    return 0;
}
static void on_tcp_acked(struct ii_tcp_conn *conn)
{
    struct handle *h = conn->opaque;
    if (!h) return;
    if (h->tx_pending) h->tx_pending--;
    ready(h); /* Native engine, not the application, releases acknowledged TX. */
}
static int on_tcp_close_wait(struct ii_tcp_conn *conn)
{
    struct handle *h = conn->opaque;
    if (!h) return 0;
    h->eof = true;
    if (h->kind == CLOSING) queue_close(h);
    else ready(h);
    return 0;
}
static int on_tcp_closed(struct ii_tcp_conn *conn)
{
    struct handle *h = conn->opaque;
    if (!h) return 0; /* Half-open connections never acquired app ownership. */
    conn->opaque = NULL;
    h->conn = NULL;
    h->eof = true;
    /* Classify non-orderly end: peer reset or R2 retransmission exhaustion. */
    if (!h->error) {
        if (conn->flags & II_TCP_CONN_FLAGS_CLOSE_RST)
            h->error = h->pending_error = ECONNRESET;
        else if (conn->retrans_r2 && conn->retrans_cnt >= conn->retrans_r2 &&
                 ii_seq_ordered(conn->acked_seq, conn->sent_seq))
            h->error = h->pending_error = ETIMEDOUT;
    }
    /* iip frees the PBs of what the peer never acknowledged without a callback. */
    h->tx_pending = 0;
    if (h->kind == CLOSING && !h->close_queued) release(h);
    else ready(h);
    return 0;
}
static void *__app_init(int argc, char *const *argv)
{ (void)argc; (void)argv; return NULL; }
static void *__app_thread_init(void *mem, uint16_t core, void *opaque)
{ (void)mem; (void)core; (void)opaque; return current; }
static uint8_t __app_should_stop(void *opaque) { (void)opaque; return 1; }
static void __app_exit(void *opaque) { (void)opaque; }
static void __app_loop(void *mem, uint8_t mac[], uint32_t ip, uint32_t *next, void *opaque)
{
    (void)mem; (void)mac; (void)ip;
    *next = 0;
    struct handle **p = &current->closing;
    while (*p) {
        struct handle *h = *p;
        /* __app_loop is between iip_run calls, with this port's opaque. */
        if (h->conn && h->kind == CLOSING && h->linger.l_onoff) {
            if (h->io != ((void **)opaque)[0]) { p = &h->close_next; continue; }
            int rc = iip_tcp_abort(current->engine.workspace, h->conn, opaque);
            if (rc < 0) {
                if (rc == IIP_TCP_ABORT_INVALID) h->error = h->pending_error = EINVAL;
                p = &h->close_next;
                continue;
            }
        } else if (h->conn && (h->conn->state == II_TCP_STATE_ESTABLISHED ||
                               h->conn->state == II_TCP_STATE_CLOSE_WAIT)) {
            if (h->io != ((void **)opaque)[0] || tx_used(h->conn) >= LEM_TX_LIMIT ||
                !capacity(h)) {
                p = &h->close_next; continue;
            }
            if (iip_tcp_close(current->engine.workspace, h->conn, opaque)) {
                if (!h->error) h->error = h->pending_error = EIO;
                if (h->kind == CLOSING) {
                    /* State moved past ESTABLISHED/CLOSE_WAIT without a FIN;
                     * fall back to abort on next pass so it cannot wedge. */
                    h->linger = (struct linger){ 1, 0 };
                    p = &h->close_next;
                    continue;
                }
                ready(h);
            }
        }
        *p = h->close_next;
        h->close_next = NULL;
        h->close_queued = false;
        if (!h->conn && h->kind == CLOSING) release(h);
    }
}

int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    if (initialized || native_argv) return fail(EALREADY);
    if (!program || argc < 0 || argc == INT_MAX || (argc && !argv)) return fail(EINVAL);
    for (int i = 0; i < argc; ++i) if (!argv[i]) return fail(EINVAL);
#ifdef NETSTACKBENCH_FIXED
    uint64_t budget = sb_setting_u64("SB_SET_RECEIVE_BUDGET", SYNC_RX_BUDGET, 150, 600);
    uint64_t gap_ns = sb_setting_u64("SB_SET_RECEIVE_GAP_NS", SYNC_GAP_NS, 100000, 400000);
#endif
    native_argv = calloc((size_t)argc + 2, sizeof(*native_argv));
    if (!native_argv) return -1;
    native_strings = calloc((size_t)argc + 1, sizeof(*native_strings));
    if (!native_strings) { free(native_argv); native_argv = NULL; return -1; }
    native_argc = argc + 1;
    for (int i = 0; i < native_argc; ++i) {
        native_argv[i] = native_strings[i] = strdup(i ? argv[i - 1] : program);
        if (!native_strings[i]) {
            while (i) free(native_strings[--i]);
            free(native_strings); native_strings = NULL;
            free(native_argv); native_argv = NULL;
            return fail(ENOMEM);
        }
    }
    const char *buffers = getenv("IIP_SOCKET_BUFFERS");
    if (buffers) {
        char *end;
        errno = 0;
        size_t requested = strtoul(buffers, &end, 10);
        if (errno || *buffers < '0' || *buffers > '9' || *end || !requested ||
            requested > LEM_SOCKET_BUFFERS_MAX) {
            fprintf(stderr, "iip: IIP_SOCKET_BUFFERS=%s: a connection holds 1 to %u bytes in each direction\n",
                    buffers, LEM_SOCKET_BUFFERS_MAX);
            abort();
        }
        if (requested <= IIP_CONF_TCP_RX_BUF_CAPACITY) rx_capacity = requested;
    }
    int count = native_argc;
    char *const *args = native_argv;
    iip_dpdk_init(&count, &args);
#ifdef NETSTACKBENCH_FIXED
    sync_rx_budget = budget;
    sync_gap_ns = gap_ns;
    sb_setting_print("receive_budget", sync_rx_budget);
    sb_setting_print("receive_gap_ns", sync_gap_ns);
#endif
    initialized = true;
    return 0;
}
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
    unsigned core = rte_lcore_id();
    if (!initialized || !config) return -EINVAL;
    if (core >= RTE_MAX_LCORE || !rte_lcore_is_enabled(core) ||
        config->index != (unsigned)rte_lcore_index(core)) return -EPERM;
    if (current || owners[core]) return -EBUSY;
    struct owner *w = calloc(1, sizeof(*w));
    if (!w) return -ENOMEM;
    for (int i = 0; i < LEM_SLOTS; ++i) w->handles[i].next_free = i + 1;
    w->handles[LEM_SLOTS - 1].next_free = -1;
    for (int i = 0; i < NUM_NETSTACK_TCP_CONN; ++i) w->orphans[i].next_free = i + 1;
    w->orphans[NUM_NETSTACK_TCP_CONN - 1].next_free = -1;
    owners[core] = current = w;
    iip_dpdk_engine_init(&w->engine, NULL);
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
    for (int i = 0; i < LEM_SLOTS + NUM_NETSTACK_TCP_CONN; ++i) {
        struct handle *h = i < LEM_SLOTS ? &current->handles[i] : &current->orphans[i - LEM_SLOTS];
        if (!h->conn) continue;
        struct io_opaque *io = h->io;
        if (h->kind != CLOSING || h->conn->opaque != h || !io ||
            io->portid >= RTE_MAX_ETHPORTS || io != &io_opaque[queue][io->portid] ||
            io->queueid != queue || io->socketid >= RTE_MAX_LCORE || !pktmbuf_pool[io->socketid] ||
            htonl(h->conn->src_ip[0]) != ip4_addr_be[io->portid] ||
            memcmp(h->conn->src_mac, ports_eth_addr[io->portid].addr_bytes, 6))
            return -EINVAL;
        if (h->conn->state == II_TCP_STATE_CLOSED) continue;
        use_io(h);
        int rc = iip_tcp_abort(current->engine.workspace, h->conn, current->engine.opaque);
        if (rc == IIP_TCP_ABORT_NO_MEMORY) result = -ENOMEM;
        else if (rc < 0) return -EINVAL;
    }
    return result;
}
int stack_exec_backend_thread_fini(void)
{
    if (!current) return 0;
    struct owner *w = current;
    if (w->engine.lcore_id != rte_lcore_id()) return -EPERM;
    w->stopping = true;
    while (w->bases) lem_backend_dealloc(w->bases->base);
    /* Shutdown-only slot scan. Steady state uses callbacks and ready lists. */
    for (int i = 0; i < LEM_SLOTS; ++i)
        if (w->handles[i].kind != FREE && w->handles[i].kind != CLOSING) lem_close(i);
    uint64_t deadline = now_ns() + 5000000000ULL;
    int rc;
    do {
        uint32_t next;
        iip_dpdk_poll(&w->engine, &next);
        rc = iip_dpdk_engine_destroy(&w->engine);
        if (rc != -EBUSY) break;
    } while (now_ns() < deadline);
    if (rc == -EBUSY) {
        deadline = now_ns() + 1000000000ULL;
        do {
            rc = abort_remaining();
            if (rc && rc != -ENOMEM) break;
            uint32_t next;
            iip_dpdk_poll(&w->engine, &next);
            rc = iip_dpdk_engine_destroy(&w->engine);
            if (rc != -EBUSY) break;
        } while (now_ns() < deadline);
    }
    current = NULL;
    if (rc) return rc; /* Independent state survives executor worker teardown. */
    assert(!w->rx_count && !w->closing);
    owners[rte_lcore_id()] = NULL;
    free(w);
    return 0;
}
int stack_exec_iip_global_fini(void)
{
    if (!initialized || rte_lcore_id() != rte_get_main_lcore()) return -EPERM;
    for (unsigned i = 0; i < RTE_MAX_LCORE; ++i) if (owners[i]) return -EBUSY;
    int rc = iip_dpdk_cleanup();
    if (rc) return rc;
    for (int i = 0; i < native_argc; ++i) free(native_strings[i]);
    free(native_strings);
    native_strings = NULL;
    free(native_argv);
    native_argv = NULL;
    /* Deliberately no second EAL lifecycle. */
    return 0;
}
int lem_socket(int domain, int type, int protocol)
{
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    struct handle *h = allocate(SOCKET);
    return h ? number(h) : -1;
}
int lem_close(int fd)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    while (h->interests) remove_interest(h->interests);
    if (h->bound) current->listeners[ntohs(h->local.sin_port)] = 0;
    if (h->kind == LISTENER) {
        while (h->accept_head) {
            struct handle *a = h->accept_head;
            h->accept_head = a->accept_next;
            lem_close(number(a));
        }
    }
    discard_rx(h);
    h->kind = CLOSING;
    if (h->conn) queue_close(h);
    else if (!h->close_queued) release(h);
    return 0;
}
static int address_out(const struct sockaddr_in *a, struct sockaddr *addr, socklen_t *len)
{
    if (!addr || !len) return fail(EFAULT);
    memcpy(addr, a, *len < sizeof(*a) ? *len : sizeof(*a));
    *len = sizeof(*a);
    return 0;
}
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    if (!addr) return fail(EFAULT);
    if (len < sizeof(struct sockaddr_in)) return fail(EINVAL);
    struct sockaddr_in a;
    memcpy(&a, addr, sizeof(a));
    if (a.sin_family != AF_INET) return fail(EAFNOSUPPORT);
    if (h->kind != SOCKET || h->bound) return fail(EINVAL);
    if (!a.sin_port) return fail(EOPNOTSUPP);
    if (a.sin_addr.s_addr) {
        bool found = false;
        uint16_t port;
        RTE_ETH_FOREACH_DEV(port) if (ip4_addr_be[port] == a.sin_addr.s_addr) found = true;
        if (!found) return fail(EADDRNOTAVAIL);
    }
    if (current->listeners[ntohs(a.sin_port)]) return fail(EADDRINUSE);
    current->listeners[ntohs(a.sin_port)] = fd + 1;
    h->local = a;
    h->bound = true;
    return 0;
}
int lem_listen(int fd, int backlog)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    if (h->kind != SOCKET || !h->bound || backlog <= 0) return fail(EINVAL);
    unsigned port = ntohs(h->local.sin_port);
    if (current->listeners[port] != fd + 1) return fail(EADDRINUSE);
    h->kind = LISTENER;
    h->backlog = backlog > NUM_NETSTACK_TCP_CONN ? NUM_NETSTACK_TCP_CONN : (unsigned)backlog;
    current->listeners[port] = fd + 1;
    return 0;
}
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *l = lookup(fd);
    if (!l) return -1;
    if (l->kind != LISTENER) return fail(EINVAL);
    if (addr && !len) return fail(EFAULT);
    struct handle *h = l->accept_head;
    if (!h) return fail(EAGAIN);
    l->accept_head = h->accept_next;
    if (!l->accept_head) l->accept_tail = NULL;
    h->accept_next = NULL;
    l->pending--;
    ready(l);
    if (addr) address_out(&h->peer, addr, len);
    return number(h);
}
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = lookup(fd);
    return h ? address_out(&h->local, addr, len) : -1;
}
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    if (h->kind != CONNECTION) return fail(ENOTCONN);
    return address_out(&h->peer, addr, len);
}
int lem_fcntl(int fd, int cmd, ...)
{
    if (!lookup(fd)) return -1;
    if (cmd == F_GETFL) return O_RDWR | O_NONBLOCK;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap;
    va_start(ap, cmd);
    int value = va_arg(ap, int);
    va_end(ap);
    if (cmd == F_SETFD) return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    return (value & O_NONBLOCK) && !(value & ~(O_RDWR | O_NONBLOCK)) ? 0 : fail(EOPNOTSUPP);
}
/* REUSEPORT acknowledges independent per-RSS-owner listener namespaces, not
 * POSIX global multi-listener sharing; same-owner duplicate binds still fail.
 * RX readability has a fixed one-byte threshold; RCVLOWAT accepts only 1. */
static bool intrinsic_option(int level, int option)
{
    return level == SOL_SOCKET && (option == SO_REUSEPORT || option == SO_RCVLOWAT);
}
int lem_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    if (intrinsic_option(level, name)) {
        if (!value || !len) return fail(EFAULT);
        if (*len < sizeof(int)) return fail(EINVAL);
        int enabled = 1;
        memcpy(value, &enabled, sizeof(enabled));
        *len = sizeof(enabled);
        return 0;
    }
    if (level == IPPROTO_TCP && name == TCP_NODELAY) {
        if (!value || !len) return fail(EFAULT);
        if (*len < sizeof(int)) return fail(EINVAL);
        int enabled = h->conn ? !!(h->conn->flags & II_TCP_CONN_FLAGS_NAGLE_DISABLED) : h->nodelay;
        memcpy(value, &enabled, sizeof(enabled));
        *len = sizeof(enabled);
        return 0;
    }
    if (level != SOL_SOCKET) return fail(ENOPROTOOPT);
    if (!value || !len) return fail(EFAULT);
    if (name == SO_LINGER) {
        if (*len < sizeof(h->linger)) return fail(EINVAL);
        memcpy(value, &h->linger, sizeof(h->linger));
        *len = sizeof(h->linger);
        return 0;
    }
    if (*len < sizeof(int)) return fail(EINVAL);
    int v;
    switch (name) {
    case SO_ERROR: v = h->pending_error; break;
    case SO_TYPE: v = SOCK_STREAM; break;
    case SO_DOMAIN: v = AF_INET; break;
    case SO_PROTOCOL: v = IPPROTO_TCP; break;
    case SO_ACCEPTCONN: v = h->kind == LISTENER; break;
    default: return fail(ENOPROTOOPT);
    }
    memcpy(value, &v, sizeof(v));
    *len = sizeof(v);
    if (name == SO_ERROR) {
        h->pending_error = 0;
        ready(h);
    }
    return 0;
}
int lem_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    if (intrinsic_option(level, name)) {
        if (!value) return fail(EFAULT);
        if (len < sizeof(int)) return fail(EINVAL);
        int enabled;
        memcpy(&enabled, value, sizeof(enabled));
        return (name == SO_RCVLOWAT ? enabled == 1 : enabled != 0) ? 0 : fail(EOPNOTSUPP);
    }
    if (level == IPPROTO_TCP && name == TCP_NODELAY) {
        if (!value) return fail(EFAULT);
        if (len < sizeof(int)) return fail(EINVAL);
        int enabled;
        memcpy(&enabled, value, sizeof(enabled));
        h->nodelay = enabled != 0;
        if (h->conn) {
            if (h->nodelay) h->conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
            else h->conn->flags &= ~II_TCP_CONN_FLAGS_NAGLE_DISABLED;
        }
        return 0;
    }
    if (level != SOL_SOCKET || name != SO_LINGER) return fail(ENOPROTOOPT);
    if (!value) return fail(EFAULT);
    if (len < sizeof(struct linger)) return fail(EINVAL);
    struct linger linger;
    memcpy(&linger, value, sizeof(linger));
    if (linger.l_onoff && linger.l_linger) return fail(EOPNOTSUPP);
    h->linger = linger;
    return 0;
}
static struct handle *connection(int fd)
{
    struct handle *h = lookup(fd);
    if (h && h->kind != CONNECTION) { fail(ENOTCONN); return NULL; }
    return h;
}
static uint64_t receive(uint64_t now)
{
    uint32_t next;
    current->work = 0;
#ifdef NETSTACKBENCH_FIXED
    current->sync_due = now + sync_gap_ns;
#else
    current->sync_due = now + SYNC_GAP_NS;
#endif
    return iip_dpdk_poll(&current->engine, &next);
}
static void __attribute__((noinline)) receive_if_due(void)
{
    uint64_t now = now_ns(), received = 0, burst;
    if (now < current->sync_due) return;
    do {
        burst = receive(now);
        received += burst;
#ifdef NETSTACKBENCH_FIXED
    } while (burst >= ETH_RX_BATCH && received < sync_rx_budget);
#else
    } while (burst >= ETH_RX_BATCH && received < SYNC_RX_BUDGET);
#endif
}
/* In a read or write, before it looks at the connection: iip may close it here. */
static inline void receive_between(void)
{
    current->work += SYNC_CALL;
    if (unlikely(current->work > SYNC_WORK)) receive_if_due();
}
ssize_t lem_read(int fd, void *buf, size_t len)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (len && !buf) return fail(EFAULT);
    if (!len) return 0;
    if (len > SSIZE_MAX) return fail(EINVAL);
    receive_between();
    if (!h->rx_head) return h->error ? fail(h->error) : h->eof ? 0 : fail(EAGAIN);
    size_t done = 0;
    while (h->rx_head && done < len) {
        struct rx_packet *p = h->rx_head;
        size_t n = p->length < len - done ? p->length : len - done;
        const void *src = p->mbuf ? rte_pktmbuf_read(p->mbuf, p->offset, n, (char *)buf + done)
                                  : p->data + p->offset;
        if (!src) { if (!done) return fail(EIO); break; }
        if (src != (char *)buf + done) memcpy((char *)buf + done, src, n);
        done += n; p->offset += n; p->length -= n;
        if (!p->length) {
            h->rx_head = p->next;
            if (!h->rx_head) h->rx_tail = NULL;
            rx_free(p);
        }
    }
    if (done && h->conn) {
        use_io(h);
        if (iip_tcp_rxbuf_consumed(current->engine.workspace, h->conn, (uint32_t)done, current->engine.opaque)) {
            if (!h->error) h->error = h->pending_error = EIO;
            queue_close(h);
        }
    }
    current->work += done;
    ready(h);
    return done;
}
static inline ssize_t write_packet(struct handle *h, const struct iovec *iov, size_t len)
{
    if (!len) return 0;
    receive_between();
    if (h->error) return fail(h->error);
    if (!h->conn || (h->conn->state != II_TCP_STATE_ESTABLISHED &&
                     h->conn->state != II_TCP_STATE_CLOSE_WAIT))
        return fail(EPIPE);
    if (h->tx_pending >= LEM_TX_LIMIT || tx_used(h->conn) >= LEM_TX_LIMIT || !capacity(h))
        return fail(EAGAIN);
    uint16_t opt = (II_CONF_TCP_OPT_TS_OK &&
                    (h->conn->flags & II_TCP_CONN_FLAGS_OPT_SET_TS)) ? 12 : 0;
    uint16_t payload = 0;
    if (ii_tcp_ipv4_ethernet_emss(h->conn, opt, &payload) != IIP_ERR_OK || !payload)
        return fail(EINVAL);
    use_io(h);
    struct rte_mbuf *m = dpdk_iip_ops_pkt_alloc(current->engine.opaque);
    if (!m) return fail(EAGAIN);
    /* Match iip's effective MSS so one write consumes one PB and stays on zero-copy TX. */
    size_t n = len < payload ? len : payload;
    char *dst = rte_pktmbuf_append(m, n);
    if (!dst) { rte_pktmbuf_free(m); return fail(ENOBUFS); }
    for (size_t left = n; left; ++iov) {
        size_t part = iov->iov_len < left ? iov->iov_len : left;
        if (!part) continue;
        memcpy(dst, iov->iov_base, part);
        dst += part;
        left -= part;
    }
    if (iip_tcp_send(current->engine.workspace, h->conn, &m, 1, current->engine.opaque)) {
        rte_pktmbuf_free(m);
        h->error = h->pending_error = EIO;
        queue_close(h);
        ready(h);
        return fail(EIO);
    }
    h->tx_pending++;
    current->work += n;
    ready(h);
    return n;
}
ssize_t lem_write(int fd, const void *buf, size_t len)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (len && !buf) return fail(EFAULT);
    if (len > SSIZE_MAX) return fail(EINVAL);
    return write_packet(h, &(struct iovec){(void *)buf, len}, len);
}
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags,
                     struct sockaddr *addr, socklen_t *addrlen)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (flags & ~MSG_DONTWAIT) return fail(EOPNOTSUPP);
    if (addr && !addrlen) return fail(EFAULT);
    ssize_t rc = lem_read(fd, buf, len);
    if (rc >= 0 && addr) address_out(&h->peer, addr, addrlen);
    return rc;
}
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (!msg || (msg->msg_iovlen && !msg->msg_iov)) return fail(EFAULT);
    if (flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL) || msg->msg_name ||
        msg->msg_namelen || msg->msg_controllen) return fail(EOPNOTSUPP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EINVAL);
    size_t total = 0;
    for (size_t i = 0; i < msg->msg_iovlen; ++i) {
        if (msg->msg_iov[i].iov_len && !msg->msg_iov[i].iov_base) return fail(EFAULT);
        if (msg->msg_iov[i].iov_len > (size_t)SSIZE_MAX - total) return fail(EINVAL);
        total += msg->msg_iov[i].iov_len;
    }
    return write_packet(h, msg->msg_iov, total);
}
int lem_socket_release(int fd, struct lem_socket_transfer **out)
{
    if (!out) return fail(EFAULT);
    *out = NULL;
    return lookup(fd) ? fail(EOPNOTSUPP) : -1;
}
int lem_socket_acquire(struct lem_socket_transfer *token)
{ (void)token; return fail(EOPNOTSUPP); }
int lem_socket_discard(struct lem_socket_transfer *token)
{ (void)token; return fail(EOPNOTSUPP); }
int lem_listen_postprocess(int fd)
{
    struct handle *h = lookup(fd);
    return !h ? -1 : h->kind == LISTENER ? 0 : fail(EINVAL);
}
int stack_exec_backend_listen(int fd, int eventfd, const struct stack_worker_config *config)
{
    (void)config;
    if (eventfd != -1) return fail(EINVAL);
    return lem_listen_postprocess(fd);
}
static struct native_base *owned_base(struct event_base *base)
{
    struct native_base *b = base ? base->evbase : NULL;
    if (!b || !current || b->owner != current) { fail(EPERM); return NULL; }
    return b;
}
void *lem_backend_init(struct event_base *base)
{
    if (!current || current->stopping) { fail(EPERM); return NULL; }
    struct native_base *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->base = base; b->owner = current;
    b->next = current->bases; current->bases = b;
    return b;
}
int lem_backend_add(struct event_base *base, evutil_socket_t fd,
                    short old, short events, void *fdinfo)
{
    (void)old; (void)fdinfo;
    struct native_base *b = owned_base(base);
    if (!b) return -1;
    if (events & ~(EV_READ | EV_WRITE | EV_CLOSED)) return fail(EOPNOTSUPP);
    struct handle *h = lookup(fd);
    if (!h) return -1;
    struct interest *i = h->interests;
    while (i && i->base != b) i = i->socket_next;
    if (!i) {
        i = calloc(1, sizeof(*i));
        if (!i) return -1;
        i->base = b; i->handle = h;
        i->socket_next = h->interests; h->interests = i;
        i->base_next = b->interests; b->interests = i;
    }
    i->events |= events;
    ready(h);
    return 0;
}
int lem_backend_del(struct event_base *base, evutil_socket_t fd,
                    short old, short events, void *fdinfo)
{
    (void)old; (void)fdinfo;
    struct native_base *b = owned_base(base);
    if (!b) return -1;
    if (fd < 0 || fd >= LEM_SLOTS) return fail(EBADF);
    struct handle *h = &current->handles[fd];
    struct interest *i = h->interests;
    while (i && i->base != b) i = i->socket_next;
    if (!i) return 0; /* Close already detached interests. */
    i->events &= ~events;
    if (!i->events) remove_interest(i);
    ready(h);
    return 0;
}
int lem_backend_dispatch(struct event_base *base, struct timeval *timeout)
{
    struct native_base *b = owned_base(base);
    if (!b) return -1;
    uint64_t deadline = UINT64_MAX, now = now_ns();
    if (timeout) {
        if (timeout->tv_sec < 0 || timeout->tv_usec < 0 || timeout->tv_usec >= 1000000 ||
            (uint64_t)timeout->tv_sec > (UINT64_MAX - now - 999999000ULL) / 1000000000ULL)
            return fail(EINVAL);
        deadline = now + (uint64_t)timeout->tv_sec * 1000000000ULL + timeout->tv_usec * 1000ULL;
    }
    do {
        receive(now);
        bool active = false;
        struct interest *i = b->ready;
        while (i) {
            struct interest *following = i->ready_next;
            short events = readiness(i->handle) & i->events;
            if (events) { evmap_io_active_(base, number(i->handle), events); active = true; }
            else unready(i);
            i = following;
        }
        if (active || deadline == now) return 0;
        now = now_ns();
    } while (now < deadline);
    return 0;
}
void lem_backend_dealloc(struct event_base *base)
{
    if (!base || !base->evbase) return;
    struct native_base *b = owned_base(base);
    if (!b) return;
    while (b->interests) remove_interest(b->interests);
    struct native_base **p = &current->bases;
    while (*p != b) p = &(*p)->next;
    *p = b->next;
    base->evbase = NULL;
    free(b);
}
int lem_backend_listener(struct event_base *base, int fd, struct stack_worker *worker)
{
    if (!owned_base(base)) return -errno;
    return stack_worker_listen_epoll(worker, fd, -1);
}

#ifdef LEM_IIP_SELFTEST
/* NIC-free regression of adapter bookkeeping and borrowed native mbuf lifetime.
 * Link with real libevent, DPDK and stack_exec_iip.c; no network mocks. */
#include <sched.h>
static void init_workspace_pools(struct iip_workspace *w)
{
    memset(w, 0, sizeof(*w));
    for (uint32_t i = 0; i < II_CONF_POOL_NUM_PB; ++i) w->pbs.queue[i] = i;
    for (uint32_t i = 0; i < II_CONF_POOL_NUM_TCP_CONN; ++i) w->tcp_conns.queue[i] = i;
}
static void intrinsic_options(void)
{
    int fd = lem_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert(fd >= 0);
    lookup(fd)->error = lookup(fd)->pending_error = EIO;
    static const int levels[] = {SOL_SOCKET, SOL_SOCKET, IPPROTO_TCP};
    static const int options[] = {SO_REUSEPORT, SO_RCVLOWAT, TCP_NODELAY};
    for (unsigned i = 0; i < 2; ++i) {
        int level = levels[i], option = options[i], value = -1;
        assert(option == SO_REUSEPORT || option == SO_RCVLOWAT);
        socklen_t len = sizeof(value);
        assert(!lem_getsockopt(fd, level, option, &value, &len));
        assert(value == 1 && len == sizeof(value));
        const int enabled[] = {1, 2, -7};
        for (unsigned j = 0; j < (option == SO_RCVLOWAT ? 1u : 3u); ++j) {
            assert(!lem_setsockopt(fd, level, option, &enabled[j], sizeof(int)));
            value = -1;
            len = sizeof(value) + 1;
            assert(!lem_getsockopt(fd, level, option, &value, &len));
            assert(value == 1 && len == sizeof(value));
        }
        const int unsupported_values[] = {0, -1, 2};
        for (unsigned j = 0; j < (option == SO_RCVLOWAT ? 3u : 1u); ++j) {
            value = unsupported_values[j];
            assert(lem_setsockopt(fd, level, option, &value, sizeof(value)) == -1 && errno == EOPNOTSUPP);
            assert(!lem_getsockopt(fd, level, option, &value, &len) && value == 1);
        }
        assert(lem_setsockopt(fd, level, option, NULL, sizeof(value)) == -1 && errno == EFAULT);
        assert(lem_setsockopt(fd, level, option, &value, sizeof(value) - 1) == -1 && errno == EINVAL);
        assert(lem_getsockopt(fd, level, option, NULL, &len) == -1 && errno == EFAULT);
        assert(lem_getsockopt(fd, level, option, &value, NULL) == -1 && errno == EFAULT);
        len = sizeof(value) - 1;
        assert(lem_getsockopt(fd, level, option, &value, &len) == -1 && errno == EINVAL);
        len = sizeof(value);
        const int invalid[] = {-1, LEM_SLOTS};
        for (unsigned j = 0; j < 2; ++j) {
            assert(lem_setsockopt(invalid[j], level, option, &value, len) == -1 && errno == EBADF);
            assert(lem_getsockopt(invalid[j], level, option, &value, &len) == -1 && errno == EBADF);
        }
        assert(lem_setsockopt(fd, (level == SOL_SOCKET ? IPPROTO_TCP : SOL_SOCKET), option, &value, len) == -1 && errno == ENOPROTOOPT);
        assert(lem_getsockopt(fd, (level == SOL_SOCKET ? IPPROTO_TCP : SOL_SOCKET), option, &value, &len) == -1 && errno == ENOPROTOOPT);
    }
    int value = 1;
    socklen_t len = sizeof(value);
    /* TCP_NODELAY toggles native Nagle (off by default). */
    assert(!lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) && !value && len == sizeof(value));
    const int nodelay_vals[] = {1, 2, -7, 0};
    for (unsigned j = 0; j < 4; ++j) {
        assert(!lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay_vals[j], sizeof(int)));
        value = -1;
        len = sizeof(value) + 1;
        assert(!lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len));
        assert(value == (nodelay_vals[j] != 0) && len == sizeof(value));
    }
    assert(lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, NULL, sizeof(value)) == -1 && errno == EFAULT);
    assert(lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value) - 1) == -1 && errno == EINVAL);
    assert(lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, NULL, &len) == -1 && errno == EFAULT);
    assert(lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, NULL) == -1 && errno == EFAULT);
    len = sizeof(value) - 1;
    assert(lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) == -1 && errno == EINVAL);
    len = sizeof(value);
    assert(lem_setsockopt(fd, SOL_SOCKET, TCP_NODELAY, &value, len) == -1 && errno == ENOPROTOOPT);
    assert(lem_getsockopt(fd, SOL_SOCKET, TCP_NODELAY, &value, &len) == -1 && errno == ENOPROTOOPT);
    /* Intrinsic option queries must not consume the pending socket error. */
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len) && value == EIO);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len) && !value);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) && value == SOCK_STREAM);
    value = 1;
    const int unsupported[] = {SO_REUSEADDR, SO_SNDBUF, SO_RCVBUF};
    for (unsigned i = 0; i < 3; ++i) {
        assert(lem_setsockopt(fd, SOL_SOCKET, unsupported[i], &value, len) == -1 && errno == ENOPROTOOPT);
        assert(lem_getsockopt(fd, SOL_SOCKET, unsupported[i], &value, &len) == -1 && errno == ENOPROTOOPT);
    }
    /* SPDK startup order: REUSEPORT, NODELAY, then abortive linger. */
    assert(!lem_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &value, sizeof(value)));
    assert(!lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)));
    struct linger linger = {1, 0}, got;
    assert(!lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    len = sizeof(got);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &got, &len));
    assert(got.l_onoff == 1 && !got.l_linger && len == sizeof(got));
    assert(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, NULL, sizeof(linger)) == -1 && errno == EFAULT);
    assert(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger) - 1) == -1 && errno == EINVAL);
    linger.l_linger = 2;
    assert(lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == -1 && errno == EOPNOTSUPP);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &got, &len));
    assert(got.l_onoff == 1 && !got.l_linger);
    linger.l_onoff = 0;
    assert(!lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &got, &len));
    assert(!got.l_onoff && got.l_linger == 2);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8081)};
    assert(!lem_bind(fd, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!lem_listen(fd, 8));
    int duplicate = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(duplicate >= 0);
    assert(!lem_setsockopt(duplicate, SOL_SOCKET, SO_REUSEPORT, &value, sizeof(value)));
    assert(lem_bind(duplicate, (struct sockaddr *)&addr, sizeof(addr)) == -1 && errno == EADDRINUSE);
    assert(!lem_close(duplicate));
    assert(!lem_close(fd));
    for (unsigned i = 0; i < 3; ++i) {
        len = sizeof(value);
        assert(lem_setsockopt(fd, levels[i], options[i], &value, len) == -1 && errno == EBADF);
        assert(lem_getsockopt(fd, levels[i], options[i], &value, &len) == -1 && errno == EBADF);
    }
}

/* Only the NIC sink is substituted: native TCP, allocation and callbacks run.
 * Small batches stay below DPDK's eager ETH_TX_BATCH flush threshold. */
static unsigned shutdown_resets[2];
static int selftest_flush(void *opaque)
{
    struct io_opaque *io = ((void **)opaque)[0];
    for (unsigned i = 0; i < io->eth.tx.cnt; ++i) {
        struct rte_mbuf *m = io->eth.tx.m[i];
        const uint8_t *data = rte_pktmbuf_mtod(m, const uint8_t *);
        const struct rte_ipv4_hdr *ip = (const void *)(data + II_ETH_HDR_LEN);
        const struct rte_tcp_hdr *tcp = (const void *)(data + II_ETH_HDR_LEN + (ip->version_ihl & 0x0fU) * 4U);
        shutdown_resets[io->portid] += !!(tcp->tcp_flags & RTE_TCP_RST_FLAG);
        assert(!rte_ipv4_cksum(ip));
        rte_pktmbuf_free(m);
    }
    io->eth.tx.cnt = 0;
    return 0;
}
static void shutdown_tick(struct iip_workspace *w, void *opaque)
{
    uint32_t t[3];
    iip_ops_util_now_ns(t, opaque);
    w->now_ms = t[1] * 1000UL + t[2] / 1000000UL;
}
static void shutdown_poll(unsigned port)
{
    current->engine.opaque[0] = &io_opaque[0][port];
    shutdown_tick(current->engine.workspace, current->engine.opaque);
    uint32_t next;
    iip_run(current->engine.workspace, NULL, 0, &next, current->engine.opaque);
    __app_loop(current->engine.workspace, ports_eth_addr[port].addr_bytes,
               ip4_addr_be[port], &next, current->engine.opaque);
}
static void shutdown_peer(unsigned port, unsigned peer, uint32_t seq, uint32_t ack,
                          uint8_t flags, const char *payload)
{
    void *opaque = current->engine.opaque;
    ((void **)opaque)[0] = &io_opaque[0][port];
    shutdown_tick(current->engine.workspace, opaque);
    struct rte_mbuf *m = dpdk_iip_ops_pkt_alloc(opaque);
    assert(m);
    unsigned len = payload ? strlen(payload) : 0;
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + len);
    assert(data);
    memset(data, 0, 54 + len);
    uint8_t peer_mac[] = {2, 0, 0, 0, 0, 9};
    memcpy(data, ports_eth_addr[port].addr_bytes, 6);
    memcpy(data + 6, peer_mac, 6);
    data[12] = 0x08;
    struct rte_ipv4_hdr *ip = (void *)(data + 14);
    struct rte_tcp_hdr *tcp = (void *)(data + 34);
    ip->version_ihl = 0x45;
    ip->total_length = htons(40 + len);
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_TCP;
    ip->src_addr = htonl(0x0a000009);
    ip->dst_addr = ip4_addr_be[port];
    tcp->src_port = htons(peer);
    tcp->dst_port = htons(8080);
    tcp->sent_seq = htonl(seq);
    tcp->recv_ack = htonl(ack);
    tcp->data_off = 0x50;
    tcp->tcp_flags = flags;
    tcp->rx_win = htons(65535);
    if (len) memcpy(data + 54, payload, len);
    ip->hdr_checksum = rte_ipv4_cksum(ip);
    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
    struct rte_mbuf *packets[] = {m};
    uint32_t next;
    iip_run(current->engine.workspace, packets, 1, &next, opaque);
}
static struct ii_tcp_conn *shutdown_syn(unsigned port, unsigned peer)
{
    shutdown_peer(port, peer, 100, 0, RTE_TCP_SYN_FLAG, NULL);
    struct iip_workspace *w = current->engine.workspace;
    struct ii_tcp_conn *c = NULL;
    for (uint16_t i = 0; i < w->tcp.used_conns.cnt; ++i) {
        struct ii_tcp_conn *cand = &w->tcp_conns.array[w->tcp.used_conns.conn_id[i]];
        if (cand->dst_port == peer) { c = cand; break; }
    }
    assert(c && c->state == II_TCP_STATE_SYN_RECVD && !c->opaque);
    assert(c->buf.capacity == (rx_capacity ? rx_capacity : IIP_CONF_TCP_RX_BUF_CAPACITY));
    return c;
}
static void shutdown_case(bool graceful, bool reserve)
{
    assert(!current);
    current = calloc(1, sizeof(*current));
    assert(current);
    for (int i = 0; i < LEM_SLOTS; ++i) current->handles[i].next_free = i + 1;
    current->handles[LEM_SLOTS - 1].next_free = -1;
    for (int i = 0; i < NUM_NETSTACK_TCP_CONN; ++i) current->orphans[i].next_free = i + 1;
    current->orphans[NUM_NETSTACK_TCP_CONN - 1].next_free = -1;
    iip_dpdk_engine_init(&current->engine, NULL);
    struct iip_workspace *w = current->engine.workspace;
    for (unsigned port = 0; port < 2; ++port) {
        io_opaque[0][port] = (struct io_opaque){.portid = port};
        ip4_addr_be[port] = htonl(0x0a000001 + port);
        memcpy(ports_eth_addr[port].addr_bytes, "\2\0\0\0\0\1", 6);
        ports_eth_addr[port].addr_bytes[5] += port;
        io_opaque[0][port].ipv4_addr_be = ip4_addr_be[port];
        memcpy(io_opaque[0][port].ethernet_addr, ports_eth_addr[port].addr_bytes, 6);
        shutdown_resets[port] = 0;
    }
    int listener = lem_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(listener >= 0 && !lem_bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!lem_listen(listener, 8));
    struct ii_tcp_conn *c = shutdown_syn(0, 12000);
    int fillers[LEM_SLOTS], filled = 0;
    if (reserve)
        while ((fillers[filled] = lem_socket(AF_INET, SOCK_STREAM, 0)) >= 0) ++filled;
    shutdown_peer(0, 12000, 101, c->seq, RTE_TCP_ACK_FLAG, NULL);
    struct handle *h = c->opaque;
    assert(h && h->conn == c && !h->linger.l_onoff);
    if (reserve) {
        assert(h->orphan);
        while (filled) assert(!lem_close(fillers[--filled]));
    } else {
        assert(lem_accept(listener, NULL, NULL) == number(h));
    }
    if (graceful) {
        shutdown_peer(0, 12000, 101, c->seq, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, "last");
        assert(c->state == II_TCP_STATE_CLOSE_WAIT && h->eof);
        char tail[8] = {0};
        assert(lem_read(number(h), tail, sizeof(tail)) == 4 && !memcmp(tail, "last", 4));
        assert(lem_read(number(h), tail, sizeof(tail)) == 0);
        assert(!lem_close(number(h)));
        shutdown_poll(0);
        assert(c->state == II_TCP_STATE_LAST_ACK);
        shutdown_poll(0);
        shutdown_peer(0, 12000, 106, c->seq, RTE_TCP_ACK_FLAG, NULL);
        shutdown_poll(0);
        assert(!h->conn && h->kind == FREE && !shutdown_resets[0]);
    } else {
        if (!reserve) {
            shutdown_peer(0, 12000, 101, c->seq, RTE_TCP_ACK_FLAG, "abcdef");
            char bytes[2];
            assert(lem_read(number(h), bytes, 2) == 2 && !memcmp(bytes, "ab", 2));
            assert(h->rx_head); /* Partial RX must be discarded by normal close. */
            assert(lem_write(number(h), "pending", 7) == 7);
            assert(!lem_close(number(h)));
        }
        shutdown_poll(0);
        shutdown_poll(0); /* Send the deferred LEM FIN before its peer ACK. */
        assert(c->state == II_TCP_STATE_FIN_WAIT1);
        shutdown_peer(0, 12000, reserve ? 101 : 107, c->seq, RTE_TCP_ACK_FLAG, NULL);
        assert(c->state == II_TCP_STATE_FIN_WAIT2 && h->kind == CLOSING);
        assert(!h->rx_head && !h->linger.l_onoff);
        shutdown_poll(0);
        assert(iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
        assert(!shutdown_resets[0] && h->conn == c); /* Graceful drain cannot finish. */
        struct handle *pending = NULL;
        if (!reserve) {
            struct ii_tcp_conn *other = shutdown_syn(1, 12002);
            shutdown_peer(1, 12002, 101, other->seq, RTE_TCP_ACK_FLAG, NULL);
            pending = other->opaque; /* Still on the listener's accept list. */
            assert(pending && pending->kind == CONNECTION && pending->conn == other);
            assert(!lem_close(listener));
            listener = -1;
            assert(pending->kind == CLOSING); /* Deferred close / unsent FIN. */
        }
        assert(abort_remaining() == -EPERM); /* Not a steady-state policy. */
        current->stopping = true;
        unsigned core = current->engine.lcore_id;
        current->engine.lcore_id = RTE_MAX_LCORE;
        assert(abort_remaining() == -EPERM);
        current->engine.lcore_id = core;
        h->io = NULL;
        assert(abort_remaining() == -EINVAL);
        if (!reserve) {
            struct owner *owner = current;
            owners[core] = owner;
            uint64_t start = now_ns();
            assert(stack_exec_backend_thread_fini() == -EINVAL);
            assert(now_ns() - start >= 5000000000ULL && now_ns() - start < 10000000000ULL);
            assert(!current && owners[core] == owner && owner->engine.workspace == w);
            assert(h->conn == c && c->state == II_TCP_STATE_FIN_WAIT2);
            current = owner; /* Test-only recovery; production retains the failed owner. */
        }
        h->io = &io_opaque[0][1];
        assert(abort_remaining() == -EINVAL); /* Wrong port must not reset on port 1. */
        h->io = &io_opaque[0][0];
        c->opaque = NULL;
        assert(abort_remaining() == -EINVAL);
        c->opaque = h;
        uint8_t state = c->state;
        c->state = II_TCP_STATE_LAST_ACK + 1;
        assert(abort_remaining() == -EINVAL);
        c->state = state;
        /* Actual mbuf allocation failure keeps the connection live. */
        unsigned available_pb = free_pbs(w);
        struct rte_mbuf *held[256];
        unsigned n = 0;
        while ((held[n] = rte_pktmbuf_alloc(pktmbuf_pool[0]))) ++n;
        assert(abort_remaining() == -ENOMEM && h->conn == c && c->state == state);
        assert(iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
        assert(free_pbs(w) == available_pb);
        while (n) rte_pktmbuf_free(held[--n]);
        if (reserve) queue_close(h);
        current->engine.opaque[0] = &io_opaque[0][1];
        assert(!abort_remaining());
        assert(io_opaque[0][1].eth.tx.cnt == (pending ? 1 : 0));
        if (pending) assert(pending->conn->state == II_TCP_STATE_CLOSED);
        assert(c->state == II_TCP_STATE_CLOSED && h->conn == c && h->kind == CLOSING);
        assert(io_opaque[0][0].eth.tx.cnt == 1);
        const uint8_t *rst = rte_pktmbuf_mtod(io_opaque[0][0].eth.tx.m[0], const uint8_t *);
        const struct rte_ipv4_hdr *rip = (const void *)(rst + II_ETH_HDR_LEN);
        const struct rte_tcp_hdr *rtcp = (const void *)(rst + II_ETH_HDR_LEN + II_IPV4_HDR_LEN_MINIMAL);
        assert((rtcp->tcp_flags & (RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG)) == (RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG));
        assert(ntohl(rtcp->sent_seq) == c->sent_seq && ntohl(rtcp->recv_ack) == c->ack_seq);
        assert(rip->src_addr == ip4_addr_be[0]);
        assert(!abort_remaining() && io_opaque[0][0].eth.tx.cnt == 1);
        assert(iip_dpdk_engine_destroy(&current->engine) == -EBUSY); /* Callback still owed. */
        shutdown_poll(0);
        shutdown_poll(1);
        assert(h->kind == FREE && !h->conn && shutdown_resets[0] == 1);
        assert(shutdown_resets[1] == (pending ? 1u : 0u) && !h->linger.l_onoff);
        if (pending) assert(pending->kind == FREE && !pending->conn);
        assert(!abort_remaining()); /* No stale native handle after callback. */
    }
    if (listener >= 0) assert(!lem_close(listener));
    assert(free_pbs(w) == II_CONF_POOL_NUM_PB && rte_mempool_full(pktmbuf_pool[0]));
    assert(!current->closing && !current->rx_count && !current->bases);
    unsigned free_count = 0, orphan_count = 0;
    for (int i = current->free_head; i >= 0; i = current->handles[i].next_free)
        assert(current->handles[i].kind == FREE && ++free_count <= LEM_SLOTS);
    for (int i = current->orphan_free; i >= 0; i = current->orphans[i].next_free)
        assert(current->orphans[i].kind == FREE && ++orphan_count <= NUM_NETSTACK_TCP_CONN);
    assert(free_count == LEM_SLOTS && orphan_count == NUM_NETSTACK_TCP_CONN);
    /* An unrepresented native half-open remains busy: no generic native teardown. */
    current->stopping = false;
    int probe_listener = lem_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert(probe_listener >= 0 && !lem_bind(probe_listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!lem_listen(probe_listener, 8));
    struct ii_tcp_conn *unowned = shutdown_syn(0, 12001);
    assert(!lem_close(probe_listener));
    current->stopping = true;
    assert(!abort_remaining() && iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
    shutdown_peer(0, 12001, unowned->seq_next_expected, unowned->seq, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG, NULL);
    assert(!w->tcp.used_conns.cnt);
    /* Fragment ownership is likewise left to the native engine. */
    w->ipv4_frag[0].cnt = 1;
    assert(!abort_remaining() && iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
    if (reserve) {
        struct owner *owner = current;
        owners[rte_lcore_id()] = owner;
        uint64_t start = now_ns();
        assert(stack_exec_backend_thread_fini() == -EBUSY);
        assert(now_ns() - start >= 6000000000ULL && now_ns() - start < 11000000000ULL);
        assert(!current && owners[rte_lcore_id()] == owner && owner->engine.workspace == w);
        assert(w->ipv4_frag[0].cnt == 1);
        current = owner;
    }
    w->ipv4_frag[0].cnt = 0;
    owners[rte_lcore_id()] = current;
    assert(!stack_exec_backend_thread_fini());
    assert(!current && !owners[rte_lcore_id()] && !iip_dpdk_engine_active[rte_lcore_id()]);
}
/* Calls of the common ring's count: none when this lcore's cache decides, one
 * when the ring with it does, one more by each rte_mempool_avail_count(). */
static rte_mempool_get_count ring_count;
static unsigned ring_counts;
static unsigned counted_ring_count(const struct rte_mempool *pool)
{
    ++ring_counts;
    return ring_count(pool);
}
/* A pool's free mbufs: `own` in this lcore's cache, `ring` in the common ring
 * and `other` in another lcore's cache. The rest is taken. */
static void lay_mbufs(struct rte_mempool *pool, unsigned own, unsigned ring, unsigned other)
{
    static void *all[1023];
    static unsigned taken;
    struct rte_mempool_cache *mine = rte_mempool_default_cache(pool, rte_lcore_id());
    struct rte_mempool_cache *theirs = rte_mempool_default_cache(pool, rte_lcore_id() + 1);
    assert(mine && theirs && pool->size == RTE_DIM(all) && own + ring + other <= pool->size);
    rte_mempool_cache_flush(mine, pool);
    rte_mempool_cache_flush(theirs, pool);
    if (taken) rte_mempool_generic_put(pool, all, taken, NULL);
    assert(!rte_mempool_generic_get(pool, all, pool->size, NULL) && !rte_mempool_avail_count(pool));
    taken = pool->size;
    if (own) rte_mempool_generic_put(pool, &all[taken -= own], own, mine);
    if (ring) rte_mempool_generic_put(pool, &all[taken -= ring], ring, NULL);
    if (other) rte_mempool_generic_put(pool, &all[taken -= other], other, theirs);
    assert(mine->len == own && theirs->len == other);
    assert(rte_mempool_avail_count(pool) == own + ring + other);
}
/* Admission counts every free mbuf, wherever it lies, and reads no more of the
 * pool than it takes to know that there are enough. */
static void mbuf_reserve(void)
{
    struct iip_workspace *w = calloc(1, sizeof(*w));
    struct rte_mempool *saved = pktmbuf_pool[0], *pool;
    pktmbuf_pool[0] = pool = rte_pktmbuf_pool_create("lem-iip-reserve", 1023, 256, 0,
                                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct io_opaque io = { 0 };
    uint8_t mac[6] = {2, 0, 0, 0, 0, 1};
    assert(!current && w && pool);
    init_workspace_pools(w);
    current = calloc(1, sizeof(*current));
    assert(current);
    for (int i = 0; i < LEM_SLOTS; ++i) current->handles[i].next_free = i + 1;
    current->handles[LEM_SLOTS - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    void *opaque = current->engine.opaque;
    struct ii_tcp_conn *conn = NULL;
    assert(ii_alloc_tcp_conn(&w->tcp_conns, &conn) == IIP_ERR_OK);
    ii_ipv4_tcp_conn_init(w, conn, mac, htonl(0x0a000001), htons(8080), mac, htonl(0x0a000009),
                          htons(12003), 0);
    conn->state = II_TCP_STATE_ESTABLISHED;
    struct handle *h = allocate(CONNECTION);
    assert(h);
    int fd = number(h);
    h->conn = conn;
    conn->opaque = h;
    h->io = &io;
    struct rte_mempool_ops *ops = rte_mempool_get_ops(pool->ops_index);
    ring_count = ops->get_count;
    ops->get_count = counted_ring_count;
    const unsigned parts[] = {0, 1, 7, 32, 63, 64, 65, 66, 67, 70};
    unsigned cases = 0;
    for (unsigned total = 62; total <= 70; ++total)
        for (unsigned i = 0; i < RTE_DIM(parts); ++i)
            for (unsigned j = 0; j < RTE_DIM(parts); ++j) {
                unsigned own = parts[i], ring = parts[j], sent = 0;
                /* A write takes one mbuf, never from another lcore's cache. */
                if (own + ring > total || own + ring < 6) continue;
                lay_mbufs(pool, own, ring, total - own - ring);
                assert(capacity(h) == (total > 64));
                while (lem_write(fd, "x", 1) == 1) ++sent;
                unsigned expect = total > 64 ? total - 64 : 0;
                if (expect > LEM_TX_LIMIT) expect = LEM_TX_LIMIT;
                assert(errno == EAGAIN && sent == expect);
                assert(h->tx_pending == sent && rte_mempool_avail_count(pool) == total - sent);
                while (ii_pb_ring_num_used(&conn->tx_ring)) {
                    uint16_t idx;
                    assert(ii_pb_ring_pull(&conn->tx_ring, &idx) == IIP_ERR_OK);
                    on_tcp_acked(conn);
                    assert(ii_free_pb_and_pkt(w, &w->pbs.array[idx], opaque) == IIP_ERR_OK);
                }
                assert(!h->tx_pending && rte_mempool_avail_count(pool) == total);
                ++cases;
            }
    /* What a check reads: this lcore's cache alone, the ring with it once, and
     * only when both are not enough the other caches. */
    const unsigned places[][4] = {{65, 0, 0, 0}, {64, 1, 100, 1}, {0, 65, 0, 1}, {32, 32, 1, 2}, {32, 32, 0, 2}};
    for (unsigned i = 0; i < RTE_DIM(places); ++i) {
        const unsigned *n = places[i];
        lay_mbufs(pool, n[0], n[1], n[2]);
        ring_counts = 0;
        assert(capacity(h) == (n[0] + n[1] + n[2] > 64) && ring_counts == n[3]);
    }
    ops->get_count = ring_count;
    lay_mbufs(pool, 0, pool->size, 0);
    h->conn = NULL;
    assert(!lem_close(fd));
    assert(ii_free_tcp_conn(&w->tcp_conns, conn) == IIP_ERR_OK);
    assert(free_pbs(w) == II_CONF_POOL_NUM_PB && rte_mempool_full(pool));
    rte_mempool_free(pool);
    pktmbuf_pool[0] = saved;
    free(current);
    current = NULL;
    free(w);
    printf("mbuf reserve: %u places of 62 to 70 free mbufs admit the same writes, and the full count is read near the limit alone\n", cases);
}

int main(void)
{
    cpu_set_t cpus;
    assert(!sched_getaffinity(0, sizeof(cpus), &cpus));
    int cpu = 0;
    while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &cpus)) ++cpu;
    assert(cpu < CPU_SETSIZE);
    char mapping[32];
    snprintf(mapping, sizeof(mapping), "0@%d", cpu);
    char *args[] = { "lem-iip-check", "--lcores", mapping, "--no-pci",
        "--no-huge", "--no-shconf", "--no-telemetry", NULL };
    assert(rte_eal_init(7, args) >= 0);
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("lem-iip-rx-check", 127, 0, 0,
                                           RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert(pktmbuf_pool[0]);
    struct owner *w = calloc(1, sizeof(*w));
    struct iip_workspace *workspace = calloc(1, sizeof(*workspace));
    assert(w && workspace);
    init_workspace_pools(workspace);
    current = w;
    w->engine.lcore_id = rte_lcore_id();
    for (int i = 0; i < LEM_SLOTS; ++i) w->handles[i].next_free = i + 1;
    w->handles[LEM_SLOTS - 1].next_free = -1;
    intrinsic_options();
    /* SPDK listener setup followed by a native accepted callback. */
    int listener_fd = lem_socket(AF_INET, SOCK_STREAM, 0), enabled = 1;
    assert(listener_fd >= 0);
    assert(!lem_setsockopt(listener_fd, SOL_SOCKET, SO_REUSEPORT, &enabled, sizeof(enabled)));
    assert(!lem_setsockopt(listener_fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)));
    struct linger listener_linger = {1, 0};
    assert(!lem_setsockopt(listener_fd, SOL_SOCKET, SO_LINGER, &listener_linger, sizeof(listener_linger)));
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(!lem_bind(listener_fd, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!lem_listen(listener_fd, 512));
    assert(!lem_fcntl(listener_fd, F_SETFL, lem_fcntl(listener_fd, F_GETFL) | O_NONBLOCK));
    struct io_opaque io = { .socketid = 0 };
    w->engine.workspace = workspace;
    w->engine.opaque[0] = &io;
    void *opaque = w->engine.opaque;
    struct ii_tcp_conn *conn = NULL;
    assert(ii_alloc_tcp_conn(&workspace->tcp_conns, &conn) == IIP_ERR_OK);
    uint8_t mac[6] = {2, 0, 0, 0, 0, 1};
    ii_ipv4_tcp_conn_init(workspace, conn, mac, 0, addr.sin_port, mac, htonl(0x0a000009), htons(12000), 0);
    conn->state = II_TCP_STATE_ESTABLISHED;
    assert(!on_tcp_accepted(conn, opaque));
    struct handle *h = conn->opaque;
    assert(h && (conn->flags & II_TCP_CONN_FLAGS_NAGLE_DISABLED));
    int fd = number(h);
    assert(lem_accept(listener_fd, NULL, NULL) == fd);
    assert(!lem_close(listener_fd));
    enabled = 0;
    socklen_t option_len = sizeof(enabled);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &enabled, &option_len) && enabled == 1);
    assert(!lem_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, &option_len) && enabled == 1);
    enabled = 0;
    assert(!lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)));
    assert(!(conn->flags & II_TCP_CONN_FLAGS_NAGLE_DISABLED));
    enabled = 1;
    assert(!lem_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)));
    assert(conn->flags & II_TCP_CONN_FLAGS_NAGLE_DISABLED);
    /* SPDK accept setup: nonblocking fd, inherited linger, low water 1. */
    int flags = lem_fcntl(fd, F_GETFL, 0);
    assert(flags >= 0 && !lem_fcntl(fd, F_SETFL, flags | O_NONBLOCK));
    struct linger accepted_linger;
    socklen_t linger_len = sizeof(accepted_linger);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_LINGER, &accepted_linger, &linger_len));
    assert(accepted_linger.l_onoff == 1 && !accepted_linger.l_linger);
    assert(!lem_setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &enabled, sizeof(enabled)));
    enabled = 0;
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &enabled, &option_len) && enabled == 1);
    struct event_base base = { 0 }, other = { 0 };
    base.evbase = lem_backend_init(&base);
    other.evbase = lem_backend_init(&other);
    assert(base.evbase && other.evbase);
    assert(!lem_backend_add(&base, fd, 0, EV_READ, NULL));
    assert(!lem_backend_add(&other, fd, 0, EV_WRITE, NULL));
    assert(!((struct native_base *)base.evbase)->ready);
    assert(((struct native_base *)other.evbase)->ready);
    current = NULL;
    assert(lem_backend_add(&base, fd, 0, EV_READ, NULL) == -1 && errno == EPERM);
    current = w;
    /* Single-packet trimmed RX: zero-copy clone + byte credit batching. */
    struct rte_mbuf *m = rte_pktmbuf_alloc(pktmbuf_pool[0]);
    assert(m);
    unsigned header = II_ETH_HDR_LEN + II_IPV4_HDR_LEN_MINIMAL + II_TCP_HDR_LEN_MINIMAL;
    uint8_t *data = (void *)rte_pktmbuf_append(m, header + 6);
    assert(data);
    memset(data, 0, header + 6);
    data[II_ETH_HDR_LEN] = 0x45;
    data[II_ETH_HDR_LEN + 2] = 0;
    data[II_ETH_HDR_LEN + 3] = 46;
    memcpy(data + header, "abcdef", 6);
    struct ii_pb pb = { 0 };
    pb.cnt = 1;
    pb.part_pkt[0].p = m;
    memcpy(pb.part_pkt[0].head, data, header);
    pb.part_pkt[0].head_len = header;
    pb.tcp.flags = 5U << 12;
    pb.tcp.payload_len = 6;
    pb.tcp.inc_head = 1;
    pb.tcp.dec_tail = 1;
    conn->buf.used += 4;
    assert(!on_tcp_payload(conn, &pb, opaque));
    assert(conn->buf.used == 4 && w->rx_count == 1);
    assert(rte_mbuf_refcnt_read(m) == 2);
    rte_pktmbuf_free(m); /* Native owner releases its borrowed original. */
    char buffer[8] = { 0 };
    assert(lem_read(fd, buffer, 2) == 2 && !memcmp(buffer, "bc", 2));
    assert(conn->buf.adv_cnt == 2 && w->rx_count == 1);
    assert(lem_read(fd, buffer, sizeof(buffer)) == 2 && !memcmp(buffer, "de", 2));
    assert(conn->buf.adv_cnt == 4 && !w->rx_count);
    assert(!((struct native_base *)base.evbase)->ready);
    assert(lem_read(fd, buffer, 1) == -1 && errno == EAGAIN);
    /* Two-fragment IPv4 RX payload with inc_head/dec_tail. */
    struct rte_mbuf *f0 = rte_pktmbuf_alloc(pktmbuf_pool[0]);
    struct rte_mbuf *f1 = rte_pktmbuf_alloc(pktmbuf_pool[0]);
    assert(f0 && f1);
    uint8_t *d0 = (void *)rte_pktmbuf_append(f0, header + 4);
    uint8_t *d1 = (void *)rte_pktmbuf_append(f1, II_ETH_HDR_LEN + II_IPV4_HDR_LEN_MINIMAL + 4);
    assert(d0 && d1);
    memset(d0, 0, header + 4);
    memset(d1, 0, II_ETH_HDR_LEN + II_IPV4_HDR_LEN_MINIMAL + 4);
    d0[II_ETH_HDR_LEN] = 0x45; d0[II_ETH_HDR_LEN + 3] = 44;
    memcpy(d0 + header, "WXYZ", 4);
    d1[II_ETH_HDR_LEN] = 0x45; d1[II_ETH_HDR_LEN + 3] = 24;
    memcpy(d1 + II_ETH_HDR_LEN + II_IPV4_HDR_LEN_MINIMAL, "0123", 4);
    struct ii_pb fpb = { 0 };
    fpb.cnt = 2;
    fpb.part_pkt[0].p = f0; memcpy(fpb.part_pkt[0].head, d0, header); fpb.part_pkt[0].head_len = header;
    fpb.part_pkt[1].p = f1; memcpy(fpb.part_pkt[1].head, d1, II_ETH_HDR_LEN + II_IPV4_HDR_LEN_MINIMAL);
    fpb.part_pkt[1].head_len = II_ETH_HDR_LEN + II_IPV4_HDR_LEN_MINIMAL;
    fpb.tcp.flags = 5U << 12;
    fpb.tcp.payload_len = 8;
    fpb.tcp.inc_head = 2;
    fpb.tcp.dec_tail = 1;
    conn->buf.used += 5;
    assert(!on_tcp_payload(conn, &fpb, opaque));
    assert(!w->rx_count);
    rte_pktmbuf_free(f0);
    rte_pktmbuf_free(f1);
    assert(lem_read(fd, buffer, sizeof(buffer)) == 5 && !memcmp(buffer, "YZ012", 5));
    assert(conn->buf.adv_cnt == 9);
    /* A real clone allocation failure must remain terminal after SO_ERROR is
     * consumed. Drive only the between-run hook: no NIC poll or transmit. */
    m = rte_pktmbuf_alloc(pktmbuf_pool[0]);
    assert(m);
    data = (void *)rte_pktmbuf_append(m, header + 6);
    assert(data);
    memset(data, 0, header + 6);
    data[II_ETH_HDR_LEN] = 0x45;
    data[II_ETH_HDR_LEN + 3] = 46;
    pb.part_pkt[0].p = m;
    memcpy(pb.part_pkt[0].head, data, header);
    pb.tcp.inc_head = pb.tcp.dec_tail = 0;
    struct rte_mbuf *held[127];
    unsigned held_count = 0;
    while ((held[held_count] = rte_pktmbuf_alloc(pktmbuf_pool[0]))) {
        assert(++held_count < 127);
    }
    assert(!rte_mempool_avail_count(pktmbuf_pool[0]));
    assert(!w->rx_count && !h->error);
    conn->buf.used += 6;
    assert(!on_tcp_payload(conn, &pb, opaque));
    assert(h->error == ENOBUFS && h->pending_error == ENOBUFS);
    assert(!h->rx_head && !w->rx_count && rte_mbuf_refcnt_read(m) == 1);
    assert(h->close_queued && w->closing == h && !h->close_next);
    assert(readiness(h) == (EV_READ | EV_WRITE | EV_CLOSED));
    assert(((struct native_base *)base.evbase)->ready);
    assert(((struct native_base *)other.evbase)->ready);
    int error = -1;
    socklen_t error_len = sizeof(error) - 1;
    assert(lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) == -1 && errno == EINVAL);
    assert(h->pending_error == ENOBUFS);
    error_len = sizeof(error);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len));
    assert(error == ENOBUFS && error_len == sizeof(error));
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len));
    assert(!error && h->error == ENOBUFS);
    assert(readiness(h) == (EV_READ | EV_CLOSED));
    assert(((struct native_base *)base.evbase)->ready);
    assert(!((struct native_base *)other.evbase)->ready);
    assert(lem_write(fd, "x", 1) == -1 && errno == ENOBUFS);
    assert(lem_read(fd, buffer, 1) == -1 && errno == ENOBUFS);

    /* Deferred FIN waits for both free PBs (> 64) and combined TX ring (< 7). */
    workspace->pbs.used_cnt = II_CONF_POOL_NUM_PB - 64;
    uint32_t next;
    for (unsigned i = 0; i < 2; ++i) {
        __app_loop(workspace, conn->src_mac, htonl(conn->src_ip[0]), &next, opaque);
        assert(!next && h->close_queued && w->closing == h);
        assert(conn->state == II_TCP_STATE_ESTABLISHED && !tx_used(conn));
    }
    while (held_count) rte_pktmbuf_free(held[--held_count]);
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 126);
    /* RX and writes stay terminal even after mbuf pressure is relieved. */
    conn->buf.used += 6;
    assert(!on_tcp_payload(conn, &pb, opaque));
    assert(!h->rx_head && !w->rx_count && rte_mbuf_refcnt_read(m) == 1);
    assert(!h->pending_error && h->error == ENOBUFS);
    __app_loop(workspace, conn->src_mac, htonl(conn->src_ip[0]), &next, opaque);
    assert(h->close_queued && w->closing == h && !tx_used(conn));
    workspace->pbs.used_cnt = II_CONF_POOL_NUM_PB - 65;
    assert(capacity(h));
    /* Full 7-slot combined ring also defers FIN. */
    conn->sent_ring.head = LEM_TX_LIMIT;
    __app_loop(workspace, conn->src_mac, htonl(conn->src_ip[0]), &next, opaque);
    assert(h->close_queued && w->closing == h && conn->state == II_TCP_STATE_ESTABLISHED);
    conn->sent_ring.head = 0;
    assert(lem_write(fd, "x", 1) == -1 && errno == ENOBUFS);
    uint32_t seq = conn->seq;
    __app_loop(workspace, conn->src_mac, htonl(conn->src_ip[0]), &next, opaque);
    assert(!h->close_queued && !w->closing && !h->close_next);
    assert(conn->state == II_TCP_STATE_FIN_WAIT1);
    assert(ii_pb_ring_num_used(&conn->tx_ring) == 1);
    assert(conn->seq == seq + 1 && conn->fin_ack_seq == conn->seq);
    assert(free_pbs(workspace) == 64);
    for (unsigned i = 0; i < 2; ++i) {
        __app_loop(workspace, conn->src_mac, htonl(conn->src_ip[0]), &next, opaque);
        assert(ii_pb_ring_num_used(&conn->tx_ring) == 1 && conn->seq == seq + 1 && free_pbs(workspace) == 64);
    }
    uint16_t fin_idx;
    assert(ii_pb_ring_pull(&conn->tx_ring, &fin_idx) == IIP_ERR_OK);
    struct ii_pb *fin = &workspace->pbs.array[fin_idx];
    assert((fin->tcp.flags & (II_TCP_FLAG_FIN | II_TCP_FLAG_ACK)) == (II_TCP_FLAG_FIN | II_TCP_FLAG_ACK));
    assert(!fin->tcp.payload_len);
    assert(ii_free_pb(&workspace->pbs, fin) == IIP_ERR_OK);
    assert(free_pbs(workspace) == 65);
    rte_pktmbuf_free(m);
    assert(rte_mempool_full(pktmbuf_pool[0]));
    /* iip closes a connection whose peer stopped answering without a FIN: an
     * error for reads, writes and SO_ERROR, unless one was there before. */
    conn->state = II_TCP_STATE_CLOSED;
    conn->retrans_cnt = conn->retrans_r2;
    conn->acked_seq = 100;
    conn->sent_seq = 107;
    assert(!on_tcp_closed(conn));
    assert(!h->conn && !conn->opaque && h->error == ENOBUFS && !h->pending_error);
    /* R2 timeout with unacked sent data reports ETIMEDOUT. */
    h->error = 0; h->eof = false; h->conn = conn; conn->opaque = h; h->tx_pending = 1;
    assert(!on_tcp_closed(conn));
    assert(!h->conn && !conn->opaque && !h->tx_pending);
    assert(readiness(h) == (EV_READ | EV_WRITE | EV_CLOSED));
    assert(((struct native_base *)base.evbase)->ready);
    assert(((struct native_base *)other.evbase)->ready);
    assert(lem_read(fd, buffer, 1) == -1 && errno == ETIMEDOUT);
    assert(lem_write(fd, "x", 1) == -1 && errno == ETIMEDOUT);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) && error == ETIMEDOUT);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) && !error);
    assert(readiness(h) == (EV_READ | EV_CLOSED));
    assert(lem_read(fd, buffer, 1) == -1 && errno == ETIMEDOUT);
    /* Peer reset reports ECONNRESET. */
    h->error = 0; h->eof = false; h->conn = conn; conn->opaque = h;
    conn->flags |= II_TCP_CONN_FLAGS_CLOSE_RST;
    assert(!on_tcp_closed(conn));
    assert(!h->conn && !conn->opaque && h->error == ECONNRESET && h->pending_error == ECONNRESET);
    assert(lem_read(fd, buffer, 1) == -1 && errno == ECONNRESET);
    assert(lem_write(fd, "x", 1) == -1 && errno == ECONNRESET);
    assert(!lem_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) && error == ECONNRESET);
    /* An orderly end reports EOF with no error. */
    h->error = 0; h->eof = false; h->conn = conn; conn->opaque = h;
    conn->flags = 0; conn->retrans_cnt = 0; conn->acked_seq = conn->sent_seq;
    struct linger linger = { .l_onoff = 1, .l_linger = 0 };
    assert(!lem_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!on_tcp_closed(conn));
    assert(!h->conn && !conn->opaque && !h->error && !h->pending_error);
    assert(((struct native_base *)base.evbase)->ready);
    assert(lem_read(fd, buffer, 1) == 0);
    assert(!lem_close(fd));
    assert(!((struct native_base *)base.evbase)->ready);
    assert(!((struct native_base *)other.evbase)->ready);
    assert(lem_close(fd) == -1 && errno == EBADF);
    lem_backend_dealloc(&base);
    lem_backend_dealloc(&other);
    assert(!w->bases);
    assert(iip_dpdk_engine_destroy(&w->engine) == -EBUSY);
    assert(w->engine.workspace == workspace);
    w->engine.workspace = NULL;
    free(workspace);
    current = NULL;
    free(w);
    assert(rte_mempool_full(pktmbuf_pool[0]));
    mbuf_reserve();
    shutdown_case(true, false);
    rx_capacity = 65536;
    shutdown_case(true, false);
    rx_capacity = 0;
    shutdown_case(false, false);
    shutdown_case(false, true);
    puts("shutdown: native FIN_WAIT2 reset, graceful close, port ownership, reserve/orphan, allocation retry, callbacks, pools and bounded failure retention passed");
    rte_mempool_free(pktmbuf_pool[0]);
    pktmbuf_pool[0] = NULL;
    assert(!rte_eal_cleanup());
    puts("iip intrinsic options, TCP_NODELAY, same-owner bind, linger, frontend ownership, LT lists, RX clone/frag/drain, sticky SO_ERROR, deferred native FIN, ETIMEDOUT/ECONNRESET and busy preflight passed");
    return 0;
}
#endif
#endif
