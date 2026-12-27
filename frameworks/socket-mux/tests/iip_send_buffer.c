/* Run: timeout 600 sh frameworks/socket-mux/tests/iip_resources.sh
 * The adapter's send buffer (socket_buffers, which no setting reaches) over the
 * real native engine, against simulated peers that check every byte of what
 * leaves. No NIC. */
#define SOCKET_IIP_SELFTEST
#define _GNU_SOURCE
#include <rte_ethdev.h>
/* The port's TX: the glue's own batches and flushes end at the peers. */
static uint16_t peers_receive(struct rte_mbuf **frames, uint16_t count);
#define rte_eth_tx_prepare(port, queue, frames, count) (count)
#define rte_eth_tx_burst(port, queue, frames, count) peers_receive(frames, count)
#include "../src/iip.c"
#include <malloc.h>
#include <sys/resource.h>
#include <sys/wait.h>

#ifdef __SANITIZE_ADDRESS__
#define SANITIZED 1
#else
#define SANITIZED 0
#endif
#define MIB (1U << 20)
/* Peer SYN carries no TS option; iip's path_mtu=1360 leaves 1320 bytes. */
#define SEGMENT 1320U
#define WINDOW_SCALE 10
#define PEERS 80

/* One TCP peer: it takes segments in order, up to `room` unread bytes. */
struct peer {
    int fd;
    struct slot *slot;
    uint32_t received, sent; /* next sequence numbers */
    uint64_t taken;          /* bytes of the stream that arrived */
    uint64_t written;        /* bytes the application was told are taken */
    size_t room, unread;
    bool reading, answers, owes, zero_win;
    unsigned fins, resets, after_end;
    uint32_t acked, window; /* what iip told: of our bytes, and its window's right edge */
    uint32_t edge;           /* right edge of the widest window told to iip */
    unsigned beyond;         /* pure ACKs with a sequence number outside it */
    uint8_t server_ws;
};
static struct peer peers[PEERS];
static bool simulated;
static uint64_t selftest_clock(void) { return 0; }
static uint8_t pattern(unsigned peer, uint64_t i) { return (uint8_t)(i * 7 + (i >> 8) * 13 + (i >> 16) * 29 + peer * 31); }

static void selftest_flush(void *opaque) { dpdk_iip_ops_ethernet_flush(opaque); }
static uint16_t peers_receive(struct rte_mbuf **frames, uint16_t count)
{
    static uint8_t linear[0x10000];
    for (unsigned i = 0; i < count; ++i) {
        struct rte_mbuf *m = frames[i];
        uint32_t pkt_len = rte_pktmbuf_pkt_len(m);
        const uint8_t *data = rte_pktmbuf_read(m, 0, pkt_len, linear);
        assert(data && pkt_len >= 54);
        const struct rte_ipv4_hdr *ip = (const void *)(data + II_ETH_HDR_LEN);
        uint8_t ihl = (ip->version_ihl & 0x0f) * 4;
        const struct rte_tcp_hdr *tcp = (const void *)(data + II_ETH_HDR_LEN + ihl);
        uint8_t thl = (tcp->data_off >> 4) * 4;
        const uint8_t *payload = (const uint8_t *)tcp + thl;
        unsigned n = ntohs(tcp->dst_port) - 20000U;
        assert(n < PEERS);
        struct peer *p = &peers[n];
        uint32_t seq = ntohl(tcp->sent_seq), len = ntohs(ip->total_length) - ihl - thl;
        bool syn = !!(tcp->tcp_flags & RTE_TCP_SYN_FLAG);
        bool fin = !!(tcp->tcp_flags & RTE_TCP_FIN_FLAG);
        bool rst = !!(tcp->tcp_flags & RTE_TCP_RST_FLAG);
        bool pure = !len && !(syn || fin || rst);
        if (pure && (int32_t)(seq - p->edge) > 0) { /* dropped with its ACK, and answered (RFC 9293 3.10.7.4) */
            ++p->beyond;
            p->owes = true;
            goto next;
        }
        p->acked = ntohl(tcp->recv_ack);
        if (syn) {
            const uint8_t *opt = (const uint8_t *)tcp + II_TCP_HDR_LEN_MINIMAL;
            for (unsigned l = 0; l + 2 <= (unsigned)(thl - II_TCP_HDR_LEN_MINIMAL);) {
                if (opt[l] == 0) break;
                if (opt[l] == 1) { ++l; continue; }
                if (opt[l] == 3 && opt[l + 1] == 3) p->server_ws = opt[l + 2];
                l += opt[l + 1];
            }
            p->window = p->acked + ntohs(tcp->rx_win);
            p->edge += seq + 1;
            p->received = seq + 1;
            p->owes = true;
            goto next;
        }
        p->window = p->acked + ((uint32_t)ntohs(tcp->rx_win) << p->server_ws);
        if (rst) { ++p->resets; goto next; }
        if (len || fin) p->owes = true;
        if (pure) goto next;
        uint32_t skip = 0;
        if (seq != p->received) {
            assert((int32_t)(seq - p->received) < 0);
            if ((int32_t)(seq + len + fin - p->received) <= 0) goto next;
            skip = p->received - seq;
            if (skip >= len) {
                /* Only FIN is beyond p->received. */
                len = 0;
            } else {
                payload += skip;
                len -= skip;
            }
        }
        if (p->fins && (len || fin)) ++p->after_end;
        if (p->zero_win || len > p->room - p->unread) goto next; /* a window probe */
        for (uint32_t k = 0; k < len; ++k) assert(payload[k] == pattern(n, p->taken + k));
        p->taken += len;
        assert(p->taken <= p->written);
        if (!p->reading) p->unread += len;
        p->received += len + fin;
        p->fins += fin;
    next:
        rte_pktmbuf_free(m);
    }
    return count;
}
static void run_engine(struct rte_mbuf *packets[], unsigned count)
{
    uint32_t t[3], next;
    current->engine.opaque[0] = &io_opaque[0][0];
    iip_ops_util_now_ns(t, current->engine.opaque);
    current->engine.workspace->now_ms = t[1] * 1000UL + t[2] / 1000000UL;
    iip_run(current->engine.workspace, packets, count, &next, current->engine.opaque);
}
static struct rte_mbuf *segment(unsigned n, uint8_t flags, const uint8_t *payload, unsigned len)
{
    void *opaque = current->engine.opaque;
    struct peer *p = &peers[n];
    current->engine.opaque[0] = &io_opaque[0][0];
    const uint8_t options[] = {2, 4, 1460 >> 8, 1460 & 0xff, 3, 3, WINDOW_SCALE, 1, 4, 2, 1, 1};
    unsigned opt = flags & RTE_TCP_SYN_FLAG ? sizeof(options) : 0;
    struct rte_mbuf *m = dpdk_iip_ops_pkt_alloc(opaque);
    assert(m);
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + opt + len), mac[] = {2, 0, 0, 0, 0, 9};
    assert(data);
    memset(data, 0, 54);
    struct rte_ether_hdr *eth = (void *)data;
    memcpy(eth->dst_addr.addr_bytes, ports_eth_addr[0].addr_bytes, 6);
    memcpy(eth->src_addr.addr_bytes, mac, 6);
    eth->ether_type = htons(RTE_ETHER_TYPE_IPV4);
    struct rte_ipv4_hdr *ip = (void *)(data + 14);
    struct rte_tcp_hdr *tcp = (void *)(data + 34);
    ip->version_ihl = 0x45;
    ip->total_length = htons(40 + opt + len);
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_TCP;
    ip->src_addr = htonl(0x0a000009);
    ip->dst_addr = ip4_addr_be[0];
    tcp->src_port = htons(20000 + n);
    tcp->dst_port = htons(8080);
    tcp->sent_seq = htonl(p->sent);
    tcp->recv_ack = flags & RTE_TCP_ACK_FLAG ? htonl(p->received) : 0;
    tcp->data_off = (5 + opt / 4) << 4;
    tcp->tcp_flags = flags;
    /* New iip gates SYN-ACK xmit on flow_win > 0; advertise 1 on SYN when
     * room == 0, then the 3rd handshake ACK delivers the real zero window. */
    uint16_t win = (p->room - p->unread) >> WINDOW_SCALE;
    if ((flags & RTE_TCP_SYN_FLAG) && !win) win = 1;
    tcp->rx_win = htons(win);
    if (!(flags & RTE_TCP_SYN_FLAG)) p->zero_win = !win;
    uint32_t edge = p->received + ((uint32_t)win << WINDOW_SCALE);
    if (flags & RTE_TCP_SYN_FLAG || (int32_t)(edge - p->edge) > 0) p->edge = edge;
    memcpy(data + 54, options, opt);
    if (len) memcpy(data + 54 + opt, payload, len);
    ip->hdr_checksum = rte_ipv4_cksum(ip);
    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
    p->sent += len + !!(flags & (RTE_TCP_SYN_FLAG | RTE_TCP_FIN_FLAG));
    return m;
}
static void answer(unsigned n, uint8_t flags)
{
    struct rte_mbuf *packets[] = {segment(n, flags, NULL, 0)};
    run_engine(packets, 1);
}
/* mux_sync() polls the simulated port: what the peers owe, and iip's own run. */
static uint64_t selftest_poll(struct iip_dpdk_engine *engine, uint32_t *next_us)
{
    if (!simulated) return (iip_dpdk_poll)(engine, next_us);
    struct rte_mbuf *packets[PEERS];
    unsigned count = 0;
    for (unsigned n = 0; n < PEERS; ++n) {
        if (!peers[n].owes || !peers[n].answers) continue;
        peers[n].owes = false;
        packets[count++] = segment(n, RTE_TCP_ACK_FLAG, NULL, 0);
    }
    run_engine(packets, count);
    *next_us = 0;
    return 0;
}

static int listener;
static size_t blocks(void) { size_t n = 0; for (struct tx_block *b = current->tx_spare; b; b = b->next) ++n; return n; }
static void start(size_t bytes)
{
    assert(!current && !simulated);
    socket_buffers = bytes;
    initialized = true;
    BACKEND_THREAD_INITIALIZER init = {.index = 0};
    assert(!mux_thread_init(&init) && !!current->tx_buffers == !!bytes);
    memset(peers, 0, sizeof(peers));
    io_opaque[0][0] = (struct io_opaque){.portid = 0};
    ip4_addr_be[0] = htonl(0x0a000001);
    memcpy(ports_eth_addr[0].addr_bytes, "\2\0\0\0\0\1", 6);
    memcpy(io_opaque[0][0].ethernet_addr, ports_eth_addr[0].addr_bytes, 6);
    io_opaque[0][0].ipv4_addr_be = ip4_addr_be[0];
    simulated = true;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert(listener >= 0 && !mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)) && !mux_listen(listener, PEERS));
}
/* Everything went back: slots, PBs, mbufs, and the blocks but the spare ones. */
static void stop(void)
{
    struct iip_workspace *w = current->engine.workspace;
    assert(!mux_close(listener) && !mux_sync());
    for (int i = 0; i < SLOT_COUNT; ++i) {
        assert(current->slots[i].kind == FREE && !current->slots[i].blocked);
        if (current->tx_buffers) assert(!current->tx_buffers[i].head && !current->tx_buffers[i].used);
    }
    assert(current->blocked_head == -1 && !current->rx_held);
    assert(!w->pbs.used_cnt && !w->tcp_conns.used_cnt && rte_mempool_full(pktmbuf_pool[0]));
    assert(blocks() == current->tx_spares && current->tx_spares <= TX_SPARE_BLOCKS);
    assert(!mux_iip_worker_fini() && !current);
    simulated = false;
}
static struct peer *join(unsigned n, size_t room, bool reading)
{
    struct peer *p = &peers[n];
    *p = (struct peer){.room = room, .reading = reading, .answers = true, .sent = 1000 * n};
    answer(n, RTE_TCP_SYN_FLAG);
    for (int i = 0; i < 4 && (p->fd = mux_accept(listener, NULL, NULL)) < 0; ++i) assert(errno == EAGAIN);
    assert(p->fd >= 0);
    p->slot = lookup(p->fd);
    assert(!mux_fcntl(p->fd, F_SETFL, O_NONBLOCK) && tx_chunk(p->slot->conn) == SEGMENT);
    return p;
}
static ssize_t put(unsigned n, size_t len)
{
    /* A header, an empty element and the rest, as a PDU's writev. */
    static char data[256 * 1024];
    struct peer *p = &peers[n];
    assert(len && len <= sizeof(data));
    for (size_t i = 0; i < len; ++i) data[i] = pattern(n, p->written + i);
    size_t header = len < 24 ? len : 24;
    const struct iovec iov[] = {{data, header}, {NULL, 0}, {data + header, len - header}};
    /* The engine may send it within the call. */
    uint64_t before = p->written;
    p->written += len;
    ssize_t rc = mux_writev(p->fd, iov, 3);
    p->written = before + (rc > 0 ? rc : 0);
    return rc;
}
static uint64_t fill(unsigned n, size_t piece)
{
    ssize_t rc;
    uint64_t before = peers[n].written;
    while ((rc = put(n, piece)) > 0) ;
    assert(rc == -1 && errno == EAGAIN);
    return peers[n].written - before;
}
static bool writable(unsigned n)
{
    EPOLL_EVENT_TYPE event = {.events = EPOLLOUT, .data.u32 = n};
    int ep = mux_epoll_create1(0);
    assert(ep >= 0 && !mux_epoll_ctl(ep, EPOLL_CTL_ADD, peers[n].fd, &event));
    int count = peers[n].slot->queued;
    assert(!count == !(readiness(peers[n].slot) & EPOLLOUT));
    assert(!mux_close(ep));
    return count;
}
static void read_all(unsigned n)
{
    peers[n].reading = peers[n].owes = true;
    peers[n].unread = 0;
}
static void sync_until(const bool *done, const uint64_t *value, uint64_t target)
{
    uint64_t deadline = now_ns() + 60000000000ULL;
    while (done ? !*done : *value < target) { assert(!mux_sync()); assert(now_ns() < deadline); }
}
static void linger_abort(unsigned n)
{
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(peers[n].fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(peers[n].fd));
}
/* An abortive close: one reset, and everything back after iip's next run. */
static void drop(unsigned n)
{
    unsigned resets = peers[n].resets;
    linger_abort(n);
    peers[n].answers = false;
    assert(!mux_sync() && !mux_sync());
    assert(peers[n].slot->kind == FREE && peers[n].resets == resets + 1);
}
/* The end of a stream whose application closed: the peer has every byte, then
 * one FIN; its reset ends iip's wait. */
static void ended(unsigned n)
{
    struct peer *p = &peers[n];
    uint64_t fins = 0;
    for (uint64_t deadline = now_ns() + 60000000000ULL; !fins; fins = p->fins)
        assert(!mux_sync() && now_ns() < deadline);
    assert(p->taken == p->written && p->fins == 1 && !p->after_end && !p->resets);
    assert(!mux_sync() && p->slot->kind == CLOSING);
    answer(n, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG);
    p->answers = false;
    assert(p->slot->kind == FREE);
}

/* `count` connections take exactly `bytes` each beyond what their peers read
 * at first, and what they hold is there afterwards, whole and in order. */
static void all_full(unsigned count, size_t bytes)
{
    struct mallinfo2 none = mallinfo2();
    start(bytes);
    struct mallinfo2 before = mallinfo2();
    for (unsigned n = 0; n < count; ++n) {
        struct peer *p = join(n, 128 << WINDOW_SCALE, false);
        assert(writable(n));
        fill(n, 24 + 65536);
        for (int i = 0; i < 60; ++i) { assert(!mux_sync()); fill(n, 24 + 65536); }
        /* No segment fits the peer's window, told in KiB, and the buffer is
         * full to the byte; a PB that the peer has a part of still counts whole. */
        size_t held = p->written - p->taken;
        assert(p->unread > p->room - SEGMENT - (1 << WINDOW_SCALE) && held <= bytes && bytes - held < SEGMENT);
        assert(!writable(n) && !tx_room(p->slot) && mux_send(p->fd, "x", 1, 0) == -1 && errno == EAGAIN);
    }
    unsigned held = 0;
    for (unsigned n = 0; n < count; ++n) held += peers[n].slot->tx_pending;
    struct mallinfo2 full = mallinfo2();
    size_t heap = full.uordblks + full.hblkhd - before.uordblks - before.hblkhd;
    printf("send buffer: %u connections full at %zu bytes, %u PBs in iip, %zu bytes of heap\n", count, bytes, held, heap);
    assert(SANITIZED || heap <= count * (bytes + 2 * 65536));
    /* A peer reads a little more: that much room, no more. */
    struct peer *p = &peers[0];
    p->unread = p->room - (2 << WINDOW_SCALE);
    p->owes = true;
    uint64_t taken = p->taken;
    for (int i = 0; i < 4 && p->taken == taken; ++i) assert(!mux_sync());
    assert(!mux_sync() && !mux_sync());
    /* iip fills the window to the byte, and room comes back by whole PBs. */
    size_t left = bytes - (p->written - p->taken), room = tx_room(p->slot);
    assert(p->taken - taken <= 2 << WINDOW_SCALE && writable(0) && room > 100 && room <= left && left - room < SEGMENT);
    assert(put(0, 100) == 100 && writable(0));
    assert(put(0, 4000) == (ssize_t)room - 100 && !writable(0));
    assert(put(0, 1) == -1 && errno == EAGAIN);
    /* None of the full ones keeps another connection from its ring. */
    unsigned other = count;
    join(other, 4 * MIB, true);
    while (peers[other].written < 8 * MIB) { if (put(other, 65536) < 0) assert(errno == EAGAIN); assert(!mux_sync()); }
    sync_until(NULL, &peers[other].taken, peers[other].written);
    for (unsigned n = 0; n < count; ++n) assert(!tx_room(peers[n].slot));
    drop(other);
    for (unsigned n = 0; n < count; ++n) read_all(n);
    for (unsigned n = 0; n < count; ++n) {
        sync_until(NULL, &peers[n].taken, peers[n].written);
        assert(!mux_sync() && !tx_buffer(peers[n].slot)->used);
        assert(!mux_close(peers[n].fd));
        ended(n);
    }
    stop();
    struct mallinfo2 after = mallinfo2();
    assert(after.uordblks + after.hblkhd <= none.uordblks + none.hblkhd + 4096); /* nothing leaked */
    printf("send buffer: %u connections drained in order, one more went on beside them\n", count);
}

/* Peers with an open window that fall silent: every connection is bounded to
 * TX_RING_MAX (7) PBs so stalled peers cannot starve an active peer. */
static void silent(unsigned n)
{
    struct peer *p = &peers[n];
    while (p->written < 65536) { if (put(n, 65536 - p->written) < 0) assert(errno == EAGAIN); assert(!mux_sync()); }
    sync_until(NULL, &p->taken, p->written);
    for (int i = 0; i < 4 && p->slot->tx_pending; ++i) assert(!mux_sync());
    assert(!p->slot->tx_pending && p->slot->conn->cc.win >= TX_RING_MAX);
    p->answers = false;
}
static void stalled(unsigned count, bool open)
{
    start(MIB);
    unsigned least = TX_RING_MAX;
    for (unsigned n = 0; open && n <= count; ++n) join(n, 4 * MIB, true);
    for (unsigned n = 0; n < count; ++n) {
        if (!open) join(n, 4 * MIB, true);
        silent(n);
        assert(fill(n, 65536) == MIB && !mux_sync());
        if (peers[n].slot->tx_pending < least) least = peers[n].slot->tx_pending;
    }
    assert(peers[0].slot->tx_pending == TX_RING_MAX && least == TX_RING_MAX);
    struct peer *p = open ? &peers[count] : join(count, 4 * MIB, true);
    unsigned syncs = 0;
    for (; p->taken < 4 * MIB; ++syncs) { if (put(count, 65536) < 0) assert(errno == EAGAIN); assert(!mux_sync()); }
    printf("send buffer: beside %u stalled connections of %u PBs, %" PRIu64 " bytes in %u syncs\n", count, least,
           p->taken, syncs);
    assert(p->taken / syncs >= (TX_RING_MAX - 1) * SEGMENT / 2);
    for (unsigned n = 0; n <= count; ++n) drop(n);
    stop();
}

static void options(void)
{
    start(MIB);
    int value = 65536, ep = mux_epoll_create1(0);
    socklen_t len = sizeof(value);
    for (int i = 0; i < 2; ++i) {
        int option = i ? SO_RCVBUF : SO_SNDBUF, most = (int)MIB, too_much = most + 1;
        assert(!mux_getsockopt(listener, SOL_SOCKET, option, &value, &len) && value == most && len == sizeof(int));
        assert(!mux_setsockopt(listener, SOL_SOCKET, option, &most, len));
        assert(mux_setsockopt(listener, SOL_SOCKET, option, &too_much, len) == -1 && errno == ENOBUFS);
        value = 0;
        assert(mux_setsockopt(listener, SOL_SOCKET, option, &value, len) == -1 && errno == EINVAL);
        assert(mux_setsockopt(listener, SOL_SOCKET, option, &value, len - 1) == -1 && errno == EINVAL);
        assert(mux_setsockopt(listener, SOL_SOCKET, option, NULL, len) == -1 && errno == EFAULT);
        assert(mux_getsockopt(listener, SOL_SOCKET, option, NULL, &len) == -1 && errno == EFAULT);
        assert(mux_setsockopt(ep, SOL_SOCKET, option, &most, len) == -1 && errno == ENOTSOCK);
        assert(mux_getsockopt(ep, SOL_SOCKET, option, &value, &len) == -1 && errno == ENOTSOCK);
        assert(mux_setsockopt(listener, IPPROTO_TCP, option, &most, len) == -1);
    }
    /* A listener's size is its connections'; a connection has its own. */
    value = 300000;
    assert(!mux_setsockopt(listener, SOL_SOCKET, SO_SNDBUF, &value, len));
    join(0, 0, false);
    assert(!mux_getsockopt(peers[0].fd, SOL_SOCKET, SO_SNDBUF, &value, &len) && value == 300000);
    assert(fill(0, 100001) == 300000);
    value = 10000;
    assert(!mux_setsockopt(peers[0].fd, SOL_SOCKET, SO_SNDBUF, &value, len) && !writable(0));
    value = 300001;
    assert(!mux_setsockopt(peers[0].fd, SOL_SOCKET, SO_SNDBUF, &value, len) && writable(0));
    assert(put(0, 2) == 1 && !writable(0));
    drop(0);
    /* Below one segment, and below iip's own limits: SO_SNDBUF still holds. */
    join(1, 0, false);
    value = 1000;
    assert(!mux_setsockopt(peers[1].fd, SOL_SOCKET, SO_SNDBUF, &value, len));
    assert(put(1, 1500) == 1000 && !tx_buffered(peers[1].slot) && !writable(1));
    drop(1);
    assert(!mux_close(ep));
    stop();
}

/* iip admits PBs again before mux_sync() came back to the buffer: a send still
 * goes behind what waits there. */
static void behind(void)
{
    start(4 * MIB);
    struct peer *p = join(0, 2 * MIB, true);
    unsigned pieces = 0;
    for (unsigned i = 0; p->written < 16 * MIB; ++i) {
        bool waits = tx_buffered(p->slot) && capacity(p->slot);
        if (put(0, 1 + i * 977 % 90000) < 0) assert(errno == EAGAIN);
        else pieces += waits;
        if (i % 4) continue;
        p->owes = false;
        answer(0, RTE_TCP_ACK_FLAG); /* iip's own run, without the drain */
        if (i % 16 == 0) assert(!mux_sync());
    }
    assert(pieces > 100);
    sync_until(NULL, &p->taken, p->written);
    drop(0);
    stop();
    printf("send buffer: %u sends went behind waiting data while iip had room\n", pieces);
}

/* Every way a connection with unsent data can end. */
static void endings(void)
{
    char byte;
    enum { CLOSE, SHUTDOWN, ABORT, RESET, RESET_CLOSED, FIN, FIN_CLOSED, FIN_ABORT, FIN_RESET, FIN_EMPTY, LAST };
    start(4 * MIB);
    for (unsigned way = 0; way < LAST; ++way) {
        struct peer *p = join(way, 64 << WINDOW_SCALE, false);
        struct slot *s = p->slot;
        assert(fill(way, 200000) > 4 * MIB - 1 && tx_buffered(s) && s->blocked);
        for (int i = 0; i < 50; ++i) assert(!mux_sync());
        assert(tx_buffered(s) && s->tx_pending && p->taken);
        if (way == FIN_EMPTY) { read_all(way); sync_until(NULL, &p->taken, p->written); assert(!mux_sync() && !tx_buffered(s)); }
        if (way >= FIN) {
            /* iip acknowledges the FIN, and ends its own side after the data. */
            p->owes = false;
            answer(way, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG);
            assert(s->conn->state == (way == FIN_EMPTY ? II_TCP_STATE_LAST_ACK : II_TCP_STATE_CLOSE_WAIT));
            assert(mux_send(p->fd, "x", 1, 0) == -1 && errno == EPIPE && !(readiness(s) & EPOLLOUT));
            for (int i = 0; i < 20; ++i) assert(!mux_sync());
            assert(way == FIN_EMPTY || (!p->fins && s->conn->state == II_TCP_STATE_CLOSE_WAIT));
        }
        switch (way) {
        case CLOSE:
            assert(!mux_close(p->fd) && s->kind == CLOSING && mux_send(p->fd, "x", 1, 0) == -1 && errno == EBADF);
            for (int i = 0; i < 20; ++i) assert(!mux_sync());
            assert(!p->fins && s->conn->state == II_TCP_STATE_ESTABLISHED);
            read_all(way);
            ended(way);
            break;
        case SHUTDOWN:
            /* SHUT_WR alone stays refused, and refusing it touches nothing. */
            assert(mux_shutdown(p->fd, SHUT_WR) == -1 && errno == ENOTSUP && tx_buffered(s) && !s->shut);
            assert(!mux_shutdown(p->fd, SHUT_RDWR) && mux_send(p->fd, "x", 1, 0) == -1 && errno == EPIPE);
            assert(!mux_shutdown(p->fd, SHUT_RDWR) && !p->fins);
            read_all(way);
            for (uint64_t deadline = now_ns() + 60000000000ULL; !p->fins;) assert(!mux_sync() && now_ns() < deadline);
            assert(p->taken == p->written && !s->blocked && s->kind == CONNECTION);
            assert(!mux_close(p->fd));
            ended(way);
            break;
        case ABORT: {
            uint64_t taken = p->taken;
            read_all(way);
            drop(way);
            assert(p->taken == taken && !p->fins);
            break;
        }
        case FIN_ABORT:
            drop(way);
            assert(!p->fins);
            break;
        case RESET:
        case FIN_RESET: {
            answer(way, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG);
            p->answers = false;
            assert(!s->conn && !tx_buffered(s) && !tx_buffer(s)->head && !s->blocked && !s->tx_pending);
            assert((readiness(s) & (EPOLLERR | EPOLLHUP | EPOLLOUT)) == (EPOLLERR | EPOLLHUP));
            assert(mux_send(p->fd, "x", 1, 0) == -1 && errno == ECONNRESET);
            assert(mux_recv(p->fd, &byte, 1, 0) == -1 && errno == ECONNRESET);
            int err = 0;
            socklen_t elen = sizeof(err);
            assert(!mux_getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &err, &elen) && err == ECONNRESET);
            assert(mux_send(p->fd, "x", 1, 0) == -1 && errno == EPIPE && mux_recv(p->fd, &byte, 1, 0) == 0);
            assert(!mux_close(p->fd) && s->kind == FREE);
            break;
        }
        case RESET_CLOSED:
            assert(!mux_close(p->fd) && !mux_sync() && tx_buffered(s));
            answer(way, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG);
            p->answers = false;
            assert(s->kind == FREE && !tx_buffer(s)->head);
            break;
        case FIN_CLOSED:
            assert(!mux_close(p->fd));
            /* fall through */
        case FIN:
        case FIN_EMPTY:
            read_all(way);
            for (uint64_t deadline = now_ns() + 60000000000ULL; s->conn;) assert(!mux_sync() && now_ns() < deadline);
            assert(p->taken == p->written && p->fins == 1 && !p->after_end && !p->resets);
            if (way != FIN_CLOSED) assert(mux_recv(p->fd, &byte, 1, 0) == 0 && !mux_close(p->fd));
            assert(s->kind == FREE);
            break;
        }
        printf("send buffer: ending %u passed\n", way);
    }
    stop();
}

/* Random pieces, windows, sizes and endings: the peers check the order. */
static void random_streams(unsigned steps)
{
    start(2 * MIB);
    unsigned seed = 1, closed = 0;
    uint64_t total = 0;
    bool live[PEERS] = {0};
    for (unsigned step = 0; step < steps; ++step) {
        unsigned n = rand_r(&seed) % 16, action = rand_r(&seed) % 100;
        struct peer *p = &peers[n];
        if (!live[n]) {
            join(n, (3 + rand_r(&seed) % 510) << WINDOW_SCALE, rand_r(&seed) % 2);
            int bytes = 1 + rand_r(&seed) % (2 * MIB);
            assert(!mux_setsockopt(p->fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes)));
            live[n] = true;
        } else if (action < 70) {
            size_t room = tx_room(p->slot), len = 1 + rand_r(&seed) % (action < 35 ? 3000 : 200000);
            bool out = writable(n);
            ssize_t rc = put(n, len);
            assert(room ? out && rc == (ssize_t)(len < room ? len : room) : !out && rc == -1 && errno == EAGAIN);
        } else if (action < 94) {
            if (!p->reading) { p->unread = rand_r(&seed) % 2 ? 0 : p->unread / 2; p->owes = true; }
        } else {
            uint64_t written = p->written;
            if (action < 97) { assert(!mux_close(p->fd)); read_all(n); ended(n); total += written; }
            else if (action == 97) drop(n);
            else {
                answer(n, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG);
                p->answers = false;
                assert(!mux_close(p->fd) && p->slot->kind == FREE);
            }
            live[n] = false;
            ++closed;
        }
        if (step % 3 == 0) assert(!mux_sync());
    }
    for (unsigned n = 0; n < PEERS; ++n) if (live[n]) drop(n);
    stop();
    printf("send buffer: %u random steps, %u connections ended, %" PRIu64 " bytes in order\n", steps, closed, total);
}

/* An owner that ends with a peer that never reads: a reset after its wait. */
static void owner_ends(void)
{
    start(8 * MIB);
    join(0, 0, false);
    assert(fill(0, 200000) == 8 * MIB);
    uint64_t begin = now_ns();
    assert(!mux_iip_worker_fini() && !current && now_ns() - begin >= 5000000000ULL);
    assert(peers[0].resets == 1 && !peers[0].fins);
    simulated = false;
}

/* What a peer that keeps to iip's window gets in, in order and unread. */
static void receive(size_t bytes, uint64_t least, uint64_t most)
{
    static uint8_t data[SEGMENT];
    static char got[1 << 20];
    start(bytes);
    struct peer *p = join(0, MIB, true);
    uint32_t first = p->sent;
    assert(!mux_sync());
    answer(0, RTE_TCP_ACK_FLAG);
    for (;;) {
        struct rte_mbuf *packets[ETH_RX_BATCH];
        unsigned count = 0;
        while (count < ETH_RX_BATCH && (int32_t)(p->window - p->sent - SEGMENT) >= 0) {
            for (unsigned i = 0; i < SEGMENT; ++i) data[i] = pattern(0, p->sent - first + i);
            packets[count++] = segment(0, RTE_TCP_ACK_FLAG, data, SEGMENT);
        }
        if (!count) break;
        run_engine(packets, count);
        run_engine(NULL, 0);
        assert(p->acked == p->sent);
    }
    uint64_t unread = p->sent - first, read = 0;
    printf("receive: %" PRIu64 " bytes unread in order in segments of %u, socket_buffers %zu\n", unread, SEGMENT, bytes);
    assert(unread >= least && unread <= most);
    for (ssize_t rc; read < unread; read += rc) {
        rc = mux_recv(p->fd, got, sizeof(got), 0);
        assert(rc > 0);
        for (ssize_t i = 0; i < rc; ++i) assert((uint8_t)got[i] == pattern(0, read + i));
    }
    assert(mux_recv(p->fd, got, 1, 0) == -1 && errno == EAGAIN);
    drop(0);
    stop();
}

/* Bytes [from, from + len) of what peer n sends, whatever it sent before. */
static struct rte_mbuf *data_of(unsigned n, uint32_t first, uint32_t from, unsigned len)
{
    static uint8_t data[SEGMENT];
    struct peer *p = &peers[n];
    uint32_t sent = p->sent;
    for (unsigned i = 0; i < len; ++i) data[i] = pattern(n, from - first + i);
    p->sent = from;
    struct rte_mbuf *m = segment(n, RTE_TCP_ACK_FLAG, data, len);
    if ((int32_t)(sent - p->sent) > 0) p->sent = sent;
    return m;
}
static unsigned empty_segments(struct iip_workspace *w, struct slot *s)
{
    unsigned count = 0;
    struct ii_pb__ring *ring = &s->conn->pending_ring;
    uint16_t used = ii_pb_ring_num_used(ring);
    for (uint16_t i = 0; i < used; ++i) {
        uint16_t slot_idx = (ring->tail + i) % II_CONF_TCP_RING_SLOT_LEN;
        count += !w->pbs.array[ring->slot[slot_idx]].tcp.payload_len;
    }
    return count;
}
/* Peers whose window is far smaller than what waits for them, and who each
 * lost two segments of their own: they answer every segment that is no good to
 * them, and resend the first one iip has not acknowledged to them. All of it
 * arrives, both ways, and a connection beside them goes on all the while. */
static void gaps(unsigned count, uint32_t first_sequence, size_t bytes)
{
    enum { SENT = 12, SYNCS = 12000 };
    static char got[SENT * SEGMENT];
    start(bytes);
    struct iip_workspace *w = current->engine.workspace;
    w->tcp.iss = first_sequence;
    uint32_t first[PEERS];
    size_t read[PEERS] = {0};
    unsigned beyond = 0, empty = 0, other = count, still = 0;
    for (unsigned n = 0; n < count; ++n) {
        struct peer *p = join(n, 64 << WINDOW_SCALE, true);
        assert(!mux_sync() && p->acked == p->sent);
        p->sent = first_sequence; /* a peer's own numbers wrap, too */
        p->slot->conn->ack_seq = p->slot->conn->ack_seq_pushed =
            p->slot->conn->ack_seq_xmitted = p->slot->conn->seq_next_expected =
            p->slot->conn->peer_win_seq = p->sent;
        first[n] = p->acked = p->sent;
        assert(fill(n, 200000) >= bytes);
        for (unsigned i = 0; i < SENT; ++i) {
            struct rte_mbuf *m = data_of(n, first[n], first[n] + i * SEGMENT, SEGMENT);
            struct rte_mbuf *packets[] = {m};
            if (i == 0 || i == 6) rte_pktmbuf_free(m); /* lost */
            else run_engine(packets, 1);
        }
    }
    struct peer *o = join(other, 4 * MIB, true);
    uint64_t before = 0;
    for (unsigned i = 0; i < SYNCS; ++i) {
        if (put(other, 65536) < 0) assert(errno == EAGAIN);
        assert(!mux_sync());
        if (i % 1000 == 999) { still += o->taken == before; before = o->taken; }
    }
    for (unsigned n = 0; n < count; ++n) { beyond += peers[n].beyond; empty += empty_segments(w, peers[n].slot); }
    printf("gaps: before a resend %u pure ACKs beyond %u peers' windows, %u empty segments kept, %u free PBs, %"
           PRIu64 " bytes beside them, nothing in %u of %u spells\n",
           beyond, count, empty, free_pbs(w), o->taken, still, SYNCS / 1000);
    unsigned open = count;
    for (unsigned round = 0; open && round < 60; ++round) {
        open = 0;
        for (unsigned n = 0; n < count; ++n) {
            struct peer *p = &peers[n];
            if (p->acked != p->sent) {
                struct rte_mbuf *packets[] = {data_of(n, first[n], p->acked, SEGMENT)};
                run_engine(packets, 1);
            }
            for (int i = 0; i < 50; ++i) assert(!mux_sync());
            for (ssize_t rc; (rc = mux_recv(p->fd, got, sizeof(got), 0)) > 0; read[n] += rc)
                for (ssize_t i = 0; i < rc; ++i) assert((uint8_t)got[i] == pattern(n, read[n] + i));
            open += p->acked != p->sent || p->taken != p->written || read[n] != SENT * SEGMENT;
        }
    }
    beyond = 0;
    for (unsigned n = 0; n < count; ++n) beyond += peers[n].beyond;
    printf("gaps: after 60 resends or fewer %u of %u connections aren't through, %u pure ACKs beyond a window\n", open,
           count, beyond);
    assert(!open && !beyond && !still && empty <= count * SENT);
    for (unsigned n = 0; n <= count; ++n) drop(n);
    stop();
}
/* Nobody writes any more and no event comes: what waits goes out on syncs
 * alone, whichever way the peer's window opens. */
static void reopened(void)
{
    start(4 * MIB);
    for (unsigned n = 0; n < 4; ++n) {
        /* Never open; closed after a while; the same, but the update is lost;
         * drawn back below what iip has already sent. */
        struct peer *p = join(n, n ? 40 << WINDOW_SCALE : 0, false);
        p->slot->conn->rtt.rttvar = 1; /* the probe after 0.8 s, not 19 */
        fill(n, 100000);
        for (int i = 0; i < 100; ++i) assert(!mux_sync());
        assert(tx_buffered(p->slot) && p->slot->blocked && p->slot->tx_pending && p->taken < p->written);
        if (n == 3) { p->room = p->unread + (1 << WINDOW_SCALE); p->owes = true; assert(!mux_sync() && !mux_sync()); }
        p->room = 2 * MIB;
        read_all(n);
        if (n == 2) p->owes = false;
        uint64_t begin = now_ns();
        sync_until(NULL, &p->taken, p->written);
        printf("reopened: window %u, the rest went out after %" PRIu64 " ms\n", n, (now_ns() - begin) / 1000000);
        assert(!mux_sync() && !mux_sync() && !p->slot->tx_pending && !p->slot->blocked);
        drop(n);
    }
    stop();
}

static void start_eal(int argc, char **argv)
{
    assert(rte_eal_init(argc, argv) >= 0);
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-send-buffer", 12287, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert(pktmbuf_pool[0]);
}
/* No memory for a block, and a size a connection can't hold: both end the
 * process with their reason. The child runs an EAL of its own, whose memory a
 * fork would share. */
static void refused(int argc, char **argv, const char *setting, const char *reason)
{
    int out[2];
    assert(!pipe(out) && !fflush(NULL));
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(dup2(out[1], STDERR_FILENO) >= 0);
        struct rlimit none = {0};
        assert(!setrlimit(RLIMIT_CORE, &none));
        if (setting) {
            char *none_given[] = {NULL};
            struct mux_initializer init = {.program = "iip", .argc = 0, .argv = none_given};
            assert(!setenv("IIP_SOCKET_BUFFERS", setting, 1));
            mux_init(&init);
        } else {
            start_eal(argc, argv);
            start(SOCKET_BUFFERS_MAX);
            join(0, 0, false);
            put(0, 1000);
            struct rlimit little = {MIB, MIB};
            assert(!setrlimit(RLIMIT_DATA, &little));
            fill(0, 200000);
        }
        _exit(0);
    }
    close(out[1]);
    char text[4096];
    size_t n = 0;
    for (ssize_t rc; (rc = read(out[0], text + n, sizeof(text) - 1 - n)) > 0;) n += rc;
    text[n] = 0;
    close(out[0]);
    int status;
    assert(waitpid(child, &status, 0) == child);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGABRT || !strstr(text, reason)) {
        fprintf(stderr, "%s: status %x, said: %s\n", setting ? setting : "no memory", status, text);
        abort();
    }
    printf("refused: %s", strstr(text, "iip: "));
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    refused(argc, argv, "33554433", "IIP_SOCKET_BUFFERS=33554433: a connection holds 1 to 33554432 bytes");
    refused(argc, argv, "0", "IIP_SOCKET_BUFFERS=0:");
    refused(argc, argv, "", "IIP_SOCKET_BUFFERS=:");
    refused(argc, argv, "32M", "IIP_SOCKET_BUFFERS=32M:");
    refused(argc, argv, "-1", "IIP_SOCKET_BUFFERS=-1:");
    if (!SANITIZED) refused(argc, argv, NULL, "iip: no memory for a connection's send buffer");
    start_eal(argc, argv);
    options();
    behind();
    endings();
    reopened();
    gaps(3, 1000, 4 * MIB);
    gaps(3, 1000, 0);
    gaps(3, UINT32_MAX - 3 * SEGMENT, 4 * MIB);
    random_streams(SANITIZED ? 6000 : 20000);
    all_full(1, SOCKET_BUFFERS_MAX);
    all_full(16, SANITIZED ? 4 * MIB : SOCKET_BUFFERS_MAX);
    stalled(16, false);
    stalled(63, false);
    stalled(76, true);
    receive(0, IIP_CONF_TCP_RX_BUF_CAPACITY - SEGMENT - (1U << 7), IIP_CONF_TCP_RX_BUF_CAPACITY + 2 * SEGMENT);
    owner_ends();
    rte_mempool_free(pktmbuf_pool[0]);
    assert(!rte_eal_cleanup());
    puts("iip send buffer: passed");
}
