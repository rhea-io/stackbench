/* A backlog on src/iip.c: many segments beyond a gap, many sends without an
 * ACK, many segments that nobody has read yet, many frames that arrive while
 * the application serves others. The adapter, iip's TCP and DPDK's mbufs are the real ones; the port is
 * this file: a queue of frames to iip and a sink that keeps what a peer needs.
 * The tests use the adapter's interface alone, so that they run on an older
 * adapter too. iip-backlog.py builds and runs them. */
#define _GNU_SOURCE 1
#define clock_gettime adapter_clock
#include <rte_mbuf.h>
static int fail_alloc;
#define rte_pktmbuf_alloc(pool) (fail_alloc ? NULL : rte_pktmbuf_alloc(pool))
#include ADAPTER
#undef rte_pktmbuf_alloc
#undef clock_gettime
#undef NDEBUG
#include <assert.h>
#include <sched.h>

/* The adapter's clock: the host's, or `stopped` while that isn't 0. */
int clock_gettime(clockid_t id, struct timespec *t);
static uint64_t stopped;
static unsigned asked;
int adapter_clock(clockid_t id, struct timespec *t)
{
    ++asked;
    if (!stopped) return clock_gettime(id, t);
    *t = (struct timespec){.tv_sec = stopped / 1000000000, .tv_nsec = stopped % 1000000000};
    return 0;
}

enum { FRAMES = 65536, PEERS = 256 };
struct peer { uint32_t seq, ack; unsigned resets, fins, segments; int fd; };
static struct rte_mbuf *arriving[FRAMES];
static unsigned first, last;
static struct peer peers[PEERS];
static unsigned reported, least_free;
static short last_events[LEM_SLOTS];
static unsigned advertised = 1460, expected;
static unsigned char answer_bytes[1500];
size_t __sanitizer_get_current_allocated_bytes(void); /* AddressSanitizer's */

/* The port. Only what rte_eth_rx_burst() and rte_eth_tx_burst() look at. */
uint64_t rte_eth_find_next_owned_by(uint16_t port, const uint64_t owner)
{ (void)owner; return port ? RTE_MAX_ETHPORTS : 0; }
static uint16_t receive_frames(void *queue, struct rte_mbuf **m, uint16_t n)
{
    (void)queue;
    uint16_t i = 0;
    while (i < n && first != last) m[i++] = arriving[first++ % FRAMES];
    return i;
}
static uint16_t prepare_frames(void *queue, struct rte_mbuf **m, uint16_t n)
{ (void)queue; (void)m; return n; }
static uint16_t send_frames(void *queue, struct rte_mbuf **m, uint16_t n)
{
    (void)queue;
    unsigned pbs = free_pbs(current->engine.workspace);
    if (pbs < least_free) least_free = pbs;
    for (uint16_t i = 0; i < n; ++i) {
        const struct rte_tcp_hdr *tcp = rte_pktmbuf_mtod_offset(m[i], const struct rte_tcp_hdr *, 34);
        struct peer *p = &peers[ntohs(tcp->dst_port) - 10000];
        uint32_t end = ntohl(tcp->sent_seq) + rte_pktmbuf_pkt_len(m[i]) - 34 - (tcp->data_off >> 4) * 4 +
            !!(tcp->tcp_flags & RTE_TCP_SYN_FLAG) + !!(tcp->tcp_flags & RTE_TCP_FIN_FLAG);
        assert(p < peers + PEERS);
        if (expected) {
            unsigned offset = 34 + (tcp->data_off >> 4) * 4;
            assert(rte_pktmbuf_pkt_len(m[i]) == offset + expected);
            assert(rte_pktmbuf_data_len(m[i]) <= m[i]->buf_len - m[i]->data_off);
            assert(!memcmp((const char *)tcp + offset - 34, answer_bytes, expected));
            expected = 0;
        }
        p->resets += !!(tcp->tcp_flags & RTE_TCP_RST_FLAG);
        p->fins += !!(tcp->tcp_flags & RTE_TCP_FIN_FLAG);
        p->segments++;
        if (tcp->tcp_flags & RTE_TCP_SYN_FLAG || (int32_t)(end - p->ack) > 0) p->ack = end;
        rte_pktmbuf_free(m[i]);
    }
    return n;
}
void evmap_io_active_(struct event_base *base, evutil_socket_t fd, short events)
{
    (void)base;
    if (fd >= 0 && fd < LEM_SLOTS) last_events[fd] |= events;
    ++reported;
}
int stack_worker_listen_epoll(struct stack_worker *worker, int fd, int epoll)
{ (void)worker; (void)fd; (void)epoll; return 0; }

static struct event_base base;
static void dispatch(void)
{
    struct timeval now = {0, 0};
    assert(!lem_backend_dispatch(&base, &now));
}
static void dispatch_all(void)
{
    do dispatch(); while (first != last);
    dispatch(); /* What the last frames made iip send. */
}
static uint8_t pattern(unsigned peer, uint32_t at) { return (uint8_t)(peer * 31 + at * 7 + (at >> 8)); }
/* A frame of a peer: payload bytes [at, at + len) of its stream, which starts
 * behind the SYN; sack: the one block [sack, sack + 1) of our bytes it has. */
static void frame(unsigned peer, uint8_t flags, uint32_t at, unsigned len, uint32_t ack, uint32_t sack)
{
    static const uint8_t mac[] = {2, 0, 0, 0, 0, 9}, syn_options[] = {2, 4, 5, 180, 4, 2, 1, 1};
    unsigned options = flags & RTE_TCP_SYN_FLAG ? 8 : sack ? 12 : 0;
    struct rte_mbuf *m = rte_pktmbuf_alloc(pktmbuf_pool[0]);
    assert(m && last - first < FRAMES);
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + options + len);
    assert(data);
    memset(data, 0, 54 + options);
    memcpy(data, ports_eth_addr[0].addr_bytes, 6);
    memcpy(data + 6, mac, 6);
    data[12] = 8;
    struct rte_ipv4_hdr *ip = (void *)(data + 14);
    struct rte_tcp_hdr *tcp = (void *)(data + 34);
    ip->version_ihl = 0x45;
    ip->total_length = htons(40 + options + len);
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_TCP;
    ip->src_addr = htonl(0x0a000009);
    ip->dst_addr = ip4_addr_be[0];
    tcp->src_port = htons(10000 + peer);
    tcp->dst_port = htons(8080);
    tcp->sent_seq = htonl(1000 + !(flags & RTE_TCP_SYN_FLAG) + at);
    tcp->recv_ack = htonl(ack);
    tcp->data_off = (uint8_t)((20 + options) << 2);
    tcp->tcp_flags = flags;
    tcp->rx_win = htons(65535);
    if (flags & RTE_TCP_SYN_FLAG) {
        memcpy(data + 54, syn_options, 8);
        data[56] = advertised >> 8;
        data[57] = advertised;
    }
    else if (sack) {
        uint32_t block[] = {htonl(sack), htonl(sack + 1)};
        memcpy(data + 54, (const uint8_t[]){1, 1, 5, 10}, 4);
        memcpy(data + 58, block, 8);
    }
    for (unsigned i = 0; i < len; ++i) data[54 + options + i] = pattern(peer, at + i);
    ip->hdr_checksum = rte_ipv4_cksum(ip);
    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
    arriving[last++ % FRAMES] = m;
}
static void data(unsigned peer, uint32_t at, unsigned len)
{ frame(peer, RTE_TCP_ACK_FLAG | RTE_TCP_PSH_FLAG, at, len, peers[peer].ack, 0); }

static int listening;
static void start(unsigned connections)
{
    assert(!current && first == last);
    memset(peers, 0, sizeof(peers));
    current = calloc(1, sizeof(*current));
    assert(current);
    for (int i = 0; i < LEM_SLOTS; ++i) current->handles[i].next_free = i + 1;
    current->handles[LEM_SLOTS - 1].next_free = -1;
    for (int i = 0; i < NUM_NETSTACK_TCP_CONN; ++i) current->orphans[i].next_free = i + 1;
    current->orphans[NUM_NETSTACK_TCP_CONN - 1].next_free = -1;
    iip_dpdk_engine_init(&current->engine, NULL);
    assert((base.evbase = lem_backend_init(&base)));
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    listening = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(listening >= 0 && !lem_bind(listening, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!lem_listen(listening, PEERS));
    for (unsigned i = 0; i < connections; ++i) frame(i, RTE_TCP_SYN_FLAG, 0, 0, 0, 0);
    dispatch_all();
    for (unsigned i = 0; i < connections; ++i) frame(i, RTE_TCP_ACK_FLAG, 0, 0, peers[i].ack, 0);
    dispatch_all();
    for (unsigned i = 0; i < connections; ++i) {
        struct sockaddr_in from;
        socklen_t len = sizeof(from);
        int fd = lem_accept(listening, (struct sockaddr *)&from, &len);
        assert(fd >= 0);
        struct peer *p = &peers[ntohs(from.sin_port) - 10000];
        p->fd = fd;
        assert(!lem_backend_add(&base, fd, 0, EV_READ, NULL));
    }
}
static struct iip_workspace *workspace(void) { return current->engine.workspace; }
/* Every connection is as it was, and nothing is held any more. */
static void stop(unsigned connections)
{
    for (unsigned i = 0; i < connections; ++i) {
        char byte;
        /* Drain both sent_ring and any Nagle-held PBs waiting in tx_ring. */
        for (unsigned k = 0; k < 16; ++k) {
            uint32_t before = peers[i].ack;
            frame(i, RTE_TCP_ACK_FLAG, peers[i].seq, 0, before, 0);
            dispatch_all();
            if (peers[i].ack == before) break;
        }
        assert(!peers[i].resets && lem_read(peers[i].fd, &byte, 1) == -1 && errno == EAGAIN);
    }
    assert(free_pbs(workspace()) == II_CONF_POOL_NUM_PB && !current->rx_count);
    assert(rte_mempool_full(pktmbuf_pool[0]));
    struct linger linger = {1, 0};
    for (unsigned i = 0; i < connections; ++i) {
        assert(!lem_setsockopt(peers[i].fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
        assert(!lem_close(peers[i].fd));
    }
    assert(!lem_close(listening));
    dispatch_all();
    lem_backend_dealloc(&base);
    struct iip_workspace *w = workspace();
    assert(!w->tcp.used_conns.cnt && !w->tcp_conns.used_cnt && !w->pbs.used_cnt);
    assert(!iip_dpdk_engine_destroy(&current->engine));
    assert(rte_mempool_full(pktmbuf_pool[0]));
    free(current);
    current = NULL;
}
/* Reads all there is of a peer's stream; `from`: the bytes read before. */
static uint32_t read_all(unsigned peer, uint32_t from)
{
    uint8_t bytes[4096];
    for (;;) {
        ssize_t n = lem_read(peers[peer].fd, bytes, sizeof(bytes));
        if (n < 0 && errno == EAGAIN) return from;
        if (n <= 0) {
            fprintf(stderr, "peer %u: read at %u: %s\n", peer, from, n ? strerror(errno) : "end");
            abort();
        }
        for (ssize_t i = 0; i < n; ++i) assert(bytes[i] == pattern(peer, from + (uint32_t)i));
        from += (uint32_t)n;
    }
}

/* A frame of each connection is lost, and more segments follow than iip has
 * packet buffers. iip lives, others are served while the gaps stay open, and
 * once the peers send again what has no ACK, every byte arrives in order. */
static void beyond_a_gap(void)
{
    enum { CONNECTIONS = 128, SEGMENTS = 100, SIZE = 16 };
    start(CONNECTIONS + 1);
    for (unsigned s = 1; s < SEGMENTS; ++s) {
        for (unsigned i = 0; i < CONNECTIONS; ++i) data(i, s * SIZE, SIZE);
        dispatch();
    }
    dispatch_all();
    unsigned held = II_CONF_POOL_NUM_PB - free_pbs(workspace());
    assert(held > 0 && held <= CONNECTIONS * (II_CONF_TCP_RING_SLOT_LEN - 1));
    /* The one without a gap: a request, its answer, 200 times. */
    for (unsigned k = 0; k < 200; ++k) {
        struct peer *p = &peers[CONNECTIONS];
        uint32_t before = p->ack;
        data(CONNECTIONS, p->seq, SIZE);
        dispatch_all();
        assert(read_all(CONNECTIONS, p->seq) == p->seq + SIZE);
        p->seq += SIZE;
        if (lem_write(p->fd, "answer", 6) != 6) {
            fprintf(stderr, "write %u beside the gaps: %s\n", k, strerror(errno));
            abort();
        }
        dispatch_all();
        assert(p->ack == before + 6);
    }
    for (unsigned s = 0; s < SEGMENTS; ++s) {
        for (unsigned i = 0; i < CONNECTIONS; ++i) {
            if (peers[i].seq > s * SIZE) continue;
            data(i, s * SIZE, SIZE);
            dispatch_all();
            peers[i].seq = read_all(i, peers[i].seq);
            assert(peers[i].seq >= (s + 1) * SIZE);
        }
    }
    for (unsigned i = 0; i < CONNECTIONS; ++i) assert(peers[i].seq == SEGMENTS * SIZE);
    stop(CONNECTIONS + 1);
    printf("beyond_a_gap: pass, %u packet buffers held beyond the gaps\n", held);
}

/* Every connection has as many sends without an ACK as it is let, and then
 * learns that they are lost: fast retransmit recovers them without running out
 * of packet buffers. */
static void lost_sends(void)
{
    enum { CONNECTIONS = 200 };
    start(CONNECTIONS);
    int nodelay = 1;
    for (unsigned i = 0; i < CONNECTIONS; ++i)
        assert(!lem_setsockopt(peers[i].fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay)));
    unsigned sent[CONNECTIONS] = {0}, all = 0;
    /* ACKs open the congestion windows. */
    for (unsigned round = 1; round <= 7; ++round) {
        for (unsigned i = 0; i < CONNECTIONS; ++i) {
            for (unsigned k = 0; k < round; ++k) assert(lem_write(peers[i].fd, "x", 1) == 1);
            for (unsigned k = 0; k < round; ++k) {
                dispatch_all();
                frame(i, RTE_TCP_ACK_FLAG, 0, 0, peers[i].ack, 0);
            }
            dispatch_all();
        }
    }
    uint32_t una[CONNECTIONS];
    for (unsigned i = 0; i < CONNECTIONS; ++i) una[i] = peers[i].ack;
    for (unsigned more = 1; more;) {
        more = 0;
        for (unsigned i = 0; i < CONNECTIONS; ++i)
            if (lem_write(peers[i].fd, "y", 1) == 1) { ++sent[i]; ++all; ++more; }
            else assert(errno == EAGAIN);
    }
    dispatch_all();
    assert(all == CONNECTIONS * LEM_TX_LIMIT);
    unsigned before = 0, resent = 0;
    for (unsigned i = 0; i < CONNECTIONS; ++i) before += peers[i].segments;
    least_free = II_CONF_POOL_NUM_PB;
    for (unsigned k = 0; k < 3; ++k)
        for (unsigned i = 0; i < CONNECTIONS; ++i)
            if (peers[i].ack - una[i] > 1) frame(i, RTE_TCP_ACK_FLAG, 0, 0, una[i], 0);
    dispatch_all();
    for (unsigned i = 0; i < CONNECTIONS; ++i) resent += peers[i].segments;
    resent -= before;
    unsigned least = least_free;
    assert(resent >= CONNECTIONS);
    for (unsigned k = 0; k < 200; ++k) {
        for (unsigned i = 0; i < CONNECTIONS; ++i) frame(i, RTE_TCP_ACK_FLAG, 0, 0, peers[i].ack, 0);
        dispatch_all();
    }
    for (unsigned i = 0; i < CONNECTIONS; ++i) {
        assert(peers[i].ack - una[i] == sent[i]);
        assert(lem_write(peers[i].fd, "z", 1) == 1);
        dispatch_all();
    }
    stop(CONNECTIONS);
    printf("lost_sends: pass, %u sends without an ACK, %u sent again, at least %u packet buffers free\n", all, resent, least);
}

/* The application is late: more segments wait to be read than the adapter
 * keeps in their mbufs. No connection pays for it, and every byte is there. */
static void unread(void)
{
    enum { CONNECTIONS = 8, SEGMENTS = 1500, SIZE = 16 };
    start(CONNECTIONS + 1);
    for (unsigned s = 0; s < SEGMENTS; ++s) {
        for (unsigned i = 0; i <= CONNECTIONS; ++i) data(i, s * SIZE, SIZE);
        dispatch();
    }
    dispatch_all();
    unsigned held = rte_mempool_in_use_count(pktmbuf_pool[0]);
    for (unsigned i = 0; i < CONNECTIONS; ++i) {
        /* In pieces that end inside a segment, and then the rest. */
        uint8_t bytes[7];
        for (; peers[i].seq < 700; peers[i].seq += sizeof(bytes)) {
            ssize_t n = lem_read(peers[i].fd, bytes, sizeof(bytes));
            if (n < 0) fprintf(stderr, "peer %u: read at %u: %s\n", i, peers[i].seq, strerror(errno));
            assert(n == sizeof(bytes));
            for (unsigned k = 0; k < sizeof(bytes); ++k) assert(bytes[k] == pattern(i, peers[i].seq + k));
        }
        assert((peers[i].seq = read_all(i, peers[i].seq)) == SEGMENTS * SIZE);
        assert(!peers[i].resets && lem_write(peers[i].fd, "x", 1) == 1);
        dispatch_all();
    }
    /* The last one is closed with all of its data unread. */
    struct linger linger = {1, 0};
    assert(!lem_setsockopt(peers[CONNECTIONS].fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!lem_close(peers[CONNECTIONS].fd));
    dispatch_all();
    assert(peers[CONNECTIONS].resets == 1);
    stop(CONNECTIONS);
    printf("unread: pass, %u segments unread, %u mbufs held\n", SEGMENTS * (CONNECTIONS + 1), held);
}

/* A dispatch reports many ready connections, and the application takes 5 ms to
 * serve them. 400 frames arrive in each millisecond, and the card's ring keeps
 * NUM_RX_DESC: the reads and writes have to take them, or they are lost. */
static void long_pass(void)
{
    enum { CONNECTIONS = 200, SIZE = 16, STEPS = 2500 };
    static const char answer[94];
    start(CONNECTIONS + 2);
    uint32_t got[CONNECTIONS] = {0};
    uint8_t bytes[2048];
    ssize_t n = 0;
    stopped = now_ns();
    /* A short pass: the next dispatch is soon enough, and costs no look at the clock. */
    for (unsigned i = 0; i < ETH_RX_BATCH; ++i) { data(i, 0, SIZE); peers[i].seq = SIZE; }
    dispatch();
    data(ETH_RX_BATCH, 0, SIZE);
    peers[ETH_RX_BATCH].seq = SIZE;
    stopped += 1000000;
    asked = 0;
    for (unsigned i = 0; i < ETH_RX_BATCH; ++i) {
        assert(lem_read(peers[i].fd, bytes, sizeof(bytes)) == SIZE);
        assert(lem_write(peers[i].fd, answer, sizeof(answer)) == sizeof(answer));
        got[i] = SIZE;
    }
    assert(!asked && last - first == 1);
    dispatch_all();
    /* The long one: 2 us for a request, or for finding none. */
    unsigned most = 0, sent = 0;
    for (unsigned step = 0; step < STEPS; ++step) {
        stopped += 2000;
        if (step % 5) {
            struct peer *p = &peers[sent++ % CONNECTIONS];
            data((unsigned)(p - peers), p->seq, SIZE);
            p->seq += SIZE;
        }
        if (last - first > most) most = last - first;
        unsigned i = step * 7 % CONNECTIONS;
        n = lem_read(peers[i].fd, bytes, SIZE);
        assert(n == SIZE || (n == -1 && errno == EAGAIN));
        if (n < 0) continue;
        for (unsigned k = 0; k < SIZE; ++k) assert(bytes[k] == pattern(i, got[i] + k));
        got[i] += SIZE;
        n = lem_write(peers[i].fd, answer, sizeof(answer));
        assert(n == sizeof(answer) || (n == -1 && errno == EAGAIN));
    }
    if (most > NUM_RX_DESC) {
        fprintf(stderr, "peer 0: %u frames waited, the ring keeps %u\n", most, NUM_RX_DESC);
        abort();
    }
    dispatch_all();
    for (unsigned i = 0; i < CONNECTIONS; ++i) assert(read_all(i, got[i]) == peers[i].seq);
    dispatch_all();
    /* A reset that iip takes in within the read or the write itself. The adapter
     * reports ECONNRESET. */
    for (unsigned i = CONNECTIONS; i < CONNECTIONS + 2; ++i) {
        frame(i, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG, 0, 0, peers[i].ack, 0);
        stopped += 1000000;
        for (unsigned calls = 0; first != last; ++calls) {
            assert(calls < 1000);
            n = i == CONNECTIONS ? lem_read(peers[i].fd, bytes, SIZE) : lem_write(peers[i].fd, answer, 1);
            assert(first == last || n == 1 || (n == -1 && errno == EAGAIN));
        }
        assert(n == -1 && errno == ECONNRESET);
        assert(!lem_close(peers[i].fd));
        dispatch_all();
    }
    /* The host's clock goes on where the stopped one is. */
    uint64_t then = stopped;
    stopped = 0;
    while (now_ns() < then) sched_yield();
    stop(CONNECTIONS);
    printf("long_pass: pass, %u frames arrived, at most %u waited\n", sent, most);
}

static void gathered(void)
{
    for (unsigned i = 0; i < sizeof(answer_bytes); ++i) answer_bytes[i] = pattern(1, i);
    const unsigned sizes[] = {511, 512, 513, 1448, 1449, 1500};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        advertised = sizes[i] == 1500 ? 536 : 1460;
        start(1);
        int fd = peers[0].fd;
        struct iovec parts[] = {{answer_bytes, 17}, {0}, {answer_bytes + 17, sizes[i] - 17}};
        struct msghdr msg = {.msg_iov = parts, .msg_iovlen = 3};
        unsigned available = free_pbs(workspace());
        fail_alloc = 1;
        assert(lem_sendmsg(fd, &msg, 0) == -1 && errno == EAGAIN);
        fail_alloc = 0;
        assert(free_pbs(workspace()) == available);
        unsigned limit = advertised < 1360 - 40 ? advertised : 1360 - 40;
        expected = sizes[i] < limit ? sizes[i] : limit;
        assert(lem_sendmsg(fd, &msg, 0) == expected);
        assert(free_pbs(workspace()) == available - 1);
        unsigned before = peers[0].segments;
        dispatch_all();
        assert(!expected && peers[0].segments == before + 1);
        if (sizes[i] == 513) {
            asked = 0;
            dispatch();
            assert(asked == 2); /* One dispatch deadline and one iip timer sample. */
        }
        stop(1);
    }
    advertised = 1460;
}

/* Required stream-end, backpressure, wakeup, deferred-FIN, timeout and reset
 * behaviour, plus 256 concurrent connections and 1024-entry ring depth. */
static void close_lifecycle(void)
{
    assert(NUM_RX_DESC == 1024 && NUM_TX_DESC == 1024);
    /* 256 concurrent connections accepted through the backlog. */
    start(PEERS);
    stop(PEERS);

    stopped = now_ns();
    start(4);
    int nodelay = 1;
    for (unsigned i = 0; i < 4; ++i)
        assert(!lem_setsockopt(peers[i].fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay)));

    /* 0: Peer closes with payload on FIN: last bytes delivered before EOF. */
    frame(0, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, 0, 12, peers[0].ack, 0);
    dispatch_all();
    uint8_t buf[16];
    assert(lem_read(peers[0].fd, buf, sizeof(buf)) == 12);
    for (unsigned k = 0; k < 12; ++k) assert(buf[k] == pattern(0, k));
    assert(lem_read(peers[0].fd, buf, sizeof(buf)) == 0);
    assert(!lem_close(peers[0].fd));
    dispatch_all();
    assert(peers[0].fins == 1);
    frame(0, RTE_TCP_ACK_FLAG, 13, 0, peers[0].ack, 0);
    dispatch_all();

    /* 4: 3rd handshake ACK carries payload + FIN: last bytes delivered before EOF. */
    frame(4, RTE_TCP_SYN_FLAG, 0, 0, 0, 0);
    dispatch_all();
    frame(4, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, 0, 9, peers[4].ack, 0);
    dispatch_all();
    peers[4].fd = lem_accept(listening, NULL, NULL);
    assert(peers[4].fd >= 0);
    assert(lem_read(peers[4].fd, buf, sizeof(buf)) == 9);
    for (unsigned k = 0; k < 9; ++k) assert(buf[k] == pattern(4, k));
    assert(lem_read(peers[4].fd, buf, sizeof(buf)) == 0);
    assert(!lem_close(peers[4].fd));
    dispatch_all();
    assert(peers[4].fins == 1);
    frame(4, RTE_TCP_ACK_FLAG, 10, 0, peers[4].ack, 0);
    dispatch_all();

    /* 1: Send backpressure -> EAGAIN -> EV_WRITE wakeup -> closing waits for all accepted bytes. */
    assert(!lem_backend_add(&base, peers[1].fd, EV_READ, EV_WRITE, NULL));
    uint32_t una1 = peers[1].ack;
    for (unsigned k = 0; k < LEM_TX_LIMIT; ++k)
        assert(lem_write(peers[1].fd, "abcdef", 6) == 6);
    assert(lem_write(peers[1].fd, "Z", 1) == -1 && errno == EAGAIN);
    memset(last_events, 0, sizeof(last_events));
    dispatch_all();
    assert(!(last_events[peers[1].fd] & EV_WRITE));
    /* Peer ACKs first 6 bytes -> room appears and EV_WRITE wakes. */
    frame(1, RTE_TCP_ACK_FLAG, 0, 0, una1 + 6, 0);
    memset(last_events, 0, sizeof(last_events));
    dispatch_all();
    assert(last_events[peers[1].fd] & EV_WRITE);
    /* Fill the 7th slot again, then close: FIN must wait until room opens and all bytes are sent. */
    assert(lem_write(peers[1].fd, "Z", 1) == 1);
    assert(!lem_close(peers[1].fd));
    dispatch_all();
    assert(!peers[1].fins); /* All 7 slots occupied: FIN deferred. */
    frame(1, RTE_TCP_ACK_FLAG, 0, 0, peers[1].ack, 0);
    dispatch_all();
    assert(peers[1].fins == 1 && peers[1].ack == una1 + LEM_TX_LIMIT * 6 + 1 + 1);
    frame(1, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, 0, 0, peers[1].ack, 0);
    dispatch_all();

    /* 2: Unanswered sends exhaust R2 retries -> ETIMEDOUT. */
    assert(lem_write(peers[2].fd, "timeout", 7) == 7);
    dispatch_all();
    for (unsigned step = 0; step < 30; ++step) {
        stopped += 65000000000ULL; /* > max RTO */
        dispatch();
        if (lem_read(peers[2].fd, buf, 1) == -1 && errno == ETIMEDOUT) break;
    }
    assert(lem_read(peers[2].fd, buf, 1) == -1 && errno == ETIMEDOUT);
    assert(lem_write(peers[2].fd, "x", 1) == -1 && errno == ETIMEDOUT);
    int err = 0;
    socklen_t elen = sizeof(err);
    assert(!lem_getsockopt(peers[2].fd, SOL_SOCKET, SO_ERROR, &err, &elen) && err == ETIMEDOUT);
    assert(!lem_close(peers[2].fd));

    /* 3: Peer reset -> ECONNRESET. */
    frame(3, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG, 0, 0, peers[3].ack, 0);
    dispatch_all();
    assert(lem_read(peers[3].fd, buf, 1) == -1 && errno == ECONNRESET);
    assert(lem_write(peers[3].fd, "x", 1) == -1 && errno == ECONNRESET);
    assert(!lem_getsockopt(peers[3].fd, SOL_SOCKET, SO_ERROR, &err, &elen) && err == ECONNRESET);
    assert(!lem_close(peers[3].fd));

    /* Let peer 1 TIME_WAIT expire (2 * MSL) so workspace drains completely. */
    stopped += (uint64_t)(IIP_CONF_TCP_MSL_SEC * 2 + 2) * 1000000000ULL;
    dispatch_all();
    assert(!lem_close(listening));
    lem_backend_dealloc(&base);
    assert(!iip_dpdk_engine_destroy(&current->engine));
    assert(rte_mempool_full(pktmbuf_pool[0]));
    free(current);
    current = NULL;
    stopped = 0;
    puts("close_lifecycle: pass");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    cpu_set_t cpus;
    assert(!sched_getaffinity(0, sizeof(cpus), &cpus));
    int cpu = 0;
    while (!CPU_ISSET(cpu, &cpus)) ++cpu;
    char mapping[32];
    snprintf(mapping, sizeof(mapping), "0@%d", cpu);
    char *eal[] = {argv[0], "--lcores", mapping, "--no-pci", "--no-huge", "-m", "512",
                   "--no-shconf", "--no-telemetry", "--log-level=error", NULL};
    assert(rte_eal_init(10, eal) >= 0);
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-backlog", 65535, 256, 0, RTE_MBUF_DEFAULT_BUF_SIZE,
                                              SOCKET_ID_ANY);
    assert(pktmbuf_pool[0]);
    static void *queues[RTE_MAX_QUEUES_PER_PORT];
    queues[0] = queues;
    rte_eth_fp_ops[0].rxq.data = rte_eth_fp_ops[0].txq.data = queues;
    static void *callbacks[RTE_MAX_QUEUES_PER_PORT];
    rte_eth_fp_ops[0].rxq.clbk = rte_eth_fp_ops[0].txq.clbk = (void *)callbacks;
    rte_eth_fp_ops[0].rx_pkt_burst = receive_frames;
    rte_eth_fp_ops[0].tx_pkt_prepare = prepare_frames;
    rte_eth_fp_ops[0].tx_pkt_burst = send_frames;
    ip4_addr_be[0] = htonl(0x0a000001);
    memcpy(ports_eth_addr[0].addr_bytes, "\2\0\0\0\0\1", 6);
    static const struct { const char *name; void (*run)(void); } tests[] = {
        {"beyond_a_gap", beyond_a_gap}, {"lost_sends", lost_sends}, {"unread", unread},
        {"long_pass", long_pass}, {"gathered", gathered}, {"close_lifecycle", close_lifecycle},
    };
    unsigned ran = 0;
    for (unsigned i = 0; i < sizeof(tests) / sizeof(*tests); ++i)
        if (argc < 2 || !strcmp(argv[1], tests[i].name)) {
            puts(tests[i].name); /* stdout has its buffer before the heap is measured. */
            size_t heap = __sanitizer_get_current_allocated_bytes();
            tests[i].run();
            assert(__sanitizer_get_current_allocated_bytes() == heap);
            ++ran;
        }
    assert(ran);
    return 0;
}
