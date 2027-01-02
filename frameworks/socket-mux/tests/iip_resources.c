/* Run: timeout 600 sh frameworks/socket-mux/tests/iip_resources.sh
 * Real DPDK/native adapter internals; no NIC polling or packet API replacements. */
#define SOCKET_IIP_SELFTEST
#define _GNU_SOURCE
#include <rte_ethdev.h>
/* Every port claims LRO, as a mlx5 one does: start-up must not ask for it.
 * The pcap driver has none, so rte_eth_dev_configure() would refuse it too. */
static int lro_dev_info_get(uint16_t port, struct rte_eth_dev_info *info)
{
    int rc = rte_eth_dev_info_get(port, info);
    info->rx_offload_capa |= RTE_ETH_RX_OFFLOAD_TCP_LRO;
    info->max_lro_pkt_size = 65280;
    return rc;
}
#define rte_eth_dev_info_get(port, info) lro_dev_info_get(port, info)
#include "../src/iip.c"
/* Release has no assertions in the adapter; the test keeps its own. */
#undef NDEBUG
#include <assert.h>
#include <sys/wait.h>

static void intrinsic_options(void)
{
    int fd = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert(fd >= 0);
    lookup(fd)->error = EIO;
    const int levels[] = {SOL_SOCKET, IPPROTO_TCP, SOL_SOCKET};
    const int options[] = {SO_REUSEPORT, TCP_NODELAY, SO_RCVLOWAT};
    for (unsigned i = 0; i < 3; ++i) {
        int level = levels[i], option = options[i], value = -1;
        socklen_t len = sizeof(value);
        assert(!mux_getsockopt(fd, level, option, &value, &len));
        assert(value == (option != TCP_NODELAY) && len == sizeof(value));
        const int enabled[] = {1, 2, -7};
        for (unsigned j = 0; j < (option == SO_RCVLOWAT ? 1u : 3u); ++j) {
            assert(!mux_setsockopt(fd, level, option, &enabled[j], sizeof(int)));
            value = -1;
            len = sizeof(value) + 1;
            assert(!mux_getsockopt(fd, level, option, &value, &len));
            assert(value == 1 && len == sizeof(value));
        }
        if (option == TCP_NODELAY) {
            value = 0;
            assert(!mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)));
            assert(!mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) && !value);
        } else {
            const int unsupported_values[] = {0, -1, 2};
            for (unsigned j = 0; j < (option == SO_RCVLOWAT ? 3u : 1u); ++j) {
                value = unsupported_values[j];
                len = sizeof(value);
                assert(mux_setsockopt(fd, level, option, &value, sizeof(value)) == -1 && errno == ENOTSUP);
                assert(!mux_getsockopt(fd, level, option, &value, &len) && value == 1);
            }
        }
        assert(mux_setsockopt(fd, level, option, NULL, sizeof(value)) == -1 && errno == EFAULT);
        assert(mux_setsockopt(fd, level, option, &value, sizeof(value) - 1) == -1 && errno == EINVAL);
        assert(mux_getsockopt(fd, level, option, NULL, &len) == -1 && errno == EFAULT);
        assert(mux_getsockopt(fd, level, option, &value, NULL) == -1 && errno == EFAULT);
        len = sizeof(value) - 1;
        assert(mux_getsockopt(fd, level, option, &value, &len) == -1 && errno == EINVAL);
        len = sizeof(value);
        const int invalid[] = {-1, HANDLE_COUNT};
        for (unsigned j = 0; j < 2; ++j) {
            assert(mux_setsockopt(invalid[j], level, option, &value, len) == -1 && errno == EBADF);
            assert(mux_getsockopt(invalid[j], level, option, &value, &len) == -1 && errno == EBADF);
        }
        assert(mux_setsockopt(fd, (level == SOL_SOCKET ? IPPROTO_TCP : SOL_SOCKET), option, &value, len) == -1 && errno == ENOPROTOOPT);
        assert(mux_getsockopt(fd, (level == SOL_SOCKET ? IPPROTO_TCP : SOL_SOCKET), option, &value, &len) == -1 && errno == ENOPROTOOPT);
        int ep = mux_epoll_create1(0);
        assert(ep >= 0);
        assert(mux_setsockopt(ep, level, option, &value, len) == -1 && errno == ENOTSOCK);
        assert(mux_getsockopt(ep, level, option, &value, &len) == -1 && errno == ENOTSOCK);
        assert(!mux_close(ep));
    }
    int value = 1;
    socklen_t len = sizeof(value);
    /* Intrinsic option queries must not consume the pending socket error. */
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len) && value == EIO);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len) && !value);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &len) && value == SOCK_STREAM);
    value = 1;
    const int unsupported[] = {SO_REUSEADDR, SO_SNDBUF, SO_RCVBUF};
    for (unsigned i = 0; i < 3; ++i) {
        assert(mux_setsockopt(fd, SOL_SOCKET, unsupported[i], &value, len) == -1 && errno == ENOPROTOOPT);
        assert(mux_getsockopt(fd, SOL_SOCKET, unsupported[i], &value, &len) == -1 && errno == ENOPROTOOPT);
    }
    /* SPDK startup order: REUSEPORT, NODELAY, then abortive linger. */
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &value, sizeof(value)));
    assert(!mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)));
    struct linger linger = {1, 0}, got;
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    len = sizeof(got);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &got, &len));
    assert(got.l_onoff == 1 && !got.l_linger && len == sizeof(got));
    assert(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, NULL, sizeof(linger)) == -1 && errno == EFAULT);
    assert(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger) - 1) == -1 && errno == EINVAL);
    linger.l_linger = 2;
    assert(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == -1 && errno == ENOTSUP);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &got, &len));
    assert(got.l_onoff == 1 && !got.l_linger);
    linger.l_onoff = 0;
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &got, &len));
    assert(!got.l_onoff && got.l_linger == 2);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8081)};
    assert(!mux_bind(fd, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(fd, 8));
    int duplicate = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(duplicate >= 0);
    assert(!mux_setsockopt(duplicate, SOL_SOCKET, SO_REUSEPORT, &value, sizeof(value)));
    assert(mux_bind(duplicate, (struct sockaddr *)&addr, sizeof(addr)) == -1 && errno == EADDRINUSE);
    assert(!mux_close(duplicate));
    assert(!mux_close(fd));
    for (unsigned i = 0; i < 3; ++i) {
        len = sizeof(value);
        assert(mux_setsockopt(fd, levels[i], options[i], &value, len) == -1 && errno == EBADF);
        assert(mux_getsockopt(fd, levels[i], options[i], &value, &len) == -1 && errno == EBADF);
    }
}

static uint8_t local_mac[6] = {2, 0, 0, 0, 0, 1};
static uint8_t peer_mac[6] = {2, 0, 0, 0, 0, 2};

static struct iip_workspace *alloc_workspace(void)
{
    struct iip_workspace *w = calloc(1, sizeof(*w));
    assert(w);
    for (uint32_t i = 0; i < II_CONF_POOL_NUM_PB; i++) w->pbs.queue[i] = i;
    for (uint32_t i = 0; i < II_CONF_POOL_NUM_TCP_CONN; i++) w->tcp_conns.queue[i] = i;
    for (uint32_t i = 0; i < IIP_CONF_TCP_CONN_HT_SIZE; i++) w->tcp.conns_ht[i] = 0xffff;
    return w;
}

static struct ii_tcp_conn *alloc_test_conn(struct iip_workspace *w, uint8_t state,
                                           unsigned port)
{
    struct ii_tcp_conn *c = NULL;
    assert(ii_alloc_tcp_conn(&w->tcp_conns, &c) == IIP_ERR_OK && c);
    w->tcp.used_conns.conn_id[w->tcp.used_conns.cnt++] = ii_idx_tcp_conn(&w->tcp_conns, c);
    ii_ipv4_tcp_conn_init(w, c, local_mac, htonl(0x0a000001), htons(8080),
                          peer_mac, htonl(0x0a000002), htons(port), htonl(100));
    c->state = state;
    c->flags |= II_TCP_CONN_FLAGS_OPT_SET_TS;
    if (state != II_TCP_STATE_SYN_RECVD && state != II_TCP_STATE_SYN_SENT)
        c->flags |= II_TCP_CONN_FLAGS_APP_ACCEPTED;
    c->acked_seq = c->sent_seq = c->seq;
    c->peer_win = UINT16_MAX; /* open: admission also asks for the peer's window */
    c->ws = 4;
    c->flow_win = (uint32_t)c->peer_win << c->ws;
    return c;
}

static void init_pb_from_mbuf(struct ii_pb *pb, struct rte_mbuf *m)
{
    memset(pb, 0, sizeof(*pb));
    pb->cnt = 1;
    pb->part_pkt[0].p = m;
    pb->part_pkt[0].head_len = rte_pktmbuf_data_len(m) < II_PB_DATA_HEAD_LEN ?
        rte_pktmbuf_data_len(m) : II_PB_DATA_HEAD_LEN;
    memcpy(pb->part_pkt[0].head, rte_pktmbuf_mtod(m, const uint8_t *), pb->part_pkt[0].head_len);
    uint8_t l4_off = II_ETH_HDR_LEN + ii_extract_ipv4_hdr_len(&pb->part_pkt[0].head[II_ETH_HDR_LEN]);
    ii_tcp_pb_init__base(pb, l4_off);
    assert(ii_tcp_pb_init__payload_len(pb) == IIP_ERR_OK);
}

static void set_eth_hdr(uint8_t *data, const uint8_t src[6], const uint8_t dst[6])
{
    struct rte_ether_hdr *eth = (void *)data;
    memcpy(eth->dst_addr.addr_bytes, dst, 6);
    memcpy(eth->src_addr.addr_bytes, src, 6);
    eth->ether_type = htons(RTE_ETHER_TYPE_IPV4);
}

/* Check both retained packet nodes, mbuf chains, native credit and ready links. */
static void check_peek(int fd, int epfd, const char *expected, size_t len, int flags)
{
    struct slot *s = lookup(fd), *ep = lookup(epfd);
    struct slot before = *s, ep_before = *ep;
    struct rx_packet packets[2];
    unsigned count = 0, pool = rte_mempool_avail_count(pktmbuf_pool[0]);
    uint32_t used = s->conn ? s->conn->buf.used : 0;
    uint32_t adv = s->conn ? s->conn->buf.adv_cnt : 0;
    struct iip_workspace *w = current->engine.workspace;
    uint32_t native_used = w->pbs.used_cnt;
    uint32_t mask = readiness(s);
    for (struct rx_packet *p = s->rx_head; p; p = p->next) {
        assert(count < 2);
        packets[count++] = *p;
    }
    char buf[64];
    size_t n = strlen(expected);
    if (n > len) n = len;
    memset(buf, 0x5a, sizeof(buf));
    assert(mux_recv(fd, buf, len, flags | MSG_PEEK) == (ssize_t)n);
    assert(!memcmp(buf, expected, n) && buf[n] == 0x5a);
    /* Vector peeking stays unsupported: never repeat the stream prefix. */
    char vector_buf[8] = "--------";
    struct iovec iov[] = {{vector_buf, 3}, {vector_buf + 3, 5}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2,
                         .msg_flags = 123, .msg_controllen = 7};
    struct msghdr msg_before = msg;
    for (unsigned i = 0; i < 2; ++i) {
        int peek_flags = MSG_PEEK | (i ? MSG_DONTWAIT : 0);
        assert(mux_recvmsg(fd, NULL, peek_flags) == -1 && errno == EFAULT);
        assert(mux_recvmsg(fd, &msg, peek_flags) == -1 && errno == ENOTSUP);
        assert(!memcmp(vector_buf, "--------", sizeof(vector_buf)));
        assert(!memcmp(&msg, &msg_before, sizeof(msg)));
    }
    assert(!memcmp(s, &before, sizeof(*s)) && !memcmp(ep, &ep_before, sizeof(*ep)));
    assert(readiness(s) == mask && rte_mempool_avail_count(pktmbuf_pool[0]) == pool);
    assert(!s->conn || (s->conn->buf.used == used && s->conn->buf.adv_cnt == adv));
    assert(w->pbs.used_cnt == native_used);
    count = 0;
    for (struct rx_packet *p = s->rx_head; p; p = p->next) {
        assert(!memcmp(p, &packets[count++], sizeof(*p)));
        for (struct rte_mbuf *m = p->mbuf; m; m = m->next) {
            assert(rte_mbuf_refcnt_read(m) == 1);
            assert(rte_mbuf_refcnt_read(rte_mbuf_from_indirect(m)) == 2);
        }
    }
}

static void peek_timeout(int signal)
{
    (void)signal;
    _exit(0);
}

static void peek_receive(struct rte_mbuf *template)
{
    void *opaque = current->engine.opaque;
    struct iip_workspace *w = alloc_workspace();
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    struct ii_tcp_conn *conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, 12347);
    int fd = allocate(CONNECTION), ep = mux_epoll_create1(0);
    assert(fd >= 0 && ep >= 0);
    struct slot *s = lookup(fd);
    s->conn = conn;
    conn->opaque = s;
    s->io = ((void **)opaque)[0];
    struct epoll_event event = {.events = EPOLLIN | EPOLLRDHUP, .data.fd = fd};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event));
    char buf[64];
    /* SPDK's live-empty probe, plus per-call nonblocking on a blocking fd. */
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    assert(mux_recv(fd, buf, 1, MSG_PEEK) == -1 && errno == EAGAIN);
    assert(!s->rx_head && !s->queued && !conn->buf.used);
    assert(!mux_fcntl(fd, F_SETFL, 0));
    assert(mux_recv(fd, buf, 1, MSG_PEEK | MSG_DONTWAIT) == -1 && errno == EAGAIN);
    /* No NICs: an empty blocking peek must keep pumping, not return EAGAIN. */
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(signal(SIGALRM, peek_timeout) != SIG_ERR);
        alarm(1);
        mux_recv(fd, buf, 1, MSG_PEEK);
        _exit(1);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(mux_recv(fd, NULL, 0, MSG_PEEK) == 0);
    assert(mux_recv(fd, NULL, 1, MSG_PEEK) == -1 && errno == EFAULT);
    assert(mux_recv(-1, NULL, 0, MSG_PEEK) == -1 && errno == EBADF);
    assert(mux_recv(HANDLE_COUNT, buf, 1, MSG_PEEK) == -1 && errno == EBADF);
    assert(mux_recv(ep, buf, 1, MSG_PEEK) == -1 && errno == ENOTCONN);
    const int invalid[] = {MSG_WAITALL, MSG_PEEK | MSG_WAITALL, MSG_PEEK | MSG_DONTWAIT | MSG_OOB};
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
        assert(mux_recv(fd, NULL, 0, invalid[i]) == -1 && errno == ENOTSUP);
    s->error = ECONNRESET;
    assert(mux_recv(fd, buf, 1, MSG_PEEK) == -1 && errno == ECONNRESET);
    assert(s->error == ECONNRESET && mux_recv(fd, NULL, 0, MSG_PEEK) == 0);
    s->error = 0;
    s->shut = true;
    assert(mux_recv(fd, buf, 1, MSG_PEEK) == 0);
    s->shut = false;
    unsigned pool = rte_mempool_avail_count(pktmbuf_pool[0]);
    struct rte_mbuf *m[2];
    for (unsigned i = 0; i < 2; ++i) {
        m[i] = rte_pktmbuf_alloc(pktmbuf_pool[0]);
        assert(m[i]);
        uint8_t *data = (void *)rte_pktmbuf_append(m[i], i ? 60 : 57);
        assert(data);
        memcpy(data, rte_pktmbuf_mtod(template, void *), 54);
        ((struct rte_ipv4_hdr *)(data + II_ETH_HDR_LEN))->total_length = htons(i ? 46 : 48);
        memcpy(data + 54, i ? "ijklmn" : "abc", i ? 6 : 3);
        if (!i) {
            struct rte_mbuf *tail = rte_pktmbuf_alloc(pktmbuf_pool[0]);
            assert(tail);
            void *bytes = rte_pktmbuf_append(tail, 5);
            assert(bytes);
            memcpy(bytes, "defgh", 5);
            assert(!rte_pktmbuf_chain(m[i], tail));
        }
        struct ii_pb pb;
        init_pb_from_mbuf(&pb, m[i]);
        conn->buf.used += pb.tcp.payload_len;
        assert(!iip_tcp_payload_cb(w, conn, &pb, opaque));
    }
    assert(s->queued && s->rx_head->next == s->rx_tail && conn->buf.used == 14 && !conn->buf.adv_cnt);
    check_peek(fd, ep, "abcdefghijklmn", 1, 0); /* SPDK buffered probe. */
    const size_t sizes[] = {0, 2, 5, 8, 11, 14, 32};
    for (unsigned repeat = 0; repeat < 2; ++repeat)
        for (unsigned i = 0; i < sizeof(sizes) / sizeof(*sizes); ++i)
            check_peek(fd, ep, "abcdefghijklmn", sizes[i], repeat ? MSG_DONTWAIT : 0);
    /* DPDK read failure: preserve nodes/offsets, including a partial result. */
    struct rx_packet *first = s->rx_head, *last = s->rx_tail;
    uint32_t offset = first->offset;
    first->offset = first->mbuf->pkt_len + 1;
    assert(mux_recv(fd, buf, 1, MSG_PEEK) == -1 && errno == EIO);
    assert(s->rx_head == first && first->offset == first->mbuf->pkt_len + 1);
    first->offset = offset;
    offset = last->offset;
    last->offset = last->mbuf->pkt_len + 1;
    assert(mux_recv(fd, buf, sizeof(buf), MSG_PEEK) == 8 && !memcmp(buf, "abcdefgh", 8));
    assert(s->rx_head == first && first->length == 8 && conn->buf.used == 14);
    last->offset = offset;
    /* Read advances into a segment; peek must start at the retained offset. */
    struct iovec iov[] = {{buf, 2}, {buf + 2, 2}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    assert(mux_recvmsg(fd, &msg, 0) == 4 && !memcmp(buf, "abcd", 4));
    assert(conn->buf.adv_cnt == 4 && s->rx_head->offset == 58 && s->rx_head->length == 4);
    check_peek(fd, ep, "efghijklmn", sizeof(buf), 0);
    s->error = ECONNRESET; /* Buffered data wins over pending error. */
    check_peek(fd, ep, "efghijklmn", sizeof(buf), 0);
    s->error = 0;
    assert(mux_recv(fd, buf, 5, MSG_DONTWAIT) == 5 && !memcmp(buf, "efghi", 5));
    assert(conn->buf.adv_cnt == 9 && s->rx_head == s->rx_tail);
    check_peek(fd, ep, "jklmn", sizeof(buf), MSG_DONTWAIT);
    assert(!iip_tcp_closed_cb(conn));
    assert(s->eof && !s->conn);
    check_peek(fd, ep, "jklmn", sizeof(buf), 0); /* Unread bytes before EOF. */
    iov[1].iov_len = sizeof(buf) - 2;
    memset(buf, 0x5a, sizeof(buf));
    assert(mux_recvmsg(fd, &msg, MSG_DONTWAIT) == 5 && !memcmp(buf, "jklmn", 5));
    assert(buf[5] == 0x5a && !msg.msg_flags && !msg.msg_controllen);
    check_peek(fd, ep, "", 1, 0); /* SPDK closed-and-drained probe. */
    assert(mux_recv(fd, buf, 1, 0) == 0);
    assert(!s->rx_head && !s->rx_tail);
    assert(!mux_close(fd) && !mux_close(ep));
    for (unsigned i = 0; i < 2; ++i) rte_pktmbuf_free(m[i]);
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == pool);
    current->engine.workspace = NULL;
    free(w);
}

/* One RX packet as the native engine hands it over; tail chains a second segment. */
static struct rte_mbuf *rx_segment(struct rte_mbuf *template, const char *payload, const char *tail)
{
    size_t n = strlen(payload), t = tail ? strlen(tail) : 0;
    struct rte_mbuf *m = rte_pktmbuf_alloc(pktmbuf_pool[0]);
    assert(m);
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + n);
    assert(data);
    memcpy(data, rte_pktmbuf_mtod(template, void *), 54);
    ((struct rte_ipv4_hdr *)(data + II_ETH_HDR_LEN))->total_length = htons(40 + n + t);
    memcpy(data + 54, payload, n);
    if (tail) {
        struct rte_mbuf *segment = rte_pktmbuf_alloc(pktmbuf_pool[0]);
        assert(segment);
        void *bytes = rte_pktmbuf_append(segment, t);
        assert(bytes);
        memcpy(bytes, tail, t);
        assert(!rte_pktmbuf_chain(m, segment));
    }
    return m;
}

/* Unread RX clones pin at most RX_HOLD_MBUFS per owner; past it payload is
 * copied and pins none, so a stalled reader cannot drain the shared pool. */
static void rx_hold_budget(struct rte_mbuf *template)
{
    void *opaque = current->engine.opaque;
    struct iip_workspace *w = alloc_workspace();
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    struct ii_tcp_conn *conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, 12348);
    int fd = allocate(CONNECTION), ep = mux_epoll_create1(0);
    assert(fd >= 0 && ep >= 0);
    struct slot *s = lookup(fd);
    s->conn = conn;
    conn->opaque = s;
    s->io = ((void **)opaque)[0];
    struct epoll_event event = {.events = EPOLLIN, .data.fd = fd};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event));
    unsigned pool = rte_mempool_avail_count(pktmbuf_pool[0]);
    assert(!current->rx_held);
    /* Other unread clones of this owner leave room for exactly one more. */
    current->rx_held = RX_HOLD_MBUFS - 2;
    struct rte_mbuf *cloned = rx_segment(template, "abc", NULL);
    struct ii_pb pb;
    init_pb_from_mbuf(&pb, cloned);
    conn->buf.used += pb.tcp.payload_len;
    assert(!iip_tcp_payload_cb(w, conn, &pb, opaque));
    assert(s->rx_tail && s->rx_tail->mbuf && current->rx_held == RX_HOLD_MBUFS);
    assert(rte_mbuf_refcnt_read(cloned) == 2 && rte_mempool_avail_count(pktmbuf_pool[0]) == pool - 2);
    /* At the budget: a two-segment packet is copied across its chain. */
    struct rte_mbuf *copied = rx_segment(template, "defg", "hij");
    init_pb_from_mbuf(&pb, copied);
    conn->buf.used += pb.tcp.payload_len;
    assert(!iip_tcp_payload_cb(w, conn, &pb, opaque));
    assert(s->rx_tail != s->rx_head && !s->rx_tail->mbuf && !s->error && !s->shut);
    assert(s->rx_tail->offset == 0 && s->rx_tail->length == 7 && current->rx_held == RX_HOLD_MBUFS);
    assert(rte_mbuf_refcnt_read(copied) == 1 && rte_mbuf_refcnt_read(copied->next) == 1);
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == pool - 4);
    rte_pktmbuf_free(copied); /* The copy no longer refers to the packet. */
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == pool - 2 && conn->buf.used == 10);
    check_peek(fd, ep, "abcdefghij", 16, 0);
    char buf[16];
    assert(mux_recv(fd, buf, 5, MSG_DONTWAIT) == 5 && !memcmp(buf, "abcde", 5));
    assert(current->rx_held == RX_HOLD_MBUFS - 2 && conn->buf.adv_cnt == 5);
    assert(rte_mbuf_refcnt_read(cloned) == 1 && s->rx_head == s->rx_tail && s->rx_head->offset == 2);
    check_peek(fd, ep, "fghij", 16, 0);
    assert(mux_recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == 5 && !memcmp(buf, "fghij", 5));
    assert(!s->rx_head && !s->rx_tail && conn->buf.adv_cnt == 10);
    /* Below the budget again: clone, and discard on close returns the byte credit. */
    init_pb_from_mbuf(&pb, cloned);
    conn->buf.used += pb.tcp.payload_len;
    assert(!iip_tcp_payload_cb(w, conn, &pb, opaque));
    assert(s->rx_head && s->rx_head->mbuf && current->rx_held == RX_HOLD_MBUFS);
    discard_rx(s);
    assert(!s->rx_head && conn->buf.adv_cnt == 13 && current->rx_held == RX_HOLD_MBUFS - 2);
    rte_pktmbuf_free(cloned);
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == pool);
    current->rx_held = 0;
    s->conn = NULL;
    assert(!mux_close(fd) && !mux_close(ep));
    current->engine.workspace = NULL;
    free(w);
}

static void admission(struct rte_mbuf *m, uint8_t state)
{
    struct iip_workspace *w = alloc_workspace();
    current->engine.workspace = w;
    struct ii_pb pb;
    init_pb_from_mbuf(&pb, m);
    uint8_t l4_off = II_ETH_HDR_LEN + ii_extract_ipv4_hdr_len(&pb.part_pkt[0].head[II_ETH_HDR_LEN]);
    uint32_t dst_ip_be = ii_extract_ipv4_dst_be(&pb.part_pkt[0].head[II_ETH_HDR_LEN]);
    /* Exhaust PBs: accept refuses at 64 free, accepts at 65 free. */
    w->pbs.used_cnt = II_CONF_POOL_NUM_PB - 64;
    assert(!iip_tcp_accept_cb(dst_ip_be, &pb, l4_off));
    w->pbs.used_cnt = II_CONF_POOL_NUM_PB - 65;
    assert(iip_tcp_accept_cb(dst_ip_be, &pb, l4_off));
    /* Exhaust all 512 native TCP connection slots. */
    for (unsigned i = 0; i < II_CONF_POOL_NUM_TCP_CONN; i++) {
        assert(iip_tcp_accept_cb(dst_ip_be, &pb, l4_off));
        alloc_test_conn(w, state, 10000 + i);
    }
    /* Native half-opens own no adapter handles or listener backlog entries. */
    assert(current->free_head >= 0 && current->reserve_head >= 0);
    assert(current->slots[0].pending == 0 && current->slots[0].backlog == 512);
    assert(w->tcp_conns.used_cnt == II_CONF_POOL_NUM_TCP_CONN);
    assert(!iip_tcp_accept_cb(dst_ip_be, &pb, l4_off));
    /* Returning one native connection restores admission. */
    assert(ii_free_tcp_conn(&w->tcp_conns, &w->tcp_conns.array[0]) == IIP_ERR_OK);
    w->tcp.used_conns.cnt--;
    assert(iip_tcp_accept_cb(dst_ip_be, &pb, l4_off));
    current->engine.workspace = NULL;
    free(w);
}

static void clone_failure(struct rte_mbuf *m)
{
    struct iip_workspace *w = alloc_workspace();
    struct rte_mbuf *held[255];
    unsigned count = 0;
    current->engine.workspace = w;
    struct ii_tcp_conn *conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, 12345);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = conn;
    conn->opaque = s;
    s->io = current->engine.opaque[0];
    assert(readiness(s) & EPOLLOUT);
    while (count < 255 && (held[count] = rte_pktmbuf_alloc(pktmbuf_pool[0]))) count++;
    assert(count == 254 && !rte_mempool_avail_count(pktmbuf_pool[0]));
    assert(!dpdk_iip_ops_pkt_clone(m, current->engine.opaque));
    struct ii_pb pb;
    init_pb_from_mbuf(&pb, m);
    conn->buf.used = pb.tcp.payload_len;
    assert(!iip_tcp_payload_cb(w, conn, &pb, current->engine.opaque));
    assert(conn->buf.adv_cnt == pb.tcp.payload_len && !s->rx_head && !s->rx_tail);
    assert(s->error == ENOBUFS && s->shut && s->blocked);
    assert(conn->state == II_TCP_STATE_ESTABLISHED && !ii_pb_ring_num_used(&conn->tx_ring));
    assert(rte_mbuf_refcnt_read(m) == 1);
    int error = 0;
    socklen_t len = sizeof(error);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == ENOBUFS);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    assert(s->shut && s->blocked && !capacity(s));
    close_native(s); /* Retry while still exhausted must keep terminal intent. */
    assert(s->blocked && conn->state == II_TCP_STATE_ESTABLISHED);
    while (count) rte_pktmbuf_free(held[--count]);
    assert(capacity(s));
    /* Call the same close helper as mux_sync, without its NIC poll. */
    assert(s->kind == CLOSING || s->shut || s->error);
    close_native(s);
    assert(!s->blocked && current->blocked_head == -1);
    assert(conn->state == II_TCP_STATE_FIN_WAIT1 && w->pbs.used_cnt == 1);
    assert(ii_pb_ring_num_used(&conn->tx_ring) == 1);
    uint16_t fin_idx = conn->tx_ring.slot[conn->tx_ring.tail];
    struct ii_pb *fin = &w->pbs.array[fin_idx];
    assert(fin->tcp.flags & II_TCP_FLAG_FIN);
    uint32_t seq = conn->seq;
    close_native(s);
    assert(ii_pb_ring_num_used(&conn->tx_ring) == 1 && conn->seq == seq && w->pbs.used_cnt == 1);
    /* Even with allocatable clones and SO_ERROR cleared, discard later payload. */
    conn->buf.used += pb.tcp.payload_len;
    uint32_t adv_before = conn->buf.adv_cnt;
    assert(!iip_tcp_payload_cb(w, conn, &pb, current->engine.opaque));
    assert(conn->buf.adv_cnt == adv_before + pb.tcp.payload_len && !s->rx_head && !s->rx_tail);
    assert(rte_mbuf_refcnt_read(m) == 1);
    iip_tcp_acked_cb(conn, fin);
    assert(!(readiness(s) & EPOLLOUT));
    assert((readiness(s) & (EPOLLIN | EPOLLHUP | EPOLLRDHUP)) == (EPOLLIN | EPOLLHUP | EPOLLRDHUP));
    char byte;
    assert(mux_recv(fd, &byte, 1, MSG_DONTWAIT) == 0);
    assert(mux_send(fd, "x", 1, MSG_DONTWAIT) == -1 && errno == EPIPE);
    uint16_t pulled;
    assert(ii_pb_ring_pull(&conn->tx_ring, &pulled) == IIP_ERR_OK && pulled == fin_idx);
    assert(ii_free_pb_and_pkt(w, fin, current->engine.opaque) == IIP_ERR_OK);
    assert(!w->pbs.used_cnt && rte_mempool_avail_count(pktmbuf_pool[0]) == 254);
    s->conn = NULL;
    assert(!mux_close(fd));
    current->engine.workspace = NULL;
    free(w);
}

/* Closing classification: R2 exhaustion with outstanding sent data reports
 * ETIMEDOUT, peer reset reports ECONNRESET, orderly close sets no error, and
 * prior errors are retained. */
static void close_classification(void)
{
    for (unsigned mode = 0; mode < 4; ++mode) {
        /* 0: orderly, 1: R2 timeout (ETIMEDOUT), 2: RST (ECONNRESET), 3: prior error retained */
        struct iip_workspace *w = alloc_workspace();
        current->engine.workspace = w;
        unsigned pool = rte_mempool_avail_count(pktmbuf_pool[0]);
        struct ii_tcp_conn *conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, 12345 + mode);
        int fd = allocate(CONNECTION);
        assert(fd >= 0);
        struct slot *s = &current->slots[fd];
        s->conn = conn;
        conn->opaque = s;
        s->io = current->engine.opaque[0];
        if (mode == 3) s->error = ENOBUFS;
        if (mode == 1) {
            /* Queue a real unACKed data PB into sent_ring so zero_window_probe_check
             * preserves rto_expire and ii_tcp_conn_retx_timeout_check fires R2 timeout. */
            assert(mux_send(fd, "x", 1, MSG_DONTWAIT) == 1 && s->tx_pending == 1);
            uint32_t next;
            iip_run(w, NULL, 0, &next, current->engine.opaque);
            assert(ii_pb_ring_num_used(&conn->sent_ring) == 1 && conn->sent_seq == conn->acked_seq + 1);
            conn->retrans_cnt = conn->retrans_r2;
            w->now_ms = conn->rto_expire + 1;
            iip_run(w, NULL, 0, &next, current->engine.opaque);
        } else if (mode == 2 || mode == 3) {
            s->tx_pending = 2;
            ii_tcp_conn_handle_rst(conn);
            uint32_t next;
            iip_run(w, NULL, 0, &next, current->engine.opaque);
        } else {
            s->tx_pending = 2;
            conn->state = II_TCP_STATE_CLOSED;
            ii_tcp_conn_enter_close_phase(conn);
            uint32_t next;
            iip_run(w, NULL, 0, &next, current->engine.opaque);
        }
        int expected = mode == 0 ? 0 : mode == 1 ? ETIMEDOUT : mode == 2 ? ECONNRESET : ENOBUFS;
        assert(!s->conn && !s->tx_pending && !w->tcp.used_conns.cnt && !w->tcp_conns.used_cnt);
        assert(!w->pbs.used_cnt && rte_mempool_avail_count(pktmbuf_pool[0]) == pool);
        assert(!!(readiness(s) & EPOLLERR) == !!expected && (readiness(s) & EPOLLHUP));
        char byte;
        int error = -1;
        socklen_t len = sizeof(error);
        if (expected) assert(mux_recv(fd, &byte, 1, MSG_DONTWAIT) == -1 && errno == expected);
        assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == expected);
        assert(!mux_recv(fd, &byte, 1, MSG_DONTWAIT));
        assert(mux_send(fd, "x", 1, MSG_DONTWAIT) == -1 && errno == EPIPE);
        assert(!mux_close(fd));
        current->engine.workspace = NULL;
        free(w);
    }
}

static void queued_abort(int listener_fd, bool rejected)
{
    struct iip_workspace *w = alloc_workspace();
    struct rte_mbuf *held[255];
    unsigned count = 0;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    void *opaque = current->engine.opaque;
    struct io_opaque *io = ((void **)opaque)[0];
    struct linger linger = {0}, got;
    socklen_t len = sizeof(got);
    assert(!mux_getsockopt(listener_fd, SOL_SOCKET, SO_LINGER, &got, &len));
    assert(!got.l_onoff && len == sizeof(got));
    assert(mux_setsockopt(listener_fd, SOL_SOCKET, SO_LINGER, NULL, sizeof(linger)) == -1 && errno == EFAULT);
    assert(mux_setsockopt(listener_fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger) - 1) == -1 && errno == EINVAL);
    linger = (struct linger){1, 2};
    assert(mux_setsockopt(listener_fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == -1 && errno == ENOTSUP);
    linger.l_linger = 0;
    assert(!mux_setsockopt(listener_fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    struct ii_tcp_conn *conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, 12346);
    if (rejected) current->slots[listener_fd].backlog = 0;
    assert(!iip_tcp_accepted_cb(w, conn, opaque));
    struct slot *s = conn->opaque;
    assert(s && s->linger.l_onoff && !s->linger.l_linger);
    int fd = number(s);
    if (!rejected) {
        assert(mux_accept(listener_fd, NULL, NULL) == fd);
        int enabled = 0;
        socklen_t option_len = sizeof(enabled);
        assert(!mux_getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &enabled, &option_len) && enabled == 1);
        assert(!mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, &option_len) && enabled == 1);
        assert(conn->flags & II_TCP_CONN_FLAGS_NAGLE_DISABLED);
        /* SPDK accept setup: nonblocking fd, inherited linger, low water 1. */
        int flags = mux_fcntl(fd, F_GETFL, 0);
        assert(flags >= 0 && !mux_fcntl(fd, F_SETFL, flags | O_NONBLOCK));
        struct linger accepted_linger;
        socklen_t linger_len = sizeof(accepted_linger);
        assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &accepted_linger, &linger_len));
        assert(accepted_linger.l_onoff == 1 && !accepted_linger.l_linger);
        assert(!mux_setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &enabled, sizeof(enabled)));
        enabled = 0;
        assert(!mux_getsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &enabled, &option_len) && enabled == 1);
        assert(!mux_close(fd));
    }
    /* The accepted callback/close only queued intent, even with live native state. */
    assert(s->kind == CLOSING && s->blocked && conn->state == II_TCP_STATE_ESTABLISHED);
    assert(mux_close(fd) == -1 && errno == EBADF);
    /* Exhaust mbufs: abort fails with NO_MEMORY and remains queued. */
    while (count < 255 && (held[count] = rte_pktmbuf_alloc(pktmbuf_pool[0]))) count++;
    assert(!mux_sync());
    assert(s->blocked && s->conn == conn && conn->state == II_TCP_STATE_ESTABLISHED);
    while (count) rte_pktmbuf_free(held[--count]);
    /* Even with zero PBs free, iip_tcp_abort sends RST using one mbuf alone. */
    w->pbs.used_cnt = II_CONF_POOL_NUM_PB;
    assert(!mux_sync());
    assert(!s->blocked && s->kind == CLOSING && s->conn == conn);
    assert(conn->state == II_TCP_STATE_CLOSED && io->eth.tx.cnt == 1);
    assert(!mux_sync() && io->eth.tx.cnt == 1); /* Exactly one reset. */
    const uint8_t *rst = rte_pktmbuf_mtod(io->eth.tx.m[0], const uint8_t *);
    assert(((const struct rte_tcp_hdr *)(rst + 34))->tcp_flags & RTE_TCP_RST_FLAG);
    rte_pktmbuf_free(io->eth.tx.m[0]); /* NIC-free drain of the real native reset. */
    io->eth.tx.cnt = 0;
    w->pbs.used_cnt = 0;
    uint32_t next;
    iip_run(w, NULL, 0, &next, opaque);
    assert(s->kind == FREE && !s->conn && current->free_head == fd);
    int following = s->next_free;
    iip_run(w, NULL, 0, &next, opaque);
    assert(current->free_head == fd && s->next_free == following && !w->tcp_conns.used_cnt);
    /* Closed callback with no app object (half-open) is a no-op. */
    conn->opaque = NULL;
    assert(!iip_tcp_closed_cb(conn));
    linger = (struct linger){0, 7};
    assert(!mux_setsockopt(listener_fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!mux_getsockopt(listener_fd, SOL_SOCKET, SO_LINGER, &got, &len));
    assert(!got.l_onoff && got.l_linger == 7);
    current->slots[listener_fd].backlog = 512;
    current->engine.workspace = NULL;
    free(w);
}

/* Only the NIC sink is substituted: native TCP, allocation and callbacks run.
 * Small batches stay below DPDK's eager ETH_TX_BATCH flush threshold. */
static unsigned shutdown_resets[2];
/* Frames mtu_case() saw leave: flags, payload, SYN MSS/WS options, raw window. */
static struct {
    bool on;
    unsigned count;
    struct { uint8_t syn, ack, ws; uint32_t frame, payload, mss, window; } frame[8];
} sent;
static void record_sent(struct rte_mbuf *m)
{
    assert(sent.count < 8);
    const uint8_t *data = rte_pktmbuf_mtod(m, const uint8_t *);
    const struct rte_ipv4_hdr *ip = (const void *)(data + II_ETH_HDR_LEN);
    uint8_t ihl = (ip->version_ihl & 0x0f) * 4;
    const struct rte_tcp_hdr *tcp = (const void *)(data + II_ETH_HDR_LEN + ihl);
    uint8_t thl = (tcp->data_off >> 4) * 4;
    __typeof__(sent.frame[0]) *f = &sent.frame[sent.count++];
    *f = (__typeof__(*f)){.syn = !!(tcp->tcp_flags & RTE_TCP_SYN_FLAG),
                          .ack = !!(tcp->tcp_flags & RTE_TCP_ACK_FLAG),
                          .frame = rte_pktmbuf_pkt_len(m),
                          .payload = ntohs(ip->total_length) - ihl - thl,
                          .window = ntohs(tcp->rx_win)};
    const uint8_t *opt = (const uint8_t *)tcp + II_TCP_HDR_LEN_MINIMAL;
    for (unsigned l = 0; l + 2 <= (unsigned)(thl - II_TCP_HDR_LEN_MINIMAL);) {
        if (opt[l] == 0) break;
        if (opt[l] == 1) { ++l; continue; }
        if (opt[l] == 2 && opt[l + 1] == 4) f->mss = (unsigned)opt[l + 2] << 8 | opt[l + 3];
        if (opt[l] == 3 && opt[l + 1] == 3) f->ws = opt[l + 2];
        assert(opt[l + 1] >= 2);
        l += opt[l + 1];
    }
}
static void selftest_flush(void *opaque)
{
    struct io_opaque *io = ((void **)opaque)[0];
    for (unsigned i = 0; i < io->eth.tx.cnt; ++i) {
        struct rte_mbuf *m = io->eth.tx.m[i];
        const uint8_t *data = rte_pktmbuf_mtod(m, const uint8_t *);
        const struct rte_ipv4_hdr *ip = (const void *)(data + II_ETH_HDR_LEN);
        uint8_t ihl = (ip->version_ihl & 0x0f) * 4;
        const struct rte_tcp_hdr *tcp = (const void *)(data + II_ETH_HDR_LEN + ihl);
        shutdown_resets[io->portid] += !!(tcp->tcp_flags & RTE_TCP_RST_FLAG);
        if (sent.on) record_sent(m);
        assert(!rte_ipv4_cksum(ip));
        rte_pktmbuf_free(m);
    }
    io->eth.tx.cnt = 0;
}
static void shutdown_poll(unsigned port)
{
    current->engine.opaque[0] = &io_opaque[0][port];
    uint32_t t[3], next;
    iip_ops_util_now_ns(t, current->engine.opaque);
    current->engine.workspace->now_ms = t[1] * 1000UL + t[2] / 1000000UL;
    iip_run(current->engine.workspace, NULL, 0, &next, current->engine.opaque);
    __app_loop(current->engine.workspace, ports_eth_addr[port].addr_bytes,
               ip4_addr_be[port], &next, current->engine.opaque);
}
static void shutdown_peer_bytes(unsigned port, unsigned peer, uint32_t seq, uint32_t ack,
                                uint8_t flags, const void *payload, uint16_t len)
{
    void *opaque = current->engine.opaque;
    ((void **)opaque)[0] = &io_opaque[0][port];
    struct rte_mbuf *m = dpdk_iip_ops_pkt_alloc(opaque);
    assert(m);
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + len);
    assert(data);
    memset(data, 0, 54 + len);
    uint8_t peer_mac[] = {2, 0, 0, 0, 0, 9};
    set_eth_hdr(data, peer_mac, ports_eth_addr[port].addr_bytes);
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
    uint32_t t[3], next;
    iip_ops_util_now_ns(t, opaque);
    current->engine.workspace->now_ms = t[1] * 1000UL + t[2] / 1000000UL;
    iip_run(current->engine.workspace, packets, 1, &next, opaque);
}
static void shutdown_peer(unsigned port, unsigned peer, uint32_t seq, uint32_t ack,
                          uint8_t flags, const char *payload)
{
    shutdown_peer_bytes(port, peer, seq, ack, flags, payload, payload ? strlen(payload) : 0);
}
static struct ii_tcp_conn *find_conn(struct iip_workspace *w, unsigned peer)
{
    for (uint16_t i = 0; i < w->tcp.used_conns.cnt; ++i) {
        struct ii_tcp_conn *c = &w->tcp_conns.array[w->tcp.used_conns.conn_id[i]];
        if (c->dst_port == peer) return c;
    }
    return NULL;
}
static struct ii_tcp_conn *shutdown_syn(unsigned port, unsigned peer)
{
    shutdown_peer(port, peer, 100, 0, RTE_TCP_SYN_FLAG, NULL);
    struct ii_tcp_conn *c = find_conn(current->engine.workspace, peer);
    assert(c && c->state == II_TCP_STATE_SYN_RECVD);
    return c;
}
static void shutdown_case(bool graceful, bool reserve)
{
    assert(!current);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    iip_dpdk_engine_init(&current->engine, NULL);
    struct iip_workspace *w = current->engine.workspace;
    for (unsigned port = 0; port < 2; ++port) {
        io_opaque[0][port] = (struct io_opaque){.portid = port};
        ip4_addr_be[port] = htonl(0x0a000001 + port);
        memcpy(ports_eth_addr[port].addr_bytes, "\2\0\0\0\0\1", 6);
        ports_eth_addr[port].addr_bytes[5] += port;
        memcpy(io_opaque[0][port].ethernet_addr, ports_eth_addr[port].addr_bytes, 6);
        io_opaque[0][port].ipv4_addr_be = ip4_addr_be[port];
        shutdown_resets[port] = 0;
    }
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(listener >= 0 && !mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(listener, 8));
    struct ii_tcp_conn *c = shutdown_syn(0, 12000);
    int fillers[HANDLE_COUNT], filled = 0;
    if (reserve)
        while ((fillers[filled] = mux_socket(AF_INET, SOCK_STREAM, 0)) >= 0) ++filled;
    shutdown_peer(0, 12000, 101, c->seq, RTE_TCP_ACK_FLAG, NULL);
    struct slot *h = c->opaque;
    assert(h && h->conn == c && !h->linger.l_onoff);
    if (reserve) {
        assert(number(h) >= HANDLE_COUNT && h->kind == CLOSING && h->blocked);
        while (filled) assert(!mux_close(fillers[--filled]));
        assert(!mux_sync());
    } else {
        assert(mux_accept(listener, NULL, NULL) == number(h));
    }
    if (graceful) {
        shutdown_peer(0, 12000, 101, c->seq, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, NULL);
        assert(c->state == II_TCP_STATE_LAST_ACK);
        assert(!mux_close(number(h)));
        shutdown_peer(0, 12000, 102, c->seq, RTE_TCP_ACK_FLAG, NULL);
        shutdown_poll(0);
        assert(!h->conn && h->kind == FREE && !shutdown_resets[0]);
    } else {
        if (!reserve) {
            shutdown_peer(0, 12000, 101, c->seq, RTE_TCP_ACK_FLAG, "abcdef");
            char bytes[2];
            assert(mux_read(number(h), bytes, 2) == 2 && !memcmp(bytes, "ab", 2));
            assert(h->rx_head); /* Partial RX must be discarded by normal close. */
            assert(mux_write(number(h), "pending", 7) == 7);
            assert(!mux_close(number(h)));
        }
        shutdown_poll(0);
        assert(c->state == II_TCP_STATE_FIN_WAIT1);
        shutdown_peer(0, 12000, reserve ? 101 : 107, c->seq, RTE_TCP_ACK_FLAG, NULL);
        assert(c->state == II_TCP_STATE_FIN_WAIT2 && h->kind == CLOSING);
        assert(!h->rx_head && !h->linger.l_onoff);
        shutdown_poll(0);
        assert(iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
        assert(!shutdown_resets[0] && h->conn == c); /* Graceful drain cannot finish. */
        struct slot *pending = NULL;
        if (!reserve) {
            struct ii_tcp_conn *other = shutdown_syn(1, 12002);
            shutdown_peer(1, 12002, 101, other->seq, RTE_TCP_ACK_FLAG, NULL);
            pending = other->opaque; /* Still on the listener's accept list. */
            assert(pending && pending->kind == CONNECTION && pending->conn == other);
            assert(!mux_close(listener));
            listener = -1;
            assert(pending->kind == CLOSING);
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
            assert(mux_iip_worker_fini() == -1 && errno == EINVAL);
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
        /* Mbuf allocation failure keeps connection live for retry. */
        struct rte_mbuf *held[256];
        unsigned n = 0;
        while ((held[n] = rte_pktmbuf_alloc(pktmbuf_pool[0]))) ++n;
        assert(abort_remaining() == -ENOMEM && h->conn == c && c->state == state);
        assert(iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
        while (n) rte_pktmbuf_free(held[--n]);
        if (reserve) block_tx(h);
        current->engine.opaque[0] = &io_opaque[0][1];
        assert(!abort_remaining());
        assert(io_opaque[0][1].eth.tx.cnt == (pending ? 1 : 0));
        if (pending) assert(pending->conn->state == II_TCP_STATE_CLOSED);
        assert(c->state == II_TCP_STATE_CLOSED && h->conn == c && h->kind == CLOSING);
        assert(io_opaque[0][0].eth.tx.cnt == 1);
        const uint8_t *rst = rte_pktmbuf_mtod(io_opaque[0][0].eth.tx.m[0], const uint8_t *);
        const struct rte_ipv4_hdr *rst_ip = (const void *)(rst + II_ETH_HDR_LEN);
        const struct rte_tcp_hdr *rst_tcp = (const void *)(rst + 34);
        assert((rst_tcp->tcp_flags & (RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG)) ==
               (RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG));
        assert(ntohl(rst_tcp->sent_seq) == c->sent_seq && ntohl(rst_tcp->recv_ack) == c->ack_seq);
        assert(rst_ip->src_addr == ip4_addr_be[0]);
        assert(!abort_remaining() && io_opaque[0][0].eth.tx.cnt == 1);
        assert(iip_dpdk_engine_destroy(&current->engine) == -EBUSY); /* Callback still owed. */
        shutdown_poll(0);
        shutdown_poll(1);
        assert(h->kind == FREE && !h->conn && shutdown_resets[0] == 1);
        assert(shutdown_resets[1] == (pending ? 1u : 0u) && !h->linger.l_onoff);
        if (pending) assert(pending->kind == FREE && !pending->conn);
        assert(!abort_remaining()); /* No stale native handle after callback. */
    }
    if (listener >= 0) assert(!mux_close(listener));
    assert(!w->pbs.used_cnt && !w->tcp_conns.used_cnt && rte_mempool_full(pktmbuf_pool[0]));
    assert(current->blocked_head == -1);
    unsigned free_count = 0, reserve_count = 0;
    for (int i = current->free_head; i >= 0; i = current->slots[i].next_free)
        assert(current->slots[i].kind == FREE && ++free_count <= HANDLE_COUNT);
    for (int i = current->reserve_head; i >= 0; i = current->slots[i].next_free)
        assert(current->slots[i].kind == FREE && ++reserve_count <= II_CONF_POOL_NUM_TCP_CONN);
    assert(free_count == HANDLE_COUNT && reserve_count == II_CONF_POOL_NUM_TCP_CONN);
    /* An unrepresented native half-open remains busy: no generic native teardown. */
    current->stopping = false;
    int tmp_listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert(tmp_listener >= 0 && !mux_bind(tmp_listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(tmp_listener, 8));
    struct ii_tcp_conn *unowned = shutdown_syn(0, 12001);
    assert(!mux_close(tmp_listener));
    current->stopping = true;
    assert(!abort_remaining() && iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
    shutdown_peer(0, 12001, unowned->seq_next_expected, unowned->seq, RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG, NULL);
    assert(!w->tcp.used_conns.cnt && !w->tcp_conns.used_cnt);
    /* Fragment ownership is likewise left to the native engine. */
    w->ipv4_frag[0].cnt = 1;
    assert(!abort_remaining() && iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
    if (reserve) {
        struct owner *owner = current;
        owners[rte_lcore_id()] = owner;
        uint64_t start = now_ns();
        assert(mux_iip_worker_fini() == -1 && errno == EBUSY);
        assert(now_ns() - start >= 6000000000ULL && now_ns() - start < 11000000000ULL);
        assert(!current && owners[rte_lcore_id()] == owner && owner->engine.workspace == w);
        assert(w->ipv4_frag[0].cnt == 1);
        current = owner;
    }
    w->ipv4_frag[0].cnt = 0;
    owners[rte_lcore_id()] = current;
    assert(!mux_iip_worker_fini());
    assert(!current && !owners[rte_lcore_id()] && !iip_dpdk_engine_active[rte_lcore_id()]);
}

static void init_owner_port0(void)
{
    assert(!current);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    iip_dpdk_engine_init(&current->engine, NULL);
    io_opaque[0][0] = (struct io_opaque){.portid = 0};
    ip4_addr_be[0] = htonl(0x0a000001);
    memcpy(ports_eth_addr[0].addr_bytes, "\2\0\0\0\0\1", 6);
    memcpy(io_opaque[0][0].ethernet_addr, ports_eth_addr[0].addr_bytes, 6);
    io_opaque[0][0].ipv4_addr_be = ip4_addr_be[0];
    shutdown_resets[0] = 0;
}

/* Last bytes of a peer that closes are delivered before EOF, both in
 * ESTABLISHED (even if peer ACKs our FIN before recv) and piggybacked on the
 * final handshake ACK; IPv4-fragmented RX payload also arrives intact. */
static void last_bytes_and_fragments(void)
{
    init_owner_port0();
    struct iip_workspace *w = current->engine.workspace;
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(listener >= 0 && !mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(listener, 8));
    /* Case 1: ESTABLISHED peer sends payload + FIN, then ACKs our FIN before recv. */
    struct ii_tcp_conn *c = shutdown_syn(0, 12400);
    shutdown_peer(0, 12400, 101, c->seq, RTE_TCP_ACK_FLAG, NULL);
    int fd = mux_accept(listener, NULL, NULL);
    assert(fd >= 0);
    shutdown_peer(0, 12400, 101, c->seq, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, "final-bytes");
    assert(c->state == II_TCP_STATE_LAST_ACK);
    shutdown_peer(0, 12400, 113, c->seq, RTE_TCP_ACK_FLAG, NULL);
    shutdown_poll(0);
    assert(!lookup(fd)->conn && lookup(fd)->eof);
    char buf[64];
    assert(mux_recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == 11 && !memcmp(buf, "final-bytes", 11));
    assert(mux_recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == 0);
    assert(!mux_close(fd));
    /* Case 2: 3rd handshake ACK carries payload + FIN. */
    c = shutdown_syn(0, 12401);
    shutdown_peer(0, 12401, 101, c->seq, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, "piggyback");
    assert(c->state == II_TCP_STATE_LAST_ACK);
    fd = mux_accept(listener, NULL, NULL);
    assert(fd >= 0);
    assert(mux_recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == 9 && !memcmp(buf, "piggyback", 9));
    assert(mux_recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == 0);
    shutdown_peer(0, 12401, 111, c->seq, RTE_TCP_ACK_FLAG, NULL);
    assert(!mux_close(fd));
    /* Case 3: Rejected 3rd handshake ACK carrying payload + FIN defers close cleanly. */
    c = shutdown_syn(0, 12402);
    current->slots[listener].backlog = 0;
    shutdown_peer(0, 12402, 101, c->seq, RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, "discarded");
    assert(c->state == II_TCP_STATE_LAST_ACK);
    shutdown_peer(0, 12402, 111, c->seq, RTE_TCP_ACK_FLAG, NULL);
    shutdown_poll(0);
    current->slots[listener].backlog = 8;
    /* Case 4: Two-fragment IPv4 TCP segment reassembled and delivered. */
    c = shutdown_syn(0, 12403);
    shutdown_peer(0, 12403, 101, c->seq, RTE_TCP_ACK_FLAG, NULL);
    fd = mux_accept(listener, NULL, NULL);
    assert(fd >= 0);
    {
        uint8_t full[54 + 24] = {0}, mac[] = {2, 0, 0, 0, 0, 9};
        set_eth_hdr(full, mac, ports_eth_addr[0].addr_bytes);
        struct rte_ipv4_hdr *fip = (void *)(full + 14);
        struct rte_tcp_hdr *ftcp = (void *)(full + 34);
        fip->version_ihl = 0x45; fip->total_length = htons(40 + 24);
        fip->time_to_live = 64; fip->next_proto_id = IPPROTO_TCP;
        fip->src_addr = htonl(0x0a000009); fip->dst_addr = ip4_addr_be[0];
        ftcp->src_port = htons(12403); ftcp->dst_port = htons(8080);
        ftcp->sent_seq = htonl(101); ftcp->recv_ack = htonl(c->seq);
        ftcp->data_off = 0x50; ftcp->tcp_flags = RTE_TCP_ACK_FLAG; ftcp->rx_win = htons(65535);
        memcpy(full + 54, "fragmented-tcp-payload!!", 24);
        ftcp->cksum = rte_ipv4_udptcp_cksum(fip, ftcp);
        /* Split 44-byte IP payload (20 TCP hdr + 24 data) into 24 bytes (MF) + 20 bytes. */
        struct rte_mbuf *frags[2];
        for (unsigned i = 0; i < 2; ++i) {
            uint16_t off = i ? 24 : 0, plen = i ? 20 : 24;
            frags[i] = dpdk_iip_ops_pkt_alloc(current->engine.opaque);
            assert(frags[i]);
            uint8_t *d = (void *)rte_pktmbuf_append(frags[i], 34 + plen);
            assert(d);
            memcpy(d, full, 34);
            memcpy(d + 34, full + 34 + off, plen);
            struct rte_ipv4_hdr *ip = (void *)(d + II_ETH_HDR_LEN);
            ip->packet_id = htons(0x4242);
            ip->total_length = htons(20 + plen);
            ip->fragment_offset = htons((off / 8) | (i ? 0 : RTE_IPV4_HDR_MF_FLAG));
            ip->hdr_checksum = 0;
            ip->hdr_checksum = rte_ipv4_cksum(ip);
        }
        uint32_t next;
        iip_run(w, frags, 2, &next, current->engine.opaque);
    }
    assert(mux_recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == 24 &&
           !memcmp(buf, "fragmented-tcp-payload!!", 24));
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!mux_close(fd) && !mux_sync());
    shutdown_poll(0);
    assert(!mux_close(listener));
    assert(!w->pbs.used_cnt && !w->tcp_conns.used_cnt && rte_mempool_full(pktmbuf_pool[0]));
    owners[rte_lcore_id()] = current;
    assert(!mux_iip_worker_fini());
}

/* 256 concurrent established connections with 202 waiting in the listener
 * backlog simultaneously; all establish, accept and free every PB and mbuf. */
static void backlog_256(void)
{
    struct rte_mempool *saved = pktmbuf_pool[0];
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-backlog", 1023, 0, 0,
                                              RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert(pktmbuf_pool[0]);
    init_owner_port0();
    struct iip_workspace *w = current->engine.workspace;
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(listener >= 0 && !mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(listener, 512));
    int fds[256];
    unsigned accepted = 0;
    for (unsigned i = 0; i < 256; ++i) {
        struct ii_tcp_conn *c = shutdown_syn(0, 30000 + i);
        shutdown_peer(0, 30000 + i, 101, c->seq, RTE_TCP_ACK_FLAG, NULL);
        if (i < 54) {
            fds[accepted] = mux_accept(listener, NULL, NULL);
            assert(fds[accepted] >= 0);
            ++accepted;
        }
    }
    assert(lookup(listener)->pending == 202 && w->tcp.used_conns.cnt == 256 && w->tcp_conns.used_cnt == 256);
    while (accepted < 256) {
        fds[accepted] = mux_accept(listener, NULL, NULL);
        assert(fds[accepted] >= 0);
        ++accepted;
    }
    assert(!lookup(listener)->pending && mux_accept(listener, NULL, NULL) == -1 && errno == EAGAIN);
    struct linger linger = {1, 0};
    /* Close in batches of 16 so abort RSTs stay below ETH_TX_BATCH (32). */
    for (unsigned i = 0; i < 256; ++i) {
        assert(!mux_setsockopt(fds[i], SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
        assert(!mux_close(fds[i]));
        if ((i & 15U) == 15U) {
            assert(!mux_sync());
            shutdown_poll(0);
        }
    }
    assert(!mux_close(listener));
    assert(!w->tcp.used_conns.cnt && !w->tcp_conns.used_cnt && !w->pbs.used_cnt);
    assert(rte_mempool_full(pktmbuf_pool[0]));
    owners[rte_lcore_id()] = current;
    assert(!mux_iip_worker_fini());
    rte_mempool_free(pktmbuf_pool[0]);
    pktmbuf_pool[0] = saved;
}

/* Seven-slot ring admission, deferred FIN behind full queue, PB reserve,
 * zero-window first write and wake on ACK. */
static void send_budget(void)
{
    struct iip_workspace *w = alloc_workspace();
    struct io_opaque io = {0};
    assert(!current && rte_mempool_full(pktmbuf_pool[0]));
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    struct ii_tcp_conn *conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, 12348);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = conn;
    conn->opaque = s;
    s->io = &io;
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    /* Leave 65 PBs free using real pool allocations so no live PB is aliased. */
    static struct ii_pb *held[II_CONF_POOL_NUM_PB];
    unsigned n_held = 0;
    while (free_pbs(w) > 65) assert(ii_alloc_pb(&w->pbs, &held[n_held++]) == IIP_ERR_OK);
    assert(mux_send(fd, "a", 1, MSG_DONTWAIT) == 1);
    assert(free_pbs(w) == 64 && s->tx_pending == 1);
    assert(mux_send(fd, "b", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(s->blocked && !(readiness(s) & EPOLLOUT));
    assert(!mux_sync() && s->blocked); /* 64 reserve alone must not re-enable data. */
    assert(ii_free_pb(&w->pbs, held[--n_held]) == IIP_ERR_OK); /* 65 free: data resumes. */
    assert(!mux_sync() && !s->blocked && (readiness(s) & EPOLLOUT));
    assert(mux_send(fd, "b", 1, MSG_DONTWAIT) == 1);
    assert(mux_send(fd, "c", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(s->blocked && free_pbs(w) == 64 && s->tx_pending == 2);
    /* Restore enough PBs to fill all 7 ring slots; close waits until a slot frees. */
    for (unsigned i = 0; i < 16; ++i) assert(ii_free_pb(&w->pbs, held[--n_held]) == IIP_ERR_OK);
    assert(!mux_sync() && !s->blocked);
    while (tx_ring_used(conn) < TX_RING_MAX)
        assert(mux_send(fd, "d", 1, MSG_DONTWAIT) == 1);
    assert(tx_ring_used(conn) == TX_RING_MAX && s->tx_pending == TX_RING_MAX);
    assert(mux_send(fd, "e", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN && s->blocked);
    /* Closing while all 7 ring slots are full defers FIN until a slot frees. */
    assert(!mux_close(fd) && s->kind == CLOSING && s->blocked && conn->state == II_TCP_STATE_ESTABLISHED);
    assert(!mux_sync() && conn->state == II_TCP_STATE_ESTABLISHED);
    /* Free one slot (as on ACK): FIN now queues behind the remaining data PBs. */
    uint16_t idx;
    assert(ii_pb_ring_pull(&conn->tx_ring, &idx) == IIP_ERR_OK);
    assert(ii_free_pb_and_pkt(w, &w->pbs.array[idx], current->engine.opaque) == IIP_ERR_OK);
    s->tx_pending--;
    assert(!mux_sync() && !s->blocked && conn->state == II_TCP_STATE_FIN_WAIT1);
    assert(tx_ring_used(conn) == TX_RING_MAX);
    /* Abort frees all remaining PBs and mbufs cleanly. */
    assert(iip_tcp_abort(w, conn, current->engine.opaque) == IIP_TCP_ABORT_RESET_QUEUED);
    uint32_t next;
    iip_run(w, NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && !s->conn && current->blocked_head == -1);
    while (n_held) assert(ii_free_pb(&w->pbs, held[--n_held]) == IIP_ERR_OK);
    assert(!w->pbs.used_cnt && !w->tcp_conns.used_cnt && rte_mempool_full(pktmbuf_pool[0]));
    /* A closed peer window: writes go to iip as long as its ring has room. */
    conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, 12349);
    conn->peer_win = 0;
    conn->flow_win = 0;
    fd = allocate(CONNECTION);
    assert(fd >= 0);
    s = &current->slots[fd];
    s->conn = conn;
    conn->opaque = s;
    s->io = &io;
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    for (unsigned i = 1; i <= TX_RING_MAX; ++i)
        assert(mux_send(fd, "p", 1, MSG_DONTWAIT) == 1 && s->tx_pending == i);
    assert(mux_send(fd, "q", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(s->blocked && !(readiness(s) & EPOLLOUT));
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(fd));
    assert(!mux_sync());
    iip_run(w, NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && !w->pbs.used_cnt && rte_mempool_full(pktmbuf_pool[0]));
    free(current);
    current = NULL;
    free(w);
}

static int budget_connection(struct iip_workspace *w, struct io_opaque *io, unsigned port)
{
    struct ii_tcp_conn *conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, port);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = conn;
    conn->opaque = s;
    s->io = io;
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    return fd;
}

static void send_budget_held(void)
{
    /* Moderate non-TX PB use (3200 of 8192 held) must not stop one connection
     * from filling its 7-slot ring; depleting to 65 free PBs blocks a second
     * connection at 64, unblocks at 65, and abort still frees everything. */
    struct iip_workspace *w = alloc_workspace();
    struct rte_mempool *saved = pktmbuf_pool[0];
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-tx-held", 1023, 0, 0,
                                              RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct io_opaque io = {0};
    static struct ii_pb *held[II_CONF_POOL_NUM_PB];
    unsigned n_held = 0;
    assert(!current && pktmbuf_pool[0]);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    for (unsigned i = 0; i < 3200; ++i) assert(ii_alloc_pb(&w->pbs, &held[n_held++]) == IIP_ERR_OK);
    int a = budget_connection(w, &io, 12350);
    struct slot *sa = &current->slots[a];
    unsigned sent = 0;
    while (mux_send(a, "a", 1, MSG_DONTWAIT) == 1) ++sent;
    assert(errno == EAGAIN && sent == TX_RING_MAX && sa->blocked && sa->tx_pending == TX_RING_MAX);
    assert(free_pbs(w) == II_CONF_POOL_NUM_PB - 3200 - TX_RING_MAX);
    while (free_pbs(w) > 65) assert(ii_alloc_pb(&w->pbs, &held[n_held++]) == IIP_ERR_OK);
    int b = budget_connection(w, &io, 12351);
    struct slot *sb = &current->slots[b];
    assert(mux_send(b, "b", 1, MSG_DONTWAIT) == 1);
    assert(mux_send(b, "b", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(sb->blocked && !(readiness(sb) & EPOLLOUT) && sb->tx_pending == 1 && free_pbs(w) == 64);
    assert(!mux_sync() && sb->blocked);
    assert(ii_free_pb(&w->pbs, held[--n_held]) == IIP_ERR_OK);
    assert(!mux_sync() && !sb->blocked && (readiness(sb) & EPOLLOUT));
    assert(mux_send(b, "b", 1, MSG_DONTWAIT) == 1);
    assert(mux_send(b, "b", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN && sb->blocked);
    assert(free_pbs(w) == 64 && sb->tx_pending == 2);
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(a, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(a));
    assert(!mux_setsockopt(b, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(b));
    assert(!mux_sync());
    uint32_t next;
    iip_run(w, NULL, 0, &next, current->engine.opaque);
    assert(sa->kind == FREE && sb->kind == FREE && current->blocked_head == -1);
    while (n_held) assert(ii_free_pb(&w->pbs, held[--n_held]) == IIP_ERR_OK);
    assert(!w->pbs.used_cnt && !w->tcp_conns.used_cnt && rte_mempool_full(pktmbuf_pool[0]));
    rte_mempool_free(pktmbuf_pool[0]);
    pktmbuf_pool[0] = saved;
    free(current);
    current = NULL;
    free(w);
}

/* Native errors must surface on the socket rather than being swallowed as
 * transient EAGAIN or wedging a closing connection without a FIN. */
static void iip_errors(void)
{
    struct iip_workspace *w = alloc_workspace();
    struct io_opaque io = {0};
    assert(!current && rte_mempool_full(pktmbuf_pool[0]));
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    /* 1. Unusable MSS (emss error): send fails EIO instead of queuing unsent data. */
    int fd = budget_connection(w, &io, 12360);
    struct slot *s = &current->slots[fd];
    struct ii_tcp_conn *conn = s->conn;
    conn->mss = 8;
    assert(mux_send(fd, "x", 1, MSG_DONTWAIT) == -1 && errno == EIO);
    assert(s->error == EIO && s->shut && !s->tx_pending && conn->state == II_TCP_STATE_FIN_WAIT1);
    uint16_t idx;
    assert(ii_pb_ring_num_used(&conn->tx_ring) == 1 && ii_pb_ring_pull(&conn->tx_ring, &idx) == IIP_ERR_OK);
    assert((w->pbs.array[idx].tcp.flags & II_TCP_FLAG_FIN) && !w->pbs.array[idx].tcp.payload_len);
    assert(ii_free_pb(&w->pbs, &w->pbs.array[idx]) == IIP_ERR_OK);
    s->conn = NULL;
    assert(!mux_close(fd));
    assert(ii_free_tcp_conn(&w->tcp_conns, conn) == IIP_ERR_OK);
    w->tcp.used_conns.cnt--;
    /* 2. iip_tcp_rxbuf_consumed failure (mss < 12): surfaced as EIO after read. */
    fd = budget_connection(w, &io, 12361);
    s = &current->slots[fd];
    conn = s->conn;
    conn->mss = 8;
    struct rx_packet *p = malloc(sizeof(*p) + 4);
    assert(p);
    *p = (struct rx_packet){ .length = 4 };
    memcpy(p->data, "abcd", 4);
    s->rx_head = s->rx_tail = p;
    conn->buf.used = 4;
    char buf[8];
    assert(mux_recv(fd, buf, 4, MSG_DONTWAIT) == 4 && !memcmp(buf, "abcd", 4));
    assert(s->error == EIO && s->shut && conn->state == II_TCP_STATE_FIN_WAIT1);
    assert(mux_recv(fd, buf, 1, MSG_DONTWAIT) == -1 && errno == EIO);
    assert(ii_pb_ring_num_used(&conn->tx_ring) == 1 && ii_pb_ring_pull(&conn->tx_ring, &idx) == IIP_ERR_OK);
    assert(ii_free_pb(&w->pbs, &w->pbs.array[idx]) == IIP_ERR_OK);
    s->conn = NULL;
    assert(!mux_close(fd));
    assert(ii_free_tcp_conn(&w->tcp_conns, conn) == IIP_ERR_OK);
    w->tcp.used_conns.cnt--;
    /* 3. iip_tcp_send error after preflight: frees mbuf and reports EIO. */
    fd = budget_connection(w, &io, 12362);
    s = &current->slots[fd];
    conn = s->conn;
    unsigned avail = rte_mempool_avail_count(pktmbuf_pool[0]);
    conn->flags |= II_TCP_CONN_FLAGS_SACK_OK;
    conn->pending_ring.head = II_CONF_TCP_RING_SLOT_LEN; /* fails ii_tcp_craft_sackbuf */
    assert(mux_send(fd, "x", 1, MSG_DONTWAIT) == -1 && errno == EIO);
    assert(s->error == EIO && s->shut && !s->tx_pending);
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == avail);
    conn->pending_ring.head = 0;
    /* Reclaim the PB ii_tcp_send leaves unfreed when ii_tcp_craft_sackbuf fails. */
    if (w->pbs.used_cnt) {
        assert(ii_free_pb(&w->pbs, &w->pbs.array[w->pbs.queue[w->pbs.used_cnt - 1]]) == IIP_ERR_OK);
    }
    s->conn = NULL;
    assert(!mux_close(fd));
    assert(ii_free_tcp_conn(&w->tcp_conns, conn) == IIP_ERR_OK);
    w->tcp.used_conns.cnt--;
    /* 4. iip_tcp_close error on CLOSING: falls back to abort instead of wedging. */
    fd = budget_connection(w, &io, 12363);
    s = &current->slots[fd];
    conn = s->conn;
    conn->flags |= II_TCP_CONN_FLAGS_SACK_OK;
    conn->pending_ring.head = II_CONF_TCP_RING_SLOT_LEN;
    assert(!mux_close(fd));
    assert(s->kind == CLOSING && s->error == EIO && s->blocked && s->linger.l_onoff);
    assert(conn->state == II_TCP_STATE_FIN_WAIT1 && !ii_pb_ring_num_used(&conn->tx_ring));
    conn->pending_ring.head = 0;
    assert(!mux_sync());
    assert(!s->blocked && conn->state == II_TCP_STATE_CLOSED);
    uint32_t next;
    iip_run(w, NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && !w->pbs.used_cnt && !w->tcp_conns.used_cnt);
    assert(rte_mempool_full(pktmbuf_pool[0]));
    free(current);
    current = NULL;
    free(w);
}

/* Checks conn->tx_ring from index `first` on against `expected`: `count` PBs
 * of `chunk` payload bytes (the last partial) carrying expected[0, len). */
static void queued_segments(struct iip_workspace *w, struct ii_tcp_conn *conn,
                            unsigned first, unsigned count,
                            size_t chunk, const char *expected, size_t len)
{
    static char payload[0x10000];
    uint16_t used = ii_pb_ring_num_used(&conn->tx_ring);
    size_t seen = 0;
    assert(used == first + count);
    for (unsigned i = 0; i < count; ++i) {
        uint16_t slot_idx = (conn->tx_ring.tail + first + i) % II_CONF_TCP_RING_SLOT_LEN;
        struct ii_pb *p = &w->pbs.array[conn->tx_ring.slot[slot_idx]];
        size_t n = p->tcp.payload_len;
        assert(i < count - 1 ? n == chunk : n == len - seen);
        const void *data = rte_pktmbuf_read(p->part_pkt[0].p, 0, n, payload);
        assert(data && !memcmp(data, expected + seen, n));
        seen += n;
    }
    assert(seen == len);
}

/* A 24-byte header and 64 KiB of data, as an NVMe/TCP C2H PDU's writev:
 * one call queues full effective-MSS PBs across iovec boundaries up to
 * TX_RING_MAX (7), stops short on ring/PB/mbuf exhaustion, and wakes on ACK. */
static void send_segments(uint16_t mss, size_t chunk)
{
    static char pdu[24 + 65536];
    for (size_t i = 0; i < sizeof(pdu); ++i) pdu[i] = i < 24 ? 'h' : (char)(i % 251);
    const struct iovec iov[] = {{pdu, 24}, {NULL, 0}, {pdu + 24, 65536}};
    const size_t len = sizeof(pdu);
    struct iip_workspace *w = alloc_workspace();
    struct rte_mempool *saved = pktmbuf_pool[0];
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-tx-segments", 1023, 0, 0,
                                              RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct io_opaque io = {0};
    assert(!current && pktmbuf_pool[0]);
    printf("send segments: MSS %u, %zu-byte PBs\n", mss, chunk);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    int fd = budget_connection(w, &io, 12353);
    struct slot *s = &current->slots[fd];
    struct ii_tcp_conn *conn = s->conn;
    conn->mss = mss;
    assert(tx_chunk(conn) == chunk);
    int ep = mux_epoll_create1(0);
    assert(ep >= 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.fd = fd};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    /* A shorter write queues whole chunks plus one partial tail and stays writable. */
    const size_t short_len = 2 * chunk + 100;
    const struct iovec short_iov[] = {{pdu, 24}, {NULL, 0}, {pdu + 24, short_len - 24}};
    assert(mux_writev(fd, short_iov, 3) == (ssize_t)short_len);
    assert(s->tx_pending == 3 && !s->blocked && (readiness(s) & EPOLLOUT));
    queued_segments(w, conn, 0, 3, chunk, pdu, short_len);
    /* Contiguous mux_send leaves the same way and fills the remaining 4 slots. */
    assert(mux_send(fd, pdu, len, MSG_DONTWAIT) == (ssize_t)((TX_RING_MAX - 3) * chunk));
    assert(s->tx_pending == TX_RING_MAX && s->blocked && !(readiness(s) & EPOLLOUT));
    queued_segments(w, conn, 3, TX_RING_MAX - 3, chunk, pdu, (TX_RING_MAX - 3) * chunk);
    assert(mux_writev(fd, iov, 3) == -1 && errno == EAGAIN);
    assert(mux_send(fd, pdu, len, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    /* Simulate peer ACK freeing one PB: mux_sync wakes EPOLLOUT. */
    uint16_t idx;
    assert(ii_pb_ring_pull(&conn->tx_ring, &idx) == IIP_ERR_OK);
    iip_tcp_acked_cb(conn, &w->pbs.array[idx]);
    assert(ii_free_pb_and_pkt(w, &w->pbs.array[idx], current->engine.opaque) == IIP_ERR_OK);
    struct epoll_event got;
    assert(mux_epoll_wait(ep, &got, 1, 0) == 1 && got.data.fd == fd && (got.events & EPOLLOUT));
    assert(!s->blocked && mux_send(fd, pdu, len, MSG_DONTWAIT) == (ssize_t)chunk);
    assert(s->tx_pending == TX_RING_MAX && s->blocked);
    /* Drain all slots, then test short write on PB shortage (3 PBs above 64). */
    while (ii_pb_ring_num_used(&conn->tx_ring)) {
        assert(ii_pb_ring_pull(&conn->tx_ring, &idx) == IIP_ERR_OK);
        iip_tcp_acked_cb(conn, &w->pbs.array[idx]);
        assert(ii_free_pb_and_pkt(w, &w->pbs.array[idx], current->engine.opaque) == IIP_ERR_OK);
    }
    assert(!mux_sync() && !s->blocked && !s->tx_pending);
    static struct ii_pb *held_pb[II_CONF_POOL_NUM_PB];
    unsigned n_held = 0;
    while (free_pbs(w) > 67) assert(ii_alloc_pb(&w->pbs, &held_pb[n_held++]) == IIP_ERR_OK);
    assert(mux_send(fd, pdu, len, MSG_DONTWAIT) == (ssize_t)(3 * chunk));
    assert(s->blocked && !(readiness(s) & EPOLLOUT) && s->tx_pending == 3 && free_pbs(w) == 64);
    queued_segments(w, conn, 0, 3, chunk, pdu, 3 * chunk);
    assert(mux_writev(fd, iov, 3) == -1 && errno == EAGAIN && s->blocked);
    assert(ii_free_pb(&w->pbs, held_pb[--n_held]) == IIP_ERR_OK);
    assert(!mux_sync() && !s->blocked && (readiness(s) & EPOLLOUT));
    assert(mux_writev(fd, iov, 3) == (ssize_t)chunk && s->blocked && s->tx_pending == 4);
    queued_segments(w, conn, 3, 1, chunk, pdu, chunk);
    while (n_held) assert(ii_free_pb(&w->pbs, held_pb[--n_held]) == IIP_ERR_OK);
    /* Short write on mbuf shortage (67 free -> 3 segments, leaving 64 free). */
    assert(!mux_sync() && !s->blocked);
    static struct rte_mbuf *spare[1024];
    unsigned n_spare = 0;
    while (rte_mempool_avail_count(pktmbuf_pool[0]) > 67)
        assert(n_spare < RTE_DIM(spare) && (spare[n_spare++] = rte_pktmbuf_alloc(pktmbuf_pool[0])));
    assert(mux_send(fd, pdu, len, MSG_DONTWAIT) == (ssize_t)(3 * chunk));
    assert(s->blocked && s->tx_pending == TX_RING_MAX && rte_mempool_avail_count(pktmbuf_pool[0]) == 64);
    queued_segments(w, conn, 4, 3, chunk, pdu, 3 * chunk);
    while (n_spare) rte_pktmbuf_free(spare[--n_spare]);
    /* Abortive close returns every PB and mbuf. */
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(fd));
    assert(!mux_close(ep) && !mux_sync());
    uint32_t next;
    iip_run(w, NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && current->blocked_head == -1 && !w->pbs.used_cnt);
    assert(rte_mempool_full(pktmbuf_pool[0]));
    rte_mempool_free(pktmbuf_pool[0]);
    pktmbuf_pool[0] = saved;
    free(current);
    current = NULL;
    free(w);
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
/* The peer ACKs all that was sent: its PBs and mbufs are free again. */
static void ack_all(struct iip_workspace *w, struct ii_tcp_conn *conn, struct slot *s)
{
    void *opaque = current->engine.opaque;
    while (ii_pb_ring_num_used(&conn->tx_ring)) {
        uint16_t idx;
        assert(ii_pb_ring_pull(&conn->tx_ring, &idx) == IIP_ERR_OK);
        struct ii_pb *p = &w->pbs.array[idx];
        iip_tcp_acked_cb(conn, p);
        assert(ii_free_pb_and_pkt(w, p, opaque) == IIP_ERR_OK);
    }
    conn->acked_seq = conn->sent_seq = conn->seq;
    assert(!s->tx_pending && !w->pbs.used_cnt);
}
/* Admission counts every free mbuf, wherever it lies, and reads no more of the
 * pool than it takes to know that there are enough. */
static void mbuf_reserve(void)
{
    static char data[65536];
    const unsigned chunk = 1308;
    struct iip_workspace *w = alloc_workspace();
    struct rte_mempool *saved = pktmbuf_pool[0], *pool;
    pktmbuf_pool[0] = pool = rte_pktmbuf_pool_create("iip-tx-reserve", 1023, 256, 0,
                                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct io_opaque io = {0};
    assert(!current && pool);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    int fd = budget_connection(w, &io, 12354);
    struct slot *s = &current->slots[fd];
    struct ii_tcp_conn *conn = s->conn;
    struct rte_mempool_ops *ops = rte_mempool_get_ops(pool->ops_index);
    ring_count = ops->get_count;
    ops->get_count = counted_ring_count;
    const unsigned parts[] = {0, 1, 7, 32, 63, 64, 65, 66, 67, 71};
    unsigned cases = 0;
    for (unsigned total = 62; total <= 71; ++total)
        for (unsigned i = 0; i < RTE_DIM(parts); ++i)
            for (unsigned j = 0; j < RTE_DIM(parts); ++j) {
                unsigned own = parts[i], ring = parts[j];
                if (own + ring > total) continue;
                /* Payload mbufs come from own + ring (never another lcore's cache). */
                unsigned pbs = total > 64 ? total - 64 : 0;
                if (pbs > TX_RING_MAX) pbs = TX_RING_MAX;
                if (own + ring < pbs) continue;
                lay_mbufs(pool, own, ring, total - own - ring);
                assert(capacity(s) == (total > 64));
                assert(!mux_sync() && s->blocked == (total <= 64 && cases));
                ssize_t got = mux_send(fd, data, sizeof(data), MSG_DONTWAIT);
                assert(pbs ? got == (ssize_t)(pbs * chunk) : got == -1 && errno == EAGAIN);
                assert(s->tx_pending == pbs && s->blocked && !(readiness(s) & EPOLLOUT));
                assert(rte_mempool_avail_count(pool) == total - pbs);
                assert(mux_send(fd, data, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
                ack_all(w, conn, s);
                assert(rte_mempool_avail_count(pool) == total);
                ++cases;
            }
    /* What each check reads. This lcore's cache holds enough for the whole send. */
    lay_mbufs(pool, 256, 400, 0);
    assert(!mux_sync() && !s->blocked);
    ring_counts = 0;
    assert(mux_send(fd, data, sizeof(data), MSG_DONTWAIT) == (ssize_t)(TX_RING_MAX * chunk));
    assert(s->tx_pending == TX_RING_MAX && !ring_counts);
    ack_all(w, conn, s);
    /* It holds too few, and the ring makes up for it: that is counted once. */
    lay_mbufs(pool, 64, 1, 100);
    ring_counts = 0;
    assert(capacity(s) && ring_counts == 1);
    /* Neither does, and the other caches are asked. */
    lay_mbufs(pool, 32, 32, 1);
    ring_counts = 0;
    assert(capacity(s) && ring_counts == 2);
    lay_mbufs(pool, 32, 32, 0);
    ring_counts = 0;
    assert(!capacity(s) && ring_counts == 2);
    ops->get_count = ring_count;
    lay_mbufs(pool, 0, pool->size, 0);
    assert(!mux_sync() && !s->blocked);
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(fd));
    assert(!mux_sync());
    uint32_t next;
    iip_run(w, NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && current->blocked_head == -1 && !w->pbs.used_cnt && rte_mempool_full(pool));
    rte_mempool_free(pool);
    pktmbuf_pool[0] = saved;
    free(current);
    current = NULL;
    free(w);
    printf("mbuf reserve: %u places of 62 to 71 free mbufs admit exact sends, full count near limit alone\n", cases);
}

/* Simulated RX ring: each poll takes at most one ETH_RX_BATCH burst from it. */
static bool poll_simulated;
static unsigned poll_backlog, poll_calls;
static uint64_t selftest_poll(struct iip_dpdk_engine *engine, uint32_t *next_us)
{
    uint64_t real = (iip_dpdk_poll)(engine, next_us);
    if (!poll_simulated) return real;
    assert(!real); /* --no-pci: no port to poll */
    unsigned burst = poll_backlog < ETH_RX_BATCH ? poll_backlog : ETH_RX_BATCH;
    poll_backlog -= burst;
    poll_calls++;
    return burst;
}
static void sync_drain(unsigned backlog, unsigned calls, unsigned left)
{
    poll_backlog = backlog;
    poll_calls = 0;
    assert(!mux_sync());
    assert(poll_calls == calls && poll_backlog == left);
}
static void test_sync_rx_budget(void)
{
    /* One sync drains whole bursts up to the budget, not one burst per call. */
    struct iip_workspace *w = alloc_workspace();
    struct io_opaque io = {0};
    assert(!current && w);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    poll_simulated = true;
    sync_drain(0, 1, 0);
    sync_drain(ETH_RX_BATCH - 1, 1, 0);
    sync_drain(ETH_RX_BATCH + 8, 2, 0);
    sync_drain(2 * ETH_RX_BATCH, 3, 0); /* the third poll finds the ring empty */
#ifdef NETSTACKBENCH_FIXED
    const uint64_t budgets[] = {SYNC_RX_BUDGET, 150, 600};
    for (size_t i = 0; i < sizeof(budgets) / sizeof(*budgets); ++i) {
        sync_rx_budget = budgets[i];
        const unsigned polls = (unsigned)((sync_rx_budget + ETH_RX_BATCH - 1) / ETH_RX_BATCH);
        sync_drain(1024, polls, 1024 - polls * ETH_RX_BATCH);
        /* The application's wait drives the same drain. */
        int ep = mux_epoll_create(1);
        assert(ep >= 0);
        EPOLL_EVENT_TYPE event;
        poll_backlog = 1024;
        poll_calls = 0;
        assert(mux_epoll_wait(ep, &event, 1, 0) == 0);
        assert(poll_calls == polls && poll_backlog == 1024 - polls * ETH_RX_BATCH);
        assert(!mux_close(ep));
    }
    sync_rx_budget = SYNC_RX_BUDGET;
#else
    const unsigned polls = (SYNC_RX_BUDGET + ETH_RX_BATCH - 1) / ETH_RX_BATCH;
    sync_drain(1024, polls, 1024 - polls * ETH_RX_BATCH);
    /* The application's wait drives the same drain. */
    int ep = mux_epoll_create(1);
    assert(ep >= 0);
    EPOLL_EVENT_TYPE event;
    poll_backlog = 1024;
    poll_calls = 0;
    assert(mux_epoll_wait(ep, &event, 1, 0) == 0);
    assert(poll_calls == polls && poll_backlog == 1024 - polls * ETH_RX_BATCH);
    assert(!mux_close(ep));
#endif
    poll_simulated = false;
    free(current);
    current = NULL;
    free(w);
}

/* Simulated TSC for the sync gap; outside sync_gap_gate it stays at zero, so
 * a calloc'd owner's gate (sync_quiet_until 0) never opens. */
static bool clock_simulated;
static uint64_t clock_now;
static uint64_t selftest_clock(void) { return clock_simulated ? clock_now : 0; }
static void sync_gap_gate(void)
{
    /* A recv or send syncs first exactly when SYNC_GAP_NS passed since the
     * last sync; the syncs it already ran (empty queue, TX admission, wait)
     * still run and restart the gap. Gap of 1000 simulated cycles. */
    struct iip_workspace *w = alloc_workspace();
    struct io_opaque io = {0};
    assert(!current && w && rte_mempool_full(pktmbuf_pool[0]));
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    struct ii_tcp_conn *conn = alloc_test_conn(w, II_TCP_STATE_ESTABLISHED, 12352);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = conn;
    s->io = &io;
    conn->opaque = s;
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    /* Eight bytes queued as a copied RX packet holding native credit. */
    struct rx_packet *p = malloc(sizeof(*p) + 8);
    assert(p);
    *p = (struct rx_packet){ .length = 8 };
    memcpy(p->data, "abcdefgh", 8);
    s->rx_head = s->rx_tail = p;
    conn->buf.used = 8;
    poll_simulated = clock_simulated = true;
    poll_backlog = poll_calls = 0;
    sync_gap = 1000;
    char buf[8];
    clock_now = 10000;
    assert(!mux_sync() && poll_calls == 1 && current->sync_quiet_until == 10999);
    /* Below the gap: no sync. */
    clock_now = 10999;
    assert(mux_recv(fd, buf, 2, 0) == 2 && poll_calls == 1);
    assert(mux_send(fd, "a", 1, 0) == 1 && poll_calls == 1);
    assert(!memcmp(buf, "ab", 2) && current->sync_quiet_until == 10999);
    /* At the gap: one sync, which restarts the gap. */
    clock_now = 11000;
    assert(mux_recv(fd, buf, 2, 0) == 2 && poll_calls == 2);
    assert(!memcmp(buf, "cd", 2) && current->sync_quiet_until == 11999);
    assert(mux_send(fd, "b", 1, 0) == 1 && poll_calls == 2);
    clock_now = 11999;
    assert(mux_send(fd, "c", 1, 0) == 1 && poll_calls == 2);
    /* Past the gap: one sync for send too. */
    clock_now = 15000;
    assert(mux_send(fd, "d", 1, 0) == 1 && poll_calls == 3);
    assert(current->sync_quiet_until == 15999);
    assert(mux_recv(fd, buf, 2, 0) == 2 && poll_calls == 3);
    assert(!memcmp(buf, "ef", 2));
    /* A vector receive reaches the gate once per element call, due on the
     * first only; a vector send is one call, its two bytes one PB. */
    clock_now = 16000;
    struct iovec iov[] = {{buf, 1}, {buf + 1, 1}};
    assert(mux_readv(fd, iov, 2) == 2 && poll_calls == 4);
    assert(!memcmp(buf, "gh", 2) && !s->rx_head && conn->buf.adv_cnt == 8);
    assert(current->sync_quiet_until == 16999);
    clock_now = 17000;
    assert(mux_writev(fd, iov, 2) == 2 && poll_calls == 5);
    assert(current->sync_quiet_until == 17999 && s->tx_pending == 5);
    /* An empty queue still syncs below the gap, and restarts it. */
    clock_now = 17500;
    assert(mux_recv(fd, buf, 1, 0) == -1 && poll_calls == 6);
    assert(errno == EAGAIN && current->sync_quiet_until == 18499);
    /* At the gap the gate's sync comes first, then the empty queue's. */
    clock_now = 18500;
    assert(mux_recv(fd, buf, 1, 0) == -1 && poll_calls == 8);
    assert(errno == EAGAIN && current->sync_quiet_until == 19499);
    /* TX admission still syncs below the gap; gate first at it. */
    assert(mux_send(fd, "x", 1, 0) == 1 && mux_send(fd, "y", 1, 0) == 1);
    assert(tx_ring_used(conn) == TX_RING_MAX);
    clock_now = 19000;
    assert(mux_send(fd, "e", 1, 0) == -1 && poll_calls == 9);
    assert(errno == EAGAIN && current->sync_quiet_until == 19999);
    clock_now = 20000;
    assert(mux_send(fd, "e", 1, 0) == -1 && poll_calls == 11);
    assert(errno == EAGAIN && current->sync_quiet_until == 20999);
    /* A wait syncs on every call, due or not, and restarts the gap. */
    int ep = mux_epoll_create(1);
    assert(ep >= 0);
    EPOLL_EVENT_TYPE event;
    clock_now = 20500;
    assert(mux_epoll_wait(ep, &event, 1, 0) == 0 && poll_calls == 12);
    assert(current->sync_quiet_until == 21499);
    assert(!mux_close(ep));
    poll_simulated = clock_simulated = false;
    sync_gap = 0;
    /* Abortive close returns the sent PBs and their mbufs. */
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!mux_close(fd) && !mux_sync());
    uint32_t next;
    iip_run(w, NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && !s->conn && current->blocked_head == -1);
    assert(!w->pbs.used_cnt && rte_mempool_full(pktmbuf_pool[0]));
    free(current);
    current = NULL;
    free(w);
}

/* A peer SYN to port 0's 8080, with MSS (unless 0) and WS options. */
static void mtu_peer_syn(unsigned peer, unsigned mss)
{
    void *opaque = current->engine.opaque;
    ((void **)opaque)[0] = &io_opaque[0][0];
    struct rte_mbuf *m = dpdk_iip_ops_pkt_alloc(opaque);
    assert(m);
    unsigned option_len = (mss ? 4 : 0) + 4;
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + option_len);
    assert(data);
    memset(data, 0, 54 + option_len);
    uint8_t mac[] = {2, 0, 0, 0, 0, 9};
    set_eth_hdr(data, mac, ports_eth_addr[0].addr_bytes);
    struct rte_ipv4_hdr *ip = (void *)(data + 14);
    struct rte_tcp_hdr *tcp = (void *)(data + 34);
    ip->version_ihl = 0x45;
    ip->total_length = htons(40 + option_len);
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_TCP;
    ip->src_addr = htonl(0x0a000009);
    ip->dst_addr = ip4_addr_be[0];
    tcp->src_port = htons(peer);
    tcp->dst_port = htons(8080);
    tcp->sent_seq = htonl(100);
    tcp->data_off = (5 + option_len / 4) << 4;
    tcp->tcp_flags = RTE_TCP_SYN_FLAG;
    tcp->rx_win = htons(65535);
    uint8_t option[] = {2, 4, mss >> 8, mss & 0xff, 3, 3, 7, 1};
    memcpy(data + 54, option + (mss ? 0 : 4), option_len);
    ip->hdr_checksum = rte_ipv4_cksum(ip);
    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
    struct rte_mbuf *packets[] = {m};
    uint32_t next;
    iip_run(current->engine.workspace, packets, 1, &next, opaque);
}

/* -m sets port MTU and frame capacity (accepting full-MTU RX up to mtu+14);
 * iip keeps its authors' path_mtu=1360 and default 1 MiB / shift 7 window and
 * allows smaller receive windows (64 KiB) via rx_capacity. */
static void mtu_case(const char *mtu, unsigned peer_mss, unsigned expected_segment, size_t buffers)
{
    char *args[] = {"iip", "-a", "0,10.0.0.1", "-m", (char *)mtu, NULL};
    iip_dpdk_parse_args(mtu ? 5 : 3, args);
    uint16_t expected_mtu = mtu ? atoi(mtu) : 1500;
    assert(iip_dpdk_mtu == expected_mtu);
    printf("mtu %s: peer MSS %u, write segment %u, buffers %zu\n",
           mtu ? mtu : "default", peer_mss, expected_segment, buffers);
    /* The production pool's 0xffff-byte mbufs, so a 9000-byte write fits one. */
    struct rte_mempool *pool = pktmbuf_pool[0];
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-mtu", 255, 0, 0, 0xffff, SOCKET_ID_ANY);
    assert(pktmbuf_pool[0] && !current);
    assert(buffers <= IIP_CONF_TCP_RX_BUF_CAPACITY);
    rx_capacity = buffers;
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    iip_dpdk_engine_init(&current->engine, NULL);
    io_opaque[0][0] = (struct io_opaque){.portid = 0};
    memcpy(ports_eth_addr[0].addr_bytes, "\2\0\0\0\0\1", 6);
    memcpy(io_opaque[0][0].ethernet_addr, ports_eth_addr[0].addr_bytes, 6);
    io_opaque[0][0].ipv4_addr_be = ip4_addr_be[0];
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(listener >= 0 && !mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(listener, 8));
    sent.on = true;
    sent.count = 0;
    mtu_peer_syn(12100, peer_mss);
    shutdown_poll(0);
    struct iip_workspace *w = current->engine.workspace;
    struct ii_tcp_conn *c = find_conn(w, 12100);
    assert(c && w->tcp.used_conns.cnt == 1);
    assert(c->buf.capacity == (buffers ? buffers : IIP_CONF_TCP_RX_BUF_CAPACITY));
    assert(c->my_ws == 7);
    assert(sent.count == 1 && sent.frame[0].syn && sent.frame[0].ack);
    assert(sent.frame[0].ws == c->my_ws && sent.frame[0].window == 0xffff);
    shutdown_peer(0, 12100, 101, c->seq, RTE_TCP_ACK_FLAG, NULL);
    int fd = mux_accept(listener, NULL, NULL);
    assert(fd >= 0 && c->state == II_TCP_STATE_ESTABLISHED);
    /* Full-MTU RX frame (mtu IP bytes = mtu+14 Ethernet bytes) is accepted. */
    uint16_t rx_payload_len = expected_mtu - 40;
    static char rx_in[9000], rx_out[9000];
    for (uint16_t i = 0; i < rx_payload_len; ++i) rx_in[i] = (char)(0x20 + (i % 95));
    shutdown_peer_bytes(0, 12100, 101, c->seq, RTE_TCP_ACK_FLAG, rx_in, rx_payload_len);
    assert(mux_recv(fd, rx_out, sizeof(rx_out), MSG_DONTWAIT) == rx_payload_len);
    assert(!memcmp(rx_in, rx_out, rx_payload_len));
    shutdown_poll(0); /* Flush RX window-update ACK before measuring TX segments. */
    /* One write splits at expected_segment bytes (path_mtu=1360) across PBs. */
    static char payload[2000];
    memset(payload, 'm', sizeof(payload));
    sent.count = 0;
    uint32_t seq = c->seq;
    assert(mux_write(fd, payload, expected_segment + 100) == (ssize_t)(expected_segment + 100));
    shutdown_poll(0);
    assert(sent.count == 2 && !sent.frame[0].syn && sent.frame[0].ack && !sent.frame[1].syn && sent.frame[1].ack);
    assert(sent.frame[0].payload == expected_segment && sent.frame[0].frame == 54 + expected_segment);
    assert(sent.frame[1].payload == 100 && sent.frame[1].frame == 54 + 100);
    sent.on = false;
    /* The peer acknowledges it; abortive close frees the connection. */
    shutdown_peer(0, 12100, 101 + rx_payload_len, seq + expected_segment + 100, RTE_TCP_ACK_FLAG, NULL);
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!mux_close(fd) && !mux_close(listener) && !mux_sync());
    shutdown_poll(0);
    assert(!w->tcp.used_conns.cnt && !w->pbs.used_cnt && rte_mempool_full(pktmbuf_pool[0]));
    owners[rte_lcore_id()] = current;
    assert(!mux_iip_worker_fini());
    rx_capacity = 0;
    rte_mempool_free(pktmbuf_pool[0]);
    pktmbuf_pool[0] = pool;
}
/* Out-of-range or malformed -m aborts startup. */
static void mtu_refused(const char *mtu)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        char *args[] = {"iip", "-m", (char *)mtu, NULL};
        iip_dpdk_parse_args(3, args);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    printf("mtu %s: refused\n", mtu);
}
/* Every way to be refused a packet buffer, once each: to copy, to send, one of
 * iip's own packets, and by the driver for the frame in the capture. With <keep>
 * once more, and one buffer is never given back. */
static void run_out(bool keep)
{
    struct io_opaque io = {.socketid = rte_socket_id()};
    void *opaque[] = {&io};
    struct rte_mbuf *held = NULL, *m;
    while ((m = rte_pktmbuf_alloc(pktmbuf_pool[io.socketid]))) {
        m->next = held;
        held = m;
    }
    assert(held && !dpdk_iip_ops_pkt_clone(held, opaque) && !dpdk_iip_ops_pkt_alloc(opaque));
    struct ii_pb__pool *pool = calloc(1, sizeof(*pool));
    struct ii_pb *pb;
    assert(pool);
    assert(ii_alloc_pb(pool, &pb) == IIP_ERR_OK); /* Not refused: not counted. */
    pool->used_cnt = II_CONF_POOL_NUM_PB;
    assert(ii_alloc_pb(pool, &pb) == IIP_ERR_FATAL_MEM);
    free(pool);
    assert(!rte_eth_rx_burst(0, 0, &m, 1));
    if (keep) {
        assert(!dpdk_iip_ops_pkt_alloc(opaque));
        held = held->next;
    }
    while ((m = held)) {
        held = m->next;
        m->next = NULL;
        rte_pktmbuf_free(m);
    }
}
/* Full native startup on a pcap port (no NIC), in a child before this
 * process's EAL: the port runs at -m, LRO is off, rings are 1024/1024, the
 * pool is 17408 mbufs of 65535 bytes, and stderr tells its sizes once. At the
 * end it tells how often the packet buffers ran out, also if they never did. If
 * they did, the server's exit status is 97, whatever else went wrong. */
static void mtu_port(int argc, char **argv, const char *mtu, uint16_t expected, const char *buffers, const char *holds,
                     const char *ran_out)
{
    const bool dry = !strstr(ran_out, " 0 "), keep = strstr(ran_out, " 5 ");
    char dir[] = "/tmp/iip-mtu-XXXXXX", rx[64], tx[64], err[64], vdev[192];
    assert(mkdtemp(dir));
    snprintf(rx, sizeof(rx), "%s/rx.pcap", dir);
    snprintf(tx, sizeof(tx), "%s/tx.pcap", dir);
    snprintf(err, sizeof(err), "%s/stderr", dir);
    /* An empty capture, or one of one frame: the pcap global header, Ethernet
     * link type, and the frame's time and lengths. */
    const uint32_t header[6 + 4 + 15] = {0xa1b2c3d4, 0x00040002, 0, 0, 0xffff, 1, 0, 0, 60, 60};
    FILE *file = fopen(rx, "wb");
    assert(file && fwrite(header, dry ? sizeof(header) : 24, 1, file) == 1 && !fclose(file));
    snprintf(vdev, sizeof(vdev), "--vdev=net_pcap0,rx_pcap=%s,tx_pcap=%s", rx, tx);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        char *args[32];
        int n = 0;
        assert(argc + 10 < 32);
        for (int i = 0; i < argc; ++i) args[n++] = argv[i];
        args[n++] = "-m";
        args[n++] = "2048";
        args[n++] = vdev;
        args[n++] = "--";
        args[n++] = "-a";
        args[n++] = "0,10.0.0.1";
        if (mtu) { args[n++] = "-m"; args[n++] = (char *)mtu; }
        args[n] = NULL;
        assert(freopen(err, "w", stderr));
        assert(buffers ? !setenv("IIP_SOCKET_BUFFERS", buffers, 1) : !unsetenv("IIP_SOCKET_BUFFERS"));
        assert(!unsetenv("SB_SET_RECEIVE_BUDGET") && !unsetenv("SB_SET_RECEIVE_GAP_NS"));
        struct mux_initializer init = {.program = args[0], .argc = n - 1, .argv = args + 1};
        assert(!mux_init(&init));
#ifdef NETSTACKBENCH_FIXED
        assert(sync_rx_budget == SYNC_RX_BUDGET);
#endif
        uint16_t port_mtu = 0;
        assert(!rte_eth_dev_get_mtu(0, &port_mtu) && port_mtu == expected);
        assert(nic_conf[0].rxmode.mtu == (expected > RTE_ETHER_MTU ? expected : 0));
        assert(iip_dpdk_mtu == expected);
        assert(!(nic_conf[0].rxmode.offloads & (RTE_ETH_RX_OFFLOAD_TCP_LRO | RTE_ETH_RX_OFFLOAD_SCATTER)));
        assert(!nic_conf[0].rxmode.max_lro_pkt_size);
        assert(rte_pktmbuf_data_room_size(pktmbuf_pool[rte_socket_id()]) >=
               RTE_PKTMBUF_HEADROOM + expected + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN);
        printf("mtu %s: port MTU %u\n", mtu ? mtu : "default", port_mtu);
        if (dry) run_out(keep);
        assert(stack_exec_iip_global_fini() == (dry ? 97 : 0));
        fflush(NULL);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    char line[512];
    unsigned told = 0, saw_sb = 0;
#ifdef NETSTACKBENCH_FIXED
    unsigned saw_budget = 0, saw_gap = 0;
#endif
    assert((file = fopen(err, "r")));
    while (fgets(line, sizeof(line), file)) {
        told += !strcmp(line, "iip: port 0: RX ring 1024, TX ring 1024, 17408 mbufs of 65535 bytes, LRO off\n");
        told += 10 * !strcmp(line, holds);
        told += 100 * !strcmp(line, ran_out);
        saw_sb += !strncmp(line, "sb: setting ", 12);
#ifdef NETSTACKBENCH_FIXED
        saw_budget += !strcmp(line, "sb: setting receive_budget=300\n");
        saw_gap += !strcmp(line, "sb: setting receive_gap_ns=200000\n");
#endif
        if (!WIFEXITED(status) || WEXITSTATUS(status) || !strncmp(line, "iip:", 4)) fputs(line, stderr);
    }
    assert(!fclose(file) && !unlink(err) && !unlink(rx) && !unlink(tx) && !rmdir(dir));
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0 && told == 111);
#ifdef NETSTACKBENCH_FIXED
    assert(saw_sb == 2 && saw_budget == 1 && saw_gap == 1);
#else
    assert(saw_sb == 0);
#endif
}

#ifdef NETSTACKBENCH_FIXED
static void settings_port(int argc, char **argv, const char *budget_str, uint64_t expected_budget,
                          const char *gap_str, uint64_t expected_gap_ns)
{
    char dir[] = "/tmp/iip-set-XXXXXX", rx[64], tx[64], err[64], vdev[192];
    assert(mkdtemp(dir));
    snprintf(rx, sizeof(rx), "%s/rx.pcap", dir);
    snprintf(tx, sizeof(tx), "%s/tx.pcap", dir);
    snprintf(err, sizeof(err), "%s/stderr", dir);
    const uint32_t header[6] = {0xa1b2c3d4, 0x00040002, 0, 0, 0xffff, 1};
    FILE *file = fopen(rx, "wb");
    assert(file && fwrite(header, sizeof(header), 1, file) == 1 && !fclose(file));
    snprintf(vdev, sizeof(vdev), "--vdev=net_pcap0,rx_pcap=%s,tx_pcap=%s", rx, tx);
    fflush(NULL);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        char *args[32];
        int n = 0;
        assert(argc + 10 < 32);
        for (int i = 0; i < argc; ++i) args[n++] = argv[i];
        args[n++] = "-m";
        args[n++] = "2048";
        args[n++] = vdev;
        args[n++] = "--";
        args[n++] = "-a";
        args[n++] = "0,10.0.0.1";
        args[n] = NULL;
        assert(freopen(err, "w", stderr));
        assert(!unsetenv("IIP_SOCKET_BUFFERS"));
        assert(!setenv("SB_SET_RECEIVE_BUDGET", budget_str, 1));
        assert(!setenv("SB_SET_RECEIVE_GAP_NS", gap_str, 1));
        struct mux_initializer init = {.program = args[0], .argc = n - 1, .argv = args + 1};
        assert(!mux_init(&init));
        uint64_t tsc_hz = rte_get_tsc_hz();
        assert(sync_rx_budget == expected_budget);
        assert((sync_gap * 1000000000ULL + tsc_hz - 1) / tsc_hz == expected_gap_ns);
        assert(stack_exec_iip_global_fini() == 0);
        fflush(NULL);
        _exit(0);
    }
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    char want_budget[64], want_gap[64], line[512];
    snprintf(want_budget, sizeof(want_budget), "sb: setting receive_budget=%" PRIu64 "\n", expected_budget);
    snprintf(want_gap, sizeof(want_gap), "sb: setting receive_gap_ns=%" PRIu64 "\n", expected_gap_ns);
    unsigned saw_sb = 0, saw_budget = 0, saw_gap = 0;
    assert((file = fopen(err, "r")));
    while (fgets(line, sizeof(line), file)) {
        saw_sb += !strncmp(line, "sb: setting ", 12);
        saw_budget += !strcmp(line, want_budget);
        saw_gap += !strcmp(line, want_gap);
        if (!WIFEXITED(status) || WEXITSTATUS(status)) fputs(line, stderr);
    }
    assert(!fclose(file) && !unlink(err) && !unlink(rx) && !unlink(tx) && !rmdir(dir));
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(saw_sb == 2 && saw_budget == 1 && saw_gap == 1);
}

static void settings_refused(const char *env, const char *val)
{
    int p[2];
    assert(pipe(p) == 0);
    fflush(NULL);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(p[0]);
        assert(dup2(p[1], STDERR_FILENO) >= 0);
        close(p[1]);
        assert(!unsetenv("SB_SET_RECEIVE_BUDGET") && !unsetenv("SB_SET_RECEIVE_GAP_NS"));
        assert(!setenv(env, val, 1));
        struct mux_initializer init = {.program = "iip", .argc = 0, .argv = NULL};
        mux_init(&init);
        _exit(0);
    }
    close(p[1]);
    char buf[1024];
    size_t n = 0;
    for (ssize_t r; n + 1 < sizeof(buf) && (r = read(p[0], buf + n, sizeof(buf) - 1 - n)) > 0; )
        n += (size_t)r;
    buf[n] = '\0';
    close(p[0]);
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 1);
    assert(strstr(buf, env) != NULL);
    if (*val) assert(strstr(buf, val) != NULL);
    else {
        char marker[64];
        int len = snprintf(marker, sizeof(marker), "%s=:", env);
        assert(len > 0 && (size_t)len < sizeof(marker));
        assert(strstr(buf, marker) != NULL);
    }
}
#endif

int main(int argc, char **argv)
{
    /* Default: 7 * 1308 = 9156 bytes send, 1 MiB (1048576) recv.
     * With IIP_SOCKET_BUFFERS=65536 (small apps): 9156 send, 64 KiB recv.
     * With IIP_SOCKET_BUFFERS=33554432 (SPDK): the default, or in the repaired version all of it. */
    const char *never = "iip: packet buffers ran out 0 times\n";
#ifdef NETSTACKBENCH_FIXED
    const char *spdk = "iip: a connection holds 9156 bytes to send and 33554432 received\n";
#else
    const char *spdk = "iip: a connection holds 9156 bytes to send and 1048576 received\n";
#endif
    mtu_port(argc, argv, NULL, 1500, NULL, "iip: a connection holds 9156 bytes to send and 1048576 received\n", never);
    mtu_port(argc, argv, "1500", 1500, "65536", "iip: a connection holds 9156 bytes to send and 65536 received\n", never);
    mtu_port(argc, argv, "1500", 1500, "33554432", spdk, never);
    mtu_port(argc, argv, "9000", 9000, NULL, "iip: a connection holds 9156 bytes to send and 1048576 received\n", never);
    mtu_port(argc, argv, "9000", 9000, "33554432", spdk, never);
    mtu_port(argc, argv, NULL, 1500, NULL, "iip: a connection holds 9156 bytes to send and 1048576 received\n",
             "iip: packet buffers ran out 4 times\n");
    mtu_port(argc, argv, NULL, 1500, NULL, "iip: a connection holds 9156 bytes to send and 1048576 received\n",
             "iip: packet buffers ran out 5 times\n");
#ifdef NETSTACKBENCH_FIXED
    settings_port(argc, argv, "150", 150, "100000", 100000);
    settings_port(argc, argv, "600", 600, "400000", 400000);
    settings_refused("SB_SET_RECEIVE_BUDGET", "149");
    settings_refused("SB_SET_RECEIVE_BUDGET", "601");
    settings_refused("SB_SET_RECEIVE_BUDGET", "300x");
    settings_refused("SB_SET_RECEIVE_BUDGET", "");
    settings_refused("SB_SET_RECEIVE_GAP_NS", "99999");
    settings_refused("SB_SET_RECEIVE_GAP_NS", "400001");
    settings_refused("SB_SET_RECEIVE_GAP_NS", "abc");
    settings_refused("SB_SET_RECEIVE_GAP_NS", "");
#endif
    assert(rte_eal_init(argc, argv) >= 0);
    assert(NUM_RX_DESC == 1024 && NUM_TX_DESC == 1024);
    assert(II_CONF_POOL_NUM_TCP_CONN == 512 && II_CONF_POOL_NUM_PB == 8192);
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-resources", 255, 0, 0,
                                            RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert(pktmbuf_pool[0]);
    send_budget();
    send_budget_held();
    iip_errors();
    send_segments(1460, 1308);
    send_segments(1000, 988);
    send_segments(536, 524);
    puts("send segments: full PBs across iovecs, short counts on ring, PB and mbuf capacity, EAGAIN and wake on ACK");
    mbuf_reserve();
    test_sync_rx_budget();
    sync_gap_gate();
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; i++) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    intrinsic_options();
    struct io_opaque io = {0};
    current->engine.opaque[0] = &io;
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert(listener == 0);
    int enabled = 1;
    assert(!mux_setsockopt(listener, SOL_SOCKET, SO_REUSEPORT, &enabled, sizeof(enabled)));
    assert(!mux_setsockopt(listener, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)));
    /* queued_abort sets abortive linger before each native accept. */
    assert(!mux_fcntl(listener, F_SETFL, mux_fcntl(listener, F_GETFL) | O_NONBLOCK));
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(!mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(listener, 512));
    struct rte_mbuf *m = dpdk_iip_ops_pkt_alloc(current->engine.opaque);
    assert(m);
    uint8_t *data = (void *)rte_pktmbuf_append(m, 55);
    assert(data);
    memset(data, 0, 55);
    set_eth_hdr(data, peer_mac, local_mac);
    struct rte_ipv4_hdr *ip = (void *)(data + 14);
    struct rte_tcp_hdr *tcp = (void *)(data + 34);
    ip->version_ihl = 0x45;
    ip->total_length = htons(41);
    ip->next_proto_id = IPPROTO_TCP;
    ip->dst_addr = htonl(0x0a000001);
    tcp->dst_port = htons(8080);
    tcp->data_off = 0x50;
    data[54] = 'x';
    admission(m, II_TCP_STATE_ESTABLISHED);
    admission(m, II_TCP_STATE_SYN_RECVD);
    peek_receive(m);
    rx_hold_budget(m);
    clone_failure(m);
    close_classification();
    queued_abort(listener, false);
    queued_abort(listener, true);
    assert(!mux_close(listener));
    rte_pktmbuf_free(m);
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
    free(current);
    current = NULL;
    last_bytes_and_fragments();
    backlog_256();
    shutdown_case(true, false);
    shutdown_case(false, false);
    shutdown_case(false, true);
    puts("shutdown: native FIN_WAIT2 reset, graceful close, port ownership, reserve/orphan, allocation retry, callbacks, pools and bounded failure retention passed");
    mtu_case(NULL, 8960, 1320, 0);
    mtu_case("1500", 8960, 1320, 65536);
    mtu_case("1500", 1000, 1000, 0);
    mtu_case("1500", 400, 400, 0);
    mtu_case("1500", 0, 536, 0);
    mtu_case("9000", 8960, 1320, 0);
    mtu_case("9000", 0, 536, 0);
    mtu_refused("9001");
    mtu_refused("1499");
    mtu_refused("9000x");
    mtu_refused("+9000");
    puts("mtu: -m reaches the port, full-MTU RX, window scaling and effective segment size");
    rte_mempool_free(pktmbuf_pool[0]);
    assert(!rte_eal_cleanup());
    puts("iip peek, options, Nagle, backlog-256, EOF-order, ETIMEDOUT/ECONNRESET, admission and close passed (no NIC polling)");
}
