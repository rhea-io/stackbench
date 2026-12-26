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
        assert(value == 1 && len == sizeof(value));
        const int enabled[] = {1, 2, -7};
        for (unsigned j = 0; j < (option == SO_RCVLOWAT ? 1u : 3u); ++j) {
            assert(!mux_setsockopt(fd, level, option, &enabled[j], sizeof(int)));
            value = -1;
            len = sizeof(value) + 1;
            assert(!mux_getsockopt(fd, level, option, &value, &len));
            assert(value == 1 && len == sizeof(value));
        }
        const int unsupported_values[] = {0, -1, 2};
        for (unsigned j = 0; j < (option == SO_RCVLOWAT ? 3u : 1u); ++j) {
            value = unsupported_values[j];
            assert(mux_setsockopt(fd, level, option, &value, sizeof(value)) == -1 && errno == ENOTSUP);
            assert(!mux_getsockopt(fd, level, option, &value, &len) && value == 1);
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

static void init_conn(struct workspace *w, struct iip_tcp_conn *c, uint8_t state,
                      unsigned port)
{
    __iip_tcp_conn_init(w, c, local_mac, htonl(0x0a000001), htons(8080),
                        peer_mac, htonl(0x0a000002), htons(port), state,
                        current->engine.opaque);
    c->acked_seq = ntohl(c->seq_be);
    c->peer_win = UINT16_MAX; /* open: admission also asks for the peer's window */
    c->ws = 4;
}

/* Check both retained packet nodes, mbuf chains, native credit and ready links. */
static void check_peek(int fd, int epfd, const char *expected, size_t len, int flags)
{
    struct slot *s = lookup(fd), *ep = lookup(epfd);
    struct slot before = *s, ep_before = *ep;
    struct rx_packet packets[2];
    unsigned count = 0, pool = rte_mempool_avail_count(pktmbuf_pool[0]);
    unsigned credit = s->conn ? s->conn->rx_buf_cnt.used : 0;
    struct workspace *w = current->engine.workspace;
    unsigned native_pool = w->pool.p_cnt;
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
    assert(!s->conn || s->conn->rx_buf_cnt.used == credit);
    assert(w->pool.p_cnt == native_pool);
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
    struct workspace *w = calloc(1, sizeof(*w));
    struct iip_tcp_conn conn;
    assert(w);
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    init_conn(w, &conn, __IIP_TCP_STATE_ESTABLISHED, 12347);
    int fd = allocate(CONNECTION), ep = mux_epoll_create1(0);
    assert(fd >= 0 && ep >= 0);
    struct slot *s = lookup(fd);
    s->conn = &conn;
    s->io = ((void **)opaque)[0];
    struct epoll_event event = {.events = EPOLLIN | EPOLLRDHUP, .data.fd = fd};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event));
    char buf[64];
    /* SPDK's live-empty probe, plus per-call nonblocking on a blocking fd. */
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    assert(mux_recv(fd, buf, 1, MSG_PEEK) == -1 && errno == EAGAIN);
    assert(!s->rx_head && !s->queued && !conn.rx_buf_cnt.used);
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
        PB_IP4(data)->len_be = htons(i ? 46 : 48);
        memcpy(data + 54, i ? "ijklmn" : "abc", i ? 6 : 3);
        if (!i) {
            struct rte_mbuf *tail = rte_pktmbuf_alloc(pktmbuf_pool[0]);
            assert(tail);
            void *bytes = rte_pktmbuf_append(tail, 5);
            assert(bytes);
            memcpy(bytes, "defgh", 5);
            assert(!rte_pktmbuf_chain(m[i], tail));
        }
        ++conn.rx_buf_cnt.used;
        iip_ops_tcp_payload(w, &conn, m[i], s, 0, 0, opaque);
    }
    assert(s->queued && s->rx_head->next == s->rx_tail && conn.rx_buf_cnt.used == 2);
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
    assert(s->rx_head == first && first->length == 8 && conn.rx_buf_cnt.used == 2);
    last->offset = offset;
    /* Read advances into a segment; peek must start at the retained offset. */
    struct iovec iov[] = {{buf, 2}, {buf + 2, 2}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    assert(mux_recvmsg(fd, &msg, 0) == 4 && !memcmp(buf, "abcd", 4));
    assert(conn.rx_buf_cnt.used == 2 && s->rx_head->offset == 58 && s->rx_head->length == 4);
    check_peek(fd, ep, "efghijklmn", sizeof(buf), 0);
    s->error = ECONNRESET; /* Buffered data wins over pending error. */
    check_peek(fd, ep, "efghijklmn", sizeof(buf), 0);
    s->error = 0;
    assert(mux_recv(fd, buf, 5, MSG_DONTWAIT) == 5 && !memcmp(buf, "efghi", 5));
    assert(conn.rx_buf_cnt.used == 1 && s->rx_head == s->rx_tail);
    check_peek(fd, ep, "jklmn", sizeof(buf), MSG_DONTWAIT);
    iip_ops_tcp_closed(&conn, NULL, 0, 0, NULL, 0, 0, s, opaque);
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
    void *opaque = current->engine.opaque; /* Native PB_* macros use this name. */
    (void)opaque;
    size_t n = strlen(payload), t = tail ? strlen(tail) : 0;
    struct rte_mbuf *m = rte_pktmbuf_alloc(pktmbuf_pool[0]);
    assert(m);
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + n);
    assert(data);
    memcpy(data, rte_pktmbuf_mtod(template, void *), 54);
    PB_IP4(data)->len_be = htons(40 + n + t);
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
    struct workspace *w = calloc(1, sizeof(*w));
    struct iip_tcp_conn conn;
    assert(w);
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    init_conn(w, &conn, __IIP_TCP_STATE_ESTABLISHED, 12348);
    int fd = allocate(CONNECTION), ep = mux_epoll_create1(0);
    assert(fd >= 0 && ep >= 0);
    struct slot *s = lookup(fd);
    s->conn = &conn;
    s->io = ((void **)opaque)[0];
    struct epoll_event event = {.events = EPOLLIN, .data.fd = fd};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event));
    unsigned pool = rte_mempool_avail_count(pktmbuf_pool[0]);
    assert(!current->rx_held);
    /* Other unread clones of this owner leave room for exactly one more. */
    current->rx_held = RX_HOLD_MBUFS - 2;
    struct rte_mbuf *cloned = rx_segment(template, "abc", NULL);
    ++conn.rx_buf_cnt.used;
    iip_ops_tcp_payload(w, &conn, cloned, s, 0, 0, opaque);
    assert(s->rx_tail && s->rx_tail->mbuf && current->rx_held == RX_HOLD_MBUFS);
    assert(rte_mbuf_refcnt_read(cloned) == 2 && rte_mempool_avail_count(pktmbuf_pool[0]) == pool - 2);
    /* At the budget: a two-segment packet is copied across its chain. */
    struct rte_mbuf *copied = rx_segment(template, "defg", "hij");
    ++conn.rx_buf_cnt.used;
    iip_ops_tcp_payload(w, &conn, copied, s, 0, 0, opaque);
    assert(s->rx_tail != s->rx_head && !s->rx_tail->mbuf && !s->error && !s->shut);
    assert(s->rx_tail->offset == 0 && s->rx_tail->length == 7 && current->rx_held == RX_HOLD_MBUFS);
    assert(rte_mbuf_refcnt_read(copied) == 1 && rte_mbuf_refcnt_read(copied->next) == 1);
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == pool - 4);
    rte_pktmbuf_free(copied); /* The copy no longer refers to the packet. */
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == pool - 2 && conn.rx_buf_cnt.used == 2);
    check_peek(fd, ep, "abcdefghij", 16, 0);
    char buf[16];
    assert(mux_recv(fd, buf, 5, MSG_DONTWAIT) == 5 && !memcmp(buf, "abcde", 5));
    assert(current->rx_held == RX_HOLD_MBUFS - 2 && conn.rx_buf_cnt.used == 1);
    assert(rte_mbuf_refcnt_read(cloned) == 1 && s->rx_head == s->rx_tail && s->rx_head->offset == 2);
    check_peek(fd, ep, "fghij", 16, 0);
    assert(mux_recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == 5 && !memcmp(buf, "fghij", 5));
    assert(!s->rx_head && !s->rx_tail && !conn.rx_buf_cnt.used);
    /* Below the budget again: clone, and discard on close returns the credit. */
    ++conn.rx_buf_cnt.used;
    iip_ops_tcp_payload(w, &conn, cloned, s, 0, 0, opaque);
    assert(s->rx_head && s->rx_head->mbuf && current->rx_held == RX_HOLD_MBUFS);
    discard_rx(s);
    assert(!s->rx_head && !conn.rx_buf_cnt.used && current->rx_held == RX_HOLD_MBUFS - 2);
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
    struct workspace *w = calloc(1, sizeof(*w));
    struct iip_tcp_conn *conns = calloc(NUM_NETSTACK_TCP_CONN, sizeof(*conns));
    struct pb packets[65] = {0};
    assert(w && conns);
    for (unsigned i = 0; i < NUM_NETSTACK_TCP_CONN; i++) iip_add_tcp_conn(w, &conns[i]);
    for (unsigned i = 0; i < 64; i++) iip_add_pb(w, &packets[i]);
    assert(!iip_ops_tcp_accept(w, m, current->engine.opaque));
    iip_add_pb(w, &packets[64]);
    assert(iip_ops_tcp_accept(w, m, current->engine.opaque));
    for (unsigned i = 0; i < NUM_NETSTACK_TCP_CONN; i++) {
        struct iip_tcp_conn *c = w->pool.conn[0];
        assert(c && iip_ops_tcp_accept(w, m, current->engine.opaque));
        __iip_dequeue_obj(w->pool.conn, c, 0);
        init_conn(w, c, state, 10000 + i);
    }
    /* Native half-opens own no adapter handles or listener backlog entries. */
    assert(current->free_head >= 0 && current->reserve_head >= 0);
    assert(current->slots[0].pending == 0 && current->slots[0].backlog == 512);
    assert(!w->pool.conn[0] && w->pool.p_cnt == 65);
    assert(!iip_ops_tcp_accept(w, m, current->engine.opaque));
    /* Returning one native connection restores admission. */
    struct iip_tcp_conn *c = &conns[0];
    __iip_dequeue_obj(w->tcp.conns, c, 0);
    __iip_dequeue_obj(w->tcp.conns_ht[(c->peer_ip4_be + c->local_port_be + c->peer_port_be) % IIP_CONF_TCP_CONN_HT_SIZE], c, 1);
    iip_add_tcp_conn(w, c);
    assert(iip_ops_tcp_accept(w, m, current->engine.opaque));
    free(conns);
    free(w);
}

static void clone_failure(struct rte_mbuf *m)
{
    void *opaque = current->engine.opaque; /* Native PB_* macros use this name. */
    struct workspace *w = calloc(1, sizeof(*w));
    struct pb packets[128] = {0};
    struct iip_tcp_conn conn;
    struct rte_mbuf *held[255];
    unsigned count = 0;
    assert(w);
    current->engine.workspace = w;
    for (unsigned i = 0; i < 128; i++) iip_add_pb(w, &packets[i]);
    init_conn(w, &conn, __IIP_TCP_STATE_ESTABLISHED, 12345);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = &conn;
    s->io = current->engine.opaque[0];
    assert(readiness(s) & EPOLLOUT);
    while (count < 255 && (held[count] = rte_pktmbuf_alloc(pktmbuf_pool[0]))) count++;
    assert(count == 254 && !rte_mempool_avail_count(pktmbuf_pool[0]));
    assert(!iip_ops_pkt_clone(m, current->engine.opaque));
    conn.rx_buf_cnt.used = 1; /* Native payload callback borrows one RX credit. */
    iip_ops_tcp_payload(w, &conn, m, s, 0, 0, current->engine.opaque);
    assert(!conn.rx_buf_cnt.used && !s->rx_head && !s->rx_tail);
    assert(s->error == ENOBUFS && s->shut && s->blocked);
    assert(conn.state == __IIP_TCP_STATE_ESTABLISHED && !conn.head[1][0]);
    assert(rte_mbuf_refcnt_read(m) == 1);
    int error = 0;
    socklen_t len = sizeof(error);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == ENOBUFS);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    assert(s->shut && s->blocked && !capacity(s));
    close_native(s); /* Retry while still exhausted must keep terminal intent. */
    assert(s->blocked && conn.state == __IIP_TCP_STATE_ESTABLISHED);
    while (count) rte_pktmbuf_free(held[--count]);
    assert(capacity(s));
    /* Call the same close helper as mux_sync, without its NIC poll. */
    assert(s->kind == CLOSING || s->shut || s->error);
    close_native(s);
    assert(!s->blocked && current->blocked_head == -1);
    assert(conn.state == __IIP_TCP_STATE_FIN_WAIT1 && w->pool.p_cnt == 127);
    struct pb *fin = conn.head[1][0];
    assert(fin && fin == conn.head[1][1] && PB_TCP_HDR_HAS_FIN(fin->buf));
    uint32_t seq = conn.seq_be;
    close_native(s);
    assert(conn.head[1][0] == fin && conn.head[1][1] == fin);
    assert(conn.seq_be == seq && w->pool.p_cnt == 127);
    /* Even with allocatable clones and SO_ERROR cleared, discard later payload. */
    conn.rx_buf_cnt.used = 1;
    iip_ops_tcp_payload(w, &conn, m, s, 0, 0, current->engine.opaque);
    assert(!conn.rx_buf_cnt.used && !s->rx_head && !s->rx_tail);
    assert(rte_mbuf_refcnt_read(m) == 1);
    iip_ops_tcp_acked(w, &conn, NULL, s, current->engine.opaque);
    assert(!(readiness(s) & EPOLLOUT));
    assert((readiness(s) & (EPOLLIN | EPOLLHUP | EPOLLRDHUP)) == (EPOLLIN | EPOLLHUP | EPOLLRDHUP));
    char byte;
    assert(mux_recv(fd, &byte, 1, MSG_DONTWAIT) == 0);
    assert(mux_send(fd, "x", 1, MSG_DONTWAIT) == -1 && errno == EPIPE);
    __iip_dequeue_obj(conn.head[1], fin, 0);
    __iip_free_pb(w, fin, current->engine.opaque);
    assert(w->pool.p_cnt == 128 && rte_mempool_avail_count(pktmbuf_pool[0]) == 254);
    s->conn = NULL;
    assert(!mux_close(fd));
    current->engine.workspace = NULL;
    free(w);
}

/* iip closes a connection whose peer stopped answering without a FIN: the
 * application must see an error, not the end of the stream. */
static void timed_out_close(bool timed_out)
{
    struct workspace *w = calloc(1, sizeof(*w));
    struct iip_tcp_conn conn;
    assert(w);
    init_conn(w, &conn, __IIP_TCP_STATE_ESTABLISHED, 12345);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = &conn;
    s->io = current->engine.opaque[0];
    s->tx_pending = current->tx_pbs = 2;
    conn.state = __IIP_TCP_STATE_CLOSED;
    if (timed_out) conn.flags |= __IIP_TCP_CONN_FLAGS_TIMED_OUT;
    iip_ops_tcp_closed(&conn, NULL, 0, 0, NULL, 0, 0, s, current->engine.opaque);
    assert(!s->conn && !s->tx_pending && !current->tx_pbs);
    assert(!!(readiness(s) & EPOLLERR) == timed_out && (readiness(s) & EPOLLHUP));
    char byte;
    int error = -1;
    socklen_t len = sizeof(error);
    if (timed_out) assert(mux_recv(fd, &byte, 1, MSG_DONTWAIT) == -1 && errno == ETIMEDOUT);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && error == (timed_out ? ETIMEDOUT : 0));
    assert(!mux_recv(fd, &byte, 1, MSG_DONTWAIT));
    assert(mux_send(fd, "x", 1, MSG_DONTWAIT) == -1 && errno == EPIPE);
    assert(!mux_close(fd));
    free(w);
}

static void queued_abort(struct rte_mbuf *m, int listener_fd, bool rejected)
{
    struct workspace *w = calloc(1, sizeof(*w));
    struct iip_tcp_conn conn;
    struct pb packet = {0};
    struct rte_mbuf *held[255];
    unsigned count = 0;
    assert(w);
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
    init_conn(w, &conn, __IIP_TCP_STATE_ESTABLISHED, 12346);
    if (rejected) current->slots[listener_fd].backlog = 0;
    struct slot *s = iip_ops_tcp_accepted(w, &conn, m, opaque);
    conn.opaque = s;
    assert(s->linger.l_onoff && !s->linger.l_linger);
    int fd = number(s);
    if (!rejected) {
        assert(mux_accept(listener_fd, NULL, NULL) == fd);
        int enabled = 0;
        socklen_t option_len = sizeof(enabled);
        assert(!mux_getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &enabled, &option_len) && enabled == 1);
        assert(!mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, &option_len) && enabled == 1);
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
    assert(s->kind == CLOSING && s->blocked && conn.state == __IIP_TCP_STATE_ESTABLISHED);
    assert(mux_close(fd) == -1 && errno == EBADF);
    assert(!mux_sync()); /* No PB: native owner and queued intent survive. */
    assert(s->blocked && conn.state == __IIP_TCP_STATE_ESTABLISHED);
    iip_add_pb(w, &packet);
    while (count < 255 && (held[count] = rte_pktmbuf_alloc(pktmbuf_pool[0]))) count++;
    assert(!mux_sync()); /* No mbuf: retry remains queued. */
    assert(s->blocked && s->conn == &conn && w->pool.p_cnt == 1);
    while (count) rte_pktmbuf_free(held[--count]);
    /* Only one PB, below graceful capacity threshold: no speculative preflight. */
    assert(!mux_sync());
    assert(!s->blocked && s->kind == CLOSING && s->conn == &conn);
    assert(conn.state == __IIP_TCP_STATE_CLOSED && io->eth.tx.cnt == 1);
    assert(!mux_sync() && io->eth.tx.cnt == 1); /* Exactly one reset. */
    assert(PB_TCP_HDR_HAS_RST(iip_ops_pkt_get_data(io->eth.tx.m[0], opaque)));
    rte_pktmbuf_free(io->eth.tx.m[0]); /* NIC-free drain of the real native reset. */
    io->eth.tx.cnt = 0;
    uint32_t next;
    iip_run(w, local_mac, htonl(0x0a000001), NULL, 0, &next, opaque);
    assert(s->kind == FREE && !s->conn && current->free_head == fd);
    int following = s->next_free;
    iip_run(w, local_mac, htonl(0x0a000001), NULL, 0, &next, opaque);
    assert(current->free_head == fd && s->next_free == following && w->pool.conn[0] == &conn);
    /* Half-open callbacks may have no app object (or the raw native handle). */
    iip_ops_tcp_closed(&conn, NULL, 0, 0, NULL, 0, 0, NULL, opaque);
    iip_ops_tcp_closed(&conn, NULL, 0, 0, NULL, 0, 0, &conn, opaque);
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
/* Frames mtu_case() saw leave: flags, payload, SYN MSS option, raw window. */
static struct {
    bool on;
    unsigned count;
    struct { uint8_t syn, ack; uint32_t frame, payload, mss, window; } frame[8];
} sent;
static void record_sent(struct rte_mbuf *m, uint8_t *data, void *opaque)
{
    assert(sent.count < 8);
    __typeof__(sent.frame[0]) *f = &sent.frame[sent.count++];
    *f = (__typeof__(*f)){.syn = !!PB_TCP_HDR_HAS_SYN(data), .ack = !!PB_TCP_HDR_HAS_ACK(data),
                          .frame = rte_pktmbuf_pkt_len(m), .payload = PB_TCP_PAYLOAD_LEN(data),
                          .window = ntohs(PB_TCP(data)->win_be)};
    const uint8_t *opt = PB_TCP_OPT(data);
    for (unsigned l = 0; l < PB_TCP_OPTLEN(data);) {
        if (opt[l] == 0) break;
        if (opt[l] == 1) { ++l; continue; }
        if (opt[l] == 2 && opt[l + 1] == 4) f->mss = (unsigned)opt[l + 2] << 8 | opt[l + 3];
        assert(opt[l + 1] >= 2);
        l += opt[l + 1];
    }
}
static void selftest_flush(void *opaque)
{
    struct io_opaque *io = ((void **)opaque)[0];
    for (unsigned i = 0; i < io->eth.tx.cnt; ++i) {
        struct rte_mbuf *m = io->eth.tx.m[i];
        void *data = iip_ops_pkt_get_data(m, opaque);
        shutdown_resets[io->portid] += !!PB_TCP_HDR_HAS_RST(data);
        if (sent.on) record_sent(m, data, opaque);
        assert(!rte_ipv4_cksum((struct rte_ipv4_hdr *)PB_IP4(data)));
        rte_pktmbuf_free(m);
    }
    io->eth.tx.cnt = 0;
}
static void shutdown_poll(unsigned port)
{
    current->engine.opaque[0] = &io_opaque[0][port];
    uint32_t next;
    iip_run(current->engine.workspace, ports_eth_addr[port].addr_bytes,
            ip4_addr_be[port], NULL, 0, &next, current->engine.opaque);
    __app_loop(current->engine.workspace, ports_eth_addr[port].addr_bytes,
               ip4_addr_be[port], &next, current->engine.opaque);
}
static void shutdown_peer(unsigned port, unsigned peer, uint32_t seq, uint32_t ack,
                          uint8_t flags, const char *payload)
{
    void *opaque = current->engine.opaque;
    ((void **)opaque)[0] = &io_opaque[0][port];
    struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
    assert(m);
    unsigned len = payload ? strlen(payload) : 0;
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + len);
    assert(data);
    memset(data, 0, 54 + len);
    uint8_t peer_mac[] = {2, 0, 0, 0, 0, 9};
    iip_ops_l2_hdr_craft(m, peer_mac, ports_eth_addr[port].addr_bytes, htons(0x0800), opaque);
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
    void *packets[] = {m};
    uint32_t next;
    iip_run(current->engine.workspace, ports_eth_addr[port].addr_bytes,
            ip->dst_addr, packets, 1, &next, opaque);
}
static struct iip_tcp_conn *shutdown_syn(unsigned port, unsigned peer)
{
    shutdown_peer(port, peer, 100, 0, RTE_TCP_SYN_FLAG, NULL);
    struct workspace *w = current->engine.workspace;
    struct iip_tcp_conn *c = w->tcp.conns[0];
    while (c && c->peer_port_be != htons(peer)) c = c->next[0];
    assert(c && c->state == __IIP_TCP_STATE_ESTABLISHED);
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
    struct workspace *w = current->engine.workspace;
    for (unsigned port = 0; port < 2; ++port) {
        io_opaque[0][port] = (struct io_opaque){.portid = port};
        ip4_addr_be[port] = htonl(0x0a000001 + port);
        memcpy(ports_eth_addr[port].addr_bytes, "\2\0\0\0\0\1", 6);
        ports_eth_addr[port].addr_bytes[5] += port;
        shutdown_resets[port] = 0;
    }
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(listener >= 0 && !mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(listener, 8));
    struct iip_tcp_conn *c;
    if (reserve) {
        /* Bootstrap a native half-open before exhausting application slots;
         * the real ACK processing must assign its reserve/orphan callback owner. */
        c = w->pool.conn[0];
        __iip_dequeue_obj(w->pool.conn, c, 0);
        __iip_tcp_conn_init(w, c, ports_eth_addr[0].addr_bytes, ip4_addr_be[0], htons(8080),
            ports_eth_addr[1].addr_bytes, htonl(0x0a000009), htons(12000), __IIP_TCP_STATE_SYN_RECVD,
            current->engine.opaque);
        c->seq_next_expected = 101;
        c->ack_seq_be = htonl(101);
    } else c = shutdown_syn(0, 12000);
    int fillers[HANDLE_COUNT], filled = 0;
    if (reserve)
        while ((fillers[filled] = mux_socket(AF_INET, SOCK_STREAM, 0)) >= 0) ++filled;
    shutdown_peer(0, 12000, 101, ntohl(c->seq_be), RTE_TCP_ACK_FLAG, NULL);
    struct slot *h = c->opaque;
    assert(h && h->conn == c && !h->linger.l_onoff);
    if (reserve) {
        assert(number(h) >= HANDLE_COUNT);
        while (filled) assert(!mux_close(fillers[--filled]));
    } else {
        assert(mux_accept(listener, NULL, NULL) == number(h));
    }
    if (graceful) {
        shutdown_peer(0, 12000, 101, ntohl(c->seq_be), RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG, NULL);
        assert(c->state == __IIP_TCP_STATE_LAST_ACK);
        assert(!mux_close(number(h)));
        shutdown_peer(0, 12000, 102, ntohl(c->seq_be), RTE_TCP_ACK_FLAG, NULL);
        shutdown_poll(0);
        assert(!h->conn && h->kind == FREE && !shutdown_resets[0]);
    } else {
        if (!reserve) {
            shutdown_peer(0, 12000, 101, ntohl(c->seq_be), RTE_TCP_ACK_FLAG, "abcdef");
            char bytes[2];
            assert(mux_read(number(h), bytes, 2) == 2 && !memcmp(bytes, "ab", 2));
            assert(h->rx_head); /* Partial RX must be discarded by normal close. */
            assert(mux_write(number(h), "pending", 7) == 7);
            assert(!mux_close(number(h)));
        }
        shutdown_poll(0);
        shutdown_poll(0); /* Send the deferred LEM FIN before its peer ACK. */
        assert(c->state == __IIP_TCP_STATE_FIN_WAIT1);
        shutdown_peer(0, 12000, reserve ? 101 : 107, ntohl(c->seq_be), RTE_TCP_ACK_FLAG, NULL);
        assert(c->state == __IIP_TCP_STATE_FIN_WAIT2 && h->kind == CLOSING);
        assert(!h->rx_head && !h->linger.l_onoff);
        shutdown_poll(0);
        assert(iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
        assert(!shutdown_resets[0] && h->conn == c); /* Graceful drain cannot finish. */
        struct slot *pending = NULL;
        if (!reserve) {
            struct iip_tcp_conn *other = shutdown_syn(1, 12002);
            pending = other->opaque; /* Still on the listener's accept list. */
            assert(pending && pending->kind == CONNECTION && pending->conn == other);
            assert(!mux_close(listener));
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
            assert(mux_iip_worker_fini() == -1 && errno == EINVAL);
            assert(now_ns() - start >= 5000000000ULL && now_ns() - start < 10000000000ULL);
            assert(!current && owners[core] == owner && owner->engine.workspace == w);
            assert(h->conn == c && c->state == __IIP_TCP_STATE_FIN_WAIT2);
            current = owner; /* Test-only recovery; production retains the failed owner. */
        }
        h->io = &io_opaque[0][1];
        assert(abort_remaining() == -EINVAL); /* Wrong port must not reset on port 1. */
        h->io = &io_opaque[0][0];
        c->opaque = NULL;
        assert(abort_remaining() == -EINVAL);
        c->opaque = h;
        uint8_t state = c->state;
        c->state = 0;
        assert(abort_remaining() == -EINVAL);
        c->state = state;
        /* Actual PB depletion, then mbuf/header and clone allocation failures. */
        unsigned available_pb = w->pool.p_cnt;
        struct pb *held_pb[NUM_NETSTACK_PB];
        unsigned n = 0;
        while (w->pool.p[0]) {
            held_pb[n] = w->pool.p[0];
            __iip_dequeue_obj(w->pool.p, held_pb[n], 0);
            ++n;
            --w->pool.p_cnt;
        }
        assert(abort_remaining() == -ENOMEM && h->conn == c && c->state == state);
        while (n) iip_add_pb(w, held_pb[--n]);
        struct rte_mbuf *held[256];
        while ((held[n] = rte_pktmbuf_alloc(pktmbuf_pool[0]))) ++n;
        assert(abort_remaining() == -ENOMEM && h->conn == c && c->state == state);
        assert(iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
        rte_pktmbuf_free(held[--n]);
        assert(abort_remaining() == -ENOMEM && w->pool.p_cnt == available_pb);
        while (n) rte_pktmbuf_free(held[--n]);
        if (reserve) block_tx(h);
        current->engine.opaque[0] = &io_opaque[0][1];
        assert(!abort_remaining());
        assert(io_opaque[0][1].eth.tx.cnt == (pending ? 1 : 0));
        if (pending) assert(pending->conn->state == __IIP_TCP_STATE_CLOSED);
        assert(c->state == __IIP_TCP_STATE_CLOSED && h->conn == c && h->kind == CLOSING);
        assert(io_opaque[0][0].eth.tx.cnt == 1);
        void *opaque = current->engine.opaque;
        void *rst = iip_ops_pkt_get_data(io_opaque[0][0].eth.tx.m[0], opaque);
        assert(PB_TCP_HDR_HAS_RST(rst) && PB_TCP_HDR_HAS_ACK(rst));
        assert(PB_TCP(rst)->seq_be == c->seq_be && PB_TCP(rst)->ack_seq_be == c->ack_seq_be);
        assert(PB_IP4(rst)->src_be == ip4_addr_be[0]);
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
    assert(w->pool.p_cnt == NUM_NETSTACK_PB && rte_mempool_full(pktmbuf_pool[0]));
    assert(current->blocked_head == -1);
    unsigned free_count = 0, reserve_count = 0;
    for (int i = current->free_head; i >= 0; i = current->slots[i].next_free)
        assert(current->slots[i].kind == FREE && ++free_count <= HANDLE_COUNT);
    for (int i = current->reserve_head; i >= 0; i = current->slots[i].next_free)
        assert(current->slots[i].kind == FREE && ++reserve_count <= NUM_NETSTACK_TCP_CONN);
    assert(free_count == HANDLE_COUNT && reserve_count == NUM_NETSTACK_TCP_CONN);
    /* An unrepresented native half-open remains busy: no generic native teardown. */
    struct iip_tcp_conn *unowned = w->pool.conn[0];
    __iip_dequeue_obj(w->pool.conn, unowned, 0);
    __iip_tcp_conn_init(w, unowned, ports_eth_addr[0].addr_bytes, ip4_addr_be[0], htons(8080),
        ports_eth_addr[1].addr_bytes, htonl(0x0a000009), htons(12001), __IIP_TCP_STATE_SYN_RECVD,
        current->engine.opaque);
    current->stopping = true;
    assert(!abort_remaining() && iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
    shutdown_peer(0, 12001, unowned->seq_next_expected, ntohl(unowned->seq_be), RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG, NULL);
    assert(!w->tcp.conns[0]);
    /* Fragment ownership is likewise left to the native engine. */
    struct pb *fragment = w->pool.p[0];
    __iip_dequeue_obj(w->pool.p, fragment, 0);
    --w->pool.p_cnt;
    __iip_enqueue_obj(w->queue.ip4_rx_fragment, fragment, 0);
    assert(!abort_remaining() && iip_dpdk_engine_destroy(&current->engine) == -EBUSY);
    if (reserve) {
        struct owner *owner = current;
        owners[rte_lcore_id()] = owner;
        uint64_t start = now_ns();
        assert(mux_iip_worker_fini() == -1 && errno == EBUSY);
        assert(now_ns() - start >= 6000000000ULL && now_ns() - start < 11000000000ULL);
        assert(!current && owners[rte_lcore_id()] == owner && owner->engine.workspace == w);
        assert(w->queue.ip4_rx_fragment[0] == fragment);
        current = owner;
    }
    __iip_dequeue_obj(w->queue.ip4_rx_fragment, fragment, 0);
    iip_add_pb(w, fragment);
    owners[rte_lcore_id()] = current;
    assert(!mux_iip_worker_fini());
    assert(!current && !owners[rte_lcore_id()] && !iip_dpdk_engine_active[rte_lcore_id()]);
}

static void send_budget(void)
{
    /* Leave one TX allocation above the budget for one recovery PB per
     * admitted write, three control PBs per active connection, and RX. */
    const unsigned reserve = TX_CONTROL_PBS + 1;
    const unsigned count = reserve + 1;
    struct workspace *w = calloc(1, sizeof(*w));
    struct pb *packets = calloc(count, sizeof(*packets));
    struct iip_tcp_conn conn;
    struct io_opaque io = {0};
    assert(!current && w && packets && rte_mempool_full(pktmbuf_pool[0]));
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    for (unsigned i = 0; i < count; ++i) iip_add_pb(w, &packets[i]);
    init_conn(w, &conn, __IIP_TCP_STATE_ESTABLISHED, 12348);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = &conn;
    s->io = &io;
    conn.opaque = s;
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    assert(mux_send(fd, "a", 1, MSG_DONTWAIT) == 1);
    assert(w->pool.p_cnt == reserve && s->tx_pending == 1 && current->tx_pbs == 1);
    assert(mux_send(fd, "b", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(s->blocked && !(readiness(s) & EPOLLOUT));
    assert(!mux_sync() && s->blocked); /* Control capacity must not re-enable data. */
    assert(w->pool.p_cnt == reserve && s->tx_pending == 1);
    /* A write needs its own PB and a recovery PB: one returned PB is not enough. */
    struct pb returned[2] = {0};
    iip_add_pb(w, &returned[0]);
    assert(!mux_sync() && s->blocked);
    iip_add_pb(w, &returned[1]);
    assert(!mux_sync() && !s->blocked && (readiness(s) & EPOLLOUT));
    assert(mux_send(fd, "b", 1, MSG_DONTWAIT) == 1);
    assert(mux_send(fd, "c", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(s->blocked && w->pool.p_cnt == reserve + 1 && s->tx_pending == 2);
    /* Reserved native capacity remains usable by FIN and abortive close. */
    assert(capacity(s));
    close_native(s);
    assert(conn.state == __IIP_TCP_STATE_FIN_WAIT1 && w->pool.p_cnt == reserve);
    assert(!s->blocked);
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!mux_close(fd) && !mux_sync());
    uint32_t next;
    void *opaque = current->engine.opaque;
    iip_run(w, local_mac, htonl(0x0a000001), NULL, 0, &next, opaque);
    assert(s->kind == FREE && !s->conn && current->blocked_head == -1 && !current->tx_pbs);
    assert(w->pool.p_cnt == count + 2 && rte_mempool_full(pktmbuf_pool[0]));
    free(current);
    current = NULL;
    free(packets);
    free(w);
}

static void hold_pbs(struct workspace *w, struct pb **held, unsigned *n, unsigned more)
{
    for (unsigned i = 0; i < more; ++i) {
        struct pb *p = w->pool.p[0];
        assert(p);
        __iip_dequeue_obj(w->pool.p, p, 0);
        --w->pool.p_cnt;
        held[(*n)++] = p;
    }
}
static int budget_connection(struct workspace *w, struct iip_tcp_conn *conn, struct io_opaque *io,
                             unsigned port)
{
    init_conn(w, conn, __IIP_TCP_STATE_ESTABLISHED, port);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = conn;
    s->io = io;
    conn->opaque = s;
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    return fd;
}
static void send_budget_held(void)
{
    /* The native pool at its real size. PBs held by out-of-order RX or
     * retransmit clones need no recovery PB: they must not block writes
     * twice over, while TX PBs still keep one recovery PB each. */
    struct workspace *w = calloc(1, sizeof(*w));
    struct pb *packets = calloc(NUM_NETSTACK_PB, sizeof(*packets));
    struct pb **held = calloc(NUM_NETSTACK_PB, sizeof(*held));
    struct rte_mempool *saved = pktmbuf_pool[0];
    /* Two mbufs (header and payload) per admitted write. */
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-tx-held", 1023, 0, 0,
                                              RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct iip_tcp_conn conns[2];
    struct io_opaque io = {0};
    unsigned n_held = 0;
    assert(!current && w && packets && held && pktmbuf_pool[0]);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    for (unsigned i = 0; i < NUM_NETSTACK_PB; ++i) iip_add_pb(w, &packets[i]);
    /* Moderate non-TX use: 3200 of 8192 PBs held. */
    hold_pbs(w, held, &n_held, 3200);
    int a = budget_connection(w, &conns[0], &io, 12350);
    struct slot *sa = &current->slots[a];
    unsigned sent = 0;
    while (mux_send(a, "a", 1, MSG_DONTWAIT) == 1) ++sent;
    assert(errno == EAGAIN);
    /* Only the per-connection limit stops many small unACKed writes. */
    assert(sent == TX_LIMIT && !sa->blocked && current->tx_pbs == TX_LIMIT);
    assert(w->pool.p_cnt == NUM_NETSTACK_PB - 3200 - TX_LIMIT);
    /* A true shortage: room for exactly one more write and its recovery PB. */
    hold_pbs(w, held, &n_held, w->pool.p_cnt - (current->tx_pbs + 2 + TX_CONTROL_PBS));
    int b = budget_connection(w, &conns[1], &io, 12351);
    struct slot *sb = &current->slots[b];
    assert(mux_send(b, "b", 1, MSG_DONTWAIT) == 1);
    assert(mux_send(b, "b", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(sb->blocked && !(readiness(sb) & EPOLLOUT) && sb->tx_pending == 1);
    /* Every TX PB keeps a recovery PB, plus the control PBs and one RX burst. */
    assert(w->pool.p_cnt == current->tx_pbs + TX_CONTROL_PBS);
    assert(!mux_sync() && sb->blocked);
    iip_add_pb(w, held[--n_held]);
    assert(!mux_sync() && sb->blocked);
    iip_add_pb(w, held[--n_held]);
    assert(!mux_sync() && !sb->blocked && (readiness(sb) & EPOLLOUT));
    assert(mux_send(b, "b", 1, MSG_DONTWAIT) == 1);
    assert(mux_send(b, "b", 1, MSG_DONTWAIT) == -1 && errno == EAGAIN && sb->blocked);
    assert(w->pool.p_cnt == current->tx_pbs + TX_CONTROL_PBS && sb->tx_pending == 2);
    /* The control reserve still carries FIN and abortive close. */
    assert(capacity(sb));
    close_native(sb);
    assert(conns[1].state == __IIP_TCP_STATE_FIN_WAIT1 && !sb->blocked);
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(a, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(a));
    assert(!mux_setsockopt(b, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(b));
    assert(!mux_sync());
    uint32_t next;
    iip_run(w, local_mac, htonl(0x0a000001), NULL, 0, &next, current->engine.opaque);
    assert(sa->kind == FREE && sb->kind == FREE && current->blocked_head == -1 && !current->tx_pbs);
    while (n_held) iip_add_pb(w, held[--n_held]);
    assert(w->pool.p_cnt == NUM_NETSTACK_PB && rte_mempool_full(pktmbuf_pool[0]));
    rte_mempool_free(pktmbuf_pool[0]);
    pktmbuf_pool[0] = saved;
    free(current);
    current = NULL;
    free(held);
    free(packets);
    free(w);
}

/* Checks the native send queue from PB `first` on against `expected`: `count`
 * PBs of `chunk` payload bytes, the last one partial, carrying expected[0, len),
 * one call's PBs: PSH on the last alone, whether the call took all or not. */
static void queued_segments(struct iip_tcp_conn *conn, unsigned first, unsigned count,
                              size_t chunk, const char *expected, size_t len)
{
    static char payload[0x10000];
    void *opaque = current->engine.opaque; /* the PB_* macros' L2 length */
    unsigned i = 0;
    size_t seen = 0;
    for (struct pb *p = conn->head[1][0]; p; p = p->next[0], ++i) {
        if (i < first) continue;
        size_t n = PB_TCP_PAYLOAD_LEN(p->buf);
        assert(i - first < count - 1 ? n == chunk : n == len - seen);
        const void *data = rte_pktmbuf_read(p->pkt, PB_TCP_PAYLOAD(p->buf) - (uint8_t *)p->buf, n, payload);
        assert(data && !memcmp(data, expected + seen, n));
        assert(PB_TCP_HDR_HAS_PSH(p->buf) == (i - first == count - 1));
        seen += n;
    }
    assert(i - first == count && seen == len);
}
/* A 24-byte header and 64 KiB of data, as an NVMe/TCP C2H PDU's writev:
 * one call queues full native segments (each its own PB, `chunk` bytes, the
 * last partial) with the header in the first and PSH on the last; admission
 * stops a call short after whole PBs, its last with PSH, and only a call
 * that queues nothing fails with EAGAIN. */
static void send_segments(uint16_t mtu, uint16_t mss, uint16_t data_room, unsigned mbufs,
                          size_t chunk, bool limit)
{
    static char pdu[24 + 65536];
    for (size_t i = 0; i < sizeof(pdu); ++i) pdu[i] = i < 24 ? 'h' : (char)(i % 251);
    const struct iovec iov[] = {{pdu, 24}, {NULL, 0}, {pdu + 24, 65536}};
    const size_t len = sizeof(pdu), pbs = (len + chunk - 1) / chunk;
    struct workspace *w = calloc(1, sizeof(*w));
    struct pb *packets = calloc(NUM_NETSTACK_PB, sizeof(*packets));
    struct pb **held = calloc(NUM_NETSTACK_PB, sizeof(*held));
    struct rte_mempool *saved = pktmbuf_pool[0];
    uint16_t saved_mtu = iip_dpdk_mtu;
    /* Two mbufs (header and payload) per PB, sized for one segment. */
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-tx-segments", mbufs, 0, 0, data_room, SOCKET_ID_ANY);
    struct iip_tcp_conn conn;
    struct io_opaque io = {0};
    unsigned n_held = 0;
    assert(!current && w && packets && held && pktmbuf_pool[0]);
    printf("send segments: mtu %u, MSS %u, %zu-byte PBs\n", mtu, mss, chunk);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    iip_dpdk_mtu = mtu;
    for (unsigned i = 0; i < NUM_NETSTACK_PB; ++i) iip_add_pb(w, &packets[i]);
    int fd = budget_connection(w, &conn, &io, 12353);
    conn.mss = mss;
    struct slot *s = &current->slots[fd];
    /* The whole PDU in one call, the header sharing the first segment. */
    assert(mux_writev(fd, iov, 3) == (ssize_t)len);
    assert(s->tx_pending == pbs && current->tx_pbs == pbs && (readiness(s) & EPOLLOUT));
    queued_segments(&conn, 0, pbs, chunk, pdu, len);
    if (limit) {
        /* Whole PDUs while TX_LIMIT has room for one; it stops the next one
         * after whole PBs: a short count. */
        size_t held_pbs = pbs, room;
        for (; (room = TX_LIMIT - held_pbs) >= pbs; held_pbs += pbs) {
            assert(mux_writev(fd, iov, 3) == (ssize_t)len);
            queued_segments(&conn, held_pbs, pbs, chunk, pdu, len);
        }
        assert(room && s->tx_pending == held_pbs);
        assert(mux_writev(fd, iov, 3) == (ssize_t)(room * chunk));
        assert(s->tx_pending == TX_LIMIT && !(readiness(s) & EPOLLOUT) && !s->blocked);
        queued_segments(&conn, held_pbs, room, chunk, pdu, room * chunk);
        assert(mux_writev(fd, iov, 3) == -1 && errno == EAGAIN);
        assert(mux_send(fd, pdu, len, MSG_DONTWAIT) == -1 && errno == EAGAIN);
        assert(s->tx_pending == TX_LIMIT);
    } else {
        /* One contiguous buffer leaves the same way. */
        assert(mux_send(fd, pdu, len, MSG_DONTWAIT) == (ssize_t)len);
        assert(s->tx_pending == 2 * pbs && current->tx_pbs == 2 * pbs);
        queued_segments(&conn, pbs, pbs, chunk, pdu, len);
        /* Native PBs for three more segments and their recovery PBs: each
         * PB sent takes one from the pool and adds one to the reserve. */
        hold_pbs(w, held, &n_held, w->pool.p_cnt - (current->tx_pbs + 6 + TX_CONTROL_PBS));
        assert(mux_send(fd, pdu, len, MSG_DONTWAIT) == (ssize_t)(3 * chunk));
        assert(s->blocked && !(readiness(s) & EPOLLOUT) && s->tx_pending == 2 * pbs + 3);
        queued_segments(&conn, 2 * pbs, 3, chunk, pdu, 3 * chunk);
        assert(mux_writev(fd, iov, 3) == -1 && errno == EAGAIN && s->blocked);
        iip_add_pb(w, held[--n_held]);
        iip_add_pb(w, held[--n_held]);
        assert(!mux_sync() && !s->blocked && (readiness(s) & EPOLLOUT));
        assert(mux_writev(fd, iov, 3) == (ssize_t)chunk && s->blocked);
        queued_segments(&conn, 2 * pbs + 3, 1, chunk, pdu, chunk);
        assert(s->tx_pending == 2 * pbs + 4);
        /* Mbufs for three more: a PB needs more than 64 free once it and
         * those before it took two each (payload and header), so 70. */
        while (n_held) iip_add_pb(w, held[--n_held]);
        assert(!mux_sync() && !s->blocked);
        static struct rte_mbuf *spare[1024];
        unsigned n_spare = 0;
        while (rte_mempool_avail_count(pktmbuf_pool[0]) > 70)
            assert(n_spare < RTE_DIM(spare) && (spare[n_spare++] = rte_pktmbuf_alloc(pktmbuf_pool[0])));
        assert(mux_send(fd, pdu, len, MSG_DONTWAIT) == (ssize_t)(3 * chunk));
        assert(s->blocked && s->tx_pending == 2 * pbs + 7);
        queued_segments(&conn, 2 * pbs + 4, 3, chunk, pdu, 3 * chunk);
        assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 64);
        while (n_spare) rte_pktmbuf_free(spare[--n_spare]);
    }
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) && !mux_close(fd));
    assert(!mux_sync());
    uint32_t next;
    iip_run(w, local_mac, htonl(0x0a000001), NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && current->blocked_head == -1 && !current->tx_pbs);
    while (n_held) iip_add_pb(w, held[--n_held]);
    assert(w->pool.p_cnt == NUM_NETSTACK_PB && rte_mempool_full(pktmbuf_pool[0]));
    rte_mempool_free(pktmbuf_pool[0]);
    pktmbuf_pool[0] = saved;
    iip_dpdk_mtu = saved_mtu;
    free(current);
    current = NULL;
    free(held);
    free(packets);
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
static void ack_all(struct workspace *w, struct iip_tcp_conn *conn, struct slot *s)
{
    void *opaque = current->engine.opaque;
    for (struct pb *p; (p = conn->head[1][0]);) {
        iip_ops_tcp_acked(w, conn, p->ack_cb_pkt, s, opaque);
        __iip_dequeue_obj(conn->head[1], p, 0);
        __iip_free_pb(w, p, opaque);
    }
    assert(!s->tx_pending && !current->tx_pbs);
}
/* Admission counts every free mbuf, wherever it lies, and reads no more of the
 * pool than it takes to know that there are enough. */
static void mbuf_reserve(void)
{
    static char data[65536];
    const unsigned chunk = 1448, segments = (sizeof(data) + chunk - 1) / chunk;
    struct workspace *w = calloc(1, sizeof(*w));
    struct pb *packets = calloc(NUM_NETSTACK_PB, sizeof(*packets));
    struct rte_mempool *saved = pktmbuf_pool[0], *pool;
    pktmbuf_pool[0] = pool = rte_pktmbuf_pool_create("iip-tx-reserve", 1023, 256, 0,
                                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct iip_tcp_conn conn;
    struct io_opaque io = {0};
    assert(!current && w && packets && pool);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    for (unsigned i = 0; i < NUM_NETSTACK_PB; ++i) iip_add_pb(w, &packets[i]);
    int fd = budget_connection(w, &conn, &io, 12354);
    conn.mss = 1460;
    struct slot *s = &current->slots[fd];
    struct rte_mempool_ops *ops = rte_mempool_get_ops(pool->ops_index);
    ring_count = ops->get_count;
    ops->get_count = counted_ring_count;
    const unsigned parts[] = {0, 1, 7, 32, 63, 64, 65, 66, 67, 70};
    unsigned cases = 0;
    for (unsigned total = 62; total <= 70; ++total)
        for (unsigned i = 0; i < RTE_DIM(parts); ++i)
            for (unsigned j = 0; j < RTE_DIM(parts); ++j) {
                unsigned own = parts[i], ring = parts[j];
                /* A PB takes two mbufs, never from another lcore's cache. */
                if (own + ring > total || own + ring < 6) continue;
                unsigned pbs = total > 64 ? (total - 64 + 1) / 2 : 0;
                lay_mbufs(pool, own, ring, total - own - ring);
                assert(capacity(s) == (total > 64) && tx_capacity(s) == (total > 64));
                assert(tx_capacity_after(s, 1) == (total > 65));
                assert(!mux_sync() && s->blocked == (total <= 64 && cases));
                ssize_t sent = mux_send(fd, data, sizeof(data), MSG_DONTWAIT);
                assert(pbs ? sent == (ssize_t)(pbs * chunk) : sent == -1 && errno == EAGAIN);
                assert(s->tx_pending == pbs && s->blocked && !(readiness(s) & EPOLLOUT));
                assert(rte_mempool_avail_count(pool) == total - 2 * pbs);
                assert(mux_send(fd, data, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
                ack_all(w, &conn, s);
                assert(rte_mempool_avail_count(pool) == total);
                ++cases;
            }
    /* What each check reads. This lcore's cache holds enough for the whole send. */
    lay_mbufs(pool, 256, 400, 0);
    assert(!mux_sync() && !s->blocked);
    ring_counts = 0;
    assert(mux_send(fd, data, sizeof(data), MSG_DONTWAIT) == (ssize_t)sizeof(data));
    assert(s->tx_pending == segments && !ring_counts);
    ack_all(w, &conn, s);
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
    iip_run(w, local_mac, htonl(0x0a000001), NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && current->blocked_head == -1 && !current->tx_pbs);
    assert(w->pool.p_cnt == NUM_NETSTACK_PB && rte_mempool_full(pool));
    rte_mempool_free(pool);
    pktmbuf_pool[0] = saved;
    free(current);
    current = NULL;
    free(packets);
    free(w);
    printf("mbuf reserve: %u places of 62 to 70 free mbufs admit the same sends, and the full count is read near the limit alone\n", cases);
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
static void sync_rx_budget(void)
{
    /* One sync drains whole bursts up to the budget, not one burst per call. */
    struct workspace *w = calloc(1, sizeof(*w));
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
    const unsigned count = TX_CONTROL_PBS + 64;
    struct workspace *w = calloc(1, sizeof(*w));
    struct pb *packets = calloc(count, sizeof(*packets));
    struct iip_tcp_conn conn;
    struct io_opaque io = {0};
    assert(!current && w && packets && rte_mempool_full(pktmbuf_pool[0]));
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    current->engine.workspace = w;
    current->engine.lcore_id = rte_lcore_id();
    current->engine.opaque[0] = &io;
    for (unsigned i = 0; i < count; ++i) iip_add_pb(w, &packets[i]);
    init_conn(w, &conn, __IIP_TCP_STATE_ESTABLISHED, 12352);
    int fd = allocate(CONNECTION);
    assert(fd >= 0);
    struct slot *s = &current->slots[fd];
    s->conn = &conn;
    s->io = &io;
    conn.opaque = s;
    assert(!mux_fcntl(fd, F_SETFL, O_NONBLOCK));
    /* Eight bytes queued as a copied RX packet holding one native credit. */
    struct rx_packet *p = malloc(sizeof(*p) + 8);
    assert(p);
    *p = (struct rx_packet){ .length = 8 };
    memcpy(p->data, "abcdefgh", 8);
    s->rx_head = s->rx_tail = p;
    ++conn.rx_buf_cnt.used;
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
    assert(!memcmp(buf, "gh", 2) && !s->rx_head && !conn.rx_buf_cnt.used);
    assert(current->sync_quiet_until == 16999);
    clock_now = 17000;
    assert(mux_writev(fd, iov, 2) == 2 && poll_calls == 5);
    assert(current->sync_quiet_until == 17999 && s->tx_pending == 5 && current->tx_pbs == 5);
    /* An empty queue still syncs below the gap, and restarts it. */
    clock_now = 17500;
    assert(mux_recv(fd, buf, 1, 0) == -1 && poll_calls == 6);
    assert(errno == EAGAIN && current->sync_quiet_until == 18499);
    /* At the gap the gate's sync comes first, then the empty queue's. */
    clock_now = 18500;
    assert(mux_recv(fd, buf, 1, 0) == -1 && poll_calls == 8);
    assert(errno == EAGAIN && current->sync_quiet_until == 19499);
    /* TX admission still syncs below the gap; gate first at it. */
    s->tx_pending = TX_LIMIT;
    clock_now = 19000;
    assert(mux_send(fd, "e", 1, 0) == -1 && poll_calls == 9);
    assert(errno == EAGAIN && current->sync_quiet_until == 19999);
    clock_now = 20000;
    assert(mux_send(fd, "e", 1, 0) == -1 && poll_calls == 11);
    assert(errno == EAGAIN && current->sync_quiet_until == 20999);
    s->tx_pending = 5;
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
    /* Abortive close returns the five sent PBs and their mbufs. */
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!mux_close(fd) && !mux_sync());
    uint32_t next;
    iip_run(w, local_mac, htonl(0x0a000001), NULL, 0, &next, current->engine.opaque);
    assert(s->kind == FREE && !s->conn && current->blocked_head == -1 && !current->tx_pbs);
    assert(w->pool.p_cnt == count && rte_mempool_full(pktmbuf_pool[0]));
    free(current);
    current = NULL;
    free(packets);
    free(w);
}

/* A peer SYN to port 0's 8080, with an MSS option unless mss is 0. */
static void mtu_peer_syn(unsigned peer, unsigned mss)
{
    void *opaque = current->engine.opaque;
    ((void **)opaque)[0] = &io_opaque[0][0];
    struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
    assert(m);
    unsigned option_len = mss ? 4 : 0;
    uint8_t *data = (void *)rte_pktmbuf_append(m, 54 + option_len);
    assert(data);
    memset(data, 0, 54 + option_len);
    uint8_t mac[] = {2, 0, 0, 0, 0, 9};
    iip_ops_l2_hdr_craft(m, mac, ports_eth_addr[0].addr_bytes, htons(0x0800), opaque);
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
    uint8_t option[] = {2, 4, mss >> 8, mss & 0xff};
    memcpy(data + 54, option, option_len);
    ip->hdr_checksum = rte_ipv4_cksum(ip);
    tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
    void *packets[] = {m};
    uint32_t next;
    iip_run(current->engine.workspace, ports_eth_addr[0].addr_bytes, ip->dst_addr, packets, 1, &next, opaque);
}
/* -m reaches iip's MSS, its window and the segment size: the SYN-ACK's MSS and
 * window, the connection's MSS against the peer's, and one write of 9000 bytes
 * taken whole, its first segment (iip's initial cwnd is one) `segment` payload
 * bytes. */
static void mtu_case(const char *mtu, unsigned peer_mss, unsigned mss, unsigned segment)
{
    char *args[] = {"iip", "-a", "0,10.0.0.1", "-m", (char *)mtu, NULL};
    iip_dpdk_parse_args(mtu ? 5 : 3, args);
    assert(iip_dpdk_mtu == (mtu ? atoi(mtu) : 1500) && iip_tcp_mss == mss);
    printf("mtu %s: MSS %u, peer MSS %u, write segment %u\n", mtu ? mtu : "default", mss, peer_mss, segment);
    /* The production pool's 0xffff-byte mbufs, so a 9000-byte write fits one. */
    struct rte_mempool *pool = pktmbuf_pool[0];
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-mtu", 255, 0, 0, 0xffff, SOCKET_ID_ANY);
    assert(pktmbuf_pool[0] && !current);
    current = calloc(1, sizeof(*current));
    assert(current);
    current->blocked_head = -1;
    current->reserve_head = HANDLE_COUNT;
    for (int i = 0; i < SLOT_COUNT; ++i) current->slots[i].next_free = i + 1;
    current->slots[HANDLE_COUNT - 1].next_free = current->slots[SLOT_COUNT - 1].next_free = -1;
    iip_dpdk_engine_init(&current->engine, NULL);
    io_opaque[0][0] = (struct io_opaque){.portid = 0};
    memcpy(ports_eth_addr[0].addr_bytes, "\2\0\0\0\0\1", 6);
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080)};
    assert(listener >= 0 && !mux_bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    assert(!mux_listen(listener, 8));
    sent.on = true;
    sent.count = 0;
    mtu_peer_syn(12100, peer_mss);
    shutdown_poll(0);
    struct workspace *w = current->engine.workspace;
    struct iip_tcp_conn *c = w->tcp.conns[0];
    assert(c && c->peer_port_be == htons(12100) && !c->next[0]);
    assert(c->mss == (peer_mss < mss ? peer_mss : mss));
    assert(sent.count == 1 && sent.frame[0].syn && sent.frame[0].ack);
    assert(sent.frame[0].mss == mss && sent.frame[0].window == (IIP_CONF_TCP_RX_BUF_CNT * mss) >> IIP_CONF_TCP_OPT_WS);
    shutdown_peer(0, 12100, 101, ntohl(c->seq_be), RTE_TCP_ACK_FLAG, NULL);
    int fd = mux_accept(listener, NULL, NULL);
    assert(fd >= 0 && c->state == __IIP_TCP_STATE_ESTABLISHED);
    static char payload[9000];
    memset(payload, 'm', sizeof(payload));
    sent.count = 0;
    uint32_t seq = ntohl(c->seq_be);
    assert(mux_write(fd, payload, sizeof(payload)) == (ssize_t)sizeof(payload));
    shutdown_poll(0);
    assert(sent.count == 1 && !sent.frame[0].syn && sent.frame[0].ack);
    /* Ethernet, IPv4 and TCP with the timestamp option: 14 + 20 + 32. */
    assert(sent.frame[0].payload == segment && sent.frame[0].frame == 66 + segment);
    sent.on = false;
    /* The peer acknowledges it; abortive close frees the connection. */
    shutdown_peer(0, 12100, 101, seq + segment, RTE_TCP_ACK_FLAG, NULL);
    struct linger linger = {1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    assert(!mux_close(fd) && !mux_close(listener) && !mux_sync());
    shutdown_poll(0);
    assert(!w->tcp.conns[0] && w->pool.p_cnt == NUM_NETSTACK_PB && rte_mempool_full(pktmbuf_pool[0]));
    owners[rte_lcore_id()] = current;
    assert(!mux_iip_worker_fini());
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
/* Full native startup on a pcap port (no NIC), in a child before this
 * process's EAL: the port runs at -m, the engine's MSS follows, and the
 * default leaves ethdev's own default (rxmode.mtu 0, 1500 here). It has LRO
 * off, a whole frame fits one mbuf, and stderr tells its sizes once, and what a
 * connection holds: iip's own limits, or IIP_SOCKET_BUFFERS (`buffers`). */
static void mtu_port(int argc, char **argv, const char *mtu, uint16_t expected, const char *buffers, const char *holds)
{
    char dir[] = "/tmp/iip-mtu-XXXXXX", rx[64], tx[64], err[64], vdev[192];
    assert(mkdtemp(dir));
    snprintf(rx, sizeof(rx), "%s/rx.pcap", dir);
    snprintf(tx, sizeof(tx), "%s/tx.pcap", dir);
    snprintf(err, sizeof(err), "%s/stderr", dir);
    /* An empty capture: the pcap global header, Ethernet link type. */
    const uint32_t header[] = {0xa1b2c3d4, 0x00040002, 0, 0, 0xffff, 1};
    FILE *file = fopen(rx, "wb");
    assert(file && fwrite(header, sizeof(header), 1, file) == 1 && !fclose(file));
    snprintf(vdev, sizeof(vdev), "--vdev=net_pcap0,rx_pcap=%s,tx_pcap=%s", rx, tx);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        char *args[32];
        int n = 0;
        assert(argc + 10 < 32);
        for (int i = 0; i < argc; ++i) args[n++] = argv[i];
        /* The glue's pool: 37888 mbufs of 0xffff bytes, about 2.5 GB, which
         * --no-huge maps but the test leaves mostly untouched. */
        args[n++] = "-m";
        args[n++] = "3072";
        args[n++] = vdev;
        args[n++] = "--";
        args[n++] = "-a";
        args[n++] = "0,10.0.0.1";
        if (mtu) { args[n++] = "-m"; args[n++] = (char *)mtu; }
        args[n] = NULL;
        assert(freopen(err, "w", stderr));
        assert(buffers ? !setenv("IIP_SOCKET_BUFFERS", buffers, 1) : !unsetenv("IIP_SOCKET_BUFFERS"));
        struct mux_initializer init = {.program = args[0], .argc = n - 1, .argv = args + 1};
        assert(!mux_init(&init));
        uint16_t port_mtu = 0;
        assert(!rte_eth_dev_get_mtu(0, &port_mtu) && port_mtu == expected);
        assert(nic_conf[0].rxmode.mtu == (expected > RTE_ETHER_MTU ? expected : 0));
        assert(iip_dpdk_mtu == expected && iip_tcp_mss == expected - 40U);
        assert(!(nic_conf[0].rxmode.offloads & (RTE_ETH_RX_OFFLOAD_TCP_LRO | RTE_ETH_RX_OFFLOAD_SCATTER)));
        assert(!nic_conf[0].rxmode.max_lro_pkt_size);
        assert(rte_pktmbuf_data_room_size(pktmbuf_pool[rte_socket_id()]) >=
               RTE_PKTMBUF_HEADROOM + expected + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN);
        printf("mtu %s: port MTU %u, MSS %u\n", mtu ? mtu : "default", port_mtu, iip_tcp_mss);
        fflush(NULL);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    char line[512];
    unsigned told = 0;
    assert((file = fopen(err, "r")));
    while (fgets(line, sizeof(line), file)) {
        told += !strcmp(line, "iip: port 0: RX ring 1024, TX ring 1024, 37888 mbufs of 65535 bytes, LRO off\n");
        told += 10 * !strcmp(line, holds);
        if (!WIFEXITED(status) || WEXITSTATUS(status) || !strncmp(line, "iip:", 4)) fputs(line, stderr);
    }
    assert(!fclose(file) && !unlink(err) && !unlink(rx) && !unlink(tx) && !rmdir(dir));
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0 && told == 11);
}

int main(int argc, char **argv)
{
    /* 256 and 22,983 segments of 1448 bytes, 3,745 of 8948; with the setting as
     * many as hold it. */
    mtu_port(argc, argv, NULL, 1500, NULL, "iip: a connection holds 370688 bytes to send and 33279384 received\n");
    mtu_port(argc, argv, "1500", 1500, "33554432", "iip: a connection holds 33554432 bytes to send and 33554504 received\n");
    mtu_port(argc, argv, "9000", 9000, NULL, "iip: a connection holds 2290688 bytes to send and 33510260 received\n");
    mtu_port(argc, argv, "9000", 9000, "33554432", "iip: a connection holds 33554432 bytes to send and 33555000 received\n");
    assert(rte_eal_init(argc, argv) >= 0);
    pktmbuf_pool[0] = rte_pktmbuf_pool_create("iip-resources", 255, 0, 0,
                                            RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert(pktmbuf_pool[0]);
    send_budget();
    send_budget_held();
    /* At every MTU PBs fill the connection's MSS less timestamps. */
    send_segments(1500, 1460, RTE_MBUF_DEFAULT_BUF_SIZE, 1023, 1448, true);
    send_segments(9000, 1460, RTE_MBUF_DEFAULT_BUF_SIZE, 1023, 1448, false);
    send_segments(9000, 8960, 0xffff, 127, 8948, false);
    puts("send segments: full PBs across iovecs, PSH on each call's last PB, short counts at TX_LIMIT, PB and mbuf capacity, EAGAIN only at zero");
    mbuf_reserve();
    sync_rx_budget();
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
    void *opaque = current->engine.opaque;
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
    struct rte_mbuf *m = iip_ops_pkt_alloc(current->engine.opaque);
    assert(m);
    uint8_t *data = (void *)rte_pktmbuf_append(m, 55);
    assert(data);
    memset(data, 0, 55);
    iip_ops_l2_hdr_craft(m, peer_mac, local_mac, htons(0x0800), current->engine.opaque);
    PB_IP4(data)->vl = 0x45;
    PB_IP4(data)->len_be = htons(41);
    PB_IP4(data)->proto = IPPROTO_TCP;
    PB_IP4(data)->dst_be = htonl(0x0a000001);
    PB_TCP(data)->dst_be = htons(8080);
    PB_TCP_HDR_SET_LEN(data, 5);
    PB_TCP_PAYLOAD(data)[0] = 'x';
    admission(m, __IIP_TCP_STATE_ESTABLISHED);
    admission(m, __IIP_TCP_STATE_SYN_RECVD);
    peek_receive(m);
    rx_hold_budget(m);
    clone_failure(m);
    timed_out_close(true);
    timed_out_close(false);
    queued_abort(m, listener, false);
    queued_abort(m, listener, true);
    assert(!mux_close(listener));
    rte_pktmbuf_free(m);
    assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
    free(current);
    current = NULL;
    shutdown_case(true, false);
    shutdown_case(false, false);
    shutdown_case(false, true);
    puts("shutdown: native FIN_WAIT2 reset, graceful close, port ownership, reserve/orphan, allocation retry, callbacks, pools and bounded failure retention passed");
    /* A segment fills the connection's MSS less timestamps, at 1500 (default
     * or given: MSS 1460) and at 9000. */
    mtu_case(NULL, 8960, 1460, 1448);
    mtu_case("1500", 8960, 1460, 1448);
    mtu_case("1500", 1000, 1460, 988);
    mtu_case("1500", 400, 1460, 524); /* iip's floor of 536 less 12. */
    mtu_case("1500", 0, 1460, 524); /* No peer MSS option: the same 536. */
    mtu_case("9000", 8960, 8960, 8948);
    mtu_case("9000", 1460, 8960, 1448);
    mtu_case("9000", 0, 8960, 524); /* No peer MSS option: iip's 536 less 12. */
    mtu_refused("9001");
    mtu_refused("1499");
    mtu_refused("9000x");
    mtu_refused("+9000");
    puts("mtu: -m reaches the port, the advertised MSS and window, and the segment size");
    rte_mempool_free(pktmbuf_pool[0]);
    assert(!rte_eal_cleanup());
    puts("iip peek, intrinsic options, same-owner bind, linger inheritance, native admission and clone-failure close passed (no NIC polling)");
}
