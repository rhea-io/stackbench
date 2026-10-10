/* Compile beside pinned bench-iip main.c, with the patched iip include path.
 * Run with EAL --lcores 0@<allowed-cpu> --no-huge --no-pci --no-shconf
 * --no-telemetry. The only wire substitution is draining native TX at flush;
 * allocation, cloning, construction, RX, TCP and reclamation are real native code.
 */
#ifdef ABORT_INCLUDE_ENGINE
#define iip_ops_tcp_closed test_closed
#define iip_ops_tcp_acked test_acked
#define iip_ops_tcp_payload test_payload
#define iip_ops_l2_flush test_flush
#define iip_ops_util_now_ns test_now
#include <iip/main.c>
#undef iip_ops_tcp_closed
#undef iip_ops_tcp_acked
#undef iip_ops_tcp_payload
#undef iip_ops_l2_flush
#undef iip_ops_util_now_ns
#else
#define ABORT_INCLUDE_ENGINE
#define IIP_MAIN_C "native-abort.c"
#define main(...) original_benchmark_main(__VA_ARGS__)
#include "main.c"
#undef main

static unsigned closed, acked, resets, payloads;
static struct rte_mbuf *retained_rx;
static uint8_t local_mac[6] = {2, 0, 0, 0, 0, 1};
static uint8_t peer_mac[6] = {2, 0, 0, 0, 0, 2};
static int cookie;

static void test_closed(void *handle, uint8_t lm[], uint32_t li, uint16_t lp,
                        uint8_t pm[], uint32_t pi, uint16_t pp, void *app, void *opaque)
{
	struct iip_tcp_conn *c = handle;
	(void)lm; (void)li; (void)lp; (void)pm; (void)pi; (void)pp; (void)opaque;
	assert(c->state == __IIP_TCP_STATE_CLOSED && app == &cookie);
	closed++;
}

static void test_acked(void *s, void *c, void *m, void *app, void *opaque)
{
	(void)s; (void)c; (void)m; (void)app; (void)opaque;
	acked++;
}

static void test_payload(void *s, void *c, void *m, void *app,
                         uint16_t head, uint16_t tail, void *opaque)
{
	assert(app == &cookie && !retained_rx);
	assert(PB_TCP_PAYLOAD_LEN(iip_ops_pkt_get_data(m, opaque)) - head - tail == 3);
	retained_rx = iip_ops_pkt_clone(m, opaque);
	assert(retained_rx);
	payloads++;
	iip_tcp_rxbuf_consumed(s, c, 1, opaque);
}

static void test_flush(void *opaque)
{
	struct io_opaque *io = ((void **)opaque)[0];
	for (unsigned i = 0; i < io->eth.tx.cnt; i++) {
		struct rte_mbuf *m = io->eth.tx.m[i];
		resets += !!PB_TCP_HDR_HAS_RST(iip_ops_pkt_get_data(m, opaque));
		rte_pktmbuf_free(m);
	}
	io->eth.tx.cnt = 0;
}

static void test_now(uint32_t t[3], void *opaque)
{
	(void)opaque;
	t[0] = t[1] = t[2] = 0;
}

static void poll_native(struct workspace *s, void *opaque)
{
	uint32_t next;
	iip_run(s, local_mac, htonl(0x0a000001), NULL, 0, &next, opaque);
}

static void init_case(struct workspace *s, struct iip_tcp_conn *c,
                      struct pb p[32], unsigned state, void *opaque)
{
	memset(s, 0, sizeof(*s));
	memset(p, 0, sizeof(*p) * 32);
	closed = acked = resets = payloads = 0;
	assert(!retained_rx);
	for (unsigned i = 0; i < 32; i++) iip_add_pb(s, &p[i]);
	s->tcp.iss = 1000;
	__iip_tcp_conn_init(s, c, local_mac, htonl(0x0a000001), htons(8080),
	                    peer_mac, htonl(0x0a000002), htons(12345), state, opaque);
	c->opaque = &cookie;
	c->seq_next_expected = 100;
	c->ack_seq_be = htonl(100);
	c->acked_seq = 1000;
	c->peer_win = 65535;
	c->mss = 1460;
}

static struct rte_mbuf *data(unsigned len, void *opaque)
{
	struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
	assert(m);
	char *bytes = rte_pktmbuf_append(m, len);
	assert(bytes);
	memset(bytes, 'x', len);
	return m;
}

static void receive_payload(struct workspace *s, void *opaque)
{
	struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
	assert(m);
	uint8_t *buf = (void *)rte_pktmbuf_append(m, 57);
	assert(buf);
	memset(buf, 0, 57);
	iip_ops_l2_hdr_craft(m, peer_mac, local_mac, htons(0x0800), opaque);
	struct rte_ipv4_hdr *ip = (void *)(buf + 14);
	struct rte_tcp_hdr *tcp = (void *)(buf + 34);
	ip->version_ihl = 0x45;
	ip->total_length = htons(43);
	ip->time_to_live = 64;
	ip->next_proto_id = 6;
	ip->src_addr = htonl(0x0a000002);
	ip->dst_addr = htonl(0x0a000001);
	tcp->src_port = htons(12345);
	tcp->dst_port = htons(8080);
	tcp->sent_seq = htonl(100);
	tcp->recv_ack = htonl(1000);
	tcp->data_off = 0x50;
	tcp->tcp_flags = RTE_TCP_ACK_FLAG;
	tcp->rx_win = htons(65535);
	memcpy(buf + 54, "abc", 3);
	ip->hdr_checksum = rte_ipv4_cksum(ip);
	tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
	void *packets[] = {m};
	uint32_t next;
	iip_run(s, local_mac, ip->dst_addr, packets, 1, &next, opaque);
	assert(payloads == 1 && retained_rx);
}

static void check_reset(uint32_t seq, uint32_t ack, void *opaque)
{
	struct io_opaque *io = ((void **)opaque)[0];
	assert(io->eth.tx.cnt == 1); /* native L2 handoff before any next poll */
	struct rte_mbuf *m = io->eth.tx.m[0];
	uint8_t *buf = iip_ops_pkt_get_data(m, opaque);
	struct rte_ipv4_hdr *ip = (void *)(buf + 14);
	struct rte_tcp_hdr *tcp = (void *)(buf + 34);
	assert(tcp->tcp_flags == (RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG));
	assert(ntohl(tcp->sent_seq) == seq && ntohl(tcp->recv_ack) == ack);
	assert(!PB_TCP_PAYLOAD_LEN(buf));
	assert(ip->src_addr == htonl(0x0a000001) && ip->dst_addr == htonl(0x0a000002));
	assert(tcp->src_port == htons(8080) && tcp->dst_port == htons(12345));
	assert(!memcmp(buf, peer_mac, 6) && !memcmp(buf + 6, local_mac, 6));
	if (nic_conf[0].txmode.offloads & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) {
		assert(m->ol_flags == (RTE_MBUF_F_INDIRECT | RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_TCP_CKSUM));
		assert(m->l2_len == 14 && m->l3_len == 20 && !ip->hdr_checksum);
	} else {
		assert(!rte_ipv4_cksum(ip));
		assert(!rte_ipv4_udptcp_cksum_verify(ip, tcp));
	}
	assert(m->nb_segs == 1 && m->pkt_len == 14U + ntohs(ip->total_length));
}

static void finish_case(struct workspace *s, struct iip_tcp_conn *c, void *opaque)
{
	assert(!closed); /* abort must not reenter application callbacks */
	assert(c->state == __IIP_TCP_STATE_CLOSED && c->opaque == &cookie);
	assert(!s->tcp.conns[0] && s->tcp.closed_conns[0] == c && s->tcp.closed_conns[1] == c);
	for (unsigned i = 0; i < IIP_CONF_TCP_CONN_HT_SIZE; i++) assert(!s->tcp.conns_ht[i][0]);
	assert(iip_tcp_abort(s, c, opaque) == IIP_TCP_ABORT_ALREADY_CLOSED);
	poll_native(s, opaque);
	assert(closed == 1 && !acked);
	assert(!s->tcp.closed_conns[0] && s->pool.conn[0] == c && !c->state);
	assert(s->pool.p_cnt == 32);
	assert(iip_tcp_abort(s, c, opaque) == IIP_TCP_ABORT_INVALID);
	poll_native(s, opaque);
	assert(closed == 1);
}

static void failures(void *opaque)
{
	struct workspace s;
	struct iip_tcp_conn c;
	struct pb p[32];
	struct rte_mbuf *held[256];
	unsigned n = 0;
	init_case(&s, &c, p, __IIP_TCP_STATE_ESTABLISHED, opaque);
	struct pb *reserved[32];
	for (unsigned i = 0; i < 32; i++) {
		reserved[i] = __iip_alloc_pb(&s, iip_ops_pkt_alloc(opaque), opaque);
	}
	struct workspace before = s;
	struct iip_tcp_conn cbefore = c;
	assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_NO_MEMORY);
	assert(!memcmp(&s, &before, sizeof(s)) && !memcmp(&c, &cbefore, sizeof(c)));
	for (unsigned i = 32; i; i--) __iip_free_pb(&s, reserved[i - 1], opaque);
	while ((held[n] = iip_ops_pkt_alloc(opaque))) n++;
	assert(n == 255);
	before = s;
	assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_NO_MEMORY);
	assert(!memcmp(&s, &before, sizeof(s)) && !memcmp(&c, &cbefore, sizeof(c)));
	rte_pktmbuf_free(held[--n]); /* header allocation succeeds; real clone allocation fails */
	struct pb pbefore[32];
	memcpy(pbefore, p, sizeof(p));
	assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_NO_MEMORY);
	assert(!memcmp(&s, &before, sizeof(s)) && !memcmp(&c, &cbefore, sizeof(c)));
	assert(!memcmp(pbefore, p, sizeof(p)) && rte_mempool_avail_count(pktmbuf_pool[0]) == 1);
	while (n) rte_pktmbuf_free(held[--n]);
	assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_RESET_QUEUED);
	check_reset(1000, 100, opaque);
	finish_case(&s, &c, opaque);
	assert(resets == 1);
}

static void queued_and_retained(int sg, void *opaque)
{
	struct workspace s;
	struct iip_tcp_conn c;
	struct pb p[32];
	nic_conf[0].txmode.offloads = sg ? RTE_ETH_TX_OFFLOAD_MULTI_SEGS : 0;
	init_case(&s, &c, p, __IIP_TCP_STATE_ESTABLISHED, opaque);
	struct rte_mbuf *m = data(4, opaque);
	struct rte_mbuf *retained_tx = iip_ops_pkt_clone(m, opaque);
	assert(retained_tx);
	iip_tcp_send(&s, &c, m, 0, opaque);
	poll_native(&s, opaque);
	assert(c.head[2][0] && !c.head[1][0]); /* sent but not acknowledged */
	receive_payload(&s, opaque);
	/* Skip pure ACKs while locating the first unsent sequence-consuming PB. */
	__iip_tcp_push(&s, &c, NULL, 0, 1, 0, 0, 0, NULL, opaque);
	iip_tcp_send(&s, &c, data(7, opaque), 0, opaque);
	iip_tcp_close(&s, &c, opaque);
	assert(ntohl(c.seq_be) == 1012 && c.head[1][0] && c.head[2][0]);
	assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_RESET_QUEUED);
	check_reset(1004, 103, opaque); /* not queued tail (1012), nor SND.UNA (1000) */
	finish_case(&s, &c, opaque);
	assert(resets == 1 && !memcmp(PB_TCP_PAYLOAD(iip_ops_pkt_get_data(retained_rx, opaque)), "abc", 3));
	assert(!memcmp(iip_ops_pkt_get_data(retained_tx, opaque), "xxxx", 4));
	rte_pktmbuf_free(retained_rx);
	retained_rx = NULL;
	rte_pktmbuf_free(retained_tx);
}

static void fragmented_and_wrap(int sg, void *opaque)
{
	struct workspace s;
	struct iip_tcp_conn c;
	struct pb p[32];
	nic_conf[0].txmode.offloads = sg ? RTE_ETH_TX_OFFLOAD_MULTI_SEGS : 0;
	init_case(&s, &c, p, __IIP_TCP_STATE_ESTABLISHED, opaque);
	c.seq_be = htonl(UINT32_MAX - 3);
	c.acked_seq = UINT32_MAX - 3;
	c.mss = 536;
	struct rte_mbuf *m = data(1200, opaque);
	struct rte_mbuf *retained = iip_ops_pkt_clone(m, opaque);
	assert(retained);
	iip_tcp_send(&s, &c, m, 0, opaque);
	assert(ntohl(c.seq_be) == 1196);
	assert(c.head[1][0] != c.head[1][1]);
	assert(c.head[1][1]->flags & __IIP_PB_FLAGS_NEED_ACK_CB_PKT_FREE);
	/* Exhaust the real mbuf pool with outstanding owned/retained TX data. */
	struct rte_mbuf *held[256];
	unsigned n = 0;
	while ((held[n] = iip_ops_pkt_alloc(opaque))) n++;
	rte_pktmbuf_free(held[--n]);
	struct workspace before = s;
	struct iip_tcp_conn cbefore = c;
	assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_NO_MEMORY);
	assert(!memcmp(&s, &before, sizeof(s)) && !memcmp(&c, &cbefore, sizeof(c)));
	while (n) rte_pktmbuf_free(held[--n]);
	assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_RESET_QUEUED);
	check_reset(UINT32_MAX - 3, 100, opaque);
	finish_case(&s, &c, opaque);
	assert(resets == 1 && rte_pktmbuf_data_len(retained) == 1200);
	assert(!memcmp(iip_ops_pkt_get_data(retained, opaque), "xxxx", 4));
	rte_pktmbuf_free(retained);
}

static void sent_synack(void *opaque)
{
	struct workspace s;
	struct iip_tcp_conn c;
	struct pb p[32];
	nic_conf[0].txmode.offloads = 0;
	init_case(&s, &c, p, __IIP_TCP_STATE_SYN_RECVD, opaque);
	__iip_tcp_push(&s, &c, NULL, 1, 1, 0, 0, 0, NULL, opaque);
	poll_native(&s, opaque);
	assert(c.head[2][0] && !c.head[1][0] && c.state == __IIP_TCP_STATE_SYN_RECVD);
	assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_RESET_QUEUED);
	check_reset(1001, 100, opaque); /* ACK acknowledges the peer SYN, not zero. */
	finish_case(&s, &c, opaque);
}

int main(int argc, char **argv)
{
	assert(rte_eal_init(argc, argv) >= 0);
	pktmbuf_pool[0] = rte_pktmbuf_pool_create("abort-test", 255, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	assert(pktmbuf_pool[0]);
	struct io_opaque io = {0};
	void *opaque[] = {&io, NULL, NULL};
	assert(iip_tcp_abort(NULL, NULL, opaque) == IIP_TCP_ABORT_INVALID);
	failures(opaque);
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
	for (unsigned state = __IIP_TCP_STATE_SYN_SENT; state <= __IIP_TCP_STATE_LAST_ACK; state++) {
		struct workspace s;
		struct iip_tcp_conn c;
		struct pb p[32];
		init_case(&s, &c, p, state, opaque);
		int local_only = state == __IIP_TCP_STATE_SYN_SENT || state == __IIP_TCP_STATE_TIME_WAIT;
		if (state == __IIP_TCP_STATE_SYN_SENT || state == __IIP_TCP_STATE_SYN_RECVD) {
			__iip_tcp_push(&s, &c, NULL, 1, state == __IIP_TCP_STATE_SYN_RECVD, 0, 0, 0, NULL, opaque);
			assert(ntohl(c.seq_be) == 1001);
		}
		assert(iip_tcp_abort(&s, &c, opaque) == (local_only ? IIP_TCP_ABORT_LOCAL_ONLY : IIP_TCP_ABORT_RESET_QUEUED));
		if (!local_only) check_reset(1000, 100, opaque);
		else assert(!io.eth.tx.cnt);
		finish_case(&s, &c, opaque);
		assert(resets == !local_only && rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
	}
	{
		struct workspace s;
		struct iip_tcp_conn c;
		struct pb p[32];
		nic_conf[0].txmode.offloads = RTE_ETH_TX_OFFLOAD_MULTI_SEGS | RTE_ETH_TX_OFFLOAD_TCP_TSO
			| RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
		init_case(&s, &c, p, __IIP_TCP_STATE_ESTABLISHED, opaque);
		assert(iip_tcp_abort(&s, &c, opaque) == IIP_TCP_ABORT_RESET_QUEUED);
		check_reset(1000, 100, opaque);
		finish_case(&s, &c, opaque);
		assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
	}
	queued_and_retained(0, opaque);
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
	queued_and_retained(1, opaque);
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
	fragmented_and_wrap(0, opaque);
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
	fragmented_and_wrap(1, opaque);
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
	sent_synack(opaque);
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == 255);
	rte_mempool_free(pktmbuf_pool[0]);
	assert(!rte_eal_cleanup());
	puts("native abort: states, reset checksums/sequence, exhaustion, deferred cleanup and retained mbufs passed");
	return 0;
}
#endif
