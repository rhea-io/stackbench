/* Pinned iip_run + actual DPDK mbufs. Only callbacks, wire drain and clock
 * are substituted; queues are populated/reclaimed by the native engine. */
#ifdef LOSS_INCLUDE_ENGINE
#define iip_ops_tcp_accept test_accept
#define iip_ops_tcp_accepted test_accepted
#define iip_ops_tcp_acked test_acked
#define iip_ops_tcp_closed test_closed
#define iip_ops_l2_flush test_flush
#define iip_ops_util_now_ns test_now
#include <iip/main.c>
#undef iip_ops_tcp_accept
#undef iip_ops_tcp_accepted
#undef iip_ops_tcp_acked
#undef iip_ops_tcp_closed
#undef iip_ops_l2_flush
#undef iip_ops_util_now_ns
#else
#define LOSS_INCLUDE_ENGINE
#define IIP_CONF_TCP_WIN_INIT 16
#define IIP_MAIN_C "native-loss.c"
#define main(...) original_benchmark_main(__VA_ARGS__)
#include "main.c"
#undef main

/* Unlike assert, mandatory test checks and their side effects survive NDEBUG.
 * Native includes retain the package's -UNDEBUG contract. */
#define REQUIRE(c) do { if (!(c)) { \
	fprintf(stderr, "%s:%u: REQUIRE(%s) failed\n", __FILE__, __LINE__, #c); \
	abort(); \
} } while (0)

static uint8_t local_mac[6] = {2, 0, 0, 0, 0, 1};
static uint8_t peer_mac[6] = {2, 0, 0, 0, 0, 2};
static unsigned accepted, acked, closed, tx_data, tx_syn, tx_fin;
static int cookie;
#ifdef NATIVE_SACK_TEST
static uint32_t tx_seq[64];
#endif

static uint8_t test_accept(void *s, void *m, void *opaque)
{
	(void)s; (void)m; (void)opaque;
	return 1;
}

static void *test_accepted(void *s, void *handle, void *m, void *opaque)
{
	(void)s; (void)m; (void)opaque;
	REQUIRE(((struct iip_tcp_conn *)handle)->state == __IIP_TCP_STATE_ESTABLISHED);
	REQUIRE(!accepted++);
	return &cookie;
}

static void test_acked(void *s, void *c, void *m, void *app, void *opaque)
{
	(void)s; (void)c;
	REQUIRE(app == &cookie && iip_ops_pkt_get_len(m, opaque) == 32);
	uint8_t *data = iip_ops_pkt_get_data(m, opaque);
	for (unsigned i = 0; i < 32; i++) REQUIRE(data[i] == 0xa5);
	acked++;
}

static void test_closed(void *handle, uint8_t lm[], uint32_t li, uint16_t lp,
                        uint8_t pm[], uint32_t pi, uint16_t pp, void *app, void *opaque)
{
	(void)lm; (void)li; (void)lp; (void)pm; (void)pi; (void)pp; (void)opaque;
	REQUIRE(((struct iip_tcp_conn *)handle)->state == __IIP_TCP_STATE_CLOSED);
	REQUIRE(app == &cookie && !closed++);
}

static void test_flush(void *opaque)
{
	struct io_opaque *io = ((void **)opaque)[0];
	for (unsigned i = 0; i < io->eth.tx.cnt; i++) {
		struct rte_mbuf *m = io->eth.tx.m[i];
		void *buf = iip_ops_pkt_get_data(m, opaque);
		tx_syn += PB_TCP_HDR_HAS_SYN(buf);
		tx_fin += PB_TCP_HDR_HAS_FIN(buf);
		if (PB_TCP_PAYLOAD_LEN(buf)) {
			REQUIRE(PB_TCP_PAYLOAD_LEN(buf) == 32);
			for (unsigned j = 0; j < 32; j++) REQUIRE(PB_TCP_PAYLOAD(buf)[j] == 0xa5);
			#ifdef NATIVE_SACK_TEST
			REQUIRE(tx_data < sizeof(tx_seq) / sizeof(tx_seq[0]));
			tx_seq[tx_data] = ntohl(PB_TCP(buf)->seq_be);
			#endif
			tx_data++;
		}
		rte_pktmbuf_free(m);
	}
	io->eth.tx.cnt = 0;
}

static void test_now(uint32_t t[3], void *opaque)
{
	(void)opaque;
	t[0] = t[1] = t[2] = 0; /* no retransmission timers */
}

struct fixture {
	struct workspace s;
	struct pb p[64];
	struct iip_tcp_conn c;
	unsigned available;
};

static void run(struct fixture *f, void **rx, unsigned n, void *opaque)
{
	uint32_t next;
	REQUIRE(iip_run(&f->s, local_mac, htonl(0x0a000001), rx, n, &next, opaque) == n);
	REQUIRE(!f->c.tcp_sack_rx[0] && !f->c.tcp_sack_rx[1]);
}

static void *packet(uint8_t flags, uint32_t ack, uint16_t win,
                    int sack, uint32_t left, uint32_t right, void *opaque)
{
	struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
	REQUIRE(m);
	unsigned optlen = flags & RTE_TCP_SYN_FLAG ? 8 : (sack ? 12 : 0);
	unsigned len = 54 + optlen;
	uint8_t *buf = (void *)rte_pktmbuf_append(m, len);
	REQUIRE(buf);
	memset(buf, 0, len);
	iip_ops_l2_hdr_craft(m, peer_mac, local_mac, htons(0x0800), opaque);
	struct rte_ipv4_hdr *ip = (void *)(buf + 14);
	struct rte_tcp_hdr *tcp = (void *)(buf + 34);
	ip->version_ihl = 0x45;
	ip->total_length = htons(len - 14);
	ip->time_to_live = 64;
	ip->next_proto_id = 6;
	ip->src_addr = htonl(0x0a000002);
	ip->dst_addr = htonl(0x0a000001);
	tcp->src_port = htons(12345);
	tcp->dst_port = htons(8080);
	tcp->sent_seq = htonl(flags & RTE_TCP_SYN_FLAG ? 100 : 101);
	tcp->recv_ack = htonl(ack);
	tcp->data_off = (5 + optlen / 4) << 4;
	tcp->tcp_flags = flags;
	tcp->rx_win = htons(win);
	if (flags & RTE_TCP_SYN_FLAG) {
		const uint8_t opts[] = {2, 4, 5, 180, 4, 2, 0, 0}; /* MSS 1460, SACK */
		memcpy(buf + 54, opts, sizeof(opts));
		if (!sack) buf[58] = 0; /* no SACK negotiation */
	} else if (sack) {
		buf[54] = 5; buf[55] = 10;
		left = htonl(left); right = htonl(right);
		memcpy(buf + 56, &left, 4);
		memcpy(buf + 60, &right, 4);
	}
	ip->hdr_checksum = rte_ipv4_cksum(ip);
	tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
	return m;
}

static void receive(struct fixture *f, uint32_t ack, uint16_t win,
                     int sack, uint32_t left, uint32_t right, void *opaque)
{
	void *rx[] = {packet(RTE_TCP_ACK_FLAG, ack, win, sack, left, right, opaque)};
	run(f, rx, 1, opaque);
}

static void start(struct fixture *f, uint32_t iss, uint16_t win,
                  int sack, int finish_handshake, void *opaque)
{
	memset(f, 0, sizeof(*f));
	f->available = rte_mempool_avail_count(pktmbuf_pool[0]);
	accepted = acked = closed = tx_data = tx_syn = tx_fin = 0;
	for (unsigned i = 0; i < 64; i++) iip_add_pb(&f->s, &f->p[i]);
	iip_add_tcp_conn(&f->s, &f->c);
	f->s.tcp.iss = iss; /* native initial sequence seed, including wrap cases */
	void *rx[] = {packet(RTE_TCP_SYN_FLAG, 0, win, sack, 0, 0, opaque)};
	run(f, rx, 1, opaque);
	REQUIRE(accepted == 1 && tx_syn == 1 && f->c.opaque == &cookie);
	REQUIRE(f->c.state == __IIP_TCP_STATE_ESTABLISHED && f->c.sack_ok == sack);
	REQUIRE(ntohl(f->c.seq_be) == iss + 1 && f->c.head[2][0]);
	if (finish_handshake) {
		receive(f, iss + 1, win, 0, 0, 0, opaque);
		REQUIRE(!f->c.head[2][0] && !f->c.head[2][1]);
		REQUIRE(f->c.acked_seq == iss + 1 && f->c.peer_win == win);
		REQUIRE(f->s.pool.p_cnt == 64 && f->c.cc.win == 16);
	}
}

static struct pb *send_data(struct fixture *f, void *opaque)
{
	struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
	REQUIRE(m);
	void *data = rte_pktmbuf_append(m, 32);
	REQUIRE(data);
	memset(data, 0xa5, 32);
	uint32_t seq = ntohl(f->c.seq_be);
	REQUIRE(!iip_tcp_send(&f->s, &f->c, m, 0, opaque));
	REQUIRE(ntohl(f->c.seq_be) == seq + 32);
	struct pb *p = f->c.head[1][1];
	REQUIRE(p && p->ack_cb_pkt == m && p->orig_pkt == m);
	REQUIRE(rte_mbuf_refcnt_read(m) == 1);
	return p;
}

static void no_loss(struct fixture *f, unsigned cwnd)
{
	REQUIRE(!f->c.dup_ack_received && !f->s.monitor.tcp.rx_pkt_dupack);
	REQUIRE(!(f->c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED));
	REQUIRE(f->c.cc.win == cwnd && f->c.cc.ssthresh == IIP_CONF_TCP_SSTHRESH_INIT);
}

static void finish(struct fixture *f, unsigned expected_acks, void *opaque)
{
	REQUIRE(acked == expected_acks);
	REQUIRE(iip_tcp_abort(&f->s, &f->c, opaque) == IIP_TCP_ABORT_RESET_QUEUED);
	run(f, NULL, 0, opaque);
	REQUIRE(closed == 1 && acked == expected_acks);
	REQUIRE(!f->s.tcp.conns[0] && !f->s.tcp.closed_conns[0]);
	REQUIRE(f->s.pool.conn[0] == &f->c && f->s.pool.p_cnt == 64);
	REQUIRE(rte_mempool_avail_count(pktmbuf_pool[0]) == f->available);
}

static void reopen(struct fixture *f, struct pb *queued, unsigned cwnd, void *opaque)
{
	REQUIRE(f->c.head[1][0] == queued && f->c.head[1][1] == queued);
	REQUIRE(!f->c.head[2][0] && !f->c.head[2][1]);
	REQUIRE(rte_mbuf_refcnt_read(queued->ack_cb_pkt) == 1);
	REQUIRE(f->s.pool.p_cnt == 63);
	unsigned before = tx_data, callbacks = acked;
	receive(f, f->c.acked_seq, 65535, 0, 0, 0, opaque);
	no_loss(f, cwnd);
	REQUIRE(tx_data == before + 1 && !f->c.head[1][0]);
	REQUIRE(f->c.head[2][0] == queued && f->c.head[2][1] == queued);
	receive(f, ntohl(f->c.seq_be), 65535, 0, 0, 0, opaque);
	REQUIRE(acked == callbacks + 1 && !f->c.head[2][0]);
	REQUIRE(f->s.pool.p_cnt == 64);
	REQUIRE(rte_mempool_avail_count(pktmbuf_pool[0]) == f->available);
}

static void empty_case(uint32_t iss, int sack, int queued, void *opaque)
{
	struct fixture f;
	start(&f, iss, 0, sack, 1, opaque);
	struct pb *p = queued ? send_data(&f, opaque) : NULL;
	run(&f, NULL, 0, opaque);
	REQUIRE(!tx_data && !f.c.head[2][0] && f.c.head[1][0] == p);
	for (unsigned i = 0; i < 4; i++) {
		/* A repeated ACK, or a stale/DSACK block below the cumulative ACK. */
		receive(&f, f.c.acked_seq, 0, sack, f.c.acked_seq - 16, f.c.acked_seq, opaque);
		no_loss(&f, 16);
		REQUIRE(!acked && !tx_data && f.c.head[1][0] == p);
	}
	if (queued) reopen(&f, p, 16, opaque);
	finish(&f, queued, opaque);
}

static void batch_case(uint32_t iss, int sack, void *opaque)
{
	struct fixture f;
	start(&f, iss, 32, sack, 1, opaque);
	struct pb *sent = send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	REQUIRE(tx_data == 1 && f.c.head[2][0] == sent);
	uint32_t end = ntohl(f.c.seq_be);
	struct pb *queued = send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	REQUIRE(tx_data == 1 && f.c.head[1][0] == queued && f.c.head[2][1] == sent);
	/* All four packets are processed before head[2] ACK reclamation.
	 * First ACK closes the window; later ACKs must not count the stale tail. */
	void *rx[4];
	for (unsigned i = 0; i < 4; i++)
		rx[i] = packet(RTE_TCP_ACK_FLAG, end, 0, sack && i != 0, end - 16, end, opaque);
	run(&f, rx, 4, opaque);
	no_loss(&f, 32); /* normal ACK growth, no spurious halving */
	REQUIRE(acked == 1 && tx_data == 1 && f.c.acked_seq == end);
	reopen(&f, queued, 32, opaque);
	finish(&f, 2, opaque);
}

static void recovery_case(uint32_t iss, int sack, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, sack, 1, opaque);
	struct pb *first = send_data(&f, opaque);
	struct pb *last = send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	REQUIRE(tx_data == 2 && f.c.head[2][0] == first && f.c.head[2][1] == last);
	uint32_t ack = f.c.acked_seq, end = ntohl(f.c.seq_be);
	uint16_t win = sack ? 65534 : 65535;
	if (sack) {
		/* Window update bypasses duplicate-ACK classification: SACK itself
		 * must enter recovery, selectively ACKing only the second packet. */
		receive(&f, ack, win, 1, end - 32, end, opaque);
		REQUIRE(!f.s.monitor.tcp.rx_pkt_dupack && !f.c.dup_ack_received);
		REQUIRE(last->flags & __IIP_PB_FLAGS_SACKED);
		REQUIRE(f.c.cc.win == 9 && f.c.cc.ssthresh == 8);
		REQUIRE(f.c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED);
	}
	for (unsigned i = 1; i <= 3; i++) {
		receive(&f, ack, win, sack, end - 32, end, opaque);
		REQUIRE(f.s.monitor.tcp.rx_pkt_dupack == i);
		REQUIRE(f.c.dup_ack_received == (i == 3 ? 0 : i));
		REQUIRE(f.c.cc.ssthresh == 8 && f.c.cc.win == (sack ? 9 : 8));
		REQUIRE(f.c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED);
		REQUIRE(f.c.sent_seq_when_loss_detected == end);
		REQUIRE(tx_data == (i == 3 ? 3 : 2));
	}
	receive(&f, end, win, 0, 0, 0, opaque);
	REQUIRE(!(f.c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED));
	REQUIRE(!f.c.head[2][0] && !f.c.head[3][0] && acked == 2);
	finish(&f, 2, opaque);
}

static void control_case(uint32_t iss, int syn, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, !syn, opaque);
	if (!syn) {
		REQUIRE(!iip_tcp_close(&f.s, &f.c, opaque));
		run(&f, NULL, 0, opaque);
		REQUIRE(tx_fin == 1 && f.c.state == __IIP_TCP_STATE_FIN_WAIT1);
	}
	uint32_t end = ntohl(f.c.seq_be);
	REQUIRE(f.c.head[2][0] && !PB_TCP_PAYLOAD_LEN(f.c.head[2][0]->buf));
	REQUIRE(end - f.c.acked_seq == 1); /* SYN/FIN consumes one, even across wrap */
	for (unsigned i = 0; i < 3; i++)
		receive(&f, end - 1, 65535, 0, 0, 0, opaque);
	REQUIRE(f.c.cc.win == 8 && f.c.cc.ssthresh == 8);
	REQUIRE(f.s.monitor.tcp.rx_pkt_dupack == 3 && !f.c.dup_ack_received);
	REQUIRE(f.c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED);
	REQUIRE(f.c.sent_seq_when_loss_detected == end);
	REQUIRE((syn ? tx_syn : tx_fin) == 2);
	receive(&f, end, 65535, 0, 0, 0, opaque);
	REQUIRE(!f.c.head[2][0] && !(f.c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED));
	finish(&f, 0, opaque);
}


#ifndef NATIVE_SACK_TEST
int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	REQUIRE(rte_eal_init(argc, argv) >= 0);
	REQUIRE(!rte_eth_dev_count_avail());
	pktmbuf_pool[0] = rte_pktmbuf_pool_create("loss-test", 255, 0, 0,
	                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	REQUIRE(pktmbuf_pool[0]);
	struct io_opaque io = {0};
	void *opaque[] = {&io, NULL, NULL};
	const char *filter = getenv("LOSS_CASE");
	unsigned cases = 0;
#define CASE(name, call) do { if (!filter || !strcmp(filter, name)) { \
	printf("case %s\n", name); call; cases++; puts("PASS " name); \
} } while (0)
	CASE("empty-dupack", empty_case(1000, 0, 1, opaque));
	CASE("empty-sack", empty_case(1000, 1, 0, opaque));
	CASE("queued-sack", empty_case(1000, 1, 1, opaque));
	CASE("batch-dupack", batch_case(1000, 0, opaque));
	CASE("batch-sack", batch_case(1000, 1, opaque));
	CASE("outstanding-dupack", recovery_case(1000, 0, opaque));
	CASE("outstanding-sack", recovery_case(1000, 1, opaque));
	CASE("wrap-empty-dupack", empty_case(UINT32_MAX - 15, 0, 1, opaque));
	CASE("wrap-queued-sack", empty_case(UINT32_MAX - 15, 1, 1, opaque));
	CASE("wrap-batch-dupack", batch_case(UINT32_MAX - 15, 0, opaque));
	CASE("wrap-batch-sack", batch_case(UINT32_MAX - 15, 1, opaque));
	CASE("wrap-outstanding-dupack", recovery_case(UINT32_MAX - 15, 0, opaque));
	CASE("wrap-outstanding-sack", recovery_case(UINT32_MAX - 15, 1, opaque));
	CASE("syn", control_case(0, 1, opaque));
	CASE("fin", control_case(1000, 0, opaque));
	CASE("wrap-fin", control_case(UINT32_MAX - 1, 0, opaque));
#undef CASE
	REQUIRE(cases);
	rte_mempool_free(pktmbuf_pool[0]);
	REQUIRE(!rte_eal_cleanup());
	printf("native loss eligibility: %u cases passed\n", cases);
	return 0;
}
#endif
#endif
