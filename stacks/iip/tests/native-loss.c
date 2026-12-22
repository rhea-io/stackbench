/* Pinned iip_run + actual DPDK mbufs. Only callbacks, wire drain and clock
 * are substituted; queues are populated/reclaimed by the native engine. */
#ifdef LOSS_INCLUDE_ENGINE
#define iip_ops_tcp_accept test_accept
#define iip_ops_tcp_accepted test_accepted
#define iip_ops_tcp_acked test_acked
#define iip_ops_tcp_payload test_payload
#define iip_ops_tcp_closed test_closed
#define iip_ops_l2_flush test_flush
#define iip_ops_util_now_ns test_now
#include <iip/main.c>
#undef iip_ops_tcp_accept
#undef iip_ops_tcp_accepted
#undef iip_ops_tcp_acked
#undef iip_ops_tcp_payload
#undef iip_ops_tcp_closed
#undef iip_ops_l2_flush
#undef iip_ops_util_now_ns
#else
#define LOSS_INCLUDE_ENGINE
#define IIP_CONF_TCP_WIN_INIT 16
/* Free PBs a newly arriving out-of-order segment may not take. */
static unsigned ooo_pb_reserve;
#define IIP_CONF_TCP_OOO_PB_RESERVE ooo_pb_reserve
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
static unsigned packet_size = 32, received_bytes;
static uint8_t received[32];
/* Payload the application holds instead of consuming, and the receive window
 * field of the last segment sent. */
static unsigned hold_payload, held;
static uint16_t tx_window;
/* Resets sent, and the last one's sequence, acknowledgment and flags. */
static unsigned tx_rst;
static uint32_t rst_seq, rst_ack;
static uint8_t rst_flags;
static unsigned refuse_syn; /* nobody listens */
static unsigned closed_flags; /* flags of the connection at its closed callback */
static uint32_t clock_ms; /* stands still unless a case moves it: no timers */
#ifdef NATIVE_SACK_TEST
static uint32_t tx_seq[64];
#endif

static uint8_t test_accept(void *s, void *m, void *opaque)
{
	(void)s; (void)m; (void)opaque;
	return !refuse_syn;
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
	REQUIRE(app == &cookie && iip_ops_pkt_get_len(m, opaque) == packet_size);
	uint8_t *data = iip_ops_pkt_get_data(m, opaque);
	for (unsigned i = 0; i < packet_size; i++) REQUIRE(data[i] == 0xa5);
	acked++;
}

static void test_payload(void *s, void *c, void *m, void *app,
                         uint16_t head, uint16_t tail, void *opaque)
{
	uint8_t *data = iip_ops_pkt_get_data(m, opaque);
	unsigned length = PB_TCP_PAYLOAD_LEN(data) - head - tail;
	if (hold_payload) {
		REQUIRE(app == &cookie && length == 3);
		held++;
		return;
	}
	REQUIRE(app == &cookie && received_bytes + length <= sizeof(received));
	memcpy(received + received_bytes, PB_TCP_PAYLOAD(data) + head, length);
	received_bytes += length;
	iip_tcp_rxbuf_consumed(s, c, 1, opaque);
}

static void test_closed(void *handle, uint8_t lm[], uint32_t li, uint16_t lp,
                        uint8_t pm[], uint32_t pi, uint16_t pp, void *app, void *opaque)
{
	(void)lm; (void)li; (void)lp; (void)pm; (void)pi; (void)pp; (void)opaque;
	REQUIRE(((struct iip_tcp_conn *)handle)->state == __IIP_TCP_STATE_CLOSED);
	REQUIRE(app == &cookie && !closed++);
	closed_flags = ((struct iip_tcp_conn *)handle)->flags;
}

static void test_flush(void *opaque)
{
	struct io_opaque *io = ((void **)opaque)[0];
	for (unsigned i = 0; i < io->eth.tx.cnt; i++) {
		struct rte_mbuf *m = io->eth.tx.m[i];
		void *buf = iip_ops_pkt_get_data(m, opaque);
		tx_syn += PB_TCP_HDR_HAS_SYN(buf);
		tx_fin += PB_TCP_HDR_HAS_FIN(buf);
		tx_window = ntohs(PB_TCP(buf)->win_be);
		if (PB_TCP_HDR_HAS_RST(buf)) {
			tx_rst++;
			rst_seq = ntohl(PB_TCP(buf)->seq_be);
			rst_ack = ntohl(PB_TCP(buf)->ack_seq_be);
			rst_flags = ntohs(PB_TCP(buf)->flags) & 0x3f;
		}
		if (PB_TCP_PAYLOAD_LEN(buf)) {
			REQUIRE(PB_TCP_PAYLOAD_LEN(buf) == packet_size);
			for (unsigned j = 0; j < packet_size; j++) REQUIRE(PB_TCP_PAYLOAD(buf)[j] == 0xa5);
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
	t[0] = 0;
	t[1] = clock_ms / 1000;
	t[2] = clock_ms % 1000 * 1000000;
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
	accepted = acked = closed = tx_data = tx_syn = tx_fin = received_bytes = 0;
	hold_payload = held = 0;
	clock_ms = closed_flags = tx_rst = rst_seq = rst_ack = rst_flags = refuse_syn = 0;
	packet_size = 32;
	ooo_pb_reserve = 0;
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

static struct pb *send_sized_data(struct fixture *f, unsigned size, void *opaque)
{
	packet_size = size;
	struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
	REQUIRE(m);
	void *data = rte_pktmbuf_append(m, size);
	REQUIRE(data);
	memset(data, 0xa5, size);
	uint32_t seq = ntohl(f->c.seq_be);
	REQUIRE(!iip_tcp_send(&f->s, &f->c, m, 0, opaque));
	REQUIRE(ntohl(f->c.seq_be) == seq + size);
	struct pb *p = f->c.head[1][1];
	REQUIRE(p && p->ack_cb_pkt == m && p->orig_pkt == m);
	REQUIRE(rte_mbuf_refcnt_read(m) == 1);
	return p;
}

static struct pb *send_data(struct fixture *f, void *opaque)
{
	return send_sized_data(f, 32, opaque);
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
	REQUIRE(!(closed_flags & __IIP_TCP_CONN_FLAGS_TIMED_OUT));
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

static void batched_recovery_case(uint32_t iss, int sack, unsigned count, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, sack, 1, opaque);
	send_data(&f, opaque);
	send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	REQUIRE(tx_data == 2 && f.c.head[2][0] && f.c.head[2][1]);
	uint32_t ack = f.c.acked_seq, end = ntohl(f.c.seq_be);
	void *rx[7];
	REQUIRE(count <= sizeof(rx) / sizeof(rx[0]));
	for (unsigned i = 0; i < count; i++)
		rx[i] = packet(RTE_TCP_ACK_FLAG, ack, 65535, sack, end - 32, end, opaque);
	/* RX batching may cross the three-ACK threshold before recovery runs.
	 * Frozen time requires immediate fast retransmission, not RTO rescue. */
	run(&f, rx, count, opaque);
	REQUIRE(f.s.monitor.tcp.rx_pkt_dupack == count);
	REQUIRE(tx_data == 3 && !f.c.dup_ack_received);
	REQUIRE(f.c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED);
	REQUIRE(f.c.cc.ssthresh == 8 && f.c.cc.win == (sack ? 9 : 8));
	receive(&f, end, 65535, 0, 0, 0, opaque);
	REQUIRE(acked == 2 && !f.c.head[2][0] && !f.c.head[3][0]);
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


static void *payload_packet(uint32_t seq, uint32_t ack, const char *data, void *opaque)
{
	struct rte_mbuf *m = packet(RTE_TCP_ACK_FLAG, ack, 65535, 0, 0, 0, opaque);
	uint8_t *buf = iip_ops_pkt_get_data(m, opaque);
	REQUIRE(rte_pktmbuf_append(m, 3));
	struct rte_ipv4_hdr *ip = (void *)(buf + 14);
	struct rte_tcp_hdr *tcp = (void *)(buf + 34);
	ip->total_length = htons(43);
	tcp->sent_seq = htonl(seq);
	memcpy(buf + 54, data, 3);
	ip->hdr_checksum = tcp->cksum = 0;
	ip->hdr_checksum = rte_ipv4_cksum(ip);
	tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
	return m;
}

static void stale_payload_case(uint32_t iss, int stale, int batch, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, 1, opaque);
	send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	uint32_t end = ntohl(f.c.seq_be);
	receive(&f, end, 65535, 0, 0, 0, opaque);
	REQUIRE(acked == 1 && !f.c.head[2][0]);
	void *rx[] = {payload_packet(101, stale ? end - 32 : end, "abc", opaque),
	              payload_packet(104, end, "def", opaque)};
	if (batch) run(&f, rx, 2, opaque);
	else { run(&f, rx, 1, opaque); run(&f, rx + 1, 1, opaque); }
	REQUIRE(received_bytes == 6 && !memcmp(received, "abcdef", 6));
	REQUIRE(f.c.acked_seq == end && ntohl(f.c.ack_seq_be) == 107);
	REQUIRE(f.c.seq_next_expected == 107 && !f.c.rx_buf_cnt.used);
	finish(&f, 1, opaque);
}

static void future_payload_case(uint32_t iss, uint32_t ahead, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, 1, opaque);
	send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	uint32_t end = ntohl(f.c.seq_be);
	receive(&f, end, 65535, 0, 0, 0, opaque);
	REQUIRE(acked == 1 && !f.c.head[2][0]);
	uint32_t received_ack = ntohl(f.c.ack_seq_be);
	/* ACKing unsent data must not deliver or acknowledge new RX payload. */
	void *rx = payload_packet(101, end + ahead, "abc", opaque);
	run(&f, &rx, 1, opaque);
	REQUIRE(!received_bytes && ntohl(f.c.ack_seq_be) == received_ack);
	REQUIRE(f.c.acked_seq == end && !f.c.rx_buf_cnt.used);
	REQUIRE(f.c.seq_next_expected == received_ack);
	/* The rejected packet must not consume RX sequence space. */
	rx = payload_packet(101, end, "abc", opaque);
	run(&f, &rx, 1, opaque);
	REQUIRE(received_bytes == 3 && !memcmp(received, "abc", 3));
	REQUIRE(ntohl(f.c.ack_seq_be) == 104 && f.c.seq_next_expected == 104);
	finish(&f, 1, opaque);
}

static void stale_window_case(uint32_t iss, int stale, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, 1, opaque);
	send_sized_data(&f, 1024, opaque);
	run(&f, NULL, 0, opaque);
	uint32_t end = ntohl(f.c.seq_be);
	receive(&f, end, 65535, 0, 0, 0, opaque);
	REQUIRE(acked == 1 && !f.c.head[2][0] && f.c.cc.win == 32);
	/* A changed receive window does not make an old ACK acknowledge new bytes.
	 * Regressing SND.UNA strands this tiny write behind fictitious in-flight
	 * data, with no sent packet left to arm a retransmission timer. */
	receive(&f, stale ? end - 1024 : end, 65534, 0, 0, 0, opaque);
	send_sized_data(&f, 6, opaque);
	run(&f, NULL, 0, opaque);
	REQUIRE(tx_data == 2 && f.c.acked_seq == end);
	REQUIRE(!f.c.head[1][0] && f.c.head[2][0]);
	receive(&f, end + 6, 65534, 0, 0, 0, opaque);
	finish(&f, 2, opaque);
}

static void held_payload_window_case(uint32_t iss, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, 1, opaque);
	const uint32_t limit = f.c.rx_buf_cnt.limit;
	REQUIRE(limit == IIP_CONF_TCP_RX_BUF_CNT && limit + 1 <= UINT16_MAX);
	/* The window counts MSS segments, so 3-byte ones fill the count long
	 * before the bytes advertised. Past it the window is closed, not the
	 * 16-bit field of a wrapped (limit - used) * MSS. */
	hold_payload = 1;
	for (uint32_t i = 0; i <= limit; i++) {
		void *rx = payload_packet(101 + 3 * i, iss + 1, "abc", opaque);
		run(&f, &rx, 1, opaque);
		REQUIRE(held == i + 1 && f.c.rx_buf_cnt.used == i + 1);
		REQUIRE(ntohl(f.c.ack_seq_be) == 101 + 3 * (i + 1));
		uint16_t want = i + 1 < limit ? ((limit - i - 1) * IIP_CONF_TCP_OPT_MSS) >> IIP_CONF_TCP_OPT_WS : 0;
		if (tx_window != want) {
			fprintf(stderr, "held %u of %u segments: window field %u, want %u\n", i + 1, limit, tx_window, want);
			REQUIRE(tx_window == want);
		}
	}
	printf("held %u segments past the %u-segment window: window field %u\n", held, limit, tx_window);
	iip_tcp_rxbuf_consumed(&f.s, &f.c, (uint16_t)held, opaque);
	REQUIRE(!f.c.rx_buf_cnt.used && !f.c.head[4][0]);
	finish(&f, 0, opaque);
}

static void ooo_reserve_case(uint32_t iss, unsigned reserve, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 1, 1, opaque);
	ooo_pb_reserve = reserve;
	hold_payload = 1;
	/* The segment at 101 is lost and every later one arrives out of order,
	 * well inside the window. Each holds a PB in head[4] while more than the
	 * reserve stays free after its own; then each new one is dropped. */
	const unsigned queued = 64 - 1 - reserve, flood = 64 + 16;
	for (unsigned i = 1; i <= flood; i++) {
		void *rx = payload_packet(101 + 3 * i, iss + 1, "abc", opaque);
		run(&f, &rx, 1, opaque);
		REQUIRE(!held && ntohl(f.c.ack_seq_be) == 101);
	}
	unsigned n = 0;
	for (struct pb *p = f.c.head[4][0]; p; p = p->next[0]) n++;
	printf("%u out-of-order segments: %u queued, %llu dropped, %u PBs free\n",
	       flood, n, (unsigned long long)f.s.pool.ooo_reserve_drops, f.s.pool.p_cnt);
	REQUIRE(n == queued && f.s.pool.p_cnt == reserve + 1);
	REQUIRE(f.s.pool.ooo_reserve_drops == flood - queued);
	/* TX still takes a PB to send and one to keep for retransmission. */
	send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	REQUIRE(tx_data == 1 && f.c.head[2][0]);
	/* The lost segment delivers the queued ones in order. */
	void *rx = payload_packet(101, ntohl(f.c.seq_be), "abc", opaque);
	run(&f, &rx, 1, opaque);
	REQUIRE(acked == 1 && held == 1 + queued && !f.c.head[4][0]);
	REQUIRE(ntohl(f.c.ack_seq_be) == 101 + 3 * (1 + queued));
	REQUIRE(f.s.pool.ooo_reserve_drops == flood - queued);
	iip_tcp_rxbuf_consumed(&f.s, &f.c, (uint16_t)held, opaque);
	finish(&f, 1, opaque);
}

/* Runs the engine just past the timeout of the first segment in flight. */
static void expire(struct fixture *f, void *opaque)
{
	REQUIRE(f->c.head[2][0]);
	clock_ms = f->c.head[2][0]->ts + f->c.head[2][0]->tcp.rto_ms;
	unsigned before = tx_data;
	run(f, NULL, 0, opaque);
	REQUIRE(tx_data == before && !closed);
	clock_ms++;
	run(f, NULL, 0, opaque);
}

static void rto_stale_window_case(uint32_t iss, int sack, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, sack, 1, opaque);
	send_data(&f, opaque);
	send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	uint32_t ack = f.c.acked_seq, end = ntohl(f.c.seq_be);
	REQUIRE(tx_data == 2);
	/* Both segments are lost, and an older ACK, overtaken by the one that
	 * opened the window, arrives last: its window holds not even one segment.
	 * The timeout must resend all the same (RFC 9293 3.8.6). */
	receive(&f, ack, 16, 0, 0, 0, opaque);
	REQUIRE(f.c.peer_win == 16);
	expire(&f, opaque);
	REQUIRE(tx_data == 3);
	receive(&f, ack + 32, 65535, 0, 0, 0, opaque);
	REQUIRE(acked == 1 && tx_data == 4); /* the second one is overdue */
	receive(&f, end, 65535, 0, 0, 0, opaque);
	REQUIRE(!f.c.head[2][0] && f.c.state == __IIP_TCP_STATE_ESTABLISHED);
	finish(&f, 2, opaque);
}

static void window_refused_case(uint32_t iss, unsigned refused, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, 1, opaque);
	send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	uint32_t ack = f.c.acked_seq, end = ntohl(f.c.seq_be);
	REQUIRE(tx_data == 1);
	/* The peer's window shrank under the segment: it refuses it and every
	 * resend, but answers each. However often, an answer means a live peer. */
	receive(&f, ack, 16, 0, 0, 0, opaque);
	for (unsigned i = 1; i <= refused; i++) {
		expire(&f, opaque);
		REQUIRE(tx_data == 1 + i && !closed && f.c.state == __IIP_TCP_STATE_ESTABLISHED);
		receive(&f, ack, 16, 0, 0, 0, opaque);
		REQUIRE(tx_data == 1 + i && !acked);
	}
	receive(&f, end, 65535, 0, 0, 0, opaque);
	REQUIRE(!f.c.head[2][0]);
	finish(&f, 1, opaque);
}

static void persist_case(uint32_t iss, unsigned refused, void *opaque)
{
	struct fixture f;
	start(&f, iss, 16, 0, 1, opaque);
	struct pb *p = send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	REQUIRE(!tx_data && f.c.head[1][0] == p && !f.c.head[2][0]);
	/* The window update that would release the segment is lost and nothing is
	 * in flight: after an RTO the segment itself is the probe (3.8.6.1). */
	clock_ms = p->tcp.rto_ms;
	run(&f, NULL, 0, opaque);
	REQUIRE(!tx_data);
	clock_ms++;
	run(&f, NULL, 0, opaque);
	REQUIRE(tx_data == 1 && f.c.head[2][0] == p);
	for (unsigned i = 1; i <= refused; i++) {
		/* A closed window refuses it, and the timer repeats it. */
		receive(&f, f.c.acked_seq, 16, 0, 0, 0, opaque);
		REQUIRE(tx_data == i && !acked);
		expire(&f, opaque);
		REQUIRE(tx_data == i + 1 && !closed);
		REQUIRE(f.c.state == __IIP_TCP_STATE_ESTABLISHED);
	}
	if (refused) {
		receive(&f, f.c.acked_seq, 16, 0, 0, 0, opaque);
		/* The window opens: resend now, not after the backed-off timeout. */
		clock_ms++;
		receive(&f, f.c.acked_seq, 65535, 0, 0, 0, opaque);
		REQUIRE(tx_data == refused + 2);
	}
	receive(&f, ntohl(f.c.seq_be), 65535, 0, 0, 0, opaque);
	REQUIRE(!f.c.head[2][0]);
	finish(&f, 1, opaque);
}

static void give_up_case(uint32_t iss, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 1, 1, opaque);
	send_data(&f, opaque);
	send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	for (unsigned i = 1; i <= IIP_CONF_TCP_RETRANS_CNT; i++) {
		expire(&f, opaque);
		REQUIRE(tx_data == 2 + i && !closed);
	}
	/* The peer never answered: the closed callback must be able to tell. */
	expire(&f, opaque);
	REQUIRE(closed == 1 && !acked && tx_data == 2 + IIP_CONF_TCP_RETRANS_CNT);
	REQUIRE(closed_flags & __IIP_TCP_CONN_FLAGS_TIMED_OUT);
	REQUIRE(!f.s.tcp.conns[0] && f.s.pool.conn[0] == &f.c && f.s.pool.p_cnt == 64);
	REQUIRE(rte_mempool_avail_count(pktmbuf_pool[0]) == f.available);
}

static void unknown_reset_case(uint32_t iss, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, 1, opaque);
	send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	uint32_t ack = f.c.acked_seq;
	finish(&f, 0, opaque);
	REQUIRE(tx_rst == 1);
	/* The peer missed the segment and the reset. It takes the answer to its
	 * next ACK only at the sequence it expects, the one that ACK names. */
	receive(&f, ack, 65535, 0, 0, 0, opaque);
	REQUIRE(tx_rst == 2 && rst_seq == ack);
	receive(&f, ack + 70000, 65535, 0, 0, 0, opaque);
	REQUIRE(tx_rst == 3 && rst_seq == ack + 70000);
	REQUIRE(f.s.pool.p_cnt == 64 && !f.s.tcp.conns[0]);
	REQUIRE(rte_mempool_avail_count(pktmbuf_pool[0]) == f.available);
}

static void refused_syn_case(uint32_t iss, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, 1, opaque);
	finish(&f, 0, opaque);
	/* In SYN-SENT a peer takes a reset only if it acknowledges the SYN, and
	 * tries again until it times out otherwise. */
	refuse_syn = 1;
	for (unsigned i = 1; i <= 2; i++) {
		void *rx[] = {packet(RTE_TCP_SYN_FLAG, 0, 65535, 0, 0, 0, opaque)};
		run(&f, rx, 1, opaque);
		REQUIRE(tx_rst == 1 + i && tx_syn == 1);
		REQUIRE(rst_flags == (RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG));
		REQUIRE(rst_seq == 0 && rst_ack == 101);
	}
	/* The reset for a segment with ACK is at that sequence and has none. */
	receive(&f, iss, 65535, 0, 0, 0, opaque);
	REQUIRE(tx_rst == 4 && rst_flags == RTE_TCP_RST_FLAG && rst_seq == iss);
	REQUIRE(f.s.pool.p_cnt == 64 && !f.s.tcp.conns[0]);
	REQUIRE(rte_mempool_avail_count(pktmbuf_pool[0]) == f.available);
}

static void unknown_rst_case(uint32_t iss, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 0, 1, opaque);
	finish(&f, 0, opaque);
	/* A reset for a connection that is gone gets no answer: two engines
	 * would reset each other for ever. */
	void *rx[] = {packet(RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG, iss + 1, 0, 0, 0, 0, opaque),
	              packet(RTE_TCP_RST_FLAG, 0, 0, 0, 0, 0, opaque)};
	run(&f, rx, 2, opaque);
	REQUIRE(tx_rst == 1); /* finish()'s own */
	REQUIRE(f.s.pool.p_cnt == 64 && !f.s.tcp.conns[0]);
	REQUIRE(rte_mempool_avail_count(pktmbuf_pool[0]) == f.available);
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
	CASE("three-dupack-batch", batched_recovery_case(1000, 0, 3, opaque));
	CASE("four-dupack-batch", batched_recovery_case(1000, 0, 4, opaque));
	CASE("seven-dupack-batch", batched_recovery_case(1000, 0, 7, opaque));
	CASE("three-sack-batch", batched_recovery_case(1000, 1, 3, opaque));
	CASE("four-sack-batch", batched_recovery_case(1000, 1, 4, opaque));
	CASE("seven-sack-batch", batched_recovery_case(1000, 1, 7, opaque));
	CASE("wrap-seven-dupack-batch", batched_recovery_case(UINT32_MAX - 15, 0, 7, opaque));
	CASE("wrap-seven-sack-batch", batched_recovery_case(UINT32_MAX - 15, 1, 7, opaque));
	CASE("current-payload", stale_payload_case(1000, 0, 1, opaque));
	CASE("stale-payload-batch", stale_payload_case(1000, 1, 1, opaque));
	CASE("stale-payload-single", stale_payload_case(1000, 1, 0, opaque));
	CASE("wrap-stale-payload", stale_payload_case(UINT32_MAX - 15, 1, 1, opaque));
	CASE("future-payload", future_payload_case(1000, 1, opaque));
	CASE("wrap-future-payload", future_payload_case(UINT32_MAX - 33, 1, opaque));
	CASE("ambiguous-ack-payload", future_payload_case(1000, 2147483648U, opaque));
	CASE("current-window-progress", stale_window_case(1000, 0, opaque));
	CASE("stale-window-progress", stale_window_case(1000, 1, opaque));
	CASE("wrap-stale-window-progress", stale_window_case(UINT32_MAX - 512, 1, opaque));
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
	CASE("held-payload-window", held_payload_window_case(1000, opaque));
	CASE("ooo-pb-reserve", ooo_reserve_case(1000, 8, opaque));
	CASE("rto-stale-window", rto_stale_window_case(1000, 0, opaque));
	CASE("rto-stale-window-sack", rto_stale_window_case(1000, 1, opaque));
	CASE("wrap-rto-stale-window", rto_stale_window_case(UINT32_MAX - 15, 0, opaque));
	CASE("window-refused", window_refused_case(1000, 3 * IIP_CONF_TCP_RETRANS_CNT, opaque));
	CASE("wrap-window-refused", window_refused_case(UINT32_MAX - 15, 3 * IIP_CONF_TCP_RETRANS_CNT, opaque));
	CASE("persist-accepted", persist_case(1000, 0, opaque));
	CASE("persist-refused", persist_case(1000, 3 * IIP_CONF_TCP_RETRANS_CNT, opaque));
	CASE("wrap-persist-refused", persist_case(UINT32_MAX - 15, 1, opaque));
	CASE("give-up", give_up_case(1000, opaque));
	CASE("wrap-give-up", give_up_case(UINT32_MAX - 33, opaque));
	CASE("unknown-reset", unknown_reset_case(1000, opaque));
	CASE("wrap-unknown-reset", unknown_reset_case(UINT32_MAX - 15, opaque));
	CASE("refused-syn", refused_syn_case(1000, opaque));
	CASE("unknown-rst", unknown_rst_case(1000, opaque));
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
