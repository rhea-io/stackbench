/* Build/run with: sh stacks/iip/tests/native-rx.sh
 * Reuses pinned bench-iip and DPDK packet operations; no NIC or hugepages. */
#define IIP_MAIN_C "rx-engine.h"
#define main(...) original_benchmark_main(__VA_ARGS__)
#include "main.c"
#undef main

static unsigned accepts, payloads, fins;
static int close_on_accept, cookie;
static uint32_t last_ack;

static uint8_t test_accept(void *s, void *m, void *opaque)
{
	(void)s; (void)m; (void)opaque;
	return 1;
}

static void *test_accepted(void *s, void *handle, void *m, void *opaque)
{
	(void)m;
	struct iip_tcp_conn *c = handle;
	assert(!accepts++);
	assert(!c->opaque);
	if (close_on_accept) {
		/* FIN handling and the native response must precede acceptance. */
		assert(c->state == __IIP_TCP_STATE_LAST_ACK);
		assert(c->fin_ack_seq_be == c->seq_be);
		assert(!iip_tcp_close(s, c, opaque));
	}
	return &cookie;
}

static void test_payload(void *s, void *handle, void *m, void *app,
                         uint16_t head, uint16_t tail, void *opaque)
{
	struct iip_tcp_conn *c = handle;
	void *buf = iip_ops_pkt_get_data(m, opaque);
	assert(accepts == 1 && app == &cookie);
	assert(c->rx_buf_cnt.used == 1);
	assert(PB_TCP_PAYLOAD_LEN(buf) - head - tail == 3);
	assert(!memcmp(PB_TCP_PAYLOAD(buf) + head, "abc", 3));
	assert(rte_mbuf_refcnt_read(m) == 1); /* callback borrows the RX mbuf */
	payloads++;
	iip_tcp_rxbuf_consumed(s, c, 1, opaque);
}

static void test_tx(void *m, void *opaque)
{
	void *buf = iip_ops_pkt_get_data(m, opaque);
	fins += !!PB_TCP_HDR_HAS_FIN(buf);
	last_ack = ntohl(PB_TCP(buf)->ack_seq_be);
	rte_pktmbuf_free(m);
}

static void test_flush(void *opaque) { (void)opaque; }
static void test_now(uint32_t t[3], void *opaque)
{
	(void)opaque;
	t[0] = t[1] = t[2] = 0; /* deterministic, no retransmission timers */
}

static uint8_t local_mac[6] = {2, 0, 0, 0, 0, 1};
static uint8_t peer_mac[6] = {2, 0, 0, 0, 0, 2};

static void receive(struct workspace *s, uint32_t seq, uint32_t ack,
                    uint8_t flags, int data, void *opaque)
{
	struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
	assert(m);
	unsigned len = 14 + 20 + 20 + (data ? 3 : 0);
	uint8_t *buf = (uint8_t *)rte_pktmbuf_append(m, len);
	assert(buf);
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
	tcp->sent_seq = htonl(seq);
	tcp->recv_ack = htonl(ack);
	tcp->data_off = 0x50;
	tcp->tcp_flags = flags;
	tcp->rx_win = htons(65535);
	if (data) memcpy(buf + 54, "abc", 3);
	ip->hdr_checksum = rte_ipv4_cksum(ip);
	tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
	void *packets[] = {m};
	uint32_t next;
	iip_run(s, local_mac, ip->dst_addr, packets, 1, &next, opaque);
}

static void run_case(int close_accept, int final_data, int later_fin, void *opaque)
{
	struct workspace s = {0};
	struct pb packets[64] = {0};
	struct iip_tcp_conn conn = {0};
	unsigned available = rte_mempool_avail_count(pktmbuf_pool[0]);
	accepts = payloads = fins = 0;
	close_on_accept = close_accept;
	for (unsigned i = 0; i < 64; i++) iip_add_pb(&s, &packets[i]);
	/* Seed the requested SYN_RECVD boundary with native initialization/push.
	 * Upstream normally accepts already while processing the initial SYN. */
	__iip_tcp_conn_init(&s, &conn, local_mac, htonl(0x0a000001), htons(8080),
	                    peer_mac, htonl(0x0a000002), htons(12345),
	                    __IIP_TCP_STATE_SYN_RECVD, opaque);
	conn.seq_next_expected = 101;
	conn.ack_seq_be = htonl(101);
	assert(!__iip_tcp_push(&s, &conn, NULL, 1, 1, 0, 0, 0, NULL, opaque));
	uint32_t next_us;
	iip_run(&s, local_mac, conn.local_ip4_be, NULL, 0, &next_us, opaque);
	assert(conn.state == __IIP_TCP_STATE_SYN_RECVD && !accepts);
	uint32_t ack = ntohl(conn.seq_be);
	receive(&s, 101, ack, RTE_TCP_ACK_FLAG | (close_accept ? RTE_TCP_FIN_FLAG : 0), final_data, opaque);
	assert(accepts == 1 && payloads == (unsigned)final_data);
	assert(ntohl(conn.ack_seq_be) == 101U + close_accept + 3U * final_data);
	if (later_fin) {
		receive(&s, 101 + 3 * final_data, ack, RTE_TCP_ACK_FLAG | RTE_TCP_FIN_FLAG, 1, opaque);
		assert(payloads == (unsigned)final_data + 1);
	}
	if (close_accept || later_fin) {
		assert(conn.state == __IIP_TCP_STATE_LAST_ACK && fins == 1);
		assert(last_ack == ntohl(conn.ack_seq_be));
	} else {
		assert(conn.state == __IIP_TCP_STATE_ESTABLISHED && !fins);
	}
	assert(conn.seq_next_expected == ntohl(conn.ack_seq_be));
	assert(!conn.rx_buf_cnt.used);
	/* Release retained native TX/reassembly packets without running close callbacks. */
	for (unsigned q = 0; q < 5; q++) {
		struct pb *p, *next;
		__iip_q_for_each_safe(conn.head[q], p, next, 0) {
			__iip_dequeue_obj(conn.head[q], p, 0);
			__iip_free_pb(&s, p, opaque);
		}
	}
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == available);
}

int main(int argc, char **argv)
{
	assert(rte_eal_init(argc, argv) >= 0);
	pktmbuf_pool[0] = rte_pktmbuf_pool_create("rx-test", 255, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	assert(pktmbuf_pool[0]);
	struct io_opaque io = {0};
	void *opaque[] = {&io, NULL, NULL};
	run_case(1, 0, 0, opaque); /* accepted-close + final ACK/FIN: one FIN */
	run_case(0, 1, 0, opaque); /* final ACK payload sees initialized opaque */
	run_case(0, 0, 1, opaque); /* established FIN payload is delivered */
	run_case(1, 1, 0, opaque); /* all three concerns in the same packet */
	rte_mempool_free(pktmbuf_pool[0]);
	assert(!rte_eal_cleanup());
	puts("native RX callback ordering checks passed");
	return 0;
}
