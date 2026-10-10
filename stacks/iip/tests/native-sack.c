/* Real iip/DPDK regression: SACK interpretation must not depend on padding. */
#define NATIVE_SACK_TEST
#include "native-loss.c"

static void *sack_packet(uint32_t ack, const uint32_t *edges, unsigned blocks,
                         unsigned declared, unsigned option_bytes, int padding,
                         void *opaque)
{
	struct rte_mbuf *m = packet(RTE_TCP_ACK_FLAG, ack, 65534, 0, 0, 0, opaque);
	REQUIRE(option_bytes <= 40 && option_bytes % 4 == 0 && blocks <= 4);
	REQUIRE(rte_pktmbuf_append(m, option_bytes + 16));
	uint8_t *buf = iip_ops_pkt_get_data(m, opaque), *opts = buf + 54;
	memset(opts, 0, option_bytes + 16);
	opts[0] = 5; opts[1] = declared;
	for (unsigned i = 0; i < blocks * 2; i++) {
		uint32_t edge = htonl(edges[i]);
		REQUIRE(2 + 4 * (i + 1) <= option_bytes);
		memcpy(opts + 2 + 4 * i, &edge, 4);
	}
	if (padding) {
		/* These bytes are outside the one-block SACK, partly in Ethernet
		 * padding. They must never be interpreted as a second SACK block. */
		REQUIRE(blocks == 1 && declared == 10 && option_bytes == 12);
		uint32_t left = htonl(ack), right = htonl(edges[1]);
		memcpy(opts + 10, &left, 4);
		memcpy(opts + 14, &right, 4);
	}
	struct rte_ipv4_hdr *ip = (void *)(buf + 14);
	struct rte_tcp_hdr *tcp = (void *)(buf + 34);
	ip->total_length = htons(40 + option_bytes);
	tcp->data_off = (5 + option_bytes / 4) << 4;
	ip->hdr_checksum = 0; tcp->cksum = 0;
	ip->hdr_checksum = rte_ipv4_cksum(ip);
	tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
	return m;
}

static void sack_case(uint32_t iss, unsigned kind, void *opaque)
{
	struct fixture f;
	start(&f, iss, 65535, 1, 1, opaque);
	unsigned count = kind == 3 ? 8 : 2;
	struct pb *sent[8];
	for (unsigned i = 0; i < count; i++) sent[i] = send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	REQUIRE(tx_data == count);
	uint32_t ack = f.c.acked_seq, end = ntohl(f.c.seq_be), edges[8];
	unsigned blocks = 1, option_bytes = 12;
	edges[0] = ack + 32; edges[1] = ack + 64;
	if (kind == 1) { /* DSACK below cumulative ACK, then a real block. */
		blocks = 2; option_bytes = 20;
		edges[0] = ack - 32; edges[1] = ack;
		edges[2] = ack + 32; edges[3] = ack + 64;
	} else if (kind == 2) { /* First block duplicates part of the second. */
		blocks = 2; option_bytes = 20;
		edges[0] = ack + 40; edges[1] = ack + 56;
		edges[2] = ack + 32; edges[3] = ack + 64;
	} else if (kind == 3) {
		blocks = 4; option_bytes = 36;
		for (unsigned i = 0; i < blocks; i++) {
			edges[2 * i] = ack + (2 * i + 1) * 32;
			edges[2 * i + 1] = ack + (2 * i + 2) * 32;
		}
	}
	unsigned expected = kind == 3 ? 4 : 1;
	for (unsigned repetition = 0; repetition < 4; repetition++) {
		void *rx[] = {sack_packet(ack, edges, blocks, 2 + 8 * blocks,
		                         option_bytes, kind == 4, opaque)};
		run(&f, rx, 1, opaque);
		REQUIRE(f.c.cc.win == 8 + expected && f.c.cc.ssthresh == 8);
		REQUIRE(f.c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED);
		for (unsigned i = 0; i < count; i++)
			REQUIRE(!!(sent[i]->flags & __IIP_PB_FLAGS_SACKED) == (i % 2));
		REQUIRE(f.s.monitor.tcp.rx_pkt_dupack == repetition);
	}
	/* Three duplicates retransmit only the missing packets. This also
	 * checks the sentinel interval below the lowest SACK block. */
	REQUIRE(tx_data == count + count / 2);
	for (unsigned i = 0; i < count / 2; i++) {
		unsigned matches = 0;
		for (unsigned j = count; j < tx_data; j++)
			matches += tx_seq[j] == ack + 64 * i;
		REQUIRE(matches == 1);
	}
	receive(&f, end, 65534, 0, 0, 0, opaque);
	REQUIRE(!(f.c.flags & __IIP_TCP_CONN_FLAGS_PEER_RX_FAILED));
	REQUIRE(!f.c.head[2][0] && !f.c.head[3][0]);
	finish(&f, count, opaque);
}

static void invalid_case(unsigned declared, void *opaque)
{
	struct fixture f;
	start(&f, 1000, 65535, 1, 1, opaque);
	struct pb *first = send_data(&f, opaque), *last = send_data(&f, opaque);
	run(&f, NULL, 0, opaque);
	uint32_t edges[] = {f.c.acked_seq + 32, f.c.acked_seq + 64};
	void *rx[] = {sack_packet(f.c.acked_seq, edges, 1, declared, 12, 0, opaque)};
	run(&f, rx, 1, opaque);
	no_loss(&f, 16);
	REQUIRE(!(first->flags & __IIP_PB_FLAGS_SACKED));
	REQUIRE(!(last->flags & __IIP_PB_FLAGS_SACKED));
	REQUIRE(tx_data == 2 && !acked);
	receive(&f, ntohl(f.c.seq_be), 65534, 0, 0, 0, opaque);
	finish(&f, 2, opaque);
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	REQUIRE(rte_eal_init(argc, argv) >= 0);
	REQUIRE(!rte_eth_dev_count_avail());
	pktmbuf_pool[0] = rte_pktmbuf_pool_create("sack-test", 255, 0, 0,
	                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	REQUIRE(pktmbuf_pool[0]);
	struct io_opaque io = {0};
	void *opaque[] = {&io, NULL, NULL};
	const char *filter = getenv("SACK_CASE");
	unsigned cases = 0;
#define CASE(name, call) do { if (!filter || !strcmp(filter, name)) { \
	printf("case %s\n", name); call; cases++; puts("PASS " name); \
} } while (0)
	CASE("one-block", sack_case(1000, 0, opaque));
	CASE("one-block-padding", sack_case(1000, 4, opaque));
	CASE("dsack-below", sack_case(1000, 1, opaque));
	CASE("dsack-contained", sack_case(1000, 2, opaque));
	CASE("four-blocks", sack_case(1000, 3, opaque));
	CASE("wrap-one-block", sack_case(UINT32_MAX - 15, 0, opaque));
	CASE("wrap-dsack-below", sack_case(UINT32_MAX - 15, 1, opaque));
	CASE("wrap-dsack-contained", sack_case(UINT32_MAX - 15, 2, opaque));
	CASE("wrap-four-blocks", sack_case(UINT32_MAX - 15, 3, opaque));
	CASE("short-length", invalid_case(9, opaque));
	CASE("incomplete-block", invalid_case(11, opaque));
	CASE("truncated-block", invalid_case(18, opaque));
	CASE("zero-length", invalid_case(0, opaque));
#undef CASE
	REQUIRE(cases);
	rte_mempool_free(pktmbuf_pool[0]);
	REQUIRE(!rte_eal_cleanup());
	printf("native SACK bounds: %u cases passed\n", cases);
	return 0;
}
