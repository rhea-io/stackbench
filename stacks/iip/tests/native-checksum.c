/* Real pinned engine + DPDK mbufs, built/run by native-rx.sh; no NIC.
 * Only application callbacks, the wire drain and time are substituted. */
#ifdef CHECKSUM_INCLUDE_ENGINE
#define iip_ops_tcp_accept test_accept
#define iip_ops_tcp_accepted test_accepted
#define iip_ops_tcp_closed test_closed
#define iip_ops_l2_flush test_flush
#define iip_ops_util_now_ns test_now
#include <iip/main.c>
#undef iip_ops_tcp_accept
#undef iip_ops_tcp_accepted
#undef iip_ops_tcp_closed
#undef iip_ops_l2_flush
#undef iip_ops_util_now_ns
#else
#define CHECKSUM_INCLUDE_ENGINE
#define IIP_MAIN_C "native-checksum.c"
#define main(...) original_benchmark_main(__VA_ARGS__)
#include "main.c"
#undef main
#include <rte_net.h>
#include "virtqueue.h"

static unsigned accepts, accepted, synacks, closed;
static int cookie;
/* First 74-byte SYN from iip-diag-20261009T143127Z-nxxmrqdl/peer.pcap.
 * Recompute checksums before injection: peer TX capture can precede offload.
 * Addresses, ports, sequence, window and all 20 option bytes are preserved. */
static const uint8_t syn[] = {
	0x52,0x54,0x00,0x51,0x00,0x01,0x52,0x54,0x00,0x51,0x00,0x02,0x08,0x00,
	0x45,0x00,0x00,0x3c,0x46,0xfd,0x40,0x00,0x40,0x06,0x67,0x97,0xc6,0x12,
	0x00,0x02,0xc6,0x12,0x00,0x01,0xac,0x6c,0x08,0x45,0xd4,0x0f,0xe1,0xc5,
	0x00,0x00,0x00,0x00,0xa0,0x02,0xfa,0xf0,0x8c,0x56,0x00,0x00,0x02,0x04,
	0x05,0xb4,0x04,0x02,0x08,0x0a,0xa5,0x81,0x19,0x88,0x00,0x00,0x00,0x00,
	0x01,0x03,0x03,0x07
};
static uint8_t local_mac[] = {0x52,0x54,0,0x51,0,1};

static uint8_t test_accept(void *s, void *m, void *opaque)
{
	(void)s;
	void *buf = iip_ops_pkt_get_data(m, opaque);
	assert(!accepts++ && PB_TCP_HDR_HAS_SYN(buf) && !PB_TCP_HDR_HAS_ACK(buf));
	assert(PB_TCP(buf)->dst_be == htons(2117));
	return 1;
}

static void *test_accepted(void *s, void *handle, void *m, void *opaque)
{
	(void)s; (void)m; (void)opaque;
	struct iip_tcp_conn *c = handle;
	/* Native SYN_RECVD -> ESTABLISHED happens on this initial SYN. */
	assert(accepts == 1 && !accepted++ && !c->opaque);
	assert(c->state == __IIP_TCP_STATE_ESTABLISHED);
	assert(ntohl(c->ack_seq_be) == 3557810630U);
	return &cookie;
}

static void test_closed(void *handle, uint8_t lm[], uint32_t li, uint16_t lp,
                        uint8_t pm[], uint32_t pi, uint16_t pp, void *app, void *opaque)
{
	(void)lm; (void)li; (void)lp; (void)pm; (void)pi; (void)pp; (void)opaque;
	assert(((struct iip_tcp_conn *)handle)->state == __IIP_TCP_STATE_CLOSED);
	assert(app == &cookie && !closed++);
}

/* Exercise the real DPDK prepare and virtio header helpers, not a PMD/NIC.
 * Complete the seeded transport checksum with DPDK's raw checksum helper. */
static void check_tx(struct rte_mbuf *m, uint64_t expected)
{
	uint8_t *buf = rte_pktmbuf_mtod(m, uint8_t *);
	struct rte_ipv4_hdr *ip = (void *)(buf + sizeof(struct rte_ether_hdr));
	unsigned ihl = rte_ipv4_hdr_len(ip);
	unsigned start = sizeof(struct rte_ether_hdr) + ihl;
	unsigned len = ntohs(ip->total_length) - ihl;
	unsigned offset = ip->next_proto_id == IPPROTO_TCP
		? offsetof(struct rte_tcp_hdr, cksum) : offsetof(struct rte_udp_hdr, dgram_cksum);
	uint16_t *csum = (void *)(buf + start + offset);
	uint8_t before[256];
	assert(m->nb_segs == 1 && m->pkt_len <= sizeof(before));
	memcpy(before, buf, m->pkt_len);
	if (!(expected & RTE_MBUF_F_TX_IP_CKSUM)) assert(!rte_ipv4_cksum(ip));
	else assert(!ip->hdr_checksum);
	if (!(expected & RTE_MBUF_F_TX_L4_MASK))
		assert(!rte_ipv4_udptcp_cksum_verify(ip, buf + start));
	else assert(!*csum);
	printf("TX prepare: flags=%#lx l2=%u l3=%u ihl=%u\n",
	       m->ol_flags, m->l2_len, m->l3_len, ihl);
	assert(!rte_net_intel_cksum_prepare(m));
	/* Native retransmission queues send indirect mbuf clones. */
	assert((m->ol_flags & ~RTE_MBUF_F_INDIRECT) == expected);
	if (expected) {
		assert(m->ol_flags & RTE_MBUF_F_TX_IPV4);
		assert(m->l2_len == sizeof(struct rte_ether_hdr) && m->l3_len == ihl);
	}
	/* No Ethernet, IPv4 (including software checksum/options), or other
	 * transport bytes may change: only the requested pseudoheader seed. */
	if (expected & RTE_MBUF_F_TX_L4_MASK) {
		uint16_t seed = rte_ipv4_phdr_cksum(ip, expected);
		assert(*csum == seed);
		memcpy(before + start + offset, &seed, sizeof(seed));
	}
	assert(!memcmp(before, buf, m->pkt_len));
	struct virtio_net_hdr hdr = {0};
	virtqueue_xmit_offload(&hdr, m);
	assert(!hdr.gso_type && !hdr.gso_size && !hdr.hdr_len);
	if (expected & RTE_MBUF_F_TX_L4_MASK) {
		assert(hdr.flags == VIRTIO_NET_HDR_F_NEEDS_CSUM);
		assert(hdr.csum_start == start && hdr.csum_offset == offset);
		/* Includes the prepared seed, as a checksum-offloading device does. */
		*csum = (uint16_t)~rte_raw_cksum(buf + hdr.csum_start, len);
		if (ip->next_proto_id == IPPROTO_UDP && !*csum) *csum = UINT16_MAX;
	} else assert(!hdr.flags && !hdr.csum_start && !hdr.csum_offset);
	if (expected & RTE_MBUF_F_TX_IP_CKSUM) ip->hdr_checksum = rte_ipv4_cksum(ip);
	assert(!rte_ipv4_cksum(ip));
	assert(!rte_ipv4_udptcp_cksum_verify(ip, buf + start));
}

static void raw_mark_cases(void *opaque)
{
	/* All three marks independently, including variable IPv4 header length.
	 * Stale lengths must be replaced; an unrelated RX flag must survive. */
	for (unsigned ihl = 5; ihl <= 15; ihl += 5) {
		for (unsigned mark = 0; mark < 3; mark++) {
			struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
			assert(m);
			unsigned len = 14 + ihl * 4 + 20;
			uint8_t *buf = (void *)rte_pktmbuf_append(m, len);
			assert(buf);
			memset(buf, 0, len);
			memcpy(buf, syn, 14);
			struct rte_ipv4_hdr *ip = (void *)(buf + 14);
			ip->version_ihl = 0x40 | ihl;
			ip->total_length = htons(ihl * 4 + 20);
			ip->time_to_live = 64;
			ip->next_proto_id = mark == 2 ? IPPROTO_UDP : IPPROTO_TCP;
			ip->src_addr = htonl(0xc6120001);
			ip->dst_addr = htonl(0xc6120002);
			memset(buf + 34, 1, ihl * 4 - 20); /* IPv4 NOP options */
			void *l4 = buf + 14 + ihl * 4;
			if (mark == 2) {
				struct rte_udp_hdr *udp = l4;
				udp->dgram_len = htons(20);
				memset((uint8_t *)l4 + sizeof(*udp), 0xa5, 20 - sizeof(*udp));
			} else ((struct rte_tcp_hdr *)l4)->data_off = 5 << 4;
			if (mark) ip->hdr_checksum = rte_ipv4_cksum(ip);
			else ((struct rte_tcp_hdr *)l4)->cksum = rte_ipv4_udptcp_cksum(ip, l4);
			m->l2_len = 1;
			m->l3_len = 2;
			m->ol_flags = RTE_MBUF_F_RX_RSS_HASH;
			uint64_t flag;
			if (mark == 0) {
				iip_ops_nic_offload_ip4_tx_checksum_mark(m, opaque);
				flag = RTE_MBUF_F_TX_IP_CKSUM;
			} else if (mark == 1) {
				iip_ops_nic_offload_tcp_tx_checksum_mark(m, opaque);
				flag = RTE_MBUF_F_TX_TCP_CKSUM;
			} else {
				iip_ops_nic_offload_udp_tx_checksum_mark(m, opaque);
				flag = RTE_MBUF_F_TX_UDP_CKSUM;
			}
			check_tx(m, RTE_MBUF_F_RX_RSS_HASH | RTE_MBUF_F_TX_IPV4 | flag);
			rte_pktmbuf_free(m);
		}
	}
}

static void test_flush(void *opaque)
{
	struct io_opaque *io = ((void **)opaque)[0];
	for (unsigned i = 0; i < io->eth.tx.cnt; i++) {
		struct rte_mbuf *m = io->eth.tx.m[i];
		uint8_t *buf = iip_ops_pkt_get_data(m, opaque);
		struct rte_ipv4_hdr *ip = (void *)(buf + 14);
		struct rte_tcp_hdr *tcp = (void *)(buf + 34);
		uint64_t tx = nic_conf[0].txmode.offloads, expected = 0;
		if (tx & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) expected |= RTE_MBUF_F_TX_IP_CKSUM;
		if (tx & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) expected |= RTE_MBUF_F_TX_TCP_CKSUM;
		if (expected) expected |= RTE_MBUF_F_TX_IPV4;
		check_tx(m, expected);
		assert(!memcmp(buf, syn + 6, 6) && !memcmp(buf + 6, syn, 6));
		assert(ip->src_addr == htonl(0xc6120001) && ip->dst_addr == htonl(0xc6120002));
		assert(tcp->src_port == htons(2117) && tcp->dst_port == htons(44140));
		assert(ntohl(tcp->recv_ack) == 3557810630U);
		if (tcp->tcp_flags & RTE_TCP_SYN_FLAG) {
			assert(tcp->tcp_flags == (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG));
			assert(!synacks++);
		} else {
			assert(tcp->tcp_flags == (RTE_TCP_RST_FLAG | RTE_TCP_ACK_FLAG));
		}
		rte_pktmbuf_free(m);
	}
	io->eth.tx.cnt = 0;
}

static void test_now(uint32_t t[3], void *opaque)
{
	(void)opaque;
	t[0] = t[1] = t[2] = 0;
}

static void run_case(const char *name, uint64_t offloads, uint64_t flags,
                     int bad_ip, int bad_tcp, unsigned pass, void *opaque)
{
	struct workspace s = {0};
	struct pb packets[32] = {0};
	struct iip_tcp_conn conn = {0};
	unsigned available = rte_mempool_avail_count(pktmbuf_pool[0]);
	accepts = accepted = synacks = closed = 0;
	nic_conf[0].rxmode.offloads = offloads;
	for (unsigned i = 0; i < 32; i++) iip_add_pb(&s, &packets[i]);
	iip_add_tcp_conn(&s, &conn);
	struct rte_mbuf *m = iip_ops_pkt_alloc(opaque);
	assert(m);
	uint8_t *buf = (void *)rte_pktmbuf_append(m, sizeof(syn));
	assert(buf);
	memcpy(buf, syn, sizeof(syn));
	struct rte_ipv4_hdr *ip = (void *)(buf + 14);
	struct rte_tcp_hdr *tcp = (void *)(buf + 34);
	ip->hdr_checksum = tcp->cksum = 0;
	ip->hdr_checksum = rte_ipv4_cksum(ip);
	tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
	assert(!rte_ipv4_cksum(ip) && !rte_ipv4_udptcp_cksum_verify(ip, tcp));
	if (bad_ip) ip->hdr_checksum ^= htons(1);
	if (bad_tcp) tcp->cksum ^= htons(1);
	assert(!!rte_ipv4_cksum(ip) == bad_ip);
	assert(!!rte_ipv4_udptcp_cksum_verify(ip, tcp) == bad_tcp);
	m->ol_flags = flags;
	printf("case %s: offloads=%#lx metadata=%#lx bad-ip=%d bad-tcp=%d expect=%u\n",
	       name, offloads, flags, bad_ip, bad_tcp, pass);
	void *rx[] = {m};
	uint32_t next;
	assert(iip_run(&s, local_mac, htonl(0xc6120001), rx, 1, &next, opaque) == 1);
	printf("observed accept=%u accepted=%u synack=%u state=%u\n",
	       accepts, accepted, synacks, conn.state);
	assert(accepts == pass && accepted == pass && synacks == pass);
	if (pass) {
		assert(s.tcp.conns[0] == &conn && conn.state == __IIP_TCP_STATE_ESTABLISHED);
		assert(conn.opaque == &cookie && conn.seq_next_expected == 3557810630U);
		assert(iip_tcp_abort(&s, &conn, opaque) == IIP_TCP_ABORT_RESET_QUEUED);
		iip_run(&s, local_mac, htonl(0xc6120001), NULL, 0, &next, opaque);
		assert(closed == 1);
	}
	assert(!s.tcp.conns[0] && !s.tcp.closed_conns[0] && s.pool.conn[0] == &conn);
	assert(s.pool.p_cnt == 32 && !conn.state);
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == available);
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	assert(rte_eal_init(argc, argv) >= 0);
	assert(!rte_eth_dev_count_avail());
	pktmbuf_pool[0] = rte_pktmbuf_pool_create("checksum-test", 255, 0, 0,
	                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	assert(pktmbuf_pool[0]);
	struct io_opaque io = {0};
	void *opaque[] = {&io, NULL, NULL};
	verbose_level = 1; /* includes native SYN_RECVD -> ESTABLISHED trace */
	uint64_t ip = RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
	uint64_t tcp = RTE_ETH_RX_OFFLOAD_TCP_CKSUM;
	uint64_t udp = RTE_ETH_RX_OFFLOAD_UDP_CKSUM;
	uint64_t full = RTE_ETH_RX_OFFLOAD_CHECKSUM;
	uint64_t ig = RTE_MBUF_F_RX_IP_CKSUM_GOOD, lg = RTE_MBUF_F_RX_L4_CKSUM_GOOD;
	assert(RTE_MBUF_F_RX_IP_CKSUM_UNKNOWN == 0 && RTE_MBUF_F_RX_L4_CKSUM_UNKNOWN == 0);
	run_case("tcp-only/IP-UNKNOWN", tcp, lg, 0, 0, 1, opaque);
	run_case("tcp-only/bad-IP", tcp, lg, 1, 0, 0, opaque);
	run_case("tcp-only/L4-BAD", tcp, RTE_MBUF_F_RX_L4_CKSUM_BAD, 0, 1, 0, opaque);
	/* UNKNOWN metadata requires software verification of the actual packet. */
	run_case("tcp-only/L4-UNKNOWN", tcp, 0, 0, 0, 1, opaque);
	run_case("tcp-only/L4-UNKNOWN-bad-TCP", tcp, 0, 0, 1, 0, opaque);
	run_case("virtio-tcp-udp/IP-UNKNOWN", tcp | udp, lg, 0, 0, 1, opaque);
	run_case("virtio-tcp-udp/bad-IP", tcp | udp, lg, 1, 0, 0, opaque);
	run_case("full/good", full, ig | lg, 0, 0, 1, opaque);
	run_case("full/IP-BAD", full, RTE_MBUF_F_RX_IP_CKSUM_BAD | lg, 1, 0, 0, opaque);
	run_case("full/L4-BAD", full, ig | RTE_MBUF_F_RX_L4_CKSUM_BAD, 0, 1, 0, opaque);
	run_case("full/IP-UNKNOWN", full, lg, 0, 0, 1, opaque);
	run_case("full/IP-UNKNOWN-bad-IP", full, lg, 1, 0, 0, opaque);
	run_case("full/L4-UNKNOWN", full, ig, 0, 0, 1, opaque);
	run_case("full/L4-UNKNOWN-bad-TCP", full, ig, 0, 1, 0, opaque);
	run_case("software/good", 0, 0, 0, 0, 1, opaque);
	run_case("software/bad-IP", 0, 0, 1, 0, 0, opaque);
	run_case("software/bad-TCP", 0, 0, 0, 1, 0, opaque);
	run_case("ip-only/software-TCP", ip, ig, 0, 0, 1, opaque);
	run_case("ip-only/bad-TCP", ip, ig, 0, 1, 0, opaque);
	run_case("udp-only/software-TCP", udp, 0, 0, 0, 1, opaque);
	/* Every combination, plus an unrelated flag: callbacks must be independent. */
	for (unsigned bits = 0; bits < 8; bits++) {
		nic_conf[0].rxmode.offloads = RTE_ETH_RX_OFFLOAD_RSS_HASH
			| (bits & 1 ? ip : 0) | (bits & 2 ? tcp : 0) | (bits & 4 ? udp : 0);
		assert(iip_ops_nic_feature_offload_ip4_rx_checksum(opaque) == !!(bits & 1));
		assert(iip_ops_nic_feature_offload_tcp_rx_checksum(opaque) == !!(bits & 2));
		assert(iip_ops_nic_feature_offload_udp_rx_checksum(opaque) == !!(bits & 4));
	}
	uint64_t tx_ip = RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
	uint64_t tx_tcp = RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
	uint64_t tx_udp = RTE_ETH_TX_OFFLOAD_UDP_CKSUM;
	const uint64_t tx_masks[] = {tx_tcp, tx_tcp | tx_udp, tx_ip | tx_tcp,
	                           tx_ip | tx_tcp | tx_udp, 0, tx_ip};
	const char *tx_names[] = {"TX/tcp-only", "TX/virtio-tcp-udp", "TX/ip-tcp",
	                         "TX/full", "TX/software", "TX/ip-only"};
	for (unsigned i = 0; i < sizeof(tx_masks) / sizeof(tx_masks[0]); i++) {
		nic_conf[0].txmode.offloads = tx_masks[i];
		run_case(tx_names[i], 0, 0, 0, 0, 1, opaque);
	}
	raw_mark_cases(opaque);
	rte_mempool_free(pktmbuf_pool[0]);
	assert(!rte_eal_cleanup());
	puts("native checksum: 20 RX cases, 8 RX masks, 6 native TX SYNACK/RST cases, 9 raw TX marks passed");
	return 0;
}
#endif
