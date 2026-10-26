/* Header-only DPDK regression: stack mbufs, no engine, EAL, mempool or NIC. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "rx-checksum-callbacks.h"

struct packet {
	struct rte_mbuf m, tail;
	uint8_t bytes[256], tail_bytes[256];
};

static struct rte_ipv4_hdr *ip4(struct packet *p)
{
	return (void *)(p->bytes + sizeof(struct rte_ether_hdr));
}

static void *l4(struct packet *p)
{
	return p->bytes + sizeof(struct rte_ether_hdr) + rte_ipv4_hdr_len(ip4(p));
}

static uint8_t check_l4(struct packet *p, uint8_t protocol)
{
	return protocol == IPPROTO_TCP
		? iip_ops_nic_offload_tcp_rx_checksum(&p->m, NULL)
		: iip_ops_nic_offload_udp_rx_checksum(&p->m, NULL);
}

static void make_packet(struct packet *p, uint8_t protocol, unsigned ihl)
{
	memset(p, 0, sizeof(*p));
	unsigned hdr_len = protocol == IPPROTO_TCP
		? sizeof(struct rte_tcp_hdr) : sizeof(struct rte_udp_hdr);
	unsigned len = sizeof(struct rte_ether_hdr) + ihl * 4 + hdr_len + 23;
	p->m.buf_addr = p->bytes;
	p->m.buf_len = sizeof(p->bytes);
	p->m.data_len = p->m.pkt_len = len;
	p->m.nb_segs = 1;
	struct rte_ether_hdr *eth = (void *)p->bytes;
	eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
	struct rte_ipv4_hdr *ip = ip4(p);
	ip->version_ihl = 0x40 | ihl;
	ip->total_length = rte_cpu_to_be_16(len - sizeof(*eth));
	ip->time_to_live = 64;
	ip->next_proto_id = protocol;
	ip->src_addr = rte_cpu_to_be_32(0xc6120002);
	ip->dst_addr = rte_cpu_to_be_32(0xc6120001);
	memset(p->bytes + sizeof(*eth) + sizeof(*ip), 1, ihl * 4 - sizeof(*ip));
	memset((uint8_t *)l4(p) + hdr_len, 0xa5, 23);
	if (protocol == IPPROTO_TCP) {
		struct rte_tcp_hdr *tcp = l4(p);
		tcp->src_port = rte_cpu_to_be_16(44140);
		tcp->dst_port = rte_cpu_to_be_16(2117);
		tcp->sent_seq = rte_cpu_to_be_32(3557810629U);
		tcp->data_off = 5 << 4;
		tcp->tcp_flags = RTE_TCP_SYN_FLAG;
		tcp->rx_win = rte_cpu_to_be_16(64240);
		tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
	} else {
		struct rte_udp_hdr *udp = l4(p);
		udp->src_port = rte_cpu_to_be_16(44140);
		udp->dst_port = rte_cpu_to_be_16(2117);
		udp->dgram_len = rte_cpu_to_be_16(hdr_len + 23);
		udp->dgram_cksum = rte_ipv4_udptcp_cksum(ip, udp);
	}
	ip->hdr_checksum = rte_ipv4_cksum(ip);
	assert(!rte_ipv4_cksum(ip));
	assert(!rte_ipv4_udptcp_cksum_verify(ip, l4(p)));
}

static void reject_both(struct packet *p, uint8_t protocol)
{
	assert(!iip_ops_nic_offload_ip4_rx_checksum(&p->m, NULL));
	assert(!check_l4(p, protocol));
}

static void states(uint8_t protocol, unsigned ihl)
{
	struct packet p;
	make_packet(&p, protocol, ihl);
	/* Negative control: the old GOOD-only predicates drop this valid SYN. */
	assert(!(p.m.ol_flags & RTE_MBUF_F_RX_IP_CKSUM_GOOD));
	assert(!(p.m.ol_flags & RTE_MBUF_F_RX_L4_CKSUM_GOOD));
	assert(iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
	assert(check_l4(&p, protocol));
	p.m.ol_flags = RTE_MBUF_F_RX_RSS_HASH; /* unrelated flags remain UNKNOWN */
	assert(iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
	assert(check_l4(&p, protocol));
	p.m.ol_flags = RTE_MBUF_F_RX_IP_CKSUM_BAD | RTE_MBUF_F_RX_L4_CKSUM_BAD;
	reject_both(&p, protocol); /* BAD must never fall back, even on valid wire */

	make_packet(&p, protocol, ihl);
	ip4(&p)->hdr_checksum ^= 1;
	assert(!iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
	assert(check_l4(&p, protocol)); /* IP and L4 status are independent */
	p.bytes[p.m.pkt_len - 1] ^= 1;
	assert(!check_l4(&p, protocol));
	p.m.ol_flags = RTE_MBUF_F_RX_IP_CKSUM_GOOD | RTE_MBUF_F_RX_L4_CKSUM_GOOD;
	assert(iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
	assert(check_l4(&p, protocol));
	p.m.ol_flags = RTE_MBUF_F_RX_IP_CKSUM_NONE | RTE_MBUF_F_RX_L4_CKSUM_NONE;
	assert(iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
	assert(check_l4(&p, protocol)); /* NONE must not inspect invalid wire sums */
	p.m.ol_flags = RTE_MBUF_F_RX_IP_CKSUM_BAD | RTE_MBUF_F_RX_L4_CKSUM_GOOD;
	assert(!iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
	assert(check_l4(&p, protocol));
	p.m.ol_flags = RTE_MBUF_F_RX_IP_CKSUM_GOOD | RTE_MBUF_F_RX_L4_CKSUM_BAD;
	assert(iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
	assert(!check_l4(&p, protocol));

	make_packet(&p, protocol, ihl);
	ip4(&p)->src_addr ^= 1; /* pseudoheader corruption */
	reject_both(&p, protocol);
	make_packet(&p, protocol, ihl);
	memset(p.bytes + p.m.pkt_len, 0xff, 11); /* Ethernet padding is excluded */
	p.m.data_len += 11;
	p.m.pkt_len += 11;
	assert(iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
	assert(check_l4(&p, protocol));
}

static void split_packet(struct packet *p, unsigned split)
{
	unsigned remaining = p->m.pkt_len - split;
	memcpy(p->tail_bytes, p->bytes + split, remaining);
	/* Poison bytes beyond data_len to catch reads outside the first segment. */
	memset(p->bytes + split, 0x5a, remaining);
	p->tail.buf_addr = p->tail_bytes;
	p->tail.buf_len = sizeof(p->tail_bytes);
	p->tail.data_len = p->tail.pkt_len = remaining;
	p->tail.nb_segs = 1;
	p->m.data_len = split;
	p->m.next = &p->tail;
	p->m.nb_segs = 2;
}

static void chains(uint8_t protocol, unsigned ihl)
{
	struct packet p;
	make_packet(&p, protocol, ihl);
	unsigned packet_len = p.m.pkt_len;
	/* Native RX exposes only data_len: reject every split through IPv4
	 * bytes, including even/odd payload and partial header boundaries. */
	for (unsigned split = 1; split < packet_len; split++) {
		make_packet(&p, protocol, ihl);
		split_packet(&p, split);
		reject_both(&p, protocol);
	}
	/* An mbuf chain is harmless when only Ethernet padding is in its tail. */
	for (unsigned padding = 0; padding < 2; padding++) {
		make_packet(&p, protocol, ihl);
		memset(p.bytes + packet_len, 0xff, 11);
		p.m.data_len += 11;
		p.m.pkt_len += 11;
		split_packet(&p, packet_len + padding);
		assert(iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
		assert(check_l4(&p, protocol));
		p.tail_bytes[0] ^= 1;
		assert(iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL));
		assert(check_l4(&p, protocol));
		p.bytes[packet_len - 1] ^= 1;
		assert(!check_l4(&p, protocol));
	}
}

static void malformed(uint8_t protocol)
{
	struct packet p;
	/* Every length smaller than a minimum Ethernet + IPv4 header. */
	for (unsigned len = 0; len < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr); len++) {
		make_packet(&p, protocol, 5);
		p.m.data_len = len;
		reject_both(&p, protocol);
		make_packet(&p, protocol, 5);
		p.m.pkt_len = len;
		reject_both(&p, protocol);
	}
	make_packet(&p, protocol, 5);
	((struct rte_ether_hdr *)p.bytes)->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV6);
	reject_both(&p, protocol);
	make_packet(&p, protocol, 5);
	ip4(&p)->version_ihl = 0x65;
	reject_both(&p, protocol);
	for (unsigned ihl = 0; ihl < 5; ihl++) {
		make_packet(&p, protocol, 5);
		ip4(&p)->version_ihl = 0x40 | ihl;
		reject_both(&p, protocol);
	}
	make_packet(&p, protocol, 5);
	ip4(&p)->version_ihl = 0x4f;
	p.m.data_len = sizeof(struct rte_ether_hdr) + 59;
	reject_both(&p, protocol);
	const unsigned lengths[] = {0, 19, 65535};
	for (unsigned i = 0; i < RTE_DIM(lengths); i++) {
		make_packet(&p, protocol, 5);
		ip4(&p)->total_length = rte_cpu_to_be_16(lengths[i]);
		reject_both(&p, protocol);
	}
	make_packet(&p, protocol, 5);
	p.m.pkt_len--;
	p.m.data_len--;
	reject_both(&p, protocol);
	make_packet(&p, protocol, 5);
	ip4(&p)->total_length = rte_cpu_to_be_16(20); /* no L4 bytes */
	assert(!check_l4(&p, protocol));
	make_packet(&p, protocol, 5);
	ip4(&p)->total_length = rte_cpu_to_be_16(20 + 7); /* short UDP/TCP */
	assert(!check_l4(&p, protocol));
	make_packet(&p, protocol, 5);
	ip4(&p)->next_proto_id = IPPROTO_ICMP;
	assert(!check_l4(&p, protocol));
	make_packet(&p, protocol, 5);
	ip4(&p)->fragment_offset = rte_cpu_to_be_16(RTE_IPV4_HDR_MF_FLAG);
	assert(!check_l4(&p, protocol));
	ip4(&p)->fragment_offset = rte_cpu_to_be_16(1);
	assert(!check_l4(&p, protocol));
}

static void zero_and_transport_lengths(void)
{
	struct packet p;
	make_packet(&p, IPPROTO_UDP, 5);
	struct rte_udp_hdr *udp = l4(&p);
	udp->dgram_cksum = 0;
	p.bytes[p.m.pkt_len - 1] ^= 1;
	assert(check_l4(&p, IPPROTO_UDP)); /* RFC 768, even with arbitrary payload */
	p.m.ol_flags = RTE_MBUF_F_RX_L4_CKSUM_BAD;
	assert(!check_l4(&p, IPPROTO_UDP));
	p.m.ol_flags = 0;
	udp->dgram_len = rte_cpu_to_be_16(7);
	assert(!check_l4(&p, IPPROTO_UDP));
	udp->dgram_len = rte_cpu_to_be_16(32);
	assert(!check_l4(&p, IPPROTO_UDP));

	make_packet(&p, IPPROTO_TCP, 5);
	struct rte_tcp_hdr *tcp = l4(&p);
	assert(tcp->cksum);
	tcp->cksum = 0;
	assert(!check_l4(&p, IPPROTO_TCP)); /* zero is not a TCP bypass */
	/* A mathematically valid TCP checksum can itself be zero. Find one
	 * using DPDK generation, then verify that zero still receives full checking. */
	unsigned word;
	for (word = 0; word <= UINT16_MAX; word++) {
		tcp->tcp_urp = rte_cpu_to_be_16(word);
		if (!rte_ipv4_udptcp_cksum(ip4(&p), tcp))
			break;
	}
	assert(word <= UINT16_MAX);
	assert(check_l4(&p, IPPROTO_TCP));
	p.bytes[p.m.pkt_len - 1] ^= 1;
	assert(!check_l4(&p, IPPROTO_TCP));
	make_packet(&p, IPPROTO_TCP, 5);
	tcp = l4(&p);
	tcp->data_off = 4 << 4;
	assert(!check_l4(&p, IPPROTO_TCP));
	tcp->data_off = 15 << 4;
	assert(!check_l4(&p, IPPROTO_TCP));
	make_packet(&p, IPPROTO_TCP, 5);
	assert(!check_l4(&p, IPPROTO_UDP));
	make_packet(&p, IPPROTO_UDP, 5);
	assert(!check_l4(&p, IPPROTO_TCP));
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "--valid-unknown-syn")) {
		struct packet p;
		make_packet(&p, IPPROTO_TCP, 5);
		unsigned ip_ok = iip_ops_nic_offload_ip4_rx_checksum(&p.m, NULL);
		unsigned tcp_ok = check_l4(&p, IPPROTO_TCP);
		printf("%s: valid UNKNOWN TCP SYN (IPv4=%u, TCP=%u)\n",
			ip_ok && tcp_ok ? "ACCEPT" : "REJECT", ip_ok, tcp_ok);
		return ip_ok && tcp_ok ? 0 : 1;
	}
	assert(argc == 1);
	const uint8_t protocols[] = {IPPROTO_TCP, IPPROTO_UDP};
	const unsigned ihls[] = {5, 6, 15};
	for (unsigned i = 0; i < RTE_DIM(protocols); i++) {
		for (unsigned j = 0; j < RTE_DIM(ihls); j++) {
			states(protocols[i], ihls[j]);
			chains(protocols[i], ihls[j]);
		}
		malformed(protocols[i]);
	}
	zero_and_transport_lengths();
	puts("PASS: extracted RX callbacks, real DPDK checksums/statuses, contiguous RX contract and malformed packets");
	return 0;
}
