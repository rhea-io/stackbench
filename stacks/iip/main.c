/* Modified for StackBench; see upstream.json.
 *
 * Copyright 2023 Kenichi Yasukata
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

#include <errno.h>
#include <rte_common.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_memcpy.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_atomic.h>
#include <rte_cycles.h>
#include <rte_prefetch.h>
#include <rte_lcore.h>
#include <rte_per_lcore.h>
#include <rte_branch_prediction.h>
#include <rte_interrupts.h>
#include <rte_random.h>
#include <rte_debug.h>
#include <rte_ether.h>
#include <rte_ethdev.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <rte_bus_pci.h>
#include <rte_thash.h>

/* A pipelined response burst must fit until NIC completions are reclaimed. */
#define NUM_RX_DESC (1024)
#define NUM_TX_DESC NUM_RX_DESC
#define NUM_NETSTACK_PB (8192)
#define NUM_NETSTACK_TCP_CONN (32768)
#define ETH_RX_BATCH (32)
#define ETH_TX_BATCH (32)
/* Mbufs an embedding application may keep per engine outside PBs and rings. */
#ifndef IIP_DPDK_APP_MBUFS
#define IIP_DPDK_APP_MBUFS (0)
#endif
/* stackbench: whether the ports merge received segments where they can, as
 * upstream does. Off: a descriptor of the RX ring holds one frame, as on every
 * other stack, not up to 64 KiB of them. */
#ifndef IIP_DPDK_RX_LRO
#define IIP_DPDK_RX_LRO (0)
#endif
/* stackbench: the ports' MTU, -m (default RTE_ETHER_MTU, 1500). It also sets
 * the engine's MSS to MTU - 40 (1460, iip's default, at 1500), so the embedder
 * names an assignable MSS as IIP_DPDK_TCP_MSS (the one it defined
 * IIP_CONF_TCP_OPT_MSS as); without it the MSS is iip's compile-time constant
 * and -m above 1500 is refused. 9000 is the largest tested; frames fit the
 * 0xffff mbufs below. */
#define IIP_DPDK_MTU_MAX (9000)
static uint16_t iip_dpdk_mtu = RTE_ETHER_MTU;

static _Atomic uint8_t stat_idx = 0;

struct io_opaque {
	uint16_t portid;
	uint16_t queueid;
	uint16_t socketid;
	struct {
		struct {
			struct rte_mbuf *m[ETH_TX_BATCH];
			uint16_t cnt;
		} tx;
	} eth;
	struct {
		struct {
			uint64_t rx_pkt;
			uint64_t rx_drop;
			uint64_t tx_pkt;
			uint64_t tx_fail;
		} eth;
	} stat[2];
};

static uint32_t ip4_addr_be[RTE_MAX_ETHPORTS];
static struct rte_ether_addr ports_eth_addr[RTE_MAX_ETHPORTS] = { 0 };
static struct rte_eth_conf nic_conf[RTE_MAX_ETHPORTS] = { 0 };
static struct rte_mempool *pktmbuf_pool[RTE_MAX_LCORE] = { 0 };
static struct io_opaque io_opaque[RTE_MAX_LCORE][RTE_MAX_ETHPORTS] = { 0 };
static int32_t __iosub_max_epoll_wait_ms = 0;

static uint16_t helper_ip4_get_connection_affinity(uint16_t protocol, uint32_t local_ip4_be, uint16_t local_port_be, uint32_t peer_ip4_be, uint16_t peer_port_be, void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	{
		uint8_t is_supported = 0;
		switch (protocol) {
		case 6: /* tcp */
			if (nic_conf[iop->portid].rx_adv_conf.rss_conf.rss_hf & RTE_ETH_RSS_TCP)
				is_supported = 1;
			break;
		case 17: /* upd */
			if (nic_conf[iop->portid].rx_adv_conf.rss_conf.rss_hf & RTE_ETH_RSS_UDP)
				is_supported = 1;
			break;
		default:
			break;
		}
		if (!is_supported)
			return UINT16_MAX;
	}
	{
		struct rte_eth_dev_info dev_info = { 0 };
		assert(rte_eth_dev_info_get(iop->portid, &dev_info) >= 0);

		uint8_t rss_key_buf[255] = { 0 };
		struct rte_eth_rss_conf rss_conf = { .rss_key = rss_key_buf, .rss_key_len = sizeof(rss_key_buf), };
		assert(!rte_eth_dev_rss_hash_conf_get(iop->portid, &rss_conf));

		struct rte_eth_rss_reta_entry64 reta_conf[8] = {
			{ .mask = 0xffffffffffffffff, },
			{ .mask = 0xffffffffffffffff, },
			{ .mask = 0xffffffffffffffff, },
			{ .mask = 0xffffffffffffffff, },
			{ .mask = 0xffffffffffffffff, },
			{ .mask = 0xffffffffffffffff, },
			{ .mask = 0xffffffffffffffff, },
			{ .mask = 0xffffffffffffffff, },
		};
		assert(dev_info.reta_size <= 512);
		assert(!rte_eth_dev_rss_reta_query(iop->portid, reta_conf, dev_info.reta_size));

		{
			struct rte_ipv4_tuple input_tuple = {
				.src_addr = ntohl(peer_ip4_be),
				.dst_addr = ntohl(local_ip4_be),
				.dport = ntohs(local_port_be),
				.sport = ntohs(peer_port_be),
			};
			uint32_t idx = rte_softrss((uint32_t *) &input_tuple, RTE_THASH_V4_L4_LEN, rss_conf.rss_key) & ((1 << (31 - __builtin_clz(dev_info.reta_size))) - 1) /* lsb */;
			return reta_conf[idx / RTE_ETH_RETA_GROUP_SIZE].reta[idx % RTE_ETH_RETA_GROUP_SIZE];
		}
	}
}

static uint16_t iip_ops_l2_hdr_len(void *pkt, void *opaque)
{
	{/* unused */
		(void) pkt;
		(void) opaque;
	}
	return sizeof(struct rte_ether_hdr);
}

static uint8_t *iip_ops_l2_hdr_src_ptr(void *pkt, void *opaque)
{
	return ((struct rte_ether_hdr *)(iip_ops_pkt_get_data(pkt, opaque)))->src_addr.addr_bytes;
}

static uint8_t *iip_ops_l2_hdr_dst_ptr(void *pkt, void *opaque)
{
	return ((struct rte_ether_hdr *)(iip_ops_pkt_get_data(pkt, opaque)))->dst_addr.addr_bytes;
}

static uint8_t iip_ops_l2_skip(void *pkt, void *opaque)
{
	{/* unused */
		(void) pkt;
		(void) opaque;
	}
	return 0;
}

static uint16_t iip_ops_l2_ethertype_be(void *pkt, void *opaque)
{
	return ((struct rte_ether_hdr *)(iip_ops_pkt_get_data(pkt, opaque)))->ether_type;
}

static uint16_t iip_ops_l2_addr_len(void *opaque)
{
	{/* unused */
		(void) opaque;
	}
	return 6;
}

static void iip_ops_l2_broadcast_addr(uint8_t bc_mac[], void *opaque)
{
	{/* unused */
		(void) opaque;
	}
	memset(bc_mac, 0xff, 6);
}

static void iip_ops_l2_hdr_craft(void *pkt, uint8_t src[], uint8_t dst[], uint16_t ethertype_be, void *opaque)
{
	struct rte_ether_hdr *ethh = (struct rte_ether_hdr *) iip_ops_pkt_get_data(pkt, opaque);
	memcpy(ethh->src_addr.addr_bytes, src, 6);
	memcpy(ethh->dst_addr.addr_bytes, dst, 6);
	ethh->ether_type = ethertype_be;
}

static uint8_t iip_ops_arp_lhw(void *opaque)
{
	{/* unused */
		(void) opaque;
	}
	return 6;
}

static uint8_t iip_ops_arp_lproto(void *opaque)
{
	{/* unused */
		(void) opaque;
	}
	return 4;
}

static void *iip_ops_pkt_alloc(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	assert(pktmbuf_pool[iop->socketid]);
	return rte_pktmbuf_alloc(pktmbuf_pool[iop->socketid]);
}

static void iip_ops_pkt_free(void *pkt, void *opaque __attribute__((unused)))
{
	rte_pktmbuf_free((struct rte_mbuf *) pkt);
}

static void *iip_ops_pkt_get_data(void *pkt, void *opaque __attribute__((unused)))
{
	return rte_pktmbuf_mtod((struct rte_mbuf *) pkt, void *);
}

static uint16_t iip_ops_pkt_get_len(void *pkt, void *opaque __attribute__((unused)))
{
	return rte_pktmbuf_data_len((struct rte_mbuf *) pkt);
}

static void iip_ops_pkt_set_len(void *pkt, uint16_t len, void *opaque __attribute__((unused)))
{
	assert(pkt);
	rte_pktmbuf_data_len((struct rte_mbuf *) pkt) = len;
}

static void iip_ops_pkt_increment_head(void *pkt, uint16_t len, void *opaque __attribute__((unused)))
{
	assert(pkt);
	rte_pktmbuf_adj((struct rte_mbuf *) pkt, len);
}

static void iip_ops_pkt_decrement_tail(void *pkt, uint16_t len, void *opaque __attribute__((unused)))
{
	assert(pkt);
	rte_pktmbuf_trim((struct rte_mbuf *) pkt, len);
}

static void *iip_ops_pkt_clone(void *pkt, void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	assert(pktmbuf_pool[iop->socketid]);
	assert(pkt);
	return rte_pktmbuf_clone((struct rte_mbuf *) pkt, pktmbuf_pool[iop->socketid]);
}

static void iip_ops_pkt_scatter_gather_chain_append(void *pkt_head, void *pkt_tail, void *opaque __attribute__((unused)))
{
	assert(!rte_pktmbuf_chain((struct rte_mbuf *) pkt_head, (struct rte_mbuf *) pkt_tail));
}

static void *iip_ops_pkt_scatter_gather_chain_get_next(void *pkt_head, void *opaque __attribute__((unused)))
{
	return ((struct rte_mbuf *) pkt_head)->next;
}

static void iip_ops_l2_flush(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	if (iop->eth.tx.cnt) {
		uint16_t cnt = rte_eth_tx_burst(iop->portid, iop->queueid, iop->eth.tx.m, rte_eth_tx_prepare(iop->portid, iop->queueid, iop->eth.tx.m, iop->eth.tx.cnt));
		if (cnt != iop->eth.tx.cnt) {
			//printf("tx failed: %u %u\n", cnt, iop->eth.tx.cnt);
			{
				struct rte_eth_stats s;
				assert(!rte_eth_stats_get(iop->portid, &s));
				if (s.oerrors) {
					printf("output error %lu\n", s.oerrors);
					assert(!rte_eth_stats_reset(iop->portid));
				}
			}
			{
				uint16_t i;
				for (i = cnt; i < iop->eth.tx.cnt; i++)
					rte_pktmbuf_free(iop->eth.tx.m[i]);
			}
		}
		iop->stat[stat_idx].eth.tx_pkt += cnt;
		iop->stat[stat_idx].eth.tx_fail += iop->eth.tx.cnt - cnt;
		iop->eth.tx.cnt = 0;
	}
}

static void iip_ops_l2_push(void *_m, void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	rte_pktmbuf_pkt_len((struct rte_mbuf *) _m) = 0;
	{
		struct rte_mbuf *m = (struct rte_mbuf *) _m;
		while (m) {
			rte_pktmbuf_pkt_len((struct rte_mbuf *) _m) += rte_pktmbuf_data_len(m);
			m = m->next;
		}
	}
	iop->eth.tx.m[iop->eth.tx.cnt++] = (struct rte_mbuf *) _m;
	if (iop->eth.tx.cnt == ETH_TX_BATCH)
		iip_ops_l2_flush(opaque);
}

static uint8_t iip_ops_nic_feature_offload_tx_scatter_gather(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_MULTI_SEGS ? 1 : 0);
}

static uint8_t iip_ops_nic_feature_offload_rx_checksum(void *opaque, uint64_t offload)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].rxmode.offloads & offload ? 1 : 0);
}

static uint8_t iip_ops_nic_feature_offload_ip4_rx_checksum(void *opaque)
{
	return iip_ops_nic_feature_offload_rx_checksum(opaque, RTE_ETH_RX_OFFLOAD_IPV4_CKSUM);
}

static uint8_t iip_ops_nic_feature_offload_ip4_tx_checksum(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM ? 1 : 0);
}

static const struct rte_ipv4_hdr *iip_dpdk_rx_ipv4_header(const struct rte_mbuf *m)
{
	const uint32_t l2_len = sizeof(struct rte_ether_hdr);
	if (rte_pktmbuf_data_len(m) < l2_len + sizeof(struct rte_ipv4_hdr)
			|| rte_pktmbuf_pkt_len(m) < l2_len + sizeof(struct rte_ipv4_hdr))
		return NULL;
	const struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, const struct rte_ether_hdr *);
	if (eth->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))
		return NULL;
	const struct rte_ipv4_hdr *ip = rte_pktmbuf_mtod_offset(m, const struct rte_ipv4_hdr *, l2_len);
	uint16_t ihl = rte_ipv4_hdr_len(ip);
	uint16_t len = rte_be_to_cpu_16(ip->total_length);
	if ((ip->version_ihl >> 4) != 4 || ihl < sizeof(*ip)
			|| l2_len + ihl > rte_pktmbuf_data_len(m) || len < ihl
			|| l2_len + len > rte_pktmbuf_data_len(m)
			|| l2_len + len > rte_pktmbuf_pkt_len(m))
		return NULL;
	return ip;
}

static uint8_t iip_ops_nic_offload_ip4_rx_checksum(void *m, void *opaque __attribute__((unused)))
{
	/* NONE includes GOOD: integrity was verified even if the field differs. */
	if (((struct rte_mbuf *) m)->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_GOOD)
		return 1;
	if (((struct rte_mbuf *) m)->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_BAD)
		return 0;
	const struct rte_ipv4_hdr *ip = iip_dpdk_rx_ipv4_header(m);
	return ip && rte_ipv4_cksum(ip) == 0;
}

static inline uint8_t iip_dpdk_rx_l4_checksum(struct rte_mbuf *m, uint8_t protocol)
{
	/* Keep hardware GOOD/NONE on the original one-bit fast path. */
	if (m->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_GOOD)
		return 1;
	if (m->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_BAD)
		return 0;
	const struct rte_ipv4_hdr *ip = iip_dpdk_rx_ipv4_header(m);
	if (!ip || ip->next_proto_id != protocol
			|| (ip->fragment_offset & rte_cpu_to_be_16(RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK)))
		return 0;
	uint16_t l4_off = sizeof(struct rte_ether_hdr) + rte_ipv4_hdr_len(ip);
	uint16_t l4_len = rte_be_to_cpu_16(ip->total_length) - rte_ipv4_hdr_len(ip);
	if (protocol == IPPROTO_UDP) {
		if (l4_len < sizeof(struct rte_udp_hdr)
				|| l4_off + sizeof(struct rte_udp_hdr) > rte_pktmbuf_data_len(m))
			return 0;
		const struct rte_udp_hdr *udp = rte_pktmbuf_mtod_offset(m, const struct rte_udp_hdr *, l4_off);
		if (rte_be_to_cpu_16(udp->dgram_len) != l4_len)
			return 0;
		/* RFC 768: zero means no IPv4 UDP checksum (DPDK caller check). */
		if (!udp->dgram_cksum)
			return 1;
	} else {
		if (l4_len < sizeof(struct rte_tcp_hdr)
				|| l4_off + sizeof(struct rte_tcp_hdr) > rte_pktmbuf_data_len(m))
			return 0;
		const struct rte_tcp_hdr *tcp = rte_pktmbuf_mtod_offset(m, const struct rte_tcp_hdr *, l4_off);
		if ((tcp->data_off >> 4) * 4 < sizeof(*tcp) || (tcp->data_off >> 4) * 4 > l4_len)
			return 0;
	}
	return rte_ipv4_udptcp_cksum_verify(ip,
		rte_pktmbuf_mtod_offset(m, const void *, l4_off)) == 0;
}

static uint8_t iip_ops_nic_offload_tcp_rx_checksum(void *m, void *opaque __attribute__((unused)))
{
	return iip_dpdk_rx_l4_checksum(m, IPPROTO_TCP);
}

static uint8_t iip_ops_nic_offload_udp_rx_checksum(void *m, void *opaque __attribute__((unused)))
{
	return iip_dpdk_rx_l4_checksum(m, IPPROTO_UDP);
}

static inline void iip_dpdk_tx_ipv4_metadata(struct rte_mbuf *m, void *opaque)
{
	m->ol_flags |= RTE_MBUF_F_TX_IPV4;
	m->l2_len = sizeof(struct rte_ether_hdr);
	m->l3_len = (PB_IP4(rte_pktmbuf_mtod(m, uint8_t *))->vl & 0x0f) * 4;
}

static void iip_ops_nic_offload_ip4_tx_checksum_mark(void *m, void *opaque __attribute__((unused)))
{
	iip_dpdk_tx_ipv4_metadata(m, opaque);
	((struct rte_mbuf *) m)->ol_flags |= RTE_MBUF_F_TX_IP_CKSUM;
}

static uint8_t iip_ops_nic_feature_offload_tcp_rx_checksum(void *opaque)
{
	return iip_ops_nic_feature_offload_rx_checksum(opaque, RTE_ETH_RX_OFFLOAD_TCP_CKSUM);
}

static uint8_t iip_ops_nic_feature_offload_tcp_tx_checksum(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_TCP_CKSUM ? 1 : 0);
}

static uint8_t iip_ops_nic_feature_offload_tcp_tx_tso(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_TCP_TSO ? 1 : 0);
}

static void iip_ops_nic_offload_tcp_tx_checksum_mark(void *m, void *opaque __attribute__((unused)))
{
	iip_dpdk_tx_ipv4_metadata(m, opaque);
	((struct rte_mbuf *) m)->ol_flags |= RTE_MBUF_F_TX_TCP_CKSUM;
}

static void iip_ops_nic_offload_tcp_tx_tso_mark(void *m, void *opaque)
{
	/* stackbench: segment at the port MTU (-m), not a fixed 1500. */
	if (iip_dpdk_mtu - (PB_IP4(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *))->vl & 0x0f) * 4 - PB_TCP_HDR_LEN(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *)) * 4 < PB_TCP_PAYLOAD_LEN(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *))) {
		((struct rte_mbuf *) m)->ol_flags |= RTE_MBUF_F_TX_TCP_SEG;
		((struct rte_mbuf *) m)->l4_len = PB_TCP_HDR_LEN(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *)) * 4;
		assert(((struct rte_mbuf *) m)->ol_flags == (RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_TCP_CKSUM | RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_IPV4));
		assert(((struct rte_mbuf *) m)->l2_len == sizeof(struct rte_ether_hdr));
		assert(((struct rte_mbuf *) m)->l3_len == (PB_IP4(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *))->vl & 0x0f) * 4);
		((struct rte_mbuf *) m)->tso_segsz = iip_dpdk_mtu - (PB_IP4(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *))->vl & 0x0f) * 4 - PB_TCP_HDR_LEN(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *)) * 4;
	}
}

static uint8_t iip_ops_nic_feature_offload_udp_rx_checksum(void *opaque)
{
	return iip_ops_nic_feature_offload_rx_checksum(opaque, RTE_ETH_RX_OFFLOAD_UDP_CKSUM);
}

static uint8_t iip_ops_nic_feature_offload_udp_tx_checksum(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_UDP_CKSUM ? 1 : 0);
}

static uint8_t iip_ops_nic_feature_offload_udp_tx_tso(void *opaque __attribute__((unused)))
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_UDP_TSO ? 1 : 0);
}

static void iip_ops_nic_offload_udp_tx_checksum_mark(void *m, void *opaque __attribute__((unused)))
{
	iip_dpdk_tx_ipv4_metadata(m, opaque);
	((struct rte_mbuf *) m)->ol_flags |= RTE_MBUF_F_TX_UDP_CKSUM;
}

static void iip_ops_nic_offload_udp_tx_tso_mark(void *m, void *opaque __attribute__((unused)))
{
	/* stackbench: segment at the port MTU (-m), not a fixed 1500. */
	if (iip_dpdk_mtu - (PB_IP4(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *))->vl & 0x0f) * 4 - sizeof(struct iip_udp_hdr) < PB_UDP_PAYLOAD_LEN(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *))) {
		((struct rte_mbuf *) m)->ol_flags |= RTE_MBUF_F_TX_UDP_SEG;
		((struct rte_mbuf *) m)->l4_len = sizeof(struct iip_udp_hdr);
		((struct rte_mbuf *) m)->tso_segsz = iip_dpdk_mtu - (PB_IP4(rte_pktmbuf_mtod((struct rte_mbuf *) m, uint8_t *))->vl & 0x0f) * 4 - sizeof(struct iip_udp_hdr);
	}
}

/* Include-local seam: one stable engine per enabled EAL lcore, including main. */
struct iip_dpdk_engine {
	void *workspace;
	void *opaque[3];
	unsigned lcore_id;
	uint16_t queue_id;
};

static uint8_t iip_dpdk_engine_active[RTE_MAX_LCORE];

static void iip_dpdk_engine_init(struct iip_dpdk_engine *engine, void *app_global)
{
	uint16_t core_idx = rte_lcore_index(rte_lcore_id());
	assert(engine && !engine->workspace);
	assert(rte_lcore_id() < RTE_MAX_LCORE && !iip_dpdk_engine_active[rte_lcore_id()]);
	assert(rte_lcore_is_enabled(rte_lcore_id()));
	engine->lcore_id = rte_lcore_id();
	engine->queue_id = core_idx;
	{ /* set queue id */
		unsigned sid = rte_lcore_to_socket_id(rte_lcore_id());
		uint16_t portid;
		RTE_ETH_FOREACH_DEV(portid) {
			assert(sid < RTE_MAX_LCORE && pktmbuf_pool[sid]);
			io_opaque[core_idx][portid].portid = portid;
			io_opaque[core_idx][portid].queueid = core_idx;
			io_opaque[core_idx][portid].socketid = sid;
		}
	}
	if (__iosub_max_epoll_wait_ms) { /* enable rx interrupt */
		uint16_t portid;
		RTE_ETH_FOREACH_DEV(portid)
			assert(!rte_eth_dev_rx_intr_ctl_q(portid, core_idx, RTE_EPOLL_PER_THREAD, RTE_INTR_EVENT_ADD, NULL));
	}
	{
		void *workspace = rte_zmalloc(NULL, iip_workspace_size(), 8);
		assert(workspace);
		{ /* allocate and associate memory for packet representation structure */
			uint32_t i;
			for (i = 0; i < NUM_NETSTACK_PB; i++) {
				void *p = rte_zmalloc(NULL, iip_pb_size(), 8);
				assert(p);
				iip_add_pb(workspace, p);
			}
		}
		{ /* allocate and associate memory for  tcp connection */
			uint32_t i;
			for (i = 0; i < NUM_NETSTACK_TCP_CONN; i++) {
				void *conn = rte_zmalloc(NULL, iip_tcp_conn_size(), 8);
				assert(conn);
				iip_add_tcp_conn(workspace, conn);
			}
		}
		engine->workspace = workspace;
	}
	engine->opaque[0] = &io_opaque[core_idx];
	engine->opaque[1] = app_global;
	engine->opaque[2] = __app_thread_init(engine->workspace, core_idx, engine->opaque);
	iip_dpdk_engine_active[engine->lcore_id] = 1;
}

static uint64_t iip_dpdk_poll(struct iip_dpdk_engine *engine, uint32_t *next_us)
{
	assert(engine && engine->workspace && engine->lcore_id == rte_lcore_id());
	assert(next_us);
	void *workspace = engine->workspace;
	void **opaque = engine->opaque;
	uint16_t core_idx = engine->queue_id;
	uint64_t total_rx_cnt = 0;
	*next_us = (__iosub_max_epoll_wait_ms < 0 ? UINT32_MAX : __iosub_max_epoll_wait_ms * 1000U);
	{
		uint16_t portid;
		RTE_ETH_FOREACH_DEV(portid) {
			opaque[0] = (void *) &io_opaque[core_idx][portid];
			{
				struct rte_mbuf *m[ETH_RX_BATCH];
				uint16_t cnt = rte_eth_rx_burst(portid, core_idx, m, ETH_RX_BATCH);
				total_rx_cnt += cnt;
				io_opaque[core_idx][portid].stat[stat_idx].eth.rx_pkt += cnt;
				{
					uint32_t _next_us;
					iip_run(workspace, ports_eth_addr[portid].addr_bytes,
							ip4_addr_be[portid], (void **) m, cnt, &_next_us, opaque);
					*next_us = _next_us < *next_us ? _next_us : *next_us;
				}
			}
			{
				uint32_t _next_us;
				__app_loop(workspace, ports_eth_addr[portid].addr_bytes, ip4_addr_be[portid], &_next_us, opaque);
				*next_us = _next_us < *next_us ? _next_us : *next_us;
			}
		}
	}
	return total_rx_cnt;
}

/* Quiescent-only: no abort/drain exists in the native protocol engine. */
static int __attribute__((unused)) iip_dpdk_engine_destroy(struct iip_dpdk_engine *engine)
{
	if (!engine)
		return -EINVAL;
	if (!engine->workspace)
		return 0;
	if (engine->lcore_id != rte_lcore_id())
		return -EINVAL;
	struct workspace *s = engine->workspace;
	if (s->tcp.conns[0] || s->tcp.closed_conns[0] || s->queue.ip4_rx_fragment[0]
			|| s->pool.p_cnt != NUM_NETSTACK_PB)
		return -EBUSY;
	for (unsigned i = 0; i < IIP_CONF_TCP_CONN_HT_SIZE; i++)
		if (s->tcp.conns_ht[i][0])
			return -EBUSY;
	/* Shutdown-only scans; no allocation registry or steady-state work. */
	unsigned n = 0;
	struct pb *p;
	for (p = s->pool.p[0]; p; p = p->next[0])
		n++;
	if (n != NUM_NETSTACK_PB)
		return -EBUSY;
	n = 0;
	struct iip_tcp_conn *conn;
	for (conn = s->pool.conn[0]; conn; conn = conn->next[0])
		n++;
	if (n != NUM_NETSTACK_TCP_CONN)
		return -EBUSY;

	uint16_t portid;
	RTE_ETH_FOREACH_DEV(portid) {
		engine->opaque[0] = &io_opaque[engine->queue_id][portid];
		iip_ops_l2_flush(engine->opaque);
		if (__iosub_max_epoll_wait_ms)
			assert(!rte_eth_dev_rx_intr_ctl_q(portid, engine->queue_id,
					RTE_EPOLL_PER_THREAD, RTE_INTR_EVENT_DEL, NULL));
	}
	while ((p = s->pool.p[0])) {
		s->pool.p[0] = p->next[0];
		rte_free(p);
	}
	while ((conn = s->pool.conn[0])) {
		s->pool.conn[0] = conn->next[0];
		rte_free(conn);
	}
	rte_free(s);
	iip_dpdk_engine_active[engine->lcore_id] = 0;
	memset(engine, 0, sizeof(*engine));
	return 0;
}

/* Main-lcore only, after owners destroyed engines and workers were joined.
 * Stop/close ports before checking pools: RX/TX rings still hold buffers
 * even when every engine is quiescent. Never free pools that still have
 * application- or driver-owned buffers after this teardown. */
static int __attribute__((unused)) iip_dpdk_cleanup(void)
{
	if (rte_lcore_id() != rte_get_main_lcore())
		return -EINVAL;
	for (unsigned i = 0; i < RTE_MAX_LCORE; i++) {
		if (iip_dpdk_engine_active[i])
			return -EBUSY;
	}
	uint16_t portid;
	RTE_ETH_FOREACH_DEV(portid) {
		int ret = rte_eth_dev_stop(portid);
		if (ret)
			return ret;
		ret = rte_eth_dev_close(portid);
		if (ret)
			return ret;
	}
	for (unsigned i = 0; i < RTE_MAX_LCORE; i++) {
		if (pktmbuf_pool[i] && !rte_mempool_full(pktmbuf_pool[i]))
			return -EBUSY;
		if (pktmbuf_pool[i]) {
			rte_mempool_free(pktmbuf_pool[i]);
			pktmbuf_pool[i] = NULL;
		}
	}
	return rte_eal_cleanup();
}

/* Original benchmark loop, including its interrupt wait/statistics/stop policy. */
static int lcore_thread_fn(void *app_global)
{
	struct iip_dpdk_engine engine = { 0 };
	iip_dpdk_engine_init(&engine, app_global);
	uint16_t core_idx = engine.queue_id;
	void **opaque = engine.opaque;
	uint64_t prev_print = 0;
	do {
		uint32_t next_us;
		uint64_t total_rx_cnt = iip_dpdk_poll(&engine, &next_us);
		{
			if (!total_rx_cnt && next_us) {
				{
					uint16_t portid;
					RTE_ETH_FOREACH_DEV(portid)
						assert(!rte_eth_dev_rx_intr_enable(portid, core_idx));
				}
				{
					struct rte_epoll_event ev;
					(void) rte_epoll_wait(RTE_EPOLL_PER_THREAD, &ev, 1, ((next_us == UINT32_MAX) ? __iosub_max_epoll_wait_ms : (int32_t)(next_us / 1000U)));
				}
				{
					uint16_t portid;
					RTE_ETH_FOREACH_DEV(portid)
						rte_eth_dev_rx_intr_disable(portid, core_idx);
				}
			}
		}
		if (!core_idx) {
			struct timespec ts;
			assert(!clock_gettime(CLOCK_REALTIME, &ts));
			if (prev_print + 1000000000UL < ts.tv_sec * 1000000000UL + ts.tv_nsec) {
#if 0
				stat_idx = (stat_idx ? 0 : 1);
				asm volatile ("" ::: "memory");
				{
					uint16_t portid;
					RTE_ETH_FOREACH_DEV(portid) {
						{
							uint64_t total_rx = 0, total_tx = 0;
							struct rte_eth_stats s;
							assert(!rte_eth_stats_get(portid, &s));
							assert(!rte_eth_stats_reset(portid));
							{
								uint16_t i;
								for (i = 0; i < rte_lcore_count(); i++) {
									printf("\x1b[33mport[%u]:queue[%u]: rx %lu drop %lu tx %lu fail %lu (rx-error %lu, rx-nobuf %lu tx-error %lu)\n\x1b[39m",
											portid, i,
											io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.rx_pkt,
											io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.rx_drop,
											io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.tx_pkt,
											io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.tx_fail,
											s.ierrors,
											s.rx_nombuf,
											s.oerrors);
									total_rx += io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.rx_pkt;
									total_tx += io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.tx_pkt;
									memset(&io_opaque[i][portid].stat[stat_idx ? 0 : 1], 0, sizeof(io_opaque[i][portid].stat[stat_idx ? 0 : 1]));
								}
							}
							printf("\x1b[33meth total: rx %lu tx %lu\n\x1b[39m", total_rx, total_tx);
						}
					}
				}
#endif
				prev_print = ts.tv_sec * 1000000000UL + ts.tv_nsec;
			}
		}
	} while (!__app_should_stop(opaque));
	return 0;
}

/* Startup-only native options; argc/argv remain the post-EAL vector. */
static void iip_dpdk_parse_args(int argc, char *const *argv)
{
	{ /* parse arguments */
		int ch;
		/* GNU full reset: do not inherit application getopt state or nextchar. */
		optind = 0;
		iip_dpdk_mtu = RTE_ETHER_MTU;
		while ((ch = getopt(argc, argv, "a:e:m:")) != -1) {
			switch (ch) {
				case 'a':
					{ /* format: portid,address (e.g., 1,192.168.0.1 */
						char tmpbuf[64] = { 0 };
						size_t l = strlen(optarg);
						assert(l < (sizeof(tmpbuf) - 1));
						memcpy(tmpbuf, optarg, l);
						{
							size_t i;
							for (i = 0; i < l; i++) {
								if (tmpbuf[i] == ',') {
									tmpbuf[i] = '\0';
									break;
								}
							}
							assert(i != 0 && i != l);
							{
								uint16_t portid = atoi(&tmpbuf[0]);
								assert(portid < RTE_MAX_ETHPORTS);
								assert(inet_pton(AF_INET, &tmpbuf[i + 1], &ip4_addr_be[portid]) == 1);
								printf("port[%u]: local ip %u.%u.%u.%u\n",
										portid,
										(ip4_addr_be[portid] >>  0) & 0x0ff,
										(ip4_addr_be[portid] >>  8) & 0x0ff,
										(ip4_addr_be[portid] >> 16) & 0x0ff,
										(ip4_addr_be[portid] >> 24) & 0x0ff);
							}
						}
					}
					break;
				case 'e':
					assert(sscanf(optarg, "%d", &__iosub_max_epoll_wait_ms) == 1);
					break;
				case 'm': /* stackbench: port MTU */
					{
						char *end;
						errno = 0;
						unsigned long mtu = strtoul(optarg, &end, 10);
						if (errno || *optarg < '0' || *optarg > '9' || *end || mtu < RTE_ETHER_MTU || mtu > IIP_DPDK_MTU_MAX) {
							fprintf(stderr, "iip: -m %s: the MTU must be %u to %u\n", optarg, RTE_ETHER_MTU, IIP_DPDK_MTU_MAX);
							abort();
						}
						iip_dpdk_mtu = (uint16_t) mtu;
					}
					break;
				default:
					assert(0);
					break;
			}
		}
	}
#ifdef IIP_DPDK_TCP_MSS
	IIP_DPDK_TCP_MSS = iip_dpdk_mtu - 40U; /* stackbench: 1460 at 1500, iip's default */
#else
	if (iip_dpdk_mtu != RTE_ETHER_MTU) {
		fprintf(stderr, "iip: -m %u: this build's MSS is compile-time; only 1500 is supported\n", iip_dpdk_mtu);
		abort();
	}
#endif
}

static void iip_dpdk_init(int *argcp, char *const **argvp)
{
	int argc = *argcp;
	char *const *argv = *argvp;
	{ /* dpdk init */
		int ret;
		assert((ret = rte_eal_init(argc, (char **) argv)) >= 0);
		argc -= ret;
		argv += ret;
	}

	assert(0 < rte_eth_dev_count_avail());

	iip_dpdk_parse_args(argc, argv);

	{
		uint32_t socket_lcores[RTE_MAX_LCORE] = { 0 };
		unsigned lcore_id;
		RTE_LCORE_FOREACH(lcore_id) {
			unsigned sid = rte_lcore_to_socket_id(lcore_id);
			assert(sid < RTE_MAX_LCORE);
			socket_lcores[sid]++;
		}
		for (unsigned sid = 0; sid < RTE_MAX_LCORE; sid++) {
			if (!socket_lcores[sid])
				continue;
			printf("create mbuf pool for socket %u (%u lcores)\n", sid, socket_lcores[sid]);
			char mempool_name[32] = { 0 };
			snprintf(mempool_name, sizeof(mempool_name), "mem-%u", sid);
			/* A retained TCP PB can own both a header and payload mbuf;
			 * transmission clones both segments while the originals stay
			 * alive until ACK. Budget these concurrent objects for every
			 * engine, plus NIC ring ownership. Taking max(rings, PBs)
			 * allowed a valid queued burst to exhaust the pool before TX
			 * could allocate its clones. The application's own bounded holdings
			 * are added per engine. This is startup capacity only. */
			uint32_t ring_mbufs = rte_eth_dev_count_avail() * socket_lcores[sid]
					* (NUM_RX_DESC + NUM_TX_DESC) * 2;
			uint32_t owner_mbufs = NUM_NETSTACK_PB * socket_lcores[sid] * 4;
			uint32_t app_mbufs = IIP_DPDK_APP_MBUFS * socket_lcores[sid];
			uint32_t nb_mbufs = ring_mbufs + owner_mbufs + app_mbufs;
			printf("mbuf pool for socket %u: %u entries\n", sid, nb_mbufs);
			assert((pktmbuf_pool[sid] = rte_pktmbuf_pool_create(mempool_name,
							nb_mbufs,
							512, 0,
							0xffff /* large buffer */,
							sid)) != NULL);
		}
	}

	{ /* dpdk interface init */
		uint32_t num_queue = rte_lcore_count();
		{
			uint16_t portid;
			RTE_ETH_FOREACH_DEV(portid) {
				uint16_t nb_rxd = NUM_RX_DESC;
				uint16_t nb_txd = NUM_TX_DESC;
				struct rte_eth_dev_info dev_info = { 0 };
				assert(rte_eth_dev_info_get(portid, &dev_info) >= 0);

				printf("driver: %s\n", dev_info.driver_name);
				printf("max queue rx %u tx %u\n", dev_info.max_rx_queues, dev_info.max_tx_queues);
				assert(num_queue <= dev_info.max_rx_queues);
				assert(num_queue <= dev_info.max_tx_queues);
				printf("MTU: min %u max %u\n", dev_info.min_mtu, dev_info.max_mtu);
				assert(nic_conf[portid].rxmode.max_lro_pkt_size < dev_info.max_mtu);

				/* stackbench: 0 (ethdev's min(max_mtu, 1500)) unless -m raised it. */
				if (iip_dpdk_mtu > RTE_ETHER_MTU)
					nic_conf[portid].rxmode.mtu = iip_dpdk_mtu;
				if (__iosub_max_epoll_wait_ms)
					nic_conf[portid].intr_conf.rxq = 1;
				nic_conf[portid].rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
				nic_conf[portid].txmode.mq_mode = RTE_ETH_MQ_TX_NONE;

				if (!strncmp(dev_info.driver_name, "net_tap", strlen("net_tap")))
					printf("we do not employ offloading features of a tap device\n");
				else {
					{
						printf("RSS TCP: ");
						if (dev_info.flow_type_rss_offloads & RTE_ETH_RSS_TCP) {
							nic_conf[portid].rx_adv_conf.rss_conf.rss_hf |= RTE_ETH_RSS_TCP & dev_info.flow_type_rss_offloads;
							printf("ok (nic feature %lx tcp-rss-all %lx)\n", dev_info.flow_type_rss_offloads, RTE_ETH_RSS_TCP);
						} else printf("no\n"); /* TODO: software-based RSS */
					}
					{
						printf("RSS UDP: ");
						if (dev_info.flow_type_rss_offloads & RTE_ETH_RSS_UDP) {
							nic_conf[portid].rx_adv_conf.rss_conf.rss_hf |= RTE_ETH_RSS_UDP & dev_info.flow_type_rss_offloads;
							printf("ok (nic feature %lx udp-rss-all %lx)\n", dev_info.flow_type_rss_offloads, RTE_ETH_RSS_TCP);
						} else printf("no\n"); /* TODO: software-based RSS */
					}
					if (nic_conf[portid].rx_adv_conf.rss_conf.rss_hf)
						nic_conf[portid].rxmode.offloads |= dev_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_RSS_HASH;
					{
						printf("RX checksum: ");
						if (dev_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_CHECKSUM) {
							nic_conf[portid].rxmode.offloads |= RTE_ETH_RX_OFFLOAD_CHECKSUM & dev_info.rx_offload_capa;
							printf("ok\n");
						} else printf("no\n");
					}
					{
						printf("RX LRO: ");
#if IIP_DPDK_RX_LRO
						if (dev_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TCP_LRO) {
							nic_conf[portid].rxmode.offloads |= RTE_ETH_RX_OFFLOAD_TCP_LRO;
							nic_conf[portid].rxmode.max_lro_pkt_size = dev_info.max_lro_pkt_size;
							printf("ok (max lro pkt size %u)\n", nic_conf[portid].rxmode.max_lro_pkt_size);
						} else printf("no\n");
#else
						printf("off\n");
#endif
					}
					{
						printf("TX multi-seg: ");
						if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) {
							nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
							printf("ok\n");
						} else printf("no\n");
					}
					{
						printf("TX IPv4 checksum: ");
						if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) {
							nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
							printf("ok\n");
						} else printf("no\n");
					}
					{
						printf("TX TCP checksum: ");
						if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) {
							nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
							printf("ok\n");
						} else printf("no\n");
					}
					{
						printf("TX TCP TSO: ");
						if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_TSO) {
							nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_TCP_TSO;
							printf("ok\n");
						} else printf("no\n");
					}
					{
						printf("TX UDP checksum: ");
						if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) {
							nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_UDP_CKSUM;
							printf("ok\n");
						} else printf("no\n");
					}
					{
						printf("TX UDP TSO: ");
						if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_UDP_TSO) {
							nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_UDP_TSO;
							printf("ok\n");
						} else printf("no\n");
					}
				}

				assert(rte_eth_dev_configure(portid, num_queue, num_queue, &nic_conf[portid]) >= 0);
				assert(rte_eth_dev_adjust_nb_rx_tx_desc(portid, &nb_rxd, &nb_txd) >= 0);

				printf("configuring port %u with %d queues (tx %u rx %u)\n", portid, num_queue, nb_txd, nb_rxd);
				{
					unsigned lcore_id;
					RTE_LCORE_FOREACH(lcore_id) {
						uint16_t q = rte_lcore_index(lcore_id);
						unsigned sid = rte_lcore_to_socket_id(lcore_id);
						assert(sid < RTE_MAX_LCORE && pktmbuf_pool[sid]);
						assert(rte_eth_rx_queue_setup(portid, q, nb_rxd,
									rte_eth_dev_socket_id(portid),
									&dev_info.default_rxconf,
									pktmbuf_pool[sid]) >= 0);
						assert(rte_eth_tx_queue_setup(portid, q, nb_txd,
									rte_eth_dev_socket_id(portid),
									&dev_info.default_txconf) >= 0);
					}
				}
				/* start interface */
				assert(rte_eth_dev_start(portid) >= 0);
				assert(rte_eth_promiscuous_enable(portid) >= 0);

				{ /* stackbench: what the port runs with, as its driver tells it (one that can't: as set up above) */
					struct rte_eth_rxq_info rxq = { .nb_desc = nb_rxd, .conf.offloads = nic_conf[portid].rxmode.offloads, };
					struct rte_eth_txq_info txq = { .nb_desc = nb_txd, };
					struct rte_mempool *pool = pktmbuf_pool[rte_lcore_to_socket_id(rte_lcore_id())];
					int ret = rte_eth_rx_queue_info_get(portid, 0, &rxq);
					assert(!ret || ret == -ENOTSUP);
					ret = rte_eth_tx_queue_info_get(portid, 0, &txq);
					assert(!ret || ret == -ENOTSUP);
					fprintf(stderr, "iip: port %u: RX ring %u, TX ring %u, %u mbufs of %u bytes, LRO %s\n",
							portid, rxq.nb_desc, txq.nb_desc, pool->size, rte_pktmbuf_data_room_size(pool),
							rxq.conf.offloads & RTE_ETH_RX_OFFLOAD_TCP_LRO ? "on" : "off");
					if (rxq.nb_desc != NUM_RX_DESC || txq.nb_desc != NUM_TX_DESC) {
						fprintf(stderr, "iip: port %u: the rings must hold %u and %u descriptors\n", portid, NUM_RX_DESC, NUM_TX_DESC);
						abort();
					}
				}

				/* obtain mac addr */
				assert(rte_eth_macaddr_get(portid, &ports_eth_addr[portid]) >= 0);
			}
		}
	}

	*argcp = argc;
	*argvp = argv;
}

static int __attribute__((unused)) __iosub_main(int argc, char *const *argv)
{
	iip_dpdk_init(&argc, &argv);

	{
		void *app_global_opaque = __app_init(argc, argv);
		rte_eal_mp_remote_launch(lcore_thread_fn, app_global_opaque, CALL_MAIN); /* start worker threads */
		__app_exit(app_global_opaque);
	}

	{ /* wait for threads */
		unsigned lcore_id;
		RTE_LCORE_FOREACH_WORKER(lcore_id)
			assert(!rte_eal_wait_lcore(lcore_id));
	}

	{ /* stop */
		uint16_t portid;
		RTE_ETH_FOREACH_DEV(portid) {
			printf("Stopping port %u ... ", portid); fflush(stdout);
			assert(!rte_eth_dev_stop(portid));
			rte_eth_dev_close(portid);
			printf("OK\n");
		}
	}

	rte_eal_cleanup();

	return 0;
}
