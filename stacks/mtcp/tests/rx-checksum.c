#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Compile the production DPDK module into this test. Linker section
 * collection removes everything but dpdk_get_rptr, which classifies a
 * received mbuf by its RX checksum flags, and dpdk_dev_ioctl, whose
 * PKT_RX_IP_CSUM and PKT_RX_TCP_CSUM tell ip_in.c and tcp_in.c whether to
 * skip their software checksum; the mbuf is crafted, no EAL or NIC is
 * started.
 */
#ifndef MTCP_DPDK_MODULE_SOURCE
#define MTCP_DPDK_MODULE_SOURCE "../mtcp/dpdk_module.c"
#endif
#include MTCP_DPDK_MODULE_SOURCE

struct mtcp_config CONFIG;

/* The four encoded states of each checksum field (rte_mbuf_core.h). */
static const struct {
	const char *name;
	uint64_t ip, l4;
	int bad_bit; /* the status has the field's BAD bit set */
} states[] = {
	{ "UNKNOWN", RTE_MBUF_F_RX_IP_CKSUM_UNKNOWN, RTE_MBUF_F_RX_L4_CKSUM_UNKNOWN, 0 },
	{ "BAD", RTE_MBUF_F_RX_IP_CKSUM_BAD, RTE_MBUF_F_RX_L4_CKSUM_BAD, 1 },
	{ "GOOD", RTE_MBUF_F_RX_IP_CKSUM_GOOD, RTE_MBUF_F_RX_L4_CKSUM_GOOD, 0 },
	{ "NONE", RTE_MBUF_F_RX_IP_CKSUM_NONE, RTE_MBUF_F_RX_L4_CKSUM_NONE, 1 },
};
#define STATES (sizeof(states) / sizeof(states[0]))

static struct mtcp_thread_context ctxt;

static uint8_t *receive(uint64_t ol_flags, struct rte_mbuf *m, uint8_t *data)
{
	static struct dpdk_private_context dpc;
	uint16_t len = 0;
	uint8_t *pktbuf;

	memset(&ctxt, 0, sizeof(ctxt));
	memset(m, 0, sizeof(*m));
	m->buf_addr = data;
	m->data_off = 0;
	m->pkt_len = 60;
	m->ol_flags = ol_flags;
	dpc.pkts_burst[0] = m;
	dpc.rmbufs[0].m_table[0] = NULL;
	ctxt.io_private_context = &dpc;
	pktbuf = dpdk_get_rptr(&ctxt, 0, 0, &len);
	/* The mbuf is queued for release whether or not it is accepted. */
	assert(dpc.rmbufs[0].m_table[0] == m);
	assert(len == 60);
	return pktbuf;
}

int main(void)
{
	static uint8_t data[64];
	struct rte_mbuf m;
	unsigned ip, l4;
	int accepted = 0, dropped = 0;
	static int eidx[RTE_MAX_ETHPORTS];

	/* Stock mTCP (f7edb29db dpdk_module.c:623-624) drops a frame whose IP or
	 * L4 status has the BAD bit set: BAD, and NONE, which DPDK encodes as
	 * BAD|GOOD. UNKNOWN and GOOD are accepted. */
	for (ip = 0; ip < STATES; ip++) {
		for (l4 = 0; l4 < STATES; l4++) {
			uint8_t *pktbuf = receive(states[ip].ip | states[l4].l4, &m, data);
			int drop = states[ip].bad_bit || states[l4].bad_bit;

			if (drop ? pktbuf != NULL : pktbuf != data) {
				fprintf(stderr, "IP %s, L4 %s: %s, expected %s\n",
					states[ip].name, states[l4].name,
					pktbuf ? "accepted" : "dropped",
					drop ? "dropped" : "accepted");
				return 1;
			}
			if (drop)
				dropped++;
			else
				accepted++;
		}
	}
	assert(accepted == 4 && dropped == 12);

	/* What mlx5 reports with RTE_ETH_RX_OFFLOAD_CHECKSUM (rxq_cq_to_ol_flags
	 * and the vector paths set only the GOOD bits, from the CQE's l3_ok and
	 * l4_ok): a verified frame, and one the NIC left unverified. Neither
	 * is dropped here. Flags outside the checksum fields change nothing. */
	assert(receive(RTE_MBUF_F_RX_IP_CKSUM_GOOD | RTE_MBUF_F_RX_L4_CKSUM_GOOD |
		       RTE_MBUF_F_RX_RSS_HASH, &m, data) == data);
	assert(receive(RTE_MBUF_F_RX_IP_CKSUM_GOOD, &m, data) == data);
	assert(receive(RTE_MBUF_F_RX_RSS_HASH | RTE_MBUF_F_RX_L4_CKSUM_NONE, &m, data) == NULL);

	/* Of the accepted frames, only a GOOD field skips mTCP's software
	 * check, though the port advertises both offloads, as mlx5 does: an
	 * UNKNOWN one is verified in software (ip_in.c, tcp_in.c). */
	CONFIG.nif_to_eidx = eidx;
	dev_info[0].rx_offload_capa = RTE_ETH_RX_OFFLOAD_CHECKSUM;
	for (ip = 0; ip < STATES; ip++) {
		for (l4 = 0; l4 < STATES; l4++) {
			int ip_hw, l4_hw;

			if (states[ip].bad_bit || states[l4].bad_bit)
				continue;
			assert(receive(states[ip].ip | states[l4].l4 | RTE_MBUF_F_RX_RSS_HASH,
				       &m, data) == data);
			ip_hw = dpdk_dev_ioctl(&ctxt, 0, PKT_RX_IP_CSUM, data + 14) == 0;
			l4_hw = dpdk_dev_ioctl(&ctxt, 0, PKT_RX_TCP_CSUM, NULL) == 0;
			if (ip_hw != (states[ip].ip == RTE_MBUF_F_RX_IP_CKSUM_GOOD) ||
			    l4_hw != (states[l4].l4 == RTE_MBUF_F_RX_L4_CKSUM_GOOD)) {
				fprintf(stderr, "IP %s, L4 %s: IP checksum %s, L4 checksum %s\n",
					states[ip].name, states[l4].name,
					ip_hw ? "skipped" : "verified in software",
					l4_hw ? "skipped" : "verified in software");
				return 1;
			}
		}
	}

	printf("rx-checksum: %d accepted, %d dropped of %zu flag states\n",
	       accepted, dropped, STATES * STATES);
	return 0;
}
