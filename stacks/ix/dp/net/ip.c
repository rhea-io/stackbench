/*
 * Copyright 2013-16 Board of Trustees of Stanford University
 * Copyright 2013-16 Ecole Polytechnique Federale Lausanne (EPFL)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

/*
 * ip.c - Ethernet + IP Version 4 Support
 */

#include <arpa/inet.h>
#include <stdio.h>

#include <ix/stddef.h>
#include <ix/byteorder.h>
#include <ix/ethqueue.h>
#include <ix/log.h>
#include <ix/cfg.h>
#include <ix/control_plane.h>

#include <asm/chksum.h>

#include <net/ethernet.h>
#undef IPPROTO_IP
#undef IPPROTO_ICMP
#undef IPPROTO_TCP
#undef IPPROTO_UDP
#undef IPPROTO_HOPOPTS
#undef IPPROTO_IGMP
#undef IPPROTO_IPIP
#undef IPPROTO_EGP
#undef IPPROTO_PUP
#undef IPPROTO_IDP
#undef IPPROTO_TP
#undef IPPROTO_IPV6
#undef IPPROTO_ROUTING
#undef IPPROTO_FRAGMENT
#undef IPPROTO_RSVP
#undef IPPROTO_GRE
#undef IPPROTO_ESP
#undef IPPROTO_AH
#undef IPPROTO_ICMPV6
#undef IPPROTO_NONE
#undef IPPROTO_DSTOPTS
#undef IPPROTO_MTP
#undef IPPROTO_ENCAP
#undef IPPROTO_SCTP
#undef IPPROTO_MH
#undef IPPROTO_PIM
#undef IPPROTO_MPLS
#undef IPPROTO_RAW
#include <net/ip.h>

/* FIXME: remove when we integrate better with LWIP */
#include <lwip/pbuf.h>
#include "ix/dpdk.h"
#include "ix/ethfg.h"
#include "net.h"


/**
 * ip_addr_to_str - prints an IP address as a human-readable string
 * @addr: the ip address
 * @str: a buffer to store the string
 *
 * The buffer must be IP_ADDR_STR_LEN in size.
 */
void ip_addr_to_str(struct ip_addr *addr, char *str)
{
	snprintf(str, IP_ADDR_STR_LEN, "%d.%d.%d.%d",
		 ((addr->addr >> 24) & 0xff),
		 ((addr->addr >> 16) & 0xff),
		 ((addr->addr >> 8) & 0xff),
		 (addr->addr & 0xff));
}

static void ip_input(struct eth_fg *cur_fg, struct rte_mbuf *pkt)
{
	int hdrlen, pktlen;
	struct ip_hdr* hdr;

	/* check that the packet is long enough */
	if (pkt->data_len < (pkt->l2_len + sizeof(struct ip_hdr)))
		goto out;

	hdr = rte_pktmbuf_mtod_offset(pkt, struct ip_hdr*, pkt->l2_len);

	/* check for IP version 4 */
	if (hdr->version != 4)
		goto out;
	/* the minimum legal IPv4 header length is 20 bytes (5 words) */
	if (hdr->header_len < 5)
		goto out;

	/* drop all IP fragment packets (unsupported) */
	if (ntoh16(hdr->off) & (IP_OFFMASK | IP_MF))
		goto out;

	hdrlen = hdr->header_len * sizeof(uint32_t);
	pkt->l3_len = hdrlen;

	pktlen = ntoh16(hdr->len);

	/* the ip total length must be large enough to hold the header */
	if (pktlen < hdrlen)
		goto out;
	if (pkt->data_len < (pkt->l2_len + pktlen))
		goto out;

	pktlen -= hdrlen;

	switch (hdr->proto) {
	case IPPROTO_TCP:
		/* FIXME: change when we integrate better with LWIP */
		tcp_input_tmp(cur_fg, pkt);
		break;
	case IPPROTO_UDP:
		udp_input(pkt);
		break;
	case IPPROTO_ICMP:
		icmp_input(cur_fg, pkt);
		break;
	default:
		goto out;
	}

	return;

out:
	rte_pktmbuf_free(pkt);
}

/**
 * eth_input - process an ethernet packet
 * @pkt: the mbuf containing the packet
 */
void eth_input(struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt)
{
	struct eth_hdr *ethhdr = rte_pktmbuf_mtod(pkt, struct eth_hdr *);
	struct eth_fg *fg;

	pkt->l2_len = sizeof(struct eth_hdr);

	//set_current_queue(rx_queue);
	fg = fgs[*MBUF_FG_ID(pkt)];

	log_debug("ip: got ethernet packet of len %ld, type %x\n",
		  pkt->data_len, ntoh16(ethhdr->type));

	if (ethhdr->type == hton16(ETHTYPE_IP))
		ip_input(fg, pkt);
	else if (ethhdr->type == hton16(ETHTYPE_ARP))
		arp_input(pkt);
	else
		rte_pktmbuf_free(pkt);

}

/* FIXME: change when we integrate better with LWIP */
/* NOTE: This function is only called for TCP */
/* DPDK's rte_ip.h and net/ip.h define the same names: dp/core/ethqueue.c includes the former */
extern uint16_t ipv4_pseudo_cksum(const void *ipv4_hdr, uint64_t ol_flags);

int ip_output_hinted(struct eth_fg *cur_fg, struct pbuf *p, struct ip_addr *src, struct ip_addr *dest,
		     uint8_t ttl, uint8_t tos, uint8_t proto, uint8_t *dst_eth_addr)
{
	int ret;
	struct rte_mbuf *pkt;
	struct eth_hdr *ethhdr;
	struct ip_hdr *iphdr;
	unsigned char *payload;
	struct pbuf *curp;
	struct ip_addr dst_addr;
	struct rte_tcp_hdr *tcphdr;

	pkt = rte_pktmbuf_alloc(dpdk_pool);
	if (unlikely(!pkt))
		return -ENOMEM;

	ethhdr = rte_pktmbuf_mtod(pkt, struct eth_hdr*);
	pkt->l2_len = sizeof(struct eth_hdr);
	iphdr = rte_pktmbuf_mtod_offset(pkt, struct ip_hdr*, pkt->l2_len);
	pkt->l3_len = sizeof(struct ip_hdr);
	payload = rte_pktmbuf_mtod_offset(pkt, unsigned char*, pkt->l2_len + pkt->l3_len);
	tcphdr = (struct rte_tcp_hdr *) payload;

	dst_addr.addr = dest->addr;

	ip_setup_header(iphdr, proto, hton32(src->addr),
			hton32(dest->addr), p->tot_len);
	iphdr->tos = tos;
	iphdr->ttl = ttl;

	for (curp = p; curp; curp = curp->next) {
		memcpy(payload, curp->payload, curp->len);
		payload += curp->len;
	}

	pkt->l4_len = (tcphdr->data_off & 0x0F) << 2;
	/* Offload IP and TCP tx checksums */
	pkt->ol_flags = RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_TCP_CKSUM;
	tcphdr->cksum = 0;
	tcphdr->cksum = ipv4_pseudo_cksum(iphdr, pkt->ol_flags);

	ret = ip_send_one(cur_fg, &dst_addr, pkt, pkt->l2_len + pkt->l3_len + p->tot_len);
	if (unlikely(ret)) {
		rte_pktmbuf_free(pkt);
		return -EIO;
	}

	return 0;
}


int ip_send_one(struct eth_fg *cur_fg, struct ip_addr *dst_addr, struct rte_mbuf *pkt, size_t len)
{
	int ret;
	struct eth_hdr *ethhdr;
	struct eth_tx_queue *txq;
	struct ip_addr dst_addr_;

	ethhdr = rte_pktmbuf_mtod(pkt, struct eth_hdr *);
	ethhdr->shost = CFG.mac;
	ethhdr->type = hton16(ETHTYPE_IP);

	if ((htonl(dst_addr->addr) & CFG.mask) == (CFG.host_addr.addr & CFG.mask))
		dst_addr_.addr = htonl(dst_addr->addr);
	else {
		dst_addr_.addr = CFG.gateway_addr.addr;
	}

	ret = arp_lookup_mac(&dst_addr_, &ethhdr->dhost);
	if (unlikely(ret)) {
		arp_add_pending_pkt(&dst_addr_, cur_fg, pkt, len);
		return 0;
	}

	txq = percpu_get(eth_txqs[cur_fg->dev_idx]);
	ret = eth_send_one(txq, pkt, len);

	if (unlikely(ret))
		return -EIO;

	return 0;
}
