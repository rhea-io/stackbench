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

#include <arpa/inet.h>
#include <rte_errno.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#include <ix/timer.h>
#include <ix/ethfg.h>
#include <ix/log.h>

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

#include <lwip/memp.h>
#include <lwip/pbuf.h>

static struct netif {
	char unused[32];
} netif;

void tcp_input(struct eth_fg *cur_fg, struct pbuf *p, struct ip_addr *src, struct ip_addr *dest);

struct netif *ip_route(struct ip_addr *dest)
{
	return &netif;
}

void tcp_input_tmp(struct eth_fg *cur_fg, struct rte_mbuf *pkt)
{
	struct pbuf *pbuf;
	struct ip_hdr *ip_hdr;
	struct ip_addr src_addr;
	struct ip_addr dst_addr;

	ip_hdr = rte_pktmbuf_mtod_offset(pkt, void *, pkt->l2_len);

	pbuf = pbuf_alloc(PBUF_RAW, ntoh16(ip_hdr->len) - ip_hdr->header_len * 4, PBUF_ROM);
	pbuf->payload = rte_pktmbuf_mtod_offset(pkt, void *, pkt->l2_len + pkt->l3_len);
	pbuf->mbuf = pkt;

	src_addr = ip_hdr->src_addr;
	dst_addr = ip_hdr->dst_addr;

	tcp_input(cur_fg, pbuf, &src_addr, &dst_addr);
}

struct rte_mempool *pbuf_mempool;
struct rte_mempool *pbuf_with_payload_mempool;
struct rte_mempool *tcp_pcb_mempool;
struct rte_mempool *tcp_pcb_listen_mempool;
struct rte_mempool *tcp_seg_mempool;

/* Authors' pool sizes (dp/lwip/misc.c) and cache size (inc/ix/mempool.h). */
#define MEMP_SIZE (256 * 1024)
#define PBUF_CAPACITY (768 * 1024)
#define PBUF_WITH_PAYLOAD_SIZE 4096
#define MEMP_CACHE_SIZE 128

int memp_init(void)
{
	if ((pbuf_mempool = rte_mempool_create("pbuf", PBUF_CAPACITY, memp_sizes[MEMP_PBUF],
					       MEMP_CACHE_SIZE, 0, NULL, NULL, NULL, NULL,
					       rte_socket_id(), 0)) == NULL)
		panic("memp: fail to create pbuf mempool due to %s\n", rte_strerror(rte_errno));

	if ((pbuf_with_payload_mempool = rte_mempool_create("pbuf_payload", MEMP_SIZE,
							    PBUF_WITH_PAYLOAD_SIZE,
							    MEMP_CACHE_SIZE, 0, NULL, NULL, NULL,
							    NULL, rte_socket_id(), 0)) == NULL)
		panic("memp: fail to create pbuf_payload due to %s\n", rte_strerror(rte_errno));

	if ((tcp_pcb_mempool = rte_mempool_create("tcp_pcb", MEMP_SIZE, memp_sizes[MEMP_TCP_PCB],
						  MEMP_CACHE_SIZE, 0, NULL, NULL, NULL, NULL,
						  rte_socket_id(), 0)) == NULL)
		panic("memp: fail to create tcp_pcb due to %s\n", rte_strerror(rte_errno));

	if ((tcp_pcb_listen_mempool = rte_mempool_create("tcp_pcb_listen", MEMP_SIZE,
							 memp_sizes[MEMP_TCP_PCB_LISTEN],
							 MEMP_CACHE_SIZE, 0, NULL, NULL, NULL,
							 NULL, rte_socket_id(), 0)) == NULL)
		panic("memp: fail to create tcp_pcb_listen due to %s\n", rte_strerror(rte_errno));

	if ((tcp_seg_mempool = rte_mempool_create("tcp_seg", MEMP_SIZE, memp_sizes[MEMP_TCP_SEG],
						  MEMP_CACHE_SIZE, 0, NULL, NULL, NULL, NULL,
						  rte_socket_id(), 0)) == NULL)
		panic("memp: fail to create tcp_seg due to %s\n", rte_strerror(rte_errno));

	return 0;
}

void *mem_malloc(size_t size)
{
	void *object;

	LWIP_ASSERT("mem_malloc", size <= PBUF_WITH_PAYLOAD_SIZE);
	if (unlikely(rte_mempool_get(pbuf_with_payload_mempool, &object)))
		return NULL;
	return object;
}

void mem_free(void *ptr)
{
	rte_mempool_put(pbuf_with_payload_mempool, ptr);
}
