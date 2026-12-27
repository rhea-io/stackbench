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
 * udp.c - Unreliable Datagram Protocol (UDP) Support
 */

#include <ix/dpdk.h>
#include <ix/stddef.h>
#include <ix/byteorder.h>
#include <ix/ethqueue.h>
#include <ix/log.h>
#include <ix/syscall.h>
#include <ix/uaccess.h>
#include <ix/vm.h>
#include <ix/kstats.h>
#include <ix/cfg.h>
#include <asm/chksum.h>

#include <net/ip.h>
#include <net/udp.h>

#include "ix/mem.h"
#include "net.h"
#include "net/ethernet.h"
#include "rte_mbuf.h"
#include "rte_memory.h"

#define UDP_PKT_SIZE		  \
	(sizeof(struct eth_hdr) + \
	 sizeof(struct ip_hdr)  + \
	 sizeof(struct udp_hdr))

#define UDP_MAX_LEN \
	(ETH_MTU - sizeof(struct ip_hdr) - sizeof(struct udp_hdr))

void udp_input(struct rte_mbuf *pkt)
{
	struct ip_hdr* iphdr;
	struct udp_hdr* udphdr;
	struct ip_tuple *id;
	void* data;
	uint16_t len;

	iphdr = rte_pktmbuf_mtod_offset(pkt, struct ip_hdr*, pkt->l2_len);
	udphdr = rte_pktmbuf_mtod_offset(pkt, struct udp_hdr*, pkt->l2_len + pkt->l3_len);
	data = rte_pktmbuf_mtod_offset(pkt, void*, pkt->l2_len + pkt->l3_len + sizeof(struct udp_hdr));
	len = rte_be_to_cpu_16(udphdr->len);

	if (pkt->pkt_len < (pkt->l2_len + pkt->l3_len + len)) {
		rte_pktmbuf_free(pkt);
		return;
	}

#ifdef DEBUG
	struct ip_addr addr;
	char src[IP_ADDR_STR_LEN];
	char dst[IP_ADDR_STR_LEN];

	addr.addr = ntoh32(iphdr->src_addr.addr);
	ip_addr_to_str(&addr, src);
	addr.addr = ntoh32(iphdr->dst_addr.addr);
	ip_addr_to_str(&addr, dst);

	log_debug("udp: got UDP packet from '%s' to '%s',"
		  "source port %d, dest port %d, len %d\n",
		  src, dst, ntoh16(udphdr->src_port),
		  ntoh16(udphdr->dst_port), ntoh16(udphdr->len));
#endif /* DEBUG */

	/* reuse part of the header memory */
	id = rte_pktmbuf_mtod(pkt, struct ip_tuple *);

	id->src_ip = ntoh32(iphdr->src_addr.addr);
	id->dst_ip = ntoh32(iphdr->dst_addr.addr);
	id->src_port = ntoh16(udphdr->src_port);
	id->dst_port = ntoh16(udphdr->dst_port);
	*MBUF_DONE_TOKEN(pkt) = 0xDEADBEEF;

	usys_udp_recv((void *) MBUF_TO_IOMAP(dpdk_pool, data), len - sizeof(struct udp_hdr), (void*) MBUF_TO_IOMAP(dpdk_pool, id));

}

static int udp_output(struct rte_mbuf *__restrict pkt,
		      struct ip_tuple *__restrict id, size_t len)
{
	struct eth_hdr *ethhdr;
	struct ip_hdr *iphdr;
	struct udp_hdr *udphdr;

	ethhdr = rte_pktmbuf_mtod(pkt, struct eth_hdr*);
	pkt->l2_len = sizeof(struct eth_hdr);
	iphdr = rte_pktmbuf_mtod_offset(pkt, struct ip_hdr*, sizeof(struct eth_hdr));
	pkt->l3_len = sizeof(struct ip_hdr);
	udphdr = rte_pktmbuf_mtod_offset(pkt, struct udp_hdr*, sizeof(struct eth_hdr) + sizeof(struct ip_hdr));
	pkt->l4_len = sizeof(struct udp_hdr);

	size_t full_len = len + sizeof(struct udp_hdr);
	struct ip_addr dst_addr;
	int ret;

	dst_addr.addr = id->dst_ip;
	if (arp_lookup_mac(&dst_addr, &ethhdr->dhost))
		return -RET_AGAIN;

	ethhdr->shost = CFG.mac;
	ethhdr->type = hton16(ETHTYPE_IP);

	ip_setup_header(iphdr, IPPROTO_UDP,
			CFG.host_addr.addr, id->dst_ip, full_len);
	iphdr->chksum = chksum_internet((void *) iphdr, sizeof(struct ip_hdr));

	udphdr->src_port = hton16(id->src_port);
	udphdr->dst_port = hton16(id->dst_port);
	udphdr->len = hton16(full_len);
	udphdr->chksum = 0;

	/* No TX checksum offload for UDP since only using context 0 for IP + TCP chekcusm */
	pkt->ol_flags = 0;

	pkt->data_len = UDP_PKT_SIZE;

	/* FIXME: cur_fg makes no sense in the context of a UDP datagram send.
	 *        For single-device interfaces, this is trivial (there's only one dev_ix)
	 *        For multi-device bonds, the interface needs to be provided implicitly or explicitly
	 */

	ret = 0;
	if (eth_dev_count > 1)
		panic("udp_send not implemented for bonded interfaces\n");
	else
		ret = eth_send(percpu_get(eth_txqs)[0], pkt);

	if (ret)
		return ret;

	return 0;
}

void udp_user_addr_free_callback(void* addr, void* opaque) {
	struct rte_mbuf *pkt = opaque;
	usys_udp_sent(*MBUF_DONE_TOKEN(pkt));
}

/**
 * bsys_udp_send - send a UDP packet
 * @addr: the user-level payload address in memory
 * @len: the length of the payload
 * @id: the IP destination
 * @cookie: a user-level tag for the request
 *
 * Returns the number of bytes sent, or < 0 if fail.
 */
long bsys_udp_send(void __user *__restrict vaddr, size_t len,
		   struct ip_tuple __user *__restrict id,
		   unsigned long cookie)
{
	struct ip_tuple tmp;
	struct rte_mbuf *pkt, *data_pkt;
	void *paddr, *paddr2;
	int ret;
	uint16_t buf_len;
	rte_iova_t buf_iova;
	int i;

	KSTATS_VECTOR(bsys_udp_send);

	/* validate user input */
	if (unlikely(len > UDP_MAX_LEN))
		return -RET_INVAL;

	if (unlikely(copy_from_user(id, &tmp, sizeof(struct ip_tuple))))
		return -RET_FAULT;

	if (unlikely(!uaccess_zc_okay(vaddr, len)))
		return -RET_FAULT;

#if !defined (NO_DUNE)
	paddr = (void *) vm_lookup_phys(vaddr, PGSIZE_2MB);
	if (unlikely(!paddr))
		return -RET_FAULT;
	paddr = (void *)((uintptr_t) paddr + PGOFF_2MB(vaddr));
#else
	paddr = vaddr;
#endif

	pkt = rte_pktmbuf_alloc(dpdk_pool);
	if (unlikely(!pkt))
		return -RET_NOBUFS;

	data_pkt = rte_pktmbuf_alloc(dpdk_pool);

	// TODO(minhuw): is this true for DPDK allocated page?
	buf_len = min(len, PGSIZE_2MB - PGOFF_2MB(paddr));

	struct rte_mbuf_ext_shared_info *shinfo = rte_pktmbuf_ext_shinfo_init_helper(paddr, &buf_len, udp_user_addr_free_callback, data_pkt);
	buf_iova = rte_mem_virt2iova(paddr);
	rte_pktmbuf_attach_extbuf(data_pkt, paddr, buf_iova, buf_len, shinfo);

	rte_pktmbuf_chain(pkt, data_pkt);

	/*
	 * Handle the case of a crossed page boundary. There
	 * can only be one because of the MTU size.
	 */
	BUILD_ASSERT(UDP_MAX_LEN < PGSIZE_2MB);
	if (len > PGSIZE_2MB - PGOFF_2MB(paddr)) {
		data_pkt = rte_pktmbuf_alloc(dpdk_pool);
		paddr2 = paddr + PGSIZE_2MB - PGOFF_2MB(paddr);
		buf_len = len - (PGSIZE_2MB - PGOFF_2MB(paddr));
		assert((long)paddr2 % PGSIZE_2MB == 0);

		struct rte_mbuf_ext_shared_info *shinfo = rte_pktmbuf_ext_shinfo_init_helper(paddr2, &buf_len, udp_user_addr_free_callback, data_pkt);
		buf_iova = rte_mem_virt2iova(paddr2);
		rte_pktmbuf_attach_extbuf(data_pkt, paddr2, buf_iova, buf_len, shinfo);
	}

	ret = udp_output(pkt, &tmp, len);
	if (unlikely(ret)) {
		rte_pktmbuf_free(pkt);
		return ret;
	}

	return 0;
}

long bsys_udp_sendv(struct sg_entry __user *ents, unsigned int nrents,
		    struct ip_tuple __user *id, unsigned long cookie)
{
	KSTATS_VECTOR(bsys_udp_sendv);

	return -RET_NOSYS;
}

// TODO(minhuw): modify user-space API to match API changes here.
/**
 * bsys_udp_recv_done - inform the kernel done using a UDP packet buffer
 * @iomap: a pointer anywhere inside the mbuf
 * @pkt_handle: handler to the storage mbuf
 */
long bsys_udp_recv_done(void *iomap, uint64_t pkt_handle)
{
	struct rte_mbuf *m;
	void *addr = (void *) IOMAP_TO_MBUF(dpdk_pool, iomap);

	KSTATS_VECTOR(bsys_udp_recv_done);

	// TODO(minhuw): add reference counting to solve possible double free.
	m = (struct rte_mbuf *) pkt_handle;

	rte_pktmbuf_free(m);
	return 0;
}
