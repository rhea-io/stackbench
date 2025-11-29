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
 * ethqueue.h - ethernet queue support
 */

#pragma once

#include "ix/byteorder.h"
#include <errno.h>
#include <rte_mbuf.h>
#include <rte_ether.h>

#include <ix/cpu.h>
#include <ix/bitmap.h>
#include <ix/ethfg.h>
#include <ix/dpdk.h>
#include <ix/log.h>

#include <rte_pcapng.h>
#include <rte_tcp.h>

#define ETH_RX_MAX_DEPTH	32768

extern unsigned int eth_rx_max_batch;
extern int tx_queue_num[RTE_MAX_ETHPORTS];
extern int rx_queue_num[RTE_MAX_ETHPORTS];

/*
 * Recieve Queue API
 */

struct eth_rx_queue {
	struct rte_mbuf *head; /* pointer to first recieved buffer */
	struct rte_mbuf *tail; /* pointer to last recieved buffer */
	int len;	   /* the total number of buffers */

	int dev;
	int queue_idx;	   /* the queue index number */
#ifdef DPDK_PACKET_CAPTURE
	rte_pcapng_t	*pcap;
	struct rte_mempool *pcap_mp;
#endif
};

/**
 * eth_recv - enqueues a received packet
 * @rxq: the receive queue
 * @mbuf: the packet
 *
 * Typically called by the device driver's poll() routine.
 *
 * Returns 0 if successful, otherwise the packet should be dropped.
 */
static inline int eth_recv(struct eth_rx_queue *rxq, struct rte_mbuf *mbuf)
{
	// TODO(minhuw): check validity of the rss field.
	struct rte_ether_hdr* hdr = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr*);

	if (hdr->ether_type == RTE_BE16(RTE_ETHER_TYPE_IPV4)) {
		if (mbuf->ol_flags & RTE_MBUF_F_RX_RSS_HASH) {
			*MBUF_FG_ID(mbuf) = mbuf->hash.rss % nr_flow_groups[rxq->dev];
			*MBUF_DEV(mbuf) = rxq->dev;

			log_debug("netdev: receive a packet (%p) with rss %08lx, useless hi: %ld (%lx), assigned to flow group %d \n", mbuf, mbuf->hash.rss, mbuf->hash.fdir.hi, mbuf->ol_flags & RTE_MBUF_F_RX_RSS_HASH, *(MBUF_FG_ID(mbuf)));
			// mbuf->hash.rss = 0;
			// mbuf->ol_flags &= ~(RTE_MBUF_F_RX_RSS_HASH);
		} else {
			log_warn("netdev: receive a packet (%p) without rss, flags: %x\n", mbuf->ol_flags);
		}
		if (eth_recv_handle_fg_transition(rxq, mbuf))
			return 0;
	}


	if (unlikely(rxq->len >= ETH_RX_MAX_DEPTH))
		return -EBUSY;

	*MBUF_NEXT(mbuf) = NULL;

	if (!rxq->head) {
		rxq->head = mbuf;
		rxq->tail = mbuf;
	} else {
		*MBUF_NEXT(rxq->tail) = mbuf;
		rxq->tail = mbuf;
	}

	rxq->len++;
	return 0;
}

/**
 * eth_rx_poll - recieve pending packets on an RX queue
 * @rx: the RX queue
 *
 * Returns the number of packets recieved.
 */
int eth_rx_poll(struct eth_rx_queue *rx);

extern bool eth_rx_idle_wait(uint64_t max_usecs);


/*
 * Transmit Queue API
 */

struct eth_tx_queue {
	unsigned added;
	unsigned sent;
	struct rte_eth_dev_tx_buffer* buffer;
	int queue_idx;	   /* the queue index number */
	int dev;
#ifdef DPDK_PACKET_CAPTURE
	rte_pcapng_t	*pcap;
	struct rte_mempool	*pcap_mp;
#endif
};

/**
 * eth_tx_xmit - transmits packets on a TX queue
 * @tx: the TX queue
 * @nr: the number of mbufs to transmit
 * @mbufs: an array of mbufs to process
 *
 * Returns the number of mbuf's transmitted.
 */
int eth_tx_xmit(struct eth_tx_queue *tx);

/* FIXME: convert to per-flowgroup */
//DECLARE_PERQUEUE(struct eth_tx_queue *, eth_txq);

/**
 * eth_send - enqueues a packet to be sent
 * @mbuf: the packet
 *
 * Returns 0 if successful, otherwise out of space.
 */
int eth_send(struct eth_tx_queue *txq, struct rte_mbuf *mbuf);

/**
 * eth_send_one - enqueues a packet without scatter-gather to be sent
 * @mbuf: the packet
 * @len: the length of the packet
 *
 * Returns 0 if successful, otherwise out of space.
 */
static inline int eth_send_one(struct eth_tx_queue *txq, struct rte_mbuf *mbuf, size_t len)
{
	int ret = 0;
	assert(rte_pktmbuf_is_contiguous(mbuf));
	mbuf->data_len = len;
	mbuf->pkt_len = len;

	ret = eth_send(txq, mbuf);
	return ret;
}

DECLARE_PERCPU(int, eth_num_queues);
DECLARE_PERCPU(struct eth_rx_queue *, eth_rxqs[]);
DECLARE_PERCPU(struct eth_tx_queue *, eth_txqs[]);

extern int eth_process_poll(void);
extern int eth_process_recv(void);
extern void eth_process_send(void);

void eth_input(struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt);
