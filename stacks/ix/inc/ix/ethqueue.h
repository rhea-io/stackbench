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

#include <errno.h>
#include <rte_mbuf.h>
#include <rte_ether.h>
#include <rte_tcp.h>

#include <ix/byteorder.h>
#include <ix/cpu.h>
#include <ix/bitmap.h>
#include <ix/ethfg.h>
#include <ix/dpdk.h>
#include <ix/log.h>

#define ETH_RX_MAX_DEPTH	32768

extern unsigned int eth_rx_max_batch;
extern int tx_queue_num[RTE_MAX_ETHPORTS];
extern int rx_queue_num[RTE_MAX_ETHPORTS];

/*
 * Receive Queue API
 */

struct eth_rx_queue {
	struct rte_mbuf *head; /* pointer to first received buffer */
	struct rte_mbuf *tail; /* pointer to last received buffer */
	int len;	       /* the total number of buffers */

	int dev;
	int queue_idx;	       /* the queue index number */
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
	struct rte_ether_hdr *hdr = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);

	/* Drop frames with bad IP or L4 hardware checksums, as the authors'
	 * ixgbe driver did (dp/drivers/ixgbe.c:313-324,349-352). */
	if (unlikely((mbuf->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) == RTE_MBUF_F_RX_IP_CKSUM_BAD ||
		     (mbuf->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_MASK) == RTE_MBUF_F_RX_L4_CKSUM_BAD))
		return -EINVAL;

	if (hdr->ether_type == RTE_BE16(RTE_ETHER_TYPE_IPV4)) {
		if (mbuf->ol_flags & RTE_MBUF_F_RX_RSS_HASH) {
			*MBUF_FG_ID(mbuf) = mbuf->hash.rss % nr_flow_groups[rxq->dev];
			*MBUF_DEV(mbuf) = rxq->dev;
		} else {
			log_warn("netdev: receive a packet (%p) without rss, flags: %lx\n",
				 mbuf, (unsigned long) mbuf->ol_flags);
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

int eth_rx_poll(struct eth_rx_queue *rx);
extern bool eth_rx_idle_wait(uint64_t max_usecs);

/*
 * Transmit Queue API
 */

struct eth_tx_queue {
	unsigned added;
	unsigned sent;
	struct rte_eth_dev_tx_buffer *buffer;
	int queue_idx;	       /* the queue index number */
	int dev;
#ifdef NETSTACKBENCH_FIXED
	/* Frames the NIC had no room for, oldest first, linked by MBUF_NEXT.
	 * While there are any, buffer is empty and new frames queue here. */
	struct rte_mbuf *refused_head;
	struct rte_mbuf *refused_tail; /* valid only if refused_head is set */
#endif
};

#ifdef NETSTACKBENCH_FIXED
void eth_tx_refused(struct rte_mbuf **unsent, uint16_t count, void *txq);
#endif
int eth_tx_xmit(struct eth_tx_queue *tx);
int eth_send(struct eth_tx_queue *txq, struct rte_mbuf *mbuf);

static inline int eth_send_one(struct eth_tx_queue *txq, struct rte_mbuf *mbuf, size_t len)
{
	assert(rte_pktmbuf_is_contiguous(mbuf));
	mbuf->data_len = len;
	mbuf->pkt_len = len;

	return eth_send(txq, mbuf);
}

DECLARE_PERCPU(int, eth_num_queues);
DECLARE_PERCPU(struct eth_rx_queue *, eth_rxqs[]);
DECLARE_PERCPU(struct eth_tx_queue *, eth_txqs[]);

extern int eth_process_poll(void);
extern int eth_process_recv(void);
extern void eth_process_send(void);

void eth_input(struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt);
