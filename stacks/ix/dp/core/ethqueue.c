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
 * ethqueue.c - ethernet queue support
 */

#include <rte_ethdev.h>
#include <rte_ip.h>
#ifdef SB_RECORD
/* before IX's headers, whose min, max and CACHE_LINE_SIZE are macros */
#include "sb_marks.h"
#endif
#include <ix/cfg.h>
#include <ix/dpdk.h>
#include <ix/stddef.h>
#include <ix/kstats.h>
#include <ix/log.h>
#include <ix/control_plane.h>
#include <ix/ethqueue.h>

/* Accumulate metrics period (in us) */
#define METRICS_PERIOD_US 10000

/* Power measurement period (in us) */
#define POWER_PERIOD_US 500000

#define EMA_SMOOTH_FACTOR_0 0.5
#define EMA_SMOOTH_FACTOR_1 0.25
#define EMA_SMOOTH_FACTOR_2 0.125
#define EMA_SMOOTH_FACTOR EMA_SMOOTH_FACTOR_0

DEFINE_PERCPU(int, eth_num_queues);
DEFINE_PERCPU(struct eth_rx_queue *, eth_rxqs[NETHDEV]);
DEFINE_PERCPU(struct eth_tx_queue *, eth_txqs[NETHDEV]);

int tx_queue_num[RTE_MAX_ETHPORTS];
int rx_queue_num[RTE_MAX_ETHPORTS];

struct metrics_accumulator {
	long timestamp;
	long queuing_delay;
	int batch_size;
	int count;
	long queue_size;
	long loop_duration;
	long prv_timestamp;
};

static DEFINE_PERCPU(struct metrics_accumulator, metrics_acc);

struct power_accumulator {
	int prv_energy;
	long prv_timestamp;
};

static struct power_accumulator power_acc;

unsigned int eth_rx_max_batch = 64;

/* Frames eth_rx_poll() dropped because eth_recv() refused them. */
static DEFINE_PERCPU(unsigned long, eth_rx_refused);

/**
 * eth_process_poll - polls HW for new packets
 *
 * Returns the number of new packets received.
 */
int eth_process_poll(void)
{
	int i, count = 0;
	struct eth_rx_queue *rxq;

	for (i = 0; i < percpu_get(eth_num_queues); i++) {
		rxq = percpu_get(eth_rxqs[i]);
		count += eth_rx_poll(rxq);
	}

	return count;
}

static int eth_process_recv_queue(struct eth_rx_queue *rxq)
{
	struct rte_mbuf *pos = rxq->head;
#ifdef ENABLE_KSTATS
	kstats_accumulate tmp;
#endif

	if (!pos)
		return -EAGAIN;

	/* NOTE: pos could get freed after eth_input(), so check next here */
	rxq->head = *MBUF_NEXT(pos);
	rxq->len--;

	KSTATS_PUSH(eth_input, &tmp);
	eth_input(rxq, pos);
	KSTATS_POP(&tmp);

	return 0;
}

/**
 * eth_process_recv - processes pending received packets
 *
 * Returns true if there are no remaining packets.
 */
int eth_process_recv(void)
{
	int i;
	unsigned count = 0;
	bool empty;
	unsigned long min_timestamp = -1;
	unsigned long timestamp;
	int value;
	struct metrics_accumulator *this_metrics_acc = &percpu_get(metrics_acc);
	int backlog;
	double idle;
	unsigned int energy;
	int energy_diff;

	do {
		empty = true;
		for (i = 0; i < percpu_get(eth_num_queues); i++) {
			struct eth_rx_queue *rxq = percpu_get(eth_rxqs[i]);
			struct rte_mbuf *pos = rxq->head;
			if (pos)
				min_timestamp = min(min_timestamp, *MBUF_TIMESTAMP(pos));
			if (!eth_process_recv_queue(rxq)) {
				count++;
				empty = false;
			}
		}
	} while (!empty && count < eth_rx_max_batch);

	backlog = 0;
	for (i = 0; i < percpu_get(eth_num_queues); i++)
		backlog += percpu_get(eth_rxqs[i])->len;

	timestamp = rdtsc();
	this_metrics_acc->count++;
	value = count ? (timestamp - min_timestamp) / cycles_per_us : 0;
	this_metrics_acc->queuing_delay += value;
	this_metrics_acc->batch_size += count;
	this_metrics_acc->queue_size += count + backlog;
	this_metrics_acc->loop_duration += timestamp - this_metrics_acc->prv_timestamp;
	this_metrics_acc->prv_timestamp = timestamp;
	if (timestamp - this_metrics_acc->timestamp > (unsigned long) cycles_per_us * METRICS_PERIOD_US) {
		idle = (double) percpu_get(idle_cycles) / (timestamp - this_metrics_acc->timestamp);
		EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].idle[0], idle, EMA_SMOOTH_FACTOR_0);
		EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].idle[1], idle, EMA_SMOOTH_FACTOR_1);
		EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].idle[2], idle, EMA_SMOOTH_FACTOR_2);
		if (this_metrics_acc->count) {
			this_metrics_acc->loop_duration -= percpu_get(idle_cycles);
			this_metrics_acc->loop_duration /= cycles_per_us;
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].queuing_delay, (double) this_metrics_acc->queuing_delay / this_metrics_acc->count, EMA_SMOOTH_FACTOR);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].batch_size, (double) this_metrics_acc->batch_size / this_metrics_acc->count, EMA_SMOOTH_FACTOR);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].queue_size[0], (double) this_metrics_acc->queue_size / this_metrics_acc->count, EMA_SMOOTH_FACTOR_0);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].queue_size[1], (double) this_metrics_acc->queue_size / this_metrics_acc->count, EMA_SMOOTH_FACTOR_1);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].queue_size[2], (double) this_metrics_acc->queue_size / this_metrics_acc->count, EMA_SMOOTH_FACTOR_2);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].loop_duration, (double) this_metrics_acc->loop_duration / this_metrics_acc->count, EMA_SMOOTH_FACTOR_0);
		} else {
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].queuing_delay, 0, EMA_SMOOTH_FACTOR);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].batch_size, 0, EMA_SMOOTH_FACTOR);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].queue_size[0], 0, EMA_SMOOTH_FACTOR_0);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].queue_size[1], 0, EMA_SMOOTH_FACTOR_1);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].queue_size[2], 0, EMA_SMOOTH_FACTOR_2);
			EMA_UPDATE(cp_shmem->cpu_metrics[percpu_get(cpu_nr)].loop_duration, 0, EMA_SMOOTH_FACTOR_0);
		}
		this_metrics_acc->timestamp = timestamp;
		percpu_get(idle_cycles) = 0;
		this_metrics_acc->count = 0;
		this_metrics_acc->queuing_delay = 0;
		this_metrics_acc->batch_size = 0;
		this_metrics_acc->queue_size = 0;
		this_metrics_acc->loop_duration = 0;
	}

	/* NOTE: assuming that the first CPU never idles */
	if (percpu_get(cpu_nr) == 0 && timestamp - power_acc.prv_timestamp > (long unsigned) cycles_per_us * POWER_PERIOD_US) {
		energy = 0;
		if (power_acc.prv_timestamp) {
			energy_diff = energy - power_acc.prv_energy;
			if (energy_diff < 0)
				energy_diff += 1 << 31;
			cp_shmem->pkg_power = (double) energy_diff * energy_unit / (timestamp - power_acc.prv_timestamp) * cycles_per_us * 1000000;
		} else {
			cp_shmem->pkg_power = 0;
		}
		power_acc.prv_timestamp = timestamp;
		power_acc.prv_energy = energy;
	}

	KSTATS_PACKETS_INC(count);
	KSTATS_BATCH_INC(count);
#ifdef ENABLE_KSTATS
	backlog = div_up(backlog, eth_rx_max_batch);
	KSTATS_BACKLOG_INC(backlog);
#endif

	return empty;
}

/**
 * eth_process_send - processes packets pending to be sent
 */
void eth_process_send(void)
{
	int i, nr;
	struct eth_tx_queue *txq;

	for (i = 0; i < percpu_get(eth_num_queues); i++) {
		txq = percpu_get(eth_txqs[i]);

		nr = eth_tx_xmit(txq);

		txq->added -= nr;
	}
}

int eth_rx_poll(struct eth_rx_queue *rx)
{
	int i, ret, total_recv = 0;
	int ring_limit = CFG.rx_descriptor > 0 ? CFG.rx_descriptor : CFG_DEFAULT_RX_DESCRIPTOR;
	struct rte_mbuf *batch[32];

	/* Drain up to a full RX ring per pass, as the authors' ixgbe driver did. */
	while (total_recv < ring_limit) {
#ifdef SB_RECORD
		uint64_t stamp = sb_marks_begin();
#endif
		ret = rte_eth_rx_burst(rx->dev, rx->queue_idx, batch, 32);
#ifdef SB_RECORD
		sb_marks_round(stamp, ret);
#endif

		if (ret == 0)
			break;

		total_recv += ret;

		for (i = 0; i < ret; i++) {
			/* Drop frames with bad checksums or when the software RX queue
			 * is full, as IX's ixgbe driver did, so mbufs are not lost. */
			if (unlikely(eth_recv(rx, batch[i]))) {
				unsigned long n = ++percpu_get(eth_rx_refused);

				if ((n & (n - 1)) == 0)
					log_err("eth_rx_poll: RX queue %d refused frame (qlen %d, %lu dropped so far on this CPU)\n",
						rx->queue_idx, rx->len, n);
				rte_pktmbuf_free(batch[i]);
			}
		}
	}

	return total_recv;
}

bool eth_rx_idle_wait(uint64_t usecs)
{
	int i;
	struct eth_rx_queue *rxq;
	unsigned long start, cycles = usecs * cycles_per_us;

	start = rdtsc();
	do {
		for (i = 0; i < percpu_get(eth_num_queues); i++) {
			rxq = percpu_get(eth_rxqs[i]);
			if (rte_eth_rx_queue_count(rxq->dev, rxq->queue_idx))
				return true;
		}
		cpu_relax();
	} while (rdtsc() - start < cycles);
	return false;
}

#ifdef NETSTACKBENCH_FIXED
static void eth_tx_retain(struct eth_tx_queue *tx, struct rte_mbuf *mbuf)
{
	*MBUF_NEXT(mbuf) = NULL;
	if (!tx->refused_head)
		tx->refused_head = mbuf;
	else
		*MBUF_NEXT(tx->refused_tail) = mbuf;
	tx->refused_tail = mbuf;
}

/**
 * eth_tx_refused - keeps the frames of a flush that the NIC had no room for
 *
 * The error callback of the DPDK TX buffer, which has already emptied itself.
 */
void eth_tx_refused(struct rte_mbuf **unsent, uint16_t count, void *txq)
{
	uint16_t i;

	for (i = 0; i < count; i++)
		eth_tx_retain(txq, unsent[i]);
}

/* Offers the refused frames again, in order, until the NIC is full.
 * Returns the number of frames sent. */
static int eth_tx_resend_refused(struct eth_tx_queue *tx)
{
	struct rte_mbuf *batch[64], *next;
	uint16_t n, ret;
	int sent = 0;

	while (tx->refused_head) {
		/* NOTE: a sent mbuf can be freed at once, so follow the links first */
		next = tx->refused_head;
		for (n = 0; next && n < RTE_DIM(batch); n++) {
			batch[n] = next;
			next = *MBUF_NEXT(next);
		}

		ret = rte_eth_tx_burst(tx->dev, tx->queue_idx, batch, n);
		sent += ret;
		if (ret < n) {
			tx->refused_head = batch[ret];
			break;
		}
		tx->refused_head = next;
	}

	return sent;
}
#endif

int eth_tx_xmit(struct eth_tx_queue *tx)
{
	int sent;
#ifdef NETSTACKBENCH_FIXED
	tx->sent += eth_tx_resend_refused(tx);
#endif
	tx->sent += rte_eth_tx_buffer_flush(tx->dev, tx->queue_idx, tx->buffer);
	sent = tx->sent;
	tx->sent = 0;
	return sent;
}

int eth_send(struct eth_tx_queue *txq, struct rte_mbuf *mbuf)
{
	if ((mbuf->ol_flags & RTE_MBUF_F_TX_IP_CKSUM) &&
	    !(dpdk_tx_offloads[txq->dev] & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM)) {
		struct rte_ipv4_hdr *iphdr;
		uint16_t hdrlen;

		/* Only access a complete IPv4 header in the first segment.
		 * On error the caller retains ownership of the packet. */
		if (unlikely(!(mbuf->ol_flags & RTE_MBUF_F_TX_IPV4) ||
			     (mbuf->ol_flags & RTE_MBUF_F_TX_IPV6) ||
			     mbuf->l2_len < RTE_ETHER_HDR_LEN ||
			     mbuf->data_len < mbuf->l2_len + sizeof(*iphdr)))
			return -EINVAL;

		iphdr = rte_pktmbuf_mtod_offset(mbuf, struct rte_ipv4_hdr *, mbuf->l2_len);
		hdrlen = rte_ipv4_hdr_len(iphdr);
		if (unlikely((iphdr->version_ihl >> 4) != 4 ||
			     hdrlen < sizeof(*iphdr) ||
			     mbuf->data_len < mbuf->l2_len + hdrlen))
			return -EINVAL;

		iphdr->hdr_checksum = 0;
		iphdr->hdr_checksum = rte_ipv4_cksum(iphdr);
		mbuf->ol_flags &= ~RTE_MBUF_F_TX_IP_CKSUM;
	}

	txq->added += 1;
#ifdef NETSTACKBENCH_FIXED
	/* Stay behind the frames the NIC refused; eth_process_send() sends both. */
	if (unlikely(txq->refused_head)) {
		eth_tx_retain(txq, mbuf);
		return 0;
	}
#endif
	txq->sent += rte_eth_tx_buffer(txq->dev, txq->queue_idx, txq->buffer, mbuf);

	return 0;
}

/* for ip_output_hinted() (dp/net/ip.c), whose headers conflict with rte_ip.h */
uint16_t ipv4_pseudo_cksum(const void *ipv4_hdr, uint64_t ol_flags)
{
	return rte_ipv4_phdr_cksum(ipv4_hdr, ol_flags);
}
