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
 * ethfg.h - Support for flow groups, the basic unit of load balancing
 */

#pragma once

#include <ix/stddef.h>
#include <ix/lock.h>
#include <ix/cpu.h>
#include <assert.h>
#include <ix/timer.h>
#include <ix/bitmap.h>
// TODO(minhuw): find a better way to handle naming conflicts.
#undef LIST_HEAD
#include <ix/list.h>


#define ETH_MAX_NUM_FG	512
// Note (minhuw): currently a rte_eth_rss_reta_entry64 contains 64 entries;
// Maybe updated by DPDK later.
#define NETHDEV	RTE_MAX_ETHPORTS

#define ETH_MAX_TOTAL_FG (ETH_MAX_NUM_FG * NETHDEV)
#define TCP_ACTIVE_PCBS_MAX_BUCKETS (512)    // per flow group

//FIXME - should be a function of max_cpu * NETDEV
#define NQUEUE 64
#define INVALID_FG_ID 0xFFFF

struct eth_rx_queue;


struct tcp_hash_entry {
	struct hlist_head pcbs;
	struct hlist_node hash_link;
};

struct eth_fg {
	uint16_t        fg_id;          /* self */
	bool		in_transition;	/* is the fg being migrated? */
	int	cur_cpu;	/* the current CPU */
	int	target_cpu;	/* the migration target CPU */
	int	prev_cpu;
	unsigned int	idx;		/* the flow index */
	unsigned int	dev_idx;

	spinlock_t	lock;		/* protects fg data during migration */

	void 		*perfg;		/* per-flowgroup variables */
	struct rte_flow*	fdir_id;

	void (*steer)(struct eth_rx_queue *target);

	int eth;

	// LWIP/TCP globals (per flow)
	struct timer          tcpip_timer;
	bool                  tcp_active_pcb_changed;
	bool                  tcp_timer;
	/* Counts timer passes like pcb->last_timer: a bool stays 1 and
	 * tcp_slowtmr() would skip every active PCB after its first pass. */
	uint8_t               tcp_timer_ctr;

	uint32_t              iss;
	uint32_t              tcp_ticks;
	struct hlist_head     active_buckets; // tcp_hash_entry list
	struct hlist_head     tw_pcbs;        // tcp_pcb
	struct hlist_head     bound_pcbs;     // tcp_pcb
	struct tcp_hash_entry active_tbl[TCP_ACTIVE_PCBS_MAX_BUCKETS];

};

struct eth_fg_listener {
	void (*prepare)(struct eth_fg *fg);	/* called before a migration */
	void (*finish)(struct eth_fg *fg);	/* called after a migration */
	struct list_node n;
};

extern void eth_fg_register_listener(struct eth_fg_listener *l);
extern void eth_fg_unregister_listener(struct eth_fg_listener *l);

extern void eth_fg_init(struct eth_fg *fg, unsigned int idx);
extern int eth_fg_init_cpu(struct eth_fg *fg);
extern void eth_fg_free(struct eth_fg *fg);
extern void eth_fg_assign_to_cpu(bitmap_ptr fg_bitmap, int cpu);

extern struct eth_fg *dev_fgs[RTE_MAX_ETHPORTS];
extern int nr_flow_groups[RTE_MAX_ETHPORTS];

extern struct eth_fg *fgs[ETH_MAX_TOTAL_FG + NCPU];

static inline int outbound_fg_idx(void)
{
	return ETH_MAX_TOTAL_FG + percpu_get(cpu_nr);
}

static inline int outbound_fg_idx_remote(int cpu)
{
	return ETH_MAX_TOTAL_FG + cpu;
}

static inline struct eth_fg *outbound_fg(void)
{
	return fgs[outbound_fg_idx()];
}

static inline struct eth_fg *outbound_fg_remote(int cpu)
{
	return fgs[outbound_fg_idx_remote(cpu)];
}

static inline struct eth_fg *get_ethfg_from_id(int fg_id)
{
	if (fg_id < 0)
		return NULL;
	else
		return fgs[fg_id];
}

DECLARE_PERCPU(unsigned int, cpu_numa_node);

struct rte_mbuf;

int eth_recv_handle_fg_transition(struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt);
