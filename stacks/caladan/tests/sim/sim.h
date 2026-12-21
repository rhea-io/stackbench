/*
 * sim.h - a SIMULATED Caladan runtime for the TCP tests in this directory
 *
 * runtime.c provides test doubles for the runtime functions that
 * runtime/net/tcp.c, tcp_in.c, tcp_out.c and tcp_debug.c call: one kthread
 * whose per-thread variables are plain globals (GS base 0), a manual clock,
 * mbufs from the C heap, a log of the TCP segments sent, deferred RCU frees
 * and allocation counters. No IOKernel, ksched, DPDK or NIC is involved.
 */

#pragma once

#include <base/types.h>
#include <net/ip.h>
#include <net/mbuf.h>

#define SIM_LOCAL_IP	MAKE_IP_ADDR(10, 0, 0, 1)
#define SIM_PEER_IP	MAKE_IP_ADDR(10, 0, 0, 2)

/* a TCP segment as Caladan sent it */
struct sim_seg {
	uint8_t		flags;
	uint32_t	seq;
	uint32_t	ack;
	uint32_t	win;	/* as on the wire, before scaling */
	unsigned int	len;	/* payload bytes */
};

#define SIM_TX_MAX	1024

extern struct sim_seg sim_tx[SIM_TX_MAX];
extern unsigned int sim_tx_count;

/* live mbufs and smalloc() items, and trans_table_remove() calls */
extern long sim_live_mbufs, sim_live_allocs, sim_trans_removed;
/* non-fatal WARN()s */
extern int sim_warnings;
/* lets thread_spawn() run the thread to its end at once */
extern bool sim_spawn_allowed;
/* makes net_tx_alloc_mbuf() fail */
extern bool sim_tx_nomem;

extern void sim_init(void);
extern void sim_advance(uint64_t us);
extern struct mbuf *sim_rx_mbuf(void);
extern void sim_rcu_quiesce(void);
