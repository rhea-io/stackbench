/* SPDX-License-Identifier: BSD-3-Clause
 * Stackbench opt-in per-request latency breakdown tracer (DPDK ethdev hook).
 */

#ifndef STACKBENCH_TRACE_H
#define STACKBENCH_TRACE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SB_CTRL_MAGIC   0x53425443U /* "SBTC" */
#define SB_CTRL_VERSION 1U

struct sb_trace_ctrl {
	uint32_t magic;
	uint32_t version;
	uint32_t active;        /* 0=paused, 1=open (atomic load/store) */
	uint32_t window_id;
	uint64_t open_mono_ns;
	uint64_t close_mono_ns;
	uint8_t  pad[32];
};

_Static_assert(sizeof(struct sb_trace_ctrl) == 64,
	       "struct sb_trace_ctrl must be 64 bytes");

#define SB_RING_MAGIC   0x53425247U /* "SBRG" */
#define SB_RING_VERSION 1U

enum sb_ring_kind {
	SB_RING_DPDK_RX = 1,
	SB_RING_DPDK_TX = 2,
	SB_RING_MUX     = 3,
	SB_RING_EBPF    = 4,
};

struct sb_ring_header {
	uint32_t magic;
	uint32_t version;
	uint32_t kind;
	uint32_t pid;
	uint32_t tid;
	uint32_t port_or_worker;
	uint32_t queue_id;
	uint32_t hw_rx_ts;        /* 1 if rx_offload_timestamp + read_clock + dynfield/dynflag all active */
	uint64_t capacity;        /* number of 64B slots */
	uint64_t write_idx;       /* monotonically increasing count (release store) */
	uint64_t dropped;
	uint64_t tsc_hz_hint;
	char     driver_name[32]; /* NUL-terminated info.driver_name */
	uint8_t  reserved[32];
};

_Static_assert(sizeof(struct sb_ring_header) == 128,
	       "struct sb_ring_header must be 128 bytes");

enum sb_rec_type {
	SB_REC_NONE       = 0,
	SB_REC_CLOCK_SYNC = 1,
	SB_REC_CONN_ISN   = 2,
	SB_REC_DPDK_RX    = 3,
	SB_REC_DPDK_TX    = 4,
	SB_REC_IDLE_EDGE  = 5,
	SB_REC_MUX_REQ    = 6,
	SB_REC_EBPF_RX    = 7,
	SB_REC_EBPF_TX    = 8,
	SB_REC_EBPF_SCHED = 9,
};

#define SB_CLOCK_SYNC_F_NIC_CLK (1U << 0)
#define SB_CLOCK_SYNC_F_PHC_NS  (1U << 1)

struct sb_rec_clock_sync {
	uint8_t  type;            /* SB_REC_CLOCK_SYNC */
	uint8_t  flags;           /* bit0 = has_nic_clk, bit1 = has_phc_ns */
	uint16_t cpu;
	uint32_t tid;
	uint64_t rdtsc_lo;
	uint64_t mono_ns;         /* VDSO clock_gettime(CLOCK_MONOTONIC) */
	uint64_t rdtsc_mid;       /* brackets mono_ns with rdtsc_lo, and nic_clk with rdtsc_hi */
	uint64_t nic_clk_ticks;   /* rte_eth_read_clock raw ticks (0 if !has_nic_clk) */
	uint64_t rdtsc_hi;
	uint64_t aux;             /* 0 or nic_clk_hz_hint */
	uint8_t  pad[8];
};

_Static_assert(sizeof(struct sb_rec_clock_sync) == 64,
	       "struct sb_rec_clock_sync must be 64 bytes");

struct sb_rec_conn_isn {
	uint8_t  type;            /* SB_REC_CONN_ISN */
	uint8_t  dir;             /* 0=cli->srv SYN, 1=srv->cli SYN-ACK */
	uint16_t cpu;
	uint32_t tid;
	uint64_t ts;              /* rdtsc */
	uint32_t cli_ip;
	uint32_t srv_ip;
	uint16_t cli_port;
	uint16_t srv_port;
	uint32_t first_data_seq;  /* ntohl(th->seq) + 1 */
	uint64_t byte_offset;     /* 0 */
	uint8_t  pad[24];
};

_Static_assert(sizeof(struct sb_rec_conn_isn) == 64,
	       "struct sb_rec_conn_isn must be 64 bytes");

#define SB_DPDK_PKT_F_T0_HW   (1U << 0)

/* Ring slots start zeroed (a new file) and are never reused, so a field the
 * tracer does not write reads 0. */
struct sb_rec_dpdk_pkt {
	uint8_t  type;            /* SB_REC_DPDK_RX or SB_REC_DPDK_TX */
	uint8_t  flags;           /* bit0 = has_t0_hw; other bits 0 */
	uint16_t cpu;
	uint32_t tid;
	uint64_t rdtsc;           /* T1 for RX, T6 for TX */
	uint64_t t0_nic_raw;      /* mbuf dynfield raw timestamp if RX & has_t0_hw, else 0 */
	uint32_t cli_ip;
	uint32_t srv_ip;
	uint16_t cli_port;
	uint16_t srv_port;
	uint32_t tcp_seq;         /* ntohl(th->seq) */
	uint32_t payload_len;
	uint16_t port_id;
	uint16_t queue_id;
	uint16_t batch_len;
	uint16_t batch_idx;       /* not written: 0 */
	uint8_t  pad[12];
};

_Static_assert(sizeof(struct sb_rec_dpdk_pkt) == 64,
	       "struct sb_rec_dpdk_pkt must be 64 bytes");

#define SB_IDLE_LAYER_DPDK_RX   0U
#define SB_IDLE_LAYER_MUX_EPOLL 1U

#define SB_IDLE_STATE_EXIT  0U
#define SB_IDLE_STATE_ENTER 1U
#define SB_IDLE_STATE_SPAN  2U

struct sb_rec_idle_edge {
	uint8_t  type;            /* SB_REC_IDLE_EDGE */
	uint8_t  layer;           /* 0=dpdk_rx, 1=mux_epoll */
	uint8_t  state;           /* 1=enter_idle, 0=exit_idle, 2=span [enter_ts, ts] */
	uint8_t  pad0;
	uint16_t cpu;
	uint16_t pad1;
	uint64_t ts;              /* rdtsc (exit_ts when state == SB_IDLE_STATE_SPAN) */
	uint32_t tid;
	uint32_t port_or_worker;
	uint32_t queue_id;
	uint32_t pad2;
	uint64_t enter_ts;        /* rdtsc enter_ts when state == SB_IDLE_STATE_SPAN, else 0 */
	uint8_t  pad[24];
};

_Static_assert(sizeof(struct sb_rec_idle_edge) == 64,
	       "struct sb_rec_idle_edge must be 64 bytes");
_Static_assert(offsetof(struct sb_rec_idle_edge, enter_ts) == 32,
	       "sb_rec_idle_edge.enter_ts must be at offset 32");

union sb_trace_rec {
	uint8_t                  raw[64];
	uint8_t                  type;
	struct sb_rec_clock_sync clock_sync;
	struct sb_rec_conn_isn   conn_isn;
	struct sb_rec_dpdk_pkt   dpdk_pkt;
	struct sb_rec_idle_edge  idle_edge;
};

_Static_assert(sizeof(union sb_trace_rec) == 64,
	       "union sb_trace_rec must be 64 bytes");

/* DPDK ethdev internal hook entry points (called from lib/ethdev/rte_ethdev.c). */
struct rte_eth_conf;

int stackbench_trace_prepare_conf(uint16_t port_id,
				  const struct rte_eth_conf *orig_conf,
				  struct rte_eth_conf *out_conf,
				  int *added_rx_ts);

void stackbench_trace_on_start(uint16_t port_id);

#ifdef __cplusplus
}
#endif

#endif /* STACKBENCH_TRACE_H */
