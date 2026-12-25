/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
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

/* ----------------------------------------------------------------------------
 * Compact ring, version SB_RING_VERSION_COMPACT
 * (DPDK RX/TX and socket-mux rings; the eBPF ring stays version 1).
 * The record area is a byte stream of whole records, each 8-byte aligned and
 * sized by its type (sb_rec2_size()); capacity and write_idx count bytes, and
 * write_idx is published once per DPDK burst or socket-mux hook call and at
 * fini, so every byte below it belongs to a whole record. Per-ring constants
 * sit in the header: tid, port_or_worker (DPDK port or mux worker id),
 * queue_id, driver_name, and, once the ring's thread is found pinned to one
 * CPU, that CPU (cpu2, with SB_RING2_F_CPU in flags2). A record carries its
 * own cpu, with SB_REC2_F_CPU in its flags, whenever its thread was not
 * pinned to the header's CPU. A socket-mux request names its connection by a
 * per-ring conn id, whose 4-tuple a CONN record gave once at accept; a DPDK
 * packet record carries its 4-tuple (a conn-id lookup per packet measured
 * dearer than writing it). CLOCK_SYNC keeps its 64-byte version-1 layout.
 * ------------------------------------------------------------------------- */
#define SB_RING_VERSION_COMPACT 2U
#define SB_RING2_F_CPU          (1U << 0)
#define SB_REC_CONN             11 /* mux: conn id -> 4-tuple, at accept */
#define SB_REC_DPDK_EXT         12 /* follows a DPDK packet record flagged SB_REC2_F_EXT */
#define SB_REC2_F_CPU           0x80U /* the record's cpu field is valid */
#define SB_REC2_F_EXT           0x40U /* DPDK packet: an SB_REC_DPDK_EXT record follows */

struct sb_ring2_hdr_tail {    /* sb_ring_header bytes 96..127 (reserved[]) */
	uint32_t clock_domain;    /* reserved[0..3]: SB_RING_CLOCK_* (0 in DPDK and socket-mux rings) */
	uint16_t cpu2;
	uint16_t flags2;
	uint8_t  reserved[24];
};

struct sb_rec2_conn_isn {     /* SB_REC_CONN_ISN, 32 B */
	uint8_t  type;
	uint8_t  dir;
	uint16_t cpu;
	uint32_t first_data_seq;
	uint64_t ts;
	uint32_t cli_ip;
	uint32_t srv_ip;
	uint16_t cli_port;
	uint16_t srv_port;
	uint8_t  flags;
	uint8_t  pad[3];
};

struct sb_rec2_dpdk_pkt {     /* SB_REC_DPDK_RX / SB_REC_DPDK_TX, 32 B */
	uint8_t  type;
	uint8_t  flags;           /* bit0 has_t0_hw (t0 in the EXT record), F_EXT, F_CPU */
	uint16_t cpu;
	uint32_t tcp_seq;
	uint64_t rdtsc;
	uint32_t cli_ip;
	uint32_t srv_ip;
	uint16_t cli_port;
	uint16_t srv_port;
	uint16_t payload_len;     /* 0xFFFF: the EXT record's payload_len */
	uint16_t batch_len;
};

struct sb_rec2_dpdk_ext {     /* SB_REC_DPDK_EXT, 16 B */
	uint8_t  type;
	uint8_t  flags;
	uint16_t pad;
	uint32_t payload_len;
	uint64_t t0_nic_raw;
};

struct sb_rec2_idle_edge {    /* SB_REC_IDLE_EDGE, 24 B */
	uint8_t  type;
	uint8_t  layer;
	uint8_t  state;
	uint8_t  flags;
	uint16_t cpu;
	uint16_t pad;
	uint64_t ts;
	uint64_t enter_ts;
};

struct sb_rec2_mux_req {      /* SB_REC_MUX_REQ, 40 B */
	uint8_t  type;
	uint8_t  flags;           /* bit0 has_t3, F_CPU */
	uint16_t cpu;
	uint32_t conn_id;
	uint64_t t5_send_exit;
	uint32_t dt3_epoll_ret;
	uint32_t dt4_recv_enter;
	uint32_t dt4_recv_exit;
	uint32_t dt5_send_enter;
	uint32_t rx_bytes_end;
	uint32_t tx_bytes_end;
};

struct sb_rec2_conn {         /* SB_REC_CONN, 24 B */
	uint8_t  type;
	uint8_t  flags;
	uint16_t pad;
	uint32_t conn_id;
	uint32_t cli_ip;
	uint32_t srv_ip;
	uint16_t cli_port;
	uint16_t srv_port;
	uint32_t pad2;
};

struct sb_rec2_tx_submit {    /* SB_REC_TX_SUBMIT, 24 B */
	uint8_t  type;
	uint8_t  flags;
	uint16_t cpu;
	uint32_t submitted;
	uint64_t enter_ts;
	uint64_t exit_ts;
};

/* A compact record's size from its type byte; 0 for a type a compact ring never holds. */
static inline uint32_t sb_rec2_size(uint8_t type)
{
	switch (type) {
	case 1:  return 64; /* SB_REC_CLOCK_SYNC, version-1 layout */
	case 2:  return 32; /* SB_REC_CONN_ISN */
	case 3:
	case 4:  return 32; /* SB_REC_DPDK_RX / TX */
	case 5:  return 24; /* SB_REC_IDLE_EDGE */
	case 6:  return 40; /* SB_REC_MUX_REQ */
	case 10: return 24; /* SB_REC_TX_SUBMIT */
	case 11: return 24; /* SB_REC_CONN */
	case 12: return 16; /* SB_REC_DPDK_EXT */
	default: return 0;
	}
}

#ifndef __cplusplus
_Static_assert(sizeof(struct sb_ring2_hdr_tail) == 32, "sb_ring2_hdr_tail must be 32 bytes");
_Static_assert(sizeof(struct sb_rec2_conn_isn) == 32, "sb_rec2_conn_isn must be 32 bytes");
_Static_assert(sizeof(struct sb_rec2_dpdk_pkt) == 32, "sb_rec2_dpdk_pkt must be 32 bytes");
_Static_assert(sizeof(struct sb_rec2_dpdk_ext) == 16, "sb_rec2_dpdk_ext must be 16 bytes");
_Static_assert(sizeof(struct sb_rec2_idle_edge) == 24, "sb_rec2_idle_edge must be 24 bytes");
_Static_assert(sizeof(struct sb_rec2_mux_req) == 40, "sb_rec2_mux_req must be 40 bytes");
_Static_assert(sizeof(struct sb_rec2_conn) == 24, "sb_rec2_conn must be 24 bytes");
_Static_assert(sizeof(struct sb_rec2_tx_submit) == 24, "sb_rec2_tx_submit must be 24 bytes");
#endif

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
