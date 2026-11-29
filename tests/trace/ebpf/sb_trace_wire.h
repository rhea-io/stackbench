#ifndef SB_TRACE_WIRE_H
#define SB_TRACE_WIRE_H

#ifdef __bpf__
/* Minimal fixed-width types for BPF target without libc <stdint.h>. */
typedef unsigned char      uint8_t;
typedef unsigned short     uint16_t;
typedef unsigned int       uint32_t;
typedef unsigned long long uint64_t;
typedef signed char        int8_t;
typedef short              int16_t;
typedef int                int32_t;
typedef long long          int64_t;
#else
#include <stddef.h>
#include <stdint.h>
#endif

/* ============================================================================
 * 1. Control file (<STACKBENCH_TRACE_DIR>/ctrl, 64 bytes)
 * ============================================================================ */

#define SB_CTRL_MAGIC   0x53425443U /* "SBTC" */
#define SB_CTRL_VERSION 1U

#define SB_EBPF_REQ_INIT_SYN 0U
#define SB_EBPF_REQ_OPEN     1U
#define SB_EBPF_REQ_CLOSED   2U
#define SB_EBPF_REQ_STOP_BIT (1U << 31)

struct sb_trace_ctrl {
    uint32_t magic;
    uint32_t version;
    uint32_t active;        /* 0=paused, 1=open */
    uint32_t window_id;
    uint64_t open_mono_ns;
    uint64_t close_mono_ns;
    uint32_t collector_pid; /* 0 if no eBPF collector attached */
    uint32_t ebpf_req;      /* cross-process futex word: SB_EBPF_REQ_* */
    uint32_t ebpf_ack;      /* cross-process futex word: last acked state */
    uint32_t ebpf_status;   /* 0=ok, nonzero=error reported by collector */
    uint8_t  pad[16];
};

/* ============================================================================
 * 2. Ring file header (128 bytes)
 * ============================================================================ */

#define SB_RING_MAGIC   0x53425247U /* "SBRG" */
#define SB_RING_VERSION 1U

enum sb_ring_kind {
    SB_RING_DPDK_RX = 1,
    SB_RING_DPDK_TX = 2,
    SB_RING_MUX     = 3,
    SB_RING_EBPF    = 4,
    SB_RING_KTRACE  = 5,   /* in-kernel tracer (/dev/sb_ktrace): EBPF_RX/TX/SCHED spans, CLOCK_SYNC */
};

/* sb_ring_header.reserved[0..3] (little-endian uint32): the clock of every
 * record timestamp of the ring that is not a CLOCK_SYNC anchor. EBPF_RX/TX
 * t2_or_t6 and EBPF_SCHED mono_ns (and a span's enter in prev_state) are raw
 * TSC values under SB_RING_CLOCK_TSC, mapped to CLOCK_MONOTONIC with the
 * CLOCK_SYNC anchors like every other rdtsc stamp. */
#define SB_RING_CLOCK_MONO_NS 0U
#define SB_RING_CLOCK_TSC     1U

struct sb_ring_header {
    uint32_t magic;
    uint32_t version;
    uint32_t kind;
    uint32_t pid;
    uint32_t tid;
    uint32_t port_or_worker;
    uint32_t queue_id;
    uint32_t hw_rx_ts;        /* 1 if NIC HW RX timestamps + clock/PHC active, else 0 */
    uint64_t capacity;
    uint64_t write_idx;
    uint64_t dropped;
    uint64_t tsc_hz_hint;
    char     driver_name[32];
    uint8_t  reserved[32];    /* bytes 96..127 -> exact 128-byte header */
};

/* ============================================================================
 * 3. 64-byte Trace Records (all little-endian; IPs/ports host byte order,
 *    server-centric: cli_ip/cli_port = client, srv_ip/srv_port = server)
 * ============================================================================ */

enum sb_rec_type {
    SB_REC_CLOCK_SYNC = 1,
    SB_REC_CONN_ISN   = 2,
    SB_REC_DPDK_RX    = 3,
    SB_REC_DPDK_TX    = 4,
    SB_REC_IDLE_EDGE  = 5,
    SB_REC_MUX_REQ    = 6,
    SB_REC_EBPF_RX    = 7,
    SB_REC_EBPF_TX    = 8,
    SB_REC_EBPF_SCHED = 9,
    SB_REC_TX_SUBMIT  = 10,
};

/* Flag & enum constants */
#define SB_DELTA_NONE              0xFFFFFFFFU

#define SB_CLOCK_SYNC_HAS_NIC_CLK  (1U << 0)
/* SB_RING_KTRACE: a PHC anchor besides the TSC/MONO one (rdtsc_lo, mono_ns,
 * rdtsc_mid): nic_clk_ticks = the NIC's PHC in ns, rdtsc_hi = TSC at the
 * midpoint of the narrowest PTP_SYS_OFFSET_EXTENDED sample, aux = that
 * sample's width in ns. */
#define SB_CLOCK_SYNC_HAS_PHC_NS   (1U << 1)

#define SB_CONN_ISN_CLI_SYN        0U
#define SB_CONN_ISN_SRV_SYNACK     1U
#define SB_CONN_ISN_LINUX_RX_BASE  2U
#define SB_CONN_ISN_LINUX_TX_BASE  3U

#define SB_DPDK_FLAG_HAS_T0_HW     (1U << 0)

#define SB_IDLE_LAYER_DPDK_RX      0U
#define SB_IDLE_LAYER_MUX_EPOLL    1U
#define SB_IDLE_STATE_EXIT         0U
#define SB_IDLE_STATE_ENTER        1U
#define SB_IDLE_STATE_SPAN         2U

#define SB_MUX_FLAG_HAS_T3         (1U << 0)

#define SB_EBPF_FLAG_HAS_T0_HW     (1U << 0)
#define SB_EBPF_FLAG_HAS_T1_SW     (1U << 1)
#define SB_EBPF_FLAG_T1_TSC        (1U << 2)  /* t1_skb_tstamp_ns is a TSC value (SB_RING_CLOCK_TSC rings) */

#define SB_SCHED_SWITCH            1U
#define SB_SCHED_WAKING            2U
#define SB_SCHED_IRQ_ENTRY         3U
#define SB_SCHED_IRQ_EXIT          4U
#define SB_SCHED_SOFTIRQ_ENTRY     5U
#define SB_SCHED_SOFTIRQ_EXIT      6U
#define SB_SCHED_IRQ_SPAN          7U
#define SB_SCHED_SOFTIRQ_SPAN      8U

struct sb_rec_clock_sync {
    uint8_t  type;          /* SB_REC_CLOCK_SYNC (1) */
    uint8_t  flags;         /* bit0=has_nic_clk, bit1=has_phc_ns */
    uint16_t cpu;
    uint32_t tid;
    uint64_t rdtsc_lo;
    uint64_t mono_ns;
    uint64_t rdtsc_mid;
    uint64_t nic_clk_ticks;
    uint64_t rdtsc_hi;
    uint64_t aux;
    uint8_t  pad[8];
};

struct sb_rec_conn_isn {
    uint8_t  type;          /* SB_REC_CONN_ISN (2) */
    uint8_t  dir;           /* 0=cli->srv SYN, 1=srv->cli SYN-ACK, 2=linux_rx_base, 3=linux_tx_base */
    uint16_t cpu;
    uint32_t tid;
    uint64_t ts;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t first_data_seq;
    uint64_t byte_offset;
    uint8_t  pad[24];
};

struct sb_rec_dpdk_pkt {
    uint8_t  type;          /* SB_REC_DPDK_RX (3) or SB_REC_DPDK_TX (4) */
    uint8_t  flags;         /* bit0=has_t0_hw */
    uint16_t cpu;
    uint32_t tid;
    uint64_t rdtsc;
    uint64_t t0_nic_raw;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t tcp_seq;
    uint32_t payload_len;
    uint16_t port_id;
    uint16_t queue_id;
    uint16_t batch_len;
    uint16_t batch_idx;
    uint8_t  pad[12];
};

struct sb_rec_idle_edge {
    uint8_t  type;          /* SB_REC_IDLE_EDGE (5) */
    uint8_t  layer;         /* 0=dpdk_rx, 1=mux_epoll */
    uint8_t  state;         /* 1=enter_idle, 0=exit_idle, 2=span [enter_ts, ts] */
    uint8_t  pad0;
    uint16_t cpu;
    uint16_t pad1;
    uint64_t ts;            /* edge timestamp, or span exit timestamp when state == SB_IDLE_STATE_SPAN */
    uint32_t tid;
    uint32_t port_or_worker;
    uint32_t queue_id;
    uint32_t pad2;
    uint64_t enter_ts;      /* span enter timestamp when state == SB_IDLE_STATE_SPAN, else 0 */
    uint8_t  pad[24];
};

struct sb_rec_mux_req {
    uint8_t  type;          /* SB_REC_MUX_REQ (6) */
    uint8_t  flags;         /* bit0=has_t3 */
    uint16_t cpu;
    uint32_t tid;
    uint64_t t5_send_exit;
    uint32_t dt3_epoll_ret;
    uint32_t dt4_recv_enter;
    uint32_t dt4_recv_exit;
    uint32_t dt5_send_enter;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t rx_bytes_end;
    uint32_t tx_bytes_end;
    uint32_t rx_len;
    uint32_t tx_len;
    uint32_t worker_id;
};

struct sb_rec_ebpf_pkt {
    uint8_t  type;          /* SB_REC_EBPF_RX (7) or SB_REC_EBPF_TX (8) */
    uint8_t  flags;         /* bit0=has_t0_hw, bit1=has_t1_sw */
    uint16_t cpu;
    uint32_t tid;
    uint64_t t2_or_t6_mono_ns;
    uint64_t t0_hwtstamp_ns;
    uint64_t t1_skb_tstamp_ns;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t tcp_seq;
    uint32_t payload_len;
    uint8_t  pad[12];
};

struct sb_rec_ebpf_sched {
    uint8_t  type;          /* SB_REC_EBPF_SCHED (9) */
    uint8_t  subtype;       /* 1=sched_switch, 2=sched_waking, 3=irq_entry, 4=irq_exit, 5=softirq_entry, 6=softirq_exit */
    uint16_t cpu;
    uint32_t tid;
    uint64_t mono_ns;
    uint32_t prev_pid;
    uint32_t next_pid;
    uint64_t prev_state;
    uint32_t prev_tgid;
    uint32_t next_tgid;
    uint8_t  pad[24];
};

struct sb_rec_tx_submit {
    uint8_t  type;          /* SB_REC_TX_SUBMIT (10) */
    uint8_t  flags;         /* 0 */
    uint16_t cpu;
    uint32_t tid;
    uint64_t enter_ts;      /* rdtsc before io_uring_submit() */
    uint64_t exit_ts;       /* rdtsc after io_uring_submit() */
    uint32_t worker_id;
    uint32_t submitted;     /* io_uring_submit() return value (> 0) */
    uint8_t  pad[32];
};

union sb_trace_rec {
    uint8_t                  raw[64];
    uint8_t                  type;
    struct sb_rec_clock_sync clock_sync;
    struct sb_rec_conn_isn   conn_isn;
    struct sb_rec_dpdk_pkt   dpdk_pkt;
    struct sb_rec_idle_edge  idle_edge;
    struct sb_rec_mux_req    mux_req;
    struct sb_rec_ebpf_pkt   ebpf_pkt;
    struct sb_rec_ebpf_sched ebpf_sched;
    struct sb_rec_tx_submit  tx_submit;
};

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

/*
 * Compact ring version 3: the socket-mux ring of a framed worker, one whose
 * application marks where each request and response ends
 * (mux_trace_request_end() / mux_trace_response_end()). It holds the version-2
 * records except SB_REC_MUX_REQ, and one SB_REC_MUX_REQ_FRAMED per request:
 * the sb_rec2_mux_req layout with rx_bytes_end and tx_bytes_end the exact
 * stream offsets after the request and after its response; t4 the recv that
 * returned the request's first byte (enter, and t3 before it) and the one
 * that returned its last byte (exit); t5 the first send of a response byte
 * (enter) and the send of its last byte (exit, the anchor). A request whose
 * stamps the tracer lost (stamp_alloc_fail) has no record and counts in
 * dropped. A worker whose application never marks a request keeps version 2.
 */
#define SB_RING_VERSION_FRAMED  3U
#define SB_REC_MUX_REQ_FRAMED   13

struct sb_ring2_hdr_tail {    /* sb_ring_header bytes 96..127 (reserved[]) */
    uint32_t clock_domain;    /* reserved[0..3]: SB_RING_CLOCK_* (0 in DPDK and socket-mux rings) */
    uint16_t cpu2;
    uint16_t flags2;
    uint64_t stamp_alloc_fail; /* version 3: stamps not stored for want of memory (0 in version 2) */
    uint8_t  reserved[16];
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
    case 13: return 40; /* SB_REC_MUX_REQ_FRAMED, version 3 */
    default: return 0;
    }
}

#ifndef __cplusplus
_Static_assert(sizeof(struct sb_ring2_hdr_tail) == 32, "sb_ring2_hdr_tail must be 32 bytes");
_Static_assert(offsetof(struct sb_ring2_hdr_tail, stamp_alloc_fail) == 8, "stamp_alloc_fail at header byte 104");
_Static_assert(sizeof(struct sb_rec2_conn_isn) == 32, "sb_rec2_conn_isn must be 32 bytes");
_Static_assert(sizeof(struct sb_rec2_dpdk_pkt) == 32, "sb_rec2_dpdk_pkt must be 32 bytes");
_Static_assert(sizeof(struct sb_rec2_dpdk_ext) == 16, "sb_rec2_dpdk_ext must be 16 bytes");
_Static_assert(sizeof(struct sb_rec2_idle_edge) == 24, "sb_rec2_idle_edge must be 24 bytes");
_Static_assert(sizeof(struct sb_rec2_mux_req) == 40, "sb_rec2_mux_req must be 40 bytes");
_Static_assert(sizeof(struct sb_rec2_conn) == 24, "sb_rec2_conn must be 24 bytes");
_Static_assert(sizeof(struct sb_rec2_tx_submit) == 24, "sb_rec2_tx_submit must be 24 bytes");
#endif

/* ============================================================================
 * 4. eBPF collector runtime configuration map value
 * ============================================================================ */

#define SB_EBPF_CPU_MASK_WORDS 16 /* 16 * 64 = 1024 CPUs */

/* sb_ebpf_cfg.enable_net mode constants */
#define SB_EBPF_NET_OFF      0U
#define SB_EBPF_NET_LINUX    1U
#define SB_EBPF_NET_AFPACKET 2U

struct sb_ebpf_cfg {
    uint32_t active;
    uint32_t enable_net;    /* SB_EBPF_NET_OFF (0), SB_EBPF_NET_LINUX (1), SB_EBPF_NET_AFPACKET (2) */
    uint32_t target_ifindex;
    uint32_t target_srv_port;
    uint32_t filter_cpus;   /* 0=all CPUs, 1=apply cpu_mask */
    uint32_t hw_rx_ts;      /* 0=skip shinfo->hwtstamps, 1=read shinfo->hwtstamps */
    uint64_t cpu_mask[SB_EBPF_CPU_MASK_WORDS];
};

/* Lockless per-CPU partitioned BPF_F_MMAPABLE log_map & span collapse state */
#define SB_MAX_CPUS      256U
#define SB_MAX_LOG_PARTS 128U
#define SB_ISN_MAP_CAP   65536U

struct sb_log_part {
    uint32_t write_idx;
    uint32_t dropped;
    uint32_t base;
    uint32_t cap;
    uint8_t  pad[48];
} __attribute__((aligned(64)));

struct sb_cpu_sched_state {
    uint64_t irq_enter_ns;
    uint64_t softirq_enter_ns;
    uint32_t irq_depth;
    uint32_t irq_vec;
    uint32_t softirq_vec;
    uint8_t  pad[36];
} __attribute__((aligned(64)));

/* ============================================================================
 * 5. In-kernel tracer ABI (/dev/sb_ktrace), mirroring the kernel's
 *    include/uapi/linux/sb_ktrace.h (tests/trace/kernel's patches)
 * ============================================================================ */

#define SB_KTRACE_ABI_VERSION    1U
#define SB_KTRACE_SHM_MAGIC      0x53424b54U /* "SBKT" */
#define SB_KTRACE_MAX_PARTS      256U
#define SB_KTRACE_CPU_MASK_WORDS 16U
#define SB_KTRACE_F_RX_TSC       (1U << 0)   /* T1 = rdtsc at the netif RX point (required) */
#define SB_KTRACE_F_NETIF_RX     (1U << 1)   /* RX records at netif_receive_skb, for AF_PACKET stacks */
#define SB_KTRACE_PKT_HAS_T0_HW  (1U << 0)   /* RX record: t0 = skb hardware stamp, ns of the NIC's PHC (0004) */

struct sb_ktrace_cfg {
    uint32_t abi_version;
    uint32_t flags;
    uint32_t target_ifindex;
    uint32_t target_srv_port;
    uint64_t cpu_mask[SB_KTRACE_CPU_MASK_WORDS];
    uint64_t buf_bytes;
};

struct sb_ktrace_part {
    uint32_t write_idx;
    uint32_t dropped;
    uint32_t base;
    uint32_t cap;
    uint32_t netif_stamps;
    uint8_t  pad[44];
};

struct sb_ktrace_shm {
    uint32_t magic;
    uint32_t abi_version;
    uint32_t n_parts;
    uint32_t rec_size;
    uint64_t rec_offset;
    uint64_t n_recs;
    uint64_t tsc_khz;
    uint64_t rx_tstamp_overwritten;
    uint64_t rx_hwtstamp_seen;
    uint64_t rx_no_t1;
    uint8_t  pad[64];
    struct sb_ktrace_part parts[SB_KTRACE_MAX_PARTS];
};

#define SB_KTRACE_IOC_CONFIG _IOW(0xB5, 1, struct sb_ktrace_cfg)
#define SB_KTRACE_IOC_START  _IO(0xB5, 2)
#define SB_KTRACE_IOC_STOP   _IO(0xB5, 3)

/* Compile-time layout assertions */
_Static_assert(sizeof(struct sb_trace_ctrl) == 64, "sb_trace_ctrl must be 64 bytes");
_Static_assert(sizeof(struct sb_ring_header) == 128, "sb_ring_header must be 128 bytes");
_Static_assert(sizeof(struct sb_rec_clock_sync) == 64, "sb_rec_clock_sync must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_conn_isn) == 64, "sb_rec_conn_isn must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_dpdk_pkt) == 64, "sb_rec_dpdk_pkt must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_idle_edge) == 64, "sb_rec_idle_edge must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_mux_req) == 64, "sb_rec_mux_req must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_ebpf_pkt) == 64, "sb_rec_ebpf_pkt must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_ebpf_sched) == 64, "sb_rec_ebpf_sched must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_tx_submit) == 64, "sb_rec_tx_submit must be 64 bytes");
_Static_assert(sizeof(union sb_trace_rec) == 64, "sb_trace_rec must be 64 bytes");
_Static_assert(sizeof(struct sb_log_part) == 64, "sb_log_part must be 64 bytes");
_Static_assert(sizeof(struct sb_cpu_sched_state) == 64, "sb_cpu_sched_state must be 64 bytes");
_Static_assert(sizeof(struct sb_ktrace_cfg) == 152, "sb_ktrace_cfg must be 152 bytes");
_Static_assert(sizeof(struct sb_ktrace_part) == 64, "sb_ktrace_part must be 64 bytes");
_Static_assert(sizeof(struct sb_ktrace_shm) == 128 + 64 * SB_KTRACE_MAX_PARTS, "sb_ktrace_shm layout");
#ifndef __bpf__
_Static_assert(offsetof(struct sb_rec_idle_edge, enter_ts) == 32, "sb_rec_idle_edge.enter_ts must be at offset 32");
#endif

#endif /* SB_TRACE_WIRE_H */
