// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Stackbench opt-in per-request latency breakdown eBPF CO-RE collector.
 *
 * Nix-sandbox-safe: does NOT require /sys/kernel/btf/vmlinux at compile time.
 * Uses minimal __attribute__((preserve_access_index)) kernel type definitions
 * relocated against target kernel BTF at load time by libbpf CO-RE.
 *
 * Low-overhead 100%-capture design:
 *  - All hot-path probes (sched/irq/softirq, fentry/tcp_queue_rcv,
 *    tp_btf/net_dev_xmit, tp_btf/netif_receive_skb) use BPF trampolines
 *    (tp_btf / fentry), direct BTF PTR_TO_BTF_ID loads, and exit in 2
 *    instructions on volatile .bss `g_active == 0`.
 *  - Lockless per-CPU partitioned BPF_F_MMAPABLE BPF_MAP_TYPE_ARRAY (`log_map`)
 *    replaces BPF_MAP_TYPE_RINGBUF — zero spinlocks, zero irqsave, zero
 *    userspace wakeups during the active measurement window.
 *  - Dedicated `isn_map` (BPF_F_MMAPABLE array) isolates pre-open CONN_ISN
 *    handshakes from active window `log_map` partitions.
 *  - IRQ and softirq entry/exit pairs collapse in-kernel into a single span
 *    record (`SB_SCHED_IRQ_SPAN` / `SB_SCHED_SOFTIRQ_SPAN`), expanded back to
 *    ENTRY+EXIT wire records on offline flush.
 */

#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/ptrace.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#include "sb_trace_wire.h"

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef TCP_ESTABLISHED
#define TCP_ESTABLISHED 1
#endif

#ifndef TCP_SYN_RECV
#define TCP_SYN_RECV 3
#endif

#define SB_TID_FLAG_TRACKED      (1U << 0)
#define SB_TID_FLAG_OPEN_WAKE    (1U << 1)
#define SB_TID_FLAG_OPEN_PREEMPT (1U << 2)
#define SB_TID_FLAG_OPEN_MASK    (SB_TID_FLAG_OPEN_WAKE | SB_TID_FLAG_OPEN_PREEMPT)

char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* ============================================================================
 * Minimal CO-RE kernel struct declarations (relocated by libbpf at load time)
 * ============================================================================ */

struct thread_info {
    __u32 cpu;
} __attribute__((preserve_access_index));

struct task_struct {
    struct thread_info thread_info;
    int pid;
    int tgid;
} __attribute__((preserve_access_index));

struct net_device {
    int ifindex;
} __attribute__((preserve_access_index));

struct skb_shared_hwtstamps {
    __s64 hwtstamp;
} __attribute__((preserve_access_index));

struct skb_shared_info {
    struct skb_shared_hwtstamps hwtstamps;
} __attribute__((preserve_access_index));

struct sk_buff {
    __s64 tstamp;
    struct net_device *dev;
    unsigned int len;
    unsigned int data_len;
    __be16 protocol;
    __u16 transport_header;
    __u16 network_header;
    __u16 mac_header;
    unsigned int end;
    unsigned char *head;
    unsigned char *data;
    char cb[48];
} __attribute__((preserve_access_index));

struct tcp_skb_cb {
    __u32 seq;
    __u32 end_seq;
    __u8 tcp_flags;
} __attribute__((preserve_access_index));

struct sock_common {
    union {
        struct {
            __be32 skc_daddr;
            __be32 skc_rcv_saddr;
        };
    };
    union {
        struct {
            __be16 skc_dport;
            __u16 skc_num;
        };
    };
    unsigned short skc_family;
} __attribute__((preserve_access_index));

struct sock {
    struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct tcp_sock {
    __u32 copied_seq;
    __u32 rcv_nxt;
    __u32 snd_una;
} __attribute__((preserve_access_index));

struct trace_entry {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
} __attribute__((preserve_access_index));

struct trace_event_raw_inet_sock_set_state {
    struct trace_entry ent;
    const void *skaddr;
    int oldstate;
    int newstate;
    __u16 sport;
    __u16 dport;
    __u16 family;
    __u16 protocol;
} __attribute__((preserve_access_index));

/* ============================================================================
 * Fast-path .bss State, Partitioning & BPF Maps
 * ============================================================================ */

/* Direct .bss flags & config written by userspace via skel->bss->*. */
volatile uint32_t g_active = 0;
volatile uint32_t g_capture_syn = 0;
volatile uint32_t g_target_tid_count = 0;
volatile uint32_t g_single_target_tid = 0;
uint32_t g_single_target_flags = 0;
/* --ktrace in afpacket mode: the in-kernel tracer writes T1 = rdtsc into skb->tstamp
 * and the TX records; the AF_PACKET probes keep RX records and ISN capture. */
uint32_t g_ktrace = 0;
struct sb_ebpf_cfg g_cfg = {};

uint8_t g_cpu_to_part[SB_MAX_CPUS] = {};
struct sb_log_part g_log_parts[SB_MAX_LOG_PARTS] = {};
struct sb_cpu_sched_state g_cpu_sched[SB_MAX_CPUS] = {};
uint32_t g_isn_write_idx = 0;
uint32_t g_isn_dropped = 0;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, uint32_t);
    __type(value, uint32_t);
} target_tid_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, 1); /* resized by userspace via bpf_map__set_max_entries() before load */
    __type(key, uint32_t);
    __type(value, union sb_trace_rec);
} log_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, SB_ISN_MAP_CAP);
    __type(key, uint32_t);
    __type(value, union sb_trace_rec);
} isn_map SEC(".maps");

/* ============================================================================
 * Helpers
 * ============================================================================ */

static __always_inline int cpu_allowed(uint32_t cpu)
{
    if (!g_cfg.filter_cpus)
        return 1;
    uint32_t word = cpu >> 6;
    if (word >= SB_EBPF_CPU_MASK_WORDS)
        return 0;
    /* Prevent Clang from folding the bounds check onto a separate register
     * copy and indexing g_cfg.cpu_mask[] with an unbounded register. */
    barrier_var(word);
    word &= (SB_EBPF_CPU_MASK_WORDS - 1U);
    return (g_cfg.cpu_mask[word] >> (cpu & 63U)) & 1ULL ? 1 : 0;
}

static __always_inline uint32_t current_tid(void)
{
    return (uint32_t)bpf_get_current_pid_tgid();
}

static __always_inline union sb_trace_rec *alloc_log_slot(uint32_t cpu)
{
    uint32_t part = 0U;
    if (cpu < SB_MAX_CPUS) {
        barrier_var(cpu);
        cpu &= (SB_MAX_CPUS - 1U);
        part = (uint32_t)g_cpu_to_part[cpu];
    }
    part &= (SB_MAX_LOG_PARTS - 1U);
    barrier_var(part);

    struct sb_log_part *p = &g_log_parts[part];
    uint32_t idx = __sync_fetch_and_add(&p->write_idx, 1U);
    if (idx >= p->cap) {
        __sync_fetch_and_add(&p->dropped, 1U);
        return NULL;
    }
    uint32_t key = p->base + idx;
    return (union sb_trace_rec *)bpf_map_lookup_elem(&log_map, &key);
}

static __always_inline union sb_trace_rec *alloc_isn_slot(void)
{
    uint32_t idx = __sync_fetch_and_add(&g_isn_write_idx, 1U);
    if (idx >= SB_ISN_MAP_CAP) {
        __sync_fetch_and_add(&g_isn_dropped, 1U);
        return NULL;
    }
    return (union sb_trace_rec *)bpf_map_lookup_elem(&isn_map, &idx);
}

static __always_inline void emit_sched_rec(uint8_t subtype,
                                           uint32_t exec_cpu,
                                           uint16_t rec_cpu,
                                           uint32_t prev_pid,
                                           uint32_t next_pid,
                                           uint64_t prev_state,
                                           uint32_t prev_tgid,
                                           uint32_t next_tgid)
{
    union sb_trace_rec *rec = alloc_log_slot(exec_cpu);
    if (!rec)
        return;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->ebpf_sched.type = SB_REC_EBPF_SCHED;
    rec->ebpf_sched.subtype = subtype;
    rec->ebpf_sched.cpu = rec_cpu;
    rec->ebpf_sched.tid = 0U;
    rec->ebpf_sched.mono_ns = bpf_ktime_get_ns();
    rec->ebpf_sched.prev_pid = prev_pid;
    rec->ebpf_sched.next_pid = next_pid;
    rec->ebpf_sched.prev_state = prev_state;
    rec->ebpf_sched.prev_tgid = prev_tgid;
    rec->ebpf_sched.next_tgid = next_tgid;
}

static __always_inline void emit_conn_isn(uint8_t dir,
                                          uint16_t cpu,
                                          uint32_t tid,
                                          uint32_t cli_ip,
                                          uint32_t srv_ip,
                                          uint16_t cli_port,
                                          uint16_t srv_port,
                                          uint32_t first_data_seq,
                                          uint64_t byte_offset)
{
    union sb_trace_rec *rec = alloc_isn_slot();
    if (!rec)
        return;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->conn_isn.dir = dir;
    rec->conn_isn.cpu = cpu;
    rec->conn_isn.tid = tid;
    rec->conn_isn.ts = bpf_ktime_get_ns();
    rec->conn_isn.cli_ip = cli_ip;
    rec->conn_isn.srv_ip = srv_ip;
    rec->conn_isn.cli_port = cli_port;
    rec->conn_isn.srv_port = srv_port;
    rec->conn_isn.first_data_seq = first_data_seq;
    rec->conn_isn.byte_offset = byte_offset;
    /* Publish type last so concurrent userspace flush never reads a partial slot. */
    asm volatile("" ::: "memory");
    rec->conn_isn.type = SB_REC_CONN_ISN;
}

/* ============================================================================
 * Always-attached Scheduler / IRQ / SoftIRQ tp_btf Probes (linux + dpdk modes)
 * ============================================================================ */

SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, _Bool preempt,
             struct task_struct *prev, struct task_struct *next,
             unsigned int prev_state)
{
    (void)ctx;
    (void)preempt;
    if (!g_active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cpu))
        return 0;

    uint32_t prev_pid = (uint32_t)prev->pid;
    uint32_t next_pid = (uint32_t)next->pid;
    uint32_t prev_tgid = 0U;
    uint32_t next_tgid = 0U;

    uint32_t cnt = g_target_tid_count;
    if (cnt == 1U) {
        uint32_t target = g_single_target_tid;
        if (prev_pid == target) {
            if (next_pid == 0U || prev_state != 0U)
                return 0;
            prev_tgid = (uint32_t)prev->tgid;
            next_tgid = (uint32_t)next->tgid;
            if (prev_tgid != 0U && prev_tgid == next_tgid)
                return 0;
            __sync_fetch_and_or(&g_single_target_flags, SB_TID_FLAG_OPEN_PREEMPT);
        } else if (next_pid == target) {
            if (!(g_single_target_flags & SB_TID_FLAG_OPEN_MASK))
                return 0;
            uint32_t old = __sync_fetch_and_and(&g_single_target_flags, ~SB_TID_FLAG_OPEN_MASK);
            if (!(old & SB_TID_FLAG_OPEN_MASK))
                return 0;
            prev_tgid = (uint32_t)prev->tgid;
            next_tgid = (uint32_t)next->tgid;
        } else {
            return 0;
        }
    } else if (cnt > 1U) {
        int emit = 0;
        if (next_pid != 0U && prev_state == 0U) {
            uint32_t *pval = bpf_map_lookup_elem(&target_tid_map, &prev_pid);
            if (pval) {
                prev_tgid = (uint32_t)prev->tgid;
                next_tgid = (uint32_t)next->tgid;
                if (prev_tgid == 0U || prev_tgid != next_tgid) {
                    __sync_fetch_and_or(pval, SB_TID_FLAG_OPEN_PREEMPT);
                    emit = 1;
                }
            }
        }
        if (next_pid != 0U) {
            uint32_t *nval = bpf_map_lookup_elem(&target_tid_map, &next_pid);
            if (nval && (*nval & SB_TID_FLAG_OPEN_MASK)) {
                uint32_t old = __sync_fetch_and_and(nval, ~SB_TID_FLAG_OPEN_MASK);
                if (old & SB_TID_FLAG_OPEN_MASK) {
                    if (!emit) {
                        prev_tgid = (uint32_t)prev->tgid;
                        next_tgid = (uint32_t)next->tgid;
                        emit = 1;
                    }
                }
            }
        }
        if (!emit)
            return 0;
    } else {
        prev_tgid = (uint32_t)prev->tgid;
        next_tgid = (uint32_t)next->tgid;
    }

    emit_sched_rec(SB_SCHED_SWITCH, cpu, (uint16_t)cpu,
                   prev_pid, next_pid, (uint64_t)prev_state,
                   prev_tgid, next_tgid);
    return 0;
}

SEC("tp_btf/sched_waking")
int BPF_PROG(handle_sched_waking, struct task_struct *p)
{
    (void)ctx;
    if (!g_active)
        return 0;

    uint32_t target_pid = (uint32_t)p->pid;
    uint32_t target_cpu;
    uint32_t cnt = g_target_tid_count;

    if (cnt == 1U) {
        if (target_pid != g_single_target_tid)
            return 0;
        __sync_fetch_and_or(&g_single_target_flags, SB_TID_FLAG_OPEN_WAKE);
        target_cpu = p->thread_info.cpu;
    } else if (cnt > 1U) {
        uint32_t *val = bpf_map_lookup_elem(&target_tid_map, &target_pid);
        if (!val)
            return 0;
        __sync_fetch_and_or(val, SB_TID_FLAG_OPEN_WAKE);
        target_cpu = p->thread_info.cpu;
    } else {
        target_cpu = p->thread_info.cpu;
        if (!cpu_allowed(target_cpu))
            return 0;
    }

    uint32_t exec_cpu = bpf_get_smp_processor_id();
    emit_sched_rec(SB_SCHED_WAKING, exec_cpu, (uint16_t)target_cpu,
                   0U, target_pid, 0ULL, 0U, 0U);
    return 0;
}

SEC("tp_btf/irq_handler_entry")
int BPF_PROG(handle_irq_entry, int irq, void *action)
{
    (void)ctx;
    (void)action;
    if (!g_active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cpu) || cpu >= SB_MAX_CPUS)
        return 0;
    barrier_var(cpu);
    cpu &= (SB_MAX_CPUS - 1U);

    struct sb_cpu_sched_state *st = &g_cpu_sched[cpu];
    if (st->irq_depth == 0U) {
        st->irq_enter_ns = bpf_ktime_get_ns();
        st->irq_vec = (uint32_t)irq;
    }
    st->irq_depth++;
    return 0;
}

SEC("tp_btf/irq_handler_exit")
int BPF_PROG(handle_irq_exit, int irq, void *action, int ret)
{
    (void)ctx;
    (void)irq;
    (void)action;
    (void)ret;
    if (!g_active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cpu) || cpu >= SB_MAX_CPUS)
        return 0;
    barrier_var(cpu);
    cpu &= (SB_MAX_CPUS - 1U);

    struct sb_cpu_sched_state *st = &g_cpu_sched[cpu];
    if (st->irq_depth > 0U) {
        st->irq_depth--;
        if (st->irq_depth == 0U && st->irq_enter_ns != 0ULL) {
            uint64_t enter_ns = st->irq_enter_ns;
            uint32_t vec = st->irq_vec;
            st->irq_enter_ns = 0ULL;
            emit_sched_rec(SB_SCHED_IRQ_SPAN, cpu, (uint16_t)cpu,
                           vec, 0U, enter_ns, 0U, 0U);
        }
    }
    return 0;
}

SEC("tp_btf/softirq_entry")
int BPF_PROG(handle_softirq_entry, unsigned int vec)
{
    (void)ctx;
    if (!g_active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cpu) || cpu >= SB_MAX_CPUS)
        return 0;
    barrier_var(cpu);
    cpu &= (SB_MAX_CPUS - 1U);

    struct sb_cpu_sched_state *st = &g_cpu_sched[cpu];
    st->softirq_enter_ns = bpf_ktime_get_ns();
    st->softirq_vec = vec;
    return 0;
}

SEC("tp_btf/softirq_exit")
int BPF_PROG(handle_softirq_exit, unsigned int vec)
{
    (void)ctx;
    (void)vec;
    if (!g_active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cpu) || cpu >= SB_MAX_CPUS)
        return 0;
    barrier_var(cpu);
    cpu &= (SB_MAX_CPUS - 1U);

    struct sb_cpu_sched_state *st = &g_cpu_sched[cpu];
    if (st->softirq_enter_ns != 0ULL) {
        uint64_t enter_ns = st->softirq_enter_ns;
        uint32_t svec = st->softirq_vec;
        st->softirq_enter_ns = 0ULL;
        emit_sched_rec(SB_SCHED_SOFTIRQ_SPAN, cpu, (uint16_t)cpu,
                       svec, 0U, enter_ns, 0U, 0U);
    }
    return 0;
}

/* ============================================================================
 * Linux Network Stack Probes (attached only in --mode linux)
 * ============================================================================ */

/* Cold-path per-connection ISN capture: fires once per server handshake
 * (TCP_SYN_RECV -> TCP_ESTABLISHED) with zero per-data-packet overhead. */
SEC("tp/sock/inet_sock_set_state")
int handle_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
    if (ctx->oldstate != TCP_SYN_RECV || ctx->newstate != TCP_ESTABLISHED)
        return 0;

    if (ctx->family != AF_INET)
        return 0;

    if (!g_cfg.enable_net)
        return 0;

    const struct sock *sk = (const struct sock *)ctx->skaddr;
    if (!sk)
        return 0;

    uint16_t srv_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    if (g_cfg.target_srv_port != 0 && srv_port != (uint16_t)g_cfg.target_srv_port)
        return 0;

    uint32_t srv_ip = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
    uint32_t cli_ip = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr));
    uint16_t cli_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    const struct tcp_sock *tp = (const struct tcp_sock *)sk;
    uint32_t rx_first_seq = BPF_CORE_READ(tp, copied_seq);
    uint32_t tx_first_seq = BPF_CORE_READ(tp, snd_una);

    uint16_t cpu = (uint16_t)bpf_get_smp_processor_id();
    uint32_t tid = current_tid();

    emit_conn_isn(SB_CONN_ISN_CLI_SYN, cpu, tid,
                  cli_ip, srv_ip, cli_port, srv_port,
                  rx_first_seq, 0);
    emit_conn_isn(SB_CONN_ISN_SRV_SYNACK, cpu, tid,
                  cli_ip, srv_ip, cli_port, srv_port,
                  tx_first_seq, 0);
    return 0;
}

static __always_inline int do_tcp_queue_rcv(struct sock *sk, struct sk_buff *skb,
                                            const int use_btf)
{
    if (!g_active)
        return 0;

    if (!g_cfg.enable_net || !sk || !skb)
        return 0;

    unsigned short family;
    uint16_t srv_port;
    if (use_btf) {
        family = sk->__sk_common.skc_family;
        if (family != AF_INET)
            return 0;
        srv_port = sk->__sk_common.skc_num;
        if (g_cfg.target_srv_port != 0 && srv_port != (uint16_t)g_cfg.target_srv_port)
            return 0;
        if (g_cfg.target_ifindex != 0) {
            struct net_device *d = skb->dev;
            int ifindex = d ? d->ifindex : 0;
            if (ifindex != 0 && (uint32_t)ifindex != g_cfg.target_ifindex)
                return 0;
        }
    } else {
        family = BPF_CORE_READ(sk, __sk_common.skc_family);
        if (family != AF_INET)
            return 0;
        srv_port = BPF_CORE_READ(sk, __sk_common.skc_num);
        if (g_cfg.target_srv_port != 0 && srv_port != (uint16_t)g_cfg.target_srv_port)
            return 0;
        if (g_cfg.target_ifindex != 0) {
            int ifindex = BPF_CORE_READ(skb, dev, ifindex);
            if (ifindex != 0 && (uint32_t)ifindex != g_cfg.target_ifindex)
                return 0;
        }
    }

    /* Read 24 bytes of skb->cb once and extract tcp_skb_cb fields via CO-RE
     * field offsets (do not assume local minimal struct layout matches kernel). */
    uint8_t cb_buf[24] = {};
    if (bpf_probe_read_kernel(cb_buf, sizeof(cb_buf),
                              (const char *)skb + bpf_core_field_offset(skb->cb)) != 0)
        return 0;

    uint32_t off_seq = bpf_core_field_offset(struct tcp_skb_cb, seq);
    uint32_t off_end = bpf_core_field_offset(struct tcp_skb_cb, end_seq);
    uint32_t off_flg = bpf_core_field_offset(struct tcp_skb_cb, tcp_flags);
    if (off_seq > 20U || off_end > 20U || off_flg > 23U)
        return 0;

    uint32_t tcp_seq = 0U;
    uint32_t end_seq = 0U;
    __builtin_memcpy(&tcp_seq, cb_buf + off_seq, sizeof(tcp_seq));
    __builtin_memcpy(&end_seq, cb_buf + off_end, sizeof(end_seq));
    uint8_t tcp_flags = cb_buf[off_flg];

    int32_t delta = (int32_t)(end_seq - tcp_seq);
    if (tcp_flags & 0x02) /* SYN */
        delta--;
    if (tcp_flags & 0x01) /* FIN */
        delta--;
    if (delta <= 0)
        return 0;
    uint32_t payload_len = (uint32_t)delta;

    uint32_t srv_ip;
    uint32_t cli_ip;
    uint16_t cli_port;
    if (use_btf) {
        srv_ip = bpf_ntohl(sk->__sk_common.skc_rcv_saddr);
        cli_ip = bpf_ntohl(sk->__sk_common.skc_daddr);
        cli_port = bpf_ntohs(sk->__sk_common.skc_dport);
    } else {
        srv_ip = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
        cli_ip = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr));
        cli_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    }

    uint64_t t2_mono_ns = bpf_ktime_get_ns();
    uint64_t t0_hw = 0;
    uint8_t flags = 0;

    if (g_cfg.hw_rx_ts) {
        unsigned char *head = use_btf ? skb->head : BPF_CORE_READ(skb, head);
        unsigned int end = use_btf ? skb->end : BPF_CORE_READ(skb, end);
        if (head && end > 0) {
            const struct skb_shared_info *shinfo =
                (const struct skb_shared_info *)(head + end);
            __s64 hwts = BPF_CORE_READ(shinfo, hwtstamps.hwtstamp);
            if (hwts > 0) {
                t0_hw = (uint64_t)hwts;
                flags |= SB_EBPF_FLAG_HAS_T0_HW;
            }
        }
    }

    __s64 skb_ts = use_btf ? skb->tstamp : BPF_CORE_READ(skb, tstamp);
    uint64_t t1_sw = t2_mono_ns;
    if (skb_ts > 0) {
        t1_sw = (uint64_t)skb_ts;
        flags |= SB_EBPF_FLAG_HAS_T1_SW;
    }

    uint32_t cpu = bpf_get_smp_processor_id();
    union sb_trace_rec *rec = alloc_log_slot(cpu);
    if (!rec)
        return 0;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->ebpf_pkt.type = SB_REC_EBPF_RX;
    rec->ebpf_pkt.flags = flags;
    rec->ebpf_pkt.cpu = (uint16_t)cpu;
    rec->ebpf_pkt.tid = 0U;
    rec->ebpf_pkt.t2_or_t6_mono_ns = t2_mono_ns;
    rec->ebpf_pkt.t0_hwtstamp_ns = t0_hw;
    rec->ebpf_pkt.t1_skb_tstamp_ns = t1_sw;
    rec->ebpf_pkt.cli_ip = cli_ip;
    rec->ebpf_pkt.srv_ip = srv_ip;
    rec->ebpf_pkt.cli_port = cli_port;
    rec->ebpf_pkt.srv_port = srv_port;
    rec->ebpf_pkt.tcp_seq = tcp_seq;
    rec->ebpf_pkt.payload_len = payload_len;
    return 0;
}

SEC("fentry/tcp_queue_rcv")
int BPF_PROG(handle_tcp_queue_rcv, struct sock *sk, struct sk_buff *skb)
{
    (void)ctx;
    return do_tcp_queue_rcv(sk, skb, 1);
}

SEC("kprobe/tcp_queue_rcv")
int handle_tcp_queue_rcv_kprobe(struct pt_regs *ctx)
{
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM2(ctx);
    return do_tcp_queue_rcv(sk, skb, 0);
}

struct __attribute__((packed)) sb_ipv4_tcp_hdr {
    struct iphdr  ip;
    struct tcphdr tcp;
};

struct __attribute__((packed)) sb_eth_ipv4_tcp_hdr {
    struct ethhdr eth;
    struct iphdr  ip;
    struct tcphdr tcp;
};

/* Parse IPv4 + TCP header from skb (tp_btf PTR_TO_BTF_ID). Returns 1 on success. */
static __always_inline int parse_skb_ipv4_tcp(struct sk_buff *skb,
                                              int use_data_first,
                                              struct iphdr *iph_out,
                                              struct tcphdr *tcph_out,
                                              uint32_t *payload_len_out)
{
    unsigned char *head = skb->head;
    unsigned char *data = skb->data;
    __u16 net_hdr = skb->network_header;
    unsigned int skb_len = skb->len;

    if (!head)
        return 0;

    struct sb_ipv4_tcp_hdr hdr;
    const unsigned char *ip_ptr = use_data_first && data ? data : (head + net_hdr);
    if (bpf_probe_read_kernel(&hdr, sizeof(hdr), ip_ptr) != 0)
        return 0;

    if (hdr.ip.version != 4) {
        if (use_data_first) {
            ip_ptr = head + net_hdr;
            if (bpf_probe_read_kernel(&hdr, sizeof(hdr), ip_ptr) != 0)
                return 0;
            if (hdr.ip.version != 4)
                return 0;
        } else {
            return 0;
        }
    }

    if (hdr.ip.protocol != IPPROTO_TCP || hdr.ip.ihl < 5)
        return 0;

    *iph_out = hdr.ip;
    uint32_t ip_hdr_len = (uint32_t)hdr.ip.ihl * 4U;
    if (hdr.ip.ihl == 5) {
        *tcph_out = hdr.tcp;
    } else {
        if (bpf_probe_read_kernel(tcph_out, sizeof(*tcph_out), ip_ptr + ip_hdr_len) != 0)
            return 0;
    }

    if (tcph_out->doff < 5)
        return 0;

    uint32_t tcp_hdr_len = (uint32_t)tcph_out->doff * 4U;
    uint32_t hdr_len = ip_hdr_len + tcp_hdr_len;
    uint16_t ip_tot_len = bpf_ntohs(iph_out->tot_len);

    uint32_t payload = 0;
    if (ip_tot_len >= hdr_len) {
        payload = (uint32_t)ip_tot_len - hdr_len;
    } else if (ip_tot_len == 0) {
        /* GSO/TSO packet where IP tot_len is populated by hardware. */
        uint64_t l2_len = 0;
        if (data && ip_ptr >= data)
            l2_len = (uint64_t)(ip_ptr - data);
        if (skb_len > l2_len + hdr_len)
            payload = skb_len - (uint32_t)l2_len - hdr_len;
    }

    *payload_len_out = payload;
    return 1;
}

/* Parse Ethernet + IPv4 + TCP header starting at skb->data (tp_btf PTR_TO_BTF_ID). */
static __always_inline int parse_eth_ipv4_tcp(struct sk_buff *skb,
                                              struct iphdr *iph_out,
                                              struct tcphdr *tcph_out,
                                              uint32_t *payload_len_out)
{
    unsigned char *data = skb->data;
    unsigned int skb_len = skb->len;
    if (!data || skb_len < sizeof(struct sb_eth_ipv4_tcp_hdr))
        return 0;

    struct sb_eth_ipv4_tcp_hdr hdr;
    if (bpf_probe_read_kernel(&hdr, sizeof(hdr), data) != 0)
        return 0;
    if (hdr.eth.h_proto != bpf_htons(ETH_P_IP))
        return 0;
    if (hdr.ip.version != 4 || hdr.ip.protocol != IPPROTO_TCP || hdr.ip.ihl < 5)
        return 0;

    *iph_out = hdr.ip;
    uint32_t ip_hdr_len = (uint32_t)hdr.ip.ihl * 4U;
    if (hdr.ip.ihl == 5) {
        *tcph_out = hdr.tcp;
    } else {
        if (bpf_probe_read_kernel(tcph_out, sizeof(*tcph_out), data + ETH_HLEN + ip_hdr_len) != 0)
            return 0;
    }

    if (tcph_out->doff < 5)
        return 0;

    uint32_t tcp_hdr_len = (uint32_t)tcph_out->doff * 4U;
    uint32_t hdr_len = ip_hdr_len + tcp_hdr_len;
    uint16_t ip_tot_len = bpf_ntohs(iph_out->tot_len);

    uint32_t payload = 0;
    if (ip_tot_len >= hdr_len) {
        payload = (uint32_t)ip_tot_len - hdr_len;
    } else if (ip_tot_len == 0) {
        if (skb_len > (uint32_t)ETH_HLEN + hdr_len)
            payload = skb_len - (uint32_t)ETH_HLEN - hdr_len;
    }

    *payload_len_out = payload;
    return 1;
}

/* AF_PACKET RX probe (attached ONLY in --mode afpacket, e.g. gVisor):
 * captures client SYN ISNs even while !g_active (g_capture_syn == 1) and
 * emits SB_REC_EBPF_RX with hardware/software RX timestamps while g_active. */
SEC("tp_btf/netif_receive_skb")
int BPF_PROG(handle_netif_receive_skb, struct sk_buff *skb)
{
    (void)ctx;
    uint32_t active = g_active;
    if (!active && !g_capture_syn)
        return 0;

    if (g_cfg.enable_net != SB_EBPF_NET_AFPACKET || !skb)
        return 0;

    if (!active && skb->len > 128U)
        return 0;

    if (g_cfg.target_ifindex != 0) {
        struct net_device *d = skb->dev;
        int ifindex = d ? d->ifindex : 0;
        if ((uint32_t)ifindex != g_cfg.target_ifindex)
            return 0;
    }

    if (bpf_ntohs(skb->protocol) != ETH_P_IP)
        return 0;

    struct iphdr iph = {};
    struct tcphdr tcph = {};
    uint32_t payload_len = 0;
    if (!parse_skb_ipv4_tcp(skb, 1, &iph, &tcph, &payload_len))
        return 0;

    if (!active && !(tcph.syn && !tcph.ack))
        return 0;

    uint16_t srv_port = bpf_ntohs(tcph.dest);
    if (g_cfg.target_srv_port != 0 && srv_port != (uint16_t)g_cfg.target_srv_port)
        return 0;

    uint32_t cli_ip = bpf_ntohl(iph.saddr);
    uint32_t srv_ip = bpf_ntohl(iph.daddr);
    uint16_t cli_port = bpf_ntohs(tcph.source);

    if (tcph.syn && !tcph.ack) {
        emit_conn_isn(SB_CONN_ISN_CLI_SYN,
                      (uint16_t)bpf_get_smp_processor_id(),
                      current_tid(),
                      cli_ip, srv_ip, cli_port, srv_port,
                      bpf_ntohl(tcph.seq) + 1U, 0);
        return 0;
    }

    if (!active || payload_len == 0)
        return 0;

    uint64_t t2_mono_ns = bpf_ktime_get_ns();
    uint64_t t0_hw = 0;
    uint8_t flags = 0;

    if (g_cfg.hw_rx_ts) {
        unsigned char *head = skb->head;
        unsigned int end = skb->end;
        if (head && end > 0) {
            const struct skb_shared_info *shinfo =
                (const struct skb_shared_info *)(head + end);
            __s64 hwts = BPF_CORE_READ(shinfo, hwtstamps.hwtstamp);
            if (hwts > 0) {
                t0_hw = (uint64_t)hwts;
                flags |= SB_EBPF_FLAG_HAS_T0_HW;
            }
        }
    }

    /* The netstamp point runs before this tracepoint: under the in-kernel tracer
     * skb->tstamp of the target device is its rdtsc T1, not a ktime. */
    __s64 skb_ts = skb->tstamp;
    uint64_t t1_sw = t2_mono_ns;
    if (skb_ts > 0) {
        t1_sw = (uint64_t)skb_ts;
        flags |= SB_EBPF_FLAG_HAS_T1_SW;
        if (g_ktrace)
            flags |= SB_EBPF_FLAG_T1_TSC;
    }

    uint32_t cpu = bpf_get_smp_processor_id();
    union sb_trace_rec *rec = alloc_log_slot(cpu);
    if (!rec)
        return 0;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->ebpf_pkt.type = SB_REC_EBPF_RX;
    rec->ebpf_pkt.flags = flags;
    rec->ebpf_pkt.cpu = (uint16_t)cpu;
    rec->ebpf_pkt.tid = 0U;
    rec->ebpf_pkt.t2_or_t6_mono_ns = t2_mono_ns;
    rec->ebpf_pkt.t0_hwtstamp_ns = t0_hw;
    rec->ebpf_pkt.t1_skb_tstamp_ns = t1_sw;
    rec->ebpf_pkt.cli_ip = cli_ip;
    rec->ebpf_pkt.srv_ip = srv_ip;
    rec->ebpf_pkt.cli_port = cli_port;
    rec->ebpf_pkt.srv_port = srv_port;
    rec->ebpf_pkt.tcp_seq = bpf_ntohl(tcph.seq);
    rec->ebpf_pkt.payload_len = payload_len;
    return 0;
}

SEC("tp_btf/net_dev_xmit")
int BPF_PROG(handle_net_dev_xmit, struct sk_buff *skb, int rc,
             struct net_device *dev, unsigned int len)
{
    (void)ctx;
    (void)rc;
    uint32_t active = g_active;
    if (!active && !g_capture_syn)
        return 0;

    /* Only SYN-ACKs from here on when not recording TX (the kernel tracer writes them). */
    uint32_t syn_only = !active || g_ktrace;
    if (syn_only && len > 144U)
        return 0;

    if (!g_cfg.enable_net || !skb)
        return 0;

    if (g_cfg.target_ifindex != 0) {
        struct net_device *d = dev ? dev : skb->dev;
        int ifindex = d ? d->ifindex : 0;
        if ((uint32_t)ifindex != g_cfg.target_ifindex)
            return 0;
    }

    uint16_t proto = bpf_ntohs(skb->protocol);
    struct iphdr iph = {};
    struct tcphdr tcph = {};
    uint32_t payload_len = 0;
    int parsed = 0;

    if (g_cfg.enable_net == SB_EBPF_NET_AFPACKET) {
        if (proto != ETH_P_IP && proto != ETH_P_ALL)
            return 0;
        parsed = parse_eth_ipv4_tcp(skb, &iph, &tcph, &payload_len);
        if (!parsed && proto == ETH_P_IP)
            parsed = parse_skb_ipv4_tcp(skb, 0, &iph, &tcph, &payload_len);
    } else if (proto == ETH_P_IP) {
        parsed = parse_skb_ipv4_tcp(skb, 0, &iph, &tcph, &payload_len);
        if (!parsed)
            parsed = parse_eth_ipv4_tcp(skb, &iph, &tcph, &payload_len);
    } else {
        return 0;
    }

    if (!parsed)
        return 0;

    if (syn_only && !(tcph.syn && tcph.ack))
        return 0;

    uint16_t srv_port = bpf_ntohs(tcph.source);
    if (g_cfg.target_srv_port != 0 && srv_port != (uint16_t)g_cfg.target_srv_port)
        return 0;

    uint32_t srv_ip = bpf_ntohl(iph.saddr);
    uint32_t cli_ip = bpf_ntohl(iph.daddr);
    uint16_t cli_port = bpf_ntohs(tcph.dest);

    if (g_cfg.enable_net == SB_EBPF_NET_AFPACKET && tcph.syn && tcph.ack) {
        emit_conn_isn(SB_CONN_ISN_SRV_SYNACK,
                      (uint16_t)bpf_get_smp_processor_id(),
                      current_tid(),
                      cli_ip, srv_ip, cli_port, srv_port,
                      bpf_ntohl(tcph.seq) + 1U, 0);
        return 0;
    }

    if (syn_only || payload_len == 0)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    union sb_trace_rec *rec = alloc_log_slot(cpu);
    if (!rec)
        return 0;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->ebpf_pkt.type = SB_REC_EBPF_TX;
    rec->ebpf_pkt.flags = 0;
    rec->ebpf_pkt.cpu = (uint16_t)cpu;
    rec->ebpf_pkt.tid = current_tid();
    rec->ebpf_pkt.t2_or_t6_mono_ns = bpf_ktime_get_ns();
    rec->ebpf_pkt.cli_ip = cli_ip;
    rec->ebpf_pkt.srv_ip = srv_ip;
    rec->ebpf_pkt.cli_port = cli_port;
    rec->ebpf_pkt.srv_port = srv_port;
    rec->ebpf_pkt.tcp_seq = bpf_ntohl(tcph.seq);
    rec->ebpf_pkt.payload_len = payload_len;
    return 0;
}
