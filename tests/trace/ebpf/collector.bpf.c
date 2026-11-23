// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Stackbench opt-in per-request latency breakdown eBPF CO-RE collector.
 *
 * Nix-sandbox-safe: does NOT require /sys/kernel/btf/vmlinux at compile time.
 * Uses minimal __attribute__((preserve_access_index)) kernel type definitions
 * relocated against target kernel BTF at load time by libbpf CO-RE.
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

char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* ============================================================================
 * Minimal CO-RE kernel struct declarations (relocated by libbpf at load time)
 * ============================================================================ */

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
} __attribute__((preserve_access_index));

struct trace_entry {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
} __attribute__((preserve_access_index));

struct trace_event_raw_sched_switch {
    struct trace_entry ent;
    char prev_comm[16];
    __s32 prev_pid;
    int prev_prio;
    long prev_state;
    char next_comm[16];
    __s32 next_pid;
    int next_prio;
} __attribute__((preserve_access_index));

struct trace_event_raw_sched_wakeup_template {
    struct trace_entry ent;
    char comm[16];
    __s32 pid;
    int prio;
    int target_cpu;
} __attribute__((preserve_access_index));

struct trace_event_raw_irq_handler_entry {
    struct trace_entry ent;
    int irq;
} __attribute__((preserve_access_index));

struct trace_event_raw_irq_handler_exit {
    struct trace_entry ent;
    int irq;
    int ret;
} __attribute__((preserve_access_index));

struct trace_event_raw_softirq {
    struct trace_entry ent;
    unsigned int vec;
} __attribute__((preserve_access_index));

struct trace_event_raw_net_dev_xmit {
    struct trace_entry ent;
    void *skbaddr;
    unsigned int len;
    int rc;
} __attribute__((preserve_access_index));

struct trace_event_raw_net_dev_template {
    struct trace_entry ent;
    void *skbaddr;
    unsigned int len;
} __attribute__((preserve_access_index));

/* ============================================================================
 * BPF Maps
 * ============================================================================ */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, uint32_t);
    __type(value, struct sb_ebpf_cfg);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024); /* 16 MiB */
} rb SEC(".maps");

struct sb_conn_key {
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct sb_conn_key);
    __type(value, uint8_t);
} conn_rx_base SEC(".maps");

/* ============================================================================
 * Helpers
 * ============================================================================ */

static __always_inline const struct sb_ebpf_cfg *get_cfg(void)
{
    uint32_t key = 0;
    return bpf_map_lookup_elem(&cfg_map, &key);
}

static __always_inline int cpu_allowed(const struct sb_ebpf_cfg *cfg, uint32_t cpu)
{
    if (!cfg->filter_cpus)
        return 1;
    uint32_t word = cpu >> 6;
    if (word >= SB_EBPF_CPU_MASK_WORDS)
        return 0;
    /* Prevent Clang from folding the bounds check onto a separate register
     * copy and indexing cfg->cpu_mask[] with an unbounded register. */
    barrier_var(word);
    word &= (SB_EBPF_CPU_MASK_WORDS - 1U);
    return (cfg->cpu_mask[word] >> (cpu & 63U)) & 1ULL ? 1 : 0;
}

static __always_inline uint32_t current_tid(void)
{
    return (uint32_t)bpf_get_current_pid_tgid();
}

static __always_inline void emit_sched_rec(uint8_t subtype,
                                           uint16_t cpu,
                                           uint32_t tid,
                                           uint32_t prev_pid,
                                           uint32_t next_pid,
                                           uint64_t prev_state)
{
    union sb_trace_rec *rec = bpf_ringbuf_reserve(&rb, sizeof(*rec), 0);
    if (!rec)
        return;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->ebpf_sched.type = SB_REC_EBPF_SCHED;
    rec->ebpf_sched.subtype = subtype;
    rec->ebpf_sched.cpu = cpu;
    rec->ebpf_sched.tid = tid;
    rec->ebpf_sched.mono_ns = bpf_ktime_get_ns();
    rec->ebpf_sched.prev_pid = prev_pid;
    rec->ebpf_sched.next_pid = next_pid;
    rec->ebpf_sched.prev_state = prev_state;
    bpf_ringbuf_submit(rec, 0);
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
    union sb_trace_rec *rec = bpf_ringbuf_reserve(&rb, sizeof(*rec), 0);
    if (!rec)
        return;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->conn_isn.type = SB_REC_CONN_ISN;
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
    bpf_ringbuf_submit(rec, 0);
}

/* ============================================================================
 * Always-attached Scheduler / IRQ / SoftIRQ Tracepoints (linux + dpdk modes)
 * ============================================================================ */

SEC("tp/sched/sched_switch")
int handle_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cfg, cpu))
        return 0;

    uint32_t prev_pid = (uint32_t)ctx->prev_pid;
    uint32_t next_pid = (uint32_t)ctx->next_pid;
    uint64_t prev_state = (uint64_t)ctx->prev_state;

    emit_sched_rec(SB_SCHED_SWITCH, (uint16_t)cpu, current_tid(),
                   prev_pid, next_pid, prev_state);
    return 0;
}

SEC("tp/sched/sched_waking")
int handle_sched_waking(struct trace_event_raw_sched_wakeup_template *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    int tcpu = ctx->target_cpu;
    uint32_t target_cpu = tcpu >= 0 ? (uint32_t)tcpu : cpu;

    if (!cpu_allowed(cfg, cpu) && !cpu_allowed(cfg, target_cpu))
        return 0;

    uint32_t target_pid = (uint32_t)ctx->pid;
    emit_sched_rec(SB_SCHED_WAKING, (uint16_t)target_cpu, current_tid(),
                   0, target_pid, 0);
    return 0;
}

SEC("tp/irq/irq_handler_entry")
int handle_irq_entry(struct trace_event_raw_irq_handler_entry *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cfg, cpu))
        return 0;

    uint32_t irq = (uint32_t)ctx->irq;
    emit_sched_rec(SB_SCHED_IRQ_ENTRY, (uint16_t)cpu, current_tid(),
                   irq, 0, 0);
    return 0;
}

SEC("tp/irq/irq_handler_exit")
int handle_irq_exit(struct trace_event_raw_irq_handler_exit *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cfg, cpu))
        return 0;

    uint32_t irq = (uint32_t)ctx->irq;
    emit_sched_rec(SB_SCHED_IRQ_EXIT, (uint16_t)cpu, current_tid(),
                   irq, 0, 0);
    return 0;
}

SEC("tp/irq/softirq_entry")
int handle_softirq_entry(struct trace_event_raw_softirq *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cfg, cpu))
        return 0;

    uint32_t vec = ctx->vec;
    emit_sched_rec(SB_SCHED_SOFTIRQ_ENTRY, (uint16_t)cpu, current_tid(),
                   vec, 0, 0);
    return 0;
}

SEC("tp/irq/softirq_exit")
int handle_softirq_exit(struct trace_event_raw_softirq *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->active)
        return 0;

    uint32_t cpu = bpf_get_smp_processor_id();
    if (!cpu_allowed(cfg, cpu))
        return 0;

    uint32_t vec = ctx->vec;
    emit_sched_rec(SB_SCHED_SOFTIRQ_EXIT, (uint16_t)cpu, current_tid(),
                   vec, 0, 0);
    return 0;
}

/* ============================================================================
 * Linux Network Stack Probes (attached only in --mode linux)
 * ============================================================================ */

SEC("kprobe/tcp_queue_rcv")
int handle_tcp_queue_rcv(struct pt_regs *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->enable_net)
        return 0;

    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM2(ctx);
    if (!sk || !skb)
        return 0;

    unsigned short family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET)
        return 0;

    uint32_t srv_ip = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
    uint32_t cli_ip = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr));
    uint16_t srv_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    uint16_t cli_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    if (cfg->target_srv_port != 0 && srv_port != (uint16_t)cfg->target_srv_port)
        return 0;

    if (cfg->target_ifindex != 0) {
        int ifindex = BPF_CORE_READ(skb, dev, ifindex);
        if (ifindex != 0 && (uint32_t)ifindex != cfg->target_ifindex)
            return 0;
    }

    uint16_t cpu = (uint16_t)bpf_get_smp_processor_id();
    uint32_t tid = current_tid();

    /* Record first-seen copied_seq baseline once per connection (handles pre-existing conns). */
    struct sb_conn_key ckey = {
        .cli_ip = cli_ip,
        .srv_ip = srv_ip,
        .cli_port = cli_port,
        .srv_port = srv_port,
    };
    if (!bpf_map_lookup_elem(&conn_rx_base, &ckey)) {
        uint8_t seen = 1;
        bpf_map_update_elem(&conn_rx_base, &ckey, &seen, BPF_ANY);
        uint32_t copied_seq = BPF_CORE_READ((const struct tcp_sock *)sk, copied_seq);
        emit_conn_isn(SB_CONN_ISN_LINUX_RX_BASE, cpu, tid,
                      cli_ip, srv_ip, cli_port, srv_port,
                      copied_seq, 0);
    }

    if (!cfg->active)
        return 0;

    const struct tcp_skb_cb *tcb =
        (const struct tcp_skb_cb *)((const char *)skb + bpf_core_field_offset(skb->cb));
    uint32_t tcp_seq = BPF_CORE_READ(tcb, seq);
    uint32_t end_seq = BPF_CORE_READ(tcb, end_seq);
    uint8_t tcp_flags = BPF_CORE_READ(tcb, tcp_flags);

    int32_t delta = (int32_t)(end_seq - tcp_seq);
    if (tcp_flags & 0x02) /* SYN */
        delta--;
    if (tcp_flags & 0x01) /* FIN */
        delta--;
    if (delta <= 0)
        return 0;
    uint32_t payload_len = (uint32_t)delta;

    uint64_t t2_mono_ns = bpf_ktime_get_ns();
    uint64_t t0_hw = 0;
    uint8_t flags = 0;

    unsigned char *head = BPF_CORE_READ(skb, head);
    unsigned int end = BPF_CORE_READ(skb, end);
    if (head && end > 0) {
        const struct skb_shared_info *shinfo =
            (const struct skb_shared_info *)(head + end);
        __s64 hwts = BPF_CORE_READ(shinfo, hwtstamps.hwtstamp);
        if (hwts > 0) {
            t0_hw = (uint64_t)hwts;
            flags |= SB_EBPF_FLAG_HAS_T0_HW;
        }
    }

    __s64 skb_ts = BPF_CORE_READ(skb, tstamp);
    uint64_t t1_sw = t2_mono_ns;
    if (skb_ts > 0) {
        t1_sw = (uint64_t)skb_ts;
        flags |= SB_EBPF_FLAG_HAS_T1_SW;
    }

    union sb_trace_rec *rec = bpf_ringbuf_reserve(&rb, sizeof(*rec), 0);
    if (!rec)
        return 0;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->ebpf_pkt.type = SB_REC_EBPF_RX;
    rec->ebpf_pkt.flags = flags;
    rec->ebpf_pkt.cpu = cpu;
    rec->ebpf_pkt.tid = tid;
    rec->ebpf_pkt.t2_or_t6_mono_ns = t2_mono_ns;
    rec->ebpf_pkt.t0_hwtstamp_ns = t0_hw;
    rec->ebpf_pkt.t1_skb_tstamp_ns = t1_sw;
    rec->ebpf_pkt.cli_ip = cli_ip;
    rec->ebpf_pkt.srv_ip = srv_ip;
    rec->ebpf_pkt.cli_port = cli_port;
    rec->ebpf_pkt.srv_port = srv_port;
    rec->ebpf_pkt.tcp_seq = tcp_seq;
    rec->ebpf_pkt.payload_len = payload_len;
    bpf_ringbuf_submit(rec, 0);
    return 0;
}

/* Parse IPv4 + TCP header from skb. Returns 1 on success, 0 otherwise. */
static __always_inline int parse_skb_ipv4_tcp(struct sk_buff *skb,
                                              int use_data_first,
                                              struct iphdr *iph_out,
                                              struct tcphdr *tcph_out,
                                              uint32_t *payload_len_out)
{
    unsigned char *head = BPF_CORE_READ(skb, head);
    unsigned char *data = BPF_CORE_READ(skb, data);
    __u16 net_hdr = BPF_CORE_READ(skb, network_header);
    unsigned int skb_len = BPF_CORE_READ(skb, len);

    if (!head)
        return 0;

    const unsigned char *ip_ptr = use_data_first && data ? data : (head + net_hdr);
    if (bpf_probe_read_kernel(iph_out, sizeof(*iph_out), ip_ptr) != 0)
        return 0;

    if (iph_out->version != 4) {
        if (use_data_first) {
            ip_ptr = head + net_hdr;
            if (bpf_probe_read_kernel(iph_out, sizeof(*iph_out), ip_ptr) != 0)
                return 0;
            if (iph_out->version != 4)
                return 0;
        } else {
            return 0;
        }
    }

    if (iph_out->protocol != IPPROTO_TCP || iph_out->ihl < 5)
        return 0;

    uint32_t ip_hdr_len = (uint32_t)iph_out->ihl * 4U;
    if (bpf_probe_read_kernel(tcph_out, sizeof(*tcph_out), ip_ptr + ip_hdr_len) != 0)
        return 0;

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

SEC("tp/net/netif_receive_skb")
int handle_netif_receive_skb(struct trace_event_raw_net_dev_template *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->enable_net)
        return 0;

    struct sk_buff *skb = (struct sk_buff *)ctx->skbaddr;
    if (!skb)
        return 0;

    if (cfg->target_ifindex != 0) {
        int ifindex = BPF_CORE_READ(skb, dev, ifindex);
        if ((uint32_t)ifindex != cfg->target_ifindex)
            return 0;
    }

    __be16 proto = BPF_CORE_READ(skb, protocol);
    if (bpf_ntohs(proto) != ETH_P_IP)
        return 0;

    struct iphdr iph;
    struct tcphdr tcph;
    uint32_t payload_len = 0;
    if (!parse_skb_ipv4_tcp(skb, 1, &iph, &tcph, &payload_len))
        return 0;

    /* Unconditionally capture inbound client SYN for exact ISN join. */
    if (!tcph.syn || tcph.ack)
        return 0;

    uint16_t srv_port = bpf_ntohs(tcph.dest);
    if (cfg->target_srv_port != 0 && srv_port != (uint16_t)cfg->target_srv_port)
        return 0;

    uint32_t cli_ip = bpf_ntohl(iph.saddr);
    uint32_t srv_ip = bpf_ntohl(iph.daddr);
    uint16_t cli_port = bpf_ntohs(tcph.source);
    uint32_t first_data_seq = bpf_ntohl(tcph.seq) + 1U;

    emit_conn_isn(SB_CONN_ISN_CLI_SYN,
                  (uint16_t)bpf_get_smp_processor_id(),
                  current_tid(),
                  cli_ip, srv_ip, cli_port, srv_port,
                  first_data_seq, 0);
    return 0;
}

SEC("tp/net/net_dev_xmit")
int handle_net_dev_xmit(struct trace_event_raw_net_dev_xmit *ctx)
{
    const struct sb_ebpf_cfg *cfg = get_cfg();
    if (!cfg || !cfg->enable_net)
        return 0;

    struct sk_buff *skb = (struct sk_buff *)ctx->skbaddr;
    if (!skb)
        return 0;

    if (cfg->target_ifindex != 0) {
        int ifindex = BPF_CORE_READ(skb, dev, ifindex);
        if ((uint32_t)ifindex != cfg->target_ifindex)
            return 0;
    }

    __be16 proto = BPF_CORE_READ(skb, protocol);
    if (bpf_ntohs(proto) != ETH_P_IP)
        return 0;

    struct iphdr iph;
    struct tcphdr tcph;
    uint32_t payload_len = 0;
    if (!parse_skb_ipv4_tcp(skb, 0, &iph, &tcph, &payload_len))
        return 0;

    uint16_t srv_port = bpf_ntohs(tcph.source);
    if (cfg->target_srv_port != 0 && srv_port != (uint16_t)cfg->target_srv_port)
        return 0;

    uint32_t srv_ip = bpf_ntohl(iph.saddr);
    uint32_t cli_ip = bpf_ntohl(iph.daddr);
    uint16_t cli_port = bpf_ntohs(tcph.dest);
    uint16_t cpu = (uint16_t)bpf_get_smp_processor_id();
    uint32_t tid = current_tid();

    /* Unconditionally capture server SYN-ACK for exact TX ISN join. */
    if (tcph.syn && tcph.ack) {
        uint32_t first_data_seq = bpf_ntohl(tcph.seq) + 1U;
        emit_conn_isn(SB_CONN_ISN_SRV_SYNACK, cpu, tid,
                      cli_ip, srv_ip, cli_port, srv_port,
                      first_data_seq, 0);
        return 0;
    }

    if (!cfg->active || payload_len == 0)
        return 0;

    union sb_trace_rec *rec = bpf_ringbuf_reserve(&rb, sizeof(*rec), 0);
    if (!rec)
        return 0;
    __builtin_memset(rec, 0, sizeof(*rec));
    rec->ebpf_pkt.type = SB_REC_EBPF_TX;
    rec->ebpf_pkt.flags = 0;
    rec->ebpf_pkt.cpu = cpu;
    rec->ebpf_pkt.tid = tid;
    rec->ebpf_pkt.t2_or_t6_mono_ns = bpf_ktime_get_ns();
    rec->ebpf_pkt.cli_ip = cli_ip;
    rec->ebpf_pkt.srv_ip = srv_ip;
    rec->ebpf_pkt.cli_port = cli_port;
    rec->ebpf_pkt.srv_port = srv_port;
    rec->ebpf_pkt.tcp_seq = bpf_ntohl(tcph.seq);
    rec->ebpf_pkt.payload_len = payload_len;
    bpf_ringbuf_submit(rec, 0);
    return 0;
}
