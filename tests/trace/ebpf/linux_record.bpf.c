// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2025-2026 Minhu Wang
/*
 * What linux gives a recorder of one server thread on one CPU (linux_record.h).
 *
 * F, frames: one entry per TCP data skb, one run per list of skbs. fentry on
 * netif_receive_skb_list_internal(), to which every NAPI driver's frames go after
 * GRO, at most net.core.gro_normal_batch (8) at a time.
 *
 * T, who has the server's CPU: irq_enter_rcu() and irq_exit_rcu() enclose every
 * interrupt but the reschedule IPI and NMIs, and the softirqs that follow one run
 * inside the latter. __do_softirq() is the way for softirqs raised with bottom
 * halves off. ksoftirqd is a thread, and sched_switch tells the threads.
 *
 * Each ring has one writer at a time, so no head needs an atomic. F: the function
 * runs in softirq context, or with softirqs off, on the ring's CPU, and softirqs
 * don't nest. T: all its programs run with interrupts off on the server's CPU.
 */
#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#include "linux_record.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct list_head {
	struct list_head *next;
} __attribute__((preserve_access_index));

struct skb_shared_hwtstamps {
	__s64 hwtstamp;
} __attribute__((preserve_access_index));

struct skb_shared_info {
	unsigned short gso_size;
	unsigned short gso_segs;
	struct skb_shared_hwtstamps hwtstamps;
} __attribute__((preserve_access_index));

struct sk_buff {
	struct list_head list;
	unsigned int len;
	unsigned int data_len;
	__be16 protocol;
	unsigned int end;
	unsigned char *head;
	unsigned char *data;
} __attribute__((preserve_access_index));

struct task_struct {
	int pid;
} __attribute__((preserve_access_index));

struct kernel_stat {
	unsigned int softirqs[LR_SOFTIRQS];
} __attribute__((preserve_access_index));

extern const struct kernel_stat kstat __ksym;

/* Set before loading. */
const volatile __u16 port = 0;		/* the server's */
const volatile __u32 ring_mask = 0;	/* words of a CPU's ring - 1 */
/* Without a card that stamps: the kernel's clock in units of 1,024 ns, read per skb. */
const volatile _Bool clock_stamp = 0;
const volatile __u32 server_cpu = 0;
const volatile __u32 server_tid = 0;
const volatile __u32 taken_mask = 0;	/* entries of T's ring - 1 */

volatile __u32 active = 0;
struct lr_ring rings[LR_MAX_CPUS] __attribute__((aligned(128)));
/* Per client port the highest sequence number reached, 0: unknown, the next
 * entry is a long one. A connection's frames are in one receive queue, which one
 * CPU polls at a time. Clients on several addresses would mix here. */
__u32 reached[65536];

struct lr_cpu cpu __attribute__((aligned(128)));

/* F: one value per CPU, a ring's words; user space sets both sizes. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u64));
} entries SEC(".maps");

/* T: one value, the ring; user space sets its size. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct lr_taken));
} taken SEC(".maps");

/* What the walk reads of one skb. */
struct frame {
	__u32 stamp;
	__u32 seq;
	__u32 payload;		/* 0: no TCP data for the port */
	__u16 client;
	__u16 gso_size;
	__u16 gso_segs;
	_Bool ipv4;
	_Bool syn;		/* to the port */
	_Bool stamped;
	_Bool not_linear;
};

/* skb->data is the IP header here; network_header isn't set yet with GRO off. */
static __always_inline void read_skb(struct list_head *at, struct frame *f)
{
	struct sk_buff *skb = bpf_core_cast((void *)at - bpf_core_field_offset(struct sk_buff, list), struct sk_buff);
	unsigned char *data = skb->data;
	struct skb_shared_info *shared;
	struct tcphdr *tcp;
	struct iphdr *ip;
	__u32 ip_bytes, linear, total, headers;

	if (skb->protocol != bpf_htons(ETH_P_IP))
		return;
	f->ipv4 = 1;
	linear = skb->len - skb->data_len;
	ip = bpf_core_cast(data, struct iphdr);
	ip_bytes = (*(__u8 *)ip & 15) * 4;
	if (linear < ip_bytes + sizeof(*tcp)) {
		f->not_linear = 1;
		return;
	}
	if (ip->protocol != IPPROTO_TCP)
		return;
	tcp = bpf_core_cast(data + ip_bytes, struct tcphdr);
	if (tcp->dest != bpf_htons(port))
		return;
	f->seq = bpf_ntohl(tcp->seq);
	f->client = bpf_ntohs(tcp->source);
	f->syn = *((__u8 *)tcp + 13) >> 1 & 1;
	total = bpf_ntohs(ip->tot_len);
	headers = ip_bytes + (*((__u8 *)tcp + 12) >> 4) * 4;
	if (total <= headers)
		return;
	f->payload = total - headers;
	shared = bpf_core_cast(skb->head + skb->end, struct skb_shared_info);
	f->stamp = shared->hwtstamps.hwtstamp;
	f->stamped = shared->hwtstamps.hwtstamp != 0;
	f->gso_segs = shared->gso_segs;
	if (f->gso_segs > 1)
		f->gso_size = shared->gso_size;
}

SEC("fentry/netif_receive_skb_list_internal")
int BPF_PROG(on_frames, struct list_head *first)
{
	__u32 cpu = bpf_get_smp_processor_id(), i;
	struct list_head *at;
	struct lr_ring *r;
	__u64 head, tail, *e;

	(void)ctx;
	if (!active)
		return 0;
	if (cpu >= LR_MAX_CPUS)
		return 0;
	r = &rings[cpu];
	e = bpf_map_lookup_elem(&entries, &cpu);
	if (!e)
		return 0;
	head = r->head;
	tail = *(volatile __u64 *)&r->tail;
	r->lists++;

	at = first->next;
	for (i = 0; i < LR_MAX_SKBS && at != first; i++) {
		struct frame f = {};
		__u32 *highest, end, words, slot_of;
		_Bool merged, in_order;
		__u64 word[3];

		read_skb(at, &f);
		at = at->next;
		r->ipv4 += f.ipv4;
		r->not_linear += f.not_linear;
		/* 6.8's verifier knows no bound for what bpf_ntohs() returns; the barrier
		 * keeps the compiler from dropping the mask as needless. */
		slot_of = f.client;
		barrier_var(slot_of);
		highest = &reached[slot_of & 0xffff];
		if (f.syn)
			*highest = 0;
		if (!f.payload)
			continue;

		merged = f.gso_segs > 1;
		r->data_skbs++;
		r->data_frames += merged ? f.gso_segs : 1;
		r->merged += merged;
		r->unstamped += !f.stamped;
		if (clock_stamp)
			f.stamp = bpf_ktime_get_ns() >> 10;

		end = f.seq + f.payload;
		in_order = *highest && *highest == f.seq;
		if (!*highest || (__s32)(end - *highest) > 0)
			*highest = end;
		if (in_order && !merged && f.client != LR_LONG) {
			words = 1;
			word[0] = f.stamp | (__u64)f.client << 32 | (__u64)end << 48;
		} else {
			words = 3;
			word[0] = f.stamp | (__u64)LR_LONG << 32 | (__u64)f.payload << 48;
			word[1] = f.seq | (__u64)f.client << 32 | (in_order ? LR_IN_ORDER : 0) |
				  (merged ? LR_MERGED : 0);
			word[2] = merged ? f.gso_size | (__u32)f.gso_segs << 16 : *highest;
			r->long_entries++;
		}

		if (head + words - tail <= (__u64)ring_mask + 1) {
			e[head++ & ring_mask] = word[0];
			if (words == 3) {
				e[head++ & ring_mask] = word[1];
				e[head++ & ring_mask] = word[2];
			}
			continue;
		}
		/* Never overwritten. The next entry must not lean on this one. */
		r->lost += words;
		*highest = 0;
	}
	r->skbs += i;
	if (at != first)
		r->cut_lists++;
	/* The words before the head; x86 keeps the order of stores. */
	barrier();
	*(volatile __u64 *)&r->head = head;
	return 0;
}

static __always_inline int on_server_cpu(void)
{
	return active && bpf_get_smp_processor_id() == server_cpu;
}

static __always_inline void put(__u64 begin, __u64 end, __u32 source, __u32 last)
{
	struct lr_taken *t;
	__u64 head = cpu.head;
	__u32 zero = 0;

	t = bpf_map_lookup_elem(&taken, &zero);
	if (!t)
		return;
	if (head - *(volatile __u64 *)&cpu.tail > taken_mask) {
		cpu.lost++;
		return;
	}
	t = &t[head & taken_mask];
	t->begin = begin;
	t->end = end;
	t->source = source;
	t->last = last;
	barrier();
	*(volatile __u64 *)&cpu.head = head + 1;
}

/*
 * The CPU's softirq counts are kept at the begin of each piece and compared at
 * its end. The kernel counts a softirq before it runs it: against the values
 * last seen, an interrupt that hits a softirq would claim it for itself.
 */
static __always_inline void open(struct lr_piece *p)
{
	const struct kernel_stat *now;
	int i;

	p->begin = bpf_ktime_get_ns();
	now = bpf_this_cpu_ptr(&kstat);
#pragma unroll
	for (i = 0; i < LR_SOFTIRQS; i++)
		p->softirqs[i] = now->softirqs[i];
}

static __always_inline void close(struct lr_piece *p, __u32 kind)
{
	const struct kernel_stat *now = bpf_this_cpu_ptr(&kstat);
	__u32 ran = 0, here = server_cpu;
	int i;

#pragma unroll
	for (i = 0; i < LR_SOFTIRQS; i++)
		ran |= (now->softirqs[i] != p->softirqs[i]) << i;
	if (here < LR_MAX_CPUS)
		put(p->begin, bpf_ktime_get_ns(), kind | ran << 8, rings[here].head);
}

SEC("fentry/irq_enter_rcu")
int BPF_PROG(on_irq_enter)
{
	__u32 depth;

	(void)ctx;
	if (!on_server_cpu())
		return 0;
	depth = cpu.depth;
	cpu.depth = depth + 1;
	barrier_var(depth);
	if (depth < 2)
		open(&cpu.irq[depth]);
	else
		cpu.too_deep++;
	return 0;
}

SEC("fexit/irq_exit_rcu")
int BPF_PROG(on_irq_exit)
{
	__u32 depth;

	(void)ctx;
	if (!on_server_cpu())
		return 0;
	depth = cpu.depth;
	if (!depth) {
		cpu.unmatched++;
		return 0;
	}
	cpu.depth = --depth;
	/* Else the compiler tests one copy and indexes with another, which the
	 * verifier takes for unbounded. */
	barrier_var(depth);
	if (depth < 2)
		close(&cpu.irq[depth], LR_IRQ);
	return 0;
}

SEC("fentry/__do_softirq")
int BPF_PROG(on_softirq_enter)
{
	(void)ctx;
	if (!on_server_cpu())
		return 0;
	open(&cpu.softirq);
	cpu.in_softirq = 1;
	return 0;
}

SEC("fexit/__do_softirq")
int BPF_PROG(on_softirq_exit)
{
	(void)ctx;
	if (!on_server_cpu() || !cpu.in_softirq)
		return 0;
	cpu.in_softirq = 0;
	close(&cpu.softirq, LR_SOFTIRQ);
	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(on_switch, _Bool preempt, struct task_struct *prev, struct task_struct *next)
{
	__u32 pid = prev->pid;
	__u64 now;

	(void)ctx;
	(void)preempt;
	if (!on_server_cpu())
		return 0;
	now = bpf_ktime_get_ns();
	if (pid != server_tid)
		put(cpu.since, now, pid ? LR_THREAD : LR_IDLE, pid);
	cpu.since = now;
	cpu.running = next->pid;
	return 0;
}
