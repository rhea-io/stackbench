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
 * inside the latter. handle_softirqs() also runs when bottom halves are enabled
 * again and in ksoftirqd. The x86 reschedule vector has its own entry and exit
 * tracepoints. sched_switch tells the threads.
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

/* Begins with octets: from an array the verifier lets one load of 8 take several fields of a header. */
struct batch_u8 {
	__u8 entropy[96];
};

struct sk_buff {
	struct sk_buff *next;	/* or the list's head: both begin with it */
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
/* Probe from the wire client port. A new incarnation retires the old slot. */
struct lr_connection reached[65536];
__u32 full;

struct lr_cpu cpu __attribute__((aligned(128)));
__u64 reschedule_begin;
__u32 reschedule_duplicate, reschedule_unmatched;
_Bool reschedule_before;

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

SEC("fentry/netif_receive_skb_list_internal")
int BPF_PROG(on_frames, struct list_head *first)
{
	__u32 cpu = bpf_get_smp_processor_id(), i;
	struct sk_buff *skb;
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

	for (i = 0, skb = bpf_core_cast(first, struct sk_buff)->next; i < LR_MAX_SKBS && skb != (void *)first;
	     i++, skb = skb->next) {
		struct skb_shared_info *shared;
		__u32 *highest, seq, octets;
		__u64 tcp, stamp;
		__u16 flags, segs;
		_Bool in_order;
		void *ip;

		/* Assume TCP over IPv4 without options when the sequence number
		 * matches the next one expected on this connection. */
		ip = bpf_core_cast(skb->data, struct batch_u8);
		tcp = *(__u64 *)(ip + 20);
		flags = *(__u16 *)(ip + 32);
		octets = bpf_ntohs(*(__u16 *)(ip + 2)) - 20 - (flags >> 2 & 0x3c);
		seq = bpf_ntohl(tcp >> 32);
		__u64 addresses = *(__u64 *)(ip + 12);
		__u32 slot = (__u16)tcp;
		struct lr_connection *c = &reached[slot];
		in_order = seq && seq == c->highest && c->addresses == addresses && c->ports == (__u32)tcp && !(flags & 0x200);
		if (in_order) {
			r->ipv4++;
		} else {
			if (skb->protocol != bpf_htons(ETH_P_IP))
				continue;
			r->ipv4++;
			if (*(__u8 *)(ip + 9) != IPPROTO_TCP)
				continue;
			if (*(__u8 *)ip != 0x45 || skb->len - skb->data_len < 40) {
				r->not_linear++;
				continue;
			}
			if ((__u16)(tcp >> 16) != bpf_htons(port))
				continue;
			if (!(flags & 0x200) && (__s32)octets <= 0) continue;
			int j;
			for (j = 0; j < 4; j++) {
				slot = (__u16)(tcp + j);
				c = &reached[slot];
				if (!c->ports) {
					*c = (struct lr_connection){ addresses, tcp, seq, 0 };
					if (head + 3 - tail > (__u64)ring_mask + 1) {
						r->lost += 3;
						break;
					}
					e[head++ & ring_mask] = (__u64)LR_LONG << 32;
					e[head++ & ring_mask] = (__u32)tcp | (__u64)slot << 32;
					e[head++ & ring_mask] = addresses;
					break;
				}
				if (c->ports != (__u32)tcp || c->addresses != addresses) continue;
				if (!(flags & 0x200) || c->syn == seq) break;
				c->ports = 1; /* retired: destination port zero */
			}
			if (j == 4) { full = 1; continue; }
			in_order = seq && seq == c->highest;
		}
		highest = &c->highest;
		if ((__s32)octets <= 0)
			continue;

		shared = bpf_core_cast(skb->head + skb->end, struct skb_shared_info);
		stamp = shared->hwtstamps.hwtstamp;
		segs = shared->gso_segs;
		r->data_skbs++;
		r->data_frames += segs > 1 ? segs : 1;
		r->merged += segs > 1;
		r->unstamped += !stamp;
		if (clock_stamp)
			stamp = bpf_ktime_get_ns() >> 10;

		tcp = slot;
		if (in_order && segs <= 1 && tcp != LR_LONG) {
			if (head + 1 - tail > (__u64)ring_mask + 1) {
				r->lost++;
				*highest = 0;
				continue;
			}
			*highest = seq += octets;
			e[head++ & ring_mask] = (__u32)stamp | tcp << 32 | (__u64)seq << 48;
			continue;
		}
		if (!*highest || (__s32)(seq + octets - *highest) > 0)
			*highest = seq + octets;
		r->long_entries++;
		if (head + 3 - tail > (__u64)ring_mask + 1) {
			r->lost += 3;
			*highest = 0;
			continue;
		}
		e[head++ & ring_mask] = (__u32)stamp | (__u64)LR_LONG << 32 | (__u64)octets << 48;
		e[head++ & ring_mask] = seq | tcp << 32 | (in_order ? LR_IN_ORDER : 0) | (segs > 1 ? LR_MERGED : 0);
		e[head++ & ring_mask] = *highest | (segs > 1 ? (__u64)shared->gso_size << 32 | (__u64)segs << 48 : 0);
	}
	r->skbs += i;
	if (skb != (void *)first)
		r->cut_lists++;
	/* The words before the head; x86 keeps the order of stores. */
	barrier();
	*(volatile __u64 *)&r->head = head;
	return 0;
}

static __always_inline int enter(__u32 state)
{
	if (state == LR_LAST && !cpu.depth && !cpu.in_softirq && !reschedule_begin) {
		active = 0;
		return 0;
	}
	return 1;
}

static __always_inline int on_server_cpu(int entering)
{
	__u32 state = active;
	return state && bpf_get_smp_processor_id() == server_cpu && (!entering || enter(state));
}

static __always_inline void put(__u64 begin, __u64 end, __u32 source, __u32 last)
{
	struct lr_taken *t;
	__u64 head = cpu.head;
	__u32 zero = 0;

	t = bpf_map_lookup_elem(&taken, &zero);
	if (!t || head - *(volatile __u64 *)&cpu.tail > taken_mask) {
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
	for (i = 0; i < LR_SOFTIRQS; i++) {
		__u32 n = now->softirqs[i] - p->softirqs[i];
		ran |= (n != 0) << i;
		if (n > 1) {
			cpu.repeats[i] += n - 1;
			kind += (n - 1) * ((1U << 25) + ((i == 1 ? 1U : i == 3 ? 10U : 0U) << 18));
		}
	}
	if (here < LR_MAX_CPUS)
		put(p->begin, bpf_ktime_get_ns(), kind | ran << 8, rings[here].head);
}

SEC("fentry/irq_enter_rcu")
int BPF_PROG(on_irq_enter)
{
	__u32 depth;

	(void)ctx;
	if (!on_server_cpu(1))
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
	if (!on_server_cpu(0))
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

SEC("fentry/handle_softirqs")
int BPF_PROG(on_softirq_enter)
{
	(void)ctx;
	if (!on_server_cpu(1) || cpu.depth)
		return 0;
	open(&cpu.softirq);
	cpu.in_softirq = 1;
	return 0;
}

SEC("fexit/handle_softirqs")
int BPF_PROG(on_softirq_exit)
{
	(void)ctx;
	if (!on_server_cpu(0) || !cpu.in_softirq)
		return 0;
	cpu.in_softirq = 0;
	close(&cpu.softirq, LR_SOFTIRQ);
	return 0;
}

/* The vector runs with interrupts off, possibly inside another piece. Remember
 * an inactive entry only to recognize an exit straddling activation. Attach
 * exit first so an IPI during attachment cannot leave a stale entry. */
SEC("tp_btf/reschedule_exit")
int BPF_PROG(on_resched_exit, int vector)
{
	__u64 begin;

	(void)ctx;
	(void)vector;
	if (bpf_get_smp_processor_id() != server_cpu)
		return 0;
	if (reschedule_before) {
		reschedule_before = 0;
		return 0;
	}
	if (!active)
		return 0;
	begin = reschedule_begin;
	if (!begin) {
		reschedule_unmatched++;
		return 0;
	}
	reschedule_begin = 0;
	put(begin, bpf_ktime_get_ns(), LR_RESCHED, 0);
	return 0;
}

SEC("tp_btf/reschedule_entry")
int BPF_PROG(on_resched_enter, int vector)
{
	__u32 state = active;

	(void)ctx;
	(void)vector;
	if (bpf_get_smp_processor_id() != server_cpu)
		return 0;
	if (!state) {
		reschedule_before = 1;
		return 0;
	}
	if (reschedule_before || reschedule_begin) {
		reschedule_duplicate++;
		return 0;
	}
	if (enter(state))
		reschedule_begin = bpf_ktime_get_ns();
	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(on_switch, _Bool preempt, struct task_struct *prev, struct task_struct *next)
{
	__u32 pid = prev->pid;
	__u64 now;

	(void)ctx;
	(void)preempt;
	if (!on_server_cpu(0))
		return 0;
	now = bpf_ktime_get_ns();
	if (pid != server_tid)
		put(cpu.since, now, pid ? LR_THREAD : LR_IDLE, pid);
	cpu.since = now;
	cpu.running = next->pid;
	return 0;
}
