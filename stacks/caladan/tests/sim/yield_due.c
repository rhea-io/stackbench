/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * yield_due.c - SIMULATED: how often thread_yield_due() lets packets in, on the
 * real sched.c and softirq.c with one thread and a card that only counts. What
 * this thread never reaches isn't linked. No IOKernel, ksched, DPDK or NIC.
 */

#include <stdio.h>
#include "defs.h"

/* the kthread's variables are plain globals: the GS base of a process is 0 */
DEFINE_PERTHREAD(unsigned int, preempt_cnt) = PREEMPT_NOT_PENDING;
DEFINE_PERTHREAD(unsigned int, thread_id);
DEFINE_PERTHREAD(void *, perthread_ptr);
static struct lrpc_msg rxq[2];
static struct q_ptrs q = {.curr_grant_gen = 1};
struct kthread ks[NCPU] = {{.rxq = {.tbl = rxq, .size = 2}, .q_ptrs = &q, .next_timer_tsc = UINT64_MAX}};
struct cpu_record cpu_map[NCPU];
int cycles_per_us = 1 << 25; /* the real clock adds next to nothing */

static int looks;
static bool look(unsigned int q_index) { looks++; return false; }
struct net_driver_ops net_ops = {.rx_poll = look};

int main(void)
{
	static thread_t self;

	list_head_init(&ks[0].rq_overflow);
	perthread_store(__self, &self);
	ks[0].last_softirq_tsc = rdtsc();
	for (int us = 0; us < 1000; us++) {
		ks[0].last_softirq_tsc -= cycles_per_us;
		thread_yield_due();
	}
	/* each a pass through the scheduler, without which nobody takes the packets in */
	int passes = q.rq_tail;
	disable_watchdog = true;
	ks[0].last_softirq_tsc = 0;
	thread_yield_due();
	bool ok = looks == 20 && passes == 20;
	printf("%s %d looks at the card and %d passes in 1 ms, 20 expected, none without the watchdog\n", ok ? "ok  " : "FAIL", looks, passes);
	return !ok;
}
