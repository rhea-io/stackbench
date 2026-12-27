/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * runtime.c - SIMULATED Caladan runtime: test doubles, see sim.h
 *
 * Anything a test should never reach (blocking, timers, spawned threads,
 * preemption) aborts.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <asm/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <base/init.h>
#include <base/log.h>
#include <runtime/smalloc.h>
#include <runtime/timer.h>

#include "tcp.h"
#include "sim.h"

struct sim_seg sim_tx[SIM_TX_MAX];
unsigned int sim_tx_count;
long sim_live_mbufs, sim_live_allocs;
int sim_warnings;

/* the one simulated kthread: with GS base 0 its per-thread variables are
 * these globals */
static thread_t sim_thread;
DEFINE_PERTHREAD(thread_t *, __self) = &sim_thread;
DEFINE_PERTHREAD_ALIAS(thread_t * const, __self, __const_self);
DEFINE_PERTHREAD(unsigned int, preempt_cnt) = PREEMPT_NOT_PENDING;
DEFINE_PERTHREAD(unsigned int, thread_id);
#ifdef STACKBENCH_USEFUL_CPU
DEFINE_PERTHREAD(bool, useful_handled);
#endif
struct kthread ks[NCPU];

int cycles_per_us;
uint64_t start_tsc;
unsigned int eth_mtu = ETH_DEFAULT_MTU;
struct net_cfg netcfg;
struct net_driver_ops net_ops;

static uint16_t sim_next_port = 40000;
static struct rcu_head *sim_rcu_pending;

static void __noreturn sim_unexpected(const char *what)
{
	fprintf(stderr, "SIMULATED runtime: unexpected %s\n", what);
	abort();
}

void sim_init(void)
{
	unsigned long gs = 1;

	if (syscall(SYS_arch_prctl, ARCH_SET_GS, 0UL) ||
	    syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) || gs != 0)
		sim_unexpected("GS base: per-thread variables need GS base 0");

	netcfg.addr = SIM_LOCAL_IP;

	/* microtime() starts at one second and moves only by sim_advance():
	 * a real second adds about one simulated microsecond */
	cycles_per_us = 1 << 30;
	start_tsc = rdtsc() - (uint64_t)ONE_SECOND * cycles_per_us;
}

void sim_advance(uint64_t us)
{
	start_tsc -= us * cycles_per_us;
}

/*
 * memory
 */

void *smalloc(size_t size)
{
	void *p = aligned_alloc(CACHE_LINE_SIZE, align_up(size, CACHE_LINE_SIZE));

	if (p)
		sim_live_allocs++;
	return p;
}

void sfree(void *item)
{
	sim_live_allocs--;
	free(item);
}

void rcu_free(struct rcu_head *head, rcu_callback_t func)
{
	head->func = func;
	head->next = sim_rcu_pending;
	sim_rcu_pending = head;
}

/* ends the grace period: runs every deferred free */
void sim_rcu_quiesce(void)
{
	struct rcu_head *head;

	while ((head = sim_rcu_pending) != NULL) {
		sim_rcu_pending = head->next;
		head->func(head);
	}
}

/*
 * mbufs and transmission
 */

static void sim_mbuf_free(struct mbuf *m)
{
	sim_live_mbufs--;
	free(m);
}

static struct mbuf *sim_mbuf_alloc(size_t reserve)
{
	struct mbuf *m = aligned_alloc(CACHE_LINE_SIZE,
				       MBUF_HEAD_LEN + MBUF_DEFAULT_LEN);

	if (!m)
		sim_unexpected("out of memory");
	memset(m, 0, MBUF_HEAD_LEN);
	mbuf_init(m, (unsigned char *)m + MBUF_HEAD_LEN, MBUF_DEFAULT_LEN,
		  reserve);
	m->release = sim_mbuf_free;
	sim_live_mbufs++;
	return m;
}

struct mbuf *sim_rx_mbuf(void)
{
	return sim_mbuf_alloc(0);
}

struct mbuf *net_tx_alloc_mbuf(size_t header_len)
{
	struct mbuf *m = sim_mbuf_alloc(header_len);

	m->txflags = 0;
	m->release = net_tx_release_mbuf;
	return m;
}

void net_tx_release_mbuf(struct mbuf *m)
{
	sim_mbuf_free(m);
}

/* logs the segment, then the simulated NIC completes it at once */
int net_tx_ip(struct mbuf *m, uint8_t proto, uint32_t daddr, uint32_t saddr,
	      const struct aux_tx_pkt_data *aux)
{
	const struct tcp_hdr *tcphdr = (const struct tcp_hdr *)mbuf_data(m);
	struct sim_seg *s;

	if (proto != IPPROTO_TCP || daddr != SIM_PEER_IP ||
	    saddr != SIM_LOCAL_IP || aux)
		sim_unexpected("net_tx_ip() arguments");
	if (sim_tx_count == SIM_TX_MAX)
		sim_unexpected("number of segments sent");

	s = &sim_tx[sim_tx_count++];
	s->flags = tcphdr->flags;
	s->seq = ntoh32(tcphdr->seq);
	s->ack = ntoh32(tcphdr->ack);
	s->win = ntoh16(tcphdr->win);
	s->len = mbuf_length(m) - tcphdr->off * sizeof(uint32_t);
	memcpy(s->data, mbuf_data(m) + tcphdr->off * sizeof(uint32_t), s->len);
	mbuf_free(m);
	return 0;
}

/*
 * transport table
 */

int __trans_table_add(struct trans_entry *e, bind_token_t *token)
{
	return 0;
}

int trans_table_add_with_ephemeral_port(struct trans_entry *e)
{
	e->laddr.port = sim_next_port++;
	return 0;
}

void trans_table_remove(struct trans_entry *e)
{
}

/*
 * logging and assertions
 */

void logk(int level, const char *fmt, ...)
{
	va_list ap;

	if (level >= LOG_DEBUG)
		return;
	va_start(ap, fmt);
	fputs("SIMULATED runtime log: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

void logk_bug(bool fatal, const char *expr, const char *file, int line,
	      const char *func)
{
	fprintf(stderr, "SIMULATED runtime: %s: %s at %s:%d (%s)\n",
		fatal ? "BUG" : "WARN", expr, file, line, func);
	if (fatal)
		abort();
	sim_warnings++;
}

void init_shutdown(int status)
{
	sim_unexpected("init_shutdown()");
}

/*
 * scheduling: the tests never block, sleep or spawn
 */

void preempt(void)
{
	sim_unexpected("preemption");
}

void thread_park_and_unlock_np(spinlock_t *l)
{
	sim_unexpected("thread_park_and_unlock_np(): a call blocked");
}

void thread_ready(thread_t *th)
{
	sim_unexpected("thread_ready()");
}

int thread_spawn(thread_fn_t fn, void *arg)
{
	sim_unexpected("thread_spawn()");
}

void timer_sleep(uint64_t duration_us)
{
	sim_unexpected("timer_sleep()");
}

void timer_start(struct timer_entry *e, uint64_t deadline_us)
{
	sim_unexpected("timer_start()");
}

bool __timer_cancel(struct timer_entry *e)
{
	sim_unexpected("__timer_cancel()");
}
