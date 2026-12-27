/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * mbuf_caches.c - SIMULATED check of the per-kthread mbuf caches under
 * preemption
 *
 * Runs this build's libruntime.a, libnet.a and libbase.a, the machine code of
 * the servers, as one kthread (GS base 0) on a DirectPath RX queue in memory:
 * no NIC, verbs, IOKernel or hugepages are used. Only the pools behind the
 * three caches of the network path, mbuf_pt, directpath_buf_pt and
 * net_tx_buf_pt, are test doubles.
 *
 * The IOKernel's yield signal can stop a thread at any instruction where
 * preemption is enabled. Another thread of the same kthread then receives,
 * frees and allocates mbufs, on the same caches. Here the CPU single-steps one
 * call into the network path (the trap flag, no ptrace), and after every
 * instruction where preemption is enabled the process forks: in the child the
 * other thread runs, then the call goes on to its end. Every buffer must then
 * be in exactly one place, none twice and none lost, and every magazine must
 * hold as many buffers as the cache counts. Then the child receives and sends
 * on. Every frame has bytes of its own, and each of them is compared when its
 * thread is done with the frame. This is repeated for several fill levels of
 * the caches.
 *
 * As a control the same yields then also come where preemption is disabled:
 * each call must break the caches it uses, or the test would not see a guard
 * that is missing.
 */

#include <asm/prctl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include <x86gprintrin.h>

#include <base/tcache.h>

#include "directpath/mlx5/mlx5.h"

#define RING		64	/* RX descriptors */
#define POOL_BUFS	1024
#define BUF_LEN		512
#define SMALL_FRAME	99	/* copied into an mbuf of mbuf_pt */
#define BIG_FRAME	254	/* stays in its buffer of directpath_buf_pt */
#define HEADER_LEN	54
#define TRAP_FLAG	0x100ul
#define FILL_STEP	5	/* between the fill levels tried */
#define CHILD_TIMEOUT	60	/* s */

enum { SMALL, RX, TX, NR_CACHES };

static void __noreturn sim_unexpected(const char *what)
{
	printf("SIMULATED: FAIL unexpected %s\n", what);
	_exit(1);
}

/*
 * the caches and the pools behind them
 */

static const char *const cache_names[] = {
	"mbuf_pt", "directpath_buf_pt", "net_tx_buf_pt",
};

static char pool[NR_CACHES][POOL_BUFS][BUF_LEN] __aligned(CACHE_LINE_SIZE);
static int pool_used[NR_CACHES];
static struct tcache *tcaches[NR_CACHES];
static struct tcache_perthread *caches[NR_CACHES];
static bool pool_empty;
static struct q_ptrs sim_q_ptrs;

static int sim_pool_alloc(struct tcache *tc, int nr, void **items)
{
	int c = tc->data;

	if (pool_empty)
		return -ENOMEM;
	if (pool_used[c] + nr > POOL_BUFS)
		sim_unexpected("number of buffers");
	while (nr--)
		*items++ = pool[c][pool_used[c]++];
	return 0;
}

static void sim_pool_free(struct tcache *tc, int nr, void **items)
{
	sim_unexpected("tcache_reclaim()");
}

static const struct tcache_ops sim_pool_ops = {
	.alloc	= sim_pool_alloc,
	.free	= sim_pool_free,
};

extern void __real_tcache_init_perthread(struct tcache *tc,
					 struct tcache_perthread *ltc);

/* net_tx_buf_pt is static: net_init_mempool_threads() names it here */
void __wrap_tcache_init_perthread(struct tcache *tc,
				  struct tcache_perthread *ltc)
{
	if (caches[TX])
		sim_unexpected("tcache_init_perthread()");
	caches[TX] = ltc;
}

static void caches_init(void)
{
	int c;

	caches[SMALL] = &perthread_get_remote(mbuf_pt, 0);
	caches[RX] = &perthread_get_remote(directpath_buf_pt, 0);
	maxks = 1;
	sim_q_ptrs.cede_gen = 1;
	sim_q_ptrs.yield_rcu_gen = 1;
	ks[0].q_ptrs = &sim_q_ptrs;
	ks[0].rcu_gen = 0;
	if (net_init_mempool_threads() || !caches[TX])
		sim_unexpected("net_init_mempool_threads()");

	for (c = 0; c < NR_CACHES; c++) {
		tcaches[c] = tcache_create(cache_names[c], &sim_pool_ops,
					   TCACHE_DEFAULT_MAG_SIZE, BUF_LEN);
		if (!tcaches[c])
			sim_unexpected("tcache_create()");
		tcaches[c]->data = c;
	}
}

/*
 * the RX queue
 */

static struct mlx5_rxq rxq;
static struct mlx5_cqe64 cqes[RING] __aligned(CACHE_LINE_SIZE);
static struct mlx5_wqe_data_seg wqes[RING] __aligned(CACHE_LINE_SIZE);
static void *posted[RING];
static uint32_t wq_dbr[2], cq_dbr[2], shadow_tail;
static unsigned int produced;

static void rxq_init(void)
{
	int i;

	produced = 0;
	memset(&rxq, 0, sizeof(rxq));
	mlx5_init_cq(&rxq.cq, cqes, RING, cq_dbr);
	rxq.shadow_tail = &shadow_tail;
	rxq.wq.buf = wqes;
	rxq.wq.buffers = posted;
	rxq.wq.dbr = wq_dbr;
	rxq.wq.head = rxq.wq.cnt = RING;
	rxq.wq.log_stride = __builtin_ctz(sizeof(wqes[0]));
	for (i = 0; i < RING; i++) {
		posted[i] = tcache_alloc(caches[RX]);
		wqes[i].addr = htobe64((unsigned long)posted[i] + RX_BUF_HEAD);
	}
}

/* the bytes of frame <id> */
static void fill(void *data, unsigned int len, unsigned int id)
{
	unsigned int i;

	for (i = 0; i < len; i++)
		((uint8_t *)data)[i] = (id >> i % 4 * 8) + i;
}

/* the NIC receives a frame of <len> bytes, whose id is <produced> */
static void nic_frame(unsigned int len)
{
	unsigned int idx = produced & (RING - 1);
	struct mlx5_cqe64 *cqe = &cqes[idx];

	if (RX_BUF_HEAD + len > BUF_LEN)
		sim_unexpected("length of a frame");
	fill((void *)be64toh(wqes[idx].addr), len, produced);
	cqe->byte_cnt = htobe32(len);
	cqe->wqe_counter = htobe16(produced);
	cqe->sop_drop_qpn = 0;
	cqe->op_own = MLX5_CQE_RESP_SEND << 4 | !!(produced & RING);
	produced++;
}

/*
 * the threads
 */

/* the mbufs a thread holds with the ids of their frames, and buffers no thread
 * frees */
static struct mbuf *held[POOL_BUFS];
static unsigned int ids[POOL_BUFS], sent;
static void *out[NR_CACHES * TCACHE_DEFAULT_MAG_SIZE];
static int nr_held, nr_out;

/* what a child found: a bit for each broken cache, and its wrong bytes */
static struct {
	int	broken;
	bool	wrong;
} *found;

static void hold(struct mbuf *m, unsigned int id)
{
	held[nr_held] = m;
	ids[nr_held++] = id;
}

/* takes held mbuf <i>, whose thread has read or sent it */
static struct mbuf *take(int i)
{
	struct mbuf *m = held[i];
	uint8_t bytes[BIG_FRAME];

	fill(bytes, BIG_FRAME, ids[i]);
	if (mbuf_length(m) > BIG_FRAME ||
	    memcmp(mbuf_data(m), bytes, mbuf_length(m)))
		found->wrong = true;
	held[i] = held[--nr_held];
	ids[i] = ids[nr_held];
	return m;
}

static void receive(int nr)
{
	struct mbuf *ms[RING];
	int i;

	for (i = 0; i < nr; i++)
		nic_frame(i % 2 ? SMALL_FRAME : BIG_FRAME);
	if (mlx5_gather_rx(&rxq, ms, nr) != nr)
		sim_unexpected("number of frames received");
	for (i = 0; i < nr; i++)
		hold(ms[i], produced - nr + i);
}

static void alloc_tx(int nr)
{
	struct mbuf *m;

	while (nr--) {
		m = net_tx_alloc_mbuf(HEADER_LEN);
		if (!m)
			sim_unexpected("net_tx_alloc_mbuf() failure");
		fill(mbuf_put(m, SMALL_FRAME), SMALL_FRAME, --sent);
		hold(m, sent);
	}
}

/* takes an mbuf whose release is <release> from those held */
static struct mbuf *take_one(void (*release)(struct mbuf *m))
{
	struct mbuf *m;
	int i;

	for (i = 0; i < nr_held; i++) {
		m = held[i];
		if (release ? m->release == release :
			      m->release != directpath_rx_completion &&
			      m->release != net_tx_release_mbuf)
			return take(i);
	}
	sim_unexpected("lack of an mbuf to free");
}

/* what the stopped thread was in the middle of; one thread at a time receives */
static bool receiving;

/* the thread that runs in between: frees more than two magazines of each kind */
static void other_thread(void)
{
	int i;

	if (!receiving)
		receive(8);
	while (nr_held > 12)
		mbuf_free(take(nr_held - 1));
	alloc_tx(5);
	for (i = 0; i < 3; i++)
		mbuf_free(take(nr_held - 1));
}

/*
 * single steps
 */

/* what the yields of one case did */
static struct {
	long	steps, yields;
	long	broken[NR_CACHES];	/* yields that break a cache */
	long	wrong;			/* yields that change a frame's bytes */
	long	failed;			/* yields that only end the child */
} count;

static bool ignore_guards;
static bool yielded;	/* this is a child */
static bool moving;	/* to another CPU, instead of a yield */
static struct tcache_perthread left[NR_CACHES];	/* the first CPU's caches then */
static enum { NO, ASK, ASKED, ENABLED, CAME, MISSED } yield;

/* the thread goes on on a second CPU, a copy of the first: from then on it must
 * use the caches there */
static void other_cpu(void)
{
	extern const char __perthread_end[];
	static char data[1 << 16] __aligned(CACHE_LINE_SIZE);

	for (int c = 0; c < NR_CACHES; c++)
		left[c] = *caches[c];
	BUG_ON(__perthread_end - __perthread_start > sizeof(data));
	memcpy(data, __perthread_start, __perthread_end - __perthread_start);
	_writegsbase_u64(data - __perthread_start);
	perthread_store(perthread_ptr, (void *)(data - __perthread_start));
}

static void count_yield(unsigned long rip, int status)
{
	int c;

	count.yields++;
	count.wrong += found->wrong;
	if (found->wrong && !ignore_guards)
		printf("SIMULATED: a yield at rip %#lx gives a thread wrong bytes\n",
		       rip);
	/* a child with a broken cache may end anywhere */
	if (status && !found->broken) {
		count.failed++;
		if (!ignore_guards)
			printf("SIMULATED: a yield at rip %#lx ends in %s %d\n",
			       rip, WIFSIGNALED(status) ? "signal" : "status",
			       WIFSIGNALED(status) ? WTERMSIG(status) :
						     WEXITSTATUS(status));
		return;
	}
	for (c = 0; c < NR_CACHES; c++) {
		if (!(found->broken & (1 << c)))
			continue;
		count.broken[c]++;
		if (!ignore_guards)
			printf("SIMULATED: a yield at rip %#lx breaks %s\n",
			       rip, cache_names[c]);
	}
}

static void on_trap(int sig, siginfo_t *info, void *context)
{
	greg_t *regs = ((ucontext_t *)context)->uc_mcontext.gregs;
	int c, status;
	pid_t pid;

	count.steps++;
	if (yield) {	/* asked for while disabled, it must come once enabled */
		bool on = preempt_enabled();

		if (yield == ASK && !on)
			perthread_andi(preempt_cnt, ~PREEMPT_NOT_PENDING);
		if ((yield == ASK && !on) || (yield == ASKED && on))
			yield++;
		else if (yield == ENABLED && (!on || regs[REG_RIP] == (greg_t)preempt))
			yield = on ? CAME : MISSED;
		return;
	}
	/* the runtime puts the yield off until preempt_enable() */
	if (!preempt_enabled() && !ignore_guards)
		return;
	for (c = 0; c < NR_CACHES; c++) {
		if (!spin_lock_held(&tcaches[c]->lock))
			continue;
		/* the other thread could wait for this lock forever */
		found->broken = 1 << c;
		found->wrong = false;
		if (!ignore_guards)
			count_yield(regs[REG_RIP], 0);
		return;
	}

	memset(found, 0, sizeof(*found));
	fflush(stdout);
	pid = fork();
	if (pid < 0)
		sim_unexpected("fork() failure");
	if (pid == 0) {
		alarm(CHILD_TIMEOUT);
		/* hundreds of the control cases crash: no core dumps for the host */
		prctl(PR_SET_DUMPABLE, 0);
		yielded = true;
		regs[REG_EFL] &= ~TRAP_FLAG;
		moving ? other_cpu() : other_thread();
		return;
	}
	if (waitpid(pid, &status, 0) != pid)
		sim_unexpected("waitpid() failure");
	count_yield(regs[REG_RIP], status);
}

static __always_inline void trace(bool on)
{
	if (on)
		__writeeflags(__readeflags() | TRAP_FLAG);
	else
		__writeeflags(__readeflags() & ~TRAP_FLAG);
}

/*
 * where every buffer is
 */

static bool seen[NR_CACHES][POOL_BUFS];
static int nr_seen[NR_CACHES];
static bool broken[NR_CACHES];

static void see(const void *item)
{
	size_t off = (const char *)item - pool[0][0];
	int c = off / sizeof(pool[0]);
	int i = off % sizeof(pool[0]) / BUF_LEN;

	if (off >= sizeof(pool))
		sim_unexpected("address of a buffer");
	if (seen[c][i])
		broken[c] = true;
	seen[c][i] = true;
	nr_seen[c]++;
}

/* a magazine of cache <c> that should hold <nr> buffers */
static void see_magazine(int c, struct tcache_hdr *hdr, unsigned int nr)
{
	unsigned int i;

	for (i = 0; hdr && i <= nr; i++, hdr = hdr->next_item)
		see(hdr);
	if (i != nr)
		broken[c] = true;
}

/* returns a bit for each broken cache; <ms> is what the call returned */
static int check_buffers(struct mbuf **ms, int nr)
{
	struct tcache_hdr *mag;
	int c, i, mags, ret = 0;

	memset(seen, 0, sizeof(seen));
	memset(nr_seen, 0, sizeof(nr_seen));
	memset(broken, 0, sizeof(broken));
	for (i = 0; i < nr; i++)
		see(ms[i]);
	for (i = 0; i < nr_held; i++)
		see(held[i]);
	for (i = 0; i < nr_out; i++)
		see(out[i]);
	for (i = 0; i < RING; i++)
		see(posted[i]);
	for (c = 0; c < NR_CACHES; c++) {
		see_magazine(c, caches[c]->loaded, caches[c]->rounds);
		if (caches[c]->previous)
			see_magazine(c, caches[c]->previous,
				     caches[c]->capacity);
		mags = 0;
		for (mag = tcaches[c]->shared_mags; mag; mag = mag->next_mag) {
			if (mags++ == POOL_BUFS / TCACHE_DEFAULT_MAG_SIZE) {
				broken[c] = true;
				break;
			}
			see_magazine(c, mag, caches[c]->capacity);
		}
		if (nr_seen[c] != pool_used[c])
			broken[c] = true;
		ret |= broken[c] << c;
	}
	return ret;
}

/*
 * the calls
 */

enum { GATHER_SMALL, GATHER_BIG, FREE_SMALL, FREE_BIG, ALLOC_TX, FREE_TX };

static const struct {
	const char	*name;
	bool		uses[NR_CACHES];
} calls[] = {
	[GATHER_SMALL]	= {"receive 4 small frames", {[SMALL] = true, [RX] = true}},
	[GATHER_BIG]	= {"receive 4 big frames", {[RX] = true}},
	[FREE_SMALL]	= {"free a small frame", {[SMALL] = true}},
	[FREE_BIG]	= {"free a big frame", {[RX] = true}},
	[ALLOC_TX]	= {"allocate a send mbuf", {[TX] = true}},
	[FREE_TX]	= {"free a send mbuf", {[TX] = true}},
};

/* one call with <used> buffers of each cache's loaded magazine gone, and a
 * yield after each of its instructions */
static void run(int call, int used)
{
	struct mbuf *m = NULL, *ms[4];
	int c, i, nr = 0;

	nr_held = nr_out = 0;
	for (c = 0; c < NR_CACHES; c++) {
		pool_used[c] = 0;
		tcaches[c]->shared_mags = NULL;
		__real_tcache_init_perthread(tcaches[c], caches[c]);
		for (i = 0; i < used; i++)
			out[nr_out++] = tcache_alloc(caches[c]);
	}
	rxq_init();
	receiving = false;
	for (i = 0; i < 5; i++)
		receive(32);
	alloc_tx(75);

	receiving = call == GATHER_SMALL || call == GATHER_BIG;
	for (i = 0; receiving && i < ARRAY_SIZE(ms); i++)
		nic_frame(call == GATHER_SMALL ? SMALL_FRAME : BIG_FRAME);
	if (call == FREE_SMALL)
		m = take_one(NULL);
	else if (call == FREE_BIG)
		m = take_one(directpath_rx_completion);
	else if (call == FREE_TX)
		m = take_one(net_tx_release_mbuf);

	trace(true);
	if (receiving) {
		nr = mlx5_gather_rx(&rxq, ms, ARRAY_SIZE(ms));
	} else if (call == ALLOC_TX) {
		ms[0] = net_tx_alloc_mbuf(HEADER_LEN);
		nr = 1;
	} else {
		mbuf_free(m);
	}
	trace(false);

	if (receiving && nr != ARRAY_SIZE(ms))
		sim_unexpected("number of frames received");
	for (c = 0; yielded && moving && c < NR_CACHES; c++)
		found->broken |= !!memcmp(&left[c], caches[c], sizeof(left[c])) << c;
	if (yielded && moving)
		_exit(0);
	found->broken = check_buffers(ms, nr);
	if (call == ALLOC_TX)
		fill(mbuf_put(ms[0], SMALL_FRAME), SMALL_FRAME, --sent);
	for (i = 0; i < nr; i++)
		hold(ms[i], call == ALLOC_TX ? sent : produced - nr + i);

	/* the threads go on: a buffer given out twice gets a second frame */
	for (i = 0; i < 8; i++)
		receive(32);
	alloc_tx(75);
	while (nr_held)
		mbuf_free(take(nr_held - 1));
	if (yielded)
		_exit(0);
	if (found->broken || found->wrong)
		sim_unexpected("broken cache or wrong bytes without a yield");
}

static void run_all(int call, bool ignore)
{
	int used;

	memset(&count, 0, sizeof(count));
	ignore_guards = ignore;
	for (used = 0; used < TCACHE_DEFAULT_MAG_SIZE; used += FILL_STEP)
		run(call, used);
}

static bool report(int call, bool ok, const char *what)
{
	printf("SIMULATED: %s %s, %s: %ld instructions, %ld yields; broken: %s %ld, %s %ld, %s %ld; wrong bytes %ld, other failures %ld\n",
	       ok ? "PASS" : "FAIL", calls[call].name, what, count.steps,
	       count.yields, cache_names[SMALL], count.broken[SMALL],
	       cache_names[RX], count.broken[RX], cache_names[TX],
	       count.broken[TX], count.wrong, count.failed);
	return ok;
}

/* yields wherever preemption is enabled: no cache may break */
static bool guarded_case(int call, const char *what)
{
	run_all(call, false);
	return report(call, count.yields && !count.failed && !count.wrong &&
			    !count.broken[SMALL] && !count.broken[RX] &&
			    !count.broken[TX], what);
}

/* yields everywhere: just the caches that the call uses must break, and small
 * frames must then get wrong bytes */
static bool control_case(int call)
{
	bool ok;
	int c;

	run_all(call, true);
	ok = call != GATHER_SMALL || count.wrong;
	for (c = 0; c < NR_CACHES; c++)
		ok &= calls[call].uses[c] == !!count.broken[c];
	return report(call, ok, "guards ignored");
}

/* without a free buffer the frame is dropped, and preemption is on again */
static bool empty_case(void)
{
	struct mbuf *m;
	bool ok;

	pool_used[SMALL] = 0;
	tcaches[SMALL]->shared_mags = NULL;
	__real_tcache_init_perthread(tcaches[SMALL], caches[SMALL]);
	rxq_init();
	nic_frame(SMALL_FRAME);
	cycles_per_us = 1;	/* for the warning */
	pool_empty = true;
	mlx5_gather_rx(&rxq, &m, 1);
	ok = !m && preempt_enabled();
	printf("SIMULATED: %s receive a small frame without a free buffer\n", ok ? "PASS" : "FAIL");
	return ok;
}

int main(void)
{
	struct sigaction trap = {.sa_sigaction = on_trap, .sa_flags = SA_SIGINFO};
	unsigned long gs = 1;
	int call, failures = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("SIMULATED: Caladan's mbuf caches (this build's libruntime.a) with "
	       "a yield after every instruction; no IOKernel, ksched, DPDK or NIC\n");
	if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) || gs != 0)
		sim_unexpected("GS base: per-thread variables need GS base 0");
	if (sigaction(SIGTRAP, &trap, NULL))
		sim_unexpected("sigaction() failure");
	/* preemption enabled, as in a running thread */
	perthread_store(preempt_cnt, PREEMPT_NOT_PENDING);
	found = mmap(NULL, sizeof(*found), PROT_READ | PROT_WRITE,
		     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (found == MAP_FAILED)
		sim_unexpected("mmap() failure");
	caches_init();

	for (call = 0; call < ARRAY_SIZE(calls); call++)
		failures += !guarded_case(call, "preemption");
	moving = true;
	failures += !guarded_case(GATHER_SMALL, "another CPU");
	moving = false;
	for (call = 0; call < ARRAY_SIZE(calls); call++)
		failures += !control_case(call);
	yield = ASK;
	run(GATHER_SMALL, 0);
	printf("SIMULATED: %s a yield asked for while preemption is disabled\n", yield == CAME ? "PASS" : "FAIL");
	failures += yield != CAME;
	failures += !empty_case();

	if (failures) {
		printf("SIMULATED: %d of %zu Caladan mbuf cache cases failed\n",
		       failures, 2 * ARRAY_SIZE(calls) + 3);
		return 1;
	}
	printf("SIMULATED: all Caladan mbuf cache cases passed\n");
	return 0;
}
