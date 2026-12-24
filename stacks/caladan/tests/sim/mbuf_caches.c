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
 * hold as many buffers as the cache counts. This is repeated for several fill
 * levels of the caches.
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
#define CHILD_FAILED	(1 << NR_CACHES)	/* a child's exit status */
#define CHILD_TIMEOUT	60	/* s */

enum { SMALL, RX, TX, NR_CACHES };

static void __noreturn sim_unexpected(const char *what)
{
	printf("SIMULATED: FAIL unexpected %s\n", what);
	_exit(CHILD_FAILED);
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

static int sim_pool_alloc(struct tcache *tc, int nr, void **items)
{
	int c = tc->data;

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

/* the NIC receives a frame of <len> bytes */
static void nic_frame(unsigned int len)
{
	unsigned int idx = produced & (RING - 1);
	struct mlx5_cqe64 *cqe = &cqes[idx];

	if (RX_BUF_HEAD + len > BUF_LEN)
		sim_unexpected("length of a frame");
	memset((void *)be64toh(wqes[idx].addr), 0x5a, len);
	cqe->byte_cnt = htobe32(len);
	cqe->wqe_counter = htobe16(produced);
	cqe->sop_drop_qpn = 0;
	cqe->op_own = MLX5_CQE_RESP_SEND << 4 | !!(produced & RING);
	produced++;
}

/*
 * the threads
 */

/* the mbufs a thread holds, and buffers no thread frees */
static struct mbuf *held[POOL_BUFS];
static void *out[NR_CACHES * TCACHE_DEFAULT_MAG_SIZE];
static int nr_held, nr_out;

static void receive(int nr)
{
	int i;

	for (i = 0; i < nr; i++)
		nic_frame(i % 2 ? SMALL_FRAME : BIG_FRAME);
	if (mlx5_gather_rx(&rxq, held + nr_held, nr) != nr)
		sim_unexpected("number of frames received");
	nr_held += nr;
}

static void alloc_tx(int nr)
{
	while (nr--) {
		held[nr_held] = net_tx_alloc_mbuf(HEADER_LEN);
		if (!held[nr_held++])
			sim_unexpected("net_tx_alloc_mbuf() failure");
	}
}

/* takes an mbuf whose release is <release> from those held */
static struct mbuf *take(void (*release)(struct mbuf *m))
{
	struct mbuf *m;
	int i;

	for (i = 0; i < nr_held; i++) {
		m = held[i];
		if (release ? m->release == release :
			      m->release != directpath_rx_completion &&
			      m->release != net_tx_release_mbuf) {
			held[i] = held[--nr_held];
			return m;
		}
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
		mbuf_free(held[--nr_held]);
	alloc_tx(5);
	for (i = 0; i < 3; i++)
		mbuf_free(held[--nr_held]);
}

/*
 * single steps
 */

/* what the yields of one case did */
static struct {
	long	steps, yields;
	long	broken[NR_CACHES];	/* yields that break a cache */
	long	failed;			/* yields that end the child otherwise */
} count;

static bool ignore_guards;
static bool yielded;	/* this is a child */

static void count_yield(unsigned long rip, int status)
{
	int c;

	count.yields++;
	if (!status)
		return;
	if (!WIFEXITED(status) || WEXITSTATUS(status) >= CHILD_FAILED) {
		count.failed++;
		if (!ignore_guards)
			printf("SIMULATED: a yield at rip %#lx ends in %s %d\n",
			       rip, WIFSIGNALED(status) ? "signal" : "status",
			       WIFSIGNALED(status) ? WTERMSIG(status) :
						     WEXITSTATUS(status));
		return;
	}
	for (c = 0; c < NR_CACHES; c++) {
		if (!(WEXITSTATUS(status) & (1 << c)))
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
	/* the runtime puts the yield off until preempt_enable() */
	if (!preempt_enabled() && !ignore_guards)
		return;
	for (c = 0; c < NR_CACHES; c++) {
		if (!spin_lock_held(&tcaches[c]->lock))
			continue;
		/* the other thread could wait for this lock forever */
		if (!ignore_guards)
			count_yield(regs[REG_RIP], W_EXITCODE(1 << c, 0));
		return;
	}

	pid = fork();
	if (pid < 0)
		sim_unexpected("fork() failure");
	if (pid == 0) {
		alarm(CHILD_TIMEOUT);
		yielded = true;
		regs[REG_EFL] &= ~TRAP_FLAG;
		other_thread();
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
		m = take(NULL);
	else if (call == FREE_BIG)
		m = take(directpath_rx_completion);
	else if (call == FREE_TX)
		m = take(net_tx_release_mbuf);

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
	i = check_buffers(ms, nr);
	if (yielded)
		_exit(i);
	if (i)
		sim_unexpected("broken cache without a yield");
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
	printf("SIMULATED: %s %s, %s: %ld instructions, %ld yields; broken: %s %ld, %s %ld, %s %ld, other failures %ld\n",
	       ok ? "PASS" : "FAIL", calls[call].name, what, count.steps,
	       count.yields, cache_names[SMALL], count.broken[SMALL],
	       cache_names[RX], count.broken[RX], cache_names[TX],
	       count.broken[TX], count.failed);
	return ok;
}

/* yields wherever preemption is enabled: no cache may break */
static bool guarded_case(int call)
{
	run_all(call, false);
	return report(call, count.yields && !count.failed &&
			    !count.broken[SMALL] && !count.broken[RX] &&
			    !count.broken[TX], "preemption");
}

/* yields everywhere: just the caches that the call uses must break */
static bool control_case(int call)
{
	bool ok = true;
	int c;

	run_all(call, true);
	for (c = 0; c < NR_CACHES; c++)
		ok &= calls[call].uses[c] == !!count.broken[c];
	return report(call, ok, "guards ignored");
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
	caches_init();

	for (call = 0; call < ARRAY_SIZE(calls); call++)
		failures += !guarded_case(call);
	for (call = 0; call < ARRAY_SIZE(calls); call++)
		failures += !control_case(call);

	if (failures) {
		printf("SIMULATED: %d of %zu Caladan mbuf cache cases failed\n",
		       failures, 2 * ARRAY_SIZE(calls));
		return 1;
	}
	printf("SIMULATED: all Caladan mbuf cache cases passed\n");
	return 0;
}
