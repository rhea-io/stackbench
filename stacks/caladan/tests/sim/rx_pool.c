/*
 * rx_pool.c - SIMULATED check of the DirectPath RX buffer pool's size
 *
 * Runs this tree's runtime/net/directpath/common.c (directpath_rx_buf_pool_sz
 * and the pool setup of directpath_init) on base/mempool.c, with test doubles
 * for the rest of the runtime and for mlx5_init: no NIC, verbs, IOKernel or
 * hugepages are used, and the pool's memory is never touched.
 *
 * RX is zero-copy: the buffer a frame lands in becomes its mbuf and stays out
 * of the pool until the application reads its bytes, so each connection can
 * hold a full receive window of MSS-sized buffers. With DIRECTPATH_CONNS
 * such connections plus every RX queue's posted descriptors, the pool must
 * still have a buffer for the next refill, whose buffers hold what the NIC
 * writes (byte_count MTU + RX_BUF_TAIL behind RX_BUF_HEAD).
 *
 * The egress pool is sized here too (directpath_tx_buf_pool_sz, laid out with
 * calculate_egress_buf_size as net_init_mempool does): a TCP data segment's
 * buffer stays on its connection's txq until it is acked, so the pool must
 * hold DIRECTPATH_CONNS full send windows of MSS-sized segments plus every
 * TX queue's sends and every kthread's two tcache magazines.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <base/log.h>
#include <base/mempool.h>
#include <base/tcache.h>
#include <iokernel/control.h>

#include "directpath/defs.h"
#include "tcp.h"

/* the runtime state common.c reads */
struct net_cfg netcfg;
struct net_driver_ops net_ops;
struct iokernel_control iok;
unsigned int eth_mtu = ETH_DEFAULT_MTU;
unsigned int maxks, guaranteedks;
bool cfg_directpath_strided;
DEFINE_PERTHREAD(unsigned int, preempt_cnt) = PREEMPT_NOT_PENDING;
/* per-thread state that only the doubles below would reach */
DEFINE_PERTHREAD(void *, perthread_ptr);
DEFINE_PERTHREAD(thread_t *, sim_self);
DEFINE_PERTHREAD_ALIAS(thread_t * const, sim_self, __const_self);

static struct iokernel_info sim_iok_info;
static int sim_mlx5_inits;

static void __noreturn sim_unexpected(const char *what)
{
	fprintf(stderr, "SIMULATED runtime: unexpected %s\n", what);
	abort();
}

void logk(int level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

void logk_bug(bool fatal, const char *expr, const char *file, int line,
	      const char *func)
{
	fprintf(stderr, "SIMULATED runtime: %s: %s at %s:%d (%s)\n",
		fatal ? "BUG" : "WARN", expr, file, line, func);
	abort();
}

void cfg_register(struct cfg_handler *h) { }

struct tcache *tcache_create(const char *name, const struct tcache_ops *ops,
			     unsigned int mag_size, size_t item_size)
{
	return calloc(1, sizeof(struct tcache));
}

int mlx5_init(void)
{
	sim_mlx5_inits++;
	return 0;
}

void tcache_init_perthread(struct tcache *tc, struct tcache_perthread *ltc) { sim_unexpected("tcache_init_perthread"); }
void *__tcache_alloc(struct tcache_perthread *ltc) { sim_unexpected("__tcache_alloc"); }
void __tcache_free(struct tcache_perthread *ltc, void *item) { sim_unexpected("__tcache_free"); }
int mlx5_init_thread(void) { sim_unexpected("mlx5_init_thread"); }
thread_t *thread_create(thread_fn_t fn, void *arg) { sim_unexpected("thread_create"); }
void thread_ready(thread_t *th) { sim_unexpected("thread_ready"); }
void thread_park_and_unlock_np(spinlock_t *l) { sim_unexpected("thread_park_and_unlock_np"); }
void preempt(void) { sim_unexpected("preempt"); }
void init_shutdown(int status) { sim_unexpected("init_shutdown"); }

static int failures;

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		printf("FAIL: " __VA_ARGS__);				\
		printf("\n");						\
		failures++;						\
	}								\
} while (0)

/* sets the pool up as ioqueues_init and directpath_init do */
static int sim_pool(unsigned int mtu, unsigned int nrqs, size_t short_by)
{
	eth_mtu = mtu;
	maxks = guaranteedks = nrqs;
	memset(&directpath_buf_mp, 0, sizeof(directpath_buf_mp));
	netcfg.directpath_mode = DIRECTPATH_MODE_QUEUE_STEERING;
	iok.iok_info = &sim_iok_info;
	iok.rx_len = directpath_rx_buf_pool_sz(maxks) - short_by;
	/* never dereferenced: mempool_create only lays the buffers out */
	iok.rx_buf = (void *)PGSIZE_2MB;
	return directpath_init();
}

static void check_fits(unsigned int mtu, unsigned int nrqs)
{
	size_t mss = mtu - sizeof(struct ip_hdr) - sizeof(struct tcp_hdr);
	size_t windows = DIRECTPATH_CONNS * div_up((size_t)TCP_DEFAULT_WIN, mss);
	size_t need = windows + nrqs * RQ_NUM_DESC;
	size_t written = RX_BUF_HEAD + mtu + RX_BUF_TAIL;
	int ret;

	ret = sim_pool(mtu, nrqs, 0);
	printf("mtu %u, %u queues: %zu bufs of %zu B in %zu MiB (%.2f GiB); "
	       "%d windows of %zu segments + %u x %d descriptors = %zu\n",
	       mtu, nrqs, directpath_buf_mp.capacity, directpath_buf_mp.item_len,
	       iok.rx_len >> 20, (double)iok.rx_len / (1UL << 30),
	       DIRECTPATH_CONNS, windows / DIRECTPATH_CONNS, nrqs,
	       RQ_NUM_DESC, need);
	CHECK(ret == 0, "mtu %u: directpath_init returned %d", mtu, ret);
	CHECK(directpath_buf_mp.item_len >= written,
	      "mtu %u: %zu B buffers, the NIC writes %zu B", mtu,
	      directpath_buf_mp.item_len, written);
	CHECK(directpath_buf_mp.capacity >= need,
	      "mtu %u: %zu bufs, %d full windows and the rings need %zu", mtu,
	      directpath_buf_mp.capacity, DIRECTPATH_CONNS, need);
	mempool_destroy(&directpath_buf_mp);
}

/* sizes and lays the egress pool out as ioqueues_init and net_init_mempool do */
static int sim_tx_pool(struct mempool *mp, unsigned int mtu, unsigned int ntqs,
		       size_t short_by)
{
	size_t len;
	int ret;

	eth_mtu = mtu;
	maxks = guaranteedks = ntqs;
	netcfg.directpath_mode = DIRECTPATH_MODE_QUEUE_STEERING;
	len = directpath_tx_buf_pool_sz(maxks) - short_by;
	/* never dereferenced: mempool_create only lays the buffers out */
	ret = mempool_create(mp, (void *)PGSIZE_2MB, len, PGSIZE_2MB,
			     calculate_egress_buf_size());
	if (ret)
		return ret;
	return directpath_tx_pool_check(mp);
}

static void check_tx_fits(unsigned int mtu, unsigned int ntqs)
{
	size_t mss = mtu - sizeof(struct ip_hdr) - sizeof(struct tcp_hdr);
	size_t windows = DIRECTPATH_CONNS * div_up((size_t)TCP_DEFAULT_WIN, mss);
	size_t queued = ntqs * (SQ_NUM_DESC + 2 * TCACHE_DEFAULT_MAG_SIZE);
	size_t need = windows + queued;
	/* net_tx_alloc_mbuf: the mbuf, then an MTU frame behind the eth header */
	size_t written = MBUF_HEAD_LEN + eth_headroom() + mtu;
	struct mempool mp;
	int ret;

	memset(&mp, 0, sizeof(mp));
	ret = sim_tx_pool(&mp, mtu, ntqs, 0);
	printf("tx mtu %u, %u queues: %zu bufs of %zu B in %zu MiB (%.2f GiB); "
	       "%d windows of %zu segments + %u x (%d sends + %d cached) = %zu\n",
	       mtu, ntqs, mp.capacity, mp.item_len, mp.len >> 20,
	       (double)mp.len / (1UL << 30), DIRECTPATH_CONNS,
	       windows / DIRECTPATH_CONNS, ntqs, SQ_NUM_DESC,
	       2 * TCACHE_DEFAULT_MAG_SIZE, need);
	CHECK(ret == 0, "tx mtu %u: the egress pool check returned %d", mtu, ret);
	CHECK(mp.item_len >= written, "tx mtu %u: %zu B buffers, a frame takes %zu B",
	      mtu, mp.item_len, written);
	CHECK(mp.capacity >= need,
	      "tx mtu %u: %zu bufs, %d full windows and the queues need %zu", mtu,
	      mp.capacity, DIRECTPATH_CONNS, need);
	mempool_destroy(&mp);
}

int main(void)
{
	struct mempool mp;
	int inits, ret;

	/* the cell's MTU, and the default the harness leaves */
	check_fits(9000, 4);
	check_fits(9000, 1);
	check_fits(ETH_DEFAULT_MTU, 4);

	/* a pool one page short fails init before mlx5_init runs */
	inits = sim_mlx5_inits;
	ret = sim_pool(9000, 4, PGSIZE_2MB);
	CHECK(ret == -ENOMEM, "a short pool: directpath_init returned %d", ret);
	CHECK(sim_mlx5_inits == inits, "a short pool reached mlx5_init");
	mempool_destroy(&directpath_buf_mp);

	/* the cell: 8 guaranteed kthreads at MTU 9000; and the default MTU */
	check_tx_fits(9000, 8);
	check_tx_fits(9000, 1);
	check_tx_fits(ETH_DEFAULT_MTU, 8);

	/* an egress pool one page short fails the init check */
	memset(&mp, 0, sizeof(mp));
	ret = sim_tx_pool(&mp, 9000, 8, PGSIZE_2MB);
	CHECK(ret == -ENOMEM, "a short egress pool: the check returned %d", ret);
	mempool_destroy(&mp);

	if (failures) {
		printf("SIMULATED: %d Caladan DirectPath RX and TX pool checks "
		       "failed\n", failures);
		return 1;
	}
	printf("SIMULATED: all Caladan DirectPath RX and TX pool cases passed\n");
	return 0;
}
