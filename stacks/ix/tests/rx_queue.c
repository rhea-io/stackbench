/*
 * SIMULATED RX queue test: this tree's dp/core/ethqueue.c (eth_rx_poll(),
 * eth_recv(), eth_process_recv()) against a NIC that always has a full
 * burst ready, as under open-loop overload, with AddressSanitizer. Each
 * pass of the dataplane loop polls up to 128 frames and processes up to
 * eth_rx_max_batch (64), so the software queue grows to ETH_RX_MAX_DEPTH.
 * Every frame the NIC hands over must then be queued, processed or freed:
 * the mbuf pool is fixed (dp/core/dpdk.c), and one that is none of these
 * is lost for good.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_mbuf.h>

static uint16_t sim_rx_burst(uint16_t port, uint16_t queue, struct rte_mbuf **pkts, uint16_t n);
static int sim_rx_queue_count(uint16_t port, uint16_t queue);
static uint16_t sim_tx_buffer_flush(uint16_t port, uint16_t queue, struct rte_eth_dev_tx_buffer *buffer);
static uint16_t sim_tx_buffer(uint16_t port, uint16_t queue, struct rte_eth_dev_tx_buffer *buffer,
			      struct rte_mbuf *pkt);
static void sim_mbuf_free(struct rte_mbuf *m);

#define rte_eth_rx_burst sim_rx_burst
#define rte_eth_rx_queue_count sim_rx_queue_count
#define rte_eth_tx_buffer_flush sim_tx_buffer_flush
#define rte_eth_tx_buffer sim_tx_buffer
#define rte_pktmbuf_free sim_mbuf_free
#include "../dp/core/ethqueue.c"
#undef rte_eth_rx_burst
#undef rte_eth_rx_queue_count
#undef rte_eth_tx_buffer_flush
#undef rte_eth_tx_buffer
#undef rte_pktmbuf_free

__thread void *offset;
void *percpu_offsets[NCPU];
DEFINE_PERCPU(int, cpu_id);
DEFINE_PERCPU(unsigned int, cpu_nr);
DEFINE_PERCPU(unsigned long, idle_cycles);
volatile struct cp_shmem *cp_shmem;
int cycles_per_us = 1000;
double energy_unit;
uint64_t dpdk_tx_offloads[RTE_MAX_ETHPORTS];
int rx_timestamp_offset;
int nr_flow_groups[RTE_MAX_ETHPORTS];
__thread bool log_is_early_boot;
int max_loglevel = LOG_WARN;

static unsigned char percpu_space[1 << 20] __attribute__((aligned(4096)));

/* Frames the NIC handed over, eth_input() consumed, and freed by anyone. */
static long handed, consumed, freed;
static int offering;

void logk(int level, const char *fmt, ...)
{
	va_list ap;

	if (level > max_loglevel || level == LOG_CONT)
		return;
	va_start(ap, fmt);
	fprintf(stderr, "ix<%d>: ", level);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

/* ARP frames: eth_recv() queues them without a flow group. */
int eth_recv_handle_fg_transition(struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt)
{
	abort();
}

static struct rte_mbuf *sim_mbuf_alloc(void)
{
	size_t room = sizeof(struct rte_mbuf) + sizeof(struct mbuf_priv);
	struct rte_mbuf *m = calloc(1, room + RTE_ETHER_HDR_LEN);
	struct rte_ether_hdr *eh;

	if (!m)
		abort();
	m->buf_addr = (char *) m + room;
	m->data_off = 0;
	m->data_len = m->pkt_len = RTE_ETHER_HDR_LEN;
	eh = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
	eh->ether_type = RTE_BE16(RTE_ETHER_TYPE_ARP);
	*MBUF_TIMESTAMP(m) = rdtsc();
	return m;
}

static void sim_mbuf_free(struct rte_mbuf *m)
{
	freed++;
	free(m);
}

static uint16_t sim_rx_burst(uint16_t port, uint16_t queue, struct rte_mbuf **pkts, uint16_t n)
{
	uint16_t i;

	if (!offering)
		return 0;
	for (i = 0; i < n; i++)
		pkts[i] = sim_mbuf_alloc();
	handed += n;
	return n;
}

static int sim_rx_queue_count(uint16_t port, uint16_t queue)
{
	return offering;
}

static uint16_t sim_tx_buffer_flush(uint16_t port, uint16_t queue, struct rte_eth_dev_tx_buffer *buffer)
{
	return 0;
}

static uint16_t sim_tx_buffer(uint16_t port, uint16_t queue, struct rte_eth_dev_tx_buffer *buffer,
			      struct rte_mbuf *pkt)
{
	abort();
}

void eth_input(struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt)
{
	consumed++;
	sim_mbuf_free(pkt);
}

#define CHECK(cond, ...)						\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "SIMULATED FAILED: " __VA_ARGS__); \
			fprintf(stderr, "\n");				\
			abort();					\
		}							\
	} while (0)

/* One pass of sys_bpoll()'s receive half. */
static void loop_once(struct eth_rx_queue *rxq)
{
	eth_process_poll();
	eth_process_recv();
	CHECK(rxq->len <= ETH_RX_MAX_DEPTH, "queue at %d, above %d", rxq->len, ETH_RX_MAX_DEPTH);
	CHECK(handed == freed + rxq->len,
	      "%ld frames handed over, %ld freed (%ld by eth_input()), %d queued: %ld lost",
	      handed, freed, consumed, rxq->len, handed - freed - rxq->len);
}

int main(void)
{
	static struct eth_rx_queue rxq;
	int i, passes = 0;

	setvbuf(stdout, NULL, _IONBF, 0);
	if ((uintptr_t) &cpu_id < sizeof(percpu_space))
		offset = percpu_space;
	else
		offset = NULL;
	percpu_offsets[0] = offset;
	percpu_get(cpu_id) = 0;
	percpu_get(cpu_nr) = 0;
	cp_shmem = calloc(1, sizeof(*cp_shmem));
	CHECK(cp_shmem, "no memory");
	rx_timestamp_offset = offsetof(struct rte_mbuf, dynfield1);
	percpu_get(eth_num_queues) = 1;
	percpu_get(eth_rxqs[0]) = &rxq;

	/* Overload: the queue fills, then the NIC keeps handing frames over. */
	offering = 1;
	while (rxq.len + (int) eth_rx_max_batch < ETH_RX_MAX_DEPTH) {
		loop_once(&rxq);
		CHECK(++passes < 4 * ETH_RX_MAX_DEPTH / (int) eth_rx_max_batch,
		      "queue stuck at %d after %d passes", rxq.len, passes);
	}
	printf("SIMULATED case 1 (overload fills the RX queue to %d frames after %d passes, nothing lost): ok\n",
	       rxq.len + (int) eth_rx_max_batch, passes);

	for (i = 0; i < 1000; i++)
		loop_once(&rxq);
	CHECK(freed > consumed, "the full queue refused nothing");
	printf("SIMULATED case 2 (a full RX queue frees the %ld frames it refuses over %d passes): ok\n",
	       freed - consumed, i);

	/* Load stops: everything queued is processed. */
	offering = 0;
	while (rxq.len)
		loop_once(&rxq);
	CHECK(handed == freed, "%ld frames handed over, %ld freed", handed, freed);
	printf("SIMULATED case 3 (the queue drains once load stops; every frame freed): ok\n");

	printf("SIMULATED: all IX RX queue cases passed\n");
	return 0;
}
