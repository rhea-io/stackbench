/*
 * Copyright 2013-16 Board of Trustees of Stanford University
 * Copyright 2013-16 Ecole Polytechnique Federale Lausanne (EPFL)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

/*
 * ethfg.c - Support for flow groups, the basic unit of load balancing
 */

#include <rte_ethdev.h>
#include <rte_flow.h>

#include <ix/dpdk.h>
#include <ix/log.h>
#include <ix/stddef.h>
#include <ix/ethfg.h>
#include <ix/ethqueue.h>
#include <ix/mem.h>
#include <ix/control_plane.h>
#include <ix/cfg.h>
#include <string.h>

#define TRANSITION_TIMEOUT (1 * ONE_MS)

extern const char __perfg_start[];
extern const char __perfg_end[];

DEFINE_PERCPU(void *, fg_offset);

int nr_flow_groups[RTE_MAX_ETHPORTS];

struct eth_fg *dev_fgs[RTE_MAX_ETHPORTS];

struct eth_fg *fgs[ETH_MAX_TOTAL_FG + NCPU];


struct queue {
	struct rte_mbuf *head;
	struct rte_mbuf *tail;
};

struct migration_info {
	struct timer transition_timeout;
	int prev_cpu;
	int target_cpu;
	DEFINE_BITMAP(fg_bitmap, ETH_MAX_TOTAL_FG);
};

DEFINE_PERCPU(struct queue, local_mbuf_queue);
DEFINE_PERCPU(struct queue, remote_mbuf_queue);
DEFINE_PERCPU(struct hlist_head, remote_timers_list);
DEFINE_PERCPU(uint64_t, remote_timer_pos);
DEFINE_PERCPU(struct migration_info, migration_info);

static void transition_handler_prev(struct timer *t, struct eth_fg *);
static void transition_handler_target(void *fg_);
static void migrate_pkts_to_remote(struct eth_fg *fg);
static void migrate_timers_to_remote(int fg_id);
static void migrate_timers_from_remote(void);
static void enqueue(struct queue *q, struct rte_mbuf *pkt);

int init_migration_cpu(void)
{
	timer_init_entry(&percpu_get(migration_info).transition_timeout, transition_handler_prev);
	percpu_get(migration_info).prev_cpu = -1;

	return 0;
}

/**
 * eth_fg_init - initializes a flow group globally
 * @fg: the flow group
 * @idx: the index number of the flow group
 */
void eth_fg_init(struct eth_fg *fg, unsigned int idx)
{
	int i;

	fg->perfg = NULL;
	fg->idx = idx;
	fg->cur_cpu = -1;
	fg->in_transition = false;
	hlist_init_head(&fg->active_buckets);
	hlist_init_head(&fg->tw_pcbs);
	hlist_init_head(&fg->bound_pcbs);
	for (i = 0; i < TCP_ACTIVE_PCBS_MAX_BUCKETS; i++) {
		hlist_init_head(&fg->active_tbl[i].pcbs);
		fg->active_tbl[i].hash_link.prev = NULL;
		fg->active_tbl[i].hash_link.next = NULL;
	}
	spin_lock_init(&fg->lock);
}

/**
 * eth_fg_init_cpu - intialize a flow group for a specific CPU
 * @fg: the flow group
 *
 * Returns 0 if successful, otherwise fail.
 */
int eth_fg_init_cpu(struct eth_fg *fg)
{
	size_t len = __perfg_end - __perfg_start;
	char *addr;

	addr = mem_alloc_pages_onnode(div_up(len, PGSIZE_2MB),
				      PGSIZE_2MB, percpu_get(cpu_numa_node),
				      MPOL_BIND);
	if (addr == MAP_FAILED)
		return -ENOMEM;

	memset(addr, 0, len);
	fg->perfg = addr;

	return 0;
}

/**
 * eth_fg_free - frees all memory used by a flow group
 * @fg: the flow group
 */
void eth_fg_free(struct eth_fg *fg)
{
	size_t len = __perfg_end - __perfg_start;

	if (fg->perfg)
		mem_free_pages(fg->perfg, div_up(len, PGSIZE_2MB), PGSIZE_2MB);
}

static int eth_fg_assign_single_to_cpu(int fg_id, int cpu, struct rte_eth_rss_reta_entry64 *rss_reta, int* port)
{
	struct eth_fg *fg = fgs[fg_id];
	int ret;

	assert(!fg->in_transition);

	if (fg->cur_cpu == CFG.cpu[cpu]) {
		return 0;
	} else if (fg->cur_cpu == -1) {
		fg->cur_cpu = CFG.cpu[cpu];
		ret = 0;
	} else {
		assert(fg->cur_cpu == percpu_get(cpu_id));
		fg->in_transition = true;
		fg->prev_cpu = fg->cur_cpu;
		fg->cur_cpu = -1;
		fg->target_cpu = CFG.cpu[cpu];
		migrate_pkts_to_remote(fg);
		migrate_timers_to_remote(fg_id);
		ret = 1;
	}

	bitmap_set(&rss_reta->mask, fg->idx % RTE_ETH_RETA_GROUP_SIZE);
	rss_reta->reta[fg->idx % RTE_ETH_RETA_GROUP_SIZE] = cpu;
	cp_shmem->flow_group[fg_id].cpu = cpu;
	*port = fg->eth;

	return ret;
}

#undef IP_DF
#undef IP_RF
#undef IP_MF
#undef IP_OFFMASK
#include <lwip/tcp.h>
#include <lwip/tcp_impl.h>

static void migrate_fdir(int port_id, struct eth_fg *cur_fg,
			 int cpu)
{
	cur_fg->cur_cpu = CFG.cpu[cpu];
}

static spinlock_t RETA_LOCK = RTE_SPINLOCK_INITIALIZER;

void query_reta(int port_id) {
	struct rte_eth_rss_reta_entry64* reta_entries;
	struct rte_eth_dev_info dev_info;

	rte_eth_dev_info_get(port_id, &dev_info);

	spin_lock(&RETA_LOCK);

	int num_entries = (dev_info.reta_size + RTE_ETH_RETA_GROUP_SIZE - 1) / RTE_ETH_RETA_GROUP_SIZE;

	printf("need %d reta entries\n", num_entries);

	reta_entries = calloc(sizeof(struct rte_eth_rss_reta_entry64), num_entries);
	for (int i = 0; i < num_entries; i++) {
		reta_entries[i].mask = 0xFFFFFFFFFFFFFFFF;
	}

	int ret = rte_eth_dev_rss_reta_query(port_id, reta_entries, dev_info.reta_size);
	if (ret < 0) {
		panic("unable to query reta table due to %s\n", rte_strerror(-ret));
	}

	printf("reta table for port %d (size: %d):\n", port_id, dev_info.reta_size);
	for (int i = 0; i < dev_info.reta_size; i+=16) {
		for (int j = 0; j < 16; j++) {
			int index = i + j;
			printf("%03d:%02d ", index, reta_entries[index / RTE_ETH_RETA_GROUP_SIZE].reta[index % RTE_ETH_RETA_GROUP_SIZE]);
		}
		printf("\n");
	}

	free(reta_entries);
	spin_unlock(&RETA_LOCK);
}

/**
 * eth_fg_assign_to_cpu - assigns the flow group to the given cpu
 * @fg_id: the flow group (global name; across devices)
 * @cpu: the cpu sequence number
 */
void eth_fg_assign_to_cpu(bitmap_ptr fg_bitmap, int cpu)
{
	int i, j, fg_id, assigned_eth;
	struct rte_eth_rss_reta_entry64 rss_reta[NETHDEV][ETH_MAX_NUM_FG / RTE_ETH_RETA_GROUP_SIZE];
	int ret;
	int real = 0;
	int count;
	int migrate;
	int port_id;

	count = 0;
	for (i = 0; i < percpu_get(eth_num_queues); i++)
		count += percpu_get(eth_rxqs[i])->len;

	SCRATCHPAD->backlog_before = count;
	SCRATCHPAD->ts_migration_start = rdtsc();

	assert(percpu_get(migration_info).prev_cpu == -1);
	assert(percpu_get_remote(migration_info, CFG.cpu[cpu]).prev_cpu == -1);

	bitmap_init(percpu_get(migration_info).fg_bitmap, ETH_MAX_TOTAL_FG, 0);

	RTE_ETH_FOREACH_DEV(port_id) {
		log_info("fg: update flow groups of device %d for core index %d\n", port_id, cpu);
		if (!rte_eth_dev_is_valid_port(port_id)) {
			break;
		}

		for (i = 0; i < nr_flow_groups[port_id] / RTE_ETH_RETA_GROUP_SIZE; i++) {
			bitmap_init(&rss_reta[port_id][i].mask, RTE_ETH_RETA_GROUP_SIZE, 0);
		}

		for (j = 0; j < nr_flow_groups[port_id]; j++) {
			fg_id = port_id * ETH_MAX_NUM_FG + j;

			if (!bitmap_test(fg_bitmap, fg_id)) {
				continue;
			}

			ret = eth_fg_assign_single_to_cpu(fg_id, cpu, &rss_reta[port_id][j / RTE_ETH_RETA_GROUP_SIZE], &assigned_eth);

			// migrate to another core.
			if (ret) {
				bitmap_set(percpu_get(migration_info).fg_bitmap, port_id * ETH_MAX_NUM_FG + j);
				real = 1;
			}

			if (assigned_eth != port_id) {
				log_err("assigned ether port %d is not expected port %d \n", assigned_eth, port_id);
			}
		}
	}

	count = 0;
	struct rte_mbuf *pkt = percpu_get_remote(remote_mbuf_queue, CFG.cpu[cpu]).head;
	while (pkt) {
		pkt = pkt->next;
		count++;
	}
	SCRATCHPAD->remote_queue_pkts_begin = count;

	if (!real) {
		percpu_get(cp_cmd)->status = CP_STATUS_READY;
	} else {
		percpu_get(migration_info).prev_cpu = percpu_get(cpu_id);
		percpu_get(migration_info).target_cpu = CFG.cpu[cpu];
		timer_add(&percpu_get(migration_info).transition_timeout, NULL, TRANSITION_TIMEOUT);
		percpu_get_remote(migration_info, CFG.cpu[cpu]) = percpu_get(migration_info);
	}

	RTE_ETH_FOREACH_DEV(port_id) {
		ret = rte_eth_dev_rss_reta_update(port_id, rss_reta[port_id], nr_flow_groups[port_id]);
		if (ret) {
			panic("fail to update reta table of port %d, due to %s\n", port_id, rte_strerror(-ret));
		}
	}

	SCRATCHPAD->ts_data_structures_done = rdtsc();

	for (i = 0; i < ETH_MAX_TOTAL_FG; i++)
		if (fgs[i] && fgs[i]->cur_cpu == percpu_get(cpu_id))
			break;

	/* If the current core has no FG assigned, then migrate flow director
	 * FGs to the destination core. */
	if (i == ETH_MAX_TOTAL_FG) {
		for (i = 0; i < NCPU; i++) {
			if (!outbound_fg_remote(i))
				continue;
			if (outbound_fg_remote(i)->cur_cpu !=
			    percpu_get(cpu_id))
				continue;
			migrate_fdir(0, outbound_fg_remote(i), cpu);
		}
	}

	/* Try to migrate flow director FGs to the destination core. */
	migrate = 0;
	for (i = 0; i < NCPU; i++) {
		if (i == percpu_get(cpu_id) || !outbound_fg_remote(i))
			continue;
		if (outbound_fg_remote(i)->cur_cpu != percpu_get(cpu_id))
			continue;
		if (!migrate)
			continue;
		migrate_fdir(0, outbound_fg_remote(i), cpu);
		migrate = !migrate;
	}

}

static void transition_handler_prev(struct timer *t, struct eth_fg *cur_fg)
{
	struct migration_info *info = container_of(t, struct migration_info, transition_timeout);
	assert(cur_fg == 0);
	if (!SCRATCHPAD->ts_first_pkt_at_target)
		SCRATCHPAD->ts_first_pkt_at_target = rdtsc();
	SCRATCHPAD->timer_fired = 1;
	cpu_run_on_one(transition_handler_target, info, info->target_cpu);
}

static void early_transition_handler_prev(__attribute__((unused)) void *unused)
{
	struct migration_info *info = &percpu_get(migration_info);

	if (!timer_pending(&info->transition_timeout))
		return;

	timer_del(&info->transition_timeout);

	/* A packet of a migrated flow group has arrived to the target cpu. This
	 * means that the migration has been completed in hardware. Read all the
	 * remaining packets from the previous cpu queue. */
	eth_process_poll();

	cpu_run_on_one(transition_handler_target, info, info->target_cpu);
}

static struct eth_rx_queue *queue_from_fg(struct eth_fg *fg)
{
	int i;
	struct eth_rx_queue *rxq;

	for (i = 0; i < percpu_get(eth_num_queues); i++) {
		rxq = percpu_get(eth_rxqs[i]);
		if (fg->eth == rxq->dev)
			return rxq;
	}

	assert(false);
}

static void transition_handler_target(void *info_)
{
	struct rte_mbuf *pkt, *next;
	struct queue *q;
	struct migration_info *info = (struct migration_info *) info_;
	struct eth_fg *fg;
	int prev_cpu = info->prev_cpu;
	int i;
	int count;

	SCRATCHPAD->ts_before_backlog = rdtsc();

	for (i = 0; i < ETH_MAX_TOTAL_FG; i++) {
		if (!bitmap_test(info->fg_bitmap, i))
			continue;
		fg = fgs[i];
		fg->in_transition = false;
		fg->cur_cpu = fg->target_cpu;
		fg->target_cpu = -1;
		fg->prev_cpu = -1;
	}

	count = 0;
	q = &percpu_get(remote_mbuf_queue);
	pkt = q->head;
	while (pkt) {
		next = pkt->next;
		/* FIXME: Hard to get queue at this point. Nevertheless, it is
		 * not used in eth_input */
		eth_input(NULL, pkt);
		pkt = next;
		count++;
	}
	q->head = NULL;
	q->tail = NULL;

	SCRATCHPAD->remote_queue_pkts_end = count;

	count = 0;
	q = &percpu_get(local_mbuf_queue);
	pkt = q->head;
	while (pkt) {
		next = pkt->next;
		/* FIXME: see previous */
		eth_input(NULL, pkt);
		pkt = next;
		count++;
	}
	q->head = NULL;
	q->tail = NULL;

	SCRATCHPAD->local_queue_pkts = count;

	SCRATCHPAD->ts_after_backlog = rdtsc();

	migrate_timers_from_remote();

	SCRATCHPAD->ts_migration_end = rdtsc();

	count = 0;
	for (i = 0; i < percpu_get(eth_num_queues); i++)
		count += percpu_get(eth_rxqs[i])->len;
	SCRATCHPAD->backlog_after = count;
	SCRATCHPAD_NEXT;

	percpu_get(migration_info).prev_cpu = -1;
	info->prev_cpu = -1;
	percpu_get_remote(cp_cmd, prev_cpu)->status = CP_STATUS_READY;
}

static void migrate_pkts_to_remote(struct eth_fg *fg)
{
	struct eth_rx_queue *rxq = queue_from_fg(fg);
	struct rte_mbuf *pkt = rxq->head;
	struct rte_mbuf **prv = &rxq->head;
	struct queue *q = &percpu_get_remote(remote_mbuf_queue, fg->target_cpu);

	while (pkt) {
		if (fg->fg_id == *MBUF_FG_ID(pkt)) {
			*prv = pkt->next;
			enqueue(q, pkt);
			pkt = *prv;
			rxq->len--;
		} else {
			prv = &pkt->next;
			pkt = pkt->next;
		}
	}
	rxq->tail = container_of(prv, struct rte_mbuf, next);
}

static void enqueue(struct queue *q, struct rte_mbuf *pkt)
{
	*MBUF_NEXT(pkt) = NULL;
	if (!q->head) {
		q->head = pkt;
		q->tail = pkt;
	} else {
		*MBUF_NEXT(q->tail) = pkt;
		q->tail = pkt;
	}
}

void eth_recv_at_prev(__attribute__((unused)) struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt)
{
	if (SCRATCHPAD->ts_last_pkt_at_prev == 0) {
		SCRATCHPAD->ts_last_pkt_at_prev = rdtsc();
		SCRATCHPAD->ts_first_pkt_at_prev = SCRATCHPAD->ts_last_pkt_at_prev;
	} else {
		SCRATCHPAD->ts_last_pkt_at_prev = rdtsc();
	}

	struct eth_fg *fg = fgs[*MBUF_FG_ID(pkt)];
	struct queue *q = &percpu_get_remote(remote_mbuf_queue, fg->target_cpu);
	enqueue(q, pkt);
}

void eth_recv_at_target(__attribute__((unused)) struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt)
{
	if (SCRATCHPAD->ts_last_pkt_at_target == 0) {
		SCRATCHPAD->ts_last_pkt_at_target = rdtsc();
		SCRATCHPAD->ts_first_pkt_at_target = SCRATCHPAD->ts_last_pkt_at_target;
	} else {
		SCRATCHPAD->ts_last_pkt_at_target = rdtsc();
	}

	struct queue *q = &percpu_get(local_mbuf_queue);
	if (!q->head) {
		/*
		 * When we receive the first packet on the target CPU, we cause
		 * an early transition and we don't wait for the timeout to
		 * expire.
		 */
		struct migration_info *info = &percpu_get(migration_info);
		cpu_run_on_one(early_transition_handler_prev, NULL, info->prev_cpu);
	}
	enqueue(q, pkt);
}

int eth_recv_handle_fg_transition(struct eth_rx_queue *rx_queue, struct rte_mbuf *pkt)
{
	if (*MBUF_FG_ID(pkt) == INVALID_FG_ID)
		*MBUF_FG_ID(pkt) = outbound_fg_idx();
	struct eth_fg *fg = fgs[*MBUF_FG_ID(pkt)];

	if (!fg->in_transition && fg->cur_cpu == percpu_get(cpu_id)) {
		/* continue processing */
		return 0;
	} else if (fg->in_transition && fg->prev_cpu == percpu_get(cpu_id)) {
		eth_recv_at_prev(rx_queue, pkt);
		return 1;
	} else if (fg->in_transition && fg->target_cpu == percpu_get(cpu_id)) {
		eth_recv_at_target(rx_queue, pkt);
		return 1;
	} else {
		/* FIXME: somebody must rte_pktmbuf_free(pkt) but we cannot do it here
		   because we don't own the memory pool */
		query_reta(0);
		log_err("dropping packet from queue: %d, %d: packet rss: %lx, flow group %d of device %d should be handled by cpu %d, but on cpu %d\n", rx_queue->dev, rx_queue->queue_idx, pkt->hash.rss, fg->idx, fg->dev_idx, fg->cur_cpu, percpu_get(cpu_id));
		fflush(stdout);
		// panic("fg transition should not happen\n");
		rte_pktmbuf_free(pkt);
		return 1;
	}
}

static void migrate_timers_to_remote(int fg_id)
{
	struct eth_fg *fg = fgs[fg_id];
	struct hlist_head *timers_list = &percpu_get_remote(remote_timers_list, fg->target_cpu);
	uint64_t *timer_pos = &percpu_get_remote(remote_timer_pos, fg->target_cpu);
	uint8_t fg_vector[ETH_MAX_TOTAL_FG] = {0};

	fg_vector[fg_id] = 1;
	hlist_init_head(timers_list);
	SCRATCHPAD->timers = timer_collect_fgs(fg_vector, timers_list, timer_pos);
}

static void migrate_timers_from_remote(void)
{
	timer_reinject_fgs(&percpu_get(remote_timers_list), percpu_get(remote_timer_pos));
}
