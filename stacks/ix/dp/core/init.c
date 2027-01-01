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
 * init.c - initialization
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <rte_errno.h>
#include <rte_ethdev.h>

#include <ix/dpdk.h>
#include <ix/ethqueue.h>
#include <ix/stddef.h>
#include <ix/log.h>
#include <ix/timer.h>
#include <ix/cpu.h>
#include <ix/syscall.h>
#include <ix/kstats.h>
#include <ix/profiler.h>
#include <ix/lock.h>
#include <ix/cfg.h>
#include <ix/control_plane.h>
#include <ix/stats.h>

#if !defined (NO_DUNE)
#undef PRIx64
#undef PRIu64
#include <dune.h>
#endif

#include <lwip/memp.h>

#define MSR_RAPL_POWER_UNIT 1542
#define ENERGY_UNIT_MASK 0x1F00
#define ENERGY_UNIT_OFFSET 0x08

static int init_dune(void);
static int init_cfg(void);
static int init_firstcpu(void);
static int init_hw(void);
static int init_network_cpu(void);
static int init_fgs(void);
static int init_fgs_cpu(void);

extern int net_init(void);
extern int tcp_api_init(void);
extern int tcp_api_init_cpu(void);
extern int tcp_api_init_fg(struct eth_fg *);
extern int sandbox_init(int argc, char *argv[]);
extern void tcp_init(struct eth_fg *);
extern int cp_init(void);
extern int init_migration_cpu(void);
extern int dpdk_init(void);

struct init_vector_t {
	const char *name;
	int (*f)(void);
	int (*fcpu)(void);
	int (*ffg)(unsigned int);
};

static struct init_vector_t init_tbl[] = {
	{ "Dune",      init_dune,     NULL,             NULL },
	{ "CPU",       cpu_init,      NULL,             NULL },
	{ "cfg",       init_cfg,      NULL,             NULL },
	{ "dpdk",      dpdk_init,     NULL,             NULL },
	{ "timer",     ix_timer_init, timer_init_cpu,   NULL },
	{ "net",       net_init,      NULL,             NULL },
	{ "cp",        cp_init,       NULL,             NULL },
#if CONFIG_STATS
	{ "stats",     stats_init,    stats_init_cpu,   NULL },
#endif
	{ "firstcpu",  init_firstcpu, NULL,             NULL },
	{ "memp",      memp_init,     NULL,             NULL },
	{ "fg",        init_fgs,      init_fgs_cpu,     NULL },
	{ "hw",        init_hw,       NULL,             NULL },
	{ "tcpapi",    tcp_api_init,  tcp_api_init_cpu, NULL },
	{ "migration", NULL,          init_migration_cpu, NULL },
	{ "syscall",   NULL,          syscall_init_cpu, NULL },
#ifdef ENABLE_KSTATS
	{ "kstats",    NULL,          kstats_init_cpu,  NULL },
#endif
	{ "init-net",  NULL,          init_network_cpu, NULL },
	{ NULL,        NULL,          NULL,             NULL }
};

static int init_argc;
static char **init_argv;
static int args_parsed;

static struct rte_eth_rss_reta_entry64 *reta_conf[CFG_MAX_PORTS];

volatile int uaccess_fault;

#if !defined (NO_DUNE)
static void
pgflt_handler(uintptr_t addr, uint64_t fec, struct dune_tf *tf)
{
	int ret;
	ptent_t *pte;
	bool was_user = (tf->cs & 0x3);

	if (was_user) {
		printf("sandbox: got unexpected G3 page fault"
		       " at addr %lx, fec %lx\n", addr, fec);
		dune_dump_trap_frame(tf);
		dune_ret_from_user(-EFAULT);
	} else {
		ret = dune_vm_lookup(pgroot, (void *) addr,
				     CREATE_NORMAL, &pte);
		assert(!ret);
		*pte = PTE_P | PTE_W | PTE_ADDR(dune_va_to_pa((void *) addr));
	}
}
#endif

static DEFINE_SPINLOCK(assign_lock);

static int init_network_cpu(void)
{
	int ret, port;

	spin_lock(&assign_lock);
	ret = 0;

	RTE_ETH_FOREACH_DEV(port) {
		ret = rte_eth_rx_queue_setup(port, rx_queue_num[port], CFG.rx_descriptor, -1, NULL, dpdk_pool);
		if (ret) {
			panic("fail to initial device %d rx queue %d, %s (%d)\n",
			      port, rx_queue_num[port], rte_strerror(rte_errno), rte_errno);
		}
		percpu_get(eth_rxqs[port]) = rte_zmalloc("eth_rx_queue", sizeof(struct eth_rx_queue), RTE_CACHE_LINE_SIZE);
		percpu_get(eth_rxqs[port])->queue_idx = rx_queue_num[port];
		percpu_get(eth_rxqs[port])->dev = port;

		rx_queue_num[port]++;

		ret = rte_eth_tx_queue_setup(port, tx_queue_num[port], CFG.tx_descriptor, -1, NULL);
		if (ret) {
			panic("fail to initial device %d tx queue %d\n", port, tx_queue_num[port]);
		}

		dpdk_check_queues(port, rx_queue_num[port] - 1, tx_queue_num[port]);

		percpu_get(eth_txqs[port]) = rte_zmalloc("eth_tx_queue", sizeof(struct eth_tx_queue), RTE_CACHE_LINE_SIZE);
		percpu_get(eth_txqs[port])->buffer = rte_zmalloc("rte_eth_dev_tx_buffer", RTE_ETH_TX_BUFFER_SIZE(64), RTE_CACHE_LINE_SIZE);
		percpu_get(eth_txqs[port])->added = 0;
		percpu_get(eth_txqs[port])->sent = 0;
		percpu_get(eth_txqs[port])->queue_idx = tx_queue_num[port];
		percpu_get(eth_txqs[port])->dev = port;
		rte_eth_tx_buffer_init(percpu_get(eth_txqs[port])->buffer, 64);
#ifdef NETSTACKBENCH_FIXED
		/* DPDK's default callback frees the frames the NIC refuses. */
		rte_eth_tx_buffer_set_err_callback(percpu_get(eth_txqs[port])->buffer,
						   eth_tx_refused, percpu_get(eth_txqs[port]));
#endif

		tx_queue_num[port]++;
	}

	spin_unlock(&assign_lock);
	percpu_get(eth_num_queues) = eth_dev_count;

	return 0;
}

static int create_cpu(unsigned int cpu, int first)
{
	int ret = 0;

	if (!first)
		ret = cpu_init_one(cpu);

	if (ret) {
		log_err("init: unable to create CPU %d\n", cpu);
		return ret;
	}

	return 0;
}

static int init_cpu(unsigned int cpu)
{
	int ret = 0, i;

	log_info("init: cpu %d\n", cpu);
	for (i = 0; init_tbl[i].name; i++)
		if (init_tbl[i].fcpu) {
			ret = init_tbl[i].fcpu();
			log_info("init: module %-10s on %d: %s \n",
				 init_tbl[i].name, percpu_get(cpu_id), (ret ? "FAILURE" : "SUCESS"));
			if (ret)
				panic("could not initialize IX\n");
		}

	log_info("init: CPU %d ready\n", cpu);
	return 0;
}

static pthread_mutex_t spawn_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t spawn_cond = PTHREAD_COND_INITIALIZER;

struct spawn_req {
	void *arg;
	struct spawn_req *next;
};

static struct spawn_req *spawn_reqs;

#if !defined (NO_DUNE)
extern void *pthread_entry(void *arg);
#endif

static void wait_for_spawn(void)
{
	struct spawn_req *req;
	void *arg;

	pthread_mutex_lock(&spawn_mutex);
	while (!spawn_reqs)
		pthread_cond_wait(&spawn_cond, &spawn_mutex);
	req = spawn_reqs;
	spawn_reqs = spawn_reqs->next;
	pthread_mutex_unlock(&spawn_mutex);

	arg = req->arg;
	free(req);

	log_info("init: user spawned cpu %d\n", percpu_get(cpu_id));
#if !defined (NO_DUNE)
	pthread_entry(arg);
#else
	(void) arg;
#endif
}

int init_do_spawn(void *arg)
{
	struct spawn_req *req;

	pthread_mutex_lock(&spawn_mutex);
	req = malloc(sizeof(struct spawn_req));
	if (!req) {
		pthread_mutex_unlock(&spawn_mutex);
		return -ENOMEM;
	}

	req->next = spawn_reqs;
	req->arg = arg;
	spawn_reqs = req;
	pthread_cond_broadcast(&spawn_cond);
	pthread_mutex_unlock(&spawn_mutex);

	return 0;
}

static void init_fg(int fg_id, int cpu_id, int port)
{
	(void) port;
	fgs[fg_id]->cur_cpu = cpu_id;
	tcp_init(fgs[fg_id]);
	tcp_api_init_fg(fgs[fg_id]);
	timer_init_fg();
}

static int init_fgs_cpu(void)
{
	int fg_id, port_id = 0;

	log_info("init: init flow group for cpu %d (id: %d)\n", percpu_get(cpu_id), percpu_get(cpu_nr));

	RTE_ETH_FOREACH_DEV(port_id) {
		for (int i = 0; i < nr_flow_groups[port_id]; i++) {
			if (reta_conf[port_id][i / RTE_ETH_RETA_GROUP_SIZE].reta[i % RTE_ETH_RETA_GROUP_SIZE] == percpu_get(cpu_nr)) {
				init_fg(port_id * ETH_MAX_NUM_FG + i, percpu_get(cpu_id), port_id);
			}
		}
	}

	fg_id = outbound_fg_idx();
	fgs[fg_id] = calloc(1, sizeof(struct eth_fg));
	init_fg(fg_id, percpu_get(cpu_id), port_id);

	return 0;
}

static pthread_barrier_t start_barrier;
static volatile int started_cpus;

void *start_cpu(void *arg)
{
	int ret;
	unsigned int cpu_nr_ = (unsigned int)(unsigned long) arg;
	unsigned int cpu = CFG.cpu[cpu_nr_];

	ret = create_cpu(cpu, 0);
	if (ret) {
		log_err("init: failed to create CPU %d\n", cpu);
		exit(ret);
	}

	percpu_get(cpu_nr) = cpu_nr_;
	percpu_get(cp_cmd) = &cp_shmem->command[started_cpus];
	percpu_get(cp_cmd)->cpu_state = CP_CPU_STATE_RUNNING;

	ret = init_cpu(cpu);
	if (ret) {
		log_err("init: failed to initialize CPU %d\n", cpu);
		exit(ret);
	}

	started_cpus++;

	pthread_barrier_wait(&start_barrier);
	wait_for_spawn();

	return NULL;
}

static int init_fgs(void)
{
	int port_id, j;
	struct rte_eth_dev_info dev_info;
	int fg_id;

	RTE_ETH_FOREACH_DEV(port_id) {
		rte_eth_dev_info_get(port_id, &dev_info);

		nr_flow_groups[port_id] = dev_info.reta_size > ETH_MAX_NUM_FG ? ETH_MAX_NUM_FG : dev_info.reta_size;
		if (dev_info.reta_size == 1)
			nr_flow_groups[port_id] = ETH_MAX_NUM_FG;

		log_info("fg: device %d supports at most %d flow groups, use %d\n",
			 port_id, dev_info.reta_size, nr_flow_groups[port_id]);

		dev_fgs[port_id] = malloc(sizeof(struct eth_fg) * nr_flow_groups[port_id]);

		fg_id = port_id * ETH_MAX_NUM_FG;
		for (j = 0; j < nr_flow_groups[port_id]; j++) {
			eth_fg_init(&dev_fgs[port_id][j], fg_id);
			eth_fg_init_cpu(&dev_fgs[port_id][j]);
			fgs[fg_id] = &dev_fgs[port_id][j];
			fgs[fg_id]->dev_idx = port_id;
			fgs[fg_id]->fg_id = fg_id;
			fg_id++;
		}

		reta_conf[port_id] = calloc((dev_info.reta_size + RTE_ETH_RETA_GROUP_SIZE - 1) / RTE_ETH_RETA_GROUP_SIZE,
					    sizeof(struct rte_eth_rss_reta_entry64));

		for (j = 0; j < nr_flow_groups[port_id]; j++) {
			reta_conf[port_id][j / RTE_ETH_RETA_GROUP_SIZE].mask = 0xFFFFFFFFFFFFFFFFULL;
			reta_conf[port_id][j / RTE_ETH_RETA_GROUP_SIZE].reta[j % RTE_ETH_RETA_GROUP_SIZE] = j % CFG.num_cpus;
		}
	}

	cp_shmem->nr_flow_groups = nr_flow_groups[0];
	return 0;
}

static int init_hw(void)
{
	int i, ret = 0;
	int port_id = 0;
	pthread_t tid;

	RTE_ETH_FOREACH_DEV(port_id) {
		if (port_id == 0 && dpdk_rss_key_len == 0) {
			struct rte_eth_dev_info dev_info;
			struct rte_eth_rss_conf rss_conf;

			ret = rte_eth_dev_info_get(port_id, &dev_info);
			if (ret == 0 && dev_info.hash_key_size > 0 && dev_info.hash_key_size <= RSS_KEY_MAX_LEN) {
				memset(&rss_conf, 0, sizeof(rss_conf));
				rss_conf.rss_key = dpdk_rss_key;
				rss_conf.rss_key_len = dev_info.hash_key_size;

				ret = rte_eth_dev_rss_hash_conf_get(port_id, &rss_conf);
				if (ret == 0) {
					dpdk_rss_key_len = dev_info.hash_key_size;
					log_info("Queried RSS key from hardware (port %d): %u bytes\n", port_id, dpdk_rss_key_len);
				} else {
					log_warn("Failed to query RSS key from port %d: %s\n", port_id, rte_strerror(-ret));
				}
			}
		}
	}

	ret = create_cpu(CFG.cpu[0], 1);
	if (ret) {
		log_err("init: failed to create CPU 0\n");
		return ret;
	}

	ret = init_cpu(CFG.cpu[0]);
	if (ret) {
		log_err("init: failed to initialize CPU 0\n");
		return ret;
	}

	percpu_get(cpu_nr) = 0;
	percpu_get(cp_cmd) = &cp_shmem->command[0];
	percpu_get(cp_cmd)->cpu_state = CP_CPU_STATE_RUNNING;

	for (i = 1; i < CFG.num_cpus; i++) {
		ret = pthread_create(&tid, NULL, start_cpu, (void *)(unsigned long) i);
		if (ret) {
			log_err("init: unable to create pthread\n");
			return -EAGAIN;
		}
		while (started_cpus != i)
			usleep(100);
	}

	if (CFG.num_cpus > 1)
		pthread_barrier_wait(&start_barrier);

	RTE_ETH_FOREACH_DEV(port_id) {
		log_info("start NIC (port: %d)\n", port_id);
		ret = rte_eth_dev_start(port_id);
		if (ret)
			panic("init: failed to start eth%d\n", port_id);
		ret = rte_eth_dev_rss_reta_update(port_id, reta_conf[port_id], nr_flow_groups[port_id]);
		if (ret)
			panic("init: failed to update reta table for eth%d\n", port_id);
	}

	log_info("init: barrier after all CPU initialization\n");
	return 0;
}

static int init_dune(void)
{
#if !defined (NO_DUNE)
	int ret = dune_init(false);
	if (ret)
		panic("fail to initialize dune\n");
	dune_register_pgflt_handler(pgflt_handler);
	return ret;
#else
	return 0;
#endif
}

static int init_cfg(void)
{
	return cfg_init(init_argc, init_argv, &args_parsed);
}

static int init_firstcpu(void)
{
	int ret;
	unsigned long msr_val;
	unsigned int value;
	int i;

	cpus_active = CFG.num_cpus;
	cp_shmem->nr_cpus = CFG.num_cpus;
	if (CFG.num_cpus > 1)
		pthread_barrier_init(&start_barrier, NULL, CFG.num_cpus);

	for (i = 0; i < CFG.num_cpus; i++)
		cp_shmem->cpu[i] = CFG.cpu[i];

	ret = cpu_init_one(CFG.cpu[0]);
	if (ret) {
		log_err("init: failed to initialize CPU 0: %s\n", strerror(ret));
		return ret;
	}

#if !defined (NO_DUNE)
	msr_val = rdmsr(MSR_RAPL_POWER_UNIT);
#else
	msr_val = 0xa0e03;
#endif
	value = (msr_val & ENERGY_UNIT_MASK) >> ENERGY_UNIT_OFFSET;
	energy_unit = 1.0 / (1 << value);

	return ret;
}

int init_main(int argc, char *argv[])
{
	int ret, i;

	init_argc = argc;
	init_argv = argv;

	log_info("init: starting IX\n");
	log_info("init: cpu phase\n");
	for (i = 0; init_tbl[i].name; i++)
		if (init_tbl[i].f) {
			ret = init_tbl[i].f();
			log_info("init: module %-10s %s\n", init_tbl[i].name, (ret ? "FAILURE" : "SUCESS"));
			if (ret)
				panic("could not initialize IX\n");
		}

	return 0;
}

#if !defined (NO_DUNE)
int main(int argc, char *argv[])
{
	init_main(argc, argv);

	int ret = sandbox_init(argc - args_parsed, &argv[args_parsed]);
	if (ret) {
		log_err("init: failed to start sandbox\n");
		return ret;
	}

	log_info("done\n");
	return 0;
}
#endif
