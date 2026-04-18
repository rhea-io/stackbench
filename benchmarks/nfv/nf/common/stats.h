#ifndef _STATS_H_
#define _STATS_H_

#include <rte_common.h>
#include <rte_config.h>
#include <rte_eal.h>
#include <rte_mbuf.h>
#include <rte_memory.h>

#include "common.h"
#include "prom.h"
#include "promhttp.h"

#define MEMORY_ACCESS_MAX_SAMPLE 1
#define MEMORY_ACCESS_SAMPLE_RATE 500

struct lcore_stats_sample {
    uint32_t lcore_id;

    uint32_t rx_used_descriptor[MAX_RX_QUEUE_PER_LCORE];
    uint32_t tx_used_descriptor[MAX_TX_QUEUE_PER_LCORE];

    uint64_t rx_batch;
    uint64_t rx_pkts;
    uint64_t tx_pkts;

    uint64_t work_start_time;
    uint64_t total_work_time;

    uint64_t iteration_start_time;
    uint64_t iteration_end_time;
} __rte_cache_aligned;

extern struct MHD_Daemon* promhttp_daemon;

extern uint32_t used_mbuf[RTE_MAX_ETHPORTS][NB_SOCKETS];

extern prom_gauge_t* work_ratio_gauge;
extern prom_gauge_t* used_rx_descriptor_gauge;
extern prom_gauge_t* used_tx_descriptor_gauge;
extern prom_gauge_t* used_mbuf_gauge;
extern prom_gauge_t* received_pkts_gauge;
extern prom_gauge_t* sent_pkts_gauge;
extern prom_gauge_t* batch_size_gague;
extern prom_gauge_t* avg_work_time_gague;
extern prom_gauge_t* cpu_access_hit_ratio_gauge;
extern prom_histogram_t* memory_access_latency;

static __rte_always_inline uint32_t
get_all_rx_descriptors(struct lcore_conf* qconf, struct lcore_stats_sample* stats) {
    uint32_t i, port_id, queue_id;
    int used_descriptor;
    for (i = 0; i < qconf->n_rx_queue; ++i) {
        port_id = qconf->rx_queue_list[i].port_id;
        queue_id = qconf->rx_queue_list[i].queue_id;
        used_descriptor = rte_eth_rx_queue_count(port_id, queue_id);
        if (used_descriptor < 0) {
            RTE_LOG(ERR, COMMON, "unable to get rx descriptor due to %s\n",
                    rte_strerror(-used_descriptor));
            stats->rx_used_descriptor[i] = 0;
        } else {
            stats->rx_used_descriptor[i] =
                used_descriptor;
        }
    }
    return 0;
}

static __rte_always_inline uint32_t
get_all_tx_descriptors(struct lcore_conf* qconf, struct lcore_stats_sample* stats) {
    uint32_t i, port_id, queue_id;
    int used_descriptor;
    for (i = 0; i < qconf->n_tx_port; ++i) {
        port_id = qconf->tx_port_id[i];
        queue_id = qconf->tx_queue_id[port_id];
        used_descriptor = rte_eth_tx_queue_count(port_id, queue_id);
        if (used_descriptor < 0) {
            RTE_LOG(ERR, COMMON, "unable to get tx descriptor due to %s\n",
                    rte_strerror(-used_descriptor));
            stats->tx_used_descriptor[i] = 0;
        } else {
            stats->tx_used_descriptor[i] = used_descriptor;
        }
    }
    return 0;
}

static __rte_always_inline uint32_t get_all_used_mbuf() {
    uint32_t port_id, lcore_id, socket_id;
    memset(used_mbuf, 0, sizeof(uint32_t) * RTE_MAX_ETHPORTS * NB_SOCKETS);

    RTE_ETH_FOREACH_DEV(port_id) {
        for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
            if (numa_on)
                socket_id = rte_lcore_to_socket_id(lcore_id);
            else
                socket_id = 0;

            if (socket_id >= NB_SOCKETS) {
                rte_exit(EXIT_FAILURE,
                         "Socket %d of lcore %u is out of range %d\n",
                         socket_id, lcore_id, NB_SOCKETS);
            }
            if ((pktmbuf_pool[port_id][socket_id] != NULL) &&
                (used_mbuf[port_id][socket_id] == 0)) {
                used_mbuf[port_id][socket_id] =
                    rte_mempool_in_use_count(pktmbuf_pool[port_id][socket_id]);
            }
        }
    }

    return 0;
}

static __rte_always_inline int init_stats(struct lcore_stats_sample* stats, uint32_t lcore_id) {
    memset(stats, 0, sizeof(struct lcore_stats_sample));
    stats->lcore_id = lcore_id;
    stats->iteration_start_time = rte_rdtsc();
    return 0;
}

static __rte_always_inline int reset_stats(struct lcore_stats_sample* stats) {
    memset(stats, 0, sizeof(struct lcore_stats_sample));
    return 0;
}

static __rte_always_inline int start_work(struct lcore_stats_sample* stats) {
    rte_rmb();
    stats->work_start_time = rte_rdtsc();
    return 0;
}

static __rte_always_inline int end_work(struct lcore_stats_sample* stats) {
    rte_rmb();
    if (stats->work_start_time != 0)
        stats->total_work_time += rte_rdtsc() - stats->work_start_time;
    stats->work_start_time = 0;
    return 0;
}

static __rte_always_inline int end_stats(struct lcore_conf* qconf,
                                         struct lcore_stats_sample* stats) {
    get_all_rx_descriptors(qconf, stats);
    get_all_tx_descriptors(qconf, stats);
    stats->iteration_end_time = rte_rdtsc();
    return 0;
}

static __rte_always_inline int print_hw_counters() {
    #define XSTATS_NUM 14
    uint64_t xstat_ids[XSTATS_NUM] = {0, 1, 4, 5, 6, 7, 41, 42, 43, 47, 48, 49, 50, 51};

    struct rte_eth_xstat_name* names = (struct rte_eth_xstat_name*)malloc(XSTATS_NUM * sizeof(struct rte_eth_xstat_name));
    uint64_t values[XSTATS_NUM];

    rte_eth_xstats_get_names_by_id(0, names, XSTATS_NUM, xstat_ids);
    rte_eth_xstats_get_by_id(0, xstat_ids, values, XSTATS_NUM);

    for (int i = 0; i < XSTATS_NUM; i++) {
        printf(" %s: %" PRId64 " ", names[i].name, values[i]);
    }
    printf("\n");

    free(names);

    return 0;
}

static __attribute__((optimize(0))) __rte_always_inline uint64_t
measure_memory_access_latency(void* address) {
    uint64_t start_tsc, end_tsc;
    int value = 0;

    unsigned cycles_low_start, cycles_high_start, cycles_low_end,
        cycles_high_end, base_cycles;

    asm volatile(
        "CPUID\n\t"
        "RDTSC\n\t"
        "mov %%edx, %0\n\t"
        "mov %%eax, %1\n\t"
        : "=r"(cycles_high_start), "=r"(cycles_low_start)::"%rax", "%rbx",
          "%rcx", "%rdx");
    asm volatile(
        "RDTSCP\n\t"
        "mov %%edx, %0\n\t"
        "mov %%eax, %1\n\t"
        "CPUID\n\t"
        : "=r"(cycles_high_end), "=r"(cycles_low_end)::"%rax", "%rbx", "%rcx",
          "%rdx");

    start_tsc = (((uint64_t)cycles_high_start << 32) | cycles_low_start);
    end_tsc = (((uint64_t)cycles_high_end << 32) | cycles_low_end);
    base_cycles = end_tsc - start_tsc;

    asm volatile(
        "CPUID\n\t"
        "RDTSC\n\t"
        "mov %%edx, %0\n\t"
        "mov %%eax, %1\n\t"
        : "=r"(cycles_high_start), "=r"(cycles_low_start)::"%rax", "%rbx",
          "%rcx", "%rdx");

    asm volatile("mov (%1), %0" : "+r"(value) : "r"(address) :);

    asm volatile(
        "RDTSCP\n\t"
        "mov %%edx, %0\n\t"
        "mov %%eax, %1\n\t"
        "CPUID\n\t"
        : "=r"(cycles_high_end), "=r"(cycles_low_end)::"%rax", "%rbx", "%rcx",
          "%rdx");

    start_tsc = (((uint64_t)cycles_high_start << 32) | cycles_low_start);
    end_tsc = (((uint64_t)cycles_high_end << 32) | cycles_low_end);
    RTE_SET_USED(value);
    return end_tsc - start_tsc - base_cycles;
}

static __rte_always_inline uint64_t
measure_buffer_access_latency(struct rte_mbuf* m) {
    uint32_t index, max_index;
    void* address;
    uint64_t elapsed_cycles;
    max_index = (m->pkt_len + RTE_CACHE_LINE_SIZE - 1) / RTE_CACHE_LINE_SIZE;
    index = rte_rdtsc() % max_index;
    address = rte_pktmbuf_mtod_offset(m, void*, index* RTE_CACHE_LINE_SIZE);
    elapsed_cycles = measure_memory_access_latency(address);
    return elapsed_cycles;
}

void init_metrics(void);
void fini_metrics(void);
void start_server(void);
/** Append default registry exposition to prom_metrics_file (no-op if unset). */
void prom_write_metrics_file(void);

#endif
