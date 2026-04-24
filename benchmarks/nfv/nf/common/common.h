#ifndef _COMMON_H
#define _COMMON_H

#include <getopt.h>
#include <math.h>
#include <rte_common.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_random.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#define RTE_LOGTYPE_COMMON RTE_LOGTYPE_USER1

/*
 * Configurable number of RX/TX ring descriptors
 */
#define RTE_TEST_RX_DESC_DEFAULT 1024
#define RTE_TEST_TX_DESC_DEFAULT 1024

#define MAX_PKT_BURST 32
/*
 * Try to avoid TX buffering if we have at least MAX_TX_BURST packets to send.
 */
#define MAX_TX_BURST (MAX_PKT_BURST / 2)
#define FWDSTEP 4

#define PREFETCH_OFFSET 3

#define NB_SOCKETS 8

#define MAX_TX_QUEUE_PER_PORT 128
#define MAX_RX_QUEUE_PER_PORT 128

#define MAX_RX_QUEUE_PER_LCORE 1
#define MAX_TX_QUEUE_PER_LCORE 1

#define MAX_LCORE_PARAMS 1024

#define MAX_JUMBO_PKT_LEN 9600
#define MEMPOOL_CACHE_SIZE RTE_MEMPOOL_CACHE_MAX_SIZE

typedef enum MODE { FORWARD_LOOP, SEND_LOOP } MODE;

extern struct rte_mempool* pktmbuf_pool[RTE_MAX_ETHPORTS][NB_SOCKETS];

extern volatile bool force_quit;

extern uint32_t num_worker;

/* Static global variables used within this file. */
extern uint16_t nb_rxd;
extern uint16_t nb_txd;

/* mask of enabled ports */
extern uint32_t enabled_port_mask;

/**< NUMA is enabled by default. */
extern int numa_on;

/**< Ports set in promiscuous mode off by default. */
extern int promiscuous_on;

extern struct rte_eth_conf port_conf;

extern int per_port_pool;

extern uint32_t frame_size;
extern uint32_t packet_warm_limit;
extern int report_core;

/** If non-NULL, append Prometheus text snapshots to this path (full run history); HTTP is disabled. */
extern char* prom_metrics_file;

extern MODE mode;

extern double ratio;
extern uint16_t packet_size;

struct lcore_params {
    uint16_t port_id;
    uint8_t queue_id;
    uint8_t lcore_id;
} __rte_cache_aligned;

struct lcore_rx_queue {
    uint16_t port_id;
    uint8_t queue_id;
} __rte_cache_aligned;

extern struct lcore_params* lcore_params;
extern uint16_t nb_lcore_params;

struct mbuf_table {
    uint16_t len;
    struct rte_mbuf* m_table[MAX_PKT_BURST];
};

struct lcore_conf {
    uint32_t lcore_id;
    uint16_t socket_id;

    uint16_t n_rx_queue;
    struct lcore_rx_queue rx_queue_list[MAX_RX_QUEUE_PER_LCORE];
    uint16_t n_tx_port;
    uint16_t tx_port_id[RTE_MAX_ETHPORTS];
    uint16_t tx_queue_id[RTE_MAX_ETHPORTS];
#ifdef SEND_BATCH
    struct mbuf_table tx_mbufs[RTE_MAX_ETHPORTS];
#endif
} __rte_cache_aligned;

/* L3 cache allocation class of service data structure */
struct cat_config {
    rte_cpuset_t cpumask; /* CPUs bitmask */
    int cdp;              /* data & code masks used if true */
    union {
        uint64_t mask; /* capacity bitmask (CBM) */
        struct {
            uint64_t data_mask; /* data capacity bitmask (CBM) */
            uint64_t code_mask; /* code capacity bitmask (CBM) */
        };
    };
} __rte_cache_aligned;

extern struct lcore_conf lcore_conf[RTE_MAX_LCORE];

extern struct rte_mempool* stats_pool[NB_SOCKETS];
extern struct rte_ring* stats_ring[NB_SOCKETS];

/* ethernet addresses of ports */
extern struct rte_ether_addr dest_eth_addr[RTE_MAX_ETHPORTS];
extern struct rte_ether_addr ports_eth_addr[RTE_MAX_ETHPORTS];

extern struct cat_config l3cat_config[RTE_MAX_LCORE];
extern unsigned l3cat_config_count;

int init_lcore_rx_queues(void);
int init_lcore_tx_queues(void);
int parse_dpdk_common_args(int argc, char** argv);

static __rte_always_inline int mark_ether_addr(struct rte_mbuf* m,
                                               uint16_t port) {
    struct rte_ether_hdr* eth;

    eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr*);
    rte_ether_addr_copy(&ports_eth_addr[port], &eth->src_addr);
    rte_ether_addr_copy(&dest_eth_addr[port], &eth->dst_addr);

    return 0;
}

#ifdef SEND_BATCH
/* Send burst of packets on an output interface */
static __rte_always_inline int drain_tx_buffer(struct lcore_conf* qconf,
                                               uint16_t n, uint16_t port) {
    struct rte_mbuf** m_table;
    int ret;
    uint16_t queueid;

    queueid = qconf->tx_queue_id[port];
    m_table = (struct rte_mbuf**)qconf->tx_mbufs[port].m_table;

    ret = rte_eth_tx_burst(port, queueid, m_table, n);
    if (unlikely(ret < n)) {
        do {
            rte_pktmbuf_free(m_table[ret]);
        } while (++ret < n);
    }

    return 0;
}

static __rte_always_inline int drain_all_tx_buffers(struct lcore_conf* qconf) {
    int i;
    uint32_t portid;

    for (i = 0; i < qconf->n_tx_port; ++i) {
        portid = qconf->tx_port_id[i];
        if (qconf->tx_mbufs[portid].len == 0) continue;
        drain_tx_buffer(qconf, qconf->tx_mbufs[portid].len, portid);
        qconf->tx_mbufs[portid].len = 0;
    }
    return 0;
}

/* Enqueue a single packet, and send burst if queue is filled */
static __rte_always_inline int send_packet(struct lcore_conf* qconf,
                                           struct rte_mbuf* m, uint16_t port) {
    uint16_t len;

    len = qconf->tx_mbufs[port].len;
    qconf->tx_mbufs[port].m_table[len] = m;
    len++;

    /* enough pkts to be sent */
    if (unlikely(len == MAX_PKT_BURST)) {
        drain_tx_buffer(qconf, MAX_PKT_BURST, port);
        len = 0;
    }

    qconf->tx_mbufs[port].len = len;
    return 1;
}

static __rte_always_inline int send_packet_bulk(struct lcore_conf* qconf,
                                                uint16_t port,
                                                struct rte_mbuf* m[],
                                                uint32_t num) {
    uint32_t len, j, n;

    len = qconf->tx_mbufs[port].len;

    /*
     * If TX buffer for that queue is empty, and we have enough packets,
     * then send them straightway.
     */
    if (num >= MAX_TX_BURST && len == 0) {
        n = rte_eth_tx_burst(port, qconf->tx_queue_id[port], m, num);
        if (unlikely(n < num)) {
            do {
                rte_pktmbuf_free(m[n]);
            } while (++n < num);
        }
        return num;
    }

    /*
     * Put packets into TX buffer for that queue.
     */

    n = len + num;
    n = (n > MAX_PKT_BURST) ? MAX_PKT_BURST - len : num;

    j = 0;
    switch (n % FWDSTEP) {
        while (j < n) {
            case 0:
                qconf->tx_mbufs[port].m_table[len + j] = m[j];
                j++;
            /* fallthrough */
            case 3:
                qconf->tx_mbufs[port].m_table[len + j] = m[j];
                j++;
            /* fallthrough */
            case 2:
                qconf->tx_mbufs[port].m_table[len + j] = m[j];
                j++;
            /* fallthrough */
            case 1:
                qconf->tx_mbufs[port].m_table[len + j] = m[j];
                j++;
        }
    }

    len += n;

    /* enough pkts to be sent */
    if (unlikely(len == MAX_PKT_BURST)) {
        drain_tx_buffer(qconf, MAX_PKT_BURST, port);

        /* copy rest of the packets into the TX buffer. */
        len = num - n;
        j = 0;
        switch (len % FWDSTEP) {
            while (j < len) {
                case 0:
                    qconf->tx_mbufs[port].m_table[j] = m[n + j];
                    j++;
                /* fallthrough */
                case 3:
                    qconf->tx_mbufs[port].m_table[j] = m[n + j];
                    j++;
                /* fallthrough */
                case 2:
                    qconf->tx_mbufs[port].m_table[j] = m[n + j];
                    j++;
                /* fallthrough */
                case 1:
                    qconf->tx_mbufs[port].m_table[j] = m[n + j];
                    j++;
            }
        }
    }

    qconf->tx_mbufs[port].len = len;
    return num;
}
#else
static __rte_always_inline int drain_tx_buffer(
    __rte_unused struct lcore_conf* qconf, __rte_unused uint16_t n,
    __rte_unused uint16_t port) {
    return 0;
}

static __rte_always_inline int drain_all_tx_buffers(
    __rte_unused struct lcore_conf* qconf) {
    return 0;
}

/* Enqueue a single packet, and send burst if queue is filled */
static __rte_always_inline int send_packet(struct lcore_conf* qconf,
                                           struct rte_mbuf* m, uint16_t port) {
    uint16_t sent;
    sent = rte_eth_tx_burst(port, qconf->tx_queue_id[port], &m, 1);
    if (sent != 1) {
        rte_pktmbuf_free(m);
    }
    return sent;
}

static __rte_always_inline int send_packet_bulk(struct lcore_conf* qconf,
                                                uint16_t port,
                                                struct rte_mbuf* m[],
                                                uint32_t num) {
    uint32_t sent, j;
    sent = rte_eth_tx_burst(port, qconf->tx_queue_id[port], m, num);
    if (sent != num) {
        for (j = sent; j < num; j++) {
            rte_pktmbuf_free(m[j]);
        }
    }
    return sent;
}
#endif

static __rte_always_inline void call_wbinvd() {
    char c;
    FILE* file;

    file = fopen("/proc/wbinvd", "rb");
    if (file != NULL) {
        while ((c = getc(file)) != EOF)
            ;
        fclose(file);
    } else {
        RTE_LOG(WARNING, COMMON, "wbinvd is not installetd.\n");
    }
}

static __rte_always_inline void clflush(volatile void* p) {
    asm volatile("clflush (%0)" ::"r"(p));
}

static __rte_always_inline unsigned parse_ul_numeric(const char* str) {
    char* end = NULL;
    unsigned long len;

    /* parse decimal string */
    len = strtoul(str, &end, 10);
    if ((str[0] == '\0') || (end == NULL) || (*end != '\0')) return -1;

    return len;
}

static __rte_always_inline double parse_d_numeric(const char* str) {
    char* end = NULL;
    double value;
    value = strtod(str, &end);

    if ((str[0] == '\0') || (end == NULL) || (*end != '\0')) {
        return HUGE_VAL;
    }

    return value;
}

int is_contiguous(uint64_t bitmask);
int cat_init();
void cat_exit();

int dpdk_common_init(int argc, char** argv);
int nf_run(int argc, char** argv);

struct nf_op_t {
    int (*parser)(int argc, char** argv);
    int (*func)(struct rte_mbuf**, uint32_t, uint16_t,
                struct lcore_conf* qconf);
    int (*send_func)(struct rte_mbuf**, uint32_t, uint16_t,
                     struct lcore_conf* qconf);
    int (*drain)(struct lcore_conf* qconf);
    int (*init)();
};

extern struct nf_op_t nf_op;
#endif
