#include <signal.h>

#include "common.h"
#include "stats.h"

/* Static global variables used within this file. */
uint16_t nb_rxd = RTE_TEST_RX_DESC_DEFAULT;
uint16_t nb_txd = RTE_TEST_TX_DESC_DEFAULT;

volatile bool force_quit = false;

struct rte_mempool* pktmbuf_pool[RTE_MAX_ETHPORTS][NB_SOCKETS];

struct rte_mempool* stats_pool[NB_SOCKETS];
struct rte_ring* stats_ring[NB_SOCKETS];

/** Per-port eth conf after rte_eth_dev_configure (DPDK 24+ hides rte_eth_devices). */
static struct rte_eth_conf port_runtime_conf[RTE_MAX_ETHPORTS];

static int check_lcore_params(void) {
    uint8_t queue, lcore;
    uint16_t i;
    int socketid;

    for (i = 0; i < nb_lcore_params; ++i) {
        queue = lcore_params[i].queue_id;
        if (queue >= MAX_RX_QUEUE_PER_PORT) {
            RTE_LOG(ERR, COMMON, "invalid queue number: %hhu\n", queue);
            return -1;
        }
        lcore = lcore_params[i].lcore_id;
        if (!rte_lcore_is_enabled(lcore)) {
            RTE_LOG(ERR, COMMON,
                    "error: lcore %hhu is not enabled in lcore mask\n", lcore);
            return -1;
        }
        socketid = (int)rte_lcore_to_socket_id(lcore);
        if (socketid != 0 && numa_on == 0) {
            RTE_LOG(WARNING, COMMON,
                    "warning: lcore %hhu is on socket %d with numa off \n",
                    lcore, socketid);
        }
    }
    return 0;
}

static int check_port_config(void) {
    uint16_t portid;
    uint16_t i;

    for (i = 0; i < nb_lcore_params; ++i) {
        portid = lcore_params[i].port_id;
        if ((enabled_port_mask & (1 << portid)) == 0) {
            RTE_LOG(ERR, COMMON, "port %u is not enabled in port mask\n",
                    portid);
            return -1;
        }
        if (!rte_eth_dev_is_valid_port(portid)) {
            RTE_LOG(ERR, COMMON, "port %u is not present on the board\n",
                    portid);
            return -1;
        }
    }
    return 0;
}

/* Check the link status of all ports in up to 9s, and print them finally */
static void check_all_ports_link_status(uint32_t port_mask) {
#define CHECK_INTERVAL 100 /* 100ms */
#define MAX_CHECK_TIME 90  /* 9s (90 * 100ms) in total */
    uint16_t portid;
    uint8_t count, all_ports_up, print_flag = 0;
    struct rte_eth_link link;

    RTE_LOG(INFO, COMMON, "Checking link status ... ");
    fflush(stdout);
    for (count = 0; count <= MAX_CHECK_TIME; count++) {
        if (force_quit) return;
        all_ports_up = 1;
        RTE_ETH_FOREACH_DEV(portid) {
            if (force_quit) return;
            if ((port_mask & (1 << portid)) == 0) continue;
            memset(&link, 0, sizeof(link));
            rte_eth_link_get_nowait(portid, &link);
            /* print link status if flag set */
            if (print_flag == 1) {
                if (link.link_status)
                    RTE_LOG(INFO, COMMON, "Port%d Link Up. Speed %u Mbps -%s\n",
                            portid, link.link_speed,
                            (link.link_duplex == RTE_ETH_LINK_FULL_DUPLEX)
                                ? ("full-duplex")
                                : ("half-duplex"));
                else
                    RTE_LOG(INFO, COMMON, "Port %d Link Down\n", portid);
                continue;
            }
            /* clear all_ports_up flag if any link down */
            if (link.link_status == RTE_ETH_LINK_DOWN) {
                all_ports_up = 0;
                break;
            }
        }
        /* after finally printing all link status, get out */
        if (print_flag == 1) break;

        if (all_ports_up == 0) {
            printf(".");
            fflush(stdout);
            rte_delay_ms(CHECK_INTERVAL);
        }

        /* set the print_flag if all ports up or timeout */
        if (all_ports_up == 1 || count == (MAX_CHECK_TIME - 1)) {
            print_flag = 1;
            printf("...done\n");
        }
    }
}

static uint8_t get_port_n_rx_queues(const uint16_t port) {
    int queue = -1;
    uint16_t i;

    for (i = 0; i < nb_lcore_params; ++i) {
        if (lcore_params[i].port_id == port) {
            if (lcore_params[i].queue_id == queue + 1)
                queue = lcore_params[i].queue_id;
            else
                rte_exit(EXIT_FAILURE,
                         "queue ids of the port %d must be"
                         " in sequence and must start with 0\n",
                         lcore_params[i].port_id);
        }
    }
    return (uint8_t)(++queue);
}

static void print_ethaddr(const char* name,
                          const struct rte_ether_addr* eth_addr) {
    char buf[RTE_ETHER_ADDR_FMT_SIZE];
    rte_ether_format_addr(buf, RTE_ETHER_ADDR_FMT_SIZE, eth_addr);
    RTE_LOG(INFO, COMMON, "%s%s\n", name, buf);
}

static void get_port_ether_address(const uint16_t port_id) {
    rte_eth_macaddr_get(port_id, &ports_eth_addr[port_id]);
    print_ethaddr("Address:", &ports_eth_addr[port_id]);
    print_ethaddr("Destination:",
                  (const struct rte_ether_addr*)&dest_eth_addr[port_id]);
}

static int init_mem(uint16_t portid, unsigned int nb_mbuf) {
    int socketid;
    int ret;
    unsigned lcore_id;
    char s[64];
    int64_t i, j;
    struct rte_mbuf* temp_buffer;

    for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
        if (rte_lcore_is_enabled(lcore_id) == 0) continue;

        if (numa_on)
            socketid = rte_lcore_to_socket_id(lcore_id);
        else
            socketid = 0;

        if (socketid >= NB_SOCKETS) {
            rte_exit(EXIT_FAILURE, "Socket %d of lcore %u is out of range %d\n",
                     socketid, lcore_id, NB_SOCKETS);
        }

        if (pktmbuf_pool[portid][socketid] == NULL) {
            snprintf(s, sizeof(s), "mbuf_pool_%d:%d", portid, socketid);
            pktmbuf_pool[portid][socketid] = rte_pktmbuf_pool_create_by_ops(
                s, nb_mbuf, MEMPOOL_CACHE_SIZE, 0, RTE_MBUF_DEFAULT_BUF_SIZE,
                socketid, "stack");

            if (pktmbuf_pool[portid][socketid] == NULL) {
                RTE_LOG(ERR, COMMON, "cannot initialize memory pool due to %s",
                        rte_strerror(rte_errno));
                rte_exit(EXIT_FAILURE, "Cannot init mbuf pool on socket %d\n",
                         socketid);
            }

            RTE_LOG(WARNING, COMMON, "Shuffle rte_mbuf!\n");

            struct rte_mbuf** shuffle_buffer = rte_malloc(
                "struct rte_mbuf*", sizeof(struct rte_mbuf*) * nb_mbuf, 0);
            if (shuffle_buffer == NULL)
                rte_exit(EXIT_FAILURE, "Cannot allocate shuffle buffer\n");

            ret = rte_pktmbuf_alloc_bulk(pktmbuf_pool[portid][socketid],
                                         shuffle_buffer, nb_mbuf);
            if (ret < 0) {
                rte_free(shuffle_buffer);
                rte_exit(EXIT_FAILURE,
                         "Cannot populate shuffle buffer: err=%d\n", ret);
            }
            rte_srand((uint64_t)time(NULL));
            for (i = (int64_t)nb_mbuf - 1; i >= 0; --i) {
                j = rte_rand() % (i + 1);
                temp_buffer = shuffle_buffer[i];
                shuffle_buffer[i] = shuffle_buffer[j];
                shuffle_buffer[j] = temp_buffer;
            }

            rte_pktmbuf_free_bulk(shuffle_buffer, nb_mbuf);
            rte_free(shuffle_buffer);

            RTE_LOG(INFO, COMMON, "Allocate mbuf pool on socket %d\n",
                    socketid);
        }

        if (stats_pool[socketid] == NULL) {
            snprintf(s, sizeof(s), "stats_pool_%d", socketid);
            stats_pool[socketid] = rte_mempool_create_empty(
                s, 1023, sizeof(struct lcore_stats_sample), 8, 0, socketid, 0);
            int ret =
                rte_mempool_set_ops_byname(stats_pool[socketid], "stack", NULL);
            rte_mempool_populate_default(stats_pool[socketid]);

            if (stats_pool[socketid] == NULL && ret != 0) {
                RTE_LOG(INFO, COMMON, "invalid mempool op");
                rte_exit(EXIT_FAILURE, "Cannot init stats pool on socket %d\n",
                         socketid);
            } else
                RTE_LOG(INFO, COMMON, "Allocate stats pool on socket %d\n",
                        socketid);
        }

        if (stats_ring[socketid] == NULL) {
            snprintf(s, sizeof(s), "stats_ring_%d", socketid);
            stats_ring[socketid] =
                rte_ring_create(s, 128, socketid, RING_F_SC_DEQ);
            if (stats_ring[socketid] == NULL)
                rte_exit(EXIT_FAILURE, "Cannot init stats pool on socket %d\n",
                         socketid);
            else
                RTE_LOG(INFO, COMMON, "Allocate stats ring on socket %d\n",
                        socketid);
        }
    }
    return 0;
}

static void init_queue_on_lcore(unsigned lcore_id) {
    struct lcore_conf* qconf;
    uint8_t socket_id;
    uint16_t queue_id, port_id;
    uint16_t queue_idx;
    int ret;

    struct rte_eth_dev_info dev_info;

    if ((rte_lcore_is_enabled(lcore_id) == 0) || ((int)lcore_id == report_core))
        return;
    qconf = &lcore_conf[lcore_id];

    if (numa_on)
        socket_id = (uint8_t)rte_lcore_to_socket_id(lcore_id);
    else
        socket_id = 0;

    /* init RX queues */
    for (queue_idx = 0; queue_idx < qconf->n_rx_queue; ++queue_idx) {
        struct rte_eth_rxconf rxq_conf;

        port_id = qconf->rx_queue_list[queue_idx].port_id;
        queue_id = qconf->rx_queue_list[queue_idx].queue_id;

        rte_eth_dev_info_get(port_id, &dev_info);
        rxq_conf = dev_info.default_rxconf;
        rxq_conf.offloads = port_runtime_conf[port_id].rxmode.offloads;

        if (!per_port_pool)
            ret = rte_eth_rx_queue_setup(port_id, queue_id, nb_rxd, socket_id,
                                         &rxq_conf, pktmbuf_pool[0][socket_id]);
        else
            ret = rte_eth_rx_queue_setup(port_id, queue_id, nb_rxd, socket_id,
                                         &rxq_conf,
                                         pktmbuf_pool[port_id][socket_id]);

        if (ret < 0)
            rte_exit(EXIT_FAILURE, "rte_eth_rx_queue_setup: err=%d, port=%d\n",
                     ret, port_id);
    }

    for (queue_idx = 0; queue_idx < qconf->n_tx_port; ++queue_idx) {
        struct rte_eth_txconf txq_conf;

        port_id = qconf->tx_port_id[queue_idx];
        queue_id = qconf->tx_queue_id[port_id];

        rte_eth_dev_info_get(port_id, &dev_info);
        txq_conf = dev_info.default_txconf;
        txq_conf.offloads = port_runtime_conf[port_id].txmode.offloads;

        ret = rte_eth_tx_queue_setup(port_id, queue_id, nb_txd, socket_id,
                                     &txq_conf);
        if (ret < 0)
            rte_exit(EXIT_FAILURE,
                     "rte_eth_tx_queue_setup: err=%s, "
                     "port=%d\n",
                     rte_strerror(-ret), port_id);
    }
}

static void check_hw_capa(uint16_t port_id, struct rte_eth_conf* conf) {
    uint64_t req_rss_hf;
    struct rte_eth_dev_info dev_info;

    rte_eth_dev_info_get(port_id, &dev_info);

    if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE)
        conf->txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;

    req_rss_hf = port_conf.rx_adv_conf.rss_conf.rss_hf;

    conf->rx_adv_conf.rss_conf.rss_hf &= dev_info.flow_type_rss_offloads;
    if (conf->rx_adv_conf.rss_conf.rss_hf != req_rss_hf) {
        RTE_LOG(INFO, COMMON,
                "Port %u modified RSS hash function based on hardware support,"
                "requested:%#" PRIx64 " configured:%#" PRIx64 "\n",
                port_id, req_rss_hf, conf->rx_adv_conf.rss_conf.rss_hf);
    }
}

static void init_all_ports(void) {
    uint16_t portid;
    unsigned lcore_id;
    uint8_t n_rx_queue, n_tx_queue;
    uint16_t nb_ports, nb_lcores;
    int ret;

    nb_ports = rte_eth_dev_count_avail();
    nb_lcores = num_worker;

    RTE_ETH_FOREACH_DEV(portid) {
        struct rte_eth_conf local_port_conf = port_conf;

        /* skip ports that are not enabled */
        if ((enabled_port_mask & (1 << portid)) == 0) {
            RTE_LOG(INFO, COMMON, "\nSkipping disabled port %d\n", portid);
            continue;
        }

        /* init port */
        RTE_LOG(WARNING, COMMON, "Initializing port %d ... \n", portid);
        fflush(stdout);

        n_rx_queue = get_port_n_rx_queues(portid);
        n_tx_queue = nb_lcores;

        if (n_tx_queue > MAX_TX_QUEUE_PER_PORT)
            n_tx_queue = MAX_TX_QUEUE_PER_PORT;

        RTE_LOG(WARNING, COMMON, "Creating queues: nb_rxq=%d nb_txq=%u... \n",
                n_rx_queue, (unsigned)n_tx_queue);

        check_hw_capa(portid, &local_port_conf);

        ret = rte_eth_dev_configure(portid, n_rx_queue, (uint16_t)n_tx_queue,
                                    &local_port_conf);

        if (ret < 0)
            rte_exit(EXIT_FAILURE, "Cannot configure device: err=%d, port=%d\n",
                     ret, portid);

        port_runtime_conf[portid] = local_port_conf;

        ret = rte_eth_dev_adjust_nb_rx_tx_desc(portid, &nb_rxd, &nb_txd);
        if (ret < 0)
            rte_exit(EXIT_FAILURE,
                     "Cannot adjust number of descriptors: err=%d, "
                     "port=%d\n",
                     ret, portid);

        get_port_ether_address(portid);

#define NB_MBUF(nports)                                     \
    RTE_MAX((unsigned)(nports * n_rx_queue * 1024 +         \
                       nports * nb_lcores * MAX_PKT_BURST + \
                       nports * n_tx_queue * 1024 +         \
                       nb_lcores * MEMPOOL_CACHE_SIZE),     \
            (unsigned)32768)

        RTE_LOG(WARNING, COMMON, "create mempool with %d mbufs... \n",
                NB_MBUF(1));

        /* init memory */
        if (!per_port_pool) {
            ret = init_mem(0, NB_MBUF(nb_ports));
        } else {
            ret = init_mem(portid, NB_MBUF(1U));
        }
#undef NB_MBUF

        if (ret < 0) rte_exit(EXIT_FAILURE, "init_mem failed\n");
    }

    for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
        init_queue_on_lcore(lcore_id);
    }
}

static void start_all_ports(void) {
    uint16_t port_id;
    int ret;

    /* start ports */
    RTE_ETH_FOREACH_DEV(port_id) {
        if ((enabled_port_mask & (1 << port_id)) == 0) {
            continue;
        }

        /* Start device */
        ret = rte_eth_dev_start(port_id);
        if (ret < 0)
            rte_exit(EXIT_FAILURE, "rte_eth_dev_start: err=%d, port=%d\n", ret,
                     port_id);

        /*
         * If enabled, put device in promiscuous mode.
         * This allows IO forwarding mode to forward packets
         * to itself through 2 cross-connected  ports of the
         * target machine.
         */
        if (promiscuous_on) rte_eth_promiscuous_enable(port_id);
    }
}

static void signal_handler(int signum) {
    if (signum == SIGINT || signum == SIGTERM) {
        RTE_LOG(INFO, COMMON, "Signal %d received, preparing to exit...\n",
                signum);
        force_quit = true;
    }
}

int dpdk_common_init(int argc, char** argv) {
    int ret, n;

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    n = parse_dpdk_common_args(argc, argv);
    if (n < 0) rte_exit(EXIT_FAILURE, "Invalid DPDK parameters\n");

    if (check_lcore_params() < 0)
        rte_exit(EXIT_FAILURE, "check_lcore_params failed\n");

    ret = init_lcore_rx_queues();
    if (ret < 0) rte_exit(EXIT_FAILURE, "init_lcore_rx_queues failed\n");

    ret = init_lcore_tx_queues();
    if (ret < 0) {
        rte_exit(EXIT_FAILURE, "init_lcore_tx_queues failed\n");
    }

    if (check_port_config() < 0)
        rte_exit(EXIT_FAILURE, "check_port_config failed\n");

    if (l3cat_config_count > 0) cat_init();

    init_all_ports();

    start_all_ports();

    check_all_ports_link_status(enabled_port_mask);

    init_metrics();

    return n;
}
