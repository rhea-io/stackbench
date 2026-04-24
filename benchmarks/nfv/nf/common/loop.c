#include <evalsync.h>

#include "common.h"
#include "stats.h"

#define BURST_TX_DRAIN_US 100 /* TX drain every ~100us */
#define STATS_REPORT_US (1000 * 1000)
#define BUFFER_WARM_LENGTH 1500

RTE_DEFINE_PER_LCORE(uint32_t, cold_pkt);

static int main_loop_cache_warmed() {
    unsigned lcore_id, socket_id;
    uint64_t prev_tsc, diff_tsc, cur_tsc;
    uint64_t prev_report_tsc, diff_report_tsc;
    int i, nb_rx, nb_tx;
    uint16_t portid;
    uint8_t queueid;
    struct lcore_conf* qconf;
    struct rte_mbuf* pkts_burst[MAX_PKT_BURST];

    struct lcore_stats_sample* stats_sample;

    prev_tsc = 0;
    prev_report_tsc = 0;

    lcore_id = rte_lcore_id();
    socket_id = rte_socket_id();
    qconf = &lcore_conf[lcore_id];
    qconf->lcore_id = lcore_id;
    qconf->socket_id = socket_id;

    if (rte_mempool_get(stats_pool[socket_id], (void**)&stats_sample) != 0) {
        rte_exit(-1, "fail to obtain stats sample object");
    }
    init_stats(stats_sample, lcore_id);

    const uint64_t drain_tsc =
        (rte_get_tsc_hz() + US_PER_S - 1) / US_PER_S * BURST_TX_DRAIN_US;

    const uint64_t report_tsc =
        (rte_get_tsc_hz() + US_PER_S - 1) / US_PER_S * STATS_REPORT_US;

    prev_report_tsc = rte_rdtsc();

    while (!force_quit) {
        cur_tsc = rte_rdtsc();
        /*
         * TX burst queue drain
         */
        diff_tsc = cur_tsc - prev_tsc;

        if (unlikely(diff_tsc > drain_tsc)) {
            nf_op.drain(qconf);
            prev_tsc = cur_tsc;

            diff_report_tsc = cur_tsc - prev_report_tsc;
            if ((report_core != -1) && unlikely(diff_report_tsc > report_tsc)) {
                end_stats(qconf, stats_sample);
                printf("id: %d, receive: %" PRId64 ", send: %" PRId64 "\n", stats_sample->lcore_id, stats_sample->rx_pkts, stats_sample->tx_pkts);

                rte_ring_enqueue(stats_ring[socket_id], stats_sample);
                rte_mempool_get(stats_pool[socket_id], (void**)&stats_sample);
                init_stats(stats_sample, lcore_id);

                prev_report_tsc = rte_rdtsc();
            }
        }

        /*
         * Read packet from RX queues
         */
        for (i = 0; i < qconf->n_rx_queue; ++i) {
            portid = qconf->rx_queue_list[i].port_id;
            queueid = qconf->rx_queue_list[i].queue_id;
            nb_rx =
                rte_eth_rx_burst(portid, queueid, pkts_burst, MAX_PKT_BURST);

            if (nb_rx > 0) {
                stats_sample->rx_pkts += nb_rx;
                stats_sample->rx_batch += 1;
                start_work(stats_sample);
                nb_tx = nf_op.func(pkts_burst, nb_rx, portid, qconf);
                end_work(stats_sample);
                stats_sample->tx_pkts += nb_tx;
            }
        }
    }

    return 0;
}

static int main_loop() {
    unsigned lcore_id, socket_id;
    uint64_t prev_tsc, diff_tsc, cur_tsc;

    int i, j, nb_rx, cacheline;
    // uint64_t iova;
    uint16_t portid;
    uint8_t queueid;
    struct lcore_conf* qconf;
    struct rte_mbuf* pkts_burst[MAX_PKT_BURST];
    char warm_buf[RTE_MBUF_DEFAULT_DATAROOM];

    prev_tsc = 0;
    lcore_id = rte_lcore_id();
    socket_id = rte_socket_id();
    qconf = &lcore_conf[lcore_id];
    qconf->lcore_id = lcore_id;
    qconf->socket_id = socket_id;

    const uint64_t drain_tsc =
        (rte_get_tsc_hz() + US_PER_S - 1) / US_PER_S * BURST_TX_DRAIN_US;

    for (i = 0; i < qconf->n_rx_queue; i++) {
        portid = qconf->rx_queue_list[i].port_id;
        queueid = qconf->rx_queue_list[i].queue_id;
        RTE_LOG(DEBUG, COMMON, " -- lcoreid=%u portid=%u rxqueueid=%hhu\n",
                lcore_id, portid, queueid);
    }

    RTE_LOG(DEBUG, COMMON, "warm the first %d packets\n", packet_warm_limit);

    while (!force_quit) {
        cur_tsc = rte_rdtsc();
        /*
         * TX burst queue drain
         */
        diff_tsc = cur_tsc - prev_tsc;
        if (unlikely(diff_tsc > drain_tsc)) {
            nf_op.drain(qconf);
            prev_tsc = cur_tsc;
        }

        /*
         * Read packet from RX queues
         */
        for (i = 0; i < qconf->n_rx_queue; ++i) {
            portid = qconf->rx_queue_list[i].port_id;
            queueid = qconf->rx_queue_list[i].queue_id;
            nb_rx =
                rte_eth_rx_burst(portid, queueid, pkts_burst, MAX_PKT_BURST);

            RTE_PER_LCORE(cold_pkt) += nb_rx;

            for (j = 0; j < nb_rx; j++) {
                for (cacheline = 0; cacheline < (BUFFER_WARM_LENGTH +
                                                 RTE_CACHE_LINE_SIZE - 1) /
                                                    RTE_CACHE_LINE_SIZE;
                     cacheline++) {
                    clflush(rte_pktmbuf_mtod_offset(
                        pkts_burst[j], void*, cacheline* RTE_CACHE_LINE_SIZE));
                }

                rte_memcpy(warm_buf, rte_pktmbuf_mtod(pkts_burst[j], void*),
                           BUFFER_WARM_LENGTH);
                rte_memcpy(rte_pktmbuf_mtod(pkts_burst[j], void*), warm_buf,
                           BUFFER_WARM_LENGTH);

                // iova = pkts_burst[j]->buf_iova;
                // printf("iova = 0x%" PRIx64 "\n", iova);
            }

            nf_op.func(pkts_burst, nb_rx, portid, qconf);
        }

        if (unlikely(RTE_PER_LCORE(cold_pkt) > packet_warm_limit)) {
            RTE_LOG(DEBUG, COMMON, "finish warm phase, enter main loop.\n");
            main_loop_cache_warmed();
        }
    }

    return 0;
}

static int report_loop() {
    unsigned report_socket_id;
    struct lcore_stats_sample* sample[16], *stats;
    struct lcore_conf* qconf;
    unsigned nb_rx, i, j;
    uint64_t prev_tsc, diff_tsc, cur_tsc;
    char lcore_str[8];
    char port_str[8];
    char queue_str[8];

    const uint64_t report_tsc =
        (rte_get_tsc_hz() + US_PER_S - 1) / US_PER_S * STATS_REPORT_US;

    report_socket_id = rte_socket_id();

    RTE_LOG(INFO, COMMON, "worker %d enter stat loop\n", rte_lcore_id());
    prev_tsc = rte_rdtsc();

    start_server();

    while (!force_quit) {
        cur_tsc = rte_rdtsc();
        /*
         * TX burst queue drain
         */
        diff_tsc = cur_tsc - prev_tsc;

        if (unlikely(diff_tsc > report_tsc)) {
            /*
            get_all_used_mbuf();
            RTE_ETH_FOREACH_DEV(port_id) {
                for (socket_id = 0; socket_id < NB_SOCKETS; socket_id++) {
                    if (used_mbuf[port_id][socket_id] != 0) {
                        snprintf(port_str, 8, "%d", port_id);
                        snprintf(socket_str, 8, "%d", socket_id);
                        prom_gauge_set(used_mbuf_gauge,
                                       used_mbuf[port_id][socket_id],
                                       (const char*[]){port_str, socket_str});
                    }
                }
            }
            */
            prev_tsc = cur_tsc;
        }

        nb_rx = rte_ring_dequeue_burst(stats_ring[report_socket_id],
                                       (void**)sample, 16, NULL);
        if (nb_rx > 0) {
            for (i = 0; i < nb_rx; i++) {
                stats = sample[i];
                qconf = &lcore_conf[stats->lcore_id];


                uint64_t iter_span = stats->iteration_end_time -
                                     stats->iteration_start_time;
                double busy_ratio = (iter_span > 0)
                    ? (double)stats->total_work_time / (double)iter_span
                    : 0.0;
                double average_batch_size = (stats->rx_batch > 0)
                    ? (double)stats->rx_pkts / (double)stats->rx_batch
                    : 0.0;

                double hz_per_ns =
                    (double)((rte_get_tsc_hz() + US_PER_S - 1) / NS_PER_S);
                double average_work_time =
                    (stats->rx_pkts > 0 && hz_per_ns > 0.0)
                    ? (double)stats->total_work_time / hz_per_ns /
                          (double)stats->rx_pkts
                    : 0.0;
                snprintf(lcore_str, 8, "%d", sample[i]->lcore_id);
                prom_gauge_set(work_ratio_gauge, busy_ratio,
                               (const char*[]){lcore_str});
                prom_gauge_set(received_pkts_gauge, stats->rx_pkts,
                               (const char*[]){lcore_str});
                prom_gauge_set(sent_pkts_gauge, stats->tx_pkts,
                               (const char*[]){lcore_str});
                prom_gauge_set(batch_size_gague, average_batch_size,
                               (const char*[]){lcore_str});
                prom_gauge_set(avg_work_time_gague, average_work_time,
                               (const char*[]){lcore_str});

                for (j = 0; j < qconf->n_rx_queue; j++) {
                    snprintf(port_str, 8, "%d",
                             qconf->rx_queue_list[j].port_id);
                    snprintf(queue_str, 8, "%d",
                             qconf->rx_queue_list[j].queue_id);
                    prom_gauge_set(
                        used_rx_descriptor_gauge,
                        (double)stats->rx_used_descriptor[j],
                        (const char*[]){lcore_str, port_str, queue_str});
                    prom_gauge_set(
                        used_tx_descriptor_gauge,
                        (double)stats->tx_used_descriptor[j],
                        (const char*[]){lcore_str, port_str, queue_str});
                }
                reset_stats(stats);
            }
            rte_mempool_put_bulk(stats_pool[report_socket_id],
                                 (void* const*)sample, nb_rx);
            prom_write_metrics_file();
        }
    }
    return 0;
}

static int main_tx_loop() {
    unsigned lcore_id, socket_id;
    struct lcore_conf* qconf;
    struct rte_mbuf* pkts_burst[MAX_PKT_BURST];
    uint64_t pps, gap, start_tsc;
    int i;

    lcore_id = rte_lcore_id();
    socket_id = rte_socket_id();
    qconf = &lcore_conf[lcore_id];
    qconf->lcore_id = lcore_id;
    qconf->socket_id = socket_id;

    struct rte_eth_link link_info;
    rte_eth_link_get_nowait(qconf->tx_port_id[0], &link_info);

    pps = (link_info.link_speed * 1e6 / 8) * ratio / packet_size /
          (rte_lcore_count() - 1);
    gap = rte_get_tsc_hz() / (pps / MAX_PKT_BURST);

    RTE_LOG(INFO, COMMON,
            "bandwidth ratio: %lf, packet size: %d, pps per core: %" PRId64
            "\n",
            ratio, packet_size, pps);

    while (!force_quit) {
        start_tsc = rte_rdtsc();
        while ((rte_rdtsc() - start_tsc) < gap)
            ;

        rte_pktmbuf_alloc_bulk(pktmbuf_pool[0][socket_id], pkts_burst,
                               MAX_PKT_BURST);
        for (i = 0; i < MAX_PKT_BURST; i++) {
            rte_pktmbuf_append(pkts_burst[i], packet_size);
        }
        nf_op.send_func(pkts_burst, MAX_PKT_BURST, qconf->tx_port_id[0], qconf);
    }

    return 0;
}

static int main_loop_dispatcher(__rte_unused void* dummy) {
    unsigned lcore_id;
    lcore_id = rte_lcore_id();

    if (report_core != -1 && (unsigned)report_core == lcore_id) {
        report_loop();
    } else {
        if (mode == FORWARD_LOOP) {
            RTE_LOG(INFO, COMMON, "worker %d enter rx loop\n", lcore_id);
            main_loop();
        } else if (mode == SEND_LOOP) {
            RTE_LOG(INFO, COMMON, "worker %d enter tx loop\n", lcore_id);
            main_tx_loop();
        }
    }
    return 0;
}

int nf_run(int argc, char** argv) {
    int ret;
    unsigned lcore_id, used_worker;
    uint16_t port_id;

    evalsync_init_env();

    /* init EAL */
    ret = rte_eal_init(argc, argv);
    if (ret < 0) rte_exit(EXIT_FAILURE, "Invalid EAL parameters\n");
    argc -= ret;
    argv += ret;

    ret = dpdk_common_init(argc, argv);
    argc -= ret;
    argv += ret;

    ret = nf_op.parser(argc, argv);
    argc -= ret;
    argv += ret;

    if (nf_op.init() < 0)
        rte_exit(EXIT_FAILURE, "application initialization failed\n");

    call_wbinvd();

    RTE_LOG(WARNING, COMMON, "use %d working cores \n", num_worker);

    evalsync_ready();

    used_worker = 0;
    RTE_LCORE_FOREACH_WORKER(lcore_id) {
        if (used_worker < num_worker) {
            rte_eal_remote_launch(main_loop_dispatcher, NULL, lcore_id);
            used_worker++;
        }
    }

    evalsync_measure_start();

    main_loop_dispatcher(NULL);

    used_worker = 0;
    RTE_LCORE_FOREACH_WORKER(lcore_id) {
        if (used_worker < num_worker) {
            rte_eal_wait_lcore(lcore_id);
            used_worker++;
        }
    }

    evalsync_measure_end();
    evalsync_stop();

    fini_metrics();

    /* stop ports */
    RTE_ETH_FOREACH_DEV(port_id) {
        if ((enabled_port_mask & (1 << port_id)) == 0) continue;
        RTE_LOG(INFO, COMMON, "Closing port %d...\n", port_id);
        rte_eth_dev_stop(port_id);
        rte_eth_dev_close(port_id);
        RTE_LOG(INFO, COMMON, "Done\n");
    }
    RTE_LOG(INFO, COMMON, "Bye...\n");
    return 0;
}
