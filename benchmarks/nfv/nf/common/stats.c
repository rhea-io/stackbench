#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <rte_cycles.h>

#include "prom_alloc.h"
#include "prom_collector_registry.h"

#include "stats.h"

prom_gauge_t* work_ratio_gauge;
prom_gauge_t* used_rx_descriptor_gauge;
prom_gauge_t* used_tx_descriptor_gauge;
prom_gauge_t* used_mbuf_gauge;
prom_gauge_t* received_pkts_gauge;
prom_gauge_t* sent_pkts_gauge;
prom_gauge_t* batch_size_gague;
prom_gauge_t* avg_work_time_gague;

struct MHD_Daemon* promhttp_daemon;
uint32_t used_mbuf[RTE_MAX_ETHPORTS][NB_SOCKETS];

void start_server(void) {
    if (prom_metrics_file != NULL) {
        RTE_LOG(INFO, COMMON,
                "Prometheus metrics append to %s (HTTP exporter disabled)\n",
                prom_metrics_file);
        return;
    }
    promhttp_daemon =
        promhttp_start_daemon(MHD_USE_SELECT_INTERNALLY, 9588, NULL, NULL);
    if (promhttp_daemon == NULL) {
        rte_exit(-1, "unable to start the prometheus server");
    }
}

void fini_metrics(void) {
    if (promhttp_daemon != NULL) {
        MHD_stop_daemon(promhttp_daemon);
        promhttp_daemon = NULL;
    }
    if (PROM_COLLECTOR_REGISTRY_DEFAULT != NULL)
        prom_collector_registry_destroy(PROM_COLLECTOR_REGISTRY_DEFAULT);
}

void prom_write_metrics_file(void) {
    FILE* fp;
    char* text;
    struct timespec ts;
    uint64_t unix_ns;
    uint64_t tsc;

    if (prom_metrics_file == NULL) return;
    if (PROM_COLLECTOR_REGISTRY_DEFAULT == NULL) return;

    text = (char*)prom_collector_registry_bridge(PROM_COLLECTOR_REGISTRY_DEFAULT);
    if (text == NULL) return;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        prom_free(text);
        RTE_LOG(ERR, COMMON, "prom metrics clock_gettime: %s\n",
                strerror(errno));
        return;
    }
    unix_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    tsc = rte_rdtsc();
    fp = fopen(prom_metrics_file, "a");
    if (fp == NULL) {
        prom_free(text);
        RTE_LOG(ERR, COMMON, "prom metrics open %s: %s\n", prom_metrics_file,
                strerror(errno));
        return;
    }
    fprintf(fp,
            "\n# stackbench_metrics_snapshot unix_ns=%" PRIu64 " tsc=%" PRIu64
            "\n",
            unix_ns, tsc);
    if (fputs(text, fp) == EOF) {
        fclose(fp);
        prom_free(text);
        RTE_LOG(ERR, COMMON, "prom metrics write failed\n");
        return;
    }
    fclose(fp);
    prom_free(text);
}

void init_metrics(void) {
    prom_collector_registry_default_init();

    work_ratio_gauge = prom_collector_registry_must_register_metric(
        prom_gauge_new("work_ratio", "the ratio of CPU time consumed by VNF", 1,
                       (const char*[]){"core"}));
    if (work_ratio_gauge == NULL) {
        rte_exit(-1, "fail to create gague...");
    }

    used_rx_descriptor_gauge = prom_collector_registry_must_register_metric(
        prom_gauge_new("rx_descriptor", "used RX descriptors", 3,
                       (const char*[]){"core", "port_id", "queue_id"}));

    if (used_rx_descriptor_gauge == NULL) {
        rte_exit(-1, "fail to create gague...");
    }

    used_tx_descriptor_gauge = prom_collector_registry_must_register_metric(
        prom_gauge_new("tx_descriptor", "used TX descriptors", 3,
                       (const char*[]){"core", "port_id", "queue_id"}));

    if (used_tx_descriptor_gauge == NULL) {
        rte_exit(-1, "fail to create gague...");
    }

    used_mbuf_gauge = prom_collector_registry_must_register_metric(
        prom_gauge_new("used_mbuf", "used mbufs", 2,
                       (const char*[]){"port_id", "socket_id"}));

    if (used_mbuf_gauge == NULL) {
        rte_exit(-1, "fail to create gauge...");
    }

    received_pkts_gauge = prom_collector_registry_must_register_metric(
        prom_gauge_new("received_pkts", "packets received in the logical core",
                       1, (const char*[]){"core"}));
    if (received_pkts_gauge == NULL) {
        rte_exit(-1, "fail to create gague...");
    }

    sent_pkts_gauge = prom_collector_registry_must_register_metric(
        prom_gauge_new("sent_pkts", "packets sent in the logical core", 1,
                       (const char*[]){"core"}));
    if (sent_pkts_gauge == NULL) {
        rte_exit(-1, "fail to create gague...");
    }

    batch_size_gague = prom_collector_registry_must_register_metric(
        prom_gauge_new("batch_size", "average batch size in the NF processing",
                       1, (const char*[]){"core"}));
    if (batch_size_gague == NULL) {
        rte_exit(-1, "fail to create gague...");
    }

    avg_work_time_gague = prom_collector_registry_must_register_metric(
        prom_gauge_new("avg_work_time", "average working time per packet", 1,
                       (const char*[]){"core"}));

    if (avg_work_time_gague == NULL) {
        rte_exit(-1, "fail to create gague");
    }

    promhttp_set_active_collector_registry(NULL);
}
