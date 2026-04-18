/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2016 Intel Corporation
 */

#include <cmdline_parse_etheraddr.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <rte_atomic.h>
#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_hash.h>
#include <rte_interrupts.h>
#include <rte_ip.h>
#include <rte_jhash.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_memcpy.h>
#include <rte_memory.h>
#include <rte_mempool.h>
#include <rte_per_lcore.h>
#include <rte_prefetch.h>
#include <rte_random.h>
#include <rte_spinlock.h>
#include <rte_string_fns.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/types.h>

#include "common.h"

#define RTE_LOGTYPE_L3FWD RTE_LOGTYPE_USER1

#define IDEL_TIME 1

/* 1M entries */
#define HASH_ENTRIES (1 << 24)

struct netflow_key {
    uint8_t pad0;
    uint8_t vlan_id;
    uint8_t pad1;
    uint8_t proto;
    uint32_t ip_src;
    uint32_t ip_dst;
    uint16_t port_src;
    uint16_t port_dst;
} __rte_cache_aligned;

struct netflow_record {
    struct netflow_key key;
    uint32_t out_pkts;
    uint32_t out_octets;
    uint32_t first_timestamp;
    uint32_t last_timestamp;
} __rte_cache_aligned;

struct netflow_table {
    rte_spinlock_t lock;
    uint32_t n_entries;
    struct netflow_record record[0] __rte_cache_aligned;
} __rte_cache_aligned;

static struct rte_hash* netflow_hash_map;
static struct netflow_table* netflow_table;

static uint64_t start_tsc;
static double start_timestamp;

static void init_netflow_hash_table() {
    struct rte_hash_parameters hash_params = {0};

    hash_params.name = "netflow_hashmap";
    hash_params.entries = HASH_ENTRIES;
    hash_params.key_len = sizeof(struct netflow_key);
    hash_params.hash_func = rte_jhash;
    hash_params.hash_func_init_val = 0;
    hash_params.socket_id = rte_socket_id();
    hash_params.extra_flag = RTE_HASH_EXTRA_FLAGS_EXT_TABLE;

    netflow_hash_map = rte_hash_create(&hash_params);

    if (netflow_hash_map == NULL) {
        RTE_LOG(ERR, L3FWD, "cannot create netflow hashmap, reason: %d(%s)\n",
                rte_errno, rte_strerror(rte_errno));
        rte_panic("%s\n", rte_strerror(rte_errno));
    }

    netflow_table = rte_zmalloc("netflow_table",
                                (sizeof(struct netflow_table) +
                                 sizeof(struct netflow_record) * HASH_ENTRIES),
                                0);
    if (netflow_table == NULL) {
        RTE_LOG(ERR, L3FWD, "fail to allocate memory, reason: %d(%s)\n",
                rte_errno, rte_strerror(rte_errno));
        rte_panic("%s\n", rte_strerror(rte_errno));
    }

    rte_spinlock_init(&netflow_table->lock);
}

static void record_single_table(struct rte_mbuf* m) {
    struct netflow_key key = {0};
    struct rte_ipv4_hdr* ip_hdr =
        rte_pktmbuf_mtod_offset(m, struct rte_ipv4_hdr*, RTE_ETHER_HDR_LEN);
    struct rte_udp_hdr* udp_hdr;
    struct rte_tcp_hdr* tcp_hdr;
    struct netflow_record* record;
    uint32_t ip_hdr_len;
    uint32_t hashmap_idx;
    double pkt_arv_time;
    int ret;

    pkt_arv_time =
        (double)(rte_rdtsc() - start_tsc) / rte_get_tsc_hz() + start_timestamp;
    ip_hdr_len =
        (RTE_IPV4_HDR_IHL_MASK & ip_hdr->version_ihl) * RTE_IPV4_IHL_MULTIPLIER;

    key.proto = ip_hdr->next_proto_id;
    key.ip_src = rte_be_to_cpu_32(ip_hdr->src_addr);
    key.ip_dst = rte_be_to_cpu_32(ip_hdr->dst_addr);

    switch (ip_hdr->next_proto_id) {
        case IPPROTO_UDP:
            udp_hdr =
                (struct rte_udp_hdr*)((unsigned char*)ip_hdr + ip_hdr_len);
            key.port_src = udp_hdr->src_port;
            key.port_dst = udp_hdr->dst_port;
            break;

        case IPPROTO_TCP:
            tcp_hdr =
                (struct rte_tcp_hdr*)((unsigned char*)ip_hdr + ip_hdr_len);
            key.port_src = tcp_hdr->src_port;
            key.port_dst = tcp_hdr->dst_port;
            break;

        default:
            break;
    }

    ret = rte_hash_lookup(netflow_hash_map, &key);

    if (ret == -ENOENT) {
        rte_spinlock_lock(&netflow_table->lock);
        ret = rte_hash_add_key(netflow_hash_map, &key);
        rte_spinlock_unlock(&netflow_table->lock);

        if (ret == -ENOSPC) {
            RTE_LOG(
                INFO, L3FWD,
                "no available entry in the netflow table, skip recording...\n");
            return;
        }
        hashmap_idx = ret;
        record = &netflow_table->record[hashmap_idx];

        rte_memcpy(&(record->key), &key, sizeof(struct netflow_key));
        record->first_timestamp = pkt_arv_time;
        record->last_timestamp = pkt_arv_time;
        record->out_pkts += 1;
        record->out_octets += rte_pktmbuf_pkt_len(m);
    } else if (ret >= 0) {
        hashmap_idx = ret;
        record = &netflow_table->record[hashmap_idx];
        record->last_timestamp = pkt_arv_time;
        record->out_pkts += 1;
        record->out_octets += rte_pktmbuf_pkt_len(m);
    }
}

int record_packets(struct rte_mbuf** pkts, uint32_t nb_rx, uint16_t port,
                   struct lcore_conf* qconf) {
    uint32_t i;
    for (i = 0; i < nb_rx; i++) {
        record_single_table(pkts[i]);
        mark_ether_addr(pkts[i], port);
    }

    return send_packet_bulk(qconf, port, pkts, nb_rx);
}

int init_netflow() {
    start_tsc = rte_rdtsc();
    start_timestamp = (double)start_tsc / rte_get_tsc_hz();

    init_netflow_hash_table();
    return 0;
}

int parser(__rte_unused int argc, __rte_unused char** argv) { return 0; }

struct nf_op_t nf_op = {.parser = parser,
                        .init = init_netflow,
                        .func = record_packets,
                        .drain = drain_all_tx_buffers};

int main(int argc, char** argv) { nf_run(argc, argv); }
