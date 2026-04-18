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

#define RTE_LOGTYPE_NAT RTE_LOGTYPE_USER1

/* 1M entries */
#define FLOW_ENTRIES (1 << 20)
#define AVAILABLE_PORT_START 1025
#define AVAILABLE_PORT ((uint16_t)((1 << 16) - AVAILABLE_PORT_START))

struct flow_key {
    uint8_t pad0;
    uint8_t vlan_id;
    uint8_t pad1;
    uint8_t proto;
    uint32_t ip_src;
    uint32_t ip_dst;
    uint16_t port_src;
    uint16_t port_dst;
} __rte_cache_aligned;

struct flow_port_allocation {
    struct flow_key key;
    uint16_t port;
    double allocation_time;
    double last_active_time;
} __rte_cache_aligned;

struct nat_table {
    rte_spinlock_t lock;
    uint32_t n_entries;
    struct flow_port_allocation record[0] __rte_cache_aligned;
} __rte_cache_aligned;

struct avail_port {
    uint16_t port;
};

static uint32_t NAT_IP = RTE_IPV4(192, 168, 0, 1);

static struct rte_hash* nat_hash_map;
static struct nat_table* nat_table;

static struct flow_port_allocation* port_flow_map[AVAILABLE_PORT];
static struct rte_ring* avail_port_ring;

static rte_spinlock_t nat_lock;

static uint64_t start_tsc;
static double start_timestamp;

static __rte_always_inline void init_nat_hash_table() {
    struct rte_hash_parameters hash_params = {0};

    hash_params.name = "netflow_hashmap";
    hash_params.entries = FLOW_ENTRIES;
    hash_params.key_len = sizeof(struct flow_key);
    hash_params.hash_func = rte_jhash;
    hash_params.hash_func_init_val = 0;
    hash_params.socket_id = rte_socket_id();
    hash_params.extra_flag = RTE_HASH_EXTRA_FLAGS_EXT_TABLE;

    nat_hash_map = rte_hash_create(&hash_params);

    if (nat_hash_map == NULL) {
        RTE_LOG(ERR, NAT, "cannot create netflow hashmap, reason: %d(%s)\n",
                rte_errno, rte_strerror(rte_errno));
        rte_panic("%s\n", rte_strerror(rte_errno));
    }

    nat_table =
        rte_zmalloc("netflow_table",
                    (sizeof(struct nat_table) +
                     sizeof(struct flow_port_allocation) * FLOW_ENTRIES),
                    0);
    if (nat_table == NULL) {
        RTE_LOG(ERR, NAT, "fail to allocate memory, reason: %d(%s)\n",
                rte_errno, rte_strerror(rte_errno));
        rte_panic("%s\n", rte_strerror(rte_errno));
    }

    rte_spinlock_init(&nat_table->lock);
}

static __rte_always_inline void init_avail_port_ring() {
    uint16_t i;
    struct avail_port* avail_ports;

    avail_port_ring = rte_ring_create(
        "avail_port_ring", rte_align32pow2(AVAILABLE_PORT), rte_socket_id(), 0);
    if (avail_port_ring == NULL) {
        RTE_LOG(ERR, NAT, "fail to allocate memory, reason: %d(%s)\n",
                rte_errno, rte_strerror(rte_errno));
        rte_panic("%s\n", rte_strerror(rte_errno));
    }

    avail_ports = rte_zmalloc_socket("struct avail_port",
                                     sizeof(struct avail_port) * AVAILABLE_PORT,
                                     0, rte_socket_id());

    if (avail_ports == NULL) {
        RTE_LOG(ERR, NAT, "fail to allocate memory, reason: %d(%s)\n",
                rte_errno, rte_strerror(rte_errno));
        rte_panic("%s\n", rte_strerror(rte_errno));
    }

    for (i = 0; i < AVAILABLE_PORT; i++) {
        avail_ports[i].port = i + AVAILABLE_PORT_START;
        rte_ring_enqueue(avail_port_ring, &avail_ports[i]);
    }
}

int init_flow() {
    start_tsc = rte_rdtsc();
    start_timestamp = (double)start_tsc / rte_get_tsc_hz();

    init_nat_hash_table();
    init_avail_port_ring();

    rte_spinlock_init(&nat_lock);

    return 0;
}

static __rte_always_inline void inbound_process(struct rte_mbuf* m) {
    struct rte_ipv4_hdr* ip_hdr;
    struct rte_udp_hdr* udp_hdr;
    struct rte_tcp_hdr* tcp_hdr;
    uint32_t ip_hdr_len;
    uint16_t dest_port;

    ip_hdr =
        rte_pktmbuf_mtod_offset(m, struct rte_ipv4_hdr*, RTE_ETHER_HDR_LEN);
    ip_hdr_len =
        (RTE_IPV4_HDR_IHL_MASK & ip_hdr->version_ihl) * RTE_IPV4_IHL_MULTIPLIER;

    switch (ip_hdr->next_proto_id) {
        case IPPROTO_UDP:
            udp_hdr =
                (struct rte_udp_hdr*)((unsigned char*)ip_hdr + ip_hdr_len);
            dest_port = rte_be_to_cpu_16(udp_hdr->dst_port);
            if (port_flow_map[dest_port] != NULL) {
                ip_hdr->dst_addr = port_flow_map[dest_port]->key.ip_src;
                udp_hdr->dst_port = port_flow_map[dest_port]->key.port_src;
            }
            break;
        case IPPROTO_TCP:
            tcp_hdr =
                (struct rte_tcp_hdr*)((unsigned char*)ip_hdr + ip_hdr_len);
            dest_port = rte_be_to_cpu_16(tcp_hdr->dst_port);
            if (port_flow_map[dest_port] != NULL) {
                ip_hdr->dst_addr = port_flow_map[dest_port]->key.ip_src;
                tcp_hdr->dst_port = port_flow_map[dest_port]->key.port_src;
            }
            break;
        default:
            return;
    }
}

static __rte_always_inline void outbound_process(struct rte_mbuf* m,
                                                 struct flow_key* five_tuple) {
    int ret, hash_idx;
    struct flow_port_allocation* port_allocation = NULL;
    struct avail_port* avail_port = NULL;
    struct rte_ipv4_hdr* ip_hdr;
    struct rte_udp_hdr* udp_hdr;
    struct rte_tcp_hdr* tcp_hdr;
    uint32_t ip_hdr_len;
    double pkt_arv_time =
        (double)(rte_rdtsc() - start_tsc) / rte_get_tsc_hz() + start_timestamp;

    ret = rte_hash_lookup(nat_hash_map, five_tuple);
    if (ret == -ENOENT) {
        rte_spinlock_lock(&nat_table->lock);
        hash_idx = rte_hash_add_key(nat_hash_map, five_tuple);
        rte_spinlock_unlock(&nat_table->lock);

        if (hash_idx == -ENOSPC) {
            RTE_LOG(
                INFO, NAT,
                "no available entry in the netflow table, skip recording...\n");
            return;
        }

        port_allocation = &nat_table->record[hash_idx];

        rte_memcpy(&(port_allocation->key), five_tuple,
                   sizeof(struct flow_key));
        port_allocation->allocation_time = pkt_arv_time;
        port_allocation->last_active_time = pkt_arv_time;

        if (rte_ring_dequeue(avail_port_ring, (void**)&avail_port) == -ENOENT) {
            RTE_LOG(INFO, NAT, "no available port to allocate\n");
            return;
        }
        port_allocation->port = avail_port->port;

        port_flow_map[avail_port->port - AVAILABLE_PORT_START] =
            port_allocation;

    } else if (ret == -EINVAL) {
        RTE_LOG(INFO, NAT, "Invalid five tuple\n");
        rte_panic();
    } else if (ret >= 0) {
        hash_idx = ret;
        port_allocation = &nat_table->record[hash_idx];
    } else {
        RTE_LOG(INFO, NAT, "unknown return value\n");
        rte_panic();
    };

    ip_hdr =
        rte_pktmbuf_mtod_offset(m, struct rte_ipv4_hdr*, RTE_ETHER_HDR_LEN);
    ip_hdr->src_addr = NAT_IP;
    ip_hdr_len =
        (RTE_IPV4_HDR_IHL_MASK & ip_hdr->version_ihl) * RTE_IPV4_IHL_MULTIPLIER;

    switch (ip_hdr->next_proto_id) {
        case IPPROTO_UDP:
            udp_hdr =
                (struct rte_udp_hdr*)((unsigned char*)ip_hdr + ip_hdr_len);
            udp_hdr->src_port = rte_cpu_to_be_16(port_allocation->port);
            break;
        case IPPROTO_TCP:
            tcp_hdr =
                (struct rte_tcp_hdr*)((unsigned char*)ip_hdr + ip_hdr_len);
            tcp_hdr->src_port = rte_cpu_to_be_16(port_allocation->port);
            break;
        default:
            break;
    }
}

int record_packets(struct rte_mbuf** pkts, uint32_t nb_rx, uint16_t port,
                   struct lcore_conf* qconf) {
    uint32_t i;
    struct rte_ipv4_hdr* ip_hdr;
    struct rte_udp_hdr* udp_hdr;
    struct rte_tcp_hdr* tcp_hdr;
    struct flow_key key = {0};
    uint32_t ip_hdr_len;

    for (i = 0; i < nb_rx; i++) {
        ip_hdr = rte_pktmbuf_mtod_offset(pkts[i], struct rte_ipv4_hdr*,
                                         RTE_ETHER_HDR_LEN);

        key.proto = ip_hdr->next_proto_id;
        key.ip_src = ip_hdr->src_addr;
        key.ip_dst = ip_hdr->dst_addr;
        ip_hdr_len = (RTE_IPV4_HDR_IHL_MASK & ip_hdr->version_ihl) *
                     RTE_IPV4_IHL_MULTIPLIER;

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

        if (ip_hdr->dst_addr == rte_cpu_to_be_32(NAT_IP)) {
            inbound_process(pkts[i]);
        } else {
            outbound_process(pkts[i], &key);
        }
        mark_ether_addr(pkts[i], port);
    }
    return send_packet_bulk(qconf, port, pkts, nb_rx);
}

int parser(__rte_unused int argc, __rte_unused char** argv) { return 0; }

struct nf_op_t nf_op = {.parser = parser,
                        .init = init_flow,
                        .func = record_packets,
                        .drain = drain_all_tx_buffers};

int main(int argc, char** argv) { nf_run(argc, argv); }
