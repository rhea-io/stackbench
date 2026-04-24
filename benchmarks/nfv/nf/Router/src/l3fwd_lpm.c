/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2016 Intel Corporation
 */

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_ip6.h>
#include <rte_lpm.h>
#include <rte_lpm6.h>
#include <rte_mbuf.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "l3fwd.h"

/* 192.18.0.0/16 are set aside for RFC2544 benchmarking. */
// static struct ipv4_l3fwd_lpm_route ipv4_l3fwd_lpm_route_array[] = {
//     {RTE_IPV4(192, 18, 0, 0), 24, 0}, {RTE_IPV4(192, 18, 1, 0), 24, 0},
//     {RTE_IPV4(192, 18, 2, 0), 24, 0}, {RTE_IPV4(192, 18, 3, 0), 24, 0},
//     {RTE_IPV4(192, 18, 4, 0), 24, 0}, {RTE_IPV4(192, 18, 5, 0), 24, 0},
//     {RTE_IPV4(192, 18, 6, 0), 24, 0}, {RTE_IPV4(192, 18, 7, 0), 24, 0},
//     {RTE_IPV4(192, 18, 0, 0), 16, 0}};
#include "routing.c"

/* 2001:0200::/48 is IANA reserved range for IPv6 benchmarking (RFC5180) */
static struct ipv6_l3fwd_lpm_route ipv6_l3fwd_lpm_route_array[] = {
    {{32, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 48, 0},
    {{32, 1, 2, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 48, 1},
    {{32, 1, 2, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0}, 48, 2},
    {{32, 1, 2, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0}, 48, 3},
    {{32, 1, 2, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0}, 48, 4},
    {{32, 1, 2, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0}, 48, 5},
    {{32, 1, 2, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0}, 48, 6},
    {{32, 1, 2, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0}, 48, 7},
};

#define IPV4_L3FWD_LPM_NUM_ROUTES \
    (sizeof(ipv4_l3fwd_lpm_route_array) / sizeof(ipv4_l3fwd_lpm_route_array[0]))
#define IPV6_L3FWD_LPM_NUM_ROUTES \
    (sizeof(ipv6_l3fwd_lpm_route_array) / sizeof(ipv6_l3fwd_lpm_route_array[0]))

#define IPV4_L3FWD_LPM_MAX_RULES (1 * 1024 * 1024)
#define IPV4_L3FWD_LPM_NUMBER_TBL8S (1 << 20)
#define IPV6_L3FWD_LPM_MAX_RULES 1024
#define IPV6_L3FWD_LPM_NUMBER_TBL8S (1 << 16)

struct rte_lpm* ipv4_l3fwd_lpm_lookup_struct[NB_SOCKETS];
struct rte_lpm6* ipv6_l3fwd_lpm_lookup_struct[NB_SOCKETS];

static inline uint16_t lpm_get_ipv4_dst_port(void* ipv4_hdr, uint16_t portid,
                                             void* lookup_struct) {
    uint32_t next_hop;
    struct rte_lpm* ipv4_l3fwd_lookup_struct = (struct rte_lpm*)lookup_struct;

    return (uint16_t)((rte_lpm_lookup(
                           ipv4_l3fwd_lookup_struct,
                           rte_be_to_cpu_32(
                               ((struct rte_ipv4_hdr*)ipv4_hdr)->dst_addr),
                           &next_hop) == 0)
                          ? next_hop
                          : portid);
}

static inline uint16_t lpm_get_ipv6_dst_port(void* ipv6_hdr, uint16_t portid,
                                             void* lookup_struct) {
    uint32_t next_hop;
    struct rte_lpm6* ipv6_l3fwd_lookup_struct = (struct rte_lpm6*)lookup_struct;

    return (
        uint16_t)((rte_lpm6_lookup(ipv6_l3fwd_lookup_struct,
                                   &((struct rte_ipv6_hdr*)ipv6_hdr)->dst_addr,
                                   &next_hop) == 0)
                      ? next_hop
                      : portid);
}

static __rte_always_inline uint16_t
lpm_get_dst_port(const struct lcore_l3fwd_conf* qconf, struct rte_mbuf* pkt,
                 uint16_t portid) {
    struct rte_ipv6_hdr* ipv6_hdr;
    struct rte_ipv4_hdr* ipv4_hdr;
    struct rte_ether_hdr* eth_hdr;

    if (RTE_ETH_IS_IPV4_HDR(pkt->packet_type)) {
        eth_hdr = rte_pktmbuf_mtod(pkt, struct rte_ether_hdr*);
        ipv4_hdr = (struct rte_ipv4_hdr*)(eth_hdr + 1);

        return lpm_get_ipv4_dst_port(ipv4_hdr, portid,
                                     qconf->ipv4_lookup_struct);
    } else if (RTE_ETH_IS_IPV6_HDR(pkt->packet_type)) {
        eth_hdr = rte_pktmbuf_mtod(pkt, struct rte_ether_hdr*);
        ipv6_hdr = (struct rte_ipv6_hdr*)(eth_hdr + 1);

        return lpm_get_ipv6_dst_port(ipv6_hdr, portid,
                                     qconf->ipv6_lookup_struct);
    }

    return portid;
}

/*
 * lpm_get_dst_port optimized routine for packets where dst_ipv4 is already
 * precalculated. If packet is ipv6 dst_addr is taken directly from packet
 * header and dst_ipv4 value is not used.
 */
static __rte_always_inline uint16_t lpm_get_dst_port_with_ipv4(
    const struct lcore_l3fwd_conf* qconf, struct rte_mbuf* pkt,
    uint32_t dst_ipv4, uint16_t portid) {
    uint32_t next_hop;
    struct rte_ipv6_hdr* ipv6_hdr;
    struct rte_ether_hdr* eth_hdr;

    if (RTE_ETH_IS_IPV4_HDR(pkt->packet_type)) {
        return (uint16_t)((rte_lpm_lookup(qconf->ipv4_lookup_struct, dst_ipv4,
                                          &next_hop) == 0)
                              ? next_hop
                              : portid);
    } else if (RTE_ETH_IS_IPV6_HDR(pkt->packet_type)) {
        eth_hdr = rte_pktmbuf_mtod(pkt, struct rte_ether_hdr*);
        ipv6_hdr = (struct rte_ipv6_hdr*)(eth_hdr + 1);

        return (uint16_t)((rte_lpm6_lookup(qconf->ipv6_lookup_struct,
                                           &ipv6_hdr->dst_addr, &next_hop) == 0)
                              ? next_hop
                              : portid);
    }

    return portid;
}

#include "l3fwd_lpm_sse.h"

int lpm_main_func(struct rte_mbuf** pkts_burst, uint32_t nb_rx,
                  uint16_t port_id, struct lcore_conf* qconf) {
    l3fwd_lpm_send_packets(nb_rx, pkts_burst, port_id,
                           &lcore_l3fwd_conf[qconf->lcore_id]);
    return nb_rx;
}

void setup_lpm(const int socketid) {
    struct rte_lpm6_config config;
    struct rte_lpm_config config_ipv4;
    unsigned i;
    int ret;
    char s[64];
    char abuf[INET6_ADDRSTRLEN];

    /* create the LPM table */
    config_ipv4.max_rules = IPV4_L3FWD_LPM_MAX_RULES;
    config_ipv4.number_tbl8s = IPV4_L3FWD_LPM_NUMBER_TBL8S;
    config_ipv4.flags = 0;
    snprintf(s, sizeof(s), "IPV4_L3FWD_LPM_%d", socketid);
    ipv4_l3fwd_lpm_lookup_struct[socketid] =
        rte_lpm_create(s, socketid, &config_ipv4);
    if (ipv4_l3fwd_lpm_lookup_struct[socketid] == NULL)
        rte_exit(EXIT_FAILURE,
                 "Unable to create the l3fwd LPM table on socket %d\n",
                 socketid);

    /* populate the LPM table */
    for (i = 0; i < IPV4_L3FWD_LPM_NUM_ROUTES; i++) {
        struct in_addr in;

        /* skip unused ports */
        if ((1 << ipv4_l3fwd_lpm_route_array[i].if_out & enabled_port_mask) ==
            0)
            continue;

        ret = rte_lpm_add(ipv4_l3fwd_lpm_lookup_struct[socketid],
                          ipv4_l3fwd_lpm_route_array[i].ip,
                          ipv4_l3fwd_lpm_route_array[i].depth,
                          ipv4_l3fwd_lpm_route_array[i].if_out);

        if (ret < 0) {
            rte_exit(
                EXIT_FAILURE,
                "Unable to add entry %u to the l3fwd LPM table on socket %d\n",
                i, socketid);
        }

        in.s_addr = htonl(ipv4_l3fwd_lpm_route_array[i].ip);
        RTE_LOG(DEBUG, COMMON, "LPM: Adding route %s / %d (%d)\n",
                inet_ntop(AF_INET, &in, abuf, sizeof(abuf)),
                ipv4_l3fwd_lpm_route_array[i].depth,
                ipv4_l3fwd_lpm_route_array[i].if_out);
    }

    /* create the LPM6 table */
    snprintf(s, sizeof(s), "IPV6_L3FWD_LPM_%d", socketid);

    config.max_rules = IPV6_L3FWD_LPM_MAX_RULES;
    config.number_tbl8s = IPV6_L3FWD_LPM_NUMBER_TBL8S;
    config.flags = 0;
    ipv6_l3fwd_lpm_lookup_struct[socketid] =
        rte_lpm6_create(s, socketid, &config);
    if (ipv6_l3fwd_lpm_lookup_struct[socketid] == NULL)
        rte_exit(EXIT_FAILURE,
                 "Unable to create the l3fwd LPM table on socket %d\n",
                 socketid);

    /* populate the LPM table */
    for (i = 0; i < IPV6_L3FWD_LPM_NUM_ROUTES; i++) {
        /* skip unused ports */
        if ((1 << ipv6_l3fwd_lpm_route_array[i].if_out & enabled_port_mask) ==
            0)
            continue;

        ret = rte_lpm6_add(ipv6_l3fwd_lpm_lookup_struct[socketid],
                           (const struct rte_ipv6_addr*)(void*)ipv6_l3fwd_lpm_route_array[i].ip,
                           ipv6_l3fwd_lpm_route_array[i].depth,
                           ipv6_l3fwd_lpm_route_array[i].if_out);

        if (ret < 0) {
            rte_exit(
                EXIT_FAILURE,
                "Unable to add entry %u to the l3fwd LPM table on socket %d\n",
                i, socketid);
        }

        RTE_LOG(DEBUG, COMMON, "LPM: Adding route %s / %d (%d)\n",
                inet_ntop(AF_INET6, ipv6_l3fwd_lpm_route_array[i].ip, abuf,
                          sizeof(abuf)),
                ipv6_l3fwd_lpm_route_array[i].depth,
                ipv6_l3fwd_lpm_route_array[i].if_out);
    }
}

int lpm_check_ptype(int portid) {
    int i, ret;
    int ptype_l3_ipv4 = 0, ptype_l3_ipv6 = 0;
    uint32_t ptype_mask = RTE_PTYPE_L3_MASK;

    ret = rte_eth_dev_get_supported_ptypes(portid, ptype_mask, NULL, 0);
    if (ret <= 0) return 0;

    uint32_t ptypes[ret];

    ret = rte_eth_dev_get_supported_ptypes(portid, ptype_mask, ptypes, ret);
    for (i = 0; i < ret; ++i) {
        if (ptypes[i] & RTE_PTYPE_L3_IPV4) ptype_l3_ipv4 = 1;
        if (ptypes[i] & RTE_PTYPE_L3_IPV6) ptype_l3_ipv6 = 1;
    }

    if (ptype_l3_ipv4 == 0)
        RTE_LOG(INFO, COMMON, "port %d cannot parse RTE_PTYPE_L3_IPV4\n",
                portid);

    if (ptype_l3_ipv6 == 0)
        RTE_LOG(INFO, COMMON, "port %d cannot parse RTE_PTYPE_L3_IPV6\n",
                portid);

    if (ptype_l3_ipv4 && ptype_l3_ipv6) return 1;

    return 0;
}

static inline void lpm_parse_ptype(struct rte_mbuf* m) {
    struct rte_ether_hdr* eth_hdr;
    uint32_t packet_type = RTE_PTYPE_UNKNOWN;
    uint16_t ether_type;

    eth_hdr = rte_pktmbuf_mtod(m, struct rte_ether_hdr*);
    ether_type = eth_hdr->ether_type;
    if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))
        packet_type |= RTE_PTYPE_L3_IPV4_EXT_UNKNOWN;
    else if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV6))
        packet_type |= RTE_PTYPE_L3_IPV6_EXT_UNKNOWN;

    m->packet_type = packet_type;
}

uint16_t lpm_cb_parse_ptype(uint16_t port __rte_unused,
                            uint16_t queue __rte_unused,
                            struct rte_mbuf* pkts[], uint16_t nb_pkts,
                            uint16_t max_pkts __rte_unused,
                            void* user_param __rte_unused) {
    unsigned i;

    for (i = 0; i < nb_pkts; ++i) lpm_parse_ptype(pkts[i]);

    return nb_pkts;
}

/* Return ipv4/ipv6 lpm fwd lookup struct. */
void* lpm_get_ipv4_l3fwd_lookup_struct(const int socketid) {
    return ipv4_l3fwd_lpm_lookup_struct[socketid];
}

void* lpm_get_ipv6_l3fwd_lookup_struct(const int socketid) {
    return ipv6_l3fwd_lpm_lookup_struct[socketid];
}
