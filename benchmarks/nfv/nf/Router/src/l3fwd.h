/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2016 Intel Corporation
 */

#ifndef __L3_FWD_H__
#define __L3_FWD_H__

#include <rte_vect.h>

#include "common.h"

#define DO_RFC_1812_CHECKS

#define RTE_LOGTYPE_L3FWD RTE_LOGTYPE_USER1

#if !defined(NO_HASH_MULTI_LOOKUP) && defined(RTE_MACHINE_CPUFLAG_NEON)
#define NO_HASH_MULTI_LOOKUP 1
#endif

/* Used to mark destination port as 'invalid'. */
#define BAD_PORT ((uint16_t)-1)

/* replace first 12B of the ethernet header. */
#define MASK_ETH 0x3f

/* Hash parameters. */
#ifdef RTE_ARCH_64
/* default to 4 million hash entries (approx) */
#define L3FWD_HASH_ENTRIES (1024 * 1024 * 4)
#else
/* 32-bit has less address-space for hugepage memory, limit to 1M entries */
#define L3FWD_HASH_ENTRIES (1024 * 1024 * 1)
#endif
#define HASH_ENTRY_NUMBER_DEFAULT 4

struct ipv4_l3fwd_lpm_route {
    uint32_t ip;
    uint8_t depth;
    uint8_t if_out;
};

struct ipv6_l3fwd_lpm_route {
    uint8_t ip[16];
    uint8_t depth;
    uint8_t if_out;
}; 

struct lcore_l3fwd_conf {
    void* ipv4_lookup_struct;
    void* ipv6_lookup_struct;
    struct lcore_conf* qconf;
} __rte_cache_aligned;

/* Used only in exact match mode. */
extern int ipv6; /**< ipv6 is false by default. */
extern uint32_t hash_entry_number;

extern xmm_t val_eth[RTE_MAX_ETHPORTS];

extern struct lcore_l3fwd_conf lcore_l3fwd_conf[RTE_MAX_LCORE];

#ifdef DO_RFC_1812_CHECKS
static inline int is_valid_ipv4_pkt(struct rte_ipv4_hdr* pkt,
                                    uint32_t link_len) {
    /* From http://www.rfc-editor.org/rfc/rfc1812.txt section 5.2.2 */
    /*
     * 1. The packet length reported by the Link Layer must be large
     * enough to hold the minimum length legal IP datagram (20 bytes).
     */
    if (link_len < sizeof(struct rte_ipv4_hdr)) return -1;

    /* 2. The IP checksum must be correct. */
    /* this is checked in H/W */

    /*
     * 3. The IP version number must be 4. If the version number is not 4
     * then the packet may be another version of IP, such as IPng or
     * ST-II.
     */
    if (((pkt->version_ihl) >> 4) != 4) return -3;
    /*
     * 4. The IP header length field must be large enough to hold the
     * minimum length legal IP datagram (20 bytes = 5 words).
     */
    if ((pkt->version_ihl & 0xf) < 5) return -4;

    /*
     * 5. The IP total length field must be large enough to hold the IP
     * datagram header, whose length is specified in the IP header length
     * field.
     */
    if (rte_cpu_to_be_16(pkt->total_length) < sizeof(struct rte_ipv4_hdr))
        return -5;

    return 0;
}
#endif /* DO_RFC_1812_CHECKS */

/* Function pointers for LPM or EM functionality. */
void setup_lpm(const int socketid);

void setup_hash(const int socketid);

int em_check_ptype(int portid);

int lpm_check_ptype(int portid);

uint16_t em_cb_parse_ptype(uint16_t port, uint16_t queue,
                           struct rte_mbuf* pkts[], uint16_t nb_pkts,
                           uint16_t max_pkts, void* user_param);

uint16_t lpm_cb_parse_ptype(uint16_t port, uint16_t queue,
                            struct rte_mbuf* pkts[], uint16_t nb_pkts,
                            uint16_t max_pkts, void* user_param);

int em_main_func(struct rte_mbuf** pkts_burst, uint32_t nb_rx, uint16_t port_id,
                 struct lcore_conf* qconf);

int lpm_main_func(struct rte_mbuf** pkts_burst, uint32_t nb_rx,
                  uint16_t port_id, struct lcore_conf* qconf);

/* Return ipv4/ipv6 fwd lookup struct for LPM or EM. */
void* em_get_ipv4_l3fwd_lookup_struct(const int socketid);

void* em_get_ipv6_l3fwd_lookup_struct(const int socketid);

void* lpm_get_ipv4_l3fwd_lookup_struct(const int socketid);

void* lpm_get_ipv6_l3fwd_lookup_struct(const int socketid);

#endif /* __L3_FWD_H__ */
