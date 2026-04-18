/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2016 Intel Corporation
 */

#include <cmdline_parse_etheraddr.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <rte_acl.h>
#include <rte_atomic.h>
#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_interrupts.h>
#include <rte_ip.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_mbuf.h>
#include <rte_memcpy.h>
#include <rte_memory.h>
#include <rte_mempool.h>
#include <rte_per_lcore.h>
#include <rte_prefetch.h>
#include <rte_random.h>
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

#define RTE_LOGTYPE_ACL RTE_LOGTYPE_USER2

#if RTE_LOG_DP_LEVEL >= RTE_LOG_DEBUG
#define L3FWDACL_DEBUG
#endif
#define DO_RFC_1812_CHECKS

/***********************start of ACL part******************************/
#ifdef DO_RFC_1812_CHECKS
static inline int is_valid_ipv4_pkt(struct rte_ipv4_hdr* pkt,
                                    uint32_t link_len);
#endif

#define MAX_ACL_RULE_NUM 100000
#define DEFAULT_MAX_CATEGORIES 1
#define L3FWD_ACL_IPV4_NAME "l3fwd-acl-ipv4"
#define L3FWD_ACL_IPV6_NAME "l3fwd-acl-ipv6"
#define ACL_LEAD_CHAR ('@')
#define ROUTE_LEAD_CHAR ('R')
#define COMMENT_LEAD_CHAR ('#')
#define OPTION_RULE_IPV4 "rule_ipv4"
#define OPTION_RULE_IPV6 "rule_ipv6"
#define OPTION_SCALAR "scalar"
#define ACL_DENY_SIGNATURE 0xf0000000
#define RTE_LOGTYPE_L3FWDACL RTE_LOGTYPE_USER3
#define uint32_t_to_char(ip, a, b, c, d)       \
    do {                                       \
        *a = (unsigned char)(ip >> 24 & 0xff); \
        *b = (unsigned char)(ip >> 16 & 0xff); \
        *c = (unsigned char)(ip >> 8 & 0xff);  \
        *d = (unsigned char)(ip & 0xff);       \
    } while (0)
#define OFF_ETHHEAD (sizeof(struct rte_ether_hdr))
#define OFF_IPV42PROTO (offsetof(struct rte_ipv4_hdr, next_proto_id))
#define OFF_IPV62PROTO (offsetof(struct rte_ipv6_hdr, proto))
#define MBUF_IPV4_2PROTO(m) \
    rte_pktmbuf_mtod_offset((m), uint8_t*, OFF_ETHHEAD + OFF_IPV42PROTO)
#define MBUF_IPV6_2PROTO(m) \
    rte_pktmbuf_mtod_offset((m), uint8_t*, OFF_ETHHEAD + OFF_IPV62PROTO)

#define GET_CB_FIELD(in, fd, base, lim, dlm)                              \
    do {                                                                  \
        unsigned long val;                                                \
        char* end;                                                        \
        errno = 0;                                                        \
        val = strtoul((in), &end, (base));                                \
        if (errno != 0 || end[0] != (dlm) || val > (lim)) return -EINVAL; \
        (fd) = (typeof(fd))val;                                           \
        (in) = end + 1;                                                   \
    } while (0)

/*
 * ACL rules should have higher priorities than route ones to ensure ACL rule
 * always be found when input packets have multi-matches in the database.
 * A exception case is performance measure, which can define route rules with
 * higher priority and route rules will always be returned in each lookup.
 * Reserve range from ACL_RULE_PRIORITY_MAX + 1 to
 * RTE_ACL_MAX_PRIORITY for route entries in performance measure
 */
#define ACL_RULE_PRIORITY_MAX 0x10000000

/*
 * Forward port info save in ACL lib starts from 1
 * since ACL assume 0 is invalid.
 * So, need add 1 when saving and minus 1 when forwarding packets.
 */
#define FWD_PORT_SHIFT 1

/*
 * Rule and trace formats definitions.
 */

enum {
    PROTO_FIELD_IPV4,
    SRC_FIELD_IPV4,
    DST_FIELD_IPV4,
    SRCP_FIELD_IPV4,
    DSTP_FIELD_IPV4,
    NUM_FIELDS_IPV4
};

/*
 * That effectively defines order of IPV4VLAN classifications:
 *  - PROTO
 *  - VLAN (TAG and DOMAIN)
 *  - SRC IP ADDRESS
 *  - DST IP ADDRESS
 *  - PORTS (SRC and DST)
 */
enum {
    RTE_ACL_IPV4VLAN_PROTO,
    RTE_ACL_IPV4VLAN_VLAN,
    RTE_ACL_IPV4VLAN_SRC,
    RTE_ACL_IPV4VLAN_DST,
    RTE_ACL_IPV4VLAN_PORTS,
    RTE_ACL_IPV4VLAN_NUM
};

struct rte_acl_field_def ipv4_defs[NUM_FIELDS_IPV4] = {
    {
        .type = RTE_ACL_FIELD_TYPE_BITMASK,
        .size = sizeof(uint8_t),
        .field_index = PROTO_FIELD_IPV4,
        .input_index = RTE_ACL_IPV4VLAN_PROTO,
        .offset = 0,
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = SRC_FIELD_IPV4,
        .input_index = RTE_ACL_IPV4VLAN_SRC,
        .offset = offsetof(struct rte_ipv4_hdr, src_addr) -
                  offsetof(struct rte_ipv4_hdr, next_proto_id),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = DST_FIELD_IPV4,
        .input_index = RTE_ACL_IPV4VLAN_DST,
        .offset = offsetof(struct rte_ipv4_hdr, dst_addr) -
                  offsetof(struct rte_ipv4_hdr, next_proto_id),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_RANGE,
        .size = sizeof(uint16_t),
        .field_index = SRCP_FIELD_IPV4,
        .input_index = RTE_ACL_IPV4VLAN_PORTS,
        .offset = sizeof(struct rte_ipv4_hdr) -
                  offsetof(struct rte_ipv4_hdr, next_proto_id),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_RANGE,
        .size = sizeof(uint16_t),
        .field_index = DSTP_FIELD_IPV4,
        .input_index = RTE_ACL_IPV4VLAN_PORTS,
        .offset = sizeof(struct rte_ipv4_hdr) -
                  offsetof(struct rte_ipv4_hdr, next_proto_id) +
                  sizeof(uint16_t),
    },
};

#define IPV6_ADDR_LEN 16
#define IPV6_ADDR_U16 (IPV6_ADDR_LEN / sizeof(uint16_t))
#define IPV6_ADDR_U32 (IPV6_ADDR_LEN / sizeof(uint32_t))

enum {
    PROTO_FIELD_IPV6,
    SRC1_FIELD_IPV6,
    SRC2_FIELD_IPV6,
    SRC3_FIELD_IPV6,
    SRC4_FIELD_IPV6,
    DST1_FIELD_IPV6,
    DST2_FIELD_IPV6,
    DST3_FIELD_IPV6,
    DST4_FIELD_IPV6,
    SRCP_FIELD_IPV6,
    DSTP_FIELD_IPV6,
    NUM_FIELDS_IPV6
};

struct rte_acl_field_def ipv6_defs[NUM_FIELDS_IPV6] = {
    {
        .type = RTE_ACL_FIELD_TYPE_BITMASK,
        .size = sizeof(uint8_t),
        .field_index = PROTO_FIELD_IPV6,
        .input_index = PROTO_FIELD_IPV6,
        .offset = 0,
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = SRC1_FIELD_IPV6,
        .input_index = SRC1_FIELD_IPV6,
        .offset = offsetof(struct rte_ipv6_hdr, src_addr) -
                  offsetof(struct rte_ipv6_hdr, proto),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = SRC2_FIELD_IPV6,
        .input_index = SRC2_FIELD_IPV6,
        .offset = offsetof(struct rte_ipv6_hdr, src_addr) -
                  offsetof(struct rte_ipv6_hdr, proto) + sizeof(uint32_t),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = SRC3_FIELD_IPV6,
        .input_index = SRC3_FIELD_IPV6,
        .offset = offsetof(struct rte_ipv6_hdr, src_addr) -
                  offsetof(struct rte_ipv6_hdr, proto) + 2 * sizeof(uint32_t),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = SRC4_FIELD_IPV6,
        .input_index = SRC4_FIELD_IPV6,
        .offset = offsetof(struct rte_ipv6_hdr, src_addr) -
                  offsetof(struct rte_ipv6_hdr, proto) + 3 * sizeof(uint32_t),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = DST1_FIELD_IPV6,
        .input_index = DST1_FIELD_IPV6,
        .offset = offsetof(struct rte_ipv6_hdr, dst_addr) -
                  offsetof(struct rte_ipv6_hdr, proto),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = DST2_FIELD_IPV6,
        .input_index = DST2_FIELD_IPV6,
        .offset = offsetof(struct rte_ipv6_hdr, dst_addr) -
                  offsetof(struct rte_ipv6_hdr, proto) + sizeof(uint32_t),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = DST3_FIELD_IPV6,
        .input_index = DST3_FIELD_IPV6,
        .offset = offsetof(struct rte_ipv6_hdr, dst_addr) -
                  offsetof(struct rte_ipv6_hdr, proto) + 2 * sizeof(uint32_t),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = DST4_FIELD_IPV6,
        .input_index = DST4_FIELD_IPV6,
        .offset = offsetof(struct rte_ipv6_hdr, dst_addr) -
                  offsetof(struct rte_ipv6_hdr, proto) + 3 * sizeof(uint32_t),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_RANGE,
        .size = sizeof(uint16_t),
        .field_index = SRCP_FIELD_IPV6,
        .input_index = SRCP_FIELD_IPV6,
        .offset =
            sizeof(struct rte_ipv6_hdr) - offsetof(struct rte_ipv6_hdr, proto),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_RANGE,
        .size = sizeof(uint16_t),
        .field_index = DSTP_FIELD_IPV6,
        .input_index = SRCP_FIELD_IPV6,
        .offset = sizeof(struct rte_ipv6_hdr) -
                  offsetof(struct rte_ipv6_hdr, proto) + sizeof(uint16_t),
    },
};

enum {
    CB_FLD_SRC_ADDR,
    CB_FLD_DST_ADDR,
    CB_FLD_SRC_PORT_LOW,
    CB_FLD_SRC_PORT_DLM,
    CB_FLD_SRC_PORT_HIGH,
    CB_FLD_DST_PORT_LOW,
    CB_FLD_DST_PORT_DLM,
    CB_FLD_DST_PORT_HIGH,
    CB_FLD_PROTO,
    CB_FLD_USERDATA,
    CB_FLD_NUM,
};

RTE_ACL_RULE_DEF(acl4_rule, RTE_DIM(ipv4_defs));
RTE_ACL_RULE_DEF(acl6_rule, RTE_DIM(ipv6_defs));

struct acl_search_t {
    const uint8_t* data_ipv4[MAX_PKT_BURST];
    struct rte_mbuf* m_ipv4[MAX_PKT_BURST];
    uint32_t res_ipv4[MAX_PKT_BURST];
    int num_ipv4;

    const uint8_t* data_ipv6[MAX_PKT_BURST];
    struct rte_mbuf* m_ipv6[MAX_PKT_BURST];
    uint32_t res_ipv6[MAX_PKT_BURST];
    int num_ipv6;
};

static struct {
    char mapped[NB_SOCKETS];
    struct rte_acl_ctx* acx_ipv4[NB_SOCKETS];
    struct rte_acl_ctx* acx_ipv6[NB_SOCKETS];
#ifdef L3FWDACL_DEBUG
    struct acl4_rule* rule_ipv4;
    struct acl6_rule* rule_ipv6;
#endif
} acl_config;

static struct {
    const char* rule_ipv4_name;
    const char* rule_ipv6_name;
    int scalar;
} parm_config;

const char cb_port_delim[] = ":";

static inline void print_one_ipv4_rule(struct acl4_rule* rule, int extra) {
    unsigned char a, b, c, d;

    uint32_t_to_char(rule->field[SRC_FIELD_IPV4].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, "%hhu.%hhu.%hhu.%hhu/%u ", a, b, c, d,
            rule->field[SRC_FIELD_IPV4].mask_range.u32);
    uint32_t_to_char(rule->field[DST_FIELD_IPV4].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, "%hhu.%hhu.%hhu.%hhu/%u ", a, b, c, d,
            rule->field[DST_FIELD_IPV4].mask_range.u32);
    RTE_LOG(INFO, ACL, "%hu : %hu %hu : %hu 0x%hhx/0x%hhx ",
            rule->field[SRCP_FIELD_IPV4].value.u16,
            rule->field[SRCP_FIELD_IPV4].mask_range.u16,
            rule->field[DSTP_FIELD_IPV4].value.u16,
            rule->field[DSTP_FIELD_IPV4].mask_range.u16,
            rule->field[PROTO_FIELD_IPV4].value.u8,
            rule->field[PROTO_FIELD_IPV4].mask_range.u8);
    if (extra)
        RTE_LOG(INFO, ACL, "0x%x-0x%x-0x%x ", rule->data.category_mask,
                rule->data.priority, rule->data.userdata);
}

static inline void print_one_ipv6_rule(struct acl6_rule* rule, int extra) {
    unsigned char a, b, c, d;

    uint32_t_to_char(rule->field[SRC1_FIELD_IPV6].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, "%.2x%.2x:%.2x%.2x", a, b, c, d);
    uint32_t_to_char(rule->field[SRC2_FIELD_IPV6].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, ":%.2x%.2x:%.2x%.2x", a, b, c, d);
    uint32_t_to_char(rule->field[SRC3_FIELD_IPV6].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, ":%.2x%.2x:%.2x%.2x", a, b, c, d);
    uint32_t_to_char(rule->field[SRC4_FIELD_IPV6].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, ":%.2x%.2x:%.2x%.2x/%u ", a, b, c, d,
            rule->field[SRC1_FIELD_IPV6].mask_range.u32 +
                rule->field[SRC2_FIELD_IPV6].mask_range.u32 +
                rule->field[SRC3_FIELD_IPV6].mask_range.u32 +
                rule->field[SRC4_FIELD_IPV6].mask_range.u32);

    uint32_t_to_char(rule->field[DST1_FIELD_IPV6].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, "%.2x%.2x:%.2x%.2x", a, b, c, d);
    uint32_t_to_char(rule->field[DST2_FIELD_IPV6].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, ":%.2x%.2x:%.2x%.2x", a, b, c, d);
    uint32_t_to_char(rule->field[DST3_FIELD_IPV6].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, ":%.2x%.2x:%.2x%.2x", a, b, c, d);
    uint32_t_to_char(rule->field[DST4_FIELD_IPV6].value.u32, &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, ":%.2x%.2x:%.2x%.2x/%u ", a, b, c, d,
            rule->field[DST1_FIELD_IPV6].mask_range.u32 +
                rule->field[DST2_FIELD_IPV6].mask_range.u32 +
                rule->field[DST3_FIELD_IPV6].mask_range.u32 +
                rule->field[DST4_FIELD_IPV6].mask_range.u32);

    RTE_LOG(INFO, ACL, "%hu : %hu %hu : %hu 0x%hhx/0x%hhx ",
            rule->field[SRCP_FIELD_IPV6].value.u16,
            rule->field[SRCP_FIELD_IPV6].mask_range.u16,
            rule->field[DSTP_FIELD_IPV6].value.u16,
            rule->field[DSTP_FIELD_IPV6].mask_range.u16,
            rule->field[PROTO_FIELD_IPV6].value.u8,
            rule->field[PROTO_FIELD_IPV6].mask_range.u8);
    if (extra)
        RTE_LOG(INFO, ACL, "0x%x-0x%x-0x%x ", rule->data.category_mask,
                rule->data.priority, rule->data.userdata);
}

/* Bypass comment and empty lines */
static inline int is_bypass_line(char* buff) {
    int i = 0;

    /* comment line */
    if (buff[0] == COMMENT_LEAD_CHAR) return 1;
    /* empty line */
    while (buff[i] != '\0') {
        if (!isspace(buff[i])) return 0;
        i++;
    }
    return 1;
}

#ifdef L3FWDACL_DEBUG
static inline void dump_acl4_rule(struct rte_mbuf* m, uint32_t sig) {
    uint32_t offset = sig & ~ACL_DENY_SIGNATURE;
    unsigned char a, b, c, d;
    struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(
        m, struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));

    uint32_t_to_char(rte_bswap32(ipv4_hdr->src_addr), &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, "Packet Src:%hhu.%hhu.%hhu.%hhu ", a, b, c, d);
    uint32_t_to_char(rte_bswap32(ipv4_hdr->dst_addr), &a, &b, &c, &d);
    RTE_LOG(INFO, ACL, "Dst:%hhu.%hhu.%hhu.%hhu ", a, b, c, d);

    RTE_LOG(INFO, ACL, "Src port:%hu,Dst port:%hu ",
            rte_bswap16(*(uint16_t*)(ipv4_hdr + 1)),
            rte_bswap16(*((uint16_t*)(ipv4_hdr + 1) + 1)));
    RTE_LOG(INFO, ACL, "hit ACL %d - ", offset);

    print_one_ipv4_rule(acl_config.rule_ipv4 + offset, 1);

    RTE_LOG(INFO, ACL, "\n\n");
}

static inline void dump_acl6_rule(struct rte_mbuf* m, uint32_t sig) {
    unsigned i;
    uint32_t offset = sig & ~ACL_DENY_SIGNATURE;
    struct rte_ipv6_hdr* ipv6_hdr = rte_pktmbuf_mtod_offset(
        m, struct rte_ipv6_hdr*, sizeof(struct rte_ether_hdr));

    RTE_LOG(INFO, ACL, "Packet Src");
    for (i = 0; i < RTE_DIM(ipv6_hdr->src_addr); i += sizeof(uint16_t))
        RTE_LOG(INFO, ACL, ":%.2x%.2x", ipv6_hdr->src_addr[i],
                ipv6_hdr->src_addr[i + 1]);

    RTE_LOG(INFO, ACL, "\nDst");
    for (i = 0; i < RTE_DIM(ipv6_hdr->dst_addr); i += sizeof(uint16_t))
        RTE_LOG(INFO, ACL, ":%.2x%.2x", ipv6_hdr->dst_addr[i],
                ipv6_hdr->dst_addr[i + 1]);

    RTE_LOG(INFO, ACL, "\nSrc port:%hu,Dst port:%hu ",
            rte_bswap16(*(uint16_t*)(ipv6_hdr + 1)),
            rte_bswap16(*((uint16_t*)(ipv6_hdr + 1) + 1)));
    RTE_LOG(INFO, ACL, "hit ACL %d - ", offset);

    print_one_ipv6_rule(acl_config.rule_ipv6 + offset, 1);

    RTE_LOG(INFO, ACL, "\n\n");
}
#endif /* L3FWDACL_DEBUG */

static inline void dump_ipv4_rules(struct acl4_rule* rule, int num, int extra) {
    int i;

    for (i = 0; i < num; i++, rule++) {
        RTE_LOG(INFO, ACL, "\t%d:", i + 1);
        print_one_ipv4_rule(rule, extra);
        RTE_LOG(INFO, ACL, "\n");
    }
}

static inline void dump_ipv6_rules(struct acl6_rule* rule, int num, int extra) {
    int i;

    for (i = 0; i < num; i++, rule++) {
        RTE_LOG(INFO, ACL, "\t%d:", i + 1);
        print_one_ipv6_rule(rule, extra);
        RTE_LOG(INFO, ACL, "\n");
    }
}

#ifdef DO_RFC_1812_CHECKS
static inline void prepare_one_packet(struct rte_mbuf** pkts_in,
                                      struct acl_search_t* acl, int index) {
    struct rte_ipv4_hdr* ipv4_hdr;
    struct rte_mbuf* pkt = pkts_in[index];

    if (RTE_ETH_IS_IPV4_HDR(pkt->packet_type)) {
        ipv4_hdr = rte_pktmbuf_mtod_offset(pkt, struct rte_ipv4_hdr*,
                                           sizeof(struct rte_ether_hdr));

        /* Check to make sure the packet is valid (RFC1812) */
        if (is_valid_ipv4_pkt(ipv4_hdr, pkt->pkt_len) >= 0) {
            /* Update time to live and header checksum */
            --(ipv4_hdr->time_to_live);
            ++(ipv4_hdr->hdr_checksum);

            /* Fill acl structure */
            acl->data_ipv4[acl->num_ipv4] = MBUF_IPV4_2PROTO(pkt);
            acl->m_ipv4[(acl->num_ipv4)++] = pkt;
        } else {
            /* Not a valid IPv4 packet */
            rte_pktmbuf_free(pkt);
        }
    } else if (RTE_ETH_IS_IPV6_HDR(pkt->packet_type)) {
        /* Fill acl structure */
        acl->data_ipv6[acl->num_ipv6] = MBUF_IPV6_2PROTO(pkt);
        acl->m_ipv6[(acl->num_ipv6)++] = pkt;
    } else {
        /* Unknown type, drop the packet */
        rte_pktmbuf_free(pkt);
    }
}

#else
static inline void prepare_one_packet(struct rte_mbuf** pkts_in,
                                      struct acl_search_t* acl, int index) {
    struct rte_mbuf* pkt = pkts_in[index];

    if (RTE_ETH_IS_IPV4_HDR(pkt->packet_type)) {
        /* Fill acl structure */
        acl->data_ipv4[acl->num_ipv4] = MBUF_IPV4_2PROTO(pkt);
        acl->m_ipv4[(acl->num_ipv4)++] = pkt;
    } else if (RTE_ETH_IS_IPV6_HDR(pkt->packet_type)) {
        /* Fill acl structure */
        acl->data_ipv6[acl->num_ipv6] = MBUF_IPV6_2PROTO(pkt);
        acl->m_ipv6[(acl->num_ipv6)++] = pkt;
    } else {
        /* Unknown type, drop the packet */
        rte_pktmbuf_free(pkt);
    }
}
#endif /* DO_RFC_1812_CHECKS */

static inline void prepare_acl_parameter(struct rte_mbuf** pkts_in,
                                         struct acl_search_t* acl, int nb_rx) {
    int i;

    acl->num_ipv4 = 0;
    acl->num_ipv6 = 0;

    /* Prefetch first packets */
    for (i = 0; i < PREFETCH_OFFSET && i < nb_rx; i++) {
        rte_prefetch0(rte_pktmbuf_mtod(pkts_in[i], void*));
    }

    for (i = 0; i < (nb_rx - PREFETCH_OFFSET); i++) {
        rte_prefetch0(rte_pktmbuf_mtod(pkts_in[i + PREFETCH_OFFSET], void*));
        prepare_one_packet(pkts_in, acl, i);
    }

    /* Process left packets */
    for (; i < nb_rx; i++) prepare_one_packet(pkts_in, acl, i);
}

static inline int send_one_packet(struct lcore_conf* conf, struct rte_mbuf* m,
                                  uint32_t res) {
    uint16_t port;
    if (likely((res & ACL_DENY_SIGNATURE) == 0 && res != 0)) {
        /* forward packets */
        port = (uint16_t)(res - FWD_PORT_SHIFT);
        mark_ether_addr(m, port);
        return send_packet(conf, m, (uint8_t)port);
    } else {
/* in the ACL list, drop it */
#ifdef L3FWDACL_DEBUG
        if ((res & ACL_DENY_SIGNATURE) != 0) {
            if (RTE_ETH_IS_IPV4_HDR(m->packet_type))
                dump_acl4_rule(m, res);
            else if (RTE_ETH_IS_IPV6_HDR(m->packet_type))
                dump_acl6_rule(m, res);
        }
#endif
        // rte_pktmbuf_free(m);
        mark_ether_addr(m, 0);
        return send_packet(conf, m, 0);
    }
}

static inline int send_packets(struct lcore_conf* conf, struct rte_mbuf** m,
                               uint32_t* res, int num) {
    int i;
    int sent = 0;
    /* Prefetch first packets */
    for (i = 0; i < PREFETCH_OFFSET && i < num; i++) {
        rte_prefetch0(rte_pktmbuf_mtod(m[i], void*));
    }

    for (i = 0; i < (num - PREFETCH_OFFSET); i++) {
        rte_prefetch0(rte_pktmbuf_mtod(m[i + PREFETCH_OFFSET], void*));
        sent += send_one_packet(conf, m[i], res[i]);
    }

    /* Process left packets */
    for (; i < num; i++) sent += send_one_packet(conf, m[i], res[i]);
    return sent;
}

/*
 * Parses IPV6 address, exepcts the following format:
 * XXXX:XXXX:XXXX:XXXX:XXXX:XXXX:XXXX:XXXX (where X - is a hexedecimal digit).
 */
static int parse_ipv6_addr(const char* in, const char** end,
                           uint32_t v[IPV6_ADDR_U32], char dlm) {
    uint32_t addr[IPV6_ADDR_U16];

    GET_CB_FIELD(in, addr[0], 16, UINT16_MAX, ':');
    GET_CB_FIELD(in, addr[1], 16, UINT16_MAX, ':');
    GET_CB_FIELD(in, addr[2], 16, UINT16_MAX, ':');
    GET_CB_FIELD(in, addr[3], 16, UINT16_MAX, ':');
    GET_CB_FIELD(in, addr[4], 16, UINT16_MAX, ':');
    GET_CB_FIELD(in, addr[5], 16, UINT16_MAX, ':');
    GET_CB_FIELD(in, addr[6], 16, UINT16_MAX, ':');
    GET_CB_FIELD(in, addr[7], 16, UINT16_MAX, dlm);

    *end = in;

    v[0] = (addr[0] << 16) + addr[1];
    v[1] = (addr[2] << 16) + addr[3];
    v[2] = (addr[4] << 16) + addr[5];
    v[3] = (addr[6] << 16) + addr[7];

    return 0;
}

static int parse_ipv6_net(const char* in, struct rte_acl_field field[4]) {
    int32_t rc;
    const char* mp;
    uint32_t i, m, v[4];
    const uint32_t nbu32 = sizeof(uint32_t) * CHAR_BIT;

    /* get address. */
    rc = parse_ipv6_addr(in, &mp, v, '/');
    if (rc != 0) return rc;

    /* get mask. */
    GET_CB_FIELD(mp, m, 0, CHAR_BIT * sizeof(v), 0);

    /* put all together. */
    for (i = 0; i != RTE_DIM(v); i++) {
        if (m >= (i + 1) * nbu32)
            field[i].mask_range.u32 = nbu32;
        else
            field[i].mask_range.u32 = m > (i * nbu32) ? m - (i * 32) : 0;

        field[i].value.u32 = v[i];
    }

    return 0;
}

static int parse_cb_ipv6_rule(char* str, struct rte_acl_rule* v,
                              int has_userdata) {
    int i, rc;
    char *s, *sp, *in[CB_FLD_NUM];
    static const char* dlm = " \t\n";
    int dim = has_userdata ? CB_FLD_NUM : CB_FLD_USERDATA;
    s = str;

    for (i = 0; i != dim; i++, s = NULL) {
        in[i] = strtok_r(s, dlm, &sp);
        if (in[i] == NULL) return -EINVAL;
    }

    rc = parse_ipv6_net(in[CB_FLD_SRC_ADDR], v->field + SRC1_FIELD_IPV6);
    if (rc != 0) {
        RTE_LOG(INFO, ACL, "failed to read source address/mask: %s\n",
                in[CB_FLD_SRC_ADDR]);
        return rc;
    }

    rc = parse_ipv6_net(in[CB_FLD_DST_ADDR], v->field + DST1_FIELD_IPV6);
    if (rc != 0) {
        RTE_LOG(INFO, ACL, "failed to read destination address/mask: %s\n",
                in[CB_FLD_DST_ADDR]);
        return rc;
    }

    /* source port. */
    GET_CB_FIELD(in[CB_FLD_SRC_PORT_LOW], v->field[SRCP_FIELD_IPV6].value.u16,
                 0, UINT16_MAX, 0);
    GET_CB_FIELD(in[CB_FLD_SRC_PORT_HIGH],
                 v->field[SRCP_FIELD_IPV6].mask_range.u16, 0, UINT16_MAX, 0);

    if (strncmp(in[CB_FLD_SRC_PORT_DLM], cb_port_delim,
                sizeof(cb_port_delim)) != 0)
        return -EINVAL;

    /* destination port. */
    GET_CB_FIELD(in[CB_FLD_DST_PORT_LOW], v->field[DSTP_FIELD_IPV6].value.u16,
                 0, UINT16_MAX, 0);
    GET_CB_FIELD(in[CB_FLD_DST_PORT_HIGH],
                 v->field[DSTP_FIELD_IPV6].mask_range.u16, 0, UINT16_MAX, 0);

    if (strncmp(in[CB_FLD_DST_PORT_DLM], cb_port_delim,
                sizeof(cb_port_delim)) != 0)
        return -EINVAL;

    if (v->field[SRCP_FIELD_IPV6].mask_range.u16 <
            v->field[SRCP_FIELD_IPV6].value.u16 ||
        v->field[DSTP_FIELD_IPV6].mask_range.u16 <
            v->field[DSTP_FIELD_IPV6].value.u16)
        return -EINVAL;

    GET_CB_FIELD(in[CB_FLD_PROTO], v->field[PROTO_FIELD_IPV6].value.u8, 0,
                 UINT8_MAX, '/');
    GET_CB_FIELD(in[CB_FLD_PROTO], v->field[PROTO_FIELD_IPV6].mask_range.u8, 0,
                 UINT8_MAX, 0);

    if (has_userdata)
        GET_CB_FIELD(in[CB_FLD_USERDATA], v->data.userdata, 0, UINT32_MAX, 0);

    return 0;
}

/*
 * Parse ClassBench rules file.
 * Expected format:
 * '@'<src_ipv4_addr>'/'<masklen> <space> \
 * <dst_ipv4_addr>'/'<masklen> <space> \
 * <src_port_low> <space> ":" <src_port_high> <space> \
 * <dst_port_low> <space> ":" <dst_port_high> <space> \
 * <proto>'/'<mask>
 */
static int parse_ipv4_net(const char* in, uint32_t* addr, uint32_t* mask_len) {
    uint8_t a, b, c, d, m;

    GET_CB_FIELD(in, a, 0, UINT8_MAX, '.');
    GET_CB_FIELD(in, b, 0, UINT8_MAX, '.');
    GET_CB_FIELD(in, c, 0, UINT8_MAX, '.');
    GET_CB_FIELD(in, d, 0, UINT8_MAX, '/');
    GET_CB_FIELD(in, m, 0, sizeof(uint32_t) * CHAR_BIT, 0);

    addr[0] = RTE_IPV4(a, b, c, d);
    mask_len[0] = m;

    return 0;
}

static int parse_cb_ipv4vlan_rule(char* str, struct rte_acl_rule* v,
                                  int has_userdata) {
    int i, rc;
    char *s, *sp, *in[CB_FLD_NUM];
    static const char* dlm = " \t\n";
    int dim = has_userdata ? CB_FLD_NUM : CB_FLD_USERDATA;
    s = str;

    for (i = 0; i != dim; i++, s = NULL) {
        in[i] = strtok_r(s, dlm, &sp);
        if (in[i] == NULL) return -EINVAL;
    }

    rc =
        parse_ipv4_net(in[CB_FLD_SRC_ADDR], &v->field[SRC_FIELD_IPV4].value.u32,
                       &v->field[SRC_FIELD_IPV4].mask_range.u32);
    if (rc != 0) {
        RTE_LOG(INFO, ACL, "failed to read source address/mask: %s\n",
                in[CB_FLD_SRC_ADDR]);
        return rc;
    }

    rc =
        parse_ipv4_net(in[CB_FLD_DST_ADDR], &v->field[DST_FIELD_IPV4].value.u32,
                       &v->field[DST_FIELD_IPV4].mask_range.u32);
    if (rc != 0) {
        RTE_LOG(INFO, ACL, "failed to read destination address/mask: %s\n",
                in[CB_FLD_DST_ADDR]);
        return rc;
    }

    GET_CB_FIELD(in[CB_FLD_SRC_PORT_LOW], v->field[SRCP_FIELD_IPV4].value.u16,
                 0, UINT16_MAX, 0);
    GET_CB_FIELD(in[CB_FLD_SRC_PORT_HIGH],
                 v->field[SRCP_FIELD_IPV4].mask_range.u16, 0, UINT16_MAX, 0);

    if (strncmp(in[CB_FLD_SRC_PORT_DLM], cb_port_delim,
                sizeof(cb_port_delim)) != 0)
        return -EINVAL;

    GET_CB_FIELD(in[CB_FLD_DST_PORT_LOW], v->field[DSTP_FIELD_IPV4].value.u16,
                 0, UINT16_MAX, 0);
    GET_CB_FIELD(in[CB_FLD_DST_PORT_HIGH],
                 v->field[DSTP_FIELD_IPV4].mask_range.u16, 0, UINT16_MAX, 0);

    if (strncmp(in[CB_FLD_DST_PORT_DLM], cb_port_delim,
                sizeof(cb_port_delim)) != 0)
        return -EINVAL;

    if (v->field[SRCP_FIELD_IPV4].mask_range.u16 <
            v->field[SRCP_FIELD_IPV4].value.u16 ||
        v->field[DSTP_FIELD_IPV4].mask_range.u16 <
            v->field[DSTP_FIELD_IPV4].value.u16)
        return -EINVAL;

    GET_CB_FIELD(in[CB_FLD_PROTO], v->field[PROTO_FIELD_IPV4].value.u8, 0,
                 UINT8_MAX, '/');
    GET_CB_FIELD(in[CB_FLD_PROTO], v->field[PROTO_FIELD_IPV4].mask_range.u8, 0,
                 UINT8_MAX, 0);

    if (has_userdata)
        GET_CB_FIELD(in[CB_FLD_USERDATA], v->data.userdata, 0, UINT32_MAX, 0);

    return 0;
}

static int add_rules(const char* rule_path, struct rte_acl_rule** proute_base,
                     unsigned int* proute_num, struct rte_acl_rule** pacl_base,
                     unsigned int* pacl_num, uint32_t rule_size,
                     int (*parser)(char*, struct rte_acl_rule*, int)) {
    uint8_t *acl_rules, *route_rules;
    struct rte_acl_rule* next;
    unsigned int acl_num = 0, route_num = 0, total_num = 0;
    unsigned int acl_cnt = 0, route_cnt = 0;
    char buff[LINE_MAX];
    FILE* fh = fopen(rule_path, "rb");
    unsigned int i = 0;
    int val;

    if (fh == NULL)
        rte_exit(EXIT_FAILURE, "%s: Open %s failed\n", __func__, rule_path);

    while ((fgets(buff, LINE_MAX, fh) != NULL)) {
        if (buff[0] == ROUTE_LEAD_CHAR)
            route_num++;
        else if (buff[0] == ACL_LEAD_CHAR)
            acl_num++;
    }

    if (0 == route_num)
        rte_exit(EXIT_FAILURE, "Not find any route entries in %s!\n",
                 rule_path);

    val = fseek(fh, 0, SEEK_SET);
    if (val < 0) {
        rte_exit(EXIT_FAILURE, "%s: File seek operation failed\n", __func__);
    }

    acl_rules = calloc(acl_num, rule_size);

    if (NULL == acl_rules)
        rte_exit(EXIT_FAILURE, "%s: failed to malloc memory\n", __func__);

    route_rules = calloc(route_num, rule_size);

    if (NULL == route_rules)
        rte_exit(EXIT_FAILURE, "%s: failed to malloc memory\n", __func__);

    i = 0;
    while (fgets(buff, LINE_MAX, fh) != NULL) {
        i++;

        if (is_bypass_line(buff)) continue;

        char s = buff[0];

        /* Route entry */
        if (s == ROUTE_LEAD_CHAR)
            next = (struct rte_acl_rule*)(route_rules + route_cnt * rule_size);

        /* ACL entry */
        else if (s == ACL_LEAD_CHAR)
            next = (struct rte_acl_rule*)(acl_rules + acl_cnt * rule_size);

        /* Illegal line */
        else
            rte_exit(EXIT_FAILURE,
                     "%s Line %u: should start with leading "
                     "char %c or %c\n",
                     rule_path, i, ROUTE_LEAD_CHAR, ACL_LEAD_CHAR);

        if (parser(buff + 1, next, s == ROUTE_LEAD_CHAR) != 0)
            rte_exit(EXIT_FAILURE, "%s Line %u: parse rules error\n", rule_path,
                     i);

        if (s == ROUTE_LEAD_CHAR) {
            /* Check the forwarding port number */
            if ((enabled_port_mask & (1 << next->data.userdata)) == 0)
                rte_exit(EXIT_FAILURE, "%s Line %u: fwd number illegal:%u\n",
                         rule_path, i, next->data.userdata);
            next->data.userdata += FWD_PORT_SHIFT;
            route_cnt++;
        } else {
            next->data.userdata = ACL_DENY_SIGNATURE + acl_cnt;
            acl_cnt++;
        }

        next->data.priority = RTE_ACL_MAX_PRIORITY - total_num;
        next->data.category_mask = -1;
        total_num++;
    }

    fclose(fh);

    *pacl_base = (struct rte_acl_rule*)acl_rules;
    *pacl_num = acl_num;
    *proute_base = (struct rte_acl_rule*)route_rules;
    *proute_num = route_cnt;

    return 0;
}

static void dump_acl_config(void) {
    RTE_LOG(INFO, ACL, "ACL option are:\n");
    RTE_LOG(INFO, ACL, OPTION_RULE_IPV4 ": %s\n", parm_config.rule_ipv4_name);
    RTE_LOG(INFO, ACL, OPTION_RULE_IPV6 ": %s\n", parm_config.rule_ipv6_name);
    RTE_LOG(INFO, ACL, OPTION_SCALAR ": %d\n", parm_config.scalar);
}

static int check_acl_config(void) {
    if (parm_config.rule_ipv4_name == NULL) {
        RTE_LOG(INFO, ACL, "ACL IPv4 rule file not specified\n");
        return -1;
    } else if (parm_config.rule_ipv6_name == NULL) {
        RTE_LOG(INFO, ACL, "ACL IPv6 rule file not specified\n");
        return -1;
    }

    return 0;
}

static struct rte_acl_ctx* setup_acl(struct rte_acl_rule* route_base,
                                     struct rte_acl_rule* acl_base,
                                     unsigned int route_num,
                                     unsigned int acl_num, int ipv6,
                                     int socketid) {
    char name[PATH_MAX];
    struct rte_acl_param acl_param;
    struct rte_acl_config acl_build_param;
    struct rte_acl_ctx* context;
    int dim = ipv6 ? RTE_DIM(ipv6_defs) : RTE_DIM(ipv4_defs);

    /* Create ACL contexts */
    snprintf(name, sizeof(name), "%s%d",
             ipv6 ? L3FWD_ACL_IPV6_NAME : L3FWD_ACL_IPV4_NAME, socketid);

    acl_param.name = name;
    acl_param.socket_id = socketid;
    acl_param.rule_size = RTE_ACL_RULE_SZ(dim);
    acl_param.max_rule_num = MAX_ACL_RULE_NUM;

    if ((context = rte_acl_create(&acl_param)) == NULL)
        rte_exit(EXIT_FAILURE, "Failed to create ACL context\n");

    if (parm_config.scalar &&
        rte_acl_set_ctx_classify(context, RTE_ACL_CLASSIFY_SCALAR) != 0)
        rte_exit(EXIT_FAILURE,
                 "Failed to setup classify method for  ACL context\n");

    if (rte_acl_add_rules(context, route_base, route_num) < 0)
        rte_exit(EXIT_FAILURE, "add rules failed\n");

    if (rte_acl_add_rules(context, acl_base, acl_num) < 0)
        rte_exit(EXIT_FAILURE, "add rules failed\n");

    /* Perform builds */
    memset(&acl_build_param, 0, sizeof(acl_build_param));

    acl_build_param.num_categories = DEFAULT_MAX_CATEGORIES;
    acl_build_param.num_fields = dim;
    memcpy(&acl_build_param.defs, ipv6 ? ipv6_defs : ipv4_defs,
           ipv6 ? sizeof(ipv6_defs) : sizeof(ipv4_defs));

    if (rte_acl_build(context, &acl_build_param) != 0)
        rte_exit(EXIT_FAILURE, "Failed to build ACL trie\n");

    rte_acl_dump(context);

    return context;
}

int app_acl_init(void) {
    unsigned lcore_id;
    unsigned int i;
    int socketid;
    struct rte_acl_rule *acl_base_ipv4, *route_base_ipv4, *acl_base_ipv6,
        *route_base_ipv6;
    unsigned int acl_num_ipv4 = 0, route_num_ipv4 = 0, acl_num_ipv6 = 0,
                 route_num_ipv6 = 0;

    if (check_acl_config() != 0)
        rte_exit(EXIT_FAILURE, "Failed to get valid ACL options\n");

    dump_acl_config();

    /* Load  rules from the input file */
    if (add_rules(parm_config.rule_ipv4_name, &route_base_ipv4, &route_num_ipv4,
                  &acl_base_ipv4, &acl_num_ipv4, sizeof(struct acl4_rule),
                  &parse_cb_ipv4vlan_rule) < 0)
        rte_exit(EXIT_FAILURE, "Failed to add rules\n");

    RTE_LOG(INFO, ACL, "IPv4 Route entries %u:\n", route_num_ipv4);
    dump_ipv4_rules((struct acl4_rule*)route_base_ipv4, route_num_ipv4, 1);

    RTE_LOG(INFO, ACL, "IPv4 ACL entries %u:\n", acl_num_ipv4);
    dump_ipv4_rules((struct acl4_rule*)acl_base_ipv4, acl_num_ipv4, 1);

    if (add_rules(parm_config.rule_ipv6_name, &route_base_ipv6, &route_num_ipv6,
                  &acl_base_ipv6, &acl_num_ipv6, sizeof(struct acl6_rule),
                  &parse_cb_ipv6_rule) < 0)
        rte_exit(EXIT_FAILURE, "Failed to add rules\n");

    RTE_LOG(INFO, ACL, "IPv6 Route entries %u:\n", route_num_ipv6);
    dump_ipv6_rules((struct acl6_rule*)route_base_ipv6, route_num_ipv6, 1);

    RTE_LOG(INFO, ACL, "IPv6 ACL entries %u:\n", acl_num_ipv6);
    dump_ipv6_rules((struct acl6_rule*)acl_base_ipv6, acl_num_ipv6, 1);

    memset(&acl_config, 0, sizeof(acl_config));

    /* Check sockets a context should be created on */
    if (!numa_on)
        acl_config.mapped[0] = 1;
    else {
        for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
            if (rte_lcore_is_enabled(lcore_id) == 0) continue;

            socketid = rte_lcore_to_socket_id(lcore_id);
            if (socketid >= NB_SOCKETS) {
                RTE_LOG(INFO, ACL,
                        "Socket %d of lcore %u is out "
                        "of range %d\n",
                        socketid, lcore_id, NB_SOCKETS);
                free(route_base_ipv4);
                free(route_base_ipv6);
                free(acl_base_ipv4);
                free(acl_base_ipv6);
                return -1;
            }

            acl_config.mapped[socketid] = 1;
        }
    }

    for (i = 0; i < NB_SOCKETS; i++) {
        if (acl_config.mapped[i]) {
            acl_config.acx_ipv4[i] =
                setup_acl(route_base_ipv4, acl_base_ipv4, route_num_ipv4,
                          acl_num_ipv4, 0, i);

            acl_config.acx_ipv6[i] =
                setup_acl(route_base_ipv6, acl_base_ipv6, route_num_ipv6,
                          acl_num_ipv6, 1, i);
        }
    }

    free(route_base_ipv4);
    free(route_base_ipv6);

#ifdef L3FWDACL_DEBUG
    acl_config.rule_ipv4 = (struct acl4_rule*)acl_base_ipv4;
    acl_config.rule_ipv6 = (struct acl6_rule*)acl_base_ipv6;
#else
    free(acl_base_ipv4);
    free(acl_base_ipv6);
#endif

    return 0;
}

/***********************end of ACL part******************************/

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
#endif

/* display usage */
static void print_usage(const char* prgname) {
    printf(
        "%s [EAL options] -- -p PORTMASK -P"
        "--" OPTION_RULE_IPV4
        "=FILE"
        "--" OPTION_RULE_IPV6
        "=FILE"
        "  --" OPTION_RULE_IPV4
        "=FILE: specify the ipv4 rules entries "
        "file. "
        "Each rule occupy one line. "
        "2 kinds of rules are supported. "
        "One is ACL entry at while line leads with character '%c', "
        "another is route entry at while line leads with "
        "character '%c'.\n"
        "  --" OPTION_RULE_IPV6
        "=FILE: specify the ipv6 rules "
        "entries file.\n"
        "  --" OPTION_SCALAR ": Use scalar function to do lookup\n",
        prgname, ACL_LEAD_CHAR, ROUTE_LEAD_CHAR);
}

/* Parse the argument given in the command line of the application */
static int parse_args(int argc, char** argv) {
    int opt, ret;
    char** argvopt;
    int option_index;
    char* prgname = argv[0];
    static struct option lgopts[] = {{OPTION_RULE_IPV4, 1, 0, 0},
                                     {OPTION_RULE_IPV6, 1, 0, 0},
                                     {OPTION_SCALAR, 0, 0, 0},
                                     {NULL, 0, 0, 0}};

    argvopt = argv;

    while ((opt = getopt_long(argc, argvopt, "", lgopts, &option_index)) !=
           EOF) {
        switch (opt) {
            /* long options */
            case 0:
                if (!strncmp(lgopts[option_index].name, OPTION_RULE_IPV4,
                             sizeof(OPTION_RULE_IPV4)))
                    parm_config.rule_ipv4_name = optarg;

                if (!strncmp(lgopts[option_index].name, OPTION_RULE_IPV6,
                             sizeof(OPTION_RULE_IPV6))) {
                    parm_config.rule_ipv6_name = optarg;
                }
                if (!strncmp(lgopts[option_index].name, OPTION_SCALAR,
                             sizeof(OPTION_SCALAR)))
                    parm_config.scalar = 1;

                break;

            default:
                print_usage(prgname);
                return -1;
        }
    }

    if (optind >= 0) argv[optind - 1] = prgname;

    ret = optind - 1;
    optind = 1; /* reset getopt lib */
    return ret;
}

int acl_classify(struct rte_mbuf** pkts, uint32_t nb_rx,
                 __rte_unused uint16_t port, struct lcore_conf* qconf) {
    struct acl_search_t acl_search;
    unsigned socketid = qconf->socket_id;
    int sent = 0;

    prepare_acl_parameter(pkts, &acl_search, nb_rx);

    if (acl_search.num_ipv4) {
        rte_acl_classify(acl_config.acx_ipv4[socketid], acl_search.data_ipv4,
                         acl_search.res_ipv4, acl_search.num_ipv4,
                         DEFAULT_MAX_CATEGORIES);

        sent += send_packets(qconf, acl_search.m_ipv4, acl_search.res_ipv4,
                             acl_search.num_ipv4);
    }

    if (acl_search.num_ipv6) {
        rte_acl_classify(acl_config.acx_ipv6[socketid], acl_search.data_ipv6,
                         acl_search.res_ipv6, acl_search.num_ipv6,
                         DEFAULT_MAX_CATEGORIES);

        sent += send_packets(qconf, acl_search.m_ipv6, acl_search.res_ipv6,
                             acl_search.num_ipv6);
    }
    return sent;
}

struct nf_op_t nf_op = {.parser = parse_args,
                        .init = app_acl_init,
                        .func = acl_classify,
                        .drain = drain_all_tx_buffers};

int main(int argc, char** argv) { nf_run(argc, argv); }