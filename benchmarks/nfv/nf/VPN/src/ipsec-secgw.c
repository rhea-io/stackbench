/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016 Intel Corporation
 */

#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/types.h>

#include <rte_acl.h>
#include <rte_atomic.h>
#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_cryptodev.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_ip6.h>
#include <rte_hash.h>
#include <rte_interrupts.h>
#include <rte_jhash.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_lpm.h>
#include <rte_lpm6.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_per_lcore.h>
#include <rte_prefetch.h>
#include <rte_random.h>
#include <rte_security.h>

#include "common.h"
#include "ipsec.h"
#include "parser.h"

#define RTE_LOGTYPE_IPSEC RTE_LOGTYPE_USER1

#define NB_MBUF (32000)

#define CDEV_QUEUE_DESC 2048
#define CDEV_MAP_ENTRIES 16384
#define CDEV_MP_NB_OBJS 1024
#define CDEV_MP_CACHE_SZ 64
#define MAX_QUEUE_PAIRS 1

#define UNPROTECTED_PORT(portid) (unprotected_port_mask & (1 << portid))

#if RTE_BYTE_ORDER != RTE_LITTLE_ENDIAN
#define __BYTES_TO_UINT64(a, b, c, d, e, f, g, h)                  \
    (((uint64_t)((a)&0xff) << 56) | ((uint64_t)((b)&0xff) << 48) | \
     ((uint64_t)((c)&0xff) << 40) | ((uint64_t)((d)&0xff) << 32) | \
     ((uint64_t)((e)&0xff) << 24) | ((uint64_t)((f)&0xff) << 16) | \
     ((uint64_t)((g)&0xff) << 8) | ((uint64_t)(h)&0xff))
#else
#define __BYTES_TO_UINT64(a, b, c, d, e, f, g, h)                  \
    (((uint64_t)((h)&0xff) << 56) | ((uint64_t)((g)&0xff) << 48) | \
     ((uint64_t)((f)&0xff) << 40) | ((uint64_t)((e)&0xff) << 32) | \
     ((uint64_t)((d)&0xff) << 24) | ((uint64_t)((c)&0xff) << 16) | \
     ((uint64_t)((b)&0xff) << 8) | ((uint64_t)(a)&0xff))
#endif
#define ETHADDR(a, b, c, d, e, f) (__BYTES_TO_UINT64(a, b, c, d, e, f, 0, 0))

#define ETHADDR_TO_UINT64(addr)                                     \
    __BYTES_TO_UINT64((addr)->addr_bytes[0], (addr)->addr_bytes[1], \
                      (addr)->addr_bytes[2], (addr)->addr_bytes[3], \
                      (addr)->addr_bytes[4], (addr)->addr_bytes[5], 0, 0)

#define CMD_LINE_OPT_SINGLE_SA "single-sa"
#define CMD_LINE_OPT_CRYPTODEV_MASK "cryptodev_mask"
#define CMD_LINE_OPT_RX_OFFLOAD "rxoffload"
#define CMD_LINE_OPT_TX_OFFLOAD "txoffload"

enum {
    /* long options mapped to a short option */

    /* first long only option value must be >= 256, so that we won't
     * conflict with short options
     */
    CMD_LINE_OPT_MIN_NUM = 256,
    CMD_LINE_OPT_SINGLE_SA_NUM,
    CMD_LINE_OPT_CRYPTODEV_MASK_NUM,
    CMD_LINE_OPT_RX_OFFLOAD_NUM,
    CMD_LINE_OPT_TX_OFFLOAD_NUM,
};

static const struct option lgopts[] = {
    {CMD_LINE_OPT_SINGLE_SA, 1, 0, CMD_LINE_OPT_SINGLE_SA_NUM},
    {CMD_LINE_OPT_CRYPTODEV_MASK, 1, 0, CMD_LINE_OPT_CRYPTODEV_MASK_NUM},
    {CMD_LINE_OPT_RX_OFFLOAD, 1, 0, CMD_LINE_OPT_RX_OFFLOAD_NUM},
    {CMD_LINE_OPT_TX_OFFLOAD, 1, 0, CMD_LINE_OPT_TX_OFFLOAD_NUM},
    {NULL, 0, 0, 0}};

/* mask of enabled ports */
static uint64_t enabled_cryptodev_mask = UINT64_MAX;
static uint32_t unprotected_port_mask;
static uint32_t single_sa;
static uint32_t single_sa_idx;

/*
 * RX/TX HW offload capabilities to enable/use on ethernet ports.
 * By default all capabilities are enabled.
 */
static uint64_t dev_rx_offload = UINT64_MAX;
static uint64_t dev_tx_offload = UINT64_MAX;

/* application wide librte_ipsec/SA parameters */
struct app_sa_prm app_sa_prm = {};

static struct rte_hash* cdev_map_in;
static struct rte_hash* cdev_map_out;

struct lcore_ipsec_conf {
    struct ipsec_ctx inbound;
    struct ipsec_ctx outbound;
    struct rt_ctx* rt4_ctx;
    struct rt_ctx* rt6_ctx;
    struct lcore_conf* qconf;
} __rte_cache_aligned;

static struct lcore_ipsec_conf lcore_ipsec_conf[RTE_MAX_LCORE];

static struct socket_ctx socket_ctx[NB_SOCKETS];

static inline void prepare_one_packet(struct rte_mbuf* pkt,
                                      struct ipsec_traffic* t) {
    uint8_t* nlp;
    struct rte_ether_hdr* eth;

    eth = rte_pktmbuf_mtod(pkt, struct rte_ether_hdr*);
    if (eth->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
        nlp = (uint8_t*)rte_pktmbuf_adj(pkt, RTE_ETHER_HDR_LEN);
        nlp = RTE_PTR_ADD(nlp, offsetof(struct ip, ip_p));
        if (*nlp == IPPROTO_ESP)
            t->ipsec.pkts[(t->ipsec.num)++] = pkt;
        else {
            t->ip4.data[t->ip4.num] = nlp;
            t->ip4.pkts[(t->ip4.num)++] = pkt;
        }
        pkt->l2_len = 0;
        pkt->l3_len = sizeof(struct ip);
    } else if (eth->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV6)) {
        nlp = (uint8_t*)rte_pktmbuf_adj(pkt, RTE_ETHER_HDR_LEN);
        nlp = RTE_PTR_ADD(nlp, offsetof(struct ip6_hdr, ip6_nxt));
        if (*nlp == IPPROTO_ESP)
            t->ipsec.pkts[(t->ipsec.num)++] = pkt;
        else {
            t->ip6.data[t->ip6.num] = nlp;
            t->ip6.pkts[(t->ip6.num)++] = pkt;
        }
        pkt->l2_len = 0;
        pkt->l3_len = sizeof(struct ip6_hdr);
    } else {
        /* Unknown/Unsupported type, drop the packet */
        rte_pktmbuf_free(pkt);
    }

    /* Check if the packet has been processed inline. For inline protocol
     * processed packets, the metadata in the mbuf can be used to identify
     * the security processing done on the packet. The metadata will be
     * used to retrieve the application registered userdata associated
     * with the security session.
     */

    if (pkt->ol_flags & RTE_MBUF_F_RX_SEC_OFFLOAD) {
        struct ipsec_sa* sa;
        struct ipsec_mbuf_metadata* priv;

        sa = *(struct ipsec_sa**)rte_security_dynfield(pkt);
        if (sa == NULL) return;

        priv = get_priv(pkt);
        priv->sa = sa;
    }
}

static inline void prepare_traffic(struct rte_mbuf** pkts,
                                   struct ipsec_traffic* t, uint16_t nb_pkts) {
    int32_t i;

    t->ipsec.num = 0;
    t->ip4.num = 0;
    t->ip6.num = 0;

    for (i = 0; i < (nb_pkts - PREFETCH_OFFSET); i++) {
        rte_prefetch0(rte_pktmbuf_mtod(pkts[i + PREFETCH_OFFSET], void*));
        prepare_one_packet(pkts[i], t);
    }
    /* Process left packets */
    for (; i < nb_pkts; i++) prepare_one_packet(pkts[i], t);
}

static inline void prepare_tx_pkt(struct rte_mbuf* pkt,
                                  const struct lcore_ipsec_conf* qconf) {
    struct ip* ip;
    struct rte_ether_hdr* ethhdr;

    ip = rte_pktmbuf_mtod(pkt, struct ip*);

    ethhdr = (struct rte_ether_hdr*)rte_pktmbuf_prepend(pkt, RTE_ETHER_HDR_LEN);

    if (ip->ip_v == IPVERSION) {
        pkt->ol_flags |= qconf->outbound.ipv4_offloads;
        pkt->l3_len = sizeof(struct ip);
        pkt->l2_len = RTE_ETHER_HDR_LEN;

        ip->ip_sum = 0;

        /* calculate IPv4 cksum in SW */
        if ((pkt->ol_flags & RTE_MBUF_F_TX_IP_CKSUM) == 0)
            ip->ip_sum = rte_ipv4_cksum((struct rte_ipv4_hdr*)ip);

        ethhdr->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
    } else {
        pkt->ol_flags |= qconf->outbound.ipv6_offloads;
        pkt->l3_len = sizeof(struct rte_ipv6_hdr);
        pkt->l2_len = RTE_ETHER_HDR_LEN;

        ethhdr->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV6);
    }
}

static inline void inbound_sp_sa(struct sp_ctx* sp, struct sa_ctx* sa,
                                 struct traffic_type* ip, uint16_t lim) {
    struct rte_mbuf* m;
    uint32_t i, j, res, sa_idx;

    if (ip->num == 0 || sp == NULL) return;

    rte_acl_classify((struct rte_acl_ctx*)sp, ip->data, ip->res, ip->num,
                     DEFAULT_MAX_CATEGORIES);

    j = 0;
    for (i = 0; i < ip->num; i++) {
        m = ip->pkts[i];
        res = ip->res[i];
        if (res == BYPASS) {
            ip->pkts[j++] = m;
            continue;
        }
        if (res == DISCARD) {
            rte_pktmbuf_free(m);
            continue;
        }

        /* Only check SPI match for processed IPSec packets */
        if (i < lim && ((m->ol_flags & RTE_MBUF_F_RX_SEC_OFFLOAD) == 0)) {
            rte_pktmbuf_free(m);
            continue;
        }

        sa_idx = SPI2IDX(res);
        if (!inbound_sa_check(sa, m, sa_idx)) {
            rte_pktmbuf_free(m);
            continue;
        }
        ip->pkts[j++] = m;
    }
    ip->num = j;
}

static inline void process_pkts_inbound(struct ipsec_ctx* ipsec_ctx,
                                        struct ipsec_traffic* traffic) {
    uint16_t n_ip4, n_ip6;

    n_ip4 = traffic->ip4.num;
    n_ip6 = traffic->ip6.num;

    inbound_sa_lookup(ipsec_ctx->sa_ctx, traffic->ipsec.pkts,
                      traffic->ipsec.saptr, traffic->ipsec.num);
    ipsec_process(ipsec_ctx, traffic);

    inbound_sp_sa(ipsec_ctx->sp4_ctx, ipsec_ctx->sa_ctx, &traffic->ip4, n_ip4);

    inbound_sp_sa(ipsec_ctx->sp6_ctx, ipsec_ctx->sa_ctx, &traffic->ip6, n_ip6);
}

static inline void outbound_sp(struct sp_ctx* sp, struct traffic_type* ip,
                               struct traffic_type* ipsec) {
    struct rte_mbuf* m;
    uint32_t i, j, sa_idx;

    if (ip->num == 0 || sp == NULL) return;

    rte_acl_classify((struct rte_acl_ctx*)sp, ip->data, ip->res, ip->num,
                     DEFAULT_MAX_CATEGORIES);

    j = 0;
    for (i = 0; i < ip->num; i++) {
        m = ip->pkts[i];
        sa_idx = SPI2IDX(ip->res[i]);
        if (ip->res[i] == DISCARD)
            rte_pktmbuf_free(m);
        else if (ip->res[i] == BYPASS)
            ip->pkts[j++] = m;
        else {
            ipsec->res[ipsec->num] = sa_idx;
            ipsec->pkts[ipsec->num++] = m;
        }
    }
    ip->num = j;
}

static inline void process_pkts_outbound(struct ipsec_ctx* ipsec_ctx,
                                         struct ipsec_traffic* traffic) {
    uint16_t i;

    /* Drop any IPsec traffic from protected ports */
    for (i = 0; i < traffic->ipsec.num; i++)
        rte_pktmbuf_free(traffic->ipsec.pkts[i]);

    traffic->ipsec.num = 0;

    outbound_sp(ipsec_ctx->sp4_ctx, &traffic->ip4, &traffic->ipsec);

    outbound_sp(ipsec_ctx->sp6_ctx, &traffic->ip6, &traffic->ipsec);

    outbound_sa_lookup(ipsec_ctx->sa_ctx, traffic->ipsec.res,
                       traffic->ipsec.saptr, traffic->ipsec.num);
    ipsec_process(ipsec_ctx, traffic);
}

static inline void process_pkts_inbound_nosp(struct ipsec_ctx* ipsec_ctx,
                                             struct ipsec_traffic* traffic) {
    uint32_t i;

    /* Drop any IPv4 traffic from unprotected ports */
    for (i = 0; i < traffic->ip4.num; i++)
        rte_pktmbuf_free(traffic->ip4.pkts[i]);

    traffic->ip4.num = 0;

    /* Drop any IPv6 traffic from unprotected ports */
    for (i = 0; i < traffic->ip6.num; i++)
        rte_pktmbuf_free(traffic->ip6.pkts[i]);

    traffic->ip6.num = 0;

    inbound_sa_lookup(ipsec_ctx->sa_ctx, traffic->ipsec.pkts,
                      traffic->ipsec.saptr, traffic->ipsec.num);
    ipsec_process(ipsec_ctx, traffic);
}

static inline void process_pkts_outbound_nosp(struct ipsec_ctx* ipsec_ctx,
                                              struct ipsec_traffic* traffic) {
    uint32_t i, n;

    /* Drop any IPsec traffic from protected ports */
    for (i = 0; i < traffic->ipsec.num; i++)
        rte_pktmbuf_free(traffic->ipsec.pkts[i]);

    n = 0;

    for (i = 0; i < traffic->ip4.num; i++) {
        traffic->ipsec.pkts[n] = traffic->ip4.pkts[i];
        traffic->ipsec.res[n++] = single_sa_idx;
    }

    for (i = 0; i < traffic->ip6.num; i++) {
        traffic->ipsec.pkts[n] = traffic->ip6.pkts[i];
        traffic->ipsec.res[n++] = single_sa_idx;
    }

    traffic->ip4.num = 0;
    traffic->ip6.num = 0;
    traffic->ipsec.num = n;

    outbound_sa_lookup(ipsec_ctx->sa_ctx, traffic->ipsec.res,
                       traffic->ipsec.saptr, traffic->ipsec.num);
    ipsec_process(ipsec_ctx, traffic);
}

static inline int32_t get_hop_for_offload_pkt(struct rte_mbuf* pkt,
                                              int is_ipv6) {
    struct ipsec_mbuf_metadata* priv;
    struct ipsec_sa* sa;

    priv = get_priv(pkt);

    sa = priv->sa;
    if (unlikely(sa == NULL)) {
        RTE_LOG(ERR, IPSEC, "SA not saved in private data\n");
        goto fail;
    }

    if (is_ipv6) return sa->portid;

    /* else */
    return (sa->portid | RTE_LPM_LOOKUP_SUCCESS);

fail:
    if (is_ipv6) return -1;

    /* else */
    return 0;
}

static inline void route4_pkts(struct lcore_ipsec_conf* qconf,
                               struct rt_ctx* rt_ctx, struct rte_mbuf* pkts[],
                               uint8_t nb_pkts) {
    uint32_t hop[MAX_PKT_BURST * 2];
    uint32_t dst_ip[MAX_PKT_BURST * 2];
    int32_t pkt_hop = 0;
    uint16_t i, offset;
    uint16_t lpm_pkts = 0;

    if (nb_pkts == 0) return;

    /* Need to do an LPM lookup for non-inline packets. Inline packets will
     * have port ID in the SA
     */

    for (i = 0; i < nb_pkts; i++) {
        if (!(pkts[i]->ol_flags & RTE_MBUF_F_TX_SEC_OFFLOAD)) {
            /* Security offload not enabled. So an LPM lookup is
             * required to get the hop
             */
            offset = offsetof(struct ip, ip_dst);
            dst_ip[lpm_pkts] =
                *rte_pktmbuf_mtod_offset(pkts[i], uint32_t*, offset);
            dst_ip[lpm_pkts] = rte_be_to_cpu_32(dst_ip[lpm_pkts]);
            lpm_pkts++;
        }
    }

    rte_lpm_lookup_bulk((struct rte_lpm*)rt_ctx, dst_ip, hop, lpm_pkts);

    lpm_pkts = 0;

    for (i = 0; i < nb_pkts; i++) {
        if (pkts[i]->ol_flags & RTE_MBUF_F_TX_SEC_OFFLOAD) {
            /* Read hop from the SA */
            pkt_hop = get_hop_for_offload_pkt(pkts[i], 0);
        } else {
            /* Need to use hop returned by lookup */
            pkt_hop = hop[lpm_pkts++];
        }

        if ((pkt_hop & RTE_LPM_LOOKUP_SUCCESS) == 0) {
            rte_pktmbuf_free(pkts[i]);
            continue;
        }
        prepare_tx_pkt(pkts[i], qconf);
        mark_ether_addr(pkts[i], pkt_hop & 0xff);
        send_packet(qconf->qconf, pkts[i], pkt_hop & 0xff);
    }
}

static inline void route6_pkts(struct lcore_ipsec_conf* qconf,
                               struct rt_ctx* rt_ctx, struct rte_mbuf* pkts[],
                               uint8_t nb_pkts) {
    int32_t hop[MAX_PKT_BURST * 2];
    struct rte_ipv6_addr dst_ip[MAX_PKT_BURST * 2];
    uint8_t* ip6_dst;
    int32_t pkt_hop = 0;
    uint16_t i, offset;
    uint16_t lpm_pkts = 0;

    if (nb_pkts == 0) return;

    /* Need to do an LPM lookup for non-inline packets. Inline packets will
     * have port ID in the SA
     */

    for (i = 0; i < nb_pkts; i++) {
        if (!(pkts[i]->ol_flags & RTE_MBUF_F_TX_SEC_OFFLOAD)) {
            /* Security offload not enabled. So an LPM lookup is
             * required to get the hop
             */
            offset = offsetof(struct ip6_hdr, ip6_dst);
            ip6_dst = rte_pktmbuf_mtod_offset(pkts[i], uint8_t*, offset);
            memcpy(dst_ip[lpm_pkts].a, ip6_dst, 16);
            lpm_pkts++;
        }
    }

    rte_lpm6_lookup_bulk_func((struct rte_lpm6*)rt_ctx, dst_ip, hop, lpm_pkts);

    lpm_pkts = 0;

    for (i = 0; i < nb_pkts; i++) {
        if (pkts[i]->ol_flags & RTE_MBUF_F_TX_SEC_OFFLOAD) {
            /* Read hop from the SA */
            pkt_hop = get_hop_for_offload_pkt(pkts[i], 1);
        } else {
            /* Need to use hop returned by lookup */
            pkt_hop = hop[lpm_pkts++];
        }

        if (pkt_hop == -1) {
            rte_pktmbuf_free(pkts[i]);
            continue;
        }
        prepare_tx_pkt(pkts[i], qconf);
        mark_ether_addr(pkts[i], pkt_hop & 0xff);
        send_packet(qconf->qconf, pkts[i], pkt_hop & 0xff);
    }
}

static inline void process_pkts(struct lcore_ipsec_conf* qconf,
                                struct rte_mbuf** pkts, uint8_t nb_pkts,
                                uint16_t portid) {
    struct ipsec_traffic traffic;

    prepare_traffic(pkts, &traffic, nb_pkts);

    if (unlikely(single_sa)) {
        if (UNPROTECTED_PORT(portid))
            process_pkts_inbound_nosp(&qconf->inbound, &traffic);
        else
            process_pkts_outbound_nosp(&qconf->outbound, &traffic);
    } else {
        if (UNPROTECTED_PORT(portid))
            process_pkts_inbound(&qconf->inbound, &traffic);
        else
            process_pkts_outbound(&qconf->outbound, &traffic);
    }

    route4_pkts(qconf, qconf->rt4_ctx, traffic.ip4.pkts, traffic.ip4.num);
    route6_pkts(qconf, qconf->rt6_ctx, traffic.ip6.pkts, traffic.ip6.num);
}

static inline void drain_crypto_buffers(struct lcore_ipsec_conf* qconf) {
    uint32_t i;
    struct ipsec_ctx* ctx;

    /* drain inbound buffers*/
    ctx = &qconf->inbound;
    for (i = 0; i != ctx->nb_qps; i++) {
        if (ctx->tbl[i].len != 0) enqueue_cop_burst(ctx->tbl + i);
    }

    /* drain outbound buffers*/
    ctx = &qconf->outbound;
    for (i = 0; i != ctx->nb_qps; i++) {
        if (ctx->tbl[i].len != 0) enqueue_cop_burst(ctx->tbl + i);
    }
}

static void drain_inbound_crypto_queues(struct lcore_ipsec_conf* qconf,
                                        struct ipsec_ctx* ctx) {
    struct ipsec_traffic trf;

    ipsec_cqp_process(ctx, &trf);

    /* process ipv4 packets */
    if (trf.ip4.num != 0) {
        inbound_sp_sa(ctx->sp4_ctx, ctx->sa_ctx, &trf.ip4, 0);
        route4_pkts(qconf, qconf->rt4_ctx, trf.ip4.pkts, trf.ip4.num);
    }

    /* process ipv6 packets */
    if (trf.ip6.num != 0) {
        inbound_sp_sa(ctx->sp6_ctx, ctx->sa_ctx, &trf.ip6, 0);
        route6_pkts(qconf, qconf->rt6_ctx, trf.ip6.pkts, trf.ip6.num);
    }
}

static void drain_outbound_crypto_queues(struct lcore_ipsec_conf* qconf,
                                         struct ipsec_ctx* ctx) {
    struct ipsec_traffic trf;

    ipsec_cqp_process(ctx, &trf);

    /* process ipv4 packets */
    if (trf.ip4.num != 0)
        route4_pkts(qconf, qconf->rt4_ctx, trf.ip4.pkts, trf.ip4.num);

    /* process ipv6 packets */
    if (trf.ip6.num != 0)
        route6_pkts(qconf, qconf->rt6_ctx, trf.ip6.pkts, trf.ip6.num);
}

/* display usage */
static void print_usage(const char* prgname) {
    fprintf(stderr,
            "%s [EAL options] --"
            " -p PORTMASK"
            " [-P]"
            " [-u PORTMASK]"
            " [-j FRAMESIZE]"
            " [-l]"
            " [-w REPLAY_WINDOW_SIZE]"
            " [-e]"
            " [-a]"
            " -f CONFIG_FILE"
            " --config (port,queue,lcore)[,(port,queue,lcore)]"
            " [--single-sa SAIDX]"
            " [--cryptodev_mask MASK]"
            " [--" CMD_LINE_OPT_RX_OFFLOAD
            " RX_OFFLOAD_MASK]"
            " [--" CMD_LINE_OPT_TX_OFFLOAD
            " TX_OFFLOAD_MASK]"
            "\n\n"
            "  -p PORTMASK: Hexadecimal bitmask of ports to configure\n"
            "  -P : Enable promiscuous mode\n"
            "  -u PORTMASK: Hexadecimal bitmask of unprotected ports\n"
            "  -j FRAMESIZE: Enable jumbo frame with 'FRAMESIZE' as maximum\n"
            "                packet size\n"
            "  -l enables code-path that uses librte_ipsec\n"
            "  -w REPLAY_WINDOW_SIZE specifies IPsec SQN replay window\n"
            "     size for each SA\n"
            "  -e enables ESN\n"
            "  -a enables SA SQN atomic behaviour\n"
            "  -f CONFIG_FILE: Configuration file\n"
            "  --config (port,queue,lcore): Rx queue configuration\n"
            "  --single-sa SAIDX: Use single SA index for outbound traffic,\n"
            "                     bypassing the SP\n"
            "  --cryptodev_mask MASK: Hexadecimal bitmask of the crypto\n"
            "                         devices to configure\n"
            "  --" CMD_LINE_OPT_RX_OFFLOAD
            ": bitmask of the RX HW offload capabilities to enable/use\n"
            "                         (DEV_RX_OFFLOAD_*)\n"
            "  --" CMD_LINE_OPT_TX_OFFLOAD
            ": bitmask of the TX HW offload capabilities to enable/use\n"
            "                         (DEV_TX_OFFLOAD_*)\n"
            "\n",
            prgname);
}

static int32_t parse_decimal(const char* str) {
    char* end = NULL;
    unsigned long num;

    num = strtoul(str, &end, 10);
    if ((str[0] == '\0') || (end == NULL) || (*end != '\0')) return -1;

    return num;
}

static void print_app_sa_prm(const struct app_sa_prm* prm) {
    RTE_LOG(INFO, IPSEC, "replay window size: %u\n", prm->window_size);
    RTE_LOG(INFO, IPSEC, "ESN: %s\n",
            (prm->enable_esn == 0) ? "disabled" : "enabled");
    RTE_LOG(INFO, IPSEC, "SA flags: %#" PRIx64 "\n", prm->flags);
}

static int parse_mask(const char* str, uint64_t* val) {
    char* end;
    unsigned long t;

    errno = 0;
    t = strtoul(str, &end, 0);
    if (errno != 0 || end[0] != 0) return -EINVAL;

    *val = t;
    return 0;
}

static int32_t parse_portmask(const char* portmask) {
    char* end = NULL;
    unsigned long pm;

    /* parse hexadecimal string */
    pm = strtoul(portmask, &end, 16);
    if ((portmask[0] == '\0') || (end == NULL) || (*end != '\0')) return -1;

    if ((pm == 0) && errno) return -1;

    return pm;
}

static int32_t parse_args(int32_t argc, char** argv) {
    int32_t opt, ret;
    char** argvopt;
    int32_t option_index;
    char* prgname = argv[0];
    int32_t f_present = 0;

    argvopt = argv;

    while ((opt = getopt_long(argc, argvopt, "aelu:f:j:w:", lgopts,
                              &option_index)) != EOF) {
        switch (opt) {
            case 'u':
                unprotected_port_mask = parse_portmask(optarg);
                if (unprotected_port_mask == 0) {
                    printf("invalid unprotected portmask\n");
                    print_usage(prgname);
                    return -1;
                }
                break;
            case 'f':
                if (f_present == 1) {
                    printf(
                        "\"-f\" option present more than "
                        "once!\n");
                    print_usage(prgname);
                    return -1;
                }
                if (parse_cfg_file(optarg) < 0) {
                    printf("parsing file \"%s\" failed\n", optarg);
                    print_usage(prgname);
                    return -1;
                }
                f_present = 1;
                break;
            case 'w':
                app_sa_prm.window_size = parse_decimal(optarg);
                break;
            case 'e':
                app_sa_prm.enable_esn = 1;
                break;
            case 'a':
                app_sa_prm.flags |= RTE_IPSEC_SAFLAG_SQN_ATOM;
                break;
            case CMD_LINE_OPT_SINGLE_SA_NUM:
                ret = parse_decimal(optarg);
                if (ret == -1) {
                    printf("Invalid argument[sa_idx]\n");
                    print_usage(prgname);
                    return -1;
                }

                /* else */
                single_sa = 1;
                single_sa_idx = ret;
                printf("Configured with single SA index %u\n", single_sa_idx);
                break;
            case CMD_LINE_OPT_CRYPTODEV_MASK_NUM:
                ret = parse_portmask(optarg);
                if (ret == -1) {
                    printf("Invalid argument[portmask]\n");
                    print_usage(prgname);
                    return -1;
                }

                /* else */
                enabled_cryptodev_mask = ret;
                break;
            case CMD_LINE_OPT_RX_OFFLOAD_NUM:
                ret = parse_mask(optarg, &dev_rx_offload);
                if (ret != 0) {
                    printf("Invalid argument for \'%s\': %s\n",
                           CMD_LINE_OPT_RX_OFFLOAD, optarg);
                    print_usage(prgname);
                    return -1;
                }
                break;
            case CMD_LINE_OPT_TX_OFFLOAD_NUM:
                ret = parse_mask(optarg, &dev_tx_offload);
                if (ret != 0) {
                    printf("Invalid argument for \'%s\': %s\n",
                           CMD_LINE_OPT_TX_OFFLOAD, optarg);
                    print_usage(prgname);
                    return -1;
                }
                break;
            default:
                print_usage(prgname);
                return -1;
        }
    }

    if (f_present == 0) {
        printf("Mandatory option \"-f\" not present\n");
        return -1;
    }

    print_app_sa_prm(&app_sa_prm);

    if (optind >= 0) argv[optind - 1] = prgname;

    ret = optind - 1;
    optind = 1; /* reset getopt lib */
    return ret;
}

static int32_t add_mapping(struct rte_hash* map, const char* str,
                           uint16_t cdev_id, uint16_t qp,
                           struct lcore_params* params,
                           struct ipsec_ctx* ipsec_ctx,
                           const struct rte_cryptodev_capabilities* cipher,
                           const struct rte_cryptodev_capabilities* auth,
                           const struct rte_cryptodev_capabilities* aead) {
    int32_t ret = 0;
    unsigned long i;
    struct cdev_key key = {0};

    key.lcore_id = params->lcore_id;
    if (cipher) key.cipher_algo = cipher->sym.cipher.algo;
    if (auth) key.auth_algo = auth->sym.auth.algo;
    if (aead) key.aead_algo = aead->sym.aead.algo;

    ret = rte_hash_lookup(map, &key);
    if (ret != -ENOENT) return 0;

    for (i = 0; i < ipsec_ctx->nb_qps; i++)
        if (ipsec_ctx->tbl[i].id == cdev_id) break;

    if (i == ipsec_ctx->nb_qps) {
        if (ipsec_ctx->nb_qps == MAX_QP_PER_LCORE) {
            printf(
                "Maximum number of crypto devices assigned to "
                "a core, increase MAX_QP_PER_LCORE value\n");
            return 0;
        }
        ipsec_ctx->tbl[i].id = cdev_id;
        ipsec_ctx->tbl[i].qp = qp;
        ipsec_ctx->nb_qps++;
        printf(
            "%s cdev mapping: lcore %u using cdev %u qp %u "
            "(cdev_id_qp %lu)\n",
            str, key.lcore_id, cdev_id, qp, i);
    }

    ret = rte_hash_add_key_data(map, &key, (void*)i);
    if (ret < 0) {
        printf(
            "Faled to insert cdev mapping for (lcore %u, "
            "cdev %u, qp %u), errno %d\n",
            key.lcore_id, ipsec_ctx->tbl[i].id, ipsec_ctx->tbl[i].qp, ret);
        return 0;
    }

    return 1;
}

static int32_t add_cdev_mapping(struct rte_cryptodev_info* dev_info,
                                uint16_t cdev_id, uint16_t qp,
                                struct lcore_params* params) {
    int32_t ret = 0;
    const struct rte_cryptodev_capabilities *i, *j;
    struct rte_hash* map;
    struct lcore_ipsec_conf* qconf;
    struct ipsec_ctx* ipsec_ctx;
    const char* str;

    qconf = &lcore_ipsec_conf[params->lcore_id];

    if ((unprotected_port_mask & (1 << params->port_id)) == 0) {
        map = cdev_map_out;
        ipsec_ctx = &qconf->outbound;
        str = "Outbound";
    } else {
        map = cdev_map_in;
        ipsec_ctx = &qconf->inbound;
        str = "Inbound";
    }

    /* Required cryptodevs with operation chainning */
    if (!(dev_info->feature_flags & RTE_CRYPTODEV_FF_SYM_OPERATION_CHAINING))
        return ret;

    for (i = dev_info->capabilities; i->op != RTE_CRYPTO_OP_TYPE_UNDEFINED;
         i++) {
        if (i->op != RTE_CRYPTO_OP_TYPE_SYMMETRIC) continue;

        if (i->sym.xform_type == RTE_CRYPTO_SYM_XFORM_AEAD) {
            ret |= add_mapping(map, str, cdev_id, qp, params, ipsec_ctx, NULL,
                               NULL, i);
            continue;
        }

        if (i->sym.xform_type != RTE_CRYPTO_SYM_XFORM_CIPHER) continue;

        for (j = dev_info->capabilities; j->op != RTE_CRYPTO_OP_TYPE_UNDEFINED;
             j++) {
            if (j->op != RTE_CRYPTO_OP_TYPE_SYMMETRIC) continue;

            if (j->sym.xform_type != RTE_CRYPTO_SYM_XFORM_AUTH) continue;

            ret |= add_mapping(map, str, cdev_id, qp, params, ipsec_ctx, i, j,
                               NULL);
        }
    }

    return ret;
}

/* Check if the device is enabled by cryptodev_mask */
static int check_cryptodev_mask(uint8_t cdev_id) {
    if (enabled_cryptodev_mask & (1 << cdev_id)) return 0;

    return -1;
}

static int32_t cryptodevs_init(void) {
    struct rte_cryptodev_config dev_conf;
    struct rte_cryptodev_qp_conf qp_conf;
    uint16_t idx, max_nb_qps, qp, i;
    int16_t cdev_id, port_id;
    struct rte_hash_parameters params = {0};

    params.entries = CDEV_MAP_ENTRIES;
    params.key_len = sizeof(struct cdev_key);
    params.hash_func = rte_jhash;
    params.hash_func_init_val = 0;
    params.socket_id = rte_socket_id();

    params.name = "cdev_map_in";
    cdev_map_in = rte_hash_create(&params);
    if (cdev_map_in == NULL)
        rte_panic("Failed to create cdev_map hash table, errno = %d\n",
                  rte_errno);

    params.name = "cdev_map_out";
    cdev_map_out = rte_hash_create(&params);
    if (cdev_map_out == NULL)
        rte_panic("Failed to create cdev_map hash table, errno = %d\n",
                  rte_errno);

    printf("lcore/cryptodev/qp mappings:\n");

    size_t max_sess_sz = 0;
    size_t sess_sz;
    for (cdev_id = 0; cdev_id < rte_cryptodev_count(); cdev_id++) {
        void* sec_ctx;

        /* Get crypto priv session size */
        sess_sz = rte_cryptodev_sym_get_private_session_size(cdev_id);
        if (sess_sz > max_sess_sz) max_sess_sz = sess_sz;

        /*
         * If crypto device is security capable, need to check the
         * size of security session as well.
         */

        /* Get security context of the crypto device */
        sec_ctx = rte_cryptodev_get_sec_ctx(cdev_id);
        if (sec_ctx == NULL) continue;

        /* Get size of security session */
        sess_sz = rte_security_session_get_size(sec_ctx);
        if (sess_sz > max_sess_sz) max_sess_sz = sess_sz;
    }
    RTE_ETH_FOREACH_DEV(port_id) {
        void* sec_ctx;

        if ((enabled_port_mask & (1 << port_id)) == 0) continue;

        sec_ctx = rte_eth_dev_get_sec_ctx(port_id);
        if (sec_ctx == NULL) continue;

        sess_sz = rte_security_session_get_size(sec_ctx);
        if (sess_sz > max_sess_sz) max_sess_sz = sess_sz;
    }

    idx = 0;
    for (cdev_id = 0; cdev_id < rte_cryptodev_count(); cdev_id++) {
        struct rte_cryptodev_info cdev_info;

        if (check_cryptodev_mask((uint8_t)cdev_id)) continue;

        rte_cryptodev_info_get(cdev_id, &cdev_info);

        if (nb_lcore_params > cdev_info.max_nb_queue_pairs)
            max_nb_qps = cdev_info.max_nb_queue_pairs;
        else
            max_nb_qps = nb_lcore_params;

        qp = 0;
        i = 0;
        while (qp < max_nb_qps && i < nb_lcore_params) {
            if (add_cdev_mapping(&cdev_info, cdev_id, qp, &lcore_params[idx]))
                qp++;
            idx++;
            idx = idx % nb_lcore_params;
            i++;
        }

        if (qp == 0) continue;

        dev_conf.socket_id = rte_cryptodev_socket_id(cdev_id);
        dev_conf.nb_queue_pairs = qp;

        uint32_t dev_max_sess = cdev_info.sym.max_nb_sessions;
        if (dev_max_sess != 0 && dev_max_sess < CDEV_MP_NB_OBJS)
            rte_exit(EXIT_FAILURE,
                     "Device does not support at least %u "
                     "sessions",
                     CDEV_MP_NB_OBJS);

        if (!socket_ctx[dev_conf.socket_id].session_pool) {
            char mp_name[RTE_MEMPOOL_NAMESIZE];
            struct rte_mempool* sess_mp;

            snprintf(mp_name, RTE_MEMPOOL_NAMESIZE, "sess_mp_%u",
                     dev_conf.socket_id);
            sess_mp = rte_cryptodev_sym_session_pool_create(
                mp_name, CDEV_MP_NB_OBJS, max_sess_sz, CDEV_MP_CACHE_SZ, 0,
                dev_conf.socket_id);
            socket_ctx[dev_conf.socket_id].session_pool = sess_mp;
        }

        if (!socket_ctx[dev_conf.socket_id].session_pool)
            rte_exit(EXIT_FAILURE, "Cannot create session pool on socket %d\n",
                     dev_conf.socket_id);
        else
            printf("Allocated session pool on socket %d\n", dev_conf.socket_id);

        if (rte_cryptodev_configure(cdev_id, &dev_conf))
            rte_panic("Failed to initialize cryptodev %u\n", cdev_id);

        qp_conf.nb_descriptors = CDEV_QUEUE_DESC;
        qp_conf.mp_session = socket_ctx[dev_conf.socket_id].session_pool;
        for (qp = 0; qp < dev_conf.nb_queue_pairs; qp++)
            if (rte_cryptodev_queue_pair_setup(cdev_id, qp, &qp_conf,
                                               dev_conf.socket_id))
                rte_panic(
                    "Failed to setup queue %u for "
                    "cdev_id %u\n",
                    0, cdev_id);

        if (rte_cryptodev_start(cdev_id))
            rte_panic("Failed to start cryptodev %u\n", cdev_id);
    }

    printf("\n");

    return 0;
}

static void pool_init(struct socket_ctx* ctx, int32_t socket_id,
                      uint32_t nb_mbuf) {
    char s[64];
    uint32_t buff_size = frame_size ? (frame_size + RTE_PKTMBUF_HEADROOM)
                                    : RTE_MBUF_DEFAULT_BUF_SIZE;

    snprintf(s, sizeof(s), "mbuf_pool_%d", socket_id);
    ctx->mbuf_pool =
        rte_pktmbuf_pool_create(s, nb_mbuf, MEMPOOL_CACHE_SIZE,
                                ipsec_metadata_size(), buff_size, socket_id);
    if (ctx->mbuf_pool == NULL)
        rte_exit(EXIT_FAILURE, "Cannot init mbuf pool on socket %d\n",
                 socket_id);
    else
        printf("Allocated mbuf pool on socket %d\n", socket_id);
}

static int inline_ipsec_event_callback(uint16_t port_id,
                                       enum rte_eth_event_type type,
                                       void* param, void* ret_param) {
    uint64_t md;
    struct rte_eth_event_ipsec_desc* event_desc = NULL;

    RTE_SET_USED(param);
    RTE_SET_USED(port_id);

    if (type != RTE_ETH_EVENT_IPSEC) return -1;

    event_desc = ret_param;
    if (event_desc == NULL) {
        printf("Event descriptor not set\n");
        return -1;
    }

    md = event_desc->metadata;

    if (event_desc->subtype == RTE_ETH_EVENT_IPSEC_ESN_OVERFLOW) {
        if (md == 0) return -1;
    } else if (event_desc->subtype >= RTE_ETH_EVENT_IPSEC_MAX) {
        printf("Invalid IPsec event reported\n");
        return -1;
    }

    return -1;
}

int ipsec_init() {
    uint16_t portid;
    uint32_t lcore_id;
    uint8_t socket_id;
    struct lcore_ipsec_conf* qconf;

    if ((unprotected_port_mask & enabled_port_mask) != unprotected_port_mask)
        rte_exit(EXIT_FAILURE, "Invalid unprotected portmask 0x%x\n",
                 unprotected_port_mask);

    /* Replicate each context per socket */
    for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
        if (rte_lcore_is_enabled(lcore_id) == 0) continue;

        if (numa_on)
            socket_id = (uint8_t)rte_lcore_to_socket_id(lcore_id);
        else
            socket_id = 0;

        if (socket_ctx[socket_id].mbuf_pool) continue;

        /* initilaze SPD */
        sp4_init(&socket_ctx[socket_id], socket_id);

        sp6_init(&socket_ctx[socket_id], socket_id);

        /* initilaze SAD */
        sa_init(&socket_ctx[socket_id], socket_id);

        rt_init(&socket_ctx[socket_id], socket_id);

        pool_init(&socket_ctx[socket_id], socket_id, NB_MBUF);
    }

    cryptodevs_init();

    for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
        qconf = &lcore_ipsec_conf[lcore_id];
        socket_id = rte_lcore_to_socket_id(lcore_id);

        qconf->rt4_ctx = socket_ctx[socket_id].rt_ip4;
        qconf->rt6_ctx = socket_ctx[socket_id].rt_ip6;
        qconf->inbound.sp4_ctx = socket_ctx[socket_id].sp_ip4_in;
        qconf->inbound.sp6_ctx = socket_ctx[socket_id].sp_ip6_in;
        qconf->inbound.sa_ctx = socket_ctx[socket_id].sa_in;
        qconf->inbound.cdev_map = cdev_map_in;
        qconf->inbound.session_pool = socket_ctx[socket_id].session_pool;
        qconf->outbound.sp4_ctx = socket_ctx[socket_id].sp_ip4_out;
        qconf->outbound.sp6_ctx = socket_ctx[socket_id].sp_ip6_out;
        qconf->outbound.sa_ctx = socket_ctx[socket_id].sa_out;
        qconf->outbound.cdev_map = cdev_map_out;
        qconf->outbound.session_pool = socket_ctx[socket_id].session_pool;
        qconf->qconf = &lcore_conf[lcore_id];
    }

    /* start ports */
    RTE_ETH_FOREACH_DEV(portid) {
        if ((enabled_port_mask & (1 << portid)) == 0) continue;
        rte_eth_dev_callback_register(portid, RTE_ETH_EVENT_IPSEC,
                                      inline_ipsec_event_callback, NULL);
    }
    return 0;
}

int ipsec_func(struct rte_mbuf** pkts_burst, uint32_t nb_rx, uint16_t port_id,
               struct lcore_conf* qconf) {
    struct lcore_ipsec_conf* conf = &lcore_ipsec_conf[qconf->lcore_id];

    if (nb_rx > 0) process_pkts(conf, pkts_burst, nb_rx, port_id);

    /* dequeue and process completed crypto-ops */
    if (UNPROTECTED_PORT(port_id))
        drain_inbound_crypto_queues(conf, &conf->inbound);
    else
        drain_outbound_crypto_queues(conf, &conf->outbound);

    return nb_rx;
}

int ipsec_drain(struct lcore_conf* qconf) {
    drain_all_tx_buffers(qconf);
    drain_crypto_buffers(&lcore_ipsec_conf[qconf->lcore_id]);
    return 0;
}

struct nf_op_t nf_op = {.parser = parse_args,
                        .init = ipsec_init,
                        .func = ipsec_func,
                        .drain = ipsec_drain};

int main(int argc, char** argv) { nf_run(argc, argv); }