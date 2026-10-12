#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>

#define FIELD(name) \
    printf("mbuf %s %zu %zu\n", #name, offsetof(struct rte_mbuf, name), \
           sizeof(((struct rte_mbuf *)0)->name))

/* Header/layout-only probe: never initialize EAL or allocate a DPDK object. */
int main(void)
{
    printf("mbuf size-align %zu %zu\n", sizeof(struct rte_mbuf), _Alignof(struct rte_mbuf));
    FIELD(buf_addr);
    FIELD(buf_iova);
    FIELD(data_off);
    FIELD(refcnt);
    FIELD(nb_segs);
    FIELD(port);
    FIELD(ol_flags);
    FIELD(packet_type);
    FIELD(pkt_len);
    FIELD(data_len);
    FIELD(vlan_tci);
    FIELD(hash.rss);
    FIELD(hash.fdir.hi);
    FIELD(vlan_tci_outer);
    FIELD(buf_len);
    FIELD(pool);
    FIELD(next);
    FIELD(tx_offload);
    FIELD(shinfo);
    FIELD(priv_size);
    FIELD(timesync);
    FIELD(dynfield1);
    printf("indirect %llu\n", (unsigned long long)RTE_MBUF_F_INDIRECT);
    printf("link size-align %zu %zu\n", sizeof(struct rte_eth_link), _Alignof(struct rte_eth_link));
    printf("link speed %zu %zu\n", offsetof(struct rte_eth_link, link_speed),
           sizeof(((struct rte_eth_link *)0)->link_speed));
    printf("link constants %u %u\n", RTE_ETH_LINK_UP, RTE_ETH_LINK_FULL_DUPLEX);
    const uint32_t speeds[] = {0, 0x12345678, UINT32_MAX};
    for (size_t i = 0; i < sizeof(speeds) / sizeof(speeds[0]); ++i) {
        for (unsigned flags = 0; flags < 8; ++flags) {
            struct rte_eth_link link;
            memset(&link, 0, sizeof(link));
            link.link_speed = speeds[i];
            link.link_status = flags & 1;
            link.link_duplex = (flags >> 1) & 1;
            link.link_autoneg = (flags >> 2) & 1;
            printf("link values %u %u %u %u %llu\n", link.link_speed,
                   link.link_status, link.link_duplex, link.link_autoneg,
                   (unsigned long long)link.val64);
        }
    }
    return 0;
}
