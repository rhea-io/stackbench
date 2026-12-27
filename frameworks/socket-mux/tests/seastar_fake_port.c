/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * Receive fills one mbuf of the queue's own mempool per frame, the way a NIC
 * without scattered receive does.
 */
#include "seastar_fake_port.h"

#include <netinet/in.h>
#include <string.h>

#include <ethdev_driver.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_tcp.h>

#define FAKE_MAX_MTU 9600
#define FAKE_MAX_FRAME (FAKE_MAX_MTU + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN)
#define LOOP_SLOTS 1024

static struct fake_port_record rec;
static struct rte_eth_dev* eth;
static struct rte_mempool* rx_pool;
static int rx_queue, tx_queue; /* ethdev needs only distinct addresses */
static struct {
    uint32_t len;
    uint8_t data[FAKE_MAX_FRAME];
} loop[LOOP_SLOTS];
static unsigned loop_head, loop_tail;

static struct rte_driver driver = { .name = "net_fake" };
static struct rte_device device = { .name = "fake0", .driver = &driver, .numa_node = SOCKET_ID_ANY };

static int fake_configure(struct rte_eth_dev* dev)
{
    (void)dev;
    return 0;
}

static int fake_infos_get(struct rte_eth_dev* dev, struct rte_eth_dev_info* info)
{
    (void)dev;
    info->max_rx_queues = 1;
    info->max_tx_queues = 1;
    info->max_mac_addrs = 1;
    info->min_mtu = RTE_ETHER_MIN_MTU;
    info->max_mtu = FAKE_MAX_MTU;
    info->max_rx_pktlen = FAKE_MAX_FRAME;
    return 0;
}

static int fake_link_update(struct rte_eth_dev* dev, int wait_to_complete)
{
    (void)wait_to_complete;
    dev->data->dev_link.link_speed = RTE_ETH_SPEED_NUM_100G;
    dev->data->dev_link.link_duplex = RTE_ETH_LINK_FULL_DUPLEX;
    dev->data->dev_link.link_autoneg = RTE_ETH_LINK_FIXED;
    dev->data->dev_link.link_status = dev->data->dev_started ? RTE_ETH_LINK_UP : RTE_ETH_LINK_DOWN;
    return 0;
}

static int fake_start(struct rte_eth_dev* dev)
{
    dev->data->dev_started = 1;
    return fake_link_update(dev, 0);
}

static int fake_stop(struct rte_eth_dev* dev)
{
    dev->data->dev_started = 0;
    return fake_link_update(dev, 0);
}

static int fake_close(struct rte_eth_dev* dev)
{
    (void)dev;
    return 0;
}

static int fake_stats_get(struct rte_eth_dev* dev, struct rte_eth_stats* stats, struct eth_queue_stats* queues)
{
    (void)dev;
    (void)stats;
    (void)queues;
    return 0;
}

static int fake_rx_queue_setup(struct rte_eth_dev* dev, uint16_t qid, uint16_t nb_desc, unsigned int socket,
                               const struct rte_eth_rxconf* conf, struct rte_mempool* mp)
{
    (void)nb_desc;
    (void)socket;
    (void)conf;
    rx_pool = mp;
    dev->data->rx_queues[qid] = &rx_queue;
    return 0;
}

static int fake_tx_queue_setup(struct rte_eth_dev* dev, uint16_t qid, uint16_t nb_desc, unsigned int socket,
                               const struct rte_eth_txconf* conf)
{
    (void)nb_desc;
    (void)socket;
    (void)conf;
    dev->data->tx_queues[qid] = &tx_queue;
    return 0;
}

static const struct eth_dev_ops ops = {
    .dev_configure = fake_configure,
    .dev_start = fake_start,
    .dev_stop = fake_stop,
    .dev_close = fake_close,
    .link_update = fake_link_update,
    .stats_get = fake_stats_get,
    .dev_infos_get = fake_infos_get,
    .rx_queue_setup = fake_rx_queue_setup,
    .tx_queue_setup = fake_tx_queue_setup,
};

/* Logs a TCP segment that carries payload. */
static void inspect(const uint8_t* frame, uint32_t len)
{
    const struct rte_ether_hdr* eh = (const struct rte_ether_hdr*)frame;
    if (len < sizeof(*eh) + sizeof(struct rte_ipv4_hdr) || eh->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
        return;
    }
    const struct rte_ipv4_hdr* ip = (const struct rte_ipv4_hdr*)(eh + 1);
    if (ip->next_proto_id != IPPROTO_TCP) {
        return;
    }
    const uint32_t ip_len = rte_ipv4_hdr_len(ip);
    const struct rte_tcp_hdr* th = (const struct rte_tcp_hdr*)((const uint8_t*)ip + ip_len);
    const uint32_t payload = rte_be_to_cpu_16(ip->total_length) - ip_len - (th->data_off >> 4) * 4;
    if (!payload) {
        return;
    }
    if (rec.tx_segment_count < FAKE_PORT_TX_SEGMENTS) {
        rec.tx_segments[rec.tx_segment_count].dst_port = rte_be_to_cpu_16(th->dst_port);
        rec.tx_segments[rec.tx_segment_count].payload = payload;
    }
    ++rec.tx_segment_count;
}

static uint16_t fake_tx(void* queue, struct rte_mbuf** pkts, uint16_t n)
{
    (void)queue;
    for (uint16_t i = 0; i < n; i++) {
        const uint32_t len = rte_pktmbuf_pkt_len(pkts[i]);
        if (len > (uint32_t)eth->data->mtu + RTE_ETHER_HDR_LEN || loop_tail - loop_head == LOOP_SLOTS) {
            ++rec.dropped;
        } else {
            uint8_t* to = loop[loop_tail % LOOP_SLOTS].data;
            const void* read = rte_pktmbuf_read(pkts[i], 0, len, to);
            if (read != to) {
                memcpy(to, read, len);
            }
            loop[loop_tail++ % LOOP_SLOTS].len = len;
            inspect(to, len);
        }
        rte_pktmbuf_free(pkts[i]);
    }
    return n;
}

static uint16_t fake_rx(void* queue, struct rte_mbuf** pkts, uint16_t n)
{
    (void)queue;
    uint16_t got = 0;
    while (got < n && loop_head != loop_tail) {
        const uint8_t* data = loop[loop_head % LOOP_SLOTS].data;
        const uint32_t len = loop[loop_head++ % LOOP_SLOTS].len;
        struct rte_mbuf* m = rte_pktmbuf_alloc(rx_pool);
        char* to = m ? rte_pktmbuf_append(m, len) : NULL;
        if (!to) {
            ++rec.dropped;
            rte_pktmbuf_free(m);
            continue;
        }
        memcpy(to, data, len);
        m->port = eth->data->port_id;
        pkts[got++] = m;
    }
    return got;
}

int fake_port_create(void)
{
    eth = rte_eth_dev_allocate(device.name);
    if (!eth) {
        return -1;
    }
    eth->data->mac_addrs = rte_zmalloc("fake_mac", RTE_ETHER_ADDR_LEN, 0);
    if (!eth->data->mac_addrs) {
        return -1;
    }
    eth->data->mac_addrs->addr_bytes[0] = 0x02; /* locally administered */
    eth->data->mac_addrs->addr_bytes[5] = 0x01;
    eth->data->numa_node = SOCKET_ID_ANY;
    eth->device = &device;
    eth->dev_ops = &ops;
    eth->rx_pkt_burst = fake_rx;
    eth->tx_pkt_burst = fake_tx;
    rte_eth_dev_probing_finish(eth);
    return eth->data->port_id;
}

const struct fake_port_record* fake_port_record(void)
{
    return &rec;
}
