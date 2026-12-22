/*
 * Receive fills the queue's own mempool the way a NIC does: a frame longer
 * than one mbuf's buffer is scattered over a chain with
 * RTE_ETH_RX_OFFLOAD_SCATTER and dropped without it. Transmit drops frames
 * longer than the port's MTU.
 */
#include "fake_port.h"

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
static fake_port_filter tx_filter;
static int tso;
static uint8_t tso_frame[RTE_ETHER_HDR_LEN + UINT16_MAX]; /* one frame to segment */

static struct rte_driver driver;
static struct rte_device device = { .name = "fake_mtu0", .driver = &driver, .numa_node = SOCKET_ID_ANY };

static int fake_configure(struct rte_eth_dev* dev)
{
    rec.configured_mtu = dev->data->dev_conf.rxmode.mtu;
    rec.scatter = !!(dev->data->dev_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER);
    return 0;
}

static int fake_infos_get(struct rte_eth_dev* dev, struct rte_eth_dev_info* info)
{
    (void)dev;
    /* A queue per Seastar shard; RSS only steers, every queue shares the loop. */
    info->max_rx_queues = 8;
    info->max_tx_queues = 8;
    info->hash_key_size = 40;
    info->flow_type_rss_offloads = RTE_ETH_RSS_IP;
    info->max_mac_addrs = 1;
    info->min_mtu = RTE_ETHER_MIN_MTU;
    info->max_mtu = FAKE_MAX_MTU;
    info->max_rx_pktlen = FAKE_MAX_FRAME;
    info->rx_offload_capa = RTE_ETH_RX_OFFLOAD_SCATTER;
    if (tso) {
        info->tx_offload_capa = RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_TCP_CKSUM |
                                RTE_ETH_TX_OFFLOAD_UDP_CKSUM | RTE_ETH_TX_OFFLOAD_TCP_TSO;
    }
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

static int fake_stats_get(struct rte_eth_dev* dev, struct rte_eth_stats* stats)
{
    (void)dev;
    (void)stats;
    return 0;
}

static int fake_rx_queue_setup(struct rte_eth_dev* dev, uint16_t qid, uint16_t nb_desc, unsigned int socket,
                               const struct rte_eth_rxconf* conf, struct rte_mempool* mp)
{
    (void)socket;
    (void)conf;
    rx_pool = mp;
    rec.rx_desc = nb_desc;
    rec.rx_data_room = rte_pktmbuf_data_room_size(mp);
    dev->data->rx_queues[qid] = &rx_queue;
    return 0;
}

static int fake_tx_queue_setup(struct rte_eth_dev* dev, uint16_t qid, uint16_t nb_desc, unsigned int socket,
                               const struct rte_eth_txconf* conf)
{
    (void)socket;
    (void)conf;
    rec.tx_desc = nb_desc;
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

/* Records the TCP payload length, its mbuf count, the window and a SYN's MSS
 * and window scale options. */
static void inspect(const uint8_t* frame, uint32_t len, uint16_t mbufs)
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
    const uint32_t tcp_len = (th->data_off >> 4) * 4;
    const uint32_t payload = rte_be_to_cpu_16(ip->total_length) - ip_len - tcp_len;
    if (payload > rec.max_tcp_payload) {
        rec.max_tcp_payload = payload;
    }
    if (payload) {
        if (rec.tx_segment_count < FAKE_PORT_TX_SEGMENTS) {
            rec.tx_segments[rec.tx_segment_count].dst_port = rte_be_to_cpu_16(th->dst_port);
            rec.tx_segments[rec.tx_segment_count].payload = payload;
            rec.tx_segments[rec.tx_segment_count].mbufs = mbufs;
        }
        ++rec.tx_segment_count;
        const uint32_t end = rte_be_to_cpu_32(th->sent_seq) + payload;
        if (!rec.new_payload) {
            rec.new_payload = payload;
            rec.payload_end = end;
        } else if ((int32_t)(end - rec.payload_end) > 0) {
            rec.new_payload += end - rec.payload_end;
            rec.payload_end = end;
        }
    }
    if (!(th->tcp_flags & RTE_TCP_SYN_FLAG)) {
        const uint16_t window = rte_be_to_cpu_16(th->rx_win);
        if (window > rec.max_window) {
            rec.max_window = window;
        }
        if (!window) {
            ++rec.zero_windows;
        }
        return;
    }
    ++rec.syn_count;
    const uint8_t* opt = (const uint8_t*)th + sizeof(*th);
    const uint8_t* end = (const uint8_t*)th + tcp_len;
    while (opt < end && *opt != 0) {
        if (*opt == 1) {
            ++opt;
            continue;
        }
        if (opt + 1 >= end || opt[1] < 2) {
            break;
        }
        if (*opt == 2 && opt[1] == 4) {
            const uint32_t mss = (uint32_t)opt[2] << 8 | opt[3];
            if (rec.syn_count == 1 || mss < rec.syn_mss_min) {
                rec.syn_mss_min = mss;
            }
            if (mss > rec.syn_mss_max) {
                rec.syn_mss_max = mss;
            }
        }
        if (*opt == 3 && opt[1] == 3) {
            if (!rec.syn_wscale_count++ || opt[2] < rec.syn_wscale_min) {
                rec.syn_wscale_min = opt[2];
            }
            if (opt[2] > rec.syn_wscale_max) {
                rec.syn_wscale_max = opt[2];
            }
        }
        opt += opt[1];
    }
}

/* Records the frame in the loop's free slot and loops it back unless the
 * filter drops it. */
static void loop_back(uint32_t len, uint16_t mbufs)
{
    uint8_t* data = loop[loop_tail % LOOP_SLOTS].data;
    loop[loop_tail % LOOP_SLOTS].len = len;
    inspect(data, len, mbufs);
    if (tx_filter && tx_filter(data, len)) {
        ++rec.filtered;
    } else {
        ++loop_tail;
    }
}

static void copy_frame(const struct rte_mbuf* m, uint8_t* to)
{
    const uint32_t len = rte_pktmbuf_pkt_len(m);
    const void* read = rte_pktmbuf_read(m, 0, len, to);
    if (read != to) {
        memcpy(to, read, len);
    }
}

/* Cuts a TCP frame into segments of the mbuf's tso_segsz, or its whole payload
 * without TSO, and fills in their checksums. */
static void segment(const struct rte_mbuf* m)
{
    const uint32_t len = rte_pktmbuf_pkt_len(m);
    copy_frame(m, tso_frame);
    const struct rte_ipv4_hdr* ip = (const struct rte_ipv4_hdr*)(tso_frame + RTE_ETHER_HDR_LEN);
    const uint32_t l4 = RTE_ETHER_HDR_LEN + rte_ipv4_hdr_len(ip);
    const struct rte_tcp_hdr* th = (const struct rte_tcp_hdr*)(tso_frame + l4);
    const uint32_t headers = l4 + (th->data_off >> 4) * 4;
    const uint32_t most = m->ol_flags & RTE_MBUF_F_TX_TCP_SEG ? m->tso_segsz : len;
    uint32_t off = headers;
    do {
        const uint32_t payload = RTE_MIN(most, len - off);
        if (headers + payload > (uint32_t)eth->data->mtu + RTE_ETHER_HDR_LEN) {
            ++rec.tx_over_mtu;
        } else if (loop_tail - loop_head == LOOP_SLOTS) {
            ++rec.loop_full;
        } else {
            uint8_t* data = loop[loop_tail % LOOP_SLOTS].data;
            memcpy(data, tso_frame, headers);
            memcpy(data + headers, tso_frame + off, payload);
            struct rte_ipv4_hdr* sip = (struct rte_ipv4_hdr*)(data + RTE_ETHER_HDR_LEN);
            struct rte_tcp_hdr* sth = (struct rte_tcp_hdr*)(data + l4);
            sip->total_length = rte_cpu_to_be_16(headers - RTE_ETHER_HDR_LEN + payload);
            sip->hdr_checksum = 0;
            sip->hdr_checksum = rte_ipv4_cksum(sip);
            sth->sent_seq = rte_cpu_to_be_32(rte_be_to_cpu_32(th->sent_seq) + off - headers);
            sth->cksum = 0;
            sth->cksum = rte_ipv4_udptcp_cksum(sip, sth);
            loop_back(headers + payload, m->nb_segs);
        }
        off += payload;
    } while (off < len);
}

static uint16_t fake_tx(void* queue, struct rte_mbuf** pkts, uint16_t n)
{
    (void)queue;
    for (uint16_t i = 0; i < n; i++) {
        struct rte_mbuf* m = pkts[i];
        const uint32_t len = rte_pktmbuf_pkt_len(m);
        if (m->ol_flags & (RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_TCP_CKSUM)) {
            segment(m);
        } else if (len > (uint32_t)eth->data->mtu + RTE_ETHER_HDR_LEN) {
            ++rec.tx_over_mtu;
        } else if (loop_tail - loop_head == LOOP_SLOTS) {
            ++rec.loop_full;
        } else {
            copy_frame(m, loop[loop_tail % LOOP_SLOTS].data);
            loop_back(len, m->nb_segs);
        }
        rte_pktmbuf_free(m);
    }
    return n;
}

static uint16_t fake_rx(void* queue, struct rte_mbuf** pkts, uint16_t n)
{
    (void)queue;
    uint16_t got = 0;
    while (got < n && loop_head != loop_tail) {
        const uint8_t* data = loop[loop_head % LOOP_SLOTS].data;
        const uint32_t len = loop[loop_head % LOOP_SLOTS].len;
        ++loop_head;
        struct rte_mbuf* head = rte_pktmbuf_alloc(rx_pool);
        if (!head) {
            ++rec.rx_no_mbuf;
            continue;
        }
        if (len > rte_pktmbuf_tailroom(head) && !rec.scatter) {
            ++rec.rx_over_buffer;
            rte_pktmbuf_free(head);
            continue;
        }
        struct rte_mbuf* seg = head;
        uint32_t off = 0;
        for (;;) {
            const uint32_t take = RTE_MIN((uint32_t)rte_pktmbuf_tailroom(seg), len - off);
            memcpy(rte_pktmbuf_mtod(seg, uint8_t*), data + off, take);
            seg->data_len = take;
            off += take;
            if (off == len) {
                break;
            }
            struct rte_mbuf* next = rte_pktmbuf_alloc(rx_pool);
            if (!next) {
                break;
            }
            seg->next = next;
            seg = next;
            ++head->nb_segs;
        }
        if (off != len) {
            ++rec.rx_no_mbuf;
            rte_pktmbuf_free(head);
            continue;
        }
        head->pkt_len = len;
        head->port = eth->data->port_id;
        if (head->nb_segs > rec.max_rx_segs) {
            rec.max_rx_segs = head->nb_segs;
        }
        pkts[got++] = head;
    }
    return got;
}

int fake_port_create(const char* driver_name)
{
    driver.name = driver_name;
    eth = rte_eth_dev_allocate(device.name);
    if (!eth) {
        return -1;
    }
    eth->data->mac_addrs = rte_zmalloc("fake_mtu_mac", RTE_ETHER_ADDR_LEN, 0);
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

void fake_port_enable_tso(void)
{
    tso = 1;
}

void fake_port_set_filter(fake_port_filter filter)
{
    tx_filter = filter;
}

void fake_port_receive(const void* frame, uint32_t len)
{
    if (loop_tail - loop_head == LOOP_SLOTS) {
        ++rec.loop_full;
        return;
    }
    memcpy(loop[loop_tail % LOOP_SLOTS].data, frame, len);
    loop[loop_tail % LOOP_SLOTS].len = len;
    ++loop_tail;
}
