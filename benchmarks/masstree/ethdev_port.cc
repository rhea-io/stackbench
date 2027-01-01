// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#ifndef ALLOW_EXPERIMENTAL_API
#define ALLOW_EXPERIMENTAL_API
#endif

#include "ethdev_capture.hh"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <err.h>
#include <iterator>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_ip4.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_tcp.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>

extern "C" __attribute__((visibility("default"))) int rte_eth_dev_configure(
    uint16_t port, uint16_t rx_queues, uint16_t tx_queues, const rte_eth_conf* config) {
    auto configure = reinterpret_cast<decltype(&rte_eth_dev_configure)>(
        dlsym(RTLD_NEXT, "rte_eth_dev_configure"));
    if (!configure)
        errx(1, "dlsym(rte_eth_dev_configure): %s", dlerror());

    rte_eth_conf conf = *config;
    conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
    conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_TIMESTAMP | RTE_ETH_RX_OFFLOAD_RSS_HASH;
    auto& rss = conf.rx_adv_conf.rss_conf;
    rss.rss_hf |= RTE_ETH_RSS_NONFRAG_IPV4_TCP;
    // Use mlx5's fixed 40-byte Toeplitz key on every stack. start_port() reads it back.
    rss.rss_key = nullptr;
    rss.rss_key_len = 0;
    return configure(port, rx_queues, tx_queues, &conf);
}

#ifdef MASSTREE_RECORD_DAEMON
extern "C" __attribute__((visibility("default"))) int rte_eth_dev_start(uint16_t port) {
    auto start = reinterpret_cast<decltype(&rte_eth_dev_start)>(
        dlsym(RTLD_NEXT, "rte_eth_dev_start"));
    if (!start)
        errx(1, "dlsym(rte_eth_dev_start): %s", dlerror());
    int rc = start(port);
    if (!rc)
        ethdev::start_port(ethdev::number("SB_PORT"));
    return rc;
}
#endif

namespace ethdev {

static_assert(sizeof(Frame) == 16);
static_assert(sizeof(TxFrame) == 8);
static Capture* cap;
static uint16_t live_port;
static int ts_offset;
static uint64_t ts_mask;
static Frame *frame_next, *frame_limit;
static TxFrame *sent_next, *sent_limit;
static Burst *rx_next, *tx_next;
static eth_rx_burst_t orig_rx;
static eth_tx_burst_t orig_tx;

static uint16_t rx_burst(void* queue, rte_mbuf** pkts, uint16_t count);
static uint16_t tx_burst(void* queue, rte_mbuf** pkts, uint16_t count);

static void sample_clock(Clock& out) {
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < 8; ++i) {
        uint64_t nic = 0, t0 = rte_rdtsc_precise();
        int rc = rte_eth_read_clock(live_port, &nic);
        uint64_t t1 = rte_rdtsc_precise();
        if (rc)
            errx(1, "rte_eth_read_clock(%u) failed (%d)", live_port, rc);
        uint64_t span = t1 - t0;
        if (span < best) {
            best = span;
            out = {t0 + span / 2, nic};
        }
    }
}

Capture* start_port(int port) {
    if (rte_eth_dev_count_avail() != 1)
        errx(1, "ethdev recording requires one port");
    const char* address = getenv("SB_ADDRESS");
    in_addr addr;
    if (!address || inet_pton(AF_INET, address, &addr) != 1)
        errx(1, "invalid or missing SB_ADDRESS");

    live_port = rte_eth_find_next(0);
    struct rte_eth_dev_info info{};
    if (int rc = rte_eth_dev_info_get(live_port, &info))
        errx(1, "rte_eth_dev_info_get(%u) failed (%d)", live_port, rc);
    if (info.nb_rx_queues != 1 || info.nb_tx_queues != 1 || info.hash_key_size < 16)
        errx(1, "ethdev recording needs one RX and TX queue and at least 16 RSS key bytes");
    uint8_t key[sizeof(Capture::key)]{};
    rte_eth_rss_conf rss{};
    rss.rss_key = key;
    rss.rss_key_len = info.hash_key_size;
    if (int rc = rte_eth_dev_rss_hash_conf_get(live_port, &rss))
        errx(1, "rte_eth_dev_rss_hash_conf_get(%u) failed (%d)", live_port, rc);
    constexpr uint64_t partial = RTE_ETH_RSS_L3_SRC_ONLY | RTE_ETH_RSS_L3_DST_ONLY
                               | RTE_ETH_RSS_L4_SRC_ONLY | RTE_ETH_RSS_L4_DST_ONLY;
    if (rss.rss_key_len != info.hash_key_size || !(rss.rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_TCP)
        || (rte_eth_rss_hf_refine(rss.rss_hf) & partial)
        || (rss.algorithm != RTE_ETH_HASH_FUNCTION_DEFAULT && rss.algorithm != RTE_ETH_HASH_FUNCTION_TOEPLITZ))
        errx(1, "ethdev recording needs the IPv4 TCP 4-tuple Toeplitz RSS key");

    struct rte_mbuf_dynfield field{};
    ts_offset = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, &field);
    int bit = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME, nullptr);
    if (ts_offset < 0 || field.size != sizeof(rte_mbuf_timestamp_t) || bit < 0)
        errx(1, "ethdev RX timestamp unavailable");
    ts_mask = uint64_t{1} << bit;

    cap = map_capture(true);
    cap->server = {ntohl(addr.s_addr), uint16_t(port)};
    memcpy(cap->key, key, info.hash_key_size);
    cap->key_size = info.hash_key_size;
    cap->hz = rte_get_tsc_hz();
    cap->last = {};
    cap->deadline = UINT64_MAX;
    cap->nrx = 0;
    cap->ntx = 0;

    frame_next = cap->frames;
    frame_limit = std::end(cap->frames);
    sent_next = cap->sent;
    sent_limit = std::end(cap->sent);
    // Only nonempty bursts are recorded, so the frame bounds also cover these cursors.
    rx_next = cap->rx;
    tx_next = cap->tx;
    sample_clock(cap->first);

    // DPDK 26.03 publishes the PMD functions at port start. Install once on
    // the sole owner before listen and keep recording through the last flush.
    auto& ops = rte_eth_fp_ops[live_port];
    orig_rx = ops.rx_pkt_burst;
    orig_tx = ops.tx_pkt_burst;
    ops.rx_pkt_burst = rx_burst;
    ops.tx_pkt_burst = tx_burst;
    return cap;
}

#ifdef USE_MTCP
extern "C" void sb_ethdev_detach(void) {
    if (!orig_rx)
        return;
    auto& ops = rte_eth_fp_ops[live_port];
    ops.rx_pkt_burst = orig_rx;
    ops.tx_pkt_burst = orig_tx;
    orig_rx = nullptr;
}
#endif

template <typename T>
static bool read_hdr(const rte_mbuf* m, uint32_t off, T& out) {
    // Split headers land in out. A contiguous header can be unaligned.
    const void* p = rte_pktmbuf_read(m, off, sizeof(T), &out);
    if (p && p != &out)
        memcpy(&out, p, sizeof(T));
    return p != nullptr;
}

static TxFrame parse_tx(const rte_mbuf* m) {
    uint32_t l2 = sizeof(rte_ether_hdr);
    uint16_t type;
    for (;;) {
        if (!read_hdr(m, l2 - sizeof(type), type))
            return {};
        if (type == htons(RTE_ETHER_TYPE_IPV4))
            break;
        if (type != htons(RTE_ETHER_TYPE_VLAN) && type != htons(RTE_ETHER_TYPE_QINQ))
            return {};
        l2 += sizeof(rte_vlan_hdr);
    }

    rte_ipv4_hdr ip;
    if (!read_hdr(m, l2, ip) || (ip.version_ihl >> 4) != 4 || ip.next_proto_id != IPPROTO_TCP
        || ntohl(ip.src_addr) != cap->server.ip
        || (ntohs(ip.fragment_offset) & (RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK)))
        return {};
    uint32_t ihl = rte_ipv4_hdr_len(&ip);
    // For TSO the IPv4 length need not cover the full mbuf chain.
    uint32_t available = m->pkt_len - l2;
    uint32_t total = (m->ol_flags & RTE_MBUF_F_TX_TCP_SEG) ? available : ntohs(ip.total_length);
    if (ihl < sizeof(ip) || total < ihl + sizeof(rte_tcp_hdr) || total > available)
        return {};

    rte_tcp_hdr tcp;
    if (!read_hdr(m, l2 + ihl, tcp) || ntohs(tcp.src_port) != cap->server.port)
        return {};
    uint32_t thl = (tcp.data_off >> 4) * 4;
    if (thl < sizeof(tcp) || ihl + thl >= total || total - ihl - thl > UINT16_MAX)
        return {};
    return {ntohl(ip.dst_addr), ntohs(tcp.dst_port), uint16_t(total - ihl - thl)};
}

static uint16_t rx_burst(void* queue, rte_mbuf** pkts, uint16_t count) {
    uint16_t n = orig_rx(queue, pkts, count);
    if (!n)
        return 0;
    uint64_t tsc = __rdtsc();
    if (__builtin_expect(tsc >= __atomic_load_n(&cap->deadline, __ATOMIC_RELAXED), 0)) {
        sample_clock(cap->last);
        __atomic_store_n(&cap->deadline, UINT64_MAX, __ATOMIC_RELAXED);
    }
    if (__builtin_expect(frame_limit - frame_next < n, 0))
        errx(1, "ethdev: RX frame capacity exhausted");

    Frame* dst = frame_next;
    for (uint16_t i = 0; i < n; ++i) {
        const rte_mbuf* m = pkts[i];
        uint64_t ol = m->ol_flags;
        uint64_t nic = (ol & ts_mask) ? *RTE_MBUF_DYNFIELD(m, ts_offset, const rte_mbuf_timestamp_t*) : 0;
        uint32_t rss = (ol & RTE_MBUF_F_RX_RSS_HASH) ? m->hash.rss : 0;
        *dst++ = {nic, rss, m->pkt_len};
    }
    frame_next = dst;
    *rx_next++ = {tsc, uint64_t(dst - cap->frames)};
    __atomic_store_n(&cap->nrx, uint64_t(rx_next - cap->rx), __ATOMIC_RELEASE);
    return n;
}

static uint16_t tx_burst(void* queue, rte_mbuf** pkts, uint16_t count) {
    if (__builtin_expect(sent_limit - sent_next < count, 0))
        errx(1, "ethdev: TX frame capacity exhausted");

    // The PMD can free accepted mbufs. Reuse any rejected suffix on the next call.
    TxFrame* dst = sent_next;
    for (uint16_t i = 0; i < count; ++i)
        dst[i] = parse_tx(pkts[i]);

    uint16_t n = orig_tx(queue, pkts, count);
    if (!n)
        return 0;
    uint64_t tsc = __rdtsc();
    sent_next = dst + n;
    *tx_next++ = {tsc, uint64_t(sent_next - cap->sent)};
    __atomic_store_n(&cap->ntx, uint64_t(tx_next - cap->tx), __ATOMIC_RELEASE);
    return n;
}

} // namespace ethdev
