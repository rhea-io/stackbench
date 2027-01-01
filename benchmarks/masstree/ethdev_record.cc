// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#ifndef ALLOW_EXPERIMENTAL_API
#define ALLOW_EXPERIMENTAL_API
#endif

#include "record.hh"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <err.h>
#include <inttypes.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_ip4.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_tcp.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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
    // Use mlx5's fixed 40-byte Toeplitz key on every stack. start() reads it back.
    rss.rss_key = nullptr;
    rss.rss_key_len = 0;
    return configure(port, rx_queues, tx_queues, &conf);
}

namespace ethdev {

static_assert(sizeof(Frame) == 16);
static_assert(sizeof(TxFrame) == 8);
static Trace trace;
static const char* out_path;
static uint16_t live_port;
static int ts_offset;
static uint64_t ts_mask, delay_ms, window_ms;
static Frame *frame_next, *frame_limit;
static TxFrame *sent_next, *sent_limit;
static Burst *rx_next, *tx_next;
static eth_rx_burst_t orig_rx;
static eth_tx_burst_t orig_tx;
Request *next, *limit;
uint64_t after = UINT64_MAX;

static uint16_t rx_burst(void* queue, rte_mbuf** pkts, uint16_t count);
static uint16_t tx_burst(void* queue, rte_mbuf** pkts, uint16_t count);

static uint32_t number(const char* name) {
    const char* s = getenv(name);
    if (!s || *s < '0' || *s > '9')
        errx(1, "missing or invalid %s", name);
    char* end;
    unsigned long n = strtoul(s, &end, 10);
    if (*end || n > UINT32_MAX)
        errx(1, "invalid %s", name);
    return n;
}

template <typename T>
static void prealloc(std::vector<T>& v, size_t n, T*& cur, T*& end) {
    v.resize(n); // Value-initialize (first touch) on the owner before listen.
    cur = v.data();
    end = cur + n;
}

static int sample_clock(uint16_t port, Clock& out) {
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < 8; ++i) {
        uint64_t nic = 0, t0 = rte_rdtsc_precise();
        int rc = rte_eth_read_clock(port, &nic);
        uint64_t t1 = rte_rdtsc_precise();
        if (rc)
            return rc;
        uint64_t span = t1 - t0;
        if (span < best) {
            best = span;
            out = {t0 + span / 2, nic};
        }
    }
    return 0;
}

void start(int owners, int port) {
    out_path = getenv("SB_OUT");
    if (!out_path)
        return;
    if (*out_path != '/')
        errx(1, "SB_OUT must be an absolute path");
    if (owners != 1 || rte_eth_dev_count_avail() != 1)
        errx(1, "ethdev recording requires one owner and one port");
    const char* address = getenv("SB_ADDRESS");
    in_addr addr;
    if (!address || inet_pton(AF_INET, address, &addr) != 1)
        errx(1, "invalid or missing SB_ADDRESS");
    trace.server = {ntohl(addr.s_addr), uint16_t(port)};
#if defined(USE_SEASTAR) || defined(USE_IX) || defined(USE_DEMIKERNEL)
    trace.rx_header = 54;
#endif
    after = number("SB_AFTER");
    delay_ms = number("SB_DELAY");
    window_ms = number("SB_WINDOW");
    if (!window_ms)
        errx(1, "SB_WINDOW must be positive");

    live_port = rte_eth_find_next(0);
    struct rte_eth_dev_info info{};
    if (int rc = rte_eth_dev_info_get(live_port, &info))
        errx(1, "rte_eth_dev_info_get(%u) failed (%d)", live_port, rc);
    if (info.nb_rx_queues != 1 || info.nb_tx_queues != 1 || info.hash_key_size < 16)
        errx(1, "ethdev recording needs one RX and TX queue and at least 16 RSS key bytes");
    trace.key.resize(info.hash_key_size);
    rte_eth_rss_conf rss{};
    rss.rss_key = trace.key.data();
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
    trace.hz = rte_get_tsc_hz();
    if (!trace.hz)
        errx(1, "ethdev TSC frequency unavailable");

    // Capture through drain even for short scoring windows. 64 Mi requests covers
    // the 100k preload and 950k/s for 10 + 60 s. Leave room for ACKs in both directions.
    constexpr size_t requests = 64ULL << 20;
    trace.peers.reserve(256);
    prealloc(trace.requests, requests, next, limit);
    prealloc(trace.frames, requests * 3 / 2, frame_next, frame_limit);
    prealloc(trace.sent, requests * 2, sent_next, sent_limit);
    // Only nonempty bursts are recorded, so the frame bounds also cover these cursors.
    trace.rx.resize(trace.frames.size());
    trace.tx.resize(trace.sent.size());
    rx_next = trace.rx.data();
    tx_next = trace.tx.data();
    if (int rc = sample_clock(live_port, trace.first))
        errx(1, "rte_eth_read_clock(%u) failed (%d)", live_port, rc);

    // DPDK 26.03 publishes the PMD functions at port start. Install once on
    // the sole owner before listen and keep recording through the last flush.
    auto& ops = rte_eth_fp_ops[live_port];
    orig_rx = ops.rx_pkt_burst;
    orig_tx = ops.tx_pkt_burst;
    ops.rx_pkt_burst = rx_burst;
    ops.tx_pkt_burst = tx_burst;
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

uint32_t opened(const sockaddr_in& peer) {
    if (!next)
        return 0;
    trace.peers.push_back({ntohl(peer.sin_addr.s_addr), ntohs(peer.sin_port)});
    return trace.peers.size() - 1;
}

void window() {
    uint64_t now = rte_rdtsc_precise();
    after = UINT64_MAX;
    auto ticks = [](uint64_t ms) { return uint64_t((__uint128_t(ms) * trace.hz + 999) / 1000); };
    trace.start = now + ticks(delay_ms);
    trace.stop = now + ticks(delay_ms + window_ms);
}

int calibrate_end() {
    if (next) {
        if (int rc = sample_clock(live_port, trace.last)) {
            warnx("rte_eth_read_clock(%u) failed (%d)", live_port, rc);
            return 1;
        }
    }
    return 0;
}

int finish(int status) {
    if (!next || status)
        return status;
    if (!trace.stop || trace.last.tsc < trace.stop)
        errx(1, "ethdev recording ended before the scoring window completed");

    timespec wall;
    uint64_t before = rte_rdtsc_precise();
    if (clock_gettime(CLOCK_REALTIME, &wall))
        err(1, "clock_gettime(CLOCK_REALTIME)");
    uint64_t mid = before + (rte_rdtsc_precise() - before) / 2;
    auto unix_ns = [&](uint64_t tsc) {
        return uint64_t(wall.tv_sec) * 1000000000 + wall.tv_nsec
             - uint64_t(__uint128_t(mid - tsc) * 1000000000 / trace.hz);
    };
    fprintf(stderr, "ethdev scored window tsc=[%" PRIu64 ",%" PRIu64 ") hz=%" PRIu64
            " unix_ns=[%" PRIu64 ",%" PRIu64 ")\n",
            trace.start, trace.stop, trace.hz, unix_ns(trace.start), unix_ns(trace.stop));

    trace.requests.resize(next - trace.requests.data());
    trace.frames.resize(frame_next - trace.frames.data());
    trace.rx.resize(rx_next - trace.rx.data());
    trace.tx.resize(tx_next - trace.tx.data());
    trace.sent.resize(sent_next - trace.sent.data());
    FILE* csv = fopen(out_path, "w");
    if (!csv)
        err(1, "%s", out_path);
    report(trace, csv);
    bool failed = ferror(csv);
    if (fclose(csv) || failed)
        err(1, "writing %s", out_path);
    return 0;
}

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
        || ntohl(ip.src_addr) != trace.server.ip
        || (ntohs(ip.fragment_offset) & (RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK)))
        return {};
    uint32_t ihl = rte_ipv4_hdr_len(&ip);
    // For TSO the IPv4 length need not cover the full mbuf chain.
    uint32_t available = m->pkt_len - l2;
    uint32_t total = (m->ol_flags & RTE_MBUF_F_TX_TCP_SEG) ? available : ntohs(ip.total_length);
    if (ihl < sizeof(ip) || total < ihl + sizeof(rte_tcp_hdr) || total > available)
        return {};

    rte_tcp_hdr tcp;
    if (!read_hdr(m, l2 + ihl, tcp) || ntohs(tcp.src_port) != trace.server.port)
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
    *rx_next++ = {tsc, uint64_t(dst - trace.frames.data())};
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
    *tx_next++ = {tsc, uint64_t(sent_next - trace.sent.data())};
    return n;
}

} // namespace ethdev
