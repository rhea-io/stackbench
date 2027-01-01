// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_record.h"
#include <err.h>
#include <stddef.h>
#include <string.h>
#ifndef ALLOW_EXPERIMENTAL_API
#define ALLOW_EXPERIMENTAL_API // rte_eth_read_clock
#endif
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_ip4.h>
#include <rte_mbuf_dyn.h>
#include <rte_tcp.h>

extern "C" uint64_t sb_rx_acks, sb_tx_acks;

static uint16_t capture_port = RTE_MAX_ETHPORTS;
static int stamp_offset;
static uint64_t stamp_mask;
static bool saw_stamp;

static constexpr uint8_t flag_stamp = 1u << 0;
static constexpr uint8_t flag_rss = 1u << 1;
static constexpr uint8_t flag_tcp = 1u << 2;
static constexpr uint8_t flag_sack = 1u << 3;
static constexpr uint8_t flag_offload = 1u << 4;

static void select_port(uint16_t port) {
    if (capture_port != RTE_MAX_ETHPORTS)
        errx(1, "ethdev: multiple capture ports %u and %u", capture_port, port);
    capture_port = port;
    stamp_offset = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, nullptr);
    int bit = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME, nullptr);
    if (stamp_offset >= 0 && bit >= 0)
        stamp_mask = UINT64_C(1) << bit;
}

extern "C" void sb_eth_clock(uint64_t* tsc, uint64_t* card) {
    *tsc = *card = 0;
    if (!stamp_mask)
        return;
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < 8; ++i) {
        uint64_t ticks, before = rte_rdtsc_precise();
        int rc = rte_eth_read_clock(capture_port, &ticks);
        uint64_t span = rte_rdtsc_precise() - before;
        if (rc) {
            if (saw_stamp)
                errx(1, "ethdev: rte_eth_read_clock(%u) failed after timestamped RX (%d)", capture_port, rc);
            return;
        }
        if (span < best) {
            best = span;
            *tsc = before + span / 2;
            *card = ticks;
        }
    }
}

// DPDK returns packet bytes directly unless the header straddles segments.
// The packet need not meet the header type's alignment.
static inline const uint8_t* read_bytes(const rte_mbuf* m, uint32_t offset, uint32_t length, void* scratch) {
    const void* p = rte_pktmbuf_read(m, offset, length, scratch);
    if (!p)
        errx(1, "ethdev: truncated header at byte %u", offset);
    return static_cast<const uint8_t*>(p);
}

template <typename Header>
static inline const uint8_t* header(const rte_mbuf* m, uint32_t offset, Header& scratch) {
    return read_bytes(m, offset, sizeof(scratch), &scratch);
}

static_assert(sizeof(sb_frame) == 2 * sizeof(uint64_t), "ethdev frame size");

static constexpr int burst_words(uint8_t kind, uint16_t frames) {
    return 2 + frames * (kind == SB_RX ? 4 : 2);
}

static inline void publish(uint8_t kind, uint16_t frames, uint64_t tsc) {
    sb_next[0] = kind | (uint64_t(frames) << 8);
    sb_next[1] = tsc;
    sb_next += burst_words(kind, frames);
}

static bool has_tcp_sack(const rte_mbuf* m, uint32_t offset, uint32_t length) {
    if (!length)
        return false;
    uint8_t scratch[60 - sizeof(rte_tcp_hdr)];
    const uint8_t* opt = read_bytes(m, offset, length, scratch);
    for (uint32_t pos = 0; pos < length; ) {
        uint8_t kind = opt[pos];
        if (kind == 0)
            break;
        if (kind == 1) {
            ++pos;
            continue;
        }
        if (length - pos < 2)
            break;
        uint8_t len = opt[pos + 1];
        if (len < 2 || len > length - pos)
            break;
        if (kind == 5 && len >= 10 && (len - 2) % 8 == 0)
            return true;
        pos += len;
    }
    return false;
}

template <uint8_t kind>
static sb_frame parse_tcp(const rte_mbuf* m, bool offload) {
    // Keep the raw entry even when no complete TCP segment can be parsed.
    sb_frame frame = {};
    uint32_t available = rte_pktmbuf_pkt_len(m);
    if (available < sizeof(rte_ether_hdr))
        return frame;
    rte_ether_hdr eth_scratch;
    uint16_t type;
    memcpy(&type, header(m, 0, eth_scratch) + offsetof(rte_ether_hdr, ether_type), sizeof(type));
    uint32_t l2 = sizeof(rte_ether_hdr);
    while (type == rte_cpu_to_be_16(RTE_ETHER_TYPE_VLAN) || type == rte_cpu_to_be_16(RTE_ETHER_TYPE_QINQ)) {
        if (available - l2 < sizeof(rte_vlan_hdr))
            return frame;
        rte_vlan_hdr vlan_scratch;
        memcpy(&type, header(m, l2, vlan_scratch) + offsetof(rte_vlan_hdr, eth_proto), sizeof(type));
        l2 += sizeof(rte_vlan_hdr);
    }
    available -= l2;
    if (type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4) || available < sizeof(rte_ipv4_hdr))
        return frame;
    rte_ipv4_hdr ip_scratch;
    const uint8_t* ip = header(m, l2, ip_scratch);
    if (ip[offsetof(rte_ipv4_hdr, next_proto_id)] != IPPROTO_TCP)
        return frame;
    uint16_t fragment;
    memcpy(&fragment, ip + offsetof(rte_ipv4_hdr, fragment_offset), sizeof(fragment));
    if (fragment & rte_cpu_to_be_16(RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK))
        return frame;

    // A segmentation offload header need not describe the full byte range.
    uint32_t total = available;
    if (!offload) {
        uint16_t ip_len;
        memcpy(&ip_len, ip + offsetof(rte_ipv4_hdr, total_length), sizeof(ip_len));
        total = rte_be_to_cpu_16(ip_len);
    }
    uint8_t version_ihl = ip[offsetof(rte_ipv4_hdr, version_ihl)];
    uint32_t ihl = (version_ihl & RTE_IPV4_HDR_IHL_MASK) * RTE_IPV4_IHL_MULTIPLIER;
    if ((version_ihl >> 4) != 4 || ihl < sizeof(rte_ipv4_hdr)
        || total < ihl + sizeof(rte_tcp_hdr) || total > available)
        return frame;
    rte_tcp_hdr tcp_scratch;
    const uint8_t* tcp = header(m, l2 + ihl, tcp_scratch);
    uint32_t thl = (tcp[offsetof(rte_tcp_hdr, data_off)] >> 4) * 4;
    if (thl < sizeof(rte_tcp_hdr) || ihl + thl > total || total - ihl - thl > UINT16_MAX)
        return frame;

    uint32_t peer, seq;
    uint16_t src, dst;
    constexpr size_t peer_offset = kind == SB_RX
        ? offsetof(rte_ipv4_hdr, src_addr) : offsetof(rte_ipv4_hdr, dst_addr);
    memcpy(&peer, ip + peer_offset, sizeof(peer));
    memcpy(&seq, tcp + offsetof(rte_tcp_hdr, sent_seq), sizeof(seq));
    memcpy(&src, tcp + offsetof(rte_tcp_hdr, src_port), sizeof(src));
    memcpy(&dst, tcp + offsetof(rte_tcp_hdr, dst_port), sizeof(dst));
    frame.peer = peer;
    frame.seq = seq;
    frame.port = kind == SB_RX ? src : dst;
    frame.length = uint16_t(total - ihl - thl);
    frame.flags = tcp[offsetof(rte_tcp_hdr, tcp_flags)];
    frame.reserved = flag_tcp;
    if (has_tcp_sack(m, l2 + ihl + sizeof(rte_tcp_hdr), thl - sizeof(rte_tcp_hdr)))
        frame.reserved |= flag_sack;
    frame.local_port = kind == SB_RX ? dst : src;
    return frame;
}

template <uint8_t kind>
static void capture(uint16_t port, rte_mbuf** pkts, uint16_t count) {
    if (capture_port != port)
        select_port(port);
    if (sb_limit - sb_next < burst_words(kind, count))
        errx(1, "ethdev: event buffer full");
    uint16_t acks = 0;
    for (uint16_t i = 0; i < count; ++i) {
        const rte_mbuf* m = pkts[i];
        bool stamped = kind == SB_RX && (m->ol_flags & stamp_mask);
        if (stamped)
            saw_stamp = true;
        bool rss = kind == SB_RX && (m->ol_flags & RTE_MBUF_F_RX_RSS_HASH);
        bool offload = m->ol_flags & (kind == SB_TX ? RTE_MBUF_F_TX_TCP_SEG : RTE_MBUF_F_RX_LRO);
        sb_frame frame = parse_tcp<kind>(m, offload);
        if (stamped)
            frame.reserved |= flag_stamp;
        if (rss)
            frame.reserved |= flag_rss;
        if (offload)
            frame.reserved |= flag_offload;

        uint64_t* out = sb_next + burst_words(kind, i);
        memcpy(out, &frame, sizeof(frame));
        if (kind == SB_RX) {
            if (stamped)
                memcpy(out + 2, RTE_MBUF_DYNFIELD(m, stamp_offset, const rte_mbuf_timestamp_t*), sizeof(uint64_t));
            else
                out[2] = 0;
            out[3] = uint64_t(m->hash.rss) | (uint64_t(rte_pktmbuf_pkt_len(m)) << 32);
            if (!frame.length && frame.flags == RTE_TCP_ACK_FLAG)
                ++acks;
        }
    }
    if (kind == SB_RX)
        sb_rx_acks += acks;
}

extern "C" void sb_eth_rx(uint16_t port, rte_mbuf** pkts, uint16_t count) {
    if (!sb_next || !count)
        return;
    // Sample at PMD return, before parsing the burst.
    uint64_t tsc = rte_rdtsc();
    capture<SB_RX>(port, pkts, count);
    publish(SB_RX, count, tsc);
}

extern "C" void sb_eth_tx(uint16_t port, rte_mbuf** pkts, uint16_t count) {
    if (sb_next && count)
        capture<SB_TX>(port, pkts, count);
}

extern "C" void sb_eth_sent(uint16_t count) {
    if (!sb_next || !count)
        return;
    uint64_t tsc = rte_rdtsc();
    uint16_t acks = 0;
    for (uint16_t i = 0; i < count; ++i) {
        sb_frame frame;
        memcpy(&frame, sb_next + burst_words(SB_TX, i), sizeof(frame));
        if (!frame.length && frame.flags == RTE_TCP_ACK_FLAG)
            ++acks;
    }
    sb_tx_acks += acks;
    publish(SB_TX, count, tsc);
}
