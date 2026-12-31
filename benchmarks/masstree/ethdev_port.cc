// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_record.h"
#include <err.h>
#include <string.h>
#ifndef ALLOW_EXPERIMENTAL_API
#define ALLOW_EXPERIMENTAL_API // rte_eth_read_clock
#endif
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_ip4.h>
#include <rte_mbuf_dyn.h>
#include <rte_tcp.h>

extern "C" uint64_t sb_rx_acks, sb_tx_acks, sb_unlogged_rx;

// Keep offered indices so we can trim both lists without touching accepted mbufs.
static uint16_t tx_frame_index[UINT16_MAX], tx_frame_count;
static uint16_t tx_ack_index[UINT16_MAX], tx_ack_count;
static uint16_t capture_port = RTE_MAX_ETHPORTS;
static int stamp_offset;
static uint64_t stamp_mask;
static bool saw_stamp;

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

template <typename Header>
static inline Header header(const rte_mbuf* m, uint32_t offset) {
    Header scratch, h;
    const void* p = rte_pktmbuf_read(m, offset, sizeof(h), &scratch);
    if (!p)
        errx(1, "ethdev: truncated header at byte %u", offset);
    // An unaligned load from the packet or split-header scratch, inlined by field.
    memcpy(&h, p, sizeof(h));
    return h;
}

static_assert(sizeof(sb_frame) == 2 * sizeof(uint64_t), "ethdev frame size");

static constexpr int burst_words(uint8_t kind, uint16_t frames) {
    return 2 + frames * (kind == SB_RX ? 3 : 2);
}

static inline void publish(uint8_t kind, uint16_t frames, uint64_t tsc) {
    sb_next[0] = kind | (uint64_t(frames) << 8);
    sb_next[1] = tsc;
    sb_next += burst_words(kind, frames);
}

template <uint8_t kind>
static uint16_t capture(uint16_t port, rte_mbuf** pkts, uint16_t count) {
    if (capture_port != port)
        select_port(port);
    uint16_t frames = 0, acks = 0;
    for (uint16_t i = 0; i < count; ++i) {
        const rte_mbuf* m = pkts[i];
        bool stamped = kind == SB_RX && (m->ol_flags & stamp_mask);
        if (stamped)
            saw_stamp = true;
        uint16_t type = header<rte_ether_hdr>(m, 0).ether_type;
        uint32_t l2 = sizeof(rte_ether_hdr);
        while (type == rte_cpu_to_be_16(RTE_ETHER_TYPE_VLAN) || type == rte_cpu_to_be_16(RTE_ETHER_TYPE_QINQ)) {
            type = header<rte_vlan_hdr>(m, l2).eth_proto;
            l2 += sizeof(rte_vlan_hdr);
        }
        if (type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))
            continue;
        auto ip = header<rte_ipv4_hdr>(m, l2);
        if (ip.next_proto_id != IPPROTO_TCP)
            continue;
        if (ip.fragment_offset & rte_cpu_to_be_16(RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK))
            errx(1, "ethdev: fragmented IPv4/TCP packet");

        // A segmentation offload header need not describe the full byte range.
        uint32_t available = rte_pktmbuf_pkt_len(m) - l2;
        uint32_t total = m->ol_flags & (kind == SB_TX ? RTE_MBUF_F_TX_TCP_SEG : RTE_MBUF_F_RX_LRO)
            ? available : rte_be_to_cpu_16(ip.total_length);
        uint32_t ihl = rte_ipv4_hdr_len(&ip);
        if (ip.version != 4 || ihl < sizeof(ip) || total < ihl + sizeof(rte_tcp_hdr) || total > available)
            errx(1, "ethdev: invalid IPv4 header or length");
        auto tcp = header<rte_tcp_hdr>(m, l2 + ihl);
        uint32_t thl = (tcp.data_off >> 4) * 4;
        if (thl < sizeof(tcp) || ihl + thl > total || total - ihl - thl > UINT16_MAX)
            errx(1, "ethdev: invalid TCP header or unrepresentable payload length");
        uint16_t length = total - ihl - thl;
        if (!length && !(tcp.tcp_flags & RTE_TCP_SYN_FLAG)) {
            if (tcp.tcp_flags == RTE_TCP_ACK_FLAG) {
                if (kind == SB_TX)
                    tx_ack_index[acks] = i;
                ++acks;
            }
            continue;
        }
        if (sb_limit - sb_next < burst_words(kind, frames + 1))
            errx(1, "ethdev: event buffer full");

        uint64_t* out = sb_next + burst_words(kind, frames);
        sb_frame frame = {
            kind == SB_RX ? ip.src_addr : ip.dst_addr, tcp.sent_seq,
            kind == SB_RX ? tcp.src_port : tcp.dst_port, length,
            tcp.tcp_flags, uint8_t(stamped), kind == SB_RX ? tcp.dst_port : tcp.src_port
        };
        memcpy(out, &frame, sizeof(frame));
        if (kind == SB_RX) {
            if (stamped)
                memcpy(out + 2, RTE_MBUF_DYNFIELD(m, stamp_offset, const rte_mbuf_timestamp_t*), sizeof(uint64_t));
            else
                out[2] = 0;
        } else
            tx_frame_index[frames] = i;
        ++frames;
    }
    if (kind == SB_TX)
        tx_ack_count = acks;
    else
        sb_rx_acks += acks;
    return frames;
}

extern "C" void sb_eth_rx(uint16_t port, rte_mbuf** pkts, uint16_t count) {
    if (!sb_next || !count)
        return;
    // Sample at PMD return, before we can tell whether this burst is all ACKs.
    uint64_t tsc = rte_rdtsc();
    uint16_t frames = capture<SB_RX>(port, pkts, count);
    if (frames)
        publish(SB_RX, frames, tsc);
    else
        ++sb_unlogged_rx;
}

extern "C" void sb_eth_tx(uint16_t port, rte_mbuf** pkts, uint16_t count) {
    if (sb_next && count)
        tx_frame_count = capture<SB_TX>(port, pkts, count);
}

extern "C" void sb_eth_sent(uint16_t count) {
    if (!sb_next || !count)
        return;
    if (tx_frame_count && tx_frame_index[0] < count) {
        uint64_t tsc = rte_rdtsc();
        while (tx_frame_index[tx_frame_count - 1] >= count)
            --tx_frame_count;
        publish(SB_TX, tx_frame_count, tsc);
    }
    while (tx_ack_count && tx_ack_index[tx_ack_count - 1] >= count)
        --tx_ack_count;
    sb_tx_acks += tx_ack_count;
}
