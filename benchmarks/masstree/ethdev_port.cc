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

// DPDK returns packet bytes directly unless the header straddles segments.
// The packet need not meet the header type's alignment.
template <typename Header>
static inline const uint8_t* header(const rte_mbuf* m, uint32_t offset, Header& scratch) {
    const void* p = rte_pktmbuf_read(m, offset, sizeof(scratch), &scratch);
    if (!p)
        errx(1, "ethdev: truncated header at byte %u", offset);
    return static_cast<const uint8_t*>(p);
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
        rte_ether_hdr eth_scratch;
        uint16_t type;
        memcpy(&type, header(m, 0, eth_scratch) + offsetof(rte_ether_hdr, ether_type), sizeof(type));
        uint32_t l2 = sizeof(rte_ether_hdr);
        while (type == rte_cpu_to_be_16(RTE_ETHER_TYPE_VLAN) || type == rte_cpu_to_be_16(RTE_ETHER_TYPE_QINQ)) {
            rte_vlan_hdr vlan_scratch;
            memcpy(&type, header(m, l2, vlan_scratch) + offsetof(rte_vlan_hdr, eth_proto), sizeof(type));
            l2 += sizeof(rte_vlan_hdr);
        }
        if (type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))
            continue;
        rte_ipv4_hdr ip_scratch;
        const uint8_t* ip = header(m, l2, ip_scratch);
        if (ip[offsetof(rte_ipv4_hdr, next_proto_id)] != IPPROTO_TCP)
            continue;
        uint16_t fragment;
        memcpy(&fragment, ip + offsetof(rte_ipv4_hdr, fragment_offset), sizeof(fragment));
        if (fragment & rte_cpu_to_be_16(RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK))
            errx(1, "ethdev: fragmented IPv4/TCP packet");

        // A segmentation offload header need not describe the full byte range.
        uint32_t available = rte_pktmbuf_pkt_len(m) - l2;
        uint32_t total = available;
        if (!(m->ol_flags & (kind == SB_TX ? RTE_MBUF_F_TX_TCP_SEG : RTE_MBUF_F_RX_LRO))) {
            uint16_t ip_len;
            memcpy(&ip_len, ip + offsetof(rte_ipv4_hdr, total_length), sizeof(ip_len));
            total = rte_be_to_cpu_16(ip_len);
        }
        uint8_t version_ihl = ip[offsetof(rte_ipv4_hdr, version_ihl)];
        uint32_t ihl = (version_ihl & RTE_IPV4_HDR_IHL_MASK) * RTE_IPV4_IHL_MULTIPLIER;
        if ((version_ihl >> 4) != 4 || ihl < sizeof(rte_ipv4_hdr)
            || total < ihl + sizeof(rte_tcp_hdr) || total > available)
            errx(1, "ethdev: invalid IPv4 header or length");
        rte_tcp_hdr tcp_scratch;
        const uint8_t* tcp = header(m, l2 + ihl, tcp_scratch);
        uint32_t thl = (tcp[offsetof(rte_tcp_hdr, data_off)] >> 4) * 4;
        if (thl < sizeof(rte_tcp_hdr) || ihl + thl > total || total - ihl - thl > UINT16_MAX)
            errx(1, "ethdev: invalid TCP header or unrepresentable payload length");
        uint16_t length = total - ihl - thl;
        uint8_t flags = tcp[offsetof(rte_tcp_hdr, tcp_flags)];
        if (!length && !(flags & RTE_TCP_SYN_FLAG)) {
            if (flags == RTE_TCP_ACK_FLAG) {
                if (kind == SB_TX)
                    tx_ack_index[acks] = i;
                ++acks;
            }
            continue;
        }
        if (sb_limit - sb_next < burst_words(kind, frames + 1))
            errx(1, "ethdev: event buffer full");

        uint64_t* out = sb_next + burst_words(kind, frames);
        uint32_t peer, seq;
        uint16_t src, dst;
        constexpr size_t peer_offset = kind == SB_RX
            ? offsetof(rte_ipv4_hdr, src_addr) : offsetof(rte_ipv4_hdr, dst_addr);
        memcpy(&peer, ip + peer_offset, sizeof(peer));
        memcpy(&seq, tcp + offsetof(rte_tcp_hdr, sent_seq), sizeof(seq));
        memcpy(&src, tcp + offsetof(rte_tcp_hdr, src_port), sizeof(src));
        memcpy(&dst, tcp + offsetof(rte_tcp_hdr, dst_port), sizeof(dst));
        sb_frame frame = {
            peer, seq, kind == SB_RX ? src : dst, length,
            flags, uint8_t(stamped), kind == SB_RX ? dst : src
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
