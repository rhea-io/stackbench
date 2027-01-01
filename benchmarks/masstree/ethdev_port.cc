// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_record.h"
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>

// Keep the existing DPDK and mux hooks linked. Their cursor stays null so
// empty bursts and pass boundaries never update counters or take timestamps.
extern "C" {
uint64_t* sb_next = nullptr;
uint64_t sb_empty_rx, sb_empty_tx;
void sb_record_pass(uint64_t*, uint64_t) {}
void sb_eth_tx(uint16_t, rte_mbuf**, uint16_t) {}
}

static int stamp_offset;
static uint64_t stamp_mask;

void sb_record_prepare_rx() {
    stamp_offset = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, nullptr);
    int bit = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME, nullptr);
    if (stamp_offset < 0 || bit < 0)
        errx(1, "ethdev floor: RX timestamp field unavailable");
    stamp_mask = UINT64_C(1) << bit;
}

extern "C" void sb_eth_rx(uint16_t, rte_mbuf** pkts, uint16_t count) {
    if (!sb_cursor || !count)
        return;
    uint64_t tsc = __rdtsc();
    if (!sb_rx_metadata) {
        *sb_reserve(1) = tsc;
        return;
    }
    volatile uint64_t* out = sb_reserve(1 + 2 * count);
    *out++ = tsc;
    for (uint16_t i = 0; i < count; ++i) {
        const rte_mbuf* m = pkts[i];
        *out++ = (m->ol_flags & stamp_mask)
            ? *RTE_MBUF_DYNFIELD(m, stamp_offset, const rte_mbuf_timestamp_t*) : 0;
        *out++ = uint64_t(m->hash.rss) | (uint64_t(m->pkt_len) << 32);
    }
}

extern "C" void sb_eth_sent(uint16_t count) {
    if (!sb_cursor || !count)
        return;
    uint64_t tsc = __rdtsc();
    *sb_reserve(1) = tsc;
}
