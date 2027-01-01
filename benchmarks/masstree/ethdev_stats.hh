// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#pragma once

#include <stdint.h>
#include <stdio.h>
#include <vector>

namespace ethdev {

struct Endpoint { uint32_t ip; uint16_t port; }; // Host order.
struct Clock { uint64_t tsc, nic; };
struct Frame { uint64_t nic; uint32_t rss, length; }; // Missing timestamp or RSS is zero.
struct TxFrame { uint32_t ip; uint16_t port, length; }; // Host-order destination and TCP payload bytes (0 if none).
struct Burst { uint64_t poll, end; }; // TSC after RX or TX acceptance and cumulative frame count.
// Per-connection parsed and serialized byte offsets include the handshake.
struct Request { uint64_t begin, end, reply; uint32_t slot; uint64_t reply_end; };

struct Trace {
    Endpoint server;
    std::vector<uint8_t> key; // RSS key in NIC byte order.
    uint64_t hz, start, stop; // TSC frequency and half-open scoring window.
    Clock first, last;
    std::vector<Endpoint> peers; // One slot per accept, never reused.
    std::vector<Request> requests;
    uint32_t rx_header = 66; // Ethernet + IPv4 + TCP, 54 without TCP timestamps.
};

// Each published burst bounds the immutable prefix of its frame array.
struct Packets {
    const Frame* frames;
    const Burst* rx;
    size_t nrx;
    const TxFrame* sent;
    const Burst* tx;
    size_t ntx;
};

void report(const Trace& trace, const Packets& packets, FILE* csv);

} // namespace ethdev
