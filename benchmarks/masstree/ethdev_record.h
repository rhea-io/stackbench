// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#pragma once

#include <stdint.h>

#define SB_MAGIC UINT64_C(0x5342455448440005)
#define SB_FIRST (UINT64_C(1) << 32)

enum {
    SB_RX = 1, SB_TX, SB_OPEN, SB_CLOSE, SB_READ, SB_WRITE, SB_REQUEST,
    SB_PASS, SB_END, SB_QUIET, SB_RESUME, SB_SKIP
};

// A burst starts with kind | count << 8 | optional SB_FIRST, then a full TSC.
// Every frame has an entry, including ACK-only and non-TCP frames.
// RX uses four words [sb_frame (2), raw NIC ticks or 0, rss | pkt_len << 32].
// TX uses two words [sb_frame] per frame in the accepted prefix.
// Peer IPv4, sequence and both ports retain wire order when parsed.
// Bits 0–4 of reserved indicate valid timestamp, valid RSS, parsed IPv4/TCP,
// TCP SACK blocks and RX_LRO/TX_TCP_SEG, respectively.
struct sb_frame {
    uint32_t peer, seq;
    uint16_t port, length;
    uint8_t flags, reserved;
    uint16_t local_port;
};

struct sb_header {
    // v5 count is the number of 64-bit words after this header through shutdown.
    // first/last are bracketed CLOCK_REALTIME midpoint TSCs paired with start_ns/stop_ns.
    uint64_t magic, count, first, last;
    uint64_t hz, start_ns, stop_ns;  // TSC frequency and anchor UTC nanoseconds
    uint64_t tsc0, card0, tsc1, card1;  // NIC anchor pairs in native ticks, zero without a card clock
    uint64_t empty_rx, empty_tx, rx_acks, tx_acks;  // full-trace counters through shutdown
    uint64_t unlogged_rx;  // full-trace RX clocks without a recorded frame
};

#ifdef __cplusplus
extern "C" {
#endif

extern uint64_t *sb_next, *sb_limit;
int sb_record_start(void);
int sb_record_finish(void);
void sb_record_pass(uint64_t *first, uint64_t tsc);
void sb_record_wait_begin(void);
void sb_record_wait_end(int ready);
// SB_REQUEST word 0 holds kind | fd << 8 | (end & 0xffff) << 24 | reply delta << 40.
// Words 1–3 hold the absolute parsed end, request entry TSC and reply entry TSC.
// An incomplete reply leaves both delta and reply TSC zero. The first end in
// each direction includes the handshake.
void sb_record_request(int fd, uint64_t end);
void sb_record_reply(int fd, uint64_t buffered);
void sb_record_window(uint64_t served);

#ifdef __cplusplus
}
#endif
