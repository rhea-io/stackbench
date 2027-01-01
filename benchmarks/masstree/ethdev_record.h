// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#pragma once

#include <stdint.h>

#define SB_MAGIC UINT64_C(0x5342455448440004)
#define SB_FIRST (UINT64_C(1) << 32)

enum {
    SB_RX = 1, SB_TX, SB_OPEN, SB_CLOSE, SB_READ, SB_WRITE, SB_REQUEST,
    SB_PASS, SB_END, SB_QUIET, SB_RESUME, SB_SKIP
};

// A burst starts with kind | count << 8 | optional SB_FIRST, then a full TSC.
// Peer IPv4, sequence and both ports retain wire order. Each RX frame is
// followed by a raw card tick word, valid when reserved bit 0 is set.
struct sb_frame {
    uint32_t peer, seq;
    uint16_t port, length;
    uint8_t flags, reserved;
    uint16_t local_port;
};

struct sb_header {
    // count includes warmup. The counted window spans word offsets [first, last).
    uint64_t magic, count, first, last;
    uint64_t hz, start_ns, stop_ns;  // TSC frequency and UTC nanoseconds
    uint64_t tsc0, card0, tsc1, card1;  // bracketed anchors in native ticks, zero without a card clock
    uint64_t empty_rx, empty_tx, rx_acks, tx_acks;  // counted window only
    uint64_t unlogged_rx;  // RX clocks without a recorded frame in the counted window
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
// SB_REQUEST bits 24–39 hold the low 16 bits of the absolute parsed end.
// Bits 40–55 hold the reply delta (zero means incomplete). The first end
// in each direction includes the handshake.
void sb_record_request(int fd, uint64_t end);
void sb_record_reply(int fd, uint64_t buffered);
void sb_record_window(uint64_t served);

#ifdef __cplusplus
}
#endif
