// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#pragma once

#include <stdint.h>

enum { SB_RX = 1, SB_TX, SB_OPEN, SB_CLOSE, SB_READ, SB_WRITE, SB_REQUEST, SB_PASS };

// Native x86-64 layout (40 bytes). RX/TX addresses, ports and seq retain wire byte order.
struct sb_event {
    uint64_t tsc;  // RX burst or accepted TX burst for frames
    uint8_t kind, flags;  // TCP flags for frames, bit 0 marks a valid REQUEST turn duration
    // Frame length counts payload bytes, possibly aggregated. OPEN ports are peer and server (0 if unknown).
    uint16_t sport, dport, length;
    union {
        struct {
            uint64_t stamp;  // raw card ticks, 0 if absent
            uint32_t src, dst, seq;
        } frame;
        struct {
            int32_t fd;
            union {
                uint32_t address;     // OPEN peer IPv4
                uint32_t turn_ticks;  // REQUEST from final READ or buffered turn start through serialization
            };
            // READ/WRITE use end for the positive byte count of this call.
            // REQUEST stores absolute exclusive stream ends including the handshake, tsc at serialization end.
            // PASS stores the first frame's event index in end, tsc at adapter exit.
            uint64_t end, reply;
        } app;
    };
};

#define SB_MAGIC UINT64_C(0x5342455448440002)

struct sb_header {
    // count includes warmup. The counted window spans event indices [first, last).
    uint64_t magic, count, first, last;
    uint64_t hz, start_ns, stop_ns;  // TSC frequency and UTC nanoseconds
    uint64_t tsc0, card0, tsc1, card1;  // bracketed anchors in native ticks, zero without a card clock
    uint64_t empty_rx, empty_tx, rx_acks, tx_acks;  // counted window only
};

#ifdef __cplusplus
extern "C" {
#endif

int sb_record_start(void);
int sb_record_finish(void);
// Append REQUEST before handling. Serialization updates its reply from UINT64_MAX to the response end.
void sb_record_request(int fd, uint64_t end);
void sb_record_reply(int fd, uint64_t buffered);
void sb_record_window(uint64_t served);

#ifdef __cplusplus
}
#endif
