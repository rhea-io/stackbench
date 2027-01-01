// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#pragma once

#include <err.h>
#include <stddef.h>
#include <stdint.h>
#include <x86intrin.h>

int sb_record_start();
int sb_record_finish();
void sb_record_window(uint64_t served);
void sb_record_prepare_rx();

extern uint64_t sb_check_at;
extern bool sb_rx_metadata;
extern volatile uint64_t *sb_cursor, *sb_limit;

// These stores are the measurement. No reader consumes the words.
static inline volatile uint64_t* sb_reserve(size_t words) {
    volatile uint64_t* out = sb_cursor;
    if (size_t(sb_limit - out) < words)
        errx(1, "ethdev floor: event buffer full");
    sb_cursor += words;
    return out;
}

static inline void sb_record_request(int fd, uint64_t end) {
    uint64_t begin = __rdtsc();
    volatile uint64_t* out = sb_reserve(3);
    out[0] = begin;
    out[1] = end;
    out[2] = fd;
}

static inline void sb_record_reply() {
    uint64_t reply = __rdtsc();
    *sb_reserve(1) = reply;
}
