// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#ifndef SOCKET_MUX_ETHDEV_PASS_H
#define SOCKET_MUX_ETHDEV_PASS_H
#include <stdint.h>
#include <x86intrin.h>

/* The single owner advances the recorder cursor as it processes frames. */
struct sb_event;
extern struct sb_event *sb_next;
void sb_record_pass(const struct sb_event *first, uint64_t tsc);

static inline void record_ethdev_pass(const struct sb_event *first)
{
    if (sb_next != first && sb_next) sb_record_pass(first, __rdtsc());
}
#endif
