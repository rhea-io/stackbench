// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#ifndef SOCKET_MUX_ETHDEV_PASS_H
#define SOCKET_MUX_ETHDEV_PASS_H
#include <stdint.h>
#include <x86intrin.h>

/* The single owner advances the recorder cursor as it processes frames. */
extern uint64_t *sb_next;
void sb_record_pass(uint64_t *first, uint64_t tsc);

static inline void record_ethdev_pass(uint64_t *first)
{
    if (sb_next != first && sb_next) sb_record_pass(first, __rdtsc());
}
#endif
