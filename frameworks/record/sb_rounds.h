/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* The receive bursts of a stack that polls the network in another thread or process than the application's. The one
 * polling thread stamps them into shared memory, and the application's recorder (sb_marks.c) takes them from there. */
#ifndef SB_ROUNDS_H
#define SB_ROUNDS_H

#include <stddef.h>
#include <stdint.h>

/* Room for 2^26 requests if each, and the ACK of each reply, comes in a burst of its own. */
#define SB_ROUNDS_BYTES ((size_t)1 << 30)
enum { SB_ROUNDS_TSC_BITS = 44 };

/* Only the polling thread writes here while it polls, and the first `count` words never change. */
struct sb_rounds {
    uint64_t start;   /* TSC from before the first burst */
    uint64_t count;   /* of complete words */
    uint64_t words[]; /* the low 44 bits of the TSC, 2 hours at 2.4 GHz, below the number of frames */
};

/* Without SB_SHM in the environment this is a no-op. Otherwise SB_SHM names the shared memory to create, which must not
 * exist, and any error ends the process. Call it once before the first poll, on the polling thread if possible: the
 * pages come from the caller's memory node. */
void sb_rounds_start(void);

/* For the inline functions only. NULL while recording is off. Not thread-local: VPP starts on its main thread and polls
 * on a worker. */
extern struct sb_rounds *sb_rounds_shared;

/* The TSC before a burst, or 0 while recording is off. */
static inline uint64_t sb_rounds_begin(void)
{
    return sb_rounds_shared ? __builtin_ia32_rdtsc() : 0;
}

/* After each burst, with the TSC from before it and fewer than 2^20 frames. Does nothing for an empty burst or while
 * recording is off. A full buffer faults on its guard page, with every earlier burst published. */
static inline void sb_rounds_append(uint64_t tsc, unsigned frames)
{
    struct sb_rounds *shared;
    if (!frames || !(shared = sb_rounds_shared)) return;
    uint64_t count = shared->count;
    shared->words[count] = (tsc & (((uint64_t)1 << SB_ROUNDS_TSC_BITS) - 1)) | (uint64_t)frames << SB_ROUNDS_TSC_BITS;
    __atomic_store_n(&shared->count, count + 1, __ATOMIC_RELEASE);
}

#endif
