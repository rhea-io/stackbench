/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* Receive-poll timing and empty-poll gaps when SB_BURST_TIMES=1; included by one source file, so all state is static.
 * Each poll reads the clock twice, so every gap includes that cost. "own" in the last line is the mean gap of polls
 * that do nothing, measured once at the start, to subtract. */
#ifndef SB_BURST_TIMES_H
#define SB_BURST_TIMES_H

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* Volatile because the SIGTERM handler may run on another thread while the polling thread updates it. */
static volatile struct {
    uint64_t empty;                 /* start TSC of the last poll if it returned nothing, else 0 */
    uint64_t bursts[65], ticks[65]; /* by number of frames */
    uint64_t gaps[257];             /* gaps[i]: 16*i..16*i+15 ticks; gaps[256]: 4096 ticks or more */
} sb_burst;
static int sb_burst_on;
static uint64_t sb_burst_own;

/* The TSC before a poll, or 0 while off. */
static inline uint64_t sb_burst_begin(void)
{
    return sb_burst_on ? __builtin_ia32_rdtsc() : 0;
}

/* After a poll, with its start TSC and frame count (at most 64). Does nothing while off. Counts here, not before the
 * poll, so that a burst's time holds none of it. */
static inline void sb_burst_end(uint64_t start, unsigned frames)
{
    if (!start) return;
    uint64_t end = __builtin_ia32_rdtsc();
    if (__builtin_expect(frames > 64, 0)) {
        dprintf(STDERR_FILENO, "sb: burst-times frames=%u exceeds 64\n", frames);
        _exit(1);
    }
    uint64_t empty = sb_burst.empty, gap = (start - empty) / 16;
    if (empty) sb_burst.gaps[gap < 256 ? gap : 256]++;
    sb_burst.bursts[frames]++;
    sb_burst.ticks[frames] += end - start;
    sb_burst.empty = frames ? 0 : start;
}

/* Prints nonzero counts and the summary once, from either the SIGTERM handler or the destructor. */
static void sb_burst_print(void)
{
    static int printed;
    if (__atomic_exchange_n(&printed, 1, __ATOMIC_ACQ_REL)) return;
    uint64_t polls = 0, empty = 0, frames = 0, gaps = 0;
    for (unsigned i = 0; i <= 64; i++) {
        uint64_t b = sb_burst.bursts[i], t = sb_burst.ticks[i];
        if (!b) continue;
        polls += b;
        frames += i * b;
        if (!i) empty = b;
        dprintf(STDERR_FILENO, "sb: burst-times frames=%u bursts=%lu ticks=%lu\n", i, b, t);
    }
    for (unsigned i = 0; i <= 256; i++) {
        uint64_t g = sb_burst.gaps[i];
        if (!g) continue;
        gaps += g;
        dprintf(STDERR_FILENO, "sb: burst-times empty_gap_from=%u count=%lu\n", i * 16u, g);
    }
    dprintf(STDERR_FILENO, "sb: burst-times done polls=%lu empty=%lu frames=%lu gaps=%lu own=%lu\n",
            polls, empty, frames, gaps, sb_burst_own);
}

/* tas-dp has no SIGTERM handler of its own and ends by that signal; print, restore SIG_DFL and re-raise. */
static void sb_burst_sigterm(int sig)
{
    sb_burst_print();
    struct sigaction sa = {.sa_handler = SIG_DFL};
    sigemptyset(&sa.sa_mask);
    sigaction(sig, &sa, NULL);
    raise(sig);
}

/* Unset SB_BURST_TIMES leaves counting off; anything other than "1" ends the process. */
static __attribute__((constructor)) void sb_burst_init(void)
{
    const char *v = getenv("SB_BURST_TIMES");
    if (!v) return;
    if (v[0] != '1' || v[1]) {
        dprintf(STDERR_FILENO, "sb: burst-times: invalid SB_BURST_TIMES=%s\n", v);
        _exit(1);
    }
    struct sigaction sa = {.sa_handler = sb_burst_sigterm};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL)) _exit(1);
    sb_burst_on = 1;
    uint64_t first = __builtin_ia32_rdtsc();
    for (int i = 0; i < 4096; i++) sb_burst_end(sb_burst_begin(), 0);
    sb_burst_own = (__builtin_ia32_rdtsc() - first) / 4096;
    sb_burst.empty = sb_burst.bursts[0] = sb_burst.ticks[0] = 0;
    for (int i = 0; i <= 256; i++) sb_burst.gaps[i] = 0;
}

static __attribute__((destructor)) void sb_burst_fini(void)
{
    if (sb_burst_on) sb_burst_print();
}

#endif
