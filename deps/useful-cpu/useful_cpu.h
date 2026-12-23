/* The useful time of a polling thread: the TSC cycles of its loop rounds that
 * handled something (a packet, an application's request or event, a timer that
 * did work). A round that found nothing is idle. The whole round counts, so
 * the time is somewhat too high.
 *
 * Built only with STACKBENCH_USEFUL_CPU. The loop reads the clock once per
 * round and makes no system call. About once a second (2^31 cycles) it keeps
 * the cycles so far in a fixed array, printed at the end with the last round:
 *
 *   useful_cpu thread=NAME lost=0 UNIX_US/USEFUL_CYCLES/TOTAL_CYCLES ...
 *
 * Both counts are cumulative, the time is CLOCK_REALTIME. Between two samples
 * the thread used (useful2 - useful1) / (total2 - total1) of a CPU. */
#ifndef STACKBENCH_USEFUL_CPU_H
#define STACKBENCH_USEFUL_CPU_H

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <x86intrin.h>

#define USEFUL_CPU_PERIOD (UINT64_C(1) << 31)
#define USEFUL_CPU_SAMPLES 2048 /* 25 minutes at 3 GHz */

struct useful_cpu {
    uint64_t round;  /* the current round's begin */
    uint64_t useful; /* cycles of the rounds that handled something */
    uint64_t next;   /* the next sample is due */
    uint64_t begin;  /* useful_cpu_begin()'s clocks */
    uint64_t begin_ns;
    unsigned samples;
    unsigned lost; /* samples that found the array full */
    struct { uint64_t tsc, useful; } sample[USEFUL_CPU_SAMPLES];
};

static inline uint64_t useful_cpu_realtime_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
}

static __attribute__((noinline, cold, unused)) void useful_cpu_sample(struct useful_cpu *u, uint64_t now)
{
    unsigned n = u->samples;
    u->next = now + USEFUL_CPU_PERIOD;
    if (n == USEFUL_CPU_SAMPLES) {
        u->lost++;
        return;
    }
    u->sample[n].tsc = now;
    u->sample[n].useful = u->useful;
    __atomic_store_n(&u->samples, n + 1, __ATOMIC_RELEASE);
}

/* Before the thread's first round. */
static inline void useful_cpu_begin(struct useful_cpu *u)
{
    u->useful = 0;
    u->samples = u->lost = 0;
    u->begin_ns = useful_cpu_realtime_ns();
    u->begin = u->round = __rdtsc();
    useful_cpu_sample(u, u->begin);
}

/* A round ends at now, a TSC value, and the next one begins. */
static inline __attribute__((always_inline)) void useful_cpu_round(struct useful_cpu *u, uint64_t now, int handled)
{
    if (handled) u->useful += now - u->round;
    u->round = now;
    if (__builtin_expect(now >= u->next, 0)) useful_cpu_sample(u, now);
}

/* From any thread: the samples and the last round that has ended. A thread that
 * still runs may be a round ahead. */
static __attribute__((noinline, cold, unused)) void useful_cpu_print(const struct useful_cpu *u, const char *thread, FILE *out)
{
    unsigned n = __atomic_load_n(&u->samples, __ATOMIC_ACQUIRE);
    uint64_t end_ns = useful_cpu_realtime_ns(), end = __rdtsc();
    double ns = (double)(end_ns - u->begin_ns) / (double)(end - u->begin);
    flockfile(out);
    fprintf(out, "useful_cpu thread=%s lost=%u", thread, u->lost);
    uint64_t round = __atomic_load_n(&u->round, __ATOMIC_RELAXED), last = __atomic_load_n(&u->useful, __ATOMIC_RELAXED);
    for (unsigned i = 0; i <= n; i++) {
        uint64_t tsc = i < n ? u->sample[i].tsc : round, useful = i < n ? u->sample[i].useful : last;
        if (i == n && n && tsc <= u->sample[n - 1].tsc) break;
        uint64_t total = tsc - u->begin;
        fprintf(out, " %" PRIu64 "/%" PRIu64 "/%" PRIu64, (u->begin_ns + (uint64_t)((double)total * ns)) / 1000,
                useful, total);
    }
    fputc('\n', out);
    fflush(out);
    funlockfile(out);
}

#endif
