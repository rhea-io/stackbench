/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 *
 * mark-cost SERVER_CPU POLL_CPU [overrun]: what a mark costs the server thread, and how well it times short work.
 * gcc -O3 -Wall -Wextra -Werror -pthread mark_cost.c -o mark-cost
 *
 * cost:    the same loop of integer and memory work with no mark, or one mark per unit of work: "spread" has each mark
 *          before its unit, "burst" eight marks back to back before the same eight units. Marks include timestamping,
 *          storing a polled state line, and writing a 4K- or 64K-word ring that the poll thread stamps and copies out.
 *          "added" is per mark, the difference from the same round and placement without marks; no_mark_again is noise.
 * span:    two stamps (or two ring marks stamped by the poll thread) around a chain of dependent imuls, 3 core cycles
 *          each. Ordinary work before the first mark is still in flight there. "ordered" brackets each rdtsc with
 *          lfences.
 * state:   the server thread publishes each state through a cache line or a 4K- or 64K-word ring; the poll thread
 *          stamps what it reads. "clocked" also stamps each state in the server thread; "unclocked" doesn't.
 * overrun: stalls the poll thread for 50 ms on the 4K ring while the server writes three laps; must fail with status 1.
 *
 * Unit tsc is ticks of the TSC, which has a constant rate. Unit core is PERF_COUNT_HW_CPU_CYCLES in user mode. Neither
 * is ever converted into the other. */
#define _GNU_SOURCE
#include <cpuid.h>
#include <errno.h>
#include <linux/perf_event.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>

#define INLINE static inline __attribute__((always_inline))
#define NOINLINE static __attribute__((noinline, aligned(64)))
#define COUNT(a) (sizeof(a) / sizeof *(a))

enum {
    SECONDS = 55,        /* SIGALRM ends a run that takes longer */
    MARKS = 2048,        /* of a sample */
    BURST = 8,
    COST_ROUNDS = 1000,
    SPAN_ROUNDS = 50,
    STATE_ROUNDS = 50,
    TABLE = 2048,        /* words: 16 KiB, half of L1d */
    RING_4K = 1 << 12,
    RING_64K = 1 << 16,
    RINGS = 2,
    RING_OUT = 32 << 20, /* words: 256 MiB, beyond LLC, never written twice */
    PAGE = 4096,
    LINES = 128,         /* two cache lines: the L2 prefetcher fetches pairs */
};
enum kind {
    NO_MARK, NO_MARK_AGAIN, RDTSC, RDTSCP, LFENCE_RDTSC, RDTSC_STORE, STATE_STORE, RING_STORE_4K, RING_STORE_64K,
    KINDS, ORDERED = KINDS
};
static const char *const names[] = {"no_mark", "no_mark_again", "rdtsc", "rdtscp", "lfence_rdtsc", "rdtsc_store",
                                    "state_store", "ring_store_4k", "ring_store_64k", "ordered"};
_Static_assert(COUNT(names) == ORDERED + 1, "names");
static const int steps_of[] = {4, 16, 80}; /* of work(), about 11 cycles each */
/* imuls of a chain: 0, 51, 201 and 999 core cycles */
#define LENGTHS(X, ...) X(0, __VA_ARGS__) X(17, __VA_ARGS__) X(67, __VA_ARGS__) X(333, __VA_ARGS__)
static const int lengths[] = {0, 17, 67, 333};
enum { WORKS = COUNT(steps_of), CHAINS = COUNT(lengths) };
_Static_assert((uint64_t)RINGS * 2 * WORKS * COST_ROUNDS * MARKS +
                   (uint64_t)RINGS * CHAINS * SPAN_ROUNDS * 2 * MARKS +
                   (uint64_t)RINGS * 2 * CHAINS * STATE_ROUNDS * MARKS <= RING_OUT,
               "the ring output fits");
_Static_assert(sizeof(_Atomic uint64_t) == 8 && _Alignof(_Atomic uint64_t) == 8, "ring word");

/* A state word: the sequence number from bit 24, the request slot in bits 8 to 23, the state in bits 0 to 7. */
enum { FLUSH = 255, QUIT = 254, RING = 253 };
/* A ring word: the 32-bit sequence number in bits 0 to 31, the 32-bit payload in bits 32 to 63. */
#define RING_FLUSH UINT32_MAX
struct seen {
    uint64_t tsc, word;
};
/* Written by the server thread only, then by the poll thread only, then private to the server thread. */
static _Alignas(LINES) _Atomic uint64_t state;
static _Alignas(LINES) struct {
    _Atomic uint64_t word;
    size_t count;
    const uint64_t *out;
} flushed;
static _Alignas(LINES) struct {
    uint64_t *volatile cursor; /* in memory between two marks, as in poll.rs */
    volatile uint64_t sequence;
    volatile uint32_t ring_sequence[RINGS];
} server;
static _Alignas(LINES) struct seen *seen;
static uint64_t *made; /* the server thread's stamp of each state, and one at the end */
static const uint32_t ring_sizes[RINGS] = {RING_4K, RING_64K};
static _Atomic uint64_t *rings[RINGS];
static uint64_t *ring_out, *ring_out_end;
static int stall_ring;
static _Alignas(PAGE) uint64_t table[TABLE], fresh[TABLE];

__attribute__((noreturn)) static void fail(const char *what, int error) {
    fprintf(stderr, "mark-cost: %s: %s\n", what, error ? strerror(error) : "failed");
    exit(1);
}

/* As poll.rs maps its events: anonymous, every page written beforehand, an inaccessible one after the last. */
static void *map(size_t bytes) {
    bytes = (bytes + PAGE - 1) / PAGE * PAGE;
    void *at = mmap(NULL, bytes + PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (at == MAP_FAILED) fail("mmap", errno);
    if (mprotect(at, bytes, PROT_READ | PROT_WRITE)) fail("mprotect", errno);
    if (madvise(at, bytes, MADV_POPULATE_WRITE)) fail("madvise MADV_POPULATE_WRITE", errno);
    return at;
}

/* ---- marks ---- */

INLINE uint32_t stamp(const enum kind kind) {
    uint32_t low;
    if (kind == RDTSC) __asm__ volatile("rdtsc" : "=a"(low) : : "rcx", "rdx", "memory");
    else if (kind == RDTSCP) __asm__ volatile("rdtscp" : "=a"(low) : : "rcx", "rdx", "memory");
    else if (kind == LFENCE_RDTSC) __asm__ volatile("lfence\n\trdtsc" : "=a"(low) : : "rcx", "rdx", "memory");
    else __asm__ volatile("lfence\n\trdtsc\n\tlfence" : "=a"(low) : : "rcx", "rdx", "memory");
    return low;
}

INLINE uint64_t fenced_tsc(void) {
    _mm_lfence();
    uint64_t time = __rdtsc();
    _mm_lfence();
    return time;
}

INLINE void publish(uint64_t i) {
    uint64_t sequence = server.sequence + 1;
    server.sequence = sequence;
    atomic_store_explicit(&state, sequence << 24 | (i & 1023) << 8 | (i & 1), memory_order_release);
}

INLINE int ring_of(const enum kind kind) { return kind == RING_STORE_4K ? 0 : kind == RING_STORE_64K ? 1 : -1; }

INLINE uint32_t ring_payload(uint64_t i) {
    return 1u | (uint32_t)(i & 1023) << 2 | (uint32_t)i << 12;
}

INLINE void ring_put(const int ring, uint32_t payload) {
    const uint32_t mask = (ring ? RING_64K : RING_4K) - 1;
    uint32_t sequence = server.ring_sequence[ring];
    atomic_store_explicit(&rings[ring][sequence & mask], (uint64_t)payload << 32 | sequence, memory_order_release);
    server.ring_sequence[ring] = sequence + 1;
}

INLINE void mark(const enum kind kind, uint64_t i) {
    if (kind == RDTSC || kind == RDTSCP || kind == LFENCE_RDTSC) (void)stamp(kind);
    if (kind == RDTSC_STORE) { /* Recorder::append */
        uint64_t *cursor = server.cursor;
        if (cursor) {
            uint64_t word = stamp(RDTSC) | UINT64_C(1) << 32 | (i & 1023) << 34 | i << 44;
            __asm__ volatile("mov %1, (%0)" : : "r"(cursor), "r"(word) : "memory");
            server.cursor = cursor + 1;
        }
    }
    if (kind == STATE_STORE) publish(i);
    if (kind == RING_STORE_4K) ring_put(0, ring_payload(i));
    if (kind == RING_STORE_64K) ring_put(1, ring_payload(i));
    /* No instruction. */
    __asm__ volatile("# mark %c0" : : "i"(kind) : "rax", "rcx", "rdx", "memory");
}

/* ---- work ---- */

/* One copy for every loop, so that they differ in their marks only. */
NOINLINE uint64_t work(uint64_t x, int steps) {
    do {
        size_t i = x >> 53;
        x = (x ^ table[i]) * UINT64_C(0x9e3779b97f4a7c15) + 1;
        table[(i + 1) % TABLE] = x;
    } while (--steps > 0);
    return x;
}
_Static_assert(TABLE == 1 << (64 - 53), "index");

INLINE uint64_t chain(uint64_t x, const int length) {
    __asm__ volatile(".rept %c1\n\timul $0x2545f491, %0, %0\n\t.endr" : "+r"(x) : "i"(length) : "cc");
    return x;
}

INLINE uint64_t marked(const enum kind kind, const int burst, uint64_t x, int steps) {
    for (uint64_t i = 0; i < MARKS; i += BURST) {
#pragma GCC unroll 8
        for (int j = 0; j < BURST; j++) {
            mark(kind, i + j);
            if (!burst) x = work(x, steps);
        }
#pragma GCC unroll 8
        for (int j = 0; burst && j < BURST; j++) x = work(x, steps);
    }
    return x;
}
#define LOOP(KIND)                                                                              \
    NOINLINE uint64_t spread_##KIND(uint64_t x, int steps) { return marked(KIND, 0, x, steps); } \
    NOINLINE uint64_t burst_##KIND(uint64_t x, int steps) { return marked(KIND, 1, x, steps); }
LOOP(NO_MARK) LOOP(NO_MARK_AGAIN) LOOP(RDTSC) LOOP(RDTSCP) LOOP(LFENCE_RDTSC) LOOP(RDTSC_STORE) LOOP(STATE_STORE)
LOOP(RING_STORE_4K) LOOP(RING_STORE_64K)
static uint64_t (*const loops[2][KINDS])(uint64_t, int) = {
    {spread_NO_MARK, spread_NO_MARK_AGAIN, spread_RDTSC, spread_RDTSCP, spread_LFENCE_RDTSC, spread_RDTSC_STORE,
     spread_STATE_STORE, spread_RING_STORE_4K, spread_RING_STORE_64K},
    {burst_NO_MARK, burst_NO_MARK_AGAIN, burst_RDTSC, burst_RDTSCP, burst_LFENCE_RDTSC, burst_RDTSC_STORE,
     burst_STATE_STORE, burst_RING_STORE_4K, burst_RING_STORE_64K}};

INLINE uint64_t spans(const enum kind kind, const int length, uint64_t x, uint32_t *ticks) {
    for (int i = 0; i < MARKS; i++) {
        _mm_lfence();
        x = work(x, 1 + i % 8);
        if (kind == RING_STORE_4K || kind == RING_STORE_64K) {
            mark(kind, (uint64_t)(2 * i));
            x = chain(x, length);
            mark(kind, (uint64_t)(2 * i + 1));
        } else {
            uint32_t start = stamp(kind);
            x = chain(x, length);
            ticks[i] = stamp(kind) - start;
        }
    }
    return x;
}
NOINLINE uint64_t run_spans(enum kind kind, int length, uint64_t x, uint32_t *ticks) {
#define SPANS(LENGTH, KIND) if (kind == KIND && length == LENGTH) return spans(KIND, LENGTH, x, ticks);
    LENGTHS(SPANS, RDTSC) LENGTHS(SPANS, RDTSCP) LENGTHS(SPANS, LFENCE_RDTSC) LENGTHS(SPANS, ORDERED)
    LENGTHS(SPANS, RING_STORE_4K) LENGTHS(SPANS, RING_STORE_64K)
    abort();
}

INLINE uint64_t states(const enum kind kind, const int clocked, const int length, uint64_t x) {
    for (uint64_t i = 0; i < MARKS; i++) {
        if (clocked) {
            _mm_lfence();
            made[i] = __rdtsc();
        }
        if (kind == STATE_STORE) publish(i);
        else ring_put(kind == RING_STORE_64K, (uint32_t)i);
        x = chain(x, length);
    }
    made[MARKS] = fenced_tsc();
    return x;
}
NOINLINE uint64_t run_states(enum kind kind, int clocked, int length, uint64_t x) {
#define STATES(LENGTH, KIND, CLOCKED) \
    if (kind == KIND && clocked == CLOCKED && length == LENGTH) return states(KIND, CLOCKED, LENGTH, x);
    LENGTHS(STATES, STATE_STORE, 0) LENGTHS(STATES, STATE_STORE, 1)
    LENGTHS(STATES, RING_STORE_4K, 0) LENGTHS(STATES, RING_STORE_4K, 1)
    LENGTHS(STATES, RING_STORE_64K, 0) LENGTHS(STATES, RING_STORE_64K, 1)
    abort();
}

/* ---- the poll thread ---- */

static void *poll_states(void *unused) {
    uint64_t last = 0;
    size_t count = 0;
    uint32_t ring_next[RINGS] = {0};
    uint64_t *out = ring_out;
    int stall = stall_ring;
    for (;;) {
        uint64_t word = atomic_load_explicit(&state, memory_order_acquire);
        if (word == last) continue;
        _mm_lfence(); /* or a predicted branch lets rdtsc run before the load has its value */
        uint64_t time = __rdtsc();
        last = word;
        if ((word & 255) == QUIT) return unused;
        if ((word & 255) == FLUSH) {
            flushed.count = count;
            atomic_store_explicit(&flushed.word, word, memory_order_release);
            count = 0;
            continue;
        }
        if ((word & 255) == RING) {
            if (count) fail("unflushed states before ring", 0);
            int ring = (int)((word >> 8) & 65535);
            if (ring >= RINGS) fail("bad ring index", 0);
            _Atomic uint64_t *r = rings[ring];
            uint32_t size = ring_sizes[ring], next = ring_next[ring];
            uint64_t *batch = out;
            atomic_store_explicit(&flushed.word, word, memory_order_release);
            for (;;) {
                uint64_t rw = atomic_load_explicit(&r[next & (size - 1)], memory_order_acquire);
                uint32_t seq = (uint32_t)rw;
                if (seq == (uint32_t)(next - size)) continue;
                if (seq != next) fail("the ring overran the poll thread", 0);
                _mm_lfence();
                uint32_t rtime = (uint32_t)__rdtsc();
                next++;
                uint32_t payload = (uint32_t)(rw >> 32);
                if (payload == RING_FLUSH) {
                    ring_next[ring] = next;
                    flushed.out = batch;
                    flushed.count = (size_t)(out - batch);
                    atomic_store_explicit(&flushed.word, rw, memory_order_release);
                    break;
                }
                if (out == ring_out_end) fail("ring output overflow", 0);
                *out++ = (uint64_t)payload << 32 | rtime;
                if (stall && !ring) {
                    stall = 0;
                    struct timespec pause = {.tv_sec = 0, .tv_nsec = 50000000};
                    while (nanosleep(&pause, &pause))
                        if (errno != EINTR) fail("nanosleep", errno);
                }
            }
            continue;
        }
        if (count == MARKS) fail("more states seen than made", 0);
        seen[count++] = (struct seen){time, word};
    }
}

/* Has the poll thread hand over seen[]; returns how many states it has seen since the last time. */
static size_t flush(void) {
    uint64_t word = ++server.sequence << 24 | FLUSH;
    atomic_store_explicit(&state, word, memory_order_release);
    while (atomic_load_explicit(&flushed.word, memory_order_acquire) != word) _mm_pause();
    return flushed.count;
}

/* Switches the poll thread from `state` to ring `ring`, waiting until it is following the ring. */
static void follow_ring(int ring) {
    uint64_t word = ++server.sequence << 24 | (uint64_t)ring << 8 | RING;
    atomic_store_explicit(&state, word, memory_order_release);
    while (atomic_load_explicit(&flushed.word, memory_order_acquire) != word) _mm_pause();
}

/* Flushes ring `ring` so the poll thread returns to `state`; returns its output slice. */
static const uint64_t *flush_ring(int ring, size_t *count) {
    uint32_t sequence = server.ring_sequence[ring];
    uint64_t word = (uint64_t)RING_FLUSH << 32 | sequence;
    ring_put(ring, RING_FLUSH);
    while (atomic_load_explicit(&flushed.word, memory_order_acquire) != word) _mm_pause();
    if (count) *count = flushed.count;
    return flushed.out;
}

/* Flushes ring `ring` and fails unless the poll thread saw every expected payload in order. */
static const uint64_t *check_ring(int ring, size_t expected, int formatted) {
    size_t count;
    const uint64_t *out = flush_ring(ring, &count);
    if (count != expected) fail("ring word count mismatch", 0);
    for (size_t j = 0; j < expected; j++) {
        uint32_t want = formatted ? ring_payload(j) : (uint32_t)j;
        if ((uint32_t)(out[j] >> 32) != want) fail("ring payload mismatch", 0);
    }
    return out;
}

/* ---- counters ---- */

static int perf = -1;
static char perf_state[96];
enum unit { TSC, CORE, INSTRUCTIONS, UNITS };
static const char *const units[] = {"tsc", "core", "instructions"};
struct counts {
    uint64_t of[UNITS], enabled, running;
};

static void no_perf(const char *why, int error) {
    snprintf(perf_state, sizeof perf_state, "unavailable (%s%s%s)", why, error ? ": " : "",
             error ? strerror(error) : "");
    perf = -1;
}

static void open_perf(void) {
    int leader = -1;
    for (int i = 0; i < 2; i++) {
        struct perf_event_attr attr = {
            .type = PERF_TYPE_HARDWARE, .size = sizeof attr,
            .config = i ? PERF_COUNT_HW_INSTRUCTIONS : PERF_COUNT_HW_CPU_CYCLES,
            .read_format = PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
            .exclude_kernel = 1, .exclude_hv = 1,
        };
        int fd = syscall(SYS_perf_event_open, &attr, 0, -1, leader, PERF_FLAG_FD_CLOEXEC);
        if (fd < 0) return no_perf("perf_event_open", errno);
        if (!i) leader = fd;
    }
    perf = leader;
    strcpy(perf_state, "user-mode PERF_COUNT_HW_CPU_CYCLES, group with instructions");
}

static void read_perf(struct counts *c) {
    struct {
        uint64_t events, enabled, running, values[2];
    } group;
    if (perf < 0) return;
    if (read(perf, &group, sizeof group) != sizeof group || group.events != 2) fail("read of the perf group", errno);
    c->enabled = group.enabled, c->running = group.running;
    c->of[CORE] = group.values[0], c->of[INSTRUCTIONS] = group.values[1];
}

static struct counts begin(void) {
    struct counts c = {0};
    read_perf(&c);
    c.of[TSC] = fenced_tsc();
    return c;
}

/* What each of the MARKS iterations since `c` took. */
static void end(const struct counts *c, double each[UNITS]) {
    struct counts now = {.of[TSC] = fenced_tsc()};
    read_perf(&now);
    if (perf >= 0 && now.enabled - c->enabled != now.running - c->running) no_perf("the group was multiplexed", 0);
    for (int u = 0; u < UNITS; u++) each[u] = (double)(now.of[u] - c->of[u]) / MARKS;
}

/* ---- results ---- */

static int ascending(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* Sorts the values; returns their median. */
static double row(const char *part, int size, const char *name, const char *metric, enum unit unit, double *v,
                  size_t n) {
    printf("%s,%d,%s,%s,%s,", part, size, name, metric, units[unit]);
    if (!n || (unit != TSC && perf < 0)) {
        printf("%s,,,,,,\n", n ? "unavailable" : "0");
        return 0;
    }
    qsort(v, n, sizeof *v, ascending);
#define AT(q) v[(size_t)((q) * (n - 1) + 0.5)]
    printf("%zu,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\n", n, v[0], AT(.05), AT(.5), AT(.95), AT(.99), v[n - 1]);
    return AT(.5);
}

static void cost(void) {
    enum { LOOPS = 2 * KINDS };
    static const char *const parts[] = {"cost_spread", "cost_burst"};
    static double each[WORKS][2][KINDS][COST_ROUNDS][UNITS], v[COST_ROUNDS];
    size_t missed[WORKS][2] = {0};
    enum { EVENTS = 2 * WORKS * COST_ROUNDS * MARKS };
    _Static_assert(sizeof(uint64_t) * EVENTS < 256 << 20, "the events fit");
    uint64_t *events = map(256 << 20); /* beyond the last-level cache, and never written twice, as in a recording */
    server.cursor = events;
    for (int r = 0; r < COST_ROUNDS; r++) {
        uint64_t seed = (r + 1) * UINT64_C(0xd1342543de82ef95);
        for (int i = 0; i < TABLE; i++) fresh[i] = seed = seed * UINT64_C(0x5851f42d4c957f2d) + 1;
        for (int w = 0; w < WORKS; w++) {
            uint64_t expected = 0;
            for (int i = 0; i < LOOPS; i++) {
                int loop = (r / 2 + (r % 2 ? LOOPS - 1 - i : i)) % LOOPS; /* each at each place, both ways round */
                int burst = loop / KINDS, kind = loop % KINDS, ring = ring_of(kind);
                if (ring >= 0) follow_ring(ring);
                memcpy(table, fresh, sizeof table);
                struct counts c = begin();
                uint64_t result = loops[burst][kind](seed, steps_of[w]);
                end(&c, each[w][burst][kind][r]);
                if (kind == STATE_STORE) missed[w][burst] += MARKS - flush();
                if (ring >= 0) (void)check_ring(ring, MARKS, 1);
                if (!i) expected = result;
                if (result != expected) fail("the loops' results differ", 0);
            }
        }
    }
    if (server.cursor != events + EVENTS || !events[EVENTS - 1]) fail("not every event was stored", 0);
    for (int w = 0; w < WORKS; w++)
        for (int burst = 0; burst < 2; burst++) {
            for (int kind = 0; kind < KINDS; kind++)
                for (int u = 0; u < UNITS; u++) {
                    for (int r = 0; r < COST_ROUNDS; r++)
                        v[r] = each[w][burst][kind][r][u] - (kind == NO_MARK ? 0 : each[w][burst][NO_MARK][r][u]);
                    row(parts[burst], steps_of[w], names[kind], kind == NO_MARK ? "unit_of_work" : "added", u, v,
                        COST_ROUNDS);
                }
            printf("# %s %d state_store: the poll thread missed %zu of %d states\n", parts[burst], steps_of[w],
                   missed[w][burst], COST_ROUNDS * MARKS);
        }
}

static uint64_t span(uint64_t x) {
    static const enum kind kinds[] = {ORDERED, RDTSC, RDTSCP, LFENCE_RDTSC, RING_STORE_4K, RING_STORE_64K};
    static double each[COUNT(kinds)][CHAINS][SPAN_ROUNDS * MARKS], whole[COUNT(kinds)][CHAINS][SPAN_ROUNDS][UNITS];
    static double v[SPAN_ROUNDS];
    double medians[COUNT(kinds)][CHAINS];
    uint32_t *ticks = map(MARKS * sizeof *ticks);
    for (int r = 0; r < SPAN_ROUNDS; r++)
        for (size_t k = 0; k < COUNT(kinds); k++)
            for (int l = 0; l < CHAINS; l++) {
                int ring = ring_of(kinds[k]);
                if (ring >= 0) follow_ring(ring);
                struct counts c = begin();
                x = run_spans(kinds[k], lengths[l], x, ticks);
                end(&c, whole[k][l][r]);
                if (ring >= 0) {
                    const uint64_t *out = check_ring(ring, 2 * MARKS, 1);
                    for (int i = 0; i < MARKS; i++)
                        each[k][l][r * MARKS + i] =
                            (double)(int32_t)((uint32_t)out[2 * i + 1] - (uint32_t)out[2 * i]);
                } else {
                    for (int i = 0; i < MARKS; i++) each[k][l][r * MARKS + i] = ticks[i];
                }
            }
    for (size_t k = 0; k < COUNT(kinds); k++)
        for (int l = 0; l < CHAINS; l++) {
            medians[k][l] = row("span", 3 * lengths[l], names[kinds[k]], "delta", TSC, each[k][l], SPAN_ROUNDS * MARKS);
            if (kinds[k] != ORDERED || !l) continue;
            /* The chain itself: whole iterations with it less those without it. */
            for (int u = 0; u <= CORE; u++) {
                for (int r = 0; r < SPAN_ROUNDS; r++) v[r] = whole[k][l][r][u] - whole[k][0][r][u];
                row("span", 3 * lengths[l], names[kinds[k]], "chain", u, v, SPAN_ROUNDS);
            }
        }
    for (size_t k = 1; k < COUNT(kinds); k++)
        for (int l = 1; l < CHAINS; l++) {
            double net = medians[k][l] - medians[k][0], ordered = medians[0][l] - medians[0][0];
            printf("# span %d %s: median less its empty median %.0f tsc, ordered %.0f tsc, difference %+.0f tsc\n",
                   3 * lengths[l], names[kinds[k]], net, ordered, net - ordered);
        }
    return x;
}

static uint64_t state_trials(uint64_t x) {
    enum { LATE, TRUE_DWELL, SEEN_DWELL, DWELL_ERROR, MEAN_DWELL, METRICS };
    static const enum kind kinds[] = {STATE_STORE, RING_STORE_4K, RING_STORE_64K};
    static const char *const variants[COUNT(kinds)][2] = {
        {"unclocked", "clocked"},
        {"ring_4k_unclocked", "ring_4k_clocked"},
        {"ring_64k_unclocked", "ring_64k_clocked"},
    };
    static const char *const metrics[] = {"lateness", "dwell", "seen_dwell", "seen_less_dwell", "mean_dwell"};
    static double v[COUNT(kinds)][CHAINS][2][METRICS][STATE_ROUNDS * MARKS];
    size_t n[COUNT(kinds)][CHAINS][2][METRICS] = {0}, missed[COUNT(kinds)][CHAINS][2] = {0};
    size_t early[COUNT(kinds)][CHAINS] = {0};
#define ADD(metric, value) v[s][l][clocked][metric][n[s][l][clocked][metric]++] = (double)(int64_t)(value)
    for (int r = 0; r < STATE_ROUNDS; r++)
        for (int l = 0; l < CHAINS; l++)
            for (size_t s = 0; s < COUNT(kinds); s++)
                for (int clocked = 0; clocked < 2; clocked++) {
                    int ring = ring_of(kinds[s]);
                    if (ring >= 0) follow_ring(ring);
                    uint64_t first = server.sequence + 1, start = fenced_tsc();
                    x = run_states(kinds[s], clocked, lengths[l], x);
                    v[s][l][clocked][MEAN_DWELL][n[s][l][clocked][MEAN_DWELL]++] =
                        (double)(made[MARKS] - start) / MARKS;
                    if (ring >= 0) {
                        const uint64_t *out = check_ring(ring, MARKS, 0);
                        for (int i = 0; i < MARKS; i++) {
                            if (clocked) {
                                int32_t late = (int32_t)((uint32_t)out[i] - (uint32_t)made[i]);
                                ADD(LATE, late);
                                early[s][l] += late < 0;
                            }
                            if (i + 1 == MARKS) continue;
                            int32_t dwell = (int32_t)((uint32_t)out[i + 1] - (uint32_t)out[i]);
                            ADD(SEEN_DWELL, dwell);
                            if (clocked) ADD(DWELL_ERROR, (int64_t)dwell - (int64_t)(made[i + 1] - made[i]));
                        }
                    } else {
                        size_t count = flush(), next = 0; /* the state after the last one seen */
                        for (size_t j = 0; j < count; j++) {
                            size_t i = (seen[j].word >> 24) - first;
                            if (i < next || i >= MARKS) fail("a state out of sequence", 0);
                            missed[s][l][clocked] += i - next;
                            next = i + 1;
                            if (clocked) {
                                ADD(LATE, seen[j].tsc - made[i]);
                                early[s][l] += (int64_t)(seen[j].tsc - made[i]) < 0;
                            }
                            if (j + 1 == count || seen[j + 1].word >> 24 != (seen[j].word >> 24) + 1) continue;
                            uint64_t dwell = seen[j + 1].tsc - seen[j].tsc;
                            ADD(SEEN_DWELL, dwell);
                            if (clocked) ADD(DWELL_ERROR, dwell - (made[i + 1] - made[i]));
                        }
                        missed[s][l][clocked] += MARKS - next;
                    }
                    for (int i = 0; clocked && i < MARKS; i++) ADD(TRUE_DWELL, made[i + 1] - made[i]);
                }
    for (int l = 0; l < CHAINS; l++)
        for (size_t s = 0; s < COUNT(kinds); s++)
            for (int clocked = 0; clocked < 2; clocked++) {
                const char *name = variants[s][clocked];
                for (int m = 0; m < METRICS; m++)
                    if (clocked || m == SEEN_DWELL || m == MEAN_DWELL)
                        row("state", 3 * lengths[l], name, metrics[m], TSC, v[s][l][clocked][m], n[s][l][clocked][m]);
                printf("# state %d %s: missed %zu of %d states", 3 * lengths[l], name, missed[s][l][clocked],
                       STATE_ROUNDS * MARKS);
                if (clocked) printf(", %zu stamped by the poll thread before the server thread", early[s][l]);
                printf("\n");
            }
    return x;
}

/* ---- the host ---- */

static void show(const char *path) {
    char line[128] = "unavailable";
    FILE *file = fopen(path, "r");
    if (file) {
        if (!fgets(line, sizeof line, file)) strcpy(line, "unreadable");
        fclose(file);
    }
    line[strcspn(line, "\n")] = 0;
    printf("# %s: %s\n", path, line);
}

static int cpu_of(const char *text) {
    char *rest;
    errno = 0;
    long cpu = strtol(text, &rest, 10);
    if (errno || rest == text || *rest || cpu < 0 || cpu >= CPU_SETSIZE) fail(text, EINVAL);
    return cpu;
}

static uint64_t raw_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &t)) fail("clock_gettime", errno);
    return t.tv_sec * UINT64_C(1000000000) + t.tv_nsec;
}

int main(int argc, char **argv) {
    int overrun = argc == 4 && !strcmp(argv[3], "overrun");
    if (argc != 3 && !overrun) {
        fprintf(stderr, "usage: mark-cost SERVER_CPU POLL_CPU [overrun]\n");
        return 2;
    }
    int server_cpu = cpu_of(argv[1]), poll_cpu = cpu_of(argv[2]), error;
    if (server_cpu == poll_cpu) fail("SERVER_CPU and POLL_CPU are the same", EINVAL);
    alarm(SECONDS);
    setvbuf(stdout, NULL, _IOLBF, 0);

    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(server_cpu, &cpus);
    if (sched_setaffinity(0, sizeof cpus, &cpus)) fail("sched_setaffinity to SERVER_CPU", errno);
    seen = map(MARKS * sizeof *seen);
    made = map((MARKS + 1) * sizeof *made);
    for (int r = 0; r < RINGS; r++) {
        uint32_t size = ring_sizes[r];
        rings[r] = map(size * sizeof *rings[r]);
        for (uint32_t i = 0; i < size; i++) atomic_init(&rings[r][i], (uint32_t)(i - size));
    }
    size_t ring_out_cap = overrun ? 4 * RING_4K : RING_OUT;
    ring_out = map(ring_out_cap * sizeof *ring_out);
    ring_out_end = ring_out + ring_out_cap;
    stall_ring = overrun;
    /* A CPU it can't have fails here: nothing ever waits for a thread that isn't there. */
    pthread_t poller;
    pthread_attr_t attr;
    CPU_ZERO(&cpus);
    CPU_SET(poll_cpu, &cpus);
    if ((error = pthread_attr_init(&attr)) || (error = pthread_attr_setaffinity_np(&attr, sizeof cpus, &cpus)))
        fail("pthread_attr_setaffinity_np", error);
    if ((error = pthread_create(&poller, &attr, poll_states, NULL))) fail("pthread_create on POLL_CPU", error);
    flush();

    if (overrun) {
        follow_ring(0);
        for (int i = 0; i < 3 * RING_4K; i++) ring_put(0, ring_payload(i));
        (void)flush_ring(0, NULL);
        fprintf(stderr, "overrun was not noticed\n");
        return 3;
    }

    unsigned int brand[13] = {0}, a, b, c, d;
    for (int i = 0; i < 3; i++)
        __get_cpuid(0x80000002 + i, &brand[4 * i], &brand[4 * i + 1], &brand[4 * i + 2], &brand[4 * i + 3]);
    int invariant = __get_cpuid(0x80000007, &a, &b, &c, &d) && d >> 8 & 1;
    int virtual = __get_cpuid(1, &a, &b, &c, &d) && c >> 31;
    printf("# mark-cost server_cpu=%d poll_cpu=%d invariant_tsc=%d hypervisor=%d cpu=%s\n", server_cpu, poll_cpu,
           invariant, virtual, (char *)brand);
    char path[96];
    snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", server_cpu);
    show(path);
    snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_governor", server_cpu);
    show(path);
    show("/sys/devices/system/cpu/intel_pstate/no_turbo");
    show("/sys/kernel/mm/transparent_hugepage/enabled");
    show("/proc/sys/kernel/perf_event_paranoid");
    open_perf();
    printf("# sizes: cost steps of work per mark; span and state nominal core cycles of the chain\n");
    printf("# lateness is only of states seen, from the server thread's lfence;rdtsc before its store to the poll "
           "thread's lfence;rdtsc after its load; it includes any TSC offset between the two CPUs\n");
    printf("part,size,variant,metric,unit,n,min,p5,median,p95,p99,max\n");

    uint64_t start_tsc = fenced_tsc(), start_ns = raw_ns();
    cost();
    uint64_t x = state_trials(span(start_tsc));
    double ns = raw_ns() - start_ns, ticks = fenced_tsc() - start_tsc;
    atomic_store_explicit(&state, ++server.sequence << 24 | QUIT, memory_order_release);
    if ((error = pthread_join(poller, NULL))) fail("pthread_join", error);
    printf("# core cycles: %s\n", perf_state);
    printf("# done: seconds=%.1f tsc_hz=%.0f (CLOCK_MONOTONIC_RAW) result=%016lx\n", ns / 1e9, ticks / ns * 1e9, x);
    return 0;
}
