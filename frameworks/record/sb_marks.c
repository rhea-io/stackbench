/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* The format of stacks/ntcp/src/poll.rs, read by launch/sniffer/latency.cc. With round_kind 3 the rounds are a stream
 * of their own (sb_rounds.h): after the peers come the full TSCs of the first round and of the first read or write,
 * then all rounds, then all reads and writes. These rounds have 44 bits of the TSC, in place of a kind and a slot, and
 * can be from before the header's start or after its stop. With round_kind 4 there are no rounds: after the peers comes
 * only the full TSC of the first read or write, then all reads and writes. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sb_marks.h"
#include "sb_rounds.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

enum { PAGE = 4096, SLOTS = 1024, READ_RETURN = 1, BURST_START = 2, OWN_STREAM = 3, NO_ROUNDS = 4 };
/* These stacks don't mark their receive bursts. On any other one a recording without rounds is an error. */
#if defined(USE_LINUX) || defined(USE_GVISOR) || defined(USE_CALADAN)
enum { HAS_ROUNDS = 0 };
#else
enum { HAS_ROUNDS = 1 };
#endif
#define BYTES ((size_t)3 << 29) /* 1.5 GiB */

/* _exit: exit handlers could wait for stack threads that still run. */
#define FAIL(format, ...) \
    do { \
        fprintf(stderr, "sb_marks: " format "\n", ##__VA_ARGS__); \
        _exit(1); \
    } while (0)

struct clocks { int64_t tsc, ns; };
struct endpoint { uint32_t ip; uint16_t port, reserved; }; /* address and port in network order */
struct header {
    char magic[8];
    uint32_t version, round_kind;
    int64_t hz, setup;
    struct clocks start, stop;
    uint64_t rounds, words;
    uint32_t slots, first_fd;
    struct endpoint server; /* reserved: the clock of reads, always READ_RETURN here */
};
_Static_assert(sizeof(struct endpoint) == 8 && sizeof(struct header) == 96
               && offsetof(struct header, server.reserved) == 94, "SBMARKS v3 layout");

uint64_t *sb_marks_cursor;

static uint64_t *words;
static char path[PATH_MAX];
static char shm[NAME_MAX + 2]; /* with its leading slash, or empty if this thread polls the network itself */
static struct clocks started;
static uint64_t accepted; /* TSC of the last accept before any event */
static struct endpoint server, peers[SLOTS]; /* peers in accept order */
static uint16_t slot_of[SLOTS];              /* by the fd's low bits, one-based, 0 if never accepted */
static unsigned slots;

static struct clocks read_clocks(void)
{
    struct timespec real;
    uint64_t before = __builtin_ia32_rdtsc();
    if (clock_gettime(CLOCK_REALTIME, &real)) FAIL("clock_gettime: %s", strerror(errno));
    uint64_t after = __builtin_ia32_rdtsc();
    return (struct clocks){before + (after - before) / 2, real.tv_sec * INT64_C(1000000000) + real.tv_nsec};
}

void sb_marks_oversize(size_t count)
{
    FAIL("count %zu exceeds the 20 bits of an event", count);
}

void sb_marks_start(void)
{
    const char *value = getenv("SB_MARKS");
    if (!value) return;
    /* The launcher has checked the address, the port and the path. */
    server = (struct endpoint){inet_addr(getenv("SB_ADDRESS")), htons(atoi(getenv("SB_PORT"))), READ_RETURN};
    /* A copy, as applications that set their process title overwrite the environment. Not strdup's: the Seastar
     * adapter renames this object's free to Seastar's, but not strdup. */
    if (strlen(value) >= sizeof path) FAIL("SB_MARKS is longer than %zu bytes", sizeof path - 1);
    strcpy(path, value);
    const char *name = getenv("SB_SHM");
    if (name) {
        if (!*name || strlen(name) >= sizeof shm) FAIL("SB_SHM is empty or longer than %zu bytes", sizeof shm - 1);
        strcpy(shm, name);
    }
    /* Prefault exactly the event pages. The last page stays inaccessible. */
    void *map = mmap(NULL, BYTES + PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED || mprotect(map, BYTES, PROT_READ | PROT_WRITE)
        || madvise(map, BYTES, MADV_POPULATE_WRITE))
        FAIL("event buffer: %s", strerror(errno));
    words = map;
    started = read_clocks();
    sb_marks_cursor = words;
}

void sb_marks_accept(int fd, const struct sockaddr_in *peer)
{
    struct endpoint p = {peer->sin_addr.s_addr, peer->sin_port, 0};
    if (!p.ip || !p.port) FAIL("fd %d: peer with an unspecified address or port", fd);
    /* Slots outlive close. This also bounds them, as each takes another value of the low bits. */
    uint16_t *slot = &slot_of[fd & (SLOTS - 1)];
    if (*slot) FAIL("fd %d reuses or aliases the fd of slot %u", fd, *slot - 1u);
    peers[slots++] = p;
    *slot = slots;
    if (sb_marks_cursor == words) accepted = __builtin_ia32_rdtsc();
}

/* Take the rounds published so far. The polling thread can still run or be gone. */
static const struct sb_rounds *take_rounds(uint64_t *rounds, uint64_t *frames, uint64_t *first)
{
    /* Not opened at the start, as the polling thread may create it later than that. */
    int fd = shm_open(shm, O_RDONLY, 0);
    if (fd < 0) FAIL("shm_open, SB_SHM=%s: %s", shm, strerror(errno));
    const struct sb_rounds *shared = mmap(NULL, SB_ROUNDS_BYTES, PROT_READ, MAP_SHARED, fd, 0);
    if (shared == MAP_FAILED || close(fd) || shm_unlink(shm)) FAIL("SB_SHM=%s: %s", shm, strerror(errno));

    const uint64_t wrap = (uint64_t)1 << SB_ROUNDS_TSC_BITS;
    uint64_t n = __atomic_load_n(&shared->count, __ATOMIC_ACQUIRE), tsc = shared->start;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t word = shared->words[i], step = (word - tsc) & (wrap - 1);
        if (step >= wrap / 2) FAIL("round %lu is %lu TSC ticks earlier than the one before", i, wrap - step);
        tsc += step;
        if (!i) *first = tsc;
        *frames += word >> SB_ROUNDS_TSC_BITS;
    }
    *rounds = n;
    return shared;
}

void sb_marks_finish(void)
{
    if (!sb_marks_cursor) return;
    struct clocks stopped = read_clocks();
    size_t n = sb_marks_cursor - words;
    sb_marks_cursor = NULL;

    /* Count the events and replace each fd by its slot, since native fds can have gaps or descend. */
    uint64_t events[3] = {0}, totals[3] = {0};
    for (size_t i = 0; i < n; i++) {
        uint64_t word = words[i];
        unsigned kind = word >> 32 & 3, fd = word >> 34 & (SLOTS - 1);
        unsigned slot = kind ? slot_of[fd] : 1;
        if (!slot) FAIL("event %zu: kind %u on unaccepted fd %u (mod %d)", i, kind, fd, SLOTS);
        events[kind]++;
        totals[kind] += word >> 44;
        words[i] = (word & ~((uint64_t)(SLOTS - 1) << 34)) | (uint64_t)(slot - 1) << 34;
    }

    const struct sb_rounds *network = NULL;
    uint64_t first[2] = {0};
    size_t total = n;
    uint32_t round_kind = !HAS_ROUNDS ? NO_ROUNDS : *shm ? OWN_STREAM : BURST_START;
    if (round_kind != BURST_START) {
        if (events[0]) FAIL("%lu rounds from the application's thread, despite round kind %u", events[0], round_kind);
        if (HAS_ROUNDS) network = take_rounds(&events[0], &totals[0], &first[0]);
        /* The first event is a read soon after an accept: the client sends its handshake once it is connected. */
        first[1] = accepted + (uint32_t)(words[0] - accepted);
        total += events[0];
    }

    int64_t ticks = stopped.tsc - started.tsc, ns = stopped.ns - started.ns;
    if (ticks <= 0 || ns <= 0) FAIL("clocks went back: %ld TSC ticks in %ld ns", ticks, ns);
    struct header header = {
        .magic = "SBMARKS", .version = 3, .round_kind = round_kind,
        .hz = (unsigned __int128)ticks * 1000000000 / ns,
        .setup = started.tsc, .start = started, .stop = stopped,
        .rounds = events[0], .words = total, .slots = slots, .first_fd = 0, .server = server,
    };
    int valid = (events[0] || !HAS_ROUNDS) && events[1] && events[2];
    fprintf(stderr, "sb_marks: valid=%s server=%s:%u slots=%u words=%zu rounds=%lu frames=%lu reads=%lu "
            "read_bytes=%lu writes=%lu write_bytes=%lu tsc_hz=%ld start_tsc=%ld SB_MARKS=%s read_clock=return\n",
            valid ? "true" : "false", inet_ntoa((struct in_addr){server.ip}), ntohs(server.port), slots, total,
            events[0], totals[0], events[1], totals[1], events[2], totals[2], header.hz, started.tsc, path);
    if (!valid) FAIL("recording without %sreads or writes", HAS_ROUNDS ? "rounds, " : "");

    FILE *out = fopen(path, "we");
    if (!out || fwrite(&header, sizeof header, 1, out) != 1 || fwrite(peers, sizeof *peers, slots, out) != slots
        || (network && fwrite(&first[0], sizeof first[0], 1, out) != 1)
        || (round_kind != BURST_START && fwrite(&first[1], sizeof first[1], 1, out) != 1)
        || (network && fwrite(network->words, sizeof *network->words, events[0], out) != events[0])
        || fwrite(words, sizeof *words, n, out) != n || fclose(out))
        FAIL("%s: %s", path, strerror(errno));

    /* The process can outlive the stack's worker. */
    if (munmap(words, BYTES + PAGE) || (network && munmap((void *)network, SB_ROUNDS_BYTES)))
        FAIL("munmap: %s", strerror(errno));
    words = NULL;
}
