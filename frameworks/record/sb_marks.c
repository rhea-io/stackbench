/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* The format of stacks/ntcp/src/poll.rs, read by launch/sniffer/latency.cc. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sb_marks.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

enum { PAGE = 4096, SLOTS = 1024, READ_RETURN = 1, BURST_START = 2 };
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
static struct clocks started;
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

static struct endpoint read_server(void)
{
    const char *address = getenv("SB_ADDRESS"), *port = getenv("SB_PORT");
    struct endpoint e = {0};
    if (!address || inet_pton(AF_INET, address, &e.ip) != 1 || !e.ip)
        FAIL("SB_ADDRESS=\"%s\" is not the server's IPv4 address", address ? address : "");
    /* strtoul alone would take leading spaces and a sign. */
    char *end = NULL;
    unsigned long number = port && *port >= '0' && *port <= '9' ? strtoul(port, &end, 10) : 0;
    if (!number || number > UINT16_MAX || *end)
        FAIL("SB_PORT=\"%s\" is not a decimal TCP port", port ? port : "");
    e.port = htons(number);
    return e;
}

void sb_marks_oversize(size_t count)
{
    FAIL("count %zu exceeds the 20 bits of an event", count);
}

void sb_marks_start(void)
{
    const char *value = getenv("SB_MARKS");
    if (!value) return;
    /* Also after finish: the slots of the first recording are still taken. */
    if (started.tsc) FAIL("started twice");
    if (*value != '/') FAIL("SB_MARKS=\"%s\" is not a full path", value);
    server = read_server();
    server.reserved = READ_RETURN;
    /* A copy, as applications that set their process title overwrite the environment. Not strdup's: the Seastar
     * adapter renames this object's free to Seastar's, but not strdup. */
    if (strlen(value) >= sizeof path) FAIL("SB_MARKS is longer than %zu bytes", sizeof path - 1);
    strcpy(path, value);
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
    if (!sb_marks_cursor) return;
    struct endpoint p = {peer->sin_addr.s_addr, peer->sin_port, 0};
    if (!p.ip || !p.port) FAIL("fd %d: peer with an unspecified address or port", fd);
    if (fd < 0) FAIL("invalid fd %d", fd);
    /* Slots outlive close. This also bounds them, as each takes another value of the low bits. */
    uint16_t *slot = &slot_of[fd & (SLOTS - 1)];
    if (*slot) FAIL("fd %d reuses or aliases the fd of slot %u", fd, *slot - 1u);
    /* The sniffer tells peers apart by the last address byte and the port. */
    for (unsigned i = 0; i < slots; i++)
        if (peers[i].port == p.port && !((peers[i].ip ^ p.ip) >> 24))
            FAIL("fd %d: peer indistinguishable from slot %u", fd, i);
    peers[slots++] = p;
    *slot = slots;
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
        unsigned kind = word >> 32 & 3, fd = word >> 34 & (SLOTS - 1), count = word >> 44;
        unsigned slot = kind ? slot_of[fd] : 1;
        if (kind > 2 || !count || !slot)
            FAIL("event %zu: kind %u count %u on %s fd %u (mod %d)", i, kind, count,
                 slot ? "accepted" : "unaccepted", fd, SLOTS);
        events[kind]++;
        totals[kind] += count;
        words[i] = (word & ~((uint64_t)(SLOTS - 1) << 34)) | (uint64_t)(slot - 1) << 34;
    }

    int64_t ticks = stopped.tsc - started.tsc, ns = stopped.ns - started.ns;
    if (ticks <= 0 || ns <= 0) FAIL("clocks went back: %ld TSC ticks in %ld ns", ticks, ns);
    struct header header = {
        .magic = "SBMARKS", .version = 3, .round_kind = BURST_START,
        .hz = (unsigned __int128)ticks * 1000000000 / ns,
        .setup = started.tsc, .start = started, .stop = stopped,
        .rounds = events[0], .words = n, .slots = slots, .first_fd = 0, .server = server,
    };
    int valid = events[0] && events[1] && events[2];
    fprintf(stderr, "sb_marks: valid=%s server=%s:%u slots=%u words=%zu rounds=%lu frames=%lu reads=%lu "
            "read_bytes=%lu writes=%lu write_bytes=%lu tsc_hz=%ld start_tsc=%ld SB_MARKS=%s read_clock=return\n",
            valid ? "true" : "false", inet_ntoa((struct in_addr){server.ip}), ntohs(server.port), slots, n,
            events[0], totals[0], events[1], totals[1], events[2], totals[2], header.hz, started.tsc, path);
    if (!valid) FAIL("recording without rounds, reads or writes");

    FILE *out = fopen(path, "we");
    if (!out || fwrite(&header, sizeof header, 1, out) != 1 || fwrite(peers, sizeof *peers, slots, out) != slots
        || fwrite(words, sizeof *words, n, out) != n || fclose(out))
        FAIL("%s: %s", path, strerror(errno));

    /* The process can outlive the stack's worker. */
    if (munmap(words, BYTES + PAGE)) FAIL("munmap: %s", strerror(errno));
    words = NULL;
}
