/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* One SBMARKS v3 stream, written by the single thread that owns the stack and its connections. If another thread or
 * process polls the network, that one has a stream of its own (sb_rounds.h), and finish writes both to one file. */
#ifndef SB_MARKS_H
#define SB_MARKS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Native stack sources define their own TCP/IP types, so no socket header here. */
struct sockaddr_in;

/* Without SB_MARKS in the environment start and finish are no-ops. Otherwise it is the full path of the recording, or
 * /dev/null to record and discard, and SB_ADDRESS and SB_PORT are the server's IPv4 address and TCP port. They come
 * from the launcher, as a wildcard listener's sockets may not know their address. SB_SHM, if set, is the name of the
 * shared memory with the network's stream, which finish removes. Any error ends the process.
 * Start once, before the stack polls, and finish after it stops. */
void sb_marks_start(void);
void sb_marks_finish(void);
/* Only while recording is on. Every fd with recorded I/O needs one accept. Its low ten bits must be unique for the
 * whole recording. */
void sb_marks_accept(int fd, const struct sockaddr_in *peer);

/* For the inline functions only. The cursor is NULL while recording is off. */
extern uint64_t *sb_marks_cursor;
__attribute__((cold, noreturn)) void sb_marks_oversize(size_t count);

/* The TSC before a burst or a write, or 0 while recording is off. */
static inline uint64_t sb_marks_begin(void)
{
    return sb_marks_cursor ? __builtin_ia32_rdtsc() : 0;
}

/* Only while recording is on, for a nonzero count. Kind is 0 for a round, 1 for a read and 2 for a write. The TSC is
 * from before a round or a write, and from after a read. A full buffer faults on its guard page. */
static inline void sb_marks_append(uint64_t tsc, unsigned kind, int fd, size_t count)
{
    uint64_t type = kind, slot = fd & 1023, size = count;
    if (__builtin_expect(size > 0xfffff, 0)) sb_marks_oversize(count);
    *sb_marks_cursor++ = (tsc & 0xffffffff) | type << 32 | slot << 34 | size << 44;
}

static inline void sb_marks_round(uint64_t start, unsigned count)
{
    if (start && count) sb_marks_append(start, 0, 0, count);
}

#ifdef __cplusplus
}
#endif
#endif
