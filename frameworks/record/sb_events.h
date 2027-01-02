/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* The file of a latency recording (SBMARKS version 4), shared by its writers and offline readers.
 * The rules below describe the finished file. How a writer gets there is its own choice: the clock instruction, the
 * kind of store, and whether the recorded thread reads the TSC itself or another thread polls its words and adds it. */
#ifndef SB_EVENTS_H
#define SB_EVENTS_H

#include <stddef.h>
#include <stdint.h>

#define SB_EVENTS_MAGIC "SBMARKS"

enum { SB_EVENTS_VERSION = 4, SB_EVENT_SLOTS = 1024, SB_EVENT_COUNT_MAX = 0xfffff, SB_EVENT_ARG_MAX = 0xffffff };

/* Every word is 64 bits, little-endian: bits 0-31 are the low half of the TSC and bits 32-33 are the kind.
 * Kinds 0-2 hold slot in bits 34-43 (10 bits) and count in bits 44-63 (20 bits).
 * Kind 3 (MARK) holds subtype in bits 34-39 (6 bits) and argument in bits 40-63 (24 bits). */
enum sb_event_kind {
    SB_EVENT_ROUND = 0, /* TSC before a receive poll (provisional: may become after); slot 0, count = frames returned */
    SB_EVENT_READ = 1,  /* TSC after a read returned; slot, count = bytes, 0 if it failed */
    SB_EVENT_WRITE = 2, /* TSC before a write; slot, count = bytes accepted */
    SB_EVENT_MARK = 3,
};

enum sb_event_subtype {
    SB_EVENT_RX_END = 0,     SB_EVENT_READ_IN = 1,    SB_EVENT_WRITE_OUT = 2,  SB_EVENT_REQUEST = 3,
    SB_EVENT_EMPTY = 4,      SB_EVENT_FREE = 5,       SB_EVENT_IDLE = 6,       SB_EVENT_RESUME = 7,
    SB_EVENT_SERVE = 8,      SB_EVENT_PUSH = 9,       SB_EVENT_DRAIN = 10,     SB_EVENT_TX_IN = 11,
    SB_EVENT_TX_RESULT = 12, SB_EVENT_RANGE = 13,     SB_EVENT_ARX_PUT = 14,   SB_EVENT_ARX_TAKE = 15,
    SB_EVENT_ATX_PUT = 16,   SB_EVENT_ATX_TAKE = 17,  SB_EVENT_QMAN = 18,      SB_EVENT_EPOCH = 19,
};

/* Mark arguments (0 for every subtype not listed):
 * - REQUEST: bits 0-9 slot, bit 10 type (Masstree: 0 GET, 1 REPLACE), bit 11 end. Without bit 11 a request's own turn
 *   starts: one word per request, with the time of the turn's start, once the request is known to be whole. A READ
 *   with a count above 0 starts a turn too, so a request that starts at once after one has no REQUEST, nor has one
 *   whose turn had to read its rest. With bit 11, bits 0-10 are 0 and no request has the turn: after a READ that
 *   completed none (a part of one, a handshake).
 * - FREE: 0 the program starts to free old values, 1 it is done, and the turn it interrupted goes on.
 * - TX_RESULT: bits 0-7 packets offered to the driver, 8-15 accepted, 16-23 at the head of this offer that the call
 *   before had refused. None may exceed 255. One word per call, also when it accepted none, with the time from after
 *   it returned (an upper bound on the handover). Accepted packets are a prefix of the offer. Refused ones missing
 *   from the next call's count were dropped. Control packets count, a TSO packet counts once. Accepted packets match
 *   the frames that left the card by their order, never by the write or round around the TX_RESULT: a packet can
 *   leave in a later connection's write.
 * - RANGE: bits 0-9 slot, 10-17 the packet's position in the next TX_RESULT's offer. One for each packet that leaves
 *   as several frames (TSO), written once, before its first offer and after any check that can still discard packets.
 *   Any other packet is one frame and has none. The next word is not an event and has no time: bits 0-31 TCP sequence
 *   number, 32-63 length. `words` counts it.
 * - ARX_PUT, ATX_PUT, QMAN: TAS flow ID. ARX_TAKE, ATX_TAKE: the entry's payload bytes, 0 if none. ARX goes from the
 *   network thread to the application, ATX back. Each side writes one word per entry committed or taken, and the n-th
 *   PUT belongs to the n-th TAKE, so there is one network and one application writer. A PUT has the time from before
 *   its entry is visible, a TAKE from after it was read. QMAN: the queue manager selects a flow and stages a packet
 *   of it. A selection that stages none has no word.
 * - EPOCH: bits 32-55 of the TSC.
 *
 * Time:
 * - Words of one writer stand in time order. ROUND and WRITE have the time of their start and the count of their end,
 *   so words written during them follow them.
 * - What came to nothing leaves no word if nothing was written during it: a ROUND without frames, a WRITE that took
 *   nothing, the READ_IN of a failed read, a SERVE, PUSH or DRAIN, each with an EPOCH just before it. If it would have
 *   ended a round, RX_END stands in its place. Its time counts to the phase before it. With other words during it, it
 *   stays: ROUND and WRITE with count 0, READ_IN with a READ of count 0, a service with its RESUME.
 * - Starting from the writer's `first`, each word gets the nearest time at or after the one before it with the word's
 *   low 32 bits, valid while two words are less than 2^32 ticks apart (1.8 s at 2.4 GHz).
 * - Only EMPTY, IDLE and calls that left no word may last longer, and a stream starts as if in EMPTY. The first word
 *   after any of them, or of the stream, is preceded by an EPOCH if the upper 32 bits of its TSC differ from those of
 *   the word before it in the stream, or of `first`. An EPOCH more than needed is valid. It has the same low 32 bits
 *   as the word it precedes. Bits 56-63 are those of `first`. No other word keeps time while a thread polls in vain
 *   or sleeps.
 * - EMPTY (the thread polls and finds nothing, from before the first such poll on) and IDLE (it blocks) are written
 *   when work ends and at each change between the two, never per poll. A poll between two requests the program already
 *   has is no EMPTY. Any next word but EPOCH ends them, and nothing returns to them.
 *
 * Phases (four levels, at most one open phase per level, no stack needed):
 * 1. call: READ_IN until READ, WRITE until WRITE_OUT, and between calls the program's own work: a request's turn or
 *    none. FREE interrupts either. Each lasts until the next level-1 word, EMPTY and IDLE included. A WRITE ends the
 *    turn for good: after it no request has it, even if the rest of a reply is still being built. So does a ROUND or
 *    DRAIN outside a read or write, as the program waits then. READ_IN is omitted where the word before already shows
 *    the switch, WRITE_OUT where the word after does. A read or write with other words during it has both of its
 *    words.
 * 2. service: SERVE (a read or write serves the network first), PUSH (the stack sends what a write queued), both only
 *    during a read or write, or DRAIN (the stack sends packets staged earlier), until RESUME. Never one inside
 *    another. A wait has no SERVE: its rounds stand alone. DRAIN is omitted where the TX_RESULT alone shows the send.
 * 3. round: ROUND until RX_END, which is omitted where the next word ends it: another ROUND, or any word of levels 1
 *    and 2, RESUME included.
 * 4. send: TX_IN until TX_RESULT. TX_IN is omitted where the call's start is not needed.
 * An end returns to the innermost phase still open: TX_RESULT to round, service or call, RX_END to service or call,
 * RESUME to the suspended call, which keeps its phase. RANGE, ARX_*, ATX_*, QMAN and EPOCH are points in time. They
 * open and close none of these phases, but all except EPOCH end EMPTY and IDLE. */

/* File order: header (96 B), peers (`slots` * 16 B), writers (`writers` * 40 B), then each writer's words in turn. */
struct sb_events_clocks { int64_t tsc, ns; }; /* ns is CLOCK_REALTIME */
struct sb_events_endpoint { uint32_t ip; uint16_t port, reserved; }; /* address and port in network byte order */

/* Same field offsets as version 3, with `writers` in place of round_kind. A network writer that is a process of its own
 * can begin before `start` and end after `stop`. */
struct sb_events_header {
    char magic[8];                    /* SB_EVENTS_MAGIC */
    uint32_t version, writers;        /* version = SB_EVENTS_VERSION */
    int64_t hz, setup;                /* TSC frequency; setup = start.tsc again */
    struct sb_events_clocks start, stop;
    uint64_t rounds, words;           /* ROUND words and total words across all writers */
    uint32_t slots;
    /* The slot field of READ, WRITE, REQUEST and RANGE is (first_fd + slot) & 1023. That is the fd's low ten bits
     * where fds have no gaps. */
    uint32_t first_fd;
    struct sb_events_endpoint server; /* reserved is 1 */
};

/* One peer per slot, in accept order. Address and port are in network byte order. */
struct sb_events_peer {
    uint32_t ip;
    uint16_t port, reserved; /* reserved is 0 */
    uint64_t flow;           /* TAS flow ID, never the same for two slots; UINT64_MAX on other stacks */
};

/* Writer roles: 0 OWNER (stack and application on one thread), 1 NETWORK, 2 APP. */
enum sb_events_role { SB_EVENTS_ROLE_OWNER = 0, SB_EVENTS_ROLE_NETWORK = 1, SB_EVENTS_ROLE_APP = 2 };

struct sb_events_writer {
    uint32_t role, cpu, tid;           /* of the recorded thread; role: enum sb_events_role */
    uint32_t clock_tid;                /* tid, or the polling thread that added every TSC, a little late */
    uint64_t words;
    uint64_t first;                    /* full TSC from before this writer's first word */
    uint64_t last;                     /* full TSC from after this writer's last word */
};

#ifdef __cplusplus
#define SB_EVENT_ASSERT(expr, msg) static_assert(expr, msg)
#else
#define SB_EVENT_ASSERT(expr, msg) _Static_assert(expr, msg)
#endif
SB_EVENT_ASSERT(sizeof(struct sb_events_header) == 96, "sb_events_header size");
SB_EVENT_ASSERT(sizeof(struct sb_events_peer) == 16, "sb_events_peer size");
SB_EVENT_ASSERT(sizeof(struct sb_events_writer) == 40, "sb_events_writer size");
SB_EVENT_ASSERT(offsetof(struct sb_events_header, rounds) == 64, "sb_events_header rounds offset");
SB_EVENT_ASSERT(offsetof(struct sb_events_header, slots) == 80, "sb_events_header slots offset");
SB_EVENT_ASSERT(offsetof(struct sb_events_header, server) == 88, "sb_events_header server offset");
#undef SB_EVENT_ASSERT

/* Encode kinds 0-2, taking slot or fd's low ten bits. Caller checks kind <= 2 and count <= SB_EVENT_COUNT_MAX. */
static inline uint64_t sb_event(uint64_t tsc, unsigned kind, int fd, size_t count)
{
    return (tsc & 0xffffffffu) | (uint64_t)kind << 32 | ((uint64_t)fd & (SB_EVENT_SLOTS - 1)) << 34
           | (uint64_t)count << 44;
}

/* Encode kind 3 (MARK). Caller checks subtype fits in 6 bits and arg <= SB_EVENT_ARG_MAX. */
static inline uint64_t sb_event_mark(uint64_t tsc, unsigned subtype, uint32_t arg)
{
    return (tsc & 0xffffffffu) | (uint64_t)SB_EVENT_MARK << 32 | (uint64_t)subtype << 34 | (uint64_t)arg << 40;
}

#endif
