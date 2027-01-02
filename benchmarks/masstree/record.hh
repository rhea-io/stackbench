// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// The Linux recorder of makeMasstree { latency_record = true; }. In every other build the hooks are empty,
// on existing lines in mtd.cc so always_assert's __LINE__ stays the same.
#pragma once

// makeMasstree { backend = "ntcp"; latency_record = true; }: SB_EXTRA_MARKS marks per request (0, 2, 4 or 8) in ntcp's
// recording, to measure what a mark costs. tcp_threadfunc has four sites that every request passes once, with work
// between them: 2 marks one at every other site, 4 one at each, 8 two at each. One layout of the code serves every
// count.
#if defined(MASSTREE_NTCP_EXTRA_MARKS)
#include <ntcp_mux.h>
#include <stdint.h>
#include <x86intrin.h>

#include "record_freeing.hh"

// Set only by the event loop thread in SB_MARK_SET=1 mode; other threads leave it null.
inline thread_local uint64_t** mark_set_cursor = nullptr;

static void record_set_freed(uint64_t begin, uint64_t end) {
    uint64_t* volatile* at = mark_set_cursor;
    if (!at)
        return;
    uint64_t* word = *at;
    *static_cast<volatile uint64_t*>(word) =
        uint32_t(begin) | (uint64_t(3u | (5u << 2)) << 32);
    *static_cast<volatile uint64_t*>(word + 1) =
        uint32_t(end) | (uint64_t(3u | (5u << 2)) << 32) | (uint64_t(1) << 40);
    *at = word + 2;
}

struct extra_marks {
    struct turn_mark {
        uint64_t tsc;
        uint64_t* cursor;
    };

    uint64_t** cursor = nullptr;  // SB_EXTRA_MARKS: ntcp's own marks advance it too. Before count, which sets it.
    uint64_t** stretch = nullptr; // Never NULL, *stretch is outside a stretch of SB_MARK_STRETCH and without it.
    uint64_t** set = nullptr;     // SB_MARK_SET=1: ntcp's cursor cell; NULL otherwise. Before asked_set.
    const int count = ntcp_mux_extra_marks(&cursor);
    const int asked = ntcp_mux_mark_stretch(&stretch);
    const int asked_set = ntcp_mux_mark_set(&set);
    const uint64_t request_delay = ntcp_mux_request_delay();

    extra_marks() {
        always_assert(count == 0 || count == 2 || count == 4 || count == 8);
        always_assert((count == 0) == (cursor == nullptr));
        always_assert(asked == 0 && stretch != nullptr);
        always_assert(asked_set == 0);
        always_assert(!set || (*set != nullptr && count == 0 && *stretch == nullptr));
        if (set) {
            mark_set_cursor = set;
            threadinfo_freed = record_set_freed;
        }
    }

    ~extra_marks() {
        if (set) {
            mark_set_cursor = nullptr;
            threadinfo_freed = nullptr;
        }
    }

    // As ntcp's own mark (stacks/ntcp/src/poll.rs): the clock, one 8-byte store, and the cursor's
    // advance (volatile so each mark does all three itself).
    __attribute__((always_inline)) void mark() const {
        uint64_t* volatile* at = cursor;
        uint64_t* word = *at;
        *static_cast<volatile uint64_t*>(word) = uint32_t(__rdtsc()) | uint64_t(3) << 32;
        *at = word + 1;
    }

    // A site of every count from `least` on.
    __attribute__((always_inline)) void site(int least) const {
        if (count >= least) {
            mark();
            if (count == 8)
                mark();
        }
    }

    // SB_MARK_SET=1: keep the clock and cursor before parsing a turn that already has bytes buffered.
    template <typename C>
    __attribute__((always_inline)) turn_mark turn(C* c) const {
        if (set && c->check(0) > 0) {
            uint64_t* volatile* at = set;
            return {__rdtsc(), *at};
        }
        return {0, nullptr};
    }

    // SB_MARK_SET=1: REQUEST with the kept turn clock if no read or write moved the cursor.
    // SB_MARK_STRETCH: REQUEST (kind 3, subtype 3, arg = slot) when a request's turn starts,
    // unless the last word is this connection's READ (kind 1) with nonzero bytes (then the turn started there).
    // Another's can stand there: its answer is kept, and this request was already in the buffer.
    // Every stretch begins with a word (subtype 20), so word[-1] always exists.
    template <typename R>
    __attribute__((always_inline)) void request(int fd, turn_mark t, const R& req) const {
        if (set) {
            if (t.tsc) {
                uint64_t* volatile* at = set;
                uint64_t* word = *at;
                if (word == t.cursor) {
                    uint64_t arg = uint64_t(fd & 1023) | (uint64_t(req[1].as_i() == Cmd_Replace) << 10);
                    *static_cast<volatile uint64_t*>(word) =
                        uint32_t(t.tsc) | (uint64_t(3u | (3u << 2)) << 32) | (arg << 40);
                    *at = word + 1;
                }
            }
            if (request_delay) {
                uint64_t start = __rdtsc();
                while (__rdtsc() - start < request_delay) {}
            }
            return;
        }
        uint64_t* volatile* at = stretch;
        uint64_t* word = *at;
        if (__builtin_expect(!word, 1))
            return;
        uint64_t last = word[-1], slot = uint64_t(fd & 1023);
        if (((last >> 32) & 0xfff) == (1 | slot << 2) && (last >> 44) != 0)
            return;
        *static_cast<volatile uint64_t*>(word) =
            uint32_t(__rdtsc()) | (uint64_t(3u | (3u << 2)) << 32) | (slot << 40);
        *at = word + 1;
    }
};
#define RECORD_EXTRA_MARKS extra_marks extra;
#define RECORD_EXTRA(least) extra.site(least);
#else
#define RECORD_EXTRA_MARKS
#define RECORD_EXTRA(least)
#endif

#if !defined(MASSTREE_LATENCY_RECORD)
#define RECORD_FIELD
#define RECORD_OPENED(connection, peer)
#define RECORD_CLOSED(connection)
#define RECORD_WINDOW(connections, requests)
#define RECORD_HANDSHAKE(connection)
#if defined(MASSTREE_NTCP_EXTRA_MARKS)
#define RECORD_TURN(connection) const extra_marks::turn_mark sb_turn = extra.turn(connection);
#define RECORD_REQUEST(connection) extra.request((connection)->fd, sb_turn, request)
#else
#define RECORD_TURN(connection)
#define RECORD_REQUEST(connection)
#endif
#define RECORD_REPLY(connection)
#define RECORD_NOTHING(connection, before)
#define RECORD_BEFORE_FLUSH(connection)
#define RECORD_FINISH(status) (status)
#else

// Linux. A turn of tcp_threadfunc serves one request. Its entry S begins with the turn's own read:
// at that call's clock, which record_recv keeps, or at a clock read here if the turn found its request in the
// buffer. It lasts until the next entry. A turn that serves nobody has an entry too, or its time would count
// for the request before it.
#include <latency_record.h>
#include <stdint.h>
#include <x86intrin.h>

#include "record_freeing.hh"
#include "record_linux.hh"

// The turn's request is complete, its work begins. Bytes left in the buffer: the answer is kept for a later turn's
// write. A handshake's never is.
template <typename C>
__attribute__((always_inline)) static inline void record_request(C* c, bool handshake = false) {
    struct ntcp_mux_record& r = ntcp_mux_record;
    if (!__builtin_expect(r.on, 1))
        return;
    uint64_t now = r.read_clock;
    if (__builtin_expect(!now, 0))
        now = __rdtsc();
    r.read_clock = 0;
    const uint64_t at = r.s_at;
    const uint32_t end = c->xposition(), left = handshake ? 0 : c->check(0);
    // 32 bits of time are enough only within half a turn of the last entry of S.
    if (__builtin_expect((now - r.s_last) >> 31, 0))
        ntcp_mux_record_rare(SBL_KIND_TIME, now, 0);
    r.s_last = now; c->kvout->record_begin();
    r.s[at % NTCP_MUX_RECORD_S] = SBL_PUT(SBL_S_TSC, now) | SBL_PUT(SBL_S_FD, c->fd)
        | SBL_PUT(SBL_S_KEPT, left != 0) | SBL_PUT(SBL_S_END, end);
    __atomic_store_n(&r.s_at, at + 1, __ATOMIC_RELEASE);
}

template <typename C>
__attribute__((noinline, cold)) static void record_handshake(C* c) {
    record_request(c, true);
}

// The turn's reads gave no whole request; it began at octet `before`. While the window is open it keeps where the last
// request ended, unless the turn before stopped inside the same one: record_served needs that.
template <typename C>
static inline void record_nothing(C* c, uint64_t before) {
    if (!ntcp_mux_record.on)
        return;
    if (before != c->stopped_at)
        c->request_end = before;
    c->stopped_at = c->xposition();
    const uint64_t begin = ntcp_mux_record.read_clock ? ntcp_mux_record.read_clock : __rdtsc();
    ntcp_mux_record.read_clock = 0;
    ntcp_mux_record_rare(SBL_KIND_EMPTY_TURN | SBL_PUT(SBL_TURN_FD, c->fd), begin, 0);
}

// Octets of the stream up to the end of the last request.
template <typename C>
static inline uint64_t record_served(const C* c) {
    return c->xposition() == c->stopped_at ? c->request_end : c->xposition();
}

// A flush before a read. It writes only if the bytes behind the last request weren't a whole one: the answers kept
// for that turn leave now, for nobody's request.
template <typename C>
__attribute__((always_inline)) static inline void record_before_flush(C* c) {
    if (__builtin_expect(c->kvout->n != 0, 0) && ntcp_mux_record.on)
        ntcp_mux_record_rare(SBL_KIND_EMPTY_TURN | SBL_PUT(SBL_TURN_FD, c->fd) | SBL_PUT(SBL_TURN_WROTE_KEPT, 1),
                             __rdtsc(), 0);
}

static void record_freed(uint64_t begin, uint64_t end) {
    if (ntcp_mux_record.on)
        ntcp_mux_record_rare(SBL_KIND_FREEING, begin, end);
}

// Between two rounds.
__attribute__((noinline, cold)) static void record_switch() {
    threadinfo_freed = record_freed;
    ntcp_mux_record_switch();
    if (!ntcp_mux_record.on)
        threadinfo_freed = nullptr;
}

__attribute__((always_inline)) static inline void record_window(uint64_t requests) {
    // The close pass publishes its final count before releasing on. Never advance it again.
    if (ntcp_mux_record.on)
        __atomic_store_n(&ntcp_mux_record.requests, requests, __ATOMIC_RELAXED);
    if (__builtin_expect(__atomic_load_n(&ntcp_mux_record.wanted, __ATOMIC_ACQUIRE) != ntcp_mux_record.on, 0))
        record_switch();
}

#define RECORD_FIELD uint64_t request_end = 0, stopped_at = 0; // record_nothing
#define RECORD_OPENED(connection, peer) ntcp_mux_record_opened((connection)->fd)
#define RECORD_CLOSED(connection) ntcp_mux_record_closed((connection)->fd, record_served(connection))
#define RECORD_WINDOW(connections, requests) record_window(requests)
#define RECORD_HANDSHAKE(connection) record_handshake(connection)
#define RECORD_TURN(connection)
#define RECORD_REQUEST(connection) record_request(connection)
#define RECORD_REPLY(connection) if ((connection)->kvout->reply_ends) (connection)->kvout->record_reply();
#define RECORD_NOTHING(connection, before) record_nothing(connection, before)
#define RECORD_BEFORE_FLUSH(connection) record_before_flush(connection),
// Both always run.
#define RECORD_FINISH(status) ((status) | ntcp_mux_record_finish())

#endif
