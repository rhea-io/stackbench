// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// mtd's part of the latency recorder on ntcp (stacks/ntcp/include/ntcp_mux_record.h), with MASSTREE_LATENCY_RECORD
// defined, which only makeMasstree { latency_record = true; } does. In every other build the hooks below are empty,
// and mtd.cc has them on lines that were there before: always_assert's __LINE__ and so the machine code stay as they
// were.
//
// A turn of tcp_threadfunc serves one request. Its entry S begins with the turn's own read: at that call's clock,
// which the port keeps, or at a clock read here if the turn found its request in the buffer. It lasts until the next
// entry. A turn that serves nobody has an entry too, or its time would count for the request before it.
#pragma once

#if !defined(MASSTREE_LATENCY_RECORD)
#define RECORD_FIELD
#define RECORD_OPENED(connection)
#define RECORD_CLOSED(connection)
#define RECORD_WINDOW(connections, requests)
#define RECORD_REQUEST(connection)
#define RECORD_NOTHING(connection)
#define RECORD_BEFORE_FLUSH(connection)
#define RECORD_FINISH(status) (status)
#else

#include <latency_record.h>
#include <ntcp_mux_record.h>
#include <stdint.h>
#include <utility>
#include <x86intrin.h>

#include "record_freeing.hh"

// Whether staged answers went to the driver since the entry before; this entry tells it.
__attribute__((always_inline)) static inline uint64_t record_flushed() {
    const uint64_t flushes = ntcp_mux_record.flushes;
#ifdef MASSTREE_RECORD_LINUX
    const uint64_t moved = flushes != ntcp_mux_record.flushes_seen;
#else
    uint64_t moved = flushes - ntcp_mux_record.flushes_seen;
    if (__builtin_expect(moved > 1, 0))
        ntcp_mux_record.flush_excess += std::exchange(moved, 1) - 1;
#endif
    ntcp_mux_record.flushes_seen = flushes;
    return moved;
}

// The turn's request is complete, its work begins.
template <typename C>
__attribute__((always_inline)) static inline void record_request(C* c) {
    struct ntcp_mux_record& r = ntcp_mux_record;
    // In every state: the tables at the window's edges need where the last request ended, not how far the parser is.
    const uint64_t end = c->request_end = c->xposition();
    if (!__builtin_expect(r.on, 1))
        return;
    uint64_t now = r.read_clock;
    if (__builtin_expect(!now, 0))
        now = __rdtsc();
    r.read_clock = 0;
    // 32 bits of time are enough only within half a turn of the last entry of S.
    if (__builtin_expect((now - r.s_last) >> 31, 0))
        ntcp_mux_record_rare(SBL_KIND_TIME, now, 0);
    r.s_last = now;
    // Bytes left in the buffer: the answer is kept for a later turn's write. A handshake's never is.
    const uint64_t kept = c->check(0) != 0 && c->is_handshake_done();
    const uint64_t entry = SBL_PUT(SBL_S_TSC, now) | SBL_PUT(SBL_S_FD, c->fd) | SBL_PUT(SBL_S_KEPT, kept)
        | SBL_PUT(SBL_S_FLUSHED, record_flushed()) | SBL_PUT(SBL_S_END, end);
    const uint64_t at = r.s_at;
    r.s[at % NTCP_MUX_RECORD_S] = entry;
    __atomic_store_n(&r.s_at, at + 1, __ATOMIC_RELEASE);
}

// The turn's reads gave no whole request.
template <typename C>
static inline void record_nothing(C* c) {
    if (!ntcp_mux_record.on)
        return;
    const uint64_t begin = ntcp_mux_record.read_clock ? ntcp_mux_record.read_clock : __rdtsc();
    ntcp_mux_record.read_clock = 0;
    ntcp_mux_record_rare(SBL_KIND_EMPTY_TURN | SBL_PUT(SBL_TURN_FD, c->fd) | SBL_PUT(SBL_TURN_FLUSHED, record_flushed()),
                         begin, 0);
}

// A flush before a read. It writes only if the bytes behind the last request weren't a whole one: the answers kept
// for that turn leave now, for nobody's request.
template <typename C>
__attribute__((always_inline)) static inline void record_before_flush(C* c) {
    if (__builtin_expect(c->kvout->n != 0, 0) && ntcp_mux_record.on)
        ntcp_mux_record_rare(SBL_KIND_EMPTY_TURN | SBL_PUT(SBL_TURN_FD, c->fd) | SBL_PUT(SBL_TURN_WROTE_KEPT, 1)
                             | SBL_PUT(SBL_TURN_FLUSHED, record_flushed()), __rdtsc(), 0);
}

static void record_freed(uint64_t begin, uint64_t end) {
    if (ntcp_mux_record.on)
        ntcp_mux_record_rare(SBL_KIND_FREEING, begin, end);
}

// Between two rounds: `connections` maps descriptors to conn*.
template <typename M>
__attribute__((noinline, cold)) static void record_switch(const M& connections, uint64_t requests) {
    threadinfo_freed = record_freed;
    ntcp_mux_record_switch(requests);
    for (const auto& entry : connections)
        ntcp_mux_record_row(entry.second->fd, entry.second->request_end);
}

template <typename M>
__attribute__((always_inline)) static inline void record_window(const M& connections, uint64_t requests) {
    __atomic_store_n(&ntcp_mux_record.requests, requests, __ATOMIC_RELAXED); // the recording begins after so many
    if (__builtin_expect(__atomic_load_n(&ntcp_mux_record.wanted, __ATOMIC_ACQUIRE) != ntcp_mux_record.on, 0))
        record_switch(connections, requests);
}

#define RECORD_FIELD uint64_t request_end = 0;
#define RECORD_OPENED(connection) ntcp_mux_record_opened((connection)->fd)
#define RECORD_CLOSED(connection) ntcp_mux_record_closed((connection)->fd, (connection)->request_end)
#define RECORD_WINDOW(connections, requests) record_window(connections, requests)
#define RECORD_REQUEST(connection) record_request(connection)
#define RECORD_NOTHING(connection) record_nothing(connection)
#define RECORD_BEFORE_FLUSH(connection) record_before_flush(connection),
// Both always run.
#define RECORD_FINISH(status) ((status) | ntcp_mux_record_finish())

#endif
