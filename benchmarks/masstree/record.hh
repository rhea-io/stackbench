// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// mtd's part of the latency recorder on ntcp (stacks/ntcp/include/ntcp_mux_record.h), with MASSTREE_LATENCY_RECORD
// defined, which only makeMasstree { latency_record = true; } does. STACKBENCH_ETHDEV_RECORD uses the same hooks
// for a separate diagnostic. Without either recorder the hooks are empty and mtd.cc preserves always_assert's
// __LINE__ so the machine code stays as it was.
//
// A turn of tcp_threadfunc serves one request. Its entry S begins with the turn's own read: at that call's clock,
// which the port keeps, or at a clock read here if the turn found its request in the buffer. It lasts until the next
// entry. A turn that serves nobody has an entry too, or its time would count for the request before it.
#pragma once

#if defined(STACKBENCH_ETHDEV_RECORD)
#include "ethdev_record.h"
#include <x86intrin.h>

extern "C" {
extern sb_event* sb_next;
extern uint64_t sb_turn_begin;
}
#define RECORD_TURN(c) sb_turn_begin = sb_next && (c)->check(0) ? __rdtsc() : 0
#define RECORD_FIELD
#define RECORD_OPENED(connection)
#define RECORD_CLOSED(connection)
#define RECORD_WINDOW(connections, requests) sb_record_window(requests)
#define RECORD_HANDSHAKE(connection)
#define RECORD_REQUEST(connection) sb_record_request((connection)->fd, (connection)->xposition())
#define RECORD_NOTHING(connection, before)
#define RECORD_BEFORE_FLUSH(connection)
#define RECORD_FINISH(status) ((status) | sb_record_finish())
#elif !defined(MASSTREE_LATENCY_RECORD)
#define RECORD_TURN(c)
#define RECORD_FIELD
#define RECORD_OPENED(connection)
#define RECORD_CLOSED(connection)
#define RECORD_WINDOW(connections, requests)
#define RECORD_HANDSHAKE(connection)
#define RECORD_REQUEST(connection)
#define RECORD_NOTHING(connection, before)
#define RECORD_BEFORE_FLUSH(connection)
#define RECORD_FINISH(status) (status)
#else
#define RECORD_TURN(c)
#line 25

#include <latency_record.h>
#include <ntcp_mux_record.h>
#include <stdint.h>
#include <x86intrin.h>

#include "record_freeing.hh"

// How often staged answers went to the driver so far.
__attribute__((always_inline)) static inline uint64_t record_flushes() {
#ifdef MASSTREE_RECORD_LINUX
    return 0;
#else
    const uint64_t* bursts = ntcp_mux_record.bursts;
    return bursts[0] - bursts[8];
#endif
}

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
#ifdef MASSTREE_RECORD_LINUX
    // 32 bits of time are enough only within half a turn of the last entry of S.
    if (__builtin_expect((now - r.s_last) >> 31, 0))
        ntcp_mux_record_rare(SBL_KIND_TIME, now, 0);
    r.s_last = now; c->kvout->record_begin();
    r.s[at % (NTCP_MUX_RECORD_S / 2)] = SBL_PUT(SBL_S_TSC, now) | SBL_PUT(SBL_S_FD, c->fd)
        | SBL_PUT(SBL_S_KEPT, left != 0) | SBL_PUT(SBL_S_END, end);
    __atomic_store_n(&r.s_at, at + 1, __ATOMIC_RELEASE);
#else
    auto* entry = reinterpret_cast<sbl_request*>(r.s + at % NTCP_MUX_RECORD_S);
    entry->tsc = now;
    entry->fd = c->fd;
    entry->flushes = record_flushes();
    entry->end = end;
    entry->left = left;
    __atomic_store_n(&r.s_at, at + 2, __ATOMIC_RELEASE);
#endif
}

template <typename C>
__attribute__((noinline, cold)) static void record_handshake(C* c) {
    record_request(c, true);
}

// The turn's reads gave no whole request; it began at octet `before`. In every state it keeps where the last request
// ended, unless the turn before stopped inside the same one: the tables at the window's edges need that.
template <typename C>
static inline void record_nothing(C* c, uint64_t before) {
#ifdef MASSTREE_RECORD_LINUX
    if (!ntcp_mux_record.on)
        return;
#endif
    if (before != c->stopped_at)
        c->request_end = before;
    c->stopped_at = c->xposition();
    if (!ntcp_mux_record.on)
        return;
    const uint64_t begin = ntcp_mux_record.read_clock ? ntcp_mux_record.read_clock : __rdtsc();
    ntcp_mux_record.read_clock = 0;
    ntcp_mux_record_rare(SBL_KIND_EMPTY_TURN | SBL_PUT(SBL_TURN_FD, c->fd), begin, record_flushes());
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
                             __rdtsc(), record_flushes());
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
#ifdef MASSTREE_RECORD_LINUX
    if (!ntcp_mux_record.on)
        threadinfo_freed = nullptr;
    (void)connections;
#else
    for (const auto& entry : connections)
        ntcp_mux_record_row(entry.second->fd, record_served(entry.second));
#endif
}

template <typename M>
__attribute__((always_inline)) static inline void record_window(const M& connections, uint64_t requests) {
#ifdef MASSTREE_RECORD_LINUX
    // The close pass publishes its final count before releasing on. Never advance it again.
    if (ntcp_mux_record.on)
        __atomic_store_n(&ntcp_mux_record.requests, requests, __ATOMIC_RELAXED);
#else
    __atomic_store_n(&ntcp_mux_record.requests, requests, __ATOMIC_RELAXED); // the recording begins after so many
#endif
    if (__builtin_expect(__atomic_load_n(&ntcp_mux_record.wanted, __ATOMIC_ACQUIRE) != ntcp_mux_record.on, 0))
        record_switch(connections, requests);
}

#define RECORD_FIELD uint64_t request_end = 0, stopped_at = 0; // record_nothing
#define RECORD_OPENED(connection) ntcp_mux_record_opened((connection)->fd)
#define RECORD_CLOSED(connection) ntcp_mux_record_closed((connection)->fd, record_served(connection))
#define RECORD_WINDOW(connections, requests) record_window(connections, requests)
#define RECORD_HANDSHAKE(connection) record_handshake(connection)
#define RECORD_REQUEST(connection) record_request(connection)
#define RECORD_NOTHING(connection, before) record_nothing(connection, before)
#define RECORD_BEFORE_FLUSH(connection) record_before_flush(connection),
// Both always run.
#define RECORD_FINISH(status) ((status) | ntcp_mux_record_finish())

#endif

#if defined(STACKBENCH_ETHDEV_RECORD)
#define RECORD_REPLY(connection) sb_record_reply((connection)->fd, (connection)->kvout->n);
#elif defined(MASSTREE_RECORD_LINUX)
#define RECORD_REPLY(connection) if ((connection)->kvout->reply_ends) (connection)->kvout->record_reply();
#else
#define RECORD_REPLY(connection)
#endif
