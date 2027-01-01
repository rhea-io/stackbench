// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// makeMasstree { latency_record = true; } selects a recorder. In ordinary builds the hooks are empty,
// on existing lines in mtd.cc so always_assert's __LINE__ stays the same.
#pragma once

#if defined(MASSTREE_RECORD_ETHDEV)
#include "ethdev_stats.hh"
#include <err.h>
#include <netinet/in.h>
#include <x86intrin.h>

namespace ethdev {
extern Request *next, *limit;
extern uint64_t after;
void start(int owners, int port);
uint32_t opened(const sockaddr_in& peer);
void window();
int calibrate_end();
int finish(int status);

template <typename C>
static inline void request(C* c) {
    if (next) {
        uint64_t begin = __rdtsc();
        if (__builtin_expect(next == limit, 0))
            errx(1, "ethdev request buffer full");
        *next++ = {begin, c->xposition(), 0, c->record_slot, 0};
    }
}

template <typename C>
static inline void reply(C* c) {
    if (next) {
        next[-1].reply = __rdtsc();
        next[-1].reply_end = c->kvout->accepted + c->kvout->n;
    }
}
} // namespace ethdev

#define RECORD_START(owners, port) ethdev::start(owners, port);
#define RECORD_FIELD uint32_t record_slot;
#define RECORD_OPENED(connection, peer) (connection)->record_slot = ethdev::opened(peer)
#define RECORD_CLOSED(connection)
#define RECORD_WINDOW(connections, requests) if (__builtin_expect((requests) >= ethdev::after, 0)) ethdev::window()
#define RECORD_HANDSHAKE(connection) ethdev::request(connection)
#define RECORD_REQUEST(connection) ethdev::request(connection)
#define RECORD_REPLY(connection) ethdev::reply(connection);
#define RECORD_NOTHING(connection, before)
#define RECORD_BEFORE_FLUSH(connection)
// Calibrate after the worker drain while the port is live. F-Stack can still flush TX in global cleanup.
#define RECORD_FINISH(status) ((status) | ethdev::calibrate_end())
#define RECORD_RESULT(status) ethdev::finish(status)
#else
#define RECORD_START(owners, port)
#define RECORD_RESULT(status) status

#if !defined(MASSTREE_LATENCY_RECORD)
#define RECORD_FIELD
#define RECORD_OPENED(connection, peer)
#define RECORD_CLOSED(connection)
#define RECORD_WINDOW(connections, requests)
#define RECORD_HANDSHAKE(connection)
#define RECORD_REQUEST(connection)
#define RECORD_NOTHING(connection, before)
#define RECORD_BEFORE_FLUSH(connection)
#define RECORD_FINISH(status) (status)
#else

// Linux and ntcp. A turn of tcp_threadfunc serves one request. Its entry S begins with the turn's own read:
// at that call's clock, which the port keeps, or at a clock read here if the turn found its request in the
// buffer. It lasts until the next entry. A turn that serves nobody has an entry too, or its time would count
// for the request before it.
#include <latency_record.h>
#include <ntcp_mux_record.h>
#include <stdint.h>
#include <x86intrin.h>

#include "record_freeing.hh"

// Both empty turns give the flush count and start the next interval for S.
__attribute__((always_inline)) static inline uint64_t record_empty_flushes() {
#ifdef MASSTREE_RECORD_LINUX
    return 0;
#else
    const uint64_t* bursts = ntcp_mux_record.bursts;
    ntcp_mux_record.packets = bursts[1];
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
    // Server::opened checks the fd. A burst that flushed anything also advanced the packet count.
    uint64_t word = SBL_PUT(SBL_S_TSC, now) | uint64_t(c->fd) << 32 | SBL_PUT(SBL_S_END, end);
    const uint64_t high = now >> 32, packets = r.bursts[1];
    uint64_t next = at + 1;
    if (__builtin_expect(left || high != r.s_high || packets != r.packets, 0)) {
        word |= SBL_PUT(SBL_S_KEPT, left != 0) | SBL_PUT(SBL_S_EXT, 1);
        const uint64_t flushes = r.bursts[0] - r.bursts[8];
        r.s[next % NTCP_MUX_RECORD_S] = SBL_PUT(SBL_S_HIGH, high) | SBL_PUT(SBL_S_LEFT, left)
            | SBL_PUT(SBL_S_FLUSHES, flushes);
        ++next;
        ++r.s_extensions;
        r.s_high = high;
        r.packets = packets;
    }
    r.s[at % NTCP_MUX_RECORD_S] = word;
    __atomic_store_n(&r.s_at, next, __ATOMIC_RELEASE);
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
    ntcp_mux_record_rare(SBL_KIND_EMPTY_TURN | SBL_PUT(SBL_TURN_FD, c->fd), begin, record_empty_flushes());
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
                             __rdtsc(), record_empty_flushes());
}

static void record_freed(uint64_t begin, uint64_t end) {
    ntcp_mux_record_rare(SBL_KIND_FREEING, begin, end);
}

// Between two rounds: `connections` maps descriptors to conn*.
template <typename M>
__attribute__((noinline, cold)) static void record_switch(const M& connections, uint64_t requests) {
    ntcp_mux_record_switch(requests);
    threadinfo_freed = ntcp_mux_record.on ? record_freed : nullptr;
#ifdef MASSTREE_RECORD_LINUX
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
#define RECORD_OPENED(connection, peer) ntcp_mux_record_opened((connection)->fd)
#define RECORD_CLOSED(connection) ntcp_mux_record_closed((connection)->fd, record_served(connection))
#define RECORD_WINDOW(connections, requests) record_window(connections, requests)
#define RECORD_HANDSHAKE(connection) record_handshake(connection)
#define RECORD_REQUEST(connection) record_request(connection)
#define RECORD_NOTHING(connection, before) record_nothing(connection, before)
#define RECORD_BEFORE_FLUSH(connection) record_before_flush(connection),
// Both always run.
#define RECORD_FINISH(status) ((status) | ntcp_mux_record_finish())

#endif

#ifdef MASSTREE_RECORD_LINUX
#define RECORD_REPLY(connection) if ((connection)->kvout->reply_ends) (connection)->kvout->record_reply();
#else
#define RECORD_REPLY(connection)
#endif
#endif
