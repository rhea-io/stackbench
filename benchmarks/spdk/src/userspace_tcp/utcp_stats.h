/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#ifndef UTCP_STATS_H
#define UTCP_STATS_H

#include <stdint.h>

/* Owners (reactors, by their index among SPDK's cores) whose accepted
 * connections utcp counts: --owners takes at most this many. */
#define UTCP_STATS_OWNERS 128

/* Connections owner `owner` accepted so far: written by that owner only
 * (relaxed, at accept), read by anyone. Aborts for an owner past
 * UTCP_STATS_OWNERS. A thread that is none of SPDK's cores, as without EAL, is
 * no owner: it counts nothing here. */
uint64_t utcp_owner_accepted(unsigned owner);

/* Owner `owner`'s socket-level send backpressure: each mux_sendmsg of a
 * queued-writes flush on its sockets, written by that owner only (relaxed),
 * read by anyone. Aborts for an owner past UTCP_STATS_OWNERS. A thread that is
 * no owner, as above, counts nothing here either. */
struct utcp_owner_tx {
    uint64_t flushes;     /* mux_sendmsg calls */
    uint64_t eagain;      /* calls that accepted no bytes (0 or EAGAIN) */
    uint64_t left_queued; /* calls that accepted fewer bytes than offered */
    uint64_t bytes;       /* bytes accepted */
};
/* `eagain` and `left_queued` count per flush and depend on SPDK's poll
 * cadence: they are comparable across stacks under one harness, but they are
 * not a property of a stack on its own. `bytes` totals what the sockets
 * accepted, however many calls that took, so the cadence does not move it. */
struct utcp_owner_tx utcp_owner_tx(unsigned owner);

/* Owners whose end failed so far (each described on stderr): utcp ends an
 * owner on its thread once its last sock group and socket closed, on stacks
 * that end owners per thread (ntcp, IX). */
unsigned utcp_owner_end_failures(void);

/* Owners utcp started on those stacks that have not ended (yet). */
unsigned utcp_owners_left(void);

#endif
