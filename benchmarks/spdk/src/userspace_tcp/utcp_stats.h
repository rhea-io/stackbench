/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef UTCP_STATS_H
#define UTCP_STATS_H

#include <stdint.h>

/* Owners (reactors, by their index among SPDK's cores) whose accepted
 * connections utcp counts: --owners takes at most this many. */
#define UTCP_STATS_OWNERS 128

/* Connections owner `owner` accepted so far: written by that owner only
 * (relaxed, at accept), read by anyone. */
uint64_t utcp_owner_accepted(unsigned owner);

/* Owners whose end failed so far (each described on stderr): utcp ends an
 * owner on its thread once its last sock group and socket closed, on stacks
 * that end owners per thread (ntcp, IX). */
unsigned utcp_owner_end_failures(void);

/* Owners utcp started on those stacks that have not ended (yet). */
unsigned utcp_owners_left(void);

#endif
