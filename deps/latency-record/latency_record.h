/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 *
 * What an application in C or C++ writes into a latency recorder's file: entries of S and the rare entries of its turns.
 * The whole format, with what each name means, is latency_record.rs; a test holds the lines below against it.
 */
#ifndef STACKBENCH_LATENCY_RECORD_H
#define STACKBENCH_LATENCY_RECORD_H

#include <stdint.h>

/* `value` at the place of a field (word of the entry, lowest bit, number of bits), to be or-ed into its word. */
#define SBL_PUT(field, value) SBL_PUT_(field, value)
#define SBL_PUT_(word, low, bits, value) (((uint64_t)(value) & UINT64_MAX >> (64 - (bits))) << (low))

#define SBL_VERSION 6
#define SBL_LINUX_VERSION 7

/* An entry of S beside ntcp: what stands in registers and memory anyway (REQUEST_* in latency_record.rs). */
struct sbl_request {
    uint64_t tsc;
    uint16_t fd, flushes, end, left;
};

/* One word, on Linux. */
#define SBL_S_TSC 0, 0, 32
#define SBL_S_FD 0, 32, 14
#define SBL_S_KEPT 0, 46, 1
#define SBL_S_END 0, 48, 16

/* Linux R at a positive send return. */
#define SBL_R_TSC 0, 0, 32
#define SBL_R_SEND_FD 0, 32, 14
#define SBL_R_SEND_COUNT 0, 46, 15
#define SBL_R_SEND_MORE 0, 61, 1
#define SBL_R_SEND 0, 62, 1
#define SBL_R_ADMISSION 0, 63, 1

#define SBL_KIND_TIME 1
#define SBL_KIND_FREEING 3
#define SBL_KIND_EMPTY_TURN 4
#define SBL_KIND_OPENED 5
#define SBL_KIND_CLOSED 6
#define SBL_TURN_FD 0, 32, 16
#define SBL_TURN_WROTE_KEPT 0, 48, 1

#endif
