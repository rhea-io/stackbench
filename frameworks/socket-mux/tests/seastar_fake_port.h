/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * An in-process ethdev port for seastar_pdu_wire.cc: what it transmits loops
 * back to its receive queue, so Seastar's native stack on top of it talks to
 * itself.
 */
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* TCP segments with payload the port transmitted, in order, up to this many. */
#define FAKE_PORT_TX_SEGMENTS 4096

struct fake_port_record {
    uint32_t tx_segment_count; /* past FAKE_PORT_TX_SEGMENTS: not logged */
    struct {
        uint16_t dst_port;
        uint32_t payload;
    } tx_segments[FAKE_PORT_TX_SEGMENTS];
    /* Frames longer than the port's MTU or one receive buffer, or for which
     * the loop or the pool had no room: each one is a failure. */
    uint64_t dropped;
};

/* Allocates the port after rte_eal_init(); returns its port id or -1. */
int fake_port_create(void);
const struct fake_port_record* fake_port_record(void);

#ifdef __cplusplus
}
#endif
