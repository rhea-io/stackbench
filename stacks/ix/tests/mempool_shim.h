/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 */
#pragma once

/* Force-included into the dataplane sources of the SIMULATED test. Keep
 * DPDK's inline mbuf functions intact, then route IX's pool calls to the
 * harness so every pbuf, segment, PCB and API object has its own sanitized
 * lifetime and can be counted. */
#include <rte_mbuf.h>
#undef __packed
#undef __aligned

int simulated_mempool_get(struct rte_mempool *pool, void **object);
void simulated_mempool_put(struct rte_mempool *pool, void *object);
#define rte_mempool_get simulated_mempool_get
#define rte_mempool_put simulated_mempool_put
