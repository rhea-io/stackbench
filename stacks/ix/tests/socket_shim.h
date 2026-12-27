/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 */
#pragma once

/* Force-included into the socket-layer sources of the SIMULATED test. The
 * real mempool header is read first; its allocator is then replaced so that
 * every socket, epoll, buffer and tuple has its own sanitized lifetime and
 * can be counted. Production builds never see this header. */
#include "../sockets/mempool.h"

void *sim_sock_mempool_alloc(struct mempool *m);
void sim_sock_mempool_free(struct mempool *m, void *ptr);
#define mempool_alloc sim_sock_mempool_alloc
#define mempool_free sim_sock_mempool_free
