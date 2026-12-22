/*
 * Copyright 2013-16 Board of Trustees of Stanford University
 * Copyright 2013-16 Ecole Polytechnique Federale Lausanne (EPFL)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#pragma once

#include <rte_errno.h>
#include <rte_memory.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_mbuf_dyn.h>
#include <rte_malloc.h>

extern struct rte_mempool *dpdk_pool;
extern uint64_t dpdk_tx_offloads[RTE_MAX_ETHPORTS];
#if !defined (NO_DUNE)
extern uint64_t iomap_addr;
extern uint64_t dpdk_pool_iomap_offset;
#endif
extern int rx_timestamp_offset;

// Global RSS key queried from hardware
#define RSS_KEY_MAX_LEN 52
extern uint8_t dpdk_rss_key[RSS_KEY_MAX_LEN];
extern uint32_t dpdk_rss_key_len;
void dpdk_check_queues(int port, int rx_queue, int tx_queue);
struct mbuf_priv {
    int fg_id;
    struct rte_mbuf* next;
    struct rte_mbuf* priv;
    int dev;
    unsigned long done_token;
} __rte_cache_aligned;

#if !defined (NO_DUNE)
#define MBUF_TO_IOMAP(m, p) ((uint64_t)(p) + m##_iomap_offset)
#define IOMAP_TO_MBUF(m, p) ((uint64_t)(p) - m##_iomap_offset)
#else
#define MBUF_TO_IOMAP(m, p) (p)
#define IOMAP_TO_MBUF(m, p) (p)
#endif

#define MBUF_FG_ID(m) (&(((struct mbuf_priv *) rte_mbuf_to_priv((m)))->fg_id))
#define MBUF_PRIV(m) (&(((struct mbuf_priv *) rte_mbuf_to_priv((m)))->priv))
#define MBUF_NEXT(m) (&(((struct mbuf_priv *) rte_mbuf_to_priv((m)))->next))
#define MBUF_DEV(m) (&(((struct mbuf_priv *) rte_mbuf_to_priv((m)))->dev))
#define MBUF_DONE_TOKEN(m)  (&(((struct mbuf_priv *) rte_mbuf_to_priv((m)))->done_token))
#define MBUF_TIMESTAMP(m) (RTE_MBUF_DYNFIELD((m), rx_timestamp_offset, rte_mbuf_timestamp_t*))
