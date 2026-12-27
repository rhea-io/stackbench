/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include <rte_ethdev.h>
#include <stdlib.h>

#define FAULT "tx_pool: packet buffer exhaustion returned -1 to TCP"

static char payload[2];
static struct rte_mbuf head;
static int fail_at, attempts, copies, freed_head, freed_packet;

static struct rte_mbuf *allocate(struct rte_mempool *)
{
    if (++attempts == fail_at)
        return NULL;
    if (attempts != 1)
        exit(2);
    head.buf_addr = payload;
    head.buf_len = 1;
    return &head;
}

static void release(struct rte_mbuf *m)
{
    if (m != &head || m->next || m->nb_segs != 1)
        exit(2);
    ++freed_head;
}

static uint16_t unexpected_tx(uint16_t, uint16_t, struct rte_mbuf **, uint16_t) { exit(2); }
#define rte_eth_tx_burst unexpected_tx
#define rte_pktmbuf_alloc allocate
#define rte_pktmbuf_free release
#include "ff_dpdk_if.c"

/* At -O0 the unreachable capture, reload and transmit calls are still linked. */
RTE_DEFINE_PER_LCORE(unsigned, _lcore_id);
struct ff_config ff_global_cfg;
int ff_log(uint32_t, uint32_t, const char *, ...) { exit(2); }
int ff_dump_packets(const char *, struct rte_mbuf *, uint16_t, uint32_t, uint8_t) { exit(2); }
int ff_reload_gen(void) { exit(2); }
int ff_drain_ring_tx_enqueue(uint16_t, uint16_t, int, struct rte_mbuf *) { exit(2); }
int ff_no_hw_mode_nosync(void) { return 0; }
void ff_mbuf_tx_offload(void *, struct ff_tx_offload *) { exit(2); }
void ff_mbuf_free(void *m)
{
    if (m != payload)
        exit(2);
    ++freed_packet;
}
int ff_mbuf_copydata(void *m, void *data, int off, int len)
{
    if (m != payload || data != payload || off || len != 1)
        exit(2);
    ++copies;
    return 0;
}

int main(void)
{
    struct ff_dpdk_if_context ctx = {0};
    int result[2];
    for (fail_at = 1; fail_at <= 2; ++fail_at) {
        attempts = copies = freed_packet = freed_head = 0;
        ff_traffic.tx_dropped = 0;
        result[fail_at - 1] = ff_dpdk_if_send(&ctx, payload, sizeof(payload));
        if (attempts != fail_at || copies != fail_at - 1 || freed_head != copies ||
            freed_packet != 1 || ff_traffic.tx_dropped != (unsigned)fail_at)
            return 2;
    }
    if (result[0] == -1 && result[1] == -1) {
        puts(FAULT);
        return 1;
    }
    if (result[0] != ff_ENOBUFS || result[1] != ff_ENOBUFS)
        return 2;
    puts("tx_pool: both allocation failures returned FreeBSD ENOBUFS (55)");
    return 0;
}
