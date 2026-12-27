/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include <rte_mbuf.h>

static struct rte_mbuf segments[3];
static unsigned releases[3];
static int failed;
static int shared = 1;

/* Count even an attempted second release without returning storage twice.
 * As in rte_pktmbuf_prefree_seg, releasing a segment detaches its next link. */
static void release_segment(struct rte_mbuf *m)
{
    ++releases[m - segments];
    if (shared) return; /* Other references keep the chain intact. */
    m->next = NULL;
}

static void release_chain(struct rte_mbuf *m)
{
    while (m) {
        struct rte_mbuf *next = m->next;
        release_segment(m);
        m = next;
    }
}

#define rte_pktmbuf_free release_chain
#include "ff_dpdk_if.c"

#define FAULT "scatter: 3 segments released 2, 0, 0 times after allocation failure"

void *ff_mbuf_gethdr(void *pkt, uint16_t total, void *data, uint16_t len, uint8_t csum)
{
    if (total != 3 || len != 1 || data != segments[0].buf_addr || csum)
        exit(2);
    return pkt;
}

void *ff_mbuf_get(void *prev, void *pkt, void *data, uint16_t len)
{
    failed = prev == segments && pkt == &segments[1] && len == 1 &&
        data == segments[1].buf_addr;
    if (shared && failed) return pkt;
    if (shared)
        failed = prev == &segments[1] && pkt == &segments[2] && len == 1 && data == segments[2].buf_addr;
    return NULL;
}

void ff_mbuf_free(void *hdr)
{
    release_segment(hdr);
    if (shared) release_segment(&segments[1]);
}
void ff_mbuf_set_vlan_info(void *, uint16_t) { exit(2); }
void ff_mbuf_set_timestamp(void *, uint64_t) { exit(2); }
int ff_lro_rx(void *, void *) { exit(2); }
void ff_veth_process_packet(void *, void *) { exit(2); }

int main(void)
{
    struct ff_dpdk_if_context ctx = {0};
    char data[3];
    for (int i = 0; i < 3; ++i) {
        segments[i].buf_addr = &data[i];
        segments[i].data_len = 1;
        if (i < 2)
            segments[i].next = &segments[i + 1];
    }
    segments[0].nb_segs = 3;
    segments[0].pkt_len = 3;
    ff_veth_input(&ctx, segments);
    if (!failed || releases[0] != releases[1] || releases[2] != 1) return 2;
    unsigned prefix = releases[0];
    shared = failed = 0;
    memset(releases, 0, sizeof(releases));
    ff_veth_input(&ctx, segments);
    if (releases[0] != prefix) return 2;
    if (!failed)
        return 2;
    if (releases[0] == 2 && !releases[1] && !releases[2]) {
        puts(FAULT);
        return 1;
    }
    if (releases[0] != 1 || releases[1] != 1 || releases[2] != 1)
        return 2;
    puts("scatter: 3 segments released 1, 1, 1 times after allocation failure");
    return 0;
}
