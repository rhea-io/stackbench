#pragma once

#include <string.h>
#include <ix/cpu.h>
#include <stdint.h>

#if defined (ENABLE_TCP_STATS)

typedef struct net_stats {
    uint64_t empty_ack;
    uint64_t delayed_ack;
    uint64_t timeout_ack;
    uint64_t in_segs;
    uint64_t out_segs;
    uint64_t ooo_segs;
    uint64_t fast_retrans_segs;
    uint64_t timeout_retrans_segs;
    uint64_t spurious_retrans_segs;
    uint64_t zero_probe;
} net_stats;

DECLARE_PERCPU(net_stats, _net_stats);

#define NET_STATS_INC(x) (percpu_get(_net_stats).x++)
#define NET_STATS_CLEAR() (memset(&percpu_get(_net_stats), 0, sizeof(net_stats)))

int tcp_stats_init_cpu(void);

#else

#define NET_STATS_INC(x) ((void)0)
#define NET_STATS_CLEAR() ((void)0)

#endif
