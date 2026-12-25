/* Modified for StackBench; see upstream.json. */
#pragma once

#include <base/pci.h>
#include <base/tcache.h>
#include <base/thread.h>
#include <iokernel/directpath.h>
#include <iokernel/queue.h>

#include "../defs.h"


#define RQ_NUM_DESC			1024
/* sends in flight per verbs TX queue, as many as the NIC's 1024-frame rings */
#define SQ_NUM_DESC			1024
/*
 * every WQE signals a CQE, so a transmit reaps up to SQ_CLEAN_MAX WQEs and
 * posts one: a full SQ the NIC has sent is reaped in
 * SQ_NUM_DESC / SQ_CLEAN_MAX transmits
 */
#define SQ_CLEAN_THRESH			RUNTIME_RX_BATCH_SIZE
#define SQ_CLEAN_MAX			SQ_CLEAN_THRESH

/* space for the mbuf struct */
#define RX_BUF_HEAD \
 (align_up(sizeof(struct mbuf), 2 * CACHE_LINE_SIZE))
/* some NICs expect enough padding for CRC etc., even if they strip it */
#define RX_BUF_TAIL			64
/*
 * connections whose full TCP_DEFAULT_WIN windows the buffer pools hold: their
 * receive windows in the RX pool and their unacked send windows in the
 * egress pool
 */
#define DIRECTPATH_CONNS		80

static inline size_t directpath_get_buf_size(void)
{
	if (cfg_directpath_strided)
		return DIRECTPATH_STRIDE_MODE_BUF_SZ;

	return align_up(net_get_mtu() + RX_BUF_HEAD + RX_BUF_TAIL,
			2 * CACHE_LINE_SIZE);
}

extern struct pci_addr nic_pci_addr;
extern struct mempool directpath_buf_mp;
extern struct tcache *directpath_buf_tcache;
extern DEFINE_PERTHREAD(struct tcache_perthread, directpath_buf_pt);
extern void directpath_rx_completion(struct mbuf *m);

extern int mlx5_init(void);
extern int mlx5_init_thread(void);
