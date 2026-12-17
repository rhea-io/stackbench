#pragma once

/* tests/pbuf_mtu_misc.c: the production dp/lwip/misc.c for tests/pbuf_mtu.c. */

#include <stddef.h>
#include <stdint.h>

/* One rte_mempool_create() call of memp_init(), every argument. */
struct sim_pool_args {
	char name[32];
	unsigned n, elt_size, cache_size, private_data_size;
	uintptr_t mp_init, mp_init_arg, obj_init, obj_init_arg;
	int socket_id;
	unsigned flags;
};

/* Runs the real memp_init() for the current CFG, recording each pool it
 * would create (at most @max) instead of creating it. Returns how many. */
int sim_memp_init(struct sim_pool_args *pools, int max);

/* The real mem_malloc() of dp/lwip/misc.c on the harness's pbuf_payload
 * pool, so sim_fail_payload_allocs() can empty it. */
void *sim_misc_mem_malloc(size_t size);

/* A sim_rx_fn: hands the peer's segment to the real tcp_input_tmp() in an
 * mbuf, as eth_input() does, behind an Ethernet and an IPv4 header. */
struct eth_fg;
void sim_rx_mbuf(struct eth_fg *fg, uint32_t src, uint32_t dst, const void *seg, size_t len);
/* Frees the mbufs IX has released, each exactly once; returns how many
 * it still holds. */
unsigned sim_rx_mbufs_reap(void);
