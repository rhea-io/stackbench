/*
 * SIMULATED: the production dp/lwip/misc.c, its memp_init() and
 * tcp_input_tmp(), for tests/pbuf_mtu.c. memp_init() creates no pool:
 * each rte_mempool_create() call is recorded with its arguments, and the
 * pools misc.c defines are its own, not the harness's (tests/sim_api.c).
 * tcp_input_tmp() takes mbufs this file builds without EAL: a frame in
 * heap memory with a reference count of 2, so the pbuf_free() that
 * releases one (rte_pktmbuf_free(), dp/lwip/pbuf.c) drops the count to 1
 * instead of returning it to a DPDK pool, and a second release would reach
 * the pool and crash.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_mempool.h>

#include "pbuf_mtu.h"

static struct rte_mempool *sim_record_mempool_create(const char *name, unsigned n, unsigned elt_size,
						     unsigned cache_size, unsigned private_data_size,
						     rte_mempool_ctor_t *mp_init, void *mp_init_arg,
						     rte_mempool_obj_cb_t *obj_init, void *obj_init_arg,
						     int socket_id, unsigned flags);

#define rte_mempool_create sim_record_mempool_create
#define pbuf_mempool misc_pbuf_mempool
#define pbuf_with_payload_mempool misc_pbuf_with_payload_mempool
#define tcp_pcb_mempool misc_tcp_pcb_mempool
#define tcp_pcb_listen_mempool misc_tcp_pcb_listen_mempool
#define tcp_seg_mempool misc_tcp_seg_mempool
#define mem_malloc misc_mem_malloc
#define mem_free misc_mem_free
#define ip_route misc_ip_route
#include "../dp/lwip/misc.c"
#undef ip_route
#undef mem_free
#undef mem_malloc
#undef tcp_seg_mempool
#undef tcp_pcb_listen_mempool
#undef tcp_pcb_mempool
#undef pbuf_with_payload_mempool
#undef pbuf_mempool
#undef rte_mempool_create

static struct sim_pool_args *sim_pools;
static int sim_pools_n, sim_pools_max;

static struct rte_mempool *sim_record_mempool_create(const char *name, unsigned n, unsigned elt_size,
						     unsigned cache_size, unsigned private_data_size,
						     rte_mempool_ctor_t *mp_init, void *mp_init_arg,
						     rte_mempool_obj_cb_t *obj_init, void *obj_init_arg,
						     int socket_id, unsigned flags)
{
	static char pool; /* never dereferenced */
	struct sim_pool_args *a;

	assert(sim_pools_n < sim_pools_max && strlen(name) < sizeof(a->name));
	a = &sim_pools[sim_pools_n++];
	memset(a, 0, sizeof(*a)); /* compared with memcmp() */
	strcpy(a->name, name);
	a->n = n;
	a->elt_size = elt_size;
	a->cache_size = cache_size;
	a->private_data_size = private_data_size;
	a->mp_init = (uintptr_t) mp_init;
	a->mp_init_arg = (uintptr_t) mp_init_arg;
	a->obj_init = (uintptr_t) obj_init;
	a->obj_init_arg = (uintptr_t) obj_init_arg;
	a->socket_id = socket_id;
	a->flags = flags;
	return (struct rte_mempool *) &pool;
}

/* The harness's pbuf_payload pool (tests/sim_api.c), not misc.c's. */
extern struct rte_mempool *pbuf_with_payload_mempool;

void *sim_misc_mem_malloc(size_t size)
{
	struct rte_mempool *own = misc_pbuf_with_payload_mempool;
	void *object;

	misc_pbuf_with_payload_mempool = pbuf_with_payload_mempool;
	object = misc_mem_malloc(size);
	misc_pbuf_with_payload_mempool = own;
	return object;
}

int sim_memp_init(struct sim_pool_args *pools, int max)
{
	sim_pools = pools;
	sim_pools_n = 0;
	sim_pools_max = max;
	assert(memp_init() == 0);
	return sim_pools_n;
}

#define SIM_ETH_HLEN 14
#define SIM_RX_MBUFS 131072

/* Every mbuf IX was given and has not been seen released. */
static struct rte_mbuf *sim_mbufs[SIM_RX_MBUFS];
static unsigned sim_mbufs_n;

void sim_rx_mbuf(struct eth_fg *fg, uint32_t src, uint32_t dst, const void *seg, size_t len)
{
	size_t frame = SIM_ETH_HLEN + sizeof(struct ip_hdr) + len;
	struct rte_mbuf *m = calloc(1, sizeof(*m) + frame);
	unsigned char *eth;
	struct ip_hdr *ip;

	assert(m && sim_mbufs_n < SIM_RX_MBUFS);
	m->buf_addr = (char *) (m + 1);
	m->data_off = 0;
	m->data_len = m->pkt_len = frame;
	m->nb_segs = 1;
	m->l2_len = SIM_ETH_HLEN;
	m->l3_len = sizeof(struct ip_hdr);
	rte_mbuf_refcnt_set(m, 2);

	eth = rte_pktmbuf_mtod(m, unsigned char *);
	eth[12] = 0x08; /* IPv4 */
	ip = rte_pktmbuf_mtod_offset(m, struct ip_hdr *, m->l2_len);
	ip->version = 4;
	ip->header_len = sizeof(struct ip_hdr) / 4;
	ip->len = hton16(sizeof(struct ip_hdr) + len);
	ip->ttl = 64;
	ip->proto = 6; /* TCP */
	ip->src_addr.addr = src;
	ip->dst_addr.addr = dst;
	memcpy(rte_pktmbuf_mtod_offset(m, void *, m->l2_len + m->l3_len), seg, len);

	sim_mbufs[sim_mbufs_n++] = m;
	tcp_input_tmp(fg, m);
}

unsigned sim_rx_mbufs_reap(void)
{
	unsigned i, held = 0;

	for (i = 0; i < sim_mbufs_n; i++) {
		uint16_t refs = rte_mbuf_refcnt_read(sim_mbufs[i]);

		assert(refs == 1 || refs == 2);
		if (refs == 1)
			free(sim_mbufs[i]);
		else
			sim_mbufs[held++] = sim_mbufs[i];
	}
	sim_mbufs_n = held;
	return held;
}
