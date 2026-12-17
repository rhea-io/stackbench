/*
 * SIMULATED: the production tcp_api.c with the harness's pools. Its own
 * frame output is replaced by sim_dp.c's tcp_output_packet(), and user
 * memory is ordinary heap memory instead of the Dune IOMAP range. Each
 * step of bsys_tcp_connect() that can fail can be made to fail.
 */
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_thash.h>
#include <ix/uaccess.h>

#include "sim.h"

/* bsys_tcp_connect()'s steps made to fail, by enum sim_connect_step. */
static int sim_step_failures[SIM_CONNECT_STEPS];

static int sim_step_fails(int step)
{
	if (!sim_step_failures[step])
		return 0;
	sim_step_failures[step]--;
	return 1;
}

/* A fault on the caller's tuple, as copy_from_user() reports it. */
static int sim_copy_from_user(void *src, void *dst, size_t len)
{
	if (sim_step_fails(SIM_CONNECT_COPY))
		return -EFAULT;
	memcpy(dst, src, len);
	return 0;
}

#define uaccess_okay(addr, len) ((void) (addr), (void) (len), true)
#define copy_from_user(src, dst, len) sim_copy_from_user((src), (dst), (len))

/* Every RSS hash tcp_api.c computes is counted: what a connect costs. */
static unsigned long sim_rss_hash_count;

static inline uint32_t sim_softrss(uint32_t *input_tuple, uint32_t input_len, const uint8_t *rss_key)
{
	sim_rss_hash_count++;
	return rte_softrss(input_tuple, input_len, rss_key);
}

/* tcp_api_init_cpu()'s port-hint rings and chunk pools without EAL
 * memzones: rings in heap memory and one counted pool. */
#define SIM_HINT_POOL ((struct rte_mempool *) 8)
static unsigned sim_hint_elt_size;

static struct rte_ring *sim_ring_create(const char *name, unsigned count, int socket_id,
					unsigned flags)
{
	struct rte_ring *r = malloc(rte_ring_get_memsize(count));

	assert(r && rte_ring_init(r, name, count, flags) == 0);
	return r;
}

static struct rte_mempool *sim_mempool_create(const char *name, unsigned n, unsigned elt_size,
					      unsigned cache_size, unsigned private_data_size,
					      rte_mempool_ctor_t *mp_init, void *mp_init_arg,
					      rte_mempool_obj_cb_t *obj_init, void *obj_init_arg,
					      int socket_id, unsigned flags)
{
	assert(!strncmp(name, "tcp_port_hinter_pool_", strlen("tcp_port_hinter_pool_")));
	sim_hint_elt_size = elt_size;
	return SIM_HINT_POOL;
}

#define rte_softrss sim_softrss
#define rte_ring_create sim_ring_create
#define rte_mempool_create sim_mempool_create
#define tcp_output_packet sim_unused_tcp_output_packet
#define tcp_new sim_tcp_new
#define tcp_bind sim_tcp_bind
#include "../dp/net/tcp_api.c"
#undef tcp_bind
#undef tcp_new
#undef tcp_output_packet
#undef rte_mempool_create
#undef rte_ring_create
#undef rte_softrss

struct tcp_pcb *tcp_new(struct eth_fg *cur_fg);
err_t tcp_bind(struct eth_fg *cur_fg, struct tcp_pcb *pcb, ip_addr_t *ipaddr, u16_t port);

/* tcp_new() as if tcp_alloc() found no free PCB. */
struct tcp_pcb *sim_tcp_new(struct eth_fg *cur_fg)
{
	return sim_step_fails(SIM_CONNECT_TCP_NEW) ? NULL : tcp_new(cur_fg);
}

/* tcp_bind() failing where it can, before it binds anything. */
err_t sim_tcp_bind(struct eth_fg *cur_fg, struct tcp_pcb *pcb, ip_addr_t *ipaddr, u16_t port)
{
	return sim_step_fails(SIM_CONNECT_BIND) ? ERR_VAL : tcp_bind(cur_fg, pcb, ipaddr, port);
}

#define SIM_APIS 1024

/* Pool identities are only compared, never dereferenced. */
struct rte_mempool *pbuf_mempool = (struct rte_mempool *) 1;
struct rte_mempool *pbuf_with_payload_mempool = (struct rte_mempool *) 2;
struct rte_mempool *tcp_pcb_mempool = (struct rte_mempool *) 3;
struct rte_mempool *tcp_pcb_listen_mempool = (struct rte_mempool *) 4;
struct rte_mempool *tcp_seg_mempool = (struct rte_mempool *) 5;

/* Like the DPDK pool, API objects persist: a stale handle reads
 * allocated == 0 instead of freed memory. */
static struct tcpapi_pcb sim_apis[SIM_APIS];
static struct tcpapi_pcb *sim_api_map[SIM_APIS];
static bool sim_api_used[SIM_APIS];
static unsigned sim_api_cursor;

static long sim_counts[9];
static int sim_payload_failures;
static int sim_payload_exempt;
static int sim_hint_failures;

volatile int uaccess_fault;

void sim_api_init(void)
{
	unsigned i;

	pcb_mempool = (struct rte_mempool *) 6;
	id_mempool = (struct rte_mempool *) 7;
	for (i = 0; i < SIM_APIS; i++) {
		sim_apis[i].index = i;
		sim_api_map[i] = &sim_apis[i];
	}
	id_to_pcb = sim_api_map;
}

static int pool_index(struct rte_mempool *pool)
{
	uintptr_t id = (uintptr_t) pool;

	assert(id >= 1 && id <= 8);
	return (int) id;
}

/* What an empty pool leaves in *object. DPDK leaves it untouched, so the
 * caller sees whatever its variable held: callers must test the return
 * value. An address below mmap_min_addr instead of NULL makes a caller
 * that tests the pointer fault here instead of passing by luck. */
#define SIM_POOL_EMPTY_GARBAGE ((void *) 0xbad0)

int simulated_mempool_get(struct rte_mempool *pool, void **object)
{
	size_t size;
	unsigned i;

	/* Like a DPDK pool without a free object. */
	if ((pool == id_mempool && sim_step_fails(SIM_CONNECT_ID)) ||
	    (pool == pcb_mempool && sim_step_fails(SIM_CONNECT_API))) {
		*object = SIM_POOL_EMPTY_GARBAGE;
		return -1;
	}

	if (pool == pcb_mempool) {
		for (i = 0; i < SIM_APIS; i++) {
			unsigned idx = (sim_api_cursor + i) % SIM_APIS;

			if (!sim_api_used[idx]) {
				sim_api_used[idx] = true;
				sim_api_cursor = idx + 1;
				*object = &sim_apis[idx];
				sim_counts[pool_index(pool)]++;
				return 0;
			}
		}
		*object = SIM_POOL_EMPTY_GARBAGE;
		return -1;
	}

	if (pool == pbuf_with_payload_mempool && sim_payload_failures > 0 && !sim_payload_exempt) {
		sim_payload_failures--;
		*object = SIM_POOL_EMPTY_GARBAGE;
		return -1;
	}

	if (pool == SIM_HINT_POOL && sim_hint_failures > 0) {
		sim_hint_failures--;
		*object = SIM_POOL_EMPTY_GARBAGE;
		return -1;
	}

	if (pool == pbuf_mempool)
		size = sizeof(struct pbuf);
	else if (pool == pbuf_with_payload_mempool)
		size = PBUF_WITH_PAYLOAD_SIZE; /* exactly, so ASan sees an overrun */
	else if (pool == tcp_pcb_mempool)
		size = sizeof(struct tcp_pcb);
	else if (pool == tcp_pcb_listen_mempool)
		size = sizeof(struct tcp_pcb_listen);
	else if (pool == tcp_seg_mempool)
		size = sizeof(struct tcp_seg);
	else if (pool == id_mempool)
		size = sizeof(struct ip_tuple);
	else if (pool == SIM_HINT_POOL)
		size = sim_hint_elt_size;
	else
		abort();

	*object = calloc(1, size);
	assert(*object);
	sim_counts[pool_index(pool)]++;
	return 0;
}

void simulated_mempool_put(struct rte_mempool *pool, void *object)
{
	assert(object);
	assert(sim_counts[pool_index(pool)] > 0);
	sim_counts[pool_index(pool)]--;

	if (pool == pcb_mempool) {
		struct tcpapi_pcb *api = object;

		assert(api >= sim_apis && api < sim_apis + SIM_APIS);
		assert(sim_api_used[api->index]);
		sim_api_used[api->index] = false;
		return;
	}
	free(object);
}

void *mem_malloc(size_t size)
{
	void *object;

	assert(size <= PBUF_WITH_PAYLOAD_SIZE);
	if (simulated_mempool_get(pbuf_with_payload_mempool, &object))
		return NULL;
	return object;
}

void mem_free(void *object)
{
	simulated_mempool_put(pbuf_with_payload_mempool, object);
}

void sim_fail_payload_allocs(int n)
{
	sim_payload_failures = n;
}

void sim_fail_connect_step(int step)
{
	assert(step >= 0 && step < SIM_CONNECT_STEPS);
	sim_step_failures[step]++;
}

void sim_fail_hint_chunk_allocs(int n)
{
	sim_hint_failures = n;
}

int sim_failures_pending(void)
{
	int step, n = sim_payload_failures + sim_hint_failures;

	for (step = 0; step < SIM_CONNECT_STEPS; step++)
		n += sim_step_failures[step];
	return n;
}

/* Frames the peer sends are not IX allocations under test. */
void sim_payload_alloc_exempt(int on)
{
	sim_payload_exempt = on;
}

void sim_dp_allocs(struct sim_allocs *a)
{
	a->pbuf = sim_counts[1];
	a->pbuf_payload = sim_counts[2];
	a->tcp_pcb = sim_counts[3];
	a->tcp_pcb_listen = sim_counts[4];
	a->tcp_seg = sim_counts[5];
	a->api = sim_counts[6];
	a->id = sim_counts[7];
	a->sockets = sim_socket_allocs();
}

int ip_send_one(struct eth_fg *cur_fg, struct ip_addr *dst_addr, struct rte_mbuf *pkt, size_t len)
{
	abort();
}

unsigned long sim_rss_hashes(void)
{
	return sim_rss_hash_count;
}

int sim_hint_next_port(void)
{
	struct tcp_port_hinter_chunk *chunk = percpu_get(_active_chunk);

	if (!chunk || chunk->index >= TCP_PORT_HINTER_CHUNK_SIZE)
		return -1;
	return chunk->port[chunk->index];
}

long sim_ports_held(void)
{
	long n = 0;
	size_t i, j;

	for (i = 0; i < TCP_PORT_ARRAY_SIZE; i++)
		for (j = 0; j < TCP_PORT_CHUNK_BITMAP_ARRAY_LEN; j++)
			n += __builtin_popcountl(port_allocations[i].bitmap[j]);
	return n;
}

void sim_api_next(unsigned index)
{
	assert(index < SIM_APIS && !sim_api_used[index]);
	sim_api_cursor = index;
}

void sim_port_cursor(int port)
{
	percpu_get(outbound_port_cursor) = port;
}

long sim_api_handle(const void *arg)
{
	const struct tcpapi_pcb *api = arg;

	return api && api->allocated ? (long) api->handle : -1;
}

int sim_hint_recycled(int port, int *room)
{
	struct tcp_port_hinter_chunk *chunk = percpu_get(_recycle_chunk);
	int i, n = 0;

	for (i = 0; i < chunk->index; i++)
		n += chunk->port[i] == port;
	*room = TCP_PORT_HINTER_CHUNK_SIZE - chunk->index;
	return n;
}
