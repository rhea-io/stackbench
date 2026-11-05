/*
 * SIMULATED: the production tcp_api.c with the harness's pools. Its own
 * frame output is replaced by sim_dp.c's tcp_output_packet(), and user
 * memory is ordinary heap memory instead of the Dune IOMAP range.
 */
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_thash.h>
#include <ix/uaccess.h>
#define uaccess_okay(addr, len) ((void) (addr), (void) (len), true)
#define copy_from_user(src, dst, len) (memcpy((dst), (src), (len)), 0)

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
#include "../dp/net/tcp_api.c"
#undef tcp_output_packet
#undef rte_mempool_create
#undef rte_ring_create
#undef rte_softrss

#include "sim.h"

#define SIM_APIS 1024
#define SIM_PAYLOAD_SIZE 4096 /* PBUF_WITH_PAYLOAD_SIZE in dp/lwip/misc.c */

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

int simulated_mempool_get(struct rte_mempool *pool, void **object)
{
	size_t size;
	unsigned i;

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
		*object = NULL;
		return -1;
	}

	if (pool == pbuf_with_payload_mempool && sim_payload_failures > 0 && !sim_payload_exempt) {
		sim_payload_failures--;
		*object = NULL;
		return -1;
	}

	if (pool == pbuf_mempool)
		size = sizeof(struct pbuf);
	else if (pool == pbuf_with_payload_mempool)
		size = SIM_PAYLOAD_SIZE;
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
	void *object = NULL;

	assert(size <= SIM_PAYLOAD_SIZE);
	simulated_mempool_get(pbuf_with_payload_mempool, &object);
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
