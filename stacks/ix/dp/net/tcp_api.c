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

/*
 * tcp_api.c - plumbing between the TCP and userspace
 */

#include <assert.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <strings.h>

#include <rte_ethdev.h>
#include <rte_bitmap.h>
#include <rte_errno.h>
#include <rte_flow.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_mempool.h>
#include <rte_memzone.h>
#include <rte_thash.h>

#include <ix/bitmap.h>
#include <ix/cpu.h>
#include <ix/dpdk.h>
#include <ix/stddef.h>
#include <ix/ethqueue.h>
#include <ix/syscall.h>
#include <ix/log.h>
#include <ix/uaccess.h>
#include <ix/kstats.h>
#include <ix/cfg.h>
#include <ix/config.h>
#include <ix/vm.h>
#include <ix/ix_tp.h>

#include <lwip/err.h>
#include <lwip/memp.h>
#include <sys/queue.h>
#include <unistd.h>
#undef IP_MF
#undef IP_DF
#undef IP_RF
#undef IP_OFFMASK
#include <lwip/tcp.h>
#include <lwip/tcp_impl.h>

#define TCP_PORT_CHUNK_BITMAP_ARRAY_LEN ((RTE_CACHE_LINE_SIZE - sizeof(spinlock_t)) / sizeof(unsigned long))
#define TCP_PORT_CHUNK_SIZE (TCP_PORT_CHUNK_BITMAP_ARRAY_LEN * sizeof(unsigned long) * 8)
#define TCP_PORT_ARRAY_SIZE ((65536 + TCP_PORT_CHUNK_SIZE - 1) / TCP_PORT_CHUNK_SIZE)
#define MAX_TARGET_CORES (32)

static struct sockaddr_in hint_target = {};
struct TCPPort {
	unsigned long bitmap[TCP_PORT_CHUNK_BITMAP_ARRAY_LEN];
	spinlock_t lock;
} __packed __rte_cache_aligned;

struct TCPPort port_allocations[TCP_PORT_ARRAY_SIZE] = {};
#define PORT_CHUNK_INDEX(port) ((port) / TCP_PORT_CHUNK_SIZE)
#define PORT_CHUNK(port) (port_allocations[PORT_CHUNK_INDEX(port)])
#define PORT_INDEX(port) (port % TCP_PORT_CHUNK_SIZE)

static int _allocate_port(int port) {
	struct TCPPort* chunk = &PORT_CHUNK(port);
	int index = PORT_INDEX(port);

	spin_lock(&chunk->lock);
	if (bitmap_test(chunk->bitmap, index)) {
		spin_unlock(&chunk->lock);
		return 0;
	}
	bitmap_set(chunk->bitmap, index);
	spin_unlock(&chunk->lock);
	return 1;
}

void _free_port(int port) {
	struct TCPPort* chunk = &PORT_CHUNK(port);
	int index = PORT_INDEX(port);

	spin_lock(&chunk->lock);
	if (!bitmap_test(chunk->bitmap, index)) {
		spin_unlock(&chunk->lock);
		fprintf(stderr, "BUG! port (%d) [chunk: %lu, index: %lu] is not allocated!\n", port, port / TCP_PORT_CHUNK_SIZE, PORT_INDEX(port));
		exit(EXIT_FAILURE);
	}

	bitmap_clear(chunk->bitmap, index);
	spin_unlock(&chunk->lock);
}

#define TCP_PORT_HINTER_CHUNK_SIZE ((8 * RTE_CACHE_LINE_SIZE - sizeof(int)) / sizeof(int))
struct tcp_port_hinter_chunk {
	int port[TCP_PORT_HINTER_CHUNK_SIZE];
	int index;
};

// Currently we support only one target port.
DEFINE_PERCPU(struct rte_ring*, tcp_port_hinter_ring);
DEFINE_PERCPU(struct rte_mempool*, tcp_port_hinter_pool);
DEFINE_PERCPU(struct tcp_port_hinter_chunk*, _active_chunk);
DEFINE_PERCPU(struct tcp_port_hinter_chunk*, _recycle_chunk);

static inline void recycle_port_hint(int port) {
	struct tcp_port_hinter_chunk* recycle_chunk = percpu_get(_recycle_chunk);

	if (recycle_chunk->index >= TCP_PORT_HINTER_CHUNK_SIZE) {
		fprintf(stderr, "BUG! recycle chunk is full!\n");
		fflush(stderr);
		exit(EXIT_FAILURE);
	}

	recycle_chunk->port[recycle_chunk->index++] = port;

	if ((recycle_chunk)->index == TCP_PORT_HINTER_CHUNK_SIZE) {

		if (CFG.target_hint_core != 0) {
			struct rte_ipv4_tuple tuple;

			int cores_bucket_num[MAX_TARGET_CORES] = {};
			int cores_bucket[MAX_TARGET_CORES][TCP_PORT_HINTER_CHUNK_SIZE] = {};

			tuple.dst_addr = CFG.target_hint_addr.addr;
			tuple.dport = CFG.target_hint_port;
			tuple.src_addr = CFG.host_addr.addr;

			for (int index = 0; index < TCP_PORT_HINTER_CHUNK_SIZE; index++) {
				tuple.sport = recycle_chunk->port[index];
				uint32_t softrss = 0;
				int target_core = 0;

				if (strncmp(CFG.target_hint_rss, "xor", strlen("xor")) == 0) {
					uint8_t hash = 0;
					for (int i = 0; i < sizeof(struct rte_ipv4_tuple); i++) {
						hash ^= ((uint8_t*) &tuple)[i];
					}
					// TODO(minhuw): the RSS table size is tunable.
					target_core = ((hash % 256) % CFG.target_hint_core);

					hash = (hash & 0xF0) >> 4 | (hash & 0x0F) << 4;
					hash = (hash & 0xCC) >> 2 | (hash & 0x33) << 2;
					hash = (hash & 0xAA) >> 1 | (hash & 0x55) << 1;

					softrss = (hash << 24) | (hash << 16) | (hash << 8) | hash;
				} else if (strncmp(CFG.target_hint_rss, "toeplitz", strlen("toeplitz")) == 0) {
					softrss = rte_softrss((uint32_t*) &tuple, RTE_THASH_V4_L4_LEN, dpdk_rss_key);
					target_core = ((softrss % 512) % CFG.target_hint_core);
				} else {
				}

				cores_bucket[target_core][cores_bucket_num[target_core]++] = recycle_chunk->port[index];
				// log_info("tcp_port_hinter: [index %d] port %d for target core %d (rss: %08X)\n", index, recycle_chunk->port[index], target_core, softrss);
			}
			int target_core = (percpu_get(cpu_nr) * CFG.target_hint_flow) % CFG.target_hint_core;
			int target_step = 0;
			for (int index = 0; index < TCP_PORT_HINTER_CHUNK_SIZE; index++) {
				while (cores_bucket_num[target_core] == 0) {
					target_core = (target_core + 1) % CFG.target_hint_core;
				}
				recycle_chunk->port[index] = cores_bucket[target_core][--cores_bucket_num[target_core]];
				target_step++;
				if (target_step == CFG.target_hint_flow) {
					target_step = 0;
					target_core = (percpu_get(cpu_nr) * CFG.target_hint_flow) % CFG.target_hint_core;
				} else {
					target_core = (target_core + 1) % CFG.target_hint_core;
				}
			}
		}

		recycle_chunk->index = 0;
		rte_ring_enqueue(percpu_get(tcp_port_hinter_ring), recycle_chunk);
		/* DPDK leaves _recycle_chunk untouched when the pool is empty.
		 * Its 8191 chunks hold every port many times over, so an empty
		 * pool is a bug, and no chunk is left to recycle into. */
		if (unlikely(rte_mempool_get(percpu_get(tcp_port_hinter_pool), (void**) percpu_get_addr(_recycle_chunk))))
			panic("tcp_port_hinter_pool_%d: no free chunk to recycle hint ports into\n", percpu_get(cpu_id));
		recycle_chunk = percpu_get(_recycle_chunk);
		recycle_chunk->index = 0;
	}
}

static int allocate_port_with_hint(/* int target_port */) {
	int index = 0;
	int result_port = -1;

	struct tcp_port_hinter_chunk* active_chunk = percpu_get(_active_chunk);

	// There is no active chunk
	if (active_chunk == NULL) {
		log_err("allocate_port_with_hint: active chunk is NULL (CPU %d, ring count: %d)\n",
			percpu_get(cpu_id), rte_ring_count(percpu_get(tcp_port_hinter_ring)));
		fprintf(stderr, "BUG! active chunk is NULL!\n");
		return -1;
	}

	if (active_chunk->index == TCP_PORT_HINTER_CHUNK_SIZE) {
		fprintf(stderr, "BUG! active chunk is empty!\n");
		exit(EXIT_FAILURE);
	}

	while(active_chunk->index < TCP_PORT_HINTER_CHUNK_SIZE) {
		if (_allocate_port(active_chunk->port[active_chunk->index])) {
			result_port = active_chunk->port[active_chunk->index];
			active_chunk->index++;
			break;
		} else {
			recycle_port_hint(active_chunk->port[active_chunk->index]);
			active_chunk->index++;
		}
	}

out:
	// all ports are allocated now
	if (active_chunk->index == TCP_PORT_HINTER_CHUNK_SIZE) {
		active_chunk->index = 0;
		rte_mempool_put(percpu_get(tcp_port_hinter_pool), active_chunk);
		active_chunk = NULL;
		int dequeue_ret = rte_ring_dequeue(percpu_get(tcp_port_hinter_ring), (void**) percpu_get_addr(_active_chunk));
		if (dequeue_ret != 0) {
			log_err("allocate_port_with_hint: failed to dequeue new chunk (CPU %d, ring count: %d, ret: %d)\n",
				percpu_get(cpu_id), rte_ring_count(percpu_get(tcp_port_hinter_ring)), dequeue_ret);
		}
	}

	return result_port;
}

static void free_port_with_hint(int port) {
	_free_port(port);
	recycle_port_hint(port);
}

int ip_send_one(struct eth_fg *cur_fg, struct ip_addr *dst_addr, struct rte_mbuf *pkt, size_t len);

#define MAX_PCBS	(512 * 1024)

#if CONFIG_PRINT_CONNECTION_COUNT
static DEFINE_PERCPU(int, open_connections);
static DEFINE_PERCPU(struct timer, print_conn_timer);
#endif

// Track total connections made per CPU for debugging
static DEFINE_PERCPU(int, total_connections_made);

/* Segments tcp_output_packet() dropped for want of an mbuf on this CPU. */
static DEFINE_PERCPU(unsigned long, tcp_output_nombuf);

/* Source ports for destinations other than the hint target. */
#define OUTBOUND_PORT_FIRST	1025
#define OUTBOUND_PORT_LAST	65534
#define OUTBOUND_PORTS		(OUTBOUND_PORT_LAST - OUTBOUND_PORT_FIRST + 1)

/* Where this CPU's next search for such a port starts. */
static DEFINE_PERCPU(int, outbound_port_cursor);

/* pending_dead holds the TCP_DEAD_* cause of a flow end that arrives
 * before the application accepts, or this. */
#define TCPAPI_DEAD_NONE	(-1)

/*
 * FIXME: LWIP and IX have different lifetime rules so we have to maintain
 * a seperate pcb. Otherwise, we'd be plagued by use-after-free problems.
 */
struct tcpapi_pcb {
	unsigned long alive;
	union {
		struct tcp_pcb *pcb;
		struct tcp_pcb_listen* lpcb;
	};

	unsigned long cookie;
	struct ip_tuple *id;
	hid_t handle;
	struct pbuf *recvd;
	struct pbuf *recvd_tail;
	int queue;
	bool accepted;
	s8_t pending_dead;
	int index;
	u8_t allocated;
};

static void mark_dead(struct tcpapi_pcb *api, unsigned long cookie, int cause);

struct rte_mempool* pcb_mempool;
struct tcpapi_pcb** id_to_pcb;
struct rte_mempool* id_mempool;

#if !defined (NO_DUNE)
uint64_t id_mempool_iomap_offset;
#endif

/**
 * handle_to_tcpapi - converts a handle to a PCB
 * @handle: the input handle
 *
 * Return a PCB, or NULL if the handle is invalid.
 */
static inline struct tcpapi_pcb *handle_to_tcpapi(hid_t handle, struct eth_fg **new_cur_fg)
{
	struct tcpapi_pcb *api;
	int fg = ((handle >> 48) & 0xffff);
	unsigned long idx = (handle & 0xffffffffffff);

	if (unlikely(fg >= ETH_MAX_TOTAL_FG + NCPU))
		goto invalid;
	if (unlikely(idx >= MAX_PCBS))
		goto invalid;

	*new_cur_fg = fgs[fg];

	api = id_to_pcb[idx];

	/* check if the handle is actually allocated */
	if (unlikely(!api->allocated))
		goto invalid;

	// BUG: api->cookie is updated by ksys_tcp_accept, and later than this
	// assignment.
	percpu_get(syscall_cookie) = api->cookie;

	return api;

invalid:
	/* Invalid handles must not inherit the previous syscall's fd cookie. */
	percpu_get(syscall_cookie) = -1;
	return NULL;
}

/**
 * tcpapi_to_handle - converts a PCB to a handle
 * @pcb: the PCB.
 *
 * Returns a handle.
 */
static inline hid_t tcpapi_to_handle(struct eth_fg *cur_fg, struct tcpapi_pcb *pcb)
{
	hid_t hid = pcb->index | ((uintptr_t)(cur_fg->fg_id) << 48);

	return hid;
}

static void recv_a_pbuf(struct tcpapi_pcb *api, struct pbuf *p)
{
	struct rte_mbuf *pkt;
	/* Walk through the full receive chain */
	do {
		pkt = p->mbuf;
#if !defined (NO_DUNE)
		log_debug("receive a tcp payload - handle: %d, cookie: %d, addr: %p (user addr: %lx, offset: %lx), length: %d\n",  api->handle, api->cookie, MBUF_TO_IOMAP(dpdk_pool, p->payload), p->payload, dpdk_pool_iomap_offset, p->len);
#endif
		// pkt->len = p->len; /* repurpose len for recv_done */
		usys_tcp_recv(api->handle, api->cookie,
			      (void *) MBUF_TO_IOMAP(dpdk_pool, p->payload), p->len);

		p = p->next;
	} while (p);
}

long bsys_tcp_accept(hid_t handle, unsigned long cookie)
{
	/*
	 * FIXME: this function is sort of a placeholder since we have no
	 * choice but to have already accepted the connection under LWIP's
	 * synchronous API.
	 */

	struct eth_fg *cur_fg;
	struct tcpapi_pcb *api = handle_to_tcpapi(handle, &cur_fg);
	struct pbuf *tmp;

	KSTATS_VECTOR(bsys_tcp_accept);

	log_debug("tcpapi: bsys_tcp_accept() - handle %lx, cookie %lx\n",
		  handle, cookie);

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	if (api->id) {
		rte_mempool_put(id_mempool, api->id);
		api->id = NULL;
	}

	api->cookie = cookie;
	// XXX: update syscall_cookie.
	percpu_get(syscall_cookie) = api->cookie;

	api->accepted = true;

	tmp = api->recvd;
	while (tmp) {
		recv_a_pbuf(api, tmp);
		tmp = tmp->tcp_api_next;
	}

	/* Report the end of the flow after its data, now that it has a cookie. */
	if (api->pending_dead != TCPAPI_DEAD_NONE) {
		int cause = api->pending_dead;

		api->pending_dead = TCPAPI_DEAD_NONE;
		mark_dead(api, api->cookie, cause);
	}

	return RET_OK;
}

long bsys_tcp_reject(hid_t handle)
{
	/*
	 * FIXME: LWIP's synchronous handling of accepts
	 * makes supporting this call impossible.
	 */

	KSTATS_VECTOR(bsys_tcp_reject);

	log_err("tcpapi: bsys_tcp_reject() is not implemented\n");

	return -RET_NOTSUP;
}

ssize_t bsys_tcp_send(hid_t handle, void *addr, size_t len)
{
	KSTATS_VECTOR(bsys_tcp_send);

	log_debug("tcpapi: bsys_tcp_send() - addr %p, len %lx\n",
		  addr, len);

	return -RET_NOTSUP;
}

ssize_t bsys_tcp_sendv(hid_t handle, struct sg_entry __user *ents,
		       unsigned int nrents)
{
	struct eth_fg *cur_fg;
	struct tcpapi_pcb *api = handle_to_tcpapi(handle, &cur_fg);
	int i;
	size_t len_xmited = 0;

	KSTATS_VECTOR(bsys_tcp_sendv);

	log_debug("tcpapi: bsys_tcp_sendv() - handle %lx, ents %p, nrents %ld\n",
		  handle, ents, nrents);

#if defined (TRACEPOINT_ENABLED)
		if (lttng_ust_tracepoint_enabled(ix, tcp_sendv)) {
			lttng_ust_do_tracepoint(ix, tcp_sendv, nrents);
		}
#endif

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	if (unlikely(!api->alive))
		return -RET_CLOSED;

	if (unlikely(!uaccess_okay(ents, nrents * sizeof(struct sg_entry))))
		return -RET_FAULT;

	nrents = min(nrents, MAX_SG_ENTRIES);
	for (i = 0; i < nrents; i++) {
		err_t err;
		void *base = (void *) uaccess_peekq((uint64_t *) &ents[i].base);
		size_t len = uaccess_peekq(&ents[i].len);
		bool buf_full = len > min(api->pcb->snd_buf, 0xFFFF);

#if defined (TRACEPOINT_ENABLED)
		if (lttng_ust_tracepoint_enabled(ix, send)) {
			lttng_ust_do_tracepoint(ix, send, len);
		}
#endif

		if (unlikely(!uaccess_okay(base, len)))
			break;

		/*
		 * FIXME: hacks to deal with LWIP's send buffering
		 * design when handling large send requests. LWIP
		 * buffers send data but in IX we don't want any
		 * buffering in the kernel at all. Thus, the real
		 * limit here should be the TCP cwd. Unfortunately
		 * tcp_out.c needs to be completely rewritten to
		 * support this.
		 */
		if (buf_full)
			len = min(api->pcb->snd_buf, 0xFFFF);
		if (!len)
			break;

		/*
		 * FIXME: Unfortunately LWIP's TX path is compeletely
		 * broken in terms of zero-copy. It's also somewhat
		 * broken in terms of large write requests. Here's a
		 * hacky placeholder until we can rewrite this path.
		 */
		err = tcp_write(api->pcb, base, len, 0);
		if (err != ERR_OK)
			break;

		len_xmited += len;
		if (buf_full)
			break;
	}

	if (len_xmited)
		tcp_output(cur_fg, api->pcb);

	return len_xmited;
}

long bsys_tcp_recv_done(hid_t handle, size_t len)
{
	struct eth_fg *cur_fg;
	struct tcpapi_pcb *api = handle_to_tcpapi(handle, &cur_fg);
	struct pbuf *recvd, *next;

	KSTATS_VECTOR(bsys_tcp_recv_done);

	log_debug("tcpapi: bsys_tcp_recv_done - handle %lx, len %ld\n",
		  handle, len);

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	recvd = api->recvd;

	if (api->pcb)
		tcp_recved(cur_fg, api->pcb, len);
	while (recvd) {
		if (len < recvd->tot_len) {
			recvd->tot_len -= len;
			break;
		}

		len -= recvd->tot_len;
		next = recvd->tcp_api_next;
		pbuf_free(recvd);
		recvd = next;
	}

	api->recvd = recvd;
	return RET_OK;
}

/*
 * reset_handshakes - resets the connections a closing listener has not accepted
 * @api: the listener
 *
 * Until lwIP accepts it, a connection in SYN_RCVD has its listener's API as
 * callback argument, which must not outlive the listener. Such connections
 * are on the flow groups of the listener's CPU.
 */
static void reset_handshakes(struct tcpapi_pcb *api)
{
	struct hlist_node *cur, *n;
	struct tcp_hash_entry *he;
	struct tcp_pcb *pcb;
	struct eth_fg *fg;
	int port, i;

	for (port = 0; port < RTE_MAX_ETHPORTS; port++) {
		for (i = 0; i < nr_flow_groups[port]; i++) {
			fg = fgs[port * ETH_MAX_NUM_FG + i];
			if (!fg || fg->cur_cpu != percpu_get(cpu_id))
				continue;
again:
			hlist_for_each(&fg->active_buckets, cur) {
				he = hlist_entry(cur, struct tcp_hash_entry, hash_link);
				hlist_for_each(&he->pcbs, n) {
					pcb = hlist_entry(n, struct tcp_pcb, link);
					if (pcb->state == SYN_RCVD && pcb->callback_arg == api) {
						pcb->callback_arg = NULL;
						tcp_abort(fg, pcb);
						/* The abort may have unlinked the bucket. */
						goto again;
					}
				}
			}
		}
	}
}

long bsys_tcp_close(hid_t handle, int force)
{
	struct eth_fg *cur_fg;
	struct tcpapi_pcb *api = handle_to_tcpapi(handle, &cur_fg);
	struct pbuf *recvd, *next;

	KSTATS_VECTOR(bsys_tcp_close);

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	log_debug("tcpapi: bsys_tcp_close - handle %lx, api: %p, pcb: %p\n", handle, api, api->pcb);

	/* A connection never accepted has no descriptor. Its cookie is 0, and
	 * the return must not close whatever descriptor 0 is. */
	if (!api->accepted)
		percpu_get(syscall_cookie) = -1;

	api->cookie = -1;
	api->alive = false;

	if (api->pcb) {
		struct tcp_pcb *pcb = api->pcb;

		/* Native close consumes ownership; callbacks cannot retain this API. */
		api->pcb = NULL;
		pcb->callback_arg = NULL;
		if (pcb->state == LISTEN) {
			/* Freed, never reset; its handshakes are. */
			reset_handshakes(api);
			tcp_close(cur_fg, pcb);
		} else if (force) {
			tcp_close_with_reset(cur_fg, pcb);
		} else if (tcp_close(cur_fg, pcb) != ERR_OK) {
			/* On failure lwIP retains the PCB. The API close is final. */
			tcp_abort(cur_fg, pcb);
		}
	}

	recvd = api->recvd;
	while (recvd) {
		next = recvd->tcp_api_next;
		pbuf_free(recvd);
		recvd = next;
	}

	if (api->id) {
		rte_mempool_put(id_mempool, api->id);
		api->id = NULL;
	}

	if (api->allocated == 0) {
		log_err("detect double free of tcpapi_pcb %p on bsys_tcp_close!\n", api);
		raise(SIGABRT);
	}
	api->allocated = 0;
	rte_mempool_put(pcb_mempool, api);
	log_debug("release pcb_api: %p\n", api);
	return RET_OK;
}

/**
 * bsys_tcp_shutdown - closes the sending direction of a TCP connection
 * @handle: the TCP flow handle
 *
 * The connection keeps receiving and must still be closed with
 * bsys_tcp_close(). The FIN is always sent as its own segment: lwIP would
 * otherwise attach it to queued zero-copy data whose buffer the caller
 * reuses once that data is acknowledged.
 *
 * Returns RET_OK, -RET_AGAIN while sent data is unacknowledged, or
 * -RET_NOMEM if the FIN could not be queued; both may be retried.
 */
long bsys_tcp_shutdown(hid_t handle)
{
	struct eth_fg *cur_fg;
	struct tcpapi_pcb *api = handle_to_tcpapi(handle, &cur_fg);
	struct tcp_pcb *pcb;

	log_debug("tcpapi: bsys_tcp_shutdown - handle %lx\n", handle);

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	pcb = api->pcb;
	if (unlikely(!api->alive || !pcb))
		return -RET_CLOSED;

	switch (pcb->state) {
	case ESTABLISHED:
	case CLOSE_WAIT:
		break;
	case FIN_WAIT_1:
	case FIN_WAIT_2:
	case CLOSING:
	case LAST_ACK:
	case TIME_WAIT:
		/* The sending direction is already closed. */
		return RET_OK;
	default:
		return -RET_INVAL;
	}

	if (pcb->unsent || pcb->unacked)
		return -RET_AGAIN;

	if (tcp_shutdown(cur_fg, pcb, 0, 1) != ERR_OK)
		return -RET_NOMEM;

	return RET_OK;
}

long bsys_tcp_listen(struct ip_tuple* ip, unsigned long cookie, int local) {
	struct tcpapi_pcb *api;
	struct tcp_pcb_listen* lpcb;
	int ret;

	log_debug("tcp_api: add a listener on port %d\n", ip->src_port);

	lpcb = memp_malloc(MEMP_TCP_PCB_LISTEN);
	if (unlikely(!lpcb))
		return -RET_FAULT;

	/* DPDK leaves api untouched when the pool is empty: test the return. */
	if (unlikely(rte_mempool_get(pcb_mempool, (void **) &api))) {
		memp_free(MEMP_TCP_PCB_LISTEN, lpcb);
		return -RET_FAULT;
	}
	api->allocated = 1;
	log_debug("allocate pcb_api: %p\n", api);

	percpu_get(syscall_cookie) = cookie;

	ret = tcp_listen_with_backlog(lpcb, TCP_DEFAULT_LISTEN_BACKLOG, (ip_addr_t *) &ip->src_ip, ip->src_port);

	if (ret < 0) {
		memp_free(MEMP_TCP_PCB_LISTEN, lpcb);
		if (api->allocated == 0) {
			log_err("detect double free of tcpapi_pcb %p on bsys_tcp_listen!\n", api);
			raise(SIGABRT);
		}
		api->allocated = 0;
		rte_mempool_put(pcb_mempool, api);
		log_debug("release pcb_api: %p\n", api);
		return -RET_FAULT;
	}

	api->lpcb = lpcb;
	api->alive = true;
	api->cookie = cookie;
	api->recvd = NULL;
	api->recvd_tail = NULL;
	/* Owned by its descriptor: the return of its close names it. */
	api->accepted = true;
	api->pending_dead = TCPAPI_DEAD_NONE;
	api->id = NULL;
	api->handle = tcpapi_to_handle(outbound_fg(), api);
	lpcb->callback_arg = api;

	return api->handle;
}

#if CONFIG_PRINT_CONNECTION_COUNT

static void __print_conn(struct timer *t, struct eth_fg *cur_fg)
{
	log_info("open connections = %d\n", percpu_get(open_connections));
}

static void print_conn(int change)
{
	percpu_get(open_connections) += change;
	timer_mod(&percpu_get(print_conn_timer), NULL, 1 * ONE_SECOND);
}

#endif

static void mark_dead(struct tcpapi_pcb *api, unsigned long cookie, int cause)
{
#if CONFIG_PRINT_CONNECTION_COUNT
	print_conn(-1);
#endif

	if (!api) {
		usys_tcp_dead(0, cookie, cause);
		return;
	}

	if (cause != TCP_DEAD_FIN) {
		api->alive = false;
	}

	usys_tcp_dead(api->handle, api->cookie, cause);
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
	struct tcpapi_pcb *api;

	api = (struct tcpapi_pcb *) arg;

	if (api == NULL) {
		return ERR_OK;
	}

	log_debug("tcpapi: on_recv (cookie: %d) - arg %p, pcb %p, pbuf %p, err %d\n",
		  api->cookie, arg, pcb, p, err);

	/* FIXME: It's not really clear what to do with "err" */

	/* Was the connection closed? */
	if (!p) {
		/* Before accept the cookie is not this flow's descriptor;
		 * bsys_tcp_accept reports the FIN. */
		if (!api->accepted) {
			api->pending_dead = TCP_DEAD_FIN;
			return ERR_OK;
		}

		mark_dead(api, api->cookie, TCP_DEAD_FIN);

		/* After a write half-close, lwIP's timers free a TIME_WAIT PCB
		 * without a callback. */
		if (pcb->state == TIME_WAIT) {
			api->pcb = NULL;
			api->alive = false;
			pcb->callback_arg = NULL;
		}
		return ERR_OK;
	}

	if (!api->recvd) {
		api->recvd = p;
		api->recvd_tail = p;
	} else {
		api->recvd_tail->tcp_api_next = p;
		api->recvd_tail = p;
	}
	p->tcp_api_next = NULL;

	/*
	 * FIXME: This is a pretty annoying hack. LWIP accepts connections
	 * synchronously while we have to wait for the app to accept the
	 * connection. As a result, we have no choice but to assume the
	 * connection will be accepted. Thus, we may start receiving data
	 * packets before the app has allocated a recieve context and set
	 * the appropriate cookie value. For now we wait for the app to
	 * accept the connection before we allow receive events to be
	 * sent. Clearly, the receive path needs to be rewritten.
	 */
	if (!api->accepted)
		goto done;

	recv_a_pbuf(api, p);

done:
	return ERR_OK;
}

static void on_err(void *arg, err_t err)
{
	struct tcpapi_pcb *api;
	unsigned long cookie;

	log_debug("tcpapi: on_err - arg %p err %d\n", arg, err);

	/* Because we use the LWIP_EVENT_API, LWIP can invoke on_err before we
	 * invoke tcp_arg, thus arg will be NULL. This happens, e.g., if we
	 * receive a RST after sending a SYN+ACK. */
	if (!arg)
		return;

	api = (struct tcpapi_pcb *) arg;
	cookie = api->cookie;

	if (err == ERR_ABRT || err == ERR_RST || err == ERR_TIMEOUT) {
		/* lwIP's timers report ERR_TIMEOUT, tcp_abort() ERR_ABRT. */
		int cause = err == ERR_TIMEOUT ? TCP_DEAD_TIMEOUT : TCP_DEAD_RST;

		log_debug("flow (cookie: %d) receive %d error, dead\n", cookie, err);

		// XXX: hack it!
		if (api->pcb->state == LISTEN) {
			return;
		}

		api->pcb = NULL;
		if (!api->accepted) {
			/* bsys_tcp_accept reports the reset or timeout. */
			api->alive = false;
			api->pending_dead = cause;
			return;
		}
		mark_dead(api, cookie, cause);
	} else if (err == ERR_CLSD) {
		/* Unlike receive-FIN, this event precedes native PCB deallocation. */
		api->pcb = NULL;
		api->alive = false;
		if (!api->accepted) {
			api->pending_dead = TCP_DEAD_FIN;
			return;
		}
		mark_dead(api, cookie, TCP_DEAD_FIN);
	}
}

static err_t on_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
	struct tcpapi_pcb *api;

	log_debug("tcpapi: on_sent - arg %p, pcb %p, len %hd\n",
		  arg, pcb, len);

	api = (struct tcpapi_pcb *) arg;

	if (arg == NULL) {
		// log_warn("tcpapi: connection api has been unregistered.\n");
		return ERR_CLSD;
	}

	usys_tcp_sent(api->handle, api->cookie, len);

	return ERR_OK;
}

static err_t on_accept(struct eth_fg *cur_fg, void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct tcpapi_pcb *listen_api;
	struct tcpapi_pcb *api;
	struct ip_tuple *id;
	hid_t handle;

	log_debug("tcpapi: on_accept - arg %p, pcb %p, err %d\n",
		  arg, pcb, err);

	listen_api = arg;

	/* DPDK leaves api and id untouched when a pool is empty: test the
	 * returns. ERR_MEM makes tcp_process() abort the connection. */
	if (unlikely(rte_mempool_get(pcb_mempool, (void **)&api)))
		return ERR_MEM;
	api->allocated = 1;
	log_debug("allocate pcb_api: %p\n", api);
	if (unlikely(rte_mempool_get(id_mempool, (void **)&id))) {
		if (api->allocated == 0) {
			log_err("detect double free of tcpapi_pcb %p on on_accept!\n", api);
			raise(SIGABRT);
		}
		api->allocated = 0;
		rte_mempool_put(pcb_mempool, api);
		log_debug("release pcb_api: %p\n", api);
		return ERR_MEM;
	}

	api->pcb = pcb;
	api->alive = true;
	api->cookie = 0;
	api->recvd = NULL;
	api->recvd_tail = NULL;
	api->accepted = false;
	api->pending_dead = TCPAPI_DEAD_NONE;

	tcp_nagle_disable(pcb);
	tcp_arg(pcb, api);

#if  LWIP_CALLBACK_API
	tcp_recv(pcb, on_recv);
	tcp_err(pcb, on_err);
	tcp_sent(pcb, on_sent);
#endif

	id->src_ip = ntoh32(pcb->remote_ip.addr);
	id->dst_ip = CFG.host_addr.addr;
	id->src_port = pcb->remote_port;
	id->dst_port = pcb->local_port;
	api->id = id;
	handle = tcpapi_to_handle(cur_fg, api);
	api->handle = handle;
	id = (void *) MBUF_TO_IOMAP(id_mempool, id);

#if CONFIG_PRINT_CONNECTION_COUNT
	print_conn(1);
#endif

#if !defined (NO_DUNE)
	log_debug("call usys_tcp_knock: listener's handle: %lx, handle: %lx, id: %p (kern: %p, offset: %lx, sum: %lx)\n", listen_api->handle, handle, id, api->id, id_mempool_iomap_offset, (uint64_t) api->id + id_mempool_iomap_offset);
#else
	log_debug("call usys_tcp_knock: listener's handle: %lx, handle: %lx\n", listen_api->handle, handle);
#endif

	usys_tcp_knock(listen_api->handle, handle, id);
	return ERR_OK;
}

static err_t on_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct tcpapi_pcb *api = (struct tcpapi_pcb *) arg;

	if (err != ERR_OK) {
		log_err("tcpapi: connection failed, ret %d\n", err);
		/* FIXME: free memory and mark handle dead */
		usys_tcp_connected(api->handle, api->cookie, RET_CONNREFUSED, NULL);
		return err;
	}

	usys_tcp_connected(api->handle, api->cookie, RET_OK, (struct ip_tuple*) MBUF_TO_IOMAP(id_mempool, api->id));
	return ERR_OK;
}


/**
 * lwip_tcp_event -- "callback from the LWIP library
 */

err_t
lwip_tcp_event(struct eth_fg *cur_fg, void *arg, struct tcp_pcb *pcb,
	       enum lwip_event event,
	       struct pbuf *p,
	       u16_t size,
	       err_t err)
{
	switch (event) {
	case LWIP_EVENT_ACCEPT:
		return on_accept(cur_fg, arg, pcb, err);
		break;
	case LWIP_EVENT_SENT:
		return on_sent(arg, pcb, size);
		break;
	case LWIP_EVENT_RECV:
		return on_recv(arg, pcb, p, err);
		break;
	case LWIP_EVENT_CONNECTED:
		return on_connected(arg, pcb, err);
		break;
	case LWIP_EVENT_ERR:
		on_err(arg, err);
		return 0;
		break;

	case LWIP_EVENT_POLL:
		return ERR_OK;
	default:
		assert(0);
	}
	return ERR_OK;
}

/*
 * return_path_fg - the flow group that receives an outbound connection's replies
 * @id: the connection in host byte order, src being this host
 *
 * The NIC hashes a received segment's tuple (remote address and port to our
 * address and port) with dpdk_rss_key, and eth_recv() steers it to the flow
 * group at that hash modulo the number of flow groups.
 */
static inline struct eth_fg *return_path_fg(const struct ip_tuple *id)
{
	struct rte_ipv4_tuple tuple;

	tuple.src_addr = id->dst_ip;
	tuple.dst_addr = id->src_ip;
	tuple.sport = id->dst_port;
	tuple.dport = id->src_port;
	return fgs[rte_softrss((uint32_t*) &tuple, RTE_THASH_V4_L4_LEN, dpdk_rss_key) % nr_flow_groups[0]];
}

/*
 * free_tuple_port - releases the source port alloc_port() gave @tuple
 *
 * A hint target's port goes back to this CPU's hint pool, as free_port()
 * does once the PCB knows its remote end.
 */
static void free_tuple_port(const struct ip_tuple *tuple)
{
	if (tuple->dst_ip == ntohl(hint_target.sin_addr.s_addr) && tuple->dst_port == ntohs(hint_target.sin_port))
		free_port_with_hint(tuple->src_port);
	else
		_free_port(tuple->src_port);
}

/*
 * A failed connect releases everything it allocated, and its return is the
 * only one to name @cookie: no event does, so none can reach a descriptor
 * the socket layer releases at that return.
 */
long bsys_tcp_connect(struct ip_tuple __user *id, unsigned long cookie)
{
	err_t err;
	struct ip_tuple* tmp;
	struct ip_addr addr;
	struct tcp_pcb *pcb;
	struct tcpapi_pcb *api = NULL;

	/* Failed returns name the connecting descriptor too, never the
	 * previous command's. */
	percpu_get(syscall_cookie) = cookie;

	if (unlikely(rte_mempool_get(id_mempool, (void **)&tmp))) {
		return -RET_FAULT;
	}

	KSTATS_VECTOR(bsys_tcp_connect);

	log_debug("tcpapi: bsys_tcp_connect() - id %p, cookie %lx\n",
		  id, cookie);

	if (unlikely(copy_from_user(id, tmp, sizeof(struct ip_tuple)))) {
		rte_mempool_put(id_mempool, tmp);
		return -RET_FAULT;
	}

	tmp->src_ip = CFG.host_addr.addr;
	tmp->dst_ip = id->dst_ip;
	tmp->dst_port = id->dst_port;

	if (alloc_port(tmp)) {
		struct in_addr dst_ip_addr = { htonl(tmp->dst_ip) };
		char dst_ip_str[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &dst_ip_addr, dst_ip_str, sizeof(dst_ip_str));
		log_info("tcpapi: bsys_tcp_connect() - no more ports (CPU %d, total connections made: %d, trying to connect to %s:%d)\n",
			percpu_get(cpu_id), percpu_get(total_connections_made), dst_ip_str, tmp->dst_port);
		rte_mempool_put(id_mempool, tmp);
		return -RET_ADDRNOTAVAIL;
	}

	percpu_get(total_connections_made)++;
	if (percpu_get(total_connections_made) % 10 == 0) {
		log_info("tcpapi: bsys_tcp_connect() - CPU %d made %d total connections (src_port: %d)\n",
			percpu_get(cpu_id), percpu_get(total_connections_made), tmp->src_port);
	}

	struct eth_fg* fg = return_path_fg(tmp);

	pcb = tcp_new(fg);
	if (unlikely(!pcb))
		goto pcb_fail;

	tcp_nagle_disable(pcb);

	if (unlikely(rte_mempool_get(pcb_mempool, (void**) &api))) {
		log_info("tcpapi: bsys_tcp_connect() - no more api pcb\n");
		api = NULL;
		goto connect_fail;
	}
	api->allocated = 1;
	log_debug("allocate pcb_api: %p\n", api);

	api->pcb = pcb;
	api->alive = true;
	api->cookie = cookie;
	api->recvd = NULL;
	api->recvd_tail = NULL;
	api->accepted = true;
	api->pending_dead = TCPAPI_DEAD_NONE;
	api->id = tmp;

	struct in_addr ip_src = { htonl(tmp->src_ip) };
	struct in_addr ip_dst = { htonl(tmp->dst_ip) };

	tcp_arg(pcb, api);

	api->handle = tcpapi_to_handle(fg, api);

#if  LWIP_CALLBACK_API
	tcp_recv(pcb, on_recv);
	tcp_err(pcb, on_err);
	tcp_sent(pcb, on_sent);
#endif

	addr.addr = hton32(tmp->src_ip);

	err = tcp_bind(fg, pcb, &addr, tmp->src_port);

	tcp_arg(pcb, api);

	if (unlikely(err != ERR_OK)) {
		log_info("tcpapi: bsys_tcp_connect() - tcp_bind() failed: %d\n", err);
		goto connect_fail;
	}

	addr.addr = hton32(tmp->dst_ip);

	err = tcp_connect(fg, pcb, &addr, tmp->dst_port, on_connected);

/*
	char ip_src_str[128];
	char ip_dst_str[128];
	inet_ntop(AF_INET, &(pcb->local_ip), ip_src_str, 128);
	inet_ntop(AF_INET, &(pcb->remote_ip), ip_dst_str, 128);
	log_info("tcp_api: pcb src: %s:%d, dst: %s:%d\n", ip_src_str, pcb->local_port, ip_dst_str, pcb->remote_port);
*/

	if (unlikely(err != ERR_OK)) {
		log_info("tcpapi: bsys_tcp_connect() - tcp_connect() failed: %d\n", err);
		goto connect_fail;
	}

	return api->handle;

connect_fail:
	/* No SYN was queued: the PCB is still CLOSED, and tcp_close() frees it
	 * at once without an on_err that could report the API object's death
	 * under the cookie; its callback argument is cleared all the same.
	 * lwIP keeps the source port (reuse_port) for the tuple to release:
	 * free_port() tells a hint target's port only once tcp_connect() has
	 * set the remote end. */
	assert(pcb->state == CLOSED);
	tcp_arg(pcb, NULL);
	pcb->reuse_port = true;
	tcp_close(fg, pcb);
	if (api) {
		api->allocated = 0;
		rte_mempool_put(pcb_mempool, api);
		log_debug("release pcb_api: %p\n", api);
	}
pcb_fail:
	free_tuple_port(tmp);
	rte_mempool_put(id_mempool, tmp);
	return -RET_NOMEM;
}



/* derived from ip_output_hinted; a mess because of conflicts between LWIP and IX */
extern int arp_lookup_mac(struct ip_addr *addr, struct eth_addr *mac);

int calculate_pesudo_chksum(void *ipv4_hdr, uint64_t ol_flags) {
	return rte_ipv4_phdr_cksum(ipv4_hdr, ol_flags);
}

int tcp_output_packet(struct eth_fg *cur_fg, struct tcp_pcb *pcb, struct pbuf *p)
{
	int ret;
	struct rte_mbuf *pkt;
	struct eth_hdr *ethhdr;
	struct ip_hdr *iphdr;
	struct tcp_hdr *tcphdr;

	unsigned char *payload;
	struct pbuf *curp;
	struct ip_addr dst_addr;

#if defined (TRACEPOINT_ENABLED)
		if (lttng_ust_tracepoint_enabled(ix, segment)) {
			lttng_ust_do_tracepoint(ix, segment, p->tot_len);
		}
#endif

	pkt = rte_pktmbuf_alloc(dpdk_pool);
	if (unlikely(!pkt)) {
		/* Drop the segment, as lwIP does when its netif cannot allocate:
		 * sent data stays on unacked with the retransmission timer
		 * running, and tcp_send_empty_ack() keeps its ACK pending. Logged
		 * at the 1st, 2nd, 4th, ... drop. */
		unsigned long n = ++percpu_get(tcp_output_nombuf);

		if ((n & (n - 1)) == 0)
			log_err("tcp_output_packet: out of mbufs, segment dropped (%lu so far on this CPU)\n", n);
		return -ENOMEM;
	}

	ethhdr = rte_pktmbuf_mtod(pkt, struct eth_hdr*);
	pkt->l2_len = sizeof(struct eth_hdr);
	iphdr = rte_pktmbuf_mtod_offset(pkt, struct ip_hdr*, sizeof(struct eth_hdr));
	pkt->l3_len = sizeof(struct ip_hdr);
	payload = rte_pktmbuf_mtod_offset(pkt, unsigned char *, sizeof(struct eth_hdr) + sizeof(struct ip_hdr));
	tcphdr = (struct tcp_hdr *) payload;

	dst_addr.addr = pcb->remote_ip.addr;

	/* setup IP hdr */
	IPH_VHL_SET(iphdr, 4, sizeof(struct ip_hdr) / 4);
	//iphdr->header_len = sizeof(struct ip_hdr) / 4;
	//iphdr->version = 4;
	iphdr->_len = hton16(sizeof(struct ip_hdr) + p->tot_len);
	iphdr->_id = 0;
	iphdr->_offset = htons(IP_DF);
	iphdr->_proto = IP_PROTO_TCP;
	iphdr->_chksum = 0;
	iphdr->_tos = pcb->tos;
	iphdr->_ttl = pcb->ttl;
	iphdr->src.addr = pcb->local_ip.addr;
	iphdr->dest.addr = pcb->remote_ip.addr;

	for (curp = p; curp; curp = curp->next) {
		memcpy(payload, curp->payload, curp->len);
		payload += curp->len;
	}

	pkt->l4_len = TCPH_HDRLEN(tcphdr) << 2;
	// log_info("set l2_len: %d, l3_len: %d, l4_len: %d\n", (int) pkt->l2_len, (int) pkt->l3_len, (int) pkt->l4_len);
	/* Offload IP and TCP tx checksums */
	pkt->ol_flags = RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_TCP_CKSUM;
	tcphdr->chksum = 0;
	tcphdr->chksum = rte_ipv4_phdr_cksum((struct rte_ipv4_hdr*) iphdr, pkt->ol_flags);

#if defined (TRACEPOINT_ENABLED)
	if (lttng_ust_tracepoint_enabled(ix, tcp_control)) {
	lttng_ust_do_tracepoint(ix, tcp_control, ntohs(tcphdr->src), ntohs(tcphdr->dest), ntohl(tcphdr->seqno), ntohl(tcphdr->ackno), pcb->cwnd, p->tot_len, 1);
	}
#endif
	ret = ip_send_one(cur_fg, &dst_addr, pkt, sizeof(struct eth_hdr) +
			  sizeof(struct ip_hdr) + p->tot_len);
	if (unlikely(ret)) {
		rte_pktmbuf_free(pkt);
		return -EIO;
	}

	return 0;
}

// copy from DPDK.
static void
rte_mempool_memchunk_mz_free(__rte_unused struct rte_mempool_memhdr *memhdr,
	void *opaque)
{
	const struct rte_memzone *mz = opaque;
	rte_memzone_free(mz);
}

static void init_tcpapi_pcb(struct rte_mempool *mp, void *opaque, void *obj, unsigned obj_idx) {
	struct tcpapi_pcb** tcpapi_map = (struct tcpapi_pcb**) opaque;
	struct tcpapi_pcb* object = (struct tcpapi_pcb*) obj;
	memset(object, 0, sizeof(*object));
	tcpapi_map[obj_idx] = obj;
	object->index = obj_idx;
}

int tcp_api_init(void)
{
	int ret;
	size_t page_size;
	int num_pages;
	uint64_t iomap_addr;
	const struct rte_memzone* zone;

	if ((id_to_pcb = (struct tcpapi_pcb**) rte_malloc(NULL, sizeof(struct tcpapi_pcb*) * MAX_PCBS, RTE_CACHE_LINE_SIZE)) == NULL) {
		panic("mem: fail to malloc memory for tcppai_pcb id map\n");
	}

	log_info("[memory] allocate id_to_pcb user buffer with elements: %d, length: %d, size: %lf MB\n", MAX_PCBS, sizeof(struct tcpapi_pcb*), sizeof(struct tcpapi_pcb*) * MAX_PCBS / (1024.0 * 1024));

	if ((pcb_mempool = rte_mempool_create("pcb", MAX_PCBS, sizeof(struct tcpapi_pcb), 512, 0, NULL, NULL, init_tcpapi_pcb, id_to_pcb, rte_socket_id(), 0)) == NULL) {
		panic("mem: fail to create pcb mempool due to %s", rte_strerror(rte_errno));
	}

	log_info("[memory] allocate pcb user buffer with elements: %d, length: %d, size: %lf MB\n", MAX_PCBS, sizeof(struct tcpapi_pcb), sizeof(struct tcpapi_pcb*) * MAX_PCBS / (1024.0 * 1024));

	// TODO(minhuw): add error handling here.
	// Not sure whether memory is enough here.
	num_pages = (MAX_PCBS * rte_mempool_calc_obj_size(sizeof(struct ip_tuple), 0, NULL) + PGSIZE_2MB - 1) / PGSIZE_2MB;
	if ((zone = rte_memzone_reserve_aligned("ip_zone", num_pages * PGSIZE_2MB, rte_socket_id(), RTE_MEMZONE_1GB | RTE_MEMZONE_SIZE_HINT_ONLY | RTE_MEMZONE_IOVA_CONTIG, 1 << 21)) == NULL) {
		panic("mem: fail to reserve memory zone for pcb due to %s\n", rte_strerror(rte_errno));
	}

	log_warn("[memory] dpdk: create a zone for ip pools start from %lx to %lx (length: %ld), require %ld\n", zone->addr, zone->addr + zone->len, zone->len, MAX_PCBS * sizeof(struct ip_tuple));

#if !defined (NO_DUNE)
	iomap_addr = (uint64_t) vm_map_to_user(zone->addr, num_pages, PGSIZE_2MB, VM_PERM_R);
	id_mempool_iomap_offset = (uintptr_t) iomap_addr - (uintptr_t) zone->addr;

	log_warn("dpdk: map id pool to %lx (offset: %lx) in user space\n", iomap_addr, id_mempool_iomap_offset);
#endif

	if ((id_mempool = rte_mempool_create_empty("ip", MAX_PCBS, sizeof(struct ip_tuple), 512, 0, rte_socket_id(), 0)) == NULL) {
		panic("mem: fail to create ip mempool due to %s\n", rte_strerror(rte_errno));
	}

	if (rte_mempool_populate_virt(id_mempool, zone->addr, zone->len, zone->hugepage_sz, rte_mempool_memchunk_mz_free, (void *)zone) <= 0) {
		panic("mem: fail to populate id mempool due to %s\n", rte_strerror(rte_errno));
	}

	return ret;
}

/*
 * alloc_local_port - reserves a source port whose replies reach this CPU
 *
 * Only a port whose return path hashes to a flow group of the calling CPU
 * is taken, so the connection's packets, timers and socket stay on this CPU.
 * The search continues after this CPU's previous choice: a connect hashes
 * about one candidate per CPU owning flow groups. Without a free local port
 * in the whole range it fails; another CPU's port is never used.
 */
static int alloc_local_port(struct ip_tuple *tuple)
{
	int cpu = percpu_get(cpu_id);
	int port = percpu_get(outbound_port_cursor);
	int i;

	for (i = 0; i < OUTBOUND_PORTS; i++, port++) {
		if (port < OUTBOUND_PORT_FIRST || port > OUTBOUND_PORT_LAST)
			port = OUTBOUND_PORT_FIRST;
		tuple->src_port = port;
		if (return_path_fg(tuple)->cur_cpu == cpu && _allocate_port(port)) {
			percpu_get(outbound_port_cursor) = port + 1;
			return 0;
		}
	}
	return -1;
}

int alloc_port(struct ip_tuple* tuple) {
	if (tuple->dst_ip == ntohl(hint_target.sin_addr.s_addr) && tuple->dst_port == ntohs(hint_target.sin_port)) {
		int ret = allocate_port_with_hint();
		if (ret == -1) {
			return -1;
		}
		tuple->src_port = ret;
		return 0;
	}
	return alloc_local_port(tuple);
}

void free_port(int port, struct tcp_pcb *pcb) {
	if ((pcb->remote_ip.addr == hint_target.sin_addr.s_addr) && (pcb->remote_port == ntohs(hint_target.sin_port))) {
		free_port_with_hint(port);
	} else {
		_free_port(port);
	}
}

int tcp_api_init_cpu(void)
{
#if CONFIG_PRINT_CONNECTION_COUNT
	timer_init_entry(&percpu_get(print_conn_timer), __print_conn);
#endif

	// Create Ring/Queue and bitmap for port hinting.
	hint_target.sin_family = AF_INET;
	hint_target.sin_addr.s_addr = htonl(CFG.target_hint_addr.addr);
	hint_target.sin_port = htons(CFG.target_hint_port);

	char dpdk_debug_name[128];
	snprintf(dpdk_debug_name, sizeof(dpdk_debug_name), "tcp_port_hinter_ring_%d", percpu_get(cpu_id));
	percpu_get(tcp_port_hinter_ring) = rte_ring_create(dpdk_debug_name, 8192, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);

	if (percpu_get(tcp_port_hinter_ring) == NULL) {
		panic("mem: fail to create tcp_port_hinter_ring due to %s\n", rte_strerror(rte_errno));
	}

	snprintf(dpdk_debug_name, sizeof(dpdk_debug_name), "tcp_port_hinter_pool_%d", percpu_get(cpu_id));
	percpu_get(tcp_port_hinter_pool) = rte_mempool_create(dpdk_debug_name, 8191, sizeof(struct tcp_port_hinter_chunk), 0, 0, NULL, NULL, NULL, NULL, rte_socket_id(), MEMPOOL_F_SC_GET | MEMPOOL_F_SP_PUT);

	if (percpu_get(tcp_port_hinter_pool) == NULL) {
		panic("mem: fail to create tcp_port_hinter_pool due to %s\n", rte_strerror(rte_errno));
	}

	// Alloc the first free chunk.
	if (unlikely(rte_mempool_get(percpu_get(tcp_port_hinter_pool), (void**) percpu_get_addr(_recycle_chunk))))
		panic("mem: no free chunk in the new tcp_port_hinter_pool_%d\n", percpu_get(cpu_id));
	percpu_get(_recycle_chunk)->index = 0;
	rte_ring_dequeue(percpu_get(tcp_port_hinter_ring), (void**) percpu_get_addr(_active_chunk));

	// Fill the ring with chunks of free ports.
	struct rte_ipv4_tuple tuple;

	// Traffic <hint_addr:hint_port> -> <host_addr:sport>
	tuple.src_addr = CFG.target_hint_addr.addr;
	tuple.sport = CFG.target_hint_port;
	tuple.dst_addr = CFG.host_addr.addr;

	int ports_for_this_cpu = 0;
	for (int sport = 1025; sport <= 65535; sport++) {
		tuple.dport = sport;
		uint32_t softrss = rte_softrss((uint32_t*) &tuple, RTE_THASH_V4_L4_LEN, dpdk_rss_key);

		char source_addr[16];
		char target_addr[16];

		in_addr_t target_addr_ho = htonl(CFG.host_addr.addr);

		inet_ntop(AF_INET, &hint_target.sin_addr, source_addr, sizeof(source_addr));
		inet_ntop(AF_INET, &target_addr_ho, target_addr, sizeof(target_addr));

		// log_info("assign flow (%s:%d->%s:%d: rss:%08X) to group %d (core %d) \n", source_addr, CFG.target_hint_port, target_addr, sport, softrss, softrss % nr_flow_groups[0], fgs[softrss % nr_flow_groups[0]]->cur_cpu);

		if (fgs[softrss % nr_flow_groups[0]]->cur_cpu != percpu_get(cpu_id)) {
			continue;
		}

		ports_for_this_cpu++;
		recycle_port_hint(sport);
	}

	int num_chunks = rte_ring_count(percpu_get(tcp_port_hinter_ring));
	log_info("tcp_api_init_cpu: CPU %d has %d ports available (%d chunks in ring, total flow groups: %d)\n",
		percpu_get(cpu_id), ports_for_this_cpu, num_chunks, nr_flow_groups[0]);
	struct tcp_port_hinter_chunk** all_chunks = calloc(num_chunks, sizeof(struct tcp_port_hinter_chunk*));
	rte_ring_dequeue_bulk(percpu_get(tcp_port_hinter_ring), (void**) all_chunks, num_chunks, NULL);
	for (int shuffle_idx = 0; shuffle_idx < num_chunks - 1; shuffle_idx++) {
		int swap_idx = shuffle_idx + rand() / (RAND_MAX / (num_chunks - shuffle_idx) + 1);
		struct tcp_port_hinter_chunk* tmp = all_chunks[swap_idx];
		all_chunks[swap_idx] = all_chunks[shuffle_idx];
		all_chunks[shuffle_idx] = tmp;
	}
	rte_ring_enqueue_bulk(percpu_get(tcp_port_hinter_ring), (void**) all_chunks, num_chunks, NULL);

	rte_ring_dequeue(percpu_get(tcp_port_hinter_ring), (void**) percpu_get_addr(_active_chunk));
	// Write the (slow) port allocation without hint.

	return 0;
}

int tcp_api_init_fg(struct eth_fg* fg)
{
	return 0;
}
