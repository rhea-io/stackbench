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
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <strings.h>
#include <unistd.h>

#include <rte_ethdev.h>
#include <rte_errno.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_mempool.h>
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

#include <lwip/err.h>
#include <lwip/memp.h>
#undef IP_MF
#undef IP_DF
#undef IP_RF
#undef IP_OFFMASK
#include <lwip/tcp.h>
#include <lwip/tcp_impl.h>

#define TCP_PORT_CHUNK_BITMAP_ARRAY_LEN ((RTE_CACHE_LINE_SIZE - sizeof(spinlock_t)) / sizeof(unsigned long))
#define TCP_PORT_CHUNK_SIZE (TCP_PORT_CHUNK_BITMAP_ARRAY_LEN * sizeof(unsigned long) * 8)
#define TCP_PORT_ARRAY_SIZE ((65536 + TCP_PORT_CHUNK_SIZE - 1) / TCP_PORT_CHUNK_SIZE)

struct TCPPort {
	unsigned long bitmap[TCP_PORT_CHUNK_BITMAP_ARRAY_LEN];
	spinlock_t lock;
} __packed __rte_cache_aligned;

struct TCPPort port_allocations[TCP_PORT_ARRAY_SIZE] = {};
#define PORT_CHUNK_INDEX(port) ((port) / TCP_PORT_CHUNK_SIZE)
#define PORT_CHUNK(port) (port_allocations[PORT_CHUNK_INDEX(port)])
#define PORT_INDEX(port) ((port) % TCP_PORT_CHUNK_SIZE)

static int _allocate_port(int port)
{
	struct TCPPort *chunk = &PORT_CHUNK(port);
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

void _free_port(int port)
{
	struct TCPPort *chunk = &PORT_CHUNK(port);
	int index = PORT_INDEX(port);

	spin_lock(&chunk->lock);
	if (bitmap_test(chunk->bitmap, index))
		bitmap_clear(chunk->bitmap, index);
	spin_unlock(&chunk->lock);
}

int ip_send_one(struct eth_fg *cur_fg, struct ip_addr *dst_addr, struct rte_mbuf *pkt, size_t len);

#define MAX_PCBS	(512 * 1024)
#define DEFAULT_PORT	8000
#define MEMP_CACHE_SIZE	128

#define OUTBOUND_PORT_FIRST	1025
#define OUTBOUND_PORT_LAST	65534
#define OUTBOUND_PORTS		(OUTBOUND_PORT_LAST - OUTBOUND_PORT_FIRST + 1)

static DEFINE_PERCPU(int, outbound_port_cursor);

#if CONFIG_PRINT_CONNECTION_COUNT
static DEFINE_PERCPU(int, open_connections);
static DEFINE_PERCPU(struct timer, print_conn_timer);
#endif

struct tcpapi_pcb {
	unsigned long alive;
	union {
		struct tcp_pcb *pcb;
		struct tcp_pcb_listen *lpcb;
	};
	unsigned long cookie;
	struct ip_tuple *id;
	hid_t handle;
	struct pbuf *recvd;
	struct pbuf *recvd_tail;
	int queue;
	bool accepted;
	int index;
	u8_t allocated;
};

struct rte_mempool *pcb_mempool;
struct tcpapi_pcb **id_to_pcb;
struct rte_mempool *id_mempool;

static inline struct tcpapi_pcb *handle_to_tcpapi(hid_t handle, struct eth_fg **new_cur_fg)
{
	struct tcpapi_pcb *api;
	int fg = ((handle >> 48) & 0xffff);
	unsigned long idx = (handle & 0xffffffffffff);

	if (unlikely(fg >= ETH_MAX_TOTAL_FG + NCPU))
		return NULL;
	if (unlikely(idx >= MAX_PCBS))
		return NULL;

	*new_cur_fg = fgs[fg];
	eth_fg_set_current(fgs[fg]);

	api = id_to_pcb[idx];
	if (unlikely(!api->allocated))
		return NULL;

	percpu_get(syscall_cookie) = api->cookie;
	return api;
}

static inline hid_t tcpapi_to_handle(struct eth_fg *cur_fg, struct tcpapi_pcb *pcb)
{
	hid_t hid = ((uintptr_t) pcb->index) | ((uintptr_t)(cur_fg->fg_id) << 48);
	return hid;
}

static void recv_a_pbuf(struct tcpapi_pcb *api, struct pbuf *p)
{
	do {
		usys_tcp_recv(api->handle, api->cookie,
			      (void *) MBUF_TO_IOMAP(dpdk_pool, p->payload), p->len);
		p = p->next;
	} while (p);
}

long bsys_tcp_accept(hid_t handle, unsigned long cookie)
{
	struct eth_fg *cur_fg;
	struct tcpapi_pcb *api = handle_to_tcpapi(handle, &cur_fg);
	struct pbuf *tmp;

	KSTATS_VECTOR(bsys_tcp_accept);

	log_debug("tcpapi: bsys_tcp_accept() - handle %lx, cookie %lx\n", handle, cookie);

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	if (api->id) {
		rte_mempool_put(id_mempool, api->id);
		api->id = NULL;
	}

	api->cookie = cookie;
	api->accepted = true;

	tmp = api->recvd;
	while (tmp) {
		recv_a_pbuf(api, tmp);
		tmp = tmp->tcp_api_next;
	}

	return RET_OK;
}

long bsys_tcp_reject(hid_t handle)
{
	KSTATS_VECTOR(bsys_tcp_reject);
	log_err("tcpapi: bsys_tcp_reject() is not implemented\n");
	return -RET_NOTSUP;
}

ssize_t bsys_tcp_send(hid_t handle, void *addr, size_t len)
{
	KSTATS_VECTOR(bsys_tcp_send);
	log_debug("tcpapi: bsys_tcp_send() - addr %p, len %lx\n", addr, len);
	return -RET_NOSYS;
}

ssize_t bsys_tcp_sendv(hid_t handle, struct sg_entry __user *ents, unsigned int nrents)
{
	struct eth_fg *cur_fg;
	struct tcpapi_pcb *api = handle_to_tcpapi(handle, &cur_fg);
	int i;
	size_t len_xmited = 0;

	KSTATS_VECTOR(bsys_tcp_sendv);

	log_debug("tcpapi: bsys_tcp_sendv() - handle %lx, ents %p, nrents %d\n", handle, ents, nrents);

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	if (unlikely(!api->alive))
		return -RET_CLOSED;

#if !defined (NO_DUNE)
	if (unlikely(!uaccess_okay(ents, nrents * sizeof(struct sg_entry))))
		return -RET_FAULT;
#endif

	nrents = min(nrents, MAX_SG_ENTRIES);
	for (i = 0; i < (int) nrents; i++) {
		err_t err;
		void *base = (void *) uaccess_peekq((uint64_t *)&ents[i].base);
		size_t len = uaccess_peekq(&ents[i].len);
#ifdef NETSTACKBENCH_FIXED
		bool buf_full = len > api->pcb->snd_buf;
#else
		bool buf_full = len > min(api->pcb->snd_buf, 0xFFFF);
#endif

#if !defined (NO_DUNE)
		if (unlikely(uaccess_check_fault()))
			return -RET_FAULT;
		if (unlikely(!uaccess_zc_okay(base, len)))
			return -RET_FAULT;
#endif

		if (unlikely(buf_full))
#ifdef NETSTACKBENCH_FIXED
			len = api->pcb->snd_buf;
#else
			len = min(api->pcb->snd_buf, 0xFFFF);
#endif
		if (!len)
			break;

		/*
		 * FIXME: we should support zero-copy across
		 * page boundaries
		 */
		err = tcp_write(api->pcb, base, len, 0);
		if (err != ERR_OK) {
			/*
			 * FIXME: we can't really recover from a partial
			 * write at this point because the data is already
			 * queued in lwIP.
			 */
			break;
		}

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

	log_debug("tcpapi: bsys_tcp_recv_done - handle %lx, len %ld\n", handle, len);

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	recvd = api->recvd;

	if (api->pcb)
		tcp_recved(cur_fg, api->pcb, len);
	while (recvd) {
		if (len < recvd->len)
			break;

		len -= recvd->len;
		next = recvd->tcp_api_next;
		pbuf_free(recvd);
		recvd = next;
	}

	api->recvd = recvd;
	return RET_OK;
}

long bsys_tcp_close(hid_t handle)
{
	struct eth_fg *cur_fg;
	struct tcpapi_pcb *api = handle_to_tcpapi(handle, &cur_fg);
	struct pbuf *recvd, *next;

	KSTATS_VECTOR(bsys_tcp_close);

	log_debug("tcpapi: bsys_tcp_close - handle %lx\n", handle);

	if (unlikely(!api)) {
		log_debug("tcpapi: invalid handle\n");
		return -RET_BADH;
	}

	if (api->pcb) {
		if (api->pcb->state == LISTEN)
			tcp_close(cur_fg, api->pcb);
		else
			tcp_close_with_reset(cur_fg, api->pcb);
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

	api->allocated = 0;
	rte_mempool_put(pcb_mempool, api);
	return RET_OK;
}

long bsys_tcp_listen(struct ip_tuple __user *ip, unsigned long cookie, int local)
{
	struct tcpapi_pcb *api;
	struct tcp_pcb_listen *lpcb;
	int ret;

	(void) local;
	log_debug("tcp_api: add a listener on port %d\n", ip->src_port);

	lpcb = memp_malloc(MEMP_TCP_PCB_LISTEN);
	if (unlikely(!lpcb))
		return -RET_FAULT;

	if (unlikely(rte_mempool_get(pcb_mempool, (void **) &api))) {
		memp_free(MEMP_TCP_PCB_LISTEN, lpcb);
		return -RET_FAULT;
	}
	api->allocated = 1;

	percpu_get(syscall_cookie) = cookie;

	ret = tcp_listen_with_backlog(lpcb, TCP_DEFAULT_LISTEN_BACKLOG,
				      (ip_addr_t *) &ip->src_ip, ip->src_port);
	if (ret < 0) {
		memp_free(MEMP_TCP_PCB_LISTEN, lpcb);
		api->allocated = 0;
		rte_mempool_put(pcb_mempool, api);
		return -RET_FAULT;
	}

	api->lpcb = lpcb;
	api->alive = true;
	api->cookie = cookie;
	api->recvd = NULL;
	api->recvd_tail = NULL;
	api->accepted = true;
	api->id = NULL;
	api->handle = tcpapi_to_handle(outbound_fg(), api);
	lpcb->callback_arg = api;

	return api->handle;
}

#if CONFIG_PRINT_CONNECTION_COUNT
static void __print_conn(struct timer *t, struct eth_fg *cur_fg)
{
	log_info("open connections: %d\n", percpu_get(open_connections));
	timer_add(t, NULL, 1 * ONE_SECOND);
}
#endif

static void mark_dead(struct tcpapi_pcb *api, unsigned long cookie, int cause)
{
	if (!api)
		return;

	if (api->alive) {
		usys_tcp_dead(api->handle, cookie, cause);
#if CONFIG_PRINT_CONNECTION_COUNT
		percpu_get(open_connections)--;
#endif
	}

	api->alive = false;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
	struct tcpapi_pcb *api;

	log_debug("tcpapi: on_recv - arg %p, pcb %p, pbuf %p, err %d\n", arg, pcb, p, err);

	api = (struct tcpapi_pcb *) arg;
	if (!api)
		return ERR_OK;

	/* FIXME: It's not really clear what to do with "err" */

	/* Was the connection closed? */
	if (!p) {
		mark_dead(api, api->cookie, TCP_DEAD_FIN);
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
	 * Don't claim the data to the user until they have
	 * accepted the connection.
	 */
	if (!api->accepted)
		return ERR_OK;

	recv_a_pbuf(api, p);
	return ERR_OK;
}

static void on_err(void *arg, err_t err)
{
	struct tcpapi_pcb *api;
	unsigned long cookie;

	log_debug("tcpapi: on_err - arg %p, err %d\n", arg, err);

	if (!arg)
		return;

	api = (struct tcpapi_pcb *) arg;
	if (api->pcb && api->pcb->state == LISTEN)
		return;

	cookie = api->cookie;

	if (err == ERR_ABRT || err == ERR_RST)
		mark_dead(api, cookie, TCP_DEAD_RST);
	else if (err == ERR_CLSD)
		mark_dead(api, cookie, TCP_DEAD_FIN);
	else
		return;
	/* lwIP frees the PCB now. After a FIN (on_recv()) it stays, for
	 * bsys_tcp_close() to reset. */
	api->pcb = NULL;
}

static err_t on_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
	struct tcpapi_pcb *api;

	log_debug("tcpapi: on_sent - arg %p, pcb %p, len %hd\n", arg, pcb, len);

	api = (struct tcpapi_pcb *) arg;
	usys_tcp_sent(api->handle, api->cookie, len);

	return ERR_OK;
}

static err_t on_accept(struct eth_fg *cur_fg, void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct tcpapi_pcb *listen_api = arg;
	struct tcpapi_pcb *api;
	struct ip_tuple *id;
	hid_t handle;

	log_debug("tcpapi: on_accept - arg %p, pcb %p, err %d\n", arg, pcb, err);

	if (unlikely(rte_mempool_get(pcb_mempool, (void **) &api)))
		return ERR_MEM;
	if (unlikely(rte_mempool_get(id_mempool, (void **) &id))) {
		rte_mempool_put(pcb_mempool, api);
		return ERR_MEM;
	}

	api->allocated = 1;
	api->alive = true;
	api->pcb = pcb;
	api->cookie = 0;
	api->recvd = NULL;
	api->recvd_tail = NULL;
	api->accepted = false;

	tcp_arg(pcb, api);

#if LWIP_CALLBACK_API
	tcp_recv(pcb, on_recv);
	tcp_err(pcb, on_err);
	tcp_sent(pcb, on_sent);
#endif

	tcp_nagle_disable(pcb);

	handle = tcpapi_to_handle(cur_fg, api);
	api->handle = handle;

	id->src_ip = ntoh32(pcb->remote_ip.addr);
	id->dst_ip = CFG.host_addr.addr;
	id->src_port = pcb->remote_port;
	id->dst_port = pcb->local_port;
	api->id = id;

#if CONFIG_PRINT_CONNECTION_COUNT
	percpu_get(open_connections)++;
#endif

	usys_tcp_knock(listen_api->handle, handle,
		       (struct ip_tuple *) MBUF_TO_IOMAP(id_mempool, id));
	return ERR_OK;
}

static err_t on_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct tcpapi_pcb *api = (struct tcpapi_pcb *) arg;

	if (err != ERR_OK) {
		log_err("tcpapi: connection failed, ret %d\n", err);
		usys_tcp_connected(api->handle, api->cookie, RET_CONNREFUSED, NULL);
		return err;
	}

	usys_tcp_connected(api->handle, api->cookie, RET_OK,
			   (struct ip_tuple *) MBUF_TO_IOMAP(id_mempool, api->id));
	return ERR_OK;
}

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
	case LWIP_EVENT_SENT:
		return on_sent(arg, pcb, size);
	case LWIP_EVENT_RECV:
		return on_recv(arg, pcb, p, err);
	case LWIP_EVENT_CONNECTED:
		return on_connected(arg, pcb, err);
	case LWIP_EVENT_ERR:
		on_err(arg, err);
		return 0;
	case LWIP_EVENT_POLL:
		return ERR_OK;
	default:
		assert(0);
	}
	return ERR_OK;
}

static inline struct eth_fg *return_path_fg(const struct ip_tuple *id)
{
	struct rte_ipv4_tuple tuple;

	tuple.src_addr = id->dst_ip;
	tuple.dst_addr = id->src_ip;
	tuple.sport = id->dst_port;
	tuple.dport = id->src_port;
	return fgs[rte_softrss((uint32_t *) &tuple, RTE_THASH_V4_L4_LEN, dpdk_rss_key) % nr_flow_groups[0]];
}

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

void free_port(int port, struct tcp_pcb *pcb)
{
	(void) pcb;
	_free_port(port);
}

long bsys_tcp_connect(struct ip_tuple __user *id, unsigned long cookie)
{
	err_t err;
	struct ip_tuple *tmp;
	struct ip_addr addr;
	struct tcp_pcb *pcb;
	struct tcpapi_pcb *api;
	struct eth_fg *cur_fg;

	KSTATS_VECTOR(bsys_tcp_connect);

	log_debug("tcpapi: bsys_tcp_connect() - id %p, cookie %lx\n", id, cookie);

	if (unlikely(rte_mempool_get(id_mempool, (void **) &tmp)))
		return -RET_FAULT;

	if (unlikely(copy_from_user(id, tmp, sizeof(struct ip_tuple))))
		return -RET_FAULT;

	tmp->src_ip = CFG.host_addr.addr;

	if (alloc_local_port(tmp) < 0)
		return -RET_ADDRNOTAVAIL;

	cur_fg = return_path_fg(tmp);
	eth_fg_set_current(cur_fg);

	pcb = tcp_new(cur_fg);
	if (unlikely(!pcb))
		goto pcb_fail;
	tcp_nagle_disable(pcb);

	if (unlikely(rte_mempool_get(pcb_mempool, (void **) &api)))
		goto connect_fail;

	api->allocated = 1;
	api->pcb = pcb;
	api->alive = true;
	api->cookie = cookie;
	api->recvd = NULL;
	api->recvd_tail = NULL;
	api->accepted = true;
	api->id = tmp;

	tcp_arg(pcb, api);
	api->handle = tcpapi_to_handle(cur_fg, api);

#if LWIP_CALLBACK_API
	tcp_recv(pcb, on_recv);
	tcp_err(pcb, on_err);
	tcp_sent(pcb, on_sent);
#endif

	addr.addr = hton32(tmp->src_ip);

	err = tcp_bind(cur_fg, pcb, &addr, tmp->src_port);
	if (unlikely(err != ERR_OK))
		goto connect_fail;

	addr.addr = hton32(tmp->dst_ip);

	err = tcp_connect(cur_fg, pcb, &addr, tmp->dst_port, on_connected);
	if (unlikely(err != ERR_OK))
		goto connect_fail;

	percpu_get(syscall_cookie) = cookie;
	return api->handle;

connect_fail:
	tcp_abort(cur_fg, pcb);
pcb_fail:
	return -RET_NOMEM;
}

int tcp_output_packet(struct eth_fg *cur_fg, struct tcp_pcb *pcb, struct pbuf *p)
{
	int ret;
	struct rte_mbuf *pkt;
	struct ip_hdr *iphdr;
	struct tcp_hdr *tcphdr;
	unsigned char *payload;
	struct pbuf *curp;
	struct ip_addr dst_addr;

	pkt = rte_pktmbuf_alloc(dpdk_pool);
	if (unlikely(!pkt))
		return -ENOMEM;

	pkt->l2_len = sizeof(struct eth_hdr);
	iphdr = rte_pktmbuf_mtod_offset(pkt, struct ip_hdr *, sizeof(struct eth_hdr));
	pkt->l3_len = sizeof(struct ip_hdr);
	payload = rte_pktmbuf_mtod_offset(pkt, unsigned char *, sizeof(struct eth_hdr) + sizeof(struct ip_hdr));
	tcphdr = (struct tcp_hdr *) payload;

	dst_addr.addr = pcb->remote_ip.addr;

	IPH_VHL_SET(iphdr, 4, sizeof(struct ip_hdr) / 4);
	iphdr->_len = hton16(sizeof(struct ip_hdr) + p->tot_len);
	iphdr->_id = 0;
	iphdr->_offset = 0;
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
	pkt->ol_flags = RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_TCP_CKSUM;
	tcphdr->chksum = 0;
	tcphdr->chksum = rte_ipv4_phdr_cksum((struct rte_ipv4_hdr *) iphdr, pkt->ol_flags);

	ret = ip_send_one(cur_fg, &dst_addr, pkt,
			  sizeof(struct eth_hdr) + sizeof(struct ip_hdr) + p->tot_len);
	if (unlikely(ret)) {
		rte_pktmbuf_free(pkt);
		return -EIO;
	}

	return 0;
}

static void init_tcpapi_pcb(struct rte_mempool *mp, void *opaque, void *obj, unsigned obj_idx)
{
	struct tcpapi_pcb **tcpapi_map = (struct tcpapi_pcb **) opaque;
	struct tcpapi_pcb *object = (struct tcpapi_pcb *) obj;

	(void) mp;
	memset(object, 0, sizeof(*object));
	tcpapi_map[obj_idx] = object;
	object->index = obj_idx;
}

int tcp_api_init(void)
{
	if ((id_to_pcb = (struct tcpapi_pcb **) rte_malloc(NULL, sizeof(struct tcpapi_pcb *) * MAX_PCBS, RTE_CACHE_LINE_SIZE)) == NULL)
		panic("mem: fail to malloc memory for tcpapi_pcb id map\n");

	if ((pcb_mempool = rte_mempool_create("pcb", MAX_PCBS, sizeof(struct tcpapi_pcb),
					      MEMP_CACHE_SIZE, 0, NULL, NULL, init_tcpapi_pcb,
					      id_to_pcb, rte_socket_id(), 0)) == NULL)
		panic("mem: fail to create pcb mempool due to %s", rte_strerror(rte_errno));

	if ((id_mempool = rte_mempool_create("ip", MAX_PCBS, sizeof(struct ip_tuple),
					     MEMP_CACHE_SIZE, 0, NULL, NULL, NULL, NULL,
					     rte_socket_id(), 0)) == NULL)
		panic("mem: fail to create ip mempool due to %s", rte_strerror(rte_errno));

	return 0;
}

int tcp_api_init_cpu(void)
{
#if CONFIG_PRINT_CONNECTION_COUNT
	timer_init_entry(&percpu_get(print_conn_timer), __print_conn);
#endif

	return 0;
}

int tcp_api_init_fg(struct eth_fg *fg)
{
	(void) fg;
	return 0;
}
