/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED dataplane environment: globals normally set up by the EAL boot,
 * a lossless in-memory network and a scripted TCP peer. Segments the real
 * lwIP sources emit are captured by tcp_output_packet()/ip_output_hinted()
 * and the peer's segments enter the real tcp_input() from
 * eth_process_recv(), once per kern_sys_bpoll(), on the flow group RSS
 * steers them to.
 */
/* The checks of the tests stay on where the code under test has no assertions. */
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ix/cfg.h>
#include <ix/control_plane.h>
#include <ix/cpu.h>
#include <ix/dpdk.h>
#include <ix/ethfg.h>
#include <ix/ethqueue.h>
#include <ix/log.h>
#include <ix/page.h>
#include <ix/syscall.h>
#include <ix/timer.h>

#include <rte_thash.h>

#include <lwip/memp.h>
#include <lwip/pbuf.h>
#include <lwip/sys.h>
#undef IP_MF
#undef IP_DF
#undef IP_RF
#undef IP_OFFMASK
#include <lwip/tcp.h>
#include <lwip/tcp_impl.h>

#include "sim.h"

struct utimer_list;

void sim_api_init(void);
void sim_timer_init(void);
void sim_payload_alloc_exempt(int on);

u32_t sys_now(void)
{
	return (u32_t) (sim_now() / 1000);
}

/* tcp.c: the persist timer's backoff, in RTO_UNITS (500 ms). */
extern const u8_t tcp_persist_backoff[7];

struct cfg_parameters CFG;
__thread void *offset;
void *percpu_offsets[NCPU];
int cpu_count = 1;
int cpus_active = 1;
DEFINE_PERCPU(unsigned int, cpu_numa_node);
DEFINE_PERCPU(int, cpu_id);
DEFINE_PERCPU(unsigned int, cpu_nr);
DEFINE_PERCPU(volatile struct command_struct *, cp_cmd);
DECLARE_PERCPU(void *, usys_iomap);

struct eth_fg *fgs[ETH_MAX_TOTAL_FG + NCPU];
int nr_flow_groups[RTE_MAX_ETHPORTS];
uint8_t dpdk_rss_key[RSS_KEY_MAX_LEN];
uint32_t dpdk_rss_key_len;
struct rte_mempool *dpdk_pool;

__thread bool log_is_early_boot;
int max_loglevel = LOG_WARN;

const int sim_tcp_maxrtx = TCP_MAXRTX;
const int sim_tcp_synmaxrtx = TCP_SYNMAXRTX;
const uint32_t sim_tcp_last_ack_ticks = 2 * TCP_MSL / TCP_SLOW_INTERVAL;

/* Linked without the IX linker script, .percpu is an unallocated section
 * at address 0 as in production: variables are offsets into this block. */
static unsigned char percpu_space[1 << 20] __attribute__((aligned(4096)));
static struct eth_fg sim_fg;
static struct command_struct sim_cmd;
static uint64_t sim_step_us = 1000;
unsigned sim_event_pages;
/* IX's timestamp clock (sys_now()) as the timers of this pass started. */
static u32_t sim_ix_ms;

void logk(int level, const char *fmt, ...)
{
	va_list ap;

	if (level > max_loglevel || level == LOG_CONT)
		return;
	va_start(ap, fmt);
	fprintf(stderr, "ix<%d>: ", level);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

/* Called right before timer_run() in kern_sys_bpoll(). */
void cpu_do_bookkeeping(void)
{
	sim_ix_ms = sys_now();
}

void cp_idle(void)
{
	abort();
}

void eth_fg_assign_to_cpu(bitmap_ptr fg_bitmap, int cpu)
{
	abort();
}

/* Only its address is taken (sys_timer_init), never in this test. */
DEFINE_PERCPU(char, utimers);

int utimer_init(struct utimer_list *tl, void *udata)
{
	abort();
}

int utimer_arm(struct utimer_list *tl, int timer_id, uint64_t delay)
{
	abort();
}

/* The batched events of a CPU (syscall_init_cpu()), in fresh memory. */
void *page_alloc_contig_on_node(unsigned int nr, int numa_node)
{
	void *pages = aligned_alloc(PGSIZE_4KB, (size_t) nr * PGSIZE_2MB);

	assert(pages);
	sim_event_pages = nr;
	return memset(pages, 0, (size_t) nr * PGSIZE_2MB);
}

void page_free_contig(void *addr, unsigned int nr)
{
	abort();
}

/* Matches dp/lwip/misc.c: a zero-MTU netif so tcp_eff_send_mss_impl keeps sendmss. */
struct netif *ip_route(ip_addr_t *dest)
{
	static struct netif sim_netif;

	(void) dest;
	return &sim_netif;
}

long bsys_udp_send(void *addr, size_t len, struct ip_tuple *id, unsigned long cookie)
{
	abort();
}

long bsys_udp_sendv(struct sg_entry *ents, unsigned int nrents, struct ip_tuple *id,
		   unsigned long cookie)
{
	abort();
}

long bsys_udp_recv_done(void *iomap, uint64_t pkt_handle)
{
	abort();
}

/* ---- network ---- */

struct sim_frame {
	uint32_t src, dst; /* network order */
	uint16_t len;
	unsigned char seg[];
};

#define SIM_QUEUE 65536
/* A TCP segment in the largest IP datagram IX's port carries (9000). */
#define SIM_SEG_MAX (9000 - 20)
struct sim_queue {
	struct sim_frame *f[SIM_QUEUE];
	unsigned n;
};

static struct sim_queue to_peer, to_ix;
static sim_rx_fn sim_rx;
/* Room for more pending connections than a socket-layer batch has. */
static struct sim_peer *peers[128];

static void enqueue(struct sim_queue *q, uint32_t src, uint32_t dst, const void *seg, size_t len)
{
	struct sim_frame *f = malloc(sizeof(*f) + len);

	assert(f && q->n < SIM_QUEUE);
	f->src = src;
	f->dst = dst;
	f->len = len;
	memcpy(f->seg, seg, len);
	q->f[q->n++] = f;
}

static struct sim_peer *route(uint16_t dport, uint16_t sport, u8_t flags)
{
	unsigned i;

	for (i = 0; i < sizeof(peers) / sizeof(peers[0]); i++) {
		struct sim_peer *p = peers[i];

		if (!p || p->port != dport)
			continue;
		if (p->ix_port == sport || (p->ix_port == 0 && (flags & TCP_SYN)))
			return p;
	}
	return NULL;
}

/* Whether a segment with a header of @hlen bytes carries the timestamp
 * option, and its values. */
static int ts_option(const unsigned char *seg, unsigned hlen, uint32_t *val, uint32_t *ecr)
{
	unsigned i = 20;
	uint32_t v;

	while (i < hlen && seg[i] != 0) {
		if (seg[i] == 1) {
			i++;
			continue;
		}
		if (i + 1 >= hlen || seg[i + 1] < 2)
			break;
		if (seg[i] == 8 && seg[i + 1] == 10 && i + 10 <= hlen) {
			memcpy(&v, seg + i + 2, 4);
			*val = ntohl(v);
			memcpy(&v, seg + i + 6, 4);
			*ecr = ntohl(v);
			return 1;
		}
		i += seg[i + 1];
	}
	return 0;
}

static unsigned long all_data, all_beyond;
static uint32_t all_beyond_by;

static void report_beyond(void)
{
	printf("every client          : %lu data segments from IX, %lu beyond the window offered, by up to %u bytes\n",
	       all_data, all_beyond, all_beyond_by);
	if (all_beyond)
		fprintf(stderr, "FAIL: %lu segments beyond the window the client had offered\n", all_beyond);
	fflush(NULL);
	if (all_beyond)
		_exit(1);
}

/* IX output for connections (data, ACK, SYN and FIN segments). */
int tcp_output_packet(struct eth_fg *cur_fg, struct tcp_pcb *pcb, struct pbuf *p)
{
	unsigned char seg[SIM_SEG_MAX];
	struct tcp_hdr hdr;
	struct sim_peer *peer;
	uint32_t tsval, tsecr;
	unsigned plen;

	assert(p->tot_len <= sizeof(seg));
	assert(pbuf_copy_partial(p, seg, p->tot_len, 0) == p->tot_len);
	memcpy(&hdr, seg, sizeof(hdr));
	plen = p->tot_len - TCPH_HDRLEN(&hdr) * 4;

	peer = route(ntohs(hdr.dest), ntohs(hdr.src), TCPH_FLAGS(&hdr));
	if (peer && !plen && !(TCPH_FLAGS(&hdr) & (TCP_SYN | TCP_FIN | TCP_RST)) &&
	    ntohl(hdr.seqno) == pcb->lastack - 1) {
		peer->probes++;
		/* The persist timer probes from timer_run(), after
		 * cpu_do_bookkeeping(). IX has processed every segment
		 * delivered to it: it echoes the latest TSval. */
		if (peer->ts_ok && ts_option(seg, TCPH_HDRLEN(&hdr) * 4, &tsval, &tsecr) &&
		    TCP_SEQ_GEQ(tsval, sim_ix_ms) && TCP_SEQ_LEQ(tsval, sys_now()) &&
		    tsecr == peer->ts_delivered)
			peer->probes_ts++;
	}
	if (peer && (TCPH_FLAGS(&hdr) & TCP_FIN)) {
		peer->fin_segs++;
		if (plen)
			peer->fin_data_segs++;
		/* Every byte before the FIN must already be acknowledged. */
		if (ntohl(hdr.seqno) != pcb->lastack)
			peer->fin_early_segs++;
	}
	if (peer && plen) {
		peer->data_segs++;
		if (plen > peer->max_data_seg)
			peer->max_data_seg = plen;
		all_data++;
		/* One byte at SND.UNA may probe a closed window (RFC 9293, 3.8.6.1). */
		if (peer->ix_edge_known && TCP_SEQ_GT(ntohl(hdr.seqno) + plen, peer->ix_edge) &&
		    !(plen == 1 && ntohl(hdr.seqno) == pcb->lastack)) {
			uint32_t by = ntohl(hdr.seqno) + plen - peer->ix_edge;

			peer->beyond_window++;
			all_beyond++;
			if (by > peer->beyond_by)
				peer->beyond_by = by;
			if (by > all_beyond_by)
				all_beyond_by = by;
		}
	}
	if (peer && !plen && TCPH_FLAGS(&hdr) == TCP_ACK)
		peer->acks++;

	enqueue(&to_peer, pcb->local_ip.addr, pcb->remote_ip.addr, seg, p->tot_len);
	return 0;
}

/* IX output without a connection: resets. */
err_t ip_output_hinted(struct eth_fg *cur_fg, struct pbuf *p, ip_addr_t *src, ip_addr_t *dest,
		       u8_t ttl, u8_t tos, u8_t proto, u8_t *addr_hint)
{
	unsigned char seg[SIM_SEG_MAX];

	assert(proto == IP_PROTO_TCP && p->tot_len <= sizeof(seg));
	assert(pbuf_copy_partial(p, seg, p->tot_len, 0) == p->tot_len);
	enqueue(&to_peer, src->addr, dest->addr, seg, p->tot_len);
	return ERR_OK;
}

/* ---- peer ---- */

/* The peer's timestamp clock: milliseconds of the manual clock. */
static uint32_t peer_tsval(const struct sim_peer *p)
{
	return p->iss + (uint32_t) (sim_now() / 1000);
}

static void peer_emit(struct sim_peer *p, u8_t flags, uint32_t seq, const void *data, size_t len)
{
	unsigned char seg[SIM_SEG_MAX];
	struct tcp_hdr *hdr = (struct tcp_hdr *) seg;
	/* A SYN offers window scaling and timestamps; a SYN-ACK only accepts
	 * IX's offer. */
	int offer_ws = (flags & TCP_SYN) && p->wscale && (!(flags & TCP_ACK) || p->scaled);
	int ts = (flags & TCP_SYN) ? p->timestamps && (!(flags & TCP_ACK) || p->ts_ok) : p->ts_ok;
	unsigned hlen = ((flags & TCP_SYN) ? (offer_ws ? 28 : 24) : 20) + (ts ? 12 : 0);
	uint32_t wnd = p->wnd, adv, v;

	if ((p->exact_edge && !(flags & TCP_SYN)) || p->stalled)
		wnd = TCP_SEQ_GT(p->adv_edge, p->rcv_nxt) ? p->adv_edge - p->rcv_nxt : 0;

	assert(hlen + len <= sizeof(seg));
	memset(seg, 0, hlen);
	hdr->src = htons(p->port);
	hdr->dest = htons(p->ix_port);
	hdr->seqno = htonl(seq);
	hdr->ackno = htonl((flags & TCP_ACK) ? p->rcv_nxt : 0);
	/* The window of a SYN is never scaled (RFC 7323). Linux rounds the
	 * window it keeps up to its scale (tcp_select_window()), a new one
	 * down. */
	if (p->scaled && !(flags & TCP_SYN))
		wnd = (wnd + (p->stalled ? (1u << p->wscale) - 1 : 0)) >> p->wscale;
	if (wnd > 0xffff)
		wnd = 0xffff;
	hdr->wnd = htons(wnd);
	TCPH_HDRLEN_FLAGS_SET(hdr, hlen / 4, flags);
	if (flags & TCP_SYN) {
		/* MSS option, IX's own (SIM_MSS at the harness's MTU), as
		 * a peer on the same link announces; window scaling if
		 * offered. */
		seg[20] = 2;
		seg[21] = 4;
		seg[22] = TCP_MSS >> 8;
		seg[23] = TCP_MSS & 0xff;
		if (offer_ws) {
			seg[24] = 1;
			seg[25] = 3;
			seg[26] = 3;
			seg[27] = p->wscale;
		}
	}
	if (ts) {
		/* Last, after two NOPs. */
		seg[hlen - 12] = 1;
		seg[hlen - 11] = 1;
		seg[hlen - 10] = 8;
		seg[hlen - 9] = 10;
		v = htonl(peer_tsval(p));
		memcpy(seg + hlen - 8, &v, 4);
		v = htonl((flags & TCP_ACK) ? p->ts_recent : 0);
		memcpy(seg + hlen - 4, &v, 4);
	}
	if (len)
		memcpy(seg + hlen, data, len);
	if (flags & TCP_ACK) {
		/* The peer never shrinks the window it advertised. */
		adv = (p->scaled && !(flags & TCP_SYN)) ? wnd << p->wscale : wnd;
		if (TCP_SEQ_GT(p->rcv_nxt + adv, p->adv_edge))
			p->adv_edge = p->rcv_nxt + adv;
	}
	enqueue(&to_ix, htonl(SIM_PEER_IP), htonl(SIM_IX_IP), seg, hlen + len);
}

void sim_peer_init(struct sim_peer *p, uint16_t port)
{
	unsigned i;

	memset(p, 0, sizeof(*p));
	p->port = port;
	p->iss = 0x10000000u + port;
	p->snd_nxt = p->snd_una = p->iss;
	p->wnd = 65535;
	p->auto_ack = 1;
	p->rx = malloc(SIM_RX_MAX);
	assert(p->rx);
	for (i = 0; i < sizeof(peers) / sizeof(peers[0]); i++) {
		if (!peers[i]) {
			peers[i] = p;
			return;
		}
	}
	abort();
}

void sim_peer_fini(struct sim_peer *p)
{
	unsigned i;

	for (i = 0; i < sizeof(peers) / sizeof(peers[0]); i++)
		if (peers[i] == p)
			peers[i] = NULL;
	free(p->tx);
	free(p->rx);
	free(p->rx_have);
	p->tx = NULL;
	p->rx = NULL;
}

void sim_peer_connect(struct sim_peer *p, uint16_t ix_port)
{
	p->ix_port = ix_port;
	peer_emit(p, TCP_SYN, p->iss, NULL, 0);
	p->snd_nxt = p->iss + 1;
}

void sim_peer_send(struct sim_peer *p, const void *data, size_t len)
{
	p->tx = realloc(p->tx, p->tx_len + len);
	assert(p->tx);
	memcpy(p->tx + p->tx_len, data, len);
	p->tx_len += len;
}

void sim_peer_fin(struct sim_peer *p)
{
	p->fin_queued = 1;
}

void sim_peer_rst(struct sim_peer *p)
{
	peer_emit(p, TCP_RST | TCP_ACK, p->snd_nxt, NULL, 0);
	p->established = 0;
}

void sim_peer_ack(struct sim_peer *p)
{
	peer_emit(p, TCP_ACK, p->snd_nxt, NULL, 0);
}

void sim_peer_emit_at(struct sim_peer *p, int32_t off, const void *data, size_t len)
{
	peer_emit(p, TCP_ACK | TCP_PSH, p->snd_nxt + off, data, len);
}

void sim_peer_emit_fin_at(struct sim_peer *p, int32_t off, const void *data, size_t len)
{
	peer_emit(p, TCP_FIN | TCP_ACK | TCP_PSH, p->snd_nxt + off, data, len);
}

void sim_peer_ack_at(struct sim_peer *p, uint32_t ack)
{
	uint32_t rcv_nxt = p->rcv_nxt;

	p->rcv_nxt = ack;
	peer_emit(p, TCP_ACK, p->snd_nxt, NULL, 0);
	p->rcv_nxt = rcv_nxt;
}

void sim_peer_resend(struct sim_peer *p)
{
	peer_emit(p, TCP_ACK | TCP_PSH, p->lost_seq, p->tx + p->lost_off, p->lost_len);
	p->lost_len = 0;
}

/* Send queued data within IX's window, then the FIN. */
static void peer_transmit(struct sim_peer *p)
{
	if (!p->established)
		return;

	while (p->tx_off < p->tx_len) {
		s32_t space = (s32_t) (p->right_edge - p->snd_nxt);
		size_t n = p->tx_len - p->tx_off;

		if (space <= 0)
			break;
		if (n > SIM_MSS)
			n = SIM_MSS;
		if (n > (size_t) space)
			n = space;
		if (p->lose_next && !--p->lose_next) {
			p->lost_seq = p->snd_nxt;
			p->lost_off = p->tx_off;
			p->lost_len = n;
		} else {
			peer_emit(p, TCP_ACK | TCP_PSH, p->snd_nxt, p->tx + p->tx_off, n);
		}
		p->snd_nxt += n;
		p->tx_off += n;
	}

	if (p->fin_queued && !p->fin_sent && p->tx_off == p->tx_len) {
		peer_emit(p, TCP_FIN | TCP_ACK, p->snd_nxt, NULL, 0);
		p->snd_nxt++;
		p->fin_sent = 1;
	}
}

/* The window scale shift a SYN from IX offers, or -1. */
static int ix_wscale_option(const struct sim_frame *f, const struct tcp_hdr *hdr)
{
	unsigned i = 20, end = TCPH_HDRLEN(hdr) * 4;

	while (i < end && f->seg[i] != 0) {
		if (f->seg[i] == 1) {
			i++;
			continue;
		}
		if (i + 1 >= end || f->seg[i + 1] < 2)
			break;
		if (f->seg[i] == 3 && f->seg[i + 1] == 3 && i + 2 < end)
			return f->seg[i + 2];
		i += f->seg[i + 1];
	}
	return -1;
}

/* Window scaling and timestamps are in use once both SYNs offered them. */
static void peer_negotiate(struct sim_peer *p, const struct sim_frame *f,
			   const struct tcp_hdr *hdr, int ix_ts)
{
	int shift = ix_wscale_option(f, hdr);

	p->scaled = p->wscale && shift >= 0;
	p->ix_wscale = shift >= 0 ? shift : 0;
	p->ts_ok = p->timestamps && ix_ts;
}

/* Keep the bytes [@seq, @end) that have not arrived yet, in order or not. */
static void peer_keep(struct sim_peer *p, uint32_t seq, uint32_t end, const unsigned char *data)
{
	size_t at, last = SIM_RX_MAX;

	if (!p->rx_have)
		p->rx_have = calloc(1, SIM_RX_MAX + 1);
	assert(p->rx_have);
	for (; TCP_SEQ_LT(seq, end); seq++, data++) {
		if (TCP_SEQ_LT(seq, p->rcv_nxt) && p->rcv_nxt - seq > p->rx_len)
			continue;
		at = p->rx_len + (int32_t) (seq - p->rcv_nxt);
		assert(at < SIM_RX_MAX);
		if (p->rx_have[at]) {
			/* IX may have reused the memory of bytes it knows to be acknowledged. */
			p->rx_wrong += p->rx[at] != *data && TCP_SEQ_GEQ(seq, p->ix_ack);
			continue;
		}
		p->rx[at] = *data;
		p->rx_have[at] = 1;
		last = at;
	}
	if (last < SIM_RX_MAX) {
		p->rx_have[last] = 2;
		p->rx_segs++;
	}
	while (p->rx_have[p->rx_len]) {
		p->rx_len++;
		p->rcv_nxt++;
	}
}

static void peer_input(struct sim_peer *p, const struct sim_frame *f)
{
	struct tcp_hdr hdr;
	const unsigned char *data;
	uint32_t seq, ack, edge, tsval, tsecr;
	unsigned plen;
	u8_t flags;
	int need_ack = 0, probe = 0, ts;

	memcpy(&hdr, f->seg, sizeof(hdr));
	flags = TCPH_FLAGS(&hdr);
	seq = ntohl(hdr.seqno);
	ack = ntohl(hdr.ackno);
	data = f->seg + TCPH_HDRLEN(&hdr) * 4;
	plen = f->len - TCPH_HDRLEN(&hdr) * 4;
	ts = ts_option(f->seg, TCPH_HDRLEN(&hdr) * 4, &tsval, &tsecr);

	if (p->blackhole) {
		/* A lost SYN still names IX's port, for sim_pcb_state(). */
		if ((flags & TCP_SYN) && !p->ix_port)
			p->ix_port = ntohs(hdr.src);
		if (plen || (flags & (TCP_SYN | TCP_FIN)))
			p->dropped++;
		return;
	}

	if ((flags & TCP_FIN) && p->drop_fin > 0) {
		p->drop_fin--;
		p->fins_dropped++;
		return;
	}

	if (plen && p->drop_data_count > 0) {
		if (p->drop_data_skip > 0) {
			p->drop_data_skip--;
		} else {
			p->drop_data_count--;
			p->dropped++;
			return;
		}
	}

	if (flags & TCP_RST) {
		p->got_rst = 1;
		p->rst_seq = seq;
		p->rsts++;
		p->established = 0;
		return;
	}

	/* RFC 7323 section 3.2: once timestamps are in use, a segment without
	 * them is dropped unless it is a reset (Linux accepts it). */
	if (p->ts_ok && !(flags & TCP_SYN) && !ts) {
		p->ts_missing++;
		return;
	}
	/* IX's clock is monotonic: every TSval it sends is the latest. */
	if (ts)
		p->ts_recent = tsval;

	if (flags & TCP_SYN) {
		p->ix_syn_wnd = ntohs(hdr.wnd);
		if (flags & TCP_ACK) {
			/* IX accepted our SYN. */
			peer_negotiate(p, f, &hdr, ts);
			p->rcv_nxt = seq + 1;
			p->snd_una = ack;
			p->right_edge = ack + ntohs(hdr.wnd);
			p->established = 1;
			sim_peer_ack(p);
			return;
		}
		if (p->listen == SIM_PEER_REFUSE) {
			p->ix_port = ntohs(hdr.src);
			p->rcv_nxt = seq + 1;
			peer_emit(p, TCP_RST | TCP_ACK, 0, NULL, 0);
			p->ix_port = 0;
			p->refused++;
			return;
		}
		assert(p->listen == SIM_PEER_ACCEPT);
		peer_negotiate(p, f, &hdr, ts);
		p->ix_port = ntohs(hdr.src);
		p->rcv_nxt = seq + 1;
		peer_emit(p, TCP_SYN | TCP_ACK, p->iss, NULL, 0);
		p->snd_nxt = p->iss + 1;
		/* IX's window is known from its ACK of the SYN-ACK. */
		p->right_edge = p->snd_nxt;
		return;
	}

	if (flags & TCP_ACK) {
		p->ix_wnd = ntohs(hdr.wnd);
		if (TCP_SEQ_GT(ack, p->snd_una))
			p->snd_una = ack;
		if (!p->established && ack == p->snd_nxt && p->listen == SIM_PEER_ACCEPT)
			p->established = 1;
		edge = ack + ((uint32_t) ntohs(hdr.wnd) << (p->scaled ? p->ix_wscale : 0));
		if (p->established && p->wnd_known && TCP_SEQ_LT(edge, p->right_edge)) {
			uint32_t shrink = p->right_edge - edge;
			p->wnd_shrinks++;
			if (shrink > p->max_wnd_shrink)
				p->max_wnd_shrink = shrink;
		}
		if (TCP_SEQ_GT(edge, p->right_edge)) {
			if (p->established && p->wnd_known && plen == 0 && !(flags & TCP_FIN))
				p->wnd_updates++;
			p->right_edge = edge;
		}
		if (p->established)
			p->wnd_known = 1;
	}

	/* A segment without data below rcv_nxt is not acceptable: a keepalive
	 * or a zero-window probe, which every TCP answers with an ACK. */
	if (!plen && !(flags & TCP_FIN) && p->established && TCP_SEQ_LT(seq, p->rcv_nxt)) {
		probe = 1;
		need_ack = 1;
	}

	if (plen) {
		uint32_t end = seq + plen;

		if (p->exact_edge && plen == 1 && seq == p->rcv_nxt)
			p->byte_probes++;
		if (p->exact_edge) {
			peer_keep(p, seq, TCP_SEQ_GT(end, p->adv_edge) ? p->adv_edge : end, data);
		} else if (TCP_SEQ_LEQ(seq, p->rcv_nxt) && TCP_SEQ_GT(end, p->rcv_nxt)) {
			unsigned skip = p->rcv_nxt - seq;

			if (!p->rx_discard) {
				assert(p->rx_len + plen - skip <= SIM_RX_MAX);
				memcpy(p->rx + p->rx_len, data + skip, plen - skip);
			}
			p->rx_len += plen - skip;
			p->rcv_nxt = end;
		}
		need_ack = 1;
	}

	if (flags & TCP_FIN) {
		uint32_t fin = seq + plen;

		if (fin == p->rcv_nxt) {
			p->rcv_nxt++;
			p->got_fin = 1;
			p->fin_seq = fin;
		}
		need_ack = 1;
	}

	p->ack_due |= need_ack;
	if (need_ack && p->auto_ack) {
		p->probes_answered += probe;
		sim_peer_ack(p);
	}
}

/* The flow group eth_recv() handles a segment from the peer on: its
 * tuple's RSS hash modulo the flow groups, as the NIC steers it. */
static struct eth_fg *rx_fg(const struct sim_frame *f)
{
	struct rte_ipv4_tuple tuple;
	struct tcp_hdr hdr;
	struct eth_fg *fg;
	uint32_t hash;

	memcpy(&hdr, f->seg, sizeof(hdr));
	tuple.src_addr = ntohl(f->src);
	tuple.dst_addr = ntohl(f->dst);
	tuple.sport = ntohs(hdr.src);
	tuple.dport = ntohs(hdr.dest);
	hash = rte_softrss((uint32_t *) &tuple, RTE_THASH_V4_L4_LEN, dpdk_rss_key);
	fg = fgs[hash % nr_flow_groups[0]];
	/* Only the CPU owning the flow group runs its TCP. */
	assert(fg->cur_cpu == percpu_get(cpu_id));
	return fg;
}

static void deliver_to_ix(void)
{
	struct sim_queue q = to_ix;
	unsigned i;

	to_ix.n = 0;
	for (i = 0; i < q.n; i++) {
		struct sim_frame *f = q.f[i];
		struct sim_peer *peer;
		struct tcp_hdr hdr;
		uint32_t tsval, tsecr;
		struct pbuf *p;
		ipX_addr_t src, dst;

		memcpy(&hdr, f->seg, sizeof(hdr));
		peer = route(ntohs(hdr.src), ntohs(hdr.dest), TCPH_FLAGS(&hdr));
		if (peer && ts_option(f->seg, TCPH_HDRLEN(&hdr) * 4, &tsval, &tsecr))
			peer->ts_delivered = tsval;
		if (peer && (TCPH_FLAGS(&hdr) & TCP_ACK)) {
			int shift = peer->scaled && !(TCPH_FLAGS(&hdr) & TCP_SYN) ? peer->wscale : 0;
			uint32_t edge = ntohl(hdr.ackno) + ((uint32_t) ntohs(hdr.wnd) << shift);

			if (!peer->ix_edge_known || TCP_SEQ_GT(edge, peer->ix_edge))
				peer->ix_edge = edge;
			if (!peer->ix_edge_known || TCP_SEQ_GT(ntohl(hdr.ackno), peer->ix_ack))
				peer->ix_ack = ntohl(hdr.ackno);
			peer->ix_edge_known = 1;
		}
		if (sim_rx) {
			sim_rx(rx_fg(f), f->src, f->dst, f->seg, f->len);
			free(f);
			continue;
		}
		sim_payload_alloc_exempt(1);
		p = pbuf_alloc(PBUF_RAW, f->len, PBUF_RAM);
		sim_payload_alloc_exempt(0);
		assert(p);
		memcpy(p->payload, f->seg, f->len);
		src.addr = f->src;
		dst.addr = f->dst;
		tcp_input(rx_fg(f), p, &src, &dst);
		free(f);
	}
}

int eth_process_poll(void)
{
	sim_advance_us(sim_step_us);
	return 0;
}

int eth_process_recv(void)
{
	struct sim_queue q;
	unsigned i;

	/* Peers send first, so their FIN can cross one IX sent this pass. */
	for (i = 0; i < sizeof(peers) / sizeof(peers[0]); i++)
		if (peers[i])
			peer_transmit(peers[i]);

	q = to_peer;
	to_peer.n = 0;
	for (i = 0; i < q.n; i++) {
		struct sim_frame *f = q.f[i];
		struct tcp_hdr hdr;
		struct sim_peer *p;

		memcpy(&hdr, f->seg, sizeof(hdr));
		p = route(ntohs(hdr.dest), ntohs(hdr.src), TCPH_FLAGS(&hdr));
		if (p && p->exact_edge && p->frames-- <= 0) {
			to_peer.f[to_peer.n++] = f;
			continue;
		}
		if (p)
			peer_input(p, f);
		free(f);
	}

	deliver_to_ix();
	return 0;
}

void eth_process_send(void)
{
}

void sim_set_step_us(uint64_t us)
{
	sim_step_us = us;
}

void sim_set_timestamps(int on)
{
	(void) on;
}

void sim_set_rx(sim_rx_fn rx)
{
	sim_rx = rx;
}

/* ---- inspection ---- */

static struct tcp_pcb *find_pcb(uint16_t ix_port, uint16_t peer_port)
{
	struct hlist_node *cur, *n;
	int i;

	for (i = 0; i < nr_flow_groups[0]; i++) {
		hlist_for_each(&fgs[i]->active_buckets, cur) {
			struct tcp_hash_entry *he = hlist_entry(cur, struct tcp_hash_entry, hash_link);

			hlist_for_each(&he->pcbs, n) {
				struct tcp_pcb *pcb = hlist_entry(n, struct tcp_pcb, link);

				if (pcb->local_port == ix_port && pcb->remote_port == peer_port)
					return pcb;
			}
		}
		hlist_for_each(&fgs[i]->tw_pcbs, n) {
			struct tcp_pcb *pcb = hlist_entry(n, struct tcp_pcb, link);

			if (pcb->local_port == ix_port && pcb->remote_port == peer_port)
				return pcb;
		}
	}
	return NULL;
}

const char *sim_pcb_state(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);

	return pcb ? tcp_debug_state_str(pcb->state) : "NONE";
}

int sim_pcb_ooseq(const struct sim_peer *p, int32_t *off, uint16_t *len, int *fin, int max,
		  int *tail)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);
	struct tcp_seg *seg;
	int n = 0;

	if (!pcb)
		return -1;
	*tail = -1;
	for (seg = pcb->ooseq; seg; seg = seg->next, n++) {
		if (n < max) {
			off[n] = (int32_t) (seg->tcphdr->seqno - p->snd_nxt);
			len[n] = seg->len;
			fin[n] = !!(TCPH_FLAGS(seg->tcphdr) & TCP_FIN);
		}
	}
	return n;
}

int sim_pcb_unacked(const struct sim_peer *p, uint32_t *seq, uint16_t *len, int max, int *tail)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);
	struct tcp_seg *seg;
	int n = 0;

	if (!pcb)
		return -1;
#ifdef NETSTACKBENCH_FIXED
	*tail = pcb->unacked_tail ? -2 : -1;
#else
	*tail = -1;
#endif
	for (seg = pcb->unacked; seg; seg = seg->next, n++) {
#ifdef NETSTACKBENCH_FIXED
		if (seg == pcb->unacked_tail)
			*tail = n;
#endif
		if (n < max) {
			seq[n] = ntohl(seg->tcphdr->seqno);
			len[n] = seg->len;
		}
	}
	return n;
}

long sim_pcb_queued(const struct sim_peer *p, int *queuelen, int *mss)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);
	struct tcp_seg *seg;
	long bytes = 0;

	if (!pcb)
		return -1;
	for (seg = pcb->unsent; seg; seg = seg->next)
		bytes += seg->len;
	for (seg = pcb->unacked; seg; seg = seg->next)
		bytes += seg->len;
	*queuelen = pcb->snd_queuelen;
	*mss = pcb->mss;
	return bytes;
}

int sim_pcb_nrtx(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);

	return pcb ? pcb->nrtx : -1;
}

int sim_pcb_rto(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);

	return pcb ? pcb->rto : -1;
}

long sim_pcb_snd_wnd(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);

	return pcb ? (long) pcb->snd_wnd : -1;
}

long sim_pcb_cwnd(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);

	return pcb ? (long) pcb->cwnd : -1;
}

long sim_pcb_snd_buf(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);

	return pcb ? (long) pcb->snd_buf : -1;
}

long sim_pcb_unacked_bytes(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);
	struct tcp_seg *seg;
	long bytes = 0;

	if (!pcb)
		return -1;
	for (seg = pcb->unacked; seg; seg = seg->next)
		bytes += seg->len;
	return bytes;
}

int sim_pcb_unsent_tail_ok(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);
#ifdef NETSTACKBENCH_FIXED
	struct tcp_seg *seg, *last = NULL;

	if (!pcb)
		return 0;
	for (seg = pcb->unsent; seg; seg = seg->next)
		last = seg;
	return pcb->unsent_tail == last;
#else
	return pcb != NULL;
#endif
}

int sim_pcb_persist(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);

	return pcb && pcb->timer_persist_expires != 0;
}

int sim_pcb_send_fin(const struct sim_peer *p)
{
	struct tcp_pcb *pcb = find_pcb(p->ix_port, p->port);

	if (!pcb)
		return -1;
	return tcp_send_fin(pcb);
}

uint64_t sim_persist_us(int n)
{
	int i, last = sizeof(tcp_persist_backoff) - 1;
	uint64_t us = 0;

	/* As tcp_unified_timer_handler() steps through the backoff. */
	for (i = 0; i < n; i++)
		us += tcp_persist_backoff[i < last ? i : last] * RTO_UNITS;
	return us;
}

uint32_t sim_tcp_ticks(void)
{
	return sim_fg.tcp_ticks;
}

int sim_fg_pcbs(struct eth_fg *fg)
{
	struct hlist_node *cur, *n;
	int count = 0;

	hlist_for_each(&fg->active_buckets, cur) {
		struct tcp_hash_entry *he = hlist_entry(cur, struct tcp_hash_entry, hash_link);

		hlist_for_each(&he->pcbs, n)
			count++;
	}
	hlist_for_each(&fg->tw_pcbs, n)
		count++;
	return count;
}

int sim_pcbs(void)
{
	int i, count = 0;

	for (i = 0; i < nr_flow_groups[0]; i++)
		count += sim_fg_pcbs(fgs[i]);
	return count;
}

void sim_set_iss(uint32_t iss)
{
	sim_fg.iss = iss - sim_fg.tcp_ticks; /* tcp_next_iss() adds them */
}

void sim_dp_init(void)
{
	atexit(report_beyond);
	CFG.host_addr.addr = SIM_IX_IP;
	CFG.mtu = SIM_MSS + 40;
	CFG.num_cpus = 1;
	CFG.cpu[0] = 0;
	CFG.maximum_flow = 64;

	/* Both production layouts: .percpu at address 0 (offsets), or as
	 * ordinary data if a toolchain allocates it. */
	if ((uintptr_t) &cpu_id < sizeof(percpu_space))
		offset = percpu_space;
	else
		offset = NULL;
	percpu_offsets[0] = offset;
	percpu_get(cpu_id) = 0;
	percpu_get(cpu_nr) = 0;
	sim_cmd.cmd_id = CP_CMD_NOP;
	percpu_get(cp_cmd) = &sim_cmd;

	assert(syscall_init_cpu() == 0);

	sim_timer_init();

	sim_fg.fg_id = 0;
	sim_fg.cur_cpu = 0;
	fgs[0] = &sim_fg;
	fgs[ETH_MAX_TOTAL_FG] = &sim_fg; /* outbound_fg() of CPU 0 */
	nr_flow_groups[0] = 1;
	tcp_init(&sim_fg);

	sim_api_init();
}
