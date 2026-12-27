/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * writev_segments.c - SIMULATED check of the segments that tcp_writev2() sends
 *
 * Runs this tree's runtime/net/tcp.c, tcp_in.c, tcp_out.c and tcp_debug.c on
 * the runtime test doubles of runtime.c, against a scripted peer. No IOKernel,
 * ksched, DPDK or NIC is involved: this is no evidence of real traffic.
 *
 * The vectors of one call are one piece of the stream: whatever their lengths,
 * they leave in full segments and one last segment with the rest, and the
 * segments carry the vectors' bytes in order. A short vector, such as a
 * message's header, gets no segment of its own.
 */

#include <stdio.h>
#include <string.h>
#include <sys/uio.h>

#include "tcp.c"
#include "sim.h"

#define PEER_PORT	8080
#define PEER_ISS	0xffffd000u
#define PEER_MSS	1460
#define MAX_VECS	16
#define MAX_LEN		8192

static const char *current;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			printf("SIMULATED: FAIL %s: %s (line %d)\n",	\
			       current, #cond, __LINE__);		\
			return false;					\
		}							\
	} while (0)

/* a segment without data from the peer, as net_rx_trans() passes it */
static void peer_segment(tcpconn_t *c, uint8_t flags, uint32_t seq,
			 uint32_t ack, const unsigned char *opts,
			 unsigned int optlen)
{
	struct mbuf *m = sim_rx_mbuf();
	struct ip_hdr *iphdr;
	struct tcp_hdr *tcphdr;

	mbuf_mark_network_offset(m);
	iphdr = mbuf_put_hdr(m, *iphdr);
	memset(iphdr, 0, sizeof(*iphdr));
	iphdr->version = IPVERSION;
	iphdr->header_len = sizeof(*iphdr) / sizeof(uint32_t);
	iphdr->len = hton16(sizeof(*iphdr) + sizeof(*tcphdr) + optlen);
	iphdr->proto = IPPROTO_TCP;
	iphdr->saddr = hton32(SIM_PEER_IP);
	iphdr->daddr = hton32(SIM_LOCAL_IP);

	tcphdr = mbuf_put_hdr(m, *tcphdr);
	memset(tcphdr, 0, sizeof(*tcphdr));
	tcphdr->sport = hton16(PEER_PORT);
	tcphdr->dport = hton16(c->e.laddr.port);
	tcphdr->seq = hton32(seq);
	tcphdr->ack = hton32(ack);
	tcphdr->off = (sizeof(*tcphdr) + optlen) / sizeof(uint32_t);
	tcphdr->flags = flags;
	tcphdr->win = hton16(UINT16_MAX);
	if (optlen)
		memcpy(mbuf_put(m, optlen), opts, optlen);

	mbuf_pull(m, sizeof(*iphdr));
	tcp_rx_conn(&c->e, m);
}

static tcpconn_t *establish(void)
{
	static const unsigned char opts[] = {
		TCP_OPT_MSS, TCP_OLEN_MSS, PEER_MSS >> 8, PEER_MSS & 0xff,
	};
	struct netaddr laddr = {.ip = 0, .port = 0};
	struct netaddr raddr = {.ip = SIM_PEER_IP, .port = PEER_PORT};
	tcpconn_t *c;

	if (__tcp_dial(laddr, raddr, &c, true, NULL) != -EINPROGRESS)
		return NULL;
	peer_segment(c, TCP_SYN | TCP_ACK, PEER_ISS, c->pcb.iss + 1, opts,
		     sizeof(opts));
	if (c->pcb.state != TCP_STATE_ESTABLISHED || c->pcb.snd_mss != PEER_MSS)
		return NULL;
	return c;
}

static unsigned char data[MAX_LEN], sent[MAX_LEN];

/* one tcp_writev2() of vectors with the lengths <lens>, up to the first
 * negative one */
static bool writev_case(const char *name, const int *lens)
{
	long base_mbufs, base_allocs;
	struct iovec iov[MAX_VECS];
	unsigned int before, i, nr;
	size_t total = 0, pos = 0;
	struct mbuf *m;
	uint32_t seq;
	tcpconn_t *c;

	current = name;
	sim_rcu_quiesce();
	base_mbufs = sim_live_mbufs;
	base_allocs = sim_live_allocs;
	c = establish();
	CHECK(c != NULL);

	for (i = 0; lens[i] >= 0; i++) {
		iov[i].iov_base = data + total;
		iov[i].iov_len = lens[i];
		total += lens[i];
	}
	before = sim_tx_count;
	seq = c->pcb.snd_nxt;
	CHECK(tcp_writev2(c, iov, i, true) == (ssize_t)total);

	nr = sim_tx_count - before;
	printf("SIMULATED: %s: %u segments:", name, nr);
	for (i = before; i < sim_tx_count; i++)
		printf(" %u", sim_tx[i].len);
	printf("\n");
	CHECK(nr == div_up(total, PEER_MSS));
	for (i = before; i < sim_tx_count; i++) {
		CHECK(sim_tx[i].seq == seq + pos);
		CHECK(sim_tx[i].len == MIN(total - pos, PEER_MSS));
		pos += sim_tx[i].len;
	}
	CHECK(pos == total);

	/* the segments wait in the txq for the peer's ACK */
	pos = 0;
	list_for_each(&c->txq, m, link) {
		size_t len = m->seg_end - m->seg_seq;

		CHECK(pos + len <= total);
		CHECK(mbuf_length(m) == sizeof(struct tcp_hdr) + len);
		memcpy(sent + pos, mbuf_data(m) + sizeof(struct tcp_hdr), len);
		pos += len;
	}
	CHECK(pos == total);
	CHECK(!memcmp(sent, data, total));
	peer_segment(c, TCP_ACK, PEER_ISS + 1, seq + total, NULL, 0);
	CHECK(list_empty(&c->txq));

	peer_segment(c, TCP_RST, PEER_ISS + 1, 0, NULL, 0);
	CHECK(c->pcb.state == TCP_STATE_CLOSED);
	tcp_close(c);
	sim_rcu_quiesce();
	CHECK(sim_live_mbufs == base_mbufs);
	CHECK(sim_live_allocs == base_allocs);
	return true;
}

/* a full MSS segment with push=false must leave immediately, not sit in tx_pending */
static bool full_mss_non_push_case(void)
{
	long base_mbufs, base_allocs;
	unsigned int before;
	tcpconn_t *c;
	ssize_t ret;

	current = "full MSS non-push leaves immediately";
	sim_rcu_quiesce();
	base_mbufs = sim_live_mbufs;
	base_allocs = sim_live_allocs;
	c = establish();
	CHECK(c != NULL);

	before = sim_tx_count;
	c->tx_exclusive = true;
	ret = tcp_tx_send(c, data, PEER_MSS, false);
	c->tx_exclusive = false;
	CHECK(ret == PEER_MSS);
	if (c->tx_pending != NULL || sim_tx_count != before + 1) {
		printf("SIMULATED: FAIL %s: full MSS segment stuck in tx_pending (sent=%u)\n",
		       current, sim_tx_count - before);
		peer_segment(c, TCP_RST, PEER_ISS + 1, 0, NULL, 0);
		tcp_close(c);
		sim_rcu_quiesce();
		return false;
	}
	CHECK(sim_tx[before].len == PEER_MSS && !(sim_tx[before].flags & TCP_PUSH));

	peer_segment(c, TCP_ACK, PEER_ISS + 1, c->pcb.snd_nxt, NULL, 0);
	CHECK(list_empty(&c->txq));
	peer_segment(c, TCP_RST, PEER_ISS + 1, 0, NULL, 0);
	tcp_close(c);
	sim_rcu_quiesce();
	CHECK(sim_live_mbufs == base_mbufs);
	CHECK(sim_live_allocs == base_allocs);
	return true;
}

int main(void)
{
	static const struct {
		const char *name;
		int lens[MAX_VECS + 1];
	} cases[] = {
		{"8 and 100 bytes", {8, 100, -1}},
		{"1 and 100 bytes", {1, 100, -1}},
		{"19 and 100 bytes", {19, 100, -1}},
		{"20 and 100 bytes", {20, 100, -1}},
		{"10, 9 and 100 bytes", {10, 9, 100, -1}},
		{"sixteen vectors of 1 byte",
		 {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1}},
		{"8, 0 and 100 bytes", {8, 0, 100, -1}},
		{"8 bytes", {8, -1}},
		{"8 and 4096 bytes", {8, 4096, -1}},
		{"24, 4096 and 24 bytes", {24, 4096, 24, -1}},
		{"a full segment, then 8 and 100 bytes",
		 {PEER_MSS, 8, 100, -1}},
		{"a full segment in two vectors", {8, PEER_MSS - 8, -1}},
		{"a full segment in one vector", {PEER_MSS, -1}},
		{"mss - 20 and 100 bytes", {PEER_MSS - 20, 100, -1}},
		{"mss - 1 and 100 bytes", {PEER_MSS - 1, 100, -1}},
	};
	unsigned int i;
	int failures = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("SIMULATED: Caladan TCP (runtime/net/tcp*.c) on runtime test doubles "
	       "and a scripted peer; no IOKernel, ksched, DPDK or NIC\n");
	sim_init();
	for (i = 0; i < sizeof(data); i++)
		data[i] = (i * 2654435761u) >> 13;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		if (writev_case(cases[i].name, cases[i].lens))
			printf("SIMULATED: PASS %s\n", current);
		else
			failures++;
	}
	if (full_mss_non_push_case())
		printf("SIMULATED: PASS %s\n", current);
	else
		failures++;

	if (sim_warnings) {
		printf("SIMULATED: FAIL %d runtime warnings\n", sim_warnings);
		failures++;
	}
	if (failures) {
		printf("SIMULATED: %d Caladan writev segment cases failed\n",
		       failures);
		return 1;
	}
	printf("SIMULATED: all Caladan writev segment cases passed\n");
	return 0;
}
