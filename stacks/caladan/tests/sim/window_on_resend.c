/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * SIMULATED test: Caladan never sends beyond the window that the client offers.
 * A request of the client gets lost, a later ACK arrives, and the client sends
 * the request again. That packet has an older sequence number than the ACK, but
 * it acknowledges more and says that the client hasn't read yet: the end of the
 * window stays where it was. It runs this tree's runtime/net/tcp.c, tcp_in.c
 * and tcp_out.c on the doubles of runtime.c (no IOKernel, ksched or NIC); build
 * it as ask_for_room.c.
 */

#include "tcp.c"

#include <stdio.h>

#include "sim.h"

#define WINDOW	4000	/* what the client offers and doesn't read */
#define REQUEST	100
#define TOTAL	6000

static unsigned char answer[TOTAL];
static int failures;

#define CHECK(cond, ...) do {				\
	if (!(cond)) {					\
		printf("SIMULATED: FAIL " __VA_ARGS__);	\
		failures++;				\
	}						\
} while (0)

/* the client sends @len bytes, acknowledges @ack and offers @win from there */
static void client(tcpconn_t *c, uint8_t flags, uint32_t seq, uint32_t ack,
		   uint16_t win, unsigned int len)
{
	struct mbuf *m = sim_rx_mbuf();
	struct ip_hdr *iphdr;
	struct tcp_hdr *tcphdr;

	mbuf_mark_network_offset(m);
	iphdr = mbuf_put_hdr(m, *iphdr);
	memset(iphdr, 0, sizeof(*iphdr));
	iphdr->len = hton16(sizeof(*iphdr) + sizeof(*tcphdr) + len);
	tcphdr = mbuf_put_hdr(m, *tcphdr);
	memset(tcphdr, 0, sizeof(*tcphdr));
	tcphdr->seq = hton32(seq);
	tcphdr->ack = hton32(ack);
	tcphdr->off = 5;
	tcphdr->flags = flags;
	tcphdr->win = hton16(win);
	memset(mbuf_put(m, len), 0, len);
	mbuf_pull(m, sizeof(*iphdr));
	tcp_rx_conn(&c->e, m);
}

/* the server has written @before bytes when the request comes again */
static void run(int before)
{
	struct netaddr laddr = { 0 }, raddr = { .ip = SIM_PEER_IP, .port = 1234 };
	unsigned int i, len = 0, end = 0;
	uint32_t first;
	tcpconn_t *c;

	BUG_ON(tcp_dial_nonblocking(laddr, raddr, &c) != -EINPROGRESS);
	first = c->pcb.snd_nxt;
	client(c, TCP_SYN | TCP_ACK, 999, first, WINDOW, 0);
	sim_tx_count = 0;

	BUG_ON(tcp_write2(c, answer, before, true) != before);
	/* 1000 to 1100, the request, is lost */
	client(c, TCP_ACK, 1000 + REQUEST, first + 1000, WINDOW - 1000, 0);
	client(c, TCP_ACK | TCP_PUSH, 1000, first + 2000, WINDOW - 2000, REQUEST);
	tcp_write2(c, answer + before, TOTAL - before, true);
	for (i = 0; i < sim_tx_count; i++)
		if (sim_tx[i].len)
			end = sim_tx[i].seq + sim_tx[i].len - first;
	CHECK(end == WINDOW, "%d bytes written before: Caladan sent up to byte %u, the window ends at %u\n",
	      before, end, WINDOW);

	/* the client has read everything */
	client(c, TCP_ACK, 1000 + REQUEST, c->pcb.snd_nxt, WINDOW, 0);
	if (end < TOTAL)
		BUG_ON(tcp_write2(c, answer + end, TOTAL - end, true) != TOTAL - end);
	for (i = 0; i < sim_tx_count; i++) {
		if (!sim_tx[i].len)
			continue;
		CHECK(sim_tx[i].seq == first + len &&
		      !memcmp(sim_tx[i].data, answer + len, sim_tx[i].len),
		      "%d bytes written before: wrong bytes after %u\n", before, len);
		len += sim_tx[i].len;
	}
	CHECK(len == TOTAL, "%d bytes written before: %u of %u bytes sent\n", before, len, TOTAL);

	tcp_abort(c);
	tcp_close(c);
	sim_rcu_quiesce();
}

int main(void)
{
	sim_init();
	for (int i = 0; i < TOTAL; i++)
		answer[i] = i * 2654435761u >> 13;
	run(2000);	/* there is room: tcp_rx_conn() alone handles the request */
	run(WINDOW);	/* there is none: __tcp_rx_conn() does */
	CHECK(!sim_live_mbufs && !sim_live_allocs && !sim_warnings, "%ld mbufs left\n", sim_live_mbufs);
	printf("SIMULATED: %d checks of the window on a packet sent again failed\n", failures);
	return failures != 0;
}
