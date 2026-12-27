/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * SIMULATED test of 32 MiB buffers, for a storage server: 32 MiB are under way
 * each way on one connection, and every byte is compared. The window is offered
 * in units of 1,024 bytes, so its right edge moves back by up to 1,023 bytes
 * now and then. Every byte up to the highest edge ever offered must be accepted
 * all the same (RFC 7323, section 2.4). It runs this tree's runtime/net/tcp.c,
 * tcp_in.c and tcp_out.c on the doubles of runtime.c (no IOKernel, ksched or
 * NIC); build it as ask_for_room.c, without -DDEBUG, which walks long lists.
 */

#include "tcp.c"

#include <stdio.h>

#include "sim.h"

#define SIZE	(32u << 20)
#define STEP	(1u << 20)
#define ISS	0xffff0000u	/* the client's sequence numbers wrap early on */

static unsigned char buf[STEP];
static uint32_t sent, got;	/* bytes the client has sent and received */
static uint32_t edge, highest;	/* the right edge offered, now and at most */
static uint32_t acked, back;
static int failures;

#define CHECK(cond, ...) do {				\
	if (!(cond)) {					\
		printf("SIMULATED: FAIL " __VA_ARGS__);	\
		failures++;				\
	}						\
} while (0)

static unsigned char pattern(uint32_t off)
{
	return off * 2654435761u >> 13;
}

static struct mbuf *segment(uint8_t flags, uint32_t seq, uint32_t ack, unsigned int len)
{
	static const unsigned char opts[] = {
		TCP_OPT_MSS, TCP_OLEN_MSS, 1460 >> 8, 1460 & 0xff,
		TCP_OPT_NOP, TCP_OPT_WSCALE, TCP_OLEN_WSCALE, 10,
	};
	unsigned int optlen = flags & TCP_SYN ? sizeof(opts) : 0;
	struct mbuf *m = sim_rx_mbuf();
	struct ip_hdr *iphdr;
	struct tcp_hdr *tcphdr;
	unsigned char *p;

	mbuf_mark_network_offset(m);
	iphdr = mbuf_put_hdr(m, *iphdr);
	memset(iphdr, 0, sizeof(*iphdr));
	iphdr->len = hton16(sizeof(*iphdr) + sizeof(*tcphdr) + optlen + len);
	iphdr->saddr = hton32(SIM_PEER_IP);
	iphdr->daddr = hton32(SIM_LOCAL_IP);
	tcphdr = mbuf_put_hdr(m, *tcphdr);
	memset(tcphdr, 0, sizeof(*tcphdr));
	tcphdr->seq = hton32(seq);
	tcphdr->ack = hton32(ack);
	tcphdr->off = (sizeof(*tcphdr) + optlen) / 4;
	tcphdr->flags = flags;
	tcphdr->win = hton16(SIZE >> 10);
	memcpy(mbuf_put(m, optlen), opts, optlen);
	p = mbuf_put(m, len);
	for (unsigned int i = 0; i < len; i++)
		p[i] = pattern(sent + i);
	mbuf_pull(m, sizeof(*iphdr));
	return m;
}

/* the client looks at what Caladan has sent */
static void look(tcpconn_t *c)
{
	for (unsigned int i = 0; i < sim_tx_count; i++) {
		struct sim_seg *s = &sim_tx[i];

		acked = s->ack - ISS - 1;
		edge = acked + (s->win << (s->flags & TCP_SYN ? 0 : 10));
		highest = MAX(highest, edge);
		back = MAX(back, highest - edge);
		if (s->len)
			CHECK(s->seq == c->pcb.iss + 1 + got, "a gap in the answer after %u bytes\n", got);
		for (unsigned int j = 0; j < s->len; j++, got++)
			if (s->data[j] != pattern(got))
				CHECK(false, "byte %u of the answer is wrong\n", got);
	}
	sim_tx_count = 0;
}

/* the client sends all that was ever offered; each segment is acknowledged */
static void fill(tcpconn_t *c, unsigned int size)
{
	unsigned int len;

	while ((len = MIN(size, highest - sent))) {
		tcp_rx_conn(&c->e, segment(TCP_ACK, ISS + 1 + sent, c->pcb.snd_una, len));
		sent += len;
		BUG_ON(tcp_tx_ack(c));
		look(c);
		if (acked != sent) {
			CHECK(false, "%u bytes of %u inside the offered window were accepted\n", acked, sent);
			return;
		}
	}
}

static void run(unsigned int size)
{
	uint32_t read = 0, i;
	struct mbuf *syn;
	tcpconn_t *c;
	ssize_t n;

	sent = got = edge = highest = back = 0;
	syn = segment(TCP_SYN, ISS, 0, 0);
	c = tcp_rx_listener(syn);
	mbuf_free(syn);
	look(c);
	tcp_rx_conn(&c->e, segment(TCP_ACK, ISS + 1, c->pcb.iss + 1, 0));
	BUG_ON(tcp_tx_ack(c));
	look(c);

	fill(c, size);
	CHECK(sent > SIZE - 1024, "the window closed after %u of %u bytes\n", sent, SIZE);
	CHECK(back && back < 1024, "the edge moved back by %u bytes\n", back);

	/* the server's 32 MiB, with the client's still unread */
	while (got < SIZE) {
		for (i = 0; i < STEP; i++)
			buf[i] = pattern(got + i);
		n = tcp_write2(c, buf, STEP, true);
		CHECK(n == STEP, "a write returned %zd\n", n);
		look(c);
		if (n != STEP)
			break;
	}
	n = tcp_write2(c, buf, 1, true);
	CHECK(n == -EAGAIN, "a write beyond the client's window returned %zd\n", n);
	tcp_rx_conn(&c->e, segment(TCP_ACK, ISS + 1 + sent, c->pcb.snd_nxt, 0));

	while (read < sent && (n = tcp_read2(c, buf, STEP, false, true)) > 0) {
		for (i = 0; i < n; i++, read++)
			if (buf[i] != pattern(read))
				CHECK(false, "byte %u of the request is wrong\n", read);
		look(c);
	}
	CHECK(read == sent, "%u of %u bytes read\n", read, sent);
	CHECK(highest > sent + SIZE / 2, "the window did not open again: %u bytes\n", highest - sent);

	tcp_abort(c);
	tcp_close(c);
	sim_tx_count = 0;
	sim_rcu_quiesce();
}

int main(void)
{
	sim_init();
	tcp_set_default_window(SIZE);
	run(1460);
	run(1448);
	run(1000);
	CHECK(!sim_live_mbufs && !sim_live_allocs && !sim_warnings, "%ld mbufs left\n", sim_live_mbufs);
	printf("SIMULATED: %d checks of 32 MiB each way failed\n", failures);
	return failures != 0;
}
