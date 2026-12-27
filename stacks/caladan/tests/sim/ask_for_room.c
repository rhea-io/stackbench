/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * SIMULATED test: Caladan asks a client for room as soon as a write has used up
 * the client's window, though the application waits for POLLOUT and writes
 * nothing more. The one ACK that opens the window again is lost. It runs this
 * tree's runtime/net/tcp.c, tcp_in.c and tcp_out.c on the doubles of runtime.c
 * (no IOKernel, ksched or NIC).
 *
 * Build & run:
 *   gcc -std=gnu11 -O1 -g -Wall -D_GNU_SOURCE -DDEBUG [-DNETSTACKBENCH_FIXED] \
 *     -m64 -mxsavec -mxsave -mfsgsbase -mssse3 -Istacks/caladan/inc \
 *     -Istacks/caladan/runtime -Istacks/caladan/runtime/net \
 *     stacks/caladan/runtime/net/tcp_{in,out,debug}.c \
 *     stacks/caladan/net/netdump.c stacks/caladan/base/list.c \
 *     stacks/caladan/tests/sim/{runtime,ask_for_room}.c -o ask_for_room && ./ask_for_room
 */

#include "tcp.c"

#include <stdio.h>

#include "sim.h"

#define TOTAL	2500	/* the answer: a header of 24 bytes and its data */

static unsigned int events;
static unsigned char answer[TOTAL];
static int failures;

#define CHECK(cond, ...) do {				\
	if (!(cond)) {					\
		printf("SIMULATED: FAIL " __VA_ARGS__);	\
		failures++;				\
	}						\
} while (0)

static void on_set(unsigned long data, unsigned int mask) { events |= mask; }
static void on_clear(unsigned long data, unsigned int mask) { events &= ~mask; }

/* the client acknowledges @ack and offers @win bytes from there */
static void client(tcpconn_t *c, uint8_t flags, uint32_t seq, uint32_t ack, uint16_t win)
{
	struct mbuf *m = sim_rx_mbuf();
	struct ip_hdr *iphdr;
	struct tcp_hdr *tcphdr;

	mbuf_mark_network_offset(m);
	iphdr = mbuf_put_hdr(m, *iphdr);
	memset(iphdr, 0, sizeof(*iphdr));
	iphdr->len = hton16(sizeof(*iphdr) + sizeof(*tcphdr));
	tcphdr = mbuf_put_hdr(m, *tcphdr);
	memset(tcphdr, 0, sizeof(*tcphdr));
	tcphdr->seq = hton32(seq);
	tcphdr->ack = hton32(ack);
	tcphdr->off = 5;
	tcphdr->flags = flags;
	tcphdr->win = hton16(win);
	mbuf_pull(m, sizeof(*iphdr));
	tcp_rx_conn(&c->e, m);
}

/* the TCP worker for @ms; returns how often Caladan asked for room */
static int asked(tcpconn_t *c, int ms)
{
	unsigned int first = sim_tx_count;

	for (; ms > 0; ms -= 10) {
		sim_advance(10 * ONE_MS);
		if (c->next_timeout <= microtime())
			tcp_handle_timeouts(c, microtime());
	}
	return sim_tx_count - first;
}

/* the server writes the first @size bytes of its answer at once */
static void run(uint16_t win, int size)
{
	struct netaddr laddr = { 0 }, raddr = { .ip = SIM_PEER_IP, .port = 1234 };
	struct iovec iov[] = { { answer, 24 }, { answer + 24, size - 24 } };
	unsigned int i, len = 0;
	uint32_t first;
	tcpconn_t *c;
	int n;

	sim_tx_count = 0;
	BUG_ON(tcp_dial_nonblocking(laddr, raddr, &c) != -EINPROGRESS);
	first = c->pcb.snd_nxt;
	client(c, TCP_SYN | TCP_ACK, 999, first, win);
	tcp_poll_install_cb(c, on_set, on_clear, 0);
	sim_tx_count = 0;

	/* the write uses up the client's window, and the client gets what was sent */
	BUG_ON(tcp_writev2(c, iov, 2, true) != win);
	CHECK(!(events & POLLOUT), "window %u: POLLOUT with the window used up\n", win);
	for (i = 0; i < sim_tx_count; i++)
		len += sim_tx[i].len;
	if (len)
		client(c, TCP_ACK, 1000, first + len, win - len);
	len = 0;
	n = asked(c, 280);
	CHECK(!n, "window %u: Caladan asked for room %d times in the first 280 ms\n", win, n);
	n = asked(c, 60000);
	CHECK(n > 0, "window %u: Caladan did not ask for room in 60 s\n", win);
	for (i = sim_tx_count - n; i < sim_tx_count; i++)
		BUG_ON(sim_tx[i].len || sim_tx[i].seq != c->pcb.snd_una - 1);

	/* the client answers: there is room */
	client(c, TCP_ACK, 1000, c->pcb.snd_una, 4000);
	CHECK(events & POLLOUT, "window %u: no POLLOUT after the client made room\n", win);
	n = asked(c, 60000);
	CHECK(!n, "window %u: Caladan asked for room %d times after there was some\n", win, n);
	BUG_ON(tcp_write2(c, answer + win, TOTAL - win, true) != TOTAL - win);
	for (i = 0; i < sim_tx_count; i++) {
		if (!sim_tx[i].len)
			continue;
		CHECK(sim_tx[i].seq == first + len &&
		      !memcmp(sim_tx[i].data, answer + len, sim_tx[i].len),
		      "window %u: wrong bytes after %u\n", win, len);
		len += sim_tx[i].len;
	}
	CHECK(len == TOTAL, "window %u: %u of %u bytes sent\n", win, len, TOTAL);

	tcp_abort(c);
	tcp_close(c);
	sim_rcu_quiesce();
}

int main(void)
{
	sim_init();
	for (int i = 0; i < TOTAL; i++)
		answer[i] = i * 2654435761u >> 13;
	run(2000, TOTAL);	/* a segment, and the rest held back */
	run(1000, TOTAL);	/* all of it held back: nothing is under way */
	run(1500, 1500);	/* the write just fits: nothing is held back */
	CHECK(!sim_live_mbufs && !sim_live_allocs && !sim_warnings, "%ld mbufs left\n", sim_live_mbufs);
	printf("SIMULATED: %d checks of asking for room failed\n", failures);
	return failures != 0;
}
