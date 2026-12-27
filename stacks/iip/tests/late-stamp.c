/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 * Time stamps of data that waits while iip's clock goes on (every 200 ms).
 * The client keeps to RFC 7323: it drops a segment whose stamp is older than
 * its reference, which moves with each segment at or below its last ACK.
 */
#include "fault-engine.h"

#define BASE 1000U /* the server's first byte */
#define FIRST 101U /* the client's */

static uint32_t recent, clock_ms, taken, asked; /* the client's reference and clock, bytes it has and has sent */
static unsigned dropped, late, echo, segments;
static bool closed; /* no room: the client answers a probe, but takes nothing */

static void on_wire(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned len)
{
	(void)f;
	for (unsigned i = 20; i < 20 + opt_len && tcp[i]; i += tcp[i] == 1 ? 1 : tcp[i + 1]) {
		if (tcp[i] != 8)
			continue;
		uint32_t stamp = ii_ntohl(ii_read_uint32(tcp + i + 2)), seq = ii_ntohl(ii_read_uint32(tcp + 4)) - BASE;
		if (tcp[13] & II_TCP_FLAG_SYN) {
			recent = stamp;
			return;
		}
		late += stamp != engine.tcp.pkt_ts;
		echo += ii_ntohl(ii_read_uint32(tcp + i + 6)) != conn->ts;
		if ((int32_t)(stamp - recent) < 0) {
			dropped++;
			return;
		}
		if (seq <= taken)
			recent = stamp;
		segments += !!len;
		if (seq == taken && !closed)
			taken += len;
		return;
	}
}

/* An ACK for all the client has, with len new bytes and room for window. */
static struct frame *client(uint32_t len, uint16_t window)
{
	static const uint8_t bytes[100];
	uint8_t opts[12] = {8, 10};
	ii_write_uint32(opts + 2, ii_htonl(++clock_ms));
	ii_write_uint32(opts + 6, ii_htonl(recent));
	opts[10] = opts[11] = 1;
	asked += len;
	closed = !window;
	return segment_at(12345, II_TCP_FLAG_ACK, FIRST + asked - len, BASE + taken, window, opts, sizeof(opts), bytes, len);
}

static void begin(void)
{
	clock_ms = 1; /* the SYN's stamp */
	taken = asked = dropped = late = echo = segments = 0;
	on_tx = on_wire;
	start(BASE, true);
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	input(client(0, UINT16_MAX));
}

static int result(const char *what, uint32_t want)
{
	int failed = taken != want || dropped || late || echo;
	printf("%s: the client has %u of %u bytes, dropped %u; left with an old stamp %u, an old echo %u\n",
		what, taken, want, dropped, late, echo);
	on_tx = NULL;
	finish();
	return failed;
}

int main(void)
{
	/* A reply is handed over, the clock goes on, and a request's ACK leaves first. */
	begin();
	send_bytes(100);
	send_bytes(100);
	engine.now_ms += 200;
	struct frame *requests[] = {client(100, UINT16_MAX), client(100, UINT16_MAX)};
	poll_frames(requests, 2);
	poll_frames(NULL, 0);
	int failed = result("Replies that wait for their turn", 200);

	/* The client's window ends inside a reply: its rest leaves after the clock's step. */
	begin();
	input(client(0, 900));
	send_bytes(1300);
	poll_frames(NULL, 0);
	REQUIRE(taken == 900);
	engine.now_ms += 200;
	input(client(100, UINT16_MAX));
	failed |= result("A reply sent in two parts", 1300);

	/* The window is closed: iip asks with one byte, then sends the reply. */
	begin();
	input(client(0, 0));
	send_bytes(100);
	input(client(100, 0));
	for (unsigned ms = 0; ms < 61000 && !segments; ms += 200) { /* up to 60 s */
		engine.now_ms += 200;
		poll_frames(NULL, 0);
	}
	REQUIRE(segments == 1 && !taken);
	input(client(0, UINT16_MAX));
	poll_frames(NULL, 0);
	failed |= result("A reply that waits for the client's window", 100);
	if (failed) fprintf(stderr, "late-stamp: data left with the time stamp of its hand-over\n");
	return failed;
}
