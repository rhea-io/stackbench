/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 * A client loses a segment, sends more behind it, and its clock for the time
 * stamps goes on before it sends the lost one again. The segments that wait
 * behind the gap were checked when they arrived (RFC 7323 5.3): they are taken
 * although their stamps are older than that of the resent one, and the stamp
 * that goes back to the client stays the newest. An old duplicate that arrives
 * is still refused, with a gap open and without one.
 */
#include "fault-engine.h"

#define FIRST 101U /* the client's first byte */
#define BASE 1000U /* the server's */
#define LEN 100U

static uint32_t acked, echo; /* as the last segment to the client says */
static bool back;            /* the stamp that iip returns went back */

static void on_wire(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned len)
{
	(void)f, (void)len;
	acked = ii_ntohl(ii_read_uint32(tcp + 8)) - FIRST;
	for (unsigned i = 20; i < 20 + opt_len && tcp[i]; i += tcp[i] == 1 ? 1 : tcp[i + 1])
		if (tcp[i] == 8) {
			uint32_t e = ii_ntohl(ii_read_uint32(tcp + i + 6));
			back |= (int32_t)(e - echo) < 0;
			echo = e;
		}
}

/* The client's segment number n with this time stamp. */
static void client(unsigned n, uint32_t stamp)
{
	static const uint8_t bytes[LEN];
	uint8_t opts[12] = {1, 1, 8, 10};
	ii_write_uint32(opts + 4, ii_htonl(stamp));
	input(segment_at(12345, II_TCP_FLAG_ACK, FIRST + n * LEN, BASE, UINT16_MAX, opts, sizeof(opts), bytes, LEN));
	engine.now_ms++;
	poll_frames(NULL, 0);
}

static int check(const char *what, bool closing, bool old)
{
	on_tx = NULL;
	start(BASE, true);
	on_tx = on_wire;
	acked = echo = back = 0;
	client(0, 10);
	if (closing)
		REQUIRE(!iip_tcp_close(&engine, conn, &engine));
	client(2, 11);
	client(3, 12);
	if (old)
		client(4, 9); /* older than the last one taken: refused, though in the window */
	client(1, 20);
	if (old)
		client(4, 19); /* the same with the gap filled */
	printf("%s: %u of 4 segments taken, acknowledged %u, returned stamp %u%s\n",
		what, delivered / LEN, acked / LEN, echo, back ? ", which went back" : "");
	return delivered != 4 * LEN || acked != 4 * LEN || echo != 20 || back;
}

int main(void)
{
	int failed = check("Two segments behind a gap", false, false);
	failed |= check("The same, and an old duplicate twice", false, true);
	failed |= check("The same after the server's end", true, false);
	if (failed) fprintf(stderr, "queued-stamp: segments behind a gap were checked again, or an old one was taken\n");
	return failed;
}
