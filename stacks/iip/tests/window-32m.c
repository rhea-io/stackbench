/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 * The storage server's (SPDK) receive buffer of 32 MiB: all of it is offered,
 * every byte up to the highest edge ever offered is taken, and none beyond.
 * After a gap a reply uses the client's window to its last byte, and no more.
 */
#include <stdint.h>
#define BUFFER (32U << 20)
#define IIP_OPS_TCP_CONN_INIT() do { conn_id->buf.capacity = BUFFER; } while (0)
#include "fault-engine.h"

#define FIRST 101U /* the client's first byte */
#define BASE 1000U /* the server's */
#define SEGMENT 1447U /* odd: the free room is no multiple of any unit */

static uint32_t edge; /* highest one offered, from the client's first byte */
static uint8_t scale; /* as the SYN-ACK tells the client */

static void on_wire(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned len)
{
	(void)f, (void)len;
	for (unsigned i = 20; tcp[13] & II_TCP_FLAG_SYN && i < 20 + opt_len && tcp[i]; i += tcp[i] == 1 ? 1 : tcp[i + 1])
		if (tcp[i] == 3)
			scale = tcp[i + 2];
	uint32_t end = ii_ntohl(ii_read_uint32(tcp + 8)) - FIRST + ((uint32_t)ii_ntohs(ii_read_uint16(tcp + 14)) << scale);
	if (!(tcp[13] & (II_TCP_FLAG_SYN | II_TCP_FLAG_RST)) && end > edge)
		edge = end;
}

static void client_sends(uint32_t len)
{
	static const uint8_t bytes[SEGMENT];
	input(segment_at(12345, II_TCP_FLAG_ACK, FIRST + delivered, BASE, UINT16_MAX, NULL, 0, bytes, len));
}

static int check_receive(void)
{
	on_tx = on_wire;
	start_ws(BASE, false, 10);
	client_sends(1);
	poll_frames(NULL, 0);
	uint32_t offered = edge;
	while (delivered < BUFFER - 5) { /* less than one unit stays free */
		uint32_t left = BUFFER - 5 - delivered, len = left < SEGMENT ? left : SEGMENT, before = delivered;
		client_sends(len);
		if (delivered != before + len)
			break;
	}
	uint32_t taken = delivered;
	client_sends(100);
	printf("%u bytes offered at first: %u taken, then %u of 100 sent into the last 5\n", offered, taken, delivered - taken);
	int failed = offered != BUFFER || delivered != BUFFER;
	on_tx = NULL;
	finish();
	return failed;
}

/* An ACK with the segment at left reported as received beyond a gap. */
static void client_acks(uint32_t ack, uint32_t left, uint16_t window)
{
	uint8_t opts[12] = {5, 10};
	ii_write_uint32(opts + 2, ii_htonl(left));
	ii_write_uint32(opts + 6, ii_htonl(left + 1320));
	input(segment(II_TCP_FLAG_ACK, ack, window, opts, sizeof(opts), ""));
}

static int check_send(void)
{
	/* Four segments, the first and the third late. When the first is there,
	 * the window has room for the last two and 801 bytes of the next. */
	const uint32_t window = 2 * 1320 + 801;
	start(BASE, false);
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	for (unsigned i = 0; i < 4; i++)
		send_bytes(1320);
	poll_frames(NULL, 0);
	client_acks(BASE, BASE + 1320, UINT16_MAX);
	send_bytes(1320);
	client_acks(BASE + 2640, BASE + 3960, window);
	uint32_t under_way = conn->sent_seq - conn->acked_seq;
	printf("After a gap: %u bytes under way in a window of %u\n", under_way, window);
	finish();
	return under_way != window;
}

int main(void)
{
	int failed = check_receive() | check_send();
	if (failed) fprintf(stderr, "window-32m: not all of 32 MiB offered or taken, or the client's window not kept\n");
	return failed;
}
