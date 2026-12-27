/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 * A web server (h2o) in overload: requests come faster than they are answered,
 * up to 1,024 open on one connection. Of 68 to 76 bytes each, by the length of
 * the server's address, they are more than its receive buffer of 64 KiB takes.
 * The server answers what it has read, one segment a reply, before it reads
 * again. Nothing is lost on the link.
 */
#include "fault-engine.h"

#define REPLY 250U
#define OPEN 1024U
#define TOTAL 8192U
#define BUFFER 65536U
#define SEGMENT 1448U
#define FIRST 101U /* the client's first byte */
#define BASE 1000U /* the server's */

static struct client {
	uint32_t asked, una, nxt, wnd, got, refused; /* bytes; refused: offered by the window and not taken */
	unsigned waits, closed;
	bool ack;
} client, seen; /* on_wire() fills client, which sends by what it has seen: the frames of the step before */

static void on_wire(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned len)
{
	(void)f, (void)opt_len;
	uint32_t ack = ii_ntohl(ii_read_uint32(tcp + 8)) - FIRST;
	if (!(tcp[13] & II_TCP_FLAG_ACK) || tcp[13] & (II_TCP_FLAG_SYN | II_TCP_FLAG_RST))
		return;
	if ((int32_t)(ack - client.una) >= 0) {
		client.una = ack;
		client.wnd = (uint32_t)ii_ntohs(ii_read_uint16(tcp + 14)) << 7;
		client.closed += !client.wnd;
	}
	if (len) {
		uint32_t off = ii_ntohl(ii_read_uint32(tcp + 4)) - BASE;
		if (off == client.got)
			client.got += len;
		client.ack = true;
	}
}

static void client_segment(uint32_t off, uint32_t len)
{
	static const uint8_t bytes[SEGMENT];
	seen.ack = false;
	input(segment_at(12345, II_TCP_FLAG_ACK, FIRST + off, BASE + seen.got, 64, NULL, 0, bytes, len));
}

/* What the window takes: whole segments, or all there is. */
static void client_send(void)
{
	for (;;) {
		uint32_t left = client.asked - client.nxt, flight = client.nxt - seen.una;
		uint32_t room = seen.wnd > flight ? seen.wnd - flight : 0;
		if (!left || (room < left && room < SEGMENT))
			break;
		uint32_t len = left < SEGMENT ? left : SEGMENT, before = delivered;
		client.nxt += len;
		client_segment(client.nxt - len, len);
		client.refused += len - (delivered - before);
	}
	if (seen.ack)
		client_segment(client.nxt, 0);
}

static int check(uint32_t request)
{
	const uint8_t syn[] = {2, 4, 5, 180, 4, 2, 3, 3, 10, 1, 1, 1};
	uint32_t read = 0, replies = 0;
	on_tx = on_wire;
	start_opts(BASE, syn, sizeof(syn), 64);
	conn->buf.capacity = BUFFER;
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	client = (struct client){ .wnd = BUFFER };
	for (unsigned step = 0, quiet = 0; client.got < TOTAL * REPLY && !close_count && client.waits < 100; step++) {
		uint32_t moved = client.got + client.una;
		seen = client;
		client.ack = false;
		for (unsigned i = 0; i < 16 && client.asked < TOTAL * request
				&& client.asked / request - seen.got / REPLY < OPEN; i++) {
			client.asked += request;
			client_send();
		}
		client_send();
		if (read < (replies + 1) * request && delivered > read) {
			REQUIRE(!iip_tcp_rxbuf_consumed(&engine, conn, delivered - read, &engine));
			read = delivered;
		}
		while (!close_count && read >= (replies + 1) * request && ii_pb_ring_num_used(&conn->tx_ring)
				+ ii_pb_ring_num_used(&conn->sent_ring) < II_CONF_TCP_RING_SLOT_LEN - 1) {
			send_bytes(REPLY);
			replies++;
		}
		poll_frames(NULL, 0);
		engine.now_ms += step % 50 == 0;
		if (moved != client.got + client.una)
			quiet = 0;
		else if (++quiet == 200 * 50) { /* the client's timer: the oldest segment, or a byte to ask for room */
			uint32_t flight = client.nxt - client.una;
			quiet = 0;
			client.waits++;
			client_segment(client.una, flight ? (flight < SEGMENT ? flight : SEGMENT) : client.asked > client.nxt);
		}
	}
	printf("%u open requests of %u bytes: %u of %u answered, window closed %u times, %u offered bytes refused, "
		"%u timer waits of the client, connection closed %u\n", OPEN, request, client.got / REPLY, TOTAL,
		client.closed, client.refused, client.waits, close_count);
	int failed = client.got < TOTAL * REPLY || client.waits || client.refused;
	if (!failed)
		finish();
	return failed;
}

/* Beyond the free room nothing is taken. */
static int check_beyond(void)
{
	static const uint8_t bytes[SEGMENT];
	start(BASE, false);
	conn->buf.capacity = 2048;
	for (unsigned i = 0; i < 2; i++)
		input(segment_at(12345, II_TCP_FLAG_ACK, FIRST + i * SEGMENT, BASE, 64, NULL, 0, bytes, SEGMENT));
	printf("%u bytes sent into 2048 free ones: %u taken\n", 2 * SEGMENT, delivered);
	int failed = delivered != 2048 || conn->buf.used != 2048;
	finish();
	return failed;
}

int main(void)
{
	int failed = check_beyond();
	for (uint32_t request = 68; request <= 76; request++)
		failed |= check(request);
	if (failed) fprintf(stderr, "full-window: bytes the window had offered were refused, or their ACKs\n");
	return failed;
}
