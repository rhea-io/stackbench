/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 * A 128 KiB answer of the storage server (SPDK) to a client that offers its
 * window as ours does: 64 KiB in units of 1,024 bytes, so it ends inside a
 * segment, a smaller window as long as nothing is read, and news of a read
 * only if that doubles it, once. Every byte is compared at the client: without
 * loss, and with every single segment, ACK or pair of close segments lost.
 */
#include "fault-engine.h"

#define TOTAL 131072U
#define WINDOW 65536U
#define SEGMENT 1320U
#define QUEUE 256
#define BASE 1000U

struct loss {
	unsigned segment[2]; /* the n-th data segment on the wire, from 1; 0: none */
	unsigned ack;        /* the n-th ACK of the peer */
	bool reopen;         /* the first ACK that opens a window of 0 */
	bool news;           /* after the lost segment the first ACK that only tells of a read */
	unsigned pause;      /* reads each segment up to this one, then only when all is quiet */
	bool swap_acks;      /* each second ACK overtakes the one before it */
};

static struct peer {
	struct loss loss;
	uint32_t queued, next, read, top, taken, right; /* offsets in the answer; right: the highest edge offered */
	uint8_t data[TOTAL];
	bool got[TOTAL];
	struct { uint32_t off; unsigned len; uint8_t bytes[1460]; } wire[QUEUE];
	struct frame *acks[QUEUE];
	unsigned wires, ack_cnt;
	unsigned segments, sent_acks, received, window, beyond, waits;
	bool closed, part, reopened, news;
} peer;

static uint8_t pattern(uint32_t off) { return (uint8_t)(off * 31U + (off >> 8) * 17U + 0x5aU); }

static void on_wire(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned len)
{
	if (!len)
		return;
	uint32_t off = ii_ntohl(ii_read_uint32(tcp + 4)) - BASE;
	if (off + len > peer.right && (len > 1 || off > peer.right)) /* a probe may ask for the next byte */
		peer.beyond++;
	peer.segments++;
	if (peer.segments == peer.loss.segment[0] || peer.segments == peer.loss.segment[1])
		return;
	REQUIRE(peer.wires < QUEUE && off + len <= TOTAL);
	peer.wire[peer.wires].off = off;
	peer.wire[peer.wires].len = len;
	memcpy(peer.wire[peer.wires++].bytes, f->bytes + 54 + opt_len, len);
}

/* In units of 1,024 bytes; a segment held counts as 1,448 bytes. */
static uint32_t peer_window(void)
{
	uint32_t old = peer.right - peer.next, held = (peer.taken - peer.read + SEGMENT - 1) / SEGMENT * 1448;
	uint32_t room = (held < WINDOW ? WINDOW - held : 0) >> 10;
	if (room <= old >> 10)
		return old >> 10;
	return room * 1024 - old >= 1448 ? room : (old + 1023) >> 10;
}

/* [l, r) is a duplicate just received (RFC 2883), at the run that holds the newest bytes. */
static void peer_ack(uint32_t l, uint32_t r, uint32_t newest)
{
	uint32_t edges[8], window = peer_window();
	bool reopens = !peer.window && window && !peer.reopened;
	unsigned n = 0;
	uint8_t opts[36] = {1, 1, 5};
	if (l < r) {
		edges[n++] = l;
		edges[n++] = r;
	}
	/* The newest run first, then the others (RFC 2018). */
	for (int others = 0; others < 2; others++)
		for (uint32_t a = peer.next, b; a < peer.top && n < 8; a = b + 1) {
			for (b = a; b < peer.top && peer.got[b]; b++) ;
			if (a < b && (newest >= a && newest < b) != others) {
				edges[n++] = a;
				edges[n++] = b;
			}
		}
	peer.window = window;
	if (peer.next + window * 1024 > peer.right)
		peer.right = peer.next + window * 1024;
	peer.closed |= !window;
	peer.part |= window * 1024 < SEGMENT;
	peer.reopened |= reopens;
	opts[3] = 2 + n * 4;
	for (unsigned i = 0; i < n; i++)
		ii_write_uint32(opts + 4 + i * 4, ii_htonl(BASE + edges[i]));
	if (++peer.sent_acks == peer.loss.ack || (reopens && peer.loss.reopen))
		return;
	if (peer.news && peer.loss.news && peer.segments >= peer.loss.segment[0]) {
		peer.loss.news = false;
		return;
	}
	REQUIRE(peer.ack_cnt < QUEUE);
	peer.acks[peer.ack_cnt++] = segment(II_TCP_FLAG_ACK, BASE + peer.next, window,
		opts, n ? 4 + n * 4 : 0, "");
}

/* The application reads all there is; the client tells so only if that doubles the window. */
static bool peer_read(void)
{
	uint32_t old = peer.right - peer.next;
	peer.read = peer.next;
	if (old > WINDOW / 2 || peer_window() * 1024 < old + (old < 1024 ? 1448 : old))
		return false;
	peer.news = true;
	peer_ack(0, 0, TOTAL);
	peer.news = false;
	return true;
}

static void peer_receive(void)
{
	for (unsigned i = 0; i < peer.wires; i++) {
		uint32_t off = peer.wire[i].off, end = off + peer.wire[i].len, l, r;
		if (end > peer.right)
			end = peer.right;
		for (l = off; l < end && !peer.got[l]; l++) ;
		for (r = l; r < end && peer.got[r]; r++) ;
		for (uint32_t k = off; k < end; k++)
			if (!peer.got[k]) {
				peer.data[k] = peer.wire[i].bytes[k - off];
				peer.got[k] = true;
				peer.taken++;
			}
		if (end > peer.top)
			peer.top = end;
		while (peer.next < TOTAL && peer.got[peer.next])
			peer.next++;
		peer_ack(l, r, off);
		if (++peer.received <= peer.loss.pause)
			peer_read();
	}
	peer.wires = 0;
}

/* As our socket adapter does: one segment a call, at most seven in both rings. */
static void feed(void)
{
	while (peer.queued < TOTAL && ii_pb_ring_num_used(&conn->tx_ring)
			+ ii_pb_ring_num_used(&conn->sent_ring) < II_CONF_TCP_RING_SLOT_LEN - 1) {
		struct frame *m = calloc(1, sizeof(*m));
		REQUIRE(m);
		m->size = TOTAL - peer.queued < SEGMENT ? TOTAL - peer.queued : SEGMENT;
		for (unsigned i = 0; i < m->size; i++)
			m->bytes[i] = pattern(peer.queued + i);
		peer.queued += m->size;
		REQUIRE(!iip_tcp_send(&engine, conn, &m, 1, &engine));
	}
}

static int transfer(const char *name, struct loss loss)
{
	uint32_t began;
	start_ws(BASE, false, 10);
	ack_window(BASE, WINDOW >> 10);
	REQUIRE(conn->flow_win == WINDOW);
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	memset(&peer, 0, sizeof(peer));
	peer.loss = loss;
	peer.right = WINDOW;
	peer.window = WINDOW >> 10;
	capture_fatal = true;
	on_tx = on_wire;
	began = engine.now_ms;
	for (bool idle = false; peer.next < TOTAL && !close_count && engine.now_ms - began < 60000; ) {
		struct frame *acks[QUEUE];
		unsigned n = peer.ack_cnt;
		memcpy(acks, peer.acks, sizeof(acks));
		peer.ack_cnt = 0;
		for (unsigned i = 0; loss.swap_acks && i + 1 < n; i += 2) {
			acks[i] = peer.acks[i + 1];
			acks[i + 1] = peer.acks[i];
		}
		feed();
		poll_frames(acks, n);
		peer_receive();
		if (peer.ack_cnt || n || peer_read()) {
			idle = false;
			continue;
		}
		/* Nothing is on its way: only a timer of iip can go on. */
		peer.waits += !idle;
		idle = true;
		engine.now_ms++;
	}
	unsigned wrong = 0, first = TOTAL;
	for (uint32_t k = TOTAL; k-- > 0; )
		if (peer.got[k] && peer.data[k] != pattern(k)) {
			wrong++;
			first = k;
		}
	int bad = peer.next != TOTAL || wrong || peer.beyond || fatal_sys_count || fatal_mem_count || close_count
		|| (!loss.news && (!peer.closed || !peer.part));
	if (bad || name) {
		printf("%s (segment %u, %u, ACK %u, reopening ACK %u, pause after %u): %u of %u bytes, %u wrong", name ? name : "FAILED",
			loss.segment[0], loss.segment[1], loss.ack, loss.reopen, loss.pause, peer.next, TOTAL, wrong);
		if (wrong)
			printf(" (offset %u: 0x%02x, not 0x%02x)", first, peer.data[first], pattern(first));
		printf(", %u beyond the window, %u fatal errors, %u timer waits, %u ms\n", peer.beyond,
			fatal_sys_count + fatal_mem_count, peer.waits, engine.now_ms - began);
	}
	for (unsigned i = 0; i < peer.ack_cnt; i++)
		free(peer.acks[i]);
	on_tx = NULL;
	finish();
	capture_fatal = false;
	return bad;
}

int main(void)
{
	/* Without loss nothing may wait for a timer. */
	int failed = transfer("No loss", (struct loss){0}) || peer.waits;
	unsigned segments = peer.segments, acks = peer.sent_acks, bad, waits;

	/* A segment inside the flight is resent without a timer. */
	failed |= transfer("One lost segment", (struct loss){.segment = {15}}) || peer.waits;
	failed |= transfer("Two lost segments", (struct loss){.segment = {15, 18}});
	failed |= transfer("One lost segment, ACKs overtake", (struct loss){.segment = {20}, .swap_acks = true});
	failed |= transfer("The ACK that reopens the window lost", (struct loss){.reopen = true});

#define EACH(what, count, ...) do { \
	bad = waits = 0; \
	for (unsigned i = 1; i <= (count); i++) { \
		bad += transfer(NULL, (struct loss){__VA_ARGS__}); \
		waits += !!peer.waits; \
	} \
	printf(what ": %u transfers, %u failed, %u waited for a timer\n", count, bad, waits); \
	failed |= !!bad; \
} while (0)
	/* The window closes at another place in a segment each time. */
	EACH("The ACK that reopens the window lost, 40 places", 40, .reopen = true, .pause = i);
	EACH("Each ACK lost", acks, .ack = i);
	EACH("Each segment lost", segments, .segment = {i});
	/* What is lost is the sent part of a segment, and the window still ends inside it. */
	EACH("The segment that closes the window and the news of the next read lost, 40 places", 40,
		.segment = {49 + i}, .news = true, .pause = i);
	EACH("Each segment and the next but one lost", segments, .segment = {i, i + 2});
	EACH("Each segment and the fourth after it lost", segments, .segment = {i, i + 4});
	if (failed)
		fprintf(stderr, "spdk-window: wrong, missing or late bytes in a 128 KiB transfer\n");
	return failed;
}
