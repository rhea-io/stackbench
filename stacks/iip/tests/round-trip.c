/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 * What iip takes for a round trip (RFC 7323 4.1). The client asks, gets an
 * answer of one segment and acknowledges it at once. Neither its silence nor a
 * request that waits behind a gap may make the resend timer longer. A round
 * trip that really takes longer has to, also after the time stamp clock wraps.
 * The client echoes the stamps by RFC 7323 4.3.
 */
#include "fault-engine.h"

#define FIRST 101U /* the client's first byte */
#define BASE 1000U /* the server's */
#define LEN 100U

static bool stamps;
static uint32_t recent, got, stamp; /* TS.Recent and RCV.NXT of the client, and its clock */
static unsigned answers, resent;    /* segments with data that iip sent, and those of them that the client had */

static void on_wire(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned len)
{
	(void)f;
	uint32_t seq = ii_ntohl(ii_read_uint32(tcp + 4));
	for (unsigned i = 20; i < 20 + opt_len && tcp[i]; i += tcp[i] == 1 ? 1 : tcp[i + 1])
		if (tcp[i] == 8) {
			uint32_t t = ii_ntohl(ii_read_uint32(tcp + i + 2));
			if ((int32_t)(t - recent) >= 0 && (int32_t)(seq - got) <= 0)
				recent = t;
		}
	if (!len)
		return;
	answers++;
	if (seq == got)
		got += len;
	else
		resent++;
}

static void run_ms(unsigned ms)
{
	for (unsigned i = 0; i < ms; i += 10) {
		engine.now_ms += 10;
		poll_frames(NULL, 0);
	}
}

/* The client's request number n, or without <len> a pure ACK in its place. */
static struct frame *client(unsigned n, unsigned len, uint32_t ack, uint32_t echo)
{
	static const uint8_t bytes[LEN];
	uint8_t opts[12] = {1, 1, 8, 10};
	ii_write_uint32(opts + 4, ii_htonl(++stamp));
	ii_write_uint32(opts + 8, ii_htonl(echo));
	return segment_at(12345, II_TCP_FLAG_ACK, FIRST + n * LEN, ack, UINT16_MAX, opts, stamps ? sizeof(opts) : 0, bytes, len);
}

static void answer(void)
{
	send_bytes(LEN);
	poll_frames(NULL, 0);
}

/* A request, its answer, and the ACK <ms> later. */
static void round_trip(unsigned n, unsigned ms)
{
	input(client(n, LEN, got, recent));
	answer();
	uint32_t ack = got, echo = recent;
	run_ms(ms);
	input(client(n + 1, 0, ack, echo));
}

/* Two fast round trips, with the time stamp clock at <clock>. */
static void begin(bool with_stamps, uint32_t clock)
{
	on_tx = NULL;
	stamps = with_stamps;
	start(BASE, stamps);
	on_tx = on_wire;
	engine.tcp.pkt_ts = recent = clock;
	got = BASE;
	stamp = 10;
	conn->rtt.srtt = conn->rtt.rttvar = 0; /* as after a fast handshake; start() has it without a stamp */
	if (!stamps)
		conn->ts = clock;
	round_trip(0, 0);
	round_trip(1, 0);
	answers = resent = 0;
	REQUIRE(conn->rto_ms == 200 && conn->acked_seq == got);
}

static int silence(bool with_stamps, uint32_t clock)
{
	begin(with_stamps, clock);
	run_ms(12800);
	input(client(2, LEN, got, recent));
	answer();
	unsigned next = conn->rto_ms; /* for the answer after the silence */
	input(client(3, 0, got, recent));
	round_trip(3, 0);
	printf("silent for 12.8 s, %s%s: timer %u ms for the next answer, then %u ms\n", stamps ? "time stamps" : "no time stamps",
		clock ? ", their clock wraps" : "", next, conn->rto_ms);
	finish();
	return next != 200 || conn->rto_ms != 200;
}

/* The client has the answer to request 2, and request 3 is lost for 12 s. Those
 * behind it, which acknowledge the answer, wait: three, and the lost one brings
 * what the client acknowledges and echoes when it sends it again; or only one,
 * and the lost one is sent again as it was. */
static int gap(bool as_it_was)
{
	begin(true, 0);
	input(client(2, LEN, got, recent));
	uint32_t ack = got, echo = recent;
	answer();
	unsigned waiting = as_it_was ? 1 : 3;
	for (unsigned n = 4; n < 4 + waiting; n++)
		input(client(n, LEN, got, recent));
	run_ms(12000);
	input(as_it_was ? client(3, LEN, ack, echo) : client(3, LEN, got, recent));
#ifdef NETSTACKBENCH_FIXED /* F10: the original drops what waited */
	REQUIRE(conn->acked_seq == got && delivered == (4 + waiting) * LEN);
#endif
	printf("%u behind a gap for 12 s, the lost one sent again %s: timer %u ms\n",
		waiting, as_it_was ? "as it was" : "with a new ACK", conn->rto_ms);
	finish();
	return conn->rto_ms != 200;
}

/* The round trip takes 1 s from now on. */
static int longer(uint32_t clock)
{
	begin(true, clock);
	for (unsigned n = 2; n < 12; n++)
		round_trip(n, 1000);
	unsigned before = resent;
	for (unsigned n = 12; n < 22; n++)
		round_trip(n, 1000);
	printf("round trip of 1 s%s: timer %u ms, %u of the first 10 answers sent again, %u of the next 10\n",
		clock ? ", the clock wraps" : "", conn->rto_ms, before, resent - before);
	finish();
	return conn->rto_ms <= 1000 || resent != before;
}

/* The round trip was long and is short now. Nothing is resent here, so only the
 * ordinary acknowledgements can tell. */
static int shorter(bool with_stamps)
{
	begin(with_stamps, 0);
	conn->rtt.srtt = conn->rtt.rttvar = 64; /* 12.8 s each */
	round_trip(2, 0);
	unsigned before = conn->rto_ms;
	for (unsigned n = 3; n < 63; n++)
		round_trip(n, 0);
	printf("round trip of 12.8 s, then a short one, %s: timer %u ms, then %u ms\n", stamps ? "time stamps" : "no time stamps", before, conn->rto_ms);
	finish();
	return conn->rto_ms >= before || conn->rto_ms > 12000;
}

/* An answer is sent twice. Without time stamps nothing tells which one the ACK
 * is for (RFC 6298 3); with them it is for the second. */
static int twice(bool with_stamps)
{
	begin(with_stamps, 0);
	round_trip(2, 0);
	input(client(3, LEN, got, recent));
	answer();
	conn->rto_ms = 1600; /* the first one is lost, and noticed late */
	conn->rto_expire = engine.now_ms + 1600;
	run_ms(1600);
	REQUIRE(resent == 1);
	input(client(4, 0, got, recent));
	printf("answer sent again after 1.6 s, %s: timer %u ms\n", stamps ? "time stamps" : "no time stamps", conn->rto_ms);
	finish();
	return conn->rto_ms != 200;
}

/* The client's ACK of the handshake is lost until iip has sent its SYN,ACK
 * three times; it echoes the first one's stamp. The authors don't measure this. */
static int handshake(void)
{
	on_tx = NULL;
	stamps = true;
	start(BASE, true);
	finish();
	const uint8_t syn[20] = {2, 4, 5, 180, 4, 2, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1};
	engine.tcp.iss = BASE - 1;
	engine.now_ms = 0;
	close_count = 0;
	conn = NULL;
	stamp = 10;
	uint32_t first = engine.tcp.pkt_ts;
	input(segment(II_TCP_FLAG_SYN, 0, UINT16_MAX, syn, sizeof(syn), ""));
	run_ms(700);
	input(client(0, 0, BASE, first));
	REQUIRE(conn && conn->state == II_TCP_STATE_ESTABLISHED);
	printf("the ACK of the handshake lost twice: timer %u ms\n", conn->rto_ms);
	finish();
	return conn->rto_ms != 200;
}

int main(void)
{
	int slow = silence(true, 0);
	slow |= silence(false, 0);
	slow |= silence(true, 0U - 30);
	slow |= gap(true);
	slow |= gap(false);
	int learned = longer(0);
	learned |= longer(0U - 3);
	learned |= shorter(true);
	learned |= shorter(false);
	int wrong = twice(true);
	wrong |= twice(false);
	wrong |= handshake();
	if (slow) fprintf(stderr, "round-trip: iip measures the client's silence or a gap as a round trip\n");
	else if (learned) fprintf(stderr, "round-trip: iip doesn't learn a round trip that has changed\n");
	else if (wrong) fprintf(stderr, "round-trip: iip measures a segment sent twice\n");
	return slow || learned || wrong;
}
