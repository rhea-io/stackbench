/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 */
#include "fault-engine.h"

static int check_peer_payload_starvation(uint32_t seq)
{
	/* A peer sending 1 byte every 100 ms with the same ACK must not starve RTO. */
	start(seq, false);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1);
	uint32_t pseq = 101;
	uint8_t b = 'a';
	for (unsigned i = 0; i < 10; i++) {
		engine.now_ms += 100;
		input(segment_at(12345, II_TCP_FLAG_ACK, pseq++, seq, UINT16_MAX, NULL, 0, &b, 1));
	}
	int starved = transmissions == 1;
	printf("Peer 1B/100ms for 1s: transmissions=%u\n", transmissions);
	finish();
	return starved;
}

static int check_window_jitter_backoff(uint32_t seq)
{
	/* A small-window peer jittering 16<->15 must not reset rto_ms back to 200 ms. */
	start(seq, false);
	send_bytes(32);
	poll_frames(NULL, 0);
	ack_window(seq, 16);
	for (unsigned i = 0; i < 5; i++) {
		expire();
		ack_window(seq, (i & 1) ? 16 : 15);
	}
	int reset = conn->rto_ms < 6400U;
	printf("Small-window jitter 16<->15 after 5 RTOs: rto_ms=%u\n", conn->rto_ms);
	finish();
	return reset;
}

static int check_sws_no_spurious_rto(uint32_t seq)
{
	/* Transmitting after a 1,001 ms SWS delay must arm RTO for now+200, not expire at 0 ms. */
	start(seq, false);
	ack_window(seq, 16);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 0);
	engine.now_ms += 1001;
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1 && last_seq == seq && last_len == 16);
	/* 0 ms later and 199 ms later: must not fire yet. */
	poll_frames(NULL, 0);
	unsigned tx_0ms = transmissions, r_0ms = conn->retrans_cnt;
	engine.now_ms += 199;
	poll_frames(NULL, 0);
	unsigned tx_199ms = transmissions, r_199ms = conn->retrans_cnt;
	/* 200 ms after actual transmit: must fire now. */
	engine.now_ms += 1;
	poll_frames(NULL, 0);
	unsigned tx_200ms = transmissions, r_200ms = conn->retrans_cnt;
	int bad = r_0ms != 0 || r_199ms != 0 || r_200ms != 1
		|| tx_0ms != 1 || tx_199ms != 1 || tx_200ms != 2;
	printf("After SWS transmit: retx@0ms=%u(tx=%u) retx@199ms=%u(tx=%u) retx@200ms=%u(tx=%u)\n",
		r_0ms, tx_0ms, r_199ms, tx_199ms, r_200ms, tx_200ms);
	finish();
	return bad;
}

static int check_app_write_starvation(uint32_t seq)
{
	/* Enqueueing more writes while earlier data is unacked must not reset RTO. */
	start(seq, false);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1);
	for (unsigned i = 0; i < 5; i++) {
		engine.now_ms += 100;
		send_bytes(32); /* held in tx_ring by Nagle */
		poll_frames(NULL, 0);
	}
	int starved = transmissions == 1;
	printf("App writes every 100ms for 500ms: transmissions=%u\n", transmissions);
	finish();
	return starved;
}

static int check_partial_ack_restarts_rto(uint32_t seq)
{
	/* RFC 6298 5.3: an advancing partial ACK must restart the timer for remaining data. */
	start(seq, false);
	send_bytes(32);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 2 && conn->sent_seq == seq + 64);
	engine.now_ms += 150;
	ack_window(seq + 32, UINT16_MAX);
	/* At t=200 (50 ms after partial ACK) it must not expire; at t=350 it must. */
	engine.now_ms += 50;
	poll_frames(NULL, 0);
	unsigned tx_early = transmissions;
	engine.now_ms += 150;
	poll_frames(NULL, 0);
	unsigned tx_due = transmissions;
	int bad = tx_early != 2 || tx_due != 3 || last_seq != seq + 32;
	printf("Partial ACK at 150ms: tx@200ms=%u tx@350ms=%u\n", tx_early, tx_due);
	finish();
	return bad;
}

static int check_tx_starvation(uint32_t seq)
{
	/* Transmitting new segments while earlier data is unacked must not reset RTO (RFC 6298 5.1). */
	start(seq, false);
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1);
	for (unsigned i = 0; i < 4; i++) {
		engine.now_ms += 100;
		send_bytes(32);
		poll_frames(NULL, 0);
	}
	int bad_tx = conn->retrans_cnt == 0;
	printf("Nagle-off writes every 100ms for 400ms: transmissions=%u retrans_cnt=%u\n",
		transmissions, conn->retrans_cnt);
	finish();
	return bad_tx;
}

int main(void)
{
	int failed = check_peer_payload_starvation(100);
	failed |= check_window_jitter_backoff(100);
	failed |= check_sws_no_spurious_rto(100);
	failed |= check_app_write_starvation(100);
	failed |= check_partial_ack_restarts_rto(100);
	failed |= check_tx_starvation(100);
	if (failed) fprintf(stderr, "rto-timer: retransmission timer reset, starved, or fired early\n");
	return failed;
}
