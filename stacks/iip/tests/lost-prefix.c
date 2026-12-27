/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 */
#include "fault-engine.h"

static unsigned fin_tx;
static uint32_t last_fin_seq;

static void track_fin(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned payload_len)
{
	(void)f;
	(void)opt_len;
	if (tcp[13] & II_TCP_FLAG_FIN) {
		fin_tx++;
		last_fin_seq = ii_ntohl(ii_read_uint32(tcp + 4)) + payload_len;
	}
}

static void trigger_rto(void)
{
	if (engine.now_ms - conn->rto_expire < UINT32_MAX / 2)
		poll_frames(NULL, 0);
	else
		expire();
}

static int check_prefix(uint32_t seq, unsigned skip)
{
	start(seq, false);
	ack_window(seq, 16);
	send_bytes(32);
	poll_frames(NULL, 0);
	/* Let the sender's small-window avoidance interval elapse. */
	engine.now_ms += 1001;
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1 && last_seq == seq && last_len == 16);
	REQUIRE(conn->sent_seq == seq + 16 && conn->sent_ring.head == conn->sent_ring.tail);
	if (skip)
		ack_window(seq + skip, 16 - skip);
	trigger_rto();
	printf("Lost prefix: %u of 32 sent, %u acknowledged, %u resent\n",
		first_len, skip, transmissions == 1 ? 0 : last_len);
	int missed = transmissions == 1;
	if (!missed) {
		REQUIRE(transmissions == 2 && last_seq == seq + skip && last_len == 16 - skip);
		REQUIRE(conn->retx_bytes == 16 - skip);
		for (unsigned i = 0; i < last_len; i++)
			REQUIRE(last_payload[i] == i + skip);
		ack_window(seq + 16, UINT16_MAX);
		REQUIRE(last_seq == seq + 16 && last_len == 16 && last_payload[0] == 16);
		ack_window(seq + 32, UINT16_MAX);
		REQUIRE(credited == 32);
	}
	finish();
	return missed;
}

static int check_prefix_then_fin(uint32_t seq)
{
	/* FIN queued behind a partly-sent buffer must not go out on prefix retry,
	 * and both remaining data and FIN must arrive once the window opens. */
	fin_tx = 0;
	last_fin_seq = 0;
	on_tx = track_fin;
	start(seq, false);
	ack_window(seq, 16);
	send_bytes(32);
	REQUIRE(!iip_tcp_close(&engine, conn, &engine));
	poll_frames(NULL, 0);
	engine.now_ms += 1001;
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1 && last_seq == seq && last_len == 16 && fin_tx == 0);
	trigger_rto();
	int missed = transmissions == 1 || last_seq != seq || last_len != 16
		|| conn->retx_bytes != 16 || fin_tx != 0;
	printf("Lost prefix before FIN: %u resent, premature FIN %u\n",
		transmissions == 1 ? 0 : last_len, fin_tx);
	if (!missed) {
		for (unsigned i = 0; i < 16; i++)
			REQUIRE(last_payload[i] == i);
		ack_window(seq + 16, UINT16_MAX);
		REQUIRE(last_seq == seq + 16 && last_len == 16 && last_payload[0] == 16);
		REQUIRE(fin_tx == 1 && last_fin_seq == seq + 32);
		/* Lose the FIN and confirm RTO resends it too. */
		ack_window(seq + 32, UINT16_MAX);
		REQUIRE(credited == 32 && conn->state == II_TCP_STATE_FIN_WAIT1);
		trigger_rto();
		REQUIRE(fin_tx == 2 && last_fin_seq == seq + 32);
		input(segment(II_TCP_FLAG_FIN | II_TCP_FLAG_ACK, seq + 33, UINT16_MAX, NULL, 0, ""));
		REQUIRE(conn->state == II_TCP_STATE_TIME_WAIT);
		REQUIRE(iip_tcp_abort(&engine, conn, &engine) == IIP_TCP_ABORT_LOCAL_ONLY);
		poll_frames(NULL, 0);
	}
	on_tx = NULL;
	finish();
	return missed;
}

static int check_unsent_bounds(uint32_t seq)
{
	/* 1. sent_ring non-empty + unsent data in tx_ring (held by Nagle) with large window:
	 * non-SACK retry must cap at sent_seq (not conn->seq). */
	start(seq, false);
	send_bytes(16);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1 && conn->sent_seq == seq + 16);
	send_bytes(16);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1 && conn->sent_seq == seq + 16 && conn->seq == seq + 32);
	trigger_rto();
	int bad = transmissions != 2 || last_seq != seq || last_len != 16 || conn->retx_bytes != 16;
	printf("Sent-ring + unsent tx_ring: %u resent, retx_bytes %u\n",
		last_len, conn->retx_bytes);
	finish();

	/* 2. sent_ring has [seq, seq+16), tx_ring holds unsent FIN at seq+16:
	 * copy_sent_payload must stop before unsent tx_ring entries (no premature FIN). */
	fin_tx = 0;
	on_tx = track_fin;
	start(seq, false);
	ack_window(seq, 16);
	send_bytes(16);
	REQUIRE(!iip_tcp_close(&engine, conn, &engine));
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 1 && conn->sent_seq == seq + 16 && conn->seq == seq + 17 && fin_tx == 0);
	trigger_rto();
	int bad_fin = transmissions != 2 || last_len != 16 || fin_tx != 0;
	printf("Sent-ring + unsent FIN in tx_ring: %u resent, premature FIN %u\n",
		last_len, fin_tx);
	on_tx = NULL;
	finish();
	return bad || bad_fin;
}

int main(void)
{
	int failed = check_prefix(100, 0);
	failed |= check_prefix(UINT32_MAX - 7, 4);
	failed |= check_prefix_then_fin(100);
	failed |= check_unsent_bounds(100);
	if (failed) fprintf(stderr, "lost-prefix: timeout missed queued sent bytes or leaked unsent state\n");
	return failed;
}
