/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 */
#include "fault-engine.h"

static bool saw_sack_opt;

static void check_sack_opt(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned payload_len)
{
	(void)f;
	(void)payload_len;
	const uint8_t *opt = tcp + 20;
	for (unsigned i = 0; i < opt_len; ) {
		if (opt[i] == 0)
			break;
		if (opt[i] == 1) {
			i++;
			continue;
		}
		REQUIRE(i + 1 < opt_len && opt[i + 1] >= 2 && i + opt[i + 1] <= opt_len);
		if (opt[i] == 5)
			saw_sack_opt = true;
		i += opt[i + 1];
	}
}

static int check_probe(uint32_t seq, unsigned off)
{
	start(seq, false);
	/* First create and free a PB whose tcp.sackbuf holds a real SACK option [110, 113)
	 * via an out-of-order RX packet, then send our 128-byte buffer reusing that PB. */
	const uint8_t ooo[] = {'x', 'y', 'z'};
	const uint8_t fill[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
	input(segment_at(12345, II_TCP_FLAG_ACK, 110, seq, UINT16_MAX, NULL, 0, ooo, sizeof(ooo)));
	/* The immediate ACK crafted sackbuf into the top free PB and freed it back. */
	send_bytes(128);
	poll_frames(NULL, 0);
	/* Fill the RX gap so pending_ring is empty and no legitimate SACK option exists. */
	input(segment_at(12345, II_TCP_FLAG_ACK, 101, seq, UINT16_MAX, NULL, 0, fill, sizeof(fill)));
	REQUIRE(delivered == 12 && conn->pending_ring.head == conn->pending_ring.tail);
	/* Peer partially ACKs `off` bytes and closes its window to 0. */
	input(segment_at(12345, II_TCP_FLAG_ACK, 113, seq + off, 0, NULL, 0, NULL, 0));
	REQUIRE(conn->acked_seq == seq + off && conn->peer_win == 0);
	saw_sack_opt = false;
	on_tx = check_sack_opt;
	unsigned tx0 = transmissions;
	engine.now_ms += 201;
	poll_frames(NULL, 0);
	on_tx = NULL;
	REQUIRE(transmissions == tx0 + 1 && last_seq == seq + off && last_len == 1);
	int bad = last_payload[0] != (uint8_t)off || saw_sack_opt;
	printf("ZWP at off=%u: wire byte 0x%02x (expected 0x%02x), stale SACK=%u\n",
		off, last_payload[0], (uint8_t)off, saw_sack_opt);
	finish();
	return bad;
}

int main(void)
{
	int failed = check_probe(100, 4);
	failed |= check_probe(100, 64);
	failed |= check_probe(UINT32_MAX - 70, 64);
	if (failed) fprintf(stderr, "zwp-data: zero-window probe sent wrong payload byte or stale SACK\n");
	return failed;
}
