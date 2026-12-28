/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 */
#include "fault-engine.h"

static struct frame *multi_sack(uint32_t ack, const uint32_t *edges, unsigned blocks)
{
	uint8_t opts[40] = {0};
	unsigned optlen = 2 + blocks * 8;
	opts[0] = 5;
	opts[1] = (uint8_t)optlen;
	for (unsigned i = 0; i < blocks; i++) {
		ii_write_uint32(opts + 2 + i * 8, ii_htonl(edges[i * 2]));
		ii_write_uint32(opts + 2 + i * 8 + 4, ii_htonl(edges[i * 2 + 1]));
	}
	while (optlen % 4)
		opts[optlen++] = 1;
	return segment(II_TCP_FLAG_ACK, ack, UINT16_MAX, opts, optlen, "");
}

static int check(uint32_t seq, unsigned count, bool selective)
{
	start(seq, false);
	send_bytes(32);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 2 && last_seq == seq + 32);
	struct frame *batch[7];
	for (unsigned i = 0; i < count; i++)
		batch[i] = selective ? sack(seq, seq + 32, seq + 64) :
			segment(II_TCP_FLAG_ACK, seq, UINT16_MAX, NULL, 0, "");
	poll_frames(batch, count);
	printf("%u duplicate %s: %u bytes resent before the timer\n", count,
		selective ? "SACKs" : "ACKs", transmissions == 2 ? 0 : last_len);
	int missed = count >= 3 && transmissions == 2;
	if (!missed && count >= 3) {
		REQUIRE(transmissions == 3 && last_seq == seq && last_len == (selective ? 32 : 64));
		ack_window(seq + 64, UINT16_MAX);
		REQUIRE(credited == 64);
	} else
		REQUIRE(transmissions == 2);
	finish();
	return missed;
}

static int check_after_timer(uint32_t seq)
{
	/* What the timer has just resent is not resent for the duplicates that follow. */
	struct frame *batch[3];
	start(seq, false);
	send_bytes(32);
	send_bytes(32);
	poll_frames(NULL, 0);
	expire();
	REQUIRE(transmissions == 3 && last_seq == seq && conn->retx_bytes == 64);
	for (unsigned i = 0; i < 3; i++)
		batch[i] = sack(seq, seq + 32, seq + 64);
	poll_frames(batch, 3);
	int again = transmissions != 3;
	printf("3 duplicate SACKs after the timer's resend: %u more\n", transmissions - 3);
	finish();
	return again;
}

static int check_overflow(uint32_t seq)
{
	/* Five 1460-byte writes split into 10 segments at default path_mtu=1360.
	 * Five disjoint SACK blocks overflow the 4-entry table (sack.cnt=0). */
	start(seq, false);
	for (unsigned i = 0; i < 5; i++)
		send_bytes(1460);
	poll_frames(NULL, 0);
	unsigned tx0 = transmissions;
	REQUIRE(tx0 == 10 && conn->sent_seq == seq + 7300);
	uint32_t b1[6] = {
		seq + 1320, seq + 1460,
		seq + 2780, seq + 2920,
		seq + 4240, seq + 4380,
	};
	uint32_t b2[4] = {
		seq + 5700, seq + 5840,
		seq + 7160, seq + 7300,
	};
	input(multi_sack(seq, b1, 3));
	REQUIRE((conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) && conn->sack.cnt == 3 && !conn->retx_bytes);
	input(multi_sack(seq, b2, 2));
	REQUIRE((conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) && !conn->sack.cnt && !conn->retx_bytes);
	ack_window(seq, UINT16_MAX);
	int missed = transmissions == tx0;
	printf("SACK table overflow + 3rd dup ACK: %u extra frames (%u bytes) before the timer\n",
		transmissions - tx0, conn->retx_bytes);
	if (!missed)
		REQUIRE(conn->retx_bytes == 1460);
	finish();
	return missed;
}

static int check_no_buffer(uint32_t seq)
{
	/* Two gaps are reported, and there is no buffer for the second one's packet. */
	const uint32_t blocks[] = {seq + 96, seq + 128, seq + 32, seq + 64};
	start(seq, false);
	capture_fatal = true;
	for (unsigned i = 0; i < 4; i++)
		send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 4);
	struct frame *batch[3];
	for (unsigned i = 0; i < 3; i++)
		batch[i] = multi_sack(seq, blocks, 2);
	for (unsigned round = 0; round < 100; round++) {
		buffers = 3; /* for one packet */
		poll_frames(batch, round ? 0 : 3);
	}
	buffers = -1;
	/* The client's next bytes don't start it again either. */
	input(segment(II_TCP_FLAG_ACK, seq, UINT16_MAX, NULL, 0, "x"));
	unsigned resent = transmissions - 4;
	printf("no buffer for the second of two gaps: %u packets resent in 100 rounds before the timer\n", resent);
	expire();
	int failed = resent > 1 || transmissions != 5 + resent;
	input(segment_at(12345, II_TCP_FLAG_ACK, 102, seq + 128, UINT16_MAX, NULL, 0, NULL, 0));
	REQUIRE(credited == 128);
	capture_fatal = false;
	finish();
	return failed;
}

int main(void)
{
	REQUIRE(!check(100, 3, false));
	int failed = check(100, 2, true);
	failed |= check(100, 3, true);
	failed |= check(100, 4, true);
	failed |= check(100, 7, true);
	failed |= check(UINT32_MAX - 15, 7, true);
	failed |= check_after_timer(100);
	failed |= check_overflow(100);
	failed |= check_no_buffer(100);
	if (failed) fprintf(stderr, "fast-sack: three duplicate SACKs left the gap unfilled or filled it again and again\n");
	return failed;
}
