/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 * Five gaps in what one connection receives; another one has data to send.
 */
#include "fault-engine.h"

static unsigned blocks, others;

static void watch(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned payload_len)
{
	(void)f;
	if (ii_ntohs(ii_read_uint16(tcp + 2)) == 12346)
		others += !!payload_len;
	else
		for (unsigned i = 0; i < opt_len; i += tcp[20 + i] == 1 ? 1 : tcp[21 + i])
			if (tcp[20 + i] == 5)
				blocks = (tcp[21 + i] - 2) / 8;
}

int main(void)
{
	const uint8_t syn[] = {2, 4, 5, 180, 4, 2, 1, 1}, data[84] = {0};
	struct frame *gaps[5];
	capture_fatal = true;
	on_tx = watch;
	start(100, false);
	struct ii_tcp_conn *first = conn;
	input(segment_at(12346, II_TCP_FLAG_SYN, 100, 0, UINT16_MAX, syn, sizeof(syn), NULL, 0));
	input(segment_at(12346, II_TCP_FLAG_ACK, 101, 100, UINT16_MAX, NULL, 0, NULL, 0));
	REQUIRE(conn != first && conn->state == II_TCP_STATE_ESTABLISHED);
	send_bytes(32);
	for (unsigned i = 0; i < 5; i++)
		gaps[i] = segment_at(12345, II_TCP_FLAG_ACK, 105 + i * 20, 100, UINT16_MAX, NULL, 0, data, 4);
	poll_frames(gaps, 5);
	unsigned errors = fatal_sys_count, sent = others;
	/* The peer resends all of it. */
	input(segment_at(12345, II_TCP_FLAG_ACK, 101, 100, UINT16_MAX, NULL, 0, data, 84));
	printf("Five gaps: %u fatal errors, %u SACK blocks sent, %u segments of the other connection, %u of 88 bytes delivered\n",
		errors, blocks, sent, delivered);
	int failed = errors || blocks != 3 || sent != 1 || delivered != 88;
	if (failed)
		fprintf(stderr, "five-gaps: a full SACK table stopped the connections after it\n");
	return failed;
}
