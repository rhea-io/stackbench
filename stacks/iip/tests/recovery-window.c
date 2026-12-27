/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 */
#include "fault-engine.h"

static struct frame *sack_win(uint32_t ack, uint16_t win, uint32_t left, uint32_t right)
{
	uint8_t opts[12] = {5, 10};
	ii_write_uint32(opts + 2, ii_htonl(left));
	ii_write_uint32(opts + 6, ii_htonl(right));
	return segment(II_TCP_FLAG_ACK, ack, win, opts, sizeof(opts), "");
}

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

static int check_flow_cap(uint32_t seq)
{
	/* Never send new data beyond the peer's window during loss recovery,
	 * while retransmissions inside the full peer window still proceed. */
	start(seq, false);
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	ack_window(seq, 2640);
	send_bytes(1320);
	send_bytes(1320);
	send_bytes(100);
	poll_frames(NULL, 0);
	REQUIRE(conn->sent_seq - conn->acked_seq == 2640 && conn->seq == seq + 2740);
	/* Enter PEER_RX_FAILED via SACK; 100 unsent bytes sit in tx_ring (below cc_space=1460). */
	input(sack_win(seq, 2640, seq + 1320, seq + 2640));
	uint32_t in_flight = conn->sent_seq - conn->acked_seq;
	int over = in_flight > 2640;
	printf("Recovery flow cap (win=2640): in_flight=%u", in_flight);
	if (!over) {
		/* Retransmission at full peer window must not be blocked by flow_space == 0. */
		unsigned tx0 = transmissions;
		input(sack_win(seq, 2640, seq + 1320, seq + 2640));
		input(sack_win(seq, 2640, seq + 1320, seq + 2640));
		if (transmissions <= tx0 || last_seq != seq || last_len != 1320) {
			printf(" retx_blocked=1");
			over = 1;
		}
		/* Acknowledge all 2,640 sent bytes -> recovery must exit (loss_seq == sent_seq). */
		ack_window(seq + 2640, 2640);
		if (conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) {
			printf(" stayed_in_recovery=1");
			over = 1;
		}
	}
	printf("\n");
	finish();
	return over;
}

static int check_jump_past_loss(uint32_t seq)
{
	/* An ACK jumping past sent_seq_when_loss_detected must exit recovery,
	 * clear retx_bytes, and allow cwnd to grow again. */
	start(seq, false);
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	send_bytes(32);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(conn->sent_seq == seq + 64);
	/* Trigger loss recovery via 3 plain dup ACKs (independent of F3). */
	struct frame *dups[3];
	for (int i = 0; i < 3; i++)
		dups[i] = segment(II_TCP_FLAG_ACK, seq, UINT16_MAX, NULL, 0, "");
	poll_frames(dups, 3);
	REQUIRE((conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) && conn->retx_bytes == 64);
	/* Send 32 more new bytes (fits inside cc_win=1460), then ACK all 96 bytes. */
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(conn->sent_seq == seq + 96);
	ack_window(seq + 96, UINT16_MAX);
	int stuck = !!(conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) || conn->retx_bytes != 0;
	/* Confirm cwnd can grow past 2 on subsequent full-MSS ACKs. */
	if (!stuck) {
		uint32_t cur = seq + 96;
		for (int i = 0; i < 3; i++) {
			send_bytes(1320);
			poll_frames(NULL, 0);
			cur += 1320;
			ack_window(cur, UINT16_MAX);
		}
		if (conn->cc.win <= 2)
			stuck = 1;
	}
	printf("ACK past loss point: loss_flag=%u retx_bytes=%u cc.win=%u\n",
		!!(conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED), conn->retx_bytes, conn->cc.win);
	finish();
	return stuck;
}

static int check_partial_same_batch(uint32_t seq)
{
	/* A partial ACK below the loss point must keep PEER_RX_FAILED set and
	 * shrink conn->sack immediately so a same-batch SACK never hits FATAL_SYS. */
	capture_fatal = true;
	start(seq, false);
	send_bytes(32);
	send_bytes(32);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(conn->sent_seq == seq + 96);
	input(sack(seq, seq + 32, seq + 64));
	REQUIRE((conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) && conn->sack.cnt == 1);
	struct frame *batch[2] = {
		segment(II_TCP_FLAG_ACK, seq + 64, UINT16_MAX, NULL, 0, ""),
		sack(seq + 64, seq + 80, seq + 96),
	};
	poll_frames(batch, 2);
	int bad = fatal_sys_count != 0
		|| !(conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED)
		|| conn->sack.cnt != 1
		|| conn->sack.extent[0].v != seq + 80;
	printf("Partial ACK + same-batch SACK: fatal_sys=%u loss_flag=%u sack_cnt=%u\n",
		fatal_sys_count, !!(conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED), conn->sack.cnt);
	if (!bad) {
		ack_window(seq + 96, UINT16_MAX);
		REQUIRE(!(conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) && conn->sack.cnt == 0);
	}
	capture_fatal = false;
	finish();
	return bad;
}

static int check_exit_same_batch_sack(uint32_t seq)
{
	/* Exiting recovery and receiving a new SACK in the same batch must not see
	 * stale pre-ACK SACK extents in ii_tcp_conn_on_wire_bytes(). */
	capture_fatal = true;
	start(seq, false);
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	send_bytes(32);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(conn->sent_seq == seq + 64);
	input(sack(seq, seq + 32, seq + 64));
	REQUIRE((conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) && conn->sack.cnt == 1);
	send_bytes(32);
	poll_frames(NULL, 0);
	REQUIRE(conn->sent_seq == seq + 96);
	struct frame *batch[2] = {
		segment(II_TCP_FLAG_ACK, seq + 64, UINT16_MAX, NULL, 0, ""),
		sack(seq + 64, seq + 80, seq + 96),
	};
	poll_frames(batch, 2);
	int bad = fatal_sys_count != 0
		|| !(conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED)
		|| conn->sack.cnt != 1
		|| conn->sack.extent[0].v != seq + 80;
	printf("Recovery exit + same-batch SACK: fatal_sys=%u loss_flag=%u sack_cnt=%u\n",
		fatal_sys_count, !!(conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED), conn->sack.cnt);
	capture_fatal = false;
	finish();
	return bad;
}

static int check_second_hole_and_reopen(uint32_t seq)
{
	int bad = 0;

	/* 1. An ACK for a part of the loss: recovery goes on, and three more duplicates resend the next hole. */
	capture_fatal = true;
	start(seq, false);
	for (int i = 0; i < 4; i++)
		send_bytes(1320);
	poll_frames(NULL, 0);
	uint32_t holes[4] = {seq + 1320, seq + 2640, seq + 3960, seq + 5280};
	for (int i = 0; i < 3; i++)
		input(multi_sack(seq, holes, 2));
	uint32_t part = last_seq + last_len; /* the peer got all that was resent */
	for (int i = 0; i < 4; i++)
		input(sack(part, seq + 3960, seq + 5280));
	int b1 = last_seq != part || part + last_len != seq + 3960 || fatal_sys_count;
	printf("Second hole after an ACK for the first: %u bytes resent at %u\n", last_len, last_seq - seq);
	finish();
	capture_fatal = false;
	bad |= b1;

	/* 2. After a loss and win=0, reopening the window must send newly queued data immediately. */
	start(seq, false);
	send_bytes(1320);
	send_bytes(1320);
	send_bytes(1320);
	poll_frames(NULL, 0);
	input(sack_win(seq, 0, seq + 1320, seq + 3960));
	REQUIRE((conn->flags & II_TCP_CONN_FLAGS_PEER_RX_FAILED) && conn->peer_win == 0);
	send_bytes(1320);
	poll_frames(NULL, 0);
	unsigned tx0 = transmissions;
	engine.now_ms += 10;
	ack_window(seq, UINT16_MAX);
	int b2 = transmissions != tx0 + 1 || last_seq != seq + 3960 || last_len != 1320;
	printf("Loss + win=0 reopen: new_tx=%u seq_off=%u len=%u\n",
		transmissions - tx0, last_seq - seq, last_len);
	finish();
	bad |= b2;

	return bad;
}

static int check_late_resend(uint32_t seq)
{
	/* Three duplicate SACKs and the ACK for all of it in one poll: a later
	 * SACK alone must not resend anything. */
	start(seq, false);
	conn->flags |= II_TCP_CONN_FLAGS_NAGLE_DISABLED;
	send_bytes(32);
	send_bytes(32);
	poll_frames(NULL, 0);
	struct frame *batch[4];
	for (int i = 0; i < 3; i++)
		batch[i] = sack(seq, seq + 32, seq + 64);
	batch[3] = segment(II_TCP_FLAG_ACK, seq + 64, UINT16_MAX, NULL, 0, "");
	poll_frames(batch, 4);
	send_bytes(32);
	send_bytes(32);
	poll_frames(NULL, 0);
	unsigned tx0 = transmissions;
	input(sack(seq + 64, seq + 96, seq + 128));
	int bad = transmissions != tx0;
	printf("One SACK after a finished recovery: %u segments resent\n", transmissions - tx0);
	finish();
	return bad;
}

/* A peer with a 64 KiB window that loses two data segments of a stream. */
#define STREAM (400U * 1320)
static struct {
	bool got[STREAM + 1];
	uint32_t next;
	unsigned segments, lose[2], ack_cnt;
	struct frame *acks[64];
} lossy;

static void lossy_peer(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned len)
{
	(void)f;
	(void)opt_len;
	uint32_t l = ii_ntohl(ii_read_uint32(tcp + 4)) - 1000, r = l + len;
	if (!len || ++lossy.segments == lossy.lose[0] || lossy.segments == lossy.lose[1])
		return;
	memset(lossy.got + l, 1, len);
	while (lossy.got[lossy.next])
		lossy.next++;
	while (l > lossy.next && lossy.got[l - 1])
		l--;
	while (lossy.got[r])
		r++;
	REQUIRE(lossy.ack_cnt < 64);
	lossy.acks[lossy.ack_cnt++] = l > lossy.next ? sack(1000 + lossy.next, 1000 + l, 1000 + r) :
		segment(II_TCP_FLAG_ACK, 1000 + lossy.next, UINT16_MAX, NULL, 0, "");
}

static int check_two_losses(void)
{
	static const unsigned gaps[] = {3, 4, 5, 7, 10, 20, 50, 100, 150};
	unsigned runs = 0, still = 0, longest = 0;
	capture_fatal = true;
	for (unsigned first = 5; first < 200; first += 13)
		for (unsigned g = 0; g < sizeof(gaps) / sizeof(gaps[0]); g++) {
			start(1000, false);
			memset(&lossy, 0, sizeof(lossy));
			lossy.lose[0] = first;
			lossy.lose[1] = first + gaps[g];
			on_tx = lossy_peer;
			uint32_t began = engine.now_ms;
			while (lossy.next < STREAM && !close_count && engine.now_ms - began < 60000) {
				while (conn->seq != 1000 + STREAM && ii_pb_ring_num_used(&conn->tx_ring)
						+ ii_pb_ring_num_used(&conn->sent_ring) < II_CONF_TCP_RING_SLOT_LEN - 1)
					send_bytes(1320);
				struct frame *acks[64];
				unsigned n = lossy.ack_cnt;
				memcpy(acks, lossy.acks, sizeof(acks));
				lossy.ack_cnt = 0;
				poll_frames(acks, n);
				if (!n && !lossy.ack_cnt)
					engine.now_ms++;
			}
			runs++;
			still += lossy.next < STREAM;
			if (engine.now_ms - began > longest)
				longest = engine.now_ms - began;
			for (unsigned i = 0; i < lossy.ack_cnt; i++)
				free(lossy.acks[i]);
			on_tx = NULL;
			finish();
		}
	printf("Two lost segments, 3 to 150 apart: %u of %u streams stand still after 60 s, longest %u ms\n",
		still, runs, longest);
	capture_fatal = false;
	return !!still;
}

int main(void)
{
	int failed = check_flow_cap(100);
	failed |= check_jump_past_loss(100);
	failed |= check_jump_past_loss(UINT32_MAX - 63);
	failed |= check_partial_same_batch(100);
	failed |= check_exit_same_batch_sack(100);
	failed |= check_second_hole_and_reopen(100);
	failed |= check_late_resend(100);
	failed |= check_two_losses();
	if (failed) fprintf(stderr, "recovery-window: broken recovery exit or peer window overrun\n");
	return failed;
}
