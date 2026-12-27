/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 */
#include "fault-engine.h"

static unsigned tx_sport2;

static void count_sport2(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned payload_len)
{
	(void)f;
	(void)opt_len;
	if (payload_len && ii_ntohs(ii_read_uint16(tcp + 2)) == 12346)
		tx_sport2++;
}

static struct frame *sack2(uint16_t sport, uint32_t ack,
		uint32_t l0, uint32_t r0, uint32_t l1, uint32_t r1)
{
	uint8_t opts[20] = {5, 18};
	ii_write_uint32(opts + 2, ii_htonl(l0));
	ii_write_uint32(opts + 6, ii_htonl(r0));
	ii_write_uint32(opts + 10, ii_htonl(l1));
	ii_write_uint32(opts + 14, ii_htonl(r1));
	opts[18] = 1;
	opts[19] = 1;
	return segment_at(sport, II_TCP_FLAG_ACK, 101, ack, UINT16_MAX, opts, sizeof(opts), NULL, 0);
}

static struct frame *sack1(uint16_t sport, uint32_t ack, uint32_t l0, uint32_t r0)
{
	uint8_t opts[12] = {5, 10};
	ii_write_uint32(opts + 2, ii_htonl(l0));
	ii_write_uint32(opts + 6, ii_htonl(r0));
	return segment_at(sport, II_TCP_FLAG_ACK, 101, ack, UINT16_MAX, opts, sizeof(opts), NULL, 0);
}

static void send_on(struct ii_tcp_conn *c, unsigned len)
{
	struct frame *m = calloc(1, sizeof(*m));
	REQUIRE(m && len <= sizeof(m->bytes));
	m->size = len;
	for (unsigned i = 0; i < len; i++)
		m->bytes[i] = (uint8_t)i;
	REQUIRE(!iip_tcp_send(&engine, c, &m, 1, &engine));
}

static int check_re_sack(uint32_t seq, bool shorter)
{
	/* A block that comes again shorter or longer; a second connection shows
	 * whether the poll goes on after the first. */
	capture_fatal = true;
	tx_sport2 = 0;
	on_tx = count_sport2;
	start(seq, false);
	struct ii_tcp_conn *c0 = conn;
	/* Open a second connection on peer port 12346 in the same workspace. */
	const uint8_t syn[] = {2, 4, 5, 180, 4, 2, 1, 1};
	input(segment_at(12346, II_TCP_FLAG_SYN, 100, 0, UINT16_MAX, syn, sizeof(syn), NULL, 0));
	input(segment_at(12346, II_TCP_FLAG_ACK, 101, seq, UINT16_MAX, NULL, 0, NULL, 0));
	struct ii_tcp_conn *c1 = conn;
	REQUIRE(c1 && c1 != c0 && c1->state == II_TCP_STATE_ESTABLISHED);

	for (int i = 0; i < 4; i++)
		send_on(c0, 32);
	poll_frames(NULL, 0);
	REQUIRE(transmissions == 4);

	/* Three plain duplicate ACKs make the same poll resend from the SACK queue. */
	send_on(c1, 32);
	struct frame *batch[5];
	for (int i = 0; i < 3; i++)
		batch[i] = segment_at(12345, II_TCP_FLAG_ACK, 101, seq, UINT16_MAX, NULL, 0, NULL, 0);
	if (shorter) {
		batch[3] = sack2(12345, seq, seq + 32, seq + 64, seq + 96, seq + 128);
		batch[4] = sack1(12345, seq, seq + 32, seq + 48);
	} else {
		batch[3] = sack2(12345, seq, seq + 32, seq + 48, seq + 96, seq + 128);
		batch[4] = sack1(12345, seq, seq + 32, seq + 64);
	}
	poll_frames(batch, 5);
	int bad = fatal_sys_count != 0
		|| c0->sack.cnt != 2
		|| c0->sack.extent[0].v != seq + 32
		|| c0->sack.extent[0].l != 32
		|| c0->sack.extent[1].v != seq + 96
		|| c0->sack.extent[1].l != 32
		|| tx_sport2 != 1;
	printf("%s re-SACK: fatal_sys=%u sack_order=[%u+%u,%u+%u] conn1_tx=%u\n",
		shorter ? "Shorter" : "Longer", fatal_sys_count,
		c0->sack.extent[0].v - seq, c0->sack.extent[0].l,
		c0->sack.extent[1].v - seq, c0->sack.extent[1].l, tx_sport2);
	on_tx = NULL;
	capture_fatal = false;
	REQUIRE(iip_tcp_abort(&engine, c0, &engine) == IIP_TCP_ABORT_RESET_QUEUED);
	REQUIRE(iip_tcp_abort(&engine, c1, &engine) == IIP_TCP_ABORT_RESET_QUEUED);
	poll_frames(NULL, 0);
	REQUIRE(close_count == 2 && !engine.pbs.used_cnt && !engine.tcp_conns.used_cnt);
	return bad;
}

static int check_shrink_two(uint32_t seq)
{
	capture_fatal = true;
	start(seq, false);
	for (int i = 0; i < 4; i++)
		send_bytes(32);
	poll_frames(NULL, 0);
	input(sack2(12345, seq, seq + 32, seq + 64, seq + 96, seq + 128));
	REQUIRE(conn->sack.cnt == 2 && !fatal_sys_count);
	ack_window(seq + 128, UINT16_MAX);
	int bad = fatal_sys_count != 0 || conn->sack.cnt != 0 || credited != 128;
	printf("Cumulative ACK closing 2 SACK blocks: fatal_sys=%u sack_cnt=%u credited=%u\n",
		fatal_sys_count, conn->sack.cnt, credited);
	capture_fatal = false;
	finish();
	return bad;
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

static int check_subset_and_full_repeat(uint32_t seq)
{
	/* 1. Strictly contained and right-aligned subset SACKs must not truncate the enclosing block. */
	start(seq, false);
	send_bytes(128);
	poll_frames(NULL, 0);
	input(sack1(12345, seq, seq + 32, seq + 96));
	REQUIRE(conn->sack.cnt == 1 && conn->sack.extent[0].v == seq + 32 && conn->sack.extent[0].l == 64);
	input(sack1(12345, seq, seq + 48, seq + 64));
	uint16_t len_strict = conn->sack.extent[0].l;
	input(sack1(12345, seq, seq + 64, seq + 96));
	uint16_t len_right = conn->sack.extent[0].l;
	int bad_sub = conn->sack.cnt != 1 || conn->sack.extent[0].v != seq + 32
		|| len_strict != 64 || len_right != 64;
	printf("Subset SACK inside [32..96): len after [48..64)=%u, after [64..96)=%u\n",
		len_strict, len_right);
	finish();

	/* 2. Repeating or extending a 4-block SACK must not wipe conn->sack,
	 * while a genuine 5th disjoint block before extent[0] or after extent[3] must return BUF_FULL cleanly. */
	start(seq, false);
	for (int i = 0; i < 6; i++)
		send_bytes(64);
	poll_frames(NULL, 0);
	uint32_t e4[8] = {
		seq + 64, seq + 96,
		seq + 128, seq + 160,
		seq + 192, seq + 224,
		seq + 256, seq + 288,
	};
	input(multi_sack(seq, e4, 4));
	unsigned c1 = conn->sack.cnt;
	input(multi_sack(seq, e4, 4));
	unsigned c2 = conn->sack.cnt;
	/* Extend block 1 in place while full. */
	input(sack1(12345, seq, seq + 112, seq + 160));
	unsigned c3 = conn->sack.cnt;
	uint16_t ext_len = c3 > 1 ? conn->sack.extent[1].l : 0;
	int bad_rep = c1 != 4 || c2 != 4 || c3 != 4 || ext_len != 48;
	/* 5th disjoint block strictly before extent[0]: must clear cleanly without FATAL_MEM. */
	input(sack1(12345, seq, seq + 16, seq + 32));
	unsigned c_before = conn->sack.cnt;
	unsigned c_after = 0;
	int bad_ovf = c_before != 0;
	if (!bad_rep && !bad_ovf) {
		/* Refill 4 blocks, then 5th disjoint block strictly after extent[3]. */
		input(multi_sack(seq, e4, 4));
		REQUIRE(conn->sack.cnt == 4);
		input(sack1(12345, seq, seq + 320, seq + 352));
		c_after = conn->sack.cnt;
		bad_ovf |= c_after != 0;
	}
	printf("4-block SACK repeat/extend/5th: cnt=%u->%u->%u(ext=%u) ovf_before=%u ovf_after=%u\n",
		c1, c2, c3, ext_len, c_before, c_after);
	finish();
	return bad_sub || bad_rep || bad_ovf;
}

int main(void)
{
	int failed = check_re_sack(100, true);
	failed |= check_re_sack(100, false);
	failed |= check_shrink_two(100);
	failed |= check_shrink_two(UINT32_MAX - 63);
	failed |= check_subset_and_full_repeat(100);
	failed |= check_subset_and_full_repeat(UINT32_MAX - 95);
	if (failed) fprintf(stderr, "sack-extent: SACK extent queue corrupted or hit FATAL_SYS\n");
	return failed;
}
