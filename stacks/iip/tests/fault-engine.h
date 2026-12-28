/* SPDX-License-Identifier: MIT
 * Copyright (c) 2025-2026 Minhu Wang
 * In-memory Ethernet link for iip's native TCP input, output and timers.
 * One connection per case. Time advances only when the test moves now_ms.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct frame {
	uint16_t size;
	uint8_t bytes[1514];
};

static struct iip_workspace engine;
static struct ii_tcp_conn *conn;
static unsigned delivered, credited, close_count, transmissions;
static uint32_t last_seq;
static uint16_t last_len, advertised_mss, first_len;
static uint8_t last_payload[1460];
static bool capture_fatal;
static unsigned fatal_sys_count, fatal_mem_count;
static int buffers = -1; /* how many packets iip still gets; -1: no end */
static void (*on_tx)(const struct frame *f, const uint8_t *tcp, unsigned opt_len, unsigned payload_len);

static void transmit(struct frame *frame);
static struct frame *buffer(const struct frame *copy_of);
#define REQUIRE(expr) do { if (!(expr)) { \
	fprintf(stderr, "%s:%d: invalid test state: %s\n", __FILE__, __LINE__, #expr); exit(2); \
} } while (0)
#define IIP_PKT_P struct frame *
#define IIP_OPAQUE_P void *
#define IIP_OPS_ERROR_FATAL_SYS() do { if (capture_fatal) fatal_sys_count++; else REQUIRE(0); } while (0)
#define IIP_OPS_ERROR_FATAL_EXT() REQUIRE(capture_fatal)
#define IIP_OPS_ERROR_FATAL_MEM() do { if (capture_fatal) fatal_mem_count++; else REQUIRE(0); } while (0)
#define IIP_OPS_DEBUG_PRINTF(...) ((void)0)
#define IIP_OPS_PKT_ALLOC() do { *pkt = buffer(NULL); iip_ret_int = !*pkt; } while (0)
#define IIP_OPS_PKT_CLONE() do { *cloned_pkt = buffer(pkt); iip_ret_int = !*cloned_pkt; } while (0)
#define IIP_OPS_PKT_FREE() do { free(pkt); iip_ret_int = 0; } while (0)
#define IIP_OPS_PKT_GET_CAPACITY() do { iip_ret_len = sizeof(pkt->bytes); } while (0)
#define IIP_OPS_PKT_GET_LEN() do { iip_ret_len = pkt->size; } while (0)
#define IIP_OPS_PKT_SET_LEN() do { pkt->size = len; iip_ret_int = 0; } while (0)
#define IIP_OPS_PKT_DATA_READ() do { REQUIRE(off + len <= sizeof(pkt->bytes)); \
	memcpy(buf, pkt->bytes + off, len); iip_ret_long = len; } while (0)
#define IIP_OPS_PKT_DATA_WRITE() do { REQUIRE(off + len <= sizeof(pkt->bytes)); \
	memcpy(pkt->bytes + off, buf, len); iip_ret_long = len; } while (0)
#define IIP_OPS_ETHERNET_HDR_CRAFT() do { memset(buf, 0, 12); \
	memcpy(buf + 12, &proto_be, 2); iip_ret_int = 0; } while (0)
#define IIP_OPS_ETHERNET_PUSH() do { transmit(pkt); iip_ret_int = 0; } while (0)
#define IIP_OPS_TCP_ACCEPTED() do { conn = conn_id; iip_ret_int = 0; } while (0)
#define IIP_OPS_TCP_PAYLOAD() do { delivered += pb_id->tcp.payload_len - pb_id->tcp.inc_head \
	- pb_id->tcp.dec_tail; iip_ret_int = 0; } while (0)
#define IIP_OPS_TCP_ACKED() do { credited += pb_id->tcp.payload_len; } while (0)
#define IIP_OPS_TCP_CLOSED() do { close_count++; iip_ret_int = 0; } while (0)
#include "../iip/main.c"

static struct frame *buffer(const struct frame *copy_of)
{
	if (!buffers)
		return NULL;
	buffers -= buffers > 0;
	struct frame *f = calloc(1, sizeof(*f));
	REQUIRE(f);
	if (copy_of)
		*f = *copy_of;
	return f;
}

static void transmit(struct frame *frame)
{
	uint8_t *tcp = frame->bytes + 34;
	unsigned off = 34 + (tcp[12] >> 4) * 4;
	REQUIRE(frame->size >= off && off >= 54);
	if (on_tx)
		on_tx(frame, tcp, off - 54, frame->size - off);
	if (tcp[13] & II_TCP_FLAG_SYN) {
		REQUIRE(tcp[20] == 2 && tcp[21] == 4);
		advertised_mss = ii_ntohs(ii_read_uint16(tcp + 22));
	}
	if (frame->size > off) {
		last_seq = ii_ntohl(ii_read_uint32(tcp + 4));
		last_len = frame->size - off;
		memcpy(last_payload, frame->bytes + off, last_len);
		if (!transmissions++) first_len = last_len;
	}
	free(frame);
}

static struct frame *segment_at(uint16_t sport, uint8_t flags, uint32_t seq, uint32_t ack,
		uint16_t win, const uint8_t *opts, unsigned optlen, const uint8_t *data, unsigned datalen)
{
	struct frame *f = calloc(1, sizeof(*f));
	REQUIRE(f && optlen % 4 == 0 && optlen <= 40 && 34 + 20 + optlen + datalen <= sizeof(f->bytes));
	uint8_t *ip = f->bytes + 14, *tcp = ip + 20;
	uint16_t len = 20 + optlen + datalen;
	f->size = 34 + len;
	f->bytes[12] = 8;
	ip[0] = 0x45;
	ii_write_uint16(ip + 2, ii_htons(20 + len));
	ip[8] = 64;
	ip[9] = 6;
	ii_write_uint32(ip + 12, ii_htonl(0x0a000002));
	ii_write_uint32(ip + 16, ii_htonl(0x0a000001));
	ii_write_uint16(tcp, ii_htons(sport));
	ii_write_uint16(tcp + 2, ii_htons(8080));
	ii_write_uint32(tcp + 4, ii_htonl(seq));
	ii_write_uint32(tcp + 8, ii_htonl(ack));
	tcp[12] = (5 + optlen / 4) << 4;
	tcp[13] = flags;
	ii_write_uint16(tcp + 14, ii_htons(win));
	if (optlen) memcpy(tcp + 20, opts, optlen);
	if (datalen) memcpy(tcp + 20 + optlen, data, datalen);
	uint8_t pseudo[12] = { [9] = 6 };
	memcpy(pseudo, ip + 12, 8);
	ii_write_uint16(pseudo + 10, ii_htons(len));
	const uint8_t *parts[] = {ip, pseudo, tcp};
	uint16_t lengths[] = {20, 12, len};
	ii_write_uint16(ip + 10, ii_htons(ii_csum16(parts, lengths, 1, 0)));
	ii_write_uint16(tcp + 16, ii_htons(ii_csum16(parts + 1, lengths + 1, 2, 0)));
	return f;
}

static struct frame *segment(uint8_t flags, uint32_t ack, uint16_t win,
		const uint8_t *opts, unsigned optlen, const char *data)
{
	return segment_at(12345, flags, flags & II_TCP_FLAG_SYN ? 100 : 101, ack, win,
		opts, optlen, (const uint8_t *)data, strlen(data));
}

static void poll_frames(struct frame **frames, unsigned n)
{
	uint32_t next;
	REQUIRE(!iip_run(&engine, frames, n, &next, &engine));
}

static void input(struct frame *f) { poll_frames(&f, 1); }
static void ack_window(uint32_t ack, uint16_t win)
{
	input(segment(II_TCP_FLAG_ACK, ack, win, NULL, 0, ""));
}

static struct frame *sack(uint32_t ack, uint32_t left, uint32_t right)
{
	uint8_t opts[12] = {5, 10};
	ii_write_uint32(opts + 2, ii_htonl(left));
	ii_write_uint32(opts + 6, ii_htonl(right));
	return segment(II_TCP_FLAG_ACK, ack, UINT16_MAX, opts, sizeof(opts), "");
}

static void start_opts(uint32_t seq, const uint8_t *syn, unsigned optlen, uint16_t win)
{
	memset(&engine, 0, sizeof(engine));
	for (unsigned i = 0; i < II_CONF_POOL_NUM_PB; i++) engine.pbs.queue[i] = i;
	for (unsigned i = 0; i < II_CONF_POOL_NUM_TCP_CONN; i++) engine.tcp_conns.queue[i] = i;
	engine.tcp.iss = seq - 1;
	conn = NULL;
	delivered = credited = close_count = transmissions = first_len = advertised_mss = fatal_sys_count = fatal_mem_count = 0;
	input(segment(II_TCP_FLAG_SYN, 0, win, syn, optlen, ""));
	ack_window(seq, win);
	REQUIRE(conn && conn->state == II_TCP_STATE_ESTABLISHED && conn->acked_seq == seq);
}

static void start_ws(uint32_t seq, bool timestamps, uint8_t ws)
{
	uint8_t syn[24] = {2, 4, 5, 180, 4, 2, 1, 1};
	unsigned optlen = 8;
	if (timestamps) {
		const uint8_t ts[] = {8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1};
		memcpy(syn + optlen, ts, sizeof(ts));
		optlen += sizeof(ts);
	}
	if (ws) {
		syn[optlen++] = 3;
		syn[optlen++] = 3;
		syn[optlen++] = ws;
		syn[optlen++] = 1;
	}
	start_opts(seq, syn, optlen, UINT16_MAX);
}

static void start(uint32_t seq, bool timestamps) { start_ws(seq, timestamps, 0); }

static void send_bytes(unsigned len)
{
	struct frame *m = calloc(1, sizeof(*m));
	REQUIRE(m && len <= sizeof(m->bytes));
	m->size = len;
	for (unsigned i = 0; i < len; i++) m->bytes[i] = (uint8_t)i;
	REQUIRE(!iip_tcp_send(&engine, conn, &m, 1, &engine));
}

static void expire(void)
{
	engine.now_ms = conn->rto_expire;
	poll_frames(NULL, 0);
}

static void finish(void)
{
	if (!close_count) {
		REQUIRE(iip_tcp_abort(&engine, conn, &engine) == IIP_TCP_ABORT_RESET_QUEUED);
		poll_frames(NULL, 0);
	}
	REQUIRE(close_count == 1 && !engine.pbs.used_cnt && !engine.tcp_conns.used_cnt);
}
