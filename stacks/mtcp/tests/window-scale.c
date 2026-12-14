#define _GNU_SOURCE
/* Production SYN/ACK window encoding and peer option parsing at a 32 MiB rcvbuf. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mtcp.h"
#include "tcp_stream.h"
#include "tcp_in.h"
#include "tcp_out.h"
#include "tcp_util.h"
#include "ip_out.h"
#include "timer.h"
#include "debug.h"

#define TCP_CALCULATE_CHECKSUM TRUE
#define TCP_MAX_WINDOW 65535

#define RCVBUF (32u << 20)

struct mtcp_config CONFIG;
static union {
	uint64_t align;
	uint8_t bytes[4096];
} packet;

uint8_t *IPOutput(mtcp_manager_t m, tcp_stream *s, uint16_t len)
{
	(void)m; (void)s;
	assert(len <= sizeof(packet.bytes));
	memset(packet.bytes, 0, sizeof(packet.bytes));
	return packet.bytes;
}
uint16_t TCPCalcChecksum(uint16_t *b, uint16_t n, uint32_t s, uint32_t d)
{ (void)b; (void)n; (void)s; (void)d; return 0; }
void UpdateTimeoutList(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }
void AddtoRTOList(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }

#include "options.inc"
#include "packet.inc"
#include "parse.inc"

/* Returns the window field and, for a SYN, the window scale option. */
static uint16_t emit(mtcp_manager_t m, tcp_stream *s, uint8_t flags, int *wscale)
{
	struct tcphdr *tcp = (struct tcphdr *)packet.bytes;
	uint8_t *opt = packet.bytes + TCP_HEADER_LEN;
	unsigned i;

	assert(SendTCPPacket(m, s, 1, flags, NULL, 0) >= 0);
	*wscale = -1;
	for (i = 0; i + 3 <= (unsigned)(tcp->doff << 2) - TCP_HEADER_LEN; i++)
		if (opt[i] == TCP_OPT_WSCALE && opt[i + 1] == TCP_OPT_WSCALE_LEN) {
			*wscale = opt[i + 2];
			break;
		}
	return ntohs(tcp->window);
}

static void parse_peer_wscale(tcp_stream *s, uint8_t shift)
{
	uint8_t opt[4] = {TCP_OPT_NOP, TCP_OPT_WSCALE, TCP_OPT_WSCALE_LEN, shift};

	s->sndvar->wscale_peer = 0;
	ParseTCPOptions(s, 1, opt, sizeof(opt));
}

int main(void)
{
	struct mtcp_manager manager = {0};
	struct tcp_send_vars snd = {0};
	struct tcp_recv_vars rcv = {0};
	tcp_stream stream = {0};
	uint64_t advertised, full;
	uint16_t window;
	int wscale;

	CONFIG.mtu = 1500;
	CONFIG.rcvbuf_size = RCVBUF;
	stream.sndvar = &snd;
	stream.rcvvar = &rcv;
	stream.state = TCP_ST_ESTABLISHED;
	snd.mss = snd.eff_mss = TCP_DEFAULT_MSS;
	snd.nif_out = -1;
	/* As CreateTCPStream sets it. */
	snd.wscale_mine = TCP_DEFAULT_WSCALE;
	assert(TCP_DEFAULT_WSCALE <= TCP_MAX_WSCALE);

	/* An empty 32 MiB receive buffer, as ProcessTCPPayload computes rcv_wnd. */
	rcv.rcv_wnd = (uint32_t)CONFIG.rcvbuf_size;

	/* The SYN carries our shift and an unscaled window. */
	window = emit(&manager, &stream, TCP_FLAG_SYN | TCP_FLAG_ACK, &wscale);
	assert(wscale == TCP_DEFAULT_WSCALE);
	assert(window == TCP_MAX_WINDOW);

	/* Every later segment advertises the whole buffer. */
	window = emit(&manager, &stream, TCP_FLAG_ACK, &wscale);
	advertised = (uint64_t)window << TCP_DEFAULT_WSCALE;
	if (advertised < RCVBUF) {
		fprintf(stderr, "FAIL: window %u << %d = %llu < %u\n", window,
				TCP_DEFAULT_WSCALE, (unsigned long long)advertised, RCVBUF);
		return 1;
	}
	assert(advertised <= rcv.rcv_wnd && !stream.need_wnd_adv);
	full = advertised;

	/* A partly filled buffer: rounded down by less than one scale unit. */
	rcv.rcv_wnd = RCVBUF - 1448;
	window = emit(&manager, &stream, TCP_FLAG_ACK, &wscale);
	advertised = (uint64_t)window << TCP_DEFAULT_WSCALE;
	assert(advertised <= rcv.rcv_wnd);
	assert(rcv.rcv_wnd - advertised < (1u << TCP_DEFAULT_WSCALE));

	/* Peer shifts: up to 14 as sent, above 14 used as 14 (RFC 7323 2.3). */
	parse_peer_wscale(&stream, 0);
	assert(snd.wscale_peer == 0);
	parse_peer_wscale(&stream, 14);
	assert(snd.wscale_peer == 14);
	parse_peer_wscale(&stream, 15);
	assert(snd.wscale_peer == TCP_MAX_WSCALE);
	parse_peer_wscale(&stream, 255);
	assert(snd.wscale_peer == TCP_MAX_WSCALE);
	/* The largest peer window, as ProcessTCPPacket scales it, fits 32 bits. */
	assert(((uint64_t)TCP_MAX_WINDOW << snd.wscale_peer) ==
			((uint32_t)TCP_MAX_WINDOW << snd.wscale_peer));

	printf("PASS window scale %d advertises %llu of a %u-byte rcvbuf\n",
			TCP_DEFAULT_WSCALE, (unsigned long long)full, RCVBUF);
	return 0;
}
