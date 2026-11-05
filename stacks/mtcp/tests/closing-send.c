#define _GNU_SOURCE
/* Production TCP state/send functions with simulated IP output and timers. */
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

#define TCP_MAX_WINDOW 65535
#define ACK_PIGGYBACK TRUE
#define TRY_SEND_BEFORE_QUEUE FALSE
#define RECOVERY_AFTER_LOSS TRUE
#define SELECTIVE_WRITE_EVENT_NOTIFY TRUE

struct mtcp_config CONFIG;
static mtcp_manager_t active_manager;
static union {
	uint64_t align;
	uint8_t bytes[4096];
} packet;
struct capture {
	uint32_t seq;
	unsigned fin, ack;
	unsigned len;
	char data[64];
};
static struct capture captured[32];
static unsigned capture_count;
static int fail_packet;

mtcp_manager_t GetMTCPManager(mctx_t ctx) { (void)ctx; return active_manager; }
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
void RemoveFromTimeoutList(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }
void AddtoRTOList(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }
void RemoveFromRTOList(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }
void UpdateRetransmissionTimer(mtcp_manager_t m, tcp_stream *s, uint32_t t)
{ (void)m; (void)s; (void)t; }
void AddtoTimewaitList(mtcp_manager_t m, tcp_stream *s, uint32_t t)
{ (void)m; (void)s; (void)t; }
void DestroyTCPStream(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; abort(); }
void RaiseWriteEvent(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }
void RaiseReadEvent(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }
void RaiseCloseEvent(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }
void RaiseErrorEvent(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; }
void EstimateRTT(mtcp_manager_t m, tcp_stream *s, uint32_t t)
{ (void)m; (void)s; (void)t; }
int SeqIsSacked(tcp_stream *s, uint32_t seq) { (void)s; (void)seq; return 0; }
void ParseSACKOption(tcp_stream *s, uint32_t seq, uint8_t *p, int n)
{ (void)s; (void)seq; (void)p; (void)n; }
static int ProcessTCPPayload(mtcp_manager_t m, tcp_stream *s, uint32_t t,
		uint8_t *p, uint32_t seq, int n)
{ (void)m; (void)s; (void)t; (void)p; (void)seq; (void)n; abort(); }

#include "options.inc"
#include "packet.inc"

int SendTCPPacket(mtcp_manager_t m, tcp_stream *s, uint32_t t,
		uint8_t flags, uint8_t *data, uint16_t len)
{
	int ret;
	struct tcphdr *tcp;
	if (fail_packet)
		return -2;
	ret = NativeSendTCPPacket(m, s, t, flags, data, len);
	tcp = (struct tcphdr *)packet.bytes;
	struct capture *c;
	assert(ret >= 0 && capture_count < sizeof(captured) / sizeof(captured[0]));
	c = &captured[capture_count++];
	c->seq = ntohl(tcp->seq);
	c->fin = tcp->fin;
	c->ack = tcp->ack;
	c->len = len;
	assert(len <= sizeof(c->data));
	memcpy(c->data, packet.bytes + (tcp->doff << 2), len);
	return ret;
}

#include "output.inc"
#include "sendbuf.inc"
#include "ack.inc"
#include "rto.inc"
#include "close.inc"
#include "appcalls.inc"

static void expect_packet(unsigned i, uint32_t seq, unsigned fin,
		const char *data, unsigned len)
{
	assert(i < capture_count);
	assert(captured[i].seq == seq && captured[i].ack && captured[i].fin == fin);
	assert(captured[i].len == len);
	if (len)
		assert(memcmp(captured[i].data, data, len) == 0);
}

int main(void)
{
	static unsigned char request[] = "abcdef";
	struct mtcp_manager manager = {0};
	struct mtcp_thread_context engine = {0};
	struct socket_map socket = {0};
	struct mtcp_sender sender = {0};
	struct tcp_send_buffer buffer = {0};
	struct tcp_send_vars snd = {0};
	struct tcp_recv_vars rcv = {0};
	tcp_stream stream = {0};
	struct tcphdr peer = {0};

	CONFIG.max_concurrency = 16;
	active_manager = &manager;
	manager.ctx = &engine;
	manager.smap = &socket;
	socket.stream = &stream;
	stream.socket = &socket;
	manager.g_sender = &sender;
	manager.connectq = CreateStreamQueue(16);
	manager.sendq = CreateStreamQueue(16);
	manager.ackq = CreateStreamQueue(16);
	manager.closeq = CreateStreamQueue(16);
	manager.resetq = CreateStreamQueue(16);
	manager.destroyq = CreateStreamQueue(16);
	manager.closeq_int = CreateInternalStreamQueue(16);
	manager.resetq_int = CreateInternalStreamQueue(16);
	TAILQ_INIT(&sender.control_list);
	TAILQ_INIT(&sender.send_list);
	TAILQ_INIT(&sender.ack_list);
	buffer.data = buffer.head = request;
	buffer.head_seq = 101;
	buffer.len = 6;
	buffer.size = 64;
	snd.sndbuf = &buffer;
	snd.nif_out = -1;
	snd.mss = snd.eff_mss = 1460;
	snd.cwnd = 4096;
	snd.ssthresh = 8192;
	snd.snd_una = 101;
	snd.peer_wnd = 0;
	snd.fss = 107;
	snd.rto = 500;
	rcv.rcv_wnd = 4096;
	stream.sndvar = &snd;
	stream.rcvvar = &rcv;
	stream.state = TCP_ST_ESTABLISHED;
	stream.snd_nxt = 101;
	stream.rcv_nxt = 2000;
	assert(pthread_spin_init(&snd.write_lock, PTHREAD_PROCESS_PRIVATE) == 0);
	AddtoSendList(&manager, &stream);
	AddtoControlList(&manager, &stream, 98);
	assert(CloseStreamSocket(NULL, 0) == 0);
	assert(stream.closed && (stream.app_req & STREAM_REQ_QUEUED));

	/* The real application-call handler defers close behind a control entry. */
	HandleApplicationCalls(&manager, 98);
	assert(snd.on_closeq_int && manager.closeq_int->count == 1);
	assert(stream.state == TCP_ST_ESTABLISHED && !stream.control_list_waiting);
	WriteTCPControlList(&manager, &sender, 99, 1);
	expect_packet(0, 101, 0, NULL, 0);
	capture_count = 0;
	HandleApplicationCalls(&manager, 99);
	assert(!snd.on_closeq_int && stream.state == TCP_ST_FIN_WAIT_1);
	assert(snd.on_control_list && snd.on_send_list && !stream.control_list_waiting);

	/* Peer FIN while our request is held back by a zero send window. */
	peer.doff = 5;
	peer.ack = 1;
	peer.fin = 1;
	Handle_TCP_ST_FIN_WAIT_1(&manager, 100, &stream, &peer,
			2000, 101, NULL, 0, 0);
	assert(stream.state == TCP_ST_CLOSING && stream.rcv_nxt == 2001);
	WriteTCPControlList(&manager, &sender, 100, 1);
	expect_packet(0, 101, 0, NULL, 0);
	assert(stream.control_list_waiting && !snd.on_control_list);
	WriteTCPDataList(&manager, &sender, 701, 1);
	assert(snd.on_send_list && snd.is_wack && snd.on_ack_list);
	WriteTCPACKList(&manager, &sender, 701, 1);
	expect_packet(1, 100, 0, NULL, 0);
	assert(!snd.is_wack && !snd.on_ack_list && snd.on_send_list);

	/* The peer advertises space; the actual ACK handler reopens the window. */
	peer.fin = 0;
	Handle_TCP_ST_CLOSING(&manager, 702, &stream, &peer, 2001, 101, 0, 4096);
	assert(snd.peer_wnd == 4096);
	EnqueueACK(&manager, &stream, 702, ACK_OPT_WACK);
	WriteTCPDataList(&manager, &sender, 703, 1);
	expect_packet(2, 101, 0, "abcdef", 6);
	assert(!snd.on_send_list && snd.on_ack_list && !snd.on_control_list);
	fail_packet = 1;
	WriteTCPACKList(&manager, &sender, 703, 1);
	assert(snd.on_ack_list && stream.control_list_waiting && !snd.on_control_list);
	fail_packet = 0;
	WriteTCPACKList(&manager, &sender, 704, 1);
	expect_packet(3, 106, 0, NULL, 0);
	assert(!snd.on_ack_list && snd.on_control_list && !stream.control_list_waiting);
	WriteTCPControlList(&manager, &sender, 705, 1);
	expect_packet(4, 107, 1, NULL, 0);
	assert(!snd.on_control_list && sender.control_list_cnt == 0);
	WriteTCPControlList(&manager, &sender, 706, 1);
	assert(capture_count == 5);

	/* RTO rewinds to unacknowledged data: ACK the peer first, retransmit data,
	 * then retransmit FIN at its original sequence. */
	assert(HandleRTO(&manager, 1204, &stream) == 0);
	assert(stream.snd_nxt == 101 && snd.on_send_list);
	AddtoControlList(&manager, &stream, 1205);
	WriteTCPControlList(&manager, &sender, 1205, 1);
	expect_packet(5, 101, 0, NULL, 0);
	WriteTCPDataList(&manager, &sender, 1206, 1);
	expect_packet(6, 101, 0, "abcdef", 6);
	WriteTCPControlList(&manager, &sender, 1207, 1);
	expect_packet(7, 107, 1, NULL, 0);
	assert(capture_count == 8);
	DestroyStreamQueue(manager.connectq);
	DestroyStreamQueue(manager.sendq);
	DestroyStreamQueue(manager.ackq);
	DestroyStreamQueue(manager.closeq);
	DestroyStreamQueue(manager.resetq);
	DestroyStreamQueue(manager.destroyq);
	DestroyInternalStreamQueue(manager.closeq_int);
	DestroyInternalStreamQueue(manager.resetq_int);
	pthread_spin_destroy(&snd.write_lock);
	puts("PASS simulated deferred close, simultaneous FIN, zero window and retransmission");
	return 0;
}
