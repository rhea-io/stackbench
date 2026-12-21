/*
 * close_after_fin.c - SIMULATED test of Caladan TCP after the peer's FIN and
 * after a close during the handshake
 *
 * Runs this tree's runtime/net/tcp.c (included below so that the test can
 * call its static timeout handler, as tcp_worker would), tcp_in.c, tcp_out.c
 * and tcp_debug.c on the runtime test doubles of runtime.c, against a
 * scripted peer. No IOKernel, ksched, DPDK or NIC is involved: this is no
 * evidence of real traffic.
 *
 * Reading the peer's data sends a window update before its FIN and none
 * once the FIN is in (CLOSE_WAIT, CLOSING, LAST_ACK, TIME_WAIT, CLOSED), on
 * every read path; ACKs that TCP requires still go out. A RST in TIME_WAIT
 * keeps the queued data readable, then end of stream, with no error, and
 * drops the state machine's reference once; a RST in the other synchronized
 * states still fails the connection with ECONNRESET.
 *
 * The peer's last data can share a segment with its FIN, as Linux sends
 * them: reads and peeks ending inside that segment, through tcp_read2() and
 * tcp_readv2(), in CLOSE_WAIT and TIME_WAIT, return every byte, then end of
 * stream, and POLLRDHUP comes only with the segment's last byte.
 *
 * tcp_accept() returns a connection in SYN_RECEIVED. Closing it there sends
 * nothing: the FIN follows the peer's ACK of our SYN|ACK, whatever segment
 * brings it. Until then the SYN|ACK is still retransmitted, a silent peer
 * times out, and a RST or tcp_abort() ends the connection, which is released
 * once. Closing an own dial in SYN_SENT still sends a RST.
 *
 * A new connection's default receive window is 32 MiB at window scale 10,
 * and it takes the peer's data past 128 KiB unread. The other cases run on
 * a 0x1FFFF window set through tcp_set_default_window().
 */

#include "tcp.c"

#include <stdio.h>
#include <sys/uio.h>

#include "sim.h"

#define PEER_PORT	8080
#define LISTEN_PORT	9090
#define PEER_ISS	0xffffd000u	/* the peer's stream wraps past 2^32 */
#define PEER_MSS	1460
#define PEER_WSCALE	7
/* the default receive window */
#define DEFAULT_WIN	(32u << 20)
/* the window the other cases run with */
#define CASE_WIN	0x1FFFF
/* more than CASE_WIN, well within DEFAULT_WIN */
#define BULK_LEN	(1u << 20)
/* more than CASE_WIN / 4, so reading it all reopens the window */
#define DATA_LEN	60000
/* the data in the segment carrying the peer's FIN */
#define FIN_DATA_LEN	1000

static const char *current;
static int failures;
static long base_mbufs, base_allocs;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			printf("SIMULATED: FAIL %s: %s (line %d)\n",	\
			       current, #cond, __LINE__);		\
			return false;					\
		}							\
	} while (0)

/* the peer's next sequence number, its FIN's, and the stream offset of
 * peer_nxt's payload */
static uint32_t peer_nxt, peer_fin;
static size_t peer_off;

/* native readiness as tcp.c and tcp_in.c publish it */
static unsigned int native, native_ever;

static void poll_set_cb(unsigned long data, unsigned int mask)
{
	native |= mask;
	native_ever |= mask;
}

static void poll_clear_cb(unsigned long data, unsigned int mask)
{
	native &= ~mask;
}

static uint8_t pattern(size_t off)
{
	return (uint8_t)((off * 2654435761u) >> 13);
}

static void begin(const char *name)
{
	current = name;
	sim_rcu_quiesce();
	base_mbufs = sim_live_mbufs;
	base_allocs = sim_live_allocs;
	sim_tx_count = 0;
}

/* a segment from the peer to local port <dport>, as net_rx_trans() passes it */
static struct mbuf *peer_mbuf(uint16_t dport, uint8_t flags, uint32_t seq,
			      uint32_t ack, const unsigned char *opts,
			      unsigned int optlen, size_t off, unsigned int len)
{
	struct mbuf *m = sim_rx_mbuf();
	struct ip_hdr *iphdr;
	struct tcp_hdr *tcphdr;
	unsigned char *payload;
	unsigned int i;

	mbuf_mark_network_offset(m);
	iphdr = mbuf_put_hdr(m, *iphdr);
	memset(iphdr, 0, sizeof(*iphdr));
	iphdr->version = IPVERSION;
	iphdr->header_len = sizeof(*iphdr) / sizeof(uint32_t);
	iphdr->len = hton16(sizeof(*iphdr) + sizeof(*tcphdr) + optlen + len);
	iphdr->proto = IPPROTO_TCP;
	iphdr->saddr = hton32(SIM_PEER_IP);
	iphdr->daddr = hton32(SIM_LOCAL_IP);

	tcphdr = mbuf_put_hdr(m, *tcphdr);
	memset(tcphdr, 0, sizeof(*tcphdr));
	tcphdr->sport = hton16(PEER_PORT);
	tcphdr->dport = hton16(dport);
	tcphdr->seq = hton32(seq);
	tcphdr->ack = hton32(ack);
	tcphdr->off = (sizeof(*tcphdr) + optlen) / sizeof(uint32_t);
	tcphdr->flags = flags;
	tcphdr->win = hton16(UINT16_MAX);
	if (optlen)
		memcpy(mbuf_put(m, optlen), opts, optlen);
	payload = mbuf_put(m, len);
	for (i = 0; i < len; i++)
		payload[i] = pattern(off + i);

	mbuf_pull(m, sizeof(*iphdr));
	return m;
}

/* delivers a segment from the peer as net_rx_trans() would */
static void peer_segment(tcpconn_t *c, uint8_t flags, uint32_t seq,
			 uint32_t ack, const unsigned char *opts,
			 unsigned int optlen, size_t off, unsigned int len)
{
	tcp_rx_conn(&c->e, peer_mbuf(c->e.laddr.port, flags, seq, ack, opts,
				     optlen, off, len));
}

static void peer_ack(tcpconn_t *c, uint32_t ack)
{
	peer_segment(c, TCP_ACK, peer_nxt, ack, NULL, 0, 0, 0);
}

static void peer_rst(tcpconn_t *c)
{
	/* what a closed Linux peer answers any ACK with: seq is our rcv_nxt */
	peer_segment(c, TCP_RST, peer_nxt, 0, NULL, 0, 0, 0);
}

/*
 * The peer sends <len> bytes acknowledging <ack>, then its FIN if <fin> in
 * a segment of its own (peer_data_fin() sends data and FIN together).
 */
static void peer_data(tcpconn_t *c, size_t len, bool fin, uint32_t ack)
{
	while (len > 0) {
		unsigned int seg = MIN(len, PEER_MSS);

		peer_segment(c, TCP_ACK | (seg == len ? TCP_PUSH : 0), peer_nxt,
			     ack, NULL, 0, peer_off, seg);
		peer_nxt += seg;
		peer_off += seg;
		len -= seg;
	}
	if (fin) {
		peer_segment(c, TCP_FIN | TCP_ACK, peer_nxt, ack, NULL, 0, 0, 0);
		peer_fin = peer_nxt++;
	}
}

/* the peer's last <len> bytes in the segment carrying its FIN, as Linux
 * sends them when its application closes with data still queued */
static void peer_data_fin(tcpconn_t *c, unsigned int len, uint32_t ack)
{
	peer_segment(c, TCP_FIN | TCP_PUSH | TCP_ACK, peer_nxt, ack, NULL, 0,
		     peer_off, len);
	peer_nxt += len;
	peer_off += len;
	peer_fin = peer_nxt++;
}

/* lets the delayed-ACK timer fire */
static void settle(tcpconn_t *c)
{
	sim_advance(TCP_ACK_TIMEOUT + ONE_MS);
	tcp_handle_timeouts(c, microtime());
}

/* lets the TIME_WAIT timer fire */
static void time_wait_timeout(tcpconn_t *c)
{
	sim_advance(TCP_TIME_WAIT_TIMEOUT + ONE_MS);
	tcp_handle_timeouts(c, microtime());
}

/* the last segment sent with an ACK */
static const struct sim_seg *last_ack(void)
{
	static const struct sim_seg none;
	unsigned int i = sim_tx_count;

	while (i-- > 0) {
		if (sim_tx[i].flags & TCP_ACK)
			return &sim_tx[i];
	}
	return &none;
}

/* the right edge of the receive window the last ACK advertised */
static uint32_t last_edge(tcpconn_t *c)
{
	return last_ack()->ack + (last_ack()->win << c->pcb.rcv_wscale);
}

/* the options of the peer's SYN */
static const unsigned char opts[] = {
	TCP_OPT_MSS, TCP_OLEN_MSS, PEER_MSS >> 8, PEER_MSS & 0xff,
	TCP_OPT_NOP, TCP_OPT_WSCALE, TCP_OLEN_WSCALE, PEER_WSCALE,
};

/* an outbound connection, as HAProxy's to its server */
static tcpconn_t *establish(void)
{
	struct netaddr laddr = {.ip = 0, .port = 0};
	struct netaddr raddr = {.ip = SIM_PEER_IP, .port = PEER_PORT};
	unsigned int n = sim_tx_count;
	tcpconn_t *c;

	if (__tcp_dial(laddr, raddr, &c, true, NULL) != -EINPROGRESS)
		return NULL;
	if (sim_tx_count != n + 1 || sim_tx[n].flags != TCP_SYN)
		return NULL;

	peer_nxt = PEER_ISS;
	peer_off = 0;
	peer_segment(c, TCP_SYN | TCP_ACK, peer_nxt++, c->pcb.iss + 1, opts,
		     sizeof(opts), 0, 0);
	if (c->pcb.state != TCP_STATE_ESTABLISHED || sim_tx_count != n + 2 ||
	    sim_tx[n + 1].flags != TCP_ACK)
		return NULL;

	native = native_ever = 0;
	tcp_poll_install_cb(c, poll_set_cb, poll_clear_cb, 0);
	return c;
}

/*
 * A connection in <state> with DATA_LEN bytes of the peer's stream queued
 * unread, followed by its FIN in CLOSE_WAIT and later states. CLOSED is
 * reached from <via>: LAST_ACK when the peer acknowledges our FIN, or
 * TIME_WAIT when its timer fires.
 */
static tcpconn_t *reach(int state, int via)
{
	tcpconn_t *c;

	if (state == TCP_STATE_CLOSED) {
		c = reach(via, 0);
		if (c && via == TCP_STATE_LAST_ACK)
			peer_ack(c, c->pcb.snd_nxt);
		else if (c)
			time_wait_timeout(c);
		return c;
	}

	c = establish();
	if (!c)
		return NULL;
	switch (state) {
	case TCP_STATE_ESTABLISHED:
		peer_data(c, DATA_LEN, false, c->pcb.snd_nxt);
		break;
	case TCP_STATE_FIN_WAIT1:
	case TCP_STATE_CLOSING:
		/* our FIN is out, the peer has not acknowledged it */
		tcp_shutdown(c, SHUT_WR);
		peer_data(c, DATA_LEN, state == TCP_STATE_CLOSING,
			  c->pcb.snd_nxt - 1);
		break;
	case TCP_STATE_FIN_WAIT2:
	case TCP_STATE_TIME_WAIT:
		/* HAProxy forwarded the client's half-close */
		tcp_shutdown(c, SHUT_WR);
		peer_ack(c, c->pcb.snd_nxt);
		peer_data(c, DATA_LEN, state == TCP_STATE_TIME_WAIT,
			  c->pcb.snd_nxt);
		break;
	case TCP_STATE_CLOSE_WAIT:
	case TCP_STATE_LAST_ACK:
		peer_data(c, DATA_LEN, true, c->pcb.snd_nxt);
		if (state == TCP_STATE_LAST_ACK)
			tcp_shutdown(c, SHUT_WR);
		break;
	}
	settle(c);
	return c;
}

/*
 * A connection that went from ESTABLISHED to CLOSE_WAIT, or from FIN_WAIT2
 * to TIME_WAIT, receiving one full segment of the peer's data and then
 * FIN_DATA_LEN bytes in the segment carrying its FIN, all queued unread.
 */
static tcpconn_t *reach_fin_data(int state)
{
	int from = state == TCP_STATE_TIME_WAIT ? TCP_STATE_FIN_WAIT2 :
						    TCP_STATE_ESTABLISHED;
	tcpconn_t *c;

	c = establish();
	if (!c)
		return NULL;
	if (from == TCP_STATE_FIN_WAIT2) {
		/* HAProxy forwarded the client's half-close */
		tcp_shutdown(c, SHUT_WR);
		peer_ack(c, c->pcb.snd_nxt);
	}
	if (c->pcb.state != from)
		return NULL;
	peer_data(c, PEER_MSS, false, c->pcb.snd_nxt);
	peer_data_fin(c, FIN_DATA_LEN, c->pcb.snd_nxt);
	settle(c);
	return c;
}

/*
 * One nonblocking read of up to <max> bytes, rotating through the read
 * paths by <step>: a peek (checked, not consumed), a read ending inside a
 * segment (the reader holds the queue exclusively until it finishes), a
 * vectored read and a plain read. Checks the bytes against the peer's
 * stream at *pos.
 */
static ssize_t read_once(tcpconn_t *c, size_t *pos, size_t max,
			 unsigned int step)
{
	static const size_t sizes[] = {700, 1000, 8000, 4096};
	static unsigned char buf[8000];
	size_t want = MIN(sizes[step % 4], max), i;
	struct iovec iov[2];
	ssize_t ret;

	if (step % 4 == 0) {
		ret = tcp_read2(c, buf, want, true, true);
	} else if (step % 4 == 2 && want >= 2) {
		iov[0].iov_base = buf;
		iov[0].iov_len = want / 3 + 1;
		iov[1].iov_base = buf + iov[0].iov_len;
		iov[1].iov_len = want - iov[0].iov_len;
		ret = tcp_readv2(c, iov, 2, false, true);
	} else {
		ret = tcp_read2(c, buf, want, false, true);
	}

	for (i = 0; ret > 0 && i < (size_t)ret; i++) {
		if (buf[i] != pattern(*pos + i))
			return -EILSEQ;
	}
	if (ret > 0 && step % 4 != 0)
		*pos += ret;
	return ret;
}

/* reads until *pos reaches <limit>, the queue is empty (-EAGAIN), end of
 * stream (0) or an error */
static ssize_t read_upto(tcpconn_t *c, size_t *pos, size_t limit)
{
	unsigned int step;
	ssize_t ret = 0;

	for (step = 0; *pos < limit; step++) {
		ret = read_once(c, pos, limit - *pos, step);
		if (ret < 0 || (ret == 0 && step % 4 != 0))
			return ret;
	}
	return ret;
}

/*
 * One nonblocking read, or peek, of up to <want> bytes through tcp_readv2()
 * (the vectors split it in two) or tcp_read2(). Checks the bytes against
 * the peer's stream at <pos>.
 */
static ssize_t read_at(tcpconn_t *c, size_t pos, size_t want, bool vectored,
		       bool peek)
{
	static unsigned char buf[8000];
	struct iovec iov[2];
	ssize_t ret, i;

	if (vectored) {
		iov[0].iov_base = buf;
		iov[0].iov_len = (want + 1) / 2;
		iov[1].iov_base = buf + iov[0].iov_len;
		iov[1].iov_len = want - iov[0].iov_len;
		ret = tcp_readv2(c, iov, iov[1].iov_len ? 2 : 1, peek, true);
	} else {
		ret = tcp_read2(c, buf, want, peek, true);
	}

	for (i = 0; i < ret; i++) {
		if (buf[i] != pattern(pos + i))
			return -EILSEQ;
	}
	return ret;
}

/*
 * Lets the peer finish the close of a closed socket, and checks that the
 * connection is released exactly once, <removed> being sim_trans_removed
 * before that, with no mbuf or allocation left.
 */
static bool released(tcpconn_t *c, long removed)
{
	int i;

	for (i = 0; i < 4 && c->pcb.state != TCP_STATE_CLOSED; i++) {
		switch (c->pcb.state) {
		case TCP_STATE_FIN_WAIT1:
		case TCP_STATE_CLOSING:
		case TCP_STATE_LAST_ACK:
			peer_ack(c, c->pcb.snd_nxt);
			break;
		case TCP_STATE_FIN_WAIT2:
			peer_data(c, 0, true, c->pcb.snd_nxt);
			break;
		case TCP_STATE_TIME_WAIT:
			time_wait_timeout(c);
			break;
		}
	}
	CHECK(c->pcb.state == TCP_STATE_CLOSED);
	sim_rcu_quiesce();
	CHECK(sim_trans_removed == removed + 1);
	CHECK(sim_live_mbufs == base_mbufs);
	CHECK(sim_live_allocs == base_allocs);
	return true;
}

/* closes the socket and checks its release */
static bool teardown(tcpconn_t *c)
{
	long removed = sim_trans_removed;

	tcp_close(c);
	return released(c, removed);
}

/* the default window: tcp_set_default_window(0) restores TCP_DEFAULT_WIN */
static bool default_window_case(void)
{
	size_t pos = 0;
	tcpconn_t *c;

	begin("default window: 32 MiB at window scale 10, 1 MiB queued unread");
	tcp_set_default_window(0);
	c = establish();
	CHECK(c != NULL);
	CHECK(c->winmax == DEFAULT_WIN);
	CHECK(c->pcb.rcv_wscale == 10);
	CHECK(last_edge(c) - last_ack()->ack == DEFAULT_WIN);

	peer_data(c, BULK_LEN, false, c->pcb.snd_nxt);
	settle(c);
	CHECK(c->pcb.rcv_nxt == peer_nxt);
	CHECK(tcp_get_input_bytes(c) == BULK_LEN);
	CHECK(last_ack()->ack == peer_nxt);
	CHECK(last_edge(c) == peer_nxt + DEFAULT_WIN - BULK_LEN);

	CHECK(read_upto(c, &pos, SIZE_MAX) == -EAGAIN);
	CHECK(pos == BULK_LEN);
	CHECK(c->err == 0);
	return teardown(c);
}

/*
 * Reads the whole queue in <state>: a window update goes out before the
 * peer's FIN (<update>) and none after it. The ACK of a retransmitted FIN
 * and the reply to a segment in CLOSED are unchanged.
 */
static bool window_case(const char *name, int state, int via, bool update)
{
	bool fin = state >= TCP_STATE_CLOSE_WAIT;
	unsigned int before, i;
	size_t pos = 0;
	uint32_t edge;
	tcpconn_t *c;
	ssize_t ret;

	begin(name);
	c = reach(state, via);
	CHECK(c != NULL);
	CHECK(c->pcb.state == state);
	/* every delayed ACK, including the one for the peer's FIN, is out */
	CHECK(!c->ack_delayed);
	CHECK(!fin || last_ack()->ack == peer_nxt);

	if (state == TCP_STATE_CLOSED) {
		/* the peer retransmits its FIN: CLOSED answers with a RST
		 * and keeps the queue */
		before = sim_tx_count;
		peer_segment(c, TCP_FIN | TCP_ACK, peer_fin, c->pcb.snd_nxt,
			     NULL, 0, 0, 0);
		CHECK(sim_tx_count == before + 1);
		CHECK(sim_tx[before].flags & TCP_RST);
		CHECK(c->err == 0);
	}

	edge = last_edge(c);
	before = sim_tx_count;
	ret = read_upto(c, &pos, SIZE_MAX);
	CHECK(pos == DATA_LEN);
	CHECK(ret == (fin ? 0 : -EAGAIN));
	if (update) {
		CHECK(sim_tx_count > before);
		for (i = before; i < sim_tx_count; i++) {
			CHECK(sim_tx[i].flags == TCP_ACK && sim_tx[i].len == 0);
			CHECK(sim_tx[i].ack == c->pcb.rcv_nxt);
		}
		CHECK(wraps_gt(last_edge(c), edge));
	} else {
		CHECK(sim_tx_count == before);
	}

	if (fin && state != TCP_STATE_CLOSED) {
		/* a retransmitted FIN is still acknowledged at once */
		before = sim_tx_count;
		peer_segment(c, TCP_FIN | TCP_ACK, peer_fin, c->pcb.snd_una,
			     NULL, 0, 0, 0);
		CHECK(sim_tx_count == before + 1);
		CHECK(sim_tx[before].flags == TCP_ACK);
		CHECK(sim_tx[before].ack == peer_nxt);
		CHECK(c->pcb.state == state);
	}

	CHECK(c->err == 0);
	return teardown(c);
}

/* a RST in TIME_WAIT ends the connection like its timer, keeping the data */
static bool rst_time_wait_case(void)
{
	unsigned int before;
	size_t pos = 0;
	tcpconn_t *c;

	begin("time_wait: a RST keeps the queued data readable, then end of stream, no error");
	c = reach(TCP_STATE_TIME_WAIT, 0);
	CHECK(c != NULL);
	CHECK(c->pcb.state == TCP_STATE_TIME_WAIT);
	CHECK(read_upto(c, &pos, DATA_LEN / 3) > 0);

	before = sim_tx_count;
	peer_rst(c);
	CHECK(sim_tx_count == before);
	CHECK(c->pcb.state == TCP_STATE_CLOSED);
	CHECK(c->err == 0);
	/* the state machine's reference is gone, the socket's is left */
	CHECK(atomic_read(&c->ref.cnt) == 1);
	/* -EPIPE is the clean local SHUT_WR: no POLLERR for it */
	CHECK(tcp_get_status(c) == -EPIPE);

	/* a further RST and the TIME_WAIT timer change nothing */
	peer_rst(c);
	time_wait_timeout(c);
	CHECK(sim_tx_count == before);
	CHECK(atomic_read(&c->ref.cnt) == 1);
	CHECK(c->err == 0);

	CHECK(read_upto(c, &pos, SIZE_MAX) == 0);
	CHECK(pos == DATA_LEN);
	CHECK(read_once(c, &pos, 1, 1) == 0);
	CHECK(sim_tx_count == before);
	CHECK((native & (POLLIN | POLLRDHUP)) == (POLLIN | POLLRDHUP));
	CHECK(!(native_ever & POLLERR));
	CHECK(tcp_get_status(c) == -EPIPE);
	return teardown(c);
}

/* a RST in TIME_WAIT after the application's close releases it once */
static bool rst_time_wait_closed_case(void)
{
	long removed = sim_trans_removed;
	tcpconn_t *c;

	begin("time_wait after close: a RST releases the connection once");
	c = reach(TCP_STATE_TIME_WAIT, 0);
	CHECK(c != NULL);
	CHECK(c->pcb.state == TCP_STATE_TIME_WAIT);
	tcp_close(c);
	CHECK(atomic_read(&c->ref.cnt) == 1);
	CHECK(sim_trans_removed == removed);
	/* RCU defers the free, so c is still readable here */
	peer_rst(c);
	CHECK(c->pcb.state == TCP_STATE_CLOSED);
	CHECK(sim_trans_removed == removed + 1);
	sim_rcu_quiesce();
	CHECK(sim_live_mbufs == base_mbufs);
	CHECK(sim_live_allocs == base_allocs);
	return true;
}

/* a RST in other states fails the connection, discarding the queue */
static bool rst_fails_case(const char *name, int state)
{
	size_t pos = 0;
	tcpconn_t *c;

	begin(name);
	c = reach(state, 0);
	CHECK(c != NULL);
	CHECK(c->pcb.state == state);
	peer_rst(c);
	CHECK(c->pcb.state == TCP_STATE_CLOSED);
	CHECK(c->err == ECONNRESET);
	CHECK(atomic_read(&c->ref.cnt) == 1);
	CHECK(list_empty(&c->rxq));
	CHECK(read_upto(c, &pos, SIZE_MAX) == -ECONNRESET);
	CHECK(pos == 0);
	CHECK(tcp_get_status(c) == -ECONNRESET);
	CHECK((native & (POLLHUP | POLLRDHUP)) == (POLLHUP | POLLRDHUP));
	return teardown(c);
}

/*
 * The segment carrying the peer's FIN read in pieces, the first ending
 * inside it after the segment before it: every byte comes back in order,
 * then end of stream (0) on every further read. POLLIN stays while data is
 * queued, POLLRDHUP comes with the last byte and POLLIN goes with the empty
 * queue; no window update goes out.
 */
static bool fin_data_read_case(const char *name, int state, bool vectored,
			       bool exact)
{
	static const size_t pieces[] = {PEER_MSS + 300, 1, 299};
	const size_t total = PEER_MSS + FIN_DATA_LEN;
	unsigned int before, i;
	size_t pos = 0;
	tcpconn_t *c;

	begin(name);
	c = reach_fin_data(state);
	CHECK(c != NULL);
	CHECK(c->pcb.state == state);
	CHECK((native & (POLLIN | POLLRDHUP)) == POLLIN);

	before = sim_tx_count;
	for (i = 0; i < ARRAY_SIZE(pieces); i++) {
		CHECK(read_at(c, pos, pieces[i], vectored, false) ==
		      (ssize_t)pieces[i]);
		pos += pieces[i];
		CHECK(native & POLLIN);
	}
	/* the stream has not ended between the pieces */
	CHECK(!(native_ever & POLLRDHUP));
	CHECK(!c->rx_closed);

	/* the last piece asks for exactly the rest, or for more */
	CHECK(read_at(c, pos, total - pos + (exact ? 0 : 1000), vectored,
		      false) == (ssize_t)(total - pos));
	pos = total;
	CHECK(list_empty(&c->rxq));
	CHECK((native & (POLLIN | POLLRDHUP)) == POLLRDHUP);

	CHECK(read_at(c, pos, 1000, vectored, false) == 0);
	CHECK(read_at(c, pos, 1000, vectored, true) == 0);
	CHECK(read_at(c, pos, 1000, vectored, false) == 0);
	CHECK((native & (POLLIN | POLLRDHUP)) == POLLRDHUP);
	CHECK(sim_tx_count == before);
	CHECK(c->pcb.state == state);
	CHECK(c->err == 0);
	return teardown(c);
}

/*
 * Peeks covering part and then all of the segment carrying the peer's FIN,
 * before and after reads ending inside it, neither consume it nor end the
 * stream: the reads return every byte, then end of stream (0).
 */
static bool fin_data_peek_case(const char *name, int state, bool vectored)
{
	const size_t total = PEER_MSS + FIN_DATA_LEN;
	size_t pos = PEER_MSS + 300;
	unsigned int before;
	tcpconn_t *c;

	begin(name);
	c = reach_fin_data(state);
	CHECK(c != NULL);
	CHECK(c->pcb.state == state);
	CHECK((native & (POLLIN | POLLRDHUP)) == POLLIN);
	before = sim_tx_count;

	CHECK(read_at(c, 0, pos, vectored, true) == (ssize_t)pos);
	CHECK(read_at(c, 0, total, vectored, true) == (ssize_t)total);
	CHECK(read_at(c, 0, total + 1000, vectored, true) == (ssize_t)total);
	CHECK((native & (POLLIN | POLLRDHUP)) == POLLIN);

	/* a read ending inside the FIN's segment, then peeks of the rest */
	CHECK(read_at(c, 0, pos, vectored, false) == (ssize_t)pos);
	CHECK(read_at(c, pos, 300, vectored, true) == 300);
	CHECK(read_at(c, pos, total, vectored, true) == (ssize_t)(total - pos));
	CHECK(native & POLLIN);

	/* another such read, then a peek and a read of all the rest */
	CHECK(read_at(c, pos, 300, vectored, false) == 300);
	pos += 300;
	CHECK(native & POLLIN);
	CHECK(read_at(c, pos, total, vectored, true) == (ssize_t)(total - pos));
	CHECK(!(native_ever & POLLRDHUP));
	CHECK(!c->rx_closed);
	CHECK(read_at(c, pos, total, vectored, false) == (ssize_t)(total - pos));
	pos = total;
	CHECK(list_empty(&c->rxq));
	CHECK((native & (POLLIN | POLLRDHUP)) == POLLRDHUP);

	CHECK(read_at(c, pos, 1000, vectored, true) == 0);
	CHECK(read_at(c, pos, 1000, vectored, false) == 0);
	CHECK(read_at(c, pos, 1000, vectored, true) == 0);
	CHECK((native & (POLLIN | POLLRDHUP)) == POLLRDHUP);
	CHECK(sim_tx_count == before);
	CHECK(c->pcb.state == state);
	CHECK(c->err == 0);
	return teardown(c);
}

/*
 * An inbound connection as tcp_accept() returns it, in SYN_RECEIVED: the
 * peer's SYN is answered, its ACK of our SYN|ACK is still to come.
 */
static tcpconn_t *accept_syn(void)
{
	struct netaddr laddr = {.ip = SIM_LOCAL_IP, .port = LISTEN_PORT};
	unsigned int n = sim_tx_count;
	tcpqueue_t *q;
	tcpconn_t *c;

	if (__tcp_listen(laddr, 1, &q, NULL))
		return NULL;
	tcpq_set_nonblocking(q, true);
	peer_nxt = PEER_ISS;
	peer_off = 0;
	tcp_queue_recv(&q->e, peer_mbuf(LISTEN_PORT, TCP_SYN, peer_nxt++, 0,
					opts, sizeof(opts), 0, 0));
	if (tcp_accept(q, &c))
		return NULL;
	tcp_qclose(q);
	sim_rcu_quiesce();
	if (c->pcb.state != TCP_STATE_SYN_RECEIVED || sim_tx_count != n + 1 ||
	    sim_tx[n].flags != (TCP_SYN | TCP_ACK) ||
	    sim_tx[n].seq != c->pcb.iss)
		return NULL;

	tcp_set_nonblocking(c, true);
	native = native_ever = 0;
	tcp_poll_install_cb(c, poll_set_cb, poll_clear_cb, 0);
	return c;
}

/* moves the clock and runs the connection's timers if they are due, as
 * tcp_worker() does */
static void tick(tcpconn_t *c, uint64_t us)
{
	sim_advance(us);
	if (c->next_timeout <= microtime())
		tcp_handle_timeouts(c, microtime());
}

/* did exactly one segment go out since <before>, with these fields? */
static bool sent_one(unsigned int before, uint8_t flags, uint32_t seq,
		     uint32_t ack)
{
	const struct sim_seg *s = &sim_tx[before];

	return sim_tx_count == before + 1 && s->flags == flags &&
	       s->seq == seq && s->ack == ack && s->len == 0;
}

/* HAProxy's orderly close, shutdown(SHUT_WR) then close(), sends nothing in
 * SYN_RECEIVED and leaves the state machine's reference */
static bool close_syn_received(tcpconn_t *c)
{
	unsigned int before = sim_tx_count;

	CHECK(tcp_shutdown(c, SHUT_WR) == 0);
	/* no RST */
	CHECK(sim_tx_count == before);
	CHECK(tcp_write2(c, "x", 1, true) == -EPIPE);
	CHECK((native & (POLLHUP | POLLRDHUP)) == POLLHUP);
	CHECK(c->err == 0);
	tcp_close(c);
	CHECK(sim_tx_count == before);
	CHECK(c->pcb.state == TCP_STATE_SYN_RECEIVED);
	CHECK(atomic_read(&c->ref.cnt) == 1);
	return true;
}

/* the peer's ACK of our SYN|ACK alone, then of our FIN */
static bool handshake_ack_case(void)
{
	long removed;
	unsigned int before;
	uint32_t iss;
	tcpconn_t *c;

	begin("closed in syn_received: the FIN follows the handshake's ACK, no RST");
	c = accept_syn();
	CHECK(c != NULL);
	removed = sim_trans_removed;
	iss = c->pcb.iss;
	if (!close_syn_received(c))
		return false;

	before = sim_tx_count;
	peer_ack(c, iss + 1);
	CHECK(sent_one(before, TCP_FIN | TCP_ACK, iss + 1, peer_nxt));
	/* that ACK covers our SYN, not our FIN; nor does a repeated one */
	CHECK(c->pcb.state == TCP_STATE_FIN_WAIT1);
	CHECK(c->pcb.snd_una == iss + 1);
	peer_ack(c, iss + 1);
	CHECK(sim_tx_count == before + 1);
	CHECK(c->pcb.state == TCP_STATE_FIN_WAIT1);
	peer_ack(c, iss + 2);
	CHECK(c->pcb.state == TCP_STATE_FIN_WAIT2);
	CHECK(list_empty(&c->txq));
	return released(c, removed);
}

/* our SYN|ACK and then our FIN are lost: each is sent again, in that order */
static bool lost_syn_ack_case(void)
{
	long removed;
	unsigned int before;
	uint32_t iss;
	tcpconn_t *c;

	begin("closed in syn_received: a lost SYN|ACK is sent again, then the FIN");
	c = accept_syn();
	CHECK(c != NULL);
	removed = sim_trans_removed;
	iss = c->pcb.iss;
	if (!close_syn_received(c))
		return false;

	sim_spawn_allowed = true;
	before = sim_tx_count;
	tick(c, TCP_RETRANSMIT_TIMEOUT + ONE_MS);
	CHECK(sent_one(before, TCP_SYN | TCP_ACK, iss, peer_nxt));
	CHECK(c->pcb.state == TCP_STATE_SYN_RECEIVED);
	/* the peer's own SYN again brings an ACK, not a RST or the FIN */
	before = sim_tx_count;
	peer_segment(c, TCP_SYN, peer_nxt - 1, 0, opts, sizeof(opts), 0, 0);
	CHECK(sent_one(before, TCP_ACK, iss + 1, peer_nxt));
	CHECK(c->pcb.state == TCP_STATE_SYN_RECEIVED);

	before = sim_tx_count;
	peer_ack(c, iss + 1);
	CHECK(sent_one(before, TCP_FIN | TCP_ACK, iss + 1, peer_nxt));
	before = sim_tx_count;
	tick(c, TCP_RETRANSMIT_TIMEOUT + ONE_MS);
	CHECK(sent_one(before, TCP_FIN | TCP_ACK, iss + 1, peer_nxt));
	CHECK(c->pcb.state == TCP_STATE_FIN_WAIT1);
	sim_spawn_allowed = false;
	return released(c, removed);
}

/*
 * The first segment to acknowledge our SYN|ACK carries the peer's data, its
 * FIN or both. After SHUT_WR alone the application still reads the data,
 * then end of stream.
 */
static bool peer_first_case(const char *name, unsigned int len, bool fin,
			    bool close)
{
	long removed;
	unsigned int before;
	size_t pos = 0;
	uint32_t iss;
	tcpconn_t *c;

	begin(name);
	c = accept_syn();
	CHECK(c != NULL);
	removed = sim_trans_removed;
	iss = c->pcb.iss;
	before = sim_tx_count;
	if (close) {
		if (!close_syn_received(c))
			return false;
	} else {
		CHECK(tcp_shutdown(c, SHUT_WR) == 0);
	}
	CHECK(sim_tx_count == before);

	if (fin)
		peer_data_fin(c, len, iss + 1);
	else
		peer_data(c, len, false, iss + 1);
	/* our FIN goes out before the segment's text is taken in */
	CHECK(sent_one(before, TCP_FIN | TCP_ACK, iss + 1, PEER_ISS + 1));
	CHECK(c->pcb.state == (fin ? TCP_STATE_CLOSING : TCP_STATE_FIN_WAIT1));
	CHECK(c->pcb.rcv_nxt == peer_nxt);
	settle(c);
	CHECK(sim_tx_count == before + 2);
	CHECK(last_ack()->flags == TCP_ACK && last_ack()->ack == peer_nxt);
	if (close)
		return released(c, removed);

	CHECK(read_upto(c, &pos, SIZE_MAX) == (fin ? 0 : -EAGAIN));
	CHECK(pos == len);
	CHECK(c->err == 0);
	return teardown(c);
}

/* a RST from the peer, tcp_abort(), or no answer at all */
static bool syn_received_end_case(const char *name, int err)
{
	long removed;
	unsigned int before, i;
	uint32_t iss;
	tcpconn_t *c;

	begin(name);
	c = accept_syn();
	CHECK(c != NULL);
	removed = sim_trans_removed;
	iss = c->pcb.iss;

	if (err == ECONNABORTED) {
		CHECK(tcp_shutdown(c, SHUT_WR) == 0);
		before = sim_tx_count;
		tcp_abort(c);
		CHECK(sent_one(before, TCP_RST, iss + 1, 0));
		CHECK(atomic_read(&c->ref.cnt) == 1);
		tcp_close(c);
		CHECK(sim_tx_count == before + 1);
	} else {
		if (!close_syn_received(c))
			return false;
		before = sim_tx_count;
		if (err == ECONNRESET) {
			peer_rst(c);
			CHECK(sim_tx_count == before);
		} else {
			sim_spawn_allowed = true;
			for (i = 0; i < TCP_CONNECT_TIMEOUT / (100 * ONE_MS) - 1; i++)
				tick(c, 100 * ONE_MS);
			CHECK(c->pcb.state == TCP_STATE_SYN_RECEIVED);
			CHECK(sim_trans_removed == removed);
			CHECK(sim_tx_count > before);
			for (i = before; i < sim_tx_count; i++)
				CHECK(sim_tx[i].flags == (TCP_SYN | TCP_ACK) &&
				      sim_tx[i].seq == iss);
			tick(c, 200 * ONE_MS);
			sim_spawn_allowed = false;
		}
	}
	CHECK(c->pcb.state == TCP_STATE_CLOSED);
	CHECK(c->err == err);
	return released(c, removed);
}

/* the handshake's ACK arrives while tcp_retransmit() owns the txq: the FIN
 * waits for the ACK its SYN|ACK brings */
static bool retransmitting_case(void)
{
	long removed;
	unsigned int before;
	uint32_t iss;
	tcpconn_t *c;

	begin("closed in syn_received: the FIN waits while the SYN|ACK is being resent");
	c = accept_syn();
	CHECK(c != NULL);
	removed = sim_trans_removed;
	iss = c->pcb.iss;
	if (!close_syn_received(c))
		return false;

	before = sim_tx_count;
	c->tx_exclusive = true;
	peer_ack(c, iss + 1);
	CHECK(sim_tx_count == before);
	CHECK(c->pcb.state == TCP_STATE_SYN_RECEIVED);
	CHECK(c->pcb.snd_una == iss && c->pcb.snd_nxt == iss + 1);
	c->tx_exclusive = false;

	peer_ack(c, iss + 1);
	CHECK(sent_one(before, TCP_FIN | TCP_ACK, iss + 1, peer_nxt));
	CHECK(c->pcb.state == TCP_STATE_FIN_WAIT1);
	return released(c, removed);
}

/* no mbuf for the FIN: the connection fails, as in tcp_conn_shutdown_tx() */
static bool fin_nomem_case(void)
{
	long removed;
	unsigned int before;
	tcpconn_t *c;

	begin("closed in syn_received: a FIN that cannot be sent fails the connection");
	c = accept_syn();
	CHECK(c != NULL);
	removed = sim_trans_removed;
	if (!close_syn_received(c))
		return false;
	before = sim_tx_count;
	sim_tx_nomem = true;
	peer_ack(c, c->pcb.iss + 1);
	sim_tx_nomem = false;
	CHECK(sim_tx_count == before);
	CHECK(c->pcb.state == TCP_STATE_CLOSED);
	return released(c, removed);
}

/* the handshake of a connection left open, then its close in ESTABLISHED */
static bool open_handshake_case(void)
{
	unsigned int before;
	uint32_t iss;
	tcpconn_t *c;

	begin("open in syn_received: the handshake's ACK establishes the connection");
	c = accept_syn();
	CHECK(c != NULL);
	iss = c->pcb.iss;
	before = sim_tx_count;
	peer_ack(c, iss + 1);
	CHECK(sim_tx_count == before);
	CHECK(c->pcb.state == TCP_STATE_ESTABLISHED);
	CHECK(native == POLLOUT);
	CHECK(tcp_shutdown(c, SHUT_WR) == 0);
	CHECK(sent_one(before, TCP_FIN | TCP_ACK, iss + 1, peer_nxt));
	CHECK(c->pcb.state == TCP_STATE_FIN_WAIT1);
	return teardown(c);
}

/* an own dial closed in SYN_SENT: a RST and ECONNABORTED, as before */
static bool syn_sent_case(void)
{
	struct netaddr laddr = {.ip = 0, .port = 0};
	struct netaddr raddr = {.ip = SIM_PEER_IP, .port = PEER_PORT};
	unsigned int before;
	tcpconn_t *c;

	begin("closed in syn_sent: a RST at once");
	CHECK(__tcp_dial(laddr, raddr, &c, true, NULL) == -EINPROGRESS);
	before = sim_tx_count;
	CHECK(tcp_shutdown(c, SHUT_WR) == 0);
	CHECK(sent_one(before, TCP_RST, c->pcb.iss + 1, 0));
	CHECK(c->pcb.state == TCP_STATE_CLOSED);
	CHECK(c->err == ECONNABORTED);
	return teardown(c);
}

int main(void)
{
	static const struct {
		const char *name;
		int state, via;
		bool update;
	} windows[] = {
		{"established: reading sends a window update",
		 TCP_STATE_ESTABLISHED, 0, true},
		{"fin_wait1: reading before the peer's FIN sends a window update",
		 TCP_STATE_FIN_WAIT1, 0, true},
		{"fin_wait2: reading before the peer's FIN sends a window update",
		 TCP_STATE_FIN_WAIT2, 0, true},
		{"close_wait: reading sends no window update",
		 TCP_STATE_CLOSE_WAIT, 0, false},
		{"closing: reading sends no window update",
		 TCP_STATE_CLOSING, 0, false},
		{"last_ack: reading sends no window update",
		 TCP_STATE_LAST_ACK, 0, false},
		{"time_wait: reading sends no window update",
		 TCP_STATE_TIME_WAIT, 0, false},
		{"closed after last_ack: reading sends no window update",
		 TCP_STATE_CLOSED, TCP_STATE_LAST_ACK, false},
		{"closed after the time_wait timeout: reading sends no window update",
		 TCP_STATE_CLOSED, TCP_STATE_TIME_WAIT, false},
	};
	static const struct {
		const char *name;
		int state;
	} resets[] = {
		{"established: a RST fails the connection with ECONNRESET",
		 TCP_STATE_ESTABLISHED},
		{"fin_wait1: a RST fails the connection with ECONNRESET",
		 TCP_STATE_FIN_WAIT1},
		{"fin_wait2: a RST fails the connection with ECONNRESET",
		 TCP_STATE_FIN_WAIT2},
		{"close_wait: a RST fails the connection with ECONNRESET",
		 TCP_STATE_CLOSE_WAIT},
		{"closing: a RST fails the connection with ECONNRESET",
		 TCP_STATE_CLOSING},
		{"last_ack: a RST fails the connection with ECONNRESET",
		 TCP_STATE_LAST_ACK},
	};
	static const struct {
		const char *name;
		int state;
		bool vectored, exact;
	} fin_reads[] = {
		{"established to close_wait: tcp_readv2 reads the FIN's segment "
		 "in pieces, the last exact: every byte, then 0",
		 TCP_STATE_CLOSE_WAIT, true, true},
		{"established to close_wait: tcp_readv2 reads the FIN's segment "
		 "in pieces, the last larger: every byte, then 0",
		 TCP_STATE_CLOSE_WAIT, true, false},
		{"established to close_wait: tcp_read2 reads the FIN's segment "
		 "in pieces, the last exact: every byte, then 0",
		 TCP_STATE_CLOSE_WAIT, false, true},
		{"established to close_wait: tcp_read2 reads the FIN's segment "
		 "in pieces, the last larger: every byte, then 0",
		 TCP_STATE_CLOSE_WAIT, false, false},
		{"fin_wait2 to time_wait: tcp_readv2 reads the FIN's segment "
		 "in pieces, the last exact: every byte, then 0",
		 TCP_STATE_TIME_WAIT, true, true},
		{"fin_wait2 to time_wait: tcp_readv2 reads the FIN's segment "
		 "in pieces, the last larger: every byte, then 0",
		 TCP_STATE_TIME_WAIT, true, false},
		{"fin_wait2 to time_wait: tcp_read2 reads the FIN's segment "
		 "in pieces, the last exact: every byte, then 0",
		 TCP_STATE_TIME_WAIT, false, true},
		{"fin_wait2 to time_wait: tcp_read2 reads the FIN's segment "
		 "in pieces, the last larger: every byte, then 0",
		 TCP_STATE_TIME_WAIT, false, false},
	};
	static const struct {
		const char *name;
		int state;
		bool vectored;
	} fin_peeks[] = {
		{"established to close_wait: tcp_readv2 peeks at part and all "
		 "of the FIN's segment between reads: every byte, then 0",
		 TCP_STATE_CLOSE_WAIT, true},
		{"established to close_wait: tcp_read2 peeks at part and all "
		 "of the FIN's segment between reads: every byte, then 0",
		 TCP_STATE_CLOSE_WAIT, false},
		{"fin_wait2 to time_wait: tcp_readv2 peeks at part and all "
		 "of the FIN's segment between reads: every byte, then 0",
		 TCP_STATE_TIME_WAIT, true},
		{"fin_wait2 to time_wait: tcp_read2 peeks at part and all "
		 "of the FIN's segment between reads: every byte, then 0",
		 TCP_STATE_TIME_WAIT, false},
	};
	unsigned int i, cases = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("SIMULATED: Caladan TCP (runtime/net/tcp*.c) on runtime test doubles "
	       "and a scripted peer; no IOKernel, ksched, DPDK or NIC\n");
	sim_init();

#define RUN(call)							\
	do {								\
		cases++;						\
		if (call)						\
			printf("SIMULATED: PASS %s\n", current);	\
		else							\
			failures++;					\
	} while (0)

	RUN(default_window_case());
	tcp_set_default_window(CASE_WIN);
	for (i = 0; i < ARRAY_SIZE(windows); i++)
		RUN(window_case(windows[i].name, windows[i].state,
				windows[i].via, windows[i].update));
	RUN(rst_time_wait_case());
	RUN(rst_time_wait_closed_case());
	for (i = 0; i < ARRAY_SIZE(resets); i++)
		RUN(rst_fails_case(resets[i].name, resets[i].state));
	for (i = 0; i < ARRAY_SIZE(fin_reads); i++)
		RUN(fin_data_read_case(fin_reads[i].name, fin_reads[i].state,
				       fin_reads[i].vectored,
				       fin_reads[i].exact));
	for (i = 0; i < ARRAY_SIZE(fin_peeks); i++)
		RUN(fin_data_peek_case(fin_peeks[i].name, fin_peeks[i].state,
				       fin_peeks[i].vectored));

	RUN(handshake_ack_case());
	RUN(lost_syn_ack_case());
	RUN(peer_first_case("closed in syn_received: the peer's data comes first",
			    FIN_DATA_LEN, false, true));
	RUN(peer_first_case("closed in syn_received: the peer's FIN comes first",
			    0, true, true));
	RUN(peer_first_case("closed in syn_received: the peer's data and FIN come first",
			    FIN_DATA_LEN, true, true));
	RUN(peer_first_case("SHUT_WR in syn_received: the peer's data stays readable",
			    FIN_DATA_LEN, false, false));
	RUN(peer_first_case("SHUT_WR in syn_received: the peer's data, then end of stream",
			    FIN_DATA_LEN, true, false));
	RUN(syn_received_end_case("closed in syn_received: a RST releases the connection",
				  ECONNRESET));
	RUN(syn_received_end_case("closed in syn_received: a silent peer times out",
				  ETIMEDOUT));
	RUN(syn_received_end_case("SHUT_WR in syn_received: tcp_abort() sends a RST",
				  ECONNABORTED));
	RUN(retransmitting_case());
	RUN(fin_nomem_case());
	RUN(open_handshake_case());
	RUN(syn_sent_case());

	if (sim_warnings) {
		printf("SIMULATED: FAIL %d runtime warnings\n", sim_warnings);
		failures++;
	}
	if (failures) {
		printf("SIMULATED: %d of %u Caladan close-after-FIN cases failed\n",
		       failures, cases);
		return 1;
	}
	printf("SIMULATED: all Caladan close-after-FIN cases passed\n");
	return 0;
}
