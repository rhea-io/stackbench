#define _GNU_SOURCE
/* SIMULATED TCP write half-close. The engine and API are production mTCP code
 * (see half-close.py); this file is the NIC, the peer, the memory pools and the
 * route lookup. Packets are built here for ProcessTCPPacket and transmitted
 * segments are captured at IPOutput. Pools count stream frees so every case
 * checks that a stream is freed exactly once and never while it is held;
 * AddressSanitizer reports any other access to a freed stream. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include "mtcp.h"
#include "mtcp_api.h"
#include "mtcp_epoll.h"
#include "tcp_stream.h"
#include "tcp_in.h"
#include "tcp_out.h"
#include "timer.h"
#include "eventpoll.h"
#include "fhash.h"
#include "ip_out.h"
#include "addr_pool.h"
#include "rss.h"
#include "io_module.h"
#include "tcp_util.h"
#include "tcp_send_buffer.h"
#include "tcp_ring_buffer.h"
#include "debug.h"

struct mtcp_config CONFIG;
struct mtcp_manager *g_mtcp[MAX_CPUS];
addr_pool_t ap[ETH_NUM];
int num_cpus = 1;
int num_queues = 1;

static struct mtcp_manager manager;
static struct mtcp_thread_context engine;
static struct mtcp_context app;
static uint32_t now = 1000;
static int listener, epid;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "core.inc"
#pragma GCC diagnostic pop

/* ---- memory pools: count every stream free ------------------------------ */
struct test_pool { size_t size; };
static struct { void *stream; int frees; } flows[1024];
static unsigned nflows;

mem_pool_t MPCreate(char *name, int size, size_t total)
{
	struct test_pool *pool = malloc(sizeof(*pool));
	(void)name; (void)total;
	assert(pool);
	pool->size = size;
	return (mem_pool_t)pool;
}
void *MPAllocateChunk(mem_pool_t p)
{
	void *chunk = calloc(1, ((struct test_pool *)p)->size);
	assert(chunk);
	if (p == manager.flow_pool) {
		assert(nflows < sizeof(flows) / sizeof(flows[0]));
		flows[nflows].stream = chunk;
		flows[nflows++].frees = 0;
	}
	return chunk;
}
static int *frees_of(const void *stream)
{
	unsigned i = nflows;
	while (i--)
		if (flows[i].stream == stream)
			return &flows[i].frees;
	return NULL;
}
void MPFreeChunk(mem_pool_t p, void *chunk)
{
	if (p == manager.flow_pool) {
		int *frees = frees_of(chunk);
		assert(frees && *frees == 0);
		++*frees;
	}
	free(chunk);
}
void MPDestroy(mem_pool_t p) { free(p); }

/* ---- NIC and routes ------------------------------------------------------ */
#define OUR_ADDR 0x0a000001
#define PEER_ADDR 0x0a000002
#define OUR_PORT 80
#define MAX_SEGS 8192
static struct { union { uint64_t align; uint8_t bytes[2048]; } buf; uint16_t len; } tx[MAX_SEGS];
static unsigned ntx;

static uint8_t *capture(uint16_t len)
{
	assert(ntx < MAX_SEGS && len <= sizeof(tx[0].buf));
	memset(tx[ntx].buf.bytes, 0, len);
	tx[ntx].len = len;
	return tx[ntx++].buf.bytes;
}
uint8_t *IPOutput(struct mtcp_manager *m, tcp_stream *s, uint16_t len)
{ (void)m; (void)s; return capture(len); }
uint8_t *IPOutputStandalone(struct mtcp_manager *m, uint8_t protocol,
		uint16_t ip_id, uint32_t saddr, uint32_t daddr, uint16_t len)
{ (void)m; (void)protocol; (void)ip_id; (void)saddr; (void)daddr; return capture(len); }
int GetOutputInterface(uint32_t daddr, uint8_t *is_external)
{ (void)daddr; *is_external = 0; return -1; }
int GetRSSMLXCore(in_addr_t sip, in_addr_t dip, in_port_t sp, in_port_t dp, int num_queues)
{ (void)sip; (void)dip; (void)sp; (void)dp; (void)num_queues; return 0; }
int FetchEndianType() { return 0; }
int FetchAddress(addr_pool_t a, int core, int n, const struct sockaddr_in *d,
		struct sockaddr_in *s)
{ (void)a; (void)core; (void)n; (void)d; (void)s; abort(); }
int FetchAddressPerCore(addr_pool_t a, int core, int n, const struct sockaddr_in *d,
		struct sockaddr_in *s)
{ (void)a; (void)core; (void)n; (void)d; (void)s; abort(); }
int FreeAddress(addr_pool_t a, const struct sockaddr_in *addr)
{ (void)a; (void)addr; abort(); }

/* The late-write race: run the hook right after this round's sendq pass. */
static void (*after_sendq_pass)(void);
tcp_stream *__real_StreamDequeue(stream_queue_t q);
tcp_stream *__wrap_StreamDequeue(stream_queue_t q)
{
	tcp_stream *stream = __real_StreamDequeue(q);
	if (!stream && q == manager.sendq && after_sendq_pass) {
		void (*hook)(void) = after_sendq_pass;
		after_sendq_pass = NULL;
		hook();
	}
	return stream;
}

/* One RunMainLoop iteration after packet input; half-close.py checks the order. */
static void engine_round(void)
{
	manager.cur_ts = now;
	if (manager.flow_cnt > 0) {
		CheckRtmTimeout(&manager, now, CONFIG.max_concurrency);
		CheckTimewaitExpire(&manager, now, CONFIG.max_concurrency);
		if (CONFIG.tcp_timeout > 0)
			CheckConnectionTimeout(&manager, now, CONFIG.max_concurrency);
	}
	if (manager.ep)
		FlushEpollEvents(&manager, now);
	if (manager.flow_cnt > 0)
		HandleApplicationCalls(&manager, now);
	WritePacketsToChunks(&manager, now);
}

static void rounds(int n)
{
	while (n--)
		engine_round();
}

/* ---- the peer -------------------------------------------------------------- */
enum { F_FIN = 1, F_SYN = 2, F_RST = 4, F_ACK = 16 };

struct conn {
	int fd;
	tcp_stream *stream;	/* compared or inspected only while held */
	uint16_t port;		/* peer port */
	uint32_t seq;		/* peer's next sequence number */
	uint32_t ack;		/* peer's acknowledgement */
	uint16_t window;	/* peer's window */
	uint32_t iss;		/* our initial sequence number */
};

static void packet(struct conn *c, uint8_t flags, uint32_t seq, uint32_t ack,
		uint16_t window, const void *data, uint16_t len, int mss)
{
	static union { uint64_t align; uint8_t bytes[2048]; } pkt;
	struct iphdr *ip = (struct iphdr *)pkt.bytes;
	struct tcphdr *tcp = (struct tcphdr *)(ip + 1);
	uint16_t optlen = mss ? 4 : 0;
	uint16_t tcplen = sizeof(*tcp) + optlen + len;
	uint8_t *options = (uint8_t *)(tcp + 1);

	memset(pkt.bytes, 0, sizeof(*ip) + tcplen);
	ip->version = 4;
	ip->ihl = 5;
	ip->ttl = 64;
	ip->protocol = IPPROTO_TCP;
	ip->tot_len = htons(sizeof(*ip) + tcplen);
	ip->saddr = htonl(PEER_ADDR);
	ip->daddr = htonl(OUR_ADDR);
	tcp->source = htons(c->port);
	tcp->dest = htons(OUR_PORT);
	tcp->seq = htonl(seq);
	tcp->ack_seq = htonl(ack);
	tcp->doff = (sizeof(*tcp) + optlen) / 4;
	tcp->fin = !!(flags & F_FIN);
	tcp->syn = !!(flags & F_SYN);
	tcp->rst = !!(flags & F_RST);
	tcp->ack = !!(flags & F_ACK);
	tcp->window = htons(window);
	if (mss) {
		options[0] = TCP_OPT_MSS;
		options[1] = TCP_OPT_MSS_LEN;
		options[2] = 1460 >> 8;
		options[3] = 1460 & 0xff;
	}
	if (len)
		memcpy(options + optlen, data, len);
	tcp->check = TCPCalcChecksum((uint16_t *)tcp, tcplen, ip->saddr, ip->daddr);
	ProcessTCPPacket(&manager, now, 0, ip, sizeof(*ip) + tcplen);
}

/* Data and/or FIN from the peer, acknowledging c->ack. */
static void peer_send(struct conn *c, const char *data, int fin)
{
	uint16_t len = data ? strlen(data) : 0;
	packet(c, F_ACK | (fin ? F_FIN : 0), c->seq, c->ack, c->window, data, len, 0);
	c->seq += len + !!fin;
}

static void peer_ack(struct conn *c, uint32_t ack)
{
	c->ack = ack;
	packet(c, F_ACK, c->seq, ack, c->window, NULL, 0, 0);
}

static void peer_rst(struct conn *c)
{
	packet(c, F_RST | F_ACK, c->seq, c->ack, c->window, NULL, 0, 0);
}

/* ---- captured segments ------------------------------------------------------ */
struct seg {
	uint16_t port;
	uint32_t seq, ack;
	int syn, fin, rst;
	uint16_t len;
	const uint8_t *data;
};

static struct seg seg_at(unsigned i)
{
	struct tcphdr *tcp = (struct tcphdr *)tx[i].buf.bytes;
	struct seg s = {
		.port = ntohs(tcp->dest), .seq = ntohl(tcp->seq),
		.ack = ntohl(tcp->ack_seq), .syn = tcp->syn, .fin = tcp->fin,
		.rst = tcp->rst,
	};
	s.len = tx[i].len - tcp->doff * 4;
	s.data = tx[i].buf.bytes + tcp->doff * 4;
	return s;
}

/* Next segment sent to c at or after *i. */
static int next_seg(const struct conn *c, unsigned *i, struct seg *s)
{
	while (*i < ntx) {
		*s = seg_at((*i)++);
		if (s->port == c->port)
			return 1;
	}
	return 0;
}

static int count_fins(const struct conn *c, unsigned from, uint32_t seq)
{
	struct seg s;
	int n = 0;
	while (next_seg(c, &from, &s)) {
		if (s.fin) {
			assert(s.seq == seq);	/* every FIN uses fss */
			n++;
		}
	}
	return n;
}

static int count_rsts(const struct conn *c, unsigned from)
{
	struct seg s;
	int n = 0;
	while (next_seg(c, &from, &s))
		n += s.rst;
	return n;
}

/* Our byte stream since from: every byte before the FIN, none after it. */
static uint32_t sent_stream(const struct conn *c, unsigned from, char *out,
		uint32_t size, uint32_t *fin_seq)
{
	struct seg s;
	uint32_t end = 0;
	*fin_seq = 0;
	while (next_seg(c, &from, &s)) {
		uint32_t off = s.seq - (c->iss + 1);
		if (s.len) {
			assert(!*fin_seq || s.seq + s.len <= *fin_seq);
			assert(off + s.len <= size);
			memcpy(out + off, s.data, s.len);
			if (off + s.len > end)
				end = off + s.len;
		}
		if (s.fin) {
			assert(!*fin_seq || *fin_seq == s.seq);
			assert(s.seq - (c->iss + 1) >= end);
			*fin_seq = s.seq;
		}
	}
	return end;
}

/* ---- connections ------------------------------------------------------------- */
static void open_conn(struct conn *c, uint16_t port)
{
	unsigned from = ntx;
	struct seg s;

	memset(c, 0, sizeof(*c));
	c->port = port;
	c->seq = port * 100000u;
	c->window = 65535;
	packet(c, F_SYN, c->seq, 0, c->window, NULL, 0, 1);
	c->seq++;
	engine_round();
	assert(next_seg(c, &from, &s) && s.syn && s.ack == c->seq);
	c->iss = s.seq;
	c->ack = c->iss + 1;
	packet(c, F_ACK, c->seq, c->ack, c->window, NULL, 0, 0);
	engine_round();
	c->fd = mtcp_accept(&app, listener, NULL, NULL);
	assert(c->fd >= 0 && mtcp_setsock_nonblock(&app, c->fd) == 0);
	c->stream = manager.smap[c->fd].stream;
	assert(c->stream && c->stream->state == TCP_ST_ESTABLISHED);
}

/* A blocking mtcp_connect sleeps between state checks; half-close.py wraps
 * usleep so that each sleep lets the engine and the peer run once. */
static struct conn *dialing;
static void (*while_connecting)(struct conn *c);
static int connect_sleeps;
int __wrap_usleep(useconds_t usec)
{
	(void)usec;
	assert(dialing && while_connecting);
	connect_sleeps++;
	while_connecting(dialing);
	return 0;
}

static struct sockaddr_in peer_addr(uint16_t port)
{
	struct sockaddr_in remote = { .sin_family = AF_INET,
		.sin_port = htons(port), .sin_addr.s_addr = htonl(PEER_ADDR) };
	return remote;
}

/* mtcp_connect to the peer at port: non-blocking without a peer, else
 * blocking with the peer playing while_connecting. */
static int dial(struct conn *c, uint16_t port, void (*peer)(struct conn *c))
{
	struct sockaddr_in local = { .sin_family = AF_INET,
		.sin_port = htons(OUR_PORT), .sin_addr.s_addr = htonl(OUR_ADDR) };
	struct sockaddr_in remote = peer_addr(port);
	int ret;

	memset(c, 0, sizeof(*c));
	c->port = port;
	c->seq = port * 100000u;
	c->window = 65535;
	c->fd = mtcp_socket(&app, AF_INET, SOCK_STREAM, 0);
	assert(c->fd >= 0);
	assert(peer || mtcp_setsock_nonblock(&app, c->fd) == 0);
	assert(mtcp_bind(&app, c->fd, (struct sockaddr *)&local, sizeof(local)) == 0);
	dialing = c;
	while_connecting = peer;
	connect_sleeps = 0;
	errno = 0;
	ret = mtcp_connect(&app, c->fd, (struct sockaddr *)&remote, sizeof(remote));
	while_connecting = NULL;
	c->stream = manager.smap[c->fd].stream;
	return ret;
}

/* Active open up to SYN_SENT: our SYN is out. */
static void connect_conn(struct conn *c, uint16_t port)
{
	unsigned from = ntx;
	struct seg s;

	assert(dial(c, port, NULL) == -1 && errno == EINPROGRESS);
	engine_round();
	assert(next_seg(c, &from, &s) && s.syn && !s.fin);
	c->iss = s.seq;
	assert(c->stream->state == TCP_ST_SYN_SENT);
}

static void write_all(struct conn *c, const char *data)
{
	assert(mtcp_write(&app, c->fd, data, strlen(data)) == (ssize_t)strlen(data));
}

static void shut(struct conn *c)
{
	assert(mtcp_shutdown(&app, c->fd, SHUT_WR) == 0);
}

static void expect_read(struct conn *c, const char *data)
{
	char buf[256] = {0};
	assert(mtcp_recv(&app, c->fd, buf, sizeof(buf), 0) == (ssize_t)strlen(data));
	assert(!memcmp(buf, data, strlen(data)));
}

static void expect_read_end(struct conn *c, int error)
{
	char buf[16];
	struct iovec iov = { buf, sizeof(buf) };
	errno = 0;
	if (!error) {
		assert(mtcp_recv(&app, c->fd, buf, sizeof(buf), 0) == 0);
		assert(mtcp_readv(&app, c->fd, &iov, 1) == 0);
	} else {
		assert(mtcp_recv(&app, c->fd, buf, sizeof(buf), 0) == -1 && errno == error);
		errno = 0;
		assert(mtcp_readv(&app, c->fd, &iov, 1) == -1 && errno == error);
	}
}

static int so_error(struct conn *c)
{
	int error = -1;
	socklen_t len = sizeof(error);
	assert(mtcp_getsockopt(&app, c->fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0);
	assert(len == sizeof(int));
	return error;
}

/* FIN sent after the data written so far: returns fss. */
static uint32_t fin_out(struct conn *c, uint32_t data_len)
{
	uint32_t fss = c->iss + 1 + data_len;
	assert(c->stream->sndvar->is_fin_sent && c->stream->sndvar->fss == fss);
	assert(c->stream->snd_nxt == fss + 1);
	return fss;
}

/* The stream is held: allocated and not freed. */
static void held(struct conn *c)
{
	int *frees = frees_of(c->stream);
	assert(frees && *frees == 0);
}

static void freed_once(const void *stream)
{
	int *frees = frees_of(stream);
	assert(frees && *frees == 1);
}

static void close_conn(struct conn *c)
{
	assert(mtcp_close(&app, c->fd) == 0);
}

/* ---- epoll --------------------------------------------------------------------- */
static void watch(struct conn *c, uint32_t events)
{
	struct mtcp_epoll_event ev = { .events = events, .data.u64 = c->port };
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_ADD, c->fd, &ev) == 0);
}

static void rewatch(struct conn *c, uint32_t events)
{
	struct mtcp_epoll_event ev = { .events = events, .data.u64 = c->port };
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_MOD, c->fd, &ev) == 0);
}

static uint32_t ready(struct conn *c)
{
	struct mtcp_epoll_event ev[8];
	uint32_t events = 0;
	int n, i;

	n = mtcp_epoll_wait(&app, epid, ev, 8, 0);
	assert(n >= 0);
	for (i = 0; i < n; i++) {
		assert(ev[i].data.u64 == c->port);
		events |= ev[i].events;
	}
	return events;
}

#define IN MTCP_EPOLLIN
#define OUT MTCP_EPOLLOUT
#define RDHUP MTCP_EPOLLRDHUP
#define HUP MTCP_EPOLLHUP
#define ERR MTCP_EPOLLERR
#define ET MTCP_EPOLLET
#define ENDED (IN | RDHUP | HUP)
#define FAILED (IN | RDHUP | HUP | ERR)

static void no_streams_left(void)
{
	assert(manager.flow_cnt == 0);
	assert(!PendingLocalCloses(&manager));
}

/* ---- (1) shutdown API errors ---------------------------------------------------- */
static int closeq_entries(const tcp_stream *stream)
{
	tcp_stream *entries[64];
	int n = 0, hits = 0, i;

	while ((entries[n] = __real_StreamDequeue(manager.closeq)))
		hits += entries[n++] == stream;
	for (i = 0; i < n; i++)
		assert(StreamEnqueue(manager.closeq, entries[i]) == 0);
	return hits;
}

static void test_api_errors(void)
{
	struct conn c, pending;
	struct iovec iov = { "x", 1 };
	int fresh;
	tcp_stream *stream;

	errno = 0;
	assert(mtcp_shutdown(&app, -1, SHUT_WR) == -1 && errno == EBADF);
	errno = 0;
	assert(mtcp_shutdown(&app, CONFIG.max_concurrency, SHUT_WR) == -1 && errno == EBADF);
	fresh = mtcp_socket(&app, AF_INET, SOCK_STREAM, 0);
	assert(fresh >= 0);
	(void)mtcp_close(&app, fresh);
	errno = 0;
	assert(mtcp_shutdown(&app, fresh, SHUT_WR) == -1 && errno == EBADF);
	errno = 0;
	assert(mtcp_shutdown(&app, epid, SHUT_WR) == -1 && errno == ENOTSOCK);
	errno = 0;
	assert(mtcp_shutdown(&app, listener, SHUT_WR) == -1 && errno == ENOTCONN);
	fresh = mtcp_socket(&app, AF_INET, SOCK_STREAM, 0);
	errno = 0;
	assert(mtcp_shutdown(&app, fresh, SHUT_WR) == -1 && errno == ENOTCONN);
	mtcp_close(&app, fresh);

	connect_conn(&pending, 2001);
	errno = 0;
	assert(mtcp_shutdown(&app, pending.fd, SHUT_WR) == -1 && errno == ENOTCONN);
	stream = pending.stream;
	close_conn(&pending);
	engine_round();
	freed_once(stream);

	open_conn(&c, 2002);
	errno = 0;
	assert(mtcp_shutdown(&app, c.fd, 3) == -1 && errno == EINVAL);
	errno = 0;
	assert(mtcp_shutdown(&app, c.fd, -1) == -1 && errno == EINVAL);
	errno = 0;
	assert(mtcp_shutdown(&app, c.fd, SHUT_RD) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	assert(mtcp_shutdown(&app, c.fd, SHUT_RDWR) == -1 && errno == EOPNOTSUPP);
	write_all(&c, "abc");
	shut(&c);
	shut(&c);
	/* Writes fail before the engine runs and copy nothing. */
	errno = 0;
	assert(mtcp_write(&app, c.fd, "x", 1) == -1 && errno == EPIPE);
	errno = 0;
	assert(mtcp_writev(&app, c.fd, &iov, 1) == -1 && errno == EPIPE);
	assert(c.stream->sndvar->sndbuf->len == 3);
	/* Shutdown, shutdown and close share one closeq entry. */
	stream = c.stream;
	assert(closeq_entries(stream) == 1);
	assert(stream->app_req == (STREAM_REQ_QUEUED | STREAM_REQ_SHUT_WR));
	close_conn(&c);
	assert(closeq_entries(stream) == 1);
	assert(stream->app_req ==
			(STREAM_REQ_QUEUED | STREAM_REQ_SHUT_WR | STREAM_REQ_CLOSE));
	rounds(2);
	assert(stream->released && stream->state == TCP_ST_FIN_WAIT_1);
	assert(count_fins(&c, 0, c.iss + 4) == 1);
	peer_ack(&c, c.iss + 5);
	peer_send(&c, NULL, 1);
	rounds(3);
	freed_once(stream);

	/* After a reset, shutdown reports the connection is gone. */
	open_conn(&c, 2003);
	shut(&c);
	rounds(2);
	peer_rst(&c);
	errno = 0;
	assert(mtcp_shutdown(&app, c.fd, SHUT_WR) == -1 && errno == ENOTCONN);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);
	no_streams_left();
	puts("PASS simulated shutdown API: EBADF/ENOTSOCK/ENOTCONN/EINVAL/EOPNOTSUPP, "
			"repeated SHUT_WR, EPIPE before the engine runs, one closeq entry");
}

/* ---- (2) FIN after all accepted data --------------------------------------------- */
static struct conn *late_conn;
static void late_write_and_shutdown(void)
{
	write_all(late_conn, "late");
	shut(late_conn);
}

static void test_fin_after_data(void)
{
	static char big[6001], seen[8192];
	struct conn c;
	unsigned from;
	uint32_t fin, end;
	tcp_stream *stream;
	int i;

	/* Data, then shutdown: the real dispatcher and send lists put FIN last. */
	open_conn(&c, 2101);
	from = ntx;
	write_all(&c, "hello ");
	write_all(&c, "world");
	shut(&c);
	rounds(2);
	assert(c.stream->state == TCP_ST_FIN_WAIT_1);
	end = sent_stream(&c, from, seen, sizeof(seen), &fin);
	assert(end == 11 && !memcmp(seen, "hello world", 11));
	assert(fin == fin_out(&c, 11) && count_fins(&c, from, fin) == 1);
	peer_ack(&c, fin + 1);
	assert(c.stream->state == TCP_ST_FIN_WAIT_2);
	peer_send(&c, NULL, 1);
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);

	/* A congestion window that limits sending holds FIN behind all data. */
	open_conn(&c, 2102);
	from = ntx;
	for (i = 0; i < 6000; i++)
		big[i] = 'a' + i % 26;
	assert(mtcp_write(&app, c.fd, big, 6000) == 6000);
	shut(&c);
	rounds(2);
	assert(!c.stream->sndvar->is_fin_sent && c.stream->snd_nxt - c.iss - 1 < 6000);
	for (i = 0; i < 20 && !c.stream->sndvar->is_fin_sent; i++) {
		peer_ack(&c, c.stream->snd_nxt);
		rounds(2);
	}
	end = sent_stream(&c, from, seen, sizeof(seen), &fin);
	assert(end == 6000 && !memcmp(seen, big, 6000));
	assert(fin == fin_out(&c, 6000) && count_fins(&c, from, fin) == 1);
	peer_ack(&c, fin + 1);
	peer_send(&c, NULL, 1);
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);

	/* A write published after this round's sendq pass, with shutdown in the
	 * same round: the close pass dispatches it before choosing fss. */
	open_conn(&c, 2103);
	from = ntx;
	write_all(&c, "early ");
	late_conn = &c;
	after_sendq_pass = late_write_and_shutdown;
	rounds(2);
	assert(!after_sendq_pass);
	end = sent_stream(&c, from, seen, sizeof(seen), &fin);
	assert(end == 10 && !memcmp(seen, "early late", 10));
	assert(fin == fin_out(&c, 10) && count_fins(&c, from, fin) == 1);
	peer_ack(&c, fin + 1);
	peer_send(&c, NULL, 1);
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);
	no_streams_left();
	puts("PASS simulated FIN after data: real dispatcher and send lists, FIN at fss after "
			"the last byte, congestion-limited data, late sendq publication");
}

/* ---- (3) receiving after our FIN --------------------------------------------------- */
static void test_receive_after_fin(void)
{
	struct conn c;
	uint32_t fin;
	tcp_stream *stream;

	/* FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT, reached through the real closeq. */
	open_conn(&c, 2201);
	write_all(&c, "request");
	shut(&c);
	rounds(2);
	assert(c.stream->state == TCP_ST_FIN_WAIT_1);
	fin = fin_out(&c, 7);
	peer_ack(&c, fin);
	peer_send(&c, "resp1 ", 0);
	rounds(1);
	assert(c.stream->state == TCP_ST_FIN_WAIT_1);
	expect_read(&c, "resp1 ");
	peer_ack(&c, fin + 1);
	assert(c.stream->state == TCP_ST_FIN_WAIT_2);
	peer_send(&c, "resp2 ", 0);
	peer_send(&c, "tail", 1);
	assert(c.stream->state == TCP_ST_TIME_WAIT);
	rounds(2);
	expect_read(&c, "resp2 tail");
	expect_read_end(&c, 0);
	stream = c.stream;
	close_conn(&c);
	rounds(2);
	freed_once(stream);

	/* FIN_WAIT_1 + peer FIN (CLOSING): buffered data, then end of input. */
	open_conn(&c, 2202);
	shut(&c);
	rounds(2);
	fin = fin_out(&c, 0);
	peer_send(&c, "data", 1);
	assert(c.stream->state == TCP_ST_CLOSING);
	expect_read(&c, "data");
	expect_read_end(&c, 0);
	peer_ack(&c, fin + 1);
	assert(c.stream->state == TCP_ST_TIME_WAIT);
	stream = c.stream;
	close_conn(&c);
	rounds(2);
	freed_once(stream);
	no_streams_left();
	puts("PASS simulated receive after FIN: data in FIN_WAIT_1/2 and CLOSING via mtcp_recv, "
			"then end of input after the peer's FIN");
}

/* ---- (4, 7) readiness through the real eventpoll.c ---------------------------------- */
static void test_readiness(void)
{
	struct conn c;
	uint32_t fin;
	tcp_stream *stream;

	/* After our SHUT_WR: writable, readable for data, never HUP. */
	open_conn(&c, 2301);
	watch(&c, IN | OUT | RDHUP);
	assert(ready(&c) == OUT);
	shut(&c);
	rounds(2);
	fin = fin_out(&c, 0);
	assert(ready(&c) == OUT);
	peer_send(&c, "x", 0);
	rounds(1);
	assert(ready(&c) == (IN | OUT));
	expect_read(&c, "x");
	peer_ack(&c, fin + 1);
	rounds(1);
	/* mTCP re-arms level-triggered readiness at delivery, before the read
	 * above, so IN may repeat once; no end readiness in FIN_WAIT_2. */
	assert(c.stream->state == TCP_ST_FIN_WAIT_2 && (ready(&c) & ~IN) == OUT);
	assert(ready(&c) == OUT);
	/* The peer's FIN closes both directions (TIME_WAIT): HUP, level-triggered. */
	peer_send(&c, NULL, 1);
	rounds(2);
	assert(ready(&c) == (ENDED | OUT));
	assert(ready(&c) == (ENDED | OUT));
	expect_read_end(&c, 0);
	stream = c.stream;
	close_conn(&c);
	rounds(2);
	freed_once(stream);

	/* Peer FIN only (CLOSE_WAIT): IN|RDHUP, no HUP. Then our SHUT_WR (LAST_ACK)
	 * raises HUP as a new edge with all end readiness. */
	open_conn(&c, 2302);
	watch(&c, ET | IN | RDHUP);
	assert(ready(&c) == 0);
	peer_send(&c, NULL, 1);
	rounds(1);
	assert(c.stream->state == TCP_ST_CLOSE_WAIT);
	assert(ready(&c) == (IN | RDHUP) && ready(&c) == 0);
	shut(&c);
	/* Raised by the close pass, flushed by the next loop iteration. */
	rounds(2);
	assert(c.stream->state == TCP_ST_LAST_ACK);
	assert(ready(&c) == ENDED && ready(&c) == 0);
	fin = fin_out(&c, 0);
	peer_ack(&c, fin + 1);
	rounds(1);
	/* Held orderly CLOSED: no error, nothing new for an edge registration. */
	assert(c.stream->state == TCP_ST_CLOSED && ready(&c) == 0);
	rewatch(&c, IN | RDHUP);
	assert(ready(&c) == ENDED && ready(&c) == ENDED);
	expect_read_end(&c, 0);
	assert(so_error(&c) == 0);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);

	/* FIN_WAIT_1 + peer FIN (CLOSING), edge-triggered then level-triggered. */
	open_conn(&c, 2303);
	watch(&c, ET | IN | RDHUP);
	shut(&c);
	rounds(2);
	fin = fin_out(&c, 0);
	assert(ready(&c) == 0);
	peer_send(&c, NULL, 1);
	rounds(1);
	assert(c.stream->state == TCP_ST_CLOSING);
	assert(ready(&c) == ENDED && ready(&c) == 0);
	rewatch(&c, IN | RDHUP);
	assert(ready(&c) == ENDED && ready(&c) == ENDED);
	peer_ack(&c, fin + 1);
	stream = c.stream;
	close_conn(&c);
	rounds(2);
	freed_once(stream);

	/* Not requested: neither IN nor RDHUP; HUP and ERR always. */
	open_conn(&c, 2304);
	watch(&c, ET | OUT);
	assert(ready(&c) == OUT);
	peer_send(&c, NULL, 1);
	rounds(1);
	assert(ready(&c) == 0);
	shut(&c);
	rounds(2);
	/* SHUT_WR is a new OUT edge, as on Linux; LAST_ACK adds HUP. */
	assert(ready(&c) == (OUT | HUP));
	peer_rst(&c);
	rounds(1);
	assert(ready(&c) == (HUP | ERR));
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);

	/* Reset in ESTABLISHED and CLOSE_WAIT: ERR|HUP|IN|RDHUP, data, then
	 * ECONNRESET; writes fail with ECONNRESET. */
	for (int peer_fin = 0; peer_fin < 2; peer_fin++) {
		open_conn(&c, 2305 + peer_fin);
		watch(&c, ET | IN | RDHUP);
		peer_send(&c, "abc", peer_fin);
		rounds(1);
		assert(ready(&c) == (peer_fin ? (IN | RDHUP) : IN));
		peer_rst(&c);
		rounds(1);
		assert(c.stream->state == TCP_ST_CLOSED);
		assert(ready(&c) == FAILED && ready(&c) == 0);
		expect_read(&c, "abc");
		expect_read_end(&c, ECONNRESET);
		errno = 0;
		assert(mtcp_write(&app, c.fd, "x", 1) == -1 && errno == ECONNRESET);
		assert(so_error(&c) == ECONNRESET);
		rewatch(&c, IN | RDHUP);
		assert(ready(&c) == FAILED && ready(&c) == FAILED);
		stream = c.stream;
		close_conn(&c);
		engine_round();
		freed_once(stream);
	}

	/* Refused connect: ERR|HUP, SO_ERROR ECONNREFUSED, reads fail. */
	connect_conn(&c, 2307);
	watch(&c, ET | OUT);
	assert(ready(&c) == 0);
	packet(&c, F_RST | F_ACK, 0, c.iss + 1, 0, NULL, 0, 0);
	rounds(1);
	assert(c.stream->state == TCP_ST_CLOSED);
	assert(ready(&c) == (ERR | HUP));
	assert(so_error(&c) == ECONNREFUSED);
	expect_read_end(&c, ECONNREFUSED);
	errno = 0;
	assert(mtcp_write(&app, c.fd, "x", 1) == -1 && errno == EPIPE);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);
	no_streams_left();
	puts("PASS simulated readiness: SHUT_WR (OUT/IN, no HUP), CLOSE_WAIT IN|RDHUP, "
			"CLOSING/LAST_ACK/TIME_WAIT IN|RDHUP|HUP, CLOSE_WAIT->SHUT_WR raises HUP, "
			"reset ERR|HUP|IN|RDHUP, refused ERR|HUP, level re-arm, unrequested bits absent");
}

/* ---- (4) writable once the sending direction is shut down --------------------------- */
static char fill[16384], filled[16384];

/* Write until the send buffer is full; returns the bytes it accepted. */
static uint32_t fill_sndbuf(struct conn *c)
{
	uint32_t len = 0;
	ssize_t n;

	errno = 0;
	while ((n = mtcp_write(&app, c->fd, fill + len, sizeof(fill) - len)) > 0)
		len += n;
	assert(n == -1 && errno == EAGAIN);
	assert(len == (uint32_t)CONFIG.sndbuf_size && c->stream->sndvar->snd_wnd == 0);
	return len;
}

static void expect_epipe(struct conn *c)
{
	struct iovec iov = { "x", 1 };

	errno = 0;
	assert(mtcp_write(&app, c->fd, "x", 1) == -1 && errno == EPIPE);
	errno = 0;
	assert(mtcp_writev(&app, c->fd, &iov, 1) == -1 && errno == EPIPE);
}

/* The peer acknowledges what arrives until our FIN is out: every byte the
 * buffer accepted, then FIN at fss. Returns fss. */
static uint32_t drain(struct conn *c, unsigned from, uint32_t len)
{
	uint32_t fin, end;
	int i;

	for (i = 0; i < 40 && !c->stream->sndvar->is_fin_sent; i++) {
		peer_ack(c, c->stream->snd_nxt);
		rounds(2);
	}
	end = sent_stream(c, from, filled, sizeof(filled), &fin);
	assert(end == len && !memcmp(filled, fill, len));
	assert(fin == fin_out(c, len) && count_fins(c, from, fin) == 1);
	return fin;
}

static void test_writable_after_shutdown(void)
{
	struct conn c;
	tcp_stream *stream;
	unsigned from;
	uint32_t len, fin;
	int i;

	for (i = 0; i < (int)sizeof(fill); i++)
		fill[i] = 'A' + i % 23;

	/* A full send buffer, level-triggered: not writable, then writable at
	 * SHUT_WR and on every later wait while writes fail with EPIPE. */
	open_conn(&c, 2801);
	from = ntx;
	len = fill_sndbuf(&c);
	watch(&c, IN | OUT | RDHUP);
	assert(ready(&c) == 0);
	shut(&c);
	assert(ready(&c) == OUT && ready(&c) == OUT);
	expect_epipe(&c);
	rounds(2);
	assert(c.stream->state == TCP_ST_FIN_WAIT_1 && !c.stream->sndvar->is_fin_sent);
	assert(c.stream->sndvar->snd_wnd == 0 && ready(&c) == OUT);
	expect_epipe(&c);
	fin = drain(&c, from, len);
	assert(ready(&c) == OUT);
	peer_ack(&c, fin + 1);
	peer_send(&c, NULL, 1);
	rounds(2);
	assert(ready(&c) == (ENDED | OUT));
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);

	/* A zero-window peer keeps the buffer full: SHUT_WR is one OUT edge when
	 * edge-triggered, and OUT on every level-triggered wait. */
	open_conn(&c, 2802);
	c.window = 0;
	peer_ack(&c, c.iss + 1);
	from = ntx;
	len = fill_sndbuf(&c);
	watch(&c, ET | OUT);
	rounds(2);
	assert(c.stream->snd_nxt == c.iss + 1 && ready(&c) == 0);
	shut(&c);
	assert(ready(&c) == OUT && ready(&c) == 0);
	expect_epipe(&c);
	rounds(2);
	assert(c.stream->state == TCP_ST_FIN_WAIT_1 && !c.stream->sndvar->is_fin_sent);
	assert(c.stream->snd_nxt == c.iss + 1 && ready(&c) == 0);
	rewatch(&c, OUT);
	for (i = 0; i < 3; i++) {
		assert(ready(&c) == OUT);
		peer_ack(&c, c.iss + 1);
		rounds(1);
		expect_epipe(&c);
	}
	assert(c.stream->snd_nxt == c.iss + 1 && c.stream->sndvar->snd_wnd == 0);
	c.window = 65535;
	fin = drain(&c, from, len);
	peer_ack(&c, fin + 1);
	peer_send(&c, NULL, 1);
	rounds(2);
	assert(ready(&c) == (HUP | OUT));
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);
	no_streams_left();
	puts("PASS simulated writable after SHUT_WR: OUT at once and on level-triggered re-arm "
			"with a full send buffer and with a zero-window peer, one edge when "
			"edge-triggered, writes fail with EPIPE, all accepted data then FIN once "
			"the window opens");
}

/* ---- (5) lifetime ---------------------------------------------------------------------- */
enum fin_state { S_FIN_WAIT_1, S_FIN_WAIT_2, S_CLOSING, S_LAST_ACK, S_TIME_WAIT };

/* Reach a FIN state through the real paths; returns fss. */
static uint32_t enter(struct conn *c, uint16_t port, enum fin_state target)
{
	uint32_t fin;

	open_conn(c, port);
	write_all(c, "req");
	if (target == S_LAST_ACK) {
		peer_send(c, NULL, 1);
		rounds(1);
	}
	shut(c);
	rounds(2);
	fin = fin_out(c, 3);
	switch (target) {
	case S_FIN_WAIT_1:
		peer_ack(c, fin);
		assert(c->stream->state == TCP_ST_FIN_WAIT_1);
		break;
	case S_FIN_WAIT_2:
		peer_ack(c, fin + 1);
		assert(c->stream->state == TCP_ST_FIN_WAIT_2);
		break;
	case S_CLOSING:
		c->ack = fin;
		peer_send(c, NULL, 1);
		assert(c->stream->state == TCP_ST_CLOSING);
		break;
	case S_LAST_ACK:
		assert(c->stream->state == TCP_ST_LAST_ACK);
		break;
	case S_TIME_WAIT:
		c->ack = fin + 1;
		peer_send(c, NULL, 1);
		assert(c->stream->state == TCP_ST_TIME_WAIT);
		break;
	}
	rounds(1);
	return fin;
}

static void test_lifetime(void)
{
	struct conn c;
	tcp_stream *stream;
	unsigned from;
	uint32_t fin;
	int state, i, *frees;

	/* A held TIME_WAIT stream survives tcp_timewait 0 expiry. */
	enter(&c, 2401, S_TIME_WAIT);
	rounds(3);
	held(&c);
	assert(c.stream->state == TCP_ST_TIME_WAIT && !c.stream->on_timewait_list);
	expect_read_end(&c, 0);
	assert(so_error(&c) == 0);
	stream = c.stream;
	close_conn(&c);
	rounds(2);
	freed_once(stream);

	/* Reset in each FIN state: held until close, freed once; TIME_WAIT
	 * ended cleanly already. */
	for (state = S_FIN_WAIT_1; state <= S_TIME_WAIT; state++) {
		enter(&c, 2410 + state, state);
		peer_rst(&c);
		rounds(2);
		held(&c);
		assert(c.stream->state == TCP_ST_CLOSED);
		expect_read_end(&c, state == S_TIME_WAIT ? 0 : ECONNRESET);
		assert(so_error(&c) == (state == S_TIME_WAIT ? 0 : ECONNRESET));
		stream = c.stream;
		close_conn(&c);
		engine_round();
		freed_once(stream);
	}

	/* LAST_ACK ends in a held orderly CLOSED. */
	fin = enter(&c, 2420, S_LAST_ACK);
	peer_ack(&c, fin + 1);
	rounds(2);
	held(&c);
	assert(c.stream->state == TCP_ST_CLOSED &&
			c.stream->close_reason == TCP_PASSIVE_CLOSE);
	expect_read_end(&c, 0);
	assert(so_error(&c) == 0);
	errno = 0;
	assert(mtcp_write(&app, c.fd, "x", 1) == -1 && errno == EPIPE);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);

	/* FIN retransmissions exhausted against a silent peer. */
	fin = enter(&c, 2421, S_FIN_WAIT_1);
	watch(&c, ET | IN | RDHUP);
	from = ntx;
	for (i = 0; i < 2 * TCP_MAX_RTX && c.stream->state != TCP_ST_CLOSED; i++) {
		now += 600;
		engine_round();
	}
	held(&c);
	assert(c.stream->state == TCP_ST_CLOSED &&
			c.stream->close_reason == TCP_CONN_LOST);
	assert(count_fins(&c, from, fin) == TCP_MAX_RTX);
	engine_round();
	assert(ready(&c) == FAILED);
	expect_read_end(&c, ETIMEDOUT);
	assert(so_error(&c) == ETIMEDOUT);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);

	/* Close in the loop iteration where CheckTimewaitExpire expires it. */
	enter(&c, 2422, S_TIME_WAIT);
	assert(c.stream->on_timewait_list && !c.stream->sndvar->on_control_list);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	frees = frees_of(stream);
	assert(frees && *frees == 0);
	engine_round();
	freed_once(stream);

	/* Close in the loop iteration where HandleRTO gives up. */
	fin = enter(&c, 2423, S_FIN_WAIT_1);
	for (i = 0; i < TCP_MAX_RTX; i++) {
		now += 600;
		engine_round();
	}
	assert(c.stream->state == TCP_ST_FIN_WAIT_1 &&
			c.stream->sndvar->nrtx == TCP_MAX_RTX);
	stream = c.stream;
	close_conn(&c);
	now += 600;
	engine_round();
	freed_once(stream);

	/* Shutdown, then abort before the engine ran either: one entry, RST, no FIN. */
	open_conn(&c, 2424);
	write_all(&c, "req");
	shut(&c);
	stream = c.stream;
	from = ntx;
	assert(mtcp_abort(&app, c.fd) == 0);
	assert(stream->app_req ==
			(STREAM_REQ_QUEUED | STREAM_REQ_SHUT_WR | STREAM_REQ_ABORT));
	rounds(3);
	freed_once(stream);
	assert(count_rsts(&c, from) == 1 && count_fins(&c, from, 0) == 0);

	/* Abort in every state after our FIN: RST only while the peer may
	 * still send or wait (FIN_WAIT_1/2), as Linux does. */
	for (state = S_FIN_WAIT_1; state <= S_TIME_WAIT; state++) {
		enter(&c, 2430 + state, state);
		stream = c.stream;
		from = ntx;
		assert(mtcp_abort(&app, c.fd) == 0);
		rounds(2);
		freed_once(stream);
		assert(count_rsts(&c, from) == (state <= S_FIN_WAIT_2));
	}
	/* ... and in the held CLOSED state after a reset. */
	enter(&c, 2436, S_FIN_WAIT_2);
	peer_rst(&c);
	rounds(1);
	stream = c.stream;
	from = ntx;
	assert(mtcp_abort(&app, c.fd) == 0);
	engine_round();
	freed_once(stream);
	assert(count_rsts(&c, from) == 0);
	no_streams_left();
	puts("PASS simulated lifetime: held TIME_WAIT survives tcp_timewait 0, reset in every "
			"FIN state, held orderly CLOSED after LAST_ACK, FIN retries exhausted, close in "
			"the CheckTimewaitExpire/HandleRTO iteration, shutdown+abort, abort in every "
			"post-FIN state; each stream freed exactly once");
}

/* ---- (6) retransmission with the real timer lists ------------------------------------ */
static void test_retransmission(void)
{
	static char data[2896];
	struct conn c;
	tcp_stream *stream;
	unsigned from, mark;
	uint32_t fin, cwnd;
	struct seg s;
	int i;

	/* FIN lost after a fast retransmission and a cumulative ACK of all data:
	 * the retransmission timer stays armed and FIN goes out again at fss. */
	open_conn(&c, 2501);
	memset(data, 'r', sizeof(data));
	assert(mtcp_write(&app, c.fd, data, sizeof(data)) == sizeof(data));
	shut(&c);
	rounds(2);
	fin = fin_out(&c, sizeof(data));
	from = ntx;
	for (i = 0; i < 4; i++)
		peer_ack(&c, c.iss + 1);
	assert(c.stream->snd_nxt == c.iss + 1);
	peer_ack(&c, fin);
	assert(c.stream->sndvar->snd_una == fin && c.stream->snd_nxt == fin);
	assert(c.stream->on_rto_idx >= 0);
	for (i = 0; i < 4 && !count_fins(&c, from, fin); i++) {
		if (i >= 2)
			now += 600;
		engine_round();
	}
	assert(count_fins(&c, from, fin) == 1 && c.stream->snd_nxt == fin + 1);
	peer_ack(&c, fin + 1);
	assert(c.stream->state == TCP_ST_FIN_WAIT_2);
	assert(!PendingLocalCloses(&manager));
	peer_send(&c, NULL, 1);
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);

	/* Duplicate ACKs at fss: only the FIN is outstanding, so no fast retransmit. */
	open_conn(&c, 2502);
	write_all(&c, "abc");
	shut(&c);
	rounds(2);
	fin = fin_out(&c, 3);
	assert(PendingLocalCloses(&manager));
	peer_ack(&c, fin);
	cwnd = c.stream->sndvar->cwnd;
	from = ntx;
	for (i = 0; i < 5; i++)
		peer_ack(&c, fin);
	rounds(2);
	assert(c.stream->snd_nxt == fin + 1 && c.stream->rcvvar->dup_acks == 0);
	assert(c.stream->sndvar->nrtx == 0 && c.stream->sndvar->cwnd == cwnd);
	assert(count_fins(&c, from, fin) == 0);
	peer_ack(&c, fin + 1);
	assert(c.stream->state == TCP_ST_FIN_WAIT_2);
	peer_send(&c, NULL, 1);
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);

	/* A responsive zero-window peer keeps the FIN alive past the retry limit. */
	open_conn(&c, 2503);
	write_all(&c, "abc");
	shut(&c);
	rounds(2);
	fin = fin_out(&c, 3);
	c.window = 0;
	peer_ack(&c, fin);
	from = ntx;
	for (i = 0; i < 2 * TCP_MAX_RTX; i++) {
		now += 600;
		engine_round();
		peer_ack(&c, fin);
		assert(c.stream->state == TCP_ST_FIN_WAIT_1);
		assert(c.stream->sndvar->nrtx <= TCP_MAX_BACKOFF);
	}
	assert(count_fins(&c, from, fin) == 2 * TCP_MAX_RTX);
	c.window = 65535;
	peer_ack(&c, fin + 1);
	assert(c.stream->state == TCP_ST_FIN_WAIT_2);
	peer_send(&c, NULL, 1);
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);

	/* ACKs of all data with an open window do not stop the retry limit. */
	open_conn(&c, 2504);
	write_all(&c, "abc");
	shut(&c);
	rounds(2);
	fin = fin_out(&c, 3);
	peer_ack(&c, fin);
	from = ntx;
	for (i = 0; i < 2 * TCP_MAX_RTX && c.stream->state != TCP_ST_CLOSED; i++) {
		now += 600;
		engine_round();
		if (c.stream->state != TCP_ST_CLOSED)
			peer_ack(&c, fin);
	}
	assert(c.stream->state == TCP_ST_CLOSED &&
			c.stream->close_reason == TCP_CONN_LOST);
	assert(count_fins(&c, from, fin) == TCP_MAX_RTX);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);

	/* FIN_WAIT_1: a control entry after our FIN acknowledges, never a second FIN. */
	open_conn(&c, 2505);
	peer_send(&c, "old!", 0);
	expect_read(&c, "old!");
	shut(&c);
	rounds(2);
	fin = fin_out(&c, 0);
	from = ntx;
	c.seq -= 4;
	peer_send(&c, "old!", 0);
	rounds(1);
	mark = from;
	assert(next_seg(&c, &mark, &s) && !s.fin && s.seq == fin + 1 && s.ack == c.seq);
	assert(c.stream->snd_nxt == fin + 1 && count_fins(&c, from, fin) == 0);
	peer_ack(&c, fin + 1);
	peer_send(&c, NULL, 1);
	stream = c.stream;
	close_conn(&c);
	rounds(3);
	freed_once(stream);

	/* LAST_ACK: an ACK that is not of our FIN gets an ACK, never a second FIN. */
	open_conn(&c, 2506);
	peer_send(&c, NULL, 1);
	rounds(1);
	shut(&c);
	rounds(2);
	fin = fin_out(&c, 0);
	assert(c.stream->state == TCP_ST_LAST_ACK);
	from = ntx;
	peer_ack(&c, fin);
	rounds(1);
	mark = from;
	assert(next_seg(&c, &mark, &s) && !s.fin && s.seq == fin + 1);
	assert(c.stream->snd_nxt == fin + 1 && count_fins(&c, from, fin) == 0);
	peer_ack(&c, fin + 1);
	assert(c.stream->state == TCP_ST_CLOSED);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);
	no_streams_left();
	puts("PASS simulated retransmission: FIN after fast retransmit and cumulative ACK, "
			"duplicate ACKs at fss, zero-window responder kept alive, open-window responder "
			"lost, no second FIN sequence number in FIN_WAIT_1/LAST_ACK");
}

/* ---- (8) SO_ERROR, and Knot's full close with tcp_timewait 0 ------------------------- */
static uint32_t captured_fin(const struct conn *c, unsigned from)
{
	struct seg s;
	uint32_t fin = 0;
	while (next_seg(c, &from, &s))
		if (s.fin)
			fin = s.seq;
	assert(fin);
	return fin;
}

static void test_so_error_and_close(void)
{
	struct conn c;
	tcp_stream *stream;
	unsigned from;
	uint32_t fin;

	connect_conn(&c, 2601);
	errno = 0;
	assert(so_error(&c) == EINPROGRESS);
	errno = EAGAIN;
	assert(so_error(&c) == EINPROGRESS);
	errno = EINPROGRESS;
	assert(so_error(&c) == EINPROGRESS);
	packet(&c, F_SYN | F_ACK, c.seq, c.iss + 1, c.window, NULL, 0, 1);
	c.seq++;
	c.ack = c.iss + 1;
	rounds(1);
	assert(c.stream->state == TCP_ST_ESTABLISHED && so_error(&c) == 0);

	/* Full close (as Knot does) in ESTABLISHED: FIN, the peer's FIN, then the
	 * released stream is retired by TIME_WAIT expiry. */
	write_all(&c, "reply");
	stream = c.stream;
	from = ntx;
	close_conn(&c);
	rounds(2);
	fin = captured_fin(&c, from);
	assert(fin == c.iss + 1 + 5);
	c.ack = fin + 1;
	peer_send(&c, "discarded", 1);
	rounds(2);
	freed_once(stream);

	/* Full close in CLOSE_WAIT: LAST_ACK, retired on the ACK of our FIN. */
	open_conn(&c, 2602);
	peer_send(&c, NULL, 1);
	rounds(1);
	stream = c.stream;
	from = ntx;
	close_conn(&c);
	rounds(2);
	fin = captured_fin(&c, from);
	assert(PendingLocalCloses(&manager));
	peer_ack(&c, fin + 1);
	freed_once(stream);
	no_streams_left();
	puts("PASS simulated SO_ERROR EINPROGRESS in SYN_SENT whatever errno holds; full close "
			"retires released streams (tcp_timewait 0)");
}

/* ---- connect: a refused or failed connect is an error, never a wait -------------- */
/* Our SYN goes out and the peer answers once; waiting again would be forever. */
static void answer_syn(struct conn *c, int accept)
{
	unsigned from = ntx;
	struct seg s;

	assert(connect_sleeps == 1);
	engine_round();
	assert(next_seg(c, &from, &s) && s.syn && !s.fin);
	c->iss = s.seq;
	c->ack = c->iss + 1;
	if (accept) {
		packet(c, F_SYN | F_ACK, c->seq, c->ack, c->window, NULL, 0, 1);
		c->seq++;
	} else {
		packet(c, F_RST | F_ACK, 0, c->ack, 0, NULL, 0, 0);
	}
	engine_round();
}
static void accept_syn(struct conn *c) { answer_syn(c, 1); }
static void refuse_syn(struct conn *c) { answer_syn(c, 0); }

/* The peer never answers and the last SYN retry times out. The harness skips
 * the earlier retries: their backed-off timeouts exceed the RTO hash. */
static void ignore_syn(struct conn *c)
{
	tcp_stream *stream = manager.smap[c->fd].stream;

	assert(connect_sleeps <= 2);
	if (connect_sleeps == 1) {
		engine_round();
		assert(stream->state == TCP_ST_SYN_SENT && stream->on_rto_idx >= 0);
		stream->sndvar->nrtx = TCP_MAX_SYN_RETRY;
	} else {
		now = stream->sndvar->ts_rto;
		engine_round();
	}
}

static void test_connect(void)
{
	struct conn c;
	struct sockaddr_in remote;
	tcp_stream *stream;
	unsigned from;
	uint32_t fin;

	/* Blocking connect refused by RST|ACK: ECONNREFUSED, held until close. */
	assert(dial(&c, 2701, refuse_syn) == -1 && errno == ECONNREFUSED);
	assert(connect_sleeps == 1);
	held(&c);
	assert(c.stream->state == TCP_ST_CLOSED && so_error(&c) == ECONNREFUSED);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);

	/* Blocking connect whose SYN retries run out: ETIMEDOUT. */
	assert(dial(&c, 2702, ignore_syn) == -1 && errno == ETIMEDOUT);
	assert(connect_sleeps == 2);
	held(&c);
	assert(c.stream->state == TCP_ST_CLOSED &&
			c.stream->close_reason == TCP_CONN_FAIL && so_error(&c) == ETIMEDOUT);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);

	/* Blocking connect accepted: 0 once ESTABLISHED; connecting again is
	 * EISCONN. */
	assert(dial(&c, 2703, accept_syn) == 0);
	assert(connect_sleeps == 1 && c.stream->state == TCP_ST_ESTABLISHED);
	remote = peer_addr(c.port);
	errno = 0;
	assert(mtcp_connect(&app, c.fd, (struct sockaddr *)&remote, sizeof(remote)) == -1 &&
			errno == EISCONN);
	stream = c.stream;
	from = ntx;
	close_conn(&c);
	rounds(2);
	fin = captured_fin(&c, from);
	c.ack = fin + 1;
	peer_send(&c, NULL, 1);
	rounds(2);
	freed_once(stream);

	/* Connecting again while the SYN is out is EALREADY; once refused, it
	 * reports the refusal rather than a connect still in progress. */
	connect_conn(&c, 2704);
	remote = peer_addr(c.port);
	errno = 0;
	assert(mtcp_connect(&app, c.fd, (struct sockaddr *)&remote, sizeof(remote)) == -1 &&
			errno == EALREADY);
	packet(&c, F_RST | F_ACK, 0, c.iss + 1, 0, NULL, 0, 0);
	rounds(1);
	errno = 0;
	assert(mtcp_connect(&app, c.fd, (struct sockaddr *)&remote, sizeof(remote)) == -1 &&
			errno == ECONNREFUSED);
	stream = c.stream;
	close_conn(&c);
	engine_round();
	freed_once(stream);
	no_streams_left();
	puts("PASS simulated connect: blocking connect fails with ECONNREFUSED on RST|ACK and "
			"ETIMEDOUT when SYN retries run out instead of waiting, returns 0 once "
			"established; connecting again gives EALREADY, ECONNREFUSED or EISCONN; "
			"each stream freed once");
}

/* ---- idle timeout (tcp_timeout > 0) ------------------------------------------------- */
/* Ticks; shorter than the FIN's retransmission timeout, which stays at
 * TCP_INITIAL_RTO without an RTT sample. */
#define IDLE 100

static void test_idle_timeout(void)
{
	static const uint8_t open_states[] = {
		TCP_ST_ESTABLISHED, TCP_ST_CLOSE_WAIT, TCP_ST_FIN_WAIT_1,
		TCP_ST_FIN_WAIT_2,
	};
	struct conn c;
	tcp_stream *stream;
	unsigned from;
	uint32_t fin;
	uint8_t state;
	int i;

	/* Streams join the timeout list once established. */
	CONFIG.tcp_timeout = IDLE;

	/* IDLE quiet ticks end a held ESTABLISHED, CLOSE_WAIT or FIN_WAIT_1/2
	 * stream as before: CLOSED with TCP_TIMEDOUT, ERR, data then ETIMEDOUT.
	 * In FIN_WAIT_1 the peer acknowledged nothing past the data, so the FIN
	 * is outstanding and not yet retransmitted. */
	for (i = 0; i < (int)sizeof(open_states); i++) {
		state = open_states[i];
		open_conn(&c, 2901 + i);
		assert(c.stream->on_timeout_list);
		fin = 0;
		if (state == TCP_ST_FIN_WAIT_1 || state == TCP_ST_FIN_WAIT_2) {
			shut(&c);
			rounds(2);
			fin = fin_out(&c, 0);
			peer_ack(&c, state == TCP_ST_FIN_WAIT_2 ? fin + 1 : fin);
		}
		peer_send(&c, "abc", state == TCP_ST_CLOSE_WAIT);
		rounds(1);
		assert(c.stream->state == state);
		watch(&c, ET | IN | RDHUP);
		(void)ready(&c);
		from = ntx;
		now += IDLE - 1;
		engine_round();
		assert(c.stream->state == state);
		now += 1;
		engine_round();
		held(&c);
		assert(c.stream->state == TCP_ST_CLOSED &&
				c.stream->close_reason == TCP_TIMEDOUT);
		assert(!fin || count_fins(&c, from, fin) == 0);
		assert(ready(&c) == FAILED);
		expect_read(&c, "abc");
		expect_read_end(&c, ETIMEDOUT);
		assert(so_error(&c) == ETIMEDOUT);
		stream = c.stream;
		close_conn(&c);
		engine_round();
		freed_once(stream);
	}

	/* Both directions ended cleanly (TIME_WAIT from FIN_WAIT_1, FIN_WAIT_2
	 * and CLOSING, or the orderly CLOSED after LAST_ACK): off the timeout
	 * list, so holding the stream past IDLE never makes it an error. */
	for (i = 0; i < 4; i++) {
		switch (i) {
		case 0:
			enter(&c, 2910, S_TIME_WAIT);
			break;
		case 1:
			enter(&c, 2911, S_FIN_WAIT_2);
			peer_send(&c, NULL, 1);
			break;
		case 2:
			fin = enter(&c, 2912, S_CLOSING);
			peer_ack(&c, fin + 1);
			break;
		case 3:
			fin = enter(&c, 2913, S_LAST_ACK);
			peer_ack(&c, fin + 1);
			break;
		}
		state = i < 3 ? TCP_ST_TIME_WAIT : TCP_ST_CLOSED;
		rounds(2);
		assert(c.stream->state == state && !c.stream->on_timeout_list);
		watch(&c, ET | IN | RDHUP);
		assert(ready(&c) == ENDED);
		now += 3 * IDLE;
		rounds(2);
		held(&c);
		assert(c.stream->state == state &&
				c.stream->close_reason != TCP_TIMEDOUT);
		assert(ready(&c) == 0);
		rewatch(&c, IN | RDHUP);
		assert(ready(&c) == ENDED);
		expect_read_end(&c, 0);
		assert(so_error(&c) == 0);
		stream = c.stream;
		close_conn(&c);
		rounds(2);
		freed_once(stream);
	}
	assert(manager.timeout_list_cnt == 0);
	no_streams_left();
	CONFIG.tcp_timeout = -1;
	puts("PASS simulated idle timeout (tcp_timeout > 0): held ESTABLISHED, CLOSE_WAIT, "
			"FIN_WAIT_1/2 end as TCP_TIMEDOUT (ERR, data then ETIMEDOUT, SO_ERROR) and "
			"stay held until close; held TIME_WAIT and orderly CLOSED never time out; "
			"each stream freed exactly once");
}

static const struct {
	const char *name;
	void (*run)(void);
} groups[] = {
	{ "api", test_api_errors },
	{ "fin-after-data", test_fin_after_data },
	{ "receive", test_receive_after_fin },
	{ "readiness", test_readiness },
	{ "writable", test_writable_after_shutdown },
	{ "lifetime", test_lifetime },
	{ "retransmission", test_retransmission },
	{ "so-error", test_so_error_and_close },
	{ "connect", test_connect },
	{ "idle-timeout", test_idle_timeout },
};

/* Runs every group, or only the groups named on the command line. */
int main(int argc, char **argv)
{
	unsigned g;
	int i;

	setvbuf(stdout, NULL, _IOLBF, 0);
	CONFIG.max_concurrency = 32;
	CONFIG.max_num_buffers = 32;
	CONFIG.rcvbuf_size = 8192;
	CONFIG.sndbuf_size = 8192;
	CONFIG.mtu = 1500;
	CONFIG.tcp_timewait = 0;
	CONFIG.tcp_timeout = -1;
	CONFIG.eths_num = 0;
	engine.cpu = 0;
	engine.mtcp_manager = &manager;
	engine.thread = pthread_self();
	assert(!pthread_mutex_init(&engine.flow_pool_lock, NULL));
	assert(!pthread_mutex_init(&engine.smap_lock, NULL));
	manager.ctx = &engine;
	g_mtcp[0] = &manager;
	manager.tcp_flow_table = CreateHashtable(HashFlow, EqualFlow, NUM_BINS_FLOWS);
	manager.listeners = CreateHashtable(HashListener, EqualListener, NUM_BINS_LISTENERS);
	assert(manager.tcp_flow_table && manager.listeners);
	assert(!pthread_mutex_init(&manager.listener_cmd_lock, NULL));
	assert(!pthread_cond_init(&manager.listener_cmd_cond, NULL));
	manager.flow_pool = MPCreate("flow", sizeof(tcp_stream), 0);
	manager.rv_pool = MPCreate("rv", sizeof(struct tcp_recv_vars), 0);
	manager.sv_pool = MPCreate("sv", sizeof(struct tcp_send_vars), 0);
	manager.rbm_snd = SBManagerCreate(&manager, CONFIG.sndbuf_size, CONFIG.max_num_buffers);
	manager.rbm_rcv = RBManagerCreate(&manager, CONFIG.rcvbuf_size, CONFIG.max_num_buffers);
	assert(manager.rbm_snd && manager.rbm_rcv);
	InitializeTCPStreamManager();
	manager.smap = calloc(CONFIG.max_concurrency, sizeof(struct socket_map));
	assert(manager.smap);
	TAILQ_INIT(&manager.free_smap);
	for (i = 0; i < CONFIG.max_concurrency; i++) {
		manager.smap[i].id = i;
		TAILQ_INSERT_TAIL(&manager.free_smap, &manager.smap[i], free_smap_link);
	}
	manager.connectq = CreateStreamQueue(CONFIG.max_concurrency);
	manager.sendq = CreateStreamQueue(CONFIG.max_concurrency);
	manager.ackq = CreateStreamQueue(CONFIG.max_concurrency);
	manager.closeq = CreateStreamQueue(CONFIG.max_concurrency);
	manager.closeq_int = CreateInternalStreamQueue(CONFIG.max_concurrency);
	manager.resetq = CreateStreamQueue(CONFIG.max_concurrency);
	manager.resetq_int = CreateInternalStreamQueue(CONFIG.max_concurrency);
	manager.destroyq = CreateStreamQueue(CONFIG.max_concurrency);
	manager.g_sender = CreateMTCPSender(-1);
	manager.rto_store = InitRTOHashstore();
	assert(manager.g_sender && manager.rto_store);
	TAILQ_INIT(&manager.timewait_list);
	TAILQ_INIT(&manager.timeout_list);

	epid = mtcp_epoll_create(&app, 64);
	assert(epid >= 0);
	{
		struct sockaddr_in addr = { .sin_family = AF_INET,
			.sin_port = htons(OUR_PORT), .sin_addr.s_addr = htonl(OUR_ADDR) };
		listener = mtcp_socket(&app, AF_INET, SOCK_STREAM, 0);
		assert(listener >= 0 && mtcp_setsock_nonblock(&app, listener) == 0);
		assert(mtcp_bind(&app, listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
		assert(mtcp_listen(&app, listener, 16) == 0);
	}

	for (g = 0; g < sizeof(groups) / sizeof(groups[0]); g++) {
		int selected = argc < 2;
		for (i = 1; i < argc; i++)
			selected |= !strcmp(argv[i], groups[g].name);
		if (selected)
			groups[g].run();
	}
	return 0;
}
