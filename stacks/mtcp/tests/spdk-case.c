/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * One connection of the storage server SPDK on mTCP's own code: the client keeps
 * 4 reads of 128 KiB open and compares every byte. It offers its window as our
 * load generator's TCP does: 64 KiB at first, scale 10, one ACK for up to 64
 * segments, an ACK of its own for new room only if that doubles the window, and
 * never a second one. It drops a segment whose time stamp is older than one before
 * (PAWS), and that fails the case. No network card; a round trip takes 100 us.
 * Usage: spdk-case <case>; 1 and a message if mTCP fails it.
 */
#include "core.c" /* the network thread's round is made of static functions */
#include "tcp_util.h"
#include "tcp_stream_queue.h"
#include "window_edge.h"

#define SEG 1448u
#define REPLY (128u << 10)
#define REQUEST 128u
#define PERIOD 1000003u /* a prime: a byte at a wrong place differs */
#define FRAMES 32768u
/* assertions are off in mTCP here, as in the package */
#define must(x) ((x) ? (void)0 : (fprintf(stderr, "spdk-case.c:%d: %s\n", __LINE__, #x), exit(2)))

static uint8_t bytes[PERIOD + 65536 + REPLY];
static uint64_t now_us;

/* ---- below mTCP: pools that keep what was freed, as DPDK's do, and two wires ---- */
struct pool { size_t size; void **freed; int n; };

mem_pool_t MPCreate(char *name, int chunk, size_t total)
{
	struct pool *p = calloc(1, sizeof(*p));
	p->size = chunk;
	p->freed = calloc(total / chunk + 1, sizeof(void *));
	return (mem_pool_t)p;
}
void *MPAllocateChunk(mem_pool_t mp)
{
	struct pool *p = (struct pool *)mp;
	return p->n ? p->freed[--p->n] : calloc(1, p->size);
}
void MPFreeChunk(mem_pool_t mp, void *chunk)
{
	struct pool *p = (struct pool *)mp;
	p->freed[p->n++] = chunk;
}
void MPDestroy(mem_pool_t mp) { }

struct frame { uint32_t len; _Alignas(8) uint8_t tcp[1500]; };
struct wire { struct frame *f; uint32_t head, tail; };
static struct wire to_client, to_server, held;	/* held: ACKs that the network delays */

static struct frame *put(struct wire *w)
{
	must(w->tail - w->head < FRAMES);
	return &w->f[w->tail++ % FRAMES];
}
static struct frame *get(struct wire *w)
{
	return w->head == w->tail ? NULL : &w->f[w->head++ % FRAMES];
}

int GetOutputInterface(uint32_t daddr, uint8_t *external) { *external = 0; return 0; }
static int32_t card_ioctl(struct mtcp_thread_context *t, int nif, int cmd, void *arg) { return 0; /* it checks the sums */ }
uint8_t *IPOutput(struct mtcp_manager *m, tcp_stream *s, uint16_t len)
{
	struct frame *f = put(&to_client);
	f->len = len;
	return f->tcp;
}
uint8_t *IPOutputStandalone(struct mtcp_manager *m, uint8_t protocol, uint16_t id,
		uint32_t saddr, uint32_t daddr, uint16_t len)
{
	return IPOutput(m, NULL, len);
}

/* ---- the client ---- */
struct block { uint64_t l, r; };
static struct client {
	uint32_t isn, peer_isn, sent;	/* its own numbers, requests sent in bytes */
	uint64_t nxt, edge;		/* received in order, highest edge offered */
	uint32_t room, growth, per_rtt, read_rtt, unread;
	struct block ooo[256];
	int blocks, newest;		/* is reported first */
	uint64_t next_rtt, beyond, wrong, again;
	/* what happens to it */
	uint64_t lose[15];		/* the segments with the byte before these places, once each */
	int lost, lose_update, overtake, last;	/* last: it asks for nothing more */
	uint32_t most, resend;		/* segments it takes in a turn; request bytes that its next ACK carries */
	int hold;			/* the segment isn't lost but comes last, and the ACKs that miss it after it */
	uint64_t timer;			/* when it sends again what isn't acknowledged */
	uint32_t told, stamp, stale;	/* last ACK sent, time stamp of reference, segments with an older one */
	uint64_t away_until;
} c;
static struct window_edge offered;	/* by mTCP */
static uint32_t shift, acked;

static uint32_t client_room(void)
{
	uint32_t held = (c.unread + SEG - 1) / SEG * SEG, i;

	for (i = 0; i < c.blocks; i++)
		held += (c.ooo[i].r - c.ooo[i].l + SEG - 1) / SEG * SEG;
	return c.room > held ? MIN(c.room - held, c.growth) : 0;
}

static void client_send(uint32_t payload, int syn)
{
	struct frame *f = put(c.hold && c.blocks ? &held : &to_server);
	struct tcphdr *th = (struct tcphdr *)f->tcp;
	uint32_t *opt = (uint32_t *)(th + 1);
	uint32_t old = c.edge - c.nxt, field, q = client_room(), i, n = 0;

	if (q >> 10 <= old >> 10)
		field = old >> 10;
	else if ((q >> 10 << 10) - old >= SEG)
		field = q >> 10;
	else
		field = (old + 1023) >> 10;
	if (!syn && c.nxt + (field << 10) > c.edge)
		c.edge = c.nxt + (field << 10);

	memset(th, 0, sizeof(*th));
	th->source = htons(45678);
	th->dest = htons(4420);
	th->seq = htonl(c.isn + (syn ? 0 : 1 + c.sent));
	th->syn = syn;
	th->ack = !syn;
	c.told = c.peer_isn + 1 + (uint32_t)c.nxt;
	th->ack_seq = syn ? 0 : htonl(c.told);
	th->window = htons(syn ? 65535 : field);
	if (syn) {
		opt[n++] = htonl(TCP_OPT_MSS << 24 | 4 << 16 | 1460);
		opt[n++] = htonl(TCP_OPT_SACK_PERMIT << 24 | 2 << 16 | TCP_OPT_TIMESTAMP << 8 | 10);
	} else
		opt[n++] = htonl(TCP_OPT_NOP << 24 | TCP_OPT_NOP << 16 | TCP_OPT_TIMESTAMP << 8 | 10);
	opt[n++] = htonl(now_us / 1000);
	opt[n++] = htonl(now_us / 1000);
	if (syn)
		opt[n++] = htonl(TCP_OPT_NOP << 24 | TCP_OPT_WSCALE << 16 | 3 << 8 | 10);
	else if (c.blocks) {
		uint32_t *head = &opt[n++];
		for (i = 0; i < c.blocks && i < 3; i++) {
			struct block *b = &c.ooo[(c.newest + i) % c.blocks];
			opt[n++] = htonl(c.peer_isn + 1 + (uint32_t)b->l);
			opt[n++] = htonl(c.peer_isn + 1 + (uint32_t)b->r);
		}
		*head = htonl(TCP_OPT_NOP << 24 | TCP_OPT_NOP << 16 | TCP_OPT_SACK << 8 | (2 + 8 * i));
	}
	th->doff = 5 + n;
	memcpy(&opt[n], &bytes[c.sent % PERIOD], payload);
	f->len = 20 + 4 * n + payload;
	if (acked == c.isn + 1 + c.sent)
		c.timer = now_us + 200000;
	c.sent += payload;

	/* the ACK that opens a closed window again gets lost, once */
	if (c.lose_update && !payload && !syn && old < 1024 && field > 1) {
		c.lose_update = 0;
		to_server.tail--;
	}
}

static void client_take(uint64_t l, uint64_t r)
{
	int i, j;

	for (i = j = 0; i < c.blocks; i++) {	/* join what touches */
		if (c.ooo[i].l <= r && l <= c.ooo[i].r) {
			l = MIN(l, c.ooo[i].l);
			r = MAX(r, c.ooo[i].r);
		} else
			c.ooo[j++] = c.ooo[i];
	}
	c.blocks = j;
	if (l <= c.nxt) {
		c.unread += r - c.nxt;
		c.nxt = r;
		c.newest = 0;
		return;
	}
	must(c.blocks < 256);
	c.newest = c.blocks;
	c.ooo[c.blocks++] = (struct block){ l, r };
}

/* 1 if the client drops it: the time stamp is older than its reference (RFC 7323, 4.3 and 5.3, to the tick) */
static int server_sent(struct tcphdr *th)
{
	uint32_t *stamp = (uint32_t *)(th + 1) + (th->syn ? 2 : 1);

	must(((uint8_t *)stamp)[-2] == TCP_OPT_TIMESTAMP);
	if (th->syn) {
		shift = ((uint8_t *)th)[(th->doff << 2) - 1];	/* its last option */
		offered.slack = (1 << shift) - 1;
	} else if ((int32_t)(ntohl(*stamp) - c.stamp) < 0) {
		c.stale++;
		return 1;
	}
	if (th->syn || (int32_t)(ntohl(th->seq) - c.told) <= 0)
		c.stamp = ntohl(*stamp);
	if (acked != ntohl(th->ack_seq))
		c.timer = now_us + 200000;
	acked = ntohl(th->ack_seq);
	window_edge_sent(&offered, acked, ntohs(th->window), shift, th->syn);
	return 0;
}

/* one turn of the client's thread: up to 64 segments or fewer, one ACK, one read */
static void client_poll(void)
{
	struct frame *f;
	uint32_t n, due = 0, old, q, take;

	for (n = 0; n < c.most && (f = get(&to_client)); n++) {
		struct tcphdr *th = (struct tcphdr *)f->tcp;
		uint32_t len = f->len - (th->doff << 2);
		uint64_t l = c.nxt + (int32_t)(ntohl(th->seq) - (c.peer_isn + 1 + (uint32_t)c.nxt)), r = l + len;

		if (l < c.lose[c.lost] && c.lose[c.lost] <= r) {
			c.lost++;
			if (c.hold)
				*put(&to_client) = *f;
			continue;
		}
		if (server_sent(th)) {
			due++;
			continue;
		}
		if (len && r > c.edge) {	/* it keeps nothing beyond what it offered */
			c.beyond = MAX(c.beyond, r - c.edge);
			r = c.edge;
			due++;
		}
		if (r <= c.nxt || r <= l) {	/* old data or a probe is answered, a pure ACK isn't */
			due += len || l + 1 == c.nxt;
			c.again += len;
			continue;
		}
		if (memcmp((uint8_t *)th + (th->doff << 2), &bytes[l % PERIOD], r - l))
			c.wrong++;
		client_take(l, r);
		due++;
		q = client_room();
		if (len >= 128 && !c.blocks && q == c.growth)
			c.growth += MIN(c.room - (c.unread + SEG - 1) / SEG * SEG - q, MAX(2 * SEG, 2 * len));
	}
	if (due)
		client_send(c.resend, 0);
	c.resend = 0;

	take = MIN(c.unread, 65536);
	if (take) {
		uint64_t before = c.nxt - c.unread;
		c.unread -= take;
		c.read_rtt += take;
		for (n = c.last ? 0 : (before + take) / REPLY - before / REPLY; n; n--)
			client_send(REQUEST, 0);
		old = c.edge - c.nxt;
		q = client_room() >> 10 << 10;
		if (old <= MAX(MIN(c.room, c.growth) / 2, 1023) && q >= old + (old < 1024 ? SEG : old))
			client_send(0, 0);
	}
	if (now_us >= c.next_rtt) {
		c.next_rtt = now_us + 100;
		if (c.read_rtt > c.per_rtt) {
			c.per_rtt = c.read_rtt;
			c.room = MAX(c.room, MIN(2 * c.read_rtt + c.read_rtt / 5, 32u << 20));
		}
		c.read_rtt = 0;
	}
}

/* ---- the server ---- */
static struct mtcp_thread_context ctx;
static struct mtcp_context app;
static struct eth_table eth;
static int nif_to_eidx[1], listener, conn = -1;
static uint32_t asked, timeouts;	/* request bytes read */
static uint64_t owed, written, late;	/* reply bytes; late: not ready yet */
static int plain, sending;		/* mtcp_write(), not mtcp_writev() */
static int early, before_acks;		/* where the threads take turns, see below; early 2: now */

static void app_write(void)
{
	while (written < owed - late) {
		struct iovec iov = { &bytes[written % PERIOD], MIN(owed - late - written, REPLY) };
		int n;

		if (early && ctx.mtcp_manager->smap[conn].stream->sndvar->on_sendq)
			early = 2;
		n = plain ? mtcp_write(&app, conn, iov.iov_base, iov.iov_len) : mtcp_writev(&app, conn, &iov, 1);
		if (n <= 0)
			break;
		written += n;
	}
}

static void app_read(void)
{
	char buf[65536];
	int n;

	while ((n = mtcp_recv(&app, conn, buf, sizeof(buf), 0)) > 0) {
		c.wrong += !!memcmp(buf, &bytes[asked % PERIOD], n);
		asked += n;
	}
}

static void app_turn(void)
{
	app_read();
	owed = (uint64_t)(asked / REQUEST) * REPLY;
	app_write();
}

/* The application's thread shares the CPU with the network's and can take it at
 * any place: here, once everything is sent, before the stream leaves the list. */
int __real_pthread_spin_unlock(pthread_spinlock_t *lock);
int __wrap_pthread_spin_unlock(pthread_spinlock_t *lock)
{
	int ret = __real_pthread_spin_unlock(lock);

	if (late && sending) {
		tcp_stream *s = ctx.mtcp_manager->smap[conn].stream;
		if (s->snd_nxt == s->sndvar->sndbuf->head_seq + s->sndvar->sndbuf->len) {
			late = 0;
			app_write();
		}
	}
	return ret;
}

/* The network's thread can take the CPU at any place too: here for its whole round, when
 * a write that finds an earlier notice in the queue is about to take the lock. */
static void network_turn(void);
int __real_pthread_spin_lock(pthread_spinlock_t *lock);
int __wrap_pthread_spin_lock(pthread_spinlock_t *lock)
{
	if (early == 2) {
		early = 1;
		network_turn();
	}
	return __real_pthread_spin_lock(lock);
}

/* RunMainLoop()'s round without the card */
static void network_turn(void)
{
	mtcp_manager_t m = ctx.mtcp_manager;
	uint32_t ts = now_us / 1000, packet[512];
	struct iphdr *ip = (struct iphdr *)packet;
	struct frame *f;
	uint8_t before;

	m->cur_ts = ts;
	while ((f = get(&to_server))) {
		*ip = (struct iphdr){ .version = 4, .ihl = 5, .protocol = IPPROTO_TCP,
			.saddr = inet_addr("10.0.0.2"), .daddr = eth.ip_addr, .tot_len = htons(20 + f->len) };
		memcpy(ip + 1, f->tcp, f->len);
		ProcessTCPPacket(m, ts, 0, ip, 20 + f->len);
	}
	if (before_acks)	/* the application takes the CPU before the ACKs leave */
		app_turn();
	before = conn >= 0 ? m->smap[conn].stream->sndvar->nrtx : 0;
	CheckRtmTimeout(m, ts, CONFIG.max_concurrency);
	timeouts += conn >= 0 && m->smap[conn].stream->sndvar->nrtx > before;
	HandleApplicationCalls(m, ts);
	sending = 1;
	WritePacketsToChunks(m, ts);
	sending = 0;
}

/* mTCP takes its first sequence number from the clock: the same in every run here, 20,000 before they start over */
static uint32_t iss = -20000;
int __wrap_rand_r(unsigned int *seed) { return iss; }

static tcp_stream *start(uint32_t buffer)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(4420) };
	mtcp_manager_t m;
	struct frame *f;
	uint32_t i, x = 1;

	for (i = 0; i < PERIOD; i++) {
		x = x * 1664525 + 1013904223;
		bytes[i] = x >> 24;
	}
	memcpy(bytes + PERIOD, bytes, sizeof(bytes) - PERIOD);
	to_client.f = calloc(FRAMES, sizeof(struct frame));
	to_server.f = calloc(FRAMES, sizeof(struct frame));
	held.f = calloc(FRAMES, sizeof(struct frame));

	addr.sin_addr.s_addr = eth.ip_addr = inet_addr("10.0.0.1");
	CONFIG = (struct mtcp_config){ .max_concurrency = 1024, .max_num_buffers = 64, .mtu = 1500,
		.rcvbuf_size = buffer, .sndbuf_size = 32 << 20, .eths_num = 1, .eths = &eth,
		.nif_to_eidx = nif_to_eidx };
	pthread_mutex_init(&ctx.smap_lock, NULL);
	pthread_mutex_init(&ctx.flow_pool_lock, NULL);
	num_cpus = 1;
	g_logctx[0] = calloc(1, sizeof(*g_logctx[0]));
	m = ctx.mtcp_manager = InitializeMTCPManager(&ctx);
	must(m);
	m->iom = calloc(1, sizeof(*m->iom));
	m->iom->dev_ioctl = card_ioctl;
	listener = mtcp_socket(&app, AF_INET, SOCK_STREAM, 0);
	mtcp_setsock_nonblock(&app, listener);
	must(!mtcp_bind(&app, listener, (struct sockaddr *)&addr, sizeof(addr)));
	must(!mtcp_listen(&app, listener, 16));

	now_us = 1000000;
	c = (struct client){ .isn = -300, .edge = 65536, .room = 65536, .growth = 65536, .per_rtt = 14480, .most = 64 };
	client_send(0, 1);
	network_turn();
	f = get(&to_client);
	must(f);
	server_sent((struct tcphdr *)f->tcp);
	c.peer_isn = ntohl(((struct tcphdr *)f->tcp)->seq);
	client_send(0, 0);
	network_turn();
	conn = mtcp_accept(&app, listener, NULL, NULL);
	must(conn >= 0);
	mtcp_setsock_nonblock(&app, conn);
	return m->smap[conn].stream;
}

/* the last two segments on their way to the server change places */
static void swap_last(void)
{
	struct frame *a = &to_server.f[(to_server.tail - 2) % FRAMES], *b = &to_server.f[(to_server.tail - 1) % FRAMES], t = *a;

	*a = *b;
	*b = t;
}

/* The third request is lost, and its second copy overtakes the fourth, which offered a larger window
 * from an earlier place. Then the client's thread is away until all has come that this brings about. */
static void lose_request(void)
{
	network_turn();
	app_turn();
	network_turn();
	client_send(REQUEST, 0);
	to_server.tail--;
	c.most = 4;
	client_poll();
	client_send(REQUEST, 0);
	c.sent -= 2 * REQUEST;
	c.resend = REQUEST;
	c.most = 20;
	client_poll();
	c.sent += REQUEST;
	c.most = 64;
	swap_last();
}

/* The network delivers the fourth request before the third, which left two ticks earlier. Or both left in the
 * same tick, and between them comes an old duplicate: the third's numbers, other bytes, a tick before the second's. */
static void late_request(int duplicate)
{
	network_turn();
	now_us += duplicate ? 2000 : 900;
	client_send(REQUEST, 0);
	now_us += duplicate ? 0 : 1100;
	client_send(REQUEST, 0);
	swap_last();
	if (duplicate) {
		now_us -= 3000;
		c.sent -= 2 * REQUEST;
		client_send(REQUEST, 0);
		to_server.f[(to_server.tail - 1) % FRAMES].tcp[100] ^= 1;
		c.sent += REQUEST;
		now_us += 3000;
		swap_last();
	}
}

/* its timer runs out: mTCP agreed to SACK and names no segment, so it doesn't count the repeated ACKs */
static void client_timer(void)
{
	uint32_t all = c.sent;

	c.sent = acked - c.isn - 1;
	client_send(REQUEST, 0);
	c.sent = all;
	c.timer = now_us + 200000;
}

/* until the client has <goal> bytes: the longest pause in ms, or -1 if nothing moves for 20 s */
static double run(uint64_t goal)
{
	uint64_t last = now_us, longest = 0, had = c.nxt;
	struct frame *f;

	while (c.nxt - c.unread < goal) {
		network_turn();
		app_turn();
		network_turn();
		if (now_us >= c.away_until)
			do
				client_poll();
			while (to_client.head != to_client.tail || c.unread);
		if (c.overtake && to_server.tail - to_server.head >= 2)
			swap_last();
		if (acked != c.isn + 1 + c.sent && now_us >= c.timer)
			client_timer();
		while (!c.blocks && (f = get(&held)))
			*put(&to_server) = *f;
		now_us += 100;
		if (c.nxt != had) {
			longest = MAX(longest, now_us - last);
			last = now_us;
			had = c.nxt;
		} else if (now_us - last > 20000000)
			return -1;
	}
	return longest / 1000.0;
}

/* ---- the other direction ---- */
static void client_write(uint32_t len)
{
	struct frame *f;

	client_send(len, 0);
	network_turn();
	while ((f = get(&to_client)))
		server_sent((struct tcphdr *)f->tcp);
}

/* Every byte below the highest edge mTCP ever offered is accepted, also after a
 * smaller window: the application reads only when the client can send no more. */
static int edge(uint32_t buffer)
{
	uint32_t room, len = SEG, n;
	int round;

	if (buffer <= 65535 << 7 && shift != 7) {
		printf("%u bytes are offered with a window scale of %u, not the authors' 7\n", buffer, shift);
		return 1;
	}
	for (round = 0; round < 2; round++) {
		while ((room = offered.edge - (c.isn + 1 + c.sent))) {
			len = len == SEG ? 101 : SEG;
			client_write(MIN(room, len));
			if (acked != c.isn + 1 + c.sent) {
				printf("mTCP dropped data below the edge it had offered, %u of %u bytes in\n", c.sent - asked, buffer);
				return 1;
			}
		}
		n = c.sent - asked;
		app_read();
		network_turn();		/* it says that there is room again */
		server_sent((struct tcphdr *)get(&to_client)->tcp);
		if (n <= buffer - 1024 || asked != c.sent || c.wrong || offered.back) {
			printf("%u of %u bytes accepted, %u read, %u wrong\n", n, buffer, asked, (int)c.wrong);
			return 1;
		}
	}
	printf("ok: %u of %u bytes accepted, twice\n", n, buffer);
	return 0;
}

/* 32 MiB under way at once, each way */
static int window(tcp_stream *s)
{
	const uint32_t all = 32 << 20;
	uint32_t room, i, grown;

	client_write(REQUEST);
	app_read();
	room = offered.edge - acked;
	for (i = room; i; i -= MIN(i, SEG)) {	/* the client doesn't wait for ACKs */
		client_send(MIN(i, SEG), 0);
		if (to_server.tail - to_server.head == 1024)
			network_turn();
	}
	network_turn();
	app_read();
	if (room < all - 1024 || asked != c.sent || c.wrong) {
		printf("the client can have %u bytes under way, not 32 MiB; %u of %u read, %u wrong\n",
			room, asked, c.sent, (int)c.wrong);
		return 1;
	}

	to_client.head = to_client.tail;
	c.room = c.growth = all;
	client_send(REQUEST, 0);
	s->sndvar->cwnd = all;
	owed = all;
	network_turn();
	app_write();
	network_turn();
	room = s->snd_nxt - s->sndvar->snd_una;
	while (to_client.head != to_client.tail || c.unread)
		client_poll();
	to_server.head = to_server.tail - 1;	/* one ACK for all of it */
	network_turn();
	grown = s->sndvar->cwnd - all;
	/* the last bytes are less than a segment and wait for an ACK */
	if (room != all / SEG * SEG || c.nxt != room || c.wrong || grown != (uint64_t)(all / SEG) * 1460 * 1460 / all) {
		printf("mTCP had %u bytes under way, %u arrived, %u wrong; the ACK for them raised cwnd by %u\n",
			room, (uint32_t)c.nxt, (int)c.wrong, grown);
		return 1;
	}
	printf("ok: 32 MiB under way each way\n");
	return 0;
}

static const struct {
	const char *name;
	double most;		/* ms without progress */
	uint32_t cwnd;		/* mTCP's own after some hundred round trips without loss */
	uint64_t goal, lose[2];
	int again;		/* so many times more, every 700,000 bytes */
	int take, lose_update, overtake, away, late, early, before_acks, plain, old_acks, lose_request, late_request;
} cases[] = {
	{ "steady", .1, 1000000, 64 * REPLY },
	{ "away", 5.1, 1000000, 64 * REPLY, .away = 1 },
	{ "one-lost", 10, 0, 64 * REPLY, { 200000 } },
	{ "two-lost", 10, 0, 64 * REPLY, { 200000, 260000 } },
	{ "resent-at-once", .2, 1000000, 64 * REPLY, { 16 * REPLY + 1 }, .take = 40 },
	{ "update-lost", 510, 1000000, 64 * REPLY, .lose_update = 1 },
	{ "written-late", .1, 1000000, 64 * REPLY, .late = 1 },
	{ "written-late-plain", .1, 1000000, 64 * REPLY, .late = 1, .plain = 1 },
	{ "written-early", .1, 1000000, 64 * REPLY, .early = 1 },
	{ "written-early-plain", .1, 1000000, 64 * REPLY, .early = 1, .plain = 1 },
	{ "written-before-ack", .1, 1000000, 64 * REPLY, .before_acks = 1 },
	{ "written-before-ack-plain", .1, 1000000, 64 * REPLY, .before_acks = 1, .plain = 1 },
	{ "overtaken", .1, 1000000, 64 * REPLY, .overtake = 1 },
	{ "overtaken-and-lost", 10, 200000, 64 * REPLY, { 300000 }, .overtake = 1 },
	{ "old-acks", .1, 1000000, 64 * REPLY, { 1 }, .take = 5, .old_acks = 1 },
	{ "request-lost", .1, 1000000, 64 * REPLY, .lose_request = 1 },
	{ "late-request", .1, 1000000, 64 * REPLY, .late_request = 1 },
	{ "old-duplicate", .1, 1000000, 64 * REPLY, .late_request = 2 },
	{ "4-gib-after-loss", 10, 0, (1ull << 32) + 64 * REPLY, { 200000, 260000 } },
	{ "4-gib-after-7-losses", 10, 0, (1ull << 32) + 64 * REPLY, { 200000, 260000 }, .again = 6 },
};

static int transfer(tcp_stream *s, const char *name)
{
	double pause;
	int i, j;

	for (i = 0; strcmp(name, cases[i].name); )
		must(++i < sizeof(cases) / sizeof(cases[0]));

	if (cases[i].cwnd)
		s->sndvar->cwnd = cases[i].cwnd;
	for (j = 0; j < 14 && cases[i].lose[j % 2] && j / 2 <= cases[i].again; j++)
		c.lose[j] = cases[i].lose[j % 2] + j / 2 * 700000;
	c.lose_update = cases[i].lose_update;
	c.overtake = cases[i].overtake;
	c.away_until = cases[i].away ? now_us + 5000 : 0;
	plain = cases[i].plain;
	early = cases[i].early;
	before_acks = cases[i].before_acks;
	c.hold = cases[i].old_acks;
	c.most = cases[i].take ? cases[i].take : 64;
	client_send(REQUEST, 0);
	if (cases[i].late_request)
		now_us += 1000;		/* the first request's tick is older */
	client_send(REQUEST, 0);
	if (cases[i].lose_request)
		lose_request();
	else if (cases[i].late_request)
		late_request(cases[i].late_request == 2);
	else {
		client_send(REQUEST, 0);
		client_send(REQUEST, 0);
	}
	pause = run(cases[i].goal);
	if (pause >= 0 && (cases[i].late || early)) {	/* the last of all replies */
		late = cases[i].late * REPLY;
		c.last = 1;
		pause = run((uint64_t)(c.sent / REQUEST) * REPLY);
	}

	if (c.wrong || offered.back)
		printf("%u segments with wrong bytes\n", (int)c.wrong);
	else if (c.beyond)
		printf("%u bytes sent beyond the offered window\n", (int)c.beyond);
	else if (pause < 0)
		printf("stands still for good after %llu bytes, %u in the send buffer\n",
			(unsigned long long)c.nxt, s->sndvar->sndbuf->len);
	else if (pause > cases[i].most)
		printf("nothing arrived for %.1f ms\n", pause);
	else if (c.again)
		printf("%llu bytes sent again that the client had\n", (unsigned long long)c.again);
	else if (c.lose_update || c.lose[c.lost] || (c.hold && held.tail < 4))
		printf("the case never happened\n");
	else {
		printf("ok: %llu bytes, longest pause %.1f ms, %u timeouts\n", (unsigned long long)c.nxt, pause, timeouts);
		return 0;
	}
	return 1;
}

int main(int argc, char **argv)
{
	const char *name = argc == 2 ? argv[1] : "";
	uint32_t buffer = strcmp(name, "edge-64-kib") ? 32 << 20 : 64 << 10;
	tcp_stream *s = start(buffer);
	int bad = !strncmp(name, "edge", 4) ? edge(buffer) : !strcmp(name, "window") ? window(s) : transfer(s, name);

	if (c.stale)
		printf("the client dropped %u segments with an older time stamp than one before\n", c.stale);
	return bad || c.stale;
}
