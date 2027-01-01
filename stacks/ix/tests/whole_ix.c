/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: all of IX as the package builds it (-O3 -DNDEBUG): its start-up,
 * poll loop, ARP, timers, TCP, pools and socket layer, with the real clock.
 * Eight client addresses behind one MAC address open their connections at the
 * same moment, as the load generator's threads do: one of them asks for the
 * server's MAC address, and IX has to ask for the other seven. Every
 * connection must open and get its answers.
 *
 *   whole_ix small  32 connections per address, 64-byte answers, 1024 flows
 *   whole_ix spdk   3 connections per address, 4 open requests of 128 KiB,
 *                   half of them writes, 64 flows, tcp_buffer = 32 MiB; one
 *                   connection keeps its window at 64 KiB, one lets it grow
 *                   from there to 32 MiB, one offers 32 MiB at once. Each
 *                   loses one in 50 of its segments and sends it again.
 *   whole_ix refused  no client: a port with too little room for a flush, of a
 *                   poll or of the 64th frame, must get the frames it refused
 *                   in later polls, in order and before newer ones, and be
 *                   offered none after a refusal until the next poll. The
 *                   original frees them:
 *                   "FAIL: after a short burst: IX freed frame 4 of 8, which
 *                   the port had refused"
 *
 * No segment of IX's may lie beyond the window (ACK + window) offered so far.
 *
 * Only what needs a card or privileges is replaced: the port (the client below
 * is its other end), EAL's arguments, and hugepages by ordinary memory. The
 * client counts the bytes it gets; it doesn't compare them. Run it where it can
 * write: EAL leaves a directory dpdk behind.
 */
#include <arpa/inet.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <rte_arp.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_tcp.h>

#include <ix_socket.h>

enum { ADDRESSES = 8, PORT = 8080, MSS = 1460, HEADER = 64, BLOCK = 128 * 1024, FRAMES = 1 << 17 };
#define SERVER RTE_IPV4(10, 10, 1, 1)
#define CLIENT(a) (RTE_IPV4(10, 10, 1, 10) + (a))
#define WINDOW (32u << 20)
#define SMALL_WINDOW 65536u
#define RESEND_US 100
#define TIMEOUT_US 5000000

extern struct rte_mempool *dpdk_pool;

/* IX's TX queues (inc/ix/ethqueue.h); eth_txqs is per CPU, at this thread's offset (inc/ix/cpu.h). */
struct eth_tx_queue;
extern struct eth_tx_queue *eth_txqs[];
extern __thread void *offset;
int eth_send(struct eth_tx_queue *txq, struct rte_mbuf *mbuf);
void eth_process_send(void);

static const struct rte_ether_addr server_mac = { { 2, 0, 0, 0, 0, 1 } }, client_mac = { { 2, 0, 0, 0, 0, 2 } };
static int per_address, payload, open_requests, requests;

static uint64_t now_us(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000000ull + t.tv_nsec / 1000;
}

/* ---- the client ---- */

struct conn {
	enum { WAITING, SYN_SENT, OPEN } state;
	uint32_t snd_una, snd_nxt, rcv_nxt, wnd;
	uint64_t syn_us, to_send, sent, to_receive, received, asked, answered;
	uint32_t acked;
	int scale;
	/* What it may hold, the edge up to which it takes data, the highest it has told IX. */
	uint32_t window, edge, offered;
	uint32_t lost_seq, lost_len, segments;
	uint64_t lost_us;
};

static struct conn conns[ADDRESSES][64];
static struct { struct rte_mbuf *m; uint64_t due; } frames[FRAMES];
static unsigned head, tail;
static volatile unsigned long polls;
static int started, asked_by_ix[ADDRESSES];
static unsigned long data_segments, beyond, lost;
static uint32_t beyond_by;

static int is_write(uint64_t request)
{
	return payload && request % 2;
}

static struct rte_mbuf *frame(int type, int len)
{
	struct rte_mbuf *m = rte_pktmbuf_alloc(dpdk_pool);
	struct rte_ether_hdr *eth;

	if (!m || head - tail == FRAMES) {
		fprintf(stderr, "FAIL: the test is out of frames\n");
		_exit(1);
	}
	eth = (void *)rte_pktmbuf_append(m, sizeof(*eth) + len);
	memset(eth, 0, sizeof(*eth) + 40);
	eth->src_addr = client_mac;
	eth->dst_addr = server_mac;
	eth->ether_type = htons(type);
	frames[head % FRAMES].m = m;
	frames[head++ % FRAMES].due = now_us() + 20;
	return m;
}

static void arp(int op, int a)
{
	struct rte_mbuf *m = frame(RTE_ETHER_TYPE_ARP, sizeof(struct rte_arp_hdr));
	struct rte_arp_hdr *h = rte_pktmbuf_mtod_offset(m, void *, 14);

	h->arp_hardware = htons(1);
	h->arp_protocol = htons(RTE_ETHER_TYPE_IPV4);
	h->arp_hlen = 6;
	h->arp_plen = 4;
	h->arp_opcode = htons(op);
	h->arp_data.arp_sha = client_mac;
	h->arp_data.arp_sip = htonl(CLIENT(a));
	h->arp_data.arp_tip = htonl(SERVER);
}

static void segment_at(int a, int i, uint32_t seq, int flags, int len)
{
	static const uint8_t options[8] = { 2, 4, MSS >> 8, MSS & 255, 1, 3, 3, 10 };
	struct conn *c = &conns[a][i];
	int opt = flags & RTE_TCP_SYN_FLAG ? 8 : 0;
	struct rte_mbuf *m = frame(RTE_ETHER_TYPE_IPV4, 40 + opt + len);
	struct rte_ipv4_hdr *ip = rte_pktmbuf_mtod_offset(m, void *, 14);
	struct rte_tcp_hdr *tcp = (void *)(ip + 1);

	ip->version_ihl = 0x45;
	ip->total_length = htons(40 + opt + len);
	ip->time_to_live = 64;
	ip->next_proto_id = IPPROTO_TCP;
	ip->src_addr = htonl(CLIENT(a));
	ip->dst_addr = htonl(SERVER);
	tcp->src_port = htons(33000 + i);
	tcp->dst_port = htons(PORT);
	tcp->sent_seq = htonl(seq);
	tcp->recv_ack = htonl(c->rcv_nxt);
	tcp->data_off = (20 + opt) << 2;
	tcp->tcp_flags = flags;
	tcp->rx_win = htons(opt ? 65535 : (c->edge - c->rcv_nxt) >> 10);
	memcpy(tcp + 1, options, opt);
	memset((char *)(tcp + 1) + opt, 0, len);
	m->hash.rss = (a * 64 + i) * 2654435761u >> 7;
	m->ol_flags = RTE_MBUF_F_RX_RSS_HASH | RTE_MBUF_F_RX_IP_CKSUM_GOOD | RTE_MBUF_F_RX_L4_CKSUM_GOOD;
	c->acked = c->rcv_nxt;
	if (!opt && (int32_t)(c->rcv_nxt + (ntohs(tcp->rx_win) << 10) - c->offered) > 0)
		c->offered = c->rcv_nxt + (ntohs(tcp->rx_win) << 10);
}

static void segment(int a, int i, int flags, int len)
{
	struct conn *c = &conns[a][i];

	if (payload && len && !c->lost_len && ++c->segments % 50 == 0) {
		c->lost_seq = c->snd_nxt;
		c->lost_len = len;
		c->lost_us = now_us();
		lost++;
	} else {
		segment_at(a, i, c->snd_nxt, flags, len);
	}
	c->snd_nxt += len + !!(flags & RTE_TCP_SYN_FLAG);
}

static void syn(int a, int i)
{
	struct conn *c = &conns[a][i];

	c->state = SYN_SENT;
	c->snd_nxt = c->snd_una = 1000 * i + a;
	c->syn_us = now_us();
	segment(a, i, RTE_TCP_SYN_FLAG, 0);
}

/* Keeps open_requests asked and sends what the server's window lets through. */
static void pump(int a, int i)
{
	struct conn *c = &conns[a][i];

	while (c->asked < (uint64_t)requests && c->asked - c->answered < (uint64_t)open_requests)
		c->to_send += HEADER + (is_write(c->asked++) ? payload : 0);
	while (c->sent < c->to_send) {
		uint32_t room = c->wnd - (c->snd_nxt - c->snd_una);
		int len = RTE_MIN(c->to_send - c->sent, (uint64_t)MSS);

		if ((int32_t)room < len)
			break;
		segment(a, i, RTE_TCP_ACK_FLAG, len);
		c->sent += len;
	}
	if (c->lost_len && now_us() - c->lost_us > RESEND_US) {
		segment_at(a, i, c->lost_seq, RTE_TCP_ACK_FLAG, c->lost_len);
		c->lost_len = 0;
	}
	if (c->acked != c->rcv_nxt)
		segment(a, i, RTE_TCP_ACK_FLAG, 0);
	/* It reads what it holds when half of its window is used, and says so. */
	if (c->edge - c->rcv_nxt <= c->window / 2) {
		if (i % 3 == 1 && c->window < WINDOW)
			c->window *= 2;
		c->edge = c->rcv_nxt + c->window;
		segment(a, i, RTE_TCP_ACK_FLAG, 0);
	}
}

static void from_ix(struct rte_mbuf *m)
{
	struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, void *);
	struct rte_ipv4_hdr *ip = (void *)(eth + 1);
	struct rte_tcp_hdr *tcp = (void *)(ip + 1);
	struct rte_arp_hdr *h = (void *)(eth + 1);
	struct conn *c;
	int a, i, len;

	if (eth->ether_type == htons(RTE_ETHER_TYPE_ARP)) {
		a = ntohl(h->arp_data.arp_tip) - CLIENT(0);
		if (h->arp_opcode == htons(RTE_ARP_OP_REQUEST) && a >= 0 && a < ADDRESSES) {
			asked_by_ix[a]++;
			arp(RTE_ARP_OP_REPLY, a);
		} else if (h->arp_opcode == htons(RTE_ARP_OP_REPLY) && !started) {
			/* The threads share the answer to the one that asked. */
			started = 1;
			for (a = 0; a < ADDRESSES; a++)
				syn(a, 0);
		}
		return;
	}
	a = ntohl(ip->dst_addr) - CLIENT(0);
	i = ntohs(tcp->dst_port) - 33000;
	if (a < 0 || a >= ADDRESSES || i < 0 || i >= per_address || !rte_is_same_ether_addr(&eth->dst_addr, &client_mac)) {
		fprintf(stderr, "FAIL: IX sent a frame to address %d, port %d\n", a, i);
		_exit(1);
	}
	c = &conns[a][i];
	len = ntohs(ip->total_length) - 20 - (tcp->data_off >> 4) * 4;
	if (tcp->tcp_flags & (RTE_TCP_RST_FLAG | RTE_TCP_FIN_FLAG)) {
		fprintf(stderr, "FAIL: IX closed connection %d of address %d\n", i, a);
		_exit(1);
	}
	if (tcp->tcp_flags & RTE_TCP_SYN_FLAG) {
		uint8_t *o = (uint8_t *)(tcp + 1), *end = (uint8_t *)tcp + (tcp->data_off >> 4) * 4;

		if (c->state == SYN_SENT) {
			while (o < end && *o)
				if (*o == 1) {
					o++;
				} else {
					if (*o == 3)
						c->scale = o[2];
					o += o[1];
				}
			c->state = OPEN;
			c->rcv_nxt = ntohl(tcp->sent_seq) + 1;
			c->snd_una = ntohl(tcp->recv_ack);
			c->wnd = ntohs(tcp->rx_win);
			c->window = payload && i % 3 != 2 ? SMALL_WINDOW : WINDOW;
			c->edge = c->offered = c->rcv_nxt + c->window;
			segment(a, i, RTE_TCP_ACK_FLAG, 0);
			/* A thread opens its connections one after the other. */
			if (i + 1 < per_address)
				syn(a, i + 1);
		} else {
			segment(a, i, RTE_TCP_ACK_FLAG, 0);
		}
		return;
	}
	c->snd_una = ntohl(tcp->recv_ack);
	c->wnd = (uint32_t)ntohs(tcp->rx_win) << c->scale;
	if (len > 0) {
		uint32_t by = ntohl(tcp->sent_seq) + len - c->offered;

		data_segments++;
		/* One byte may probe a closed window (RFC 9293, 3.8.6.1). */
		if ((int32_t)by > 0 && !(len == 1 && tcp->sent_seq == htonl(c->rcv_nxt))) {
			beyond++;
			beyond_by = RTE_MAX(beyond_by, by);
			return;
		}
	}
	if (len > 0 && tcp->sent_seq == htonl(c->rcv_nxt)) {
		c->rcv_nxt += len;
		c->received += len;
		while (c->answered < c->asked) {
			int answer = HEADER + (is_write(c->answered) ? 0 : payload);

			if (c->received - c->to_receive < (uint64_t)answer)
				break;
			c->to_receive += answer;
			c->answered++;
		}
	}
}

/* ---- the port ---- */

static void report(const char *what)
{
	int a, i, all = 0, open = 0, served = 0;

	for (a = 0; a < ADDRESSES; a++) {
		int n = 0;

		for (i = 0; i < per_address; i++) {
			n += conns[a][i].state == OPEN;
			served += conns[a][i].answered == (uint64_t)requests;
		}
		open += n;
		all += n == per_address;
	}
	fprintf(stderr, "%s: %d of %d connections open, %d of %d addresses with all of theirs, %d connections served, "
		"%lu polls; %lu client segments lost, %lu of %lu segments beyond the window offered, by up to %u bytes\n",
		what, open, ADDRESSES * per_address, all, ADDRESSES, served, polls, lost, beyond, data_segments, beyond_by);
}

static void stood_still(int sig)
{
	static unsigned long seen = -1;

	if (seen == polls) {
		report("FAIL: IX's poll loop has not come back to the port for 2 s of CPU time");
		_exit(1);
	}
	seen = polls;
}

static uint16_t rx_burst(void *q, struct rte_mbuf **pkts, uint16_t n)
{
	uint64_t now = now_us();
	uint16_t got = 0;
	int a, i;

	if (++polls % 1024 == 0)
		for (a = 0; a < ADDRESSES; a++)
			for (i = 0; i < per_address; i++)
				if (conns[a][i].state == SYN_SENT && now - conns[a][i].syn_us > TIMEOUT_US) {
					report("FAIL: a connection got no answer for 5 s, but the poll loop goes on");
					_exit(1);
				} else if (conns[a][per_address - 1].state == OPEN) {
					pump(a, i);
				}
	while (got < n && tail != head && frames[tail % FRAMES].due <= now)
		pkts[got++] = frames[tail++ % FRAMES].m;
	return got;
}

/* For refused: the frames given to IX, how many of them the port has taken, how many
 * more it has room for, and whether it has refused any since the poll began. */
static struct rte_mbuf *given[128];
static int limited, nr_given, taken, room, full;

static uint16_t take(struct rte_mbuf **pkts, uint16_t n)
{
	int i;

	if (full) {
		fprintf(stderr, "FAIL: IX offered %d frames to a port that had refused some in the same poll\n", n);
		_exit(1);
	}
	for (i = 0; i < n && room > 0; i++, room--) {
		if (taken == nr_given || pkts[i] != given[taken]) {
			fprintf(stderr, "FAIL: IX sent another frame than %d of %d, the oldest it had\n", taken + 1, nr_given);
			_exit(1);
		}
		taken++;
		rte_pktmbuf_free(pkts[i]);
	}
	full = i < n;
	return i;
}

static uint16_t tx_burst(void *q, struct rte_mbuf **pkts, uint16_t n)
{
	int a, i;

	if (limited)
		return take(pkts, n);
	for (i = 0; i < n; i++) {
		from_ix(pkts[i]);
		rte_pktmbuf_free(pkts[i]);
	}
	for (a = 0; a < ADDRESSES; a++)
		for (i = 0; i < per_address; i++)
			if (conns[a][per_address - 1].state == OPEN)
				pump(a, i);
	return n;
}

uint16_t rte_eth_dev_count_avail(void) { return 1; }
uint64_t rte_eth_find_next_owned_by(uint16_t port, const uint64_t owner) { return port ? RTE_MAX_ETHPORTS : 0; }
int rte_eth_dev_configure(uint16_t port, uint16_t rx, uint16_t tx, const struct rte_eth_conf *conf) { return 0; }
int rte_eth_dev_rss_reta_update(uint16_t port, struct rte_eth_rss_reta_entry64 *reta, uint16_t size) { return 0; }
int rte_eth_dev_rss_hash_conf_get(uint16_t port, struct rte_eth_rss_conf *conf) { return 0; }
int rte_eth_rx_queue_info_get(uint16_t port, uint16_t q, struct rte_eth_rxq_info *info) { return -ENOTSUP; }
int rte_eth_tx_queue_info_get(uint16_t port, uint16_t q, struct rte_eth_txq_info *info) { return -ENOTSUP; }
int rte_eth_rx_queue_setup(uint16_t port, uint16_t q, uint16_t n, unsigned int socket,
			   const struct rte_eth_rxconf *conf, struct rte_mempool *pool) { return 0; }
int rte_eth_tx_queue_setup(uint16_t port, uint16_t q, uint16_t n, unsigned int socket,
			   const struct rte_eth_txconf *conf) { return 0; }

int rte_eth_macaddr_get(uint16_t port, struct rte_ether_addr *mac)
{
	*mac = server_mac;
	return 0;
}

int rte_eth_dev_info_get(uint16_t port, struct rte_eth_dev_info *info)
{
	memset(info, 0, sizeof(*info));
	info->driver_name = "test";
	info->max_rx_queues = info->max_tx_queues = 1;
	info->reta_size = 512;
	info->hash_key_size = 40;
	info->rx_offload_capa = info->tx_offload_capa = info->flow_type_rss_offloads = ~0ull;
	return 0;
}

int rte_eth_dev_start(uint16_t port)
{
	static void *queue[1], *callbacks[1];
	struct rte_eth_fp_ops *ops = &rte_eth_fp_ops[port];

	ops->rxq.data = ops->txq.data = queue;
	ops->rxq.clbk = ops->txq.clbk = (void *)callbacks;
	ops->rx_pkt_burst = rx_burst;
	ops->tx_pkt_burst = tx_burst;
	return 0;
}

int __real_rte_eal_init(int argc, char **argv);
int __wrap_rte_eal_init(int argc, char **argv)
{
	char lcore[32];
	char *args[] = { "ix", "--no-pci", "--no-huge", "--in-memory", "--no-telemetry", "-m", "5120",
			 "--iova-mode=va", "--log-level=error", "--lcores", lcore };

	snprintf(lcore, sizeof(lcore), "0@%d", sched_getcpu());
	setenv("RUNTIME_DIRECTORY", ".", 1);
	return __real_rte_eal_init(RTE_DIM(args), args);
}

void *__real_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off);
void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
	if (flags & MAP_HUGETLB)
		flags = (flags & ~(MAP_HUGETLB | MAP_HUGE_MASK << MAP_HUGE_SHIFT)) | MAP_NORESERVE;
	return __real_mmap(addr, len, prot, flags, fd, off);
}

int __wrap_shm_open(const char *name, int flags, mode_t mode)
{
	return memfd_create(name, 0);
}

/* ---- frames the port refuses ---- */

/* Keeps a reference to each frame, so that its count is 2 until IX or the port frees it. */
static void give(int n)
{
	struct eth_tx_queue *txq = *(struct eth_tx_queue **)((char *)offset + (uintptr_t)eth_txqs);

	while (n--) {
		struct rte_mbuf *m = rte_pktmbuf_alloc(dpdk_pool);

		if (!m || !rte_pktmbuf_append(m, 60)) {
			fprintf(stderr, "FAIL: the test is out of frames\n");
			_exit(1);
		}
		rte_mbuf_refcnt_update(m, 1);
		given[nr_given++] = m;
		if (eth_send(txq, m)) {
			fprintf(stderr, "FAIL: eth_send() took no frame\n");
			_exit(1);
		}
	}
}

static void make_room(int n)
{
	room = n;
	full = 0;
}

/* The port must have want frames, and IX must hold all the others. */
static void check(const char *when, int want)
{
	int i;

	for (i = taken; i < nr_given; i++)
		if (rte_mbuf_refcnt_read(given[i]) != 2) {
			fprintf(stderr, "FAIL: after %s: IX freed frame %d of %d, which the port had refused\n", when, i + 1,
				nr_given);
			_exit(1);
		}
	if (taken != want) {
		fprintf(stderr, "FAIL: after %s: the port has %d frames instead of %d\n", when, taken, want);
		_exit(1);
	}
}

static void poll_with(int n, const char *when, int want)
{
	make_room(n);
	eth_process_send();
	check(when, want);
}

static int refused(void)
{
	unsigned in_use = rte_mempool_in_use_count(dpdk_pool);

	limited = 1;
	give(8);
	poll_with(3, "a short burst", 3);
	give(4);
	check("new frames behind the refused ones", 3);
	poll_with(0, "a poll without room", 3);
	poll_with(6, "a second short burst", 9);
	poll_with(128, "the port's recovery", 12);

	/* The 64th frame makes eth_send() flush; the other 20 have to wait behind the 54 refused. */
	make_room(10);
	give(84);
	check("a short burst at the 64th frame", 22);
	poll_with(0, "a second poll without room", 22);
	poll_with(128, "the port's second recovery", 96);

	/* Only the test's references are left: a frame freed twice would be back in the pool. */
	if (rte_mempool_in_use_count(dpdk_pool) - in_use != nr_given) {
		fprintf(stderr, "FAIL: IX freed a frame that the port had taken\n");
		return 1;
	}
	printf("PASS: whole_ix refused: the port got all %d frames in order\n", taken);
	return 0;
}

/* ---- the server ---- */

static struct served { uint64_t in, out, request; } served[32768];
static char buffer[1 << 20];

static void serve(int fd)
{
	/* IX numbers the descriptors of CPU n from n * 32768. */
	struct served *c = &served[fd % 32768];
	ssize_t n;

	for (;;) {
		while (c->out && (n = ix_write(fd, buffer, RTE_MIN(c->out, sizeof(buffer)))) > 0)
			c->out -= n;
		n = ix_read(fd, buffer, sizeof(buffer));
		if (n <= 0)
			return;
		for (c->in += n;;) {
			int write = is_write(c->request);
			uint64_t size = HEADER + (write ? payload : 0);

			if (c->in < size)
				break;
			c->in -= size;
			c->out += HEADER + (write ? 0 : payload);
			c->request++;
		}
	}
}

static void no_wait(int fd, ...)
{
	va_list ap;

	va_start(ap, fd);
	ix_fcntl(fd, F_SETFL, ap);
	va_end(ap);
}

static int all_served(void)
{
	int a, i;

	for (a = 0; a < ADDRESSES; a++)
		for (i = 0; i < per_address; i++)
			if (conns[a][i].answered != (uint64_t)requests)
				return 0;
	return 1;
}

int main(int argc, char **argv)
{
	int spdk = argc > 1 && !strcmp(argv[1], "spdk"), lfd, ep, fd, i, n;
	char path[] = "ix.cfg.XXXXXX", *args[] = { "ix", "--log", "2", "--config", path };
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(PORT), .sin_addr.s_addr = htonl(SERVER) };
	struct itimerval watch = { { 2, 0 }, { 2, 0 } };
	struct epoll_event ev = { .events = EPOLLIN }, events[64];
	uint64_t start;
	cpu_set_t cpus;
	FILE *f;

	per_address = spdk ? 3 : 32;
	payload = spdk ? BLOCK : 0;
	open_requests = spdk ? 4 : 1;
	requests = spdk ? 600 : 1000;

	sched_getaffinity(0, sizeof(cpus), &cpus);
	for (i = 0; !CPU_ISSET(i, &cpus); i++)
		;
	f = fdopen(mkstemp(path), "w");
	fprintf(f, "host_addr=\"10.10.1.1/24\"\ngateway_addr=\"10.10.1.2\"\ndevices=\"0000:00:00.0\"\ncpu=[%d]\nbatch=64\n"
		"loader_path=\"/x\"\nmtu=1500\nrx_descriptor=1024\ntx_descriptor=1024\nmaximum_flow=%d\n%s", i,
		spdk ? 64 : 1024, spdk ? "tcp_buffer=33554432\n" : "");
	fclose(f);
	CPU_ZERO(&cpus);
	CPU_SET(i, &cpus);
	sched_setaffinity(0, sizeof(cpus), &cpus);

	ix_init_global(RTE_DIM(args), args);
	unlink(path);
	if (ix_init_thread(64, 0)) {
		fprintf(stderr, "FAIL: ix_init_thread\n");
		return 1;
	}
	if (argc > 1 && !strcmp(argv[1], "refused"))
		return refused();
	lfd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	ep = ix_epoll_create(64);
	ev.data.fd = lfd;
	if (ix_bind(lfd, (void *)&addr, sizeof(addr)) || ix_listen(lfd, 1024) || ix_epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev)) {
		fprintf(stderr, "FAIL: no listener\n");
		return 1;
	}
	signal(SIGPROF, stood_still);
	setitimer(ITIMER_PROF, &watch, NULL);
	start = now_us();
	arp(RTE_ARP_OP_REQUEST, 2);
	while (!all_served()) {
		if (now_us() - start > 60000000) {
			report("FAIL: not every request is answered after 60 s");
			return 1;
		}
		n = ix_epoll_wait(ep, events, 64, 0);
		for (i = 0; i < n; i++) {
			if (events[i].data.fd != lfd) {
				serve(events[i].data.fd);
				continue;
			}
			while ((fd = ix_accept(lfd, NULL, NULL)) >= 0) {
				memset(&served[fd % 32768], 0, sizeof(served[0]));
				no_wait(fd, O_NONBLOCK);
				ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
				ev.data.fd = fd;
				ix_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
				serve(fd);
			}
		}
	}
	for (i = n = 0; i < ADDRESSES; i++)
		n += asked_by_ix[i] > 0;
	if (beyond) {
		report("FAIL: IX sent data beyond the window offered");
		return 1;
	}
	report("PASS");
	printf("PASS: whole_ix %s: %d requests in %.1f s, IX asked for %d addresses\n", spdk ? "spdk" : "small",
	       ADDRESSES * per_address * requests, (now_us() - start) / 1e6, n);
	return 0;
}
