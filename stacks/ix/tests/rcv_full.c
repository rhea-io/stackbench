/*
 * SIMULATED full receive window test, with AddressSanitizer. Real: lwIP's TCP,
 * tcp_api.c, the batched events (syscall_init_cpu() and kern_sys_bpoll()), the
 * socket layer and dp/lwip/misc.c's tcp_input_tmp(). Simulated: the pools (every
 * object its own allocation, counted), the NIC, the peer and the clock.
 *
 * What a connection of 32 MiB each way at MTU 1500 with timestamps takes of each
 * pool, for SPDK's 16 connections and the pools tests/stacks/native.py
 * ix_pools() gives them. Case 1: a full window nobody reads is 23174 segments;
 * each holds one mbuf, one pbuf and one sock_buf, and nothing more fits. Case 2:
 * with the first segment missing, the others hold an mbuf, a pbuf and a tcp_seg
 * each. The missing segments of three connections, in one pass, report 69522
 * segments at once: more events than the 52428 a page of 2 MB holds, which is
 * all IX takes without packet_buffers. Case 3: a connection that sends 32 MiB
 * holds at most 16384 pbufs in 8192 tcp_segs. Case 4: 16 such connections fit
 * the pools.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "../sockets/include/ix_socket.h"

#include <ix/cfg.h>
#include <ix/ethqueue.h>
#include <ix/mem.h>
#include <ix/syscall.h>

#undef IP_MF
#undef IP_DF
#undef IP_RF
#undef IP_OFFMASK
#include <lwip/tcp.h>

#include "pbuf_mtu.h"
#include "sim.h"

void ix_loop();

#define CHECK(cond, ...)                                                    \
	do {                                                                \
		if (!(cond)) {                                              \
			fprintf(stderr, "%s:%d: FAILED %s: ", __FILE__, __LINE__, #cond); \
			fprintf(stderr, __VA_ARGS__);                       \
			fprintf(stderr, "\n");                              \
			exit(1);                                            \
		}                                                           \
	} while (0)

#define WAIT(cond)                                                          \
	do {                                                                \
		int wait_steps_ = 0;                                        \
		while (!(cond)) {                                           \
			CHECK(++wait_steps_ < 10000, "timed out waiting for %s", #cond); \
			ix_loop();                                          \
		}                                                           \
	} while (0)

#define CONNECTIONS 16
#define SEND_BUFFER (32 << 20)
#define RECV_BUFFER 33555180 /* 22983 segments of 1460 bytes, the first count of 32 MiB */
#define SEG 1448
#define SEGMENTS 23174       /* the last one of 676 bytes */
#define HOLES 3
#define BATCH 4096           /* segments a pass: within sim_dp.c's queues */
#define PEER_PORT 9000

static struct sim_allocs base;

static int connect_to(struct sim_peer *p, uint16_t port)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd;

	sim_peer_init(p, port);
	p->listen = SIM_PEER_ACCEPT;
	p->timestamps = 1;
	p->wscale = 7;
	addr.sin_addr.s_addr = htonl(SIM_PEER_IP);
	fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0, "ix_socket");
	CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EINPROGRESS, "ix_connect");
	WAIT(p->established && p->ts_ok && p->wnd_known && !strcmp(sim_pcb_state(p), "ESTABLISHED"));
	return fd;
}

/* Segment @i of a full window, the byte at offset o of which is o * 7 + (o >> 12). */
static void emit(struct sim_peer *p, unsigned i)
{
	unsigned char data[SEG];
	unsigned off = i * SEG, len = i == SEGMENTS - 1 ? RECV_BUFFER - off : SEG, o;

	for (o = 0; o < len; o++)
		data[o] = (unsigned char) ((off + o) * 7 + ((off + o) >> 12));
	sim_peer_emit_at(p, off, data, len);
}

/* The segments from @first on, which IX takes in before this returns. */
static void emit_window(struct sim_peer *p, unsigned first)
{
	unsigned i;

	for (i = first; i < SEGMENTS; i++) {
		emit(p, i);
		if (i % BATCH == 0)
			ix_loop();
	}
	ix_loop();
	ix_loop();
}

/* What is held of each pool beyond @base: @mbufs by received segments. */
static void check_held(const char *what, long mbufs, long pbufs, long segs, long bufs)
{
	struct sim_allocs now;
	unsigned held = sim_rx_mbufs_reap();

	sim_dp_allocs(&now);
	CHECK(held == mbufs && now.pbuf - base.pbuf == pbufs && now.tcp_seg - base.tcp_seg == segs &&
	      now.sockets - base.sockets == bufs, "%s: %u mbufs, %ld pbufs, %ld tcp_segs, %ld sock_bufs, not %ld, %ld, "
	      "%ld, %ld", what, held, now.pbuf - base.pbuf, now.tcp_seg - base.tcp_seg, now.sockets - base.sockets,
	      mbufs, pbufs, segs, bufs);
}

/* Reads the whole window and checks every byte. */
static void read_window(struct sim_peer *p, int fd)
{
	static unsigned char buf[1 << 20];
	size_t off = 0;
	ssize_t n, i;

	while (off < RECV_BUFFER) {
		n = ix_read(fd, buf, sizeof(buf));
		if (n < 0) {
			CHECK(errno == EAGAIN, "ix_read: %s", strerror(errno));
			ix_loop();
			continue;
		}
		CHECK(n > 0, "end of file at %zu", off);
		for (i = 0; i < n; i++, off++)
			CHECK(buf[i] == (unsigned char) (off * 7 + (off >> 12)), "another byte at %zu", off);
	}
	ix_loop();
	p->snd_nxt += RECV_BUFFER;
}

int main(void)
{
	static struct sim_peer p[HOLES];
	unsigned long capacity;
	unsigned char *data;
	int fd[HOLES], i, queuelen, mss;
	long queued, before = -1, segs, frames;
	struct sim_allocs now;

	setvbuf(stdout, NULL, _IONBF, 0);
	sim_dp_init();
	CHECK(sim_event_pages == 1, "%u pages of events without packet_buffers", sim_event_pages);
	CFG.mtu = 1500;
	CFG.send_buffer = SEND_BUFFER;
	CFG.recv_buffer = RECV_BUFFER;
	CFG.packet_buffers_given = true;
	CFG.packet_buffers = 376832;
	CFG.pbufs = 638976;
	CFG.tcp_segs = 507904;
	CFG.sock_bufs = 376832;
	CHECK(syscall_init_cpu() == 0, "syscall_init_cpu()");
	capacity = ((size_t) sim_event_pages * PGSIZE_2MB - sizeof(struct bsys_arr)) / sizeof(struct bsys_desc);
	CHECK(capacity >= (unsigned long) CFG.packet_buffers + 8192, "%lu events in %u pages", capacity, sim_event_pages);
	sim_socket_init();
	sim_set_timestamps(1);
	sim_set_rx(sim_rx_mbuf);
	for (i = 0; i < HOLES; i++)
		fd[i] = connect_to(&p[i], PEER_PORT + i);
	sim_dp_allocs(&base);
	sim_rx_mbufs_reap();

	emit_window(&p[0], 0);
	check_held("a full window", SEGMENTS, SEGMENTS, 0, SEGMENTS);
	CHECK(p[0].snd_una - p[0].snd_nxt == RECV_BUFFER, "IX acknowledged %u bytes", p[0].snd_una - p[0].snd_nxt);
	sim_peer_emit_at(&p[0], RECV_BUFFER, "x", 1);
	ix_loop();
	ix_loop();
	check_held("a byte beyond the window", SEGMENTS, SEGMENTS, 0, SEGMENTS);
	read_window(&p[0], fd[0]);
	check_held("a window read", 0, 0, 0, 0);
	printf("SIMULATED case 1 (a full window of %d bytes: %d segments, an mbuf, a pbuf and a sock_buf each): ok\n",
	       RECV_BUFFER, SEGMENTS);

	for (i = 0; i < HOLES; i++)
		emit_window(&p[i], 1);
	check_held("windows without their first segment", HOLES * (SEGMENTS - 1), HOLES * (SEGMENTS - 1),
		   HOLES * (SEGMENTS - 1), 0);
	for (i = 0; i < HOLES; i++)
		emit(&p[i], 0);
	ix_loop();
	check_held("windows filled", HOLES * SEGMENTS, HOLES * SEGMENTS, 0, HOLES * SEGMENTS);
	for (i = 0; i < HOLES; i++)
		read_window(&p[i], fd[i]);
	check_held("windows read", 0, 0, 0, 0);
	printf("SIMULATED case 2 (out of order an mbuf, a pbuf and a tcp_seg each; %d segments reported in one pass, "
	       "room for %lu events in %u pages): ok\n", HOLES * SEGMENTS, capacity, sim_event_pages);

	/* Sent bytes wait at the peer's zero window. */
	p[0].wnd = 0;
	sim_peer_ack(&p[0]);
	WAIT(sim_pcb_snd_wnd(&p[0]) == 0);
	data = calloc(1, SEND_BUFFER);
	CHECK(data && ix_write(fd[0], data, SEND_BUFFER) == SEND_BUFFER, "ix_write of 32 MiB");
	while ((queued = sim_pcb_queued(&p[0], &queuelen, &mss)) != before) {
		before = queued;
		ix_loop();
	}
	sim_dp_allocs(&now);
	segs = now.tcp_seg - base.tcp_seg;
	CHECK(queuelen <= TCP_SND_QUEUELEN && queuelen > TCP_SND_QUEUELEN - 128 && segs <= TCP_SND_QUEUELEN / 2 &&
	      now.pbuf - base.pbuf + now.pbuf_payload - base.pbuf_payload == queuelen, "%ld bytes queued in %d pbufs "
	      "(%ld from the pool), %ld tcp_segs", queued, queuelen, now.pbuf - base.pbuf, segs);
	printf("SIMULATED case 3 (sending 32 MiB: %ld bytes in lwIP's queue, %d pbufs, %ld of the pbuf pool, %ld "
	       "tcp_segs): ok\n", queued, queuelen, now.pbuf - base.pbuf, segs);

	/* The rings, the burst rte_eth_tx_buffer() holds and an lcore's cache of
	 * 512 (x 1.5) are packet buffers beside the windows'. */
	frames = (long) CONNECTIONS * SEGMENTS + 1024 + 1024 + 64 + 768;
	CHECK(frames <= CFG.packet_buffers, "%ld packet buffers of %d", frames, CFG.packet_buffers);
	CHECK(CFG.packet_buffers + CONNECTIONS * TCP_SND_QUEUELEN <= CFG.pbufs, "%d pbufs", CFG.pbufs);
	CHECK(CFG.packet_buffers + CONNECTIONS * TCP_SND_QUEUELEN / 2 <= CFG.tcp_segs, "%d tcp_segs", CFG.tcp_segs);
	CHECK(CFG.packet_buffers <= CFG.sock_bufs, "%d sock_bufs", CFG.sock_bufs);
	printf("SIMULATED case 4 (%d connections full both ways: %ld of %d packet buffers; %d pbufs, %d tcp_segs and %d "
	       "sock_bufs hold them): ok\n", CONNECTIONS, frames, CFG.packet_buffers, CFG.pbufs, CFG.tcp_segs,
	       CFG.sock_bufs);
	free(data);

	printf("SIMULATED: all IX full window cases passed\n");
	return 0;
}
