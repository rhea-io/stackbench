/*
 * SIMULATED send ring test, with AddressSanitizer. Real: lwIP's TCP,
 * tcp_api.c and the socket layer (sock.c, events.c, kern.c's ix_enable()).
 * Simulated: the NIC, the peer, the clock and the send_buf datastore
 * (tests/sim_kern.c: it hands out the elements ix_enable() asked for, each
 * an allocation of exactly their length, then NULL, as sockets/mempool.c
 * does; tests/send_pool.c checks that one).
 *
 * At send_buffer 32 MiB and maximum_flow 2: case 1, ix_enable() asks for
 * 2 send rings of 32 MiB in chunks of one. Case 2, an outbound and an
 * accepted connection take both; a third connect fails with ENOBUFS and
 * sends nothing, a third accepted connection is reset and its accept
 * fails with ENOBUFS. Case 3, at the peer's zero window, one write queues
 * exactly 32 MiB and the next gets EAGAIN; the peer then opens 4 segments
 * and its application stalls: the 5840 bytes it acknowledges free exactly
 * as many in the ring, which the next write fills across its wrap. Case 4, a closed connection's ring
 * serves a new connect.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "../sockets/include/ix_socket.h"

#include <ix/cfg.h>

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

#define RING (32 << 20)
#define FLOWS 2
#define PEER_PORT 9000
#define IX_PORT 8000

static int lfd;
static unsigned char *data;

static int fcntl_va(int fd, int cmd, ...)
{
	va_list ap;
	int ret;

	va_start(ap, cmd);
	ret = ix_fcntl(fd, cmd, ap);
	va_end(ap);
	return ret;
}

static long rings_taken(void)
{
	struct sim_datastore ds;
	long taken;

	sim_send_rings(&ds, &taken);
	return taken;
}

static int connect_to(struct sim_peer *p, uint16_t port)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd;

	addr.sin_addr.s_addr = htonl(SIM_PEER_IP);
	fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0, "ix_socket");
	if (ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == 0 || errno != EINPROGRESS)
		return -fd - 1;
	WAIT(p->established && !strcmp(sim_pcb_state(p), "ESTABLISHED"));
	return fd;
}

/* The peer resets the connection; IX closes it. */
static void reset_close(struct sim_peer *p, int fd)
{
	sim_peer_rst(p);
	WAIT(!strcmp(sim_pcb_state(p), "NONE"));
	CHECK(ix_close(fd) == 0, "ix_close");
	sim_peer_fini(p);
}

int main(void)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(IX_PORT) };
	struct sim_peer a, b, c, d, e;
	struct sim_datastore ds;
	long taken, base;
	size_t sent, freed;
	ssize_t n;
	int fa, fb, fc, fe, i;

	setvbuf(stdout, NULL, _IONBF, 0);
	sim_dp_init();
	CFG.send_buffer = RING;
	CFG.maximum_flow = FLOWS;
	sim_socket_init();
	data = malloc(2 * (size_t) RING);
	CHECK(data, "malloc");
	for (i = 0; i < 2 * RING; i++)
		data[i] = (unsigned char) (i * 7 + (i >> 16));

	sim_send_rings(&ds, &taken);
	CHECK(ds.created && ds.nr_elems == FLOWS && ds.elem_len == RING && ds.chunk_size == 1 && taken == 0,
	      "send_buf datastore: %d rings of %zu bytes in chunks of %d, %ld taken", ds.nr_elems, ds.elem_len,
	      ds.chunk_size, taken);
	printf("SIMULATED case 1 (ix_enable(): %d send rings of %zu bytes, chunks of 1): ok\n", ds.nr_elems,
	       ds.elem_len);

	lfd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	CHECK(lfd >= 0, "ix_socket");
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	CHECK(ix_bind(lfd, (struct sockaddr *) &addr, sizeof(addr)) == 0, "ix_bind");
	CHECK(ix_listen(lfd, 64) == 0, "ix_listen");
	base = sim_socket_allocs();

	/* Both rings: an outbound connection and an accepted one. */
	sim_peer_init(&a, PEER_PORT);
	a.listen = SIM_PEER_ACCEPT;
	a.wnd = 0;
	fa = connect_to(&a, PEER_PORT);
	CHECK(fa >= 0, "first connect: %s", strerror(errno));
	sim_peer_init(&b, PEER_PORT + 1);
	sim_peer_connect(&b, IX_PORT);
	while ((fb = ix_accept(lfd, NULL, NULL)) < 0) {
		CHECK(errno == EAGAIN, "first accept: %s", strerror(errno));
		ix_loop();
	}
	CHECK(rings_taken() == FLOWS, "%ld rings taken, not %d", rings_taken(), FLOWS);

	/* A third connect: ENOBUFS, and no SYN. */
	sim_peer_init(&c, PEER_PORT + 2);
	c.listen = SIM_PEER_ACCEPT;
	fc = connect_to(&c, PEER_PORT + 2);
	CHECK(fc < 0 && errno == ENOBUFS, "third connect: fd %d, %s, not ENOBUFS", fc, strerror(errno));
	fc = -fc - 1;
	for (i = 0; i < 5; i++)
		ix_loop();
	CHECK(!c.ix_port && !c.established, "the third connect sent a SYN");
	CHECK(rings_taken() == FLOWS, "%ld rings taken after the third connect", rings_taken());
	CHECK(ix_close(fc) == 0, "ix_close");
	sim_peer_fini(&c);

	/* A third accepted connection: reset, ENOBUFS. */
	sim_peer_init(&d, PEER_PORT + 3);
	sim_peer_connect(&d, IX_PORT);
	WAIT(d.established);
	while ((n = ix_accept(lfd, NULL, NULL)) < 0 && errno == EAGAIN)
		ix_loop();
	CHECK(n < 0 && errno == ENOBUFS, "third accept: %zd, %s, not ENOBUFS", n, strerror(errno));
	WAIT(d.got_rst);
	CHECK(rings_taken() == FLOWS, "%ld rings taken after the third accept", rings_taken());
	sim_peer_fini(&d);
	printf("SIMULATED case 2 (2 rings for 2 connections; a third connect fails with ENOBUFS and "
	       "sends nothing; a third accepted connection is reset, ENOBUFS): ok\n");

	/* 32 MiB queued at the peer's zero window. */
	n = ix_write(fa, data, (size_t) RING + 4096);
	CHECK(n == RING, "a write of 32 MiB + 4096 queued %zd bytes, not %d", n, RING);
	n = ix_write(fa, data + RING, 4096);
	CHECK(n == -1 && errno == EAGAIN, "a write to the full ring: %zd, %s", n, strerror(errno));
	CHECK(a.rx_len == 0, "the peer got %zu bytes at its zero window", a.rx_len);
	/* 4 segments of window, which the stalled peer keeps. */
	a.wnd = 4 * SIM_MSS;
	sim_peer_ack(&a);
	a.stalled = 1;
	WAIT(a.rx_len == 4 * SIM_MSS && a.snd_una == a.snd_nxt && sim_pcb_snd_wnd(&a) == 0);
	sent = a.rx_len;
	CHECK(!memcmp(a.rx, data, sent), "peer got other bytes");
	/* The acknowledged bytes are free again, at the ring's start. */
	n = ix_write(fa, data + RING, 2 * sent);
	freed = n;
	CHECK(n > 0 && freed == sent, "after %zu bytes acknowledged, a write queued %zd", sent, n);
	n = ix_write(fa, data + RING, 1);
	CHECK(n == -1 && errno == EAGAIN, "a write to the full ring again: %zd, %s", n, strerror(errno));
	printf("SIMULATED case 3 (one write queues 32 MiB; the %zu bytes the peer acknowledged take as "
	       "many across the ring's wrap): ok\n", sent);

	reset_close(&a, fa);
	WAIT(rings_taken() == FLOWS - 1);
	sim_peer_init(&e, PEER_PORT + 4);
	e.listen = SIM_PEER_ACCEPT;
	fe = connect_to(&e, PEER_PORT + 4);
	CHECK(fe >= 0, "connect after a close: %s", strerror(errno));
	CHECK(rings_taken() == FLOWS, "%ld rings taken", rings_taken());
	reset_close(&e, fe);
	reset_close(&b, fb);
	WAIT(sim_pcbs() == 0 && rings_taken() == 0);
	CHECK(rings_taken() == 0 && sim_socket_allocs() == base, "%ld rings taken, %ld socket objects, not %ld",
	      rings_taken(), sim_socket_allocs(), base);
	printf("SIMULATED case 4 (a closed connection's ring serves a new connect; all returned): ok\n");

	printf("SIMULATED: all IX send ring cases passed\n");
	return 0;
}
