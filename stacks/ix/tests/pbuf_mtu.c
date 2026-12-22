/*
 * SIMULATED pbuf MTU test, with AddressSanitizer. Real: dp/lwip/pbuf.c,
 * lwIP's TCP, tcp_api.c (bsys_tcp_sendv() calls tcp_write() and
 * tcp_output()), the socket layer, and dp/lwip/misc.c's memp_init() and
 * tcp_input_tmp() (tests/pbuf_mtu_misc.c). Simulated: the pools (each
 * pbuf_payload element is exactly PBUF_WITH_PAYLOAD_SIZE bytes of heap),
 * the NIC (the peer's segments reach tcp_input_tmp() in heap mbufs built
 * as eth_input() hands them over, and IX's segments are captured where
 * tcp_output_packet() would copy them into an mbuf), the peer and the
 * clock. Every pbuf_alloc() from outside pbuf.c is recorded through the
 * linker (--wrap=pbuf_alloc).
 *
 * Case 1: memp_init() creates the same pools at MTU 1500 and 9000, and the
 * pbuf_payload pool is 1c81c66c's: 262144 elements of 4096 bytes; pbufs and
 * tcp_segs of the configuration size their two pools alone. Case 2:
 * at MTU 9000, full frames (8948 bytes of data with timestamps) go out
 * from tcp_write()/tcp_output() and come in through tcp_input_tmp(), and
 * no PBUF_RAM pbuf holds more than headers. Case 3: the same at MTU 1500.
 * Case 4: a PBUF_RAM pbuf larger than its element panics. Case 5: an MTU
 * above 9000 panics in memp_init(). Case 6: on an empty pbuf_payload pool,
 * which leaves the caller's pointer as it was (tests/sim_api.c), a
 * PBUF_RAM pbuf_alloc() and misc.c's mem_malloc() return NULL.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <rte_lcore.h>

#include "../sockets/include/ix_socket.h"

#include <ix/cfg.h>

#include <lwip/mem.h>
#include <lwip/pbuf.h>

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

#define TS_OPTLEN 12 /* the timestamp option with its two NOPs */
#define TCP_TS_HLEN (20 + TS_OPTLEN)
#define TRANSPORT_OFFSET (PBUF_LINK_HLEN + PBUF_IP_HLEN + PBUF_TRANSPORT_HLEN)
/* The most of a pool element a pbuf of headers uses: the struct, room for
 * the Ethernet, IP and TCP headers, and 40 bytes of TCP options. */
#define HEADER_BOUND (LWIP_MEM_ALIGN_SIZE(sizeof(struct pbuf) + TRANSPORT_OFFSET) + 40)
#define PEER_PORT 9000
#define SIM_POOLS 8

/* pbuf_alloc() calls from outside pbuf.c, as recorded. */
static struct {
	long ram;           /* PBUF_RAM pbufs */
	unsigned ram_used;  /* the most bytes of its element one used */
	unsigned ram_len;   /* and its length */
	unsigned rom_max[PBUF_RAW + 1]; /* longest PBUF_ROM pbuf by layer */
} allocs;

struct pbuf *__real_pbuf_alloc(pbuf_layer layer, u16_t length, pbuf_type type);

struct pbuf *__wrap_pbuf_alloc(pbuf_layer layer, u16_t length, pbuf_type type)
{
	struct pbuf *p = __real_pbuf_alloc(layer, length, type);
	unsigned used;

	if (p && type == PBUF_RAM) {
		allocs.ram++;
		used = (unsigned) ((u8_t *) p->payload + p->len - (u8_t *) p);
		if (used > allocs.ram_used) {
			allocs.ram_used = used;
			allocs.ram_len = length;
		}
	}
	if (p && type == PBUF_ROM && length > allocs.rom_max[layer])
		allocs.rom_max[layer] = length;
	return p;
}

/* The send ring of either MTU: ix_enable() sizes the rings once. */
#define SEND_BUFFER (4 * (9000 - 40))

/* MTU and receive buffer of IX's configuration; the harness's at 1500. */
static void set_mtu(int mtu)
{
	CFG.mtu = mtu;
	CFG.recv_buffer = 4 * TCP_MSS;
}

static void fill(unsigned char *data, size_t len, unsigned seed)
{
	size_t i;

	for (i = 0; i < len; i++)
		data[i] = (unsigned char) (seed * 31 + i * 7 + (i >> 8));
}

/* Every PBUF_RAM pbuf recorded so far held only headers. */
static void check_headers_only(int mtu, const char *stage)
{
	CHECK(allocs.ram > 0, "MTU %d, %s: no PBUF_RAM pbuf recorded", mtu, stage);
	CHECK(allocs.ram_used <= HEADER_BOUND,
	      "MTU %d, %s: a PBUF_RAM pbuf of %u bytes used %u bytes of its element, more than the "
	      "%u of headers", mtu, stage, allocs.ram_len, allocs.ram_used, (unsigned) HEADER_BOUND);
}

static int same_allocs(const struct sim_allocs *a, const struct sim_allocs *b)
{
	return a->tcp_pcb == b->tcp_pcb && a->tcp_pcb_listen == b->tcp_pcb_listen &&
	       a->tcp_seg == b->tcp_seg && a->pbuf == b->pbuf && a->pbuf_payload == b->pbuf_payload &&
	       a->api == b->api && a->id == b->id && a->sockets == b->sockets;
}

/*
 * One outbound connection with timestamps at @mtu: IX writes three full
 * segments of data, the peer sends three back and closes, IX reads them
 * and closes. Checks that both directions moved full frames by reference
 * and that every PBUF_RAM pbuf on the way held only headers.
 */
static void exchange(int mtu)
{
	static unsigned char out[3 * (9000 - 52)], in[3 * (9000 - 52)], got[3 * (9000 - 52)];
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(PEER_PORT) };
	struct sim_allocs before, after;
	struct sim_peer p;
	unsigned seg, i;
	size_t len, off = 0;
	ssize_t n;
	int fd;

	set_mtu(mtu);
	seg = TCP_MSS - TS_OPTLEN; /* data in a full frame */
	len = 3 * seg;
	fill(out, len, mtu);
	fill(in, len, mtu + 1);
	sim_dp_allocs(&before);
	memset(&allocs, 0, sizeof(allocs));

	sim_peer_init(&p, PEER_PORT);
	p.listen = SIM_PEER_ACCEPT;
	p.timestamps = 1;
	addr.sin_addr.s_addr = htonl(SIM_PEER_IP);
	fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0, "ix_socket");
	CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EINPROGRESS,
	      "ix_connect");
	WAIT(p.established && p.ts_ok && !strcmp(sim_pcb_state(&p), "ESTABLISHED"));

	/* TX: ix_write() -> bsys_tcp_sendv() -> tcp_write(), tcp_output(). */
	CHECK(ix_write(fd, out, len) == (ssize_t) len, "ix_write of %zu bytes", len);
	WAIT(p.rx_len == len);
	CHECK(!memcmp(p.rx, out, len), "peer got other bytes");
	check_headers_only(mtu, "TX");
	CHECK(p.max_data_seg == seg, "largest segment IX sent: %u bytes of data, not %u",
	      p.max_data_seg, seg);
	CHECK(allocs.rom_max[PBUF_TRANSPORT] == seg,
	      "largest PBUF_ROM data pbuf tcp_write() made: %u bytes, not %u",
	      allocs.rom_max[PBUF_TRANSPORT], seg);

	/* RX: full frames through tcp_input_tmp(), within IX's window. */
	CHECK(p.right_edge - p.snd_nxt >= len, "IX's window %u < %zu", p.right_edge - p.snd_nxt, len);
	for (i = 0; i < 3; i++) {
		sim_peer_emit_at(&p, 0, in + i * seg, seg);
		p.snd_nxt += seg;
	}
	sim_peer_fin(&p);
	for (;;) {
		n = ix_read(fd, got + off, len - off);
		if (n == 0)
			break;
		if (n < 0) {
			CHECK(errno == EAGAIN, "ix_read: %s", strerror(errno));
			ix_loop();
			continue;
		}
		off += n;
	}
	CHECK(off == len && !memcmp(got, in, len), "IX read %zu of %zu bytes, or other bytes", off, len);
	check_headers_only(mtu, "RX");
	CHECK(allocs.rom_max[PBUF_RAW] == TCP_TS_HLEN + seg,
	      "largest PBUF_ROM pbuf tcp_input_tmp() made: %u bytes, not a %u-byte segment",
	      allocs.rom_max[PBUF_RAW], TCP_TS_HLEN + seg);

	CHECK(ix_close(fd) == 0, "ix_close");
	WAIT(sim_pcbs() == 0);
	sim_dp_allocs(&after);
	CHECK(same_allocs(&before, &after), "pool objects not released");
	CHECK(sim_rx_mbufs_reap() == 0, "IX still holds received mbufs");
	sim_peer_fini(&p);

	check_headers_only(mtu, "close");
	printf("SIMULATED MTU %d: %u-byte frames both ways (%u bytes of data); data pbufs PBUF_ROM "
	       "(TX %u, RX %u bytes); %ld PBUF_RAM pbufs, the largest %u bytes using %u of %d "
	       "element bytes (header bound %u)\n",
	       mtu, PBUF_IP_HLEN + TCP_TS_HLEN + seg, seg, allocs.rom_max[PBUF_TRANSPORT],
	       allocs.rom_max[PBUF_RAW], allocs.ram, allocs.ram_len, allocs.ram_used,
	       PBUF_WITH_PAYLOAD_SIZE, (unsigned) HEADER_BOUND);
}

/* A PBUF_RAM pbuf of len bytes at layer: allocated, every payload byte
 * written (ASan checks them against the element), freed. */
static void fill_ram_pbuf(pbuf_layer layer, unsigned len)
{
	struct pbuf *p = pbuf_alloc(layer, len, PBUF_RAM);

	CHECK(p, "PBUF_RAM pbuf of %u bytes not allocated", len);
	CHECK(p->len == len && p->tot_len == len && !p->next, "pbuf of %u bytes has len %u, tot_len %u",
	      len, p->len, p->tot_len);
	memset(p->payload, 0xa5, len);
	CHECK(pbuf_free(p) == 1, "pbuf not freed");
}

/* Runs fn(arg) in a child, which must die (IX's panic() raises SIGSEGV)
 * after printing a line containing expect, instead of returning. */
static void expect_panic(void (*fn)(int), int arg, const char *expect)
{
	char out[4096];
	size_t got = 0;
	ssize_t n;
	int fds[2], status;
	pid_t pid;

	CHECK(pipe(fds) == 0, "pipe");
	pid = fork();
	CHECK(pid >= 0, "fork");
	if (pid == 0) {
		close(fds[0]);
		dup2(fds[1], STDERR_FILENO);
		fn(arg);
		fprintf(stderr, "returned without a panic\n");
		_exit(0);
	}
	close(fds[1]);
	while (got < sizeof(out) - 1 && (n = read(fds[0], out + got, sizeof(out) - 1 - got)) > 0)
		got += n;
	out[got] = 0;
	close(fds[0]);
	CHECK(waitpid(pid, &status, 0) == pid, "waitpid");
	CHECK(!(WIFEXITED(status) && WEXITSTATUS(status) == 0), "no panic for %d; child printed:\n%s", arg, out);
	CHECK(strstr(out, expect), "child died without \"%s\"; it printed:\n%s", expect, out);
}

static void alloc_transport(int len)
{
	pbuf_alloc(PBUF_TRANSPORT, len, PBUF_RAM);
}

static void memp_init_at(int mtu)
{
	struct sim_pool_args pools[SIM_POOLS];

	CFG.mtu = mtu;
	sim_memp_init(pools, SIM_POOLS);
}

int main(void)
{
	struct sim_pool_args at1500[SIM_POOLS], at9000[SIM_POOLS], sized[SIM_POOLS], *payload = NULL;
	int n1500, n9000, i;
	unsigned fit;
	char msg[128];

	setvbuf(stdout, NULL, _IONBF, 0);
	sim_dp_init();
	CFG.send_buffer = SEND_BUFFER;
	sim_socket_init();
	sim_set_timestamps(1);
	sim_set_rx(sim_rx_mbuf);

	/* 1500: the harness's MTU, as IX's default (inc/ix/cfg.h). */
	CHECK(CFG.mtu == 1500 && CFG_DEFAULT_MTU == 1500, "harness MTU %d", CFG.mtu);
	CHECK(TCP_MSS == 1460, "TCP_MSS %d at MTU 1500", (int) TCP_MSS);
	n1500 = sim_memp_init(at1500, SIM_POOLS);
	CFG.mtu = 9000;
	CHECK(TCP_MSS == 8960, "TCP_MSS %d at MTU 9000", (int) TCP_MSS);
	n9000 = sim_memp_init(at9000, SIM_POOLS);
	CFG.mtu = 1500;
	CHECK(n1500 == 5 && n9000 == 5, "memp_init() created %d pools at MTU 1500, %d at 9000", n1500, n9000);
	CHECK(!memcmp(at1500, at9000, sizeof(at1500[0]) * n1500),
	      "memp_init() creates other pools at MTU 9000 than at 1500");
	for (i = 0; i < n1500; i++)
		if (!strcmp(at1500[i].name, "pbuf_payload"))
			payload = &at1500[i];
	/* 1c81c66c: rte_mempool_create("pbuf_payload", MEMP_SIZE,
	 * PBUF_WITH_PAYLOAD_SIZE, 512, 0, NULL, NULL, NULL, NULL,
	 * rte_socket_id(), 0) with MEMP_SIZE 256 * 1024 and 4096. */
	CHECK(payload && payload->n == 256 * 1024 && payload->elt_size == 4096 &&
	      payload->cache_size == 512 && payload->private_data_size == 0 && !payload->mp_init &&
	      !payload->mp_init_arg && !payload->obj_init && !payload->obj_init_arg &&
	      payload->socket_id == (int) rte_socket_id() && payload->flags == 0,
	      "pbuf_payload pool: %u x %u bytes, cache %u", payload ? payload->n : 0,
	      payload ? payload->elt_size : 0, payload ? payload->cache_size : 0);
	CFG.pbufs = 638976;
	CFG.tcp_segs = 507904;
	CHECK(sim_memp_init(sized, SIM_POOLS) == n1500, "memp_init() creates other pools");
	CFG.pbufs = CFG_DEFAULT_PBUFS;
	CFG.tcp_segs = CFG_DEFAULT_TCP_SEGS;
	for (i = 0; i < n1500; i++) {
		unsigned n = !strcmp(sized[i].name, "pbuf") ? 638976 : !strcmp(sized[i].name, "tcp_seg") ? 507904 : 262144;

		CHECK(at1500[i].n == 262144 && sized[i].n == n, "%s pool: %u, sized %u", sized[i].name, at1500[i].n, sized[i].n);
		sized[i].n = at1500[i].n;
	}
	CHECK(!memcmp(at1500, sized, sizeof(at1500[0]) * n1500), "pbufs and tcp_segs change more than their pools' sizes");
	printf("SIMULATED case 1 (memp_init() pools identical at MTU 1500 and 9000; pbuf_payload "
	       "%u x %u bytes = %.2f GiB, as 1c81c66c): ok\n",
	       payload->n, payload->elt_size, (double) payload->n * payload->elt_size / (1 << 30));

	exchange(9000);
	printf("SIMULATED case 2 (MTU 9000: full frames by reference both ways, PBUF_RAM holds "
	       "only headers): ok\n");

	exchange(1500);
	printf("SIMULATED case 3 (MTU 1500: the same, unchanged): ok\n");

	/* The guard is exact: the last byte of the element fits, one more
	 * does not, and neither does a full segment at MTU 9000. */
	set_mtu(9000);
	fit = PBUF_WITH_PAYLOAD_SIZE - LWIP_MEM_ALIGN_SIZE(sizeof(struct pbuf) + TRANSPORT_OFFSET);
	fill_ram_pbuf(PBUF_TRANSPORT, fit);
	snprintf(msg, sizeof(msg), "pbuf_alloc: PBUF_RAM pbuf of %u bytes at offset %u exceeds the "
		 "4096-byte pbuf_payload element (mtu 9000)", fit + 1, (unsigned) TRANSPORT_OFFSET);
	expect_panic(alloc_transport, fit + 1, msg);
	expect_panic(alloc_transport, TCP_MSS, "pbuf_alloc: PBUF_RAM pbuf of 8960 bytes");
	set_mtu(1500);
	printf("SIMULATED case 4 (a %u-byte PBUF_RAM pbuf fills the element; %u bytes, and a full "
	       "MTU 9000 segment, panic): ok\n", fit, fit + 1);

	expect_panic(memp_init_at, 9001, "pbuf: mtu 9001 is above the 9000 bytes");
	printf("SIMULATED case 5 (memp_init() refuses MTU 9001): ok\n");

	sim_fail_payload_allocs(1);
	CHECK(!pbuf_alloc(PBUF_TRANSPORT, 64, PBUF_RAM), "PBUF_RAM pbuf from an empty pool");
	CHECK(!sim_failures_pending(), "pbuf_alloc() did not reach the pool");
	sim_fail_payload_allocs(1);
	CHECK(!sim_misc_mem_malloc(64), "mem_malloc() from an empty pool");
	CHECK(!sim_failures_pending(), "mem_malloc() did not reach the pool");
	{
		void *object = sim_misc_mem_malloc(PBUF_WITH_PAYLOAD_SIZE);

		CHECK(object, "mem_malloc() from a pool with room");
		memset(object, 0xa5, PBUF_WITH_PAYLOAD_SIZE);
		mem_free(object);
	}
	fill_ram_pbuf(PBUF_TRANSPORT, 64);
	printf("SIMULATED case 6 (an empty pbuf_payload pool: PBUF_RAM pbuf_alloc() and "
	       "mem_malloc() return NULL): ok\n");

	printf("SIMULATED: all IX pbuf MTU cases passed\n");
	return 0;
}
