/*
 * SIMULATED pbuf MTU test: this tree's dp/lwip/pbuf.c and lwIP's TCP_MSS
 * against the harness's pools (tests/sim_api.c), which give each
 * pbuf_payload element exactly pbuf_with_payload_size bytes, with
 * AddressSanitizer. At MTU 1500 the element stays the 4096 bytes IX always
 * had and TCP_MSS is 1460. At 9000 TCP_MSS is 8960 and a PBUF_RAM pbuf
 * holds a full frame. A PBUF_RAM pbuf larger than its element, and an MTU
 * above 9000, panic instead of writing past the element.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <ix/cfg.h>

#include <lwip/memp.h>
#include <lwip/pbuf.h>
#include <lwip/tcp_impl.h>

#include "sim.h"

#define CHECK(cond, ...)                                                    \
	do {                                                                \
		if (!(cond)) {                                              \
			fprintf(stderr, "%s:%d: FAILED %s: ", __FILE__, __LINE__, #cond); \
			fprintf(stderr, __VA_ARGS__);                       \
			fprintf(stderr, "\n");                              \
			exit(1);                                            \
		}                                                           \
	} while (0)

#define TRANSPORT_OFFSET (PBUF_LINK_HLEN + PBUF_IP_HLEN + PBUF_TRANSPORT_HLEN)

/* MTU of the pool memp_init() would create, as it sizes it. */
static void set_mtu(int mtu)
{
	CFG.mtu = mtu;
	pbuf_with_payload_size = pbuf_with_payload_size_for(CFG.mtu);
}

/* A PBUF_RAM pbuf of len bytes at layer: allocated, every payload byte
 * written (ASan checks them against the element), freed. */
static void fill_ram_pbuf(pbuf_layer layer, unsigned len)
{
	struct pbuf *p = pbuf_alloc(layer, len, PBUF_RAM);

	CHECK(p, "PBUF_RAM pbuf of %u bytes not allocated (element %u)", len, pbuf_with_payload_size);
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

static void size_for(int mtu)
{
	pbuf_with_payload_size_for(mtu);
}

int main(void)
{
	unsigned fit;

	setvbuf(stdout, NULL, _IONBF, 0);
	sim_dp_init();

	/* 1500: the harness's MTU, as IX's default (inc/ix/cfg.h). */
	CHECK(CFG.mtu == 1500, "harness MTU %d", CFG.mtu);
	CHECK(TCP_MSS == 1460, "TCP_MSS %d at MTU 1500", (int) TCP_MSS);
	CHECK(pbuf_with_payload_size == 4096, "element %u at MTU 1500, not 4096", pbuf_with_payload_size);
	CHECK(pbuf_with_payload_size_for(CFG_DEFAULT_MTU) == 4096, "element %u at IX's default MTU",
	      pbuf_with_payload_size_for(CFG_DEFAULT_MTU));
	fill_ram_pbuf(PBUF_TRANSPORT, TCP_MSS);
	fill_ram_pbuf(PBUF_LINK, CFG.mtu);
	printf("SIMULATED case 1 (MTU 1500: TCP_MSS 1460, 4096-byte element as before, full frames fit): ok\n");

	/* The overrun the guard replaces: a 9000-byte frame in a 4096-byte
	 * element. */
	expect_panic(alloc_transport, 9000, "pbuf_alloc: PBUF_RAM pbuf of 9000 bytes");
	printf("SIMULATED case 2 (MTU 1500: a 9000-byte PBUF_RAM pbuf panics instead of overrunning): ok\n");

	set_mtu(9000);
	CHECK(TCP_MSS == 8960, "TCP_MSS %d at MTU 9000", (int) TCP_MSS);
	CHECK(pbuf_with_payload_size >= 9216, "element %u at MTU 9000", pbuf_with_payload_size);
	fill_ram_pbuf(PBUF_TRANSPORT, TCP_MSS);
	fill_ram_pbuf(PBUF_IP, CFG.mtu - PBUF_IP_HLEN);
	fill_ram_pbuf(PBUF_LINK, CFG.mtu);
	fill_ram_pbuf(PBUF_RAW, PBUF_LINK_HLEN + CFG.mtu);
	printf("SIMULATED case 3 (MTU 9000: TCP_MSS 8960, %u-byte element holds a full frame): ok\n",
	       pbuf_with_payload_size);

	/* The guard is exact: the last byte of the element fits, one more
	 * does not. */
	fit = pbuf_with_payload_size - sizeof(struct pbuf) - TRANSPORT_OFFSET;
	fill_ram_pbuf(PBUF_TRANSPORT, fit);
	expect_panic(alloc_transport, fit + 1, "exceeds the 9216-byte pbuf_payload element (mtu 9000)");
	printf("SIMULATED case 4 (MTU 9000: a %u-byte PBUF_RAM pbuf fills the element, %u bytes panic): ok\n",
	       fit, fit + 1);

	expect_panic(size_for, 9001, "pbuf: mtu 9001 is above the 9000 bytes");
	printf("SIMULATED case 5 (an MTU above 9000 panics when the pool is sized): ok\n");

	printf("SIMULATED: all IX pbuf MTU cases passed\n");
	return 0;
}
