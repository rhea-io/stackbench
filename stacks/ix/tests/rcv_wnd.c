/*
 * SIMULATED receive window test, with AddressSanitizer. Real: lwIP's TCP,
 * tcp_api.c and the socket layer. Simulated: the NIC, the peer (its SYNs
 * offer window scale 7) and the clock.
 *
 * Cases 1-4: at recv_buffer 32 MiB + 8960 (TCP_WND rounds it down to a
 * multiple of the MSS, at least 32 MiB at any MSS up to 8960), MTU 1500 and
 * 9000, on an outbound and an inbound connection, IX's SYN or SYN-ACK
 * offers TCP_RCV_SCALE and carries 65535 in its window field (unscaled,
 * RFC 7323 section 2.2), and the field of IX's first ACK past the handshake
 * is its window shifted by that scale, without a wrap, which the peer
 * decodes to at least 32 MiB. Case 5: at MSS 4096, 64 MiB is a window the
 * scale cannot advertise: tcp_init() panics.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "../sockets/include/ix_socket.h"

#include <ix/cfg.h>
#include <ix/ethfg.h>

#include <lwip/tcp.h>

#include "sim.h"

void ix_loop();
void tcp_init(struct eth_fg *cur_fg);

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

#define WINDOW (32 << 20)
#define RECV_BUFFER (WINDOW + 8960)
#define PEER_WSCALE 7
#define PEER_PORT 9000
#define IX_PORT 8000
#define DATA_LEN 100

static int lfd;

static int fcntl_va(int fd, int cmd, ...)
{
	va_list ap;
	int ret;

	va_start(ap, cmd);
	ret = ix_fcntl(fd, cmd, ap);
	va_end(ap);
	return ret;
}

/* The window IX's ACK of the peer's first @data bytes advertises: its field,
 * decoded at the scale IX's SYN offered, past the @data bytes it acknowledged
 * (the peer's right edge of IX's window is ISS + 1 + @data + the window). */
static void check_window(const struct sim_peer *p, int mtu, const char *dir, unsigned data)
{
	uint32_t wnd = TCP_WND - data, field = wnd >> TCP_RCV_SCALE;
	uint32_t decoded = (uint32_t) p->ix_wnd << p->ix_wscale;

	CHECK(p->scaled && p->ix_wscale == TCP_RCV_SCALE, "MTU %d %s: IX's SYN offered shift %d, not %d",
	      mtu, dir, p->ix_wscale, TCP_RCV_SCALE);
	CHECK(p->ix_syn_wnd == 0xFFFF, "MTU %d %s: window field %u in IX's SYN, not 65535", mtu, dir,
	      p->ix_syn_wnd);
	CHECK(decoded >= WINDOW, "MTU %d %s: IX's window field %u decodes to %u bytes, less than 32 MiB",
	      mtu, dir, p->ix_wnd, decoded);
	CHECK(p->ix_wnd == field, "MTU %d %s: IX's window field %u, not %u (%u >> %d)", mtu, dir,
	      p->ix_wnd, field, wnd, TCP_RCV_SCALE);
	CHECK(p->right_edge - (p->iss + 1) == data + decoded, "MTU %d %s: the peer's right edge is %u "
	      "past its ISS + 1, not %u", mtu, dir, p->right_edge - (p->iss + 1), data + decoded);
	printf("SIMULATED MTU %d %s: TCP_WND %d, SYN window 65535 and shift %d, then field %u: %u bytes "
	       "(32 MiB and %u)\n", mtu, dir, (int) TCP_WND, TCP_RCV_SCALE, p->ix_wnd, decoded,
	       decoded - WINDOW);
}

static void set_mtu(int mtu)
{
	CFG.mtu = mtu;
	CFG.recv_buffer = RECV_BUFFER;
}

/* The peer closes, IX reads its end of file and closes. */
static void close_both(struct sim_peer *p, int fd)
{
	char buf[DATA_LEN];
	ssize_t n;

	sim_peer_fin(p);
	while ((n = ix_read(fd, buf, sizeof(buf))) != 0) {
		CHECK(n > 0 || errno == EAGAIN, "ix_read: %s", strerror(errno));
		ix_loop();
	}
	CHECK(ix_close(fd) == 0, "ix_close");
	WAIT(sim_pcbs() == 0);
	sim_peer_fini(p);
}

/* IX connects: its SYN, then its ACK of the peer's SYN-ACK. */
static void outbound(int mtu)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(PEER_PORT) };
	struct sim_peer p;
	int fd;

	set_mtu(mtu);
	sim_peer_init(&p, PEER_PORT);
	p.listen = SIM_PEER_ACCEPT;
	p.wscale = PEER_WSCALE;
	addr.sin_addr.s_addr = htonl(SIM_PEER_IP);
	fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0, "ix_socket");
	CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EINPROGRESS,
	      "ix_connect");
	WAIT(p.established && p.wnd_known && !strcmp(sim_pcb_state(&p), "ESTABLISHED"));
	check_window(&p, mtu, "outbound", 0);
	close_both(&p, fd);
}

/* The peer connects: IX's SYN-ACK, then its ACK of the peer's first data. */
static void inbound(int mtu)
{
	static const unsigned char data[DATA_LEN];
	struct sim_peer p;
	int fd;

	set_mtu(mtu);
	sim_peer_init(&p, PEER_PORT + 1);
	p.wscale = PEER_WSCALE;
	sim_peer_connect(&p, IX_PORT);
	while ((fd = ix_accept(lfd, NULL, NULL)) < 0) {
		CHECK(errno == EAGAIN, "ix_accept: %s", strerror(errno));
		ix_loop();
	}
	CHECK(fcntl_va(fd, F_SETFL, O_NONBLOCK) == 0, "fcntl");
	sim_peer_send(&p, data, sizeof(data));
	WAIT(p.snd_una == p.snd_nxt && p.wnd_known);
	check_window(&p, mtu, "inbound", sizeof(data));
	close_both(&p, fd);
}

/* Runs tcp_init() at @mtu and 64 MiB in a child, which must die (IX's
 * panic() raises SIGSEGV) after printing a line containing @expect. */
static void expect_init_panic(int mtu, const char *expect)
{
	static struct eth_fg fg;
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
		CFG.mtu = mtu;
		CFG.recv_buffer = 2 * WINDOW;
		tcp_init(&fg);
		fprintf(stderr, "returned without a panic\n");
		_exit(0);
	}
	close(fds[1]);
	while (got < sizeof(out) - 1 && (n = read(fds[0], out + got, sizeof(out) - 1 - got)) > 0)
		got += n;
	out[got] = 0;
	close(fds[0]);
	CHECK(waitpid(pid, &status, 0) == pid, "waitpid");
	CHECK(!(WIFEXITED(status) && WEXITSTATUS(status) == 0), "no panic at MTU %d; child printed:\n%s",
	      mtu, out);
	CHECK(strstr(out, expect), "child died without \"%s\"; it printed:\n%s", expect, out);
}

int main(void)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(IX_PORT) };

	setvbuf(stdout, NULL, _IONBF, 0);
	sim_dp_init();
	sim_socket_init();
	lfd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	CHECK(lfd >= 0, "ix_socket");
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	CHECK(ix_bind(lfd, (struct sockaddr *) &addr, sizeof(addr)) == 0, "ix_bind");
	CHECK(ix_listen(lfd, 64) == 0, "ix_listen");

	outbound(1500);
	printf("SIMULATED case 1 (MTU 1500, outbound: 32 MiB advertised): ok\n");
	inbound(1500);
	printf("SIMULATED case 2 (MTU 1500, inbound: the same): ok\n");
	outbound(9000);
	printf("SIMULATED case 3 (MTU 9000, outbound: the same): ok\n");
	inbound(9000);
	printf("SIMULATED case 4 (MTU 9000, inbound: the same): ok\n");

	expect_init_panic(4136, "tcp: recv_buffer 67108864 gives a window of 67108864 bytes (mss 4096), "
			  "above the 67107840 a window scale of 10 advertises");
	printf("SIMULATED case 5 (MSS 4096: a 64 MiB window the scale cannot advertise panics): ok\n");

	printf("SIMULATED: all IX receive window cases passed\n");
	return 0;
}
