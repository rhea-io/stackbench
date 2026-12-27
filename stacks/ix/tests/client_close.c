/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: a client that closes first gets its end. IX acknowledges its FIN
 * and tells the application, and the application's close sends the client a
 * reset it accepts, frees the connection, and leaves nothing behind that a
 * later segment of that client could find.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <ix_socket.h>

#include "sim.h"

extern void ix_loop(void);

enum { PORT = 8080, CLIENTS = 24, API = 100 };

#define CHECK(ok, ...) do { \
    if (!(ok)) { \
        fprintf(stderr, "FAIL [%s]: ", name); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
        return 1; \
    } \
} while (0)

static int lfd;

static void loops(int n)
{
    while (n-- > 0)
        ix_loop();
}

static int call_fcntl(int fd, int cmd, ...)
{
    va_list ap;
    int ret;

    va_start(ap, cmd);
    ret = ix_fcntl(fd, cmd, ap);
    va_end(ap);
    return ret;
}

static int open_one(struct sim_peer *peer, uint16_t port)
{
    int fd = -1, i;

    sim_peer_init(peer, port);
    peer->wscale = 7;
    sim_peer_connect(peer, PORT);
    for (i = 0; i < 16 && fd < 0; i++) {
        ix_loop();
        fd = ix_accept(lfd, NULL, NULL);
    }
    if (fd < 0) {
        fprintf(stderr, "FAIL: accept timed out\n");
        exit(1);
    }
    call_fcntl(fd, F_SETFL, O_NONBLOCK);
    ix_loop();
    return fd;
}

/* One request and its answer. */
static int serve_one(const char *name, struct sim_peer *peer, int fd)
{
    char request[64], answer[128], buf[256];
    size_t had = peer->rx_len;
    ssize_t n;

    memset(request, 'q', sizeof(request));
    memset(answer, 'a', sizeof(answer));
    sim_peer_send(peer, request, sizeof(request));
    loops(2);
    n = ix_read(fd, buf, sizeof(buf));
    CHECK(n == sizeof(request), "the request: ix_read returned %zd (errno %d)", n, errno);
    n = ix_write(fd, answer, sizeof(answer));
    CHECK(n == sizeof(answer), "the answer: ix_write returned %zd (errno %d)", n, errno);
    loops(4);
    CHECK(peer->rx_len == had + sizeof(answer), "the client has %zu bytes of the answer", peer->rx_len - had);
    return 0;
}

static int leaves_nothing(const char *name, const struct sim_allocs *before)
{
    struct sim_allocs after;

    sim_dp_allocs(&after);
    CHECK(!memcmp(before, &after, sizeof(after)),
          "left behind: %ld connections (PCBs), %ld API objects, %ld pbufs, %ld socket objects",
          after.tcp_pcb - before->tcp_pcb, after.api - before->api, after.pbuf - before->pbuf,
          after.sockets - before->sockets);
    return 0;
}

/* The end of a connection the client closes, up to the application's close. */
static int client_closes(const char *name, struct sim_peer *peer, int fd)
{
    char c;
    ssize_t n;

    sim_peer_fin(peer);
    loops(4);
    CHECK(peer->fin_sent && peer->snd_una == peer->snd_nxt, "the client's FIN was not acknowledged");
    CHECK(!peer->got_rst && !peer->got_fin, "IX ended the connection before the application did");
    n = ix_read(fd, &c, 1);
    CHECK(n == 0, "the end of the data: ix_read returned %zd (errno %d)", n, errno);
    CHECK(!ix_close(fd), "ix_close failed (errno %d)", errno);
    loops(4);
    return 0;
}

static int test_client_closes(void)
{
    const char *name = "client_closes";
    static struct sim_peer peers[CLIENTS];
    struct sim_allocs before;
    int fds[CLIENTS], i, resets = 0, accepted = 0, fins = 0;

    sim_dp_allocs(&before);
    for (i = 0; i < CLIENTS; i++) {
        fds[i] = open_one(&peers[i], 41000 + i);
        if (serve_one(name, &peers[i], fds[i]))
            return 1;
    }
    for (i = 0; i < CLIENTS; i++) {
        if (client_closes(name, &peers[i], fds[i]))
            return 1;
        fins += peers[i].got_fin;
        resets += peers[i].got_rst;
        /* RFC 5961: a reset counts only at exactly the next byte expected. */
        accepted += peers[i].rsts == 1 && peers[i].rst_seq == peers[i].rcv_nxt;
        sim_peer_fini(&peers[i]);
    }
    printf("case %s: clients=%d fins=%d resets=%d accepted=%d\n", name, CLIENTS, fins, resets, accepted);
    CHECK(fins + accepted == CLIENTS, "%d of %d clients never got the other side's end", CLIENTS - fins - accepted,
          CLIENTS);
    return leaves_nothing(name, &before);
}

/* The client resets first: its connection is gone when the application closes. */
static int test_client_resets(void)
{
    const char *name = "client_resets";
    struct sim_peer peer;
    struct sim_allocs before;
    ssize_t n;
    char c;
    int fd;

    sim_dp_allocs(&before);
    fd = open_one(&peer, 42000);
    if (serve_one(name, &peer, fd))
        return 1;
    sim_peer_rst(&peer);
    loops(2);
    errno = 0;
    n = ix_read(fd, &c, 1);
    CHECK(n == -1 && errno == ECONNRESET, "ix_read returned %zd (errno %d)", n, errno);
    CHECK(!ix_close(fd), "ix_close failed (errno %d)", errno);
    loops(4);
    printf("case %s: resets=%u\n", name, peer.rsts);
    CHECK(!peer.got_rst, "IX answered a reset with a reset");
    sim_peer_fini(&peer);
    return leaves_nothing(name, &before);
}

/* The next connection takes the closed one's API object; the old client's
 * late reset must not end it. */
static int test_late_reset(void)
{
    const char *name = "late_reset";
    struct sim_peer old, new;
    struct sim_allocs before;
    int fd;

    sim_dp_allocs(&before);
    sim_api_next(API);
    fd = open_one(&old, 43000);
    if (serve_one(name, &old, fd) || client_closes(name, &old, fd))
        return 1;
    sim_api_next(API);
    fd = open_one(&new, 43001);
    sim_peer_rst(&old);
    loops(2);
    if (serve_one(name, &new, fd) || client_closes(name, &new, fd))
        return 1;
    printf("case %s: the next connection was served\n", name);
    sim_peer_fini(&old);
    sim_peer_fini(&new);
    return leaves_nothing(name, &before);
}

int main(void)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(PORT) };
    int fails = 0;

    sim_dp_init();
    sim_socket_init();
    sa.sin_addr.s_addr = htonl(SIM_IX_IP);
    lfd = ix_socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0 || ix_bind(lfd, (struct sockaddr *) &sa, sizeof(sa)) || ix_listen(lfd, CLIENTS)) {
        fprintf(stderr, "FAIL: no listener\n");
        return 1;
    }
    ix_loop();

    fails += test_client_resets();
    fails += test_client_closes();
    fails += test_late_reset();

    if (fails) {
        fprintf(stderr, "client_close: %d of 3 cases failed\n", fails);
        return 1;
    }
    printf("PASS: client_close (all 3 cases)\n");
    return 0;
}
