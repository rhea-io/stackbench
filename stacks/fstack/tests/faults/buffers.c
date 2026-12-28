/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* Every way to be refused a packet buffer, once each. The end of the run tells
 * how often that was, also if it never was, and returns 97 if it was. */
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_timer.h>
#include <sys/wait.h>

/* FreeBSD's own buffers: few enough to use them up. It takes 254 clusters at a time. */
#define SETTINGS "kern.ipc.nmbclusters=254\nkern.ipc.nmbjumbop=8\nkern.ipc.nmbjumbo9=1\nkern.ipc.nmbjumbo16=1\n" \
    "kern.ipc.nmbufs=4096\n"
static int card(uint16_t port, struct rte_eth_stats *s);
static int end(void) { return 0; }
#undef RTE_ETH_FOREACH_DEV
#define RTE_ETH_FOREACH_DEV(port) for (port = 0; port < 1; port++)
#define rte_eth_stats_get card
#define rte_eal_cleanup end
#define rte_timer_stop_sync(timer) (void)(timer)
#include "loss.h"

#define BOTH "buffers: never 0, to send 1, for the rest of a packet 1, an mbuf 1+1, a page 1, a cluster 1, for the card 1, no statistics -1"

enum { NEVER, SEND, REST, MBUF, PAGE, CLUSTER, CARD, UNKNOWN, KINDS };
static int kind_of_run;
/* What the card had no room for isn't a missing buffer. */
static int card(uint16_t port, struct rte_eth_stats *s)
{
    *s = (struct rte_eth_stats){ .imissed = 5, .ierrors = 7, .rx_nombuf = kind_of_run == CARD };
    return port || kind_of_run == UNKNOWN ? -EIO : 0;
}
static void answer(int c, int n)
{
    static uint8_t b[65536];
    for (int i = 0; i < n; i++) b[i] = byte(c, conns[c].out + i);
    must(ff_write(conns[c].fd, b, n) == n);
    conns[c].out += n;
}
/* A packet of its own: TCP would drop the connection, and send that, too. */
static int datagram(uint32_t to)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(to) };
    static const char b[1000];
    int fd = ff_socket(AF_INET, SOCK_DGRAM, 0), on = 1;
    must(fd >= 0 && !ff_setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)));
    return ff_sendto(fd, b, sizeof(b), 0, (void *)&a, sizeof(a)) == sizeof(b);
}
static int run(int kind)
{
    kind_of_run = kind;
    start();
    if (kind <= REST) must(datagram(0x0a000002));
    if (kind == SEND) { empty = 1; must(!datagram(0x0a000002)); }
    if (kind == REST) {
        for (int i = 0; i < POOL; i++) pool[i].m.buf_len = RTE_PKTMBUF_HEADROOM + 600; /* it takes two */
        empty = spare = 1;
        must(!datagram(0x0a000002));
    }
    if (kind == MBUF) {
        while (ff_mbuf_get(NULL, NULL, NULL, 0)) { } /* the first refusal; the second is for a client's packet */
        say(SPDK, 1, 100);
        passes(5);
        must(!conns[SPDK].in);
    }
    if (kind == PAGE) answer(SPDK, 8 * 4096 + 3000); /* the last 3,000 bytes go into clusters */
    if (kind == CLUSTER) {
        for (int i = 0; i < 253; i++) answer(SPDK + i % 8, 1000);
        must(datagram(0x0a0000ff)); /* takes the last, and FreeBSD wants another for its own copy of a broadcast */
    }
    ff_stop_run();
    return ff_run_fini();
}

int main(void)
{
    static const char *const what[KINDS] = { "never", "to send", "for the rest of a packet", "an mbuf", "a page", "a cluster",
        "for the card", "no statistics" };
    printf("buffers:");
    for (int kind = 0; kind < KINDS; kind++) {
        int fds[2], status, told = -1, lines = 0;
        char line[4096], whole[64];
        must(!pipe(fds) && !fflush(stdout));
        pid_t child = fork();
        must(child >= 0);
        if (!child) {
            must(dup2(fds[1], 2) == 2 && !close(fds[0]) && !close(fds[1]));
            stdout = stderr; /* F-Stack reports its settings there */
            int ret = run(kind);
            fflush(NULL);
            _exit(ret < 0 ? 1 : ret);
        }
        close(fds[1]);
        FILE *f = fdopen(fds[0], "r");
        while (fgets(line, sizeof(line), f)) {
            if (sscanf(line, "F-Stack: packet buffers ran out %d", &told) == 1) {
                snprintf(whole, sizeof(whole), "F-Stack: packet buffers ran out %d times\n", told);
                must(!strcmp(line, whole));
                lines++;
            }
            fputs(line, stderr);
        }
        fclose(f);
        must(waitpid(child, &status, 0) == child && WIFEXITED(status));
        /* No line is an error, and so is a second one. */
        must(kind == UNKNOWN ? !lines && WEXITSTATUS(status) == 1 : lines == 1 && WEXITSTATUS(status) == (told ? 97 : 0));
        printf("%s %s %s", kind ? "," : "", what[kind], kind == MBUF && told == 2 ? "1+1" : "");
        if (kind != MBUF || told != 2) printf("%d", told);
    }
    printf("\n");
    return 0;
}
