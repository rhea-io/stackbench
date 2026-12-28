/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* The client's window is closed, or FreeBSD believes so. RFC 9293, 3.8.6.1: it
 * should ask after one resend timeout, and then less and less often. */
#include "loss.h"

#define FAULT "persist: a lost segment comes again after 241 ms, a closed window is asked about after 5011 ms, an open one after 5001 ms"

static int setting(const char *name)
{
    int find[] = {0, 3}, mib[24], value;
    size_t n = sizeof(mib), size = sizeof(value);
    must(!ff_sysctl(find, 2, mib, &n, name, strlen(name)) && !ff_sysctl(mib, n / sizeof(int), &value, &size, NULL, 0));
    return value;
}

int main(void)
{
    enum { SHUT = SPDK, LOST, OPEN };
    int at[CONNS][8];
    FILE *result = stdout;
    stdout = stderr; /* F-Stack reports its settings there */
    start();
    /* Three clients read, until FreeBSD knows the round trip. */
    for (int k = 0; k < 45; k++) for (int c = SHUT; c <= OPEN; c++) {
        say(c, k ? 289 : 1, k ? 0 : 288);
        passes(25);
        must(conns[c].rcv == 10241 + 10240u * k && conns[c].held == 10240);
        if (k < 44) conns[c].held = 0;
    }
    /* Each has a full window of data. SHUT says that, then reads, but the ACK that tells is lost. LOST's ACK is lost.
     * OPEN reads and tells it with a request, but that was sent before an ACK that has overtaken it: FreeBSD takes
     * what it acknowledges and not its window. From then on the clients are silent. */
    say(SHUT, 289, 0);
    say(OPEN, 361, 0);
    passes(5);
    conns[OPEN].held = 0;
    say(OPEN, 289, 72);
    uint64_t begin = now;
    for (int c = SHUT; c <= OPEN; c++) conns[c].arrived = 0;
    for (int c = SHUT; c <= OPEN; c++) while (conns[c].arrived < 8) { must(now < begin + 60000000000); pass(); }
    for (int c = SHUT; c <= OPEN; c++) for (int k = 0; k < 8; k++) at[c][k] = (conns[c].at[k] - begin) / 1000000;
    fprintf(result, "persist: a lost segment comes again after %d ms, a closed window is asked about after %d ms, an open one after %d ms\n",
            at[LOST][0], at[SHUT][0], at[OPEN][0]);
    /* A tick is 10 ms. */
    int late = at[SHUT][0] > at[LOST][0] + 20 || at[OPEN][0] > at[LOST][0] + 20, persmin = setting("net.inet.tcp.persmin");
    must(at[SHUT][0] >= at[LOST][0] - 10 && at[OPEN][0] >= at[LOST][0] - 10);
    for (int c = SHUT; c <= OPEN; c++) for (int k = 2; k < 8; k++)
        must((late && c != LOST) || at[c][k] - at[c][k - 1] > at[c][k - 1] - at[c][k - 2]);
    must(persmin == (late ? 5000 : setting("net.inet.tcp.rexmit_slop") + setting("net.inet.tcp.rexmit_min")));
    /* All go on, and every byte arrives. */
    for (int c = SHUT; c <= OPEN; c++) while (conns[c].rcv - 1 < conns[c].owed || conns[c].una < (c == OPEN ? 361 : 289)) {
        must(now < begin + 90000000000);
        conns[c].held = 0;
        say(c, conns[c].nxt, 0);
        passes(100);
    }
    return late;
}
