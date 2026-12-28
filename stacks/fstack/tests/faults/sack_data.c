/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* A client's requests report a gap in the answers (SACK). FreeBSD acts on each
 * report, and the request must reach the application all the same. */
#include "loss.h"

#define FAULT "sack_data: 0 of 5 requests that reported a gap reached the application"

/* The client has everything before <rcv> and the bytes from <from> to <to>, and room for 20 segments. */
static void report(int c, uint32_t rcv, uint32_t from, uint32_t to, uint32_t seq, uint32_t len)
{
    conns[c].rcv = rcv; conns[c].held = 0; conns[c].cap = 20480;
    conns[c].gap[0] = (struct range){ from, to };
    say(c, seq, len);
    pass();
}

int main(void)
{
    enum { DATA = SPDK, PURE, MOVES, FIN, LATE, LATE_PURE, TWO, ROOM, POOR = ROOM + 3 };
    FILE *result = stdout;
    stdout = stderr; /* F-Stack reports its settings there */
    start();
    for (int c = SPDK; c < CONNS; c++) say(c, 1, 72);
    passes(500);
    for (int c = SPDK; c < CONNS; c++) must(conns[c].rcv == 10241 && conns[c].in == 72);
    /* The first segment is lost, and each report has one more behind it: once with a request, once without. The
     * third starts the recovery. For each POOR no buffer is left at one of them, and F-Stack drops the connection. */
    for (int k = 1; k <= 4; k++) {
        for (int p = 0; p < 2; p++) {
            empty = k == 2 + p;
            report(POOR + p, 1, 1025, 1025 + 1024 * k, 72 * k + 1, 72);
            passes(3);
            empty = 0;
        }
        report(DATA, 1, 1025, 1025 + 1024 * k, 72 * k + 1, 72);
        report(PURE, 1, 1025, 1025 + 1024 * k, 73, 0);
        if (k != 3) passes(50);
        must(conns[DATA].again == (k == 4) && conns[PURE].again == (k == 4)); /* the lost segment comes again, once */
    }
    must(conns[POOR + 1].ended == 2 && conns[PURE].in == 72);
    must(conns[PURE].top == 10241); /* FreeBSD passes over the window of an ACK without data that reports a gap */
    /* The first segment arrives and the second is lost. One client asks for more with this ACK, one closes its side. */
    report(MOVES, 1025, 2049, 10241, 73, 72);
    conns[FIN].fin = RTE_TCP_FIN_FLAG;
    report(FIN, 1025, 2049, 10241, 73, 0);
    passes(50);
    must(conns[MOVES].again == 1 && conns[FIN].again == 1);
    int taken = (conns[DATA].in + conns[MOVES].in) / 72 - 2;
    if (taken) {
        must(conns[FIN].ended == 1);
        must(conns[DATA].top > 11265); /* what the requests say about the window counts as well */
        must(conns[POOR].ended == 2);
    }
    /* One request reports two lost segments and starts the recovery. Both come again at once. */
    conns[TWO].gap[1] = (struct range){ 1025, 2049 };
    report(TWO, 1, 3073, 10241, 73, 72);
    passes(50);
    must(conns[TWO].again == 1 + !!taken);
    /* The third POOR: in a recovery the sixth report makes the server send the second lost segment again. */
    conns[POOR + 2].gap[1] = (struct range){ 1025, 2049 };
    for (int k = 1; k <= 6; k++) {
        empty = k == 6;
        report(POOR + 2, 1, 3073, 3073 + 1024 * k, 73, empty * 72);
    }
    passes(3);
    empty = 0;
    must(conns[POOR + 2].ended == 2);
    /* The client's second request is lost. The third reports a gap and offers room up to 13313: in a recovery, or as it
     * starts one, or starts one with an ACK that moves forward, too. Then the second comes again with an ACK for
     * everything. Its window is older than the third's, which still has room: the answer goes on at once. */
    for (int k = 0; k < 3 && taken; k++) {
        struct conn *q = &conns[ROOM + k];
        q->rcv = 1; q->held = 0;
        say(ROOM + k, 145, 0);
        q->gap[0] = (struct range){ 1025, 9217 };
        if (!k) say(ROOM + k, 145, 0);
        passes(5);
        q->rcv = k < 2 ? 1 : 3073; q->held = 0; q->cap = 13313 - q->rcv;
        q->gap[0] = (struct range){ q->rcv + 1024, 10241 };
        say(ROOM + k, 145, 72);
        passes(20);
        must(q->again == 1 && q->top == 10241);
        q->rcv = 10241; q->held = 0; q->gap[0].to = 0;
        say(ROOM + k, 73, 72);
        passes(100);
        must(q->top > 10241 && q->in == 216);
    }
    /* Two reports are too few for a recovery. Neither starts the resend timer anew; a tick is 10 ms. */
    for (int k = 1; k <= 2; k++) {
        report(LATE, 1, 1025, 1025 + 1024 * k, 72 * k + 1, 72);
        report(LATE_PURE, 1, 1025, 1025 + 1024 * k, 73, 0);
        passes(8000);
    }
    passes(20000);
    must(conns[LATE_PURE].again && conns[LATE].again);
    must(conns[LATE].again_at <= conns[LATE_PURE].again_at + 10000000);
    fprintf(result, "sack_data: %d of 5 requests that reported a gap reached the application\n", taken);
    /* All go on: the client has the missing segments, and the application gets every request. */
    for (int c = DATA; c <= FIN; c++) {
        uint32_t asked = c == DATA ? 360 : c == MOVES ? 144 : 72;
        while (conns[c].in < asked || conns[c].rcv - 1 < conns[c].owed) {
            must(now < 30000000000);
            conns[c].held = 0;
            say(c, conns[c].una, asked + 1 - conns[c].una);
            passes(100);
        }
        must(conns[c].in == asked);
    }
    must(nunused == POOL); /* nothing holds a buffer, not even the dropped connection */
    return taken != 5;
}
