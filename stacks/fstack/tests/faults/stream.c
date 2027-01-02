/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* SPDK's requests while packets are lost, read by soreceive_stream as [freebsd.boot] asks. */
#define SETTINGS "net.inet.tcp.soreceive_stream=1\n"
#include "loss.h"

#define FAULT "stream: TCP doesn't read with soreceive_stream"

int main(void)
{
    FILE *result = stdout;
    stdout = stderr; /* F-Stack reports its settings there */
    start();
    char none;
    if (ff_recv(conns[0].fd, &none, 0, 0) != -1 || errno != EINVAL) { /* soreceive_generic returns 0 */
        fprintf(result, FAULT "\n");
        return 1;
    }
    losing = 1;
    for (int c = 0; c < SPDK; c++) conns[c].by_hand = 0;
    while (right < (int)(SPDK * ITEMS)) { must(now < 200000000000); pass(); }
    fprintf(result, "stream: %d answers right\n", right);
    return 0;
}
