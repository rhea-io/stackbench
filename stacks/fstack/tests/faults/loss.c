/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* SPDK's requests while packets are lost and overtake each other. */
#include "loss.h"

#define BOTH "loss: 1920 answers right"

int main(void)
{
    FILE *result = stdout;
    stdout = stderr; /* F-Stack reports its settings there */
    start();
    losing = 1;
    for (int c = 0; c < SPDK; c++) conns[c].by_hand = 0;
    while (right < (int)(SPDK * ITEMS)) { must(now < 200000000000); pass(); }
    must(reopened >= SPDK / 2); /* so often was the ACK lost that opens a closed window again */
    fprintf(result, "loss: %d answers right\n", right);
    return 0;
}
