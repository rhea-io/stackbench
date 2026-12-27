/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include <rte_eal.h>
#include <stdlib.h>
#include <stdio.h>

#define FAULT "argv: two owned arguments point to the same string at shutdown"

static char *owned[] = { "f-stack", "-c1", "--proc-type=primary", "--no-pci", NULL };
static char *original[4];

/* Simulate eal_collate_args consuming every argument. Inspect ownership
 * before ff_unload_config could actually free the same pointer twice. */
static int __attribute__((noreturn)) consume_args(int argc, char **argv)
{
    if (argc != 4 || argv[4])
        exit(2);
    for (int i = 0; i < argc; ++i)
        if (argv[i] != original[i])
            exit(2);
    argv[argc - 1] = argv[0];
    if (owned[0] == owned[3]) {
        puts(FAULT);
        exit(1);
    }
    for (int i = 0; i < argc; ++i)
        if (owned[i] != original[i])
            exit(2);
    puts("argv: all 4 owned argument pointers remain distinct");
    exit(0);
}

#define rte_eal_init consume_args
#include "ff_dpdk_if.c"

struct ff_config ff_global_cfg;
void rte_exit(int, const char *, ...) { exit(2); }

int main(void)
{
    ff_global_cfg.dpdk.nb_procs = 1;
    memcpy(original, owned, sizeof(original));
    ff_dpdk_init(4, owned);
    return 2;
}
