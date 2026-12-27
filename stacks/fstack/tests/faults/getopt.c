/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "ff_config.c"

#define FAULT "getopt: stack parser rejected --proc-type after a partial -xy"

int main(void)
{
    char *outer[] = { "application", "-xy", NULL };
    char *args[] = { "f-stack", "--proc-type=primary", "--proc-id=0", NULL };
    struct ff_config cfg = {0};

    opterr = 0;
    if (getopt(2, outer, "xy") != 'x' || optind != 1)
        return 2;
    if (ff_parse_args(&cfg, 3, args) < 0) {
        if (optopt != 'y')
            return 2;
        puts(FAULT);
        return 1;
    }
    if (!cfg.dpdk.proc_type || strcmp(cfg.dpdk.proc_type, "primary") || optind != 3)
        return 2;
    free(cfg.dpdk.proc_type);
    puts("getopt: accepted primary after a partial -xy");
    return 0;
}
