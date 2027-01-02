/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* Read and report StackBench integer settings from SB_SET_* environment variables. */
#ifndef SB_SETTINGS_H
#define SB_SETTINGS_H

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline uint64_t sb_setting_u64(const char *env, uint64_t fallback,
                                      uint64_t least, uint64_t greatest)
{
    const char *raw = getenv(env);
    if (!raw) return fallback;
    int saved = errno;
    unsigned long long val = 0;
    int ok = raw[0] >= '0' && raw[0] <= '9';
    if (ok) {
        char *end;
        errno = 0;
        val = strtoull(raw, &end, 10);
        ok = errno == 0 && end != raw && *end == '\0' && val >= least && val <= greatest;
    }
    if (!ok) {
        fprintf(stderr, "sb: %s=%s: expected an integer in %" PRIu64 "..%" PRIu64 "\n",
                env, raw, least, greatest);
        fflush(stderr);
        exit(1);
    }
    errno = saved;
    return (uint64_t)val;
}

static inline void sb_setting_print(const char *name, uint64_t value)
{
    fprintf(stderr, "sb: setting %s=%" PRIu64 "\n", name, value);
    fflush(stderr);
}

#ifdef __cplusplus
}
#endif
#endif
