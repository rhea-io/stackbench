/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sb_rounds.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { GUARD = 4096 };

struct sb_rounds *sb_rounds_shared;

/* _exit: exit handlers could wait for stack threads that still run. */
static void require(int ok, const char *what, const char *name)
{
    if (ok) return;
    fprintf(stderr, "sb_rounds: %s, SB_SHM=%s: %s\n", what, name, strerror(errno));
    _exit(1);
}

void sb_rounds_start(void)
{
    const char *name = getenv("SB_SHM");
    if (!name) return;
    int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    require(fd >= 0, "shm_open", name);
    require(!ftruncate(fd, SB_ROUNDS_BYTES), "ftruncate", name);
    /* Prefault exactly the event pages. The last page stays inaccessible. */
    void *map = mmap(NULL, SB_ROUNDS_BYTES + GUARD, PROT_NONE, MAP_SHARED, fd, 0);
    require(map != MAP_FAILED, "mmap", name);
    require(!mprotect(map, SB_ROUNDS_BYTES, PROT_READ | PROT_WRITE), "mprotect", name);
    require(!madvise(map, SB_ROUNDS_BYTES, MADV_POPULATE_WRITE), "prefault (a bad address if /dev/shm is full)", name);
    require(!close(fd), "close", name);
    struct sb_rounds *shared = map;
    shared->start = __builtin_ia32_rdtsc();
    sb_rounds_shared = shared;
}
