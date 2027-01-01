// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#pragma once

#include "ethdev_stats.hh"

#include <err.h>
#include <stdlib.h>
#include <sys/mman.h>

#ifdef MASSTREE_RECORD_DAEMON
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace ethdev {

// Capture through drain even for short scoring windows. 64 Mi requests covers
// the 100k preload and 950k/s for 10 + 60 s. Leave room for ACKs in both directions.
constexpr size_t request_capacity = 64ULL << 20;

struct Capture {
    Endpoint server;
    uint8_t key[256], key_size;
    uint64_t hz;
    Clock first, last;
    uint64_t deadline, nrx, ntx;
    Frame frames[request_capacity * 3 / 2];
    TxFrame sent[request_capacity * 2];
    Burst rx[request_capacity * 3 / 2], tx[request_capacity * 2];
};

Capture* start_port(int port);

inline uint32_t number(const char* name) {
    const char* s = getenv(name);
    if (!s || *s < '0' || *s > '9')
        errx(1, "missing or invalid %s", name);
    char* end;
    unsigned long n = strtoul(s, &end, 10);
    if (*end || n > UINT32_MAX)
        errx(1, "invalid %s", name);
    return n;
}

inline Capture* map_capture(bool create) {
#ifdef MASSTREE_RECORD_DAEMON
    const char* name = getenv("SB_SHM");
    if (!name || *name != '/')
        errx(1, "missing or invalid SB_SHM");
    int fd = shm_open(name, create ? (O_RDWR | O_CREAT | O_EXCL) : O_RDWR, 0600);
    if (fd < 0)
        err(1, "shm_open(%s)", name);
    if (create) {
        // Reserve tmpfs space before touching the mapping so ENOSPC is reported here.
        if (int rc = posix_fallocate(fd, 0, sizeof(Capture))) {
            if (shm_unlink(name))
                warn("shm_unlink(%s)", name);
            errno = rc;
            err(1, "posix_fallocate(%s)", name);
        }
    }
    int flags = MAP_SHARED;
#else
    int fd = -1, flags = MAP_PRIVATE | MAP_ANONYMOUS;
#endif
    if (create)
        flags |= MAP_POPULATE; // First touch on the packet owner before serving.
    void* mem = mmap(nullptr, sizeof(Capture), PROT_READ | PROT_WRITE, flags, fd, 0);
    if (mem == MAP_FAILED)
        err(1, "mmap(ethdev capture)");
#ifdef MASSTREE_RECORD_DAEMON
    if (close(fd))
        err(1, "close(%s)", name);
    if (!create && shm_unlink(name))
        err(1, "shm_unlink(%s)", name);
#endif
    return static_cast<Capture*>(mem);
}

} // namespace ethdev
