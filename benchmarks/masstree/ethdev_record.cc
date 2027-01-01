// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_record.h"
#include <err.h>
#include <errno.h>
#include <netinet/in.h>
#include <rte_cycles.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

extern "C" {
uint64_t *sb_next, *sb_limit;
uint64_t sb_empty_rx, sb_empty_tx, sb_rx_acks, sb_tx_acks, sb_unlogged_rx;
void sb_eth_clock(uint64_t*, uint64_t*);
int __real_mux_accept(int, sockaddr*, socklen_t*);
int __real_mux_close(int);
ssize_t __real_mux_recv(int, void*, size_t, int);
ssize_t __real_mux_send(int, const void*, size_t, int);
}

static_assert(sizeof(sb_frame) == 16);
static_assert(sizeof(sb_header) == 128);
static constexpr size_t bytes = 6ULL << 30;
static constexpr uint64_t second = 1000000000;
static uint64_t* events;
static sb_header header;
static const char* path;

struct Stream {
    uint64_t sent, reply_end;
    uint64_t* pending;
};
static Stream streams[UINT16_MAX + 1];

static inline uint64_t checked_fd(int fd) {
    if (unsigned(fd) > UINT16_MAX)
        errx(1, "ethdev: fd %d exceeds stream table", fd);
    return fd;
}

extern "C" int sb_record_start() {
    path = getenv("SB_ETHDEV_FILE");
    if (!path || *path != '/') {
        warnx("ethdev: SB_ETHDEV_FILE must be an absolute path");
        return 1;
    }
    void* memory = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        warn("ethdev: mmap");
        return 1;
    }
    memset(memory, 0, bytes); // First touch on the owner before listening.
    header.magic = SB_MAGIC;
    events = sb_next = static_cast<uint64_t*>(memory);
    sb_limit = events + bytes / sizeof(*events);
    return 0;
}

static uint64_t now_ns(clockid_t clock) {
    timespec ts;
    if (clock_gettime(clock, &ts))
        err(1, "ethdev: clock_gettime");
    return ts.tv_sec * second + ts.tv_nsec;
}

static void realtime_clock(uint64_t* tsc, uint64_t* ns) {
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < 8; ++i) {
        uint64_t before = rte_rdtsc_precise();
        uint64_t utc = now_ns(CLOCK_REALTIME);
        uint64_t span = rte_rdtsc_precise() - before;
        if (span < best) {
            best = span;
            *tsc = before + span / 2;
            *ns = utc;
        }
    }
}

extern "C" void sb_record_window(uint64_t served) {
    static uint64_t check = 100000, deadline;
    if (!sb_next || header.stop_ns || served < check)
        return;
    check = served + 256;
    if (!header.start_ns) {
        header.hz = rte_get_tsc_hz();
        if (!header.hz)
            errx(1, "ethdev: missing TSC frequency");
        realtime_clock(&header.first, &header.start_ns);
        sb_eth_clock(&header.tsc0, &header.card0);
        deadline = now_ns(CLOCK_MONOTONIC) + 10 * second;
    } else if (now_ns(CLOCK_MONOTONIC) >= deadline) {
        realtime_clock(&header.last, &header.stop_ns);
        sb_eth_clock(&header.tsc1, &header.card1);
    }
}

extern "C" int sb_record_finish() {
    if (sb_next) {
        header.count = sb_next - events;
        header.empty_rx = sb_empty_rx;
        header.empty_tx = sb_empty_tx;
        header.rx_acks = sb_rx_acks;
        header.tx_acks = sb_tx_acks;
        header.unlogged_rx = sb_unlogged_rx;
    }
    sb_next = sb_limit = nullptr;
    uint64_t shutdown_ns = now_ns(CLOCK_REALTIME);
    fprintf(stderr,
        "ethdev: count=%lu hz=%lu anchor0(tsc=%lu ns=%lu nic_tsc=%lu card=%lu)"
        " anchor1(tsc=%lu ns=%lu nic_tsc=%lu card=%lu) shutdown_ns=%lu\n",
        header.count, header.hz,
        header.first, header.start_ns, header.tsc0, header.card0,
        header.last, header.stop_ns, header.tsc1, header.card1,
        shutdown_ns);
    int status = 1;
    if (!header.stop_ns)
        warnx("ethdev: stopped before the second clock anchor");
    else if (FILE* file = fopen(path, "wb")) {
        if (fwrite(&header, sizeof(header), 1, file) != 1
            || fwrite(events, sizeof(*events), header.count, file) != header.count || ferror(file))
            warn("ethdev: write %s", path);
        else
            status = 0;
        if (fclose(file)) {
            warn("ethdev: close %s", path);
            status = 1;
        }
    } else
        warn("ethdev: open %s", path);
    if (events && munmap(events, bytes)) {
        warn("ethdev: munmap");
        status = 1;
    }
    return status;
}

static inline uint64_t* reserve(size_t words = 1) {
    if (size_t(sb_limit - sb_next) < words)
        errx(1, "ethdev: event buffer full");
    uint64_t* base = sb_next;
    sb_next += words;
    return base;
}

static enum { idle, application, ended, quiet } batch;

extern "C" void sb_record_pass(uint64_t* first, uint64_t tsc) {
    *first |= SB_FIRST;
    *reserve() = SB_PASS | (tsc << 8);
    // A nested pass returns to the same outer application batch.
    batch = application;
}

extern "C" void sb_record_wait_begin() {
    if (sb_next && batch == application) {
        *reserve() = SB_END | (rte_rdtsc() << 8);
        batch = ended;
    }
}

extern "C" void sb_record_wait_end(int ready) {
    if (!sb_next || batch == application) // PASS already opened the batch.
        return;
    if (ready) {
        *reserve() = SB_RESUME | (rte_rdtsc() << 8);
        batch = application;
    } else if (batch != quiet) {
        if (batch == ended) // The first empty wait began at this exact tick.
            sb_next[-1] = (sb_next[-1] & ~UINT64_C(0xff)) | SB_QUIET;
        else
            *reserve() = SB_QUIET | (rte_rdtsc() << 8);
        batch = quiet;
    }
}

extern "C" int __wrap_mux_accept(int listener, sockaddr* addr, socklen_t* len) {
    int fd = __real_mux_accept(listener, addr, len);
    if (sb_next && fd >= 0) {
        if (!addr || !len || *len < sizeof(sockaddr_in) || addr->sa_family != AF_INET)
            errx(1, "ethdev: missing IPv4 peer for fd %d", fd);
        const auto* peer = reinterpret_cast<const sockaddr_in*>(addr);
        streams[checked_fd(fd)] = {};
        *reserve() = SB_OPEN | (uint64_t(fd) << 8) | (uint64_t(ntohs(peer->sin_port)) << 24);
        *reserve() = ntohl(peer->sin_addr.s_addr);
    }
    return fd;
}

extern "C" int __wrap_mux_close(int fd) {
    int rc = __real_mux_close(fd);
    if (sb_next && !rc)
        *reserve() = SB_CLOSE | (checked_fd(fd) << 8);
    return rc;
}

static inline uint64_t io_word(uint8_t kind, int fd, uint64_t n) {
    return kind | (checked_fd(fd) << 8) | (n << 24);
}

extern "C" ssize_t __wrap_mux_recv(int fd, void* buf, size_t size, int flags) {
    ssize_t n = __real_mux_recv(fd, buf, size, flags);
    if (sb_next && n > 0 && !(flags & MSG_PEEK))
        *reserve() = io_word(SB_READ, fd, n);
    return n;
}

extern "C" ssize_t __wrap_mux_send(int fd, const void* buf, size_t size, int flags) {
    if (!sb_next)
        return __real_mux_send(fd, buf, size, flags);
    uint64_t* write = reserve(); // TX and entire passes can nest inside send.
    ssize_t n = __real_mux_send(fd, buf, size, flags);
    if (n > 0) {
        *write = io_word(SB_WRITE, fd, n);
        streams[fd].sent += n;
    } else {
        if (sb_next == write + 1)
            sb_next = write;
        else
            *write = SB_SKIP;
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            streams[checked_fd(fd)].pending = nullptr; // A growth flush discarded reply bytes.
    }
    return n;
}

static inline uint64_t delta(int fd, uint64_t end, uint64_t previous) {
    if (end <= previous || end - previous > UINT16_MAX)
        errx(1, "ethdev: unrepresentable stream delta on fd %d (%lu to %lu)", fd, previous, end);
    return end - previous;
}

extern "C" void sb_record_request(int fd, uint64_t end) {
    uint64_t tsc = rte_rdtsc();
    if (!sb_next)
        return;
    Stream& s = streams[checked_fd(fd)];
    uint64_t* words = reserve(4);
    words[0] = SB_REQUEST | (uint64_t(fd) << 8) | (uint64_t(uint16_t(end)) << 24);
    words[1] = end;
    words[2] = tsc;
    words[3] = 0;
    s.pending = words;
}

extern "C" void sb_record_reply(int fd, uint64_t buffered) {
    uint64_t tsc = rte_rdtsc();
    if (!sb_next)
        return;
    Stream& s = streams[checked_fd(fd)];
    if (s.pending) {
        uint64_t end = s.sent + buffered; // Includes any flush during serialization.
        s.pending[0] |= delta(fd, end, s.reply_end) << 40;
        s.pending[3] = tsc;
        s.reply_end = end;
        s.pending = nullptr;
    }
}
