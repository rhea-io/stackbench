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
struct sb_event *sb_next, *sb_limit;
const sb_event* sb_turn_begin;
uint64_t sb_empty_rx, sb_empty_tx, sb_rx_acks, sb_tx_acks;
void sb_eth_clock(uint64_t*, uint64_t*);
int __real_mux_accept(int, sockaddr*, socklen_t*);
int __real_mux_close(int);
ssize_t __real_mux_recv(int, void*, size_t, int);
ssize_t __real_mux_send(int, const void*, size_t, int);
}

static_assert(sizeof(sb_event) == 40);
static constexpr size_t bytes = 6ULL << 30;
static constexpr uint64_t second = 1000000000;
static sb_event* events;
static sb_header header;
static const char* path;

struct Stream {
    uint64_t sent;
    sb_event* pending;
};

static inline Stream& stream(int fd) {
    static Stream streams[UINT16_MAX + 1];
    if (unsigned(fd) > UINT16_MAX)
        errx(1, "ethdev: fd %d exceeds stream table", fd);
    return streams[fd];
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
    events = sb_next = static_cast<sb_event*>(memory);
    sb_limit = events + bytes / sizeof(sb_event);
    return 0;
}

static uint64_t now_ns(clockid_t clock) {
    timespec ts;
    if (clock_gettime(clock, &ts))
        err(1, "ethdev: clock_gettime");
    return ts.tv_sec * second + ts.tv_nsec;
}

extern "C" void sb_record_window(uint64_t served) {
    static uint64_t check = 100000, deadline;
    if (!sb_next || served < check)
        return;
    check = served + 256;
    uint64_t now = now_ns(CLOCK_MONOTONIC);
    if (!deadline) {
        header.hz = rte_get_tsc_hz();
        if (!header.hz)
            errx(1, "ethdev: missing TSC frequency");
        deadline = now + 10 * second;
    } else if (now >= deadline) {
        if (!header.start_ns) {
            header.first = sb_next - events;
            sb_empty_rx = sb_empty_tx = sb_rx_acks = sb_tx_acks = 0;
            header.start_ns = now_ns(CLOCK_REALTIME);
            sb_eth_clock(&header.tsc0, &header.card0);
            deadline = now + 28 * second;
        } else {
            header.last = header.count = sb_next - events;
            sb_next = sb_limit = nullptr;
            header.empty_rx = sb_empty_rx;
            header.empty_tx = sb_empty_tx;
            header.rx_acks = sb_rx_acks;
            header.tx_acks = sb_tx_acks;
            header.stop_ns = now_ns(CLOCK_REALTIME);
            sb_eth_clock(&header.tsc1, &header.card1);
        }
    }
}

extern "C" int sb_record_finish() {
    sb_next = sb_limit = nullptr;
    int status = 1;
    if (!header.stop_ns)
        warnx("ethdev: stopped before the recording window ended");
    else if (FILE* file = fopen(path, "wb")) {
        if (fwrite(&header, sizeof(header), 1, file) != 1
            || fwrite(events, sizeof(sb_event), header.count, file) != header.count || ferror(file))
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

static inline sb_event* append(uint64_t tsc, uint8_t kind, int fd, uint64_t end = 0) {
    if (sb_next == sb_limit)
        errx(1, "ethdev: event buffer full");
    sb_event* e = sb_next++;
    *e = {}; // A rejected TX burst may have staged a frame here.
    e->tsc = tsc;
    e->kind = kind;
    e->app = {fd, 0, end, 0};
    return e;
}

extern "C" void sb_record_pass(const sb_event* first, uint64_t tsc) {
    append(tsc, SB_PASS, 0, first - events);
}

extern "C" int __wrap_mux_accept(int listener, sockaddr* addr, socklen_t* len) {
    int fd = __real_mux_accept(listener, addr, len);
    if (sb_next && fd >= 0) {
        if (!addr || !len || *len < sizeof(sockaddr_in) || addr->sa_family != AF_INET)
            errx(1, "ethdev: missing IPv4 peer for fd %d", fd);
        const auto* peer = reinterpret_cast<const sockaddr_in*>(addr);
        stream(fd) = {};
        sb_event* e = append(rte_rdtsc(), SB_OPEN, fd);
        e->sport = ntohs(peer->sin_port);
        e->app.address = ntohl(peer->sin_addr.s_addr);
    }
    return fd;
}

extern "C" int __wrap_mux_close(int fd) {
    int rc = __real_mux_close(fd);
    if (sb_next && !rc)
        append(rte_rdtsc(), SB_CLOSE, fd);
    return rc;
}

extern "C" ssize_t __wrap_mux_recv(int fd, void* buf, size_t size, int flags) {
    ssize_t n = __real_mux_recv(fd, buf, size, flags);
    if (sb_next && n > 0 && !(flags & MSG_PEEK))
        append(rte_rdtsc(), SB_READ, fd, n);
    return n;
}

extern "C" ssize_t __wrap_mux_send(int fd, const void* buf, size_t size, int flags) {
    if (!sb_next)
        return __real_mux_send(fd, buf, size, flags);
    uint64_t tsc = rte_rdtsc();
    ssize_t n = __real_mux_send(fd, buf, size, flags);
    // The stack can append TX frames inside send. Take our slot only on return.
    if (n > 0) {
        Stream& s = stream(fd);
        s.sent += n;
        append(tsc, SB_WRITE, fd, n);
    } else if (errno != EAGAIN && errno != EWOULDBLOCK)
        stream(fd).pending = nullptr; // A failed growth flush discarded part of this reply.
    return n;
}

extern "C" void sb_record_request(int fd, uint64_t end) {
    if (!sb_next)
        return;
    Stream& s = stream(fd);
    s.pending = append(0, SB_REQUEST, fd, end);
    s.pending->app.reply = UINT64_MAX;
}

extern "C" void sb_record_reply(int fd, uint64_t buffered) {
    if (!sb_next)
        return;
    Stream& s = stream(fd);
    if (sb_event* request = s.pending) {
        request->tsc = rte_rdtsc();
        request->app.reply = s.sent + buffered;
        // The final read must belong to this turn and nothing may intervene through serialization.
        if (request > sb_turn_begin && sb_next == request + 1
            && request[-1].kind == SB_READ && request[-1].app.fd == fd)
            request->flags = 1;
        s.pending = nullptr;
    }
}
