// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "record.hh"
#include "ethdev_capture.hh"

#include <arpa/inet.h>
#include <inttypes.h>
#include <time.h>

namespace ethdev {

static Trace trace;
static Capture* capture;
static const char* out_path;
static uint64_t delay_ms, window_ms;
Request *next, *limit;
uint64_t after = UINT64_MAX;

// Same x86 ordering as rte_rdtsc_precise(), also in mtd without DPDK.
static uint64_t precise_tsc() {
    _mm_mfence();
    return __rdtsc();
}

void start(int owners, int port) {
    out_path = getenv("SB_OUT");
    if (!out_path)
        return;
    if (*out_path != '/')
        errx(1, "SB_OUT must be an absolute path");
    if (owners != 1)
        errx(1, "ethdev recording requires one owner");
#if defined(USE_SEASTAR) || defined(USE_IX) || defined(USE_DEMIKERNEL)
    trace.rx_header = 54;
#endif
    after = number("SB_AFTER");
    delay_ms = number("SB_DELAY");
    window_ms = number("SB_WINDOW");
    if (!window_ms)
        errx(1, "SB_WINDOW must be positive");

    trace.peers.reserve(256);
    trace.requests.resize(request_capacity);
    next = trace.requests.data();
    limit = next + request_capacity;
#ifdef MASSTREE_RECORD_DAEMON
    (void)port;
    capture = map_capture(false);
#else
    capture = start_port(port);
#endif
    trace.server = capture->server;
    trace.key.assign(capture->key, capture->key + capture->key_size);
    trace.hz = capture->hz;
    trace.first = capture->first;
}

uint32_t opened(const sockaddr_in& peer) {
    if (!next)
        return 0;
    trace.peers.push_back({ntohl(peer.sin_addr.s_addr), ntohs(peer.sin_port)});
    return trace.peers.size() - 1;
}

void window() {
    uint64_t now = precise_tsc();
    after = UINT64_MAX;
    auto ticks = [](uint64_t ms) { return uint64_t((__uint128_t(ms) * trace.hz + 999) / 1000); };
    trace.start = now + ticks(delay_ms);
    trace.stop = now + ticks(delay_ms + window_ms);
    __atomic_store_n(&capture->deadline, trace.stop, __ATOMIC_RELAXED);
}

// Fresh mappings are zeroed. A nonzero poll publishes the burst and its frames.
template <size_t N>
static size_t burst_count(const Burst (&bursts)[N]) {
    size_t n = 0;
    while (n < N && __atomic_load_n(&bursts[n].poll, __ATOMIC_ACQUIRE))
        ++n;
    return n;
}

int finish(int status) {
    if (!next || status)
        return status;
    // The packet owner can keep appending. Only the published RX prefix
    // reaching stop guarantees the final clock sample is complete.
    size_t nrx = burst_count(capture->rx);
    size_t ntx = burst_count(capture->tx);
    if (nrx && capture->rx[nrx - 1].poll >= trace.stop)
        trace.last = capture->last;
    if (!trace.stop || trace.last.tsc < trace.stop)
        errx(1, "ethdev recording ended before the scoring window completed");

    timespec wall;
    uint64_t before = precise_tsc();
    if (clock_gettime(CLOCK_REALTIME, &wall))
        err(1, "clock_gettime(CLOCK_REALTIME)");
    uint64_t mid = before + (precise_tsc() - before) / 2;
    auto unix_ns = [&](uint64_t tsc) {
        return uint64_t(wall.tv_sec) * 1000000000 + wall.tv_nsec
             - uint64_t(__uint128_t(mid - tsc) * 1000000000 / trace.hz);
    };
    fprintf(stderr, "ethdev scored window tsc=[%" PRIu64 ",%" PRIu64 ") hz=%" PRIu64
            " unix_ns=[%" PRIu64 ",%" PRIu64 ")\n",
            trace.start, trace.stop, trace.hz, unix_ns(trace.start), unix_ns(trace.stop));

    trace.requests.resize(next - trace.requests.data());
    FILE* csv = fopen(out_path, "w");
    if (!csv)
        err(1, "%s", out_path);
    report(trace, {capture->frames, capture->rx, nrx, capture->sent, capture->tx, ntx}, csv);
    bool failed = ferror(csv);
    if (fclose(csv) || failed)
        err(1, "writing %s", out_path);
    return 0;
}

} // namespace ethdev
