// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_record.h"
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

static constexpr size_t bytes = 6ULL << 30;
static constexpr uint64_t second = 1000000000;
static uint64_t* events;
uint64_t sb_check_at = 100000;
bool sb_rx_metadata;
volatile uint64_t *sb_cursor, *sb_limit;

static uint64_t start_ns, switch_ns, stop_ns;
static size_t first_words, second_words;

int sb_record_start() {
    void* memory = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        warn("ethdev floor: mmap");
        return 1;
    }
    memset(memory, 0, bytes); // First touch on the owner before listening.
    events = static_cast<uint64_t*>(memory);
    sb_limit = events + bytes / sizeof(*events);
    return 0;
}

static uint64_t now_ns(clockid_t clock) {
    timespec ts;
    if (clock_gettime(clock, &ts))
        err(1, "ethdev floor: clock_gettime");
    return ts.tv_sec * second + ts.tv_nsec;
}

void sb_record_window(uint64_t served) {
    static uint64_t deadline;
    sb_check_at = served + 256;
    uint64_t now = now_ns(CLOCK_MONOTONIC);
    if (!deadline) {
        deadline = now + 10 * second;
        sb_record_prepare_rx();
    } else if (now >= deadline) {
        if (!start_ns) {
            start_ns = now;
            sb_cursor = events;
            deadline = now + 14 * second;
        } else if (!switch_ns) {
            switch_ns = now;
            first_words = sb_cursor - events;
            sb_rx_metadata = true;
            deadline = start_ns + 28 * second;
        } else {
            stop_ns = now;
            second_words = sb_cursor - events - first_words;
            sb_cursor = nullptr;
            sb_rx_metadata = false;
            sb_check_at = UINT64_MAX;
        }
    }
}

int sb_record_finish() {
    int status = 0;
    if (!stop_ns) {
        warnx("ethdev floor: stopped before both recording windows ended");
        status = 1;
    } else {
        uint64_t before = now_ns(CLOCK_MONOTONIC);
        uint64_t realtime = now_ns(CLOCK_REALTIME);
        uint64_t after = now_ns(CLOCK_MONOTONIC);
        fprintf(stderr, "ETHDEV_FLOOR_WINDOWS start_monotonic_ns=%lu switch_monotonic_ns=%lu stop_monotonic_ns=%lu"
                " finish_monotonic_before_ns=%lu finish_realtime_ns=%lu finish_monotonic_after_ns=%lu"
                " phase1_bytes=%zu phase2_bytes=%zu\n",
                start_ns, switch_ns, stop_ns, before, realtime, after,
                first_words * sizeof(*events), second_words * sizeof(*events));
    }
    if (events && munmap(events, bytes)) {
        warn("ethdev floor: munmap");
        status = 1;
    }
    return status;
}
