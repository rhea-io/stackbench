// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// When threadinfo::hard_rcu_quiesce frees old values, for the latency and ntcp mark-set recorders (record.hh). Apart
// from it because kvthread.cc is also in programs that know no recorder: there threadinfo_freed stays null.
#pragma once

#if !defined(MASSTREE_LATENCY_RECORD) && !defined(MASSTREE_NTCP_EXTRA_MARKS)
#define RECORD_FREEING
#define RECORD_FREEING_BEGINS()
#else

#include <stdint.h>
#include <x86intrin.h>

inline void (*threadinfo_freed)(uint64_t begin, uint64_t end) = nullptr;

// Tells of the stretch from begins() to the end of its scope; of none without begins().
struct record_freeing {
    uint64_t begin = 0;
    void begins() {
        if (threadinfo_freed)
            begin = __rdtsc();
    }
    ~record_freeing() {
        if (begin)
            threadinfo_freed(begin, __rdtsc());
    }
};

#define RECORD_FREEING record_freeing freeing;
#define RECORD_FREEING_BEGINS() freeing.begins()

#endif
