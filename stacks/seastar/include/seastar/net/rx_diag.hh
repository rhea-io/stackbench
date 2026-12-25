/*
 * This file is open source software, licensed to you under the terms
 * of the Apache License, Version 2.0 (the "License").  See the NOTICE file
 * distributed with this work for additional information regarding copyright
 * ownership.  You may not use this file except in compliance with the License.
 *
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

#pragma once

// Seastar_RX_DIAG: did the shard stop receiving before the card's ring lost
// its first frame, and what did it do meanwhile? Each shard records in memory
// of its own, taken at the start and of a fixed size; report() prints it once,
// when the shard's worker has ended. No lock and no allocation. The only system
// calls read the thread's CPU time: at a poll that found the ring empty, at
// most every 20 ms, and after 0.5 ms or more without a poll.
//
// The card's own count of lost frames is a command to its firmware, so it is
// taken only where the stack reads it anyway, every 2 s. The time of a loss
// comes from the data: a lost frame shows as a segment beyond a gap.
#ifdef SEASTAR_RX_DIAG

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <x86intrin.h>

namespace seastar::net {

class rx_diag {
public:
    // What the thread is doing. rx, merge, tx and stats are the reactor's too:
    // the stack's input, its copy of data beyond a gap, its output, and the
    // timer that reads the port's statistics.
    enum part : uint32_t { app, write, read, reactor, rx, merge, tx, stats, nr_parts };

    static constexpr unsigned burst_size = 32;
    static constexpr unsigned nr_bins = 8;       // of times without a poll, from 0.1 ms on
    static constexpr unsigned nr_rows = 6000;    // 100 ms each, those with frames
    static constexpr unsigned nr_gaps = 4096;
    static constexpr unsigned nr_reads = 1024;   // of the port's statistics
    static constexpr unsigned nr_losses = 256;
    static constexpr unsigned nr_flights = 8;
    static constexpr unsigned flight_polls = 2048;
    static constexpr unsigned flight_after = 512; // of them after the loss

    static rx_diag& local() noexcept;
    // Prints what this shard recorded to stderr.
    static void report() noexcept;

    void attach(uint16_t port, uint16_t queue) noexcept {
        _port = port;
        _queue = queue;
        _attached = true;
    }

    part enter(part next) noexcept {
        mark(_part);
        return std::exchange(_part, next);
    }
    // The time since the last mark was <done>'s.
    void mark(part done) noexcept {
        uint64_t now = __rdtsc();
        _spent[done] += now - _since;
        _since = now;
    }

    void wrote(size_t bytes) noexcept {
        _io.writes++;
        _io.write_bytes += bytes;
    }
    void did_read(size_t bytes) noexcept {
        _io.reads++;
        _io.read_bytes += bytes;
    }

    // Around each read of the card's queue and what the stack does with it.
    void poll_begin() noexcept {
        mark(_part);
        _part = rx;
        uint64_t gap = _since - _poll;
        _poll = _since;
        _was_long = gap > _long;
        if (_was_long) [[unlikely]] {
            long_gap(gap);
        }
        for (unsigned i = 0; i < nr_parts; ++i) {
            _total[i] += _spent[i];
            _spent[i] = 0;
        }
        _io_at_poll = _io;
    }
    void poll_end(unsigned frames) noexcept {
        if (frames) {
            mark(rx);
        }
        _part = reactor;
        _burst[frames]++;
        if (frames == burst_size) {
            if (!_run_polls++) {
                _run_begin = _poll;
            }
        } else if (_run_polls) {
            end_run();
        }
        auto& last = _flight[_flying].polls[(_pos - 1) % flight_polls];
        if (!frames && !last.frames && !_was_long && last.part == nr_parts && last.empty < UINT16_MAX) {
            last.at = uint32_t(_poll >> 4);
            last.empty++;
        } else {
            auto& p = _flight[_flying].polls[_pos++ % flight_polls];
            p.at = uint32_t(_poll >> 4);
            p.empty = 0;
            p.frames = frames;
            p.part = _was_long ? _long_part : uint8_t(nr_parts);
            if (_landing && !--_landing) [[unlikely]] {
                land();
            }
        }
        if (_poll >= _row_end) [[unlikely]] {
            end_row();
        }
        if (!frames && _poll >= _cpu_due) [[unlikely]] {
            _cpu = cpu_now();
            _cpu_due = _poll + _cpu_every;
        }
    }

    // A segment <distance> bytes beyond the next one expected.
    void beyond_gap(uint16_t peer_port, uint32_t distance, uint32_t len) noexcept;
    void timed_out() noexcept { first(_first_timeout), _timeouts++; }
    void fast_retransmit() noexcept { first(_first_fast), _fast++; }
    void resent() noexcept { first(_first_resent), _resent++; }
    // The statistics' timer has read the port's, from <begin> on.
    void read_stats(uint64_t begin, uint64_t missed) noexcept;

private:
    struct io {
        uint64_t writes, write_bytes, reads, read_bytes;
    };
    struct cpu {
        uint64_t at;
        int64_t ns;
        long slept, preempted, minor, major;
    };
    struct gap {
        uint64_t end, ticks, spent[nr_parts];
        io did;
        int waiting;          // frames in the ring when it ended; < 0: not asked
        int64_t off, window;  // ns not running, of so many before its end; window 0: not asked
        long slept, preempted, minor, major;
    };
    struct run {
        uint64_t begin, ticks, polls;
    };
    struct row {
        uint64_t begin, end;
        // since the start
        uint64_t frames, polls, empty, full, gaps[nr_bins], total[nr_parts];
        io did;
        uint64_t beyond, beyond_bytes, timeouts, fast, resent;
        // in this row
        uint64_t farthest;
        gap longest;
        run backlog;
    };
    struct loss {
        uint64_t at, frames, segments;
        uint32_t distance;
        uint16_t peer_port;
        int16_t flight;
    };
    struct stats_read {
        uint64_t begin, ticks, missed;
    };
    struct polled {
        uint32_t at;       // tsc / 16
        uint16_t empty;    // more empty polls before it, right after another
        uint8_t frames;
        uint8_t part;      // what took longest before it, after a long gap
    };
    struct flight {
        polled polls[flight_polls];
        uint64_t end, at, frames;
    };

    rx_diag() noexcept;
    void long_gap(uint64_t ticks) noexcept;
    void end_run() noexcept;
    void end_row() noexcept;
    void land() noexcept;
    void print() noexcept;
    uint64_t frames() const noexcept;
    static cpu cpu_now() noexcept;
    static void first(uint64_t& at) noexcept {
        if (!at) {
            at = __rdtsc();
        }
    }

    // Each poll's.
    alignas(64) uint64_t _spent[nr_parts] = {};
    uint64_t _total[nr_parts] = {};
    io _io = {}, _io_at_poll = {};
    uint64_t _since, _poll, _long, _row_end, _cpu_due, _cpu_every;
    uint64_t _run_begin = 0, _run_polls = 0;
    uint64_t _pos = 1;
    part _part = reactor;
    uint32_t _flying = 0, _landing = 0;
    uint8_t _long_part = nr_parts;
    bool _was_long = false;
    alignas(64) uint64_t _burst[burst_size + 1] = {};

    // The rest, seldom.
    uint64_t _begin, _hz, _half_ms, _row_ticks;
    int64_t _begin_unix;
    cpu _cpu;
    uint64_t _bins[nr_bins], _gaps_in[nr_bins] = {}, _runs[16] = {};
    uint64_t _beyond = 0, _beyond_bytes = 0, _last_beyond = 0;
    uint64_t _timeouts = 0, _fast = 0, _resent = 0;
    uint64_t _first_timeout = 0, _first_fast = 0, _first_resent = 0;
    uint64_t _nr_rows = 0, _nr_gaps = 0, _nr_losses = 0, _nr_reads = 0;
    uint16_t _port = 0, _queue = 0;
    bool _attached = false;
    row _row = {};
    row _rows[nr_rows] = {};
    gap _gap[nr_gaps] = {};
    loss _losses[nr_losses] = {};
    stats_read _reads[nr_reads] = {};
    flight _flight[nr_flights + 1] = {}; // the last one when all others have landed
};

// The rest of a scope is <part>'s, then the part before goes on, or <after>.
class rx_diag_scope {
    rx_diag& _diag;
    rx_diag::part _after;
public:
    rx_diag_scope(rx_diag& diag, rx_diag::part part) noexcept
        : _diag(diag), _after(diag.enter(part)) {}
    rx_diag_scope(rx_diag& diag, rx_diag::part part, rx_diag::part after) noexcept
        : _diag(diag), _after(after) { diag.enter(part); }
    ~rx_diag_scope() { _diag.enter(_after); }
    rx_diag_scope(const rx_diag_scope&) = delete;
    void operator=(const rx_diag_scope&) = delete;
};

}

#endif
