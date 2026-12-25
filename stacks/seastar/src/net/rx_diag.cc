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

#include <seastar/net/rx_diag.hh>

#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <dlfcn.h>
#include <iterator>
#include <new>
#include <sys/mman.h>
#include <sys/resource.h>

#include <rte_cycles.h>
#include <rte_ethdev.h>

namespace seastar::net {

static int64_t nanoseconds(clockid_t clock) noexcept {
    timespec t;
    clock_gettime(clock, &t);
    return t.tv_sec * 1000000000ll + t.tv_nsec;
}

rx_diag& rx_diag::local() noexcept {
    static thread_local rx_diag* mine = nullptr;
    if (!mine) {
        // Its pages are there before the first frame is.
        void* p = mmap(nullptr, sizeof(rx_diag), PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
        if (p == MAP_FAILED) {
            perror("rx_diag: mmap");
            abort();
        }
        mine = new (p) rx_diag;
    }
    return *mine;
}

rx_diag::rx_diag() noexcept {
    _hz = rte_get_tsc_hz();
    uint64_t ms = _hz / 1000;
    _long = ms / 10;
    _half_ms = ms / 2;
    _row_ticks = 100 * ms;
    _cpu_every = 20 * ms;
    uint64_t bins[nr_bins] = {ms / 10, ms / 5, ms / 2, ms, 2 * ms, 5 * ms, 10 * ms, 100 * ms};
    std::copy(bins, bins + nr_bins, _bins);
    _begin_unix = nanoseconds(CLOCK_REALTIME);
    _begin = _since = _poll = __rdtsc();
    _cpu = cpu_now();
    _cpu_due = _begin + _cpu_every;
    _row.begin = _begin;
    _row_end = _begin + _row_ticks;
}

rx_diag::cpu rx_diag::cpu_now() noexcept {
    rusage u;
    getrusage(RUSAGE_THREAD, &u);
    cpu c;
    c.ns = nanoseconds(CLOCK_THREAD_CPUTIME_ID);
    c.at = __rdtsc();
    c.slept = u.ru_nvcsw;
    c.preempted = u.ru_nivcsw;
    c.minor = u.ru_minflt;
    c.major = u.ru_majflt;
    return c;
}

uint64_t rx_diag::frames() const noexcept {
    uint64_t sum = 0;
    for (unsigned n = 1; n <= burst_size; ++n) {
        sum += n * _burst[n];
    }
    return sum;
}

void rx_diag::long_gap(uint64_t ticks) noexcept {
    _long_part = uint8_t(std::max_element(_spent, _spent + nr_parts) - _spent);
    unsigned bin = 0;
    while (bin + 1 < nr_bins && ticks >= _bins[bin + 1]) {
        ++bin;
    }
    _gaps_in[bin]++;
    if (!_io.reads || (ticks < _half_ms && ticks <= _row.longest.ticks)) {
        return; // Before the first client the server only starts.
    }
    gap g = {};
    g.end = _poll;
    g.ticks = ticks;
    std::copy(_spent, _spent + nr_parts, g.spent);
    g.did = {_io.writes - _io_at_poll.writes, _io.write_bytes - _io_at_poll.write_bytes,
             _io.reads - _io_at_poll.reads, _io.read_bytes - _io_at_poll.read_bytes};
    g.waiting = -1;
    if (ticks >= _half_ms) {
        // The ring's completions, in memory: no register and no command.
        g.waiting = rte_eth_rx_queue_count(_port, _queue);
        cpu now = cpu_now();
        g.window = int64_t(double(now.at - _cpu.at) * 1e9 / _hz);
        g.off = g.window - (now.ns - _cpu.ns);
        g.slept = now.slept - _cpu.slept;
        g.preempted = now.preempted - _cpu.preempted;
        g.minor = now.minor - _cpu.minor;
        g.major = now.major - _cpu.major;
        _cpu = now;
        _cpu_due = now.at + _cpu_every;
        if (_nr_gaps++ < nr_gaps) {
            _gap[_nr_gaps - 1] = g;
        }
    }
    if (ticks > _row.longest.ticks) {
        _row.longest = g;
    }
}

void rx_diag::end_run() noexcept {
    _runs[std::min<unsigned>(std::bit_width(_run_polls), std::size(_runs) - 1)]++;
    if (_run_polls > _row.backlog.polls) {
        _row.backlog = {_run_begin, _poll - _run_begin, _run_polls};
    }
    _run_polls = 0;
}

void rx_diag::end_row() noexcept {
    // A backlog longer than its row shows in each of them.
    if (_run_polls > _row.backlog.polls) {
        _row.backlog = {_run_begin, _poll - _run_begin, _run_polls};
    }
    uint64_t before = _nr_rows ? _rows[std::min<uint64_t>(_nr_rows, nr_rows) - 1].frames : 0;
    _row.frames = frames();
    if (_row.frames != before) {
        _row.end = _poll;
        _row.empty = _burst[0];
        _row.full = _burst[burst_size];
        _row.polls = 0;
        for (auto n : _burst) {
            _row.polls += n;
        }
        std::copy(_gaps_in, _gaps_in + nr_bins, _row.gaps);
        std::copy(_total, _total + nr_parts, _row.total);
        _row.did = _io;
        _row.beyond = _beyond;
        _row.beyond_bytes = _beyond_bytes;
        _row.timeouts = _timeouts;
        _row.fast = _fast;
        _row.resent = _resent;
        if (_nr_rows++ < nr_rows) {
            _rows[_nr_rows - 1] = _row;
        }
    }
    _row = {};
    _row.begin = _poll;
    _row_end = _poll + _row_ticks;
}

void rx_diag::land() noexcept {
    auto& f = _flight[_flying++];
    f.end = _pos;
    f.at = _poll;
    f.frames = frames();
    _pos = 1;
}

void rx_diag::beyond_gap(uint16_t peer_port, uint32_t distance, uint32_t len) noexcept {
    uint64_t now = __rdtsc();
    if (!_beyond || now - _last_beyond > _row_ticks) {
        if (_nr_losses++ < nr_losses) {
            auto& l = _losses[_nr_losses - 1];
            l = {now, frames(), _beyond, distance, peer_port, -1};
            if (_flying < nr_flights && !_landing) {
                l.flight = int16_t(_flying);
                _landing = flight_after;
            }
        }
    }
    _last_beyond = now;
    _beyond++;
    _beyond_bytes += len;
    _row.farthest = std::max<uint64_t>(_row.farthest, distance);
}

void rx_diag::read_stats(uint64_t begin, uint64_t missed) noexcept {
    if (_nr_reads++ < nr_reads) {
        _reads[_nr_reads - 1] = {begin, __rdtsc() - begin, missed};
    }
}

void rx_diag::report() noexcept {
    local().print();
}

void rx_diag::print() noexcept {
    if (!_attached) {
        return;
    }
    end_row();
    if (_landing) {
        land();
    }
    uint64_t end = __rdtsc();
    int64_t end_unix = nanoseconds(CLOCK_REALTIME);
    // Times are us since the start by the wall clock, durations us.
    double tick = double(end_unix - _begin_unix) / 1e3 / double(end - _begin);
    auto at = [&] (uint64_t t) { return t ? double(int64_t(t - _begin)) * tick : -1.0; };
    auto us = [&] (uint64_t t) { return double(t) * tick; };

    char* text = nullptr;
    size_t size = 0;
    FILE* f = open_memstream(&text, &size);
    if (!f) {
        perror("rx_diag: open_memstream");
        return;
    }
    // 1: the port's count of lost frames is the card's; 0: it isn't, and reads 0.
    auto measured = reinterpret_cast<int (*)(uint16_t)>(
            dlsym(RTLD_DEFAULT, "rte_pmd_mlx5_out_of_buffer_measured"));
    rte_eth_stats port = {};
    rte_eth_rxq_info ring = {};
    int read = rte_eth_stats_get(_port, &port);
    int asked = rte_eth_rx_queue_info_get(_port, _queue, &ring);
    fprintf(f, "rxdiag 1 begin_unix_ns=%" PRId64 " seconds=%.6f tsc_hz=%" PRIu64 " ring=%d missed_measured=%d missed=%" PRId64 "\n",
            _begin_unix, double(end_unix - _begin_unix) / 1e9, _hz, asked ? -1 : int(ring.nb_desc),
            measured ? measured(_port) : -1, read ? int64_t(-1) : int64_t(port.imissed));
    fprintf(f, "rxdiag parts app write read reactor rx merge tx stats\n");
    fprintf(f, "rxdiag bursts");
    for (auto n : _burst) {
        fprintf(f, " %" PRIu64, n);
    }
    fprintf(f, "\nrxdiag backlogs");
    for (auto n : _runs) {
        fprintf(f, " %" PRIu64, n);
    }
    fprintf(f, "\nrxdiag gaps");
    for (auto n : _gaps_in) {
        fprintf(f, " %" PRIu64, n);
    }
    fprintf(f, "\nrxdiag tcp beyond=%" PRIu64 " beyond_bytes=%" PRIu64 " timeouts=%" PRIu64 " first=%.1f fast=%" PRIu64 " first=%.1f"
            " resent=%" PRIu64 " first=%.1f\n", _beyond, _beyond_bytes, _timeouts, at(_first_timeout), _fast,
            at(_first_fast), _resent, at(_first_resent));
    fprintf(f, "rxdiag kept rows=%" PRIu64 "/%u gaps=%" PRIu64 "/%u losses=%" PRIu64 "/%u stats=%" PRIu64 "/%u\n",
            _nr_rows, nr_rows, _nr_gaps, nr_gaps, _nr_losses, nr_losses, _nr_reads, nr_reads);
    auto put_gap = [&] (const gap& g) {
        fprintf(f, " %.1f %.1f", at(g.end - g.ticks), us(g.ticks));
        for (auto t : g.spent) {
            fprintf(f, " %.1f", us(t));
        }
        fprintf(f, " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %d %.1f %.1f %ld %ld %ld %ld",
                g.did.writes, g.did.write_bytes, g.did.reads, g.did.read_bytes, g.waiting,
                g.off / 1e3, g.window / 1e3, g.slept, g.preempted, g.minor, g.major);
    };
    for (uint64_t i = 0; i < std::min<uint64_t>(_nr_gaps, nr_gaps); ++i) {
        fprintf(f, "rxdiag gap");
        put_gap(_gap[i]);
        fputc('\n', f);
    }
    for (uint64_t i = 0; i < std::min<uint64_t>(_nr_reads, nr_reads); ++i) {
        fprintf(f, "rxdiag stats %.1f %.1f %" PRIu64 "\n", at(_reads[i].begin), us(_reads[i].ticks), _reads[i].missed);
    }
    for (uint64_t i = 0; i < std::min<uint64_t>(_nr_losses, nr_losses); ++i) {
        auto& l = _losses[i];
        fprintf(f, "rxdiag loss %.1f %" PRIu64 " %" PRIu64 " %u %u %d\n", at(l.at), l.frames, l.segments, l.distance,
                l.peer_port, l.flight);
    }
    for (uint64_t i = 0; i < std::min<uint64_t>(_nr_rows, nr_rows); ++i) {
        auto& r = _rows[i];
        fprintf(f, "rxdiag row %.1f %.1f %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64, at(r.begin), us(r.end - r.begin),
                r.frames, r.polls, r.empty, r.full);
        for (auto n : r.gaps) {
            fprintf(f, " %" PRIu64, n);
        }
        for (auto t : r.total) {
            fprintf(f, " %.0f", us(t));
        }
        fprintf(f, " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64,
                r.did.writes, r.did.write_bytes, r.did.reads, r.did.read_bytes, r.beyond, r.beyond_bytes, r.timeouts,
                r.fast, r.resent, r.farthest);
        fprintf(f, " %.1f %.1f %" PRIu64, at(r.backlog.begin), us(r.backlog.ticks), r.backlog.polls * burst_size);
        put_gap(r.longest);
        fputc('\n', f);
    }
    // Backwards from its last poll, for `at` holds 32 bits: us before that one,
    // frames[+empty polls before it][what took longest before it].
    for (unsigned i = 0; i < _flying; ++i) {
        auto& t = _flight[i];
        uint64_t count = std::min<uint64_t>(t.end - 1, flight_polls), before = 0;
        fprintf(f, "rxdiag flight %u %.1f %" PRIu64 " %" PRIu64, i, at(t.at), t.frames, count);
        for (uint64_t k = 1; k <= count; ++k) {
            auto& p = t.polls[(t.end - k) % flight_polls];
            uint32_t step = uint32_t((t.at >> 4) - before) - p.at;
            before += step;
            fprintf(f, " %.1f:%u", us(before << 4), p.frames);
            if (p.empty) {
                fprintf(f, "+%u", p.empty);
            }
            if (p.part < nr_parts) {
                fputc("awrRimts"[p.part], f);
            }
        }
        fputc('\n', f);
    }
    fprintf(f, "rxdiag end\n");
    if (fclose(f) == 0) {
        fflush(stdout);
        fwrite(text, 1, size, stderr);
        fflush(stderr);
    }
    free(text);
}

}
