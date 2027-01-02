/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#ifndef SB_SNIFFER_CAPTURE_HH
#define SB_SNIFFER_CAPTURE_HH

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <err.h>
#include <fcntl.h>
#include <span>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include "../record/linux_record.h"

struct Endpoint { uint8_t ip[4]; uint16_t port, reserved; };
struct Sniff {
    char magic[8];
    uint64_t pairs, records, khz, port, errors, drops;
};
struct Pair { int64_t tsc; uint64_t nic, window; };
struct Frame {
    uint64_t stamp : 48, length : 16;
    uint32_t seq;
    uint16_t port;
    uint8_t client, flags;
};
enum { SENT = 1, SYN = 2, OTHER = 8, NEITHER = 16 };
static_assert(sizeof(Endpoint) == 8 && sizeof(Sniff) == 56 && sizeof(Pair) == 24
              && sizeof(Frame) == 16 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__);

struct Input {
    const char* name;
    const char* data;
    size_t left;
    explicit Input(const char* path) : name(path) {
        int fd = open(path, O_RDONLY);
        if (fd < 0) err(1, "%s", path);
        off_t n = lseek(fd, 0, SEEK_END);
        if (n <= 0) errx(1, "cannot size %s", path);
        left = n;
        data = static_cast<const char*>(mmap(nullptr, left, PROT_READ, MAP_PRIVATE, fd, 0));
        if (data == MAP_FAILED) err(1, "mapping %s", path);
        close(fd);
    }
    template<class T> std::span<const T> take(size_t n) {
        if (n > left / sizeof(T)) errx(1, "truncated %s", name);
        auto first = reinterpret_cast<const T*>(data);
        data += n * sizeof(T);
        left -= n * sizeof(T);
        return {first, n};
    }
};

template<class T> T number(const char* text) {
    T n;
    auto end = text + strlen(text);
    auto r = std::from_chars(text, end, n);
    if (r.ec != std::errc{} || r.ptr != end) errx(1, "invalid number: %s", text);
    return n;
}

struct Range { int64_t first, end; };
// Add r to sorted disjoint ranges and join those it touches. Returns the end of the joined range.
inline int64_t join(std::vector<Range>& ranges, Range r) {
    auto after = ranges.end();
    while (after != ranges.begin() && after[-1].first > r.end) --after;
    auto from = after;
    while (from != ranges.begin() && from[-1].end >= r.first) {
        --from;
        r = {std::min(r.first, from->first), std::max(r.end, from->end)};
    }
    ranges.insert(ranges.erase(from, after), r);
    return r.end;
}
// What is left of the ranges outside the cuts. Both are sorted and disjoint.
inline std::vector<Range> without(std::span<const Range> ranges, std::span<const Range> cuts) {
    std::vector<Range> left;
    auto cut = cuts.begin();
    for (Range r : ranges) {
        while (cut != cuts.end() && cut->end <= r.first) ++cut;
        for (auto c = cut; c != cuts.end() && c->first < r.end; ++c) {
            if (c->first > r.first) left.push_back({r.first, c->first});
            r.first = c->end;
        }
        if (r.first < r.end) left.push_back(r);
    }
    return left;
}
// How much of r the ranges cover: 0 nothing, 1 a part, 2 all.
inline unsigned cover(const std::vector<Range>& ranges, Range r) {
    auto it = std::ranges::upper_bound(ranges, r.first, {}, &Range::end);
    if (it == ranges.end() || it->first >= r.end) return 0;
    return it->first <= r.first && it->end >= r.end ? 2 : 1;
}

// Likely stops of the whole machine: of each sniffer poll gap the longest stretch without an owner
// mark, if longer than `least`. In the rest of the gap the sniffer's CPU alone stood still.
struct Stops {
    std::span<const Range> gaps; // TSC
    int64_t least, longest = least;
    Range marks{INT64_MAX, INT64_MAX}; // First and latest. No stretch begins before the first.
    size_t gap = 0;
    std::vector<Range> kept{};

    void mark(int64_t time) {
        for (; gap < gaps.size(); ++gap) {
            Range r{std::max(gaps[gap].first, marks.end), std::min(gaps[gap].end, time)};
            if (r.end - r.first > longest) {
                if (longest > least) kept.pop_back(); // A shorter one of this gap
                kept.push_back(r);
                longest = r.end - r.first;
            }
            if (gaps[gap].end > time) break;
            longest = least;
        }
        marks = {std::min(marks.first, time), time};
    }
    size_t candidates() const {
        return std::ranges::count_if(gaps, [&](const Range& g) {
            return std::min(g.end, marks.end) - std::max(g.first, marks.first) > least;
        });
    }
};

struct Edge { int64_t end, nic, poll; }; // When the bytes up to `end` were first complete. A later copy never moves it.
struct Stream {
    bool syn = false;
    uint32_t base = 0;
    int64_t bytes = 0;
    std::vector<Range> seen, repeated; // Wire bytes from ISN + 1. Repeated ones were in more than one frame.
    std::vector<Edge> edges;
    size_t cursor = 0;

    void receive(const Frame& f, int64_t nic, int64_t poll) {
        if (f.flags & SYN) {
            if (syn && base != f.seq + 1) errx(1, "reused TCP peer with a different ISN");
            base = f.seq + 1;
            syn = true;
        }
        if (!f.length || !syn) return;
        // Lift the 32-bit sequence around the highest byte seen, even across wrap.
        int64_t high = seen.empty() ? 0 : seen.back().end;
        int64_t first = high + int32_t(f.seq + bool(f.flags & SYN) - base - uint32_t(high));
        int64_t end = first + f.length;
        first = std::max<int64_t>(first, 0);
        int64_t fresh = first; // First byte no earlier frame had
        auto r = std::ranges::upper_bound(seen, first, {}, &Range::end);
        for (; r != seen.end() && r->first < end; ++r) {
            join(repeated, {std::max(first, r->first), std::min(end, r->end)});
            if (r->first <= fresh) fresh = r->end;
        }
        if (fresh >= end) return;
        int64_t joined = join(seen, {first, end});
        // The frame filling a hole makes the waiting bytes available at once. Bytes behind
        // another hole keep their own arrival unless a frame fills that one too.
        auto waiting = edges.end();
        while (waiting != edges.begin() && waiting[-1].end > fresh) --waiting;
        auto rest = std::find_if(waiting, edges.end(), [&](const Edge& e) { return e.end > joined; });
        edges.insert(edges.erase(waiting, rest), Edge{joined, nic, poll});
    }
    // Only for a byte that was seen. The last edge ends at the highest one.
    const Edge& through(int64_t end) {
        while (edges[cursor].end < end) ++cursor;
        return edges[cursor];
    }
};

// The NIC's clock and the TSC, on the line between the two pairs around a time.
struct Clock {
    static constexpr uint64_t wrap = uint64_t(1) << 48;
    std::span<const Pair> pairs;
    size_t pair = 0;

    explicit Clock(std::span<const Pair> pairs) : pairs(pairs) {
        if (pairs.size() < 2 || pairs.back().nic - pairs.front().nic >= wrap)
            errx(1, "missing or ambiguous clock range");
        for (size_t j = 1; j < pairs.size(); ++j)
            if (pairs[j].nic <= pairs[j - 1].nic || pairs[j].tsc <= pairs[j - 1].tsc)
                errx(1, "non-increasing clock pair %zu", j);
    }
    // Ticks since the first pair.
    uint64_t nic(const Frame& f) const {
        uint64_t nic = (f.stamp - pairs.front().nic) & (wrap - 1);
        if (nic > pairs.back().nic - pairs.front().nic) errx(1, "frame outside NIC clock interval");
        return nic;
    }
    int64_t tsc(uint64_t nic) {
        nic += pairs.front().nic;
        while (nic < pairs[pair].nic) --pair;
        while (nic > pairs[pair + 1].nic) ++pair;
        const auto& a = pairs[pair];
        const auto& b = pairs[pair + 1];
        return a.tsc + int64_t(double(nic - a.nic) * (b.tsc - a.tsc) / (b.nic - a.nic));
    }
};

// Stream T of stackbench-linux-record without a port: when the application's thread did not have its CPU.
struct Taken {
    int64_t first = INT64_MIN, end = INT64_MAX; // TSC, of the recording
    std::vector<Range> ranges{}; // TSC, joined and only between the first and the last event
};
inline Taken taken(const char* path, Range events) {
    Input in(path);
    std::vector<Pair> pairs; // CLOCK_MONOTONIC in place of the NIC's clock
    std::vector<std::span<const lr_taken>> blocks;
    const lr_counters* c = nullptr;
    size_t pieces = 0;
    while (in.left) {
        const auto& b = in.take<lr_block>(1).front();
        if (c) errx(1, "%s goes on after its counters", path);
        if (b.tag == 'K' && b.bytes == sizeof(lr_clock)) {
            const auto& k = in.take<lr_clock>(1).front();
            uint64_t width = k.tsc_after - k.tsc_before;
            pairs.push_back({int64_t(k.tsc_before + width / 2), k.ns, width});
        } else if (b.tag == 'T' && b.bytes % sizeof(lr_taken) == 0) {
            blocks.push_back(in.take<lr_taken>(b.bytes / sizeof(lr_taken)));
            pieces += blocks.back().size();
        } else if (b.tag == 'C' && b.bytes == sizeof(lr_counters)) c = &in.take<lr_counters>(1).front();
        else errx(1, "unexpected block %u of %u bytes in %s", b.tag, b.bytes, path);
    }
    if (!c) errx(1, "%s is incomplete: it has no counters", path);
    // The loader adds the last piece itself if another thread has the CPU at the end.
    if (c->cpu.lost || c->cpu.too_deep || c->cpu.head != c->cpu.tail
        || pieces != c->cpu.head + (c->cpu.running != c->tid))
        errx(1, "incomplete T: pieces=%zu written=%llu read=%llu lost=%llu too_deep=%u",
             pieces, c->cpu.head, c->cpu.tail, c->cpu.lost, c->cpu.too_deep);
    Clock clock(pairs);
    if (c->begin < pairs.front().nic || c->end > pairs.back().nic) errx(1, "T outside its clock pairs");
    auto tsc = [&](uint64_t ns) { return clock.tsc(ns - pairs.front().nic); };
    Taken t{tsc(c->begin), tsc(c->end)};
    for (auto block : blocks)
        for (const auto& p : block) {
            if (p.begin < c->begin || p.begin > p.end || p.end > c->end) errx(1, "T piece outside its recording");
            Range r{std::max(tsc(p.begin), events.first), std::min(tsc(p.end), events.end)};
            // Pieces are in the order of their ends, so an outer one joins those inside it at the back.
            if (r.first < r.end) join(t.ranges, r);
        }
    fprintf(stderr, "taken_tid=%u taken_cpu=%u taken_pieces=%zu taken_ranges=%zu taken_tsc=[%ld,%ld) "
            "taken_clock_width_max_tsc=%lu\n", c->tid, c->server_cpu, pieces, t.ranges.size(), t.first, t.end,
            std::ranges::max(pairs, {}, &Pair::window).window);
    return t;
}

#endif
