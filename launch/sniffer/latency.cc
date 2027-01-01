/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <err.h>
#include <fcntl.h>
#include <span>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "../record/linux_record.h"

namespace {
// SBMARKS v3 and SBSNIFF (nic_sniffer.c). Round kinds 1 (receive drives) and 2 (bursts) have one event stream, by the
// thread that also makes the calls. Kind 3 has bursts of another thread or process. Two full TSCs follow its peers, of
// the first burst and the first call. Then come its `rounds` bursts by time and the calls in order, `words` in all.
// These bursts have 44 bits of the TSC, in place of a kind and a slot. Start and stop are those of the calls. Bursts
// can come before or after. Kind 4 is of a stack that marks no bursts: `rounds` is 0, and after the peers come only the
// first call's full TSC and the calls.
struct Endpoint { uint8_t ip[4]; uint16_t port, reserved; };
struct Marks {
    char magic[8];
    uint32_t version, round_kind;
    int64_t hz, setup, start, start_ns, stop, stop_ns;
    uint64_t rounds, words;
    uint32_t slots, first_fd;
    Endpoint server; // Its reserved field tells the clock of reads: 0 at entry, 1 at return.

    bool external() const { return round_kind >= 3; } // The calls are without the drives and have a full TSC.
    bool driven() const { return round_kind != 4; }   // Has drives at all
    int64_t tsc(int64_t unix_ns) const {
        // First TSC tick at or after the boundary. Use both realtime samples.
        auto elapsed = (unix_ns - start_ns) * __int128(stop - start);
        return start + (elapsed + (stop_ns - start_ns - 1)) / (stop_ns - start_ns);
    }
};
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
static_assert(sizeof(Marks) == 96 && sizeof(Endpoint) == 8 && sizeof(Sniff) == 56 && sizeof(Pair) == 24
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

enum { ROUND, READ, WRITE };
// Lift the low 32 bits of the first drive to the time nearest to its first frame's arrival, but not
// before the recording. The stamp can precede the arrival, as a drive takes it before it polls.
int64_t anchor(uint64_t word, int64_t arrival, int64_t start) {
    int64_t t = arrival + int32_t(word - arrival);
    return t < start ? start + uint32_t(word - start) : t;
}
// From `first` on, each step is the shortest possible one. An idle time of a full wrap or more leaves
// all later events early by whole wraps, which main() checks against the arrivals.
template<class Visit> void events(const Marks& m, std::span<const uint64_t> words, int64_t first, Visit visit) {
    int64_t t = first, before = m.start;
    struct Service { int64_t time; unsigned frames; };
    std::vector<Service> held;
    for (uint64_t word : words) {
        unsigned kind = word >> 32 & 3, slot = word >> 34 & 1023, count = word >> 44;
        if (kind != ROUND) slot = (slot - m.first_fd) & 1023;
        if (kind > WRITE || !count || slot >= (kind == ROUND ? 1 : m.slots))
            errx(1, "invalid event kind %u slot %u count %u", kind, slot, count);
        // Nested services can precede the call with the earlier entry clock.
        // That entry still cannot precede the call before these services.
        int64_t step = uint32_t(word) - uint32_t(t);
        if (!held.empty() && kind != ROUND && int32_t(step) < 0 && t + int32_t(step) >= before)
            step = int32_t(step);
        int64_t time = t + step;
        if (time < m.start || time > m.stop) errx(1, "event outside the recording clock range");
        t = std::max(t, time);
        if (kind == ROUND) {
            held.push_back({time, count});
            continue;
        }
        // Hold services until the next call so gaps follow clock order. Keep ties in file order.
        auto next = held.begin();
        for (; next != held.end() && next->time <= time; ++next) visit(ROUND, 0, next->frames, next->time);
        visit(kind, slot, count, time);
        for (; next != held.end(); ++next) visit(ROUND, 0, next->frames, next->time);
        held.clear();
        before = t;
    }
    for (const auto& s : held) visit(ROUND, 0, s.frames, s.time);
}

struct Round { uint64_t end; int64_t time; };
constexpr uint64_t burst_tsc = (uint64_t(1) << 44) - 1; // A wrap is 2 hours at 2.4 GHz.
// The bursts of a stream of their own, from the first one's full TSC on by shortest steps as in events(). They have no
// known end, so only the arrivals can show a missing wrap.
std::vector<Round> bursts(std::span<const uint64_t> words, int64_t t) {
    std::vector<Round> rounds;
    rounds.reserve(words.size());
    uint64_t frames = 0;
    for (uint64_t word : words) {
        if (!(word >> 44)) errx(1, "burst %zu without frames", rounds.size());
        t += (word - t) & burst_tsc;
        rounds.push_back({frames += word >> 44, t});
    }
    return rounds;
}
struct Range { int64_t first, end; };
// Add r to sorted disjoint ranges and join those it touches. Returns the end of the joined range.
int64_t join(std::vector<Range>& ranges, Range r) {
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
std::vector<Range> without(std::span<const Range> ranges, std::span<const Range> cuts) {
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
unsigned cover(const std::vector<Range>& ranges, Range r) {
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
struct Held { int64_t end; double time; unsigned bytes; bool scored; };
struct Slot {
    Stream rx, tx;
    double begin = 0, visible = 0, taken = 0; // NIC ticks. Visible is without taken.
    bool scored = false;
    unsigned reads = 0, input = 0;
    unsigned carried = 0; // Input from before the latest read
    uint64_t ordinal = 0;
    std::deque<Held> held{}; // h2o: the reads with input not answered yet, by the RX byte each ends at
    unsigned turn = 0;       // h2o: scored replies since the latest reads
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
Taken taken(const char* path, Range events) {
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

// What the server's port takes besides its own MAC. DEFAULT leaves that to the round kind.
enum class Port { DEFAULT, PROMISCUOUS, ALLMULTICAST };

// Whether the server's queue got the frame too, ACKs, SYNs and other non-payload traffic included.
// SENT only means our source MAC, as the capture has no direction. A promiscuous port's count so includes
// any frame sent with another source MAC.
bool queued(const Frame& f, uint32_t round_kind, Port port) {
    if (port == Port::PROMISCUOUS) return !(f.flags & SENT);
    // Only OTHER frames keep the first byte of the destination MAC. Its low bit marks multicast and broadcast.
    if (port == Port::ALLMULTICAST)
        return !(f.flags & SENT) && (!(f.flags & NEITHER) || ((f.flags & OTHER) && (f.client & 1)));
    bool arp = (f.flags & OTHER) && f.port == 0x0806 && f.client == 0xff;
    // A burst's port also takes broadcast and IPv6 multicast. This is approximate: the sniffer keeps only the
    // first byte of the destination MAC, so any ff:* counts as broadcast and any IPv6 to 33:* as multicast.
    bool group = (f.flags & OTHER) && (f.client == 0xff || (f.client == 0x33 && f.port == 0x86dd));
    return !(f.flags & SENT)
        && (!(f.flags & NEITHER) || (round_kind == 1 && arp) || (round_kind >= 2 && group));
}

constexpr int64_t half = int64_t(1) << 31; // Of a TSC wrap, except for bursts of their own
struct Captured { uint64_t eligible = 0, far = 0; }; // Far: half a wrap of its drive's clock or more from the drive
// No drive is before `start`.
Captured capture(std::span<const Frame> frames, Clock& clock, const Marks& m, Port port, int64_t start,
                 std::span<const Endpoint> peers, std::span<Slot> slots, std::span<const Round> rounds) {
    std::unordered_map<unsigned, Slot*> by_peer;
    for (size_t i = 0; i < peers.size(); ++i) {
        unsigned key = peers[i].ip[3] * 65536u + ntohs(peers[i].port);
        if (!by_peer.emplace(key, &slots[i]).second) errx(1, "indistinguishable peer in slot %zu", i);
    }
    const int64_t limit = m.external() ? int64_t(1) << 43 : half;
    size_t round = 0;
    Captured n;
    for (const auto& f : frames) {
        uint64_t nic = clock.nic(f);
        // The thread that makes the calls of kinds 1 and 2 has its last poll before the stop.
        if (queued(f, m.round_kind, port) && (m.round_kind > 2 || clock.tsc(nic) <= m.stop)) {
            ++n.eligible;
            if (round < rounds.size() && n.eligible > rounds[round].end) ++round;
            // A frame can wait in the queue from before the start.
            if (round < rounds.size())
                n.far += std::abs(rounds[round].time - std::max(clock.tsc(nic), start)) >= limit;
        }
        if ((f.flags & (OTHER | NEITHER)) || (!(f.flags & SYN) && !f.length)) continue;
        auto it = by_peer.find(f.client * 65536u + f.port);
        if (it == by_peer.end()) errx(1, "no slot for peer .%u:%u", f.client, f.port);
        auto& stream = f.flags & SENT ? it->second->tx : it->second->rx;
        stream.receive(f, nic, round < rounds.size() ? rounds[round].time : 0);
    }
    return n;
}
// How many of the last calls may be early by whole wraps, when no drives are among them to compare with arrivals.
// A missing wrap makes all later calls early. A reply leaves after its write, so a write less than half a wrap before
// its reply left proves that none is missing up to there. Moves the slots' TX bytes and cursors.
size_t unplaced(const Marks& m, std::span<const uint64_t> calls, int64_t first, Clock& clock, std::span<Slot> slots) {
    size_t n = 0;
    events(m, calls, first, [&](unsigned kind, unsigned slot, unsigned bytes, int64_t time) {
        ++n;
        if (kind != WRITE) return;
        auto& tx = slots[slot].tx;
        int64_t from = tx.bytes;
        tx.bytes += bytes;
        if (cover(tx.seen, {from, tx.bytes}) == 2 && std::abs(clock.tsc(tx.through(tx.bytes).nic) - time) < half) n = 0;
    });
    return n;
}

// The requests around a percentile: all whose NIC-to-NIC time is in [low, high], ties with either end included.
struct Band {
    const char* name;
    size_t from, to; // Nearest ranks of low and high, per million matched requests
    double low = 0, high = 0; // ns
    size_t requests = 0;
};
struct Phase {
    std::vector<double> samples;
    long double sum = 0;
    long double around[2] = {}; // Sums over the requests of each band
    size_t negative = 0;
    void add(double value) {
        samples.push_back(value);
        sum += value;
        negative += value < 0;
    }
};
// Sorted disjoint stretches of NIC ticks.
struct Cuts {
    struct Cut { double begin, end; };
    std::vector<Cut> cuts{};
    size_t next = 0;
    // Their ticks between two NIC times, negative if `to` is the earlier one. So the parts
    // of an interval add up to the whole in any order.
    double within(double from, double to) {
        if (to < from) return -within(to, from);
        while (next && cuts[next - 1].end > from) --next;
        while (next < cuts.size() && cuts[next].end <= from) ++next;
        double sum = 0;
        for (size_t i = next; i < cuts.size() && cuts[i].begin < to; ++i)
            sum += std::min(cuts[i].end, to) - std::max(cuts[i].begin, from);
        return sum;
    }
};
struct Report {
    std::span<const Pair> clocks;
    size_t pair = 0;
    int64_t server_ticks = 0;
    double ns;
    bool split, gapped, recorded; // Recorded: with T
    bool http;       // h2o, whose requests are all alike and answered in order
    bool gets_first; // Order assumed in mixed groups: all GETs first or all REPLACEs first
    Cuts stops, taken; // Taken is T outside the stops.
    long double moved = 0; // ns of T from execution to preemption
    size_t requests = 0;
    size_t repeated_rx = 0, missing_rx = 0, repeated_tx = 0, missing_tx = 0; // One request can count in several
    size_t part_repeated_groups = 0, part_repeated_requests = 0; // Mixed: all in repeated_*, but not all need be hit
    size_t ambiguous_groups = 0, ambiguous_requests = 0; // Left out: mixed and partly missing
    size_t variable_groups = 0, variable_requests = 0;   // Scored: mixed and the order may change the times
    size_t batches = 0, shared = 0, mixed = 0, multi_read = 0;
    // Left out: answered by several writes. The marks have the bytes each write took, not those it offered. mtd also
    // writes when its output buffer is full, before it answers the rest, so the first write may not have offered all.
    size_t multi_write_groups = 0, multi_write_requests = 0;
    size_t large_groups = 0, affected = 0;
    Phase poll, queue, batch, execution, send, preemption, server;
    Band bands[2] = {{"p50", 495'000, 505'000}, {"p99", 989'000, 991'000}};
    double residual = 0;

    Report(std::span<const Pair> clocks, double ns, bool split, bool gapped, bool recorded, bool http, bool gets_first,
           std::span<const Range> kept, std::span<const Range> lost, size_t reads)
        : clocks(clocks), ns(ns), split(split), gapped(gapped), recorded(recorded), http(http), gets_first(gets_first) {
        for (const auto& r : kept) stops.cuts.push_back({ticks(r.first), ticks(r.end)});
        for (const auto& r : lost) taken.cuts.push_back({ticks(r.first), ticks(r.end)});
        for (Phase* p : {&poll, &queue, &batch, &execution, &send, &preemption, &server})
            if ((p != &poll || split) && (p != &preemption || gapped)) p->samples.reserve(reads);
    }
    const char* order() const { return http ? "in_order" : gets_first ? "get_first" : "replace_first"; }
    // Service and I/O marks can move backwards across a clock pair. Only these
    // marks need interpolation. Frame times stay in ticks since the first pair.
    double ticks(int64_t tsc) {
        if (tsc < clocks.front().tsc || tsc > clocks.back().tsc) errx(1, "mark outside NIC clock interval");
        while (tsc < clocks[pair].tsc) --pair;
        while (tsc > clocks[pair + 1].tsc) ++pair;
        const auto& a = clocks[pair];
        const auto& b = clocks[pair + 1];
        return (a.nic - clocks.front().nic) + double(tsc - a.tsc) * (b.nic - a.nic) / (b.tsc - a.tsc);
    }
    double running(double from, double to) { return to - from - stops.within(from, to); }
    // Leave out n requests if a request or reply byte is missing. Repeated ones are just counted. n > 1 is a group
    // taken as a whole, so a part of its bytes does not tell which requests it hit.
    bool exclude(const Slot& s, Range in, Range out, unsigned n) {
        const unsigned again_rx = cover(s.rx.repeated, in), again_tx = cover(s.tx.repeated, out);
        repeated_rx += again_rx ? n : 0;
        repeated_tx += again_tx ? n : 0;
        if (n > 1 && (again_rx == 1 || again_tx == 1)) {
            ++part_repeated_groups;
            part_repeated_requests += n;
        }
        const unsigned lost_rx = 2 - cover(s.rx.seen, in), lost_tx = 2 - cover(s.tx.seen, out);
        if (!lost_rx && !lost_tx) return false;
        requests += n;
        if (n > 1 && (lost_rx == 1 || lost_tx == 1)) {
            ++ambiguous_groups;
            ambiguous_requests += n;
            return true;
        }
        missing_rx += lost_rx ? n : 0;
        missing_tx += lost_tx ? n : 0;
        return true;
    }
    void score(const Edge& rx, const Edge& tx, const Slot& group, double write, unsigned n) {
        ++requests;
        double service = split ? ticks(rx.poll) : rx.nic;
        double p = running(rx.nic, service) * ns;
        double q = running(service, group.begin) * ns;
        double e = group.visible * ns / n, t = group.taken * ns / n;
        double b = running(group.begin, write) * ns - e - t;
        double s = running(write, tx.nic) * ns;
        double x = stops.within(rx.nic, tx.nic) * ns + t;
        moved += t;
        int64_t elapsed = tx.nic - rx.nic;
        server_ticks += elapsed;
        double total = elapsed * ns;
        residual = std::max(residual, std::abs(p + q + b + e + s + x - total));
        if (split) poll.add(p);
        queue.add(q);
        batch.add(b);
        execution.add(e);
        send.add(s);
        if (gapped) preemption.add(x);
        server.add(total);
    }
    // The bands of the third pass in launch/record/stackbench_latency_split.rs at 1e09db677. Every phase sums
    // the same requests, so the phase means add up to the band's mean NIC-to-NIC time. Call it with a request
    // matched and before row(), which reorders each phase's samples on their own.
    void fill_bands() {
        const auto& totals = server.samples; // Whole NIC ticks times ns: equal only if the ticks are.
        {
            auto ranked = totals; // 8 bytes per request, freed before the sums
            auto at = [&](size_t per_million) {
                size_t rank = (ranked.size() * per_million + 999'999) / 1'000'000;
                auto pos = ranked.begin() + (rank - 1);
                std::nth_element(ranked.begin(), pos, ranked.end());
                return *pos;
            };
            for (Band& band : bands) {
                band.low = at(band.from);
                band.high = at(band.to);
            }
        }
        for (size_t i = 0; i < totals.size(); ++i)
            for (size_t j = 0; j < std::size(bands); ++j) {
                if (totals[i] < bands[j].low || totals[i] > bands[j].high) continue;
                ++bands[j].requests;
                for (Phase* p : {&poll, &queue, &batch, &execution, &send, &preemption, &server})
                    if (!p->samples.empty()) p->around[j] += p->samples[i];
            }
    }
    void print(const std::string& cause, uint32_t round_kind, bool returned) {
        bool ntcp = round_kind == 1;
        size_t matched = server.samples.size(), missing = requests - matched;
        fprintf(stderr, "requests=%zu matched=%zu unmatched=%zu batches=%zu shared=%zu mixed_batches=%zu "
                "multi_read_groups=%zu\n", requests, matched, missing, batches, shared, mixed, multi_read);
        if (multi_write_groups)
            fprintf(stderr, "multi_write_groups=%zu multi_write_requests=%zu\n", multi_write_groups, multi_write_requests);
        fprintf(stderr, "repeated_rx=%zu missing_rx=%zu repeated_tx=%zu missing_tx=%zu "
                "ambiguous_groups=%zu ambiguous_requests=%zu variable_order_groups=%zu variable_order_requests=%zu\n",
                repeated_rx, missing_rx, repeated_tx, missing_tx, ambiguous_groups, ambiguous_requests,
                variable_groups, variable_requests);
        if (part_repeated_groups)
            fprintf(stderr, "part_repeated_mixed_groups=%zu part_repeated_mixed_requests=%zu (counted whole, so "
                    "repeated_rx and repeated_tx are upper bounds)\n", part_repeated_groups, part_repeated_requests);
        if (matched) {
            long double means = 0;
            for (const Phase* p : {&poll, &queue, &batch, &execution, &send, &preemption}) means += p->sum / matched;
            long double error = means - server.sum / matched;
            fprintf(stderr, "server_ticks=%ld max_abs_residual_ns=%.9g sum_of_means_ns=%.9Lf minus_server_ns=%.9Lg\n",
                    server_ticks, residual, means, error);
            if (residual > 1e-6 || std::abs(error) > 1e-6L) errx(1, "phase sum differs from NIC latency");
            fill_bands();
            for (size_t j = 0; j < std::size(bands); ++j) {
                const Band& band = bands[j];
                fprintf(stderr, "around_%s_ns=[%.6f,%.6f] requests=%zu mean_ns=%.9Lf\n",
                        band.name, band.low, band.high, band.requests, server.around[j] / band.requests);
            }
        }
        if (!gets_first) // The first order scored
            puts("order,phase,mean_ns,p50_lower_ns,p50_upper_ns,p99_lower_ns,p99_upper_ns,"
                 "requests,matched,unmatched,unmatched_fraction,missing_rx,missing_tx,"
                 "repeated_rx,repeated_tx,ambiguous_groups,ambiguous_requests,"
                 "variable_order_groups,variable_order_requests,"
                 "around_p50_mean_ns,around_p99_mean_ns,around_p50_requests,around_p99_requests,note");
        auto row = [&](const char* name, Phase& phase, const std::string& note) {
            auto& values = phase.samples; // None if the phase is unavailable
            if (!values.empty()) fprintf(stderr, "%s_negative=%zu ", name, phase.negative);
            printf("%s,%s,", order(), name);
            if (!values.empty()) printf("%.6Lf,", phase.sum / matched);
            else printf("NA,");
            size_t previous = 0;
            auto bound = [&](size_t rank) {
                if (!rank || rank > values.size()) {
                    printf("NA,");
                    return;
                }
                auto pos = values.begin() + (rank - 1);
                if (rank != previous) std::nth_element(values.begin(), pos, values.end());
                printf("%.6f,", *pos);
                previous = rank;
            };
            // Put all missing requests first or last at each nearest rank.
            for (size_t k : {requests - requests / 2, requests - requests / 100}) {
                bound(k > missing ? k - missing : 0);
                bound(k);
            }
            printf("%zu,%zu,%zu,", requests, matched, missing);
            if (requests) printf("%.9f", double(missing) / requests);
            else printf("NA");
            printf(",%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,", missing_rx, missing_tx, repeated_rx, repeated_tx,
                   ambiguous_groups, ambiguous_requests, variable_groups, variable_requests);
            for (size_t j = 0; j < std::size(bands); ++j) {
                if (!values.empty()) printf("%.6Lf,", phase.around[j] / bands[j].requests);
                else printf("NA,");
            }
            printf("%zu,%zu,%s\n", bands[0].requests, bands[1].requests, note.c_str());
        };
        if (split) row("poll", poll, ntcp ? "NIC arrival to receive drive start. The first stamp of a service is taken "
                                            "before its optional event drain." : "NIC arrival to burst start");
        const std::string read = returned ? "read return" : "read entry";
        row(split ? "queue" : "poll+queue", queue, (split ? "Poll to " : cause + ". NIC arrival to ") + read);
        row("batch", batch, "Estimate. Time from " + read + " to write entry outside each request's execution share. "
                            + (http ? "A pipelined request waits here for the replies before its own. Its execution "
                                      "starts at the write entry of the last one and includes that call"
                                    : std::to_string(affected - 2 * large_groups)
                                      + " unmarked middle turns count here in "
                                      + std::to_string(large_groups) + " groups of more than two with "
                                      + std::to_string(affected) + " requests"));
        row("execution", execution, (returned ? "application" : "read call plus application")
            + (". Gaps after " + read)
            + (http ? " or the previous reply's write entry and before the request's own write entry. Each gap counts "
                      "once and for one request alone. Time between a request's two gaps counts as batch. "
                    : " and before write entry counted once and divided equally among requests. "
                      "Unmarked middle turns count as batch. ")
            + (recorded ? std::string("Outside stops the recorded time off the CPU counts as preemption only in the "
                                      "gaps counted here. ")
                          + (http ? "Between them" : "In unmarked middle turns")
                          + " it stays in batch. A gap can include"
               : round_kind == 3 ? "A gap can include other threads' work on this CPU or"
               : round_kind == 4 ? "A gap can include the stack's unmarked work or other threads' work on this CPU or"
                                 : "A gap can include a receive drive or")
            + " another connection's call.");
        row("send", send, ntcp ? "Write entry to NIC departure. ntcp holds the doorbell for up to eight replies "
                                 "so this includes work for other connections." : "Write entry to NIC departure");
        row("preemption", preemption, gapped
            ? std::string("Inferred overlap with stops and taken out of every phase above. A stop is a sniffer poll "
                          "gap's longest stretch above 100 us without an owner mark. This does not prove that the "
                          "whole machine paused.")
              + (recorded ? std::string(" Also the recorded time in the gaps of execution when other threads or "
                                        "interrupts or idle had the application's CPU. It is outside the stops")
                            + (http ? "" : " and divided equally among requests")
                            + ". Such time elsewhere stays in the phases above." : "")
            : "Unavailable. The capture has no sniffer poll gaps so the phases above include any stop.");
        row("server", server, "First NIC departure of all reply bytes minus first NIC arrival of all request bytes. "
                              "Repeated bytes don't move either");
        fputc('\n', stderr);
    }
};

namespace masstree {
struct Batch {
    unsigned gets, replaces;
    unsigned size() const { return gets + replaces; }
    unsigned bytes() const { return 19 * gets + 85 * replaces; }
};
unsigned width(uint16_t ordinal) { return ordinal < 128 ? 1 : ordinal < 256 ? 2 : 3; }
// The requests a write answers. They leave less than a REPLACE of the input. At most one group fits:
// another with the same output has at least 11 requests more or fewer, so over 1000 bytes of input.
Batch answered(uint64_t first, unsigned input, unsigned output, unsigned slot) {
    unsigned base = 0; // Reply bytes if all were REPLACEs. A GET's has 65 more.
    for (unsigned n = 1; (base += 3 + width(first + n - 1)) <= output; ++n) {
        unsigned gets = (output - base) / 65;
        if ((output - base) % 65 || gets > n) continue;
        Batch batch{gets, n - gets};
        if (batch.bytes() <= input && input - batch.bytes() < 85) return batch;
    }
    errx(1, "slot %u ordinal %lu: no requests in %u read bytes have exactly %u reply bytes",
         slot, first, input, output);
}

// Output is of all writes up to the slot's next read, and write the time of the first.
void reply(Slot& s, unsigned slot, unsigned output, double write, bool multi_write, Report& report) {
    if (!s.reads || write < s.begin) errx(1, "slot %u: write without a preceding read", slot);
    if (!s.rx.bytes) {
        if (s.input != 27 || output != 9) errx(1, "slot %u: expected a 27/9 byte handshake", slot);
        s.rx.bytes = s.input;
        s.tx.bytes = output;
        s.input = 0;
        return;
    }
    uint64_t first = s.ordinal;
    Batch batch = answered(first, s.input, output, slot);
    unsigned n = batch.size();
    // mtd writes the replies to all whole requests before it reads again. So the input from before the
    // last read was only a part of the first request, and 19 bytes or more of it make that a REPLACE.
    if (s.carried >= (batch.replaces ? 85u : 19u))
        errx(1, "slot %u ordinal %lu: read again with a whole request unanswered", slot, first);
    unsigned forced = s.carried >= 19;
    Range in{s.rx.bytes, s.rx.bytes + batch.bytes()}, out{s.tx.bytes, s.tx.bytes + output};
    s.ordinal += n; // Includes preload. MessagePack encodes the low 16 bits.
    s.rx.bytes = in.end;
    s.tx.bytes = out.end;
    s.input -= batch.bytes(); // An incomplete request waits for the next read.
    if (!s.scored) return;
    bool mixed = batch.gets && batch.replaces;
    report.mixed += mixed;
    report.multi_read += s.reads > 1;
    if (n > 1) {
        ++report.batches;
        report.shared += n;
    }
    if (multi_write) {
        ++report.multi_write_groups;
        report.multi_write_requests += n;
        report.requests += n; // Without samples, so unmatched
        return;
    }
    if (mixed) {
        if (report.exclude(s, in, out, n)) return;
        // The marks don't tell the order of a mixed group. Its first request can end after 19 bytes and
        // its first reply after 3 and the ordinal. The order is moot if one edge holds all from there on,
        // each way, or if the only REPLACE must be first.
        const Edge& rx = s.rx.through(in.first + 19);
        const Edge& tx = s.tx.through(out.first + 3 + width(first));
        if (batch.replaces > forced && (rx.end < in.end || tx.end < out.end)) {
            ++report.variable_groups;
            report.variable_requests += n;
        }
    }
    if (n > 2) {
        ++report.large_groups;
        report.affected += n;
    }
    // The first k requests, g of them GETs, end at 85k - 66g in and at 3k + 65g plus k ordinals out. More
    // GETs arrive earlier and leave later. So with all REPLACEs first every k has its shortest NIC time,
    // and with all possible GETs first its longest. RX, TX and all phases take the same order.
    unsigned lead = report.gets_first ? forced : batch.replaces; // REPLACEs before the first GET
    for (unsigned i = 0; i < n; ++i) {
        bool get = i >= lead && i - lead < batch.gets;
        in.end = in.first + (get ? 19 : 85);
        out.end = out.first + (get ? 68 : 3) + width(first + i);
        if (mixed || !report.exclude(s, in, out, 1))
            report.score(s.rx.through(in.end), s.tx.through(out.end), s, write, n);
        in.first = in.end;
        out.first = out.end;
    }
}
} // namespace masstree

namespace h2o {
// The only place that knows the bytes of h2o's load (workloads/h2o.toml). Returns whether another whole request waits.
// Poisson arrivals don't wait for replies, so one read can return several requests and a part of the next. h2o answers
// them in order with a write each, and reads again once no whole one is left (lib/http1.c reqread_start()).
bool reply(Slot& s, unsigned slot, unsigned output, double write, const Endpoint& server, Report& report) {
    // Xylem's request. Its Host is the target, as the load sets none.
    static const unsigned request = snprintf(nullptr, 0,
        "GET /small HTTP/1.1\r\nHost: %u.%u.%u.%u:%u\r\nConnection: keep-alive\r\n\r\n",
        server.ip[0], server.ip[1], server.ip[2], server.ip[3], ntohs(server.port));
    // The head (lib/http1.c flatten_headers()) and the 64-byte file. The dates and the ETag vary but keep their width.
    constexpr unsigned answer = sizeof "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 64\r\n"
        "Server: h2o/2.3.0-DEV\r\ndate: Thu, 01 Jan 1970 00:00:00 GMT\r\n"
        "content-type: application/octet-stream\r\nlast-modified: Thu, 01 Jan 1970 00:00:00 GMT\r\n"
        "etag: \"00000000-40\"\r\naccept-ranges: bytes\r\n\r\n" - 1 + 64;
    static_assert(answer == 316); // As measured

    if (output != answer)
        errx(1, "slot %u request %lu: wrote %u bytes, not a reply's %u", slot, s.ordinal, output, answer);
    if (s.input < request)
        errx(1, "slot %u request %lu: a reply to %u of its %u bytes", slot, s.ordinal, s.input, request);
    Range in{s.rx.bytes, s.rx.bytes + request}, out{s.tx.bytes, s.tx.bytes + answer};
    while (s.held.front().end < in.end) s.held.pop_front();
    const Held read = s.held.front(); // It returned the request's last byte.
    if (write < read.time) errx(1, "slot %u request %lu: write before its read", slot, s.ordinal);
    // h2o offers each read at least 4096 bytes and reads on at once only after a full one (evloop.c.h on_read_core()).
    if (s.held.size() > 1 && read.bytes < 4096)
        errx(1, "slot %u request %lu: read again with a whole request unanswered", slot, s.ordinal);
    ++s.ordinal;
    s.rx.bytes = in.end;
    s.tx.bytes = out.end;
    s.input -= request;
    if (read.scored) {
        // Requests answered from the same reads are a batch.
        ++s.turn;
        report.multi_read += s.turn == 1 && s.reads > 1;
        report.batches += s.turn == 2;
        report.shared += s.turn == 2 ? 2 : s.turn > 2;
        s.begin = read.time;
        if (!report.exclude(s, in, out, 1)) report.score(s.rx.through(in.end), s.tx.through(out.end), s, write, 1);
    }
    s.visible = s.taken = 0; // The next request's execution begins here.
    if (s.input >= request) return true;
    s.turn = 0;
    return false;
}
} // namespace h2o
#include "spdk.hh"
} // namespace

int main(int argc, char** argv) {
    const char* program = argv[0];
    const char* pdus = argc > 2 && !strcmp(argv[1], "spdk") ? argv[2] : nullptr;
    const bool http = argc > 1 && !strcmp(argv[1], "h2o"); // Otherwise Masstree
    if (http) {
        --argc;
        ++argv;
    } else if (pdus) {
        argc -= 2;
        argv += 2;
    }
    if (argc < 6 || argc > 8)
        errx(1, "usage: %s [h2o|spdk pdus.bin] marks.bin sniff.bin measurement_epoch_unix_us duration_secs ring_loss "
                "[promiscuous|allmulticast [taken.bin]]", program);
    Port port = Port::DEFAULT;
    if (argc > 6) {
        if (!strcmp(argv[6], "promiscuous")) port = Port::PROMISCUOUS;
        else if (!strcmp(argv[6], "allmulticast")) port = Port::ALLMULTICAST;
        else errx(1, "unknown port mode: %s", argv[6]);
    }
    Input marks(argv[1]), sniff(argv[2]);
    const auto& m = marks.take<Marks>(1).front();
    const auto& h = sniff.take<Sniff>(1).front();
    if (memcmp(m.magic, "SBMARKS", 8) || m.version != 3 || !m.slots || m.slots > 1024 || m.first_fd >= 1024
        || m.driven() != (m.rounds > 0) || m.rounds > m.words || m.hz <= 0 || m.setup != m.start || m.start >= m.stop
        || m.start_ns >= m.stop_ns) errx(1, "invalid SBMARKS v3 header");
    if (!m.round_kind || m.round_kind > 4) errx(1, "unknown SBMARKS round kind %u", m.round_kind);
    if (m.rounds == m.words) errx(1, "no calls in SBMARKS");
    if (m.server.reserved > 1) errx(1, "unknown SBMARKS read clock %u", m.server.reserved);
    if (memcmp(h.magic, "SBSNIFF", 8) || !h.khz || h.port != ntohs(m.server.port))
        errx(1, "invalid SBSNIFF header or port");
    auto peers = marks.take<Endpoint>(m.slots);
    auto anchors = marks.take<int64_t>(m.external() ? m.driven() + 1 : 0); // The first call's is the last.
    auto words = marks.take<uint64_t>(m.words);
    // With the drives, unless those are a stream of their own.
    auto calls = m.external() ? words.subspan(m.rounds) : words;
    // No call needs the time of a drive after the last one, and idle times there can hide wraps. Only count those.
    uint64_t idle = 0, idle_frames = 0;
    while (m.round_kind <= 2 && !calls.empty() && (calls.back() >> 32 & 3) == ROUND) {
        unsigned slot = calls.back() >> 34 & 1023, n = calls.back() >> 44;
        if (slot || !n) errx(1, "invalid event kind 0 slot %u count %u", slot, n);
        ++idle;
        idle_frames += n;
        calls = calls.first(calls.size() - 1);
    }
    auto clocks = sniff.take<Pair>(h.pairs);
    auto frames = sniff.take<Frame>(h.records);
    bool gapped = sniff.left; // Older captures end here.
    std::span<const Range> gaps;
    if (gapped) gaps = sniff.take<Range>(sniff.take<uint64_t>(1).front());
    for (size_t i = 0; i < gaps.size(); ++i)
        if (gaps[i].first >= gaps[i].end || gaps[i].first < (i ? gaps[i - 1].end : 0))
            errx(1, "invalid sniffer poll gap %zu", i);
    if (marks.left || sniff.left) errx(1, "unexpected capture size");
    int64_t epoch = number<int64_t>(argv[3]);
    double duration = number<double>(argv[4]);
    uint64_t loss = number<uint64_t>(argv[5]);
    if (epoch <= 0 || epoch > m.stop_ns / 1000 || epoch * 1000 < m.start_ns
        || !(duration > 0 && duration * 1e9 <= m.stop_ns - epoch * 1000))
        errx(1, "measurement window outside SBMARKS recording");
    int64_t begin = m.tsc(epoch * 1000), end = m.tsc(epoch * 1000 + llround(duration * 1e9));

    // The server can idle for more than a TSC wrap before its first frame.
    Clock clock(clocks);
    auto frame = std::ranges::find_if(frames, [&](const Frame& f) { return queued(f, m.round_kind, port); });
    if (frame == frames.end()) errx(1, "no eligible RX frame");
    if (m.external()) {
        if ((m.driven() && ((anchors[0] ^ words.front()) & burst_tsc))
            || uint32_t(anchors.back()) != uint32_t(calls.front()))
            errx(1, "the full TSCs are not those of the first burst and the first call");
    } else if ((words.front() >> 32 & 3) != ROUND) errx(1, "the first event is not a receive drive");
    const int64_t arrival = clock.tsc(clock.nic(*frame));
    const int64_t first = m.external() ? anchors.back() : anchor(words.front(), arrival, m.start);

    std::vector<Round> rounds;
    if (m.external()) rounds = bursts(words.first(m.rounds), anchors[0]); // None for kind 4
    else rounds.reserve(m.rounds);
    uint64_t count[3] = {}, totals[3] = {};
    Stops stops{gaps, m.hz / 10000}; // 100 us
    // mtd writes all replies before it reads again, so a slot's writes between two reads answer one group.
    // h2o's writes are a reply each and stay out of this.
    std::vector<uint64_t> wrote(m.slots); // The first write since the slot's last read, counted from 1, or 0
    std::unordered_map<uint64_t, unsigned> later; // Bytes of a group's further writes, by its first one
    events(m, calls, first, [&](unsigned kind, unsigned slot, unsigned n, int64_t time) {
        stops.mark(time);
        ++count[kind];
        totals[kind] += n;
        if (kind == ROUND) rounds.push_back({totals[ROUND], time});
        else if (http || kind == READ) wrote[slot] = 0;
        else if (wrote[slot]) later[wrote[slot]] += n;
        else wrote[slot] = count[WRITE];
    });
    if (rounds.size() + idle != m.rounds) // Also a round among the calls
        errx(1, "round count differs from SBMARKS header");
    const uint64_t received = m.driven() ? rounds.back().end + idle_frames : 0;
    std::vector<Slot> slots(m.slots);
    const int64_t start = m.external() && m.driven() ? rounds.front().time : m.start;
    auto [eligible, far] = capture(frames, clock, m, port, start, peers, slots, rounds);
    std::string cause;
    if (loss) cause = "Server ring loss";
    else if (h.errors || h.drops) cause = "Sniffer errors or drops";
    else if (!m.driven()) cause = "The stack has no burst marks"; // So no drive to match a frame with
    else if (eligible != received) cause = "Eligible RX count differs from summed rounds";
    else if (m.external() && far) cause = "Ambiguous burst clock"; // The calls have their own.
    fprintf(stderr, "slots=%u rounds=%lu frames=%lu eligible_rx=%lu ring_loss=%lu errors=%lu drops=%lu\n"
            "reads=%lu bytes=%lu writes=%lu bytes=%lu window_tsc=[%ld,%ld)\n",
            m.slots, m.rounds, received, eligible, loss, h.errors, h.drops, count[READ], totals[READ],
            count[WRITE], totals[WRITE], begin, end);
    // Whole wraps the recording has room for before the first event and after the last call. With none the
    // event clock is certain. Otherwise it needs every frame near its drive. Calls without the drives have the first
    // one's full TSC, and need the last write near its reply's departure.
    int64_t wraps = (m.external() ? 0 : (first - m.start) >> 32) + ((m.stop - stops.marks.end) >> 32);
    if (m.driven()) fprintf(stderr, "first_drive_minus_arrival_tsc=%ld spare_wraps=%ld far_frames=%lu\n",
                            rounds.front().time - arrival, wraps, far);
    else fprintf(stderr, "spare_wraps=%ld\n", wraps);
    if (m.external()) {
        size_t late = unplaced(m, calls, first, clock, slots);
        fprintf(stderr, "unplaced_calls=%zu\n", late);
        if (wraps && late)
            errx(1, "ambiguous event clock: %zu calls after the last write within half a TSC wrap of its reply's "
                 "departure, room for %ld wraps", late, wraps);
    // A loss or mismatch can count frames to the wrong drive, but then nothing else resolves the clock.
    } else if (wraps && far)
        errx(1, "ambiguous event clock: %lu frames half a TSC wrap or more from their drive, room for %ld wraps%s%s",
             far, wraps, cause.empty() ? "" : ". ", cause.c_str());
    if (!cause.empty()) fprintf(stderr, "combining poll and queue: %s\n", cause.c_str());
    const bool recorded = argc == 8;
    if (recorded && !gapped) errx(1, "T needs the capture's sniffer poll gaps");
    const Taken t = recorded ? taken(argv[7], stops.marks) : Taken{};
    if (t.first > begin) errx(1, "T begins after the start of the measurement window");
    const auto lost = without(t.ranges, stops.kept); // Every phase is already without the stops.
    if (pdus) {
        Report report(clocks, 1e6 / h.khz, cause.empty(), gapped, recorded, false, false, stops.kept, lost, 0);
        return spdk::split(pdus, m, peers, calls, first, slots, report, cause, begin, end, t.end);
    }
    // One order at a time, as each keeps a sample of every phase per request. h2o has only one.
    for (bool gets_first : {false, true}) {
        if (http && gets_first) break;
        Report report(clocks, 1e6 / h.khz, cause.empty(), gapped, recorded, http, gets_first, stops.kept, lost,
                      count[http ? WRITE : READ]);
        fprintf(stderr, "order=%s\n", report.order());
        for (auto& s : slots) { // Keep only what the frames gave.
            s = Slot{std::move(s.rx), std::move(s.tx)};
            s.rx.bytes = s.tx.bytes = 0;
            s.rx.cursor = s.tx.cursor = 0;
        }
        if (gapped)
            fprintf(stderr, "sniffer_gaps=%zu candidates=%zu inferred_stops=%zu inferred_stop_ns=%.3f\n",
                    gaps.size(), stops.candidates(), stops.kept.size(), report.stops.within(0, INFINITY) * report.ns);
        else fprintf(stderr, "stops unavailable: the capture has no sniffer poll gaps\n");
        Slot* fresh = nullptr;
        double previous = 0;
        size_t active = 0, conflicts = 0;
        uint64_t writes = 0;
        long double covered = 0, conflicts_ns = 0;
        events(m, calls, first, [&](unsigned kind, unsigned slot, unsigned bytes, int64_t time) {
            double now = report.ticks(time), cut = report.taken.within(previous, now);
            double gap = report.running(previous, now) - cut;
            previous = now;
            if (active) covered += gap * report.ns;
            auto& s = slots[slot];
            // The newly started turn owns the gap even if another slot writes next.
            if (fresh) {
                fresh->visible = gap;
                fresh->taken = cut;
                if (kind == WRITE && fresh != &s && fresh->scored && s.scored) {
                    ++conflicts;
                    conflicts_ns += gap * report.ns;
                }
            } else if (kind == WRITE) {
                s.visible += gap;
                s.taken += cut;
            }
            fresh = nullptr;
            if (kind == READ) {
                // A group starts at the read that completed it, the last one before the write. A read before
                // that one got no whole request. Its gap is no execution but stays in the union.
                if (s.reads) active -= s.scored;
                fresh = &s;
                s.begin = now;
                s.scored = (http || s.rx.bytes) && begin <= time && time < end; // Masstree's first is a handshake.
                active += s.scored;
                ++s.reads;
                s.carried = s.input;
                s.input += bytes;
                if (http) s.held.push_back({s.rx.bytes + s.input, now, bytes, s.scored});
            } else if (kind == WRITE) {
                if (s.scored && time > t.end) errx(1, "T ends before the last measured write");
                if (!http) {
                    auto rest = later.find(++writes);
                    if (!s.reads && s.tx.bytes) return; // Its bytes counted at the group's first write.
                    bool multi_write = rest != later.end();
                    masstree::reply(s, slot, bytes + (multi_write ? rest->second : 0), now, multi_write, report);
                } else if (h2o::reply(s, slot, bytes, now, m.server, report)) {
                    fresh = &s; // The next request's turn starts here, so it owns the gap up to any next event.
                    return;
                }
                active -= s.scored;
                s.reads = 0; // reply() leaves the bytes of an incomplete request in s.input.
            }
        });
        fprintf(stderr, "execution_ns=%.3Lf union_ns=%.3Lf adjacent_other_write=%zu assigned_to_read_ns=%.3Lf\n",
                report.execution.sum, covered, conflicts, conflicts_ns);
        if (recorded) // The line above is without T. Only the matched requests' T in execution moves to preemption.
            fprintf(stderr, "taken_outside_stops_ns=%.3f taken_from_execution_to_preemption_ns=%.3Lf\n",
                    report.taken.within(0, INFINITY) * report.ns, report.moved);
        uint64_t operations = 0;
        auto length = [](const std::vector<Range>& ranges) {
            int64_t n = 0;
            for (const auto& r : ranges) n += r.end - r.first;
            return n;
        };
        for (size_t i = 0; i < slots.size(); ++i) {
            const auto& s = slots[i];
            if (s.input || !s.rx.bytes) errx(1, "slot %zu: incomplete read/write stream", i);
            operations += s.ordinal;
            for (const Stream* d : {&s.rx, &s.tx}) {
                if (!d->seen.empty() && d->seen.back().end > d->bytes)
                    errx(1, "slot %zu: wire bytes exceed successful I/O", i);
                int64_t missing = d->bytes - length(d->seen), repeated = length(d->repeated);
                if (missing || repeated)
                    fprintf(stderr, "slot=%zu %s expected=%ld missing=%ld repeated=%ld\n",
                            i, d == &s.rx ? "RX" : "TX", d->bytes, missing, repeated);
            }
        }
        fprintf(stderr, "lifetime_operations=%lu ", operations);
        report.print(cause, m.round_kind, m.server.reserved == 1);
    }
}
