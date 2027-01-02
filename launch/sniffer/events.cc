/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
// Where the time of every Masstree request on ntcp went between its arrival at the card (A) and its reply's departure
// (D), from marks.bin (frameworks/record/sb_events.h), sniff.bin (nic_sniffer.c) and taken.bin (linux_record.h).
//
// The words cut the thread's time into steps without gaps. Each step works for one or more requests, with the same share
// of the CPU for each: a receive for its frames alike, and a frame's share for the requests it brought new bytes of, a
// read or write for the requests whose bytes it took, a turn for its one request. Until the end W of the last write
// with bytes of its reply, a request's time is its own shares (execution), those of the other requests by their order of
// arrival (queueing), and what worked for nobody. After W the reply waits for its hand-over to the card, which the
// words only place between two of them. What they don't tell is a part of its own, never spread over the others.
#include <arpa/inet.h>
#include <array>
#include <cinttypes>
#include <cmath>
#include <numeric>
#include <unordered_map>

#include "capture.hh"
#include "../../frameworks/record/sb_events.h"

namespace {
enum Part : uint8_t { RECEIVE, READ, TURN, WRITE, EARLIER, LATER, NO_DATA, FREEING, REST, POLL, STOPPED, TAKEN, WAITS, HAND_OVER,
                      NIC, PARTS };
constexpr const char* names[PARTS] = {
    "execution.receive", "execution.read", "execution.turn", "execution.write", "queueing.earlier_requests",
    "queueing.later_requests", "queueing.frames_without_data", "queueing.freeing", "queueing.other", "waiting.poll",
    "preemption.stopped", "preemption.cpu_taken", "queueing.answer_waits", "not_assigned.hand_over", "nic"};

// The kinds of words: 0 to 2 as they are, a MARK as 3 + its subtype.
enum Word : unsigned {
    ROUND = SB_EVENT_ROUND, READ_OUT = SB_EVENT_READ, WRITE_IN = SB_EVENT_WRITE, MARK = SB_EVENT_MARK,
    RX_END = MARK + SB_EVENT_RX_END, READ_IN = MARK + SB_EVENT_READ_IN, REQUEST = MARK + SB_EVENT_REQUEST,
    EMPTY = MARK + SB_EVENT_EMPTY, FREE = MARK + SB_EVENT_FREE, TX_RESULT = MARK + SB_EVENT_TX_RESULT,
    EPOCH = MARK + SB_EVENT_EPOCH, WORDS = MARK + 64
};

// Goes through the words in order and refuses an order or a time that can't be. event(word, fd, count, time, id) gets
// every word but EPOCH, and step(part, id, from, to) the step that ends at a word, before it. A part is that of a step
// whose work has an owner. Receives have ids of their own, and reads, turns and writes one series together, in which
// the turn that a READ starts follows its read. Returns the time of the last word: nothing is known after it.
template<class Event, class Step>
int64_t walk(std::span<const uint64_t> words, const sb_events_writer& w, Event event, Step step) {
    Part outer = POLL;
    bool round = false, freeing = false, epoch = false, sent = false;
    uint32_t rounds = 0, ids = 0, id = 0;
    int64_t clock = w.first, last = w.first;
    for (size_t i = 0; i < words.size(); ++i) {
        const uint64_t word = words[i];
        const bool mark = (word >> 32 & 3) == SB_EVENT_MARK;
        const unsigned kind = mark ? MARK + (word >> 34 & 63) : word >> 32 & 3;
        const uint32_t count = mark ? word >> 40 : word >> 44, fd = word >> 34 & 1023, low = word;
        auto refuse = [&](const char* why) { errx(1, "word %zu: %s", i, why); };
        if (kind == EPOCH) {
            const int64_t time = int64_t(w.first >> 56 << 56 | uint64_t(count) << 32 | low);
            if (epoch) refuse("an EPOCH after an EPOCH");
            if (time < clock || time > int64_t(w.last)) refuse("EPOCH before the last word or after the recording");
            clock = time;
            epoch = true;
            continue;
        }
        if (kind == TX_RESULT) { // Without a time. It ends no step, and no wait.
            const unsigned packets = count & 255;
            if (low || count != (packets | packets << 8)) refuse("TX_RESULT with a time or with refused packets");
            if (epoch || freeing) refuse("TX_RESULT after an EPOCH or while freeing");
            sent = true;
            event(kind, 0, packets, last, 0);
            continue;
        }
        const uint32_t ticks = low - uint32_t(clock);
        if (epoch && ticks) refuse("not at the time of the EPOCH before it");
        const bool waiting = outer == POLL && !round && !freeing;
        if (ticks >> 31 && !waiting) refuse("the time goes back");
        clock += ticks;
        if (clock > int64_t(w.last)) refuse("after the end of the recording");

        if (freeing && (kind != FREE || count != 1)) refuse("FREE 0 without its FREE 1");
        if (outer == READ && kind != ROUND && kind != RX_END && kind != READ_OUT) refuse("READ_IN without its READ");
        step(freeing ? FREEING : round ? RECEIVE : kind == RX_END ? REST : outer, round ? rounds - 1 : id, last, clock);
        const bool call = outer == READ || outer == WRITE;
        switch (kind) {
        case ROUND:
            if (fd || !count) refuse("ROUND with a slot or without frames");
            if (!call) outer = REST;
            round = true;
            ++rounds;
            break;
        case RX_END:
            if (count || !call) refuse("RX_END outside a read or write");
            if (!round && !sent) refuse("RX_END of a receive that neither got nor sent anything");
            round = false;
            break;
        case READ_IN:
            if (count) refuse("READ_IN with an argument");
            outer = READ;
            id = ids++;
            break;
        case READ_OUT:
            if (outer != READ) refuse("READ without its READ_IN");
            if (round) refuse("READ without the RX_END of the receive in it");
            outer = count ? TURN : REST;
            if (count) ++ids;
            break;
        case WRITE_IN:
            outer = WRITE;
            id = ids++;
            break;
        case REQUEST:
            if (count >> 11) refuse("REQUEST with unknown bits");
            outer = TURN;
            id = ids++;
            break;
        case EMPTY:
            if (count) refuse("EMPTY with an argument");
            outer = POLL;
            break;
        case FREE:
            if (count > 1 || (count && !freeing)) refuse("FREE 1 without its FREE 0");
            if (!count && (round || outer != TURN)) outer = REST;
            freeing = !count;
            break;
        default: errx(1, "word %zu: unknown kind %u", i, kind);
        }
        if (kind != ROUND) round = false;
        event(kind, fd, count, clock, id);
        if (kind == READ_OUT && count) ++id;
        last = clock;
        epoch = sent = false;
    }
    if (freeing || epoch || outer == READ) errx(1, "the words end in a FREE, a read or after an EPOCH");
    step(round ? RECEIVE : outer, round ? rounds - 1 : id, last, last);
    return last;
}

struct Request {
    int64_t in, out;          // Where its bytes end in the connection's two streams
    int64_t write, end;       // Start and end (W) of the last write with bytes of its reply
    int64_t arrival = INT64_MIN, departure = INT64_MIN;
    uint32_t round = 0, batch = 0; // That had its last frame each way
};
struct Owners { uint32_t first = 0; uint16_t slot = 0, count = 0; }; // Requests of a connection one after the other
struct Round { int64_t time, end; uint32_t frames, without_data = 0, first = 0; };
struct Share { uint32_t request, sharers; }; // Of a frame, with all requests it brought new bytes of
struct Batch { uint64_t end; int64_t earliest, latest; }; // Packets handed over between two words. End is a running sum.

unsigned request_bytes(bool replace) { return replace ? 85 : 19; }
unsigned reply_bytes(uint16_t number, bool replace) { // MessagePack encodes the low 16 bits of the number.
    return (replace ? 3 : 68) + (number < 128 ? 1 : number < 256 ? 2 : 3);
}

// A connection in the words. Masstree answers all whole requests it has before it reads the connection again. So the
// replies since a READ are those of a group, whose first request the READ completed. Each further one has a REQUEST.
struct Slot {
    struct Call { uint32_t id; int64_t begin, end, time, done; }; // Bytes, and its time
    struct Turn { uint32_t id; bool replace; };
    std::vector<Request> requests{};
    std::vector<Call> reads{}, writes{}; // With bytes of requests not known yet
    std::vector<Turn> group{};
    int64_t in = 0, out = 0;          // Bytes of the handshake and the known requests
    int64_t received = 0, wrote = 0;  // All bytes that the calls took
    int64_t carried = 0;              // Input from before the last READ
    size_t shared = 0;                // Groups of several requests

    void close(unsigned slot, std::vector<Owners>& owners, bool last, size_t& cut_off) {
        const size_t number = requests.size();
        if (!in) {
            if (group.size() != 1 || received != 27 || wrote != 9) errx(1, "slot %u: expected a 27/9 byte handshake", slot);
            in = received;
            out = wrote;
            reads.clear();
        } else {
            int64_t first = wrote - out;
            for (size_t i = 1; i < group.size(); ++i) first -= reply_bytes(number + i, group[i].replace);
            const unsigned get = reply_bytes(number, false), replace = reply_bytes(number, true);
            if (last && first < get && first != replace) {
                cut_off += group.size();
                return;
            }
            if (first != get && first != replace)
                errx(1, "slot %u request %zu: %" PRId64 " reply bytes, neither a GET's nor a REPLACE's", slot, number, first);
            group[0].replace = first == replace;
            if (carried >= request_bytes(group[0].replace))
                errx(1, "slot %u request %zu: read again with a whole request unanswered", slot, number);
            auto own = [&](std::vector<Call>& calls, int64_t begin, int64_t end, uint32_t request) {
                const Call* latest = nullptr;
                for (const Call& c : calls) {
                    if (c.begin >= end || c.end <= begin) continue;
                    Owners& o = owners[c.id];
                    if (!o.count++) o.first = request, o.slot = slot;
                    latest = &c;
                }
                return latest;
            };
            for (const Turn& turn : group) {
                const int64_t input = in, output = out;
                const uint32_t request = requests.size();
                in += request_bytes(turn.replace);
                out += reply_bytes(request, turn.replace);
                if (in > received) errx(1, "slot %u request %u: answered before it was read", slot, request);
                owners[turn.id] = {request, uint16_t(slot), 1};
                own(reads, input, in, request);
                const Call* write = own(writes, output, out, request);
                requests.push_back({in, out, write->time, write->done});
            }
            if (!last && received - in >= 85) errx(1, "slot %u request %zu: a whole request unanswered", slot, requests.size());
            shared += group.size() > 1;
            std::erase_if(reads, [&](const Call& c) { return c.end <= in; });
        }
        writes.clear();
        group.clear();
    }
};

struct Fenwick {
    std::vector<double> sums;
    double total = 0;
    void add(size_t i, double v) {
        total += v;
        for (; i < sums.size(); i += i & -i) sums[i] += v;
    }
    double upto(size_t i) const {
        double sum = 0;
        for (; i; i &= i - 1) sum += sums[i];
        return sum;
    }
};
} // namespace

int main(int argc, char** argv) {
    if (argc != 7 && argc != 8)
        errx(1, "usage: %s marks.bin sniff.bin taken.bin measurement_epoch_unix_us duration_secs ring_loss [requests.csv]",
             argv[0]);
    Input marks(argv[1]), sniff(argv[2]);
    const auto& m = marks.take<sb_events_header>(1).front();
    if (memcmp(m.magic, SB_EVENTS_MAGIC, 8) || m.version != SB_EVENTS_VERSION || m.writers != 1 || !m.slots
        || m.slots > SB_EVENT_SLOTS || m.first_fd >= SB_EVENT_SLOTS || m.hz <= 0 || m.setup != m.start.tsc
        || m.start.tsc >= m.stop.tsc || m.start.ns >= m.stop.ns || m.server.reserved != 1)
        errx(1, "invalid SBMARKS v4 header");
    const auto peers = marks.take<sb_events_peer>(m.slots);
    const auto& w = marks.take<sb_events_writer>(1).front();
    if (w.role != SB_EVENTS_ROLE_OWNER || w.words != m.words || w.first > w.last || w.last > INT64_MAX)
        errx(1, "invalid SBMARKS v4 writer");
    const auto words = marks.take<uint64_t>(m.words);
    const auto& h = sniff.take<Sniff>(1).front();
    if (memcmp(h.magic, "SBSNIFF", 8) || !h.khz || h.port != ntohs(m.server.port))
        errx(1, "invalid SBSNIFF header or port");
    const auto pairs = sniff.take<Pair>(h.pairs);
    const auto frames = sniff.take<Frame>(h.records);
    const auto gaps = sniff.take<Range>(sniff.take<uint64_t>(1).front());
    for (size_t i = 0; i < gaps.size(); ++i)
        if (gaps[i].first >= gaps[i].end || gaps[i].first < (i ? gaps[i - 1].end : 0))
            errx(1, "invalid sniffer poll gap %zu", i);
    if (marks.left || sniff.left) errx(1, "unexpected capture size");
    const auto epoch = number<int64_t>(argv[4]);
    const auto duration = number<double>(argv[5]);
    const auto loss = number<uint64_t>(argv[6]);
    if (loss || h.errors || h.drops)
        errx(1, "frames are missing: ring_loss=%lu sniffer errors=%lu drops=%lu", loss, h.errors, h.drops);
    if (epoch <= 0 || epoch > m.stop.ns / 1000 || epoch * 1000 < m.start.ns
        || !(duration > 0 && duration * 1e9 <= m.stop.ns - epoch * 1000))
        errx(1, "measurement window outside SBMARKS recording");
    auto tsc = [&](int64_t unix_ns) { // First tick at or after it, as in latency.cc
        auto elapsed = (unix_ns - m.start.ns) * __int128(m.stop.tsc - m.start.tsc);
        return m.start.tsc + int64_t((elapsed + (m.stop.ns - m.start.ns - 1)) / (m.stop.ns - m.start.ns));
    };
    const int64_t begin = tsc(epoch * 1000), end = tsc(epoch * 1000 + std::llround(duration * 1e9));
    if (int64_t(w.first) > begin || int64_t(w.last) < end) errx(1, "the words don't cover the measurement window");
    const double ns = 1e9 / m.hz;
    const int64_t slack = m.hz / 1'000'000; // The two clocks may differ by 1 us.

    // First pass over the words: the requests, who owns which step, and when packets were handed over.
    Stops stops{gaps, m.hz / 10000}; // 100 us
    std::vector<Slot> slots(m.slots);
    std::vector<Owners> owners;
    std::vector<Round> rounds;
    rounds.reserve(m.rounds);
    std::vector<Batch> batches;
    std::array<size_t, WORDS> counts{};
    uint64_t accepted = 0;
    bool handing = false; // The last batch has no end yet.
    Slot* writing = nullptr;
    size_t cut_off = 0, groups = 0;
    const int64_t last = walk(words, w, [&](unsigned kind, uint32_t fd, uint32_t count, int64_t time, uint32_t id) {
        ++counts[kind];
        if (kind == TX_RESULT) {
            accepted += count;
            if (handing) batches.back().end = accepted;
            else batches.push_back({accepted, time, int64_t(w.last)});
            handing = true;
            return;
        }
        if (handing) batches.back().latest = time;
        handing = false;
        stops.mark(time);
        if (owners.size() < id + 2u) owners.resize(id + 2u);
        if (kind == ROUND) rounds.push_back({time, time, count});
        if (kind != READ_OUT && kind != WRITE_IN && kind != REQUEST) return;
        const unsigned slot = ((kind == REQUEST ? count : fd) - m.first_fd) & (SB_EVENT_SLOTS - 1);
        if (slot >= m.slots) errx(1, "a call or turn of unknown slot %u", slot);
        Slot& s = slots[slot];
        if (kind == READ_OUT) {
            if (s.wrote > s.out) s.close(slot, owners, false, cut_off);
            else if (s.group.size() > 1) errx(1, "slot %u: REQUEST without a reply", slot);
            if (!count) return;
            s.carried = s.received - s.in;
            s.reads.push_back({id, s.received, s.received + count, time, time});
            s.received += count;
            s.group = {{id + 1, false}};
        } else if (kind == REQUEST) {
            if (s.group.empty() || !s.in) errx(1, "slot %u: REQUEST without a read", slot);
            s.group.push_back({id, bool(count >> 10)});
        } else {
            if (s.group.empty()) errx(1, "slot %u: WRITE without a read", slot);
            writing = &s;
            if (!count) return;
            s.writes.push_back({id, s.wrote, s.wrote + count, time, time});
            s.wrote += count;
        }
    }, [&](Part part, uint32_t id, int64_t, int64_t to) {
        if (part == RECEIVE) rounds[id].end = to;
        if (part == WRITE && !writing->writes.empty() && writing->writes.back().id == id) writing->writes.back().done = to;
    });
    if (rounds.size() != m.rounds) errx(1, "round count %zu differs from SBMARKS header %lu", rounds.size(), m.rounds);
    const bool matched = !batches.empty(); // Without any TX_RESULT nothing tells when a reply was handed over.
    if (matched) batches.push_back({UINT64_MAX, last, INT64_MAX}); // Frames that left after the last TX_RESULT
    std::vector<uint32_t> base{0}; // A request's index is its connection's base + its number there.
    std::vector<Request> requests;
    for (unsigned i = 0; i < m.slots; ++i) {
        // The recording can end in a group. Its requests are left out.
        if (slots[i].wrote > slots[i].out) slots[i].close(i, owners, true, cut_off);
        if (requests.size() + slots[i].requests.size() >= UINT32_MAX) errx(1, "too many requests");
        base.push_back(base.back() + slots[i].requests.size());
        groups += slots[i].shared;
    }
    requests.reserve(base.back());
    for (Slot& s : slots) {
        requests.insert(requests.end(), s.requests.begin(), s.requests.end());
        std::vector<Request>{}.swap(s.requests);
    }

    // The frames: whose bytes each round brought, when each request arrived and its reply left.
    std::unordered_map<unsigned, unsigned> by_peer;
    for (unsigned i = 0; i < m.slots; ++i)
        if (!by_peer.emplace((peers[i].ip >> 24) * 65536u + ntohs(peers[i].port), i).second)
            errx(1, "indistinguishable peer in slot %u", i);
    struct Wire { Stream stream{}; uint32_t next = 0; }; // Next is the first request without all its bytes.
    std::vector<Wire> rx(m.slots), tx(m.slots);
    std::vector<Share> shares;
    std::vector<uint32_t> order; // Requests by their arrival
    order.reserve(requests.size());
    std::vector<Range> before;
    Clock clock(pairs);
    size_t round = SIZE_MAX, batch = 0, other_sent = 0, cut_frames = 0, unpolled = 0, broadcasts = 0, noted_late = 0;
    uint64_t sent = 0, left = 0;
    int64_t known_until = INT64_MAX; // From then on the server works on requests that the words don't finish.
    // The card cuts a longer packet into frames (TSO), and a TX_RESULT counts it once. They leave within 1 us, sometimes
    // with another connection's frame between them. If that takes two packets for one, the counts differ at the end.
    auto cut_off_last = [&](const Frame& f) {
        for (const Frame* p = &f; p-- != frames.data() && (f.stamp - p->stamp) % Clock::wrap * 1000 < h.khz;)
            if ((p->flags & (SENT | OTHER)) == SENT && p->client == f.client && p->port == f.port)
                return p->length >= 1400 && p->seq + p->length == f.seq;
        return false;
    };
    // Adds the frame and returns the bytes up to which all have come.
    auto add = [&](Wire& wire, const Frame& f) {
        before = wire.stream.seen;
        wire.stream.receive(f, 0, 0);
        wire.stream.edges.clear();
        const auto& seen = wire.stream.seen;
        return seen.empty() || seen.front().first ? 0 : seen.front().end;
    };
    for (const Frame& f : frames) {
        const int64_t time = clock.tsc(clock.nic(f));
        const bool mine = f.flags & SENT, other = f.flags & OTHER;
        if (mine) {
            if (other && f.port != 0x0800 && f.port != 0x0806) { // The kernel's, from the same MAC: IPv6, LLDP
                ++other_sent;
                continue;
            }
            // The card loops a broadcast of its own back, so the sniffer has each twice.
            if (other && f.client == 0xff && broadcasts++ % 2) continue;
            if (!other && f.length && cut_off_last(f)) ++cut_frames;
            else {
                while (matched && batches[batch].end <= sent) ++batch;
                // The first batch also has what left before the recording. While it accepts connections, ntcp notes some
                // packets late. No request of the window depends on what left before it.
                if (batch && time + slack < batches[batch].earliest && time < begin) ++noted_late;
                else if (batch && time + slack < batches[batch].earliest)
                    errx(1, "sent frame %lu left %ld ticks before its hand-over, accepted=%lu", sent,
                         batches[batch].earliest - time, accepted);
                ++sent;
            }
        } else {
            // As queued() in latency.cc for ntcp, whose last poll is before the stop
            if (((f.flags & NEITHER) && !(other && f.port == 0x0806 && f.client == 0xff)) || time > m.stop.tsc) continue;
            if (!left) {
                if (round + 1 == rounds.size() && time > last + slack) { // After the last poll, before the stop
                    ++unpolled;
                    continue;
                }
                if (++round == rounds.size()) errx(1, "more received frames than the rounds count");
                left = rounds[round].frames;
                rounds[round].first = shares.size();
            }
            --left;
        }
        if (other || (!(f.flags & SYN) && !f.length)) {
            if (!mine) ++rounds[round].without_data;
            continue;
        }
        auto peer = by_peer.find(f.client * 65536u + f.port);
        if (peer == by_peer.end()) errx(1, "no slot for peer .%u:%u", f.client, f.port);
        const unsigned slot = peer->second;
        Wire& wire = (mine ? tx : rx)[slot];
        const int64_t whole = add(wire, f);
        const std::span own(requests.data() + base[slot], base[slot + 1] - base[slot]);
        if (mine) {
            for (; wire.next < own.size() && own[wire.next].out <= whole; ++wire.next) {
                own[wire.next].departure = time;
                own[wire.next].batch = batch;
            }
            continue;
        }
        const size_t first = shares.size();
        for (Range fresh : without(wire.stream.seen, before)) {
            if (fresh.end > slots[slot].in) known_until = std::min(known_until, rounds[round].time);
            for (uint32_t i = wire.next; i < own.size() && (i ? own[i - 1].in : 27) < fresh.end; ++i)
                if (own[i].in > fresh.first && (shares.size() == first || shares.back().request < base[slot] + i))
                    shares.push_back({base[slot] + i, 0});
        }
        for (size_t i = first; i < shares.size(); ++i) shares[i].sharers = shares.size() - first;
        rounds[round].without_data += shares.size() == first;
        for (; wire.next < own.size() && own[wire.next].in <= whole; ++wire.next) {
            own[wire.next].arrival = time;
            own[wire.next].round = round;
            order.push_back(base[slot] + wire.next);
        }
    }
    if (left || round + 1 != rounds.size()) errx(1, "fewer received frames than the rounds count");
    if (matched && sent < accepted) errx(1, "%lu sent frames but %lu accepted packets", sent, accepted);
    rounds.push_back({0, 0, 0, 0, uint32_t(shares.size())});

    // Time the thread did not have. What is in both sources counts as a stop.
    const Taken t = taken(argv[3], {INT64_MIN, INT64_MAX});
    if (t.first > begin || t.end < end) errx(1, "taken.bin doesn't cover the measurement window");
    struct Lost { size_t pieces = 0; double ns = 0, longest = 0; } lost[LR_IDLE + 1]; // In the window. 0 has the stops.
    auto lose = [&](unsigned kind, double from, double to) {
        if (from >= to) return;
        ++lost[kind].pieces;
        lost[kind].ns += to - from;
        lost[kind].longest = std::max(lost[kind].longest, to - from);
    };
    for (Range r : stops.kept) lose(0, std::max(r.first, begin) * ns, std::min(r.end, end) * ns);
    std::vector<std::span<const lr_taken>> blocks; // Again, as taken() joins the pieces. They lie inside each other.
    const lr_counters* c = nullptr;
    for (Input in(argv[3]); in.left;) {
        const auto& b = in.take<lr_block>(1).front();
        if (b.tag == 'T') blocks.push_back(in.take<lr_taken>(b.bytes / sizeof(lr_taken)));
        else if (b.tag == 'C') c = &in.take<lr_counters>(1).front();
        else in.take<char>(b.bytes);
    }
    for (auto block : blocks)
        for (const lr_taken& p : block) {
            const unsigned kind = p.source & 255;
            if (!kind || kind > LR_IDLE) errx(1, "unknown kind %u in %s", kind, argv[3]);
            const double from = double(begin - t.first) * ns, to = double(end - t.first) * ns; // The window since c->begin
            lose(kind, std::max(double(p.begin - c->begin), from), std::min(double(p.end - c->begin), to));
        }
    struct Cut { int64_t first, end; Part part; };
    std::vector<Cut> cuts;
    for (Range r : stops.kept) cuts.push_back({r.first, r.end, STOPPED});
    for (Range r : without(t.ranges, stops.kept)) cuts.push_back({r.first, r.end, TAKEN});
    std::ranges::sort(cuts, {}, &Cut::first);
    // Adds what the cuts take from a stretch to their parts and returns the rest.
    auto uncut = [&](int64_t from, int64_t to, double* parts) {
        if (to <= from) return int64_t(0);
        int64_t rest = to - from;
        for (auto c = std::ranges::upper_bound(cuts, from, {}, &Cut::end); c != cuts.end() && c->first < to; ++c) {
            const int64_t n = std::min(c->end, to) - std::max(c->first, from);
            parts[c->part] += n;
            rest -= n;
        }
        return rest;
    };

    // The requests that count.
    std::ranges::stable_sort(order, {}, [&](uint32_t r) { return requests[r].arrival; });
    std::vector<uint32_t> scored;
    std::vector<int64_t> totals;
    size_t never_arrived = requests.size() - order.size(), never_left = 0, at_end = 0, late = 0, early = 0, inside = 0;
    int64_t latest = 0, earliest = 0;
    for (uint32_t r : order) {
        const Request& q = requests[r];
        if (q.arrival < begin || q.arrival >= end) continue;
        if (q.end > known_until) { ++at_end; continue; }
        if (q.departure == INT64_MIN) { ++never_left; continue; }
        if (q.departure < q.arrival) errx(1, "a reply left before its request arrived");
        // A can only come after the end of its receive, and D before its write, by an error of the clocks.
        const int64_t a = q.arrival - rounds[q.round].end;
        const int64_t d = q.write - q.departure;
        late += a > 0;
        early += d > 0;
        latest = std::max(latest, a);
        earliest = std::max(earliest, d);
        inside += matched && batches[q.batch].latest <= q.end;
        if (std::min(q.departure, std::max(q.end, matched ? batches[q.batch].latest : q.end)) > t.end)
            errx(1, "taken.bin ends before the last hand-over");
        scored.push_back(r);
        totals.push_back(q.departure - q.arrival);
    }
    fprintf(stderr, "clock errors: arrivals_after_receive=%zu max_ns=%.3f departures_before_write=%zu max_ns=%.3f\n", late,
            latest * ns, early, earliest * ns);
    if (latest > slack || earliest > slack) errx(1, "the clocks differ by more than 1 us");
    if (scored.empty()) errx(1, "no request in the measurement window");
    // Around a percentile: all requests between two nearest ranks, ties included, as fill_bands() in latency.cc
    struct Band { int64_t low, high; size_t requests = 0; std::array<long double, PARTS + 1> sums{}; };
    auto at = [&](size_t per_million) {
        auto pos = totals.begin() + ((totals.size() * per_million + 999'999) / 1'000'000 - 1);
        std::ranges::nth_element(totals, pos);
        return *pos;
    };
    Band bands[] = {{INT64_MIN, INT64_MAX}, {at(495'000), at(505'000)}, {at(989'000), at(991'000)}};
    std::vector<int64_t>{}.swap(totals);

    FILE* csv = argc == 8 ? fopen(argv[7], "w") : nullptr;
    if (argc == 8 && !csv) err(1, "%s", argv[7]);
    if (csv) {
        fputs("slot,request,A,D", csv);
        for (auto name : names) fprintf(csv, ",%s", name);
        fputc('\n', csv);
    }

    // Second pass: the steps in order of time together with the arrivals and the ends of the requests. Every step adds to
    // running sums, and a request's parts are what they grew by in its time.
    std::vector<uint32_t> ends = scored;
    auto finish = [&](uint32_t r) {
        const Request& q = requests[r];
        return std::clamp(q.end, q.arrival, q.departure);
    };
    std::ranges::stable_sort(ends, {}, finish);
    std::vector<uint32_t> rank(requests.size()); // From 1. 0 for a request whose arrival is not known
    for (size_t i = 0; i < order.size(); ++i) rank[order[i]] = i + 1;
    std::vector<uint32_t>{}.swap(order);
    Fenwick work{std::vector<double>(requests.size() + 1)}; // By the order of arrival
    double sums[PARTS] = {}; // Of the parts without a request, and of the two kinds of preemption
    std::vector<std::array<double, PARTS>> alive(1); // A request's own work, without the sums at its arrival
    std::vector<uint32_t> place(requests.size()), unused; // In alive, 0 if it is not
    double residual = 0;
    auto snapshot = [&](uint32_t r, double* parts, int sign) {
        parts[EARLIER] += sign * work.upto(rank[r] - 1);
        parts[LATER] += sign * (work.total - work.upto(rank[r]));
        for (int i = NO_DATA; i <= TAKEN; ++i) parts[i] += sign * sums[i];
    };
    auto arrive = [&](uint32_t r) {
        if (unused.empty()) {
            unused.push_back(alive.size());
            alive.emplace_back();
        }
        place[r] = unused.back();
        unused.pop_back();
        alive[place[r]] = {};
        snapshot(r, alive[place[r]].data(), -1);
    };
    auto leave = [&](uint32_t r) {
        const Request& q = requests[r];
        double* parts = alive[place[r]].data();
        snapshot(r, parts, 1);
        const int64_t from = finish(r);
        const int64_t first = matched ? std::clamp(batches[q.batch].earliest, from, q.departure) : from;
        const int64_t handed = matched ? std::clamp(batches[q.batch].latest, first, q.departure) : from;
        parts[WAITS] += uncut(from, first, parts);
        parts[HAND_OVER] += uncut(first, handed, parts);
        parts[matched ? NIC : HAND_OVER] += q.departure - handed;
        const int64_t total = q.departure - q.arrival;
        const double error = std::abs(std::accumulate(parts, parts + PARTS, 0.0) - total);
        residual = std::max(residual, error);
        const unsigned slot = std::ranges::upper_bound(base, r) - base.begin() - 1;
        if (!(error <= 1) || *std::min_element(parts, parts + PARTS) < -1)
            errx(1, "slot %u request %u: the parts differ from the whole by %f ticks or one is negative", slot, r - base[slot], error);
        for (Band& b : bands) {
            if (total < b.low || total > b.high) continue;
            ++b.requests;
            for (int i = 0; i < PARTS; ++i) b.sums[i] += parts[i];
            b.sums[PARTS] += total;
        }
        if (csv) {
            fprintf(csv, "%u,%u,%ld,%ld", slot, r - base[slot], q.arrival - begin, q.departure - begin);
            for (int i = 0; i < PARTS; ++i) fprintf(csv, ",%.6f", parts[i] * ns);
            fputc('\n', csv);
        }
        unused.push_back(place[r]);
        place[r] = 0;
    };
    size_t arrivals = 0, finished = 0, cut = 0;
    // Work of one kind from one time to the next
    auto spend = [&](Part part, uint32_t id, double ticks) {
        auto give = [&](uint32_t r, double ticks) {
            if (rank[r]) work.add(rank[r], ticks);
            else sums[REST] += ticks;
            if (place[r]) alive[place[r]][part] += ticks;
        };
        if (part == RECEIVE) {
            const Round& r = rounds[id];
            ticks /= r.frames;
            sums[NO_DATA] += ticks * r.without_data;
            for (size_t i = r.first; i < rounds[id + 1].first; ++i) give(shares[i].request, ticks / shares[i].sharers);
        } else if (part <= WRITE) {
            const Owners& o = owners[id];
            for (unsigned i = 0; i < o.count; ++i) give(base[o.slot] + o.first + i, ticks / o.count);
            if (!o.count) sums[REST] += ticks;
        } else sums[part] += ticks;
    };
    walk(words, w, [](auto...) {}, [&](Part part, uint32_t id, int64_t from, int64_t to) {
        while (true) {
            while (cut < cuts.size() && cuts[cut].end <= from) ++cut;
            const bool taken = cut < cuts.size() && cuts[cut].first <= from;
            while (arrivals < scored.size() && requests[scored[arrivals]].arrival <= from) arrive(scored[arrivals++]);
            while (finished < ends.size() && finish(ends[finished]) <= from) leave(ends[finished++]);
            if (from == to) break;
            int64_t next = to;
            if (cut < cuts.size()) next = std::min(next, taken ? cuts[cut].end : cuts[cut].first);
            if (arrivals < scored.size()) next = std::min(next, requests[scored[arrivals]].arrival);
            if (finished < ends.size()) next = std::min(next, finish(ends[finished]));
            spend(taken ? cuts[cut].part : part, id, next - from);
            from = next;
        }
    });
    if (finished != scored.size()) errx(1, "%zu of %zu requests end after the last word", scored.size() - finished, scored.size());
    if (csv && (ferror(csv) || fclose(csv))) err(1, "writing %s", argv[7]);

    puts("part,mean_ns,around_p50_mean_ns,around_p99_mean_ns,requests");
    for (int i = 0; i <= PARTS; ++i) {
        printf("%s", i < PARTS ? names[i] : "total");
        for (const Band& b : bands) printf(",%.6Lf", b.sums[i] * ns / b.requests);
        if (i == PARTS) printf(",%zu/%zu/%zu\n", bands[0].requests, bands[1].requests, bands[2].requests);
        else puts(",");
    }
    const size_t epochs = words.size() - std::accumulate(counts.begin(), counts.end(), size_t(0));
    fprintf(stderr, "words=%zu ROUND=%zu READ_IN=%zu READ=%zu WRITE=%zu REQUEST=%zu RX_END=%zu FREE=%zu EMPTY=%zu TX_RESULT=%zu "
            "EPOCH=%zu\n",
            words.size(), counts[ROUND], counts[READ_IN], counts[READ_OUT], counts[WRITE_IN], counts[REQUEST], counts[RX_END],
            counts[FREE], counts[EMPTY], counts[TX_RESULT], epochs);
    fprintf(stderr, "requests=%zu scored=%zu groups_of_several=%zu left_out: never_arrived=%zu never_left=%zu at_end=%zu cut_off=%zu\n",
            requests.size(), scored.size(), groups, never_arrived, never_left, at_end, cut_off);
    int64_t repeated[2] = {};
    for (unsigned i = 0; i < m.slots; ++i)
        for (Wire* wire : {&rx[i], &tx[i]})
            for (Range r : wire->stream.repeated) repeated[wire == &tx[i]] += r.end - r.first;
    fprintf(stderr, "repeated_rx_bytes=%ld repeated_tx_bytes=%ld other_sent_frames=%zu cut_by_card=%zu sent_after_last_word=%lu received_after_last_poll=%zu sent_noted_late=%zu "
            "max_residual_ticks=%.3g\n", repeated[0], repeated[1], other_sent, cut_frames, matched ? sent - accepted : 0, unpolled, noted_late, residual);
    fprintf(stderr, "handed_over_in_own_write=%zu later=%zu\n", inside, matched ? scored.size() - inside : 0);
    constexpr const char* kinds[] = {"stop", "LR_IRQ", "LR_THREAD", "LR_SOFTIRQ", "LR_RESCHED", "LR_IDLE"};
    for (unsigned i = 0; i <= LR_IDLE; ++i)
        fprintf(stderr, "in the window: %s number=%zu total_ns=%.0f longest_ns=%.0f\n", kinds[i], lost[i].pieces, lost[i].ns,
                lost[i].longest);
}
