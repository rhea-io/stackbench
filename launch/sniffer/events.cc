/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
// Where the time of every Masstree request on ntcp went between its arrival at the card, by the card's own stamp, and the
// hand-over of its reply to the card, from marks.bin (frameworks/record/sb_events.h), frames.bin (frameworks/record/
// sb_frames.h) and taken.bin (linux_record.h). A fourth file has pairs of the card's clock and the TSC and the gaps in the
// polling of another CPU, laid out as sniff.bin (nic_sniffer.c). Its frames aren't read.
//
// The words cut the thread's time into steps without gaps. Each step works for one or more requests, with the same share
// of the CPU for each: a receive for its frames alike, and a frame's share for the requests it brought new bytes of, a
// read or write for the requests whose bytes it took, a turn for its one request. Until the end W of the last write
// with bytes of its reply, a request's time is its own shares (execution), those of the other requests by their order of
// arrival (queueing), with the later ones on its own connection apart, and what worked for nobody. After W the reply waits
// for its hand-over. A write can also hand it over itself. Then the request ends inside that write.
#include <arpa/inet.h>
#include <array>
#include <cinttypes>
#include <cmath>
#include <numeric>
#include <utility>

#include "capture.hh"
#include "../../frameworks/record/sb_events.h"

namespace {
enum Part : uint8_t { RECEIVE, READ, TURN, WRITE, EARLIER, LATER_SAME, LATER, NO_DATA, FREEING, REST, POLL, STOPPED, TAKEN,
                      WAITS, PARTS };
constexpr const char* names[PARTS] = {
    "execution.receive", "execution.read", "execution.turn", "execution.write", "queueing.earlier_requests",
    "queueing.later_requests_same_connection", "queueing.later_requests_other_connections",
    "queueing.frames_without_data", "queueing.freeing", "queueing.other", "waiting.poll",
    "preemption.stopped", "preemption.cpu_taken", "queueing.answer_waits"};

// frames.bin: this head, then every frame that DPDK's queue received and every packet that it took to send, in order. An
// entry has header fields as they stand in the frame, and the low 48 bits of the card's stamp or of the TSC before the send.
struct Frames {
    char magic[8];
    uint32_t version, streams;
    struct { uint16_t sent, queue; uint32_t zero; uint64_t entries; } received, sent;
};
struct Entry {
    uint16_t bytes, time[3], port;
    uint8_t client, flags; // The last byte of its address. The TCP header's words in bits 4-7, SYN in bit 1.
    uint32_t seq;
    Frame frame() const {
        const uint64_t stamp = time[0] | uint64_t(time[1]) << 16 | uint64_t(time[2]) << 32;
        const uint16_t length = ntohs(bytes) - 20 - (flags >> 4) * 4;
        return {stamp, length, ntohl(seq), ntohs(port), client, uint8_t(flags & 2 ? SYN : 0)};
    }
};
static_assert(sizeof(Frames) == 48 && sizeof(Entry) == 16);

// The kinds of words: 0 to 2 as they are, a MARK as 3 + its subtype.
enum Word : unsigned {
    ROUND = SB_EVENT_ROUND, READ_OUT = SB_EVENT_READ, WRITE_IN = SB_EVENT_WRITE, MARK = SB_EVENT_MARK,
    RX_END = MARK + SB_EVENT_RX_END, READ_IN = MARK + SB_EVENT_READ_IN, REQUEST = MARK + SB_EVENT_REQUEST,
    EMPTY = MARK + SB_EVENT_EMPTY, FREE = MARK + SB_EVENT_FREE, TX_RESULT = MARK + SB_EVENT_TX_RESULT,
    EPOCH = MARK + SB_EVENT_EPOCH, WORDS
};

// Goes through the words in order and refuses an order or a time that can't be. event(word, fd, count, time, id) gets
// every word but EPOCH and TX_RESULT, and step(part, id, from, to) the step that ends at a word, before it. No word ends
// the last one. A part is that of a step whose work has an owner. Receives have ids of their own, and reads, turns and
// writes one series together, in which the turn that a READ starts follows its read.
template<class Event, class Step>
void walk(std::span<const uint64_t> words, const sb_events_writer& w, Event event, Step step) {
    Part outer = POLL;
    bool round = false, freeing = false, epoch = false;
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
        if (kind == TX_RESULT) continue; // Without a time. frames.bin has what was sent.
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
            if (!count) refuse("ROUND without frames");
            if (!call) outer = REST;
            round = true;
            ++rounds;
            break;
        case RX_END:
            if (count || !call) refuse("RX_END outside a read or write");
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
        epoch = false;
    }
    if (freeing || epoch || outer == READ) errx(1, "the words end in a FREE, a read or after an EPOCH");
    step(round ? RECEIVE : outer, round ? rounds - 1 : id, last, INT64_MAX);
}

struct Request {
    int64_t in, out;          // Where its bytes and those of its reply end in the connection's streams
    int64_t read;             // The READ that took the last of them
    int64_t write, end;       // The last write for its reply, and its end (W)
    int64_t arrival = 0, handed = INT64_MAX;
    int64_t done() const { return std::max(std::min(end, handed), arrival); } // From then on no work counts for it.
};
struct Owners { uint32_t first = 0; uint16_t slot = 0, count = 0; }; // Requests of a connection one after the other
struct Round { int64_t time, end; uint32_t frames, without_data, first = 0; }; // First of its shares
struct Share { uint32_t request; uint16_t slot, sharers; }; // Of a frame, with all requests it brought bytes of

unsigned request_bytes(bool replace) { return replace ? 85 : 19; }
unsigned reply_bytes(uint16_t number, bool replace) { // MessagePack encodes the low 16 bits of the number.
    return (replace ? 3 : 68) + (number < 128 ? 1 : number < 256 ? 2 : 3);
}

// A connection in the words. Masstree answers all whole requests it has before it reads the connection again. So the
// replies since a READ are those of a group, whose first request the READ completed. Each further one has a REQUEST.
struct Slot {
    struct Call { uint32_t id; int64_t begin, end, from, to; }; // Bytes and time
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
                const Call* read = own(reads, input, in, request);
                const Call* write = own(writes, output, out, request);
                requests.push_back({in, out, read->to, write->from, write->to});
            }
            if (!last && received - in >= 85) errx(1, "slot %u request %zu: a whole request unanswered", slot, requests.size());
            shared += group.size() > 1;
            std::erase_if(reads, [&](const Call& c) { return c.end <= in; });
        }
        writes.clear();
        group.clear();
    }
};

// One direction of a connection on the wire
struct Wire {
    Stream stream{};
    std::vector<Range> before{}; // The bytes seen before the last frame
    uint32_t next = 0;           // The first request without all its bytes
    int64_t add(const Frame& f) {
        before = stream.seen;
        stream.receive(f, 0, 0);
        stream.edges.clear();
        return whole();
    }
    // The bytes up to which all have come
    int64_t whole() const { return stream.seen.empty() || stream.seen[0].first ? 0 : stream.seen[0].end; }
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
    if (argc != 8 && argc != 9)
        errx(1, "usage: %s marks.bin frames.bin taken.bin sniff.bin measurement_epoch_unix_us duration_secs ring_loss "
                "[requests.csv]", argv[0]);
    Input marks(argv[1]), recorded(argv[2]), sniff(argv[4]);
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
    const auto& f = recorded.take<Frames>(1).front();
    if (memcmp(f.magic, "SBFRAME", 8) || f.version != 1 || f.streams != 2 || f.received.sent || f.sent.sent != 1)
        errx(1, "invalid SBFRAME v1 header, or more than one queue each way");
    const auto received = recorded.take<Entry>(f.received.entries), sent = recorded.take<Entry>(f.sent.entries);
    const auto& h = sniff.take<Sniff>(1).front();
    if (memcmp(h.magic, "SBSNIFF", 8)) errx(1, "invalid SBSNIFF header");
    const auto pairs = sniff.take<Pair>(h.pairs);
    sniff.take<Frame>(h.records);
    const auto gaps = sniff.take<Range>(sniff.take<uint64_t>(1).front());
    for (size_t i = 0; i < gaps.size(); ++i)
        if (gaps[i].first >= gaps[i].end || gaps[i].first < (i ? gaps[i - 1].end : 0))
            errx(1, "invalid sniffer poll gap %zu", i);
    if (marks.left || recorded.left || sniff.left) errx(1, "unexpected capture size");
    const auto epoch = number<int64_t>(argv[5]);
    const auto duration = number<double>(argv[6]);
    const auto loss = number<uint64_t>(argv[7]);
    if (loss) errx(1, "%lu frames were lost before ntcp, so the stamps of their repeats are late", loss);
    if (epoch <= 0 || epoch > m.stop.ns / 1000 || epoch * 1000 < m.start.ns
        || !(duration > 0 && duration * 1e9 <= m.stop.ns - epoch * 1000))
        errx(1, "measurement window outside SBMARKS recording");
    auto tsc = [&](int64_t unix_ns) { // First tick at or after it, as in latency.cc
        auto elapsed = (unix_ns - m.start.ns) * __int128(m.stop.tsc - m.start.tsc);
        return m.start.tsc + int64_t((elapsed + (m.stop.ns - m.start.ns - 1)) / (m.stop.ns - m.start.ns));
    };
    const int64_t begin = tsc(epoch * 1000), end = tsc(epoch * 1000 + std::llround(duration * 1e9));
    if (int64_t(w.first) > begin || int64_t(w.last) < end) errx(1, "the words don't cover the measurement window");
    Clock card(pairs); // From the card's clock to the TSC
    if (pairs.front().tsc > int64_t(w.first) || pairs.back().tsc < int64_t(w.last))
        errx(1, "the clock pairs don't cover the words");
    const double ns = 1e9 / m.hz;
    const int64_t slack = m.hz / 1'000'000; // The two clocks may differ by 1 us.

    // First pass over the words: the requests, and who owns which step.
    Stops stops{gaps, m.hz / 10000}; // 100 us
    std::vector<Slot> slots(m.slots);
    std::vector<Owners> owners;
    std::vector<Round> rounds;
    rounds.reserve(m.rounds);
    std::array<size_t, WORDS> counts{};
    Slot* writing = nullptr;
    size_t cut_off = 0, groups = 0;
    walk(words, w, [&](unsigned kind, uint32_t fd, uint32_t count, int64_t time, uint32_t id) {
        ++counts[kind];
        stops.mark(time);
        if (owners.size() < id + 2u) owners.resize(id + 2u);
        if (kind == ROUND) rounds.push_back({time, time, count, count});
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
        if (part == WRITE && !writing->writes.empty() && writing->writes.back().id == id) writing->writes.back().to = to;
    });
    if (rounds.size() != m.rounds) errx(1, "round count %zu differs from SBMARKS header %lu", rounds.size(), m.rounds);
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

    // The frames: whose bytes each round brought, when each request arrived and when its reply was handed over.
    std::vector<int16_t> slot_of(1 << 24, -1); // By the last byte of the client's address and its port
    auto slot_at = [&](unsigned client, unsigned port) -> int16_t& { return slot_of[client << 16 | port]; };
    for (unsigned i = 0; i < m.slots; ++i)
        if (std::exchange(slot_at(peers[i].ip >> 24, ntohs(peers[i].port)), i) >= 0)
            errx(1, "indistinguishable peer in slot %u", i);
    std::vector<Wire> rx(m.slots), tx(m.slots);
    std::vector<Share> shares;
    std::vector<uint32_t> order; // Requests by their arrival
    order.reserve(requests.size());
    int64_t known_until = stops.marks.end; // Or until the server works on requests that the words don't finish
    int64_t latest = INT64_MIN;            // Arrival after the end of its receive, by an error of the clocks
    size_t frame = 0;
    for (Round& r : rounds) {
        r.first = shares.size();
        if (r.frames > received.size() - frame) errx(1, "the rounds count more frames than frames.bin has");
        for (const size_t stop = frame + r.frames; frame < stop; ++frame) {
            const Frame f = received[frame].frame();
            const int slot = slot_at(f.client, f.port);
            if (slot < 0 || (!f.length && !(f.flags & SYN))) continue;
            Wire& wire = rx[slot];
            const int64_t time = card.tsc(card.nic(f)), whole = wire.add(f);
            latest = std::max(latest, time - r.end);
            if (time - r.end > slack)
                errx(1, "received frame %zu: %.0f ns after the end of its receive", frame, (time - r.end) * ns);
            const std::span own(requests.data() + base[slot], base[slot + 1] - base[slot]);
            const size_t first = shares.size();
            for (Range fresh : without(wire.stream.seen, wire.before)) {
                if (fresh.end > slots[slot].in) known_until = std::min(known_until, r.time);
                for (uint32_t i = wire.next; i < own.size() && (i ? own[i - 1].in : 27) < fresh.end; ++i)
                    if (own[i].in > fresh.first && (shares.size() == first || shares.back().request < base[slot] + i))
                        shares.push_back({base[slot] + i, uint16_t(slot), 0});
            }
            for (size_t i = first; i < shares.size(); ++i) shares[i].sharers = shares.size() - first;
            r.without_data -= shares.size() > first;
            for (; wire.next < own.size() && own[wire.next].in <= whole; ++wire.next) {
                if (r.time > own[wire.next].read) errx(1, "received frame %zu: slot %u read it before it came", frame, slot);
                own[wire.next].arrival = time;
                order.push_back(base[slot] + wire.next);
            }
        }
    }
    if (frame != received.size()) errx(1, "the rounds count %zu of %zu received frames", frame, received.size());
    for (const Entry& e : sent) {
        const Frame f = e.frame();
        const int slot = slot_at(f.client, f.port);
        if (slot < 0 || (!f.length && !(f.flags & SYN))) continue;
        const int64_t time = m.start.tsc + (int64_t((f.stamp - uint64_t(m.start.tsc)) << 16) >> 16);
        const int64_t whole = tx[slot].add(f);
        for (uint32_t& i = tx[slot].next; base[slot] + i < base[slot + 1]; ++i) {
            Request& q = requests[base[slot] + i];
            if (q.out > whole) break;
            q.handed = time;
            if (time < q.write)
                errx(1, "slot %u request %u: handed over %.0f ns before its write", slot, i, (q.write - time) * ns);
        }
    }
    for (unsigned i = 0; i < m.slots; ++i) {
        const int64_t came = rx[i].whole(), left = tx[i].whole();
        if (came < slots[i].received) errx(1, "slot %u: read %ld bytes, but %ld arrived", i, slots[i].received, came);
        if (left > slots[i].wrote) errx(1, "slot %u: wrote %ld bytes, but sent %ld", i, slots[i].wrote, left);
    }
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
    auto slot_with = [&](uint32_t r) { return unsigned(std::ranges::upper_bound(base, r) - base.begin() - 1); };
    std::ranges::stable_sort(order, {}, [&](uint32_t r) { return requests[r].arrival; });
    std::vector<uint32_t> scored;
    std::vector<int64_t> totals;
    size_t at_end = 0, inside = 0;
    for (uint32_t r : order) {
        const Request& q = requests[r];
        if (q.arrival < begin || q.arrival >= end) continue;
        if (q.done() > known_until) { ++at_end; continue; }
        if (const unsigned slot = slot_with(r); q.handed == INT64_MAX)
            errx(1, "slot %u request %u: no hand-over in frames.bin", slot, r - base[slot]);
        if (q.handed < q.arrival) errx(1, "a reply was handed over before its request arrived");
        if (q.handed > t.end) errx(1, "taken.bin ends before the last hand-over");
        inside += q.handed < q.end;
        scored.push_back(r);
        totals.push_back(q.handed - q.arrival);
    }
    if (scored.empty()) errx(1, "no request in the measurement window");
    // Around a percentile: all requests between two nearest ranks, ties included, as fill_bands() in latency.cc
    struct Band { int64_t low, high; size_t requests = 0, shared = 0, together = 0; std::array<long double, PARTS + 1> sums{}; };
    auto at = [&](size_t per_million) {
        auto pos = totals.begin() + ((totals.size() * per_million + 999'999) / 1'000'000 - 1);
        std::ranges::nth_element(totals, pos);
        return *pos;
    };
    Band bands[] = {{INT64_MIN, INT64_MAX}, {at(495'000), at(505'000)}, {at(989'000), at(991'000)}};
    std::vector<int64_t>{}.swap(totals);

    FILE* csv = argc == 9 ? fopen(argv[8], "w") : nullptr;
    if (argc == 9 && !csv) err(1, "%s", argv[8]);
    if (csv) {
        fputs("slot,request,arrival,end", csv);
        for (auto name : names) fprintf(csv, ",%s", name);
        fputc('\n', csv);
    }

    // Second pass: the steps in order of time together with the arrivals and the ends of the requests. Every step adds to
    // running sums, and a request's parts are what they grew by in its time.
    std::vector<uint32_t> ends = scored;
    auto finish = [&](uint32_t r) { return requests[r].done(); };
    std::ranges::stable_sort(ends, {}, finish);
    std::vector<uint32_t> rank(requests.size()); // From 1
    for (size_t i = 0; i < order.size(); ++i) rank[order[i]] = i + 1;
    std::vector<uint32_t>{}.swap(order);
    Fenwick work{std::vector<double>(requests.size() + 1)}; // By the order of arrival
    std::vector<double> done(requests.size()); // All work on each request, also on those that don't count
    std::vector<uint32_t> begun(m.slots);      // The last request of each connection with any
    double sums[PARTS] = {}; // Of the parts without a request, and of the two kinds of preemption
    std::vector<std::array<double, PARTS>> alive(1); // A request's own work, without the sums at its arrival
    std::vector<uint32_t> place(requests.size()), unused; // In alive, 0 if it is not
    double residual = 0;
    auto snapshot = [&](uint32_t r, double* parts, int sign) {
        parts[EARLIER] += sign * work.upto(rank[r] - 1);
        const double same = std::accumulate(done.begin() + r + 1, done.begin() + std::max(r, begun[slot_with(r)]) + 1, 0.0);
        parts[LATER_SAME] += sign * same;
        parts[LATER] += sign * (work.total - work.upto(rank[r]) - same);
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
        parts[WAITS] += uncut(finish(r), q.handed, parts);
        const int64_t total = q.handed - q.arrival;
        const double error = std::abs(std::accumulate(parts, parts + PARTS, 0.0) - total);
        residual = std::max(residual, error);
        const unsigned slot = slot_with(r);
        if (!(error <= 1) || *std::min_element(parts, parts + PARTS) < -1)
            errx(1, "slot %u request %u: the parts differ from the whole by %f ticks or one is negative", slot, r - base[slot], error);
        uint32_t first_read = r, end_read = r + 1; // The requests whose last bytes the same READ took
        while (first_read > base[slot] && requests[first_read - 1].read == q.read) --first_read;
        while (end_read < base[slot + 1] && requests[end_read].read == q.read) ++end_read;
        for (Band& b : bands) {
            if (total < b.low || total > b.high) continue;
            ++b.requests;
            b.shared += end_read - first_read > 1;
            b.together += end_read - first_read;
            for (int i = 0; i < PARTS; ++i) b.sums[i] += parts[i];
            b.sums[PARTS] += total;
        }
        if (csv) {
            fprintf(csv, "%u,%u,%ld,%ld", slot, r - base[slot], q.arrival - begin, q.handed - begin);
            for (int i = 0; i < PARTS; ++i) fprintf(csv, ",%.6f", parts[i] * ns);
            fputc('\n', csv);
        }
        unused.push_back(place[r]);
        place[r] = 0;
    };
    size_t started = 0, finished = 0, cut = 0;
    // Work of one kind from one time to the next
    auto spend = [&](Part part, uint32_t id, double ticks) {
        auto give = [&](unsigned slot, uint32_t r, double ticks) {
            begun[slot] = std::max(begun[slot], r);
            work.add(rank[r], ticks);
            done[r] += ticks;
            if (place[r]) alive[place[r]][part] += ticks;
        };
        if (part == RECEIVE) {
            const Round& r = rounds[id];
            ticks /= r.frames;
            sums[NO_DATA] += ticks * r.without_data;
            for (const Share& s : std::span(shares).subspan(r.first, rounds[id + 1].first - r.first))
                give(s.slot, s.request, ticks / s.sharers);
        } else if (part <= WRITE) {
            const Owners& o = owners[id];
            for (unsigned i = 0; i < o.count; ++i) give(o.slot, base[o.slot] + o.first + i, ticks / o.count);
            if (!o.count) sums[REST] += ticks;
        } else sums[part] += ticks;
    };
    walk(words, w, [](auto...) {}, [&](Part part, uint32_t id, int64_t from, int64_t to) {
        while (true) {
            while (cut < cuts.size() && cuts[cut].end <= from) ++cut;
            const bool taken = cut < cuts.size() && cuts[cut].first <= from;
            while (started < scored.size() && requests[scored[started]].arrival <= from) arrive(scored[started++]);
            while (finished < ends.size() && finish(ends[finished]) <= from) leave(ends[finished++]);
            if (from == to || finished == ends.size()) break;
            int64_t next = to;
            if (cut < cuts.size()) next = std::min(next, taken ? cuts[cut].end : cuts[cut].first);
            if (started < scored.size()) next = std::min(next, requests[scored[started]].arrival);
            if (finished < ends.size()) next = std::min(next, finish(ends[finished]));
            spend(taken ? cuts[cut].part : part, id, next - from);
            from = next;
        }
    });
    if (csv && (ferror(csv) || fclose(csv))) err(1, "writing %s", argv[8]);

    puts("part,mean_ns,around_p50_mean_ns,around_p99_mean_ns,requests");
    for (int i = 0; i <= PARTS; ++i) {
        printf("%s", i < PARTS ? names[i] : "total");
        for (const Band& b : bands) printf(",%.6Lf", b.sums[i] * ns / b.requests);
        if (i == PARTS) printf(",%zu/%zu/%zu\n", bands[0].requests, bands[1].requests, bands[2].requests);
        else puts(",");
    }
    fprintf(stderr, "words=%zu ROUND=%zu READ_IN=%zu READ=%zu WRITE=%zu REQUEST=%zu RX_END=%zu FREE=%zu EMPTY=%zu\n",
            words.size(), counts[ROUND], counts[READ_IN], counts[READ_OUT], counts[WRITE_IN], counts[REQUEST], counts[RX_END],
            counts[FREE], counts[EMPTY]);
    fprintf(stderr, "requests=%zu scored=%zu groups_of_several=%zu left_out: at_end=%zu cut_off=%zu\n",
            requests.size(), scored.size(), groups, at_end, cut_off);
    fprintf(stderr, "received=%zu sent=%zu latest_after_receive_ns=%.0f\n", received.size(), sent.size(), latest * ns);
    fprintf(stderr, "handed_over_in_own_write=%zu later=%zu max_residual_ticks=%.3g\n", inside, scored.size() - inside, residual);
    fputs("requests that one read took with others, and requests per read of a request:", stderr);
    for (const Band& b : bands)
        fprintf(stderr, " %s=%.2f%%/%.3f", &b == bands ? "all" : &b == bands + 1 ? "around_p50" : "around_p99",
                100.0 * b.shared / b.requests, double(b.together) / b.requests);
    fputc('\n', stderr);
    constexpr const char* kinds[] = {"stop", "LR_IRQ", "LR_THREAD", "LR_SOFTIRQ", "LR_RESCHED", "LR_IDLE"};
    for (unsigned i = 0; i <= LR_IDLE; ++i)
        fprintf(stderr, "in the window: %s number=%zu total_ns=%.0f longest_ns=%.0f\n", kinds[i], lost[i].pieces, lost[i].ns,
                lost[i].longest);
}
