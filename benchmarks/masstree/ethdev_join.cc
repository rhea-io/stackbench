// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_record.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <deque>
#include <err.h>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using std::cout;

static uint64_t endpoint(uint32_t address, uint16_t port) {
    return (uint64_t(address) << 16) | port;
}

struct Record {
    uint64_t word, tag, next, tsc;
    uint8_t kind() const { return tag; }
    uint16_t fd() const { return tag >> 8; }
    uint16_t frames() const { return tag >> 8; }
    uint64_t request_end(uint64_t delivered) const {
        // The 20 KiB receive buffer bounds the gap between delivered and parsed bytes.
        return delivered - uint16_t(delivered - (tag >> 24));
    }
    bool burst() const { return kind() == SB_RX || kind() == SB_TX; }
    bool first() const { return burst() && (tag & SB_FIRST); }
    bool timed() const { return burst() || (kind() >= SB_PASS && kind() <= SB_RESUME); }
};

struct Trace {
    const sb_header& h;
    const uint64_t* words;

    Record at(uint64_t i) const {
        Record e{i, words[i], i + 1, words[i] >> 8};
        if (e.burst()) {
            if (!e.frames())
                errx(1, "empty burst at word %lu", i);
            e.next += 1 + (e.kind() == SB_RX ? 3 : 2) * e.frames();
        } else if (e.kind() == SB_OPEN)
            ++e.next;
        else if (!e.kind() || e.kind() > SB_SKIP
                 || ((e.kind() == SB_READ || e.kind() == SB_WRITE) && !(e.tag >> 24)))
            errx(1, "invalid record at word %lu", i);
        if (e.next > h.count || (i < h.first && h.first < e.next) || (i < h.last && h.last < e.next))
            errx(1, "incomplete record at word %lu", i);
        if (e.burst())
            e.tsc = words[i + 1];
        return e;
    }
};

// Mark words retain the low 56 bits. A recording spans far less than half a wrap.
static uint64_t ticks(uint64_t from, const Record& to) {
    uint64_t dt = (to.tsc - from) & (UINT64_MAX >> 8);
    if (dt >= (UINT64_C(1) << 55))
        errx(1, "reversed timeline at word %lu", to.word);
    return dt;
}

struct Prefix { uint64_t pass = 0, app = 0, unassigned = 0, quiet = 0; };
struct Bounds { uint64_t left, right, quiet; };
struct Batch { uint64_t begin = 0, end = 0, turns = 0; };

struct Timeline {
    const Trace& trace;
    Prefix now{};
    Batch batch{};
    uint64_t last = 0;
    bool started = false, service = false, open = false, quiet = false, bounded = false;
    Bounds bounds{};

    // Look ahead once per outer batch. Nested passes suspend application work.
    // Empty or unfinished batches contribute no marked application interval.
    Batch measure(const Record& start) const {
        Batch b{now.app, now.app, 0};
        uint64_t from = start.tsc;
        for (uint64_t i = start.next; i < trace.h.count;) {
            auto e = trace.at(i);
            i = e.next;
            if (e.kind() == SB_REQUEST)
                ++b.turns;
            else if (e.kind() == SB_PASS)
                from = e.tsc;
            else if (e.first() || e.kind() == SB_END || e.kind() == SB_QUIET) {
                b.end += ticks(from, e);
                if (!e.first())
                    return b;
            }
        }
        return {};
    }

    Prefix until(const Record& e) const {
        Prefix p = now;
        uint64_t dt = started ? ticks(last, e) : 0;
        if (service)
            p.pass += dt;
        else if (batch.turns)
            p.app += dt;
        else {
            p.unassigned += dt;
            if (quiet)
                p.quiet += dt;
        }
        return p;
    }

    void clock(const Record& e) {
        now = until(e);
        last = e.tsc;
        started = true;
        bounded = false;
        quiet = e.kind() == SB_QUIET;
        if (e.first()) {
            if (service)
                errx(1, "overlapping passes at word %lu", e.word);
            service = true;
        } else if (e.kind() == SB_PASS || e.kind() == SB_RESUME) {
            if (service != (e.kind() == SB_PASS))
                errx(1, "invalid pass at word %lu", e.word);
            service = false;
            // IIP can finish a TX-only pass and keep spinning in the same wait.
            if (!open && e.kind() == SB_PASS && e.next < trace.h.count && trace.at(e.next).first())
                return;
            if (!open)
                batch = measure(e);
            open = true;
        } else if (e.kind() == SB_END || quiet) {
            if (service)
                errx(1, "unfinished pass at word %lu", e.word);
            batch = {};
            open = false;
        }
    }

    // All WRITEs between adjacent host clocks share the same residual bounds.
    Bounds write(const Record& write) {
        if (!bounded) {
            for (uint64_t i = write.next; i < trace.h.count;) {
                auto e = trace.at(i);
                i = e.next;
                if (e.timed()) {
                    auto right = until(e);
                    bounds = {now.unassigned, right.unassigned, right.quiet};
                    bounded = true;
                    break;
                }
            }
        }
        if (!bounded)
            errx(1, "missing TX clock after WRITE at word %lu", write.word);
        return bounds;
    }
};

struct Stamp { uint64_t raw; bool valid; };
struct Frame { uint64_t word, tsc; Stamp stamp; Prefix at; };
struct Request { Record event; uint64_t reply; Frame rx; Batch batch; };

static constexpr std::string_view columns =
    "row,event,fd,reason,start_ns,stop_ns,counted,assigned,unassigned,card_clock,"
    "valid_stamps,missing_stamps,invalid_stamps,mean_fitted_card_to_rx_ns,mean_rx_to_tx_ns,"
    "p50_rx_to_tx_ns,p99_rx_to_tx_ns,empty_rx,empty_tx,rx_acks,tx_acks,words,bytes,active_words,active_bytes,"
    "rx_bursts,tx_bursts,rx_frames,tx_frames,opens,closes,reads,writes,passes,ends,quiets,resumes,skips,"
    "mark_clocks,unlogged_rx,hot_clocks,estimated_turns,mean_pass_us,mean_estimated_own_turn_us,"
    "mean_estimated_other_turn_us,mean_unassigned_us,mean_unassigned_before_write_lower_bound_us,"
    "mean_unassigned_after_write_lower_bound_us,mean_unassigned_write_ambiguous_us,mean_awaiting_tx_quiet_us";

struct Results {
    const sb_header& h;
    uint64_t counts[SB_SKIP + 1]{}, rx_frames = 0, tx_frames = 0;
    uint64_t unassigned = 0, estimated = 0, valid = 0, missing = 0, invalid = 0;
    std::vector<uint64_t> rx_tx_ticks{};
    long double card_rx = 0, rx_tx = 0, pass = 0, own = 0, other = 0, residual = 0;
    long double before = 0, after = 0, ambiguous = 0, quiet = 0;

    void reason_row(const Record& req, const char* row, const char* reason) const {
        static const std::string blanks(std::count(columns.begin(), columns.end(), ',') - 3, ',');
        cout << row << ',' << req.word << ',' << req.fd() << ',' << reason << blanks << '\n';
    }

    void reject(const Record& req, const char* reason) {
        ++unassigned;
        reason_row(req, "unassigned", reason);
    }

    void record(const Request& req, const Bounds& write, const Frame& tx) {
        const auto& rx = req.rx;
        if (!rx.tsc || !tx.tsc)
            return reject(req.event, "missing_tsc");
        if (rx.tsc > tx.tsc)
            return reject(req.event, "reversed_timestamps");
        uint64_t elapsed = tx.tsc - rx.tsc;
        uint64_t adapter = tx.at.pass - rx.at.pass;
        uint64_t app = tx.at.app - rx.at.app;
        uint64_t rest = tx.at.unassigned - rx.at.unassigned;
        if (adapter + app + rest != elapsed || write.left < rx.at.unassigned || write.right > tx.at.unassigned)
            return reject(req.event, "inconsistent_elapsed_time");
        long double mine = 0;
        if (req.batch.turns) {
            // Prefixes clip both ends, including a TX inside a nested send.
            uint64_t overlap = std::min(req.batch.end, tx.at.app) - std::max(req.batch.begin, rx.at.app);
            mine = static_cast<long double>(overlap) / req.batch.turns;
            ++estimated;
        } else
            reason_row(req.event, "turn_unassigned", "untimed_turn");
        rx_tx_ticks.push_back(elapsed);
        rx_tx += elapsed;
        pass += adapter;
        own += mine;
        other += app - mine;
        residual += rest;
        before += write.left - rx.at.unassigned;
        ambiguous += write.right - write.left;
        after += tx.at.unassigned - write.right;
        quiet += tx.at.quiet - write.quiet;
        if (!h.tsc0)
            return;
        if (!rx.stamp.valid) {
            ++missing;
            return reason_row(req.event, "card_unassigned", "missing_rx_stamp");
        }
        // A frame needed by the first counted request may precede the first anchor.
        long double lag = (static_cast<long double>(rx.tsc) - h.tsc0)
            - (static_cast<long double>(rx.stamp.raw) - h.card0)
                * (h.tsc1 - h.tsc0) / (h.card1 - h.card0);
        if (lag < 0) {
            ++invalid;
            return reason_row(req.event, "card_unassigned", "stamp_after_rx");
        }
        ++valid;
        card_rx += lag;
    }

    void mean(long double ticks, uint64_t n, long double units = 1e6L) const {
        cout << ',';
        if (n)
            cout << ticks * units / h.hz / n;
        else
            cout << "NA";
    }

    void summary() {
        const auto assigned = rx_tx_ticks.size();
        if (assigned + unassigned != counts[SB_REQUEST])
            errx(1, "incomplete request accounting");
        cout << "summary,,,," << h.start_ns << ',' << h.stop_ns << ',' << counts[SB_REQUEST] << ','
             << assigned << ',' << unassigned << ',' << (h.tsc0 ? "present" : "absent")
             << ',' << valid << ',' << missing << ',' << invalid << std::fixed << std::setprecision(3);
        mean(card_rx, valid, 1e9L);
        mean(rx_tx, assigned, 1e9L);
        for (int pct : {50, 99}) {
            if (!assigned) {
                cout << ",NA";
                continue;
            }
            auto nth = rx_tx_ticks.begin() + ((assigned * pct + 99) / 100 - 1);
            std::nth_element(rx_tx_ticks.begin(), nth, rx_tx_ticks.end());
            cout << ',' << *nth * 1e9L / h.hz;
        }
        uint64_t active = h.last - h.first;
        cout << ',' << h.empty_rx << ',' << h.empty_tx << ',' << h.rx_acks << ',' << h.tx_acks
             << ',' << h.count << ',' << 8 * h.count << ',' << active << ',' << 8 * active
             << ',' << counts[SB_RX] << ',' << counts[SB_TX] << ',' << rx_frames << ',' << tx_frames;
        for (int kind = SB_OPEN; kind <= SB_SKIP; ++kind)
            if (kind != SB_REQUEST)
                cout << ',' << counts[kind];
        uint64_t marks = counts[SB_PASS] + counts[SB_END] + counts[SB_QUIET] + counts[SB_RESUME];
        cout << ',' << marks << ',' << h.unlogged_rx << ',' << marks + counts[SB_RX] + counts[SB_TX] + h.unlogged_rx
             << ',' << estimated;
        mean(pass, assigned);
        mean(own, estimated);
        mean(other, assigned);
        mean(residual, assigned);
        mean(before, assigned);
        mean(after, assigned);
        mean(ambiguous, assigned);
        mean(quiet, assigned);
        cout << '\n' << std::flush;
        if (!cout)
            errx(1, "cannot write CSV");
    }
};

struct Sequence {
    bool syn = false;
    uint32_t base = 0;
    uint64_t high = 0, bytes = 0, retired = 0, tsc = 0, delivered = 0, previous = 0;
    // Disjoint fragments above the contiguous prefix, plus the current burst
    // during inspection so identical copies can be distinguished from retries.
    struct Piece { uint64_t end, tsc; Stamp stamp; };
    std::map<uint64_t, Piece> pieces;
    std::map<uint64_t, uint64_t> uncertain;

    void rewind() {
        pieces.clear();
        high = bytes = retired = tsc = 0;
    }

    void overlap(uint64_t begin, uint64_t end) {
        // A repeat cannot change bytes already returned by read.
        begin = std::max(begin, delivered);
        if (begin >= end)
            return;
        // Retain the union of ambiguous bytes, even after repeated retries.
        auto it = uncertain.lower_bound(begin);
        if (it != uncertain.begin() && std::prev(it)->second >= begin)
            --it;
        while (it != uncertain.end() && it->first <= end) {
            begin = std::min(begin, it->first);
            end = std::max(end, it->second);
            it = uncertain.erase(it);
        }
        uncertain.emplace_hint(it, begin, end);
    }

    const char* accept(const sb_frame& f, const Frame& frame, bool rx, bool inspect) {
        if (inspect && (f.flags & 0x02)) {
            if (syn || bool(f.flags & 0x10) == rx)
                return rx ? "ambiguous_syn" : "ambiguous_syn_ack";
            syn = true;
            base = ntohl(f.seq) + 1;
        }
        if (!syn)
            return rx ? "missing_syn" : "missing_syn_ack";
        if (frame.tsc < tsc)
            return rx ? "rx_time_reversal" : "tx_time_reversal";
        // Unwrap around the high-water mark, even while a gap holds up delivery.
        int64_t delta = int32_t(ntohl(f.seq) + bool(f.flags & 0x02) - base - uint32_t(high));
        if (delta == INT32_MIN || (delta < 0 && uint64_t(-delta) > high))
            return rx ? "unalignable_rx" : "unalignable_tx";
        uint64_t begin = high + delta, end = begin + f.length;
        high = std::max(high, end);
        if (frame.tsc != tsc || !inspect) {
            retired = bytes;
            pieces.erase(pieces.begin(), pieces.lower_bound(retired));
            tsc = frame.tsc;
        }
        if (!inspect && begin == bytes && pieces.empty()) {
            bytes = end;
            return nullptr;
        }
        if (begin < retired) {
            if (inspect)
                overlap(begin, std::min(end, retired));
            begin = retired;
        }
        auto it = pieces.lower_bound(begin);
        if (it != pieces.begin() && std::prev(it)->second.end > begin)
            --it;
        while (begin < end) {
            if (it == pieces.end() || it->first > begin) {
                uint64_t stop = it == pieces.end() ? end : std::min(end, it->first);
                pieces.emplace_hint(it, begin, Piece{stop, frame.tsc, frame.stamp});
                begin = stop;
            } else {
                const auto& p = it->second;
                if (inspect && (p.tsc != frame.tsc || p.stamp.valid != frame.stamp.valid
                                || (p.stamp.valid && p.stamp.raw != frame.stamp.raw)))
                    overlap(begin, std::min(end, p.end));
                begin = p.end;
                ++it;
            }
        }
        // The filling burst times the whole newly contiguous prefix.
        for (it = pieces.lower_bound(bytes); it != pieces.end() && it->first == bytes; ++it)
            bytes = it->second.end;
        return nullptr;
    }

    bool ambiguous(uint64_t end) {
        while (!uncertain.empty() && uncertain.begin()->second <= previous)
            uncertain.erase(uncertain.begin());
        previous = end;
        return !uncertain.empty() && uncertain.begin()->first < end;
    }
};

// Ends are exclusive. Several requests can share the same covering span.
template <typename Point>
struct Stream {
    struct Span { uint64_t end; Point point; };
    std::deque<Span> spans;
    uint64_t end = 0;

    void add(uint64_t size, uint64_t first, const Point& point) {
        end += size;
        if (size && first && end >= first)
            spans.push_back({end, point});
    }

    const Point* at(uint64_t offset) {
        while (!spans.empty() && spans.front().end < offset)
            spans.pop_front();
        return spans.empty() ? nullptr : &spans.front().point;
    }
};

struct Flow {
    uint16_t server = 0;
    bool opened = false;
    const char* error = nullptr;
    Sequence inbound, outbound;
    uint64_t request = 0, reply = 0, first_request = 0, written = 0, tx_end = 0, tx_high = 0;
    Stream<Frame> rx;
    Stream<uint64_t> reads;
    Stream<Bounds> writes;
    std::deque<Request> pending;

    void rewind() {
        tx_end = outbound.bytes;
        tx_high = outbound.high;
        inbound.rewind();
        outbound.rewind();
    }

    void frame(const sb_frame& f, const Frame& point, bool incoming, bool inspect, Results& results) {
        if (inspect && server && server != f.local_port) {
            error = "ambiguous_server";
            return;
        }
        server = f.local_port;
        auto& seq = incoming ? inbound : outbound;
        error = seq.accept(f, point, incoming, inspect);
        if (inspect || error)
            return;
        if (incoming)
            return rx.add(seq.bytes - rx.end, first_request, point);
        while (!pending.empty() && pending.front().reply <= seq.bytes) {
            const auto& p = pending.front();
            if (auto write = writes.at(p.reply))
                results.record(p, *write, point);
            else
                results.reject(p.event, "reversed_timestamps");
            pending.pop_front();
        }
    }

    // Validate the entire lifetime before assigning anything, including late retries.
    void inspect(const Record& e, bool counted) {
        if (e.kind() == SB_OPEN) {
            if (opened)
                error = "ambiguous_peer_reuse";
            else if (!inbound.syn || !outbound.syn)
                error = inbound.syn ? "missing_syn_ack" : "missing_syn";
            opened = true;
        } else if (e.kind() == SB_READ || e.kind() == SB_WRITE) {
            auto& total = e.kind() == SB_READ ? inbound.delivered : written;
            total += e.tag >> 24;
        } else if (e.kind() == SB_REQUEST) {
            uint64_t end = e.request_end(inbound.delivered);
            if (end <= request || end - request > UINT16_MAX)
                error = "ambiguous_request_end";
            request = end;
            if (counted && !first_request)
                first_request = request;
        }
    }

    void join(const Record& e, bool counted, Timeline& timeline, Results& results) {
        if (e.kind() == SB_READ)
            return reads.add(e.tag >> 24, first_request, e.word);
        if (e.kind() == SB_WRITE) {
            uint64_t target = pending.empty() ? 0 : pending.front().reply;
            // A single write can cover several replies, including an inline TX.
            return writes.add(e.tag >> 24, target, target ? timeline.write(e) : Bounds{});
        }
        if (e.kind() != SB_REQUEST)
            return;
        request = e.request_end(reads.end);
        uint16_t delta = e.tag >> 40;
        reply += delta;
        bool rx_issue = inbound.ambiguous(request);
        bool tx_issue = delta && outbound.ambiguous(reply);
        if (!counted)
            return;
        auto frame = rx.at(request);
        auto read = reads.at(request);
        if (!delta)
            return results.reject(e, "incomplete_reply");
        if (rx_issue || tx_issue)
            return results.reject(e, rx_issue ? "rx_retry_or_overlap" : "tx_retry_or_overlap");
        if (!frame)
            return results.reject(e, inbound.high > inbound.bytes ? "rx_hole" : "missing_rx");
        if (!read || *read < frame->word)
            return results.reject(e, read ? "reversed_timestamps" : "missing_read");
        if (reply > written)
            return results.reject(e, "missing_write_at_end");
        if (reply > tx_end)
            return results.reject(e, tx_high > tx_end ? "tx_hole" : "missing_tx_at_end");
        if (reply <= writes.end || reply <= outbound.bytes)
            return results.reject(e, "reply_before_request");
        pending.push_back({e, reply, *frame, timeline.batch});
    }
};

static void join(const Trace& trace) {
    const auto& h = trace.h;
    Results results{h};
    std::unordered_map<uint64_t, Flow> peers;
    for (bool inspect : {true, false}) {
        std::unordered_map<uint16_t, Flow*> sockets;
        Timeline timeline{trace};
        if (!inspect) {
            cout << columns << '\n';
            for (auto& peer : peers)
                peer.second.rewind();
        }
        for (uint64_t i = 0; i < h.count;) {
            auto e = trace.at(i);
            i = e.next;
            bool counted = e.word >= h.first && e.word < h.last;
            bool request = counted && e.kind() == SB_REQUEST;
            if (inspect && counted) {
                ++results.counts[e.kind()];
                if (e.burst())
                    (e.kind() == SB_RX ? results.rx_frames : results.tx_frames) += e.frames();
            }
            if (!inspect && e.timed())
                timeline.clock(e);
            if (e.burst()) {
                bool incoming = e.kind() == SB_RX;
                for (uint64_t j = e.word + 2; j < e.next; j += incoming ? 3 : 2) {
                    sb_frame f;
                    std::memcpy(&f, trace.words + j, sizeof(f));
                    if (!f.length && (!(f.flags & 0x02) || !inspect))
                        continue;
                    auto& flow = peers[endpoint(ntohl(f.peer), ntohs(f.port))];
                    if (flow.error || (!inspect && (!flow.first_request || (incoming && e.word >= h.last))))
                        continue;
                    Stamp stamp{incoming ? trace.words[j + 2] : 0, incoming && bool(f.reserved & 1)};
                    flow.frame(f, {e.word, e.tsc, stamp, timeline.now}, incoming, inspect, results);
                }
                continue;
            }
            if (e.timed() || e.kind() == SB_SKIP)
                continue;
            Flow* flow;
            if (e.kind() == SB_OPEN) {
                flow = &peers[endpoint(trace.words[e.word + 1], e.tag >> 24)];
                auto& socket = sockets[e.fd()];
                if (inspect && socket)
                    socket->error = flow->error = "ambiguous_fd_reuse";
                socket = flow;
            } else if (e.kind() == SB_CLOSE) {
                sockets.erase(e.fd());
                continue;
            } else {
                auto it = sockets.find(e.fd());
                if (it == sockets.end()) {
                    if (request && !inspect)
                        results.reject(e, "missing_open");
                    continue;
                }
                flow = it->second;
            }
            if (inspect) {
                if (!flow->error)
                    flow->inspect(e, counted);
            } else if (flow->error) {
                if (request)
                    results.reject(e, flow->error);
            } else if (flow->first_request && (e.word < h.last || e.kind() == SB_WRITE))
                flow->join(e, counted, timeline, results);
        }
        if (!inspect && timeline.service)
            errx(1, "unfinished pass at end of trace");
    }
    results.summary();
}

int main(int argc, char** argv) {
    if (argc != 3)
        errx(1, "usage: ethdev-join FILE TABLE");
    int fd = open(argv[1], O_RDONLY);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) < 0)
        err(1, "%s", argv[1]);
    if (st.st_size < off_t(sizeof(sb_header)))
        errx(1, "truncated header");
    void* data = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (data == MAP_FAILED)
        err(1, "mmap");
    close(fd);
    const auto& h = *static_cast<const sb_header*>(data);
    uint64_t bytes = st.st_size - sizeof(h);
    if (h.magic != SB_MAGIC || bytes % sizeof(uint64_t) || h.count != bytes / sizeof(uint64_t)
        || h.first > h.last || h.last > h.count || !h.hz || h.stop_ns < h.start_ns)
        errx(1, "invalid header, word count or counted window");
    if ((h.tsc0 || h.card0 || h.tsc1 || h.card1)
        && (!h.tsc0 || !h.card0 || h.tsc1 <= h.tsc0 || h.card1 <= h.card0))
        errx(1, "invalid clock anchors");
    if (!std::freopen(argv[2], "w", stdout))
        err(1, "%s", argv[2]);
    std::ios::sync_with_stdio(false);
    join({h, reinterpret_cast<const uint64_t*>(&h + 1)});
    if (std::fclose(stdout))
        err(1, "%s", argv[2]);
    munmap(data, st.st_size);
}
