// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_record.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cstdio>
#include <deque>
#include <err.h>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <map>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using std::cout;

static uint64_t endpoint(uint32_t address, uint16_t port) {
    return (uint64_t(address) << 16) | port;
}

static uint64_t wire_endpoint(uint32_t address, uint16_t port) {
    return endpoint(ntohl(address), ntohs(port));
}

static bool is_frame(const sb_event& e) {
    return e.kind == SB_RX || e.kind == SB_TX;
}

struct Prefix { uint64_t pass = 0, turn = 0; };
struct Frame { const sb_event* event; Prefix before; };

// Only adapter passes and uninterrupted application turns are timed.
// WRITE and untimed REQUEST timestamps need not follow the order of the file.
struct Timeline {
    Prefix done;
    uint64_t first = UINT64_MAX, last_tsc = 0;

    Prefix replay(const sb_event* events, uint64_t i, uint64_t count) {
        const auto& e = events[i];
        if (!is_frame(e) && e.kind != SB_PASS && !(e.kind == SB_REQUEST && (e.flags & 1)))
            return done;
        if (e.tsc < last_tsc)
            errx(1, "reversed timeline at index %lu", i);
        Prefix at = done;
        if (is_frame(e)) {
            // A PASS can cover just a suffix of a consecutive run of frames.
            if (!i || !is_frame(events[i - 1])) {
                uint64_t j = i + 1;
                while (j < count && is_frame(events[j]))
                    ++j;
                if (j < count && events[j].kind == SB_PASS) {
                    first = events[j].app.end;
                    if (first < i || first >= j)
                        errx(1, "invalid pass start at index %lu", j);
                }
            }
            if (i >= first)
                at.pass += e.tsc - events[first].tsc;
        } else if (e.kind == SB_PASS) {
            if (first >= i)
                errx(1, "pass without frames at index %lu", i);
            done.pass += e.tsc - events[first].tsc;
            first = UINT64_MAX;
        } else {
            if (e.app.turn_ticks > e.tsc - last_tsc)
                errx(1, "invalid timed turn at index %lu", i);
            done.turn += e.app.turn_ticks;
        }
        last_tsc = e.tsc;
        return at;
    }
};

struct Results {
    const sb_header& h;
    const sb_event* events;
    uint64_t counted = 0, assigned = 0, unassigned = 0;
    uint64_t valid = 0, missing = 0, invalid = 0, passes = 0, timed_turns = 0;
    long double card_rx = 0, rx_read = 0, read_write = 0, write_tx = 0;
    long double pass = 0, own = 0, other = 0, residual = 0;

    void reason_row(const sb_event& req, const char* row, const char* reason) const {
        cout << row << ',' << &req - events << ',' << req.app.fd << ',' << reason
             << ",,,,,,,,,,,,," ",,,,,,,,,,\n";
    }

    void reject(const sb_event& req, const char* reason) {
        ++unassigned;
        reason_row(req, "unassigned", reason);
    }

    void record(const sb_event& req, const Frame& arrival, uint64_t read, uint64_t write, const Frame& sent) {
        const auto& rx = *arrival.event;
        uint64_t tx = sent.event->tsc;
        if (!rx.tsc || !read || !write || !tx)
            return reject(req, "missing_tsc");
        if (rx.tsc > read || read > write || write > tx)
            return reject(req, "reversed_timestamps");
        uint64_t elapsed = tx - rx.tsc;
        uint64_t adapter = sent.before.pass - arrival.before.pass;
        uint64_t turns = sent.before.turn - arrival.before.turn;
        uint64_t mine = (req.flags & 1) ? req.app.turn_ticks : 0;
        if (adapter > elapsed || turns > elapsed - adapter || mine > turns)
            return reject(req, "inconsistent_elapsed_time");
        pass += adapter;
        own += mine;
        other += turns - mine;
        residual += elapsed - adapter - turns;
        ++assigned;
        timed_turns += req.flags & 1;
        rx_read += read - rx.tsc;
        read_write += write - read;
        write_tx += tx - write;
        if (!h.tsc0)
            return;
        if (!rx.frame.stamp) {
            ++missing;
            return reason_row(req, "card_unassigned", "missing_rx_stamp");
        }
        // A frame needed by the first counted request may precede the first anchor.
        long double lag = (static_cast<long double>(rx.tsc) - h.tsc0)
            - (static_cast<long double>(rx.frame.stamp) - h.card0)
                * (h.tsc1 - h.tsc0) / (h.card1 - h.card0);
        if (lag < 0) {
            ++invalid;
            return reason_row(req, "card_unassigned", "stamp_after_rx");
        }
        ++valid;
        card_rx += lag;
    }

    void mean(long double ticks, uint64_t n, long double units = 1e9L) const {
        cout << ',';
        if (n)
            cout << ticks * units / h.hz / n;
        else
            cout << "NA";
    }

    void summary() const {
        if (assigned + unassigned != counted)
            errx(1, "incomplete request accounting");
        cout << "summary,,,," << h.start_ns << ',' << h.stop_ns << ',' << counted << ','
             << assigned << ',' << unassigned << ',' << (h.tsc0 ? "present" : "absent")
             << ',' << valid << ',' << missing << ',' << invalid << std::fixed << std::setprecision(3);
        mean(card_rx, valid);
        mean(rx_read, assigned);
        mean(read_write, assigned);
        mean(write_tx, assigned);
        cout << ',' << h.empty_rx << ',' << h.empty_tx << ',' << h.rx_acks << ',' << h.tx_acks
             << ',' << passes << ',' << timed_turns;
        mean(pass, assigned, 1e6L);
        mean(own, timed_turns, 1e6L);
        mean(other, assigned, 1e6L);
        mean(residual, assigned, 1e6L);
        cout << '\n' << std::flush;
        if (!cout)
            errx(1, "cannot write CSV");
    }
};

struct Sequence {
    bool syn = false;
    uint32_t base = 0;
    uint64_t tsc = 0, bytes = 0, delivered = 0, previous = 0;
    struct Stamp { uint64_t begin, card; };
    std::vector<Stamp> burst;
    struct Range { uint64_t end; const char* reason; };
    std::multimap<uint64_t, Range> uncertain;

    // Unwrap around the high-water mark. Only a new suffix advances the stream.
    int64_t offset(const sb_event& e, uint64_t high) const {
        return int32_t(ntohl(e.frame.seq) + bool(e.flags & 0x02) - base - uint32_t(high));
    }

    uint64_t advance(const sb_event& e, uint64_t high) const {
        return std::max<int64_t>(0, offset(e, high) + e.length);
    }

    const char* check(const sb_event& e) {
        bool rx = e.kind == SB_RX;
        if (e.flags & 0x02) {
            if (syn || bool(e.flags & 0x10) == rx)
                return rx ? "ambiguous_syn" : "ambiguous_syn_ack";
            syn = true;
            base = ntohl(e.frame.seq) + 1;
        }
        if (!syn)
            return rx ? "missing_syn" : "missing_syn_ack";
        if (e.tsc < tsc)
            return rx ? "rx_time_reversal" : "tx_time_reversal";
        if (e.tsc != tsc)
            burst.clear();
        tsc = e.tsc;
        int64_t delta = offset(e, bytes);
        if (delta == INT32_MIN || (delta < 0 && uint64_t(-delta) > bytes))
            return rx ? "unalignable_rx" : "unalignable_tx";
        uint64_t begin = bytes + delta, end = begin + e.length;
        if (begin > bytes)
            uncertain.emplace(bytes, Range{begin, rx ? "rx_hole" : "tx_hole"});
        if (begin < bytes) {
            // A repeat cannot change bytes already returned by read. For the rest,
            // compare against the original card stamps in this same host burst.
            uint64_t lo = std::max(begin, delivered), hi = std::min(end, bytes);
            const char* why = rx ? "rx_retry_or_overlap" : "tx_retry_or_overlap";
            for (auto it = burst.rbegin(); it != burst.rend() && lo < hi; ++it) {
                if (it->begin >= hi)
                    continue;
                if (it->card != e.frame.stamp)
                    uncertain.emplace(std::max(lo, it->begin), Range{hi, why});
                hi = it->begin;
            }
            if (lo < hi)
                uncertain.emplace(lo, Range{hi, why});
        }
        if (end > bytes) {
            if (burst.empty() || burst.back().card != e.frame.stamp)
                burst.push_back({std::max(bytes, begin), e.frame.stamp});
            bytes = end;
        }
        return nullptr;
    }

    // Replay in request order. A retry may touch any byte, including an interior byte.
    const char* issue(uint64_t end) {
        while (!uncertain.empty() && uncertain.begin()->second.end <= previous)
            uncertain.erase(uncertain.begin());
        previous = end;
        auto it = uncertain.begin();
        return it != uncertain.end() && it->first < end ? it->second.reason : nullptr;
    }
};

// Stream ends are exclusive. Keep the covering entry for other requests in the same span.
template <typename Point>
struct Stream {
    struct Span { uint64_t end; Point point; };
    std::deque<Span> spans;
    uint64_t end = 0;

    void add(Point point, uint64_t size, uint64_t first) {
        if (size > UINT64_MAX - end)
            errx(1, "stream offset overflow");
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
    uint64_t server = 0;
    bool opened = false;
    const char* error = nullptr;
    Sequence inbound, outbound;
    uint64_t last_request = 0, last_reply = 0, written = 0;
    uint64_t first_request = 0;

    // Validate the entire flow before assigning anything, including late retransmissions.
    const char* inspect(const sb_event& e, bool counted) {
        if (is_frame(e)) {
            bool rx = e.kind == SB_RX;
            uint64_t local = rx ? wire_endpoint(e.frame.dst, e.dport) : wire_endpoint(e.frame.src, e.sport);
            if (server && server != local)
                return "ambiguous_server";
            server = local;
            return (rx ? inbound : outbound).check(e);
        }
        if (e.kind == SB_OPEN) {
            if (opened)
                return "ambiguous_peer_reuse";
            opened = true;
            if (!inbound.syn || !outbound.syn)
                return inbound.syn ? "missing_syn_ack" : "missing_syn";
            if (e.dport && e.dport != uint16_t(server))
                return "server_port_mismatch";
        } else if (e.kind == SB_READ || e.kind == SB_WRITE) {
            auto& total = e.kind == SB_READ ? inbound.delivered : written;
            if (e.app.end > UINT64_MAX - total)
                errx(1, "stream offset overflow");
            total += e.app.end;
        } else if (e.kind == SB_REQUEST) {
            if (e.app.end <= last_request)
                return "ambiguous_request_end";
            last_request = e.app.end;
            if (counted && !first_request)
                first_request = e.app.end;
            if (e.app.reply != UINT64_MAX) {
                if (e.app.reply <= last_reply)
                    return "ambiguous_reply_end";
                last_reply = e.app.reply;
            }
        }
        return nullptr;
    }

    Stream<Frame> rx, tx;
    Stream<uint64_t> reads, writes;
    struct Request { const sb_event* req; Frame rx; uint64_t read; };
    std::deque<Request> pending;

    void join(const sb_event& e, bool counted, Prefix before, Results& results) {
        if (e.kind == SB_RX)
            return rx.add({&e, before}, inbound.advance(e, rx.end), first_request);
        if (e.kind == SB_READ)
            return reads.add(e.tsc, e.app.end, first_request);
        if (e.kind == SB_REQUEST) {
            auto rx_issue = inbound.issue(e.app.end);
            auto tx_issue = e.app.reply == UINT64_MAX ? nullptr : outbound.issue(e.app.reply);
            if (!counted)
                return;
            auto frame = rx.at(e.app.end);
            auto read = reads.at(e.app.end);
            if (e.app.reply == UINT64_MAX)
                return results.reject(e, "incomplete_reply");
            if (rx_issue || tx_issue)
                return results.reject(e, rx_issue ? rx_issue : tx_issue);
            if (!frame || !read)
                return results.reject(e, frame ? "missing_read" : "missing_rx");
            if (e.app.reply > written || e.app.reply > outbound.bytes)
                return results.reject(e, e.app.reply > written ? "missing_write_at_end" : "missing_tx_at_end");
            if (e.app.reply <= writes.end || e.app.reply <= tx.end)
                return results.reject(e, "reply_before_request");
            pending.push_back({&e, *frame, *read});
            return;
        }
        // An inline TX may be appended before the WRITE recording that call's entry TSC.
        uint64_t target = pending.empty() ? 0 : pending.front().req->app.reply;
        if (e.kind == SB_WRITE)
            writes.add(e.tsc, e.app.end, target);
        else if (e.kind == SB_TX)
            tx.add({&e, before}, outbound.advance(e, tx.end), target);
        else
            return;
        while (!pending.empty()) {
            auto p = pending.front();
            uint64_t end = p.req->app.reply;
            auto write = writes.at(end);
            auto frame = tx.at(end);
            if (!write || !frame)
                break;
            results.record(*p.req, p.rx, p.read, *write, *frame);
            pending.pop_front();
        }
    }
};

static void join(const sb_header& h) {
    Results results{h, reinterpret_cast<const sb_event*>(&h + 1)};
    std::unordered_map<uint64_t, Flow> peers;
    for (bool inspect : {true, false}) {
        std::unordered_map<int, Flow*> sockets;
        Timeline timeline;
        if (!inspect)
            cout << "row,event,fd,reason,start_ns,stop_ns,counted,assigned,unassigned,card_clock,"
                    "valid_stamps,missing_stamps,invalid_stamps,mean_card_to_rx_ns,mean_rx_to_read_ns,"
                    "mean_read_to_write_ns,mean_write_to_tx_ns,empty_rx,empty_tx,rx_acks,tx_acks,"
                    "passes,timed_turns,mean_pass_us,mean_own_turn_us,mean_other_turn_us,mean_unassigned_us\n";
        for (uint64_t i = 0; i < h.count; ++i) {
            const auto& e = results.events[i];
            bool counted = i >= h.first && i < h.last;
            bool request = counted && e.kind == SB_REQUEST;
            if (inspect && counted) {
                results.counted += request;
                results.passes += e.kind == SB_PASS;
            }
            Prefix before;
            if (!inspect) {
                before = timeline.replay(results.events, i, h.count);
                if (request && !(e.flags & 1))
                    results.reason_row(e, "turn_unassigned", "untimed_turn");
            }
            if (e.kind == SB_PASS)
                continue;
            Flow* flow;
            if (is_frame(e)) {
                if (!e.length && (!(e.flags & 0x02) || !inspect))
                    continue;
                flow = &peers[e.kind == SB_RX ? wire_endpoint(e.frame.src, e.sport)
                                              : wire_endpoint(e.frame.dst, e.dport)];
            } else if (e.kind == SB_OPEN) {
                flow = &peers[endpoint(e.app.address, e.sport)];
                auto& socket = sockets[e.app.fd];
                if (inspect && socket)
                    socket->error = flow->error = "ambiguous_fd_reuse";
                socket = flow;
            } else if (e.kind == SB_CLOSE) {
                sockets.erase(e.app.fd);
                continue;
            } else {
                if (e.kind < SB_READ || e.kind > SB_REQUEST || (e.kind != SB_REQUEST && !e.app.end))
                    errx(1, "invalid event at index %lu", i);
                auto it = sockets.find(e.app.fd);
                if (it == sockets.end()) {
                    if (request && !inspect)
                        results.reject(e, "missing_open");
                    continue;
                }
                flow = it->second;
            }
            if (inspect) {
                if (!flow->error)
                    flow->error = flow->inspect(e, counted);
            } else if (flow->error) {
                if (request)
                    results.reject(e, flow->error);
            } else if (flow->first_request && (i < h.last || e.kind == SB_WRITE || e.kind == SB_TX))
                flow->join(e, counted, before, results);
        }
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
    if (h.magic != SB_MAGIC || bytes % sizeof(sb_event) || h.count != bytes / sizeof(sb_event)
        || h.first > h.last || h.last > h.count || !h.hz || h.stop_ns < h.start_ns)
        errx(1, "invalid header, event count or counted window");
    if ((h.tsc0 || h.card0 || h.tsc1 || h.card1)
        && (!h.tsc0 || !h.card0 || h.tsc1 <= h.tsc0 || h.card1 <= h.card0))
        errx(1, "invalid clock anchors");
    if (!std::freopen(argv[2], "w", stdout))
        err(1, "%s", argv[2]);
    std::ios::sync_with_stdio(false);
    join(h);
    if (std::fclose(stdout))
        err(1, "%s", argv[2]);
    munmap(data, st.st_size);
}
