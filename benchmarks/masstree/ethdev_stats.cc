// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_stats.hh"
#include <algorithm>
#include <arpa/inet.h>
#include <err.h>
#include <inttypes.h>
#include <numeric>
#include <unordered_map>

namespace ethdev {

// Toeplitz on the inbound IPv4/TCP tuple, most significant bit first.
static uint32_t rss(const uint8_t* key, Endpoint peer, Endpoint server) {
    uint32_t hash = 0, window = 0;
    for (int i = 0; i < 4; ++i)
        window = (window << 8) | key[i];
    unsigned bit = 32;
    for (auto word : {peer.ip, server.ip, uint32_t(peer.port) << 16 | server.port}) {
        for (int i = 31; i >= 0; --i, ++bit) {
            if ((word >> i) & 1)
                hash ^= window;
            window = (window << 1) | ((key[bit / 8] >> (7 - bit % 8)) & 1);
        }
    }
    return hash;
}

struct Match {
    const Request* request;
    uint64_t nic = 0, poll = 0, sent = 0;
};

struct Flow {
    std::vector<Match> scored;
    size_t rx_cursor = 0, tx_cursor = 0, rx_no_stamp = 0;
    uint64_t parsed = 0, received = 0, serialized = 0, accepted = 0;
    uint32_t syn_length = 0;
    bool rx_valid = true;
};

void report(const Trace& t, const Packets& packets, FILE* csv) {
    if (!t.first.nic || !t.first.tsc || t.last.nic <= t.first.nic || t.last.tsc <= t.first.tsc
        || t.start >= t.stop)
        errx(1, "invalid ethdev clocks or window");
    std::vector<Flow> flows(t.peers.size());
    std::unordered_map<uint32_t, Flow*> hashes;
    std::unordered_map<uint64_t, Flow*> endpoints;
    hashes.reserve(t.peers.size());
    endpoints.reserve(t.peers.size());
    size_t collisions = 0;
    auto endpoint = [](const auto& peer) { return (uint64_t(peer.ip) << 16) | peer.port; };
    for (size_t i = 0; i < flows.size(); ++i) {
        auto [it, fresh] = hashes.emplace(rss(t.key.data(), t.peers[i], t.server), &flows[i]);
        if (!fresh)
            it->second = nullptr; // Collision or tuple reuse, neither connection is identifiable.
        auto [ep, unique] = endpoints.emplace(endpoint(t.peers[i]), &flows[i]);
        if (!unique)
            ep->second = nullptr; // Reused tuple also makes TX ambiguous.
        collisions += !fresh && unique; // Each additional distinct tuple sharing a hash.
    }
    if (collisions)
        fprintf(stderr, "ethdev rss_collisions=%zu\n", collisions);
    size_t requests = 0, missing_rx = 0, missing_tx = 0;
    for (const auto& request : t.requests) {
        Flow& f = flows[request.slot];
        if (request.end <= f.parsed)
            f.rx_valid = false;
        f.parsed = request.end;
        if (request.reply_end)
            f.serialized = request.reply_end;
        if (request.begin < t.start || request.begin >= t.stop)
            continue;
        ++requests;
        f.scored.push_back({&request});
    }
    size_t frame = 0;
    for (size_t i = 0; i < packets.nrx; ++i) {
        const Burst& burst = packets.rx[i];
        for (; frame < burst.end; ++frame) {
            const auto& pkt = packets.frames[frame];
            auto it = hashes.find(pkt.rss);
            if (!pkt.rss || it == hashes.end() || !it->second)
                continue;
            Flow& f = *it->second;
            f.rx_no_stamp += !pkt.nic;
            if (!f.syn_length)
                f.syn_length = pkt.length;
            if (!f.received && pkt.length == f.syn_length)
                continue; // Initial SYN or retransmission before the first payload.
            // Ethernet pads short frames to 60 bytes excluding FCS.
            if (pkt.length <= std::max(60u, t.rx_header))
                continue;
            f.received += pkt.length - t.rx_header;
            if (!pkt.nic)
                f.rx_valid = false;
            while (f.rx_cursor < f.scored.size() && f.scored[f.rx_cursor].request->end <= f.received) {
                auto& m = f.scored[f.rx_cursor++];
                m.nic = pkt.nic;
                m.poll = burst.poll;
            }
        }
    }
    frame = 0;
    for (size_t i = 0; i < packets.ntx; ++i) {
        const Burst& burst = packets.tx[i];
        for (; frame < burst.end; ++frame) {
            const auto& pkt = packets.sent[frame];
            if (!pkt.length)
                continue;
            auto it = endpoints.find(endpoint(pkt));
            if (it == endpoints.end() || !it->second)
                continue;
            Flow& f = *it->second;
            f.accepted += pkt.length;
            while (f.tx_cursor < f.scored.size() && f.scored[f.tx_cursor].request->reply_end <= f.accepted) {
                auto& m = f.scored[f.tx_cursor++];
                if (m.request->reply && m.request->reply_end)
                    m.sent = burst.poll;
            }
        }
    }
    const long double ns = 1e9L / t.hz;
    const long double slope = (t.last.tsc - t.first.tsc) * 1.L / (t.last.nic - t.first.nic);
    auto diff = [](uint64_t a, uint64_t b) {
        return a >= b ? static_cast<long double>(a - b) : -static_cast<long double>(b - a);
    };
    std::vector<double> poll, queue, execution, send, server;
    for (auto* phase : {&poll, &queue, &execution, &send, &server})
        phase->reserve(requests);
    for (size_t i = 0; i < flows.size(); ++i) {
        const Flow& f = flows[i];
        bool rx_ok = f.rx_valid && f.received == f.parsed;
        bool tx_ok = f.accepted == f.serialized;
        bool failed = !rx_ok || !tx_ok;
        for (const auto& m : f.scored) {
            bool no_rx = !rx_ok || !m.nic;
            bool no_tx = !tx_ok || !m.sent;
            missing_rx += no_rx;
            missing_tx += no_tx;
            if (no_rx || no_tx) {
                failed = true;
                continue;
            }
            const auto& r = *m.request;
            long double arrival = diff(m.nic, t.first.nic) * slope;
            poll.push_back((diff(m.poll, t.first.tsc) - arrival) * ns);
            queue.push_back(diff(r.begin, m.poll) * ns);
            execution.push_back(diff(r.reply, r.begin) * ns);
            send.push_back(diff(m.sent, r.reply) * ns);
            server.push_back((diff(m.sent, t.first.tsc) - arrival) * ns);
        }
        if (failed) {
            const auto& peer = t.peers[i];
            fprintf(stderr, "ethdev failed peer=%s:%u rss=0x%08x rx=%" PRIu64 "/%" PRIu64
                    " tx=%" PRIu64 "/%" PRIu64 " rx_no_stamp=%zu\n",
                    inet_ntoa({htonl(peer.ip)}), peer.port, rss(t.key.data(), peer, t.server),
                    f.received, f.parsed, f.accepted, f.serialized, f.rx_no_stamp);
        }
    }
    fputs("phase,mean_ns,p50_lower_ns,p50_upper_ns,p99_lower_ns,p99_upper_ns,"
          "requests,matched,unmatched,unmatched_fraction,missing_rx,missing_tx,note\n", csv);
    auto row = [&](const char* phase, std::vector<double>& v, const char* note = "") {
        size_t n = v.size(), unmatched = requests - n;
        fprintf(csv, "%s,", phase);
        if (n)
            fprintf(csv, "%.6Lf,", std::accumulate(v.begin(), v.end(), 0.L) / n);
        else
            fputs("NA,", csv);
        size_t previous = 0;
        auto bound = [&](size_t rank) {
            if (!rank || rank > n) {
                fputs("NA,", csv);
                return;
            }
            auto pos = v.begin() + (rank - 1);
            if (rank != previous)
                std::nth_element(v.begin(), pos, v.end());
            fprintf(csv, "%.6f,", *pos);
            previous = rank;
        };
        // Place all unmatched requests before or after the matches at each 1-based rank.
        for (size_t k : {requests - requests / 2, requests - requests / 100}) {
            bound(k > unmatched ? k - unmatched : 0);
            bound(k);
        }
        fprintf(csv, "%zu,%zu,%zu,", requests, n, unmatched);
        if (requests)
            fprintf(csv, "%.9f", double(unmatched) / requests);
        else
            fputs("NA", csv);
        fprintf(csv, ",%zu,%zu,%s\n", missing_rx, missing_tx, note);
    };
    row("poll", poll, "Byte totals can match despite wrong arrival times if a client packet lost before RX "
                      "is replaced after later data arrives.");
    row("queue", queue);
    row("execution", execution);
    row("send", send, "accepted TX burst covering last serialized reply byte");
    row("server", server);
}

} // namespace ethdev
