// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include "ethdev_stats.hh"
#include <cassert>
#include <cstring>

int main() {
    struct Fixture : ethdev::Trace {
        std::vector<ethdev::Frame> frames;
        std::vector<ethdev::TxFrame> sent;
        std::vector<ethdev::Burst> rx, tx;
    } t{};
    // IPv4/TCP RSS test vector, 66.9.149.187:2794 to 161.142.100.80:1766.
    constexpr uint32_t ip = 0x420995bb, rss = 0x51ccc178;
    t.server = {0xa18e6450, 1766};
    t.peers = {{ip, 2794}};
    t.key = {0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0};
    constexpr uint64_t base = (1ULL << 55) + 1;
    t.hz = 1000000000;
    t.first = {100, base};
    t.last = {300, base + 100};
    t.start = 150;
    t.stop = 220;
    // SYN, handshake, split request with another request in its last frame, drain.
    // After the handshake the next 74-byte frame carries data.
    t.frames = {{base, rss, 74}, {base + 3, rss, 76}, {base + 12, rss, 74},
                {base + 25, rss, 78}, {base + 45, rss, 76}};
    t.rx = {{109, 2}, {130, 3}, {145, 4}, {200, 5}};
    t.requests = {{110, 10, 120, 0, 6}, {150, 22, 161, 0, 18},
                  {175, 30, 179, 0, 25}, {220, 40, 225, 0, 28}};
    // Handshake, unrelated peers and an ACK, split reply ending alongside the next reply, drain.
    t.sent = {{ip, 2794, 6}, {ip, 2795, 64}, {ip + 1, 2794, 32}, {ip, 2794, 0},
              {ip, 2794, 4}, {ip, 2794, 15}, {ip, 2794, 3}};
    t.tx = {{125, 1}, {163, 4}, {165, 5}, {180, 6}, {230, 7}};
    char csv[2048];
    auto report = [&] {
        FILE* out = fmemopen(csv, sizeof(csv), "w");
        assert(out);
        ethdev::report(t, {t.frames.data(), t.rx.data(), t.rx.size(),
                           t.sent.data(), t.tx.data(), t.tx.size()}, out);
        assert(!fclose(out));
    };
    report();
    auto check = [&](const char* name, double mean, double median, double tail) {
        const char* row = strstr(csv, name);
        assert(row);
        double a, b, c, d, e;
        assert(sscanf(row + strlen(name), "%lf,%lf,%lf,%lf,%lf", &a, &b, &c, &d, &e) == 5);
        assert(a == mean && b == median && c == median && d == tail && e == tail);
    };
    check("\npoll,", -5, -5, -5);
    check("\nqueue,", 17.5, 5, 30);
    check("\nexecution,", 7.5, 4, 11);
    check("\nsend,", 10, 1, 19);
    check("\nserver,", 30, 30, 30);
    t.sent.back().length++; // Excess TX during drain invalidates both earlier matches.
    report();
    assert(strstr(csv, "\nserver,NA,NA,NA,NA,NA,2,0,2,1.000000000,0,2,"));
    t.sent.back().length--;
    t.frames.back().length++; // An excess RX byte after the window invalidates both requests.
    report();
    assert(strstr(csv, "\nserver,NA,NA,NA,NA,NA,2,0,2,1.000000000,2,0,"));
    t.frames.back().length--;
    t.frames[3].nic = 0;
    report();
    assert(strstr(csv, "\nserver,NA,NA,NA,NA,NA,2,0,2,1.000000000,2,0,"));
    t.frames[3].nic = base + 25;
    t.peers.push_back(t.peers.front()); // Same tuple accepted again.
    report();
    assert(strstr(csv, "\nserver,NA,NA,NA,NA,NA,2,0,2,1.000000000,2,2,"));

    // Flipping the peer IP's high bit XORs the hash with the first RSS key word.
    constexpr uint32_t other = ip ^ 0x80000000, rss2 = rss ^ 0x6d5a56da;
    t.peers[1].ip = other;
    t.frames = {{base, rss, 74}, {base, rss2, 74}, {base + 20, rss, 76}, {base + 25, rss2, 80}};
    t.rx = {{145, 4}};
    t.requests = {{150, 10, 161, 0, 8}, {165, 10, 168, 1, 12}, {220, 14, 225, 1, 16}};
    t.sent = {{ip, 2794, 8}, {other, 2794, 12}, {other, 2794, 3}};
    t.tx = {{161, 1}, {179, 2}, {230, 3}};
    report(); // Only the second peer is short a byte during drain.
    assert(strstr(csv, "\nsend,0.000000,NA,0.000000,0.000000,NA,2,1,1,0.500000000,0,1,"));
    t.requests.insert(t.requests.begin(), {150, 5, 150, 0, 4}); // Two matches bound the median.
    report();
    assert(strstr(csv, "\nsend,5.500000,0.000000,11.000000,11.000000,NA,3,2,1,0.333333333,0,1,"));
    t.requests.erase(t.requests.begin());
    t.sent.back().length++;
    report();
    check("\nsend,", 5.5, 0, 11);

    // Only the low bits of the server port contribute, so both peers hash to 1.
    auto key = t.key;
    t.key.assign(16, 0);
    t.key.back() = 4;
    for (auto& pkt : t.frames)
        pkt.rss = 1;
    report();
    assert(strstr(csv, "\nserver,NA,NA,NA,NA,NA,2,0,2,1.000000000,2,0,"));
    t.key = key;

    // No TCP timestamps: SYN, padded ACK, repeated SYN, 27-byte handshake, 19-byte GET.
    t.rx_header = 54;
    t.frames = {{base, rss, 74}, {base + 1, rss, 60}, {base + 2, rss, 74},
                {base + 3, rss, 81}, {base + 20, rss, 73}};
    t.rx = {{109, 4}, {145, 5}};
    t.requests = {{110, 27, 120, 0, 6}, {150, 46, 161, 0, 18}};
    t.sent = {{ip, 2794, 6}, {ip, 2794, 12}};
    t.tx = {{125, 1}, {165, 2}};
    report();
    check("\npoll,", 5, 5, 5);
    // The last byte of a split GET during drain is indistinguishable from padding.
    t.frames.insert(t.frames.end(), {{base + 45, rss, 72}, {base + 46, rss, 60}});
    t.rx.push_back({200, 7});
    t.requests.push_back({220, 65, 0, 0, 0});
    report();
    assert(strstr(csv, "\nserver,NA,NA,NA,NA,NA,1,0,1,1.000000000,1,0,"));
}
