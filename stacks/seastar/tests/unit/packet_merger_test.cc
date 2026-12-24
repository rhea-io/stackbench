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

#define BOOST_TEST_MODULE packet_merger

#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <random>
#include <string>
#include <vector>
#include <seastar/net/packet-util.hh>
#include <seastar/net/tcp.hh>

using namespace seastar;
using namespace net;

namespace {

struct test_tag {};

// Results of upstream's algorithm, which made one new copy of everything that
// waited for each packet: the packets that wait, by offset.
template <typename Offset>
struct reference {
    std::map<Offset, std::string> map;

    void merge(Offset beg, std::string p) {
        Offset end = beg + p.size();
        bool insert = true;
        for (auto it = map.begin(); it != map.end(); ++it) {
            auto seg_beg = it->first;
            auto& seg = it->second;
            Offset seg_end = seg_beg + seg.size();
            if (seg_beg <= beg && end <= seg_end) {
                return;
            } else if (beg <= seg_beg && seg_end <= end) {
                map.erase(it);
                break;
            } else if (beg < seg_beg && seg_beg <= end && end <= seg_end) {
                p += seg.substr(end - seg_beg);
                map.erase(it);
                break;
            } else if (seg_beg <= beg && beg <= seg_end && seg_end < end) {
                seg += p.substr(seg_end - beg);
                insert = false;
                break;
            }
        }
        if (insert) {
            map.emplace(beg, std::move(p));
        }
        for (auto it = map.begin(); it != map.end() && std::next(it) != map.end();) {
            auto next = std::next(it);
            Offset seg_end = it->first + it->second.size();
            Offset next_end = next->first + next->second.size();
            if (next_end <= seg_end) {
                map.erase(next);
            } else if (next->first <= seg_end) {
                it->second += next->second.substr(seg_end - next->first);
                map.erase(next);
            } else {
                it = next;
            }
        }
    }
};

std::string bytes(const packet& p) {
    std::string s;
    for (auto& f : p.fragments()) {
        s.append(f.base, f.size);
    }
    return s;
}

// A packet as a driver hands it over: buffers of its own, freed with it.
// Poisoned before they are freed, so that a late read shows.
packet arrived(const std::string& s, size_t pieces) {
    std::vector<temporary_buffer<char>> bufs;
    size_t done = 0;
    for (size_t i = 0; i < pieces; ++i) {
        size_t n = i + 1 == pieces ? s.size() - done : (s.size() - done) / 2;
        auto buf = new char[n];
        std::copy_n(s.data() + done, n, buf);
        bufs.emplace_back(buf, n, make_deleter([buf, n] {
            std::fill_n(buf, n, char(0xdd));
            delete[] buf;
        }));
        done += n;
    }
    return packet(std::span(bufs));
}

template <typename Offset, typename Tag>
void check(packet_merger<Offset, Tag>& m, const reference<Offset>& want) {
    BOOST_REQUIRE_EQUAL(m.map.size(), want.map.size());
    auto w = want.map.begin();
    for (auto& [offset, seg] : m.map) {
        BOOST_REQUIRE(offset == w->first);
        BOOST_REQUIRE_EQUAL(seg.data.len(), w->second.size());
        BOOST_REQUIRE(bytes(seg.data) == w->second);
        ++w;
    }
}

// Packets with random places, sizes, overlaps and contents. Overlapping
// packets differ, so that it also counts whose bytes stay.
template <typename Offset, typename Tag>
void compare(Offset start, uint32_t seed) {
    std::mt19937 rnd(seed);
    auto below = [&] (uint32_t n) { return uint32_t(rnd() % n); };
    packet_merger<Offset, Tag> m;
    reference<Offset> want;
    const uint32_t space = 1 + below(below(2) ? 400 : 60000);
    const uint32_t longest = 1 + below(below(2) ? 200 : 3000);
    uint32_t next = 0;
    for (int i = 0; i < 300; ++i) {
        // Half of them continue the last one, as segments behind a gap do
        uint32_t at = below(2) ? next : below(space);
        std::string s(below(16) ? below(longest + 1) : 0, 0);
        std::generate(s.begin(), s.end(), [&] { return char(rnd()); });
        next = at + s.size();
        packet p = below(2) || s.empty() ? packet(s.data(), s.size()) : arrived(s, 1 + below(4));
        m.merge(start + at, std::move(p));
        want.merge(start + at, s);
        check(m, want);
        if (!below(64)) {
            // The gap before the first one closes: TCP takes the packet away
            packet taken = std::move(m.map.begin()->second.data);
            m.map.erase(m.map.begin());
            BOOST_REQUIRE(bytes(taken) == want.map.begin()->second);
            want.map.erase(want.map.begin());
        }
    }
}

}

BOOST_AUTO_TEST_CASE(test_same_results_as_copying_everything) {
    for (uint32_t seed = 0; seed < 1000; ++seed) {
        compare<uint32_t, ipv4_tag>(0, seed);
        // Sequence numbers wrap in the middle
        compare<tcp_seq, tcp_tag>(make_seq(uint32_t(0) - 200 * (seed % 300)), seed);
    }
}

BOOST_AUTO_TEST_CASE(test_offload_info_and_hash_stay) {
    packet_merger<uint32_t, test_tag> m;
    for (uint32_t i = 0; i < 10; ++i) {
        auto p = arrived(std::string(1448, 'a'), 1);
        p.offload_info_ref().vlan_tci = 100 + i;
        p.set_rss_hash(200 + i);
        m.merge(1000 + i * 1448, std::move(p));
    }
    auto& p = m.map.at(1000).data;
    BOOST_REQUIRE_EQUAL(p.nr_frags(), 1);
    BOOST_REQUIRE_EQUAL(p.get_offload_info().vlan_tci.value(), 100);
    BOOST_REQUIRE_EQUAL(p.rss_hash().value(), 200);
}

// Segments behind a gap: what waits may not be copied again for each of them.
BOOST_AUTO_TEST_CASE(test_copying_is_linear_in_the_bytes) {
    constexpr size_t mss = 1448;
    for (size_t segments : {10, 50, 90, 200, 700, 5000}) {
        packet_merger<tcp_seq, test_tag> m;
        const auto start = make_seq(uint32_t(0) - 100000);
        size_t copied = 0;
        const char* buffer = nullptr;
        for (size_t i = 0; i < segments; ++i) {
            m.merge(start + i * mss, arrived(std::string(mss, char(i)), 1));
            BOOST_REQUIRE_EQUAL(m.map.size(), 1);
            auto& p = m.map.begin()->second.data;
            // One buffer, and one deleter: tcb::read() tells what a chain does
            BOOST_REQUIRE_EQUAL(p.nr_frags(), 1);
            BOOST_REQUIRE_EQUAL(p.len(), (i + 1) * mss);
            copied += mss;
            if (p.frag(0).base != buffer) {
                copied += i * mss;
                buffer = p.frag(0).base;
            }
        }
        BOOST_TEST_MESSAGE(segments << " segments: " << copied << " bytes copied, " << double(copied) / (segments * mss) << " per byte");
        BOOST_CHECK_LE(copied, 4 * segments * mss);
    }
}
