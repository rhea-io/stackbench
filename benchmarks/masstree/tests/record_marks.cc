// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// mtd's marks of the latency recorder (record.hh) against a stand-in for ntcp's port:
//   c++ -std=c++17 -O2 -Wall -Wextra -Werror -DMASSTREE_LATENCY_RECORD -I.. -I<stacks/ntcp/include>
//     -I<deps/latency-record> record_marks.cc
#include "record.hh"

#include <map>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            exit(1); \
        } \
    } while (0)

// The port's side.
struct ntcp_mux_record ntcp_mux_record;
static uint64_t ring[NTCP_MUX_RECORD_S];
static uint64_t bursts[9]; // ntcp's counts
struct rare { uint64_t what, tsc, a, served; };
static std::vector<rare> rares;
static std::vector<std::pair<int, uint64_t>> rows; // {-1, requests} for the switch itself

extern "C" {
void ntcp_mux_record_rare(uint64_t what, uint64_t tsc, uint64_t a) {
    rares.push_back({what, tsc, a, ntcp_mux_record.s_at - ntcp_mux_record.s_extensions});
}
void ntcp_mux_record_opened(int) {}
void ntcp_mux_record_closed(int, uint64_t) {}
void ntcp_mux_record_switch(uint64_t requests) {
    rows.push_back({-1, requests});
    ntcp_mux_record.on = ntcp_mux_record.wanted;
}
void ntcp_mux_record_row(int fd, uint64_t served) { rows.push_back({fd, served}); }
int ntcp_mux_record_finish(void) { return 0; }
}

struct output { unsigned n = 0; };
struct connection {
    int fd = 5;
    uint64_t position = 0;
    int left = 0;
    bool shaken = true;
    output out;
    output* kvout = &out;
    RECORD_FIELD
    uint64_t xposition() const { return position; }
    int check(int) { return left; }
    bool is_handshake_done() const { return shaken; }
};

static void reset() {
    memset(&ntcp_mux_record, 0, sizeof(ntcp_mux_record));
    ntcp_mux_record.s = ring;
    ntcp_mux_record.on = ntcp_mux_record.wanted = 1;
    ntcp_mux_record.bursts = bursts;
    bursts[0] = bursts[1] = bursts[8] = 0;
    rares.clear();
    rows.clear();
}

static constexpr uint64_t kept = 1ULL << 46, ext = 1ULL << 47;

static void the_clock_is_the_turns_own_read_or_the_tsc() {
    reset();
    connection c;
    c.fd = 0x3FFF;
    c.position = 0x12345;
    const uint64_t read = __rdtsc();
    ntcp_mux_record.s_high = read >> 32;
    ntcp_mux_record.read_clock = read;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == 1 && record_served(&c) == 0x12345);
    CHECK(ring[0] == (uint32_t(read) | 0x3FFFULL << 32 | 0x2345ULL << 48));
    // The value is gone: a turn that read nothing takes the TSC, not the last read's or a round's clock.
    CHECK(ntcp_mux_record.read_clock == 0);
    c.left = 1;
    const uint64_t before = __rdtsc();
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == 3 && (ring[1] & ext));
    const uint64_t now = uint32_t(ring[1]) | ring[2] << 32;
    CHECK(now >= before && now <= __rdtsc() && rares.empty());
}

static void an_entry_says_what_is_left_but_a_handshakes_doesnt() {
    reset();
    connection c;
    c.position = 0xFFFE;
    const uint64_t base = 5ULL << 32 | 0xFFFEULL << 48;
    ntcp_mux_record.read_clock = 1;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == 1 && ring[0] == (base | 1));
    c.left = 3;
    ntcp_mux_record.read_clock = 2;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == 3 && ring[1] == (base | kept | ext | 2) && ring[2] == 3ULL << 32);
    c.shaken = false;
    ntcp_mux_record.read_clock = 3;
    RECORD_HANDSHAKE(&c);
    CHECK(ntcp_mux_record.s_at == 4 && ring[3] == (base | 3));
}

static void only_positive_bursts_extend_a_request() {
    reset();
    connection c;
    bursts[0] = 0x1000A, bursts[1] = 0x20000, bursts[8] = 3;
    ntcp_mux_record.read_clock = 1;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == 2 && (ring[0] & (kept | ext)) == ext && ring[1] == 7ULL << 48);
    ++bursts[0], ++bursts[8]; // refused whole
    ntcp_mux_record.read_clock = 2;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == 3 && !(ring[2] & ext));
    bursts[0] += 3, bursts[1] += 10;
    RECORD_NOTHING(&c, 0);
    CHECK(rares.size() == 1 && rares[0].what == (4 | uint64_t(5) << 32) && rares[0].a == 0x1000A);
    CHECK(rares[0].served == 2 && ntcp_mux_record.packets == bursts[1]);
}

static void the_index_goes_on_when_the_ring_is_full() {
    reset();
    connection c;
    for (unsigned i = 1; i < NTCP_MUX_RECORD_S; ++i) {
        ntcp_mux_record.read_clock = i;
        RECORD_REQUEST(&c);
    }
    CHECK(ntcp_mux_record.s_at == NTCP_MUX_RECORD_S - 1);
    // A changed clock high half alone extends the entry across the ring's end.
    c.position = 777;
    ntcp_mux_record.read_clock = 3ULL << 32;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == NTCP_MUX_RECORD_S + 1 && ntcp_mux_record.s_extensions == 1);
    CHECK(ring[NTCP_MUX_RECORD_S - 1] == (5ULL << 32 | ext | 777ULL << 48) && ring[0] == 3);
    CHECK(ring[1] == (5ULL << 32 | 2));
    ntcp_mux_record.read_clock = (3ULL << 32) + 1;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == NTCP_MUX_RECORD_S + 2 && ring[1] == (1 | 5ULL << 32 | 777ULL << 48));
}

static void a_turn_that_serves_nobody_has_an_entry() {
    reset();
    connection c;
    c.position = 40;
    ntcp_mux_record.read_clock = 1;
    RECORD_REQUEST(&c);
    const uint64_t read = __rdtsc();
    ntcp_mux_record.read_clock = read;
    c.position = 55; // half a request
    RECORD_NOTHING(&c, 40);
    CHECK(rares.size() == 1 && rares[0].what == (4 | uint64_t(5) << 32) && rares[0].tsc == read);
    CHECK(ntcp_mux_record.read_clock == 0 && ntcp_mux_record.s_at == 1);
    CHECK(record_served(&c) == 40); // what the tables say
    RECORD_NOTHING(&c, 55); // nothing more came
    CHECK(record_served(&c) == 40);
    c.position = 60;
    RECORD_NOTHING(&c, 55); // still not all of it
    CHECK(record_served(&c) == 40);
    c.position = 70;
    RECORD_REQUEST(&c);
    CHECK(record_served(&c) == 70);
    RECORD_NOTHING(&c, 70);
    CHECK(record_served(&c) == 70);
    c.position = 71;
    RECORD_NOTHING(&c, 70);
    CHECK(record_served(&c) == 70);
}

static void kept_answers_that_leave_before_a_read_have_an_entry() {
    reset();
    connection c;
    if (RECORD_BEFORE_FLUSH(&c) false)
        CHECK(false);
    CHECK(rares.empty());
    c.out.n = 60;
    bursts[0] = bursts[1] = 1;
    const uint64_t before = __rdtsc();
    if (RECORD_BEFORE_FLUSH(&c) false)
        CHECK(false);
    CHECK(rares.size() == 1 && rares[0].what == (4 | uint64_t(5) << 32 | uint64_t(1) << 48));
    CHECK(rares[0].tsc >= before && rares[0].a == 1 && ntcp_mux_record.packets == bursts[1]);
}

static void the_window_switches_between_rounds_and_lists_every_connection() {
    reset();
    connection a, b;
    a.fd = 3, a.position = 100, b.fd = 9, b.position = 230;
    b.request_end = 200, b.stopped_at = 230;
    const std::map<int, connection*> connections{{3, &a}, {9, &b}};
    RECORD_WINDOW(connections, 7);
    CHECK(rows.empty() && ntcp_mux_record.requests == 7);
    ntcp_mux_record.wanted = 0;
    RECORD_WINDOW(connections, 7);
    CHECK((rows == std::vector<std::pair<int, uint64_t>>{{-1, 7}, {3, 100}, {9, 200}}));
    RECORD_WINDOW(connections, 7);
    CHECK(rows.size() == 3);
}

static void a_closed_window_costs_no_entry_but_keeps_the_positions() {
    reset();
    ntcp_mux_record.on = ntcp_mux_record.wanted = 0;
    connection c;
    c.position = 31;
    c.out.n = 1;
    RECORD_REQUEST(&c);
    c.position = 40;
    RECORD_NOTHING(&c, 31);
    if (RECORD_BEFORE_FLUSH(&c) false)
        CHECK(false);
    CHECK(rares.empty() && ntcp_mux_record.s_at == 0 && record_served(&c) == 31);
}

static void freeing(bool some) {
    RECORD_FREEING
    if (some)
        RECORD_FREEING_BEGINS();
}

static void freeing_is_told_with_both_its_ends() {
    reset();
    threadinfo_freed = nullptr;
    freeing(true);
    threadinfo_freed = record_freed;
    freeing(false);
    CHECK(rares.empty());
    const uint64_t before = __rdtsc();
    freeing(true);
    CHECK(rares.size() == 1 && rares[0].what == 3);
    CHECK(rares[0].tsc >= before && rares[0].a > rares[0].tsc);
}

int main() {
    the_clock_is_the_turns_own_read_or_the_tsc();
    an_entry_says_what_is_left_but_a_handshakes_doesnt();
    only_positive_bursts_extend_a_request();
    the_index_goes_on_when_the_ring_is_full();
    a_turn_that_serves_nobody_has_an_entry();
    kept_answers_that_leave_before_a_read_have_an_entry();
    the_window_switches_between_rounds_and_lists_every_connection();
    a_closed_window_costs_no_entry_but_keeps_the_positions();
    freeing_is_told_with_both_its_ends();
    puts("record_marks: 9 tests passed");
}
