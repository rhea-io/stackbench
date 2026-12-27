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

static constexpr uint64_t HALF_TURN = uint64_t(1) << 31;

// The port's side.
struct ntcp_mux_record ntcp_mux_record;
static uint64_t ring[NTCP_MUX_RECORD_S];
struct rare { uint64_t what, tsc, a, served; };
static std::vector<rare> rares;
static std::vector<std::pair<int, uint64_t>> rows; // {-1, requests} for the switch itself

extern "C" {
void ntcp_mux_record_rare(uint64_t what, uint64_t tsc, uint64_t a) {
    rares.push_back({what, tsc, a, ntcp_mux_record.s_at});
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
    ntcp_mux_record.s_last = __rdtsc();
    rares.clear();
    rows.clear();
}

static uint64_t last() { return ring[(ntcp_mux_record.s_at - 1) % NTCP_MUX_RECORD_S]; }
static bool kept() { return last() >> 46 & 1; }
static bool flushed() { return last() >> 47 & 1; }

static void the_clock_is_the_turns_own_read_or_the_tsc() {
    reset();
    connection c;
    c.fd = 0x3FFF;
    c.position = 0x12345;
    const uint64_t read = ntcp_mux_record.s_last + 1; // past already: the next turn's TSC must not lie before it
    ntcp_mux_record.read_clock = read;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == 1 && ntcp_mux_record.s_last == read && c.request_end == 0x12345);
    CHECK(last() == (uint64_t(uint32_t(read)) | uint64_t(0x3FFF) << 32 | uint64_t(0x2345) << 48));
    // The value is gone: a turn that read nothing takes the TSC, not the last read's or a round's clock.
    CHECK(ntcp_mux_record.read_clock == 0);
    const uint64_t before = __rdtsc();
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_last >= before && ntcp_mux_record.s_last <= __rdtsc());
    CHECK(uint32_t(last()) == uint32_t(ntcp_mux_record.s_last) && rares.empty());
}

static void an_answer_is_kept_if_bytes_are_left_but_a_handshakes_never() {
    reset();
    connection c;
    RECORD_REQUEST(&c);
    CHECK(!kept());
    c.left = 3;
    RECORD_REQUEST(&c);
    CHECK(kept());
    c.shaken = false;
    RECORD_REQUEST(&c);
    CHECK(!kept());
}

static void a_flush_is_told_once_by_whichever_entry_comes_next() {
    reset();
    connection c;
    RECORD_REQUEST(&c);
    CHECK(!flushed());
    ntcp_mux_record.flushes += 2;
    RECORD_REQUEST(&c);
    CHECK(flushed() && ntcp_mux_record.flush_excess == 1);
    RECORD_REQUEST(&c);
    CHECK(!flushed());
    ntcp_mux_record.flushes += 3;
    RECORD_NOTHING(&c);
    CHECK(rares.size() == 1 && rares[0].what == (4 | uint64_t(5) << 32 | uint64_t(1) << 49));
    CHECK(ntcp_mux_record.flush_excess == 3);
    RECORD_REQUEST(&c);
    CHECK(!flushed());
}

static void a_full_time_comes_before_an_entry_half_a_turn_after_the_last_of_s() {
    reset();
    connection c;
    const uint64_t first = ntcp_mux_record.s_last;
    ntcp_mux_record.read_clock = first + HALF_TURN - 1;
    RECORD_REQUEST(&c);
    CHECK(rares.empty());
    ntcp_mux_record.read_clock = first + 2 * HALF_TURN - 1;
    RECORD_REQUEST(&c);
    CHECK(rares.size() == 1 && rares[0].what == 1 && rares[0].served == 1);
    CHECK(rares[0].tsc == first + 2 * HALF_TURN - 1 && ntcp_mux_record.s_last == rares[0].tsc);
}

static void the_index_goes_on_when_the_ring_is_full() {
    reset();
    connection c;
    for (unsigned i = 0; i < NTCP_MUX_RECORD_S; ++i)
        RECORD_REQUEST(&c);
    c.position = 777;
    RECORD_REQUEST(&c);
    CHECK(ntcp_mux_record.s_at == NTCP_MUX_RECORD_S + 1 && ring[0] >> 48 == 777 && ring[1] >> 48 == 0);
}

static void a_turn_that_serves_nobody_has_an_entry() {
    reset();
    connection c;
    c.position = 40;
    RECORD_REQUEST(&c);
    const uint64_t read = ntcp_mux_record.s_last + 500;
    ntcp_mux_record.read_clock = read;
    c.position = 55; // half a request
    RECORD_NOTHING(&c);
    CHECK(rares.size() == 1 && rares[0].what == (4 | uint64_t(5) << 32) && rares[0].tsc == read);
    CHECK(ntcp_mux_record.read_clock == 0 && ntcp_mux_record.s_at == 1);
    CHECK(c.request_end == 40); // what the tables say
}

static void kept_answers_that_leave_before_a_read_have_an_entry() {
    reset();
    connection c;
    if (RECORD_BEFORE_FLUSH(&c) false)
        CHECK(false);
    CHECK(rares.empty());
    c.out.n = 60;
    ntcp_mux_record.flushes = 1;
    const uint64_t before = __rdtsc();
    if (RECORD_BEFORE_FLUSH(&c) false)
        CHECK(false);
    CHECK(rares.size() == 1 && rares[0].what == (4 | uint64_t(5) << 32 | uint64_t(3) << 48) && rares[0].tsc >= before);
}

static void the_window_switches_between_rounds_and_lists_every_connection() {
    reset();
    connection a, b;
    a.fd = 3, a.request_end = 100, b.fd = 9, b.request_end = 200;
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
    RECORD_NOTHING(&c);
    if (RECORD_BEFORE_FLUSH(&c) false)
        CHECK(false);
    CHECK(rares.empty() && ntcp_mux_record.s_at == 0 && c.request_end == 31);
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
    an_answer_is_kept_if_bytes_are_left_but_a_handshakes_never();
    a_flush_is_told_once_by_whichever_entry_comes_next();
    a_full_time_comes_before_an_entry_half_a_turn_after_the_last_of_s();
    the_index_goes_on_when_the_ring_is_full();
    a_turn_that_serves_nobody_has_an_entry();
    kept_answers_that_leave_before_a_read_have_an_entry();
    the_window_switches_between_rounds_and_lists_every_connection();
    a_closed_window_costs_no_entry_but_keeps_the_positions();
    freeing_is_told_with_both_its_ends();
    puts("record_marks: 10 tests passed");
}
