/*
 * The native TCP sender's recovery from loss on fake_port.c (copy path, no NIC,
 * no hugepages), whose filter loses frames:
 *
 *   fast   One connection loses 3 segments of a flight. The duplicate ACKs of
 *          the others must repair it by fast retransmit, without a timeout.
 *   moved  The same, and the duplicate ACKs' window is not that of the last ACK
 *          for new data, as after a read of the server in between. RFC 5681 2
 *          compares it with the last incoming ACK's: again no timeout.
 *   updates One connection loses a segment, and the window moves with each ACK
 *          that follows. Those are window updates, not duplicates: only the
 *          timeout may send the segment again.
 *   deflate One connection loses segment 0, segment 150 each time it is sent and
 *          all but the first duplicate ACKs. The ACK of 0..149 is larger than
 *          the congestion window, which RFC 6582 3.2 deflates by it: no new
 *          data may go while 5 segments are outstanding.
 *   burst  8 connections lose their whole flights, 1,240 segments in one
 *          burst, so no duplicate ACK arrives and only the timeout is left.
 *   holes  One connection loses the first and the last third of its flight and
 *          every ACK of the middle one, which the peer keeps out of order.
 *   again  One connection loses its flight and, 31 segments into sending it
 *          again, a window of 32 more. The second timeout must halve that.
 *
 *   shrunk One connection loses a flight but for its first 2 segments, whose ACK
 *          closes the window over the rest (RFC 9293 3.8.6: a receiver should
 *          not shrink its window, a sender must take it). Into the closed
 *          window only 1-byte probes may go; when it opens, the rest. Once
 *          more with the end of the flight received, whose duplicate ACKs
 *          start a fast retransmit into the closed window.
 *   closed One connection's peer closes its window, and for 10 minutes refuses
 *          every probe and answers it. RFC 9293 3.8.6.1: the connection stays
 *          open, and delivers the rest when the window opens.
 *   silent The same, but then no answer arrives any more. The peer is gone: the
 *          sixth timeout without one resets the connection.
 *   window Nothing is lost. The server's ACKs that acknowledge nothing new open a
 *          small window that blocks the sender, then close it and open it again,
 *          as after a read or a shrink (RFC 9293 3.10.7.4). The sender must
 *          follow each at once, but not an ACK older than the last.
 *   syn    Nothing is lost. The server's SYN-ACK has a window of 2,000, which is
 *          never scaled (RFC 7323 2.2): only 2,000 bytes may go before an ACK.
 *
 * In five cases the client misses bytes of the server, and all that the server
 * sends after them has a sequence number beyond that gap. Only their text has to
 * wait for the missing bytes: the client must read their ACK and window at once.
 * The test writes them by hand:
 *
 *   gap    They carry data, ACKs and larger windows: the client must go on at
 *          once. A RST, a SYN and an ACK of what it hasn't sent change nothing.
 *   dups   3 of them that carry no data are duplicate ACKs, those with data are
 *          not (RFC 5681 2). Limited transmit, fast retransmit and partial ACKs
 *          must work as without a gap.
 *   resume A whole flight was lost: they must send it again in slow start after
 *          the timeout.
 *   beyond They open the closed window. Neither an older segment that arrives
 *          later nor the one that fills the gap may leave an older window.
 *   lock   The server misses a segment as well, and its window is full: it drops
 *          the client's pure ACKs, which are not in it. Each side must learn what
 *          the other misses, or both send again only what has arrived.
 *
 * In three more the server's segments are written by hand as well:
 *
 *   limited One segment of a few is lost, 3 times. What limited transmit sends
 *          beyond the congestion window, and only that, doesn't count in the
 *          FlightSize that is halved (RFC 5681 3.2).
 *   ended  Duplicate ACKs follow the ACK that ended a recovery and covers no more
 *          than it, so no fast retransmit starts (RFC 6582 3.2 step 2). Neither
 *          they nor the next ACK may move the congestion window as in one, and
 *          a segment lost there is left to the timeout.
 *   owed   The third duplicate ACK or a partial one, and data right after it. The
 *          segment sent again was built between them. One ACK of the data must
 *          follow it at once, unless it may be delayed or none is due.
 *
 * After the first timeout the sender must resend the lost segments in slow
 * start as ACKs arrive: everything arrives before another timeout, at least 1 s
 * later, could pass, and nothing the peer lacks is sent twice.
 *
 *   dpdk_tcp_loss_test [--port-tso] <seastar native options>
 *
 * With --port-tso the port segments, as mlx5 does: an unacknowledged segment is
 * then up to 64 KiB, larger than the congestion window after a timeout, and is
 * lost and acknowledged in parts.
 */
#include <dlfcn.h>
#include <netinet/in.h>
#include <time.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <fmt/format.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <seastar/core/app-template.hh>
#include <seastar/core/loop.hh>
#include <seastar/core/seastar.hh>
#include <seastar/core/sleep.hh>
#include <seastar/core/thread.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>

#include "fake_port.h"

using namespace seastar;
using namespace std::chrono_literals;
using steady = std::chrono::steady_clock;

// EAL gets Seastar's arguments and those of a run without NIC and hugepages;
// then the fake port becomes port 0.
extern "C" int rte_eal_init(int argc, char** argv) {
    auto real = reinterpret_cast<int (*)(int, char**)>(dlsym(RTLD_NEXT, "rte_eal_init"));
    if (!real) {
        std::fprintf(stderr, "rte_eal_init: %s\n", dlerror());
        return -1;
    }
    static std::string extra[] = {"--no-huge", "-m", "256", "--no-pci", "--no-shconf", "--no-telemetry"};
    std::vector<char*> args(argv, argv + argc);
    for (auto& a : extra) {
        args.push_back(a.data());
    }
    int ret = real(int(args.size()), args.data());
    if (ret >= 0 && fake_port_create("net_fake_mtu") != 0) {
        std::fprintf(stderr, "the fake port is not port 0\n");
        return -1;
    }
    return ret;
}

// The monotonic clock is ahead of the kernel's by this, for cases that let
// minutes pass. Timers of lowres_clock follow, TCP's among them; those of
// steady_clock are the kernel's and don't.
static std::atomic<time_t> seconds_ahead{0};

extern "C" int clock_gettime(clockid_t id, timespec* ts) noexcept {
    static const auto real = reinterpret_cast<int (*)(clockid_t, timespec*)>(dlsym(RTLD_NEXT, "clock_gettime"));
    int ret = real(id, ts);
    if (id == CLOCK_MONOTONIC) {
        ts->tv_sec += seconds_ahead;
    }
    return ret;
}

// Every check prints; the run fails at its end if any failed.
static unsigned failures = 0;

static void expect_range(const char* what, int64_t got, int64_t lo, int64_t hi) {
    if (got < lo || got > hi) {
        fmt::print("FAIL: {}: got {}, want {}..{}\n", what, got, lo, hi);
        ++failures;
        return;
    }
    fmt::print("ok: {} = {} (in {}..{})\n", what, got, lo, hi);
}

constexpr uint16_t port = 5001;
constexpr unsigned mss = 1460;    // MTU 1500; native TCP sends no timestamps
constexpr unsigned flight = 155;  // segments a connection loses or keeps
constexpr int64_t flight_bytes = int64_t(flight) * mss;

// The segments sent to the server, as the filter sees them.
static struct {
    // Loses the server's segment <index> of the armed flight.
    bool (*lose)(unsigned index) = nullptr;
    bool lose_acks = false;
    bool close_window = false; // the server's ACKs advertise a window of 0
    bool refuse = false;       // the server takes no data, but answers it
    unsigned refused = 0;
    bool few_dups = false;     // loses the server's 5th and later duplicate ACKs
    unsigned dups = 0;
    unsigned dup_windows = 0;  // so many other windows the duplicate ACKs take in turn
    unsigned dup_window = 0;
    int64_t lose_at = -1;      // loses whatever carries this byte of the flight
    unsigned lost_at = 0;      // how often it did
    uint32_t base = 0;         // the flight's first sequence number
    unsigned index = 0;    // data segments since the flight was armed
    int64_t flight = 0;    // their bytes
    int64_t lost = 0;      // and those lost
    int64_t sent = 0;      // bytes since the wire was repaired
    steady::time_point first_sent;
    uint32_t acked = 0;    // the server's highest ACK, for one connection
    int64_t in_flight = 0; // the most bytes sent beyond it since the repair
    uint32_t end = 0;      // the end of the data sent, for one connection
    unsigned resent = 0;   // the largest segment sent again, or refused
    uint16_t window = 32768; // of the server's ACKs, scaled by 10
    uint16_t syn_window = 0; // of its SYN-ACK, unless 0
} wire;

// The last ACK from the server that wasn't lost, for receive_ack()
static struct {
    uint8_t frame[128]; // the server sends no data
    uint32_t len = 0;
} last_ack;

// The server written by hand: from now on the wire loses all, and reply() sends
// what the client receives. Both sides' bytes count from there.
static struct {
    struct segment {
        int64_t offset;
        unsigned payload;
        int64_t ack;
        bool fin;
    };
    bool on = false;
    std::vector<segment> got;   // what the client sent
    std::vector<segment> again; // the data in it sent before
    int64_t sent = 0;           // the end of the data
} by_hand;

static rte_tcp_hdr* tcp_header(uint8_t* frame) {
    auto* ip = reinterpret_cast<rte_ipv4_hdr*>(frame + sizeof(rte_ether_hdr));
    return reinterpret_cast<rte_tcp_hdr*>(reinterpret_cast<uint8_t*>(ip) + rte_ipv4_hdr_len(ip));
}

static void by_hand_receive(const rte_tcp_hdr* th, unsigned payload) {
    const auto* start = tcp_header(last_ack.frame);
    if (th->src_port != start->dst_port) {
        return; // the client of an earlier case, whose window is still closed
    }
    const int64_t offset = int32_t(rte_be_to_cpu_32(th->sent_seq) - rte_be_to_cpu_32(start->recv_ack));
    const int64_t ack = int32_t(rte_be_to_cpu_32(th->recv_ack) - rte_be_to_cpu_32(start->sent_seq));
    by_hand.got.push_back({offset, payload, ack, (th->tcp_flags & RTE_TCP_FIN_FLAG) != 0});
    if (payload && offset < by_hand.sent) {
        by_hand.again.push_back(by_hand.got.back());
    }
    by_hand.sent = std::max(by_hand.sent, offset + payload);
}

// The client receives <payload> bytes of the server from <seq> on.
static void reply(int64_t seq, unsigned payload, int64_t ack, uint16_t window, uint8_t flags = 0) {
    uint8_t frame[RTE_ETHER_MAX_LEN];
    std::memcpy(frame, last_ack.frame, last_ack.len);
    auto* ip = reinterpret_cast<rte_ipv4_hdr*>(frame + sizeof(rte_ether_hdr));
    auto* th = tcp_header(frame);
    auto* data = reinterpret_cast<uint8_t*>(th) + (th->data_off >> 4) * 4;
    for (unsigned i = 0; i < payload; i++) {
        data[i] = (seq + i) % 251;
    }
    const uint32_t len = data + payload - frame;
    ip->total_length = rte_cpu_to_be_16(len - sizeof(rte_ether_hdr));
    ip->hdr_checksum = 0;
    ip->hdr_checksum = rte_ipv4_cksum(ip);
    th->sent_seq = rte_cpu_to_be_32(rte_be_to_cpu_32(th->sent_seq) + seq);
    th->recv_ack = rte_cpu_to_be_32(rte_be_to_cpu_32(th->recv_ack) + ack);
    th->rx_win = rte_cpu_to_be_16(window);
    th->tcp_flags = RTE_TCP_ACK_FLAG | flags;
    th->cksum = 0;
    th->cksum = rte_ipv4_udptcp_cksum(ip, th);
    fake_port_receive(frame, len);
}

static int wire_filter(uint8_t* frame, uint32_t len) {
    auto* eh = reinterpret_cast<rte_ether_hdr*>(frame);
    auto* ip = reinterpret_cast<rte_ipv4_hdr*>(eh + 1);
    if (len < sizeof(*eh) + sizeof(*ip) || eh->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)
            || ip->next_proto_id != IPPROTO_TCP) {
        return 0;
    }
    auto* th = reinterpret_cast<rte_tcp_hdr*>(reinterpret_cast<uint8_t*>(ip) + rte_ipv4_hdr_len(ip));
    const unsigned payload = rte_be_to_cpu_16(ip->total_length) - rte_ipv4_hdr_len(ip) - (th->data_off >> 4) * 4;
    if (by_hand.on) {
        by_hand_receive(th, payload);
        return 1;
    }
    if (th->dst_port != rte_cpu_to_be_16(port)) {
        const uint32_t ack = rte_be_to_cpu_32(th->recv_ack);
        // A constant window, unless a case moves it: the sender counts no
        // duplicate ACK whose window is not that of the ACK before it, and the
        // server's reads move it.
        if (!(th->tcp_flags & RTE_TCP_SYN_FLAG)) {
            const bool moved = wire.dup_windows && ack == wire.acked;
            const uint16_t window = moved ? 32767 - wire.dup_window++ % wire.dup_windows : wire.window;
            th->rx_win = wire.close_window ? 0 : rte_cpu_to_be_16(window);
        } else if (wire.syn_window) {
            th->rx_win = rte_cpu_to_be_16(wire.syn_window);
        }
        th->cksum = 0;
        th->cksum = rte_ipv4_udptcp_cksum(ip, th);
        if (wire.few_dups && ack == wire.acked && ++wire.dups > 3) {
            return 1;
        }
        // An ACK that repairs the loss ends it
        wire.few_dups = wire.few_dups && (wire.dups < 3 || ack == wire.acked);
        if (!wire.lose_acks) {
            wire.acked = ack;
            last_ack.len = std::min<uint32_t>(len, sizeof(last_ack.frame));
            std::memcpy(last_ack.frame, frame, last_ack.len);
        }
        return wire.lose_acks;
    }
    if (!payload) {
        return 0;
    }
    const uint32_t end = rte_be_to_cpu_32(th->sent_seq) + payload;
    if (wire.refuse) {
        // Data the server has had long ago: it is not acceptable either
        th->sent_seq = rte_cpu_to_be_32(end - payload - flight_bytes);
        th->cksum = 0;
        th->cksum = rte_ipv4_udptcp_cksum(ip, th);
        wire.refused++;
        wire.resent = std::max(wire.resent, payload);
        return 0;
    }
    if (!wire.index) {
        wire.base = end - payload;
    }
    if (wire.index && int32_t(end - wire.end) <= 0) {
        wire.resent = std::max(wire.resent, payload);
    } else {
        wire.end = end;
    }
    if (wire.lose) {
        const int64_t offset = end - payload - wire.base;
        const bool at = wire.lose_at >= offset && wire.lose_at < offset + payload;
        wire.lost_at += at;
        const bool lose = wire.lose(wire.index++) || at;
        wire.flight += payload;
        wire.lost += lose ? payload : 0;
        return lose;
    }
    if (!wire.sent) {
        wire.first_sent = steady::now();
    }
    wire.sent += payload;
    wire.in_flight = std::max<int64_t>(wire.in_flight, int32_t(end - wire.acked));
    return 0;
}

static void lose_flight(bool (*lose)(unsigned), bool lose_acks) {
    wire = {};
    wire.lose = lose;
    wire.lose_acks = lose_acks;
}

// The client receives the server's last ACK once more with another window, or an
// ACK of <older> bytes less.
static void receive_ack(uint16_t window, uint32_t older = 0) {
    auto* ip = reinterpret_cast<rte_ipv4_hdr*>(last_ack.frame + sizeof(rte_ether_hdr));
    auto* th = reinterpret_cast<rte_tcp_hdr*>(reinterpret_cast<uint8_t*>(ip) + rte_ipv4_hdr_len(ip));
    const uint32_t ack = th->recv_ack;
    th->rx_win = rte_cpu_to_be_16(window);
    th->recv_ack = rte_cpu_to_be_32(rte_be_to_cpu_32(ack) - older);
    th->cksum = 0;
    th->cksum = rte_ipv4_udptcp_cksum(ip, th);
    fake_port_receive(last_ack.frame, last_ack.len);
    th->recv_ack = ack;
}

template <typename Condition>
static bool wait_until(steady::duration limit, Condition condition) {
    const auto deadline = steady::now() + limit;
    while (!condition()) {
        if (steady::now() > deadline) {
            return false;
        }
        sleep<lowres_clock>(1ms).get();
    }
    return true;
}

// Lets time pass until the condition holds, a second per 2 ms, and returns the
// seconds. After this only sleeps of lowres_clock end.
template <typename Condition>
static int64_t pass_until(std::chrono::seconds limit, Condition condition) {
    int64_t passed = 0;
    for (; passed < limit.count() && !condition(); passed++) {
        seconds_ahead++;
        sleep<lowres_clock>(2ms).get();
    }
    return passed;
}

// The flight leaves at once, well before the first timeout (1 s); then the wire
// loses nothing more.
static void repair_after(int64_t bytes) {
    if (!wait_until(500ms, [bytes] { return wire.flight >= bytes; })) {
        throw std::runtime_error(fmt::format("{} bytes sent in 500 ms, want {}", wire.flight, bytes));
    }
    sleep(50ms).get();
    wire.lose = nullptr;
    wire.lose_acks = false;
}

// A client that writes a known stream and a server that reads and checks it.
// Never destroyed: a failed run ends with its reads and writes pending.
struct stream {
    connected_socket client;
    connected_socket server;
    output_stream<char> out;
    input_stream<char> in;
    int64_t written = 0;
    int64_t received = 0;
    input_stream<char> replies; // written by hand
    int64_t replied = 0;

    stream(connected_socket c, connected_socket s)
        : client(std::move(c)), server(std::move(s)), out(client.output(1)), in(server.input()),
          replies(client.input()) {
        read(in, received);
    }

    static void read(input_stream<char>& in, int64_t& received) {
        (void)repeat([&in, &received] {
            return in.read().then([&received] (temporary_buffer<char> buf) {
                for (size_t i = 0; i < buf.size(); i++) {
                    if (buf[i] != char((received + i) % 251)) {
                        fmt::print("FAIL: received byte {} differs\n", received + i);
                        std::_Exit(1);
                    }
                }
                received += buf.size();
                return stop_iteration(buf.empty());
            });
        });
    }

    void write(int64_t bytes) {
        temporary_buffer<char> data(bytes);
        for (int64_t i = 0; i < bytes; i++) {
            data.get_write()[i] = char((written + i) % 251);
        }
        written += bytes;
        out.write(std::move(data)).get();
        out.flush().get();
    }

    bool done() const { return received == written; }
};

// Opens the congestion window past a flight, by a segment per ACK (with
// --port-tso an ACK covers a whole poll's segments), and waits out the last
// delayed ACK (200 ms).
static void open_window(stream& s) {
    for (unsigned i = 0; i < 40; i++) {
        s.write(flight_bytes);
        if (!wait_until(5s, [&s] { return s.done(); })) {
            throw std::runtime_error("a connection did not receive on a wire without loss");
        }
    }
    sleep(300ms).get();
}

static void expect_recovered(const std::vector<stream*>& streams) {
    int64_t missing = 0;
    const bool done = wait_until(12s, [&] {
        missing = 0;
        for (auto* s : streams) {
            missing += s->written - s->received;
        }
        return missing == 0;
    });
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - wire.first_sent);
    fmt::print("{} bytes lost, {} sent since, {} missing {} ms after the first timeout\n",
               wire.lost, wire.sent, missing, took.count());
    expect_range("bytes missing", missing, 0, 0);
    if (done) {
        expect_range("milliseconds from the first timeout to the last byte", took.count(), 0, 900);
        // Nothing twice; what the peer has out of order can go again.
        expect_range("bytes sent after the loss", wire.sent, wire.lost, wire.flight);
    }
}

int main(int argc, char** argv) {
    app_template app;
    app.add_options()("port-tso", "the port segments TCP");
    bool tso = false;
    for (int i = 1; i < argc; i++) {
        tso = tso || std::string(argv[i]) == "--port-tso";
    }
    if (tso) {
        fake_port_enable_tso();
    }
    return app.run(argc, argv, [tso] {
        return seastar::async([tso] {
            const auto& rec = *fake_port_record();
            const socket_address address(ipv4_addr("10.0.0.1", port));
            listen_options lo;
            lo.reuse_address = true;
            auto server = seastar::listen(address, lo);
            fake_port_set_filter(wire_filter);

            auto connect_only = [&] {
                auto accepted = server.accept();
                auto client = seastar::connect(address).get();
                return new stream(std::move(client), std::move(accepted.get().connection));
            };
            auto connect = [&] {
                auto* s = connect_only();
                open_window(*s);
                return s;
            };
            auto take_over = [&] {
                wire = {};
                auto* s = connect();
                stream::read(s->replies, s->replied);
                by_hand = {};
                by_hand.on = true;
                return s;
            };
            // What the client sends in return leaves at once
            auto expect_sent = [] (const char* what, int64_t bytes) {
                sleep(50ms).get();
                expect_range(what, by_hand.sent, bytes, bytes);
            };
            auto expect_again = [] (const char* what, int64_t offset) {
                sleep(50ms).get();
                expect_range(what, by_hand.again.empty() ? -1 : by_hand.again.front().offset, offset, offset);
                by_hand.again.clear();
            };
            auto expect_replied = [] (stream* s, int64_t bytes) {
                sleep(50ms).get();
                expect_range("bytes of the server read", s->replied, bytes, bytes);
                expect_range("the client's last ACK", by_hand.got.empty() ? -1 : by_hand.got.back().ack, bytes, bytes);
            };

            stream* one = nullptr;
            for (const bool moved : {false, true}) {
                fmt::print("{}: segments 10, 40 and 41 lost\n", moved ? "moved" : "fast");
                one = connect();
                lose_flight([] (unsigned i) { return i == 10 || i == 40 || i == 41; }, false);
                wire.dup_windows = moved;
                const auto start = steady::now();
                one->write(flight_bytes);
                wait_until(5s, [one] { return one->done(); });
                expect_range("milliseconds to the last byte",
                             std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count(), 0, 900);
                // The whole of an unacknowledged segment goes again, which the port
                // had cut to several with --port-tso.
                expect_range("bytes sent", wire.flight, flight_bytes + wire.lost, 2 * flight_bytes);
                sleep(300ms).get();
            }

            fmt::print("updates: segment 10 lost\n");
            one = connect();
            lose_flight([] (unsigned i) { return i == 10; }, false);
            wire.dup_windows = 2;
            one->write(flight_bytes);
            sleep(500ms).get();
            expect_range("ACKs that moved the window", wire.dup_window, 3, flight);
            expect_range("largest segment sent again", wire.resent, 0, 0);
            wait_until(5s, [one] { return one->done(); });
            expect_range("bytes missing", one->written - one->received, 0, 0);
            sleep(300ms).get();

            fmt::print("deflate: segments 0 and, twice, 150 lost\n");
            one = connect();
            lose_flight([] (unsigned i) { return i == 0; }, false);
            wire.few_dups = true;
            wire.lose_at = 150 * mss;
            one->write(flight_bytes);
            if (!wait_until(500ms, [] { return wire.lost_at == 2; })) {
                throw std::runtime_error(fmt::format("segment 150 sent {} times in 500 ms, want 2", wire.lost_at));
            }
            one->write(flight_bytes);
            sleep(300ms).get();
            expect_range("new bytes sent beyond the congestion window", uint32_t(wire.end - wire.base) - flight_bytes, 0, 0);
            wire.lose = nullptr;
            wait_until(5s, [one] { return one->done(); });
            expect_range("bytes missing", one->written - one->received, 0, 0);
            sleep(300ms).get();

            std::vector<stream*> streams;
            for (unsigned i = 0; i < 8; i++) {
                streams.push_back(connect());
            }

            fmt::print("burst: {} connections lose {} segments each\n", streams.size(), flight);
            lose_flight([] (unsigned) { return true; }, false);
            for (auto* s : streams) {
                s->write(flight_bytes);
            }
            repair_after(streams.size() * flight_bytes);
            expect_recovered(streams);

            if (!failures) {
                fmt::print("holes: segments 0..49 and 100..154 lost, 50..99 received, their ACKs lost\n");
                auto* s = connect();
                lose_flight([] (unsigned i) { return i < 50 || i >= 100; }, true);
                s->write(flight_bytes);
                repair_after(flight_bytes);
                expect_recovered({s});
                // The connection goes on without another timeout.
                wire = {};
                s->write(2 * flight_bytes);
                const auto start = steady::now();
                wait_until(5s, [s] { return s->done(); });
                expect_range("bytes missing after the next write", s->written - s->received, 0, 0);
                expect_range("milliseconds it took",
                             std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count(), 0, 900);
                expect_range("bytes it sent", wire.sent, 2 * flight_bytes, 2 * flight_bytes);
            }

            if (!failures) {
                fmt::print("again: a flight and, sending it again, all from segment 31 lost\n");
                auto* s = connect();
                lose_flight([] (unsigned) { return true; }, false);
                s->write(flight_bytes);
                repair_after(flight_bytes);
                lose_flight([] (unsigned i) { return i >= 31; }, false);
                if (!wait_until(2s, [] { return wire.lost > 0; })) {
                    throw std::runtime_error(fmt::format("{} bytes sent again in 2 s", wire.flight));
                }
                sleep(50ms).get();
                fmt::print("{} bytes sent again, {} of them lost\n", wire.flight, wire.lost);
                wire.lose = nullptr;
                wait_until(5s, [s] { return s->done(); });
                const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - wire.first_sent);
                expect_range("bytes missing", s->written - s->received, 0, 0);
                expect_range("milliseconds from the second timeout to the last byte", took.count(), 0, 900);
                // Slow start ends at half of the window lost, and a segment per
                // round trip follows; a TSO segment goes whole.
                expect_range("most bytes in flight after it", wire.in_flight, mss, tso ? 65535 : 24 * mss);
            }

            bool (*const shrunk[])(unsigned) = {
                [] (unsigned i) { return i >= 2; },
                [] (unsigned i) { return i >= 2 && i < 10; },
            };
            for (auto lose : shrunk) {
                if (failures) {
                    break;
                }
                fmt::print("shrunk: the ACK of segments 0 and 1 closes the window, {} lost\n",
                           lose(flight) ? "the rest is" : "2..9 are");
                auto* s = connect();
                lose_flight(lose, false);
                wire.close_window = true;
                s->write(flight_bytes);
                repair_after(flight_bytes);
                // Timeouts at 1 s and 3 s, and the window probes' own.
                sleep(4s).get();
                expect_range("largest segment sent again into the closed window", wire.resent, 1, 1);
                const auto open = steady::now();
                wire.close_window = false;
                // The next probe or timeout finds it open, 8 s later at most.
                wait_until(12s, [s] { return s->done(); });
                const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - open);
                expect_range("bytes missing", s->written - s->received, 0, 0);
                expect_range("milliseconds from the open window to the last byte", took.count(), 0, 9000);
            }

            if (!failures) {
                fmt::print("window: ACKs that acknowledge nothing new open the window, close it and open it again\n");
                auto* s = connect();
                wire = {};
                wire.window = 4;
                s->write(mss);
                sleep(300ms).get(); // its ACK is delayed by 200 ms
                lose_flight([] (unsigned) { return false; }, true);
                s->write(flight_bytes);
                sleep(50ms).get();
                expect_range("bytes sent into a window of 4096", wire.flight, 4096, 4096);
                receive_ack(32768);
                sleep(50ms).get();
                expect_range("bytes sent once it is open", wire.flight, flight_bytes, flight_bytes);
                wire.lose_acks = false;
                s->write(mss);
                wait_until(5s, [s] { return s->done(); });
                sleep(300ms).get();

                lose_flight([] (unsigned) { return false; }, false);
                wire.close_window = true;
                receive_ack(0);
                sleep(50ms).get();
                s->write(flight_bytes);
                sleep(1500ms).get();
                expect_range("bytes sent into the closed window, probes", wire.flight, 1, 2);
                receive_ack(32768, mss);
                sleep(50ms).get();
                expect_range("after an older ACK with an open one", wire.flight, 1, 2);
                wire.close_window = false;
                receive_ack(32768);
                sleep(50ms).get();
                expect_range("bytes sent once it is open", wire.flight, flight_bytes, flight_bytes);
                wait_until(5s, [s] { return s->done(); });
                expect_range("bytes missing", s->written - s->received, 0, 0);
                sleep(300ms).get();
            }

            if (!failures) {
                fmt::print("syn: the SYN-ACK has a window of 2000\n");
                wire = {};
                wire.syn_window = 2000;
                auto* s = connect_only();
                lose_flight([] (unsigned) { return false; }, true);
                s->write(flight_bytes);
                sleep(50ms).get();
                expect_range("bytes sent into it", wire.flight, 2000, 2000);
                wire.lose_acks = false;
                wait_until(5s, [s] { return s->done(); });
                expect_range("bytes missing", s->written - s->received, 0, 0);
                sleep(300ms).get();
            }

            if (!failures) {
                fmt::print("gap: ACKs and windows come with data beyond a gap\n");
                auto* s = take_over();
                reply(0, 0, 0, 4);
                sleep(50ms).get();
                s->write(flight_bytes);
                expect_sent("bytes sent into a window of 4096", 4096);
                reply(100, 0, 4096, 8, RTE_TCP_RST_FLAG);
                expect_sent("after a RST beyond the gap", 4096);
                reply(100, 0, 4096, 8, RTE_TCP_SYN_FLAG);
                expect_sent("after a SYN", 4096);
                reply(400, 100, 4097, 8);
                expect_sent("after an ACK of a byte not sent yet", 4096);
                reply(100, 100, 4096, 8);
                expect_sent("after an ACK of all, window 8192", 4096 + 8192);
                reply(200, 100, 4096 + 8192, 32768);
                expect_sent("after an ACK of all with an open one", flight_bytes);
                const auto answers = by_hand.got.size();
                reply(300, 100, 4096, 0);
                sleep(50ms).get();
                expect_range("duplicate ACKs in return for an older ACK", by_hand.got.size() - answers, 1, 1);
                expect_range("its ACK, before the gap is filled", by_hand.got.back().ack, 0, 0);
                reply(0, 100, flight_bytes, 32768);
                // Without the segment that acknowledged too much
                expect_replied(s, 400);
                s->write(mss);
                expect_sent("bytes sent into the open window", flight_bytes + mss);
                reply(400, 0, flight_bytes + mss, 32768);
                sleep(1200ms).get();
                expect_range("segments sent again", by_hand.again.size(), 0, 0);
                by_hand.on = false;
            }

            if (!failures) {
                fmt::print("dups: duplicate ACKs come beyond a gap\n");
                auto* s = take_over();
                s->write(flight_bytes);
                expect_sent("bytes sent", flight_bytes);
                for (unsigned i = 1; i <= 5; i++) {
                    reply(100 * i, 100, 10 * mss, 32768);
                    sleep(50ms).get();
                }
                expect_again("sent again after 5 ACKs of segments 0..9 with data", -1);
                for (unsigned i = 0; i < 2; i++) {
                    reply(600, 0, 10 * mss, 32768);
                    sleep(50ms).get();
                }
                expect_again("after 2 without", -1);
                reply(600, 0, 10 * mss, 32768);
                expect_again("after the third", 10 * mss);
                reply(600, 100, 60 * mss, 32768);
                expect_again("after a partial ACK", 60 * mss);
                reply(700, 0, flight_bytes, 32768);
                expect_again("after the ACK of all", -1);

                // Fast recovery left a congestion window of 2 segments
                s->write(flight_bytes);
                expect_sent("bytes sent after it", flight_bytes + 2 * mss);
                reply(700, 0, flight_bytes + mss, 32768);
                sleep(50ms).get();
                const auto sent = by_hand.sent;
                reply(700, 0, flight_bytes + mss, 32768);
                expect_sent("bytes sent after the first duplicate, limited transmit", sent + 2 * mss);
                reply(700, 0, flight_bytes + mss, 32768);
                expect_again("after the second", -1);
                reply(700, 0, flight_bytes + mss, 32768);
                expect_again("after the third", flight_bytes + mss);
                reply(0, 100, by_hand.sent, 32768);
                expect_replied(s, 700);
                wait_until(500ms, [] {
                    reply(700, 0, by_hand.sent, 32768);
                    sleep(1ms).get();
                    return by_hand.sent == 2 * flight_bytes;
                });
                expect_sent("bytes sent in the end", 2 * flight_bytes);
                reply(700, 0, 2 * flight_bytes, 32768);
                sleep(300ms).get();
                by_hand.on = false;
            }

            if (!failures) {
                fmt::print("limited: a segment of a few in flight lost, 3 times\n");
                auto* s = take_over();
                int64_t acked = 0;
                auto in_flight = [&acked] { return by_hand.sent - acked; };
                auto duplicate = [&acked] {
                    reply(0, 0, acked, 32768);
                    sleep(50ms).get();
                };
                // After the third duplicate ACK the congestion window is half of
                // <flight>, at least 2 segments, and 3 more. Each further one
                // opens it by one.
                auto expect_halved = [&] (int64_t flight) {
                    const int64_t half = std::max<int64_t>(flight / 2, 2 * mss);
                    expect_again("sent again after the third duplicate ACK", acked);
                    for (unsigned i = 4; i <= 8; i++) {
                        duplicate();
                    }
                    expect_range("bytes in flight after 8", in_flight(), half + 8 * mss, half + 8 * mss);
                    acked = by_hand.sent;
                    reply(0, 0, acked, 32768);
                    sleep(50ms).get();
                    expect_range("after the ACK of all", in_flight(), 2 * mss, 2 * mss);
                };

                s->write(4 * mss);
                sleep(50ms).get();
                duplicate();
                s->write(6 * mss);
                expect_sent("bytes sent, all in the congestion window", 10 * mss);
                duplicate();
                duplicate();
                s->write(flight_bytes);
                expect_halved(10 * mss);

                for (const unsigned acks : {1, 12}) {
                    for (unsigned i = 0; i < acks; i++) {
                        acked = std::min(acked + mss, by_hand.sent);
                        reply(0, 0, acked, 32768);
                        sleep(10ms).get();
                    }
                    // The 12 come after the threshold: 14 segments, if slow start went on
                    const auto flight = in_flight();
                    expect_range("after ACKs of a segment each", flight, 3 * mss, 8 * mss);
                    duplicate();
                    expect_range("after a duplicate ACK, limited transmit", in_flight(), flight + 2 * mss, flight + 2 * mss);
                    duplicate();
                    expect_range("after 2", in_flight(), flight + 2 * mss, flight + 2 * mss);
                    duplicate();
                    expect_halved(flight);
                }
                wait_until(500ms, [] {
                    reply(0, 0, by_hand.sent, 32768);
                    sleep(1ms).get();
                    return by_hand.sent == 10 * mss + flight_bytes;
                });
                expect_sent("bytes sent in the end", 10 * mss + flight_bytes);
                reply(0, 0, by_hand.sent, 32768);
                sleep(300ms).get();
                by_hand.on = false;
            }

            if (!failures) {
                fmt::print("ended: duplicate ACKs follow the ACK that ended a recovery\n");
                auto* s = take_over();
                int64_t acked = 0;
                auto acknowledge = [&acked] (int64_t bytes) {
                    acked += bytes;
                    reply(0, 0, acked, 32768);
                    sleep(20ms).get();
                };
                auto expect_in_flight = [&acked] (const char* what, unsigned segments) {
                    sleep(50ms).get();
                    expect_range(what, by_hand.sent - acked, segments * mss, segments * mss);
                };
                s->write(10 * mss);
                sleep(50ms).get();
                for (unsigned i = 0; i < 3; i++) {
                    acknowledge(0);
                }
                expect_again("sent again after 3 duplicate ACKs", 0);
                // Leaves a congestion window of 2 segments, and a threshold of 5
                acknowledge(10 * mss);

                s->write(mss);
                for (unsigned i = 0; i < 3; i++) {
                    acknowledge(0);
                }
                s->write(flight_bytes);
                expect_in_flight("bytes in flight after 3 more, the window and limited transmit", 4);
                for (unsigned i = 4; i <= 12; i++) {
                    acknowledge(0);
                }
                expect_in_flight("after 12", 4);
                expect_again("sent again", -1);
                acknowledge(mss);
                expect_in_flight("after an ACK of a segment, slow start", 3);
                acknowledge(mss);
                expect_in_flight("after another", 4);

                // These cover more than the recovery: the next one starts
                for (unsigned i = 0; i < 3; i++) {
                    acknowledge(0);
                }
                expect_again("sent again after 3 duplicate ACKs", acked);
                acknowledge(by_hand.sent - acked);
                expect_in_flight("after the ACK that ends it", 2);

                // The server misses the first and the third segment of 4
                for (unsigned i = 0; i < 3; i++) {
                    reply(0, 0, acked, 32768);
                }
                expect_in_flight("after 3 duplicate ACKs in one burst", 4);
                expect_again("sent again", -1);
                wait_until(1500ms, [] { return !by_hand.again.empty(); });
                expect_again("sent again after the timeout", acked);
                acknowledge(2 * mss);
                expect_again("after its ACK", acked);
                acknowledge(by_hand.sent - acked);
                expect_again("after the ACK of all", -1);
                wait_until(500ms, [] {
                    reply(0, 0, by_hand.sent, 32768);
                    sleep(1ms).get();
                    return by_hand.sent == 11 * mss + flight_bytes;
                });
                expect_sent("bytes sent in the end", 11 * mss + flight_bytes);
                reply(0, 0, by_hand.sent, 32768);
                sleep(300ms).get();
                by_hand.on = false;
            }

            if (!failures) {
                fmt::print("owed: data comes with the ACK that starts a fast retransmit\n");
                auto* s = take_over();
                int64_t acked = 0;
                int64_t next = 0; // of the server
                s->write(10 * mss);
                sleep(50ms).get();
                for (unsigned i = 0; i < 5; i++) {
                    reply(0, 0, 0, 32768);
                    sleep(50ms).get();
                }
                expect_again("sent again after 5 duplicate ACKs", 0);
                s->write(2 * mss);
                expect_sent("bytes sent into the full congestion window", 10 * mss);
                reply(0, 100, mss, 32768);
                expect_again("after a partial ACK with 100 bytes", mss);
                expect_range("the client's last ACK", by_hand.got.back().ack, 100, 100);

                // One burst: 3 duplicate ACKs and, before or after them, <segments>
                auto burst = [&] (const char* what, bool before, auto segments, int64_t seq, int64_t ack, unsigned acks) {
                    acked = by_hand.sent;
                    reply(next, 0, acked, 32768);
                    sleep(50ms).get();
                    s->write(2 * mss);
                    sleep(50ms).get();
                    acked += mss;
                    reply(next, 0, acked, 32768);
                    sleep(50ms).get();
                    by_hand.got.clear();
                    if (before) {
                        segments();
                    }
                    for (unsigned i = 0; i < 3; i++) {
                        reply(seq, 0, acked, 32768);
                    }
                    if (!before) {
                        segments();
                    }
                    fmt::print("3 duplicate ACKs {} {}\n", before ? "after" : "and then", what);
                    expect_again("sent again", acked);
                    expect_range("segments without data", std::count_if(by_hand.got.begin(), by_hand.got.end(),
                                 [] (auto& segment) { return segment.payload == 0; }), acks, acks);
                    expect_range("the client's last ACK", by_hand.got.back().ack, ack, ack);
                    next = ack;
                };
                next = 100;
                burst("nothing", false, [] {}, next, next, 0);
                burst("2 full segments", false, [&] {
                    reply(next, mss, acked, 32768);
                    reply(next + mss, mss, acked, 32768);
                }, next, next + 2 * mss, 1);
                burst("2 full segments", true, [&] {
                    reply(next, mss, acked, 32768);
                    reply(next + mss, mss, acked, 32768);
                }, next + 2 * mss, next + 2 * mss, 0);
                burst("100 bytes", false, [&] { reply(next, 100, acked, 32768); }, next, next, 0);
                sleep(200ms).get();
                next += 100;
                expect_range("after the delayed ACK's 200 ms", by_hand.got.back().ack, next, next);
                burst("100 bytes and a segment beyond a gap", false, [&] {
                    reply(next, 100, acked, 32768);
                    reply(next + 200, 100, acked, 32768);
                }, next, next + 100, 1);
                burst("3 segments beyond the gap", false, [&] {
                    for (unsigned i = 2; i <= 4; i++) {
                        reply(next + 100 * i, 100, acked, 32768);
                    }
                }, next, next, 1);
                burst("nothing, beyond the gap", false, [] {}, next + 500, next, 0);
                burst("the segment that fills the gap", false, [&] {
                    reply(next, 100, acked, 32768);
                }, next + 500, next + 500, 1);
                expect_range("bytes of the server read", s->replied, next, next);
                burst("a FIN", false, [&] {
                    reply(next, 0, acked, 32768, RTE_TCP_FIN_FLAG);
                }, next, next + 1, 1);
                reply(next, 0, by_hand.sent, 32768);
                sleep(300ms).get();
                by_hand.on = false;
            }

            if (!failures) {
                fmt::print("resume: all of a flight lost, the ACKs of what is sent again come beyond a gap\n");
                auto* s = take_over();
                reply(100, 100, 0, 32768);
                sleep(50ms).get();
                s->write(flight_bytes);
                expect_sent("bytes sent", flight_bytes);
                wait_until(1500ms, [] { return !by_hand.again.empty(); });
                const auto start = steady::now();
                int64_t end = 0;
                wait_until(1500ms, [&end] {
                    sleep(1ms).get();
                    end = by_hand.again.empty() ? 0 : by_hand.again.back().offset + by_hand.again.back().payload;
                    reply(200, 0, end, 32768);
                    return end == flight_bytes;
                });
                expect_range("end of the data sent again", end, flight_bytes, flight_bytes);
                expect_range("milliseconds from the timeout to the last of them",
                             std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count(), 0, 900);
                reply(0, 100, flight_bytes, 32768);
                expect_replied(s, 200);
                sleep(300ms).get();
                by_hand.on = false;
            }

            if (!failures) {
                fmt::print("beyond: the window opens beyond a gap\n");
                auto* s = take_over();
                reply(0, 0, 0, 0);
                sleep(50ms).get();
                s->write(flight_bytes);
                expect_sent("bytes sent into the closed window", 0);
                reply(150, 0, 0, 8);
                expect_sent("after one of 8192", 8192);
                reply(250, 50, 0, 8); // the same
                reply(200, 50, 0, 32768);
                expect_sent("after an open one from before it", 8192);
                reply(0, 200, 8192, 16);
                expect_sent("after a later ACK of all, window 16384, that fills the gap", 8192 + 16384);
                expect_replied(s, 300);
                reply(300, 0, 8192 + 16384, 32768);
                expect_sent("after an ACK of all with an open one", flight_bytes);
                reply(300, 0, flight_bytes, 32768);
                sleep(300ms).get();
                by_hand.on = false;
            }

            if (!failures) {
                fmt::print("lock: the client misses bytes 100..199, the server segment 60 and what is not in its window\n");
                auto* s = take_over();
                // The server's application reads whole blocks: the window ends with one
                constexpr int64_t block = 160 * 1024;
                std::vector<bool> have(flight_bytes + 1);
                int64_t next = 0;  // RCV.NXT
                int64_t acked = 0; // SND.UNA
                int64_t written = 300;
                size_t read = 0;
                bool lost = false;
                auto window_end = [&] { return (next / block + 1) * block; };
                auto window = [&] { return uint16_t((window_end() - next) / 1024); };
                auto receive = [&] {
                    for (; read < by_hand.got.size(); read++) {
                        const auto segment = by_hand.got[read];
                        const auto end = segment.offset + segment.payload;
                        if (!lost && segment.offset <= 60 * mss && end > 60 * mss) {
                            lost = true;
                            continue;
                        }
                        if (segment.offset < window_end() && (segment.payload ? end > next : end >= next)) {
                            acked = std::max(acked, segment.ack);
                            std::fill(have.begin() + segment.offset, have.begin() + end, true);
                            next = std::find(have.begin() + next, have.end(), false) - have.begin();
                        }
                        if (segment.payload) {
                            reply(written, 0, next, window());
                        }
                    }
                };
                reply(0, 0, 0, window());
                sleep(50ms).get();
                s->write(flight_bytes);
                expect_sent("bytes sent, the server's window", block);
                reply(0, 100, 0, window());
                reply(200, 100, 0, window());
                sleep(50ms).get();
                const auto start = steady::now();
                auto timeout = start + 200ms;
                wait_until(5s, [&] {
                    receive();
                    if (acked < written && steady::now() >= timeout) {
                        reply(acked, 100, next, window());
                        timeout += 200ms;
                    }
                    return next == flight_bytes && acked == written;
                });
                expect_range("bytes the server misses", flight_bytes - next, 0, 0);
                expect_range("bytes the client hasn't acknowledged", written - acked, 0, 0);
                expect_range("milliseconds it took",
                             std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count(), 0, 900);
                expect_replied(s, written);

                // The connection ends, the ACK of the client's FIN again beyond a gap
                auto fins = [] {
                    return std::count_if(by_hand.got.begin(), by_hand.got.end(), [] (auto& segment) { return segment.fin; });
                };
                (void)s->out.close();
                sleep(50ms).get();
                expect_range("FINs sent", fins(), 1, 1);
                reply(written + 100, 0, flight_bytes + 1, 160);
                sleep(1500ms).get();
                expect_range("FINs sent once its ACK has arrived", fins(), 1, 1);
                reply(written, 100, flight_bytes + 1, 160, RTE_TCP_FIN_FLAG);
                sleep(300ms).get();
                expect_range("bytes of the server read", s->replied, written + 100, written + 100);
                expect_range("the client's last ACK, of a FIN", by_hand.got.back().ack, written + 101, written + 101);
                by_hand.on = false;
            }

            if (!failures) {
                stream* peers[] = {connect(), connect()}; // before time passes
                for (const bool silent : {false, true}) {
                    fmt::print("{}: the window closes, and for 10 minutes every probe is refused and answered{}\n",
                               silent ? "silent" : "closed", silent ? ", then none" : "");
                    auto* s = peers[silent];
                    auto reset = s->client.wait_input_shutdown();
                    wire = {};
                    wire.close_window = true;
                    s->write(mss); // its ACK, delayed by 200 ms, closes the window
                    sleep<lowres_clock>(300ms).get();
                    wire.refuse = true;
                    s->write(flight_bytes);
                    const auto passed = pass_until(600s, [&reset] { return reset.available(); });
                    expect_range("seconds the connection stayed open", passed, 600, 600);
                    expect_range("probes answered", wire.refused, 15, 40);
                    expect_range("largest of them", wire.resent, 1, 1);
                    if (silent) {
                        // The timeouts are 60 s apart by now
                        wire.lose_acks = true;
                        expect_range("seconds without an answer until it was reset",
                                     pass_until(600s, [&reset] { return reset.available(); }), 300, 362);
                        continue;
                    }
                    wire = {};
                    // The next probe or timeout finds it open.
                    const auto received = s->received;
                    expect_range("seconds from the open window to the next byte",
                                 pass_until(120s, [s, received] { return s->received > received; }), 0, 62);
                    wait_until(12s, [s] { return s->done(); });
                    expect_range("bytes missing", s->written - s->received, 0, 0);
                }
            }

            expect_range("loopback overflows", rec.loop_full, 0, 0);
            expect_range("RX frames without mbufs", rec.rx_no_mbuf, 0, 0);
            fmt::print("{}\n", failures ? "FAIL: loss recovery" : "PASS: lost flights are resent in slow start after one timeout, only probes go into a closed window, answers to them keep the connection open, and ACKs beyond a gap are read");
            std::fflush(stdout);
            std::_Exit(failures != 0);
        });
    });
}
