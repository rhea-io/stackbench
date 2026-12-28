// Copyright (c) 2025-2026 Minhu Wang
// SPDX-License-Identifier: MIT
// Link with -rdynamic against shared Seastar and run on one shard. Seastar's
// TCP is the server on a simulated link, in simulated time, without a network
// card. The client offers its window, acknowledges and resends as our load
// generator's TCP does with a server that has neither SACK nor timestamps.
// Every byte is compared in both directions, and every segment of the server
// with the highest edge (ACK + window) of the client that had reached it.
#include <seastar/core/app-template.hh>
#include <seastar/core/reactor.hh>
#include <seastar/core/thread.hh>
#include <seastar/net/ip.hh>
#include <seastar/net/tcp.hh>
#include <algorithm>
#include <csignal>
#include <cstring>
#include <deque>
#include <dlfcn.h>
#include <fcntl.h>
#include <functional>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

using namespace seastar;
using namespace seastar::net;

namespace {
constexpr int64_t us = 1000, ms = 1000 * us, sec = 1000 * ms;
int64_t simulated = 0, started = 0;
}

// Nix builds without /sys, where Seastar looks for RAID disks.
extern "C" int openat(int dir, const char* name, int flags, ...) {
    static const auto real = reinterpret_cast<int (*)(int, const char*, int, ...)>(dlsym(RTLD_NEXT, "openat"));
    return real(dir, std::string_view(name) == "/sys/block" ? "/dev" : name, flags, 0600);
}
// The clock moves with the simulation only.
extern "C" int clock_gettime(clockid_t id, timespec* ts) noexcept {
    static const auto real = reinterpret_cast<int (*)(clockid_t, timespec*)>(dlsym(RTLD_NEXT, "clock_gettime"));
    int ret = real(id, ts);
    if (id == CLOCK_MONOTONIC && started) {
        ts->tv_sec = (started + simulated) / sec;
        ts->tv_nsec = (started + simulated) % sec;
    }
    return ret;
}

namespace {
constexpr unsigned mss = 1460, block = 128 * 1024;
const ipv4_address local(0x0a000001);

char answer_byte(uint64_t at) { return char((uint32_t(at) * 0x9E3779B1u) >> 24); }
char request_byte(uint64_t at) { return char((uint32_t(at) * 0x85EBCA6Bu) >> 23); }

struct link_layer {
    net::hw_features features{.rx_csum_offload = true, .mtu = 1500};
    const net::hw_features& hw_features() const { return features; }
    ipv4_address host_address() const { return local; }
    net::interface* netif() const { return nullptr; }
};

struct wire {
    link_layer _inet;
    ipv4_traits::packet_provider_type poll;
    void register_packet_provider(ipv4_traits::packet_provider_type p) { poll = std::move(p); }
    future<ethernet_address> get_l2_dst_address(ipv4_address) { return make_ready_future<ethernet_address>(); }
};

struct traits : ipv4_traits { using inet_type = wire; };

// Positions count from the first byte of each direction.
struct segment {
    int64_t at, seq, ack;
    uint16_t window;
    bool syn, rst;
    std::string data;
};

// Whether a segment is lost: to the client or from it, and its number among
// those with data in that direction (-1: it has none).
using losses = std::function<bool (bool to_client, int64_t number, const segment&)>;

struct load {
    bool tso = true;
    bool grow = true;                // false: the client's buffer stays at the 64 KiB it starts with
    unsigned open = 4, requests = 8; // SPDK: 4 open requests of 128 KiB
    unsigned writes = 50;            // percent
    bool small = false;              // requests of 72 and answers of 200 bytes, one every gap us
    double gap = 100;
    double random_loss = 0;
    unsigned warm = 0;               // first so many answers of one segment, one by one, then the client's thread
    int64_t away = 0;                // is away for so long
    uint64_t seed = 1;
    losses lost;
};

struct outcome {
    unsigned missing = 0, late = 0;     // answers; late: a wait of 5 ms or more, or a small answer after 5 ms
    uint64_t wrong = 0, beyond = 0;     // bytes; beyond: past the highest edge the client offered
    int64_t longest = 0, waited = 0;
    uint64_t dropped = 0;               // segments
    int64_t after_wait = 0;             // the most bytes that left together after a wait of 0.9 s or more
    void add(const outcome& o) {
        after_wait = std::max(after_wait, o.after_wait);
        missing += o.missing; late += o.late; wrong += o.wrong; beyond += o.beyond;
        longest = std::max(longest, o.longest); waited += o.waited; dropped += o.dropped;
    }
};

struct peer;
struct server {
    wire net;
    tcp<traits> stack{net};
    tcp<traits>::listener listener{stack.listen(8000, 512)};
    std::map<std::pair<uint32_t, uint16_t>, peer*> peers; // by address and port
    int64_t begin = simulated, now = 0, ticked = 0;

    server(bool tso, uint32_t buffers) {
        net._inet.features.tx_tso = tso;
#ifdef NETSTACKBENCH_FIXED
        stack.set_buffer_size(buffers);
#endif
        tick();
    }
    ~server() {
        listener.abort_accept();
        while (net.poll()) {
            thread::yield();
        }
        now += sec;
        tick();
    }
    void tick() {
        simulated = begin + now;
        ticked = now;
        lowres_clock::update();
        engine().force_poll();
        thread::yield();
    }
    void connect();
    void transmit();
};

// A connection as its client sees it.
struct peer {
    server& s;
    const ipv4_address address;
    const uint16_t port;
    std::optional<tcp<traits>::connection> conn;
    tcp_seq base;           // the sequence number of the first answer's first byte
    unsigned scale = 0;     // of the window the server offers
    int64_t offered = 0;    // the highest edge that reached the server
    uint64_t beyond = 0;    // bytes sent past it
    int64_t sent_at = 0, at_once = 0, most_after_wait = 0; // bytes that left together after a wait of 0.9 s or more
    std::function<void (segment)> out;

    peer(server& s_, ipv4_address a, uint16_t p) : s(s_), address(a), port(p) { s.peers[{address.ip, port}] = this; }
    ~peer() {
        conn.reset();
        s.peers.erase({address.ip, port});
    }
    void reset(int64_t seq) { deliver({0, seq, 0, 0, false, true, ""}); }
    void deliver(const segment& g) {
        packet p(g.data.data(), g.data.size());
        tcp_hdr h{};
        h.src_port = port;
        h.dst_port = 8000;
        h.seq = make_seq(uint32_t(10000 + g.seq));
        h.ack = g.syn ? make_seq(0) : base + int32_t(g.ack);
        h.window = g.window;
        h.f_syn = g.syn;
        h.f_rst = g.rst;
        h.f_ack = !g.syn;
        h.data_offset = g.syn ? 7 : 5;
        auto* data = p.prepend_uninitialized_header(h.data_offset * 4);
        h.write(data);
        if (g.syn) {
            const uint8_t options[] = {2, 4, mss >> 8, mss & 255, 3, 3, 10, 0}; // MSS, window scale 10
            std::memcpy(data + tcp_hdr::len, options, sizeof(options));
        } else {
            offered = std::max(offered, g.ack + g.window * 1024);
        }
        s.stack.received(std::move(p), address, local);
    }
    // Cuts what Seastar sends into frames, as the card does.
    void sent(const char* data, unsigned size) {
        auto h = tcp_hdr::read(data);
        unsigned header = h.data_offset * 4, length = size - header;
        if (h.f_syn) {
            base = h.seq + 1;
            scale = header > tcp_hdr::len + 4 && data[tcp_hdr::len + 4] == 3 ? data[tcp_hdr::len + 6] : 0; // after the MSS
            return;
        }
        int64_t seq = int32_t(h.seq - base);
        if (length > 1) { // one byte asks about a closed window
            beyond += std::max<int64_t>(seq + length - std::max(offered, seq), 0);
        }
        if (length) {
            at_once = s.now == sent_at ? at_once + length : s.now - sent_at >= 900 * ms ? int64_t(length) : INT32_MIN;
            most_after_wait = std::max(most_after_wait, at_once);
            sent_at = s.now;
        }
        for (unsigned from = 0; from == 0 || from < length; from += mss) {
            out({0, seq + from, int32_t(h.ack - make_seq(10000)), h.window, false, bool(h.f_rst),
                 std::string(data + header + from, std::min(length - from, mss))});
        }
    }
};

// Hands on all that Seastar has to send.
void server::transmit() {
    for (unsigned idle = 0; idle < 2;) {
        thread::yield();
        auto next = net.poll();
        if (!next) {
            ++idle;
            continue;
        }
        idle = 0;
        next->p.linearize();
        const char* data = next->p.get_header(0, next->p.len());
        peers.at({next->to.ip, tcp_hdr::read(data).dst_port})->sent(data, next->p.len());
    }
}
// All clients at once.
void server::connect() {
    for (auto& [_, p] : peers) {
        p->deliver({0, -1, 0, 65535, true, false, ""});
    }
    transmit();
    for (auto& [_, p] : peers) {
        p->deliver({0, 0, 0, 64, false, false, ""});
    }
    for (size_t i = 0; i < peers.size(); ++i) {
        auto c = listener.accept().get();
        peers.at({c.foreign_ip().ip, c.foreign_port()})->conn.emplace(std::move(c));
    }
}

struct simulation;
// the link: 100 Gbit/s, 10 us each way
struct line {
    int64_t to_clients = 0, to_server = 0;
    std::deque<std::pair<simulation*, segment>> arriving; // at the server
};

struct simulation {
    const load l;
    outcome o;
    server& s;
    line& link;
    peer p;
    std::mt19937_64 random{l.seed};
    std::deque<segment> to_client;
    int64_t client_numbers = 0, server_numbers = 0, carried = 0, carried_before = 0, busy = 0;
    unsigned under_way = 0; // to the server
    bool moving = false;
    int64_t client_ready = 0;
    // the server's application, which hands over one answer at a time
    int64_t server_read = 0, answered = 0;
    std::deque<std::pair<int64_t, unsigned>> requests; // the end of each and the length of its answer
    std::deque<unsigned> answers;
    std::optional<future<>> sending;
    // the client: what it received
    int64_t next = 0, edge = 65536, unread = 0, buffer = 65536, limit = 65536, held = 0;
    std::deque<unsigned> frames;
    std::map<int64_t, std::string> later;
    int64_t round_end = 65535, round_start = 0, round_trip = -1, copied = 0, copied_before = 14480, copied_since = 0;
    unsigned unacked = 0, quick = 16;
    bool ack_now = false, reset = false;
    int64_t ack_at = -1, client_read = 0;
    std::deque<int64_t> answer_ends, asked;
    // and what it sends
    int64_t una = 0, send_next = 0, sent = 0, queued = 0, window = 0, window_seq = -1, window_ack = 0;
    double cwnd = 10 * mss, ssthresh = 1e9;
    unsigned duplicates = 0, issued = 0, done = 0;
    bool recovering = false;
    int64_t recover = 0, rto = 201 * ms, rto_at = -1, arrival = -1;

    simulation(load given, server& s_, line& link_, ipv4_address address, uint16_t port)
            : l(std::move(given)), s(s_), link(link_), p(s, address, port) {
        window = 65535;
        p.out = [this] (segment g) { carry(true, std::move(g)); };
    }
    ~simulation() {
        p.reset(una);
        p.reset(server_read);
        p.reset(sent);
        if (sending) {
            (void)std::move(*sending).handle_exception([] (std::exception_ptr) {});
        }
    }

    void carry(bool client, segment g) {
        int64_t& free = client ? link.to_clients : link.to_server;
        free = std::max(free, s.now) + int64_t(g.data.size() + 78) * 8 / 100;
        g.at = free + 10 * us;
        ++carried;
        int64_t number = g.data.empty() ? -1 : client ? client_numbers++ : server_numbers++;
        if ((l.lost && l.lost(client, number, g)) || std::uniform_real_distribution<>(0, 1)(random) < l.random_loss) {
            ++o.dropped;
        } else if (client) {
            to_client.push_back(std::move(g));
        } else {
            ++under_way;
            link.arriving.emplace_back(this, std::move(g));
        }
    }

    // ---- the server's application
    void application() {
        for (packet piece = p.conn->read(); piece.len(); piece = p.conn->read()) {
            piece.linearize();
            const char* data = piece.get_header(0, piece.len());
            for (unsigned i = 0; i < piece.len(); ++i) {
                o.wrong += data[i] != request_byte(server_read + i);
            }
            server_read += piece.len();
        }
        while (!requests.empty() && server_read >= requests.front().first) {
            answers.push_back(requests.front().second);
            requests.pop_front();
        }
        while (!answers.empty() && (!sending || sending->available())) {
            if (sending) {
                sending->get();
            }
            temporary_buffer<char> b(answers.front());
            answers.pop_front();
            for (unsigned i = 0; i < b.size(); ++i) {
                b.get_write()[i] = answer_byte(answered + i);
            }
            answered += b.size();
            answer_ends.push_back(answered);
            sending.emplace(p.conn->send({&b, 1}));
        }
    }

    // ---- the client's receiving side
    uint16_t offer() {
        int64_t old = std::max<int64_t>(edge - next, 0), room = std::max<int64_t>(std::min(buffer - held, limit), 0);
        int64_t field = room / 1024 <= old / 1024 ? old / 1024 : room / 1024 * 1024 - old >= 1448 ? room / 1024 : (old + 1023) / 1024;
        edge = std::max(edge, next + field * 1024);
        return field;
    }
    void emit(int64_t seq, unsigned length) {
        std::string data(length, 0);
        for (unsigned i = 0; i < length; ++i) {
            data[i] = request_byte(seq + i);
        }
        uint16_t field = offer();
        ack_now = false;
        ack_at = -1;
        unacked = 0;
        carry(false, {0, seq, next, field, false, false, std::move(data)});
    }
    void accept(unsigned length) {
        next += length;
        unread += length;
        frames.push_back(length);
    }
    void take(const segment& g) {
        reset |= g.rst;
        if (g.ack >= una && (window_seq < g.seq || (window_seq == g.seq && window_ack <= g.ack))) {
            int64_t before = std::exchange(window, int64_t(g.window) << p.scale);
            window_seq = g.seq;
            window_ack = g.ack;
            if (g.ack == una && sent > una && g.data.empty() && before == window) {
                duplicate();
            }
        }
        if (g.ack > una && g.ack <= sent) {
            acknowledged(g.ack);
        }
        if (g.data.empty()) {
            return;
        }
        int64_t end = g.seq + int64_t(g.data.size());
        for (size_t i = 0; i < g.data.size(); ++i) {
            o.wrong += g.data[i] != answer_byte(g.seq + i);
        }
        int64_t from = std::max(g.seq, next), to = std::min(end, edge);
        if (to <= from) {
            ack_now = true;
            return;
        }
        if (from > next) {
            ack_now = true;
            held += later.contains(from) ? 0 : mss;
            later[from].resize(std::max<size_t>(later[from].size(), to - from));
            return;
        }
        bool gap = !later.empty();
        held += mss;
        accept(to - from);
        while (!later.empty() && later.begin()->first <= next) {
            int64_t more = later.begin()->first + int64_t(later.begin()->second.size()) - next;
            if (more > 0) {
                accept(more);
            } else {
                held -= mss;
            }
            later.erase(later.begin());
        }
        limit += std::max<int64_t>(std::min<int64_t>(buffer - held - limit, 2 * mss), 0);
        if (next >= round_end) {
            int64_t took = s.now - round_start;
            round_trip = round_trip < 0 ? took : std::min(round_trip, took);
            round_end = std::max(edge, next + 1);
            round_start = s.now;
        }
        if (gap || ++unacked >= 2 || edge <= next) {
            ack_now = true;
        } else if (quick) {
            --quick;
            ack_now = true;
        } else if (ack_at < 0) {
            ack_at = s.now + 40 * ms;
        }
    }
    // One read of at most 64 KiB. An ACK leaves for it alone only if the room at least doubles.
    void read() {
        int64_t old = std::max<int64_t>(edge - next, 0), n = std::min<int64_t>(unread, 65536);
        if (!n) {
            return;
        }
        unread -= n;
        client_read += n;
        copied += n;
        for (int64_t left = n; left;) {
            unsigned part = std::min<int64_t>(left, frames.front());
            left -= part;
            if (!(frames.front() -= part)) {
                frames.pop_front();
                held -= mss;
            }
        }
        if (round_trip > 0 && s.now - copied_since >= round_trip) {
            if (l.grow && copied > copied_before) {
                int64_t more = round_trip < ms ? 2 * copied * (round_trip / us) / 1000 : 4 * copied * (copied - copied_before) / copied_before;
                buffer = std::max(buffer, std::min<int64_t>(2 * copied + more, 32 << 20));
                copied_before = copied;
            }
            copied = 0;
            copied_since = s.now;
        }
        int64_t room = std::max<int64_t>(std::min(buffer - held, limit), 0) / 1024 * 1024;
        ack_now |= old < 1024 ? room - old >= 1448 : old <= std::min(buffer, limit) / 2 && room >= 2 * old;
        while (!answer_ends.empty() && client_read >= answer_ends.front()) {
            answer_ends.pop_front();
            if (l.small) {
                wait(s.now - asked.front());
            }
            asked.pop_front();
            if (++done == l.warm) {
                for (unsigned i = 1; i < l.open; ++i) {
                    issue();
                }
                client_ready = s.now + l.away;
            }
            if (!l.small) {
                issue();
            }
        }
    }
    void wait(int64_t length) {
        if (length >= 5 * ms) {
            ++o.late;
            o.waited += length;
            o.longest = std::max(o.longest, length);
        }
    }

    // ---- the client's sending side: slow start, fast retransmit and recovery without SACK, a timeout of at least 201 ms
    void issue() {
        if (issued == l.requests) {
            return;
        }
        bool warming = issued++ < l.warm, write = !warming && !l.small && random() % 100 < l.writes;
        queued += 72 + (write ? block : 0);
        requests.emplace_back(queued, warming ? mss : l.small ? 200 : write ? 24 : 24 + block);
        asked.push_back(s.now);
    }
    void acknowledged(int64_t to) {
        int64_t bytes = to - std::exchange(una, to);
        send_next = std::max(send_next, una);
        rto = una > recover ? 201 * ms : rto; // backed off until something sent once is acknowledged
        rto_at = una == sent ? -1 : s.now + rto;
        if (!recovering) {
            duplicates = 0;
            cwnd += cwnd < ssthresh ? std::min<double>(bytes, 2 * mss) : double(mss) * mss / cwnd;
        } else if (to >= recover) {
            recovering = false;
            duplicates = 0;
            cwnd = ssthresh;
        } else {
            resend();
            cwnd = std::max<double>(cwnd - bytes + mss, mss);
        }
    }
    void duplicate() {
        if (++duplicates == 3 && una >= recover) {
            recovering = true;
            recover = sent;
            ssthresh = std::max<double>((sent - una) / 2, 2 * mss);
            cwnd = ssthresh + 3 * mss;
            resend();
        } else if (recovering) {
            cwnd += mss;
        }
    }
    void resend() {
        emit(una, std::min<int64_t>(mss, sent - una));
        rto_at = s.now + rto;
    }
    void send() {
        double allowed = std::min<double>(cwnd + (recovering || duplicates > 2 ? 0 : duplicates * mss), window);
        while (send_next < queued) {
            unsigned length = std::min<int64_t>(mss, queued - send_next);
            if (send_next - una + length > allowed) {
                break;
            }
            emit(send_next, length);
            send_next += length;
            sent = std::max(sent, send_next);
            rto_at = rto_at < 0 ? s.now + rto : rto_at;
        }
    }
    // Up to 64 frames, then at most one ACK, then the read.
    void client_turn() {
        if (rto_at >= 0 && s.now >= rto_at) {
            ssthresh = std::max<double>((sent - una) / 2, 2 * mss);
            cwnd = mss;
            send_next = una;
            recovering = false;
            duplicates = 0;
            recover = sent;
            rto = std::min(2 * rto, 60 * sec);
            rto_at = s.now + rto;
        }
        ack_now |= ack_at >= 0 && s.now >= ack_at;
        unsigned n = 0;
        for (; n < 64 && !to_client.empty() && to_client.front().at <= s.now; ++n) {
            take(to_client.front());
            to_client.pop_front();
        }
        client_ready = s.now + 500 + 50 * n;
        for (int i = 0; i < 2; ++i) {
            send();
            if (ack_now) {
                emit(send_next, 0);
            }
            if (i == 0) {
                read();
            }
            if (i == 0 && arrival >= 0 && s.now >= arrival) {
                issue();
                arrival = issued < l.requests ? s.now + int64_t(std::exponential_distribution<>(1 / l.gap)(random) * us) : -1;
            }
        }
    }

    // ---- both
    void start() {
        arrival = l.small ? 0 : -1;
        for (unsigned i = 0; !l.small && i < (l.warm ? 1 : l.open); ++i) {
            issue();
        }
        client_turn();
    }
    int64_t client_at() {
        constexpr int64_t never = INT64_MAX;
        return std::max(std::min({to_client.empty() ? never : to_client.front().at, rto_at < 0 ? never : rto_at, ack_at < 0 ? never : ack_at,
                                  arrival < 0 ? never : arrival, unread ? s.now : never}), client_ready);
    }
    // A wait is a time with nothing of this connection on the link.
    void before() {
        moving = under_way || !to_client.empty();
        carried_before = carried;
    }
    void after() {
        if (moving || carried != carried_before) {
            if (!l.small) {
                wait(s.now - busy);
            }
            busy = s.now;
        }
    }
};

// The clients have eight addresses and connect at once. The server's thread
// takes up to 32 frames, then come its applications, then what there is to send.
outcome run(const std::vector<load>& loads) {
    server s(loads[0].tso, loads[0].small ? 0 : 32 << 20);
    line link;
    std::vector<std::unique_ptr<simulation>> clients;
    for (unsigned i = 0; i < loads.size(); ++i) {
        clients.push_back(std::make_unique<simulation>(loads[i], s, link, ipv4_address(0x0a000002 + i % 8), 5001 + i));
    }
    s.connect();
    for (auto& c : clients) {
        c->start();
    }
    int64_t server_ready = 0, progress = 0, moved = 0;
    auto serve = [&] {
        thread::yield();
        for (auto& c : clients) {
            c->application();
        }
        s.transmit();
    };
    while (s.now - progress < 130 * sec) {
        simulation* next = nullptr;
        int64_t client_at = INT64_MAX, all = 0;
        for (auto& c : clients) {
            all += c->next + c->una;
            c->before();
            if (c->done < c->l.requests && !c->reset && (!next || c->client_at() < client_at)) {
                next = c.get();
                client_at = c->client_at();
            }
        }
        if (!next) {
            break;
        }
        if (std::exchange(moved, all) != all) {
            progress = s.now;
        }
        int64_t server_at = link.arriving.empty() ? INT64_MAX : std::max(link.arriving.front().second.at, server_ready);
        int64_t tick_at = s.ticked + 500 * us; // the reactor's timers are finer than the client's 201 ms
        s.now = std::max(s.now, std::min({server_at, client_at, tick_at}));
        if (tick_at <= std::min(server_at, client_at)) {
            s.tick();
            serve();
        } else if (server_at <= client_at) {
            unsigned n = 0;
            for (; n < 32 && !link.arriving.empty() && link.arriving.front().second.at <= s.now; ++n) {
                auto& [c, g] = link.arriving.front();
                --c->under_way;
                c->p.deliver(g);
                link.arriving.pop_front();
            }
            serve();
            serve();
            server_ready = s.now + 500 + 100 * n;
        } else {
            next->client_turn();
        }
        for (auto& c : clients) {
            c->after();
        }
    }
    outcome sum;
    for (auto& c : clients) {
        c->o.missing = c->l.requests - c->done;
        c->o.beyond = c->p.beyond;
        c->o.after_wait = c->p.most_after_wait;
        sum.add(c->o);
    }
    return sum;
}

unsigned failures = 0;
void check(const char* what, uint64_t value, uint64_t most, uint64_t least = 0) {
    bool good = value >= least && value <= most;
    failures += !good;
    fmt::print("{}: {} = {}, expected {}\n", good ? "PASS" : "FAIL", what, value,
               least == most ? fmt::format("{}", most) : least ? fmt::format("{} to {}", least, most) : fmt::format("at most {}", most));
}
void check_bytes(const std::string& what, const outcome& o) {
    check((what + ": wrong bytes").c_str(), o.wrong, 0);
    check((what + ": bytes beyond the offered window").c_str(), o.beyond, 0);
    check((what + ": answers that never came").c_str(), o.missing, 0);
}

// The sum of runs that differ in what is lost.
outcome runs(load l, int64_t count, std::function<losses (int64_t)> lost = {}) {
    outcome sum;
    for (int64_t i = 0; i < count; ++i) {
        l.seed = i + 1;
        l.lost = lost ? lost(i) : losses();
        sum.add(run({l}));
    }
    return sum;
}
// Each packet once: what is sent again arrives.
losses in_a_row(bool client, int64_t first, int64_t count) {
    return [=, sent = int64_t(0)] (bool to_client, int64_t number, const segment& g) mutable {
        if (to_client != client || number < first || number >= first + count || g.seq < sent) {
            return false;
        }
        sent = g.seq + g.data.size();
        return true;
    };
}
const char* window(bool grow) { return grow ? "window grows" : "window 64 KiB"; }

void nothing_lost() {
    for (bool tso : {false, true}) {
        for (bool grow : {false, true}) {
            auto o = runs({.tso = tso, .grow = grow, .requests = 32}, 5);
            auto what = fmt::format("SPDK, nothing lost, TSO {}, {}", tso ? "on" : "off", window(grow));
            check((what + ": waits").c_str(), o.late, 0);
            check_bytes(what, o);
        }
    }
}

// As our workloads connect: many connections with small answers, and the
// storage server's.
void eight_clients() {
    for (bool grow : {true, false}) {
        for (auto [what, count, l] : {std::tuple("256 connections with small answers", 256, load{.grow = grow, .requests = 200, .small = true, .gap = 500}),
                std::tuple("24 connections of SPDK", 24, load{.grow = grow, .requests = 32})}) {
            std::vector<load> loads(count, l);
            for (unsigned i = 0; i < loads.size(); ++i) {
                loads[i].seed = i + 1;
            }
            auto o = run(loads);
            auto name = fmt::format("{} from 8 clients, {}", what, window(grow));
            check((name + ": waits").c_str(), o.late, 0);
            check_bytes(name, o);
        }
    }
}

// A client that only receives. It acknowledges when told to, all it has with
// one ACK or up to a given byte.
struct receiver {
    server s{false, 32 << 20};
    peer p{s, ipv4_address(0x0a000002), 5001};
    int64_t sent = 0, got = 0; // got: without a gap
    int packets = 0, again = 0; // sent since they were set to 0; again: more than once
    bool arrives = true;
    std::optional<future<>> sending;
    receiver() {
        s.connect();
        p.out = [this] (segment g) {
            int64_t end = g.seq + g.data.size();
            packets += !g.data.empty();
            again += g.seq < sent;
            sent = std::max(sent, end);
            got = arrives && g.seq <= got ? std::max(got, end) : got;
        };
    }
    ~receiver() {
        p.reset(0);
        (void)std::move(*sending).handle_exception([] (std::exception_ptr) {});
    }
    void send(unsigned length) {
        temporary_buffer<char> b(length);
        std::memset(b.get_write(), 0, length);
        sending.emplace(p.conn->send({&b, 1}));
        s.transmit();
    }
    void ack(int64_t to) {
        packets = again = 0;
        p.deliver({0, 0, to, 64, false, false, ""});
        s.transmit();
    }
    void pass(int64_t time) {
        s.now += time;
        s.tick();
        s.transmit();
    }
    // The next 24 packets are on their way. Before, one ACK for all had doubled the number twice.
    int64_t send_24() {
        send(192 << 10);
        ack(got);
        ack(got);
        arrives = false;
        ack(got);
        return (sent - got) / mss;
    }
};

// Three duplicate ACKs start no repair if the lost packet is the first of its
// connection, or the first after a repair (RFC 6582, 3.2). The first two let
// one packet out each (RFC 3042). The others let none out: only a repair
// raises cwnd.
void duplicates_without_a_repair() {
    auto sent_for = [] (receiver& c, int acks, int64_t to) {
        int packets = 0;
        for (int i = 0; i < acks; ++i) {
            c.ack(to);
            packets += c.packets;
        }
        return packets;
    };
    {
        receiver c;
        c.arrives = false;
        c.send(192 << 10);
        check("first packet of a connection lost, two duplicate ACKs: packets sent", sent_for(c, 2, 0), 2, 1);
        check("first packet of a connection lost, two more: packets sent", sent_for(c, 2, 0), 0);
    }
    {
        receiver c;
        c.send_24();
        sent_for(c, 2, c.got);
        c.ack(c.got);
        check("first of 24 packets lost, the third duplicate ACK: packets sent again", c.again, 1, 1);
        int64_t end = c.sent; // the repair ends when all until here is acknowledged
        check("first of 24 packets lost, 20 more: packets sent", sent_for(c, 20, c.got), 9, 1);
        c.ack(end);
        check("the next packet lost, two duplicate ACKs: packets sent", sent_for(c, 2, end), 2, 1);
        check("the next packet lost, six more: packets sent", sent_for(c, 6, end), 0);
    }
}

// After a loss the waits that remain are TCP's own: where fewer than three
// duplicate ACKs follow, or the lost packet is the first of its connection,
// Seastar waits for its retransmission timeout of at least 1 s.
void one_lost() {
    for (bool grow : {true, false}) {
        auto o = runs({.grow = grow, .writes = 0}, 100, [] (int64_t i) { return in_a_row(true, 7 * i, 1); });
        auto what = fmt::format("one packet of an answer lost, {}", window(grow));
        check((what + ", 100 runs: waits").c_str(), o.late, 1);
        check_bytes(what, o);
    }
}

// The client's second packet arrives behind its third and offers 60 KiB, the
// first and the third 2 KiB. The third is newer, so 2 KiB it stays. But if they
// said 0, nothing would go on without the 60.
void late_window() {
    for (auto [newer, expected] : {std::pair(2, 2048), std::pair(0, 60 * 1024)}) {
        server s(false, 32 << 20);
        peer p(s, ipv4_address(0x0a000002), 5001);
        s.connect();
        int64_t sent = 0;
        p.out = [&] (segment g) { sent = std::max(sent, g.seq + int64_t(g.data.size())); };
        temporary_buffer<char> b(192 << 10);
        std::memset(b.get_write(), 0, b.size());
        auto sending = p.conn->send({&b, 1});
        s.transmit();
        auto client = [&] (int64_t seq, unsigned length, int64_t ack, uint16_t window) {
            p.deliver({0, seq, ack, window, false, false, std::string(length, 0)});
            s.transmit();
        };
        while (65536 - sent >= mss) {
            client(0, 0, sent, (65536 - sent) / 1024);
        }
        int64_t acked = sent;
        client(0, mss, acked, newer);
        client(2 * mss, mss, acked, newer);
        client(mss, mss, acked, 60);
        check(fmt::format("a late packet offers 60 KiB, a newer one {}: bytes under way", newer).c_str(), sent - acked, expected, expected);
        p.reset(3 * mss);
        (void)std::move(sending).handle_exception([] (std::exception_ptr) {});
    }
}

// After a timeout cwnd is one segment. It grows by one for each ACK of new
// data, whatever that covers, and not at all for duplicate ACKs.
void window_after_a_timeout() {
    {
        receiver c;
        check("packets under way before the timeout", c.send_24(), 24, 24);
        c.pass(1100 * ms);
        c.ack(c.sent);
        check("timeout, then one ACK for all: packets under way", c.packets, 2, 2);
    }
    {
        receiver c;
        c.arrives = false;
        c.send(mss);
        c.pass(1100 * ms);
        c.send(128 << 10);
        int packets = 0;
        for (int i = 0; i < 2; ++i) {
            c.ack(0);
            packets += c.packets;
        }
        check("timeout with one packet under way, two duplicate ACKs: packets sent", packets, 0);
    }
    {
        receiver c;
        c.send(6 * mss);
        int64_t acked = c.got;
        c.ack(acked);
        c.ack(acked); // the first of three packets is lost; the server gets more to send after one duplicate ACK
        c.send(128 << 10);
        for (int i = 0; i < 3; ++i) {
            c.ack(acked);
        }
        check("four duplicate ACKs with little under way: packets under way", (c.sent - acked) / mss, 8, 8);
    }
}

void write_lost() {
    for (bool grow : {true, false}) {
        auto o = runs({.grow = grow, .writes = 100}, 100, [] (int64_t i) { return in_a_row(false, 7 * i, 3); });
        auto what = fmt::format("three packets of a write lost, {}", window(grow));
        check((what + ", 100 runs: waits").c_str(), o.late, 0);
        check_bytes(what, o);
    }
}

void burst_lost() {
    for (bool grow : {true, false}) {
        auto o = runs({.grow = grow}, 200, [] (int64_t i) { return in_a_row(true, 2 * i, 4); });
        auto what = fmt::format("four packets of an answer lost, {}", window(grow));
        check((what + ", 200 runs: waits").c_str(), o.late, grow ? 8 : 11);
        check((what + ": longest wait, ms").c_str(), o.longest / ms, 1000);
        check((what + ": most bytes at once after a timeout").c_str(), o.after_wait, mss);
        check_bytes(what, o);
    }
}

void resends_after_a_timeout() {
    {
        receiver c;
        c.send_24();
        int64_t lost = c.got;
        c.pass(1100 * ms);
        c.ack(lost + 5 * mss);
        check("timeout, then an ACK for five packets: packets sent again", c.again, 2, 2);
    }
    {
        // All 24 are lost and arrive when they are sent again. Their ACKs say
        // nothing about the round trip (RFC 6298, 3), so after the first ACK for
        // a new packet the timeout is 1 s as before.
        receiver c;
        c.send_24();
        int64_t end = c.sent;
        c.arrives = true;
        c.pass(1100 * ms);
        for (int i = 0; i < 24 && c.got < end; ++i) {
            c.ack(c.got);
        }
        c.ack(end);
        c.ack(end + mss);
        int waited = 0;
        for (c.again = 0; !c.again && waited < 5000; ++waited) {
            c.pass(ms);
        }
        check("all sent again after a timeout, then the next timeout, ms", waited, 1001, 1000);
    }
}

// 60 runs are a small sample: any change that moves the losses to other packets
// changes the waits. In 3,000 runs with each window, 50 times 60, the waits with
// 0.1 % lost were 12 and 13 on average and at most 20 and 24, the limits here.
// Without F2, 300 runs with each window had 51 to 88 of them in every 60 runs.
void random_loss() {
    for (bool grow : {true, false}) {
        for (auto [rate, waits] : {std::pair(0.0001, 2), std::pair(0.001, grow ? 20 : 24)}) {
            auto o = runs({.grow = grow, .requests = 64, .random_loss = rate}, 60);
            auto what = fmt::format("SPDK, {} % lost at random, {}", rate * 100, window(grow));
            check((what + ", 60 runs: waits").c_str(), o.late, waits);
            check_bytes(what, o);
            o = runs({.grow = grow, .requests = 3000, .small = true, .random_loss = rate}, 60);
            what = fmt::format("small answers, {} % lost at random, {}", rate * 100, window(grow));
            check((what + ": answers later than 5 ms, of 180000").c_str(), o.late, 0);
            check_bytes(what, o);
        }
    }
}

// The client's thread was away, its window is used up and ends inside a
// segment. It reads and offers 64 KiB again; that ACK is lost, once.
void reopening_lost() {
    unsigned lost = 0;
    outcome o;
    for (unsigned warm = 20; warm < 60; ++warm) {
        int64_t ack = -1;
        uint16_t window = 0;
        bool dropped = false;
        o.add(run({{.grow = false, .requests = warm + 32, .writes = 0, .warm = warm, .away = 300 * us,
                .lost = [&] (bool to_client, int64_t, const segment& g) {
                    if (to_client) {
                        return false;
                    }
                    bool reopens = g.data.empty() && g.ack == ack && window == 0 && g.window > 0 && !dropped;
                    dropped |= reopens;
                    ack = g.ack;
                    window = g.window;
                    return reopens;
                }}}));
        lost += dropped;
    }
    check("the ACK that reopens the window lost: runs", lost, 40, 10);
    check("the ACK that reopens the window lost: longest wait, ms", o.longest / ms, 1000);
    check_bytes("the ACK that reopens the window lost", o);
}

// A packet of an answer is lost, then the next one that starts less than 1,024
// bytes before the edge of the client's window. The ACK up to there says 0,
// because the window counts in units of 1,024, and asks for that packet again.
void closed_over_a_loss() {
    std::signal(SIGABRT, [] (int) {
        constexpr char message[] = "FAIL: a packet lost at the edge of the window: the server's program ended on an assertion\n";
        (void)!write(1, message, sizeof(message) - 1);
        _exit(1);
    });
    for (bool tso : {false, true}) {
        auto o = runs({.tso = tso, .grow = false, .requests = 16, .writes = 0}, 100, [] (int64_t i) {
            return [=, edge = int64_t(65536), lost = 0] (bool to_client, int64_t number, const segment& g) mutable {
                if (!to_client) {
                    edge = std::max(edge, g.ack + g.window * 1024);
                    return false;
                }
                bool now = (lost == 0 && number == 40 + 4 * i) || (lost == 1 && number >= 0 && g.seq > edge - 1024);
                lost += now;
                return now;
            };
        });
        auto what = fmt::format("a packet lost at the edge of the window, TSO {}", tso ? "on" : "off");
        check((what + ": packets").c_str(), o.dropped, 200, 100);
        check((what + ": waits").c_str(), o.late, 0);
        check_bytes(what, o);
    }
}

// The storage server's 32 MiB each way.
void large_buffers() {
    server s(false, 32 << 20);
    peer p(s, ipv4_address(0x0a000002), 5001);
    s.connect();
    int64_t received = 0, edge = 65536, acked = 0, sent = 0, most = 0, queued = 0;
    uint64_t wrong = 0;
    p.out = [&] (segment g) {
        edge = std::max(edge, g.ack + (int64_t(g.window) << p.scale));
        acked = std::max(acked, g.ack);
        for (size_t i = 0; i < g.data.size(); ++i) {
            wrong += g.data[i] != answer_byte(g.seq + i);
        }
        sent = std::max(sent, g.seq + int64_t(g.data.size()));
    };
    // The application reads nothing until the client has used up the highest edge it was ever offered.
    for (unsigned n = 0; received < edge; ++n) {
        std::string data(std::min<int64_t>(mss, edge - received), 0);
        for (size_t i = 0; i < data.size(); ++i) {
            data[i] = request_byte(received + i);
        }
        p.deliver({0, received, 0, 64, false, false, data});
        received += data.size();
        if (n % 64 == 63 || received == edge) {
            s.now += 300 * ms;
            s.tick();
            s.transmit();
        }
    }
    check("32 MiB: bytes taken without a read", acked, 32 << 20, 32 << 20);
    check("32 MiB: bytes offered and then refused", edge - acked, 0);
    // What was read, and no more, is offered again. A byte that the server already has asks for its window.
    auto offered = [&] {
        p.deliver({0, received - 1, 0, 64, false, false, std::string(1, request_byte(received - 1))});
        s.transmit();
        return edge - received;
    };
    int64_t at = 0;
    bool half = false;
    for (packet piece = p.conn->read(); piece.len(); piece = p.conn->read()) {
        if (!at) {
            check("32 MiB: bytes in the first piece read", piece.len(), mss, mss);
        }
        piece.linearize();
        for (unsigned i = 0; i < piece.len(); ++i) {
            wrong += piece.get_header(0, piece.len())[i] != request_byte(at + i);
        }
        at += piece.len();
        if (std::exchange(half, at >= 16 << 20) != half) {
            check("32 MiB: bytes offered again after half is read", offered(), at / 1024 * 1024, at / 1024 * 1024);
        }
    }
    check("32 MiB: bytes read", at, acked, acked);
    check("32 MiB: bytes offered again after all", offered(), 32 << 20, 32 << 20);

    std::optional<future<>> sending;
    for (int64_t total = 48 << 20, una = 0; una < total;) {
        while (queued < total && (!sending || sending->available())) {
            temporary_buffer<char> b(65536);
            for (unsigned i = 0; i < b.size(); ++i) {
                b.get_write()[i] = answer_byte(queued + i);
            }
            queued += b.size();
            sending.emplace(p.conn->send({&b, 1}));
        }
        s.transmit();
        most = std::max(most, sent - una);
        una = sent;
        p.deliver({0, received, una, 65535, false, false, ""});
        thread::yield();
    }
    sending->get();
    check("32 MiB: most bytes under way to the client", most, 32 << 20, 16 << 20);
    check("32 MiB: wrong bytes", wrong, 0);
    check("32 MiB: bytes beyond the offered window", p.beyond, 0);
    p.reset(received);
}

} // namespace

int main() {
    char name[] = "stackbench_tcp_test", smp[] = "--smp", one[] = "1", memory[] = "--memory", size[] = "2G", shared[] = "--overprovisioned";
    char backend[] = "--reactor-backend", aio[] = "linux-aio";
    char* argv[] = {name, smp, one, memory, size, shared, backend, aio, nullptr};
    app_template app;
    return app.run(8, argv, [] {
        return seastar::async([] {
            timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            started = now.tv_sec * sec + now.tv_nsec;
            nothing_lost();
            eight_clients();
            duplicates_without_a_repair();
            one_lost();
            late_window();
            window_after_a_timeout();
            write_lost();
            burst_lost();
            resends_after_a_timeout();
            random_loss();
            reopening_lost();
            large_buffers();
            closed_over_a_loss();
            return failures ? 1 : 0;
        });
    });
}
