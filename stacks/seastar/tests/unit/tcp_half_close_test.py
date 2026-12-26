#!/usr/bin/env python3
"""Drive native TCP half-close paths through the actual segment-input bodies.

Segment input, ACK/window/congestion accounting, send/close, the reader's
wait_for_data()/read() pair, teardown and the tcb get_packet() poll loop are
extracted from tcp.hh. Futures, timers, packets and output_one()'s header
construction are deterministic local models; there is no scheduler or wire I/O.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

SEASTAR = Path(__file__).resolve().parents[2]


def body(source, signature):
    start = source.index("{", source.index(signature))
    end, depth = start + 1, 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


TEMPLATE = r'''
#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <numeric>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>
using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;
#define SEASTAR_ASSERT assert
template<class... Args> void tcp_debug(const char*, Args...) {}
// Resolved promises run their continuations as later tasks, as in Seastar.
struct executor {
    std::deque<std::function<void()>> tasks;
    void run() {
        while (!tasks.empty()) {
            auto task = std::move(tasks.front()); tasks.pop_front(); task();
        }
    }
} exec;
struct shared_state : std::enable_shared_from_this<shared_state> {
    bool ready = false;
    std::exception_ptr error;
    std::function<void(std::shared_ptr<shared_state>)> continuation;
    void complete() {
        assert(!ready); ready = true;
        if (continuation) {
            exec.tasks.push_back([run = std::move(continuation), self = shared_from_this()] { run(self); });
            continuation = nullptr;
        }
    }
};
template<class T = void> struct future {
    std::shared_ptr<shared_state> state;
    bool available() const { return state->ready; }
    bool failed() const { return state->ready && state->error; }
    void get() { assert(state->ready); if (state->error) std::rethrow_exception(state->error); }
    template<class F> future<> then_wrapped(F f) {
        auto done = std::make_shared<shared_state>();
        auto run = [done, f = std::move(f)](std::shared_ptr<shared_state> s) mutable {
            try { f(future<>{std::move(s)}); } catch (...) { done->error = std::current_exception(); }
            done->complete();
        };
        if (state->ready) exec.tasks.push_back([run = std::move(run), s = state]() mutable { run(s); });
        else { assert(!state->continuation); state->continuation = std::move(run); }
        return {done};
    }
    template<class F> future<> then(F f) {
        return then_wrapped([f = std::move(f)](future<> ready) mutable { ready.get(); f(); });
    }
};
template<class T = void> struct promise {
    std::shared_ptr<shared_state> state = std::make_shared<shared_state>();
    future<> get_future() { return {state}; }
    void set_value() { state->complete(); }
    void set_exception(std::exception_ptr error) { state->error = error; state->complete(); }
    template<class E> void set_exception(E error) { set_exception(std::make_exception_ptr(error)); }
};
template<class T = void> future<> make_ready_future() {
    promise<> p; auto f = p.get_future(); p.set_value(); return f;
}
template<class T = void, class E> future<> make_exception_future(E error) {
    promise<> p; auto f = p.get_future(); p.set_exception(error); return f;
}
inline auto tcp_reset_error() { return std::system_error(ECONNRESET, std::system_category()); }
inline auto tcp_refused_error() { return std::system_error(ECONNREFUSED, std::system_category()); }
inline auto tcp_connect_error() { return std::system_error(ECONNABORTED, std::system_category()); }
enum class tcp_state : uint16_t STATE_BODY;
inline tcp_state operator|(tcp_state a, tcp_state b) { return tcp_state(uint16_t(a) | uint16_t(b)); }
using tcp_seq = uint32_t;
template<class T> struct temporary_buffer {
    std::basic_string<T> bytes;
    size_t size() const { return bytes.size(); }
    temporary_buffer share(size_t offset, size_t n) const { return {bytes.substr(offset, n)}; }
    void trim_front(size_t n) { assert(n <= size()); bytes.erase(0, n); }
};
struct packet {
    std::string bytes;
    // Header fields recorded by the local output_one() model.
    tcp_seq seq = 0, ack = 0;
    bool fin = false;
    packet() = default;
    explicit packet(std::string b) : bytes(std::move(b)) {}
    unsigned len() const { return bytes.size(); }
    void trim_front(unsigned n) { assert(n <= len()); bytes.erase(0, n); }
    void append(packet p) { bytes += p.bytes; }
    void append(temporary_buffer<char> b) { bytes += b.bytes; }
    packet share() const { return *this; }
    packet share(size_t offset, size_t n) const { return packet(bytes.substr(offset, n)); }
};
struct tcp_packet_merger {
    std::map<tcp_seq, packet> map;
    void merge(tcp_seq seq, packet p) { map.emplace(seq, std::move(p)); }
};
struct tcp_hdr {
    static constexpr unsigned len = 20;
    tcp_seq seq = 0, ack = 0;
    uint8_t data_offset = 5;
    uint16_t window = 0;
    bool f_syn = false, f_ack = true, f_rst = false, f_urg = false, f_psh = false, f_fin = false;
};
struct timer {
    bool pending = false;
    bool armed() const { return pending; }
    void arm(std::chrono::milliseconds) { pending = true; }
    void rearm(clock_type::time_point) { pending = true; }
    void cancel() { pending = false; }
};
namespace net { constexpr unsigned tcp_hdr_len_min = 20; }
struct InetTraits {
    static constexpr unsigned ip_hdr_len_min = 20;
    struct l4packet { int to = 0; packet p; int e_dst = 0; };
};
struct connid {
    int local_ip, foreign_ip;
    uint16_t local_port, foreign_port;
    auto operator<=>(const connid&) const = default;
};
struct tcb;
struct tcp {
    struct features { unsigned mtu = 1500, max_packet_len = 65535; bool tx_tso = false; };
    features hw_features() const { return {}; }
    struct table : std::map<connid, std::shared_ptr<tcb>> {
        unsigned erases = 0;
        void erase(connid id) { ++erases; std::map<connid, std::shared_ptr<tcb>>::erase(id); }
    } _tcbs;
    std::deque<std::shared_ptr<tcb>> polls; // address resolution is immediate
    int poll_tcb(int, std::shared_ptr<tcb> t) { polls.push_back(std::move(t)); return 0; }
    void add_connected_tcb(std::shared_ptr<tcb>, uint16_t) { assert(!"not in SYN_RECEIVED"); }
};
struct tcb : std::enable_shared_from_this<tcb> {
    using enum tcp_state;
    tcp_state _state = ESTABLISHED;
    tcp& _tcp;
    std::optional<promise<>> _fin_recvd_promise = promise<>();
    int _local_ip = 1, _foreign_ip = 2;
    uint16_t _local_port = 3, _foreign_port = 4;
    struct unacked_segment SEGMENT_BODY;
    struct send SEND_STATE _snd{};
    struct receive RECEIVE_STATE _rcv{};
    timer _delayed_ack, _retransmit, _persist;
    std::chrono::milliseconds _rto{1000};
    std::chrono::milliseconds _persist_time_out{1000};
    static constexpr std::chrono::milliseconds _rto_max{60000};
    static constexpr uint16_t _max_nr_retransmit{5};
    uint16_t _nr_full_seg_received = 0;
    std::deque<InetTraits::l4packet> _packetq;
    bool _poll_active = false;
    bool _ack_owed = false;
    explicit tcb(tcp& t) : _tcp(t) {}
    bool in_state(tcp_state state) const noexcept IN_STATE_BODY
    bool syn_needs_on() const noexcept SYN_NEEDS_BODY
    bool fin_needs_on() const noexcept FIN_NEEDS_BODY
    bool ack_needs_on() const noexcept ACK_NEEDS_BODY
    bool foreign_will_not_send() const noexcept FOREIGN_BODY
    uint32_t can_send() const CAN_SEND_BODY
    uint32_t flight_size() FLIGHT_BODY
    void exit_fast_recovery() EXIT_RECOVERY_BODY
    void signal_data_received() SIGNAL_DATA_BODY
    void signal_all_data_acked() SIGNAL_ACKED_BODY
    void signal_send_available() SIGNAL_SEND_BODY
    void do_reset() RESET_BODY
    void do_time_wait() TIME_WAIT_BODY
    void do_closed() CLOSED_BODY
    void do_local_fin_acked() LOCAL_FIN_BODY
    uint32_t get_default_receive_window_size() DEFAULT_WINDOW_BODY
    uint32_t get_modified_receive_window_size() MODIFIED_WINDOW_BODY
    void output() OUTPUT_BODY
    void start_retransmit_timer() START_RETRANSMIT_BODY
    void start_retransmit_timer(clock_type::time_point now) START_RETRANSMIT_AT_BODY
    void stop_retransmit_timer() noexcept STOP_RETRANSMIT_BODY
    void start_persist_timer() START_PERSIST_BODY
    void start_persist_timer(clock_type::time_point now) START_PERSIST_AT_BODY
    void stop_persist_timer() STOP_PERSIST_BODY
    void remove_from_tcbs() REMOVE_BODY
    void cleanup() CLEANUP_BODY
    void orderly_cleanup() ORDERLY_CLEANUP_BODY
    void input_handle_other_state(tcp_hdr* th, packet p) INPUT_BODY
    uint32_t data_segment_acked(tcp_seq seg_ack) DATA_ACKED_BODY
    bool segment_acceptable(tcp_seq seg_seq, unsigned seg_len) ACCEPTABLE_BODY
    future<> wait_for_data() WAIT_DATA_BODY
    future<> wait_for_all_data_acked() WAIT_ACKED_BODY
    packet read() READ_BODY
    future<> wait_send_available() WAIT_SEND_BODY
    future<> send(std::span<temporary_buffer<char>> data) SEND_BODY
    void close() noexcept CLOSE_BODY
    bool should_send_ack(uint16_t seg_len) SHOULD_ACK_BODY
    void clear_delayed_ack() noexcept CLEAR_ACK_BODY
    bool merge_out_of_order() MERGE_BODY
    void insert_out_of_order(tcp_seq seg, packet p) INSERT_BODY
    void retransmit() RETRANSMIT_BODY
    void retransmit_one(size_t index = 0, uint32_t offset = 0) RETRANSMIT_ONE_BODY
    void fast_retransmit() FAST_RETRANSMIT_BODY
    void retransmit_after_timeout() AFTER_TIMEOUT_BODY
    void update_cwnd(uint32_t acked_bytes) UPDATE_CWND_BODY
    packet get_transmit_packet() TRANSMIT_PACKET_BODY
    std::optional<InetTraits::l4packet> get_packet() GET_PACKET_BODY
    void update_rto(clock_type::time_point) {}
    template<class Exception> void fail_connect(Exception&&) { assert(!"not connecting"); }
    void respond_with_reset(tcp_hdr*) { assert(!"unexpected SYN"); }
    void do_established() { assert(!"not in SYN_RECEIVED"); }
    // Model of output_one(): its sequence, FIN, retransmission-queue, timer and
    // zero-window effects, without header bytes, options or checksums.
    void output_one(bool data_retransmit = false, size_t index = 0, uint32_t offset = 0) {
        if (in_state(CLOSED)) return;
        packet p = !data_retransmit ? get_transmit_packet()
                : _snd.window == 0 ? _snd.data[index].p.share(0, 1)
                : _snd.data[index].p.share();
        packet clone = p.share();
        uint16_t len = p.len();
        bool syn_on = syn_needs_on();
        if (ack_needs_on()) { clear_delayed_ack(); _ack_owed = false; }
        p.seq = data_retransmit ? _snd.unacknowledged + offset : syn_on ? _snd.initial : _snd.next;
        if (!data_retransmit) {
            _snd.next += len;
            if (_snd.dupacks == 1 || _snd.dupacks == 2) {
                uint32_t in_flight = _snd.next - _snd.unacknowledged;
                uint32_t beyond = in_flight > _snd.cwnd ? in_flight - _snd.cwnd : 0;
                _snd.limited_transfer += std::min(uint32_t(len), beyond);
            }
        }
        p.ack = _rcv.next;
        p.fin = fin_needs_on();
        if (!data_retransmit && (len || syn_on || p.fin)) {
            auto now = clock_type::now();
            if (len) _snd.data.emplace_back(unacked_segment{std::move(clone), len, 0, now});
            if (!_retransmit.armed()) start_retransmit_timer(now);
        }
        SEASTAR_ASSERT((_snd.window > 0) || ((_snd.window == 0) && (len <= 1)));
        _packetq.push_back({_foreign_ip, std::move(p), 0});
    }
};
struct failure : std::runtime_error { using std::runtime_error::runtime_error; };
void check(bool ok, const std::string& what) { if (!ok) throw failure(what); }
using enum tcp_state;
constexpr uint32_t M = 1460, ISS = 1000, IRS = 5000;
// Mirrors native_data_source_impl::get(): wait_for_data(), read(), and an
// empty read is EOF.
struct reader {
    std::shared_ptr<tcb> t;
    std::string bytes;
    bool eof = false, waiting = false;
    int error = 0;
    explicit reader(std::shared_ptr<tcb> native) : t(std::move(native)) {}
    void start() {
        if (eof || waiting || error) return;
        waiting = true;
        (void)t->wait_for_data().then_wrapped([this](future<> f) {
            waiting = false;
            try { f.get(); } catch (const std::system_error& e) { error = e.code().value(); return; }
            auto p = t->read();
            if (p.len()) bytes += p.bytes;
            else eof = true;
            start();
        });
    }
};
struct fixture {
    tcp stack;
    std::shared_ptr<tcb> t = std::make_shared<tcb>(stack);
    reader in{t};
    std::vector<packet> wire; // segments taken from the tcb by get_packet()
    tcp_seq peer_seq = IRS + 1;
    fixture(uint32_t cwnd = 3 * M, uint16_t peer_window = 65535) {
        auto& s = t->_snd;
        s.initial = s.recover = ISS; s.unacknowledged = s.next = ISS + 1;
        s.mss = M; s.window_scale = 0; s.window = peer_window; s.wl1 = IRS + 1; s.wl2 = ISS + 1;
        s.cwnd = cwnd; s.ssthresh = 65535;
        auto& r = t->_rcv;
        r.initial = IRS; r.next = IRS + 1; r.mss = M; r.window_scale = 0;
        r.window = t->get_default_receive_window_size();
        stack._tcbs.emplace(connid{1, 2, 3, 4}, t);
    }
    ~fixture() {
        exec.tasks.clear();
        // A stalled case leaves close()'s continuation, which owns the tcb, pending.
        t->_snd._all_data_acked_promise.reset();
    }
    void settle() {
        while (!exec.tasks.empty() || !stack.polls.empty()) {
            exec.run();
            while (!stack.polls.empty()) {
                auto polled = std::move(stack.polls.front()); stack.polls.pop_front();
                if (auto l4 = polled->get_packet()) wire.push_back(std::move(l4->p));
            }
        }
    }
    // Everything the peer received from us, including our FIN.
    tcp_seq received_end() const {
        tcp_seq end = ISS + 1;
        for (auto& p : wire) end = std::max(end, p.seq + p.len() + p.fin);
        return end;
    }
    bool fin_sent() const { return std::ranges::any_of(wire, &packet::fin); }
    size_t data_sent() const {
        size_t n = 0;
        for (auto& p : wire) n += p.len();
        return n;
    }
    std::string transmitted() const {
        std::string out;
        for (auto& p : wire) {
            if (!p.len()) continue;
            check(p.seq == ISS + 1 + out.size(), "data transmitted out of order");
            out += p.bytes;
        }
        return out;
    }
    void segment(const std::string& text, bool fin = false, std::optional<tcp_seq> ack = {},
                 uint16_t window = 65535, bool rst = false) {
        tcp_hdr h;
        h.seq = peer_seq; h.ack = ack.value_or(received_end()); h.window = window;
        h.f_fin = fin; h.f_rst = rst;
        peer_seq += text.size() + fin;
        t->input_handle_other_state(&h, packet(std::string(tcp_hdr::len, 'h') + text));
        settle();
    }
    void close() { t->close(); settle(); }
    bool released() const {
        return stack._tcbs.empty() && !t->_retransmit.armed() && !t->_persist.armed() &&
            !t->_delayed_ack.armed();
    }
    std::string read_to_eof() {
        in.start(); settle();
        check(in.eof && !in.error && !in.waiting, "reader did not reach EOF");
        check(t->_rcv.data.empty() && t->_rcv.data_size == 0, "read data still queued");
        return in.bytes;
    }
};
std::string pattern(size_t n, unsigned seed) {
    std::string s(n, 0);
    for (size_t i = 0; i != n; ++i) s[i] = char('a' + (i * 7 + seed) % 26);
    return s;
}
const std::string D1 = pattern(1000, 1), D2 = pattern(M, 2), D3 = pattern(700, 3);

// Our FIN is ACKed; the peer's data arrives in FIN_WAIT_2, then its FIN.
void fin_wait_2(bool reader_waiting) {
    fixture f;
    if (reader_waiting) { f.in.start(); f.settle(); }
    f.close();
    check(f.t->_state == FIN_WAIT_1 && f.fin_sent(), "close did not send FIN");
    f.segment("");
    check(f.t->_state == FIN_WAIT_2, "FIN ACK did not enter FIN_WAIT_2");
    f.segment(D1); f.segment(D2); f.segment(D3, true);
    check(f.t->_state == TIME_WAIT && f.released(), "peer FIN did not enter TIME_WAIT");
    check(f.wire.back().ack == f.peer_seq, "peer FIN not acknowledged");
    check(f.read_to_eof() == D1 + D2 + D3,
          "FIN_WAIT_2 -> TIME_WAIT discarded unread data before EOF");
}
// Simultaneous close: data and FIN arrive in FIN_WAIT_1, then our FIN's ACK.
void closing() {
    fixture f;
    f.close();
    auto fin_ack = f.received_end();
    f.segment(D1, false, fin_ack - 1); f.segment(D2, true, fin_ack - 1);
    check(f.t->_state == CLOSING, "peer FIN in FIN_WAIT_1 did not enter CLOSING");
    f.segment("", false, fin_ack);
    check(f.t->_state == TIME_WAIT && f.released(), "FIN ACK in CLOSING did not enter TIME_WAIT");
    check(f.read_to_eof() == D1 + D2, "CLOSING -> TIME_WAIT discarded unread data before EOF");
}
// The peer closes first; the application closes before reading.
void last_ack() {
    fixture f;
    f.segment(D1); f.segment(D2, true);
    check(f.t->_state == CLOSE_WAIT, "peer FIN did not enter CLOSE_WAIT");
    f.close();
    check(f.t->_state == LAST_ACK && f.fin_sent(), "close in CLOSE_WAIT did not send FIN");
    f.segment("");
    check(f.t->_state == CLOSED && f.released(), "FIN ACK did not close from LAST_ACK");
    check(f.read_to_eof() == D1 + D2, "LAST_ACK -> CLOSED discarded unread data before EOF");
}
// Resets and FIN retransmission exhaustion still discard unread data.
void reset_discards(unsigned path) {
    static const char* names[] = {"RST in ESTABLISHED", "RST in FIN_WAIT_2", "RST in CLOSING",
        "RST in LAST_ACK", "FIN retransmission exhausted in LAST_ACK"};
    fixture f;
    auto rst = [&] { f.segment("", false, {}, 65535, true); };
    switch (path) {
    case 0: f.segment(D1); rst(); break;
    case 1: f.close(); f.segment(""); f.segment(D1); rst(); break;
    case 2: {
        f.close(); auto fin_ack = f.received_end();
        f.segment(D1, false, fin_ack - 1); f.segment("", true, fin_ack - 1);
        check(f.t->_state == CLOSING, "setup did not reach CLOSING");
        rst(); break;
    }
    case 3: case 4:
        f.segment(D1, true); f.close();
        check(f.t->_state == LAST_ACK, "setup did not reach LAST_ACK");
        if (path == 3) { rst(); break; }
        for (unsigned i = 0; i <= f.t->_max_nr_retransmit; ++i) { f.t->retransmit(); f.settle(); }
        break;
    }
    check(f.t->_rcv.data.empty() && f.t->_rcv.data_size == 0 && f.stack._tcbs.empty(),
          std::string(names[path]) + " kept unread data");
    check(path == 4 ? f.t->_state == LAST_ACK : f.t->_state == CLOSED, "unexpected reset state");
    check(f.read_to_eof().empty(), std::string(names[path]) + " delivered discarded data");
}
// Unsent data limited by cwnd or by a zero window must keep flowing on ACKs
// and window updates, and close() must send FIN after it, whether or not the
// peer closed first (CLOSE_WAIT) or not (ESTABLISHED, the control).
void ack_clocked_output(bool zero_window, bool peer_closed_first) {
    const char* where = peer_closed_first ? "CLOSE_WAIT" : "ESTABLISHED";
    uint16_t peer_window = zero_window ? 2 * M : 65535;
    fixture f(zero_window ? 64 * M : 3 * M, peer_window);
    if (peer_closed_first) {
        f.segment("", true, {}, peer_window);
        check(f.t->_state == CLOSE_WAIT, "peer FIN did not enter CLOSE_WAIT");
    }
    auto payload = pattern(40 * M, 4);
    temporary_buffer<char> bufs[] = {{payload.substr(0, 20 * M)}, {payload.substr(20 * M)}};
    auto queued = f.t->send(bufs);
    f.settle();
    check(queued.available() && !queued.failed(), "send did not queue the payload");
    f.close();
    auto sent = f.data_sent();
    check(sent == (zero_window ? 2 * M : 3 * M) && !f.fin_sent(), "first flight was not limited");
    if (zero_window) {
        f.segment("", false, {}, 0);
        check(f.t->_snd.window == 0 && f.t->_persist.armed() && f.data_sent() == sent,
              "zero-window ACK did not stop output");
        f.segment("", false, {}, 65535);
        check(f.data_sent() > sent && !f.t->_persist.armed(),
              std::string("window update in ") + where + " did not restart output");
    }
    for (unsigned round = 0; !f.fin_sent(); ++round) {
        check(round < 64, "transfer did not finish");
        auto before = f.data_sent();
        f.segment("");
        check(f.data_sent() > before || f.fin_sent(),
              std::string("ACK opening cwnd in ") + where + " did not restart output");
    }
    check(f.transmitted() == payload, "payload was not transmitted exactly once");
    auto& fin = *std::ranges::find_if(f.wire, &packet::fin);
    check(fin.seq == ISS + 1 + payload.size(), "FIN was not sent after the payload");
    check(f.t->_state == (peer_closed_first ? LAST_ACK : FIN_WAIT_1), "close did not send FIN");
    f.segment("");
    if (!peer_closed_first) {
        check(f.t->_state == FIN_WAIT_2, "FIN ACK did not enter FIN_WAIT_2");
        f.segment("", true);
    }
    check(f.t->_state == (peer_closed_first ? CLOSED : TIME_WAIT) && f.released(),
          "connection did not close after the transfer");
}
int main() {
    std::vector<std::pair<std::string, std::function<void()>>> cases = {
        {"FIN_WAIT_2, idle reader", [] { fin_wait_2(false); }},
        {"FIN_WAIT_2, waiting reader", [] { fin_wait_2(true); }},
        {"CLOSING", closing},
        {"LAST_ACK", last_ack},
    };
    for (unsigned path = 0; path != 5; ++path) {
        cases.push_back({"reset path " + std::to_string(path), [path] { reset_discards(path); }});
    }
    for (bool zero_window : {false, true}) {
        for (bool peer_closed_first : {false, true}) {
            cases.push_back({std::string(zero_window ? "zero window" : "cwnd") + " limited, " +
                (peer_closed_first ? "CLOSE_WAIT" : "ESTABLISHED"),
                [=] { ack_clocked_output(zero_window, peer_closed_first); }});
        }
    }
    unsigned failed = 0;
    for (auto& [name, run] : cases) {
        try {
            run();
            std::cout << "ok: " << name << std::endl;
        } catch (const failure& e) {
            ++failed;
            std::cout << "REGRESSION: " << name << ": " << e.what() << std::endl;
        }
        exec.tasks.clear();
    }
    if (failed) return 1;
    std::cout << "PASS: unread data then EOF after FIN_WAIT_2/CLOSING/LAST_ACK teardown, "
        "resets discard it, ACK/window-update clocked output and FIN in CLOSE_WAIT\n";
}
'''


def code(source):
    signatures = {
        "STATE_BODY": "enum class tcp_state",
        "SEGMENT_BODY": "struct unacked_segment",
        "SEND_STATE": "struct send {",
        "RECEIVE_STATE": "struct receive {",
        "IN_STATE_BODY": "bool in_state(",
        "SYN_NEEDS_BODY": "bool syn_needs_on()",
        "FIN_NEEDS_BODY": "bool fin_needs_on()",
        "ACK_NEEDS_BODY": "bool ack_needs_on()",
        "FOREIGN_BODY": "bool foreign_will_not_send()",
        "CAN_SEND_BODY": "uint32_t can_send()",
        "FLIGHT_BODY": "uint32_t flight_size()",
        "EXIT_RECOVERY_BODY": "void exit_fast_recovery()",
        "SIGNAL_DATA_BODY": "void signal_data_received()",
        "SIGNAL_ACKED_BODY": "void signal_all_data_acked()",
        "SIGNAL_SEND_BODY": "void signal_send_available()",
        "RESET_BODY": "void do_reset()",
        "TIME_WAIT_BODY": "void do_time_wait()",
        "CLOSED_BODY": "void do_closed()",
        "LOCAL_FIN_BODY": "void do_local_fin_acked()",
        "DEFAULT_WINDOW_BODY": "uint32_t get_default_receive_window_size()",
        "MODIFIED_WINDOW_BODY": "uint32_t get_modified_receive_window_size()",
        "OUTPUT_BODY": "void output()",
        "START_RETRANSMIT_BODY": "void start_retransmit_timer()",
        "START_RETRANSMIT_AT_BODY": "void start_retransmit_timer(clock_type::time_point now)",
        "STOP_RETRANSMIT_BODY": "void stop_retransmit_timer()",
        "START_PERSIST_BODY": "void start_persist_timer()",
        "START_PERSIST_AT_BODY": "void start_persist_timer(clock_type::time_point now)",
        "STOP_PERSIST_BODY": "void stop_persist_timer()",
        "REMOVE_BODY": "void remove_from_tcbs()",
        "CLEANUP_BODY": "void tcp<InetTraits>::tcb::cleanup()",
        "ORDERLY_CLEANUP_BODY": "void tcp<InetTraits>::tcb::orderly_cleanup()",
        "INPUT_BODY": "void tcp<InetTraits>::tcb::input_handle_other_state(",
        "DATA_ACKED_BODY": "uint32_t tcp<InetTraits>::tcb::data_segment_acked(",
        "ACCEPTABLE_BODY": "bool tcp<InetTraits>::tcb::segment_acceptable(",
        "WAIT_DATA_BODY": "future<> tcp<InetTraits>::tcb::wait_for_data()",
        "WAIT_ACKED_BODY": "future<> tcp<InetTraits>::tcb::wait_for_all_data_acked()",
        "READ_BODY": "packet tcp<InetTraits>::tcb::read()",
        "WAIT_SEND_BODY": "future<> tcp<InetTraits>::tcb::wait_send_available()",
        "SEND_BODY": "future<> tcp<InetTraits>::tcb::send(",
        "CLOSE_BODY": "void tcp<InetTraits>::tcb::close()",
        "SHOULD_ACK_BODY": "bool tcp<InetTraits>::tcb::should_send_ack(",
        "CLEAR_ACK_BODY": "void tcp<InetTraits>::tcb::clear_delayed_ack()",
        "MERGE_BODY": "bool tcp<InetTraits>::tcb::merge_out_of_order()",
        "INSERT_BODY": "void tcp<InetTraits>::tcb::insert_out_of_order(",
        "RETRANSMIT_BODY": "void tcp<InetTraits>::tcb::retransmit()",
        "RETRANSMIT_ONE_BODY": "void retransmit_one(",
        "FAST_RETRANSMIT_BODY": "void tcp<InetTraits>::tcb::fast_retransmit()",
        "AFTER_TIMEOUT_BODY": "void tcp<InetTraits>::tcb::retransmit_after_timeout()",
        "UPDATE_CWND_BODY": "void tcp<InetTraits>::tcb::update_cwnd(",
        "TRANSMIT_PACKET_BODY": "packet tcp<InetTraits>::tcb::get_transmit_packet()",
        "GET_PACKET_BODY": "tcp<InetTraits>::tcb::get_packet()",
    }
    replacements = {token: body(source, signature) for token, signature in signatures.items()}
    return re.sub(r"\b(?:" + "|".join(replacements) + r")\b",
                  lambda match: replacements[match.group()], TEMPLATE)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--header", type=Path,
                        default=SEASTAR / "include/seastar/net/tcp.hh")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tcp-half-close-") as temp:
        cpp, exe = Path(temp) / "half_close.cc", Path(temp) / "half_close"
        cpp.write_text(code(args.header.read_text()))
        compiler = shlex.split(os.environ.get("CXX", "g++"))
        subprocess.run(compiler + ["-std=c++20", "-Wall", "-Wextra", "-Werror",
                                   "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                                   "-g", str(cpp), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
