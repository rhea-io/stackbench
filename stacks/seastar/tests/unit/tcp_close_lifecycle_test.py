#!/usr/bin/env python3
"""Execute native TCP close/ACK/reset bodies with deterministic future/network stubs.

std::promise supplies real broken-promise behavior; a controlled executor runs
success continuations only after acknowledgement. This does not test Seastar's
scheduler, retransmission timers or wire I/O.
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
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <numeric>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <system_error>
#include <vector>
struct tcp_reset_error : std::runtime_error {
    tcp_reset_error() : std::runtime_error("reset") {}
};
struct executor {
    struct task { std::shared_future<void> ready; std::packaged_task<void()> run; };
    std::vector<task> tasks;
    unsigned installed = 0, succeeded = 0, resets = 0, broken = 0;
    bool defer_ready = false;
    void run_ready() {
        for (size_t i = 0; i < tasks.size();) {
            if (tasks[i].ready.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
                ++i;
                continue;
            }
            auto t = std::move(tasks[i]);
            tasks.erase(tasks.begin() + i);
            t.run();
        }
    }
    template<class F> void then(std::shared_future<void> ready, F f) {
        ++installed;
        tasks.push_back({ready, std::packaged_task<void()>([this, ready, f = std::move(f)]() mutable {
            try { ready.get(); f(); ++succeeded; }
            catch (const tcp_reset_error&) { ++resets; }
            catch (const std::future_error& e) {
                assert(e.code() == std::make_error_code(std::future_errc::broken_promise));
                ++broken;
            }
        })});
        if (!defer_ready) run_ready();
    }
    void clear() {
        assert(tasks.empty() && broken == 0);
        installed = succeeded = resets = 0;
    }
} exec;
template<class T = void> struct future {
    std::shared_future<void> ready;
    void get() { ready.get(); }
    template<class F> void then(F f) { exec.then(ready, std::move(f)); }
};
template<class T = void> struct promise {
    std::promise<void> p;
    future<> get_future() { return {p.get_future().share()}; }
    void set_value() { p.set_value(); }
    void set_exception(std::exception_ptr e) { p.set_exception(e); }
    void set_exception(tcp_reset_error e) { set_exception(std::make_exception_ptr(e)); }
};
template<class T = void> future<> make_ready_future() {
    promise<> p; p.set_value(); return p.get_future();
}
template<class T = void> future<> make_exception_future(tcp_reset_error e) {
    promise<> p; p.set_exception(e); return p.get_future();
}
template<class... Args> void tcp_debug(const char*, Args...) {}
using tcp_seq = uint32_t;
using clock_type = std::chrono::steady_clock;
template<class T> struct temporary_buffer {
    std::basic_string<T> bytes;
    size_t size() const { return bytes.size(); }
};
struct packet {
    std::string bytes;
    unsigned len() const { return bytes.size(); }
    void trim_front(unsigned n) { assert(n <= len()); bytes.erase(0, n); }
};
struct connection;
struct tcb : std::enable_shared_from_this<tcb> {
    enum state { CLOSED = 1, ESTABLISHED = 2, CLOSE_WAIT = 4, FIN_WAIT_1 = 8,
        FIN_WAIT_2 = 16, CLOSING = 32, LAST_ACK = 64 };
    state _state = ESTABLISHED;
    connection* _conn = nullptr;
    struct unacked_segment SEGMENT_BODY;
    struct send SEND_STATE _snd;
    struct {
        std::vector<packet> data;
        size_t data_size = 0;
        struct { std::map<unsigned, packet> map; } out_of_order;
        std::optional<promise<>> _data_received_promise;
    } _rcv;
    std::optional<promise<>> _fin_recvd_promise{std::in_place};
    std::shared_ptr<tcb>* map_reference = nullptr;
    unsigned outputs = 0, fins = 0, polls = 0, removals = 0;
    std::string transmitted;
    tcb() { _snd.next = _snd.unacknowledged = 100; }
    bool in_state(unsigned s) const { return _state & s; }
    unsigned can_send() const { return 0; } // Network transmission is driven explicitly below.
    bool fin_needs_on() const noexcept FIN_BODY
    void output_one() {
        ++outputs;
        if (fin_needs_on()) {
            assert(_snd.data.empty() && _snd.unsent_len == 0);
            ++fins;
        }
    }
    void output() { ++polls; }
    void update_rto(clock_type::time_point) {}
    void update_cwnd(uint32_t) {}
    void stop_retransmit_timer() {}
    void start_retransmit_timer() {}
    void stop_persist_timer() {}
    void clear_delayed_ack() {}
    void remove_from_tcbs() { ++removals; if (map_reference) map_reference->reset(); }
    void cleanup() CLEANUP_BODY
    void orderly_cleanup() ORDERLY_CLEANUP_BODY
    void do_closed() CLOSED_BODY
    void do_reset() RESET_BODY
    void abort_reader() ABORT_READER_BODY
    void signal_all_data_acked() SIGNAL_ACK_BODY
    void signal_send_available() SIGNAL_SEND_BODY
    future<> wait_for_all_data_acked() WAIT_ACK_BODY
    future<> wait_send_available() WAIT_SEND_BODY
    future<> send(std::span<temporary_buffer<char>> data) SEND_BODY
    uint32_t data_segment_acked(tcp_seq seg_ack) DATA_ACK_BODY
    void do_local_fin_acked() LOCAL_FIN_BODY
    void close() noexcept CLOSE_BODY
    void transmit_next() {
        assert(!_snd.unsent.empty());
        auto bytes = std::move(_snd.unsent.front().bytes);
        _snd.unsent.pop_front();
        auto n = bytes.size();
        transmitted += bytes;
        _snd.unsent_len -= n;
        _snd.next += n;
        _snd.data.push_back({packet{std::move(bytes)}, uint16_t(n), 0, clock_type::now()});
    }
    void acknowledge(unsigned n) {
        assert(data_segment_acked(_snd.unacknowledged + n) == n);
        auto set_retransmit_timer = [this] ACK_TIMER_BODY;
        set_retransmit_timer();
    }
    void acknowledge_fin(tcp_seq seg_ack) {
        if (in_state(FIN_WAIT_1)) FIN_ACK_BODY
        if (in_state(LAST_ACK)) LAST_ACK_BODY
    }
};
struct connection {
    std::shared_ptr<tcb> _tcb;
    explicit connection(std::shared_ptr<tcb> t) : _tcb(std::move(t)) { _tcb->_conn = this; }
    ~connection() DESTRUCTOR_BODY
    void close_read() noexcept CLOSE_READ_BODY
    void close_write() noexcept CLOSE_WRITE_BODY
};
void queue_data(tcb& t) {
    temporary_buffer<char> data[] = {{"first"}, {"tail"}};
    t.send(data).get(); // Queue availability is ready even though no bytes are ACKed.
    assert(t._snd.current_queue_space == 9 && t._snd.unsent_len == 9);
}
void assert_reset(future<> f) {
    bool reset = false;
    try { f.get(); } catch (const tcp_reset_error&) { reset = true; }
    assert(reset);
}
int main() {
    // Exercise both inline-ready and deferred continuations, including the
    // interval after the ACK promise is fulfilled but before its callback runs.
    for (bool deferred : {false, true}) {
        exec.defer_ready = deferred;
        for (auto initial : {tcb::ESTABLISHED, tcb::CLOSE_WAIT}) {
            exec.clear();
            auto t = std::make_shared<tcb>(); t->_state = initial;
            {
                connection c(t);
                c.close_write(); c.close_write();
            }
            assert(exec.installed == 1 && !t->_conn);
            exec.run_ready();
            assert(t->_snd.closed && t->fins == 1 && t->outputs == 1 && t->polls == 1);
            assert(t->_state == (initial == tcb::ESTABLISHED ? tcb::FIN_WAIT_1 : tcb::LAST_ACK));
            t->close(); assert(exec.installed == 1);
        }
        for (unsigned mode = 0; mode != 4; ++mode) {
            bool peer_closed = mode & 1;
            bool destroy_before_ack = mode & 2;
            exec.clear();
            auto t = std::make_shared<tcb>();
            auto c = std::make_unique<connection>(t);
            queue_data(*t); t->transmit_next();
            c->close_write();
            for (int i = 0; i < 16; ++i) c->close_write();
            exec.run_ready();
            assert(exec.installed == 1 && exec.broken == 0 && exec.tasks.size() == 1);
            assert(!t->_snd.closed && t->_state == tcb::ESTABLISHED && t->fins == 0);
            if (destroy_before_ack) c.reset();
            t->acknowledge(2); exec.run_ready(); // Partial segment ACK retains accounting.
            assert(t->_snd.current_queue_space == 9 && exec.succeeded == 0);
            t->acknowledge(3); exec.run_ready(); // Outstanding tail is still unsent.
            assert(t->_snd.current_queue_space == 4 && t->_snd.unsent_len == 4);
            assert(exec.tasks.size() == 1 && t->fins == 0 && !t->_snd.closed);
            if (peer_closed) t->_state = tcb::CLOSE_WAIT;
            t->transmit_next(); t->acknowledge(4);
            assert(!t->_snd._all_data_acked_promise && t->_snd.current_queue_space == 0);
            // Also destroy after signalling ACK, before running the callback.
            c.reset(); assert(!t->_conn && exec.installed == 1);
            exec.run_ready();
            assert(exec.succeeded == 1 && exec.broken == 0 && exec.tasks.empty());
            assert(t->transmitted == "firsttail" && t->_snd.closed);
            assert(t->fins == 1 && t->outputs == 1 && t->polls == 1);
            auto fin_seq = t->_snd.next;
            t->acknowledge_fin(fin_seq); // ACK of data alone must not ACK the FIN.
            assert(t->_state == (peer_closed ? tcb::LAST_ACK : tcb::FIN_WAIT_1));
            t->acknowledge_fin(fin_seq + 1);
            assert(t->_state == (peer_closed ? tcb::CLOSED : tcb::FIN_WAIT_2));
            assert(t->_snd.next == fin_seq + 1 && t->_snd.unacknowledged == fin_seq + 1);
            { connection later(t); later.close_write(); } // Later destructor is also harmless.
            assert(exec.installed == 1 && t->fins == 1);
        }
    }
    exec.clear();
    {
        auto t = std::make_shared<tcb>(); t->_state = tcb::CLOSED;
        connection c(t); c.close_write();
        assert(exec.installed == 0 && t->outputs == 0);
    }
    // A reset resolves the one ACK waiter exceptionally; no FIN callback runs.
    exec.clear();
    {
        auto t = std::make_shared<tcb>(); connection c(t);
        queue_data(*t); t->transmit_next();
        t->_rcv._data_received_promise.emplace();
        auto read = t->_rcv._data_received_promise->get_future();
        auto fin = t->_fin_recvd_promise->get_future();
        t->_snd._send_available_promise.emplace();
        auto send = t->_snd._send_available_promise->get_future();
        c.close_write(); c.close_write(); t->do_reset();
        assert_reset(read); assert_reset(send); fin.get();
        exec.run_ready();
        assert(exec.installed == 1 && exec.resets == 1 && exec.broken == 0 && exec.succeeded == 0);
        assert(t->_state == tcb::CLOSED && !t->_snd.closed && t->fins == 0);
        assert(t->_snd.data.empty() && t->_snd.unsent.empty());
        t->do_reset(); c.close_write(); assert(exec.installed == 1);
    }
    // The close callback must retain the TCB after both connection destruction
    // and reset cleanup dropping the map's final external reference.
    exec.clear();
    {
        auto map = std::make_shared<tcb>(); map->map_reference = &map;
        std::weak_ptr<tcb> weak = map;
        queue_data(*map);
        auto fin = map->_fin_recvd_promise->get_future();
        map->_rcv._data_received_promise.emplace();
        auto read = map->_rcv._data_received_promise->get_future();
        { connection c(map); c.close_write(); }
        fin.get();
        bool aborted = false;
        try { read.get(); } catch (const std::system_error& e) { aborted = e.code().value() == ECONNABORTED; }
        assert(aborted && !map->_conn && exec.installed == 1);
        map.get()->do_reset();
        assert(!map && !weak.expired());
        exec.run_ready();
        assert(weak.expired() && exec.resets == 1 && exec.broken == 0 && exec.tasks.empty());
    }
    std::cout << "PASS: duplicate close, deferred/ready ACK, queued/partial data accounting, "
        "single FIN and FIN ACK, destructor/input shutdown, reset and TCB lifetime\n";
}
'''


def code(source):
    signatures = {
        "SEGMENT_BODY": "struct unacked_segment",
        "SEND_STATE": "struct send {",
        "FIN_BODY": "bool fin_needs_on()",
        "CLEANUP_BODY": "void tcp<InetTraits>::tcb::cleanup()",
        "ORDERLY_CLEANUP_BODY": "void tcp<InetTraits>::tcb::orderly_cleanup()",
        "CLOSED_BODY": "void do_closed()",
        "RESET_BODY": "void do_reset()",
        "ABORT_READER_BODY": "tcp<InetTraits>::tcb::abort_reader()",
        "SIGNAL_ACK_BODY": "void signal_all_data_acked()",
        "SIGNAL_SEND_BODY": "void signal_send_available()",
        "WAIT_ACK_BODY": "future<> tcp<InetTraits>::tcb::wait_for_all_data_acked()",
        "WAIT_SEND_BODY": "future<> tcp<InetTraits>::tcb::wait_send_available()",
        "SEND_BODY": "future<> tcp<InetTraits>::tcb::send(",
        "DATA_ACK_BODY": "uint32_t tcp<InetTraits>::tcb::data_segment_acked(",
        "LOCAL_FIN_BODY": "void do_local_fin_acked()",
        "CLOSE_BODY": "void tcp<InetTraits>::tcb::close()",
        "DESTRUCTOR_BODY": "tcp<InetTraits>::connection::~connection()",
        "CLOSE_READ_BODY": "void tcp<InetTraits>::connection::close_read()",
        "CLOSE_WRITE_BODY": "void tcp<InetTraits>::connection::close_write()",
        "ACK_TIMER_BODY": "auto set_retransmit_timer = [this]",
        "FIN_ACK_BODY": "if (in_state(FIN_WAIT_1))",
        "LAST_ACK_BODY": "if (in_state(LAST_ACK))",
    }
    replacements = {token: body(source, signature) for token, signature in signatures.items()}
    return re.sub(r"\b(?:" + "|".join(replacements) + r")\b",
                  lambda match: replacements[match.group()], TEMPLATE)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--header", type=Path,
                        default=SEASTAR / "include/seastar/net/tcp.hh")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tcp-close-lifecycle-") as temp:
        cpp, exe = Path(temp) / "close.cc", Path(temp) / "close"
        cpp.write_text(code(args.header.read_text()))
        compiler = shlex.split(os.environ.get("CXX", "g++"))
        subprocess.run(compiler + ["-std=c++20", "-Wall", "-Wextra", "-Werror",
                                   "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                                   "-g", str(cpp), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
