#!/usr/bin/env python3
"""Run native TCP connect/error bodies against offline future/timer/table fakes.

Ready and deferred callbacks exercise ownership and terminal-state ordering under
ASan/UBSan. This is unit evidence, not Seastar scheduling or hardware qualification.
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
#include <tuple>
#include <utility>
#include <vector>
using namespace std::chrono_literals;
using clock_type = std::chrono::steady_clock;
struct executor {
    bool defer_ready = false;
    std::deque<std::packaged_task<void()>> tasks;
    void submit(std::packaged_task<void()> task) {
        if (defer_ready) tasks.push_back(std::move(task));
        else task();
    }
    void run_ready() {
        while (!tasks.empty()) {
            auto task = std::move(tasks.front()); tasks.pop_front(); task();
        }
    }
} exec;
template<class T> struct result {
    bool ready = false, consumed = false;
    unsigned completions = 0;
    std::exception_ptr error;
    std::conditional_t<std::is_void_v<T>, bool, T> value{};
    std::optional<std::packaged_task<void()>> continuation;
    ~result() { assert(!error || consumed); }
    void complete() {
        assert(!ready && ++completions == 1);
        ready = true;
        if (continuation) {
            auto task = std::move(*continuation); continuation.reset();
            exec.submit(std::move(task));
        }
    }
};
template<class T = void> struct future {
    std::shared_ptr<result<T>> state;
    auto get() {
        assert(state->ready && !state->consumed); state->consumed = true;
        if (state->error) std::rethrow_exception(state->error);
        if constexpr (!std::is_void_v<T>) return state->value;
    }
    template<class F> future<> then_wrapped(F f) {
        auto done = std::make_shared<result<void>>();
        auto task = std::packaged_task<void()>([s = state, done, f = std::move(f)]() mutable {
            try { f(future<T>{std::move(s)}); }
            catch (...) { done->error = std::current_exception(); }
            done->complete();
        });
        if (state->ready) exec.submit(std::move(task));
        else { assert(!state->continuation); state->continuation.emplace(std::move(task)); }
        return {done};
    }
    template<class F> future<> then(F f) {
        return then_wrapped([f = std::move(f)](future<T> ready) mutable {
            if constexpr (std::is_void_v<T>) { ready.get(); f(); }
            else f(ready.get());
        });
    }
};
template<class T = void> struct promise {
    std::shared_ptr<result<T>> state = std::make_shared<result<T>>();
    future<T> get_future() { return {state}; }
    void set_value() { state->complete(); }
    void set_value(T value) requires (!std::is_void_v<T>) {
        state->value = value; state->complete();
    }
    void set_exception(std::exception_ptr error) {
        state->error = error; state->complete();
    }
    template<class E> void set_exception(E error) { set_exception(std::make_exception_ptr(error)); }
};
// A separate void specialization keeps its set_value signature well formed.
template<> struct promise<void> {
    std::shared_ptr<result<void>> state = std::make_shared<result<void>>();
    future<> get_future() { return {state}; }
    void set_value() { state->complete(); }
    void set_exception(std::exception_ptr error) {
        state->error = error; state->complete();
    }
    template<class E> void set_exception(E error) { set_exception(std::make_exception_ptr(error)); }
};
template<class T = void> future<> make_ready_future() {
    promise<> p; p.set_value(); return p.get_future();
}
template<class T = void, class E> future<> make_exception_future(E e) {
    promise<> p; p.set_exception(e); return p.get_future();
}
inline auto tcp_error(int error) { return std::system_error(error, std::system_category()); }
inline auto tcp_reset_error() { return tcp_error(ECONNRESET); }
inline auto tcp_refused_error() { return tcp_error(ECONNREFUSED); }
inline auto tcp_connect_error() { return tcp_error(ECONNABORTED); }
struct arp_queue_full_error : std::runtime_error {
    arp_queue_full_error() : std::runtime_error("ARP queue full") {}
};
struct arp_timeout_error : std::runtime_error {
    arp_timeout_error() : std::runtime_error("ARP timeout") {}
};
enum class tcp_state : uint16_t STATE_BODY;
inline tcp_state operator|(tcp_state a, tcp_state b) { return tcp_state(uint16_t(a) | uint16_t(b)); }
template<class... Args> void tcp_debug(const char*, Args...) {}
#define SEASTAR_ASSERT assert
using tcp_seq = uint32_t;
using ethernet_address = int;
using ipaddr = int;
template<class T> using lw_shared_ptr = std::shared_ptr<T>;
template<class T> struct temporary_buffer {
    std::basic_string<T> bytes;
    size_t size() const { return bytes.size(); }
};
struct packet {
    std::string bytes;
    unsigned len() const { return bytes.size(); }
    void trim_front(unsigned n) { assert(n <= len()); bytes.erase(0, n); }
    char* get_header(unsigned, unsigned n) { bytes.resize(std::max(size_t(n), bytes.size())); return bytes.data(); }
};
struct InetTraits { struct l4packet { int to = 0; packet p; int e_dst = 0; }; };
struct tcp_hdr {
    static constexpr unsigned len = 20;
    unsigned data_offset = 5, seq = 10, ack = 101;
    bool f_ack = true, f_rst = true, f_syn = false;
};
struct timer {
    bool pending = true;
    unsigned starts = 0, stops = 0;
    void cancel() { pending = false; ++stops; }
    template<class T> void rearm(T) { pending = true; ++starts; }
    bool armed() const { return pending; }
};
struct connid {
    int local_ip, foreign_ip;
    uint16_t local_port, foreign_port;
    auto operator<=>(const connid&) const = default;
};
enum class resolution { success, full, timeout };
void resolve(promise<ethernet_address>& p, resolution r) {
    switch (r) {
    case resolution::success: p.set_value(17); break;
    case resolution::full: p.set_exception(arp_queue_full_error()); break;
    case resolution::timeout: p.set_exception(arp_timeout_error()); break;
    }
}
struct inet {
    std::function<std::optional<InetTraits::l4packet>()> provider;
    std::optional<resolution> immediate;
    std::deque<promise<ethernet_address>> pending;
    unsigned calls = 0;
    future<ethernet_address> get_l2_dst_address(int) {
        ++calls;
        promise<ethernet_address> p; auto f = p.get_future();
        if (immediate) resolve(p, *immediate);
        else pending.push_back(std::move(p));
        return f;
    }
    template<class F> void register_packet_provider(F f) { provider = std::move(f); }
    void finish(resolution r) {
        assert(!pending.empty());
        auto p = std::move(pending.front()); pending.pop_front(); resolve(p, r);
    }
};
struct lifetime { unsigned destroyed = 0, starts = 0, outputs = 0; };
struct tcp {
    struct connection;
    struct tcb : std::enable_shared_from_this<tcb> {
        using enum tcp_state;
        tcp_state _state = SYN_SENT;
        tcp& _tcp;
        connection* _conn = nullptr;
        promise<> _connect_done;
        int _local_ip = 1, _foreign_ip = 2;
        uint16_t _local_port = 3, _foreign_port = 4;
        struct unacked_segment SEGMENT_BODY;
        struct send SEND_STATE _snd;
        struct {
            std::vector<packet> data;
            size_t data_size = 0;
            struct { std::map<unsigned, packet> map; } out_of_order;
            std::optional<promise<>> _data_received_promise;
            unsigned next = 10, initial = 0;
        } _rcv;
        std::optional<promise<>> _fin_recvd_promise{std::in_place};
        timer _retransmit, _persist, _delayed_ack;
        std::chrono::milliseconds _rto{1000};
        static constexpr auto _rto_max = 60000ms;
        static constexpr uint16_t _max_nr_retransmit = 5;
        std::deque<InetTraits::l4packet> _packetq;
        bool _poll_active = false;
        bool _ack_owed = false;
        unsigned outputs = 0, updates = 0;
        lifetime& observed;
        explicit tcb(tcp& owner, lifetime& counts) : _tcp(owner), observed(counts) {
            _snd.initial = _snd.unacknowledged = 100; _snd.next = 101;
            _snd.mss = 1460; _snd.cwnd = 1460; _snd.window = 10000;
        }
        ~tcb() {
            ++observed.destroyed; observed.starts = _retransmit.starts; observed.outputs = outputs;
        }
        bool in_state(tcp_state state) const noexcept IN_STATE_BODY
        bool syn_needs_on() const noexcept SYN_BODY
        bool fin_needs_on() const noexcept FIN_BODY
        unsigned can_send() const { return 0; }
        void remove_from_tcbs() REMOVE_BODY
        void cleanup() CLEANUP_BODY
        void orderly_cleanup() ORDERLY_CLEANUP_BODY
        void do_reset() RESET_BODY
        template<class Exception> void fail_connect(Exception&& ex) FAIL_BODY
        void do_closed() CLOSED_BODY
        void do_time_wait() TIME_WAIT_BODY
        void do_established() ESTABLISHED_BODY
        void abort_reader() noexcept ABORT_BODY
        void start_retransmit_timer() START_TIMER_BODY
        void start_retransmit_timer(clock_type::time_point now) START_TIMER_AT_BODY
        void stop_retransmit_timer() noexcept STOP_TIMER_BODY
        void stop_persist_timer() STOP_PERSIST_BODY
        void clear_delayed_ack() noexcept CLEAR_ACK_BODY
        void output() OUTPUT_BODY
        void output_one() { // Only the local output boundary is faked; no wire I/O.
            if (in_state(CLOSED)) return;
            ++outputs; _packetq.push_back({2, {"local"}, 0}); start_retransmit_timer();
        }
        void retransmit_one() { output_one(); }
        unsigned flight_size() const { return 1; }
        void exit_fast_recovery() {}
        void retransmit() RETRANSMIT_BODY
        void update_rto(clock_type::time_point) { ++updates; }
        void respond_with_reset(tcp_hdr*) { assert(false && "unexpected invalid input"); }
        void init_from_options(tcp_hdr*, uint8_t*, uint8_t*) {}
        void do_syn_received() { _state = SYN_RECEIVED; output(); }
        void input_handle_syn_sent_state(tcp_hdr* th, packet p) SYN_INPUT_BODY
        void input_reset_other(tcp_hdr* th) RESET_INPUT_BODY
        std::optional<InetTraits::l4packet> get_packet() GET_PACKET_BODY
        future<> wait_for_all_data_acked() WAIT_ACK_BODY
        future<> wait_send_available() WAIT_SEND_BODY
        future<> send(std::span<temporary_buffer<char>> data) SEND_BODY
        void close() noexcept CLOSE_BODY
    };
    struct connection {
        lw_shared_ptr<tcb> _tcb;
        explicit connection(lw_shared_ptr<tcb> t) : _tcb(std::move(t)) { _tcb->_conn = this; }
        ~connection() DESTRUCTOR_BODY
        void close_read() noexcept CLOSE_READ_BODY
        void close_write() noexcept CLOSE_WRITE_BODY
        void shutdown_connect() SHUTDOWN_BODY
    };
    inet _inet;
    struct table : std::map<connid, lw_shared_ptr<tcb>> {
        unsigned erases = 0;
        void erase(connid id) { ++erases; std::map<connid, lw_shared_ptr<tcb>>::erase(id); }
    } _tcbs;
    std::deque<std::pair<lw_shared_ptr<tcb>, ethernet_address>> _poll_tcbs;
    std::deque<InetTraits::l4packet> _packetq;
    struct { void signal(unsigned) {} } _queue_space;
    tcp() { _inet.register_packet_provider([this, tcb_polled = 0u]() mutable PROVIDER_BODY); }
    future<> poll_tcb(ipaddr to, lw_shared_ptr<tcb> tcb) POLL_BODY
};
struct fixture {
    lifetime counts;
    tcp stack;
    unsigned results = 0;
    // Keep the allocation separate from the weak observer's control block so
    // ASan can detect callbacks accessing a TCB after its final owner releases it.
    std::shared_ptr<tcp::tcb> t{new tcp::tcb(stack, counts)};
    std::unique_ptr<tcp::connection> c = std::make_unique<tcp::connection>(t);
    std::weak_ptr<tcp::tcb> weak = t;
    future<> completion;
    fixture() { stack._tcbs.emplace(connid{1, 2, 3, 4}, t); }
    void observe(int error, bool release = false) {
        auto raw = t.get();
        completion = t->_connect_done.get_future().then_wrapped([this, raw, error, release](auto f) {
            ++results; assert(results == 1);
            if (error) {
                assert_terminal(*raw);
                if (error == -1) {
                    bool caught = false;
                    try { f.get(); } catch (const arp_timeout_error&) { caught = true; }
                    assert(caught);
                } else {
                    bool caught = false;
                    try { f.get(); } catch (const std::system_error& ex) { caught = ex.code().value() == error; }
                    assert(caught);
                }
                if (release) {
                    c.reset(); t.reset();
                    // Native error handling must still own its context at result delivery.
                    if (!exec.defer_ready) assert(!weak.expired());
                }
            } else { f.get(); assert(raw->_state == tcp_state::ESTABLISHED); }
        });
    }
    void assert_terminal(const tcp::tcb& native) {
        assert(native._state == tcp_state::CLOSED && stack._tcbs.empty());
        assert(!native._retransmit.armed() && !native._persist.armed() && !native._delayed_ack.armed());
        assert(native._packetq.empty() && native._snd.unsent.empty() && native._snd.data.empty());
        assert(native._rcv.data.empty() && native._rcv.out_of_order.map.empty() && native._rcv.data_size == 0);
    }
    void finish_result() { exec.run_ready(); assert(results == 1); completion.get(); }
    void no_new_work() {
        assert_terminal(*t);
        auto calls = stack._inet.calls, starts = t->_retransmit.starts, outputs = t->outputs;
        c->shutdown_connect(); c->shutdown_connect(); c->close_write(); t->output(); t->retransmit(); c.reset();
        exec.run_ready();
        assert(stack._inet.calls == calls && t->_retransmit.starts == starts && t->outputs == outputs);
        assert(t->_connect_done.state->completions == 1 && stack._tcbs.erases == 1);
        temporary_buffer<char> data[] = {{"blocked"}};
        bool reset = false;
        try { t->send(data).get(); } catch (const std::system_error& e) { reset = e.code().value() == ECONNRESET; }
        assert(reset && t->_snd.unsent.empty());
    }
    ~fixture() { c.reset(); t.reset(); exec.run_ready(); }
};
void refusal(tcp::tcb& t, bool other = false) {
    tcp_hdr h;
    if (other) { t._state = tcp_state::SYN_RECEIVED; t.input_reset_other(&h); }
    else t.input_handle_syn_sent_state(&h, {});
}
int main() {
    for (bool deferred : {false, true}) {
        exec.defer_ready = deferred;
        // Every failure path must be terminal before exposing its result, and
        // destruction/repeated cancellation must not start another operation.
        for (unsigned kind = 0; kind != 5; ++kind) {
            fixture f;
            f.observe(kind == 2 ? -1 : kind == 3 ? ECONNABORTED : ECONNREFUSED);
            f.t->_packetq.push_back({2, {"queued"}, 0});
            f.t->_snd.unsent.push_back({"unsent"}); f.t->_snd.unsent_len = 6;
            f.t->_snd.data.push_back({{"unacked"}, 7, 0, {}}); f.t->_snd.current_queue_space = 13;
            f.t->_rcv.data.push_back({"received"}); f.t->_rcv.data_size = 8;
            f.t->_rcv.out_of_order.map.emplace(20, packet{"gap"});
            switch (kind) {
            case 0: refusal(*f.t); break;
            case 1: refusal(*f.t, true); break;
            case 2: f.t->output(); f.stack._inet.finish(resolution::timeout); break;
            case 3: f.t->_snd.syn_retransmit = f.t->_max_nr_retransmit; f.t->retransmit(); break;
            case 4: f.c->shutdown_connect(); break;
            }
            // Also cancel after the promise is ready, before a deferred result observer runs.
            if (f.t->_connect_done.state->ready) {
                f.c->shutdown_connect(); f.c->shutdown_connect();
            }
            f.finish_result(); f.no_new_work();
        }
        // A completed refusal/cancellation/timeout can lose every external owner
        // while the original resolution callback still owns the native context.
        for (unsigned kind = 0; kind != 3; ++kind) {
            for (auto late : {resolution::success, resolution::full, resolution::timeout}) {
                fixture f;
                f.observe(kind == 2 ? ECONNABORTED : ECONNREFUSED);
                f.t->output();
                assert(f.t.use_count() == 4); // external, connection, table, existing callback
                if (kind == 0) refusal(*f.t);
                else if (kind == 1) f.c->shutdown_connect();
                else { f.t->_snd.syn_retransmit = f.t->_max_nr_retransmit; f.t->retransmit(); }
                f.finish_result(); f.no_new_work(); f.t.reset();
                assert(!f.weak.expired());
                auto native = f.weak.lock(); auto starts = native->_retransmit.starts; native.reset();
                f.stack._inet.finish(late); exec.run_ready();
                assert(f.stack._poll_tcbs.empty() && f.weak.expired() && f.counts.destroyed == 1);
                assert(f.counts.starts == starts && f.counts.outputs == 0 && f.stack._inet.calls == 1);
            }
        }
        // Ready resolution and a resolved-but-deferred continuation both retain
        // ownership through failure delivery, including inline external release.
        for (bool ready : {false, true}) {
            fixture f;
            f.observe(-1, true);
            if (ready) f.stack._inet.immediate = resolution::timeout;
            f.t->output();
            if (!ready) f.stack._inet.finish(resolution::timeout);
            f.finish_result();
            assert(f.weak.expired() && f.counts.destroyed == 1 && f.stack._poll_tcbs.empty());
        }
        // No pending output owner: the failure helper must itself keep the TCB
        // alive when completion drops the table and last connection reference.
        for (bool cancel : {false, true}) {
            fixture f; f.observe(cancel ? ECONNREFUSED : ECONNABORTED, true);
            auto raw = f.t.get(); f.t.reset();
            if (cancel) f.c->shutdown_connect();
            else { raw->_snd.syn_retransmit = raw->_max_nr_retransmit; raw->retransmit(); }
            f.finish_result(); assert(f.weak.expired() && f.counts.destroyed == 1);
        }
        // Cancellation after address resolution is ready but before its callback,
        // or after it queued output, must discard pending work in both orders.
        for (bool callback_first : {false, true}) {
            fixture f; f.observe(ECONNREFUSED); f.t->output();
            f.stack._inet.finish(resolution::success);
            if (callback_first) exec.run_ready();
            f.c->shutdown_connect(); f.finish_result(); f.no_new_work();
            auto outputs = f.t->outputs;
            f.t.reset();
            assert(!f.stack._inet.provider()); // Drain the existing native poll queue.
            assert(f.stack._poll_tcbs.empty() && f.weak.expired() && f.counts.destroyed == 1);
            assert(outputs == 0 && f.counts.outputs == 0);
        }
        // An inline failure during a timer retry must cancel its new timer and
        // may release every external owner before output() returns.
        for (bool ready : {false, true}) {
            fixture f; f.observe(-1, true);
            if (ready) f.stack._inet.immediate = resolution::timeout;
            auto raw = f.t.get(); f.t.reset(); raw->retransmit();
            if (!ready) f.stack._inet.finish(resolution::timeout);
            f.finish_result();
            assert(f.weak.expired() && f.counts.destroyed == 1 && f.counts.starts == 1);
        }
        // Run the entire bounded SYN retry sequence, with the actual provider
        // draining each local fake output, rather than only seeding the limit.
        for (auto state : {tcp_state::SYN_SENT, tcp_state::SYN_RECEIVED}) {
            fixture f; f.t->_state = state; f.observe(ECONNABORTED);
            f.stack._inet.immediate = resolution::success;
            for (unsigned retry = 0; retry != f.t->_max_nr_retransmit; ++retry) {
                f.t->retransmit(); exec.run_ready();
                assert(f.t->_state == state && f.t->_retransmit.armed());
                assert(f.t->_snd.syn_retransmit == retry + 1 && !f.t->_connect_done.state->ready);
                assert(f.stack._inet.provider());
            }
            assert(f.t->_rto == 32000ms && f.t->outputs == 5 && f.stack._inet.calls == 5);
            f.t->retransmit(); f.finish_result(); f.no_new_work();
        }
        if (deferred) {
            // Resolution is already ready, but the callback has not run at cancellation.
            for (auto ready : {resolution::success, resolution::full, resolution::timeout}) {
                fixture f; f.observe(ECONNREFUSED); f.stack._inet.immediate = ready;
                f.t->output(); f.c->shutdown_connect(); f.finish_result(); f.no_new_work();
                assert(f.stack._poll_tcbs.empty() && f.t->_retransmit.starts == 0);
            }
        }
        // Queue-full keeps the original retry semantics while SYN is pending;
        // success transfers that same reference into the native polling queue.
        for (bool ready : {false, true}) {
            fixture f;
            if (ready) f.stack._inet.immediate = resolution::full;
            f.t->output();
            if (!ready || deferred) { f.t->output(); assert(f.stack._inet.calls == 1); }
            if (!ready) f.stack._inet.finish(resolution::full);
            exec.run_ready();
            assert(f.t->_state == tcp_state::SYN_SENT && !f.t->_poll_active);
            assert(f.t->_retransmit.starts == 1 && !f.t->_connect_done.state->ready);
            f.stack._inet.immediate = resolution::success;
            f.t->retransmit(); exec.run_ready();
            assert(f.t->_snd.syn_retransmit == 1 && f.t->_rto == 2000ms);
            assert(f.stack._inet.calls == 2 && f.stack._poll_tcbs.size() == 1);
            assert(f.t.use_count() == 4); // same owner count after moving into the queue
            auto p = f.stack._inet.provider();
            assert(p && p->e_dst == 17 && f.t->outputs == 1);
            // A normal SYN/ACK still establishes and completes exactly once.
            f.observe(0); tcp_hdr h; h.f_rst = false; h.f_syn = true;
            f.t->input_handle_syn_sent_state(&h, {}); f.finish_result();
            f.c->shutdown_connect(); exec.run_ready(); // Established shutdown retains FIN behavior.
            assert(f.t->_state == tcp_state::FIN_WAIT_1 && f.t->_snd.closed);
            assert(f.t->_connect_done.state->completions == 1);
            // TIME_WAIT cleanup keeps its existing state and queued final output.
            f.t->do_time_wait();
            assert(f.t->_state == tcp_state::TIME_WAIT && !f.t->_packetq.empty());
            p = f.stack._inet.provider(); assert(p && p->e_dst == 17);
        }
        // A successful connect result may be ready before its caller retrieves
        // it. Repeated cancellation then keeps the existing established FIN path.
        {
            fixture f; auto connected = f.t->_connect_done.get_future();
            f.stack._inet.immediate = resolution::success;
            tcp_hdr h; h.f_rst = false; h.f_syn = true;
            f.t->input_handle_syn_sent_state(&h, {});
            f.c->shutdown_connect(); f.c->shutdown_connect(); f.c.reset();
            exec.run_ready(); connected.get();
            assert(f.t->_state == tcp_state::FIN_WAIT_1 && f.t->_snd.closed);
            assert(f.t->_connect_done.state->completions == 1 && !f.stack._tcbs.empty());
        }
        // Established resolution timeout continues to rely on TCP timeout;
        // an established reset still wakes the native read/send/ACK waiters.
        {
            fixture f; f.t->_state = tcp_state::ESTABLISHED;
            f.stack._inet.immediate = resolution::timeout; f.t->output(); exec.run_ready();
            assert(f.t->_state == tcp_state::ESTABLISHED && !f.stack._tcbs.empty());
            assert(!f.t->_connect_done.state->ready && f.t->_retransmit.armed());
            f.t->_rcv._data_received_promise.emplace(); auto read = f.t->_rcv._data_received_promise->get_future();
            f.t->_snd._all_data_acked_promise.emplace(); auto ack = f.t->_snd._all_data_acked_promise->get_future();
            f.t->_snd._send_available_promise.emplace(); auto send = f.t->_snd._send_available_promise->get_future();
            auto fin = f.t->_fin_recvd_promise->get_future();
            tcp_hdr h; f.t->input_reset_other(&h); f.assert_terminal(*f.t);
            for (auto wait : {read, ack, send}) {
                bool reset = false;
                try { wait.get(); } catch (const std::system_error& e) { reset = e.code().value() == ECONNRESET; }
                assert(reset);
            }
            fin.get();
            temporary_buffer<char> data[] = {{"blocked"}};
            auto rejected = f.t->send(data);
            bool reset = false;
            try { rejected.get(); } catch (const std::system_error& e) { reset = e.code().value() == ECONNRESET; }
            assert(reset && f.t->_snd.unsent.empty());
        }
        assert(exec.tasks.empty());
    }
    std::cout << "PASS: native refusal/reset, ARP failure/retry, SYN exhaustion, cancellation, "
        "ready/deferred ownership and late callbacks, exactly-once result, terminal cleanup, "
        "normal establishment/FIN/TIME_WAIT (offline unit evidence)\n";
}
'''


def code(source):
    signatures = {
        "STATE_BODY": "enum class tcp_state",
        "SEGMENT_BODY": "struct unacked_segment",
        "SEND_STATE": "struct send {",
        "IN_STATE_BODY": "bool in_state(",
        "SYN_BODY": "bool syn_needs_on()",
        "FIN_BODY": "bool fin_needs_on()",
        "REMOVE_BODY": "void remove_from_tcbs()",
        "CLEANUP_BODY": "void tcp<InetTraits>::tcb::cleanup()",
        "ORDERLY_CLEANUP_BODY": "void tcp<InetTraits>::tcb::orderly_cleanup()",
        "RESET_BODY": "void do_reset()",
        "FAIL_BODY": "void fail_connect(",
        "CLOSED_BODY": "void do_closed()",
        "TIME_WAIT_BODY": "void do_time_wait()",
        "ESTABLISHED_BODY": "void do_established()",
        "ABORT_BODY": "tcp<InetTraits>::tcb::abort_reader()",
        "START_TIMER_BODY": "void start_retransmit_timer()",
        "START_TIMER_AT_BODY": "void start_retransmit_timer(clock_type::time_point now)",
        "STOP_TIMER_BODY": "void stop_retransmit_timer()",
        "STOP_PERSIST_BODY": "void stop_persist_timer()",
        "CLEAR_ACK_BODY": "void tcp<InetTraits>::tcb::clear_delayed_ack()",
        "OUTPUT_BODY": "void output()",
        "RETRANSMIT_BODY": "void tcp<InetTraits>::tcb::retransmit()",
        "SYN_INPUT_BODY": "void tcp<InetTraits>::tcb::input_handle_syn_sent_state(",
        "GET_PACKET_BODY": "tcp<InetTraits>::tcb::get_packet()",
        "WAIT_ACK_BODY": "future<> tcp<InetTraits>::tcb::wait_for_all_data_acked()",
        "WAIT_SEND_BODY": "future<> tcp<InetTraits>::tcb::wait_send_available()",
        "SEND_BODY": "future<> tcp<InetTraits>::tcb::send(",
        "CLOSE_BODY": "void tcp<InetTraits>::tcb::close()",
        "DESTRUCTOR_BODY": "tcp<InetTraits>::connection::~connection()",
        "CLOSE_READ_BODY": "void tcp<InetTraits>::connection::close_read()",
        "CLOSE_WRITE_BODY": "void tcp<InetTraits>::connection::close_write()",
        "SHUTDOWN_BODY": "void tcp<InetTraits>::connection::shutdown_connect()",
        "PROVIDER_BODY": "_inet.register_packet_provider(",
        "POLL_BODY": "future<> tcp<InetTraits>::poll_tcb(",
    }
    replacements = {token: body(source, signature) for token, signature in signatures.items()}
    # Only the native RST decision from other-state input is needed here; the
    # rest of the large packet parser is outside this lifecycle unit boundary.
    other = source[source.index("void tcp<InetTraits>::tcb::input_handle_other_state("):]
    replacements["RESET_INPUT_BODY"] = "{ if (th->f_rst) " + body(other, "if (th->f_rst)") + " }"
    return re.sub(r"\b(?:" + "|".join(replacements) + r")\b",
                  lambda match: replacements[match.group()], TEMPLATE)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--header", type=Path,
                        default=SEASTAR / "include/seastar/net/tcp.hh")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tcp-connect-lifecycle-") as temp:
        cpp, exe = Path(temp) / "connect.cc", Path(temp) / "connect"
        cpp.write_text(code(args.header.read_text()))
        compiler = shlex.split(os.environ.get("CXX", "g++"))
        subprocess.run(compiler + ["-std=c++20", "-Wall", "-Wextra", "-Werror",
                                   "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                                   "-g", str(cpp), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
