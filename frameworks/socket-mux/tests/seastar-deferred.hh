// Deterministic native API doubles for the actual socket-mux Seastar translation
// unit. Futures have separate native, adapter and retirement completion stages.
// These doubles exercise ownership, not Seastar scheduling or wire TCP behavior.
#include "socket_mux.h"
#include <algorithm>
#include <cassert>
#include <chrono>
#include <climits>
#include <cstdarg>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace deferred {
struct call { virtual ~call() = default; virtual void run() = 0; };
template<class F> struct invocation final : call {
    F f;
    explicit invocation(F fn) : f(std::move(fn)) {}
    void run() override { f(); }
};
inline std::deque<std::unique_ptr<call>> tasks;
inline bool inline_ready = false;
inline int live_states = 0, signals = 0, live_owners = 0, yields = 0;
template<class F> void schedule(F f) {
    tasks.push_back(std::make_unique<invocation<F>>(std::move(f)));
}
inline void one() {
    assert(!tasks.empty());
    auto t = std::move(tasks.front()); tasks.pop_front(); t->run();
}
inline void all() { while (!tasks.empty()) one(); }
template<class T> struct completion {
    using value_type = std::conditional_t<std::is_void_v<T>, std::monostate, T>;
    bool ready = false, consumed = false;
    unsigned completions = 0;
    std::optional<value_type> value;
    std::exception_ptr error;
    std::unique_ptr<call> waiter;
    completion() { ++live_states; }
    ~completion() { assert(!error || consumed); --live_states; }
    void notify() {
        assert(!ready && ++completions == 1); ready = true;
        if (waiter) tasks.push_back(std::move(waiter));
    }
    void succeed(value_type v = {}) { value.emplace(std::move(v)); notify(); }
    void fail(std::exception_ptr e) { error = e; notify(); }
    void fail(int e) { fail(std::make_exception_ptr(std::system_error(e, std::generic_category()))); }
};
}
namespace seastar {
template<class T = void> class future {
    std::shared_ptr<deferred::completion<T>> state;
public:
    explicit future(std::shared_ptr<deferred::completion<T>> s) : state(std::move(s)) {}
    future(future&&) = default;
    future& operator=(future&&) = default;
    bool available() const { assert(state); return state->ready; }
    T get() {
        // Only locally canceled accepts/reads may be joined. An attempt to join
        // peer-dependent work fails instead of making the regression test hang.
        while (!available()) { assert(!deferred::tasks.empty()); deferred::one(); }
        assert(!state->consumed); state->consumed = true;
        if (state->error) std::rethrow_exception(state->error);
        if constexpr (!std::is_void_v<T>) return std::move(*state->value);
    }
    template<class F> auto then_wrapped(F fn) {
        using R = std::invoke_result_t<F, future<T>>;
        auto out = std::make_shared<deferred::completion<R>>();
        auto run = [in = state, out, fn = std::move(fn)]() mutable {
            try {
                if constexpr (std::is_void_v<R>) { fn(future<T>(in)); out->succeed(); }
                else out->succeed(fn(future<T>(in)));
            } catch (...) {
                out->error = std::current_exception(); out->notify();
            }
        };
        if (available()) {
            if (deferred::inline_ready) run();
            else deferred::schedule(std::move(run));
        } else {
            assert(!state->waiter);
            state->waiter = std::make_unique<deferred::invocation<decltype(run)>>(std::move(run));
        }
        state.reset();
        return future<R>(out);
    }
    template<class F> auto then(F fn) {
        return then_wrapped([fn = std::move(fn)](future<T> f) mutable {
            if constexpr (std::is_void_v<T>) { f.get(); return fn(); }
            else return fn(f.get());
        });
    }
};
template<class T = void> struct promise {
    std::shared_ptr<deferred::completion<T>> state = std::make_shared<deferred::completion<T>>();
    future<T> get_future() { return future<T>(state); }
    void fail(int error) { state->fail(error); }
    void succeed(typename deferred::completion<T>::value_type v = {}) { state->succeed(std::move(v)); }
    void set_value(typename deferred::completion<T>::value_type v = {}) { succeed(std::move(v)); }
    void set_exception(std::exception_ptr e) { state->fail(e); }
    template<class E> void set_exception(E e) { set_exception(std::make_exception_ptr(e)); }
};
template<class T> struct temporary_buffer {
    std::basic_string<T> bytes;
    temporary_buffer() = default;
    explicit temporary_buffer(size_t n) : bytes(n, 0) {}
    size_t size() const { return bytes.size(); }
    const T* get() const { return bytes.data(); }
    T* get_write() { return bytes.data(); }
    void trim_front(size_t n) { bytes.erase(0, n); }
};
struct socket_address {
    sockaddr_in a{};
    socket_address() = default;
    explicit socket_address(sockaddr_in in) : a(in) {}
    uint16_t port() const { return ntohs(a.sin_port); }
    in_addr addr() const { return a.sin_addr; }
    const sockaddr& as_posix_sockaddr() const { return reinterpret_cast<const sockaddr&>(a); }
    const sockaddr_in& as_posix_sockaddr_in() const { return a; }
    socklen_t length() const { return sizeof(a); }
};
inline socket_address make_ipv4_address(unsigned ip, uint16_t port) {
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(ip); a.sin_port = htons(port);
    return socket_address(a);
}
struct connection_control {
    promise<temporary_buffer<char>> read;
    promise<> write;
    bool read_borrowed = false, write_borrowed = false, cancel_read = true;
    bool destroyed = false, close_requested = false;
    // native_puts: each put gets a fresh write promise, which the native stack
    // completes, putting the bytes on the wire, only when the reactor runs.
    bool native_puts = false;
    std::string wire;
    // Fragments of a packet already received: get() returns each as a ready
    // future before waiting on read, as native_data_source_impl::get does.
    std::deque<std::string> fragments;
    int input_closes = 0, output_closes = 0, ack_waiters = 0;
    void shutdown_input() {
        ++input_closes;
        if (read_borrowed && cancel_read && !read.state->ready) read.fail(ECONNABORTED);
    }
    void shutdown_output() { ++output_closes; if (!std::exchange(close_requested, true)) ++ack_waiters; }
};
struct protocol_connection {
    std::shared_ptr<connection_control> control;
    ~protocol_connection() {
        assert(!control->read_borrowed && !control->write_borrowed);
        control->shutdown_input(); control->shutdown_output(); control->destroyed = true;
    }
};
inline int live_sources = 0, live_sinks = 0;
struct source_impl {
    std::shared_ptr<protocol_connection> conn;
    bool borrowed = false;
    explicit source_impl(std::shared_ptr<protocol_connection> c) : conn(std::move(c)) { ++live_sources; }
    ~source_impl() { assert(!borrowed); --live_sources; }
    future<temporary_buffer<char>> get() {
        assert(!borrowed);
        if (auto& queued = conn->control->fragments; !queued.empty()) {
            promise<temporary_buffer<char>> ready;
            temporary_buffer<char> fragment; fragment.bytes = std::move(queued.front());
            queued.pop_front(); ready.succeed(std::move(fragment));
            return ready.get_future();
        }
        borrowed = conn->control->read_borrowed = true;
        return conn->control->read.get_future().then_wrapped([this](future<temporary_buffer<char>> f) {
            borrowed = conn->control->read_borrowed = false;
            return f.get(); // Captures source this, like native_data_source_impl::get.
        });
    }
};
struct sink_impl {
    std::shared_ptr<protocol_connection> conn;
    bool borrowed = false;
    explicit sink_impl(std::shared_ptr<protocol_connection> c) : conn(std::move(c)) { ++live_sinks; }
    ~sink_impl() { assert(!borrowed); --live_sinks; }
    future<> put(temporary_buffer<char> buffer) {
        assert(!borrowed); borrowed = conn->control->write_borrowed = true;
        if (auto c = conn->control; c->native_puts) {
            c->write = promise<>();
            deferred::schedule([c, bytes = buffer.bytes] { c->wire += bytes; c->write.succeed(); });
        }
        return conn->control->write.get_future().then_wrapped([this, buffer = std::move(buffer)](future<> f) {
            assert(buffer.size());
            borrowed = conn->control->write_borrowed = false;
            f.get(); // Model put-debug's final continuation borrowing the sink.
        });
    }
};
struct data_source {
    std::unique_ptr<source_impl> p;
    future<temporary_buffer<char>> get() { return p->get(); }
    data_source detach() { return std::move(*this); }
};
struct data_sink {
    std::unique_ptr<sink_impl> p;
    future<> put(temporary_buffer<char> b) { return p->put(std::move(b)); }
    data_sink detach() { return std::move(*this); }
};
struct connected_socket {
    std::shared_ptr<protocol_connection> p;
    socket_address local_address() const { return make_ipv4_address(0, 1234); }
    socket_address remote_address() const { return make_ipv4_address(1, 5678); }
    data_source input() { return {std::make_unique<source_impl>(p)}; }
    data_sink output() { return {std::make_unique<sink_impl>(p)}; }
    void shutdown_input() { p->control->shutdown_input(); }
    void shutdown_output() { p->control->shutdown_output(); }
};
inline connected_socket make_connection(std::shared_ptr<connection_control> c) {
    return {std::make_shared<protocol_connection>(std::move(c))};
}
struct accept_result { connected_socket connection; socket_address remote_address; };
struct listener_state {
    static inline std::map<uint16_t, listener_state*> ports;
    uint16_t port;
    bool borrowed = false, abort_error = false;
    promise<accept_result> accept;
    explicit listener_state(uint16_t p) : port(p) { assert(ports.emplace(port, this).second); }
    ~listener_state() { assert(!borrowed); ports.erase(port); }
};
struct server_socket {
    std::unique_ptr<listener_state> p;
    future<accept_result> accept() {
        assert(!p->borrowed); p->borrowed = true;
        return p->accept.get_future().then_wrapped([q = p.get()](future<accept_result> f) {
            q->borrowed = false; return f.get(); // Native queue continuation borrows listener.
        });
    }
    void abort_accept() {
        if (p->abort_error) throw std::system_error(ENOMEM, std::generic_category());
        if (!p->accept.state->ready) p->accept.fail(ECONNABORTED);
    }
};
struct dial_control {
    promise<connected_socket> connect;
    bool borrowed = false, destroyed = false;
    std::function<void()> destroy_native;
};
inline std::shared_ptr<dial_control> last_dial;
inline int dial_shutdowns = 0;
inline int live_dials = 0;
struct dial_impl {
    std::shared_ptr<dial_control> c = std::make_shared<dial_control>();
    dial_impl() { last_dial = c; ++live_dials; }
    ~dial_impl() {
        assert(!c->borrowed);
        if (c->destroy_native) c->destroy_native();
        c->destroyed = true;
        --live_dials;
    }
};
struct socket {
    std::unique_ptr<dial_impl> p = std::make_unique<dial_impl>();
    future<connected_socket> connect(socket_address) {
        p->c->borrowed = true;
        return p->c->connect.get_future().then_wrapped([q = p.get()](future<connected_socket> f) {
            q->c->borrowed = false; return f.get();
        });
    }
    void shutdown() { ++dial_shutdowns; assert(false); }
};
struct ip {
    bool is_ipv4() const { return true; }
    friend bool operator==(ip, in_addr) { return true; }
};
struct interface { std::vector<ip> addresses() const { return {}; } };
struct listen_options { int listen_backlog = 0; };
struct network {
    bool has_per_core_namespace() { return true; }
    std::vector<interface> network_interfaces() { return {}; }
    server_socket listen(socket_address a, listen_options) { return {std::make_unique<listener_state>(a.port())}; }
    seastar::socket socket() { return {}; }
};
struct reactor { network net() { return {}; } void force_poll() {} };
inline reactor engine() { return {}; }
inline unsigned this_shard_id() { return 0; }
struct thread { static void yield() { ++deferred::yields; deferred::all(); } };
using steady_clock_type = std::chrono::steady_clock;
struct condition_variable_timed_out {};
struct condition_variable {
    bool alive = true;
    int signals = 0;
    condition_variable() { ++deferred::live_owners; }
    ~condition_variable() { alive = false; --deferred::live_owners; }
    void signal() { assert(alive); ++signals; ++deferred::signals; }
    future<> wait() { assert(false); return promise<>().get_future(); }
    future<> wait(steady_clock_type::time_point) { return wait(); }
};
}
inline bool worker_active = true;
inline void* worker_storage = nullptr;
inline int worker_error = 0;
inline void* stack_exec_seastar_current_worker() { return worker_active ? &worker_storage : nullptr; }
inline void* stack_worker_local(const void*, size_t size) {
    assert(size == sizeof(void*)); return &worker_storage;
}
inline int* stack_worker_errno_location() { return worker_active ? &worker_error : nullptr; }
int mux_backend;
