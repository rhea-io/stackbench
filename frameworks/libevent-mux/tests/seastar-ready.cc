// The ready list of src/seastar.cc against the walk over all interests that it
// replaced, on doubles of Seastar's sockets, futures and condition variable.
// These show which events a dispatch reports, when it sleeps and what it looks
// at, not Seastar's scheduling or TCP. seastar-ready.py builds and runs it.
#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <random>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "%s:%d: seed %lu step %ld: %s\n", __FILE__, __LINE__, fake::seed, fake::step, #c); \
    abort(); } } while (0)

namespace fake {
unsigned long seed = 0;
long step = 0;
std::mt19937_64 rng;
unsigned pick(unsigned n) { return unsigned(rng() % n); }
std::deque<std::move_only_function<void()>> tasks;
bool deferred = false;  // Continuations of ready futures become tasks, as in Seastar's debug mode.
bool mixed = false;     // Either, by chance.
long sizes = 0;         // Calls of temporary_buffer::size(): one for each socket looked at.
long wakes = 0;         // Waits ended by a broadcast.
std::function<bool()> idle; // The reactor has no task left while a dispatch waits: false gives up.
bool one()
{
    if (tasks.empty()) return false;
    auto t = std::move(tasks.front());
    tasks.pop_front();
    t();
    return true;
}
void all() { while (one()); }
template <class T> struct state {
    bool ready = false;
    std::optional<T> value;
    std::exception_ptr error;
    std::move_only_function<void()> then;
    void finish()
    {
        CHECK(!ready);
        ready = true;
        if (then) tasks.push_back(std::move(then));
    }
};
struct none {};
struct gave_up {};
}
namespace seastar {
template <class T> struct promise;
template <class T = void> class future {
    using value = std::conditional_t<std::is_void_v<T>, fake::none, T>;
    std::shared_ptr<fake::state<value>> s;
public:
    explicit future(std::shared_ptr<fake::state<value>> p) : s(std::move(p)) {}
    future(future &&) = default;
    future &operator=(future &&) = default;
    T get()
    {
        CHECK(s);
        while (!s->ready) if (!fake::one()) { CHECK(fake::idle); if (!fake::idle()) throw fake::gave_up{}; }
        if (s->error) std::rethrow_exception(s->error);
        if constexpr (!std::is_void_v<T>) return std::move(*s->value);
    }
    template <class F> future<> then_wrapped(F f)
    {
        auto out = std::make_shared<fake::state<fake::none>>();
        auto in = std::move(s);
        auto run = [in, out, f = std::move(f)]() mutable { f(future<T>(in)); out->finish(); };
        if (!in->ready) { CHECK(!in->then); in->then = std::move(run); }
        else if (fake::mixed ? fake::pick(2) : fake::deferred) fake::tasks.push_back(std::move(run));
        else run();
        return future<>(out);
    }
};
template <class T = void> struct promise {
    using value = std::conditional_t<std::is_void_v<T>, fake::none, T>;
    std::shared_ptr<fake::state<value>> s = std::make_shared<fake::state<value>>();
    future<T> get_future() { return future<T>(s); }
    void set_value(value v = {}) { s->value.emplace(std::move(v)); s->finish(); }
    void fail(int e) { s->error = std::make_exception_ptr(std::system_error(e, std::generic_category())); s->finish(); }
};
template <class = void> future<> make_ready_future() { promise<> p; p.set_value(); return p.get_future(); }
template <class F> auto futurize_invoke(F f) { return f(); }
template <class T> class temporary_buffer {
    std::basic_string<T> bytes;
public:
    temporary_buffer() = default;
    explicit temporary_buffer(size_t n) : bytes(n, 0) {}
    explicit temporary_buffer(std::basic_string<T> b) : bytes(std::move(b)) {}
    size_t size() const { ++fake::sizes; return bytes.size(); }
    bool empty() const { return bytes.empty(); }
    const T *get() const { return bytes.data(); }
    T *get_write() { return bytes.data(); }
    void trim_front(size_t n) { bytes.erase(0, n); }
};
struct socket_address {
    sockaddr_in a{};
    explicit socket_address(sockaddr_in in = {}) : a(in) {}
    const sockaddr_in &as_posix_sockaddr_in() const { return a; }
};
}
namespace fake {
using buffer = seastar::temporary_buffer<char>;
// The peer's end of one connection, and what the native stack holds for it.
struct wire {
    std::deque<std::string> data; // An empty one is the peer's FIN.
    int error = 0;
    unsigned char sent = 0, taken = 0; // Counts that the random test sends and expects as bytes.
    bool full = false; // The send queue has no space: a put waits for drained().
    std::optional<seastar::promise<buffer>> read;
    std::optional<seastar::promise<>> put;
    void deliver()
    {
        if (!read || (data.empty() && !error)) return;
        auto p = std::move(*read);
        read.reset();
        if (error) { p.fail(error); return; }
        p.set_value(buffer(data.front()));
        data.pop_front();
    }
    void send(std::string s) { data.push_back(std::move(s)); deliver(); }
    void fin() { send({}); }
    void reset(int e) { error = e; deliver(); if (put) { auto p = std::move(*put); put.reset(); p.fail(e); } }
    void drained() { full = false; if (put) { auto p = std::move(*put); put.reset(); p.set_value(); } }
};
struct port {
    std::deque<std::shared_ptr<wire>> waiting;
    std::optional<std::function<void(std::shared_ptr<wire>, int)>> accept;
    void connect(std::shared_ptr<wire> w) { waiting.push_back(std::move(w)); deliver(); }
    void deliver()
    {
        if (!accept || waiting.empty()) return;
        auto f = std::move(*accept);
        accept.reset();
        auto w = std::move(waiting.front());
        waiting.pop_front();
        f(w, 0);
    }
    void fail(int e) { if (accept) { auto f = std::move(*accept); accept.reset(); f({}, e); } }
};
std::map<int, std::shared_ptr<port>> ports;
}
namespace seastar {
template <class T> struct input_stream {
    std::shared_ptr<fake::wire> w;
    future<temporary_buffer<T>> read_up_to(size_t)
    {
        CHECK(!w->read);
        auto f = w->read.emplace().get_future();
        w->deliver();
        return f;
    }
};
struct data_sink {
    std::shared_ptr<fake::wire> w;
    future<> put(temporary_buffer<char>)
    {
        CHECK(!w->put);
        promise<> p;
        auto f = p.get_future();
        if (w->error) p.fail(w->error);
        else if (w->full) w->put = std::move(p);
        else p.set_value();
        return f;
    }
};
struct output_stream { std::shared_ptr<fake::wire> w; data_sink detach() { return {w}; } };
struct connected_socket {
    std::shared_ptr<fake::wire> w;
    explicit operator bool() const { return bool(w); }
    input_stream<char> input() { return {w}; }
    output_stream output() { return {w}; }
    void shutdown_input() {}  // The random test ends what is left open, at any later time.
    void shutdown_output() {}
    socket_address local_address() const { return socket_address(); }
    socket_address remote_address() const { return socket_address(); }
};
struct accept_result { connected_socket connection; socket_address remote_address; };
struct server_socket {
    std::shared_ptr<fake::port> p;
    explicit operator bool() const { return bool(p); }
    future<accept_result> accept()
    {
        promise<accept_result> done;
        auto f = done.get_future();
        CHECK(!p->accept);
        p->accept = [done](std::shared_ptr<fake::wire> w, int e) mutable {
            if (e) done.fail(e);
            else { done.s->value.emplace(accept_result{{std::move(w)}, socket_address()}); done.s->finish(); }
        };
        p->deliver();
        return f;
    }
    void abort_accept() { p->fail(ECONNABORTED); }
    socket_address local_address() const { return socket_address(); }
};
struct listen_options { int listen_backlog = 0; };
inline server_socket listen(socket_address a, listen_options)
{ return {fake::ports[ntohs(a.a.sin_port)] = std::make_shared<fake::port>()}; }
struct ip { bool is_ipv4() const { return true; } explicit operator in_addr() const { return {}; } };
struct interface { std::vector<ip> addresses() const { return {}; } };
struct network {
    bool has_per_core_namespace() { return true; }
    std::vector<interface> network_interfaces() { return {}; }
};
struct reactor { network net() { return {}; } };
inline reactor engine() { return {}; }
struct thread { static void yield() { fake::all(); } };
template <class = void> struct timer { using clock = std::chrono::steady_clock; };
struct condition_variable_timed_out {};
class condition_variable {
    std::vector<promise<>> waiters;
public:
    void broadcast()
    {
        for (auto &p : std::exchange(waiters, {})) { ++fake::wakes; p.set_value(); }
    }
    future<> wait() { return waiters.emplace_back().get_future(); }
    struct timed {
        future<> f;
        condition_variable *c;
        void get()
        {
            try { f.get(); }
            catch (const fake::gave_up &) { c->waiters.clear(); throw condition_variable_timed_out{}; }
        }
    };
    timed wait(std::chrono::steady_clock::time_point) { return {wait(), this}; }
    void forget() { waiters.clear(); }
};
}

struct event_base {
    void *state = nullptr;
    std::vector<std::pair<int, short>> active;
};
static void *worker_storage;
extern "C" {
struct stack_worker;
struct stack_worker *stack_exec_seastar_current_worker(void)
{ return reinterpret_cast<stack_worker *>(&worker_storage); }
void *stack_worker_local(const void *, size_t) { return &worker_storage; }
int stack_worker_listen_epoll(struct stack_worker *, int, int) { return 0; }
void *lem_seastar_base_state(event_base *b) { return b->state; }
void lem_seastar_base_clear(event_base *b) { b->state = nullptr; }
void lem_seastar_activate(event_base *b, int fd, short events) { b->active.emplace_back(fd, events); }
}

#include ADAPTER

namespace {
struct test {
    struct base { event_base b; std::map<int, short> wants; };
    std::vector<std::unique_ptr<base>> bases;
    context *last = nullptr;                         // The adapter keeps it until the process ends.
    std::map<int, std::shared_ptr<fake::wire>> open; // Connected descriptors.
    std::vector<std::shared_ptr<fake::wire>> wires;  // All of them, those of closed descriptors too.
    std::map<int, int> listeners;                    // Descriptor and port.
    int next_port = 1;

    test() { CHECK(!lem_seastar_thread_init()); }
    ~test()
    {
        fake::idle = nullptr;
        CHECK(!lem_seastar_thread_fini());
        for (auto &b : bases) CHECK(!b->b.state);
        // What was still open ends after the worker, and must touch no base.
        for (auto &w : wires) w->reset(ECONNRESET);
        fake::all();
        delete last;
        fake::ports.clear();
    }

    base &add_base()
    {
        auto &b = *bases.emplace_back(std::make_unique<base>());
        CHECK(b.b.state = lem_backend_init(&b.b));
        last = current();
        return b;
    }
    void drop_base(size_t i)
    {
        lem_backend_dealloc(&bases[i]->b);
        CHECK(!bases[i]->b.state);
        bases.erase(bases.begin() + long(i));
    }
    int listen()
    {
        int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(uint16_t(next_port));
        CHECK(!lem_bind(fd, reinterpret_cast<sockaddr *>(&a), sizeof(a)) && !lem_listen(fd, 1024));
        listeners[fd] = next_port++;
        return fd;
    }
    std::shared_ptr<fake::wire> dial(int listener)
    {
        auto w = wires.emplace_back(std::make_shared<fake::wire>());
        fake::ports.at(listeners.at(listener))->connect(w);
        return w;
    }
    int accept(int listener)
    {
        auto &h = *current()->sockets[size_t(listener)];
        auto w = h.accepted ? h.accepted->connection.w : nullptr;
        int fd = lem_accept(listener, nullptr, nullptr);
        CHECK((fd >= 0) == bool(w));
        if (fd >= 0) open[fd] = w;
        else CHECK(lem_errno() == (h.error ? h.error : EAGAIN));
        return fd;
    }
    int connect(int listener)
    {
        dial(listener);
        fake::all();
        return accept(listener);
    }
    void add(base &b, int fd, short events)
    {
        CHECK(!lem_backend_add(&b.b, fd, b.wants.count(fd) ? b.wants[fd] : 0, events, nullptr));
        b.wants[fd] |= events;
    }
    void del(base &b, int fd, short events)
    {
        CHECK(!lem_backend_del(&b.b, fd, b.wants.count(fd) ? b.wants[fd] : 0, events, nullptr));
        if (b.wants.count(fd) && !(b.wants[fd] &= short(~events))) b.wants.erase(fd);
    }
    void close(int fd)
    {
        CHECK(!lem_close(fd));
        CHECK(lem_close(fd) == -1 && lem_errno() == EBADF);
        for (auto &b : bases) b->wants.erase(fd);
        open.erase(fd);
        listeners.erase(fd);
    }
    // The walk that the ready list replaced, over the test's own record of the interests.
    static std::map<int, short> walk(const base &b)
    {
        std::map<int, short> active;
        for (auto [fd, wants] : b.wants) {
            auto h = current()->sockets[size_t(fd)].get();
            short ready = 0;
            if (h->accepted || h->received.size() || h->eof) ready |= EV_READ;
            if (h->connection && !h->writing) ready |= EV_WRITE;
            if (h->eof) ready |= EV_CLOSED;
            if (h->error) ready |= EV_READ | EV_WRITE | EV_CLOSED;
            if (ready &= wants) active[fd] = ready;
        }
        return active;
    }
    // Nothing runs between the adapter's last look and this comparison.
    std::map<int, short> reported(base &b)
    {
        std::map<int, short> active(b.b.active.begin(), b.b.active.end());
        CHECK(active.size() == b.b.active.size()); // Each descriptor once.
        CHECK(active == walk(b));
        b.b.active.clear();
        return active;
    }
    std::map<int, short> poll(base &b)
    {
        timeval now{};
        CHECK(!lem_backend_dispatch(&b.b, &now));
        return reported(b);
    }
    // Waits without a limit while <reactor> brings what happens meanwhile.
    std::map<int, short> wait(base &b, std::function<bool()> reactor)
    {
        fake::idle = [&b, reactor] {
            CHECK(walk(b).empty()); // Or the dispatch sleeps although something is ready.
            return reactor();
        };
        int ret = lem_backend_dispatch(&b.b, nullptr);
        fake::idle = nullptr;
        if (ret) { current()->changed.forget(); CHECK(b.b.active.empty()); return {}; }
        CHECK(!b.b.active.empty());
        return reported(b);
    }
    bool wait_limited(base &b, std::function<bool()> reactor)
    {
        fake::idle = [&b, reactor] { CHECK(walk(b).empty()); return reactor(); };
        timeval limit{.tv_sec = 1000, .tv_usec = 0};
        CHECK(!lem_backend_dispatch(&b.b, &limit));
        fake::idle = nullptr;
        return !reported(b).empty();
    }
};
using events = std::map<int, short>;

void ready_before_added()
{
    test t;
    auto &b = t.add_base();
    int l = t.listen(), fd = t.connect(l);
    t.open[fd]->send("request");
    t.dial(l);
    fake::all();
    CHECK(t.poll(b).empty());
    t.add(b, fd, EV_READ);
    CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    t.add(b, l, EV_READ);
    CHECK(t.poll(b) == (events{{fd, EV_READ}, {l, EV_READ}}));
    int fresh = t.accept(l);
    t.add(b, fresh, EV_WRITE); // Writable from the start, announced by nothing.
    CHECK(t.wait(b, [] { return false; }) == (events{{fd, EV_READ}, {fresh, EV_WRITE}}));
}
void interest_changed_while_ready()
{
    test t;
    auto &b = t.add_base();
    int fd = t.connect(t.listen());
    t.open[fd]->send("request");
    fake::all();
    t.add(b, fd, EV_READ);
    CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    t.add(b, fd, EV_WRITE);
    CHECK(t.poll(b) == (events{{fd, EV_READ | EV_WRITE}}));
    t.del(b, fd, EV_READ);
    CHECK(t.poll(b) == (events{{fd, EV_WRITE}}));
    t.del(b, fd, EV_WRITE);
    CHECK(t.poll(b).empty());
    t.add(b, fd, EV_CLOSED); // Listed for nothing, then for the data that is still there.
    CHECK(t.poll(b).empty());
    t.add(b, fd, EV_READ);
    CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    t.del(b, fd, EV_READ | EV_CLOSED);
    t.del(b, fd, EV_READ);
    CHECK(t.poll(b).empty());
}
void partial_read()
{
    test t;
    auto &b = t.add_base();
    int fd = t.connect(t.listen());
    t.add(b, fd, EV_READ);
    t.open[fd]->send("abcdef");
    t.open[fd]->send("gh");
    char c[8];
    CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    CHECK(lem_recvfrom(fd, c, 8, MSG_PEEK, nullptr, nullptr) == 6);
    CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    CHECK(lem_read(fd, c, 4) == 4 && !memcmp(c, "abcd", 4));
    CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    CHECK(lem_read(fd, c, 2) == 2 && !memcmp(c, "ef", 2));
    CHECK(t.poll(b) == (events{{fd, EV_READ}})); // The second segment, there already.
    CHECK(lem_read(fd, c, 8) == 2 && !memcmp(c, "gh", 2));
    CHECK(t.poll(b).empty());
    CHECK(t.wait(b, [&] { t.open[fd]->send("i"); return true; }) == (events{{fd, EV_READ}}));
}
// Not for the deferred mode: there the next segment comes with a later task.
void one_read_takes_every_segment()
{
    test t;
    auto &b = t.add_base();
    int fd = t.connect(t.listen());
    auto &w = *t.open[fd];
    t.add(b, fd, EV_READ);
    std::string all;
    auto queue = [&] {
        all.clear();
        for (int i = 0; i < 8; ++i) {
            std::string s(size_t(i + 3), char('a' + i));
            w.send(s);
            all += s;
        }
        CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    };
    auto rest = [&] { // One more read takes all that is left, then nothing is.
        char c[128];
        CHECK(lem_read(fd, c, sizeof(c)) == ssize_t(all.size()) && !memcmp(c, all.data(), all.size()));
        CHECK(lem_read(fd, c, sizeof(c)) == -1 && lem_errno() == EAGAIN);
        CHECK(t.poll(b).empty());
    };
    char c[128];
    queue();
    rest();
    CHECK(t.wait(b, [&] { w.send("later"); return true; }) == (events{{fd, EV_READ}}));
    all = "later";
    rest();
    // Every size that ends in, at the end of, or before a segment.
    for (size_t room = 1; room < 52; ++room) {
        queue();
        memset(c, '#', sizeof(c));
        CHECK(lem_read(fd, c, room) == ssize_t(room) && !memcmp(c, all.data(), room) && c[room] == '#');
        CHECK(t.poll(b) == (events{{fd, EV_READ}}));
        all.erase(0, room);
        rest();
    }
    // A peek consumes nothing: it sees the first segment, again and again.
    queue();
    for (int i = 0; i < 2; ++i) {
        CHECK(lem_recvfrom(fd, c, sizeof(c), MSG_PEEK, nullptr, nullptr) == 3 && !memcmp(c, "aaa", 3));
        CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    }
    rest();
    // Buffers whose bounds are not the segments', and empty ones between them.
    queue();
    memset(c, '#', sizeof(c));
    iovec v[] = {{c, 0}, {c, 4}, {c + 10, 1}, {nullptr, 0}, {c + 20, 20}, {c + 50, 2}, {c, 0}};
    CHECK(vector_io(fd, v, 7, 0, false) == 27);
    CHECK(!memcmp(c, all.data(), 4) && c[4] == '#' && c[10] == all[4] && c[11] == '#');
    CHECK(!memcmp(c + 20, all.data() + 5, 20) && c[40] == '#');
    CHECK(!memcmp(c + 50, all.data() + 25, 2) && c[52] == '#');
    CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    all.erase(0, 27);
    rest();
}
void end_and_error_after_data()
{
    for (int error : {0, ECONNRESET}) for (size_t room : {5, 4, 64}) {
        test t;
        auto &b = t.add_base();
        int fd = t.connect(t.listen());
        auto &w = *t.open[fd];
        t.add(b, fd, EV_READ | EV_CLOSED);
        w.send("abc");
        fake::all(); // The adapter holds the first segment, the stack the rest.
        if (error) w.reset(error);
        else { w.send("de"); w.fin(); }
        std::string all = error ? "abc" : "abcde";
        CHECK(t.poll(b) == (events{{fd, EV_READ}})); // Not the end yet.
        char c[64];
        // What was copied is returned, and the end only by the read after it.
        for (size_t left = all.size(); left; left -= std::min(left, room)) {
            size_t n = std::min(left, room);
            CHECK(lem_read(fd, c, room) == ssize_t(n) && !memcmp(c, all.data() + all.size() - left, n));
            CHECK(t.poll(b).count(fd));
        }
        for (int i = 0; i < 2; ++i) {
            CHECK(t.poll(b) == (events{{fd, EV_READ | EV_CLOSED}}));
            CHECK(lem_read(fd, c, room) == (error ? -1 : 0) && (!error || lem_errno() == error));
        }
    }
}
void end_and_error()
{
    test t;
    auto &b = t.add_base();
    int l = t.listen(), fin = t.connect(l), rst = t.connect(l);
    t.add(b, fin, EV_READ | EV_CLOSED);
    t.add(b, rst, EV_READ);
    CHECK(t.wait(b, [&] { t.open[fin]->fin(); return true; }) == (events{{fin, EV_READ | EV_CLOSED}}));
    char c;
    CHECK(lem_read(fin, &c, 1) == 0);
    CHECK(t.poll(b) == (events{{fin, EV_READ | EV_CLOSED}})); // An end stays readable.
    t.del(b, fin, EV_READ | EV_CLOSED);
    CHECK(t.wait(b, [&] { t.open[rst]->reset(ECONNRESET); return true; }) == (events{{rst, EV_READ}}));
    CHECK(lem_read(rst, &c, 1) == -1 && lem_errno() == ECONNRESET);
    t.add(b, rst, EV_WRITE | EV_CLOSED);
    CHECK(t.poll(b) == (events{{rst, EV_READ | EV_WRITE | EV_CLOSED}}));
    t.del(b, rst, EV_READ | EV_WRITE | EV_CLOSED);
    t.add(b, l, EV_READ);
    CHECK(t.wait(b, [&] { fake::ports.at(t.listeners.at(l))->fail(EIO); return true; }) == (events{{l, EV_READ}}));
}
void write_finishes()
{
    test t;
    auto &b = t.add_base();
    int l = t.listen(), fd = t.connect(l), bad = t.connect(l);
    for (int s : {fd, bad}) {
        t.open[s]->full = true;
        CHECK(lem_write(s, "answer", 6) == 6);
        CHECK(lem_write(s, "answer", 6) == -1 && lem_errno() == EAGAIN);
        t.add(b, s, EV_WRITE);
    }
    CHECK(t.poll(b).empty());
    CHECK(t.wait(b, [&] { t.open[fd]->drained(); return true; }) == (events{{fd, EV_WRITE}}));
    CHECK(lem_write(fd, "answer", 6) == 6);
    CHECK(!t.poll(b).empty());
    t.del(b, fd, EV_WRITE);
    CHECK(t.wait(b, [&] { t.open[bad]->reset(EPIPE); return true; }) == (events{{bad, EV_WRITE}}));
}
void close_while_listed()
{
    test t;
    auto &b = t.add_base();
    int l = t.listen(), listed = t.connect(l), pending = t.connect(l), other = t.connect(l);
    for (int fd : {listed, pending, other}) t.add(b, fd, EV_READ | EV_WRITE | EV_CLOSED);
    t.add(b, l, EV_READ);
    t.open[listed]->send("request");
    auto late = t.open[pending];
    late->full = true;
    CHECK(lem_write(pending, "answer", 6) == 6);
    CHECK(t.poll(b).size() == 2);
    t.close(listed);
    CHECK(t.poll(b) == (events{{other, EV_WRITE}}));
    t.close(pending);
    CHECK(lem_backend_add(&b.b, pending, 0, EV_READ, nullptr) == -1 && lem_errno() == EBADF);
    CHECK(!lem_backend_del(&b.b, pending, EV_READ, EV_READ, nullptr));
    t.del(b, other, EV_WRITE);
    // The closed socket's read and write end while the dispatch sleeps.
    int times = 0;
    CHECK(t.wait(b, [&] {
        if (!times++) late->reset(ECONNRESET);
        else t.open[other]->send("request");
        return true;
    }) == (events{{other, EV_READ}}));
    CHECK(times == 2);
    t.dial(l);
    CHECK(t.poll(b) == (events{{other, EV_READ}, {l, EV_READ}}));
    t.close(l); // With an accepted connection that nobody took.
    CHECK(t.poll(b) == (events{{other, EV_READ}}));
}
void transfer_is_refused()
{
    test t;
    auto &b = t.add_base();
    int fd = t.connect(t.listen());
    t.add(b, fd, EV_READ);
    t.open[fd]->send("request");
    CHECK(t.poll(b) == (events{{fd, EV_READ}}));
    lem_socket_transfer *token;
    CHECK(lem_socket_release(fd, &token) == -1 && lem_errno() == EOPNOTSUPP && !token);
    CHECK(t.poll(b) == (events{{fd, EV_READ}})); // The socket and its place stay.
}
void several_bases()
{
    test t;
    auto &a = t.add_base(), &b = t.add_base();
    t.add_base();
    int l = t.listen(), fd = t.connect(l), only = t.connect(l);
    t.add(a, fd, EV_READ);
    t.add(b, fd, EV_READ | EV_WRITE);
    t.add(b, only, EV_READ);
    t.open[fd]->send("request");
    CHECK(t.poll(a) == (events{{fd, EV_READ}}));
    CHECK(t.poll(b) == (events{{fd, EV_READ | EV_WRITE}}));
    CHECK(t.poll(*t.bases[2]).empty());
    char c[8];
    CHECK(lem_read(fd, c, 8) == 7);
    CHECK(t.poll(a).empty());
    t.open[fd]->send("request");
    fake::all();
    t.drop_base(0); // With a listed interest.
    CHECK(t.poll(b) == (events{{fd, EV_READ | EV_WRITE}}));
    t.close(fd);
    CHECK(t.wait(b, [&] { t.open[only]->send("request"); return true; }) == (events{{only, EV_READ}}));
}
// What the list is for. Each of these fails on the walk.
void idle_connections_cost_nothing()
{
    test t;
    auto &b = t.add_base();
    int l = t.listen();
    std::vector<int> fds;
    for (int i = 0; i < 256; ++i) t.add(b, fds.emplace_back(t.connect(l)), EV_READ);
    CHECK(t.poll(b).empty());
    auto looks = [&](auto f) { long before = fake::sizes; f(); return fake::sizes - before; };
    timeval now{};
    CHECK(looks([&] { CHECK(!lem_backend_dispatch(&b.b, &now)); }) == 0);
    CHECK(looks([&] {
        t.open[fds[100]]->send("request");
        CHECK(!lem_backend_dispatch(&b.b, &now));
    }) <= 3);
    CHECK(t.reported(b) == (events{{fds[100], EV_READ}}));
    char c[8];
    CHECK(lem_read(fds[100], c, 8) == 7);
    CHECK(t.poll(b).empty());
    // Ends of writes, data that nobody asked for and closed sockets don't wake the dispatch.
    t.del(b, fds[1], EV_READ);
    auto closed = t.open[fds[3]];
    t.close(fds[3]);
    t.open[fds[0]]->full = true;
    CHECK(lem_write(fds[0], "answer", 6) == 6);
    long wakes = fake::wakes;
    int times = 0;
    CHECK(t.wait(b, [&] {
        switch (times++) {
        case 0: t.open[fds[0]]->drained(); break;
        case 1: t.open[fds[1]]->send("request"); break;
        case 2: closed->reset(ECONNRESET); break;
        default: t.open[fds[2]]->send("request");
        }
        return true;
    }) == (events{{fds[2], EV_READ}}));
    CHECK(times == 4 && fake::wakes == wakes + 1);
}

struct counts { long dispatches = 0, waits = 0, reported = 0, adds = 0, closes = 0, writes = 0, read = 0; } total;
void random_calls(unsigned long seed, long steps)
{
    using fake::pick;
    fake::seed = seed;
    fake::rng.seed(seed);
    fake::mixed = true;
    test t;
    t.add_base();
    t.listen();
    auto some = [](auto &m) { return std::next(m.begin(), long(pick(unsigned(m.size())))); };
    auto some_events = [] {
        static const short bits[] = {EV_READ, EV_WRITE, EV_CLOSED};
        short e = 0;
        while (!e) for (short bit : bits) if (pick(2)) e |= bit;
        return e;
    };
    // The peers: also on the wires of closed descriptors.
    auto peer = [&] {
        if (t.wires.empty() || pick(8) == 0) {
            if (!t.listeners.empty()) t.dial(some(t.listeners)->first);
            return;
        }
        auto &w = *t.wires[pick(unsigned(t.wires.size()))];
        switch (pick(12)) {
        case 0: w.fin(); break;
        case 1: w.reset(pick(2) ? ECONNRESET : EPIPE); break;
        case 2: w.full = true; break;
        case 3: case 4: case 5: w.drained(); break;
        default:
            std::string s(1 + pick(9), 0);
            for (auto &c : s) c = char(w.sent++);
            w.send(s);
        }
    };
    for (fake::step = 0; fake::step < steps; ++fake::step) {
        auto &b = *t.bases[pick(unsigned(t.bases.size()))];
        // Any descriptor in use, a listener too.
        int fd = -1;
        if (unsigned n = unsigned(t.open.size() + t.listeners.size())) {
            unsigned i = pick(n);
            fd = i < t.open.size() ? std::next(t.open.begin(), i)->first
                                   : std::next(t.listeners.begin(), i - unsigned(t.open.size()))->first;
        }
        char buf[16];
        switch (unsigned op = pick(100)) {
        case 0 ... 24: peer(); break;
        case 25 ... 29: while (pick(4) && fake::one()); break;
        case 30 ... 34: if (!t.listeners.empty()) t.accept(some(t.listeners)->first); break;
        case 35 ... 46: if (fd >= 0) { t.add(b, fd, some_events()); ++total.adds; } break;
        case 47 ... 52: if (fd >= 0) t.del(b, fd, some_events()); break;
        case 53 ... 64:
            if (!t.open.empty()) {
                auto &[from, w] = *some(t.open);
                size_t room = 1 + pick(16), first = pick(unsigned(room) + 1);
                bool peek = !pick(6);
                iovec v[] = {{buf, first}, {buf + first, room - first}};
                ssize_t n = vector_io(from, v, 2, peek ? MSG_PEEK : 0, false);
                for (ssize_t i = 0; i < n; ++i) CHECK((unsigned char)buf[i] == (unsigned char)(w->taken + i));
                if (n <= 0 || peek) break;
                w->taken += (unsigned char)n;
                total.read += n;
                // A read that leaves room has left nothing.
                CHECK(size_t(n) == room || !current()->sockets[size_t(from)]->received.size());
            }
            break;
        case 65 ... 72:
            if (!t.open.empty() && lem_write(some(t.open)->first, "answer", 6) == 6) ++total.writes;
            break;
        case 73 ... 75:
            if (fd >= 0 && (t.open.count(fd) || pick(4) == 0)) { t.close(fd); ++total.closes; }
            if (t.listeners.empty()) t.listen();
            break;
        case 76:
            if (pick(3) == 0) {
                if (t.bases.size() > 1 && pick(2)) t.drop_base(pick(unsigned(t.bases.size())));
                else if (t.bases.size() < 3) t.add_base();
            }
            break;
        case 77: if (fd >= 0) { lem_socket_transfer *p; CHECK(lem_socket_release(fd, &p) == -1); } break;
        default:
            ++total.dispatches;
            if (op < 92) { total.reported += long(t.poll(b).size()); break; }
            int turns = 40;
            auto reactor = [&] { if (!turns--) return false; peer(); return true; };
            ++total.waits;
            if (op < 96) t.wait_limited(b, reactor);
            else total.reported += long(t.wait(b, reactor).size());
        }
    }
    fake::mixed = false;
}
}

int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    unsigned long seeds = argc > 1 ? strtoul(argv[1], nullptr, 0) : 200;
    for (bool deferred : {false, true}) {
        fake::deferred = deferred;
#define RUN(f) (f(), printf("%s%s: pass\n", #f, deferred ? " (deferred)" : ""))
        RUN(ready_before_added);
        RUN(interest_changed_while_ready);
        RUN(partial_read);
        if (!deferred) RUN(one_read_takes_every_segment);
        if (!deferred) RUN(end_and_error_after_data);
        RUN(end_and_error);
        RUN(write_finishes);
        RUN(close_while_listed);
        RUN(transfer_is_refused);
        RUN(several_bases);
#undef RUN
    }
    for (unsigned long seed = 1; seed <= seeds; ++seed) random_calls(seed, 3000);
    printf("random_calls: pass, %lu seeds, %ld dispatches, %ld of them waiting, %ld events, "
           "%ld adds, %ld closes, %ld writes, %ld bytes read\n", seeds, total.dispatches, total.waits,
           total.reported, total.adds, total.closes, total.writes, total.read);
    CHECK(total.reported && total.waits && total.closes && total.writes && total.read);
    fake::deferred = false;
    idle_connections_cost_nothing();
    printf("idle_connections_cost_nothing: pass\n");
}
