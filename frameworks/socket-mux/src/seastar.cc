#include "socket_mux.h"
#include "mux_trace.h"
#include <stack_exec.h>
#include <stack_exec_seastar.h>

#include <seastar/core/condition-variable.hh>
#include <seastar/core/reactor.hh>
#include <seastar/core/thread.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>
#ifdef SEASTAR_RX_DIAG
#include <seastar/net/rx_diag.hh>
#endif
#include <algorithm>
#include <climits>
#include <cstdarg>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <netinet/tcp.h>
#include <optional>
#include <system_error>
#include <sys/uio.h>
#include <unordered_map>
#include <vector>

namespace ss = seastar;
namespace {
struct owner;
struct epoll_watch {
    int epfd;
    int fd;
    epoll_event event;
    epoll_watch* ready_prev = nullptr;
    epoll_watch* ready_next = nullptr;
    bool queued = false;
};
struct handle {
    // Cleared before retirement; closed callbacks never access worker storage.
    owner* worker;
    bool epoll = false, bound = false, reuseport = false;
    bool connecting = false, reading = false, accepting = false, writing = false;
    bool eof = false, read_shutdown = false, write_shutdown = false, closing = false;
    int error = 0, socket_error = 0;
    ss::socket_address local = ss::make_ipv4_address(0, 0);
    std::optional<ss::socket> dial;
    std::optional<ss::server_socket> listener;
    std::optional<ss::connected_socket> connection;
    std::optional<ss::data_source> source;
    std::optional<ss::data_sink> sink;
    ss::temporary_buffer<char> received;
    std::optional<ss::accept_result> accepted;
    std::optional<ss::future<>> connect_done, read_done, accept_done, write_done;
    std::unordered_map<int, std::unique_ptr<epoll_watch>> registrations;
    epoll_watch* ready_head = nullptr;
    epoll_watch* ready_tail = nullptr;
    std::optional<ss::condition_variable> changed;
    std::vector<epoll_watch*> watches;
    explicit handle(owner& w) : worker(&w) {}
};
struct owner {
    std::vector<std::unique_ptr<handle>> slots;
    std::vector<int> free_slots;
#ifdef MUX_LATENCY_TRACE
    mux_trace_worker* trace = nullptr;
#endif
#ifdef SEASTAR_RX_DIAG
    // What the thread does between two polls of the card's ring: the
    // application's own code, its reads and writes, or the reactor.
    ss::net::rx_diag& diag = ss::net::rx_diag::local();
#endif
};
static const char owner_key = 0;
static bool native_configured = false;
// The native TCP's send queue space (tcp.hh, _snd.max_queue_space).
constexpr size_t native_send_queue_space = 212992;

int fail(int error) noexcept {
    if (int* slot = stack_worker_errno_location()) *slot = error;
    errno = error;
    return -1;
}
[[noreturn]] void reject(int error) { throw std::system_error(error, std::generic_category()); }
int exception_error() noexcept {
    try { throw; }
    catch (const std::system_error& e) { return e.code().value(); }
    catch (const std::bad_alloc&) { return ENOMEM; }
    catch (...) { return EIO; }
}
#define API_CATCH catch (...) { return fail(exception_error()); }
owner*& owner_slot() {
    if (!stack_exec_seastar_current_worker()) reject(EPERM);
    auto p = static_cast<owner**>(stack_worker_local(&owner_key, sizeof(owner*)));
    if (!p) reject(ENOMEM);
    return *p;
}
owner& current() {
    auto p = owner_slot();
    if (!p) reject(EPERM);
    return *p;
}
handle& lookup(int fd) {
    auto& w = current();
    if (fd < 0 || size_t(fd) >= w.slots.size() || !w.slots[fd] || w.slots[fd]->closing) reject(EBADF);
    return *w.slots[fd];
}
handle& socket_handle(int fd) {
    auto& h = lookup(fd);
    if (h.epoll) reject(ENOTSOCK);
    return h;
}
handle& connection(int fd) {
    auto& h = socket_handle(fd);
    if (!h.connection) reject(ENOTCONN);
    return h;
}
int allocate(bool epoll) {
    auto& w = current();
    auto h = std::make_unique<handle>(w);
    h->epoll = epoll;
    if (epoll) h->changed.emplace();
    if (!w.free_slots.empty()) {
        int fd = w.free_slots.back();
        w.free_slots.pop_back();
        w.slots[fd] = std::move(h);
        return fd;
    }
    if (w.slots.size() >= 65536) reject(EMFILE);
    // Reserve before publishing a new descriptor so close never needs to allocate.
    if (w.free_slots.capacity() < w.slots.size() + 1)
        w.free_slots.reserve(std::max(w.slots.size() + 1, w.free_slots.capacity() * 2));
    w.slots.push_back(std::move(h));
    return int(w.slots.size() - 1);
}
unsigned readiness(const handle& h) noexcept {
    unsigned mask = 0;
    if (h.received.size() || h.accepted || h.eof || h.read_shutdown) mask |= EPOLLIN;
    if (h.eof || h.read_shutdown) mask |= EPOLLRDHUP;
    if (h.connection && h.sink && !h.connecting && !h.writing && !h.write_shutdown && !h.error) mask |= EPOLLOUT;
    if (h.error) mask |= EPOLLERR | EPOLLHUP;
    return mask;
}
void ready_unlink(handle& ep, epoll_watch& w) noexcept {
    if (!w.queued) return;
    if (w.ready_prev) w.ready_prev->ready_next = w.ready_next;
    else ep.ready_head = w.ready_next;
    if (w.ready_next) w.ready_next->ready_prev = w.ready_prev;
    else ep.ready_tail = w.ready_prev;
    w.ready_prev = w.ready_next = nullptr;
    w.queued = false;
}
void ready_append(handle& ep, epoll_watch& w) noexcept {
    if (w.queued) return;
    w.ready_prev = ep.ready_tail;
    w.ready_next = nullptr;
    if (ep.ready_tail) ep.ready_tail->ready_next = &w;
    else ep.ready_head = &w;
    ep.ready_tail = &w;
    w.queued = true;
}
void detach_watch(handle& h, epoll_watch* pw) noexcept {
    for (size_t i = 0; i < h.watches.size(); ++i) {
        if (h.watches[i] == pw) {
            h.watches[i] = h.watches.back();
            h.watches.pop_back();
            return;
        }
    }
}
void sync_watch(handle& ep, epoll_watch& w, const handle& h, bool signal) noexcept {
    unsigned mask = readiness(h) & (w.event.events | EPOLLERR | EPOLLHUP);
    if (mask) {
        if (!w.queued) {
            ready_append(ep, w);
            if (signal) ep.changed->signal();
        }
    } else {
        ready_unlink(ep, w);
    }
}
void sync_epoll(handle& h, bool signal = true) noexcept {
    if (!h.worker || h.closing) return;
    auto& slots = h.worker->slots;
    for (epoll_watch* pw : h.watches) sync_watch(*slots[pw->epfd], *pw, h, signal);
}
void failed(handle& h, int error) noexcept {
    h.error = h.socket_error = error;
    sync_epoll(h);
}
void receive_start(handle& h) {
    if (h.reading || h.received.size() || h.eof || h.read_shutdown || h.closing || h.error) return;
    h.reading = true;
    h.read_done = h.source->get().then_wrapped([&h](ss::future<ss::temporary_buffer<char>> f) {
        h.reading = false;
        try {
            auto received = f.get();
            if (!h.read_shutdown && !h.closing) {
                h.received = std::move(received);
                h.eof = !h.received.size();
            }
        } catch (...) { if (!h.read_shutdown && !h.closing) failed(h, exception_error()); }
        sync_epoll(h);
    });
}
void connected(handle& h, ss::connected_socket c) {
    h.connection.emplace(std::move(c));
    h.local = h.connection->local_address();
    // Detach unused streams: source retains packet fragments, sink takes ownership
    // synchronously. No stream buffering, periodic flush, or borrowed caller memory.
    h.source.emplace(h.connection->input().detach());
    h.sink.emplace(h.connection->output().detach());
    receive_start(h);
    sync_epoll(h);
}
void accept_start(handle& h) {
    if (h.accepting || h.accepted || h.closing || h.error) return;
    h.accepting = true;
    h.accept_done = h.listener->accept().then_wrapped([&h](ss::future<ss::accept_result> f) {
        h.accepting = false;
        try { h.accepted.emplace(f.get()); }
        catch (...) { if (!h.closing) failed(h, exception_error()); }
        sync_epoll(h);
    });
}
void drain(std::optional<ss::future<>>& f) {
    if (f) {
        auto done = std::move(*f);
        f.reset();
        done.get();
    }
}
void retire(std::unique_ptr<handle> h) noexcept {
    // Each continuation owns this closed handle until all earlier borrowers
    // (including native source::get and sink put-debug cleanup) have returned.
    // Moving the future out first also permits inline-ready continuations.
    // An incomplete native future retains only its own handle, independently
    // of the reusable descriptor and the worker owner's lifetime.
    h->worker = nullptr;
    for (auto pending : {&h->accept_done, &h->read_done, &h->write_done, &h->connect_done}) {
        if (!*pending) continue;
        auto done = std::move(**pending);
        pending->reset();
        if (done.available()) {
            try { done.get(); } catch (...) {}
        } else {
            (void)std::move(done).then_wrapped([h = std::move(h)](ss::future<> f) mutable noexcept {
                try { f.get(); } catch (...) {}
                retire(std::move(h));
            });
            return;
        }
    }
    // All adapter borrowers have returned. Native fail_connect enters CLOSED
    // before delivering failure, and pending native address callbacks own their
    // TCB separately. Both successful and failed wrappers can now be destroyed;
    // native TCP's idempotent output close also permits destruction before ACKs.
}
int close_handle(handle& h) {
    h.closing = true;
    int error = 0;
    auto finish = [&error](auto fn) {
        try { fn(); } catch (...) { if (!error) error = exception_error(); }
    };
    if (h.listener) finish([&h] {
        h.listener->abort_accept();
        // The native queue continuation borrows the listener until accept completes.
        drain(h.accept_done);
        h.listener.reset();
    });
    if (h.connection) {
        if (!h.read_shutdown) {
            h.read_shutdown = true;
            finish([&h] { h.connection->shutdown_input(); });
        }
        if (!h.write_shutdown) {
            h.write_shutdown = true;
            finish([&h] { h.connection->shutdown_output(); });
        }
    }
    // Never join peer-dependent reads, puts or connects. Retirement keeps their
    // borrowed objects alive until each native operation delivers its result.
    return error;
}
ss::socket_address address_in(const sockaddr* addr, socklen_t len) {
    if (!addr) reject(EFAULT);
    if (len != sizeof(sockaddr_in)) reject(EINVAL);
    sockaddr_in in;
    std::memcpy(&in, addr, sizeof(in));
    if (in.sin_family != AF_INET) reject(EAFNOSUPPORT);
    return ss::socket_address(in);
}
int address_out(const ss::socket_address& a, sockaddr* addr, socklen_t* len) {
    if (!addr || !len) reject(EFAULT);
    std::memcpy(addr, &a.as_posix_sockaddr(), std::min(*len, a.length()));
    *len = a.length();
    return 0;
}
ssize_t vector_io(int fd, const iovec* iov, size_t count, int flags, bool write) {
    auto& h = connection(fd);
    if (flags & ~(MSG_DONTWAIT | (write ? MSG_NOSIGNAL : MSG_PEEK))) reject(EOPNOTSUPP);
    if (count > IOV_MAX) reject(EINVAL);
    if (count && !iov) reject(EFAULT);
    size_t total = 0;
    for (size_t i = 0; i < count; ++i) {
        if (iov[i].iov_len && !iov[i].iov_base) reject(EFAULT);
        if (iov[i].iov_len > size_t(SSIZE_MAX) - total) reject(EINVAL);
        total += iov[i].iov_len;
    }
    if (!total) return 0;
#ifdef SEASTAR_RX_DIAG
    using diag_scope = ss::net::rx_diag_scope;
    auto& diag = h.worker->diag;
    diag_scope diag_call(diag, write ? ss::net::rx_diag::write : ss::net::rx_diag::read);
#endif
#ifdef MUX_LATENCY_TRACE
    mux_trace_worker* tw = h.worker ? h.worker->trace : nullptr;
    uint64_t t_enter = (tw && (write || !(flags & MSG_PEEK))) ? mux_trace_rdtsc() : 0;
#endif
    if (write) {
        if (h.error) reject(h.error);
        if (!h.sink || h.write_shutdown) reject(EPIPE);
        if (h.writing) {
            // The put completes only in the reactor: run it once.
#ifdef SEASTAR_RX_DIAG
            diag_scope diag_yield(diag, ss::net::rx_diag::reactor);
#endif
            ss::thread::yield();
            if (h.error) reject(h.error);
            if (h.writing) return fail(EAGAIN);
        }
        // One owned copy per socket, bounded by the native send queue's space
        // (tcp.hh, _snd.max_queue_space): a write of one NVMe/TCP PDU (header
        // and 128 KiB of data) is one native put, so TCP segments it whole.
        // Future completion restores OUT.
        total = std::min(total, native_send_queue_space);
        ss::temporary_buffer<char> buffer(total);
        size_t offset = 0;
        for (size_t i = 0; i < count && offset < total; ++i) {
            size_t n = std::min(iov[i].iov_len, total - offset);
            if (n) std::memcpy(buffer.get_write() + offset, iov[i].iov_base, n);
            offset += n;
        }
        h.writing = true;
        sync_epoll(h, false);
        h.write_done = h.sink->put(std::move(buffer)).then_wrapped([&h](ss::future<> f) {
            h.writing = false;
            try { f.get(); }
            catch (...) {
                int error = exception_error();
                if (!h.closing && !(h.write_shutdown && error == ESHUTDOWN)) failed(h, error);
            }
            sync_epoll(h);
        });
        if (h.error) reject(h.error);
#ifdef SEASTAR_RX_DIAG
        diag.wrote(total);
#endif
#ifdef MUX_LATENCY_TRACE
        if (tw && total > 0) mux_trace_on_send(tw, fd, static_cast<ssize_t>(total), t_enter);
#endif
        return total;
    }
    if (!h.received.size()) {
        if (h.read_shutdown || h.eof) return 0;
        if (h.error) reject(h.error);
        receive_start(h);
        if (!h.received.size()) {
            if (h.eof) return 0;
            if (h.error) reject(h.error);
            return fail(EAGAIN);
        }
    }
    // Take every fragment the source already holds: receive_start refills
    // received inline from a ready native future. A peek consumes nothing, so
    // it sees only the first fragment.
    size_t done = 0, i = 0, at = 0;
    do {
        size_t limit = std::min(total - done, h.received.size());
        for (size_t offset = 0; offset < limit; ) {
            size_t n = std::min(iov[i].iov_len - at, limit - offset);
            if (n) std::memcpy(static_cast<char*>(iov[i].iov_base) + at, h.received.get() + offset, n);
            offset += n;
            if ((at += n) == iov[i].iov_len) { ++i; at = 0; }
        }
        done += limit;
        if (flags & MSG_PEEK) return done;
        h.received.trim_front(limit);
        receive_start(h);
    } while (done < total && h.received.size());
    sync_epoll(h, false);
#ifdef SEASTAR_RX_DIAG
    diag.did_read(done);
#endif
#ifdef MUX_LATENCY_TRACE
    if (tw && done > 0) mux_trace_on_recv(tw, fd, static_cast<ssize_t>(done), t_enter);
#endif
    return done;
}
} // namespace

extern "C" {
int mux_seastar_error(int error) { return fail(error); }
int mux_errno(void) {
    int* slot = stack_worker_errno_location();
    return slot ? *slot : errno;
}
int mux_init(mux_initializer* init) {
    if (native_configured) return fail(EALREADY);
    if (!init || init->argc < 0 || (init->argc && !init->argv)) return fail(EINVAL);
    // POSIX also reports per-core namespaces when SO_REUSEPORT works. Require
    // an explicit native selection in the exact argv the executor will run.
    int selections = 0;
    for (int i = 0; i < init->argc; ++i) {
        if (!init->argv[i] || !std::strcmp(init->argv[i], "--")) return fail(EINVAL);
        const char* value = nullptr;
        if (!std::strcmp(init->argv[i], "--network-stack")) {
            if (++i == init->argc || !init->argv[i]) return fail(EINVAL);
            value = init->argv[i];
        } else if (!std::strncmp(init->argv[i], "--network-stack=", 16)) {
            value = init->argv[i] + 16;
        }
        if (value && (std::strcmp(value, "native") || ++selections != 1))
            return fail(EPROTONOSUPPORT);
    }
    if (selections != 1) return fail(EPROTONOSUPPORT);
    // The executor copies/parses backend argv and starts app_template itself.
    native_configured = true;
    mux_backend = MUX_BACKEND_SEASTAR;
    return 0;
}
int mux_thread_init(seastar_thread_initializer* init) try {
    if (!init) return -EINVAL;
    if (!native_configured || !stack_exec_seastar_current_worker()) return -EPERM;
    if (init->index != ss::this_shard_id()) return -EINVAL;
    if (!ss::engine().net().has_per_core_namespace()) return -EPROTONOSUPPORT;
    auto& p = owner_slot();
    if (p) return -EBUSY;
    p = new owner;
#ifdef MUX_LATENCY_TRACE
    p->trace = mux_trace_worker_init(static_cast<uint32_t>(init->index), "seastar");
#endif
    return 0;
} catch (...) { return -exception_error(); }
int mux_seastar_worker_fini(void) try {
    auto p = owner_slot();
    if (!p) return 0;
#ifdef SEASTAR_RX_DIAG
    ss::net::rx_diag::report();
#endif
    auto& w = *p;
    int error = 0;
    for (size_t fd = 0; fd < w.slots.size(); ++fd) {
        if (!w.slots[fd] || w.slots[fd]->closing) continue;
        if (mux_close(int(fd)) && !error) error = mux_errno();
    }
#ifdef MUX_LATENCY_TRACE
    mux_trace_worker_fini(w.trace);
    w.trace = nullptr;
#endif
    // mux_close transfers every pending handle to a native future continuation
    // and clears its worker pointer. None can access this owner or worker-local
    // storage after fini, even if a peer never releases a send-capacity waiter.
    owner_slot() = nullptr;
    delete p;
    return error ? fail(error) : 0;
} API_CATCH
int mux_fini(void) { return 0; }
int mux_sync(void) try {
#ifdef SEASTAR_RX_DIAG
    ss::net::rx_diag_scope diag(current().diag, ss::net::rx_diag::reactor, ss::net::rx_diag::app);
#endif
    current(); ss::thread::yield(); return 0;
} API_CATCH
int mux_getcpu_index(void) try { current(); return int(ss::this_shard_id()); } API_CATCH
int mux_getcpu(void) try { current(); return sched_getcpu(); } API_CATCH
int mux_setport_affinity(int, int) { return fail(EOPNOTSUPP); }
int mux_epoll_timeout(int timeout) { return timeout; }
int mux_listen_postprocess(int fd) try {
    if (!socket_handle(fd).listener) reject(EINVAL);
    return 0;
} API_CATCH
int mux_listen_epoll_postprocess(int fd, int epfd, seastar_thread_initializer*) try {
    if (!lookup(epfd).epoll) reject(EINVAL);
    return mux_listen_postprocess(fd);
} API_CATCH
int mux_socket(int domain, int type, int protocol) try {
    if (domain != AF_INET) reject(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) reject(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) reject(EPROTONOSUPPORT);
    return allocate(false);
} API_CATCH
int mux_close(int fd) try {
    auto& h = lookup(fd);
    auto& w = current();
    if (h.epoll) {
        for (auto& [sfd, pw] : h.registrations) {
            ready_unlink(h, *pw);
            detach_watch(*w.slots[sfd], &*pw);
        }
        h.registrations.clear();
        h.ready_head = h.ready_tail = nullptr;
    } else {
        for (epoll_watch* pw : h.watches) {
            auto& ep = *w.slots[pw->epfd];
            ready_unlink(ep, *pw);
            ep.registrations.erase(fd);
        }
        h.watches.clear();
    }
    auto closed = std::move(w.slots[fd]);
    w.free_slots.push_back(fd);
#ifdef MUX_LATENCY_TRACE
    if (w.trace) mux_trace_on_close(w.trace, fd);
#endif
    int error = close_handle(*closed);
    retire(std::move(closed));
    return error ? fail(error) : 0;
} API_CATCH
int mux_bind(int fd, const sockaddr* addr, socklen_t len) try {
    auto& h = socket_handle(fd);
    if (h.bound || h.dial || h.connection || h.listener) reject(EINVAL);
    auto a = address_in(addr, len);
    if (!a.port()) reject(EOPNOTSUPP);
    // Native TCP binds a port, not an IP filter. Its one configured local IPv4
    // address is equivalent to ANY; reject other addresses on this cold path.
    if (a.as_posix_sockaddr_in().sin_addr.s_addr != INADDR_ANY) {
        bool local = false;
        for (const auto& interface : ss::engine().net().network_interfaces())
            for (const auto& address : interface.addresses())
                if (address.is_ipv4() && address == a.addr()) local = true;
        if (!local) reject(EADDRNOTAVAIL);
    }
    for (const auto& p : current().slots)
        if (p && !p->closing && p->bound && p->local.port() == a.port()) reject(EADDRINUSE);
    h.local = a;
    h.bound = true;
#ifdef MUX_LATENCY_TRACE
    auto& w = current();
    if (w.trace) mux_trace_on_bind(w.trace, fd, &h.local.as_posix_sockaddr(), h.local.length());
#endif
    return 0;
} API_CATCH
int mux_listen(int fd, int backlog) try {
    auto& h = socket_handle(fd);
    if (backlog <= 0) reject(EINVAL);
    if (!h.bound || h.listener || h.dial || h.connection) reject(EINVAL);
    ss::listen_options options;
    options.listen_backlog = backlog;
    h.listener.emplace(ss::engine().net().listen(h.local, options));
    accept_start(h);
    return 0;
} API_CATCH
int mux_connect(int fd, const sockaddr* addr, socklen_t len) try {
    auto& h = socket_handle(fd);
    if (h.connecting) reject(EALREADY);
    if (h.connection) reject(EISCONN);
    if (h.error) reject(h.error);
    if (h.bound || h.listener || h.dial) reject(EOPNOTSUPP);
    auto a = address_in(addr, len);
    if (!a.port() || a.as_posix_sockaddr_in().sin_addr.s_addr == INADDR_ANY) reject(EINVAL);
    h.dial.emplace(ss::engine().net().socket());
    h.connecting = true;
    sync_epoll(h, false);
    h.connect_done = h.dial->connect(a).then_wrapped([&h](ss::future<ss::connected_socket> f) {
        h.connecting = false;
        try {
            auto c = f.get();
            if (h.closing) h.connection.emplace(std::move(c));
            else connected(h, std::move(c));
        } catch (...) { if (!h.closing) failed(h, exception_error()); }
        sync_epoll(h);
    });
    if (h.error) reject(h.error);
    return h.connecting ? fail(EINPROGRESS) : 0;
} API_CATCH
int mux_accept(int fd, sockaddr* addr, socklen_t* len) try {
    auto& h = socket_handle(fd);
    if (!h.listener) reject(EINVAL);
    if (addr && !len) reject(EFAULT);
    if (!h.accepted) {
        if (h.error) reject(h.error);
        return fail(EAGAIN);
    }
    int child = allocate(false);
    try {
        auto& c = lookup(child);
        connected(c, std::move(h.accepted->connection));
        if (addr) address_out(h.accepted->remote_address, addr, len);
#ifdef MUX_LATENCY_TRACE
        auto& w = current();
        if (w.trace) {
            const auto& peer = h.accepted->remote_address;
            const auto& local = c.local;
            mux_trace_on_accept(w.trace, fd, child,
                                &peer.as_posix_sockaddr(), peer.length(),
                                &local.as_posix_sockaddr(), local.length());
        }
#endif
        h.accepted.reset();
        accept_start(h);
        sync_epoll(h, false);
    } catch (...) {
        h.accepted.reset();
        mux_close(child);
        accept_start(h);
        sync_epoll(h, false);
        throw;
    }
    return child;
} API_CATCH
int mux_shutdown(int fd, int how) try {
    auto& h = connection(fd);
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) reject(EINVAL);
    if (how != SHUT_RD && !h.write_shutdown) {
        // Issue FIN only once, including a later mux_close. Retain the put
        // future: upstream close does not cancel its capacity waiter.
        h.write_shutdown = true;
        h.connection->shutdown_output();
    }
    if (how != SHUT_WR && !h.read_shutdown) {
        h.read_shutdown = true;
        h.connection->shutdown_input();
        h.received = {};
    }
    sync_epoll(h);
    return 0;
} API_CATCH
int mux_getsockname(int fd, sockaddr* addr, socklen_t* len) try {
    return address_out(socket_handle(fd).local, addr, len);
} API_CATCH
int mux_remote_getsockname(int core, int fd, sockaddr* addr, socklen_t* len) try {
    current();
    if (core != int(ss::this_shard_id())) reject(EOPNOTSUPP);
    return mux_getsockname(fd, addr, len);
} API_CATCH
int mux_getpeername(int fd, sockaddr* addr, socklen_t* len) try {
    return address_out(connection(fd).connection->remote_address(), addr, len);
} API_CATCH
int mux_fcntl(int fd, int cmd, ...) try {
    lookup(fd);
    if (cmd == F_GETFL) return O_RDWR | O_NONBLOCK;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) reject(EOPNOTSUPP);
    va_list ap;
    va_start(ap, cmd);
    int value = va_arg(ap, int);
    va_end(ap);
    if (cmd == F_SETFD) return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    return (value & O_NONBLOCK) && !(value & ~(O_RDWR | O_NONBLOCK)) ? 0 : fail(EOPNOTSUPP);
} API_CATCH
int mux_getsockopt(int fd, int level, int option, void* value, socklen_t* len) try {
    auto& h = socket_handle(fd);
    if (!value || !len) reject(EFAULT);
    if (level == SOL_SOCKET && option == SO_LINGER) {
        if (*len < sizeof(linger)) reject(EINVAL);
        linger v{0, 0};
        std::memcpy(value, &v, sizeof(v));
        *len = sizeof(v);
        return 0;
    }
    if (*len < sizeof(int)) reject(EINVAL);
    int v;
    if (level == IPPROTO_TCP && option == TCP_NODELAY) v = 1;
    else if (level == SOL_SOCKET) switch (option) {
    case SO_TYPE: v = SOCK_STREAM; break;
    case SO_DOMAIN: v = AF_INET; break;
    case SO_PROTOCOL: v = IPPROTO_TCP; break;
    case SO_ACCEPTCONN: v = h.listener.has_value(); break;
    case SO_REUSEPORT: v = h.reuseport; break;
    case SO_RCVLOWAT: v = 1; break;
    case SO_ERROR: v = h.socket_error; h.socket_error = 0; break;
    default: reject(ENOPROTOOPT);
    } else reject(ENOPROTOOPT);
    std::memcpy(value, &v, sizeof(v));
    *len = sizeof(v);
    return 0;
} API_CATCH
int mux_setsockopt(int fd, int level, int option, const void* value, socklen_t len) try {
    auto& h = socket_handle(fd);
    if (level == SOL_SOCKET && option == SO_LINGER) {
        if (!value) reject(EFAULT);
        if (len != sizeof(linger)) reject(EINVAL);
        linger v;
        std::memcpy(&v, value, sizeof(v));
        if (v.l_onoff) reject(EOPNOTSUPP);
        return 0;
    }
    if (!(level == SOL_SOCKET && (option == SO_REUSEPORT || option == SO_RCVLOWAT)) &&
        !(level == IPPROTO_TCP && option == TCP_NODELAY)) reject(ENOPROTOOPT);
    if (!value) reject(EFAULT);
    if (len != sizeof(int)) reject(EINVAL);
    int v;
    std::memcpy(&v, value, sizeof(v));
    // Native TCP always transmits without Nagle. Other options are not implemented.
    if (level == IPPROTO_TCP || option == SO_RCVLOWAT) return v == 1 ? 0 : fail(EOPNOTSUPP);
    if (h.bound || h.listener || h.dial || h.connection) reject(EINVAL);
    if (v != 1) reject(EOPNOTSUPP);
    h.reuseport = true; // Independent shard namespaces, not same-shard load balancing.
    return 0;
} API_CATCH
int mux_socket_process_error(int fd) try {
    auto& h = socket_handle(fd);
    return h.error ? fail(h.error) : h.connecting ? fail(EINPROGRESS) : 0;
} API_CATCH
ssize_t mux_readv(int fd, const iovec* iov, int n) try { return vector_io(fd, iov, n, 0, false); } API_CATCH
ssize_t mux_writev(int fd, const iovec* iov, int n) try { return vector_io(fd, iov, n, 0, true); } API_CATCH
ssize_t mux_recv(int fd, void* buf, size_t len, int flags) try {
    iovec v{buf, len}; return vector_io(fd, &v, 1, flags, false);
} API_CATCH
ssize_t mux_send(int fd, const void* buf, size_t len, int flags) try {
    iovec v{const_cast<void*>(buf), len}; return vector_io(fd, &v, 1, flags, true);
} API_CATCH
ssize_t mux_read(int fd, void* buf, size_t len) { return mux_recv(fd, buf, len, 0); }
ssize_t mux_write(int fd, const void* buf, size_t len) { return mux_send(fd, buf, len, 0); }
ssize_t mux_recvfrom(int fd, void* buf, size_t len, int flags, sockaddr* addr, socklen_t* addrlen) try {
    auto& h = connection(fd);
    if (addr && !addrlen) reject(EFAULT);
    auto n = mux_recv(fd, buf, len, flags);
    if (n >= 0 && addr) address_out(h.connection->remote_address(), addr, addrlen);
    return n;
} API_CATCH
ssize_t mux_sendto(int fd, const void* buf, size_t len, int flags, const sockaddr* addr, socklen_t addrlen) {
    if (addr || addrlen) return fail(EOPNOTSUPP);
    return mux_send(fd, buf, len, flags);
}
ssize_t mux_recvmsg(int fd, msghdr* msg, int flags) try {
    auto& h = connection(fd);
    if (!msg) reject(EFAULT);
    if (msg->msg_controllen) reject(EOPNOTSUPP);
    auto n = vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, false);
    if (msg->msg_name) address_out(h.connection->remote_address(), static_cast<sockaddr*>(msg->msg_name), &msg->msg_namelen);
    else msg->msg_namelen = 0;
    msg->msg_flags = 0;
    msg->msg_controllen = 0;
    return n;
} API_CATCH
ssize_t mux_sendmsg(int fd, const msghdr* msg, int flags) try {
    if (!msg) reject(EFAULT);
    if (msg->msg_name || msg->msg_namelen || msg->msg_controllen) reject(EOPNOTSUPP);
    return vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, true);
} API_CATCH
int mux_epoll_create1(int flags) try {
    if (flags & ~EPOLL_CLOEXEC) reject(EINVAL);
    return allocate(true);
} API_CATCH
int mux_epoll_create(int size) { return size > 0 ? mux_epoll_create1(0) : fail(EINVAL); }
int mux_epoll_ctl(int epfd, int op, int fd, epoll_event* event) try {
    auto& e = lookup(epfd);
    auto& h = socket_handle(fd);
    if (!e.epoll) reject(EINVAL);
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) reject(EINVAL);
    if (op != EPOLL_CTL_DEL) {
        if (!event) reject(EFAULT);
        if (event->events & ~(EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) reject(EOPNOTSUPP);
    }
    auto p = e.registrations.find(fd);
    if (op == EPOLL_CTL_ADD) {
        if (p != e.registrations.end()) reject(EEXIST);
        auto watch = std::make_unique<epoll_watch>(epoll_watch{epfd, fd, *event});
        epoll_watch* pw = watch.get();
        h.watches.reserve(h.watches.size() + 1);
        e.registrations.emplace(fd, std::move(watch));
        h.watches.push_back(pw);
        sync_watch(e, *pw, h, true);
    } else {
        if (p == e.registrations.end()) reject(ENOENT);
        epoll_watch* pw = p->second.get();
        if (op == EPOLL_CTL_DEL) {
            ready_unlink(e, *pw);
            detach_watch(h, pw);
            e.registrations.erase(p);
        } else {
            pw->event = *event;
            sync_watch(e, *pw, h, true);
        }
    }
    return 0;
} API_CATCH
int mux_epoll_wait(int epfd, epoll_event* events, int maxevents, int timeout) try {
    auto& e = lookup(epfd);
    if (!e.epoll || maxevents <= 0 || timeout < -1) reject(EINVAL);
    if (!events) reject(EFAULT);
    auto& w = current();
    auto deadline = ss::steady_clock_type::now() + std::chrono::milliseconds(std::max(timeout, 0));
    // Even continuously-ready application workers must service native TCP/timers.
    // A zero-timeout caller (SPDK's poller) re-queues this thread every pass, so a
    // bare yield leaves the reactor polling only on task-quota preemption; request
    // one poll first, as check_for_io_immediately does.
    if (!timeout) ss::engine().force_poll();
#ifdef SEASTAR_RX_DIAG
    ss::net::rx_diag_scope diag(w.diag, ss::net::rx_diag::reactor, ss::net::rx_diag::app);
#endif
    ss::thread::yield();
    for (;;) {
        int n = 0;
        epoll_watch* last = e.ready_tail;
        while (e.ready_head && n < maxevents) {
            epoll_watch* pw = e.ready_head;
            ready_unlink(e, *pw);
            auto& s = w.slots[pw->fd];
            if (s && !s->closing) {
                unsigned mask = readiness(*s) & (pw->event.events | EPOLLERR | EPOLLHUP);
                if (mask) {
                    events[n] = pw->event;
                    events[n++].events = mask;
                    ready_append(e, *pw);
                }
            }
            if (pw == last) break;
        }
        if (n || !timeout || (timeout > 0 && ss::steady_clock_type::now() >= deadline)) {
#ifdef MUX_LATENCY_TRACE
            if (w.trace) {
                if (!timeout)
                    mux_trace_on_epoll_poll_ret(w.trace, n);
                else if (n > 0)
                    mux_trace_on_epoll_ret(w.trace, n);
            }
#endif
            return n;
        }
#ifdef MUX_LATENCY_TRACE
        if (w.trace)
            mux_trace_idle_enter(w.trace);
#endif
        try {
            if (timeout < 0) e.changed->wait().get();
            else e.changed->wait(deadline).get();
        } catch (const ss::condition_variable_timed_out&) {
#ifdef MUX_LATENCY_TRACE
            if (w.trace)
                mux_trace_idle_exit(w.trace);
#endif
            return 0;
        } catch (...) {
#ifdef MUX_LATENCY_TRACE
            if (w.trace)
                mux_trace_idle_exit(w.trace);
#endif
            throw;
        }
#ifdef MUX_LATENCY_TRACE
        if (w.trace)
            mux_trace_idle_exit(w.trace);
#endif
    }
} API_CATCH
} // extern C
