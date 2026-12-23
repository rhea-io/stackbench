#if defined(USE_SEASTAR)
#include "libevent_mux.h"
#include "stack_exec_seastar.h"
#include "backend.h"
#include "event2/event.h"
#include <seastar/core/condition-variable.hh>
#include <seastar/core/iostream.hh>
#include <seastar/core/reactor.hh>
#include <seastar/core/thread.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>
#include <algorithm>
#include <boost/intrusive/list.hpp>
#include <cerrno>
#include <climits>
#include <cstdarg>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <netinet/tcp.h>
#include <optional>
#include <sys/uio.h>
#include <unordered_map>
#include <vector>

namespace {
namespace ss = seastar;
constexpr size_t io_limit = 64 * 1024;
struct context;
struct handle;
struct native_base;
using list_hook = boost::intrusive::list_member_hook<
    boost::intrusive::link_mode<boost::intrusive::auto_unlink>>;
// One base's interest in one socket. Its end takes it off both lists.
struct interest {
    native_base *base;
    handle *socket;
    int fd;
    short events = 0;
    list_hook of_socket, of_ready;
    interest(native_base *b, handle *h, int f) : base(b), socket(h), fd(f) {}
};
template <list_hook interest::*hook>
using interest_list = boost::intrusive::list<interest,
    boost::intrusive::member_hook<interest, list_hook, hook>,
    boost::intrusive::constant_time_size<false>>;
struct handle {
    context *owner;
    sockaddr_in local{.sin_family = AF_INET};
    bool bound = false, reuseport = false, eof = false, closing = false;
    bool reading = false, writing = false, accepting = false;
    int error = 0;
    ss::connected_socket connection;
    ss::server_socket listener;
    std::optional<ss::input_stream<char>> input;
    std::optional<ss::data_sink> output;
    ss::temporary_buffer<char> received;
    std::optional<ss::accept_result> accepted;
    ss::future<> read_task = ss::make_ready_future<>();
    ss::future<> write_task = ss::make_ready_future<>();
    ss::future<> accept_task = ss::make_ready_future<>();
    interest_list<&interest::of_socket> interests; // At most one per base.
    explicit handle(context *w) : owner(w) {}
};
struct native_base {
    event_base *base;
    context *owner;
    std::unordered_map<int, interest> interests;
    // Holds every interest whose condition holds, and maybe others.
    interest_list<&interest::of_ready> ready;
};
struct context {
    int error = 0;
    std::vector<std::unique_ptr<handle>> sockets;
    std::vector<native_base *> bases;
    ss::condition_variable changed;
};
static char context_key;
context **context_slot()
{
    if (!stack_exec_seastar_current_worker()) return nullptr;
    return static_cast<context **>(stack_worker_local(&context_key, sizeof(context *)));
}
context *current()
{
    auto p = context_slot();
    return p ? *p : nullptr;
}
int fail(int error)
{
    if (auto w = current()) w->error = error;
    errno = error;
    return -1;
}
int exception_error() noexcept
{
    try { throw; }
    catch (const std::bad_alloc &) { return ENOMEM; }
    catch (const std::system_error &e) { return e.code().value() > 0 ? e.code().value() : EIO; }
    catch (...) { return EIO; }
}
handle *lookup(int fd)
{
    auto w = current();
    if (!w) { fail(EPERM); return nullptr; }
    if (fd < 0 || size_t(fd) >= w->sockets.size() || !w->sockets[fd] || w->sockets[fd]->closing) {
        fail(EBADF); return nullptr;
    }
    return w->sockets[fd].get();
}
handle *connection(int fd)
{
    auto h = lookup(fd);
    if (h && !h->connection) { fail(ENOTCONN); return nullptr; }
    return h;
}
int attach(std::unique_ptr<handle> h)
{
    auto w = h->owner;
    // ponytail: retain closed slots until process exit; bounded workloads only.
    // Reclamation needs a separate native lifetime contract before slot reuse.
    if (w->sockets.size() >= 65536) return fail(EMFILE);
    w->sockets.push_back(std::move(h));
    return int(w->sockets.size() - 1);
}
short readiness(const handle &h)
{
    short ready = 0;
    if (h.accepted || h.received.size() || h.eof) ready |= EV_READ;
    if (h.connection && !h.writing) ready |= EV_WRITE;
    if (h.eof) ready |= EV_CLOSED;
    if (h.error) ready |= EV_READ | EV_WRITE | EV_CLOSED;
    return ready;
}
bool list_ready(interest &i)
{
    if (!(readiness(*i.socket) & i.events)) return false;
    if (!i.of_ready.is_linked()) i.base->ready.push_back(i);
    return true;
}
// Follows every change that can make a condition true. A closed socket has no
// interests left, so its late completions list and wake nothing.
void announce(handle *h)
{
    bool wake = false;
    for (auto &i : h->interests) wake |= list_ready(i);
    if (wake) h->owner->changed.broadcast();
}
void read_start(handle *h)
{
    if (h->closing || h->reading || h->received.size() || h->eof || h->error) return;
    h->reading = true;
    h->read_task = h->input->read_up_to(io_limit).then_wrapped([h](auto result) noexcept {
        try {
            h->received = result.get();
            h->eof = h->received.empty();
        } catch (...) { h->error = exception_error(); }
        h->reading = false;
        announce(h);
    });
}
void accept_start(handle *h)
{
    if (h->closing || h->accepting || h->accepted || h->error) return;
    h->accepting = true;
    h->accept_task = ss::futurize_invoke([h] { return h->listener.accept(); })
        .then_wrapped([h](auto result) noexcept {
            try { h->accepted.emplace(result.get()); }
            catch (...) { h->error = exception_error(); }
            h->accepting = false;
            announce(h);
        });
}
int address_out(const sockaddr_in &a, sockaddr *addr, socklen_t *len)
{
    if (!addr || !len) return fail(EFAULT);
    memcpy(addr, &a, std::min<size_t>(*len, sizeof(a)));
    *len = sizeof(a);
    return 0;
}
native_base *owned_base(event_base *base)
{
    auto b = base ? static_cast<native_base *>(lem_seastar_base_state(base)) : nullptr;
    if (!b || !current() || b->owner != current()) { fail(EPERM); return nullptr; }
    return b;
}
int activate(native_base *b)
{
    int active = 0;
    // Those still ready stay listed; all are activated, so none can starve.
    for (auto p = b->ready.begin(); p != b->ready.end();) {
        auto &i = *p++;
        if (short ready = readiness(*i.socket) & i.events) {
            lem_seastar_activate(b->base, i.fd, ready);
            active = 1;
        } else i.of_ready.unlink();
    }
    return active;
}
}

extern "C" int lem_seastar_thread_init(void)
{
    try {
        auto slot = context_slot();
        if (!slot) return -EPERM;
        if (*slot) return -EBUSY;
        // Never silently run this adapter on Seastar's POSIX network stack.
        if (!ss::engine().net().has_per_core_namespace()) return -ENOTSUP;
        *slot = new context;
        return 0;
    } catch (...) { return -exception_error(); }
}
extern "C" int lem_seastar_thread_fini(void)
{
    auto w = current();
    if (!w) return 0; // Executor calls fini after failed/partial initialization too.
    while (!w->bases.empty()) lem_backend_dealloc(w->bases.back()->base);
    int error = 0;
    for (size_t i = 0; i < w->sockets.size(); ++i) {
        if (!w->sockets[i] || w->sockets[i]->closing) continue;
        if (lem_close(int(i)) && !error) error = lem_errno();
    }
    // Callbacks capture handle::owner, not executor worker-local storage.
    // Detach that storage but retain the context and sockets until process exit.
    *context_slot() = nullptr;
    return -error;
}
extern "C" int lem_errno(void) { auto w = current(); return w ? w->error : errno; }
extern "C" int lem_socket(int domain, int type, int protocol)
{
    try {
        auto w = current();
        if (!w) return fail(EPERM);
        if (domain != AF_INET) return fail(EAFNOSUPPORT);
        if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTOTYPE);
        if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
        return attach(std::make_unique<handle>(w));
    } catch (...) { return fail(exception_error()); }
}
extern "C" int lem_bind(int fd, const sockaddr *addr, socklen_t len) try
{
    auto h = lookup(fd);
    if (!h) return -1;
    if (!addr) return fail(EFAULT);
    if (len != sizeof(sockaddr_in)) return fail(EINVAL);
    if (h->bound || h->connection || h->listener) return fail(EINVAL);
    sockaddr_in a;
    memcpy(&a, addr, sizeof(a));
    if (a.sin_family != AF_INET) return fail(EAFNOSUPPORT);
    if (!a.sin_port) return fail(EOPNOTSUPP); // No native ephemeral-listener allocation.
    if (a.sin_addr.s_addr != INADDR_ANY) {
        bool configured = false;
        for (const auto &interface : ss::engine().net().network_interfaces())
            for (const auto &ip : interface.addresses())
                if (ip.is_ipv4() && static_cast<in_addr>(ip).s_addr == a.sin_addr.s_addr)
                    configured = true;
        // Validate once at bind: native TCP listens on its configured interface.
        if (!configured) return fail(EADDRNOTAVAIL);
    }
    for (auto &other : h->owner->sockets)
        if (other && !other->closing && other.get() != h && other->bound && other->local.sin_port == a.sin_port)
            return fail(EADDRINUSE);
    h->local = a;
    h->bound = true;
    return 0;
} catch (...) { return fail(exception_error()); }
extern "C" int lem_listen(int fd, int backlog)
{
    try {
        auto h = lookup(fd);
        if (!h) return -1;
        if (!h->bound || backlog <= 0) return fail(EINVAL);
        if (h->connection || h->listener) return fail(EOPNOTSUPP);
        ss::listen_options options;
        options.listen_backlog = backlog;
        h->listener = ss::listen(ss::socket_address(h->local), options);
        accept_start(h);
        return 0;
    } catch (...) { return fail(exception_error()); }
}
extern "C" int lem_listen_postprocess(int fd)
{
    auto h = lookup(fd);
    return !h ? -1 : h->listener ? 0 : fail(EINVAL);
}
extern "C" int lem_accept(int fd, sockaddr *addr, socklen_t *len)
{
    try {
        auto h = lookup(fd);
        if (!h) return -1;
        if (!h->listener) return fail(EINVAL);
        if (addr && !len) return fail(EFAULT);
        if (!h->accepted) return fail(h->error ? h->error : EAGAIN);
        auto c = std::make_unique<handle>(h->owner);
        auto p = c.get();
        int accepted_fd = attach(std::move(c));
        if (accepted_fd < 0) return -1;
        try {
            p->connection = std::move(h->accepted->connection);
            p->input.emplace(p->connection.input());
            // The native sink takes ownership synchronously, before write returns.
            p->output.emplace(p->connection.output().detach());
            if (addr) address_out(h->accepted->remote_address.as_posix_sockaddr_in(), addr, len);
            h->accepted.reset();
            read_start(p);
            accept_start(h);
        } catch (...) {
            int error = exception_error();
            h->accepted.reset();
            lem_close(accepted_fd);
            accept_start(h);
            return fail(error);
        }
        return accepted_fd;
    } catch (...) { return fail(exception_error()); }
}
extern "C" int lem_close(int fd)
{
    auto h = lookup(fd);
    if (!h) return -1;
    h->closing = true;
    for (auto b : h->owner->bases) b->interests.erase(fd);
    int error = 0;
    auto finish = [&error](auto fn) {
        try { fn(); } catch (...) { if (!error) error = exception_error(); }
    };
    if (h->listener) finish([h] {
        h->listener.abort_accept();
        // The native queue continuation borrows the listener until accept completes.
        h->accept_task.get();
        h->listener = {};
    });
    if (h->connection) {
        finish([h] { h->connection.shutdown_input(); });
        finish([h] { h->connection.shutdown_output(); });
    }
    // lookup rejects a second close. Never close streams too: upstream close
    // can replace the ACK promise on repeated FIN initiation. Retain futures,
    // accepted results and all callback targets; no peer-dependent joins.
    // The process must end before reactor teardown.
    return error ? fail(error) : 0;
}
extern "C" int lem_getsockname(int fd, sockaddr *addr, socklen_t *len)
{
    auto h = lookup(fd);
    if (!h) return -1;
    auto a = h->connection ? h->connection.local_address().as_posix_sockaddr_in() :
        h->listener ? h->listener.local_address().as_posix_sockaddr_in() : h->local;
    return address_out(a, addr, len);
}
extern "C" int lem_getpeername(int fd, sockaddr *addr, socklen_t *len)
{
    auto h = connection(fd);
    return h ? address_out(h->connection.remote_address().as_posix_sockaddr_in(), addr, len) : -1;
}
extern "C" int lem_fcntl(int fd, int cmd, ...)
{
    if (!lookup(fd)) return -1;
    if (cmd == F_GETFL) return O_RDWR | O_NONBLOCK;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap;
    va_start(ap, cmd);
    int value = va_arg(ap, int);
    va_end(ap);
    if (cmd == F_SETFD) return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    return (value & O_NONBLOCK) && !(value & ~(O_NONBLOCK | O_RDWR)) ? 0 : fail(EOPNOTSUPP);
}
extern "C" int lem_getsockopt(int fd, int level, int option, void *value, socklen_t *len)
{
    auto h = lookup(fd);
    if (!h) return -1;
    if (!value || !len) return fail(EFAULT);
    if (level == SOL_SOCKET && option == SO_LINGER) {
        if (*len < sizeof(linger)) return fail(EINVAL);
        linger v{.l_onoff = 0, .l_linger = 0};
        memcpy(value, &v, sizeof(v)); *len = sizeof(v); return 0;
    }
    if (*len < sizeof(int)) return fail(EINVAL);
    int v;
    if (level == IPPROTO_TCP && option == TCP_NODELAY) v = 1;
    else if (level == SOL_SOCKET) switch (option) {
    case SO_ERROR: v = h->error; break;
    case SO_TYPE: v = SOCK_STREAM; break;
    case SO_DOMAIN: v = AF_INET; break;
    case SO_PROTOCOL: v = IPPROTO_TCP; break;
    case SO_ACCEPTCONN: v = bool(h->listener); break;
    case SO_REUSEPORT: v = h->reuseport; break;
    case SO_RCVLOWAT: v = 1; break;
    default: return fail(ENOPROTOOPT);
    } else return fail(ENOPROTOOPT);
    memcpy(value, &v, sizeof(v)); *len = sizeof(v);
    return 0;
}
extern "C" int lem_setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    auto h = lookup(fd);
    if (!h) return -1;
    if (!value) return fail(EFAULT);
    if (level == SOL_SOCKET && option == SO_LINGER) {
        if (len != sizeof(linger)) return fail(EINVAL);
        linger v;
        memcpy(&v, value, sizeof(v));
        if (v.l_onoff) return fail(EOPNOTSUPP);
        return 0;
    }
    if (!(level == SOL_SOCKET && (option == SO_REUSEPORT || option == SO_RCVLOWAT)) &&
        !(level == IPPROTO_TCP && option == TCP_NODELAY)) return fail(ENOPROTOOPT);
    if (len != sizeof(int)) return fail(EINVAL);
    int v;
    memcpy(&v, value, sizeof(v));
    if (level == IPPROTO_TCP || option == SO_RCVLOWAT) return v == 1 ? 0 : fail(EOPNOTSUPP);
    if (h->bound || h->connection || h->listener) return fail(EOPNOTSUPP);
    h->reuseport = !!v;
    return 0;
}
namespace {
ssize_t vector_io(int fd, const iovec *iov, size_t count, int flags, bool write)
{
    try {
        auto h = connection(fd);
        if (!h) return -1;
        if (flags & ~(MSG_DONTWAIT | (write ? MSG_NOSIGNAL : MSG_PEEK))) return fail(EOPNOTSUPP);
        if (count > IOV_MAX) return fail(EINVAL);
        if (count && !iov) return fail(EFAULT);
        size_t total = 0;
        for (size_t i = 0; i < count; ++i) {
            if (iov[i].iov_len && !iov[i].iov_base) return fail(EFAULT);
            if (iov[i].iov_len > size_t(SSIZE_MAX) - total) return fail(EINVAL);
            total += iov[i].iov_len;
        }
        if (!total) return 0;
        if (write) {
            if (h->error) return fail(h->error);
            if (h->writing) return fail(EAGAIN);
            size_t n = std::min(total, io_limit), offset = 0;
            ss::temporary_buffer<char> owned(n);
            for (size_t i = 0; i < count && offset < n; ++i) {
                size_t part = std::min(iov[i].iov_len, n - offset);
                if (part) memcpy(owned.get_write() + offset, iov[i].iov_base, part);
                offset += part;
            }
            // Copy before returning: callers can immediately reuse/free all iov buffers.
            // Only one <=64KiB capacity wait is outstanding; native TCP owns the bytes.
            h->writing = true;
            h->write_task = h->output->put(std::move(owned)).then_wrapped([h](auto result) noexcept {
                try { result.get(); } catch (...) { if (!h->closing) h->error = exception_error(); }
                h->writing = false;
                announce(h);
            });
            return ssize_t(n);
        }
        if (!h->received.size()) {
            if (h->error) return fail(h->error);
            return h->eof ? 0 : fail(EAGAIN);
        }
        // Take every segment that is there: read_start refills received inline
        // when the native stack has the next one. An end or error it meets stays
        // for the next call. A peek consumes nothing, so it sees one segment.
        size_t done = 0, i = 0, at = 0;
        do {
            size_t n = std::min(total - done, h->received.size());
            for (size_t offset = 0; offset < n;) {
                size_t part = std::min(iov[i].iov_len - at, n - offset);
                if (part) memcpy(static_cast<char *>(iov[i].iov_base) + at, h->received.get() + offset, part);
                offset += part;
                if ((at += part) == iov[i].iov_len) { ++i; at = 0; }
            }
            done += n;
            if (flags & MSG_PEEK) break;
            h->received.trim_front(n);
            read_start(h);
        } while (done < total && h->received.size());
        return ssize_t(done);
    } catch (...) { return fail(exception_error()); }
}
}
extern "C" ssize_t lem_read(int fd, void *buf, size_t len)
{ iovec iov{buf, len}; return vector_io(fd, &iov, 1, 0, false); }
extern "C" ssize_t lem_write(int fd, const void *buf, size_t len)
{ iovec iov{const_cast<void *>(buf), len}; return vector_io(fd, &iov, 1, 0, true); }
extern "C" ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags, sockaddr *addr, socklen_t *addrlen)
{
    auto h = connection(fd);
    if (!h) return -1;
    if (addr && !addrlen) return fail(EFAULT);
    iovec iov{buf, len};
    auto ret = vector_io(fd, &iov, 1, flags, false);
    if (ret >= 0 && addr) address_out(h->connection.remote_address().as_posix_sockaddr_in(), addr, addrlen);
    return ret;
}
extern "C" ssize_t lem_sendmsg(int fd, const msghdr *msg, int flags)
{
    if (!connection(fd)) return -1;
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen || msg->msg_controllen) return fail(EOPNOTSUPP);
    return vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, true);
}
extern "C" int lem_socket_release(int fd, lem_socket_transfer **out)
{
    if (!out) return fail(EFAULT);
    *out = nullptr;
    if (!lookup(fd)) return -1;
    return fail(EOPNOTSUPP); // Native connections and their buffers cannot migrate shards.
}
extern "C" int lem_socket_acquire(lem_socket_transfer *) { return fail(EOPNOTSUPP); }
extern "C" int lem_socket_discard(lem_socket_transfer *) { return fail(EOPNOTSUPP); }
extern "C" void *lem_backend_init(event_base *base)
{
    try {
        auto w = current();
        if (!w) { fail(EPERM); return nullptr; }
        auto b = std::make_unique<native_base>();
        b->base = base; b->owner = w;
        w->bases.push_back(b.get());
        return b.release();
    } catch (...) { fail(exception_error()); return nullptr; }
}
extern "C" int lem_backend_add(event_base *base, int fd, short, short events, void *)
{
    try {
        auto b = owned_base(base);
        auto h = b ? lookup(fd) : nullptr;
        if (!h) return -1;
        if (events & ~(EV_READ | EV_WRITE | EV_CLOSED)) return fail(EOPNOTSUPP);
        auto [p, added] = b->interests.try_emplace(fd, b, h, fd);
        if (added) h->interests.push_back(p->second);
        p->second.events |= events;
        list_ready(p->second); // Nothing announces a condition that already holds.
        return 0;
    } catch (...) { return fail(exception_error()); }
}
extern "C" int lem_backend_del(event_base *base, int fd, short, short events, void *)
{
    auto b = owned_base(base);
    if (!b) return -1;
    auto i = b->interests.find(fd);
    if (i != b->interests.end() && !(i->second.events &= ~events)) b->interests.erase(i);
    return 0;
}
extern "C" int lem_backend_dispatch(event_base *base, timeval *timeout)
{
    try {
        auto b = owned_base(base);
        if (!b) return -1;
        using clock = ss::timer<>::clock;
        auto deadline = clock::time_point::max();
        if (timeout) {
            if (timeout->tv_sec < 0 || timeout->tv_usec < 0 || timeout->tv_usec >= 1000000)
                return fail(EINVAL);
            auto max = std::chrono::duration_cast<std::chrono::seconds>(deadline - clock::now()).count();
            if (timeout->tv_sec >= max) return fail(EINVAL);
            deadline = clock::now() + std::chrono::seconds(timeout->tv_sec) +
                std::chrono::microseconds(timeout->tv_usec);
        }
        // Bases are NOLOCK. Even an always-writable socket must let the reactor run.
        ss::thread::yield();
        while (!activate(b)) {
            if (timeout && clock::now() >= deadline) break;
            // Owner-local callbacks cannot interleave between activate and wait registration.
            try {
                if (timeout) b->owner->changed.wait(deadline).get();
                else b->owner->changed.wait().get();
            } catch (const ss::condition_variable_timed_out &) { break; }
        }
        return 0;
    } catch (...) { return fail(exception_error()); }
}
extern "C" void lem_backend_dealloc(event_base *base)
{
    if (!base || !lem_seastar_base_state(base)) return;
    auto b = owned_base(base);
    if (!b) return;
    auto &bases = b->owner->bases;
    bases.erase(std::find(bases.begin(), bases.end(), b));
    lem_seastar_base_clear(base);
    delete b;
}
extern "C" int lem_backend_listener(event_base *base, int fd, stack_worker *worker)
{
    if (!owned_base(base)) return -lem_errno();
    return stack_worker_listen_epoll(worker, fd, -1);
}
#endif
