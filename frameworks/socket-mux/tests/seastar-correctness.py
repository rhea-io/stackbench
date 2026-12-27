#!/usr/bin/env python3
"""Compile the actual Seastar adapters against deterministic C++ doubles.

Deferred completions exercise native borrows, slot reuse and worker teardown;
these tests do not establish native scheduling or real TCP/hardware behavior.
"""
from pathlib import Path
import os
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]


def body(source, signature):
    start = source.index("{", source.index(signature))
    end, depth = start + 1, 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


TCP = (ROOT / "stacks/seastar/include/seastar/net/tcp.hh").read_text()
COMMON = r'''
#include <cassert>
#include <cerrno>
#include <cstring>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>
#include <netinet/in.h>
int fail(int e) { errno = e; return -1; }
[[noreturn]] void reject(int e) { throw std::system_error(e, std::generic_category()); }
int exception_error() { try { throw; } catch (const std::system_error& e) {
    return e.code().value(); } catch (...) { return EIO; } }
'''
ADAPTER = r'''
struct registry { std::map<int, void*> _listening; } ports;
struct native_listener {
    registry& _tcp = ports;
    int _port;
    bool aborted = false, joined = false, throw_abort = false;
    explicit native_listener(int port) : _port(port) {
        if (!ports._listening.emplace(port, this).second) reject(EADDRINUSE);
    }
    ~native_listener() NATIVE_DESTRUCTOR
};
struct task {
    std::function<void()> completion;
    void get() { if (completion) { auto f = std::move(completion); f(); } }
};
namespace ss {
struct ip { bool is_ipv4() const { return true; }
    operator in_addr() const { return {}; }
    bool operator==(const ip&) const { return true; } };
struct socket_address {
    sockaddr_in a{};
    socket_address() = default;
    socket_address(sockaddr_in x) : a(x) {}
    int port() const { return a.sin_port; }
    const sockaddr_in& as_posix_sockaddr_in() const { return a; }
    ip addr() const { return {}; }
};
struct server_socket {
    std::unique_ptr<native_listener> p;
    explicit operator bool() const { return bool(p); }
    void abort_accept() { if (p->throw_abort) reject(ENOMEM); p->aborted = true; }
};
struct listen_options { int listen_backlog = 0; };
server_socket listen(socket_address a, listen_options) {
    return {std::make_unique<native_listener>(a.port())};
}
struct interface { std::vector<ip> addresses() const { return {}; } };
struct network {
    std::vector<interface> network_interfaces() { return {}; }
    server_socket listen(socket_address a, listen_options o) { return ss::listen(a, o); }
};
struct reactor { network net() { return {}; } };
reactor engine() { return {}; }
}
struct conn {
    bool active = false;
    explicit operator bool() const { return active; }
    void shutdown_input() { reject(EIO); }
    void shutdown_output() { reject(EPIPE); }
};
struct base { std::map<int, int> interests; };
struct context;
struct handle {
    context* owner;
    bool bound = false, closing = false, read_shutdown = false, write_shutdown = false;
    bool dial = false;
    LOCAL local{};
    LISTENER listener;
    CONNECTION connection;
    std::optional<int> accepted;
    task accept_task, read_task, write_task, connect_task;
    std::optional<task> accept_done;
};
struct context {
    std::vector<std::unique_ptr<handle>> sockets;
    std::vector<base*> bases;
} w;
context& current() { return w; }
handle* lookup(int fd) {
    if (w.sockets.at(fd)->closing) { fail(EBADF); return nullptr; }
    return w.sockets[fd].get();
}
handle& socket_handle(int fd) { auto h = lookup(fd); if (!h) reject(EBADF); return *h; }
ss::socket_address address_in(const sockaddr* a, socklen_t) {
    return ss::socket_address(*reinterpret_cast<const sockaddr_in*>(a));
}
void drain(std::optional<task>& f) { if (f) { f->get(); f.reset(); } }
void start(handle& h, native_listener* listener) {
    // Emulate a delayed native queue continuation, then the adapter completion.
    task t{[&h, listener] {
        assert(ports._listening.at(listener->_port) == listener);
        assert(listener->aborted);
        listener->joined = true;
        // A successful accept already in flight is not discarded by close.
        h.accepted = 42;
    }};
    SET_TASK
}
ACCEPT_START
BIND
LISTEN
CLOSE
int add() {
    auto h = std::make_unique<handle>(); h->owner = &w;
    w.sockets.push_back(std::move(h)); return int(w.sockets.size()) - 1;
}
int main() {
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(1234);
    auto bind = [&](int fd) { try { return bind_socket(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)); }
        catch (...) { return fail(exception_error()); } };
    int x = add(), y = add();
    assert(bind(x) == 0); assert(bind(y) == -1 && errno == EADDRINUSE);
    assert(close_socket(x) == 0); assert(bind(y) == 0); // bind/close/rebind
    assert(listen_socket(y, 8) == 0);
    assert(ports._listening.size() == 1);
    // These must never be joined by close.
    for (auto t : {&w.sockets[y]->read_task, &w.sockets[y]->write_task,
                   &w.sockets[y]->connect_task}) t->completion = [] { assert(false); };
    assert(close_socket(y) == 0);
    assert(w.sockets[y]->accepted == 42);
    assert(ports._listening.empty());
    int z = add(); assert(bind(z) == 0); assert(listen_socket(z, 8) == 0);
    assert(close_socket(z) == 0); // listen/close/relisten, same native port
    int e = add(); assert(bind(e) == 0); assert(listen_socket(e, 8) == 0);
    auto& h = *w.sockets[e];
    NATIVE_PTR->throw_abort = true;
    assert(close_socket(e) == -1 && errno == ENOMEM);
    assert(ports._listening.size() == 1); // Failed cancellation cannot free a borrowed queue.
    NATIVE_PTR->throw_abort = false;
    assert(close_native(h) == 0); // Harness-only retry to release the test fixture.
    assert(ports._listening.empty());
    int c = add(); ACTIVATE_CONNECTION
    assert(close_socket(c) == -1 && errno == EIO); // First shutdown error survives.
}
'''


def adapter_test(adapter):
    source = (ROOT / f"frameworks/{adapter}/src/seastar.cc").read_text()
    mux = adapter == "socket-mux"
    prefix = "mux" if mux else "lem"
    bind = body(source, f"{prefix}_bind(int fd")
    listen = body(source, f"{prefix}_listen(int fd")
    # Keep native bind/listen/close bodies; use the fixture's common slot name.
    bind = bind.replace("current().slots", "current().sockets")
    close = body(source, "close_handle(handle& h)" if mux else "lem_close(int fd)")
    if mux:
        close_decl = "int close_native(handle& h) " + close
        close_decl += "\nint close_socket(int fd) { return close_native(*w.sockets[fd]); }"
        # Production mux_close translates close_handle's positive errno.
        close_decl = close_decl.replace("return close_native(*w.sockets[fd]);",
            "int e = close_native(*w.sockets[fd]); return e ? fail(e) : 0;")
    else:
        close_decl = "int close_socket(int fd) " + close
        close_decl += "\nint close_native(handle& h) { h.closing = false; return close_socket(int(w.sockets.size()) - 1); }"
    replacements = {
        "NATIVE_DESTRUCTOR": body(TCP, "~listener()"),
        "LOCAL": "ss::socket_address" if mux else "sockaddr_in",
        "LISTENER": "std::optional<ss::server_socket>" if mux else "ss::server_socket",
        "CONNECTION": "std::optional<conn>" if mux else "conn",
        "SET_TASK": "h.accept_done = std::move(t);" if mux else "h.accept_task = std::move(t);",
        "ACCEPT_START": "void accept_start(handle& h) { start(h, h.listener->p.get()); }" if mux
            else "void accept_start(handle* h) { start(*h, h->listener.p.get()); }",
        "BIND": "int bind_socket(int fd, const sockaddr* addr, socklen_t len) " + bind,
        "LISTEN": "int listen_socket(int fd, int backlog) " + listen,
        "CLOSE": close_decl,
        "NATIVE_PTR": "h.listener->p" if mux else "h.listener.p",
        "ACTIVATE_CONNECTION": "w.sockets[c]->connection.emplace();" if mux else "w.sockets[c]->connection.active = true;",
    }
    code = re.sub(r"\b(?:" + "|".join(replacements) + r")\b",
                  lambda match: replacements[match.group()], ADAPTER)
    return COMMON + code


def main():
    tests = Path(__file__).resolve().parent
    source = (ROOT / "frameworks/socket-mux/src/seastar.cc").read_text()
    # Compile the complete adapter, including its real handle/owner definitions.
    # Only native/executor includes are supplied by the deferred API fixture.
    source = re.sub(r"^#include <(?:seastar/[^>]+|stack_exec(?:_seastar)?\.h)>\n", "", source, flags=re.M)
    lifecycle = ((tests / "seastar-deferred.hh").read_text() + source
                 + (tests / "seastar-lifecycle.cc").read_text())
    cases = [(a, adapter_test(a)) for a in ("socket-mux", "libevent-mux")] + [("socket-mux-lifecycle", lifecycle)]
    with tempfile.TemporaryDirectory(prefix="seastar-correctness-") as temp:
        for name, code in cases:
            path = Path(temp) / f"{name}.cc"
            path.write_text(code)
            binary = path.with_suffix("")
            print(f"{name}: compiling extracted source", flush=True)
            subprocess.run(shlex.split(os.environ.get("CXX", "c++")) + ["-std=c++20", "-Wall", "-Wextra",
                            "-Wno-unused-parameter", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                            "-DUSE_SEASTAR", "-DSEASTAR_ASSERT=assert", "-I", str(tests.parent / "src/include"),
                            "-I", str(tests.parent / "src"),  # the adapter's "mux_trace.h"
                            "-g", str(path), "-o", str(binary)], check=True)
            print(f"{name}: running ASan/UBSan checks", flush=True)
            subprocess.run([str(binary)], check=True)
            print(f"{name}: extracted-code behavioral tests PASS")


if __name__ == "__main__":
    main()
