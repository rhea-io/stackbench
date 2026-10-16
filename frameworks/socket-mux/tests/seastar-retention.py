#!/usr/bin/env python3
"""Offline source contract for both independent Seastar adapters (no native link)."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]


def body(source, signature):
    start = source.index("{", source.index(signature))
    depth = 1
    end = start + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


for adapter, prefix, table, access, fini in (
    ("socket-mux", "mux", "slots", ".", "mux_seastar_worker_fini"),
    ("libevent-mux", "lem", "sockets", "->", "lem_seastar_thread_fini"),
):
    source = (ROOT / f"frameworks/{adapter}/src/seastar.cc").read_text()
    source = re.sub(r"//[^\n]*", "", source)
    assert not re.search(r"(?:\.|->)abort\s*\(", source), adapter
    assert "abort_on_close" not in source, adapter
    lookup = body(source, "lookup(int fd)")
    assert f"w{access}{table}[fd]->closing" in lookup and "EBADF" in lookup
    close = body(source, f"{prefix}_close(int fd)")
    assert "lookup(fd)" in close and "erase(fd)" in close
    native_close = body(source, "close_handle(handle& h)") if prefix == "mux" else close
    assert native_close.index(f"h{access}closing = true") < native_close.index("shutdown_output()")
    assert native_close.count("shutdown_input()") == native_close.count("shutdown_output()") == 1
    assert "abort_accept()" in native_close
    # Only the canceled local accept may be joined and its listener released.
    join = "drain(h.accept_done);" if prefix == "mux" else "h->accept_task.get();"
    release = "h.listener.reset();" if prefix == "mux" else "h->listener = {};"
    assert native_close.index("abort_accept()") < native_close.index(join) < native_close.index(release)
    # Closed slots keep native streams, pending results, other futures and owners.
    for block in (native_close, close, body(source, f"{fini}(void)")):
        block = block.replace(join, "").replace(release, "")
        assert not re.search(r"\b(?:delete|drain)\b|\.reset\(|\.get\(|->close\(", block), adapter
    bind = body(source, f"{prefix}_bind(int fd")
    assert ("!p->closing" if prefix == "mux" else "!other->closing") in bind
    assert f"!w{access}{table}" in body(source, f"{fini}(void)")
    assert "->closing) continue" in body(source, f"{fini}(void)")
    assert "slot() = nullptr" in body(source, f"{fini}(void)")
    allocate = body(source, "allocate(bool epoll)" if prefix == "mux" else "attach(std::unique_ptr<handle> h)")
    assert ".size() >= 65536" in allocate and "EMFILE" in allocate
    assert ".push_back(std::move(h))" in allocate  # Never reuse a retained fd.
    options = body(source, f"{prefix}_setsockopt(int fd")
    assert re.search(r"if \(v.l_onoff\) (?:return fail|reject)\(EOPNOTSUPP\)", options)
    assert "accepted.emplace" in body(source, "accept_start(")  # Late accepts remain owned.
    if prefix == "mux":
        for block in (native_close, body(source, "mux_shutdown(int fd")):
            assert "!h.write_shutdown" in block and "!h.read_shutdown" in block
            assert block.index("h.write_shutdown = true") < block.index("shutdown_output()")
        assert "h.dial->shutdown()" not in source
        assert "if (h.closing) h.connection.emplace(std::move(c));" in source
    print(f"{adapter}: closed-fd rejection, single close, bounded retention, late results, linger: PASS")

native = ROOT / "stacks/seastar"
for path in ("include/seastar/net/api.hh", "include/seastar/net/stack.hh", "src/net/stack.cc"):
    assert not re.search(r"\babort\s*\(", (native / path).read_text()), path
assert "abort_connection" not in (native / "include/seastar/net/tcp.hh").read_text()
impl = (native / "src/net/native-stack-impl.hh").read_text()
assert "_conn->abort()" not in impl
assert "_listener(proto.listen(port, opt.listen_backlog))" in impl
print("Native connected-socket abort extension absent; backlog forwarding retained: PASS")
