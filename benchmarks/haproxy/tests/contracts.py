#!/usr/bin/env python3
"""Contract tests of HAProxy running as socket-mux network owners.

    contracts.py ownership <haproxy linked with tests/owner_double.c> [case...]
        AC-6 cases (all, or the named ones) against the real patched
        HAProxy on the hermetic socket-mux test double, with lifecycle cases
        the real executors cannot show here: owners started at once as on
        Seastar, Seastar's shard count, exit() returning from the controller
        entry, the fin-for-reset notice in quiet mode. SIMULATION: the
        double is not a network engine and these results are not evidence
        for any real backend.
    contracts.py smoke <haproxy socket-mux linux variant>
        Real traffic through the Linux socket-mux backend over loopback.
    contracts.py h2 <haproxy socket-mux linux variant> <stock haproxy>
        HTTP/2 is not supported: an HTTP/2 preface sent to an HTTP/1
        frontend of the socket-mux variant never reaches mux_h2, while stock
        HAProxy (the control) upgrades the same connection.
    contracts.py reject <haproxy socket-mux linux variant>
        AC-8: every rejected configuration family fails before traffic.
    contracts.py owners <haproxy with SOCKET_MUX_MAX_OWNERS=1> <rule text>
        AC-5: the F-Stack and Demikernel network-owner limit. TEST BUILD: the
        Linux variant compiled with their limit, since neither can run here;
        the fstack and demikernel variants' builds check that they carry the
        same rule. The build reports that the rejection returns from the
        controller entry to the executor, which runs F-Stack's global fini
        there.
    contracts.py cores <haproxy with NET_MUX_TEST_MTCP_CORES=N> <rule text> <N>
        AC-5: one owner per mTCP core. TEST BUILD: the Linux variant
        compiled with the rule for a simulated mTCP configuration of N
        cores, since mTCP cannot run here; the mtcp variant's build checks
        that it carries the same rule. Other owner counts are rejected before
        any owner starts; N owners serve real loopback traffic.
    contracts.py reservation <haproxy with NET_MUX_TEST_FD_LIMIT=INT_MAX>
        TEST BUILD: the Linux variant whose owners reserve their descriptor
        tables for INT_MAX values, as gVisor's do; real loopback traffic.

Everything runs on 127.0.0.1 with bounded waits.
"""

import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

WAIT = 10.0


class Failure(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Failure(msg)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(pred, what, timeout=WAIT):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = pred()
        if value:
            return value
        time.sleep(0.02)
    raise Failure("timed out waiting for " + what)


def connect(port, timeout=WAIT):
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        check(chunk, "connection closed after %d of %d bytes" % (len(data), size))
        data += chunk
    return data


def recv_eof(sock):
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return data
        data += chunk


def closed_by_peer(sock):
    """True once the peer closed (EOF or reset), False on timeout."""
    try:
        return sock.recv(65536) == b""
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False


class Upstream:
    """Loopback upstream servers, one thread per connection.

    echo:   echoes everything; on end of input sends <EOF-SEEN> and closes.
    http:   HTTP/1.1 keep-alive server answering 'echo:<path>'.
    silent: reads and never answers.
    stalled: never reads nor answers.
    """

    def __init__(self, kind):
        self.kind = kind
        self.eofs = 0
        self.accepted = 0
        self.lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                self.accepted += 1
            threading.Thread(target=getattr(self, "_" + self.kind), args=(conn,), daemon=True).start()

    def _echo(self, conn):
        with conn:
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        with self.lock:
                            self.eofs += 1
                        conn.sendall(b"<EOF-SEEN>")
                        return
                    conn.sendall(data)
            except OSError:
                return

    def _silent(self, conn):
        with conn:
            try:
                while conn.recv(65536):
                    pass
            except OSError:
                return

    def _stalled(self, conn):
        time.sleep(30)
        conn.close()

    def _http(self, conn):
        buf = b""
        with conn:
            try:
                while True:
                    while b"\r\n\r\n" not in buf:
                        data = conn.recv(65536)
                        if not data:
                            return
                        buf += data
                    head, buf = buf.split(b"\r\n\r\n", 1)
                    lines = head.split(b"\r\n")
                    path = lines[0].split(b" ")[1]
                    length = 0
                    for line in lines[1:]:
                        name, _, value = line.partition(b":")
                        if name.strip().lower() == b"content-length":
                            length = int(value)
                    while len(buf) < length:
                        data = conn.recv(65536)
                        if not data:
                            return
                        buf += data
                    buf = buf[length:]
                    body = b"echo:" + path
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
            except OSError:
                return


def http_get(sock, path, close=False):
    sock.sendall(b"GET %s HTTP/1.1\r\nHost: t\r\n%s\r\n" % (path, b"Connection: close\r\n" if close else b""))
    return read_http_response(sock)


def read_http_response(sock):
    buf = b""
    while b"\r\n\r\n" not in buf:
        data = sock.recv(65536)
        check(data, "connection closed before the response headers")
        buf += data
    head, body = buf.split(b"\r\n\r\n", 1)
    status = int(head.split(b" ")[1])
    match = re.search(rb"(?i)content-length:\s*(\d+)", head)
    check(match, "response without content-length: %r" % head)
    length = int(match.group(1))
    while len(body) < length:
        data = sock.recv(65536)
        check(data, "connection closed in the response body")
        body += data
    return status, body[:length]


class HAProxy:
    def __init__(self, binary, workdir, name, config, env=None, args=(), nofile=None):
        self.binary = binary
        self.dir = workdir
        self.cfg = os.path.join(workdir, name + ".cfg")
        self.trace_path = os.path.join(workdir, name + ".trace")
        self.log_path = os.path.join(workdir, name + ".log")
        with open(self.cfg, "w") as f:
            f.write(config)
        self.env = dict(os.environ, HAPTEST_TRACE=self.trace_path, **(env or {}))
        self.args = list(args)
        self.nofile = nofile
        self.proc = None

    def start(self):
        self.log = open(self.log_path, "w")
        argv = [self.binary, "-f", self.cfg] + self.args
        if self.nofile:
            # HAProxy only raises the soft limit: start below its 'ulimit-n'
            argv = ["sh", "-c", 'ulimit -Sn %d && exec "$0" "$@"' % self.nofile] + argv
        self.proc = subprocess.Popen(argv, env=self.env,
                                     stdout=self.log, stderr=subprocess.STDOUT, cwd=self.dir)
        return self

    def trace(self):
        try:
            with open(self.trace_path) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def output(self):
        with open(self.log_path) as f:
            return f.read()

    def has(self, line):
        return line in self.trace()

    def wait_trace(self, line, timeout=WAIT):
        wait_for(lambda: self.has(line) or self.dead(), "trace line %r" % line, timeout)
        check(self.has(line), "HAProxy exited before %r:\n%s" % (line, self.output()))

    def dead(self):
        return self.proc.poll() is not None

    def wait_owners(self, count):
        for owner in range(count):
            self.wait_trace("ready owner=%d listeners=1" % owner)

    def wait_ports(self, ports):
        def ready():
            check(not self.dead(), "HAProxy exited at startup:\n" + self.output())
            for port in ports:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                except OSError:
                    return False
            return True
        wait_for(ready, "listeners on %s" % ports)

    def stop(self, sig=signal.SIGTERM, timeout=WAIT):
        if not self.dead():
            self.proc.send_signal(sig)
        try:
            code = self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise Failure("HAProxy did not stop within %ss:\n%s" % (timeout, self.output()))
        self.log.close()
        return code

    def wait_exit(self, timeout=WAIT):
        try:
            code = self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            raise Failure("HAProxy did not exit within %ss" % timeout)
        self.log.close()
        return code

    def kill(self):
        if self.proc and not self.dead():
            self.proc.kill()
            self.proc.wait()


# ---------------------------------------------------------------------------
# AC-6 against the test double (simulation)
# ---------------------------------------------------------------------------

def owners_config(frontends, backends, global_extra="", mode="tcp"):
    """Two owners, each with its own frontends (pinned with 'thread')."""
    text = """global
    nbthread 2
    maxconn 200
    ulimit-n 4096
    hard-stop-after 5s
%s
defaults
    mode %s
    timeout connect 2s
    timeout client 10s
    timeout server 10s
""" % (global_extra, mode)
    for name, (owner, port, backend, extra) in frontends.items():
        text += "frontend %s\n    bind 127.0.0.1:%d thread %d\n    default_backend %s\n%s\n" % (
            name, port, owner + 1, backend, extra)
    for name, (port, extra) in backends.items():
        text += "backend %s\n%s    server s1 127.0.0.1:%d\n" % (name, extra, port)
    return text


class OwnershipSuite:
    """Each case runs the real patched HAProxy on the socket-mux double. Owner
    handles start at 64 for both owners: epoll 64, listener 65, first client
    connection 66, first server connection 67. The controller holds the
    native canary socketpair at 66/67."""

    N = 66

    def __init__(self, binary, workdir):
        self.binary = binary
        self.dir = workdir

    def run(self, name, config, env=None, args=()):
        # the owners' descriptor tables cover the double's handle range only
        # (TEST OVERRIDE of net_fd_range()); the simulated executor has one
        # shard per owner unless a case says otherwise
        env = dict({"HAPTEST_SHARDS": "2"}, **(env or {}))
        return HAProxy(self.binary, self.dir, name, config, env, args, nofile=1024).start()

    def finish(self, hap, code=None):
        """Soft-stops (unless already exited), then requires a clean exit
        with the double's final verdict: canary untouched, all handles
        closed by their owners, no violation."""
        code = hap.stop() if code is None else code
        out = hap.output()
        check("VIOLATION" not in out, "double reported a violation:\n" + out)
        check(code == 0, "HAProxy exited with %s:\n%s" % (code, out))
        check("verdict ok" in hap.trace(), "no final verdict from the double:\n" + out)
        check("intact" in out, "canary not verified:\n" + out)
        stream_sockets = [l for l in hap.trace() if l.startswith("native-socket") and l.endswith("type=1")]
        check(not stream_sockets, "owners created native stream sockets: %s" % stream_sockets)
        return hap.trace()

    def both_owners_hold(self, hap, handle):
        hap.wait_trace("accept owner=0 h=%d" % handle)
        hap.wait_trace("accept owner=1 h=%d" % handle)

    def case_build_has_strict_assertions(self):
        out = subprocess.run([self.binary, "-vv"], capture_output=True, text=True, timeout=WAIT).stdout
        check("DEBUG   = -DDEBUG_STRICT=2" in out, "the double build lacks DEBUG_STRICT=2:\n" + out)
        check("SIMULATION" in subprocess.run([self.binary, "-v"], capture_output=True, text=True,
                                              timeout=WAIT).stderr, "the double does not announce itself")

    def case_tcp_distinct_payloads(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("tcp-payloads", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            self.both_owners_hold(hap, self.N)
            hap.wait_trace("connect owner=0 h=%d" % (self.N + 1))
            hap.wait_trace("connect owner=1 h=%d" % (self.N + 1))
            sent = {0: 0, 1: 0}
            for i in range(20):
                pa, pb = (b"owner0-%03d-" % i) * 50, (b"owner1-%03d-" % i) * 85
                a.sendall(pa)
                b.sendall(pb)
                check(recv_exact(b, len(pb)) == pb, "owner 1 echo mismatch")
                check(recv_exact(a, len(pa)) == pa, "owner 0 echo mismatch")
                sent[0] += len(pa)
                sent[1] += len(pb)
            a.close()
            b.close()
            # the upstream answers the end of input with <EOF-SEEN> (10 bytes)
            for owner in (0, 1):
                hap.wait_trace("close owner=%d h=%d kind=socket rx=%d tx=%d drains=0" % (
                    owner, self.N, sent[owner], sent[owner] + 10))
            trace = self.finish(hap)
            for owner in (0, 1):
                check("close owner=%d h=%d kind=socket rx=%d tx=%d drains=0" % (
                    owner, self.N + 1, sent[owner] + 10, sent[owner]) in trace,
                      "owner %d server connection did not carry exactly its own bytes" % owner)
            return "equal handle %d on both owners carried %d and %d bytes" % (self.N, sent[0], sent[1])
        finally:
            hap.kill()

    def case_http_distinct_payloads(self):
        web = Upstream("http")
        p0, p1 = free_port(), free_port()
        hap = self.run("http-payloads", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (web.port, "")}, mode="http"))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            for i in range(5):
                sa, ba = http_get(a, b"/owner0/%d" % i)
                sb, bb = http_get(b, b"/owner1/%d" % i)
                check((sa, ba) == (200, b"echo:/owner0/%d" % i), "owner 0 got %r" % ((sa, ba),))
                check((sb, bb) == (200, b"echo:/owner1/%d" % i), "owner 1 got %r" % ((sb, bb),))
            self.both_owners_hold(hap, self.N)
            check(hap.has("connect owner=0 h=%d" % (self.N + 1)) and hap.has("connect owner=1 h=%d" % (self.N + 1)),
                  "server connections not on equal handles")
            a.close()
            b.close()
            self.finish(hap)
            return "5 keep-alive requests per owner on handle %d" % self.N
        finally:
            hap.kill()

    def case_idle_timeout_unaffected(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("idle-timeout", owners_config(
            {"f0": (0, p0, "be0", ""), "f1": (1, p1, "be1", "    timeout client 1500ms\n")},
            {"be0": (echo.port, ""), "be1": (echo.port, "    timeout server 1500ms\n")}))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            b.sendall(b"idle-owner1")
            check(recv_exact(b, 11) == b"idle-owner1", "owner 1 echo mismatch")
            idle_since = time.monotonic()
            b.settimeout(0.05)
            closed_at = None
            rounds = 0
            while time.monotonic() - idle_since < 3.5:
                payload = b"stream-owner0-%05d" % rounds
                a.sendall(payload)
                check(recv_exact(a, len(payload)) == payload, "owner 0 stream broken")
                rounds += 1
                if closed_at is None and closed_by_peer(b):
                    closed_at = time.monotonic() - idle_since
            check(closed_at is not None, "owner 1 idle connection never timed out")
            check(1.3 <= closed_at <= 3.0, "owner 1 idle timeout fired after %.2fs instead of ~1.5s" % closed_at)
            check(not hap.has("close owner=0 h=%d kind=socket rx=0 tx=0 drains=0" % self.N),
                  "owner 0 connection closed")
            a.close()
            self.finish(hap)
            return "owner 1 closed after %.2fs idle while owner 0 streamed %d rounds" % (closed_at, rounds)
        finally:
            hap.kill()

    def case_half_close(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("half-close", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            b.sendall(b"before")
            check(recv_exact(b, 6) == b"before", "owner 1 echo mismatch")
            a.sendall(b"half-close-owner0")
            a.shutdown(socket.SHUT_WR)
            check(recv_eof(a) == b"half-close-owner0<EOF-SEEN>", "owner 0 response incomplete after SHUT_WR")
            check(echo.eofs == 1, "upstream saw %d end-of-input" % echo.eofs)
            hap.wait_trace("shutdown owner=0 h=%d how=1" % (self.N + 1))
            for i in range(3):
                msg = b"owner1-still-bidirectional-%d" % i
                b.sendall(msg)
                check(recv_exact(b, len(msg)) == msg, "owner 1 lost a direction")
            check(not any(l.startswith("shutdown owner=1") for l in hap.trace()), "owner 1 was shut down")
            b.close()
            self.finish(hap)
            return "SHUT_WR on owner 0 reached its upstream; owner 1 stayed bidirectional"
        finally:
            hap.kill()

    def case_close_with_unread_input(self):
        stalled = Upstream("stalled")
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        # Owner 0's server never reads: its client's input piles up unread
        # until the server timeout ends the stream, then the client leaves.
        hap = self.run("unread-input", owners_config(
            {"f0": (0, p0, "stalled", ""), "f1": (1, p1, "echo", "")},
            {"stalled": (stalled.port, "    timeout server 300ms\n"), "echo": (echo.port, "")}))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            a.setblocking(False)
            sent = 0
            deadline = time.monotonic() + 0.2
            while time.monotonic() < deadline:
                try:
                    sent += a.send(b"u" * 65536)
                except BlockingIOError:
                    time.sleep(0.01)
            a.settimeout(5)
            hap.wait_trace("shutdown owner=0 h=%d how=1" % self.N)
            a.close()
            wait_for(lambda: any(l.startswith("close owner=0 h=%d " % self.N) for l in hap.trace()), "owner 0 close")
            closing = next(l for l in hap.trace() if l.startswith("close owner=0 h=%d " % self.N))
            consumed = int(re.search(r"rx=(\d+)", closing).group(1))
            check(consumed < sent, "owner 0 consumed all %d bytes, nothing was left unread" % sent)
            drains = [l for l in hap.trace() if l.startswith("drain ")]
            check(all(l.startswith("drain owner=0 h=%d " % self.N) for l in drains), "drain on another handle: %s" % drains)
            b.sendall(b"after-close")
            check(recv_exact(b, 11) == b"after-close", "owner 1 broken by owner 0 close")
            b.close()
            self.finish(hap)
            # this path closes without draining, see case_drain_before_close
            return ("owner 0 closed handle %d with %d of %d client bytes unread (%s); canary bytes unread" % (
                self.N, sent - consumed, sent,
                "%d drain reads" % len(drains) if drains else "no drain read on this path"))
        finally:
            hap.kill()

    H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

    def case_drain_before_close(self):
        web = Upstream("http")
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        # sock_drain() is only reached by HTTP/2 releasing its connection
        # (CO_FL_WANT_DRAIN): owner 0's HTTP/1 frontend upgrades on the
        # HTTP/2 preface, which only this simulation-only build allows (TEST
        # OVERRIDE SOCKET_MUX_TEST_KEEP_H2_UPGRADE; production variants never
        # upgrade, see contracts.py h2). Owner 1 holds an echo connection on
        # the same handle.
        hap = self.run("drain", owners_config(
            {"f0": (0, p0, "web", "    mode http\n"), "f1": (1, p1, "echo", "")},
            {"web": (web.port, "    mode http\n"), "echo": (echo.port, "")}))
        try:
            hap.wait_owners(2)
            b = connect(p1)
            b.sendall(b"owner1-before")
            check(recv_exact(b, 13) == b"owner1-before", "owner 1 echo mismatch")
            hap.wait_trace("accept owner=1 h=%d" % self.N)
            a = connect(p0)
            # a PING instead of the initial SETTINGS is a connection error;
            # what follows it is still unread when the connection is released
            request = self.H2_PREFACE + b"\x00\x00\x08\x06\x00\x00\x00\x00\x00ping-now" + b"d" * 65536
            a.sendall(request)
            hap.wait_trace("accept owner=0 h=%d" % self.N)
            wait_for(lambda: hap.dead() or any(l.startswith("close owner=0 h=%d " % self.N) for l in hap.trace()),
                     "owner 0 close")
            check(not hap.dead(), "HAProxy exited before closing owner 0's handle:\n" + hap.output())
            trace = hap.trace()
            closing = next(i for i, l in enumerate(trace) if l.startswith("close owner=0 h=%d " % self.N))
            drain_at = [i for i, l in enumerate(trace) if l.startswith("drain ")]
            drains = [trace[i] for i in drain_at]
            check(drains, "no drain read: sock_drain() was not reached")
            check(all(l.startswith("drain owner=0 h=%d ret=" % self.N) for l in drains),
                  "drain on another owner or handle: %s" % drains)
            check(drain_at[-1] < closing, "drain after the close: %s" % trace)
            closed = re.search(r"rx=(\d+) .*drains=(\d+)$", trace[closing])
            consumed, counted = int(closed.group(1)), int(closed.group(2))
            check(counted == len(drains), "the close counted %d drains, the trace %d" % (counted, len(drains)))
            check(consumed < len(request), "owner 0 consumed all %d bytes, nothing was left unread" % len(request))
            drained = sum(max(0, int(l.rsplit("=", 1)[1])) for l in drains)
            a.close()
            check(not any(re.match(r"(drain|shutdown|close) owner=1 h=%d " % self.N, l) for l in hap.trace()),
                  "owner 1 handle %d touched by owner 0's drain" % self.N)
            b.sendall(b"owner1-after")
            check(recv_exact(b, 12) == b"owner1-after", "owner 1 broken by owner 0's drain")
            b.close()
            wait_for(lambda: any(l.startswith("close owner=1 h=%d " % self.N) for l in hap.trace()), "owner 1 close")
            trace = self.finish(hap)
            owner1 = next(l for l in trace if l.startswith("close owner=1 h=%d " % self.N))
            check(re.search(r" rx=25 .* drains=0$", owner1), "owner 1 handle %d did not carry only its own 25 bytes: %s" % (
                self.N, owner1))
            return ("TEST OVERRIDE (implicit HTTP/2 upgrade kept in this simulation build only): "
                    "HTTP/2 release drained owner 0 handle %d before closing it: %d drain read(s) through "
                    "socket-mux with MSG_DONTWAIT only, %d bytes; %d of %d client bytes still unread at close; "
                    "owner 1 handle %d kept its own 25 bytes, no drain; canary bytes unread" % (
                        self.N, len(drains), drained, len(request) - consumed, len(request), self.N))
        finally:
            hap.kill()

    def case_close_independence(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("close", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            for s, m in ((a, b"a0"), (b, b"b1")):
                s.sendall(m)
                check(recv_exact(s, 2) == m, "echo mismatch")
            self.both_owners_hold(hap, self.N)
            a.close()
            wait_for(lambda: any(l.startswith("close owner=0 h=%d " % self.N) for l in hap.trace()), "owner 0 close")
            wait_for(lambda: any(l.startswith("close owner=0 h=%d " % (self.N + 1)) for l in hap.trace()),
                     "owner 0 server close")
            for i in range(3):
                msg = b"owner1-after-owner0-close-%d" % i
                b.sendall(msg)
                check(recv_exact(b, len(msg)) == msg, "owner 1 handle %d broken by owner 0 close" % self.N)
            check(not any(l.startswith("close owner=1 h=%d " % self.N) for l in hap.trace()), "owner 1 handle closed")
            b.close()
            self.finish(hap)
            return "owner 0 closed %d/%d; owner 1 %d and the canary stayed open" % (self.N, self.N + 1, self.N)
        finally:
            hap.kill()

    def case_deferred_h1_timeout(self):
        web = Upstream("http")
        p0, p1 = free_port(), free_port()
        hap = self.run("h1-timeout", owners_config(
            {"f0": (0, p0, "be", "    timeout http-keep-alive 300ms\n"),
             "f1": (1, p1, "be", "    timeout http-keep-alive 30s\n")},
            {"be": (web.port, "")}, mode="http"))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            check(http_get(a, b"/a") == (200, b"echo:/a"), "owner 0 request failed")
            check(http_get(b, b"/b") == (200, b"echo:/b"), "owner 1 request failed")
            start = time.monotonic()
            a.settimeout(5)
            check(closed_by_peer(a), "owner 0 keep-alive connection not closed")
            elapsed = time.monotonic() - start
            check(0.2 <= elapsed <= 3.0, "h1 idle timeout after %.2fs instead of ~0.3s" % elapsed)
            wait_for(lambda: any(l.startswith("close owner=0 h=%d " % self.N) for l in hap.trace()), "owner 0 close")
            check(http_get(b, b"/b2") == (200, b"echo:/b2"), "owner 1 keep-alive connection broken")
            check(not any(l.startswith("close owner=1 h=%d " % self.N) for l in hap.trace()), "owner 1 handle closed")
            b.close()
            self.finish(hap)
            return "h1 idle task closed owner 0 handle %d after %.2fs; owner 1 handle %d kept serving" % (
                self.N, elapsed, self.N)
        finally:
            hap.kill()

    def case_deferred_server_timeout(self):
        silent = Upstream("silent")
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("server-timeout", owners_config(
            {"f0": (0, p0, "silent", ""), "f1": (1, p1, "echo", "")},
            {"silent": (silent.port, "    timeout server 400ms\n"), "echo": (echo.port, "")}))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            b.sendall(b"b")
            check(recv_exact(b, 1) == b"b", "owner 1 echo mismatch")
            a.sendall(b"never answered")
            start = time.monotonic()
            a.settimeout(5)
            check(closed_by_peer(a), "owner 0 stream not closed by the server timeout")
            elapsed = time.monotonic() - start
            check(0.3 <= elapsed <= 3.0, "server timeout after %.2fs instead of ~0.4s" % elapsed)
            hap.wait_trace("shutdown owner=0 h=%d how=1" % self.N)
            a.close()
            for handle in (self.N, self.N + 1):
                wait_for(lambda: any(l.startswith("close owner=0 h=%d " % handle) for l in hap.trace()),
                         "owner 0 close of %d" % handle)
            b.sendall(b"still-here")
            check(recv_exact(b, 10) == b"still-here", "owner 1 broken by owner 0 server timeout")
            check(not any(l.startswith("close owner=1 h=") and "kind=socket" in l for l in hap.trace()),
                  "owner 1 socket closed")
            b.close()
            self.finish(hap)
            return "timeout server closed owner 0 handles %d/%d after %.2fs only" % (self.N, self.N + 1, elapsed)
        finally:
            hap.kill()

    def case_high_descriptor(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        base, over = 3000, 5000
        hap = self.run("high-descriptor", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}),
            env={"HAPTEST_HANDLE_BASE": str(base), "HAPTEST_SLOTS": "64", "HAPTEST_OVER_HANDLE": str(over)})
        try:
            hap.wait_owners(2)
            x = connect(p0)
            hap.wait_trace("accept owner=0 h=%d" % over)
            x.settimeout(5)
            try:
                x.sendall(b"x")
            except OSError:
                pass
            check(closed_by_peer(x), "the out-of-table connection was not rejected")
            hap.wait_trace("close owner=0 h=%d kind=socket rx=0 tx=0 drains=0" % over)
            a, b = connect(p0), connect(p1)
            for s, m in ((a, b"high-owner0"), (b, b"high-owner1")):
                s.sendall(m)
                check(recv_exact(s, len(m)) == m, "echo mismatch on high handles")
            hap.wait_trace("accept owner=0 h=%d" % (base + 2))
            hap.wait_trace("accept owner=1 h=%d" % (base + 2))
            a.close()
            b.close()
            trace = self.finish(hap)
            check(trace.count("accept owner=0 h=%d" % over) == 1, "out-of-table handle reused")
            for owner in (0, 1):
                check("fd-range owner=%d first=%d count=64" % (owner, base) in trace,
                      "owner %d tables not reserved for handles %d-%d only" % (owner, base, base + 63))
            return ("owner tables reserved for handles %d-%d only and indexed from %d; engine handle %d (outside "
                    "of them) rejected and closed; handles %d on both owners served traffic" % (
                        base, base + 63, base, over, base + 2))
        finally:
            hap.kill()

    def case_maxconn_deferred_relax(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("maxconn", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}).replace(
                "maxconn 200", "maxconn 1"))
        try:
            hap.wait_owners(2)
            a = connect(p0)
            a.sendall(b"first")
            check(recv_exact(a, 5) == b"first", "owner 0 echo mismatch")
            b = connect(p1)
            b.sendall(b"queued")
            b.settimeout(0.8)
            try:
                early = b.recv(16)
            except socket.timeout:
                early = None
            check(early is None, "owner 1 served beyond global maxconn 1: %r" % early)
            hap.wait_trace("listener-poll owner=1 h=65 op=del events=0x0")
            marker = len(hap.trace())
            a.close()
            b.settimeout(5)
            check(recv_exact(b, 6) == b"queued", "owner 1 listener never relaxed after owner 0 released its slot")
            later = hap.trace()[marker:]
            check(any(l.startswith("listener-poll owner=1 h=65 op=add") for l in later),
                  "owner 1 did not re-enable its own listener: %s" % later)
            b.close()
            self.finish(hap)
            return "owner 0's release relaxed owner 1's listener, re-enabled by owner 1 itself"
        finally:
            hap.kill()

    def case_soft_stop_sigusr1(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("sigusr1", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}))
        try:
            hap.wait_owners(2)
            a, b = connect(p0), connect(p1)
            for s, m in ((a, b"a"), (b, b"b")):
                s.sendall(m)
                check(recv_exact(s, 1) == m, "echo mismatch")
            hap.proc.send_signal(signal.SIGUSR1)
            hap.wait_trace("close owner=0 h=65 kind=listener rx=0 tx=0 drains=0")
            hap.wait_trace("close owner=1 h=65 kind=listener rx=0 tx=0 drains=0")
            for port in (p0, p1):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=2).close()
                    raise Failure("listener on %d still accepting after SIGUSR1" % port)
                except ConnectionRefusedError:
                    pass
            for s, m in ((a, b"a-after-stop"), (b, b"b-after-stop")):
                s.sendall(m)
                check(recv_exact(s, len(m)) == m, "established connection broken by soft stop")
            a.close()
            b.close()
            code = hap.wait_exit()
            self.finish(hap, code)
            return "each owner unbound its own listener; process exited 0 after its connections ended"
        finally:
            hap.kill()

    def case_stop_during_startup(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("stop-starting", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}),
            env={"HAPTEST_START_DELAY_MS": "1000"})
        try:
            # every owner is ready, the controller does not know it yet
            hap.wait_trace("start-delay ms=1000")
            hap.proc.send_signal(signal.SIGTERM)
            code = hap.wait_exit()
            out = hap.output()
            check("readiness not reported" in out, "the stop during startup was not noticed:\n" + out)
            self.finish(hap, code)
            return "SIGTERM before the controller learnt that the owners started: readiness not reported, exit 0"
        finally:
            hap.kill()

    def case_concurrent_start_ordered_init(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        # Both owners start at once, as Seastar starts every shard's worker;
        # owner 0 holds the init turn for 300 ms when its init starts.
        hap = self.run("concurrent-start", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}),
            env={"HAPTEST_CONCURRENT_START": "1", "HAPTEST_OWNER0_INIT_DELAY_MS": "300"})
        try:
            hap.wait_owners(2)
            trace = hap.trace()
            check("start-concurrent owners=2" in trace, "the owners were not started at once")
            started1 = trace.index("owner-start owner=1")
            ready0 = trace.index("ready owner=0 listeners=1")
            init1 = next(i for i, l in enumerate(trace) if l.startswith("init-start owner=1 "))
            yields = int(trace[init1].rsplit("=", 1)[1])
            check(started1 < ready0, "owner 1 only started once owner 0 was ready: %s" % trace)
            check(ready0 < init1, "owner 1 initialized before owner 0 was ready, without waiting for its turn: %s"
                  % trace)
            check(yields > 0, "owner 1 never yielded while waiting for its turn: %s" % trace)
            a, b = connect(p0), connect(p1)
            for s, m in ((a, b"concurrent-owner0"), (b, b"concurrent-owner1")):
                s.sendall(m)
                check(recv_exact(s, len(m)) == m, "echo mismatch after a concurrent start")
            a.close()
            b.close()
            self.finish(hap)
            return ("owners started at once (as Seastar's executor does); owner 1 yielded %d times, then "
                    "initialized once owner 0 was ready; both served" % yields)
        finally:
            hap.kill()

    def case_concurrent_start_abort(self):
        upstream = free_port()
        p1 = free_port()
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", 0))
            blocker.listen()
            busy = blocker.getsockname()[1]
            # owner 0 fails its bind after 300 ms while owner 1 waits for
            # its turn
            hap = self.run("concurrent-abort", owners_config(
                {"f0": (0, busy, "be", ""), "f1": (1, p1, "be", "")}, {"be": (upstream, "")}),
                env={"HAPTEST_CONCURRENT_START": "1", "HAPTEST_OWNER0_INIT_DELAY_MS": "300"})
            try:
                start = time.monotonic()
                code = hap.wait_exit()
                elapsed = time.monotonic() - start
            finally:
                hap.kill()
        out, trace = hap.output(), hap.trace()
        check("VIOLATION" not in out, "double reported a violation:\n" + out)
        check(code not in (0, None), "exit status %s:\n%s" % (code, out))
        check("start-concurrent owners=2" in trace, "the owners were not started at once")
        check("thread 0: some protocols failed to start their listeners" in out,
              "owner 0 did not fail its bind:\n" + out)
        check("failed to start the network owners" in out, "the controller did not give up the start:\n" + out)
        check(not any(l.startswith("ready owner=") for l in trace), "an owner reported ready: %s" % trace)
        never = [l for l in trace if l.startswith("init-never owner=1 ")]
        check(never and int(never[0].rsplit("=", 1)[1]) > 0,
              "owner 1 did not wait for its turn until the abort: %s" % trace)
        check(not any(re.match(r"(fd-range|epoll|socket|listen) owner=1 ", l) for l in trace),
              "owner 1 initialized or bound: %s" % trace)
        check("owner-exit owner=0" in trace and "owner-exit owner=1" in trace, "an owner did not return")
        check("verdict ok" in trace, "no final verdict from the double:\n" + out)
        return ("owner 0 failed its bind while owner 1 waited for its turn (%s): both returned, never "
                "ready, exit %d after %.2fs" % (never[0].split(" ", 2)[2], code, elapsed))

    def case_seastar_shard_count(self):
        echo = Upstream("echo")
        port = free_port()
        one = owners_config({"f0": (0, port, "be", "")}, {"be": (echo.port, "")}).replace(
            "nbthread 2", "nbthread 1")
        two = owners_config({"f0": (0, port, "be", ""), "f1": (1, free_port(), "be", "")},
                            {"be": (echo.port, "")})
        rejected = []
        for owners, shards in ((1, 2), (1, 4), (2, 3), (2, 1)):
            hap = self.run("shards-%d-%d" % (owners, shards), one if owners == 1 else two,
                           env={"HAPTEST_SHARDS": str(shards)})
            try:
                code = hap.wait_exit()
            finally:
                hap.kill()
            out, trace = hap.output(), hap.trace()
            line = next((l for l in out.splitlines() if "[socket-mux:seastar-shards]" in l), "")
            check(code == 1 and line, "%d owner(s) on %d shards: exit %s:\n%s" % (owners, shards, code, out))
            check(not any(l.startswith("owner-start") for l in trace), "an owner started: %s" % trace)
            check("VIOLATION" not in out and "verdict ok" in trace, "the double's verdict failed:\n" + out)
            check("the controller entry returned 1" in out, "the controller entry did not return:\n" + out)
            rejected.append("%d/%d" % (owners, shards))
        hap = self.run("shards-1-1", one, env={"HAPTEST_SHARDS": "1"})
        try:
            hap.wait_owners(1)
            trace = hap.trace()
            check("spawn shard=1 shards=1 ret=-22" in trace and "probe-ready shard=0" in trace,
                  "the shards were not probed: %s" % trace)
            with connect(port) as s:
                s.sendall(b"one-shard")
                check(recv_exact(s, 9) == b"one-shard", "echo mismatch on one shard")
            self.finish(hap)
        finally:
            hap.kill()
        return ("SIMULATED Seastar shards: owners/shards %s rejected before any owner started (%s); 1/1 "
                "served (2/2 in every other case)" % (", ".join(rejected), line.split(": ", 1)[-1][:90]))

    def case_rejection_returns_from_controller_entry(self):
        port, uport = free_port(), free_port()
        good = owners_config({"f0": (0, port, "be", ""), "f1": (1, free_port(), "be", "")}, {"be": (uport, "")})
        runs = [
            ("[socket-mux:threads]", good.replace("nbthread 2", "nbthread 2\n    thread-groups 1"), (), 1),
            ("[socket-mux:stats-socket]", good.replace("global\n", "global\n    stats socket %s/s.sock\n" % self.dir),
             (), 1),
            ("[socket-mux:daemon]", good, ("-D",), 1),
            ("unknown keyword", good.replace("global\n", "global\n    frobnicate\n"), (), 1),
            ("Configuration file is valid", good, ("-c", "-V"), 0),
        ]
        for what, cfg, args, status in runs:
            hap = self.run("entry-return", cfg, args=args)
            try:
                code = hap.wait_exit()
            finally:
                hap.kill()
            out, trace = hap.output(), hap.trace()
            check(code == status and what in out, "%s: exit %s:\n%s" % (what, code, out))
            check("the controller entry returned %d from exit(%d), then the socket-mux executor returned %d" % (
                status, status, status) in out and "the controller entry returned %d\n" % status in out,
                  "%s: exit() did not return from the controller entry:\n%s" % (what, out))
            check(not any(l.startswith("owner-start") for l in trace), "%s: an owner started" % what)
            check("VIOLATION" not in out and "verdict ok" in trace, "the double's verdict failed:\n" + out)
        return ("exit() of a validator rejection, a mode rejection, a parse error and '-c' returned from "
                "the controller entry to the (simulated) executor")

    def case_fin_for_reset_notice_in_quiet_mode(self):
        echo = Upstream("echo")
        port = free_port()
        # without a server timeout: a warning which quiet mode hides
        cfg = owners_config({"f0": (0, port, "be", ""), "f1": (1, free_port(), "be", "")},
                            {"be": (echo.port, "")}).replace("    timeout server 10s\n", "")
        tag = "[socket-mux:fin-for-reset]"
        for name, text, args in (("default", cfg, ()), ("-q", cfg, ("-q",)),
                                 ("'quiet'", cfg.replace("global\n", "global\n    quiet\n"), ())):
            hap = self.run("notice", text, args=("-c",) + args)
            try:
                code = hap.wait_exit()
            finally:
                hap.kill()
            out = hap.output()
            check(code == 0 and out.count(tag) == 1, "%s: exit %s, not one %s:\n%s" % (name, code, tag, out))
            check((name == "default") == ("missing timeouts" in out),
                  "%s: quiet mode %s:\n%s" % (name, "in force" if name == "default" else "not in force", out))
        # quiet mode then sends stdout and stderr to /dev/null: the double's
        # verdict is only in its trace
        hap = self.run("notice-start", cfg.replace("global\n", "global\n    quiet\n"))
        try:
            hap.wait_owners(2)
            code = hap.stop()
        finally:
            hap.kill()
        out = hap.output()
        check(code == 0 and "verdict ok" in hap.trace(), "quiet start: exit %s:\n%s" % (code, out))
        line = next((l for l in out.splitlines() if tag in l), "")
        check(line.startswith("[NOTICE]"), "quiet start: no notice in:\n%s" % out)
        return "printed without, with '-q' and with 'quiet' (check and start): %s" % line.split(" : ", 1)[-1][:80]

    def case_stale_event_after_reuse(self):
        echo = Upstream("echo")
        p0, p1 = free_port(), free_port()
        hap = self.run("stale", owners_config(
            {"f0": (0, p0, "be", ""), "f1": (1, p1, "be", "")}, {"be": (echo.port, "")}),
            env={"HAPTEST_STALE_EVENTS": "1"})
        try:
            hap.wait_owners(2)
            a1 = connect(p0)
            a1.sendall(b"first")
            check(recv_exact(a1, 5) == b"first", "echo mismatch")
            a1.close()
            wait_for(lambda: any(l.startswith("close owner=0 h=%d " % self.N) for l in hap.trace()), "first close")
            a2 = connect(p0)
            for i in range(10):
                msg = b"reused-%d" % i
                a2.sendall(msg)
                check(recv_exact(a2, len(msg)) == msg, "reused handle broken by a stale event")
                time.sleep(0.02)
            check(hap.has("stale-injected owner=0 h=%d" % self.N), "no stale event was replayed")
            a2.close()
            self.finish(hap)
            return "stale event for the closed instance of handle %d ignored after reuse" % self.N
        finally:
            hap.kill()

    def cases(self):
        return [name for name in dir(self) if name.startswith("case_")]


# ---------------------------------------------------------------------------
# Real traffic on the Linux socket-mux backend
# ---------------------------------------------------------------------------

class Syslog:
    """UDP syslog receiver: which owner (thread) served each stream."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.owners = []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            match = re.search(rb"owner=(\d+)", self.sock.recv(65536))
            if match:
                self.owners.append(int(match.group(1)))


def smoke(binary, workdir):
    print("real traffic: HAProxy socket-mux linux variant on loopback")
    for owners in (1, 2):
        echo, web, syslog = Upstream("echo"), Upstream("http"), Syslog()
        tcp_port, http_port = free_port(), free_port()
        config = """global
    nbthread %d
    hard-stop-after 5s
    log 127.0.0.1:%d local0
defaults
    log global
    log-format "owner=%%[thread]"
    timeout connect 2s
    timeout client 10s
    timeout server 10s
frontend tcp
    mode tcp
    bind 127.0.0.1:%d
    default_backend echo
frontend web
    mode http
    bind 127.0.0.1:%d
    default_backend web
backend echo
    mode tcp
    server s1 127.0.0.1:%d
backend web
    mode http
    server s1 127.0.0.1:%d
""" % (owners, syslog.port, tcp_port, http_port, echo.port, web.port)
        hap = HAProxy(binary, workdir, "smoke-%d" % owners, config).start()
        try:
            hap.wait_ports([tcp_port, http_port])
            for i in range(16):
                payload = (b"tcp-%02d-" % i) * (200 + i)
                with connect(tcp_port) as s:
                    s.sendall(payload)
                    s.shutdown(socket.SHUT_WR)
                    check(recv_eof(s) == payload + b"<EOF-SEEN>",
                          "TCP half-close: response incomplete (%d owners)" % owners)
                with connect(http_port) as s:
                    s.sendall(b"GET /half-%d HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n" % i)
                    s.shutdown(socket.SHUT_WR)
                    response = recv_eof(s)
                    check(response.startswith(b"HTTP/1.1 200") and response.endswith(b"echo:/half-%d" % i),
                          "HTTP half-close: bad response %r" % response)
            with connect(http_port) as s:
                for i in range(5):
                    check(http_get(s, b"/keep-%d" % i) == (200, b"echo:/keep-%d" % i), "HTTP keep-alive failed")
            check(echo.eofs >= 16, "upstream saw %d end-of-input" % echo.eofs)
            wait_for(lambda: len(syslog.owners) >= 33, "33 stream logs")
            served = sorted(set(syslog.owners))
            check(served == list(range(owners)), "streams served by owners %s instead of all %d" % (served, owners))
            code = hap.stop()
            out = hap.output()
            check(code == 0, "exit status %s:\n%s" % (code, out))
            check("ALERT" not in out, "alerts:\n" + out)
            print("  ok   %d owner(s): 16 TCP and 16 HTTP/1.1 half-closed exchanges complete, 5 keep-alive "
                  "requests, streams served by owners %s, clean SIGTERM exit" % (owners, served))
        finally:
            hap.kill()


H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_SETTINGS = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"  # empty SETTINGS frame


def h2(binary, stock, workdir):
    """The client preface of HTTP/2 on an HTTP/1 frontend: stock HAProxy
    upgrades the connection (mux_h2 answers with its SETTINGS frame), the
    socket-mux variant handles it as an HTTP/1 request and rejects it."""
    for name, path, upgrades in (("stock HAProxy (control)", stock, True),
                                 ("socket-mux linux variant", binary, False)):
        web = Upstream("http")
        port = free_port()
        config = """global
    nbthread 1
defaults
    mode http
    timeout connect 2s
    timeout client 5s
    timeout server 5s
frontend fe
    bind 127.0.0.1:%d
    default_backend origin
backend origin
    server s1 127.0.0.1:%d
""" % (port, web.port)
        hap = HAProxy(path, workdir, "h2-" + ("stock" if upgrades else "mux"), config).start()
        try:
            hap.wait_ports([port])
            with connect(port, timeout=5) as s:
                s.sendall(H2_PREFACE + H2_SETTINGS)
                reply = b""
                try:
                    while len(reply) < 9 or (not upgrades and b"\r\n\r\n" not in reply):
                        data = s.recv(65536)
                        if not data:
                            break
                        reply += data
                except socket.timeout:
                    pass
            h2_frame = len(reply) >= 9 and reply[3] == 0x04 and reply[5:9] == b"\x00\x00\x00\x00"
            if upgrades:
                check(h2_frame, "%s: no HTTP/2 SETTINGS frame in %r" % (name, reply[:64]))
                detail = "answered with an HTTP/2 SETTINGS frame (mux_h2)"
            else:
                check(not h2_frame and reply.startswith(b"HTTP/1.") and reply[9:10] in (b"4", b"5"),
                      "%s: the HTTP/2 preface was not rejected as HTTP/1: %r" % (name, reply[:64]))
                detail = "rejected as HTTP/1 (%s), no HTTP/2 frame" % reply.split(b"\r\n", 1)[0].decode()
            check(web.accepted == 0, "%s: the preface reached the upstream" % name)
            # stock HAProxy only soft-stops on SIGUSR1 outside master-worker mode
            code = hap.stop(signal.SIGUSR1 if upgrades else signal.SIGTERM)
            check(code == 0, "%s: exit status %s:\n%s" % (name, code, hap.output()))
            print("  ok   %-26s HTTP/2 preface on an HTTP/1 frontend %s; upstream untouched" % (name, detail))
        finally:
            hap.kill()


# ---------------------------------------------------------------------------
# AC-8: rejected configurations
# ---------------------------------------------------------------------------

def reject(binary, workdir):
    port, uport, port2 = free_port(), free_port(), free_port()

    def config(glob="", sections="", bind="", fe="", be="", server="", mode="tcp",
               address="127.0.0.1:%d" % port):
        return """global
    nbthread 2
%s
defaults
    mode %s
    timeout connect 1s
    timeout client 1s
    timeout server 1s
%s
frontend fe
    bind %s %s
%s
    default_backend be
backend be
%s
    server s1 127.0.0.1:%d %s
""" % (glob, mode, sections, address, bind, fe, be, uport, server)

    spoe = os.path.join(workdir, "spoe.conf")
    with open(spoe, "w") as f:
        f.write("[e]\nspoe-agent a\n    messages m\n    use-backend spoe-be\n    timeout hello 1s\n"
                "    timeout idle 1s\n    timeout processing 1s\nspoe-message m\n    args ip=src\n"
                "    event on-frontend-tcp-request\n")
    ring = "ring r1\n    size 32764\n"
    dns = "resolvers dns\n    nameserver ns1 127.0.0.1:53\n"
    S = "    "
    cases = [
        # global
        ("threads", config(glob=S + "thread-groups 1")),
        ("stats-socket", config(glob=S + "stats socket %s/stats.sock" % workdir)),
        ("peers", config(glob=S + "localpeer local", sections="peers p\n    peer local 127.0.0.1:%d\n" % port2)),
        ("mailers", config(sections="mailers m\n    mailer smtp1 127.0.0.1:25\n",
                           be=S + "email-alert mailers m\n    email-alert from a@t\n    email-alert to b@t")),
        ("resolvers", config(sections=dns)),
        ("ring", config(sections=ring)),
        ("log-forward", config(sections="log-forward lf\n    dgram-bind 127.0.0.1:%d\n"
                               "    log 127.0.0.1:514 local0\n" % port2)),
        ("cpu-map", config(glob=S + "cpu-map 1 0")),
        ("external-check", config(glob=S + "external-check\n    insecure-fork-wanted")),
        ("listener-multi-queue", config(glob=S + "tune.listener.multi-queue on")),
        ("idle-pool-shared", config(glob=S + "tune.idle-pool.shared on")),
        ("takeover-other-tg-connections", config(glob=S + "tune.takeover-other-tg-connections full")),
        ("fd-edge-triggered", config(glob=S + "expose-experimental-directives\n    tune.fd.edge-triggered on")),
        ("socket-buffers", config(glob=S + "tune.rcvbuf.client 65536")),
        ("socket-buffers", config(glob=S + "tune.sndbuf.server 65536")),
        ("notsent-lowat", config(glob=S + "tune.notsent-lowat.client 16384")),
        ("chroot", config(glob=S + "chroot /")),
        ("uid", config(glob=S + "uid 65534")),
        ("uid", config(glob=S + "user nobody")),
        ("gid", config(glob=S + "gid 65534")),
        ("gid", config(glob=S + "group nogroup")),
        ("log-fd", config(glob=S + "log stdout format raw local0")),
        ("log-fd", config(glob=S + "log stderr local0")),
        ("log-ring", config(glob=S + "log ring@r1 local0", sections=ring)),
        ("log-backend", config(glob=S + "log backend@bl local0",
                               sections="backend bl\n    mode log\n    server s1 udp@127.0.0.1:514\n")),
        # proxies
        ("proxy-mode", config(sections="backend bl\n    mode log\n    server s1 udp@127.0.0.1:514\n")),
        ("option-nolinger", config(be=S + "option nolinger")),
        ("option-tcpka", config(be=S + "option tcpka")),
        ("option-transparent", config(be=S + "option transparent")),
        ("source", config(be=S + "source 127.0.0.1")),
        ("dispatch-address", config(sections="backend bd\n    dispatch unix@%s/up.sock\n" % workdir)),
        ("dispatch-address", config(sections="backend bd\n    dispatch sockpair@3\n")),
        ("dispatch-address", config(sections="backend bd\n    dispatch [::1]:%d\n" % uport)),
        ("stats", config(mode="http", fe=S + "stats enable")),
        ("h2-upgrade", config(mode="http", fe=S + "no option disable-h2-upgrade")),
        ("h2-upgrade", config(mode="http", sections="defaults d2\n    mode http\n    timeout connect 1s\n"
                              "    timeout client 1s\n    timeout server 1s\n    no option disable-h2-upgrade\n")),
        ("external-check", config(glob=S + "external-check\n    insecure-fork-wanted",
                                  be=S + "option external-check\n    external-check command /bin/true")),
        ("spoe", config(fe=S + "filter spoe engine e config %s" % spoe,
                        sections="backend spoe-be\n    mode spop\n    server a 127.0.0.1:%d\n" % port2)),
        ("action-silent-drop", config(fe=S + "tcp-request connection silent-drop")),
        ("action-set-mark", config(mode="http", fe=S + "http-request set-mark 1")),
        ("action-set-tos", config(mode="http", fe=S + "http-request set-tos 1")),
        ("action-set-src", config(mode="http", fe=S + "http-request set-src hdr(x-forwarded-for)")),
        ("action-set-dst", config(fe=S + "tcp-request content set-dst ipv4(127.0.0.1)")),
        ("action-expect-proxy", config(fe=S + "tcp-request connection expect-proxy layer4")),
        ("action-switch-mode-proto", config(fe=S + "tcp-request content switch-mode http proto h2", be=S + "mode http")),
        ("action-do-resolve", config(mode="http", sections=dns,
                                     fe=S + "http-request do-resolve(txn.ip,dns) hdr(host)")),
        # listeners
        ("bind-address", config(address="[::1]:%d" % port)),
        ("bind-address", config(address="unix@%s/fe.sock" % workdir)),
        ("bind-address", config(address="mptcp4@127.0.0.1:%d" % port)),
        ("bind-fd", config(address="fd@3")),
        ("bind-shards", config(bind="shards 1")),
        ("bind-proto", config(bind="proto h2", mode="http")),
        ("bind-accept-proxy", config(bind="accept-proxy")),
        ("bind-accept-netscaler-cip", config(bind="accept-netscaler-cip 1234")),
        ("bind-transparent", config(bind="transparent")),
        ("bind-interface", config(bind="interface lo")),
        ("bind-tfo", config(bind="tfo")),
        ("bind-defer-accept", config(bind="defer-accept")),
        ("bind-mss", config(bind="mss 1400")),
        ("bind-tcp-ut", config(bind="tcp-ut 5s")),
        # servers
        ("server-address", config(server="", be="    server s0 [::1]:%d" % uport)),
        ("server-address", config(server="", be="    server s0 mptcp4@127.0.0.1:%d" % uport)),
        ("server-fqdn", config(be="    server s0 localhost:%d init-addr none" % uport)),
        ("server-check", config(server="check")),
        ("server-agent-check", config(server="agent-check agent-port 9999")),
        ("server-send-proxy", config(server="send-proxy")),
        ("server-proto", config(server="proto h2", mode="http")),
        ("server-tfo", config(server="tfo")),
        ("server-tcp-ut", config(server="tcp-ut 5s")),
        ("server-strict-maxconn", config(server="maxconn 10 strict-maxconn")),
        ("server-socks4", config(server="socks4 127.0.0.1:1080")),
        ("server-source", config(server="source 127.0.0.1")),
        ("server-fqdn", config(sections=dns, be="    server s0 localhost:%d resolvers dns init-addr none" % uport)),
    ]
    # Features this build does not compile at all: rejected as unknown.
    unknown = [
        ("bind ssl", config(bind="ssl crt %s/none.pem" % workdir), "ssl"),
        ("server ssl", config(server="ssl"), "ssl"),
        ("lua", config(glob=S + "lua-load %s/none.lua" % workdir), "lua-load"),
        ("option splice-auto", config(be=S + "option splice-auto"), "splice-auto"),
    ]
    modes = [
        ("daemon", ["-D"]),
        ("daemon", [], S + "daemon"),
        ("master-worker", ["-W"]),
        ("master-worker", [], S + "master-worker"),
        ("socket-transfer", ["-x", os.path.join(workdir, "old.sock")]),
        ("old-pids", ["-sf", "999999"]),
    ]

    # 'bind fd@3' and 'dispatch sockpair@3' need a socket inherited as descriptor 3
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    if listener.fileno() != 3:
        os.dup2(listener.fileno(), 3)
    failures = []

    def run(cfg, args=(), check_mode=True):
        path = os.path.join(workdir, "reject.cfg")
        with open(path, "w") as f:
            f.write(cfg)
        argv = [binary] + (["-c"] if check_mode else []) + ["-f", path] + list(args)
        return subprocess.run(argv, capture_output=True, text=True, timeout=WAIT, pass_fds=(3,))

    good = run(config())
    check(good.returncode == 0, "the reference configuration is rejected:\n%s%s" % (good.stdout, good.stderr))
    print("  ok   reference IPv4 TCP configuration with 2 owners is accepted")
    good = run(config(sections="backend bd\n    dispatch 127.0.0.1:%d\n" % uport))
    check(good.returncode == 0, "an IPv4 TCP dispatch address is rejected:\n%s%s" % (good.stdout, good.stderr))
    print("  ok   reference IPv4 TCP dispatch address is accepted")

    for rule, cfg in cases:
        res = run(cfg)
        tag = "[socket-mux:%s]" % rule
        if res.returncode != 0 and tag in res.stderr:
            line = next(l for l in res.stderr.splitlines() if tag in l)
            print("  ok   %-34s %s" % (rule, line.split(": ", 1)[-1][:110]))
        else:
            failures.append("%s: exit %d, no %s in:\n%s" % (rule, res.returncode, tag, res.stderr))
    for name, cfg, word in unknown:
        res = run(cfg)
        if res.returncode != 0 and word in res.stderr:
            print("  ok   %-34s not compiled in (rejected as unknown)" % name)
        else:
            failures.append("%s: exit %d:\n%s" % (name, res.returncode, res.stderr))
    for entry in modes:
        rule, args = entry[0], entry[1]
        glob = entry[2] if len(entry) > 2 else ""
        res = run(config(glob=glob), args, check_mode=False)
        tag = "[socket-mux:%s]" % rule
        if res.returncode != 0 and tag in res.stderr and "Starting" not in res.stderr:
            print("  ok   %-34s %s" % (rule + " " + (" ".join(args) or glob.strip()), "rejected before binding"))
        else:
            failures.append("%s %s: exit %d:\n%s" % (rule, args, res.returncode, res.stderr))
    if listener.fileno() != 3:
        os.close(3)
    listener.close()
    check(not failures, "rejections missing:\n" + "\n".join(failures))
    print("  %d configuration rejections, %d uncompiled features, %d process modes" % (
        len(cases), len(unknown), len(modes)))


# ---------------------------------------------------------------------------
# AC-5: the F-Stack network-owner limit
# ---------------------------------------------------------------------------

def owners(binary, workdir, rule_text):
    port, uport = free_port(), free_port()

    def config(threads, groups=None):
        return """global
    nbthread %d
%s    hard-stop-after 5s
defaults
    mode tcp
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend fe
    bind 127.0.0.1:%d
    default_backend be
backend be
    server s1 127.0.0.1:%d
""" % (threads, "    thread-groups %d\n" % groups if groups else "", port, uport)

    def check_only(name, cfg):
        path = os.path.join(workdir, name + ".cfg")
        with open(path, "w") as f:
            f.write(cfg)
        return subprocess.run([binary, "-c", "-f", path], capture_output=True, text=True, timeout=WAIT)

    tag = "[socket-mux:owners]"
    # TEST BUILD report: exit() returned from the controller entry, then the
    # executor returned, after its post-entry cleanup (F-Stack's global fini)
    returned = "TEST BUILD: the controller entry returned 1 from exit(1), then the socket-mux executor returned 1"
    res = check_only("one", config(1))
    check(res.returncode == 0, "one owner is rejected:\n%s%s" % (res.stdout, res.stderr))
    print("  ok   one network owner is accepted")
    for threads, groups in ((2, None), (2, 2), (4, None)):
        res = check_only("many", config(threads, groups))
        line = next((l for l in res.stderr.splitlines() if tag in l), "")
        check(res.returncode != 0 and rule_text in line,
              "nbthread %d accepted or not rejected by the owner rule:\n%s" % (threads, res.stderr))
        check(returned in res.stderr, "the rejection did not return from the controller entry:\n" + res.stderr)
        print("  ok   nbthread %d%s rejected: %s" % (
            threads, " thread-groups %d" % groups if groups else "", line.split(": ", 1)[-1][:110]))

    # Started for real: rejected with the configuration, before any owner
    # starts (owners report their own failures as 'thread <n>:').
    echo = Upstream("echo")
    uport = echo.port
    hap = HAProxy(binary, workdir, "two-owners", config(2)).start()
    try:
        code = hap.wait_exit()
        out = hap.output()
        check(code != 0 and tag in out, "2 owners started:\n" + out)
        before = out[:out.index(tag)]
        check(not re.search(r"thread \d+:|Starting \[", before), "an owner started before the rejection:\n" + out)
        check(echo.accepted == 0, "a connection reached the upstream")
        check(returned in out, "the rejection did not return from the controller entry:\n" + out)
        print("  ok   nbthread 2 rejected with the configuration (exit %d), before any owner started; "
              "exit(1) returned from the controller entry, then the executor returned 1" % code)
    finally:
        hap.kill()

    # One owner serves.
    hap = HAProxy(binary, workdir, "one-owner", config(1)).start()
    try:
        hap.wait_ports([port])
        with connect(port) as s:
            s.sendall(b"one-owner")
            s.shutdown(socket.SHUT_WR)
            check(recv_eof(s) == b"one-owner<EOF-SEEN>", "one owner did not proxy")
        code = hap.stop()
        out = hap.output()
        check(code == 0, "exit status %s:\n%s" % (code, out))
        check("TEST BUILD: the controller entry returned 0, then the socket-mux executor returned 0" in out,
              "the controller entry did not return:\n" + out)
        print("  ok   one owner proxies a half-closed exchange and stops cleanly, through the executor")
    finally:
        hap.kill()


# ---------------------------------------------------------------------------
# One owner per mTCP core (TEST BUILD)
# ---------------------------------------------------------------------------

def cores(binary, workdir, rule_text, count):
    port = free_port()

    def config(threads, uport, syslog_port=None):
        return """global
%s    hard-stop-after 5s
%sdefaults
    mode tcp
%s    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend fe
    bind 127.0.0.1:%d
    default_backend be
backend be
    server s1 127.0.0.1:%d
""" % ("    nbthread %d\n" % threads if threads else "",
       "    log 127.0.0.1:%d local0\n" % syslog_port if syslog_port else "",
       "    log global\n    log-format \"owner=%[thread]\"\n" if syslog_port else "", port, uport)

    def check_only(name, cfg):
        path = os.path.join(workdir, name + ".cfg")
        with open(path, "w") as f:
            f.write(cfg)
        return subprocess.run([binary, "-c", "-f", path], capture_output=True, text=True, timeout=WAIT)

    tag = "[socket-mux:mtcp-cores]"
    # TEST BUILD report: exit() returned from the controller entry, then the
    # executor returned
    returned = "TEST BUILD: the controller entry returned 1 from exit(1), then the socket-mux executor returned 1"
    res = check_only("cores", config(count, free_port()))
    check(res.returncode == 0, "%d owners on %d cores are rejected:\n%s%s" % (count, count, res.stdout, res.stderr))
    print("  ok   %d owners on %d simulated mTCP cores are accepted" % (count, count))
    for threads in (None, count - 1, count + 1):
        if threads == 0 or (threads is None and count == 1):
            continue
        res = check_only("other", config(threads, free_port()))
        line = next((l for l in res.stderr.splitlines() if tag in l), "")
        check(res.returncode != 0 and rule_text in line,
              "nbthread %s accepted or not rejected by the core rule:\n%s" % (threads, res.stderr))
        check(returned in res.stderr, "the rejection did not return from the controller entry:\n" + res.stderr)
        print("  ok   %s rejected: %s" % ("nbthread %d" % threads if threads else "no nbthread (one owner)",
                                          line.split(": ", 1)[-1][:110]))

    # Started for real: rejected with the configuration, before any owner
    # starts (owners report their own failures as 'thread <n>:').
    echo = Upstream("echo")
    hap = HAProxy(binary, workdir, "fewer-owners", config(count - 1 or count + 1, echo.port)).start()
    try:
        code = hap.wait_exit()
        out = hap.output()
        check(code != 0 and tag in out, "%d owner(s) started:\n" % (count - 1 or count + 1) + out)
        before = out[:out.index(tag)]
        check(not re.search(r"thread \d+:|Starting \[", before), "an owner started before the rejection:\n" + out)
        check(echo.accepted == 0, "a connection reached the upstream")
        check(returned in out, "the rejection did not return from the controller entry:\n" + out)
        print("  ok   nbthread %d rejected with the configuration (exit %d), before any owner started; "
              "exit(1) returned from the controller entry, then the executor returned 1" % (count - 1 or count + 1, code))
    finally:
        hap.kill()

    # One owner per core serves, every one of them.
    syslog = Syslog()
    hap = HAProxy(binary, workdir, "per-core", config(count, echo.port, syslog.port)).start()
    try:
        hap.wait_ports([port])
        exchanges = 32
        for i in range(exchanges):
            payload = (b"core-%02d-" % i) * (100 + i)
            with connect(port) as s:
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)
                check(recv_eof(s) == payload + b"<EOF-SEEN>", "%d owners did not proxy" % count)
        wait_for(lambda: len(syslog.owners) >= exchanges, "%d stream logs" % exchanges)
        served = sorted(set(syslog.owners))
        check(served == list(range(count)), "streams served by owners %s instead of all %d" % (served, count))
        code = hap.stop()
        out = hap.output()
        check(code == 0, "exit status %s:\n%s" % (code, out))
        check("TEST BUILD: the controller entry returned 0, then the socket-mux executor returned 0" in out,
              "the controller entry did not return:\n" + out)
        print("  ok   %d owners on %d cores: %d half-closed exchanges complete, served by owners %s, clean "
              "SIGTERM exit through the executor" % (count, count, exchanges, served))
    finally:
        hap.kill()


# ---------------------------------------------------------------------------
# Descriptor tables reserved for INT_MAX values (TEST BUILD)
# ---------------------------------------------------------------------------

def proc_status(pid):
    status = {}
    with open("/proc/%d/status" % pid) as f:
        for line in f:
            name, _, value = line.partition(":")
            status[name] = value.split()
    return status


def reservation(binary, workdir):
    GiB, MiB = 1 << 30, 1 << 20
    for owners in (1, 2):
        echo, web = Upstream("echo"), Upstream("http")
        tcp_port, http_port = free_port(), free_port()
        config = """global
    nbthread %d
    hard-stop-after 5s
defaults
    timeout connect 2s
    timeout client 10s
    timeout server 10s
frontend tcp
    mode tcp
    bind 127.0.0.1:%d
    default_backend echo
frontend web
    mode http
    bind 127.0.0.1:%d
    default_backend web
backend echo
    mode tcp
    server s1 127.0.0.1:%d
backend web
    mode http
    server s1 127.0.0.1:%d
""" % (owners, tcp_port, http_port, echo.port, web.port)
        hap = HAProxy(binary, workdir, "reservation-%d" % owners, config).start()
        try:
            hap.wait_ports([tcp_port, http_port])
            for i in range(8):
                data = (b"reserve-%02d-" % i) * 500
                with connect(tcp_port) as s:
                    s.sendall(data)
                    s.shutdown(socket.SHUT_WR)
                    check(recv_eof(s) == data + b"<EOF-SEEN>", "TCP half-close failed")
            with connect(http_port) as s:
                for i in range(8):
                    check(http_get(s, b"/r-%d" % i) == (200, b"echo:/r-%d" % i), "HTTP keep-alive failed")
            status = proc_status(hap.proc.pid)
            vm_size = int(status["VmSize"][0]) * 1024
            vm_rss = int(status["VmRSS"][0]) * 1024
            # fdtab alone is 64 bytes per entry: 128 GiB per owner
            check(vm_size >= owners * 128 * GiB,
                  "%d MiB of address space for %d owner(s): tables not reserved for INT_MAX descriptors" % (
                      vm_size // MiB, owners))
            check(vm_rss < 128 * MiB, "%d MiB resident: the reservations were committed" % (vm_rss // MiB))
            code = hap.stop()
            out = hap.output()
            check(code == 0, "exit status %s:\n%s" % (code, out))
            check("ALERT" not in out, "alerts:\n" + out)
            print("  ok   %d owner(s): tables for INT_MAX descriptors each, %d GiB of address space, %d MiB "
                  "resident after traffic, clean SIGTERM exit" % (owners, vm_size // GiB, vm_rss // MiB))
        finally:
            hap.kill()

    # Without the address space, the owner reports which reservation failed
    # and why, and the process stops.
    path = os.path.join(workdir, "reservation-as.cfg")
    with open(path, "w") as f:
        f.write("global\n    nbthread 1\ndefaults\n    mode tcp\n    timeout connect 1s\n    timeout client 1s\n"
                "    timeout server 1s\nfrontend fe\n    bind 127.0.0.1:%d\n    default_backend be\n"
                "backend be\n    server s1 127.0.0.1:%d\n" % (free_port(), free_port()))
    start = time.monotonic()
    res = subprocess.run(["sh", "-c", 'ulimit -v 4194304 && exec "$0" "$@"', binary, "-f", path],
                         capture_output=True, text=True, timeout=WAIT)
    line = next((l for l in res.stderr.splitlines() if "cannot reserve" in l), "")
    check(res.returncode != 0 and "fdtab table" in line and "RLIMIT_AS=4096 MiB" in line,
          "a 4 GiB address-space limit was not reported:\n" + res.stdout + res.stderr)
    print("  ok   with RLIMIT_AS 4 GiB: exit %d after %.2fs: %s" % (
        res.returncode, time.monotonic() - start, line.split("] : ", 1)[-1][:200]))


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("ownership", "smoke", "h2", "reject", "owners", "cores",
                                                "reservation") or (
            len(sys.argv) > 3 and sys.argv[1] not in ("ownership", "owners", "cores", "h2")) or (
            sys.argv[1] in ("owners", "h2") and len(sys.argv) != 4) or (
            sys.argv[1] == "cores" and (len(sys.argv) != 5 or not sys.argv[4].isdigit() or int(sys.argv[4]) < 1)):
        sys.exit(__doc__)
    mode, binary = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory(prefix="haproxy-contracts-") as workdir:
        if mode == "smoke":
            smoke(binary, workdir)
        elif mode == "h2":
            print("HTTP/2 preface on HTTP/1 frontends: socket-mux linux variant against stock HAProxy (control)")
            h2(binary, sys.argv[3], workdir)
        elif mode == "reservation":
            print("Descriptor tables reserved for INT_MAX values. TEST BUILD: the Linux socket-mux variant "
                  "compiled with gVisor's descriptor range (NET_MUX_TEST_FD_LIMIT=INT_MAX), not gVisor itself")
            reservation(binary, workdir)
        elif mode == "reject":
            print("AC-8: configurations rejected by HAProxy on socket-mux owners")
            reject(binary, workdir)
        elif mode == "owners":
            print("AC-5: F-Stack and Demikernel network-owner limit. TEST BUILD: the Linux socket-mux variant "
                  "compiled with their limit (SOCKET_MUX_MAX_OWNERS=1), not F-Stack or Demikernel itself")
            owners(binary, workdir, sys.argv[3])
        elif mode == "cores":
            print("AC-5: one owner per mTCP core. TEST BUILD: the Linux socket-mux variant compiled with the mTCP "
                  "core rule for %s simulated cores (NET_MUX_TEST_MTCP_CORES), not mTCP itself" % sys.argv[4])
            cores(binary, workdir, sys.argv[3], int(sys.argv[4]))
        else:
            print("AC-6 ownership and lifecycle cases. SIMULATION: real patched HAProxy (DEBUG_STRICT=2) on the "
                  "hermetic socket-mux test double, not a network engine; not evidence for any real backend.")
            suite = OwnershipSuite(binary, workdir)
            cases = ["case_" + name for name in sys.argv[3:]] or suite.cases()
            unknown = [name[5:] for name in cases if name not in suite.cases()]
            if unknown:
                sys.exit("unknown ownership case(s): %s" % ", ".join(unknown))
            failed = []
            for name in cases:
                start = time.monotonic()
                try:
                    detail = getattr(suite, name)() or ""
                    print("  ok   %-34s %5.2fs  %s" % (name[5:], time.monotonic() - start, detail))
                except (Failure, OSError) as exc:
                    failed.append(name)
                    print("  FAIL %-34s %s: %s" % (name[5:], type(exc).__name__, exc))
            if failed:
                sys.exit("%d ownership case(s) failed: %s" % (len(failed), ", ".join(failed)))
            print("  %d ownership cases passed (simulation)" % len(cases))


if __name__ == "__main__":
    main()
