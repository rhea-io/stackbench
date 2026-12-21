#!/usr/bin/env python3
"""AC-7 lifecycle of HAProxy on the real Linux socket-mux backend.

    linux.py <haproxy socket-mux linux variant> [--gvisor <gvisor variant>]
             [--seastar <seastar variant>] [--owner-identity-probe <test build>]
             [--owner-failure-probe <test build>]

Real traffic on loopback, no simulation. With one and two network owners and
evalsync coordination:
  - readiness and measurement are reported only once every owner listens
    (checked in /proc before the first connection), and every owner serves;
  - TCP-mode and HTTP/1.1 proxying with client write half-close, large and
    backpressured responses, concurrent clients and keep-alive;
  - SIGTERM (one owner) or SIGINT (two owners) exits 0 with the evalsync DONE
    state and the end of measurement; no descriptor or thread outlives the
    traffic (/proc); the listening ports can be bound again afterwards.
Then a failed bind (on the first or the second owner), rejected
configurations and, with the gVisor variant, an engine that cannot start
must exit non-zero within bounded time without ever being reported ready.
With the Seastar variant, only its refusal to start without Seastar's native
network stack is checked: no Seastar network runs in the build sandbox, so
this is no evidence for the native stack. The owner identity probe (TEST
BUILD, the Linux variant whose owner 1 claims to run on another shard) checks
that such an owner aborts the startup. The owner failure probe (TEST BUILD,
the Linux variant whose owner 1 fails once it served until its stop, as an
engine's worker teardown may) checks the report of an owner failing after
the measurement started: an evalsync abort (ERROR, never the end of
measurement or DONE), a non-zero exit within bounded time once every owner
was joined with no TCP socket left, and the ports released; with one owner,
where owner 1 does not exist, the same build stops with DONE.
"""

import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from evalsync.manager import ExperimentManager
from evalsync.proto.sync_pb2 import ServiceState

from baseline import payload, receive, receive_eof, require, send_bytes
from contracts import Upstream, free_port

CLIENT = "haproxy"
HOST = "127.0.0.1"


class Origin(Upstream):
    """contracts.Upstream plus 'web': an HTTP/1.1 keep-alive server answering
    /size/<n> with <n> bytes of payload(n) and any other path with
    'echo:<path>'."""

    def _web(self, conn):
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
                    if path.startswith(b"/size/"):
                        size = int(path[6:])
                        body = payload(size % 251, size)
                    else:
                        body = b"echo:" + path
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            except OSError:
                return


class Response:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body


def read_response(sock, deadline, buf):
    """Reads one HTTP/1.1 response with a Content-Length; <buf> carries the
    bytes already received on this connection."""
    while b"\r\n\r\n" not in buf:
        data = receive_bytes(sock, deadline)
        require(data, "EOF in HTTP headers")
        buf.extend(data)
    head, _, rest = bytes(buf).partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers[name.strip().lower()] = value.strip()
    size = int(headers.get(b"content-length", b"0"))
    body = bytearray(rest)
    while len(body) < size:
        data = receive_bytes(sock, deadline)
        require(data, "EOF in HTTP body after %d of %d bytes" % (len(body), size))
        body.extend(data)
    buf[:] = body[size:]
    return Response(int(lines[0].split(b" ")[1]), headers, bytes(body[:size]))


def receive_bytes(sock, deadline):
    return receive(sock, 65536, deadline)


def connect(port, receive_buffer=None):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if receive_buffer:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
    sock.settimeout(10)
    sock.connect((HOST, port))
    return sock


def coordinated_env(experiment):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("EVALSYNC_", "GVISOR_"))}
    env.update(EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID=CLIENT)
    return env


def process_sockets(pid):
    inodes = set()
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            link = os.readlink(f"/proc/{pid}/fd/{fd}")
        except FileNotFoundError:
            continue
        if link.startswith("socket:["):
            inodes.add(link[8:-1])
    return inodes


def tcp_sockets(pid, listening=False, ports=None):
    """TCP sockets held by <pid>, optionally only listeners on <ports>."""
    found = set()
    for line in Path(f"/proc/{pid}/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        port = int(fields[1].split(":")[1], 16)
        if listening and (fields[3] != "0A" or port not in ports):
            continue
        found.add(fields[9])
    return found & process_sockets(pid)


def counts(pid):
    return len(os.listdir(f"/proc/{pid}/fd")), len(os.listdir(f"/proc/{pid}/task"))


def config(owners, tcp_port, http_port, echo_port, web_port):
    return f"""global
    nbthread {owners}
    hard-stop-after 10s
defaults
    timeout connect 2s
    timeout client 20s
    timeout server 20s
frontend tcp
    mode tcp
    bind {HOST}:{tcp_port}
    default_backend echo
frontend web
    mode http
    bind {HOST}:{http_port}
    http-after-response set-header x-owner %[thread]
    default_backend web
backend echo
    mode tcp
    server s1 {HOST}:{echo_port}
backend web
    mode http
    http-reuse never
    server s1 {HOST}:{web_port}
"""


class Workers:
    """Runs functions in threads and reports the first failure."""

    def __init__(self):
        self.threads = []
        self.errors = []

    def start(self, function, *args):
        def run():
            try:
                function(*args)
            except BaseException as exc:
                self.errors.append(exc)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.threads.append(thread)

    def join(self, deadline):
        for thread in self.threads:
            thread.join(max(0, deadline - time.monotonic()))
        require(not any(t.is_alive() for t in self.threads), "client threads did not finish")
        if self.errors:
            raise self.errors[0]


def tcp_half_close(port, size, deadline):
    request = payload(size % 239, size)
    with connect(port) as sock:
        writer = Workers()

        def send():
            send_bytes(sock, request, deadline, (1, 4093, 65536))
            sock.shutdown(socket.SHUT_WR)
        writer.start(send)
        reply = receive_eof(sock, size + 10, deadline)
        writer.join(deadline)
    require(reply == request + b"<EOF-SEEN>", "TCP half-close: %d bytes came back instead of %d and the "
            "upstream end of input" % (len(reply), size))


def http_half_close(port, size, deadline, slow=False):
    """GET /size/<size>, then a client write half-close; with <slow>, the
    client delays reading behind a small receive buffer so that HAProxy
    waits to send on a half-closed connection."""
    with connect(port, receive_buffer=8192 if slow else None) as sock:
        send_bytes(sock, b"GET /size/%d HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n" % size, deadline)
        sock.shutdown(socket.SHUT_WR)
        if slow:
            time.sleep(0.5)
        raw = receive_eof(sock, size + 4096, deadline)
    head, _, body = raw.partition(b"\r\n\r\n")
    require(head.startswith(b"HTTP/1.1 200"), "HTTP half-close: bad status %r" % head[:40])
    require(body == payload(size % 251, size), "HTTP half-close: %d body bytes instead of %d" % (len(body), size))


def owners_seen(port, owners, deadline):
    """Opens new connections until every owner has answered one."""
    seen = set()
    for attempt in range(256):
        with connect(port) as sock:
            send_bytes(sock, b"GET /who HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", deadline)
            response = read_response(sock, deadline, bytearray())
        require(response.status == 200 and response.body == b"echo:/who", "bad owner probe response")
        seen.add(int(response.headers[b"x-owner"]))
        if len(seen) == owners:
            return attempt + 1
    raise AssertionError(f"only owners {sorted(seen)} of {owners} served 256 connections")


def wait_quiet(pid, listeners, deadline):
    while tcp_sockets(pid) != listeners:
        require(time.monotonic() < deadline, "HAProxy still holds connections: %d TCP sockets for %d listeners" % (
            len(tcp_sockets(pid)), len(listeners)))
        time.sleep(0.05)


def run_case(binary, tmp, owners):
    experiment = "haproxy-" + uuid.uuid4().hex
    manager = ExperimentManager(experiment, 1)
    echo, web = Origin("echo"), Origin("web")
    tcp_port, http_port = free_port(), free_port()
    path = tmp / f"linux-{owners}.cfg"
    path.write_text(config(owners, tcp_port, http_port, echo.port, web.port))
    log = (tmp / f"linux-{owners}.log").open("w+")
    proc = subprocess.Popen([binary, "-f", str(path)], env=coordinated_env(experiment),
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        manager.wait_for_all_measuring(timeout=20)
        require(proc.poll() is None, "HAProxy exited during startup")
        require(manager.all_workers_entered_measurement(), "readiness or measurement not reported")
        # Reported ready: every owner already listens on both frontends.
        listeners = tcp_sockets(proc.pid, listening=True, ports={tcp_port, http_port})
        require(len(listeners) == 2 * owners,
                f"{len(listeners)} listeners when ready instead of {2 * owners}")
        deadline = time.monotonic() + 120
        probes = owners_seen(http_port, owners, deadline)
        wait_quiet(proc.pid, listeners, deadline)
        before = counts(proc.pid)

        for size in (1, 65536 + 7, 2 * 1024 * 1024 + 13):
            tcp_half_close(tcp_port, size, deadline)
        for size, slow in ((0, False), (4097, False), (4 * 1024 * 1024 + 3, True)):
            http_half_close(http_port, size, deadline, slow)
        with connect(http_port) as sock:
            buf = bytearray()
            for size in (11, 70000, 1, 300000):
                send_bytes(sock, b"GET /size/%d HTTP/1.1\r\nHost: t\r\n\r\n" % size, deadline, (1, 7, 4096))
                response = read_response(sock, deadline, buf)
                require(response.status == 200 and response.body == payload(size % 251, size),
                        f"keep-alive response {size} differs")
            body = b"posted\x00\xff" * 1000
            send_bytes(sock, b"POST /posted HTTP/1.1\r\nHost: t\r\nContent-Length: %d\r\n\r\n" % len(body) + body,
                       deadline)
            response = read_response(sock, deadline, buf)
            require(response.status == 200 and response.body == b"echo:/posted", "keep-alive POST failed")
        clients = Workers()
        for i in range(8):
            clients.start(tcp_half_close, tcp_port, 100000 + i, deadline)
            clients.start(http_half_close, http_port, 50000 + i, deadline)
        clients.join(deadline)
        require(echo.eofs >= 3 + 8, f"the upstream saw {echo.eofs} client half-closes")

        wait_quiet(proc.pid, listeners, deadline)
        after = counts(proc.pid)
        require(after == before, f"descriptors/threads {before} before the traffic, {after} after")
        require(before[1] >= owners + 1, f"{before[1]} threads for {owners} owners and the controller")

        sig = signal.SIGINT if owners == 2 else signal.SIGTERM
        proc.send_signal(sig)
        code = proc.wait(timeout=15)
        require(code == 0, f"exit status {code} after {sig.name}")
        manager.wait_for_end_of_all_workers(timeout=5)
        require(manager.connected_workers.get(CLIENT) == ServiceState.DONE, "evalsync DONE missing")
        require(CLIENT in manager.measurement_done_workers, "end of measurement missing")
        for port in (tcp_port, http_port):
            with socket.socket() as released:
                released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                released.bind((HOST, port))
                released.listen()
        print(f"PASS real HAProxy Linux socket-mux owners={owners}: ready with {len(listeners)} listeners, "
              f"all owners served within {probes} connections, TCP and HTTP/1.1 half-close, backpressure, "
              f"keep-alive and concurrency, {sig.name} exit 0 with evalsync DONE and measurement end, "
              f"descriptors/threads {before[0]}/{before[1]} unchanged, ports released", flush=True)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        log.seek(0)
        output = log.read()
        log.close()
        if sys.exc_info()[0] is not None:
            print(output, flush=True)
        manager.cleanup()


def expect_failure(name, argv, text, tmp, after=()):
    """<argv> + a configuration made of <text> + <after> must exit non-zero
    within bounded time, without ever reporting to the coordinator."""
    experiment = "haproxy-fail-" + uuid.uuid4().hex
    manager = ExperimentManager(experiment, 1)
    path = tmp / "failure.cfg"
    path.write_text(text)
    try:
        start = time.monotonic()
        try:
            result = subprocess.run(argv + ["-f", str(path)] + list(after), env=coordinated_env(experiment),
                                    capture_output=True, text=True, timeout=15)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"{name}: still running after 15s")
        elapsed = time.monotonic() - start
        require(result.returncode != 0, f"{name}: exit 0:\n{result.stdout}{result.stderr}")
        time.sleep(0.5)
        require(CLIENT not in manager.connected_workers, f"{name}: reported to the coordinator")
        last = [line for line in (result.stdout + result.stderr).splitlines() if line.strip()]
        print(f"  ok   {name}: exit {result.returncode} after {elapsed:.2f}s, never reported ready "
              f"({last[-1][:100] if last else 'no output'})", flush=True)
        return result.stdout + result.stderr
    finally:
        manager.cleanup()


def failures(binary, gvisor, seastar, probe, tmp):
    upstream = free_port()
    with socket.socket() as blocker:
        blocker.bind((HOST, 0))
        blocker.listen()
        busy = blocker.getsockname()[1]
        free = free_port()
        for owners in (1, 2):
            expect_failure(f"failed bind, {owners} owner(s)", [binary],
                           config(owners, busy, free, upstream, upstream), tmp)
        # The first owner binds and waits for the others; the second fails.
        text = expect_failure("failed bind on the second owner", [binary], f"""global
    nbthread 2
defaults
    mode tcp
    timeout connect 1s
    timeout client 1s
    timeout server 1s
frontend first
    bind {HOST}:{free} thread 1
    default_backend be
frontend second
    bind {HOST}:{busy} thread 2
    default_backend be
backend be
    server s1 {HOST}:{upstream}
""", tmp)
        require("thread 1:" in text, "the second owner did not report its failure:\n" + text)
    good = config(1, free_port(), free_port(), upstream, upstream)
    expect_failure("unknown keyword", [binary], good.replace("global\n", "global\n    frobnicate\n"), tmp)
    expect_failure("rejected 'stats socket'", [binary],
                   good.replace("global\n", f"global\n    stats socket {tmp}/stats.sock\n"), tmp)
    expect_failure("'nbthread 2' with 'thread-groups 1'", [binary],
                   good.replace("nbthread 1", "nbthread 2\n    thread-groups 1"), tmp)
    if gvisor:
        expect_failure("gVisor engine without a configured device", [gvisor], good, tmp)
    if seastar:
        # The adapter only runs Seastar's native stack, which needs a DPDK
        # port or a tap device: neither exists here, so only the refusal
        # before the engine starts is checked.
        for name, after in (("no network stack selected", ()),
                            ("POSIX network stack", ("--", "--network-stack", "posix"))):
            text = expect_failure(f"Seastar variant, {name} (refused, not native-stack evidence)",
                                  [seastar], good, tmp, after)
            require("cannot start the socket-mux controller: Protocol not supported" in text,
                    "the Seastar adapter did not refuse to start:\n" + text)
    if probe:
        text = expect_failure("owner 1 not the worker of its own shard (TEST BUILD)", [probe],
                              config(2, free_port(), free_port(), upstream, upstream), tmp)
        require("network owner 1 must be the only worker of shard 1 but runs on shard 2" in text and
                "[socket-mux:owner-identity]" in text, "the owner identity was not checked:\n" + text)


# Printed by the owner failure probe (NET_MUX_TEST_OWNER_FAILURE and
# NET_MUX_TEST_REPORT_EXIT, net_mux.c) and by the controller (src/haproxy.c).
JOINED = ("TEST BUILD: every network owner was joined, owner 1 failed after it served; "
          "the process holds 0 TCP sockets")
OWNER_FAILED = "a network owner failed (Input/output error)"
RETURNED = "TEST BUILD: the controller entry returned {0}, then the socket-mux executor returned {0}"


def owner_failure(probe, tmp):
    """TEST BUILD whose owner 1 fails once it served until its stop. With two
    owners, ready and measuring, both serving: on SIGTERM the failure reaches
    the controller through the join, which must report an evalsync abort,
    the coordinator seeing ERROR after MEASURING and never the end of
    measurement or DONE, then exit 1 within bounded time once every owner
    was joined with no TCP socket left (owners close what they opened), the
    executor returning after it; the ports can be bound again and no
    process remains. With one owner (owner 1 does not exist) the same build
    stops with DONE and exit 0: the abort comes from the failure."""
    echo, web = Origin("echo"), Origin("web")
    for owners in (2, 1):
        experiment = "haproxy-owner-failure-" + uuid.uuid4().hex
        manager = ExperimentManager(experiment, 1)
        tcp_port, http_port = free_port(), free_port()
        path = tmp / f"owner-failure-{owners}.cfg"
        path.write_text(config(owners, tcp_port, http_port, echo.port, web.port))
        log = (tmp / f"owner-failure-{owners}.log").open("w+")
        proc = subprocess.Popen([probe, "-f", str(path)], env=coordinated_env(experiment),
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            manager.wait_for_all_measuring(timeout=20)
            require(proc.poll() is None, "HAProxy exited during startup")
            require(manager.all_workers_entered_measurement(), "readiness or measurement not reported")
            listeners = tcp_sockets(proc.pid, listening=True, ports={tcp_port, http_port})
            require(len(listeners) == 2 * owners, f"{len(listeners)} listeners when ready instead of {2 * owners}")
            deadline = time.monotonic() + 60
            probes = owners_seen(http_port, owners, deadline)
            tcp_half_close(tcp_port, 65536 + 7, deadline)
            http_half_close(http_port, 4097, deadline)
            wait_quiet(proc.pid, listeners, deadline)
            threads = counts(proc.pid)[1]
            require(threads >= owners + 1, f"{threads} threads for {owners} owners and the controller")
            proc.send_signal(signal.SIGTERM)
            started = time.monotonic()
            try:
                code = proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                raise AssertionError("still running 15 s after SIGTERM")
            elapsed = time.monotonic() - started
            manager.wait_for_end_of_all_workers(timeout=5)
            state = manager.connected_workers.get(CLIENT)
            seen = ServiceState.Name(state) if state is not None else "nothing"
            log.flush()
            log.seek(0)
            output = log.read()
            require(CLIENT in manager.measuring_workers, "the measurement never started")
            if owners == 2:
                require(state == ServiceState.ERROR, f"the coordinator saw {seen} instead of the abort (ERROR) "
                        "after owner 1 failed")
                require(CLIENT not in manager.measurement_done_workers, "the end of measurement was reported")
                require(code == 1, f"exit status {code} instead of 1 after the owner failure")
                for line in (JOINED, OWNER_FAILED, RETURNED.format(1)):
                    require(line in output, f"missing '{line}' in the output:\n{output}")
                require(output.index(JOINED) < output.index(OWNER_FAILED), "the failure was reported before the join")
            else:
                require(code == 0, f"exit status {code} with one owner, which never fails")
                require(state == ServiceState.DONE and CLIENT in manager.measurement_done_workers,
                        f"the coordinator saw {seen} instead of the end of measurement and DONE")
                require("owner 1 failed" not in output and OWNER_FAILED not in output and RETURNED.format(0) in output,
                        f"one owner did not stop cleanly:\n{output}")
            require(not os.path.exists(f"/proc/{proc.pid}"), "HAProxy's process remains")
            for port in (tcp_port, http_port):
                with socket.socket() as released:
                    released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    released.bind((HOST, port))
                    released.listen()
            if owners == 2:
                print(f"PASS owner 1 failing after the measurement started (TEST BUILD), owners=2: ready and "
                      f"measuring, both owners served within {probes} connections; after SIGTERM every owner was "
                      f"joined with 0 TCP sockets left, evalsync abort (MEASURING then ERROR, no end of "
                      f"measurement, no DONE), exit {code} after {elapsed:.2f} s, executor returned, ports "
                      "released", flush=True)
            else:
                print(f"PASS the same TEST BUILD with one owner (no owner 1 to fail): SIGTERM exit 0 after "
                      f"{elapsed:.2f} s with evalsync DONE and the end of measurement", flush=True)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            log.seek(0)
            output = log.read()
            log.close()
            if sys.exc_info()[0] is not None:
                print(output, flush=True)
            manager.cleanup()


def main():
    args = sys.argv[1:]
    options = {"--gvisor": None, "--seastar": None, "--owner-identity-probe": None,
               "--owner-failure-probe": None}
    if not args or args[0] in options:
        sys.exit(__doc__)
    binary = args.pop(0)
    while args:
        if len(args) < 2 or args[0] not in options:
            sys.exit(__doc__)
        options[args[0]] = args[1]
        del args[:2]
    print("AC-7 on the real Linux socket-mux backend (loopback, no simulation)", flush=True)
    with tempfile.TemporaryDirectory(prefix="haproxy-linux-") as directory:
        tmp = Path(directory)
        for owners in (1, 2):
            run_case(binary, tmp, owners)
        failures(binary, options["--gvisor"], options["--seastar"], options["--owner-identity-probe"], tmp)
        print("PASS bounded startup failures, never reported ready", flush=True)
        if options["--owner-failure-probe"]:
            owner_failure(options["--owner-failure-probe"], tmp)


if __name__ == "__main__":
    main()
