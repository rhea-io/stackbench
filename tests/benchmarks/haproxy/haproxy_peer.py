"""Peers of HAProxy's cases: an independent upstream server, and a client running
one traffic case, as separate processes outside HAProxy's stack (moved from
benchmarks/haproxy/tests/runtime_peer.py, with the helpers it took from
baseline.py).

    haproxy_peer.py upstream --control SOCKET --address ADDRESS --haproxy-address ADDRESS [--ports JSON]
    haproxy_peer.py client --case NAME --case-id ID --control SOCKET --address ADDRESS
                           --haproxy-address ADDRESS [--ports JSON] --owners N --seconds S
                           --half-closed-seconds B --output FILE
    haproxy_peer.py load-check --address ADDRESS --haproxy-address ADDRESS --port PORT
                               --manifest FILE --paths PATH,... --seconds S --output FILE

HAProxy's servers are the upstream's listeners, so every proxied connection is
an outbound TCP connection opened by HAProxy's own network stack. In the guest
both peers run in the client namespace (guest.py); the self-tests run them on
loopback. The cases keep the semantics of baseline.py (fragmented payloads,
backpressure, half-closes in both orders, refusal and resets on either side,
keep-alive) at larger sizes, through TCP-mode and HTTP/1.1 frontends. The
client and the upstream share only a Unix control socket: the client arms the
upstream's behaviour for its next connections, both exchange events, and the
upstream reports what it received; all case data crosses HAProxy.

The measurement's load (guest.py measure(), Xylem's HTTP/1.1 keep-alive GETs
through HAProxy's load frontend) is answered by h2o, not by this upstream:
load-check fetches each load document once through HAProxy before the sweep
and checks its status, framing and bytes against h2o's document manifest
(tests/benchmarks/h2o/h2o_documents.py).

Standard library only: run by the plugin's interpreter in the guest.
"""
import argparse
import collections
import hashlib
import itertools
import json
from pathlib import Path
import select
import signal
import socket
import struct
import sys
import threading
import time
import traceback

MiB = 1 << 20
FRAGMENTS = (1, 13, 257, 4093, 8191, 65536)
# HAProxy's 'timeout connect'; a refusal or a reset must close the client well
# before it, so that a timeout is never mistaken for handling.
CONNECT_TIMEOUT = 5
CLOSE_SECONDS = 4
# Upper bound of one HTTP request on the upstream.
REQUEST_SECONDS = 60
PORTS = dict(frontend={"tcp": 8001, "tcp-refused": 8002, "http": 8080, "http-refused": 8081},
             upstream={"tcp": 9001, "tcp-refused": 9002, "http": 9080, "http-refused": 9003})

# The half-close cases must see a stack end a half-closed connection that is
# still in use, on any build of it: HAProxy declares tests/stacks' workload
# requirement that half-closed connections are reclaimed promptly
# (stacks.HALF_CLOSED_RECLAIMED; host.py requirements), under which a stack's
# own half-close timers fire within stacks.HALF_CLOSED_SECONDS (on VPP: CLOSE_WAIT
# from the peer's FIN on HAProxy's frontend connection once its client
# half-closed, FIN_WAIT_2 on the server connection once HAProxy forwarded that
# half-close in TCP mode, and the drain of what is queued at the
# application's close; stacks.native says why and how). The guest passes that
# bound to the clients (--half-closed-seconds). The slow-response cases
# outlast it four times over within an 8 s deadline, the slow-reader cases
# drain for READER_DRAINS times it.

# The slow response of the half-close cases: SLOW_CHUNKS chunks of SLOW_CHUNK
# bytes, the first one as soon as the upstream has the whole request, each
# next one SLOW_PAUSE after the previous one was due, so that the last one
# leaves SLOW_SECONDS or more after the first, then the upstream closes. Every
# pause stays far below HAProxy's 'timeout client' and 'timeout server'.
SLOW_CHUNKS = 17
SLOW_CHUNK = 512 * 1024 + 3
SLOW_PAUSE = 0.25
SLOW_SECONDS = (SLOW_CHUNKS - 1) * SLOW_PAUSE
SLOW_CASES = ("tcp-client-half-close-slow-response", "http-client-half-close-slow-response")
# The slow readers of the half-close cases: the client half-closes after its
# request, the upstream sends the whole READER_BYTES response at once and
# closes, and the client reads it at reader_rate() (at most READER_READ bytes
# ahead of that rate) behind a READER_RCVBUF receive buffer. HAProxy then
# writes the end of the response and closes its client connection, as it
# closes a half-closed client once its response is written, about
# READER_EXTRA / reader_rate() after the half-close, while everything the
# client has not read yet is still queued in HAProxy's stack: on VPP a full
# VCL transmit FIFO, READER_QUEUED (1 MiB, vcl_cfg.c; tests/stacks' vcl.conf
# keeps it), on a stack with a larger buffer the whole response. Draining it
# takes READER_DRAINS times the half-closed bound (reader_drain()): a
# stack that bounds the drain after the application's close and then
# discards what is still queued (VPP's tcp_timer_waitclose_handler, tcp.c,
# unless ACK progress extends the bound) ends the response early with a FIN,
# and the client's digest shows it. A client reading at full speed instead
# takes everything within milliseconds of HAProxy's close, before any such
# bound, which is why the other cases cannot see it.
READER_QUEUED = 1 << 20
READER_DRAINS = 3
# beyond the FIFO: the client's receive buffer, HAProxy's own buffer, data in flight
READER_EXTRA = 128 * 1024 + 7
READER_BYTES = READER_QUEUED + READER_EXTRA
READER_RCVBUF = 16384
READER_READ = 4096
READER_CASES = ("tcp-client-half-close-slow-reader", "http-client-half-close-slow-reader")

# The backpressure cases: one peer does not read, and the other must find its
# connection blocked (send_until_blocked) within BLOCK_LIMIT bytes. That is
# more than any stack holds between the two peers, so a stack or an adapter
# that buffers without bound never blocks its sender and fails. The most the
# stacks hold on that path, receiving on one connection of HAProxy and sending
# on the other, by their sources:
#   Seastar     96 MiB + 208 KiB: a 32 MiB receive queue (tcp.hh
#               max_receive_buf_size), as much again in the data source, which
#               takes the whole queue at once and so reopens the window
#               (native-stack-impl.hh get(), tcp.hh read()), and a 32 MiB send
#               queue (max_queue_space) that takes one more write of up to
#               212992 bytes just below its limit (socket-mux's seastar.cc)
#   gVisor      96 MiB: a send buffer tuned up to 64 MiB, and a window of half
#               a receive buffer tuned up to 64 MiB (bridge/core.go maxBufferSize)
#   ntcp        36 MiB: 32 MiB receive and 4 MiB send, tuned (its status's buffers)
#   Caladan     32 MiB: its receive window (tcp.h TCP_DEFAULT_WIN); it sends
#               within the peer's window
#   Linux       10 MiB: the guest's tcp_rmem and tcp_wmem maxima, 6 and 4 MiB
#   the others  1 to 4 MiB
# HAProxy adds three 16 KiB buffers (the HTTP/1 mux's two and the channel's),
# the sending peer 32 KiB (twice its SO_SNDBUF) and the peer that does not read
# 128 KiB (twice its SO_RCVBUF), or the 6 MiB of the guest's tcp_rmem in the
# HTTP upload, whose upstream sets none: 103 MiB at most.
BLOCK_LIMIT = 128 * MiB
# Once blocked, the sender sends at least RESUMED_BYTES more, and
# BACKPRESSURED_BYTES in all if that is more (backpressured_size()): what is
# left to drain is what the stack holds and a bounded rest. ntcp, which held
# 0.4 MiB, took 2.8 s for the other 31.6 MiB on a VF; the rest of BLOCK_LIMIT
# would take it 11 s of the case's 16 s. An HTTP body's length is thus unknown
# when its head is sent: both are chunked.
BACKPRESSURED_BYTES = 32 * MiB
RESUMED_BYTES = 8 * MiB
CHUNK = 65536
LAST_CHUNK = b"0\r\n\r\n"


# One upstream control request, all of it (host.py CONTROL_SECONDS).
CONTROL_SECONDS = 5
# Process-directed cancellation reaches only the main thread of a peer.
CANCELLATION_SIGNALS = {signal.SIGINT, signal.SIGTERM}


# ---------------------------------------------------------------------------
# Socket helpers (baseline.py)
# ---------------------------------------------------------------------------

def require(condition, message):
    if not condition:
        raise AssertionError(message)


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("case deadline expired")
    return left


def ready(sock, deadline, write=False):
    while True:
        readable, writable, _ = select.select([] if write else [sock],
                                               [sock] if write else [], [], min(0.2, remaining(deadline)))
        if readable or writable:
            return


def send_bytes(sock, data, deadline, fragments=(65536,)):
    view = memoryview(data)
    offset = 0
    fragment = 0
    while offset < len(view):
        end = min(offset + fragments[fragment % len(fragments)], len(view))
        while offset < end:
            ready(sock, deadline, write=True)
            try:
                sent = sock.send(view[offset:end])
            except BlockingIOError:
                continue
            require(sent > 0, "socket stopped accepting bytes")
            offset += sent
        fragment += 1


def receive(sock, size, deadline):
    while True:
        ready(sock, deadline)
        try:
            return sock.recv(size)
        except BlockingIOError:
            continue


def receive_exact(sock, size, deadline):
    result = bytearray()
    while len(result) < size:
        data = receive(sock, size - len(result), deadline)
        require(data, f"unexpected EOF after {len(result)} of {size} bytes")
        result.extend(data)
    return bytes(result)


def receive_eof(sock, limit, deadline):
    result = bytearray()
    while True:
        data = receive(sock, min(65536, limit + 1 - len(result)), deadline)
        if not data:
            return bytes(result)
        result.extend(data)
        require(len(result) <= limit, f"received more than {limit} bytes")


def expect_closed(sock, deadline):
    try:
        data = receive(sock, 1, deadline)
    except ConnectionResetError:
        return
    require(data == b"", f"expected EOF or reset, received {data!r}")


def payload(seed, size):
    pattern = bytes((i * 73 + seed) % 256 for i in range(256)) + bytes([seed])
    return (pattern * (size // len(pattern) + 1))[:size]


def backpressured_size(blocked, tail):
    """The bytes of a backpressure case's payload once its sender blocked after
    <blocked> bytes; <tail>: the odd bytes at its end, each case's own."""
    return max(BACKPRESSURED_BYTES, blocked + RESUMED_BYTES) + tail


def chunked(body):
    """<body> as HTTP/1.1 chunks of CHUNK bytes, without the LAST_CHUNK that ends
    them. A longer or shorter prefix of the same body has the same whole chunks,
    so a sender can settle the length after it blocked."""
    view = memoryview(body)
    return b"".join(part for start in range(0, len(view), CHUNK) for chunk in (view[start:start + CHUNK],)
                    for part in (b"%x\r\n" % len(chunk), chunk, b"\r\n"))


def send_until_blocked(sock, data, deadline):
    view = memoryview(data)
    offset = 0
    blocked_since = None
    while offset < len(view):
        remaining(deadline)
        try:
            sent = sock.send(view[offset:offset + 65536])
            require(sent > 0, "socket stopped accepting bytes")
            offset += sent
            blocked_since = None
        except BlockingIOError:
            now = time.monotonic()
            if blocked_since is None:
                blocked_since = now
            if now - blocked_since >= 0.3:
                require(offset > 0, "sender blocked before transferring any bytes")
                return offset
            select.select([], [sock], [], min(0.05, remaining(deadline)))
    raise AssertionError(f"backpressure was not observed after {offset} bytes")


def close_socket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


class Task:
    def __init__(self, name, function, start=True):
        self.name = name
        self.error = None

        def run():
            try:
                signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
                function()
            except BaseException as exc:
                self.error = exc

        self.thread = threading.Thread(target=run, name=name, daemon=True)
        if start:
            self.start()

    def start(self):
        # The new thread inherits the blocked mask before it runs any Python code.
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
        try:
            self.thread.start()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def join(self, deadline):
        while self.thread.is_alive():
            self.thread.join(min(0.05, remaining(deadline)))
        if self.error is not None:
            raise RuntimeError(f"{self.name} failed: {self.error}") from self.error


def join_writer(task, deadline, sock):
    error = sys.exc_info()[1]
    if error is not None:
        close_socket(sock)
    try:
        task.join(deadline)
    except BaseException as join_error:
        # Unblock the writer and account for it.
        close_socket(sock)
        try:
            task.join(time.monotonic() + 5)
        except BaseException as cleanup_error:
            if task.thread.is_alive():
                raise
            if error is not None:
                print(f"{task.name} cleanup: {cleanup_error}", flush=True)
        if error is None:
            raise
        if task.thread.is_alive():
            raise join_error


def reader_drain(half_closed_seconds):
    """The seconds the slow readers take to drain READER_QUEUED: READER_DRAINS
    times the bound of a stack's half-close timers (stacks.HALF_CLOSED_SECONDS)."""
    return READER_DRAINS * half_closed_seconds


def reader_rate(half_closed_seconds):
    """The slow readers' rate in bytes per second."""
    return READER_QUEUED // reader_drain(half_closed_seconds)


def half_close_plan(half_closed_seconds, timers):
    """The half-close timers the slow-response cases outlast and the
    slow-reader cases exceed after HAProxy's close, for the results: their
    bound and the timers {TCP state: seconds} the case's stack runs
    (stacks.native.half_close_timers)."""
    rate = reader_rate(half_closed_seconds)
    return dict(half_closed_seconds=half_closed_seconds, timers=dict(timers), cases=list(SLOW_CASES),
                slow_seconds=SLOW_SECONDS, slow_pause=SLOW_PAUSE, slow_bytes=SLOW_CHUNKS * SLOW_CHUNK,
                readers=dict(cases=list(READER_CASES), bytes=READER_BYTES, rate=rate,
                             receive_buffer=READER_RCVBUF, queued=READER_QUEUED,
                             drain_seconds=reader_drain(half_closed_seconds), seconds=round(READER_BYTES / rate, 3)))


# Per-session log lines (haproxy_diagnostics.LogReceiver): bytes from the client
# (%U) and to the client (%B), termination state and timers, the owner, both
# connections' addresses, the frontend connection's error and every entity's
# termination events (term_events, HAProxy 3.2; computed in memory).
SESSION_FIELDS = ("%ft %b/%s ci=%ci:%cp bi=%bi:%bp thread=%[thread] {timers} U=%U B=%B {status}"
                  "conns=%ac/%fc/%bc/%sc/%rc fc_err=%[fc_err] tevts=%[term_events]")
TCP_LOG_FORMAT = SESSION_FIELDS.format(timers="Tw=%Tw Tc=%Tc Tt=%Tt", status="ts=%ts ")
HTTP_LOG_FORMAT = SESSION_FIELDS.format(timers="TR=%TR Tw=%Tw Tc=%Tc Tr=%Tr Ta=%Ta Tt=%Tt",
                                        status="ST=%ST ts=%tsc ") + " %{+Q}r"


def haproxy_config(owners, haproxy_address, peer_address, ports=PORTS, log=None, load=None):
    """Two TCP-mode and two HTTP/1.1 frontends; each '-refused' backend names
    an upstream port that is bound but not listening. <log>: a syslog target
    receiving one line per session, the path of a Unix datagram socket
    (haproxy_diagnostics.LogReceiver; an 'address:port' would be UDP).
    <load>: (frontend port, upstream port) of the measurement: an HTTP/1.1
    frontend proxying to h2o's listener on <peer_address> (guest.py measure()),
    logging nothing (a line per request would load the log receiver and
    HAProxy with the sweep's millions).

    A datagram log target is a native Linux socket on every backend: HAProxy's
    __do_send_log (src/log.c, not patched) opens it lazily per thread with
    libc's socket() and sends with sendmsg(MSG_DONTWAIT), never inserts it in
    an owner's descriptor table and never polls it; no backend library
    interposes these calls, and the socket-mux validator accepts it (it
    rejects fd, stdout, stderr, ring and backend targets)."""
    front, up = ports["frontend"], ports["upstream"]
    sections = []
    for name, mode in (("tcp", "tcp"), ("tcp-refused", "tcp"), ("http", "http"), ("http-refused", "http")):
        owner = "    http-after-response set-header x-owner %[thread]\n" if name == "http" else ""
        logging = ""
        if log:
            logging = (f"    option {mode}log\n    log-format \""
                       f"{TCP_LOG_FORMAT if mode == 'tcp' else HTTP_LOG_FORMAT}\"\n")
        sections.append(f"frontend {name}\n    mode {mode}\n    bind {haproxy_address}:{front[name]}\n"
                        f"{owner}{logging}    default_backend {name}\n")
    for name, mode in (("tcp", "tcp"), ("tcp-refused", "tcp"), ("http", "http"), ("http-refused", "http")):
        sections.append(f"backend {name}\n    mode {mode}\n    server upstream {peer_address}:{up[name]}\n")
    if load:
        frontend, upstream = load
        sections.append(f"frontend load\n    mode http\n    bind {haproxy_address}:{frontend}\n    no log\n"
                        f"    default_backend load\n"
                        f"backend load\n    mode http\n    server h2o {peer_address}:{upstream}\n")
    return (f"global\n    nbthread {owners}\n    maxconn 4096\n    hard-stop-after 10s\n"
            f"defaults\n" + (f"    log {log} format raw local0 info\n" if log else "")
            + f"    retries 0\n    timeout connect {CONNECT_TIMEOUT}s\n    timeout client 30s\n"
            "    timeout server 30s\n" + "".join(sections))


def describe(error):
    return f"{type(error).__name__}: {error}"


def check_bytes(got, expected, what):
    if got == expected:
        return
    limit = min(len(got), len(expected))
    offset = 0
    while offset < limit and got[offset:offset + 65536] == expected[offset:offset + 65536]:
        offset += 65536
    while offset < limit and got[offset] == expected[offset]:
        offset += 1
    raise AssertionError(f"{what}: {len(got)} bytes instead of {len(expected)}, first difference at byte {offset}")


def digest(data):
    return b"length=%d sha256=%s" % (len(data), hashlib.sha256(data).hexdigest().encode())


def send_rest(sock, data, deadline):
    """The rest of a payload once backpressure was observed. The small send
    buffer that made it visible would now only slow the transfer: below one
    loopback segment, every send waits for a delayed acknowledgement."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * MiB)
    send_bytes(sock, data, deadline, (127, 16381, 65536))


def send_until_closed(sock, data, deadline):
    """Sends <data> while watching for the end of the connection. Returns
    ('fin' or 'rst', bytes sent) once the peer ended it, or (None, bytes
    sent) if everything was sent."""
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        readable, writable, _ = select.select([sock], [sock], [], min(0.2, remaining(deadline)))
        if readable:
            try:
                data = sock.recv(1 << 16)
                if not data:
                    return "fin", offset
                raise AssertionError(f"received {data[:40]!r} while sending the response")
            except ConnectionResetError:
                return "rst", offset
            except BlockingIOError:
                pass
        if writable:
            try:
                offset += sock.send(view[offset:offset + 65536])
            except (ConnectionResetError, BrokenPipeError):
                return "rst", offset
            except BlockingIOError:
                pass
    return None, offset


def send_paced(sock, data, deadline, what):
    """Sends <data> in SLOW_CHUNKS chunks, chunk <i> SLOW_PAUSE x <i> after
    the first at the earliest, so that the last one leaves SLOW_SECONDS or
    more after the first. Returns the seconds from the first chunk to the end
    of the last; a failure names how much was sent and when."""
    view = memoryview(data)
    size = -(-len(view) // SLOW_CHUNKS)
    started = time.monotonic()
    sent = 0
    try:
        for index in range(SLOW_CHUNKS):
            pause = started + index * SLOW_PAUSE - time.monotonic()
            if pause > 0:
                time.sleep(min(pause, remaining(deadline)))
            chunk = view[index * size:(index + 1) * size]
            send_bytes(sock, chunk, deadline)
            sent += len(chunk)
    except (OSError, TimeoutError) as error:
        raise AssertionError(f"{what}: {describe(error)} after {sent} of {len(view)} bytes, "
                             f"{time.monotonic() - started:.2f} s into the response") from error
    return time.monotonic() - started


def pending_after(sock, buffer):
    """What follows a complete request at once: 'nothing', or 'eof' if the
    connection already ended. Any byte is a framing error."""
    require(not buffer, f"{len(buffer)} bytes after the request")
    readable, _, _ = select.select([sock], [], [], 0)
    if not readable:
        return "nothing"
    try:
        data = sock.recv(1)
    except BlockingIOError:
        return "nothing"
    require(not data, f"received {data!r} after the request")
    return "eof"


def observe_close(sock, deadline):
    """Waits for the peer's end of the connection: 'fin' or 'rst'."""
    try:
        data = receive(sock, 1, deadline)
    except ConnectionResetError:
        return "rst"
    require(data == b"", f"received {data!r} instead of the end of the connection")
    return "fin"


class Tally:
    def __init__(self):
        self.lock = threading.Lock()
        self.sent = self.received = 0

    def add(self, sent=0, received=0):
        with self.lock:
            self.sent += sent
            self.received += received


class Counted:
    """A socket counting the payload bytes it sends and receives."""

    def __init__(self, sock, tally):
        self.sock, self.tally = sock, tally

    def send(self, data):
        sent = self.sock.send(data)
        self.tally.add(sent=sent)
        return sent

    def recv(self, size):
        data = self.sock.recv(size)
        self.tally.add(received=len(data))
        return data

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()
        return False


def parse_head(raw):
    lines = raw.split(b"\r\n")
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        require(sep, f"malformed HTTP header {line[:80]!r}")
        headers[name.strip().lower()] = value.strip()
    return lines[0], headers


def http_request(method, path, body=b"", close=False):
    head = f"{method} {path} HTTP/1.1\r\nHost: haproxy.test\r\n"
    if body or method == "POST":
        head += f"Content-Length: {len(body)}\r\n"
    if close:
        head += "Connection: close\r\n"
    return head.encode() + b"\r\n" + bytes(body)


class Response:
    def __init__(self, status, headers, body, framing):
        self.status, self.headers, self.body, self.framing = status, headers, body, framing


class HttpReader:
    """HTTP/1.1 responses framed by Content-Length, chunked encoding or the end
    of the connection, and the upstream's chunked request bodies (<buffer>: what
    it has read beyond the request's head)."""

    def __init__(self, sock, deadline, buffer=None):
        self.sock, self.deadline = sock, deadline
        self.buffer = bytearray() if buffer is None else buffer

    def more(self):
        data = receive(self.sock, 1 << 16, self.deadline)
        self.buffer.extend(data)
        return data

    def until(self, marker, limit, what):
        while marker not in self.buffer:
            require(len(self.buffer) <= limit, f"{what} longer than {limit} bytes")
            require(self.more(), f"EOF in {what}")
        index = self.buffer.index(marker)
        data = bytes(self.buffer[:index])
        del self.buffer[:index + len(marker)]
        return data

    def exact(self, size, what):
        while len(self.buffer) < size:
            require(self.more(), f"EOF in {what} after {len(self.buffer)} of {size} bytes")
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def chunks(self, limit):
        """A chunked body, to the end of its trailer."""
        body = bytearray()
        while True:
            size = int(self.until(b"\r\n", 1024, "chunk size").split(b";")[0], 16)
            if size == 0:
                while self.until(b"\r\n", 65536, "chunked trailer"):
                    pass
                return body
            require(len(body) + size <= limit, f"chunked body above {limit} bytes")
            body += self.exact(size, "chunk")
            require(self.exact(2, "chunk end") == b"\r\n", "malformed chunk end")

    def response(self, limit):
        line, headers = parse_head(self.until(b"\r\n\r\n", 65536, "HTTP response headers"))
        parts = line.split(b" ", 2)
        require(len(parts) >= 2 and parts[0] == b"HTTP/1.1" and parts[1].isdigit(), f"bad status line {line[:80]!r}")
        encoding = headers.get(b"transfer-encoding", b"").lower()
        if encoding:
            require(encoding == b"chunked", f"unexpected transfer encoding {encoding!r}")
            body, framing = self.chunks(limit), "chunked"
        elif b"content-length" in headers:
            size = int(headers[b"content-length"])
            require(size <= limit, f"response body of {size} bytes above {limit}")
            body, framing = self.exact(size, "HTTP response body"), "content-length"
        else:
            while self.more():
                require(len(self.buffer) <= limit, f"response body above {limit} bytes")
            body, framing = bytes(self.buffer), "close"
            self.buffer.clear()
        return Response(int(parts[1]), headers, bytes(body), framing)

    def at_eof(self, seconds):
        """True once HAProxy closed the connection with nothing more to read."""
        deadline = min(self.deadline, time.monotonic() + seconds)
        try:
            return not self.buffer and not receive(self.sock, 1, deadline)
        except ConnectionResetError:
            return not self.buffer
        except TimeoutError:
            return False


def control(path, request, timeout):
    """One request to the upstream's control socket, all of it within
    <timeout> seconds."""
    end = time.monotonic() + timeout

    def left():
        seconds = end - time.monotonic()
        if seconds <= 0:
            raise TimeoutError(f"upstream control request {request.get('op')!r} beyond {timeout:.1f} s")
        return seconds

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(left())
        sock.connect(str(path))
        sock.settimeout(left())
        sock.sendall(json.dumps(request).encode() + b"\n")
        data = bytearray()
        while not data.endswith(b"\n"):
            sock.settimeout(left())
            chunk = sock.recv(1 << 16)
            require(chunk, "upstream control connection closed without a reply")
            data.extend(chunk)
    reply = json.loads(data)
    if not reply.get("ok"):
        raise RuntimeError(f"upstream {request.get('op')}: {reply.get('error')}")
    return reply


# ---------------------------------------------------------------------------
# Upstream
# ---------------------------------------------------------------------------

class Signal:
    def __init__(self):
        self.event = threading.Event()
        self.value = None

    def set(self, value=None):
        self.value = value
        self.event.set()


class Context:
    """One armed connection or HTTP request of a case: events and deadline."""

    def __init__(self, upstream, case, deadline):
        self.upstream, self.case, self.deadline = upstream, case, deadline

    def post(self, name, value=None):
        self.upstream.signal(self.case, "up", name).set(value)

    def wait(self, name):
        return self.upstream.wait_signal(self.case, "down", name, self.deadline)


def s_bidirectional(sock, p, ctx):
    request, response = payload(*p["request"]), payload(*p["response"])

    def writer():
        send_bytes(sock, response, ctx.deadline, FRAGMENTS)
        sock.shutdown(socket.SHUT_WR)

    task = Task("upstream writer", writer)
    try:
        got = receive_eof(sock, len(request), ctx.deadline)
    finally:
        join_writer(task, ctx.deadline, sock)
    check_bytes(got, request, "request through HAProxy")
    return dict(request_bytes=len(got), response_bytes=len(response))


def s_concurrent(sock, p, ctx):
    index = int(receive_exact(sock, 8, ctx.deadline))
    request = payload(index % 256, p["request_size"] + index)
    check_bytes(receive_eof(sock, len(request), ctx.deadline), request, f"request of client {index}")
    send_bytes(sock, payload((index + 101) % 256, p["response_size"] + 7 * index), ctx.deadline, (4093, 65536))
    sock.shutdown(socket.SHUT_WR)
    return dict(index=index)


def s_stall_read(sock, p, ctx):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
    ctx.post("connected")
    request = payload(p["seed"], ctx.wait("drain"))
    check_bytes(receive_eof(sock, len(request), ctx.deadline), request, "backpressured request")
    send_bytes(sock, p["reply"].encode(), ctx.deadline)
    sock.shutdown(socket.SHUT_WR)
    return dict(request_bytes=len(request))


def s_stall_write(sock, p, ctx):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
    ctx.wait("start")
    try:
        offset = send_until_blocked(sock, payload(p["seed"], BLOCK_LIMIT), ctx.deadline)
    except BaseException as error:
        ctx.post("blocked", dict(error=describe(error)))
        raise
    ctx.post("blocked", dict(offset=offset))
    response = payload(p["seed"], backpressured_size(offset, p["tail"]))
    send_rest(sock, memoryview(response)[offset:], ctx.deadline)
    sock.shutdown(socket.SHUT_WR)
    require(receive_eof(sock, 3, ctx.deadline) == b"ack", "acknowledgement after the backpressured response differs")
    return dict(response_bytes=len(response), blocked_after=offset)


def s_request_then_response(sock, p, ctx):
    request, response = payload(*p["request"]), payload(*p["response"])
    check_bytes(receive_eof(sock, len(request), ctx.deadline), request, "request before the client's half-close")
    send_bytes(sock, response, ctx.deadline, (3, 1021, 8192, 65536))
    sock.shutdown(socket.SHUT_WR)
    return dict(request_bytes=len(request), response_bytes=len(response))


def s_response_during_request(sock, p, ctx):
    request, response = payload(*p["request"]), payload(*p["response"])

    def writer():
        send_bytes(sock, response[:65536], ctx.deadline)
        ctx.post("response-started")
        send_bytes(sock, memoryview(response)[65536:], ctx.deadline, (4093, 65536))
        sock.shutdown(socket.SHUT_WR)

    task = Task("upstream writer", writer)
    try:
        got = receive_eof(sock, len(request), ctx.deadline)
        sent = sock.tally.sent
        check_bytes(got, request, "request received while the response was in flight")
        ctx.post("request-complete", dict(response_sent=sent, response_size=len(response)))
    except BaseException as error:
        ctx.post("request-complete", dict(error=describe(error)))
        raise
    finally:
        join_writer(task, ctx.deadline, sock)
    return dict(request_bytes=len(request), response_bytes=len(response), response_sent_at_client_fin=sent)


def s_slow_after_half_close(sock, p, ctx):
    """The whole request and its EOF (the client's half-close, forwarded by
    HAProxy), then the response trickled over SLOW_SECONDS, then the
    upstream's close."""
    request, response = payload(*p["request"]), payload(*p["response"])
    check_bytes(receive_eof(sock, len(request), ctx.deadline), request, "request before the client's half-close")
    trickled = send_paced(sock, response, ctx.deadline, "slow response after the client's half-close")
    sock.shutdown(socket.SHUT_WR)
    return dict(request_bytes=len(request), request_eof=True, response_bytes=len(response),
                first_to_last_chunk=round(trickled, 3))


def s_whole_after_half_close(sock, p, ctx):
    """The whole request and its EOF (the client's half-close, forwarded by
    HAProxy), then the whole response at once and the upstream's close.
    Records how long its own stack took the response."""
    request, response = payload(*p["request"]), payload(*p["response"])
    check_bytes(receive_eof(sock, len(request), ctx.deadline), request, "request before the client's half-close")
    started = time.monotonic()
    send_bytes(sock, response, ctx.deadline)
    sock.shutdown(socket.SHUT_WR)
    return dict(request_bytes=len(request), request_eof=True, response_bytes=len(response),
                sent_within=round(time.monotonic() - started, 3))


def s_response_first(sock, p, ctx):
    request, response = payload(*p["request"]), payload(*p["response"])
    send_bytes(sock, response, ctx.deadline, (3, 1021, 8192, 65536))
    sock.shutdown(socket.SHUT_WR)
    check_bytes(receive_eof(sock, len(request), ctx.deadline), request, "request after the upstream's half-close")
    return dict(request_bytes=len(request), response_bytes=len(response))


def s_ping(sock, p, ctx):
    expect = p["expect"].encode()
    require(receive_exact(sock, len(expect), ctx.deadline) == expect, "exchange request differs")
    send_bytes(sock, p["reply"].encode(), ctx.deadline)
    return {}


def s_reset_after(sock, p, ctx):
    expect = p["expect"].encode()
    require(receive_exact(sock, len(expect), ctx.deadline) == expect, "request before the upstream reset differs")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()
    return dict(reset=True)


def s_observe_client_reset(sock, p, ctx):
    expect = p["expect"].encode()
    require(receive_exact(sock, len(expect), ctx.deadline) == expect, "request before the client reset differs")
    ctx.post("received")
    return dict(observed=observe_close(sock, ctx.deadline))


SCENARIOS = {
    "bidirectional": s_bidirectional,
    "concurrent": s_concurrent,
    "stall_read": s_stall_read,
    "stall_write": s_stall_write,
    "request_then_response": s_request_then_response,
    "response_during_request": s_response_during_request,
    "response_first": s_response_first,
    "slow_after_half_close": s_slow_after_half_close,
    "whole_after_half_close": s_whole_after_half_close,
    "ping": s_ping,
    "reset_after": s_reset_after,
    "observe_client_reset": s_observe_client_reset,
}


class Upstream:
    """TCP listeners serving armed scenarios, an HTTP/1.1 keep-alive server
    whose request paths name the case and the action, and listeners bound but
    not listening for refusals."""

    def __init__(self, address, haproxy_address, ports, control_path):
        self.address, self.haproxy_address = address, haproxy_address
        self.stop = threading.Event()
        self.lock = threading.Condition()
        self.records = collections.defaultdict(list)
        self.armed = {"tcp": collections.deque(), "tcp-refused": collections.deque()}
        self.signals = {}
        self.unexpected = []
        self.accepted = collections.Counter()
        self.serials = itertools.count(1)
        self.connections = set()
        self.threads = []
        self.listeners = {}
        self.listening = set()
        for name, port in ports["upstream"].items():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((address, port))
            self.listeners[name] = sock
        self.control_path = Path(control_path)
        self.control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.control.bind(str(self.control_path))
        self.control.listen(64)

    def spawn(self, function, *args):
        thread = threading.Thread(target=function, args=args, daemon=True)
        with self.lock:
            self.threads.append(thread)
        thread.start()

    def listen(self, name):
        with self.lock:
            if name in self.listening:
                return
            self.listening.add(name)
            self.listeners[name].listen(256)
        self.spawn(self.accept_loop, name)

    def accept_loop(self, name):
        listener = self.listeners[name]
        listener.setblocking(False)
        while not self.stop.is_set():
            try:
                readable, _, _ = select.select([listener], [], [], 0.2)
                if not readable:
                    continue
                conn, peer = listener.accept()
            except (BlockingIOError, InterruptedError):
                continue
            except (OSError, ValueError):
                return
            conn.setblocking(False)
            serial = next(self.serials)
            with self.lock:
                self.accepted[name] += 1
                self.connections.add(conn)
                slot = None
                if name in self.armed and self.armed[name]:
                    slot = self.armed[name].popleft()
            if name.startswith("http"):
                self.spawn(self.http_connection, conn, peer, serial)
            elif slot is None:
                self.note_unexpected(dict(listener=name, conn=serial, peer=peer[0],
                                          error="connection without an armed scenario"))
                self.discard(conn)
            else:
                self.spawn(self.tcp_connection, slot, conn, peer, serial)

    def discard(self, conn):
        with self.lock:
            self.connections.discard(conn)
        conn.close()

    def note_unexpected(self, record):
        with self.lock:
            record["time"] = time.time()
            self.unexpected.append(record)
            self.lock.notify_all()

    def finish(self, case, record):
        with self.lock:
            self.records[case].append(record)
            self.lock.notify_all()

    def signal(self, case, direction, name):
        with self.lock:
            return self.signals.setdefault((case, direction, name), Signal())

    def wait_signal(self, case, direction, name, deadline):
        sig = self.signal(case, direction, name)
        while not sig.event.wait(min(0.1, max(0, deadline - time.monotonic()))):
            require(not self.stop.is_set(), "upstream stopping")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"no '{name}' event before the case deadline")
        return sig.value

    def tcp_connection(self, slot, conn, peer, serial):
        case, scenario, params, deadline = slot
        tally = Tally()
        record = dict(case=case, kind="tcp", scenario=scenario, conn=serial, peer=peer[0], passed=False)
        try:
            record["details"] = SCENARIOS[scenario](Counted(conn, tally), params, Context(self, case, deadline)) or {}
            record["passed"] = True
        except BaseException as error:
            record["error"] = describe(error)
        finally:
            self.discard(conn)
            record.update(bytes_in=tally.received, bytes_out=tally.sent)
            self.finish(case, record)

    def idle(self, sock):
        """Waits for the next request on a keep-alive connection: its first
        bytes, or b'' at the end of the connection or on stop."""
        while not self.stop.is_set():
            try:
                readable, _, _ = select.select([sock], [], [], 0.2)
                if readable:
                    return sock.recv(1 << 16)
            except BlockingIOError:
                continue
            except (OSError, ValueError):
                return b""
        return b""

    def http_connection(self, conn, peer, serial):
        tally = Tally()
        sock = Counted(conn, tally)
        buffer = bytearray()
        try:
            while not self.stop.is_set():
                if not buffer:
                    data = self.idle(sock)
                    if not data:
                        return
                    buffer.extend(data)
                received, sent, carried = tally.received, tally.sent, len(buffer)
                deadline = time.monotonic() + REQUEST_SECONDS
                record = dict(kind="http", conn=serial, peer=peer[0], passed=False)
                case, keep = None, False
                try:
                    line, headers = parse_head(take_until(sock, buffer, b"\r\n\r\n", 65536, deadline))
                    method, path, version = line.decode(errors="replace").split(" ", 2)
                    record.update(method=method, path=path)
                    require(version == "HTTP/1.1", f"request version {version!r}")
                    parts = path.split("/")
                    require(len(parts) in (4, 5) and parts[1] == "c" and parts[2], f"unknown request path {path!r}")
                    case, action, arg = parts[2], parts[3], parts[4] if len(parts) == 5 else None
                    record.update(case=case, action=action)
                    encoding = headers.get(b"transfer-encoding", b"").lower()
                    require(encoding == (b"chunked" if action == "stall-upload" else b""),
                            f"unexpected transfer encoding {encoding!r} of a {action} request")
                    length = int(headers.get(b"content-length", b"0"))
                    keep = headers.get(b"connection", b"").lower() != b"close"
                    keep, details = self.http_action(sock, conn, Context(self, case, deadline), action, arg, path,
                                                     length, buffer, deadline, keep)
                    record.update(passed=True, details=details)
                except BaseException as error:
                    record["error"] = describe(error)
                    keep = False
                finally:
                    record.update(bytes_in=tally.received - received + carried - len(buffer),
                                  bytes_out=tally.sent - sent)
                    if case is None:
                        self.note_unexpected(record)
                    else:
                        self.finish(case, record)
                if not keep:
                    return
        finally:
            self.discard(conn)

    def http_action(self, sock, conn, ctx, action, arg, path, length, buffer, deadline, keep):
        def respond(body, fragments=FRAGMENTS):
            send_bytes(sock, b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body, deadline, fragments)

        if action == "size":
            size = int(arg)
            respond(payload(size % 251, size))
            return keep, dict(size=size)
        if action == "who":
            respond(b"echo:" + path.encode())
            return keep, {}
        if action == "post":
            respond(digest(take_exact(sock, buffer, length, deadline)))
            return keep, dict(length=length)
        if action == "stall-upload":
            ctx.post("upload-headers")
            size = ctx.wait("drain")
            body = HttpReader(sock, deadline, buffer).chunks(size)
            respond(digest(body))
            return keep, dict(length=len(body))
        if action == "stall-download":
            # the small send buffer stays with this connection: close it after
            # the response so that HAProxy never reuses it
            tail = int(arg)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
            head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            try:
                offset = send_until_blocked(sock, head + chunked(payload(tail, BLOCK_LIMIT)), deadline)
            except BaseException as error:
                ctx.post("blocked", dict(error=describe(error)))
                raise
            ctx.post("blocked", dict(offset=offset))
            size = backpressured_size(offset, tail)
            data = head + chunked(payload(tail, size)) + LAST_CHUNK
            send_rest(sock, memoryview(data)[offset:], deadline)
            return False, dict(size=size, blocked_after=offset)
        if action == "close":
            # close-delimited body, then the upstream's half-close ends it
            size = int(arg)
            send_bytes(sock, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + payload(size % 251, size), deadline,
                       FRAGMENTS)
            sock.shutdown(socket.SHUT_WR)
            return False, dict(size=size, eof_after_close=observe_close(sock, min(deadline, time.monotonic() + 10)))
        if action == "slow":
            # The whole request body. HTTP/1.1 HAProxy does not forward the
            # client's half-close to the server (stock 3.2.0 keeps the server
            # connection open, http_ana.c), so what follows the request is
            # only recorded. Then the response, trickled, and the close.
            body = take_exact(sock, buffer, length, deadline)
            check_bytes(body, payload(length % 251, length), "request body before the client's half-close")
            after = pending_after(sock, buffer)
            size = int(arg)
            send_bytes(sock, b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % size, deadline)
            trickled = send_paced(sock, payload(size % 241, size), deadline,
                                  "slow response after the client's half-close")
            sock.shutdown(socket.SHUT_WR)
            return False, dict(size=size, request_body=length, after_request=after,
                               first_to_last_chunk=round(trickled, 3))
        if action == "whole":
            # the whole response at once, then the upstream's close; how long
            # its own stack took it is recorded
            size = int(arg)
            started = time.monotonic()
            send_bytes(sock, b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % size
                       + payload(size % 239, size), deadline)
            sock.shutdown(socket.SHUT_WR)
            return False, dict(size=size, sent_within=round(time.monotonic() - started, 3))
        if action == "reset":
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.close()
            return False, dict(reset=True)
        if action == "reset-download":
            # the client resets while this response is being delivered:
            # HAProxy must end this connection, it cannot complete it
            size = int(arg)
            data = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + payload(size % 251, size)
            send_bytes(sock, data[:65536], deadline)
            ctx.post("sending")
            observed, sent = send_until_closed(sock, memoryview(data)[65536:], deadline)
            require(observed, f"all {size} bytes of the response were delivered although the client reset")
            return False, dict(size=size, observed=observed, sent_before_close=65536 + sent)
        raise ValueError(f"unknown action {action!r}")

    def operation(self, request):
        op, case = request.get("op"), request.get("case")
        if op == "ping":
            return {}
        if op == "begin":
            with self.lock:
                for slots in self.armed.values():
                    slots.clear()
                return dict(unexpected=len(self.unexpected))
        if op == "end":
            with self.lock:
                for slots in self.armed.values():
                    slots.clear()
                return dict(unexpected=self.unexpected[int(request["since"]):],
                            records=list(self.records.get(case, [])))
        if op == "records":
            with self.lock:
                return dict(records=list(self.records.get(case, [])))
        if op == "arm":
            listener, scenario, count = request["listener"], request["scenario"], int(request.get("count", 1))
            require(listener in self.armed and scenario in SCENARIOS and count > 0, f"cannot arm {listener}/{scenario}")
            slot = (case, scenario, request.get("params") or {}, time.monotonic() + float(request["seconds"]))
            with self.lock:
                self.armed[listener].extend([slot] * count)
            return {}
        if op == "post":
            self.signal(case, "down", request["event"]).set(request.get("value"))
            return {}
        if op == "await":
            deadline = time.monotonic() + float(request["seconds"])
            return dict(value=self.wait_signal(case, "up", request["event"], deadline))
        if op == "wait":
            end = time.monotonic() + float(request["seconds"])
            with self.lock:
                while len(self.records.get(case, [])) < int(request["count"]) and not self.stop.is_set():
                    left = end - time.monotonic()
                    if left <= 0:
                        break
                    self.lock.wait(min(left, 0.2))
                return dict(records=list(self.records.get(case, [])))
        if op == "listen":
            require(request["listener"] in ("tcp-refused", "http-refused"), "only refused listeners start later")
            self.listen(request["listener"])
            return {}
        if op in ("stats", "stop"):
            with self.lock:
                stats = dict(accepted=dict(self.accepted), unexpected=list(self.unexpected),
                             open_connections=len(self.connections), cases=len(self.records))
            if op == "stop":
                self.stop.set()
            return stats
        raise ValueError(f"unknown control operation {op!r}")

    def control_connection(self, conn):
        with conn:
            try:
                conn.settimeout(10)
                data = bytearray()
                while not data.endswith(b"\n"):
                    chunk = conn.recv(1 << 16)
                    if not chunk:
                        return
                    data.extend(chunk)
                    require(len(data) < MiB, "control request too large")
                conn.settimeout(None)
                try:
                    reply = dict(ok=True, **self.operation(json.loads(data)))
                except Exception as error:
                    reply = dict(ok=False, error=describe(error))
                conn.settimeout(10)
                conn.sendall(json.dumps(reply).encode() + b"\n")
            except OSError:
                return

    def serve(self):
        for name in ("tcp", "http"):
            self.listen(name)
        self.control.setblocking(False)
        while not self.stop.is_set():
            try:
                readable, _, _ = select.select([self.control], [], [], 0.2)
                if readable:
                    conn, _ = self.control.accept()
                    conn.setblocking(True)
                    self.spawn(self.control_connection, conn)
            except (BlockingIOError, InterruptedError):
                continue
        self.close()

    def close(self):
        self.stop.set()
        self.control.close()
        for sock in self.listeners.values():
            sock.close()
        with self.lock:
            connections, threads = list(self.connections), list(self.threads)
        for conn in connections:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()
        end = time.monotonic() + 5
        for thread in threads:
            if thread is not threading.current_thread():
                thread.join(max(0, end - time.monotonic()))
        self.control_path.unlink(missing_ok=True)


def upstream_main(args):
    upstream = Upstream(args.address, args.haproxy_address, json.loads(args.ports) if args.ports else PORTS,
                        args.control)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: upstream.stop.set())
    print(f"upstream on {args.address}, HAProxy at {args.haproxy_address}, control {args.control}", flush=True)
    upstream.serve()
    return 0


def take_until(sock, buffer, marker, limit, deadline):
    while marker not in buffer:
        require(len(buffer) <= limit, "request headers too large")
        data = receive(sock, 1 << 16, deadline)
        require(data, "EOF in request headers")
        buffer.extend(data)
    index = buffer.index(marker)
    data = bytes(buffer[:index])
    del buffer[:index + len(marker)]
    return data


def take_exact(sock, buffer, size, deadline):
    while len(buffer) < size:
        data = receive(sock, 1 << 16, deadline)
        require(data, f"EOF in request body after {len(buffer)} of {size} bytes")
        buffer.extend(data)
    data = bytes(buffer[:size])
    del buffer[:size]
    return data


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class Client:
    def __init__(self, args):
        self.name, self.case = args.case, args.case_id
        self.control, self.address, self.haproxy = args.control, args.address, args.haproxy_address
        self.ports = json.loads(args.ports) if args.ports else PORTS
        self.owners = args.owners
        self.reader_rate = reader_rate(args.half_closed_seconds)
        self.deadline = time.monotonic() + args.seconds
        self.tally = Tally()

    def remaining(self):
        return remaining(self.deadline)

    def ctl(self, op, timeout=CONTROL_SECONDS, **fields):
        # At most a second beyond the client's deadline, so that its grace
        # covers what follows the deadline (the 'end' request).
        left = max(0.0, self.deadline - time.monotonic())
        return control(self.control, dict(op=op, case=self.case, **fields), min(timeout, left + 1))

    def connect(self, frontend, receive_buffer=None, send_buffer=None, nodelay=False):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if receive_buffer:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
            if send_buffer:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, send_buffer)
            if nodelay:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(min(CONNECT_TIMEOUT, self.remaining()))
            sock.connect((self.haproxy, self.ports["frontend"][frontend]))
            require(sock.getsockname()[0] == self.address, f"the client did not use {self.address}")
            sock.setblocking(False)
            return Counted(sock, self.tally)
        except BaseException:
            sock.close()
            raise

    def path(self, action, arg=None):
        return f"/c/{self.case}/{action}" + ("" if arg is None else f"/{arg}")

    def arm(self, listener, scenario, count=1, **params):
        self.ctl("arm", listener=listener, scenario=scenario, count=count, params=params, seconds=self.remaining())

    def post(self, event, value=None):
        self.ctl("post", event=event, value=value)

    def expect(self, event):
        left = self.remaining()
        return self.ctl("await", timeout=left + 1, event=event, seconds=left)["value"]

    def wait(self, count):
        """The upstream's records of this case, once there are <count>; each
        must have passed and have come from HAProxy's address."""
        left = self.remaining()
        records = self.ctl("wait", timeout=left + 1, count=count, seconds=left)["records"]
        require(len(records) >= count, f"the upstream completed {len(records)} of {count} connections or requests")
        for record in records:
            require(record.get("passed"), f"upstream {record.get('kind')} "
                    f"{record.get('scenario') or record.get('action')} on its connection {record.get('conn')}: "
                    f"{record.get('error')}")
            require(record.get("peer") == self.haproxy, f"upstream connection {record.get('conn')} came from "
                    f"{record.get('peer')}, not from HAProxy at {self.haproxy}")
        return records

    def closed_within(self, sock, what):
        deadline = min(self.deadline, time.monotonic() + CLOSE_SECONDS)
        try:
            expect_closed(sock, deadline)
        except TimeoutError:
            raise AssertionError(f"{what} within {CLOSE_SECONDS} s (HAProxy's connect timeout is {CONNECT_TIMEOUT} s)")

    def exchange(self, frontend):
        with self.connect(frontend) as sock:
            send_bytes(sock, b"ping", self.deadline)
            require(receive_exact(sock, 4, self.deadline) == b"pong", "recovery exchange failed")

    def get(self, frontend, path, limit=65536, deadline=None):
        with self.connect(frontend) as sock:
            send_bytes(sock, http_request("GET", path, close=True), self.deadline)
            return HttpReader(sock, deadline or self.deadline).response(limit)


def tcp_large_fragmented(p):
    request, response = (17, 4 * MiB + 123), (91, 3 * MiB + 57)
    p.arm("tcp", "bidirectional", request=request, response=response)
    expected = payload(*response)
    with p.connect("tcp", nodelay=True) as sock:
        def writer():
            send_bytes(sock, payload(*request), p.deadline, FRAGMENTS)
            sock.shutdown(socket.SHUT_WR)

        task = Task("client writer", writer)
        try:
            got = receive_eof(sock, len(expected), p.deadline)
        finally:
            join_writer(task, p.deadline, sock)
    check_bytes(got, expected, "response through HAProxy")
    p.wait(1)
    return dict(request_bytes=request[1], response_bytes=response[1], fragments=FRAGMENTS)


def concurrently(p, count, function):
    start = threading.Barrier(count)
    tasks = []

    def run(index):
        start.wait(timeout=p.remaining())
        function(index)

    try:
        for index in range(count):
            tasks.append(Task(f"client {index}", lambda index=index: run(index)))
        for task in tasks:
            task.join(p.deadline)
    finally:
        start.abort()
        # their I/O ends at the deadline too
        end = time.monotonic() + 1
        for task in tasks:
            task.thread.join(max(0, end - time.monotonic()))


def tcp_concurrent_clients(p):
    count, request_size, response_size = 32, 64 * 1024, 128 * 1024
    p.arm("tcp", "concurrent", count=count, request_size=request_size, response_size=response_size)

    def client(index):
        with p.connect("tcp") as sock:
            send_bytes(sock, b"%08d" % index + payload(index, request_size + index), p.deadline, (4093, 65536))
            sock.shutdown(socket.SHUT_WR)
            expected = payload((index + 101) % 256, response_size + 7 * index)
            check_bytes(receive_eof(sock, len(expected), p.deadline), expected, f"response of client {index}")

    concurrently(p, count, client)
    indexes = sorted(record["details"]["index"] for record in p.wait(count))
    require(indexes == list(range(count)), f"the upstream served clients {indexes}")
    return dict(clients=count)


def tcp_backpressure_upload(p):
    seed, reply = 43, "drained after backpressure"
    p.arm("tcp", "stall_read", seed=seed, reply=reply)
    with p.connect("tcp", send_buffer=16384) as sock:
        p.expect("connected")
        offset = send_until_blocked(sock, payload(seed, BLOCK_LIMIT), p.deadline)
        data = payload(seed, backpressured_size(offset, 11))
        p.post("drain", len(data))
        send_rest(sock, memoryview(data)[offset:], p.deadline)
        sock.shutdown(socket.SHUT_WR)
        check_bytes(receive_eof(sock, len(reply), p.deadline), reply.encode(), "reply after the drain")
    p.wait(1)
    return dict(request_bytes=len(data), client_blocked_after=offset)


def tcp_backpressure_download(p):
    seed, tail = 59, 29
    p.arm("tcp", "stall_write", seed=seed, tail=tail)
    with p.connect("tcp", receive_buffer=65536) as sock:
        p.post("start")
        blocked = p.expect("blocked")
        require("offset" in blocked, f"the upstream did not observe backpressure: {blocked.get('error')}")
        expected = payload(seed, backpressured_size(blocked["offset"], tail))
        check_bytes(receive_eof(sock, len(expected), p.deadline), expected, "backpressured response")
        send_bytes(sock, b"ack", p.deadline)
        sock.shutdown(socket.SHUT_WR)
    p.wait(1)
    return dict(response_bytes=len(expected), upstream_blocked_after=blocked["offset"])


def tcp_client_half_close_first(p):
    request, response = (137, 256 * 1024 + 19), (201, 32 * MiB + 7)
    p.arm("tcp", "request_then_response", request=request, response=response)
    expected = payload(*response)
    with p.connect("tcp", nodelay=True) as sock:
        send_bytes(sock, payload(*request), p.deadline, (7, 401, 8192))
        sock.shutdown(socket.SHUT_WR)
        check_bytes(receive_eof(sock, len(expected), p.deadline), expected, "response after the client's half-close")
    p.wait(1)
    return dict(request_bytes=request[1], response_bytes=response[1])


def tcp_client_half_close_during_response(p):
    request, response = (149, 256 * 1024 + 3), (211, 32 * MiB + 5)
    p.arm("tcp", "response_during_request", request=request, response=response)
    expected = payload(*response)
    with p.connect("tcp", receive_buffer=65536) as sock:
        p.expect("response-started")
        send_bytes(sock, payload(*request), p.deadline, (7, 401, 8192))
        sock.shutdown(socket.SHUT_WR)
        progress = p.expect("request-complete")
        require("error" not in progress, f"the upstream did not receive the request: {progress.get('error')}")
        require(progress["response_sent"] < len(expected),
                "the whole response was sent before the client's half-close arrived: nothing was in flight")
        check_bytes(receive_eof(sock, len(expected), p.deadline), expected, "response completed after the half-close")
    p.wait(1)
    return dict(request_bytes=request[1], response_bytes=response[1],
                response_sent_at_client_fin=progress["response_sent"])


def receive_slow(p, sock, half_closed, limit, what):
    """Everything until the end of the connection, within the case's
    deadline. Returns (data, seconds from the client's half-close at
    <half_closed> to the end). An early reset or the deadline name how much
    had arrived and when."""
    data = bytearray()
    try:
        while True:
            chunk = receive(sock, min(1 << 16, limit + 1 - len(data)), p.deadline)
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= limit, f"{what}: more than {limit} bytes")
    except (ConnectionResetError, TimeoutError) as error:
        raise AssertionError(f"{what}: {describe(error)} after {len(data)} of {limit} bytes, "
                             f"{time.monotonic() - half_closed:.2f} s after the client's half-close") from error
    return bytes(data), time.monotonic() - half_closed


def require_digest(got, expected, what):
    """The complete response, by digest; returns it."""
    if digest(got) != digest(expected):
        check_bytes(got, expected, what)
    return digest(got).decode()


def require_held(held, what):
    """The upstream sent its last chunk SLOW_SECONDS or more after it had the
    request, itself after the client's half-close: an end any earlier is
    no complete slow response."""
    require(held >= SLOW_SECONDS, f"{what} ended {held:.2f} s after the client's half-close, before the "
            f"{SLOW_SECONDS} s the upstream takes to send it")
    return round(held, 3)


def tcp_client_half_close_slow_response(p):
    """The client half-closes after its request; the upstream, once it has
    the request and its EOF, trickles the response over SLOW_SECONDS, then
    closes. That outlasts a stack's half-close timers (stacks.HALF_CLOSED_SECONDS)
    on both of HAProxy's connections: the frontend one in CLOSE_WAIT, the
    server one in FIN_WAIT_2. The client needs the complete response, then
    the end."""
    request, response = (157, 64 * 1024 + 11), (233, SLOW_CHUNKS * SLOW_CHUNK)
    p.arm("tcp", "slow_after_half_close", request=request, response=response)
    expected = payload(*response)
    what = "slow response after the client's half-close"
    with p.connect("tcp", nodelay=True) as sock:
        send_bytes(sock, payload(*request), p.deadline, (7, 401, 8192))
        half_closed = time.monotonic()
        sock.shutdown(socket.SHUT_WR)
        got, held = receive_slow(p, sock, half_closed, len(expected), what)
    response_digest = require_digest(got, expected, what)
    held = require_held(held, what)
    record = p.wait(1)[0]
    return dict(request_bytes=request[1], response_bytes=response[1], response_digest=response_digest,
                half_close_to_eof=held, slow_seconds=SLOW_SECONDS, upstream=record["details"])


def http_client_half_close_slow_response(p):
    """The client half-closes right after a keep-alive POST; the upstream,
    once it has the whole body, trickles the response over SLOW_SECONDS,
    then closes. That outlasts VPP's CLOSE_WAIT timer on HAProxy's frontend
    connection. HTTP/1.1 HAProxy keeps its server connection open (it does
    not forward the client's half-close), so no FIN_WAIT_2 is involved. The
    client needs the complete response, then the end of the connection."""
    length, size = 32 * 1024 + 9, SLOW_CHUNKS * SLOW_CHUNK + 5
    what = "slow HTTP response after the client's half-close"
    with p.connect("http", nodelay=True) as sock:
        send_bytes(sock, http_request("POST", p.path("slow", size), payload(length % 251, length)), p.deadline,
                   (7, 401, 8192))
        half_closed = time.monotonic()
        sock.shutdown(socket.SHUT_WR)
        raw, held = receive_slow(p, sock, half_closed, size + 4096, what)
    head, separator, body = raw.partition(b"\r\n\r\n")
    require(separator, f"{what}: no complete response head in {len(raw)} bytes")
    line, headers = parse_head(head)
    require(line.startswith(b"HTTP/1.1 200 "), f"{what}: status line {line[:60]!r}")
    require(headers.get(b"content-length") == b"%d" % size,
            f"{what}: Content-Length {headers.get(b'content-length')!r} instead of {size}")
    response_digest = require_digest(body, payload(size % 241, size), what)
    held = require_held(held, what)
    record = p.wait(1)[0]
    return dict(request_body=length, response_bytes=size, response_digest=response_digest, half_close_to_eof=held,
                slow_seconds=SLOW_SECONDS, upstream=record["details"])


class PacedReading:
    """What a slow reader saw, in seconds after the client's half-close: the
    bytes read every half second, the last byte, the end of the connection
    (and the wall-clock times of the half-close and the end, to match
    HAProxy's session log)."""

    def __init__(self, half_closed):
        self.half_closed = half_closed
        self.half_closed_at = time.time() - (time.monotonic() - half_closed)
        self.progress, self.mark = [], 0.5
        self.received, self.last_byte, self.eof, self.eof_at = 0, None, None, None

    def elapsed(self):
        return time.monotonic() - self.half_closed

    def note(self, received):
        elapsed = self.elapsed()
        while elapsed >= self.mark:
            self.progress.append([self.mark, self.received])
            self.mark += 0.5
        if received > self.received:
            self.last_byte = round(elapsed, 3)
        self.received = received
        return elapsed

    def ended(self):
        self.eof, self.eof_at = round(self.elapsed(), 3), time.time()

    def describe(self):
        return (f"{self.received} bytes read, the last {self.last_byte} s and the end {self.eof} s after the "
                f"client's half-close, [seconds, bytes] read: {self.progress}")

    def record(self):
        rate = self.received / self.last_byte if self.last_byte else None
        return dict(half_close_to_eof=self.eof, half_close_to_last_byte=self.last_byte,
                    half_closed_at=self.half_closed_at, eof_at=self.eof_at, read_rate=round(rate) if rate else None,
                    progress=self.progress)


def receive_paced(p, sock, half_closed, limit, what):
    """Everything until the end of the connection, read at the client's
    reader_rate() from <half_closed> on, at most READER_READ bytes ahead of it. Returns (data,
    PacedReading). An early reset or the deadline name how much had arrived
    and when."""
    data = bytearray()
    reading = PacedReading(half_closed)
    try:
        while True:
            allowed = READER_READ + int(reading.note(len(data)) * p.reader_rate) - len(data)
            if allowed <= 0:
                time.sleep(min((1 - allowed) / p.reader_rate, remaining(p.deadline)))
                continue
            chunk = receive(sock, min(allowed, 1 << 16, limit + 1 - len(data)), p.deadline)
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= limit, f"{what}: more than {limit} bytes")
    except (ConnectionResetError, TimeoutError) as error:
        reading.note(len(data))
        raise AssertionError(f"{what}: {describe(error)} after {reading.describe()}") from error
    reading.note(len(data))
    reading.ended()
    return bytes(data), reading


def require_complete(got, expected, reading, what):
    """The complete response by digest before the end of the connection;
    returns the digest. A difference names the bytes and the timing."""
    if digest(got) != digest(expected):
        try:
            check_bytes(got, expected, what)
        except AssertionError as error:
            raise AssertionError(f"{error}, before the end of the connection; {reading.describe()}") from None
    return digest(got).decode()


def tcp_client_half_close_slow_reader(p):
    """The client half-closes after its request; the upstream, once it has
    the request and its EOF, sends the whole response at once and closes;
    the client reads it slowly (reader_rate() behind READER_RCVBUF). HAProxy
    writes the end and closes its client connection about 0.3 s after the
    half-close, with what the client has not read yet still queued in its
    stack: on VPP a full 1 MiB VCL transmit FIFO, whose drain takes
    READER_DRAINS times the half-closed bound. A stack that bounds
    that drain and discards the rest ends the response early (see
    READER_QUEUED). The client needs the complete response by digest, then
    the end."""
    request, response = (163, 16 * 1024 + 5), (239, READER_BYTES)
    p.arm("tcp", "whole_after_half_close", request=request, response=response)
    what = "slowly read response after the client's half-close"
    with p.connect("tcp", receive_buffer=READER_RCVBUF, nodelay=True) as sock:
        port = sock.getsockname()[1]
        send_bytes(sock, payload(*request), p.deadline, (7, 401, 8192))
        half_closed = time.monotonic()
        sock.shutdown(socket.SHUT_WR)
        got, reading = receive_paced(p, sock, half_closed, response[1], what)
    response_digest = require_complete(got, payload(*response), reading, what)
    record = p.wait(1)[0]
    return dict(request_bytes=request[1], response_bytes=response[1], response_digest=response_digest,
                client_port=port, reader_rate=p.reader_rate, receive_buffer=READER_RCVBUF, **reading.record(),
                upstream=record["details"])


def http_client_half_close_slow_reader(p):
    """The client half-closes right after a keep-alive GET; the upstream
    sends the whole response (Content-Length, Connection: close) at once and
    closes; the client reads it slowly, as in
    tcp_client_half_close_slow_reader. HAProxy closes the half-closed client
    once the response is written, with the unread rest still queued in its
    stack. The client needs the complete response by digest, then the end of
    the connection."""
    size = READER_BYTES + 5
    what = "slowly read HTTP response after the client's half-close"
    with p.connect("http", receive_buffer=READER_RCVBUF, nodelay=True) as sock:
        port = sock.getsockname()[1]
        send_bytes(sock, http_request("GET", p.path("whole", size)), p.deadline)
        half_closed = time.monotonic()
        sock.shutdown(socket.SHUT_WR)
        raw, reading = receive_paced(p, sock, half_closed, size + 4096, what)
    head, separator, body = raw.partition(b"\r\n\r\n")
    require(separator, f"{what}: no complete response head in {len(raw)} bytes; {reading.describe()}")
    line, headers = parse_head(head)
    require(line.startswith(b"HTTP/1.1 200 "), f"{what}: status line {line[:60]!r}")
    require(headers.get(b"content-length") == b"%d" % size,
            f"{what}: Content-Length {headers.get(b'content-length')!r} instead of {size}")
    response_digest = require_complete(body, payload(size % 239, size), reading, what)
    record = p.wait(1)[0]
    return dict(response_bytes=size, response_digest=response_digest, client_port=port, reader_rate=p.reader_rate,
                receive_buffer=READER_RCVBUF, **reading.record(), upstream=record["details"])


def tcp_backend_half_close(p):
    request, response = (227, MiB + 9), (223, 2 * MiB + 1)
    p.arm("tcp", "response_first", request=request, response=response)
    expected = payload(*response)
    with p.connect("tcp") as sock:
        check_bytes(receive_eof(sock, len(expected), p.deadline), expected, "response ended by the upstream's FIN")
        send_bytes(sock, payload(*request), p.deadline, (3, 1021, 8192))
        sock.shutdown(socket.SHUT_WR)
        p.wait(1)
    return dict(request_bytes=request[1], response_bytes=response[1])


def tcp_upstream_refused(p):
    started = time.monotonic()
    with p.connect("tcp-refused") as sock:
        try:
            send_bytes(sock, b"refused", p.deadline)
        except (BrokenPipeError, ConnectionResetError):
            pass
        p.closed_within(sock, "HAProxy did not close the client after the upstream refused the connection")
    closed = time.monotonic() - started
    p.ctl("listen", listener="tcp-refused")
    p.arm("tcp-refused", "ping", expect="ping", reply="pong")
    p.exchange("tcp-refused")
    p.wait(1)
    return dict(client_closed_after=round(closed, 3), recovered=True)


def tcp_upstream_reset(p):
    p.arm("tcp", "reset_after", expect="reset")
    started = time.monotonic()
    with p.connect("tcp") as sock:
        send_bytes(sock, b"reset", p.deadline)
        p.closed_within(sock, "HAProxy did not close the client after the upstream reset")
    closed = time.monotonic() - started
    p.wait(1)
    p.arm("tcp", "ping", expect="ping", reply="pong")
    p.exchange("tcp")
    p.wait(2)
    return dict(client_closed_after=round(closed, 3), recovered=True)


def tcp_client_reset(p):
    p.arm("tcp", "observe_client_reset", expect="reset")
    with p.connect("tcp") as sock:
        send_bytes(sock, b"reset", p.deadline)
        p.expect("received")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    observed = p.wait(1)[0]["details"]["observed"]
    p.arm("tcp", "ping", expect="ping", reply="pong")
    p.exchange("tcp")
    p.wait(2)
    return dict(upstream_observed=observed, recovered=True)


def expected_body(action, arg, path, body):
    if action == "size":
        return payload(arg % 251, arg)
    if action == "post":
        return digest(body)
    return b"echo:" + path.encode()


def http_keepalive_reuse(p):
    posted = bytes(range(256)) * 40
    steps = [("GET", "size", 11, b""), ("GET", "size", 70000, b""), ("POST", "post", None, posted),
             ("GET", "size", 1, b""), ("GET", "size", 300000, b""), ("GET", "who", None, b""),
             ("GET", "size", 0, b""), ("GET", "who", None, b"")]
    with p.connect("http", nodelay=True) as sock:
        reader = HttpReader(sock, p.deadline)
        for method, action, arg, body in steps:
            path = p.path(action, arg)
            send_bytes(sock, http_request(method, path, body), p.deadline, (1, 7, 4096))
            response = reader.response(MiB)
            require(response.status == 200, f"{method} {path}: status {response.status}")
            check_bytes(response.body, expected_body(action, arg, path, body), f"{method} {path}")
    connections = sorted({record["conn"] for record in p.wait(len(steps))})
    require(len(connections) < len(steps), f"{len(steps)} requests of one keep-alive client reached the upstream over "
            f"{len(connections)} connections: no server connection was reused")
    return dict(requests=len(steps), client_connections=1, upstream_connections=len(connections))


def http_large_bodies(p):
    upload, size = payload(29, 8 * MiB + 13), 8 * MiB + 7
    with p.connect("http", nodelay=True) as sock:
        reader = HttpReader(sock, p.deadline)
        send_bytes(sock, http_request("POST", p.path("post"), upload), p.deadline, FRAGMENTS)
        response = reader.response(4096)
        require(response.status == 200, f"upload: status {response.status}")
        check_bytes(response.body, digest(upload), "digest of the upload received by the upstream")
        send_bytes(sock, http_request("GET", p.path("size", size)), p.deadline, (1, 7, 4096))
        response = reader.response(size)
        require(response.status == 200, f"download: status {response.status}")
        check_bytes(response.body, payload(size % 251, size), "download")
    p.wait(2)
    return dict(upload_bytes=len(upload), download_bytes=size, fragments=FRAGMENTS)


def http_concurrent_requests(p):
    count, per = 32, 4

    def client(index):
        with p.connect("http") as sock:
            reader = HttpReader(sock, p.deadline)
            for request in range(per):
                size = 4096 * (index + 1) + 1024 * request + index
                send_bytes(sock, http_request("GET", p.path("size", size)), p.deadline)
                response = reader.response(size)
                require(response.status == 200, f"client {index}: status {response.status}")
                check_bytes(response.body, payload(size % 251, size), f"client {index} response {request}")

    concurrently(p, count, client)
    p.wait(count * per)
    return dict(clients=count, requests=count * per)


def http_backpressure_upload(p):
    seed = 61
    head = f"POST {p.path('stall-upload')} HTTP/1.1\r\nHost: haproxy.test\r\nTransfer-Encoding: chunked\r\n\r\n"
    with p.connect("http", send_buffer=16384) as sock:
        send_bytes(sock, head.encode(), p.deadline)
        p.expect("upload-headers")
        offset = send_until_blocked(sock, chunked(payload(seed, BLOCK_LIMIT)), p.deadline)
        body = payload(seed, backpressured_size(offset, 17))
        p.post("drain", len(body))
        send_rest(sock, memoryview(chunked(body) + LAST_CHUNK)[offset:], p.deadline)
        response = HttpReader(sock, p.deadline).response(4096)
        require(response.status == 200, f"status {response.status}")
        check_bytes(response.body, digest(body), "digest of the backpressured upload")
    p.wait(1)
    return dict(upload_bytes=len(body), client_blocked_after=offset)


def http_backpressure_download(p):
    tail = 31
    with p.connect("http", receive_buffer=65536) as sock:
        send_bytes(sock, http_request("GET", p.path("stall-download", tail)), p.deadline)
        blocked = p.expect("blocked")
        require("offset" in blocked, f"the upstream did not observe backpressure: {blocked.get('error')}")
        size = backpressured_size(blocked["offset"], tail)
        response = HttpReader(sock, p.deadline).response(size)
        require(response.status == 200, f"status {response.status}")
        require(response.framing == "chunked", f"backpressured download framed by {response.framing}")
        check_bytes(response.body, payload(tail, size), "backpressured download")
    p.wait(1)
    return dict(download_bytes=size, upstream_blocked_after=blocked["offset"])


def http_client_half_close(p):
    first, second = 32 * MiB + 3, 32 * MiB + 5
    # half-close right after the request, then slow reading behind a small
    # receive buffer: HAProxy keeps sending on the half-closed connection
    with p.connect("http", receive_buffer=8192) as sock:
        send_bytes(sock, http_request("GET", p.path("size", first), close=True), p.deadline)
        sock.shutdown(socket.SHUT_WR)
        time.sleep(0.5)
        reader = HttpReader(sock, p.deadline)
        response = reader.response(first)
        require(response.status == 200, f"status {response.status}")
        check_bytes(response.body, payload(first % 251, first), "response after the client's half-close")
        require(reader.at_eof(5), "HAProxy did not close the half-closed client after the response")
    # half-close of a keep-alive client while its response is being delivered
    with p.connect("http", receive_buffer=65536) as sock:
        send_bytes(sock, http_request("GET", p.path("size", second)), p.deadline)
        reader = HttpReader(sock, p.deadline)
        while len(reader.buffer) < 65536:
            require(reader.more(), "EOF before the response started")
        sock.shutdown(socket.SHUT_WR)
        response = reader.response(second)
        require(response.status == 200, f"status {response.status}")
        check_bytes(response.body, payload(second % 251, second), "response completed after the client's half-close")
        require(reader.at_eof(5), "HAProxy did not close the half-closed client after the response")
    p.wait(2)
    return dict(response_bytes=[first, second])


def http_backend_close(p):
    size = 2 * MiB + 3
    with p.connect("http") as sock:
        send_bytes(sock, http_request("GET", p.path("close", size), close=True), p.deadline)
        response = HttpReader(sock, p.deadline).response(size)
    require(response.status == 200, f"status {response.status}")
    check_bytes(response.body, payload(size % 251, size), "response ended by the upstream's half-close")
    record = p.wait(1)[0]
    return dict(response_bytes=size, client_framing=response.framing,
                upstream_saw_close=record["details"]["eof_after_close"])


def http_upstream_refused(p):
    started = time.monotonic()
    try:
        response = p.get("http-refused", p.path("who"), deadline=min(p.deadline, started + CLOSE_SECONDS))
    except TimeoutError:
        raise AssertionError(f"no response within {CLOSE_SECONDS} s after the upstream refused the connection")
    elapsed = time.monotonic() - started
    require(response.status == 503, f"status {response.status} instead of 503 after the refusal")
    response = p.get("http", p.path("who"))
    require(response.status == 200, f"recovery status {response.status}")
    p.wait(1)
    return dict(status=503, answered_after=round(elapsed, 3), recovered=True)


def http_upstream_reset(p):
    started = time.monotonic()
    try:
        response = p.get("http", p.path("reset"), deadline=min(p.deadline, started + CLOSE_SECONDS))
    except TimeoutError:
        raise AssertionError(f"no response within {CLOSE_SECONDS} s after the upstream reset")
    elapsed = time.monotonic() - started
    require(response.status == 502, f"status {response.status} instead of 502 after the upstream reset")
    p.wait(1)
    response = p.get("http", p.path("who"))
    require(response.status == 200, f"recovery status {response.status}")
    p.wait(2)
    return dict(status=502, answered_after=round(elapsed, 3), recovered=True)


def http_client_reset(p):
    """The client resets while a response larger than every buffer is being
    delivered (a client reset while it only waits for a response is seen by
    HAProxy's HTTP/1 side when it writes, as here)."""
    size = 32 * MiB + 1
    with p.connect("http", receive_buffer=65536) as sock:
        send_bytes(sock, http_request("GET", p.path("reset-download", size)), p.deadline)
        p.expect("sending")
        reader = HttpReader(sock, p.deadline)
        while len(reader.buffer) < 65536:
            require(reader.more(), "EOF before the response started")
        require(reader.buffer.startswith(b"HTTP/1.1 200"), f"bad response start {bytes(reader.buffer[:40])!r}")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    details = p.wait(1)[0]["details"]
    response = p.get("http", p.path("who"))
    require(response.status == 200, f"recovery status {response.status}")
    p.wait(2)
    return dict(upstream_observed=details["observed"], upstream_sent_before_close=details["sent_before_close"],
                response_bytes=size, recovered=True)


def owners_served(p):
    """New connections until every owner answered one (x-owner is HAProxy's
    0-based thread number), at least 16."""
    seen = collections.Counter()
    path = p.path("who")
    connections = 0
    while connections < 256 and (connections < 16 or len(seen) < p.owners):
        response = p.get("http", path)
        connections += 1
        require(response.status == 200 and response.body == b"echo:" + path.encode(), "bad owner probe response")
        seen[int(response.headers.get(b"x-owner", b"-1"))] += 1
    require(set(seen) == set(range(p.owners)), f"owners {sorted(seen)} answered {connections} connections, "
            f"expected {list(range(p.owners))}")
    p.wait(connections)
    return dict(connections=connections, owners={str(owner): count for owner, count in sorted(seen.items())})


def restart_exchange(p):
    p.arm("tcp", "ping", expect="ping", reply="pong")
    p.exchange("tcp")
    response = p.get("http", p.path("who"))
    require(response.status == 200, f"HTTP status {response.status}")
    p.wait(2)
    return dict(tcp=True, http=True)


CASE_FUNCTIONS = {
    "tcp-large-fragmented": tcp_large_fragmented,
    "tcp-concurrent-clients": tcp_concurrent_clients,
    "tcp-backpressure-upload": tcp_backpressure_upload,
    "tcp-backpressure-download": tcp_backpressure_download,
    "tcp-client-half-close-first": tcp_client_half_close_first,
    "tcp-client-half-close-during-response": tcp_client_half_close_during_response,
    "tcp-backend-half-close": tcp_backend_half_close,
    "tcp-client-half-close-slow-response": tcp_client_half_close_slow_response,
    "http-client-half-close-slow-response": http_client_half_close_slow_response,
    "tcp-client-half-close-slow-reader": tcp_client_half_close_slow_reader,
    "http-client-half-close-slow-reader": http_client_half_close_slow_reader,
    "tcp-upstream-refused": tcp_upstream_refused,
    "tcp-upstream-reset": tcp_upstream_reset,
    "tcp-client-reset": tcp_client_reset,
    "http-keepalive-reuse": http_keepalive_reuse,
    "http-large-bodies": http_large_bodies,
    "http-concurrent-requests": http_concurrent_requests,
    "http-backpressure-upload": http_backpressure_upload,
    "http-backpressure-download": http_backpressure_download,
    "http-client-half-close": http_client_half_close,
    "http-backend-close": http_backend_close,
    "http-upstream-refused": http_upstream_refused,
    "http-upstream-reset": http_upstream_reset,
    "http-client-reset": http_client_reset,
    "owners-served": owners_served,
    "restart-exchange": restart_exchange,
}


def client_main(args):
    client = Client(args)
    result = dict(name=args.case, case_id=args.case_id, passed=False, seconds=args.seconds)
    started = time.monotonic()
    records = []
    try:
        since = client.ctl("begin")["unexpected"]
        error = None
        try:
            result["details"] = CASE_FUNCTIONS[args.case](client) or {}
        except BaseException as case_error:
            error = case_error
        try:
            end = client.ctl("end", since=since)
            records = end["records"]
        except BaseException as end_error:
            raise error or end_error
        if error is not None:
            raise error
        require(not end["unexpected"], f"unexpected upstream connections or requests during the case: "
                f"{end['unexpected'][:3]}")
        result["passed"] = True
    except BaseException as error:
        result.update(error=describe(error), traceback=traceback.format_exc())
    finally:
        result["duration"] = round(time.monotonic() - started, 3)
        result["client_bytes"] = dict(sent=client.tally.sent, received=client.tally.received)
        result["upstream_bytes"] = dict(sent=sum(r.get("bytes_out", 0) for r in records),
                                        received=sum(r.get("bytes_in", 0) for r in records))
        result["upstream_records"] = records
        temporary = args.output.with_suffix(".tmp")
        temporary.write_text(json.dumps(result, indent=2) + "\n")
        temporary.replace(args.output)
    return 0 if result["passed"] else 1


def load_check_main(args):
    """Each of <paths> fetched once through HAProxy's load frontend on one
    keep-alive connection: status 200, Content-Length framing, and the size
    and SHA-256 of the document's entry in h2o's manifest (<manifest>)."""
    paths = args.paths.split(",")
    deadline = time.monotonic() + args.seconds
    result = dict(port=args.port, paths=paths, passed=False)
    try:
        documents = {entry["path"]: entry for entry in json.loads(Path(args.manifest).read_text())}
        missing = [path for path in paths if path not in documents]
        require(paths and not missing, f"load documents {missing or paths} not in {args.manifest}")
        responses = []
        with socket.create_connection((args.haproxy_address, args.port), timeout=min(CONNECT_TIMEOUT,
                                                                                      remaining(deadline))) as sock:
            require(sock.getsockname()[0] == args.address, f"the client did not use {args.address}")
            sock.setblocking(False)
            reader = HttpReader(sock, deadline)
            for path in paths:
                expected = documents[path]
                send_bytes(sock, http_request("GET", path), deadline)
                response = reader.response(expected["size"])
                require(response.status == 200, f"{path}: status {response.status}")
                require(response.framing == "content-length", f"{path}: framed by {response.framing}")
                digest = hashlib.sha256(response.body).hexdigest()
                require(len(response.body) == expected["size"] and digest == expected["sha256"],
                        f"{path}: {len(response.body)} bytes of SHA-256 {digest}, not the document's "
                        f"{expected['size']} bytes of {expected['sha256']}")
                responses.append(dict(path=path, status=response.status, bytes=len(response.body), sha256=digest))
        result["responses"] = responses
        result["passed"] = True
    except BaseException as error:
        result.update(error=describe(error), traceback=traceback.format_exc())
    finally:
        temporary = args.output.with_suffix(".tmp")
        temporary.write_text(json.dumps(result, indent=2) + "\n")
        temporary.replace(args.output)
    return 0 if result["passed"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("role", choices=("upstream", "client", "load-check"))
    parser.add_argument("--control", help="the upstream's control socket (upstream and client)")
    parser.add_argument("--address", required=True, help="this peer's address")
    parser.add_argument("--haproxy-address", required=True)
    parser.add_argument("--ports", help="JSON port map (default: the VM's fixed ports)")
    parser.add_argument("--case", choices=sorted(CASE_FUNCTIONS))
    parser.add_argument("--case-id")
    parser.add_argument("--owners", type=int, default=1)
    parser.add_argument("--seconds", type=float, default=30)
    parser.add_argument("--half-closed-seconds", type=int,
                        help="the bound of a stack's half-close timers (stacks.HALF_CLOSED_SECONDS)")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--port", type=int, help="load-check: HAProxy's load frontend")
    parser.add_argument("--manifest", help="load-check: h2o's document manifest (documents.json)")
    parser.add_argument("--paths", help="load-check: the load documents' request paths, comma-separated")
    args = parser.parse_args()
    if args.role == "load-check":
        if not (args.port and args.manifest and args.paths and args.output):
            parser.error("load-check needs --port, --manifest, --paths and --output")
        return load_check_main(args)
    if not args.control:
        parser.error(f"{args.role} needs --control")
    if args.role == "upstream":
        return upstream_main(args)
    if not (args.case and args.case_id and args.output and args.half_closed_seconds):
        parser.error("client needs --case, --case-id, --half-closed-seconds and --output")
    return client_main(args)


if __name__ == "__main__":
    sys.exit(main())
