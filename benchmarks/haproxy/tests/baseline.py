#!/usr/bin/env python3
"""Real-socket Linux baseline for an HAProxy binary, not a socket-mux or AC-7 check."""

import argparse
import errno
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time


HOST = "127.0.0.1"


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


def wait_event(event, deadline, name):
    require(event.wait(remaining(deadline)), f"timed out waiting for {name}")


class Task:
    def __init__(self, name, function):
        self.name = name
        self.error = None

        def run():
            try:
                function()
            except BaseException as exc:
                self.error = exc

        self.thread = threading.Thread(target=run, name=name, daemon=True)
        self.thread.start()

    def join(self, deadline):
        self.thread.join(remaining(deadline))
        require(not self.thread.is_alive(), f"{self.name} did not finish")
        if self.error is not None:
            raise RuntimeError(f"{self.name} failed: {self.error}") from self.error


class Origin:
    def __init__(self, handler, deadline, listener=None, receive_buffer=None):
        self.deadline = deadline
        self.listener = listener or socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if receive_buffer is not None:
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
        if listener is None:
            self.listener.bind((HOST, 0))
            self.listener.listen(32)
        self.listener.setblocking(False)
        self.port = self.listener.getsockname()[1]
        self.connections = []
        self.stop = threading.Event()

        def run():
            try:
                handler(self)
            except BaseException:
                for conn in self.connections:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                raise

        self.task = Task("upstream", run)

    def accept(self):
        while True:
            ready(self.listener, self.deadline)
            try:
                conn, _ = self.listener.accept()
                break
            except BlockingIOError:
                continue
        conn.setblocking(False)
        self.connections.append(conn)
        return conn

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.stop.set()
        for conn in self.connections:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()
        self.listener.close()
        try:
            self.task.join(time.monotonic() + 5)
        except BaseException as error:
            if exc_type is None or self.task.thread.is_alive():
                raise
            print(f"upstream cleanup: {error}", flush=True)
        return False


def group_exists(pid):
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False


def signal_group(pid, sig):
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass


class DeferredSignals:
    def __init__(self, before_replay=None):
        self.before_replay = before_replay
        self.handlers = {}
        self.pending = []

    def record(self, signum, frame):
        self.pending.append((signum, frame))

    def __enter__(self):
        try:
            for sig in (signal.SIGINT, signal.SIGTERM):
                handler = signal.getsignal(sig)
                if handler != signal.SIG_IGN:
                    self.handlers[sig] = handler
                    signal.signal(sig, self.record)
        except BaseException:
            for sig, handler in self.handlers.items():
                signal.signal(sig, handler)
            raise
        return self

    def __exit__(self, exc_type, exc, traceback):
        replay_cleanup_started = False
        try:
            if self.pending and self.before_replay is not None:
                replay_cleanup_started = True
                self.before_replay()
        finally:
            for sig, handler in self.handlers.items():
                signal.signal(sig, handler)
            try:
                # A signal may have arrived while the handlers were being restored.
                if self.pending and self.before_replay is not None and not replay_cleanup_started:
                    self.before_replay()
            finally:
                for signum, frame in self.pending:
                    handler = self.handlers[signum]
                    if handler == signal.SIG_DFL:
                        signal.raise_signal(signum)
                    else:
                        handler(signum, frame)
        return False


class Proxy:
    def __init__(self, binary, threads, upstream_port, mode="tcp", server_timeout="30s", small_buffers=False):
        self.binary = binary
        self.threads = threads
        self.upstream_port = upstream_port
        self.mode = mode
        self.server_timeout = server_timeout
        self.small_buffers = small_buffers
        self.proc = None
        self.directory = None
        self.log = None
        self.closed = False

    def __enter__(self):
        try:
            self.directory = tempfile.TemporaryDirectory(prefix="haproxy-linux-baseline-")
            self.log = tempfile.TemporaryFile()
            # Keep both ports reserved while writing the configuration.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                reservation.bind((HOST, 0))
                self.port = reservation.getsockname()[1]
                require(self.port != self.upstream_port, "frontend and upstream ports coincide")
                config = Path(self.directory.name) / "haproxy.cfg"
                buffers = "".join(f"    tune.{kind}.{side} 65536\n"
                                  for kind in ("rcvbuf", "sndbuf") for side in ("client", "server"))
                config.write_text(f"""global
    nbthread {self.threads}
    maxconn 1024
{buffers if self.small_buffers else ''}defaults
    mode {self.mode}
    retries 0
    timeout connect 1s
    timeout client 30s
    timeout server {self.server_timeout}
frontend incoming
    bind {HOST}:{self.port}
    default_backend upstream
backend upstream
    server origin {HOST}:{self.upstream_port}
""")
                reservation.close()
                # Popen can be interrupted after creating the child but before
                # returning its handle. Do not deliver cancellation until it
                # is registered and, if necessary, reaped.
                with DeferredSignals(lambda: self.__exit__(InterruptedError, None, None)):
                    self.proc = subprocess.Popen([self.binary, "-db", "-f", str(config)],
                                                 stdout=self.log, stderr=subprocess.STDOUT,
                                                 start_new_session=True)
            if self.closed:
                raise InterruptedError("HAProxy startup was cancelled")
            return self
        except BaseException as exc:
            if not self.closed:
                self.__exit__(type(exc), exc, exc.__traceback__)
            raise

    def connect(self, deadline, receive_buffer=None):
        startup = min(deadline, time.monotonic() + 8)
        while True:
            require(self.proc.poll() is None, "HAProxy exited before accepting a connection")
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if receive_buffer is not None:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
                sock.settimeout(min(0.5, remaining(startup)))
                sock.connect((HOST, self.port))
                sock.setblocking(False)
                return sock
            except OSError as exc:
                sock.close()
                if not isinstance(exc, TimeoutError) and exc.errno not in (errno.ECONNREFUSED, errno.EINTR):
                    raise
                remaining(startup)
                time.sleep(min(0.02, remaining(startup)))

    def __exit__(self, exc_type, exc, traceback):
        try:
            return self._exit(exc_type, exc, traceback)
        except BaseException as error:
            # A signal can interrupt installation of the cleanup handlers.
            # Retry cleanup once before allowing that exception to escape.
            if not self.closed:
                self._exit(type(error), error, error.__traceback__)
            raise

    def _exit(self, exc_type, exc, traceback):
        with DeferredSignals():
            failure = None
            try:
                if self.proc is not None:
                    exited_early = self.proc.poll() is not None
                    signal_group(self.proc.pid, signal.SIGTERM)
                    try:
                        self.proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        signal_group(self.proc.pid, signal.SIGKILL)
                        self.proc.wait(timeout=3)
                        failure = "HAProxy did not terminate on SIGTERM"
                    deadline = time.monotonic() + 3
                    while group_exists(self.proc.pid) and time.monotonic() < deadline:
                        signal_group(self.proc.pid, signal.SIGKILL)
                        time.sleep(0.02)
                    if group_exists(self.proc.pid):
                        failure = "HAProxy process group still exists after cleanup"
                    elif exited_early and exc_type is None:
                        failure = f"HAProxy exited unexpectedly with status {self.proc.returncode}"
                    elif self.proc.returncode not in (0, -signal.SIGTERM) and exc_type is None:
                        failure = f"HAProxy exited with status {self.proc.returncode}"
                    if exc_type is not None or failure:
                        self.log.seek(0)
                        log = self.log.read().decode(errors="replace")
                        if log:
                            print(f"HAProxy output:\n{log}", flush=True)
                    if failure:
                        raise RuntimeError(failure)
            finally:
                try:
                    if self.log is not None:
                        self.log.close()
                finally:
                    try:
                        if self.directory is not None:
                            self.directory.cleanup()
                    finally:
                        self.closed = True
        return False


def tcp_bidirectional(binary, threads):
    deadline = time.monotonic() + 35
    request = payload(17, 3 * 1024 * 1024 + 123)
    response = payload(91, 2 * 1024 * 1024 + 57)
    fragments = (1, 13, 257, 4093, 8191)

    def upstream(origin):
        conn = origin.accept()

        def writer():
            send_bytes(conn, response, deadline, fragments)
            conn.shutdown(socket.SHUT_WR)

        task = Task("upstream writer", writer)
        try:
            require(receive_eof(conn, len(request), deadline) == request, "upstream request bytes differ")
        finally:
            task.join(deadline)

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port) as proxy:
        with proxy.connect(deadline) as client:
            def writer():
                send_bytes(client, request, deadline, fragments)
                client.shutdown(socket.SHUT_WR)

            task = Task("client writer", writer)
            try:
                require(receive_eof(client, len(response), deadline) == response, "client response bytes differ")
            finally:
                task.join(deadline)
        origin.task.join(deadline)


def concurrent_clients(binary, threads):
    deadline = time.monotonic() + 20
    count = 8
    start = threading.Barrier(count)

    def upstream(origin):
        # No response is sent until all clients have established upstream sessions.
        connections = [origin.accept() for _ in range(count)]
        seen = set()
        for conn in connections:
            request = receive_exact(conn, 8, deadline)
            require(request not in seen, f"duplicate concurrent request {request!r}")
            seen.add(request)
            send_bytes(conn, b"reply:" + request, deadline)
        require(seen == {f"{i:08d}".encode() for i in range(count)}, "concurrent requests differ")

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port) as proxy:
        def client_case(index):
            start.wait(timeout=remaining(deadline))
            with proxy.connect(deadline) as client:
                request = f"{index:08d}".encode()
                send_bytes(client, request, deadline)
                require(receive_exact(client, 14, deadline) == b"reply:" + request,
                        f"client {index} received wrong reply")

        tasks = [Task(f"client {i}", lambda i=i: client_case(i)) for i in range(count)]
        try:
            for task in tasks:
                task.join(deadline)
            origin.task.join(deadline)
        finally:
            # All operations have the same absolute deadline, including failed cases.
            for task in tasks:
                task.thread.join(max(0, deadline - time.monotonic()))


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


def backpressure(binary, threads):
    deadline = time.monotonic() + 40
    request = payload(43, 8 * 1024 * 1024 + 11)
    response = b"drained after backpressure\x00\xff"
    connected = threading.Event()
    drain = threading.Event()

    def upstream(origin):
        conn = origin.accept()
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        connected.set()
        while not drain.is_set():
            require(not origin.stop.is_set(), "upstream stopped before drain")
            drain.wait(min(0.05, remaining(deadline)))
        require(receive_eof(conn, len(request), deadline) == request, "backpressured request bytes differ")
        send_bytes(conn, response, deadline)
        conn.shutdown(socket.SHUT_WR)

    with Origin(upstream, deadline, receive_buffer=65536) as origin, \
            Proxy(binary, threads, origin.port, small_buffers=True) as proxy:
        with proxy.connect(deadline) as client:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
            wait_event(connected, deadline, "upstream connection")
            offset = send_until_blocked(client, request, deadline)
            drain.set()
            send_bytes(client, memoryview(request)[offset:], deadline, (127, 16381, 65536))
            client.shutdown(socket.SHUT_WR)
            require(receive_eof(client, len(response), deadline) == response, "drain response differs")
        origin.task.join(deadline)


def reverse_backpressure(binary, threads):
    deadline = time.monotonic() + 40
    response = payload(59, 8 * 1024 * 1024 + 29)
    start = threading.Event()
    blocked = threading.Event()

    def upstream(origin):
        conn = origin.accept()
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
        wait_event(start, deadline, "client ready for upstream send")
        try:
            offset = send_until_blocked(conn, response, deadline)
        finally:
            blocked.set()
        send_bytes(conn, memoryview(response)[offset:], deadline, (127, 16381, 65536))
        conn.shutdown(socket.SHUT_WR)
        require(receive_eof(conn, 3, deadline) == b"ack", "backpressure acknowledgement differs")

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, small_buffers=True) as proxy:
        with proxy.connect(deadline, receive_buffer=65536) as client:
            start.set()
            wait_event(blocked, deadline, "upstream backpressure")
            require(receive_eof(client, len(response), deadline) == response, "backpressured response bytes differ")
            send_bytes(client, b"ack", deadline)
            client.shutdown(socket.SHUT_WR)
        origin.task.join(deadline)


def half_close(binary, threads, client_first):
    deadline = time.monotonic() + 20
    request = payload(137, 256 * 1024 + 19)
    response = payload(201, 32768 + 7)

    def upstream(origin):
        conn = origin.accept()
        if client_first:
            require(receive_eof(conn, len(request), deadline) == request, "request before client FIN differs")
            send_bytes(conn, response, deadline, (3, 1021, 8192))
            conn.shutdown(socket.SHUT_WR)
        else:
            send_bytes(conn, response, deadline, (3, 1021, 8192))
            conn.shutdown(socket.SHUT_WR)
            require(receive_eof(conn, len(request), deadline) == request, "request after upstream FIN differs")

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port) as proxy:
        with proxy.connect(deadline) as client:
            if client_first:
                send_bytes(client, request, deadline, (7, 401, 8192))
                client.shutdown(socket.SHUT_WR)
                require(receive_eof(client, len(response), deadline) == response, "response after client FIN differs")
            else:
                require(receive_eof(client, len(response), deadline) == response, "response before upstream FIN differs")
                send_bytes(client, request, deadline, (7, 401, 8192))
                client.shutdown(socket.SHUT_WR)
        origin.task.join(deadline)


class HttpReader:
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline
        self.buffer = bytearray()

    def message(self):
        while b"\r\n\r\n" not in self.buffer:
            data = receive(self.sock, 4096, self.deadline)
            require(data, "EOF in HTTP headers")
            self.buffer.extend(data)
            require(len(self.buffer) <= 32768, "HTTP headers too large")
        raw, _, rest = self.buffer.partition(b"\r\n\r\n")
        self.buffer = bytearray(rest)
        lines = bytes(raw).split(b"\r\n")
        headers = {}
        for line in lines[1:]:
            require(b":" in line, f"malformed HTTP header {line!r}")
            name, value = line.split(b":", 1)
            headers[name.lower()] = value.strip()
        size = int(headers.get(b"content-length", b"0"))
        require(0 <= size <= 65536, f"invalid HTTP content length {size}")
        while len(self.buffer) < size:
            data = receive(self.sock, 4096, self.deadline)
            require(data, "EOF in HTTP body")
            self.buffer.extend(data)
        body = bytes(self.buffer[:size])
        del self.buffer[:size]
        return lines[0], headers, body


def http_keepalive(binary, threads):
    deadline = time.monotonic() + 20
    bodies = (payload(23, 513), payload(71, 4097))
    post_body = b"post body\x00\xff"

    def upstream(origin):
        conn = origin.accept()
        reader = HttpReader(conn, deadline)
        for index in range(2):
            line, headers, body = reader.message()
            require(line == (b"GET /first HTTP/1.1" if index == 0 else b"POST /second HTTP/1.1"),
                    f"wrong upstream request line {line!r}")
            require(headers.get(b"host") == b"example.test", "upstream Host header differs")
            require(headers.get(b"x-request-case") == str(index).encode(), "upstream request header differs")
            require(body == (b"" if index == 0 else post_body), "upstream HTTP body differs")
            response = (f"HTTP/1.1 {201 + index} {'Created' if index == 0 else 'Accepted'}\r\n"
                        f"Content-Length: {len(bodies[index])}\r\n"
                        f"Content-Type: application/octet-stream\r\n"
                        f"X-Origin-Case: {index}\r\n\r\n").encode() + bodies[index]
            send_bytes(conn, response, deadline, (1, 11, 257, 4096))

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, mode="http") as proxy:
        with proxy.connect(deadline) as client:
            reader = HttpReader(client, deadline)
            for index in range(2):
                request = ((b"GET /first HTTP/1.1\r\n" if index == 0 else b"POST /second HTTP/1.1\r\n") +
                           b"Host: example.test\r\n" + f"X-Request-Case: {index}\r\n".encode() +
                           (b"\r\n" if index == 0 else
                            f"Content-Length: {len(post_body)}\r\nConnection: close\r\n\r\n".encode() + post_body))
                send_bytes(client, request, deadline, (1, 3, 17))
                line, headers, body = reader.message()
                expected = b"HTTP/1.1 201 Created" if index == 0 else b"HTTP/1.1 202 Accepted"
                require(line == expected, f"wrong HTTP status {line!r}")
                require(headers.get(b"content-type") == b"application/octet-stream", "HTTP content type differs")
                require(headers.get(b"x-origin-case") == str(index).encode(), "HTTP response header differs")
                require(headers.get(b"content-length") == str(len(bodies[index])).encode(), "HTTP length differs")
                require(body == bodies[index], "HTTP response body differs")
            require(not reader.buffer, "unexpected bytes after HTTP response")
            expect_closed(client, deadline)
        origin.task.join(deadline)


def exchange_after_failure(proxy, deadline):
    with proxy.connect(deadline) as client:
        send_bytes(client, b"ping", deadline)
        require(receive_exact(client, 4, deadline) == b"pong", "proxy did not recover")


def reply_to_recovery(origin, deadline):
    conn = origin.accept()
    require(receive_exact(conn, 4, deadline) == b"ping", "recovery request differs")
    send_bytes(conn, b"pong", deadline)


def refused_upstream(binary, threads):
    deadline = time.monotonic() + 15
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))  # Bound but not listening: the kernel refuses the connection.
        with Proxy(binary, threads, listener.getsockname()[1]) as proxy:
            with proxy.connect(deadline) as client:
                send_bytes(client, b"refused", deadline)
                expect_closed(client, min(deadline, time.monotonic() + 4))
            listener.listen(8)
            with Origin(lambda origin: reply_to_recovery(origin, deadline), deadline, listener) as origin:
                exchange_after_failure(proxy, deadline)
                origin.task.join(deadline)


def reset_upstream(binary, threads):
    deadline = time.monotonic() + 15

    def upstream(origin):
        conn = origin.accept()
        require(receive_exact(conn, 5, deadline) == b"reset", "reset request differs")
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()
        reply_to_recovery(origin, deadline)

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port) as proxy:
        with proxy.connect(deadline) as client:
            send_bytes(client, b"reset", deadline)
            expect_closed(client, min(deadline, time.monotonic() + 4))
        exchange_after_failure(proxy, deadline)
        origin.task.join(deadline)


def reset_client(binary, threads):
    deadline = time.monotonic() + 15
    received = threading.Event()

    def upstream(origin):
        conn = origin.accept()
        require(receive_exact(conn, 5, deadline) == b"reset", "client reset request differs")
        received.set()
        expect_closed(conn, deadline)
        reply_to_recovery(origin, deadline)

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port) as proxy:
        with proxy.connect(deadline) as client:
            send_bytes(client, b"reset", deadline)
            wait_event(received, deadline, "request before client reset")
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        exchange_after_failure(proxy, deadline)
        origin.task.join(deadline)


def server_timeout(binary, threads):
    deadline = time.monotonic() + 15
    received = threading.Event()
    release = threading.Event()

    def upstream(origin):
        conn = origin.accept()
        require(receive_exact(conn, 4, deadline) == b"wait", "timeout request differs")
        received.set()
        while not release.is_set():
            require(not origin.stop.is_set(), "upstream stopped before timeout")
            release.wait(min(0.05, remaining(deadline)))
        reply_to_recovery(origin, deadline)

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, server_timeout="500ms") as proxy:
        with proxy.connect(deadline) as client:
            start = time.monotonic()
            send_bytes(client, b"wait", deadline)
            wait_event(received, deadline, "request before timeout")
            expect_closed(client, min(deadline, start + 4))
            elapsed = time.monotonic() - start
            require(elapsed >= 0.2, f"connection closed prematurely after {elapsed:.3f}s")
        release.set()
        exchange_after_failure(proxy, deadline)
        origin.task.join(deadline)


def cleanup_on_failure(binary, threads):
    class InjectedFailure(Exception):
        pass

    deadline = time.monotonic() + 15

    def waiting_upstream(origin):
        try:
            origin.accept()
        except (OSError, ValueError):
            require(origin.stop.is_set(), "accept failed before cleanup")

    try:
        with Origin(waiting_upstream, deadline) as origin:
            with Proxy(binary, threads, origin.port) as proxy:
                raise InjectedFailure("exercise cleanup before a connection")
    except InjectedFailure:
        pass
    else:
        raise AssertionError("injected startup failure was not raised")
    require(not origin.task.thread.is_alive(), "upstream accept thread survived failure")
    require(proxy.proc.poll() is not None, "HAProxy child was not reaped on startup failure")
    require(not group_exists(proxy.proc.pid), "HAProxy process group survived startup failure")

    for failure in ("exception", "sigterm"):
        deadline = time.monotonic() + 15
        connected = threading.Event()

        def upstream(origin):
            conn = origin.accept()
            require(receive_exact(conn, 6, deadline) == b"active", "cleanup request differs")
            connected.set()
            expect_closed(conn, deadline)

        with Origin(upstream, deadline) as origin:
            try:
                with Proxy(binary, threads, origin.port) as proxy:
                    with proxy.connect(deadline) as client:
                        send_bytes(client, b"active", deadline)
                        wait_event(connected, deadline, "active connection before injected failure")
                        if failure == "sigterm":
                            os.kill(os.getpid(), signal.SIGTERM)
                        raise InjectedFailure("exercise failure cleanup")
            except (InjectedFailure, InterruptedError) as exc:
                require(isinstance(exc, InterruptedError) == (failure == "sigterm"),
                        f"unexpected cleanup failure: {exc}")
            else:
                raise AssertionError("injected failure was not raised")
            require(proxy.proc.poll() is not None, "HAProxy child was not reaped on failure")
            require(not group_exists(proxy.proc.pid), "HAProxy process group survived failure")
            origin.task.join(deadline)


class InjectedCancellation(Exception):
    pass


def cancellation_handler(proxy, child, signum, calls):
    def handle(received, frame):
        calls.append(received)
        require(received == signum, f"expected signal {signum}, received {received}")
        require(proxy.proc is child, "signal delivered before the HAProxy child was registered")
        require(child.returncode is not None, "signal delivered before the HAProxy child was reaped")
        require(not group_exists(child.pid), "signal delivered before the HAProxy process group was removed")
        require(proxy.closed and proxy.log.closed, "signal delivered before proxy resources were closed")
        require(not os.path.exists(proxy.directory.name), "signal delivered before the temporary directory was removed")
        raise InjectedCancellation(f"received signal {received}")

    return handle


def reap_test_child(child):
    # Also clean up if a regression interrupts Popen before Proxy gets the handle.
    if child.returncode is None or group_exists(child.pid):
        signal_group(child.pid, signal.SIGKILL)
        child.wait(timeout=3)


def spawn_signal_case(binary, threads, signum, during_restore):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))
        listener.listen(1)
        proxy = Proxy(binary, threads, listener.getsockname()[1])
        children = []
        calls = []
        injected = False
        original_popen = subprocess.Popen
        original_signal = signal.signal

        def inject():
            nonlocal injected
            injected = True
            os.kill(os.getpid(), signum)
            require(not calls, "signal handler ran before startup cleanup")

        def popen_and_interrupt(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            children.append(child)
            require(child.poll() is None, "HAProxy exited before spawn interruption")
            if not during_restore:
                inject()
            return child

        def handle(received, frame):
            require(len(children) == 1, "signal arrived before the HAProxy child was created")
            cancellation_handler(proxy, children[0], signum, calls)(received, frame)

        def restore_and_interrupt(sig, handler):
            if sig == signum and handler is handle and not injected:
                inject()
            return original_signal(sig, handler)

        previous = original_signal(signum, handle)
        subprocess.Popen = popen_and_interrupt
        if during_restore:
            signal.signal = restore_and_interrupt
        try:
            try:
                with proxy:
                    raise AssertionError(f"{signal.Signals(signum).name} did not cancel startup")
            except InjectedCancellation:
                pass
            require(injected, "startup signal was not injected")
            require(calls == [signum], f"{signal.Signals(signum).name} was not replayed once")
            require(len(children) == 1, "expected one HAProxy child during startup")
            require(children[0].returncode is not None, "HAProxy child was not reaped after startup")
            require(not group_exists(children[0].pid), "HAProxy group survived startup cancellation")
            require(signal.getsignal(signum) is handle, "startup did not restore the signal handler")
        finally:
            subprocess.Popen = original_popen
            signal.signal = original_signal
            original_signal(signum, previous)
            for child in children:
                reap_test_child(child)


def signal_during_spawn(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        for during_restore in (False, True):
            try:
                spawn_signal_case(binary, threads, signum, during_restore)
            except Exception as exc:
                phase = "handler restoration" if during_restore else "Popen"
                raise RuntimeError(f"{signal.Signals(signum).name} during {phase}: {exc}") from exc


def signal_during_cleanup(binary, threads):
    class InjectedFailure(Exception):
        pass

    for signum in (signal.SIGINT, signal.SIGTERM):
        for failing in (False, True):
            deadline = time.monotonic() + 15
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind((HOST, 0))
                listener.listen(1)
                proxy = Proxy(binary, threads, listener.getsockname()[1])
                calls = []

                def handle(received, frame):
                    cancellation_handler(proxy, proxy.proc, signum, calls)(received, frame)

                previous = signal.signal(signum, handle)
                try:
                    try:
                        with proxy:
                            with proxy.connect(deadline):
                                pass
                            require(proxy.proc.poll() is None, "HAProxy exited before cleanup interruption")
                            original_wait = proxy.proc.wait
                            injected = False

                            def wait_and_interrupt(*args, **kwargs):
                                nonlocal injected
                                if not injected:
                                    injected = True
                                    os.kill(os.getpid(), signum)
                                    require(not calls, "signal handler ran before HAProxy was reaped")
                                return original_wait(*args, **kwargs)

                            proxy.proc.wait = wait_and_interrupt
                            if failing:
                                raise InjectedFailure("exercise cancellation during failure cleanup")
                    except InjectedCancellation as error:
                        if failing:
                            require(isinstance(error.__context__, InjectedFailure),
                                    "cleanup cancellation lost the original failure")
                    else:
                        raise AssertionError(f"{signal.Signals(signum).name} did not cancel cleanup")
                    require(calls == [signum], f"{signal.Signals(signum).name} was not replayed once")
                    require(signal.getsignal(signum) is handle, "cleanup did not restore the signal handler")
                finally:
                    signal.signal(signum, previous)
                    if proxy.proc is not None:
                        reap_test_child(proxy.proc)


def signal_before_cleanup_guard(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        deadline = time.monotonic() + 15
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            proxy = Proxy(binary, threads, listener.getsockname()[1])
            calls = []
            injected = False
            original_signal = signal.signal

            def handle(received, frame):
                calls.append(received)
                raise InjectedCancellation(f"received signal {received}")

            def install_and_interrupt(sig, handler):
                nonlocal injected
                if sig == signum and isinstance(getattr(handler, "__self__", None), DeferredSignals) and not injected:
                    injected = True
                    os.kill(os.getpid(), signum)
                return original_signal(sig, handler)

            previous = original_signal(signum, handle)
            try:
                try:
                    with proxy:
                        with proxy.connect(deadline):
                            pass
                        require(proxy.proc.poll() is None, "HAProxy exited before cleanup interruption")
                        signal.signal = install_and_interrupt
                except InjectedCancellation:
                    pass
                else:
                    raise AssertionError(f"{signal.Signals(signum).name} did not cancel cleanup")
                require(injected and calls == [signum], "cleanup setup signal was not handled once")
                require(proxy.proc.returncode is not None, "HAProxy child survived cleanup setup cancellation")
                require(not group_exists(proxy.proc.pid), "HAProxy group survived cleanup setup cancellation")
                require(proxy.closed and proxy.log.closed, "cleanup setup cancellation left proxy resources open")
                require(not os.path.exists(proxy.directory.name), "cleanup setup cancellation left its directory")
                require(signal.getsignal(signum) is handle, "cleanup setup did not restore the signal handler")
            finally:
                signal.signal = original_signal
                original_signal(signum, previous)
                if proxy.proc is not None:
                    reap_test_child(proxy.proc)


def main():
    def interrupt(signum, frame):
        raise InterruptedError(f"received signal {signum}")

    signal.signal(signal.SIGTERM, interrupt)
    parser = argparse.ArgumentParser(description="Real Linux HAProxy socket baseline")
    parser.add_argument("binary", help="HAProxy executable")
    parser.add_argument("--threads", type=int, choices=(1, 2), action="append")
    parser.add_argument("--case", action="append", help="run only a named case")
    args = parser.parse_args()
    cases = {
        "tcp-bidirectional-fragmented": tcp_bidirectional,
        "simultaneous-clients": concurrent_clients,
        "client-to-server-backpressure": backpressure,
        "server-to-client-backpressure": reverse_backpressure,
        "client-first-half-close": lambda binary, threads: half_close(binary, threads, True),
        "server-first-half-close": lambda binary, threads: half_close(binary, threads, False),
        "http11-keepalive": http_keepalive,
        "upstream-refusal-recovery": refused_upstream,
        "upstream-reset-recovery": reset_upstream,
        "client-reset-recovery": reset_client,
        "server-timeout-recovery": server_timeout,
        "cleanup-on-failure": cleanup_on_failure,
        "signal-during-spawn": signal_during_spawn,
        "signal-during-cleanup": signal_during_cleanup,
        "signal-before-cleanup-guard": signal_before_cleanup_guard,
    }
    unknown = set(args.case or ()) - cases.keys()
    require(not unknown, f"unknown cases: {sorted(unknown)}")
    print("Linux baseline: real HAProxy sockets; not a socket-mux or evalsync AC-7 check", flush=True)
    for threads in args.threads or (1, 2):
        for name, case in cases.items():
            if args.case and name not in args.case:
                continue
            print(f"RUN threads={threads} case={name}", flush=True)
            try:
                case(args.binary, threads)
            except BaseException as exc:
                raise RuntimeError(f"FAIL threads={threads} case={name}: {exc}") from exc
            print(f"PASS threads={threads} case={name}", flush=True)


if __name__ == "__main__":
    main()
