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
import sys
import tempfile
import threading
import time


HOST = "127.0.0.1"
CANCELLATION_SIGNALS = {signal.SIGINT, signal.SIGTERM}
active_signal_guard = None


def check_cancellation():
    guard = active_signal_guard
    # Let an existing exception finish unwinding through worker cleanup; the
    # proxy guard will replay later signals after the child has been reaped.
    if (guard is not None and not guard.protected and guard.pending and
            threading.current_thread() is threading.main_thread() and sys.exc_info()[0] is None):
        guard.deliver_pending()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def remaining(deadline):
    check_cancellation()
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


def wait_event(event, deadline, name, stop=None):
    while not event.is_set():
        if stop is not None:
            require(not stop.is_set(), f"stopped waiting for {name}")
        event.wait(min(0.05, remaining(deadline)))
    check_cancellation()


class Task:
    def __init__(self, name, function):
        self.name = name
        self.error = None

        def run():
            try:
                # Process-directed cancellation must only reach the main thread.
                signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
                function()
            except BaseException as exc:
                self.error = exc

        self.thread = threading.Thread(target=run, name=name, daemon=True)
        # The new thread must inherit the blocked mask before it can execute
        # any Python code, including the first pthread_sigmask call in run().
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
        try:
            self.thread.start()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def join(self, deadline):
        while self.thread.is_alive():
            self.thread.join(min(0.05, remaining(deadline)))
        check_cancellation()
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
    def __init__(self, proxy):
        self.proxy = proxy
        self.handlers = {}
        self.pending = []
        self.previous_guard = None
        self.protected = True

    def record(self, signum, frame):
        # Python can dispatch a handler already queued by another thread even
        # while the main thread's OS mask is blocked. Never raise here: in
        # particular, a signal can arrive just before cleanup starts.
        self.pending.append((signum, frame))

    def deliver_pending(self):
        while self.pending:
            signum, frame = self.pending.pop(0)
            handler = self.handlers[signum]
            if handler == signal.SIG_DFL:
                # Preserve the default action after cleaning up the child.
                self.pending.insert(0, (signum, frame))
                self.proxy.__exit__(InterruptedError, None, None)
                raise InterruptedError("HAProxy was cancelled")
            handler(signum, frame)

    def __enter__(self):
        global active_signal_guard
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
        try:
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
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        self.previous_guard = active_signal_guard
        active_signal_guard = self
        return self

    def finish_startup(self):
        if self.pending:
            self.proxy.__exit__(InterruptedError, None, None)
            raise InterruptedError("HAProxy startup was cancelled")
        self.protected = False

    def restore(self, mask, interruption):
        global active_signal_guard
        active = CANCELLATION_SIGNALS - mask

        def drain():
            for signum in signal.sigpending() & active & self.handlers.keys():
                if signal.sigtimedwait({signum}, 0) is not None:
                    self.pending.append((signum, sys._getframe()))

        try:
            drain()
            for sig, handler in self.handlers.items():
                signal.signal(sig, handler)
            # A signal may have arrived while handlers were being restored.
            drain()
        finally:
            active_signal_guard = self.previous_guard
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

        for signum, frame in self.pending:
            handler = self.handlers[signum]
            if handler == signal.SIG_DFL:
                signal.raise_signal(signum)
            else:
                try:
                    handler(signum, frame)
                except BaseException as error:
                    if interruption is None:
                        interruption = error
        return interruption


class Proxy:
    def __init__(self, binary, threads, upstream_port, mode="tcp", server_timeout="30s", small_buffers=False):
        self.binary = binary
        self.threads = threads
        self.upstream_port = upstream_port
        self.mode = mode
        self.server_timeout = server_timeout
        self.small_buffers = small_buffers
        self.proc = None
        self.listener = None
        self.directory = None
        self.log = None
        self.closed = False
        self.guard = None

    def __enter__(self):
        # Install the cleanup guard before creating the child, and leave it in
        # place until the child and its process group have been reaped.
        self.guard = DeferredSignals(self)
        self.guard.__enter__()
        try:
            self.directory = tempfile.TemporaryDirectory(prefix="haproxy-linux-baseline-")
            self.log = tempfile.TemporaryFile()
            # The Linux baseline passes the bound listener to HAProxy and keeps
            # its own reference until cleanup, so the port cannot be stolen.
            self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.listener.bind((HOST, 0))
            self.listener.listen(128)
            self.port = self.listener.getsockname()[1]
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
    bind fd@{self.listener.fileno()}
    default_backend upstream
backend upstream
    server origin {HOST}:{self.upstream_port}
""")
            # Defer cancellation until Popen has returned the child handle.
            self.proc = subprocess.Popen([self.binary, "-db", "-f", str(config)],
                                         stdout=self.log, stderr=subprocess.STDOUT,
                                         pass_fds=(self.listener.fileno(),),
                                         start_new_session=True)
            self.guard.finish_startup()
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
        # The installed guard also defers handlers already queued by Python.
        # Fetch the old mask and block cancellation in one operation, without
        # an unprotected transition between querying and blocking it.
        existing_interruption = exc if isinstance(exc, (KeyboardInterrupt, InterruptedError)) else None
        interruption = existing_interruption
        self.guard.protected = True
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
        try:
            result = self._exit(exc_type, exc, traceback)
        finally:
            interruption = self.guard.restore(mask, interruption)
        if interruption is not None and interruption is not existing_interruption:
            raise interruption.with_traceback(interruption.__traceback__)
        return result

    def _exit(self, exc_type, exc, traceback):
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
                if self.listener is not None:
                    self.listener.close()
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


def reverse_backpressure(binary, threads, before_start=None):
    deadline = time.monotonic() + 40
    response = payload(59, 8 * 1024 * 1024 + 29)
    start = threading.Event()
    blocked = threading.Event()

    def upstream(origin):
        conn = origin.accept()
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
        wait_event(start, deadline, "client ready for upstream send", origin.stop)
        try:
            offset = send_until_blocked(conn, response, deadline)
        finally:
            blocked.set()
        send_bytes(conn, memoryview(response)[offset:], deadline, (127, 16381, 65536))
        conn.shutdown(socket.SHUT_WR)
        require(receive_eof(conn, 3, deadline) == b"ack", "backpressure acknowledgement differs")

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, small_buffers=True) as proxy:
        with proxy.connect(deadline, receive_buffer=65536) as client:
            if before_start is not None:
                before_start(origin, proxy, start)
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
                            check_cancellation()
                        raise InjectedFailure("exercise failure cleanup")
            except (InjectedFailure, InterruptedError) as exc:
                require(isinstance(exc, InterruptedError) == (failure == "sigterm"),
                        f"unexpected cleanup failure: {exc}")
            else:
                raise AssertionError("injected failure was not raised")
            require(proxy.proc.poll() is not None, "HAProxy child was not reaped on failure")
            require(not group_exists(proxy.proc.pid), "HAProxy process group survived failure")
            origin.task.join(deadline)


class InjectedCancellation(InterruptedError):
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


def spawn_signal_case(binary, threads, signum, during_finish):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))
        listener.listen(1)
        proxy = Proxy(binary, threads, listener.getsockname()[1])
        children = []
        calls = []
        injected = False
        original_popen = subprocess.Popen
        original_finish = DeferredSignals.finish_startup

        def inject():
            nonlocal injected
            injected = True
            os.kill(os.getpid(), signum)
            require(not calls, "signal handler ran before startup cleanup")

        def popen_and_interrupt(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            children.append(child)
            require(child.poll() is None, "HAProxy exited before spawn interruption")
            if not during_finish:
                inject()
            return child

        def handle(received, frame):
            require(len(children) == 1, "signal arrived before the HAProxy child was created")
            cancellation_handler(proxy, children[0], signum, calls)(received, frame)

        def finish_and_interrupt(guard):
            inject()
            return original_finish(guard)

        previous = signal.signal(signum, handle)
        subprocess.Popen = popen_and_interrupt
        if during_finish:
            DeferredSignals.finish_startup = finish_and_interrupt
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
            DeferredSignals.finish_startup = original_finish
            signal.signal(signum, previous)
            for child in children:
                reap_test_child(child)


def signal_during_spawn(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        for during_finish in (False, True):
            try:
                spawn_signal_case(binary, threads, signum, during_finish)
            except Exception as exc:
                phase = "startup completion" if during_finish else "Popen"
                raise RuntimeError(f"{signal.Signals(signum).name} during {phase}: {exc}") from exc


def signal_during_cleanup(binary, threads):
    class InjectedFailure(Exception):
        pass

    for signum in (signal.SIGINT, signal.SIGTERM):
        for failure in (None, InjectedFailure, KeyboardInterrupt, InterruptedError):
            original_error = failure("exercise cleanup with an existing error") if failure else None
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
                            if original_error is not None:
                                raise original_error
                    except BaseException as error:
                        if isinstance(original_error, (KeyboardInterrupt, InterruptedError)):
                            require(error is original_error, "cleanup replaced the caller's interruption")
                        else:
                            require(isinstance(error, InjectedCancellation), f"unexpected cleanup error: {error}")
                            if original_error is not None:
                                require(error.__context__ is original_error,
                                        "cleanup cancellation lost the original failure")
                    else:
                        raise AssertionError(f"{signal.Signals(signum).name} did not cancel cleanup")
                    require(calls == [signum], f"{signal.Signals(signum).name} was not replayed once")
                    require(signal.getsignal(signum) is handle, "cleanup did not restore the signal handler")
                finally:
                    signal.signal(signum, previous)
                    if proxy.proc is not None:
                        reap_test_child(proxy.proc)


def signals_during_cleanup(binary, threads):
    for already_interrupted in (False, True):
        deadline = time.monotonic() + 15
        accepted = threading.Event()
        calls = []
        errors = []
        original_error = InjectedCancellation("original interruption")
        proxy = None
        original_wait = None

        def upstream(origin):
            origin.accept()
            accepted.set()
            origin.stop.wait(10)

        def handle(signum, frame):
            try:
                cancellation_handler(proxy, proxy.proc, signum, calls)(signum, frame)
            except InjectedCancellation as error:
                errors.append(error)
                raise

        previous = {sig: signal.signal(sig, handle) for sig in CANCELLATION_SIGNALS}
        try:
            with Origin(upstream, deadline) as origin:
                proxy = Proxy(binary, threads, origin.port)
                try:
                    with proxy:
                        with proxy.connect(deadline):
                            wait_event(accepted, deadline, "upstream before multiple signals")
                        original_wait = proxy.proc.wait
                        injected = False

                        def wait_and_interrupt(*args, **kwargs):
                            nonlocal injected
                            if not injected:
                                injected = True
                                os.kill(os.getpid(), signal.SIGINT)
                                os.kill(os.getpid(), signal.SIGTERM)
                                require(not calls, "multiple signals bypassed the cleanup mask")
                            return original_wait(*args, **kwargs)

                        proxy.proc.wait = wait_and_interrupt
                        if already_interrupted:
                            raise original_error
                except InjectedCancellation as error:
                    expected = original_error if already_interrupted else errors[0]
                    require(error is expected, "multiple signals replaced the first interruption")
                else:
                    raise AssertionError("multiple signals did not interrupt cleanup")
                require(injected and set(calls) == CANCELLATION_SIGNALS and len(calls) == 2,
                        "both cleanup signals were not delivered after reaping")
                require(proxy.proc.returncode is not None and not group_exists(proxy.proc.pid),
                        "HAProxy survived multiple cleanup signals")
            require(not origin.task.thread.is_alive(), "upstream survived multiple cleanup signals")
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
            if proxy is not None and proxy.proc is not None:
                if original_wait is not None:
                    proxy.proc.wait = original_wait
                reap_test_child(proxy.proc)


def signal_before_cleanup_guard(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        for already_interrupted in (False, True):
            deadline = time.monotonic() + 15
            accepted = threading.Event()
            calls = []
            original_mask = signal.pthread_sigmask
            initial_mask = original_mask(signal.SIG_BLOCK, set())
            original_error = InjectedCancellation("original interruption")
            injected = False
            injected_during_wait = False
            original_wait = None
            proxy = None

            def upstream(origin):
                origin.accept()
                accepted.set()
                origin.stop.wait(10)

            def handle(received, frame):
                require(received == signum, "unexpected cleanup signal")
                require(proxy.closed and proxy.proc.returncode is not None,
                        "cleanup signal was delivered before the child was reaped")
                require(not group_exists(proxy.proc.pid), "cleanup signal preceded group removal")
                error = InjectedCancellation(f"cleanup signal {len(calls) + 1}")
                calls.append(error)
                raise error

            def block_and_interrupt(how, signals):
                nonlocal injected
                if (not injected and threading.current_thread() is threading.main_thread() and
                        how == signal.SIG_BLOCK and set(signals) == CANCELLATION_SIGNALS):
                    injected = True
                    # Reproduce the old query/block gap: one signal immediately
                    # after the query and another immediately before the block.
                    require(original_mask(signal.SIG_BLOCK, set()) == initial_mask, "mask changed before cleanup")
                    os.kill(os.getpid(), signum)
                    os.kill(os.getpid(), signum)
                    require(not calls, "signal escaped before the cleanup mask")
                return original_mask(how, signals)

            previous = signal.signal(signum, handle)
            try:
                with Origin(upstream, deadline) as origin:
                    proxy = Proxy(binary, threads, origin.port)
                    try:
                        with proxy:
                            with proxy.connect(deadline):
                                wait_event(accepted, deadline, "upstream before cleanup")
                            require(proxy.proc.poll() is None, "HAProxy exited before cleanup interruption")
                            original_wait = proxy.proc.wait

                            def wait_and_interrupt(*args, **kwargs):
                                nonlocal injected_during_wait
                                if not injected_during_wait:
                                    injected_during_wait = True
                                    os.kill(os.getpid(), signum)
                                    require(not calls, "signal escaped while reaping HAProxy")
                                return original_wait(*args, **kwargs)

                            proxy.proc.wait = wait_and_interrupt
                            signal.pthread_sigmask = block_and_interrupt
                            if already_interrupted:
                                raise original_error
                    except InjectedCancellation as error:
                        expected = original_error if already_interrupted else calls[0]
                        require(error is expected, "cleanup lost the first interruption")
                    else:
                        raise AssertionError(f"{signal.Signals(signum).name} did not cancel cleanup")
                    require(injected and injected_during_wait and len(calls) == 3,
                            "cleanup did not defer both pre-mask signals and the masked signal")
                    require(proxy.proc.returncode is not None, "HAProxy child survived cleanup setup cancellation")
                    require(not group_exists(proxy.proc.pid), "HAProxy group survived cleanup setup cancellation")
                    require(proxy.closed and proxy.log.closed and proxy.listener.fileno() == -1,
                            "cleanup setup cancellation left proxy resources open")
                    require(not os.path.exists(proxy.directory.name), "cleanup setup cancellation left its directory")
                    require(original_mask(signal.SIG_BLOCK, set()) == initial_mask, "cleanup did not restore the mask")
                require(not origin.task.thread.is_alive(), "upstream survived cleanup setup cancellation")
            finally:
                signal.pthread_sigmask = original_mask
                signal.signal(signum, previous)
                if proxy is not None and proxy.proc is not None:
                    if original_wait is not None:
                        proxy.proc.wait = original_wait
                    reap_test_child(proxy.proc)


def signal_during_worker_start(binary, threads):
    for first_signal, queued_signal in ((signal.SIGINT, signal.SIGTERM), (signal.SIGTERM, signal.SIGINT)):
        deadline = time.monotonic() + 15
        accepted = threading.Event()
        paused = threading.Event()
        first_sent = threading.Event()
        release = threading.Event()
        queue_signal = threading.Event()
        queued = threading.Event()
        abort = threading.Event()
        worker_done = threading.Event()
        state = {}
        calls = []
        original_error = InjectedCancellation("cancellation during worker startup")
        original_mask = signal.pthread_sigmask
        original_start = threading.Thread.start
        initial_mask = original_mask(signal.SIG_BLOCK, set())
        original_wait = None
        proxy = None
        driver = None
        helper = None
        task = None

        def upstream(origin):
            origin.accept()
            accepted.set()
            origin.stop.wait(10)

        def handle(signum, frame):
            calls.append(signum)
            if signum == first_signal:
                require(len(calls) == 1, "worker signal reached the original handler")
                raise original_error
            require(signum == queued_signal, "unexpected queued signal")
            state["queued_after_cleanup"] = (proxy.closed and proxy.proc.returncode is not None and
                                             not group_exists(proxy.proc.pid))
            require(state["queued_after_cleanup"], "queued handler ran before HAProxy was reaped")
            raise InjectedCancellation("queued cancellation during cleanup")

        def cancel_startup():
            if paused.wait(5) and not abort.is_set():
                os.kill(os.getpid(), first_signal)
                first_sent.set()

        def queue_python_handler():
            if queue_signal.wait(5) and not abort.is_set():
                # Deliberately simulate a Python handler queued by an unmasked
                # thread even though the main thread is blocked in cleanup.
                mask = original_mask(signal.SIG_UNBLOCK, {queued_signal})
                try:
                    signal.pthread_kill(threading.get_ident(), queued_signal)
                    queued.set()
                finally:
                    original_mask(signal.SIG_SETMASK, mask)

        def pause_before_worker_mask(how, signals):
            if (threading.current_thread().name == "starting worker" and
                    how == signal.SIG_BLOCK and set(signals) == CANCELLATION_SIGNALS):
                state["worker"] = threading.current_thread()
                state["inherited_mask"] = original_mask(signal.SIG_BLOCK, set())
                paused.set()
                require(release.wait(10), "starting worker was not released")
                state["worker_pending"] = signal.sigpending()
            return original_mask(how, signals)

        def start_and_wait_for_cancellation(thread):
            original_start(thread)
            if thread.name == "starting worker":
                require(first_sent.wait(5), "startup cancellation was not sent")

        previous = {sig: signal.signal(sig, handle) for sig in CANCELLATION_SIGNALS}
        try:
            with Origin(upstream, deadline) as origin:
                proxy = Proxy(binary, threads, origin.port)
                try:
                    with proxy:
                        with proxy.connect(deadline):
                            wait_event(accepted, deadline, "upstream before worker startup")
                        require(proxy.proc.poll() is None, "HAProxy exited before worker startup")
                        driver = Task("startup canceller", cancel_startup)
                        helper = Task("queued signal helper", queue_python_handler)
                        original_wait = proxy.proc.wait

                        def wait_and_queue(*args, **kwargs):
                            signal.pthread_kill(state["worker"].ident, first_signal)
                            queue_signal.set()
                            require(queued.wait(5), "Python signal was not queued during cleanup")
                            require(calls == [first_signal], "a signal interrupted cleanup")
                            require(any(sig == queued_signal for sig, _ in proxy.guard.pending),
                                    "queued Python handler did not reach the cleanup guard")
                            return original_wait(*args, **kwargs)

                        proxy.proc.wait = wait_and_queue
                        signal.pthread_sigmask = pause_before_worker_mask
                        threading.Thread.start = start_and_wait_for_cancellation
                        task = Task("starting worker", worker_done.set)
                        require(first_sent.is_set() and paused.is_set(), "worker did not pause during startup")
                        check_cancellation()
                        raise AssertionError("startup cancellation was not delivered")
                except InjectedCancellation as error:
                    require(error is original_error, "queued signal replaced the startup interruption")
                else:
                    raise AssertionError("worker startup was not cancelled")
                require(CANCELLATION_SIGNALS <= state["inherited_mask"],
                        "worker started without inheriting the cancellation mask")
                require(calls == [first_signal, queued_signal] and state.get("queued_after_cleanup"),
                        "queued handler was not replayed after cleanup")
                require(proxy.closed and proxy.proc.returncode is not None and not group_exists(proxy.proc.pid),
                        "HAProxy survived cancellation during worker startup")
                require(original_mask(signal.SIG_BLOCK, set()) == initial_mask, "startup did not restore the mask")
                release.set()
                task.join(deadline)
                driver.join(deadline)
                helper.join(deadline)
                require(worker_done.is_set() and first_signal in state["worker_pending"],
                        "the paused worker did not retain the targeted signal until it exited")
            require(not origin.task.thread.is_alive(), "upstream survived worker startup cancellation")
        finally:
            signal.pthread_sigmask = original_mask
            threading.Thread.start = original_start
            abort.set()
            release.set()
            queue_signal.set()
            for candidate in (task, driver, helper):
                if candidate is not None:
                    candidate.thread.join(6)
            if "worker" in state:
                state["worker"].join(6)
            for sig, handler in previous.items():
                signal.signal(sig, handler)
            if proxy is not None and proxy.proc is not None:
                if original_wait is not None:
                    proxy.proc.wait = original_wait
                reap_test_child(proxy.proc)


def signal_during_worker_join(binary, threads):
    for first_signal, second_signal in ((signal.SIGINT, signal.SIGTERM), (signal.SIGTERM, signal.SIGINT)):
        deadline = time.monotonic() + 15
        accepted = threading.Event()
        release = threading.Event()
        worker_done = threading.Event()
        calls = []
        second_after_cleanup = []
        original_error = InjectedCancellation("cancellation before worker join")
        proxy = None
        task = None

        def upstream(origin):
            origin.accept()
            accepted.set()
            origin.stop.wait(10)

        def worker():
            require(release.wait(10), "worker was not released")
            worker_done.set()

        def handle(signum, frame):
            calls.append(signum)
            if signum == first_signal:
                raise original_error
            second_after_cleanup.append(signum == second_signal and proxy.closed and
                                        proxy.proc.returncode is not None and not group_exists(proxy.proc.pid))
            require(second_after_cleanup[-1], "second cancellation was delivered before cleanup")
            raise InjectedCancellation("cancellation during worker join")

        previous = {sig: signal.signal(sig, handle) for sig in CANCELLATION_SIGNALS}
        try:
            with Origin(upstream, deadline) as origin:
                proxy = Proxy(binary, threads, origin.port)
                try:
                    with proxy:
                        with proxy.connect(deadline):
                            wait_event(accepted, deadline, "upstream before worker join")
                        task = Task("joining worker", worker)
                        try:
                            os.kill(os.getpid(), first_signal)
                            check_cancellation()
                            raise AssertionError("first cancellation was not delivered")
                        finally:
                            os.kill(os.getpid(), second_signal)
                            require(any(sig == second_signal for sig, _ in proxy.guard.pending),
                                    "second cancellation was not queued")
                            release.set()
                            task.join(deadline)
                except InjectedCancellation as error:
                    require(error is original_error, "worker join replaced the caller's interruption")
                else:
                    raise AssertionError("worker join was not cancelled")
                require(calls == [first_signal, second_signal] and second_after_cleanup == [True] and
                        worker_done.is_set(), "worker join did not defer and replay the second cancellation")
                require(proxy.closed and proxy.proc.returncode is not None and not group_exists(proxy.proc.pid),
                        "HAProxy survived cancellation during worker join")
            require(not origin.task.thread.is_alive(), "upstream survived worker join cancellation")
        finally:
            release.set()
            if task is not None:
                task.thread.join(5)
            for sig, handler in previous.items():
                signal.signal(sig, handler)
            if proxy is not None and proxy.proc is not None:
                reap_test_child(proxy.proc)


def signal_during_handler_restore(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        deadline = time.monotonic() + 15
        calls = []
        injected = False
        original_signal = signal.signal

        def upstream(origin):
            origin.stop.wait(10)

        with Origin(upstream, deadline) as origin:
            proxy = Proxy(binary, threads, origin.port)

            def handle(received, frame):
                cancellation_handler(proxy, proxy.proc, signum, calls)(received, frame)

            def restore_and_interrupt(sig, handler):
                nonlocal injected
                if sig == signum and handler is handle and not injected:
                    injected = True
                    os.kill(os.getpid(), signum)
                    require(not calls, "signal escaped during handler restoration")
                return original_signal(sig, handler)

            previous = original_signal(signum, handle)
            try:
                try:
                    with proxy:
                        require(proxy.proc.poll() is None, "HAProxy exited before handler restoration")
                        signal.signal = restore_and_interrupt
                except InjectedCancellation:
                    pass
                else:
                    raise AssertionError("handler restoration did not deliver cancellation")
                require(injected and calls == [signum], "restoration signal was not replayed once")
                require(signal.getsignal(signum) is handle, "cleanup did not restore the signal handler")
            finally:
                signal.signal = original_signal
                original_signal(signum, previous)
                if proxy.proc is not None:
                    reap_test_child(proxy.proc)
        require(not origin.task.thread.is_alive(), "upstream survived handler restoration cancellation")


def ignored_or_blocked_signal_during_cleanup(binary, threads):
    signum = signal.SIGINT
    for disposition in ("ignored", "blocked"):
        deadline = time.monotonic() + 15
        original_mask = signal.pthread_sigmask
        initial_mask = original_mask(signal.SIG_BLOCK, set())
        calls = []
        injected = False
        proxy = None
        original_wait = None

        def handle(received, frame):
            calls.append(received)
            raise InjectedCancellation("unexpected signal delivery")

        def upstream(origin):
            origin.stop.wait(10)

        previous = signal.signal(signum, signal.SIG_IGN if disposition == "ignored" else handle)
        if disposition == "blocked":
            original_mask(signal.SIG_BLOCK, {signum})
        try:
            with Origin(upstream, deadline) as origin:
                proxy = Proxy(binary, threads, origin.port)
                with proxy:
                    original_wait = proxy.proc.wait

                    def wait_and_signal(*args, **kwargs):
                        nonlocal injected
                        if not injected:
                            injected = True
                            os.kill(os.getpid(), signum)
                            require(signum in signal.sigpending(), "signal was not pending during cleanup")
                        return original_wait(*args, **kwargs)

                    proxy.proc.wait = wait_and_signal
                require(injected and not calls, f"{disposition} signal was delivered")
                require(proxy.closed and proxy.proc.returncode is not None and not group_exists(proxy.proc.pid),
                        f"HAProxy survived an {disposition} signal")
                require((signum in signal.sigpending()) == (disposition == "blocked"),
                        f"cleanup changed the {disposition} signal's pending state")
            require(not origin.task.thread.is_alive(), "upstream survived signal disposition test")
        finally:
            if signum in signal.sigpending():
                signal.sigtimedwait({signum}, 0)
            original_mask(signal.SIG_SETMASK, initial_mask)
            signal.signal(signum, previous)
            if proxy is not None and proxy.proc is not None:
                if original_wait is not None:
                    proxy.proc.wait = original_wait
                reap_test_child(proxy.proc)


def signal_during_guard_install(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        deadline = time.monotonic() + 15
        calls = []
        injected = False
        original_signal = signal.signal

        def upstream(origin):
            origin.stop.wait(10)

        with Origin(upstream, deadline) as origin:
            proxy = Proxy(binary, threads, origin.port)

            def handle(received, frame):
                cancellation_handler(proxy, proxy.proc, signum, calls)(received, frame)

            def install_and_interrupt(sig, handler):
                nonlocal injected
                if sig == signum and isinstance(getattr(handler, "__self__", None), DeferredSignals):
                    injected = True
                    # Standard signals may coalesce while blocked; neither may
                    # reach an unmasked worker during handler installation.
                    os.kill(os.getpid(), signum)
                    os.kill(os.getpid(), signum)
                    require(not calls, "signal bypassed the installation mask")
                return original_signal(sig, handler)

            previous = original_signal(signum, handle)
            signal.signal = install_and_interrupt
            try:
                try:
                    with proxy:
                        raise AssertionError("guard installation did not cancel startup")
                except InjectedCancellation:
                    pass
                require(injected and calls == [signum], "installation cancellation was not replayed")
                require(proxy.proc.returncode is not None and not group_exists(proxy.proc.pid),
                        "HAProxy survived guard installation cancellation")
                require(proxy.listener.fileno() == -1, "listener survived guard installation cancellation")
                require(signal.getsignal(signum) is handle, "installation did not restore the handler")
            finally:
                signal.signal = original_signal
                original_signal(signum, previous)
                if proxy.proc is not None:
                    reap_test_child(proxy.proc)
        require(not origin.task.thread.is_alive(), "upstream survived guard installation cancellation")


def reverse_backpressure_cancellation(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        waiting = threading.Event()
        original_wait_event = wait_event
        cancellation = InjectedCancellation(f"received signal {signum}")
        state = {}

        def observe_wait(event, deadline, name, stop=None):
            if name == "client ready for upstream send":
                waiting.set()
            return original_wait_event(event, deadline, name, stop)

        def handle(received, frame):
            require(received == signum, "unexpected cancellation signal")
            raise cancellation

        def interrupt_before_start(origin, proxy, start):
            state.update(origin=origin, proxy=proxy, start=start)
            original_wait_event(waiting, time.monotonic() + 8, "upstream start wait")
            require(origin.connections and origin.task.thread.is_alive() and not start.is_set(),
                    "upstream was not waiting before cancellation")
            os.kill(os.getpid(), signum)
            check_cancellation()
            raise AssertionError("cancellation signal was not delivered")

        previous = signal.signal(signum, handle)
        globals()["wait_event"] = observe_wait
        started = time.monotonic()
        try:
            try:
                reverse_backpressure(binary, threads, interrupt_before_start)
            except BaseException as error:
                require(error is cancellation, f"upstream cleanup masked cancellation: {error}")
            else:
                raise AssertionError("reverse backpressure was not cancelled")
            origin, proxy = state["origin"], state["proxy"]
            require(time.monotonic() - started < 6, "upstream cancellation cleanup took too long")
            require(not origin.task.thread.is_alive(), "upstream start waiter survived cancellation")
            require(proxy.closed and proxy.proc.returncode is not None and not group_exists(proxy.proc.pid),
                    "HAProxy survived reverse backpressure cancellation")
        finally:
            globals()["wait_event"] = original_wait_event
            signal.signal(signum, previous)
            if "start" in state:
                state["start"].set()
                state["origin"].task.thread.join(1)
            if "proxy" in state and state["proxy"].proc is not None:
                reap_test_child(state["proxy"].proc)


def frontend_port_collision(binary, threads):
    class ChildStopped(Exception):
        pass

    deadline = time.monotonic() + 15
    original_popen = subprocess.Popen
    competitor = None
    script = '''
import errno, socket, sys
port = int(sys.argv[1])
stolen = None
for command in sys.stdin:
    if command.strip() == "quit":
        break
    candidate = socket.socket()
    try:
        candidate.bind(("127.0.0.1", port))
        candidate.listen(1)
    except OSError as error:
        candidate.close()
        print("occupied" if error.errno == errno.EADDRINUSE else f"error:{error}", flush=True)
    else:
        stolen = candidate
        print("stolen", flush=True)
'''

    def probe():
        competitor.stdin.write("probe\n")
        competitor.stdin.flush()
        readable, _, _ = select.select([competitor.stdout], [], [], remaining(deadline))
        require(readable, "port contender did not respond")
        result = competitor.stdout.readline().strip()
        require(result == "occupied", f"frontend port contender reported {result!r}")

    def start_with_contender(*args, **kwargs):
        nonlocal competitor
        competitor = original_popen([sys.executable, "-u", "-c", script, str(proxy.port)],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, start_new_session=True)
        probe()  # The exact point where the old harness released its reservation.
        return original_popen(*args, **kwargs)

    with Origin(lambda origin: reply_to_recovery(origin, deadline), deadline) as origin:
        proxy = Proxy(binary, threads, origin.port)
        subprocess.Popen = start_with_contender
        try:
            try:
                with proxy:
                    subprocess.Popen = original_popen
                    probe()
                    exchange_after_failure(proxy, deadline)
                    origin.task.join(deadline)
                    probe()
                    require(proxy.proc.poll() is None, "HAProxy exited during port contention")
                    signal_group(proxy.proc.pid, signal.SIGKILL)
                    proxy.proc.wait(timeout=3)
                    probe()  # The parent still owns the port after the child exits.
                    try:
                        with proxy.connect(deadline):
                            raise AssertionError("connected after HAProxy exited")
                    except AssertionError as error:
                        require(str(error) == "HAProxy exited before accepting a connection", str(error))
                    raise ChildStopped()
            except ChildStopped:
                pass
            require(proxy.listener.fileno() == -1 and proxy.proc.returncode is not None,
                    "port contention cleanup left the listener or child open")
            require(not group_exists(proxy.proc.pid), "HAProxy group survived port contention")
        finally:
            subprocess.Popen = original_popen
            if competitor is not None:
                try:
                    competitor.communicate("quit\n", timeout=3)
                except subprocess.TimeoutExpired:
                    signal_group(competitor.pid, signal.SIGKILL)
                    competitor.communicate(timeout=3)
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
        "signals-during-cleanup": signals_during_cleanup,
        "signal-before-cleanup-guard": signal_before_cleanup_guard,
        "signal-during-worker-start": signal_during_worker_start,
        "signal-during-worker-join": signal_during_worker_join,
        "signal-during-handler-restore": signal_during_handler_restore,
        "ignored-or-blocked-signal-during-cleanup": ignored_or_blocked_signal_during_cleanup,
        "signal-during-guard-install": signal_during_guard_install,
        "reverse-backpressure-cancellation": reverse_backpressure_cancellation,
        "frontend-port-collision": frontend_port_collision,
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
