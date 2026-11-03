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
    # Let an existing exception finish unwinding; the fixture guard replays
    # later signals after all registered resources have been cleaned up.
    if (guard is not None and not guard.protected and guard.pending and
            threading.current_thread() is threading.main_thread() and sys.exc_info()[0] is None):
        guard.deliver_pending()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class CaseDeadline:
    def __init__(self, seconds):
        self.seconds = seconds
        self.startup_deadline = time.monotonic() + 20
        self.started = None

    def start(self):
        if self.started is None:
            self.started = time.monotonic()

    def expires(self):
        return self.startup_deadline if self.started is None else self.started + self.seconds


def remaining(deadline):
    check_cancellation()
    if isinstance(deadline, CaseDeadline):
        deadline = deadline.expires()
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("case deadline expired")
    return left


def limited_deadline(deadline, seconds):
    return time.monotonic() + min(remaining(deadline), seconds)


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
    def __init__(self, name, function, start=True):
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
        if start:
            self.start()

    def start(self):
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


def join_writer(task, deadline, sock):
    error = sys.exc_info()[1]
    if error is not None:
        close_socket(sock)
    try:
        task.join(deadline)
    except BaseException as join_error:
        # Cancellation can arrive in join itself, before its caller has had
        # a chance to close the socket. Unblock and account for the writer.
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


class SocketGroup:
    def __init__(self, stop=None):
        self.lock = threading.Lock()
        self.stop = stop
        self.stopped = False
        self.connections = []

    def add(self, conn):
        with self.lock:
            if not self.stopped:
                self.connections.append(conn)
                return True
        conn.close()
        return False

    def close(self):
        with self.lock:
            self.stopped = True
            if self.stop is not None:
                self.stop.set()
            for conn in self.connections:
                close_socket(conn)


def close_socket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


class Origin:
    def __init__(self, handler, deadline, listener=None, receive_buffer=None):
        self.deadline = deadline
        self.listener = listener
        self.task = None
        self.stop = threading.Event()
        self.sockets = SocketGroup(self.stop)
        self.connections = self.sockets.connections
        self.guard, self.guard_owner = acquire_guard()
        self.guard.protected = True
        try:
            if self.listener is None:
                self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if receive_buffer is not None:
                self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
            if listener is None:
                self.listener.bind((HOST, 0))
                self.listener.listen(32)
            self.listener.setblocking(False)
            self.port = self.listener.getsockname()[1]

            def run():
                try:
                    handler(self)
                except BaseException:
                    self.sockets.close()
                    raise

            # Publish the handle before Thread.start can dispatch cancellation.
            self.task = Task("upstream", run, start=False)
            self.task.start()
            self.guard.finish_startup()
        except BaseException as exc:
            self.__exit__(type(exc), exc, exc.__traceback__)
            raise

    def accept(self):
        while True:
            ready(self.listener, self.deadline)
            try:
                conn, _ = self.listener.accept()
                break
            except BlockingIOError:
                continue
        try:
            conn.setblocking(False)
            if not self.sockets.add(conn):
                raise OSError(errno.EBADF, "upstream is stopping")
        except BaseException:
            conn.close()
            raise
        return conn

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        mask = self.guard.begin_cleanup()
        try:
            self.sockets.close()
            if self.listener is not None:
                self.listener.close()
            if self.task is not None and self.task.thread.ident is not None:
                try:
                    self.task.join(time.monotonic() + 5)
                except BaseException as error:
                    if exc_type is None or self.task.thread.is_alive():
                        raise
                    print(f"upstream cleanup: {error}", flush=True)
        finally:
            self.guard.end_cleanup(mask, self.guard_owner, exc)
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


class ManagedProcess:
    def __init__(self):
        self.proc = None
        self.closed = False

    def start(self, popen, *args, **kwargs):
        self.proc = popen(*args, **kwargs)
        return self.proc

    def close(self):
        proc = self.proc
        if proc is None or self.closed:
            return
        try:
            signal_group(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                signal_group(proc.pid, signal.SIGKILL)
                proc.wait(timeout=3)
            deadline = time.monotonic() + 3
            while group_exists(proc.pid) and time.monotonic() < deadline:
                signal_group(proc.pid, signal.SIGKILL)
                time.sleep(0.02)
            require(not group_exists(proc.pid), "competitor process group survived cleanup")
            self.closed = True
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except BrokenPipeError:
                        pass


class DeferredCancellation(InterruptedError):
    pass


class DeferredSignals:
    def __init__(self):
        self.handlers = {}
        self.pending = []
        self.previous_guard = None
        self.protected = True
        self.processes = []
        self.interruption = None

    def register_process(self, process):
        self.processes.append(process)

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
                # Unwind the fixtures before performing the default action.
                self.pending.insert(0, (signum, frame))
                raise DeferredCancellation("fixture was cancelled")
            try:
                handler(signum, frame)
            except BaseException as error:
                if self.interruption is None:
                    self.interruption = error
                raise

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
        # Every fixture resource is registered, so deferred signals can reach
        # their handlers: one that returns lets startup continue, and an
        # exception unwinds through the fixture's cleanup before propagating.
        self.protected = False
        check_cancellation()

    def begin_cleanup(self):
        self.protected = True
        return signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)

    def end_cleanup(self, mask, owner, exc):
        if not owner:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            return
        existing = exc if (exc is self.interruption or
                           isinstance(exc, (KeyboardInterrupt, InterruptedError)) and
                           not isinstance(exc, DeferredCancellation)) else None
        try:
            for process in reversed(self.processes):
                process.close()
        finally:
            interruption = self.restore(mask, existing)
        if interruption is not None and interruption is not existing:
            raise interruption.with_traceback(interruption.__traceback__)

    def restore(self, mask, interruption):
        global active_signal_guard
        active = CANCELLATION_SIGNALS - mask

        def drain():
            for signum in signal.sigpending() & active & self.handlers.keys():
                if signal.sigtimedwait({signum}, 0) is not None:
                    self.pending.append((signum, sys._getframe()))

        release_interruption = None
        try:
            drain()
            for sig, handler in self.handlers.items():
                signal.signal(sig, handler)
            # A signal may have arrived while handlers were being restored.
            drain()
        finally:
            active_signal_guard = self.previous_guard
            try:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            except BaseException as error:
                release_interruption = error

        for signum, frame in self.pending:
            handler = self.handlers[signum]
            if handler == signal.SIG_DFL:
                # The default action would terminate the process and so replace
                # an interruption that is already propagating.
                if interruption is None:
                    signal.raise_signal(signum)
            else:
                try:
                    handler(signum, frame)
                except BaseException as error:
                    if interruption is None:
                        interruption = error
        return interruption if interruption is not None else release_interruption


def acquire_guard():
    if active_signal_guard is not None:
        return active_signal_guard, False
    guard = DeferredSignals()
    guard.__enter__()
    return guard, True


class FixtureScope:
    def __enter__(self):
        self.guard, self.owner = acquire_guard()
        self.guard.protected = True
        return self.guard

    def __exit__(self, exc_type, exc, traceback):
        mask = self.guard.begin_cleanup()
        self.guard.end_cleanup(mask, self.owner, exc)
        return False


class Proxy:
    readiness_timeout = 12

    def __init__(self, binary, threads, upstream_port, mode="tcp", server_timeout="30s", small_buffers=False,
                 clock=None):
        self.binary = binary
        self.threads = threads
        self.upstream_port = upstream_port
        self.mode = mode
        self.server_timeout = server_timeout
        self.small_buffers = small_buffers
        self.clock = clock
        self.proc = None
        self.listener = None
        self.readiness_listener = None
        self.directory = None
        self.log = None
        self.closed = False
        self.guard = None
        self.guard_owner = False

    def __enter__(self):
        self.guard, self.guard_owner = acquire_guard()
        self.guard.protected = True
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
            self.readiness_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.readiness_listener.bind((HOST, 0))
            self.readiness_listener.listen(8)
            self.readiness_port = self.readiness_listener.getsockname()[1]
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
frontend readiness
    mode http
    bind fd@{self.readiness_listener.fileno()}
    http-request return status 200 content-type text/plain string stackbench-ready
backend upstream
    server origin {HOST}:{self.upstream_port}
""")
            # Defer cancellation until Popen has returned the child handle.
            self.proc = subprocess.Popen([self.binary, "-db", "-f", str(config)],
                                         stdout=self.log, stderr=subprocess.STDOUT,
                                         pass_fds=(self.listener.fileno(), self.readiness_listener.fileno()),
                                         start_new_session=True)
            self.guard.finish_startup()
            self.await_ready()
            if self.clock is not None:
                self.clock.start()
            return self
        except BaseException as exc:
            if not self.closed:
                self.__exit__(type(exc), exc, exc.__traceback__)
            raise

    def await_ready(self):
        deadline = time.monotonic() + self.readiness_timeout
        if self.clock is not None:
            # Preparation and launch are bounded by the case's startup deadline;
            # the readiness window then replaces it, so the upstream lasts
            # exactly as long as readiness is awaited.
            remaining(self.clock)
            self.clock.startup_deadline = deadline
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            probe.connect((HOST, self.readiness_port))
            probe.sendall(b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            probe.setblocking(False)
            response = bytearray()
            while b"\r\n\r\nstackbench-ready" not in response:
                require(self.proc.poll() is None, "HAProxy exited before readiness")
                readable, _, _ = select.select([probe], [], [], min(0.1, remaining(deadline)))
                if readable:
                    data = probe.recv(4096)
                    require(data, "HAProxy closed the readiness connection without a response")
                    response.extend(data)
                    require(len(response) <= 8192, "HAProxy readiness response was too large")
            require(response.startswith(b"HTTP/1.1 200 "), "unexpected HAProxy readiness response")

    def connect(self, deadline, receive_buffer=None):
        startup = limited_deadline(deadline, 8)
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
            except BaseException as exc:
                sock.close()
                if not isinstance(exc, OSError):
                    raise
                if not isinstance(exc, TimeoutError) and exc.errno not in (errno.ECONNREFUSED, errno.EINTR):
                    raise
                remaining(startup)
                time.sleep(min(0.02, remaining(startup)))

    def __exit__(self, exc_type, exc, traceback):
        mask = self.guard.begin_cleanup()
        try:
            return self._exit(exc_type, exc, traceback)
        finally:
            self.guard.end_cleanup(mask, self.guard_owner, exc)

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
                if self.readiness_listener is not None:
                    self.readiness_listener.close()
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
    deadline = CaseDeadline(35)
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
            join_writer(task, deadline, conn)

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, clock=deadline) as proxy:
        with proxy.connect(deadline) as client:
            def writer():
                send_bytes(client, request, deadline, fragments)
                client.shutdown(socket.SHUT_WR)

            task = Task("client writer", writer)
            try:
                require(receive_eof(client, len(response), deadline) == response, "client response bytes differ")
            finally:
                join_writer(task, deadline, client)
        origin.task.join(deadline)


def concurrent_clients(binary, threads):
    deadline = CaseDeadline(20)
    count = 8
    start = threading.Barrier(count)
    clients = SocketGroup()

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

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, clock=deadline) as proxy:
        def client_case(index):
            start.wait(timeout=remaining(deadline))
            with proxy.connect(deadline) as client:
                if not clients.add(client):
                    raise OSError(errno.EBADF, "clients are stopping")
                request = f"{index:08d}".encode()
                send_bytes(client, request, deadline)
                require(receive_exact(client, 14, deadline) == b"reply:" + request,
                        f"client {index} received wrong reply")

        tasks = []
        try:
            for i in range(count):
                task = Task(f"client {i}", lambda i=i: client_case(i), start=False)
                tasks.append(task)
                task.start()
            for task in tasks:
                task.join(deadline)
            origin.task.join(deadline)
        finally:
            error = sys.exc_info()[1]
            mask = origin.guard.begin_cleanup()
            try:
                if error is not None:
                    start.abort()
                    clients.close()
                # The traffic deadline may already have expired; teardown gets
                # its own bounded budget and accounts for every started worker.
                cleanup_deadline = time.monotonic() + 5
                for task in tasks:
                    if task.thread.ident is not None:
                        task.thread.join(max(0, cleanup_deadline - time.monotonic()))
                survivors = [task.name for task in tasks if task.thread.is_alive()]
                require(not survivors, f"client workers survived cleanup: {survivors}")
            finally:
                origin.guard.end_cleanup(mask, False, error)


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
    deadline = CaseDeadline(40)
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
            Proxy(binary, threads, origin.port, small_buffers=True, clock=deadline) as proxy:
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
    deadline = CaseDeadline(40)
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

    with Origin(upstream, deadline) as origin, \
            Proxy(binary, threads, origin.port, small_buffers=True, clock=deadline) as proxy:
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
    deadline = CaseDeadline(20)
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

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, clock=deadline) as proxy:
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
    deadline = CaseDeadline(20)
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

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, mode="http", clock=deadline) as proxy:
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
    deadline = CaseDeadline(15)
    with FixtureScope(), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))  # Bound but not listening: the kernel refuses the connection.
        with Proxy(binary, threads, listener.getsockname()[1], clock=deadline) as proxy:
            with proxy.connect(deadline) as client:
                send_bytes(client, b"refused", deadline)
                expect_closed(client, limited_deadline(deadline, 4))
            listener.listen(8)
            with Origin(lambda origin: reply_to_recovery(origin, deadline), deadline, listener) as origin:
                exchange_after_failure(proxy, deadline)
                origin.task.join(deadline)


def reset_upstream(binary, threads):
    deadline = CaseDeadline(15)

    def upstream(origin):
        conn = origin.accept()
        require(receive_exact(conn, 5, deadline) == b"reset", "reset request differs")
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()
        reply_to_recovery(origin, deadline)

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, clock=deadline) as proxy:
        with proxy.connect(deadline) as client:
            send_bytes(client, b"reset", deadline)
            expect_closed(client, limited_deadline(deadline, 4))
        exchange_after_failure(proxy, deadline)
        origin.task.join(deadline)


def reset_client(binary, threads):
    deadline = CaseDeadline(15)
    received = threading.Event()

    def upstream(origin):
        conn = origin.accept()
        require(receive_exact(conn, 5, deadline) == b"reset", "client reset request differs")
        received.set()
        expect_closed(conn, deadline)
        reply_to_recovery(origin, deadline)

    with Origin(upstream, deadline) as origin, Proxy(binary, threads, origin.port, clock=deadline) as proxy:
        with proxy.connect(deadline) as client:
            send_bytes(client, b"reset", deadline)
            wait_event(received, deadline, "request before client reset")
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        exchange_after_failure(proxy, deadline)
        origin.task.join(deadline)


def server_timeout(binary, threads):
    deadline = CaseDeadline(15)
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

    with Origin(upstream, deadline) as origin, \
            Proxy(binary, threads, origin.port, server_timeout="500ms", clock=deadline) as proxy:
        with proxy.connect(deadline) as client:
            start = time.monotonic()
            send_bytes(client, b"wait", deadline)
            wait_event(received, deadline, "request before timeout")
            expect_closed(client, limited_deadline(deadline, max(0, start + 4 - time.monotonic())))
            elapsed = time.monotonic() - start
            require(elapsed >= 0.2, f"connection closed prematurely after {elapsed:.3f}s")
        release.set()
        exchange_after_failure(proxy, deadline)
        origin.task.join(deadline)


def delayed_startup(binary, threads):
    original_popen = subprocess.Popen
    children = []

    def launch_delayed(args, **kwargs):
        wrapper = "import os, sys, time; time.sleep(5); os.execv(sys.argv[1], sys.argv[1:])"
        child = original_popen([sys.executable, "-c", wrapper, *args], **kwargs)
        children.append(child)
        return child

    subprocess.Popen = launch_delayed
    started = time.monotonic()
    try:
        server_timeout(binary, threads)
        elapsed = time.monotonic() - started
        require(len(children) == 1 and elapsed >= 5, "real HAProxy exec was not delayed")
        require(elapsed < 29, f"delayed startup and timeout took {elapsed:.3f}s")
        require(children[0].returncode is not None and not group_exists(children[0].pid),
                "delayed HAProxy survived cleanup")
    finally:
        subprocess.Popen = original_popen
        for child in children:
            reap_test_child(child)


def slow_launch_readiness(binary, threads):
    deadline = CaseDeadline(15)
    started = time.monotonic()
    budget = 2
    # Launch consumes most of a short startup budget, and real HAProxy
    # answers within its readiness window but after that budget.
    deadline.startup_deadline = started + budget
    original_popen = subprocess.Popen
    children = []

    def launch_slowly(args, **kwargs):
        time.sleep(max(0, started + budget - 0.5 - time.monotonic()))
        wrapper = "import os, sys, time; time.sleep(1); os.execv(sys.argv[1], sys.argv[1:])"
        child = original_popen([sys.executable, "-c", wrapper, *args], **kwargs)
        children.append(child)
        return child

    subprocess.Popen = launch_slowly
    try:
        with Origin(lambda origin: reply_to_recovery(origin, deadline), deadline) as origin, \
                Proxy(binary, threads, origin.port, clock=deadline) as proxy:
            subprocess.Popen = original_popen
            require(len(children) == 1 and time.monotonic() > started + budget,
                    "HAProxy answered within the consumed startup budget")
            require(origin.task.thread.is_alive(), "upstream expired before HAProxy was ready")
            exchange_after_failure(proxy, deadline)
            origin.task.join(deadline)
        require(children[0].returncode is not None and not group_exists(children[0].pid),
                "slowly launched HAProxy survived cleanup")
    finally:
        subprocess.Popen = original_popen
        for child in children:
            reap_test_child(child)


def readiness_timeout(binary, threads):
    original_popen = subprocess.Popen
    children = []

    def launch_stalled(args, **kwargs):
        child = original_popen([sys.executable, "-c", "import time; time.sleep(30)", *args], **kwargs)
        children.append(child)
        return child

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))
        proxy = Proxy(binary, threads, listener.getsockname()[1])
        proxy.readiness_timeout = 0.5
        subprocess.Popen = launch_stalled
        started = time.monotonic()
        try:
            try:
                with proxy:
                    raise AssertionError("stalled HAProxy reported readiness")
            except TimeoutError:
                pass
            else:
                raise AssertionError("stalled HAProxy did not time out")
            require(time.monotonic() - started < 8, "readiness timeout did not bound startup")
            require(len(children) == 1 and children[0].returncode is not None and
                    not group_exists(children[0].pid), "stalled child survived readiness timeout")
            require(proxy.closed and proxy.listener.fileno() == -1 and proxy.readiness_listener.fileno() == -1,
                    "readiness timeout left listeners open")
        finally:
            subprocess.Popen = original_popen
            for child in children:
                reap_test_child(child)


def cleanup_on_failure(binary, threads):
    class InjectedFailure(Exception):
        pass

    deadline = CaseDeadline(15)

    def waiting_upstream(origin):
        try:
            origin.accept()
        except (OSError, ValueError):
            require(origin.stop.is_set(), "accept failed before cleanup")

    try:
        with Origin(waiting_upstream, deadline) as origin:
            with Proxy(binary, threads, origin.port, clock=deadline) as proxy:
                raise InjectedFailure("exercise cleanup before a connection")
    except InjectedFailure:
        pass
    else:
        raise AssertionError("injected startup failure was not raised")
    require(not origin.task.thread.is_alive(), "upstream accept thread survived failure")
    require(proxy.proc.poll() is not None, "HAProxy child was not reaped on startup failure")
    require(not group_exists(proxy.proc.pid), "HAProxy process group survived startup failure")

    for failure in ("exception", "sigterm"):
        deadline = CaseDeadline(15)
        connected = threading.Event()

        def upstream(origin):
            conn = origin.accept()
            require(receive_exact(conn, 6, deadline) == b"active", "cleanup request differs")
            connected.set()
            expect_closed(conn, deadline)

        with Origin(upstream, deadline) as origin:
            try:
                with Proxy(binary, threads, origin.port, clock=deadline) as proxy:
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


def fixtures_closed(origin, proxy):
    return (origin.listener.fileno() == -1 and not origin.task.thread.is_alive() and
            all(conn.fileno() == -1 for conn in origin.connections) and proxy.closed and
            proxy.listener.fileno() == -1 and proxy.readiness_listener.fileno() == -1 and
            proxy.proc.returncode is not None and not group_exists(proxy.proc.pid))


class SignalPair:
    def __init__(self, first, second, cleanup_check, interruption_type=InjectedCancellation):
        self.first = first
        self.second = second
        self.cleanup_check = cleanup_check
        self.calls = []
        self.cleaned = False
        self.interruption = interruption_type("first interruption")

        def handle(signum, frame):
            self.calls.append(signum)
            if signum == self.first:
                raise self.interruption
            if signum == self.second:
                self.cleaned = self.cleanup_check()
            raise InjectedCancellation("later interruption")

        self.handler = handle

    def __enter__(self):
        self.mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        self.previous = {sig: signal.signal(sig, self.handler) for sig in CANCELLATION_SIGNALS}
        return self

    def first_signal(self):
        os.kill(os.getpid(), self.first)
        check_cancellation()
        raise AssertionError("first interruption was not delivered")

    def second_signal(self):
        os.kill(os.getpid(), self.second)
        require(self.calls == [self.first], "later signal escaped during teardown")

    def verify(self, error):
        require(error is self.interruption, "cleanup replaced the first interruption")
        require(self.calls == [self.first, self.second] and self.cleaned,
                "later signal was not replayed after fixture cleanup")
        require(all(signal.getsignal(sig) is self.handler for sig in CANCELLATION_SIGNALS),
                "cleanup did not restore handlers")
        require(signal.pthread_sigmask(signal.SIG_BLOCK, set()) == self.mask,
                "cleanup did not restore the mask")

    def __exit__(self, exc_type, exc, traceback):
        for sig, handler in self.previous.items():
            signal.signal(sig, handler)
        return False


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


def startup_handler(proxy, signum, calls):
    # A deferred startup signal reaches its handler once the child has been
    # registered; the proxy is cleaned up while the exception propagates.
    def handle(received, frame):
        calls.append(received)
        require(received == signum, f"expected signal {signum}, received {received}")
        require(proxy.proc is not None and proxy.proc.returncode is None,
                "signal delivered before the HAProxy child was registered")
        raise InjectedCancellation(f"received signal {received}")

    return handle


def proxy_released(proxy):
    return (proxy.closed and proxy.log.closed and not os.path.exists(proxy.directory.name) and
            proxy.listener.fileno() == -1 and proxy.readiness_listener.fileno() == -1 and
            proxy.proc.returncode is not None and not group_exists(proxy.proc.pid))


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
            require(not calls, "signal handler ran before the HAProxy child was registered")

        def popen_and_interrupt(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            children.append(child)
            require(child.poll() is None, "HAProxy exited before spawn interruption")
            if not during_finish:
                inject()
            return child

        def handle(received, frame):
            require(len(children) == 1, "signal arrived before the HAProxy child was created")
            startup_handler(proxy, signum, calls)(received, frame)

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
            require(proxy.proc is children[0] and proxy_released(proxy),
                    "startup cancellation left proxy resources open")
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
            deadline = CaseDeadline(15)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind((HOST, 0))
                listener.listen(1)
                proxy = Proxy(binary, threads, listener.getsockname()[1], clock=deadline)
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
        deadline = CaseDeadline(15)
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
            try:
                with Origin(upstream, deadline) as origin:
                    proxy = Proxy(binary, threads, origin.port, clock=deadline)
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
            deadline = CaseDeadline(15)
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
                try:
                    with Origin(upstream, deadline) as origin:
                        proxy = Proxy(binary, threads, origin.port, clock=deadline)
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
        deadline = CaseDeadline(15)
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
                                             not group_exists(proxy.proc.pid) and
                                             not origin.task.thread.is_alive() and origin.listener.fileno() == -1)
            require(state["queued_after_cleanup"], "queued handler ran before fixture cleanup")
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
            try:
                with Origin(upstream, deadline) as origin:
                    proxy = Proxy(binary, threads, origin.port, clock=deadline)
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
                            task = Task("starting worker", worker_done.set, start=False)
                            task.start()
                            require(first_sent.is_set() and paused.is_set(), "worker did not pause during startup")
                            check_cancellation()
                            raise AssertionError("startup cancellation was not delivered")
                    finally:
                        release.set()
                        for candidate in (task, driver, helper):
                            if candidate is not None:
                                candidate.join(deadline)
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


def signal_during_origin_start(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        deadline = CaseDeadline(15)
        entered = threading.Event()
        state = {}
        calls = []
        original_init = Origin.__init__
        original_start = Task.start
        original_ready = ready
        initial_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        cancellation = InjectedCancellation("origin startup cancelled")

        def upstream(origin):
            try:
                origin.accept()
            except (OSError, ValueError):
                require(origin.stop.is_set(), "upstream accept failed before cleanup")

        def observe_ready(sock, ready_deadline, write=False):
            if sock is state["origin"].listener and threading.current_thread().name == "upstream":
                entered.set()
            return original_ready(sock, ready_deadline, write)

        def observe_init(origin, *args, **kwargs):
            state["origin"] = origin
            return original_init(origin, *args, **kwargs)

        def interrupt_start(task):
            original_start(task)
            if task.name == "upstream":
                require(entered.wait(5), "upstream did not start")
                origin = state["origin"]
                require(origin.task is task and task.thread.is_alive() and origin.listener.fileno() != -1,
                        "origin worker or listener was not registered before cancellation")
                os.kill(os.getpid(), signum)
                require(not calls and any(sig == signum for sig, _ in origin.guard.pending),
                        "origin startup signal was not deferred")

        def handle(received, frame):
            origin = state["origin"]
            calls.append(received)
            require(received == signum and origin.listener.fileno() != -1 and
                    origin.task.thread.is_alive(), "startup signal preceded origin registration")
            raise cancellation

        previous = signal.signal(signum, handle)
        Origin.__init__ = observe_init
        Task.start = interrupt_start
        globals()["ready"] = observe_ready
        try:
            try:
                with Origin(upstream, deadline):
                    raise AssertionError("origin startup was not cancelled")
            except InjectedCancellation as error:
                require(error is cancellation, "origin startup lost its cancellation")
            else:
                raise AssertionError("origin startup did not deliver cancellation")
            origin = state["origin"]
            require(origin.listener.fileno() == -1 and not origin.task.thread.is_alive(),
                    "origin startup cancellation left the upstream open")
            require(calls == [signum], "origin startup signal was not replayed once")
            require(signal.getsignal(signum) is handle, "origin startup did not restore the handler")
            require(signal.pthread_sigmask(signal.SIG_BLOCK, set()) == initial_mask,
                    "origin startup did not restore the mask")
        finally:
            Origin.__init__ = original_init
            Task.start = original_start
            globals()["ready"] = original_ready
            signal.signal(signum, previous)
            if "origin" in state and state["origin"].task is not None:
                state["origin"].listener.close()
                state["origin"].task.thread.join(5)


def returning_handler_during_startup(binary, threads):
    for signum in (signal.SIGINT, signal.SIGTERM):
        deadline = CaseDeadline(15)
        state = {}
        calls = []
        children = []
        proxy = None
        original_start = Task.start
        original_popen = subprocess.Popen
        initial_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())

        def handle(received, frame):
            # Record the signal and return: startup must not be cancelled.
            require(received == signum, "unexpected startup signal")
            if not calls:
                require(state["upstream"].thread.is_alive(), "origin signal preceded upstream registration")
            else:
                require(proxy.proc is children[0] and proxy.proc.returncode is None,
                        "HAProxy signal preceded child registration")
            calls.append(received)

        def interrupt_start(task):
            original_start(task)
            if task.name == "upstream":
                state["upstream"] = task
                os.kill(os.getpid(), signum)
                require(not calls, "origin startup signal was not deferred")

        def popen_and_interrupt(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            children.append(child)
            os.kill(os.getpid(), signum)
            require(len(calls) == 1, "HAProxy startup signal was not deferred")
            return child

        previous = signal.signal(signum, handle)
        Task.start = interrupt_start
        subprocess.Popen = popen_and_interrupt
        try:
            with Origin(lambda origin: reply_to_recovery(origin, deadline), deadline) as origin:
                Task.start = original_start
                require(calls == [signum], "origin startup signal was not handled once")
                proxy = Proxy(binary, threads, origin.port, clock=deadline)
                with proxy:
                    subprocess.Popen = original_popen
                    require(calls == [signum, signum], "HAProxy startup signal was not handled once")
                    exchange_after_failure(proxy, deadline)
                    origin.task.join(deadline)
            require(len(children) == 1 and proxy_released(proxy) and not origin.task.thread.is_alive(),
                    "fixtures were not released after returning startup handlers")
            require(signal.getsignal(signum) is handle and
                    signal.pthread_sigmask(signal.SIG_BLOCK, set()) == initial_mask,
                    "startup did not restore signal state")
        finally:
            Task.start = original_start
            subprocess.Popen = original_popen
            signal.signal(signum, previous)
            for child in children:
                reap_test_child(child)


def signal_during_origin_cleanup(binary, threads):
    for first_signal, second_signal, interruption_type in (
            (signal.SIGINT, signal.SIGTERM, InjectedCancellation),
            (signal.SIGTERM, signal.SIGINT, InjectedCancellation),
            (signal.SIGINT, signal.SIGTERM, RuntimeError),
            (signal.SIGTERM, signal.SIGINT, RuntimeError)):
        deadline = CaseDeadline(15)
        accepted = threading.Event()
        origin = None
        proxy = None
        injected = False

        def upstream(fixture):
            fixture.accept()
            accepted.set()
            fixture.stop.wait(10)

        with SignalPair(first_signal, second_signal, lambda: fixtures_closed(origin, proxy),
                        interruption_type) as signals:
            try:
                try:
                    with Origin(upstream, deadline) as origin:
                        with Proxy(binary, threads, origin.port, clock=deadline) as proxy:
                            with proxy.connect(deadline):
                                wait_event(accepted, deadline, "upstream before cancellation")
                            original_join = origin.task.join

                            def join_and_signal(join_deadline):
                                nonlocal injected
                                require(proxy.closed and proxy.proc.returncode is not None and origin.stop.is_set(),
                                        "upstream teardown began before proxy cleanup")
                                injected = True
                                signals.second_signal()
                                return original_join(join_deadline)

                            origin.task.join = join_and_signal
                            signals.first_signal()
                except BaseException as error:
                    signals.verify(error)
                else:
                    raise AssertionError("upstream teardown did not interrupt")
                require(injected, "upstream teardown signal was not injected")
            finally:
                if proxy is not None and proxy.proc is not None:
                    reap_test_child(proxy.proc)


def default_signal_child(binary, threads, first, later):
    # Runs in its own interpreter, so a default action cannot end the runner.
    first = None if first == "none" else signal.Signals[first]
    later = signal.Signals[later]
    interruption = InterruptedError("first interruption")
    deadline = CaseDeadline(15)
    accepted = threading.Event()
    injected = False
    origin = proxy = None

    def interrupt(signum, frame):
        raise interruption

    def upstream(fixture):
        fixture.accept()
        accepted.set()
        fixture.stop.wait(10)

    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(later, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, CANCELLATION_SIGNALS)
    try:
        with Origin(upstream, deadline) as origin:
            with Proxy(binary, int(threads), origin.port, clock=deadline) as proxy:
                print(f"haproxy {proxy.proc.pid}", flush=True)
                with proxy.connect(deadline):
                    wait_event(accepted, deadline, "upstream before signals")
                original_join = origin.task.join

                def join_and_signal(join_deadline):
                    nonlocal injected
                    injected = True
                    os.kill(os.getpid(), later)
                    return original_join(join_deadline)

                origin.task.join = join_and_signal
                if first is not None:
                    os.kill(os.getpid(), first)
                    check_cancellation()
                    raise AssertionError("first interruption was not delivered")
    except (KeyboardInterrupt, InterruptedError) as error:
        require(first is not None, f"unexpected interruption {error!r}")
        require(error is interruption if first == signal.SIGTERM else isinstance(error, KeyboardInterrupt),
                f"{later.name} replaced the first interruption with {error!r}")
        require(injected and fixtures_closed(origin, proxy), "fixtures were not cleaned up")
        require(signal.getsignal(later) == signal.SIG_DFL and later not in signal.sigpending() and
                not CANCELLATION_SIGNALS & signal.pthread_sigmask(signal.SIG_BLOCK, set()),
                "signal state was not restored")
        print(f"preserved {type(error).__name__}", flush=True)
        return
    print(f"{later.name} default action did not run", flush=True)


def default_signal_after_interruption(binary, threads):
    script = ("import importlib.machinery, importlib.util, sys\n"
              "loader = importlib.machinery.SourceFileLoader('haproxy_baseline', sys.argv[1])\n"
              "harness = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))\n"
              "loader.exec_module(harness)\n"
              "harness.default_signal_child(*sys.argv[2:])\n")
    for first, later, expected in (("SIGINT", "SIGTERM", "preserved KeyboardInterrupt"),
                                   ("SIGTERM", "SIGINT", "preserved InterruptedError"),
                                   ("none", "SIGTERM", None)):
        child = ManagedProcess()
        try:
            child.start(subprocess.Popen, [sys.executable, "-I", "-c", script, os.path.abspath(__file__),
                                           binary, str(threads), first, later],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
            output = child.proc.communicate(timeout=20)[0]
        finally:
            child.close()
        lines = output.splitlines()
        groups = [int(line.split()[1]) for line in lines if line.startswith("haproxy ")]
        survivors = [pid for pid in groups if group_exists(pid)]
        for pid in survivors:
            signal_group(pid, signal.SIGKILL)
        scenario = f"first={first} later={later}"
        status = child.proc.returncode
        require(len(groups) == 1 and not survivors, f"{scenario}: HAProxy was not released:\n{output}")
        if expected is None:
            require(status == -signal.Signals[later],
                    f"{scenario}: exit status {status} instead of the default action:\n{output}")
        else:
            require(status == 0 and lines[-1:] == [expected], f"{scenario}: exit status {status}:\n{output}")


def signal_during_refusal_cleanup(binary, threads):
    for first_signal, second_signal in ((signal.SIGINT, signal.SIGTERM), (signal.SIGTERM, signal.SIGINT)):
        state = {}
        original_bind = socket.socket.bind
        original_close = socket.socket.close
        original_enter = Proxy.__enter__
        original_expect_closed = expect_closed

        def cleaned():
            proxy = state["proxy"]
            return (state["listener"].fileno() == -1 and proxy.closed and
                    proxy.proc.returncode is not None and not group_exists(proxy.proc.pid) and
                    proxy.listener.fileno() == -1 and proxy.readiness_listener.fileno() == -1)

        with SignalPair(first_signal, second_signal, cleaned) as signals:
            def capture_listener(sock, address):
                result = original_bind(sock, address)
                if "listener" not in state:
                    state["listener"] = sock
                return result

            def capture_proxy(proxy):
                result = original_enter(proxy)
                state["proxy"] = proxy
                return result

            def interrupt_after_refusal(sock, deadline):
                original_expect_closed(sock, deadline)
                state["interrupted"] = True
                signals.first_signal()

            def interrupt_close(sock):
                if (sock is state.get("listener") and state.get("interrupted") and
                        not state.get("injected")):
                    state["injected"] = True
                    require(state["proxy"].closed and sock.fileno() != -1,
                            "refusal listener was not open after proxy cleanup")
                    signals.second_signal()
                return original_close(sock)

            socket.socket.bind = capture_listener
            socket.socket.close = interrupt_close
            Proxy.__enter__ = capture_proxy
            globals()["expect_closed"] = interrupt_after_refusal
            try:
                try:
                    refused_upstream(binary, threads)
                except BaseException as error:
                    signals.verify(error)
                else:
                    raise AssertionError("refusal cleanup did not interrupt")
                require(state.get("injected") and cleaned(), "refusal cleanup left resources open")
            finally:
                socket.socket.bind = original_bind
                socket.socket.close = original_close
                Proxy.__enter__ = original_enter
                globals()["expect_closed"] = original_expect_closed
                if "listener" in state:
                    original_close(state["listener"])
                if "proxy" in state and state["proxy"].proc is not None:
                    reap_test_child(state["proxy"].proc)


def signal_during_expired_clients_cleanup(binary, threads):
    for first_signal, second_signal in ((signal.SIGINT, signal.SIGTERM), (signal.SIGTERM, signal.SIGINT)):
        state = {"workers": [], "sockets": [], "releases": {}}
        registered = threading.Event()
        lock = threading.Lock()
        original_add = SocketGroup.add
        original_close = SocketGroup.close
        original_join = Task.join
        original_thread_join = threading.Thread.join
        original_origin_init = Origin.__init__
        original_origin_exit = Origin.__exit__
        original_proxy_enter = Proxy.__enter__

        def cleaned():
            return (fixtures_closed(state["origin"], state["proxy"]) and
                    all(not worker.is_alive() for worker in state["workers"]) and
                    all(sock.fileno() == -1 for sock in state["sockets"]))

        def release_all():
            with lock:
                for event in state["releases"].values():
                    event.set()

        with SignalPair(first_signal, second_signal, cleaned) as signals:
            def capture_origin(origin, *args, **kwargs):
                state["origin"] = origin
                return original_origin_init(origin, *args, **kwargs)

            def capture_proxy(proxy):
                result = original_proxy_enter(proxy)
                state["proxy"] = proxy
                return result

            def pause_client(group, conn):
                result = original_add(group, conn)
                if threading.current_thread().name.startswith("client "):
                    require(result, "client socket was not registered")
                    worker = threading.current_thread()
                    release = threading.Event()
                    with lock:
                        state["group"] = group
                        state["workers"].append(worker)
                        state["sockets"].append(conn)
                        state["releases"][worker] = release
                        if len(state["workers"]) == 8:
                            registered.set()
                    require(release.wait(10), "client worker was not released")
                return result

            def interrupt_join(task, deadline):
                if task.name == "client 0" and not state.get("interrupted"):
                    require(registered.wait(8), "client workers did not all register their sockets")
                    deadline.started = time.monotonic() - deadline.seconds - 1
                    state["interrupted"] = True
                    signals.first_signal()
                return original_join(task, deadline)

            def interrupt_close(group):
                original_close(group)
                if group is state.get("group") and not state.get("injected"):
                    state["injected"] = True
                    require(all(worker.is_alive() for worker in state["workers"]) and
                            all(sock.fileno() == -1 for sock in state["sockets"]),
                            "client sockets were not closed while their workers were paused")
                    signals.second_signal()

            def release_on_bounded_join(worker, timeout=None):
                # Each paused worker can finish only when teardown gives it a
                # positive join budget, so skipping any join is observable.
                event = state["releases"].get(worker)
                if state.get("injected") and event is not None and timeout is not None and timeout > 0:
                    event.set()
                return original_thread_join(worker, timeout)

            def release_after_origin(origin, *args):
                try:
                    return original_origin_exit(origin, *args)
                finally:
                    release_all()

            SocketGroup.add = pause_client
            SocketGroup.close = interrupt_close
            Task.join = interrupt_join
            threading.Thread.join = release_on_bounded_join
            Origin.__init__ = capture_origin
            Origin.__exit__ = release_after_origin
            Proxy.__enter__ = capture_proxy
            try:
                try:
                    concurrent_clients(binary, threads)
                except BaseException as error:
                    signals.verify(error)
                else:
                    raise AssertionError("expired client cleanup did not interrupt")
                require(state.get("interrupted") and state.get("injected") and cleaned(),
                        "expired client cleanup left resources open")
            finally:
                release_all()
                SocketGroup.add = original_add
                SocketGroup.close = original_close
                Task.join = original_join
                threading.Thread.join = original_thread_join
                Origin.__init__ = original_origin_init
                Origin.__exit__ = original_origin_exit
                Proxy.__enter__ = original_proxy_enter
                for worker in state["workers"]:
                    original_thread_join(worker, 5)
                if "proxy" in state and state["proxy"].proc is not None:
                    reap_test_child(state["proxy"].proc)


def accept_during_origin_stop(binary, threads):
    deadline = CaseDeadline(15)
    deadline.start()
    accepted = threading.Event()
    release = threading.Event()
    state = {}
    original_add = SocketGroup.add
    original_close = SocketGroup.close

    def upstream(origin):
        try:
            origin.accept()
            raise AssertionError("accepted socket escaped a stopped origin")
        except OSError:
            require(origin.stop.is_set(), "accept failed before origin stopped")

    def pause_registration(group, conn):
        if group is state["origin"].sockets:
            state["connection"] = conn
            accepted.set()
            require(release.wait(5), "accepted socket was not released")
        return original_add(group, conn)

    def stop_and_release(group):
        original_close(group)
        if state.get("origin") is not None and group is state["origin"].sockets:
            release.set()

    SocketGroup.add = pause_registration
    SocketGroup.close = stop_and_release
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            with Origin(upstream, deadline) as origin:
                state["origin"] = origin
                client.connect((HOST, origin.port))
                wait_event(accepted, deadline, "accepted socket before stop")
                require(state["connection"].fileno() != -1 and origin.task.thread.is_alive(),
                        "accept did not pause with a live socket")
            require(state["connection"].fileno() == -1 and not origin.task.thread.is_alive(),
                    "accepted socket or worker survived stop")
            client.setblocking(False)
            expect_closed(client, limited_deadline(deadline, 2))
    finally:
        release.set()
        SocketGroup.add = original_add
        SocketGroup.close = original_close


def blocked_writer_cancellation(binary, threads):
    for during_join in (False, True):
        deadline = CaseDeadline(15)
        deadline.start()
        blocked = threading.Event()
        calls = []
        cancellation = InjectedCancellation("blocked writer cancelled")
        task = None
        initial_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())

        def handle(signum, frame):
            calls.append(signum)
            raise cancellation

        def interrupt():
            os.kill(os.getpid(), signal.SIGINT)
            check_cancellation()
            raise AssertionError("writer cancellation was not delivered")

        previous = signal.signal(signal.SIGINT, handle)
        started = time.monotonic()
        try:
            try:
                with Origin(lambda origin: origin.stop.wait(10), deadline) as origin:
                    sender, peer = socket.socketpair()
                    with sender, peer:
                        sender.setblocking(False)
                        sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)

                        def writer():
                            send_until_blocked(sender, b"x" * (4 * 1024 * 1024), deadline)
                            blocked.set()
                            send_bytes(sender, b"x", deadline)

                        task = Task("blocked writer", writer)
                        try:
                            wait_event(blocked, deadline, "blocked writer")
                            if during_join:
                                original_join = task.join
                                injected = False

                                def join_and_interrupt(join_deadline):
                                    nonlocal injected
                                    if not injected:
                                        injected = True
                                        interrupt()
                                    return original_join(join_deadline)

                                task.join = join_and_interrupt
                            else:
                                interrupt()
                        finally:
                            join_writer(task, deadline, sender)
            except InjectedCancellation as error:
                require(error is cancellation, "writer cleanup replaced the interruption")
            else:
                raise AssertionError("blocked writer was not cancelled")
            require(calls == [signal.SIGINT] and not task.thread.is_alive(), "blocked writer survived cancellation")
            require(time.monotonic() - started < 5, "blocked writer cleanup took too long")
            require(not origin.task.thread.is_alive(), "origin survived blocked writer cancellation")
            require(signal.getsignal(signal.SIGINT) is handle and
                    signal.pthread_sigmask(signal.SIG_BLOCK, set()) == initial_mask,
                    "writer cancellation did not restore signal state")
        finally:
            signal.signal(signal.SIGINT, previous)
            if task is not None:
                task.thread.join(5)


def signal_during_worker_join(binary, threads):
    for first_signal, second_signal in ((signal.SIGINT, signal.SIGTERM), (signal.SIGTERM, signal.SIGINT)):
        deadline = CaseDeadline(15)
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
                                        proxy.proc.returncode is not None and not group_exists(proxy.proc.pid) and
                                        not origin.task.thread.is_alive() and origin.listener.fileno() == -1)
            require(second_after_cleanup[-1], "second cancellation was delivered before cleanup")
            raise InjectedCancellation("cancellation during worker join")

        previous = {sig: signal.signal(sig, handle) for sig in CANCELLATION_SIGNALS}
        try:
            try:
                with Origin(upstream, deadline) as origin:
                    proxy = Proxy(binary, threads, origin.port, clock=deadline)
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
        calls = []
        injected = False
        original_signal = signal.signal

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            proxy = Proxy(binary, threads, listener.getsockname()[1])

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


def ignored_or_blocked_signal_during_cleanup(binary, threads):
    signum = signal.SIGINT
    for disposition in ("ignored", "blocked"):
        deadline = CaseDeadline(15)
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
                proxy = Proxy(binary, threads, origin.port, clock=deadline)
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
        calls = []
        injected = False
        original_signal = signal.signal

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            proxy = Proxy(binary, threads, listener.getsockname()[1])

            def handle(received, frame):
                startup_handler(proxy, signum, calls)(received, frame)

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
                require(proxy_released(proxy), "guard installation cancellation left proxy resources open")
                require(signal.getsignal(signum) is handle, "installation did not restore the handler")
            finally:
                signal.signal = original_signal
                original_signal(signum, previous)
                if proxy.proc is not None:
                    reap_test_child(proxy.proc)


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
            state["started"] = time.monotonic()
            os.kill(os.getpid(), signum)
            check_cancellation()
            raise AssertionError("cancellation signal was not delivered")

        previous = signal.signal(signum, handle)
        globals()["wait_event"] = observe_wait
        try:
            try:
                reverse_backpressure(binary, threads, interrupt_before_start)
            except BaseException as error:
                require(error is cancellation, f"upstream cleanup masked cancellation: {error}")
            else:
                raise AssertionError("reverse backpressure was not cancelled")
            origin, proxy = state["origin"], state["proxy"]
            require(time.monotonic() - state["started"] < 6, "upstream cancellation cleanup took too long")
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


def frontend_port_collision(binary, threads, before_shutdown=None):
    class ChildStopped(Exception):
        pass

    deadline = CaseDeadline(15)
    original_popen = subprocess.Popen
    competitor = ManagedProcess()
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
        competitor.proc.stdin.write("probe\n")
        competitor.proc.stdin.flush()
        readable, _, _ = select.select([competitor.proc.stdout], [], [], remaining(deadline))
        require(readable, "port contender did not respond")
        result = competitor.proc.stdout.readline().strip()
        require(result == "occupied", f"frontend port contender reported {result!r}")

    def start_with_contender(*args, **kwargs):
        proxy.guard.register_process(competitor)
        competitor.start(original_popen, [sys.executable, "-u", "-c", script, str(proxy.port)],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, start_new_session=True)
        probe()  # The exact point where the old harness released its reservation.
        return original_popen(*args, **kwargs)

    with Origin(lambda origin: reply_to_recovery(origin, deadline), deadline) as origin:
        proxy = Proxy(binary, threads, origin.port, clock=deadline)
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
                    if before_shutdown is not None:
                        before_shutdown(origin, proxy, competitor.proc)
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
            if competitor.proc is not None:
                try:
                    competitor.proc.communicate("quit\n", timeout=3)
                except subprocess.TimeoutExpired:
                    pass
                finally:
                    competitor.close()
            if proxy.proc is not None:
                reap_test_child(proxy.proc)


def competitor_communicate_failure(binary, threads):
    class InjectedFailure(Exception):
        pass

    state = {}
    failure = InjectedFailure("competitor communicate failed")

    def fail_communicate(origin, proxy, competitor):
        state.update(origin=origin, proxy=proxy, competitor=competitor)

        def fail(*args, **kwargs):
            raise failure

        competitor.communicate = fail

    try:
        try:
            frontend_port_collision(binary, threads, fail_communicate)
        except InjectedFailure as error:
            require(error is failure, "competitor cleanup replaced the communicate failure")
        else:
            raise AssertionError("competitor communicate failure was not delivered")
        competitor = state["competitor"]
        require(fixtures_closed(state["origin"], state["proxy"]) and competitor.returncode is not None and
                not group_exists(competitor.pid) and competitor.stdin.closed and competitor.stdout.closed,
                "communicate failure left fixture resources open")
    finally:
        if "competitor" in state:
            reap_test_child(state["competitor"])
        if "proxy" in state and state["proxy"].proc is not None:
            reap_test_child(state["proxy"].proc)


def signal_during_competitor_cleanup(binary, threads):
    for first_signal, second_signal in ((signal.SIGINT, signal.SIGTERM), (signal.SIGTERM, signal.SIGINT)):
        state = {}

        def cleaned():
            origin, proxy, competitor = state["origin"], state["proxy"], state["competitor"]
            return (fixtures_closed(origin, proxy) and competitor.returncode is not None and
                    not group_exists(competitor.pid) and competitor.stdin.closed and competitor.stdout.closed)

        with SignalPair(first_signal, second_signal, cleaned) as signals:
            def interrupt_competitor(origin, proxy, competitor):
                state.update(origin=origin, proxy=proxy, competitor=competitor)
                original_communicate = competitor.communicate

                def communicate_and_signal(*args, **kwargs):
                    state["injected"] = True
                    signals.second_signal()
                    return original_communicate(*args, **kwargs)

                competitor.communicate = communicate_and_signal
                signals.first_signal()

            try:
                try:
                    frontend_port_collision(binary, threads, interrupt_competitor)
                except InjectedCancellation as error:
                    signals.verify(error)
                else:
                    raise AssertionError("competitor cleanup did not interrupt")
                require(state.get("injected"), "competitor cleanup signal was not injected")
            finally:
                if "competitor" in state:
                    reap_test_child(state["competitor"])
                if "proxy" in state and state["proxy"].proc is not None:
                    reap_test_child(state["proxy"].proc)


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
        "delayed-startup": delayed_startup,
        "slow-launch-readiness": slow_launch_readiness,
        "readiness-timeout": readiness_timeout,
        "cleanup-on-failure": cleanup_on_failure,
        "signal-during-spawn": signal_during_spawn,
        "signal-during-cleanup": signal_during_cleanup,
        "signals-during-cleanup": signals_during_cleanup,
        "signal-before-cleanup-guard": signal_before_cleanup_guard,
        "signal-during-worker-start": signal_during_worker_start,
        "signal-during-origin-start": signal_during_origin_start,
        "returning-handler-during-startup": returning_handler_during_startup,
        "signal-during-origin-cleanup": signal_during_origin_cleanup,
        "default-signal-after-interruption": default_signal_after_interruption,
        "signal-during-refusal-cleanup": signal_during_refusal_cleanup,
        "signal-during-expired-clients-cleanup": signal_during_expired_clients_cleanup,
        "accept-during-origin-stop": accept_during_origin_stop,
        "blocked-writer-cancellation": blocked_writer_cancellation,
        "signal-during-worker-join": signal_during_worker_join,
        "signal-during-handler-restore": signal_during_handler_restore,
        "ignored-or-blocked-signal-during-cleanup": ignored_or_blocked_signal_during_cleanup,
        "signal-during-guard-install": signal_during_guard_install,
        "reverse-backpressure-cancellation": reverse_backpressure_cancellation,
        "frontend-port-collision": frontend_port_collision,
        "competitor-communicate-failure": competitor_communicate_failure,
        "signal-during-competitor-cleanup": signal_during_competitor_cleanup,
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
