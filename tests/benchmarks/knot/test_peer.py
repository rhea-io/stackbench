"""The client's connections and capacity probe (knot_peer), at a fake socket boundary with a
fake clock. Moved from benchmarks/knot/tests/mlx5_selftest.py (CapacityTests, ClientPortTests).
knotd's capacity probe (ThrottleTests) against a loopback server that throttles as knotd does."""
from contextlib import ExitStack, contextmanager
import select
import socket
import struct
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import knot_peer as peer

SERVER, CLIENT, PORT = "198.18.0.1", "198.18.0.2", 5353


class CapacityTests(unittest.TestCase):
    @contextmanager
    def boundary(self, outcomes, *, connect_seconds=0.001, receive_error=None, data=b""):
        now, sockets, deadlines = [0.0], [], []

        class Socket:
            def __init__(self, closes_at):
                self.closes_at, self.closes, self.timeout = closes_at, 0, None
                sockets.append(self)

            def getsockname(self):
                return CLIENT, 32768

            def settimeout(self, timeout):
                self.timeout = timeout

            def recv(self, count):
                self_test.assertEqual(count, 1)
                if self.closes_at > now[0]:
                    now[0] += self.timeout
                    raise TimeoutError("unexpected receive timeout")
                if receive_error is not None:
                    raise receive_error
                return data

            def close(self):
                self.closes += 1

        self_test = self
        outcomes = iter(outcomes)

        def create(address, timeout):
            self.assertEqual(address, (SERVER, PORT))
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 0.4 - now[0])
            deadlines.append(now[0] + timeout)
            now[0] += connect_seconds
            outcome = next(outcomes)
            if isinstance(outcome, BaseException):
                # open_connection closes its socket when connect fails.
                Socket(float("inf")).close()
                raise outcome
            return Socket(outcome)

        def poll(pending, write, exceptional, timeout):
            self.assertGreaterEqual(timeout, 0)
            next_close = min(s.closes_at for s in pending)
            now[0] = min(now[0] + timeout, max(now[0], next_close))
            return [s for s in pending if s.closes_at <= now[0]], [], []

        with patch.object(peer.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(peer.time, "sleep", side_effect=lambda s: now.__setitem__(0, now[0] + s)), \
             patch.object(peer, "open_connection", side_effect=create), \
             patch.object(peer.select, "select", side_effect=poll):
            yield lambda end: peer.connect_peer(SERVER, PORT, end, CLIENT), sockets, now, deadlines

    def reset(self):
        return ConnectionResetError(peer.errno.ECONNRESET, "rejected during connect")

    def test_handshake_established_and_mixed_rejections_have_exact_counts(self):
        for workers in (1, 2):
            for resets in (0, 4, 8):
                with self.subTest(workers=workers, resets=resets):
                    outcomes = [0.72] * (16 * workers) + [0.08] * (8 - resets) + [self.reset() for _ in range(resets)]
                    with self.boundary(outcomes) as (connect, sockets, now, deadlines):
                        result = peer.capacity_phase(connect, workers)
                        self.assertEqual(result, dict(attempts=16 * workers + 8,
                                                      established=16 * workers + 8 - resets, handshake_resets=resets,
                                                      established_rejections=8 - resets, rejections=8,
                                                      admitted=16 * workers, expired=16 * workers))
                        self.assertEqual(now[0], 0.72)
                        self.assertTrue(all(abs(d - 0.4) < 1e-9 for d in deadlines))
                        self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_established_reset_is_counted_as_a_rejection(self):
        with self.boundary([0.72] * 16 + [0.08] * 8, receive_error=self.reset()) as (connect, sockets, _, _):
            result = peer.capacity_phase(connect, 1)
            self.assertEqual(result["handshake_resets"], 0)
            self.assertEqual(result["established_rejections"], 8)
            self.assertEqual(result["admitted"], 16)
            self.assertEqual(result["expired"], 16)
            self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_no_enforcement_or_only_idle_closures_cannot_pass(self):
        for closes_at in (0.7, float("inf")):
            with self.subTest(closes_at=closes_at), self.boundary([closes_at] * 24) as (connect, sockets, now, _):
                with self.assertRaisesRegex(AssertionError, "cap failed before idle expiry"):
                    peer.capacity_phase(connect, 1)
                self.assertLess(now[0], 0.7)
                self.assertEqual(len(sockets), 24)
                self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_late_connect_reset_and_no_retained_clients_fail(self):
        for outcomes, seconds, message in (([0.72] * 15 + [self.reset()] * 9, 0.025, "connection deadline"),
                                           ([self.reset()] * 24, 0.001, "retained no clients")):
            with self.subTest(message=message), \
                 self.boundary(outcomes, connect_seconds=seconds) as (connect, sockets, _, _):
                with self.assertRaisesRegex(AssertionError, message):
                    peer.capacity_phase(connect, 1)
                self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_unexpected_connect_errors_propagate_and_close_earlier_sockets(self):
        for error in (TimeoutError("connect timed out"),
                      OSError(peer.errno.ECONNREFUSED, "refused"),
                      OSError(peer.errno.ENETUNREACH, "unreachable")):
            with self.subTest(error=error), self.boundary([0.72, 0.72, error]) as (connect, sockets, _, _):
                with self.assertRaises(type(error)) as raised:
                    peer.capacity_phase(connect, 1)
                self.assertIs(raised.exception, error)
                self.assertEqual(len(sockets), 3)
                self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_unexpected_receive_failure_or_data_is_not_rejection(self):
        for error, data in ((TimeoutError("receive timed out"), b""),
                            (OSError(peer.errno.EIO, "transport failed"), b""), (None, b"x")):
            with self.subTest(error=error, data=data), \
                 self.boundary([0.72] * 16 + [0.08] * 8, receive_error=error, data=data) as (connect, sockets, _, _):
                with self.assertRaises(type(error) if error else AssertionError):
                    peer.capacity_phase(connect, 1)
                self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_retained_clients_must_expire_with_one_absolute_deadline(self):
        with self.boundary([float("inf")] * 16 + [self.reset()] * 8) as (connect, sockets, now, _):
            with self.assertRaisesRegex(AssertionError, "retained clients did not expire"):
                peer.capacity_phase(connect, 1)
            self.assertAlmostEqual(now[0], peer.CAPACITY_SECONDS + peer.EXPIRY_SECONDS)
            self.assertTrue(all(s.closes == 1 for s in sockets))


class Throttling(threading.Thread):
    """A loopback server that admits `cap` clients at a time as knotd does: it accepts while it holds fewer
    (the excess waits in its backlog), answers each client's one query (its ID plus `id_offset`, QR set) and
    closes it `close_after` seconds after accepting it (None: never)."""

    def __init__(self, cap, close_after, id_offset=0):
        super().__init__(daemon=True)
        self.listener = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.port = self.listener.getsockname()[1]
        self.cap, self.close_after, self.id_offset = cap, close_after, id_offset
        self.clients, self.stopped = {}, threading.Event()

    def run(self):
        while not self.stopped.is_set():
            watched = list(self.clients) + ([self.listener] if len(self.clients) < self.cap else [])
            readable, _, _ = select.select(watched, [], [], 0.01)
            for sock in readable:
                if sock is self.listener:
                    client, _ = sock.accept()
                    self.clients[client] = time.monotonic()
                    continue
                try:
                    data = sock.recv(512)
                    if len(data) >= 4:
                        ident = (struct.unpack("!H", data[2:4])[0] + self.id_offset) % 65536
                        sock.sendall(struct.pack("!HHHHHHH", 12, ident, 0x8000, 0, 0, 0, 0))
                        continue
                except OSError:  # the client reset it
                    pass
                sock.close()
                del self.clients[sock]
            for sock, accepted in list(self.clients.items()):
                if self.close_after is not None and time.monotonic() - accepted >= self.close_after:
                    sock.close()
                    del self.clients[sock]

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stopped.set()
        self.join()
        for sock in [self.listener, *self.clients]:
            sock.close()


class ThrottleTests(unittest.TestCase):
    def request(self, ident):
        return struct.pack("!HHHHHHH", 12, ident, 0x0100, 1, 0, 0, 0)

    def throttle(self, server, workers=1, expiry=3):
        return peer.throttle_phase("127.0.0.1", server.port, "127.0.0.1", workers, self.request, expiry)

    def test_a_throttling_server_admits_its_cap_and_expires_them(self):
        for workers in (1, 2):
            with self.subTest(workers=workers), Throttling(16 * workers, close_after=1.0) as server:
                self.assertEqual(self.throttle(server, workers),
                                 dict(attempts=16 * workers + 8, established=16 * workers + 8,
                                      admitted=16 * workers, throttled=8, expired=16 * workers))

    def test_no_cap_or_clients_closed_unanswered_cannot_pass(self):
        for cap, close_after, message in ((1000, 1.0, "cap failed before idle expiry"),
                                          (16, 0.0, "closed before idle expiry")):
            with self.subTest(cap=cap, close_after=close_after), Throttling(cap, close_after) as server, \
                 self.assertRaisesRegex(AssertionError, message):
                self.throttle(server)

    def test_admitted_clients_must_expire(self):
        with Throttling(16, close_after=None) as server, \
             self.assertRaisesRegex(AssertionError, "retained clients did not expire"):
            self.throttle(server, expiry=0.3)

    def test_a_reply_to_another_query_or_a_source_of_another_address_fails(self):
        with Throttling(16, close_after=1.0, id_offset=1) as server, \
             self.assertRaisesRegex(AssertionError, "another query's reply"):
            self.throttle(server)
        with Throttling(16, close_after=1.0) as server, \
             self.assertRaisesRegex(AssertionError, "did not use the second VF"):
            peer.throttle_phase("127.0.0.1", server.port, "127.0.0.2", 1, self.request, 3)


class ClientPortTests(unittest.TestCase):
    def clock(self, stack):
        now = [0.0]
        stack.enter_context(patch.object(peer.time, "monotonic", side_effect=lambda: now[0]))
        sleep = stack.enter_context(patch.object(peer.time, "sleep",
                                                 side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)))
        return now, sleep

    def test_temporary_port_exhaustion_waits_then_returns_normal_socket(self):
        sock = MagicMock()
        sock.getsockname.return_value = (CLIENT, 32768)
        exhausted = OSError(peer.errno.EADDRNOTAVAIL, "ephemeral ports in TIME_WAIT")
        with ExitStack() as stack:
            now, sleep = self.clock(stack)
            create = stack.enter_context(patch.object(peer, "open_connection",
                                                      side_effect=[exhausted, exhausted, sock]))
            self.assertIs(peer.connect_peer(SERVER, PORT, deadline=61, source=CLIENT), sock)
            self.assertEqual(create.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
            self.assertEqual(now[0], 0.5)
        sock.close.assert_not_called()
        sock.shutdown.assert_not_called()
        sock.setsockopt.assert_not_called()

    def test_port_wait_is_bounded_by_churn_deadline(self):
        with ExitStack() as stack:
            now, _ = self.clock(stack)
            create = stack.enter_context(patch.object(peer, "open_connection",
                                                      side_effect=OSError(peer.errno.EADDRNOTAVAIL, "no ports")))
            with self.assertRaisesRegex(AssertionError, "churn deadline waiting for client port"):
                peer.connect_peer(SERVER, PORT, deadline=1, source=CLIENT)
            self.assertEqual(now[0], 1)
            self.assertEqual(create.call_count, 4)
            self.assertTrue(all(0 < call.kwargs["timeout"] <= 1 for call in create.call_args_list))

    def test_protocol_and_non_port_failures_are_not_retried(self):
        for code, deadline in [(peer.errno.ECONNREFUSED, 61),
                               (peer.errno.ECONNRESET, None),
                               (peer.errno.ECONNRESET, 61),
                               (peer.errno.EADDRNOTAVAIL, None)]:
            with self.subTest(code=code, deadline=deadline), \
                 patch.object(peer, "open_connection", side_effect=OSError(code, "failed")) as create, \
                 patch.object(peer.time, "monotonic", return_value=0), \
                 patch.object(peer.time, "sleep") as sleep:
                with self.assertRaises(OSError):
                    peer.connect_peer(SERVER, PORT, deadline, CLIENT)
                create.assert_called_once()
                sleep.assert_not_called()

    def test_a_timed_out_connect_names_its_local_port_and_closes(self):
        sock = MagicMock()
        sock.connect.side_effect = TimeoutError("timed out")
        sock.getsockname.return_value = (CLIENT, 40123)
        with patch.object(peer.socket, "socket", return_value=sock) as create, \
             patch.object(peer.sys, "stderr") as stderr:
            with self.assertRaises(TimeoutError):
                peer.open_connection((SERVER, PORT), timeout=3)
        create.assert_called_once_with(peer.socket.AF_INET, peer.socket.SOCK_STREAM)
        sock.settimeout.assert_called_once_with(3)
        sock.connect.assert_called_once_with((SERVER, PORT))
        sock.close.assert_called_once()
        written = "".join(call.args[0] for call in stderr.write.call_args_list)
        self.assertIn(f"connect from {CLIENT}:40123 to {SERVER}:{PORT} timed out after 3 s", written)

    def test_other_connect_failures_close_without_a_note(self):
        sock = MagicMock()
        sock.connect.side_effect = ConnectionRefusedError(peer.errno.ECONNREFUSED, "refused")
        with patch.object(peer.socket, "socket", return_value=sock), \
             patch.object(peer.sys, "stderr") as stderr:
            with self.assertRaises(ConnectionRefusedError):
                peer.open_connection((SERVER, PORT), timeout=3)
        sock.close.assert_called_once()
        sock.getsockname.assert_not_called()
        stderr.write.assert_not_called()

    def test_a_connected_socket_is_returned_open(self):
        sock = MagicMock()
        with patch.object(peer.socket, "socket", return_value=sock):
            self.assertIs(peer.open_connection((SERVER, PORT), timeout=3), sock)
        sock.close.assert_not_called()

    def test_a_connection_from_another_address_is_closed_and_refused(self):
        sock = MagicMock()
        sock.getsockname.return_value = ("10.0.0.9", 32768)
        with patch.object(peer, "open_connection", return_value=sock):
            with self.assertRaisesRegex(AssertionError, "did not use the second VF"):
                peer.connect_peer(SERVER, PORT, source=CLIENT)
        sock.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
