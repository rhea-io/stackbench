"""The Linux socket-mux mtd under pipelined requests, one owner on loopback: answers to requests that arrive
together leave together, as upstream's, and none is kept while its client waits for it: a request split over
two packets behind whole ones, the end of the client's stream, an invalid request, answers past mtd's output
buffer, clients that close with requests open, reset an idle connection or stop reading, more ready connections
than one wait returns, and mtd's stop under load.

Runs in the plugin's sandbox test (tests.benchmarks.masstree.selftest), which sets MASSTREE_VARIANT; skipped
elsewhere.
"""
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

import masstree_client as client

VARIANT = os.environ.get("MASSTREE_VARIANT")
# Seconds to wait for an answer: one that mtd keeps never comes.
TIMEOUT = 10
# struct tcp_info's tcpi_data_segs_in (linux/tcp.h): the segments with data this side received.
DATA_SEGS_IN = 152


def key(i):
    return b"key:%d" % i


def value(i, length=64):
    seed = b"value-%d:" % i
    return (seed * (length // len(seed) + 1))[:length]


def get(seq, i):
    return client.pack([seq, client.GET, key(i)])


@unittest.skipUnless(VARIANT, "needs MASSTREE_VARIANT (the plugin's sandbox test)")
class PipelineTest(unittest.TestCase):
    KEYS = 100

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        with open(self.tmp / "log", "wb") as log:
            self.server = subprocess.Popen([f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", f"--port={self.port}"],
                                           stdout=log, stderr=log, cwd=self.tmp)
        self.addCleanup(self.kill)
        deadline = time.monotonic() + 60
        while True:
            try:
                first = self.connect()
                break
            except OSError:
                self.assertIsNone(self.server.poll(), "mtd exited before serving")
                self.assertLess(time.monotonic(), deadline, "mtd did not answer in 60 s")
                time.sleep(0.05)
        first.call([[client.REPLACE, key(i), value(i)] for i in range(self.KEYS)])
        first.close()

    def kill(self):
        if self.server.poll() is None:
            self.server.kill()
        self.server.wait()

    def connect(self, rcvbuf=None):
        c = client.Connection("127.0.0.1", self.port, TIMEOUT)
        if rcvbuf:
            c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.addCleanup(c.close)
        return c

    def check(self, c, seqs, length=64):
        for seq in seqs:
            self.assertEqual(c.receive(), [seq, client.GET + 1, value(seq % self.KEYS, length)], f"answer {seq}")

    def check_end(self, c):
        self.assertEqual((c.buffer, c.sock.recv(1)), (b"", b""))

    def stop(self):
        self.server.send_signal(signal.SIGINT)
        self.assertEqual(self.server.wait(30), 0, (self.tmp / "log").read_text(errors="replace")[-2000:])

    def test_answers_to_requests_read_together_leave_together(self):
        c = self.connect()
        for depth, most in ((1, 1), (8, 1), (64, 1), (1000, 4)):
            with self.subTest(depth=depth):
                before = self.data_segments(c)
                c.sock.sendall(b"".join(get(seq, seq % self.KEYS) for seq in range(depth)))
                self.check(c, range(depth))
                self.assertLessEqual(self.data_segments(c) - before, most)
        self.stop()

    @staticmethod
    def data_segments(c):
        info = c.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
        return struct.unpack_from("I", info, DATA_SEGS_IN)[0]

    def test_a_split_request_holds_back_no_answer_before_it(self):
        c = self.connect()
        whole = b"".join(get(seq, seq % self.KEYS) for seq in range(50))
        last = get(50, 50)
        for cut in range(1, len(last)):
            c.sock.sendall(whole + last[:cut])
            self.check(c, range(50))
            c.sock.sendall(last[cut:])
            self.check(c, [50])
        self.stop()

    def test_the_end_of_the_stream_comes_after_every_answer(self):
        for tail in (b"", get(500, 0)[:-1]):
            c = self.connect()
            c.sock.sendall(b"".join(get(seq, seq % self.KEYS) for seq in range(500)) + tail)
            c.sock.shutdown(socket.SHUT_WR)
            self.check(c, range(500))
            self.check_end(c)
        self.stop()

    def test_requests_that_arrive_with_the_handshake(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=TIMEOUT)
        self.addCleanup(sock.close)
        sock.sendall(client.pack([0, client.HANDSHAKE, {"core": -1, "maxkeylen": 255}]) +
                     b"".join(get(seq, seq) for seq in range(20)))
        received, answers, i = b"", [], 0
        while len(answers) < 21:
            try:
                answer, i = client.unpack(received, i)
                answers.append(answer)
            except client.Incomplete:
                data = sock.recv(1 << 16)
                self.assertTrue(data, f"the stream ended after {len(answers)} answers")
                received += data
        self.assertEqual(answers[0][:3], [0, client.HANDSHAKE + 1, True])
        self.assertEqual(answers[1:], [[seq, client.GET + 1, value(seq)] for seq in range(20)])
        self.stop()

    def test_an_invalid_request_comes_after_every_answer(self):
        # A command mtd doesn't have is answered [seq, -1]; what is no request isn't answered. Both close.
        for tail, answers in ((client.pack([40, 99]), [[40, -1]]), (client.pack(7), [])):
            c = self.connect()
            c.sock.sendall(b"".join(get(seq, seq % self.KEYS) for seq in range(40)) + tail)
            self.check(c, range(40))
            for answer in answers:
                self.assertEqual(c.receive(), answer)
            self.check_end(c)
        self.stop()

    def test_answers_past_the_output_buffer(self):
        # 20 KiB at first, doubled whenever kept answers fill it: up to 60000 bytes each, 40 together.
        c = self.connect()
        for length in (900, 20000, 60000):
            c.call([[client.REPLACE, key(i), value(i, length)] for i in range(self.KEYS)])
            for _ in range(3):
                c.sock.sendall(b"".join(get(seq, seq) for seq in range(40)))
                self.check(c, range(40), length)
        self.stop()

    def test_clients_that_close_with_requests_open(self):
        stays = self.connect()
        burst = b"".join(get(seq, seq % self.KEYS) for seq in range(1000))
        for k in range(300):
            c = self.connect()
            c.sock.sendall(burst)
            if k % 3 == 1:
                c.sock.recv(100)
            elif k % 3 == 2:
                c.sock.shutdown(socket.SHUT_WR)
            c.close()
        stays.sock.sendall(burst)
        self.check(stays, range(1000))
        self.stop()

    def test_a_connection_the_client_resets_while_idle_is_closed(self):
        # Idle since the handshake, idle after an answer, and with a request of which mtd has read a part.
        stays = self.connect()
        for name, request in (("handshake", b""), ("answer", get(0, 0)), ("part", get(0, 0) + get(1, 1)[:-1])):
            with self.subTest(idle_after=name):
                before = self.sockets()
                connections = [self.connect() for _ in range(20)]
                for c in connections:
                    c.sock.sendall(request)
                    self.check(c, range(1 if request else 0))
                self.assertEqual(self.sockets(), before + 20)
                for c in connections:
                    c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    c.sock.close()
                deadline = time.monotonic() + TIMEOUT
                while self.sockets() > before and time.monotonic() < deadline:
                    time.sleep(0.01)
                left, busy = self.sockets() - before, self.busiest_thread()
                self.assertEqual(left, 0, f"mtd keeps {left} of 20 reset connections open and its busiest thread "
                                          f"uses {busy:.0%} of a CPU")
                self.assertLess(busy, 0.1, "mtd closed the reset connections, but a thread still uses its CPU")
        stays.sock.sendall(get(0, 0))
        self.check(stays, [0])
        self.stop()

    def sockets(self):
        """How many sockets mtd has open."""
        count, directory = 0, f"/proc/{self.server.pid}/fd"
        for fd in os.listdir(directory):
            try:
                count += os.readlink(f"{directory}/{fd}").startswith("socket:")
            except FileNotFoundError:
                pass
        return count

    def busiest_thread(self, seconds=1):
        """The share of a CPU that mtd's busiest thread, its worker, uses over `seconds`."""
        def ticks():
            used = {}
            for task in Path(f"/proc/{self.server.pid}/task").iterdir():
                fields = (task / "stat").read_text().rsplit(")", 1)[1].split()
                used[task.name] = int(fields[11]) + int(fields[12])
            return used

        start, first = time.monotonic(), ticks()
        time.sleep(seconds)
        last, elapsed = ticks(), time.monotonic() - start
        return max(last[task] - first.get(task, 0) for task in last) / os.sysconf("SC_CLK_TCK") / elapsed

    def test_a_client_that_stops_reading_gets_every_answer_later(self):
        c = self.connect()
        c.call([[client.REPLACE, key(i), value(i, 8000)] for i in range(self.KEYS)])
        count = 3000  # 24 MB of answers: past both sides' buffers
        c.sock.sendall(b"".join(get(seq, seq % self.KEYS) for seq in range(count)))
        time.sleep(1)
        received, i = bytearray(), 0
        for seq in range(count):
            while True:
                try:
                    answer, i = client.unpack(received, i)
                    break
                except client.Incomplete:
                    data = c.sock.recv(1 << 20)
                    self.assertTrue(data, f"the stream ended before answer {seq}")
                    received += data
            self.assertEqual(answer, [seq, client.GET + 1, value(seq % self.KEYS, 8000)], f"answer {seq}")
        self.assertEqual(i, len(received))
        self.stop()

    def test_every_ready_connection_gets_its_turn(self):
        # The 256 connections of the workload, all ready at once: three waits of at most 100 events. The first 100
        # stay ready, each with more requests than mtd's 20 KiB input buffer takes. The first one writes how many
        # turns it has had, and each of the last 156 reads that in its only request.
        connections = [self.connect() for _ in range(256)]
        busy, waiting, count = connections[1:100], connections[100:], 2000
        burst = b"".join(get(seq, seq % self.KEYS) for seq in range(count))
        self.assertGreater(len(burst), 20 << 10)
        os.kill(self.server.pid, signal.SIGSTOP)
        connections[0].sock.sendall(b"".join(client.pack([seq, client.REPLACE, b"turns", b"%d" % (seq + 1)])
                                             for seq in range(count)))
        for c in busy:
            c.sock.sendall(burst)
        for c in waiting:
            c.sock.sendall(client.pack([0, client.GET, b"turns"]))
        os.kill(self.server.pid, signal.SIGCONT)
        self.assertEqual([int(c.receive()[2]) for c in waiting], [2] * 100 + [3] * 56)
        # the same requests on each of them, so the same answers
        streams = []
        for c in busy:
            c.sock.shutdown(socket.SHUT_WR)
            streams.append(b"".join(iter(lambda: c.sock.recv(1 << 20), b"")))
        self.assertEqual(len(set(streams)), 1)
        busy[0].buffer = streams[0]
        self.check(busy[0], range(count))
        self.stop()

    def test_the_stop_while_a_client_does_not_read(self):
        c = self.connect(rcvbuf=4096)
        c.call([[client.REPLACE, key(i), value(i, 8000)] for i in range(self.KEYS)])
        c.sock.sendall(b"".join(get(seq, seq % self.KEYS) for seq in range(3000)))
        time.sleep(0.5)
        self.stop()

    def test_the_stop_under_load(self):
        connections = [self.connect() for _ in range(16)]
        burst = b"".join(get(seq, seq % self.KEYS) for seq in range(1000))
        received = [b""] * len(connections)
        started = threading.Event()

        def drive():
            by_fd = {c.sock.fileno(): k for k, c in enumerate(connections)}
            for c in connections:
                c.sock.sendall(burst)
            asked, live = [1] * len(connections), set(by_fd)
            while live:
                for fd in select.select(list(live), [], [], TIMEOUT)[0]:
                    k = by_fd[fd]
                    try:
                        data = connections[k].sock.recv(1 << 20)
                        received[k] += data
                        # Another burst for each one answered: 1,000 to 2,000 requests stay open.
                        while data and len(received[k]) > (asked[k] - 1) * size:
                            connections[k].sock.sendall(burst)
                            asked[k] += 1
                    except (ConnectionError, BrokenPipeError):
                        data = b""
                    if not data:
                        live.discard(fd)
                if min(asked) > 20:
                    started.set()

        size = sum(len(client.pack([seq, client.GET + 1, value(seq % self.KEYS)])) for seq in range(1000))
        thread = threading.Thread(target=drive, daemon=True)
        thread.start()
        self.assertTrue(started.wait(60))
        self.stop()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        # What arrived is a right beginning of the answers, up to the reset that ends the connection.
        for k, data in enumerate(received):
            i = 0
            for n in range(data.count(b"value-")):
                try:
                    answer, i = client.unpack(data, i)
                except client.Incomplete:
                    break
                seq = n % 1000
                self.assertEqual(answer, [seq, client.GET + 1, value(seq % self.KEYS)], f"connection {k}, answer {n}")


if __name__ == "__main__":
    unittest.main()
