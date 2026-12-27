"""knot_names: the zone's file, byte for byte, and what its check accepts of a server and refuses."""
import contextlib
import hashlib
import io
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = Path(__file__).resolve().parents[3] / "launch"
if str(HERE) not in sys.path:
    sys.path.append(str(HERE))

import knot_names  # noqa: E402

ZONE = """$ORIGIN bench.test.
$TTL 300
@ SOA ns hostmaster 1 3600 600 86400 300
@ NS ns
ns A 192.0.2.53
h0 A 10.0.0.0
h1 A 10.0.0.1
h2 A 10.0.0.2
"""


class ZoneTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_its_text(self):
        path = knot_names.write(self.tmp, names=3)
        self.assertEqual((path, path.read_text()), (self.tmp / "bench.test.zone", ZONE))
        path = knot_names.write(self.tmp, names=3, zone="other.example.", pattern="key-{key}x.other.example.")
        self.assertEqual((path.name, path.read_text()), ("other.example.zone", ZONE.replace(
            "bench.test.", "other.example.").replace("h0 ", "key-0x ").replace("h1 ", "key-1x ").replace("h2 ", "key-2x ")))

    def test_the_loads_zone(self):
        # as its command writes it, twice the same: 1,000,000 names, unpadded, the address of each its key's
        for _ in range(2):
            found = subprocess.run([sys.executable, "-IB", str(HERE / "knot_names.py"), "write", str(self.tmp)],
                                   capture_output=True, text=True)
            self.assertEqual((found.returncode, found.stdout, found.stderr), (0, f"{self.tmp}/bench.test.zone\n", ""))
            data = (self.tmp / "bench.test.zone").read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(),
                             "ee8465eaad0f7ee3efc5e57a5946c9d34182e08154340edf93c5bd394a1d5c07")
        lines = data.decode().splitlines()
        self.assertEqual((len(lines), lines[:5], lines[5], lines[5 + 65536], lines[-1]), (
            1_000_005, ZONE.splitlines()[:5], "h0 A 10.0.0.0", "h65536 A 10.1.0.0", "h999999 A 10.15.66.63"))
        self.assertNotIn(b"*", data)
        self.assertEqual([path.name for path in self.tmp.iterdir()], ["bench.test.zone"])

    def test_what_makes_no_zone(self):
        for changes, message in ((dict(names=0), "0 names are not 1 to"), (dict(names=(1 << 24) + 1), "names are not 1 to"),
                                 (dict(zone="bench.test"), "not a name with its final dot"),
                                 (dict(pattern="h{key}.bench.example."), "is not one label with one {key} in bench.test."),
                                 (dict(pattern="h.bench.test."), "is not one label"),
                                 (dict(pattern="{key}h{key}.bench.test."), "is not one label"),
                                 (dict(pattern="*{key}.bench.test."), "is not one label"),
                                 (dict(pattern="h{key}.sub.bench.test."), "is not one label")):
            with self.subTest(changes=changes), self.assertRaisesRegex(knot_names.NamesError, message):
                knot_names.write(self.tmp, **changes)
        self.assertEqual(list(self.tmp.iterdir()), [])


def right(names):
    """What a server of the zone with <names> names answers: ({name: address}, the message to a query)."""
    addresses = {f"h{key}.bench.test.": knot_names.address(key) for key in range(names)}

    def answer(query):
        asked, labels = query[12:], []
        while asked[0]:
            labels.append(asked[1:1 + asked[0]].decode())
            asked = asked[1 + asked[0]:]
        found = addresses.get(".".join([*labels, ""]))
        if found is None:
            return query[:2] + struct.pack("!5H", 0x8403, 1, 0, 0, 0) + query[12:]
        return (query[:2] + struct.pack("!5H", 0x8400, 1, 1, 0, 0) + query[12:]
                + struct.pack("!3HIH", 0xC00C, 1, 1, 300, 4) + found)
    return addresses, answer


class Server(threading.Thread):
    """One connection served: each query answered with <answer>(query), None: closed instead. `asked`: the queries;
    `closed`: whether the client closed it in order."""

    def __init__(self, answer):
        super().__init__(daemon=True)
        self.answer, self.asked, self.closed = answer, [], False
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]

    def run(self):
        connection, _ = self.listener.accept()
        with self.listener, connection, connection.makefile("rb") as stream, contextlib.suppress(ConnectionError):
            while size := stream.read(2):
                self.asked.append(stream.read(int.from_bytes(size, "big")))
                message = self.answer(self.asked[-1])
                if message is None:
                    return
                connection.sendall(len(message).to_bytes(2, "big") + message)
            self.closed = True


class CheckTest(unittest.TestCase):
    def serve(self, answer):
        server = Server(answer)
        server.start()
        self.addCleanup(server.join)
        return server

    def test_every_name(self):
        # more than are in flight at once
        server = self.serve(right(3000)[1])
        count, mean = knot_names.check("127.0.0.1", server.port, names=3000, seconds=60)
        server.join()
        digits = sum(len(str(key)) for key in range(3000)) / 3000
        self.assertEqual((count, round(mean, 9), server.closed), (3000, round(48 + digits, 9), True))
        # as Xylem asks: no RD, no EDNS, the type A; then the two names outside
        names = [f"h{key}.bench.test." for key in (*range(3000), 3000, "00")]
        self.assertEqual([query[2:] for query in server.asked],
                         [struct.pack("!5H", 0, 1, 0, 0, 0) + knot_names.question(name) for name in names])
        self.assertEqual(knot_names.question("h0.bench.test."), b"\x02h0\x05bench\x04test\x00\x00\x01\x00\x01")

    def test_a_sample(self):
        server = self.serve(right(1000)[1])
        self.assertEqual(knot_names.check("127.0.0.1", server.port, names=1000, sample=20, seconds=60)[0], 22)
        server.join()
        first, last = (knot_names.question(f"h{key}.bench.test.") for key in (0, 999))
        self.assertEqual(([query[12:] for query in server.asked[:2]], len(server.asked)), ([first, last], 24))

    def test_what_it_refuses(self):
        addresses, answer = right(5)
        h3 = knot_names.question("h3.bench.test.")

        def instead(change, of=h3):
            return lambda query: change(answer(query)) if query[12:] == of else answer(query)

        extra = struct.pack("!3HIH", 0xC00C, 1, 1, 300, 4) + b"\x0a\0\0\x03"
        wildcard = lambda query: answer(query) if answer(query)[3] == 0 else (
            query[:2] + struct.pack("!5H", 0x8400, 1, 1, 0, 0) + query[12:] + extra)
        for name, change, message in (
                ("no record", instead(lambda m: m[:6] + b"\0\0" + m[8:-16]), "h3.bench.test.: not the address 10.0.0.3 alone "
                 "but RCODE 0, flags 0x8400, 0 answers, 0 authorities and 0 additional records: "),
                ("another address", instead(lambda m: m[:-1] + b"\x04"), "h3.bench.test.: not the address 10.0.0.3 alone"),
                ("two records", instead(lambda m: m[:6] + b"\0\2" + m[8:] + extra), "RCODE 0, flags 0x8400, 2 answers"),
                ("an authority", instead(lambda m: m[:8] + b"\0\1" + m[10:] + extra), "1 authorities"),
                ("NXDOMAIN", instead(lambda m: m[:3] + b"\3" + m[4:]), "RCODE 3, flags 0x8403"),
                ("not authoritative", instead(lambda m: m[:2] + b"\x80" + m[3:]), "flags 0x8000"),
                ("another question", instead(lambda m: m.replace(b"\2h3", b"\2h2")), "h3.bench.test.: not the address"),
                ("another ID", instead(lambda m: b"\1\0" + m[2:]), "an answer to query 256, which is not open"),
                ("a wildcard", wildcard, "h5.bench.test.: not NXDOMAIN but RCODE 0, flags 0x8400, 1 answers"),
                ("a short message", instead(lambda m: m[:7]), "h3.bench.test.: an answer of 7 bytes"),
                ("a close", lambda query: None if query[12:] == h3 else answer(query), "the server closed the connection")):
            with self.subTest(name), self.assertRaises(knot_names.NamesError) as raised:
                knot_names.check("127.0.0.1", self.serve(change).port, names=5, seconds=60)
            self.assertIn(message, str(raised.exception), name)

    def test_the_command(self):
        for answer, status in ((right(5)[1], 0), (lambda query: None, 1), (lambda query: b"", 1)):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(knot_names.main(["check", "127.0.0.1", str(self.serve(answer).port), "--names", "5"]), status)
            self.assertEqual((len(out.getvalue().splitlines()), len(err.getvalue().splitlines())), (1 - status, status))
        self.assertEqual(out.getvalue(), "")

    def test_a_silent_server(self):
        # the whole check has the time, not each answer
        with socket.create_server(("127.0.0.1", 0)) as listener, self.assertRaises(TimeoutError):
            knot_names.check("127.0.0.1", listener.getsockname()[1], names=5, seconds=0.2)


if __name__ == "__main__":
    unittest.main()
