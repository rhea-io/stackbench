#!/usr/bin/env python3
"""Finite real-Knot TCP checks; dnspython independently parses/validates DNS."""
import concurrent.futures
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid

import dns.edns
import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdatatype
import dns.tsigkeyring
from evalsync.manager import ExperimentManager
from evalsync.proto.sync_pb2 import ServiceState

program = None
fixtures = None
IDLE = 0.7  # --idle-ms
# The server sweeps deadlines every 2 s (KB_SWEEP_MS); the rest is for a busy host.
CLOSE = IDLE + 2 + 3


def require(value, message):
    if not value:
        raise AssertionError(message)


def query(name="www.example.test.", kind="A", ident=1234, edns=False):
    message = dns.message.make_query(name, kind, use_edns=edns)
    message.id = ident
    return message.to_wire()


def frame(wire):
    return struct.pack("!H", len(wire)) + wire


def exact(sock, count):
    result = b""
    while len(result) < count:
        data = sock.recv(count - len(result))
        require(data, "unexpected EOF")
        result += data
    return result


def answer(sock, ident=1234, expected="192.0.2.80", rcode=0, aa=True):
    size = struct.unpack("!H", exact(sock, 2))[0]
    message = dns.message.from_wire(exact(sock, size))
    require(message.id == ident, "wrong query ID")
    require(message.flags & dns.flags.QR, "QR missing")
    require(bool(message.flags & dns.flags.AA) == aa, "wrong AA")
    require(message.rcode() == rcode, f"wrong rcode: {message}")
    if expected is not None:
        require(any(rr.to_text() == expected for rrset in message.answer for rr in rrset),
                f"answer missing {expected}: {message}")
    return message


def closed(sock, seconds=3):
    sock.settimeout(seconds)
    try:
        require(sock.recv(1) == b"", "connection unexpectedly remained open")
    except ConnectionResetError:
        pass


def reserve():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def connect(port):
    return socket.create_connection(("127.0.0.1", port), timeout=3)


def server_tcp_handles(pid, port):
    # Kernel state may retain queued FIN/data after close; verify the application
    # released its actual descriptors even while the peer refuses to drain.
    inodes = set()
    for line in Path(f"/proc/{pid}/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if int(fields[1].split(":")[1], 16) == port:
            inodes.add("socket:[" + fields[9] + "]")
    handles = 0
    for descriptor in Path(f"/proc/{pid}/fd").iterdir():
        try:
            handles += os.readlink(descriptor) in inodes
        except FileNotFoundError:
            pass
    return handles


def run_case(tmp, config, workers):
    port = reserve()
    experiment = "knot-" + uuid.uuid4().hex
    manager = ExperimentManager(experiment, 1)
    env = {k: v for k, v in os.environ.items() if not k.startswith("EVALSYNC_")}
    env.update(EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID="knot")
    log = (tmp / f"linux-{workers}.log").open("w+")
    proc = subprocess.Popen([program, "--config", str(config), "--port", str(port),
                             "--workers", str(workers), "--idle-ms", str(int(IDLE * 1000)),
                             "--max-clients", "16"], env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        manager.wait_for_all_measuring(timeout=10)
        require(manager.all_workers_entered_measurement(), "measurement not started")
        require(proc.poll() is None, "server exited during startup")
        # The manager's first READY is sent only after every network owner registered.
        with connect(port) as sock:
            sock.sendall(frame(query()))
            answer(sock)
        for ident in range(10):
            with connect(port) as sock:
                sock.sendall(frame(query(ident=ident)))
                answer(sock, ident)
        with connect(port) as sock:
            for ident in range(30):
                sock.sendall(frame(query(ident=ident)))
                answer(sock, ident)
            sock.sendall(b"".join(frame(query(ident=i)) for i in range(40)))
            for ident in range(40):
                answer(sock, ident)
        with connect(port) as sock:
            wire = frame(query(ident=93))
            for byte in wire:
                sock.sendall(bytes([byte]))
                time.sleep(0.001)
            answer(sock, 93)
        # Length and body apart, then two queries in one segment and a third cut anywhere.
        with connect(port) as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            wire = [frame(query(ident=ident)) for ident in range(4)]
            sock.sendall(wire[0][:2])
            time.sleep(0.05)
            sock.sendall(wire[0][2:])
            answer(sock, 0)
            sock.sendall(wire[1] + wire[2])
            answer(sock, 1)
            answer(sock, 2)
            for cut in range(1, len(wire[3])):
                sock.sendall(wire[1] + wire[3][:cut])
                answer(sock, 1)
                sock.sendall(wire[3][cut:])
                answer(sock, 3)
        # Two answers in a row don't wait for the client's delayed ACK, 40 ms or more (TCP_NODELAY).
        with connect(port) as sock:
            rounds = []
            for _ in range(15):
                start = time.monotonic()
                sock.sendall(frame(query(ident=1)) + frame(query(ident=2)))
                answer(sock, 1)
                answer(sock, 2)
                rounds.append(time.monotonic() - start)
            require(sorted(rounds)[7] < 0.03, f"answers held back: {rounds}")
        # Many queries and the client's FIN in one go: all answered, then closed.
        with connect(port) as sock:
            sock.sendall(b"".join(frame(query(ident=i)) for i in range(200)))
            sock.shutdown(socket.SHUT_WR)
            for ident in range(200):
                answer(sock, ident)
            closed(sock)
        def exchange(ident):
            with connect(port) as sock:
                sock.sendall(frame(query(ident=ident)))
                answer(sock, ident)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(exchange, range(100, 132)))
        # One incomplete client must not hold a whole-message IO loop/worker.
        with connect(port) as slow:
            slow.sendall(b"\x00\x40\x01")
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(exchange, range(200, 216)))
            closed(slow, CLOSE)
        # Nor do its bytes extend its time: it is closed while it still trickles.
        with connect(port) as slow:
            slow.settimeout(0.1)
            slow.sendall(b"\x01\x00")
            start, data = time.monotonic(), None
            while data is None:
                require(time.monotonic() - start < CLOSE, "trickling client held its connection")
                try:
                    slow.sendall(b"x")
                    data = slow.recv(1)
                except TimeoutError:
                    pass
                except (ConnectionResetError, BrokenPipeError):
                    data = b""
            require(data == b"" and time.monotonic() - start >= IDLE * 0.9, "trickling client closed early")
        # Genuine upstream negative, CNAME, wildcard, second-zone and EDNS paths.
        with connect(port) as sock:
            cases = [("absent.example.test.", "A", None, 3),
                     ("www.example.test.", "AAAA", None, 0),
                     ("alias.example.test.", "A", "192.0.2.80", 0),
                     ("x.wild.example.test.", "A", "192.0.2.99", 0),
                     ("www.other.invalid.", "A", "198.51.100.80", 0),
                     ("text.example.test.", "TXT", '"Knot authoritative TCP"', 0)]
            for index, (name, kind, expected, rcode) in enumerate(cases):
                sock.sendall(frame(query(name, kind, index, True)))
                response = answer(sock, index, expected, rcode)
                require(response.edns == 0, "EDNS not answered")
                if expected is None:
                    require(any(rr.rdtype == dns.rdatatype.SOA for rr in response.authority),
                            "negative answer missing SOA")
        # Configuration defaults apply even when the zone file has no $TTL.
        with connect(port) as sock:
            for name, expected, ttl in [("www.defaults.test.", "203.0.113.90", 90),
                                        ("explicit.defaults.test.", "203.0.113.123", 123)]:
                sock.sendall(frame(query(name)))
                response = answer(sock, expected=expected)
                require(len(response.answer) == 1 and response.answer[0].ttl == ttl,
                        f"configured/explicit TTL ignored: {response}")
            sock.sendall(frame(query("www.defaults.test.", "TXT")))
            response = answer(sock, expected=None)
            require(not response.answer and any(rr.rdtype == dns.rdatatype.SOA
                                                for rr in response.authority),
                    f"zonefile-skip TXT ignored: {response}")
        # Rejected features never enter upstream unsafe dispatch.
        for opcode, kind in [(dns.opcode.UPDATE, "A"), (dns.opcode.NOTIFY, "SOA"),
                             (dns.opcode.QUERY, "AXFR"), (dns.opcode.QUERY, "IXFR")]:
            message = dns.message.make_query("example.test.", kind)
            message.set_opcode(opcode)
            with connect(port) as sock:
                sock.sendall(frame(message.to_wire()))
                closed(sock)
        message = dns.message.make_query("www.example.test.", "A")
        message.use_tsig(dns.tsigkeyring.from_text({"key.example.test.": "c2VjcmV0"}))
        with connect(port) as sock:
            sock.sendall(frame(message.to_wire()))
            closed(sock)
        # Malformed ordinary message: Knot's parser and error producer return FORMERR.
        with connect(port) as sock:
            wire = query(ident=818) + b"\xff"
            sock.sendall(frame(wire))
            answer(sock, 818, None, dns.rcode.FORMERR, False)
        with connect(port) as sock:
            large = dns.message.make_query("www.example.test.", "A", use_edns=True,
                options=[dns.edns.GenericOption(65001, b"x" * 64000)])
            large.id = 819
            sock.sendall(frame(large.to_wire(max_size=65535)))
            answer(sock, 819)
            maximal = query(ident=820) + b"\xff" * (65535 - len(query()))
            sock.sendall(frame(maximal))
            answer(sock, 820, None, dns.rcode.FORMERR, False)
        for data in [b"\x00\x00", b"\x00\x0b" + bytes(11), b"\x00", b"\x00\x20abc"]:
            with connect(port) as sock:
                sock.sendall(data)
                sock.shutdown(socket.SHUT_WR)
                closed(sock)
        with connect(port) as sock:  # Idle expiry, with an absolute finite deadline.
            start = time.monotonic()
            closed(sock, CLOSE)
            require(time.monotonic() - start >= IDLE * 0.9, "idle client closed early")
        # An active client outlives the sweeps.
        with connect(port) as sock:
            start = time.monotonic()
            while time.monotonic() - start < IDLE + 2.5:
                sock.sendall(frame(query(ident=7)))
                answer(sock, 7)
                time.sleep(IDLE / 4)
        # Fill beyond the aggregate per-owner limit. All retained connections expire.
        sockets = [connect(port) for _ in range(16 * workers + 8)]
        try:
            pending = set(sockets)
            rejected = set()
            deadline = time.monotonic() + 0.4
            while len(rejected) < 8 and time.monotonic() < deadline:
                readable, _, _ = select.select(list(pending), [], [], 0.01)
                for sock in readable:
                    closed(sock)
                    rejected.add(sock)
                    pending.remove(sock)
            require(len(rejected) >= 8, "connection cap did not reject excess clients before idle expiry")
            for sock in pending:
                closed(sock, CLOSE)
        finally:
            for sock in sockets:
                sock.close()
        exchange(777)
        # An RST and a stalled response reader must not poison the service.
        with connect(port) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            sock.sendall(frame(query()))
        # Answers far beyond the socket buffers, taken slowly: whole and in order.
        with socket.socket() as reader:
            reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            reader.settimeout(3)
            reader.connect(("127.0.0.1", port))
            reader.sendall(b"".join(frame(query("bulk.example.test.", "TXT", ident)) for ident in range(100)))
            for ident in range(100):
                if ident % 10 == 0:
                    time.sleep(0.02)
                require(len(answer(reader, ident, None).answer[0]) == 192, "bulk answer cut")
        with connect(port) as stalled:
            stalled.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
            stalled.sendall(frame(query("bulk.example.test.", "TXT")) * 128)
            exchange(778)
            deadline = time.monotonic() + CLOSE  # The output deadline expires despite backpressure.
            while server_tcp_handles(proc.pid, port) > workers and time.monotonic() < deadline:
                time.sleep(0.01)
            require(server_tcp_handles(proc.pid, port) == workers,
                    "stalled output retained a server connection beyond its deadline")
            exchange(779)
        proc.send_signal(signal.SIGINT if workers == 2 else signal.SIGTERM)
        require(proc.wait(timeout=5) == 0, "signal cleanup failed")
        manager.wait_for_end_of_all_workers(timeout=5)
        require(manager.connected_workers.get("knot") == ServiceState.DONE, "evalsync DONE missing")
        require("knot" in manager.measurement_done_workers, "measurement end missing")
        with socket.socket() as released:
            released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            released.bind(("127.0.0.1", port))
            released.listen()
        print(f"PASS real Knot Linux workers={workers}: authoritative TCP cases, limits, cleanup, evalsync")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        log.seek(0)
        print(log.read())
        log.close()
        manager.cleanup()


def main():
    global program, fixtures
    program = sys.argv[1]
    fixtures = Path(sys.argv[2])
    require("3.6.2" in subprocess.check_output([program, "--version"], text=True), "wrong release")
    with tempfile.TemporaryDirectory(prefix="knot-linux-") as directory:
        tmp = Path(directory)
        zone = tmp / "example.test.zone"
        zone.write_bytes((fixtures / "example.test.zone").read_bytes() + "".join(
            f'bulk IN TXT "{index:03d}{"x" * 200}"\n' for index in range(192)).encode())
        original_zone = zone.read_bytes()
        defaults = tmp / "defaults.test.zone"
        defaults.write_text("$ORIGIN defaults.test.\n"
                            "@ IN SOA ns hostmaster 1 3600 600 86400 60\n"
                            "@ IN NS ns\nns IN A 203.0.113.53\n"
                            "www IN A 203.0.113.90\nwww IN TXT \"skip this record\"\n"
                            "explicit 123 IN A 203.0.113.123\n")
        config = tmp / "knot.conf"
        config.write_text("database:\n  storage: " + str(tmp) + "\ntemplate:\n"
                          "  - id: static-defaults\n    default-ttl: 90\n    zonefile-skip: [TXT]\nzone:\n" + "".join(
            f"  - domain: {name}\n    file: {source}\n"
            for name, source in (("example.test", zone),
                                 ("other.invalid", fixtures / "other.invalid.zone"))) +
                          f"  - domain: defaults.test\n    template: static-defaults\n    file: {defaults}\n")
        for workers in (1, 2):
            run_case(tmp, config, workers)
        # Failed bind, missing zone/config, unsupported profile: finite nonzero exit.
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", 0))
            blocker.listen()
            for workers in (1, 2):
                result = subprocess.run([program, "--config", str(config), "--workers", str(workers),
                                         "--port", str(blocker.getsockname()[1])], timeout=5)
                require(result.returncode != 0, "failed bind accepted")
        for text in ["zone:\n  - domain: example.test\n    file: /missing\n",
                     config.read_text().replace("    file:", "    dnssec-signing: on\n    file:"),
                     "this is not valid config"]:
            bad = tmp / "bad.conf"
            bad.write_text(text)
            result = subprocess.run([program, "--config", str(bad)], timeout=5)
            require(result.returncode != 0, "bad configuration accepted")
        proc = subprocess.Popen([program, "--config", str(config), "--port", str(reserve()),
                                 "--duration-ms", "100"])
        require(proc.wait(timeout=5) == 0, "finite normal shutdown failed")
        require(zone.read_bytes() == original_zone, "shutdown modified a static input zone")
    print("PASS bounded startup failures and normal termination")


if __name__ == "__main__":
    main()
