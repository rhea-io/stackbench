"""Independent DNS-over-TCP validation of knot-bench, run in the client namespace by
the plugin's interpreter (dnspython parses and checks every reply).

    knot_client.py --address A --client-address C --port P --workers N --output FILE
                   [--churn K --churn-seconds S [--churn-only]]

Moved from benchmarks/knot/tests/mlx5_client.py (and the helpers it took from
benchmarks/knot/tests/linux.py) with today's workload: 177 protocol-valid
replies, the capacity probe and, with --churn, K short-lived connections; with
--churn-only those connections alone (the guest runs the churn apart, so that it can
take the server's counters right before and after it).
FILE gets the result after each phase; `passed` only once everything passed.
"""
import argparse
import concurrent.futures
import json
from pathlib import Path
import socket
import struct
import time

import dns.edns
import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdatatype
import dns.tsigkeyring

from knot_peer import capacity_phase, connect_peer, require

CHURN_BATCH = 256
CHURN_THREADS = 8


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


def closed(sock):
    sock.settimeout(3)
    try:
        require(sock.recv(1) == b"", "connection unexpectedly remained open")
    except ConnectionResetError:
        pass


def protocol(connect, exchange, workers):
    """The protocol phase over connections from `connect`: the protocol-valid replies, the refusals and the
    capacity probe. Returns (protocol-valid replies, the capacity probe's record)."""
    valid = 0
    for ident in range(16):
        valid += exchange(ident)
    with connect() as sock:
        for ident in range(32):
            sock.sendall(frame(query(ident=ident)))
            answer(sock, ident)
            valid += 1
        sock.sendall(b"".join(frame(query(ident=i)) for i in range(32)))
        for ident in range(32):
            answer(sock, ident)
            valid += 1
    with connect() as sock:
        for byte in frame(query(ident=81)):
            sock.sendall(bytes([byte]))
            time.sleep(0.001)
        answer(sock, 81)
        valid += 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        valid += sum(pool.map(exchange, range(100, 164)))
    with connect() as slow:
        slow.sendall(b"\x00\x40\x01")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            valid += sum(pool.map(exchange, range(200, 216)))
        closed(slow)
    with connect() as sock:
        cases = [("absent.example.test.", "A", None, 3),
                 ("www.example.test.", "AAAA", None, 0),
                 ("alias.example.test.", "A", "192.0.2.80", 0),
                 ("x.wild.example.test.", "A", "192.0.2.99", 0),
                 ("www.other.invalid.", "A", "198.51.100.80", 0),
                 ("text.example.test.", "TXT", '"Knot authoritative TCP"', 0)]
        for ident, (name, kind, expected, rcode) in enumerate(cases):
            sock.sendall(frame(query(name, kind, ident, True)))
            response = answer(sock, ident, expected, rcode)
            require(response.edns == 0, "EDNS response missing")
            if expected is None:
                require(not response.answer and any(rr.rdtype == dns.rdatatype.SOA
                        for rr in response.authority), "negative answer missing SOA")
            valid += 1
        for name, expected, ttl in [("www.defaults.test.", "203.0.113.90", 90),
                                    ("explicit.defaults.test.", "203.0.113.123", 123)]:
            sock.sendall(frame(query(name)))
            response = answer(sock, expected=expected)
            require(len(response.answer) == 1 and response.answer[0].ttl == ttl, "default/explicit TTL ignored")
            valid += 1
        sock.sendall(frame(query("www.defaults.test.", "TXT")))
        response = answer(sock, expected=None)
        require(not response.answer and any(rr.rdtype == dns.rdatatype.SOA for rr in response.authority),
                "zonefile-skip ignored")
        valid += 1
    for opcode, kind in [(dns.opcode.UPDATE, "A"), (dns.opcode.NOTIFY, "SOA"),
                         (dns.opcode.QUERY, "AXFR"), (dns.opcode.QUERY, "IXFR")]:
        message = dns.message.make_query("example.test.", kind)
        message.set_opcode(opcode)
        with connect() as sock:
            sock.sendall(frame(message.to_wire()))
            closed(sock)
    message = dns.message.make_query("www.example.test.", "A")
    message.use_tsig(dns.tsigkeyring.from_text({"key.example.test.": "c2VjcmV0"}))
    with connect() as sock:
        sock.sendall(frame(message.to_wire()))
        closed(sock)
    with connect() as sock:
        sock.sendall(frame(query(ident=818) + b"\xff"))
        answer(sock, 818, None, dns.rcode.FORMERR, False)
        valid += 1
        large = dns.message.make_query("www.example.test.", "A", use_edns=True,
                                       options=[dns.edns.GenericOption(65001, b"x" * 64000)])
        large.id = 819
        sock.sendall(frame(large.to_wire(max_size=65535)))
        answer(sock, 819)
        valid += 1
        maximal = query(ident=820) + b"\xff" * (65535 - len(query()))
        sock.sendall(frame(maximal))
        answer(sock, 820, None, dns.rcode.FORMERR, False)
        valid += 1
    for data in [b"\x00\x00", b"\x00\x0b" + bytes(11), b"\x00", b"\x00\x20abc"]:
        with connect() as sock:
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
            closed(sock)
    with connect() as sock:
        closed(sock)
    capacity = capacity_phase(connect, workers)
    valid += exchange(899)
    with connect() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.sendall(frame(query()))
    valid += exchange(900)
    # A reader applying backpressure must not prevent another client progressing.
    with connect() as stalled:
        stalled.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        stalled.sendall(frame(query("bulk.example.test.", "TXT")) * 128)
        valid += exchange(901)
        time.sleep(0.8)
        valid += exchange(902)
    return valid, capacity


def validate(address, port, workers, churn, churn_seconds, progress, source=None, churn_only=False):
    """The protocol phase (protocol()) and, with `churn`, the churn after it; with `churn_only`, the churn
    alone."""
    def connect(deadline=None):
        return connect_peer(address, port, deadline, source)

    def exchange(ident, deadline=None):
        with connect(deadline) as sock:
            sock.sendall(frame(query(ident=ident % 65536)))
            answer(sock, ident % 65536)
        return 1

    result = dict(churn_completed_valid_replies=0, churn_errors=0)
    if not churn_only:
        valid, capacity = protocol(connect, exchange, workers)
        result = dict(protocol_valid_replies=valid, capacity=capacity, **result)
    progress(result)
    if churn:
        require(churn > 65536 * workers, "churn must exceed the old per-owner handle cap")
        end = time.monotonic() + churn_seconds
        completed = 0
        # Batches bound both socket concurrency and queued futures. Every counted
        # lifetime has a parsed answer with the expected ID, AA, rcode and data.
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=CHURN_THREADS) as pool:
                while completed < churn:
                    require(time.monotonic() < end, "Seastar churn deadline")
                    for replies in pool.map(lambda ident: exchange(ident, end),
                                            range(completed, min(churn, completed + CHURN_BATCH))):
                        completed += replies
                        result["churn_completed_valid_replies"] = completed
                    progress(result)
        except Exception:
            result["churn_errors"] += 1
            progress(result)
            raise
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--address", required=True)
    parser.add_argument("--client-address", help="the address every connection must come from")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--churn", type=int, default=0)
    parser.add_argument("--churn-seconds", type=int, default=600)
    parser.add_argument("--churn-only", action="store_true", help="the churn alone, without the protocol phase")
    args = parser.parse_args(argv)
    if args.churn_only and not args.churn:
        parser.error("--churn-only needs --churn")

    latest = {}

    def progress(value):
        latest.update(value)
        args.output.write_text(json.dumps(value, indent=2) + "\n")

    try:
        result = validate(args.address, args.port, args.workers, args.churn, args.churn_seconds, progress,
                          args.client_address, args.churn_only)
    except BaseException as error:
        progress(dict(latest, passed=False, error=f"{type(error).__name__}: {error}"))
        raise
    result["passed"] = True
    progress(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
