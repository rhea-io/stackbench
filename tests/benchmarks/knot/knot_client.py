"""Independent DNS-over-TCP validation of knot-bench, run in the client namespace by
the plugin's interpreter (dnspython parses and checks every reply).

    knot_client.py --address A --client-address C --port P --workers N --output FILE
                   [--churn K --churn-seconds S [--churn-only]] [--knotd-idle-timeout SECONDS]

Moved from benchmarks/knot/tests/mlx5_client.py (and the helpers it took from
benchmarks/knot/tests/linux.py) with today's workload: 308 protocol-valid
replies, the capacity probe and, with --churn, K short-lived connections; with
--churn-only those connections alone (the guest runs the churn apart, so that it can
take the server's counters right before and after it).
FILE gets the result after each phase; `passed` only once everything passed.

With --knotd-idle-timeout, the server is upstream knotd (the stock case) with that
tcp-idle-timeout (knot_zones.knotd()), and the same inputs check knotd's answers
where knot-bench's differ: an UPDATE (its zone section A, not SOA), a NOTIFY, an
AXFR, an IXFR or a query under an unknown TSIG key gets one reply without records,
its rcode KNOTD_REFUSALS's, on a connection knotd keeps open (knot-bench closes
it); a silent connection is closed within knot_zones.knotd_close_seconds() (its
idle sweep), not EXPIRY_SECONDS; and the capacity probe is knotd's throttling
(knot_peer.throttle_phase), not knot-bench's rejection.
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

from knot_peer import EXPIRY_SECONDS, capacity_phase, connect_peer, require, throttle_phase
from knot_zones import BULK_RECORDS, knotd_close_seconds

CHURN_BATCH = 256
CHURN_THREADS = 8
# knotd's answers to what knot-bench closes the connection on (knot/nameserver/process_query.c): its
# ACL check fails NOTIFY and transfers (no acl configured) and an unknown TSIG key with NOTAUTH; an
# UPDATE whose zone section is not SOA is malformed.
KNOTD_REFUSALS = {"UPDATE": dns.rcode.FORMERR, "NOTIFY": dns.rcode.NOTAUTH, "AXFR": dns.rcode.NOTAUTH,
                  "IXFR": dns.rcode.NOTAUTH, "TSIG": dns.rcode.NOTAUTH}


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


def receive(sock):
    """The next whole reply on `sock`, not parsed."""
    return exact(sock, struct.unpack("!H", exact(sock, 2))[0])


def answer(sock, ident=1234, expected="192.0.2.80", rcode=0, aa=True):
    return check(receive(sock), ident, expected, rcode, aa)


def check(wire, ident=1234, expected="192.0.2.80", rcode=0, aa=True):
    message = dns.message.from_wire(wire)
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


def refused(sock, message, name):
    """knotd's one reply to `message` (sent on `sock`), checked by its header alone (dnspython
    cannot read the reply to a malformed UPDATE): its ID, QR, opcode, no records and the rcode
    KNOTD_REFUSALS[name]."""
    wire = exact(sock, struct.unpack("!H", exact(sock, 2))[0])
    require(len(wire) >= 12, f"{name}: reply shorter than a header")
    ident, flags, _, answers, authority, _ = struct.unpack("!HHHHHH", wire[:12])
    require(ident == message.id and flags & dns.flags.QR, f"{name}: not the reply to its query")
    require(dns.opcode.from_flags(flags) == message.opcode(), f"{name}: reply of another opcode")
    require(flags & 0xF == KNOTD_REFUSALS[name],
            f"{name}: rcode {dns.rcode.to_text(flags & 0xF)}, not {dns.rcode.to_text(KNOTD_REFUSALS[name])}")
    require(answers == authority == 0, f"{name}: refusal with records")


def trickle(sock, seconds):
    """Send a byte of an unfinished query every 100 ms: the server must close the connection within `seconds`."""
    sock.sendall(b"\x01\x00")
    sock.settimeout(0.1)
    end = time.monotonic() + seconds
    while True:
        require(time.monotonic() < end, "a trickling client held its connection")
        try:
            sock.sendall(b"x")
            require(sock.recv(1) == b"", "a reply to an unfinished query")
            return
        except TimeoutError:
            continue
        except (ConnectionResetError, BrokenPipeError):
            return


def protocol(connect, exchange, workers, capacity_probe, knotd=None):
    """The protocol phase over connections from `connect`: the protocol-valid replies, the refusals and the
    capacity probe (`capacity_probe()`). `knotd`: knotd's tcp-idle-timeout where the server is knotd (the
    module's docstring), None for knot-bench. Returns (protocol-valid replies, the capacity probe's record)."""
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
    # Length and body apart, then two queries in one segment.
    with connect() as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        wire = frame(query(ident=82))
        sock.sendall(wire[:2])
        time.sleep(0.05)
        sock.sendall(wire[2:])
        answer(sock, 82)
        sock.sendall(frame(query(ident=83)) + frame(query(ident=84)))
        answer(sock, 83)
        answer(sock, 84)
        valid += 3
    # Answers of 40 KB each, beyond the buffers of both ends while nobody reads: whole and in order.
    with connect() as sock:
        sock.sendall(b"".join(frame(query("bulk.example.test.", "TXT", ident)) for ident in range(128)))
        time.sleep(0.3)
        # All off the socket before the first is parsed: dnspython takes 15 ms and more for each, and knot-bench
        # closes a connection whose next answer waits --idle-ms for room.
        for ident, wire in enumerate([receive(sock) for _ in range(128)]):
            records = [rr for rrset in check(wire, ident, None).answer for rr in rrset]
            require(len(records) == BULK_RECORDS, f"bulk answer with {len(records)} records")
            valid += 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        valid += sum(pool.map(exchange, range(100, 164)))
    with connect() as slow:
        slow.sendall(b"\x00\x40\x01")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            valid += sum(pool.map(exchange, range(200, 216)))
        closed(slow, EXPIRY_SECONDS)
    with connect() as slow:
        trickle(slow, EXPIRY_SECONDS)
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
    for name, opcode, kind in [("UPDATE", dns.opcode.UPDATE, "A"), ("NOTIFY", dns.opcode.NOTIFY, "SOA"),
                               ("AXFR", dns.opcode.QUERY, "AXFR"), ("IXFR", dns.opcode.QUERY, "IXFR")]:
        message = dns.message.make_query("example.test.", kind)
        message.set_opcode(opcode)
        with connect() as sock:
            sock.sendall(frame(message.to_wire()))
            if knotd:
                refused(sock, message, name)
            else:
                closed(sock)
    message = dns.message.make_query("www.example.test.", "A")
    message.use_tsig(dns.tsigkeyring.from_text({"key.example.test.": "c2VjcmV0"}))
    with connect() as sock:
        sock.sendall(frame(message.to_wire()))
        if knotd:
            refused(sock, message, "TSIG")
        else:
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
        closed(sock, knotd_close_seconds(knotd) if knotd else EXPIRY_SECONDS)
    capacity = capacity_probe()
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


def validate(address, port, workers, churn, churn_seconds, progress, source=None, churn_only=False, knotd=None):
    """The protocol phase (protocol()) and, with `churn`, the churn after it; with `churn_only`, the churn
    alone. `knotd`: knotd's tcp-idle-timeout where the server is knotd, None for knot-bench."""
    def connect(deadline=None):
        return connect_peer(address, port, deadline, source)

    def exchange(ident, deadline=None):
        with connect(deadline) as sock:
            sock.sendall(frame(query(ident=ident % 65536)))
            answer(sock, ident % 65536)
        return 1

    def capacity_probe():
        if knotd is None:
            return capacity_phase(connect, workers)
        return throttle_phase(address, port, source, workers, lambda ident: frame(query(ident=ident)),
                              knotd_close_seconds(knotd))

    result = dict(churn_completed_valid_replies=0, churn_errors=0)
    if not churn_only:
        valid, capacity = protocol(connect, exchange, workers, capacity_probe, knotd)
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
    parser.add_argument("--knotd-idle-timeout", type=int, metavar="SECONDS",
                        help="the server is knotd with this tcp-idle-timeout (the stock case)")
    args = parser.parse_args(argv)
    if args.churn_only and not args.churn:
        parser.error("--churn-only needs --churn")

    latest = {}

    def progress(value):
        latest.update(value)
        args.output.write_text(json.dumps(value, indent=2) + "\n")

    try:
        result = validate(args.address, args.port, args.workers, args.churn, args.churn_seconds, progress,
                          args.client_address, args.churn_only, args.knotd_idle_timeout)
    except BaseException as error:
        progress(dict(latest, passed=False, error=f"{type(error).__name__}: {error}"))
        raise
    result["passed"] = True
    progress(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
