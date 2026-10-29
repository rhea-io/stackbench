#!/usr/bin/env python3
"""Independent DNS-over-TCP validation, run only in the second VF namespace."""
import argparse
import concurrent.futures
import errno
import json
from pathlib import Path
import select
import socket
import struct
import time

import dns.edns
import dns.message
import dns.opcode
import dns.rcode
import dns.rdatatype
import dns.tsigkeyring

from linux import answer, closed, frame, query, require


def connect_peer(address, port, deadline=None):
    while True:
        remaining = 3 if deadline is None else deadline - time.monotonic()
        require(remaining > 0, "Seastar churn deadline waiting for client port")
        try:
            sock = socket.create_connection((address, port), timeout=min(3, remaining))
        except OSError as error:
            # Normal active close can occupy every peer ephemeral port in
            # TIME_WAIT. Wait for Linux to release them, without changing close
            # semantics or relying on timestamp-dependent tcp_tw_reuse.
            if deadline is None or error.errno != errno.EADDRNOTAVAIL:
                raise
            time.sleep(min(0.25, max(0, deadline - time.monotonic())))
            continue
        try:
            require(sock.getsockname()[0] == "198.18.0.2", "client did not use the second VF")
            return sock
        except BaseException:
            sock.close()
            raise


def capacity_phase(connect, workers):
    """Count overload rejections within 400ms, before the 700ms idle timeout."""
    sockets = []
    pending = set()
    attempts = established_rejections = handshake_resets = 0
    end = time.monotonic() + 0.4

    def observe_close(sock, deadline):
        remaining = deadline - time.monotonic()
        require(remaining > 0, "capacity closure deadline exceeded")
        sock.settimeout(remaining)
        try:
            require(sock.recv(1) == b"", "capacity client received unexpected data")
        except OSError as error:
            if error.errno != errno.ECONNRESET:
                raise
        require(time.monotonic() < deadline, "capacity closure deadline exceeded")
        pending.remove(sock)

    try:
        for _ in range(16 * workers + 8):
            require(time.monotonic() < end, "capacity connection deadline exceeded")
            attempts += 1
            try:
                sock = connect(end)
            except OSError as error:
                # Caladan may accept and reject an excess connection before
                # Linux's connect returns. Only that observed reset is rejection.
                if error.errno != errno.ECONNRESET:
                    raise
                handshake_resets += 1
            else:
                sockets.append(sock)
                pending.add(sock)
            require(time.monotonic() < end, "capacity connection deadline exceeded")
        while pending:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            readable, _, _ = select.select(list(pending), [], [], min(0.01, remaining))
            for sock in readable:
                observe_close(sock, end)
                established_rejections += 1
        rejected = handshake_resets + established_rejections
        require(rejected >= 8, "connection cap failed before idle expiry")
        admitted = len(pending)
        require(admitted > 0, "connection cap retained no clients")
        require(attempts == rejected + admitted, "capacity accounting mismatch")
        # Successful handshakes alone do not prove admission. Clients still
        # open at the early cutoff are retained and must subsequently expire.
        expiry = time.monotonic() + 3
        while pending:
            remaining = expiry - time.monotonic()
            require(remaining > 0, "capacity retained clients did not expire")
            readable, _, _ = select.select(list(pending), [], [], min(0.01, remaining))
            for sock in readable:
                observe_close(sock, expiry)
        return dict(attempts=attempts, established=len(sockets), handshake_resets=handshake_resets,
                    established_rejections=established_rejections, rejections=rejected,
                    admitted=admitted, expired=admitted)
    finally:
        for sock in sockets:
            sock.close()


def validate(address, port, workers, churn, churn_seconds, progress):
    valid = 0

    def connect(deadline=None):
        return connect_peer(address, port, deadline)

    def exchange(ident, deadline=None):
        with connect(deadline) as sock:
            sock.sendall(frame(query(ident=ident % 65536)))
            answer(sock, ident % 65536)
        return 1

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
    result = dict(protocol_valid_replies=valid, capacity=capacity,
                  churn_completed_valid_replies=0, churn_errors=0)
    progress(result)
    if churn:
        require(churn > 65536 * workers, "churn must exceed the old per-owner handle cap")
        end = time.monotonic() + churn_seconds
        completed = 0
        # Batches bound both socket concurrency and queued futures. Every counted
        # lifetime has a parsed answer with the expected ID, AA, rcode and data.
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                while completed < churn:
                    require(time.monotonic() < end, "Seastar churn deadline")
                    for replies in pool.map(lambda ident: exchange(ident, end),
                                            range(completed, min(churn, completed + 256))):
                        completed += replies
                        result["churn_completed_valid_replies"] = completed
                    progress(result)
        except Exception:
            result["churn_errors"] += 1
            progress(result)
            raise
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--churn", type=int, default=0)
    parser.add_argument("--churn-seconds", type=int, default=600)
    args = parser.parse_args()
    def progress(value):
        args.output.write_text(json.dumps(value, indent=2) + "\n")
    result = validate("198.18.0.1", 5353, args.workers, args.churn, args.churn_seconds, progress)
    result["passed"] = True
    progress(result)


if __name__ == "__main__":
    main()
