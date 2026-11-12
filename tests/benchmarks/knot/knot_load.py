"""The questions of Knot's load and their check against the server, run in the client
namespace by the plugin's interpreter (dnspython parses every reply).

    knot_load.py probe --address A --client-address C --port P --output FILE

WORKLOADS are the Xylem DNS workloads of the measurement (protocol "dns", queries as
(name, qtype) pairs, Xylem 29a25d2+): "pairs", the NOERROR questions of knot_client's
checks of the plugin's zones (knot_zones), each answered with its expected data or,
for www.example.test AAAA and the skipped www.defaults.test TXT, with none (NODATA,
still NOERROR); "wildcard", names drawn under *.wild.example.test, each synthesised
from its wildcard. Every question must answer NOERROR: Xylem counts any other RCODE as
an error reply, NXDOMAIN too (nxdomain "error", set explicitly). The probe asks every
pair and WILDCARD_SAMPLES of the wildcard's names on one connection, once, before the
sweep, and FILE gets each answer and `passed`.

Standard library only at import (the host's tests read WORKLOADS); dnspython only in
the probe.
"""
import argparse
import json
from pathlib import Path
import socket
import struct

# (name, qtype, the answer's text or None for NODATA): knot_client's NOERROR questions.
PAIRS = (("www.example.test.", "A", "192.0.2.80"),
         ("www.example.test.", "AAAA", None),
         ("alias.example.test.", "A", "192.0.2.80"),
         ("x.wild.example.test.", "A", "192.0.2.99"),
         ("www.other.invalid.", "A", "198.51.100.80"),
         ("text.example.test.", "TXT", '"Knot authoritative TCP"'),
         ("www.defaults.test.", "A", "203.0.113.90"),
         ("explicit.defaults.test.", "A", "203.0.113.123"),
         ("www.defaults.test.", "TXT", None))
WILDCARD = "h{key}.wild.example.test."
WILDCARD_KEYS = 1_000_000
WILDCARD_ANSWER = "192.0.2.99"
WILDCARD_SAMPLES = (0, 1, 4242, WILDCARD_KEYS - 1)
# What every workload's protocol_config states beside its queries: RD set (as dnspython
# and knot_client ask), no EDNS, an NXDOMAIN an error reply.
COMMON = dict(recursion_desired=True, nxdomain="error")
WORKLOADS = {
    "pairs": dict(COMMON, queries=[dict(name=name, qtype=qtype, weight=1.0) for name, qtype, _ in PAIRS]),
    "wildcard": dict(COMMON, queries=[dict(pattern=WILDCARD, qtype="A", weight=1.0,
                                           keys=dict(strategy="random", max=WILDCARD_KEYS))]),
}
# Each workload's fields in its point records.
FIELDS = {"pairs": dict(questions=len(PAIRS), names="exact"),
          "wildcard": dict(questions=WILDCARD_KEYS, names="wildcard")}
TIMEOUT = 5


def questions():
    """Every question the probe asks: (name, qtype, expected answer text or None)."""
    return [*PAIRS, *((WILDCARD.format(key=key), "A", WILDCARD_ANSWER) for key in WILDCARD_SAMPLES)]


def exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("the server closed the connection")
        data += chunk
    return data


def probe(address, port, source=None):
    """Ask every question of questions() on one connection; returns (records, problems)."""
    import dns.flags
    import dns.message
    import dns.rcode

    records, problems = [], []
    with socket.create_connection((address, port), timeout=TIMEOUT) as sock:
        if source is not None and sock.getsockname()[0] != source:
            raise AssertionError(f"the probe came from {sock.getsockname()[0]}, not {source}")
        for ident, (name, qtype, expected) in enumerate(questions()):
            query = dns.message.make_query(name, qtype)
            query.id = ident
            wire = query.to_wire()
            sock.sendall(struct.pack("!H", len(wire)) + wire)
            reply = dns.message.from_wire(exact(sock, struct.unpack("!H", exact(sock, 2))[0]))
            asked = query.question[0].rdtype
            answers = sorted(rr.to_text() for rrset in reply.answer if rrset.rdtype == asked for rr in rrset)
            record = dict(name=name, qtype=qtype, rcode=dns.rcode.to_text(reply.rcode()),
                          aa=bool(reply.flags & dns.flags.AA), answers=answers)
            records.append(record)
            found = []
            if reply.id != ident or not reply.flags & dns.flags.QR or reply.question != query.question:
                found.append("not the reply to its query")
            if reply.rcode() != dns.rcode.NOERROR:
                found.append(f"rcode {record['rcode']}, not NOERROR")
            if not record["aa"]:
                found.append("not authoritative")
            if answers != ([] if expected is None else [expected]):
                found.append(f"answers {answers}, expected {[] if expected is None else [expected]}")
            problems += [f"{name} {qtype}: {text}" for text in found]
    return records, problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("probe",))
    parser.add_argument("--address", required=True)
    parser.add_argument("--client-address")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        records, problems = probe(args.address, args.port, args.client_address)
    except Exception as error:
        args.output.write_text(json.dumps(dict(passed=False, problems=[f"{type(error).__name__}: {error}"])) + "\n")
        raise
    args.output.write_text(json.dumps(dict(passed=not problems, questions=records, problems=problems),
                                      indent=2) + "\n")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
