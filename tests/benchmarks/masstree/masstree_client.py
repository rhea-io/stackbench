"""A client of mtd (benchmarks/masstree) over its kvproto (kvproto.hh): MessagePack arrays
[seq, command, ...] over TCP, answered [seq, command + 1, ...] in order on each connection, every
connection opened by a handshake [0, 14, {maxkeylen, core}] whose answer names the server thread
(the owner) serving it. Standard library only; the guest runs it from the client namespace:

    masstree_client.py probe --host H --port P --timeout S
    masstree_client.py gate --host H --port P --owners N --keys K --out DIR --timeout S
    masstree_client.py preload --host H --port P --keys N --value-size B --out DIR --timeout S

probe: one handshake. gate: the correctness gate (gate()), written to DIR/gate.json. preload: the
load's key set (preload()), written to DIR/preload.json. Each exits 0 only without a problem.
"""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import struct
import sys
import time

# kvproto.hh's commands; an answer carries the command + 1.
GET, SCAN, PUT, REPLACE, REMOVE, HANDSHAKE = 2, 4, 6, 8, 10, 14
# kvproto.hh's result_t of PUT and REPLACE.
INSERTED, UPDATED = 1, 2
# mtd's MASSTREE_MAXKEYLEN (CMakeLists.txt).
MAXKEYLEN = 255
# Requests in flight on one connection.
DEPTH = 32

# The gate's connections: at least MIN_CONNECTIONS, opened one by one until every owner serves one
# (the handshake names it), at most MAX_CONNECTIONS.
MIN_CONNECTIONS, MAX_CONNECTIONS = 8, 256
GATE_PREFIX = b"gate:"
# Value lengths 1..MAX_VALUE: MessagePack's fixstr, str8 and str16.
MAX_VALUE = 300
# Rows per scan of the gate's pagination; not a divisor of its key count.
SCAN_COUNT = 97
MAX_PROBLEMS = 20
# The preload's connections and the keys it reads back.
PRELOAD_CONNECTIONS, PRELOAD_SAMPLES = 8, 1000


class ProtocolError(Exception):
    pass


class Incomplete(Exception):
    pass


# -- MessagePack --------------------------------------------------------------

def pack(value):
    """`value` (None, bool, int, bytes or str as a MessagePack string, list, dict) as MessagePack."""
    if value is None:
        return b"\xc0"
    if value is True or value is False:
        return b"\xc3" if value else b"\xc2"
    if type(value) is int:
        if 0 <= value < 0x80:
            return bytes([value])
        if -32 <= value < 0:
            return struct.pack(">b", value)
        for limit, code, form in ((1 << 8, 0xcc, ">B"), (1 << 16, 0xcd, ">H"), (1 << 32, 0xce, ">I"),
                                  (1 << 64, 0xcf, ">Q")):
            if 0 <= value < limit:
                return bytes([code]) + struct.pack(form, value)
        for limit, code, form in ((1 << 7, 0xd0, ">b"), (1 << 15, 0xd1, ">h"), (1 << 31, 0xd2, ">i"),
                                  (1 << 63, 0xd3, ">q")):
            if -limit <= value < limit:
                return bytes([code]) + struct.pack(form, value)
        raise ValueError(f"integer {value} out of MessagePack's range")
    if isinstance(value, str):
        value = value.encode()
    if isinstance(value, (bytes, bytearray)):
        n = len(value)
        head = (bytes([0xa0 + n]) if n < 32 else b"\xd9" + struct.pack(">B", n) if n < 1 << 8 else
                b"\xda" + struct.pack(">H", n) if n < 1 << 16 else b"\xdb" + struct.pack(">I", n))
        return head + bytes(value)
    if isinstance(value, (list, tuple)):
        n = len(value)
        head = bytes([0x90 + n]) if n < 16 else b"\xdc" + struct.pack(">H", n) if n < 1 << 16 else \
            b"\xdd" + struct.pack(">I", n)
        return head + b"".join(map(pack, value))
    if isinstance(value, dict):
        n = len(value)
        head = bytes([0x80 + n]) if n < 16 else b"\xde" + struct.pack(">H", n) if n < 1 << 16 else \
            b"\xdf" + struct.pack(">I", n)
        return head + b"".join(pack(k) + pack(v) for k, v in value.items())
    raise ValueError(f"no MessagePack form of {value!r}")


_FIXED = {0xcc: ">B", 0xcd: ">H", 0xce: ">I", 0xcf: ">Q", 0xd0: ">b", 0xd1: ">h", 0xd2: ">i", 0xd3: ">q",
          0xca: ">f", 0xcb: ">d"}
_LENGTH = {0xd9: ">B", 0xda: ">H", 0xdb: ">I", 0xc4: ">B", 0xc5: ">H", 0xc6: ">I"}


def _take(data, i, n):
    if len(data) < i + n:
        raise Incomplete()
    return data[i:i + n], i + n


def unpack(data, i=0):
    """The MessagePack value at data[i:] (strings and binaries as bytes) and the index after it;
    Incomplete if data ends inside it, ProtocolError on a form a kvproto server never sends."""
    head, i = _take(data, i, 1)
    code = head[0]
    if code < 0x80:
        return code, i
    if code >= 0xe0:
        return code - 0x100, i
    if 0xa0 <= code < 0xc0:
        raw, i = _take(data, i, code - 0xa0)
        return bytes(raw), i
    if 0x90 <= code < 0xa0:
        return _items(data, i, code - 0x90, 1)
    if 0x80 <= code < 0x90:
        return _items(data, i, code - 0x80, 2)
    if code == 0xc0:
        return None, i
    if code in (0xc2, 0xc3):
        return code == 0xc3, i
    if code in _FIXED:
        form = _FIXED[code]
        raw, i = _take(data, i, struct.calcsize(form))
        return struct.unpack(form, raw)[0], i
    if code in _LENGTH:
        form = _LENGTH[code]
        raw, i = _take(data, i, struct.calcsize(form))
        raw, i = _take(data, i, struct.unpack(form, raw)[0])
        return bytes(raw), i
    if code in (0xdc, 0xdd, 0xde, 0xdf):
        form = ">H" if code in (0xdc, 0xde) else ">I"
        raw, i = _take(data, i, struct.calcsize(form))
        return _items(data, i, struct.unpack(form, raw)[0], 1 if code in (0xdc, 0xdd) else 2)
    raise ProtocolError(f"MessagePack form 0x{code:02x} is not kvproto's")


def _items(data, i, n, width):
    values = []
    for _ in range(n * width):
        value, i = unpack(data, i)
        values.append(value)
    if width == 1:
        return values, i
    return {values[k]: values[k + 1] for k in range(0, len(values), 2)}, i


# -- connections --------------------------------------------------------------

class Connection:
    """One handshaken connection: `owner` is the server thread serving it, `row_type` mtd's rows."""

    def __init__(self, host, port, timeout):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buffer, self.seq, self.requests = b"", 0, 0
        self.sock.sendall(pack([0, HANDSHAKE, {"core": -1, "maxkeylen": MAXKEYLEN}]))
        answer = self.receive()
        if (not isinstance(answer, list) or len(answer) != 5 or answer[:3] != [0, HANDSHAKE + 1, True]
                or type(answer[3]) is not int or not isinstance(answer[4], bytes)):
            raise ProtocolError(f"handshake answered {answer!r}")
        self.owner, self.row_type = answer[3], answer[4].decode(errors="replace")

    def close(self):
        self.sock.close()

    def receive(self):
        while True:
            try:
                value, end = unpack(self.buffer)
            except Incomplete:
                chunk = self.sock.recv(1 << 16)
                if not chunk:
                    raise ProtocolError("the server closed the connection")
                self.buffer += chunk
                continue
            self.buffer = self.buffer[end:]
            return value

    def call(self, requests):
        """Each request ([command, *arguments]) pipelined, DEPTH at a time; their answers'
        arguments ([seq, command + 1] checked and stripped), in order."""
        answers = []
        for first in range(0, len(requests), DEPTH):
            batch, seqs = requests[first:first + DEPTH], []
            for request in batch:
                seqs.append(self.seq)
                self.seq = (self.seq + 1) & 0xffff
            self.sock.sendall(b"".join(pack([seq, *request]) for seq, request in zip(seqs, batch)))
            for seq, request in zip(seqs, batch):
                answer = self.receive()
                if not isinstance(answer, list) or answer[:2] != [seq, request[0] + 1]:
                    raise ProtocolError(f"request {seq} {request[:2]!r}... answered {repr(answer)[:200]}")
                answers.append(answer[2:])
            self.requests += len(batch)
        return answers


def spread(connections, requests):
    """Request k on connection k mod n, each connection pipelined: the answers in request order."""
    answers = [None] * len(requests)
    for c, connection in enumerate(connections):
        mine = list(range(c, len(requests), len(connections)))
        for k, answer in zip(mine, connection.call([requests[k] for k in mine])):
            answers[k] = answer
    return answers


# -- the gate -----------------------------------------------------------------

def gate_key(i):
    return GATE_PREFIX + b"%05d" % i


def gate_value(i, generation):
    """Key i's value of `generation`: deterministic, 1..MAX_VALUE bytes, never a key."""
    length = 1 + (i * 37 + generation * 11) % MAX_VALUE
    seed = hashlib.sha256(b"%d:%d" % (generation, i)).hexdigest().encode()
    return (b"v" + seed * (length // len(seed) + 1))[:length]


class Gate:
    """The gate's record: per phase its requests and mismatches, the first MAX_PROBLEMS problems."""

    def __init__(self):
        self.phases, self.problems = {}, []

    def check(self, phase, ok, text):
        entry = self.phases.setdefault(phase, dict(requests=0, mismatches=0))
        entry["requests"] += 1
        if not ok:
            entry["mismatches"] += 1
            if len(self.problems) < MAX_PROBLEMS:
                self.problems.append(f"{phase}: {text}")

    def problem(self, text):
        self.problems.append(text)


def connect(host, port, owners, timeout):
    """Connections until every owner 0..owners-1 serves one: (connections, problems)."""
    connections = []
    while len(connections) < MAX_CONNECTIONS:
        connections.append(Connection(host, port, timeout))
        seen = {c.owner for c in connections}
        if len(connections) >= MIN_CONNECTIONS and seen >= set(range(owners)):
            break
    seen = sorted({c.owner for c in connections})
    problems = []
    if not set(seen) <= set(range(owners)):
        problems.append(f"handshakes name owners {seen}, the server has {owners}")
    missing = sorted(set(range(owners)) - set(seen))
    if missing:
        problems.append(f"owners {missing} served none of {len(connections)} connections")
    return connections, problems


def scan_all(connections, record, phase, expected):
    """Every row from GATE_PREFIX on, SCAN_COUNT a scan, against `expected` (sorted (key, value))."""
    rows, first, scans = [], GATE_PREFIX, 0
    while True:
        answer = connections[scans % len(connections)].call([[SCAN, first, SCAN_COUNT]])[0]
        scans += 1
        pairs = [(answer[k], answer[k + 1]) for k in range(0, len(answer) - 1, 2)]
        ours = [pair for pair in pairs if pair[0].startswith(GATE_PREFIX)]
        record.check(phase, len(answer) % 2 == 0 and len(pairs) <= SCAN_COUNT and ours == pairs[:len(ours)],
                     f"scan from {first!r} answered {repr(answer)[:200]}")
        rows += ours
        if len(pairs) < SCAN_COUNT or len(ours) < len(pairs) or scans > len(expected) + 2:
            break
        first = pairs[-1][0] + b"\x00"
    record.check(phase, rows == expected,
                 f"{len(rows)} rows, expected {len(expected)}; first difference at "
                 f"{next((k for k, (a, b) in enumerate(zip(rows, expected)) if a != b), min(len(rows), len(expected)))}")
    return rows


def gate(host, port, owners, keys, timeout):
    """The correctness gate on a fresh server: connections served by every owner, then keys
    gate:00000.. inserted (REPLACE, every fourth by PUT of column 0; Inserted), a fifth replaced
    and a fifth put again (Updated), every key read back (GET), every row scanned in pages of
    SCAN_COUNT and one scan between keys, every seventh removed (true, then false again, and
    false for a key never inserted), the removed ones missing (GET echoes the key) and the rest
    read and scanned back, then every key removed and none left. Returns the record."""
    started = time.monotonic()
    record = Gate()
    connections, values = [], {}

    def store(phase, indices, generation, expect):
        requests = []
        for i in indices:
            values[i] = gate_value(i, generation)
            requests.append([PUT, gate_key(i), 0, values[i]] if (i + generation) % 4 == 3 else
                            [REPLACE, gate_key(i), values[i]])
        for i, request, answer in zip(indices, requests, spread(connections, requests)):
            record.check(phase, answer == [expect], f"{'PUT' if request[0] == PUT else 'REPLACE'} "
                         f"{gate_key(i)!r} answered {answer!r}, not [{expect}]")

    def read(phase, indices):
        requests = [[GET, gate_key(i)] for i in indices]
        for i, answer in zip(indices, spread(connections, requests)):
            want = [values[i]] if i in values else [gate_key(i)]
            record.check(phase, answer == want, f"GET {gate_key(i)!r} answered {repr(answer)[:120]}, "
                         f"expected {repr(want)[:120]}")

    def rows():
        return [(gate_key(i), values[i]) for i in sorted(values)]

    try:
        connections, problems = connect(host, port, owners, timeout)
        record.problems += problems
        everything = list(range(keys))
        store("insert", everything, 0, INSERTED)
        store("update", [i for i in everything if i % 5 == 0], 1, UPDATED)
        store("update", [i for i in everything if i % 5 == 1], 2, UPDATED)
        read("get", everything)
        scan_all(connections, record, "scan", rows())
        middle = keys // 2
        answer = connections[0].call([[SCAN, gate_key(middle) + b"x", 3]])[0]
        want = [part for i in range(middle + 1, min(middle + 4, keys)) for part in (gate_key(i), values[i])]
        record.check("scan", answer == want, f"scan from {gate_key(middle) + b'x'!r} answered {repr(answer)[:200]}")

        removed = [i for i in everything if i % 7 == 0]
        for answer in spread(connections, [[REMOVE, gate_key(i)] for i in removed]):
            record.check("remove", answer == [True], f"REMOVE answered {answer!r}, not [true]")
        for i in removed:
            del values[i]
        for answer in spread(connections, [[REMOVE, gate_key(i)] for i in removed] +
                             [[REMOVE, GATE_PREFIX + b"never"]]):
            record.check("remove", answer == [False], f"REMOVE of a missing key answered {answer!r}, not [false]")
        read("get-after-remove", everything)
        scan_all(connections, record, "scan-after-remove", rows())

        rest = sorted(values)
        for answer in spread(connections, [[REMOVE, gate_key(i)] for i in rest]):
            record.check("remove-all", answer == [True], f"REMOVE answered {answer!r}, not [true]")
        values.clear()
        answer = connections[0].call([[SCAN, GATE_PREFIX, 10]])[0]
        record.check("remove-all", not any(isinstance(part, bytes) and part.startswith(GATE_PREFIX)
                                           for part in answer[::2]), f"scan after removing all: {repr(answer)[:200]}")
    except (OSError, ProtocolError) as error:
        record.problem(f"{type(error).__name__}: {error}")
    finally:
        for connection in connections:
            connection.close()
    per_owner = {}
    for connection in connections:
        entry = per_owner.setdefault(str(connection.owner), dict(connections=0, requests=0))
        entry["connections"] += 1
        entry["requests"] += connection.requests
    idle = sorted(int(owner) for owner, entry in per_owner.items() if entry["requests"] == 0)
    if idle and not record.problems:
        record.problem(f"owners {idle} answered no gate request")
    return dict(keys=keys, owners=owners, connections=len(connections),
                row_types=sorted({c.row_type for c in connections}), per_owner=per_owner, phases=record.phases,
                problems=record.problems, seconds=round(time.monotonic() - started, 3))


# -- the load's key set -------------------------------------------------------

def load_key(i):
    """Xylem's key i (its default prefix)."""
    return b"key:%d" % i


def preload(host, port, keys, value_size, timeout):
    """Keys key:0..key:<keys-1>, each of value_size bytes 'x' (as Xylem writes values), REPLACEd
    over PRELOAD_CONNECTIONS (Inserted), then PRELOAD_SAMPLES of them and the last read back."""
    started = time.monotonic()
    problems, inserted = [], 0
    connections = []
    try:
        connections = [Connection(host, port, timeout) for _ in range(PRELOAD_CONNECTIONS)]
        value = b"x" * value_size
        step = 10000
        for first in range(0, keys, step):
            batch = [[REPLACE, load_key(i), value] for i in range(first, min(first + step, keys))]
            for request, answer in zip(batch, spread(connections, batch)):
                if answer == [INSERTED]:
                    inserted += 1
                elif len(problems) < MAX_PROBLEMS:
                    problems.append(f"REPLACE {request[1]!r} answered {answer!r}, not [{INSERTED}]")
        samples = sorted(set(range(0, keys, max(1, keys // PRELOAD_SAMPLES))) | {keys - 1})
        for i, answer in zip(samples, spread(connections, [[GET, load_key(i)] for i in samples])):
            if answer != [value] and len(problems) < MAX_PROBLEMS:
                problems.append(f"GET {load_key(i)!r} answered {repr(answer)[:120]}")
    except (OSError, ProtocolError) as error:
        problems.append(f"{type(error).__name__}: {error}")
    finally:
        for connection in connections:
            connection.close()
    seconds = time.monotonic() - started
    return dict(keys=keys, value_size=value_size, inserted=inserted, connections=len(connections),
                problems=problems, seconds=round(seconds, 3), rate=round(keys / seconds) if seconds else None)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("probe", "gate", "preload"))
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--timeout", type=float, required=True)
    parser.add_argument("--owners", type=int)
    parser.add_argument("--keys", type=int)
    parser.add_argument("--value-size", type=int)
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    if args.command == "probe":
        try:
            connection = Connection(args.host, args.port, args.timeout)
        except (OSError, ProtocolError) as error:
            print(f"probe: {type(error).__name__}: {error}", file=sys.stderr)
            return 1
        print(f"owner {connection.owner}, rows {connection.row_type}")
        connection.close()
        return 0
    if args.command == "gate":
        result, name = gate(args.host, args.port, args.owners, args.keys, args.timeout), "gate.json"
    else:
        result, name = preload(args.host, args.port, args.keys, args.value_size, args.timeout), "preload.json"
    Path(args.out).mkdir(parents=True, exist_ok=True)
    (Path(args.out) / name).write_text(json.dumps(result, indent=2) + "\n")
    for problem in result["problems"]:
        print(f"{args.command}: {problem}", file=sys.stderr)
    return 1 if result["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
