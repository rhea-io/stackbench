"""A client of memcached (benchmarks/memcached) over its text protocol and, on the same listener,
its binary protocol (memcached fixes a connection's protocol by its first request, so each
protocol has connections of its own). Every connection learns its owner, the executor serving it,
from `stats conns` (its `<id>:owner`, matched by the client's address). Standard library only;
the guest runs it from the client namespace:

    memcached_client.py probe --host H --port P --timeout S
    memcached_client.py gate --host H --port P --owners N --keys K --out DIR --timeout S [--stock]
    memcached_client.py preload --host H --port P --keys N --value-size B --out DIR --timeout S
    memcached_client.py owners --host H --port P --timeout S

probe: one `version`. gate: the correctness gate (gate()), written to DIR/gate.json; with --stock
on upstream memcached, whose stats name no owner (N is its threads). preload: the load's key set
(preload()), written to DIR/preload.json. owners: `stats owners` on a connection of its own
(owners()), printed as JSON. Each exits 0 only without a problem.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import socket
import struct
import sys
import threading
import time

# The gate's connections, all open at once: at least MIN_CONNECTIONS, opened one by one until
# every owner serves one (stats conns names it), at most MAX_CONNECTIONS.
MIN_CONNECTIONS, MAX_CONNECTIONS = 8, 256
# Requests in flight on one connection, and the most bytes of one batch of them.
DEPTH, BATCH_BYTES = 32, 1 << 20
MAX_LINE = 1 << 16
MAX_PROBLEMS = 20

TEXT_PREFIX, BINARY_PREFIX = b"gate:text:", b"gate:bin:"
# Value lengths: 0..MAX_SMALL-1, but every LARGE_EVERY-th key's is one of LARGE in turn, up to
# memcached's default 1 MiB item: values across slab classes and chunked items (above 512 KiB).
MAX_SMALL, LARGE_EVERY = 1500, 256
LARGE = (16384, 100000, 524289, 1000000)
# Keys of one multi-get (beside a missing one in their middle), and counters per protocol.
MULTI_KEYS, COUNTERS = 16, 64
MAX_U64 = (1 << 64) - 1
NON_NUMERIC = b"CLIENT_ERROR cannot increment or decrement non-numeric value"

# memcached's binary protocol (protocol_binary.h): opcodes and statuses.
GET, SET, ADD, REPLACE, DELETE, INCREMENT, DECREMENT, NOOP, GETKQ = 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, \
    0x0a, 0x0d
OK, KEY_ENOENT, KEY_EEXISTS, DELTA_BADVAL = 0x00, 0x01, 0x02, 0x06
HEADER = struct.Struct("!BBHBBHIIQ")
REQUEST, RESPONSE = 0x80, 0x81
# INCREMENT's expiration that never creates a missing key.
NO_CREATE = 0xffffffff

# The preload's connections and the keys it reads back.
PRELOAD_CONNECTIONS, PRELOAD_SAMPLES = 8, 1000


class ProtocolError(Exception):
    pass


# -- connections --------------------------------------------------------------

class Connection:
    """One TCP connection; `address` is its client side as stats conns writes it, `owner` the
    executor serving it once known, `requests` the requests it answered."""

    def __init__(self, host, port, timeout):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        local = self.sock.getsockname()
        self.address = f"tcp:{local[0]}:{local[1]}"
        self.buffer, self.owner, self.requests = bytearray(), None, 0

    def close(self):
        self.sock.close()

    def fill(self):
        chunk = self.sock.recv(1 << 20)
        if not chunk:
            raise ProtocolError("the server closed the connection")
        self.buffer += chunk

    def line(self):
        """The next reply line, without its CRLF."""
        while True:
            end = self.buffer.find(b"\r\n")
            if end >= 0:
                found = bytes(self.buffer[:end])
                del self.buffer[:end + 2]
                return found
            if len(self.buffer) > MAX_LINE:
                raise ProtocolError(f"a reply line longer than {MAX_LINE} bytes: {bytes(self.buffer[:100])!r}")
            self.fill()

    def exact(self, n):
        while len(self.buffer) < n:
            self.fill()
        found = bytes(self.buffer[:n])
        del self.buffer[:n]
        return found

    def call(self, payload):
        self.sock.sendall(payload)

    # -- text replies -------------------------------------------------------

    def values(self):
        """A get's values up to END: [(key, flags, data)]."""
        found = []
        while True:
            head = self.line()
            if head == b"END":
                return found
            parts = head.split(b" ")
            if len(parts) != 4 or parts[0] != b"VALUE" or not parts[2].isdigit() or not parts[3].isdigit():
                raise ProtocolError(f"a get answered {head[:200]!r}")
            data = self.exact(int(parts[3]) + 2)
            if data[-2:] != b"\r\n":
                raise ProtocolError(f"the value of {parts[1]!r} does not end in CRLF")
            found.append((parts[1], int(parts[2]), data[:-2]))

    def stats(self, which=b""):
        """`stats [which]`: {name: value} (str)."""
        self.call(b"stats" + (b" " + which if which else b"") + b"\r\n")
        found = {}
        while (head := self.line()) != b"END":
            parts = head.split(b" ", 2)
            if len(parts) != 3 or parts[0] != b"STAT":
                raise ProtocolError(f"stats {which.decode()} answered {head[:200]!r}")
            found[parts[1].decode()] = parts[2].decode(errors="replace")
        return found

    # -- binary replies -----------------------------------------------------

    def binary(self, opcode):
        """The next binary reply, which must answer `opcode`: (status, key, extras, value)."""
        magic, found, keylen, extlen, _, status, size, _, _ = HEADER.unpack(self.exact(HEADER.size))
        if magic != RESPONSE or found != opcode or keylen + extlen > size:
            raise ProtocolError(f"binary request 0x{opcode:02x} answered magic 0x{magic:02x} opcode 0x{found:02x}")
        body = self.exact(size)
        return status, body[extlen:extlen + keylen], body[:extlen], body[extlen + keylen:]

    def bin_status(self, opcode):
        return self.binary(opcode)[0]

    def bin_get(self):
        """A GET: (OK, flags, value), or (status,)."""
        status, _, extras, value = self.binary(GET)
        if status != OK:
            return (status,)
        if len(extras) != 4:
            raise ProtocolError(f"a GET answered {len(extras)} bytes of extras")
        return status, struct.unpack("!I", extras)[0], value

    def bin_counter(self, opcode):
        """An INCREMENT or DECREMENT: (OK, the new value), or (status,)."""
        status, _, _, value = self.binary(opcode)
        if status != OK:
            return (status,)
        if len(value) != 8:
            raise ProtocolError(f"a counter answered {len(value)} bytes")
        return status, struct.unpack("!Q", value)[0]

    def bin_multi(self):
        """GETKQs up to their NOOP: the hits [(key, flags, value)] (misses are quiet)."""
        found = []
        while True:
            magic, opcode, keylen, extlen, _, status, size, _, _ = HEADER.unpack(self.exact(HEADER.size))
            body = self.exact(size)
            if magic != RESPONSE or opcode not in (GETKQ, NOOP) or status != OK or keylen + extlen > size:
                raise ProtocolError(f"a multi-get answered opcode 0x{opcode:02x} status 0x{status:02x}")
            if opcode == NOOP:
                return found
            found.append((body[extlen:extlen + keylen], struct.unpack("!I", body[:extlen])[0],
                          body[extlen + keylen:]))


def store(command, key, flags, value):
    return b"%s %s %d 0 %d\r\n%s\r\n" % (command, key, flags, len(value), value)


def binary(opcode, key=b"", extras=b"", value=b""):
    return HEADER.pack(REQUEST, opcode, len(key), len(extras), 0, 0, len(key) + len(extras) + len(value), 0, 0) \
        + extras + key + value


def bin_store(opcode, key, flags, value):
    return binary(opcode, key, struct.pack("!II", flags, 0), value)


def bin_counter(opcode, key, delta, initial=0, expiration=0):
    return binary(opcode, key, struct.pack("!QQI", delta, initial, expiration))


# -- requests over connections --------------------------------------------------

def run(connections, jobs, shift, check):
    """Every job (a list of requests (payload, reader, expected, label)) in order on connection
    (k + shift) mod n, its k-th: each connection's requests pipelined DEPTH (at most BATCH_BYTES)
    at a time, the connections at once; check(request, answer) for each answer, in order per
    connection. Raises the first connection's error (OSError, ProtocolError)."""
    mine = [[] for _ in connections]
    for k, job in enumerate(jobs):
        mine[(k + shift) % len(connections)] += job

    def drive(connection, requests):
        first = 0
        while first < len(requests):
            end, size = first, 0
            while end < len(requests) and end - first < DEPTH and (end == first or size < BATCH_BYTES):
                size += len(requests[end][0])
                end += 1
            connection.call(b"".join(request[0] for request in requests[first:end]))
            for request in requests[first:end]:
                answer = request[1](connection)
                connection.requests += 1
                check(request, answer)
            first = end

    with ThreadPoolExecutor(max_workers=len(connections)) as pool:
        for future in [pool.submit(drive, c, r) for c, r in zip(connections, mine) if r]:
            future.result()


def owners_of(connection):
    """stats conns: {client address: owner} of the connections of executors."""
    fields = {}
    for name, value in connection.stats(b"conns").items():
        identity, _, field = name.rpartition(":")
        fields.setdefault(identity, {})[field] = value
    return {entry["addr"]: int(entry["owner"]) for entry in fields.values()
            if entry.get("state") != "conn_listening" and "addr" in entry and entry.get("owner", "").isdigit()}


def owners(connection):
    """stats owners: dict(self: the owner serving `connection`, owners: [dict(accepted: the TCP
    connections it accepted so far, this one too)], by owner)."""
    fields = connection.stats(b"owners")
    accepted = {name.removesuffix(":accepted"): value for name, value in fields.items() if name != "self"}
    count = len(accepted)
    if not count or set(accepted) != {str(owner) for owner in range(count)} or \
            not all(value.isdigit() for value in accepted.values()) or \
            not fields.get("self", "").isdigit() or int(fields["self"]) >= count:
        raise ProtocolError(f"stats owners answered {fields}")
    return dict(self=int(fields["self"]), owners=[dict(accepted=int(accepted[str(owner)])) for owner in range(count)])


def version(connection):
    """The text protocol's first request."""
    connection.call(b"version\r\n")
    answer = connection.line()
    if not answer.startswith(b"VERSION "):
        raise ProtocolError(f"version answered {answer[:200]!r}")
    return answer[8:].decode(errors="replace")


def noop(connection):
    """The binary protocol's first request."""
    connection.call(binary(NOOP))
    status = connection.bin_status(NOOP)
    if status != OK:
        raise ProtocolError(f"NOOP answered status 0x{status:02x}")


def connect(host, port, owners, timeout, first, control=None, stock=False):
    """Connections, each answered its `first` request (version or noop, which fixes its protocol),
    until every owner 0..owners-1 serves one, as `control` (a text connection; else the first of
    these) lists them: (connections, problems), every connection's owner set. On `stock` memcached,
    whose stats conns names no owner, MIN_CONNECTIONS of them, owners unknown (None)."""
    connections, name = [], first.__name__
    if stock:
        connections = [Connection(host, port, timeout) for _ in range(MIN_CONNECTIONS)]
        for connection in connections:
            first(connection)
        return connections, []
    while len(connections) < MAX_CONNECTIONS:
        fresh = [Connection(host, port, timeout) for _ in range(max(1, MIN_CONNECTIONS - len(connections)))]
        connections += fresh
        for connection in fresh:
            first(connection)
        listed = owners_of(control or connections[0])
        for connection in connections:
            connection.owner = listed.get(connection.address)
        if all(c.owner is not None for c in connections) and {c.owner for c in connections} >= set(range(owners)):
            break
    problems = []
    unlisted = [c.address for c in connections if c.owner is None]
    if unlisted:
        problems.append(f"stats conns names no owner of {len(unlisted)} {name} connections, e.g. {unlisted[:3]}")
    seen = sorted({c.owner for c in connections if c.owner is not None})
    if not set(seen) <= set(range(owners)):
        problems.append(f"stats conns names owners {seen} of {name} connections, the server has {owners}")
    missing = sorted(set(range(owners)) - set(seen))
    if missing:
        problems.append(f"owners {missing} served none of {len(connections)} {name} connections")
    return connections, problems


# -- the gate -----------------------------------------------------------------

def key(prefix, i):
    return prefix + b"%05d" % i


def flags(i):
    return (i * 2654435761) & 0xffffffff


def size(i, generation):
    if i % LARGE_EVERY == LARGE_EVERY - 1:
        return LARGE[(i // LARGE_EVERY + generation) % len(LARGE)]
    return (i * 37 + generation * 11) % MAX_SMALL


def value(i, generation):
    """Key i's value of `generation`: deterministic bytes (CRLF and NUL among them), size()."""
    n = size(i, generation)
    seed = hashlib.sha256(b"%d:%d" % (generation, i)).digest() + b"\r\n\x00"
    return (seed * (n // len(seed) + 1))[:n]


class Gate:
    """The gate's record: per phase its requests and mismatches, the first MAX_PROBLEMS problems."""

    def __init__(self):
        self.phases, self.problems, self.lock = {}, [], threading.Lock()

    def check(self, phase, ok, text):
        with self.lock:
            entry = self.phases.setdefault(phase, dict(requests=0, mismatches=0))
            entry["requests"] += 1
            if not ok:
                entry["mismatches"] += 1
                if len(self.problems) < MAX_PROBLEMS:
                    self.problems.append(f"{phase}: {text}")

    def problem(self, text):
        with self.lock:
            self.problems.append(text)

    def run(self, phase, connections, jobs, shift=0):
        def check(request, answer):
            self.check(phase, answer == request[2], f"{request[3]} answered {repr(answer)[:160]}, expected "
                                                    f"{repr(request[2])[:160]}")
        run(connections, jobs, shift, check)


def text_get(k, stored):
    want = [(k, *stored[k])] if k in stored else []
    return (b"get %s\r\n" % k, Connection.values, want, f"get {k.decode()}")


def bin_get(k, stored):
    want = (OK, *stored[k]) if k in stored else (KEY_ENOENT,)
    return (binary(GET, k), Connection.bin_get, want, f"binary GET {k.decode()}")


def text_phases(record, connections, keys, stored):
    """set, get, multi-get, miss, add, replace, delete and counters in the text protocol."""
    every = range(keys)
    t = [key(TEXT_PREFIX, i) for i in every]
    one = lambda request: [request]  # noqa: E731
    for i in every:
        stored[t[i]] = (flags(i), value(i, 0))
    record.run("set", connections, [one((store(b"set", t[i], *stored[t[i]]), Connection.line, b"STORED",
                                         f"set {t[i].decode()}")) for i in every])
    # read on another connection than the one that wrote
    record.run("get", connections, [one(text_get(k, stored)) for k in t], shift=1)
    groups = []
    for first in range(0, keys, MULTI_KEYS):
        group = t[first:first + MULTI_KEYS]
        asked = group[:len(group) // 2] + [TEXT_PREFIX + b"never"] + group[len(group) // 2:]
        groups.append(one((b"get " + b" ".join(asked) + b"\r\n", Connection.values,
                           [(k, *stored[k]) for k in group], f"get of {len(asked)} keys from {group[0].decode()}")))
    record.run("multi-get", connections, groups, shift=2)
    record.run("miss", connections, [one(text_get(TEXT_PREFIX + b"miss:%d" % j, stored)) for j in range(64)])

    added = [key(TEXT_PREFIX + b"add:", j) for j in range(keys // 8)]
    jobs = [one((store(b"add", t[i], flags(i), value(i, 1)), Connection.line, b"NOT_STORED",
                 f"add of the existing {t[i].decode()}")) for i in every if i % 5 == 0]
    for j, k in enumerate(added):
        stored[k] = (flags(j + 1), value(j, 3))
        jobs.append(one((store(b"add", k, *stored[k]), Connection.line, b"STORED", f"add {k.decode()}")))
    record.run("add", connections, jobs)
    record.run("add-get", connections, [one(text_get(k, stored)) for k in t[::5] + added], shift=3)

    missing = [key(TEXT_PREFIX + b"replace:", j) for j in range(keys // 8)]
    jobs = []
    for i in every:
        if i % 5 == 1:
            stored[t[i]] = (flags(i + 1), value(i, 2))
            jobs.append(one((store(b"replace", t[i], *stored[t[i]]), Connection.line, b"STORED",
                             f"replace {t[i].decode()}")))
    jobs += [one((store(b"replace", k, 0, b"r"), Connection.line, b"NOT_STORED",
                  f"replace of the missing {k.decode()}")) for k in missing]
    record.run("replace", connections, jobs)
    record.run("replace-get", connections, [one(text_get(k, stored)) for k in t[1::5] + missing], shift=4)

    deleted = [t[i] for i in every if i % 7 == 0]
    for k in deleted:
        del stored[k]
    record.run("delete", connections, [one((b"delete %s\r\n" % k, Connection.line, b"DELETED", f"delete {k.decode()}"))
                                        for k in deleted])
    record.run("delete-again", connections, [one((b"delete %s\r\n" % k, Connection.line, b"NOT_FOUND",
                                                  f"delete of the deleted {k.decode()}")) for k in deleted], shift=1)
    record.run("get-after-delete", connections, [one(text_get(k, stored)) for k in t], shift=5)

    def counter(j):
        c, n = TEXT_PREFIX + b"counter:%d" % j, TEXT_PREFIX + b"letters:%d" % j
        line = Connection.line
        # memcached rewrites a shorter result in place, padded with spaces
        padded = lambda conn: [(k, f, v.rstrip(b" ")) for k, f, v in conn.values()]  # noqa: E731
        return [(store(b"set", c, 0, b"10"), line, b"STORED", f"set {c.decode()}"),
                (b"incr %s 5\r\n" % c, line, b"15", f"incr {c.decode()} 5"),
                (b"decr %s 3\r\n" % c, line, b"12", f"decr {c.decode()} 3"),
                (b"decr %s 100\r\n" % c, line, b"0", f"decr {c.decode()} 100"),
                (b"get %s\r\n" % c, padded, [(c, 0, b"0")], f"get {c.decode()}"),
                (b"incr %s %d\r\n" % (c, MAX_U64), line, b"%d" % MAX_U64, f"incr {c.decode()} 2^64-1"),
                (b"incr %s 1\r\n" % c, line, b"0", f"incr {c.decode()} 1 past 2^64-1"),
                (b"incr %s 1\r\n" % (c + b":missing"), line, b"NOT_FOUND", "incr of a missing key"),
                (store(b"set", n, 0, b"abc"), line, b"STORED", f"set {n.decode()}"),
                (b"incr %s 1\r\n" % n, line, NON_NUMERIC, f"incr of the non-numeric {n.decode()}"),
                (b"delete %s\r\n" % c, line, b"DELETED", f"delete {c.decode()}"),
                (b"delete %s\r\n" % n, line, b"DELETED", f"delete {n.decode()}")]
    record.run("counters", connections, [counter(j) for j in range(COUNTERS)])


def binary_phases(record, connections, keys, stored):
    """The same in the binary protocol."""
    every = range(keys)
    b = [key(BINARY_PREFIX, i) for i in every]
    one = lambda request: [request]  # noqa: E731
    status = lambda opcode: lambda conn: conn.bin_status(opcode)  # noqa: E731
    for i in every:
        stored[b[i]] = (flags(i + 7), value(i, 4))
    record.run("binary-set", connections, [one((bin_store(SET, b[i], *stored[b[i]]), status(SET), OK,
                                                f"binary SET {b[i].decode()}")) for i in every])
    record.run("binary-get", connections, [one(bin_get(k, stored)) for k in b], shift=1)
    groups = []
    for first in range(0, keys, MULTI_KEYS):
        group = b[first:first + MULTI_KEYS]
        asked = group[:len(group) // 2] + [BINARY_PREFIX + b"never"] + group[len(group) // 2:]
        groups.append(one((b"".join(binary(GETKQ, k) for k in asked) + binary(NOOP), Connection.bin_multi,
                           [(k, *stored[k]) for k in group], f"GETKQ of {len(asked)} keys from {group[0].decode()}")))
    record.run("binary-multi-get", connections, groups, shift=2)
    record.run("binary-miss", connections, [one(bin_get(BINARY_PREFIX + b"miss:%d" % j, stored)) for j in range(64)])

    added = [key(BINARY_PREFIX + b"add:", j) for j in range(keys // 8)]
    jobs = [one((bin_store(ADD, b[i], flags(i), value(i, 5)), status(ADD), KEY_EEXISTS,
                 f"binary ADD of the existing {b[i].decode()}")) for i in every if i % 5 == 0]
    for j, k in enumerate(added):
        stored[k] = (flags(j + 3), value(j, 6))
        jobs.append(one((bin_store(ADD, k, *stored[k]), status(ADD), OK, f"binary ADD {k.decode()}")))
    record.run("binary-add", connections, jobs)
    record.run("binary-add-get", connections, [one(bin_get(k, stored)) for k in b[::5] + added], shift=3)

    missing = [key(BINARY_PREFIX + b"replace:", j) for j in range(keys // 8)]
    jobs = []
    for i in every:
        if i % 5 == 1:
            stored[b[i]] = (flags(i + 9), value(i, 7))
            jobs.append(one((bin_store(REPLACE, b[i], *stored[b[i]]), status(REPLACE), OK,
                             f"binary REPLACE {b[i].decode()}")))
    jobs += [one((bin_store(REPLACE, k, 0, b"r"), status(REPLACE), KEY_ENOENT,
                  f"binary REPLACE of the missing {k.decode()}")) for k in missing]
    record.run("binary-replace", connections, jobs)
    record.run("binary-replace-get", connections, [one(bin_get(k, stored)) for k in b[1::5] + missing], shift=4)

    deleted = [b[i] for i in every if i % 7 == 0]
    for k in deleted:
        del stored[k]
    record.run("binary-delete", connections, [one((binary(DELETE, k), status(DELETE), OK,
                                                   f"binary DELETE {k.decode()}")) for k in deleted])
    record.run("binary-delete-again", connections, [one((binary(DELETE, k), status(DELETE), KEY_ENOENT,
                                                         f"binary DELETE of the deleted {k.decode()}"))
                                                    for k in deleted], shift=1)
    record.run("binary-get-after-delete", connections, [one(bin_get(k, stored)) for k in b], shift=5)

    def counter(j):
        c, n = BINARY_PREFIX + b"counter:%d" % j, BINARY_PREFIX + b"letters:%d" % j
        incr = lambda conn: conn.bin_counter(INCREMENT)  # noqa: E731
        decr = lambda conn: conn.bin_counter(DECREMENT)  # noqa: E731
        return [(bin_counter(INCREMENT, c, 5, 10), incr, (OK, 10), f"binary INCREMENT creating {c.decode()}"),
                (bin_counter(INCREMENT, c, 5), incr, (OK, 15), f"binary INCREMENT {c.decode()} 5"),
                (bin_counter(DECREMENT, c, 20), decr, (OK, 0), f"binary DECREMENT {c.decode()} 20"),
                (bin_counter(INCREMENT, c, MAX_U64), incr, (OK, MAX_U64), f"binary INCREMENT {c.decode()} 2^64-1"),
                (bin_counter(INCREMENT, c, 1), incr, (OK, 0), f"binary INCREMENT {c.decode()} 1 past 2^64-1"),
                (bin_counter(INCREMENT, c + b":missing", 1, 0, NO_CREATE), incr, (KEY_ENOENT,),
                 "binary INCREMENT of a missing key"),
                (bin_store(SET, n, 0, b"abc"), status(SET), OK, f"binary SET {n.decode()}"),
                (bin_counter(INCREMENT, n, 1), incr, (DELTA_BADVAL,), f"binary INCREMENT of the non-numeric "
                                                                      f"{n.decode()}"),
                (binary(DELETE, c), status(DELETE), OK, f"binary DELETE {c.decode()}"),
                (binary(DELETE, n), status(DELETE), OK, f"binary DELETE {n.decode()}")]
    record.run("binary-counters", connections, [counter(j) for j in range(COUNTERS)])


def gate(host, port, owners, keys, timeout, stock=False):
    """The correctness gate on a fresh server: per protocol concurrent connections (connect())
    served by every owner (on `stock` memcached: by its `owners` threads, owners unknown), then in
    the text protocol (keys gate:text:00000..) every key set with its flags and a value of 0 bytes
    to 1 MB, read back on another connection, multi-gets with a missing key among them, misses, add
    (NOT_STORED on an existing key, STORED on new ones), replace (STORED, NOT_STORED on a missing
    key), delete (DELETED, then NOT_FOUND) and counters (incr, decr to 0, the 2^64 wrap, a missing
    and a non-numeric key); the same in the binary protocol (keys gate:bin:...); each protocol's
    keys read in the other; every key deleted and no item left, no eviction. Each phase runs its
    requests over all connections at once. Returns the record (stock: per_owner null)."""
    started = time.monotonic()
    record = Gate()
    texts, binaries, settings, stats = [], [], None, None
    stored = {}
    try:
        texts, problems = connect(host, port, owners, timeout, version, stock=stock)
        record.problems += problems
        binaries, problems = connect(host, port, owners, timeout, noop, texts[0], stock=stock)
        record.problems += problems
        settings = texts[0].stats(b"settings")
        text_phases(record, texts, keys, stored)
        binary_phases(record, binaries, keys, stored)
        one = lambda request: [request]  # noqa: E731
        record.run("cross", texts, [one(text_get(k, stored)) for k in sorted(stored) if k.startswith(BINARY_PREFIX)],
                   shift=6)
        record.run("cross", binaries, [one(bin_get(k, stored)) for k in sorted(stored) if k.startswith(TEXT_PREFIX)],
                   shift=6)
        record.run("delete-all", texts, [one((b"delete %s\r\n" % k, Connection.line, b"DELETED",
                                              f"delete {k.decode()}")) for k in sorted(stored)])
        stored.clear()
        stats = texts[0].stats()
        found = {name: stats.get(name) for name in ("curr_items", "evictions", "threads")}
        record.check("delete-all", found == dict(curr_items="0", evictions="0", threads=str(owners)),
                     f"stats {found}, expected no item, no eviction and {owners} threads")
    except (OSError, ProtocolError) as error:
        record.problem(f"{type(error).__name__}: {error}")
    finally:
        for connection in texts + binaries:
            connection.close()
    per_owner = None
    if not stock:
        per_owner = {}
        for connection in texts + binaries:
            entry = per_owner.setdefault(str(connection.owner), dict(connections=0, requests=0))
            entry["connections"] += 1
            entry["requests"] += connection.requests
        idle = sorted(owner for owner, entry in per_owner.items() if entry["requests"] == 0)
        if idle and not record.problems:
            record.problem(f"owners {idle} answered no gate request")
    return dict(keys=keys, owners=owners, stock=stock, connections=dict(text=len(texts), binary=len(binaries)),
                per_owner=per_owner, phases=record.phases, settings=settings, stats=stats, problems=record.problems,
                seconds=round(time.monotonic() - started, 3))


# -- the load's key set -------------------------------------------------------

def load_key(i):
    """Xylem's key i (its default prefix)."""
    return b"key:%d" % i


def preload(host, port, keys, value_size, timeout, load_key):
    """Keys load_key(0)..load_key(keys-1), each of value_size bytes 'x' and flags 0 (as Xylem's set writes
    them), added (STORED: none existed) over PRELOAD_CONNECTIONS, PRELOAD_SAMPLES of them and the
    last read back, then exactly `keys` items and no eviction."""
    started = time.monotonic()
    problems, inserted, lock = [], [0], threading.Lock()
    connections, stats = [], None
    data = b"x" * value_size

    def check(request, answer):
        with lock:
            if answer == request[2]:
                inserted[0] += request[2] == b"STORED"
            elif len(problems) < MAX_PROBLEMS:
                problems.append(f"{request[3]} answered {repr(answer)[:120]}")

    try:
        connections = [Connection(host, port, timeout) for _ in range(PRELOAD_CONNECTIONS)]
        run(connections, [[(store(b"add", load_key(i), 0, data), Connection.line, b"STORED",
                            f"add {load_key(i).decode()}")] for i in range(keys)], 0, check)
        samples = sorted(set(range(0, keys, max(1, keys // PRELOAD_SAMPLES))) | {keys - 1})
        run(connections, [[(b"get %s\r\n" % load_key(i), Connection.values, [(load_key(i), 0, data)],
                            f"get {load_key(i).decode()}")] for i in samples], 1, check)
        stats = connections[0].stats()
        found = {name: stats.get(name) for name in ("curr_items", "evictions")}
        if found != dict(curr_items=str(keys), evictions="0"):
            problems.append(f"stats {found} after the preload, expected {keys} items and no eviction")
    except (OSError, ProtocolError) as error:
        problems.append(f"{type(error).__name__}: {error}")
    finally:
        for connection in connections:
            connection.close()
    seconds = time.monotonic() - started
    return dict(keys=keys, value_size=value_size, inserted=inserted[0], connections=len(connections),
                stats=stats, problems=problems, seconds=round(seconds, 3),
                rate=round(keys / seconds) if seconds else None)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("probe", "gate", "preload", "owners"))
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--timeout", type=float, required=True)
    parser.add_argument("--owners", type=int)
    parser.add_argument("--keys", type=int)
    parser.add_argument("--value-size", type=int)
    parser.add_argument("--out")
    parser.add_argument("--stock", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "probe":
        try:
            connection = Connection(args.host, args.port, args.timeout)
            print(f"version {version(connection)}")
            connection.close()
        except (OSError, ProtocolError) as error:
            print(f"probe: {type(error).__name__}: {error}", file=sys.stderr)
            return 1
        return 0
    if args.command == "owners":
        try:
            connection = Connection(args.host, args.port, args.timeout)
            print(json.dumps(owners(connection)))
            connection.close()
        except (OSError, ProtocolError) as error:
            print(f"owners: {type(error).__name__}: {error}", file=sys.stderr)
            return 1
        return 0
    if args.command == "gate":
        result, name = gate(args.host, args.port, args.owners, args.keys, args.timeout, args.stock), "gate.json"
    else:
        result, name = preload(args.host, args.port, args.keys, args.value_size, args.timeout, load_key), "preload.json"
    Path(args.out).mkdir(parents=True, exist_ok=True)
    (Path(args.out) / name).write_text(json.dumps(result, indent=2) + "\n")
    for problem in result["problems"]:
        print(f"{args.command}: {problem}", file=sys.stderr)
    return 1 if result["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
