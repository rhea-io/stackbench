"""A client of clickhouse-server's native TCP protocol (the protocol clickhouse-client speaks) at
protocol revision 54453, field for field as Xylem's protocol = "clickhouse" speaks it
(xylem-protocols/src/clickhouse/wire.rs at 4d71bc9): a Hello with database, user and password,
then one query at a time, each a Query packet (stage Complete, no compression, settings marked
important) and the empty Data block that ends the external tables, answered by packets until
EndOfStream or an Exception. 54453 is the last revision before custom serializations, so every
column comes in its default layout. Result blocks are decoded for the column types the plugin's
queries and the server's ProfileEvents and Log blocks use. Standard library only; the guest runs
it from the client namespace:

    clickhouse_client.py probe --host H --port P --timeout S
    clickhouse_client.py setup --host H --port P --rows N --out DIR --timeout S
    clickhouse_client.py gate --host H --port P --owners N --rows N --accepts LOG --out DIR --timeout S

probe: a login and SELECT 1. setup: the dataset (setup()), written to DIR/setup.json. gate: the
correctness gate (gate()), written to DIR/gate.json; with owners, LOG is the server's output, whose
CH_NATIVE_ACCEPT lines (benchmarks/clickhouse/native/owner.c) name each connection's owner. Each
exits 0 only without a problem.
"""
import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import socket
import struct
import sys
import time

# The revision this client speaks, the oldest it takes from a server, and the revisions that add
# fields it reads or writes (ProtocolDefines.h's DBMS_MIN_REVISION_WITH_* names).
REVISION, MIN_REVISION = 54453, 54429
WITH_INTERSERVER_SECRET, WITH_OPENTELEMETRY, WITH_DISTRIBUTED_DEPTH = 54441, 54442, 54448
WITH_INITIAL_QUERY_START_TIME, WITH_PARALLEL_REPLICAS = 54449, 54453
CLIENT_NAME, CLIENT_VERSION = "stackbench", (1, 0, 0)
# Client packets (Protocol::Client) and server packets (Protocol::Server).
HELLO, QUERY, DATA = 0, 1, 2
SERVER = dict(HELLO=0, DATA=1, EXCEPTION=2, PROGRESS=3, PONG=4, END_OF_STREAM=5, PROFILE_INFO=6, TOTALS=7,
              EXTREMES=8, TABLES_STATUS_RESPONSE=9, LOG=10, TABLE_COLUMNS=11, PART_UUIDS=12,
              READ_TASK_REQUEST=13, PROFILE_EVENTS=14)
PACKET_NAMES = {number: name for name, number in SERVER.items()}
STAGE_COMPLETE = 2
# Fixed-width column types by struct format; DateTime('zone'), Enum8(...) and Enum16(...) as
# their storage.
FIXED = {"UInt8": "B", "UInt16": "H", "UInt32": "I", "UInt64": "Q", "Int8": "b", "Int16": "h", "Int32": "i",
         "Int64": "q", "Float32": "f", "Float64": "d", "Bool": "?", "Date": "H", "DateTime": "I"}
PARAMETERS = {"DateTime": "I", "Enum8": "b", "Enum16": "h"}
# ClickHouse's error code of a query on a table that does not exist.
UNKNOWN_TABLE = 60
ACCEPT = re.compile(r"CH_NATIVE_ACCEPT (\{[^}]*\})")

# The dataset (setup()): DATABASE.TABLE, `rows` rows of item(k), k = 0..rows-1, one INSERT ... SELECT.
DATABASE, TABLE = "bench", "items"
CATEGORIES, PRICE_FACTOR, PRICE_MODULUS = 16, 7919, 100000
COLUMNS = (("id", "UInt64"), ("category", "UInt8"), ("price", "UInt32"), ("name", "String"))
VERSION = "26.8.29.10"

# The gate's connections: at least MIN_CONNECTIONS, opened one by one until every owner serves one
# (its CH_NATIVE_ACCEPT line names it), at most MAX_CONNECTIONS; per connection POINTS point
# selects and a range scan of RANGE_ROWS rows.
MIN_CONNECTIONS, MAX_CONNECTIONS = 8, 64
POINTS, RANGE_ROWS = 4, 1000
MAX_PROBLEMS = 20
# The load's queries (load_queries()): LOAD_POINTS point selects, and an aggregate over the first
# AGGREGATE_ROWS rows (one granule of the default index granularity), each with LOAD_SETTINGS.
LOAD_POINTS, AGGREGATE_ROWS = 16, 8192
LOAD_SETTINGS = {"max_threads": 1}
# The server's settings of expression compilation (LLVM JIT) the gate records per load workload, as
# that workload's queries see them (system.settings with the workload's settings); never set here.
JIT_SETTINGS = ("compile_aggregate_expressions", "compile_expressions", "min_count_to_compile_aggregate_expression",
                "min_count_to_compile_expression")
JIT_SQL = f"SELECT name, value FROM system.settings WHERE name IN ({', '.join(map(repr, JIT_SETTINGS))}) ORDER BY name"


class ProtocolError(Exception):
    pass


class ServerError(ProtocolError):
    """An Exception packet where no query runs (the login)."""


# -- encoding -------------------------------------------------------------------

def varuint(value):
    out = bytearray()
    while value >= 0x80:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def string(value):
    value = value.encode() if isinstance(value, str) else value
    return varuint(len(value)) + value


def hello_packet(database, user, password):
    """The client Hello: name, version, REVISION, database and credentials."""
    major, minor, _ = CLIENT_VERSION
    return b"".join([varuint(HELLO), string(CLIENT_NAME), varuint(major), varuint(minor), varuint(REVISION),
                     string(database), string(user), string(password)])


def block_info():
    """A default BlockInfo: not overflows, bucket -1."""
    return varuint(1) + b"\x00" + varuint(2) + struct.pack("<i", -1) + varuint(0)


def query_packet(revision, sql, settings=()):
    """A Query packet for `sql` at `revision`, processed to completion without compression, with
    `settings` ((name, value text), ...) marked important, and the empty Data block that ends the
    external tables (there are none)."""
    major, minor, patch = CLIENT_VERSION
    out = [varuint(QUERY), string(""),
           # client info of an initial query from a TCP client
           b"\x01", string(""), string(""), string("0.0.0.0:0")]
    if revision >= WITH_INITIAL_QUERY_START_TIME:
        out.append(struct.pack("<Q", 0))
    out += [b"\x01", string(""), string(""), string(CLIENT_NAME), varuint(major), varuint(minor), varuint(revision),
            string("")]
    if revision >= WITH_DISTRIBUTED_DEPTH:
        out.append(varuint(0))
    out.append(varuint(patch))
    if revision >= WITH_OPENTELEMETRY:
        out.append(b"\x00")
    if revision >= WITH_PARALLEL_REPLICAS:
        out.append(b"\x00\x00\x00")
    for name, value in settings:
        out += [string(name), varuint(1), string(value)]
    out.append(string(""))
    if revision >= WITH_INTERSERVER_SECRET:
        out.append(string(""))
    out += [varuint(STAGE_COMPLETE), varuint(0), string(sql),
            varuint(DATA), string(""), block_info(), varuint(0), varuint(0)]
    return b"".join(out)


def setting_text(value):
    """A setting's value as the text ClickHouse parses (Xylem's to_text: booleans as 1 and 0)."""
    if type(value) is bool:
        return "1" if value else "0"
    return str(value)


# -- decoding -------------------------------------------------------------------

class Reader:
    """The server's bytes as they arrive: `receive()` returns the next chunk, b"" at the end;
    `consumed` counts the bytes read."""

    def __init__(self, receive):
        self.receive, self.buffer, self.pos, self.consumed = receive, bytearray(), 0, 0

    @classmethod
    def of(cls, data, step=None):
        """A Reader of `data`, `step` bytes per chunk (all at once by default)."""
        chunks = [data[i:i + (step or len(data) or 1)] for i in range(0, len(data), step or len(data) or 1)]
        chunks.reverse()
        return cls(lambda: chunks.pop() if chunks else b"")

    def take(self, n):
        while len(self.buffer) - self.pos < n:
            chunk = self.receive()
            if not chunk:
                raise ProtocolError(f"the server closed the connection {len(self.buffer) - self.pos} bytes into "
                                    f"a {n}-byte read")
            if self.pos:
                del self.buffer[:self.pos]
                self.pos = 0
            self.buffer += chunk
        data = bytes(self.buffer[self.pos:self.pos + n])
        self.pos += n
        self.consumed += n
        return data

    def left(self):
        """The bytes received but not read."""
        return len(self.buffer) - self.pos

    def unpack(self, fmt):
        return struct.unpack("<" + fmt, self.take(struct.calcsize("<" + fmt)))[0]

    def varuint(self):
        value = 0
        for i in range(10):
            byte = self.take(1)[0]
            value |= (byte & 0x7F) << (7 * i)
            if not byte & 0x80:
                if i == 9 and byte > 1:
                    raise ProtocolError("a varint beyond 64 bits")
                return value
        raise ProtocolError("a varint longer than 10 bytes")

    def bytes(self):
        return self.take(self.varuint())

    def text(self):
        return self.bytes().decode(errors="replace")


@dataclass
class Hello:
    name: str
    version: tuple
    revision: int
    timezone: str
    display_name: str


@dataclass
class Raised:
    """The first exception of an Exception packet."""
    code: int
    name: str
    message: str


@dataclass
class Block:
    columns: list
    rows: list


@dataclass
class Result:
    """A query's answer: its columns ((name, type), ...) and rows (tuples), or its exception."""
    columns: list = None
    rows: list = field(default_factory=list)
    exception: Raised = None
    packets: dict = field(default_factory=dict)


def read_hello(r):
    name = r.text()
    major, minor, revision = r.varuint(), r.varuint(), r.varuint()
    if revision < MIN_REVISION:
        raise ProtocolError(f"server {name} {major}.{minor} speaks protocol revision {revision}; this client needs "
                            f"{MIN_REVISION} or later")
    # revisions 54058 (time zone), 54372 (display name) and 54401 (patch), all before MIN_REVISION
    timezone, display_name, patch = r.text(), r.text(), r.varuint()
    return Hello(name, (major, minor, patch), revision, timezone, display_name)


def read_exception(r):
    """An Exception packet after its type: its first exception (of a nested chain)."""
    first = None
    while True:
        code = r.unpack("i")
        name, message = r.text(), r.text()
        r.text()  # stack trace
        first = first or Raised(code, name, message)
        nested = r.take(1)[0]
        if nested == 0:
            return first
        if nested != 1:
            raise ProtocolError(f"Exception has nested flag {nested}")


def column_format(kind):
    if kind in FIXED:
        return FIXED[kind]
    base = kind.split("(", 1)[0]
    if base in PARAMETERS and kind.endswith(")"):
        return PARAMETERS[base]
    return None


def read_column(r, kind, rows):
    fmt = column_format(kind)
    if fmt is not None:
        size = struct.calcsize("<" + fmt)
        return [value for value, in struct.iter_unpack("<" + fmt, r.take(size * rows))] if rows else []
    if kind == "String":
        return [r.text() for _ in range(rows)]
    if kind.startswith("Nullable(") and kind.endswith(")"):
        nulls = r.take(rows)
        values = read_column(r, kind[len("Nullable("):-1], rows)
        return [None if null else value for null, value in zip(nulls, values)]
    raise ProtocolError(f"column type {kind} is not one this client decodes")


def read_block(r):
    """A block after its packet type: table name, BlockInfo, dimensions, then per column its name,
    its type and its data."""
    r.text()  # table name
    while True:
        number = r.varuint()
        if number == 0:
            break
        if number == 1:
            r.take(1)  # is_overflows
        elif number == 2:
            r.take(4)  # bucket_num
        else:
            raise ProtocolError(f"unknown BlockInfo field {number}")
    count, rows = r.varuint(), r.varuint()
    columns, data = [], []
    for _ in range(count):
        name, kind = r.text(), r.text()
        columns.append((name, kind))
        data.append(read_column(r, kind, rows))
    return Block(columns, [tuple(row) for row in zip(*data)] if count else [])


def read_result(r):
    """A query's answer: packets until EndOfStream (or an Exception, which ends it). The first Data
    block (the header) names the columns; every Data block after it has the same, but the empty one
    (no columns) that ends the result."""
    result = Result()
    while True:
        packet = r.varuint()
        name = PACKET_NAMES.get(packet, str(packet))
        result.packets[name] = result.packets.get(name, 0) + 1
        if packet == SERVER["DATA"]:
            block = read_block(r)
            if result.columns is None:
                result.columns = block.columns
            elif not block.columns:
                continue
            elif block.columns != result.columns:
                raise ProtocolError(f"a Data block of columns {block.columns}, the header's are {result.columns}")
            result.rows += block.rows
        elif packet in (SERVER["TOTALS"], SERVER["EXTREMES"], SERVER["LOG"], SERVER["PROFILE_EVENTS"]):
            read_block(r)
        elif packet == SERVER["PROGRESS"]:
            # rows, bytes and total rows read, rows and bytes written (later fields come after REVISION)
            for _ in range(5):
                r.varuint()
        elif packet == SERVER["PROFILE_INFO"]:
            r.varuint(), r.varuint(), r.varuint(), r.take(1), r.varuint(), r.take(1)
        elif packet == SERVER["EXCEPTION"]:
            result.exception = read_exception(r)
            return result
        elif packet == SERVER["END_OF_STREAM"]:
            return result
        elif packet == SERVER["TABLE_COLUMNS"]:
            raise ProtocolError("the server waits for the rows of an INSERT (TableColumns), which this client "
                                "never sends")
        else:
            raise ProtocolError(f"unexpected server packet {name}")


# -- connections ----------------------------------------------------------------

class Connection:
    """One logged-in connection: `hello` the server's, `revision` the one both speak, `local` its
    own address ("a.b.c.d:port", the peer the server sees), `owner` the server's owner serving it
    (set by the gate), `queries` the queries it ran."""

    def __init__(self, host, port, timeout, database="", user="default", password=""):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.reader = Reader(lambda: self.sock.recv(1 << 16))
            self.sock.sendall(hello_packet(database, user, password))
            packet = self.reader.varuint()
            if packet == SERVER["EXCEPTION"]:
                error = read_exception(self.reader)
                raise ServerError(f"the server refused the login: {error.message} (code {error.code})")
            if packet != SERVER["HELLO"]:
                raise ProtocolError(f"the server answered the Hello with {PACKET_NAMES.get(packet, packet)}")
            self.hello = read_hello(self.reader)
        except BaseException:
            self.sock.close()
            raise
        self.revision = min(REVISION, self.hello.revision)
        address, port = self.sock.getsockname()[:2]
        self.local, self.owner, self.queries = f"{address}:{port}", None, 0

    def query(self, sql, settings=None):
        self.sock.sendall(query_packet(self.revision, sql, [(k, setting_text(v)) for k, v in (settings or {}).items()]))
        result = read_result(self.reader)
        if self.reader.left():
            raise ProtocolError(f"{self.reader.left()} bytes after the end of the answer to {sql[:80]!r}")
        self.queries += 1
        return result

    def close(self):
        self.sock.close()


# -- the dataset and its answers --------------------------------------------------

def item(k):
    """Row k of the dataset: (id, category, price, name)."""
    return (k, k % CATEGORIES, k * PRICE_FACTOR % PRICE_MODULUS, f"item-{k}")


def setup_statements(rows):
    return [f"CREATE DATABASE {DATABASE}",
            f"CREATE TABLE {DATABASE}.{TABLE} ({', '.join(f'{n} {t}' for n, t in COLUMNS)}) "
            f"ENGINE = MergeTree ORDER BY id",
            f"INSERT INTO {DATABASE}.{TABLE} SELECT number, number % {CATEGORIES}, "
            f"number * {PRICE_FACTOR} % {PRICE_MODULUS}, concat('item-', toString(number)) FROM numbers({rows})"]


SUMMARY = (f"SELECT count(), sum(id), sum(price), uniqExact(category), sum(length(name)) "
           f"FROM {DATABASE}.{TABLE}")


def summary(rows):
    """SUMMARY's answer over `rows` rows."""
    prices = names = 0
    for k in range(rows):
        _, _, price, name = item(k)
        prices, names = prices + price, names + len(name)
    return [(rows, rows * (rows - 1) // 2, prices, min(rows, CATEGORIES), names)]


def point_sql(k):
    return f"SELECT {', '.join(n for n, _ in COLUMNS)} FROM {DATABASE}.{TABLE} WHERE id = {k}"


def range_sql(first, count):
    return f"SELECT id, price FROM {DATABASE}.{TABLE} WHERE id >= {first} AND id < {first + count} ORDER BY id"


def aggregate_sql(below=None):
    where = "" if below is None else f" WHERE id < {below}"
    return f"SELECT category, count(), sum(price) FROM {DATABASE}.{TABLE}{where} GROUP BY category ORDER BY category"


AGGREGATE_COLUMNS = [("category", "UInt8"), ("count()", "UInt64"), ("sum(price)", "UInt64")]


def aggregate(rows):
    """aggregate_sql()'s answer over the first `rows` rows."""
    groups = {}
    for k in range(rows):
        _, category, price, _ = item(k)
        count, total = groups.get(category, (0, 0))
        groups[category] = (count + 1, total + price)
    return [(category, *groups[category]) for category in sorted(groups)]


def load_keys(rows):
    """The load's point-select keys, spread over the dataset."""
    return [j * (rows // LOAD_POINTS) + 7 for j in range(LOAD_POINTS)]


def load_queries(rows):
    """Per load workload name: (its queries [(sql, weight, columns, answer)], its settings), the
    queries as Xylem sends them, each with its exact answer."""
    first = min(rows, AGGREGATE_ROWS)
    return {"point": ([(point_sql(k), 1, list(COLUMNS), [item(k)]) for k in load_keys(rows)], dict(LOAD_SETTINGS)),
            "aggregate": ([(aggregate_sql(AGGREGATE_ROWS), 1, AGGREGATE_COLUMNS, aggregate(first))],
                          dict(LOAD_SETTINGS))}


# -- probe, setup and gate ----------------------------------------------------------

class Record:
    """Per phase its queries and mismatches; the first MAX_PROBLEMS problems."""

    def __init__(self):
        self.phases, self.problems = {}, []

    def problem(self, text):
        if len(self.problems) < MAX_PROBLEMS:
            self.problems.append(text)

    def check(self, phase, ok, text):
        entry = self.phases.setdefault(phase, dict(queries=0, mismatches=0))
        entry["queries"] += 1
        if not ok:
            entry["mismatches"] += 1
            self.problem(f"{phase}: {text}")

    def answer(self, phase, connection, sql, columns, rows, settings=None):
        """`sql` on `connection` answers exactly `columns` and `rows`."""
        result = connection.query(sql, settings)
        if result.exception is not None:
            self.check(phase, False, f"{sql[:120]!r} raised {result.exception.message[:200]} "
                                     f"(code {result.exception.code})")
        elif result.columns != list(columns):
            self.check(phase, False, f"{sql[:120]!r} answered columns {result.columns}, not {list(columns)}")
        else:
            self.check(phase, result.rows == list(rows),
                       f"{sql[:120]!r} answered {len(result.rows)} rows {repr(result.rows)[:200]}, expected "
                       f"{len(rows)} rows {repr(list(rows))[:200]}")

    def raises(self, phase, connection, sql, code):
        result = connection.query(sql)
        found = result.exception
        self.check(phase, found is not None and found.code == code,
                   f"{sql[:120]!r} answered {'rows' if found is None else f'code {found.code}'}, not exception "
                   f"code {code}")


def probe(host, port, timeout):
    connection = Connection(host, port, timeout)
    try:
        result = connection.query("SELECT 1")
    finally:
        connection.close()
    if result.exception is not None or (result.columns, result.rows) != ([("1", "UInt8")], [(1,)]):
        raise ProtocolError(f"SELECT 1 answered {result}")
    return connection.hello


def setup(host, port, rows, timeout):
    """The dataset on a fresh server: DATABASE, TABLE and its rows by one INSERT ... SELECT from
    numbers(rows), then the server's version and SUMMARY checked exactly. Returns the record."""
    started, record, connection = time.monotonic(), Record(), None
    statements = setup_statements(rows)
    try:
        connection = Connection(host, port, timeout)
        for sql in statements:
            result = connection.query(sql)
            record.check("ddl", result.exception is None and result.rows == [],
                         f"{sql[:120]!r} answered {result.exception or result.rows!r}")
        record.answer("version", connection, "SELECT version()", [("version()", "String")], [(VERSION,)])
        record.answer("summary", connection, SUMMARY,
                      [(name, "UInt64") for name in ("count()", "sum(id)", "sum(price)", "uniqExact(category)",
                                                     "sum(length(name))")], summary(rows))
    except (OSError, ProtocolError) as error:
        record.problem(f"{type(error).__name__}: {error}")
    finally:
        if connection is not None:
            connection.close()
    return dict(rows=rows, statements=statements, phases=record.phases, problems=record.problems,
                server=None if connection is None or not hasattr(connection, "hello") else vars(connection.hello),
                seconds=round(time.monotonic() - started, 3))


def accepted_owner(accepts, local):
    """The owner the server's last CH_NATIVE_ACCEPT line names for the peer `local`, or None."""
    owner = None
    for line in Path(accepts).read_text(errors="replace").splitlines():
        found = ACCEPT.search(line)
        if found:
            entry = json.loads(found.group(1))
            if entry.get("peer") == local:
                owner = entry.get("owner")
    return owner


def connect(host, port, owners, accepts, timeout):
    """Connections (logged in to DATABASE) until every owner 0..owners-1 serves one, as the
    server's CH_NATIVE_ACCEPT lines tell; MIN_CONNECTIONS without owners: (connections, problems).
    The server prints a connection's line before it answers its Hello."""
    connections, problems = [], []
    while len(connections) < MAX_CONNECTIONS:
        connection = Connection(host, port, timeout, database=DATABASE)
        connections.append(connection)
        if owners:
            connection.owner = accepted_owner(accepts, connection.local)
            if connection.owner is None:
                problems.append(f"no CH_NATIVE_ACCEPT line for the connection from {connection.local}")
                break
        seen = {c.owner for c in connections}
        if len(connections) >= MIN_CONNECTIONS and (not owners or seen >= set(range(owners))):
            break
    if owners and not problems:
        seen = sorted({c.owner for c in connections})
        if not set(seen) <= set(range(owners)):
            problems.append(f"CH_NATIVE_ACCEPT lines name owners {seen}, the server has {owners}")
        missing = sorted(set(range(owners)) - set(seen))
        if missing:
            problems.append(f"owners {missing} served none of {len(connections)} connections")
    return connections, problems


def jit_settings(record, connection, loads):
    """Per load workload, {setting: value} of JIT_SETTINGS as the server reports them to a query
    with the workload's settings (phase "settings": every setting named once)."""
    found = {}
    for name, (_, settings) in loads.items():
        result = connection.query(JIT_SQL, settings)
        columns = [("name", "String"), ("value", "String")]
        if result.exception is not None:
            record.check("settings", False, f"{JIT_SQL!r} raised {result.exception.message[:200]} "
                                            f"(code {result.exception.code})")
        elif result.columns != columns or [row[0] for row in result.rows] != list(JIT_SETTINGS):
            record.check("settings", False, f"{JIT_SQL!r} answered columns {result.columns}, rows "
                                            f"{repr(result.rows)[:300]}, not one row per {list(JIT_SETTINGS)}")
        else:
            record.check("settings", True, "")
            found[name] = dict(result.rows)
    return found


def gate(host, port, owners, rows, accepts, timeout):
    """The correctness gate on the dataset: connections served by every owner (owners 0: no
    owner names, e.g. stock ClickHouse), then on each connection POINTS point selects and a missing
    key, a query of an unknown table that must raise UNKNOWN_TABLE (the connection goes on), a range
    scan of RANGE_ROWS rows, the whole table's aggregate and every query of the load
    (load_queries()), each answer checked exactly, columns and types included; on the first
    connection the load workloads' JIT settings (jit_settings()). Returns the record."""
    started, record, connections, jit = time.monotonic(), Record(), [], {}
    whole = aggregate(rows)
    loads = load_queries(rows)
    try:
        connections, problems = connect(host, port, owners, accepts, timeout)
        record.problems += problems
        for i, connection in enumerate(connections):
            for j in range(POINTS):
                k = (i * 104729 + j * 15485863) % rows
                record.answer("point", connection, point_sql(k), COLUMNS, [item(k)])
            record.answer("missing", connection, point_sql(rows), COLUMNS, [])
            record.raises("exception", connection, f"SELECT id FROM {DATABASE}.no_such_table", UNKNOWN_TABLE)
            first = (i * 7907) % (rows - RANGE_ROWS)
            record.answer("range", connection, range_sql(first, RANGE_ROWS), [("id", "UInt64"), ("price", "UInt32")],
                          [(k, item(k)[2]) for k in range(first, first + RANGE_ROWS)])
            record.answer("aggregate", connection, aggregate_sql(), AGGREGATE_COLUMNS, whole)
            for name, (queries, settings) in loads.items():
                for sql, _, columns, answer in queries:
                    record.answer(f"load-{name}", connection, sql, columns, answer, settings)
        if connections:
            jit = jit_settings(record, connections[0], loads)
    except (OSError, ProtocolError) as error:
        record.problem(f"{type(error).__name__}: {error}")
    finally:
        for connection in connections:
            connection.close()
    per_owner = {}
    for connection in connections:
        if connection.owner is not None:
            entry = per_owner.setdefault(str(connection.owner), dict(connections=0, queries=0))
            entry["connections"] += 1
            entry["queries"] += connection.queries
    idle = sorted(int(owner) for owner, entry in per_owner.items() if entry["queries"] == 0)
    if idle and not record.problems:
        record.problem(f"owners {idle} answered no gate query")
    server = vars(connections[0].hello) if connections else None
    return dict(rows=rows, owners=owners, connections=len(connections), server=server,
                revision=connections[0].revision if connections else None,
                peers={c.local: c.owner for c in connections}, per_owner=per_owner, jit=jit, phases=record.phases,
                problems=record.problems, seconds=round(time.monotonic() - started, 3))


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("probe", "setup", "gate"))
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--timeout", type=float, required=True)
    parser.add_argument("--owners", type=int)
    parser.add_argument("--rows", type=int)
    parser.add_argument("--accepts")
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    if args.command == "probe":
        try:
            hello = probe(args.host, args.port, args.timeout)
        except (OSError, ProtocolError) as error:
            print(f"probe: {type(error).__name__}: {error}", file=sys.stderr)
            return 1
        print(f"{hello.name} {'.'.join(map(str, hello.version))} revision {hello.revision}")
        return 0
    if args.command == "setup":
        result, name = setup(args.host, args.port, args.rows, args.timeout), "setup.json"
    else:
        result, name = gate(args.host, args.port, args.owners, args.rows, args.accepts, args.timeout), "gate.json"
    Path(args.out).mkdir(parents=True, exist_ok=True)
    (Path(args.out) / name).write_text(json.dumps(result, indent=2) + "\n")
    for problem in result["problems"]:
        print(f"{args.command}: {problem}", file=sys.stderr)
    return 1 if result["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
