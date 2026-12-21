"""ClickHouse's guest side: the client's native protocol against bytes Xylem 4d71bc9 sent and
answers clickhouse-server 26.8.29.10 gave (testdata/, recorded by Xylem's tests at 4d71bc9:
xylem-protocols/src/clickhouse/testdata), the setup and the gate against a fake clickhouse-server
(a good server, a wrong answer, an idle owner, no owner lines, a second setup), the verdicts, the
Xylem workloads, and whole cases through the guest's real case phase with the fake server (a gate
on every owner, stock, a wrong answer, a refusal, a measurement with a fake Xylem)."""
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from selftest import profile_toml
from selftest.support import FakeGuest, case_spec, guest_root

import case
import load
from harness import plan as planning, plugins
import stacks

HERE = Path(__file__).resolve().parent
TESTDATA = HERE / "testdata"
GUEST = case.load_plugin(HERE / "guest.py")
guest_module = SimpleNamespace(**type(GUEST).server.__globals__)
import clickhouse_client as client  # noqa: E402  (next to guest.py)

HOST = plugins.load("clickhouse")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2, 4], everything=True)}

# What Xylem 4d71bc9 sent (as xylem 0.1.0) to a server replaying testdata/hello.bin and
# select_one.bin, for database "bench" and the query "SELECT 1" with settings { max_threads = 1 }.
XYLEM_HELLO = "000578796c656d0001b5a9030562656e63680764656661756c7400"
XYLEM_QUERY = ("010001000009302e302e302e303a3000000000000000000100000578796c656d0001b5a903000000000000000b6d61785f7468"
               "7265616473010131000002000853454c45435420310200010002ffffffff000000")

# A fake clickhouse-server: `--config-file=C` (listen_host and tcp_port of C); with
# CH_NATIVE_WORKERS=N, N owners taking the connections in turn, each named on stderr by a
# CH_NATIVE_ACCEPT line before the Hello as the native owner core prints it, and CH_NATIVE_OWNER
# lines at a SIGTERM exit; answers the plugin's statements as ClickHouse would, with ProfileEvents,
# Progress and the empty block that ends a result. FAKE_WRONG: the whole table's aggregate is one
# row short in its first count; FAKE_ONE_OWNER: refuses more than one owner as the native listener
# does; FAKE_VERSION: another version(); FAKE_NO_JIT: system.settings lacks compile_expressions.
# Its JIT settings are ClickHouse 26.8's defaults, or a query's own.
FAKE_SERVER = textwrap.dedent(f'''\
    import json, os, re, signal, socket, struct, sys, threading
    import xml.etree.ElementTree as ET
    sys.path.insert(0, {str(HERE)!r})
    import clickhouse_client as mc
    conf = ET.parse(next(a for a in sys.argv[1:] if a.startswith("--config-file="))[len("--config-file="):])
    host, port = conf.findtext("listen_host"), int(conf.findtext("tcp_port"))
    owners = int(os.environ.get("CH_NATIVE_WORKERS", "0"))
    if os.environ.get("FAKE_ONE_OWNER") and owners != 1:
        print(f"<Error> Application: Code: 210. DB::Exception: Listen [{{host}}]:{{port}} failed: Poco::Exception. "
              "Code: 1000, e.code() = 22, Net Exception: native listener startup failed. (NETWORK_ERROR)",
              file=sys.stderr, flush=True)
        sys.exit(210)
    lock, state = threading.Lock(), dict(rows=0, databases=set(), accepted=[0] * owners)
    U = lambda *names: [(name, "UInt64") for name in names]

    def column(kind, values):
        if kind == "String":
            return b"".join(mc.string(v) for v in values)
        return b"".join(struct.pack("<" + mc.column_format(kind), v) for v in values)

    def block(columns, rows, packet=mc.SERVER["DATA"]):
        out = [mc.varuint(packet), mc.string(""), mc.block_info(), mc.varuint(len(columns)), mc.varuint(len(rows))]
        for i, (name, kind) in enumerate(columns):
            out += [mc.string(name), mc.string(kind), column(kind, [row[i] for row in rows])]
        return b"".join(out)

    def answer(columns=None, rows=()):
        out = [] if columns is None else [block(columns, [])] + ([block(columns, list(rows))] if rows else [])
        out += [mc.varuint(mc.SERVER["PROGRESS"]) + b"".join(mc.varuint(v) for v in (len(rows), 64, 0, 0, 0)),
                block([("host_name", "String"), ("current_time", "DateTime"), ("thread_id", "UInt64"),
                       ("type", "Int8"), ("name", "String"), ("value", "Int64")],
                      [("fake", 1700000000, 7, 1, "SelectedRows", len(rows))], mc.SERVER["PROFILE_EVENTS"])]
        if columns is not None:
            out.append(block([], []))
        return b"".join(out) + mc.varuint(mc.SERVER["END_OF_STREAM"])

    def exception(code, text):
        return (mc.varuint(mc.SERVER["EXCEPTION"]) + struct.pack("<i", code) + mc.string("DB::Exception")
                + mc.string("DB::Exception: " + text) + mc.string("stack") + b"\\x00")

    def read_query(r):
        """A Query packet after its type, field by field as TCPHandler reads revision 54453's."""
        r.text()
        assert r.take(1) == b"\\x01"
        r.text(), r.text(), r.text(), r.take(8)
        assert r.take(1) == b"\\x01"
        r.text(), r.text(), r.text(), r.varuint(), r.varuint()
        assert r.varuint() == mc.REVISION
        r.text(), r.varuint(), r.varuint()
        assert r.take(4) == b"\\x00\\x00\\x00\\x00"
        settings = {{}}
        while True:
            name = r.text()
            if not name:
                break
            assert r.varuint() == 1
            settings[name] = r.text()
        assert (r.text(), r.varuint(), r.varuint()) == ("", mc.STAGE_COMPLETE, 0)
        sql = r.text()
        assert r.varuint() == mc.DATA and r.text() == ""
        assert r.take(len(mc.block_info())) == mc.block_info() and (r.varuint(), r.varuint()) == (0, 0)
        return sql, settings

    def run(sql, settings):
        rows = state["rows"]
        if sql == mc.JIT_SQL:
            values = dict(compile_aggregate_expressions="1", compile_expressions="1",
                          min_count_to_compile_aggregate_expression="3", min_count_to_compile_expression="3")
            values.update((name, value) for name, value in settings.items() if name in values)
            if os.environ.get("FAKE_NO_JIT"):
                del values["compile_expressions"]
            return answer([("name", "String"), ("value", "String")], sorted(values.items()))
        if sql == "SELECT 1":
            return answer([("1", "UInt8")], [(1,)])
        if sql.startswith("CREATE DATABASE "):
            name = sql.split()[-1]
            if name in state["databases"]:
                return exception(82, f"Database {{name}} already exists.")
            state["databases"].add(name)
            return answer()
        if sql.startswith("CREATE TABLE "):
            return answer()
        found = re.fullmatch(r"INSERT INTO .* FROM numbers\\((\\d+)\\)", sql)
        if found:
            state["rows"] = int(found.group(1))
            return answer()
        if sql == "SELECT version()":
            return answer([("version()", "String")], [(os.environ.get("FAKE_VERSION", mc.VERSION),)])
        if sql == mc.SUMMARY:
            return answer(U("count()", "sum(id)", "sum(price)", "uniqExact(category)", "sum(length(name))"),
                          mc.summary(rows))
        if "no_such_table" in sql:
            return exception(mc.UNKNOWN_TABLE, "Unknown table expression identifier 'bench.no_such_table'")
        found = re.fullmatch(r"SELECT id, category, price, name FROM bench.items WHERE id = (\\d+)", sql)
        if found:
            k = int(found.group(1))
            return answer(list(mc.COLUMNS), [mc.item(k)] if k < rows else [])
        found = re.fullmatch(r"SELECT id, price FROM bench.items WHERE id >= (\\d+) AND id < (\\d+) ORDER BY id", sql)
        if found:
            ks = range(int(found.group(1)), min(int(found.group(2)), rows))
            return answer([("id", "UInt64"), ("price", "UInt32")], [(k, mc.item(k)[2]) for k in ks])
        found = re.fullmatch(r"SELECT category, count\\(\\), sum\\(price\\) FROM bench.items( WHERE id < (\\d+))? "
                             r"GROUP BY category ORDER BY category", sql)
        if found:
            groups = mc.aggregate(min(rows, int(found.group(2))) if found.group(1) else rows)
            if os.environ.get("FAKE_WRONG") and not found.group(1):
                groups[0] = (groups[0][0], groups[0][1] - 1, groups[0][2])
            return answer(mc.AGGREGATE_COLUMNS, groups)
        return exception(62, "Syntax error")

    def serve(conn, owner):
        r = mc.Reader(lambda: conn.recv(1 << 16))
        try:
            assert r.varuint() == mc.HELLO
            r.text(), r.varuint(), r.varuint(), r.varuint(), r.text(), r.text(), r.text()
            conn.sendall(mc.varuint(0) + mc.string("ClickHouse") + mc.varuint(26) + mc.varuint(8)
                         + mc.varuint(54492) + mc.string("UTC") + mc.string("fake") + mc.varuint(29))
            while True:
                assert r.varuint() == mc.QUERY
                sql, settings = read_query(r)
                with lock:
                    out = run(sql, settings)
                conn.sendall(out)
        except mc.ProtocolError:
            pass
        finally:
            conn.close()

    def stop(*_):
        for owner, accepted in enumerate(state["accepted"]):
            print("CH_NATIVE_OWNER " + json.dumps(dict(backend="linux", owner=owner, accepted=accepted)),
                  file=sys.stderr, flush=True)
        os._exit(0)

    signal.signal(signal.SIGTERM, stop)
    listener = socket.create_server((host, port))
    count = 0
    while True:
        conn, peer = listener.accept()
        owner = count % owners if owners else None
        if owners:
            state["accepted"][owner] += 1
            line = dict(backend="linux", owner=owner, peer=f"{{peer[0]}}:{{peer[1]}}")
            print("CH_NATIVE_ACCEPT " + json.dumps(line, separators=(",", ":")), file=sys.stderr, flush=True)
        threading.Thread(target=serve, args=(conn, owner), daemon=True).start()
        count += 1
''')

SEND_LAG = dict(sample_count=10, mean_us=3.0, p99_us=9.0, max_us=12.0, late_threshold_us=100.0)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def xylem_result(profile, throughput=100.0):
    group = profile["traffic_groups"][0]
    return {"experiment": dict(actual_load_loop_start_unix_us=1700000000000000,
                               actual_load_loop_end_unix_us=1700000030000000),
            "verdict": "pass", "validity": [], "thresholds": [],
            "global": dict(throughput_rps=throughput, latency=dict(p50_us=1, p99_us=2, p999_us=3, mean_us=2),
                           send_lag=SEND_LAG,
                           requests=dict(sent=10, completed=10, errors=0, timed_out=0, failed=0, late_sends=0,
                                         unsent=0, unsent_capped=False)),
            "traffic_groups": [dict(name=group["name"],
                                    dispatch=group["traffic_policy"].get("dispatch", "connection"))],
            "worker_threads": [{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                "window_run_ns": 0, "window_wait_ns": 0}
                               for g in profile["traffic_groups"] for t in g["threads"]]}


class FakeServer:
    def __init__(self, tmp, owners, env=None):
        self.port = free_port()
        tmp = Path(tmp)
        script = tmp / "fake-clickhouse.py"
        script.write_text(FAKE_SERVER)
        conf = tmp / f"config-{self.port}.xml"
        conf.write_text(guest_module.server_config("127.0.0.1", self.port, tmp, tmp / "users.xml"))
        self.log = tmp / f"server-{self.port}.log"
        variables = {**os.environ, **(env or {}), **({"CH_NATIVE_WORKERS": str(owners)} if owners else {})}
        with self.log.open("w") as log:
            self.proc = subprocess.Popen([sys.executable, str(script), f"--config-file={conf}"], env=variables,
                                         stderr=log)
        end = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                if time.monotonic() > end:
                    raise

    def stop(self):
        self.proc.kill()
        self.proc.wait()


def recorded(name):
    return (TESTDATA / f"{name}.bin").read_bytes()


class WireTest(unittest.TestCase):
    def test_integers_and_strings(self):
        for value in (0, 1, 127, 128, 16383, 16384, 54453, 1 << 32, 2 ** 64 - 1):
            encoded = client.varuint(value)
            for step in (None, 1):
                reader = client.Reader.of(encoded + b"x", step)
                self.assertEqual((reader.varuint(), reader.take(1)), (value, b"x"))
        self.assertEqual(client.varuint(54453), b"\xb5\xa9\x03")
        with self.assertRaisesRegex(client.ProtocolError, "beyond 64 bits"):
            client.Reader.of(b"\xff" * 9 + b"\x02").varuint()
        with self.assertRaisesRegex(client.ProtocolError, "longer than 10 bytes"):
            client.Reader.of(b"\xff" * 11).varuint()
        reader = client.Reader.of(client.string("é" * 200), 3)
        self.assertEqual(reader.text(), "é" * 200)
        with self.assertRaisesRegex(client.ProtocolError, "closed the connection 2 bytes into a 4-byte read"):
            client.Reader.of(b"\x04ab").text()

    def test_packets_as_xylem_sends_them(self):
        with patch.object(client, "CLIENT_NAME", "xylem"), patch.object(client, "CLIENT_VERSION", (0, 1, 0)):
            self.assertEqual(client.hello_packet("bench", "default", "").hex(), XYLEM_HELLO)
            self.assertEqual(client.query_packet(54453, "SELECT 1", [("max_threads", "1")]).hex(), XYLEM_QUERY)
            # an older server: no start time, depth, trace context or replica fields
            old = client.query_packet(client.MIN_REVISION, "SELECT 1")
            self.assertEqual(len(old) + 8 + 1 + 1 + 3 + 1, len(client.query_packet(client.REVISION, "SELECT 1")))
        self.assertEqual([client.setting_text(v) for v in (True, False, 1, 0.5, "x")], ["1", "0", "1", "0.5", "x"])

    def test_recorded_answers(self):
        reader = client.Reader.of(recorded("hello")[1:], 2)
        self.assertEqual(client.read_hello(reader), client.Hello("ClickHouse", (26, 8, 29), 54492, "UTC",
                                                                 "a79c07100a92"))
        expected = dict(select_one=([("1", "UInt8")], [(1,)]),
                        totals=([("k", "UInt8"), ("c", "UInt64")], None),
                        create=(None, []), insert_values=(None, []))
        for name, (columns, rows) in expected.items():
            data = recorded(name)
            results = []
            for step in (None, 1, 7, 64):
                reader = client.Reader.of(data, step)
                results.append(client.read_result(reader))
                self.assertEqual((reader.left(), reader.consumed), (0, len(data)), name)
            with self.subTest(answer=name):
                self.assertTrue(all(result == results[0] for result in results))
                self.assertIsNone(results[0].exception)
                self.assertEqual(results[0].columns, columns)
                if rows is not None:
                    self.assertEqual(results[0].rows, rows)
        totals = client.read_result(client.Reader.of(recorded("totals")))
        self.assertEqual((totals.packets["TOTALS"], totals.packets["EXTREMES"]), (1, 1))
        self.assertEqual(client.read_result(client.Reader.of(recorded("select_one"))).packets["PROFILE_EVENTS"], 1)
        raised = client.read_result(client.Reader.of(recorded("unknown_table"), 5))
        self.assertEqual((raised.exception.code, raised.exception.name, raised.rows), (60, "DB::Exception", []))
        self.assertIn("Unknown table expression identifier 'nope'", raised.exception.message)
        with self.assertRaisesRegex(client.ProtocolError, r"column type Array\(UInt8\) is not one this client"):
            client.read_result(client.Reader.of(recorded("types")))

    def test_malformed_answers(self):
        table_columns = client.varuint(client.SERVER["TABLE_COLUMNS"]) + client.string("") + client.string("x")
        with self.assertRaisesRegex(client.ProtocolError, "waits for the rows of an INSERT"):
            client.read_result(client.Reader.of(table_columns))
        with self.assertRaisesRegex(client.ProtocolError, "unexpected server packet PONG"):
            client.read_result(client.Reader.of(client.varuint(client.SERVER["PONG"])))
        nested = (client.varuint(client.SERVER["EXCEPTION"]) + b"\x01\x00\x00\x00" + client.string("a")
                  + client.string("b") + client.string("c") + b"\x07")
        with self.assertRaisesRegex(client.ProtocolError, "nested flag 7"):
            client.read_result(client.Reader.of(nested))
        info = client.varuint(client.SERVER["DATA"]) + client.string("") + client.varuint(3)
        with self.assertRaisesRegex(client.ProtocolError, "unknown BlockInfo field 3"):
            client.read_result(client.Reader.of(info))
        with self.assertRaisesRegex(client.ProtocolError, "closed the connection"):
            client.read_result(client.Reader.of(recorded("select_one")[:-1]))


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def server(self, owners, env=None):
        fake = FakeServer(self.tmp, owners, env)
        self.addCleanup(fake.stop)
        return fake

    def test_a_good_server(self):
        fake = self.server(4)
        self.assertEqual(client.probe("127.0.0.1", fake.port, 5).version, (26, 8, 29))
        setup = client.setup("127.0.0.1", fake.port, 5000, 5)
        self.assertEqual((setup["problems"], setup["phases"]["ddl"]), ([], dict(queries=3, mismatches=0)))
        self.assertEqual(setup["server"]["revision"], 54492)
        result = client.gate("127.0.0.1", fake.port, 4, 5000, fake.log, 5)
        self.assertEqual(result["problems"], [])
        self.assertEqual((result["connections"], result["revision"]), (8, 54453))
        self.assertEqual(sorted(result["per_owner"]), ["0", "1", "2", "3"])
        self.assertEqual(sorted(set(result["peers"].values())), [0, 1, 2, 3])
        phases = result["phases"]
        self.assertEqual(phases["point"], dict(queries=8 * client.POINTS, mismatches=0))
        self.assertEqual(phases["load-point"], dict(queries=8 * client.LOAD_POINTS, mismatches=0))
        for phase in ("missing", "exception", "range", "aggregate", "load-aggregate"):
            self.assertEqual(phases[phase], dict(queries=8, mismatches=0), phase)
        # each load workload's JIT settings, read once with its settings
        self.assertEqual(phases["settings"], dict(queries=2, mismatches=0))
        defaults = dict(compile_aggregate_expressions="1", compile_expressions="1",
                        min_count_to_compile_aggregate_expression="3", min_count_to_compile_expression="3")
        self.assertEqual(result["jit"], dict(point=defaults, aggregate=defaults))
        # a second setup finds the database: CREATE DATABASE raises
        again = client.setup("127.0.0.1", fake.port, 5000, 5)
        self.assertIn("'CREATE DATABASE bench' answered Raised(code=82", again["problems"][0])

    def test_stock_without_owners(self):
        fake = self.server(0)
        client.setup("127.0.0.1", fake.port, 3000, 5)
        result = client.gate("127.0.0.1", fake.port, 0, 3000, fake.log, 5)
        self.assertEqual((result["problems"], result["connections"], result["per_owner"]), ([], 8, {}))

    def test_a_wrong_answer(self):
        fake = self.server(1, dict(FAKE_WRONG="1"))
        client.setup("127.0.0.1", fake.port, 3000, 5)
        result = client.gate("127.0.0.1", fake.port, 1, 3000, fake.log, 5)
        self.assertTrue(result["problems"][0].startswith("aggregate: 'SELECT category, count(), sum(price) FROM "
                                                         "bench.items GROUP BY category ORDER BY category' answered "
                                                         "16 rows [(0, 187,"), result["problems"])
        self.assertEqual(result["phases"]["aggregate"], dict(queries=8, mismatches=8))
        self.assertEqual(result["phases"]["load-aggregate"]["mismatches"], 0)

    def test_jit_settings_the_server_does_not_report(self):
        fake = self.server(1, dict(FAKE_NO_JIT="1"))
        client.setup("127.0.0.1", fake.port, 3000, 5)
        result = client.gate("127.0.0.1", fake.port, 1, 3000, fake.log, 5)
        self.assertEqual(len(result["problems"]), 2, result["problems"])
        self.assertTrue(result["problems"][0].startswith(f"settings: {client.JIT_SQL!r} answered columns "),
                        result["problems"])
        self.assertEqual((result["phases"]["settings"], result["jit"]), (dict(queries=2, mismatches=2), {}))

    def test_an_owner_serving_nothing(self):
        fake = self.server(2)
        client.setup("127.0.0.1", fake.port, 3000, 5)
        result = client.gate("127.0.0.1", fake.port, 3, 3000, fake.log, 5)
        self.assertEqual(result["problems"][0], f"owners [2] served none of {client.MAX_CONNECTIONS} connections")

    def test_no_owner_lines(self):
        fake = self.server(0)
        client.setup("127.0.0.1", fake.port, 3000, 5)
        result = client.gate("127.0.0.1", fake.port, 2, 3000, fake.log, 5)
        self.assertRegex(result["problems"][0], r"^no CH_NATIVE_ACCEPT line for the connection from 127\.0\.0\.1:\d+$")
        self.assertEqual(result["connections"], 1)

    def test_no_server(self):
        result = client.setup("127.0.0.1", free_port(), 100, 1)
        self.assertEqual(len(result["problems"]), 1)
        self.assertIn("ConnectionRefusedError", result["problems"][0])
        self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(free_port()), "--timeout", "1"]),
                         1)

    def test_the_owner_of_a_peer_is_its_last_line(self):
        log = self.tmp / "log"
        log.write_text('x\nCH_NATIVE_ACCEPT {"backend":"ntcp","owner":1,"peer":"198.18.0.2:4000"}\n'
                       '2026.11.12 <Information> y\n'
                       '<Debug> CH_NATIVE_ACCEPT {"backend":"ntcp","owner":3,"peer":"198.18.0.2:4000"}\n')
        self.assertEqual(client.accepted_owner(log, "198.18.0.2:4000"), 3)
        self.assertIsNone(client.accepted_owner(log, "198.18.0.2:4001"))


class VerdictTest(unittest.TestCase):
    def gate(self, **fields):
        good = dict(rows=10, owners=2, per_owner={"0": dict(connections=5, queries=30),
                                                  "1": dict(connections=3, queries=20)},
                    phases={p: dict(queries=1, mismatches=0) for p in
                            ("point", "missing", "exception", "range", "aggregate", "settings", "load-point",
                             "load-aggregate")},
                    jit=dict(point={}, aggregate={}), problems=[])
        return dict(good, **fields)

    def test_setup(self):
        good = dict(rows=10, problems=[], phases=dict(ddl={}, version={}, summary={}),
                    server=dict(version=[26, 8, 29]))
        self.assertEqual(guest_module.setup_problems(good, 10, "26.8.29.10"), [])
        self.assertEqual(guest_module.setup_problems(None, 10, "26.8.29.10"), ["no setup record"])
        self.assertEqual(guest_module.setup_problems(good, 11, "26.8.29.10"),
                         ["the setup inserted 10 rows, not 11"])
        self.assertEqual(guest_module.setup_problems(dict(good, phases=dict(ddl={})), 10, "26.8.29.10"),
                         ["the setup ran phases ['ddl']"])
        self.assertEqual(guest_module.setup_problems(dict(good, server=dict(version=[25, 3, 1])), 10, "26.8.29.10"),
                         ["the server says it is ClickHouse 25.3.1, not 26.8.29.10"])
        self.assertEqual(guest_module.setup_problems(dict(good, problems=["x"]), 10, "26.8.29.10"), ["x"])

    def test_gate(self):
        self.assertEqual(guest_module.gate_problems(self.gate(), 2, 10), [])
        self.assertEqual(guest_module.gate_problems(None, 2, 10), ["no gate record"])
        self.assertEqual(guest_module.gate_problems(self.gate(), 2, 11),
                         ["the gate ran on 10 rows with 2 owners, not 11 with 2"])
        idle = self.gate(per_owner={"0": dict(queries=3), "1": dict(queries=0)})
        self.assertEqual(guest_module.gate_problems(idle, 2, 10), ["owners [0] answered gate queries, not all of 2"])
        self.assertEqual(guest_module.gate_problems(self.gate(problems=["x"]), 2, 10), ["x"])
        self.assertIn("the gate ran phases ['point']", guest_module.gate_problems(
            self.gate(phases=dict(point={})), 2, 10)[0])
        # stock: no owners
        self.assertEqual(guest_module.gate_problems(self.gate(owners=0, per_owner={}), None, 10), [])
        self.assertEqual(guest_module.gate_problems(self.gate(jit=dict(point={})), 2, 10),
                         ["the gate read the JIT settings of workloads ['point'], not ['aggregate', 'point']"])

    def test_owner_reports(self):
        output = ('x\nCH_NATIVE_OWNER {"backend":"ntcp","owner":1,"accepted":4,"received_bytes":9}\n'
                  'CH_NATIVE_OWNER {"backend":"ntcp","owner":0,"accepted":7}\n')
        records = guest_module.owner_lines(output)
        self.assertEqual([r["owner"] for r in records], [1, 0])
        # the gate had 5 and 3 connections on owners 0 and 1
        self.assertEqual(guest_module.owner_problems(records, "ntcp", 2, self.gate()), [])
        self.assertEqual(guest_module.owner_problems(records, "ntcp", 2, self.gate(per_owner={"1": dict(connections=6)})),
                         ["owner 1 accepted 4 connections, the gate had 6 on it"])
        self.assertEqual(guest_module.owner_problems(records, "linux", 2, None),
                         ["owner 1 reports backend 'ntcp', not 'linux'", "owner 0 reports backend 'ntcp', not 'linux'"])
        self.assertEqual(guest_module.owner_problems(records[:1], "ntcp", 2, None),
                         ["the server reported owners [1] at its exit, not [0, 1]"])

    def test_refusal(self):
        diagnostic = ("<Error> Application: Code: 210. DB::Exception: Listen [198.18.0.1]:9000 failed: "
                      "Poco::Exception. Code: 1000, e.code() = 22, Net Exception: native listener startup failed. "
                      "(NETWORK_ERROR)\n")
        refused = dict(exit_status=210, served=False, diagnostic=diagnostic)
        self.assertEqual(guest_module.refusal_problems(refused, 2), [])
        self.assertEqual(len(guest_module.refusal_problems(dict(refused, exit_status=None, served=True,
                                                                diagnostic="Ready for connections."), 2)), 3)
        self.assertEqual(guest_module.refusal_problems(dict(refused, exit_status=0), 2),
                         ["clickhouse-server exited with status 0 with 2 owners"])
        # another errno is not the executor's refusal
        self.assertEqual(len(guest_module.refusal_problems(dict(refused, diagnostic=diagnostic.replace("22", "12")),
                                                           2)), 1)

    def test_server_configuration(self):
        conf = guest_module.server_config("198.18.0.1", 9000, Path("/w/c"), Path("/w/c/users.xml"))
        import xml.etree.ElementTree as ET
        root = ET.fromstring(conf)
        self.assertEqual((root.findtext("listen_host"), root.findtext("tcp_port"), root.findtext("path")),
                         ("198.18.0.1", "9000", "/w/c/data/"))
        self.assertEqual(root.findtext("user_directories/users_xml/path"), "/w/c/users.xml")
        # the native protocol's listener alone, and no system log table
        for absent in ("http_port", "https_port", "mysql_port", "postgresql_port", "interserver_http_port",
                       "grpc_port", "query_log", "query_thread_log", "part_log", "trace_log", "metric_log",
                       "text_log", "asynchronous_metric_log"):
            self.assertIsNone(root.find(absent), absent)
        users = ET.fromstring(guest_module.users_config())
        self.assertEqual(users.findtext("users/default/password"), "")
        self.assertEqual(users.findtext("users/default/networks/ip"), "::/0")

    def test_workloads(self):
        found = guest_module.workloads(1_000_000)
        self.assertEqual([w.name for w in found], list(HOST.load_workloads))
        text = load.profile("clickhouse", "198.18.0.1:9000", found[0], [9], 1, "closed-loop", None, 30, "/o.json")
        group = profile_toml.loads(text)["traffic_groups"][0]
        self.assertEqual((group["protocol"], group["max_pending_per_connection"]), ("clickhouse", 1))
        config = group["protocol_config"]
        self.assertEqual((config["database"], config["user"], config["settings"]), ("bench", "default",
                                                                                   dict(max_threads=1)))
        self.assertEqual(len(config["queries"]), client.LOAD_POINTS)
        self.assertEqual(config["queries"][0], dict(sql="SELECT id, category, price, name FROM bench.items WHERE "
                                                        "id = 7", weight=1))
        self.assertTrue(all(0 <= int(q["sql"].rsplit(" ", 1)[1]) < 1_000_000 for q in config["queries"]))
        aggregate = profile_toml.loads(load.profile("clickhouse", "x:1", found[1], [9], 1, "closed-loop", None, 30,
                                                    "/o.json"))["traffic_groups"][0]["protocol_config"]
        self.assertEqual(aggregate["queries"], [dict(sql="SELECT category, count(), sum(price) FROM bench.items "
                                                         "WHERE id < 8192 GROUP BY category ORDER BY category",
                                                     weight=1)])
        self.assertEqual((found[0].fields, found[1].fields), (dict(queries=16), dict(queries=1)))
        # the gate checks every query the load sends
        answers = client.load_queries(1_000_000)
        self.assertEqual([[q[0] for q in answers[w.name][0]] for w in found],
                         [[q["sql"] for q in w.config["queries"]] for w in found])
        self.assertEqual(answers["aggregate"][0][0][3][0], (0, 512, sum(client.item(k)[2] for k in range(0, 8192, 16))))


class MeasureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.points, self.windows, self.profiles, self.problems = [], [], [], []
        host_case = replace(CASES["ntcp-4"], measure=True)
        self.ctx = SimpleNamespace(work=self.tmp, out=self.tmp, paths={"roots": dict(guest=str(self.tmp),
                                                                                        load=str(self.tmp))},
                                   cpus={"peer": [9, 10, 11, 12]}, server_address="198.18.0.1",
                                   case=dict(owners=4), config=HOST.guest_config(host_case, {}),
                                   client_argv=lambda argv, cpus=None: argv, measure_results=self.results,
                                   record_measure_window=lambda name, start, end: self.windows.append(name),
                                   load_hook=None, clickhouse={})

    def results(self, **fields):
        self.points[:] = fields["points"]
        self.problems = fields.get("problems", [])

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        profile = profile_toml.loads(Path(argv[-1]).read_text())
        self.profiles.append(profile)
        Path(profile["output"]["file"]).write_text(json.dumps(xylem_result(profile, 100.0 + len(self.profiles))))
        return 0, ""

    def test_the_sweep(self):
        with patch.object(load, "bounded", side_effect=self.bounded):
            self.assertEqual(GUEST.measure(self.ctx), [])
        self.assertEqual((len(self.points), len(self.profiles)), (10, 20))
        self.assertEqual([p["queries"] for p in self.points], [16] * 5 + [1] * 5)
        self.assertEqual(self.windows[0], "point-closed-loop-1")
        for profile in self.profiles:
            group = profile["traffic_groups"][0]
            self.assertEqual((group["protocol"], group["target"], group["transport"]),
                             ("clickhouse", "198.18.0.1:9000", "tcp"))
            self.assertEqual(group["protocol_config"]["settings"], dict(max_threads=1))


class WholeCaseTest(unittest.TestCase):
    """The guest's real case phase with the fake clickhouse-server and guest root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = self.tmp / "guest-root"
        (self.root / "bin").mkdir(parents=True)
        python = self.root / "bin/clickhouse-test-python"
        python.write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")
        self.variant = self.tmp / "variant"
        (self.variant / "bin").mkdir(parents=True)
        (self.variant / "bin/clickhouse-server").write_text(f"#!{sys.executable}\n" + FAKE_SERVER)
        for path in (python, self.variant / "bin/clickhouse-server"):
            path.chmod(0o755)
        self.load = self.tmp / "load"
        (self.load / "bin").mkdir(parents=True)
        (self.load / "bin/xylem").write_text(f"#!{sys.executable}\n" + textwrap.dedent(f'''\
            import json, sys
            sys.path.insert(0, {str(HERE.parents[1])!r})
            from selftest import profile_toml
            profile = profile_toml.loads(open(sys.argv[2]).read())
            group = profile["traffic_groups"][0]
            assert group["protocol"] == "clickhouse" and group["max_pending_per_connection"] == 1
            result = {{"experiment": {{"actual_load_loop_start_unix_us": 1700000000000000,
                                      "actual_load_loop_end_unix_us": 1700000030000000}},
                      "verdict": "pass", "validity": [], "thresholds": [],
                      "global": {{"throughput_rps": 100.0,
                                 "latency": {{"p50_us": 1, "p99_us": 2, "p999_us": 3, "mean_us": 2}},
                                 "send_lag": {json.dumps(SEND_LAG)},
                                 "requests": {{"sent": 10, "completed": 10, "errors": 0, "timed_out": 0,
                                              "failed": 0, "late_sends": 0, "unsent": 0,
                                              "unsent_capped": False}}}},
                      "traffic_groups": [{{"name": group["name"],
                                          "dispatch": group["traffic_policy"].get("dispatch", "connection")}}],
                      "worker_threads": [{{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                           "window_run_ns": 0, "window_wait_ns": 0}}
                                         for g in profile["traffic_groups"] for t in g["threads"]]}}
            open(profile["output"]["file"], "w").write(json.dumps(result))
        '''))
        (self.load / "bin/xylem").chmod(0o755)

    def run_case(self, name, env=None, measure=False):
        host_case = replace(CASES[name], measure=measure)
        out = self.tmp / name
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[host_case.stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        config = HOST.guest_config(host_case, {})
        config.update(port=free_port(), rows=4000)
        config["seconds"].update(request=5, setup=30, gate=60)
        spec = case_spec(host_case.stack, host_case.owners, kind=host_case.kind, variant=host_case.variant.name,
                         ports=HOST.ports, config=config,
                         budget=dict(asdict(HOST.budget(host_case)), ready=20, refuse=20),
                         paths=dict(variant=str(self.variant),
                                    roots=dict(guest=str(self.root), **({"load": str(self.load)} if measure else {}))))
        spec["case"].update(name=name, owners=host_case.owners, **({"measure": True} if measure else {}))
        saved = {k: os.environ.get(k) for k in (env or {})}
        os.environ.update(env or {})
        try:
            runner = case.CaseRunner(spec, system, case.load_plugin(HERE / "guest.py"), out)
            return runner.run_case(120), out / "case"
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_a_gate_passes_on_every_owner(self):
        record, out = self.run_case("linux-4")
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        clickhouse = json.loads((out / "clickhouse.json").read_text())
        self.assertEqual(clickhouse["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertEqual(clickhouse["argv"][0], f"{self.variant}/bin/clickhouse-server")
        self.assertTrue(clickhouse["argv"][1].startswith("--config-file="))
        self.assertEqual(clickhouse["env"], dict(CH_NATIVE_WORKERS="4", CH_NATIVE_CPU_BASE="0"))
        self.assertEqual(sorted(clickhouse["gate"]["per_owner"]), ["0", "1", "2", "3"])
        self.assertEqual(sorted(r["owner"] for r in clickhouse["owners"]), [0, 1, 2, 3])
        self.assertEqual(json.loads((out / "setup.json").read_text())["rows"], 4000)
        self.assertFalse((out.parent / "measure.json").exists())
        # case.json: the load workloads' JIT settings as the server reports them
        defaults = dict(compile_aggregate_expressions="1", compile_expressions="1",
                        min_count_to_compile_aggregate_expression="3", min_count_to_compile_expression="3")
        self.assertEqual(record["fields"]["jit"], dict(point=defaults, aggregate=defaults))

    def test_stock_runs_without_owners(self):
        record, out = self.run_case("stock")
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        clickhouse = json.loads((out / "clickhouse.json").read_text())
        self.assertEqual((clickhouse["env"], clickhouse["gate"]["per_owner"]), ({}, {}))
        self.assertNotIn("owners", clickhouse)

    def test_a_wrong_answer_fails_the_case(self):
        record, _ = self.run_case("linux-1", dict(FAKE_WRONG="1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("aggregate: " in p for p in record["problems"]), record["problems"])

    def test_a_wrong_version_stops_before_the_gate(self):
        record, out = self.run_case("linux-1", dict(FAKE_VERSION="25.3.1.1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("'SELECT version()' answered 1 rows [('25.3.1.1',)]" in p for p in record["problems"]),
                        record["problems"])
        self.assertFalse((out / "gate.json").exists())

    def test_a_refusal(self):
        record, out = self.run_case("fstack-2", dict(FAKE_ONE_OWNER="1"))
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 210))
        self.assertEqual(json.loads((out / "clickhouse.json").read_text())["refusal"]["problems"], [])
        # a server that serves two owners fails the refusal case
        record, _ = self.run_case("demikernel-2")
        self.assertFalse(record["passed"])

    def test_whole_measure_case(self):
        record, out = self.run_case("linux-2", measure=True)
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual((len(result["windows"]), len(result["results"]["points"])), (10, 10))


if __name__ == "__main__":
    unittest.main()
