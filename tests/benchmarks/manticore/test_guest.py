"""Manticore's guest side: searchd's configuration and command, the verdicts (wrong answers, too
few connections, connections not open together or not closed by the server, statistics with an
idle owner, refusals), the real client against a fake HTTP server, and whole cases through the
guest's real case phase with a fake searchd and mariadb (artifacts, failures, a refusal)."""
import contextlib
from dataclasses import asdict
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import textwrap
import threading
from types import SimpleNamespace
import unittest

from selftest.support import FakeGuest, case_spec, guest_root

import case
from harness import plan as planning, plugins
import stacks

HERE = Path(__file__).resolve().parent
GUEST = case.load_plugin(HERE / "guest.py")
guest_module = SimpleNamespace(**type(GUEST).server.__globals__)
import manticore_client as client  # noqa: E402  (next to guest.py)
import manticore_verdicts as verdicts  # noqa: E402
import manticore_workload as workload  # noqa: E402

HOST = plugins.load("manticore")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2])}


def body(rows, columns=("id",)):
    return json.dumps([{"columns": [{c: {"type": "long"}} for c in columns], "data": rows, "total": len(rows),
                        "error": "", "warning": ""}])


# A tiny workload of every kind and its answers, as the server would give them.
SETUP = ["DROP TABLE IF EXISTS docs", "CREATE TABLE docs(title text, body text, gid int)",
         "INSERT INTO docs(id,title,body,gid) VALUES (1,'a b','c',1),(2,'a','c d',2)"]
QUERIES = [dict(name="term00", sql=workload.TERM_SQL.format("a")),
           dict(name="group00", sql=workload.GROUP_SQL.format("a | d")),
           dict(name="and00", sql=workload.AND_SQL.format("c d")),
           dict(name="rows00", sql=workload.ROWS_SQL.format(1, 2))]
EXPECTED = dict(term00=dict(kind="ids", value=[1, 2]), group00=dict(kind="groups", value={"1": 1, "2": 1}),
                and00=dict(kind="count", value=1), rows00=dict(kind="rows", value=[[1, "a b"], [2, "a"]]))
BODIES = dict(term00=body([{"id": 1}, {"id": 2}]),
              group00=body([{"gid": 1, "c": 1}, {"gid": 2, "c": 1}], ("gid", "c")),
              and00=body([{"c": 1}], ("c",)),
              rows00=body([{"id": 1, "title": "a b"}, {"id": 2, "title": "a"}], ("id", "title")))
OK = json.dumps([{"total": 0, "error": "", "warning": ""}])

# A fake searchd: the HTTP listener of its configuration answering the tiny workload
# (FAKE_WRONG: a wrong term00 on every other connection; FAKE_KEEP_OPEN: never closes
# after Connection: close), the statistics file of MANTICORE_MUX_STATS, a refusal of
# net_workers 2 (FAKE_ONE_OWNER), exit 0 on SIGTERM.
FAKE_SEARCHD = textwrap.dedent('''\
    import json, os, re, signal, socket, sys, threading, time, urllib.parse
    conf = open(sys.argv[sys.argv.index("-c") + 1]).read()
    owners = int((re.search(r"net_workers = (\\d+)", conf) or [0, "1"])[1])
    if os.environ.get("FAKE_ONE_OWNER") and owners != 1:
        print(f"FATAL: the fake backend runs exactly one network owner: net_workers must be 1, not {owners}",
              flush=True)
        sys.exit(1)
    host, port = re.search(r"listen = ([0-9.]+):(\\d+):http", conf).groups()
    bodies = json.loads(os.environ["FAKE_BODIES"])
    stats = os.environ.get("MANTICORE_MUX_STATS")
    counts = [dict(accepted=0, received_bytes=0, sent_bytes=0) for _ in range(owners)]
    lock = threading.Lock()
    served = [0]

    def write_stats():
        while stats:
            with lock:
                text = json.dumps(dict(backend=os.environ.get("FAKE_BACKEND", "linux"), owners=counts))
            open(stats + ".tmp", "w").write(text)
            os.rename(stats + ".tmp", stats)
            time.sleep(0.1)

    def serve(conn, index):
        owner = counts[index % owners if not os.environ.get("FAKE_IDLE") else 0]
        reader = conn.makefile("rb")
        with lock:
            owner["accepted"] += 1
        while True:
            line = reader.readline()
            if not line:
                break
            headers = {}
            while True:
                h = reader.readline()
                if h in (b"\\r\\n", b""):
                    break
                k, _, v = h.decode().partition(":")
                headers[k.strip().lower()] = v.strip()
            data = reader.read(int(headers.get("content-length", 0)))
            sql = urllib.parse.parse_qs(data.decode())["query"][0]
            name = next((n for n, q in bodies["queries"].items() if q == sql), None)
            answer = bodies["bodies"].get(name, bodies["ok"])
            if name == "term00" and os.environ.get("FAKE_WRONG") and index % 2:
                answer = bodies["wrong"]
            out = answer.encode()
            close = headers.get("connection", "").lower() == "close"
            conn.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: "
                         + str(len(out)).encode() + b"\\r\\n\\r\\n" + out)
            with lock:
                owner["received_bytes"] += len(line) + len(data) + 100
                owner["sent_bytes"] += len(out) + 60
            if close:
                if os.environ.get("FAKE_KEEP_OPEN"):
                    time.sleep(3)
                break
        conn.close()

    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    listener = socket.create_server((host, int(port)), reuse_port=False)
    listener.listen(256)
    threading.Thread(target=write_stats, daemon=True).start()
    index = 0
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn, index), daemon=True).start()
        index += 1
''')


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ConfigurationTest(unittest.TestCase):
    def test_searchd_conf(self):
        conf = guest_module.searchd_conf("198.18.0.1", dict(http=9308, mysql=9306), "/w", "/w/data", 9, owners=2)
        lines = conf.splitlines()
        self.assertEqual(lines[0], "searchd {")
        for line in ("listen = 198.18.0.1:9308:http", "listen = 198.18.0.1:9306:mysql", "buddy_path =",
                     "data_dir = /w/data", "threads = 9", "net_workers = 2", "qcache_max_bytes = 0",
                     "listen_backlog = 1024"):
            self.assertIn("    " + line, lines)
        self.assertEqual(lines[-1], "}")
        self.assertNotIn("net_workers", guest_module.searchd_conf("a", dict(http=1, mysql=2), "/w", "/d", 9))

    def ctx(self, stack, owners, stock=False, args=()):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        ctx = type("Ctx", (), {})()
        ctx.config = HOST.guest_config(CASES["stock" if stock else f"{stack}-{owners}"], {})
        ctx.case = dict(owners=None if stock else owners, variant="stock" if stock else stack)
        ctx.paths = dict(variant="/nix/store/v", roots={})
        ctx.native = dict(args=list(args), env={})
        ctx.cpus = stacks.roles(stack, stacks.native_owners(stack, owners))
        ctx.server_address, ctx.work = "198.18.0.1", tmp
        GUEST.prepare(ctx)
        return ctx

    def test_server_command(self):
        ctx = self.ctx("seastar", 2, args=["--smp", "2"])
        server = GUEST.server(ctx)
        self.assertEqual(server.argv, ["/nix/store/v/bin/searchd", "--nodetach", "-c", str(ctx.work / "searchd.conf"),
                                       "--", "--smp", "2"])
        self.assertEqual((server.env, server.cpus), (dict(MANTICORE_MUX_STATS=str(ctx.work / "stats.json")), "server"))
        conf = (ctx.work / "searchd.conf").read_text()
        self.assertIn("    net_workers = 2\n", conf)
        self.assertIn(f"    threads = {len(ctx.cpus['server'])}\n", conf)
        self.assertIn(f"    data_dir = {ctx.work / 'data'}\n", conf)
        self.assertTrue((ctx.work / "data").is_dir())
        # a refused second owner is asked for: searchd itself must refuse it
        ctx = self.ctx("fstack", 2)
        GUEST.server(ctx)
        self.assertIn("    net_workers = 2\n", (ctx.work / "searchd.conf").read_text())
        ctx = self.ctx("linux", 1, stock=True)
        server = GUEST.server(ctx)
        self.assertEqual((server.argv[-1], server.env), (str(ctx.work / "searchd.conf"), {}))
        self.assertNotIn("net_workers", (ctx.work / "searchd.conf").read_text())


class VerdictTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def responses(self, conns=8, change=None, churn=None):
        directory = self.tmp / "responses"
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir()
        for i in range(conns):
            answers = dict(BODIES, **(change or {}) if i == 3 else {})
            (directory / f"conn{i:02d}.json").write_text(json.dumps(answers))
        entries = churn if churn is not None else [dict(name=n, body=b) for n, b in BODIES.items()]
        (directory / "churn.json").write_text(json.dumps(entries))
        return directory

    def test_answers(self):
        self.assertEqual(verdicts.check_responses(self.responses(), EXPECTED, 8), [])
        for name, value in BODIES.items():
            self.assertIsNone(workload.answer_problem(EXPECTED, name, value))
        wrong = verdicts.check_responses(self.responses(change=dict(term00=body([{"id": 1}]))), EXPECTED, 8)
        self.assertEqual(len(wrong), 1)
        self.assertIn("conn03.json: term00: wrong answer [1] != [1, 2]", wrong[0])
        self.assertTrue(verdicts.check_responses(self.responses(conns=7), EXPECTED, 8))
        error = json.dumps([{"error": "no such table"}])
        self.assertIn("server error", verdicts.check_responses(self.responses(change=dict(and00=error)),
                                                               EXPECTED, 8)[0])
        missing = dict(BODIES)
        del missing["rows00"]
        (self.responses() / "conn00.json").write_text(json.dumps(missing))
        self.assertIn("no answer for ['rows00']", verdicts.check_responses(self.tmp / "responses", EXPECTED, 8)[0])
        churn = [dict(name="group00", body=BODIES["term00"])]
        self.assertIn("churn.json entry 0: group00", verdicts.check_responses(self.responses(churn=churn),
                                                                              EXPECTED, 8)[0])
        self.assertTrue(verdicts.check_responses(self.responses(churn=[dict(name="nope", body="{}")]), EXPECTED, 8))
        self.assertEqual(verdicts.check_mysql("1\n", EXPECTED), [])
        self.assertTrue(verdicts.check_mysql("2\n", EXPECTED))
        self.assertTrue(verdicts.check_mysql(None, EXPECTED))

    def test_client_summary(self):
        good = dict(problems=[], setup=dict(statements=3, completed=3),
                    keepalive=dict(connections=8, max_open=8, completed=8),
                    churn=dict(connections=200, server_closed=200))
        self.assertEqual(verdicts.check_client(good, 8, 200), [])

        def changed(key, **values):
            return verdicts.check_client(dict(good, **{key: dict(good[key], **values)}), 8, 200)

        self.assertIn("6 keep-alive connections, expected at least 8", changed("keepalive", connections=6)[0])
        self.assertIn("7 keep-alive connections open at once", changed("keepalive", max_open=7)[0])
        self.assertIn("7 of 8 keep-alive connections answered", changed("keepalive", completed=7)[0])
        self.assertIn("199 of 200 one-query connections answered and closed by the server",
                      changed("churn", server_closed=199)[0])
        self.assertTrue(changed("churn", connections=150))
        self.assertTrue(changed("setup", completed=2))
        self.assertEqual(verdicts.check_client(dict(good, problems=["x"]), 8, 200), ["x"])
        self.assertTrue(verdicts.check_client(None, 8, 200))

    def test_stats(self):
        owner = dict(accepted=110, received_bytes=600000, sent_bytes=700000)
        stats = dict(backend="linux", owners=[owner, dict(owner)])
        vf = dict(tx_bytes=1300000, rx_bytes=1500000)

        def check(value, backend="linux", owners=2, client_vf=vf, opened=210):
            return verdicts.check_stats(value, backend, owners, client_vf, opened, 1000000)

        self.assertEqual(check(stats), [])
        self.assertIn("backend 'linux', not 'tas'", check(stats, backend="tas")[0])
        self.assertTrue(check(stats, owners=1))
        idle = check(dict(stats, owners=[owner, dict(owner, accepted=0)]))
        self.assertIn("owners [1] accepted no connection", idle[0])
        self.assertIn("fewer than the client's 221", check(stats, opened=221)[0])
        self.assertTrue(check(dict(stats, owners=[dict(owner, sent_bytes=1000)] * 2)))
        self.assertIn("client VF sent", check(stats, client_vf=dict(vf, tx_bytes=1199999))[0])
        self.assertIn("client VF received", check(stats, client_vf=dict(vf, rx_bytes=1399999))[0])
        self.assertTrue(check(dict(stats, owners=[dict(owner, accepted="1")] * 2)))
        self.assertTrue(check(None))
        self.assertEqual(verdicts.check_client_vf(dict(tx_bytes=10 ** 6, rx_bytes=10 ** 6), 10 ** 6), [])
        self.assertTrue(verdicts.check_client_vf(dict(tx_bytes=10 ** 6, rx_bytes=10 ** 6 - 1), 10 ** 6))
        with self.assertRaises(ValueError):
            verdicts.counter_delta(dict(tx_bytes=5, rx_bytes=7), dict(tx_bytes=1, rx_bytes=17))

    def test_stats_rewrites(self):
        values = iter([None, ("a",), ("a",), ("b",), ("c",)])
        clock = iter(range(100))
        self.assertEqual(verdicts.await_rewrites(lambda: next(values), 2, 10, sleep=lambda _: None,
                                                 clock=lambda: next(clock)), 4)
        with self.assertRaisesRegex(verdicts.StatsTimeout, "rewritten 0 times"):
            verdicts.await_rewrites(lambda: ("same",), 2, 3, sleep=lambda _: None, clock=lambda: next(clock))

    def test_refusal(self):
        good = dict(refused=True, served=False, exit_status=1,
                    diagnostic="the fstack backend runs exactly one network owner: net_workers must be 1, not 2")
        self.assertEqual(verdicts.refusal_problems(good, 2), [])
        self.assertTrue(verdicts.refusal_problems(dict(good, diagnostic="segfault"), 2))
        self.assertTrue(verdicts.refusal_problems(dict(good, exit_status=0), 2))
        self.assertTrue(verdicts.refusal_problems(dict(good, exit_status=None), 2))
        self.assertTrue(verdicts.refusal_problems(dict(good, served=True), 2))


class FakeServer:
    """An HTTP/1.1 server answering the tiny workload in this process (for the client alone)."""

    def __init__(self, keep_open=False, wrong_every_other=False, refuse_keepalive=False):
        self.keep_open, self.wrong, self.refuse_keepalive = keep_open, wrong_every_other, refuse_keepalive
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.connections = 0
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.serve, args=(conn, self.connections), daemon=True).start()

    def serve(self, conn, index):
        import urllib.parse
        reader = conn.makefile("rb")
        queries = {q["sql"]: q["name"] for q in QUERIES}
        try:
            while True:
                line = reader.readline()
                if not line:
                    break
                headers = {}
                while True:
                    h = reader.readline()
                    if h in (b"\r\n", b""):
                        break
                    k, _, v = h.decode().partition(":")
                    headers[k.strip().lower()] = v.strip()
                sql = urllib.parse.parse_qs(reader.read(int(headers["content-length"])).decode())["query"][0]
                name = queries.get(sql)
                answer = BODIES.get(name, OK)
                if self.wrong and name == "term00" and index % 2:
                    answer = BODIES["and00"]
                close = headers.get("connection") == "close"
                extra = b"Connection: close\r\n" if self.refuse_keepalive and not close else b""
                conn.sendall(b"HTTP/1.1 200 OK\r\n" + extra + f"Content-Length: {len(answer)}\r\n\r\n".encode()
                             + answer.encode())
                if close and not self.keep_open:
                    break
        finally:
            conn.close()

    def close(self):
        self.listener.close()


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.workload = self.tmp / "workload"
        self.workload.mkdir()
        (self.workload / "setup.json").write_text(json.dumps(SETUP))
        (self.workload / "queries.json").write_text(json.dumps(QUERIES))

    def run_client(self, server, churn=20, timeout=2):
        self.addCleanup(server.close)
        out = self.tmp / f"out-{server.port}"
        code = client.main(["run", "--host", "127.0.0.1", "--port", str(server.port), "--workload",
                            str(self.workload), "--out", str(out), "--churn", str(churn), "--timeout", str(timeout)])
        return code, json.loads((out / "client.json").read_text()), out

    def test_a_good_server(self):
        server = FakeServer()
        code, summary, out = self.run_client(server)
        self.assertEqual((code, summary["problems"]), (0, []))
        self.assertEqual(summary["keepalive"]["max_open"], 8)
        self.assertEqual(summary["churn"]["server_closed"], 20)
        self.assertEqual(server.connections, 1 + 8 + 20)
        self.assertEqual(verdicts.check_client(summary, 8, 20), [])
        self.assertEqual(verdicts.check_responses(out / "responses", EXPECTED, 8), [])
        churn = json.loads((out / "responses/churn.json").read_text())
        self.assertEqual([e["name"] for e in churn[:5]], ["term00", "group00", "and00", "rows00", "term00"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(server.port)]), 0)

    def test_a_connection_the_server_does_not_close(self):
        code, summary, _ = self.run_client(FakeServer(keep_open=True), churn=4, timeout=0.5)
        self.assertEqual((code, summary["churn"]["server_closed"]), (1, 0))
        self.assertIn("did not close the connection", summary["problems"][0])
        self.assertTrue(verdicts.check_client(summary, 8, 4))

    def test_different_answers_and_a_closed_keepalive(self):
        code, summary, out = self.run_client(FakeServer(wrong_every_other=True))
        self.assertEqual(code, 1)
        self.assertIn("term00: 2 different answers across the connections", summary["problems"])
        self.assertTrue(verdicts.check_responses(out / "responses", EXPECTED, 8))
        code, summary, _ = self.run_client(FakeServer(refuse_keepalive=True))
        self.assertEqual(code, 1)
        self.assertIn("the server closed a keep-alive connection", summary["problems"][0])
        self.assertLess(summary["keepalive"]["completed"], 8)

    def test_no_server(self):
        port = free_port()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(port), "--timeout", "1"]), 2)


class WholeCaseTest(unittest.TestCase):
    """The guest's real case phase with a fake searchd, mariadb and guest root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        root = self.tmp / "guest-root"
        (root / "share/stackbench-plugin").mkdir(parents=True)
        (root / "share/stackbench-plugin/expected.json").write_text(json.dumps(EXPECTED))
        (root / "bin").mkdir()
        (root / "bin/manticore-test-python").write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")
        (root / "bin/manticore-test-mariadb").write_text("#!/bin/sh\necho \"$FAKE_MYSQL\"\n")
        variant = self.tmp / "variant"
        (variant / "bin").mkdir(parents=True)
        (variant / "bin/searchd").write_text(f"#!{sys.executable}\n" + FAKE_SEARCHD)
        for path in (root / "bin/manticore-test-python", root / "bin/manticore-test-mariadb", variant / "bin/searchd"):
            path.chmod(0o755)
        self.workload = self.tmp / "workload"
        self.workload.mkdir()
        (self.workload / "setup.json").write_text(json.dumps(SETUP))
        (self.workload / "queries.json").write_text(json.dumps(QUERIES))
        self.root, self.variant = root, variant

    def run_case(self, name, env=None):
        host_case = CASES[name]
        out = self.tmp / name
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[host_case.stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        config = HOST.guest_config(host_case, {})
        config.update(ports=dict(http=free_port(), mysql=free_port()), churn=12, min_bytes=1000)
        config["seconds"].update(client=60, request=2)
        spec = case_spec(host_case.stack, host_case.owners or 1, kind=host_case.kind, variant=host_case.variant.name,
                         ports=HOST.ports, config=config, budget=dict(asdict(HOST.budget(host_case)), ready=20,
                                                                      refuse=20),
                         paths=dict(variant=str(self.variant), roots=dict(guest=str(self.root),
                                                                          workload=str(self.workload))))
        spec["case"].update(name=name, owners=host_case.owners)
        bodies = dict(queries={q["name"]: q["sql"] for q in QUERIES}, bodies=BODIES, ok=OK, wrong=body([{"id": 2}]))
        fake = dict(dict(FAKE_BODIES=json.dumps(bodies), FAKE_MYSQL="1", FAKE_BACKEND=host_case.variant.name),
                    **(env or {}))
        saved = {k: os.environ.get(k) for k in fake}
        os.environ.update(fake)
        try:
            runner = case.CaseRunner(spec, system, case.load_plugin(HERE / "guest.py"), out)
            return runner.run_case(120), out / "case"
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_a_socket_mux_case_passes_with_its_artifacts(self):
        record, out = self.run_case("linux-2")
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual(json.loads((out / "workload.json").read_text())["path"], str(self.workload))
        client_json = json.loads((out / "client.json").read_text())
        self.assertEqual((client_json["keepalive"]["max_open"], client_json["churn"]["server_closed"]), (8, 12))
        self.assertEqual(len(list((out / "responses").glob("conn*.json"))), 8)
        self.assertEqual((out / "mysql.txt").read_text(), "1\n")
        stats = json.loads((out / "stats.json").read_text())
        self.assertEqual((stats["backend"], len(stats["owners"])), ("linux", 2))
        record = json.loads((out / "manticore.json").read_text())
        self.assertEqual(record["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertTrue((out / "searchd.conf").is_file())

    def test_stock_passes_without_statistics(self):
        record, out = self.run_case("stock")
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertFalse((out / "stats.json").exists())

    def test_failures_are_reported(self):
        record, _ = self.run_case("linux-1", dict(FAKE_WRONG="1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("term00: wrong answer" in p for p in record["problems"]), record["problems"])
        record, _ = self.run_case("linux-2", dict(FAKE_IDLE="1"))
        self.assertFalse(record["passed"])
        self.assertIn("owners [1] accepted no connection", record["problems"])
        record, _ = self.run_case("stock", dict(FAKE_MYSQL="7"))
        self.assertTrue(any("MySQL protocol answer for and00: '7'" in p for p in record["problems"]),
                        record["problems"])

    def test_a_refusal(self):
        record, out = self.run_case("fstack-2", dict(FAKE_ONE_OWNER="1"))
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 1))
        self.assertIn("net_workers must be 1, not 2", record["diagnostic"])
        self.assertTrue((out / "refusal.log").is_file())
        refusal = json.loads((out / "manticore.json").read_text())["refusal"]
        self.assertEqual(refusal["problems"], [])
        # a server that serves two owners fails the refusal case
        record, _ = self.run_case("demikernel-2")
        self.assertFalse(record["passed"])

    def test_an_ntcp_refusal_on_the_one_owner_configuration(self):
        record, _ = self.run_case("ntcp-2", dict(FAKE_ONE_OWNER="1"))
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual((record["refused"], record["served"]), (True, False))
        self.assertIn("net_workers must be 1, not 2", record["diagnostic"])
        native = record["native"]
        self.assertEqual((native["owners"], native["daemon"], native["kernel_address"]), (1, None, False))
        config = json.loads(Path(native["env"]["NTCP_MUX_CONFIG"]).read_text())
        self.assertEqual((config["io"], config["addresses"], config["cpus"]), ("dpdk", ["198.18.0.1"], [0]))


if __name__ == "__main__":
    unittest.main()
