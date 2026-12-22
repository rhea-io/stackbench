"""h2o's guest side: its configuration and command, the verdicts (client summaries, the client
VF, refusals), the real client against fake HTTP servers (right and wrong bytes, a closed
keep-alive, an open one-request connection, a missing document), the measurement with fake
gates and Xylem runs, and whole cases through the guest's real case phase with a fake h2o
(artifacts, a measured case, failures, a refusal, ntcp's owners, stock)."""
import contextlib
from dataclasses import asdict, replace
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
from unittest.mock import patch

from selftest import profile_toml
from selftest.support import FakeGuest, case_spec, guest_root

import case
import load
from harness import plan as planning, plugins
import stacks

HERE = Path(__file__).resolve().parent
GUEST = case.load_plugin(HERE / "guest.py")
guest_module = SimpleNamespace(**type(GUEST).server.__globals__)
import h2o_client as client  # noqa: E402  (next to guest.py)
import h2o_documents as documents  # noqa: E402
import h2o_server  # noqa: E402

HOST = plugins.load("h2o")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2, 4], everything=True)}
COUNT = len(documents.manifest())

# Xylem's send lag of a clean run.
SEND_LAG = dict(sample_count=48, mean_us=4.0, p99_us=20.0, max_us=40.0, late_threshold_us=100.0)

# A fake h2o: the listener of its configuration serving file.dir over HTTP/1.1
# keep-alive ("/" is index.html, anything else missing a 404), the readiness
# line, exit 0 on SIGTERM. FAKE_ONE_OWNER: socket-mux's refusal of num-threads
# above 1; FAKE_WRONG: one wrong byte in every third 16 KiB document it serves.
FAKE_H2O = textwrap.dedent('''\
    import http.server, os, re, signal, sys, threading
    conf = open(sys.argv[sys.argv.index("-c") + 1]).read()
    threads = int(re.search(r"^num-threads: (\\d+)$", conf, re.M)[1])
    if os.environ.get("FAKE_ONE_OWNER") and threads != 1:
        print("socket-mux worker startup failed: -22", flush=True)
        sys.exit(71)
    host = re.search(r"^  host: (\\S+)$", conf, re.M)[1]
    port = int(re.search(r"^  port: (\\d+)$", conf, re.M)[1])
    docs = re.search(r"file.dir: (\\S+)$", conf, re.M)[1]
    served = {}
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            name = "index.html" if self.path == "/" else self.path.lstrip("/")
            try:
                body = open(os.path.join(docs, name), "rb").read()
                status = 200
            except OSError:
                body, status = b"not found", 404
            with lock:
                served[name] = count = served.get(name, 0) + 1
            if os.environ.get("FAKE_WRONG") and name == "b16384.bin" and count % 3 == 0:
                body = body[:100] + bytes([body[100] ^ 1]) + body[101:]
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    server = http.server.ThreadingHTTPServer((host, port), Handler)
    print(f"h2o server (pid:{os.getpid()}) is ready to serve requests with {threads} threads", flush=True)
    server.serve_forever()
''')


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def workload_dir(test):
    tmp = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, tmp)
    documents.write(tmp / "workload")
    return tmp / "workload"


class DocumentsTest(unittest.TestCase):
    def test_the_document_set(self):
        work = workload_dir(self)
        manifest = json.loads((work / "documents.json").read_text())
        self.assertEqual(manifest, documents.manifest())
        self.assertEqual([e["path"] for e in manifest][:2], ["/", "/b0.bin"])
        self.assertEqual([e["size"] for e in manifest[1:]], [0, 1, 64, 1460, 4096, 16384, 65536, 1048576])
        self.assertEqual(sorted(p.name for p in (work / "docs").iterdir()), sorted(e["file"] for e in manifest))
        self.assertIn(documents.SMALL, [e["path"] for e in manifest])
        self.assertIn(documents.LARGE, [e["path"] for e in manifest])
        # deterministic, and different per document
        self.assertEqual(documents.content("b64.bin", 64), documents.content("b64.bin", 64))
        self.assertNotEqual(documents.content("b64.bin", 64), documents.content("b1460.bin", 64))
        self.assertEqual(len({e["sha256"] for e in manifest}), len(manifest))


class ConfigurationTest(unittest.TestCase):
    def test_h2o_conf(self):
        conf = h2o_server.h2o_conf("198.18.0.1", 8080, "/w/docs", 4)
        self.assertEqual(conf.splitlines(), ["num-threads: 4", "tcp-reuseport: ON", "tcp-fastopen: 0",
                                             "http1-upgrade-to-http2: OFF", "listen:", "  host: 198.18.0.1",
                                             "  port: 8080", "hosts:", "  default:", "    paths:", '      "/":',
                                             "        file.dir: /w/docs"])
        self.assertEqual(h2o_server.h2o_conf("a", 1, "/d", 1, user="root").splitlines()[0], "user: root")
        # an outside runner's (tests/launch): its CPUs, its connections and no idle connection closed
        self.assertEqual(h2o_server.h2o_conf("198.18.0.1", 8080, "/w/docs", 2, cores=[4, 2], connections=256,
                                             idle_seconds=3600).splitlines(),
                         ["num-threads: [4, 2]", *conf.splitlines()[1:4], "max-connections: 1280",
                          "http1-request-timeout: 3600", "http1-request-io-timeout: 3600", *conf.splitlines()[4:]])

    def ctx(self, stack, owners, args=(), stock=False):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        variant = "stock" if stock else stack
        ctx = SimpleNamespace(config=HOST.guest_config(CASES[f"{variant}-{owners}"], {}),
                              case=dict(owners=owners, variant=variant),
                              paths=dict(variant="/nix/store/v", roots=dict(workload="/nix/store/w")),
                              native=dict(args=list(args), env={}),
                              cpus=stacks.roles(stack, stacks.native_owners(stack, owners)),
                              server_address="198.18.0.1", work=tmp)
        GUEST.prepare(ctx)
        return ctx

    def test_server_command(self):
        ctx = self.ctx("seastar", 2, args=["--smp", "2"])
        with patch.object(os, "geteuid", return_value=0):
            server = GUEST.server(ctx)
        self.assertEqual(server.argv, ["/nix/store/v/bin/h2o", "-c", str(ctx.work / "h2o.conf"), "--", "--smp", "2"])
        self.assertEqual((server.env, server.cpus), (dict(H2O_MUX_STATS=str(ctx.work / "owner-stats.json")), "target"))
        conf = (ctx.work / "h2o.conf").read_text()
        self.assertEqual(conf, h2o_server.h2o_conf("198.18.0.1", 8080, "/nix/store/w/docs", 2, user="root"))
        self.assertEqual((ctx.h2o["threads"], ctx.h2o["cpus"]), (2, [0, 1]))
        # ntcp has no native arguments; four owners are four threads
        ctx = self.ctx("ntcp", 4)
        with patch.object(os, "geteuid", return_value=1000):
            server = GUEST.server(ctx)
        self.assertEqual(server.argv, ["/nix/store/v/bin/h2o", "-c", str(ctx.work / "h2o.conf")])
        self.assertTrue((ctx.work / "h2o.conf").read_text().startswith("num-threads: 4\n"))
        # a refused second owner is asked for: h2o itself must refuse it
        ctx = self.ctx("fstack", 2)
        GUEST.server(ctx)
        self.assertIn("num-threads: 2\n", (ctx.work / "h2o.conf").read_text())

    def test_stock_runs_the_linux_cases_configuration_on_its_cpus(self):
        for owners in (1, 2, 4):
            with self.subTest(owners=owners), patch.object(os, "geteuid", return_value=0):
                stock, linux = self.ctx("linux", owners, stock=True), self.ctx("linux", owners)
                server, reference = GUEST.server(stock), GUEST.server(linux)
                self.assertEqual(server.argv, ["/nix/store/v/bin/h2o", "-c", str(stock.work / "h2o.conf")])
                # no owners' statistics: upstream keeps none
                self.assertEqual((server.env, server.cpus), ({}, "target"))
                self.assertEqual((stock.work / "h2o.conf").read_text(), (linux.work / "h2o.conf").read_text())
                self.assertEqual((stock.h2o["threads"], stock.h2o["cpus"]), (owners, linux.h2o["cpus"]))
                self.assertEqual(reference.cpus, "target")


class VerdictTest(unittest.TestCase):
    def summary(self, **changes):
        summary = dict(documents=["/"] * 9, rounds=4, keepalive=dict(connections=8, max_open=8, completed=8,
                                                                      requests=8 * 4 * 9),
                       churn=dict(connections=200, server_closed=200), sent_bytes=100, received_bytes=1000,
                       problems=[], problem_count=0)
        summary.update(changes)
        return summary

    def test_client(self):
        check = guest_module.check_client
        self.assertEqual(check(self.summary(), 8, 4, 200, 9), [])
        self.assertEqual(check(None, 8, 4, 200, 9), ["no client summary (client.json)"])
        problems = check(self.summary(keepalive=dict(connections=8, max_open=5, completed=7, requests=200),
                                      churn=dict(connections=200, server_closed=199),
                                      problems=["x"], problem_count=3), 8, 4, 200, 9)
        self.assertEqual(problems, ["x", "2 more client problems",
                                    "7 of 8 keep-alive connections answered every document, expected 8",
                                    "5 keep-alive connections open at once, expected 8",
                                    "200 keep-alive requests answered, expected 288",
                                    "199 of 200 one-request connections answered and closed by the server, expected 200"])
        self.assertIn("the client fetched documents", check(self.summary(documents=["/"]), 8, 4, 200, 9)[0])

    def test_client_vf(self):
        check = guest_module.check_client_vf
        self.assertEqual(check(dict(tx_bytes=100, rx_bytes=1000), self.summary()), [])
        self.assertEqual(check(dict(tx_bytes=99, rx_bytes=10), self.summary()),
                         ["client VF tx_bytes 99, fewer than the client's 100",
                          "client VF rx_bytes 10, fewer than the client's 1000"])
        self.assertEqual(check(dict(tx_bytes=0, rx_bytes=0), None), [])
        with self.assertRaisesRegex(ValueError, "went back"):
            guest_module.counter_delta(dict(tx_bytes=2, rx_bytes=2), dict(tx_bytes=1, rx_bytes=3))

    def test_refusal(self):
        ctx = SimpleNamespace(case=dict(owners=2), h2o={}, work=Path(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, ctx.work)
        ctx.out = ctx.work
        good = dict(refused=True, served=False, exit_status=71, diagnostic="x\nsocket-mux worker startup failed: -22\n")
        self.assertEqual(GUEST.refusal(ctx, good), [])
        self.assertEqual(json.loads((ctx.out / "h2o.json").read_text())["refusal"]["problems"], [])
        problems = GUEST.refusal(ctx, dict(good, exit_status=0, served=True, diagnostic="h2o server (pid:1) is ready "
                                           "to serve requests with 2 threads"))
        self.assertEqual(len(problems), 3, problems)
        self.assertEqual(GUEST.refusal(ctx, dict(good, exit_status=None))[0], "h2o's exit status None is not a failure")


class FakeServer:
    """An HTTP/1.1 server of the workload's documents on loopback."""

    def __init__(self, work, wrong=None, close_keepalive=False, keep_open=False, missing=None):
        self.work, self.wrong, self.close_keepalive, self.keep_open, self.missing = \
            work, wrong, close_keepalive, keep_open, missing
        self.bodies = {path: body for path, _, body in documents.documents()}
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.served = {}
        self.lock = threading.Lock()
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        reader = conn.makefile("rb")
        try:
            while True:
                line = reader.readline()
                if not line:
                    return
                close = False
                while True:
                    header = reader.readline()
                    if header in (b"\r\n", b""):
                        break
                    close |= header.lower().startswith(b"connection: close")
                path = line.split()[1].decode()
                with self.lock:
                    self.served[path] = count = self.served.get(path, 0) + 1
                body = self.bodies.get(path)
                status = b"200 OK" if body is not None and path != self.missing else b"404 Not Found"
                body = body if status.startswith(b"200") else b"no"
                if path == self.wrong and count % 2 == 0:
                    body = body[:-1] + bytes([body[-1] ^ 1])
                extra = b"Connection: close\r\n" if self.close_keepalive and not close else b""
                conn.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n"
                             + extra + b"\r\n" + body)
                if (close and not self.keep_open) or extra:
                    return
        except OSError:
            pass
        finally:
            reader.close()
            conn.close()

    def close(self):
        self.sock.close()


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.work = workload_dir(self)
        self.out = self.work.parent / "out"

    def run_client(self, server, *extra, churn=12):
        self.addCleanup(server.close)
        with contextlib.redirect_stderr(io.StringIO()):
            code = client.main(["run", "--host", "127.0.0.1", "--port", str(server.port), "--workload", str(self.work),
                                "--out", str(self.out), "--connections", "3", "--rounds", "2", "--churn", str(churn),
                                "--churn-concurrency", "4", "--timeout", "2", *extra])
        return code, json.loads((self.out / "client.json").read_text())

    def test_a_good_server(self):
        code, summary = self.run_client(FakeServer(self.work))
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["keepalive"], dict(connections=3, max_open=3, completed=3, requests=3 * 2 * COUNT))
        self.assertEqual(summary["churn"], dict(connections=12, server_closed=12))
        self.assertEqual(guest_module.check_client(summary, 3, 2, 12, COUNT), [])
        bodies = sum(e["size"] for e in documents.manifest())
        self.assertGreaterEqual(summary["body_bytes"], 3 * 2 * bodies)
        self.assertGreater(summary["received_bytes"], summary["body_bytes"])
        code, summary = self.run_client(FakeServer(self.work), "--only", documents.SMALL, documents.LARGE, churn=0)
        self.assertEqual((code, summary["documents"], summary["keepalive"]["requests"]),
                         (0, [documents.SMALL, documents.LARGE], 3 * 2 * 2))

    def test_wrong_bytes_and_statuses(self):
        code, summary = self.run_client(FakeServer(self.work, wrong="/b65536.bin"))
        self.assertEqual(code, 1)
        self.assertTrue(any("GET /b65536.bin: 65536 body bytes differ from the document's 65536 at byte 65535" in p
                            for p in summary["problems"]), summary["problems"])
        self.assertTrue(guest_module.check_client(summary, 3, 2, 12, COUNT))
        code, summary = self.run_client(FakeServer(self.work, missing="/b1.bin"))
        self.assertEqual(code, 1)
        self.assertTrue(any("GET /b1.bin: status 404" in p for p in summary["problems"]), summary["problems"])

    def test_a_closed_keepalive_and_an_open_one_request_connection(self):
        code, summary = self.run_client(FakeServer(self.work, close_keepalive=True), churn=0)
        self.assertEqual(code, 1)
        self.assertTrue(any("the server closed a keep-alive connection" in p for p in summary["problems"]))
        code, summary = self.run_client(FakeServer(self.work, keep_open=True), churn=2)
        self.assertEqual(code, 1)
        self.assertEqual(summary["churn"]["server_closed"], 0)
        self.assertTrue(any("did not close the connection" in p or "timed out" in p for p in summary["problems"]),
                        summary["problems"])

    def test_a_corrupt_workload_and_no_server(self):
        (self.work / "docs/b64.bin").write_bytes(b"x" * 64)
        code, summary = self.run_client(FakeServer(self.work))
        self.assertEqual((code, summary["problem_count"]), (1, 1))
        self.assertIn("b64.bin: not the manifest's 64 bytes", summary["problems"][0])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(free_port()),
                                          "--timeout", "1"]), 2)
            server = FakeServer(self.work, missing=documents.SMALL)
            self.addCleanup(server.close)
            self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(server.port)]), 3)


class MeasureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        documents.write(self.tmp / "workload")
        self.points, self.windows, self.profiles, self.gates = [], [], [], []
        self.ctx = SimpleNamespace(work=self.tmp, paths={"roots": dict(guest=str(self.tmp), load=str(self.tmp),
                                                                        workload=str(self.tmp / "workload"))},
                                   cpus={"peer": [9, 10, 11, 12]}, server_address="198.18.0.1",
                                   config=dict(HOST.guest_config(replace(CASES["linux-4"], measure=True), {})),
                                   client_argv=lambda argv, cpus=None: argv, measure_results=self.results,
                                   record_measure_window=lambda name, start, end: self.windows.append(name),
                                   load_hook=None, h2o={}, case=dict(name="linux-4"))
        self.failure = None

    def results(self, **fields):
        self.points[:] = fields["points"]

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        if name == "measure-gate":
            self.gates.append(argv)
            out = Path(argv[argv.index("--out") + 1])
            out.mkdir(parents=True, exist_ok=True)
            only = argv[argv.index("--only") + 1:]
            summary = dict(documents=only, rounds=1, keepalive=dict(connections=1, max_open=1, completed=1,
                                                                    requests=len(only)),
                           churn=dict(connections=0, server_closed=0), problems=[], problem_count=0)
            if self.failure == "gate":
                summary.update(problems=[f"GET {only[1]}: status 404"], problem_count=1)
            (out / "client.json").write_text(json.dumps(summary))
            return (1 if self.failure == "gate" else 0), ""
        profile = profile_toml.loads(Path(argv[-1]).read_text())
        self.profiles.append(profile)
        group = profile["traffic_groups"][0]
        result = {"experiment": dict(actual_load_loop_start_unix_us=1700000000000000,
                                     actual_load_loop_end_unix_us=1700000030000000),
                  "verdict": "pass", "validity": [], "thresholds": [],
                  "global": dict(throughput_rps=1000 + len(self.profiles),
                                 latency=dict(p50_us=1, p99_us=2, p999_us=3, mean_us=2), send_lag=SEND_LAG,
                                 requests=dict(sent=10, completed=10, errors=1 if self.failure == "errors" else 0,
                                               timed_out=0, failed=0, late_sends=0, unsent=0, unsent_capped=False)),
                  "traffic_groups": [dict(name=group["name"], dispatch=group["traffic_policy"].get("dispatch",
                                                                                                   "connection"))],
                  "worker_threads": [{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                      "window_run_ns": 0, "window_wait_ns": 0}
                                     for g in profile["traffic_groups"] for t in g["threads"]]}
        Path(profile["output"]["file"]).write_text(json.dumps(result))
        return 0, ""

    def run_measure(self):
        with patch.object(GUEST, "bounded", side_effect=self.bounded), \
                patch.object(load, "bounded", side_effect=self.bounded):
            return GUEST.measure(self.ctx)

    def test_sweep(self):
        self.assertEqual(self.run_measure(), [])
        (gate,) = self.gates
        self.assertEqual(gate[gate.index("--only") + 1:], ["/b64.bin", "/b16384.bin"])
        self.assertEqual([gate[gate.index(flag) + 1] for flag in ("--connections", "--rounds", "--churn")],
                         ["1", "1", "0"])
        self.assertEqual((len(self.points), len(self.windows), len(self.profiles)), (10, 10, 20))
        self.assertEqual([p["window"] for p in self.points][:5],
                         ["small-closed-loop-1", "small-closed-loop-8", "small-closed-loop-32",
                          "small-closed-loop-128", "small-poisson-32"])
        self.assertEqual(self.points[5]["window"], "16k-closed-loop-1")
        self.assertEqual({p["document"] for p in self.points[:5]} | {p["document"] for p in self.points[5:]},
                         {"/b64.bin", "/b16384.bin"})
        for profile in self.profiles:
            group = profile["traffic_groups"][0]
            self.assertEqual((group["protocol"], group["transport"], group["target"], group["max_pending_per_connection"]),
                             ("http", "tcp", "198.18.0.1:8080", 1))
            self.assertIn(group["protocol_config"], [dict(method="GET", path="/b64.bin"),
                                                     dict(method="GET", path="/b16384.bin")])

    def test_the_owners_statistics_place_every_point(self):
        seen = []

        def sweep(ctx, name, port, workloads, first=()):
            seen.append(first)
            return []
        self.ctx.load_hook = ["observer"]
        with patch.object(load, "sweep", side_effect=sweep):
            self.assertEqual(self.run_measure(), [])
        (first,) = seen
        self.assertEqual([type(hook) for hook in first], [load.OwnerStats])
        self.assertEqual((first[0].path, first[0].counters), (self.tmp / "owner-stats.json", ("accepted",)))
        self.assertEqual(self.ctx.load_hook, ["observer"])
        # stock keeps no owners' statistics: the Observer alone places its points
        self.ctx.config["stock"] = True
        with patch.object(load, "sweep", side_effect=sweep):
            self.assertEqual(self.run_measure(), [])
        self.assertEqual(seen[1], [])

    def test_failures(self):
        self.failure = "gate"
        problems = self.run_measure()
        self.assertTrue(problems and all(p.startswith("measure gate: ") for p in problems), problems)
        self.assertIn("measure gate: GET /b16384.bin: status 404", problems)
        self.assertEqual(self.profiles, [])
        self.failure = "errors"
        self.assertIn("errors 1", self.run_measure()[0])


class WholeCaseTest(unittest.TestCase):
    """The guest's real case phase with a fake h2o, the real client and guest root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        root = self.tmp / "guest-root"
        (root / "bin").mkdir(parents=True)
        (root / "bin/h2o-test-python").write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")
        variant = self.tmp / "variant"
        (variant / "bin").mkdir(parents=True)
        (variant / "bin/h2o").write_text(f"#!{sys.executable}\n" + FAKE_H2O)
        for path in (root / "bin/h2o-test-python", variant / "bin/h2o"):
            path.chmod(0o755)
        documents.write(self.tmp / "workload")
        self.root, self.variant, self.workload = root, variant, self.tmp / "workload"

    def run_case(self, name, env=None, measure=False):
        host_case = replace(CASES[name], measure=measure)
        out = self.tmp / name
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[host_case.stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 9)
        config = HOST.guest_config(host_case, {})
        config.update(port=free_port(), churn=12, rounds=2, connections=4)
        config["seconds"].update(client=60, request=5)
        spec = case_spec(host_case.stack, host_case.owners, kind=host_case.kind, variant=host_case.variant.name,
                         ports=HOST.ports, config=config,
                         budget=dict(asdict(HOST.budget(host_case)), ready=20, refuse=20),
                         paths=dict(variant=str(self.variant), roots=dict(guest=str(self.root),
                                                                          workload=str(self.workload))))
        spec["case"].update(name=name, **({"measure": True} if measure else {}))
        if measure:
            xylem = self.tmp / "load/bin/xylem"
            xylem.parent.mkdir(parents=True, exist_ok=True)
            xylem.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(HERE.parents[1])!r})\n"
                             + textwrap.dedent('''\
                import json, os
                from selftest import profile_toml
                profile = profile_toml.loads(open(sys.argv[2]).read())
                group = profile["traffic_groups"][0]
                result = {"experiment": {"actual_load_loop_start_unix_us": 1700000000123456,
                                         "actual_load_loop_end_unix_us": 1700000030123456},
                          "verdict": "pass", "validity": [], "thresholds": [],
                          "global": {"throughput_rps": 100.0,
                                     "latency": {"p50_us": 1, "p99_us": 2, "p999_us": 3, "mean_us": 2},
                                     "send_lag": {"sample_count": 10, "mean_us": 3.0, "p99_us": 9.0, "max_us": 12.0,
                                                  "late_threshold_us": 100.0},
                                     "requests": {"sent": 10, "completed": 10, "errors": 0, "timed_out": 0,
                                                  "failed": int(os.environ.get("FAKE_XYLEM_FAILED", "0")),
                                                  "late_sends": 0, "unsent": 0, "unsent_capped": False}},
                          "traffic_groups": [{"name": group["name"],
                                              "dispatch": group["traffic_policy"].get("dispatch", "connection")}],
                          "worker_threads": [{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                              "window_run_ns": 0, "window_wait_ns": 0}
                                             for g in profile["traffic_groups"] for t in g["threads"]]}
                open(profile["output"]["file"], "w").write(json.dumps(result))
            '''))
            xylem.chmod(0o755)
            spec["paths"]["roots"]["load"] = str(xylem.parent.parent)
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

    def test_a_case_passes_with_its_artifacts(self):
        record, out = self.run_case("linux-2")
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        summary = json.loads((out / "client.json").read_text())
        self.assertEqual((summary["keepalive"]["max_open"], summary["churn"]["server_closed"]), (4, 12))
        h2o = json.loads((out / "h2o.json").read_text())
        self.assertEqual(h2o["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertEqual((h2o["threads"], h2o["client"]["problem_count"]), (2, 0))
        self.assertGreaterEqual(h2o["client_vf"]["rx_bytes"], summary["received_bytes"])
        self.assertTrue((out / "h2o.conf").read_text().startswith(("num-threads: 2\n", "user: root\n")))
        self.assertFalse((out.parent / "measure.json").exists())

    def test_a_measured_case(self):
        record, out = self.run_case("linux-1", measure=True)
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        result = json.loads((out.parent / "measure.json").read_text())
        points = result["results"]["points"]
        self.assertEqual((len(result["windows"]), len(points)), (10, 10))
        self.assertEqual([p["document"] for p in points], ["/b64.bin"] * 5 + ["/b16384.bin"] * 5)
        self.assertTrue(all(p["valid"] for p in points))
        gate = json.loads((out / "h2o.json").read_text())["measure_gate"]
        self.assertEqual((gate["documents"], gate["problem_count"]), (["/b64.bin", "/b16384.bin"], 0))

    def test_stock_cases_pass_without_owners_statistics(self):
        for owners in (1, 4):
            with self.subTest(owners=owners):
                record, out = self.run_case(f"stock-{owners}")
                self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
                h2o = json.loads((out / "h2o.json").read_text())
                self.assertEqual((h2o["threads"], h2o["env"], h2o["stop"]),
                                 (owners, {}, dict(signal="SIGTERM", exit_status=0)))
                self.assertTrue((out / "h2o.conf").read_text().startswith((f"num-threads: {owners}\n", "user: root\n")))
                self.assertFalse((out / "owner-stats.json").exists())
        record, out = self.run_case("stock-2", measure=True)
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        points = json.loads((out.parent / "measure.json").read_text())["results"]["points"]
        self.assertEqual(len(points), 10)
        self.assertTrue(all(p["valid"] and "owner_stats" not in p for p in points), points[0])
        # wrong bytes fail stock as they fail the variants
        shutil.rmtree(self.tmp / "stock-1")
        record, _ = self.run_case("stock-1", dict(FAKE_WRONG="1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("GET /b16384.bin: 16384 body bytes differ" in p for p in record["problems"]),
                        record["problems"])

    def test_a_measured_load_failure_fails_the_case(self):
        record, out = self.run_case("linux-1", dict(FAKE_XYLEM_FAILED="1"), measure=True)
        self.assertFalse(record["passed"])
        self.assertTrue(any("small-closed-loop-1 warmup: errors 0, timed_out 0, failed 1" in p
                            for p in record["problems"]), record["problems"])

    def test_wrong_bytes_fail_the_case(self):
        record, _ = self.run_case("linux-1", dict(FAKE_WRONG="1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("GET /b16384.bin: 16384 body bytes differ from the document's 16384 at byte 100" in p
                            for p in record["problems"]), record["problems"])

    def test_a_refusal(self):
        record, out = self.run_case("fstack-2", dict(FAKE_ONE_OWNER="1"))
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 71))
        self.assertTrue((out / "refusal.log").is_file())
        self.assertEqual(json.loads((out / "h2o.json").read_text())["refusal"]["problems"], [])
        # an h2o that serves two owners fails the refusal case
        record, _ = self.run_case("demikernel-2")
        self.assertFalse(record["passed"])

    def test_ntcp_serves_four_owners_on_one_address(self):
        record, _ = self.run_case("ntcp-4")
        # the fake h2o serves through the kernel, which no userspace stack's server may
        # (its listener and whichever connections it held when sampled)
        (problem,) = record["problems"]
        self.assertRegex(problem, r"^the ntcp server held \d+ kernel INET sockets while serving$")
        config = json.loads(Path(record["native"]["env"]["NTCP_MUX_CONFIG"]).read_text())
        self.assertEqual((config["address"], config["owners"], config["cpus"]), ("198.18.0.1", 4, [0, 1, 2, 3]))


if __name__ == "__main__":
    unittest.main()
