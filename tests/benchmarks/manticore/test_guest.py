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
import statistics
import sys
import tempfile
import textwrap
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from selftest import profile_toml
from selftest.support import FakeGuest, case_spec, guest_root, reason

import case
import load
import observe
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
# ... and the four-owner ones (linux-4, ntcp-4), for searchd's configuration
CASES_4 = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [4], everything=True)}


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

# Xylem's send lag and request counts of a clean run, and its traffic group of `profile`.
SEND_LAG = dict(sample_count=48, mean_us=4.0, p99_us=20.0, max_us=40.0, late_threshold_us=100.0)
REQUESTS = dict(sent=48, completed=47, errors=0, timed_out=0, failed=0, late_sends=0, unsent=0, unsent_capped=False)


def groups(profile):
    group = profile["traffic_groups"][0]
    return [dict(name=group["name"], dispatch=group["traffic_policy"].get("dispatch", "connection"))]


def worker_threads(profile):
    """Xylem's worker_threads of `profile`'s load threads, unbound as on a single NUMA node."""
    group = profile["traffic_groups"][0]
    return [{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
             "window_run_ns": 0, "window_wait_ns": 0} for g in profile["traffic_groups"] for t in g["threads"]]

def searchd_threads(record):
    """The Observer's thread records (observe.thread_deltas()) of searchd placed as `record`
    (guest.placement()): each pinned owner on its CPU, the Timer and a work pool thread on the
    process's CPUs."""
    process = stacks.cpu_list(record["cpus"]["process"])
    rows = [dict(tid=100 + k, comm=name, affinity=stacks.cpu_list(cpus), state="kept")
            for k, (name, cpus) in enumerate((record["cpus"]["owners"] or {}).items())]
    return rows + [dict(tid=98, comm="Timer", affinity=process, state="kept"),
                   dict(tid=99, comm="work_0", affinity=process, state="kept")]


class Threads(load.StackHook):
    """The Observer's part of each window for these sweeps: searchd's threads as `record` places them,
    or `rows` instead."""
    key = "observe"

    def __init__(self, record, rows=None):
        self.record, self.rows = record, rows

    def end(self, ctx, window, state):
        return dict(threads=searchd_threads(self.record) if self.rows is None else self.rows), []


def placed_threads(host_case):
    """observe.threads(), each thread's comm and affinity as searchd of `host_case` placed by
    guest.placement() would have them: the lowest tids its pinned owners, every other thread on the
    process's CPUs."""
    real = observe.threads
    record = guest_module.placement(host_case.variant.name == "stock", host_case.stack, host_case.owners,
                                    stacks.roles(host_case.stack, host_case.native_owners))
    owners = list((record["cpus"]["owners"] or {}).items())
    process = stacks.cpu_list(record["cpus"]["process"])

    def threads(proc, pids):
        found = real(proc, pids)
        for k, key in enumerate(sorted(found, key=lambda key: key[1])):
            name, cpus = owners[k] if k < len(owners) else (found[key]["comm"], record["cpus"]["process"])
            found[key] = dict(found[key], comm=name, affinity=stacks.cpu_list(cpus) if k < len(owners) else process)
        return found
    return threads


LINUX_4 = guest_module.placement(False, "linux", 4, stacks.roles("linux", 4))


# A fake searchd: the HTTP listener# A fake searchd: the HTTP listener of its configuration answering the tiny workload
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
            # the counts only once the file is open: a stalled disk would make them old ones with a new time
            with open(stats + ".tmp", "w") as f, lock:
                f.write(json.dumps(dict(backend=os.environ.get("FAKE_BACKEND", "linux"), owners=counts)))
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
            target = line.decode().split()[1]
            sql = urllib.parse.parse_qs(urllib.parse.urlsplit(target).query if line.startswith(b"GET ")
                                        else data.decode())["query"][0]
            name = next((n for n, q in bodies["queries"].items() if q == sql), None)
            answer = bodies["bodies"].get(name, bodies["ok"])
            if name == "term00" and os.environ.get("FAKE_WRONG") and index % 2:
                answer = bodies["wrong"]
            out = answer.encode()
            close = headers.get("connection", "").lower() == "close"
            with lock:  # counted first: who has the answer may read the statistics at once
                owner["received_bytes"] += len(line) + len(data) + 100
                owner["sent_bytes"] += len(out) + 60
            conn.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: "
                         + str(len(out)).encode() + b"\\r\\n\\r\\n" + out)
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
        name = "stock" if stock else f"{stack}-{owners}"
        ctx.config = HOST.guest_config(CASES.get(name) or CASES_4[name], {})
        ctx.case = dict(owners=None if stock else owners, variant="stock" if stock else stack)
        ctx.paths = dict(variant="/nix/store/v", roots={})
        ctx.native = dict(args=list(args), env={})
        ctx.cpus = stacks.roles(stack, stacks.native_owners(stack, owners))
        ctx.server_address, ctx.work = "198.18.0.1", tmp
        ctx.fields = {}
        ctx.case_fields = lambda **fields: ctx.fields.update(fields)
        GUEST.prepare(ctx)
        return ctx

    def test_measure_disables_query_log(self):
        ctx = self.ctx("linux", 1)
        self.assertIn("query_log", guest_module.searchd_conf("a", dict(http=1, mysql=2), "/w", "/d", 9))
        ctx.case["measure"] = True
        GUEST.server(ctx)
        self.assertNotIn("query_log", (ctx.work / "searchd.conf").read_text())

    def test_server_command(self):
        ctx = self.ctx("seastar", 2, args=["--smp", "2"])
        server = GUEST.server(ctx)
        self.assertEqual(server.argv, ["/nix/store/v/bin/searchd", "--nodetach", "-c", str(ctx.work / "searchd.conf"),
                                       "--", "--smp", "2"])
        # on the owners' CPUs, as many threads as owners; Seastar's executor pins no thread, so its owners
        # may run on either target CPU
        self.assertEqual((server.env, server.cpus), (dict(MANTICORE_MUX_STATS=str(ctx.work / "stats.json"),
                                                          MANTICORE_MUX_CPU_BASE="0"), "target"))
        conf = (ctx.work / "searchd.conf").read_text()
        self.assertIn("    net_workers = 2\n", conf)
        self.assertIn("    threads = 2\n", conf)
        self.assertIn(f"    data_dir = {ctx.work / 'data'}\n", conf)
        self.assertTrue((ctx.work / "data").is_dir())
        self.assertEqual(ctx.fields, dict(searchd=dict(
            role="target", threads=2, net_workers=2, owners_pinned_by=None,
            cpus=dict(process=[0, 1], owners=None, work_pool=[0, 1], timer=[0, 1], other=[0, 1]))))
        self.assertEqual((ctx.manticore["searchd"], ctx.manticore["cpus"], ctx.manticore["threads"]),
                         (ctx.fields["searchd"], [0, 1], 2))
        # a refused second owner is asked for: searchd itself must refuse it, on the one owner CPU
        ctx = self.ctx("fstack", 2)
        server = GUEST.server(ctx)
        self.assertIn("    net_workers = 2\n", (ctx.work / "searchd.conf").read_text())
        self.assertEqual((server.cpus, ctx.fields["searchd"]["cpus"]["process"], ctx.fields["searchd"]["owners_pinned_by"]),
                         ("target", [0], None))
        # stock: its own netloop on every server CPU, one thread each
        ctx = self.ctx("linux", 1, stock=True)
        server = GUEST.server(ctx)
        self.assertEqual((server.argv[-1], server.env, server.cpus), (str(ctx.work / "searchd.conf"), {}, "server"))
        conf = (ctx.work / "searchd.conf").read_text()
        self.assertNotIn("net_workers", conf)
        self.assertIn(f"    threads = {len(ctx.cpus['server'])}\n", conf)
        self.assertEqual(ctx.fields["searchd"], dict(role="server", threads=9, net_workers=None, owners_pinned_by=None,
                                                     cpus=dict.fromkeys(("process", "work_pool", "timer", "other"),
                                                                        list(range(9))) | dict(owners=None)))

    def test_each_owner_on_its_target_cpu(self):
        for stack, owners, base, pinned_by in (("linux", 4, "0", "MANTICORE_MUX_CPU_BASE"), ("ntcp", 4, "0", "ntcp"),
                                               ("tas", 2, "1", "MANTICORE_MUX_CPU_BASE"),
                                               ("caladan", 2, "2", None)):
            with self.subTest(stack=stack, owners=owners):
                ctx = self.ctx(stack, owners)
                server = GUEST.server(ctx)
                target = ctx.cpus["target"]
                searchd = ctx.fields["searchd"]
                self.assertEqual((server.cpus, server.env["MANTICORE_MUX_CPU_BASE"], searchd["owners_pinned_by"],
                                  searchd["threads"], searchd["net_workers"], searchd["cpus"]["process"]),
                                 ("target", base, pinned_by, owners, owners, target))
                self.assertEqual(searchd["cpus"]["owners"], None if pinned_by is None else
                                 {f"owner_{k}": [cpu] for k, cpu in enumerate(target)})

    def test_linux_and_ntcp_run_the_same_searchd_configuration(self):
        confs = []
        for stack in ("linux", "ntcp"):
            ctx = self.ctx(stack, 4)
            ctx.case["measure"] = True
            GUEST.server(ctx)
            confs.append((ctx.work / "searchd.conf").read_text().replace(str(ctx.work), "<work>"))
        self.assertEqual(confs[0], confs[1])
        self.assertIn("    threads = 4\n", confs[0])
        self.assertIn("    net_workers = 4\n", confs[0])

    def test_the_owners_cpus_must_be_consecutive(self):
        with self.assertRaisesRegex(ValueError, r"the owners' CPUs \[0, 2\] are not consecutive"):
            guest_module.placement(False, "linux", 2, dict(target=[0, 2], server=list(range(9))))


class PinTest(unittest.TestCase):
    """pin_problems(): every observed searchd thread within its role's CPUs."""

    def point(self, rows, window="w"):
        return dict(window=window, observe=dict(threads=rows))

    def test_threads_on_their_cpus_pass(self):
        self.assertEqual(guest_module.pin_problems([self.point(searchd_threads(LINUX_4))], LINUX_4), [])
        stock = guest_module.placement(True, "linux", None, stacks.roles("linux", 1))
        self.assertEqual(guest_module.pin_problems([self.point([dict(tid=1, comm="searchd", affinity="0-8")])], stock),
                         [])
        # owners not pinned by the stack: any target CPU
        caladan = guest_module.placement(False, "caladan", 2, stacks.roles("caladan", 2))
        self.assertEqual(guest_module.pin_problems([self.point([dict(tid=1, comm="owner_0", affinity="2-3")])],
                                                   caladan), [])

    def test_a_thread_outside_its_cpus_is_a_problem(self):
        rows = searchd_threads(LINUX_4)
        # an owner floating over the server CPUs (rel-manticore's linux-4), the Timer on a server CPU off the owners'
        rows[1] = dict(rows[1], affinity="0-8")
        rows[4] = dict(rows[4], affinity="4")
        # an affinity that changed in the window counts at both ends
        rows[2] = dict(rows[2], affinity_before="0-3")
        self.assertEqual(guest_module.pin_problems([self.point(rows, "id-closed-loop-32")], LINUX_4), [
            "id-closed-loop-32: searchd thread owner_1 (101) may run on CPUs 0-8, not only [1]",
            "id-closed-loop-32: searchd thread owner_2 (102) may run on CPUs 0-3, not only [2]",
            "id-closed-loop-32: searchd thread Timer (98) may run on CPUs 4, not only [0, 1, 2, 3]"])

    def test_a_window_without_an_owner_or_without_threads_is_a_problem(self):
        rows = [row for row in searchd_threads(LINUX_4) if row["comm"] not in ("owner_1", "owner_3")]
        self.assertEqual(guest_module.pin_problems([self.point(rows), dict(window="v"), self.point([], "u")], LINUX_4),
                         ["w: no searchd thread owner_1, owner_3 was observed",
                          "v: no searchd thread was observed", "u: no searchd thread was observed"])


class MeasureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "queries.json").write_text(json.dumps(QUERIES))
        (self.tmp / "share/stackbench-plugin").mkdir(parents=True)
        (self.tmp / guest_module.EXPECTED).write_text(json.dumps(EXPECTED))
        self.points, self.windows, self.profiles = [], [], []
        self.ctx = SimpleNamespace(work=self.tmp, paths={"roots": dict(guest=str(self.tmp), workload=str(self.tmp),
                                                                        load=str(self.tmp))},
                                   case=dict(name="linux-4"),
                                   cpus={"peer": [3, 4, 5, 6]}, server_address="198.18.0.1",
                                   config=dict(measure=load.settings(), ports=dict(http=9308),
                                               seconds=dict(request=5), stock=False),
                                   client_argv=lambda argv, cpus=None: argv,
                                   measure_results=self.results,
                                   record_measure_window=lambda name, start, end: self.windows.append((name, start, end)),
                                   load_hook=Threads(LINUX_4), manticore=dict(searchd=LINUX_4),
                                   case_fields=lambda **fields: self.fields.update(fields))
        self.fields = {}
        self.failure = None
        self.summary, self.problems = [], []
        # per measured run (its name) the connections each owner accepts, None without statistics
        self.accepted, self.counts = None, [0] * 4

    def results(self, **fields):
        # merged, as the case phase does (the pin check publishes its record alone)
        if "points" in fields:
            self.points[:] = fields["points"]
            self.summary, self.problems = fields.get("summary", []), fields.get("problems", [])
        self.pins = fields.get("pins", getattr(self, "pins", None))

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        if name.startswith("answer-"):
            query = name.removeprefix("answer-")
            answer = body([{"id": 4655}]) if query == "id" else BODIES["and00"]
            if self.failure == "body" and query == "id":
                answer = body([{"id": 7}])
            if self.failure == "and-body" and query == "and00":
                answer = body([{"c": 7}])
            Path(argv[argv.index("--out") + 1]).write_text(answer)
            return (1 if self.failure == "get" else 0), ""
        profile = profile_toml.loads(Path(argv[-1]).read_text())
        self.profiles.append(profile)
        result = {"experiment": dict(actual_load_loop_start_unix_us=1700000000000000,
                                     actual_load_loop_end_unix_us=1700000030000000),
                  "verdict": "pass", "validity": [], "thresholds": [],
                  "global": dict(throughput_rps=100 + len(self.profiles),
                                 latency=dict(p50_us=1, p99_us=2, p999_us=3, mean_us=2),
                                 send_lag=SEND_LAG,
                                 requests=dict(sent=10, completed=0 if self.failure == "zero" else 10,
                                               errors=1 if self.failure == "errors" else 0,
                                               timed_out=1 if self.failure == "timed_out" else 0,
                                               failed=1 if self.failure == "failed" else 0, late_sends=0, unsent=0,
                                               unsent_capped=False)),
                  "traffic_groups": groups(profile), "worker_threads": worker_threads(profile)}
        Path(profile["output"]["file"]).write_text(json.dumps(result))
        if self.accepted is not None and name.endswith("-window"):
            # the owners' statistics of the run's connections, rewritten after the run ends
            for owner, count in enumerate(self.accepted(name)):
                self.counts[owner] += count
            owner_stats(self.tmp / "stats.json", self.counts, time.time_ns() + 10 ** 10)
        return (1 if self.failure == "exit" else 0), "failed"

    def run_measure(self):
        with patch.object(GUEST, "bounded", side_effect=self.bounded), \
                patch.object(load, "bounded", side_effect=self.bounded):
            return GUEST.measure(self.ctx)

    def test_sweep(self):
        self.assertEqual(self.run_measure(), [])
        self.assertEqual(len(self.points), 10)
        self.assertEqual(len(self.windows), 10)
        self.assertEqual(len(self.profiles), 20)
        for query in range(2):
            profiles = self.profiles[query * 10:query * 10 + 10]
            points = self.points[query * 5:query * 5 + 5]
            for i, concurrency in enumerate((1, 8, 32, 128, 32)):
                warm, measured = profiles[i * 2:i * 2 + 2]
                group = measured["traffic_groups"][0]
                self.assertEqual((warm["experiment"]["duration"], measured["experiment"]["duration"]), ("10s", "30s"))
                self.assertEqual((len(group["threads"]), group["connections_per_thread"]),
                                 (1, 1) if concurrency == 1 else (4, concurrency // 4))
                self.assertEqual((group["protocol"], group["transport"], group["target"]),
                                 ("http", "tcp", "198.18.0.1:9308"))
                self.assertEqual(group["max_pending_per_connection"], 1)
                self.assertEqual(group["protocol_config"]["method"], "GET")
                self.assertNotIn(" ", group["protocol_config"]["path"])
            self.assertEqual(points[-1]["offered_rate"], max(p["throughput_rps"] for p in points[:4]) / 2)
            self.assertEqual(profiles[-1]["traffic_groups"][0]["traffic_policy"]["rate"], points[-1]["offered_rate"])
            self.assertEqual([p["traffic_groups"][0]["traffic_policy"].get("dispatch") for p in profiles],
                             [None] * 8 + ["group"] * 2)
            self.assertEqual((points[-1]["sizing"]["connections"], points[-1]["deviation"]), (32, False))

    def test_repetitions_and_fixed_open_loop_rates(self):
        # the fixed rate of and00 is beyond its closed loop: a problem of that point, after every other
        self.ctx.config["measure"] = load.settings(3, {"id": 105.0, "and00": 1e6})
        problems = self.run_measure()
        self.assertEqual(problems, ["and00-poisson-32-fixed warmup: ValueError: no valid closed-loop point reached the "
                                    "offered rate 1000000.0"])
        self.assertEqual(self.problems, problems)
        bases = [f"{q}-{w}" for q in ("id", "and00") for w in ("closed-loop-1", "closed-loop-8", "closed-loop-32",
                                                                "closed-loop-128", "poisson-32")] + ["id-poisson-32-fixed"]
        bases.insert(5, bases.pop())
        self.assertEqual([(p["window"], p["repeat"]) for p in self.points],
                         [(f"{base}-r{k}", k) for base in bases for k in (1, 2, 3)])
        self.assertEqual(self.windows, [(p["window"], 1700000000.0, 1700000030.0) for p in self.points])
        # one warmup, then the three windows
        self.assertEqual([p["experiment"]["duration"] for p in self.profiles[:4]], ["10s", "30s", "30s", "30s"])
        self.assertEqual(len(self.profiles), 11 * 4)
        fixed = [p for p in self.points if p["window"].startswith("id-poisson-32-fixed")]
        self.assertEqual({(p["offered_rate"], p["rate_source"], p["sizing"]["offered_rps"]) for p in fixed},
                         {(105.0, "fixed", 105.0)})
        peak = [p for p in self.points if p["window"].startswith("id-poisson-32-r")]
        # the median of each closed loop's repetitions: (100 + k) for its k-th run
        medians = [statistics.median(p["throughput_rps"] for p in self.points[i * 3:i * 3 + 3]) for i in range(4)]
        self.assertEqual({(p["offered_rate"], p["rate_source"]) for p in peak}, {(max(medians) / 2, "case-peak")})
        entry = self.summary[0]
        self.assertEqual({k: entry[k] for k in ("workload", "mode", "concurrency", "rate_source", "n", "valid")},
                         dict(workload="id", mode="closed-loop", concurrency=1, rate_source=None, n=3, valid=3))
        self.assertEqual(entry["throughput_rps"], dict(median=103, min=102, max=104))
        self.assertEqual([(e["workload"], e["rate_source"]) for e in self.summary[4:6]],
                         [("id", "case-peak"), ("id", "fixed")])
        self.assertEqual(len(self.summary), 11)

    def test_failures(self):
        for failure, expected in (("exit", "exited"), ("errors", "errors 1"), ("timed_out", "timed_out 1"),
                                  ("failed", "failed 1"), ("zero", "completed 0"),
                                  ("body", "wrong answer"), ("and-body", "wrong answer"), ("get", "GET exited")):
            with self.subTest(failure=failure):
                self.failure = failure
                self.assertIn(expected, self.run_measure()[0])

    def test_a_searchd_thread_off_its_cpus_fails_the_case(self):
        self.assertEqual(self.fields, {})
        rows = searchd_threads(LINUX_4)
        rows[0] = dict(rows[0], affinity="0-8")
        self.ctx.load_hook = Threads(LINUX_4, rows)
        problems = self.run_measure()
        self.assertEqual(len(problems), 10)
        self.assertEqual(problems[0], "id-closed-loop-1: searchd thread owner_0 (100) may run on CPUs 0-8, not only [0]")
        self.assertEqual(self.fields, dict(searchd_pins=dict(points=10, problems=problems)))
        self.assertEqual(self.pins, self.fields["searchd_pins"])
        # clean: recorded, no problem
        self.ctx.load_hook = Threads(LINUX_4)
        self.assertEqual(self.run_measure(), [])
        self.assertEqual(self.fields, dict(searchd_pins=dict(points=10, problems=[])))

    def test_socket_mux_variants_sweep_with_the_owners_statistics_first(self):
        seen = []

        class Sweep:
            def __init__(self, ctx, name, port, first=()):
                seen.append(first)
                self.points = []

            def sweep(self, workloads):
                return []
        for stock in (False, True):
            with self.subTest(stock=stock):
                seen.clear()
                self.ctx.config["stock"], self.ctx.load_hook = stock, ["observer"]
                with patch.object(load, "Sweep", Sweep):
                    self.assertEqual(self.run_measure(), [])
                (first,) = seen
                if stock:
                    self.assertEqual(first, [])
                else:
                    self.assertEqual([type(hook) for hook in first], [load.OwnerStats])
                    self.assertEqual((first[0].path, first[0].counters),
                                     (self.tmp / "stats.json", ("accepted", "received_bytes", "sent_bytes")))
                # the case's hooks stand
                self.assertEqual(self.ctx.load_hook, ["observer"])

    def test_repetitions_are_grouped_by_their_accepted_connections_per_owner(self):
        # c=8: r1 and r3 on owners 3-2-2-1, r2 on 2-2-2-2; other points one owner per connection
        def accepted(name):
            if "-closed-loop-8-" in name:
                return [2, 2, 2, 2] if "-r2-" in name else [1, 3, 2, 2]
            concurrency = int(name.split("-r")[0].rsplit("-", 1)[1])
            return [concurrency // 4 + (owner < concurrency % 4) for owner in range(4)]
        self.accepted = accepted
        # searchd writes it from its start, and again before the first window
        owner_stats(self.tmp / "stats.json", self.counts, time.time_ns() + 10 ** 10)
        self.ctx.config["measure"] = load.settings(3)
        self.assertEqual(self.run_measure(), [])
        eight = [p for p in self.points if p["window"].startswith("id-closed-loop-8-")]
        self.assertEqual([p["placement"] for p in eight], ["3-2-2-1", "2-2-2-2", "3-2-2-1"])
        self.assertEqual(eight[0]["owner_stats"]["placement"]["accepted"], {"0": 1, "1": 3, "2": 2, "3": 2})
        self.assertEqual({p["placement"] for p in self.points if p["window"].startswith("id-closed-loop-1-")}, {"1-0-0-0"})
        self.assertTrue(all(p["owner_stats"]["flags"] == [] for p in self.points))
        entry = next(e for e in self.summary if (e["workload"], e["concurrency"]) == ("id", 8))
        self.assertEqual([(e["placement"], e["windows"]) for e in entry["by_placement"]],
                         [("3-2-2-1", ["id-closed-loop-8-r1", "id-closed-loop-8-r3"]),
                          ("2-2-2-2", ["id-closed-loop-8-r2"])])


def owner_stats(path, accepted, mtime_ns=None, received=None, sent=None):
    """The owners' statistics file as owner.c writes it, at `mtime_ns` if given."""
    owners = [dict(accepted=a, received_bytes=(received or [0] * len(accepted))[i],
                   sent_bytes=(sent or [0] * len(accepted))[i]) for i, a in enumerate(accepted)]
    Path(path).write_text(json.dumps(dict(backend="linux", owners=owners)))
    if mtime_ns is not None:
        os.utime(path, ns=(mtime_ns, mtime_ns))


class MeasureContractTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "queries.json").write_text(json.dumps(QUERIES))
        (self.tmp / "share/stackbench-plugin").mkdir(parents=True)
        (self.tmp / "share/stackbench-plugin/expected.json").write_text(json.dumps(EXPECTED))
        self.events, self.points, self.active = [], [], None
        self.id_body = body([{"id": 4655}])
        self.and_body = BODIES["and00"]
        self.fail_at = None
        self.fail_after_output = False
        self.bad_output = None
        self.skip_answer = None
        self.ctx = SimpleNamespace(work=self.tmp, paths={"roots": {k: str(self.tmp) for k in ("guest", "workload", "load")}},
                                   case=dict(name="linux-4"),
                                   cpus={"peer": [11, 17, 23, 29]}, server_address="198.18.0.9",
                                   config={"measure": load.settings(), "ports": {"http": 9308},
                                           "seconds": {"request": 5}, "stock": False}, client_argv=self.client_argv,
                                   record_measure_window=self.window, measure_results=self.results,
                                   load_hook=Threads(LINUX_4), manticore=dict(searchd=LINUX_4),
                                   case_fields=lambda **fields: None)

    def client_argv(self, argv, cpus=None):
        self.events.append(("client", list(argv), cpus))
        return argv

    def window(self, name, start, end):
        self.events.append(("window", name, start, end))

    def results(self, **fields):
        if "points" in fields:
            self.points = list(fields["points"])

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        if name.startswith("answer-"):
            self.events.append(("answer", name, self.active, argv))
            if name != self.skip_answer:
                Path(argv[argv.index("--out") + 1]).write_text(self.id_body if name == "answer-id" else self.and_body)
            return 0, ""
        profile = profile_toml.loads(Path(argv[argv.index("-P") + 1]).read_text())
        group = profile["traffic_groups"][0]
        sql = parse_qs(urlsplit(group["protocol_config"]["path"]).query)["query"][0]
        concurrency = len(group["threads"]) * group["connections_per_thread"]
        phase = "warmup" if profile["experiment"]["duration"] == "10s" else "window"
        self.events.append(("run", name, self.active, argv, profile))
        failed = self.fail_at == (sql, group["traffic_policy"]["type"], concurrency, phase)
        if failed and not self.fail_after_output:
            return 2, "fake load failed"
        # Warmups and the second query deliberately have different peaks.
        rates = {1: 100, 8: 900, 32: 400, 128: 200}
        throughput = (5000 if phase == "warmup" else rates[concurrency]) * (2 if sql != "SELECT id FROM docs WHERE id=4655" else 1)
        result = {"experiment": {"actual_load_loop_start_unix_us": 1700000000123456,
                                 "actual_load_loop_end_unix_us": 1700000030123456},
                  "verdict": "pass", "validity": [], "thresholds": [],
                  "global": {"throughput_rps": throughput,
                             "latency": {"p50_us": 7, "p99_us": 19, "p999_us": 31, "mean_us": 9},
                             "send_lag": SEND_LAG, "requests": dict(REQUESTS)},
                  "traffic_groups": groups(profile), "worker_threads": worker_threads(profile)}
        if self.bad_output and (sql, group["traffic_policy"]["type"], concurrency, phase) == self.bad_output[0]:
            kind = self.bad_output[1]
            if callable(kind):
                kind(result)
            elif kind in ("errors", "timed_out", "failed"):
                result["global"]["requests"][kind] = 1
            elif kind == "zero":
                result["global"]["requests"]["completed"] = 0
            elif kind == "zero-throughput":
                result["global"]["throughput_rps"] = 0
            elif kind == "bad-metrics":
                result["global"]["requests"]["errors"] = 1
                result["global"]["latency"]["p99_us"] = None
            elif kind == "bad-timing":
                result["global"]["requests"]["errors"] = 1
                result["experiment"]["actual_load_loop_end_unix_us"] = None
            elif kind == "malformed":
                Path(profile["output"]["file"]).write_text("invalid json")
                return (2, "fake load failed") if failed else (0, "")
        Path(profile["output"]["file"]).write_text(json.dumps(result))
        return (2, "fake load failed") if failed else (0, "")

    def run_measure(self):
        with patch.object(GUEST, "bounded", side_effect=self.bounded), \
                patch.object(load, "bounded", side_effect=self.bounded):
            return GUEST.measure(self.ctx)

    def test_profiles_windows_results_and_per_query_peak(self):
        self.assertEqual(self.run_measure(), [])
        runs = [event for event in self.events if event[0] == "run"]
        answers = [event for event in self.events if event[0] == "answer"]
        self.assertEqual(len(answers), 2)
        self.assertTrue(all(event[2] is None for event in answers))
        self.assertLess(max(self.events.index(a) for a in answers), self.events.index(runs[0]))
        self.assertEqual(len(runs), 20)
        self.assertEqual(len(self.points), 10)
        windows = [event for event in self.events if event[0] == "window"]
        self.assertEqual(windows, [("window", point["window"], 1700000000.123456, 1700000030.123456)
                                   for point in self.points])
        sqls = ["SELECT id FROM docs WHERE id=4655", next(q["sql"] for q in QUERIES if q["name"] == "and00")]
        for qi, sql in enumerate(sqls):
            for index, (mode, concurrency) in enumerate([("closed-loop", n) for n in (1, 8, 32, 128)] + [("poisson", 32)]):
                point = self.points[qi * 5 + index]
                expected_window = f'{("id", "and00")[qi]}-{mode}-{concurrency}'
                self.assertEqual((point["query"], point["mode"], point["concurrency"], point["window"]),
                                 (("id", "and00")[qi], mode, concurrency, expected_window))
                self.assertEqual((point["p50_us"], point["p99_us"], point["p999_us"], point["completed"],
                                  point["errors"], point["timed_out"], point["failed"]), (7, 19, 31, 47, 0, 0, 0))
                self.assertEqual(point["throughput_rps"], {1: 100, 8: 900, 32: 400, 128: 200}[concurrency] * (qi + 1))
                self.assertEqual(point["offered_rate"], 450 * (qi + 1) if mode == "poisson" else None)
                for phase_index, duration in enumerate(("10s", "30s")):
                    event = runs[qi * 10 + index * 2 + phase_index]
                    _, _, active, argv, profile = event
                    self.assertIsNone(active)
                    self.assertEqual(argv[:2], [str(self.tmp / "bin/xylem"), "-P"])
                    group = profile["traffic_groups"][0]
                    self.assertEqual(profile["experiment"]["duration"], duration)
                    self.assertEqual(group["threads"], [11] if concurrency == 1 else [11, 17, 23, 29])
                    self.assertEqual(group["connections_per_thread"] * len(group["threads"]), concurrency)
                    self.assertEqual((group["protocol"], group["transport"], group["target"], group["max_pending_per_connection"]),
                                     ("http", "tcp", "198.18.0.9:9308", 1))
                    self.assertEqual(group["sampling_policy"]["type"], "unlimited")
                    self.assertEqual(group["traffic_policy"]["type"], mode)
                    if mode == "poisson":
                        # xylem splits this group-wide rate across its threads, each sending on idle connections.
                        self.assertEqual(group["traffic_policy"], dict(type="poisson", rate=450 * (qi + 1),
                                                                       dispatch="group"))
                    path = group["protocol_config"]["path"]
                    self.assertEqual(group["protocol_config"]["method"], "GET")
                    self.assertEqual(urlsplit(path).path, "/sql")
                    self.assertEqual(parse_qs(urlsplit(path).query), {"mode": ["raw"], "query": [sql]})
                    self.assertNotIn(" ", path)
                    client_event = self.events[self.events.index(event) - 1]
                    self.assertEqual((client_event[0], client_event[2]), ("client", group["threads"]))

    def test_invalid_id_answers_stop_before_load(self):
        for invalid in (body([]), body([{"id": 4655}, {"id": 4655}]), body([{"id": 4656}]),
                        body([{"id": 4655.9}]), body([{"id": 4655}]).replace("4655", "4655.0000000000001"),
                        json.dumps([{"error": "bad query"}]), "not json"):
            with self.subTest(body=invalid):
                self.events.clear()
                self.id_body = invalid
                problems = self.run_measure()
                self.assertTrue(problems)
                self.assertIn("id:", problems[0])
                self.assertFalse(any(e[0] == "run" for e in self.events))
                self.assertEqual(self.points, [])

    def test_invalid_and_answers_stop_before_load(self):
        expected = dict(EXPECTED, and00=dict(kind="count", value=7))
        (self.tmp / guest_module.EXPECTED).write_text(json.dumps(expected))
        for invalid, diagnostic in ((body([{"c": 7.9}], ("c",)), "not an integer: 7.9"),
                                    (body([{"c": 7}], ("c",)).replace('"c": 7', '"c": 7.0000000000000001'),
                                     "not an integer: 7.0000000000000001"),
                                    (body([], ("c",)), "0 rows for a count"),
                                    (body([{"c": 7}, {"c": 7}], ("c",)), "2 rows for a count"),
                                    (json.dumps([{"error": "bad query"}]), "server error: bad query"),
                                    ("not json", "unreadable response")):
            with self.subTest(body=invalid):
                self.events.clear()
                self.and_body = invalid
                problems = self.run_measure()
                self.assertTrue(problems)
                self.assertIn("and00:", problems[0])
                self.assertIn(diagnostic, problems[0])
                self.assertEqual([e[1] for e in self.events if e[0] == "answer"], ["answer-id", "answer-and00"])
                self.assertFalse(any(e[0] == "run" for e in self.events))
                self.assertEqual(self.points, [])

    def test_integer_and_integer_string_answers_pass(self):
        for doc_id, count in ((4655, 1), ("4655", "1"), (4655.0, 1.0)):
            with self.subTest(id=doc_id, count=count):
                self.id_body = body([{"id": doc_id}])
                self.and_body = body([{"c": count}], ("c",))
                self.assertEqual(self.run_measure(), [])
                self.assertEqual(len(self.points), 10)

    def test_missing_answer_does_not_use_stale_output(self):
        for name, answer in (("id", self.id_body), ("and00", self.and_body)):
            with self.subTest(name=name):
                self.events.clear()
                (self.tmp / f"answer-{name}.json").write_text(answer)
                self.skip_answer = f"answer-{name}"
                self.assertIn(f"{name}: unreadable", self.run_measure()[0])
                self.assertFalse(any(e[0] == "run" for e in self.events))
                self.assertEqual(self.points, [])

    def test_late_bad_results(self):
        sql = next(q["sql"] for q in QUERIES if q["name"] == "and00")
        for kind in ("errors", "timed_out", "failed", "zero", "zero-throughput", "malformed", "bad-metrics", "bad-timing"):
            for phase in ("warmup", "window"):
                with self.subTest(kind=kind, phase=phase):
                    self.events.clear()
                    self.bad_output = ((sql, "closed-loop", 128, phase), kind)
                    problems = self.run_measure()
                    self.assertTrue(problems)
                    if kind in ("errors", "timed_out", "failed"):
                        self.assertIn(f"{kind} 1", problems[0])
                        self.assertIn("completed 47", problems[0])
                    retained = phase == "window" and kind in ("errors", "timed_out", "failed", "zero", "zero-throughput")
                    retained_window = retained or (phase == "window" and kind == "bad-metrics")
                    self.assertEqual(len(self.points), 9 if retained else 8)
                    windows = [event for event in self.events if event[0] == "window"]
                    self.assertEqual(len(windows), 9 if retained_window else 8)
                    if retained_window:
                        self.assertEqual(windows[-1], ("window", "and00-closed-loop-128",
                                                        1700000000.123456, 1700000030.123456))
                    if retained:
                        point = self.points[-1]
                        self.assertEqual(point["window"], windows[-1][1])
                        self.assertEqual(point["completed"], 0 if kind == "zero" else 47)
                        self.assertEqual(tuple(point[k] for k in ("errors", "timed_out", "failed")),
                                         tuple(int(kind == k) for k in ("errors", "timed_out", "failed")))
                        self.assertEqual(point["throughput_rps"], 0 if kind == "zero-throughput" else 400)

    def test_zero_throughput_retains_measured_point_and_stops_sweep(self):
        sql = "SELECT id FROM docs WHERE id=4655"
        for mode, concurrency, prior, offered_rate in (("closed-loop", 1, 0, None), ("poisson", 32, 4, 450)):
            with self.subTest(mode=mode):
                self.events.clear()
                target = (sql, mode, concurrency, "window")
                self.bad_output = (target, "zero-throughput")
                problems = self.run_measure()
                self.assertEqual(len(problems), 1)
                self.assertIn("zero throughput", problems[0])
                windows = [event for event in self.events if event[0] == "window"]
                self.assertEqual(len(windows), prior + 1)
                self.assertEqual(windows[-1], ("window", f"id-{mode}-{concurrency}",
                                                1700000000.123456, 1700000030.123456))
                self.assertEqual(len(self.points), prior + 1)
                # one request in flight per connection (HTTP/1.1)
                expected = dict(query="id", mode=mode, concurrency=concurrency, connections=concurrency, pending=1,
                                load_threads=load.load_threads([11, 17, 23, 29], concurrency, "manticore"),
                                offered_rate=offered_rate, repeat=1,
                                throughput_rps=0, p50_us=7, p99_us=19, p999_us=31, completed=47, errors=0,
                                timed_out=0, failed=0, window=windows[-1][1], valid=False, exit_status=0,
                                verdict="pass", validity=[], thresholds=[], requests=REQUESTS,
                                worker_threads=worker_threads([e for e in self.events if e[0] == "run"][-1][4]))
                if mode == "poisson":
                    expected.update(
                        rate_source="case-peak",
                        sizing=dict(offered_rps=450, reference=dict(window="id-closed-loop-8", concurrency=8,
                                                                    throughput_rps=900, mean_us=9),
                                    in_flight=450 * 9 / 1e6, headroom=4, minimum=32, threads=4, pending=1,
                                    connections_per_thread=8, connections=32),
                        arrival=dict(dispatch="group", offered_rps=450, achieved_rps=0, achieved_ratio=0.0, sent=48,
                                     late_sends=0, late_fraction=0.0, unsent=0, unsent_fraction=0.0,
                                     unsent_capped=False, send_lag=SEND_LAG, validity=[]),
                        deviation=False, deviation_checks=[])
                # no statistics file (the fake server writes none): recorded, the point not marked by it
                self.points[-1].pop("observe")
                stats = self.points[-1].pop("owner_stats")
                self.assertEqual((stats["path"], stats["owners"], stats["unknown"]),
                                 (str(self.tmp / "stats.json"), None, "the server wrote no statistics"))
                self.assertEqual(self.points[-1], expected)
                self.assertEqual([event[1] for event in self.events if event[0] == "run"][-1],
                                 f"id-{mode}-{concurrency}-window")

    def test_invalid_measured_data_retains_only_valid_window(self):
        sql = "SELECT id FROM docs WHERE id=4655"
        target = (sql, "closed-loop", 1, "window")
        changes = (
            ("missing global", lambda r: r.pop("global")),
            ("missing requests", lambda r: r["global"].pop("requests")),
            ("missing completed", lambda r: r["global"]["requests"].pop("completed")),
            ("negative completed", lambda r: r["global"]["requests"].update(completed=-1)),
            ("boolean errors", lambda r: r["global"]["requests"].update(errors=True)),
            ("missing latency", lambda r: r["global"].pop("latency")),
            ("invalid latency", lambda r: r["global"]["latency"].update(p99_us=None)),
            ("nonfinite latency", lambda r: r["global"]["latency"].update(p999_us=float("nan"))),
            ("missing throughput", lambda r: r["global"].pop("throughput_rps")),
            ("negative throughput", lambda r: r["global"].update(throughput_rps=-1)),
        )
        for description, change in changes:
            for exit_code in (0, 2):
                with self.subTest(data=description, exit_code=exit_code):
                    self.events.clear()
                    self.bad_output = (target, change)
                    self.fail_at = target if exit_code else None
                    self.fail_after_output = True
                    problems = self.run_measure()
                    self.assertEqual(len(problems), 1)
                    self.assertIn("xylem exited with status 2" if exit_code else "invalid xylem output", problems[0])
                    self.assertEqual([event for event in self.events if event[0] == "window"],
                                     [("window", "id-closed-loop-1", 1700000000.123456, 1700000030.123456)])
                    self.assertEqual(self.points, [])
                    self.assertEqual([event[1] for event in self.events if event[0] == "run"],
                                     ["id-closed-loop-1-warmup", "id-closed-loop-1-window"])

    def test_invalid_measured_timestamps_never_record_window_or_point(self):
        sql = "SELECT id FROM docs WHERE id=4655"
        target = (sql, "closed-loop", 1, "window")
        changes = (
            ("missing experiment", lambda r: r.pop("experiment")),
            ("missing start", lambda r: r["experiment"].pop("actual_load_loop_start_unix_us")),
            ("missing end", lambda r: r["experiment"].pop("actual_load_loop_end_unix_us")),
            ("null end", lambda r: r["experiment"].update(actual_load_loop_end_unix_us=None)),
            ("boolean start", lambda r: r["experiment"].update(actual_load_loop_start_unix_us=True)),
            ("negative start", lambda r: r["experiment"].update(actual_load_loop_start_unix_us=-1)),
            ("equal boundaries", lambda r: r["experiment"].update(actual_load_loop_end_unix_us=1700000000123456)),
            ("reversed boundaries", lambda r: r["experiment"].update(actual_load_loop_end_unix_us=1700000000123455)),
            ("end exceeds u64", lambda r: r["experiment"].update(actual_load_loop_end_unix_us=2 ** 64)),
            ("indistinguishable seconds", lambda r: r["experiment"].update(
                actual_load_loop_start_unix_us=2 ** 64 - 2, actual_load_loop_end_unix_us=2 ** 64 - 1)),
        )
        for description, change in changes:
            for exit_code in (0, 2):
                with self.subTest(timestamps=description, exit_code=exit_code):
                    self.events.clear()
                    self.bad_output = (target, change)
                    self.fail_at = target if exit_code else None
                    self.fail_after_output = True
                    problems = self.run_measure()
                    self.assertEqual(len(problems), 1)
                    self.assertIn("xylem exited with status 2" if exit_code else "invalid xylem output", problems[0])
                    self.assertFalse(any(event[0] == "window" for event in self.events))
                    self.assertEqual(self.points, [])
                    self.assertEqual([event[1] for event in self.events if event[0] == "run"],
                                     ["id-closed-loop-1-warmup", "id-closed-loop-1-window"])

    def test_late_warmup_and_measured_load_failures_stop_sweep(self):
        sql = next(q["sql"] for q in QUERIES if q["name"] == "and00")
        for phase in ("warmup", "window"):
            with self.subTest(phase=phase):
                self.events.clear()
                self.fail_at = (sql, "poisson", 32, phase)
                problems = self.run_measure()
                self.assertTrue(problems)
                self.assertIn("fake load failed", str(problems))
                self.assertEqual(len(self.points), 9)

    def test_nonzero_measured_exit_preserves_only_valid_output(self):
        sql = next(q["sql"] for q in QUERIES if q["name"] == "and00")
        target = (sql, "poisson", 32, "window")
        for kind in ("valid", "errors", "timed_out", "failed", "zero", "zero-throughput", "missing", "malformed",
                     "bad-metrics", "bad-timing"):
            with self.subTest(kind=kind):
                self.events.clear()
                self.fail_at = target
                self.fail_after_output = kind != "missing"
                self.bad_output = (target, kind) if kind not in ("valid", "missing") else None
                if kind == "missing":
                    stale = {"experiment": {"actual_load_loop_start_unix_us": 1700000000123456,
                                             "actual_load_loop_end_unix_us": 1700000030123456},
                             "global": {"throughput_rps": 1, "latency": {"p50_us": 1, "p99_us": 2, "p999_us": 3},
                                        "requests": {"completed": 1, "errors": 0, "timed_out": 0, "failed": 0}}}
                    (self.tmp / "and00-poisson-32-window.json").write_text(json.dumps(stale))
                problems = self.run_measure()
                self.assertEqual(len(problems), 1)
                self.assertIn("and00-poisson-32 window: xylem exited with status 2: fake load failed", problems[0])
                retained = kind in ("valid", "errors", "timed_out", "failed", "zero", "zero-throughput")
                retained_window = retained or kind == "bad-metrics"
                self.assertEqual(len(self.points), 10 if retained else 9)
                windows = [event for event in self.events if event[0] == "window"]
                self.assertEqual(len(windows), 10 if retained_window else 9)
                if retained_window:
                    self.assertEqual(windows[-1], ("window", "and00-poisson-32",
                                                    1700000000.123456, 1700000030.123456))
                if retained:
                    point = self.points[-1]
                    self.assertEqual(point["window"], windows[-1][1])
                    self.assertEqual((point["query"], point["mode"], point["concurrency"], point["offered_rate"]),
                                     ("and00", "poisson", 32, 900))
                    self.assertEqual((point["throughput_rps"], point["p50_us"], point["p99_us"], point["p999_us"]),
                                     (0 if kind == "zero-throughput" else 800, 7, 19, 31))
                    self.assertEqual(point["completed"], 0 if kind == "zero" else 47)
                    self.assertEqual(tuple(point[k] for k in ("errors", "timed_out", "failed")),
                                     tuple(int(kind == k) for k in ("errors", "timed_out", "failed")))

    def test_nonzero_warmup_exit_does_not_record_valid_output(self):
        sql = next(q["sql"] for q in QUERIES if q["name"] == "and00")
        self.fail_at = (sql, "poisson", 32, "warmup")
        self.fail_after_output = True
        self.assertIn("and00-poisson-32 warmup: xylem exited with status 2", self.run_measure()[0])
        self.assertEqual(len(self.points), 9)
        self.assertEqual(len([event for event in self.events if event[0] == "window"]), 9)
        self.assertEqual([event[1] for event in self.events if event[0] == "run"][-1],
                         "and00-poisson-32-warmup")


class GetTest(unittest.TestCase):
    def test_get_request_encodes_sql_and_reads_response(self):
        sock = unittest.mock.Mock()
        sock.getsockname.return_value = ("127.0.0.1", 1234)
        sock.makefile.return_value = io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]")
        with patch.object(client.socket, "create_connection", return_value=sock):
            conn = client.Connection("server", 9308, 2)
            status, data, _ = conn.request("SELECT id WHERE id=4655", method="GET")
            conn.close()
        self.assertEqual((status, data), (200, b"[]"))
        request = sock.sendall.call_args.args[0]
        self.assertTrue(request.startswith(b"GET /sql?mode=raw&query=SELECT%20id%20WHERE%20id%3D4655 HTTP/1.1\r\n"))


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

    def run_case(self, name, env=None, measure=False, placed=True):
        """The case through the guest's case phase. In a measured one, the Observer samples the fake
        searchd's real threads, which run wherever this test does, none named owner_<k>: `placed`
        presents them as searchd placed as the plugin says (guest.placement()), the lowest tids as
        its owners, so that the case's other checks are the ones judged."""
        if measure and placed:
            with patch.object(observe, "threads", placed_threads(CASES[name])):
                return self.run_case(name, env, measure, placed=False)
        host_case = CASES[name]
        if measure:
            from dataclasses import replace
            host_case = replace(host_case, measure=True)
        out = self.tmp / name
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[host_case.stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        config = HOST.guest_config(host_case, {})
        config.update(ports=dict(http=free_port(), mysql=free_port()), churn=12, min_bytes=1000)
        config["seconds"].update(client=60, request=2, stats=30)
        spec = case_spec(host_case.stack, host_case.owners or 1, kind=host_case.kind, variant=host_case.variant.name,
                         ports=HOST.ports, config=config, budget=dict(asdict(HOST.budget(host_case)), ready=20,
                                                                      refuse=20),
                         paths=dict(variant=str(self.variant), roots=dict(guest=str(self.root),
                                                                          workload=str(self.workload))))
        load = self.tmp / "load"
        if measure:
            (load / "bin").mkdir(parents=True, exist_ok=True)
            xylem = load / "bin/xylem"
            xylem.write_text(f"#!{sys.executable}\n" + f"import sys\nsys.path.insert(0, {str(HERE.parents[1])!r})\n" + textwrap.dedent('''\
                import json, os, sys
                from selftest import profile_toml
                profile = profile_toml.loads(open(sys.argv[2]).read())
                if os.environ.get("FAKE_XYLEM_FAIL"):
                    sys.exit(3)
                experiment = {"actual_load_loop_start_unix_us": 1700000000123456,
                              "actual_load_loop_end_unix_us": 1700000030123456}
                if profile["experiment"]["duration"] == "10s":
                    experiment = {}
                else:
                    bad = os.environ.get("FAKE_XYLEM_TIMING")
                    if bad == "missing":
                        del experiment["actual_load_loop_start_unix_us"]
                    elif bad == "null":
                        experiment["actual_load_loop_end_unix_us"] = None
                    elif bad == "invalid":
                        experiment["actual_load_loop_start_unix_us"] = "1700000000123456"
                    elif bad == "reversed":
                        experiment["actual_load_loop_end_unix_us"] = 1700000000123455
                group = profile["traffic_groups"][0]
                result = {"experiment": experiment, "verdict": "pass", "validity": [], "thresholds": [],
                          "global": {"throughput_rps": 100.0,
                                     "latency": {"p50_us": 1, "p99_us": 2, "p999_us": 3, "mean_us": 2},
                                     "send_lag": {"sample_count": 10, "mean_us": 3.0, "p99_us": 9.0, "max_us": 12.0,
                                                  "late_threshold_us": 100.0},
                                     "requests": {"sent": 10, "completed": 10, "errors": 0,
                                                  "timed_out": int(os.environ.get("FAKE_XYLEM_TIMED_OUT", "0")),
                                                  "failed": int(os.environ.get("FAKE_XYLEM_FAILED", "0")),
                                                  "late_sends": 0, "unsent": 0, "unsent_capped": False}},
                          "traffic_groups": [{"name": group["name"],
                                              "dispatch": group["traffic_policy"].get("dispatch", "connection")}],
                          "worker_threads": [{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                              "window_run_ns": 0, "window_wait_ns": 0}
                                             for g in profile["traffic_groups"] for t in g["threads"]]}
                if profile["experiment"]["duration"] != "10s":
                    if os.environ.get("FAKE_XYLEM_FAILED_WINDOW"):
                        result["global"]["requests"]["failed"] = 1
                    bad = os.environ.get("FAKE_XYLEM_WINDOW_RESULT")
                    if bad == "zero-throughput":
                        result["global"]["throughput_rps"] = 0
                    elif bad == "invalid-latency":
                        result["global"]["latency"]["p99_us"] = None
                    elif bad == "missing-count":
                        del result["global"]["requests"]["completed"]
                    if os.environ.get("FAKE_XYLEM_FAILED_AND") and "4655" not in group["protocol_config"]["path"]:
                        result["global"]["requests"]["failed"] = 1
                    late = group["traffic_policy"]["type"] == "poisson" and os.environ.get("FAKE_XYLEM_LATE_SENDS")
                    if late:
                        result["global"]["requests"]["late_sends"] = 2
                        result.update(verdict="invalid_run", validity=[
                            {"check": "unsent", "group": "manticore", "observed": 0.0, "limit": 0.001, "ok": True},
                            {"check": "late_sends", "group": "manticore", "observed": 0.2, "limit": 0.01, "ok": False,
                             "reason": "2 of 10 sends lagged their intended time by more than 100 us"}])
                open(profile["output"]["file"], "w").write(json.dumps(result))
                if profile["experiment"]["duration"] != "10s" and os.environ.get("FAKE_XYLEM_EXIT_WINDOW"):
                    sys.exit(3)
                if profile["experiment"]["duration"] != "10s" and late:
                    sys.exit(3)
            '''))
            xylem.chmod(0o755)
        spec["case"].update(name=name, owners=host_case.owners, **({"measure": True} if measure else {}))
        if measure:
            spec["paths"]["roots"]["load"] = str(load)
        bodies = dict(queries={**{q["name"]: q["sql"] for q in QUERIES},
                               "id": "SELECT id FROM docs WHERE id=4655"},
                      bodies=dict(BODIES, id=body([{"id": 4655}])), ok=OK, wrong=body([{"id": 2}]))
        fake = dict(dict(FAKE_BODIES=json.dumps(bodies), FAKE_MYSQL="1", FAKE_BACKEND=host_case.variant.name),
                    **(env or {}))
        saved = {k: os.environ.get(k) for k in fake}
        os.environ.update(fake)
        try:
            runner = case.CaseRunner(spec, system, case.load_plugin(HERE / "guest.py"), out)
            # this host's disk or CPUs can hold a fake's rewrite for seconds: only one that stopped is to fail
            with patch("load.OWNER_STATS_REWRITE_SECONDS", 30):
                return runner.run_case(120), out / "case"
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_a_socket_mux_case_passes_with_its_artifacts(self):
        record, out = self.run_case("linux-2")
        self.assertTrue(record["passed"], reason(record))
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
        self.assertIn("query_log", (out / "searchd.conf").read_text())
        self.assertFalse((out.parent / "measure.json").exists())

    def test_whole_measure_case(self):
        record, out = self.run_case("linux-1", measure=True)
        self.assertTrue(record["passed"], reason(record))
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual((len(result["windows"]), len(result["results"]["points"])), (10, 10))
        self.assertEqual(result["windows"], [dict(name=point["window"], start=1700000000.123456,
                                                  end=1700000030.123456, clock="CLOCK_REALTIME")
                                             for point in result["results"]["points"]])
        self.assertTrue(all((p["errors"], p["timed_out"], p["failed"]) == (0, 0, 0)
                            for p in result["results"]["points"]))
        self.assertNotIn("query_log", (out / "searchd.conf").read_text())

    def test_whole_measure_request_failures_fail_case(self):
        for field in ("timed_out", "failed"):
            with self.subTest(field=field):
                shutil.rmtree(self.tmp / "linux-1", ignore_errors=True)
                record, out = self.run_case("linux-1", {f"FAKE_XYLEM_{field.upper()}": "1"}, measure=True)
                self.assertFalse(record["passed"])
                self.assertTrue(any(f"{field} 1" in p and "errors 0" in p and "completed 10" in p
                                    for p in record["problems"]), record)
                result = json.loads((out.parent / "measure.json").read_text())
                self.assertEqual(result["results"]["points"], [])
                self.assertEqual(result["windows"], [])

    def test_whole_measure_zero_throughput_retains_measured_point(self):
        record, out = self.run_case("linux-1", dict(FAKE_XYLEM_WINDOW_RESULT="zero-throughput"), measure=True)
        self.assertFalse(record["passed"])
        self.assertTrue(any("zero throughput" in p for p in record["problems"]), record)
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual(result["windows"], [dict(name="id-closed-loop-1", start=1700000000.123456,
                                                   end=1700000030.123456, clock="CLOCK_REALTIME")])
        # the window's observation (guest/agent/observe.py) beside the point's own fields
        (point,) = result["results"]["points"]
        observed, bound = point.pop("observe"), point.pop("client_bound")
        self.assertEqual((sorted(observed["client"]), bound),
                         (["bound", "cpus", "load", "peer", "rules", "run_delay", "threshold", "wait"], False))
        self.assertEqual(observed["client"]["rules"], [])
        # placed by the owners' statistics: the fake Xylem opens no connection, so its one owner accepted none;
        # the fake searchd runs no owner thread
        stats = point.pop("owner_stats")
        self.assertEqual((point.pop("placement"), stats["placement"], stats["flags"]),
                         ("0", dict(by="accepted", signature="0", accepted={"0": 0}),
                          ["0 connections accepted in the window, the point's run opened 1"]))
        self.assertEqual(stats["owners"], {"0": dict(accepted=0, received_bytes=0, sent_bytes=0)})
        # presented as placed (run_case()): the fake searchd's lowest thread is owner_0
        self.assertRegex(point.pop("placement_threads"), r"^[01]/1 active$")
        self.assertEqual(observed["placement"]["by"], "marked")
        # the server's CPU time per request: the fake guest's /proc/stat stands still
        self.assertEqual((point.pop("server_cpu_us_per_request"), observed["server_cpu"]["cpus"],
                          observed["server_cpu"]["target"]), (0.0, list(range(9)), [0]))
        # what ran beside the owner on its CPU and the owner's preemptions: the fake searchd's real threads,
        # whatever the host does to them
        marks = {name: point.pop(name) for name in ("colocated_ns_per_request", "owner_involuntary_switches_per_second",
                                                    "owner_involuntary_switches_per_request")}
        self.assertTrue(all(value is not None and value >= 0 for value in marks.values()), marks)
        self.assertEqual((observed["colocation"]["target"], observed["colocation"]["owners"]), ([0], ["owner_0"]))
        self.assertEqual(list(observed["switches"]["owners"]["threads"].values())[0]["comm"], "owner_0")
        # the fake guest's /proc/stat stands still: no tick counted in the window, so the load CPU's busy fraction
        # is not known (observe.busy()); its rq_cpu_time, beside it, is 0; and its ss, whatever the host does
        self.assertEqual({cpu: (row["busy"], row["busy_rq_cpu_time"]) for cpu, row in observed["client"]["cpus"].items()},
                         {"9": (None, 0.0)})
        # nor did its run queue's delay grow, and the fake Xylem's load thread waited none of the window to run
        self.assertEqual([(row["cpu"], row["share"]) for row in observed["client"]["run_delay"]["threads"]], [(9, 0.0)])
        self.assertEqual([(row["cpu"], row["rq_cpu_time_ns"], row["judged_wait_ns"], row["share"])
                          for row in observed["client"]["wait"]["threads"]], [(9, 0, 0, 0.0)])
        self.assertEqual((observed["connections"]["exit_status"], observed["connections"]["flows"]), (0, []))
        self.assertEqual(result["results"]["points"], [dict(query="id", mode="closed-loop", concurrency=1,
                                                             connections=1, pending=1,
                                                             load_threads=load.load_threads([9], 1, "manticore"),
                                                             offered_rate=None, repeat=1, throughput_rps=0,
                                                             p50_us=1, p99_us=2, p999_us=3, completed=10,
                                                             errors=0, timed_out=0, failed=0,
                                                             window="id-closed-loop-1", valid=False,
                                                             exit_status=0, verdict="pass", validity=[],
                                                             thresholds=[], requests=dict(sent=10, completed=10, errors=0,
                                                                                          timed_out=0, failed=0, late_sends=0,
                                                                                          unsent=0, unsent_capped=False),
                                                             worker_threads=[dict(thread_id=9, memory_policy="none",
                                                                                  memory_nodes=[], window_run_ns=0,
                                                                                  window_wait_ns=0)])])

    def test_whole_measure_searchd_threads_off_their_cpus_fail_the_case(self):
        # the fake searchd as it is: on this test's CPUs, no owner thread
        record, out = self.run_case("linux-1", measure=True, placed=False)
        self.assertFalse(record["passed"])
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual(len(result["results"]["points"]), 10)
        pins = result["results"]["pins"]
        self.assertEqual((pins["points"], record["fields"]["searchd_pins"]), (10, pins))
        self.assertEqual(record["problems"], pins["problems"])
        self.assertIn("id-closed-loop-1: no searchd thread owner_0 was observed", pins["problems"])
        self.assertTrue(any(p.startswith("id-closed-loop-1: searchd thread ") and p.endswith("not only [0]")
                            for p in pins["problems"]), pins["problems"])
        self.assertEqual(record["fields"]["searchd"]["cpus"]["owners"], dict(owner_0=[0]))

    def test_whole_measure_invalid_data_retains_only_window(self):
        for bad in ("invalid-latency", "missing-count"):
            for exit_code in (0, 3):
                with self.subTest(data=bad, exit_code=exit_code):
                    shutil.rmtree(self.tmp / "linux-1", ignore_errors=True)
                    env = dict(FAKE_XYLEM_WINDOW_RESULT=bad)
                    if exit_code:
                        env["FAKE_XYLEM_EXIT_WINDOW"] = "1"
                    record, out = self.run_case("linux-1", env, measure=True)
                    self.assertFalse(record["passed"])
                    diagnostic = "xylem exited with status 3" if exit_code else "invalid xylem output"
                    self.assertTrue(any(diagnostic in p for p in record["problems"]), record)
                    result = json.loads((out.parent / "measure.json").read_text())
                    self.assertEqual(result["windows"], [dict(name="id-closed-loop-1", start=1700000000.123456,
                                                               end=1700000030.123456, clock="CLOCK_REALTIME")])
                    self.assertEqual(result["results"]["points"], [])

    def test_whole_measure_nonzero_exit_retains_measured_point(self):
        record, out = self.run_case("linux-1", dict(FAKE_XYLEM_EXIT_WINDOW="1", FAKE_XYLEM_FAILED_WINDOW="1"),
                                    measure=True)
        self.assertFalse(record["passed"])
        self.assertTrue(any("id-closed-loop-1 window: xylem exited with status 3" in p
                            for p in record["problems"]), record)
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual(result["windows"], [dict(name="id-closed-loop-1", start=1700000000.123456,
                                                   end=1700000030.123456, clock="CLOCK_REALTIME")])
        self.assertEqual(len(result["results"]["points"]), 1)
        self.assertEqual(result["results"]["points"][0]["window"], result["windows"][0]["name"])
        self.assertEqual((result["results"]["points"][0]["completed"], result["results"]["points"][0]["failed"]), (10, 1))

    def test_whole_measure_invalid_timing_fails_without_window(self):
        for timing in ("missing", "null", "invalid", "reversed"):
            with self.subTest(timing=timing):
                shutil.rmtree(self.tmp / "linux-1", ignore_errors=True)
                record, out = self.run_case("linux-1", dict(FAKE_XYLEM_TIMING=timing), measure=True)
                self.assertFalse(record["passed"])
                self.assertTrue(any("invalid xylem output" in p for p in record["problems"]), record)
                result = json.loads((out.parent / "measure.json").read_text())
                self.assertEqual(result["windows"], [])
                self.assertEqual(result["results"]["points"], [])

    def test_whole_measure_late_sends_are_deviations_of_a_passing_case(self):
        record, out = self.run_case("linux-1", dict(FAKE_XYLEM_LATE_SENDS="1"), measure=True)
        self.assertTrue(record["passed"], reason(record))
        result = json.loads((out.parent / "measure.json").read_text())
        points = result["results"]["points"]
        self.assertEqual((len(points), len(result["windows"]), result["results"]["problems"]), (10, 10, []))
        self.assertTrue(all(p["valid"] for p in points))
        # one load thread per peer CPU (9-15): the open loop's at least 32 connections are 5 on each of 7
        self.assertEqual([p["window"] for p in points if p.get("deviation")], ["id-poisson-35", "and00-poisson-35"])
        self.assertEqual([(p["load_threads"]["cpus"], p["load_threads"]["connections_per_thread"]) for p in points[:5]],
                         [([9], [1]), (list(range(9, 16)), [2, 1, 1, 1, 1, 1, 1]),
                          (list(range(9, 16)), [5, 5, 5, 5, 4, 4, 4]), (list(range(9, 16)), [19, 19] + [18] * 5),
                          (list(range(9, 16)), [5] * 7)])
        # and the client_bound judgement looks at every one of them
        self.assertEqual([p["observe"]["client"]["load"] for p in points[:5]],
                         [[9]] + [list(range(9, 16))] * 4)
        late = points[4]
        self.assertEqual((late["exit_status"], late["verdict"], late["requests"]["completed"]), (3, "invalid_run", 10))
        self.assertEqual([c["check"] for c in late["deviation_checks"]], ["late_sends"])
        self.assertEqual((late["arrival"]["dispatch"], late["arrival"]["late_fraction"], late["arrival"]["validity"]),
                         ("group", 0.2, late["validity"]))
        # arrival deviations alone: the fake guest's load CPUs are idle, whatever the host's are
        self.assertEqual([(d["window"], d["kind"], d["phase"], d["checks"], d["arrival"])
                          for d in result["results"]["deviations"]],
                         [(p["window"], "arrival", "window", p["deviation_checks"], p["arrival"])
                          for p in (points[4], points[9])])
        # client_bound judges closed loops alone; an open loop's load CPUs are recorded, not judged
        self.assertEqual([(p["mode"], p.get("client_bound"), p["observe"]["client"]["bound"]) for p in points],
                         ([("closed-loop", False, False)] * 4 + [("poisson", None, None)]) * 2)
        self.assertTrue(all("client_bound" not in p for p in (points[4], points[9])))
        # every point, open loop too, is placed by the owners' statistics (the fake Xylem opens no
        # connection); the fake searchd's one owner thread (as run_case() presents it) is beside it
        self.assertEqual([(p["placement"], p["placement_threads"][1:], p["observe"]["placement"]["by"]) for p in points],
                         [("0", "/1 active", "marked")] * 10)
        self.assertEqual(result["results"]["summary"][1]["by_placement"][0]["placement"], "0")
        self.assertEqual(sorted(points[4]["observe"]["client"]["cpus"]["9"]),
                         ["busy", "busy_rq_cpu_time", "busy_ticks", "by", "irq", "irq_softirq_share", "softirq"])

    def test_whole_measure_deviation_stays_beside_a_later_failure(self):
        record, out = self.run_case("linux-1", dict(FAKE_XYLEM_LATE_SENDS="1", FAKE_XYLEM_FAILED_AND="1"),
                                    measure=True)
        self.assertFalse(record["passed"])
        self.assertEqual(len(record["problems"]), 1, record)
        self.assertTrue(record["problems"][0].startswith("and00-closed-loop-1 window: errors 0, timed_out 0, "
                                                         "failed 1"), record)
        result = json.loads((out.parent / "measure.json").read_text())["results"]
        self.assertEqual([(p["window"], p["valid"]) for p in result["points"][4:]], [("id-poisson-35", True),
                                                                                     ("and00-closed-loop-1", False)])
        self.assertEqual([(d["window"], d["kind"]) for d in result["deviations"]], [("id-poisson-35", "arrival")])

    def test_whole_measure_load_failure_fails_case(self):
        record, out = self.run_case("linux-1", dict(FAKE_XYLEM_FAIL="1"), measure=True)
        self.assertFalse(record["passed"])
        self.assertTrue(any("xylem exited" in p for p in record["problems"]), record)
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual(result["results"]["points"], [])
        self.assertEqual(result["windows"], [])

    def test_stock_passes_without_statistics(self):
        record, out = self.run_case("stock")
        self.assertTrue(record["passed"], reason(record))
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
        self.assertTrue(record["passed"], reason(record))
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 1))
        self.assertIn("net_workers must be 1, not 2", record["diagnostic"])
        self.assertTrue((out / "refusal.log").is_file())
        refusal = json.loads((out / "manticore.json").read_text())["refusal"]
        self.assertEqual(refusal["problems"], [])
        # a server that serves two owners fails the refusal case
        record, _ = self.run_case("demikernel-2")
        self.assertFalse(record["passed"])

    def test_ntcp_serves_two_owners_on_one_address(self):
        record, _ = self.run_case("ntcp-2")
        # the fake searchd serves both owners through the kernel, which no userspace stack's server may
        (problem,) = record["problems"]
        self.assertRegex(problem, r"^the ntcp server held \d+ kernel INET sockets while serving$")
        self.assertNotIn("refused", record)
        native = record["native"]
        self.assertEqual((native["owners"], native["daemon"], native["kernel_address"]), (2, None, False))
        config = json.loads(Path(native["env"]["NTCP_MUX_CONFIG"]).read_text())
        self.assertEqual((config["io"], config["address"], config["owners"], config["cpus"]),
                         ("dpdk", "198.18.0.1", 2, [0, 1]))
        self.assertEqual(record["known_limitations"], list(stacks.KNOWN_LIMITATIONS["ntcp"]))


if __name__ == "__main__":
    unittest.main()
