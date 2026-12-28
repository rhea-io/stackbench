"""Masstree's guest side: the client's MessagePack and kvproto against a fake mtd (the gate, a wrong
answer, an idle owner, the preload), the verdicts, the measurement's preload and Xylem workloads,
and whole cases through the guest's real case phase with the fake mtd (a gate, a refusal, a
measurement with a fake Xylem)."""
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
from selftest.support import FakeGuest, case_spec, guest_root, reason

import case
import load
from harness import plan as planning, plugins
import stacks

HERE = Path(__file__).resolve().parent
GUEST = case.load_plugin(HERE / "guest.py")
guest_module = SimpleNamespace(**type(GUEST).server.__globals__)
import masstree_client as client  # noqa: E402  (next to guest.py)

HOST = plugins.load("masstree")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2, 4], everything=True)}

# A fake mtd: `--threads=N --port=P` (N owners named in turn by the handshakes of the accepted
# connections), a tree answering GET, PUT of column 0, REPLACE, REMOVE and SCAN as mtd does;
# FAKE_WRONG: a wrong value for gate:00042; FAKE_ONE_OWNER: refuses more than one owner as the
# stack executor does; exit 0 on SIGINT. Where MASSTREE_MUX_STATS names a file, each owner's
# accepted connections are written there as mtd does, rewritten (by a rename) every 0.1 s.
FAKE_MTD = textwrap.dedent(f'''\
    import json, os, signal, socket, sys, threading, time
    sys.path.insert(0, {str(HERE)!r})
    import masstree_client as mc
    args = sys.argv[1:]
    owners = int(next(a for a in args if a.startswith("--threads="))[len("--threads="):])
    port = int(next(a for a in args if a.startswith("--port="))[len("--port="):])
    if os.environ.get("FAKE_ONE_OWNER") and owners != 1:
        print("mux_workers_start: Invalid argument (22)", file=sys.stderr, flush=True)
        sys.exit(1)
    tree, lock = {{}}, threading.Lock()
    accepted = [0] * owners
    written = threading.Event()

    def write_stats(path):
        while True:
            # the counts only once the file is open: a stalled disk would make them old ones with a new time
            with open(path + ".tmp", "w") as f, lock:
                f.write(json.dumps({{"owners": [{{"accepted": n}} for n in accepted]}}))
            os.rename(path + ".tmp", path)
            written.set()
            time.sleep(0.1)

    if os.environ.get("MASSTREE_MUX_STATS"):
        threading.Thread(target=write_stats, args=(os.environ["MASSTREE_MUX_STATS"],), daemon=True).start()
        written.wait()  # before the port opens, which is all that the tests wait for

    def answer(command, args):
        with lock:
            if command == mc.GET:
                if os.environ.get("FAKE_WRONG") and args[0] == b"gate:00042":
                    return [b"wrong"]
                return [tree[args[0]]] if args[0] in tree else [args[0]]
            if command in (mc.REPLACE, mc.PUT):
                result = mc.UPDATED if args[0] in tree else mc.INSERTED
                tree[args[0]] = args[-1]
                return [result]
            if command == mc.REMOVE:
                return [tree.pop(args[0], None) is not None]
            if command == mc.SCAN:
                keys = sorted(k for k in tree if k >= args[0])[:args[1]]
                return [part for k in keys for part in (k, tree[k])]
        return None

    def serve(conn, owner):
        buffer = b""
        while True:
            try:
                value, end = mc.unpack(buffer)
            except mc.Incomplete:
                chunk = conn.recv(1 << 16)
                if not chunk:
                    return
                buffer += chunk
                continue
            buffer = buffer[end:]
            seq, command = value[0], value[1]
            if command == mc.HANDSHAKE:
                out = [seq, command + 1, True, owner, "Bag"]
            else:
                out = [seq, command + 1, *answer(command, value[2:])]
            conn.sendall(mc.pack(out))

    signal.signal(signal.SIGINT, lambda *_: os._exit(0))
    listener = socket.create_server(("127.0.0.1", port))
    count = 0
    while True:
        conn, _ = listener.accept()
        with lock:
            accepted[count % owners] += 1
        threading.Thread(target=serve, args=(conn, count % owners), daemon=True).start()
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


class FakeMtd:
    def __init__(self, tmp, owners, env=None):
        self.port = free_port()
        script = Path(tmp) / "mtd.py"
        script.write_text(FAKE_MTD)
        self.proc = subprocess.Popen([sys.executable, str(script), "--no-log", f"--threads={owners}",
                                      f"--port={self.port}"], env={**os.environ, **(env or {})})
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


class CodecTest(unittest.TestCase):
    def test_round_trips(self):
        values = [0, 127, 128, 255, 65535, 1 << 32, -1, -32, -33, -129, -(1 << 40), True, False, None, b"",
                  b"x" * 31, b"y" * 32, b"z" * 255, b"w" * 256, b"v" * 70000, list(range(15)), list(range(16)),
                  list(range(70000)), {b"a": 1, b"b": [b"c"]}, {bytes([k]): k for k in range(20)}]
        for value in values:
            with self.subTest(value=repr(value)[:40]):
                encoded = client.pack(value)
                self.assertEqual(client.unpack(encoded), (value, len(encoded)))
                if encoded[1:]:
                    with self.assertRaises(client.Incomplete):
                        client.unpack(encoded[:-1])
        self.assertEqual(client.pack("ab"), b"\xa2ab")
        # kvproto's handshake as mtd reads it
        self.assertEqual(client.pack([0, 14, {"core": -1, "maxkeylen": 255}]),
                         b"\x93\x00\x0e\x82\xa4core\xff\xa9maxkeylen\xcc\xff")

    def test_forms_kvproto_never_sends(self):
        with self.assertRaises(client.ProtocolError):
            client.unpack(b"\xd4\x00\x00")
        with self.assertRaises(ValueError):
            client.pack(1.5)

    def test_gate_values(self):
        lengths = {len(client.gate_value(i, g)) for i in range(2000) for g in range(3)}
        self.assertEqual((min(lengths), max(lengths)), (1, client.MAX_VALUE))
        self.assertNotEqual(client.gate_value(5, 0), client.gate_value(5, 1))
        self.assertEqual(client.gate_value(5, 0), client.gate_value(5, 0))


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def server(self, owners, env=None):
        fake = FakeMtd(self.tmp, owners, env)
        self.addCleanup(fake.stop)
        return fake.port

    def test_a_good_server(self):
        port = self.server(4)
        result = client.gate("127.0.0.1", port, 4, 500, 5)
        self.assertEqual(result["problems"], [])
        self.assertEqual(sorted(result["per_owner"]), ["0", "1", "2", "3"])
        self.assertEqual((result["connections"], result["row_types"]), (8, ["Bag"]))
        phases = result["phases"]
        self.assertEqual(phases["insert"], dict(requests=500, mismatches=0))
        self.assertEqual(phases["get"]["requests"], 500)
        self.assertEqual(phases["remove"]["requests"], 2 * 72 + 1)
        self.assertTrue(all(entry["mismatches"] == 0 for entry in phases.values()))
        preload = client.preload("127.0.0.1", port, 3000, 64, 5)
        self.assertEqual((preload["inserted"], preload["problems"]), (3000, []))
        # a second preload finds every key: Updated, not Inserted
        self.assertIn("not [1]", client.preload("127.0.0.1", port, 10, 64, 5)["problems"][0])

    def test_a_wrong_answer(self):
        result = client.gate("127.0.0.1", self.server(2, dict(FAKE_WRONG="1")), 2, 100, 5)
        self.assertTrue(result["problems"][0].startswith("get: GET b'gate:00042' answered [b'wrong']"),
                        result["problems"])
        self.assertGreater(result["phases"]["get"]["mismatches"], 0)

    def test_an_owner_serving_nothing(self):
        result = client.gate("127.0.0.1", self.server(2), 3, 100, 5)
        self.assertEqual(result["problems"][0], f"owners [2] served none of {client.MAX_CONNECTIONS} connections")

    def test_no_server(self):
        result = client.gate("127.0.0.1", free_port(), 1, 100, 1)
        self.assertEqual(len(result["problems"]), 1)
        self.assertIn("ConnectionRefusedError", result["problems"][0])
        self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(free_port()), "--timeout", "1"]),
                         1)


class VerdictTest(unittest.TestCase):
    def test_gate(self):
        good = dict(keys=10, owners=2, per_owner={"0": dict(requests=3), "1": dict(requests=1)},
                    phases=dict(get=dict(requests=1, mismatches=0)), problems=[])
        self.assertEqual(guest_module.gate_problems(good, 2, 10), [])
        self.assertEqual(guest_module.gate_problems(None, 2, 10), ["no gate record"])
        self.assertEqual(guest_module.gate_problems(good, 2, 11), ["the gate ran 10 keys on 2 owners, not 11 on 2"])
        idle = dict(good, per_owner={"0": dict(requests=3), "1": dict(requests=0)})
        self.assertEqual(guest_module.gate_problems(idle, 2, 10), ["owners [0] answered gate requests, not all of 2"])
        self.assertEqual(guest_module.gate_problems(dict(good, problems=["x"]), 2, 10), ["x"])
        self.assertEqual(guest_module.gate_problems(dict(good, phases={}), 2, 10), ["the gate ran no phase"])

    def test_preload(self):
        self.assertEqual(guest_module.preload_problems(dict(inserted=5, problems=[]), 5), [])
        self.assertEqual(guest_module.preload_problems(dict(inserted=4, problems=[]), 5),
                         ["the preload inserted 4 of 5 keys"])
        self.assertEqual(guest_module.preload_problems(None, 5), ["no preload record"])

    def test_refusal(self):
        refused = dict(exit_status=1, served=False, diagnostic="x\nmux_workers_start: Invalid argument (22)\n")
        self.assertEqual(guest_module.refusal_problems(refused, 2), [])
        self.assertEqual(len(guest_module.refusal_problems(dict(refused, exit_status=None, served=True,
                                                                diagnostic="ready"), 2)), 3)
        self.assertEqual(guest_module.refusal_problems(dict(refused, exit_status=0), 2),
                         ["mtd exited with status 0 with 2 owners"])

    def test_workloads(self):
        found = guest_module.workloads(1000, 64)
        self.assertEqual([w.name for w in found], list(HOST.load_workloads))
        text = load.profile("masstree", "198.18.0.1:2117", found[0], [9], 1, "closed-loop", None, 30, "/o.json")
        group = profile_toml.loads(text)["traffic_groups"][0]
        self.assertEqual(group["protocol"], "masstree")
        self.assertEqual(group["protocol_config"], dict(
            keys=dict(strategy="random", max=1000, value_size=64, prefix="key:"),
            operations=dict(strategy="weighted", commands=[dict(name="get", weight=0.95),
                                                           dict(name="put", weight=0.05)])))
        self.assertEqual((found[1].fields, found[1].config["operations"]["commands"][1]["weight"]),
                         (dict(get=0.5, put=0.5), 0.5))
        # the preload writes the keys Xylem reads
        self.assertEqual(client.load_key(999), b"key:999")


class MeasureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.points, self.windows, self.profiles, self.problems = [], [], [], []
        host_case = replace(CASES["linux-4"], measure=True)
        self.ctx = SimpleNamespace(work=self.tmp, out=self.tmp, paths={"roots": dict(guest=str(self.tmp),
                                                                                        load=str(self.tmp))},
                                   cpus={"peer": [9, 10, 11, 12], "target": [0, 1, 2, 3]},
                                   server_address="198.18.0.1",
                                   case=dict(owners=4, stack="linux"), config=HOST.guest_config(host_case, {}),
                                   client_argv=lambda argv, cpus=None: argv, measure_results=self.results,
                                   record_measure_window=lambda name, start, end: self.windows.append(name),
                                   load_hook=None, masstree={})
        self.preload = dict(keys=100000, inserted=100000, problems=[])

    def results(self, **fields):
        self.points[:] = fields["points"]
        self.problems = fields.get("problems", [])

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        if name == "preload":
            self.preload_argv = argv
            Path(argv[argv.index("--out") + 1], "preload.json").write_text(json.dumps(self.preload))
            return (1 if self.preload["problems"] else 0), "preload: problem"
        profile = profile_toml.loads(Path(argv[-1]).read_text())
        self.profiles.append(profile)
        Path(profile["output"]["file"]).write_text(json.dumps(xylem_result(profile, 100.0 + len(self.profiles))))
        return 0, ""

    def run_measure(self):
        with patch.object(GUEST, "bounded", side_effect=self.bounded), \
                patch.object(load, "bounded", side_effect=self.bounded):
            return GUEST.measure(self.ctx)

    def test_preload_then_sweep(self):
        self.assertEqual(self.run_measure(), [])
        argv = self.preload_argv
        self.assertEqual([argv[argv.index(flag) + 1] for flag in ("--port", "--keys", "--value-size")],
                         ["2117", "100000", "64"])
        self.assertEqual(len(self.points), 10)
        self.assertEqual(len(self.profiles), 20)
        self.assertEqual([p["get"] for p in self.points], [0.95] * 5 + [0.5] * 5)
        self.assertEqual(self.windows[0], "get95-closed-loop-1")
        for profile in self.profiles:
            group = profile["traffic_groups"][0]
            self.assertEqual((group["protocol"], group["target"]), ("masstree", "198.18.0.1:2117"))
            self.assertEqual(group["protocol_config"]["keys"]["max"], 100000)
        self.assertEqual(self.ctx.masstree["preload"], self.preload)

    def fake_sweep(self, points, seen=None):
        class Sweep:
            def __init__(self, ctx, name, port, first=()):
                (seen if seen is not None else []).append(first)
                self.points = points

            def sweep(self, workloads):
                return []
        return Sweep

    def test_the_owners_statistics_place_every_point(self):
        seen = []
        self.ctx.load_hook = ["observer"]
        with patch.object(load, "Sweep", self.fake_sweep([], seen)):
            self.assertEqual(self.run_measure(), [])
        (first,) = seen
        self.assertEqual([type(hook) for hook in first], [load.OwnerStats])
        self.assertEqual((first[0].path, first[0].counters), (self.tmp / "owner-stats.json", ("accepted",)))
        self.assertEqual(self.ctx.load_hook, ["observer"])
        # stock keeps no owners' statistics
        seen.clear()
        self.ctx.config = HOST.guest_config(replace(CASES["stock-4"], measure=True), {})
        with patch.object(load, "Sweep", self.fake_sweep([], seen)):
            self.assertEqual(self.run_measure(), [])
        self.assertEqual(seen, [[]])

    def test_ix_owners_are_checked_on_their_own_target_cpus(self):
        # IX: socket-mux pins owner k to target CPU k; every mtd thread stays on the target CPUs
        def point(window, rows):
            return dict(window=window, observe=dict(seconds=10.0, threads=[
                dict(comm="mtd", tid=tid, affinity=affinity, run_ns=int(share * 1e10), **extra)
                for tid, affinity, share, extra in rows]))

        good = [(100 + k, str(k), 0.99, {}) for k in range(4)] + [(200, "0-3", 0.0, {}), (201, "1", 0.0, {})]
        # a thread that disappeared keeps its counts from before the window: never a busy owner
        points = [point("get95-closed-loop-1", good + [(400, "3", 0.99, dict(state="disappeared"))]),
                  point("get95-closed-loop-2", good[1:] + [(300, "0-4", 0.0, {}), (301, "2", 0.9, {}),
                                                           (302, "3", 0.0, dict(affinity_before="0-3"))])]
        fields, measured = {}, {}
        self.ctx.case["stack"] = "ix"
        self.ctx.case_fields = fields.update
        self.ctx.measure_results = measured.update
        with patch.object(load, "Sweep", self.fake_sweep(points)):
            problems = self.run_measure()
        expected = ["get95-closed-loop-2: mtd thread mtd (300) may run on CPUs [0, 1, 2, 3, 4], not only "
                    "[0, 1, 2, 3]",
                    "get95-closed-loop-2: 0 busy mtd threads [] are pinned to target CPU 0 alone, not its one owner "
                    "(socket-mux pins owner k to target CPU k)",
                    "get95-closed-loop-2: 2 busy mtd threads [102, 301] are pinned to target CPU 2 alone, not its "
                    "one owner (socket-mux pins owner k to target CPU k)"]
        self.assertEqual(problems, expected)
        record = dict(owners_pinned_by="socket-mux", target=[0, 1, 2, 3], points=2, problems=expected)
        self.assertEqual((fields, measured), (dict(mtd_pins=record), dict(pins=record)))
        self.assertEqual(guest_module.pin_problems([dict(window="w", observe=dict(seconds=1.0, threads=[]))], [0], "x"),
                         ["w: no mtd thread was observed"])
        # elsewhere (no stack pins mtd's owners but its executor) no check and no record
        self.assertEqual(guest_module.OWNER_PINNED, {"ix": "socket-mux"})
        fields.clear()
        self.ctx.case["stack"] = "linux"
        with patch.object(load, "Sweep", self.fake_sweep(points)):
            self.assertEqual(self.run_measure(), [])
        self.assertEqual(fields, {})

    def test_a_failed_preload_stops_before_load(self):
        self.preload = dict(keys=100000, inserted=7, problems=["REPLACE b'key:7' answered [2], not [1]"])
        problems = self.run_measure()
        self.assertEqual(problems[1:], ["REPLACE b'key:7' answered [2], not [1]"])
        self.assertIn("the preload exited with status 1", problems[0])
        self.assertEqual((self.profiles, self.problems), ([], problems))


class WholeCaseTest(unittest.TestCase):
    """The guest's real case phase with the fake mtd and guest root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = self.tmp / "guest-root"
        (self.root / "bin").mkdir(parents=True)
        python = self.root / "bin/masstree-test-python"
        python.write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")
        self.variant = self.tmp / "variant"
        (self.variant / "bin").mkdir(parents=True)
        (self.variant / "bin/mtd").write_text(f"#!{sys.executable}\n" + FAKE_MTD)
        for path in (python, self.variant / "bin/mtd"):
            path.chmod(0o755)
        self.load = self.tmp / "load"
        (self.load / "bin").mkdir(parents=True)
        (self.load / "bin/xylem").write_text(f"#!{sys.executable}\n" + textwrap.dedent(f'''\
            import json, sys
            sys.path.insert(0, {str(HERE.parents[1])!r})
            from selftest import profile_toml
            profile = profile_toml.loads(open(sys.argv[2]).read())
            group = profile["traffic_groups"][0]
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
        config.update(port=free_port(), gate_keys=300, load_keys=2000)
        config["seconds"].update(request=5, gate=60, preload=60)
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
            # this host's disk or CPUs can hold a fake's rewrite for seconds: only one that stopped is to fail
            with patch("load.OWNER_STATS_REWRITE_SECONDS", 30):
                return runner.run_case(120), out / "case"
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_a_gate_passes_on_every_owner(self):
        record, out = self.run_case("linux-4")
        self.assertTrue(record["passed"], reason(record))
        masstree = json.loads((out / "masstree.json").read_text())
        self.assertEqual(masstree["stop"], dict(signal="SIGINT", exit_status=0))
        self.assertEqual(masstree["argv"][1:3], ["--no-log", "--threads=4"])
        self.assertEqual(sorted(masstree["gate"]["per_owner"]), ["0", "1", "2", "3"])
        self.assertEqual(json.loads((out / "gate.json").read_text())["keys"], 300)
        self.assertFalse((out.parent / "measure.json").exists())
        # (negative control of spdk's client IRQ placement) masstree chooses none: completion vector k on peer CPU k,
        # where its load thread k runs, the async vector on all of them, as before
        self.assertIsNone(GUEST.client_irq_cpus(list(range(9, 16))))
        irqs = record["client_irqs"]
        self.assertEqual((irqs["rule"], irqs["cpus"]), (case.CLIENT_IRQ_RULE, list(range(9, 16))))
        self.assertEqual([(p["channel"], p["cpu"]) for p in irqs["pinned"].values()], [(k, 9 + k) for k in range(7)])
        self.assertEqual([p["cpus"] for p in irqs["async"].values()], [list(range(9, 16))])

    def test_stock_runs_the_linux_case_without_owner_statistics(self):
        record, out = self.run_case("stock-2", measure=True)
        self.assertTrue(record["passed"], reason(record))
        self.assertEqual(record["server"]["cpus"], stacks.roles("linux", 2)["target"])
        masstree = json.loads((out / "masstree.json").read_text())
        self.assertEqual((masstree["argv"][1:3], masstree["env"]), (["--no-log", "--threads=2"], {}))
        self.assertEqual(masstree["stop"], dict(signal="SIGINT", exit_status=0))
        self.assertEqual(sorted(masstree["gate"]["per_owner"]), ["0", "1"])
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual(len(result["results"]["points"]), 10)
        self.assertFalse(any("owner_stats" in point for point in result["results"]["points"]))
        self.assertFalse((out / "owner-stats.json").exists())
        # its gate fails as the linux case's does
        record, _ = self.run_case("stock-1", dict(FAKE_WRONG="1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("gate:00042" in p for p in record["problems"]), record["problems"])

    def test_a_wrong_answer_fails_the_case(self):
        record, _ = self.run_case("linux-1", dict(FAKE_WRONG="1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("gate:00042" in p for p in record["problems"]), record["problems"])

    def test_a_refusal(self):
        record, out = self.run_case("fstack-2", dict(FAKE_ONE_OWNER="1"))
        self.assertTrue(record["passed"], reason(record))
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 1))
        self.assertEqual(json.loads((out / "masstree.json").read_text())["refusal"]["problems"], [])
        # a server that serves two owners fails the refusal case
        record, _ = self.run_case("demikernel-2")
        self.assertFalse(record["passed"])

    def test_whole_measure_case(self):
        record, out = self.run_case("linux-2", measure=True)
        self.assertTrue(record["passed"], reason(record))
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual((len(result["windows"]), len(result["results"]["points"])), (10, 10))
        self.assertEqual(json.loads((out / "preload.json").read_text())["inserted"], 2000)
        # the fake mtd's statistics, rewritten after each window: the fake Xylem opens no connection
        for point in result["results"]["points"]:
            stats = point["owner_stats"]
            self.assertEqual((point["placement"], stats["owners"], stats["path"]),
                             ("0-0", {"0": dict(accepted=0), "1": dict(accepted=0)},
                              str(Path(stats["path"]).parent / "owner-stats.json")))
        masstree = json.loads((out / "masstree.json").read_text())
        self.assertTrue(masstree["env"]["MASSTREE_MUX_STATS"].endswith("/owner-stats.json"))
        # its last version kept: the gate's and preload's connections, at least one per owner
        kept = json.loads((out / "owner-stats.json").read_text())["owners"]
        self.assertTrue(len(kept) == 2 and all(o["accepted"] >= 1 for o in kept), kept)


if __name__ == "__main__":
    unittest.main()
