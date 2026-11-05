#!/usr/bin/env python3
"""Sandbox self-test of the live matrix's pure parts (no hardware, no VM).

    selftest.py --tools VMTOOLS --validation VALIDATION_JSON --dataset ML_100K_ZIP

The plan, the per-variant server configuration and CPU budget (Knot's
mlx5_backends), the profile derivation and admission, the rating, load,
statistics, counter and refusal verdicts, the statistics and counter window,
the guest's Predict and refusal artifacts (with a fake grpcurl and server),
the --out writer, and the flamegraph post-processing of a canned perf script
with the staged inferno.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE.parents[1] / "knot/tests"))
sys.path.insert(0, str(HERE))

import runtime_guest  # noqa: E402
import runtime_matrix  # noqa: E402
import tfs_live  # noqa: E402
from mlx5_common import Commands, Failure  # noqa: E402

ARGS = None


def fake_build(root, variant):
    libs = Path(root) / f"{variant}-libs"
    dpdk = Path(root) / f"{variant}-dpdk"
    (dpdk / "lib").mkdir(parents=True, exist_ok=True)
    (dpdk / "lib/librte_net_mlx5.so").write_text("")
    libs.mkdir(exist_ok=True)
    return dict(executable="/nix/store/x-tensorflow-serving/bin/tensorflow_model_server", backendLibs=str(libs),
                custom_dpdk=str(dpdk))


class Plan(unittest.TestCase):
    def test_cases(self):
        cases = tfs_live.plan_cases(list(tfs_live.VARIANTS), [1, 2], flamegraphs=True)
        names = [c["name"] for c in cases]
        self.assertEqual(names[:3], ["stock", "linux-1", "linux-2"])
        self.assertEqual(len(names), 1 + 11 * 2)
        refused = [c["name"] for c in cases if c["kind"] == "refuse"]
        self.assertEqual(refused, ["fstack-2", "demikernel-2"])
        flames = [c["name"] for c in cases if c["flamegraph"]]
        self.assertEqual(len(flames), 12)
        self.assertIn("stock", flames)
        self.assertTrue(all(n == "stock" or n.endswith("-1") for n in flames))
        stock = cases[0]
        self.assertIsNone(stock["owners"])
        only_two = tfs_live.plan_cases(["fstack", "linux"], [2])
        self.assertEqual([(c["name"], c["kind"]) for c in only_two], [("fstack-2", "refuse"), ("linux-2", "serve")])
        self.assertFalse(tfs_live.plan_cases(["linux"], [1])[0]["flamegraph"])
        for variants, workers in ((["nope"], [1]), ([], [1]), (["linux", "linux"], [1]), (["linux"], [3]),
                                  (["linux"], [])):
            with self.assertRaises(ValueError):
                tfs_live.plan_cases(variants, workers)

    def test_cpu_budget(self):
        for variant in tfs_live.VARIANTS:
            for owners in ([None] if variant == tfs_live.STOCK else tfs_live.WORKERS_BY_BACKEND[variant]):
                b = tfs_live.cpu_budget(variant, owners)
                server, client = set(b["server"]), set(b["client"])
                self.assertFalse(server & client, (variant, owners))
                self.assertFalse(server & set(b["observer"]), (variant, owners))
                self.assertFalse(server & set(b["helper"]), (variant, owners))
                self.assertLessEqual(set(b["target"]), server, (variant, owners))
                self.assertEqual(client, set(range(9, 16)))
                self.assertGreaterEqual(b["tf_intra_op"], 1)
                self.assertEqual(b["engine_threads"] is None, variant == tfs_live.STOCK)

    def test_server_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            for variant in tfs_live.VARIANTS:
                for owners in ([None] if variant == tfs_live.STOCK else [1, 2]):
                    out = Path(tmp) / f"{variant}-{owners}"
                    out.mkdir()
                    c = tfs_live.server_config(variant, owners, out, fake_build(tmp, variant), "/model",
                                               out / "stats.json", discovery="discovery-ns")
                    argv = c["argv"]
                    self.assertIn("--rest_api_port=0", argv)
                    self.assertIn(f"--port={tfs_live.PORT}", argv)
                    self.assertIn("--model_name=ranking", argv)
                    self.assertIn("--model_base_path=/model", argv)
                    cpus = argv[argv.index("taskset") + 2]
                    self.assertEqual(cpus, tfs_live.cpu_list(c["cpus"]["server"]))
                    if variant == tfs_live.STOCK:
                        self.assertEqual(c["env"], {})
                        self.assertNotIn("--", argv)
                        continue
                    self.assertEqual(c["env"]["TFS_ENGINE_OWNERS"], str(owners))
                    self.assertEqual(c["env"]["TFS_ENGINE_STATS"], str(out / "stats.json"))
                    native = 1 if variant in tfs_live.SINGLE_OWNER else owners
                    self.assertEqual(c["native_owners"], native)
                    extra = argv[argv.index("--") + 1:] if "--" in argv else []
                    if variant == "mtcp":
                        self.assertEqual(argv[:4], ["ip", "netns", "exec", "discovery-ns"])
                        self.assertIn(f"num_cores = {owners}\n", (out / "mtcp.conf").read_text())
                    if variant == "seastar":
                        self.assertEqual(extra[extra.index("--smp") + 1], str(owners))
                        self.assertIn("LD_PRELOAD", c["env"])
                    if variant == "ix":
                        self.assertIn("cpu=[" + tfs_live.cpu_list(c["cpus"]["target"]) + "]",
                                      (out / "ix.cfg").read_text())
                    if variant == "iip":
                        self.assertEqual(extra[extra.index("-l") + 1], tfs_live.cpu_list(c["cpus"]["target"]))
                    if variant == "fstack":
                        self.assertIn("lcore_mask=1\n", (out / "fstack.ini").read_text())
                    if variant == "demikernel":
                        self.assertEqual(c["env"]["LIBOS"], "catnip")
                    if variant == "gvisor":
                        self.assertEqual(c["env"]["GOMAXPROCS"], str(owners))
                    if variant in tfs_live.DATAPLANE:
                        self.assertTrue(c["daemon"])
                        self.assertIn(tfs_live.DATAPLANE[variant], Path(c["daemon"][0]).name)
                    else:
                        self.assertIsNone(c["daemon"])
            with self.assertRaises(ValueError):
                tfs_live.server_config("mtcp", 1, Path(tmp), fake_build(tmp, "mtcp"), "/m", "/s")


class Profile(unittest.TestCase):
    def knot_profile(self, root):
        return dict(schema="stackbench-knot-mlx5-v1", repository_host_root=str(root),
                    seed_asset_manifest=dict(path="/seed.json", sha256="0" * 64), pf=dict(runtime_matrix.PF),
                    backends=list(runtime_matrix.mlx5_vm.BACKENDS), workers=[1, 2],
                    workers_by_backend={b: list(n) for b, n in runtime_matrix.mlx5_vm.WORKERS_BY_BACKEND.items()},
                    artifacts=str(root / "artifacts"), hardware_lock="/lock", require_real_hardware=True,
                    allow_skipped_backends=False, allow_host_management_changes=False,
                    allow_external_harness_execution=False)

    def test_derive_discover_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runs = root / ".git/herder/runs"
            for name in ("a", "b"):
                (runs / name).mkdir(parents=True)
                (runs / name / "mlx5-profile.json").write_text(json.dumps(self.knot_profile(root)))
            (runs / "c").mkdir()
            (runs / "c/mlx5-profile.json").write_text(json.dumps(dict(schema="other")))
            path, profile, candidates = runtime_matrix.discover(root / ".git", root)
            self.assertEqual(path, runs / "b/mlx5-profile.json")
            self.assertEqual(len(candidates), 2)
            self.assertEqual(profile["schema"], runtime_matrix.SCHEMA)
            self.assertEqual(profile["artifacts"], str(root / ".cache/tensorflow-serving-mlx5/artifacts"))
            self.assertEqual(profile["variants"], list(tfs_live.VARIANTS))
            cases = runtime_matrix.policy(profile, ["stock", "linux"], [1, 2], True)
            self.assertEqual([c["name"] for c in cases], ["stock", "linux-1", "linux-2"])
            for key, value in (("pf", {}), ("variants", ["linux"]), ("require_real_hardware", False),
                               ("workers_by_backend", {})):
                with self.assertRaises(Failure):
                    runtime_matrix.policy(dict(profile, **{key: value}), ["linux"], [1])
            with self.assertRaises(Failure):
                runtime_matrix.policy(profile, ["haproxy"], [1])
            with self.assertRaises(Failure):
                runtime_matrix.derive(runs / "a/mlx5-profile.json", root / "elsewhere")
            other = self.knot_profile(root)
            other["hardware_lock"] = "/other-lock"
            (runs / "a/mlx5-profile.json").write_text(json.dumps(other))
            with self.assertRaises(Failure):
                runtime_matrix.discover(root / ".git", root)
            plan = runtime_matrix.matrix_plan(profile, ["stock", "fstack"], [1, 2], True, 10 ** 6)
            self.assertEqual([c["name"] for c in plan["cases"]], ["stock", "fstack-1", "fstack-2"])
            self.assertIn("two owners must be refused", runtime_matrix.describe_plan(plan))
            with self.assertRaises(Failure):
                runtime_matrix.matrix_plan(profile, ["stock"], [1], True, 60)

    def test_check_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime_matrix.check_out(Path(tmp) / "absent")
            runtime_matrix.check_out(Path(tmp))
            (Path(tmp) / "x").write_text("")
            with self.assertRaises(Failure):
                runtime_matrix.check_out(Path(tmp))
            with self.assertRaises(Failure):
                runtime_matrix.check_out(Path(tmp) / "x")


class Verdicts(unittest.TestCase):
    def test_validation_requests(self):
        validation = json.loads(Path(ARGS.validation).read_text())["requests"]
        with zipfile.ZipFile(ARGS.dataset) as zf:
            items = zf.read("ml-100k/u.item").decode("latin-1").splitlines()
            data = zf.read("ml-100k/u.data").decode("ascii").splitlines()
        title = {line.split("|")[0]: line.split("|")[1] for line in items if line}
        observed = {(f[0], title[f[1]]) for f in (line.split("\t") for line in data if line)}
        import base64

        def values(request, name):
            return [base64.b64decode(v).decode() for v in request["inputs"][name]["string_val"]]

        pairs, user = validation
        self.assertEqual([pairs["name"], user["name"]], ["observed-pairs", "one-user"])
        p = list(zip(values(pairs["request"], "user_id"), values(pairs["request"], "movie_title")))
        self.assertGreaterEqual(len(p), 24)
        self.assertTrue(set(p) <= observed)
        users, movies = values(user["request"], "user_id"), values(user["request"], "movie_title")
        self.assertEqual(len(set(users)), 1)
        self.assertGreaterEqual(len(set(movies)), 10)
        self.assertTrue(set(movies) <= set(title.values()))
        for item in validation:
            self.assertEqual(len(item["expected"]), len(values(item["request"], "user_id")))
            self.assertEqual(item["request"]["model_spec"]["name"], "ranking")

    def test_ratings(self):
        expected = [3.5, 4.0, 2.25]

        def response(values, dtype="DT_FLOAT"):
            return json.dumps({"outputs": {"rating": {"dtype": dtype, "tensorShape": {"dim": [{"size": "3"}]},
                                                      "floatVal": values}}, "modelSpec": {"name": "ranking"}})

        served, worst, problems = tfs_live.check_ratings(expected, response([3.50005, 4.0, 2.25]))
        self.assertEqual(problems, [])
        self.assertAlmostEqual(worst, 5e-5, places=9)
        self.assertTrue(tfs_live.check_ratings(expected, response([3.5003, 4.0, 2.25]))[2])
        self.assertTrue(tfs_live.check_ratings(expected, response([3.5, 4.0]))[2])
        self.assertTrue(tfs_live.check_ratings(expected, response([3.5, 4.0, 2.25], "DT_DOUBLE"))[2])
        self.assertTrue(tfs_live.check_ratings(expected, "not json")[2])

    def test_load(self):
        good = dict(count=20000, errors=0, rps=5000.0, latency_ms=dict(p50=1.0, p90=2.0, p99=3.0, p999=4.0))
        self.assertEqual(tfs_live.check_load(good, 20000), [])
        self.assertEqual(tfs_live.check_load(good), [])
        self.assertTrue(tfs_live.check_load(dict(good, count=19999), 20000))
        self.assertTrue(tfs_live.check_load(dict(good, errors=1), 20000))
        self.assertTrue(tfs_live.check_load(dict(good, rps=0), 20000))
        self.assertTrue(tfs_live.check_load(dict(good, latency_ms=dict(p50=1.0)), 20000))
        self.assertTrue(tfs_live.check_load(None, 1))

    def test_stats_and_counters(self):
        owner = dict(accepted=10, connected=0, received_bytes=300000, sent_bytes=250000)
        stats = dict(backend="linux", owners=[owner, dict(owner)])
        vf = dict(tx_bytes=700000, rx_bytes=600000)
        self.assertEqual(tfs_live.check_stats(stats, "linux", 2, vf), [])
        self.assertTrue(tfs_live.check_stats(stats, "tas", 2, vf))
        self.assertTrue(tfs_live.check_stats(stats, "linux", 1, vf))
        idle = dict(stats, owners=[owner, dict(owner, accepted=0)])
        self.assertTrue(any("accepted no" in p for p in tfs_live.check_stats(idle, "linux", 2, vf)))
        few = dict(stats, owners=[dict(owner, accepted=8), dict(owner, accepted=9)])
        self.assertTrue(tfs_live.check_stats(few, "linux", 2, vf))
        small = dict(stats, owners=[dict(owner, received_bytes=1000), dict(owner, received_bytes=1000)])
        self.assertTrue(tfs_live.check_stats(small, "linux", 2, dict(tx_bytes=10 ** 6, rx_bytes=10 ** 6)))
        self.assertTrue(tfs_live.check_stats(stats, "linux", 2, dict(vf, tx_bytes=599999)))
        self.assertTrue(tfs_live.check_stats(stats, "linux", 2, dict(vf, rx_bytes=499999)))
        self.assertTrue(tfs_live.check_stats(stats, "linux", 2, None))
        self.assertTrue(tfs_live.check_stats(None, "linux", 2, vf))
        self.assertEqual(tfs_live.counter_delta(dict(tx_bytes=5, rx_bytes=7), dict(tx_bytes=15, rx_bytes=17)),
                         dict(tx_bytes=10, rx_bytes=10))
        with self.assertRaises(ValueError):
            tfs_live.counter_delta(dict(tx_bytes=5, rx_bytes=7), dict(tx_bytes=1, rx_bytes=17))
        self.assertEqual(tfs_live.check_client_vf(dict(tx_bytes=440000, rx_bytes=500000)), [])
        self.assertTrue(tfs_live.check_client_vf(dict(tx_bytes=439999, rx_bytes=500000)))

    def test_client_window(self):
        before, loads, after = (dict(tx_bytes=t, rx_bytes=r) for t, r in ((10, 20), (110, 220), (1010, 2020)))
        window = tfs_live.client_window(before, after, validation_loads=loads)
        self.assertEqual((window["tx_bytes"], window["rx_bytes"]), (1000, 2000))
        self.assertEqual((window["before"], window["after"]), (before, after))
        self.assertEqual(window["windows"], dict(validation_loads=dict(tx_bytes=100, rx_bytes=200, after=loads)))
        # the whole window holds the statistics the narrower one would not
        stats = dict(backend="linux", owners=[dict(accepted=20, connected=0, received_bytes=900, sent_bytes=1900)])
        self.assertTrue(tfs_live.check_stats(dict(stats), "linux", 1, window["windows"]["validation_loads"]))
        self.assertFalse([p for p in tfs_live.check_stats(stats, "linux", 1, window) if "client VF" in p])
        with self.assertRaises(ValueError):
            tfs_live.client_window(after, before)

    def test_await_rewrites(self):
        now = [0.0]

        def clock():
            return now[0]

        def sleep(seconds):
            now[0] += seconds

        # absent, the first write, the same file, then the second rewrite
        values = iter([None, None, (1, 5), (1, 5), (1, 5), (2, 6), (2, 6), (3, 7)])
        self.assertEqual(tfs_live.await_rewrites(lambda: next(values), poll=0.5, sleep=sleep, clock=clock), 2.5)
        # no rewrite: a timeout, not a stale file
        now[0] = 0.0
        with self.assertRaises(tfs_live.StatsTimeout):
            tfs_live.await_rewrites(lambda: (1, 5), seconds=2, poll=0.5, sleep=sleep, clock=clock)
        # the guest's file identity on a file rewritten by rename every 50 ms
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stats.json"
            stop = threading.Event()

            def writer():
                count = 0
                while not stop.is_set():
                    count += 1
                    (Path(tmp) / "next").write_text(json.dumps(dict(count=count)))
                    os.rename(Path(tmp) / "next", path)
                    time.sleep(0.05)

            thread = threading.Thread(target=writer)
            thread.start()
            try:
                seconds = tfs_live.await_rewrites(lambda: runtime_guest.file_identity(path), seconds=5)
            finally:
                stop.set()
                thread.join()
            self.assertLess(seconds, 5)
            self.assertIsNone(runtime_guest.file_identity(Path(tmp) / "absent"))

    def test_refusal(self):
        self.assertEqual(tfs_live.refusal_problems(1, False), [])
        self.assertEqual(tfs_live.refusal_problems(-6, False), [])
        self.assertTrue(tfs_live.refusal_problems(0, False))
        self.assertTrue(tfs_live.refusal_problems(None, False))
        self.assertTrue(tfs_live.refusal_problems(1, True))


def perf_script(variant, samples, pid=4242, dataplane=None):
    """A canned 'perf script -F comm,pid,tid,time,event,ip,sym,dso' of the
    server (and a dataplane process)."""
    stacks = [
        ["tensorflow::(anonymous namespace)::ExecutorState::Process", "tensorflow::DirectSession::Run",
         "tensorflow::serving::PredictorImpl::Predict", "grpc::internal::RpcMethodHandler::RunHandler",
         "grpc_core::Server::CallData::Publish"],
        ["tcp_sendmsg", "__x64_sys_sendmsg", "entry_SYSCALL_64_after_hwframe", "sendmsg",
         "grpc_event_engine::experimental::PosixEndpointImpl::Write" if variant == "stock" else "mux_send",
         "grpc_core::chttp2::WriteAction"],
        ["do_epoll_wait", "__x64_sys_epoll_wait", "entry_SYSCALL_64_after_hwframe", "epoll_wait",
         "grpc_event_engine::experimental::Epoll1Poller::Work" if variant == "stock" else "mux_epoll_wait",
         "run_owner" if variant != "stock" else "grpc_event_engine::experimental::PosixEventEngine::Run"],
    ]
    lines = []
    for index in range(samples):
        frames = stacks[index % len(stacks)]
        lines.append(f"tensorflow_mode {pid}/{pid + index % 4} 1000.{index:06d}: cpu-clock: ")
        for depth, frame in enumerate(frames):
            dso = "[kernel.kallsyms]" if "sys" in frame or frame.startswith(("tcp_", "do_", "entry_")) else \
                "/nix/store/x/bin/tensorflow_model_server"
            lines.append(f"\t    {0xffff0000 + depth:x} {frame} ({dso})")
        lines.append("")
    if dataplane:
        for index in range(50):
            lines.append(f"{dataplane} 99/99 1000.{index:06d}: cpu-clock: ")
            lines.append(f"\t    1234 rte_eth_rx_burst (/nix/store/x/lib/librte_ethdev.so)")
            lines.append("")
    return "\n".join(lines) + "\n"


class Flamegraph(unittest.TestCase):
    def render(self, variant, samples, directory):
        script = Path(directory) / f"{variant}.script"
        script.write_text(perf_script(variant, samples))
        folded = Path(directory) / f"{variant}.folded"
        with folded.open("wb") as destination:
            subprocess.run([f"{ARGS.tools}/bin/tfs-test-collapse-perf", str(script)], stdout=destination, check=True,
                           timeout=120)
        svg = Path(directory) / f"{variant}.svg"
        with svg.open("wb") as destination:
            subprocess.run([f"{ARGS.tools}/bin/tfs-test-flamegraph", str(folded)], stdout=destination, check=True,
                           timeout=120)
        self.assertIn(b"<svg", svg.read_bytes()[:2000])
        with script.open() as source:
            by_pid = tfs_live.samples_by_pid(source)
        self.assertEqual(by_pid, {4242: samples})
        return tfs_live.analyze_folded(folded.read_text(), variant)

    def test_post_processing(self):
        with tempfile.TemporaryDirectory() as tmp:
            for variant in ("stock", "linux"):
                analysis = self.render(variant, 2100, tmp)
                self.assertEqual(analysis["samples"], 2100)
                self.assertEqual(tfs_live.flame_problems(analysis, variant, ["tensorflow_model_server"]), [])
                self.assertGreaterEqual(analysis["matches"]["kernel"], 1400)
                self.assertEqual(analysis["matches"]["tensorflow"], 700)
                meta = tfs_live.flame_meta(None if variant == "stock" else 1, dict(count=1), ["tensorflow_model_server"],
                                           analysis)
                self.assertEqual((meta["event"], meta["frequency"], meta["call_graph"]), ("cpu-clock", 499, "dwarf"))
                self.assertGreaterEqual(meta["load_args"]["seconds"], 40)
                self.assertEqual(meta["load_args"]["concurrency"], 32)
                json.dumps(meta)
            analysis = self.render("linux", 1500, tmp)
            self.assertTrue(any("samples, fewer" in p for p in
                                tfs_live.flame_problems(analysis, "linux", ["tensorflow_model_server"])))
            analysis = self.render("stock", 2100, tmp)
            # stock carries no socket-mux frames, a socket-mux variant must
            self.assertNotIn("socket_mux", analysis["matches"])
            self.assertTrue(tfs_live.flame_problems(tfs_live.analyze_folded(
                (Path(tmp) / "stock.folded").read_text(), "linux"), "linux", ["tensorflow_model_server"]))
            # the dataplane must be sampled on TAS, VPP and Caladan
            self.assertTrue(any("dataplane" in p for p in tfs_live.flame_problems(
                dict(analysis, matches={}), "tas", ["tensorflow_model_server"])))
            self.assertFalse(any("dataplane" in p for p in tfs_live.flame_problems(
                dict(analysis, matches={}), "tas", ["tensorflow_model_server", "tas"])))
            self.assertTrue(any("server" in p for p in tfs_live.flame_problems(analysis, "stock", ["iokerneld"])))
            with self.assertRaises(ValueError):
                tfs_live.parse_folded("no count here\n")


FAKE_GRPCURL = """#!/bin/sh
# fake grpcurl: serves (prints a response, exits 0) while $1 exists
cat > /dev/null
if [ -e "$1" ]; then
  echo '{"outputs": {"rating": {"dtype": "DT_FLOAT", "floatVal": [3.5]}}}'
  exit 0
fi
echo "Failed to dial target host: connection refused" >&2
exit 2
"""


class GuestArtifacts(unittest.TestCase):
    """runtime_guest.TfsGuest's Predict and refusal code over real
    processes: a fake grpcurl and a fake server, no VM."""

    def guest(self, tmp, serving):
        tmp = Path(tmp)
        (tmp / "output").mkdir()
        grpcurl = tmp / "grpcurl"
        grpcurl.write_text(FAKE_GRPCURL)
        grpcurl.chmod(0o755)

        class Fake:
            predict = runtime_guest.TfsGuest.predict
            refuse = runtime_guest.TfsGuest.refuse
            stop = runtime_guest.TfsGuest.stop
            readiness_request = staticmethod(runtime_guest.TfsGuest.readiness_request)

            def peer_argv(self, argv):
                # grpcurl's argv, with the "serving" marker as its argument
                return [str(grpcurl), str(serving)]

            def tool(self, name):
                return name

        g = Fake()
        g.m = dict(build=dict(protoset="/protoset"))
        g.out = tmp / "output"
        g.case_dir = g.out / "case"
        g.case_dir.mkdir()
        g.attempts = 0
        g.cmd = Commands(g.out, time.monotonic() + 300)
        g.record = dict(name="fstack-2", owners=2, problems=[])
        g.result = {}
        return g

    def test_predict(self):
        with tempfile.TemporaryDirectory() as tmp:
            serving = Path(tmp) / "serving"
            g = self.guest(tmp, serving)
            served, code, response, _ = g.predict("readiness", g.readiness_request(), 6)
            self.assertEqual((served, code, response), (False, 2, ""))
            self.assertFalse((g.case_dir / "predict").exists())
            serving.write_text("")
            served, code, response, _ = g.predict("0", dict(model_spec=dict(name="ranking")), 6)
            self.assertEqual((served, code), (True, 0))
            self.assertEqual(sorted(p.name for p in (g.case_dir / "predict").iterdir()),
                             ["0.request.json", "0.response.json"])
            self.assertEqual(json.loads((g.case_dir / "predict/0.request.json").read_text()),
                             dict(model_spec=dict(name="ranking")))
            self.assertEqual(tfs_live.ratings((g.case_dir / "predict/0.response.json").read_text()), [3.5])
            # every attempt is kept outside case/
            self.assertEqual(len(list((g.out / "attempts").glob("*.request.json"))), 2)

    def test_refusal_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = self.guest(tmp, Path(tmp) / "never")
            # a server that refuses its second owner after 2.5 s
            g.refuse(dict(argv=["sh", "-c", "sleep 2.5; echo refused >&2; exit 3"], env={}), dict(os.environ))
            r = g.record
            self.assertEqual((r["refused"], r["served"], r["exit_status"], r["problems"]), (True, False, 3, []))
            self.assertTrue(r["passed"])
            self.assertGreaterEqual(r["predict_attempts"], 1)
            # no predict/ at all: nothing was served
            self.assertEqual(sorted(p.name for p in g.case_dir.iterdir()), ["refusal.log"])
            log = (g.case_dir / "refusal.log").read_text()
            self.assertIn("readiness Predict request: ", log)
            self.assertIn("attempt 1 at ", log)
            self.assertIn("grpcurl exit status 2, not served", log)
            self.assertIn("connection refused", log)
            self.assertIn("exit status 3", log)
        with tempfile.TemporaryDirectory() as tmp:
            serving = Path(tmp) / "serving"
            serving.write_text("")
            g = self.guest(tmp, serving)
            g.refuse(dict(argv=["sh", "-c", "sleep 2.5; exit 3"], env={}), dict(os.environ))
            # a served Predict fails the refusal and is kept as an exchange
            self.assertFalse(g.record["passed"])
            self.assertTrue(g.record["served"])
            self.assertTrue((g.case_dir / "predict/readiness.response.json").read_text().strip())


class Results(unittest.TestCase):
    def test_write_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, out = Path(tmp) / "run", Path(tmp) / "out"
            plan = dict(cases=tfs_live.plan_cases(["stock", "linux", "fstack"], [1, 2], True))
            guest = run / "stock/guest/case"
            (guest / "predict").mkdir(parents=True)
            (guest / "load").mkdir()
            (guest / "flamegraph").mkdir()
            (guest / "predict/0.request.json").write_text("{}\n")
            (guest / "load/one.json").write_text('{"count": 1}\n')
            for suffix in ("svg", "folded", "meta.json"):
                (guest / f"flamegraph/stock.{suffix}").write_text("x")
            (guest / "case.json").write_text(json.dumps(dict(passed=True, variant="stock", owners=None,
                                                             loads=tfs_live.LOADS)))
            refused = run / "fstack-2/guest/case"
            refused.mkdir(parents=True)
            (refused / "refusal.log").write_text("attempt 1 at 0.100 s: grpcurl exit status 2, not served\n")
            (refused / "case.json").write_text(json.dumps(dict(passed=True, refused=True, served=False,
                                                               exit_status=1, owners=2)))
            ok = dict(passed=True, cleanup=dict(passed=True))
            records = [dict(ok, name="stock"), dict(name="linux-1", passed=False, error="boom",
                                                     cleanup=dict(passed=True)),
                       dict(ok, name="fstack-1", passed=False), dict(ok, name="fstack-2")]
            summary = runtime_matrix.write_results(out, plan, records, run)
            self.assertFalse(summary["passed"])
            self.assertEqual(summary["cases"], [dict(name="stock", passed=True), dict(name="linux-1", passed=False),
                                                dict(name="linux-2", passed=False),
                                                dict(name="fstack-1", passed=False),
                                                dict(name="fstack-2", passed=True)])
            self.assertEqual(json.loads((out / "summary.json").read_text()), summary)
            self.assertEqual(sorted(p.name for p in (out / "flamegraphs").iterdir()),
                             ["stock.folded", "stock.meta.json", "stock.svg"])
            self.assertTrue((out / "cases/stock/predict/0.request.json").is_file())
            self.assertTrue((out / "cases/stock/load/one.json").is_file())
            self.assertFalse((out / "cases/stock/flamegraph").exists())
            case = json.loads((out / "cases/stock/case.json").read_text())
            self.assertEqual((case["variant"], case["owners"], case["passed"]), ("stock", None, True))
            failed = json.loads((out / "cases/linux-1/case.json").read_text())
            self.assertEqual((failed["passed"], failed["owners"]), (False, 1))
            self.assertIn("boom", failed["vm"]["errors"])
            self.assertIn("did not run", json.loads((out / "cases/linux-2/case.json").read_text())["vm"]["errors"][0])
            refusal = json.loads((out / "cases/fstack-2/case.json").read_text())
            self.assertEqual((refusal["owners"], refusal["refused"], refusal["served"], refusal["exit_status"]),
                             (2, True, False, 1))
            self.assertTrue((out / "cases/fstack-2/refusal.log").is_file())
            self.assertFalse((out / "cases/fstack-2/predict").exists())
            records[1].update(passed=True, error=None)
            records[2]["passed"] = True
            (run / "linux-1/guest/case").mkdir(parents=True)
            (run / "linux-1/guest/case/case.json").write_text(json.dumps(dict(passed=False)))
            out2 = Path(tmp) / "out2"
            summary = runtime_matrix.write_results(out2, plan, records, run)
            # a guest verdict that failed fails the case even if the VM passed
            self.assertFalse(summary["cases"][1]["passed"])


def main():
    global ARGS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", required=True)
    parser.add_argument("--validation", required=True)
    parser.add_argument("--dataset", required=True)
    ARGS, rest = parser.parse_known_args()
    program = unittest.main(argv=[sys.argv[0], "-v", *rest], exit=False)
    return 0 if program.result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
