"""TF Serving's guest side: the verdicts (moved from benchmarks/tensorflow-serving/tests/
selftest.py Verdicts and Flamegraph: ratings, loads, statistics, client VF, counter windows,
statistics rewrites, refusal, flamegraph frames of a canned perf script with the real inferno
tools), and whole cases through the guest's real case phase with a fake server, grpcurl, load
client and perf (GuestArtifacts and Results: Predict exchanges, loads, statistics, refusal
log, flamegraph files and case.json fields), and a measured case with a fake Xylem (its gRPC
workloads), the owners' CPUs (placement()) and the check of every measured point's server threads
against them (pin_problems())."""
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from selftest.support import FakeGuest, case_spec, guest_root, perf_script

import case
from harness import plan as planning, plugins
import observe
import profiling
import stacks

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tfs_verdicts as verdicts  # noqa: E402

GUEST = case.load_plugin(HERE / "guest.py")
guest_module = SimpleNamespace(**type(GUEST).server.__globals__)

TOOLS = os.environ.get("STACKBENCH_PROFILE_TOOLS")
HOST = plugins.load("tensorflow-serving")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2], flamegraphs=True)}
GOOD_LOAD = dict(count=20000, errors=0, rps=5000.0, latency_ms=dict(p50=1.0, p90=2.0, p99=3.0, p999=4.0))


def place(stack, owners, stock=False):
    return guest_module.placement(stock, stack, owners, stacks.roles(stack, stacks.native_owners(stack, owners or 1)))


LINUX_4 = place("linux", 4)


def server_threads(record):
    """The Observer's thread records (observe.thread_deltas()) of the server placed as `record`
    (guest.placement()): each pinned owner on its CPU, the main thread, a TF pool thread and a gRPC
    thread on the process's CPUs."""
    process = stacks.cpu_list(record["cpus"]["process"])
    rows = [dict(tid=100 + k, comm=name, affinity=stacks.cpu_list(cpus), state="kept")
            for k, (name, cpus) in enumerate((record["cpus"]["owners"] or {}).items())]
    return rows + [dict(tid=97, comm="tensorflow_mode", affinity=process, state="kept"),
                   dict(tid=98, comm="tf_inter_op", affinity=process, state="kept"),
                   dict(tid=99, comm="grpcpp_sync_ser", affinity=process, state="kept")]


def placed_threads(host_case):
    """observe.threads(), each thread's comm and affinity as the server of `host_case` placed by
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
            name, cpus = owners[k] if k < len(owners) else (found[key]["comm"], None)
            found[key] = dict(found[key], comm=name, affinity=stacks.cpu_list(cpus) if cpus else process)
        return found
    return threads


def tfs_stacks(stock):
    """Three stack shapes of the server: TF over gRPC, a send through the engine and the kernel,
    an epoll wait (leaf first)."""
    return [
        ["tensorflow::(anonymous namespace)::ExecutorState::Process", "tensorflow::DirectSession::Run",
         "tensorflow::serving::PredictorImpl::Predict", "grpc::internal::RpcMethodHandler::RunHandler",
         "grpc_core::Server::CallData::Publish"],
        ["tcp_sendmsg", "__x64_sys_sendmsg", "entry_SYSCALL_64_after_hwframe", "sendmsg",
         "grpc_event_engine::experimental::PosixEndpointImpl::Write" if stock else "mux_send",
         "grpc_core::chttp2::WriteAction"],
        ["do_epoll_wait", "__x64_sys_epoll_wait", "entry_SYSCALL_64_after_hwframe", "epoll_wait",
         "grpc_event_engine::experimental::Epoll1Poller::Work" if stock else "mux_epoll_wait",
         "grpc_event_engine::experimental::PosixEventEngine::Run" if stock else "run_owner"],
    ]


def canned(stock, samples, pid=4242):
    shapes = tfs_stacks(stock)
    return perf_script([("tensorflow_mode", pid, shape, samples // 3 + (i < samples % 3))
                        for i, shape in enumerate(shapes)])


class VerdictTest(unittest.TestCase):
    def test_ratings(self):
        expected = [3.5, 4.0, 2.25]

        def response(values, dtype="DT_FLOAT", extra=None):
            outputs = {"rating": {"dtype": dtype, "tensorShape": {"dim": [{"size": "3"}]}, "floatVal": values}}
            return json.dumps({"outputs": dict(outputs, **(extra or {})), "modelSpec": {"name": "ranking"}})

        served, worst, problems = verdicts.check_ratings(expected, response([3.50005, 4.0, 2.25]), 1e-4)
        self.assertEqual(problems, [])
        self.assertAlmostEqual(worst, 5e-5, places=9)
        self.assertTrue(verdicts.check_ratings(expected, response([3.5003, 4.0, 2.25]), 1e-4)[2])
        self.assertTrue(verdicts.check_ratings(expected, response([3.5, 4.0]), 1e-4)[2])
        self.assertTrue(verdicts.check_ratings(expected, response([3.5, 4.0, 2.25], "DT_DOUBLE"), 1e-4)[2])
        self.assertTrue(verdicts.check_ratings(expected, response([3.5, 4.0, 2.25], extra={"x": {}}), 1e-4)[2])
        self.assertTrue(verdicts.check_ratings(expected, "not json", 1e-4)[2])
        self.assertTrue(verdicts.check_ratings(expected, response([float("nan"), 4.0, 2.25]), 1e-4)[2])

    def test_load(self):
        self.assertEqual(verdicts.check_load(GOOD_LOAD, 20000), [])
        self.assertEqual(verdicts.check_load(GOOD_LOAD), [])
        for change in (dict(count=19999), dict(errors=1), dict(rps=0), dict(latency_ms=dict(p50=1.0))):
            self.assertTrue(verdicts.check_load(dict(GOOD_LOAD, **change), 20000), change)
        self.assertTrue(verdicts.check_load(None, 1))

    def test_stats_and_counters(self):
        owner = dict(accepted=10, connected=0, received_bytes=300000, sent_bytes=250000)
        stats = dict(backend="linux", owners=[owner, dict(owner)])
        vf = dict(tx_bytes=700000, rx_bytes=600000)

        def check(value, backend="linux", owners=2, client_vf=vf):
            return verdicts.check_stats(value, backend, owners, client_vf, 18, 440000)

        self.assertEqual(check(stats), [])
        self.assertTrue(check(stats, backend="tas"))
        self.assertTrue(check(stats, owners=1))
        self.assertTrue(any("accepted no" in p for p in check(dict(stats, owners=[owner, dict(owner, accepted=0)]))))
        self.assertTrue(check(dict(stats, owners=[dict(owner, accepted=8), dict(owner, accepted=9)])))
        small = dict(stats, owners=[dict(owner, received_bytes=1000), dict(owner, received_bytes=1000)])
        self.assertTrue(check(small, client_vf=dict(tx_bytes=10 ** 6, rx_bytes=10 ** 6)))
        self.assertTrue(check(stats, client_vf=dict(vf, tx_bytes=599999)))
        self.assertTrue(check(stats, client_vf=dict(vf, rx_bytes=499999)))
        self.assertTrue(check(stats, client_vf=None))
        self.assertTrue(check(None))
        self.assertEqual(verdicts.counter_delta(dict(tx_bytes=5, rx_bytes=7), dict(tx_bytes=15, rx_bytes=17)),
                         dict(tx_bytes=10, rx_bytes=10))
        with self.assertRaises(ValueError):
            verdicts.counter_delta(dict(tx_bytes=5, rx_bytes=7), dict(tx_bytes=1, rx_bytes=17))
        self.assertEqual(verdicts.check_client_vf(dict(tx_bytes=440000, rx_bytes=500000), 440000), [])
        self.assertTrue(verdicts.check_client_vf(dict(tx_bytes=439999, rx_bytes=500000), 440000))
        self.assertTrue(verdicts.check_client_vf(None, 440000))

    def test_spread(self):
        row = dict(accepted=5, connected=0, received_bytes=1, sent_bytes=1)

        def run(accepted, limit=8, fail_at=None, owners=4):
            """Owners whose accepted counts start at `accepted`, each connection accepted by the
            owner its index picks (3, 1, 3, 2, ...)."""
            accepted, opened = list(accepted), []

            def read_stats():
                return dict(backend="ntcp", owners=[dict(row, accepted=a) for a in accepted])

            def connect():
                opened.append(len(opened))
                if len(opened) == fail_at:
                    return ["refused"]
                accepted[(3, 1, 3, 2, 3, 3, 3, 3)[len(opened) - 1]] += 1
                return []

            return verdicts.spread(read_stats, owners, connect, limit), opened, accepted

        # every owner has accepted one already: no connection
        self.assertEqual(run([4, 5, 6, 7])[:2], ((dict(connections=0, limit=8, idle=[]), []), []))
        # owners 0 and 2 idle: connections until owner 2 (the 4th) and owner 0 (never) accept;
        # 0 never does, so the limit stops it, and check_stats() fails it
        (record, problems), opened, accepted = run([0, 3, 0, 1])
        self.assertEqual((record, problems, len(opened)), (dict(connections=8, limit=8, idle=[0]), [], 8))
        self.assertTrue(any("owners [0] accepted no" in p for p in verdicts.check_stats(
            dict(backend="ntcp", owners=[dict(row, accepted=a) for a in accepted]), "ntcp", 4, None, 0, 0)))
        # only owner 2 idle: the 4th connection reaches it
        self.assertEqual(run([1, 3, 0, 1])[0], (dict(connections=4, limit=8, idle=[]), []))
        # a failed connection stops the spread with its problems
        self.assertEqual(run([1, 3, 0, 1], fail_at=2)[0], (dict(connections=2, limit=8, idle=[2]), ["refused"]))
        # statistics of other owners or none: nothing to spread over (check_stats() names them)
        self.assertEqual(run([0, 1, 1])[0], (dict(connections=0, limit=8, idle=None), []))
        self.assertEqual(verdicts.spread(lambda: None, 4, lambda: self.fail("connected"), 8),
                         (dict(connections=0, limit=8, idle=None), []))

    def test_client_window(self):
        before, loads, after = (dict(tx_bytes=t, rx_bytes=r) for t, r in ((10, 20), (110, 220), (1010, 2020)))
        window = verdicts.client_window(before, after, validation_loads=loads)
        self.assertEqual((window["tx_bytes"], window["rx_bytes"]), (1000, 2000))
        self.assertEqual(window["windows"], dict(validation_loads=dict(tx_bytes=100, rx_bytes=200, after=loads)))
        # the whole window holds the statistics the narrower one would not
        stats = dict(backend="linux", owners=[dict(accepted=20, connected=0, received_bytes=900, sent_bytes=1900)])
        self.assertTrue(verdicts.check_stats(stats, "linux", 1, window["windows"]["validation_loads"], 18, 0))
        self.assertEqual(verdicts.check_stats(stats, "linux", 1, window, 18, 0), [])
        with self.assertRaises(ValueError):
            verdicts.client_window(after, before)

    def test_await_rewrites(self):
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds

        # absent, the first write, the same file, then the second rewrite
        values = iter([None, None, (1, 5), (1, 5), (1, 5), (2, 6), (2, 6), (3, 7)])
        self.assertEqual(verdicts.await_rewrites(lambda: next(values), 2, 10, poll=0.5, sleep=sleep,
                                                 clock=lambda: now[0]), 2.5)
        now[0] = 0.0
        with self.assertRaises(verdicts.StatsTimeout):
            verdicts.await_rewrites(lambda: (1, 5), 2, 2, poll=0.5, sleep=sleep, clock=lambda: now[0])
        # a file rewritten by rename every 50 ms
        with tempfile.TemporaryDirectory() as tmp:
            path, stop = Path(tmp) / "stats.json", threading.Event()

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
                seconds = verdicts.await_rewrites(lambda: verdicts.file_identity(path), 2, 5)
            finally:
                stop.set()
                thread.join()
            self.assertLess(seconds, 5)
            self.assertIsNone(verdicts.file_identity(Path(tmp) / "absent"))

    def test_refusal(self):
        diagnostic = "...\ntfs-engine: cannot start 2 owners on fstack: Invalid argument\n"
        self.assertEqual(verdicts.refusal_problems(dict(diagnostic=diagnostic), "fstack", 2), [])
        self.assertTrue(verdicts.refusal_problems(dict(diagnostic=diagnostic), "demikernel", 2))
        self.assertTrue(verdicts.refusal_problems(dict(diagnostic=None), "fstack", 2))

    def test_required_frames(self):
        labels = lambda stack, stock=False: [f.label for f in verdicts.required_frames(stack, stock)]  # noqa: E731
        self.assertEqual(labels("linux", stock=True), ["tensorflow", "grpc", "linux kernel sockets", "posix engine"])
        self.assertEqual(labels("linux"), ["tensorflow", "grpc", "socket-mux", "linux kernel sockets"])
        self.assertEqual(labels("tas"), ["tensorflow", "grpc", "socket-mux", "tas library", "tas dataplane"])
        for stack in stacks.STACKS:
            frames = verdicts.required_frames(stack, False)
            self.assertEqual([f.kernel for f in frames], [stack == "linux" and f.label.startswith("linux")
                                                          for f in frames])


class PlacementTest(unittest.TestCase):
    """placement(): every thread role on the server CPUs, owner k on target CPU k where the stack pins it."""

    def test_each_owner_on_its_target_cpu_where_the_stack_pins_it(self):
        server = list(range(9))
        for stack, owners, base, pinned_by in (("linux", 4, 0, "TFS_ENGINE_CPU_BASE"), ("ntcp", 4, 0, "ntcp"),
                                               ("tas", 2, 1, "TFS_ENGINE_CPU_BASE"),
                                               ("vpp", 2, 0, "TFS_ENGINE_CPU_BASE"), ("caladan", 2, 2, None),
                                               ("seastar", 2, 0, None)):
            with self.subTest(stack=stack, owners=owners):
                record = place(stack, owners)
                cpus = stacks.roles(stack, stacks.native_owners(stack, owners))
                self.assertEqual((record["role"], record["cpu_base"], record["owners_pinned_by"]),
                                 ("server", base, pinned_by))
                self.assertEqual(record["cpus"]["owners"], None if pinned_by is None else
                                 {f"tfs_owner_{k}": [cpu] for k, cpu in enumerate(cpus["target"])})
                for role in ("process", "tf_intra_op", "tf_inter_op", "engine", "grpc", "other"):
                    self.assertEqual(record["cpus"][role], cpus["server"])
        self.assertEqual(place("linux", 2, stock=True),
                         dict(role="server", cpu_base=None, owners_pinned_by=None,
                              cpus=dict(process=server, tf_intra_op=server, tf_inter_op=server, grpc=server,
                                        other=server, owners=None, engine=None)))
        # a refused second owner is asked for (one target CPU): not pinned, the base still the target's
        refused = place("fstack", 2)
        self.assertEqual((refused["cpu_base"], refused["owners_pinned_by"], refused["cpus"]["owners"]), (0, None, None))

    def test_the_owners_cpus_must_be_consecutive(self):
        with self.assertRaisesRegex(ValueError, r"the owners' CPUs \[0, 2\] are not consecutive"):
            guest_module.placement(False, "linux", 2, dict(target=[0, 2], server=list(range(9))))


class PinTest(unittest.TestCase):
    """pin_problems(): every observed server thread within its role's CPUs."""

    def point(self, rows, window="w"):
        return dict(window=window, observe=dict(threads=rows))

    def test_threads_on_their_cpus_pass(self):
        self.assertEqual(guest_module.pin_problems([self.point(server_threads(LINUX_4))], LINUX_4), [])
        stock = place("linux", None, stock=True)
        self.assertEqual(guest_module.pin_problems([self.point(server_threads(stock))], stock), [])
        # owners not pinned by the stack: any server CPU
        caladan = place("caladan", 2)
        self.assertEqual(guest_module.pin_problems([self.point([dict(tid=1, comm="tensorflow_mode",
                                                                     affinity="2-8")])], caladan), [])

    def test_a_thread_outside_its_cpus_is_a_problem(self):
        rows = server_threads(LINUX_4)
        # an owner floating over the server CPUs (no CPU base), a gRPC thread on a peer CPU
        rows[1] = dict(rows[1], affinity="0-8")
        rows[6] = dict(rows[6], affinity="9")
        # an affinity that changed in the window counts at both ends
        rows[2] = dict(rows[2], affinity_before="0-3")
        self.assertEqual(guest_module.pin_problems([self.point(rows, "one-closed-loop-32")], LINUX_4), [
            "one-closed-loop-32: tensorflow_model_server thread tfs_owner_1 (101) may run on CPUs 0-8, not only [1]",
            "one-closed-loop-32: tensorflow_model_server thread tfs_owner_2 (102) may run on CPUs 0-3, not only [2]",
            "one-closed-loop-32: tensorflow_model_server thread grpcpp_sync_ser (99) may run on CPUs 9, "
            "not only [0, 1, 2, 3, 4, 5, 6, 7, 8]"])

    def test_a_window_without_an_owner_or_without_threads_is_a_problem(self):
        rows = [row for row in server_threads(LINUX_4) if row["comm"] not in ("tfs_owner_1", "tfs_owner_3")]
        self.assertEqual(guest_module.pin_problems([self.point(rows), dict(window="v"), self.point([], "u")], LINUX_4),
                         ["w: no tensorflow_model_server thread tfs_owner_1, tfs_owner_3 was observed",
                          "v: no tensorflow_model_server thread was observed",
                          "u: no tensorflow_model_server thread was observed"])


@unittest.skipUnless(TOOLS, "needs STACKBENCH_PROFILE_TOOLS (tests.profileTools, set by tests.selftest)")
class FlamegraphTest(unittest.TestCase):
    """A canned perf script through the real inferno tools and TF Serving's flamegraph verdict."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.system = FakeGuest(guest_root(self.tmp / "root"), self.tmp / "logs")

    def analyze(self, script, stack, stock):
        (self.tmp / "perf.script").write_text(script)
        folded = self.tmp / "out.folded"
        system = self.system
        code, _ = system.run([f"{TOOLS}/{profiling.COLLAPSE}", str(self.tmp / "perf.script")], "collapse", 120,
                             stdout=folded)
        self.assertEqual(code, 0)
        code, _ = system.run([f"{TOOLS}/{profiling.FLAMEGRAPH}", str(folded)], "flamegraph", 120,
                             stdout=self.tmp / "out.svg")
        self.assertIn(b"<svg", (self.tmp / "out.svg").read_bytes()[:2000])
        return profiling.analyze(profiling.parse_folded(folded.read_text()), verdicts.required_frames(stack, stock))

    @staticmethod
    def record(commands=("tensorflow_model_server",), daemon_samples=None):
        targets = {"4242": dict(role="server", command="tensorflow_model_server")}
        samples = {"4242": 2100}
        if daemon_samples is not None:
            targets["99"], samples["99"] = dict(role="daemon", command="tas-dp"), daemon_samples
        return dict(commands=list(commands), targets=targets, samples_by_pid=samples)

    def test_post_processing(self):
        for stack, stock in (("linux", True), ("linux", False)):
            analysis = self.analyze(canned(stock, 2100), stack, stock)
            self.assertEqual(analysis["samples"], 2100)
            self.assertEqual(verdicts.flame_problems(analysis, self.record(), False, 2000, 20), [])
            self.assertEqual(analysis["matches"]["linux kernel sockets"], 1400)
            self.assertEqual(analysis["matches"]["tensorflow"], 700)
            meta = verdicts.flame_meta(HOST.guest_config(CASES["stock"], {})["flame"], None if stock else 1,
                                       GOOD_LOAD, dict(self.record(), argv=[], exit_status=0, seconds=20,
                                                       data_bytes=1, script_bytes=1, folded_bytes=1, svg_bytes=1),
                                       analysis)
            self.assertEqual((meta["event"], meta["frequency"], meta["call_graph"], meta["seconds"]),
                             ("cpu-clock", 499, "dwarf", 20))
            self.assertEqual(meta["load_args"], dict(connections=8, concurrency=32, candidates=1, seconds=45))
            self.assertEqual(meta["commands"], ["tensorflow_model_server"])
            json.dumps(meta)
        analysis = self.analyze(canned(False, 1500), "linux", False)
        self.assertTrue(any("samples, fewer" in p for p in verdicts.flame_problems(analysis, self.record(), False,
                                                                                   2000, 20)))
        # stock carries no socket-mux frames, a socket-mux variant must
        analysis = self.analyze(canned(True, 2100), "linux", False)
        self.assertTrue(any("socket-mux" in p for p in verdicts.flame_problems(analysis, self.record(), False,
                                                                               2000, 20)))
        # the stack's native frames count in user space only: a userspace stack's run loop under a
        # kernel entry is not its own
        analysis = self.analyze(canned(False, 2100), "iip", False)
        self.assertEqual(analysis["matches"]["iip"], 0)
        # the daemon and the server must be sampled
        analysis = self.analyze(canned(False, 2100), "linux", False)
        self.assertTrue(any("daemon" in p for p in verdicts.flame_problems(analysis, self.record(daemon_samples=0),
                                                                           True, 2000, 20)))
        self.assertFalse(any("daemon" in p for p in verdicts.flame_problems(analysis, self.record(daemon_samples=5),
                                                                            True, 2000, 20)))
        self.assertTrue(any("server" in p for p in verdicts.flame_problems(analysis, self.record(["iokerneld"]),
                                                                           False, 2000, 20)))


# Xylem: logs each profile (one JSON line) and writes a clean run of it.
FAKE_XYLEM = """#!{python}
import json, sys
sys.path.insert(0, {tests!r})
from selftest import profile_toml
profile = profile_toml.loads(open(sys.argv[2]).read())
with open({profiles!r}, "a") as log:
    log.write(json.dumps(profile) + "\\n")
group = profile["traffic_groups"][0]
requests = dict(sent=10, completed=10, errors=0, timed_out=0, failed=0, late_sends=0, unsent=0, unsent_capped=False)
result = dict(experiment=dict(actual_load_loop_start_unix_us=1700000000000000,
                              actual_load_loop_end_unix_us=1700000030000000),
              verdict="pass", validity=[], thresholds=[],
              traffic_groups=[dict(name=group["name"], dispatch=group["traffic_policy"].get("dispatch", "connection"))],
              worker_threads=[{{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                "window_run_ns": 0, "window_wait_ns": 0}}
                              for g in profile["traffic_groups"] for t in g["threads"]])
result["global"] = dict(throughput_rps=1000.0, latency=dict(p50_us=1, p99_us=2, p999_us=3, mean_us=2),
                        send_lag=dict(sample_count=10, mean_us=1.0, p99_us=2.0, max_us=3.0, late_threshold_us=100.0),
                        requests=requests)
open(profile["output"]["file"], "w").write(json.dumps(result))
"""

FAKE_SERVER = """#!{python}
import json, os, signal, socket, sys, threading, time
from pathlib import Path
# a socket-mux variant's owner core exits with a status on SIGTERM; None: the default action
on_sigterm = {on_sigterm!r}
if on_sigterm == "ignore":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
elif on_sigterm is not None:
    signal.signal(signal.SIGTERM, lambda *_: os._exit(on_sigterm))
argv, env = sys.argv[1:], os.environ
Path({argv_log!r}).write_text(json.dumps(dict(argv=argv, env={{k: v for k, v in env.items() if k.startswith("TFS_")}})))
owners = int(env.get("TFS_ENGINE_OWNERS", "0"))
# a thread per owner beside the main thread, for the Observer
for _ in range(owners):
    threading.Thread(target=time.sleep, args=(3600,), daemon=True).start()
if {refuses!r} and owners > 1:
    time.sleep(1.5)
    print("tfs-engine: cannot start %d owners on {backend}: Invalid argument" % owners, file=sys.stderr, flush=True)
    sys.exit(1)
if {kernel!r}:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
time.sleep(0.3)
Path({serving!r}).touch()
stats = env.get("TFS_ENGINE_STATS")
while True:
    if stats:
        row = dict(accepted=20, connected=0, received_bytes=500000, sent_bytes=450000)
        rows = [row] * owners
        # the last owner accepts nothing until <idle_until> Predicts after the loads
        calls = Path({calls!r})
        seen = len(calls.read_text().splitlines()) if calls.exists() else 0
        if {idle_until!r} is not None and seen < {idle_until!r}:
            rows = rows[:-1] + [dict(row, accepted=0)]
        Path(stats + ".tmp").write_text(json.dumps(dict(backend={backend!r}, owners=rows)))
        os.rename(stats + ".tmp", stats)
    time.sleep(0.05)
"""

FAKE_GRPCURL = """#!{python}
import json, sys
from pathlib import Path
args = sys.argv[1:]
if not Path({serving!r}).exists():
    print("Failed to dial target host: connection refused", file=sys.stderr)
    sys.exit(2)
request = json.loads(args[args.index("-d") + 1])
loads = Path({loads!r})
if loads.exists() and len(loads.read_text().splitlines()) >= 2:
    with open({calls!r}, "a") as calls:
        calls.write(json.dumps(request) + "\\n")
expected = [3.5] * len(request["inputs"]["user_id"]["string_val"])
for item in json.loads(Path({validation!r}).read_text())["requests"]:
    if item["request"] == request:
        expected = [v + {offset!r} for v in item["expected"]]
print(json.dumps(dict(outputs=dict(rating=dict(dtype="DT_FLOAT", floatVal=expected)),
                      modelSpec=dict(name="ranking"))))
"""

FAKE_LOAD = """#!{python}
import json, sys, time
args = dict(zip(sys.argv[1::2], sys.argv[2::2]))
with open({load_log!r}, "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
if "--duration" in args:
    time.sleep(1.5)
print(json.dumps(dict(count=int(args["--requests"]), errors=0, rps=1000.0,
                      latency_ms=dict(p50=1.0, p90=2.0, p99=3.0, p999=4.0))))
"""

FAKE_PERF = """#!{python}
import sys
from pathlib import Path
sys.path.insert(0, {selftest!r})
from support import perf_script
args = sys.argv[1:]
state = Path({state!r})
if args[0] == "record":
    Path(args[args.index("-o") + 1]).write_text("data")
    state.write_text(args[args.index("-p") + 1])
else:
    pids = [int(p) for p in state.read_text().split(",")]
    shapes = {shapes!r}
    samples = [("tensorflow_mode", pids[0], shape, 700) for shape in shapes]
    samples += [("tas-dp", pid, ["fast_flows_packet", "dataplane_loop"], 30) for pid in pids[1:]]
    sys.stdout.write(perf_script(samples))
"""


class CaseTest(unittest.TestCase):
    """Whole cases: the installed guest module through the real case phase, a fake guest kernel and
    fake TF Serving tools."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.guest_plugin = case.load_plugin(HERE / "guest.py")
        guest = self.tmp / "guest"
        (guest / "share/stackbench-plugin").mkdir(parents=True)
        self.validation = guest / "share/stackbench-plugin/validation.json"
        pairs = dict(name="observed-pairs", request=dict(model_spec=dict(name="ranking"), inputs=dict(
            user_id=dict(string_val=["MQ==", "Mg=="]), movie_title=dict(string_val=["QQ==", "Qg=="]))),
            expected=[3.25, 4.5])
        user = dict(name="one-user", request=dict(model_spec=dict(name="ranking"), inputs=dict(
            user_id=dict(string_val=["MQ=="] * 3), movie_title=dict(string_val=["QQ==", "Qg==", "Qw=="]))),
            expected=[1.0, 2.0, 3.0])
        self.validation.write_text(json.dumps(dict(requests=[pairs, user])))
        (self.tmp / "model").mkdir()
        (self.tmp / "client/bin").mkdir(parents=True)
        (self.tmp / "client/share/tensorflow-serving").mkdir(parents=True)
        (guest / "bin").mkdir()
        self.serving = self.tmp / "serving"
        # the Predicts after both loads (FAKE_GRPCURL); with idle_until set, the last owner accepts
        # no connection until there were as many (FAKE_SERVER)
        self.calls, self.idle_until = self.tmp / "calls.log", None
        # a socket-mux variant's exit status on SIGTERM, None (dies of it, as the stock binary) or
        # "ignore"
        self.sigterm_status = 0
        self.write(guest / "bin/tfs-grpcurl", FAKE_GRPCURL, serving=str(self.serving),
                   validation=str(self.validation), offset=0.0, loads=str(self.tmp / "loads.log"),
                   calls=str(self.calls))
        self.write(self.tmp / "client/bin/tfs-ranking-load", FAKE_LOAD, load_log=str(self.tmp / "loads.log"))
        (guest / "share/stackbench-plugin/predict").mkdir()
        for name in HOST.load_workloads:
            (guest / f"share/stackbench-plugin/predict/{name}.bin").write_bytes(b"\0\0\0\0\2\x0a\0")
        self.roots = dict(guest=str(guest), model=str(self.tmp / "model"), client=str(self.tmp / "client"))
        self.write(self.tmp / "load/bin/xylem", FAKE_XYLEM, tests=str(HERE.parents[1]),
                   profiles=str(self.tmp / "xylem.log"))

    def write(self, path, template, **values):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(template.format(python=sys.executable, **values))
        path.chmod(0o755)

    def variant(self, name, stack):
        variant = self.tmp / f"variant-{name}"
        self.write(variant / "bin/tensorflow_model_server", FAKE_SERVER, argv_log=str(self.tmp / f"{name}.argv"),
                   refuses=2 not in stacks.supported_owners(stack), backend=name, kernel=stack == "linux",
                   serving=str(self.serving), calls=str(self.calls), idle_until=self.idle_until,
                   on_sigterm=None if name == "stock" else self.sigterm_status)
        return str(variant)

    def run_case(self, name, flamegraph=False, config=None, budget=None, measure=False, placed=True):
        """The case through the guest's case phase. In a measured one, the Observer samples the fake
        server's real threads, which run wherever this test does, none named tfs_owner_<k>: `placed`
        presents them as the server placed as the plugin says (guest.placement()), the lowest tids as
        its owners, so that the case's other checks are the ones judged."""
        if measure and placed:
            with mock.patch.object(observe, "threads", placed_threads(CASES[name])):
                return self.run_case(name, flamegraph, config, budget, measure, placed=False)
        host_case = replace(CASES[name], measure=measure)
        stack, owners = host_case.stack, host_case.owners
        out = self.tmp / f"out-{name}"
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        kernel = root / "proc/sys/kernel"
        kernel.mkdir(parents=True)
        for key, value in (("perf_event_paranoid", "2"), ("kptr_restrict", "1")):
            (kernel / key).write_text(value + "\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 6)
        settings = dict(HOST.guest_config(host_case, {}), **(config or {}))
        spec = case_spec(stack, owners if owners is not None else 1, kind=host_case.kind, variant=host_case.variant.name,
                         ports=HOST.ports, config=settings, budget=budget or asdict(HOST.budget(host_case)),
                         paths=dict(variant=self.variant(host_case.variant.name, stack),
                                    roots=dict(self.roots, **({"load": str(self.tmp / "load")} if measure else {}))))
        spec["case"].update(name=name, owners=owners, flamegraphs=flamegraph, **({"measure": True} if measure else {}))
        if flamegraph:
            spec["paths"]["framework"] = dict(profileTools=TOOLS)
        runner = case.CaseRunner(spec, system, self.guest_plugin, out)
        record = runner.run_case(300)
        self.argv = json.loads((self.tmp / f"{host_case.variant.name}.argv").read_text())
        return record, out

    def test_linux_case_serves_validates_loads_and_counts(self):
        record, out = self.run_case("linux-2")
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-3000:])
        self.assertEqual(record["fields"]["loads"], HOST.guest_config(CASES["linux-2"], {})["loads"])
        argv, env = self.argv["argv"], self.argv["env"]
        self.assertEqual(argv, ["--port=8500", "--rest_api_port=0", "--model_name=ranking",
                                f"--model_base_path={self.tmp / 'model'}", "--tensorflow_intra_op_parallelism=7",
                                "--tensorflow_inter_op_parallelism=7", "--grpc_max_threads=64"])
        self.assertEqual(env["TFS_ENGINE_OWNERS"], "2")
        self.assertEqual(env["TFS_ENGINE_THREADS"], "7")
        # owner k on target CPU k, every other thread on the server CPUs
        self.assertEqual(env["TFS_ENGINE_CPU_BASE"], "0")
        self.assertEqual(record["server"]["cpus"], stacks.roles("linux", 2)["server"])
        self.assertEqual(record["fields"]["tfs_threads"], place("linux", 2))
        self.assertEqual(record["fields"]["tfs_threads"]["cpus"]["owners"], dict(tfs_owner_0=[0], tfs_owner_1=[1]))
        self.assertNotIn("tfs_pins", record["fields"])
        self.assertEqual(sorted(p.name for p in (out / "case/predict").iterdir()),
                         ["observed-pairs.request.json", "observed-pairs.response.json", "one-user.request.json",
                          "one-user.response.json"])
        self.assertEqual(json.loads((out / "case/predict/one-user.request.json").read_text()),
                         json.loads(self.validation.read_text())["requests"][1]["request"])
        self.assertEqual(sorted(p.name for p in (out / "case/load").iterdir()), ["one.json", "ten.json"])
        self.assertEqual(json.loads((out / "case/load/one.json").read_text())["count"], 20000)
        loads = [json.loads(line) for line in (self.tmp / "loads.log").read_text().splitlines()]
        self.assertEqual(loads[0][loads[0].index("--seed") + 1], "1")
        self.assertEqual(loads[1][loads[1].index("--candidates") + 1], "10")
        stats = json.loads((out / "case/stats.json").read_text())
        self.assertEqual((stats["backend"], len(stats["owners"])), ("linux", 2))
        tfs = json.loads((out / "case/tfs.json").read_text())
        self.assertEqual([p["max_difference"] for p in tfs["predict"]], [0.0, 0.0])
        self.assertEqual(tfs["stats_totals"]["accepted"], 40)
        # every owner had accepted a connection: no spread Predict
        self.assertEqual(tfs["spread"], dict(connections=0, limit=32, idle=[]))
        self.assertFalse(self.calls.exists())
        self.assertGreater(tfs["client_vf"]["tx_bytes"], tfs["client_vf"]["windows"]["validation_loads"]["tx_bytes"])
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
        self.assertFalse((out / "top/flamegraphs").exists())

    def test_a_measured_case_sweeps_both_loads_as_grpc_workloads(self):
        record, out = self.run_case("linux-2", measure=True)
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-3000:])
        # the client phase as without measuring, the gRPC server's quota for 128 calls in flight
        self.assertEqual(json.loads((out / "case/load/one.json").read_text())["count"], 20000)
        self.assertIn("--grpc_max_threads=256", self.argv["argv"])
        result = json.loads((out / "measure.json").read_text())["results"]
        self.assertEqual((result["problems"], result["deviations"]), ([], []))
        points = result["points"]
        self.assertEqual([(p["window"], p["load"], p["candidates"], p["pool"], p["connections"], p["pending"])
                          for p in points],
                         [(f"{name}-{mode}-{c}", name, candidates, pool, connections, pending)
                          for name, candidates, pool in (("one", 1, 20000), ("ten", 10, 2000))
                          for mode, c, connections, pending in (("closed-loop", 1, 1, 1), ("closed-loop", 8, 2, 4),
                                                                ("closed-loop", 32, 8, 4), ("closed-loop", 128, 32, 4),
                                                                ("poisson", 56, 14, 4))])
        # 4 calls in flight per connection on one load thread per peer CPU (9-15), as many as there are
        # connections: the open loop's room for at least 32 calls is 2 connections on each of 7 threads
        self.assertEqual([(p["load_threads"]["cpus"], p["load_threads"]["connections_per_thread"]) for p in points[:5]],
                         [([9], [1]), ([9, 10], [1, 1]), (list(range(9, 16)), [2, 1, 1, 1, 1, 1, 1]),
                          (list(range(9, 16)), [5, 5, 5, 5, 4, 4, 4]), (list(range(9, 16)), [2] * 7)])
        profiles = [json.loads(line) for line in (self.tmp / "xylem.log").read_text().splitlines()]
        self.assertEqual(len(profiles), 20)
        guest = Path(self.roots["guest"])
        for profile in profiles:
            group = profile["traffic_groups"][0]
            name = profile["experiment"]["name"]
            # the fake guest's server address
            self.assertEqual((name, group["protocol"], group["target"], group["transport"]),
                             ("tensorflow-serving", "grpc", "127.0.0.1:8500", "tcp"))
            self.assertEqual(set(group["protocol_config"]), {"call", "messages_file"})
            self.assertEqual(group["protocol_config"]["call"], "tensorflow.serving.PredictionService/Predict")
            self.assertNotIn("busy_poll_us", profile["experiment"])
        self.assertEqual([p["traffic_groups"][0]["protocol_config"]["messages_file"] for p in profiles[::10]],
                         [str(guest / "share/stackbench-plugin/predict/one.bin"),
                          str(guest / "share/stackbench-plugin/predict/ten.bin")])
        self.assertEqual([p["traffic_groups"][0]["max_pending_per_connection"] for p in profiles[:10:2]],
                         [1, 4, 4, 4, 4])
        # every point's server threads on their CPUs (as run_case() presents them)
        self.assertEqual(result["pins"], dict(points=10, problems=[]))
        self.assertEqual(record["fields"]["tfs_pins"], result["pins"])
        self.assertTrue(all(p["observe"]["threads"] for p in points))

    def test_a_measured_case_with_server_threads_off_their_cpus_fails(self):
        # the fake server as it is: on this test's CPUs, no owner thread
        record, out = self.run_case("linux-2", measure=True, placed=False)
        self.assertFalse(record["passed"])
        result = json.loads((out / "measure.json").read_text())["results"]
        self.assertEqual((len(result["points"]), result["problems"]), (10, []))
        pins = result["pins"]
        self.assertEqual((pins["points"], record["fields"]["tfs_pins"]), (10, pins))
        self.assertEqual(record["problems"], pins["problems"])
        self.assertIn("one-closed-loop-1: no tensorflow_model_server thread tfs_owner_0, tfs_owner_1 was observed",
                      pins["problems"])
        process = stacks.roles("linux", 2)["server"]
        self.assertTrue(any(p.startswith("one-closed-loop-1: tensorflow_model_server thread ") and
                            p.endswith(f"not only {process}") for p in pins["problems"]), pins["problems"])

    def test_an_idle_owner_gets_further_connections(self):
        self.idle_until = 3
        record, out = self.run_case("linux-2")
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-3000:])
        tfs = json.loads((out / "case/tfs.json").read_text())
        # owner 1 idle before each of 3 readiness Predicts, then every owner had accepted one
        self.assertEqual(tfs["spread"], dict(connections=3, limit=32, idle=[]))
        readiness = type(self.guest_plugin).server.__globals__["readiness_request"]("ranking")
        self.assertEqual([json.loads(line) for line in self.calls.read_text().splitlines()], [readiness] * 3)
        self.assertEqual([o["accepted"] for o in json.loads((out / "case/stats.json").read_text())["owners"]],
                         [20, 20])
        # only the validation exchanges are kept
        self.assertEqual(len(list((out / "case/predict").iterdir())), 4)

    def test_an_owner_idle_after_every_further_connection_fails(self):
        self.idle_until = 10 ** 6
        record, out = self.run_case("linux-2", config=dict(spread_connections=4))
        self.assertFalse(record["passed"])
        self.assertIn("owners [1] accepted no connection", record["problems"])
        self.assertEqual(json.loads((out / "case/tfs.json").read_text())["spread"],
                         dict(connections=4, limit=4, idle=[1]))
        self.assertEqual(len(self.calls.read_text().splitlines()), 4)

    def stop_record(self, out):
        return {k: v for k, v in json.loads((out / "case/tfs.json").read_text())["stop"].items() if k != "output"}

    def test_a_socket_mux_variant_exits_0_on_sigterm(self):
        record, out = self.run_case("linux-2")
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-3000:])
        self.assertEqual(self.stop_record(out), dict(signal="SIGTERM", exit_status=0))

    def test_a_failed_end_of_the_owners_fails_the_case(self):
        # the owner core's exit status when an owner or the backend failed to end
        self.sigterm_status = 1
        record, out = self.run_case("linux-2")
        self.assertFalse(record["passed"])
        self.assertIn("tensorflow_model_server exited with status 1 on SIGTERM", record["problems"])
        self.assertEqual(self.stop_record(out), dict(signal="SIGTERM", exit_status=1))

    def test_dying_of_sigterm_fails_a_socket_mux_variant(self):
        # as before the owner core handled it: no owner ended
        self.sigterm_status = None
        record, out = self.run_case("linux-2")
        self.assertFalse(record["passed"])
        self.assertIn("tensorflow_model_server exited with status -15 on SIGTERM", record["problems"])

    def test_a_server_ignoring_sigterm_is_killed_and_fails(self):
        self.sigterm_status = "ignore"
        record, out = self.run_case("linux-2", config=dict(seconds=dict(HOST.guest_config(CASES["linux-2"], {})["seconds"],
                                                                      stop=1)))
        self.assertFalse(record["passed"])
        self.assertIn("tensorflow_model_server did not exit within 1 s of SIGTERM", record["problems"])
        self.assertEqual(self.stop_record(out), dict(signal="SIGKILL", exit_status=-9))

    def test_stock_has_no_engine(self):
        record, out = self.run_case("stock")
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-3000:])
        # TF Serving dies of SIGTERM: recorded, not judged
        self.assertEqual(self.stop_record(out), dict(signal="SIGTERM", exit_status=-15))
        self.assertNotIn("spread", json.loads((out / "case/tfs.json").read_text()))
        self.assertEqual(self.argv["env"], {})
        self.assertEqual(record["fields"]["tfs_threads"], place("linux", None, stock=True))
        self.assertIn("--tensorflow_intra_op_parallelism=9", self.argv["argv"])
        self.assertFalse((out / "case/stats.json").exists())

    def test_a_userspace_stack_s_native_arguments_and_statistics(self):
        record, out = self.run_case("iip-1")
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-3000:])
        self.assertEqual(record["server_kernel_inet_sockets"], 0)
        argv = self.argv["argv"]
        self.assertEqual(argv[argv.index("--") + 1:argv.index("--") + 3], ["-l", "0"])
        self.assertEqual(json.loads((out / "case/stats.json").read_text())["backend"], "iip")

    def test_wrong_ratings_fail(self):
        self.write(Path(self.roots["guest"]) / "bin/tfs-grpcurl", FAKE_GRPCURL, serving=str(self.serving),
                   validation=str(self.validation), offset=0.01, loads=str(self.tmp / "loads.log"),
                   calls=str(self.calls))
        record, _ = self.run_case("linux-1")
        self.assertFalse(record["passed"])
        self.assertTrue(any("differ from the SavedModel's" in p for p in record["problems"]), record["problems"])

    def test_refusal(self):
        record, out = self.run_case("fstack-2")
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-3000:])
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 1))
        self.assertIn("cannot start 2 owners on fstack", record["diagnostic"])
        self.assertEqual(self.argv["env"]["TFS_ENGINE_OWNERS"], "2")
        self.assertIn("--conf=", " ".join(self.argv["argv"]))
        # no predict/ at all: nothing was served
        self.assertEqual(sorted(p.name for p in (out / "case").iterdir()), ["refusal.log", "tfs.json"])
        log = (out / "case/refusal.log").read_text()
        self.assertIn("readiness Predict request: ", log)
        self.assertIn("grpcurl exit status 2, not served", log)
        self.assertIn("connection refused", log)

    def test_a_refusal_case_that_serves_fails(self):
        self.serving.touch()
        budget = asdict(HOST.budget(CASES["demikernel-2"]))
        record, out = self.run_case("demikernel-2", budget=dict(budget, refuse=3))
        self.assertFalse(record["passed"])
        self.assertTrue(record["served"])
        self.assertTrue((out / "case/predict/readiness.response.json").read_text().strip())

    @unittest.skipUnless(TOOLS, "needs STACKBENCH_PROFILE_TOOLS (tests.profileTools, set by tests.selftest)")
    def test_flamegraph(self):
        perf = self.tmp / "perf"
        self.write(perf, FAKE_PERF, selftest=str(HERE.parents[1] / "selftest"), state=str(self.tmp / "pids"),
                   shapes=tfs_stacks(False))
        flame = dict(HOST.guest_config(CASES["linux-1"], {})["flame"], delay=0.2)

        def executable(proc, pid):
            try:
                cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
            except OSError:
                return None
            return "tensorflow_model_server" if b"tensorflow_model_server" in cmdline else "python3"

        with mock.patch.object(profiling, "PERF", str(perf)), mock.patch.object(profiling, "executable", executable):
            record, out = self.run_case("linux-1", flamegraph=True, config=dict(flame=flame))
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-3000:])
        top = out / "top/flamegraphs"
        self.assertEqual(sorted(p.name for p in top.iterdir()), ["linux.folded", "linux.meta.json", "linux.svg"])
        meta = json.loads((top / "linux.meta.json").read_text())
        self.assertEqual((meta["owners"], meta["samples"], meta["commands"]), (1, 2100, ["tensorflow_model_server"]))
        self.assertEqual(meta["load"]["count"], 1000)
        self.assertEqual(meta["matches"]["socket-mux"], 1400)
        flame_load = [json.loads(line) for line in (self.tmp / "loads.log").read_text().splitlines()][-1]
        self.assertEqual(flame_load[flame_load.index("--duration") + 1], "45")
        self.assertEqual(flame_load[flame_load.index("--seed") + 1], "7")
        self.assertTrue((out / "case/load/flame.json").exists())
        # the kernel settings were restored
        self.assertEqual((out / "root/proc/sys/kernel/kptr_restrict").read_text(), "1\n")


if __name__ == "__main__":
    unittest.main()
