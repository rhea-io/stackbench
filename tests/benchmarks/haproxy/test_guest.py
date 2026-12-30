"""HAProxy's guest plugin with fakes (moved from benchmarks/haproxy/tests/runtime_selftest.py:
GuestTests, GuestCommandTests, DiagnosticsTests, HalfCloseTimerTests, CloseDrainTests).

Refusal cases run through the guest's real case phase (a fake guest kernel, a fake HAProxy,
a fake evalsync manager, the real upstream); the serving hooks run at a fake context with
real local processes; the half-close cases run with the real upstream and client logic
through SIMULATIONS of VPP's half-close timers and of a stack's transmit buffer after
HAProxy's close (relays standing in for HAProxy, no VPP), the backpressure cases through
one of what a stack holds. None of it is evidence of any userspace stack; whole Linux
cases on loopback run in test_loopback.py."""
import argparse
from dataclasses import asdict
import http.server
import json
import os
from pathlib import Path
import re
import select
import shutil
from signal import SIGINT, SIGKILL, SIGTERM
import socket
import struct
import sys
import tempfile
import threading
import time
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from selftest.support import FakeGuest, case_spec, guest_root

import case
from harness import plan as planning, plugins
from harness.process import Commands
import stacks
from stacks import native as stack_native

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
# guest.py's h2o_documents, installed beside it in the guest root (default.nix)
sys.path.append(str(HERE.parents[2] / "launch"))
import h2o_documents  # noqa: E402
import haproxy_caladan  # noqa: E402
import haproxy_diagnostics  # noqa: E402
import haproxy_peer as peer  # noqa: E402

HOST = plugins.load("haproxy")
H = SimpleNamespace(**type(HOST).budget.__globals__)
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2])}
# The half-close timers {TCP state: seconds} launch/stacks runs for HAProxy's workload
# requirements on each stack that has any (the simulations below run each), their bound
# and the slow readers' drain and rate under it.
TIMERS = {stack: timers for stack in stacks.STACKS
          if (timers := stack_native.half_close_timers(stack, HOST.requirements))}
BOUND = stacks.HALF_CLOSED_SECONDS
DRAIN, RATE = peer.reader_drain(BOUND), peer.reader_rate(BOUND)
READER_SECONDS = peer.READER_BYTES / RATE
RULE = "'nbthread' above 1 (the number of network owners this backend runs)"

# The guest root's interpreter, faked: the framework's evalsync manager is replaced by
# one that records `listening`, and on SIGTERM the worker a fake HAProxy announced
# (a file <experiment>.worker next to its state); everything else runs as is.
FAKE_PYTHON = """import json, os, signal, sys, time
args = sys.argv[1:]
script = next((a for a in args if a.endswith(".py")), "")
if script.endswith("evalsync_manager.py"):
    state = args[args.index("--state") + 1]
    experiment = args[args.index("--experiment") + 1]
    worker = os.path.join(os.path.dirname(state), experiment + ".worker")
    def save(**values):
        open(state + ".tmp", "w").write(json.dumps(dict(dict(listening=True, measuring=False, workers={}), **values)))
        os.replace(state + ".tmp", state)
    def stopped(*_):
        seen = os.path.exists(worker)
        save(stopped=True, measuring=seen, workers={"haproxy": "RUNNING"} if seen else {})
        sys.exit(143)
    signal.signal(signal.SIGTERM, stopped)
    save()
    time.sleep(120)
    sys.exit(1)
os.execv(sys.executable, [sys.executable, *args])
"""
# A fake HAProxy refusing two owners: it prints MODE's output, then exits.
FAKE_HAPROXY = """import json, os, re, socket, sys
config = sys.argv[sys.argv.index("-f") + 1]
launched = dict(argv=sys.argv, env=dict(os.environ))
open(os.path.join(os.path.dirname(config), "argv.json"), "w").write(json.dumps(launched))
mode = MODE
rule = "[ALERT]    (42) : config : [socket-mux:owners] 'nbthread 2': RULE"
if mode == "served":
    open(os.path.join(os.path.dirname(config), os.environ["EVALSYNC_EXPERIMENT_ID"] + ".worker"), "w").close()
if mode == "owner-first":
    print("thread 1: started", flush=True)
if mode == "upstream":
    address, port = re.findall(r"server upstream ([0-9.]+):([0-9]+)", open(config).read())[0]
    socket.create_connection((address, int(port)), timeout=5).close()
print("[NOTICE]   (42) : haproxy version is 3.2.0-e134140d282c", file=sys.stderr)
print("invalid configuration" if mode == "other" else rule, file=sys.stderr, flush=True)
sys.exit(0 if mode == "clean" else 1)
"""


def free_ports():
    sockets = []
    try:
        for _ in range(8):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        ports = [s.getsockname()[1] for s in sockets]
    finally:
        for sock in sockets:
            sock.close()
    return (dict(zip(peer.PORTS["frontend"], ports[:4])), dict(zip(peer.PORTS["upstream"], ports[4:])))


def fake_root(directory):
    """A guest root whose bin/haproxy-test-python is FAKE_PYTHON and with no debugger."""
    root = Path(directory)
    (root / "bin").mkdir(parents=True)
    python = root / "bin/haproxy-test-python"
    python.write_text(f"#!{sys.executable}\n" + FAKE_PYTHON)
    python.chmod(0o755)
    return str(root)


def wait_for(predicate, seconds=10):
    end = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= end:
            raise AssertionError("timed out waiting")
        time.sleep(0.05)


class Quiet(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        devnull = open(os.devnull, "w")
        self.addCleanup(devnull.close)
        stdout = patch("sys.stdout", devnull)
        stdout.start()
        self.addCleanup(stdout.stop)
        self.plugin = case.load_plugin(HERE / "guest.py")


class RefusalTest(Quiet):
    """Refusal cases (fstack-2, demikernel-2) through the guest's real case phase."""

    def refuse(self, stack, mode):
        out = self.tmp / f"run-{len(list(self.tmp.iterdir()))}"
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        variant = out / "variant/bin/haproxy"
        variant.parent.mkdir(parents=True)
        variant.write_text(f"#!{sys.executable}\n" + FAKE_HAPROXY.replace("MODE", repr(mode)).replace("RULE", RULE))
        variant.chmod(0o755)
        config = HOST.guest_config(CASES[f"{stack}-2"], {})
        config["frontends"], config["upstreams"] = free_ports()
        spec = case_spec(stack, 2, kind="refuse", variant=stack, ports=HOST.ports, config=config,
                         budget=asdict(H.budget(stack, "refuse")),
                         paths=dict(variant=str(out / "variant"), roots={"guest": fake_root(out / "guest-root")},
                                    passthru=dict(backendLibs=str(out), custom_dpdk=str(out))))
        record = case.CaseRunner(spec, FakeGuest(root, out / "guest/logs"), self.plugin, out).run_case(60)
        return record, out

    def test_only_the_explicit_owner_rejection_is_a_refusal(self):
        problems = {"rejected": None, "other": "not rejected by the owner rule", "clean": "did not refuse",
                    "owner-first": "an owner started before the rejection",
                    "served": "the rejected configuration reported to evalsync",
                    "upstream": "connections reached the upstream"}
        for stack in [v.stack for v in HOST.variants if stacks.case_kind(v.stack, 2) == "refuse"]:
            for mode, problem in problems.items():
                with self.subTest(stack=stack, mode=mode):
                    record, out = self.refuse(stack, mode)
                    self.assertEqual(record["passed"], problem is None, record["problems"])
                    if problem:
                        self.assertTrue(any(problem in p for p in record["problems"]), record["problems"])
                    self.assertEqual(record["cleanup"], dict(passed=True, errors=[]))
                    launched = json.loads(next((out.parent / "work/plugin").glob("argv.json")).read_text())
                    argv = launched["argv"]
                    # the requested two owners, on the stack's native configuration of one
                    config = Path(argv[argv.index("-f") + 1]).read_text()
                    self.assertIn("nbthread 2\n", config)
                    native = record["native"]
                    self.assertEqual(native["owners"], 1)
                    if native["args"]:
                        self.assertEqual(argv[argv.index("--") + 1:], native["args"])
                    for key, value in native["env"].items():
                        self.assertEqual(launched["env"][key], value)
                    self.assertEqual(launched["env"]["EVALSYNC_CLIENT_ID"], "haproxy")
                    if mode == "rejected":
                        self.assertRegex(record["diagnostic"], r"\[socket-mux:owners\]")
                        result = json.loads((out / "case/results/unsupported-owners.json").read_text())
                        self.assertEqual(result["upstream_accepted"], {})


class FakeContext:
    """What the guest plugin sees of a case, with real local processes."""

    def __init__(self, tmp, stack="linux", owners=1, kind="serve", native=None, config=None, roots=None,
                 variant=None):
        variant = variant or stack
        self.case = dict(name=f"{variant}-{owners}", stack=stack, variant=variant, owners=owners, kind=kind,
                         native_owners=stacks.native_owners(stack, owners))
        host_case = CASES.get(f"{variant}-{owners}")
        self.config = dict(HOST.guest_config(host_case, {}), **(config or {}))
        self.paths = dict(variant="/nix/store/haproxy", roots=roots or {"guest": fake_root(tmp / "root")},
                          passthru={})
        self.ports = list(HOST.ports)
        self.server_address, self.client_address = "127.0.0.1", "127.0.0.1"
        self.cpus = stacks.roles(stack, self.case["native_owners"])
        self.native = native or dict(env={}, args=[])
        self.budget = H.budget(stack, kind)
        self.out, self.work = tmp / "out", tmp / "work"
        self.out.mkdir()
        self.work.mkdir()
        self.server = self.daemon = None
        self.cmd = Commands(tmp / "logs", time.monotonic() + 120)
        self.stopped = []
        self.windows, self.fields, self.load_hook = [], {}, None

    def client_argv(self, argv, cpus=None):
        return list(argv)

    def pinned(self, cpus, argv):
        return list(argv)

    def start(self, argv, name, env=None, cwd=None, stdout=None):
        return self.cmd.start(argv, name, env=env, cwd=cwd, stdout=stdout)

    def wait(self, proc, seconds):
        return self.cmd.wait(proc, seconds)

    def signal(self, proc, sig):
        if proc.poll() is None:
            proc.send_signal(sig)

    def stop_server(self, sig=SIGTERM, seconds=None):
        self.stopped.append((sig, seconds))
        self.signal(self.server.proc, sig)
        return self.wait(self.server.proc, seconds)

    def start_daemon(self, daemon, name):
        proc, log = self.start(daemon.argv, name)
        wait_for(lambda: stack_native.daemon_ready(daemon, log.read_text()) or proc.poll() is not None, 10)
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited ({proc.returncode})")
        return proc, log

    def framework_script(self, name):
        return str(HERE.parents[1] / "guest/agent" / name)

    def client_counters(self):
        return dict(rx_bytes=0, rx_packets=0, tx_bytes=0, tx_packets=0)

    def measure_results(self, **fields):
        self.results = dict(getattr(self, "results", {}), **fields)

    def record_measure_window(self, name, start, end):
        self.windows.append((name, start, end))

    def case_fields(self, **fields):
        self.fields.update(fields)


class ContextTest(Quiet):
    def context(self, **kwargs):
        directory = self.tmp / f"ctx-{len(list(self.tmp.iterdir()))}"
        directory.mkdir()
        ctx = FakeContext(directory, **kwargs)
        self.addCleanup(ctx.cmd.cleanup)
        return ctx

    def module(self):
        return type(self.plugin).state.__globals__


class HooksTest(ContextTest):
    def test_the_server_command_of_every_stack(self):
        """HAProxy's argv and environment on each stack's native configuration (launch/stacks):
        nbthread is the requested owner count, the stack's arguments follow '--'."""
        for variant in HOST.variants:
            if variant.name == H.STOCK:
                continue
            for owners in (1, 2):
                stack = variant.stack
                # every stack meets HAProxy's requirements (launch/stacks: configure() refuses one that does not)
                self.assertEqual(stack_native.unmet(stack, HOST.requirements), {})
                with self.subTest(stack=stack, owners=owners):
                    directory = self.tmp / f"native-{stack}-{owners}"
                    directory.mkdir()
                    passthru = dict(backendLibs=str(directory), custom_dpdk=str(directory))
                    (directory / "lib").mkdir()
                    (directory / "lib/librte_net_mlx5.so").write_text("")
                    native = stack_native.configure(stack, owners, directory, passthru, "enp0s3", HOST.ports[0],
                                                    HOST.requirements, mac="52:54:00:51:00:01")
                    ctx = self.context(stack=stack, owners=owners, native=native.to_json(),
                                       kind=stacks.case_kind(stack, owners))
                    st = self.plugin.state(ctx)
                    st.launches.append(self.module()["Launch"]("haproxy"))
                    st.config = self.plugin.write_config(ctx, owners)
                    server = self.plugin.server(ctx)
                    self.assertEqual(server.argv[:3], ["/nix/store/haproxy/bin/haproxy", "-f", str(st.config)])
                    self.assertEqual(server.argv[3:], ["--", *native.args] if native.args else [])
                    self.assertEqual(server.env["EVALSYNC_CLIENT_ID"], "haproxy")
                    self.assertIn(f"nbthread {owners}\n", st.config.read_text())
                    if stack == "vpp":
                        startup = Path(native.daemon.argv[-1]).read_text()
                        self.assertIn("tcp { closewait-time 1 finwait2-time 1 }", startup)
                    if stack == "mtcp":
                        # the framework runs it in the discovery namespace (ctx.server_argv)
                        self.assertEqual(native.namespace, stack_native.MTCP_NAMESPACE)

    def test_the_stock_server_command_and_its_launch_without_evalsync(self):
        """Upstream HAProxy: the Linux case's configuration of the same count, 'nbthread' its
        threads, no native arguments, no evalsync environment or manager."""
        for owners in (1, 2):
            with self.subTest(owners=owners):
                directory = self.tmp / f"native-stock-{owners}"
                directory.mkdir()
                native = stack_native.configure("linux", owners, directory, {}, "enp0s3", HOST.ports[0],
                                                HOST.requirements).to_json()
                configs = {}
                for variant in ("stock", "linux"):
                    ctx = self.context(owners=owners, native=dict(native, args=["--engine-option"]), variant=variant)
                    self.assertEqual(ctx.config["stock"], variant == "stock")
                    launch = self.plugin.new_launch(ctx, "haproxy", 1, 1)
                    st = self.plugin.state(ctx)
                    st.config = self.plugin.write_config(ctx, owners)
                    configs[variant] = st.config.read_text()
                    server = self.plugin.server(ctx)
                    if variant == "stock":
                        self.assertIsNone(launch.sync)
                        self.assertEqual(ctx.cmd.owned, [])
                        self.assertEqual(server.argv, ["/nix/store/haproxy/bin/haproxy", "-f", str(st.config)])
                        self.assertEqual(server.env, {})
                        self.assertEqual(launch.argv, server.argv)
                    else:
                        self.assertIsNotNone(launch.sync)
                        self.assertEqual(server.argv[3:], ["--", "--engine-option"])
                        self.assertEqual(server.env["EVALSYNC_CLIENT_ID"], "haproxy")
                self.assertEqual(configs["stock"], configs["linux"])
                self.assertIn(f"nbthread {owners}\n", configs["stock"])

    def test_the_peers_split_the_peer_cpus(self):
        ctx = self.context()
        self.assertEqual(self.plugin.peer_cpus(ctx), ([9, 10, 11], [12, 13, 14, 15]))

    def test_vf_counter_deltas(self):
        vf_delta = self.module()["vf_delta"]
        self.assertEqual(vf_delta(dict(rx_packets=1, tx_packets=2), dict(rx_packets=5, tx_packets=2)),
                         dict(rx_packets=4, tx_packets=0))
        with self.assertRaisesRegex(AssertionError, "VF counter reset"):
            vf_delta(dict(rx_packets=5), dict(rx_packets=1))

    def test_kernel_listeners_on_a_fake_proc(self):
        proc = self.tmp / "proc"
        (proc / "7/net").mkdir(parents=True)
        (proc / "7/fd").mkdir()
        rows = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"]
        for index, (port, state, inode) in enumerate(((8001, "0A", 11), (8080, "0A", 12), (8080, "01", 13),
                                                      (9999, "0A", 14), (8002, "0A", 15))):
            rows.append(f"   {index}: 0100007F:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 "
                        f"00000000     0        0 {inode} 1")
        (proc / "7/net/tcp").write_text("\n".join(rows) + "\n")
        for fd, inode in enumerate((11, 12, 13, 14)):
            os.symlink(f"socket:[{inode}]", proc / f"7/fd/{fd}")
        listeners = self.module()["kernel_listeners"](7, "127.0.0.1", [8001, 8002, 8080, 8081], proc)
        self.assertEqual(listeners, ["socket:[11]", "socket:[12]"])

    def test_a_check_beyond_its_budget_fails_and_an_interruption_is_raised(self):
        ctx = self.context()
        self.plugin.state(ctx)

        def slow(ctx, record):
            time.sleep(1.2)

        with patch.dict(ctx.config["checks"], {"release": 1}):
            self.plugin.phase(ctx, "release", slow)
        result = json.loads((ctx.out / "results/release.json").read_text())
        self.assertFalse(result["passed"])
        self.assertIn("beyond its 1 s budget", result["error"])

        def interrupted(ctx, record):
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            self.plugin.phase(ctx, "stop", interrupted)
        result = json.loads((ctx.out / "results/stop.json").read_text())
        self.assertTrue(result["interrupted"] and not result["passed"])

        def captured(ctx, record):
            # a capture's time is no check's
            ctx.haproxy.diagnostics.seconds += 5
            time.sleep(0.2)

        with patch.dict(ctx.config["checks"], {"restart-release": 1}):
            self.plugin.phase(ctx, "restart-release", captured)
        result = json.loads((ctx.out / "results/restart-release.json").read_text())
        self.assertTrue(result["passed"], result)
        self.assertEqual(result["diagnostics_seconds"], 5)

    def test_cases_after_an_exit_or_beyond_the_budget_fail_as_not_run(self):
        ctx = self.context()
        st = self.plugin.state(ctx)
        launch = SimpleNamespace(proc=SimpleNamespace(poll=lambda: None, returncode=None), log=self.tmp / "log")
        ran = []

        def run_case(ctx, launch, case, seconds, budget=None):
            ran.append((case["name"], seconds))
            if case["name"] == "tcp-client-reset":
                launch.proc = SimpleNamespace(poll=lambda: 1, returncode=1)
            return dict(name=case["name"], passed=True, run=True)

        with patch.object(self.plugin, "run_case", run_case):
            results = self.plugin.traffic(ctx, launch, ctx.config["cases"])
        self.assertEqual([name for name, _ in ran], [c["name"] for c in ctx.config["cases"][:5]])
        self.assertTrue(all(seconds == c["seconds"] for (_, seconds), c in zip(ran, ctx.config["cases"])))
        self.assertTrue(all(not r["run"] and "exited with status 1" in r["error"] for r in results[5:]))
        self.assertEqual(len(list((ctx.out / "results").glob("*.json"))), 20)
        # less left than a case's deadline: it runs with what is left; less than
        # MIN_CASE_SECONDS: it is not run, with the reason
        t = ctx.config["timings"]
        reserve = t["client_grace"] + t["case_overhead"] + t["case_tail"]
        for traffic, expected in ((reserve + 6.5, 6.5), (reserve + 4, None)):
            ran.clear()
            launch.proc = SimpleNamespace(poll=lambda: None, returncode=None)
            with patch.object(self.plugin, "run_case", run_case), \
                    patch.dict(ctx.config, timings=dict(t, traffic=traffic)):
                results = self.plugin.traffic(ctx, launch, ctx.config["cases"][5:])
            if expected:
                self.assertEqual(len(ran), 20)
                self.assertTrue(all(min(expected, c["seconds"]) - 0.3 <= seconds <= min(expected, c["seconds"])
                                    for (_, seconds), c in zip(ran, ctx.config["cases"][5:])), ran)
            else:
                self.assertEqual(ran, [])
                self.assertTrue(all("traffic budget of" in r["error"] for r in results))
        st.cases = results

    def test_the_lifecycle_runs_in_todays_order_after_stalled_cases(self):
        """Every case stalls to its deadline; the lifecycle still runs in today's order, on
        Caladan with the kthreads' signal check after the cases and before the stop
        (runtime_selftest.py GuestTests and GuestCommandTests at fd8ed93c); stock as Linux, without
        the owners' evidence."""
        for variant, stack in (("linux", "linux"), ("caladan", "caladan"), ("ntcp", "ntcp"), ("stock", "linux")):
            with self.subTest(variant=variant):
                ctx = self.context(stack=stack, variant=variant)
                st = self.plugin.state(ctx)
                order = []
                launch = self.module()["Launch"]("haproxy")
                launch.ready, launch.proc = dict(passed=True), SimpleNamespace(poll=lambda: None, pid=1)
                st.launches.append(launch)

                def check(name, value=True):
                    def function(ctx, record, *args):
                        order.append(name)
                        return value
                    return function

                def traffic(ctx, launch, cases):
                    order.append("traffic")
                    results = [dict(name=c["name"], passed=False, run=True, error="stalled to its deadline")
                               for c in cases]
                    for record in results:
                        self.plugin.save_result(ctx, record["name"], record)
                    return results

                def run_case(ctx, launch, case, seconds, budget=None):
                    order.append(case["name"])
                    record = dict(name=case["name"], passed=True, run=True)
                    self.plugin.save_result(ctx, record["name"], record)
                    return record

                with patch.object(self.plugin, "traffic", traffic), \
                        patch.object(self.plugin, "kthread_signals", check("kthread-signals")), \
                        patch.object(self.plugin, "stop_launch", check("stop")), \
                        patch.object(self.plugin, "release", check("release")), \
                        patch.object(self.plugin, "restart", check("restart", launch)), \
                        patch.object(self.plugin, "run_case", run_case), \
                        patch.object(self.plugin, "data_path", check("data-path")), \
                        patch.object(self.plugin, "first_launch_status", check("first-launch-status", "token")), \
                        patch.object(self.plugin, "restart_snapshot", check("restart-snapshot")), \
                        patch.object(self.plugin, "stop_upstream", check("upstream-stop")):
                    result = self.plugin.client(ctx)
                    self.assertEqual(self.plugin.stop(ctx), [])
                    problems = self.plugin.verdict(ctx, result)
                status = stack == "ntcp"
                self.assertEqual(order, ["traffic"] + (["kthread-signals"] if stack == "caladan" else [])
                                 + ["stop", "release"] + (["first-launch-status"] if status else [])
                                 + ["restart", "restart-exchange"] + (["restart-snapshot"] if status else [])
                                 + ["stop", "release", "data-path", "upstream-stop"])
                # every stalled case is a problem, the lifecycle checks that ran are not (the
                # checks before the traffic did not run here)
                stalled = [p for p in problems if "stalled to its deadline" in p]
                self.assertEqual(len(stalled), 24 if variant == "stock" else 25)
                self.assertEqual(any(p.startswith("owners-served:") for p in stalled), variant != "stock")
                self.assertEqual(sorted(p for p in problems if "stalled" not in p),
                                 sorted(f"{name}: no result" for name in ("ready", "upstream-start") + (
                                     ("worker-tls",) if stack == "caladan" else ())))

    def test_captures_are_not_counted_in_a_check(self):
        ctx = self.context()
        st = self.plugin.state(ctx)
        clock = [0.0]
        budget = ctx.config["checks"]["stop"]

        def stuck(over):
            def function(ctx, record):
                # the check's own work at its budget (and <over> more), and a capture
                clock[0] += budget + over + H.CAPTURE_SECONDS
                st.diagnostics.seconds += H.CAPTURE_SECONDS
            return function

        with patch.dict(self.module(), time=SimpleNamespace(monotonic=lambda: clock[0])):
            self.plugin.phase(ctx, "stop", stuck(0))
            self.plugin.phase(ctx, "restart-stop", stuck(1))
        stop = json.loads((ctx.out / "results/stop.json").read_text())
        self.assertEqual((stop["passed"], stop["diagnostics_seconds"]), (True, H.CAPTURE_SECONDS))
        again = json.loads((ctx.out / "results/restart-stop.json").read_text())
        self.assertFalse(again["passed"])
        self.assertRegex(again["error"], rf"^took {budget + 1}(\.0)? s besides {H.CAPTURE_SECONDS}(\.0)? s of "
                                         rf"diagnostics, beyond its {budget} s budget$")

    def test_the_stop_rule_and_evalsync_end(self):
        for owners, first in ((1, SIGTERM), (2, SIGINT)):
            with self.subTest(owners=owners):
                ctx = self.context(owners=owners)
                st = self.plugin.state(ctx)
                proc, log = ctx.start([sys.executable, "-c", "import signal, sys, time\n"
                                       "signal.signal(signal.SIGINT, lambda *_: sys.exit(0))\n"
                                       "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\ntime.sleep(30)"],
                                      "haproxy")
                time.sleep(0.3)
                ctx.server = SimpleNamespace(proc=proc, log=log)
                launch = SimpleNamespace(name="haproxy", proc=proc, log=log, state_path=ctx.work / "s.json")
                launch.sync, _ = ctx.start([sys.executable, "-c", "pass"], "sync")
                launch.sync_state = lambda: dict(done=True, measurement_done=True, ended=True)
                st.launches.append(launch)
                record = {}
                sigs = (SIGTERM, SIGINT) if owners == 1 else (SIGINT, SIGTERM)
                self.plugin.stop_launch(ctx, record, launch, sigs[0])
                self.assertEqual((record["signal"], record["exit_status"]), (first.name, 0))
                self.assertEqual(ctx.stopped, [(first, ctx.config["timings"]["stop"])])
                launch.sync, _ = ctx.start([sys.executable, "-c", "pass"], "sync")
                launch.sync_state = lambda: dict(done=False, measurement_done=True)
                proc, log = ctx.start([sys.executable, "-c", "import time; time.sleep(30)"], "haproxy")
                ctx.server = SimpleNamespace(proc=proc, log=log)
                launch.proc, launch.log = proc, log
                with self.assertRaisesRegex(AssertionError, "evalsync DONE missing|exit status"):
                    self.plugin.stop_launch(ctx, {}, launch, SIGTERM)

    def stock_launch(self, ctx, listening, threads, exit_status=None):
        """A launch of a fake upstream HAProxy: <threads> threads in all, then kernel listeners on the
        first <listening> frontends (no probe sees all of them with fewer threads); with <exit_status>
        it exits instead."""
        frontends, _ = free_ports()
        ctx.config["frontends"] = frontends
        ports = sorted(frontends.values())[:listening]
        script = ("import socket, sys, threading, time\n"
                  + (f"sys.exit({exit_status})\n" if exit_status is not None else "")
                  + f"for _ in range({threads - 1}):\n"
                  "    threading.Thread(target=time.sleep, args=(60,), daemon=True).start()\n"
                  f"held = []\nfor port in {ports}:\n"
                  "    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                  "    s.bind(('127.0.0.1', port)); s.listen(); held.append(s)\n"
                  "print('started', flush=True)\ntime.sleep(60)\n")
        st = self.plugin.state(ctx)
        launch = self.plugin.new_launch(ctx, "haproxy", 1, 1)
        st.config = self.plugin.write_config(ctx, ctx.case["owners"])
        launch.argv = [sys.executable, "-c", script]
        launch.proc, launch.log = ctx.start(launch.argv, "haproxy")
        launch.started = time.monotonic()
        return launch

    def stock_ready(self, ctx, launch, seconds=10):
        end = time.monotonic() + seconds
        while True:
            record = self.plugin.check_ready(ctx, launch)
            if record is not None or time.monotonic() >= end:
                return record
            time.sleep(0.05)

    def test_stock_readiness_is_a_listener_per_frontend_and_nbthread_threads(self):
        for owners in (1, 2):
            with self.subTest(owners=owners):
                ctx = self.context(owners=owners, variant="stock")
                launch = self.stock_launch(ctx, 4, owners)
                record = self.stock_ready(ctx, launch)
                self.assertTrue(record["passed"], record)
                self.assertEqual((record["threads"], len(record["kernel_listeners"])), (owners, 4))
                self.assertNotIn("evalsync", record)
                self.assertIsNone(launch.proc.poll())
        # one thread more than 'nbthread', once it listens on every frontend
        ctx = self.context(owners=2, variant="stock")
        record = self.stock_ready(ctx, self.stock_launch(ctx, 4, 3))
        self.assertFalse(record["passed"])
        self.assertIn("3 threads for 'nbthread 2'", record["error"])
        # an exit before readiness
        ctx = self.context(variant="stock")
        record = self.stock_ready(ctx, self.stock_launch(ctx, 4, 1, exit_status=3))
        self.assertFalse(record["passed"])
        self.assertIn("HAProxy exited with status 3 before readiness", record["error"])
        # still starting, then beyond the readiness wait: killed
        for listening, threads in ((3, 2), (4, 1)):
            with self.subTest(listening=listening, threads=threads):
                ctx = self.context(owners=2, variant="stock")
                launch = self.stock_launch(ctx, listening, threads)
                wait_for(lambda: "started" in launch.log.read_text())
                self.assertIsNone(self.plugin.check_ready(ctx, launch))
                launch.started -= 1
                with patch.dict(ctx.config["timings"], ready=0.5):
                    record = self.plugin.check_ready(ctx, launch)
                self.assertFalse(record["passed"])
                self.assertIn("no kernel listener on every frontend with 2 threads within 0.5 s "
                              f"({listening} listeners of 4, {threads} threads)", record["error"])
                self.assertIsNotNone(launch.proc.poll())

    def test_the_stock_stop_is_upstreams_end_by_the_signal(self):
        """Upstream HAProxy handles neither SIGTERM nor SIGINT: the stop rule's signal ends it,
        with no evalsync to end; an exit of its own instead fails the stop."""
        default = ("import signal, time\nsignal.signal(signal.SIGINT, signal.SIG_DFL)\n"
                   "print('started', flush=True)\ntime.sleep(30)\n")
        handled = ("import signal, sys, time\nsignal.signal(signal.SIGINT, lambda *_: sys.exit(0))\n"
                   "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\nprint('started', flush=True)\n"
                   "time.sleep(30)\n")
        for owners, sig in ((1, SIGTERM), (2, SIGINT)):
            for script, passed in ((default, True), (handled, False)):
                with self.subTest(owners=owners, signal=sig.name, passed=passed):
                    ctx = self.context(owners=owners, variant="stock")
                    launch = self.plugin.new_launch(ctx, "haproxy", 1, 1)
                    launch.proc, launch.log = ctx.start([sys.executable, "-c", script], "haproxy")
                    wait_for(lambda: "started" in launch.log.read_text())
                    ctx.server = SimpleNamespace(proc=launch.proc, log=launch.log)
                    record = {}
                    if passed:
                        self.plugin.stop_launch(ctx, record, launch, sig)
                    else:
                        with self.assertRaisesRegex(AssertionError, f"exit status 0 after {sig.name}, not its "
                                                                    f"end by {sig.name}"):
                            self.plugin.stop_launch(ctx, record, launch, sig)
                    self.assertEqual((record["signal"], record["exit_status"]), (sig.name, -sig if passed else 0))
                    self.assertNotIn("evalsync", record)
                    self.assertEqual(ctx.stopped, [(sig, ctx.config["timings"]["stop"])])

    def test_the_release_rebinds_linux_frontends(self):
        ctx = self.context()
        frontends, _ = free_ports()
        ctx.config["frontends"] = frontends
        proc, _ = ctx.start([sys.executable, "-c", "pass"], "haproxy")
        proc.wait()
        record = {}
        self.plugin.release(ctx, record, SimpleNamespace(proc=proc))
        self.assertTrue(record["kernel_ports_released"])
        holder = socket.socket()
        self.addCleanup(holder.close)
        holder.bind(("127.0.0.1", frontends["http"]))
        holder.listen()
        with self.assertRaises(OSError):
            self.plugin.release(ctx, {}, SimpleNamespace(proc=proc))
        ctx.case["stack"] = "vpp"
        record = {}
        self.plugin.release(ctx, record, SimpleNamespace(proc=proc))
        self.assertEqual(record["engine_release"], "checked by the restart")



class StatusFileTest(ContextTest):
    """A stack's status file around HAProxy's restart (ntcp's shim, launch/stacks native): the
    first launch judged on the case phase's snapshot before the restart, the request withdrawn,
    then asked of the restarted owners again."""

    def ntcp(self, lcores=stack_native.NTCP_LCORES, autocorking=stack_native.NTCP_AUTOCORKING):
        status = self.tmp / f"ntcp-status-{len(list(self.tmp.iterdir()))}.json"
        ctx = self.context(stack="ntcp", owners=2, native=dict(env={}, args=[], status=str(status), lcores=lcores,
                                                                             autocorking=autocorking))
        return ctx, status

    def test_the_first_launch_is_judged_on_the_case_phases_snapshot(self):
        from selftest.test_stacks import TOKEN, finished, ntcp_status
        ctx, path = self.ntcp()
        path.write_text(json.dumps(ntcp_status(finished(), finished())))
        stack_native.request_snapshot(ctx.native, TOKEN)
        record = {}
        self.assertEqual(self.plugin.first_launch_status(ctx, record), TOKEN)
        self.assertEqual((record["token"], record["deviations"]), (TOKEN, []))
        self.assertEqual(json.loads((ctx.out / "status-haproxy.json").read_text())["owners"], 2)
        # withdrawn: the restarted owners do not answer it as they start
        self.assertIsNone(stack_native.requested_snapshot(ctx.native))
        # a dropped handoff of the measured launch fails it, as the case phase would
        path.write_text(json.dumps(ntcp_status(finished(handoffs_dropped=3), finished())))
        stack_native.request_snapshot(ctx.native, TOKEN)
        with self.assertRaisesRegex(AssertionError, "ntcp owner 0: handoffs_dropped = 3"):
            self.plugin.first_launch_status(ctx, {})
        self.assertIsNone(stack_native.requested_snapshot(ctx.native))
        with self.assertRaisesRegex(AssertionError, "asked the first launch for no counter snapshot"):
            self.plugin.first_launch_status(ctx, {})
        path.unlink()
        with self.assertRaisesRegex(AssertionError, "the first launch wrote no status"):
            self.plugin.first_launch_status(ctx, {})

    def test_the_first_launch_is_judged_on_the_configurations_autocorking(self):
        from selftest.test_stacks import TOKEN, finished, ntcp_status
        uncorked = ntcp_status(finished(), finished())
        uncorked["autocorking"] = False
        # the no-autocork diagnostic's status passes the first launch's check
        ctx, path = self.ntcp(autocorking=False)
        path.write_text(json.dumps(uncorked))
        stack_native.request_snapshot(ctx.native, TOKEN)
        self.assertEqual(self.plugin.first_launch_status(ctx, {}), TOKEN)
        # and fails it where the configuration named the default
        ctx, path = self.ntcp()
        path.write_text(json.dumps(uncorked))
        stack_native.request_snapshot(ctx.native, TOKEN)
        with self.assertRaisesRegex(AssertionError, "ntcp's status names autocorking False, the configuration True"):
            self.plugin.first_launch_status(ctx, {})

    def test_the_first_launch_is_judged_on_the_configurations_eal_lcores(self):
        from selftest.test_stacks import TOKEN, finished, ntcp_status
        owners = ntcp_status(finished(), finished())
        owners["lcores"] = stack_native.NTCP_OWNER_LCORES
        # an EAL lcore per owner, as configured, passes the first launch's check
        ctx, path = self.ntcp(lcores=stack_native.NTCP_OWNER_LCORES)
        path.write_text(json.dumps(owners))
        stack_native.request_snapshot(ctx.native, TOKEN)
        self.assertEqual(self.plugin.first_launch_status(ctx, {}), TOKEN)
        # and fails it where the configuration named the default
        ctx, path = self.ntcp()
        path.write_text(json.dumps(owners))
        stack_native.request_snapshot(ctx.native, TOKEN)
        with self.assertRaisesRegex(AssertionError, "ntcp's status names EAL lcores 'owners', the configuration "
                                                    "'main'"):
            self.plugin.first_launch_status(ctx, {})

    def test_the_restarted_owners_are_asked_again(self):
        from selftest.test_stacks import TOKEN, finished, ntcp_status
        ctx, path = self.ntcp()
        path.write_text(json.dumps(ntcp_status(dict(state="running"), dict(state="running"))))

        def owners():
            # the restarted owners answer the request once it is there
            wait_for(lambda: stack_native.requested_snapshot(ctx.native) == TOKEN)
            # renamed over it whole, as ntcp's shim does: restart_snapshot() is polling the file
            temporary = path.with_name(path.name + ".tmp")
            temporary.write_text(json.dumps(ntcp_status(finished(), finished())))
            os.replace(temporary, path)

        answering = threading.Thread(target=owners)
        answering.start()
        record = {}
        self.plugin.restart_snapshot(ctx, record, TOKEN)
        answering.join()
        self.assertEqual((record["token"], record["unanswered"]), (TOKEN, []))
        with patch.object(stack_native, "NTCP_SNAPSHOT_SECONDS", 0.2):
            path.write_text(json.dumps(ntcp_status(finished(), finished(token="older"))))
            with self.assertRaisesRegex(AssertionError, r"restarted owners \[1\] did not answer"):
                self.plugin.restart_snapshot(ctx, {}, TOKEN)
        with self.assertRaisesRegex(RuntimeError, "first-launch-status failed"):
            self.plugin.restart_snapshot(ctx, {}, None)

    def test_the_checks_record_their_results_and_fail_the_case(self):
        from selftest.test_stacks import TOKEN, finished, ntcp_status
        ctx, path = self.ntcp()
        path.write_text(json.dumps(ntcp_status(finished(), dict(state="running"))))
        stack_native.request_snapshot(ctx.native, TOKEN)
        self.assertIsNone(self.plugin.phase(ctx, "first-launch-status", self.plugin.first_launch_status))
        result = json.loads((ctx.out / "results/first-launch-status.json").read_text())
        self.assertFalse(result["passed"])
        self.assertIn("ntcp owner 1 did not finish (running): no counters", result["error"])


# A fake h2o: --version, or `-c CONF`: HTTP/1.1 keep-alive static files of CONF's file.dir on its
# host:port, its accepted connections in H2O_MUX_STATS (rewritten on each, every 0.1 s and at exit),
# h2o's ready line, a clean exit on SIGTERM. FAKE_H2O_EXIT: exit with that status at once.
FAKE_H2O = """import http.server, json, os, re, signal, sys, threading
if sys.argv[1:] == ["--version"]:
    print("h2o version 2.3.0-fake")
    sys.exit(0)
if os.environ.get("FAKE_H2O_EXIT"):
    print("fake h2o fails", file=sys.stderr)
    sys.exit(int(os.environ["FAKE_H2O_EXIT"]))
conf = open(sys.argv[sys.argv.index("-c") + 1]).read()
host, port = re.search(r"host: (\\S+)", conf).group(1), int(re.search(r"port: (\\d+)", conf).group(1))
docs, threads = re.search(r"file.dir: (\\S+)", conf).group(1), int(re.search(r"num-threads: (\\d+)", conf).group(1))
accepted = [0] * threads
stats = os.environ["H2O_MUX_STATS"]

lock = threading.Lock()

def write():
    with lock:
        with open(stats + ".tmp", "w") as f:
            f.write(json.dumps({"owners": [{"accepted": n} for n in accepted]}))
        os.replace(stats + ".tmp", stats)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = open(os.path.join(docs, self.path.lstrip("/")), "rb").read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def get_request(self):
        request = super().get_request()
        accepted[sum(accepted) % threads] += 1
        write()
        return request

server = Server((host, port), Handler)
stop = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: stop.set())
threading.Thread(target=server.serve_forever, daemon=True).start()
write()
print(f"h2o server (pid:{os.getpid()}) is ready to serve requests with {threads} threads", file=sys.stderr, flush=True)
while not stop.wait(0.1):
    write()
server.shutdown()
write()
"""
# A fake Xylem: one keep-alive GET of the profile's path at its target, then a clean run whose
# throughput is FAKE_XYLEM_RATES[<experiment name's first word>:<path>] (a JSON file; a missing
# key fails the run's requests).
FAKE_XYLEM = """import http.client, json, os, sys
sys.path.insert(0, {tests!r})
from selftest import profile_toml
profile = profile_toml.loads(open(sys.argv[2]).read())
group = profile["traffic_groups"][0]
config = group["protocol_config"]
host, port = group["target"].rsplit(":", 1)
connection = http.client.HTTPConnection(host, int(port), timeout=5)
connection.request("GET", config["path"], headers={{"Host": config["host"]}})
assert connection.getresponse().read() is not None
connection.close()
key = profile["experiment"]["name"].split("-")[0] + ":" + config["path"]
rate = json.load(open(os.environ["FAKE_XYLEM_RATES"])).get(key)
with open(os.environ["FAKE_XYLEM_RATES"] + ".runs", "a") as runs:
    runs.write(json.dumps(dict(key=key, target=group["target"], threads=group["threads"],
                               connections=group["connections_per_thread"])) + "\\n")
result = {{"experiment": {{"actual_load_loop_start_unix_us": 1700000000123456,
                         "actual_load_loop_end_unix_us": 1700000030123456}},
          "verdict": "pass", "validity": [], "thresholds": [],
          "global": {{"throughput_rps": float(rate or 1),
                     "latency": {{"p50_us": 1, "p99_us": 2, "p999_us": 3, "mean_us": 2}},
                     "send_lag": {{"sample_count": 10, "mean_us": 3.0, "p99_us": 9.0, "max_us": 12.0,
                                  "late_threshold_us": 100.0}},
                     "requests": {{"sent": 10, "completed": 10, "errors": 0, "timed_out": 0,
                                  "failed": 0 if rate else 10, "late_sends": 0, "unsent": 0,
                                  "unsent_capped": False}}}},
          "traffic_groups": [{{"name": group["name"],
                              "dispatch": group["traffic_policy"].get("dispatch", "connection")}}],
          "worker_threads": [{{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                               "window_run_ns": 0, "window_wait_ns": 0}}
                             for g in profile["traffic_groups"] for t in g["threads"]]}}
open(profile["output"]["file"], "w").write(json.dumps(result))
"""
BUILD = dict(requested="release", layers=dict(app=dict(build_type="release", opt="-O3", debug=False,
                                                       source="CMAKE_BUILD_TYPE=Release", checked=True)))


def measure_root(directory, build=BUILD):
    """A guest root (fake_root) with the measurement's upstream: a fake h2o, the h2o plugin's documents
    and its upstream.json; and a load root with a fake Xylem. Returns (guest root, load root)."""
    directory = Path(directory)
    root = Path(fake_root(directory / "guest"))
    h2o_documents.write(directory / "documents")
    h2o = directory / "h2o/bin/h2o"
    h2o.parent.mkdir(parents=True)
    h2o.write_text(f"#!{sys.executable}\n" + FAKE_H2O)
    h2o.chmod(0o755)
    (root / "share/stackbench-plugin").mkdir(parents=True)
    (root / "share/stackbench-plugin/upstream.json").write_text(json.dumps(dict(
        executable=str(h2o), path=str(h2o.parent.parent), package="h2o-linux-0.0.1", build=build,
        docs=str(directory / "documents/docs"), manifest=str(directory / "documents/documents.json"))))
    xylem = directory / "load/bin/xylem"
    xylem.parent.mkdir(parents=True)
    xylem.write_text(f"#!{sys.executable}\n" + FAKE_XYLEM.format(tests=str(HERE.parents[1])))
    xylem.chmod(0o755)
    return str(root), str(xylem.parent.parent)


class MeasureTest(ContextTest):
    """measure() with a fake h2o (real HTTP on loopback), a fake Xylem (one real GET per run) through
    the real load check, calibration and load.Sweep; HAProxy's load frontend stood in for by h2o's
    own port (no HAProxy)."""

    def measured(self, stack="linux", owners=2, rates=None, build=BUILD, env=None):
        directory = self.tmp / f"measure-{len(list(self.tmp.iterdir()))}"
        guest, load_root = measure_root(directory, build)
        ctx = self.context(stack=stack, owners=owners, roots=dict(guest=guest, load=load_root))
        host_case = replace(CASES[f"{stack}-1"], owners=owners, name=f"{stack}-{owners}", measure=True)
        ctx.case.update(measure=True, build=BUILD)
        ctx.config = HOST.guest_config(host_case, {})
        ctx.config["frontends"], ctx.config["upstreams"] = free_ports()
        ctx.config["load"]["upstream"]["port"] = free_ports()[0]["tcp"]
        # h2o's own port stands in for HAProxy's load frontend
        ctx.config["load"]["frontend"] = ctx.config["load"]["upstream"]["port"]
        ctx.budget = HOST.budget(host_case)
        self.rates = directory / "rates.json"
        self.rates.write_text(json.dumps(rates if rates is not None else {
            "h2o:/b64.bin": 1000, "h2o:/b16384.bin": 1000, "haproxy:/b64.bin": 500, "haproxy:/b16384.bin": 800}))
        environment = patch.dict(os.environ, dict(FAKE_XYLEM_RATES=str(self.rates), **(env or {})))
        environment.start()
        self.addCleanup(environment.stop)
        # the commands' CPUs, as client_argv() was asked for them
        self.pinned = []
        ctx.client_argv = lambda argv, cpus=None: self.pinned.append((list(argv), cpus)) or list(argv)
        return ctx

    def runs(self):
        return [json.loads(line) for line in (self.rates.parent / "rates.json.runs").read_text().splitlines()]

    def test_h2o_on_the_peer_cpus_after_xylems_load_threads(self):
        ctx = self.measured()
        self.assertEqual(self.plugin.peer_cpus(ctx), ([9, 10, 11], [12, 13, 14, 15]))
        # Xylem's load threads on the first 4 peer CPUs only (host.py LOAD_THREADS), h2o on the rest
        self.assertEqual(self.plugin.load_cpus(ctx), [9, 10, 11, 12])
        self.assertEqual(self.plugin.upstream_cpus(ctx), [13, 14, 15])
        record = {}
        self.plugin.start_h2o(ctx, record)
        self.addCleanup(self.plugin.stop_h2o, ctx, {})
        upstream = json.loads((Path(ctx.paths["roots"]["guest"]) / "share/stackbench-plugin/upstream.json")
                              .read_text())
        conf = ctx.work / "upstream-h2o.conf"
        self.assertEqual(self.pinned, [([upstream["executable"], "--version"], [13, 14, 15]),
                                       ([upstream["executable"], "-c", str(conf)], [13, 14, 15])])
        port = ctx.config["load"]["upstream"]["port"]
        text = conf.read_text()
        for line in ("num-threads: 3\n", "tcp-reuseport: ON\n", "http1-upgrade-to-http2: OFF\n",
                     "  host: 127.0.0.1\n", f"  port: {port}\n", f"        file.dir: {upstream['docs']}\n"):
            self.assertIn(line, text)
        self.assertEqual(text.startswith("user: root\n"), os.geteuid() == 0)
        self.assertEqual({k: record[k] for k in ("version", "cpus", "threads", "port", "build", "package")},
                         dict(version="h2o version 2.3.0-fake", cpus=[13, 14, 15], threads=3, port=port, build=BUILD,
                              package="h2o-linux-0.0.1"))
        self.assertEqual(self.plugin.h2o_accepted(ctx), [0, 0, 0])
        # HAProxy's load backend is h2o on the peer address
        self.assertIn(f"backend load\n    mode http\n    server h2o 127.0.0.1:{port}\n",
                      self.plugin.write_config(ctx, 2).read_text())

    def test_the_calibration_then_the_sweep_and_an_upstream_bound_workload(self):
        ctx = self.measured()
        self.assertEqual(self.plugin.measure(ctx), [])
        upstream, deviations = ctx.fields["upstream"], ctx.fields["deviations"]
        port = ctx.config["load"]["upstream"]["port"]
        target = f"127.0.0.1:{port}"
        for name in ("small", "16k"):
            calibration = upstream["calibration"][name]
            self.assertEqual({k: calibration[k] for k in ("target", "concurrency", "threads", "connections",
                                                          "throughput_rps", "p99_us", "verdict")},
                             dict(target=target, concurrency=128, threads=[9, 10, 11, 12], connections=128,
                                  throughput_rps=1000.0, p99_us=2, verdict="pass"))
            self.assertEqual(calibration["window"], f"calibration-{name}-window")
        # the calibration first, straight at h2o, then the sweep: 4 load threads x 32 connections each
        runs = self.runs()
        self.assertEqual([run["key"] for run in runs[:4]], ["h2o:/b64.bin"] * 2 + ["h2o:/b16384.bin"] * 2)
        self.assertEqual({(run["target"], tuple(run["threads"]), run["connections"]) for run in runs[:4]},
                         {(target, (9, 10, 11, 12), 32)})
        self.assertEqual({run["key"] for run in runs[4:]}, {"haproxy:/b64.bin", "haproxy:/b16384.bin"})
        # not measure windows: only the sweep's
        self.assertFalse(any(name.startswith("calibration") for name, _, _ in ctx.windows))
        self.assertEqual(upstream["haproxy_peaks"]["16k"]["throughput_rps"], 800.0)
        self.assertEqual(deviations, [dict(kind="upstream_bound", workload="16k", haproxy_peak_rps=800.0,
                                           haproxy_peak_concurrency=1, calibration_rps=1000.0, ratio=0.8,
                                           bound=0.7)])
        self.assertEqual(upstream["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertEqual((ctx.results["upstream"], ctx.results["upstream_deviations"]), (upstream, deviations))
        # every run opened one connection: the sweep's 20, the load check's one before the calibration's 4
        self.assertEqual(sum(upstream["accepted_before_sweep"]), 1 + 4)
        self.assertEqual(upstream["accepted_in_sweep"], len(runs) - 4)
        self.assertTrue(self.plugin.state(ctx).summary["load_check"]["passed"])
        self.assertEqual([r["path"] for r in self.plugin.state(ctx).summary["load_check"]["result"]["responses"]],
                         ["/b64.bin", "/b16384.bin"])
        self.assertIsNone(self.plugin.state(ctx).h2o)

    def test_a_failed_calibration_stops_before_the_sweep(self):
        ctx = self.measured(rates={"h2o:/b64.bin": 1000})
        problems = self.plugin.measure(ctx)
        self.assertEqual(len(problems), 1)
        self.assertRegex(problems[0], r"^calibration of 16k: AssertionError: calibration-16k-warmup: .*failed 10")
        self.assertEqual([run["key"] for run in self.runs()], ["h2o:/b64.bin"] * 2 + ["h2o:/b16384.bin"])
        self.assertEqual(ctx.fields["upstream"]["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertEqual((ctx.fields["deviations"], ctx.windows), ([], []))

    def test_h2o_that_does_not_start_stops_the_measurement(self):
        ctx = self.measured(env=dict(FAKE_H2O_EXIT="3"))
        problems = self.plugin.measure(ctx)
        self.assertEqual(len(problems), 1)
        self.assertRegex(problems[0], r"^load upstream: RuntimeError: h2o exited with status 3: .*fake h2o fails")
        self.assertNotIn("load_check", self.plugin.state(ctx).summary)
        self.assertFalse((self.rates.parent / "rates.json.runs").exists())

    def test_h2o_of_another_build_type_is_refused(self):
        other = dict(BUILD, requested="relwithdebinfo")
        ctx = self.measured(build=other)
        problems = self.plugin.measure(ctx)
        self.assertEqual(problems, ["load upstream: RuntimeError: h2o was built relwithdebinfo, the case release"])
        self.assertEqual(self.pinned, [])

    def test_a_failing_load_check_stops_before_any_calibration(self):
        ctx = self.measured()
        ctx.config["load"]["frontend"] = free_ports()[0]["tcp"]
        problems = self.plugin.measure(ctx)
        self.assertEqual(len(problems), 1)
        self.assertRegex(problems[0], r"^load check: AssertionError: .*(ConnectionRefusedError|refused)")
        self.assertFalse((self.rates.parent / "rates.json.runs").exists())
        self.assertEqual(ctx.fields["upstream"]["stop"], dict(signal="SIGTERM", exit_status=0))

    def test_the_launch_waits_for_the_measurement(self):
        ctx = self.measured()
        started = []
        with patch.object(self.plugin, "start_sync", lambda ctx, launch, measuring, end: started.append(end)), \
                patch.object(self.plugin, "start_upstream", lambda ctx, record: True):
            self.plugin.prepare(ctx)
        t = ctx.config["timings"]
        self.assertEqual(started, [ctx.budget.client + ctx.budget.measure + ctx.budget.stop + t["evalsync_end"]])
        self.assertEqual(self.plugin.frontend_ports(ctx), sorted(ctx.config["frontends"].values())
                         + [ctx.config["load"]["frontend"]])
        self.assertEqual(self.plugin.frontend_ports(self.context()), sorted(H.FRONTENDS.values()))
        self.assertNotIn("frontend load", self.plugin.write_config(self.context(), 2).read_text())


class UpstreamBoundTest(Quiet):
    def point(self, throughput, valid=True, window="w"):
        return dict(throughput_rps=throughput, valid=valid, window=window)

    def test_the_peak_is_the_best_median_of_valid_repetitions(self):
        module = type(self.plugin).state.__globals__
        repetitions = {
            ("small", "closed-loop", 8, None): [self.point(100), self.point(300), self.point(900, valid=False)],
            ("small", "closed-loop", 32, None): [self.point(250), self.point(260)],
            ("small", "poisson", 64, "case-peak"): [self.point(5000)],
            ("16k", "closed-loop", 1, None): [self.point(70, valid=False)]}
        peaks = module["closed_loop_peaks"](repetitions)
        self.assertEqual(peaks, dict(small=dict(throughput_rps=255.0, concurrency=32, windows=["w", "w"])))

    def test_a_peak_at_the_bound_deviates_one_below_does_not(self):
        bound = type(self.plugin).state.__globals__["upstream_bound"]
        peaks = dict(small=dict(throughput_rps=700.0, concurrency=128), big=dict(throughput_rps=699.0, concurrency=8),
                     other=dict(throughput_rps=10.0, concurrency=1))
        calibration = dict(small=dict(throughput_rps=1000.0), big=dict(throughput_rps=1000.0),
                           other=dict(error="no calibration"))
        self.assertEqual(bound(peaks, calibration, 0.7),
                         [dict(kind="upstream_bound", workload="small", haproxy_peak_rps=700.0,
                               haproxy_peak_concurrency=128, calibration_rps=1000.0, ratio=0.7, bound=0.7)])


class LoadCheckTest(Quiet):
    """haproxy_peer's load check against h2o's documents served on loopback, standing in for HAProxy."""

    def serve(self, docs):
        directory = str(docs)

        class Handler(http.server.SimpleHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=directory, **kwargs)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def check(self, port, paths, manifest, haproxy="127.0.0.1"):
        output = self.tmp / "check.json"
        args = argparse.Namespace(address="127.0.0.1", haproxy_address=haproxy, port=port, manifest=str(manifest),
                                  paths=paths, seconds=5, output=output)
        return peer.load_check_main(args), json.loads(output.read_text())

    def test_the_documents_bytes_against_the_manifest(self):
        h2o_documents.write(self.tmp / "workload")
        manifest = self.tmp / "workload/documents.json"
        port = self.serve(self.tmp / "workload/docs")
        code, result = self.check(port, "/b64.bin,/b16384.bin", manifest)
        self.assertEqual((code, result["passed"]), (0, True), result)
        self.assertEqual([(r["path"], r["bytes"]) for r in result["responses"]], [("/b64.bin", 64),
                                                                                    ("/b16384.bin", 16384)])
        # another document's bytes
        (self.tmp / "workload/docs/b64.bin").write_bytes(b"x" * 64)
        code, result = self.check(port, "/b64.bin", manifest)
        self.assertEqual(code, 1)
        self.assertIn("/b64.bin: 64 bytes of SHA-256", result["error"])
        # not a document of the manifest; nothing listening at HAProxy's address
        code, result = self.check(port, "/b65.bin", manifest)
        self.assertIn("load documents ['/b65.bin'] not in", result["error"])
        code, result = self.check(port, "/b16384.bin", manifest, haproxy="127.0.0.2")
        self.assertEqual(code, 1)
        self.assertIn("ConnectionRefusedError", result["error"])


class TrafficBudgetTest(ContextTest):
    """traffic() on a fake clock with fake cases (and fake captures between them), moved from
    runtime_selftest.py BudgetTests: a case stalled to its deadline, even one that also
    overran, never shortens a later one; captures between cases take no case's time; with
    less time than planned, cases run shortened or not at all, within the budget."""

    def traffic(self, run_case, clock, after_case=None, traffic=None):
        ctx = self.context()
        self.plugin.state(ctx)
        launch = SimpleNamespace(proc=SimpleNamespace(poll=lambda: None, returncode=None), log=self.tmp / "log")
        timings = dict(ctx.config["timings"], **({} if traffic is None else dict(traffic=traffic)))
        with patch.dict(self.module(), time=SimpleNamespace(monotonic=lambda: clock[0])), \
                patch.object(self.plugin, "run_case", run_case), \
                patch.object(self.plugin, "after_case", after_case or (lambda ctx, record: 0.0)), \
                patch.dict(ctx.config, timings=timings):
            return self.plugin.traffic(ctx, launch, ctx.config["cases"])

    def simulate(self, overrun_at=None, stall=True):
        """Every case takes its whole slot (stalled to its deadline) or 0.2 s, and the case
        <overrun_at> also its worst overrun. Returns (results, the deadlines given, the
        phase's duration)."""
        clock, given = [1000.0], []

        def run_case(ctx, launch, case, seconds, budget=None):
            given.append(seconds)
            clock[0] += H.case_slot(seconds) if stall else 0.2
            if case["name"] == overrun_at:
                clock[0] += H.CASE_TAIL
            return dict(name=case["name"], passed=False, run=True, seconds=seconds)

        results = self.traffic(run_case, clock)
        return results, given, clock[0] - 1000.0

    def test_a_stalled_case_never_shortens_a_later_one(self):
        planned = [seconds for _, _, seconds in H.CASES]
        for overrun_at in [None] + [name for name, _, _ in H.CASES]:
            with self.subTest(overrun_at=overrun_at):
                results, given, elapsed = self.simulate(overrun_at)
                # every case ran, each with its own full deadline
                self.assertTrue(all(r["run"] for r in results))
                self.assertEqual(given, planned)
                self.assertLessEqual(elapsed, H.TRAFFIC_SECONDS)
        results, given, elapsed = self.simulate(stall=False)
        self.assertEqual(given, planned)

    def test_captures_between_cases_never_shorten_a_later_case(self):
        """Every case stalls to its deadline, one overruns, and the TAS daemon's two captures
        (fake, at their bound) come between cases."""
        planned = [seconds for _, _, seconds in H.CASES]
        names = [name for name, _, _ in H.CASES]
        clock, given = [1000.0], []

        def run_case(ctx, launch, case, seconds, budget=None):
            given.append(seconds)
            clock[0] += H.case_slot(seconds) + (H.CASE_TAIL if case["name"] == names[5] else 0)
            return dict(name=case["name"], passed=False, run=True, seconds=seconds)

        def after_case(ctx, record):
            if record["name"] in (names[0], names[-2]):
                clock[0] += H.CAPTURE_SECONDS
                return H.CAPTURE_SECONDS
            return 0.0

        results = self.traffic(run_case, clock, after_case)
        self.assertTrue(all(r["run"] for r in results))
        self.assertEqual(given, planned)
        self.assertLessEqual(clock[0] - 1000.0, H.TRAFFIC_SECONDS + 2 * H.CAPTURE_SECONDS)

    def test_the_traffic_phase_stays_within_its_budget(self):
        # with less time than planned, a case runs shortened (at least MIN_CASE_SECONDS) or
        # is reported as not run, and the phase still ends within the budget even if every
        # case overran
        for budget in (H.TRAFFIC_SECONDS, H.TRAFFIC_SECONDS // 2, 60, 0):
            with self.subTest(budget=budget):
                clock = [0.0]

                def run_case(ctx, launch, case, seconds, budget=None):
                    self.assertGreaterEqual(seconds, H.MIN_CASE_SECONDS)
                    self.assertLessEqual(seconds, case["seconds"])
                    clock[0] += H.case_bound(seconds)
                    return dict(name=case["name"], passed=False, run=True)

                results = self.traffic(run_case, clock, traffic=budget)
                self.assertLessEqual(clock[0], budget)
                self.assertEqual(len(results), len(H.CASES))
                skipped = [r for r in results if not r["run"]]
                self.assertTrue(all("traffic budget" in r["error"] for r in skipped))
                if budget == 0:
                    self.assertEqual(len(skipped), len(H.CASES))

def status_text(sigblk, cpus="2-3"):
    return f"Name:\thaproxy\nState:\tS (sleeping)\nSigBlk:\t{sigblk:016x}\nCpus_allowed_list:\t{cpus}\n"


def signal_mask(signals):
    return sum(1 << (sig - 1) for sig in signals)


# The signal masks of HAProxy's threads on Caladan (a fake /proc): the kernel never
# shows SIGKILL and SIGSTOP blocked, glibc never blocks its SIGCANCEL and SIGSETXID
# (32, 33), the executor's TLS donors block them too (raw rt_sigprocmask).
EVERY = set(range(1, 65)) - {9, 19}
GLIBC_EVERY = EVERY - {32, 33}
CONTROLLER_MASK = signal_mask({10, 12})
KTHREAD_MASK = signal_mask(GLIBC_EVERY - {27, 7, 8, 4, 11, 10, 12})
DONOR_MASK = signal_mask(EVERY)
ZMQ_MASK = signal_mask(GLIBC_EVERY)
PROBE_LINE = "borrower {}: 17 wakes, {} migrations over 2 kthreads, 0 stale sched_getcpu, donor 4{} {}\n"


class CaladanTest(ContextTest):
    def fake_proc(self, threads):
        root = self.tmp / f"proc-{len(list(self.tmp.iterdir()))}"
        for tid, mask in threads.items():
            task = root / "100/task" / str(tid)
            task.mkdir(parents=True)
            if mask is not None:
                (task / "status").write_text(status_text(mask))
        return root

    def test_kthreads_must_receive_caladans_preemption_signals(self):
        haproxy = {100: CONTROLLER_MASK, 101: KTHREAD_MASK, 102: KTHREAD_MASK, 103: DONOR_MASK,
                   104: DONOR_MASK, 105: ZMQ_MASK, 106: ZMQ_MASK}
        evidence, problems = haproxy_caladan.caladan_kthreads(100, 2, self.fake_proc(haproxy))
        self.assertEqual(problems, [])
        self.assertEqual(evidence["kthreads"], [101, 102])
        self.assertEqual([t["role"] for t in evidence["threads"]],
                         ["controller", "kthread", "kthread"] + 4 * ["helper (blocks every signal)"])
        self.assertEqual(evidence["threads"][0]["preemption_blocked"], ["SIGUSR1", "SIGUSR2"])
        cases = {
            "blocks SIGUSR2": {**haproxy, 102: KTHREAD_MASK | signal_mask({12})},
            "blocks SIGUSR1 and SIGUSR2": {**haproxy, 101: KTHREAD_MASK | signal_mask({10, 12})},
            "instead of Caladan's 2 kthreads": {**haproxy, 102: None},
            "does not block SIGUSR1 and SIGUSR2": {**haproxy, 100: 0},
            "fewer than the 2 owners' TLS donors": {100: CONTROLLER_MASK, 101: KTHREAD_MASK, 102: KTHREAD_MASK,
                                                     103: DONOR_MASK},
        }
        for expected, threads in cases.items():
            with self.subTest(expected=expected):
                _, problems = haproxy_caladan.caladan_kthreads(100, 2, self.fake_proc(threads))
                self.assertTrue(any(expected in problem for problem in problems), problems)

    def test_the_kthread_check_runs_on_the_running_haproxy(self):
        ctx = self.context(stack="caladan", owners=2)
        st = self.plugin.state(ctx)
        st.launches.append(SimpleNamespace(proc=SimpleNamespace(pid=100, poll=lambda: None), log=self.tmp / "log"))
        found = (dict(pid=100, kthreads=[101]), ["kthread 101 blocks SIGUSR1 (SigBlk 0)"])
        with patch.object(haproxy_caladan, "caladan_kthreads", lambda pid, owners: found):
            self.plugin.phase(ctx, "kthread-signals", self.plugin.kthread_signals)
        result = json.loads((ctx.out / "results/kthread-signals.json").read_text())
        self.assertEqual((result["passed"], result["kthreads"]), (False, [101]))
        st.launches.append(SimpleNamespace(proc=SimpleNamespace(pid=100, poll=lambda: 0, returncode=0),
                                           log=self.tmp / "log"))
        self.plugin.phase(ctx, "kthread-signals", self.plugin.kthread_signals)
        self.assertIn("already exited", json.loads((ctx.out / "results/kthread-signals.json").read_text())["error"])

    def test_probe_verdict(self):
        passed = ("LIVE: 2 borrowers\n" + PROBE_LINE.format(0, 16, 0, "released after join")
                  + PROBE_LINE.format(1, 17, 1, "released after join") + haproxy_caladan.PROBE_PASSED + "\n")
        borrowers, problems = haproxy_caladan.probe_verdict(passed, 0, 2, 16)
        self.assertEqual(problems, [])
        self.assertEqual([(b["index"], b["migrations"], b["kthreads"], b["donor"], b["released"], b["failure"])
                          for b in borrowers], [(0, 16, 2, 40, True, None), (1, 17, 2, 41, True, None)])
        failed = (PROBE_LINE.format(0, 16, 0, "released after join")
                  + PROBE_LINE.format(1, 16, 1, "NOT released, line 140: fs0() == tp")
                  + "FAIL (LIVE) worker-tls-probe\n")
        _, problems = haproxy_caladan.probe_verdict(failed, 1, 2, 16)
        self.assertEqual(problems[:2], ["exit status 1", f"no '{haproxy_caladan.PROBE_PASSED}'"])
        self.assertIn("donor NOT released, line 140: fs0() == tp", problems[2])
        few = PROBE_LINE.format(0, 9, 0, "released after join") + haproxy_caladan.PROBE_PASSED + "\n"
        _, problems = haproxy_caladan.probe_verdict(few, 0, 2, 16)
        self.assertEqual(problems[0], "1 borrower reports instead of 2")
        self.assertIn("borrower 0: 9 migrations", problems[1])

    def probe_context(self, daemon_mode, probe_mode):
        """A fake Caladan build: bin/iokerneld prints 'running dataplane' ('ready') or exits
        ('exits'); a fake probe that passes ('pass'), fails ('fail') or hangs ('hang')."""
        root = self.tmp / f"{daemon_mode}-{probe_mode}"
        daemon = {"ready": "print('main: core 1 running dataplane. [Ctrl+C to quit]', flush=True)\n"
                           "time.sleep(60)\n", "exits": "sys.exit(3)\n"}[daemon_mode]
        lines = {"pass": [PROBE_LINE.format(0, 16, 0, "released after join"),
                          PROBE_LINE.format(1, 16, 1, "released after join"), haproxy_caladan.PROBE_PASSED],
                 "fail": [PROBE_LINE.format(0, 16, 0, "NOT released"), "FAIL (LIVE) worker-tls-probe"],
                 "hang": []}[probe_mode]
        body = {"pass": "sys.exit(0)\n", "fail": "sys.exit(1)\n", "hang": "time.sleep(60)\n"}[probe_mode]
        for path, text in ((root / "libs/bin/iokerneld", daemon),
                           (root / "worker-tls/bin/worker-tls-probe",
                            "open(sys.argv[0] + '.argv', 'w').write(' '.join(sys.argv[1:]))\n"
                            + "".join(f"print({line.rstrip()!r}, flush=True)\n" for line in lines) + body)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"#!{sys.executable}\nimport sys, time\n" + text)
            path.chmod(0o755)
        ctx = self.context(stack="caladan", owners=1, roots={"guest": fake_root(root / "guest"),
                                                             "workerTls": str(root / "worker-tls")})
        ctx.paths["passthru"] = dict(backendLibs=str(root / "libs"))
        ctx.config["timings"] = dict(ctx.config["timings"], tls_probe=2)
        return ctx, root

    def test_the_probe_runs_on_caladans_two_kthread_runtime_before_the_daemon(self):
        ctx, root = self.probe_context("ready", "pass")
        self.plugin.before_daemon(ctx)
        result = json.loads((ctx.out / "results/worker-tls.json").read_text())
        self.assertTrue(result["passed"], result.get("error"))
        self.assertEqual(result["kthreads"], 2)
        self.assertEqual(result["cpus"], stacks.roles("caladan", 2)["target"])
        self.assertEqual(result["daemon"]["cpus"], stacks.daemon_cpus("caladan", 2))
        self.assertIn("0-3", result["daemon"]["argv"])
        config = Path(result["args"][1]).read_text()
        self.assertIn("runtime_kthreads 2\n", config)
        self.assertEqual((root / "worker-tls/bin/worker-tls-probe.argv").read_text(),
                         f"2 16 4 20 -- --config {result['args'][1]}")
        self.assertIsNotNone(result["daemon"]["exit_status"])

    def test_a_failing_or_stuck_probe_or_daemon_fails_the_check(self):
        for daemon, probe, message in (("ready", "fail", "the worker-TLS probe failed"),
                                       ("ready", "hang", "outlived its 2 s"), ("exits", "pass", "exited")):
            with self.subTest(daemon=daemon, probe=probe):
                ctx, _ = self.probe_context(daemon, probe)
                if daemon == "exits":
                    with self.assertRaisesRegex(RuntimeError, "daemon may still run"):
                        self.plugin.before_daemon(ctx)
                else:
                    self.plugin.before_daemon(ctx)
                result = json.loads((ctx.out / "results/worker-tls.json").read_text())
                self.assertFalse(result["passed"])
                self.assertIn(message, result["error"])

    def test_a_missing_probe_fails_the_check_before_any_daemon(self):
        ctx, root = self.probe_context("ready", "pass")
        (root / "worker-tls/bin/worker-tls-probe").unlink()
        self.plugin.before_daemon(ctx)
        result = json.loads((ctx.out / "results/worker-tls.json").read_text())
        self.assertFalse(result["passed"])
        self.assertRegex(result["error"], "the worker-TLS probe .* is missing")
        self.assertNotIn("daemon", result)

    def test_no_probe_on_other_stacks_or_in_refusals(self):
        for stack, owners in (("linux", 1), ("fstack", 2)):
            ctx = self.context(stack=stack, owners=owners, kind=stacks.case_kind(stack, owners))
            self.plugin.before_daemon(ctx)
            self.assertFalse((ctx.out / "results").exists())


FAKE_DEBUGGER = """import os, signal, sys, time
mode, pid = sys.argv[1], int(sys.argv[sys.argv.index("-p") + 1])
print("[fake debugger, unit test] attached to", pid, flush=True)
print("Thread 1 (LWP %d)" % pid, flush=True)
print("#0  fake_frame ()", flush=True)
if mode == "fail":
    sys.exit(1)
if mode in ("hang", "stop-and-hang"):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if mode == "stop-and-hang":
        os.kill(pid, signal.SIGSTOP)
    time.sleep(60)
"""
# A fake TAS daemon: its slow path's thread id, four 'stats:' lines, then silence (a stall).
FAKE_DAEMON = """import os, time
print("slow_thread=%d" % os.getpid(), flush=True)
for i in range(4):
    print("stats: drops=0(0) k_rexmit=0(0) ecn=0(0) acks=%d(1)" % i, flush=True)
    time.sleep(0.1)
time.sleep(60)
"""
# A fake stuck HAProxy: it ignores SIGTERM and SIGINT.
FAKE_STUCK = """import signal, time
for sig in (signal.SIGTERM, signal.SIGINT):
    signal.signal(sig, signal.SIG_IGN)
print("ready", flush=True)
time.sleep(60)
"""


def debugger_root(directory, mode="ok"):
    """fake_root() with FAKE_DEBUGGER in <mode> as the guest root's debugger."""
    root = fake_root(directory)
    debugger = Path(root) / "bin/haproxy-test-gdb"
    debugger.write_text(f"#!{sys.executable}\nimport sys\nsys.argv.insert(1, {mode!r})\n" + FAKE_DEBUGGER)
    debugger.chmod(0o755)
    return root


class Runner:
    def __init__(self, cmd):
        self.cmd = cmd
        self.started = self.proc = None
        self.calls = []
        self.wait_seconds = self.kill_seconds = 0.0

    def start(self, argv, name):
        result = self.cmd.start(argv, name)
        self.started = time.monotonic()
        self.proc = result[0]
        return result

    def wait(self, proc, seconds):
        self.calls.append(("wait", seconds))
        started = time.monotonic()
        try:
            return self.cmd.wait(proc, seconds)
        finally:
            self.wait_seconds = time.monotonic() - started

    def kill(self, proc, wait):
        self.calls.append(("kill", wait))
        started = time.monotonic()
        try:
            for sig in (SIGTERM, SIGKILL):
                if proc.poll() is None:
                    proc.send_signal(sig)
                    self.calls.append(("signal", sig))
                    end = time.monotonic() + wait
                    while proc.poll() is None and time.monotonic() < end:
                        time.sleep(0.05)
            self.calls.append(("reap", proc.wait(2)))
        finally:
            self.kill_seconds = time.monotonic() - started


class DiagnosticsTest(Quiet):
    def setUp(self):
        super().setUp()
        self.cmd = Commands(self.tmp / "logs", time.monotonic() + 300)
        self.addCleanup(self.cmd.cleanup)
        (self.tmp / "fake_debugger.py").write_text(FAKE_DEBUGGER)

    def test_slow_path_watcher_notes_one_stall_after_the_first_line(self):
        log = self.tmp / "daemon.log"
        log.write_text("EAL: probing\nslow_thread=7\n")
        clock, events = [0.0], []
        watcher = haproxy_diagnostics.SlowPathWatcher(log, events.append, stall=4, clock=lambda: clock[0])

        def advance(seconds, text=""):
            clock[0] += seconds
            with log.open("a") as handle:
                handle.write(text)
            return watcher.check()

        self.assertIsNone(advance(10))
        stats = "stats: drops=0(0) k_rexmit=0(0) ecn=0(0) acks=1(1)\n"
        for _ in range(5):
            self.assertIsNone(advance(1, stats))
        self.assertIsNone(advance(1, stats[:9]))
        self.assertIsNone(advance(1, stats[9:]))
        self.assertEqual(watcher.lines, 6)
        self.assertIsNone(advance(3.9))
        event = advance(0.2)
        self.assertEqual((event["stats_lines"], event["threshold"]), (6, 4))
        self.assertGreaterEqual(event["silent_for"], 4)
        self.assertIn("acks=1(1)", event["last_line"])
        # reported once; a later line is recorded as the resumption
        self.assertIsNone(advance(30))
        self.assertIsNone(advance(1, stats))
        self.assertEqual(events, [event])
        self.assertEqual(event["resumed_after"], 35.1)
        self.assertEqual(watcher.stop()["stall"], event)

    def test_slow_path_watcher_thread_survives_a_failing_callback(self):
        log = self.tmp / "daemon.log"
        log.write_text("stats: drops=0(0)\n")

        def failing(event):
            raise RuntimeError("callback failure")

        watcher = haproxy_diagnostics.SlowPathWatcher(log, failing, stall=0.3, poll=0.05)
        watcher.start()
        wait_for(lambda: watcher.event is not None, 5)
        summary = watcher.stop()
        self.assertFalse(watcher.is_alive())
        self.assertIn("RuntimeError: callback failure", summary["stall"]["error"])
        self.assertIsNone(summary["error"])

    def test_captures_are_bounded_isolated_and_leave_the_process_running(self):
        target, _ = self.cmd.start([sys.executable, "-c", "import time; time.sleep(60)"], "target")
        bound = H.STEP_SECONDS + 1 + 2 * H.DEBUGGER_SIGNAL_WAIT + H.REAP_SECONDS
        for mode, expected in (("ok", "exit status 0"), ("fail", "exit status 1"), ("hang", "timed out"),
                               ("stop-and-hang", "timed out"), ("missing", None)):
            with self.subTest(mode=mode):
                debugger = (["/nonexistent/gdb"] if mode == "missing"
                            else [sys.executable, str(self.tmp / "fake_debugger.py"), mode])
                out = self.tmp / mode
                out.mkdir()
                runner = Runner(self.cmd)
                diagnostics = haproxy_diagnostics.Diagnostics(runner, out, debugger, dict(haproxy=1), gdb_seconds=1)
                self.assertFalse((out / "diagnostics").exists())
                started = time.monotonic()
                record = diagnostics.capture("haproxy", target.pid, ["unit test"], mode)
                finished = time.monotonic()
                total = finished - started
                # Only a successfully started debugger has a deadline. Include everything through capture's return.
                post_start = finished - runner.started if runner.started is not None else 0.0
                timings = (f"pre-start={total - post_start:.3f}s wait={runner.wait_seconds:.3f}s "
                           f"kill/reap={runner.kill_seconds:.3f}s post-start={post_start:.3f}s total={total:.3f}s")
                if expected:
                    self.assertIsNotNone(runner.started, timings)
                    self.assertLessEqual(post_start, bound, timings)
                    self.assertEqual(runner.proc.returncode, {"ok": 0, "fail": 1}.get(mode, -SIGKILL), timings)
                else:
                    self.assertIsNone(runner.started, timings)
                calls = [("wait", 1)] if expected else []
                if mode.endswith("hang"):
                    calls.extend([("kill", 1), ("signal", SIGTERM), ("signal", SIGKILL), ("reap", -SIGKILL)])
                self.assertEqual(runner.calls, calls, timings)
                # Accounting includes the cold snapshot and launch, ending just before capture prints its result.
                self.assertEqual(record["seconds"], round(diagnostics.seconds, 3), timings)
                minimum = haproxy_diagnostics.SAMPLE_GAP + runner.wait_seconds + runner.kill_seconds
                self.assertGreaterEqual(diagnostics.seconds, minimum, timings)
                self.assertLessEqual(diagnostics.seconds, total, timings)
                self.assertAlmostEqual(diagnostics.seconds, total, delta=H.STEP_SECONDS, msg=timings)
                self.assertTrue((out / "diagnostics").is_dir(), timings)
                self.assertEqual(Path(record["threads"]).parent, out / "diagnostics", timings)
                snapshot = json.loads(Path(record["threads"]).read_text())
                self.assertEqual(snapshot["threads"][0]["tid"], target.pid)
                for name in ("stat", "status", "wchan", "syscall", "cpu_ticks_between_samples"):
                    self.assertIn(name, snapshot["threads"][0])
                if expected:
                    self.assertIn(expected, record["debugger"])
                    self.assertIn(f"attached to {target.pid}", Path(record["backtraces"]).read_text())
                    self.assertEqual(record["debugger_argv"][-2:], ["-p", str(target.pid)])
                else:
                    self.assertIn("FileNotFoundError", record["error"])
                if mode.endswith("hang"):
                    self.assertIn("stopped after 1 s", record["debugger"])
                # a process the debugger left stopped is continued
                self.assertEqual(record.get("continued", False), mode == "stop-and-hang")
                # the process still runs, not stopped
                wait_for(lambda: not haproxy_diagnostics.stopped(target.pid), 2)
                self.assertIsNone(target.poll())
                # the allowance is spent, and there is none for another kind
                self.assertIsNone(diagnostics.capture("haproxy", target.pid, ["again"], mode))
                self.assertIsNone(diagnostics.capture("daemon", target.pid, ["again"], mode))
        diagnostics = haproxy_diagnostics.Diagnostics(Runner(self.cmd), self.tmp / "none", None, dict(haproxy=1))
        self.assertEqual(diagnostics.capture("haproxy", target.pid, ["x"], "x")["debugger"],
                         "no debugger: /proc state only")
        # a process that no longer exists: recorded, not raised
        diagnostics = haproxy_diagnostics.Diagnostics(Runner(self.cmd), self.tmp / "gone", None, dict(haproxy=1))
        self.assertTrue(diagnostics.capture("haproxy", 2 ** 22 + 1, ["gone"], "gone")["threads"].startswith("<"))

    def test_session_log_receiver(self):
        receiver = haproxy_diagnostics.LogReceiver(self.tmp, self.tmp / "log.sock", limit=4)
        receiver.start()
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"before any case", receiver.target)
            wait_for(lambda: receiver.counts["start"] == 1)
            self.assertTrue(receiver.begin("owners-served").endswith("owners-served.log"))
            for line in (b"tcp/upstream U=1 B=2", b"\xff\xfe undecodable"):
                sender.sendto(line, receiver.target)
            wait_for(lambda: receiver.counts["owners-served"] == 2)
            # labels never leave the log directory
            self.assertTrue(receiver.begin("stop/../x").endswith("/haproxy-log/stop_.._x.log"))
            for line in (b"Proxy tcp stopped", b"dropped beyond the limit"):
                sender.sendto(line, receiver.target)
            wait_for(lambda: receiver.dropped == 1)
        summary = receiver.stop()
        self.assertFalse(receiver.is_alive())
        self.assertEqual((summary["lines"], summary["dropped"], summary["error"]),
                         ({"start": 1, "owners-served": 2, "stop/../x": 1}, 1, None))
        lines = (self.tmp / "haproxy-log/owners-served.log").read_text(encoding="utf-8").splitlines()
        arrived, line = lines[0].split(" ", 1)
        self.assertGreater(float(arrived), 0)
        self.assertEqual(line, "tcp/upstream U=1 B=2")
        self.assertIn("undecodable", lines[1])
        self.assertEqual(sorted(p.name for p in (self.tmp / "haproxy-log").iterdir()),
                         ["owners-served.log", "start.log", "stop_.._x.log"])
        self.assertFalse((self.tmp / "log.sock").exists())



class LifecycleDiagnosticsTest(ContextTest):
    """The plugin's captures around its lifecycle (Haproxy.stuck, after_case, checkpoint)
    with fake debuggers, a fake TAS daemon and a fake stuck HAProxy (local processes):
    never hardware evidence. Moved from runtime_selftest.py DiagnosticsTests."""

    def stuck_haproxy(self, ctx, name="fake-haproxy"):
        proc, log = ctx.start([sys.executable, "-c", FAKE_STUCK], name)
        wait_for(lambda: "ready" in log.read_text())
        return proc, log

    def launch(self, ctx, proc, log, name="haproxy"):
        launch = SimpleNamespace(name=name, proc=proc, log=log, argv=["haproxy"], started=time.monotonic(),
                                 sync_state=lambda: {})
        self.plugin.state(ctx).launches.append(launch)
        ctx.server = SimpleNamespace(proc=proc, log=log)
        return launch

    def test_a_stop_timeout_captures_haproxy_before_the_kill(self):
        ctx = self.context(roots={"guest": debugger_root(self.tmp / "root")})
        ctx.config["timings"].update(stop=0.5, signal_wait=0.5)
        proc, log = self.stuck_haproxy(ctx)
        launch = self.launch(ctx, proc, log)
        self.plugin.phase(ctx, "stop", self.plugin.stop_launch, launch, SIGTERM)
        stop = json.loads((ctx.out / "results/stop.json").read_text())
        self.assertFalse(stop["passed"])
        self.assertIn("command timed out", stop["error"])
        self.assertNotIn("budget", stop["error"])
        capture, = stop["diagnostics"]
        self.assertEqual((capture["kind"], capture["pid"], capture["label"]), ("haproxy", proc.pid, "haproxy-stop"))
        self.assertEqual(capture["reasons"], ["no exit within 0.5 s of SIGTERM"])
        self.assertAlmostEqual(stop["diagnostics_seconds"], capture["seconds"], places=2)
        # captured while it still ran, killed afterwards
        snapshot = json.loads(Path(capture["threads"]).read_text())
        self.assertIn(snapshot["threads"][0]["state"], ("S", "R"))
        self.assertIn(f"attached to {proc.pid}", Path(capture["backtraces"]).read_text())
        self.assertIsNotNone(proc.poll())
        # the allowance is spent: a second stuck stop is not captured, and still killed
        again, log = self.stuck_haproxy(ctx)
        launch = self.launch(ctx, again, log, "haproxy-restart")
        self.plugin.phase(ctx, "restart-stop", self.plugin.stop_launch, launch, SIGINT)
        restart_stop = json.loads((ctx.out / "results/restart-stop.json").read_text())
        self.assertFalse(restart_stop["passed"])
        self.assertNotIn("diagnostics", restart_stop)
        self.assertIsNotNone(again.poll())

    def test_a_readiness_timeout_captures_haproxy_before_the_kill(self):
        ctx = self.context(roots={"guest": debugger_root(self.tmp / "root")})
        ctx.config["timings"].update(ready=0.5, signal_wait=0.5)
        proc, log = self.stuck_haproxy(ctx)
        launch = self.launch(ctx, proc, log)
        # still starting: no record yet, nothing captured
        self.assertIsNone(self.plugin.check_ready(ctx, launch))
        launch.started -= 1
        record = self.plugin.check_ready(ctx, launch)
        self.assertFalse(record["passed"])
        self.assertIn("no evalsync readiness within 0.5 s", record["error"])
        capture, = record["diagnostics"]
        self.assertEqual((capture["kind"], capture["pid"], capture["label"], capture["reasons"]),
                         ("haproxy", proc.pid, "haproxy-ready", ["no evalsync readiness within 0.5 s"]))
        self.assertIn(f"attached to {proc.pid}", Path(capture["backtraces"]).read_text())
        self.assertIsNotNone(proc.poll())

    def test_the_tas_daemon_is_captured_after_a_stall_and_the_first_failure(self):
        ctx = self.context(stack="tas", roots={"guest": debugger_root(self.tmp / "root")})
        daemon, log = ctx.start([sys.executable, "-c", FAKE_DAEMON], "fake-daemon")
        ctx.daemon = case.Running(daemon, log)
        st = self.plugin.state(ctx)
        self.assertEqual(st.diagnostics.allowance, dict(haproxy=1, daemon=2))
        self.assertEqual(H.budget("tas").stop - H.budget("linux").stop, 2 * H.CAPTURE_SECONDS)
        ctx.config["timings"]["stall"] = 0.6
        self.plugin.start_diagnostics(ctx)
        wait_for(lambda: st.diagnostics.pending, 10)
        note = st.diagnostics.records[0]
        self.assertEqual((note["kind"], note["reason"]), ("note", "slow-path-stalled"))
        self.assertEqual(note["event"]["stats_lines"], 4)
        # the watcher took a /proc snapshot at once, naming the slow path
        noted = json.loads(Path(note["threads"]).read_text())
        self.assertEqual([t.get("role") for t in noted["threads"] if t["tid"] == daemon.pid],
                         ["slow path (slow_thread)"])
        # captured at the next case boundary, then at the first failure, once
        passed = dict(name="case-a", run=True, passed=True)
        self.assertGreater(self.plugin.after_case(ctx, passed), 0)
        self.assertEqual(passed["diagnostics"][0]["reasons"], ["slow-path-stalled"])
        self.assertEqual(passed["diagnostics"][0]["label"], "after-case-a")
        not_run = dict(name="case-b", run=False, passed=False)
        self.assertEqual(self.plugin.after_case(ctx, not_run), 0)
        failed = dict(name="case-c", run=True, passed=False)
        self.assertGreater(self.plugin.after_case(ctx, failed), 0)
        capture, = failed["diagnostics"]
        self.assertEqual((capture["kind"], capture["reasons"]), ("daemon", ["first failing case case-c"]))
        self.assertIn(f"attached to {daemon.pid}", Path(capture["backtraces"]).read_text())
        later = dict(name="case-d", run=True, passed=False)
        self.assertEqual(self.plugin.after_case(ctx, later), 0)
        self.assertNotIn("diagnostics", later)
        # a later lifecycle timeout: HAProxy only, the daemon's are spent
        stuck, _ = ctx.start([sys.executable, "-c", "import time; time.sleep(60)"], "fake-haproxy")
        captures = self.plugin.stuck(ctx, "no exit within 15 s of SIGTERM", stuck, "haproxy-stop")
        self.assertEqual([c["kind"] for c in captures], ["haproxy"])
        self.assertIsNone(daemon.poll())
        self.assertFalse(haproxy_diagnostics.stopped(daemon.pid))
        self.plugin.save_summary(ctx)
        summary = json.loads((ctx.out / "haproxy.json").read_text())
        self.assertEqual(summary["diagnostics"]["allowance_left"], dict(haproxy=0, daemon=0))
        self.assertEqual([r["kind"] for r in summary["diagnostics"]["records"]], ["note", "daemon", "daemon", "haproxy"])
        self.assertEqual(summary["slow_path"]["stall"]["stats_lines"], 4)

    def test_a_check_takes_the_capture_the_watcher_asked_for_after_it_ended(self):
        ctx = self.context(stack="tas")
        target, log = ctx.start([sys.executable, "-c", "print('slow_thread=1', flush=True)\nimport time\n"
                                 "time.sleep(60)"], "fake-daemon")
        ctx.daemon = case.Running(target, log)
        st = self.plugin.state(ctx)
        st.diagnostics.note("slow-path-stalled", dict(stats_lines=3), target.pid)

        def check(ctx, record):
            time.sleep(0.1)

        self.plugin.phase(ctx, "upstream-start", check)
        result = json.loads((ctx.out / "results/upstream-start.json").read_text())
        self.assertTrue(result["passed"], result)
        self.assertNotIn("diagnostics_seconds", result)
        capture = st.diagnostics.records[-1]
        self.assertEqual((capture["kind"], capture["reasons"], capture["label"]),
                         ("daemon", ["slow-path-stalled"], "after-upstream-start"))
        self.assertEqual(st.diagnostics.take_pending(), [])
        # an unwatched stack's daemon is never captured
        linux = self.context()
        st = self.plugin.state(linux)
        st.diagnostics.note("slow-path-stalled")
        self.plugin.checkpoint(linux, "upstream-start")
        self.assertEqual([r["kind"] for r in st.diagnostics.records], ["note"])

    def test_the_session_log_receiver_goes_into_haproxys_configuration(self):
        ctx = self.context()
        st = self.plugin.state(ctx)
        self.plugin.start_diagnostics(ctx)
        self.assertIsNone(st.watcher)
        text = self.plugin.write_config(ctx, 1).read_text()
        self.assertIn(f"log {st.receiver.target} format raw local0 info\n", text)
        self.assertEqual(self.plugin.mark(ctx, "owners-served"), str(ctx.out / "haproxy-log/owners-served.log"))
        self.plugin.save_summary(ctx)
        self.assertIsNone(st.receiver)
        summary = json.loads((ctx.out / "haproxy.json").read_text())
        self.assertEqual(summary["session_log"]["lines"], {})
        self.assertNotIn("slow_path", summary)

    def test_a_lifecycle_timeout_takes_the_daemon_capture_left(self):
        for pending in ((), ("slow-path-stalled",)):
            with self.subTest(pending=pending):
                ctx = self.context(stack="tas")
                log = ctx.work / "quiet-daemon.log"
                log.write_text("slow_thread=1\n")
                target, _ = ctx.start([sys.executable, "-c", "import time; time.sleep(60)"], "fake-daemon")
                ctx.daemon = SimpleNamespace(pid=target.pid, log=log)
                st = self.plugin.state(ctx)
                for reason in pending:
                    st.diagnostics.note(reason)
                stuck, _ = ctx.start([sys.executable, "-c", "import time; time.sleep(60)"], "fake-haproxy")
                reason = "no evalsync readiness within 40 s"
                captures = self.plugin.stuck(ctx, reason, stuck, "haproxy-ready")
                self.assertEqual([(c["kind"], c["reasons"], c["label"]) for c in captures],
                                 [("haproxy", [reason], "haproxy-ready"),
                                  ("daemon", [*pending, reason], "haproxy-ready")])
                self.assertEqual(captures[0]["debugger"], "no debugger: /proc state only")
                self.assertEqual(st.diagnostics.take_pending(), [])
                # the first failing case after it is not captured again
                self.assertEqual(self.plugin.after_case(ctx, dict(name="x", run=True, passed=False)), 0)
                self.assertIsNone(target.poll())

class TimerRelay:
    """SIMULATION (no HAProxy, no VPP): a TCP relay standing in for HAProxy on a VPP whose
    half-close timers end connections the application still holds. It relays both
    directions of the 'tcp' and 'http' frontends to the upstream and forwards each
    half-close. With <closewait>, it ends the client's connection that many seconds after
    the client's FIN (CLOSE_WAIT expiry); with <finwait2>, it resets the upstream
    connection that many seconds after it forwarded that FIN (FIN_WAIT_2 expiry), then
    ends the client's connection, as HAProxy does once its server connection failed."""

    def __init__(self, ports, closewait=None, finwait2=None):
        self.closewait, self.finwait2 = closewait, finwait2
        self.stop = threading.Event()
        self.events, self.threads, self.listeners = [], [], []
        for name in ("tcp", "http"):
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", ports["frontend"][name]))
            listener.listen(16)
            listener.settimeout(0.1)
            self.listeners.append(listener)
            self.spawn(self.accept, listener, ports["upstream"][name])

    def spawn(self, function, *args):
        thread = threading.Thread(target=function, args=args, daemon=True)
        self.threads.append(thread)
        thread.start()

    def accept(self, listener, port):
        while not self.stop.is_set():
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.spawn(self.relay, client, port)

    def relay(self, client, port):
        try:
            server = socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            client.close()
            return
        sockets = (client, server)
        other = {client: server, server: client}
        outgoing = {client: bytearray(), server: bytearray()}
        reading = {client: True, server: True}
        shut = {client: False, server: False}
        client_fin = None
        try:
            for sock in sockets:
                sock.setblocking(False)
            while not self.stop.is_set():
                now = time.monotonic()
                if client_fin is not None and self.closewait is not None and now >= client_fin + self.closewait:
                    self.events.append("closewait")
                    return
                if client_fin is not None and self.finwait2 is not None and now >= client_fin + self.finwait2:
                    server.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.events.append("finwait2")
                    return
                if not any(reading.values()) and not any(outgoing.values()):
                    return
                readable, writable, _ = select.select([s for s in sockets if reading[s]],
                                                      [s for s in sockets if outgoing[s]], [], 0.05)
                for sock in readable:
                    try:
                        data = sock.recv(1 << 16)
                    except BlockingIOError:
                        continue
                    if data:
                        outgoing[other[sock]].extend(data)
                    else:
                        reading[sock] = False
                        if sock is client:
                            client_fin = now
                for sock in writable:
                    try:
                        del outgoing[sock][:sock.send(outgoing[sock])]
                    except BlockingIOError:
                        pass
                for sock in sockets:
                    if not reading[other[sock]] and not outgoing[sock] and not shut[sock]:
                        sock.shutdown(socket.SHUT_WR)
                        shut[sock] = True
        except OSError:
            return
        finally:
            client.close()
            server.close()

    def close(self):
        self.stop.set()
        for listener in self.listeners:
            listener.close()
        for thread in self.threads:
            thread.join(5)


class DrainRelay(TimerRelay):
    """SIMULATION (no HAProxy, no VPP): a TCP relay standing in for HAProxy on a stack
    whose transmit buffer toward the client holds <queued> bytes (VPP's VCL transmit
    FIFO), kept here in user space behind a small kernel send buffer. It forwards the
    request and the client's half-close to the upstream, reads the response only while
    that buffer has room and, as HAProxy closes a half-closed client once the response is
    written, 'closes' the client connection once the upstream ended and the whole rest is
    in the buffer. The buffer then drains to the client. With <bound>, what is still
    queued <bound> seconds after that close is discarded and the client gets a FIN (VPP's
    closewait-time armed at the application's close, tcp.c); with <extend>, each progress
    of the drain (the client's ACKs) restarts the bound. Each close is recorded in
    <closes>: what was queued, what was discarded, how long the drain took."""

    def __init__(self, ports, queued, bound=None, extend=False):
        self.queued, self.bound, self.extend = queued, bound, extend
        self.closes = []
        super().__init__(ports)

    def relay(self, client, port):
        try:
            server = socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            client.close()
            return
        to_server, queue = bytearray(), bytearray()
        client_open = server_open = True
        server_shut = False
        close = expires = None
        try:
            # the stack's buffer is <queue>, not the kernel's
            client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
            for sock in (client, server):
                sock.setblocking(False)
            while not self.stop.is_set():
                now = time.monotonic()
                if close is not None and not queue:
                    close["drain"] = round(now - close["at"], 3)
                    return
                if expires is not None and now >= expires:
                    close.update(discarded=len(queue), drain=round(now - close["at"], 3))
                    self.events.append("discarded")
                    return
                readable = [s for s, open_ in ((client, client_open), (server, server_open)) if open_]
                if len(queue) >= self.queued and server in readable:
                    readable.remove(server)
                writable = [s for s, data in ((server, to_server), (client, queue)) if data]
                readable, writable, _ = select.select(readable, writable, [], 0.02)
                for sock in readable:
                    try:
                        data = sock.recv(min(1 << 16, self.queued - len(queue)) if sock is server else 1 << 16)
                    except BlockingIOError:
                        continue
                    if sock is client:
                        to_server.extend(data)
                        client_open = bool(data)
                    elif data:
                        queue.extend(data)
                    else:
                        # the application's close: everything is queued
                        server_open = False
                        close = dict(at=now, queued=len(queue), discarded=0, drain=None)
                        self.closes.append(close)
                        if self.bound is not None:
                            expires = now + self.bound
                for sock in writable:
                    try:
                        sent = sock.send(to_server if sock is server else queue[:1 << 16])
                    except BlockingIOError:
                        continue
                    del (to_server if sock is server else queue)[:sent]
                    if sock is client and sent and self.extend and expires is not None:
                        expires = time.monotonic() + self.bound
                if not client_open and not to_server and not server_shut:
                    server.shutdown(socket.SHUT_WR)
                    server_shut = True
        except OSError:
            return
        finally:
            # a FIN after what the kernel still holds, as the stack's after a discard
            try:
                client.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            client.close()
            server.close()


class HoldingRelay(TimerRelay):
    """SIMULATION (no HAProxy, no stack): a TCP relay standing in for HAProxy on a stack
    that holds <room> bytes of each direction between the peers, or any number of them
    (None), kept here in user space between small kernel buffers. With <flip>, it changes
    the byte at that offset of each direction."""

    def __init__(self, ports, room=None, flip=None):
        self.room, self.flip = float("inf") if room is None else room, flip
        super().__init__(ports)

    def relay(self, client, port):
        try:
            server = socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            client.close()
            return
        ways = [SimpleNamespace(source=a, sink=b, held=bytearray(), seen=0, open=True, shut=False)
                for a, b in ((client, server), (server, client))]
        try:
            for sock in (client, server):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
                sock.setblocking(False)
            while not self.stop.is_set() and not all(way.shut for way in ways):
                readable, writable, _ = select.select([w.source for w in ways if w.open and len(w.held) < self.room],
                                                      [w.sink for w in ways if w.held], [], 0.05)
                for way in ways:
                    if way.source in readable:
                        data = bytearray(way.source.recv(1 << 16))
                        if self.flip is not None and way.seen <= self.flip < way.seen + len(data):
                            data[self.flip - way.seen] ^= 1
                        way.held += data
                        way.seen += len(data)
                        way.open = bool(data)
                    if way.sink in writable:
                        del way.held[:way.sink.send(way.held)]
                    if not way.open and not way.held and not way.shut:
                        way.sink.shutdown(socket.SHUT_WR)
                        way.shut = True
        except OSError:
            return
        finally:
            client.close()
            server.close()


def relay_exchange(name, relay_factory, seconds=10):
    """Case <name>'s client and the real upstream through the relay <relay_factory>(ports)
    (a SIMULATION). Returns (details, error, seconds, relay)."""
    with tempfile.TemporaryDirectory(prefix="hx-relay-") as directory:
        frontends, upstreams = free_ports()
        ports = dict(frontend=frontends, upstream=upstreams)
        upstream = peer.Upstream("127.0.0.1", "127.0.0.1", ports, Path(directory) / "upstream.sock")
        serving = threading.Thread(target=upstream.serve, daemon=True)
        serving.start()
        relay = relay_factory(ports)
        try:
            # As in the guest, wait for both upstream listeners before the client connects.
            peer.control(upstream.control_path, dict(op="ping"), peer.CONTROL_SECONDS)
            client = peer.Client(argparse.Namespace(
                case=name, case_id=name, control=str(upstream.control_path), address="127.0.0.1",
                haproxy_address="127.0.0.1", ports=json.dumps(ports), owners=1, seconds=seconds,
                half_closed_seconds=BOUND))
            started = time.monotonic()
            details, error = None, None
            try:
                details = peer.CASE_FUNCTIONS[name](client)
            except Exception as failure:
                error = peer.describe(failure)
            return details, error, time.monotonic() - started, relay
        finally:
            relay.close()
            upstream.stop.set()
            serving.join(10)


class HalfCloseTimerTest(unittest.TestCase):
    """The slow-response half-close cases (haproxy_peer.SLOW_CASES), with the real upstream
    and client logic, through a SIMULATION of each stack's half-close timers at the values
    launch/stacks sets for HAProxy's requirements (TIMERS): they fail when a timer ends a
    connection still in use, and pass without timers."""

    def test_the_timers_are_within_the_bound(self):
        self.assertTrue(TIMERS)
        for stack, timers in TIMERS.items():
            with self.subTest(stack=stack):
                self.assertLessEqual(set(timers), {"CLOSE_WAIT", "FIN_WAIT_2"})
                self.assertLessEqual(max(timers.values()), BOUND)

    def exchange(self, name, closewait=None, finwait2=None):
        details, error, seconds, relay = relay_exchange(name, lambda ports: TimerRelay(ports, closewait, finwait2))
        return details, error, seconds, list(relay.events)

    def test_the_cases_pass_through_a_relay_without_timers(self):
        for name in peer.SLOW_CASES:
            with self.subTest(name=name):
                details, error, seconds, events = self.exchange(name)
                self.assertIsNone(error)
                self.assertEqual(events, [])
                self.assertGreaterEqual(details["half_close_to_eof"], peer.SLOW_SECONDS)
                self.assertLess(seconds, 10)

    def test_a_close_wait_timeout_fails_both_cases(self):
        for stack, timers in TIMERS.items():
            for name in peer.SLOW_CASES if "CLOSE_WAIT" in timers else ():
                with self.subTest(stack=stack, name=name):
                    details, error, seconds, events = self.exchange(name, closewait=timers["CLOSE_WAIT"])
                    self.assertEqual(events, ["closewait"])
                    self.assertIsNone(details)
                    self.assertRegex(error, r"response after the client's half-close: "
                                            r"(\d+ bytes instead of \d+|ConnectionResetError)")
                    self.assertLess(seconds, peer.SLOW_SECONDS)

    def test_a_fin_wait_2_reset_fails_the_tcp_case(self):
        # only TCP mode forwards the client's half-close to the server
        for stack, timers in TIMERS.items():
            if "FIN_WAIT_2" not in timers:
                continue
            with self.subTest(stack=stack):
                details, error, seconds, events = self.exchange(peer.SLOW_CASES[0], finwait2=timers["FIN_WAIT_2"])
                self.assertEqual(events, ["finwait2"])
                self.assertIsNone(details)
                self.assertRegex(error, r"response after the client's half-close: "
                                        r"(\d+ bytes instead of \d+|ConnectionResetError)")
                self.assertLess(seconds, peer.SLOW_SECONDS)


class CloseDrainTest(unittest.TestCase):
    """The slow-reader half-close cases (haproxy_peer.READER_CASES), with the real upstream
    and client logic, through a SIMULATION of a stack's transmit buffer after HAProxy's
    close (READER_QUEUED bytes as VPP's VCL transmit FIFO): they fail when what is still
    queued a CLOSE_WAIT timer (TIMERS) after the close is discarded, and pass when the
    drain is unbounded or each ACK progress extends the bound."""

    bounds = {stack: timers["CLOSE_WAIT"] for stack, timers in TIMERS.items() if "CLOSE_WAIT" in timers}

    deadlines = {name: seconds for name, _, seconds in H.CASES}

    def exchange(self, name, **options):
        details, error, seconds, relay = relay_exchange(
            name, lambda ports: DrainRelay(ports, peer.READER_QUEUED, **options), self.deadlines[name])
        self.assertEqual(len(relay.closes), 1, relay.closes)
        return details, error, seconds, relay.closes[0]

    def test_discarding_what_is_queued_a_closewait_time_after_the_close_fails_both_cases(self):
        self.assertTrue(self.bounds)
        for stack, bound in self.bounds.items():
            for name in peer.READER_CASES:
                with self.subTest(stack=stack, name=name):
                    details, error, seconds, close = self.exchange(name, bound=bound)
                    self.assertIsNone(details)
                    self.assertGreater(close["discarded"], 0)
                    self.assertAlmostEqual(close["drain"], bound, delta=0.2)
                    self.assertRegex(error, r"response after the client's half-close: \d+ bytes instead of \d+, "
                                            r"first difference at byte \d+, before the end of the connection; \d+ "
                                            r"bytes read, the last [\d.]+ s and the end [\d.]+ s after the client's "
                                            r"half-close")
                    self.assertLess(seconds, READER_SECONDS)

    def test_the_cases_pass_when_the_drain_is_unbounded_or_extended_by_ack_progress(self):
        bound = max(self.bounds.values())
        for options in (dict(), dict(bound=bound, extend=True)):
            for name in peer.READER_CASES:
                with self.subTest(name=name, **options):
                    details, error, seconds, close = self.exchange(name, **options)
                    self.assertIsNone(error)
                    self.assertEqual(close["discarded"], 0)
                    self.assertGreaterEqual(close["queued"], 0.9 * peer.READER_QUEUED)
                    self.assertGreaterEqual(close["drain"], 0.9 * DRAIN)
                    self.assertGreaterEqual(close["drain"], 2.5 * bound)
                    self.assertGreaterEqual(details["half_close_to_eof"], 0.95 * READER_SECONDS)
                    self.assertLessEqual(details["read_rate"], 1.05 * RATE)
                    self.assertLess(seconds, self.deadlines[name])


class BackpressureTest(unittest.TestCase):
    """The backpressure cases, with the real upstream and client logic, through a
    SIMULATION of what a stack holds between the peers (HoldingRelay): they pass up to the
    most any stack holds and fail for one that holds everything."""

    deadlines = {name: seconds for name, _, seconds in H.CASES if "backpressure" in name}
    tails = {"tcp-backpressure-upload": 11, "tcp-backpressure-download": 29,
             "http-backpressure-upload": 17, "http-backpressure-download": 31}

    def exchange(self, name, **options):
        details, error, seconds, _ = relay_exchange(name, lambda ports: HoldingRelay(ports, **options),
                                                    self.deadlines[name])
        self.assertLess(seconds, self.deadlines[name],
                        f"exchange returned error={error!r}, details={details!r}")
        return details, error

    def sizes(self, details):
        blocked = details.get("client_blocked_after", details.get("upstream_blocked_after"))
        return blocked, next(details[key] for key in ("request_bytes", "response_bytes", "upload_bytes",
                                                      "download_bytes") if key in details)

    def test_a_peer_that_never_blocks_fails_every_case(self):
        self.assertEqual(sorted(self.deadlines), sorted(self.tails))
        for name in self.deadlines:
            with self.subTest(name=name):
                details, error = self.exchange(name)
                self.assertIsNone(details)
                found = re.search(r"AssertionError: backpressure was not observed after (\d+) bytes$", error or "")
                self.assertTrue(found, error)
                self.assertGreaterEqual(int(found.group(1)), peer.BLOCK_LIMIT)

    def test_the_most_a_stack_holds_blocks_and_a_bounded_rest_follows(self):
        room = 103 * peer.MiB  # BLOCK_LIMIT's derivation
        for name in self.deadlines:
            with self.subTest(name=name):
                details, error = self.exchange(name, room=room)
                self.assertIsNone(error)
                blocked, size = self.sizes(details)
                self.assertGreaterEqual(blocked, room)
                self.assertLess(blocked, peer.BLOCK_LIMIT)
                self.assertEqual(size, blocked + peer.RESUMED_BYTES + self.tails[name])

    def test_a_stack_that_holds_little_transfers_no_more_than_backpressured_bytes(self):
        for name in self.deadlines:
            with self.subTest(name=name):
                details, error = self.exchange(name, room=65536)
                self.assertIsNone(error)
                blocked, size = self.sizes(details)
                self.assertLess(blocked, peer.BACKPRESSURED_BYTES - peer.RESUMED_BYTES)
                self.assertEqual(size, peer.BACKPRESSURED_BYTES + self.tails[name])

    def test_one_changed_byte_after_the_block_fails_every_case(self):
        errors = {"tcp-backpressure-upload": r"reply after the drain: 0 bytes instead of 26",
                  "tcp-backpressure-download": r"backpressured response: .*, first difference at byte 31457280$",
                  "http-backpressure-upload": r"digest of the backpressured upload: ",
                  "http-backpressure-download": r"backpressured download: .*, first difference at byte \d+$"}
        for name in self.deadlines:
            with self.subTest(name=name):
                details, error = self.exchange(name, room=65536, flip=30 * peer.MiB)
                self.assertIsNone(details)
                self.assertRegex(error, errors[name])


if __name__ == "__main__":
    unittest.main()
