"""Knot's guest plugin: refusal cases through the guest's real case phase (a fake guest kernel and
a fake knot-bench, real processes), and the serving hooks (server command, readiness, stop rule,
verdict, the measurement: the gate's stop, the measurement's launch, its probe and the Xylem DNS
load) at a fake context. The refusal checks moved from benchmarks/knot/tests/mlx5_control_test.py
(NativeRejectionTests); whole serving cases run in test_loopback.py."""
from dataclasses import replace
import json
import os
from pathlib import Path
import select
import shutil
from signal import SIGINT, SIGTERM
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import call, patch

from selftest import profile_toml
from selftest.support import FakeGuest, case_spec, guest_root

import case
from harness import plan as planning, plugins
import load
import plugin
import stacks

HERE = Path(__file__).resolve().parent
# The ntcp shim's transmit and write histograms, all zero.
QUIET_HISTOGRAMS = {name: dict.fromkeys(buckets, 0) for name, buckets in stacks.native.NTCP_SHIM_HISTOGRAMS.items()
                    if name not in ("events_per_wait", "received_per_drive")}
DIAGNOSTIC = "Knot worker lifecycle failed: start/join=-22 network=0"
CONFIG = dict(stock=False, idle_ms=700, max_clients=16, churn=0, churn_seconds=600, client_seconds=120, stop_seconds=20,
              build=None)
HOST = plugins.load("knot")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2, 4], everything=True)}
sys.path.insert(0, str(HERE))
import knot_load  # noqa: E402  (next to guest.py)
SEND_LAG = dict(sample_count=10, mean_us=3.0, p99_us=9.0, max_us=12.0, late_threshold_us=100.0)


def fake_root(directory):
    """A guest root with the zone fixtures (their content does not matter to a fake server)."""
    fixtures = Path(directory) / "share/stackbench-plugin/fixtures"
    fixtures.mkdir(parents=True)
    (fixtures / "example.test.zone").write_text("$ORIGIN example.test.\n")
    (fixtures / "other.invalid.zone").write_text("$ORIGIN other.invalid.\n")
    return str(directory)


def fake_variant(directory, code):
    """A variant whose bin/knot-bench records its argv and environment, then runs `code`."""
    binary = Path(directory) / "bin/knot-bench"
    binary.parent.mkdir(parents=True)
    binary.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                      f"open({str(Path(directory) / 'argv.json')!r}, 'w').write(json.dumps(dict(argv=sys.argv, "
                      "env=dict(os.environ))))\n" + code)
    binary.chmod(0o755)
    return str(directory)


class RefusalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.plugin = case.load_plugin(HERE / "guest.py")

    def refuse(self, stack, code):
        out = self.tmp / f"run-{len(list(self.tmp.iterdir()))}"
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        variant = fake_variant(out / "variant", code)
        spec = case_spec(stack, 2, kind="refuse", variant=stack, ports=(5353,), config=CONFIG,
                         budget=dict(ready=10, client=10, stop=10, refuse=10),
                         paths=dict(variant=variant, roots={"guest": fake_root(out / "guest-root")},
                                    passthru=dict(backendLibs=str(out), custom_dpdk=str(out))))
        record = case.CaseRunner(spec, FakeGuest(root, out / "guest/logs"), self.plugin, out,
                                 sleep=lambda s: None).run_case(60)
        return record, json.loads((out / "variant/argv.json").read_text())

    def test_only_the_native_group_count_diagnostic_is_a_refusal(self):
        exits = {
            "diagnostic": f"print({DIAGNOSTIC!r}, file=sys.stderr); sys.exit(1)",
            "other error": "print('invalid configuration', file=sys.stderr); sys.exit(1)",
            "other errno": "print('Knot worker lifecycle failed: start/join=-95 network=0', file=sys.stderr); "
                           "sys.exit(1)",
            "clean exit": f"print({DIAGNOSTIC!r}, file=sys.stderr); sys.exit(0)",
            "signal": f"print({DIAGNOSTIC!r}, file=sys.stderr, flush=True); import signal; "
                      "os.kill(os.getpid(), signal.SIGTERM)",
            "served": "print('Knot DNS 3.6.2 backend=STACK workers=2 ready', flush=True); "
                      f"print({DIAGNOSTIC!r}, file=sys.stderr); sys.exit(1)",
        }
        # the stacks of Knot's refusal cases
        for stack in [v.stack for v in plugins.load("knot").variants if stacks.case_kind(v.stack, 2) == "refuse"]:
            for name, code in exits.items():
                with self.subTest(stack=stack, exit=name):
                    record, launched = self.refuse(stack, code.replace("STACK", stack))
                    self.assertEqual(record["passed"], name == "diagnostic", record["problems"])
                    self.assertEqual(record["cleanup"], dict(passed=True, errors=[]))
                    argv = launched["argv"]
                    # The requested two owners, on the stack's native configuration of one.
                    self.assertEqual(argv[argv.index("--workers") + 1], "2")
                    self.assertTrue(Path(argv[argv.index("--config") + 1]).is_file())
                    self.assertEqual(argv[argv.index("--address") + 1], "127.0.0.1")
                    self.assertEqual(argv[argv.index("--port") + 1], "5353")
                    native = record["native"]
                    self.assertEqual(native["owners"], 1)
                    if native["args"]:
                        self.assertEqual(argv[argv.index("--") + 1:], native["args"])
                    for key, value in native["env"].items():
                        self.assertEqual(launched["env"][key], value)
                    self.assertFalse([k for k in launched["env"] if k.startswith("EVALSYNC_")])
                    if name == "served":
                        self.assertTrue(record["served"])


class FakeContext:
    def __init__(self, tmp, stack="iip", owners=2, kind="serve", native=None, config=None):
        self.case = dict(name=f"{stack}-{owners}", stack=stack, variant=stack, owners=owners, kind=kind,
                         native_owners=stacks.native_owners(stack, owners))
        self.config = dict(CONFIG, **(config or {}))
        self.paths = dict(variant="/nix/store/knot", roots={"guest": fake_root(tmp / "root")}, passthru={})
        self.ports = [5353]
        self.server_address, self.client_address = "127.0.0.1", "127.0.0.1"
        self.cpus = stacks.roles(stack, self.case["native_owners"])
        self.native = native or dict(env={}, args=[])
        self.budget = plugin.Budget(ready=90, client=150, stop=40, refuse=30, prepare=30)
        self.out, self.work = tmp / "out", tmp / "work"
        self.out.mkdir()
        self.work.mkdir()
        self.server = None
        self.sync = "sync"
        self.signals, self.exit_status, self.sync_status = [], 0, 0

    def stop_server(self, sig=SIGTERM, seconds=None):
        self.signals.append((sig, seconds))
        return self.exit_status

    def wait(self, proc, seconds):
        assert proc == "sync"
        return self.sync_status


class ServingHooksTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.plugin = case.load_plugin(HERE / "guest.py")

    def context(self, **kwargs):
        directory = self.tmp / f"ctx-{len(list(self.tmp.iterdir()))}"
        directory.mkdir()
        ctx = FakeContext(directory, **kwargs)
        config = self.plugin.files(ctx) / "knot.conf"
        ctx.knot = dict(config=str(config), owners=dict(requested=ctx.case["owners"], ready=None),
                        evalsync=dict(experiment="knot-x", client="knot"))
        return ctx

    def test_the_server_command_and_its_native_arguments(self):
        ctx = self.context(native=dict(env={"X": "1"}, args=["-l", "0,1", "--", "-a", "0,198.18.0.1"]))
        server = self.plugin.server(ctx)
        self.assertEqual(server.argv, ["/nix/store/knot/bin/knot-bench", "--config", ctx.knot["config"],
                                       "--address", "127.0.0.1", "--port", "5353", "--workers", "2",
                                       "--idle-ms", "700", "--max-clients", "16",
                                       "--", "-l", "0,1", "--", "-a", "0,198.18.0.1"])
        self.assertEqual(server.env, dict(EVALSYNC_EXPERIMENT_ID="knot-x", EVALSYNC_CLIENT_ID="knot",
                                          KNOT_MUX_STATS=str(ctx.work / "gate-owner-stats.json")))
        linux = self.context(stack="linux", owners=1)
        self.assertNotIn("--", self.plugin.server(linux).argv)

    def test_ready_needs_the_marker_and_evalsync_measurement(self):
        ctx = self.context()
        log = self.tmp / "server.log"
        ctx.server = case.Running(None, log)
        log.write_text("EAL: probing\n")
        state = ctx.work / "evalsync.json"
        state.write_text(json.dumps(dict(listening=True, measuring=True)))
        self.assertFalse(self.plugin.ready(ctx))
        log.write_text("EAL: probing\nKnot DNS 3.6.2 backend=iip workers=1 ready\n")
        state.write_text(json.dumps(dict(listening=True, measuring=False)))
        self.assertFalse(self.plugin.ready(ctx))
        state.write_text(json.dumps(dict(listening=True, measuring=True)))
        self.assertTrue(self.plugin.ready(ctx))
        self.assertEqual(ctx.knot["owners"]["ready"], 1)
        self.assertEqual(ctx.knot["owners"]["evidence"], "backend=iip workers=1 ready")
        # Another stack's marker is no evidence.
        other = self.context(stack="tas")
        other.server = ctx.server
        self.assertFalse(self.plugin.ready(other))

    def sync_state(self, ctx, **state):
        (ctx.work / "evalsync.json").write_text(json.dumps(dict(dict(measuring=True, ended=True, done=True,
                                                                    measurement_done=True), **state)))

    def test_two_owners_stop_on_sigint_and_one_on_sigterm(self):
        for owners, sig in ((1, SIGTERM), (2, SIGINT)):
            with self.subTest(owners=owners):
                ctx = self.context(stack="tas", owners=owners)
                self.sync_state(ctx)
                self.assertEqual(self.plugin.stop(ctx), [])
                self.assertEqual(ctx.signals, [(sig, 20)])
                server = json.loads((ctx.out / "server.json").read_text())
                self.assertEqual(server["stop"], dict(signal=sig.name, exit_status=0))
                self.assertTrue(server["evalsync"]["done"])

    def test_unclean_exit_or_missing_evalsync_end_are_problems(self):
        ctx = self.context()
        ctx.exit_status = 1
        self.sync_state(ctx)
        self.assertTrue(any("exited with status 1" in p for p in self.plugin.stop(ctx)))
        for state, status in ((dict(done=False), 0), (dict(measurement_done=False), 0), ({}, 1)):
            with self.subTest(state=state, status=status):
                ctx = self.context()
                ctx.sync_status = status
                self.sync_state(ctx, **state)
                self.assertTrue(any("evalsync end/stop missing" in p for p in self.plugin.stop(ctx)))

    def test_linux_must_release_its_address_and_port(self):
        ctx = self.context(stack="linux", owners=1)
        self.sync_state(ctx)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            ctx.ports = [probe.getsockname()[1]]
        self.assertEqual(self.plugin.stop(ctx), [])
        self.assertTrue(json.loads((ctx.out / "server.json").read_text())["released"])
        with socket.socket() as holder:
            holder.bind(("127.0.0.1", 0))
            holder.listen()
            ctx.ports = [holder.getsockname()[1]]
            problems = self.plugin.stop(ctx)
        self.assertTrue(any("cannot be bound after the server" in p for p in problems), problems)

    def report(self, **changes):
        report = dict(protocol_valid_replies=177, capacity=dict(attempts=40, established=40, handshake_resets=0,
                                                                established_rejections=8, rejections=8, admitted=32,
                                                                expired=32),
                      churn_completed_valid_replies=0, churn_errors=0, passed=True)
        report.update(changes)
        return dict(code=0, output="", report=report)

    def test_verdict(self):
        ctx = self.context()
        ctx.knot["owners"]["ready"] = 2
        self.assertEqual(self.plugin.verdict(ctx, self.report()), [])
        self.assertTrue(self.plugin.verdict(ctx, dict(code=1, output="Traceback", report=None)))
        self.assertTrue(self.plugin.verdict(ctx, self.report(passed=False, error="AssertionError: wrong AA")))
        over = self.report()
        over["report"]["capacity"]["admitted"] = 33
        self.assertTrue(any("beyond the cap" in p for p in self.plugin.verdict(ctx, over)))
        ctx.knot["owners"]["ready"] = 1
        self.assertTrue(any("reported 1 ready" in p for p in self.plugin.verdict(ctx, self.report())))
        seastar = self.context(stack="seastar", owners=2, config=dict(churn=2 * 65536 + 1024))
        seastar.knot["owners"]["ready"] = 2
        self.assertTrue(any("churn incomplete" in p for p in self.plugin.verdict(seastar, self.report())))
        self.assertTrue(self.plugin.verdict(seastar, self.report(churn_completed_valid_replies=132096, churn_errors=1)))
        self.assertEqual(self.plugin.verdict(seastar, self.report(churn_completed_valid_replies=132096)), [])
        linux = self.context(stack="linux", owners=2)
        linux.knot.update(owners=dict(requested=2, ready=2), kernel_listeners=1)
        self.assertTrue(any("kernel listeners" in p for p in self.plugin.verdict(linux, self.report())))
        linux.knot["kernel_listeners"] = 2
        self.assertEqual(self.plugin.verdict(linux, self.report()), [])

    def test_kernel_listeners_counts_the_processs_listening_sockets_on_the_port(self):
        guest_module = type(self.plugin).ready.__globals__
        sockets = []
        try:
            for _ in range(2):
                listener = socket.socket()
                sockets.append(listener)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                listener.bind(("127.0.0.1", sockets[0].getsockname()[1] if len(sockets) > 1 else 0))
                listener.listen()
            port = sockets[0].getsockname()[1]
            connected = socket.create_connection(("127.0.0.1", port))
            sockets.append(connected)
            self.assertEqual(guest_module["kernel_listeners"](os.getpid(), port), 2)
            self.assertEqual(guest_module["kernel_listeners"](os.getpid(), port + 1 if port < 65535 else 1), 0)
        finally:
            for sock in sockets:
                sock.close()


class FakeProc:
    pid = 4242

    def __init__(self, code=None):
        self.code = code

    def poll(self):
        return self.code


GATE_TOKEN = "ntcp-4-gate-before-stop"
COUNTERS = {name: 0 for name in (*stacks.native.LIMITED_COUNTERS, *stacks.native.LOSS_COUNTERS,
                                 *stacks.native.CHECKSUM_COUNTERS,
                                 *stacks.native.DEVIATION_COUNTERS, *stacks.native.GROUP_COUNTERS,
                                 *stacks.native.MEMBER_MEMORY_COUNTERS, *stacks.native.AUTOCORK_COUNTERS,
                                 *stacks.native.RECEIVE_MEMORY_COUNTERS, *stacks.native.RX_FRAME_COUNTERS,
                                 *stacks.native.ICMP_COUNTERS)}
COUNTERS.update(discarded=0, drops=dict.fromkeys(stacks.native.NTCP_DROP_REASONS, 0), drop_events_lost=0)
# The owners' shared buffer memory as the shim records it (stacks/ntcp/src/lib.rs GroupMemory).
BUFFER_MEMORY = dict(low=1 << 19, pressure=3 << 18, max=1 << 20, batch_bytes=1 << 20)


def ntcp_status(owners, state="running", listening=lambda owner: [5353], token=None, counters=lambda owner: {},
                shim=None, lcores=stacks.native.NTCP_LCORES, autocorking=True):
    """An ntcp-mux-status-v4 status of <owners> in <state> with the shim's EAL lcores <lcores> and
    <autocorking>, its snapshot answering <token> (None: none) with the shim counts <shim> (None: an idle owner's)."""
    if shim is None:
        shim = dict({name: 0 for name in stacks.native.NTCP_SHIM_COUNTS},
                    events_per_wait={bucket: 0 for bucket in stacks.native.NTCP_EVENT_BUCKETS},
                    received_per_drive={bucket: 0 for bucket in stacks.native.NTCP_RECEIVE_BUCKETS},
                    **QUIET_HISTOGRAMS)
    def member(owner):
        found = dict(COUNTERS, **counters(owner))
        finished = state == "finished"
        refusals = dict(eaddrnotavail=0, emfile=0, enomem=0)
        return dict(owner=owner, address="198.18.0.1", state=state, max_buffer_bytes=1 << 20,
                    buffer_floor=1 << 16, tcp_segmentation=None,
                    listening=[] if finished else listening(owner), backlogs={},
                    counters=found if finished else None, refusals=refusals if finished else None,
                    shim=None, snapshot=None if token is None else dict(token=token, counters=found,
                                                                        refusals=refusals, shim=shim))
    return dict(schema=stacks.native.NTCP_STATUS_SCHEMA, address="198.18.0.1", owners=owners, threads=owners,
                steering=dict(mode="rss"), tso=dict(requested=True, active=False),
                checksum_offload=dict(requested=True, rx=True, tx=True), lcores=lcores,
                autocorking=autocorking, build={},
                memory_bytes=None, memory_source="ntcp", buffer_memory=BUFFER_MEMORY,
                members=[member(o) for o in range(owners)])


def xylem_result(profile, throughput):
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
            "worker_threads": [{"thread_id": t, "memory_policy": "none", "memory_nodes": []} for t in group["threads"]]}


class MeasureTest(unittest.TestCase):
    """measure() at a fake context of a measured ntcp-4 case: the gate's launch stopped and judged,
    the measurement's started with its own limits, its readiness, the probe and the sweep."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.plugin = case.load_plugin(HERE / "guest.py")
        ctx = self.ctx = FakeContext(self.tmp, stack="ntcp", owners=4)
        ctx.config = HOST.guest_config(replace(CASES["ntcp-4"], measure=True), {})
        ctx.config["measure_seconds"]["ready"] = 0.5
        ctx.server_address, ctx.client_address = "198.18.0.1", "198.18.0.2"
        ctx.paths["roots"]["load"] = str(self.tmp)
        ctx.native = dict(env={}, args=[], status=str(self.tmp / "ntcp-status.json"),
                          lcores=stacks.native.NTCP_LCORES, autocorking=stacks.native.NTCP_AUTOCORKING)
        ctx.load_hook = None
        # the client phase (ntcp-4's churn) ended long ago: its TIME-WAIT is over
        ctx.knot = dict(config=str(self.tmp / "knot.conf"), owners=dict(requested=4, ready=4),
                        evalsync=dict(experiment="knot-x", client="knot"), client_ended_monotonic=time.monotonic() - 1000)
        (ctx.work / "evalsync.json").write_text(json.dumps(dict(measuring=True, ended=True, done=True,
                                                                measurement_done=True)))
        # the gate's launch, running, and its status
        (self.tmp / "gate.log").write_text("Knot DNS 3.6.2 backend=ntcp workers=4 ready\n")
        ctx.server = case.Running(FakeProc(), self.tmp / "gate.log")
        # the gate's owners answer the snapshot asked for before its stop; its stop leaves them finished
        self.gate_token, self.gate_counters, self.gate_shim = GATE_TOKEN, lambda owner: {}, None
        self.gate_lcores = stacks.native.NTCP_LCORES
        self.write_status(ntcp_status(4, token=self.gate_token))
        ctx.stop_server = self.stop_server
        ctx.client_argv = lambda argv, cpus=None: argv
        ctx.restart_server, ctx.run = self.restart_server, self.run_probe
        ctx.measure_results = self.results
        ctx.record_measure_window = lambda name, start, end: self.windows.append(name)
        self.launches, self.probes, self.profiles, self.points, self.windows = [], [], [], [], []
        self.ready_line, self.exit_code = "Knot DNS 3.6.2 backend=ntcp workers=4 ready\n", None
        self.listening = lambda owner: [5353]
        self.probe_report = dict(passed=True, questions=[], problems=[])

    def write_status(self, status):
        Path(self.ctx.native["status"]).write_text(json.dumps(status))

    def stop_server(self, sig=SIGTERM, seconds=None):
        ctx = self.ctx
        if not self.launches:
            self.write_status(dict(ntcp_status(4, "finished", token=self.gate_token, counters=self.gate_counters,
                                               autocorking=ctx.native["autocorking"], shim=self.gate_shim,
                                               lcores=self.gate_lcores), gate=True))
        return FakeContext.stop_server(ctx, sig, seconds)

    def restart_server(self, sig, seconds):
        """As the case phase's: the stopped server's status, then the plugin's server() started."""
        # the gate's status and snapshot request are gone: the next launch answers none of them
        status = Path(self.ctx.native["status"])
        self.assertFalse(status.exists() or Path(f"{status}.snapshot").exists())
        server = self.plugin.server(self.ctx)
        self.launches.append((sig, seconds, server))
        log = self.tmp / f"server-{len(self.launches)}.log"
        log.write_text(self.ready_line)
        self.write_status(ntcp_status(4, listening=self.listening))
        self.ctx.server = case.Running(FakeProc(self.exit_code), log)
        return 0

    def run_probe(self, argv, name, seconds):
        self.assertEqual(name, "measure-probe")
        self.probes.append((argv, seconds))
        Path(argv[argv.index("--output") + 1]).write_text(json.dumps(self.probe_report))
        return (0 if self.probe_report["passed"] else 1), ""

    def results(self, **fields):
        self.points[:] = fields["points"]

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        profile = profile_toml.loads(Path(argv[-1]).read_text())
        self.profiles.append(profile)
        Path(profile["output"]["file"]).write_text(json.dumps(xylem_result(profile, 1000.0 + len(self.profiles))))
        return 0, ""

    def run_measure(self):
        with patch.object(load, "bounded", side_effect=self.bounded):
            return self.plugin.measure(self.ctx)

    def test_the_gate_stops_and_the_measurement_launch_serves_the_dns_load(self):
        self.assertEqual(self.run_measure(), [])
        ctx = self.ctx
        # the gate's launch: its counter snapshot, SIGTERM for four owners, its exit and evalsync's end and
        # its final status judged, that status kept
        self.assertEqual((ctx.knot["gate_snapshot"]["token"], ctx.knot["gate_snapshot"]["unanswered"]),
                         (GATE_TOKEN, []))
        self.assertEqual(ctx.signals, [(SIGTERM, 20)])
        self.assertEqual(ctx.knot["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertTrue(ctx.knot["evalsync"]["done"])
        self.assertEqual(ctx.knot["gate_deviations"], [])
        self.assertTrue(json.loads((ctx.out / "gate-ntcp-status.json").read_text())["gate"])
        # the measurement's launch: the same owners, its own limits and statistics, no evalsync
        ((sig, seconds, server),) = self.launches
        self.assertEqual((sig, seconds), (SIGTERM, 20))
        argv = server.argv
        self.assertEqual([argv[argv.index(flag) + 1] for flag in ("--workers", "--max-clients", "--idle-ms")],
                         ["4", "1024", "30000"])
        self.assertEqual(server.env, dict(KNOT_MUX_STATS=str(ctx.work / "owner-stats.json")))
        record = ctx.knot["measure"]
        self.assertEqual((record["started"], record["argv"], record["ready"]["owners"]), (True, argv, 4))
        self.assertEqual(record["limits"], dict(max_clients=1024, idle_ms=30000))
        # the probe: every question of the load, from the client VF
        ((probe, probe_seconds),) = self.probes
        self.assertEqual(probe[probe.index("probe") - 1], str(HERE / "knot_load.py"))
        self.assertEqual([probe[probe.index(flag) + 1] for flag in ("--address", "--client-address", "--port")],
                         ["198.18.0.1", "198.18.0.2", "5353"])
        self.assertEqual((probe_seconds, record["probe"]["passed"]), (30, True))
        # the sweep: both workloads, DNS over TCP on the port, one query in flight per connection
        self.assertEqual((len(self.points), len(self.windows), len(self.profiles)), (10, 10, 20))
        self.assertEqual([p["window"] for p in self.points][::5], ["pairs-closed-loop-1", "wildcard-closed-loop-1"])
        self.assertEqual([p["names"] for p in self.points], ["exact"] * 5 + ["wildcard"] * 5)
        for profile in self.profiles:
            group = profile["traffic_groups"][0]
            self.assertEqual((group["protocol"], group["transport"], group["target"],
                              group["max_pending_per_connection"]), ("dns", "tcp", "198.18.0.1:5353", 1))
            self.assertIn(group["protocol_config"], list(knot_load.WORKLOADS.values()))
            self.assertEqual(group["protocol_config"]["nxdomain"], "error")
        self.assertTrue(all(p["valid"] for p in self.points))
        # no statistics file: unplaced by the owners, no problem
        self.assertTrue(all(p["owner_stats"]["owners"] is None for p in self.points))
        # stop() then stops the measurement's launch, with no evalsync of its own
        ctx.sync_status = 1
        self.assertEqual(self.plugin.stop(ctx), [])
        self.assertEqual(ctx.signals, [(SIGTERM, 20), (SIGTERM, 20)])
        server_json = json.loads((ctx.out / "server.json").read_text())
        self.assertEqual(server_json["measure"]["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertEqual(server_json["stop"], dict(signal="SIGTERM", exit_status=0))

    def test_the_owners_statistics_place_every_point(self):
        seen = []
        self.ctx.load_hook = ["observer"]
        with patch.object(load, "sweep", side_effect=lambda ctx, name, port, workloads, first=():
                          seen.append((name, port, workloads, first)) or []):
            self.assertEqual(self.plugin.measure(self.ctx), [])
        ((name, port, workloads, first),) = seen
        self.assertEqual((name, port, [w.name for w in workloads]), ("knot", 5353, ["pairs", "wildcard"]))
        self.assertEqual([(w.protocol, w.pending) for w in workloads], [("dns", 1)] * 2)
        self.assertEqual([type(hook) for hook in first], [load.OwnerStats])
        self.assertEqual((first[0].path, first[0].counters), (self.ctx.work / "owner-stats.json", ("accepted",)))
        self.assertEqual(self.ctx.load_hook, ["observer"])

    def test_an_unclean_gate_stop_measures_nothing(self):
        self.ctx.exit_status = 1
        problems = self.run_measure()
        self.assertEqual(problems, ["the gate's launch: knot-bench exited with status 1 on SIGTERM, not cleanly"])
        self.assertEqual((self.launches, self.probes, self.profiles), ([], [], []))
        # stop() has no launch left to stop
        self.assertEqual(self.plugin.stop(self.ctx), [])
        self.assertEqual(self.ctx.signals, [(SIGTERM, 20)])

    def test_the_gates_ntcp_counters_are_judged(self):
        self.gate_counters = lambda owner: dict(listen_drops=3) if owner == 1 else dict(time_wait_overflows=2)
        problems = self.run_measure()
        self.assertEqual(problems, ["the gate's launch: ntcp owner 1: listen_drops = 3"])
        self.assertEqual((self.launches, self.profiles), ([], []))
        self.assertEqual([(d["owner"], d["counter"], d["value"]) for d in self.ctx.knot["gate_deviations"]],
                         [(0, "time_wait_overflows", 2), (2, "time_wait_overflows", 2), (3, "time_wait_overflows", 2)])
        # owners that never answer the snapshot fail the gate's launch too
        self.setUp()
        self.gate_token = None
        self.write_status(ntcp_status(4))
        with patch.object(stacks.native, "NTCP_SNAPSHOT_SECONDS", 0.05):
            problems = self.run_measure()
        self.assertEqual(problems, [f"the gate's launch: ntcp owner {o} did not answer the counter snapshot"
                                    for o in range(4)])
        self.assertEqual(self.ctx.knot["gate_snapshot"]["unanswered"], [0, 1, 2, 3])

    def test_the_gate_is_judged_on_the_configurations_autocorking(self):
        # the no-autocork diagnostic: its status names the configuration's setting and passes the gate
        self.ctx.native["autocorking"] = False
        self.assertEqual(self.run_measure(), [])
        self.assertEqual(len(self.launches), 1)
        # an owner that autocorked with autocorking off fails it
        self.setUp()
        self.ctx.native["autocorking"] = False
        self.gate_counters = lambda owner: dict(autocorked=2)
        self.assertEqual(self.run_measure(), [f"the gate's launch: ntcp owner {o}: 2 pushes autocorked with "
                                              "autocorking off" for o in range(4)])
        self.assertEqual(self.launches, [])

    def test_the_gate_is_judged_on_the_configurations_eal_lcores(self):
        # a configuration of an EAL lcore per owner: its status names it and passes the gate
        self.ctx.native["lcores"] = self.gate_lcores = stacks.native.NTCP_OWNER_LCORES
        self.assertEqual(self.run_measure(), [])
        self.assertEqual(len(self.launches), 1)
        # a status of other lcores than the configuration's fails it
        self.setUp()
        self.gate_lcores = stacks.native.NTCP_OWNER_LCORES
        self.assertEqual(self.run_measure(), ["the gate's launch: ntcp's status names EAL lcores 'owners', the "
                                              "configuration 'main'"])
        self.assertEqual(self.launches, [])

    def test_the_measurement_launch_must_serve_on_every_owner(self):
        self.listening = lambda owner: [] if owner == 3 else [5353]
        problems = self.run_measure()
        self.assertEqual(len(problems), 1)
        self.assertIn("was not ready in 0.5 s: owner 3 does not listen on 5353", problems[0])
        self.assertEqual((self.probes, self.profiles), ([], []))
        self.setUp()
        self.ready_line = "EAL: probing\n"
        self.assertIn("no ready line", self.run_measure()[0])
        self.setUp()
        self.ready_line = "Knot DNS 3.6.2 backend=ntcp workers=2 ready\n"
        self.assertEqual(self.run_measure(), ["the measurement's knot-bench reported 2 owners ready, 4 requested"])
        self.setUp()
        self.exit_code = 1
        self.assertIn("exited with status 1 before it was ready", self.run_measure()[0])

    def test_after_a_churn_the_probe_waits_until_the_clients_time_wait_is_over(self):
        self.assertEqual(self.ctx.config["measure_seconds"]["time_wait"], 65)
        self.ctx.knot["client_ended_monotonic"] = time.monotonic() - 64.7
        probed = []
        run_probe = self.ctx.run
        self.ctx.run = lambda *args: probed.append(time.monotonic()) or run_probe(*args)
        self.assertEqual(self.run_measure(), [])
        record = self.ctx.knot["measure"]["time_wait"]
        self.assertEqual(record["seconds"], 65)
        self.assertTrue(0.1 < record["waited"] <= 0.3, record)
        self.assertGreaterEqual(probed[0], self.ctx.knot["client_ended_monotonic"] + 65)
        # long over: no wait
        self.setUp()
        self.assertEqual(self.run_measure(), [])
        self.assertEqual(self.ctx.knot["measure"]["time_wait"], dict(seconds=65, waited=0.0))
        # no churn (linux): nothing to wait for, nothing recorded
        self.setUp()
        self.ctx.config["measure_seconds"]["time_wait"] = 0
        del self.ctx.knot["client_ended_monotonic"]
        self.assertEqual(self.run_measure(), [])
        self.assertNotIn("time_wait", self.ctx.knot["measure"])

    def test_a_churn_whose_client_end_is_unknown_measures_nothing(self):
        del self.ctx.knot["client_ended_monotonic"]
        self.assertEqual(self.run_measure(), ["the client phase's end is unknown: cannot wait out the churn's "
                                              "TIME-WAIT"])
        self.assertEqual((self.probes, self.profiles), ([], []))

    def test_the_client_phase_records_its_end(self):
        (self.tmp / "client").mkdir()
        ctx = FakeContext(self.tmp / "client", stack="ntcp", owners=4)
        ctx.knot = dict(owners=dict(requested=4, ready=4))
        ctx.client_argv = lambda argv, cpus=None: argv
        ctx.run = lambda argv, name, seconds: (0, "")
        before = time.monotonic()
        self.plugin.client(ctx)
        self.assertTrue(before <= ctx.knot["client_ended_monotonic"] <= time.monotonic())

    def client_phase(self, capture):
        """client() of an ntcp-1 case with the capture on or off: (ctx, events, snapshot mock)."""
        (self.tmp / "client").mkdir()
        ctx = FakeContext(self.tmp / "client", stack="ntcp", owners=1, config=dict(capture=capture),
                          native=dict(env={}, args=[], status=str(self.tmp / "client-status.json")))
        Path(ctx.native["status"]).write_text(json.dumps(ntcp_status(1, token="ntcp-1-before-client")))
        ctx.server_address, ctx.client_address = "198.18.0.1", "198.18.0.2"
        ctx.client_interface = "enp0s4"
        ctx.knot = dict(owners=dict(requested=1, ready=1))
        events, capture_proc = [], FakeProc()
        ctx.client_argv = lambda argv, cpus=None: events.append(("argv", cpus, argv)) or argv

        def start(argv, name):
            log = ctx.work / f"{name}.log"
            log.write_text("tcpdump: listening on enp0s4\n")
            events.append(("start", name))
            return capture_proc, log

        def wait(proc, seconds):
            self.assertIs(proc, capture_proc)
            events.append(("wait", seconds))
            return 0

        ctx.start, ctx.wait = start, wait
        ctx.signal = lambda proc, sig: events.append(("signal", sig))
        ctx.run = lambda argv, name, seconds: events.append(("run", name)) or (0, "")
        with patch.object(stacks.native, "snapshot", return_value=(None, [], 0.01)) as snapshot:
            self.plugin.client(ctx)
        return ctx, events, snapshot

    def test_the_client_phase_runs_under_the_capture_when_asked(self):
        ctx, events, snapshot = self.client_phase(True)
        snapshot.assert_called_once_with(ctx.native, "ntcp-1-before-client")
        self.assertEqual(ctx.knot["before_client_snapshot"],
                         dict(token="ntcp-1-before-client", unanswered=[], seconds=0.01))
        self.assertTrue((ctx.out / "before-client-ntcp-status.json").exists())
        self.assertEqual([e[:2] if e[0] != "argv" else e[0] for e in events],
                         ["argv", ("start", "client-capture"), "argv", ("run", "client"), ("signal", SIGTERM),
                          ("wait", 10)])
        _, cpus, argv = events[0]
        self.assertEqual(cpus, ctx.cpus["observer"])
        self.assertEqual(argv[0], str(Path(ctx.paths["roots"]["guest"]) / "bin/knot-tcpdump"))
        self.assertEqual(argv[-1], "tcp and host 198.18.0.1 and port 5353")
        self.assertIn("--immediate-mode", argv)
        self.assertEqual(argv[argv.index("-s") + 1], str(14 + 60 + 60))
        self.assertEqual(argv[argv.index("-w") + 1], str(ctx.out / "client.pcap"))
        self.assertEqual(ctx.knot["capture"]["exit_status"], 0)

    def test_without_the_capture_only_the_client_runs(self):
        ctx, events, _ = self.client_phase(False)
        self.assertEqual([e[0] for e in events], ["argv", "run"])
        self.assertNotIn("capture", ctx.knot)

    def test_a_failed_probe_stops_before_the_load(self):
        self.probe_report = dict(passed=False, questions=[], problems=["www.example.test. A: rcode SERVFAIL, not NOERROR"])
        self.assertEqual(self.run_measure(), ["the load's probe: www.example.test. A: rcode SERVFAIL, not NOERROR"])
        self.assertEqual(self.profiles, [])
        self.assertFalse(self.ctx.knot["measure"]["probe"]["passed"])


def drops(**counts):
    """An owner's counters with the discards <counts> by reason over none, and their sum as discarded."""
    return dict(discarded=sum(counts.values()), drops=dict(COUNTERS["drops"], **counts), drop_events_lost=0)


class ChurnTest(unittest.TestCase):
    """A churn's client of its own after the protocol phase's and, on ntcp, the owners' discards across it:
    NO_SOCKET and TCP_RESET must stay flat, every other reason is only recorded."""
    CHURN = 2 * 65536 + 1024

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.plugin = case.load_plugin(HERE / "guest.py")

    def context(self, stack="ntcp", protocol=True, churned=True):
        """client() of a <stack>-2 case with a churn whose protocol phase passes if <protocol> and whose churn
        passes if <churned>: the context and the commands run, each (name, argv, seconds)."""
        directory = self.tmp / f"ctx-{len(list(self.tmp.iterdir()))}"
        directory.mkdir()
        native = dict(env={}, args=[], status=str(directory / "ntcp-status.json")) if stack == "ntcp" else None
        ctx = FakeContext(directory, stack=stack, owners=2, native=native, config=dict(churn=self.CHURN))
        if native:
            Path(native["status"]).write_text(json.dumps(ntcp_status(2)))
        ctx.knot = dict(owners=dict(requested=2, ready=2))
        ctx.client_argv = lambda argv, cpus=None: argv
        runs = []

        def run(argv, name, seconds):
            runs.append((name, argv, seconds))
            churn = name == "churn"
            passed = churned if churn else protocol
            report = dict(churn_completed_valid_replies=self.CHURN if passed else 7, churn_errors=0 if passed else 1)
            if not churn:
                report = dict(protocol_valid_replies=177, capacity=dict(admitted=8), churn_completed_valid_replies=0,
                              churn_errors=0)
            report.update(passed=passed, **({} if passed else dict(error="TimeoutError: timed out")))
            Path(argv[argv.index("--output") + 1]).write_text(json.dumps(report))
            return (0 if passed else 1), f"{name} output\n"

        ctx.run = run
        return ctx, runs

    def snapshots(self, before, after, answering=(0, 1)):
        """The snapshot mock's results: before the client phase, then the statuses whose owners <answering> answer
        the churn's tokens with the counters <before> and <after> ({owner: counters})."""
        def status(token, counters):
            found = ntcp_status(2, token=token, counters=lambda owner: counters.get(owner, {}))
            for member in found["members"]:
                if member["owner"] not in answering:
                    member["snapshot"] = None
            return found
        return [(None, [], 0.01), (status("ntcp-2-before-churn", before), [], 0.01),
                (status("ntcp-2-after-churn", after), [], 0.02)]

    def client(self, ctx, results=((None, [], 0.01),)):
        with patch.object(stacks.native, "snapshot", side_effect=list(results)) as snapshot:
            result = self.plugin.client(ctx)
        return result, snapshot

    def test_the_churn_runs_apart_between_the_owners_snapshots(self):
        ctx, runs = self.context()
        before, after = {0: drops(NO_SOCKET=3, TCP_RESET=1)}, {0: drops(NO_SOCKET=3, TCP_RESET=1, TCP_CLOSE=2),
                                                               1: drops(TCP_INVALID_SYN=5)}
        result, snapshot = self.client(ctx, self.snapshots(before, after))
        # the protocol phase's client as before, without the churn, then the churn's alone
        self.assertEqual([name for name, _, _ in runs], ["client", "churn"])
        protocol, churn = runs[0][1], runs[1][1]
        self.assertNotIn("--churn", protocol)
        self.assertEqual(protocol[protocol.index("--output") + 1], str(ctx.out / "client.json"))
        self.assertEqual(churn[churn.index("--churn") + 1:], [str(self.CHURN), "--churn-seconds", "600", "--churn-only"])
        self.assertEqual(churn[churn.index("--output") + 1], str(ctx.out / "churn.json"))
        self.assertEqual(runs[0][2], 120)
        self.assertTrue(110 < runs[1][2] <= 120, runs[1][2])
        # the snapshots before (with the before-client one) and after the churn, their statuses kept
        self.assertEqual([c.args for c in snapshot.call_args_list],
                         [(ctx.native, f"ntcp-2-{phase}") for phase in ("before-client", "before-churn", "after-churn")])
        for phase in ("before", "after"):
            self.assertTrue((ctx.out / f"{phase}-churn-ntcp-status.json").exists())
            self.assertEqual(ctx.knot[f"{phase}_churn_snapshot"]["token"], f"ntcp-2-{phase}-churn")
        # discards of other reasons across it, and the protocol phase's before it, are only recorded
        self.assertEqual(ctx.knot["churn_drops"], dict(
            flat=["NO_SOCKET", "TCP_RESET"],
            owners={"0": dict(reasons=dict(TCP_CLOSE=2), total=2, events_lost=0),
                    "1": dict(reasons=dict(TCP_INVALID_SYN=5), total=5, events_lost=0)},
            summed=dict(reasons=dict(TCP_CLOSE=2, TCP_INVALID_SYN=5), total=7, events_lost=0), notes=[],
            problems=[]))
        self.assertEqual(result["code"], 0)
        self.assertEqual(result["report"], dict(protocol_valid_replies=177, capacity=dict(admitted=8),
                                                churn_completed_valid_replies=self.CHURN, churn_errors=0, passed=True))
        self.assertEqual(result["output"], "client output\nchurn output\n")
        self.assertEqual(self.plugin.verdict(ctx, result), [])
        self.assertTrue(json.loads((ctx.out / "server.json").read_text())["churn_drops"])

    def test_no_socket_or_tcp_reset_discards_across_the_churn_fail_the_case(self):
        for reason in ("NO_SOCKET", "TCP_RESET"):
            with self.subTest(reason=reason):
                ctx, _ = self.context()
                result, _ = self.client(ctx, self.snapshots({}, {1: drops(**{reason: 4, "TCP_CLOSE": 1})}))
                problem = (f"ntcp owner 1: 4 {reason} discards across the churn (fresh SYNs to the client's reused "
                           f"ports must reach the listener)")
                self.assertEqual(ctx.knot["churn_drops"]["problems"], [problem])
                self.assertEqual(self.plugin.verdict(ctx, result), [problem])
        # an owner without both snapshots is a problem too
        ctx, _ = self.context()
        result, _ = self.client(ctx, self.snapshots({}, {}, answering=(0,)))
        self.assertEqual(self.plugin.verdict(ctx, result), [
            "ntcp owner 1 did not answer the counter snapshot before the churn"])
        self.assertIsNone(ctx.knot["churn_drops"]["owners"]["1"])

    def test_a_failed_churn_is_incomplete_and_keeps_its_error(self):
        ctx, runs = self.context(churned=False)
        result, _ = self.client(ctx, self.snapshots({}, {}))
        self.assertEqual(result["code"], 1)
        self.assertEqual(result["report"]["error"], "TimeoutError: timed out")
        self.assertFalse(result["report"]["passed"])
        self.assertEqual(self.plugin.verdict(ctx, result), [
            "the DNS client failed (1): TimeoutError: timed out",
            f"churn incomplete: 7 of {self.CHURN} replies, 1 errors"])

    def test_a_failed_protocol_phase_runs_no_churn(self):
        ctx, runs = self.context(protocol=False)
        result, snapshot = self.client(ctx)
        self.assertEqual([name for name, _, _ in runs], ["client"])
        snapshot.assert_called_once_with(ctx.native, "ntcp-2-before-client")
        self.assertNotIn("churn_drops", ctx.knot)
        self.assertTrue(any("churn incomplete" in p for p in self.plugin.verdict(ctx, result)))

    def test_a_stack_without_a_status_file_churns_without_snapshots(self):
        ctx, runs = self.context(stack="seastar")
        result, snapshot = self.client(ctx)
        self.assertEqual([name for name, _, _ in runs], ["client", "churn"])
        snapshot.assert_not_called()
        self.assertNotIn("churn_drops", ctx.knot)
        self.assertEqual(self.plugin.verdict(ctx, result), [])


def knotd_layout(launched, workers, online=52):
    """knotd's threads (guest.knotd_threads()) as it places them, launched on the CPUs `launched` (knot_zones'
    docstring): its main thread, background worker, event scheduler and the rest on those, its UDP worker on CPU 0
    and TCP worker k, waiting on listener 9000 + k, on CPU k modulo its `online` CPUs."""
    return ([dict(tid=100 + i, cpus=list(launched), listener=None) for i in range(5)]
            + [dict(tid=200, cpus=[0], listener=None)]
            + [dict(tid=201 + k, cpus=[k % online], listener=9000 + k) for k in range(workers)])


class PlacementTest(unittest.TestCase):
    """Where the stock case's knotd runs its threads: read from /proc (a fake one, and this process's), judged
    against the case's target CPUs."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.guest = type(case.load_plugin(HERE / "guest.py")).ready.__globals__

    def test_knotds_placement_passes_on_target_cpus_0_to_n_minus_1(self):
        for workers in (1, 2, 4):
            with self.subTest(workers=workers):
                target = list(range(workers))
                self.assertEqual(self.guest["placement_problems"](knotd_layout(target, workers), target, workers), [])

    def test_knotds_placement_fails_on_a_site_like_target(self):
        # a bare-metal site's owner CPUs: knotd launched there still pins its workers to CPUs 0 and 1
        outside, tcp = self.guest["placement_problems"](knotd_layout([2, 3], 2), [2, 3], 2)
        self.assertIn("knotd threads may run outside the target CPUs 2,3 (knotd pins TCP worker k to the absolute "
                      "CPU k and its UDP worker to CPU 0", outside)
        self.assertTrue(outside.endswith(": thread 200 on 0; thread 201 on 0; thread 202 on 1"), outside)
        self.assertEqual(tcp, "knotd's TCP workers may run on [[0], [1]], not 2 pinned one to each target CPU 2,3")

    def test_tcp_workers_unpinned_missing_or_sharing_a_cpu_fail(self):
        problems = self.guest["placement_problems"]
        target = [0, 1, 2, 3]
        unpinned = [dict(thread, cpus=target) if thread["listener"] else thread for thread in knotd_layout(target, 4)]
        missing = knotd_layout(target, 4)[:-1]
        shared = knotd_layout(target, 4, online=2)
        for name, threads in (("unpinned", unpinned), ("missing", missing), ("shared", shared)):
            with self.subTest(name):
                (problem,) = problems(threads, target, 4)
                self.assertTrue(problem.startswith("knotd's TCP workers may run on "), problem)
                self.assertTrue(problem.endswith(", not 4 pinned one to each target CPU 0,1,2,3"), problem)

    def test_knotd_threads_reads_each_threads_cpus_and_the_listener_its_epoll_wait_watches(self):
        port, base = 5353, self.tmp / "4242"
        tasks = {100: ("0-1", "230 0x0 0x0 0x7ffd 0x0 0x0 0x0 0x7ffd 0x79a7"),
                 101: ("0-1", "202 0x5 0x189 0x2 0x0 0x0 0xffffffff 0x79a7 0x79a7"),  # arg0 a listener, no epoll
                 102: ("0", "232 0xa 0x79a7 0x1 0x3e8 0x0 0x0 0x79a7 0x79a7"),  # an epoll of a UDP socket
                 103: ("0", "232 0xb 0x79a7 0x100 0x7d0 0x0 0x0 0x79a7 0x79a7"),  # an epoll of the listener
                 104: ("1", "running"),
                 105: ("2", "-1 0x7ffd 0x79a7"),
                 106: ("3", "232 0xc 0x79a7 0x100 0x7d0 0x0 0x0 0x79a7 0x79a7")}  # another port's listener
        for tid, (cpus, call) in tasks.items():
            (base / "task" / str(tid)).mkdir(parents=True)
            (base / "task" / str(tid) / "status").write_text(
                f"Name:\tknotd\nCpus_allowed:\tf\nCpus_allowed_list:\t{cpus}\nMems_allowed_list:\t0\n")
            (base / "task" / str(tid) / "syscall").write_text(call + "\n")
        (base / "task/107").mkdir()  # exited while read
        (base / "net").mkdir()
        row = "   {}: 0100007F:{:04X} 00000000:0000 {} 00000000:00000000 00:00000000 00000000  1000        0 {} 1 0"
        (base / "net/tcp").write_text("\n".join(["  sl  local_address rem_address   st ...",
                                                row.format(0, port, "0A", 9000), row.format(1, port + 1, "0A", 9100),
                                                row.format(2, port, "01", 9200)]) + "\n")
        (base / "fd").mkdir()
        (base / "fdinfo").mkdir()
        for fd, target in ((5, "socket:[9000]"), (6, "socket:[9200]"), (10, "anon_inode:[eventpoll]"),
                           (11, "anon_inode:[eventpoll]"), (12, "anon_inode:[eventpoll]")):
            (base / "fd" / str(fd)).symlink_to(target)
        for fd, inodes in ((10, [7777]), (11, [9200, 9000]), (12, [9100])):
            (base / "fdinfo" / str(fd)).write_text("pos:\t0\nflags:\t02\nmnt_id:\t15\nino:\t1057\n" + "".join(
                f"tfd: {5 + i:8d} events: {19:8x} data: {5 + i:16x}  pos:0 ino:{inode:x} sdev:8\n"
                for i, inode in enumerate(inodes)))
        listener = [None] * 7
        listener[3] = 9000
        self.assertEqual(self.guest["knotd_threads"](4242, port, self.tmp),
                         [dict(tid=tid, cpus=cpus, listener=found) for tid, cpus, found in zip(
                             tasks, ([0, 1], [0, 1], [0], [0], [1], [2], [3]), listener)])
        self.assertEqual(self.guest["kernel_listeners"](4242, port, self.tmp), 1)
        self.assertEqual(self.guest["parse_cpus"]("0-2,5,7-8\n"), [0, 1, 2, 5, 7, 8])

    def test_knotd_threads_finds_a_thread_of_this_process_waiting_on_a_listener(self):
        listener, wake = socket.socket(), os.pipe()
        self.addCleanup(listener.close)
        self.addCleanup(os.close, wake[0])
        self.addCleanup(os.close, wake[1])
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port, cpu = listener.getsockname()[1], min(os.sched_getaffinity(0))
        poller = select.epoll()
        self.addCleanup(poller.close)
        poller.register(listener.fileno(), select.EPOLLIN)
        poller.register(wake[0], select.EPOLLIN)
        tids = []

        def worker():
            tids.append(threading.get_native_id())
            os.sched_setaffinity(0, {cpu})  # this thread alone
            poller.poll(30)

        thread = threading.Thread(target=worker)
        thread.start()
        try:
            for _ in range(500):
                found = [t for t in self.guest["knotd_threads"](os.getpid(), port) if t["listener"] is not None]
                if found:
                    break
                time.sleep(0.01)
        finally:
            os.write(wake[1], b"x")
            thread.join()
        self.assertEqual(found, [dict(tid=tids[0], cpus=[cpu], listener=os.fstat(listener.fileno()).st_ino)])


class StockTest(unittest.TestCase):
    """The stock case's hooks at a fake context of a measured stock-4 case: knotd's command and configuration,
    readiness by knot_load's probe and where knotd's threads then run, the client's knotd mode, its stop and
    verdict without evalsync or owner counts, and its measurement."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.plugin = case.load_plugin(HERE / "guest.py")
        self.guest = type(self.plugin).ready.__globals__
        ctx = self.ctx = FakeContext(self.tmp, stack="linux", owners=4)
        ctx.case["name"] = "stock-4"
        ctx.config = HOST.guest_config(replace(CASES["stock-4"], measure=True), {})
        ctx.config["measure_seconds"]["ready"] = 0.5
        ctx.server_address, ctx.client_address = "198.18.0.1", "198.18.0.2"
        ctx.client_argv = lambda argv, cpus=None: argv
        ctx.run, ctx.restart_server, ctx.measure_results = self.command, self.restart_server, lambda **fields: None
        ctx.load_hook = None
        ctx.server = case.Running(FakeProc(), self.tmp / "knotd.log")
        self.runs, self.launches, self.answers, self.answering = [], [], [], True
        # knotd's threads, one layout a read (the last one from then on)
        self.layouts, self.reads = [knotd_layout([0, 1, 2, 3], 4)], []
        threads = patch.dict(self.guest, knotd_threads=lambda pid, port, proc: self.reads.append((pid, port, proc))
                             or (self.layouts.pop(0) if len(self.layouts) > 1 else self.layouts[0]))
        threads.start()
        self.addCleanup(threads.stop)
        self.plugin.prepare(ctx)

    def command(self, argv, name, seconds):
        """A fake command: knot_load's probe passes as self.answers says, then as self.answering."""
        self.runs.append((name, argv, seconds))
        output = Path(argv[argv.index("--output") + 1])
        passed = self.answers.pop(0) if self.answers else self.answering
        output.write_text(json.dumps(dict(passed=passed, questions=[], problems=[] if passed else ["refused"])))
        return (0 if passed else 1), ""

    def restart_server(self, sig, seconds):
        server = self.plugin.server(self.ctx)
        self.launches.append((sig, seconds, server))
        self.ctx.server = case.Running(FakeProc(), self.tmp / "knotd.log")
        return 0

    def knotd_config(self, server):
        return Path(server.argv[server.argv.index("-c") + 1]).read_text()

    def test_the_server_is_knotd_with_knot_benchs_limits_mapped_onto_its_own(self):
        ctx = self.ctx
        self.assertNotIn("evalsync", ctx.knot)
        server = self.plugin.server(ctx)
        config = Path(ctx.knot["config"])
        self.assertEqual(server.argv, ["/nix/store/knot/bin/knotd", "-c", str(config.parent / "knotd.conf")])
        self.assertEqual((server.env, server.cpus, server.cwd), ({}, "target", str(config.parent)))
        # the gate's limits: 16 clients per worker, 700 ms frames, idle whole seconds that never close 700 ms
        self.assertEqual(self.knotd_config(server), (
            f"server:\n  rundir: {config.parent}\n  listen: 198.18.0.1@5353\n  tcp-workers: 4\n  udp-workers: 1\n"
            "  background-workers: 1\n  tcp-reuseport: on\n  tcp-max-clients: 64\n  tcp-io-timeout: 700\n"
            "  tcp-idle-timeout: 2\nlog:\n  - target: stdout\n    any: info\n") + config.read_text())
        self.assertEqual(ctx.knot["knotd_config"], self.knotd_config(server))
        # the measurement's
        ctx.knot["measure"] = dict(started=False)
        measured = self.knotd_config(self.plugin.server(ctx))
        for line in ("tcp-workers: 4", "tcp-max-clients: 4096", "tcp-io-timeout: 30000", "tcp-idle-timeout: 31"):
            self.assertIn(f"  {line}\n", measured)
        self.assertEqual(ctx.knot["measure"]["knotd_config"], measured)
        ctx.native = dict(env={}, args=["--x"])
        with self.assertRaisesRegex(RuntimeError, "knotd takes no native arguments"):
            self.plugin.server(ctx)

    def test_knotds_idle_mapping_never_closes_knot_benchs_idle_period(self):
        zones = self.guest["knot_zones"]
        for idle_ms, seconds in ((700, 2), (1000, 2), (1001, 3), (30000, 31)):
            with self.subTest(idle_ms=idle_ms):
                self.assertEqual(zones.knotd_idle_seconds(idle_ms), seconds)
                # knotd closes nothing idle for its timeout less a second, everything within its sweeps
                self.assertGreaterEqual((seconds - 1) * 1000, idle_ms)
                self.assertEqual(zones.knotd_close_seconds(seconds), seconds + 2 * 2 + 1)

    def test_ready_is_knot_loads_probe_at_most_once_a_second(self):
        ctx = self.ctx
        self.answers = [False, True]
        with patch.object(self.guest["time"], "sleep") as sleep:
            self.assertFalse(self.plugin.ready(ctx))
            self.assertTrue(self.plugin.ready(ctx))
        ((seconds,), _), = sleep.call_args_list
        self.assertTrue(0 < seconds <= 1)
        self.assertEqual([name for name, _, _ in self.runs], ["ready-probe"] * 2)
        _, argv, seconds = self.runs[0]
        self.assertEqual(argv[argv.index("probe") - 1], str(HERE / "knot_load.py"))
        self.assertEqual([argv[argv.index(flag) + 1] for flag in ("--address", "--client-address", "--port")],
                         ["198.18.0.1", "198.18.0.2", "5353"])
        self.assertEqual(seconds, 30)
        self.assertEqual(ctx.knot["probes"], 2)
        self.assertEqual(ctx.knot["owners"], dict(requested=4, ready=None, evidence="knot_load's probe answered",
                                                  cpus=[0, 1, 2, 3]))
        # once it answered: where its threads run
        self.assertEqual(self.reads, [(4242, 5353, self.guest["PROC"])])
        self.assertEqual(ctx.knot["placement"], dict(target=[0, 1, 2, 3], online_cpus=os.sysconf("SC_NPROCESSORS_ONLN"),
                                                     reads=1, threads=knotd_layout([0, 1, 2, 3], 4), problems=[]))

    def test_a_target_other_than_cpus_0_to_n_minus_1_is_refused_before_knotd_starts(self):
        ctx = self.ctx
        ctx.cpus = dict(ctx.cpus, target=[4, 5, 6, 7])
        with self.assertRaisesRegex(RuntimeError, r"^the stock case's target CPUs 4,5,6,7 are not 0-3: knotd pins TCP "
                                                  r"worker k to the absolute CPU k and its UDP worker to CPU 0"):
            self.plugin.prepare(ctx)
        # knot-bench's owners are placed by the stack
        (self.tmp / "linux").mkdir()
        linux = FakeContext(self.tmp / "linux", stack="linux", owners=2)
        linux.case["kind"] = "refuse"
        linux.cpus = dict(linux.cpus, target=[2, 3])
        self.plugin.prepare(linux)

    def test_ready_reads_knotds_threads_until_every_tcp_worker_waits_and_records_a_misplacement(self):
        ctx = self.ctx
        waiting = knotd_layout([0, 1, 2, 3], 4)
        busy = [dict(thread, listener=None) if thread["tid"] == 203 else thread for thread in waiting]
        self.layouts = [busy, busy, waiting]
        with patch.object(self.guest["time"], "sleep") as sleep:
            self.assertTrue(self.plugin.ready(ctx))
        self.assertEqual(sleep.call_args_list, [call(0.1)] * 2)
        self.assertEqual((ctx.knot["placement"]["reads"], ctx.knot["placement"]["threads"]), (3, waiting))
        self.assertEqual(ctx.knot["placement"]["problems"], [])
        # a worker never found waiting: PLACEMENT_READS reads, then judged as read
        self.layouts, self.reads = [busy], []
        with patch.object(self.guest["time"], "sleep"):
            self.assertTrue(self.plugin.ready(ctx))
        self.assertEqual((len(self.reads), ctx.knot["placement"]["reads"]), (30, 30))
        (problem,) = ctx.knot["placement"]["problems"]
        self.assertIn("knotd's TCP workers may run on [[0], [1], [3]], not 4 pinned", problem)
        # knotd launched on CPUs 4-7: ready, but every problem is the verdict's
        self.layouts = [knotd_layout([4, 5, 6, 7], 4)]
        ctx.cpus = dict(ctx.cpus, target=[4, 5, 6, 7])
        with patch.object(self.guest["time"], "sleep"):
            self.assertTrue(self.plugin.ready(ctx))
        problems = ctx.knot["placement"]["problems"]
        self.assertEqual(len(problems), 2)
        ctx.knot["kernel_listeners"] = 4
        report = dict(protocol_valid_replies=177, capacity=dict(admitted=64), churn_completed_valid_replies=0,
                      churn_errors=0, passed=True)
        self.assertEqual(self.plugin.verdict(ctx, dict(code=0, output="", report=report)), problems)

    def test_the_client_checks_knotds_answers(self):
        ctx = self.ctx
        self.plugin.knot_client(ctx, 5353, "client", ctx.out / "client.json", 120)
        ((name, argv, seconds),) = self.runs
        self.assertEqual((name, seconds), ("client", 120))
        self.assertEqual(argv[argv.index("--knotd-idle-timeout") + 1], "2")
        self.assertEqual(argv[argv.index("--workers") + 1], "4")

    def test_stop_and_verdict_have_no_evalsync_or_owner_count(self):
        ctx = self.ctx
        ctx.server_address, ctx.ports = "127.0.0.1", [0]
        self.assertEqual(self.plugin.stop(ctx), [])
        self.assertEqual(ctx.signals, [(SIGTERM, 20)])
        server = json.loads((ctx.out / "server.json").read_text())
        self.assertEqual(server["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertNotIn("evalsync", server)
        ctx.exit_status = 1
        self.assertEqual(self.plugin.stop(ctx), ["knotd exited with status 1 on SIGTERM, not cleanly"])
        report = dict(protocol_valid_replies=177, capacity=dict(attempts=72, established=72, admitted=64,
                                                                throttled=8, expired=64),
                      churn_completed_valid_replies=0, churn_errors=0, passed=True)
        result = dict(code=0, output="", report=report)
        ctx.knot["kernel_listeners"] = 4
        ctx.knot["placement"] = dict(problems=[])
        self.assertEqual(self.plugin.verdict(ctx, result), [])
        ctx.knot["kernel_listeners"] = 1
        self.assertTrue(any("kernel listeners" in p for p in self.plugin.verdict(ctx, result)))
        ctx.knot["kernel_listeners"] = 4
        report["capacity"]["admitted"] = 65
        self.assertTrue(any("beyond the cap of 16 per owner" in p for p in self.plugin.verdict(ctx, result)))
        self.assertTrue(self.plugin.verdict(ctx, dict(code=1, output="Traceback", report=None)))

    def test_the_measurement_relaunches_knotd_and_sweeps_without_owners_statistics(self):
        ctx = self.ctx
        ctx.server = case.Running(FakeProc(), self.tmp / "gate.log")
        seen = []
        self.answers = [False, True]
        with patch.object(load, "sweep", side_effect=lambda ctx, name, port, workloads, first=():
                          seen.append((name, port, first)) or []), \
             patch.object(self.guest["time"], "sleep"):
            self.assertEqual(self.plugin.measure(ctx), [])
        # the gate stopped without evalsync; knotd relaunched with the measurement's limits
        self.assertEqual(ctx.knot["stop"], dict(signal="SIGTERM", exit_status=0))
        ((sig, _, server),) = self.launches
        self.assertEqual(sig, SIGTERM)
        self.assertIn("  tcp-max-clients: 4096\n", self.knotd_config(server))
        # ready once knot_load's probe answered, then the load's probe, then the sweep placed by no owners
        self.assertEqual([name for name, _, _ in self.runs],
                         ["measure-ready-probe", "measure-ready-probe", "measure-probe"])
        self.assertEqual(ctx.knot["measure"]["ready"]["evidence"], "knot_load's probe answered")
        self.assertEqual(ctx.knot["measure"]["placement"]["problems"], [])
        self.assertEqual(seen, [("knot", 5353, [])])
        # a measurement's knotd whose workers left the target CPUs measures nothing
        ctx.knot.pop("measure")
        ctx.server = case.Running(FakeProc(), self.tmp / "gate.log")
        self.layouts = [knotd_layout([0, 1, 2, 3], 4, online=2)]
        with patch.object(load, "sweep") as sweep, patch.object(self.guest["time"], "sleep"):
            (problem,) = self.plugin.measure(ctx)
        sweep.assert_not_called()
        self.assertTrue(problem.startswith("the measurement's launch: knotd's TCP workers may run on "), problem)
        self.assertEqual(json.loads((ctx.out / "server.json").read_text())["measure"]["placement"]["problems"],
                         [problem.split(": ", 1)[1]])
        # a knotd that never answers, or exits, measures nothing
        for exit_code, message in ((None, "did not answer knot_load's probe in 0.5 s"),
                                   (1, "knotd exited with status 1 before it was ready")):
            with self.subTest(exit_code=exit_code):
                ctx.knot.pop("measure")
                ctx.server = case.Running(FakeProc(), self.tmp / "gate.log")
                self.restart_server = lambda sig, seconds, code=exit_code: setattr(
                    ctx, "server", case.Running(FakeProc(code), self.tmp / "knotd.log")) or 0
                ctx.restart_server = self.restart_server
                (self.tmp / "knotd.log").write_text("")
                self.answering = False
                with patch.object(load, "sweep") as sweep:
                    problems = self.plugin.measure(ctx)
                sweep.assert_not_called()
                self.assertEqual(len(problems), 1)
                self.assertIn(message, problems[0])


if __name__ == "__main__":
    unittest.main()
