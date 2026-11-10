"""Knot's guest plugin: refusal cases through the guest's real case phase (a fake guest kernel and
a fake knot-bench, real processes), and the serving hooks (server command, readiness, stop rule,
verdict) at a fake context. The refusal checks moved from benchmarks/knot/tests/mlx5_control_test.py
(NativeRejectionTests); whole serving cases run in test_loopback.py."""
import json
import os
from pathlib import Path
import shutil
from signal import SIGINT, SIGTERM
import socket
import sys
import tempfile
import unittest

from selftest.support import FakeGuest, case_spec, guest_root

import case
from harness import plugins
import plugin
import stacks

HERE = Path(__file__).resolve().parent
DIAGNOSTIC = "Knot worker lifecycle failed: start/join=-22 network=0"
CONFIG = dict(idle_ms=700, max_clients=16, churn=0, churn_seconds=600, client_seconds=120, stop_seconds=20, build=None)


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
        self.assertEqual(server.env, dict(EVALSYNC_EXPERIMENT_ID="knot-x", EVALSYNC_CLIENT_ID="knot"))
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


if __name__ == "__main__":
    unittest.main()
