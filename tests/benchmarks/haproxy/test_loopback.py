"""Whole HAProxy cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real Linux socket-mux variant
and the real stock binary, with the upstream, the clients and the evalsync managers run
by the guest root's interpreter (moved from benchmarks/haproxy/tests/runtime_selftest.py:
the loopback rehearsal of the Linux variant, the rejection by the owner-limit probe, and
one capture with the guest root's debugger). Real traffic through the real case logic,
but over loopback, not over a VF.

Runs in the plugin's sandbox test (tests.benchmarks.haproxy.selftest), which sets
HAPROXY_VARIANT (.#benchmarks.haproxy.linux), HAPROXY_STOCK (.#benchmarks.haproxy.stock),
HAPROXY_OWNER_LIMIT_PROBE (its TEST BUILD with the F-Stack and Demikernel owner limit),
HAPROXY_GUEST_ROOT (the plugin's guest root), HAPROXY_DEFAULT_NIX
(benchmarks/haproxy/default.nix) and HAPROXY_UPSTREAM_JSON
(benchmarks/haproxy/upstream.json); skipped elsewhere.
"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest

import selftest.support as support

VARIANT, GUEST_ROOT = os.environ.get("HAPROXY_VARIANT"), os.environ.get("HAPROXY_GUEST_ROOT")
STOCK = os.environ.get("HAPROXY_STOCK")
PROBE, DEFAULT_NIX = os.environ.get("HAPROXY_OWNER_LIMIT_PROBE"), os.environ.get("HAPROXY_DEFAULT_NIX")
UPSTREAM_JSON = os.environ.get("HAPROXY_UPSTREAM_JSON")
HERE = Path(__file__).resolve().parent
# A process the real debugger may attach to (PR_SET_PTRACER_ANY), as Yama's
# ptrace scope 1 otherwise only allows ancestors.
DEBUGGEE = """import ctypes, threading, time
ctypes.CDLL(None).prctl(0x59616d61, ctypes.c_ulong(-1), 0, 0, 0)
threading.Thread(target=time.sleep, args=(60,), daemon=True).start()
print("ready", flush=True)
time.sleep(60)
"""


def results(out):
    return {path.stem: json.loads(path.read_text()) for path in sorted((out / "case/results").glob("*.json"))}


@unittest.skipUnless(VARIANT and STOCK and GUEST_ROOT and PROBE, "needs HAPROXY_VARIANT, HAPROXY_STOCK, "
                     "HAPROXY_OWNER_LIMIT_PROBE and HAPROXY_GUEST_ROOT (the plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        self.case_module = case
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("haproxy")
        self.host_module = SimpleNamespace(**type(self.host).budget.__globals__)
        self.cases = {c.name: c for c in make_cases(self.host, self.host.variants, [1, 2])}
        self.module = f"{GUEST_ROOT}/share/stackbench-plugin/guest.py"

    def run_case(self, name, variant=VARIANT, stack=None, kind=None):
        host_case = self.cases[name]
        stack, kind = stack or host_case.stack, kind or host_case.kind
        out = self.tmp / name
        root = support.guest_root(out / "root")
        (out / "guest/logs").mkdir(parents=True)
        system = support.FakeGuest(root, out / "guest/logs")
        config = self.host.guest_config(host_case, {})
        spec = support.case_spec(stack, host_case.owners, kind=kind, variant=host_case.variant.name,
                                 ports=self.host.ports, config=config,
                                 budget=asdict(self.host_module.budget(stack, kind)),
                                 paths=dict(variant=variant, roots={"guest": GUEST_ROOT}))
        runner = self.case_module.CaseRunner(spec, system, self.case_module.load_plugin(self.module), out)
        started = time.monotonic()
        record = runner.run_case(900)
        return record, out, time.monotonic() - started

    def test_linux_cases_pass_every_traffic_case_and_the_lifecycle(self):
        checks = ["data-path", "ready", "release", "restart", "restart-release", "restart-stop", "stop", "traffic",
                  "upstream-start", "upstream-stop"]
        cases = [name for name, _, _ in self.host_module.CASES] + ["restart-exchange"]
        for name, owners in (("linux-1", 1), ("linux-2", 2)):
            with self.subTest(case=name):
                record, out, seconds = self.run_case(name)
                found = results(out)
                self.assertTrue(record["passed"], json.dumps(dict(record=record, failed={
                    k: v.get("error") for k, v in found.items() if not v["passed"]}), indent=2, default=str)[-6000:])
                self.assertEqual(sorted(found), sorted(checks + cases))
                self.assertTrue(all(result["passed"] is True for result in found.values()))
                served = found["owners-served"]["details"]["owners"]
                self.assertEqual(sorted(served), [str(n) for n in range(owners)])
                self.assertGreaterEqual(sum(served.values()), 16)
                self.assertGreaterEqual(record["server_kernel_inet_sockets"], 4 * owners)
                self.assertEqual(len(found["ready"]["kernel_listeners"]), 4 * owners)
                self.assertTrue(found["release"]["kernel_ports_released"])
                self.assertEqual(found["stop"]["signal"], "SIGTERM" if owners == 1 else "SIGINT")
                self.assertEqual(found["restart-stop"]["signal"], "SIGINT" if owners == 1 else "SIGTERM")
                self.assertTrue(found["stop"]["evalsync"]["done"] and found["stop"]["evalsync"]["measurement_done"])
                self.assertEqual(found["data-path"]["cases_counted"], len(cases) - 1)
                # the slow responses outlast VPP's timers, the slow readers took their time
                for slow in ("tcp-client-half-close-slow-response", "http-client-half-close-slow-response"):
                    self.assertGreaterEqual(found[slow]["details"]["half_close_to_eof"], 4)
                for reader in ("tcp-client-half-close-slow-reader", "http-client-half-close-slow-reader"):
                    self.assertGreaterEqual(found[reader]["details"]["half_close_to_eof"], 3)
                summary = json.loads((out / "case/haproxy.json").read_text())
                self.assertEqual(summary["diagnostics"]["records"], [])
                # HAProxy's session lines reached the receiver: the bytes of
                # tcp-large-fragmented and an HTTP request path of owners-served
                lines = "".join(p.read_text() for p in Path(summary["session_log"]["directory"]).glob("*.log"))
                self.assertIn(" U=4194427 B=3145785 ", lines)
                self.assertTrue(any("/c/owners-served/" in line and " ST=200 " in line for line in lines.splitlines()))
                self.assertLess(seconds, 300)

    def test_stock_cases_pass_every_traffic_case_but_the_owners_and_the_lifecycle(self):
        """Upstream HAProxy with 'nbthread' 1 and 2: the Linux cases' checks and traffic cases
        but owners-served, ready by the plugin's own probe, stopped by the signal."""
        checks = ["data-path", "ready", "release", "restart", "restart-release", "restart-stop", "stop", "traffic",
                  "upstream-start", "upstream-stop"]
        cases = [name for name, _, _ in self.host_module.CASES if name != "owners-served"] + ["restart-exchange"]
        for name, threads in (("stock-1", 1), ("stock-2", 2)):
            with self.subTest(case=name):
                record, out, seconds = self.run_case(name, variant=STOCK)
                found = results(out)
                self.assertTrue(record["passed"], json.dumps(dict(record=record, failed={
                    k: v.get("error") for k, v in found.items() if not v["passed"]}), indent=2, default=str)[-6000:])
                self.assertEqual(sorted(found), sorted(checks + cases))
                self.assertTrue(all(result["passed"] is True for result in found.values()))
                for ready in (found["ready"], found["restart"]):
                    self.assertEqual(ready["argv"][0], f"{STOCK}/bin/haproxy")
                    self.assertEqual(ready["argv"][1:2], ["-f"])
                    self.assertEqual(len(ready["argv"]), 3)
                    self.assertEqual(ready["threads"], threads)
                    # its threads share one listener per frontend
                    self.assertEqual(len(ready["kernel_listeners"]), 4)
                    self.assertNotIn("evalsync", ready)
                self.assertGreaterEqual(record["server_kernel_inet_sockets"], 4)
                self.assertTrue(found["release"]["kernel_ports_released"])
                stop, restart_stop = found["stop"], found["restart-stop"]
                self.assertEqual((stop["signal"], stop["exit_status"]), ("SIGTERM", -15) if threads == 1 else
                                 ("SIGINT", -2))
                self.assertEqual((restart_stop["signal"], restart_stop["exit_status"]),
                                 ("SIGINT", -2) if threads == 1 else ("SIGTERM", -15))
                self.assertNotIn("evalsync", stop)
                self.assertEqual(found["data-path"]["cases_counted"], len(cases) - 1)
                for slow in ("tcp-client-half-close-slow-response", "http-client-half-close-slow-response"):
                    self.assertGreaterEqual(found[slow]["details"]["half_close_to_eof"], 4)
                for reader in ("tcp-client-half-close-slow-reader", "http-client-half-close-slow-reader"):
                    self.assertGreaterEqual(found[reader]["details"]["half_close_to_eof"], 3)
                summary = json.loads((out / "case/haproxy.json").read_text())
                self.assertEqual(summary["diagnostics"]["records"], [])
                self.assertTrue(all(launch["ready"]["passed"] for launch in summary["launches"]))
                # the same session lines as the Linux variant's
                lines = "".join(p.read_text() for p in Path(summary["session_log"]["directory"]).glob("*.log"))
                self.assertIn(" U=4194427 B=3145785 ", lines)
                self.assertLess(seconds, 300)

    def test_the_owner_limit_probe_refuses_two_owners_explicitly(self):
        # a TEST BUILD of the Linux variant with the owner limit of F-Stack and
        # Demikernel (neither of them), in a refusal case of two owners
        record, out, _ = self.run_case("fstack-2", variant=PROBE, stack="linux", kind="refuse")
        self.assertTrue(record["passed"], json.dumps(record, indent=2, default=str)[-4000:])
        self.assertTrue(record["refused"] and not record["served"])
        self.assertRegex(record["diagnostic"], r"\[socket-mux:owners\]")
        found = results(out)
        self.assertTrue(found["unsupported-owners"]["passed"] and found["upstream-stop"]["passed"])
        self.assertEqual(found["unsupported-owners"]["upstream_accepted"], {})
        self.assertFalse(found["unsupported-owners"]["evalsync"]["workers"])
        # and the rule is the one benchmarks/haproxy/default.nix builds in
        if DEFAULT_NIX:
            rule = re.search(r'fstackOwnerRule = "(.*)";', Path(DEFAULT_NIX).read_text()).group(1)
            self.assertEqual(rule, self.host_module.OWNER_RULE)
            self.assertIn(rule, found["unsupported-owners"]["rejection"])

    def test_the_build_identity_of_the_linux_variant_and_its_refusal_of_the_stock_build(self):
        if not (DEFAULT_NIX and UPSTREAM_JSON):
            self.skipTest("needs HAPROXY_DEFAULT_NIX and HAPROXY_UPSTREAM_JSON")
        case = self.cases["linux-1"]
        built = dict(variant=VARIANT, passthru={}, roots={"guest": GUEST_ROOT})
        identity = self.host_module.build_identity(case, built, DEFAULT_NIX, UPSTREAM_JSON)
        self.assertEqual((identity["backend"], identity["version"]), ("linux", "3.2.0"))
        self.assertEqual(identity["upstream_hash"], json.loads(Path(UPSTREAM_JSON).read_text())["sources"][0]["hash"])
        self.assertEqual(identity["link"]["symbols"], list(self.host_module.LINKS["linux"]["defined"]))
        with self.assertRaisesRegex(ValueError, "is not a socket-mux build: it installs no share/haproxy/build.json"):
            self.host_module.build_identity(case, dict(variant=STOCK, passthru={}, roots={"guest": GUEST_ROOT}),
                                            DEFAULT_NIX, UPSTREAM_JSON)

    def test_the_build_identity_of_the_stock_binary_and_its_refusal_of_the_socket_mux_build(self):
        if not (DEFAULT_NIX and UPSTREAM_JSON):
            self.skipTest("needs HAPROXY_DEFAULT_NIX and HAPROXY_UPSTREAM_JSON")
        case = self.cases["stock-2"]
        identity = self.host_module.build_identity(case, dict(variant=STOCK, passthru={}, roots={"guest": GUEST_ROOT}),
                                                   DEFAULT_NIX, UPSTREAM_JSON)
        self.assertEqual((identity["variant"], identity["backend"], identity["version"]), ("stock", None, "3.2.0"))
        self.assertEqual(identity["upstream_hash"], json.loads(Path(UPSTREAM_JSON).read_text())["sources"][0]["hash"])
        self.assertIn("libc.so.6", identity["libraries"])
        # the Linux socket-mux variant as installed, and its binary alone
        with self.assertRaisesRegex(ValueError, "installs share/haproxy/build.json, as the socket-mux build does"):
            self.host_module.build_identity(case, dict(variant=VARIANT, passthru={}, roots={"guest": GUEST_ROOT}),
                                            DEFAULT_NIX, UPSTREAM_JSON)
        binary = self.tmp / "socket-mux/bin/haproxy"
        binary.parent.mkdir(parents=True)
        shutil.copy(f"{VARIANT}/bin/haproxy", binary)
        with self.assertRaisesRegex(ValueError, r"the stock binary carries socket-mux symbols \['mux_socket'"):
            self.host_module.build_identity(case, dict(variant=str(binary.parents[1]), passthru={},
                                                       roots={"guest": GUEST_ROOT}), DEFAULT_NIX, UPSTREAM_JSON)

    def test_a_capture_with_the_guest_roots_debugger(self):
        """One capture of a local Python process with two threads (not a stuck HAProxy or
        TAS daemon): within its bound, both threads' backtraces, the process left running.
        Where ptrace is not permitted, the refusal is recorded instead."""
        sys.path.insert(0, f"{GUEST_ROOT}/share/stackbench-plugin")
        import haproxy_diagnostics
        from harness.process import Commands

        class Runner:
            def __init__(self, cmd):
                self.cmd = cmd

            def start(self, argv, name):
                return self.cmd.start(argv, name)

            def wait(self, proc, seconds):
                return self.cmd.wait(proc, seconds)

            def kill(self, proc, wait):
                proc.kill()
                proc.wait(wait + 2)

        cmd = Commands(self.tmp / "gdb", time.monotonic() + 120)
        self.addCleanup(cmd.cleanup)
        target, log = cmd.start([sys.executable, "-I", "-c", DEBUGGEE], "debuggee")
        end = time.monotonic() + 10
        while "ready" not in log.read_text() and time.monotonic() < end:
            time.sleep(0.05)
        diagnostics = haproxy_diagnostics.Diagnostics(Runner(cmd), self.tmp, [f"{GUEST_ROOT}/bin/haproxy-test-gdb"],
                                                      dict(haproxy=1), gdb_seconds=self.host_module.GDB_SECONDS)
        started = time.monotonic()
        record = diagnostics.capture("haproxy", target.pid, ["self-test"], "self-test")
        elapsed = time.monotonic() - started
        text = Path(record["backtraces"]).read_text(errors="replace")
        attached = len(re.findall(r"^Thread \d+ ", text, re.M)) == 2 and "#0 " in text
        refused = bool(re.search(r"ptrace: Operation not permitted", text))
        self.assertTrue(attached or refused, text[-3000:])
        self.assertNotIn("Undefined command", text)
        self.assertEqual(record.get("debugger"), "exit status 0", record)
        self.assertLessEqual(elapsed, self.host_module.CAPTURE_SECONDS)
        self.assertTrue(target.poll() is None and not haproxy_diagnostics.stopped(target.pid))
        self.assertIsNone(diagnostics.capture("haproxy", target.pid, ["again"], "again"))


if __name__ == "__main__":
    unittest.main()
