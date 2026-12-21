"""Whole h2o cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real stock and Linux socket-mux h2o
with the real document set and client: keep-alive connections fetching every document,
one-request connections closed by the server, every status and byte compared. Real traffic
through the real case logic, but over loopback, not over a VF. Beside them, the build-identity
checks of both real builds.

Runs in the plugin's sandbox test (tests.benchmarks.h2o.selftest), which sets H2O_STOCK
(.#benchmarks.h2o.stock), H2O_VARIANT (.#benchmarks.h2o.linux), H2O_GUEST_ROOT (the plugin's
guest root) and H2O_WORKLOAD (.#tests.benchmarks.h2o.workload); skipped elsewhere.
"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import selftest.support as support

ENV = {name: os.environ.get(f"H2O_{name.upper()}") for name in ("stock", "variant", "guest_root", "workload")}


@unittest.skipUnless(all(ENV.values()), "needs H2O_STOCK, H2O_VARIANT, H2O_GUEST_ROOT and H2O_WORKLOAD (the "
                     "plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        self.case_module = case
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("h2o")
        self.cases = {c.name: c for c in make_cases(self.host, self.host.variants, [1, 2, 4], everything=True)}
        self.module = f"{ENV['guest_root']}/share/stackbench-plugin/guest.py"
        self.manifest = json.loads((Path(ENV["workload"]) / "documents.json").read_text())

    def run_case(self, name, variant):
        host_case = self.cases[name]
        out = self.tmp / name
        root = support.guest_root(out / "root")
        (out / "guest/logs").mkdir(parents=True)
        system = support.FakeGuest(root, out / "guest/logs", counters_step=10 ** 9)
        spec = support.case_spec(host_case.stack, host_case.owners, variant=host_case.variant.name,
                                 ports=self.host.ports, config=self.host.guest_config(host_case, {}),
                                 budget=asdict(self.host.budget(host_case)),
                                 paths=dict(variant=variant, roots=dict(guest=ENV["guest_root"],
                                                                        workload=ENV["workload"])))
        spec["case"].update(name=name)
        spec["timeouts"]["guest"] = 900
        runner = self.case_module.CaseRunner(spec, system, self.case_module.load_plugin(self.module), out)
        return runner.run_case(900), out / "case"

    def check_served(self, record, out, owners):
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-4000:])
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
        summary = json.loads((out / "client.json").read_text())
        self.assertEqual(summary["documents"], [entry["path"] for entry in self.manifest])
        self.assertEqual(summary["keepalive"], dict(connections=8, max_open=8, completed=8,
                                                    requests=8 * 4 * len(self.manifest)))
        self.assertEqual(summary["churn"], dict(connections=200, server_closed=200))
        self.assertGreaterEqual(summary["body_bytes"], 8 * 4 * sum(e["size"] for e in self.manifest))
        h2o = json.loads((out / "h2o.json").read_text())
        self.assertEqual(h2o["stop"], dict(signal="SIGTERM", exit_status=0))
        # the verdict also requires h2o's readiness line
        self.assertIn(f"num-threads: {owners}\n", h2o["conf"])
        return h2o

    def test_linux_cases_serve_every_document(self):
        for name, owners in (("linux-1", 1), ("linux-4", 4)):
            with self.subTest(case=name):
                record, out = self.run_case(name, ENV["variant"])
                h2o = self.check_served(record, out, owners)
                # h2o's owners' statistics, last written at its exit: the keep-alive and one-request connections
                # and the readiness probes' (a refused probe connected to nothing)
                accepted = [o["accepted"] for o in json.loads((out / "owner-stats.json").read_text())["owners"]]
                self.assertEqual(len(accepted), owners)
                self.assertTrue(8 + 200 + 1 <= sum(accepted) <= 8 + 200 + h2o["probes"], (accepted, h2o["probes"]))

    def test_stock_cases_serve_every_document(self):
        for name, owners in (("stock-1", 1), ("stock-4", 4)):
            with self.subTest(case=name):
                record, out = self.run_case(name, ENV["stock"])
                h2o = self.check_served(record, out, owners)
                self.assertEqual(h2o["argv"], [f"{ENV['stock']}/bin/h2o", "-c", h2o["argv"][2]])
                self.assertEqual(h2o["env"], {})
                self.assertFalse((out / "owner-stats.json").exists())
                # upstream's event loops: num-threads of them
                (log,) = (out.parent / "guest/logs").glob("*-server.log")
                self.assertIn(f"is ready to serve requests with {owners} threads\n", log.read_text())

    def test_the_build_identities_of_the_real_builds(self):
        host = type(self.host).budget.__globals__
        check, error = host["build_identity"], host["BuildError"]
        built = dict(passthru={}, roots=dict(guest=ENV["guest_root"], workload=ENV["workload"]))
        identity = check(self.cases["stock-1"], dict(built, variant=ENV["stock"]))
        self.assertEqual((identity["variant"], identity["backend"], identity["output"]), ("stock", None, ENV["stock"]))
        identity = check(self.cases["linux-1"], dict(built, variant=ENV["variant"]))
        self.assertEqual((identity["variant"], identity["backend"]), ("linux", "linux"))
        with self.assertRaisesRegex(error, "evaluated"):
            check(self.cases["stock-1"], dict(built, variant=ENV["variant"]))
        # the socket-mux build evaluated as stock: refused for its symbols
        guest = self.tmp / "guest"
        (guest / "share/stackbench-plugin").mkdir(parents=True)
        (guest / "bin").mkdir()
        (guest / "bin/h2o-test-python").symlink_to(Path(ENV["guest_root"]) / "bin/h2o-test-python")
        (guest / "share/stackbench-plugin/builds.json").write_text(json.dumps(
            dict(stock=dict(backend=None, path=ENV["variant"], backendLibs=None, custom_dpdk=None))))
        with self.assertRaisesRegex(error, r"the stock binary carries \['mux_epoll_wait', "
                                    r"'stack_workers_start', 'stack_controller_run'\]"):
            check(self.cases["stock-1"], dict(built, variant=ENV["variant"],
                                               roots=dict(built["roots"], guest=str(guest))))


if __name__ == "__main__":
    unittest.main()
