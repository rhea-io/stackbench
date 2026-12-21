"""Whole Knot cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real Linux knot-bench, with
the evalsync manager and the DNS client run by the guest root's interpreter, and
against upstream knotd (the stock cases). The server runs on its CPUs as in the
guest (taskset; the fake guest leaves CPU pinning out), so the stock cases judge
where knotd's own pinning puts its threads.

Runs in the plugin's sandbox test (tests.benchmarks.knot.selftest), which sets
KNOT_VARIANT (.#benchmarks.knot.linux), KNOT_STOCK (.#benchmarks.knot.stock),
KNOT_GUEST_ROOT (the plugin's guest root) and KNOT_TASKSET (util-linux's
taskset); skipped elsewhere.
"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import selftest.support as support

VARIANT, STOCK = os.environ.get("KNOT_VARIANT"), os.environ.get("KNOT_STOCK")
GUEST_ROOT, TASKSET = os.environ.get("KNOT_GUEST_ROOT"), os.environ.get("KNOT_TASKSET")


@unittest.skipUnless(VARIANT and STOCK and GUEST_ROOT and TASKSET,
                     "needs KNOT_VARIANT, KNOT_STOCK, KNOT_GUEST_ROOT and KNOT_TASKSET (the plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        import stacks

        class PinnedServer(case.CaseRunner):
            def pinned(self, cpus, argv):
                return [TASKSET, "-c", stacks.cpu_list(cpus), *argv]

        self.case_module, self.runner = case, PinnedServer
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("knot")
        self.cases = {c.name: c for c in make_cases(self.host, self.host.variants, [1, 2])}
        self.module = f"{GUEST_ROOT}/share/stackbench-plugin/guest.py"

    def run_case(self, name, variant):
        host_case = self.cases[name]
        out = self.tmp / name
        root = support.guest_root(out / "root")
        (out / "guest/logs").mkdir(parents=True)
        system = support.FakeGuest(root, out / "guest/logs")
        spec = support.case_spec(host_case.stack, host_case.owners, variant=host_case.variant.name,
                                 ports=self.host.ports, config=self.host.guest_config(host_case, {}),
                                 budget=asdict(self.host.budget(host_case)),
                                 paths=dict(variant=variant, roots={"guest": GUEST_ROOT}))
        runner = self.runner(spec, system, self.case_module.load_plugin(self.module), out)
        record = runner.run_case(600)
        return record, out

    def check_served(self, name, variant, owners):
        """The case's record and its server.json, once the case passed with the DNS client's workload and its
        server stopped cleanly on its signal and released the port."""
        record, out = self.run_case(name, variant)
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-4000:])
        client = json.loads((out / "case/client.json").read_text())
        self.assertTrue(client["passed"])
        self.assertEqual(client["protocol_valid_replies"], 177)
        self.assertEqual((client["churn_completed_valid_replies"], client["churn_errors"]), (0, 0))
        server = json.loads((out / "case/server.json").read_text())
        self.assertEqual(server["owners"]["requested"], owners)
        self.assertEqual(server["kernel_listeners"], owners)
        self.assertEqual(server["stop"], dict(signal="SIGINT" if owners == 2 else "SIGTERM", exit_status=0))
        self.assertTrue(server["released"])
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], owners)
        return record, client, server

    def test_linux_cases_serve_the_dns_workload_and_stop_cleanly(self):
        for name, owners in (("linux-1", 1), ("linux-2", 2)):
            with self.subTest(case=name):
                _, client, server = self.check_served(name, VARIANT, owners)
                capacity = client["capacity"]
                self.assertEqual(capacity["attempts"], 16 * owners + 8)
                self.assertGreaterEqual(capacity["rejections"], 8)
                self.assertTrue(1 <= capacity["admitted"] <= 16 * owners)
                self.assertEqual(capacity["expired"], capacity["admitted"])
                self.assertEqual(server["owners"]["ready"], owners)
                self.assertTrue(server["evalsync"]["done"] and server["evalsync"]["measurement_done"])

    def test_stock_cases_serve_the_dns_workload_on_knotd_and_stop_cleanly(self):
        for name, owners in (("stock-1", 1), ("stock-2", 2)):
            with self.subTest(case=name):
                _, client, server = self.check_served(name, STOCK, owners)
                # knotd throttles at its cap: the excess is left unanswered, not rejected
                capacity = client["capacity"]
                self.assertEqual(capacity["attempts"], 16 * owners + 8)
                self.assertGreaterEqual(capacity["throttled"], 8)
                self.assertTrue(1 <= capacity["admitted"] <= 16 * owners)
                self.assertEqual(capacity["expired"], capacity["admitted"])
                self.assertEqual(server["argv"][0], f"{STOCK}/bin/knotd")
                self.assertIn(f"tcp-workers: {owners}\n", server["knotd_config"])
                self.assertIsNone(server["owners"]["ready"])
                self.assertGreaterEqual(server["probes"], 1)
                self.assertNotIn("evalsync", server)
                # launched on CPUs 0..owners-1, where knotd's own pinning keeps every thread
                placement = server["placement"]
                self.assertEqual((placement["target"], placement["problems"]), (list(range(owners)), []))
                self.assertEqual(sorted(t["cpus"] for t in placement["threads"] if t["listener"] is not None),
                                 [[cpu] for cpu in range(owners)])
                self.assertTrue(all(set(t["cpus"]) <= set(range(owners)) for t in placement["threads"]))


if __name__ == "__main__":
    unittest.main()
