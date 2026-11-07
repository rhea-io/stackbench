"""Whole Knot cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real Linux knot-bench, with
the evalsync manager and the DNS client run by the guest root's interpreter.

Runs in the plugin's sandbox test (tests.benchmarks.knot.selftest), which sets
KNOT_VARIANT (.#benchmarks.knot.linux) and KNOT_GUEST_ROOT (the plugin's guest root);
skipped elsewhere.
"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import selftest.support as support

VARIANT, GUEST_ROOT = os.environ.get("KNOT_VARIANT"), os.environ.get("KNOT_GUEST_ROOT")


@unittest.skipUnless(VARIANT and GUEST_ROOT, "needs KNOT_VARIANT and KNOT_GUEST_ROOT (the plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        self.case_module = case
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("knot")
        self.cases = {c.name: c for c in make_cases(self.host, self.host.variants, [1, 2])}
        self.module = f"{GUEST_ROOT}/share/stackbench-plugin/guest.py"

    def run_case(self, name):
        host_case = self.cases[name]
        out = self.tmp / name
        root = support.guest_root(out / "root")
        (out / "guest/logs").mkdir(parents=True)
        system = support.FakeGuest(root, out / "guest/logs")
        spec = support.case_spec(host_case.stack, host_case.owners, variant=host_case.variant.name,
                                 ports=self.host.ports, config=self.host.guest_config(host_case, {}),
                                 budget=asdict(self.host.budget(host_case)),
                                 paths=dict(variant=VARIANT, roots={"guest": GUEST_ROOT}))
        runner = self.case_module.CaseRunner(spec, system, self.case_module.load_plugin(self.module), out)
        record = runner.run_case(600)
        return record, out

    def test_linux_cases_serve_the_dns_workload_and_stop_cleanly(self):
        for name, owners in (("linux-1", 1), ("linux-2", 2)):
            with self.subTest(case=name):
                record, out = self.run_case(name)
                self.assertTrue(record["passed"], json.dumps(record, indent=2)[-4000:])
                client = json.loads((out / "case/client.json").read_text())
                self.assertTrue(client["passed"])
                self.assertEqual(client["protocol_valid_replies"], 177)
                capacity = client["capacity"]
                self.assertEqual(capacity["attempts"], 16 * owners + 8)
                self.assertGreaterEqual(capacity["rejections"], 8)
                self.assertTrue(1 <= capacity["admitted"] <= 16 * owners)
                self.assertEqual(capacity["expired"], capacity["admitted"])
                self.assertEqual((client["churn_completed_valid_replies"], client["churn_errors"]), (0, 0))
                server = json.loads((out / "case/server.json").read_text())
                self.assertEqual(server["owners"]["requested"], owners)
                self.assertEqual(server["owners"]["ready"], owners)
                self.assertEqual(server["kernel_listeners"], owners)
                self.assertEqual(server["stop"], dict(signal="SIGINT" if owners == 2 else "SIGTERM", exit_status=0))
                self.assertTrue(server["evalsync"]["done"] and server["evalsync"]["measurement_done"])
                self.assertTrue(server["released"])
                self.assertGreaterEqual(record["server_kernel_inet_sockets"], owners)


if __name__ == "__main__":
    unittest.main()
