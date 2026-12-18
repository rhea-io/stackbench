"""Whole Manticore cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real stock and Linux socket-mux
searchd, with the real workload, client and mariadb: the setup, the keep-alive and one-query
connections, the MySQL protocol query, the engine's statistics and every verdict. Real traffic
through the real case logic, but over loopback, not over a VF.

Runs in the plugin's sandbox test (tests.benchmarks.manticore.selftest), which sets
MANTICORE_STOCK (.#benchmarks.manticore.stock), MANTICORE_VARIANT (.linux), MANTICORE_GUEST_ROOT
(the plugin's guest root) and MANTICORE_WORKLOAD (.#tests.benchmarks.manticore.workload);
skipped elsewhere.
"""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

import selftest.support as support

ENV = {name: os.environ.get(f"MANTICORE_{name.upper()}") for name in ("stock", "variant", "guest_root", "workload")}


@unittest.skipUnless(all(ENV.values()), "needs MANTICORE_STOCK, MANTICORE_VARIANT, MANTICORE_GUEST_ROOT and "
                     "MANTICORE_WORKLOAD (the plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        self.case_module = case
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("manticore")
        self.cases = {c.name: c for c in make_cases(self.host, self.host.variants, [1, 2])}
        self.module = f"{ENV['guest_root']}/share/stackbench-plugin/guest.py"
        sys.path.insert(0, str(Path(self.module).parent))
        import manticore_workload
        self.workload = manticore_workload
        self.expected = json.loads((Path(ENV["guest_root"]) / "share/stackbench-plugin/expected.json").read_text())

    def run_case(self, name, variant):
        host_case = self.cases[name]
        out = self.tmp / name
        root = support.guest_root(out / "root")
        (out / "guest/logs").mkdir(parents=True)
        system = support.FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        spec = support.case_spec(host_case.stack, host_case.owners or 1, variant=host_case.variant.name,
                                 ports=self.host.ports, config=self.host.guest_config(host_case, {}),
                                 budget=asdict(self.host.budget(host_case)),
                                 paths=dict(variant=variant, roots=dict(guest=ENV["guest_root"],
                                                                        workload=ENV["workload"])))
        spec["case"].update(name=name, owners=host_case.owners)
        spec["timeouts"]["guest"] = 900
        runner = self.case_module.CaseRunner(spec, system, self.case_module.load_plugin(self.module), out)
        return runner.run_case(900), out / "case"

    def check_served(self, record, out):
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-4000:])
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
        workload = json.loads((out / "workload.json").read_text())
        self.assertEqual(workload["path"], ENV["workload"])
        for file in ("setup", "queries"):
            digest = hashlib.sha256((Path(ENV["workload"]) / f"{file}.json").read_bytes()).hexdigest()
            self.assertEqual(workload[f"{file}_sha256"], digest)
        client = json.loads((out / "client.json").read_text())
        self.assertEqual((client["keepalive"]["connections"], client["keepalive"]["max_open"]), (8, 8))
        self.assertEqual((client["churn"]["connections"], client["churn"]["server_closed"]), (200, 200))
        self.assertEqual(client["problems"], [])
        # every answer, as the generator computed it
        conns = sorted((out / "responses").glob("conn*.json"))
        self.assertEqual(len(conns), 8)
        for path in conns:
            answers = json.loads(path.read_text())
            self.assertEqual(set(answers), set(self.expected))
            for name, body in answers.items():
                self.assertIsNone(self.workload.answer_problem(self.expected, name, body))
        churn = json.loads((out / "responses/churn.json").read_text())
        self.assertEqual(len(churn), 200)
        for entry in churn:
            self.assertIsNone(self.workload.answer_problem(self.expected, entry["name"], entry["body"]))
        self.assertEqual((out / "mysql.txt").read_text().strip(), str(self.expected["and00"]["value"]))
        manticore = json.loads((out / "manticore.json").read_text())
        self.assertEqual(manticore["stop"], dict(signal="SIGTERM", exit_status=0))
        self.assertIn("buddy_path =\n", manticore["conf"])
        return manticore

    def test_linux_cases_serve_the_workload_and_count_their_owners(self):
        for name, owners in (("linux-1", 1), ("linux-2", 2)):
            with self.subTest(case=name):
                record, out = self.run_case(name, ENV["variant"])
                manticore = self.check_served(record, out)
                self.assertIn(f"net_workers = {owners}\n", manticore["conf"])
                stats = json.loads((out / "stats.json").read_text())
                self.assertEqual((stats["backend"], len(stats["owners"])), ("linux", owners))
                self.assertTrue(all(o["accepted"] >= 1 for o in stats["owners"]), stats)
                self.assertGreaterEqual(manticore["stats_totals"]["accepted"], 210)
                self.assertGreaterEqual(manticore["stats_totals"]["received_bytes"], 10 ** 6)
                self.assertGreaterEqual(manticore["stats_totals"]["sent_bytes"], 10 ** 6)
                self.assertEqual(list(manticore["env"]), ["MANTICORE_MUX_STATS", "MANTICORE_MUX_CPU_BASE"])
                self.assertTrue(manticore["env"]["MANTICORE_MUX_STATS"].endswith("/stats.json"))
                # the executor pins linux owner k to the base + k: the first searchd CPU
                self.assertEqual(manticore["env"]["MANTICORE_MUX_CPU_BASE"], str(manticore["cpus"][0]))

    def test_stock_serves_the_workload(self):
        record, out = self.run_case("stock", ENV["stock"])
        manticore = self.check_served(record, out)
        self.assertNotIn("net_workers", manticore["conf"])
        self.assertEqual(manticore["env"], {})
        self.assertFalse((out / "stats.json").exists())

    def test_the_workload_follows_the_templates(self):
        setup = json.loads((Path(ENV["workload"]) / "setup.json").read_text())
        queries = json.loads((Path(ENV["workload"]) / "queries.json").read_text())
        self.assertEqual(sorted(p.name for p in Path(ENV["workload"]).iterdir()), ["queries.json", "setup.json"])
        self.assertEqual(setup[:2], ["DROP TABLE IF EXISTS docs", "CREATE TABLE docs(title text, body text, gid int)"])
        self.assertEqual([setup, queries, self.expected], list(self.workload.generate()))


if __name__ == "__main__":
    unittest.main()
