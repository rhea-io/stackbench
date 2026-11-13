"""Whole ClickHouse cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real Linux socket-mux clickhouse-server
with the real client: the login probe, the dataset's setup, the correctness gate on every owner,
SIGTERM, the owners' CH_NATIVE_OWNER reports and every verdict. Real traffic through the real case
logic, but over loopback, not over a VF.

The server gets no CH_NATIVE_CPU_BASE here: its owners would pin themselves to the guest's owner
CPUs 0.., which in the sandbox are the build host's, outside the CPUs the build was given.

Runs in the plugin's sandbox test (tests.benchmarks.clickhouse.selftest), which sets
CLICKHOUSE_VARIANT (.#benchmarks.clickhouse.linux) and CLICKHOUSE_GUEST_ROOT (the plugin's guest
root); skipped elsewhere.
"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import selftest.support as support

ENV = {name: os.environ.get(f"CLICKHOUSE_{name.upper()}") for name in ("variant", "guest_root")}
PHASES = sorted(["point", "missing", "exception", "range", "aggregate", "settings", "load-point", "load-aggregate"])


@unittest.skipUnless(all(ENV.values()), "needs CLICKHOUSE_VARIANT and CLICKHOUSE_GUEST_ROOT (the plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        self.case_module = case
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("clickhouse")
        self.cases = {c.name: c for c in make_cases(self.host, self.host.variants, [1, 2, 4], everything=True)}
        self.module = f"{ENV['guest_root']}/share/stackbench-plugin/guest.py"

    def run_case(self, name):
        host_case = self.cases[name]
        out = self.tmp / name
        root = support.guest_root(out / "root")
        (out / "guest/logs").mkdir(parents=True)
        system = support.FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        spec = support.case_spec(host_case.stack, host_case.owners, variant=host_case.variant.name,
                                 ports=self.host.ports, config=self.host.guest_config(host_case, {}),
                                 budget=asdict(self.host.budget(host_case)),
                                 paths=dict(variant=ENV["variant"], roots=dict(guest=ENV["guest_root"])))
        spec["case"].update(name=name, owners=host_case.owners)
        spec["timeouts"]["guest"] = 900
        plugin = self.case_module.load_plugin(self.module)
        server, bases = plugin.server, []

        def unpinned(ctx):
            found = server(ctx)
            bases.append(found.env.pop("CH_NATIVE_CPU_BASE"))
            return found
        plugin.server = unpinned
        # each case its own scratch, as each guest has: the server's data lives there
        runner = self.case_module.CaseRunner(spec, system, plugin, out, work=out / "work")
        return runner.run_case(900), out / "case", bases

    def test_linux_cases_pass_the_gate_on_every_owner(self):
        for name, owners in (("linux-1", 1), ("linux-2", 2), ("linux-4", 4)):
            with self.subTest(case=name):
                record, out, bases = self.run_case(name)
                self.assertTrue(record["passed"], json.dumps({k: record.get(k) for k in ("problems", "error", "traceback")},
                                                             indent=2))
                self.assertEqual(bases, ["0"])
                self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
                setup = json.loads((out / "setup.json").read_text())
                self.assertEqual((setup["rows"], setup["problems"], sorted(setup["phases"])),
                                 (1_000_000, [], ["ddl", "summary", "version"]))
                self.assertEqual(".".join(map(str, setup["server"]["version"])), "26.8.29")
                gate = json.loads((out / "gate.json").read_text())
                self.assertEqual((gate["rows"], gate["owners"], gate["problems"]), (1_000_000, owners, []))
                self.assertEqual(sorted(gate["per_owner"]), [str(o) for o in range(owners)])
                self.assertTrue(all(e["queries"] > 0 for e in gate["per_owner"].values()), gate["per_owner"])
                self.assertEqual(sorted(gate["phases"]), PHASES)
                self.assertTrue(all(e["mismatches"] == 0 and e["queries"] > 0 for e in gate["phases"].values()))
                # the real server's expression compilation, on for both load workloads (ClickHouse's defaults)
                self.assertEqual(record["fields"]["jit"], gate["jit"])
                for workload in ("point", "aggregate"):
                    self.assertEqual({name: gate["jit"][workload][name] for name in ("compile_expressions",
                                                                                     "compile_aggregate_expressions")},
                                     dict(compile_expressions="1", compile_aggregate_expressions="1"), gate["jit"])
                clickhouse = json.loads((out / "clickhouse.json").read_text())
                self.assertEqual(clickhouse["stop"], dict(signal="SIGTERM", exit_status=0))
                self.assertEqual(clickhouse["argv"][0], f"{ENV['variant']}/bin/clickhouse-server")
                self.assertEqual(clickhouse["env"], dict(CH_NATIVE_WORKERS=str(owners)))
                self.assertEqual(clickhouse["problems"], [])
                # every owner's report at the exit: at least the gate's connections on it; all of them the
                # gate's, the setup's and the readiness probes' (a refused probe connected to nothing)
                reports = {r["owner"]: r for r in clickhouse["owners"]}
                self.assertEqual(sorted(reports), list(range(owners)))
                self.assertTrue(all(r["backend"] == "linux" for r in reports.values()), reports)
                self.assertTrue(all(reports[int(o)]["accepted"] >= e["connections"]
                                    for o, e in gate["per_owner"].items()), (reports, gate["per_owner"]))
                accepted = sum(r["accepted"] for r in reports.values())
                self.assertTrue(gate["connections"] + 2 <= accepted <= gate["connections"] + 1 + clickhouse["probes"],
                                (reports, gate["connections"], clickhouse["probes"]))


if __name__ == "__main__":
    unittest.main()
