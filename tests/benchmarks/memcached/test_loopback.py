"""Whole memcached cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real Linux libevent-mux memcached with the
real client: the version probe, the correctness gate in both protocols on every owner, stats
settings, SIGTERM and every verdict. Real traffic through the real case logic, but over loopback,
not over a VF.

Runs in the plugin's sandbox test (tests.benchmarks.memcached.selftest), which sets
MEMCACHED_VARIANT (.#benchmarks.memcached.linux) and MEMCACHED_GUEST_ROOT (the plugin's guest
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

ENV = {name: os.environ.get(f"MEMCACHED_{name.upper()}") for name in ("variant", "guest_root")}
PHASES = ["set", "get", "multi-get", "miss", "add", "add-get", "replace", "replace-get", "delete", "delete-again",
          "get-after-delete", "counters"]
PHASES = sorted(PHASES + [f"binary-{phase}" for phase in PHASES] + ["cross", "delete-all"])


@unittest.skipUnless(all(ENV.values()), "needs MEMCACHED_VARIANT and MEMCACHED_GUEST_ROOT (the plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        self.case_module = case
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("memcached")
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
        runner = self.case_module.CaseRunner(spec, system, self.case_module.load_plugin(self.module), out)
        return runner.run_case(900), out / "case"

    def test_linux_cases_pass_the_gate_on_every_owner(self):
        for name, owners in (("linux-1", 1), ("linux-2", 2), ("linux-4", 4)):
            with self.subTest(case=name):
                record, out = self.run_case(name)
                self.assertTrue(record["passed"], json.dumps(record, indent=2)[-4000:])
                self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
                self.assertEqual(record["fields"]["tcp_nodelay"], "yes")
                gate = json.loads((out / "gate.json").read_text())
                self.assertEqual((gate["keys"], gate["owners"], gate["problems"]), (2048, owners, []))
                self.assertEqual(sorted(gate["per_owner"]), [str(o) for o in range(owners)])
                self.assertTrue(all(e["requests"] > 0 for e in gate["per_owner"].values()), gate["per_owner"])
                self.assertTrue(all(n >= 8 for n in gate["connections"].values()), gate["connections"])
                self.assertEqual(sorted(gate["phases"]), PHASES)
                self.assertTrue(all(e["mismatches"] == 0 and e["requests"] > 0 for e in gate["phases"].values()))
                self.assertEqual(gate["phases"]["set"]["requests"], 2048)
                self.assertEqual((gate["stats"]["curr_items"], gate["stats"]["evictions"]), ("0", "0"))
                settings = gate["settings"]
                self.assertEqual((settings["num_threads"], settings["udpport"], settings["binding_protocol"]),
                                 (str(owners), "0", "auto-negotiate"))
                memcached = json.loads((out / "memcached.json").read_text())
                self.assertEqual(memcached["stop"], dict(signal="SIGTERM", exit_status=0))
                self.assertEqual(memcached["argv"], [f"{ENV['variant']}/bin/memcached", "-U", "0", "-l", "127.0.0.1",
                                                     "-p", "11211", "-t", str(owners), "-m", "1024"])
                self.assertEqual(memcached["problems"], [])


if __name__ == "__main__":
    unittest.main()
