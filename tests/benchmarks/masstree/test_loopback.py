"""Whole Masstree cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real stock mtd and the real Linux socket-mux
mtd with the real client: the handshake probe, the correctness gate on every owner, SIGINT and every
verdict. Real traffic through the real case logic, but over loopback, not over a VF. The host's
build-identity check against the real builds: each passes as itself, the socket-mux build is refused
as stock and stock's as the socket-mux build.

Runs in the plugin's sandbox test (tests.benchmarks.masstree.selftest), which sets MASSTREE_STOCK
(.#benchmarks.masstree.stock), MASSTREE_VARIANT (.linux) and MASSTREE_GUEST_ROOT (the plugin's
guest root); skipped elsewhere.
"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import selftest.support as support

ENV = {name: os.environ.get(f"MASSTREE_{name.upper()}") for name in ("stock", "variant", "guest_root")}
PHASES = ["get", "get-after-remove", "insert", "remove", "remove-all", "scan", "scan-after-remove", "update"]


@unittest.skipUnless(all(ENV.values()), "needs MASSTREE_STOCK, MASSTREE_VARIANT and MASSTREE_GUEST_ROOT (the "
                     "plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        self.case_module = case
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("masstree")
        self.cases = {c.name: c for c in make_cases(self.host, self.host.variants, [1, 2, 4], everything=True)}
        self.module = f"{ENV['guest_root']}/share/stackbench-plugin/guest.py"

    def run_case(self, name, variant):
        host_case = self.cases[name]
        out = self.tmp / name
        root = support.guest_root(out / "root")
        (out / "guest/logs").mkdir(parents=True)
        system = support.FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        spec = support.case_spec(host_case.stack, host_case.owners, variant=host_case.variant.name,
                                 ports=self.host.ports, config=self.host.guest_config(host_case, {}),
                                 budget=asdict(self.host.budget(host_case)),
                                 paths=dict(variant=variant, roots=dict(guest=ENV["guest_root"])))
        spec["case"].update(name=name, owners=host_case.owners)
        spec["timeouts"]["guest"] = 900
        runner = self.case_module.CaseRunner(spec, system, self.case_module.load_plugin(self.module), out)
        return runner.run_case(900), out / "case"

    def check_served(self, record, out, owners):
        """The case passed, its server holding kernel sockets, the gate answered right on every owner."""
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-4000:])
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
        gate = json.loads((out / "gate.json").read_text())
        self.assertEqual((gate["keys"], gate["owners"], gate["problems"], gate["row_types"]),
                         (8192, owners, [], ["Bag"]))
        self.assertEqual(sorted(gate["per_owner"]), [str(o) for o in range(owners)])
        self.assertTrue(all(e["requests"] > 0 for e in gate["per_owner"].values()), gate["per_owner"])
        self.assertEqual(sorted(gate["phases"]), PHASES)
        self.assertTrue(all(e["mismatches"] == 0 and e["requests"] > 0 for e in gate["phases"].values()))
        self.assertEqual(gate["phases"]["insert"]["requests"], 8192)
        masstree = json.loads((out / "masstree.json").read_text())
        self.assertEqual(masstree["stop"], dict(signal="SIGINT", exit_status=0))
        self.assertEqual(masstree["problems"], [])
        return gate, masstree

    def test_linux_cases_pass_the_gate_on_every_owner(self):
        for name, owners in (("linux-1", 1), ("linux-2", 2), ("linux-4", 4)):
            with self.subTest(case=name):
                record, out = self.run_case(name, ENV["variant"])
                gate, masstree = self.check_served(record, out, owners)
                self.assertEqual(masstree["argv"], [f"{ENV['variant']}/bin/mtd", "--no-log", f"--threads={owners}",
                                                    "--port=2117"])
                # mtd's owners' statistics, last written at its exit: every connection the gate opened and the
                # readiness probes' (a refused probe connected to nothing), each owner serving some
                accepted = [o["accepted"] for o in json.loads((out / "owner-stats.json").read_text())["owners"]]
                self.assertEqual(len(accepted), owners)
                self.assertTrue(all(n >= 1 for n in accepted), accepted)
                self.assertTrue(gate["connections"] + 1 <= sum(accepted) <= gate["connections"] + masstree["probes"],
                                (accepted, gate["connections"], masstree["probes"]))

    def test_stock_cases_pass_the_gate_on_every_thread(self):
        # upstream mtd's TCP threads, handed the connections in turn, are the owners its handshakes name
        for name, owners in (("stock-1", 1), ("stock-2", 2), ("stock-4", 4)):
            with self.subTest(case=name):
                record, out = self.run_case(name, ENV["stock"])
                _, masstree = self.check_served(record, out, owners)
                self.assertEqual((masstree["argv"], masstree["env"]),
                                 ([f"{ENV['stock']}/bin/mtd", "--no-log", f"--threads={owners}", "--port=2117"], {}))
                self.assertEqual(record["server"]["cpus"], list(range(owners)))
                self.assertFalse((out / "owner-stats.json").exists())

    def test_the_build_identity_of_the_real_builds(self):
        build_identity = type(self.host).check_build.__globals__["build_identity"]
        evaluated = json.loads(Path(ENV["guest_root"], "share/stackbench-plugin/builds.json").read_text())
        self.assertEqual((evaluated["stock"]["path"], evaluated["stock"]["backend"]), (ENV["stock"], None))
        self.assertEqual(evaluated["linux"]["path"], ENV["variant"])

        def check(name, output, identities=evaluated):
            # a guest root of `identities` beside the real one's interpreter
            guest = self.tmp / f"guest-{len(list(self.tmp.iterdir()))}"
            (guest / "share/stackbench-plugin").mkdir(parents=True)
            (guest / "share/stackbench-plugin/builds.json").write_text(json.dumps(identities))
            (guest / "bin").mkdir()
            (guest / "bin/masstree-test-python").symlink_to(Path(ENV["guest_root"], "bin/masstree-test-python"))
            return build_identity(self.cases[name], dict(variant=output, passthru={}, roots=dict(guest=str(guest))))

        identity = check("stock-1", ENV["stock"])
        self.assertEqual((identity["variant"], identity["backend"], identity["output"]), ("stock", None, ENV["stock"]))
        self.assertEqual(check("linux-4", ENV["variant"])["backend"], "linux")
        swapped = dict(evaluated, stock=dict(evaluated["stock"], path=ENV["variant"]),
                       linux=dict(evaluated["linux"], path=ENV["stock"]))
        with self.assertRaisesRegex(ValueError, r"stock-1: the stock binary carries \['mux_epoll_wait', "
                                    r"'stack_workers_start'"):
            check("stock-1", ENV["variant"], swapped)
        with self.assertRaisesRegex(ValueError, r"linux-1: not the socket-mux build, missing \['mux_epoll_wait', "
                                    r"'stack_workers_start'\]"):
            check("linux-1", ENV["stock"], swapped)


if __name__ == "__main__":
    unittest.main()
