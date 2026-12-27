"""Manticore's host side: its variants and the 25-case plan from launch/stacks, its budgets and
guest configuration, the guest root's modules (every helper guest.py imports is installed next
to it) and the build-identity checks over fake builds."""
import ast
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import unittest

import selftest.support as support

from harness import load, plan as planning, plugins
from harness.process import Failure
import stacks

HERE = Path(__file__).resolve().parent
PLUGIN = plugins.load("manticore")
HOST = type(PLUGIN).budget.__globals__
MUX = ["mux_epoll_wait", "stack_workers_start", "stack_controller_run"]


class PlanTest(unittest.TestCase):
    def test_cases(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2], flamegraphs=True)
        names = [c.name for c in cases]
        self.assertEqual(names, ["stock"] + [f"{s}-{n}" for s in stacks.STACKS for n in (1, 2)])
        self.assertEqual(len(names), 25)
        refused = ["fstack-2", "demikernel-2"]
        self.assertEqual([c.name for c in cases if c.kind == "refuse"], refused)
        self.assertEqual({c.kind for c in cases if c.name not in refused}, {"serve"})
        self.assertFalse(any(c.flamegraphs for c in cases))
        stock = cases[0]
        self.assertEqual((stock.owners, stock.stack, stock.native_owners, stock.variant.attribute, stock.kind),
                         (None, "linux", 1, ("benchmarks", "manticore", "stock"), "serve"))
        for case in cases[1:]:
            self.assertEqual(case.variant.attribute, ("benchmarks", "manticore", case.variant.name))
            self.assertEqual(case.stack, case.variant.name)
        only_stock = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["stock"]), [1, 2])
        self.assertEqual([(c.name, c.owners, c.kind) for c in only_stock], [("stock", None, "serve")])
        only_two = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["demikernel,linux"]), [2])
        self.assertEqual([(c.name, c.kind, c.native_owners) for c in only_two],
                         [("linux-2", "serve", 2), ("demikernel-2", "refuse", 1)])
        for selection in (["nope"], ["stock,nope"]):
            with self.assertRaisesRegex(Failure, "nope"):
                planning.select(PLUGIN, False, selection)

    def test_ntcp_serves_one_two_and_four_owners(self):
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["ntcp"]), [1, 2, 4])
        self.assertEqual([(c.name, c.stack, c.owners, c.kind, c.native_owners) for c in cases],
                         [(f"ntcp-{n}", "ntcp", n, "serve", n) for n in (1, 2, 4)])
        self.assertEqual({c.variant.attribute for c in cases}, {("benchmarks", "manticore", "ntcp")})
        requests, per_case = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["variant.ntcp"], (("benchmarks", "manticore", "ntcp"),
                                                    (("backendLibs", ("backendLibs",)),
                                                     ("custom_dpdk", ("custom_dpdk",)))))
        # no daemon and no framework derivation: the guest system and agent, the plugin's roots, the variant
        for case in cases:
            self.assertEqual(per_case[case.name], ["guest.system", "guest.agent", "plugin.guest", "plugin.workload",
                                                   "variant.ntcp"])

    def test_roots_include_the_variant_and_the_workload(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])
        requests, per_case = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["plugin.workload"], (("tests", "benchmarks", "manticore", "workload"), ()))
        self.assertEqual(requests["plugin.guest"], (("tests", "benchmarks", "manticore", "guest"), ()))
        for case in cases:
            keys = per_case[case.name]
            self.assertEqual(keys[-3:], ["plugin.guest", "plugin.workload", f"variant.{case.variant.name}"])
        # the variants keep backendLibs and custom_dpdk at their top level (the default passthru)
        self.assertEqual(requests["variant.tas"], (("benchmarks", "manticore", "tas"),
                                                   (("backendLibs", ("backendLibs",)),
                                                    ("custom_dpdk", ("custom_dpdk",)))))
        self.assertEqual(requests["variant.stock"], (("benchmarks", "manticore", "stock"), ()))

    def test_measure_cases(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2], measure=True)
        for case in cases:
            self.assertEqual(case.measure, case.kind == "serve")
            self.assertEqual(PLUGIN.measures(case), case.kind == "serve")
            self.assertEqual(PLUGIN.case_roots(case), ("guest", "workload", "load") if case.measure
                             else ("guest", "workload"))
            self.assertEqual("measure" in PLUGIN.guest_config(case, {}), case.measure)
            self.assertGreaterEqual(PLUGIN.budget(case).measure, 2 * 5 * (10 + 30))
            planning.timeouts(case, PLUGIN.budget(case), 300)
        self.assertEqual(PLUGIN.budget(cases[1]).measure, 2 * (120 + 5) + 2 * 5 * (10 + 30 + 2 * 20))
        self.assertEqual(PLUGIN.guest_config(cases[1], {})["measure"],
                         dict(warmup=10, window=30, repeats=1, open_loop_rps={}))

    def test_repeated_measure_cases_with_fixed_open_loop_rates_fit(self):
        self.assertEqual(PLUGIN.load_workloads, ("id", "and00"))
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [4], measure=True,
                                    repeats=3, open_loop_rps={"id": 15403.0, "and00": 4758.0})
        for case in cases:
            # 12 points (5 per workload and its fixed rate), each a warmup and 3 windows
            self.assertEqual(PLUGIN.budget(case).measure, 2 * (120 + 5) + 12 * (10 + 20 + 3 * (30 + 20)))
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"],
                             dict(warmup=10, window=30, repeats=3, open_loop_rps={"and00": 4758.0, "id": 15403.0}))
            timeouts = planning.timeouts(case, PLUGIN.budget(case), 300)
            self.assertEqual((timeouts.plugin, timeouts.case), (3870, 4920))
        # the most repetitions still fit
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True,
                                    repeats=10, open_loop_rps={"id": 1.0, "and00": 1.0})
        planning.timeouts(cases[0], PLUGIN.budget(cases[0]), 300)
        with self.assertRaisesRegex(Failure, "manticore has no load workload 'and01' \\(workloads: id, and00\\)"):
            planning.make_cases(PLUGIN, PLUGIN.variants, [1], measure=True, open_loop_rps={"and01": 1.0})

    def test_more_repetitions_at_concurrency_8_fit(self):
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [4], measure=True,
                                    repeats=3, open_loop_rps={"id": 15403.0, "and00": 4758.0}, repeats_at={8: 8})
        for case in cases:
            # 12 points, each a warmup; 8 windows of each workload's closed loop at 8, 3 of the 10 others
            self.assertEqual(PLUGIN.budget(case).measure, 2 * (120 + 5) + 12 * (10 + 20) + (2 * 8 + 10 * 3) * (30 + 20))
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"],
                             dict(warmup=10, window=30, repeats=3, open_loop_rps={"and00": 4758.0, "id": 15403.0},
                                  repeats_at={"8": 8}))
            timeouts = planning.timeouts(case, PLUGIN.budget(case), 300)
            self.assertEqual((timeouts.plugin, timeouts.case), (4370, 5420))
        # the most repetitions at every closed loop still fit
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True, repeats=10,
                                    open_loop_rps={"id": 1.0, "and00": 1.0},
                                    repeats_at={c: 10 for c in load.CLOSED_LOOP_CONCURRENCIES})
        planning.timeouts(cases[0], PLUGIN.budget(cases[0]), 300)

    def test_variants(self):
        stock, *backends = PLUGIN.variants
        self.assertEqual((stock.name, stock.stack, stock.per_owner, stock.passthru), ("stock", "linux", False, ()))
        self.assertEqual([v.name for v in backends], list(stacks.STACKS))
        self.assertTrue(all(v.per_owner and v.passthru == () for v in backends))
        self.assertEqual((PLUGIN.attribute, PLUGIN.guest_roots), (("tests", "benchmarks", "manticore"),
                                                                  ("guest", "workload")))
        self.assertEqual((PLUGIN.ports, PLUGIN.requirements), ((9308, 9306), ()))

    def test_budgets_and_guest_config(self):
        cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])}
        serve, refuse = PLUGIN.budget(cases["linux-2"]), PLUGIN.budget(cases["fstack-2"])
        self.assertEqual((serve.ready, serve.client, serve.stop), (300, 900 + 60 + 10 + 30 + 20, 70))
        self.assertEqual(refuse.seconds("refuse"), 10 + 120 + 60)
        for case in cases.values():
            planning.timeouts(case, PLUGIN.budget(case), 300)
        config = PLUGIN.guest_config(cases["stock"], {})
        self.assertTrue(config["stock"])
        self.assertEqual((config["ports"], config["connections"], config["churn"], config["min_bytes"],
                          config["stats_rewrites"]), (dict(http=9308, mysql=9306), 8, 200, 1_000_000, 2))
        self.assertGreaterEqual(config["seconds"]["stop"], 60)
        self.assertFalse(PLUGIN.guest_config(cases["linux-1"], {})["stock"])
        json.dumps(config)


class GuestRootTest(unittest.TestCase):
    """default.nix installs guest.py and every helper module it (or a helper) imports next to it."""

    def test_helpers_are_installed_next_to_the_guest_module(self):
        nix = (HERE / "default.nix").read_text()
        installed = set(re.findall(r"install -Dm444 \$\{\./([a-z_]+)\.py\} \$d/\1\.py", nix))
        self.assertIn("guest", installed)
        local = {p.stem for p in HERE.glob("*.py") if not p.stem.startswith("test_")}
        seen, todo = set(), ["guest"]
        while todo:
            module = todo.pop()
            seen.add(module)
            tree = ast.parse((HERE / f"{module}.py").read_text())
            for node in ast.walk(tree):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
                todo += [n for n in names if n in local and n not in seen]
        self.assertLessEqual(seen | {"manticore_client"}, installed)
        self.assertNotIn("host", installed)


class BuildIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        PLUGIN.identities.clear()
        PLUGIN.verified.clear()
        self.cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])}
        guest, workload = self.tmp / "guest", self.tmp / "workload"
        (guest / "share/stackbench-plugin").mkdir(parents=True)
        (guest / "share/stackbench-plugin/expected.json").write_text("{}")
        (guest / "bin").mkdir()
        for tool in ("manticore-test-python", "manticore-test-mariadb"):
            (guest / "bin" / tool).write_text("#!/bin/sh\n")
            (guest / "bin" / tool).chmod(0o755)
        workload.mkdir()
        for name in ("setup.json", "queries.json"):
            (workload / name).write_text("[]")
        self.roots = dict(guest=str(guest), workload=str(workload))
        self.builds = {}

    def variant(self, name, defined, imported=(), backend=None, libs=True):
        output = self.tmp / f"manticore-{name}"
        (output / "bin").mkdir(parents=True)
        executable = output / "bin/searchd"
        executable.write_bytes(support.elf_image(defined=defined, imported=imported))
        executable.chmod(0o755)
        passthru = {}
        if libs:
            for key in ("backendLibs", "custom_dpdk"):
                (self.tmp / f"{name}-{key}").mkdir()
                passthru[key] = str(self.tmp / f"{name}-{key}")
        self.builds[name] = dict(backend=backend, path=str(output), backendLibs=passthru.get("backendLibs"),
                                 custom_dpdk=passthru.get("custom_dpdk"))
        (self.tmp / "guest/share/stackbench-plugin/builds.json").write_text(json.dumps(self.builds))
        return dict(variant=str(output), passthru=passthru, roots=self.roots)

    def check(self, name, built):
        return HOST["build_identity"](self.cases[name], built)

    def test_good_builds(self):
        identity = self.check("stock", self.variant("stock", ["main", "sphinxql_parse"], libs=False))
        self.assertEqual((identity["variant"], identity["backend"]), ("stock", None))
        self.check("linux-1", self.variant("linux", MUX, backend="linux", libs=False))
        identity = self.check("gvisor-1", self.variant("gvisor", MUX, imported=["gvisor_socket"], backend="gvisor"))
        self.assertEqual(identity["backendLibs"], str(self.tmp / "gvisor-backendLibs"))
        self.check("seastar-1", self.variant("seastar", MUX + ["_ZN7seastar7reactor3runEv"], backend="seastar"))
        self.check("fstack-2", self.variant("fstack", MUX + ["ff_socket"], backend="fstack"))
        # the shim's C ABI, linked statically
        self.check("ntcp-1", self.variant("ntcp", MUX + ["ntcp_mux_epoll_wait"], backend="ntcp"))
        # the plugin checks each build once for both owner counts
        built = self.variant("caladan", MUX + ["tcp_readv2"], backend="caladan")
        PLUGIN.check_build(self.cases["caladan-1"], built, None)
        PLUGIN.check_build(self.cases["caladan-2"], built, None)
        self.assertIs(PLUGIN.identities["caladan-1"], PLUGIN.identities["caladan-2"])
        self.assertEqual(PLUGIN.guest_config(self.cases["caladan-2"], built)["build"]["variant"], "caladan")

    def test_wrong_builds_are_refused(self):
        with self.assertRaisesRegex(Exception, r"stock binary carries \['mux_epoll_wait'\]"):
            self.check("stock", self.variant("stock", ["main", "mux_epoll_wait"], libs=False))
        shutil.rmtree(self.tmp / "manticore-stock")
        with self.assertRaisesRegex(Exception, r"stock binary carries \['stack_controller_run'\]"):
            self.check("stock", self.variant("stock", ["main"], imported=["stack_controller_run"], libs=False))
        with self.assertRaisesRegex(Exception, "not the socket-mux build"):
            self.check("linux-1", self.variant("linux", ["main", "mux_epoll_wait"], backend="linux", libs=False))
        with self.assertRaisesRegex(Exception, "no ix_ symbol"):
            self.check("ix-1", self.variant("ix", MUX + ["ff_socket"], backend="ix"))
        with self.assertRaisesRegex(Exception, "no ntcp_mux_ symbol"):
            self.check("ntcp-1", self.variant("ntcp", MUX + ["demi_socket"], backend="ntcp"))
        with self.assertRaisesRegex(Exception, "evaluated backend is 'linux'"):
            self.check("tas-1", self.variant("tas", MUX + ["tas_socket"], backend="linux"))
        built = self.variant("vpp", MUX, imported=["vppcom_app_create"], backend="vpp")
        self.check("vpp-1", built)
        with self.assertRaisesRegex(Exception, "is not the variant's"):
            self.check("vpp-1", dict(built, passthru=dict(built["passthru"], backendLibs=str(self.tmp))))
        with self.assertRaisesRegex(Exception, "has no custom_dpdk"):
            self.check("vpp-1", dict(built, passthru=dict(backendLibs=built["passthru"]["backendLibs"])))
        with self.assertRaisesRegex(Exception, "evaluated"):
            self.check("vpp-1", dict(built, variant=str(self.tmp / "manticore-tas")))
        os.chmod(Path(built["variant"]) / "bin/searchd", 0o644)
        with self.assertRaisesRegex(Exception, "is not an executable"):
            self.check("vpp-1", built)
        built = self.variant("iip", MUX + ["iip_run"], backend="iip")
        (Path(self.roots["workload"]) / "queries.json").unlink()
        with self.assertRaisesRegex(Exception, "lacks queries.json"):
            self.check("iip-1", built)
        (Path(self.roots["workload"]) / "queries.json").write_text("[]")
        (Path(self.roots["guest"]) / "bin/manticore-test-mariadb").unlink()
        with self.assertRaisesRegex(Exception, "lacks bin/manticore-test-mariadb"):
            self.check("iip-1", built)


if __name__ == "__main__":
    unittest.main()
