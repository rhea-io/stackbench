"""h2o's host side: its variants and the 30-case plan from launch/stacks, its budgets and guest
configuration, the guest root's modules (every helper guest.py imports is installed next to it)
and the build-identity checks over fake builds."""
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
PLUGIN = plugins.load("h2o")
HOST = type(PLUGIN).budget.__globals__
MUX = ["mux_epoll_wait", "stack_workers_start", "stack_controller_run"]


class PlanTest(unittest.TestCase):
    def test_cases(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True, flamegraphs=True)
        names = [c.name for c in cases]
        self.assertEqual(names, ["stock-1", "stock-2", "stock-4"]
                         + [f"{s}-{n}" for s in stacks.STACKS for n in (1, 2, 4) if stacks.case_kind(s, n) is not None])
        self.assertEqual(len(names), 30)
        refused = ["fstack-2", "demikernel-2"]
        self.assertEqual([c.name for c in cases if c.kind == "refuse"], refused)
        self.assertEqual({c.kind for c in cases if c.name not in refused}, {"serve"})
        self.assertEqual([c.name for c in cases if c.owners == 4], ["stock-4", "linux-4", "ix-4", "ntcp-4"])
        self.assertFalse(any(c.flamegraphs for c in cases))
        for case in cases:
            self.assertEqual(case.variant.attribute, ("benchmarks", "h2o", case.variant.name))
            self.assertEqual(case.stack, "linux" if case.variant.name == "stock" else case.variant.name)
        # stock: the linux case's owner count, native configuration and CPUs
        by_name = {c.name: c for c in cases}
        for n in (1, 2, 4):
            stock, linux = by_name[f"stock-{n}"], by_name[f"linux-{n}"]
            self.assertEqual((stock.owners, stock.kind, stock.native_owners), (n, "serve", n))
            self.assertEqual((stock.stack, stock.owners, stock.native_owners), (linux.stack, linux.owners,
                                                                                linux.native_owners))
        only = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["stock"]), [1, 4])
        self.assertEqual([(c.name, c.owners, c.kind) for c in only], [("stock-1", 1, "serve"), ("stock-4", 4, "serve")])
        only = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["demikernel,linux"]), [2])
        self.assertEqual([(c.name, c.kind, c.native_owners) for c in only],
                         [("linux-2", "serve", 2), ("demikernel-2", "refuse", 1)])
        with self.assertRaisesRegex(Failure, "nope"):
            planning.select(PLUGIN, False, ["linux,nope"])

    def test_ntcp_serves_one_two_and_four_owners(self):
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["ntcp"]), [1, 2, 4])
        self.assertEqual([(c.name, c.owners, c.kind, c.native_owners) for c in cases],
                         [(f"ntcp-{n}", n, "serve", n) for n in (1, 2, 4)])
        requests, per_case = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["variant.ntcp"], (("benchmarks", "h2o", "ntcp"),
                                                    (("backendLibs", ("backendLibs",)),
                                                     ("custom_dpdk", ("custom_dpdk",)))))
        for case in cases:
            self.assertEqual(per_case[case.name], ["guest.system", "guest.agent", "plugin.guest", "plugin.workload",
                                                   "variant.ntcp"])

    def test_roots(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])
        requests, per_case = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["plugin.workload"], (("tests", "benchmarks", "h2o", "workload"), ()))
        self.assertEqual(requests["plugin.guest"], (("tests", "benchmarks", "h2o", "guest"), ()))
        self.assertEqual(requests["variant.linux"], (("benchmarks", "h2o", "linux"), ()))
        self.assertEqual(requests["variant.stock"], (("benchmarks", "h2o", "stock"), ()))
        for case in cases:
            self.assertEqual(per_case[case.name][-3:], ["plugin.guest", "plugin.workload", f"variant.{case.variant.name}"])

    def test_measure_cases(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True, measure=True)
        for case in cases:
            self.assertEqual(case.measure, case.kind == "serve")
            self.assertEqual(PLUGIN.case_roots(case), ("guest", "workload", "load") if case.measure
                             else ("guest", "workload"))
            self.assertEqual("measure" in PLUGIN.guest_config(case, {}), case.measure)
            planning.timeouts(case, PLUGIN.budget(case), 300)
        linux = next(c for c in cases if c.name == "linux-4")
        # the gate, then 10 points (5 per document), each a warmup and a window
        self.assertEqual(PLUGIN.budget(linux).measure, 600 + 10 + 10 * (10 + 20 + 30 + 20))
        self.assertEqual(PLUGIN.budget(linux).measure, 610 + load.seconds(2))
        self.assertEqual(PLUGIN.guest_config(linux, {})["measure"],
                         dict(warmup=10, window=30, repeats=1, open_loop_rps={}))

    def test_repeated_measure_cases_with_fixed_open_loop_rates_fit(self):
        self.assertEqual(PLUGIN.load_workloads, ("small", "16k"))
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [4], measure=True,
                                    repeats=3, open_loop_rps={"small": 50000.0, "16k": 20000.0})
        for case in cases:
            self.assertEqual(PLUGIN.budget(case).measure, 610 + 12 * (10 + 20 + 3 * (30 + 20)))
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"]["open_loop_rps"],
                             {"16k": 20000.0, "small": 50000.0})
            planning.timeouts(case, PLUGIN.budget(case), 300)
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True,
                                    repeats=10, open_loop_rps={"small": 1.0, "16k": 1.0})
        planning.timeouts(cases[0], PLUGIN.budget(cases[0]), 300)
        case = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True,
                                   repeats_at={8: 8})[0]
        self.assertEqual(PLUGIN.budget(case).measure, 610 + load.seconds(2, at={8: 8}))
        self.assertEqual(PLUGIN.guest_config(case, {})["measure"]["repeats_at"], {"8": 8})
        planning.timeouts(case, PLUGIN.budget(case), 300)
        with self.assertRaisesRegex(Failure, "h2o has no load workload 'large'"):
            planning.make_cases(PLUGIN, PLUGIN.variants, [1], measure=True, open_loop_rps={"large": 1.0})

    def test_the_runs_own_load_settings(self):
        # h2o listens with a backlog of 65535: ntcp and IX take their tables' 1024 per owner, Linux somaxconn
        self.assertEqual(PLUGIN.listen_backlog, 65535)
        selected = planning.select(PLUGIN, False, ["linux,ntcp,ix"])
        cases = planning.make_cases(PLUGIN, selected, [4], measure=True, repeats=3,
                                    open_loop_rps={"small": 211077.0, "16k": 102699.0}, repeats_at={128: 5},
                                    concurrencies=(32, 128), open_loop_connections=105)
        self.assertEqual([c.name for c in cases], ["linux-4", "ix-4", "ntcp-4"])
        for case in cases:
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"],
                             load.settings(3, {"small": 211077.0, "16k": 102699.0}, {128: 5}, (32, 128), 105))
            self.assertEqual(PLUGIN.budget(case).measure, 610 + load.seconds(
                2, repeats=3, fixed=2, at={128: 5}, closed=(32, 128)))
            planning.timeouts(case, PLUGIN.budget(case), 300)
        # the fixed-rate points alone: only their windows
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["ntcp"]), [4], measure=True, repeats=3,
                                    open_loop_rps={"small": 211077.0, "16k": 102699.0}, open_loop_connections=42,
                                    points="fixed")
        self.assertEqual(PLUGIN.guest_config(cases[0], {})["measure"]["points"], "fixed")
        self.assertEqual(PLUGIN.budget(cases[0]).measure, 610 + 2 * (10 + 20) + 6 * (30 + 20))
        for stack in ("ntcp", "ix"):
            with self.subTest(stack=stack), self.assertRaisesRegex(Failure, f"{stack}-4: up to 2048 connections"):
                planning.make_cases(PLUGIN, planning.select(PLUGIN, False, [stack]), [4], measure=True,
                                    concurrencies=(1, 2048))
        with self.assertRaisesRegex(Failure, "mtcp-1: mtcp has no known connection limit"):
            planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["mtcp"]), [1], measure=True,
                                concurrencies=(1, 8))

    def test_a_profile_point_is_budgeted_on_stacks_that_pin_their_owners(self):
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["ntcp"]), [4], measure=True, repeats=3,
                                    concurrencies=(32, 128),
                                    profile_points=[dict(workload="small", point="closed-loop-128")])
        self.assertEqual(cases[0].profile_point, "small:closed-loop-128")
        self.assertEqual(PLUGIN.budget(cases[0]).measure,
                         610 + load.seconds(2, repeats=3, closed=(32, 128), profile=1))
        planning.timeouts(cases[0], PLUGIN.budget(cases[0]), 300)
        with self.assertRaisesRegex(Failure, "linux-4"):
            planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True,
                                profile_points=[dict(workload="small", point="closed-loop-128")])
        with self.assertRaisesRegex(Failure, "h2o has no load workload 'large'"):
            planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["ntcp"]), [4], measure=True,
                                profile_points=[dict(workload="large", point="closed-loop-128")])

    def test_variants(self):
        stock, *backends = PLUGIN.variants
        self.assertEqual((stock.name, stock.stack, stock.per_owner, stock.passthru), ("stock", "linux", True, ()))
        self.assertEqual([v.name for v in backends], list(stacks.STACKS))
        self.assertTrue(all(v.per_owner and v.passthru == () and v.stack == v.name for v in backends))
        self.assertEqual((PLUGIN.attribute, PLUGIN.guest_roots), (("tests", "benchmarks", "h2o"), ("guest", "workload")))
        self.assertEqual((PLUGIN.ports, PLUGIN.requirements), ((8080,), ()))

    def test_budgets_and_guest_config(self):
        cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])}
        serve, refuse = PLUGIN.budget(cases["linux-2"]), PLUGIN.budget(cases["fstack-2"])
        self.assertEqual((serve.ready, serve.client, serve.stop), (300, 600 + 30 + 20, 70))
        self.assertEqual(refuse.seconds("refuse"), 10 + 120 + 60)
        for case in cases.values():
            planning.timeouts(case, PLUGIN.budget(case), 300)
        config = PLUGIN.guest_config(cases["linux-1"], {})
        self.assertEqual((config["stock"], config["port"], config["connections"], config["rounds"], config["churn"],
                          config["churn_concurrency"]), (False, 8080, 8, 4, 200, 8))
        self.assertEqual(config["seconds"], dict(probe=5, request=60, client=600, stop=60, kill=10))
        json.dumps(config)
        # stock: the same workload, bounds and budgets
        stock = PLUGIN.guest_config(cases["stock-1"], {})
        self.assertTrue(stock["stock"])
        self.assertEqual(dict(stock, stock=False, build=None), dict(config, build=None))
        self.assertEqual(PLUGIN.budget(cases["stock-2"]), serve)


class GuestRootTest(unittest.TestCase):
    """default.nix installs guest.py and every helper module it (or a helper) imports next to it."""

    def test_helpers_are_installed_next_to_the_guest_module(self):
        nix = (HERE / "default.nix").read_text()
        installed = set(re.findall(r"install -Dm444 \$\{(?:\./|\.\./\.\./\.\./launch/)([a-z0-9_]+)\.py\} \$d/\1\.py", nix))
        self.assertIn("guest", installed)
        local = {p.stem: p for root in (HERE, HERE.parents[2] / "launch")
                 for p in root.glob("*.py") if not p.stem.startswith("test_")}
        seen, todo = set(), ["guest"]
        while todo:
            module = todo.pop()
            seen.add(module)
            tree = ast.parse(local[module].read_text())
            for node in ast.walk(tree):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
                todo += [n for n in names if n in local and n not in seen]
        # the client runs as a script next to guest.py
        self.assertLessEqual(seen | {"h2o_client"}, installed)
        self.assertNotIn("host", installed)


class BuildIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        PLUGIN.identities.clear()
        PLUGIN.verified.clear()
        self.cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True)}
        guest, workload = self.tmp / "guest", self.tmp / "workload"
        (guest / "share/stackbench-plugin").mkdir(parents=True)
        (guest / "bin").mkdir()
        (guest / "bin/h2o-test-python").write_text("#!/bin/sh\n")
        (guest / "bin/h2o-test-python").chmod(0o755)
        (workload / "docs").mkdir(parents=True)
        (workload / "documents.json").write_text("[]")
        self.roots = dict(guest=str(guest), workload=str(workload))
        self.builds = {}

    def variant(self, name, defined, imported=(), backend="", libs=True):
        output = self.tmp / f"h2o-{name}"
        (output / "bin").mkdir(parents=True)
        executable = output / "bin/h2o"
        executable.write_bytes(support.elf_image(defined=defined, imported=imported))
        executable.chmod(0o755)
        passthru = {}
        if libs:
            for key in ("backendLibs", "custom_dpdk"):
                (self.tmp / f"{name}-{key}").mkdir()
                passthru[key] = str(self.tmp / f"{name}-{key}")
        # stock's evaluated backend is none
        if backend == "":
            backend = None if name == "stock" else name
        self.builds[name] = dict(backend=backend, path=str(output), backendLibs=passthru.get("backendLibs"),
                                 custom_dpdk=passthru.get("custom_dpdk"))
        (self.tmp / "guest/share/stackbench-plugin/builds.json").write_text(json.dumps(self.builds))
        return dict(variant=str(output), passthru=passthru, roots=self.roots)

    def check(self, name, built):
        return HOST["build_identity"](self.cases[name], built)

    def test_good_builds(self):
        identity = self.check("linux-1", self.variant("linux", MUX, libs=False))
        self.assertEqual((identity["variant"], identity["backend"], identity["backendLibs"]), ("linux", "linux", None))
        identity = self.check("gvisor-1", self.variant("gvisor", MUX, imported=["gvisor_socket"]))
        self.assertEqual(identity["backendLibs"], str(self.tmp / "gvisor-backendLibs"))
        self.check("seastar-1", self.variant("seastar", MUX + ["_ZN7seastar7reactor3runEv"]))
        self.check("fstack-2", self.variant("fstack", MUX + ["ff_socket"]))
        # the shim's C ABI, linked statically
        built = self.variant("ntcp", MUX + ["ntcp_mux_epoll_wait"])
        for owners in (1, 2, 4):
            PLUGIN.check_build(self.cases[f"ntcp-{owners}"], built, None)
        self.assertIs(PLUGIN.identities["ntcp-1"], PLUGIN.identities["ntcp-4"])
        self.assertEqual(PLUGIN.guest_config(self.cases["ntcp-4"], built)["build"]["variant"], "ntcp")
        # stock: upstream's symbols only, one build for every owner count
        built = self.variant("stock", ["main", "h2o_context_init"], libs=False)
        for owners in (1, 2, 4):
            PLUGIN.check_build(self.cases[f"stock-{owners}"], built, None)
        identity = PLUGIN.identities["stock-1"]
        self.assertIs(identity, PLUGIN.identities["stock-4"])
        self.assertEqual((identity["variant"], identity["backend"], identity["backendLibs"]), ("stock", None, None))
        self.assertEqual(PLUGIN.guest_config(self.cases["stock-2"], built)["build"]["variant"], "stock")

    def test_wrong_builds_are_refused(self):
        # a socket-mux build as stock: its symbols, defined or imported
        with self.assertRaisesRegex(Exception, r"stock binary carries \['mux_epoll_wait', 'stack_workers_start', "
                                    r"'stack_controller_run'\]"):
            self.check("stock-1", self.variant("stock", MUX, libs=False))
        shutil.rmtree(self.tmp / "h2o-stock")
        with self.assertRaisesRegex(Exception, r"stock binary carries \['stack_controller_run'\]"):
            self.check("stock-2", self.variant("stock", ["main"], imported=["stack_controller_run"], libs=False))
        shutil.rmtree(self.tmp / "h2o-stock")
        with self.assertRaisesRegex(Exception, "evaluated backend is 'linux'"):
            self.check("stock-4", self.variant("stock", ["main"], backend="linux", libs=False))
        with self.assertRaisesRegex(Exception, "not the socket-mux build"):
            self.check("linux-1", self.variant("linux", ["main", "mux_epoll_wait"], libs=False))
        shutil.rmtree(self.tmp / "h2o-linux")
        # stock as the linux variant
        with self.assertRaisesRegex(Exception, r"not the socket-mux build, missing \['mux_epoll_wait', "
                                    r"'stack_workers_start'\]"):
            self.check("linux-2", self.variant("linux", ["main", "h2o_context_init"], libs=False))
        with self.assertRaisesRegex(Exception, "no ix_ symbol"):
            self.check("ix-1", self.variant("ix", MUX + ["ff_socket"]))
        with self.assertRaisesRegex(Exception, "no ntcp_mux_ symbol"):
            self.check("ntcp-1", self.variant("ntcp", MUX + ["demi_socket"]))
        with self.assertRaisesRegex(Exception, "evaluated backend is 'linux'"):
            self.check("tas-1", self.variant("tas", MUX + ["tas_socket"], backend="linux"))
        built = self.variant("vpp", MUX, imported=["vppcom_app_create"])
        self.check("vpp-1", built)
        with self.assertRaisesRegex(Exception, "is not the variant's"):
            self.check("vpp-1", dict(built, passthru=dict(built["passthru"], backendLibs=str(self.tmp))))
        with self.assertRaisesRegex(Exception, "has no custom_dpdk"):
            self.check("vpp-1", dict(built, passthru=dict(backendLibs=built["passthru"]["backendLibs"])))
        with self.assertRaisesRegex(Exception, "evaluated"):
            self.check("vpp-1", dict(built, variant=str(self.tmp / "h2o-tas")))
        os.chmod(Path(built["variant"]) / "bin/h2o", 0o644)
        with self.assertRaisesRegex(Exception, "is not an executable"):
            self.check("vpp-1", built)
        built = self.variant("iip", MUX + ["iip_run"])
        (Path(self.roots["workload"]) / "documents.json").unlink()
        with self.assertRaisesRegex(Exception, "lacks documents.json"):
            self.check("iip-1", built)
        (Path(self.roots["workload"]) / "documents.json").write_text("[]")
        (Path(self.roots["guest"]) / "bin/h2o-test-python").unlink()
        with self.assertRaisesRegex(Exception, "lacks bin/h2o-test-python"):
            self.check("iip-1", built)


if __name__ == "__main__":
    unittest.main()
