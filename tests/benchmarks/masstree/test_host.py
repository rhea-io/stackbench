"""Masstree's host side: its variants (stock and one per stack) and the plan from launch/stacks, its
budgets and guest configuration, the guest root's modules (every helper guest.py imports is installed
next to it) and the build-identity checks over fake builds."""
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

import masstree_server

HERE = Path(__file__).resolve().parent
PLUGIN = plugins.load("masstree")
HOST = type(PLUGIN).budget.__globals__
MUX = ["mux_epoll_wait", "stack_workers_start", "stack_controller_run"]


class PlanTest(unittest.TestCase):
    def test_cases(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True, flamegraphs=True)
        expected = [(f"stock-{n}", "serve") for n in (1, 2, 4)] + \
            [(f"{s}-{n}", stacks.case_kind(s, n)) for s in stacks.STACKS for n in (1, 2, 4) if stacks.case_kind(s, n)]
        self.assertEqual([(c.name, c.kind) for c in cases], expected)
        self.assertEqual([c.name for c in cases if c.kind == "refuse"], ["fstack-2", "demikernel-2"])
        self.assertEqual([c.name for c in cases if c.owners == 4], ["stock-4", "linux-4", "ix-4", "ntcp-4"])
        self.assertFalse(any(c.flamegraphs for c in cases))
        for case in cases:
            self.assertEqual((case.variant.attribute, case.stack),
                             (("benchmarks", "masstree", case.variant.name),
                              "linux" if case.variant.name == "stock" else case.variant.name))
            self.assertEqual(case.native_owners, stacks.native_owners(case.stack, case.owners))
        with self.assertRaisesRegex(Failure, "nope"):
            planning.select(PLUGIN, False, ["nope"])

    def test_stock(self):
        stock, *variants = PLUGIN.variants
        self.assertEqual((stock.name, stock.stack, stock.per_owner, stock.passthru), ("stock", "linux", True, ()))
        self.assertEqual([v.name for v in variants], list(stacks.STACKS))
        cases = {c.name: c for c in planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["stock,linux"]),
                                                        [1, 2, 4], measure=True)}
        self.assertEqual(list(cases), ["stock-1", "stock-2", "stock-4", "linux-1", "linux-2", "linux-4"])
        for n in (1, 2, 4):
            # the linux case's owners (mtd's --threads), CPU roles, budget, gate, load and measurement
            stock_case, linux_case = cases[f"stock-{n}"], cases[f"linux-{n}"]
            self.assertEqual((stock_case.owners, stock_case.native_owners, stock_case.kind, stock_case.measure),
                             (n, linux_case.native_owners, "serve", True))
            self.assertEqual(stacks.roles(stock_case.stack, stock_case.native_owners),
                             stacks.roles(linux_case.stack, linux_case.native_owners))
            self.assertEqual(PLUGIN.budget(stock_case), PLUGIN.budget(linux_case))
            self.assertEqual(PLUGIN.case_roots(stock_case), ("guest", "load"))
            config, linux = PLUGIN.guest_config(stock_case, {}), PLUGIN.guest_config(linux_case, {})
            self.assertEqual((config.pop("stock"), linux.pop("stock")), (True, False))
            self.assertEqual(config, linux)
        requests, _ = planning.root_requests(PLUGIN, list(cases.values()), "6_12")
        self.assertEqual(requests["variant.stock"], (("benchmarks", "masstree", "stock"), ()))
        # the latency breakdown traces socket-mux's workers: no stock build of it
        with self.assertRaisesRegex(ValueError, "--diagnostic latency-breakdown: stock has no latency-trace build"):
            planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["stock"]), [1],
                                diagnostic=stacks.LATENCY_BREAKDOWN)
        (case,) = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [1],
                                      diagnostic=stacks.LATENCY_BREAKDOWN)
        self.assertEqual(case.variant.attribute, ("benchmarks-trace", "masstree", "linux"))

    def test_roots(self):
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [1, 2, 4])
        requests, per_case = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["plugin.guest"], (("tests", "benchmarks", "masstree", "guest"), ()))
        self.assertEqual(requests["variant.ntcp"], (("benchmarks", "masstree", "ntcp"),
                                                    (("backendLibs", ("backendLibs",)),
                                                     ("custom_dpdk", ("custom_dpdk",)))))
        self.assertEqual(requests["variant.linux"], (("benchmarks", "masstree", "linux"), ()))
        for case in cases:
            self.assertEqual(per_case[case.name], ["guest.system", "guest.agent", "plugin.guest",
                                                   f"variant.{case.variant.name}"])

    def test_measure_cases(self):
        self.assertEqual(PLUGIN.load_workloads, ("get95", "get50"))
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True, measure=True)
        for case in cases:
            self.assertEqual(case.measure, case.kind == "serve")
            self.assertEqual(PLUGIN.case_roots(case), ("guest", "load") if case.measure else ("guest",))
            self.assertEqual("measure" in PLUGIN.guest_config(case, {}), case.measure)
            planning.timeouts(case, PLUGIN.budget(case), 300)
        # the preload, then 2 workloads x 5 points, each a warmup and a window
        self.assertEqual(PLUGIN.budget(cases[0]).measure, 300 + 10 + 2 * 5 * (10 + 20 + 30 + 20))
        self.assertEqual(PLUGIN.guest_config(cases[0], {})["measure"],
                         dict(warmup=10, window=30, repeats=1, open_loop_rps={}))
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [4], measure=True,
                                    repeats=3, open_loop_rps={"get95": 100000.0})
        for case in cases:
            self.assertEqual(PLUGIN.budget(case).measure, 310 + load.seconds(2, repeats=3, fixed=1))
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"]["open_loop_rps"], {"get95": 100000.0})
            planning.timeouts(case, PLUGIN.budget(case), 300)
        case = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True,
                                   repeats_at={8: 8})[0]
        self.assertEqual(PLUGIN.budget(case).measure, 310 + load.seconds(2, at={8: 8}))
        self.assertEqual(PLUGIN.guest_config(case, {})["measure"]["repeats_at"], {"8": 8})
        planning.timeouts(case, PLUGIN.budget(case), 300)
        with self.assertRaisesRegex(Failure, "masstree has no load workload 'get'"):
            planning.make_cases(PLUGIN, PLUGIN.variants, [1], measure=True, open_loop_rps={"get": 1.0})

    def test_the_runs_own_load_settings(self):
        # mtd listens with a backlog of 4096: c=256 and 105 fixed-rate connections fit every 4-owner stack
        self.assertEqual((PLUGIN.listen_backlog, masstree_server.LISTEN_BACKLOG), (4096, 4096))
        stock, *variants = PLUGIN.variants
        self.assertEqual((stock.listen_backlog, [v.listen_backlog for v in variants]), (100, [None] * len(variants)))
        selected = planning.select(PLUGIN, False, ["linux,ntcp,ix"])
        cases = planning.make_cases(PLUGIN, selected, [4], measure=True, repeats=3,
                                    open_loop_rps={"get95": 278489.0, "get50": 277787.0}, repeats_at={8: 8},
                                    concurrencies=(1, 8, 32, 128, 256), open_loop_connections=105)
        self.assertEqual([c.name for c in cases], ["linux-4", "ix-4", "ntcp-4"])
        for case in cases:
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"],
                             load.settings(3, {"get95": 278489.0, "get50": 277787.0}, {8: 8}, (1, 8, 32, 128, 256),
                                           105))
            self.assertEqual(PLUGIN.budget(case).measure, 310 + load.seconds(
                2, repeats=3, fixed=2, at={8: 8}, closed=(1, 8, 32, 128, 256)))
            planning.timeouts(case, PLUGIN.budget(case), 300)
        # the fixed-rate points alone: only their windows
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["ntcp"]), [4], measure=True, repeats=3,
                                    open_loop_rps={"get95": 278489.0, "get50": 277787.0}, open_loop_connections=42,
                                    points="fixed")
        self.assertEqual(PLUGIN.guest_config(cases[0], {})["measure"]["points"], "fixed")
        self.assertEqual(PLUGIN.budget(cases[0]).measure, 310 + 2 * (10 + 20) + 6 * (30 + 20))
        # beyond ntcp's and IX's 1024 connections per owner
        for stack in ("ntcp", "ix"):
            with self.subTest(stack=stack), self.assertRaisesRegex(Failure, f"{stack}-4: up to 2048 connections"):
                planning.make_cases(PLUGIN, planning.select(PLUGIN, False, [stack]), [4], measure=True,
                                    concurrencies=(1, 2048))
        planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True,
                            concurrencies=(1, 2048))
        # upstream mtd listens with a backlog of 100: beyond it on stock, not on linux
        for options, most in ((dict(concurrencies=(1, 8, 32, 128)), 128),
                              (dict(open_loop_rps={"get95": 278489.0, "get50": 277787.0}, open_loop_connections=105,
                                    points="fixed"), 111)):
            with self.subTest(options=options), self.assertRaisesRegex(
                    Failure, f"stock-4: up to {most} connections of a load point, beyond linux's 100 "
                    "\\(Linux: listen\\(\\) backlog 100 clamped to somaxconn 4096\\)"):
                planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["stock"]), [4], measure=True, **options)
            planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True, **options)
        planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["stock"]), [1, 2, 4], measure=True,
                            concurrencies=(1, 8, 32, 100))
        # a stack of no known limit
        with self.assertRaisesRegex(Failure, "mtcp-1: mtcp has no known connection limit"):
            planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["mtcp"]), [1], measure=True,
                                concurrencies=(1, 8))

    def test_client_timestamps(self):
        selected = planning.select(PLUGIN, False, ["linux,ntcp,ix"])
        rates = {"get95": 278489.0, "get50": 277787.0}
        cases = planning.make_cases(PLUGIN, selected, [4], measure=True, repeats=3, open_loop_rps=rates,
                                    open_loop_connections=105, points="fixed", timestamps="hardware")
        for case in cases:
            self.assertEqual(case.diagnostic, stacks.XYLEM_HARDWARE_TIMESTAMPS)
            self.assertEqual(PLUGIN.case_roots(case), ("guest", "load", "timestamps"))
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"],
                             load.settings(3, rates, connections=105, points="fixed", timestamps="hardware"))
            self.assertEqual(PLUGIN.budget(case).measure, 310 + 2 * (10 + 20) + 6 * (30 + 20) + 10 + 4 * 10)
            planning.timeouts(case, PLUGIN.budget(case), 300)
        requests, per_case = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["plugin.timestamps"], (("tests", "benchmarks", "masstree", "timestamps"), ()))
        case = planning.make_cases(PLUGIN, selected[:1], [4], measure=True, timestamps="kernel")[0]
        self.assertEqual((case.diagnostic, PLUGIN.case_roots(case)), (stacks.XYLEM_KERNEL_TIMESTAMPS, ("guest", "load")))

    def test_budgets_and_guest_config(self):
        cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])}
        serve, refuse = PLUGIN.budget(cases["linux-2"]), PLUGIN.budget(cases["fstack-2"])
        self.assertEqual((serve.ready, serve.client, serve.stop), (120, 310, 40))
        self.assertEqual(refuse.seconds("refuse"), 10 + 120 + 30)
        config = PLUGIN.guest_config(cases["linux-2"], {})
        self.assertEqual((config["port"], config["gate_keys"], config["load_keys"], config["value_size"]),
                         (2117, 8192, 100000, 64))
        self.assertEqual(config["seconds"], dict(probe=5, request=30, gate=300, preload=300, stop=30, kill=10))
        self.assertIsNone(config["build"])
        self.assertFalse(config["stock"])
        self.assertEqual((PLUGIN.ports, PLUGIN.requirements, PLUGIN.guest_roots), ((2117,), (), ("guest",)))
        json.dumps(config)


class GuestRootTest(unittest.TestCase):
    """default.nix installs guest.py and every helper module it imports next to it."""

    def test_helpers_are_installed_next_to_the_guest_module(self):
        nix = (HERE / "default.nix").read_text()
        installed = set(re.findall(r"install -Dm444 \$\{(?:\./|\.\./\.\./\.\./launch/)([a-z_]+)\.py\} \$d/\1\.py", nix))
        local = {p.stem: p for root in (HERE, HERE.parents[2] / "launch")
                 for p in root.glob("*.py") if not p.stem.startswith("test_")}
        seen, todo = set(), ["guest"]
        while todo:
            module = todo.pop()
            seen.add(module)
            for node in ast.walk(ast.parse(local[module].read_text())):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
                todo += [n for n in names if n in local and n not in seen]
        self.assertLessEqual(seen | {"masstree_client"}, installed)
        self.assertNotIn("host", installed)


class BuildIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        PLUGIN.identities.clear()
        PLUGIN.verified.clear()
        self.cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True)}
        guest = self.tmp / "guest"
        (guest / "share/stackbench-plugin").mkdir(parents=True)
        (guest / "bin").mkdir()
        (guest / "bin/masstree-test-python").write_text("#!/bin/sh\n")
        (guest / "bin/masstree-test-python").chmod(0o755)
        self.roots = dict(guest=str(guest))
        self.builds = {}

    def variant(self, name, defined, imported=(), backend=None, libs=True):
        output = self.tmp / f"masstree-{name}"
        (output / "bin").mkdir(parents=True)
        executable = output / "bin/mtd"
        executable.write_bytes(support.elf_image(defined=defined, imported=imported))
        executable.chmod(0o755)
        passthru = {}
        if libs:
            for key in ("backendLibs", "custom_dpdk"):
                (self.tmp / f"{name}-{key}").mkdir()
                passthru[key] = str(self.tmp / f"{name}-{key}")
        # the evaluated backend (default.nix): the variant's own unless given, none of stock
        evaluated = backend if backend is not None else None if name == "stock" else name
        self.builds[name] = dict(backend=evaluated, path=str(output), backendLibs=passthru.get("backendLibs"),
                                 custom_dpdk=passthru.get("custom_dpdk"))
        (self.tmp / "guest/share/stackbench-plugin/builds.json").write_text(json.dumps(self.builds))
        return dict(variant=str(output), passthru=passthru, roots=self.roots)

    def check(self, name, built):
        return HOST["build_identity"](self.cases[name], built)

    def test_good_builds(self):
        identity = self.check("linux-1", self.variant("linux", MUX, libs=False))
        self.assertEqual((identity["variant"], identity["backend"], identity["backendLibs"]), ("linux", "linux", None))
        identity = self.check("ntcp-4", self.variant("ntcp", MUX + ["ntcp_mux_epoll_wait"]))
        self.assertEqual(identity["custom_dpdk"], str(self.tmp / "ntcp-custom_dpdk"))
        self.check("gvisor-1", self.variant("gvisor", MUX, imported=["gvisor_socket"]))
        # the plugin checks each build once for every owner count
        built = self.variant("caladan", MUX + ["tcp_readv2"])
        PLUGIN.check_build(self.cases["caladan-1"], built, None)
        PLUGIN.check_build(self.cases["caladan-2"], built, None)
        self.assertIs(PLUGIN.identities["caladan-1"], PLUGIN.identities["caladan-2"])
        self.assertEqual(PLUGIN.guest_config(self.cases["caladan-2"], built)["build"]["variant"], "caladan")

    def test_stock(self):
        built = self.variant("stock", ["main", "Clp_NewParser"], imported=["accept", "epoll_wait"], libs=False)
        identity = self.check("stock-1", built)
        self.assertEqual((identity["variant"], identity["backend"], identity["backendLibs"]), ("stock", None, None))
        # every owner count of stock runs the one build
        for n in (1, 2, 4):
            PLUGIN.check_build(self.cases[f"stock-{n}"], built, None)
        self.assertIs(PLUGIN.identities["stock-1"], PLUGIN.identities["stock-4"])
        self.assertEqual(PLUGIN.guest_config(self.cases["stock-4"], built)["build"]["variant"], "stock")

    def test_a_socket_mux_build_is_not_stock(self):
        with self.assertRaisesRegex(Exception, r"stock-1: the stock binary carries \['mux_epoll_wait', "
                                    r"'stack_workers_start', 'stack_controller_run'\]"):
            self.check("stock-1", self.variant("stock", MUX, libs=False))
        shutil.rmtree(self.tmp / "masstree-stock")
        with self.assertRaisesRegex(Exception, r"the stock binary carries \['stack_controller_run'\]"):
            self.check("stock-2", self.variant("stock", ["main"], imported=["stack_controller_run"], libs=False))
        shutil.rmtree(self.tmp / "masstree-stock")
        with self.assertRaisesRegex(Exception, "evaluated backend is 'linux'"):
            self.check("stock-1", self.variant("stock", ["main"], backend="linux", libs=False))
        # the linux variant's build in stock's place, and stock's in the linux variant's
        linux = self.variant("linux", MUX, libs=False)
        with self.assertRaisesRegex(Exception, "stock-1: built .*masstree-linux, evaluated .*masstree-stock"):
            self.check("stock-1", linux)
        with self.assertRaisesRegex(Exception, r"linux-1: not the socket-mux build, missing \['mux_epoll_wait', "
                                    r"'stack_workers_start'\]"):
            self.check("linux-1", self.swap("linux", "stock"))

    def swap(self, name, other):
        """The build of `other` where variant `name`'s is evaluated."""
        self.builds[name] = dict(self.builds[name], path=self.builds[other]["path"])
        (self.tmp / "guest/share/stackbench-plugin/builds.json").write_text(json.dumps(self.builds))
        return dict(variant=self.builds[other]["path"], passthru={}, roots=self.roots)

    def test_wrong_builds_are_refused(self):
        with self.assertRaisesRegex(Exception, "not the socket-mux build"):
            self.check("linux-1", self.variant("linux", ["main", "mux_epoll_wait"], libs=False))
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
            self.check("vpp-1", dict(built, variant=str(self.tmp / "masstree-tas")))
        os.chmod(Path(built["variant"]) / "bin/mtd", 0o644)
        with self.assertRaisesRegex(Exception, "is not an executable"):
            self.check("vpp-1", built)
        built = self.variant("iip", MUX + ["iip_run"])
        (Path(self.roots["guest"]) / "bin/masstree-test-python").unlink()
        with self.assertRaisesRegex(Exception, "lacks bin/masstree-test-python"):
            self.check("iip-1", built)


if __name__ == "__main__":
    unittest.main()
