"""ClickHouse's host side: its variants (stock and one per stack) and the plan from launch/stacks,
its budgets and guest configuration, the guest root's modules (every helper guest.py imports is
installed next to it) and the build-identity checks over fake builds."""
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
PLUGIN = plugins.load("clickhouse")
HOST = type(PLUGIN).budget.__globals__
MUX = ["mux_epoll_wait", "stack_workers_start", "stack_controller_run", "ch_net_create"]


class PlanTest(unittest.TestCase):
    def test_cases(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True, flamegraphs=True)
        expected = [("stock", "serve")] + [(f"{s}-{n}", stacks.case_kind(s, n)) for s in stacks.STACKS
                                           for n in (1, 2, 4) if stacks.case_kind(s, n)]
        self.assertEqual([(c.name, c.kind) for c in cases], expected)
        self.assertEqual(len(cases), 28)
        self.assertEqual([c.name for c in cases if c.kind == "refuse"], ["fstack-2", "demikernel-2"])
        self.assertEqual([c.name for c in cases if c.owners == 4], ["linux-4", "ix-4", "ntcp-4"])
        self.assertFalse(any(c.flamegraphs for c in cases))
        stock = cases[0]
        self.assertEqual((stock.variant.attribute, stock.stack, stock.owners), (("benchmarks", "clickhouse", "stock"),
                                                                               "linux", None))
        for case in cases[1:]:
            self.assertEqual((case.variant.attribute, case.stack),
                             (("benchmarks", "clickhouse", case.variant.name), case.variant.name))
            self.assertEqual(case.native_owners, stacks.native_owners(case.stack, case.owners))
        with self.assertRaisesRegex(Failure, "nope"):
            planning.select(PLUGIN, False, ["nope"])

    def test_roots(self):
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [1, 2, 4])
        requests, per_case = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["plugin.guest"], (("tests", "benchmarks", "clickhouse", "guest"), ()))
        self.assertEqual(requests["variant.ntcp"], (("benchmarks", "clickhouse", "ntcp"),
                                                    (("backendLibs", ("backendLibs",)),
                                                     ("custom_dpdk", ("custom_dpdk",)))))
        self.assertEqual(requests["variant.linux"], (("benchmarks", "clickhouse", "linux"), ()))
        for case in cases:
            self.assertEqual(per_case[case.name], ["guest.system", "guest.agent", "plugin.guest",
                                                   f"variant.{case.variant.name}"])

    def test_measure_cases(self):
        self.assertEqual(PLUGIN.load_workloads, ("point", "aggregate"))
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True, measure=True)
        for case in cases:
            self.assertEqual(case.measure, case.kind == "serve")
            self.assertEqual(PLUGIN.case_roots(case), ("guest", "load") if case.measure else ("guest",))
            self.assertEqual("measure" in PLUGIN.guest_config(case, {}), case.measure)
            planning.timeouts(case, PLUGIN.budget(case), 300)
        # 2 workloads x 5 points, each a warmup and a window
        self.assertEqual(PLUGIN.budget(cases[0]).measure, 2 * 5 * (10 + 20 + 30 + 20))
        self.assertEqual(PLUGIN.guest_config(cases[0], {})["measure"],
                         dict(warmup=10, window=30, repeats=1, open_loop_rps={}))
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [4], measure=True,
                                    repeats=3, open_loop_rps={"point": 20000.0})
        for case in cases:
            self.assertEqual(PLUGIN.budget(case).measure, load.seconds(2, repeats=3, fixed=1))
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"]["open_loop_rps"], {"point": 20000.0})
            planning.timeouts(case, PLUGIN.budget(case), 300)
        case = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True,
                                   repeats_at={8: 8})[0]
        self.assertEqual(PLUGIN.budget(case).measure, load.seconds(2, at={8: 8}))
        self.assertEqual(PLUGIN.guest_config(case, {})["measure"]["repeats_at"], {"8": 8})
        planning.timeouts(case, PLUGIN.budget(case), 300)
        with self.assertRaisesRegex(Failure, "clickhouse has no load workload 'get'"):
            planning.make_cases(PLUGIN, PLUGIN.variants, [1], measure=True, open_loop_rps={"get": 1.0})

    def test_budgets_and_guest_config(self):
        cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])}
        serve, refuse = PLUGIN.budget(cases["linux-2"]), PLUGIN.budget(cases["fstack-2"])
        self.assertEqual((serve.ready, serve.client, serve.stop), (120, 440, 70))
        self.assertEqual(refuse.seconds("refuse"), 10 + 120 + 30)
        config = PLUGIN.guest_config(cases["linux-2"], {})
        self.assertEqual((config["port"], config["rows"], config["version"], config["stock"]),
                         (9000, 1_000_000, "26.8.29.10", False))
        self.assertTrue(PLUGIN.guest_config(cases["stock"], {})["stock"])
        self.assertEqual(config["seconds"], dict(probe=5, request=30, setup=120, gate=300, stop=60, kill=10))
        self.assertIsNone(config["build"])
        self.assertEqual((PLUGIN.ports, PLUGIN.requirements, PLUGIN.guest_roots), ((9000,), (), ("guest",)))
        json.dumps(config)


class GuestRootTest(unittest.TestCase):
    """default.nix installs guest.py and every helper module it imports next to it."""

    def test_helpers_are_installed_next_to_the_guest_module(self):
        nix = (HERE / "default.nix").read_text()
        installed = set(re.findall(r"install -Dm444 \$\{\./([a-z_]+)\.py\} \$d/\1\.py", nix))
        local = {p.stem for p in HERE.glob("*.py") if not p.stem.startswith("test_")}
        seen, todo = set(), ["guest"]
        while todo:
            module = todo.pop()
            seen.add(module)
            for node in ast.walk(ast.parse((HERE / f"{module}.py").read_text())):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
                todo += [n for n in names if n in local and n not in seen]
        self.assertEqual(seen, {"guest", "clickhouse_client"})
        self.assertLessEqual(seen, installed)
        self.assertNotIn("host", installed)

    def test_the_guest_agrees_with_the_host(self):
        import clickhouse_client as client  # noqa: E402  (next to guest.py)
        self.assertEqual((client.VERSION, HOST["VERSION"]), (HOST["VERSION"], "26.8.29.10"))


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
        (guest / "bin/clickhouse-test-python").write_text("#!/bin/sh\n")
        (guest / "bin/clickhouse-test-python").chmod(0o755)
        self.roots = dict(guest=str(guest))
        self.builds = {}

    def variant(self, name, defined, imported=(), backend=None, libs=True, source=None):
        backend = backend or ("linux" if name == "stock" else name)
        output = self.tmp / f"clickhouse-{name}"
        (output / "bin").mkdir(parents=True)
        (output / "nix-support").mkdir()
        binary = output / "bin/clickhouse"
        binary.write_bytes(support.elf_image(defined=defined, imported=imported))
        binary.chmod(0o755)
        (output / "bin/clickhouse-server").symlink_to("clickhouse")
        identity = dict(version="26.8.29.10", backend=backend, stockCore=name == "stock")
        (output / "nix-support/source-identity.json").write_text(json.dumps(dict(identity, **(source or {}))))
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
        identity = self.check("linux-1", self.variant("linux", MUX, libs=False))
        self.assertEqual((identity["variant"], identity["backend"], identity["backendLibs"], identity["version"]),
                         ("linux", "linux", None, "26.8.29.10"))
        self.assertTrue(identity["executable"].endswith("/bin/clickhouse-server"))
        identity = self.check("stock", self.variant("stock", ["main", "_ZN2DB6Server4mainEv"], libs=False))
        self.assertEqual((identity["variant"], identity["backend"]), ("stock", "linux"))
        identity = self.check("ntcp-4", self.variant("ntcp", MUX + ["ntcp_mux_epoll_wait"]))
        self.assertEqual(identity["custom_dpdk"], str(self.tmp / "ntcp-custom_dpdk"))
        self.check("gvisor-1", self.variant("gvisor", MUX, imported=["gvisor_socket"]))
        # the plugin checks each build once for every owner count
        built = self.variant("caladan", MUX + ["tcp_readv2"])
        PLUGIN.check_build(self.cases["caladan-1"], built, None)
        PLUGIN.check_build(self.cases["caladan-2"], built, None)
        self.assertIs(PLUGIN.identities["caladan-1"], PLUGIN.identities["caladan-2"])
        self.assertEqual(PLUGIN.guest_config(self.cases["caladan-2"], built)["build"]["variant"], "caladan")

    def test_wrong_builds_are_refused(self):
        with self.assertRaisesRegex(Exception, "not the socket-mux build"):
            self.check("linux-1", self.variant("linux", ["main", "mux_epoll_wait"], libs=False))
        with self.assertRaisesRegex(Exception, r"the stock binary carries \['ch_net_create'\]"):
            self.check("stock", self.variant("stock", ["main", "ch_net_create"], libs=False))
        with self.assertRaisesRegex(Exception, "no ntcp_mux_ symbol"):
            self.check("ntcp-1", self.variant("ntcp", MUX + ["demi_socket"]))
        with self.assertRaisesRegex(Exception, "evaluated backend is 'linux'"):
            self.check("tas-1", self.variant("tas", MUX + ["tas_socket"], backend="linux"))
        with self.assertRaisesRegex(Exception, "ClickHouse 25.3.1.1, not 26.8.29.10"):
            self.check("mtcp-1", self.variant("mtcp", MUX + ["mtcp_socket"], source=dict(version="25.3.1.1")))
        with self.assertRaisesRegex(Exception, "built for backend 'linux'"):
            self.check("ix-1", self.variant("ix", MUX + ["ix_poll"], source=dict(backend="linux")))
        with self.assertRaisesRegex(Exception, "stockCore is True"):
            self.check("seastar-1", self.variant("seastar", MUX + ["_ZN7seastar3fooEv"], source=dict(stockCore=True)))
        built = self.variant("vpp", MUX, imported=["vppcom_app_create"])
        self.check("vpp-1", built)
        with self.assertRaisesRegex(Exception, "is not the variant's"):
            self.check("vpp-1", dict(built, passthru=dict(built["passthru"], backendLibs=str(self.tmp))))
        with self.assertRaisesRegex(Exception, "has no custom_dpdk"):
            self.check("vpp-1", dict(built, passthru=dict(backendLibs=built["passthru"]["backendLibs"])))
        with self.assertRaisesRegex(Exception, "evaluated"):
            self.check("vpp-1", dict(built, variant=str(self.tmp / "clickhouse-tas")))
        server = Path(built["variant"]) / "bin/clickhouse-server"
        server.unlink()
        server.write_text("#!/bin/sh\n")
        with self.assertRaisesRegex(Exception, "is not .*/bin/clickhouse$"):
            self.check("vpp-1", built)
        os.chmod(Path(built["variant"]) / "bin/clickhouse", 0o644)
        with self.assertRaisesRegex(Exception, "is not an executable"):
            self.check("vpp-1", built)
        built = self.variant("iip", MUX + ["iip_run"])
        (Path(self.roots["guest"]) / "bin/clickhouse-test-python").unlink()
        with self.assertRaisesRegex(Exception, "lacks bin/clickhouse-test-python"):
            self.check("iip-1", built)


if __name__ == "__main__":
    unittest.main()
