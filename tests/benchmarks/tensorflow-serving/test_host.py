"""TF Serving's host side: its variants and plan (moved from benchmarks/tensorflow-serving/tests/
selftest.py Plan), the server's CPUs and thread counts on the stacks' server role (cpu_budget,
server_config), its budgets and workload, and the build-identity checks over fake builds."""
import json
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest

import selftest.support as support

import case
from harness import plan as planning, plugins
from harness.process import Failure
import stacks

HERE = Path(__file__).resolve().parent
# Every stack but ntcp (not ported yet, phase 2).
ELEVEN = ["linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "iip", "fstack", "demikernel"]
tfs_guest = SimpleNamespace(**type(case.load_plugin(HERE / "guest.py")).server.__globals__)

PLUGIN = plugins.load("tensorflow-serving")
HOST = type(PLUGIN).budget.__globals__


class PlanTest(unittest.TestCase):
    def test_cases(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2], flamegraphs=True)
        names = [c.name for c in cases]
        self.assertEqual(names[:3], ["stock", "linux-1", "linux-2"])
        self.assertEqual(names, ["stock"] + [f"{s}-{n}" for s in ELEVEN for n in (1, 2)])
        self.assertEqual([c.name for c in cases if c.kind == "refuse"], ["fstack-2", "demikernel-2"])
        flames = [c.name for c in cases if c.flamegraphs]
        self.assertEqual(flames, ["stock"] + [f"{s}-1" for s in ELEVEN])
        stock = cases[0]
        self.assertEqual((stock.owners, stock.stack, stock.native_owners, stock.variant.attribute),
                         (None, "linux", 1, ("benchmarks", "tensorflow-serving", "stock")))
        only_two = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["fstack,linux"]), [2])
        self.assertEqual([(c.name, c.kind, c.native_owners) for c in only_two],
                         [("linux-2", "serve", 2), ("fstack-2", "refuse", 1)])
        self.assertFalse(planning.make_cases(PLUGIN, PLUGIN.variants[1:2], [1])[0].flamegraphs)
        for selection in (["nope"], ["stock,nope"]):
            with self.assertRaisesRegex(Failure, "nope"):
                planning.select(PLUGIN, False, selection)
        with self.assertRaisesRegex(Failure, "does not support stack 'ntcp'"):
            planning.select(PLUGIN, False, ["ntcp"])

    def test_variants_carry_the_owner_core_s_runtime(self):
        stock, *backends = PLUGIN.variants
        self.assertEqual((stock.per_owner, stock.passthru), (False, ()))
        for variant in backends:
            self.assertEqual(variant.passthru_path("backendLibs"), ("ownerCore", "mux", "backendLibs"))
            self.assertEqual(variant.passthru_path("custom_dpdk"), ("ownerCore", "mux", "custom_dpdk"))
        self.assertEqual(PLUGIN.guest_roots, ("guest", "model", "client"))
        self.assertEqual(PLUGIN.ports, (8500,))

    def test_budgets_and_workload(self):
        cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2], flamegraphs=True)}
        flame, plain, refuse = (PLUGIN.budget(cases[n]) for n in ("linux-1", "linux-2", "fstack-2"))
        self.assertEqual(flame.ready, 300)
        self.assertEqual(flame.client - plain.client, 10 + 20 + 120 + 1200 + 600 + 45 + 120 + 10)
        self.assertEqual(refuse.seconds("refuse"), 10 + 120 + 60)
        for case in cases.values():
            planning.timeouts(case, PLUGIN.budget(case), 300)
        # no workload requirement: every stack keeps its own defaults (tests/stacks)
        self.assertEqual(PLUGIN.requirements, ())
        config = PLUGIN.guest_config(cases["stock"], {})
        self.assertEqual(config["loads"], dict(one=dict(requests=20000, candidates=1, connections=8, concurrency=32),
                                               ten=dict(requests=2000, candidates=10, connections=8, concurrency=32)))
        self.assertEqual(config["load_seeds"], dict(one=1, ten=2))
        self.assertEqual({k: config["flame"][k] for k in ("event", "frequency", "call_graph", "seconds", "delay",
                                                          "load_seconds", "connections", "concurrency",
                                                          "candidates", "seed")},
                         dict(event="cpu-clock", frequency=499, call_graph="dwarf", seconds=20, delay=10,
                              load_seconds=45, connections=8, concurrency=32, candidates=1, seed=7))
        self.assertEqual((config["tolerance"], config["min_accepted"], config["min_bytes"], config["min_samples"],
                          config["min_matches"], config["grpc_min_threads"]), (1e-4, 18, 440000, 2000, 20, 64))
        self.assertTrue(config["stock"])
        self.assertFalse(PLUGIN.guest_config(cases["linux-1"], {})["stock"])


class CpuTest(unittest.TestCase):
    """benchmarks/tensorflow-serving/tests/tfs_live.py cpu_budget at fd8ed93c, on the stacks' server role."""

    def threads(self, stack, owners, stock=False):
        cpus = stacks.roles(stack, stacks.native_owners(stack, owners))["server"]
        return cpus, tfs_guest.server_threads(cpus, 0 if stock else stacks.native_owners(stack, owners), 64)

    def test_today_s_server_cpus_and_threads(self):
        self.assertEqual(self.threads("linux", 1, stock=True), (list(range(9)), (9, 64)))
        self.assertEqual(self.threads("linux", 1), (list(range(9)), (8, 64)))
        self.assertEqual(self.threads("linux", 2), (list(range(9)), (7, 64)))
        self.assertEqual(self.threads("caladan", 1), (list(range(2, 9)), (6, 64)))
        self.assertEqual(self.threads("tas", 2), ([1, 2, 3, 4, 7, 8], (4, 64)))
        self.assertEqual(self.threads("vpp", 1), ([0, 1, 2, 3, 6, 7, 8], (6, 64)))
        # a refused second owner runs on the one-owner configuration's CPUs
        self.assertEqual(self.threads("fstack", 2), (list(range(9)), (8, 64)))
        self.assertEqual(tfs_guest.server_threads(list(range(20)), 1, 64), (19, 80))
        for stack in stacks.STACKS:
            for owners in stacks.supported_owners(stack):
                role = stacks.roles(stack, owners)
                self.assertFalse(set(role["server"]) & set(role["peer"] + role["observer"] + role["helper"]))
                self.assertLessEqual(set(role["target"]), set(role["server"]))


class BuildIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])}
        guest = self.tmp / "guest/share/stackbench-plugin"
        guest.mkdir(parents=True)
        (guest / "validation.json").write_text(json.dumps(dict(requests=[dict(name="observed-pairs"),
                                                                         dict(name="one-user")])))
        model, client = self.tmp / "model", self.tmp / "client"
        (model / "1/variables").mkdir(parents=True)
        (model / "1/saved_model.pb").write_text("")
        (client / "bin").mkdir(parents=True)
        (client / "share/tensorflow-serving").mkdir(parents=True)
        (client / "bin/tfs-ranking-load").write_text("#!/bin/sh\n")
        (client / "bin/tfs-ranking-load").chmod(0o755)
        (client / "share/tensorflow-serving/predict.protoset").write_text("")
        self.roots = dict(guest=str(self.tmp / "guest"), model=str(model), client=str(client))
        self.builds = {}

    def variant(self, name, defined, imported=(), backend=None, libs=True):
        output = self.tmp / f"tensorflow-serving-{name}"
        (output / "bin").mkdir(parents=True)
        executable = output / "bin/tensorflow_model_server"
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
        return dict(variant=str(output), passthru=passthru if name not in ("stock", "linux") else {}, roots=self.roots)

    def check(self, name, built):
        return HOST["build_identity"](self.cases[name], built)

    def test_good_builds(self):
        identity = self.check("stock", self.variant("stock", ["main"], libs=False))
        self.assertEqual((identity["variant"], identity["backend"]), ("stock", None))
        self.check("linux-1", self.variant("linux", ["tfs_engine_main", "__wrap_main", "mux_epoll_wait"],
                                           backend="linux", libs=False))
        identity = self.check("gvisor-1", self.variant("gvisor", ["tfs_engine_main", "__wrap_main", "mux_epoll_wait"],
                                                       imported=["gvisor_socket"], backend="gvisor"))
        self.assertEqual(identity["backendLibs"], str(self.tmp / "gvisor-backendLibs"))
        self.check("seastar-1", self.variant("seastar", ["tfs_engine_main", "__wrap_main", "mux_epoll_wait",
                                                         "_ZN7seastar7reactor3runEv"], backend="seastar"))
        # the plugin checks each build once for both owner counts
        built = self.variant("caladan", ["tfs_engine_main", "__wrap_main", "mux_epoll_wait", "tcp_readv2"],
                             backend="caladan")
        PLUGIN.check_build(self.cases["caladan-1"], built, None)
        PLUGIN.check_build(self.cases["caladan-2"], built, None)
        self.assertIs(PLUGIN.identities["caladan-1"], PLUGIN.identities["caladan-2"])
        self.assertEqual(PLUGIN.guest_config(self.cases["caladan-2"], built)["build"]["variant"], "caladan")

    def test_wrong_builds_are_refused(self):
        engine = ["tfs_engine_main", "__wrap_main", "mux_epoll_wait"]
        with self.assertRaisesRegex(Exception, "carries the engine"):
            self.check("stock", self.variant("stock", engine, libs=False))
        with self.assertRaisesRegex(Exception, "not the socket-mux build"):
            self.check("linux-1", self.variant("linux", ["main"], backend="linux", libs=False))
        with self.assertRaisesRegex(Exception, "no ix_ symbol"):
            self.check("ix-1", self.variant("ix", engine + ["ff_socket"], backend="ix"))
        with self.assertRaisesRegex(Exception, "evaluated backend is 'linux'"):
            self.check("tas-1", self.variant("tas", engine + ["tas_socket"], backend="linux"))
        built = self.variant("vpp", engine, imported=["vppcom_app_create"], backend="vpp")
        self.check("vpp-1", built)
        with self.assertRaisesRegex(Exception, "is not the owner core's"):
            self.check("vpp-1", dict(built, passthru=dict(built["passthru"], backendLibs=str(self.tmp))))
        with self.assertRaisesRegex(Exception, "evaluated"):
            self.check("vpp-1", dict(built, variant=str(self.tmp / "tensorflow-serving-stock")))
        os.chmod(Path(built["variant"]) / "bin/tensorflow_model_server", 0o644)
        with self.assertRaisesRegex(Exception, "is not an executable"):
            self.check("vpp-1", built)
        built = self.variant("iip", engine + ["iip_run"], backend="iip")
        (Path(self.roots["client"]) / "share/tensorflow-serving/predict.protoset").unlink()
        with self.assertRaisesRegex(Exception, "lacks"):
            self.check("iip-1", built)


if __name__ == "__main__":
    unittest.main()
