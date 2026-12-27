"""SPDK's host side: its variants and the plan from launch/stacks, its budgets, memory and guest
configuration, the guest root's modules (every helper guest.py imports is installed next to it) and
the build-identity checks over fake builds."""
import ast
from dataclasses import replace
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
from stacks import native as stack_native

HERE = Path(__file__).resolve().parent
PLUGIN = plugins.load("spdk")
HOST = type(PLUGIN).budget.__globals__
MUX = ["mux_epoll_wait", "stack_workers_start", "stack_controller_run"]


class PlanTest(unittest.TestCase):
    def test_cases(self):
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True, flamegraphs=True)
        # stock: a case per owner count, as Linux's (its reactors on the Linux case's owner CPUs)
        expected = [(f"stock-{n}", stacks.case_kind("linux", n)) for n in (1, 2, 4)] + [
            (f"{s}-{n}", stacks.case_kind(s, n)) for s in stacks.STACKS for n in (1, 2, 4) if stacks.case_kind(s, n)]
        self.assertEqual([(c.name, c.kind) for c in cases], expected)
        self.assertEqual([c.name for c in cases if c.kind == "refuse"], ["fstack-2", "demikernel-2"])
        # IX's reactors are its own EAL's -l lcores (stacks.native MEETS_HOW): served, none refused
        self.assertEqual([c.name for c in cases if c.owners == 4], ["stock-4", "linux-4", "ix-4", "ntcp-4"])
        self.assertEqual(planning.refused(PLUGIN, PLUGIN.variants, [1, 2, 4]), [])
        self.assertEqual(stack_native.met("ix", PLUGIN.requirements),
                         {stacks.OWNERS_ON_EAL_LCORES: stack_native.MEETS_HOW[("ix", stacks.OWNERS_ON_EAL_LCORES)]})
        self.assertIn("ntcp", [v.name for v in PLUGIN.variants])
        self.assertFalse(any(c.flamegraphs for c in cases))
        for case in cases:
            stack = "linux" if case.variant.name == "stock" else case.variant.name
            self.assertEqual((case.variant.attribute, case.stack), (("benchmarks", "spdk", case.variant.name), stack))
            self.assertEqual(case.native_owners, stacks.native_owners(case.stack, case.owners))
        with self.assertRaisesRegex(Failure, "nope"):
            planning.select(PLUGIN, False, ["nope"])

    def test_roots(self):
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [1, 2, 4])
        requests, per_case = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["plugin.guest"], (("tests", "benchmarks", "spdk", "guest"), ()))
        self.assertEqual(requests["variant.ntcp"], (("benchmarks", "spdk", "ntcp"),
                                                    (("backendLibs", ("backendLibs",)),
                                                     ("custom_dpdk", ("custom_dpdk",)))))
        self.assertEqual(requests["variant.linux"], (("benchmarks", "spdk", "linux"), ()))
        for case in cases:
            self.assertEqual(per_case[case.name], ["guest.system", "guest.agent", "plugin.guest",
                                                   f"variant.{case.variant.name}"])
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["stock"]), [1, 2, 4])
        self.assertEqual([c.name for c in cases], ["stock-1", "stock-2", "stock-4"])
        requests, _ = planning.root_requests(PLUGIN, cases, "6_12")
        self.assertEqual(requests["variant.stock"], (("benchmarks", "spdk", "stock"), ()))

    def test_measure_cases(self):
        self.assertEqual(PLUGIN.load_workloads, ("4k-randread", "4k-randwrite", "64k-write"))
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True, measure=True)
        for case in cases:
            self.assertEqual(case.measure, case.kind == "serve")
            self.assertEqual(PLUGIN.case_roots(case), ("guest", "client", "load") if case.measure else ("guest",))
            self.assertEqual("measure" in PLUGIN.guest_config(case, {}), case.measure)
            planning.timeouts(case, PLUGIN.budget(case), 300)
        # the readback-compare run, 3 workloads x 5 points (a warmup and a window each), 3 parity runs
        parity = 10 + 30 + 60
        self.assertEqual(PLUGIN.budget(cases[0]).measure, 10 + 20 + 3 * 5 * (10 + 20 + 30 + 20) + 3 * parity)
        config = PLUGIN.guest_config(cases[0], {})
        self.assertEqual(config["measure"], dict(warmup=10, window=30, repeats=1, open_loop_rps={}))
        self.assertEqual((config["parity_concurrency"], config["verify_blocks"]), (128, 4096))
        self.assertIn(config["parity_concurrency"], load.CLOSED_LOOP_CONCURRENCIES)
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [4], measure=True,
                                    repeats=3, open_loop_rps={"4k-randread": 100000.0}, repeats_at={8: 8})
        for case in cases:
            self.assertEqual(PLUGIN.budget(case).measure,
                             30 + load.seconds(3, repeats=3, fixed=1, at={8: 8}) + 3 * parity)
            self.assertEqual(PLUGIN.guest_config(case, {})["measure"]["repeats_at"], {"8": 8})
            planning.timeouts(case, PLUGIN.budget(case), 300)
        with self.assertRaisesRegex(Failure, "spdk has no load workload 'read'"):
            planning.make_cases(PLUGIN, PLUGIN.variants, [1], measure=True, open_loop_rps={"read": 1.0})

    def test_the_diagnostic_capture_workloads_and_the_runs_own_load_settings(self):
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux,ntcp"]), [4], measure=True,
                                    concurrencies=(1, 8))
        planning.load_connection_check(PLUGIN, cases)
        self.assertEqual(PLUGIN.listen_backlog, 512)
        parity = 10 + 30 + 60
        old = {name: os.environ.pop(name, None) for name in (HOST["CAPTURE_ENV"], HOST["WORKLOADS_ENV"])}
        self.addCleanup(lambda: [os.environ.update({k: v}) for k, v in old.items() if v is not None])
        for case in cases:
            config = PLUGIN.guest_config(case, {})
            self.assertEqual(config["measure"]["concurrencies"], [1, 8])
            self.assertFalse(config["capture"])
            self.assertNotIn("workloads", config)
            self.assertEqual(PLUGIN.budget(case).measure, 30 + load.seconds(3, closed=(1, 8)) + 3 * parity)
        os.environ[HOST["CAPTURE_ENV"]] = "1"
        os.environ[HOST["WORKLOADS_ENV"]] = "4k-randread"
        try:
            config = PLUGIN.guest_config(cases[1], {})
            self.assertTrue(config["capture"])
            self.assertEqual(config["workloads"], ["4k-randread"])
            self.assertEqual(PLUGIN.budget(cases[1]).measure, 30 + load.seconds(1, closed=(1, 8)) + parity)
            for bad in ("", "read", "4k-randread,4k-randread"):
                os.environ[HOST["WORKLOADS_ENV"]] = bad
                with self.assertRaisesRegex(HOST["BuildError"], "STACKBENCH_SPDK_WORKLOADS"):
                    PLUGIN.guest_config(cases[1], {})
        finally:
            for name in (HOST["CAPTURE_ENV"], HOST["WORKLOADS_ENV"]):
                os.environ.pop(name, None)

    def test_a_profile_point_is_budgeted_on_stacks_that_pin_their_owners(self):
        parity = 10 + 30 + 60
        cases = planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["ntcp"]), [4], measure=True,
                                    concurrencies=(1, 8), profile_points=[dict(workload="4k-randread",
                                                                               point="closed-loop-8")])
        self.assertEqual(cases[0].profile_point, "4k-randread:closed-loop-8")
        self.assertEqual(PLUGIN.budget(cases[0]).measure,
                         30 + load.seconds(3, closed=(1, 8), profile=1) + 3 * parity)
        with self.assertRaisesRegex(Failure, "linux-4"):
            planning.make_cases(PLUGIN, planning.select(PLUGIN, False, ["linux"]), [4], measure=True,
                                profile_points=[dict(workload="4k-randread", point="closed-loop-8")])

    def test_budgets_and_guest_config(self):
        cases = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True)}
        serve, refuse = PLUGIN.budget(cases["linux-4"]), PLUGIN.budget(cases["fstack-2"])
        # a functional case: the gate, the idle stop, the restart and the active client; the active stop
        self.assertEqual((serve.ready, serve.client, serve.stop), (120, 620 + 40 + 120 + 30, 40 + 40))
        measured = PLUGIN.budget(replace(cases["linux-4"], measure=True))
        self.assertEqual((measured.client, measured.stop), (620, 40))
        self.assertEqual(refuse.seconds("refuse"), 10 + 120 + 30)
        config = PLUGIN.guest_config(cases["linux-4"], {})
        self.assertEqual((config["port"], config["nqn"], config["blocks"], config["block_size"]),
                         (4420, "nqn.2016-06.io.spdk:stackbench", 262144, 4096))
        self.assertEqual(config["gate"], dict(region_blocks=128, attempts=32))
        self.assertEqual(config["transport"]["in_capsule_data_size"], 4096)
        self.assertGreaterEqual(config["transport"]["max_io_size"], 131072)
        self.assertLessEqual(config["transport"]["num_shared_buffers"], config["iobuf"]["large_pool_count"])
        self.assertEqual(config["seconds"], dict(probe=5, request=30, attempt=60, gate=600, rpc=10, stop=30, kill=10,
                                                 verify=10, perf_grace=60, active=30, active_limit=300))
        self.assertIsNone(config["build"])
        self.assertFalse(config["stock"])
        # stock's case: the Linux case's budgets and configuration, as stock
        self.assertEqual(PLUGIN.budget(cases["stock-4"]), serve)
        self.assertEqual(PLUGIN.guest_config(cases["stock-4"], {}), dict(config, stock=True))
        # the reactors are EAL lcores: ntcp's shim starts one per owner
        self.assertEqual((PLUGIN.ports, PLUGIN.requirements, PLUGIN.guest_roots),
                         ((4420,), (stacks.OWNERS_ON_EAL_LCORES,), ("guest",)))
        json.dumps(config)

    def test_memory_budget(self):
        linux, ntcp, tas = (HOST["memory"](stack) for stack in ("linux", "ntcp", "tas"))
        # on Linux SPDK's own EAL takes 3 GiB of hugepages; on ntcp and TAS SPDK allocates from the stack's
        self.assertEqual((linux["guest_mib"], linux["hugepages_mib"], linux["namespace_mib"]), (32768, 3072, 1024))
        self.assertEqual((ntcp["hugepages_mib"], ntcp["spdk_own_mib"]), (8192, 0))
        self.assertEqual(tas["hugepages_mib"], 8192 + 8192)
        cases = planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], everything=True)
        self.assertEqual({(case.stack, *PLUGIN.hugepages(case).items()) for case in cases},
                         {(stack, *([(2048, 1536)] if stack in ("linux", "gvisor", "caladan", "vpp") else []))
                          for stack in stacks.STACKS})
        # the namespace fits SPDK's own memory, and the guest keeps room beside every stack's
        self.assertLess(linux["namespace_mib"], HOST["MEM_MIB"])
        self.assertGreater(min(m["left_mib"] for m in map(HOST["memory"], stacks.STACKS)), 8192)
        # every gate region fits the namespace, every write of a region fits it
        self.assertEqual(HOST["BLOCKS"] % HOST["REGION_BLOCKS"], 0)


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
        self.assertLessEqual(seen | {"spdk_client"}, installed)
        self.assertNotIn("host", installed)
        self.assertIn("client = spdk.linux;", nix)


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
        for tool in ("bin/spdk-test-python", "bin/spdk-tcpdump"):
            (guest / tool).write_text("#!/bin/sh\n")
            (guest / tool).chmod(0o755)
        client = self.tmp / "client"
        (client / "bin").mkdir(parents=True)
        (client / "bin/spdk_nvmf_perf").write_text("#!/bin/sh\n")
        (client / "bin/spdk_nvmf_perf").chmod(0o755)
        self.roots = dict(guest=str(guest), client=str(client))
        self.builds = {}

    def variant(self, name, defined, imported=(), backend=None, libs=True):
        output = self.tmp / f"spdk-{name}"
        (output / "bin").mkdir(parents=True)
        executable = output / ("bin/nvmf_tgt" if name == "stock" else "bin/nvmf_tgt_userspace")
        executable.write_bytes(support.elf_image(defined=defined, imported=imported))
        executable.chmod(0o755)
        passthru = {}
        if libs:
            for key in ("backendLibs", "custom_dpdk"):
                (self.tmp / f"{name}-{key}").mkdir()
                passthru[key] = str(self.tmp / f"{name}-{key}")
        if backend is None:
            backend = None if name == "stock" else name
        self.builds[name] = dict(backend=backend, path=str(output), backendLibs=passthru.get("backendLibs"),
                                 custom_dpdk=passthru.get("custom_dpdk"))
        (self.tmp / "guest/share/stackbench-plugin/builds.json").write_text(json.dumps(self.builds))
        return dict(variant=str(output), passthru=passthru, roots=self.roots)

    def check(self, name, built, measure=False):
        return HOST["build_identity"](replace(self.cases[name], measure=measure), built)

    def test_good_builds(self):
        identity = self.check("linux-1", self.variant("linux", MUX, libs=False))
        self.assertEqual((identity["variant"], identity["backend"], identity["backendLibs"], identity["perf"]),
                         ("linux", "linux", None, None))
        identity = self.check("ntcp-4", self.variant("ntcp", MUX + ["ntcp_mux_epoll_wait"]), measure=True)
        self.assertEqual(identity["custom_dpdk"], str(self.tmp / "ntcp-custom_dpdk"))
        self.assertEqual(identity["perf"], str(self.tmp / "client/bin/spdk_nvmf_perf"))
        self.check("gvisor-1", self.variant("gvisor", MUX, imported=["gvisor_socket"]))
        # the plugin checks each build once for every owner count
        built = self.variant("caladan", MUX + ["tcp_readv2"])
        PLUGIN.check_build(self.cases["caladan-1"], built, None)
        PLUGIN.check_build(self.cases["caladan-2"], built, None)
        self.assertIs(PLUGIN.identities["caladan-1"], PLUGIN.identities["caladan-2"])
        self.assertEqual(PLUGIN.guest_config(self.cases["caladan-2"], built)["build"]["variant"], "caladan")

    def test_stock(self):
        upstream = ["main", "spdk_app_start", "posix_sock_create"]
        identity = self.check("stock-1", self.variant("stock", upstream, libs=False), measure=True)
        self.assertEqual((identity["variant"], identity["backend"], identity["perf"]),
                         ("stock", None, str(self.tmp / "client/bin/spdk_nvmf_perf")))
        self.assertTrue(identity["executable"].endswith("/bin/nvmf_tgt"))
        # (negative controls) a socket-mux build, utcp's sock, no posix sock, a backend, the variants' executable
        for defined, carried in ((MUX + ["posix_sock_create"], "['mux_epoll_wait', 'stack_workers_start']"),
                                 (["main", "posix_sock_create", "utcp_sock_create"], "['utcp_sock_create']")):
            shutil.rmtree(self.tmp / "spdk-stock")
            with self.assertRaisesRegex(Exception, re.escape(f"the stock binary carries {carried}")):
                self.check("stock-2", self.variant("stock", defined, libs=False))
        shutil.rmtree(self.tmp / "spdk-stock")
        with self.assertRaisesRegex(Exception, "has no posix_sock_create"):
            self.check("stock-2", self.variant("stock", ["main"], libs=False))
        shutil.rmtree(self.tmp / "spdk-stock")
        with self.assertRaisesRegex(Exception, "evaluated backend is 'linux'"):
            self.check("stock-4", self.variant("stock", upstream, backend="linux", libs=False))
        built = self.variant("linux", MUX, libs=False)
        self.builds["stock"] = dict(self.builds["linux"], backend=None)
        (self.tmp / "guest/share/stackbench-plugin/builds.json").write_text(json.dumps(self.builds))
        with self.assertRaisesRegex(Exception, "bin/nvmf_tgt is not an executable"):
            self.check("stock-1", built)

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
            self.check("vpp-1", dict(built, variant=str(self.tmp / "spdk-tas")))
        os.chmod(Path(built["variant"]) / "bin/nvmf_tgt_userspace", 0o644)
        with self.assertRaisesRegex(Exception, "is not an executable"):
            self.check("vpp-1", built)
        built = self.variant("iip", MUX + ["iip_run"])
        (Path(self.roots["client"]) / "bin/spdk_nvmf_perf").unlink()
        self.check("iip-1", built)
        with self.assertRaisesRegex(Exception, "lacks bin/spdk_nvmf_perf"):
            self.check("iip-1", built, measure=True)
        (Path(self.roots["guest"]) / "bin/spdk-tcpdump").unlink()
        with self.assertRaisesRegex(Exception, "lacks bin/spdk-tcpdump"):
            self.check("iip-1", built)
        (Path(self.roots["guest"]) / "bin/spdk-test-python").unlink()
        with self.assertRaisesRegex(Exception, "lacks bin/spdk-test-python"):
            self.check("iip-1", built)


if __name__ == "__main__":
    unittest.main()
