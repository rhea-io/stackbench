"""The plugin contract: a fake plugin driven through the whole matrix (plan, build checks, the per-case
lifecycle of serving and refusal cases, artifacts, summary) against a fake host/VM boundary, with the
guest's real case phase running in-process on a fake guest kernel."""
import argparse
import contextlib
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock
import uuid

from selftest.support import NTCP_REV, Failure, FakeCommands, FakeGuest, guest_root, spec, store

import case as guest_case
import plugin as guest_interface
from harness import cli, load, matrix, measure as measure_module, plan as planning, plugins, privilege
from harness.plugin import Budget, HostPlugin, Variant
from harness.process import Cancelled, CleanupFailure
import stacks
from stacks import StackError, native as stack_native

KERNELS = {"6_12": "6.12.58", "6_6": "6.6.116"}
# The fake checkout's commit, and its flake.lock with the ntcp input at NTCP_REV.
COMMIT = "11a966026ba1b6bb8fd5e8e1c7e4e4f1e9e2a3b4"
FLAKE_LOCK = dict(root="root", version=7, nodes=dict(root=dict(inputs=dict(ntcp="ntcp", xylem="xylem")),
                                                     ntcp=dict(locked=dict(type="github", owner="minhuw",
                                                                                  repo="ntcp", rev=NTCP_REV)),
                                                     xylem=dict(inputs=dict(ntcp=["ntcp"]), locked=dict(rev="0" * 40))))
CLEAN_EXIT = "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); "


class FakeHostPlugin(HostPlugin):
    name = "fake"
    attribute = ("tests", "benchmarks", "fake")
    guest_roots = ("guest", "client")
    variants = (Variant("stock", "linux", ("benchmarks", "fake", "stock"), per_owner=False),
                Variant("linux", "linux", ("benchmarks", "fake", "linux")),
                Variant("fstack", "fstack", ("benchmarks", "fake", "fstack")))
    ports = (8000,)

    def __init__(self):
        self.checked = []

    def budget(self, case):
        return Budget(ready=10, client=20, stop=10, refuse=10)

    requirements = (stacks.HALF_CLOSED_RECLAIMED,)

    def check_build(self, case, built, commands):
        self.checked.append((case.name, built["variant"], sorted(built["roots"]), sorted(built["passthru"])))

    def guest_config(self, case, built):
        return dict(variant=case.variant.name)


class FakeGuestPlugin(guest_interface.GuestPlugin):
    """Serves with a kernel socket on kernel stacks, without one on userspace stacks; refuses two owners
    of fstack; fails the verdict of `failing` cases."""

    def __init__(self, failing=()):
        self.failing = failing

    def server(self, ctx):
        if ctx.case["kind"] == "refuse":
            code = "import sys; print('fake: 2 owners are not supported', flush=True); sys.exit(1)"
        elif ctx.case["stack"] == "linux":
            code = CLEAN_EXIT + ("import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(); "
                                 "print('ready', flush=True); time.sleep(600)")
        else:
            code = CLEAN_EXIT + "print('ready', flush=True); time.sleep(600)"
        return guest_interface.Server([sys.executable, "-c", code])

    def ready(self, ctx):
        return "ready" in ctx.server_output()

    def client(self, ctx):
        code, _ = ctx.run(ctx.client_argv([sys.executable, "-c", "import time; time.sleep(0.4)"]), "client", 20)
        return code

    def verdict(self, ctx, result):
        (ctx.out / "client.json").write_text(json.dumps(dict(code=result, config=ctx.config)))
        (ctx.top / "flamegraphs").mkdir(exist_ok=True)
        (ctx.top / f"flamegraphs/{ctx.case['name']}.svg").write_text("<svg/>")
        return ["the fake verdict failed"] if ctx.case["name"] in self.failing else []


class FakeLock:
    def __init__(self):
        self.fd = None

    def __enter__(self):
        self.fd = 3
        return self

    def __exit__(self, *_):
        self.fd = None


class FakeLease:
    def __init__(self, boundary, commands):
        self.boundary, self.cmd = boundary, commands
        self.record = None

    def acquire(self):
        self.boundary.events.append("acquire")
        self.boundary.leased += 1
        base = 2 * self.boundary.leased
        return [dict(index=i, bdf=f"0000:af:00.{base % 8 + i}", iommu_group=str(40 + base + i),
                     mac=f"52:54:00:51:00:0{i + 1}", vendor="0x15b3", device="0x101e", host_driver="vfio-pci")
                for i in range(2)]

    def release(self):
        self.boundary.events.append("release")
        if self.boundary.leased in self.boundary.release_fails:
            self.record = dict(passed=False, errors=["VFs: refusing to delete"])
            raise CleanupFailure("VFs: refusing to delete")
        return dict(passed=True, errors=[])


class FakeAgent:
    def __init__(self, vm):
        self.vm, self.files = vm, {}

    def put(self, path, text, mode=0o600, timeout=30):
        self.files[path] = text

    def clock(self):
        import time
        self.vm.boundary.events.append("clock")
        m0 = time.monotonic()
        h0 = time.time()
        gm0 = time.monotonic()
        g = time.time()
        gm1 = time.monotonic()
        h1 = time.time()
        m1 = time.monotonic()
        return dict(host_before=h0, host_after=h1, host_monotonic_before=m0, host_monotonic_after=m1,
                    guest=dict(realtime=g, monotonic_before=gm0, monotonic_after=gm1))

    def run(self, argv, timeout):
        spec = json.loads(self.files[argv[argv.index("--spec") + 1]])
        self.vm.boundary.specs.append(spec)
        root = guest_root(self.vm.tmp / "root")
        for size, count in __import__("stacks").HUGEPAGES[spec["case"]["stack"]].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        out = self.vm.tmp / "out"
        (out / "guest/logs").mkdir(parents=True)
        runner = guest_case.CaseRunner(spec, FakeGuest(root, out / "guest/logs"), self.vm.boundary.guest_plugin, out,
                                       sleep=lambda s: None)
        record = runner.run_case()
        return dict(returncode=0 if record["passed"] else 1, timed_out=False, stdout="", stderr="")

    def fetch(self, path, destination, timeout=120):
        shutil.copytree(self.vm.tmp / "out", destination)


class FakeVm:
    def __init__(self, boundary, spec_value, run_dir):
        self.boundary, self.spec = boundary, spec_value
        self.tmp = Path(run_dir) / "guest"
        self.agent = FakeAgent(self)

    def start(self, timeout):
        self.boundary.events.append("boot")
        if self.boundary.cancel_at == self.boundary.leased:
            raise Cancelled("cancelled by SIGTERM")
        self.boundary.vfio.append(self.spec.vfio)
        return dict(kernel="6.12.58", os="nixos", boot_id=str(uuid.uuid4()), nonce=self.spec.nonce)

    def shutdown(self, timeout):
        self.boundary.events.append("shutdown")

    def close(self):
        self.boundary.events.append("close")
        shutil.rmtree(self.tmp, ignore_errors=True)


class FakeBoundary:
    def __init__(self, guest_plugin, release_fails=(), cancel_at=None):
        self.guest_plugin, self.release_fails, self.cancel_at = guest_plugin, release_fails, cancel_at
        self.events, self.specs, self.vfio, self.leased = [], [], [], 0

    def lock(self, bdf):
        self.events.append(f"lock {bdf}")
        return FakeLock()

    def admit(self, profile):
        self.events.append("admit")
        return profile

    def admit_measure(self, profile, measure):
        self.events.append("admit-measure")
        return dict(node=profile["pf"]["numa_node"], cpus=[*measure["vcpus"], measure["emulator"]])

    def lease(self, commands, profile, tools):
        return FakeLease(self, commands)

    def vm(self, spec_value, run_dir, out_dir, commands, tools):
        return FakeVm(self, spec_value, run_dir)

    def sampler(self, vm, measure):
        """The real sampler over a fake /proc of an idle QEMU."""
        self.events.append("sample")
        cpus = [*measure["vcpus"], measure["emulator"]]
        proc = vm.tmp.parent / "proc"
        proc.mkdir()
        (proc / "stat").write_text("".join(f"cpu{c} 10 0 5 900 0 1 1 0 0 0\n" for c in cpus))
        (proc / "schedstat").write_text("version 16\n" + "".join(f"cpu{c} 0 0 0 0 0 0 150000000 0 0\n" for c in cpus))
        for tid, comm in ((1, "qemu-system-x86"), (10, "CPU 0/KVM")):
            task = proc / f"1/task/{tid}"
            task.mkdir(parents=True)
            (task / "comm").write_text(comm + "\n")
            (task / "schedstat").write_text("1000 20 3\n")
            cpu = measure["emulator"] if tid == 1 else measure["vcpus"][0]
            (task / "status").write_text(f"nonvoluntary_ctxt_switches:\t4\nCpus_allowed_list:\t{cpu}\n")
        return measure_module.Sampler(1, cpus, proc=proc, interval=0.01)


PROFILE = dict(schema="stackbench-tests-host-v1", guest_pages=32,
               pf=dict(requested="ens1f1", bdf="0000:af:00.0", interface="ens1f1", vendor="0x15b3", device="0x1017",
                       driver="mlx5_core", sriov_totalvfs=8, iommu_group="40", numa_node=0))


class FakeNix:
    """nix eval/build/path-info over generated store paths."""

    def __init__(self):
        self.outputs = {}
        self.evaluated = []
        # The build record of each variant, by key: None for the run's type ({requested: type, layers})
        self.builds = {}

    def build_record(self, key, build_type):
        build = self.builds.get(key)
        if build is None:
            build = dict(requested=build_type, layers=dict(app=dict(build_type=build_type, opt="-O3", debug=False,
                                                                    source="fake", checked=True)))
        return build

    def entry(self, key):
        # an ntcp variant's backendLibs is the shim, by its name
        name = "ntcp-mux-0.0.1" if key.endswith(".ntcp.backendLibs") else key
        entry = dict(drv=store(f"{key}.drv", "d"), output="out", path=store(name))
        self.outputs[entry["drv"]] = entry["path"]
        return entry

    def eval(self, argv):
        attr = next(a for a in argv if "#" in a).split("#")[1]
        if attr in ("tests.kernels", "tests.defaultKernel"):
            return json.dumps(KERNELS if attr == "tests.kernels" else "6_12")
        self.evaluated.append(attr)
        build_type = attr.split(".")[1]
        expression = argv[argv.index("--apply") + 1]
        result = {}
        for key, passthru, build in re.findall(
                r'"([^"]+)" = d \([^)]*\) // \{ passthru = p \{ (.*?)\};( build = b \([^)]*\);)? \};', expression):
            result[key] = dict(self.entry(key), passthru={
                name: self.entry(f"{key}.{name}") for name in re.findall(r'"([^"]+)" = \(', passthru)})
            if build:
                result[key]["build"] = self.build_record(key, build_type)
        return json.dumps(result)

    def build(self, argv):
        drvs = [a.split("^")[0] for a in argv if "^" in a]
        return json.dumps([dict(drvPath=d, outputs=dict(out=self.outputs[d])) for d in drvs])

    def closure(self, argv):
        return "\n".join([a for a in argv if a.startswith("/nix/store/")] + [store("glibc")]) + "\n"


class MatrixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host_plugin = FakeHostPlugin()
        self.nix = FakeNix()
        self.images = []
        self.probed = []

        def image(argv):
            path = Path(argv[argv.index("-keep-as-directory") - 1])
            path.write_bytes(b"hsqs")
            self.images.append(path)
            return ""

        self.commands = FakeCommands({"nix-eval": self.nix.eval, "nix-build": self.nix.build,
                                      "nix-closure": self.nix.closure, "store-image": image,
                                      "git-head": COMMIT + "\n", "git-status": ""})
        (self.tmp / "repo").mkdir()
        (self.tmp / "repo/flake.lock").write_text(json.dumps(FLAKE_LOCK))

    def args(self, **changes):
        values = dict(benchmark="fake", all=True, backend=None, workers="1,2", kernel=None, build_type=None,
                      diagnostic=None, flamegraphs=False,
                      measure=False, measure_window=None, measure_cpus=None, emulator_cpu=None, measure_repeats=None,
                      measure_open_loop_rps=None, measure_repeats_at=None, measure_concurrency=None,
                      measure_open_loop_connections=None, measure_points=None, measure_client_timestamps=None, profile_point=None,
                      profile_counters=None, launcher=False,
                      plan=False,
                      json=False, pf="ens1f1",
                      state=self.tmp / "state", out=self.tmp / "out",
                      timeout=None, boot_timeout=60, build_timeout=60, image_timeout=60, build_cores=4)
        values.update(changes)
        return argparse.Namespace(**values)

    def prepare(self, boundary=None, **changes):
        boundary = boundary or FakeBoundary(FakeGuestPlugin())
        self.boundary = boundary
        self.manifests = []

        def privileged(argv, timeout, cwd=None):
            self.assertEqual(argv[:6], ["sudo", "-n", "--", "python3", "-I", "-B"])
            manifest = privilege.load_manifest(Path(argv[-1]), {matrix.KIND}, os.getuid())
            self.manifests.append(manifest)
            return matrix.execute(manifest, os.getuid(), os.getgid(), boundary=boundary)

        def probe(pf, pages):
            self.probed.append((pf, pages))
            return PROFILE

        def system_spec(qemu, system, agent, image, parameters=(), **shape):
            return spec(store_image=str(image), cmdline=(f"init={system}/init", *parameters), **shape)

        stdout = io.StringIO()
        load = plugins.load
        with mock.patch.object(matrix.plugins, "load", lambda name: self.host_plugin if name == "fake" else
                               load(name)), \
                mock.patch.object(matrix, "Commands", lambda directory, deadline: self.commands), \
                mock.patch.object(matrix.host, "probe", probe), \
                mock.patch.object(matrix, "spec_from_system", system_spec), \
                mock.patch.object(matrix, "wait_host", privileged), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(io.StringIO()):
            code = matrix.prepare(self.args(**changes), self.tmp / "repo")
        self.stdout = stdout.getvalue()
        return code

    def plan_of(self, json_output=False, **changes):
        self.assertEqual(self.prepare(plan=True, json=json_output, pf=None, out=None, **changes), 0)
        return json.loads(self.stdout) if json_output else self.stdout

    def test_the_plan_names_the_owner_counts_of_no_case(self):
        # every variant (--all): named; variants named (--backend): refused
        self.assertEqual(self.plan_of(True, workers="1,2,4")["no_case"],
                         ["fstack-4 (fstack serves [1] owners, refuses [2])"])
        self.assertIn("  no case: fstack-4 (fstack serves [1] owners, refuses [2])\n", self.plan_of(workers="1,2,4"))
        self.assertEqual(self.plan_of(True)["no_case"], [])
        with self.assertRaisesRegex(Failure, "no case of fstack-4"):
            self.prepare(plan=True, pf=None, out=None, all=False, backend=["linux,fstack"], workers="1,2,4")

    def test_the_plan_and_summary_name_the_refused_cases_and_why(self):
        class WithIx(FakeHostPlugin):
            variants = FakeHostPlugin.variants + (Variant("ix", "ix", ("benchmarks", "fake", "ix")),)

        self.host_plugin = WithIx()
        # no stack stands in UNMET today: one that would
        why = "not shown"
        unmet = mock.patch.dict(stack_native.UNMET, {"ix": {stacks.HALF_CLOSED_RECLAIMED: why}})
        unmet.start()
        self.addCleanup(unmet.stop)
        plan = self.plan_of(True, workers="1")
        self.assertEqual(plan["refused"], [dict(name="ix-1", variant="ix", owners=1,
                                                requirements={stacks.HALF_CLOSED_RECLAIMED: why})])
        self.assertNotIn("ix-1", [c["name"] for c in plan["cases"]])
        self.assertIn(f"  REFUSED ix-1: {stacks.HALF_CLOSED_RECLAIMED}: {why}\n", self.plan_of(workers="1"))
        self.assertEqual(self.prepare(workers="1"), 0)
        self.assertEqual(self.out("summary.json")["refused"], plan["refused"])
        self.assertEqual(self.out("plan.json")["refused"], plan["refused"])
        self.assertNotIn("ix-1", [c["name"] for c in self.out("summary.json")["cases"]])

    def test_a_plan_with_an_ix_case_checks_the_ix_sources_its_record_was_read_from(self):
        class OnlyIx(FakeHostPlugin):
            variants = (Variant("ix", "ix", ("benchmarks", "fake", "ix")),)
            requirements = ()

        self.host_plugin = OnlyIx()
        root = self.tmp / "repo/stacks/ix"
        for name in stack_native.IX_SOURCE_FILES:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(name)
        with self.assertRaisesRegex(StackError, "IX's TCP sources .+ read it again"):
            self.prepare(plan=True, pf=None, out=None, workers="4")
        with mock.patch.object(stack_native, "IX_SOURCE", stack_native.ix_source(root)):
            self.assertIn("ix-4", [c["name"] for c in self.plan_of(True, workers="4")["cases"]])
        # a plan without an ix case never reads them
        self.host_plugin = FakeHostPlugin()
        self.assertEqual(self.prepare(plan=True, pf=None, out=None), 0)

    def out(self, *parts):
        return json.loads((self.tmp / "out").joinpath(*parts).read_text())

    def test_whole_matrix(self):
        self.assertEqual(self.prepare(), 0)
        names = ["stock", "linux-1", "linux-2", "fstack-1", "fstack-2"]
        summary = self.out("summary.json")
        self.assertEqual({k: summary[k] for k in ("benchmark", "kernel", "passed")},
                         dict(benchmark="fake", kernel="6.12.58", passed=True))
        self.assertEqual([(c["name"], c["owners"], c["kind"], c["passed"]) for c in summary["cases"]],
                         [("stock", None, "serve", True), ("linux-1", 1, "serve", True), ("linux-2", 2, "serve", True),
                          ("fstack-1", 1, "serve", True), ("fstack-2", 2, "refuse", True)])
        self.assertTrue(summary["cleanup"]["passed"])
        plan = self.out("plan.json")
        self.assertEqual(set(plan), {"benchmark", "kernel", "workers", "build_type", "diagnostic", "sources",
                                     "host_roots", "cases", "refused", "no_case"})
        # the run's sources: the checkout's commit and the ntcp input's locked revision, in summary.json too
        sources = dict(stackbench=dict(commit=COMMIT, dirty=False), ntcp=dict(rev=NTCP_REV, input="github:minhuw/ntcp"))
        self.assertEqual((plan["sources"], summary["sources"]), (sources, sources))
        self.assertIn(("git-head", ["git", "-C", str(self.tmp / "repo"), "rev-parse", "--verify", "HEAD"]),
                      self.commands.calls)
        # no ntcp case: no ntcp revision in a case
        self.assertFalse(any("ntcp_rev" in c["guest"]["case"] for c in self.manifests[0]["cases"]))
        # One build type, release by default: every root from its tree, every case with its variant's record.
        self.assertEqual((plan["build_type"], summary["build_type"]), ("release", "release"))
        self.assertTrue(self.nix.evaluated and all(a.startswith("buildTypes.release.") for a in self.nix.evaluated))
        self.assertEqual(self.manifests[0]["build_type"], "release")
        boots = set()
        for listed in plan["cases"]:
            record = self.out("cases", listed["name"], "case.json")
            self.assertEqual(record["build"], listed["build"])
            self.assertEqual(next(c for c in self.manifests[0]["cases"] if c["name"] == listed["name"])
                             ["guest"]["case"]["build"], listed["build"])
            self.assertEqual(record["build"]["requested"], "release")
            self.assertEqual(sorted(record["roots"]), sorted(listed["roots"]))
            self.assertIn(store(f"variant.{record['variant']}.drv", "d"), record["roots"])
            self.assertEqual((record["name"], record["benchmark"], record["kind"], record["passed"]),
                             (listed["name"], "fake", listed["kind"], True))
            self.assertNotIn(record["guest"]["boot_id"], boots)
            boots.add(record["guest"]["boot_id"])
            self.assertEqual(record["guest"]["kernel"], "6.12.58")
            self.assertNotEqual(record["server_vf"]["pci"], record["client_vf"]["pci"])
            self.assertEqual(record["client_vf"]["driver"], "mlx5_core")
            self.assertTrue((self.tmp / "out/cases" / listed["name"] / "guest/case.json").exists())
            if record["kind"] == "refuse":
                self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 1))
                self.assertIn("2 owners are not supported", record["diagnostic"])
                continue
            self.assertTrue(all(record["client_vf"][k] > 0 for k in ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets")))
            if record["variant"] == "fstack":
                self.assertEqual(record["server_kernel_inet_sockets"], 0)
            else:
                self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
            self.assertEqual(self.out("cases", listed["name"], "client.json")["config"], dict(variant=record["variant"]))
            self.assertTrue((self.tmp / "out/flamegraphs" / f"{listed['name']}.svg").exists())
        self.assertEqual(plan["cases"][0]["owners"], None)
        # Build identity checks ran for every case before any VM, the lock around everything.
        self.assertEqual([c[0] for c in self.host_plugin.checked], names)
        self.assertEqual(self.boundary.events[:2], ["lock 0000:af:00.0", "admit"])
        self.assertEqual(self.boundary.events[2:7], ["acquire", "boot", "shutdown", "close", "release"])
        self.assertEqual(self.boundary.events.count("acquire"), 5)
        self.assertEqual(self.boundary.events.count("release"), 5)
        self.assertEqual(self.probed, [("ens1f1", 32)])
        self.assertTrue(all(len(v) == 2 for v in self.boundary.vfio))
        # Variants with the same roots share an image; every image is gone afterwards.
        self.assertEqual(len(self.images), 3)
        self.assertFalse([p for p in self.images if p.exists()])
        manifest = self.manifests[0]
        fstack = next(c for c in manifest["cases"] if c["name"] == "fstack-2")
        self.assertIn("hugepages=4096", fstack["spec"]["cmdline"])
        self.assertIn("stackbench.observer=16", fstack["spec"]["cmdline"])
        self.assertEqual((fstack["native_owners"], fstack["guest"]["case"]["native_owners"]), (1, 1))
        self.assertEqual(self.boundary.specs[0]["requirements"], [stacks.HALF_CLOSED_RECLAIMED])
        self.assertTrue(self.boundary.specs[0]["plugin"]["module"].endswith("/share/stackbench-plugin/guest.py"))
        self.assertEqual(self.boundary.specs[3]["paths"]["passthru"].keys(), {"backendLibs", "custom_dpdk"})
        self.assertIn("sudo-check", self.commands.names())

    def test_the_runs_sources(self):
        repo, sources = self.tmp / "repo", dict(stackbench=dict(commit=COMMIT, dirty=False), ntcp=dict(rev=NTCP_REV, input="github:minhuw/ntcp"))
        self.assertEqual(planning.sources(self.commands, repo), sources)
        self.commands.responses["git-status"] = " M tests/harness/load.py\n"
        self.assertEqual(planning.sources(self.commands, repo)["stackbench"], dict(commit=COMMIT, dirty=True))
        self.assertEqual(self.commands.calls[-1], ("git-status", ["git", "-C", str(repo), "status", "--porcelain",
                                                                  "--untracked-files=no"]))
        for head in ("", "fatal: not a git repository\n", COMMIT[:12]):
            with self.subTest(head=head), self.assertRaisesRegex(Failure, "stackbench's commit .* is not a git revision"):
                planning.sources(FakeCommands({"git-head": head}), repo)
        locks = dict(no_ntcp=dict(FLAKE_LOCK, nodes=dict(FLAKE_LOCK["nodes"], root=dict(inputs=dict(xylem="xylem")))),
                     no_rev=dict(FLAKE_LOCK, nodes=dict(FLAKE_LOCK["nodes"], ntcp=dict(locked=dict(type="path")))),
                     short_rev=dict(FLAKE_LOCK, nodes=dict(FLAKE_LOCK["nodes"], ntcp=dict(locked=dict(rev="b03d72a")))),
                     follows=dict(FLAKE_LOCK, nodes=dict(FLAKE_LOCK["nodes"], root=dict(inputs=dict(ntcp=["xylem"])))))
        for name, lock in locks.items():
            with self.subTest(lock=name), self.assertRaisesRegex(Failure, "the ntcp input's locked revision"):
                (repo / "flake.lock").write_text(json.dumps(lock))
                planning.sources(self.commands, repo)
        # an unmerged local branch, pinned by its commit: its file URL and branch are the source
        local = dict(FLAKE_LOCK, nodes=dict(FLAKE_LOCK["nodes"], ntcp=dict(locked=dict(
            type="git", url="file:///home/u/projects/ntcp", ref="n0cc-fix", rev=NTCP_REV, lastModified=1))))
        (repo / "flake.lock").write_text(json.dumps(local))
        self.assertEqual(planning.sources(self.commands, repo)["ntcp"],
                         dict(rev=NTCP_REV, input="git+file:///home/u/projects/ntcp?ref=n0cc-fix"))
        for locked in (dict(type="path", path="/x", rev=NTCP_REV), dict(type="github", owner="minhuw", rev=NTCP_REV),
                       dict(type="git", rev=NTCP_REV)):
            with self.subTest(locked=locked), self.assertRaisesRegex(Failure, "is neither a github nor a git input"):
                (repo / "flake.lock").write_text(json.dumps(dict(FLAKE_LOCK, nodes=dict(FLAKE_LOCK["nodes"],
                                                                                        ntcp=dict(locked=locked)))))
                planning.sources(self.commands, repo)
        (repo / "flake.lock").unlink()
        with self.assertRaisesRegex(Failure, r"the ntcp input's locked revision .none \(FileNotFoundError"):
            planning.sources(self.commands, repo)
        # a checkout without them is no run, nor a plan
        with self.assertRaisesRegex(Failure, "flake.lock: the ntcp input's locked revision"):
            self.prepare(plan=True, pf=None, out=None)

    def test_a_cases_spec_names_the_servers_own_hugepages(self):
        built = dict(variant=store("variant"), roots=dict(guest=store("guest")), passthru={}, framework={})
        (case,) = planning.make_cases(self.host_plugin, [self.host_plugin.variants[1]], [1])
        for pages, expected in (({}, None), ({2048: 1536}, {"2048": 1536})):
            with mock.patch.object(self.host_plugin, "hugepages", lambda case, pages=pages: pages):
                guest = matrix.guest_spec(self.host_plugin, case, built, mock.Mock(guest=100),
                                          dict(requested="release"), {})
            self.assertEqual(guest["plugin"].get("hugepages"), expected)

    def test_an_ntcp_cases_spec_and_record_name_the_ntcp_revision(self):
        variant = Variant("ntcp", "ntcp", ("benchmarks", "fake", "ntcp"))
        sources = dict(stackbench=dict(commit=COMMIT, dirty=True), ntcp=dict(rev=NTCP_REV, input="github:minhuw/ntcp"))
        shim = store("ntcp-mux-0.0.1")
        built = dict(variant=store("variant"), roots=dict(guest=store("guest")), passthru=dict(backendLibs=shim),
                     framework={})
        timeouts = mock.Mock(guest=100)
        mux = dict(path=shim, commit=COMMIT, dirty=True)
        for stack_variant, expected, expected_mux in ((variant, NTCP_REV, mux),
                                                      (self.host_plugin.variants[1], None, None)):
            with self.subTest(variant=stack_variant.name):
                (case,) = planning.make_cases(self.host_plugin, [stack_variant], [1])
                guest = matrix.guest_spec(self.host_plugin, case, built, timeouts, dict(requested="release"), sources)
                self.assertEqual(guest["case"].get("ntcp_rev"), expected)
                self.assertEqual(guest["case"].get("ntcp_input"), expected and "github:minhuw/ntcp")
                # and the shim it runs: the variant's backendLibs, built from the run's stackbench commit
                self.assertEqual(guest["case"].get("ntcp_mux"), expected_mux)
                record = matrix.new_record(dict(benchmark="fake"), dict(
                    name=case.name, variant=case.variant.name, owners=1, kind=case.kind, roots=[], build={},
                    diagnostic=None, stack=case.stack, native_owners=1, timeouts={}, guest=guest))
                self.assertEqual(record.get("ntcp_rev"), expected)
                self.assertEqual(record.get("ntcp_input"), expected and "github:minhuw/ntcp")
                self.assertEqual(record.get("ntcp_mux"), expected_mux)
                # and what its owners' counter discarded counts (ntcp fb2ae25: every discard by reason)
                self.assertEqual(record.get("discarded_definition"), expected and "drops.total")
        # a backendLibs that is not the shim, or none, fails
        (case,) = planning.make_cases(self.host_plugin, [variant], [1])
        for passthru in ({}, dict(backendLibs=store("tas-0.1")), dict(backendLibs=shim + "/lib")):
            with self.subTest(passthru=passthru), self.assertRaisesRegex(Failure, "is not the ntcp-mux shim"):
                matrix.guest_spec(self.host_plugin, case, dict(built, passthru=passthru), timeouts,
                                  dict(requested="release"), sources)

    def test_the_build_type_switch(self):
        self.assertEqual(planning.build_type(None), "release")
        self.assertEqual(planning.build_type("relwithdebinfo"), "relwithdebinfo")
        # flamegraphs profile a build with debug info; a release build cannot give them
        self.assertEqual(planning.build_type(None, flamegraphs=True), "relwithdebinfo")
        self.assertEqual(planning.build_type("relwithdebinfo", flamegraphs=True), "relwithdebinfo")
        with self.assertRaisesRegex(Failure, "--flamegraphs profiles relwithdebinfo builds"):
            planning.build_type("release", flamegraphs=True)
        with self.assertRaisesRegex(Failure, "--build-type 'debug'"):
            planning.build_type("debug")
        with self.assertRaisesRegex(Failure, "plan error|--flamegraphs profiles"):
            self.prepare(plan=True, build_type="release", flamegraphs=True)
        self.assertEqual(self.prepare(plan=True, json=True, pf=None, out=None, flamegraphs=True), 0)
        self.assertEqual(json.loads(self.stdout)["build_type"], "relwithdebinfo")
        self.assertTrue(self.nix.evaluated and all(a.startswith("buildTypes.relwithdebinfo.") for a in self.nix.evaluated))
        self.assertTrue(all(c["build"]["requested"] == "relwithdebinfo" for c in json.loads(self.stdout)["cases"]))

    def test_a_variant_of_another_build_type_or_without_a_record_is_refused(self):
        self.nix.builds["variant.linux"] = dict(requested="relwithdebinfo", layers=dict(
            app=dict(build_type="relwithdebinfo", opt="-O2", debug=True, source="fake", checked=True)))
        with self.assertRaisesRegex(Failure, "linux-1: the variant was built relwithdebinfo, the run is release"):
            self.prepare(plan=True, pf=None, out=None)
        self.nix.builds["variant.linux"] = None
        self.nix.build_record = lambda key, build_type: None
        with self.assertRaisesRegex(Failure, "the variant has no build record"):
            self.prepare(plan=True, pf=None, out=None)

    def test_cases_of_different_build_types_are_never_compared(self):
        release = dict(requested="release", layers={})
        debug_info = dict(requested="relwithdebinfo", layers={})
        self.assertEqual(planning.one_build_type([release, release]), "release")
        with self.assertRaisesRegex(Failure, r"of different build types \(release, relwithdebinfo\) are not comparable"):
            planning.one_build_type([release, debug_info])
        with self.assertRaisesRegex(Failure, "a case without a build record"):
            planning.one_build_type([release, None])
        # the privileged phase refuses such a manifest before it locks or runs anything
        boundary = FakeBoundary(FakeGuestPlugin())
        manifest = dict(build_type="release", out=str(self.tmp / "out"), run_dir=str(self.tmp / "run"),
                        cases=[dict(name="a", build=release), dict(name="b", build=debug_info)])
        with self.assertRaisesRegex(Failure, "not comparable"):
            matrix.execute(manifest, os.getuid(), os.getgid(), boundary=boundary)
        self.assertEqual(boundary.events, [])
        self.assertFalse((self.tmp / "out").exists())
        manifest["cases"] = [dict(name="a", build=debug_info)]
        with self.assertRaisesRegex(Failure, "not of its build type release"):
            matrix.execute(manifest, os.getuid(), os.getgid(), boundary=boundary)

    def with_ntcp(self):
        self.host_plugin.variants = FakeHostPlugin.variants + (Variant("ntcp", "ntcp", ("benchmarks", "fake", "ntcp")),)

    def test_a_diagnostic_run_is_labelled_everywhere(self):
        self.with_ntcp()
        name = stacks.NTCP_NO_AUTOCORK
        logs = []
        with mock.patch.object(matrix, "log", logs.append):
            self.assertEqual(self.prepare(all=False, backend=["ntcp"], diagnostic=name), 0)
        plan, summary, manifest = self.out("plan.json"), self.out("summary.json"), self.manifests[0]
        self.assertEqual((plan["diagnostic"], summary["diagnostic"], manifest["diagnostic"]), (name, name, name))
        self.assertEqual([c["name"] for c in plan["cases"]], ["ntcp-1", "ntcp-2"])
        for listed in plan["cases"]:
            self.assertEqual(listed["diagnostic"], name)
            record = self.out("cases", listed["name"], "case.json")
            self.assertEqual(record["diagnostic"], name)
            self.assertTrue(record["passed"], record)
            guest = self.out("cases", listed["name"], "guest/case.json")
            self.assertEqual(guest["diagnostic"], name)
            # The shim is configured without autocorking; the diagnostic lifts no known limitation.
            self.assertEqual((guest["native"]["diagnostic"], guest["native"]["autocorking"]), (name, False))
            self.assertEqual(guest["known_limitations"], list(stacks.KNOWN_LIMITATIONS["ntcp"]))
            self.assertEqual(next(c for c in manifest["cases"] if c["name"] == listed["name"])
                             ["guest"]["case"]["diagnostic"], name)
        self.assertEqual({c["diagnostic"] for c in summary["cases"]}, {name})
        self.assertIn(planning.diagnostic_label(name), logs)
        self.assertTrue(all(f"[DIAGNOSTIC {name}]" in line for line in logs
                            if line.startswith(("case ", "PASS ", "FAIL "))))
        self.assertTrue(any(line.startswith("PASS ntcp-1 [DIAGNOSTIC") for line in logs), logs)
        # The plan's text says so too.
        self.assertEqual(self.prepare(plan=True, pf=None, out=None, all=False, backend=["ntcp"], diagnostic=name), 0)
        self.assertIn(f"build type release, DIAGNOSTIC {name}", self.stdout)
        self.assertIn(f"DIAGNOSTIC {name} (not a baseline): ", self.stdout)

    def test_an_owner_residence_run_is_labelled_and_configures_the_shim(self):
        self.with_ntcp()
        name = stacks.NTCP_OWNER_RESIDENCE
        logs = []
        with mock.patch.object(matrix, "log", logs.append):
            self.assertEqual(self.prepare(all=False, backend=["ntcp"], workers="1", diagnostic=name), 0)
        plan, summary = self.out("plan.json"), self.out("summary.json")
        self.assertEqual((plan["diagnostic"], summary["diagnostic"], self.manifests[0]["diagnostic"]), (name,) * 3)
        guest = self.out("cases", "ntcp-1", "guest/case.json")
        self.assertEqual((guest["diagnostic"], guest["native"]["diagnostic"], guest["native"]["residence"],
                          guest["native"]["autocorking"]), (name, name, True, True))
        # it lifts no known limitation
        self.assertEqual(guest["known_limitations"], list(stacks.KNOWN_LIMITATIONS["ntcp"]))
        self.assertEqual(self.out("cases", "ntcp-1", "case.json")["diagnostic"], name)
        self.assertIn(planning.diagnostic_label(name), logs)
        self.assertTrue(any(line.startswith(f"PASS ntcp-1 [DIAGNOSTIC {name}]") for line in logs), logs)
        # refused beside another stack's variants, and never compared with the other diagnostic's cases
        with self.assertRaisesRegex(Failure, f"--diagnostic {name} changes ntcp only"):
            self.prepare(plan=True, pf=None, out=None, all=False, backend=["linux", "ntcp"], diagnostic=name)
        with self.assertRaisesRegex(Failure, "of different diagnostics .* are not comparable"):
            planning.one_diagnostic([name, stacks.NTCP_NO_AUTOCORK])
        self.assertEqual(cli.parser().parse_args(["--benchmark", "fake", "--all", "--diagnostic", name]).diagnostic,
                         name)

    def test_a_baseline_run_names_no_diagnostic_and_autocorks(self):
        self.with_ntcp()
        self.assertEqual(self.prepare(all=False, backend=["ntcp"], workers="1"), 0)
        self.assertEqual((self.out("plan.json")["diagnostic"], self.out("summary.json")["diagnostic"]), (None, None))
        guest = self.out("cases", "ntcp-1", "guest/case.json")
        self.assertEqual((guest["diagnostic"], guest["native"]["autocorking"]), (None, True))
        self.assertNotIn("flush", guest["native"])
        self.assertEqual(guest["known_limitations"], list(stacks.KNOWN_LIMITATIONS["ntcp"]))
        self.assertIn(stacks.NTCP_SHARED_CPU_WAKEUPS, guest["known_limitations"])
        self.assertIsNone(self.out("cases", "ntcp-1", "case.json")["diagnostic"])

    def test_a_diagnostic_is_refused_for_stacks_it_does_not_change(self):
        self.with_ntcp()
        name = stacks.NTCP_NO_AUTOCORK
        for backend in (["linux", "ntcp"], ["fstack"], None):
            with self.subTest(backend=backend):
                with self.assertRaisesRegex(Failure, f"--diagnostic {name} changes ntcp only; variants .* are not "
                                            "of it .a diagnostic run has no baseline case."):
                    self.prepare(plan=True, pf=None, out=None, all=backend is None, backend=backend, diagnostic=name)
        with self.assertRaisesRegex(Failure, "--diagnostic 'bogus'"):
            self.prepare(plan=True, pf=None, out=None, all=False, backend=["ntcp"], diagnostic="bogus")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.parser().parse_args(["--benchmark", "fake", "--all", "--diagnostic", "bogus"])
        self.assertEqual(cli.parser().parse_args(["--benchmark", "fake", "--all", "--diagnostic", name]).diagnostic,
                         name)
        with self.assertRaisesRegex(stacks.StackError, "changes ntcp only, not linux"):
            stacks.diagnostic(name, "linux")

    def test_diagnostic_and_baseline_cases_are_never_compared(self):
        name = stacks.NTCP_NO_AUTOCORK
        self.assertEqual(planning.one_diagnostic([name, name]), name)
        self.assertIsNone(planning.one_diagnostic([None, None]))
        with self.assertRaisesRegex(Failure, rf"of different diagnostics \(none \(baseline\), {name}\) are not "
                                    "comparable"):
            planning.one_diagnostic([name, None])
        # the privileged phase refuses such a manifest before it locks or runs anything
        release = dict(requested="release", layers={})
        boundary = FakeBoundary(FakeGuestPlugin())
        manifest = dict(build_type="release", diagnostic=name, out=str(self.tmp / "out"),
                        run_dir=str(self.tmp / "run"), cases=[dict(name="a", build=release, diagnostic=name),
                                                             dict(name="b", build=release, diagnostic=None)])
        with self.assertRaisesRegex(Failure, "not comparable"):
            matrix.execute(manifest, os.getuid(), os.getgid(), boundary=boundary)
        manifest["cases"] = [dict(name="b", build=release, diagnostic=None)]
        with self.assertRaisesRegex(Failure, f"not of its diagnostic {name}"):
            matrix.execute(manifest, os.getuid(), os.getgid(), boundary=boundary)
        self.assertEqual(boundary.events, [])
        self.assertFalse((self.tmp / "out").exists())

    def test_plan_is_deterministic_and_needs_neither_root_nor_hardware(self):
        outputs = []
        for _ in range(2):
            self.commands.calls.clear()
            self.assertEqual(self.prepare(plan=True, json=True, pf=None, out=None), 0)
            outputs.append(self.stdout)
            self.assertNotIn("sudo-check", self.commands.names())
            self.assertNotIn("nix-build", self.commands.names())
        self.assertEqual(outputs[0], outputs[1])
        plan = json.loads(outputs[0])
        self.assertEqual([(c["name"], c["variant"], c["owners"], c["kind"]) for c in plan["cases"]],
                         [("stock", "stock", None, "serve"), ("linux-1", "linux", 1, "serve"),
                          ("linux-2", "linux", 2, "serve"), ("fstack-1", "fstack", 1, "serve"),
                          ("fstack-2", "fstack", 2, "refuse")])
        self.assertEqual((plan["kernel"], plan["workers"]), ("6.12.58", [1, 2]))
        self.assertTrue(all(r.endswith(".drv") for c in plan["cases"] for r in c["roots"]))
        self.assertTrue(all(r.endswith(".drv") for r in plan["host_roots"]))
        self.assertEqual(self.probed, [])
        self.assertFalse((self.tmp / "state").exists())
        self.assertEqual(self.prepare(plan=True, pf=None, out=None), 0)
        self.assertIn("time plan per case", self.stdout)
        self.assertIn("fstack-2", self.stdout)

    def test_selection(self):
        self.assertEqual(self.prepare(plan=True, json=True, all=False, backend=["fstack"], out=None), 0)
        self.assertEqual([c["name"] for c in json.loads(self.stdout)["cases"]], ["fstack-1", "fstack-2"])
        for backend, message in ((["vpp"], "benchmark fake does not support stack 'vpp'"),
                                 (["no-such-stack"], "unknown stack or variant 'no-such-stack'"),
                                 (["linux,iip"], "does not support stack 'iip'")):
            with self.subTest(backend=backend), self.assertRaisesRegex(Failure, message):
                self.prepare(plan=True, all=False, backend=backend)
        with self.assertRaisesRegex(Failure, "--workers '1,3'"):
            self.prepare(plan=True, workers="1,3")
        with self.assertRaisesRegex(Failure, "unknown benchmark 'nope'"):
            self.prepare(benchmark="nope", plan=True)

    def test_a_run_from_the_launchers(self):
        launchers = mock.patch.dict(planning.LAUNCHERS, fake=dict(connections=64, app=dict(x=1)))
        with launchers:
            # the launcher's program is not in the fake store: the case fails there, before any process starts
            self.assertEqual(self.prepare(all=False, backend=["linux"], workers="2", launcher=True), 1)
        self.assertIn("buildTypes.release.launch", self.nix.evaluated)
        plan, record = self.out("plan.json"), self.out("cases", "linux-2", "case.json")
        listed, = plan["cases"]
        self.assertIs(listed["launcher"], True)
        for root in ("launcher.linux", "framework.launchTools"):
            self.assertIn(store(f"{root}.drv", "d"), listed["roots"])
        spec, = self.boundary.specs
        self.assertEqual((spec["case"]["launcher"], spec["paths"]["launcher"], spec["paths"]["framework"]),
                         (dict(connections=64, app=dict(x=1)), store("launcher.linux"),
                          dict(launchTools=store("framework.launchTools"))))
        self.assertIn(f"{store('launcher.linux')}/bin/stackbench-launch", record["guest_error"])
        self.assertEqual((record["launcher"]["input"]["app"], record["launcher"]["processes"]),
                         (dict(threads=2, x=1), []))
        self.assertTrue(record["cleanup"]["passed"])

    def test_a_run_from_the_launchers_is_a_functional_check_of_cells_that_have_one(self):
        def refused(message, **changes):
            with self.assertRaisesRegex(Failure, message):
                self.prepare(plan=True, launcher=True, **(dict(all=False, backend=["linux"]) | changes))
        refused("--launcher: fake's cells have no launcher")
        with mock.patch.dict(planning.LAUNCHERS, fake=dict(connections=64, app={})):
            refused("no launcher starts stock$", backend=["stock,linux"])
            refused("no launcher starts fstack-2$", backend=["fstack"])
            refused("not with --measure, --flamegraphs or --diagnostic", flamegraphs=True)
        # a run without it plans none of it
        self.assertEqual(self.prepare(plan=True, json=True, out=None), 0)
        self.assertNotIn("launch", self.stdout)

    def test_budgets_that_cannot_fit_are_refused(self):
        with self.assertRaisesRegex(Failure, "the matrix needs \\d+ s, --timeout gives 600 s"):
            self.prepare(timeout=600)
        self.host_plugin.budget = lambda case: Budget(ready=10, client=0, stop=10, refuse=10)
        with self.assertRaisesRegex(Failure, "budget ready, client, stop must be positive"):
            self.prepare(plan=True)
        self.host_plugin.budget = lambda case: Budget(ready=10, client=4 * 3600, stop=10, refuse=10)
        with self.assertRaisesRegex(Failure, "exceeds"):
            self.prepare(plan=True)
        self.assertNotIn("nix-build", self.commands.names())

    def test_a_failing_case_does_not_stop_the_matrix(self):
        self.assertEqual(self.prepare(FakeBoundary(FakeGuestPlugin(failing=("linux-1",)))), 1)
        summary = self.out("summary.json")
        self.assertEqual([c["passed"] for c in summary["cases"]], [True, False, True, True, True])
        self.assertTrue(all(c["run"] for c in summary["cases"]))
        self.assertFalse(summary["passed"])
        self.assertIsNone(summary["stopped"])
        self.assertEqual(self.out("cases/linux-1/case.json")["problems"], ["the fake verdict failed"])

    def test_unconfirmed_restoration_stops_the_matrix(self):
        self.assertEqual(self.prepare(FakeBoundary(FakeGuestPlugin(), release_fails=(2,))), 1)
        summary = self.out("summary.json")
        self.assertEqual([(c["passed"], c["run"]) for c in summary["cases"]],
                         [(True, True), (False, True), (False, False), (False, False), (False, False)])
        self.assertIn("host restoration after linux-1 is unconfirmed", summary["stopped"])
        self.assertFalse(summary["cleanup"]["passed"])
        record = self.out("cases/fstack-2/case.json")
        self.assertEqual((record["run"], record["passed"]), (False, False))
        self.assertIn("not run: host restoration", record["error"])
        self.assertEqual(self.boundary.events.count("acquire"), 2)

    def test_cancellation_stops_the_matrix_after_cleanup(self):
        self.assertEqual(self.prepare(FakeBoundary(FakeGuestPlugin(), cancel_at=3)), 1)
        summary = self.out("summary.json")
        self.assertEqual([c["run"] for c in summary["cases"]], [True, True, True, False, False])
        self.assertIn("cancelled during linux-2", summary["stopped"])
        record = self.out("cases/linux-2/case.json")
        self.assertEqual(record["error"], "cancelled by SIGTERM")
        self.assertTrue(record["cleanup"]["passed"])
        self.assertEqual(self.boundary.events.count("release"), 3)
        self.assertFalse([p for p in self.images if p.exists()])


class MeasuringHostPlugin(FakeHostPlugin):
    load_workloads = ("q", "r")

    def measures(self, case):
        return case.stack == "linux"

    def budget(self, case):
        return Budget(ready=10, client=20, stop=10, refuse=10,
                      measure=7 * case.measure_repeats + 3 * len(case.open_loop_rps)
                      + 5 * sum(n for _, n in case.measure_repeats_at))


class VouchingHostPlugin(MeasuringHostPlugin):
    """Vouches for its listen backlog: the run's own load settings reach its configuration and budget."""
    listen_backlog = 4096

    def __init__(self, measured=("linux",)):
        super().__init__()
        self.measured = measured

    def measures(self, case):
        return case.stack in self.measured

    def budget(self, case):
        return Budget(ready=10, client=20, stop=10, refuse=10, measure=load.seconds(
            len(self.load_workloads), repeats=case.measure_repeats, fixed=len(case.open_loop_rps),
            at=dict(case.measure_repeats_at), closed=case.measure_concurrencies, points=case.measure_points,
            timestamps=case.client_timestamps))

    def case_roots(self, case):
        return self.guest_roots + ((load.TIMESTAMPS_ROOT,) if case.measure and case.client_timestamps == "hardware"
                                   else ())

    def guest_config(self, case, built):
        config = super().guest_config(case, built)
        if case.measure:
            config["measure"] = load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                              dict(case.measure_repeats_at), case.measure_concurrencies,
                                              case.open_loop_connections, case.measure_points,
                                              case.client_timestamps)
        return config


class ForgetfulHostPlugin(VouchingHostPlugin):
    """Vouches for its backlog but configures the guest without the run's own load settings."""

    def guest_config(self, case, built):
        return dict(super().guest_config(case, built), measure=load.settings(case.measure_repeats,
                                                                              dict(case.open_loop_rps)))


class MeasuringGuestPlugin(FakeGuestPlugin):
    def __init__(self):
        super().__init__()
        self.measured = []

    def measure(self, ctx):
        self.measured.append(ctx.case["name"])
        with ctx.measure_window("steady"):
            __import__("time").sleep(0.3)
        ctx.measure_results(p99_us=12)
        return []


DEFAULT_MEASURE = dict(window="W1", vcpus=list(range(2, 36, 2)), emulator=36, repeats=1, open_loop_rps={})
BASE_SPEC = {"qemu", "kernel", "initrd", "cmdline", "store_image", "uuid", "nonce", "cpus", "memory_gib", "vfio"}
BASE_GUEST_CASE = {"name", "variant", "stack", "owners", "native_owners", "kind", "flamegraphs", "build",
                   "diagnostic"}
BASE_BUDGET = {"ready", "client", "stop", "refuse", "prepare", "verdict"}


class MeasureTest(MatrixTest):
    """--measure: the plan, its refusals, and a measured matrix; without it nothing measures."""
    test_whole_matrix = test_plan_is_deterministic_and_needs_neither_root_nor_hardware = None
    test_selection = test_budgets_that_cannot_fit_are_refused = test_a_failing_case_does_not_stop_the_matrix = None
    test_unconfirmed_restoration_stops_the_matrix = test_cancellation_stops_the_matrix_after_cleanup = None
    test_a_diagnostic_run_is_labelled_everywhere = None
    test_an_owner_residence_run_is_labelled_and_configures_the_shim = None
    test_a_baseline_run_names_no_diagnostic_and_autocorks = None

    def setUp(self):
        super().setUp()
        self.host_plugin = MeasuringHostPlugin()

    def plan(self, **changes):
        self.assertEqual(self.prepare(plan=True, pf=None, out=None, **changes), 0)
        return self.stdout

    def test_measure_plan(self):
        plan = json.loads(self.plan(json=True, measure=True, measure_window="W1"))
        self.assertEqual(plan["measure"], DEFAULT_MEASURE)
        self.assertEqual({c["name"]: c.get("measure") for c in plan["cases"]},
                         {"stock": True, "linux-1": True, "linux-2": True, "fstack-1": None, "fstack-2": None})
        custom = json.loads(self.plan(json=True, measure=True, measure_window="lab.busy_2-x",
                                      measure_cpus=",".join(map(str, range(3, 37, 2))), emulator_cpu="1"))
        self.assertEqual(custom["measure"], dict(window="lab.busy_2-x", vcpus=list(range(3, 37, 2)), emulator=1,
                                                 repeats=1, open_loop_rps={}))
        text = self.plan(measure=True, measure_window="W1")
        self.assertNotIn("  load: ", text)
        self.assertNotIn("repeats_at", self.plan(json=True, measure=True, measure_window="W1", measure_repeats="3"))
        self.assertIn("measure: window W1; vCPUs 0-16 on host CPUs 2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34, "
                      "emulator on host CPU 36", text)
        self.assertIn("linux-1 measures: measure 7 s", text)
        self.assertNotIn("fstack-1 measures", text)
        # Without --measure the plan is as before, even of a plugin that measures.
        plan = json.loads(self.plan(json=True))
        self.assertEqual(set(plan), {"benchmark", "kernel", "workers", "build_type", "diagnostic", "sources",
                                     "host_roots", "cases", "refused", "no_case"})
        self.assertEqual({k for c in plan["cases"] for k in c}, {"name", "variant", "owners", "kind", "roots", "build", "diagnostic"})
        self.assertNotIn("measure", self.plan())

    def test_refusals(self):
        for changes, message in (
                (dict(measure=True), "--measure needs --measure-window"),
                (dict(measure=True, measure_window="W 1"), "--measure-window 'W 1'"),
                (dict(measure=True, measure_window="W1", measure_cpus="2,4"), "lists 2 CPUs; the guest has 17 vCPUs"),
                (dict(measure=True, measure_window="W1", measure_cpus=",".join(["2"] * 17)), "CPUs 2 more than once"),
                (dict(measure=True, measure_window="W1", measure_cpus="-1" + ",4" * 16), "'-1' is not a non-negative"),
                (dict(measure=True, measure_window="W1", emulator_cpu="2"), "--emulator-cpu 2 is one of the vCPUs"),
                (dict(measure=True, measure_window="W1", emulator_cpu="x"), "--emulator-cpu: 'x'"),
                (dict(measure_window="W1"), "--measure-window without --measure"),
                (dict(measure_cpus="1", emulator_cpu="3"), "--measure-cpus, --emulator-cpu without --measure"),
                (dict(measure=True, measure_window="W1", all=False, backend=["fstack"]), "fake measures no case"),
                (dict(measure_repeats="2"), "--measure-repeats without --measure"),
                (dict(measure_open_loop_rps="q=1"), "--measure-open-loop-rps without --measure"),
                (dict(measure_repeats_at="8=8"), "--measure-repeats-at without --measure"),
                *((dict(measure=True, measure_window="W1", measure_repeats_at=at), message) for at, message in (
                    ("16=2", "--measure-repeats-at: concurrency 16 is not a closed loop of the load sweep "
                             "\\(1, 8, 32, 128\\)"),
                    ("0=2", "concurrency 0 is not a closed loop"), ("8=0", "'8=0': N is an integer from 1 to 10"),
                    ("8=11", "'8=11': N is an integer from 1 to 10"), ("8", "'8' is not CONCURRENCY=N"),
                    ("8=x", "'8=x' is not"), ("=2", "'=2' is not"), ("8=2,", "'' is not"), ("-8=2", "'-8=2' is not"),
                    ("8=2,8=3", "names concurrency 8 more than once"))),
                *((dict(measure=True, measure_window="W1", measure_repeats=n), f"--measure-repeats '{n}': an integer "
                   "from 1 to 10") for n in ("0", "11", "x", "-1")),
                *((dict(measure=True, measure_window="W1", measure_open_loop_rps=rates), message) for rates, message in (
                    ("q", "'q' is not WORKLOAD=RPS"), ("q=0", "'q=0' is not"), ("q=nan", "'q=nan' is not"),
                    ("q=1,", "'' is not"), ("=5", "'=5' is not"), ("q=1,q=2", "names workload 'q' more than once"),
                    ("q=1,z=5,y=2", "fake has no load workload 'z', 'y' \\(workloads: q, r\\)"))),
                (dict(measure=True, measure_window="W1", measure_open_loop_rps="q=1", all=False, backend=["fstack"]),
                 "fake measures no case")):
            with self.subTest(changes=changes), self.assertRaisesRegex(Failure, message):
                self.prepare(plan=True, pf=None, out=None, **changes)
        self.host_plugin = FakeHostPlugin()
        with self.assertRaisesRegex(Failure, "fake measures no case"):
            self.prepare(plan=True, measure=True, measure_window="W1")
        self.assertNotIn("nix-build", self.commands.names())

    def test_load_repetitions_and_fixed_open_loop_rates(self):
        options = dict(measure=True, measure_window="W1", measure_repeats="3", measure_open_loop_rps="r=2.5,q=1500")
        plan = json.loads(self.plan(json=True, **options))
        self.assertEqual(plan["measure"], dict(DEFAULT_MEASURE, repeats=3, open_loop_rps=dict(r=2.5, q=1500.0)))
        text = self.plan(**options)
        self.assertIn("  load: 3 measured windows per point, fixed open-loop rates r=2.5,q=1500", text)
        self.assertIn("linux-1 measures: measure 27 s", text)
        guest = MeasuringGuestPlugin()
        self.assertEqual(self.prepare(FakeBoundary(guest), **options), 0)
        manifest = self.manifests[0]
        self.assertEqual(manifest["measure"], dict(DEFAULT_MEASURE, repeats=3, open_loop_rps=dict(r=2.5, q=1500.0)))
        self.assertEqual(manifest["plan"]["measure"], manifest["measure"])
        cases = {c["name"]: c for c in manifest["cases"]}
        self.assertEqual(cases["linux-1"]["guest"]["budget"]["measure"], 27)
        self.assertEqual(cases["linux-1"]["timeouts"]["plugin"], 10 + 20 + 10 + 30 + 27)
        self.assertNotIn("measure", cases["fstack-1"]["guest"]["budget"])
        # only the measured cases carry them
        cases = planning.make_cases(MeasuringHostPlugin(), FakeHostPlugin.variants, [1], measure=True, repeats=3,
                                    open_loop_rps=dict(r=2.5, q=1500.0))
        self.assertEqual({c.name: (c.measure, c.measure_repeats, c.open_loop_rps) for c in cases},
                         {"stock": (True, 3, (("q", 1500.0), ("r", 2.5))),
                          "linux-1": (True, 3, (("q", 1500.0), ("r", 2.5))),
                          "fstack-1": (False, 1, ())})
        with self.assertRaisesRegex(Failure, "need --measure"):
            planning.make_cases(MeasuringHostPlugin(), FakeHostPlugin.variants, [1], repeats=2)

    def test_more_load_repetitions_at_a_concurrency(self):
        options = dict(measure=True, measure_window="W1", measure_repeats="3", measure_repeats_at="8=8, 1=2",
                       measure_open_loop_rps="q=1500")
        measure = dict(DEFAULT_MEASURE, repeats=3, open_loop_rps=dict(q=1500.0), repeats_at={"1": 2, "8": 8})
        self.assertEqual(json.loads(self.plan(json=True, **options))["measure"], measure)
        text = self.plan(**options)
        self.assertIn("  load: 3 measured windows per point (2 at closed-loop concurrency 1; 8 at closed-loop "
                      "concurrency 8), fixed open-loop rates q=1500", text)
        self.assertIn("linux-1 measures: measure 74 s", text)
        self.assertIn("  load: 1 measured windows per point (4 at closed-loop concurrency 32)",
                      self.plan(measure=True, measure_window="W1", measure_repeats_at="32=4"))
        self.assertEqual(self.prepare(FakeBoundary(MeasuringGuestPlugin()), **options), 0)
        manifest = self.manifests[0]
        self.assertEqual((manifest["measure"], manifest["plan"]["measure"]), (measure, measure))
        cases = {c["name"]: c for c in manifest["cases"]}
        self.assertEqual(cases["linux-1"]["guest"]["budget"]["measure"], 7 * 3 + 3 + 5 * (2 + 8))
        self.assertNotIn("measure", cases["fstack-1"]["guest"]["budget"])
        # only the measured cases carry them
        cases = planning.make_cases(MeasuringHostPlugin(), FakeHostPlugin.variants, [1], measure=True,
                                    repeats_at={8: 8, 1: 2})
        self.assertEqual({c.name: (c.measure_repeats, c.measure_repeats_at) for c in cases},
                         {"stock": (1, ((1, 2), (8, 8))), "linux-1": (1, ((1, 2), (8, 8))), "fstack-1": (1, ())})
        with self.assertRaisesRegex(Failure, "need --measure"):
            planning.make_cases(MeasuringHostPlugin(), FakeHostPlugin.variants, [1], repeats_at={8: 8})

    def test_own_load_settings_are_planned_recorded_and_budgeted(self):
        self.host_plugin = VouchingHostPlugin()
        options = dict(measure=True, measure_window="W1", measure_repeats="3", measure_open_loop_rps="q=1500",
                       measure_concurrency="1,8,32,128,256", measure_open_loop_connections="105",
                       measure_repeats_at="8=8,256=2")
        measure = dict(DEFAULT_MEASURE, repeats=3, open_loop_rps=dict(q=1500.0), repeats_at={"8": 8, "256": 2},
                       concurrencies=[1, 8, 32, 128, 256], open_loop_connections=105)
        self.assertEqual(json.loads(self.plan(json=True, **options))["measure"], measure)
        text = self.plan(**options)
        self.assertIn("  load: 3 measured windows per point (8 at closed-loop concurrency 8; 2 at closed-loop "
                      "concurrency 256), fixed open-loop rates q=1500 at 105 connections in every case", text)
        self.assertIn("  load: closed-loop concurrencies 1,8,32,128,256", text)
        # the extra closed loop's points and windows are budgeted
        seconds = load.seconds(2, repeats=3, fixed=1, at={8: 8, 256: 2}, closed=(1, 8, 32, 128, 256))
        self.assertEqual(seconds, load.seconds(2, repeats=3, fixed=1, at={8: 8}) + 2 * (10 + 20 + 2 * (30 + 20)))
        self.assertIn(f"linux-1 measures: measure {seconds} s", text)
        self.assertEqual(self.prepare(FakeBoundary(MeasuringGuestPlugin()), **options), 0)
        manifest = self.manifests[0]
        self.assertEqual((manifest["measure"], manifest["plan"]["measure"]), (measure, measure))
        cases = {c["name"]: c for c in manifest["cases"]}
        own = dict(concurrencies=[1, 8, 32, 128, 256], open_loop_connections=105)
        self.assertEqual(cases["linux-1"]["guest"]["case"]["load"], own)
        self.assertEqual(cases["linux-1"]["guest"]["plugin"]["config"]["measure"],
                         load.settings(3, dict(q=1500.0), {8: 8, 256: 2}, (1, 8, 32, 128, 256), 105))
        self.assertNotIn("load", cases["fstack-1"]["guest"]["case"])
        self.assertEqual(self.out("cases/linux-1/case.json")["load"], own)
        self.assertNotIn("load", self.out("cases/fstack-1/case.json"))

    def test_the_fixed_rate_points_alone(self):
        self.host_plugin = VouchingHostPlugin()
        options = dict(measure=True, measure_window="W1", measure_repeats="3", measure_open_loop_rps="q=1500,r=10",
                       measure_open_loop_connections="42", measure_points="fixed")
        plan = json.loads(self.plan(json=True, **options))
        self.assertEqual(plan["measure"], dict(DEFAULT_MEASURE, repeats=3, open_loop_rps=dict(q=1500.0, r=10.0),
                                               open_loop_connections=42, points="fixed"))
        text = self.plan(**options)
        self.assertIn("  load: the fixed-rate points alone (no closed loop, no case-peak Poisson point)", text)
        # only those windows: a warmup and 3 windows of each of the 2 fixed rates
        self.assertEqual(load.seconds(2, repeats=3, fixed=2, points="fixed"), 2 * (10 + 20) + 6 * (30 + 20))
        self.assertIn(f"linux-1 measures: measure {2 * (10 + 20) + 6 * (30 + 20)} s", text)
        self.assertEqual(self.prepare(FakeBoundary(MeasuringGuestPlugin()), **options), 0)
        self.assertEqual(self.out("cases/linux-1/case.json")["load"], dict(open_loop_connections=42, points="fixed"))

    def test_own_load_settings_are_refused_where_they_cannot_hold(self):
        self.host_plugin = VouchingHostPlugin()
        base = dict(measure=True, measure_window="W1")
        for changes, message in (
                (dict(measure_open_loop_connections="10"), "--measure-open-loop-connections sets the fixed-rate "
                                                           "points' connections: it needs --measure-open-loop-rps"),
                (dict(measure_open_loop_rps="q=1", measure_open_loop_connections="0"), "'0': a positive integer"),
                (dict(measure_concurrency="8,1"), "in ascending order, each once"),
                (dict(measure_concurrency="1,1"), "in ascending order, each once"),
                (dict(measure_concurrency="0,8"), "is not positive concurrencies"),
                (dict(measure_concurrency="1,8,x"), "is not positive concurrencies"),
                (dict(measure_concurrency="1,8", measure_repeats_at="32=2"),
                 "concurrency 32 is not a closed loop of the load sweep \\(1, 8\\)"),
                (dict(measure_points="fixed", measure_open_loop_rps="q=1"), "--measure-points fixed runs the "
                 "fixed-rate points alone, with no closed loop to size them by: it needs --measure-open-loop-rps and "
                 "--measure-open-loop-connections"),
                (dict(measure_points="fixed", measure_open_loop_connections="4"), "it needs --measure-open-loop-rps"),
                (dict(measure_points="fixed", measure_open_loop_rps="q=1", measure_open_loop_connections="4",
                      measure_concurrency="1,8"), "--measure-points fixed runs no closed loop: --measure-concurrency"),
                (dict(measure_points="fixed", measure_open_loop_rps="q=1", measure_open_loop_connections="4",
                      measure_repeats_at="8=2"), "runs no closed loop: --measure-repeats-at refused"),
                (dict(measure_points="peak", measure_open_loop_rps="q=1", measure_open_loop_connections="4"),
                 "--measure-points 'peak': one of fixed"),
                # beyond Linux's backlog of 4096 (somaxconn): a closed loop, or 4096 connections rounded up over
                # the peer CPUs
                (dict(measure_concurrency="1,8,8192"), "stock: up to 8192 connections of a load point, beyond "
                 "linux's 4096 \\(Linux: listen\\(\\) backlog 4096 clamped to somaxconn 4096\\)"),
                (dict(measure_open_loop_rps="q=1", measure_open_loop_connections="4096"),
                 "stock: up to 4102 connections of a load point, beyond linux's 4096")):
            with self.subTest(changes=changes), self.assertRaisesRegex(Failure, message):
                self.prepare(plan=True, pf=None, out=None, **base, **changes)
        for changes in (dict(measure_concurrency="1,8,32,128,256"),
                        dict(measure_open_loop_rps="q=1", measure_open_loop_connections="4")):
            # without --measure
            with self.subTest(changes=changes), self.assertRaisesRegex(Failure, "without --measure"):
                self.prepare(plan=True, pf=None, out=None, **changes)
            # a plugin that vouches for no listen backlog
            self.host_plugin = MeasuringHostPlugin()
            with self.subTest(changes=changes), self.assertRaisesRegex(Failure, "fake vouches for no listen backlog"):
                self.prepare(plan=True, pf=None, out=None, **base, **changes)
            # a stack of no known connection limit
            self.host_plugin = VouchingHostPlugin(measured=("linux", "fstack"))
            with self.subTest(changes=changes), self.assertRaisesRegex(Failure, "fstack-1: fstack has no known "
                                                                               "connection limit"):
                self.prepare(plan=True, pf=None, out=None, **base, **changes)
            self.host_plugin = VouchingHostPlugin()
        # a plugin whose configuration leaves the run's settings out fails before any VM boots
        self.host_plugin = ForgetfulHostPlugin()
        with self.assertRaisesRegex(Failure, "stock: fake's load settings carry \\{'open_loop_connections': None\\}, "
                                             "not the run's \\{'open_loop_connections': 4\\}"):
            self.prepare(FakeBoundary(MeasuringGuestPlugin()), **base, measure_open_loop_rps="q=1",
                         measure_open_loop_connections="4")

    def test_a_variant_of_its_own_listen_backlog_is_judged_by_it(self):
        # a stock binary that listens with a backlog of 100 (upstream Masstree's mtd); the plugin's other
        # variants keep its 4096
        class OwnBacklog(VouchingHostPlugin):
            variants = (replace(FakeHostPlugin.variants[0], listen_backlog=100),) + FakeHostPlugin.variants[1:]

        self.host_plugin = OwnBacklog()
        base = dict(measure=True, measure_window="W1")
        for changes, most in ((dict(measure_concurrency="1,8,128"), 128),
                              (dict(measure_open_loop_rps="q=1,r=1", measure_open_loop_connections="96",
                                    measure_points="fixed"), 102)):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    Failure, f"stock: up to {most} connections of a load point, beyond linux's 100 "
                    "\\(Linux: listen\\(\\) backlog 100 clamped to somaxconn 4096\\)"):
                self.prepare(plan=True, pf=None, out=None, **base, **changes)
            self.plan(**base, all=False, backend=["linux"], **changes)
        self.plan(**base, measure_concurrency="1,8,100")
        self.plan(**base, all=False, backend=["linux"], measure_concurrency="1,8,4096")
        with self.assertRaisesRegex(Failure, "linux-1: up to 4097 connections of a load point, beyond linux's 4096"):
            self.prepare(plan=True, pf=None, out=None, **base, all=False, backend=["linux"],
                         measure_concurrency="1,8,4097")

    def test_without_own_load_settings_nothing_changes(self):
        # a plugin that vouches for its backlog plans as one that does not, without the options
        plans = []
        for plugin in (MeasuringHostPlugin(), VouchingHostPlugin()):
            self.host_plugin = plugin
            plans.append(self.plan(json=True, measure=True, measure_window="W1", measure_repeats="3",
                                   measure_open_loop_rps="q=1500", measure_repeats_at="8=8"))
        self.assertEqual(plans[0], plans[1])
        self.assertFalse(set(planning.OWN_LOAD_SETTINGS) & set(json.loads(plans[0])["measure"]))
        self.assertEqual(json.loads(plans[0])["diagnostic"], None)
        cases = planning.make_cases(VouchingHostPlugin(), FakeHostPlugin.variants, [1], measure=True)
        self.assertEqual({(c.measure_concurrencies, c.open_loop_connections, c.measure_points, c.client_timestamps,
                           c.diagnostic) for c in cases}, {((), None, None, None, None)})
        self.assertEqual(self.prepare(FakeBoundary(MeasuringGuestPlugin()), measure=True, measure_window="W1"), 0)
        self.assertFalse(any("load" in c["guest"]["case"] for c in self.manifests[0]["cases"]))
        self.assertNotIn("load", self.out("cases/linux-1/case.json"))
        self.assertEqual(self.manifests[0]["cases"][1]["guest"]["plugin"]["config"]["measure"], load.settings())

    def test_client_timestamps_are_a_diagnostic_labelled_everywhere(self):
        self.host_plugin = VouchingHostPlugin()
        name = stacks.XYLEM_HARDWARE_TIMESTAMPS
        options = dict(measure=True, measure_window="W1", measure_repeats="3", measure_open_loop_rps="q=1500,r=10",
                       measure_open_loop_connections="105", measure_points="fixed", measure_client_timestamps="hardware")
        plan = json.loads(self.plan(json=True, **options))
        self.assertEqual(plan["diagnostic"], name)
        self.assertEqual({c["diagnostic"] for c in plan["cases"]}, {name})
        self.assertEqual(plan["measure"], dict(DEFAULT_MEASURE, repeats=3, open_loop_rps=dict(q=1500.0, r=10.0),
                                               open_loop_connections=105, points="fixed", client_timestamps="hardware"))
        text = self.plan(**options)
        self.assertIn(f"DIAGNOSTIC {name} (not a baseline): Xylem takes every latency from the client NIC's", text)
        self.assertIn("  load: Xylem's latencies from hardware timestamps, split into network_server_us and "
                      "host_stack_us (DIAGNOSTIC: never compared with other runs)", text)
        # the fixed-rate windows, ethtool -T before them and the hwstamp_ctl calls around them
        seconds = 2 * (10 + 20) + 6 * (30 + 20) + 10 + 4 * 10
        self.assertIn(f"linux-1 measures: measure {seconds} s", text)
        self.assertEqual(self.prepare(FakeBoundary(MeasuringGuestPlugin()), **options), 0)
        manifest = self.manifests[0]
        self.assertEqual(manifest["diagnostic"], name)
        cases = {c["name"]: c for c in manifest["cases"]}
        self.assertEqual(cases["linux-1"]["guest"]["case"]["load"],
                         dict(open_loop_connections=105, points="fixed", client_timestamps="hardware"))
        self.assertIn(load.TIMESTAMPS_ROOT, cases["linux-1"]["guest"]["paths"]["roots"])
        self.assertNotIn(load.TIMESTAMPS_ROOT, cases["fstack-1"]["guest"]["paths"]["roots"])
        record = self.out("cases/linux-1/case.json")
        self.assertEqual((record["diagnostic"], record["load"]["client_timestamps"]), (name, "hardware"))
        self.assertEqual(self.out("summary.json")["diagnostic"], name)
        # kernel timestamps need no root
        plan = json.loads(self.plan(json=True, measure=True, measure_window="W1", measure_client_timestamps="kernel"))
        self.assertEqual((plan["diagnostic"], plan["measure"]["client_timestamps"]),
                         (stacks.XYLEM_KERNEL_TIMESTAMPS, "kernel"))

    def test_client_timestamps_are_refused_beside_another_diagnostic_or_without_their_tool(self):
        self.host_plugin = VouchingHostPlugin()
        base = dict(measure=True, measure_window="W1")
        for changes, message in (
                (dict(measure_client_timestamps="hardware", diagnostic=stacks.NTCP_NO_AUTOCORK),
                 "--measure-client-timestamps hardware is the diagnostic xylem-hardware-timestamps: it does not "
                 "combine with --diagnostic ntcp-no-autocork"),
                (dict(diagnostic=stacks.XYLEM_KERNEL_TIMESTAMPS),
                 "the diagnostic xylem-kernel-timestamps comes with --measure-client-timestamps alone"),
                (dict(measure_client_timestamps="nic"), "--measure-client-timestamps 'nic': one of hardware, kernel")):
            with self.subTest(changes=changes), self.assertRaisesRegex(Failure, message):
                self.prepare(plan=True, pf=None, out=None, **base, **changes)
        with self.assertRaisesRegex(Failure, "--measure-client-timestamps without --measure"):
            self.prepare(plan=True, pf=None, out=None, measure_client_timestamps="kernel")
        # a plugin that delivers no hwstamp_ctl
        self.host_plugin = MeasuringHostPlugin()
        with self.assertRaisesRegex(Failure, "fake delivers no timestamps root \\(hwstamp_ctl\\) to stock, linux-1, "
                                             "linux-2: --measure-client-timestamps hardware is refused"):
            self.prepare(plan=True, pf=None, out=None, **base, measure_client_timestamps="hardware")
        # --diagnostic offers only the stacks' own
        self.assertEqual(cli.parser().parse_args(["--diagnostic", stacks.NTCP_NO_AUTOCORK]).diagnostic,
                         stacks.NTCP_NO_AUTOCORK)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.parser().parse_args(["--diagnostic", stacks.XYLEM_HARDWARE_TIMESTAMPS])

    def test_usage_errors_fail_the_unprivileged_phase(self):
        for argv in (["--measure"], ["--measure-window", "W1"], ["--measure", "--measure-window", "W1",
                                                                  "--emulator-cpu", "4"],
                     ["--measure-repeats", "2"], ["--measure", "--measure-window", "W1", "--measure-repeats", "0"],
                     ["--measure", "--measure-window", "W1", "--measure-open-loop-rps", "nobody=10"],
                     ["--measure", "--measure-window", "W1", "--measure-repeats-at", "16=2"]):
            stderr = io.StringIO()
            with self.subTest(argv=argv), contextlib.redirect_stderr(stderr):
                self.assertEqual(cli.main(["--benchmark", "smoke", "--all", "--plan", *argv], self.tmp), 1)
                self.assertIn("FAIL: --", stderr.getvalue())

    def test_measured_matrix(self):
        guest = MeasuringGuestPlugin()
        self.assertEqual(self.prepare(FakeBoundary(guest), measure=True, measure_window="W1"), 0)
        events = self.boundary.events
        self.assertEqual(events[:4], ["lock 0000:af:00.0", "admit", "admit-measure", "acquire"])
        self.assertEqual(events.count("sample"), 3)
        self.assertEqual(events.count("clock"), 6)
        self.assertEqual(guest.measured, ["stock", "linux-1", "linux-2"])
        manifest = self.manifests[0]
        self.assertEqual(manifest["measure"], DEFAULT_MEASURE)
        self.assertTrue(manifest["tools"]["taskset"].endswith("/bin/taskset"))
        cases = {c["name"]: c for c in manifest["cases"]}
        self.assertEqual({k: cases["linux-1"]["spec"][k] for k in ("vcpu_cpus", "emulator_cpu", "numa_node")},
                         dict(vcpu_cpus=list(range(2, 36, 2)), emulator_cpu=36, numa_node=0))
        self.assertEqual(cases["linux-1"]["measure"], True)
        self.assertEqual(cases["linux-1"]["guest"]["case"]["measure"], True)
        self.assertEqual(cases["linux-1"]["guest"]["budget"]["measure"], 7)
        self.assertEqual(cases["linux-1"]["timeouts"]["plugin"], 10 + 20 + 10 + 30 + 7)
        for name in ("fstack-1", "fstack-2"):
            self.assertNotIn("measure", cases[name])
            self.assertEqual(set(cases[name]["spec"]), BASE_SPEC)
            self.assertEqual(set(cases[name]["guest"]["case"]), BASE_GUEST_CASE)
            self.assertEqual(set(cases[name]["guest"]["budget"]), BASE_BUDGET)
            self.assertNotIn("measure", self.out("cases", name, "case.json"))
            self.assertFalse((self.tmp / "out/cases" / name / "measure.json").exists())
        self.assertEqual(self.out("cases/linux-1/case.json")["measure"], True)
        measured = self.out("cases/linux-1/measure.json")
        self.assertEqual([w["name"] for w in measured["windows"]], ["steady"])
        self.assertEqual(measured["results"], dict(p99_us=12))
        report = measured["host"]
        self.assertEqual((report["vcpus"], report["emulator"], report["errors"]), (DEFAULT_MEASURE["vcpus"], 36, []))
        window = report["windows"][0]
        self.assertTrue(report["alignment"]["adequate"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["sample_interval_seconds"], 0.01)  # Fake /proc boundary; production uses 1s.
        self.assertNotIn("start", window)
        self.assertNotIn("end", window)
        self.assertLessEqual(window["safe_start"], window["interval"]["start"])
        self.assertLessEqual(window["interval"]["end"], window["safe_end"])
        self.assertTrue(self.out("cases/linux-1/case.json")["measurement_complete"])
        self.assertTrue(self.out("summary.json")["passed"])
        self.assertEqual((window["name"], window["status"]), ("steady", "sampled"))
        self.assertEqual(set(window["cpus"]), {str(c) for c in [*range(2, 36, 2), 36]})
        self.assertEqual({c["foreign_us"] for c in window["cpus"].values()}, {0})
        self.assertEqual([(t["comm"], t["cpu"]) for t in window["threads"]], [("qemu-system-x86", 36), ("CPU 0/KVM", 2)])
        self.assertEqual(self.out("summary.json")["measure"], DEFAULT_MEASURE)
        self.assertTrue((self.tmp / "out/logs/host/measure-admission.json").exists())

    def test_unmeasured_plugin_output_in_a_measured_matrix(self):
        class MixedGuest(MeasuringGuestPlugin):
            def verdict(self, ctx, result):
                if not ctx.case.get("measure"):
                    ctx.case_fields(measure="plugin value")
                    (ctx.out / "measure.json").write_text('"plugin artifact"')
                return super().verdict(ctx, result)

            def refusal(self, ctx, record):
                ctx.case_fields(measure="refusal value")
                (ctx.out / "measure.json").write_text('"refusal artifact"')
                return []

        self.assertEqual(self.prepare(FakeBoundary(MixedGuest()), measure=True, measure_window="W1"), 0)
        for name, value in (("fstack-1", "plugin"), ("fstack-2", "refusal")):
            self.assertEqual(self.out("cases", name, "case.json")["measure"], f"{value} value")
            self.assertEqual(self.out("cases", name, "measure.json"), f"{value} artifact")
        self.assertIs(self.out("cases/linux-1/case.json")["measure"], True)
        self.assertEqual(self.out("cases/linux-1/measure.json")["results"], dict(p99_us=12))

    def test_without_measure_nothing_measures(self):
        guest = MeasuringGuestPlugin()
        self.assertEqual(self.prepare(FakeBoundary(guest)), 0)
        self.assertEqual(guest.measured, [])
        self.assertNotIn("admit-measure", self.boundary.events)
        self.assertNotIn("sample", self.boundary.events)
        self.assertNotIn("clock", self.boundary.events)
        manifest = self.manifests[0]
        self.assertNotIn("measure", manifest)
        self.assertNotIn("taskset", manifest["tools"])
        self.assertNotIn("measure", self.out("summary.json"))
        self.assertNotIn("measure", self.out("plan.json"))
        for case in manifest["cases"]:
            self.assertNotIn("measure", case)
            self.assertEqual(set(case["spec"]), BASE_SPEC)
            self.assertEqual(set(case["guest"]["case"]), BASE_GUEST_CASE)
            self.assertEqual(set(case["guest"]["budget"]), BASE_BUDGET)
            record = self.out("cases", case["name"], "case.json")
            self.assertNotIn("measure", record)
            self.assertNotIn("measurement_complete", record)
            self.assertFalse((self.tmp / "out/cases" / case["name"] / "measure.json").exists())
        self.assertEqual(next(c for c in manifest["cases"] if c["name"] == "linux-1")["timeouts"]["plugin"], 10 + 20 + 10 + 30)

    def test_refusal_cases_never_measure_even_if_the_plugin_says_so(self):
        self.host_plugin.measures = lambda case: True
        plan = json.loads(self.plan(json=True, measure=True, measure_window="W1"))
        self.assertEqual({c["name"]: (c["kind"], c.get("measure")) for c in plan["cases"]},
                         {"stock": ("serve", True), "linux-1": ("serve", True), "linux-2": ("serve", True),
                          "fstack-1": ("serve", True), "fstack-2": ("refuse", None)})

    def test_a_refused_admission_fails_the_run_before_any_lease(self):
        boundary = FakeBoundary(MeasuringGuestPlugin())

        def refuse(profile, measure):
            boundary.events.append("admit-measure")
            raise Failure("--measure: CPUs 36 are offline")

        boundary.admit_measure = refuse
        self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        self.assertIn("admit-measure", boundary.events)
        self.assertNotIn("acquire", boundary.events)
        self.assertNotIn("boot", boundary.events)
        summary = self.out("summary.json")
        self.assertFalse(summary["passed"])
        self.assertIn("CPUs 36 are offline", summary["stopped"])
        self.assertEqual({c["run"] for c in summary["cases"]}, {False})
        for name in ("stock", "linux-1", "linux-2"):
            self.assertFalse(self.out("cases", name, "case.json")["measurement_complete"])

    def test_partial_sweep_and_missing_output_in_a_fake_matrix(self):
        window = dict(name="point-1", start=100.0, end=110.0, clock="CLOCK_REALTIME")
        results = dict(points=[dict(name="point-1", requests=123)])
        problem = "point 2: invalid actual load-loop timestamps"
        alignment = dict(adequate=True, offset=0.0, uncertainty=0.05)
        host_report = dict(clock="CLOCK_REALTIME", alignment=alignment, errors=[], samples=2, complete=True,
                           windows=[dict(name="point-1", status="sampled", guest_start=100.0, guest_end=110.0,
                                         interval=dict(start=102.0, end=108.0, samples=2),
                                         cpus={"2": dict(foreign_us=42)}, threads=[dict(tid=10, wait_ns=3)])])

        class ReportAgent(FakeAgent):
            def run(self, argv, timeout):
                spec = json.loads(self.files[argv[argv.index("--spec") + 1]])
                name = spec["case"]["name"]
                self.vm.boundary.specs.append(spec)
                out = self.vm.tmp / "out"
                (out / "guest").mkdir(parents=True)
                passed = name not in ("linux-1", "linux-2")
                guest = dict(passed=passed, problems=[] if passed else [problem])
                if name == "fstack-1":
                    guest["fields"] = dict(measurement_complete="plugin value")
                (out / "guest/case.json").write_text(json.dumps(guest))
                if spec["case"].get("measure") and name != "linux-2":
                    (out / "measure.json").write_text(json.dumps(dict(windows=[window], results=results)))
                return dict(returncode=0 if passed else 1, timed_out=False, stdout="", stderr="")

        class FakeSampler:
            samples = []

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

        boundary = FakeBoundary(MeasuringGuestPlugin())

        def make_vm(spec_value, run_dir, out_dir, commands, tools):
            vm = FakeVm(boundary, spec_value, run_dir)
            vm.agent = ReportAgent(vm)
            return vm

        boundary.vm = make_vm
        boundary.sampler = lambda vm, measure: FakeSampler()
        with mock.patch.object(matrix.measuring, "clock_alignment", return_value=alignment), \
                mock.patch.object(matrix.measuring, "host_report",
                                  side_effect=lambda *args, **kwargs: json.loads(json.dumps(host_report))) as report:
            self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        self.assertEqual(report.call_count, 2)
        self.assertEqual(report.call_args_list[0].args[1], [window])
        self.assertEqual(report.call_args_list[1].args[1], [window])

        successful = self.out("cases/stock/measure.json")
        self.assertEqual(successful, dict(windows=[window], results=results, host=host_report))
        self.assertTrue(self.out("cases/stock/case.json")["measurement_complete"])
        self.assertTrue(self.out("cases/stock/case.json")["passed"])

        failed = self.out("cases/linux-1/measure.json")
        self.assertEqual(failed["windows"], [window])
        self.assertEqual(failed["results"], results)
        expected_host = dict(host_report, complete=False,
                             incomplete_reason="guest case was not confirmed successful; measurement windows may be missing")
        self.assertEqual(failed["host"], expected_host)
        record = self.out("cases/linux-1/case.json")
        self.assertFalse(record["guest_passed"])
        self.assertFalse(record["measurement_complete"])
        self.assertFalse(record["passed"])
        self.assertIn(problem, record["problems"])
        self.assertFalse(self.out("cases/linux-2/case.json")["measurement_complete"])
        self.assertFalse((self.tmp / "out/cases/linux-2/measure.json").exists())
        self.assertEqual(self.out("cases/fstack-1/case.json")["measurement_complete"], "plugin value")
        self.assertNotIn("measurement_complete", self.out("cases/fstack-2/case.json"))

    def test_interrupted_guest_phase_keeps_partial_or_missing_output_incomplete(self):
        window = dict(name="point-1", start=100.0, end=110.0, clock="CLOCK_REALTIME")
        alignment = dict(adequate=False, reason="clock handshake did not complete")
        host_report = dict(complete=False, alignment=alignment, errors=[],
                           windows=[dict(name="point-1", status="unsampled", reason="clock alignment inadequate")])

        class InterruptedAgent(FakeAgent):
            def run(self, argv, timeout):
                spec = json.loads(self.files[argv[argv.index("--spec") + 1]])
                out = self.vm.tmp / "out"
                out.mkdir(parents=True)
                if spec["case"]["name"] == "linux-1":
                    (out / "measure.json").write_text(json.dumps(dict(windows=[window], results={})))
                raise Failure("the guest phase timed out")

        boundary = FakeBoundary(MeasuringGuestPlugin())

        def make_vm(spec_value, run_dir, out_dir, commands, tools):
            vm = FakeVm(boundary, spec_value, run_dir)
            vm.agent = InterruptedAgent(vm)
            return vm

        def sampler(vm, measure):
            fake = mock.MagicMock()
            fake.samples = []
            fake.__enter__.return_value = fake
            return fake

        boundary.vm, boundary.sampler = make_vm, sampler
        with mock.patch.object(matrix.measuring, "host_report", return_value=host_report) as report:
            self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1", all=False, backend=["linux"]), 1)
        self.assertEqual(report.call_count, 1)
        self.assertEqual(report.call_args.args[1], [window])
        self.assertEqual(report.call_args.kwargs["alignment"], alignment)
        partial = self.out("cases/linux-1/measure.json")
        self.assertEqual(partial["windows"], [window])
        self.assertEqual(partial["host"]["windows"],
                         [dict(name="point-1", status="unsampled", reason="clock alignment inadequate")])
        self.assertEqual(partial["host"]["incomplete_reason"],
                         "guest case was not confirmed successful; measurement windows may be missing")
        for name in ("linux-1", "linux-2"):
            record = self.out("cases", name, "case.json")
            self.assertFalse(record["measurement_complete"])
            self.assertEqual(record["error"], "the guest phase timed out")
            self.assertNotIn("fetch_error", record)
        self.assertFalse((self.tmp / "out/cases/linux-2/measure.json").exists())

    def test_sampling_failure_fails_measured_cases(self):
        class FailingSamplerBoundary(FakeBoundary):
            def sampler(self, vm, measure):
                sampler = super().sampler(vm, measure)
                sampler.errors.append("injected sampling failure")
                return sampler

        boundary = FailingSamplerBoundary(MeasuringGuestPlugin())
        self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        report = self.out("cases/linux-1/measure.json")["host"]
        self.assertEqual(report["windows"][0]["status"], "sampled")
        self.assertEqual(report["errors"], ["injected sampling failure"])
        self.assertFalse(report["complete"])
        record = self.out("cases/linux-1/case.json")
        self.assertTrue(record["guest_passed"])
        self.assertFalse(record["measurement_complete"])
        self.assertFalse(record["passed"])
        self.assertFalse(self.out("summary.json")["passed"])
        self.assertTrue(self.out("cases/fstack-1/case.json")["passed"])

    def test_excessive_guest_drift_withholds_host_attribution(self):
        class Drifting(FakeAgent):
            def clock(self):
                probe = super().clock()
                if self.vm.boundary.events.count("clock") % 2 == 0:
                    probe["guest"]["realtime"] += 1
                return probe

        boundary = FakeBoundary(MeasuringGuestPlugin())
        def make_vm(spec_value, run_dir, out_dir, commands, tools):
            vm = FakeVm(boundary, spec_value, run_dir)
            vm.agent = Drifting(vm)
            return vm
        boundary.vm = make_vm
        self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        report = self.out("cases/linux-1/measure.json")
        self.assertFalse(report["host"]["alignment"]["adequate"])
        self.assertFalse(report["host"]["complete"])
        self.assertEqual(report["host"]["windows"][0]["status"], "unsampled")
        self.assertNotIn("cpus", report["host"]["windows"][0])
        self.assertEqual(report["windows"][0]["name"], "steady")
        self.assertEqual(report["results"], dict(p99_us=12))
        record = self.out("cases/linux-1/case.json")
        self.assertTrue(record["guest_passed"])
        self.assertFalse(record["passed"])
        self.assertTrue(record["cleanup"]["passed"])
        summary = self.out("summary.json")
        self.assertFalse(summary["passed"])
        self.assertEqual({c["name"]: c["passed"] for c in summary["cases"]},
                         dict(stock=False, **{"linux-1": False, "linux-2": False, "fstack-1": True, "fstack-2": True}))
        self.assertEqual(boundary.events.count("shutdown"), 5)
        self.assertEqual(boundary.events.count("release"), 5)

    def test_guest_window_outside_probes_fails_measurement(self):
        class InvalidWindow(FakeAgent):
            def run(self, argv, timeout):
                result = super().run(argv, timeout)
                path = self.vm.tmp / "out/measure.json"
                if path.exists():
                    value = json.loads(path.read_text())
                    value["windows"][0]["start"] -= 100
                    path.write_text(json.dumps(value))
                return result

        boundary = FakeBoundary(MeasuringGuestPlugin())
        def make_vm(spec_value, run_dir, out_dir, commands, tools):
            vm = FakeVm(boundary, spec_value, run_dir)
            vm.agent = InvalidWindow(vm)
            return vm
        boundary.vm = make_vm
        self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        report = self.out("cases/linux-1/measure.json")
        self.assertTrue(report["host"]["alignment"]["adequate"])
        self.assertEqual(report["host"]["windows"][0]["status"], "unsampled")
        self.assertEqual(report["results"], dict(p99_us=12))
        self.assertFalse(self.out("cases/linux-1/case.json")["passed"])
        self.assertFalse(self.out("summary.json")["passed"])
        self.assertTrue(self.out("cases/fstack-1/case.json")["passed"])
        self.assertEqual(boundary.events.count("release"), 5)

    def test_failed_clock_handshake_cleans_up_without_running_phase(self):
        class BrokenClock(FakeAgent):
            def clock(self):
                raise Failure("clock timeout")

        boundary = FakeBoundary(MeasuringGuestPlugin())
        def make_vm(spec_value, run_dir, out_dir, commands, tools):
            vm = FakeVm(boundary, spec_value, run_dir)
            if spec_value.measured:
                vm.agent = BrokenClock(vm)
            return vm
        boundary.vm = make_vm
        self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        self.assertEqual(boundary.events.count("close"), 5)
        self.assertEqual(boundary.events.count("release"), 5)
        self.assertIn("clock timeout", self.out("cases/linux-1/case.json")["error"])

    def test_failed_post_clock_reports_unsampled_when_results_are_fetchable(self):
        class BrokenPostClock(FakeAgent):
            def clock(self):
                if getattr(self, "probed", False):
                    raise Failure("post clock timeout")
                self.probed = True
                return super().clock()

        boundary = FakeBoundary(MeasuringGuestPlugin())
        def make_vm(spec_value, run_dir, out_dir, commands, tools):
            vm = FakeVm(boundary, spec_value, run_dir)
            if spec_value.measured:
                vm.agent = BrokenPostClock(vm)
            return vm
        boundary.vm = make_vm
        self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        report = self.out("cases/linux-1/measure.json")["host"]
        self.assertFalse(report["alignment"]["adequate"])
        self.assertEqual(report["windows"][0]["status"], "unsampled")
        self.assertEqual(boundary.events.count("release"), 5)

    def test_the_sampler_stops_when_the_guest_phase_fails(self):
        class Hanging(FakeAgent):
            def run(self, argv, timeout):
                raise Failure("the guest phase timed out")

        boundary = FakeBoundary(MeasuringGuestPlugin())
        samplers, make_sampler = [], boundary.sampler

        def sampler(vm, measure):
            samplers.append(make_sampler(vm, measure))
            return samplers[-1]

        def make_vm(spec_value, run_dir, out_dir, commands, tools):
            vm = FakeVm(boundary, spec_value, run_dir)
            if spec_value.measured:
                vm.agent = Hanging(vm)
            return vm

        boundary.sampler, boundary.vm = sampler, make_vm
        self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        self.assertEqual(len(samplers), 3)
        self.assertEqual([s.is_alive() for s in samplers], [False] * 3)
        self.assertTrue(all(len(s.samples) >= 2 for s in samplers))
        summary = self.out("summary.json")
        self.assertEqual([(c["name"], c["passed"], c["run"]) for c in summary["cases"]],
                         [("stock", False, True), ("linux-1", False, True), ("linux-2", False, True),
                          ("fstack-1", True, True), ("fstack-2", True, True)])

    def test_a_failed_placement_check_fails_the_case_not_the_matrix(self):
        class Misplaced(FakeVm):
            def start(self, timeout):
                hello = super().start(timeout)
                if self.spec.measured and self.boundary.leased == 2:
                    raise Failure("measure placement verification failed: QEMU thread 3 'worker' may run on CPUs 0-63")
                return hello

        boundary = FakeBoundary(MeasuringGuestPlugin())
        boundary.vm = lambda spec_value, run_dir, out_dir, commands, tools: Misplaced(boundary, spec_value, run_dir)
        self.assertEqual(self.prepare(boundary, measure=True, measure_window="W1"), 1)
        summary = self.out("summary.json")
        self.assertEqual([(c["name"], c["passed"], c["run"]) for c in summary["cases"]],
                         [("stock", True, True), ("linux-1", False, True), ("linux-2", True, True),
                          ("fstack-1", True, True), ("fstack-2", True, True)])
        record = self.out("cases/linux-1/case.json")
        self.assertIn("measure placement verification failed", record["error"])
        self.assertTrue(record["cleanup"]["passed"])
        self.assertEqual(self.boundary.events.count("release"), 5)


class MergeMeasureTest(unittest.TestCase):
    def test_completeness_requires_a_passed_guest_and_a_complete_host_report(self):
        window = dict(name="point-1", start=100, end=110, clock="CLOCK_REALTIME")
        value = dict(windows=[window], results=dict(points=[dict(name="point-1", requests=123)]))
        alignment = dict(adequate=True, offset=0.0, uncertainty=0.05)
        sampler = object()
        measure = dict(vcpus=[2], emulator=4)
        for passed in (True, False, None):
            for host_complete in (True, False):
                with self.subTest(guest_passed=passed, host_complete=host_complete), tempfile.TemporaryDirectory() as tmp:
                    directory = Path(tmp)
                    (directory / "measure.json").write_text(json.dumps(value))
                    report = dict(complete=host_complete, clock="CLOCK_REALTIME", alignment=alignment,
                                  errors=[] if host_complete else ["sampling failed"],
                                  windows=[dict(name="point-1", status="sampled", guest_start=100, guest_end=110,
                                                interval=dict(start=102, end=108, samples=2),
                                                cpus={"2": dict(foreign_us=42)}, threads=[dict(tid=10, wait_ns=3)])])
                    expected = json.loads(json.dumps(report))
                    if passed is not True:
                        expected.update(complete=False,
                                        incomplete_reason="guest case was not confirmed successful; measurement windows may be missing")
                    record = dict(problems=[])
                    if passed is not None:
                        record["guest_passed"] = passed
                    with mock.patch.object(matrix.measuring, "host_report", return_value=report) as host_report:
                        matrix.merge_measure(record, directory, sampler, measure, alignment)
                    host_report.assert_called_once_with(sampler, [window], [2], 4, alignment=alignment)
                    actual = json.loads((directory / "measure.json").read_text())
                    self.assertEqual(actual, dict(value, host=expected))
                    self.assertEqual(record["measurement_complete"], passed is True and host_complete)
                    self.assertEqual(record["problems"], [] if passed is True and host_complete else
                                     ["host intrusion measurement is incomplete"])

    def test_missing_artifact_is_incomplete_for_passed_failed_and_unreported_guests(self):
        for passed in (True, False, None):
            with self.subTest(guest_passed=passed), tempfile.TemporaryDirectory() as tmp:
                record = dict(problems=[] if passed is True else ["guest failed"])
                if passed is not None:
                    record["guest_passed"] = passed
                with mock.patch.object(matrix.measuring, "host_report") as host_report:
                    matrix.merge_measure(record, Path(tmp), object(), dict(vcpus=[2], emulator=4), None)
                host_report.assert_not_called()
                self.assertFalse(record["measurement_complete"])
                self.assertFalse((Path(tmp) / "measure.json").exists())
                if passed is True:
                    self.assertFalse(record["guest_passed"])
                    self.assertEqual(record["problems"], ["the measured case wrote no measure.json"])
                else:
                    self.assertEqual(record["problems"], ["guest failed"])


class PluginDiscoveryTest(unittest.TestCase):
    def test_smoke_plugin(self):
        smoke = plugins.load("smoke")
        self.assertEqual([v.name for v in smoke.variants], ["linux"])
        self.assertEqual(smoke.attribute, ("tests", "smoke"))

    def test_benchmark_plugins_and_validation(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "smoke").mkdir()
        (tmp / "smoke/host.py").write_text("PLUGIN = None\n")
        (tmp / "benchmarks/demo").mkdir(parents=True)
        (tmp / "benchmarks/demo/host.py").write_text(
            "from harness.plugin import HostPlugin, Variant\n"
            "class Demo(HostPlugin):\n    name = 'demo'\n    attribute = ('tests', 'benchmarks', 'demo')\n"
            "    variants = (Variant('linux', 'linux', ('benchmarks', 'demo', 'linux')),)\n"
            "PLUGIN = Demo()\n")
        self.assertEqual(sorted(plugins.plugin_files(tmp)), ["demo", "smoke"])
        self.assertEqual(plugins.load("demo", tmp).name, "demo")
        with self.assertRaisesRegex(Failure, "PLUGIN is not a plugin.HostPlugin"):
            plugins.load("smoke", tmp)
        (tmp / "benchmarks/demo/host.py").write_text(
            "from harness.plugin import HostPlugin, Variant\n"
            "class Demo(HostPlugin):\n    name = 'demo'\n    attribute = ('tests',)\n"
            "    variants = (Variant('lwip', 'lwip', ('benchmarks', 'demo', 'lwip')),)\n"
            "PLUGIN = Demo()\n")
        with self.assertRaisesRegex(Exception, "unknown stack 'lwip'"):
            plugins.load("demo", tmp)
        # a plugin declares only workload requirements of launch/stacks, never a stack's settings
        for requirements, message in (
                ("('fast-tcp',)", "unknown requirements \\['fast-tcp'\\]"),
                ("({'closewait-time': 1},)", "unknown requirements"),
                ("{'vpp': 1}", "requirements are not a tuple"),
                ("(stacks.HALF_CLOSED_RECLAIMED,) * 2", "name one twice")):
            (tmp / "benchmarks/demo/host.py").write_text(
                "from harness.plugin import HostPlugin, Variant\nimport stacks\n"
                "class Demo(HostPlugin):\n    name = 'demo'\n    attribute = ('tests', 'benchmarks', 'demo')\n"
                "    variants = (Variant('linux', 'linux', ('benchmarks', 'demo', 'linux')),)\n"
                f"    requirements = {requirements}\n"
                "PLUGIN = Demo()\n")
            with self.subTest(requirements=requirements), self.assertRaisesRegex(Exception, message):
                plugins.load("demo", tmp)


class DistributeTest(unittest.TestCase):
    def test_plugin_files_never_replace_framework_files(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        staging, directory, out = tmp / "staging", tmp / "out/cases/c", tmp / "out"
        for path in ("guest/case.json", "case/client.json", "top/flamegraphs/a.svg", "measure.json"):
            (staging / path).parent.mkdir(parents=True, exist_ok=True)
            (staging / path).write_text("{}")
        directory.mkdir(parents=True)
        matrix.distribute(staging, directory, out, measure=True)
        self.assertTrue((directory / "guest/case.json").exists() and (directory / "client.json").exists())
        self.assertTrue((out / "flamegraphs/a.svg").exists())
        self.assertTrue((directory / "measure.json").exists())
        for path, message in (("top/summary.json", "may not provide summary.json"),
                              ("case/case.json", "may not provide case.json"),
                              ("case/measure.json", "may not provide measure.json"),
                              ("measure.json", "would replace"),
                              ("top/flamegraphs/a.svg", "would replace")):
            (staging / path).parent.mkdir(parents=True, exist_ok=True)
            (staging / path).write_text("{}")
            with self.subTest(path=path), self.assertRaisesRegex(Failure, message):
                matrix.distribute(staging, directory, out, measure=True)

    def test_measure_artifact_is_reserved_per_case(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for measured in (False, True):
            with self.subTest(measured=measured):
                base = tmp / str(measured)
                staging, directory, out = base / "staging", base / "out/cases/c", base / "out"
                (staging / "case").mkdir(parents=True)
                (staging / "case/measure.json").write_text('"plugin"')
                (staging / "measure.json").write_text('"framework"')
                directory.mkdir(parents=True)
                if measured:
                    with self.assertRaisesRegex(Failure, "may not provide measure.json"):
                        matrix.distribute(staging, directory, out, measure=True)
                    self.assertEqual(json.loads((directory / "measure.json").read_text()), "framework")
                else:
                    matrix.distribute(staging, directory, out)
                    self.assertEqual(json.loads((directory / "measure.json").read_text()), "plugin")


class VariantRootsTest(unittest.TestCase):
    """A variant's passthru derivations where it keeps them, and the profiling tools of the cases that
    record a flamegraph."""

    class Profiling(FakeHostPlugin):
        variants = (Variant("stock", "linux", ("benchmarks", "fake", "stock"), per_owner=False),
                    Variant("tas", "tas", ("benchmarks", "fake", "tas"),
                            passthru=(("backendLibs", ("ownerCore", "mux", "backendLibs")),)))

        def flamegraph(self, case):
            return case.owners in (None, 1)

    def test_passthru_paths_in_the_evaluation(self):
        host = self.Profiling()
        cases = planning.make_cases(host, host.variants, [1, 2])
        requests, _ = planning.root_requests(host, cases, "6_12")
        self.assertEqual(requests["variant.tas"], (("benchmarks", "fake", "tas"),
                                                   (("backendLibs", ("ownerCore", "mux", "backendLibs")),
                                                    ("custom_dpdk", ("custom_dpdk",)))))
        self.assertEqual(requests["variant.stock"], (("benchmarks", "fake", "stock"), ()))
        expression = planning.describe_expression({k: v for k, v in requests.items() if k.startswith("variant.")})
        self.assertIn('"variant.tas" = d (x."fake"."tas") // { passthru = p { '
                      '"backendLibs" = (x."fake"."tas"."ownerCore"."mux"."backendLibs" or null); '
                      '"custom_dpdk" = (x."fake"."tas"."custom_dpdk" or null); }; build = b (x."fake"."tas"); };',
                      expression)
        self.assertIn('"variant.stock" = d (x."fake"."stock") // { passthru = p {  }; build = b (x."fake"."stock"); };',
                      expression)
        with self.assertRaisesRegex(Failure, "invalid attribute name"):
            planning.describe_expression({"variant.x": (("benchmarks", "x"), (("lib", ("a", 'b"; c')),))})

    def test_profiling_tools_only_for_the_cases_that_record_a_flamegraph(self):
        host = self.Profiling()
        self.assertFalse(any(c.flamegraphs for c in planning.make_cases(host, host.variants, [1, 2])))
        cases = planning.make_cases(host, host.variants, [1, 2], flamegraphs=True)
        self.assertEqual([(c.name, c.flamegraphs) for c in cases], [("stock", True), ("tas-1", True),
                                                                     ("tas-2", False)])
        requests, per_case = planning.root_requests(host, cases, "6_12")
        self.assertEqual(requests["framework.profileTools"], (("tests", "profileTools"), ()))
        self.assertEqual({name: "framework.profileTools" in keys for name, keys in per_case.items()},
                         {"stock": True, "tas-1": True, "tas-2": False})
        # a plugin that records none never gets them
        cases = planning.make_cases(FakeHostPlugin(), FakeHostPlugin.variants, [1], flamegraphs=True)
        self.assertFalse(any(c.flamegraphs for c in cases))

    def test_an_owner_count_a_named_stack_neither_serves_nor_must_refuse_is_refused(self):
        host = FakeHostPlugin()
        # variants named (--backend): the plan is refused, naming each such count and the stack's own
        with self.assertRaisesRegex(Failure, "^fake: no case of fstack-4 \\(fstack serves \\[1\\] owners, refuses "
                                    "\\[2\\]\\): select owner counts the stacks serve or must refuse$"):
            planning.make_cases(host, host.variants, [1, 2, 4])
        # every variant (--all): no case of it, which the plan names (no_cases())
        cases = planning.make_cases(host, host.variants, [1, 2, 4], everything=True)
        self.assertEqual([(c.name, c.kind, c.native_owners) for c in cases],
                         [("stock", "serve", 1), ("linux-1", "serve", 1), ("linux-2", "serve", 2),
                          ("linux-4", "serve", 4), ("fstack-1", "serve", 1), ("fstack-2", "refuse", 1)])
        self.assertEqual([planning.no_case_text(v, n) for v, n in planning.no_cases(host.variants, [1, 2, 4])],
                         ["fstack-4 (fstack serves [1] owners, refuses [2])"])
        self.assertEqual(planning.no_cases(host.variants, [1, 2]), [])
        # a selection without any case is refused, not run empty
        with self.assertRaisesRegex(Failure, "no selected variant serves or must refuse owner counts \\[4\\]"):
            planning.make_cases(host, list(host.variants[2:]), [4], everything=True)
        self.assertEqual(planning.parse_workers("1,2,4"), [1, 2, 4])

    def test_a_stack_not_shown_to_meet_a_requirement_is_refused_with_why(self):
        class WithIx(FakeHostPlugin):
            variants = FakeHostPlugin.variants + (Variant("ix", "ix", ("benchmarks", "fake", "ix")),)

        host = WithIx()
        # IX meets it (stack_native.REQUIRED_SETTINGS): every ix case is planned
        self.assertEqual([c.name for c in planning.make_cases(host, [host.variants[3]], [1, 2, 4])],
                         ["ix-1", "ix-2", "ix-4"])
        self.assertEqual(planning.refused(host, host.variants, [1, 2, 4]), [])
        # no stack stands in UNMET today: one that would
        why = "IX is not shown to meet it"
        unmet = mock.patch.dict(stack_native.UNMET, {"ix": {stacks.HALF_CLOSED_RECLAIMED: why}})
        unmet.start()
        self.addCleanup(unmet.stop)
        cases = planning.make_cases(host, host.variants, [1, 2, 4], everything=True)
        self.assertNotIn("ix", {c.stack for c in cases})
        self.assertEqual(planning.refused(host, host.variants, [1, 2, 4]),
                         [dict(name=f"ix-{n}", variant="ix", owners=n,
                               requirements={stacks.HALF_CLOSED_RECLAIMED: why}) for n in (1, 2, 4)])
        self.assertEqual(planning.refused(host, host.variants[:3], [1, 2]), [])
        # only refused cases selected: no case, and why
        with self.assertRaisesRegex(Failure, "no selected variant serves or must refuse owner counts \\[1\\]; "
                                    "REFUSED ix-1: half-closed-reclaimed-promptly: IX is not shown to meet it"):
            planning.make_cases(host, [host.variants[3]], [1])
        # a plugin without the requirement has the ix cases
        host.requirements = ()
        self.assertEqual([c.name for c in planning.make_cases(host, [host.variants[3]], [1, 2, 4])],
                         ["ix-1", "ix-2", "ix-4"])
        self.assertEqual(planning.refused(host, host.variants, [4]), [])

    def test_passthru_entries_are_validated(self):
        class Broken(self.Profiling):
            name = "broken"
            variants = (Variant("tas", "tas", ("benchmarks", "fake", "tas"), passthru=(("backendLibs", "mux"),)),)

        with self.assertRaisesRegex(Failure, "is not \\(name, attribute path\\)"):
            plugins.validate(Broken(), "broken")
        self.assertIs(plugins.validate(self.Profiling(), "fake").name, "fake")

    def test_measure_field_merge_depends_on_the_case(self):
        vfs = [dict(bdf=f"0000:af:00.{i}", iommu_group=str(i), mac="m") for i in (1, 2)]
        for measured in (False, True):
            with self.subTest(measured=measured):
                record = dict(name="c", kind="serve", passed=False)
                if measured:
                    record["measure"] = True
                guest = dict(passed=True, fields=dict(measure="plugin value"))
                matrix.merge_guest(record, guest, vfs, measure=measured)
                self.assertEqual(record["guest_passed"], not measured)
                self.assertEqual(record["measure"], True if measured else "plugin value")
                if measured:
                    self.assertIn("the plugin's case.json field 'measure' belongs to the framework", record["problems"])
                else:
                    self.assertEqual(record["problems"], [])

    def test_measurement_complete_field_merge_depends_on_the_case(self):
        vfs = [dict(bdf=f"0000:af:00.{i}", iommu_group=str(i), mac="m") for i in (1, 2)]
        for measured in (False, True):
            with self.subTest(measured=measured):
                record = dict(name="c", kind="serve", passed=False)
                guest = dict(passed=True, fields=dict(measurement_complete="plugin value"))
                matrix.merge_guest(record, guest, vfs, measure=measured)
                self.assertEqual(record["guest_passed"], not measured)
                if measured:
                    self.assertNotIn("measurement_complete", record)
                    self.assertIn("the plugin's case.json field 'measurement_complete' belongs to the framework",
                                  record["problems"])
                else:
                    self.assertEqual(record["measurement_complete"], "plugin value")

    def test_plugin_fields_join_case_json_but_never_replace_the_framework_s(self):
        vfs = [dict(bdf=f"0000:af:00.{i}", iommu_group=str(i), mac="m", host_driver="vfio-pci") for i in (1, 2)]
        record = dict(name="c", kind="serve", passed=False, roots=["r"])
        matrix.merge_guest(record, dict(passed=True, fields=dict(loads=dict(one=1))), vfs)
        self.assertEqual((record["loads"], record["guest_passed"]), (dict(one=1), True))
        record = dict(name="c", kind="serve", passed=False, roots=["r"])
        matrix.merge_guest(record, dict(passed=True, fields=dict(roots=[], loads=1)), vfs)
        self.assertEqual((record["roots"], record["loads"], record["guest_passed"]), (["r"], 1, False))
        self.assertIn("the plugin's case.json field 'roots' belongs to the framework", record["problems"])


class TimeoutTest(unittest.TestCase):
    def test_derived_timeouts(self):
        case = planning.make_cases(FakeHostPlugin(), list(FakeHostPlugin.variants[2:]), [2])[0]
        self.assertEqual(case.kind, "refuse")
        timeouts = planning.timeouts(case, Budget(ready=10, client=20, stop=10, refuse=10), 300)
        self.assertEqual(timeouts.plugin, 40)
        self.assertEqual(timeouts.guest, planning.GUEST_SETUP_SECONDS + planning.DAEMON_SECONDS + 40)
        self.assertEqual(timeouts.agent, timeouts.guest + planning.GUEST_CLEANUP_SECONDS + planning.AGENT_MARGIN_SECONDS)
        self.assertGreater(timeouts.case, timeouts.agent + 300)
        self.assertEqual(planning.matrix_seconds([timeouts]), timeouts.case + planning.MATRIX_SECONDS)

    def test_the_measure_budget_counts_only_in_cases_that_measure(self):
        case = planning.make_cases(FakeHostPlugin(), list(FakeHostPlugin.variants[1:2]), [1])[0]
        budget = Budget(ready=10, client=20, stop=10, refuse=10, measure=100)
        plain = planning.timeouts(case, budget, 300)
        measured = planning.timeouts(replace(case, measure=True), budget, 300)
        self.assertEqual((plain.plugin, measured.plugin), (70, 170))
        self.assertEqual((measured.guest - plain.guest, measured.case - plain.case), (100, 100))


if __name__ == "__main__":
    unittest.main()
