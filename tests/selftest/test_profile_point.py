"""--profile-point: its parsing (harness/measure.py, load.profile_points), the plan's refusals and labels (harness/plan.py), the
guest's virtual PMU (harness/vm.py), its budget (load.seconds, plugin.PROFILE_WINDOW_SECONDS) and the
load sweep's extra window with perf (load.Sweep, a fake Context.profile_window); the guest's
WindowProfile against a fake perf that behaves as perf 6.12 does (perf stat runs until SIGINT, then
raises it again with its default action and dies by it; perf record of `sleep` exits 0 by itself) and
prints the real fixtures/perf/ output: perf report names the [vdso] functions only with the guest's vDSO
in the build-id cache of --buildid-dir (ntcp-vdso-report.txt; else ntcp-vdso-raw-report.txt, as perf
6.12 printed it after perf record -N)."""
import gzip
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from selftest import test_load
from selftest.support import FakeGuest, guest_root, spec

from harness import load, measure, perf_report, plan as planning
from harness.plugin import (PROFILE_WINDOW_SECONDS, PROFILE_WINDOW_STOP_SECONDS, PROFILE_WINDOW_TOOL_SECONDS,
                            Budget, Context, HostPlugin, Variant)
from harness.process import Failure
from harness.vm import VmSpec, qemu_argv
import case as guest_case
import profiling
import stacks

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "perf"


class SettingsTest(unittest.TestCase):
    def settings(self, profile, rates="get95=10000"):
        return measure.settings(True, "W1", None, None, stacks.GUEST_CPUS, open_loop_rps=rates, profile=profile)

    def test_a_fixed_point_of_a_workload_with_a_rate(self):
        self.assertEqual(self.settings("get95:fixed")["profile_points"], [dict(workload="get95", point="fixed")])
        self.assertNotIn("profile_points", self.settings(None))

    def test_closed_loop_points_and_lists_in_order(self):
        self.assertEqual(self.settings("get95:closed-loop-128")["profile_points"],
                         [dict(workload="get95", point="closed-loop-128")])
        # a closed loop needs no rate
        self.assertEqual(self.settings("get50:closed-loop-8, get95:fixed")["profile_points"],
                         [dict(workload="get50", point="closed-loop-8"), dict(workload="get95", point="fixed")])
        self.assertEqual(load.profile_points("a:fixed,a:closed-loop-128"),
                         [("a", "fixed", load.POISSON, None), ("a", "closed-loop-128", load.CLOSED_LOOP, 128)])
        self.assertEqual(load.profile_points(None), [])
        # with the fixed-rate points alone too
        alone = measure.settings(True, "W1", None, None, stacks.GUEST_CPUS, open_loop_rps="get95=10000",
                                 connections="105", points="fixed", profile="get95:fixed,get95:closed-loop-128")
        self.assertEqual(len(alone["profile_points"]), 2)

    def test_refusals(self):
        for profile, message in (("get95", "WORKLOAD:POINT, POINT one of fixed, closed-loop-C"),
                                 (":fixed", "WORKLOAD:POINT"), ("get95:closed-loop-0", "WORKLOAD:POINT"),
                                 ("get95:closed-loop-", "WORKLOAD:POINT"), ("get95:closed-loop", "WORKLOAD:POINT"),
                                 ("get95:fixed,", "WORKLOAD:POINT"),
                                 ("get95:fixed,get95:fixed", "each once"),
                                 ("get50:fixed", "needs --measure-open-loop-rps get50=RPS"),
                                 ("get95:closed-loop-8,get50:fixed", "needs --measure-open-loop-rps get50=RPS")):
            with self.assertRaisesRegex(Failure, message):
                self.settings(profile)
        with self.assertRaisesRegex(Failure, "--profile-point without --measure"):
            measure.settings(False, None, None, None, stacks.GUEST_CPUS, profile="get95:fixed")


class Plugin(HostPlugin):
    name = "bench"
    attribute = ("tests", "benchmarks", "bench")
    variants = tuple(Variant(stack, stack, ("benchmarks", "bench", stack)) for stack in ("ntcp", "ix", "linux"))
    load_workloads = ("get95", "get50")
    profile_points = True

    def measures(self, case):
        return case.kind == "serve"

    def budget(self, case):
        return Budget(ready=1, client=1, stop=1, refuse=1)


class PlanTest(unittest.TestCase):
    POINT = [dict(workload="get95", point="fixed")]

    def cases(self, backends, plugin=Plugin(), point=POINT, **changes):
        variants = planning.select(plugin, False, [backends])
        options = dict(measure=True, open_loop_rps=dict(get95=10000.0), profile_points=point) | changes
        return planning.make_cases(plugin, variants, [4], **options)

    def test_every_measured_case_runs_it(self):
        cases = self.cases("ntcp,ix")
        self.assertEqual([(c.name, c.profile_point) for c in cases], [("ntcp-4", "get95:fixed"), ("ix-4", "get95:fixed")])
        self.assertEqual([c.profile_point for c in self.cases("ntcp,ix", point=None)], [None, None])
        # perf is the guest system's; no flamegraph tools
        requests, per_case = planning.root_requests(Plugin(), cases, "6_12")
        self.assertNotIn(f"framework.{planning.PROFILE_TOOLS}", per_case["ix-4"])

    def test_refusals(self):
        with self.assertRaisesRegex(Failure, "do not pin owner k to target CPU k"):
            self.cases("ntcp,linux")
        with self.assertRaisesRegex(Failure, "both attach perf"):
            self.cases("ntcp", flamegraphs=True)
        with self.assertRaisesRegex(Failure, "does not budget a profile point"):
            self.cases("ntcp", plugin=type("Unbudgeted", (Plugin,), dict(profile_points=False))())
        with self.assertRaisesRegex(Failure, "need --measure"):
            self.cases("ntcp", measure=False, open_loop_rps={})

    def test_the_plan_labels_it(self):
        cases = self.cases("ntcp,ix")
        settings = measure.settings(True, "W1", None, None, stacks.GUEST_CPUS, open_loop_rps="get95=10000",
                                    profile="get95:fixed")
        build = dict(requested="release", layers=dict(app=dict(build_type="release", opt="-O3", debug=False,
                                                                 source="s", checked=True)))
        entries = {f"variant.{c.variant.name}": dict(drv="/nix/store/x.drv", output="out", path="/nix/store/x",
                                                     build=build) for c in cases}
        per_case = {c.name: [f"variant.{c.variant.name}"] for c in cases}
        sources = dict(stackbench=dict(commit="0" * 40, dirty=False), ntcp=dict(rev="1" * 40, input="github:minhuw/ntcp"))
        plan = planning.plan_json(Plugin(), "6.12.58", [4], cases, entries, per_case, "release", sources, settings)
        self.assertEqual(plan["measure"]["profile_points"], self.POINT)
        self.assertEqual([c["profile_point"] for c in plan["cases"]], ["get95:fixed", "get95:fixed"])
        timeouts = [planning.timeouts(c, Plugin().budget(c), 60) for c in cases]
        text = planning.time_plan(plan, timeouts, 1000, 60, 60)
        self.assertIn("PROFILE POINT get95:fixed: each once more", text)
        self.assertIn("nmi_watchdog=0", text)
        # two
        points = [dict(workload="get95", point="fixed"), dict(workload="get95", point="closed-loop-128")]
        cases = self.cases("ntcp,ix", point=points)
        self.assertEqual({c.profile_point for c in cases}, {"get95:fixed,get95:closed-loop-128"})
        settings["profile_points"] = points
        plan = planning.plan_json(Plugin(), "6.12.58", [4], cases, entries, per_case, "release", sources, settings)
        self.assertEqual(plan["measure"]["profile_points"], points)
        self.assertIn("PROFILE POINTS get95:fixed,get95:closed-loop-128: each once more",
                      planning.time_plan(plan, timeouts, 1000, 60, 60))

    def test_a_closed_loop_point_beyond_the_sweep_needs_the_stacks_connection_limits(self):
        closed = [dict(workload="get95", point="closed-loop-128")]
        # in the sweep's concurrencies: as without it
        self.assertEqual(len(self.cases("ntcp,ix", point=closed)), 2)
        self.assertFalse(planning.profile_beyond(self.cases("ntcp", point=closed)[0]))
        # beyond them: a plugin that vouches for no listen backlog is refused
        beyond = [dict(workload="get95", point="closed-loop-512")]
        with self.assertRaisesRegex(Failure, "closed-loop profile points beyond the sweep need it"):
            self.cases("ntcp", point=beyond)
        backlog = type("Backlog", (Plugin,), dict(listen_backlog=4096))()
        with self.assertRaisesRegex(Failure, "up to 100000 connections of a load point"):
            self.cases("ntcp", plugin=backlog, point=[dict(workload="get95", point="closed-loop-100000")])
        # with the fixed-rate points alone every closed-loop point is beyond the sweep
        alone = self.cases("ntcp", plugin=backlog, point=closed, open_loop_connections=105, points=load.FIXED)
        self.assertTrue(planning.profile_beyond(alone[0]))


class VmTest(unittest.TestCase):
    def test_a_profiled_guest_gets_a_virtual_pmu(self):
        plain, profiled = spec(), spec(pmu=True)
        paths = (Path("/h"), Path("/s"))
        self.assertIn("host,pmu=off", qemu_argv(plain, *paths))
        self.assertIn("host,pmu=on", qemu_argv(profiled, *paths))
        self.assertNotIn("pmu", plain.to_json())
        self.assertIs(profiled.to_json()["pmu"], True)
        self.assertEqual(VmSpec.from_json(json.loads(json.dumps(profiled.to_json()))), profiled)
        self.assertEqual(VmSpec.from_json(plain.to_json()), plain)
        with self.assertRaises(Failure):
            spec(pmu="yes")


class BudgetTest(unittest.TestCase):
    def test_the_profile_point_is_budgeted(self):
        self.assertEqual(load.PROFILE_SECONDS, PROFILE_WINDOW_SECONDS)
        extra = load.seconds(2, fixed=1, profile=True) - load.seconds(2, fixed=1)
        self.assertEqual(extra, load.WARMUP_SECONDS + load.WINDOW_SECONDS + 2 * load.GRACE_SECONDS
                         + load.PROFILE_SECONDS)
        # each profile point as much
        self.assertEqual(load.seconds(2, fixed=1, profile=2) - load.seconds(2, fixed=1), 2 * extra)
        self.assertEqual(load.seconds(2, fixed=1, profile=1), load.seconds(2, fixed=1, profile=True))
        # in a run of fixed-rate points alone too
        alone = load.seconds(2, fixed=2, points=load.FIXED, profile=True) - load.seconds(2, fixed=2, points=load.FIXED)
        self.assertEqual(alone, extra)
        # perf's stop and five bounded steps after the window, no perf script: 180 s (2820 s with one)
        self.assertEqual(PROFILE_WINDOW_SECONDS, PROFILE_WINDOW_STOP_SECONDS + 5 * PROFILE_WINDOW_TOOL_SECONDS)
        self.assertEqual(load.PROFILE_SECONDS, 180)
        # the fixed-rate points alone, 3 windows each of two workloads, then the profile point
        self.assertEqual(load.seconds(2, repeats=3, fixed=2, points=load.FIXED, profile=True), 620)
        self.assertEqual(load.seconds(2, repeats=3, fixed=2, points=load.FIXED), 360)
        self.assertEqual(load.seconds(2, repeats=3, fixed=2, points=load.FIXED, profile=2), 880)

    def test_the_record_lies_inside_its_window(self):
        # perf starts WINDOW_START_SECONDS before Xylem: its samples begin 4 s after Xylem started and
        # end in the first half of its 30 s load loop
        self.assertEqual(profiling.WINDOW_RECORD_DELAY_SECONDS - profiling.WINDOW_START_SECONDS, 4)
        self.assertLessEqual(profiling.WINDOW_RECORD_DELAY_SECONDS + profiling.WINDOW_RECORD_SECONDS,
                             profiling.WINDOW_START_SECONDS + load.WINDOW_SECONDS / 2)


class FakeProfile:
    def __init__(self, events, name):
        self.events, self.name = events, name
        events.append(("start", name))

    def stop(self):
        self.events.append(("stop", self.name))

    def report(self, start, end):
        self.events.append(("report", self.name, start, end))
        return dict(directory=f"profile/{self.name}")


class SweepTest(unittest.TestCase):
    def setUp(self):
        test_load.SweepTest.setUp(self)
        self.events = []
        self.ctx.case = dict(name="bench-4", profile_point="b:fixed")
        self.ctx.profile_window = lambda name: FakeProfile(self.events, name)
        self.ctx.config["measure"] = load.settings(2, dict(b=300.0))
        hook = test_load.Hook()
        hook.events = self.events
        self.ctx.load_hook = [hook]

    def sweep(self):
        with patch.object(load, "bounded", side_effect=lambda *a, **k: test_load.SweepTest.bounded(self, *a, **k)):
            return load.sweep(self.ctx, "bench", 9308, test_load.WORKLOADS)

    def test_one_more_window_of_the_fixed_point_with_perf_outside_the_points(self):
        self.assertEqual(self.sweep(), [])
        window = "b-poisson-32-fixed-profile"
        self.assertEqual([run[0] for run in self.runs[-2:]], [f"{window}-warmup", f"{window}-window"])
        self.assertEqual(self.runs[-1][3]["traffic_groups"][0]["traffic_policy"],
                         dict(type="poisson", rate=300.0, dispatch="group"))
        # the points and their summary are as without it
        self.assertEqual(len(self.results["points"]), 2 * (10 + 1))
        self.assertNotIn(window, [p["window"] for p in self.results["points"]])
        self.assertEqual(self.results["summary"][-1]["n"], 2)
        profile, = self.results["profiles"]
        self.assertEqual((profile["workload"], profile["point"], profile["window"]), ("b", "fixed", window))
        self.assertEqual(profile["perf"], dict(directory=f"profile/{window}"))
        self.assertEqual((profile["record"]["rate_source"], profile["record"]["offered_rate"]), ("fixed", 300.0))
        self.assertIn("stack", profile["record"])
        # a measure window of its own; perf starts after the hooks begin, stops before they end and
        # reports with the load loop's boundaries once the point stands
        self.assertEqual(self.windows[-1], (window, test_load.START / 1e6, test_load.END / 1e6))
        self.assertEqual(self.events[-5:], [("begin", window), ("start", window), ("stop", window),
                                            ("end", window, window),
                                            ("report", window, test_load.START / 1e6, test_load.END / 1e6)])

    def test_in_a_run_of_fixed_rate_points_alone_after_the_fixed_point_at_its_connections(self):
        self.ctx.config["measure"] = load.settings(2, dict(a=300.0, b=300.0), connections=8, points=load.FIXED)
        self.assertEqual(self.sweep(), [])
        windows = [run[0] for run in self.runs]
        self.assertTrue(windows[-1].startswith("b-poisson-") and windows[-1].endswith("-fixed-only-profile-window"),
                        windows)
        # the fixed-rate points alone, the profile point outside them
        self.assertEqual(len(self.results["points"]), 2 * 2)
        profile, = self.results["profiles"]
        fixed = [p for p in self.results["points"] if p["window"].startswith("b-poisson-")]
        self.assertEqual(profile["window"], windows[-1][:-len("-window")])
        self.assertEqual((profile["record"]["rate_source"], profile["record"]["offered_rate"]), ("fixed", 300.0))
        self.assertEqual({p["connections"] for p in fixed}, {profile["record"]["connections"]})

    def test_a_profile_point_without_its_fixed_rate_is_a_problem(self):
        self.ctx.config["measure"] = load.settings(1, dict(a=300.0))
        self.assertEqual(self.sweep(), ["the profile point b:fixed has no fixed open-loop rate"])
        self.ctx.case["profile_point"] = "a:fixed,c:closed-loop-8"
        self.assertEqual(self.sweep()[-1:], ["the profile point c:closed-loop-8's workload 'c' is not one the sweep "
                                             "has (workloads: a, b)"])

    def test_a_case_without_one_publishes_no_profile(self):
        del self.ctx.case["profile_point"]
        self.assertEqual(self.sweep(), [])
        self.assertNotIn("profiles", self.results)
        self.assertFalse([e for e in self.events if e[0] in ("start", "stop", "report")])

    def test_a_closed_loop_point_and_the_fixed_one_in_order(self):
        self.ctx.case["profile_point"] = "b:closed-loop-128,b:fixed"
        self.assertEqual(self.sweep(), [])
        closed, fixed = "b-closed-loop-128-profile", "b-poisson-32-fixed-profile"
        self.assertEqual([run[0] for run in self.runs[-4:]], [f"{closed}-warmup", f"{closed}-window",
                                                               f"{fixed}-warmup", f"{fixed}-window"])
        self.assertEqual(self.runs[-3][3]["traffic_groups"][0]["traffic_policy"], dict(type="closed-loop"))
        self.assertEqual(len(self.results["points"]), 2 * (10 + 1))
        self.assertEqual([(p["point"], p["window"]) for p in self.results["profiles"]],
                         [("closed-loop-128", closed), ("fixed", fixed)])
        record = self.results["profiles"][0]["record"]
        self.assertEqual((record["mode"], record["concurrency"], record["offered_rate"]), ("closed-loop", 128, None))
        self.assertEqual([e for e in self.events if e[0] in ("start", "stop")],
                         [("start", closed), ("stop", closed), ("start", fixed), ("stop", fixed)])

    def test_a_closed_loop_point_in_a_run_of_fixed_rate_points_alone(self):
        self.ctx.config["measure"] = load.settings(2, dict(a=300.0, b=300.0), connections=8, points=load.FIXED)
        self.ctx.case["profile_point"] = "b:fixed,b:closed-loop-128"
        self.assertEqual(self.sweep(), [])
        windows = [run[0] for run in self.runs]
        self.assertEqual(windows[-2:], ["b-closed-loop-128-profile-warmup", "b-closed-loop-128-profile-window"])
        self.assertEqual(len(self.results["points"]), 2 * 2)
        self.assertEqual([p["point"] for p in self.results["profiles"]], ["fixed", "closed-loop-128"])
        self.assertEqual(self.results["profiles"][1]["record"]["connections"], 128)


FAKE_PERF = """#!{python}
import os, signal, sys, time
from pathlib import Path
args = sys.argv[1:]
fixtures = Path({fixtures!r})
cache = None
if args[0] == "--buildid-dir":
    cache, args = Path(args[1]), args[2:]
vdso = cache is not None and (cache / ".build-id" / {vdso!r}[:2] / {vdso!r}[2:]).is_file()
def out(name):
    return Path(args[args.index("-o") + 1])
if args[0] == "record":
    Path({log!r}).joinpath(args[0]).write_text(" ".join(args))
    time.sleep(0.2)
    out("o").write_bytes(b"perf data " * 1000)
    sys.exit({record_status})
elif args[0] == "stat":
    Path({log!r}).joinpath(args[0]).write_text(" ".join(args))
    how, number = {stat_status!r}.split(":")
    def stop(*_):
        out("o").write_text((fixtures / "system-stat.csv").read_text())
        if how != "signal":
            sys.exit(int(number))
        # perf 6.12's sig_atexit: the signal's default action again, then the signal raised again
        signal.signal(int(number), signal.SIG_DFL)
        os.kill(os.getpid(), int(number))
    if how == "early":
        time.sleep(0.1)
        stop()
    signal.signal(signal.SIGINT, stop)
    while True:
        time.sleep(0.05)
elif args[0] == "report" and "--header-only" in args:
    sys.stdout.write((fixtures / "mtd-dwarf-header.txt").read_text())
elif args[0] == "report":
    sort = args[args.index("--sort") + 1]
    report = {report!r} if vdso or {report!r} != "ntcp-vdso-report.txt" else "ntcp-vdso-raw-report.txt"
    sys.stdout.write((fixtures / (report if sort == "dso,sym" else "mtd-dwarf-threads.txt")).read_text())
elif args[0] == "buildid-list":
    sys.stdout.write("                                         /nix/store/x-masstree-linux-0.0.1/bin/mtd\\n"
                     + {sampled!r} + " [vdso]\\n")
else:
    sys.exit(2)
"""
# The load loop around the header fixture's samples (CLOCK_REALTIME: 1794621999.373 to 1794622009.375).
LOOP = (1794621995.0, 1794622025.0)
# The guest kernel's vDSO (linux 6.12.58 of the test guest, from its vmlinux), its build-id, and where the
# fake /proc/self/maps maps it (two pages, as the kernel does).
GUEST_VDSO = FIXTURES / "guest-vdso.elf"
GUEST_VDSO_BUILD_ID = "7826e64db52ba6e74e8f023deb51d30691621ab5"
VDSO_START, VDSO_END = 0x7000, 0x9000


def fake_self(root, image=None, mappings=1):
    """The agent's /proc/self under `root`: its maps with `mappings` [vdso] lines and its mem holding the
    vDSO `image` (GUEST_VDSO's, page-padded) there."""
    image = GUEST_VDSO.read_bytes() if image is None else image
    self_dir = Path(root) / "proc/self"
    self_dir.mkdir(parents=True, exist_ok=True)
    (self_dir / "maps").write_text("00400000-00401000 r-xp 00000000 00:1f 42  /nix/store/x-python3/bin/python3\n"
                                   + f"{VDSO_START:08x}-{VDSO_END:08x} r-xp 00000000 00:00 0  [vdso]\n" * mappings)
    (self_dir / "mem").write_bytes(bytes(VDSO_START) + image.ljust(VDSO_END - VDSO_START, b"\0"))


def elf(path, sections):
    """A little-endian ELF64 file of section headers alone: the null section, `sections`, .shstrtab."""
    names = ["", *sections, ".shstrtab"]
    strings = b"".join(name.encode() + b"\0" for name in names)
    offsets = [sum(len(n) + 1 for n in names[:i]) for i in range(len(names))]
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", header, 0x28, 64 + len(strings))
    struct.pack_into("<HHH", header, 0x3a, 64, len(names), len(names) - 1)
    table = b"".join(struct.pack("<IIQQQQ", offset, 0, 0, 0, 64 if name == ".shstrtab" else 0,
                                 len(strings) if name == ".shstrtab" else 0) + bytes(24)
                     for name, offset in zip(names, offsets))
    Path(path).write_bytes(bytes(header) + strings + table)
    return path


class WindowProfileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = guest_root(self.tmp / "root")
        kernel = self.root / "proc/sys/kernel"
        kernel.mkdir(parents=True)
        (kernel / "perf_event_paranoid").write_text("2\n")
        (kernel / "kptr_restrict").write_text("1\n")
        (self.root / "proc/kallsyms").write_text("ffffffff81000000 T _stext\nffffffff81000040 T do_one_initcall\n")
        (self.tmp / "logs").mkdir()
        (self.tmp / "argv").mkdir()
        self.system = FakeGuest(self.root, self.tmp / "logs")
        self.addCleanup(self.system.cleanup, 30)
        # perf runs on the observer CPUs (the fake guest pins nothing)
        self.pins = []
        self.system.pinned = lambda cpus, argv: (self.pins.append(list(cpus)), list(argv))[1]
        self.binary = elf(self.tmp / "mtd", [".text", ".eh_frame", ".symtab", ".strtab"])
        fake_self(self.root)

    def profile(self, pmu=True, report="mtd-dwarf-report.txt", record_status=0, stat_status="signal:2",
                sampled=GUEST_VDSO_BUILD_ID, choose=None):
        if pmu:
            caps = self.root / profiling.PMU_DEVICE / "caps"
            caps.mkdir(parents=True)
            (caps / "pmu_name").write_text("skylake\n")
        perf = self.tmp / "perf"
        perf.write_text(FAKE_PERF.format(python=sys.executable, fixtures=str(FIXTURES), log=str(self.tmp / "argv"),
                                         report=report, record_status=record_status, stat_status=stat_status,
                                         vdso=GUEST_VDSO_BUILD_ID, sampled=sampled))
        perf.chmod(0o755)
        return profiling.WindowProfile(self.system, [16], [4, 5, 6, 7] if choose else [0, 1, 2, 3],
                                       None if choose else 0, self.tmp / "out/profile/w", self.tmp / "work", "mtd",
                                       self.binary, "profile/w", perf=str(perf), sleep=lambda s: None, choose=choose)

    def test_a_bounded_record_inside_the_load_loop_then_its_self_samples(self):
        profile = self.profile().start()
        time.sleep(0.3)
        profile.stop()
        record = profile.report(*LOOP)
        stat = (self.tmp / "argv/stat").read_text().split()
        self.assertEqual(stat[:9], ["stat", "-A", "-a", "-C", "0,1,2,3", "-e", "instructions,cycles", "-I", "1000"])
        self.assertEqual((self.tmp / "argv/record").read_text().split(), [
            "record", "-e", "cycles", "-F", "999", "-a", "-C", "0", "--call-graph", "dwarf,16384", "-m", "64M",
            "-k", "monotonic", "-N", "-D", "5000", "-o", str(self.tmp / "work/perf.data"), "--", "sleep", "15"])
        # perf record ends by itself, perf stat dies by the SIGINT it raises again
        self.assertEqual(record["exit_status"], dict(stat=-2, record=0))
        self.assertEqual((record["event"], record["event_fallback"], record["pmu"]),
                         ("cycles", False, dict(available=True, device="/" + profiling.PMU_DEVICE, name="skylake")))
        self.assertEqual((record["owner"], record["cpu"], record["directory"], record["binary"]),
                         (0, 0, "profile/w", str(self.binary)))
        self.assertEqual((record["call_graph"], record["record_seconds"], record["record_delay_seconds"]),
                         ("dwarf,16384", 10, 5))
        self.assertEqual((record["samples"]["first"], record["samples"]["last"]), (1794621999.373052, 1794622009.374573))
        self.assertEqual(record["checks"], dict(kernel_symbols=2, sections=[".eh_frame", ".symtab"]))
        self.assertEqual(record["resolution"]["unresolved_percent"], 0.05)
        self.assertEqual(self.pins, [[16], [16]])
        out = self.tmp / "out/profile/w"
        for name, file in profiling.WINDOW_FILES.items():
            self.assertTrue((out / file).stat().st_size, name)
        # the record and the kernel's symbols, gzipped for call graphs on demand; no perf script ran
        self.assertEqual(gzip.decompress((out / "perf.data.gz").read_bytes()), b"perf data " * 1000)
        self.assertIn(b"do_one_initcall", gzip.decompress((out / "kallsyms.gz").read_bytes()))
        self.assertFalse((self.tmp / "work/perf.data").exists())
        self.assertEqual(record["rerun"], profiling.RERUN.format(cache="buildid", head="78",
                                                                 tail=GUEST_VDSO_BUILD_ID[2:]))
        self.assertEqual((self.root / "proc/sys/kernel/kptr_restrict").read_text(), "1\n")

    def test_without_a_pmu_cpu_clock_is_sampled_as_a_fallback_and_nothing_counted(self):
        profile = self.profile(pmu=False, report="linux-mtd-report.txt").start()
        profile.stop()
        record = profile.report(*LOOP)
        self.assertFalse((self.tmp / "argv/stat").exists())
        self.assertEqual((self.tmp / "argv/record").read_text().split()[:3], ["record", "-e", "cpu-clock"])
        self.assertEqual((record["event"], record["event_fallback"], record["pmu"]["available"]),
                         ("cpu-clock", True, False))
        self.assertEqual(record["exit_status"], dict(record=0))
        self.assertEqual(sorted(record["files"]), sorted(set(profiling.WINDOW_FILES) - {"stat"}))
        self.assertEqual(self.pins, [[16]])
        self.assertFalse((self.tmp / "out/profile/w" / profiling.WINDOW_FILES["stat"]).exists())

    def test_samples_outside_the_load_loop_fail(self):
        for loop in ((1794622000.0, LOOP[1]), (LOOP[0], 1794622009.0)):
            profile = self.profile().start()
            time.sleep(0.3)
            profile.stop()
            with self.assertRaisesRegex(Exception, "not inside the load loop"):
                profile.report(*loop)
            shutil.rmtree(self.root / profiling.PMU_DEVICE)

    def test_a_record_that_fails_fails(self):
        profile = self.profile(record_status=1).start()
        time.sleep(0.3)
        with self.assertRaisesRegex(Exception, "perf record exited 1, not 0"):
            profile.stop()

    def test_perf_stat_stopped_by_our_sigint_as_a_shell_reports_it(self):
        profile = self.profile(stat_status="exit:130").start()
        time.sleep(0.3)
        profile.stop()
        self.assertEqual(profile.report(*LOOP)["exit_status"], dict(stat=130, record=0))

    def test_perf_stat_ended_otherwise_fails_and_keeps_what_perf_recorded(self):
        out = self.tmp / "out/profile/w"
        for status, message in (("exit:1", r"perf stat exited 1, not -2 or 130: "),
                                ("signal:15", r"perf stat exited -15, not -2 or 130: "),
                                ("early:130", r"perf stat exited 130 before the SIGINT that stops it: ")):
            profile = self.profile(stat_status=status).start()
            time.sleep(0.3)
            with self.assertRaisesRegex(Exception, message + r".*; kept perf.data.gz, kallsyms.gz$"):
                profile.stop()
            self.assertEqual(gzip.decompress((out / "perf.data.gz").read_bytes()), b"perf data " * 1000)
            self.assertIn(b"do_one_initcall", gzip.decompress((out / "kallsyms.gz").read_bytes()))
            self.assertFalse((self.tmp / "work/perf.data").exists())
            shutil.rmtree(self.tmp / "out")
            shutil.rmtree(self.root / profiling.PMU_DEVICE)

    def test_symbols_must_resolve(self):
        # the kernel's addresses hidden
        (self.root / "proc/kallsyms").write_text("0000000000000000 T _stext\n0000000000000000 T do_one_initcall\n")
        with self.assertRaisesRegex(Exception, "shows no kernel symbol's address"):
            self.profile().start()
        self.assertFalse((self.tmp / "argv/record").exists())
        (self.root / "proc/kallsyms").write_text("ffffffff81000000 T _stext\n")
        shutil.rmtree(self.root / profiling.PMU_DEVICE)
        # a stripped executable
        self.binary = elf(self.tmp / "mtd", [".text", ".eh_frame"])
        with self.assertRaisesRegex(Exception, "has no .symtab"):
            self.profile(pmu=False).start()
        self.binary = elf(self.tmp / "mtd", [".symtab"])
        # perf named no function for 1.72% of the samples (the kernel's, unreadable to it)
        profile = self.profile(pmu=False, report="python-user-report.txt").start()
        profile.stop()
        with self.assertRaisesRegex(Exception, r"perf report's samples are of 'cycles', not 'cpu-clock'"):
            profile.report(*LOOP)
        shutil.rmtree(self.tmp / "out")
        profile = self.profile(report="python-user-report.txt").start()
        time.sleep(0.3)
        profile.stop()
        with self.assertRaisesRegex(Exception, r"no function for 1.72% of the samples \(at most 1.0%\): "
                                               r"\{'\[kernel.kallsyms\]': 1.61, '\[vdso\]': 0.11\}"):
            profile.report(*LOOP)
        # what the case keeps to tell why
        self.assertTrue((self.tmp / "out/profile/w/perf.data.gz").exists())

    def test_the_vdso_resolves_from_the_agents_own_mapping(self):
        # ntcp's owner 0 calls clock_gettime through the vDSO: 8.48% of its cycles (mt-fb2a p2)
        profile = self.profile(report="ntcp-vdso-report.txt").start()
        cached = self.tmp / "work" / profiling.VDSO_CACHE / ".build-id" / "78" / GUEST_VDSO_BUILD_ID[2:]
        image = (self.root / "proc/self/mem").read_bytes()[VDSO_START:VDSO_END]
        self.assertEqual(cached.read_bytes(), image)
        time.sleep(0.3)
        profile.stop()
        record = profile.report(*LOOP)
        self.assertEqual(record["vdso"], dict(build_id=GUEST_VDSO_BUILD_ID, bytes=VDSO_END - VDSO_START,
                                              cache=profiling.VDSO_CACHE))
        self.assertEqual(record["resolution"]["unresolved_percent"], 0.0)
        table = perf_report.parse_report((self.tmp / "out/profile/w/perf-report.txt").read_text())
        self.assertIn(dict(percent=8.49, samples=849, dso="[vdso]", kernel=False, symbol="__vdso_clock_gettime"),
                      table["rows"])
        # the vDSO goes with the record, and the command for call graphs on demand puts it in a cache
        self.assertEqual((self.tmp / "out/profile/w/vdso.so").read_bytes(), image)
        self.assertEqual(record["files"]["vdso"], "vdso.so")
        self.assertIn(f"cp vdso.so buildid/.build-id/78/{GUEST_VDSO_BUILD_ID[2:]} && perf --buildid-dir buildid "
                      "report -i perf.data", record["rerun"])

    def test_without_the_vdso_in_the_cache_its_samples_stay_unresolved(self):
        profile = self.profile(report="ntcp-vdso-report.txt").start()
        shutil.rmtree(self.tmp / "work" / profiling.VDSO_CACHE)
        time.sleep(0.3)
        profile.stop()
        with self.assertRaisesRegex(Exception, r"no function for 8.48% of the samples \(at most 1.0%\): "
                                               r"\{'\[vdso\]': 8.48\}"):
            profile.report(*LOOP)

    def test_a_sampled_vdso_of_another_build_id_fails(self):
        other = "23c8b6fbf59b07e5fa17d3baa451e8887ee4d106"
        profile = self.profile(report="ntcp-vdso-report.txt", sampled=other).start()
        time.sleep(0.3)
        profile.stop()
        with self.assertRaisesRegex(Exception, f"perf sampled a vDSO of build-id {other}, the agent's is "
                                               f"{GUEST_VDSO_BUILD_ID}: perf could not name its functions"):
            profile.report(*LOOP)

    def test_the_agents_vdso(self):
        self.assertEqual(profiling.elf_build_id(GUEST_VDSO.read_bytes()), GUEST_VDSO_BUILD_ID)
        image, build_id = profiling.own_vdso(self.root / "proc/self")
        self.assertEqual((len(image), build_id), (VDSO_END - VDSO_START, GUEST_VDSO_BUILD_ID))
        for mappings in (0, 2):
            fake_self(self.root, mappings=mappings)
            with self.assertRaisesRegex(Exception, f"names {mappings} \\[vdso\\] mappings, not one"):
                profiling.own_vdso(self.root / "proc/self")
        fake_self(self.root, image=b"#!/bin/sh\n")
        with self.assertRaisesRegex(Exception, "not a little-endian ELF64 image"):
            profiling.own_vdso(self.root / "proc/self")
        # the ELF header alone: no program header, no note
        fake_self(self.root, image=GUEST_VDSO.read_bytes()[:0x38] + bytes(2) + GUEST_VDSO.read_bytes()[0x3a:0x40])
        with self.assertRaisesRegex(Exception, "has no GNU build-id note"):
            profiling.own_vdso(self.root / "proc/self")
        fake_self(self.root)
        # a profile without it never starts perf
        (self.root / "proc/self/maps").write_text("")
        with self.assertRaisesRegex(Exception, "names 0 \\[vdso\\] mappings"):
            self.profile().start()
        self.assertFalse((self.tmp / "argv/record").exists())

    def test_a_chosen_owner_is_reported_from_a_record_of_every_owner(self):
        asked = []
        profile = self.profile(choose=lambda: (asked.append(1), (2, dict(by="test")))[1]).start()
        time.sleep(0.3)
        profile.stop()
        with patch.object(self.system, "run", wraps=self.system.run) as run:
            record = profile.report(*LOOP)
        self.assertEqual((self.tmp / "argv/record").read_text().split()[5:8], ["-a", "-C", "4,5,6,7"])
        reports = [argv for (argv, name, *_), _ in run.call_args_list if name in ("perf-report", "perf-threads")]
        self.assertEqual([argv[argv.index("--cpu") + 1] for argv in reports], ["6", "6"])
        self.assertEqual((record["owner"], record["cpu"], record["choice"]["by"], len(asked)), (2, 6, "test", 1))
        self.assertLess(record["choice"]["seconds"], 1)
        self.assertEqual(record["exit_status"], dict(stat=-2, record=0))
        # a given owner's reports are of its record alone
        shutil.rmtree(self.root / profiling.PMU_DEVICE)
        profile = self.profile().start()
        profile.stop()
        with patch.object(self.system, "run", wraps=self.system.run) as run:
            profile.report(*LOOP)
        self.assertFalse(any("--cpu" in argv for (argv, *_), _ in run.call_args_list))

    def test_a_failed_choice_fails_the_profile(self):
        def fails():
            raise ValueError("no poll group holds an I/O queue pair")
        for choose, message in ((fails, "ValueError: no poll group holds an I/O queue pair"),
                                (lambda: (4, {}), "the chosen owner 4 is none of 4 owners")):
            profile = self.profile(choose=choose).start()
            time.sleep(0.3)
            with self.assertRaisesRegex(Exception, "^choosing the owner failed: .*" + message):
                profile.stop()
            shutil.rmtree(self.root / profiling.PMU_DEVICE)
        with self.assertRaisesRegex(Exception, "owner 0 given beside a choice"):
            profiling.WindowProfile(self.system, [16], [0], 0, self.tmp, self.tmp, "mtd", self.binary, "p",
                                    choose=lambda: (0, {}))

    def test_the_observer_must_not_be_an_owner(self):
        with self.assertRaisesRegex(Exception, "are owners' CPUs"):
            profiling.WindowProfile(self.system, [0], [0, 1], 0, self.tmp, self.tmp, "mtd", self.binary, "p")

    def test_elf_sections(self):
        self.assertEqual(profiling.elf_sections(elf(self.tmp / "e", [".symtab", ".text"])),
                         {"", ".symtab", ".text", ".shstrtab"})
        (self.tmp / "s").write_text("#!/bin/sh\n")
        with self.assertRaisesRegex(Exception, "not a little-endian ELF64 file"):
            profiling.elf_sections(self.tmp / "s")


class CaseTest(unittest.TestCase):
    def test_the_profiled_owner_is_owner_0(self):
        self.assertEqual(guest_case.PROFILE_OWNER, 0)
        # unless a plugin chooses it
        self.assertIsNone(Context(None).profile_owner)
        self.assertEqual(set(stacks.PINNED_OWNERS), {"ix", "ntcp"})


if __name__ == "__main__":
    unittest.main()
