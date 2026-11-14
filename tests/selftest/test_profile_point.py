"""--profile-point: its parsing (harness/measure.py), the plan's refusals and labels (harness/plan.py), the
guest's virtual PMU (harness/vm.py), its budget (load.seconds, plugin.PROFILE_WINDOW_SECONDS) and the
load sweep's extra window with perf (load.Sweep, a fake Context.profile_window); the guest's
WindowProfile against a fake perf that behaves as perf 6.12 does (runs until SIGINT, then exits 130)."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from selftest import test_load
from selftest.support import FakeGuest, guest_root, spec

from harness import load, measure, plan as planning
from harness.plugin import PROFILE_WINDOW_SECONDS, Budget, HostPlugin, Variant
from harness.process import Failure
from harness.vm import VmSpec, qemu_argv
import case as guest_case
import profiling
import stacks

TOOLS = os.environ.get("STACKBENCH_PROFILE_TOOLS")
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "perf"


class SettingsTest(unittest.TestCase):
    def settings(self, profile, rates="get95=10000"):
        return measure.settings(True, "W1", None, None, stacks.GUEST_CPUS, open_loop_rps=rates, profile=profile)

    def test_a_fixed_point_of_a_workload_with_a_rate(self):
        self.assertEqual(self.settings("get95:fixed")["profile_point"], dict(workload="get95", point="fixed"))
        self.assertNotIn("profile_point", self.settings(None))

    def test_refusals(self):
        for profile, message in (("get95", "is not WORKLOAD:POINT"), (":fixed", "is not WORKLOAD:POINT"),
                                 ("get95:closed-loop-8", "POINT is one of fixed"),
                                 ("get50:fixed", "needs --measure-open-loop-rps get50=RPS")):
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
    POINT = dict(workload="get95", point="fixed")

    def cases(self, backends, plugin=Plugin(), point=POINT, **changes):
        variants = planning.select(plugin, False, [backends])
        options = dict(measure=True, open_loop_rps=dict(get95=10000.0), profile_point=point) | changes
        return planning.make_cases(plugin, variants, [4], **options)

    def test_every_measured_case_runs_it(self):
        cases = self.cases("ntcp,ix")
        self.assertEqual([(c.name, c.profile_point) for c in cases], [("ntcp-4", "get95:fixed"), ("ix-4", "get95:fixed")])
        self.assertEqual([c.profile_point for c in self.cases("ntcp,ix", point=None)], [None, None])
        requests, per_case = planning.root_requests(Plugin(), cases, "6_12")
        self.assertIn(f"framework.{planning.PROFILE_TOOLS}", per_case["ix-4"])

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
        sources = dict(stackbench=dict(commit="0" * 40, dirty=False), ntcp=dict(rev="1" * 40))
        plan = planning.plan_json(Plugin(), "6.12.58", [4], cases, entries, per_case, "release", sources, settings)
        self.assertEqual(plan["measure"]["profile_point"], self.POINT)
        self.assertEqual([c["profile_point"] for c in plan["cases"]], ["get95:fixed", "get95:fixed"])
        timeouts = [planning.timeouts(c, Plugin().budget(c), 60) for c in cases]
        text = planning.time_plan(plan, timeouts, 1000, 60, 60)
        self.assertIn("PROFILE POINT get95:fixed", text)
        self.assertIn("nmi_watchdog=0", text)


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
        # in a run of fixed-rate points alone too
        alone = load.seconds(2, fixed=2, points=load.FIXED, profile=True) - load.seconds(2, fixed=2, points=load.FIXED)
        self.assertEqual(alone, extra)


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
        profile = self.results["profile"]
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
        profile = self.results["profile"]
        fixed = [p for p in self.results["points"] if p["window"].startswith("b-poisson-")]
        self.assertEqual(profile["window"], windows[-1][:-len("-window")])
        self.assertEqual((profile["record"]["rate_source"], profile["record"]["offered_rate"]), ("fixed", 300.0))
        self.assertEqual({p["connections"] for p in fixed}, {profile["record"]["connections"]})

    def test_a_profile_point_without_its_fixed_rate_is_a_problem(self):
        self.ctx.config["measure"] = load.settings(1, dict(a=300.0))
        self.assertEqual(self.sweep(), ["the profile point b:fixed has no fixed open-loop rate"])
        self.ctx.case["profile_point"] = "c:fixed"
        self.assertEqual(self.sweep()[-1:], ["the profile point's workload 'c' is not one the sweep has "
                                             "(workloads: a, b)"])

    def test_a_case_without_one_publishes_no_profile(self):
        del self.ctx.case["profile_point"]
        self.assertEqual(self.sweep(), [])
        self.assertNotIn("profile", self.results)
        self.assertFalse([e for e in self.events if e[0] in ("start", "stop", "report")])


FAKE_PERF = """#!{python}
import signal, sys, time
from pathlib import Path
args = sys.argv[1:]
fixtures = Path({fixtures!r})
def out(name):
    return Path(args[args.index("-o") + 1])
if args[0] in ("record", "stat"):
    Path({log!r}).joinpath(args[0]).write_text(" ".join(args))
    def stop(*_):
        if args[0] == "record":
            out("o").write_text("perf data")
        else:
            out("o").write_text((fixtures / "system-stat.csv").read_text())
        sys.exit(128 + signal.SIGINT)
    signal.signal(signal.SIGINT, stop)
    while True:
        time.sleep(0.05)
elif args[0] == "report" and "--header-only" in args:
    sys.stdout.write("# time of first sample : {first}\\n# time of last sample : {last}\\n")
elif args[0] == "report":
    sort = args[args.index("--sort") + 1]
    sys.stdout.write((fixtures / ("system-report.txt" if sort == "dso,sym" else "system-threads.txt")).read_text())
elif args[0] == "script":
    sys.stdout.write("mtd 7/7 1000.000001: cpu-clock: \\n\\t    1 ntcp_dpdk_receive (/x/mtd)\\n\\t    2 main (/x/mtd)\\n\\n")
else:
    sys.exit(2)
"""


@unittest.skipUnless(TOOLS, "needs STACKBENCH_PROFILE_TOOLS (tests.profileTools, set by tests.selftest)")
class WindowProfileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = guest_root(self.tmp / "root")
        kernel = self.root / "proc/sys/kernel"
        kernel.mkdir(parents=True)
        (kernel / "perf_event_paranoid").write_text("2\n")
        (kernel / "kptr_restrict").write_text("1\n")
        (self.tmp / "logs").mkdir()
        (self.tmp / "argv").mkdir()
        self.system = FakeGuest(self.root, self.tmp / "logs")
        self.addCleanup(self.system.cleanup, 30)
        # perf runs on the observer CPUs (the fake guest pins nothing)
        self.pins = []
        self.system.pinned = lambda cpus, argv: (self.pins.append(list(cpus)), list(argv))[1]

    def profile(self, first=1000.0, last=1003.5, pmu=True):
        if pmu:
            caps = self.root / profiling.PMU_DEVICE / "caps"
            caps.mkdir(parents=True)
            (caps / "pmu_name").write_text("skylake\n")
        perf = self.tmp / "perf"
        perf.write_text(FAKE_PERF.format(python=sys.executable, fixtures=str(FIXTURES), log=str(self.tmp / "argv"),
                                         first=first, last=last))
        perf.chmod(0o755)
        return profiling.WindowProfile(self.system, TOOLS, [16], [0, 1, 2, 3], 0, self.tmp / "out/profile/w",
                                       self.tmp / "work", "mtd", "profile/w", perf=str(perf), sleep=lambda s: None)

    def test_perf_until_sigint_then_the_reports_of_the_load_loop(self):
        profile = self.profile().start()
        time.sleep(0.5)
        profile.stop()
        record = profile.report(1000.5, 1003.2)
        stat = (self.tmp / "argv/stat").read_text().split()
        self.assertEqual(stat[:9], ["stat", "-A", "-a", "-C", "0,1,2,3", "-e", "instructions,cycles", "-I", "1000"])
        recorded = (self.tmp / "argv/record").read_text().split()
        self.assertEqual(recorded[:16], ["record", "-e", "cycles", "-F", "499", "-a", "-C", "0", "--call-graph",
                                         "dwarf", "-m", "64M", "-k", "realtime", "-o", str(self.tmp / "work/perf.data")])
        self.assertEqual(record["exit_status"], dict(stat=130, record=130))
        self.assertEqual((record["event"], record["event_fallback"], record["pmu"]),
                         ("cycles", False, dict(available=True, device="/" + profiling.PMU_DEVICE, name="skylake")))
        self.assertEqual((record["owner"], record["cpu"], record["directory"]), (0, 0, "profile/w"))
        self.assertEqual(record["samples"], dict(first=1000.0, last=1003.5))
        self.assertEqual(self.pins, [[16], [16]])
        for name in profiling.WINDOW_FILES:
            self.assertTrue((self.tmp / "out/profile/w" / profiling.WINDOW_FILES[name]).stat().st_size, name)
        self.assertEqual((self.root / "proc/sys/kernel/kptr_restrict").read_text(), "1\n")

    def test_without_a_pmu_cpu_clock_is_sampled_as_a_fallback_and_nothing_counted(self):
        profile = self.profile(pmu=False).start()
        time.sleep(0.5)
        profile.stop()
        record = profile.report(1000.5, 1003.2)
        self.assertFalse((self.tmp / "argv/stat").exists())
        self.assertEqual((self.tmp / "argv/record").read_text().split()[:3], ["record", "-e", "cpu-clock"])
        self.assertEqual((record["event"], record["event_fallback"], record["pmu"]["available"]),
                         ("cpu-clock", True, False))
        self.assertEqual(record["exit_status"], dict(record=130))
        self.assertEqual(sorted(record["files"]), sorted(set(profiling.WINDOW_FILES) - {"stat"}))
        self.assertEqual(self.pins, [[16]])
        self.assertFalse((self.tmp / "out/profile/w" / profiling.WINDOW_FILES["stat"]).exists())

    def test_samples_that_miss_the_loop_fail(self):
        profile = self.profile(first=1001.0).start()
        time.sleep(0.5)
        profile.stop()
        with self.assertRaisesRegex(Exception, "not all of the load loop"):
            profile.report(1000.5, 1003.2)

    def test_the_observer_must_not_be_an_owner(self):
        with self.assertRaisesRegex(Exception, "are owners' CPUs"):
            profiling.WindowProfile(self.system, TOOLS, [0], [0, 1], 0, self.tmp, self.tmp, "mtd", "p")


class CaseTest(unittest.TestCase):
    def test_the_profiled_owner_is_owner_0(self):
        self.assertEqual(guest_case.PROFILE_OWNER, 0)
        self.assertEqual(set(stacks.PINNED_OWNERS), {"ix", "ntcp"})


if __name__ == "__main__":
    unittest.main()
