"""The Xylem load layer: profiles, the reading and judging of Xylem's JSON (verdict, validity,
thresholds, requests), and whole sweeps against a fake Xylem: points and windows, the open-loop
rate, the interim open-loop policy (late sends), accumulated problems and the stack's hook."""
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from selftest import profile_toml

from harness import load, plugin

WORKLOADS = (load.Workload("a", "http", dict(method="GET", path="/a?x=1"), dict(query="a")),
             load.Workload("b", "http", dict(method="GET", path="/b"), dict(query="b")))
START, END = 1700000000123456, 1700000030123456
LATE = dict(check="late_sends", group="g", observed=0.05, limit=0.01, ok=False,
            reason="5 of 100 sends lagged their intended time by more than 100 us")
UNSENT = dict(check="unsent", group="g", observed=0.5, limit=0.001, ok=False, reason="half never went out")


def result(throughput=100.0, verdict="pass", validity=(), thresholds=(), **requests):
    counts = dict(sent=10, completed=10, errors=0, timed_out=0, failed=0, late_sends=0, unsent=0)
    counts.update(requests)
    return {"experiment": dict(actual_load_loop_start_unix_us=START, actual_load_loop_end_unix_us=END),
            "verdict": verdict, "validity": list(validity), "thresholds": list(thresholds),
            "global": dict(throughput_rps=throughput, latency=dict(p50_us=1, p99_us=2, p999_us=3),
                           requests=counts)}


def late(**changes):
    return dict(result(verdict="invalid_run", validity=[dict(UNSENT, ok=True, observed=0.0), LATE]), **changes)


class ProfileTest(unittest.TestCase):
    def test_rejects_invalid_profiles(self):
        for text in ('[experiment]\nname = "unterminated\n', '[experiment]\nseed = 01\n',
                     '[experiment]\nseed = 1\nseed = 2\n', '[experiment]\n[experiment]\n',
                     '[traffic_groups.protocol_config]\nmethod = "GET"\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                profile_toml.loads(text)

    def test_the_harness_owns_all_but_the_protocol(self):
        text = load.profile("bench", "198.18.0.1:80", WORKLOADS[0], [3, 5], 4, "poisson", 450, 30, "/w/o.json")
        profile = profile_toml.loads(text)
        self.assertEqual(profile["experiment"], dict(name="bench", seed=1, duration="30s"))
        group = profile["traffic_groups"][0]
        self.assertEqual({k: v for k, v in group.items() if not isinstance(v, dict)},
                         dict(name="bench", protocol="http", target="198.18.0.1:80", transport="tcp", threads=[3, 5],
                              connections_per_thread=4, max_pending_per_connection=1))
        self.assertEqual(group["protocol_config"], dict(method="GET", path="/a?x=1"))
        self.assertEqual(group["sampling_policy"], dict(type="unlimited"))
        self.assertEqual(group["traffic_policy"], dict(type="poisson", rate=450.0))
        self.assertEqual(profile["output"], dict(format="json", file="/w/o.json"))
        closed = profile_toml.loads(load.profile("bench", "t:1", WORKLOADS[0], [3], 1, "closed-loop", None, 10, "o"))
        self.assertEqual(closed["traffic_groups"][0]["traffic_policy"], {"type": "closed-loop"})

    def test_values(self):
        self.assertEqual([load.toml(v) for v in (True, 3, 2.5, 'a"\n', [1, "x"])],
                         ["true", "3", "2.5", '"a\\"\\n"', '[1, "x"]'])
        for bad in (float("nan"), float("inf"), None, {}):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                load.toml(bad)
        with self.assertRaisesRegex(ValueError, "bare TOML keys"):
            load.profile("b", "t:1", load.Workload("w", "http", {"a b": 1}), [1], 1, "closed-loop", None, 1, "o")

    def test_load_threads(self):
        self.assertEqual(load.load_threads([3, 4, 5, 6, 7], 1), [3])
        self.assertEqual(load.load_threads([3, 4, 5, 6, 7], 128), [3, 4, 5, 6])
        with self.assertRaisesRegex(ValueError, "peer CPUs"):
            load.load_threads([3, 4], 8)
        with self.assertRaisesRegex(ValueError, "divide"):
            load.load_threads([3, 4, 5, 6], 6)

    def test_budget(self):
        self.assertEqual(load.seconds(2), 2 * 5 * (10 + 30 + 2 * 20))
        self.assertEqual(load.settings(), dict(warmup=10, window=30))


class JudgeTest(unittest.TestCase):
    def test_summary(self):
        run = load.summary(late())
        self.assertEqual((run["verdict"], run["throughput_rps"], run["p999_us"], run["requests"]["sent"]),
                         ("invalid_run", 100.0, 3, 10))
        self.assertEqual(load.loop(result()), (START / 1e6, END / 1e6))

    def test_invalid_results(self):
        changes = (("no verdict", lambda r: r.pop("verdict")),
                   ("unknown verdict", lambda r: r.update(verdict="fine")),
                   ("no validity", lambda r: r.pop("validity")),
                   ("no thresholds", lambda r: r.pop("thresholds")),
                   ("validity not a list", lambda r: r.update(validity={})),
                   ("check without ok", lambda r: r.update(validity=[dict(check="unsent")])),
                   ("check without name", lambda r: r.update(validity=[dict(ok=True)])),
                   ("pass with a failed check", lambda r: r.update(validity=[LATE])),
                   ("invalid without a failed check", lambda r: r.update(verdict="invalid_run")),
                   ("failed threshold, pass", lambda r: r.update(thresholds=[dict(metric="m", expression="e",
                                                                                   ok=False)])),
                   ("boolean count", lambda r: r["global"]["requests"].update(failed=False)),
                   ("missing latency", lambda r: r["global"].pop("latency")))
        for description, change in changes:
            with self.subTest(change=description):
                value = result()
                change(value)
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    load.summary(value)

    def test_issues(self):
        self.assertEqual(load.issues(0, load.summary(result())), [])
        found = load.issues(3, load.summary(late()))
        self.assertEqual([kind for kind, _ in found], ["late_sends"])
        self.assertIn("late_sends{group=g}: 5 of 100 sends", found[0][1])
        self.assertTrue(load.open_loop_tolerates("poisson", found))
        self.assertFalse(load.open_loop_tolerates("closed-loop", found))
        # the exit status must be the verdict's
        found = load.issues(0, load.summary(late()))
        self.assertEqual([kind for kind, _ in found], ["exit", "late_sends"])
        self.assertFalse(load.open_loop_tolerates("poisson", found))
        found = load.issues(3, load.summary(late(validity=[UNSENT, LATE])))
        self.assertEqual([kind for kind, _ in found], ["validity", "late_sends"])
        self.assertFalse(load.open_loop_tolerates("poisson", found))
        value = late()
        value["global"]["requests"]["timed_out"] = 1
        self.assertFalse(load.open_loop_tolerates("poisson", load.issues(3, load.summary(value))))
        found = load.issues(2, load.summary(result(verdict="thresholds_failed", thresholds=[
            dict(metric="latency", group=None, expression="p99 < 1ms", field="latency.p99_us", observed=5000.0,
                 ok=False)])))
        self.assertEqual(found, [("threshold", "threshold failed: latency: p99 < 1ms (observed 5000.0)")])
        found = load.issues(0, load.summary(result(throughput=0, completed=0)))
        self.assertEqual([kind for kind, _ in found], ["requests", "throughput"])
        self.assertEqual(load.describe([("exit", "xylem exited with status 1"), ("throughput", "zero throughput")],
                                       "log"), "xylem exited with status 1: log; zero throughput")


class Hook(load.StackHook):
    def __init__(self, problems=None):
        self.events, self.problems = [], problems or {}

    def begin(self, ctx, window):
        self.events.append(("begin", window))
        return window

    def end(self, ctx, window, state):
        self.events.append(("end", window, state))
        return dict(owners=[dict(accepted=1)]), list(self.problems.get(window, ()))


class SweepTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.runs, self.windows, self.results = [], [], {}
        self.outcomes = {}
        self.ctx = SimpleNamespace(work=self.tmp, paths=dict(roots=dict(load=str(self.tmp / "load"))),
                                   cpus=dict(peer=[11, 17, 23, 29]), server_address="198.18.0.9",
                                   config=dict(measure=load.settings()), load_hook=None,
                                   client_argv=lambda argv, cpus=None: ["ns", *map(str, cpus), *argv],
                                   record_measure_window=lambda *window: self.windows.append(window),
                                   measure_results=lambda **fields: self.results.update(
                                       json.loads(json.dumps(fields))))

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        """Xylem's run of `name` (<window>-<phase>): outcomes[name] is (exit status, result or None)
        or an exception; by default a clean run, its throughput by concurrency."""
        profile = profile_toml.loads(Path(argv[argv.index("-P") + 1]).read_text())
        self.runs.append((name, argv, seconds, profile))
        group = profile["traffic_groups"][0]
        outcome = self.outcomes.get(name)
        if isinstance(outcome, BaseException):
            raise outcome
        concurrency = len(group["threads"]) * group["connections_per_thread"]
        code, value = outcome or (0, result(throughput={1: 100.0, 8: 900.0, 32: 400.0, 128: 200.0}[concurrency]))
        if value is not None:
            Path(profile["output"]["file"]).write_text(json.dumps(value))
        return code, f"log of {name}"

    def sweep(self):
        with patch.object(load, "bounded", side_effect=self.bounded):
            return load.sweep(self.ctx, "bench", 9308, WORKLOADS)

    def test_clean_sweep(self):
        self.assertEqual(self.sweep(), [])
        self.assertEqual([run[0] for run in self.runs],
                         [f"{w}-{p}-{c}-{phase}" for w in "ab" for p, c in load.SWEEP for phase in ("warmup", "window")])
        points = self.results["points"]
        self.assertEqual((len(points), self.results["warnings"], self.results["problems"]), (10, [], []))
        self.assertEqual(self.windows, [(p["window"], START / 1e6, END / 1e6) for p in points])
        for point in points:
            self.assertEqual((point["valid"], point["exit_status"], point["verdict"], point["validity"],
                              point["thresholds"], point["requests"]["sent"]), (True, 0, "pass", [], [], 10))
            self.assertNotIn("stack", point)
        self.assertEqual([(p["query"], p["mode"], p["concurrency"], p["offered_rate"]) for p in points[:5]],
                         [("a", "closed-loop", 1, None), ("a", "closed-loop", 8, None), ("a", "closed-loop", 32, None),
                          ("a", "closed-loop", 128, None), ("a", "poisson", 32, 450.0)])
        for name, argv, seconds, profile in self.runs:
            group = profile["traffic_groups"][0]
            self.assertEqual(argv[:len(group["threads"]) + 2],
                             ["ns", *map(str, group["threads"]), str(self.tmp / "load/bin/xylem")])
            self.assertEqual((group["target"], group["name"]), ("198.18.0.9:9308", "bench"))
            self.assertEqual(seconds, (10 if name.endswith("warmup") else 30) + load.GRACE_SECONDS)
            self.assertEqual(group["threads"], [11] if "-1-" in name else [11, 17, 23, 29])
        self.assertEqual(self.runs[-1][3]["traffic_groups"][0]["traffic_policy"], dict(type="poisson", rate=450.0))

    def test_a_failed_closed_loop_point_is_kept_and_stops_the_sweep(self):
        self.outcomes["a-closed-loop-8-window"] = (0, result(timed_out=1))
        problems = self.sweep()
        self.assertEqual(problems, ["a-closed-loop-8 window: errors 0, timed_out 1, failed 0, completed 10"])
        points = self.results["points"]
        self.assertEqual([(p["window"], p["valid"]) for p in points], [("a-closed-loop-1", True),
                                                                       ("a-closed-loop-8", False)])
        self.assertEqual((points[-1]["exit_status"], points[-1]["verdict"], points[-1]["requests"]["timed_out"]),
                         (0, "pass", 1))
        self.assertEqual(self.runs[-1][0], "a-closed-loop-8-window")
        self.assertEqual(self.results["problems"], problems)

    def test_an_exit_status_other_than_the_verdicts_fails_the_point(self):
        self.outcomes["a-closed-loop-1-window"] = (3, result())
        problems = self.sweep()
        self.assertEqual(problems, ["a-closed-loop-1 window: xylem exited with status 3: log of a-closed-loop-1-window"])
        self.assertEqual([(p["valid"], p["exit_status"]) for p in self.results["points"]], [(False, 3)])

    def test_late_sends_of_a_measured_open_loop_fail_the_point_and_the_sweep_goes_on(self):
        self.outcomes["a-poisson-32-window"] = (3, late())
        problems = self.sweep()
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith("a-poisson-32 window: invalid run: late_sends{group=g}: 5 of 100"))
        points = self.results["points"]
        self.assertEqual(len(points), 10)
        point = points[4]
        self.assertEqual((point["window"], point["valid"], point["exit_status"], point["verdict"]),
                         ("a-poisson-32", False, 3, "invalid_run"))
        self.assertEqual(point["validity"], late()["validity"])
        self.assertTrue(all(p["valid"] for p in points[:4] + points[5:]))
        self.assertEqual(len(self.windows), 10)

    def test_later_failures_join_earlier_problems(self):
        self.outcomes["a-poisson-32-window"] = (3, late())
        for failure in ((0, result(failed=2)), (1, None), OSError("cannot launch xylem")):
            with self.subTest(failure=failure):
                self.runs.clear()
                self.results.clear()
                self.outcomes["b-closed-loop-8-window"] = failure
                problems = self.sweep()
                self.assertEqual(len(problems), 2)
                self.assertTrue(problems[0].startswith("a-poisson-32 window: invalid run: late_sends"))
                self.assertTrue(problems[1].startswith("b-closed-loop-8 window: "), problems[1])
                self.assertEqual(self.results["problems"], problems)
                self.assertEqual(self.runs[-1][0], "b-closed-loop-8-window")
                kept = [(p["window"], p["valid"]) for p in self.results["points"]]
                self.assertIn(("a-poisson-32", False), kept)
                measured = isinstance(failure, tuple) and failure[1] is not None
                self.assertEqual(kept[-1], ("b-closed-loop-8", False) if measured else ("b-closed-loop-1", True))
        self.assertIn("OSError: cannot launch xylem", problems[1])

    def test_late_sends_of_an_open_loop_warmup_are_a_warning(self):
        self.outcomes["a-poisson-32-warmup"] = (3, late())
        self.assertEqual(self.sweep(), [])
        self.assertEqual(len(self.results["points"]), 10)
        warning, = self.results["warnings"]
        self.assertEqual((warning["window"], warning["phase"], warning["exit_status"], warning["verdict"]),
                         ("a-poisson-32", "warmup", 3, "invalid_run"))
        self.assertEqual(warning["validity"], late()["validity"])
        self.assertIn("late_sends{group=g}", warning["problem"])

    def test_other_open_loop_warmup_failures_stop_the_sweep(self):
        value = late()
        value["validity"][0] = UNSENT
        for outcome in ((3, value), (0, late()), (1, None)):
            with self.subTest(outcome=outcome):
                self.runs.clear()
                self.results.clear()
                self.outcomes["a-poisson-32-warmup"] = outcome
                problems = self.sweep()
                self.assertEqual(len(problems), 1)
                self.assertTrue(problems[0].startswith("a-poisson-32 warmup: "))
                self.assertEqual(len(self.results["points"]), 4)
                self.assertEqual(self.runs[-1][0], "a-poisson-32-warmup")

    def test_unreadable_results_record_no_point(self):
        for name, outcome, diagnostic, windows in (
                ("a-closed-loop-1-window", (0, None), "invalid xylem output", 0),
                ("a-closed-loop-1-window", (2, None), "xylem exited with status 2: log of", 0),
                ("a-closed-loop-1-window", (0, dict(result(), verdict="invalid_run")), "contradicts", 1),
                ("a-closed-loop-1-warmup", (0, dict(result(), validity=None)), "invalid validity", 0)):
            with self.subTest(name=name, outcome=outcome):
                self.windows.clear()
                self.outcomes = {name: outcome}
                problems = self.sweep()
                self.assertEqual(len(problems), 1)
                self.assertIn(diagnostic, problems[0])
                self.assertEqual(self.results["points"], [])
                self.assertEqual(len(self.windows), windows)

    def test_too_few_peer_cpus(self):
        self.ctx.cpus["peer"] = [11]
        problems = self.sweep()
        self.assertEqual(problems, ["a-closed-loop-8 warmup: ValueError: 4 load threads need 4 peer CPUs, "
                                    "the stack has 1"])
        self.assertEqual(len(self.results["points"]), 1)

    def test_stack_hook(self):
        self.ctx.load_hook = Hook()
        self.assertEqual(self.sweep(), [])
        windows = [p["window"] for p in self.results["points"]]
        self.assertEqual(self.ctx.load_hook.events,
                         [event for w in windows for event in (("begin", w), ("end", w, w))])
        self.assertTrue(all(p["stack"] == dict(owners=[dict(accepted=1)]) for p in self.results["points"]))
        # its problems fail the point, join the case's and stop the sweep
        self.ctx.load_hook = Hook({"a-closed-loop-8": ["owner 1 accepted no connection"]})
        self.assertEqual(self.sweep(), ["a-closed-loop-8: owner 1 accepted no connection"])
        self.assertEqual([p["valid"] for p in self.results["points"]], [True, False])
        # beside the open loop's
        self.outcomes["a-poisson-32-window"] = (3, late())
        self.ctx.load_hook = Hook({"a-poisson-32": ["owner 0 dropped"]})
        problems = self.sweep()
        self.assertEqual(problems[0], "a-poisson-32: owner 0 dropped")
        self.assertTrue(problems[1].startswith("a-poisson-32 window: invalid run: late_sends"))
        self.assertEqual(len(self.results["points"]), 10)

    def test_a_failing_hook_stops_the_sweep(self):
        class Broken(load.StackHook):
            def end(self, ctx, window, state):
                raise RuntimeError("no counters")
        self.ctx.load_hook = Broken()
        self.assertEqual(self.sweep(), ["a-closed-loop-1 window: RuntimeError: no counters"])

    def test_the_context_has_no_hook_by_default(self):
        self.assertIsNone(plugin.Context(None).load_hook)
        self.assertEqual(plugin.Context(None, load_hook="h").load_hook, "h")


if __name__ == "__main__":
    unittest.main()
