"""Xylem load: the measurement of a case that measures, for any plugin.

A plugin supplies only what Xylem sends: per Workload its protocol and its
[traffic_groups.protocol_config]. The harness owns the rest of each profile
(the target: the server address and the plugin's port; transport tcp; the
threads on the peer CPUs; the connections; one pending request per connection;
unlimited latency sampling; the traffic policy; the durations) and the sweep:
per workload, a closed loop at each concurrency of SWEEP, then a Poisson open
loop offered OPEN_LOOP_FRACTION of the workload's closed-loop peak. Each point
runs a warmup and a measured window. The measured window's load-loop
timestamps become a measure window (Context.record_measure_window) and its
record a point of measure.json's results.

Every run is judged from Xylem's JSON (its verdict, validity checks,
thresholds and requests), not only its exit status, which must agree with the
verdict. A point is valid only if its run was clean: exit status 0, verdict
"pass", every check ok, no request errors, timeouts or failures, completed
requests and throughput. Every point record carries `valid`, `exit_status`,
`verdict`, `validity`, `thresholds` and `requests`. A problem stops the sweep,
except what the interim open-loop policy (open_loop_tolerates) lets it pass;
problems accumulate, later ones (returned or raised) beside earlier ones, and
fail the case.

A stack adds its own part to each measured window through Context.load_hook
(a StackHook): its per-owner counters in the point record and its problems in
the case's.

Standard library only and no package imports: the agent derivation installs
this file in the guest as the top-level module `load`, beside `plugin`.
"""
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import re
from signal import SIGKILL

# The case's root holding Xylem (the plugin's case_roots adds it to measured cases).
LOAD_ROOT = "load"
XYLEM = "bin/xylem"
WARMUP_SECONDS, WINDOW_SECONDS = 10, 30
# The most one Xylem run takes beyond its duration (start, connection setup, drain, output),
# and the bound of its exit once killed.
GRACE_SECONDS = 20
KILL_SECONDS = 10
CLOSED_LOOP, POISSON = "closed-loop", "poisson"
# Per workload: (traffic policy, concurrency = threads x connections per thread), in order.
SWEEP = ((CLOSED_LOOP, 1), (CLOSED_LOOP, 8), (CLOSED_LOOP, 32), (CLOSED_LOOP, 128), (POISSON, 32))
OPEN_LOOP_FRACTION = 0.5
# The most load threads, each on a peer CPU of its own.
LOAD_THREADS = 4
# Xylem's exit status of each verdict.
EXIT_STATUS = {"pass": 0, "thresholds_failed": 2, "invalid_run": 3}
TAIL = 4000
KEY = re.compile(r"[A-Za-z0-9_-]+")


def settings():
    """The guest's measure settings (a HostPlugin's guest_config()["measure"])."""
    return dict(warmup=WARMUP_SECONDS, window=WINDOW_SECONDS)


def seconds(workloads, warmup=WARMUP_SECONDS, window=WINDOW_SECONDS):
    """The most a sweep of `workloads` workloads takes (for a plugin's Budget.measure)."""
    return workloads * len(SWEEP) * (warmup + window + 2 * GRACE_SECONDS)


@dataclass(frozen=True)
class Workload:
    """What a plugin supplies of one load: Xylem's `protocol` and its protocol_config
    (`config`: bare keys, values str, int, finite float, bool or lists of them). `name`
    names its windows (<name>-<policy>-<concurrency>); `fields` go into each point record."""
    name: str
    protocol: str
    config: dict
    fields: dict = field(default_factory=dict)


class StackHook:
    """A stack's part of each measured window (Context.load_hook): begin() right before
    the window's run, end() right after with begin()'s state. end() returns (JSON-able
    fields, e.g. per-owner counters, for the point record's "stack"; problems for the
    case's). A failing hook fails its point and stops the sweep."""

    def begin(self, ctx, window):
        return None

    def end(self, ctx, window, state):
        return {}, []


def tail(path, size=TAIL):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError:
        return ""


def bounded(ctx, argv, name, seconds, stdout=None):
    """A bounded command: (its exit status, None if it outlived `seconds` and was killed; its output's tail)."""
    proc, log = ctx.start(argv, name, stdout=stdout)
    try:
        code = ctx.wait(proc, seconds)
    except Exception:
        ctx.signal(proc, SIGKILL)
        ctx.wait(proc, KILL_SECONDS)
        code = None
    return code, tail(log)


# -- profiles -----------------------------------------------------------------

def toml(value):
    """`value` as a TOML value (a string's JSON escapes are TOML's too)."""
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    if type(value) is float and math.isfinite(value):
        return repr(value)
    if type(value) is str:
        return json.dumps(value)
    if type(value) in (list, tuple):
        return "[" + ", ".join(map(toml, value)) + "]"
    raise ValueError(f"no TOML value for {value!r}")


def profile(name, target, workload, threads, connections, policy, rate, duration, output):
    """Xylem's profile of one run: one traffic group of `connections` per thread on `threads`."""
    bad = [key for key in workload.config if not (isinstance(key, str) and KEY.fullmatch(key))]
    if bad:
        raise ValueError(f"protocol_config keys {bad} are not bare TOML keys")
    lines = ["[experiment]", f"name = {toml(name)}", "seed = 1", f"duration = {toml(f'{duration}s')}",
             "[[traffic_groups]]", f"name = {toml(name)}", f"protocol = {toml(workload.protocol)}",
             f"target = {toml(target)}", 'transport = "tcp"', f"threads = {toml(list(threads))}",
             f"connections_per_thread = {toml(connections)}", "max_pending_per_connection = 1",
             "[traffic_groups.protocol_config]",
             *(f"{key} = {toml(value)}" for key, value in workload.config.items()),
             "[traffic_groups.sampling_policy]", 'type = "unlimited"',
             "[traffic_groups.traffic_policy]", f"type = {toml(policy)}",
             *([f"rate = {toml(float(rate))}"] if rate is not None else []),
             "[output]", 'format = "json"', f"file = {toml(str(output))}"]
    return "\n".join(lines) + "\n"


def load_threads(peer, concurrency):
    """The peer CPUs of a point's load threads: one per connection up to LOAD_THREADS."""
    count = min(concurrency, LOAD_THREADS)
    if concurrency < 1 or concurrency % count:
        raise ValueError(f"concurrency {concurrency} does not divide over {count} load threads")
    if len(peer) < count:
        raise ValueError(f"{count} load threads need {count} peer CPUs, the stack has {len(peer)}")
    return list(peer[:count])


# -- Xylem's results ----------------------------------------------------------

def loop(result):
    """The measured window's actual load-loop boundaries in CLOCK_REALTIME seconds."""
    experiment = result["experiment"]
    start = experiment["actual_load_loop_start_unix_us"]
    end = experiment["actual_load_loop_end_unix_us"]
    if (type(start) is not int or type(end) is not int or
            not 0 <= start < end <= (2 ** 64 - 1) or start / 1e6 >= end / 1e6):
        raise ValueError("invalid actual load-loop timestamps")
    # These loop boundaries differ from the throughput denominator, which starts
    # at the first measured request.
    return start / 1e6, end / 1e6


def checks(result, key, required):
    found = result[key]
    if type(found) is not list or any(type(c) is not dict or type(c.get("ok")) is not bool for c in found):
        raise ValueError(f"invalid {key}")
    for check in found:
        if any(type(check.get(name)) is not str for name in required):
            raise ValueError(f"invalid {key} entry {check}")
    return found


def summary(result):
    """What the harness reads of a run's results: throughput, latency, requests and the verdict
    with its validity checks and thresholds. Raises ValueError (or KeyError, TypeError) on any
    missing or invalid field and on a verdict its checks contradict."""
    data = result["global"]
    requests, latency = data["requests"], data["latency"]
    if type(requests) is not dict:
        raise ValueError("invalid requests")
    counts = [requests[key] for key in ("errors", "timed_out", "failed", "completed")]
    if any(type(value) is not int or value < 0 for value in counts):
        raise ValueError("invalid request counts")
    metrics = [data["throughput_rps"], latency["p50_us"], latency["p99_us"], latency["p999_us"]]
    if any(type(value) not in (int, float) or not math.isfinite(value) or value < 0 for value in metrics):
        raise ValueError("invalid throughput or latency")
    verdict = result["verdict"]
    if verdict not in EXIT_STATUS:
        raise ValueError(f"unknown verdict {verdict!r}")
    validity = checks(result, "validity", ("check",))
    thresholds = checks(result, "thresholds", ("metric", "expression"))
    expected = ("invalid_run" if not all(c["ok"] for c in validity) else
                "thresholds_failed" if not all(c["ok"] for c in thresholds) else "pass")
    if verdict != expected:
        raise ValueError(f"verdict {verdict!r} contradicts its checks ({expected!r})")
    return dict(throughput_rps=metrics[0], p50_us=metrics[1], p99_us=metrics[2], p999_us=metrics[3],
                requests=requests, verdict=verdict, validity=validity, thresholds=thresholds)


def issues(code, run):
    """What is wrong with a readable run, as (kind, text): an exit status other than its
    verdict's, each failed validity check (kind "late_sends" or "validity") and threshold,
    request errors, timeouts or failures or none completed, zero throughput."""
    found = []
    if code != EXIT_STATUS[run["verdict"]]:
        found.append(("exit", f"xylem exited with status {code}"))
    for check in run["validity"]:
        if not check["ok"]:
            group = "" if check.get("group") is None else f"{{group={check['group']}}}"
            reason = check.get("reason") or f"observed {check.get('observed')}, limit {check.get('limit')}"
            found.append(("late_sends" if check["check"] == "late_sends" else "validity",
                          f"invalid run: {check['check']}{group}: {reason}"))
    for check in run["thresholds"]:
        if not check["ok"]:
            found.append(("threshold", f"threshold failed: {check['metric']}: {check['expression']} "
                                       f"(observed {check.get('observed')})"))
    requests = run["requests"]
    if any(requests[key] for key in ("errors", "timed_out", "failed")) or requests["completed"] == 0:
        found.append(("requests", f"errors {requests['errors']}, timed_out {requests['timed_out']}, "
                                  f"failed {requests['failed']}, completed {requests['completed']}"))
    if run["throughput_rps"] == 0:
        found.append(("throughput", "zero throughput"))
    return found


def open_loop_tolerates(policy, found):
    """The interim open-loop policy: an open-loop run whose only issue is the late_sends
    validity check (more than Xylem's 1% of sends over 100 us behind schedule) is kept and
    the sweep goes on: a warmup's is a warning, a measured window's an invalid point and a
    problem of the case. Every other issue stops the sweep.
    Seam: the final policy judges an open-loop point on Xylem's group-level open-loop
    dispatch (its late fraction and achieved against offered rate, no hard threshold,
    every deviation explained) and replaces this one."""
    return policy != CLOSED_LOOP and bool(found) and all(kind == "late_sends" for kind, _ in found)


def describe(found, log):
    """One problem text of a run's issues; an unexpected exit status brings the run's output."""
    return "; ".join(f"{text}: {log}" if kind == "exit" else text for kind, text in found)


# -- the sweep ----------------------------------------------------------------

class Stop(Exception):
    """The sweep stops; its problem is recorded already."""


class Sweep:
    """One case's measurement: points, warnings and problems, published to measure.json
    on every change (Context.measure_results)."""

    def __init__(self, ctx, name, port):
        self.ctx, self.name, self.port = ctx, name, port
        self.points, self.warnings, self.problems = [], [], []
        self.hook = ctx.load_hook
        self.settings = ctx.config["measure"]
        self.xylem = Path(ctx.paths["roots"][LOAD_ROOT]) / XYLEM

    def publish(self):
        self.ctx.measure_results(points=self.points, warnings=self.warnings, problems=self.problems)

    def problem(self, text):
        self.problems.append(text)
        self.publish()

    def stop(self, text):
        self.problem(text)
        raise Stop(text)

    def execute(self, workload, label, threads, connections, policy, rate, duration):
        """One Xylem run: (exit status, output tail, its parsed JSON or None, why not)."""
        profile_path = self.ctx.work / f"{label}.toml"
        output = self.ctx.work / f"{label}.json"
        output.unlink(missing_ok=True)
        profile_path.write_text(profile(self.name, f"{self.ctx.server_address}:{self.port}", workload, threads,
                                        connections, policy, rate, duration, output))
        argv = self.ctx.client_argv([str(self.xylem), "-P", str(profile_path)], cpus=threads)
        code, log = bounded(self.ctx, argv, label, duration + GRACE_SECONDS)
        try:
            return code, log, json.loads(output.read_text()), None
        except (OSError, ValueError) as error:
            return code, log, None, error

    def unreadable(self, window, phase, code, log, error):
        if code != 0:
            return f"{window} {phase}: xylem exited with status {code}: {log}"
        return f"{window} {phase}: invalid xylem output: {error}"

    def warmup(self, workload, window, threads, connections, policy, rate):
        code, log, result, error = self.execute(workload, f"{window}-warmup", threads, connections, policy, rate,
                                                self.settings["warmup"])
        try:
            run = summary(result) if result is not None else None
        except (ValueError, KeyError, TypeError) as invalid:
            run, error = None, invalid
        if run is None:
            self.stop(self.unreadable(window, "warmup", code, log, error))
        found = issues(code, run)
        if open_loop_tolerates(policy, found):
            self.warnings.append(dict(window=window, phase="warmup", problem=f"{window} warmup: "
                                      f"{describe(found, log)}", exit_status=code, verdict=run["verdict"],
                                      validity=run["validity"], requests=run["requests"]))
            self.publish()
        elif found:
            self.stop(f"{window} warmup: {describe(found, log)}")

    def measured(self, workload, window, threads, connections, policy, rate, concurrency):
        """The measured window's point, or None if its run gave none."""
        state = self.hook.begin(self.ctx, window) if self.hook else None
        code, log, result, error = self.execute(workload, f"{window}-window", threads, connections, policy, rate,
                                                self.settings["window"])
        stack, stack_problems = self.hook.end(self.ctx, window, state) if self.hook else ({}, [])
        stack_problems = [f"{window}: {text}" for text in stack_problems]
        try:
            if result is None:
                raise ValueError(error)
            start, end = loop(result)
        except (ValueError, KeyError, TypeError) as invalid:
            self.problems.extend(stack_problems)
            self.stop(self.unreadable(window, "window", code, log, invalid))
        self.ctx.record_measure_window(window, start, end)
        try:
            run = summary(result)
        except (ValueError, KeyError, TypeError) as invalid:
            self.problems.extend(stack_problems)
            self.stop(self.unreadable(window, "window", code, log, invalid))
        found = issues(code, run)
        requests = run["requests"]
        point = dict(workload.fields, mode=policy, concurrency=concurrency, offered_rate=rate,
                     throughput_rps=run["throughput_rps"], p50_us=run["p50_us"], p99_us=run["p99_us"],
                     p999_us=run["p999_us"], completed=requests["completed"], errors=requests["errors"],
                     timed_out=requests["timed_out"], failed=requests["failed"], window=window,
                     valid=not found and not stack_problems, exit_status=code, verdict=run["verdict"],
                     validity=run["validity"], thresholds=run["thresholds"], requests=requests)
        if self.hook:
            point["stack"] = stack
        self.points.append(point)
        self.problems.extend(stack_problems)
        self.publish()
        if open_loop_tolerates(policy, found):
            self.problem(f"{window} window: {describe(found, log)}")
        elif found:
            self.stop(f"{window} window: {describe(found, log)}")
        elif stack_problems:
            raise Stop(stack_problems[0])
        return point

    def workload(self, workload):
        peak = 0
        for policy, concurrency in SWEEP:
            window = f"{workload.name}-{policy}-{concurrency}"
            phase = "warmup"
            try:
                threads = load_threads(self.ctx.cpus["peer"], concurrency)
                rate = None
                if policy != CLOSED_LOOP:
                    if peak <= 0:
                        raise ValueError("no valid closed-loop point to offer a fraction of")
                    rate = peak * OPEN_LOOP_FRACTION
                connections = concurrency // len(threads)
                self.warmup(workload, window, threads, connections, policy, rate)
                phase = "window"
                point = self.measured(workload, window, threads, connections, policy, rate, concurrency)
            except Stop:
                raise
            except Exception as error:
                self.stop(f"{window} {phase}: {type(error).__name__}: {error}")
            if policy == CLOSED_LOOP and point["valid"]:
                peak = max(peak, point["throughput_rps"])

    def sweep(self, workloads):
        self.publish()
        try:
            for workload in workloads:
                self.workload(workload)
        except Stop:
            pass
        return list(self.problems)


def sweep(ctx, name, port, workloads):
    """Measure `workloads` (Workloads) of the server at ctx.server_address:`port` from the
    client namespace with the case's Xylem (its LOAD_ROOT root) and ctx.config["measure"]
    (settings()); `name` names Xylem's experiment and traffic group. Returns the problems,
    every one the sweep met."""
    return Sweep(ctx, name, port).sweep(workloads)
