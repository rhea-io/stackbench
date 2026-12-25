"""Xylem load: the measurement of a case that measures, for any plugin.

A plugin supplies only what Xylem sends: per Workload its protocol, its
[traffic_groups.protocol_config] and the requests one connection keeps in
flight (`pending`, 1 unless the protocol multiplexes, e.g. gRPC's streams).
The harness owns the rest of each profile (the target: the server address and
the plugin's port; transport tcp; the threads on the peer CPUs; the
connections; unlimited latency sampling; the traffic policy; the durations)
and the sweep: per workload, a closed loop at each concurrency (requests in
flight) of SWEEP, then a Poisson open loop offered OPEN_LOOP_FRACTION of the
workload's closed-loop peak. A point of concurrency c keeps min(pending, c)
requests in flight on each of its connections (point_connections), on one load
thread per load CPU (every peer CPU, one per client VF completion queue, unless
the plugin gives the sweep a share of them: `cpus`), as many threads as it has
connections, its connections spread over them as evenly as they go: the first
connections % threads threads one more (load_threads(); Xylem keeps the
connections of a traffic group alike on its threads, so an uneven split is one
traffic group per connection count). The open
loop runs Xylem's group dispatch (each thread's one arrival process sends on
its longest-idle connection with room) over connections sized from the closed
loop (open_loop_sizing). Each point runs a warmup and a measured window. The
measured window's load-loop timestamps become a measure window
(Context.record_measure_window) and its record a point of measure.json's
results.

The run's settings (settings(), measure.json's results `settings`) may add, per
workload, a Poisson point at a fixed offered rate (`open_loop_rps`) after the
sweep's own, sized the same way, and measure every point `repeats` times: one
warmup, then that many measured windows back to back, each a measure window
(<window>-r<k> when repeats > 1) and a point record (`repeat` k) of its own;
`repeats_at` gives closed loops at chosen concurrencies a number of
their own (open loops keep `repeats`). The run's `concurrencies` replace
SWEEP's closed-loop ones (CLOSED_LOOP_CONCURRENCIES; concurrencies()), its
Poisson points still after them; its `open_loop_connections` give every
fixed-rate point that many connections instead of its sizing's, rounded up to
whole connections per load thread (forced_sizing(): its sizing records the
Little's-law sizing beside them as `little` and `short` where they are fewer;
a short one is a deviation of kind "sizing", not a problem). Its `points`
"fixed" (which needs both) runs those fixed-rate points alone, of the workloads
that have a fixed rate only: no closed loop and no case-peak Poisson point, so no Little's-law sizing (`little` None, with
`little_unknown` saying why) and windows ending in FIXED_ONLY_SUFFIX. Its
`client_timestamps` (a labelled diagnostic, never compared with other runs)
has Xylem take each latency from kernel ("kernel") or client-NIC ("hardware")
timestamps of every traffic group (TIMESTAMPS: on the client interface, whose
timestamping capabilities (ethtool -T) the sweep reads before its first run and
stops at without one the timestamps need (TIMESTAMP_CAPABILITIES), and whose
hardware timestamping it switches on with hwstamp_ctl of the case's
TIMESTAMPS_ROOT before its first run and back as it was after its last, both
recorded as the results' `client_timestamps`); every point then carries
Xylem's `latency_breakdown` (breakdown(): its network_server_us, NIC to NIC or
kernel to kernel, host_stack_us, the client's own stack, and
user_round_trip_us, the two together per split request), without which it
fails, and is valid only where Xylem split every latency on the
timestamps' clock (unsplit()); its profiles set Xylem's tx_timestamp_timeout
and drain_timeout (timestamp_timeouts(), each point's `timestamp_timeouts`),
and its windows end in TIMESTAMP_SUFFIX.
A closed loop's throughput and mean latency are the median of its valid
repetitions; the open loop's rate and sizing derive from those. The results'
`summary` has per point (workload, mode, concurrency, rate source) its
repetitions, the valid ones, and the median, min and max over the valid ones
of throughput and latency percentiles, and `by_placement`: the same per
`placement` mark of its repetitions (a StackHook's, e.g. observe.py's; None
without one), with PLACEMENT_METRICS; both with the server's CPU time per completed request where the
Observer (observe.py) marked it, the summary also with the other threads' run time on the owners' CPUs per
request and the owners' involuntary switches per second and per request. Every open-loop point says where its
rate came from: `rate_source` "case-peak" or "fixed".

Every run is judged from Xylem's JSON (its verdict, validity checks,
thresholds, requests and dispatch), not only its exit status, which must agree
with the verdict. A point is valid only if its run was clean: exit status that
of its verdict, every check ok, no request errors, timeouts or failures,
completed requests and throughput. Every point record carries its
`connections` and `pending` (requests in flight per connection),
`load_threads` (load_threads(): their count, CPUs, connections per thread and
traffic groups), `valid`, `exit_status`, `verdict`, `validity`, `thresholds`, `requests` and
`worker_threads`: Xylem's entry of each load thread, verbatim, its memory policy
checked (Xylem binds a pinned thread's memory to its CPU's NUMA node by default
on a host of more than one node; the profile leaves that default) and its run and
run-queue wait over its load loop required (worker_threads()). A problem
stops the sweep; problems accumulate, later ones (returned or raised) beside
earlier ones, and fail the case.

An open loop's arrival conformance has no hard limit: Xylem's failed
ARRIVAL_CHECKS of an open-loop run (warmup or window) are a deviation, not a
problem. Each open-loop point carries its `sizing`, its `arrival` block
(arrival()) and `deviation` with its failed `deviation_checks`; every
deviation also goes into the results' `deviations` (window, kind "arrival",
phase, checks, arrival), each to be explained, and the sweep goes on. Every
entry of `deviations` has a `kind`: "arrival" for these, its hook's own for
those a StackHook adds (e.g. "client_bound").

A case with profile points (case["profile_point"], "WORKLOAD:POINT[,WORKLOAD:POINT...]",
--profile-point, profile_points(); POINT `fixed`, the workload's fixed-rate open loop, or
`closed-loop-C`, its closed loop at concurrency C, in the sweep or not, also in a run of fixed-rate
points alone) runs each once more after its workload's sweep, in their order: its warmup and one window
(<window>-profile), with every hook and perf on the stack's owners (Context.profile_window: started
after the hooks begin, stopped right after the run, before they end; its reports once the point record
stands). That window is a measure window of its own, but its point is neither among the results'
`points` nor in their `summary`: it is one of the results' `profiles` (workload, point, window, record:
its point record, perf: the profile's record), so the measured repetitions stay as without it.

A stack adds its own part to each measured window through Context.load_hook
(a StackHook, or a list of them): its per-owner counters in the point record
and its problems in the case's. A plugin adds hooks of its own before those
for its sweep (sweep()'s `first`), e.g. an OwnerAccepted that places each
point by the server's own count of the connections each owner accepted in the
window (OwnerStats: from a statistics file the server rewrites).

Standard library only and no package imports: the agent derivation installs
this file in the guest as the top-level module `load`, beside `plugin`.
"""
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import re
from signal import SIGKILL
import statistics
import time

# The case's root holding Xylem (the plugin's case_roots adds it to measured cases).
LOAD_ROOT = "load"
XYLEM = "bin/xylem"
WARMUP_SECONDS, WINDOW_SECONDS = 10, 30
# The most one Xylem run takes beyond its duration (start, connection setup, drain, output),
# and the bound of its exit once killed.
GRACE_SECONDS = 20
KILL_SECONDS = 10
CLOSED_LOOP, POISSON = "closed-loop", "poisson"
# Per workload: (traffic policy, concurrency = requests in flight = threads x connections per thread
# x requests in flight per connection), in order; an open loop's is its fewest (open_loop_sizing).
SWEEP = ((CLOSED_LOOP, 1), (CLOSED_LOOP, 8), (CLOSED_LOOP, 32), (CLOSED_LOOP, 128), (POISSON, 32))
OPEN_LOOP_FRACTION = 0.5
# Where an open loop's rate comes from: OPEN_LOOP_FRACTION of the case's closed-loop peak, or the
# run's fixed rate of the workload (settings()["open_loop_rps"]; its window ends in FIXED_SUFFIX).
CASE_PEAK, FIXED = "case-peak", "fixed"
FIXED_SUFFIX = "-fixed"
# A fixed-rate point's window ending in a run of fixed-rate points alone (settings()["points"] FIXED).
FIXED_ONLY_SUFFIX = "-fixed-only"
# The points a run may restrict its sweep to (settings()'s "points"): its fixed-rate ones alone.
POINTS = (FIXED,)
# Where Xylem may take its timestamps beside user space (settings()'s "client_timestamps"; a group's
# `timestamps`, Xylem 6687195 xylem-core/src/traffic_group.rs TimestampSourceConfig), the suffix of their
# windows, and the clock Xylem then reports the latencies in (latency_breakdown's `clock`).
HARDWARE, KERNEL = "hardware", "kernel"
TIMESTAMPS = (HARDWARE, KERNEL)
TIMESTAMP_SUFFIX = {HARDWARE: "-hwts", KERNEL: "-kts"}
TIMESTAMP_CLOCK = {HARDWARE: "nic_hardware", KERNEL: "kernel_software"}
# The case's root holding linuxptp's hwstamp_ctl, of a case of hardware timestamps, the most one of its
# calls takes, and its calls per sweep (the setting before, switching on, back, the setting after).
TIMESTAMPS_ROOT = "timestamps"
HWSTAMP_CTL = "bin/hwstamp_ctl"
HWSTAMP_SECONDS, HWSTAMP_CALLS = 10, 4
# What ethtool -T (the guest system's, Nix's ethtool) must list of the client interface for Xylem's timestamps
# of each TIMESTAMPS, and the most it takes: a send or receive takes a kernel timestamp only where the driver
# makes one (mlx5_core lists no software-transmit), and without both of a request none splits its latency.
ETHTOOL = "ethtool"
TIMESTAMP_CAPABILITIES = {KERNEL: ("software-transmit", "software-receive"),
                          HARDWARE: ("hardware-transmit", "hardware-receive", "hardware-raw-clock")}
ETHTOOL_SECONDS = 10
# A part of Xylem's latency_breakdown and what of it a point keeps, and why requests had no kernel split
# (kernel_split_missing, Xylem 6687195: no TX timestamp, no RX timestamp, both of different clocks).
# SPLIT_PART (Xylem 0ded393) is the user-space round trip of each split request, send call's return to receive
# call's return: the percentiles of host_stack_us + network_server_us per request, which theirs do not give.
SPLIT_PART = "user_round_trip_us"
BREAKDOWN_PARTS = ("service_us", "host_stack_us", "network_server_us", SPLIT_PART)
BREAKDOWN_FIELDS = ("sample_count", "mean_us", "p50_us", "p99_us", "p999_us", "max_us")
SPLIT_MISSING = ("tx", "rx", "clock_mismatch")
# Xylem 1a3225f's experiment.tx_timestamp_timeout and drain_timeout (both its defaults), written into every profile
# of timestamps and recorded with each of its points (timestamp_timeouts()): a response that arrives before its
# request's TX timestamp completes the request at once, but its latency sample waits this long for the stamp and is
# then measured in cycles (kernel_split_missing.tx; the run's clock "mixed"). The drain at the run's end waits for
# those samples too, so it must outlast the wait, or it gives up on stamps still due.
TX_TIMESTAMP_TIMEOUT_MS, DRAIN_TIMEOUT_MS = 10, 1000
# The most measured windows of one point.
MAX_REPEATS = 10
# The load points a profile point may name (case["profile_point"] "WORKLOAD:POINT[,...]", profile_points()):
# the fixed-rate open loop, or a closed loop at concurrency C (CLOSED_LOOP-C); its window's suffix, and the
# most its perf takes beyond its window (plugin.PROFILE_WINDOW_SECONDS, the same).
PROFILE_POINTS = (FIXED, f"{CLOSED_LOOP}-C")
PROFILE_CLOSED_LOOP = re.compile(rf"{CLOSED_LOOP}-([1-9][0-9]*)")
PROFILE_SUFFIX = "-profile"
PROFILE_SECONDS = 240
# The closed-loop concurrencies of SWEEP, those settings()["repeats_at"] may repeat more often.
CLOSED_LOOP_CONCURRENCIES = tuple(c for p, c in SWEEP if p == CLOSED_LOOP)
# What the results' summary gives the median, min and max of.
SUMMARY_METRICS = ("throughput_rps", "p50_us", "p99_us", "p999_us", "server_cpu_us_per_request",
                   "colocated_ns_per_request", "owner_involuntary_switches_per_second",
                   "owner_involuntary_switches_per_request")
# ... and per placement of a point's repetitions.
PLACEMENT_METRICS = ("throughput_rps", "p99_us", "server_cpu_us_per_request")
# Of those, the marks of a StackHook (observe.py's Observer: the server's CPU time per completed request,
# the run time of other threads on the owners' CPUs per request, the owners' involuntary switches), which a
# sweep without that hook has on none of its points.
HOOK_METRICS = ("server_cpu_us_per_request", "colocated_ns_per_request", "owner_involuntary_switches_per_second",
                "owner_involuntary_switches_per_request")
# An open loop's room for requests in flight (connections x requests per connection) over those it
# keeps in flight (rate x latency).
OPEN_LOOP_HEADROOM = 4
# Xylem's dispatch of a closed loop and of an open loop.
CONNECTION_DISPATCH, GROUP_DISPATCH = "connection", "group"
# Xylem's validity checks of an open loop's arrivals against its schedule.
ARRIVAL_CHECKS = ("late_sends", "unsent")
# Xylem's exit status of each verdict (8a6f884 xylem-cli/src/thresholds.rs:42 Verdict::exit_code, as at f1d056f).
# Xylem's own failures are entries of its thresholds and validity like the profile's, so summary() checks the
# verdict alike: from Xylem 0e22204 (8a6f884 thresholds.rs:856-858 record_timeout_default) a run whose requests
# timed out or whose connections reached the close linger deadline fails a threshold of its own (metric
# requests.timed_out or close_linger_timeouts, expression "<= 0") unless the profile sets one; from 98961d7
# (thresholds.rs:968) a connection the peer ended after setup fails the validity check lost_connections, of
# closed loops too.
EXIT_STATUS = {"pass": 0, "thresholds_failed": 2, "invalid_run": 3}
# What every worker_threads entry reports of its thread's scheduling over its load loop (Xylem 8597913
# xylem-core/src/threading/worker.rs:932,1008, on Linux; a failed read exits 1), in nanoseconds.
WINDOW_SCHEDSTAT = ("window_run_ns", "window_wait_ns")
TAIL = 4000
KEY = re.compile(r"[A-Za-z0-9_-]+")
# The most a measured window's beginning, before its run, and its end, after it, each wait for a server's
# owners' statistics file (OwnerStats) to be rewritten (the servers rewrite theirs every 500 ms), and how
# often they look.
OWNER_STATS_REWRITE_SECONDS = 2.0
OWNER_STATS_POLL = 0.05


def concurrencies(given=None):
    """A sweep's closed-loop concurrencies: `given` (Case.measure_concurrencies, settings()'s
    "concurrencies"), positive integers in ascending order, each once, checked; SWEEP's own
    (CLOSED_LOOP_CONCURRENCIES) without (None or empty)."""
    if not given:
        return CLOSED_LOOP_CONCURRENCIES
    given = tuple(given)
    if any(type(c) is not int or c < 1 for c in given) or list(given) != sorted(set(given)):
        raise ValueError(f"closed-loop concurrencies {list(given)}: positive integers in ascending order, each once")
    return given


def profile_points(text):
    """The profile points of case["profile_point"] (`text`: "WORKLOAD:POINT[,WORKLOAD:POINT...]", None or
    empty: none) in order, each once: [(workload, point, policy, concurrency)], POINT one of PROFILE_POINTS:
    FIXED (policy POISSON, its concurrency the open loop's, None here) or CLOSED_LOOP-C (CLOSED_LOOP, C)."""
    if not text:
        return []
    found = []
    for part in text.split(","):
        workload, colon, point = part.strip().partition(":")
        closed = PROFILE_CLOSED_LOOP.fullmatch(point)
        if not (colon and workload and (point == FIXED or closed)):
            raise ValueError(f"profile point {part.strip()!r}: WORKLOAD:POINT, POINT one of {', '.join(PROFILE_POINTS)}")
        found.append((workload, point, CLOSED_LOOP, int(closed.group(1))) if closed else
                     (workload, point, POISSON, None))
    named = [f"{w}:{p}" for w, p, _, _ in found]
    if len(set(named)) < len(named):
        raise ValueError(f"profile points {text!r}: each once")
    return found


def sweep_points(closed=None):
    """A sweep's points in order, (traffic policy, concurrency): the closed loops at `closed`
    (concurrencies()), then SWEEP's Poisson ones."""
    return (*((CLOSED_LOOP, c) for c in concurrencies(closed)), *((p, c) for p, c in SWEEP if p == POISSON))


def repeats_at(at, closed=None):
    """{concurrency: measured windows} of closed loops at the sweep's concurrencies (`closed`,
    concurrencies()) (Case.measure_repeats_at), checked."""
    at, closed = dict(at or {}), concurrencies(closed)
    bad = {c: n for c, n in at.items() if type(c) is not int or c not in closed or
           type(n) is not int or not 1 <= n <= MAX_REPEATS}
    if bad:
        raise ValueError(f"repeats at {bad}: a closed-loop concurrency of the sweep "
                         f"({', '.join(map(str, closed))}) and an integer from 1 to {MAX_REPEATS} each")
    return at


def settings(repeats=1, open_loop_rps=None, at=None, closed=None, connections=None, points=None, timestamps=None):
    """The guest's measure settings (a HostPlugin's guest_config()["measure"]): the run's measured
    windows per point (`repeats`, Case.measure_repeats), fixed open-loop rates per workload name
    (`open_loop_rps`, Case.open_loop_rps) and, only if any, the measured windows of closed loops
    at chosen concurrencies instead (`at`, Case.measure_repeats_at; `repeats_at` keyed by the
    concurrency as JSON's string), the closed-loop concurrencies in place of SWEEP's (`closed`,
    Case.measure_concurrencies; `concurrencies`) and the connections of every fixed-rate point
    (`connections`, Case.open_loop_connections, which needs fixed rates; `open_loop_connections`), and
    the points the sweep is restricted to (`points`, Case.measure_points: FIXED, which needs fixed rates
    and connections; `points`) and Xylem's timestamps (`timestamps`, Case.client_timestamps: one of
    TIMESTAMPS; `client_timestamps`)."""
    rates = dict(open_loop_rps or {})
    if type(repeats) is not int or not 1 <= repeats <= MAX_REPEATS:
        raise ValueError(f"repeats {repeats!r}: an integer from 1 to {MAX_REPEATS}")
    at = repeats_at(at, closed)
    bad = {name: rate for name, rate in rates.items() if type(name) is not str or not name or
           type(rate) not in (int, float) or not math.isfinite(rate) or rate <= 0}
    if bad:
        raise ValueError(f"open-loop rates {bad}: a workload name and a positive finite rate each")
    if connections is not None and (type(connections) is not int or connections < 1 or not rates):
        raise ValueError(f"open-loop connections {connections!r}: a positive integer, for fixed open-loop rates")
    if points is not None and (points not in POINTS or connections is None):
        raise ValueError(f"points {points!r}: one of {list(POINTS)}, with fixed open-loop rates and connections")
    if timestamps is not None and timestamps not in TIMESTAMPS:
        raise ValueError(f"client timestamps {timestamps!r}: one of {list(TIMESTAMPS)}")
    if timestamps is not None:
        timestamp_timeouts()
    return dict(warmup=WARMUP_SECONDS, window=WINDOW_SECONDS, repeats=repeats,
                open_loop_rps={name: float(rate) for name, rate in rates.items()},
                **({"repeats_at": {str(c): at[c] for c in sorted(at)}} if at else {}),
                **({"concurrencies": list(concurrencies(closed))} if closed else {}),
                **({"open_loop_connections": connections} if connections is not None else {}),
                **({"points": points} if points is not None else {}),
                **({"client_timestamps": timestamps} if timestamps is not None else {}))


def seconds(workloads, warmup=WARMUP_SECONDS, window=WINDOW_SECONDS, repeats=1, fixed=0, at=None, closed=None,
            points=None, timestamps=None, profile=False):
    """The most a sweep of `workloads` workloads takes (for a plugin's Budget.measure): `repeats`
    measured windows per point, `at` {concurrency: measured windows} of the closed loops there
    instead, and `fixed` points at a fixed open-loop rate beside the sweep's (sweep_points() of the
    closed-loop concurrencies `closed`), or alone with `points` FIXED; with `timestamps`, ethtool -T
    before it and, HARDWARE, the hwstamp_ctl calls around it; with `profile` profile points (a count;
    True: one), each its warmup, its window and PROFILE_SECONDS of perf."""
    at, points = repeats_at(at, closed), () if points == FIXED else sweep_points(closed)
    profile = int(profile)
    windows = (workloads * sum(at.get(c, repeats) if p == CLOSED_LOOP else repeats for p, c in points) + fixed * repeats
               + profile)
    switch = (ETHTOOL_SECONDS if timestamps else 0) + (HWSTAMP_CALLS * HWSTAMP_SECONDS if timestamps == HARDWARE else 0)
    return ((workloads * len(points) + fixed + profile) * (warmup + GRACE_SECONDS)
            + windows * (window + GRACE_SECONDS) + switch + profile * PROFILE_SECONDS)


@dataclass(frozen=True)
class Workload:
    """What a plugin supplies of one load: Xylem's `protocol` and its protocol_config
    (`config`: bare keys, values str, int, finite float, bool, lists of them or dicts of them
    with bare keys, Xylem's inline tables), and `pending`, the most requests one connection
    keeps in flight (Xylem's max_pending_per_connection: 1 for a protocol without pipelining,
    gRPC's or HTTP/2's concurrent streams). `name` names its windows
    (<name>-<policy>-<concurrency>); `fields` go into each point record."""
    name: str
    protocol: str
    config: dict
    fields: dict = field(default_factory=dict)
    pending: int = 1

    def __post_init__(self):
        if type(self.pending) is not int or self.pending < 1:
            raise ValueError(f"workload {self.name}: pending {self.pending!r} is not a positive integer")


class StackHook:
    """A stack's part of each measured window (Context.load_hook): begin() right before
    the window's run, end() right after with begin()'s state. end() returns (JSON-able
    fields, e.g. per-owner counters, for the point record's `key`; problems for the
    case's). Of a list of hooks, each begins in order and ends in reverse order. Once
    the point record stands, each completes in order, its `point` marked by those before it, and
    complete() returns (end()'s fields completed with it, fields
    to mark the point with, deviations of the window for the results' `deviations`, each with
    a `kind` of its own, not "arrival"): a deviation neither invalidates its point nor stops
    the sweep. A failing hook fails its
    point and stops the sweep."""
    key = "stack"

    def begin(self, ctx, window):
        return None

    def end(self, ctx, window, state):
        return {}, []

    def complete(self, fields, point):
        return fields, {}, []


class OwnerAccepted(StackHook):
    """A StackHook whose end() records per owner its counts of the window, `accepted` (the
    connections it accepted) among them, as fields["owners"] ({owner: {counter: count}}; None, with
    `unknown` saying why, where the window does not tell). One Xylem run opens its connections
    afresh, so the accepted counts are the window's connections per owner; sorted down ("3-2-2-1")
    they mark the point's `placement`, before the Observer's (observe.placed()). Beside them, the
    point's connections and a flag where the accepted ones are not as many."""
    key = "owner_stats"

    def complete(self, fields, point):
        if fields["owners"] is None or "unknown" in fields:
            return fields, {}, []
        accepted = {owner: row["accepted"] for owner, row in fields["owners"].items()}
        total, connections = sum(accepted.values()), point["connections"]
        fields.update(placement=dict(by="accepted", signature="-".join(map(str, sorted(accepted.values(),
                                                                                         reverse=True))),
                                     accepted=accepted),
                      accepted=total, connections=connections,
                      flags=[] if total == connections else
                      [f"{total} connections accepted in the window, the point's run opened {connections}"])
        return fields, dict(placement=fields["placement"]["signature"]), []


class OwnerStats(OwnerAccepted):
    """A server's owners' statistics file at `path` ({"owners": [{counter: count}, ...]}, per
    owner its cumulative `counters`, `accepted` first; rewritten whole by a rename every so often
    by a thread of the server's own, not an owner) over each measured window: read at its
    beginning, before its run, and at its end, after it, each once rewritten since then
    (rewritten(), within OWNER_STATS_REWRITE_SECONDS): the server's last file before the beginning can
    lack connections accepted before it, which would count into the window. No file at either boundary
    leaves the point unmarked (the Observer places it); one boundary only, a file not rewritten in time,
    another owner count or a count that went back is a problem and leaves it unmarked too; an unreadable
    file raises."""

    def __init__(self, path, counters=("accepted",), sleep=time.sleep, clock=time.time_ns, monotonic=time.monotonic):
        if counters[:1] != ("accepted",):
            raise ValueError(f"owner statistics counters {counters!r}: `accepted` first")
        self.path, self.counters = Path(path), tuple(counters)
        self.sleep, self.clock, self.monotonic = sleep, clock, monotonic

    def read(self):
        """The statistics: dict(mtime_ns, owners: [{counter: value}]), None while there is no file.
        A rename replaces it whole; its stat comes first, so the counts are at least that new."""
        try:
            mtime = os.stat(self.path).st_mtime_ns
            text = self.path.read_text()
        except FileNotFoundError:
            return None
        owners = json.loads(text)["owners"]
        if type(owners) is not list or not all(
                type(owner) is dict and all(type(owner.get(name)) is int and owner[name] >= 0 for name in self.counters)
                for owner in owners):
            raise ValueError(f"{self.path}: unreadable owners {owners!r}")
        return dict(mtime_ns=mtime, owners=owners)

    def rewritten(self):
        """(read() once the file was written after this call, or as it is after OWNER_STATS_REWRITE_SECONDS, None
        at once while there is no file; whether it was; the seconds waited). Written after: its mtime is past the
        clock now. File timestamps are the clock's last tick, never ahead of it, so a file of before this call
        can't pass; one written in the tick of this call doesn't either and costs another rewrite. A connection
        accepted before this call is in the counts, unless the server was between reading them and writing them."""
        called, started = self.clock(), self.monotonic()
        last = self.read()
        while last is not None and last["mtime_ns"] <= called and \
                self.monotonic() - started < OWNER_STATS_REWRITE_SECONDS:
            self.sleep(OWNER_STATS_POLL)
            last = self.read()
        return last, last is not None and last["mtime_ns"] > called, self.monotonic() - started

    def begin(self, ctx, window):
        first, rewritten, _ = self.rewritten()
        return None if first is None else dict(first, rewritten=rewritten)

    def end(self, ctx, window, state):
        last, rewritten, waited = self.rewritten()
        fields = dict(path=str(self.path), wait_seconds=round(waited, 3), owners=None)
        if state is None and last is None:
            return dict(fields, unknown="the server wrote no statistics"), []
        if state is None or last is None:
            why = (f"the owners' statistics were {'not ' if state is None else ''}written at the window's beginning "
                   f"and {'not ' if last is None else ''}at its end")
            return dict(fields, unknown=why), [why]
        late = [edge for edge, on_time in (("beginning", state["rewritten"]), ("end", rewritten)) if not on_time]
        if late:
            why = (f"the owners' statistics were not rewritten within {OWNER_STATS_REWRITE_SECONDS} s of the window's "
                   f"{' and '.join(late)}")
            return dict(fields, unknown=why), [why]
        old, new = state["owners"], last["owners"]
        if len(old) != len(new):
            why = f"the owners' statistics list {len(old)} owners at the window's beginning, {len(new)} at its end"
            return dict(fields, unknown=why), [why]
        fields["owners"] = {str(owner): {name: new[owner][name] - old[owner][name] for name in self.counters}
                            for owner in range(len(new))}
        back = [f"owner {owner}: {name} went back by {-value}" for owner, row in fields["owners"].items()
                for name, value in row.items() if value < 0]
        if back:
            return dict(fields, unknown="a count went back"), [f"the owners' statistics: {text}" for text in back]
        return fields, []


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
    """`value` as a TOML value (a string's JSON escapes are TOML's too); a dict is an inline table
    of bare keys."""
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
    if type(value) is dict:
        bad = [key for key in value if not (isinstance(key, str) and KEY.fullmatch(key))]
        if bad:
            raise ValueError(f"table keys {bad} are not bare TOML keys")
        return "{ " + ", ".join(f"{key} = {toml(item)}" for key, item in value.items()) + " }" if value else "{}"
    raise ValueError(f"no TOML value for {value!r}")


def traffic_groups(name, threads, connections):
    """The traffic groups of `connections` (per thread: an int, the same on every one of `threads`,
    or a list, each thread's) on `threads`: one per run of threads with the same count, in order,
    as dicts of name, threads and connections_per_thread; named `name`, or <name>-<k> (k from 1)
    where there are several."""
    threads = list(threads)
    counts = [connections] * len(threads) if type(connections) is not list else connections
    if not threads or len(counts) != len(threads) or any(type(n) is not int or n < 1 for n in counts):
        raise ValueError(f"connections {connections!r} on threads {threads}: a positive integer per thread")
    groups = []
    for cpu, count in zip(threads, counts):
        if groups and groups[-1]["connections_per_thread"] == count:
            groups[-1]["threads"].append(cpu)
        else:
            groups.append(dict(threads=[cpu], connections_per_thread=count))
    return [dict(name=name if len(groups) == 1 else f"{name}-{k}", **group) for k, group in enumerate(groups, 1)]


def profile(name, target, workload, threads, connections, policy, rate, duration, output, pending=1,
            timestamps=None):
    """Xylem's profile of one run: `connections` per thread on `threads` (traffic_groups(): one
    traffic group per connection count), each with up to `pending` requests in flight; a `rate`
    makes an open loop of group dispatch, whose connections are alike on every thread. `timestamps`:
    every group's Xylem `timestamps` (KERNEL, or {HARDWARE: interface}), none by default; with them,
    the experiment's tx_timestamp_timeout and drain_timeout (timestamp_timeouts())."""
    bad = [key for key in workload.config if not (isinstance(key, str) and KEY.fullmatch(key))]
    if bad:
        raise ValueError(f"protocol_config keys {bad} are not bare TOML keys")
    groups = traffic_groups(name, threads, connections)
    if rate is not None and len(groups) > 1:
        raise ValueError(f"an open loop of connections {connections!r} on threads {list(threads)}: "
                         f"its connections are alike on every thread")
    lines = ["[experiment]", f"name = {toml(name)}", "seed = 1", f"duration = {toml(f'{duration}s')}"]
    if timestamps is not None:
        tx, drain = timestamp_timeouts().values()
        lines += [f"tx_timestamp_timeout = {toml(f'{tx}ms')}", f"drain_timeout = {toml(f'{drain}ms')}"]
    for group in groups:
        lines += ["[[traffic_groups]]", f"name = {toml(group['name'])}", f"protocol = {toml(workload.protocol)}",
                  f"target = {toml(target)}", 'transport = "tcp"', f"threads = {toml(group['threads'])}",
                  f"connections_per_thread = {toml(group['connections_per_thread'])}",
                  f"max_pending_per_connection = {toml(pending)}",
                  *([f"timestamps = {toml(timestamps)}"] if timestamps is not None else []),
                  "[traffic_groups.protocol_config]",
                  *(f"{key} = {toml(value)}" for key, value in workload.config.items()),
                  "[traffic_groups.sampling_policy]", 'type = "unlimited"',
                  "[traffic_groups.traffic_policy]", f"type = {toml(policy)}",
                  *([f"rate = {toml(float(rate))}", f"dispatch = {toml(GROUP_DISPATCH)}"] if rate is not None else [])]
    lines += ["[output]", 'format = "json"', f"file = {toml(str(output))}"]
    return "\n".join(lines) + "\n"


def timestamp_timeouts():
    """Xylem's timeouts of a run of timestamps: dict(tx_timestamp_timeout_ms=TX_TIMESTAMP_TIMEOUT_MS,
    drain_timeout_ms=DRAIN_TIMEOUT_MS); raises ValueError unless both are positive integers and the drain
    outlasts the wait for a TX timestamp."""
    tx, drain = TX_TIMESTAMP_TIMEOUT_MS, DRAIN_TIMEOUT_MS
    if type(tx) is not int or type(drain) is not int or not 0 < tx < drain:
        raise ValueError(f"Xylem's drain_timeout {drain!r} ms must outlast its tx_timestamp_timeout {tx!r} ms (positive "
                         "integers), or the drain gives up on latency samples still waiting for their TX timestamps")
    return dict(tx_timestamp_timeout_ms=tx, drain_timeout_ms=drain)


def point_connections(concurrency, pending):
    """A closed loop's (connections, requests in flight per connection) for `concurrency` requests
    in flight of a workload whose connections keep up to `pending` each: as many as the
    concurrency allows on each, all alike."""
    per_connection = min(pending, concurrency)
    if concurrency < 1 or concurrency % per_connection:
        raise ValueError(f"concurrency {concurrency} does not divide over connections of {per_connection} "
                         f"requests in flight")
    return concurrency // per_connection, per_connection


def load_threads(cpus, connections, name="load"):
    """A point's load threads (its record's `load_threads`): one per CPU of `cpus` in order, as
    many as there are `connections` (each thread keeps one at least), the connections spread over
    them as evenly as they go, the first connections % threads threads one more. Returns
    dict(threads: their count, cpus, connections_per_thread: each thread's, groups:
    traffic_groups() of them, named after `name`)."""
    cpus = list(cpus)
    if type(connections) is not int or connections < 1:
        raise ValueError(f"{connections!r} connections: a positive integer")
    if not cpus or len(set(cpus)) < len(cpus):
        raise ValueError(f"load CPUs {cpus}: at least one, each once")
    count = min(connections, len(cpus))
    base, extra = divmod(connections, count)
    per_thread = [base + 1] * extra + [base] * (count - extra)
    return dict(threads=count, cpus=cpus[:count], connections_per_thread=per_thread,
                groups=traffic_groups(name, cpus[:count], per_thread))


def open_loop_sizing(rate, closed, minimum, threads, pending=1):
    """The connections of an open loop offered `rate` on `threads` load threads, each with room for
    `pending` requests in flight: room for OPEN_LOOP_HEADROOM times the requests Little's law keeps
    in flight (rate x mean latency), at least `minimum`, rounded up to whole connections per
    thread. The latency is that of the reference, the lowest concurrency of `closed` (valid
    closed-loop points: window, concurrency, throughput_rps, mean_us) that reached the rate.
    Returns the sizing record."""
    reached = [point for point in closed if point["throughput_rps"] >= rate]
    if not reached:
        raise ValueError(f"no valid closed-loop point reached the offered rate {rate}")
    reference = min(reached, key=lambda point: point["concurrency"])
    if not reference["mean_us"] > 0:
        raise ValueError(f"{reference['window']}: no mean latency to size an open loop by")
    in_flight = rate * reference["mean_us"] / 1e6
    needed = max(minimum, math.ceil(OPEN_LOOP_HEADROOM * rate * reference["mean_us"] / 1e6))
    per_thread = -(-needed // (threads * pending))
    return dict(offered_rps=rate, reference=dict(reference), in_flight=in_flight, headroom=OPEN_LOOP_HEADROOM,
                minimum=minimum, threads=threads, pending=pending, connections_per_thread=per_thread,
                connections=per_thread * threads)


def forced_sizing(rate, threads, pending, connections, little, unknown=None):
    """The sizing of an open loop offered `rate` on `threads` load threads with room for `pending`
    requests in flight per connection, given `connections` (settings()'s open_loop_connections) in place
    of `little`, its open_loop_sizing() (None, `unknown` saying why, without one): rounded up to whole
    connections per thread, as open_loop_sizing() rounds; `short` where they are fewer than little's
    (None without little)."""
    per_thread = -(-connections // threads)
    record = dict(offered_rps=rate, forced=connections, threads=threads, pending=pending,
                  connections_per_thread=per_thread, connections=per_thread * threads, little=little,
                  short=None if little is None else per_thread * threads < little["connections"])
    return record if little is not None else dict(record, little_unknown=unknown)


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


def worker_threads(result):
    """Xylem's `worker_threads`, checked: per load thread its thread_id (the CPU it is pinned to),
    memory_policy and memory_nodes (f1d056f's whole entry), and window_run_ns and window_wait_ns (Xylem
    8597913, on Linux: nanoseconds the thread ran and waited on its run queue over its load loop, from
    /proc/thread-self/schedstat fields 1 and 2 read right before the loop's first measured send and right
    after it; observe.thread_waits() judges them). The rest of an entry is kept verbatim, unchecked: from
    Xylem 8a6f884 (xylem-cli/src/output.rs:478-508 WorkerThread) every thread's cap_blocked_sends,
    write_blocked_sends and max_pending_depth, an open loop's send_lag, and ntcp_counters and
    close_linger_timeouts where it has them; from Xylem 5fe14e8 nic_rx_drops, the client NIC's receive
    drops over the window of the thread that reads them (ntcp's DPDK queue 0; none on kernel TCP), whose rx_missed
    is null with rx_missed_unmeasured, ntcp's reason, where the NIC does not measure it."""
    found = result["worker_threads"]
    if type(found) is not list or not found or any(
            type(thread) is not dict or
            type(thread.get("thread_id")) is not int or thread["thread_id"] < 0 or
            type(thread.get("memory_policy")) is not str or not thread["memory_policy"] or
            type(thread.get("memory_nodes")) is not list or
            any(type(node) is not int or node < 0 for node in thread["memory_nodes"]) or
            any(type(thread.get(name)) is not int or thread[name] < 0 for name in WINDOW_SCHEDSTAT)
            for thread in found):
        raise ValueError(f"invalid worker_threads {found!r}")
    return found


def summary(result, dispatch, groups=1):
    """What the harness reads of a run's results: throughput, latency, requests, send lag, the
    traffic groups' dispatch (which must be `dispatch`; at most `groups` of them, the profile's),
    the verdict with its validity checks and thresholds, and the worker threads (worker_threads()).
    Raises ValueError (or KeyError, TypeError) on any missing or invalid field, on another dispatch
    and on a verdict its checks contradict."""
    data = result["global"]
    requests, latency, send_lag = data["requests"], data["latency"], data["send_lag"]
    if type(requests) is not dict or type(send_lag) is not dict:
        raise ValueError("invalid requests or send lag")
    counts = [requests[key] for key in ("errors", "timed_out", "failed", "completed", "sent", "late_sends",
                                        "unsent")]
    if any(type(value) is not int or value < 0 for value in counts) or type(requests["unsent_capped"]) is not bool:
        raise ValueError("invalid request counts")
    metrics = [data["throughput_rps"], latency["p50_us"], latency["p99_us"], latency["p999_us"], latency["mean_us"]]
    if any(type(value) not in (int, float) or not math.isfinite(value) or value < 0 for value in metrics):
        raise ValueError("invalid throughput or latency")
    # Xylem leaves out a traffic group that recorded no request.
    found = result["traffic_groups"]
    if type(found) is not list or len(found) > groups or (not found and requests["completed"]):
        raise ValueError("invalid traffic_groups")
    other = sorted({group["dispatch"] for group in found} - {dispatch}, key=repr)
    if other:
        raise ValueError(f"dispatch {', '.join(map(repr, other))}, not the profile's {dispatch!r}")
    found = dispatch if found else None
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
                mean_us=metrics[4], requests=requests, send_lag=send_lag, dispatch=found, verdict=verdict,
                validity=validity, thresholds=thresholds, worker_threads=worker_threads(result))


def breakdown(result, timestamps):
    """Xylem's latency_breakdown of a run of `timestamps` (TIMESTAMPS), global and per traffic group
    by name: its clock, kernel_split_count, kernel_split_missing (SPLIT_MISSING: every group of the
    run takes those timestamps, so Xylem gives it everywhere) and of each BREAKDOWN_PARTS its
    BREAKDOWN_FIELDS. Raises ValueError (or KeyError, TypeError) where any is missing, where SPLIT_PART is
    not of each split request alone (null without a split, else of kernel_split_count samples), or where a
    scope of one kernel clock (TIMESTAMP_CLOCK's) did not split each of its latencies: Xylem's clock is that
    of every service latency, and one without a split is measured in cycles ("mixed"). unsplit() judges it."""
    def part(value, name):
        if type(value) is not dict or any(key not in value for key in BREAKDOWN_FIELDS):
            raise ValueError(f"latency_breakdown {name} {value!r} is not one of {list(BREAKDOWN_FIELDS)}")
        return {key: value[key] for key in BREAKDOWN_FIELDS}

    def scope(found, where):
        if type(found) is not dict or type(found.get("kernel_split_count")) is not int:
            raise ValueError(f"no latency_breakdown of {where} (Xylem's output of timestamps {timestamps!r})")
        missing = found.get("kernel_split_missing")
        if type(missing) is not dict or sorted(missing) != sorted(SPLIT_MISSING) or \
                any(type(value) is not int or value < 0 for value in missing.values()):
            raise ValueError(f"latency_breakdown of {where}: kernel_split_missing {missing!r} is not counts of "
                             f"{list(SPLIT_MISSING)}")
        absent = [name for name in BREAKDOWN_PARTS if name not in found]
        if absent:
            raise ValueError(f"latency_breakdown of {where} has no {absent} (Xylem's output of timestamps "
                             f"{timestamps!r})")
        kept = dict(clock=found["clock"], kernel_split_count=found["kernel_split_count"],
                    kernel_split_missing={key: missing[key] for key in SPLIT_MISSING},
                    **{name: None if found[name] is None else part(found[name], name) for name in BREAKDOWN_PARTS})
        split = kept["kernel_split_count"]
        samples = None if kept[SPLIT_PART] is None else kept[SPLIT_PART]["sample_count"]
        if samples != (split or None):
            raise ValueError(f"latency_breakdown of {where}: {SPLIT_PART} of {samples} samples is not of the "
                             f"kernel_split_count {split} split requests")
        if kept["clock"] in TIMESTAMP_CLOCK.values():
            samples = (kept["service_us"] or {}).get("sample_count")
            if kept["kernel_split_count"] != samples or any(missing.values()):
                raise ValueError(f"latency_breakdown of {where}: clock {kept['clock']!r} contradicts "
                                 f"kernel_split_count {kept['kernel_split_count']} of {samples} and "
                                 f"kernel_split_missing {missing!r}")
        return kept

    entry = dict(groups={group["name"]: scope((group.get("stats") or {}).get("latency_breakdown"),
                                              f"group {group['name']}")
                         for group in result["traffic_groups"]})
    entry["global"] = scope(result["global"].get("latency_breakdown"), "the run")
    return entry


def unsplit(entry, timestamps):
    """What is wrong with breakdown()'s `entry` of a run of `timestamps`, or None: its global split
    (host_stack_us, network_server_us and SPLIT_PART) is missing, those timestamps split every run's latencies, or
    its global clock is not theirs (TIMESTAMP_CLOCK; "mixed": some latencies fell back to another
    clock, as one whose TX timestamp did not come within TX_TIMESTAMP_TIMEOUT_MS does), each with the
    counts of the requests Xylem split and of why the others had no split. So a point stands only where
    Xylem split every latency on the timestamps' own clock."""
    found = entry["global"]
    without = found["kernel_split_missing"]
    counts = (f"kernel_split_count {found['kernel_split_count']} of {found['service_us']['sample_count']}; "
              f"without, no TX timestamp {without['tx']}"
              + (f" (within tx_timestamp_timeout {TX_TIMESTAMP_TIMEOUT_MS} ms)" if without["tx"] else "")
              + f", no RX timestamp {without['rx']}, clock mismatch {without['clock_mismatch']}")
    missing = [name for name in BREAKDOWN_PARTS if found[name] is None]
    if missing or not found["kernel_split_count"]:
        return f"the run's latency_breakdown splits no latency with timestamps {timestamps!r} ({counts}; no {missing})"
    clock = TIMESTAMP_CLOCK[timestamps]
    if found["clock"] != clock:
        return (f"the run's latency_breakdown is of clock {found['clock']!r}, not {clock!r} of timestamps "
                f"{timestamps!r} ({counts})")
    return None


def timestamping(text, interface):
    """The timestamping capabilities `ethtool -T <interface>` output `text` lists, in order (ethtool
    6.14's: its "Time stamping parameters for <interface>:" and "Capabilities:" lines, one
    tab-indented name a line, then "PTP Hardware Clock: ..."); raises ValueError where it is of
    another interface or another shape."""
    lines = text.splitlines()
    if lines[:2] != [f"Time stamping parameters for {interface}:", "Capabilities:"]:
        raise ValueError(f"ethtool -T names no capabilities of {interface}: {text!r}")
    found = []
    for line in lines[2:]:
        if not line[:1].isspace():
            if not line.startswith("PTP Hardware Clock:"):
                raise ValueError(f"ethtool -T: {line!r} after the capabilities, not the PTP Hardware Clock")
            return found
        match = re.fullmatch(r"\t([a-z]+(?:-[a-z]+)*)", line)
        if match is None:
            raise ValueError(f"ethtool -T: unreadable capability {line!r}")
        found.append(match[1])
    raise ValueError(f"ethtool -T: no PTP Hardware Clock after the capabilities: {text!r}")


def hwstamp_settings(text, header):
    """The (tx_type, rx_filter) hwstamp_ctl's output `text` names under `header` ("current settings"
    or "new settings"); raises ValueError where it names none."""
    match = re.search(rf"^{header}:\s*\ntx_type (\d+)\s*\nrx_filter (\d+)\s*$", text, re.M)
    if match is None:
        raise ValueError(f"hwstamp_ctl names no {header}: {text!r}")
    return int(match[1]), int(match[2])


def deviation_checks(run, open_loop):
    """An open-loop run's deviation: its failed ARRIVAL_CHECKS, verbatim."""
    return [check for check in run["validity"] if open_loop and not check["ok"] and check["check"] in ARRIVAL_CHECKS]


def arrival(run, rate):
    """An open-loop run's arrival conformance: its dispatch, achieved against offered rate, late
    sends (Xylem's late_sends / sent) and unsent ones (unsent / (sent + unsent)), its send lag
    and Xylem's validity checks, verbatim."""
    requests = run["requests"]
    sent, late, unsent = requests["sent"], requests["late_sends"], requests["unsent"]
    return dict(dispatch=run["dispatch"], offered_rps=rate, achieved_rps=run["throughput_rps"],
                achieved_ratio=run["throughput_rps"] / rate, sent=sent, late_sends=late,
                late_fraction=late / sent if sent else None, unsent=unsent,
                unsent_fraction=unsent / (sent + unsent) if sent + unsent else None,
                unsent_capped=requests["unsent_capped"], send_lag=run["send_lag"], validity=run["validity"])


def issues(code, run, open_loop):
    """What is wrong with a readable run, as (kind, text): an exit status other than its
    verdict's, each failed validity check (but an open loop's deviation_checks) and threshold,
    request errors, timeouts or failures or none completed, zero throughput."""
    found = []
    if code != EXIT_STATUS[run["verdict"]]:
        found.append(("exit", f"xylem exited with status {code}"))
    deviation = deviation_checks(run, open_loop)
    for check in run["validity"]:
        if not check["ok"] and check not in deviation:
            group = "" if check.get("group") is None else f"{{group={check['group']}}}"
            reason = check.get("reason") or f"observed {check.get('observed')}, limit {check.get('limit')}"
            found.append(("validity", f"invalid run: {check['check']}{group}: {reason}"))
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


def describe(found, log):
    """One problem text of a run's issues; an unexpected exit status brings the run's output."""
    return "; ".join(f"{text}: {log}" if kind == "exit" else text for kind, text in found)


def point_summary(key, points):
    """The results' summary of one point (key: workload name, mode, concurrency, rate source) from
    its repetitions' records: their count `n`, the `valid` ones' count and their windows, and per
    SUMMARY_METRICS the median, min and max over the valid ones (None without one); in
    `by_placement` the same per placement mark (in order of appearance) with PLACEMENT_METRICS."""
    name, mode, concurrency, source = key
    entry = dict(workload=name, mode=mode, concurrency=concurrency, rate_source=source,
                 offered_rate=points[0]["offered_rate"], **spread(points, SUMMARY_METRICS))
    groups = {}
    for point in points:
        groups.setdefault(point.get("placement"), []).append(point)
    entry["by_placement"] = [dict(placement=placement, **spread(group, PLACEMENT_METRICS))
                             for placement, group in groups.items()]
    return entry


def spread(points, metrics):
    """Of repetitions' records `points`: their count `n`, the `valid` ones' count, their windows,
    and per `metrics` the median, min and max over the valid ones (None without one; for a HOOK_METRICS
    one also where no valid one has it, and valid ones that do not all have it are refused)."""
    valid = [point for point in points if point["valid"]]
    entry = dict(n=len(points), valid=len(valid), windows=[point["window"] for point in points])
    for metric in metrics:
        if metric in HOOK_METRICS:
            values = [point.get(metric) for point in valid]
            if None in values and any(value is not None for value in values):
                raise ValueError(f"{metric}: only some valid repetitions of {entry['windows']} have it")
            values = [value for value in values if value is not None]
        else:
            values = [point[metric] for point in valid]
        entry[metric] = dict(median=statistics.median(values), min=min(values), max=max(values)) if values else None
    return entry


# -- the sweep ----------------------------------------------------------------

class Stop(Exception):
    """The sweep stops; its problem is recorded already."""


class Sweep:
    """One case's measurement: points, deviations and problems, published to measure.json
    on every change (Context.measure_results)."""

    def __init__(self, ctx, name, port, first=(), cpus=None):
        self.ctx, self.name, self.port = ctx, name, port
        # The load threads' CPUs: every peer CPU, or the plugin's share of them.
        self.cpus = list(ctx.cpus["peer"] if cpus is None else cpus)
        if not set(self.cpus) <= set(ctx.cpus["peer"]):
            raise ValueError(f"load CPUs {self.cpus} outside the peer CPUs {ctx.cpus['peer']}")
        self.points, self.deviations, self.problems = [], [], []
        # Each point's repetitions' records, by point_summary()'s key.
        self.repetitions = {}
        hooks = ctx.load_hook
        self.hooks = [*first, *([] if hooks is None else hooks if isinstance(hooks, (list, tuple)) else [hooks])]
        if len({hook.key for hook in self.hooks}) < len(self.hooks):
            raise ValueError(f"load hooks share a point record key: {[hook.key for hook in self.hooks]}")
        self.settings = ctx.config["measure"]
        self.closed = concurrencies(self.settings.get("concurrencies"))
        # Xylem's timestamps, and the client interface's timestamping capabilities and hardware timestamping
        # as the sweep read and switched it
        self.timestamps = self.settings.get("client_timestamps")
        self.client_timestamps = None
        self.xylem = Path(ctx.paths["roots"][LOAD_ROOT]) / XYLEM
        # The profile points (profile_points()), and the records of those run.
        self.profile_points = profile_points(ctx.case.get("profile_point"))
        self.profiled = []

    def publish(self):
        self.ctx.measure_results(settings=self.settings, points=self.points, deviations=self.deviations,
                                 problems=self.problems,
                                 summary=[point_summary(key, points) for key, points in self.repetitions.items()],
                                 **({"client_timestamps": self.client_timestamps} if self.timestamps else {}),
                                 **(dict(profiles=self.profiled) if self.profile_points else {}))

    def problem(self, text):
        self.problems.append(text)
        self.publish()

    def stop(self, text):
        self.problem(text)
        raise Stop(text)

    def deviation(self, window, phase, run, rate, checks):
        """Records an open-loop run's deviation (its failed arrival checks), if any."""
        if checks:
            self.deviations.append(dict(window=window, kind="arrival", phase=phase, checks=checks,
                                        arrival=arrival(run, rate)))
            self.publish()

    def execute(self, workload, label, threads, pending, policy, rate, duration):
        """One Xylem run on `threads` (load_threads()): (exit status, output tail, its parsed JSON or
        None, why not)."""
        profile_path = self.ctx.work / f"{label}.toml"
        output = self.ctx.work / f"{label}.json"
        output.unlink(missing_ok=True)
        profile_path.write_text(profile(self.name, f"{self.ctx.server_address}:{self.port}", workload,
                                        threads["cpus"], threads["connections_per_thread"], policy, rate, duration,
                                        output, pending, self.profile_timestamps()))
        argv = self.ctx.client_argv([str(self.xylem), "-P", str(profile_path)], cpus=threads["cpus"])
        code, log = bounded(self.ctx, argv, label, duration + GRACE_SECONDS)
        try:
            return code, log, json.loads(output.read_text()), None
        except (OSError, ValueError) as error:
            return code, log, None, error

    def profile_timestamps(self):
        """Every traffic group's Xylem `timestamps` of the run's client_timestamps; None without."""
        if self.timestamps == HARDWARE:
            return {HARDWARE: self.ctx.client_interface}
        return self.timestamps

    def hwstamp(self, label, *flags):
        """hwstamp_ctl on the client interface in the client namespace (as root, the agent's user):
        its output; a failure raises ValueError."""
        tool = str(Path(self.ctx.paths["roots"][TIMESTAMPS_ROOT]) / HWSTAMP_CTL)
        code, log = bounded(self.ctx, self.ctx.client_argv([tool, "-i", self.ctx.client_interface, *flags]),
                            f"hwstamp-{label}", HWSTAMP_SECONDS)
        if code != 0:
            raise ValueError(f"hwstamp_ctl {' '.join(flags) or '(read)'} exited with status {code}: {log}")
        return log

    def capabilities(self):
        """Reads the client interface's timestamping capabilities with ethtool -T in the client namespace,
        recording them; raises ValueError where it fails or they lack one the run's timestamps need."""
        interface = self.ctx.client_interface
        code, log = bounded(self.ctx, self.ctx.client_argv([ETHTOOL, "-T", interface]), "ethtool-timestamps",
                            ETHTOOL_SECONDS)
        if code != 0:
            raise ValueError(f"ethtool -T {interface} exited with status {code}: {log}")
        found = timestamping(log, interface)
        self.client_timestamps = dict(interface=interface, capabilities=found)
        missing = [name for name in TIMESTAMP_CAPABILITIES[self.timestamps] if name not in found]
        if missing:
            raise ValueError(f"{interface} has no {', '.join(missing)} (ethtool -T lists "
                             f"{', '.join(found) or 'none'}): no request of timestamps {self.timestamps!r} would split "
                             "its latency")

    def switch_on(self):
        """Switches the client interface's hardware timestamping on (TX on, every RX packet), recording
        its setting before and the one it took."""
        before = hwstamp_settings(self.hwstamp("before"), "current settings")
        self.client_timestamps.update(before=before, on=None, after=None, restored=False)
        on = hwstamp_settings(self.hwstamp("on", "-t", "1", "-r", "1"), "new settings")
        self.client_timestamps["on"] = on
        if on[0] != 1 or on[1] == 0:
            raise ValueError(f"the client interface took tx_type {on[0]}, rx_filter {on[1]}, not hardware "
                             "timestamps of its transmits and receives")

    def switch_back(self):
        """Sets the client interface's hardware timestamping back as it was, and reads it again."""
        before = self.client_timestamps["before"]
        self.hwstamp("back", "-t", str(before[0]), "-r", str(before[1]))
        self.client_timestamps["after"] = after = hwstamp_settings(self.hwstamp("after"), "current settings")
        self.client_timestamps["restored"] = after == before
        if after != before:
            raise ValueError(f"the client interface's hardware timestamping is {after}, not {before} as before")

    def unreadable(self, window, phase, code, log, error):
        if code != 0:
            return f"{window} {phase}: xylem exited with status {code}: {log}"
        return f"{window} {phase}: invalid xylem output: {error}"

    def warmup(self, workload, window, threads, pending, policy, rate):
        code, log, result, error = self.execute(workload, f"{window}-warmup", threads, pending, policy, rate,
                                                self.settings["warmup"])
        open_loop = rate is not None
        try:
            run = summary(result, GROUP_DISPATCH if open_loop else CONNECTION_DISPATCH,
                          len(threads["groups"])) if result is not None else None
        except (ValueError, KeyError, TypeError) as invalid:
            run, error = None, invalid
        if run is None:
            self.stop(self.unreadable(window, "warmup", code, log, error))
        self.deviation(window, "warmup", run, rate, deviation_checks(run, open_loop))
        found = issues(code, run, open_loop)
        if found:
            self.stop(f"{window} warmup: {describe(found, log)}")

    def measured(self, workload, window, threads, pending, policy, rate, concurrency, sizing, repeat, source,
                 profile=False):
        """The measured window's point (repetition `repeat` of its point) and run; the window of a profile
        point (`profile`, its POINT) is one of the results' `profiles`, beside its perf (Context.profile_window),
        not one of the points."""
        states = [hook.begin(self.ctx, window) for hook in self.hooks]
        profiler = self.ctx.profile_window(window) if profile is not None else None
        try:
            code, log, result, error = self.execute(workload, f"{window}-window", threads, pending, policy, rate,
                                                    self.settings["window"])
        finally:
            if profiler is not None:
                profiler.stop()
        stack, stack_problems = {}, []
        for hook, state in reversed(list(zip(self.hooks, states))):
            fields, problems = hook.end(self.ctx, window, state)
            stack[hook.key] = fields
            stack_problems += problems
        stack_problems = [f"{window}: {text}" for text in stack_problems]
        try:
            if result is None:
                raise ValueError(error)
            start, end = loop(result)
        except (ValueError, KeyError, TypeError) as invalid:
            self.problems.extend(stack_problems)
            self.stop(self.unreadable(window, "window", code, log, invalid))
        self.ctx.record_measure_window(window, start, end)
        open_loop = rate is not None
        try:
            run = summary(result, GROUP_DISPATCH if open_loop else CONNECTION_DISPATCH, len(threads["groups"]))
        except (ValueError, KeyError, TypeError) as invalid:
            self.problems.extend(stack_problems)
            self.stop(self.unreadable(window, "window", code, log, invalid))
        found = issues(code, run, open_loop)
        broken = None
        if self.timestamps:
            try:
                broken = breakdown(result, self.timestamps)
            except (ValueError, KeyError, TypeError) as error:
                found.append(("breakdown", f"latency breakdown: {error}"))
            else:
                why = unsplit(broken, self.timestamps)
                if why is not None:
                    found.append(("breakdown", f"latency breakdown: {why}"))
        requests = run["requests"]
        point = dict(mode=policy, concurrency=concurrency, connections=sum(threads["connections_per_thread"]),
                     pending=pending, load_threads=threads, offered_rate=rate, repeat=repeat,
                     throughput_rps=run["throughput_rps"], p50_us=run["p50_us"], p99_us=run["p99_us"],
                     p999_us=run["p999_us"], completed=requests["completed"], errors=requests["errors"],
                     timed_out=requests["timed_out"], failed=requests["failed"], window=window,
                     valid=not found and not stack_problems, exit_status=code, verdict=run["verdict"],
                     validity=run["validity"], thresholds=run["thresholds"], requests=requests,
                     worker_threads=run["worker_threads"])
        clash = sorted(set(workload.fields) & set(point))
        if clash:
            raise ValueError(f"workload {workload.name}: fields {clash} are the point record's own")
        point = dict(workload.fields, **point)
        if self.timestamps:
            point.update(client_timestamps=self.timestamps, timestamp_timeouts=timestamp_timeouts(),
                         latency_breakdown=broken)
        if open_loop:
            checks = deviation_checks(run, open_loop)
            point.update(rate_source=source, sizing=sizing, arrival=arrival(run, rate), deviation=bool(checks),
                         deviation_checks=checks)
            self.deviation(window, "window", run, rate, checks)
        for hook in self.hooks:
            fields, marks, deviations = hook.complete(stack[hook.key], point)
            taken = sorted(set(marks) & (set(point) | {h.key for h in self.hooks}))
            if taken:
                raise ValueError(f"load hook marks {taken} are the point record's already")
            kinds = [deviation.get("kind") for deviation in deviations]
            if not all(isinstance(kind, str) and kind and kind != "arrival" for kind in kinds):
                raise ValueError(f"load hook {hook.key} deviations need a kind of their own, not {kinds}")
            point.update({hook.key: fields}, **marks)
            self.deviations += [dict(window=window, **deviation) for deviation in deviations]
        if profiler is not None:
            profiled = dict(workload=workload.name, point=profile, window=window, record=point, perf=None)
            self.profiled.append(profiled)
            self.publish()
            profiled["perf"] = profiler.report(start, end)
        else:
            self.points.append(point)
            self.repetitions.setdefault((workload.name, policy, concurrency, source), []).append(point)
        self.problems.extend(stack_problems)
        self.publish()
        if found:
            self.stop(f"{window} window: {describe(found, log)}")
        if stack_problems:
            raise Stop(stack_problems[0])
        return point, run

    def point(self, workload, closed, policy, concurrency, source, profile=None):
        """One point: its warmup and its repetitions' measured windows. A closed loop's valid
        repetitions add it to `closed` (the median of their throughput and mean latency). A profile
        point (`profile`: its POINT) has one window, profiled (measured())."""
        alone = self.settings.get("points") == FIXED
        suffix = ((FIXED_ONLY_SUFFIX if alone else FIXED_SUFFIX) if source == FIXED else "") + \
            (PROFILE_SUFFIX if profile else "") + (TIMESTAMP_SUFFIX[self.timestamps] if self.timestamps else "")
        window = f"{workload.name}-{policy}-{concurrency}{suffix}"
        phase, runs, repeats = "warmup", [], 1 if profile else self.settings["repeats"]
        if policy == CLOSED_LOOP and not profile:
            repeats = self.settings.get("repeats_at", {}).get(str(concurrency), repeats)
        try:
            total, pending = point_connections(concurrency, workload.pending)
            threads = load_threads(self.cpus, total, self.name)
            rate = sizing = None
            if source == CASE_PEAK:
                if not closed:
                    raise ValueError("no valid closed-loop point to offer a fraction of")
                rate = max(point["throughput_rps"] for point in closed) * OPEN_LOOP_FRACTION
            elif source == FIXED:
                rate = self.settings["open_loop_rps"][workload.name]
            if rate is not None:
                pending = workload.pending
                forced = self.settings.get("open_loop_connections") if source == FIXED else None
                little = None if alone else open_loop_sizing(rate, closed, concurrency, threads["threads"], pending)
                sizing = little if forced is None else forced_sizing(
                    rate, threads["threads"], pending, forced, little,
                    "a run of fixed-rate points alone measures no closed loop to size by" if alone else None)
                # as many connections on each of the same threads
                threads = load_threads(threads["cpus"], sizing["connections"], self.name)
                concurrency = sizing["connections"] * pending
                window = f"{workload.name}-{policy}-{concurrency}{suffix}"
                if forced is not None and sizing["short"]:
                    self.deviations.append(dict(window=window, kind="sizing", phase="plan",
                                                connections=sizing["connections"],
                                                little_connections=sizing["little"]["connections"],
                                                offered_rps=rate))
                    self.publish()
            self.warmup(workload, window, threads, pending, policy, rate)
            phase, base = "window", window
            for repeat in range(1, repeats + 1):
                window = base if repeats == 1 else f"{base}-r{repeat}"
                runs.append(self.measured(workload, window, threads, pending, policy, rate, concurrency, sizing,
                                          repeat, source, profile))
        except Stop:
            raise
        except Exception as error:
            self.stop(f"{window} {phase}: {type(error).__name__}: {error}")
        valid = [(point, run) for point, run in runs if point["valid"]]
        if policy == CLOSED_LOOP and valid and not profile:
            closed.append(dict(window=base, concurrency=concurrency,
                               throughput_rps=statistics.median(point["throughput_rps"] for point, _ in valid),
                               mean_us=statistics.median(run["mean_us"] for _, run in valid)))

    def workload(self, workload):
        # Its closed-loop points with a valid repetition so far, for the open loops' rate and sizing.
        closed = []
        fixed = next(c for p, c in SWEEP if p == POISSON)
        if self.settings.get("points") == FIXED:
            # a workload without a fixed rate has no point of its own then (seconds() counts `fixed` alone)
            if workload.name in self.settings["open_loop_rps"]:
                self.point(workload, closed, POISSON, fixed, FIXED)
        else:
            for policy, concurrency in sweep_points(self.closed):
                self.point(workload, closed, policy, concurrency, None if policy == CLOSED_LOOP else CASE_PEAK)
            if workload.name in self.settings["open_loop_rps"]:
                self.point(workload, closed, POISSON, fixed, FIXED)
        # its profile points after its sweep, in a run of fixed-rate points alone too
        for name, point, policy, concurrency in self.profile_points:
            if name == workload.name:
                self.point(workload, closed, policy, fixed if point == FIXED else concurrency,
                           FIXED if point == FIXED else None, profile=point)

    def sweep(self, workloads):
        self.publish()
        unknown = sorted(set(self.settings["open_loop_rps"]) - {workload.name for workload in workloads})
        for name, point, _, _ in self.profile_points:
            if name not in {workload.name for workload in workloads}:
                self.problem(f"the profile point {name}:{point}'s workload {name!r} is not one the sweep has "
                             f"(workloads: {', '.join(workload.name for workload in workloads)})")
                return list(self.problems)
            if point == FIXED and name not in self.settings["open_loop_rps"]:
                self.problem(f"the profile point {name}:{point} has no fixed open-loop rate")
                return list(self.problems)
        if unknown:
            self.problem(f"fixed open-loop rates of workloads {unknown} the sweep has not "
                         f"(workloads: {', '.join(workload.name for workload in workloads)})")
            return list(self.problems)
        try:
            if self.timestamps:
                try:
                    self.capabilities()
                except Exception as error:
                    self.stop(f"the client interface's timestamping: {type(error).__name__}: {error}")
            if self.timestamps == HARDWARE:
                try:
                    self.switch_on()
                except Exception as error:
                    self.stop(f"the client interface's hardware timestamps: {type(error).__name__}: {error}")
            for workload in workloads:
                self.workload(workload)
        except Stop:
            pass
        finally:
            if self.client_timestamps is not None and "before" in self.client_timestamps:
                try:
                    self.switch_back()
                except Exception as error:
                    self.problems.append(f"the client interface's hardware timestamps: {type(error).__name__}: "
                                         f"{error}")
                self.publish()
        return list(self.problems)


def sweep(ctx, name, port, workloads, first=(), cpus=None):
    """Measure `workloads` (Workloads) of the server at ctx.server_address:`port` from the
    client namespace with the case's Xylem (its LOAD_ROOT root) and ctx.config["measure"]
    (settings(); a fixed open-loop rate of a workload not among `workloads` is a problem);
    `name` names Xylem's experiment and traffic groups. `first`: the plugin's own StackHooks,
    for this sweep, before the case's (ctx.load_hook). `cpus`: the load threads' CPUs, a share of
    the peer CPUs (all of them by default). Returns the problems, every one the sweep met."""
    return Sweep(ctx, name, port, first, cpus).sweep(workloads)
