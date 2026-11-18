"""Measure mode (--measure): the run's host CPU map, QEMU's threads, and the
host's intrusion samples of a measured case.

A run that measures names the lab's LAB BUSY window it runs in (--measure-window)
and pins every measured guest: vCPU n (QEMU's thread "CPU n/KVM") on host CPU
vcpus[n], every other QEMU thread on the emulator CPU (--measure-cpus,
--emulator-cpu). While a measured case's guest phase runs, Sampler reads about
once a second, with CLOCK_REALTIME timestamps, /proc/stat and /proc/schedstat of the
pinned CPUs and /proc/<qemu>/task/<tid>/{schedstat,status} of every QEMU thread; it writes
nothing. intrusion() turns the samples into each guest-reported window's
foreign CPU time per pinned CPU and run-queue wait and nonvoluntary switches per
QEMU thread. Admission (host.measure_admission) and the pinning itself
(vm.Vm) use the helpers here.
"""
import math
import os
from pathlib import Path
import re
import threading
import time

from . import load
from .plugin import PROFILE_COUNTERS
from .process import require

WINDOW = re.compile(r"[A-Za-z0-9._-]+")
DEFAULT_VCPUS = tuple(range(2, 36, 2))
DEFAULT_EMULATOR = 36
VCPU_THREAD = re.compile(r"^CPU (\d+)/KVM$")
# /proc/stat cpuN fields, in the kernel's order, and those of busy time.
STAT_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq")
BUSY = ("user", "nice", "system", "irq", "softirq")
# /proc/schedstat versions whose cpuN line is "cpuN yld_count legacy sched_count sched_goidle
# ttwu_count ttwu_local rq_cpu_time run_delay pcount" (Documentation/scheduler/sched-stats.rst).
SCHEDSTAT_VERSIONS = ("15", "16")
SCHEDSTAT_CPU_FIELDS = 9
RQ_CPU_TIME = 7
SAMPLE_SECONDS = 1.0
# At most a quarter of one sampling period of uncertainty, including observed drift.
CLOCK_UNCERTAINTY = SAMPLE_SECONDS / 4
CLOCK_JUMP = 0.05


def cpu_list(cpus):
    """`cpus` as a kernel CPU list ("0-3,8")."""
    parts, cpus = [], sorted(set(cpus))
    for cpu in cpus:
        if parts and parts[-1][1] == cpu - 1:
            parts[-1][1] = cpu
        else:
            parts.append([cpu, cpu])
    return ",".join(str(low) if low == high else f"{low}-{high}" for low, high in parts)


def parse_cpu_list(text):
    """The CPUs of a kernel CPU list ("0-3,8,10-11"; empty: none)."""
    cpus = set()
    for part in text.strip().split(","):
        if not part:
            continue
        low, _, high = part.partition("-")
        cpus.update(range(int(low), int(high or low) + 1))
    return cpus


def open_loop_rates(text):
    """{workload: rate} of --measure-open-loop-rps WORKLOAD=RPS[,WORKLOAD=RPS...]."""
    rates = {}
    for part in text.split(","):
        name, equals, value = part.strip().partition("=")
        try:
            rate = float(value)
        except ValueError:
            rate = None
        require(equals and name and rate is not None and math.isfinite(rate) and rate > 0,
                f"--measure-open-loop-rps: {part!r} is not WORKLOAD=RPS with a positive rate")
        require(name not in rates, f"--measure-open-loop-rps names workload {name!r} more than once")
        rates[name] = rate
    return rates


def concurrencies(text):
    """The closed-loop concurrencies of --measure-concurrency C[,C...]: positive integers in ascending
    order, each once (load.concurrencies())."""
    parts = [part.strip() for part in text.split(",")]
    require(all(re.fullmatch(r"\d+", part) and int(part) > 0 for part in parts),
            f"--measure-concurrency: {text!r} is not positive concurrencies C,C,...")
    found = [int(part) for part in parts]
    require(found == sorted(set(found)), f"--measure-concurrency {text!r}: in ascending order, each once")
    return found


def open_loop_connections(text):
    """The connections of every fixed-rate point of --measure-open-loop-connections N: a positive integer."""
    require(re.fullmatch(r"\d+", str(text).strip()) and int(text) > 0,
            f"--measure-open-loop-connections {text!r}: a positive integer")
    return int(text)


def repeats_at(text, closed=None):
    """{concurrency: measured windows} of --measure-repeats-at CONCURRENCY=N[,CONCURRENCY=N...]:
    closed-loop concurrencies of the load sweep (`closed`, load.concurrencies()), N from 1 to
    load.MAX_REPEATS."""
    closed = load.concurrencies(closed)
    at = {}
    for part in text.split(","):
        concurrency, equals, count = (item.strip() for item in part.partition("="))
        require(equals and re.fullmatch(r"\d+", concurrency) and re.fullmatch(r"\d+", count),
                f"--measure-repeats-at: {part!r} is not CONCURRENCY=N")
        concurrency, count = int(concurrency), int(count)
        require(concurrency in closed,
                f"--measure-repeats-at: concurrency {concurrency} is not a closed loop of the load sweep "
                f"({', '.join(map(str, closed))})")
        require(1 <= count <= load.MAX_REPEATS,
                f"--measure-repeats-at: {part!r}: N is an integer from 1 to {load.MAX_REPEATS}")
        require(concurrency not in at, f"--measure-repeats-at names concurrency {concurrency} more than once")
        at[concurrency] = count
    return dict(sorted(at.items()))


def profile_points(text, rates):
    """[{workload, point}] of --profile-point WORKLOAD:POINT[,WORKLOAD:POINT...] (load.profile_points()): the
    load points a measured case runs once more after its sweep, in order, each as a labelled extra window
    with perf attached (load.Sweep). POINT is one of load.PROFILE_POINTS: `fixed`, the workload's fixed-rate
    open loop, which `rates` (--measure-open-loop-rps) must give, or `closed-loop-C`, its closed loop at
    concurrency C."""
    try:
        found = load.profile_points(text.strip())
    except ValueError as error:
        require(False, f"--profile-point {text!r}: {error}")
    require(found, f"--profile-point {text!r} names no WORKLOAD:POINT")
    for workload, point, _, _ in found:
        require(point != load.FIXED or workload in rates, f"--profile-point {text!r}: the fixed-rate point of "
                f"{workload!r} needs --measure-open-loop-rps {workload}=RPS")
    return [dict(workload=workload, point=point) for workload, point, _, _ in found]


def settings(measure, window, cpus, emulator, guest_cpus, repeats=None, open_loop_rps=None, at=None, closed=None,
             connections=None, points=None, timestamps=None, profile=None, counters=None):
    """The run's measure settings {window, vcpus, emulator, repeats, open_loop_rps[, repeats_at][,
    concurrencies][, open_loop_connections][, points][, client_timestamps][, profile_points]} from the command line, or None without --measure;
    refuses what a measure run cannot use. `repeats` (--measure-repeats, default 1), `open_loop_rps`
    (--measure-open-loop-rps), `at` (--measure-repeats-at, of the sweep's closed-loop concurrencies),
    `closed` (--measure-concurrency: the closed-loop concurrencies in place of the sweep's),
    `connections` (--measure-open-loop-connections: every fixed-rate point's, which needs fixed rates)
    and `points` (--measure-points: "fixed", the fixed-rate points alone, which needs fixed rates and
    connections and has no closed loop to repeat or choose) and `timestamps` (--measure-client-timestamps:
    Xylem's, load.TIMESTAMPS, a diagnostic of its own) are the load sweep's (load.settings()), each of the
    last five only if given; the plan refuses rates of workloads the plugin has not. `profile`
    (--profile-point; profile_points only if given) is profile_points()'s, `counters` (--profile-counters;
    profile_counters only if given) the profile windows' extra counters (plugin.PROFILE_COUNTERS)."""
    if not measure:
        given = [flag for flag, value in (("--measure-window", window), ("--measure-cpus", cpus),
                                          ("--emulator-cpu", emulator), ("--measure-repeats", repeats),
                                          ("--measure-open-loop-rps", open_loop_rps),
                                          ("--measure-repeats-at", at), ("--measure-concurrency", closed),
                                          ("--measure-open-loop-connections", connections),
                                          ("--measure-points", points),
                                          ("--measure-client-timestamps", timestamps),
                                          ("--profile-point", profile), ("--profile-counters", counters))
                 if value is not None]
        require(not given, f"{', '.join(given)} without --measure")
        return None
    require(window, "--measure needs --measure-window ID (the lab's LAB BUSY window of this run)")
    require(WINDOW.fullmatch(window), f"--measure-window {window!r}: letters, digits, '.', '_' and '-' only")

    def number(text, flag):
        require(re.fullmatch(r"\d+", text.strip()), f"{flag}: {text!r} is not a non-negative CPU number")
        return int(text)

    vcpus = list(DEFAULT_VCPUS) if cpus is None else [number(c, "--measure-cpus") for c in cpus.split(",")]
    require(len(vcpus) == guest_cpus, f"--measure-cpus lists {len(vcpus)} CPUs; the guest has {guest_cpus} vCPUs")
    repeated = sorted({c for c in vcpus if vcpus.count(c) > 1})
    require(not repeated, f"--measure-cpus lists CPUs {cpu_list(repeated)} more than once")
    emulator = DEFAULT_EMULATOR if emulator is None else number(str(emulator), "--emulator-cpu")
    require(emulator not in vcpus, f"--emulator-cpu {emulator} is one of the vCPUs' CPUs (--measure-cpus)")
    if repeats is None:
        repeats = 1
    else:
        require(re.fullmatch(r"\d+", str(repeats).strip()) and 1 <= int(repeats) <= load.MAX_REPEATS,
                f"--measure-repeats {repeats!r}: an integer from 1 to {load.MAX_REPEATS}")
        repeats = int(repeats)
    rates = {} if open_loop_rps is None else open_loop_rates(open_loop_rps)
    closed = None if closed is None else concurrencies(closed)
    if connections is not None:
        require(rates, "--measure-open-loop-connections sets the fixed-rate points' connections: it needs "
                "--measure-open-loop-rps")
        connections = open_loop_connections(connections)
    if points is not None:
        require(points in load.POINTS, f"--measure-points {points!r}: one of {', '.join(load.POINTS)}")
        require(rates and connections is not None, f"--measure-points {points} runs the fixed-rate points alone, "
                "with no closed loop to size them by: it needs --measure-open-loop-rps and "
                "--measure-open-loop-connections")
        given = [flag for flag, value in (("--measure-repeats-at", at), ("--measure-concurrency", closed))
                 if value is not None]
        require(not given, f"--measure-points {points} runs no closed loop: {', '.join(given)} refused")
    require(counters is None or profile is not None, f"--profile-counters {counters} without --profile-point")
    require(counters in (None, *PROFILE_COUNTERS), f"--profile-counters {counters!r}: one of "
            f"{', '.join(PROFILE_COUNTERS)}")
    require(timestamps is None or timestamps in load.TIMESTAMPS,
            f"--measure-client-timestamps {timestamps!r}: one of {', '.join(load.TIMESTAMPS)}")
    return dict(window=window, vcpus=vcpus, emulator=emulator, repeats=repeats, open_loop_rps=rates,
                **({} if at is None else dict(repeats_at=repeats_at(at, closed))),
                **({} if closed is None else dict(concurrencies=closed)),
                **({} if connections is None else dict(open_loop_connections=connections)),
                **({} if points is None else dict(points=points)),
                **({} if timestamps is None else dict(client_timestamps=timestamps)),
                **({} if profile is None else dict(profile_points=profile_points(profile, rates))),
                **({} if counters is None else dict(profile_counters=counters)))


def placement(comm, vcpus, emulator):
    """The host CPU of a QEMU thread: vcpus[n] for "CPU n/KVM", the emulator CPU for every other."""
    match = VCPU_THREAD.match(comm)
    if match and int(match.group(1)) < len(vcpus):
        return vcpus[int(match.group(1))]
    return emulator


def threads(proc, pid):
    """{tid: comm} of process `pid`'s threads (threads that end meanwhile are left out)."""
    found = {}
    for task in (Path(proc) / str(pid) / "task").iterdir():
        try:
            found[int(task.name)] = (task / "comm").read_text().rstrip("\n")
        except (FileNotFoundError, ProcessLookupError):
            continue
    return found


def status_field(text, key):
    for line in text.splitlines():
        name, _, value = line.partition(":")
        if name == key:
            return value.strip()
    raise KeyError(key)


def allowed_cpus(proc, pid, tid):
    """The CPUs thread `tid` of `pid` may run on (Cpus_allowed_list of its status)."""
    text = (Path(proc) / str(pid) / "task" / str(tid) / "status").read_text()
    return parse_cpu_list(status_field(text, "Cpus_allowed_list"))


def stat_cpus(text, cpus):
    """{cpu: {field: ticks}} of /proc/stat's cpuN lines of `cpus`."""
    wanted = {f"cpu{cpu}": cpu for cpu in cpus}
    found = {}
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] in wanted:
            found[wanted[fields[0]]] = dict(zip(STAT_FIELDS, map(int, fields[1:1 + len(STAT_FIELDS)])))
    missing = sorted(set(cpus) - set(found))
    require(not missing, f"/proc/stat has no line of CPUs {cpu_list(missing)}")
    return found


def schedstat_cpus(text, cpus):
    """{cpu: rq_cpu_time ns} of /proc/schedstat's cpuN lines of `cpus` (versions 15 and 16 only)."""
    lines = text.splitlines()
    version = lines[0].split() if lines else []
    require(len(version) == 2 and version[0] == "version" and version[1] in SCHEDSTAT_VERSIONS,
            f"/proc/schedstat starts {lines[0] if lines else ''!r}, not version {' or '.join(SCHEDSTAT_VERSIONS)}")
    wanted = {f"cpu{cpu}": cpu for cpu in cpus}
    found = {}
    for line in lines[1:]:
        fields = line.split()
        if fields and fields[0] in wanted:
            require(len(fields) == 1 + SCHEDSTAT_CPU_FIELDS,
                    f"/proc/schedstat line {line!r} has {len(fields) - 1} fields, not {SCHEDSTAT_CPU_FIELDS}")
            found[wanted[fields[0]]] = int(fields[RQ_CPU_TIME])
    missing = sorted(set(cpus) - set(found))
    require(not missing, f"/proc/schedstat has no line of CPUs {cpu_list(missing)}")
    return found


def sample(proc, pid, cpus, clock=time.time):
    """One sample: the CLOCK_REALTIME time, the pinned CPUs' /proc/stat and /proc/schedstat
    rq_cpu_time, and every QEMU thread's run and wait ns (schedstat) and nonvoluntary context switches."""
    proc = Path(proc)
    now = clock()
    stat = (proc / "stat").read_text()
    boot = next((int(line.split()[1]) for line in stat.splitlines() if line.startswith("btime ")), None)
    sampled = dict(time=now, boot=boot, cpus=stat_cpus(stat, cpus),
                   rq_cpu_time=schedstat_cpus((proc / "schedstat").read_text(), cpus), threads={}, gaps=[])
    for task in (proc / str(pid) / "task").iterdir():
        try:
            comm = (task / "comm").read_text().rstrip("\n")
            # Field 22 identifies a task's start, even when the kernel reuses its TID.
            try:
                starttime = int((task / "stat").read_text().rpartition(")")[2].split()[19])
            except FileNotFoundError:
                starttime = None
            run_ns, wait_ns = map(int, (task / "schedstat").read_text().split()[:2])
            status = (task / "status").read_text()
            switches = int(status_field(status, "nonvoluntary_ctxt_switches"))
            try:
                affinity = sorted(parse_cpu_list(status_field(status, "Cpus_allowed_list")))
            except (KeyError, ValueError):
                affinity = []
        except (FileNotFoundError, ProcessLookupError):
            sampled["gaps"].append(int(task.name))
            continue
        sampled["threads"][int(task.name)] = dict(comm=comm, starttime=starttime, run_ns=run_ns,
                                                  wait_ns=wait_ns, nonvoluntary=switches, affinity=affinity)
    return sampled


class Sampler(threading.Thread):
    """Samples QEMU `pid` and the pinned `cpus` about every `interval` s while the
    `with` block runs (one sample at its start and one at its end); reads only."""

    def __init__(self, pid, cpus, proc=Path("/proc"), interval=SAMPLE_SECONDS, clock=time.time,
                 monotonic=time.monotonic):
        super().__init__(daemon=True)
        self.pid, self.cpus, self.proc, self.interval, self.clock = pid, list(cpus), Path(proc), interval, clock
        self.monotonic = monotonic
        self.stopped = threading.Event()
        self.samples, self.errors = [], []

    def sample(self):
        try:
            before = self.monotonic()
            observed = sample(self.proc, self.pid, self.cpus, self.clock)
            observed["time_after"] = self.clock()
            observed["monotonic_before"] = before
            observed["monotonic_after"] = self.monotonic()
            self.samples.append(observed)
        except Exception as error:
            self.errors.append(str(error) or type(error).__name__)

    def run(self):
        while not self.stopped.wait(self.interval):
            self.sample()

    def __enter__(self):
        self.sample()
        self.start()
        return self

    def __exit__(self, *_):
        self.stopped.set()
        self.join()
        self.sample()


def window_interval(samples, start, end):
    """The first sample at or after `start` and the last at or before `end`, or None
    if fewer than two samples lie in the window."""
    inside = [s for s in samples if start <= s["time"] <= end]
    return (inside[0], inside[-1], len(inside)) if len(inside) >= 2 else None


def intrusion(samples, windows, vcpus, emulator, clk_tck):
    """Per guest window {name, start, end} (CLOCK_REALTIME): per pinned CPU, busy_us (its
    user+nice+system+irq+softirq time from /proc/stat, tick-sampled at CLK_TCK) and foreign_us (busy_us
    minus qemu_us, the exact schedstat run time of the QEMU threads pinned there), next to rq_busy_us (the
    CPU's /proc/schedstat rq_cpu_time, exact ns that non-idle tasks ran there, but credited when a task
    switches out, so a task on the CPU at an interval edge moves its current run into a later interval)
    and rq_foreign_us (rq_busy_us minus qemu_us); and per QEMU thread (vCPU or emulator) the run-queue
    wait ns and nonvoluntary context switches.
    `incomplete` identifies intervals where observed thread totals omit unknown activity; in those
    windows foreign_us and rq_foreign_us are residuals after observed QEMU time, not precise foreign-only
    values.
    QEMU spawns and retires emulator threads (thread-pool workers) routinely: a thread that is not a
    vCPU thread and whose every observation in the window is pinned to exactly the emulator CPU can
    only have run there, so its appearance, disappearance or identity change goes into
    `emulator_churn` instead and leaves the window sampled; the emulator CPU's entry then carries
    bound="upper", as its foreign_us and rq_foreign_us count the thread's unobserved run time as foreign.
    Such a thread that exits while a sample reads its /proc files (a sampling gap of a thread read whole
    earlier in the window) has exited: it counts up to its last whole read and is listed in
    `vanished_mid_read` (tid, comm, last_read, vanished), with the same bound. Every other sampling gap (a
    vCPU thread, one not confined to the emulator CPU, or one never read whole before) is incomplete."""
    pinned = [*vcpus, emulator]
    result = []
    for window in windows:
        entry = dict(name=window["name"], start=window["start"], end=window["end"])
        interval = window_interval(samples, window["start"], window["end"])
        if interval is None:
            result.append(dict(entry, status="unsampled"))
            continue
        first, last, count = interval
        qemu_us = dict.fromkeys(pinned, 0.0)
        per_thread = []
        inside = [s for s in samples if window["start"] <= s["time"] <= window["end"]]
        def emulator_only(observed):
            return all(o.get("affinity") == [emulator] and not VCPU_THREAD.match(o["comm"]) for o in observed)

        incomplete, vanished = [], []
        for index, s in enumerate(inside):
            for tid in s.get("gaps", []):
                earlier = [t for t in inside[:index] if tid in t["threads"]]
                if earlier and emulator_only(t["threads"][tid] for t in inside if tid in t["threads"]):
                    vanished.append(dict(tid=tid, comm=earlier[-1]["threads"][tid]["comm"],
                                         last_read=earlier[-1]["time"], vanished=s["time"]))
                else:
                    incomplete.append(dict(tid=tid, start=s["time"], end=s["time"], reason="thread sampling gap"))
        emulator_churn = []
        counters = ("run_ns", "wait_ns", "nonvoluntary")
        tids = sorted({tid for s in inside for tid in s["threads"]})
        for tid in tids:
            segments = []
            events = []
            active = None
            for index, s in enumerate(inside):
                current = s["threads"].get(tid)
                if current is None:
                    if active is not None:
                        events.append(dict(tid=tid, comm=active[1]["comm"], start=inside[index - 1]["time"],
                                           end=s["time"], reason="thread disappeared"))
                        active = None
                    continue
                if active is not None:
                    previous = active[1]
                    changed = (current.get("starttime") != previous.get("starttime") or
                               current["comm"] != previous["comm"] or
                               any(current[key] < previous[key] for key in counters))
                    if changed:
                        events.append(dict(tid=tid, comm=previous["comm"], start=inside[index - 1]["time"],
                                           end=s["time"], reason="thread identity changed"))
                        active = None
                if active is None:
                    # A first observation cannot establish where the thread ran earlier,
                    # even when its start time proves it was born inside the window.
                    if index:
                        events.append(dict(tid=tid, comm=current["comm"], start=inside[index - 1]["time"],
                                           end=s["time"], reason="thread prior activity uncertain"))
                    active = [current, current, [current.get("affinity", [])], s["time"], s["time"]]
                    segments.append(active)
                else:
                    active[1] = current
                    active[2].append(current.get("affinity", []))
                    active[4] = s["time"]
            if emulator_only(s["threads"][tid] for s in inside if tid in s["threads"]):
                emulator_churn += events
            else:
                incomplete += [{key: value for key, value in event.items() if key != "comm"} for event in events]
            for before, after, affinities, start, end in segments:
                affinity = affinities[0]
                cpu = (affinity[0] if len(affinity) == 1 and affinity[0] in pinned
                       and all(other == affinity for other in affinities) else None)
                run_ns = after["run_ns"] - before["run_ns"]
                if cpu is None:
                    incomplete.append(dict(tid=tid, start=start, end=end, reason="thread affinity uncertain"))
                else:
                    qemu_us[cpu] += run_ns / 1000
                match = VCPU_THREAD.match(after["comm"])
                per_thread.append(dict(tid=tid, comm=after["comm"], role="vcpu" if match else "emulator",
                                       vcpu=int(match.group(1)) if match else None, cpu=cpu, run_ns=run_ns,
                                       wait_ns=after["wait_ns"] - before["wait_ns"],
                                       nonvoluntary_switches=after["nonvoluntary"] - before["nonvoluntary"]))
        cpus = {}
        for cpu in pinned:
            ticks = sum(last["cpus"][cpu][key] - first["cpus"][cpu][key] for key in BUSY)
            busy_us = ticks * 1_000_000 / clk_tck
            rq_busy_us = (last["rq_cpu_time"][cpu] - first["rq_cpu_time"][cpu]) / 1000
            cpus[str(cpu)] = dict(role="emulator" if cpu == emulator else "vcpu", busy_us=round(busy_us),
                                  qemu_us=round(qemu_us[cpu]), foreign_us=round(busy_us - qemu_us[cpu]),
                                  rq_busy_us=round(rq_busy_us), rq_foreign_us=round(rq_busy_us - qemu_us[cpu]))
        if emulator_churn or vanished:
            cpus[str(emulator)]["bound"] = "upper"
        report = dict(entry, status="incomplete" if incomplete else "sampled",
                      interval=dict(start=first["time"], end=last["time"], samples=count),
                      cpus=cpus, threads=per_thread)
        if incomplete:
            report["incomplete"] = incomplete
        if emulator_churn:
            report["emulator_churn"] = emulator_churn
        if vanished:
            report["vanished_mid_read"] = vanished
        result.append(report)
    return result


def clock_alignment(before, after, samples):
    """Bound host minus guest realtime at both probes; reject detectable clock steps and drift."""
    result = dict(adequate=False, before=before, after=after, max_uncertainty=CLOCK_UNCERTAINTY,
                  max_wall_step=CLOCK_JUMP,
                  assumption="offset stays within probe bounds between probes; transient guest clock steps are unobserved")
    try:
        probes = [before, after]
        bounds = []
        for probe in probes:
            guest = probe["guest"]
            values = [probe[k] for k in ("host_before", "host_after", "host_monotonic_before", "host_monotonic_after")]
            values += [guest[k] for k in ("realtime", "monotonic_before", "monotonic_after")]
            if not all(type(v) in (int, float) and math.isfinite(v) for v in values):
                raise ValueError("invalid clock reading")
            h0, h1, m0, m1, g, gm0, gm1 = values
            if h1 < h0 or m1 < m0 or gm1 < gm0 or abs((h1 - h0) - (m1 - m0)) > CLOCK_JUMP:
                raise ValueError("invalid probe or host wall-clock step")
            # Allow for wall-clock movement too small to trip the monotonic check.
            bounds.append((h0 - g - CLOCK_JUMP, h1 - g + CLOCK_JUMP))
        def check_wall(points):
            if any(not all(type(v) in (int, float) and math.isfinite(v) for v in point)
                   or point[2] < point[1] for point in points):
                raise ValueError("invalid sample clock reading")
            for (wall0, mono0, mono1), (wall1, mono2, mono3) in zip(points, points[1:]):
                elapsed = wall1 - wall0
                if mono2 < mono0 or elapsed < mono2 - mono1 - CLOCK_JUMP or elapsed > mono3 - mono0 + CLOCK_JUMP:
                    raise ValueError("wall-clock step or invalid monotonic order")
        check_wall([(p["guest"]["realtime"], p["guest"]["monotonic_before"],
                     p["guest"]["monotonic_after"]) for p in probes])
        host_points = [(before["host_before"], before["host_monotonic_before"], before["host_monotonic_after"])]
        for s in samples:
            duration = s["monotonic_after"] - s["monotonic_before"]
            if not 0 <= s["time_after"] - s["time"] <= duration + CLOCK_JUMP:
                raise ValueError("invalid sample read bounds or host wall-clock step")
        host_points += [(s["time"], s["monotonic_before"], s["monotonic_after"]) for s in samples]
        host_points += [(after["host_after"], after["host_monotonic_before"], after["host_monotonic_after"])]
        check_wall(host_points)
        low = min(b[0] for b in bounds)
        high = max(b[1] for b in bounds)
        drift = max(abs(bounds[1][1] - bounds[0][0]), abs(bounds[0][1] - bounds[1][0]))
        uncertainty = (high - low) / 2
        result.update(offset_bounds=bounds, offset=(low + high) / 2, uncertainty=uncertainty,
                      drift_bound=drift)
        if uncertainty > CLOCK_UNCERTAINTY or drift > CLOCK_UNCERTAINTY:
            raise ValueError("clock offset uncertainty or drift exceeds limit")
        result["adequate"] = True
    except (KeyError, TypeError, ValueError) as error:
        result["reason"] = str(error) or "missing clock probe"
    return result


def guest_beside(host, points):
    """Put each measured point's guest vCPU counts (its record's stack "vcpus": per guest CPU n the window's local
    timer interrupts and steal, the ntcp-owner-residence diagnostic's) beside vCPU n's host CPU (host["vcpus"][n])
    in that window's intrusion record (host_report()), as its cpus[<cpu>]["guest"] = dict(vcpu=n, loc, steal_ticks,
    steal_us), next to its rq_foreign_us. A window the host did not sample has no CPUs to put them beside; a guest
    CPU the run has no vCPU for is refused."""
    windows = {w["name"]: w for w in host["windows"] if w.get("status") != "unsampled"}
    for point in points:
        guest = (point.get("stack") or {}).get("vcpus")
        window = windows.get(point.get("window"))
        if not guest or window is None:
            continue
        for vcpu, row in guest["cpus"].items():
            require(int(vcpu) < len(host["vcpus"]), f"guest CPU {vcpu} of window {point['window']} has no vCPU "
                    f"(--measure-cpus {host['vcpus']})")
            window["cpus"][str(host["vcpus"][int(vcpu)])]["guest"] = dict(vcpu=int(vcpu), **row)


def host_report(sampler, windows, vcpus, emulator, clk_tck=None, alignment=None):
    """Convert only bounded guest windows, keeping uncertain edges outside the sampled interval.
    Each window's busy_us/foreign_us are tick-sampled (/proc/stat), rq_busy_us/rq_foreign_us and
    qemu_us exact (schedstat); see intrusion()."""
    clk_tck = clk_tck or os.sysconf("SC_CLK_TCK")
    alignment = alignment or dict(adequate=False, reason="clock alignment unavailable")
    output = []
    for window in windows:
        start, end = window.get("start"), window.get("end")
        entry = dict(name=window.get("name"), guest_start=start, guest_end=end)
        valid = (type(start) in (int, float) and type(end) in (int, float)
                 and math.isfinite(start) and math.isfinite(end) and start < end)
        if alignment["adequate"] and valid:
            g0, g1 = alignment["before"]["guest"]["realtime"], alignment["after"]["guest"]["realtime"]
            if g0 <= start and end <= g1:
                offset, uncertainty = alignment["offset"], alignment["uncertainty"]
                safe_start, safe_end = start + offset + uncertainty, end + offset - uncertainty
                # Include only reads bounded by the conservative window, allowing for small wall steps.
                inside = [s for s in sampler.samples
                          if s["time"] - CLOCK_JUMP >= safe_start and s["time_after"] + CLOCK_JUMP <= safe_end]
                calculated = intrusion(inside, [dict(name=entry["name"], start=safe_start, end=safe_end)],
                                       vcpus, emulator, clk_tck)[0]
                if "interval" in calculated:
                    calculated["interval"]["last_read_end"] = inside[-1]["time_after"]
                # intrusion's input edges are conservative bounds, not exact converted guest edges.
                calculated.pop("start")
                calculated.pop("end")
                calculated.update(entry, safe_start=safe_start, safe_end=safe_end)
                output.append(calculated)
                continue
        output.append(dict(entry, status="unsampled", reason="clock alignment inadequate or invalid window outside probes"))
    complete = (alignment["adequate"] and not sampler.errors and bool(output)
                and all(w["status"] == "sampled" for w in output))
    return dict(clock="CLOCK_REALTIME", clk_tck=clk_tck, vcpus=list(vcpus), emulator=emulator,
                samples=len(sampler.samples), errors=list(sampler.errors), alignment=alignment, windows=output,
                complete=complete, sample_interval_seconds=getattr(sampler, "interval", SAMPLE_SECONDS),
                limitations="Complete means every window has usable interior samples and no detected sampling "
                            "failures or attribution gaps; it does not mean full-window coverage. Emulator-only QEMU "
                            "threads that come and go (emulator_churn), or exit while a sample reads them "
                            "(vanished_mid_read), leave a window complete but make the emulator "
                            "CPU's foreign_us and rq_foreign_us upper bounds (bound=upper). busy_us is /proc/stat "
                            "time sampled at clk_tck ticks, so foreign_us = busy_us - qemu_us is no bound either way "
                            "on a mostly idle CPU; rq_busy_us is /proc/schedstat rq_cpu_time, exact ns of non-idle "
                            "tasks but credited when a task switches out, so a run spanning a sample moves into a "
                            "later interval; qemu_us is exact schedstat thread run time. Sample times mark "
                            "the start of counter reads, which occur over time. Clock bounds depend on the stated "
                            "offset assumption; short-lived threads and transient clock steps may be missed.")
