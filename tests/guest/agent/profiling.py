"""Flamegraphs in the guest: perf over running processes from the observer CPU,
perf script, inferno's collapse and flamegraph, and the analysis of folded stacks.

The case phase runs the pipeline for a plugin (plugin.Context.profile) on the
server's processes and the stack's daemon; the plugin's verdict analyses the
folded stacks with parse_folded() and count() against frame patterns, its own
and its stack's (stacks.frames). perf is the guest system's own (it matches
the guest kernel); inferno comes from the framework's profileTools root, which
a case gets when it records a flamegraph (plugin.HostPlugin.flamegraph).
Moved from benchmarks/tensorflow-serving/tests/runtime_guest.py (flamegraph,
sample) and tfs_live.py (parse_folded, samples_by_pid) at fd8ed93c.

A profile point's window (plugin.Context.profile_window, load.Sweep) gets a
WindowProfile instead: from the observer CPU, perf stat of every owner's CPU and
perf record of call graphs on one owner's CPU (sampling cycles where the guest has
a hardware PMU, else cpu-clock, labelled a fallback), both running until stopped right
after the window's run, then perf report, perf script and inferno over the load
loop's time alone (harness/perf_report.py reads what it writes).

Standard library only (the agent's Python).
"""
import collections
import os
from signal import SIGINT
from pathlib import Path
import re
import time

from plugin import PROFILE_RECORD_GRACE_SECONDS, PROFILE_SCRIPT_SECONDS, PROFILE_TOOL_SECONDS
from process import require

# Kernel settings for symbolized kernel frames and unprivileged sampling, kept until
# the record is written and restored by the guest system (System.cleanup at the latest).
SYSCTLS = {"kernel.perf_event_paranoid": "-1", "kernel.kptr_restrict": "0"}
SCRIPT_FIELDS = "comm,pid,tid,time,event,ip,sym,dso"
PERF = "perf"
COLLAPSE = "bin/inferno-collapse-perf"
FLAMEGRAPH = "bin/inferno-flamegraph"
# A stack's user-space part ends at its first kernel entry frame (system call,
# interrupt or exception, a new kernel thread).
KERNEL_ENTRY = re.compile(r"^(entry_SYSCALL_64[a-z_]*|asm_[a-z_]+|ret_from_fork[a-z_]*)$")
# The header line of a sample in perf script's output: 'comm pid/tid time: ...'.
HEADER = re.compile(r"^\S.*?\s(\d+)/(\d+)\s")


def executable(proc, pid):
    """The executable name of process <pid> (perf truncates its comm to 15 characters)."""
    try:
        return Path(os.readlink(Path(proc) / str(pid) / "exe")).name
    except OSError:
        return None


def samples_by_pid(lines):
    """Samples per process id in perf script output with the pid field."""
    counts = collections.Counter()
    for line in lines:
        if line[:1] not in ("", " ", "\t", "\n"):
            match = HEADER.match(line)
            if match:
                counts[int(match.group(1))] += 1
    return counts


def parse_folded(text):
    """Folded stacks ('comm;frame;... count' per line) as [(frames, count)]."""
    stacks = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        stack, _, count = line.rpartition(" ")
        require(stack and count.isdigit(), f"folded line {number} is not 'stack count': {line[:200]!r}")
        stacks.append((stack.split(";"), int(count)))
    return stacks


def user_part(frames):
    """The frames of a stack (comm first) before its first kernel entry, comm left out."""
    frames = frames[1:]
    for index, frame in enumerate(frames):
        if KERNEL_ENTRY.match(frame):
            return frames[:index]
    return frames


def count(stacks, frames):
    """Samples per Frame label (stacks.frames.Frame: label, pattern, kernel) of the parsed
    folded stacks: a stack counts once for a pattern found in its frames, joined by ';'
    (all of them for kernel frames, else its user-space part only)."""
    whole = [(";".join(f[1:]), n) for f, n in stacks]
    user = [(";".join(user_part(f)), n) for f, n in stacks]
    found = {}
    for frame in frames:
        pattern = re.compile(frame.pattern)
        found[frame.label] = sum(n for text, n in (whole if frame.kernel else user) if pattern.search(text))
    return found


def analyze(stacks, frames, top=15):
    """Samples, samples per frame label and the hottest frames of parsed folded stacks."""
    leaf, inclusive, threads = collections.Counter(), collections.Counter(), collections.Counter()
    for f, n in stacks:
        threads[f[0]] += n
        leaf[f[-1]] += n
        for name in set(f[1:]):
            inclusive[name] += n
    return dict(samples=sum(n for _, n in stacks), stacks=len(stacks), matches=count(stacks, frames),
                patterns={frame.label: frame.pattern for frame in frames}, threads=dict(threads.most_common(top)),
                top_leaf=leaf.most_common(top), top_inclusive=inclusive.most_common(top))


class Profiler:
    """The pipeline on the guest system (case.System): `tools` is the profileTools root,
    `observer` the observer CPUs, `work` a scratch directory for perf's data."""

    def __init__(self, system, tools, observer, work, perf=None):
        self.system, self.tools, self.observer, self.work = system, Path(tools), list(observer), Path(work)
        self.perf = perf or PERF

    def record(self, targets, name, directory, title, seconds, event="cpu-clock", frequency=499,
               call_graph="dwarf", mmap="64M"):
        """perf record of the processes `targets` ({pid: role}) for `seconds`, then
        <directory>/<name>.folded and .svg. Returns the record: argv, exit status,
        seconds, targets {pid: {role, command}}, samples per pid, the sampled
        commands, sizes and the two paths."""
        directory, work = Path(directory), self.work / name
        directory.mkdir(parents=True, exist_ok=True)
        work.mkdir(parents=True, exist_ok=True)
        targets = {int(pid): dict(role=role, command=executable(self.system.proc, pid)) for pid, role in targets.items()}
        require(targets, "nothing to profile")
        for key, value in SYSCTLS.items():
            self.system.set_sysctl(key, value)
        data, script = work / "perf.data", work / "perf.script"
        argv = self.system.pinned(self.observer, [
            self.perf, "record", "-e", event, "-F", str(frequency), "--call-graph", call_graph, "-m", mmap,
            "-p", ",".join(map(str, targets)), "-o", str(data), "--", "sleep", str(seconds)])
        started = time.monotonic()
        code, log = self.system.run(argv, "perf-record", seconds + PROFILE_RECORD_GRACE_SECONDS)
        result = dict(argv=argv, exit_status=code, seconds=round(time.monotonic() - started, 3),
                      targets={str(pid): t for pid, t in targets.items()},
                      data_bytes=data.stat().st_size if data.exists() else None)
        require(code == 0 and data.exists(), f"perf record failed ({code}): {log[-2000:]}")
        code, log = self.system.run([self.perf, "script", "-i", str(data), "-F", SCRIPT_FIELDS, "--no-inline"],
                                    "perf-script", PROFILE_SCRIPT_SECONDS, stdout=script)
        self.system.restore_sysctls()
        require(code == 0, f"perf script failed ({code}): {log[-2000:]}")
        with script.open(errors="replace") as lines:
            by_pid = samples_by_pid(lines)
        result.update(script_bytes=script.stat().st_size, samples_by_pid={str(p): by_pid.get(p, 0) for p in targets},
                      commands=[t["command"] for p, t in targets.items() if by_pid.get(p)])
        folded, svg = directory / f"{name}.folded", directory / f"{name}.svg"
        for argv, output, label in (([str(self.tools / COLLAPSE), str(script)], folded, "collapse-perf"),
                                    ([str(self.tools / FLAMEGRAPH), "--title", title, str(folded)], svg, "flamegraph")):
            code, log = self.system.run(argv, label, PROFILE_TOOL_SECONDS, stdout=output)
            require(code == 0, f"{label} failed ({code}): {log[-2000:]}")
        result.update(folded=str(folded), svg=str(svg), folded_bytes=folded.stat().st_size,
                      svg_bytes=svg.stat().st_size)
        return result


# A profile window's perf: the hardware counters perf stat counts on each owner's CPU, its interval,
# the sampling event of perf record on the profiled owner's CPU (cycles where the guest has a hardware
# PMU; else cpu-clock, the guest's hrtimer, a labelled fallback, and no perf stat runs: there is
# nothing it could count) and its rate, its call graphs (DWARF: release builds keep .eh_frame, not
# frame pointers) and its clock (CLOCK_REALTIME, the load loop's).
WINDOW_COUNTERS = ("instructions", "cycles")
WINDOW_STAT_INTERVAL_MS = 1000
WINDOW_EVENTS = dict(hardware="cycles", fallback="cpu-clock")
WINDOW_FREQUENCY, WINDOW_CALL_GRAPH, WINDOW_MMAP = 499, "dwarf", "64M"
WINDOW_CLOCK = "realtime"
# The x86 kernel registers its core PMU as event source "cpu" only once it found hardware counters
# (arch/x86/events/core.c init_hw_perf_events); in a KVM guest without a virtual PMU (-cpu host,pmu=off,
# or the host's kvm.enable_pmu=N) it logs "no PMU driver, software events only" and registers none.
# caps/pmu_name names the counters' model (e.g. skylake).
PMU_DEVICE = "sys/bus/event_source/devices/cpu"
# How long perf gets to start counting before the window's run, and perf's exit status once SIGINT
# stopped it (perf 6.12: 128 + SIGINT, for record and stat alike).
WINDOW_START_SECONDS = 1.0
STOPPED_BY_SIGINT = 128 + SIGINT
# perf report's flat table of the samples (self time per shared object and symbol, sample counts),
# and its samples per thread.
REPORT_ARGS = ("--stdio", "--no-children", "-g", "none", "-n", "--percent-limit", "0")
WINDOW_FILES = dict(stat="perf-stat.csv", report="perf-report.txt", threads="perf-threads.txt",
                    folded="perf.folded", svg="perf.svg")
# perf report --header-only's first and last sample times (CLOCK_REALTIME with WINDOW_CLOCK); perf
# record -a takes a while to start (it first describes every process), so the samples must be shown to
# cover the load loop: the first one at its start at the latest, the last within COVER_SECONDS of its end
# (an owner's busy-polling CPU never idles).
SAMPLE_TIME = re.compile(r"^# time of (first|last) sample : (\d+\.\d+)\s*$", re.M)
COVER_SECONDS = 0.5


def guest_pmu(root):
    """{available, device, name}: whether the guest kernel under `root` has a hardware PMU (PMU_DEVICE)."""
    device = Path(root) / PMU_DEVICE
    name = device / "caps" / "pmu_name"
    return dict(available=device.is_dir(), device=f"/{PMU_DEVICE}",
                name=name.read_text().strip() if name.is_file() else None)


def sample_span(text):
    """{first, last} sample times of perf report --header-only's text."""
    found = {kind: float(value) for kind, value in SAMPLE_TIME.findall(text)}
    require(set(found) == {"first", "last"}, f"perf's header names no first and last sample time: {text[-1000:]}")
    return found


class WindowProfile:
    """perf on a stack's owners over one measure window, on the guest system (case.System): perf stat
    of WINDOW_COUNTERS per CPU of `owner_cpus` every WINDOW_STAT_INTERVAL_MS and perf record of call
    graphs on owner `owner`'s CPU (owner_cpus[owner]; cycles with the guest's hardware PMU, guest_pmu(),
    else cpu-clock, a fallback the record names), both from the observer CPUs `observer`, started
    by start() and stopped (SIGINT) by stop(); report() writes WINDOW_FILES (but stat without a PMU)
    under `directory` from the samples of the load loop alone. `tools` is the profileTools root, `work` a scratch directory
    for perf's data, `executable` the server's executable name (its samples' shared object), `place`
    where `directory` is in the case's results (the record's `directory`, e.g. profile/<window>)."""

    def __init__(self, system, tools, observer, owner_cpus, owner, directory, work, executable, place, perf=None,
                 clock=time.time, sleep=time.sleep):
        self.system, self.tools, self.observer = system, Path(tools), list(observer)
        self.owner_cpus, self.owner = list(owner_cpus), owner
        require(0 <= owner < len(self.owner_cpus), f"owner {owner} of {len(self.owner_cpus)} owners")
        self.cpu = self.owner_cpus[owner]
        require(not set(self.observer) & set(self.owner_cpus),
                f"observer CPUs {self.observer} are owners' CPUs {self.owner_cpus}")
        self.directory, self.work, self.executable, self.place = Path(directory), Path(work), executable, place
        self.perf, self.clock, self.sleep = perf or PERF, clock, sleep
        self.data = self.work / "perf.data"
        self.procs, self.record = {}, None
        self.pmu = guest_pmu(system.root)
        self.event = WINDOW_EVENTS["hardware" if self.pmu["available"] else "fallback"]
        self.files = {name: file for name, file in WINDOW_FILES.items() if name != "stat" or self.pmu["available"]}

    def start(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)
        for key, value in SYSCTLS.items():
            self.system.set_sysctl(key, value)
        cpus = ",".join(map(str, self.owner_cpus))
        stat = self.directory / WINDOW_FILES["stat"]
        argv = dict(record=self.system.pinned(self.observer, [
            self.perf, "record", "-e", self.event, "-F", str(WINDOW_FREQUENCY), "-a", "-C", str(self.cpu),
            "--call-graph", WINDOW_CALL_GRAPH, "-m", WINDOW_MMAP, "-k", WINDOW_CLOCK, "-o", str(self.data)]))
        if self.pmu["available"]:
            argv["stat"] = self.system.pinned(self.observer, [
                self.perf, "stat", "-A", "-a", "-C", cpus, "-e", ",".join(WINDOW_COUNTERS), "-I",
                str(WINDOW_STAT_INTERVAL_MS), "-x", ",", "-o", str(stat)])
        self.record = dict(directory=self.place, owner=self.owner, cpu=self.cpu, owner_cpus=self.owner_cpus, observer=self.observer,
                           executable=self.executable, counters=list(WINDOW_COUNTERS),
                           stat_interval_ms=WINDOW_STAT_INTERVAL_MS, pmu=self.pmu, event=self.event,
                           event_fallback=not self.pmu["available"], frequency=WINDOW_FREQUENCY,
                           call_graph=WINDOW_CALL_GRAPH, clock=WINDOW_CLOCK, argv=argv)
        # perf stat's intervals count from its start (CLOCK_REALTIME just before it).
        self.record["stat_started"] = self.clock()
        for name in ("stat", "record"):
            if name in argv:
                self.procs[name] = self.system.start(argv[name], f"perf-{name}")
        self.sleep(WINDOW_START_SECONDS)
        for name, (proc, log) in self.procs.items():
            require(proc.poll() is None, f"perf {name} exited ({proc.returncode}) as it started: "
                    f"{Path(log).read_text(errors='replace')[-2000:]}")
        return self

    def stop(self):
        """SIGINT to both, right after the window's run; each must exit as perf does then (STOPPED_BY_SIGINT)."""
        self.record["stopped"] = self.clock()
        codes = {}
        for name, (proc, _) in self.procs.items():
            self.system.signal(proc, SIGINT)
        for name, (proc, log) in self.procs.items():
            codes[name] = self.system.wait(proc, PROFILE_RECORD_GRACE_SECONDS)
        self.record["exit_status"] = codes
        for name, code in codes.items():
            require(code == STOPPED_BY_SIGINT, f"perf {name} exited {code} on SIGINT, not {STOPPED_BY_SIGINT}: "
                    f"{Path(self.procs[name][1]).read_text(errors='replace')[-2000:]}")
        require(self.data.exists(), "perf record wrote no data")

    def report(self, start, end):
        """perf report (WINDOW_FILES report: per shared object and symbol; threads: per thread), perf script
        and inferno's folded stacks and flamegraph of the samples between `start` and `end` (CLOCK_REALTIME
        seconds: the load loop); returns the record."""
        require("exit_status" in self.record, "the profile was not stopped")
        span = f"{start:.6f},{end:.6f}"
        files = {name: self.directory / file for name, file in self.files.items()}
        self.record.update(loop=dict(start=start, end=end), data_bytes=self.data.stat().st_size)
        code, log = self.system.run([self.perf, "report", "-i", str(self.data), "--header-only"], "perf-header",
                                    PROFILE_TOOL_SECONDS)
        require(code == 0, f"perf report --header-only failed ({code}): {log[-2000:]}")
        samples = self.record["samples"] = sample_span(log)
        require(samples["first"] <= start and samples["last"] >= end - COVER_SECONDS,
                f"perf sampled from {samples['first']:.3f} to {samples['last']:.3f}, not all of the load loop "
                f"{start:.3f} to {end:.3f}")
        for name, sort in (("report", "dso,sym"), ("threads", "pid")):
            code, log = self.system.run([self.perf, "report", "-i", str(self.data), *REPORT_ARGS, "--sort", sort,
                                         "--time", span], f"perf-report-{name}", PROFILE_TOOL_SECONDS,
                                        stdout=files[name])
            require(code == 0, f"perf report --sort {sort} failed ({code}): {log[-2000:]}")
        script = self.work / "perf.script"
        code, log = self.system.run([self.perf, "script", "-i", str(self.data), "-F", SCRIPT_FIELDS, "--no-inline",
                                     "--time", span], "perf-script", PROFILE_SCRIPT_SECONDS, stdout=script)
        self.system.restore_sysctls()
        require(code == 0, f"perf script failed ({code}): {log[-2000:]}")
        title = (f"{self.executable}: owner {self.owner} (CPU {self.cpu}), {self.event} {WINDOW_FREQUENCY} Hz"
                 + ("" if self.pmu["available"] else " (fallback: the guest has no PMU)"))
        for argv, output, label in (([str(self.tools / COLLAPSE), str(script)], files["folded"], "collapse-perf"),
                                    ([str(self.tools / FLAMEGRAPH), "--title", title, str(files["folded"])],
                                     files["svg"], "flamegraph")):
            code, log = self.system.run(argv, label, PROFILE_TOOL_SECONDS, stdout=output)
            require(code == 0, f"{label} failed ({code}): {log[-2000:]}")
        self.record.update(script_bytes=script.stat().st_size, files=dict(self.files),
                           sizes={name: path.stat().st_size for name, path in files.items()})
        return self.record
