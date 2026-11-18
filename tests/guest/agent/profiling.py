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
WindowProfile instead: from the observer CPU, perf stat of every owner's CPU until
stopped right after the window's run, and a bounded perf record of call graphs on one
owner's CPU inside the window's load loop (sampling cycles where the guest has a
hardware PMU, else cpu-clock, labelled a fallback; the owner given, or the one a
plugin's choice names once the window's connections are up); then perf report's self samples per
symbol (harness/perf_report.py reads what it writes) and the record kept, gzipped, for
call graphs on demand: no perf script, no inferno.

Standard library only (the agent's Python).
"""
import collections
import gzip
import os
from signal import SIGINT
from pathlib import Path
import re
import shutil
import struct
import threading
import time

import perf_report
from plugin import (PROFILE_COUNTERS, PROFILE_RECORD_GRACE_SECONDS, PROFILE_SCRIPT_SECONDS, PROFILE_TOOL_SECONDS,
                    PROFILE_WINDOW_STOP_SECONDS, PROFILE_WINDOW_TOOL_SECONDS)
from process import Failure, require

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


def executable_path(proc, pid):
    """The executable of process <pid>, None if unknown."""
    try:
        return Path(os.readlink(Path(proc) / str(pid) / "exe"))
    except OSError:
        return None


def executable(proc, pid):
    """The executable name of process <pid> (perf truncates its comm to 15 characters)."""
    path = executable_path(proc, pid)
    return None if path is None else path.name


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
# nothing it could count), its rate, its call graphs (DWARF with 16 KiB of user stack per sample:
# release builds keep .eh_frame, not frame pointers) and its clock: CLOCK_MONOTONIC, since the kernel
# refuses CLOCK_REALTIME for a hardware event (perf 6.12 on Linux 6.12: "wrong clockid (0)" for
# cycles with -k realtime); perf's header relates it to CLOCK_REALTIME, the load loop's (REFERENCE).
WINDOW_COUNTERS = ("instructions", "cycles")
WINDOW_STAT_INTERVAL_MS = 1000
WINDOW_EVENTS = dict(hardware="cycles", fallback="cpu-clock")
WINDOW_FREQUENCY, WINDOW_CALL_GRAPH, WINDOW_MMAP = 999, "dwarf,16384", "64M"
WINDOW_CLOCK = "monotonic"
# The record is bounded: perf samples for WINDOW_RECORD_SECONDS from WINDOW_RECORD_DELAY_SECONDS after
# it starts (perf record -D over `sleep`), then exits by itself, inside the window's load loop: perf
# starts WINDOW_START_SECONDS before Xylem, whose loop begins once its connections are up and runs for
# load.WINDOW_SECONDS. 10 s at 999 Hz are ~10,000 samples (a group of 10% of them has a binomial
# standard error of 0.3%), ~170 MB of stack dumps that perf report reads in ~1.5 s (perf 6.12.58 on
# the build host, masstree-linux mtd). perf record writes no build-ids and no sample times with -z, so
# it writes perf.data raw and report() compresses it (gzip level 1: 4.9 MB of those 170 MB in 0.6 s).
WINDOW_RECORD_DELAY_SECONDS, WINDOW_RECORD_SECONDS = 5, 10
# The x86 kernel registers its core PMU as event source "cpu" only once it found hardware counters
# (arch/x86/events/core.c init_hw_perf_events); in a KVM guest without a virtual PMU (-cpu host,pmu=off,
# or the host's kvm.enable_pmu=N) it logs "no PMU driver, software events only" and registers none.
# caps/pmu_name names the counters' model (e.g. skylake).
PMU_DEVICE = "sys/bus/event_source/devices/cpu"
# A profile window with counters MISSES (--profile-counters misses, case["profile_counters"]) also counts
# the front end's and the data side's misses (MISS_EVENTS) on every owner's CPU, and samples them per symbol,
# none of them multiplexed. The guest's virtual PMU has the host's 8 general-purpose and 3 fixed counters
# (Guava: Xeon Gold 6230R, no SMT), and every guest event takes a host counter while its vCPU runs, where
# the host's NMI watchdog holds fixed counter 1 (cycles), so a guest's cycles takes a general-purpose one.
# What the host multiplexes the guest cannot see (its perf stat still reads 100%), so the layout must fit.
# perf stat of instructions (fixed 0), cycles and the 5 misses takes 6 general-purpose counters on each
# owner's CPU, the cycles record 1 more on the CPUs it samples: 7. A record sampling the misses beside it
# would take 6 more (cycles, the 5 misses; instructions a 7th once perf stat holds fixed 0): 12 or more on
# one CPU, which none has. So the window runs two passes, one after the other, and every owner is in both:
#   counting  perf stat of WINDOW_COUNTERS and the misses on every owner's CPU, bounded to its first
#             MISS_STAT_SECONDS (perf stat -- sleep, exits 0 by itself), around the cycles record
#             (WINDOW_RECORD_DELAY_SECONDS to + WINDOW_RECORD_SECONDS), so the counts per request and the
#             cycles per symbol are of one span; every interval of every counter must be counted all of
#             the time (report(): perf's percent 100, no <not counted>/<not supported>);
#   sampling  from MISS_RECORD_DELAY_SECONDS, after perf stat ended (report() checks that its last interval
#             ended before the first sample), a perf record without call graphs of MISS_SAMPLED and the
#             misses on every owner's CPU for MISS_RECORD_SECONDS, each event at MISS_FREQUENCY: its sample
#             periods add up to the CPU's counts, per symbol (perf report --cpu of the profiled owner's CPU).
# Both end inside the window's load loop (load.WINDOW_SECONDS, from about WINDOW_START_SECONDS after perf
# started). The counts per request are then of perf stat's whole intervals inside the loop, ~14 s, not ~29.
# Before them start() probes the events with perf stat on the first owner's CPU for MISS_PROBE_SECONDS
# (MISS_FILES probe). An event the probe finds <not supported> is counted as its MISS_SUBSTITUTES entry
# where it has one and the probe counts that; the record's `misses` names each substitution
# (events[].counted, substitutions) and perf_report's report prints it. Anything else fails the profile:
# an event with no substitute or whose substitute is not counted either, or a probe that read no count.
MISSES = "misses"
MISS_EVENTS = (("L1-icache-load-misses", "front end"), ("iTLB-load-misses", "front end"),
               ("branch-misses", "front end"), ("L1-dcache-load-misses", "data"), ("LLC-load-misses", "data"))
# Skylake's LLC-load-misses needs the offcore response MSRs, which KVM does not virtualize (perf stat in the
# data1 guest: <not supported>): the loads that retired with an L3 miss stand in for it
# (MEM_LOAD_RETIRED.L3_MISS, event 0xd1 umask 0x20, counted without PEBS).
MISS_SUBSTITUTES = {"LLC-load-misses": "cpu/event=0xd1,umask=0x20,name=mem_load_retired.l3_miss/"}
MISS_SAMPLED = ("cycles", "instructions")
MISS_STAT_SECONDS = WINDOW_RECORD_DELAY_SECONDS + WINDOW_RECORD_SECONDS + 1
MISS_RECORD_DELAY_SECONDS, MISS_RECORD_SECONDS = MISS_STAT_SECONDS + 1, 10
MISS_FREQUENCY, MISS_PROBE_SECONDS = 499, 0.1
MISS_FILES = dict(misses_data="perf-misses.data.gz", misses_report="perf-misses-report.txt",
                  probe="perf-probe.csv")
NOT_SUPPORTED = "<not supported>"
# How long perf gets to start counting before the window's run, and perf stat's exit statuses once our
# SIGINT stopped it: perf 6.12 restores SIGINT's default action after its cleanup and raises it again
# (sig_atexit), so it dies by the signal (Popen's -SIGINT); a shell between would report 128 + SIGINT.
WINDOW_START_SECONDS = 1.0
STOPPED_BY_SIGINT = (-SIGINT, 128 + SIGINT)
# A profile whose owner is chosen (WindowProfile `choose`: e.g. where SPDK placed the window's I/O queue pairs,
# known only once Xylem connected) records every owner's CPU, asks choose() WINDOW_CHOOSE_SECONDS after perf
# stat started, from a thread of its own (which starts no process: the agent's Commands start them from its main
# thread only), and reports the chosen owner's CPU alone (perf report --cpu). Its record holds about one owner's
# samples per owner CPU.
WINDOW_CHOOSE_SECONDS = 3.0
# perf report's flat table of the samples (self time per shared object and symbol, sample counts),
# and its samples per thread; no call graphs (none is unwound).
REPORT_ARGS = ("--stdio", "--no-children", "-g", "none", "-n", "--percent-limit", "0")
# What report() leaves in the profile's directory: perf stat's counts, the two reports, the shared
# objects perf sampled (path and build-id, if it has one; the store paths are the host's too), the
# guest kernel's vDSO (start() writes it) and, gzipped, perf.data and the guest kernel's symbols: what
# perf report -g or perf script need to unwind a stack again on the host (RERUN, of the vDSO's build-id).
WINDOW_FILES = dict(stat="perf-stat.csv", report="perf-report.txt", threads="perf-threads.txt",
                    objects="perf-buildids.txt", vdso="vdso.so", data="perf.data.gz", kallsyms="kallsyms.gz")
RERUN = ("gunzip -k perf.data.gz kallsyms.gz && mkdir -p {cache}/.build-id/{head} && cp vdso.so {cache}/.build-id/"
         "{head}/{tail} && perf --buildid-dir {cache} report -i perf.data --kallsyms kallsyms --stdio --no-children "
         "-g caller --sort dso,sym (or perf --buildid-dir {cache} script -i perf.data --kallsyms kallsyms)")
# perf names a [vdso] function only from a copy of the vDSO's image in a build-id cache, which perf record
# -N writes none of (nor copies of the server's executable and libraries, which perf reads where they are).
# The kernel maps one image into every process, so start() copies the agent's own [vdso] mapping
# (/proc/self/maps and /proc/self/mem) to WINDOW_FILES vdso and into the build-id cache VDSO_CACHE in the
# work directory, as the file .build-id/<first 2 hex digits>/<the other 38> (the form perf 6.12 reads
# first, util/build-id.c __dso__build_id_filename); perf report reads that cache (perf --buildid-dir).
VDSO_CACHE = "buildid"
VDSO_MAPPING = "[vdso]"
# An ELF note of the GNU build-id (elf.h NT_GNU_BUILD_ID) in a PT_NOTE segment.
PT_NOTE, NT_GNU_BUILD_ID = 4, 3
# perf report --header-only's first and last sample times and its reference time (CLOCK_REALTIME
# and CLOCK_MONOTONIC at one instant). The samples must lie inside the load loop and span the record
# but for COVER_SECONDS (an owner's busy-polling CPU never idles).
SAMPLE_TIME = re.compile(r"^# time of (first|last) sample : (\d+\.\d+)\s*$", re.M)
REFERENCE = re.compile(r"^# reference time: .* = (\d+\.\d+) \(TOD\) = (\d+\.\d+) \(monotonic\)\s*$", re.M)
COVER_SECONDS = 0.5
# The section perf names a binary's functions from: the release builds keep it (no DWARF).
SYMBOL_TABLE = ".symtab"


def guest_pmu(root):
    """{available, device, name}: whether the guest kernel under `root` has a hardware PMU (PMU_DEVICE)."""
    device = Path(root) / PMU_DEVICE
    name = device / "caps" / "pmu_name"
    return dict(available=device.is_dir(), device=f"/{PMU_DEVICE}",
                name=name.read_text().strip() if name.is_file() else None)


def sample_span(text):
    """{first, last} sample times (CLOCK_REALTIME) of perf report --header-only's text, perf having
    recorded CLOCK_MONOTONIC (`monotonic`: theirs, `offset`: REFERENCE's realtime - monotonic)."""
    found = {kind: float(value) for kind, value in SAMPLE_TIME.findall(text)}
    require(set(found) == {"first", "last"}, f"perf's header names no first and last sample time: {text[-1000:]}")
    require(found["first"] > 0, "perf's header has no sample times (did perf record compress its data?)")
    reference = REFERENCE.search(text)
    require(reference, f"perf's header has no reference time of its clock: {text[-1000:]}")
    offset = float(reference.group(1)) - float(reference.group(2))
    return dict(first=round(found["first"] + offset, 6), last=round(found["last"] + offset, 6), monotonic=found,
                offset=round(offset, 6))


def kernel_symbols(root):
    """The guest kernel's symbols /proc/kallsyms names with an address (all show 0 where kptr_restrict hides them)."""
    lines = (Path(root) / "proc/kallsyms").read_text().splitlines()
    return sum(1 for line in lines if line.split(" ", 1)[0].strip("0"))


def elf_sections(path):
    """The section names of the little-endian ELF64 file `path`."""
    with open(path, "rb") as elf:
        header = elf.read(64)
        require(header[:6] == b"\x7fELF\x02\x01", f"{path}: not a little-endian ELF64 file")
        offset, = struct.unpack_from("<Q", header, 0x28)
        size, count, names = struct.unpack_from("<HHH", header, 0x3a)
        elf.seek(offset)
        table = elf.read(size * count)
        sections = [struct.unpack_from("<IIQQQQ", table, i * size) for i in range(count)]
        elf.seek(sections[names][4])
        strings = elf.read(sections[names][5])
    return {strings[s[0]:strings.index(b"\0", s[0])].decode() for s in sections}


def elf_build_id(data):
    """The GNU build-id (hex) of the little-endian ELF64 image `data`, from its PT_NOTE segments."""
    require(data[:6] == b"\x7fELF\x02\x01", "not a little-endian ELF64 image")
    offset, = struct.unpack_from("<Q", data, 0x20)
    size, count = struct.unpack_from("<HH", data, 0x36)
    for index in range(count):
        kind, _, start, _, _, length = struct.unpack_from("<IIQQQQ", data, offset + index * size)
        position, end = start, start + length
        while kind == PT_NOTE and position + 12 <= end:
            name, desc, note = struct.unpack_from("<III", data, position)
            position += 12
            label = data[position:position + name]
            position += (name + 3) & ~3
            if note == NT_GNU_BUILD_ID and label == b"GNU\0":
                return data[position:position + desc].hex()
            position += (desc + 3) & ~3
    raise Failure("the ELF image has no GNU build-id note")


def own_vdso(proc):
    """The image of the vDSO the kernel maps into this process (`proc`: its /proc/self), with its build-id."""
    found = [line.split()[0] for line in (Path(proc) / "maps").read_text().splitlines()
             if line.split()[-1:] == [VDSO_MAPPING]]
    require(len(found) == 1, f"{proc}/maps names {len(found)} {VDSO_MAPPING} mappings, not one")
    start, end = (int(address, 16) for address in found[0].split("-"))
    with open(Path(proc) / "mem", "rb") as memory:
        memory.seek(start)
        data = memory.read(end - start)
    require(len(data) == end - start, f"read {len(data)} bytes of the {end - start}-byte {VDSO_MAPPING} mapping")
    return data, elf_build_id(data)


def event_name(spec):
    """The name perf prints for the event `spec` (a raw cpu/.../ event's name= term)."""
    found = re.search(r"[/,]name=([^,/]+)", spec)
    return found.group(1) if found else spec


def probed(text):
    """{event name: what perf stat -x , (no -A, no -I) read of it: its count (an int), or perf's reason
    (<not supported>, <not counted>)} of its text; an event named twice, or a row of no event, fails."""
    found = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(",")
        require(len(fields) >= 3 and fields[2], f"perf stat's probe: not a -x , row: {line[:200]!r}")
        name = perf_report.stat_event(fields[2])
        require(name not in found, f"perf stat's probe names {name} twice")
        found[name] = int(fields[0]) if re.fullmatch(r"\d+", fields[0]) else fields[0]
    return found


def miss_events(found):
    """The MISS_EVENTS as the guest counts them (`found`: probed()): [{event, side, spec, counted (the name
    perf counts it as), substitute (whether that is its MISS_SUBSTITUTES entry)}]. An event the probe found
    <not supported> is counted as its substitute if it has one the probe counted; any other event the probe
    read no count of fails."""
    events = []
    for event, side in MISS_EVENTS:
        spec = event
        if found.get(event) == NOT_SUPPORTED and event in MISS_SUBSTITUTES:
            spec = MISS_SUBSTITUTES[event]
            require(type(found.get(event_name(spec))) is int, f"the guest's PMU counts neither {event} "
                    f"({found.get(event)}) nor its substitute {event_name(spec)} ({found.get(event_name(spec))})")
        require(type(found.get(event_name(spec))) is int, f"the guest's PMU does not count {event} "
                f"({found.get(event)}" + ("; no substitute" if event not in MISS_SUBSTITUTES else "") + ")")
        events.append(dict(event=event, side=side, spec=spec, counted=event_name(spec), substitute=spec != event))
    return events


def event_totals(text):
    """{event: {samples, count}} of perf report --stdio's sections, one per sampled event: its samples
    (perf's rounded count) and its event count, the sum of its sample periods."""
    totals, event = {}, None
    for line in text.splitlines():
        samples = perf_report.SAMPLES.match(line)
        if samples:
            event = samples.group(3)
            totals[event] = dict(samples=int(samples.group(1)) * perf_report.SCALE[samples.group(2)], count=None)
        elif event is not None and line.startswith("# Event count (approx.): "):
            totals[event]["count"] = int(line.rsplit(" ", 1)[1])
    return totals


def gzip_file(source, target):
    with open(source, "rb") as raw, gzip.open(target, "wb", compresslevel=1) as packed:
        shutil.copyfileobj(raw, packed, 1 << 20)


class WindowProfile:
    """perf on a stack's owners over one measure window, on the guest system (case.System): perf stat
    of WINDOW_COUNTERS per CPU of `owner_cpus` every WINDOW_STAT_INTERVAL_MS until stop(), and a bounded
    perf record of call graphs on owner `owner`'s CPU (owner_cpus[owner]; cycles with the guest's hardware
    PMU, guest_pmu(), else cpu-clock, a fallback the record names; WINDOW_RECORD_SECONDS of the window),
    both from the observer CPUs `observer`, started by start(); report() writes WINDOW_FILES (but stat
    without a PMU) under `directory`. `work` is a scratch directory for perf's raw data, `executable` the
    server's executable name (its samples' shared object) and `binary` its path, `place` where `directory`
    is in the case's results (the record's `directory`, e.g. profile/<window>). With `choose` (and owner None),
    perf record samples every owner's CPU and the reports are of the owner choose() names (returning (owner,
    how it chose: a dict, the record's `choice`)), asked WINDOW_CHOOSE_SECONDS after start() from a thread of
    its own; its failure fails stop().

    Symbols must resolve, or the profile fails: start() checks that the kernel shows its symbols' addresses
    (kptr_restrict) and that the server's executable has a SYMBOL_TABLE and gives perf the vDSO (VDSO_CACHE),
    report() that any vDSO perf sampled is that one and that perf named the functions of all but
    perf_report.UNRESOLVED_LIMIT percent of the samples.

    With `counters` MISSES (and a hardware PMU) the window runs MISSES' two passes (see MISS_EVENTS): perf
    stat counts the MISS_EVENTS (start()'s probe says as which events: MISS_FILES probe, the record's `misses`)
    beside WINDOW_COUNTERS on every owner's CPU for MISS_STAT_SECONDS, which report() checks were counted all
    of the time; then a perf record samples them with MISS_SAMPLED on every owner's CPU (MISS_FILES)."""

    def __init__(self, system, observer, owner_cpus, owner, directory, work, executable, binary, place, perf=None,
                 clock=time.time, sleep=time.sleep, choose=None, counters=None):
        self.system, self.observer = system, list(observer)
        self.owner_cpus, self.owner, self.choose = list(owner_cpus), owner, choose
        if choose is None:
            require(owner is not None and 0 <= owner < len(self.owner_cpus),
                    f"owner {owner} of {len(self.owner_cpus)} owners")
        else:
            require(owner is None, f"owner {owner} given beside a choice of the owner")
        self.cpu = None if owner is None else self.owner_cpus[owner]
        self.chooser, self.choice_error = None, None
        require(not set(self.observer) & set(self.owner_cpus),
                f"observer CPUs {self.observer} are owners' CPUs {self.owner_cpus}")
        self.directory, self.work, self.executable, self.place = Path(directory), Path(work), executable, place
        self.binary = Path(binary)
        self.perf, self.clock, self.sleep = perf or PERF, clock, sleep
        self.data = self.work / "perf.data"
        self.procs, self.record = {}, None
        self.pmu = guest_pmu(system.root)
        self.event = WINDOW_EVENTS["hardware" if self.pmu["available"] else "fallback"]
        self.files = {name: file for name, file in WINDOW_FILES.items() if name != "stat" or self.pmu["available"]}
        require(counters in (None, *PROFILE_COUNTERS), f"profile counters {counters!r}: one of "
                f"{', '.join(PROFILE_COUNTERS)}")
        require(counters is None or self.pmu["available"],
                f"profile counters {counters}: the guest has no hardware PMU (no {self.pmu['device']})")
        self.counters = counters
        self.misses_data = self.work / "perf-misses.data"

    def start(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)
        sections = elf_sections(self.binary)
        require(SYMBOL_TABLE in sections, f"the server's executable {self.binary} has no {SYMBOL_TABLE}: perf "
                "could not name its functions")
        for key, value in SYSCTLS.items():
            self.system.set_sysctl(key, value)
        symbols = kernel_symbols(self.system.path("/"))
        require(symbols, "/proc/kallsyms shows no kernel symbol's address: perf could not name the kernel's "
                "functions")
        image, build_id = own_vdso(self.system.path("/proc/self"))
        (self.directory / WINDOW_FILES["vdso"]).write_bytes(image)
        cached = self.work / VDSO_CACHE / ".build-id" / build_id[:2] / build_id[2:]
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(image)
        cpus = ",".join(map(str, self.owner_cpus))
        stat = self.directory / WINDOW_FILES["stat"]
        # the misses' probe runs before any other perf, so that its events have the CPU's counters alone
        misses = self.probe() if self.counters else None
        specs = [*WINDOW_COUNTERS, *(e["spec"] for e in misses["events"])] if misses else list(WINDOW_COUNTERS)
        argv = dict(record=self.system.pinned(self.observer, [
            self.perf, "record", "-e", self.event, "-F", str(WINDOW_FREQUENCY), "-a", "-C",
            cpus if self.choose else str(self.cpu), "--call-graph", WINDOW_CALL_GRAPH, "-m", WINDOW_MMAP,
            "-k", WINDOW_CLOCK, "-N", "-D", str(WINDOW_RECORD_DELAY_SECONDS * 1000), "-o", str(self.data), "--",
            "sleep", str(WINDOW_RECORD_DELAY_SECONDS + WINDOW_RECORD_SECONDS)]))
        if self.pmu["available"]:
            argv["stat"] = self.system.pinned(self.observer, [
                self.perf, "stat", "-A", "-a", "-C", cpus, "-e", ",".join(specs), "-I",
                str(WINDOW_STAT_INTERVAL_MS), "-x", ",", "-o", str(stat),
                *(["--", "sleep", str(MISS_STAT_SECONDS)] if misses else [])])
        if misses:
            argv["misses"] = self.system.pinned(self.observer, [
                self.perf, "record", "-e", ",".join([*MISS_SAMPLED, *(e["spec"] for e in misses["events"])]),
                "-F", str(MISS_FREQUENCY), "-a", "-C", cpus, "-k", WINDOW_CLOCK, "-N", "-D",
                str(MISS_RECORD_DELAY_SECONDS * 1000), "-o", str(self.misses_data), "--",
                "sleep", str(MISS_RECORD_DELAY_SECONDS + MISS_RECORD_SECONDS)])
        # `counters`: the names perf stat prints for what it counts (perf_report reads its intervals by them)
        self.record = dict(directory=self.place, owner=self.owner, cpu=self.cpu, owner_cpus=self.owner_cpus,
                           observer=self.observer, executable=self.executable, binary=str(self.binary),
                           counters=[event_name(spec) for spec in specs], stat_interval_ms=WINDOW_STAT_INTERVAL_MS,
                           pmu=self.pmu, event=self.event, event_fallback=not self.pmu["available"],
                           frequency=WINDOW_FREQUENCY, call_graph=WINDOW_CALL_GRAPH, clock=WINDOW_CLOCK,
                           record_delay_seconds=WINDOW_RECORD_DELAY_SECONDS, record_seconds=WINDOW_RECORD_SECONDS,
                           checks=dict(kernel_symbols=symbols, sections=sorted(sections & {SYMBOL_TABLE, ".eh_frame",
                                                                                            ".debug_info"})),
                           vdso=dict(build_id=build_id, bytes=len(image), cache=VDSO_CACHE), argv=argv,
                           **({} if misses is None else dict(misses=misses)))
        # perf stat's intervals count from its start (CLOCK_REALTIME just before it).
        self.record["stat_started"] = self.clock()
        started = time.monotonic()
        for name in ("stat", "record", "misses"):
            if name in argv:
                self.procs[name] = self.system.start(argv[name], f"perf-{name}")
        # when each perf that ends by itself does
        self.ends = dict(record=started + WINDOW_RECORD_DELAY_SECONDS + WINDOW_RECORD_SECONDS)
        if misses:
            self.ends.update(stat=started + MISS_STAT_SECONDS,
                             misses=started + MISS_RECORD_DELAY_SECONDS + MISS_RECORD_SECONDS)
        if self.choose:
            self.chooser = threading.Thread(target=self.chosen, args=(started,), daemon=True)
            self.chooser.start()
        self.sleep(WINDOW_START_SECONDS)
        for name, (proc, log) in self.procs.items():
            require(proc.poll() is None, f"perf {name} exited ({proc.returncode}) as it started: "
                    f"{Path(log).read_text(errors='replace')[-2000:]}")
        return self

    def probe(self):
        """MISSES' record of the events it counts (miss_events()) by perf stat's probe of every MISS_EVENTS
        and MISS_SUBSTITUTES entry on the first owner's CPU (MISS_FILES probe)."""
        cpu = self.owner_cpus[0]
        specs = [spec for event, _ in MISS_EVENTS for spec in (event, MISS_SUBSTITUTES.get(event)) if spec]
        output = self.directory / MISS_FILES["probe"]
        code, log = self.system.run(self.system.pinned(self.observer, [
            self.perf, "stat", "-a", "-C", str(cpu), "-e", ",".join(specs), "-x", ",", "-o", str(output), "--",
            "sleep", str(MISS_PROBE_SECONDS)]), "perf-probe", PROFILE_WINDOW_TOOL_SECONDS)
        require(code == 0, f"perf stat's probe of the misses' events failed ({code}): {log[-2000:]}")
        found = probed(output.read_text())
        require(sorted(found) == sorted(map(event_name, specs)), f"perf stat's probe read {sorted(found)}, not "
                f"{sorted(map(event_name, specs))}")
        events = miss_events(found)
        return dict(probe=dict(cpu=cpu, seconds=MISS_PROBE_SECONDS, read=found), events=events,
                    substitutions={e["event"]: e["counted"] for e in events if e["substitute"]},
                    stat_seconds=MISS_STAT_SECONDS, sampled=list(MISS_SAMPLED), frequency=MISS_FREQUENCY,
                    record_delay_seconds=MISS_RECORD_DELAY_SECONDS, record_seconds=MISS_RECORD_SECONDS)

    def chosen(self, started):
        """The chooser thread: WINDOW_CHOOSE_SECONDS after perf stat started (monotonic `started`), the owner
        choose() names, whose CPU the reports are of; a failure is kept for stop()."""
        try:
            self.sleep(max(0.0, started + WINDOW_CHOOSE_SECONDS - time.monotonic()))
            owner, choice = self.choose()
            require(type(owner) is int and 0 <= owner < len(self.owner_cpus),
                    f"the chosen owner {owner!r} is none of {len(self.owner_cpus)} owners")
            self.owner, self.cpu = owner, self.owner_cpus[owner]
            self.record.update(owner=owner, cpu=self.cpu,
                               choice=dict(choice, seconds=round(time.monotonic() - started, 3)))
        except Exception as error:
            self.choice_error = error

    def stop(self):
        """Right after the window's run: SIGINT to perf stat, which must still run and then exit as our
        SIGINT stopped it (STOPPED_BY_SIGINT), and perf record waited for (it ends by itself; it must
        exit 0); an owner to report must have been chosen. With MISSES perf stat ends by itself too (exit
        0), and so does the misses' record. If any did not, what perf recorded stays in the profile's
        directory (keep())."""
        self.record["stopped"] = self.clock()
        if self.chooser is not None:
            self.chooser.join(PROFILE_WINDOW_STOP_SECONDS)
            if self.chooser.is_alive():
                self.choice_error = Failure(f"no owner chosen within {PROFILE_WINDOW_STOP_SECONDS} s of the "
                                            "window's end")
        running = {name: proc.poll() is None for name, (proc, _) in self.procs.items()}
        if "stat" in self.procs and "stat" not in self.ends:
            self.system.signal(self.procs["stat"][0], SIGINT)
        codes = {}
        for name, (proc, _) in self.procs.items():
            left = max(0.0, self.ends[name] - time.monotonic()) if name in self.ends else 0.0
            codes[name] = self.system.wait(proc, left + PROFILE_WINDOW_STOP_SECONDS)
        self.record["exit_status"] = codes
        failed = [] if self.choice_error is None else [
            f"choosing the owner failed: {type(self.choice_error).__name__}: {self.choice_error}"]
        for name, code in codes.items():
            log = Path(self.procs[name][1]).read_text(errors="replace")[-2000:]
            signalled = name == "stat" and name not in self.ends
            if signalled and not running[name]:
                failed.append(f"perf stat exited {code} before the SIGINT that stops it: {log}")
            elif code not in (STOPPED_BY_SIGINT if signalled else (0,)):
                expected = " or ".join(map(str, STOPPED_BY_SIGINT)) if signalled else "0"
                failed.append(f"perf {'record of the misses' if name == 'misses' else name} exited {code}, not "
                              f"{expected}: {log}")
        if failed:
            raise Failure("; ".join(failed + [f"kept {', '.join(self.keep())}"]))
        require(self.data.exists(), "perf record wrote no data")

    def keep(self):
        """The record and the kernel's symbols, gzipped into the profile's directory (WINDOW_FILES data and
        kallsyms, as far as perf wrote a record, and MISS_FILES misses_data, the misses' record); returns the
        files kept."""
        kallsyms = self.work / "kallsyms"
        kallsyms.write_text(self.system.path("/proc/kallsyms").read_text())
        kept = []
        for source, file in ((self.data, WINDOW_FILES["data"]), (kallsyms, WINDOW_FILES["kallsyms"]),
                             (self.misses_data, MISS_FILES["misses_data"])):
            if source.exists():
                gzip_file(source, self.directory / file)
                source.unlink()
                kept.append(file)
        return kept

    def report(self, start, end):
        """perf report of the record (WINDOW_FILES report: per shared object and symbol; threads: per thread),
        whose samples must lie inside the load loop from `start` to `end` (CLOCK_REALTIME seconds), the shared
        objects it sampled, the kernel's symbols and the record itself, gzipped; with MISSES also the check
        of perf stat's counts (counted_fully()) and the misses' report (report_misses()); returns the record."""
        require("exit_status" in self.record, "the profile was not stopped")
        files = {name: self.directory / file for name, file in self.files.items()}
        self.record.update(loop=dict(start=start, end=end), data_bytes=self.data.stat().st_size)
        perf = [self.perf, "--buildid-dir", str(self.work / VDSO_CACHE)]
        code, log = self.system.run([*perf, "report", "-i", str(self.data), "--header-only"], "perf-header",
                                    PROFILE_WINDOW_TOOL_SECONDS)
        require(code == 0, f"perf report --header-only failed ({code}): {log[-2000:]}")
        samples = self.record["samples"] = sample_span(log)
        require(samples["first"] >= start and samples["last"] <= end,
                f"perf sampled from {samples['first']:.3f} to {samples['last']:.3f}, not inside the load loop "
                f"{start:.3f} to {end:.3f}")
        require(samples["last"] - samples["first"] >= WINDOW_RECORD_SECONDS - COVER_SECONDS,
                f"perf sampled {samples['last'] - samples['first']:.3f} s, not {WINDOW_RECORD_SECONDS} s")
        only = ["--cpu", str(self.cpu)] if self.choose else []
        for name, argv in (("report", ["report", *REPORT_ARGS, *only, "--sort", "dso,sym"]),
                           ("threads", ["report", *REPORT_ARGS, *only, "--sort", "pid"]),
                           ("objects", ["buildid-list", "--with-hits"])):
            code, log = self.system.run([*perf, argv[0], "-i", str(self.data), *argv[1:]], f"perf-{name}",
                                        PROFILE_WINDOW_TOOL_SECONDS, stdout=files[name])
            require(code == 0, f"perf {' '.join(argv)} failed ({code}): {log[-2000:]}")
        if self.counters:
            self.counted_fully(files["stat"])
            self.report_misses(perf, start, end)
        self.keep()
        self.system.restore_sysctls()
        vdso = self.record["vdso"]["build_id"]
        self.record.update(files=dict(self.files), sizes={name: path.stat().st_size for name, path in files.items()},
                           rerun=RERUN.format(cache=VDSO_CACHE, head=vdso[:2], tail=vdso[2:]))
        sampled = {line.split()[0] for line in files["objects"].read_text().splitlines()
                   if line.split()[1:] == [VDSO_MAPPING]}
        require(sampled <= {vdso}, f"perf sampled a vDSO of build-id {', '.join(sorted(sampled))}, the agent's is "
                f"{vdso}: perf could not name its functions")
        table = perf_report.parse_report(files["report"].read_text())
        require(table["event"].split(":")[0] == self.event,
                f"perf report's samples are of {table['event']!r}, not {self.event!r}")
        found = self.record["resolution"] = perf_report.resolution(table["rows"])
        require(found["unresolved_percent"] <= perf_report.UNRESOLVED_LIMIT,
                f"perf named no function for {found['unresolved_percent']}% of the samples (at most "
                f"{perf_report.UNRESOLVED_LIMIT}%): {found['unresolved_by_dso']}")
        return self.record

    def counted_fully(self, stat):
        """MISSES' counting pass: perf stat's file `stat` must hold every counter (the record's `counters`) on
        every owner's CPU and nothing else, each interval counted (no <not counted>, <not supported>) all of
        it (perf's percent 100: not multiplexed), over MISS_STAT_SECONDS; its end (CLOCK_REALTIME, from
        stat_started, which precedes perf stat's own start by its startup) goes to the record's `misses`."""
        found = perf_report.parse_stat(stat.read_text())
        names = self.record["counters"]
        require(sorted(found) == sorted(self.owner_cpus), f"perf stat counted CPUs {sorted(found)}, not the owners' "
                f"{sorted(self.owner_cpus)}")
        last = 0.0
        for cpu, events in sorted(found.items()):
            require(sorted(events) == sorted(names), f"perf stat counted {sorted(events)} on CPU {cpu}, not "
                    f"{sorted(names)}")
            for name in names:
                for seconds, count, why, share in events[name]:
                    require(count is not None, f"perf stat could not count {name} on CPU {cpu} in its interval "
                            f"ending at {seconds} s: {why}")
                    require(share >= 100, f"perf stat multiplexed {name} on CPU {cpu}: it counted it {share}% of "
                            f"its interval ending at {seconds} s (scaled)")
                    last = max(last, seconds)
        require(last >= MISS_STAT_SECONDS - COVER_SECONDS, f"perf stat counted {last} s, not {MISS_STAT_SECONDS} s")
        self.record["misses"].update(stat_counted_seconds=last, stat_ended=round(self.record["stat_started"] + last, 6))

    def report_misses(self, perf, start, end):
        """perf report of the misses' record on the profiled owner's CPU (MISS_FILES misses_report: per shared
        object and symbol, a section per event), whose samples must lie inside the load loop, after perf stat's
        last interval (counted_fully()), and span MISS_RECORD_SECONDS; each event's samples and count
        (event_totals()) go to the record's `misses`."""
        misses = self.record["misses"]
        require(self.misses_data.exists(), "perf record of the misses wrote no data")
        code, log = self.system.run([*perf, "report", "-i", str(self.misses_data), "--header-only"],
                                    "perf-misses-header", PROFILE_WINDOW_TOOL_SECONDS)
        require(code == 0, f"perf report --header-only of the misses failed ({code}): {log[-2000:]}")
        samples = misses["samples"] = sample_span(log)
        require(samples["first"] >= start and samples["last"] <= end,
                f"perf sampled the misses from {samples['first']:.3f} to {samples['last']:.3f}, not inside the "
                f"load loop {start:.3f} to {end:.3f}")
        require(samples["first"] >= misses["stat_ended"],
                f"perf sampled the misses from {samples['first']:.3f}, before perf stat's last interval ended at "
                f"{misses['stat_ended']:.3f}: the two passes shared the counters")
        require(samples["last"] - samples["first"] >= MISS_RECORD_SECONDS - COVER_SECONDS,
                f"perf sampled the misses {samples['last'] - samples['first']:.3f} s, not {MISS_RECORD_SECONDS} s")
        output = self.directory / MISS_FILES["misses_report"]
        code, log = self.system.run([*perf, "report", "-i", str(self.misses_data), *REPORT_ARGS, "--cpu",
                                     str(self.cpu), "--sort", "dso,sym"], "perf-misses-report",
                                    PROFILE_WINDOW_TOOL_SECONDS, stdout=output)
        require(code == 0, f"perf report of the misses failed ({code}): {log[-2000:]}")
        totals = misses["totals"] = event_totals(output.read_text())
        wanted = [*MISS_SAMPLED, *(event["counted"] for event in misses["events"])]
        require(sorted(totals) == sorted(wanted), f"perf report of the misses has events {sorted(totals)}, not "
                f"{sorted(wanted)}")
        misses.update(cpu=self.cpu, files=dict(MISS_FILES))
