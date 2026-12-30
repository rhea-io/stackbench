"""bin/stackbench-launch of the latency recorder: record.py LAUNCHER LOADER SPLIT FILL DEFAULT_DELAY_MS [META_JSON]

LAUNCHER is the cell's own (launch). Its input gains "record" in "app" and extra CPUs at the end of "cpus".
In the unified minimal interface, "record" is null/false (recorder off, arrival stamps off) or
{"duration_ms": <int >= 1>, "delay_ms"?: <int >= 0>}, with "delay_ms" defaulting to DEFAULT_DELAY_MS (the
workload's warmup window in ms), while StackBench supplies the /var/tmp scratch directory, recorder CPUs,
arrival_stamps, and max_requests internally.

For transition safety on bin/stackbench-launch, the legacy interface ("record" with keys dir, delay_ms,
window_ms, max_requests, interruptions, and optional "arrival_stamps" in "app") is also accepted.
bin/stackbench-plan and pkg.query accept only the minimal unified interface.

Raw recording files live outside the input's "dir" (which the runner collects) and are NEVER added to
"leftovers" (which legacy runners delete before starting the server): analyse.py ensures the scratch
directory exists before spawning mtd and removes it in its finally block.

In the table, "around p50" and "around p99" are requests by their time inside the server, not by the client's.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRATCH_ROOT = Path("/var/tmp")
DEFAULT_META = Path(__file__).resolve().parents[1] / "stacks/meta.json"
# Generous preallocation bound for ntcp's in-memory recorder buffers (2M req/s, ~2.7x 1-core Masstree peak).
MAX_REQUESTS_PER_MS = 2000
MINIMAL_REQUIRED = {"duration_ms"}
MINIMAL_KEYS = {"duration_ms", "delay_ms"}
LEGACY_KEYS = {"dir", "delay_ms", "window_ms", "max_requests", "interruptions"}
UINT32_MAX = (1 << 32) - 1


class RecordError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise RecordError(message)


def load_meta(meta_path=None):
    return json.loads(Path(DEFAULT_META if meta_path is None else meta_path).read_text())


def base_cpus(meta, stack):
    return 1 + meta["stacks"][stack]["housekeeping"]


def recorder_cpus(meta, stack):
    return meta["record"][stack]["recorder_cpus"]


def options(app, stack, default_delay_ms):
    """Parse and pop app['record']; return (parsed_or_None, is_legacy)."""
    require(type(app) is dict, "app must be an object")
    threads = app.get("threads", 1)
    require(type(threads) is int and threads == 1, f"app: the {stack} recorder needs one thread")
    require("record" in app, 'app: "record" is missing; null switches the recorder off')
    record = app.pop("record")
    if record is None or record is False:
        return None, False
    require(type(record) is dict, "app: record must be null, false, or an object")
    keys = set(record)
    if keys == LEGACY_KEYS:
        maximum = record["max_requests"]
        require(type(maximum) is int and 0 < maximum < 1 << 64,
                "app: record's max_requests must be a positive unsigned 64-bit integer")
        delay_ms = record["delay_ms"]
        require(type(delay_ms) is int and 0 <= delay_ms <= UINT32_MAX,
                f"app: record's delay_ms must be an integer in 0..{UINT32_MAX}")
        window_ms = record["window_ms"]
        require(type(window_ms) is int and 0 < window_ms <= UINT32_MAX,
                f"app: record's window_ms must be an integer in 1..{UINT32_MAX}")
        return dict(record), True
    if keys <= MINIMAL_KEYS:
        missing = sorted(MINIMAL_REQUIRED - keys)
        require(not missing, f"app: record is missing {missing}")
        duration_ms = record["duration_ms"]
        require(type(duration_ms) is int and 0 < duration_ms <= UINT32_MAX,
                f"app: record's duration_ms must be an integer in 1..{UINT32_MAX}")
        delay_ms = record.get("delay_ms", int(default_delay_ms))
        require(type(delay_ms) is int and 0 <= delay_ms <= UINT32_MAX,
                f"app: record's delay_ms must be an integer in 0..{UINT32_MAX}")
        return dict(delay_ms=delay_ms, duration_ms=duration_ms), False
    unknown = sorted(keys - MINIMAL_KEYS)
    raise RecordError(f"app: record has unknown fields {unknown}, expected {sorted(MINIMAL_KEYS)}")


def core(cpu):
    """The CPUs of <cpu>'s core, itself included."""
    path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
    require(path.is_file(), f"cpus: the host has no CPU {cpu} online ({path})")
    found = set()
    for part in path.read_text().strip().split(","):
        first, _, last = part.partition("-")
        found |= set(range(int(first), int(last or first) + 1))
    return found


def check_cpus(cpus, used, core_fn=None):
    require(type(cpus) is list and len(cpus) >= used, f"record needs {used} CPUs, got {cpus}")
    require(all(type(cpu) is int and cpu >= 0 for cpu in cpus[:used]),
            f"cpus: expected non-negative integer CPU numbers, got {cpus[:used]}")
    lookup = core if core_fn is None else core_fn
    for i, cpu in enumerate(cpus[1:used], 1):
        shared = sorted(lookup(cpu) & set(cpus[:i]))
        require(not shared, f"cpus: CPU {cpu} is on the core of {shared}")


def place(name, run):
    """Check the path now, leaving mkdir until the native launcher and all setup have succeeded."""
    require(type(name) is str and name, f"app: record's dir {name!r} is not a non-empty string")
    path = Path(name)
    require(path.is_absolute(), f"app: record's dir {name} isn't an absolute path")
    require(not path.resolve().is_relative_to(Path(run).resolve()), f"app: record's dir {name} is inside {run}")
    return str(path / "latency.rec")


def make_scratch(run, scratch_root=None):
    """Create a unique scratch directory outside <run> for raw recording files."""
    root = SCRATCH_ROOT if scratch_root is None else scratch_root
    scratch = Path(tempfile.mkdtemp(prefix="stackbench-record-", dir=root))
    if scratch.resolve().is_relative_to(Path(run).resolve()):
        scratch.rmdir()
        raise RecordError(f"record scratch dir {scratch} is inside {run}")
    return scratch


def analyse(server, split, run, recording, interruptions=False):
    taken = str(Path(recording).with_name("taken.rec")) if interruptions else ""
    server["argv"][:0] = [sys.executable, "-IB", str(Path(__file__).with_name("analyse.py")),
                          split, recording, str(Path(run) / "latency.csv"), taken]
    server["stop_timeout_s"] = 120  # writing and analysing a recording comes after SIGINT


def launch(launcher, loader, split, fill, default_delay_ms, text, meta_path=None):
    meta = load_meta(meta_path)
    base, extra = base_cpus(meta, "ntcp"), recorder_cpus(meta, "ntcp")
    given = json.loads(text)
    require(type(given) is dict, "the input must be an object")
    require(type(given.get("app")) is dict, "app must be an object")
    given = dict(given, app=given["app"].copy())
    record, legacy = options(given["app"], "ntcp", default_delay_ms)
    if "arrival_stamps" in given["app"]:
        stamps = given["app"].pop("arrival_stamps")
        require(type(stamps) is bool, 'app: "arrival_stamps" must be true or false')
        require(record is None or stamps, 'app: recording requires "arrival_stamps" to be true')
    else:
        stamps = record is not None
    cpus = given.get("cpus")
    if record is None:
        used, wanted = base, False
    elif legacy:
        wanted = record["interruptions"]
        require(type(wanted) is bool, f"app: record's interruptions is {wanted!r}, not true or false")
        used = base + (extra if wanted else extra - 1)
    else:
        used, wanted = base + extra, True
    check_cpus(cpus, used, core)
    given["cpus"] = cpus[:base]
    started = subprocess.run([launcher], input=json.dumps(given), stdout=subprocess.PIPE, text=True)
    require(started.returncode == 0, f"{launcher} ended with {started.returncode}")
    config = Path(given["dir"]) / "ntcp.json"
    if record is None:
        config.write_text(json.dumps(json.loads(config.read_text()) | dict(latency_record=None, arrival_stamps=stamps),
                                     indent=1))
        return started.stdout
    cell = json.loads(started.stdout)
    cell.pop("anon_huge_pages", None)  # The runner can only supply analyse.py's PID.
    if legacy:
        recording = place(record["dir"], given["dir"])
        ntcp_record = dict(
            after_requests=int(fill),
            file=recording,
            cpu=cpus[base],
            delay_ms=record["delay_ms"],
            window_ms=record["window_ms"],
            max_requests=record["max_requests"],
            interruptions=dict(program=loader, cpu=cpus[base + 1]) if wanted else None,
        )
        config.write_text(json.dumps(json.loads(config.read_text()) | dict(latency_record=ntcp_record, arrival_stamps=stamps),
                                     indent=1))
        analyse(cell["processes"][-1], split, given["dir"], recording, wanted)
        output = json.dumps(cell, indent=1) + "\n"
        Path(recording).parent.mkdir()
        return output
    scratch = make_scratch(given["dir"], SCRATCH_ROOT)
    try:
        recording = str(scratch / "latency.rec")
        ntcp_record = dict(
            after_requests=int(fill),
            file=recording,
            cpu=cpus[base],
            delay_ms=record["delay_ms"],
            window_ms=record["duration_ms"],
            max_requests=record["duration_ms"] * MAX_REQUESTS_PER_MS,
            interruptions=dict(program=loader, cpu=cpus[base + 1]),
        )
        config.write_text(json.dumps(json.loads(config.read_text()) | dict(latency_record=ntcp_record, arrival_stamps=True),
                                     indent=1))
        analyse(cell["processes"][-1], split, given["dir"], recording, True)
        return json.dumps(cell, indent=1) + "\n"
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise


def main(launcher, loader, split, fill, default_delay_ms, meta_path=None):
    try:
        sys.stdout.write(launch(launcher, loader, split, fill, default_delay_ms, sys.stdin.read(), meta_path=meta_path))
    except (RecordError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"stackbench-launch record masstree.ntcp: {error!r}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
