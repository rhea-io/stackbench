"""bin/stackbench-launch of the latency recorder: record.py LAUNCHER LOADER SPLIT FILL

LAUNCHER is the cell's own (launch). Its input gains "record" and the boolean "arrival_stamps" in "app" and
CPUs at the end of "cpus". A null "record" allows either stamp setting. Recording needs stamps. After FILL requests
(handshakes excluded) and "delay_ms", the loader starts if requested. Requests count from 1 s into the window, for
"window_ms", in which at most "max_requests" may come. "interruptions", true or false, is whether LOADER
(stackbench-linux-record) records what takes the server's CPU meanwhile.

"cpus" names the server, housekeeping, the recorder and, when "interruptions" is true, LOADER, each on a core of its
own by the kernel's topology. With null, only the first two CPUs are used.

LOADER writes taken.rec into record's "dir". Once the window has closed, mtd writes latency.rec there too. If anything
is missing, mtd exits with 1 and leaves no latency.rec. The directory must not exist yet and must lie outside the input's
own "dir", all of which the runner collects: it is made here, and analyse.py removes it when the server has ended.

A cell is recorded at its ordinary load times its closed-loop peak with the recorder over that without. Both peaks are of
the workload's "connections" with "in_flight" requests each. This takes the recorder to cost the same share at every
load. In the table, "around p50" and "around p99" are requests by their time inside the server, not by the client's.
"""
import json
from pathlib import Path
import subprocess
import sys

KEYS = {"dir", "delay_ms", "window_ms", "max_requests", "interruptions"}


class RecordError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise RecordError(message)


def core(cpu):
    """The CPUs of <cpu>'s core, itself included."""
    path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
    require(path.is_file(), f"cpus: the host has no CPU {cpu} online ({path})")
    found = set()
    for part in path.read_text().strip().split(","):
        first, _, last = part.partition("-")
        found |= set(range(int(first), int(last or first) + 1))
    return found


def place(name, run):
    """The recording's file in the new directory <name>."""
    path = Path(name)
    require(path.is_absolute(), f"app: record's dir {name} isn't an absolute path")
    require(not path.resolve().is_relative_to(Path(run).resolve()), f"app: record's dir {name} is inside {run}")
    path.mkdir()
    return str(path / "latency.rec")


def analyse(server, split, run, recording, interruptions=False):
    taken = str(Path(recording).with_name("taken.rec")) if interruptions else ""
    server["argv"][:0] = [sys.executable, "-IB", str(Path(__file__).with_name("analyse.py")),
                          split, recording, str(Path(run) / "latency.csv"), taken]
    server["stop_timeout_s"] = 120  # writing and analysing a recording comes after SIGINT


def launch(launcher, loader, split, fill, text):
    given = json.loads(text)
    require("record" in given["app"], 'app: "record" is missing; null switches the recorder off')
    record = given["app"].pop("record")
    stamps = given["app"].pop("arrival_stamps", None)
    require(type(stamps) is bool, 'app: "arrival_stamps" must be true or false')
    require(record is None or stamps, 'app: recording requires "arrival_stamps" to be true')
    cpus = given["cpus"]
    used = 2
    given["cpus"] = cpus[:2]
    if record is not None:
        require(set(record) == KEYS, f"app: record has {sorted(record)}, not {sorted(KEYS)}")
        wanted = record["interruptions"]
        require(type(wanted) is bool, f"app: record's interruptions is {wanted!r}, not true or false")
        used = 3 + wanted
        require(len(cpus) >= used, f"record needs {used} CPUs, got {cpus}")
        record["interruptions"] = dict(program=loader, cpu=cpus[3]) if wanted else None
    for i, cpu in enumerate(cpus[1:used], 1):
        shared = sorted(core(cpu) & set(cpus[:i]))
        require(not shared, f"cpus: CPU {cpu} is on the core of {shared}")
    if record is not None:
        record = dict(after_requests=int(fill)) | record
        record |= dict(file=place(record.pop("dir"), given["dir"]), cpu=cpus[2])
    started = subprocess.run([launcher], input=json.dumps(given), stdout=subprocess.PIPE, text=True)
    require(started.returncode == 0, f"{launcher} ended with {started.returncode}")
    config = Path(given["dir"]) / "ntcp.json"
    config.write_text(json.dumps(json.loads(config.read_text()) | dict(latency_record=record, arrival_stamps=stamps), indent=1))
    if record is None:
        return started.stdout
    cell = json.loads(started.stdout)
    analyse(cell["processes"][-1], split, given["dir"], record["file"], wanted)
    return json.dumps(cell, indent=1) + "\n"


def main(launcher, loader, split, fill):
    try:
        sys.stdout.write(launch(launcher, loader, split, fill, sys.stdin.read()))
    except (RecordError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"stackbench-launch record masstree.ntcp: {error!r}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
