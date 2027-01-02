"""bin/stackbench-launch of the recorder beside the NIC sniffer:
record.py LAUNCHER APP STACK SNIFFER [META_JSON [LOADER]]

LAUNCHER is the cell's own (launch), of the application APP. Its input gains "record" in "app", one of meta.json's
"record_modes":
  "off", the default: the cell's own output, unchanged.
  "keep": SNIFFER (launch/sniffer/nic_sniffer.c) starts before the server, on one more CPU at the end of "cpus". The
    server writes its marks to <dir>/marks.bin and the sniffer its records to <dir>/sniff.bin, each once it is stopped.
    SPDK's target also writes a record of each PDU to <dir>/pdus.bin.
  "discard": the same processes, which write to /dev/null.
mtd on ntcp also takes modes that measure what recording costs (meta.json's "calibration"), and on F-Stack and TAS
"burst-times" alone. Nothing is kept in them:
  "sniff-only": the sniffer as in "discard", and the server as in "off", without SB_MARKS.
  "marks-only": the server as in "discard", and no sniffer: the CPUs are those of "off".
  "discard-2", "discard-4", "discard-8": "discard", whose server makes as many extra marks per request.
  "ring", "ring-2", "ring-4": "discard" / "discard-2" / "discard-4", whose server writes marks without a clock into a
    ring and a poll thread on one more CPU (between base and the sniffer's, named in SB_MARK_RING) adds the times.
  "burst-times": the CPUs of "off" and no marks or sniffer; SB_BURST_TIMES=1 times each DPDK RX burst in the
    process that polls the NIC, which prints the counts to its own log when it ends.
SB_EXTRA_MARKS tells the server that number, 0 in its "discard", "marks-only" and "ring". "off", "keep", "sniff-only"
and "burst-times" don't set it.
The server and the stack's daemon are the same programs on the same CPUs in each. The server takes one thread.
Where another thread than the server's polls the NIC (POLLERS), it stamps the receive bursts into the shared memory
SB_SHM, and the server writes them into its marks. On Linux, gVisor and Caladan nothing stamps bursts: the marks are
the server's calls alone.
mTCP's network thread shares the server's CPU. There the server starts LOADER (linux_record.c, without a port), which
records on a CPU of its own, before the sniffer's, when the server's thread did not have its CPU: <dir>/taken.bin.

linux.py is Linux's other recorder, with eBPF and without the sniffer (launch-record.masstree.linux.ebpf). Its "record"
is null or false (off) or an object (options()): {"duration_ms": <int >= 1>, "delay_ms"?: <int >= 0>}, with "delay_ms"
defaulting to the workload's warmup window in ms. For transition safety bin/stackbench-launch alone also takes the
legacy object of LEGACY_KEYS.

Its raw recording files live outside the input's "dir" (which the runner collects) and are NEVER added to
"leftovers" (which legacy runners delete before starting the server): analyse.py ensures the scratch
directory exists before spawning mtd and removes it in its finally block.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import quote

SCRATCH_ROOT = Path("/var/tmp")
DEFAULT_META = Path(__file__).resolve().parents[1] / "stacks/meta.json"
# The server and sniffer write their files after the stop signal. The sniffer can write 8 GiB for SPDK, 4 GiB otherwise.
STOP_TIMEOUT_S = 120
# The process whose thread polls the NIC, on the stacks where that is not the application's thread. None: mTCP's network
# thread is in the server, whatever the application.
POLLERS = dict(mtcp=None, tas="tas-dp", vpp="vpp")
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
    """The CPUs of the cell without its recorder: the server's one thread, the daemon's, then housekeeping
    (launch.split())."""
    info = meta["stacks"][stack]
    return 1 + info["daemon_base"] + info["daemon_per_owner"] + info["housekeeping"]


def recorder_cpus(meta, stack):
    return meta["record"][stack]["recorder_cpus"]


def calibration_modes(meta, app, stack):
    """The modes of <app> on <stack> that measure the recorder's cost: whether the sniffer runs, the server's extra
    marks per request (None: it makes no marks at all), and optional ring / burst_times flags."""
    return meta["record"][stack].get("calibration", {}).get(app, {})


def one_thread(app, stack):
    threads = app.get("threads", 1)
    require(type(threads) is int and threads == 1, f"app: the {stack} recorder needs one thread")


def options(app, stack, default_delay_ms):
    """Parse and pop app['record']; return (parsed_or_None, is_legacy)."""
    require(type(app) is dict, "app must be an object")
    one_thread(app, stack)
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


def analyse(server, split, run, recording):
    server["argv"][:0] = [sys.executable, "-IB", str(Path(__file__).with_name("analyse.py")),
                          split, recording, str(Path(run) / "latency.csv")]
    server["stop_timeout_s"] = 120  # writing and analysing a recording comes after SIGINT


def launch(launcher, stack, sniffer, text, meta_path=None, loader=None, app=None):
    """The cell with its recorder. Only the <app> of a calibration has its modes."""
    meta = load_meta(meta_path)
    given = json.loads(text)
    require(type(given) is dict, "the input must be an object")
    require(type(given.get("app")) is dict, "app must be an object")
    given = dict(given, app=given["app"].copy())
    one_thread(given["app"], stack)
    mode = given["app"].pop("record", "off")
    calibration = calibration_modes(meta, app, stack)
    modes = list(dict.fromkeys([*meta["record_modes"], *calibration]))
    require(mode in modes, f"app: record is {mode!r}, not one of {', '.join(modes)}")
    measured = calibration.get(mode)
    sniffs = mode != "off" and (measured is None or measured["sniffer"])
    marks = mode != "off" and (measured is None or measured["extra_marks"] is not None)
    ring = measured.get("ring", False) if measured is not None else False
    burst_times = measured.get("burst_times", False) if measured is not None else False
    require(type(ring) is bool and type(burst_times) is bool,
            f"app: calibration mode {mode!r} has non-boolean ring/burst_times")
    require(not (ring and burst_times), f"app: calibration mode {mode!r} sets both ring and burst_times")
    require(not ring or (marks and sniffs and loader is None),
            f"app: ring mode {mode!r} requires marks, sniffer and no loader")
    require(not burst_times or (not marks and not sniffs),
            f"app: burst_times mode {mode!r} must have neither marks nor sniffer")
    cpus, base = given.get("cpus"), base_cpus(meta, stack)
    used = base + (recorder_cpus(meta, stack) if sniffs else 0) + (1 if ring else 0)
    check_cpus(cpus, used, core)
    given["cpus"] = cpus[:base]
    # Root starts the server, as it does the sniffer, even where another user runs this, as a Worker's planner does.
    started = subprocess.run([launcher, "/", "privileged"], input=json.dumps(given), stdout=subprocess.PIPE, text=True)
    require(started.returncode == 0, f"{launcher} ended with {started.returncode}")
    if mode == "off":
        return started.stdout

    def output(name):
        return str(Path(given["dir"]) / name) if mode == "keep" else "/dev/null"

    cell, nic = json.loads(started.stdout), given["nic"]
    server = cell["processes"][-1]
    if marks:
        server["env"]["SB_MARKS"] = output("marks.bin")
        server["stop_timeout_s"] = STOP_TIMEOUT_S
    if measured is not None and marks:
        server["env"]["SB_EXTRA_MARKS"] = str(measured["extra_marks"])
    if burst_times:
        name = POLLERS.get(stack) or server["name"]
        poller, = (process for process in cell["processes"] if process["name"] == name)
        poller["env"]["SB_BURST_TIMES"] = "1"
    if not sniffs:
        return json.dumps(cell, indent=1) + "\n"
    if stack != "ntcp":  # its own recorder has them from its configuration; frameworks/record has only these
        server["env"].update(SB_ADDRESS=given["address"], SB_PORT=str(given["port"]))
    if server["name"] == "nvmf_tgt_userspace":  # its PDUs (benchmarks/spdk/src/pdu_record.c)
        server["env"]["SB_PDUS"] = output("pdus.bin")
    if stack in POLLERS:
        name = POLLERS[stack] or server["name"]
        poller, = (process for process in cell["processes"] if process["name"] == name)
        # The whole run directory, as two runs' can have the same last component.
        shm = f"/stackbench-{stack}-{quote(given['dir'], safe='')}"
        poller["env"]["SB_SHM"] = server["env"]["SB_SHM"] = shm
        cell["leftovers"].append("/dev/shm" + shm)
    # Each unpacking fails if meta.json's recorder_cpus does not match.
    if ring:
        poll_cpu, sniffer_cpu = cpus[base:used]
        server["env"]["SB_MARK_RING"] = str(poll_cpu)
    elif loader is None:
        sniffer_cpu, = cpus[base:used]
    else:
        reader_cpu, sniffer_cpu = cpus[base:used]
        server["env"].update(SB_RECORD=loader, SB_SERVER=str(cpus[0]), SB_READER=str(reader_cpu),
                             SB_OUT=output("taken.bin"))
    # The sniffer's too. A DPDK stack's cell has them for its port, Linux's and gVisor's have no module of their own.
    cell.setdefault("modules", [[name] for name in meta["rdma_modules"]])
    # First: a runner takes the last process for the application, and the copies begin before the stack has the port.
    cell["processes"].insert(0, dict(
        name="nic-sniffer", argv=[sniffer, nic["pci"], nic["interface"], str(given["port"])],
        env=dict(SB_SNIFF=output("sniff.bin")), cpus=[sniffer_cpu], ready=dict(log="sniffing "), stop="SIGTERM",
        stop_timeout_s=STOP_TIMEOUT_S))
    return json.dumps(cell, indent=1) + "\n"


def main(launcher, app, stack, sniffer, meta_path=None, loader=None):
    try:
        sys.stdout.write(launch(launcher, stack, sniffer, sys.stdin.read(), meta_path=meta_path, loader=loader,
                                app=app))
    except (RecordError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"stackbench-launch record {stack}: {error!r}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
