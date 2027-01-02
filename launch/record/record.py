"""bin/stackbench-launch of the recorder beside the NIC sniffer:
record.py LAUNCHER APP STACK SNIFFER [META_JSON [LOADER]]

LAUNCHER is the cell's own (launch), of the application APP. Its input gains "record" in "app", one of meta.json's
"record_modes":
  "off", the default: the cell's own output, unchanged.
  "keep": SNIFFER (launch/sniffer/nic_sniffer.c) starts before the server, on one more CPU at the end of "cpus". The
    server writes its marks to <dir>/marks.bin and the sniffer its records to <dir>/sniff.bin, each once it is stopped.
    SPDK's target also writes a record of each PDU to <dir>/pdus.bin.
  "discard": the same processes, which write to /dev/null.
mtd on ntcp also takes modes that measure what recording costs (meta.json's "calibration"). Of these, F-Stack and TAS
have "burst-times", and TAS, Caladan, IX and VPP "sniff-only". Only the "stretch-*", "keep-set", "keep-stamps" and
"keep-frames" modes keep anything:
  "sniff-only": the sniffer as in "discard", and the server as in "off", without SB_MARKS.
  "marks-only": the server as in "discard", and no sniffer: the CPUs are those of "off".
  "discard-2", "discard-4", "discard-8": "discard", whose server makes as many extra marks per request.
  "sniff-idle": "sniff-only", whose sniffer asks the NIC for no copies and polls an empty queue (SB_SNIFF_IDLE=1).
  "stretch-{none,least,all}-{50,80}": the sniffer, CPUs and files of "keep", but the server writes its words only
    during short stretches (SB_MARK_STRETCH, stacks/ntcp/src/poll.rs), and a file of another format. meta.json has each
    mode's words, accept_us, tail_us and every_us, the distance of two stretches. "<mode>@<every_us>" sets another
    distance. Two runs never have their stretches at the same times.
  "burst-times": the CPUs of "off" and no marks or sniffer; SB_BURST_TIMES=1 times each DPDK RX burst in the
    process that polls the NIC, which prints the counts to its own log when it ends.
  "marks-set": the CPUs of "off" and no sniffer; SB_MARK_SET=1 records the complete set of marks to /dev/null.
  "discard-set": "marks-set" beside the sniffer and LOADER (2 recorder CPUs), writing to /dev/null.
  "keep-set": "discard-set", writing marks.bin, sniff.bin and taken.bin to <dir>.
  "stamps-set": "marks-set" beside LOADER (1 recorder CPU) and no sniffer; SB_ARRIVALS=/dev/null logs the NIC receive
    time of each frame with data, writing to /dev/null.
  "keep-stamps": "keep-set" with SB_ARRIVALS=<dir>/arrivals.bin, also writing arrivals.bin to <dir>.
  "frames-set": "stamps-set" with SB_FRAMES=/dev/null instead of SB_ARRIVALS: DPDK records every frame of the port
    (frameworks/record/sb_frames.h).
  "keep-frames": "keep-stamps" with SB_FRAMES=<dir>/frames.bin instead of SB_ARRIVALS. On F-Stack, which has this mode
    alone of them: "keep" with SB_FRAMES=<dir>/frames.bin beside LOADER, whose SB_CARD, the card's PCI address, makes it
    also write the card's clock and its own gaps to <dir>/taken.bin.
SB_EXTRA_MARKS tells the server that number, 0 in its "discard" and "marks-only". "off", "keep", "sniff-only",
"stretch-*", "burst-times", "*-set", "keep-stamps" and "keep-frames" don't set it.
The server and the stack's daemon are the same programs on the same CPUs in each. The server takes one thread.
Where another thread than the server's polls the NIC (POLLERS), it stamps the receive bursts into the shared memory
SB_SHM, and the server writes them into its marks. On Linux, gVisor and Caladan nothing stamps bursts: the marks are
the server's calls alone.
mTCP's network thread shares the server's CPU. There, and in ntcp's "discard-set", "keep-set", "stamps-set",
"keep-stamps", "frames-set" and "keep-frames" and F-Stack's "keep-frames" on masstree, the server starts LOADER
(linux_record.c, without a port), which records on a CPU of its own, before the sniffer's, when the server's thread did
not have its CPU: <dir>/taken.bin.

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
import re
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


def recorder_cpus(meta, stack, measured=None):
    if measured is not None and "recorder_cpus" in measured:
        return measured["recorder_cpus"]
    return meta["record"][stack]["recorder_cpus"]


def calibration_modes(meta, app, stack):
    """The modes of <app> on <stack> that measure the recorder's cost: whether the sniffer runs, the server's extra
    marks per request (None: it makes no extra marks), and optional stretch / burst_times settings."""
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
    mode, at, every = mode.partition("@") if type(mode) is str else (mode, "", "")
    calibration = calibration_modes(meta, app, stack)
    modes = list(dict.fromkeys([*meta["record_modes"], *calibration]))
    require(mode in modes, f"app: record is {mode!r}, not one of {', '.join(modes)}")
    measured = calibration.get(mode)
    stretch = measured.get("stretch") if measured is not None else None
    burst_times = measured.get("burst_times", False) if measured is not None else False
    mark_set = measured.get("set", False) if measured is not None else False
    stamps = measured.get("stamps", False) if measured is not None else False
    frames = measured is not None and measured.get("frames", False)
    keep_flag = measured.get("keep", False) if measured is not None else False
    idle = measured is not None and measured.get("idle", False)
    sniffs = mode != "off" and (measured is None or measured["sniffer"])
    marks = mode != "off" and (
        measured is None or measured["extra_marks"] is not None or stretch is not None or mark_set or keep_flag
    )
    keep = mode == "keep" or stretch is not None or keep_flag
    if sniffs:
        extra_cpus = recorder_cpus(meta, stack, measured)
    elif measured is not None and "recorder_cpus" in measured:
        extra_cpus = measured["recorder_cpus"]
    else:
        extra_cpus = 0
    sniffer_cpus = int(sniffs)
    if at:
        require(stretch is not None and re.fullmatch("[1-9][0-9]{0,8}", every) and int(every) > sum(stretch[1:3]),
                f"app: record is '{mode}@{every}': only stretch modes take @<every_us>, more than their stretch's length")
        stretch = [*stretch[:3], int(every)]
    require(type(burst_times) is bool, f"app: calibration mode {mode!r} has non-boolean burst_times")
    require(type(mark_set) is bool, f"app: calibration mode {mode!r} has non-boolean set")
    require(type(stamps) is bool, f"app: calibration mode {mode!r} has non-boolean stamps")
    require(type(keep_flag) is bool, f"app: calibration mode {mode!r} has non-boolean keep")
    require(type(extra_cpus) is int and extra_cpus in (sniffer_cpus, sniffer_cpus + 1),
            f"app: calibration mode {mode!r} has invalid recorder_cpus {extra_cpus!r}")
    uses_loader = extra_cpus == sniffer_cpus + 1
    require(not (stretch is not None and burst_times),
            f"app: calibration mode {mode!r} sets both stretch and burst_times")
    require(not (mark_set and (stretch is not None or burst_times)),
            f"app: calibration mode {mode!r} combines set with stretch or burst_times")
    require(not mark_set or measured["extra_marks"] is None,
            f"app: set mode {mode!r} must not set extra_marks")
    require(not stamps or mark_set,
            f"app: stamps mode {mode!r} requires set")
    require(not uses_loader or loader is not None,
            f"app: mode {mode!r} needs a loader for its recorder CPU")
    require(stretch is None or (sniffs and measured["extra_marks"] is None and not uses_loader),
            f"app: stretch mode {mode!r} requires sniffer, no extra_marks and no loader")
    require(not burst_times or (not marks and not sniffs and not uses_loader),
            f"app: burst_times mode {mode!r} must have neither marks nor sniffer")
    cpus, base = given.get("cpus"), base_cpus(meta, stack)
    used = base + extra_cpus
    check_cpus(cpus, used, core)
    given["cpus"] = cpus[:base]
    # Root starts the server, as it does the sniffer, even where another user runs this, as a Worker's planner does.
    started = subprocess.run([launcher, "/", "privileged"], input=json.dumps(given), stdout=subprocess.PIPE, text=True)
    require(started.returncode == 0, f"{launcher} ended with {started.returncode}")
    if mode == "off":
        return started.stdout

    def output(name):
        return str(Path(given["dir"]) / name) if keep else "/dev/null"

    cell, nic = json.loads(started.stdout), given["nic"]
    server = cell["processes"][-1]
    if marks:
        server["env"]["SB_MARKS"] = output("marks.bin")
        server["stop_timeout_s"] = STOP_TIMEOUT_S
    if measured is not None and measured["extra_marks"] is not None:
        server["env"]["SB_EXTRA_MARKS"] = str(measured["extra_marks"])
    if mark_set:
        server["env"]["SB_MARK_SET"] = "1"
    if stamps:
        server["env"]["SB_ARRIVALS"] = output("arrivals.bin")
    if frames:
        server["env"]["SB_FRAMES"] = output("frames.bin")
    if stretch is not None:
        server["env"]["SB_MARK_STRETCH"] = ",".join(map(str, [*stretch, 0]))  # 0: a seed of its own for each run
    if burst_times:
        name = POLLERS.get(stack) or server["name"]
        poller, = (process for process in cell["processes"] if process["name"] == name)
        poller["env"]["SB_BURST_TIMES"] = "1"
    if uses_loader:
        reader_cpu = cpus[base]
        server["env"].update(SB_RECORD=loader, SB_SERVER=str(cpus[0]), SB_READER=str(reader_cpu),
                             SB_OUT=output("taken.bin"))
    if measured is not None and measured.get("card", False):
        server["env"]["SB_CARD"] = nic["pci"]
    if not sniffs:
        return json.dumps(cell, indent=1) + "\n"
    if marks and stack != "ntcp":  # its own recorder has them from its configuration; frameworks/record has only these
        server["env"].update(SB_ADDRESS=given["address"], SB_PORT=str(given["port"]))
    if server["name"] == "nvmf_tgt_userspace":  # its PDUs (benchmarks/spdk/src/pdu_record.c)
        server["env"]["SB_PDUS"] = output("pdus.bin")
    if marks and stack in POLLERS:  # SB_SHM alone makes the poller stamp its bursts
        name = POLLERS[stack] or server["name"]
        poller, = (process for process in cell["processes"] if process["name"] == name)
        # The whole run directory, as two runs' can have the same last component.
        shm = f"/stackbench-{stack}-{quote(given['dir'], safe='')}"
        poller["env"]["SB_SHM"] = server["env"]["SB_SHM"] = shm
        cell["leftovers"].append("/dev/shm" + shm)
    # Unpacking fails if meta.json's recorder_cpus does not match.
    sniffer_cpu, = cpus[base + int(uses_loader):used]
    # The sniffer's too. A DPDK stack's cell has them for its port, Linux's and gVisor's have no module of their own.
    cell.setdefault("modules", [[name] for name in meta["rdma_modules"]])
    # First: a runner takes the last process for the application, and the copies begin before the stack has the port.
    cell["processes"].insert(0, dict(
        name="nic-sniffer", argv=[sniffer, nic["pci"], nic["interface"], str(given["port"])],
        env=dict(SB_SNIFF=output("sniff.bin"), **(dict(SB_SNIFF_IDLE="1") if idle else {})),
        cpus=[sniffer_cpu], ready=dict(log="sniffing "), stop="SIGTERM",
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
