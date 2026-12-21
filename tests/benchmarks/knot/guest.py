"""Knot's guest side: knot-bench on the server VF, coordinated through evalsync, and
the DNS-over-TCP client in the client namespace.

Moved from benchmarks/knot/tests/mlx5_guest.py (Guest.run): the same server
command, configuration and zones, readiness (evalsync measurement and the
`backend=<stack> workers=<n> ready` line), client, stop rule and refusal
diagnostic. Helpers next to this file: knot_zones (configuration), and run by
the guest root's bin/knot-test-python (evalsync and dnspython): the framework's
evalsync manager, knot_client (the client, with knot_peer) and knot_load (the
load's questions and their probe).

A churn (host.CHURN_STACKS) runs as a client of its own once the protocol phase's
client passed (knot_client --churn-only); on a stack with a status file (ntcp) each
owner answers a counter snapshot right before and after it, and its NO_SOCKET and
TCP_RESET discards must stay flat across it (CHURN_FLAT_DROPS); its other discards
are only recorded (server.json's "churn_drops").

Every launch has KNOT_MUX_STATS name its owners' statistics file (the gate's
GATE_STATS_FILE, the measurement's STATS_FILE), which knot-bench rewrites every
500 ms with each owner's accepted connections.

The stock case (config "stock") runs upstream knotd instead, `-c` its
configuration of knot_zones.knotd(): the same zones, `owners` TCP workers and
the launch's limits mapped onto knotd's, launched on the target CPUs of the
Linux case of that count. knotd then pins its workers to absolute CPUs itself
(knot_zones): TCP worker k to CPU k, its UDP worker to CPU 0, which keeps them
on the target CPUs only where those are 0..N-1, as in the guest; prepare()
refuses any others before knotd starts. It has no evalsync, owners or
statistics file: it is ready once knot_load's probe (from the client namespace,
at most one a second) has every question answered, and then (as is the
measurement's launch) judged by where its threads may run (knotd_threads(),
placement_problems(), server.json's "placement"): every thread within the
target CPUs, and its TCP workers, the threads waiting on a TCP listener of the
port, pinned one to each target CPU. Its verdict has no owner count (its kernel
listeners, one per TCP worker, still are); knot_client checks knotd's answers
where knot-bench's differ (--knotd-idle-timeout), and the sweep places no point
by its owners.

Measure mode: the gate's launch, held to --max-clients and --idle-ms of its
capacity check, cannot carry a sweep's connections, so measure() stops it as
stop() would (its exit, evalsync's end) and, on a stack that keeps a status
file (ntcp), judges it as the case phase judges a stopped server: a counter
snapshot asked for while every owner runs, then stacks.native's
status_problems and status_deviations of its final status, kept as
GATE_STATUS_FILE and removed (with the snapshot request) so that the next
launch starts on none. Then knot-bench starts again on the same owners with
the measurement's limits and no evalsync. Once that launch reports its owners ready
(and, on ntcp, every owner listens) and, after a churn, the client's ports left in
TIME-WAIT are free again (measure_seconds["time_wait"] since the client phase
ended), knot_load's probe asks each of the load's
questions once and requires its expected NOERROR answer, then the harness's
Xylem load (load.py) sweeps knot_load.WORKLOADS over keep-alive DNS over TCP,
each measured window's point placed by its connections per owner from the
owners' statistics (load.OwnerStats). stop() then stops the measurement's launch.
"""
import json
import os
from pathlib import Path
import re
import shutil
import socket
from signal import SIGINT, SIGTERM
import time

import load
from plugin import EVALSYNC_MANAGER, GuestPlugin, Server
import stacks
from stacks import native as stack_native

import knot_load
import knot_zones

HERE = Path(__file__).resolve().parent
# In the guest root.
FIXTURES = "share/stackbench-plugin/fixtures"
PYTHON = "bin/knot-test-python"
CLIENT_ID = "knot"
REFUSAL = "Knot worker lifecycle failed: start/join=-22 network=0"
SYNC_SECONDS = 20       # until the evalsync manager listens
SYNC_END_SECONDS = 10   # after the server's exit, until the manager saw its end
TCP_LISTEN = "0A"
# Each launch's owners' statistics (KNOT_MUX_STATS) in the work directory, and the gate's
# ntcp status as its launch left it, in the case's output.
GATE_STATS_FILE, STATS_FILE = "gate-owner-stats.json", "owner-stats.json"
GATE_STATUS_FILE = "gate-ntcp-status.json"
LOAD = HERE / "knot_load.py"
POLL = 0.1
# The stock case: knotd in the variant, at most one readiness probe (knot_load's) per PROBE_INTERVAL seconds, each
# within READY_PROBE_SECONDS.
KNOTD = "bin/knotd"
PROBE_INTERVAL = 1.0
READY_PROBE_SECONDS = 30
# knotd's threads once it answers: read at most PLACEMENT_READS times, PLACEMENT_INTERVAL seconds apart, until every
# TCP worker is found waiting on its listener (one running when read, e.g. sweeping its idle connections, is not).
PROC = Path("/proc")
PLACEMENT_READS, PLACEMENT_INTERVAL = 30, 0.1
EVENTPOLL = "anon_inode:[eventpoll]"
# knot_zones' docstring: knotd's own pinning, which no launch CPUs bound.
KNOTD_PINNING = ("knotd pins TCP worker k to the absolute CPU k and its UDP worker to CPU 0 (modulo its online CPUs), "
                 "whatever CPUs it was launched on")
# The client phase's capture (config "capture"): tcpdump in the guest root, on the client VF in the
# client namespace, headers only, bounded, its pcap in the case's output.
TCPDUMP = "bin/knot-tcpdump"
CAPTURE_FILE = "client.pcap"
CAPTURE_SNAPLEN = 14 + 60 + 60
CAPTURE_PACKETS = 2_000_000
CAPTURE_BUFFER_KIB = 65536
CAPTURE_SECONDS = 10
# ntcp's status with a counter snapshot taken right before the client phase.
BEFORE_CLIENT_STATUS_FILE = "before-client-ntcp-status.json"
# A churn runs as a client of its own after the protocol phase's (knot_client --churn-only), its report in
# CHURN_REPORT_FILE; on a stack with a status file (ntcp) each owner answers a counter snapshot right before and
# after it, the statuses then kept as CHURN_STATUS_FILES. Across the churn, each owner's discards of the
# CHURN_FLAT_DROPS reasons (stacks.native.NTCP_DROP_REASONS) must stay flat: NO_SOCKET, a segment that found
# no connection, TIME-WAIT record or listener (answered by a reset), and TCP_RESET, a reset outside the window
# or not at RCV.NXT. ntcp's guidance for fresh SYNs to recently reset ports (board card c109, fixed in ntcp
# b03d72a): such a SYN reaches the listener and is answered, so a churn of the client's ports counts neither.
CHURN_REPORT_FILE = "churn.json"
CHURN_STATUS_FILES = dict(before="before-churn-ntcp-status.json", after="after-churn-ntcp-status.json")
CHURN_FLAT_DROPS = ("NO_SOCKET", "TCP_RESET")


def marker(stack):
    return re.compile(rf"backend={re.escape(stack)} workers=(\d+) ready")


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def listener_inodes(pid, port, proc=PROC):
    """The inodes of the kernel's TCP listening sockets on `port` in the network namespace of process <pid>."""
    inodes = set()
    for table in ("tcp", "tcp6"):
        try:
            lines = (proc / str(pid) / "net" / table).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) > 9 and fields[3] == TCP_LISTEN and int(fields[1].rsplit(":", 1)[1], 16) == port:
                inodes.add(int(fields[9]))
    return inodes


def kernel_listeners(pid, port, proc=PROC):
    """Kernel TCP listening sockets on `port` that process <pid> holds."""
    inodes = {f"socket:[{inode}]" for inode in listener_inodes(pid, port, proc)}
    held = 0
    for descriptor in (proc / str(pid) / "fd").iterdir():
        try:
            held += os.readlink(descriptor) in inodes
        except OSError:
            pass
    return held


def parse_cpus(text):
    """The CPUs of a list such as /proc's Cpus_allowed_list ("0-2,5")."""
    cpus = []
    for part in text.strip().split(","):
        first, _, last = part.partition("-")
        cpus += range(int(first), int(last or first) + 1)
    return cpus


def knotd_threads(pid, port, proc=PROC):
    """Every thread of process <pid> (knotd) as dict(tid=, cpus= the CPUs it may run on, its Cpus_allowed_list,
    listener= the inode of the TCP listener on `port` watched by the epoll instance it waits on, None if it waits on
    none), a TCP worker being a thread with a listener. A thread waits on an epoll instance while blocked in a system
    call (its task's syscall file) whose first argument is a descriptor of one (its fdinfo's "tfd: ... ino:<hex>"
    lines, the watched files). Threads that exit while read are left out."""
    base = proc / str(pid)
    listeners = listener_inodes(pid, port, proc)
    watching = {}
    for descriptor in (base / "fd").iterdir():
        try:
            if os.readlink(descriptor) != EVENTPOLL:
                continue
            info = (base / "fdinfo" / descriptor.name).read_text()
        except FileNotFoundError:
            continue
        watched = {int(found, 16) for found in re.findall(r"^tfd:.*\bino:([0-9a-f]+)", info, re.M)} & listeners
        watching[int(descriptor.name)] = min(watched) if watched else None
    threads = []
    for task in sorted((base / "task").iterdir(), key=lambda path: int(path.name)):
        try:
            status = (task / "status").read_text()
            call = (task / "syscall").read_text().split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        allowed = re.search(r"^Cpus_allowed_list:\s*(\S+)$", status, re.M)
        if allowed is None:
            raise RuntimeError(f"{task}/status has no Cpus_allowed_list")
        waits = int(call[1], 16) if len(call) > 2 and call[0] not in ("running", "-1") else None
        threads.append(dict(tid=int(task.name), cpus=parse_cpus(allowed.group(1)), listener=watching.get(waits)))
    return threads


def placement_problems(threads, target, workers):
    """knotd's placement of its threads (knotd_threads()) against the case's `target` CPUs and `workers` TCP workers:
    every thread's CPUs within the target CPUs, and the TCP workers pinned one to each target CPU."""
    problems = []
    outside = [f"thread {thread['tid']} on {stacks.cpu_list(thread['cpus'])}" for thread in threads
               if not set(thread["cpus"]) <= set(target)]
    if outside:
        problems.append(f"knotd threads may run outside the target CPUs {stacks.cpu_list(target)} "
                        f"({KNOTD_PINNING}): {'; '.join(outside)}")
    tcp = [thread["cpus"] for thread in threads if thread["listener"] is not None]
    if len(tcp) != workers or sorted(tcp) != [[cpu] for cpu in sorted(target)]:
        problems.append(f"knotd's TCP workers may run on {tcp}, not {workers} pinned one to each target CPU "
                        f"{stacks.cpu_list(target)}")
    return problems


class Knot(GuestPlugin):
    def root(self, ctx):
        return Path(ctx.paths["roots"]["guest"])

    def python(self, ctx):
        return str(self.root(ctx) / PYTHON)

    def files(self, ctx):
        return ctx.work / "knot"

    def sync_state(self, ctx):
        return read_json(ctx.work / "evalsync.json") or {}

    def save_server(self, ctx):
        (ctx.out / "server.json").write_text(json.dumps(ctx.knot, indent=2) + "\n")

    def prepare(self, ctx):
        target, owners = ctx.cpus["target"], ctx.case["owners"]
        if ctx.config["stock"] and target != list(range(owners)):
            raise RuntimeError(f"the stock case's target CPUs {stacks.cpu_list(target)} are not 0-{owners - 1}: "
                               f"{KNOTD_PINNING}, which would place its workers outside them")
        config = knot_zones.write(self.files(ctx), self.root(ctx) / FIXTURES)
        ctx.knot = dict(config=str(config), owners=dict(requested=ctx.case["owners"], ready=None))
        if ctx.config["stock"]:
            ctx.knot["probes"], ctx.knot_last_probe = 0, 0.0
        if ctx.case["kind"] != "serve" or ctx.config["stock"]:
            return
        experiment = f"knot-{ctx.case['name']}-{os.urandom(6).hex()}"
        ctx.knot["evalsync"] = dict(experiment=experiment, client=CLIENT_ID)
        argv = [self.python(ctx), "-B", ctx.framework_script(EVALSYNC_MANAGER), "--experiment", experiment,
                "--client", CLIENT_ID, "--state", str(ctx.work / "evalsync.json"),
                "--measuring-seconds", str(ctx.budget.ready),
                "--end-seconds", str(ctx.budget.client + ctx.budget.stop + SYNC_END_SECONDS)]
        ctx.sync, _ = ctx.start(argv, "evalsync")
        end = time.monotonic() + SYNC_SECONDS
        while not self.sync_state(ctx).get("listening"):
            if ctx.sync.poll() is not None or time.monotonic() > end:
                raise RuntimeError(f"the evalsync manager did not start (exit {ctx.sync.poll()})")
            time.sleep(0.1)

    def server(self, ctx):
        """The gate's launch, or once measure() moved on, the measurement's (its own limits, no evalsync)."""
        measuring = "measure" in ctx.knot
        limits = ctx.config["measure_limits"] if measuring else ctx.config
        if ctx.config["stock"]:
            return self.knotd(ctx, limits, ctx.knot["measure"] if measuring else ctx.knot)
        argv = [f"{ctx.paths['variant']}/bin/knot-bench", "--config", ctx.knot["config"],
                "--address", ctx.server_address, "--port", str(ctx.ports[0]), "--workers", str(ctx.case["owners"]),
                "--idle-ms", str(limits["idle_ms"]), "--max-clients", str(limits["max_clients"])]
        if ctx.native.get("args"):
            argv += ["--", *ctx.native["args"]]
        env = dict(KNOT_MUX_STATS=str(ctx.work / (STATS_FILE if measuring else GATE_STATS_FILE)))
        if ctx.case["kind"] == "serve" and not measuring:
            env.update(EVALSYNC_EXPERIMENT_ID=ctx.knot["evalsync"]["experiment"], EVALSYNC_CLIENT_ID=CLIENT_ID)
        (ctx.knot["measure"] if measuring else ctx.knot)["argv"] = argv
        return Server(argv, env=env, cwd=str(self.files(ctx)))

    def knotd(self, ctx, limits, record):
        """The stock case's launch: knotd with `limits` (max_clients, idle_ms), recorded in `record`."""
        if ctx.native.get("args"):
            raise RuntimeError(f"knotd takes no native arguments, got {ctx.native['args']}")
        config = knot_zones.knotd(ctx.knot["config"], ctx.server_address, ctx.ports[0], ctx.case["owners"],
                                  limits["max_clients"], limits["idle_ms"])
        argv = [f"{ctx.paths['variant']}/{KNOTD}", "-c", str(config)]
        record.update(argv=argv, knotd_config=config.read_text())
        return Server(argv, cwd=str(self.files(ctx)))

    def output(self, ctx):
        return Path(ctx.server.log).read_text(errors="replace")

    def load_probe(self, ctx, name, seconds):
        """knot_load's probe of every load question from the client namespace, as the command <name> of at most
        <seconds>, its report <name>.json in the case's output: (exit status, the report or {}, output)."""
        report = ctx.out / f"{name}.json"
        report.unlink(missing_ok=True)
        argv = ctx.client_argv([self.python(ctx), "-B", str(LOAD), "probe", "--address", ctx.server_address,
                                "--client-address", ctx.client_address, "--port", str(ctx.ports[0]),
                                "--output", str(report)])
        code, output = ctx.run(argv, name, seconds)
        return code, read_json(report) or {}, output

    def knotd_answers(self, ctx, name):
        """At most one probe (load_probe() as <name>) per PROBE_INTERVAL: whether knotd answered every
        question."""
        wait = ctx.knot_last_probe + PROBE_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.knot_last_probe = time.monotonic()
        ctx.knot["probes"] += 1
        code, found, _ = self.load_probe(ctx, name, READY_PROBE_SECONDS)
        return code == 0 and found.get("passed") is True

    def placement(self, ctx):
        """Where the running knotd's threads may run (knotd_threads(), read until every TCP worker waits on a
        listener, at most PLACEMENT_READS times): dict(target=, online_cpus=, reads=, threads=, problems=
        placement_problems())."""
        target, workers = ctx.cpus["target"], ctx.case["owners"]
        for reads in range(1, PLACEMENT_READS + 1):
            threads = knotd_threads(ctx.server.pid, ctx.ports[0], PROC)
            if sum(thread["listener"] is not None for thread in threads) == workers or reads == PLACEMENT_READS:
                break
            time.sleep(PLACEMENT_INTERVAL)
        return dict(target=target, online_cpus=os.sysconf("SC_NPROCESSORS_ONLN"), reads=reads, threads=threads,
                    problems=placement_problems(threads, target, workers))

    def ready(self, ctx):
        if ctx.config["stock"]:
            if not self.knotd_answers(ctx, "ready-probe"):
                return False
            ctx.knot["owners"].update(evidence="knot_load's probe answered", cpus=ctx.cpus["target"])
            ctx.knot["placement"] = self.placement(ctx)
            return True
        found = marker(ctx.case["stack"]).search(self.output(ctx))
        if ctx.case["kind"] != "serve":
            return found is not None
        if not (found and self.sync_state(ctx).get("measuring")):
            return False
        ctx.knot["owners"].update(ready=int(found.group(1)), evidence=found.group(0), cpus=ctx.cpus["target"])
        return True

    def start_capture(self, ctx):
        """tcpdump on the client VF (config "capture"), once it captures: (proc, log, record)."""
        pcap = ctx.out / CAPTURE_FILE
        argv = ctx.client_argv([str(self.root(ctx) / TCPDUMP), "-i", ctx.client_interface, "-n",
                                "-s", str(CAPTURE_SNAPLEN), "-c", str(CAPTURE_PACKETS), "-B", str(CAPTURE_BUFFER_KIB),
                                "--immediate-mode", "--time-stamp-precision=nano", "-w", str(pcap),
                                f"tcp and host {ctx.server_address} and port {ctx.ports[0]}"],
                               cpus=ctx.cpus["observer"])
        record = ctx.knot["capture"] = dict(argv=argv, pcap=str(pcap), exit_status=None)
        proc, log = ctx.start(argv, "client-capture")
        record["log"] = str(log)
        end = time.monotonic() + CAPTURE_SECONDS
        while "listening on" not in Path(log).read_text(errors="replace"):
            if proc.poll() is not None or time.monotonic() > end:
                ctx.signal(proc, SIGTERM)
                raise RuntimeError(f"tcpdump did not capture in {CAPTURE_SECONDS} s (exit {proc.poll()}): "
                                   f"{Path(log).read_text(errors='replace')[-1000:]}")
            time.sleep(POLL)
        record["started_wall"] = time.time()
        return proc, record

    def stop_capture(self, ctx, proc, record):
        ctx.signal(proc, SIGTERM)
        record["exit_status"] = ctx.wait(proc, CAPTURE_SECONDS)
        record["stopped_wall"] = time.time()
        record["output"] = Path(record["log"]).read_text(errors="replace")[-1000:]
        if Path(record["pcap"]).exists():
            os.chmod(record["pcap"], 0o644)

    def client(self, ctx):
        port = ctx.ports[0]
        if ctx.case["stack"] in stacks.KERNEL_SOCKETS:
            ctx.knot["kernel_listeners"] = kernel_listeners(ctx.server.pid, port)
        if ctx.native.get("status"):
            token = f"{ctx.case['name']}-before-client"
            _, waiting, seconds = stack_native.snapshot(ctx.native, token)
            ctx.knot["before_client_snapshot"] = dict(token=token, unanswered=waiting, seconds=seconds)
            shutil.copyfile(ctx.native["status"], ctx.out / BEFORE_CLIENT_STATUS_FILE)
        capture = self.start_capture(ctx) if ctx.config.get("capture") else None
        self.save_server(ctx)
        try:
            return self.run_client(ctx, port)
        finally:
            if capture:
                self.stop_capture(ctx, *capture)
                self.save_server(ctx)

    def run_client(self, ctx, port):
        """The protocol phase's client and, once it passed, a churn's (churn_client()), within the client phase's
        seconds: their result (merged())."""
        end = time.monotonic() + ctx.config["client_seconds"]
        result = self.knot_client(ctx, port, "client", ctx.out / "client.json", ctx.config["client_seconds"])
        if ctx.config["churn"] and result["code"] == 0 and (result["report"] or {}).get("passed") is True:
            result = merged(result, self.churn_client(ctx, port, max(1, end - time.monotonic())))
        # When a churn's TIME-WAIT began (time_wait())
        ctx.knot["client_ended_monotonic"] = time.monotonic()
        return result

    def knot_client(self, ctx, port, name, report, seconds, churn=()):
        """knot_client.py with the arguments <churn> added, as the command <name> of at most <seconds>, its report in
        <report>: dict(code=, output=, report=)."""
        knotd = ["--knotd-idle-timeout", str(knot_zones.knotd_idle_seconds(ctx.config["idle_ms"]))] \
            if ctx.config["stock"] else []
        argv = ctx.client_argv([self.python(ctx), "-B", str(HERE / "knot_client.py"), "--address", ctx.server_address,
                                "--client-address", ctx.client_address, "--port", str(port),
                                "--workers", str(ctx.case["owners"]), "--output", str(report), *churn, *knotd])
        code, output = ctx.run(argv, name, seconds)
        return dict(code=code, output=output[-2000:], report=read_json(report))

    def churn_client(self, ctx, port, seconds):
        """The churn's client (knot_client --churn-only) and, on a stack with a status file, the owners' counter
        snapshots right before and after it and their discards across it (churn_drops(), as ctx.knot["churn_drops"]):
        the client's result."""
        before = self.churn_snapshot(ctx, "before")
        result = self.knot_client(ctx, port, "churn", ctx.out / CHURN_REPORT_FILE, seconds,
                                  ["--churn", str(ctx.config["churn"]),
                                   "--churn-seconds", str(ctx.config["churn_seconds"]), "--churn-only"])
        after = self.churn_snapshot(ctx, "after")
        if before is not None:
            ctx.knot["churn_drops"] = churn_drops(before, ctx.knot["before_churn_snapshot"]["token"], after,
                                                  ctx.knot["after_churn_snapshot"]["token"])
            # kept at once, should the case end before stop() saves it again
            self.save_server(ctx)
        return result

    def churn_snapshot(self, ctx, phase):
        """On a stack with a status file, a counter snapshot of every owner at the churn's <phase> ("before",
        "after"), recorded as ctx.knot["<phase>_churn_snapshot"] and its status kept as CHURN_STATUS_FILES[phase]:
        the status, None on another stack."""
        if not ctx.native.get("status"):
            return None
        token = f"{ctx.case['name']}-{phase}-churn"
        status, waiting, seconds = stack_native.snapshot(ctx.native, token)
        ctx.knot[f"{phase}_churn_snapshot"] = dict(token=token, unanswered=waiting, seconds=seconds)
        shutil.copyfile(ctx.native["status"], ctx.out / CHURN_STATUS_FILES[phase])
        return status

    def stop_launch(self, ctx, record, coordinated):
        """Stop the running launch (its record: ctx.knot, or ctx.knot["measure"]) and judge its exit and,
        if `coordinated` (the gate's launch), evalsync's end; returns the problems."""
        # Today's rule: SIGINT stops two owners, SIGTERM any other count.
        sig = SIGINT if ctx.case["owners"] == 2 else SIGTERM
        problems = []
        code = ctx.stop_server(sig, ctx.config["stop_seconds"])
        record["stop"] = dict(signal=sig.name, exit_status=code)
        if code != 0:
            server = "knotd" if ctx.config["stock"] else "knot-bench"
            problems.append(f"{server} exited with status {code} on {sig.name}, not cleanly")
        if coordinated:
            sync = ctx.wait(ctx.sync, SYNC_END_SECONDS)
            state = self.sync_state(ctx)
            ctx.knot["evalsync"].update(exit_status=sync, **{k: state.get(k) for k in ("measuring", "ended", "done",
                                                                                        "measurement_done", "workers")})
            if sync != 0 or not (state.get("done") and state.get("measurement_done")):
                problems.append(f"evalsync end/stop missing: {state}")
        return problems

    def stop(self, ctx):
        measured = ctx.knot.get("measure")
        if measured is None:
            problems = self.stop_launch(ctx, ctx.knot, not ctx.config["stock"])
            ctx.knot["owner_stats"] = read_json(ctx.work / GATE_STATS_FILE)
        elif measured.get("started"):
            problems = self.stop_launch(ctx, measured, False)
            measured["owner_stats"] = read_json(ctx.work / STATS_FILE)
        else:
            # measure() stopped the gate's launch and judged it, and started no other.
            problems = []
        if ctx.case["stack"] in stacks.KERNEL_SOCKETS:
            # The server released its address and port.
            try:
                with socket.socket() as released:
                    released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    released.bind((ctx.server_address, ctx.ports[0]))
                    released.listen()
                ctx.knot["released"] = True
            except OSError as error:
                ctx.knot["released"] = False
                problems.append(f"{ctx.server_address}:{ctx.ports[0]} cannot be bound after the server: {error}")
        self.save_server(ctx)
        return problems

    # -- measure mode --------------------------------------------------------

    def measure_ready(self, ctx, record):
        """Wait until the measurement's launch reports every owner ready and, where the stack keeps a status
        file (ntcp), every owner listens on the port; returns the problems."""
        started, seconds = time.monotonic(), ctx.config["measure_seconds"]["ready"]
        if ctx.config["stock"]:
            return self.measure_knotd_ready(ctx, record, started, seconds)
        owners, unserved = ctx.case["owners"], ["not started"]
        while True:
            code = ctx.server.proc.poll()
            if code is not None:
                return [f"the measurement's knot-bench exited with status {code} before it was ready: "
                        f"{self.output(ctx)[-400:]}"]
            found = marker(ctx.case["stack"]).search(self.output(ctx))
            if found:
                status = stack_native.server_status(ctx.native)
                unserved = stack_native.unserved(status, ctx.ports) if status is not None else []
                if not unserved:
                    record["ready"] = dict(owners=int(found.group(1)), evidence=found.group(0),
                                           seconds=round(time.monotonic() - started, 3))
                    ready = record["ready"]["owners"]
                    return [] if ready == owners else [f"the measurement's knot-bench reported {ready} owners "
                                                       f"ready, {owners} requested"]
            if time.monotonic() - started > seconds:
                return [f"the measurement's knot-bench was not ready in {seconds} s: "
                        + ("; ".join(unserved) if found else "no ready line")]
            time.sleep(POLL)

    def measure_knotd_ready(self, ctx, record, started, seconds):
        """measure_ready() of the stock case: until knotd answers knot_load's probe; returns the problems."""
        while True:
            code = ctx.server.proc.poll()
            if code is not None:
                return [f"the measurement's knotd exited with status {code} before it was ready: "
                        f"{self.output(ctx)[-400:]}"]
            if self.knotd_answers(ctx, "measure-ready-probe"):
                record["ready"] = dict(evidence="knot_load's probe answered",
                                       seconds=round(time.monotonic() - started, 3))
                record["placement"] = self.placement(ctx)
                return [f"the measurement's launch: {problem}" for problem in record["placement"]["problems"]]
            if time.monotonic() - started > seconds:
                return [f"the measurement's knotd did not answer knot_load's probe in {seconds} s"]

    def time_wait(self, ctx, record):
        """After a churn: the client closes each of its connections first, so the churn ends with the client
        VF's ephemeral ports to the server in TIME-WAIT (Linux's 60 s), and a new connection from there
        fails with EADDRNOTAVAIL until they expire. Wait until measure_seconds["time_wait"] passed since
        the client phase ended; returns the problems."""
        seconds = ctx.config["measure_seconds"]["time_wait"]
        if not seconds:
            return []
        ended = ctx.knot.get("client_ended_monotonic")
        if ended is None:
            return ["the client phase's end is unknown: cannot wait out the churn's TIME-WAIT"]
        waited = max(0.0, ended + seconds - time.monotonic())
        time.sleep(waited)
        record["time_wait"] = dict(seconds=seconds, waited=round(waited, 3))
        return []

    def probe(self, ctx, record):
        """knot_load's probe of every load question; returns the problems."""
        code, found, output = self.load_probe(ctx, "measure-probe", ctx.config["measure_seconds"]["probe"])
        record["probe"] = dict(exit_status=code, passed=found.get("passed"), problems=found.get("problems"))
        if code == 0 and found.get("passed") is True:
            return []
        return [f"the load's probe: {problem}" for problem in found.get("problems") or
                [f"exited with status {code}: {output[-400:]}"]]

    def stop_gate(self, ctx):
        """End the gate's launch, judged as stop() and, on a stack with a status file, the case phase would
        judge it; returns the problems."""
        path = ctx.native.get("status")
        token = None
        if path:
            token = f"{ctx.case['name']}-gate-before-stop"
            _, waiting, seconds = stack_native.snapshot(ctx.native, token)
            ctx.knot["gate_snapshot"] = dict(token=token, unanswered=waiting, seconds=seconds)
        problems = self.stop_launch(ctx, ctx.knot, not ctx.config["stock"])
        ctx.knot["owner_stats"] = read_json(ctx.work / GATE_STATS_FILE)
        if path:
            status = stack_native.server_status(ctx.native)
            if status is None:
                problems.append("the gate's server wrote no status")
            else:
                shutil.copyfile(path, ctx.out / GATE_STATUS_FILE)
                problems += stack_native.status_problems(status, token, ctx.native["lcores"],
                                                         residence=bool(ctx.native.get("residence")),
                                                         autocorking=ctx.native["autocorking"])
                ctx.knot["gate_deviations"] = stack_native.status_deviations(status, token)
            for stale in (Path(path), Path(path + ".snapshot")):
                stale.unlink(missing_ok=True)
        return problems

    def measure(self, ctx):
        ctx.measure_results(points=[])
        problems = self.stop_gate(ctx)
        record = ctx.knot["measure"] = dict(started=False, limits=ctx.config["measure_limits"])
        self.save_server(ctx)
        if problems:
            return [f"the gate's launch: {problem}" for problem in problems]
        # The gate's server exited already: this starts the measurement's (server()).
        ctx.restart_server(SIGTERM, ctx.config["stop_seconds"])
        record["started"] = True
        problems = self.measure_ready(ctx, record) or self.time_wait(ctx, record) or self.probe(ctx, record)
        self.save_server(ctx)
        if problems:
            return problems
        workloads = [load.Workload(name, "dns", config, knot_load.FIELDS[name])
                     for name, config in knot_load.WORKLOADS.items()]
        # first: it marks the placement the Observer's stands beside (knotd has no owners' statistics)
        first = [] if ctx.config["stock"] else [load.OwnerStats(ctx.work / STATS_FILE)]
        return load.sweep(ctx, "knot", ctx.ports[0], workloads, first)

    def verdict(self, ctx, result):
        problems = []
        owners = ctx.case["owners"]
        report = result["report"] or {}
        if result["code"] != 0 or report.get("passed") is not True:
            problems.append(f"the DNS client failed ({result['code']}): {report.get('error') or result['output'][-400:]}")
        requested, ready = ctx.knot["owners"]["requested"], ctx.knot["owners"]["ready"]
        if not ctx.config["stock"] and (requested != owners or ready != owners):
            problems.append(f"{owners} owners requested, the server reported {ready} ready")
        if ctx.config["stock"]:
            problems += ctx.knot["placement"]["problems"]
        if ctx.case["stack"] in stacks.KERNEL_SOCKETS and ctx.knot.get("kernel_listeners") != owners:
            problems.append(f"{ctx.knot.get('kernel_listeners')} kernel listeners, one per owner ({owners}) expected")
        capacity = report.get("capacity")
        if report.get("passed") is True and capacity:
            if capacity["admitted"] > ctx.config["max_clients"] * owners:
                problems.append(f"{capacity['admitted']} clients admitted beyond the cap of "
                                f"{ctx.config['max_clients']} per owner")
        churn = ctx.config["churn"]
        if churn and not (report.get("churn_completed_valid_replies", 0) >= churn and report.get("churn_errors") == 0):
            problems.append(f"churn incomplete: {report.get('churn_completed_valid_replies')} of {churn} replies, "
                            f"{report.get('churn_errors')} errors")
        problems += (ctx.knot.get("churn_drops") or {}).get("problems", [])
        return problems

    def refusal(self, ctx, record):
        text = self.output(ctx)
        problems = []
        if REFUSAL not in text.splitlines():
            problems.append(f"no {REFUSAL!r} line in the server's output")
        if " ready" in text:
            problems.append("the server reported ready")
        if not (isinstance(record["exit_status"], int) and record["exit_status"] > 0):
            problems.append(f"exit status {record['exit_status']}, not a failure exit")
        return problems


def merged(protocol, churn):
    """The client phase's result of the protocol phase's client <protocol> (dict(code=, output=, report=)) and the
    churn's <churn> after it: the first failing exit status, both outputs, and the protocol phase's report with the
    churn's counts, passed only if both passed (the error the churn's, if it failed)."""
    report = dict(protocol["report"])
    found = churn["report"] or {}
    report.update(churn_completed_valid_replies=found.get("churn_completed_valid_replies", 0),
                  churn_errors=found.get("churn_errors"), passed=found.get("passed") is True)
    if found.get("passed") is not True:
        report["error"] = found.get("error") or f"the churn's client exited with status {churn['code']}"
    return dict(code=protocol["code"] or churn["code"], output=(protocol["output"] + churn["output"])[-2000:],
                report=report)


def churn_drops(before, before_token, after, after_token):
    """Each owner's discards by reason across a churn, from its counter snapshot answering <before_token> in the
    status <before> to the one answering <after_token> in <after> (stacks.native.drop_growth()): dict(flat=
    CHURN_FLAT_DROPS, owners={owner: drop growth, None without both snapshots}, summed=, notes=, problems=). A
    CHURN_FLAT_DROPS reason that grew, or an owner without both snapshots, is a problem."""
    answers = [stack_native.answered(status, token) for status, token in ((before, before_token), (after, after_token))]
    owners, notes, problems = {}, [], []
    for member in stack_native.owners_of(after):
        owner = member["owner"]
        old, new = (found.get(owner) for found in answers)
        if old is None or new is None:
            problems.append(f"ntcp owner {owner} did not answer the counter snapshot "
                            f"{'before' if old is None else 'after'} the churn")
            owners[str(owner)] = None
            continue
        grown = owners[str(owner)] = stack_native.drop_growth(old, new, f"ntcp owner {owner}", notes)
        problems += [f"ntcp owner {owner}: {count} {reason} discards across the churn (fresh SYNs to the client's "
                     f"reused ports must reach the listener)"
                     for reason in CHURN_FLAT_DROPS for count in [grown["reasons"].get(reason, 0)] if count > 0]
    return dict(flat=list(CHURN_FLAT_DROPS), owners=owners, summed=stack_native.drop_summed(list(owners.values())),
                notes=notes, problems=problems)


PLUGIN = Knot()
