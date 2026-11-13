"""SPDK's guest side: nvmf_tgt_userspace on the server VF, its NVMe/TCP initiator for the gate
(spdk_client.py), Xylem and spdk_nvmf_perf in the client namespace.

The target runs on the stack's owner CPUs (target), `--owners <owners>` reactors (one EAL lcore per
owner CPU), each a socket-mux owner with a listener of its own on PORT (SO_REUSEPORT; on ntcp the
owners' listeners share the one address, flows divided among them by hash); the stack's native
arguments go through `--socket-mux-extras`. Its JSON configuration (target_config(), config.json in
the case's directory) makes one Malloc namespace, the TCP transport and the subsystem's listener on
the server address. Its JSON-RPC socket is in a directory of its own. A target whose stack's
library initialized EAL takes that EAL's lcores and refuses another owner count itself
(nvmf_main.c); the plugin requires stacks.OWNERS_ON_EAL_LCORES, so that ntcp's shim starts one
per owner on its CPU and each reactor is the owner of its lcore's index. Readiness: the target's ready line, its subsystem's listener over RPC, then an
ICReq/ICResp exchange from the client namespace. The client phase checks the reactors over RPC
(one per owner), then runs the correctness gate: integrity runs (spdk_client.integrity: one
controller, an I/O queue per owner, each writing in capsule and by R2T and reading back) until
every owner's poll group (nvmf_get_stats) completed I/O. Measure mode runs Xylem's readback-compare
mode once, sweeps WORKLOADS through the harness's Xylem load (load.py), each measured window's
point placed by its connections per owner from the owners' statistics (SPDK_MUX_STATS names
STATS_FILE in the work directory, rewritten every 500 ms; its admin queues counted beside the I/O
queues: NvmeOwnerStats) and recorded with each poll group's I/O queues and completed I/O
(PollGroups), then, per workload, runs spdk_nvmf_perf at the Xylem point of PARITY concurrency's
queues, depth, block size and mix and records both side by side (results' `parity`; no tolerance).
SIGINT stops the target: it must exit 0 within the stop budget, and on a stack whose owners utcp ends
on their reactors (OWNER_ENDS) every owner must have logged its end. A functional case stops it twice:
idle after the gate (its connections closed), then, started again, under the active client
(spdk_client.active: an I/O queue per owner, writing and reading back without pause), whose queues
must each end by the target closing or resetting them, with no read differing. The helper module
spdk_client is installed next to this file.
"""
import json
from pathlib import Path
import re
import shutil
import socket
from signal import SIGINT, SIGKILL
import statistics
import tempfile
import time

import load
from plugin import GuestPlugin, Server
from stacks import native as stack_native

HERE = Path(__file__).resolve().parent
EXECUTABLE = "bin/nvmf_tgt_userspace"
# In the guest root: the client's interpreter; in the client root: SPDK's initiator.
PYTHON = "bin/spdk-test-python"
PERF = "bin/spdk_nvmf_perf"
CLIENT = HERE / "spdk_client.py"
ATTEMPT_INTERVAL = 1.0
READY_LINE = "bench ready."
# The target's line naming who initialized EAL (nvmf_main.c).
EAL_LINE = re.compile(r"^nvmf: EAL (initialized by (?:the stack|SPDK))", re.M)
# How the target refuses an owner count: its own check of the stack's EAL lcores (nvmf_main.c), its
# reactor count, or the stack executor's refusal of the owner group.
REFUSAL = re.compile(r"(^nvmf: \d+ owners requested, the stack's EAL runs \d+ lcores$)|"
                     r"(nvmf: \d+ owners requested, SPDK runs \d+ reactors$)|(^mux_workers_start: .+ \(\d+\)$)", re.M)
# The stacks whose owners utcp ends, each on its reactor once the owner's last sock group and socket
# closed (userspace_tcp.c utcp_owner_release), and the line it logs for each: ntcp's shim and IX have
# an end per owner thread; IX has no status file, so the lines are what shows its owners ended.
OWNER_ENDS = ("ntcp", "ix")
OWNER_ENDED = re.compile(r"^utcp: owner (\d+) ended$", re.M)
# The active client writes this file in the work directory once every I/O queue read back a round.
ACTIVE_READY = "active.ready"
# The idle stop's status file (a stack that keeps one: ntcp), kept in the case's directory.
IDLE_STATUS_FILE = "idle-status.json"
# The owners' statistics (SPDK_MUX_STATS), in the work directory.
STATS_FILE = "owner-stats.json"
CONFIG_FILE = "config.json"
# Xylem's workloads over the whole namespace: a block size, the share of reads, the access and the
# commands each I/O queue keeps in flight (its depth: max_pending_per_connection).
WORKLOADS = {"4k-randread": dict(block_size=4096, read_percent=100, access="random", pending=16),
             "4k-randwrite": dict(block_size=4096, read_percent=0, access="random", pending=16),
             "64k-write": dict(block_size=65536, read_percent=0, access="sequential", pending=8)}
# Xylem's load threads on the first LOAD_THREADS peer CPUs only (load.Sweep cpus), not on every one as
# the other plugins': the parity run of spdk_nvmf_perf mirrors a point with as many I/O queues on each
# of its workers, and host.py PARITY_CONCURRENCY's 8 or 16 queues split evenly over 4 threads, not over
# the 7 peer CPUs.
LOAD_THREADS = 4
# Xylem's readback-compare run: threads x connections x depth, a 50% mix, random, over the first
# verify_blocks blocks.
VERIFY = dict(threads=4, connections=2, pending=4, read_percent=50)
# spdk_nvmf_perf's sock implementation: SPDK's own posix one over the client namespace's kernel TCP.
PERF_SOCK = "posix"
PERF_LINE = re.compile(r"^(?P<what>Total|.+ from core\s+(?P<core>\d+))\s*:\s+(?P<values>(?:-?[0-9.]+\s+){4}-?[0-9.]+)"
                       r"\s*$")


def save(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, indent=2) + "\n")


def tail(path, size=4000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError:
        return ""


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


class RpcError(Exception):
    pass


def rpc(path, method, params=None, timeout=10.0):
    """One JSON-RPC request on the target's socket: its result; an error answer raises RpcError."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        request = dict(jsonrpc="2.0", id=1, method=method, **({"params": params} if params is not None else {}))
        sock.sendall(json.dumps(request).encode())
        data = b""
        while True:
            chunk = sock.recv(1 << 16)
            if not chunk:
                raise RpcError(f"{method}: the target closed the RPC connection")
            data += chunk
            try:
                response = json.loads(data)
                break
            except ValueError:
                continue
    if "error" in response:
        raise RpcError(f"{method}: {response['error']}")
    return response["result"]


def target_config(config, address):
    """The target's JSON configuration: iobuf's pools, utcp, the Malloc namespace, the TCP transport,
    the subsystem with the namespace and its listener on `address`."""
    def call(method, **params):
        return dict(method=method, params=params)
    return dict(subsystems=[
        dict(subsystem="iobuf", config=[call("iobuf_set_options", **config["iobuf"])]),
        dict(subsystem="sock", config=[call("sock_set_default_impl", impl_name="utcp")]),
        dict(subsystem="bdev", config=[call("bdev_malloc_create", name="Malloc0", num_blocks=config["blocks"],
                                            block_size=config["block_size"])]),
        dict(subsystem="nvmf", config=[
            call("nvmf_create_transport", **config["transport"]),
            call("nvmf_create_subsystem", nqn=config["nqn"], serial_number=config["serial"], allow_any_host=True),
            call("nvmf_subsystem_add_ns", nqn=config["nqn"], namespace=dict(bdev_name="Malloc0", nsid=1)),
            call("nvmf_subsystem_add_listener", nqn=config["nqn"], listen_address=dict(
                trtype="TCP", adrfam="IPv4", traddr=address, trsvcid=str(config["port"])))])])


def lcores(owners, cpus):
    """EAL's lcore map: lcore i on the i-th owner CPU (in turn over them for a refused count)."""
    return ",".join(f"{i}@{cpus[i % len(cpus)]}" for i in range(owners))


def served_groups(stats):
    """The poll groups (in their order) that completed I/O on an I/O queue pair."""
    return [index for index, group in enumerate(stats["poll_groups"])
            if group.get("io_qpairs", 0) > 0 and group.get("completed_nvme_io", 0) > 0]


def gate_problems(gate, owners):
    """The gate's record against the case: its attempts' own problems, a poll group per owner, every
    one completing I/O, every write read back."""
    if not isinstance(gate, dict):
        return ["no gate record"]
    problems = list(gate.get("problems") or [])
    attempts = gate.get("attempts") or []
    for attempt in attempts:
        problems += [f"attempt {attempt.get('attempt')}: {text}" for text in attempt.get("problems") or []]
    if problems:
        return problems
    if not attempts:
        return ["the gate ran no integrity run"]
    groups = gate.get("poll_groups") or []
    if len(groups) != owners:
        return [f"the target has {len(groups)} poll groups, not one per owner ({owners})"]
    served = gate.get("served") or []
    if served != list(range(owners)):
        problems.append(f"poll groups {served} completed I/O, not all of {owners} owners'")
    if sum(a.get("reads", 0) for a in attempts) == 0 or any(a.get("reads") != a.get("writes") for a in attempts):
        problems.append("the gate did not read back every write")
    if not any(a.get("r2t_writes") for a in attempts) or not any(a.get("in_capsule_writes") for a in attempts):
        problems.append("the gate wrote no data in capsule or none by R2T")
    return problems


def refusal_problems(record, owners):
    """A refused owner count: the target exited by itself, non-zero, without serving, with its
    refusal (or the stack executor's) of the owner count."""
    problems = []
    if record.get("exit_status") is None:
        problems.append(f"the target did not exit by itself with {owners} owners")
    elif record["exit_status"] == 0:
        problems.append(f"the target exited with status 0 with {owners} owners")
    if record.get("served"):
        problems.append(f"the target answered an ICReq with {owners} owners")
    if not REFUSAL.search(record.get("diagnostic") or ""):
        problems.append(f"the refusal is not the target's or the executor's refusal of the owner count: "
                        f"{(record.get('diagnostic') or '')[-400:]!r}")
    return problems


def workloads(config):
    """The load.Workloads of WORKLOADS over the whole namespace (its LBAs)."""
    found = []
    for name, spec in WORKLOADS.items():
        protocol = dict(subnqn=config["nqn"], nsid=1, block_size=spec["block_size"],
                        read_percent=spec["read_percent"], access=spec["access"], lba_start=0,
                        lba_count=config["blocks"], verify=False)
        found.append(load.Workload(name, "nvme-tcp", protocol,
                                   dict(block_size=spec["block_size"], read_percent=spec["read_percent"],
                                        access=spec["access"]), pending=spec["pending"]))
    return found


def verify_workload(config):
    return load.Workload("verify", "nvme-tcp", dict(subnqn=config["nqn"], nsid=1, block_size=config["block_size"],
                                                    read_percent=VERIFY["read_percent"], access="random",
                                                    lba_start=0, lba_count=config["verify_blocks"], verify=True),
                         pending=VERIFY["pending"])


def perf_pattern(spec):
    """spdk_nvmf_perf's -w (and -M for a mix) of a workload."""
    random = spec["access"] == "random"
    if spec["read_percent"] == 100:
        return ["randread" if random else "read"]
    if spec["read_percent"] == 0:
        return ["randwrite" if random else "write"]
    return ["randrw" if random else "rw", "-M", str(spec["read_percent"])]


def parity_shape(spec, concurrency, cpus):
    """The Xylem point's shape at `concurrency` on load CPUs `cpus`: (load threads' CPUs, I/O queues
    per thread, depth); a split that is not even raises ValueError (spdk_nvmf_perf has as many queues
    on every worker)."""
    total, pending = load.point_connections(concurrency, spec["pending"])
    threads = load.load_threads(cpus, total)
    if len(set(threads["connections_per_thread"])) > 1:
        raise ValueError(f"{total} I/O queues do not split evenly over {threads['threads']} load threads: "
                         f"{threads['connections_per_thread']}")
    return threads["cpus"], threads["connections_per_thread"][0], pending


def perf_argv(path, config, spec, threads, queues, pending, address, settings):
    """spdk_nvmf_perf with Xylem's point shape: a worker per load thread, `queues` I/O queues each
    (-P) with `pending` commands on each (-q counts a worker's commands over its queues)."""
    trid = (f"trtype:TCP adrfam:IPv4 traddr:{address} trsvcid:{config['port']} subnqn:{config['nqn']}")
    return [path, "--no-pci", "--env-context=--no-huge --legacy-mem", "--iova-mode", "va",
            "--lcores", lcores(len(threads), threads), "-s", str(config["perf_mem_mib"]),
            "-q", str(queues * pending), "-P", str(queues), "-o", str(spec["block_size"]), "-w", *perf_pattern(spec),
            "-t", str(settings["window"]), "-a", str(settings["warmup"]), "-S", PERF_SOCK, "-r", trid]


def perf_totals(text):
    """spdk_nvmf_perf's results (nvmf_perf.c print_performance): each worker's and the Total row's
    IOPS, MiB/s and average, min and max latency (us), of its last table, and how many tables it
    printed. nvmf_perf.c prints the window's table twice: once from the main core's worker at the
    window's end (work_fn) and once after every worker returned (main), the last one with every
    worker's final counts. No Total row raises ValueError."""
    tables, rows, total = 0, [], None
    for line in re.split(r"[\r\n]", text):
        if line.startswith("Device Information"):
            tables, rows, total = tables + 1, [], None
            continue
        match = PERF_LINE.match(line)
        if not match:
            continue
        values = [float(v) for v in match["values"].split()]
        row = dict(zip(("iops", "mib_s", "mean_us", "min_us", "max_us"), values))
        if match["what"] == "Total":
            total = row
        else:
            rows.append(dict(row, core=int(match["core"])))
    if total is None:
        raise ValueError("no Total row in spdk_nvmf_perf's output")
    return dict(total=total, workers=rows, tables=tables)


class NvmeOwnerStats(load.OwnerStats):
    """OwnerStats whose connections are a Xylem run's I/O queues and its admin queues: one
    controller per load thread (io_queues_per_controller left to Xylem: all of a thread's queues)."""

    def complete(self, fields, point):
        if fields["owners"] is None or "unknown" in fields:
            return fields, {}, []
        controllers = point["load_threads"]["threads"]
        fields, marks, deviations = super().complete(fields, dict(point, connections=point["connections"]
                                                                  + controllers))
        fields.update(io_connections=point["connections"], admin_connections=controllers)
        return fields, marks, deviations


class PollGroups(load.StackHook):
    """Each poll group's I/O queue pairs and completed NVMe I/O in the window (nvmf_get_stats around
    it; the target answers on its first reactor, outside the window)."""
    key = "poll_groups"

    def __init__(self, path, seconds):
        self.path, self.seconds = path, seconds

    def read(self):
        return {group["name"]: dict(io_qpairs=group["io_qpairs"], completed_nvme_io=group["completed_nvme_io"])
                for group in rpc(self.path, "nvmf_get_stats", timeout=self.seconds)["poll_groups"]}

    def begin(self, ctx, window):
        try:
            return self.read()
        except (OSError, RpcError, KeyError, ValueError) as error:
            return error

    def end(self, ctx, window, state):
        try:
            last = self.read()
        except (OSError, RpcError, KeyError, ValueError) as error:
            last = error
        failed = [value for value in (state, last) if isinstance(value, Exception)]
        if failed:
            return dict(groups=None), [f"nvmf_get_stats: {type(e).__name__}: {e}" for e in failed]
        if set(state) != set(last):
            return dict(groups=None), [f"the poll groups changed in the window: {sorted(state)}, {sorted(last)}"]
        return dict(groups={name: {key: last[name][key] - state[name][key] for key in last[name]}
                            for name in sorted(last)}), []


class Spdk(GuestPlugin):
    def root(self, ctx, name):
        return Path(ctx.paths["roots"][name])

    def save_record(self, ctx):
        save(ctx.out / "spdk.json", ctx.spdk)

    def rpc(self, ctx, method, params=None):
        return rpc(ctx.spdk_rpc, method, params, ctx.config["seconds"]["rpc"])

    def prepare(self, ctx):
        directory = Path(tempfile.mkdtemp(prefix="spdk-rpc-"))
        ctx.spdk_rpc_dir, ctx.spdk_rpc = directory, directory / "rpc.sock"
        config = target_config(ctx.config, ctx.server_address)
        save(ctx.out / CONFIG_FILE, config)
        ctx.spdk = dict(build=ctx.config.get("build"), memory=ctx.config["memory"], probes=0, rpc=str(ctx.spdk_rpc),
                        config=str(ctx.out / CONFIG_FILE))
        ctx.spdk_last_probe, ctx.spdk_ready_line = 0.0, False
        # the active client (start_active()); whether the idle stop left the target stopped
        ctx.spdk_active, ctx.spdk_down = None, False

    def server(self, ctx):
        config, owners = ctx.config, ctx.case["owners"]
        argv = [f"{ctx.paths['variant']}/{EXECUTABLE}", "--owners", str(owners), "--no-pci",
                "--mem-size", str(config["mem_mib"]), "--lcores", lcores(owners, ctx.cpus["target"]),
                "--env-context=--no-huge --legacy-mem", "--iova-mode", "va", "--num-trace-entries", "0",
                "--disable-cpumask-locks", "--rpc-socket", str(ctx.spdk_rpc), "--config", str(ctx.out / CONFIG_FILE)]
        native = list(ctx.native.get("args") or [])
        spaced = [arg for arg in native if not arg or any(c.isspace() for c in arg)]
        if spaced:
            # nvmf_main.c splits --socket-mux-extras at spaces
            raise ValueError(f"native arguments {spaced} do not survive --socket-mux-extras")
        if native:
            argv += ["--socket-mux-extras", " ".join(native)]
        env = dict(SPDK_MUX_STATS=str(ctx.work / STATS_FILE))
        ctx.spdk.update(argv=argv, env=env, cpus=ctx.cpus["target"])
        return Server(argv, env=env)

    # -- client namespace ----------------------------------------------------

    def client_command(self, ctx, command, *argv):
        return ctx.client_argv([str(self.root(ctx, "guest") / PYTHON), "-B", "-s", str(CLIENT), command, "--host",
                                ctx.server_address, "--port", str(ctx.config["port"]), *map(str, argv)])

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        """A command: (exit status or None if it outlived <seconds>, its output)."""
        proc, log = ctx.start(argv, name, stdout=stdout)
        try:
            code = ctx.wait(proc, seconds)
        except Exception:
            ctx.signal(proc, SIGKILL)
            ctx.wait(proc, ctx.config["seconds"]["kill"])
            code = None
        return code, tail(log)

    def ready(self, ctx):
        # at most one probe a second
        wait = ctx.spdk_last_probe + ATTEMPT_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.spdk_last_probe = time.monotonic()
        ctx.spdk["probes"] += 1
        log = tail(ctx.server.log, 1 << 20)
        eal = EAL_LINE.search(log)
        if eal:
            ctx.spdk["eal"] = eal[1]
        refusal = ctx.case["kind"] == "refuse"
        if not ctx.spdk_ready_line:
            ctx.spdk_ready_line = READY_LINE in log
            if not ctx.spdk_ready_line and not refusal:
                return False
        try:
            subsystems = self.rpc(ctx, "nvmf_get_subsystems")
        except (OSError, RpcError, ValueError) as error:
            ctx.spdk["last_rpc_error"] = f"{type(error).__name__}: {error}"
            if not refusal:
                return False
            subsystems = []
        listening = any(s.get("nqn") == ctx.config["nqn"] and any(
            a.get("traddr") == ctx.server_address and a.get("trsvcid") == str(ctx.config["port"])
            for a in s.get("listen_addresses") or []) for s in subsystems)
        if not listening and not refusal:
            return False
        seconds = ctx.config["seconds"]["probe"]
        code, output = self.bounded(ctx, self.client_command(ctx, "probe", "--timeout", seconds), "probe",
                                    seconds + 5)
        if refusal:
            with (ctx.out / "refusal.log").open("a") as record:
                record.write(f"probe {ctx.spdk['probes']}: exit status {code}: {output.strip()[-300:]}\n")
        return code == 0

    def client(self, ctx):
        config, seconds, owners = ctx.config, ctx.config["seconds"], ctx.case["owners"]
        problems = []
        try:
            reactors = self.rpc(ctx, "framework_get_reactors")["reactors"]
            ctx.spdk["reactors"] = [r.get("lcore") for r in reactors]
            if len(reactors) != owners:
                problems.append(f"the target runs {len(reactors)} reactors, not one per owner ({owners})")
        except (OSError, RpcError, KeyError, ValueError) as error:
            problems.append(f"framework_get_reactors: {type(error).__name__}: {error}")
        gate = dict(owners=owners, attempts=[], poll_groups=[], served=[], problems=[])
        end = time.monotonic() + seconds["gate"]
        for attempt in range(config["gate"]["attempts"]):
            if problems or time.monotonic() > end:
                break
            out = ctx.out / f"integrity-{attempt}.json"
            out.unlink(missing_ok=True)
            code, output = self.bounded(ctx, self.client_command(
                ctx, "integrity", "--nqn", config["nqn"], "--qpairs", owners, "--attempt", attempt,
                "--blocks", config["blocks"], "--block-size", config["block_size"],
                "--region-blocks", config["gate"]["region_blocks"], "--timeout", seconds["request"],
                "--out", out), f"integrity-{attempt}", seconds["attempt"])
            record = read_json(out)
            if record is None:
                gate["problems"].append(f"integrity run {attempt} exited with status {code} without a record: "
                                        f"{output[-1500:]}")
                break
            gate["attempts"].append(record)
            if record["problems"] or code != 0:
                if not record["problems"]:
                    gate["problems"].append(f"integrity run {attempt} exited with status {code}")
                break
            try:
                stats = self.rpc(ctx, "nvmf_get_stats")
            except (OSError, RpcError, ValueError) as error:
                gate["problems"].append(f"nvmf_get_stats: {type(error).__name__}: {error}")
                break
            gate["poll_groups"] = stats["poll_groups"]
            gate["served"] = served_groups(stats)
            if len(gate["served"]) >= owners:
                break
        save(ctx.out / "gate.json", gate)
        ctx.spdk["gate"] = dict(attempts=len(gate["attempts"]), served=gate["served"])
        if not problems:
            problems += gate_problems(gate, owners)
        if ctx.server.proc.poll() is not None:
            problems.append(f"the target exited with status {ctx.server.proc.returncode} during the client phase")
        if not problems and not ctx.case.get("measure"):
            problems += self.idle_stop(ctx) or self.start_active(ctx)
        return dict(problems=problems)

    # -- the functional case's stops -------------------------------------------

    def owner_ends(self, ctx, log):
        """The owners whose end the target's `log` names, and problems unless that is every owner
        once; (None, []) on a stack whose owners utcp does not end (OWNER_ENDS)."""
        if ctx.case["stack"] not in OWNER_ENDS:
            return None, []
        ended = sorted(int(n) for n in OWNER_ENDED.findall(tail(log, 1 << 20)))
        owners = list(range(ctx.case["owners"]))
        return ended, ([] if ended == owners else
                       [f"the owners that logged their end (utcp: owner N ended) are {ended}, not {owners}"])

    def idle_stop(self, ctx):
        """SIGINT to the gate's target, idle: a clean exit within the stop budget, every owner ended
        and, where the stack keeps a status file (ntcp), that status judged as the case phase judges
        the last one (a counter snapshot before the stop, stacks.native.status_problems); then the
        target starts again, without the stale status, and serves (every owner listens, as far as
        the status tells, and ready()) within the ready budget."""
        seconds = ctx.config["seconds"]
        log = ctx.server.log
        record = ctx.spdk["idle_stop"] = dict(signal="SIGINT")
        path, token = ctx.native.get("status"), None
        # as the case phase: a server that wrote no status runs no stack library keeping one
        if path and stack_native.server_status(ctx.native) is None:
            path = None
        if path:
            token = f"{ctx.case['name']}-idle-before-stop"
            _, waiting, waited = stack_native.snapshot(ctx.native, token)
            record["snapshot"] = dict(token=token, unanswered=waiting, seconds=waited)
        ctx.spdk_down = True
        try:
            code = ctx.stop_server(SIGINT, seconds["stop"])
        except Exception:
            ctx.stop_server(SIGKILL, seconds["kill"])
            record.update(signal="SIGKILL", exit_status=None)
            return [f"idle stop: the target did not exit within {seconds['stop']} s of SIGINT"]
        record["exit_status"] = code
        if code != 0:
            return [f"idle stop: the target exited with status {code} on SIGINT"]
        ended, problems = self.owner_ends(ctx, log)
        if ended is not None:
            record["owners_ended"] = ended
        if path:
            status = stack_native.server_status(ctx.native)
            shutil.copyfile(path, ctx.out / IDLE_STATUS_FILE)
            memory = ctx.native["memory"]
            problems += stack_native.status_problems(status, token, ctx.native["flush"], ctx.native["lcores"],
                                                     memory["memory_bytes"] if memory else None)
            for stale in (Path(path), Path(path + ".snapshot")):
                stale.unlink(missing_ok=True)
        if problems:
            return [f"idle stop: {problem}" for problem in problems]
        # the target exited: this starts it again (server())
        ctx.restart_server(SIGINT, seconds["stop"])
        ctx.spdk_down = False
        ctx.spdk_ready_line = False
        end = time.monotonic() + ctx.budget.ready
        while not (self.listening(ctx) and self.ready(ctx)):
            if ctx.server.proc.poll() is not None:
                return [f"the restarted target exited with status {ctx.server.proc.returncode} before it was ready"]
            if time.monotonic() > end:
                return [f"the restarted target was not ready in {ctx.budget.ready} s"]
            time.sleep(0.05)
        return []

    def listening(self, ctx):
        """Whether every owner listens on the plugin's ports, as far as the stack's status file tells
        (none: True), as the case phase's readiness."""
        status = stack_native.server_status(ctx.native) if ctx.native.get("status") else None
        return status is None or not stack_native.unserved(status, ctx.ports)

    def start_active(self, ctx):
        """The active client against the restarted target, until every I/O queue read back a round
        (within seconds["active"]); stop() stops the target under it."""
        config, seconds = ctx.config, ctx.config["seconds"]
        ready, out = ctx.work / ACTIVE_READY, ctx.out / "active.json"
        ready.unlink(missing_ok=True)
        out.unlink(missing_ok=True)
        proc, log = ctx.start(self.client_command(
            ctx, "active", "--nqn", config["nqn"], "--qpairs", ctx.case["owners"], "--blocks", config["blocks"],
            "--block-size", config["block_size"], "--region-blocks", config["gate"]["region_blocks"],
            "--timeout", seconds["request"], "--seconds", seconds["active_limit"], "--ready", ready, "--out", out),
            "active")
        ctx.spdk_active = dict(proc=proc, log=log, out=out)
        ctx.spdk["active_stop"] = dict(ready=False)
        end = time.monotonic() + seconds["active"]
        while not ready.exists():
            if proc.poll() is not None:
                return [f"the active client exited with status {proc.returncode} before every I/O queue read back "
                        f"a round: {tail(log)[-1500:]}"]
            if time.monotonic() > end:
                return [f"the active client's I/O queues did not all read back a round in {seconds['active']} s"]
            time.sleep(0.05)
        ctx.spdk["active_stop"]["ready"] = True
        return []

    def end_active(self, ctx, active, stopped):
        """The active client after the target's exit (at `stopped`): it must exit within
        seconds["request"] (and kill), every I/O queue ended by the target, no read differing."""
        seconds = ctx.config["seconds"]
        proc = active["proc"]
        try:
            code = ctx.wait(proc, seconds["request"] + seconds["kill"])
        except Exception:
            ctx.signal(proc, SIGKILL)
            ctx.wait(proc, seconds["kill"])
            code = None
        record = ctx.spdk["active_stop"]
        record.update(exit_status=code, seconds_after_stop=round(time.monotonic() - stopped, 3))
        if code is None:
            return [f"active stop: the client's I/O queues did not end within "
                    f"{seconds['request'] + seconds['kill']} s of the target's exit"]
        run = read_json(active["out"])
        if run is None:
            return [f"active stop: the client exited with status {code} without a record: "
                    f"{tail(active['log'])[-1500:]}"]
        record.update(rounds=run["rounds"], ends=run["ends"], writes=run["writes"], reads=run["reads"],
                      mismatches=run["mismatches"])
        problems = [f"active stop: {problem}" for problem in run["problems"]]
        if code != 0 and not problems:
            problems.append(f"active stop: the client exited with status {code}")
        return problems

    # -- measurement ---------------------------------------------------------

    def verify(self, ctx):
        """Xylem's readback-compare mode once over the first verify_blocks blocks: (record, problems)."""
        config, seconds = ctx.config, ctx.config["seconds"]
        workload = verify_workload(config)
        threads = list(ctx.cpus["peer"][:VERIFY["threads"]])
        output = ctx.work / "verify.json"
        output.unlink(missing_ok=True)
        profile = ctx.work / "verify.toml"
        profile.write_text(load.profile("spdk", f"{ctx.server_address}:{config['port']}", workload, threads,
                                        VERIFY["connections"], load.CLOSED_LOOP, None, seconds["verify"], output,
                                        VERIFY["pending"]))
        xylem = self.root(ctx, load.LOAD_ROOT) / load.XYLEM
        code, log = load.bounded(ctx, ctx.client_argv([str(xylem), "-P", str(profile)], cpus=threads), "verify",
                                 seconds["verify"] + load.GRACE_SECONDS)
        record = dict(threads=len(threads), connections_per_thread=VERIFY["connections"], pending=VERIFY["pending"],
                      read_percent=VERIFY["read_percent"], lba_count=config["verify_blocks"], exit_status=code)
        try:
            run = load.summary(json.loads(output.read_text()), load.CONNECTION_DISPATCH)
        except (OSError, ValueError, KeyError, TypeError) as error:
            return record, [f"Xylem's readback-compare run: exit status {code}, no valid output ({error}): {log}"]
        record.update(throughput_rps=run["throughput_rps"], verdict=run["verdict"], requests=run["requests"])
        found = load.issues(code, run, False)
        return record, [f"Xylem's readback-compare run: {load.describe(found, log)}"] if found else []

    def parity(self, ctx, points, workload):
        """spdk_nvmf_perf at the shape of the workload's Xylem point of parity concurrency, beside
        that point's median throughput, MiB/s and mean latency over its valid repetitions:
        (record, problems)."""
        config, settings = ctx.config, ctx.config["measure"]
        spec = WORKLOADS[workload.name]
        concurrency = config["parity_concurrency"]
        threads, queues, pending = parity_shape(spec, concurrency, ctx.cpus["peer"][:LOAD_THREADS])
        argv = perf_argv(str(self.root(ctx, "client") / PERF), config, spec, threads, queues, pending,
                         ctx.server_address, settings)
        record = dict(workload=workload.name, concurrency=concurrency, threads=len(threads),
                      queues_per_thread=queues, pending=pending, block_size=spec["block_size"],
                      read_percent=spec["read_percent"], access=spec["access"], sock_impl=PERF_SOCK,
                      warmup=settings["warmup"], window=settings["window"], argv=argv)
        window = re.compile(re.escape(f"{workload.name}-{load.CLOSED_LOOP}-{concurrency}") + r"(-r\d+)?")
        mine = [p for p in points if window.fullmatch(p["window"]) and p["mode"] == load.CLOSED_LOOP and p["valid"]]
        means = []
        for point in mine:
            result = read_json(ctx.work / f"{point['window']}-window.json")
            try:
                means.append(load.summary(result, load.CONNECTION_DISPATCH, len(point["load_threads"]["groups"]))["mean_us"])
            except (ValueError, KeyError, TypeError) as error:
                return record, [f"parity {workload.name}: {point['window']}: unreadable Xylem output ({error})"]
        if mine:
            throughput = statistics.median(p["throughput_rps"] for p in mine)
            record["xylem"] = dict(windows=[p["window"] for p in mine], throughput_rps=throughput,
                                   mib_s=throughput * spec["block_size"] / (1 << 20), mean_us=statistics.median(means))
        else:
            record["xylem"] = None
        output = ctx.out / f"perf-{workload.name}.txt"
        code, log = self.bounded(ctx, ctx.client_argv(argv, cpus=threads), f"perf-{workload.name}",
                                 settings["warmup"] + settings["window"] + config["seconds"]["perf_grace"],
                                 stdout=output)
        record["exit_status"] = code
        try:
            perf = perf_totals(tail(output, 1 << 20))
        except ValueError as error:
            return record, [f"parity {workload.name}: spdk_nvmf_perf exited with status {code}: {error}: {log}"]
        if code != 0:
            return dict(record, perf=perf), [f"parity {workload.name}: spdk_nvmf_perf exited with status {code}: "
                                             f"{log}"]
        record["perf"] = perf
        if record["xylem"]:
            xylem, total = record["xylem"], perf["total"]
            record["ratio"] = dict(iops=xylem["throughput_rps"] / total["iops"] if total["iops"] else None,
                                   mib_s=xylem["mib_s"] / total["mib_s"] if total["mib_s"] else None,
                                   mean_latency=xylem["mean_us"] / total["mean_us"] if total["mean_us"] else None)
        return record, []

    def measure(self, ctx):
        record, problems = self.verify(ctx)
        ctx.spdk["verify"] = record
        if problems:
            ctx.measure_results(points=[], problems=problems, verify=record)
            return problems
        ctx.measure_results(verify=record)
        found = workloads(ctx.config)
        # first: it marks the placement the Observer's stands beside
        sweep = load.Sweep(ctx, "spdk", ctx.config["port"],
                           [NvmeOwnerStats(ctx.work / STATS_FILE),
                            PollGroups(ctx.spdk_rpc, ctx.config["seconds"]["rpc"])], ctx.cpus["peer"][:LOAD_THREADS])
        problems = sweep.sweep(found)
        if problems:
            return problems
        parity = []
        for workload in found:
            entry, more = self.parity(ctx, sweep.points, workload)
            parity.append(entry)
            problems += more
            ctx.measure_results(parity=parity, problems=sweep.problems + problems)
            if more:
                break
        return problems

    # -- lifecycle and verdicts ----------------------------------------------

    def stop(self, ctx):
        """SIGINT (the target's shutdown) and a clean exit within the stop budget, else SIGKILL and a
        problem; every owner ended (owner_ends()); under the active client, its end (end_active())."""
        seconds = ctx.config["seconds"]
        if ctx.spdk_down:
            # the idle stop failed and recorded why
            ctx.spdk["stop"] = None
            return []
        log = ctx.server.log
        try:
            code, signal = ctx.stop_server(SIGINT, seconds["stop"]), "SIGINT"
        except Exception:
            code, signal = ctx.stop_server(SIGKILL, seconds["kill"]), "SIGKILL"
        stopped = time.monotonic()
        ctx.spdk["stop"] = dict(signal=signal, exit_status=code)
        if signal != "SIGINT":
            problems = [f"the target did not exit within {seconds['stop']} s of SIGINT"]
        elif code != 0:
            problems = [f"the target exited with status {code} on SIGINT"]
        else:
            ended, problems = self.owner_ends(ctx, log)
            if ended is not None:
                ctx.spdk["stop"]["owners_ended"] = ended
        if ctx.spdk_active is not None:
            problems += self.end_active(ctx, ctx.spdk_active, stopped)
        return problems

    def keep_stats(self, ctx):
        text = tail(ctx.work / STATS_FILE, 200000)
        if text:
            (ctx.out / STATS_FILE).write_text(text)

    def verdict(self, ctx, result):
        problems = list(result["problems"])
        ctx.spdk["problems"] = problems
        self.keep_stats(ctx)
        self.save_record(ctx)
        return problems

    def refusal(self, ctx, record):
        problems = refusal_problems(record, ctx.case["owners"])
        ctx.spdk.update(refusal=dict(record, problems=problems))
        self.keep_stats(ctx)
        self.save_record(ctx)
        return problems

    def cleanup(self, ctx):
        directory = getattr(ctx, "spdk_rpc_dir", None)
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)


PLUGIN = Spdk()
