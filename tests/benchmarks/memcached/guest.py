"""memcached's guest side: memcached on the server VF, its client (memcached_client.py) and Xylem
in the client namespace.

memcached runs `-U 0 -l <server address> -p PORT -t <owners> -m MEMORY` (TCP only; as root also
`-u root`, which memcached requires of root) on the stack's owner CPUs (target), each owner a
libevent-mux worker with a listener of its own on the port (SO_REUSEPORT; on ntcp the owners'
listeners share the one address, flows divided among them by hash) and, after a standalone `--`,
the stack's native arguments (stack_controller_run splits memcached's arguments there). Readiness
is one `version` from the client namespace. The client phase is the correctness gate on the fresh
cache (memcached_client.gate(): text and binary connections until every owner serves one of each,
then known keys stored, read, added, replaced, deleted and counted in both protocols), judged from
its gate.json, with memcached's `stats settings`: tcp_nodelay (a case field) must be yes. Measure
mode adds the key set Xylem's workloads read and update (memcached_client.preload()), then sweeps
WORKLOADS through the harness's Xylem load (load.py) in the text protocol, each measured window's
point placed by its connections per owner from memcached's `stats owners` (StatsOwners). SIGTERM
stops memcached.
The stock binary (upstream memcached on plain libevent, kernel sockets) runs the same argv, `-t`
its worker threads, and the same gate and load, without what only the port reports: no owner of a
connection in `stats conns` (the gate's connections are MIN_CONNECTIONS per protocol, no owner
must serve), no `stats owners` (the Observer places the points) and no tcp_nodelay setting
(upstream sets TCP_NODELAY on its listener, which accepted connections inherit).
The helper module memcached_client is installed next to this file.
"""
import json
import os
from pathlib import Path
import re
from signal import SIGKILL, SIGTERM
import time

import load
from plugin import GuestPlugin, Server

HERE = Path(__file__).resolve().parent
EXECUTABLE = "bin/memcached"
# In the guest root: the client's interpreter.
PYTHON = "bin/memcached-test-python"
CLIENT = HERE / "memcached_client.py"
ATTEMPT_INTERVAL = 1.0
# How memcached reports the stack executor's refusal of its owner group (thread.c).
REFUSAL = re.compile(r"^Can't create workers: .+$", re.M)
# Xylem's workloads: uniform keys over the preloaded key set (memcached_client.load_key), each a
# weighted mix of get and set (value_size bytes), by name: the share of gets.
WORKLOADS = {"get95": 0.95, "get50": 0.5}
PROTOCOL = "memcached-ascii"
# The bound of one `stats owners` query (memcached_client.py owners) beyond its request timeout.
OWNERS_GRACE_SECONDS = 10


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


def workloads(keys, value_size):
    """The load.Workloads of WORKLOADS over keys key:0..key:<keys-1>."""
    found = []
    for name, get in WORKLOADS.items():
        config = dict(keys=dict(strategy="random", max=keys, value_size=value_size, prefix="key:"),
                      operations=dict(strategy="weighted", commands=[dict(name="get", weight=get),
                                                                      dict(name="set", weight=round(1 - get, 6))]))
        found.append(load.Workload(name, PROTOCOL, config, dict(get=get, set=round(1 - get, 6),
                                                                value_size=value_size)))
    return found


def settings_problems(settings, owners, port, memory_mb, stock=False):
    """memcached's `stats settings` against its argv: Nagle off on every connection (stock reports
    no tcp_nodelay), TCP only on the port, the owners' threads and the memory."""
    if not isinstance(settings, dict):
        return ["no stats settings"]
    expected = dict(udpport="0", tcpport=str(port), num_threads=str(owners), maxbytes=str(memory_mb << 20))
    if not stock:
        expected = dict(tcp_nodelay="yes", **expected)
    return [f"stats settings reports {name} {settings.get(name)!r}, not {value!r}"
            for name, value in expected.items() if settings.get(name) != value]


def gate_problems(gate, owners, keys, port, memory_mb, stock=False):
    """The gate's record (gate.json) against the case: its own problems, its settings, every owner
    serving (stock: its threads, no owner named)."""
    if not isinstance(gate, dict):
        return ["no gate record"]
    problems = list(gate.get("problems") or [])
    if (gate.get("keys"), gate.get("owners")) != (keys, owners):
        problems.append(f"the gate ran {gate.get('keys')} keys on {gate.get('owners')} owners, not {keys} on "
                        f"{owners}")
    problems += settings_problems(gate.get("settings"), owners, port, memory_mb, stock)
    per_owner = gate.get("per_owner") or {}
    served = sorted(int(owner) for owner, entry in per_owner.items()
                    if owner.isdigit() and entry.get("requests", 0) > 0)
    if not stock and served != list(range(owners)) and not problems:
        problems.append(f"owners {served} answered gate requests, not all of {owners}")
    if not gate.get("phases") and not problems:
        problems.append("the gate ran no phase")
    return problems


def preload_problems(preload, keys):
    if not isinstance(preload, dict):
        return ["no preload record"]
    problems = list(preload.get("problems") or [])
    if preload.get("inserted") != keys and not problems:
        problems.append(f"the preload inserted {preload.get('inserted')} of {keys} keys")
    return problems


def refusal_problems(record, owners):
    """A refused owner count: memcached exited by itself, non-zero, without serving, the stack
    executor refusing its owner group."""
    problems = []
    if record.get("exit_status") is None:
        problems.append(f"memcached did not exit by itself with {owners} owners")
    elif record["exit_status"] == 0:
        problems.append(f"memcached exited with status 0 with {owners} owners")
    if record.get("served"):
        problems.append(f"memcached answered a version with {owners} owners")
    if not REFUSAL.search(record.get("diagnostic") or ""):
        problems.append(f"the refusal is not the executor's refusal of the owner group: "
                        f"{(record.get('diagnostic') or '')[-400:]!r}")
    return problems


class StatsOwners(load.OwnerAccepted):
    """memcached's `stats owners` (per owner the TCP connections it accepted since its start, and
    `self`, the owner serving the query's own connection) over each measured window: asked by
    memcached_client.py owners (`argv()`, bounded by `seconds`) on a connection of its own from
    the client namespace, at the window's beginning, before its run, and at its end, after it,
    never during it. The end's query connection is counted with the run's: taken off its owner
    (`self`), the deltas are the run's connections per owner. A query that failed, another owner
    count or a count that went back is a problem and leaves the point unmarked."""

    def __init__(self, argv, seconds):
        self.argv, self.seconds = argv, seconds

    def query(self, ctx, window, phase):
        """(dict(self, owners), None) or (None, why not)."""
        name = f"{window}-owners-{phase}"
        output = Path(ctx.work) / f"{name}.json"
        output.unlink(missing_ok=True)
        code, log = load.bounded(ctx, self.argv(), name, self.seconds, stdout=output)
        if code != 0:
            return None, (f"stats owners at the window's {phase} "
                          f"{'outlived its bound' if code is None else f'exited with status {code}'}: {log[-500:]}")
        return json.loads(output.read_text()), None

    def begin(self, ctx, window):
        return self.query(ctx, window, "beginning")

    def end(self, ctx, window, state):
        (old, before), (new, after) = state, self.query(ctx, window, "end")
        fields = dict(owners=None, query_owner=None if new is None else new["self"])
        why = before or after
        if why is None and len(old["owners"]) != len(new["owners"]):
            why = f"stats owners lists {len(old['owners'])} owners at the window's beginning, {len(new['owners'])} at its end"
        if why is not None:
            return dict(fields, unknown=why), [why]
        fields["owners"] = owners = {str(owner): dict(accepted=row["accepted"] - old["owners"][owner]["accepted"])
                                     for owner, row in enumerate(new["owners"])}
        owners[str(new["self"])]["accepted"] -= 1
        back = [f"stats owners: owner {owner}'s accepted went back by {-row['accepted']}"
                for owner, row in owners.items() if row["accepted"] < 0]
        if back:
            return dict(fields, unknown="a count went back"), back
        return fields, []


class Memcached(GuestPlugin):
    def root(self, ctx, name):
        return Path(ctx.paths["roots"][name])

    def save_record(self, ctx):
        save(ctx.out / "memcached.json", ctx.memcached)

    def prepare(self, ctx):
        ctx.memcached = dict(build=ctx.config.get("build"), probes=0)
        ctx.memcached_last_probe = 0.0

    def server(self, ctx):
        config = ctx.config
        argv = [f"{ctx.paths['variant']}/{EXECUTABLE}", "-U", "0", "-l", ctx.server_address, "-p",
                str(config["port"]), "-t", str(ctx.case["owners"]), "-m", str(config["memory_mb"])]
        if os.geteuid() == 0:
            argv += ["-u", "root"]
        if ctx.native.get("args"):
            argv += ["--", *ctx.native["args"]]
        ctx.memcached.update(argv=argv, cpus=ctx.cpus["target"])
        return Server(argv)

    # -- client namespace ----------------------------------------------------

    def client_command(self, ctx, command, *argv):
        return ctx.client_argv([str(self.root(ctx, "guest") / PYTHON), "-B", "-s", str(CLIENT), command, "--host",
                                ctx.server_address, "--port", str(ctx.config["port"]), *map(str, argv)])

    def bounded(self, ctx, argv, name, seconds):
        """A command of the client: (exit status or None if it outlived <seconds>, its output)."""
        proc, log = ctx.start(argv, name)
        try:
            code = ctx.wait(proc, seconds)
        except Exception:
            ctx.signal(proc, SIGKILL)
            ctx.wait(proc, ctx.config["seconds"]["kill"])
            code = None
        return code, tail(log)

    def ready(self, ctx):
        # at most one probe a second
        wait = ctx.memcached_last_probe + ATTEMPT_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.memcached_last_probe = time.monotonic()
        ctx.memcached["probes"] += 1
        seconds = ctx.config["seconds"]["probe"]
        code, output = self.bounded(ctx, self.client_command(ctx, "probe", "--timeout", seconds), "probe",
                                    seconds + 5)
        if ctx.case["kind"] == "refuse":
            with (ctx.out / "refusal.log").open("a") as log:
                log.write(f"probe {ctx.memcached['probes']}: exit status {code}: {output.strip()[-300:]}\n")
        return code == 0

    def client(self, ctx):
        config, seconds = ctx.config, ctx.config["seconds"]
        gate = ctx.out / "gate.json"
        gate.unlink(missing_ok=True)
        code, output = self.bounded(ctx, self.client_command(ctx, "gate", "--owners", ctx.case["owners"], "--keys",
                                                             config["gate_keys"], "--out", ctx.out, "--timeout",
                                                             seconds["request"],
                                                             *(["--stock"] if config["stock"] else [])),
                                    "gate", seconds["gate"])
        problems = [] if code == 0 else [f"the gate exited with status {code}: {output[-1500:]}"]
        ctx.memcached["gate"] = record = read_json(gate)
        settings = record.get("settings") if isinstance(record, dict) else None
        ctx.memcached["settings"] = settings
        ctx.case_fields(tcp_nodelay=settings.get("tcp_nodelay") if isinstance(settings, dict) else None)
        problems += gate_problems(record, ctx.case["owners"], config["gate_keys"], config["port"],
                                  config["memory_mb"], config["stock"])
        if ctx.server.proc.poll() is not None:
            problems.append(f"memcached exited with status {ctx.server.proc.returncode} during the client phase")
        return dict(problems=problems)

    def measure(self, ctx):
        config, seconds = ctx.config, ctx.config["seconds"]
        keys, value_size = config["load_keys"], config["value_size"]
        record = ctx.out / "preload.json"
        record.unlink(missing_ok=True)
        code, output = self.bounded(ctx, self.client_command(ctx, "preload", "--keys", keys, "--value-size",
                                                             value_size, "--out", ctx.out, "--timeout",
                                                             seconds["request"]), "preload", seconds["preload"])
        ctx.memcached["preload"] = preload = read_json(record)
        problems = [] if code == 0 else [f"the preload exited with status {code}: {output[-1500:]}"]
        problems += preload_problems(preload, keys)
        if problems:
            ctx.measure_results(points=[], problems=problems)
            return problems
        if config["stock"]:
            return load.sweep(ctx, "memcached", config["port"], workloads(keys, value_size))
        # first: it marks the placement the Observer's stands beside
        owners = StatsOwners(lambda: self.client_command(ctx, "owners", "--timeout", seconds["request"]),
                             seconds["request"] + OWNERS_GRACE_SECONDS)
        return load.sweep(ctx, "memcached", config["port"], workloads(keys, value_size), [owners])

    # -- lifecycle and verdicts ----------------------------------------------

    def stop(self, ctx):
        """SIGTERM and a clean exit within the stop budget, else SIGKILL and a problem."""
        seconds = ctx.config["seconds"]
        try:
            code, signal = ctx.stop_server(SIGTERM, seconds["stop"]), "SIGTERM"
        except Exception:
            code, signal = ctx.stop_server(SIGKILL, seconds["kill"]), "SIGKILL"
        ctx.memcached["stop"] = dict(signal=signal, exit_status=code)
        if signal != "SIGTERM":
            return [f"memcached did not exit within {seconds['stop']} s of SIGTERM"]
        return [] if code == 0 else [f"memcached exited with status {code} on SIGTERM"]

    def verdict(self, ctx, result):
        problems = list(result["problems"])
        ctx.memcached["problems"] = problems
        self.save_record(ctx)
        return problems

    def refusal(self, ctx, record):
        problems = refusal_problems(record, ctx.case["owners"])
        ctx.memcached.update(refusal=dict(record, problems=problems))
        self.save_record(ctx)
        return problems


PLUGIN = Memcached()
