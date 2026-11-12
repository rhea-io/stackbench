"""Masstree's guest side: mtd on the server VF, its client (masstree_client.py) and Xylem in the
client namespace.

mtd runs `--no-log --threads=<owners> --port=PORT` on the stack's owner CPUs (target), each owner
a socket-mux worker with a listener of its own on the port (SO_REUSEPORT; on ntcp the owners'
listeners share the one address, flows divided among them by hash) and, after a standalone `--`,
the stack's native arguments (stack_controller_run splits mtd's arguments there). Readiness is one
handshake from the client namespace. The client phase is the correctness gate on the fresh tree
(masstree_client.gate(): connections until every owner serves one, then known keys put, replaced,
read, scanned and removed), judged from its gate.json. Measure mode loads the key set Xylem's
workloads read and update (masstree_client.preload()), then sweeps WORKLOADS through the harness's
Xylem load (load.py), each measured window's point placed by its connections per owner from the
owners' statistics (load.OwnerStats): MASSTREE_MUX_STATS names the file (STATS_FILE in the work
directory), which mtd rewrites every 500 ms with each owner's accepted connections; its last
version, written at exit, is kept as owner-stats.json. SIGINT stops mtd (its only clean exit). The
helper module masstree_client is installed next to this file.
"""
import json
from pathlib import Path
import re
from signal import SIGINT, SIGKILL
import time

import load
from plugin import GuestPlugin, Server

HERE = Path(__file__).resolve().parent
EXECUTABLE = "bin/mtd"
# In the guest root: the client's interpreter.
PYTHON = "bin/masstree-test-python"
CLIENT = HERE / "masstree_client.py"
ATTEMPT_INTERVAL = 1.0
# How the stack executor refuses an owner group its stack cannot run (mtd's run_server()).
REFUSAL = re.compile(r"^mux_workers_start: .+ \(\d+\)$", re.M)
# Xylem's workloads: uniform keys over the preloaded key set (masstree_client.load_key), each a
# weighted mix of GET and PUT of column 0 (value_size bytes), by name: the share of GETs.
WORKLOADS = {"get95": 0.95, "get50": 0.5}
# The owners' statistics (MASSTREE_MUX_STATS), in the work directory.
STATS_FILE = "owner-stats.json"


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
                                                                      dict(name="put", weight=round(1 - get, 6))]))
        found.append(load.Workload(name, "masstree", config, dict(get=get, put=round(1 - get, 6))))
    return found


def gate_problems(gate, owners, keys):
    """The gate's record (gate.json) against the case: its own problems, every owner serving."""
    if not isinstance(gate, dict):
        return ["no gate record"]
    problems = list(gate.get("problems") or [])
    if (gate.get("keys"), gate.get("owners")) != (keys, owners):
        problems.append(f"the gate ran {gate.get('keys')} keys on {gate.get('owners')} owners, not {keys} on "
                        f"{owners}")
    per_owner = gate.get("per_owner") or {}
    served = sorted(int(owner) for owner, entry in per_owner.items() if entry.get("requests", 0) > 0)
    if served != list(range(owners)) and not problems:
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
    """A refused owner count: mtd exited by itself, non-zero, without serving, the stack executor
    refusing its owner group."""
    problems = []
    if record.get("exit_status") is None:
        problems.append(f"mtd did not exit by itself with {owners} owners")
    elif record["exit_status"] == 0:
        problems.append(f"mtd exited with status 0 with {owners} owners")
    if record.get("served"):
        problems.append(f"mtd answered a handshake with {owners} owners")
    if not REFUSAL.search(record.get("diagnostic") or ""):
        problems.append(f"the refusal is not the executor's refusal of the owner group: "
                        f"{(record.get('diagnostic') or '')[-400:]!r}")
    return problems


class Masstree(GuestPlugin):
    def root(self, ctx, name):
        return Path(ctx.paths["roots"][name])

    def save_record(self, ctx):
        save(ctx.out / "masstree.json", ctx.masstree)

    def prepare(self, ctx):
        ctx.masstree = dict(build=ctx.config.get("build"), probes=0)
        ctx.masstree_last_probe = 0.0

    def server(self, ctx):
        argv = [f"{ctx.paths['variant']}/{EXECUTABLE}", "--no-log", f"--threads={ctx.case['owners']}",
                f"--port={ctx.config['port']}"]
        if ctx.native.get("args"):
            argv += ["--", *ctx.native["args"]]
        env = dict(MASSTREE_MUX_STATS=str(ctx.work / STATS_FILE))
        ctx.masstree.update(argv=argv, env=env, cpus=ctx.cpus["target"])
        return Server(argv, env=env)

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
        wait = ctx.masstree_last_probe + ATTEMPT_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.masstree_last_probe = time.monotonic()
        ctx.masstree["probes"] += 1
        seconds = ctx.config["seconds"]["probe"]
        code, output = self.bounded(ctx, self.client_command(ctx, "probe", "--timeout", seconds), "probe",
                                    seconds + 5)
        if ctx.case["kind"] == "refuse":
            with (ctx.out / "refusal.log").open("a") as log:
                log.write(f"probe {ctx.masstree['probes']}: exit status {code}: {output.strip()[-300:]}\n")
        return code == 0

    def client(self, ctx):
        config, seconds = ctx.config, ctx.config["seconds"]
        gate = ctx.out / "gate.json"
        gate.unlink(missing_ok=True)
        code, output = self.bounded(ctx, self.client_command(ctx, "gate", "--owners", ctx.case["owners"], "--keys",
                                                             config["gate_keys"], "--out", ctx.out, "--timeout",
                                                             seconds["request"]), "gate", seconds["gate"])
        problems = [] if code == 0 else [f"the gate exited with status {code}: {output[-1500:]}"]
        ctx.masstree["gate"] = record = read_json(gate)
        problems += gate_problems(record, ctx.case["owners"], config["gate_keys"])
        if ctx.server.proc.poll() is not None:
            problems.append(f"mtd exited with status {ctx.server.proc.returncode} during the client phase")
        return dict(problems=problems)

    def measure(self, ctx):
        config, seconds = ctx.config, ctx.config["seconds"]
        keys, value_size = config["load_keys"], config["value_size"]
        record = ctx.out / "preload.json"
        record.unlink(missing_ok=True)
        code, output = self.bounded(ctx, self.client_command(ctx, "preload", "--keys", keys, "--value-size",
                                                             value_size, "--out", ctx.out, "--timeout",
                                                             seconds["request"]), "preload", seconds["preload"])
        ctx.masstree["preload"] = preload = read_json(record)
        problems = [] if code == 0 else [f"the preload exited with status {code}: {output[-1500:]}"]
        problems += preload_problems(preload, keys)
        if problems:
            ctx.measure_results(points=[], problems=problems)
            return problems
        # first: it marks the placement the Observer's stands beside
        return load.sweep(ctx, "masstree", config["port"], workloads(keys, value_size),
                          [load.OwnerStats(ctx.work / STATS_FILE)])

    # -- lifecycle and verdicts ----------------------------------------------

    def stop(self, ctx):
        """SIGINT (mtd's quit) and a clean exit within the stop budget, else SIGKILL and a problem."""
        seconds = ctx.config["seconds"]
        try:
            code, signal = ctx.stop_server(SIGINT, seconds["stop"]), "SIGINT"
        except Exception:
            code, signal = ctx.stop_server(SIGKILL, seconds["kill"]), "SIGKILL"
        ctx.masstree["stop"] = dict(signal=signal, exit_status=code)
        if signal != "SIGINT":
            return [f"mtd did not exit within {seconds['stop']} s of SIGINT"]
        return [] if code == 0 else [f"mtd exited with status {code} on SIGINT"]

    def keep_stats(self, ctx):
        text = tail(ctx.work / STATS_FILE, 200000)
        if text:
            (ctx.out / STATS_FILE).write_text(text)

    def verdict(self, ctx, result):
        problems = list(result["problems"])
        ctx.masstree["problems"] = problems
        self.keep_stats(ctx)
        self.save_record(ctx)
        return problems

    def refusal(self, ctx, record):
        problems = refusal_problems(record, ctx.case["owners"])
        ctx.masstree.update(refusal=dict(record, problems=problems))
        self.keep_stats(ctx)
        self.save_record(ctx)
        return problems


PLUGIN = Masstree()
