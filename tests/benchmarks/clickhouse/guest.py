"""ClickHouse's guest side: clickhouse-server on the server VF, its client (clickhouse_client.py)
and Xylem in the client namespace.

clickhouse-server runs `--config-file=<work>/config.xml` (server_config()) on the stack's
`server` CPU role: beside its owners it runs connection threads, which run the queries, and
background threads of its own. The configuration has the native protocol's listener only (no
HTTP, MySQL, PostgreSQL or interserver one) on the server address, its data and users.xml in the
case's scratch directory, logs on the console (the server's output) and no system log tables.
Socket-mux variants get CH_NATIVE_WORKERS = the case's owners, CH_NATIVE_CPU_BASE = the first
owner CPU (for stacks that let socket-mux pin threads) and, after a standalone `--`, the stack's
native arguments (ch_backend_run's stack_controller_run splits the server's arguments there);
stock keeps Poco's listener on kernel sockets. Readiness is a login and SELECT 1 from the client
namespace. The client phase creates the dataset through native-protocol DDL and one
INSERT ... SELECT (clickhouse_client.setup(), checked exactly), then runs the correctness gate on
it (clickhouse_client.gate(): connections until every owner serves one, as the server's
CH_NATIVE_ACCEPT lines tell, each running point selects, a missing key, an unknown table's
exception, a range scan, an aggregate and every load query, checked exactly; then each load
workload's expression-compilation settings as the server reports them, case.json's "jit": they are
ClickHouse's defaults, never set by the plugin, so the same on every stack). Measure mode sweeps
WORKLOADS through the harness's Xylem load (load.py), protocol "clickhouse". SIGTERM stops the
server (a clean exit within the stop budget); a socket-mux variant then reports each owner's
accepted connections (CH_NATIVE_OWNER), which must cover the gate's. The helper module
clickhouse_client is installed next to this file.
"""
import json
from pathlib import Path
import re
from signal import SIGKILL, SIGTERM
import time
from xml.sax.saxutils import escape

import load
from plugin import GuestPlugin, Server

import clickhouse_client as client

HERE = Path(__file__).resolve().parent
EXECUTABLE = "bin/clickhouse-server"
# In the guest root: the client's interpreter.
PYTHON = "bin/clickhouse-test-python"
CLIENT = HERE / "clickhouse_client.py"
ATTEMPT_INTERVAL = 1.0
# How the server reports the stack executor's refusal of an owner group (-EINVAL from
# stack_workers_start through ch_net_create, the native TCPServer's NetException, wrapped by
# createServer as NETWORK_ERROR).
REFUSAL = re.compile(r"Listen \[[^\]]*\]:\d+ failed: Poco::Exception\. Code: 1000, e\.code\(\) = 22, "
                     r"Net Exception: native listener startup failed")
OWNER = re.compile(r"CH_NATIVE_OWNER (\{[^}]*\})")
# The most the server waits for running queries after SIGTERM (shutdown_wait_unfinished).
SHUTDOWN_WAIT_SECONDS = 5
# Xylem's workloads by name (clickhouse_client.load_queries()): point selects of known keys, and a
# light aggregate over one granule.
WORKLOADS = ("point", "aggregate")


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


def server_config(address, port, directory, users):
    """config.xml: the native protocol's listener alone on `address`:`port`, data under
    `directory`, the users of `users`, console logs, SHUTDOWN_WAIT_SECONDS for running queries
    after SIGTERM; no other listener and no system log table (none is configured)."""
    root = escape(str(directory))
    return "\n".join([
        "<clickhouse>",
        "    <logger><level>information</level><console>1</console></logger>",
        f"    <listen_host>{escape(address)}</listen_host>",
        f"    <tcp_port>{port}</tcp_port>",
        f"    <path>{root}/data/</path>",
        f"    <tmp_path>{root}/tmp/</tmp_path>",
        f"    <user_files_path>{root}/user_files/</user_files_path>",
        f"    <format_schema_path>{root}/format_schemas/</format_schema_path>",
        f"    <user_directories><users_xml><path>{escape(str(users))}</path></users_xml></user_directories>",
        f"    <shutdown_wait_unfinished>{SHUTDOWN_WAIT_SECONDS}</shutdown_wait_unfinished>",
        "    <mlock_executable>false</mlock_executable>",
        "</clickhouse>", ""])


def users_config():
    """users.xml: the user `default` without a password, from anywhere, with the default profile
    and an unlimited quota."""
    return "\n".join([
        "<clickhouse>",
        "    <profiles><default/></profiles>",
        "    <users><default><password></password><networks><ip>::/0</ip></networks>"
        "<profile>default</profile><quota>default</quota></default></users>",
        "    <quotas><default/></quotas>",
        "</clickhouse>", ""])


def workloads(rows):
    """The load.Workloads of WORKLOADS: each its queries (equal weights) in database bench with
    clickhouse_client.LOAD_SETTINGS."""
    found = []
    queries = client.load_queries(rows)
    for name in WORKLOADS:
        entries, settings = queries[name]
        config = dict(database=client.DATABASE, user="default",
                      queries=[dict(sql=sql, weight=weight) for sql, weight, _, _ in entries], settings=settings)
        found.append(load.Workload(name, "clickhouse", config, dict(queries=len(entries))))
    return found


def setup_problems(setup, rows, version):
    """The setup's record (setup.json) against the case: its own problems, every phase run."""
    if not isinstance(setup, dict):
        return ["no setup record"]
    problems = list(setup.get("problems") or [])
    if setup.get("rows") != rows:
        problems.append(f"the setup inserted {setup.get('rows')} rows, not {rows}")
    phases = setup.get("phases") or {}
    if sorted(phases) != ["ddl", "summary", "version"] and not problems:
        problems.append(f"the setup ran phases {sorted(phases)}")
    server = setup.get("server") or {}
    found = ".".join(map(str, server.get("version") or ()))
    if found != ".".join(version.split(".")[:3]) and not problems:
        problems.append(f"the server says it is ClickHouse {found}, not {version}")
    return problems


def gate_problems(gate, owners, rows):
    """The gate's record (gate.json) against the case: its own problems, every owner serving
    (owners None: stock, no owners), every phase run."""
    if not isinstance(gate, dict):
        return ["no gate record"]
    problems = list(gate.get("problems") or [])
    if (gate.get("rows"), gate.get("owners")) != (rows, owners or 0):
        problems.append(f"the gate ran on {gate.get('rows')} rows with {gate.get('owners')} owners, not {rows} "
                        f"with {owners or 0}")
    if owners:
        per_owner = gate.get("per_owner") or {}
        served = sorted(int(owner) for owner, entry in per_owner.items() if entry.get("queries", 0) > 0)
        if served != list(range(owners)) and not problems:
            problems.append(f"owners {served} answered gate queries, not all of {owners}")
    phases = sorted(gate.get("phases") or {})
    expected = sorted(["point", "missing", "exception", "range", "aggregate", "settings",
                       *(f"load-{name}" for name in WORKLOADS)])
    if phases != expected and not problems:
        problems.append(f"the gate ran phases {phases}, not {expected}")
    if sorted(gate.get("jit") or {}) != sorted(WORKLOADS) and not problems:
        problems.append(f"the gate read the JIT settings of workloads {sorted(gate.get('jit') or {})}, not "
                        f"{sorted(WORKLOADS)}")
    return problems


def owner_lines(output):
    """The CH_NATIVE_OWNER records of the server's output (ch_net_destroy's, one per owner)."""
    return [json.loads(found.group(1)) for found in map(OWNER.search, output.splitlines()) if found]


def owner_problems(records, backend, owners, gate):
    """The owners' reports at the server's exit: one per owner of the case's backend, each having
    accepted at least the gate's connections on it."""
    if sorted(r.get("owner") for r in records) != list(range(owners)):
        return [f"the server reported owners {sorted(r.get('owner') for r in records)} at its exit, not "
                f"{list(range(owners))}"]
    problems = [f"owner {r['owner']} reports backend {r.get('backend')!r}, not {backend!r}" for r in records
                if r.get("backend") != backend]
    per_owner = (gate or {}).get("per_owner") or {}
    for record in records:
        served = per_owner.get(str(record["owner"]), {}).get("connections", 0)
        if record.get("accepted", 0) < served:
            problems.append(f"owner {record['owner']} accepted {record.get('accepted')} connections, the gate "
                            f"had {served} on it")
    return problems


def refusal_problems(record, owners):
    """A refused owner count: the server exited by itself, non-zero, without serving, with the
    native listener's refusal of the owner group."""
    problems = []
    if record.get("exit_status") is None:
        problems.append(f"clickhouse-server did not exit by itself with {owners} owners")
    elif record["exit_status"] == 0:
        problems.append(f"clickhouse-server exited with status 0 with {owners} owners")
    if record.get("served"):
        problems.append(f"clickhouse-server answered a login with {owners} owners")
    if not REFUSAL.search(record.get("diagnostic") or ""):
        problems.append(f"the refusal is not the native listener's refusal of the owner group: "
                        f"{(record.get('diagnostic') or '')[-400:]!r}")
    return problems


class ClickHouse(GuestPlugin):
    def root(self, ctx, name):
        return Path(ctx.paths["roots"][name])

    def save_record(self, ctx):
        save(ctx.out / "clickhouse.json", ctx.clickhouse)

    def prepare(self, ctx):
        ctx.clickhouse = dict(build=ctx.config.get("build"), probes=0)
        ctx.clickhouse_last_probe = 0.0

    def server(self, ctx):
        work = ctx.work / "clickhouse"
        for name in ("data", "tmp", "user_files", "format_schemas"):
            (work / name).mkdir(parents=True, exist_ok=True)
        users = work / "users.xml"
        users.write_text(users_config())
        conf = work / "config.xml"
        conf.write_text(server_config(ctx.server_address, ctx.config["port"], work, users))
        argv = [f"{ctx.paths['variant']}/{EXECUTABLE}", f"--config-file={conf}"]
        env = {}
        if not ctx.config["stock"]:
            env = dict(CH_NATIVE_WORKERS=str(ctx.case["owners"]), CH_NATIVE_CPU_BASE=str(ctx.cpus["target"][0]))
            if ctx.native.get("args"):
                argv += ["--", *ctx.native["args"]]
        ctx.clickhouse.update(argv=argv, env=env, cpus=ctx.cpus["server"], conf=conf.read_text())
        return Server(argv, env=env, cpus="server")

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
        wait = ctx.clickhouse_last_probe + ATTEMPT_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.clickhouse_last_probe = time.monotonic()
        ctx.clickhouse["probes"] += 1
        seconds = ctx.config["seconds"]["probe"]
        code, output = self.bounded(ctx, self.client_command(ctx, "probe", "--timeout", seconds), "probe",
                                    seconds + 5)
        if ctx.case["kind"] == "refuse":
            with (ctx.out / "refusal.log").open("a") as log:
                log.write(f"probe {ctx.clickhouse['probes']}: exit status {code}: {output.strip()[-300:]}\n")
        return code == 0

    def client(self, ctx):
        config, seconds = ctx.config, ctx.config["seconds"]
        problems = []
        for name in ("setup.json", "gate.json"):
            (ctx.out / name).unlink(missing_ok=True)
        code, output = self.bounded(ctx, self.client_command(ctx, "setup", "--rows", config["rows"], "--out", ctx.out,
                                                             "--timeout", seconds["request"]), "setup",
                                    seconds["setup"])
        if code != 0:
            problems.append(f"the setup exited with status {code}: {output[-1500:]}")
        ctx.clickhouse["setup"] = record = read_json(ctx.out / "setup.json")
        problems += setup_problems(record, config["rows"], config["version"])
        if not problems:
            owners = 0 if config["stock"] else ctx.case["owners"]
            code, output = self.bounded(ctx, self.client_command(ctx, "gate", "--owners", owners, "--rows",
                                                                 config["rows"], "--accepts", ctx.server.log, "--out",
                                                                 ctx.out, "--timeout", seconds["request"]),
                                        "gate", seconds["gate"])
            if code != 0:
                problems.append(f"the gate exited with status {code}: {output[-1500:]}")
            ctx.clickhouse["gate"] = record = read_json(ctx.out / "gate.json")
            problems += gate_problems(record, None if config["stock"] else ctx.case["owners"], config["rows"])
            # the server's expression compilation per load workload, unchanged (the same on every stack)
            ctx.case_fields(jit=record.get("jit") if isinstance(record, dict) else None)
        if ctx.server.proc.poll() is not None:
            problems.append(f"clickhouse-server exited with status {ctx.server.proc.returncode} during the client "
                            f"phase")
        return dict(problems=problems)

    def measure(self, ctx):
        return load.sweep(ctx, "clickhouse", ctx.config["port"], workloads(ctx.config["rows"]))

    # -- lifecycle and verdicts ----------------------------------------------

    def stop(self, ctx):
        """SIGTERM and a clean exit within the stop budget, else SIGKILL and a problem; a socket-mux
        variant's owners then report their connections."""
        seconds = ctx.config["seconds"]
        try:
            code, signal = ctx.stop_server(SIGTERM, seconds["stop"]), "SIGTERM"
        except Exception:
            code, signal = ctx.stop_server(SIGKILL, seconds["kill"]), "SIGKILL"
        ctx.clickhouse["stop"] = dict(signal=signal, exit_status=code)
        if signal != "SIGTERM":
            return [f"clickhouse-server did not exit within {seconds['stop']} s of SIGTERM"]
        if code != 0:
            return [f"clickhouse-server exited with status {code} on SIGTERM"]
        if ctx.config["stock"]:
            return []
        records = owner_lines(Path(ctx.server.log).read_text(errors="replace"))
        ctx.clickhouse["owners"] = records
        return owner_problems(records, ctx.case["variant"], ctx.case["owners"], ctx.clickhouse.get("gate"))

    def verdict(self, ctx, result):
        problems = list(result["problems"])
        ctx.clickhouse["problems"] = problems
        self.save_record(ctx)
        return problems

    def refusal(self, ctx, record):
        problems = refusal_problems(record, ctx.case["owners"])
        ctx.clickhouse.update(refusal=dict(record, problems=problems))
        self.save_record(ctx)
        return problems


PLUGIN = ClickHouse()
