"""Manticore's guest side: searchd on the server VF, the HTTP client and
mariadb in the client namespace.

searchd runs `--nodetach -c <conf>` with an HTTP and a MySQL listener on the
server address, an empty buddy_path and its data in the case's scratch
directory. Socket-mux variants run on the stack's `target` CPU role, the
owners' CPUs (those of the server VF's IRQs on Linux), as h2o, mtd and
memcached do, with net_workers = threads = the case's owners N, the same
configuration on every backend: owner k (thread owner_<k>) on target CPU k
(MANTICORE_MUX_CPU_BASE where the stack executor pins threads, OWNER_PINNED;
ntcp pins its owners itself), and every other thread of searchd (the Timer,
the work pool work_<k>, the main and statistics threads, a stack's own) on
the target CPUs; MANTICORE_MUX_STATS and, after a standalone `--`, the
stack's native arguments (stack_controller_run splits searchd's arguments
there). Stock (its own netloop, no owners) runs on the `server` role with
threads = its CPUs. case.json's "searchd" has the thread counts and the CPUs
of each thread role. Readiness is one HTTP query from the client namespace. The
client phase runs the whole workload from the client namespace (the setup,
keep-alive and one-query connections: manticore_client.py; the MySQL query:
mariadb), then takes the engine statistics once rewritten after the last
request. The verdict judges every answer against the guest root's
expected.json. Measure mode checks the answers of its two queries, then sweeps
them as HTTP GETs through the harness's Xylem load (load.py); on socket-mux
variants each measured window's point is placed by its connections per owner
from the owners' statistics (load.OwnerStats). After the sweep, every point's
observed searchd threads (observe.py's thread records) are checked against
those CPUs (pin_problems(); case.json's "searchd_pins"): a thread allowed a CPU
outside its role's, or a window without every pinned owner's thread, is a
problem of the case, so the placement cannot regress unseen. Helper modules (manticore_client, manticore_verdicts,
manticore_workload) are installed next to this file.
"""
from decimal import Decimal
import hashlib
import json
from pathlib import Path
from signal import SIGKILL, SIGTERM
import time
from urllib.parse import quote

import load
from plugin import GuestPlugin, Server
from stacks.platform import cpu_set

import manticore_verdicts as verdicts
import manticore_workload as workload

HERE = Path(__file__).resolve().parent
EXECUTABLE = "bin/searchd"
# In the guest root: the client tools and the plugin's expected answers.
PYTHON = "bin/manticore-test-python"
MARIADB = "bin/manticore-test-mariadb"
EXPECTED = "share/stackbench-plugin/expected.json"
CLIENT = HERE / "manticore_client.py"
ATTEMPT_INTERVAL = 1.0
# searchd's listen backlog (its default is 5), above the client's concurrent
# connects: an owner running a query accepts nothing meanwhile, and a stack that
# resets a connection on a full accept queue (IX) would fail it.
LISTEN_BACKLOG = 1024
# The owners' cumulative statistics (MANTICORE_MUX_STATS; owner.c write_stats()).
STATS_COUNTERS = ("accepted", "received_bytes", "sent_bytes")
# Stacks whose owner k runs on target CPU k alone: those whose stack executor pins threads
# (STACK_WORKER_THREAD_AFFINITY, through MANTICORE_MUX_CPU_BASE) and ntcp, which pins its owners itself.
# Elsewhere the owners may run on any target CPU.
OWNER_PINNED = {"linux": "MANTICORE_MUX_CPU_BASE", "tas": "MANTICORE_MUX_CPU_BASE", "vpp": "MANTICORE_MUX_CPU_BASE",
                "gvisor": "MANTICORE_MUX_CPU_BASE", "ntcp": "ntcp"}
OWNER = "owner_{}"


def save(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, indent=2) + "\n")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tail(path, size=4000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError:
        return ""


def searchd_conf(address, ports, directory, data, threads, owners=None, measure=False):
    """searchd.conf: HTTP and MySQL listeners on the server address, no Buddy,
    an RT data_dir, logs under <directory>, no query cache (every query runs),
    a listen backlog of LISTEN_BACKLOG.
    <owners> (socket-mux variants) is net_workers; stock keeps its own netloop."""
    lines = ["searchd {",
             f"    listen = {address}:{ports['http']}:http",
             f"    listen = {address}:{ports['mysql']}:mysql",
             "    buddy_path =",
             f"    data_dir = {data}",
             f"    pid_file = {directory}/searchd.pid",
             f"    log = {directory}/searchd.log"]
    if not measure:
        lines.append(f"    query_log = {directory}/query.log")
    lines += [
             f"    threads = {threads}",
             "    qcache_max_bytes = 0",
             f"    listen_backlog = {LISTEN_BACKLOG}"]
    if owners is not None:
        lines.append(f"    net_workers = {owners}")
    return "\n".join(lines + ["}", ""])


def placement(stock, stack, owners, cpus):
    """searchd's threads and their CPUs from the case's CPU roles `cpus`: case.json's "searchd".
    Stock: threads = its `server` CPUs, no owners. Socket-mux: net_workers = threads = `owners`, owner
    k on target CPU k where OWNER_PINNED (not in a case the stack must refuse, whose target CPUs are
    fewer than the owners asked for), every thread role on the target CPUs."""
    if stock:
        server = list(cpus["server"])
        return dict(role="server", threads=len(server), net_workers=None,
                    cpus=dict(process=server, owners=None, work_pool=server, timer=server, other=server),
                    owners_pinned_by=None)
    target = list(cpus["target"])
    if target != list(range(target[0], target[0] + len(target))):
        raise ValueError(f"the owners' CPUs {target} are not consecutive")
    pinned = OWNER_PINNED.get(stack) if len(target) == owners else None
    return dict(role="target", threads=owners, net_workers=owners,
                cpus=dict(process=target, owners={OWNER.format(k): [cpu] for k, cpu in enumerate(target)}
                          if pinned else None, work_pool=target, timer=target, other=target),
                owners_pinned_by=pinned)


def pin_problems(points, record):
    """Each point's observed searchd threads (its "observe" threads: affinity at the window's end and,
    if it changed, at its beginning) against `record` (placement()): an owner thread allowed any CPU
    but its own where the owners are pinned, any other thread one outside the process's CPUs, a
    window without every pinned owner's thread or without thread records."""
    process, owners = set(record["cpus"]["process"]), record["cpus"]["owners"] or {}
    problems = []
    for point in points:
        window, observed = point["window"], point.get("observe")
        if not observed or not observed.get("threads"):
            problems.append(f"{window}: no searchd thread was observed")
            continue
        seen = set()
        for row in observed["threads"]:
            seen.add(row["comm"])
            allowed = set(owners[row["comm"]]) if row["comm"] in owners else process
            for affinity in dict.fromkeys((row["affinity"], row.get("affinity_before", row["affinity"]))):
                if not cpu_set(affinity) <= allowed:
                    problems.append(f"{window}: searchd thread {row['comm']} ({row['tid']}) may run on CPUs "
                                    f"{affinity}, not only {sorted(allowed)}")
        missing = [name for name in owners if name not in seen]
        if missing:
            problems.append(f"{window}: no searchd thread {', '.join(missing)} was observed")
    return problems


def measure_rows(body):
    # Keep the workload's result-set validation while preserving JSON decimal precision.
    workload.rows_of(body)
    data = json.loads(body, parse_float=Decimal)
    return (data[0] if isinstance(data, list) else data)["data"]


def measure_integer(value):
    if type(value) in (int, str):
        return int(value)
    if isinstance(value, Decimal) and value.is_finite() and value == value.to_integral_value():
        return value
    raise ValueError(f"not an integer: {value}")


def measure_count_problem(expected, name, body):
    if name not in expected:
        return f"{name}: not a query of the workload"
    kind, value = expected[name]["kind"], expected[name]["value"]
    try:
        if kind != "count":
            raise ValueError(f"expected a count, got {kind!r}")
        rows = measure_rows(body)
        if len(rows) != 1:
            raise ValueError(f"{len(rows)} rows for a count")
        got = measure_integer(rows[0]["c"])
    except (ValueError, KeyError, TypeError, AttributeError, ArithmeticError) as error:
        return f"{name}: unreadable response ({error}): {body[:200]!r}"
    if got != value:
        return f"{name}: wrong answer {str(got)[:160]} != {str(value)[:160]}"
    return None


class Manticore(GuestPlugin):
    def root(self, ctx, name):
        return Path(ctx.paths["roots"][name])

    def stats_file(self, ctx):
        return ctx.work / "stats.json"

    def save_record(self, ctx):
        save(ctx.out / "manticore.json", ctx.manticore)

    def prepare(self, ctx):
        ctx.manticore = dict(build=ctx.config.get("build"), probes=0)
        ctx.manticore_last_probe = 0.0

    def server(self, ctx):
        stock = ctx.config["stock"]
        data = ctx.work / "data"
        data.mkdir(parents=True, exist_ok=True)
        conf = ctx.work / "searchd.conf"
        searchd = placement(stock, ctx.case["variant"], ctx.case["owners"], ctx.cpus)
        conf.write_text(searchd_conf(ctx.server_address, ctx.config["ports"], ctx.work, data, searchd["threads"],
                                     searchd["net_workers"], ctx.case.get("measure", False)))
        argv = [f"{ctx.paths['variant']}/{EXECUTABLE}", "--nodetach", "-c", str(conf)]
        if ctx.native.get("args"):
            argv += ["--", *ctx.native["args"]]
        env = {} if stock else dict(MANTICORE_MUX_STATS=str(self.stats_file(ctx)),
                                    MANTICORE_MUX_CPU_BASE=str(searchd["cpus"]["process"][0]))
        ctx.manticore.update(argv=argv, env=env, cpus=searchd["cpus"]["process"], threads=searchd["threads"],
                             searchd=searchd, conf=conf.read_text())
        ctx.case_fields(searchd=searchd)
        return Server(argv, env=env, cpus=searchd["role"])

    # -- client namespace ----------------------------------------------------

    def python(self, ctx, *argv):
        return ctx.client_argv([str(self.root(ctx, "guest") / PYTHON), "-B", "-s", *map(str, argv)])

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        """A command of the client phase: (exit status or None if it outlived <seconds>, its output)."""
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
        wait = ctx.manticore_last_probe + ATTEMPT_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.manticore_last_probe = time.monotonic()
        ctx.manticore["probes"] += 1
        seconds = ctx.config["seconds"]["probe"]
        code, output = self.bounded(ctx, self.python(ctx, CLIENT, "probe", "--host", ctx.server_address, "--port",
                                                      ctx.config["ports"]["http"], "--timeout", seconds),
                                    "probe", seconds + 5)
        if ctx.case["kind"] == "refuse":
            with (ctx.out / "refusal.log").open("a") as log:
                log.write(f"probe {ctx.manticore['probes']}: exit status {code}: {output.strip()[-300:]}\n")
        return code == 0

    def client(self, ctx):
        config, r = ctx.config, ctx.manticore
        seconds, ports = config["seconds"], config["ports"]
        problems = []
        root = self.root(ctx, "workload")
        before = ctx.client_counters()
        code, output = self.bounded(ctx, self.python(ctx, CLIENT, "run", "--host", ctx.server_address, "--port",
                                                      ports["http"], "--workload", root, "--out", ctx.out,
                                                      "--connections", config["connections"],
                                                      "--churn", config["churn"],
                                                      "--churn-concurrency", config["churn_concurrency"],
                                                      "--timeout", seconds["request"]),
                                    "client", seconds["client"])
        if code != 0:
            problems.append(f"manticore_client.py exited with status {code}: {output[-1500:]}")
        r["client"] = verdicts.read_json(ctx.out / "client.json")
        problems += verdicts.check_client(r["client"], config["connections"], config["churn"])
        save(ctx.out / "workload.json", dict(path=str(root), setup_sha256=sha256(root / "setup.json"),
                                             queries_sha256=sha256(root / "queries.json")))

        queries = {q["name"]: q["sql"] for q in json.loads((root / "queries.json").read_text())}
        mysql = ctx.out / "mysql.txt"
        code, errors = self.bounded(ctx, ctx.client_argv([
            str(self.root(ctx, "guest") / MARIADB), "--protocol=TCP", "--skip-ssl", "-h", ctx.server_address,
            "-P", str(ports["mysql"]), f"--connect-timeout={seconds['probe']}", "--batch", "--skip-column-names",
            "-e", queries[workload.MYSQL_QUERY]]), "mariadb", seconds["mysql"], stdout=mysql)
        if code != 0:
            problems.append(f"mariadb exited with status {code}: {errors[-1000:]}")
        if ctx.server.proc.poll() is not None:
            problems.append(f"searchd exited with status {ctx.server.proc.returncode} during the client phase")
            return dict(problems=problems)

        # The last client request has ended. The engine's statistics are taken once
        # rewritten since, then the client VF's counters, which only grow: both cover
        # every client request, and the counters at least the statistics.
        stats = None
        if not config["stock"]:
            try:
                r["stats_wait_seconds"] = verdicts.await_rewrites(
                    lambda: verdicts.file_identity(self.stats_file(ctx)), config["stats_rewrites"], seconds["stats"])
            except verdicts.StatsTimeout as error:
                problems.append(str(error))
            stats = verdicts.read_json(self.stats_file(ctx))
            if stats is not None:
                save(ctx.out / "stats.json", stats)
                r["stats_totals"] = verdicts.stats_totals(stats)
        r["client_vf"] = verdicts.counter_delta(before, ctx.client_counters())
        if config["stock"]:
            problems += verdicts.check_client_vf(r["client_vf"], config["min_bytes"])
        else:
            # the setup's connection, the keep-alive and one-query ones and mariadb's
            opened = 1 + config["connections"] + config["churn"] + 1
            problems += verdicts.check_stats(stats, ctx.case["variant"], ctx.case["owners"], r["client_vf"], opened,
                                             config["min_bytes"])
        return dict(problems=problems)

    def measure(self, ctx):
        queries = {q["name"]: q["sql"] for q in json.loads((self.root(ctx, "workload") / "queries.json").read_text())}
        queries = {"id": "SELECT id FROM docs WHERE id=4655", "and00": queries["and00"]}
        expected = json.loads((self.root(ctx, "guest") / EXPECTED).read_text())
        ctx.measure_results(points=[])
        for name, sql in queries.items():
            output = ctx.work / f"answer-{name}.json"
            try:
                output.unlink(missing_ok=True)
            except OSError as error:
                return [f"{name}: unreadable answer: {error}"]
            code, log = self.bounded(ctx, self.python(ctx, CLIENT, "get", "--host", ctx.server_address, "--port",
                                                      ctx.config["ports"]["http"], "--timeout",
                                                      ctx.config["seconds"]["request"], "--sql", sql, "--out", output),
                                     f"answer-{name}", ctx.config["seconds"]["request"] + 5)
            if code != 0:
                return [f"{name}: GET exited with status {code}: {log}"]
            try:
                body = output.read_text()
                if name == "id":
                    ids = [measure_integer(row["id"]) for row in measure_rows(body)]
                    problem = None if ids == [4655] else f"id: wrong answer {ids}"
                else:
                    problem = measure_count_problem(expected, name, body)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, ArithmeticError) as error:
                return [f"{name}: unreadable answer: {error}"]
            if problem:
                return [problem]

        workloads = [load.Workload(name, "http", dict(method="GET", path="/sql?mode=raw&query=" + quote(sql, safe="")),
                                   dict(query=name)) for name, sql in queries.items()]
        # first: it marks the placement the Observer's stands beside, and ends after it
        first = [] if ctx.config["stock"] else [load.OwnerStats(self.stats_file(ctx), STATS_COUNTERS)]
        sweep = load.Sweep(ctx, "manticore", ctx.config["ports"]["http"], first)
        problems = sweep.sweep(workloads)
        pins = pin_problems(sweep.points, ctx.manticore["searchd"])
        record = dict(points=len(sweep.points), problems=pins)
        ctx.measure_results(pins=record)
        ctx.case_fields(searchd_pins=record)
        return problems + pins

    # -- lifecycle and verdicts ----------------------------------------------

    def stop(self, ctx):
        """SIGTERM and a clean exit within the stop budget, else SIGKILL and a problem."""
        seconds = ctx.config["seconds"]
        try:
            code, signal = ctx.stop_server(SIGTERM, seconds["stop"]), "SIGTERM"
        except Exception:
            code, signal = ctx.stop_server(SIGKILL, seconds["kill"]), "SIGKILL"
        ctx.manticore["stop"] = dict(signal=signal, exit_status=code)
        if signal != "SIGTERM":
            return [f"searchd did not exit within {seconds['stop']} s of SIGTERM"]
        return [] if code == 0 else [f"searchd exited with status {code} on SIGTERM"]

    def keep_logs(self, ctx):
        for name in ("searchd.log", "searchd.conf"):
            text = tail(ctx.work / name, 200000)
            if text:
                (ctx.out / name).write_text(text)

    def verdict(self, ctx, result):
        problems = list(result["problems"])
        expected = json.loads((self.root(ctx, "guest") / EXPECTED).read_text())
        problems += verdicts.check_responses(ctx.out / "responses", expected, ctx.config["connections"])
        try:
            mysql = (ctx.out / "mysql.txt").read_text()
        except OSError:
            mysql = None
        problems += verdicts.check_mysql(mysql, expected)
        ctx.manticore["problems"] = problems
        self.keep_logs(ctx)
        self.save_record(ctx)
        return problems

    def refusal(self, ctx, record):
        problems = verdicts.refusal_problems(record, ctx.case["owners"])
        ctx.manticore.update(refusal=dict(record, problems=problems))
        self.keep_logs(ctx)
        self.save_record(ctx)
        return problems


PLUGIN = Manticore()
