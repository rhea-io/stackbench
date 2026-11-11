"""Manticore's guest side: searchd on the server VF, the HTTP client and
mariadb in the client namespace.

searchd runs `--nodetach -c <conf>` on the stack's `server` CPU role (beside
its owners it runs threads of its own: statistics, background pool, timers)
with an HTTP and a MySQL listener on the server address, an empty buddy_path
and its data in the case's scratch directory; socket-mux variants get
net_workers = the case's owners, MANTICORE_MUX_STATS and, after a standalone
`--`, the stack's native arguments (stack_controller_run splits searchd's
arguments there). Readiness is one HTTP query from the client namespace. The
client phase runs the whole workload from the client namespace (the setup,
keep-alive and one-query connections: manticore_client.py; the MySQL query:
mariadb), then takes the engine statistics once rewritten after the last
request. The verdict judges every answer against the guest root's
expected.json. Helper modules (manticore_client, manticore_verdicts,
manticore_workload) are installed next to this file.
"""
from decimal import Decimal
import hashlib
import json
import math
from pathlib import Path
from signal import SIGKILL, SIGTERM
import time
from urllib.parse import quote

from plugin import GuestPlugin, Server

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


def measure_profile(address, port, sql, cpus, concurrency, mode, rate, duration, output):
    path = "/sql?mode=raw&query=" + quote(sql, safe="")
    policy = f'type = "{mode}"\n' + (f"rate = {rate}\n" if rate is not None else "")
    return (f'[experiment]\nname = "manticore"\nseed = 1\nduration = "{duration}s"\n'
            f'[[traffic_groups]]\nname = "manticore"\nprotocol = "http"\n'
            f'target = {json.dumps(f"{address}:{port}")}\ntransport = "tcp"\nthreads = {json.dumps(cpus)}\n'
            f'connections_per_thread = {concurrency // len(cpus)}\nmax_pending_per_connection = 1\n'
            f'[traffic_groups.protocol_config]\nmethod = "GET"\npath = {json.dumps(path)}\n'
            f'[traffic_groups.sampling_policy]\ntype = "unlimited"\n'
            f'[traffic_groups.traffic_policy]\n{policy}'
            f'[output]\nformat = "json"\nfile = {json.dumps(str(output))}\n')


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
        threads = len(ctx.cpus["server"])
        conf.write_text(searchd_conf(ctx.server_address, ctx.config["ports"], ctx.work, data, threads,
                                     None if stock else ctx.case["owners"], ctx.case.get("measure", False)))
        argv = [f"{ctx.paths['variant']}/{EXECUTABLE}", "--nodetach", "-c", str(conf)]
        if ctx.native.get("args"):
            argv += ["--", *ctx.native["args"]]
        env = {} if stock else dict(MANTICORE_MUX_STATS=str(self.stats_file(ctx)))
        ctx.manticore.update(argv=argv, env=env, cpus=ctx.cpus["server"], threads=threads, conf=conf.read_text())
        return Server(argv, env=env, cpus="server")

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
        settings = ctx.config["measure"]
        queries = {q["name"]: q["sql"] for q in json.loads((self.root(ctx, "workload") / "queries.json").read_text())}
        queries = {"id": "SELECT id FROM docs WHERE id=4655", "and00": queries["and00"]}
        expected = json.loads((self.root(ctx, "guest") / EXPECTED).read_text())
        points = []
        ctx.measure_results(points=points)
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

        for name, sql in queries.items():
            peak = 0
            for mode, concurrency in [("closed-loop", n) for n in (1, 8, 32, 128)] + [("poisson", 32)]:
                cpus = ctx.cpus["peer"][:1 if concurrency == 1 else 4]
                if len(cpus) != (1 if concurrency == 1 else 4):
                    return ["measurement needs four peer CPUs"]
                rate = peak / 2 if mode == "poisson" else None
                window = f"{name}-{mode}-{concurrency}"
                for phase, duration in (("warmup", settings["warmup"]), ("window", settings["window"])):
                    profile = ctx.work / f"{window}-{phase}.toml"
                    output = ctx.work / f"{window}-{phase}.json"
                    try:
                        output.unlink(missing_ok=True)
                    except OSError as error:
                        return [f"{window} {phase}: invalid xylem output: {error}"]
                    profile.write_text(measure_profile(ctx.server_address, ctx.config["ports"]["http"], sql,
                                                       cpus, concurrency, mode, rate, duration, output))
                    argv = ctx.client_argv([str(self.root(ctx, "load") / "bin/xylem"), "-P", str(profile)], cpus=cpus)
                    code, log = self.bounded(ctx, argv, f"{window}-{phase}", duration + 20)
                    process_problem = f"{window} {phase}: xylem exited with status {code}: {log}" if code != 0 else None
                    if process_problem and phase == "warmup":
                        return [process_problem]
                    try:
                        result = json.loads(output.read_text())
                        if phase == "window":
                            experiment = result["experiment"]
                            start = experiment["actual_load_loop_start_unix_us"]
                            end = experiment["actual_load_loop_end_unix_us"]
                            if (type(start) is not int or type(end) is not int or
                                    not 0 <= start < end <= (2 ** 64 - 1) or start / 1e6 >= end / 1e6):
                                raise ValueError("invalid actual load-loop timestamps")
                            # These loop boundaries differ from the throughput denominator, which starts
                            # at the first measured request.
                            ctx.record_measure_window(window, start / 1e6, end / 1e6)
                        data = result["global"]
                        requests, latency = data["requests"], data["latency"]
                        counts = [requests[key] for key in ("errors", "timed_out", "failed", "completed")]
                        if any(type(value) is not int or value < 0 for value in counts):
                            raise ValueError("invalid request counts")
                        problem = None
                        if any(counts[:3]) or counts[3] == 0:
                            problem = (f"{window} {phase}: errors {requests['errors']}, timed_out {requests['timed_out']}, "
                                       f"failed {requests['failed']}, completed {requests['completed']}")
                        if phase == "warmup" and problem:
                            return [problem]
                        throughput = data["throughput_rps"]
                        metrics = [throughput, latency["p50_us"], latency["p99_us"], latency["p999_us"]]
                        if any(type(value) not in (int, float) or not math.isfinite(value) or value < 0
                               for value in metrics):
                            raise ValueError("invalid throughput or latency")
                        if phase == "window":
                            point = dict(query=name, mode=mode, concurrency=concurrency, offered_rate=rate,
                                         throughput_rps=throughput, p50_us=latency["p50_us"],
                                         p99_us=latency["p99_us"], p999_us=latency["p999_us"],
                                         completed=requests["completed"], errors=requests["errors"],
                                         timed_out=requests["timed_out"], failed=requests["failed"], window=window)
                            points.append(point)
                            ctx.measure_results(points=points)
                        if process_problem:
                            return [process_problem]
                        if problem:
                            return [problem]
                        if throughput == 0:
                            return [f"{window} {phase}: zero throughput; stopping measurement sweep"]
                        if phase == "window":
                            peak = max(peak, throughput)
                    except (OSError, ValueError, KeyError, TypeError, OverflowError) as error:
                        return [process_problem or f"{window} {phase}: invalid xylem output: {error}"]
        return []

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
