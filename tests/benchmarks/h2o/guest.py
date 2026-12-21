"""h2o's guest side: h2o on the server VF serving a fixed static document set
over HTTP/1.1 keep-alive, the client in the client namespace.

h2o runs `-c <conf>` on the stack's `target` CPUs (its owners: one event loop
per thread, each with a SO_REUSEPORT listener of its own on the server
address) and, after a standalone `--`, the stack's native arguments (socket-mux's
controller splits h2o's arguments there). The configuration (h2o_conf()):
num-threads = the case's owners as a count, so the stack places them (a CPU
list would ask socket-mux for thread affinity, which most stacks refuse);
tcp-reuseport ON (socket-mux's per-worker listeners); no TCP Fast Open;
HTTP/1.1 only (no upgrade to HTTP/2, no TLS and so no QUIC); one listener on
the server address; file.dir on the workload root's docs; as root, `user: root`
(h2o refuses to run as root without a user and would otherwise switch to
nobody, which may not touch the stack's files). socket-mux builds never use
sendfile, fork or a daemon; nothing here asks for them. H2O_MUX_STATS names
the owners' statistics file (STATS_FILE in the work directory), which h2o
rewrites every 500 ms with each thread's accepted connections; its last
version, written at exit, is kept as owner-stats.json. Stock (upstream h2o on
kernel sockets) runs the same configuration on the same `target` CPUs, its
num-threads event loops the case's owner count, without H2O_MUX_STATS: it
keeps no owners' statistics.

Readiness is one GET from the client namespace. The client phase is the
correctness gate (h2o_client.py run): keep-alive connections all open at once
fetching every document, then one-request connections closed by the server;
every status and body byte is compared with the workload, and the client VF
must have carried at least what the client sent and received. Measure mode
gates its two documents once more, then sweeps GETs of each through the
harness's Xylem load (load.py), each measured window's point placed by its
connections per owner from the owners' statistics (load.OwnerStats; stock's by
the Observer alone). Helper modules (h2o_client, h2o_documents) are installed
next to this file.
"""
import json
import os
from pathlib import Path
from signal import SIGKILL, SIGTERM
import time

import load
from plugin import GuestPlugin, Server

import h2o_documents as documents

HERE = Path(__file__).resolve().parent
EXECUTABLE = "bin/h2o"
PYTHON = "bin/h2o-test-python"
CLIENT = HERE / "h2o_client.py"
ATTEMPT_INTERVAL = 1.0
# How socket-mux's executor refuses more workers than the stack's one owner
# (frameworks/stack-executor/src/stack_exec_dpdk.c: -EINVAL), as h2o reports it.
REFUSAL = "socket-mux worker startup failed: -22"
READY = "is ready to serve requests with"
# The load's documents: (workload name, path).
LOAD_DOCUMENTS = (("small", documents.SMALL), ("16k", documents.LARGE))
# The owners' statistics (H2O_MUX_STATS), in the work directory.
STATS_FILE = "owner-stats.json"


def save(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, indent=2) + "\n")


def tail(path, size=4000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError:
        return ""


def h2o_conf(address, port, docs, threads, user=None):
    """h2o.conf (YAML): <threads> event-loop threads, a SO_REUSEPORT listener each on
    <address>:<port>, HTTP/1.1 static files from <docs>, run as <user> if given."""
    lines = ([f"user: {user}"] if user else []) + [
        f"num-threads: {threads}",
        "tcp-reuseport: ON",
        "tcp-fastopen: 0",
        "http1-upgrade-to-http2: OFF",
        "listen:",
        f"  host: {address}",
        f"  port: {port}",
        "hosts:",
        "  default:",
        "    paths:",
        '      "/":',
        f"        file.dir: {docs}"]
    return "\n".join(lines) + "\n"


def check_client(summary, connections, rounds, churn, documents_count):
    """client.json: <connections> keep-alive connections, all open at once, each answered
    every document <rounds> times; every one of <churn> one-request connections was
    answered and closed by the server; no problem."""
    if not isinstance(summary, dict):
        return ["no client summary (client.json)"]
    problems = list(summary.get("problems") or [])
    if summary.get("problem_count", 0) > len(problems):
        problems.append(f"{summary['problem_count'] - len(problems)} more client problems")
    keep, short = summary.get("keepalive") or {}, summary.get("churn") or {}
    listed = summary.get("documents")
    if not isinstance(listed, list) or len(listed) != documents_count:
        problems.append(f"the client fetched documents {listed}, expected {documents_count}")
    if keep.get("connections") != connections or keep.get("completed") != connections:
        problems.append(f"{keep.get('completed')} of {keep.get('connections')} keep-alive connections answered "
                        f"every document, expected {connections}")
    if keep.get("max_open") != connections:
        problems.append(f"{keep.get('max_open')} keep-alive connections open at once, expected {connections}")
    if keep.get("requests") != connections * rounds * documents_count:
        problems.append(f"{keep.get('requests')} keep-alive requests answered, expected "
                        f"{connections * rounds * documents_count}")
    if short.get("connections") != churn or short.get("server_closed") != churn:
        problems.append(f"{short.get('server_closed')} of {short.get('connections')} one-request connections "
                        f"answered and closed by the server, expected {churn}")
    return problems


def check_client_vf(client_vf, summary):
    """The client VF carried at least what the client sent and received (no other path served it)."""
    if not isinstance(summary, dict) or "sent_bytes" not in summary:
        return []
    return [f"client VF {key} {client_vf[key]}, fewer than the client's {summary[field]}"
            for key, field in (("tx_bytes", "sent_bytes"), ("rx_bytes", "received_bytes"))
            if client_vf[key] < summary[field]]


def counter_delta(before, after):
    """The client VF's byte counter deltas; a counter that went back is an error."""
    delta = {key: after[key] - before[key] for key in ("tx_bytes", "rx_bytes")}
    if any(value < 0 for value in delta.values()):
        raise ValueError(f"client VF counters went back: {before} -> {after}")
    return dict(delta, before=before, after=after)


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


class H2O(GuestPlugin):
    def root(self, ctx, name):
        return Path(ctx.paths["roots"][name])

    def save_record(self, ctx):
        save(ctx.out / "h2o.json", ctx.h2o)

    def prepare(self, ctx):
        ctx.h2o = dict(build=ctx.config.get("build"), probes=0)
        ctx.h2o_last_probe = 0.0

    def server(self, ctx):
        conf = ctx.work / "h2o.conf"
        docs = self.root(ctx, "workload") / documents.DOCS
        user = "root" if os.geteuid() == 0 else None
        conf.write_text(h2o_conf(ctx.server_address, ctx.config["port"], docs, ctx.case["owners"], user))
        argv = [f"{ctx.paths['variant']}/{EXECUTABLE}", "-c", str(conf)]
        if ctx.native.get("args"):
            argv += ["--", *ctx.native["args"]]
        env = {} if ctx.config["stock"] else dict(H2O_MUX_STATS=str(ctx.work / STATS_FILE))
        ctx.h2o.update(argv=argv, env=env, cpus=ctx.cpus["target"], threads=ctx.case["owners"], conf=conf.read_text())
        return Server(argv, env=env, cpus="target")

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
        wait = ctx.h2o_last_probe + ATTEMPT_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.h2o_last_probe = time.monotonic()
        ctx.h2o["probes"] += 1
        seconds = ctx.config["seconds"]["probe"]
        code, output = self.bounded(ctx, self.python(ctx, CLIENT, "probe", "--host", ctx.server_address, "--port",
                                                      ctx.config["port"], "--timeout", seconds),
                                    "probe", seconds + 5)
        if ctx.case["kind"] == "refuse":
            with (ctx.out / "refusal.log").open("a") as log:
                log.write(f"probe {ctx.h2o['probes']}: exit status {code}: {output.strip()[-300:]}\n")
        return code == 0

    def gate(self, ctx, name, out, connections, rounds, churn, only=()):
        """One run of the correctness gate; returns (its summary, problems)."""
        config = ctx.config
        argv = ["run", "--host", ctx.server_address, "--port", config["port"], "--workload",
                self.root(ctx, "workload"), "--out", out, "--connections", connections, "--rounds", rounds,
                "--churn", churn, "--churn-concurrency", config["churn_concurrency"],
                "--timeout", config["seconds"]["request"]]
        if only:
            argv += ["--only", *only]
        (Path(out) / "client.json").unlink(missing_ok=True)
        code, output = self.bounded(ctx, self.python(ctx, CLIENT, *argv), name, config["seconds"]["client"])
        problems = [] if code == 0 else [f"h2o_client.py {name} exited with status {code}: {output[-1500:]}"]
        summary = read_json(Path(out) / "client.json")
        count = len(only) if only else len(json.loads((self.root(ctx, "workload") / documents.MANIFEST).read_text()))
        return summary, problems + check_client(summary, connections, rounds, churn, count)

    def client(self, ctx):
        config, r = ctx.config, ctx.h2o
        before = ctx.client_counters()
        r["client"], problems = self.gate(ctx, "client", ctx.out, config["connections"], config["rounds"],
                                          config["churn"])
        if ctx.server.proc.poll() is not None:
            problems.append(f"h2o exited with status {ctx.server.proc.returncode} during the client phase")
            return dict(problems=problems)
        r["client_vf"] = counter_delta(before, ctx.client_counters())
        problems += check_client_vf(r["client_vf"], r["client"])
        return dict(problems=problems)

    def measure(self, ctx):
        ctx.measure_results(points=[])
        paths = [path for _, path in LOAD_DOCUMENTS]
        summary, problems = self.gate(ctx, "measure-gate", ctx.work / "measure-gate", 1, 1, 0, paths)
        ctx.h2o["measure_gate"] = summary
        if problems:
            return [f"measure gate: {problem}" for problem in problems]
        workloads = [load.Workload(name, "http", dict(method="GET", path=path), dict(document=path))
                     for name, path in LOAD_DOCUMENTS]
        # first: it marks the placement the Observer's stands beside
        first = [] if ctx.config["stock"] else [load.OwnerStats(ctx.work / STATS_FILE)]
        return load.sweep(ctx, "h2o", ctx.config["port"], workloads, first)

    # -- lifecycle and verdicts ----------------------------------------------

    def stop(self, ctx):
        """SIGTERM and a clean exit within the stop budget, else SIGKILL and a problem."""
        seconds = ctx.config["seconds"]
        try:
            code, signal = ctx.stop_server(SIGTERM, seconds["stop"]), "SIGTERM"
        except Exception:
            code, signal = ctx.stop_server(SIGKILL, seconds["kill"]), "SIGKILL"
        ctx.h2o["stop"] = dict(signal=signal, exit_status=code)
        if signal != "SIGTERM":
            return [f"h2o did not exit within {seconds['stop']} s of SIGTERM"]
        return [] if code == 0 else [f"h2o exited with status {code} on SIGTERM"]

    def keep_logs(self, ctx):
        for name in ("h2o.conf", STATS_FILE):
            text = tail(ctx.work / name, 200000)
            if text:
                (ctx.out / name).write_text(text)

    def verdict(self, ctx, result):
        problems = list(result["problems"])
        output = ctx.server_output()
        if READY not in output:
            problems.append(f"h2o never reported {READY!r}")
        ctx.h2o["problems"] = problems
        self.keep_logs(ctx)
        self.save_record(ctx)
        return problems

    def refusal(self, ctx, record):
        """A refused owner count: h2o exited by itself, non-zero, without serving or reporting
        readiness, with socket-mux's refusal of more workers than the stack's owner."""
        diagnostic = record.get("diagnostic") or ""
        problems = []
        if not (isinstance(record.get("exit_status"), int) and record["exit_status"] > 0):
            problems.append(f"h2o's exit status {record.get('exit_status')} is not a failure")
        if record.get("served") or READY in diagnostic:
            problems.append(f"h2o served with {ctx.case['owners']} owners")
        if REFUSAL not in diagnostic.splitlines():
            problems.append(f"no {REFUSAL!r} line in h2o's output: {diagnostic[-400:]!r}")
        ctx.h2o.update(refusal=dict(record, problems=problems))
        self.keep_logs(ctx)
        self.save_record(ctx)
        return problems


PLUGIN = H2O()
