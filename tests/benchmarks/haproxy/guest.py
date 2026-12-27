"""HAProxy's guest side: HAProxy on the server VF under evalsync, an independent
upstream and the traffic cases in the client namespace, and the lifecycle around
them (moved from benchmarks/haproxy/tests/runtime_guest.py, Workload).

The hooks run today's checks in today's order:
    before_daemon  Caladan: the worker-TLS probe on a runtime of its own (worker-tls)
    prepare        diagnostics, the upstream (upstream-start), the launch's evalsync manager
    server         HAProxy with 'nbthread' = the requested owners, the stack's native arguments
    ready          evalsync readiness and measurement, then the ready server's checks (ready)
    client         the traffic cases, each a client process (traffic, one result per case)
    measure        a measured case: h2o, the load's upstream; each load document once through
                   the load frontend (load check); Xylem straight at h2o per workload
                   (calibration); Xylem's sweep of HTTP/1.1 keep-alive GETs through HAProxy
                   (load.py); h2o's stop
    stop           Caladan: kthread-signals; stop, release, restart, restart-exchange,
                   restart-stop, restart-release; on a stack with a status file (ntcp) also
                   first-launch-status after release and restart-snapshot before restart-stop
    verdict        data-path, upstream-stop; every check that did not pass is a problem
    refusal        the explicit rejection of the requested owners, no evalsync worker and no
                   upstream connection (unsupported-owners), upstream-stop
    cleanup        what is still running of the upstream and h2o, the diagnostics' summary
Each check's result goes to cases/<name>/results/<check>.json with a top-level
"passed"; haproxy.json holds the rest (diagnostics, session log, launches).

A stock case (ctx.config["stock"]: upstream HAProxy, .#benchmarks.haproxy.stock,
on the Linux stack) runs the same hooks and checks with the same configuration,
'nbthread' its thread count, without what only the socket-mux build has: no
evalsync manager and no native arguments; its readiness is the plugin's own
probe (check_stock_ready(): a kernel listener on every frontend, shared by its
threads, and 'nbthread' threads); its stop is upstream's hard stop, SIGTERM and
SIGINT ending it by that signal (it handles neither: doc/management.txt,
"Stopping and restarting HAProxy"). The owners' evidence is not judged: host.py
leaves out the owners-served case, and the ready check counts no controller
thread and no listener per owner.

A stack's status file (ntcp's shim, launch/stacks native) holds the owners'
counters of the server running last. The case phase asks the measured
launch's owners for a counter snapshot before stop() and judges the status
file once stop() returned, by then the restarted server's: first-launch-status
judges the first launch's stopped status on the case phase's snapshot as the
case phase does (stack_native.status_problems), keeps it as
status-haproxy.json, and withdraws the request so the restarted owners do not
answer it as they start; restart-snapshot asks the restarted owners for it
again before their stop, so the case phase judges their counters of the
restart exchange.

The measurement: Xylem (load.py) sends HTTP/1.1 keep-alive GETs of h2o's
documents (LOAD_DOCUMENTS, the h2o plugin's set) to the load frontend (host.py
LOAD_FRONTEND, configured in measured cases only, logging nothing), which
proxies them to h2o: h2o-linux (the guest root's upstream.json, of the run's
build type) in the client namespace on the peer address, its threads on the
peer CPUs after Xylem's load threads (load_cpus(), upstream_cpus()), started at the
measurement's beginning and stopped at its end. The Python upstream of the
traffic cases stays idle through it. Before the sweep, Xylem measures h2o
alone: per workload a closed loop of host.py's calibration concurrency
straight at h2o (a warmup and a window of the sweep's lengths, not measure
windows: HAProxy serves none of it). A HAProxy closed-loop peak of a workload
(its point's median over the valid repetitions) at the calibration bound or
more of h2o's calibrated throughput is an `upstream_bound` deviation of the
case, not a problem: the sweep may have measured h2o there, not HAProxy.
case.json's `upstream` records h2o (executable, version, build record, CPUs,
threads, calibration per workload, accepted connections), its `deviations` the
upstream_bound ones; measure.json's results carry both too (`upstream`,
`upstream_deviations`). h2o counts no requests (an access log would cost it a
write per request): Xylem fails a run on any response of status 400 or above,
so HAProxy's own error responses fail the sweep, and h2o having accepted no
connection during the sweep is a problem.

Diagnostics, which never change a result (haproxy_diagnostics): HAProxy logs one
line per session to a receiver on a Unix datagram socket (a UDP one would be a
kernel INET socket of HAProxy's, which the framework samples while it serves),
the TAS daemon's slow path is watched, and a stuck HAProxy or TAS daemon is
captured with the guest root's debugger, each capture bounded and within the
allowance of host.py.

Helpers next to this file: haproxy_peer (the upstream and the clients, run by
the guest root's bin/haproxy-test-python), haproxy_diagnostics, haproxy_caladan,
and the h2o plugin's h2o_documents (its document set's request paths).
"""
import json
import math
import os
from pathlib import Path
import re
from signal import SIGINT, SIGKILL, SIGTERM
import socket
import statistics
import time
import traceback
import uuid

from plugin import EVALSYNC_MANAGER, GuestPlugin, Server, base_environment
import stacks
from stacks import native as stack_native

import h2o_documents
import haproxy_caladan
import haproxy_diagnostics
import haproxy_peer
import load

HERE = Path(__file__).resolve().parent
PEER = HERE / "haproxy_peer.py"
# In the guest root.
PYTHON = "bin/haproxy-test-python"
DEBUGGER = "bin/haproxy-test-gdb"
CLIENT_ID = "haproxy"
VF_KEYS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes")
# The peer CPUs: the clients on the first CLIENT_CPUS of them, the upstream on the rest.
CLIENT_CPUS = 3
# In the guest root (default.nix): the measurement's upstream, h2o-linux ({executable, path,
# package, version, build: its build record, docs, manifest}).
UPSTREAM = "share/stackbench-plugin/upstream.json"
# The load workloads (host.py LOAD_WORKLOADS): GETs of the h2o plugin's load documents.
LOAD_DOCUMENTS = {"small": h2o_documents.SMALL, "16k": h2o_documents.LARGE}
H2O_READY = "is ready to serve requests with"
# h2o's owners' statistics (H2O_MUX_STATS), in the work directory: each thread's accepted connections.
H2O_STATS = "upstream-h2o-stats.json"


def describe(error):
    return f"{type(error).__name__}: {error}"


def tail(path, size=2000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError as error:
        return f"<{error}>"


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, default=str) + "\n")
    temporary.replace(path)


def h2o_conf(address, port, docs, threads, user=None):
    """The upstream's h2o.conf (YAML), as the h2o plugin configures h2o (tests/benchmarks/h2o/guest.py
    h2o_conf(), a function of that plugin's guest module, which is not importable beside this one):
    <threads> event-loop threads, a SO_REUSEPORT listener each on <address>:<port>, HTTP/1.1 only, static
    files from <docs>, run as <user> if given."""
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


def closed_loop_peaks(repetitions):
    """{workload: {throughput_rps, window}}: per workload its highest closed-loop point, by the median
    throughput of the point's valid repetitions (load.Sweep.repetitions); a workload without a valid
    closed-loop point is left out."""
    peaks = {}
    for (name, mode, concurrency, _), points in repetitions.items():
        valid = [point["throughput_rps"] for point in points if point["valid"]]
        if mode != load.CLOSED_LOOP or not valid:
            continue
        median = statistics.median(valid)
        if name not in peaks or median > peaks[name]["throughput_rps"]:
            peaks[name] = dict(throughput_rps=median, concurrency=concurrency, windows=[p["window"] for p in points])
    return peaks


def upstream_bound(peaks, calibration, bound):
    """The `upstream_bound` deviations: each workload whose HAProxy closed-loop peak reached <bound> of
    h2o's calibrated throughput."""
    deviations = []
    for name, peak in sorted(peaks.items()):
        calibrated = (calibration.get(name) or {}).get("throughput_rps")
        if calibrated and peak["throughput_rps"] >= bound * calibrated:
            deviations.append(dict(kind="upstream_bound", workload=name, haproxy_peak_rps=peak["throughput_rps"],
                                   haproxy_peak_concurrency=peak["concurrency"], calibration_rps=calibrated,
                                   ratio=peak["throughput_rps"] / calibrated, bound=bound))
    return deviations


def kernel_listeners(pid, address, ports, proc=Path("/proc")):
    """Listening kernel TCP sockets of <pid> on <address>:<ports>."""
    local = {"%s:%04X" % (socket.inet_aton(address)[::-1].hex().upper(), port) for port in ports}
    inodes = set()
    for line in (proc / str(pid) / "net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[3] == "0A" and fields[1] in local:
            inodes.add("socket:[" + fields[9] + "]")
    owned = set()
    for descriptor in (proc / str(pid) / "fd").iterdir():
        try:
            owned.add(os.readlink(descriptor))
        except FileNotFoundError:
            pass
    return sorted(inodes & owned)


def vf_delta(before, after):
    delta = {key: after[key] - before[key] for key in VF_KEYS if key in before and key in after}
    if not all(value >= 0 for value in delta.values()):
        raise AssertionError("VF counter reset")
    return delta


def not_run(case, reason):
    return dict(name=case["name"], mode=case["mode"], passed=False, run=False, error="not run: " + reason)


def kill(ctx, proc, wait):
    """Stops one owned process, SIGTERM then SIGKILL, waiting <wait> seconds after
    each, then reaps it (ctx.wait fails if anything of its session remains)."""
    for sig in (SIGTERM, SIGKILL):
        if proc.poll() is not None:
            break
        ctx.signal(proc, sig)
        end = time.monotonic() + wait
        while proc.poll() is None and time.monotonic() < end:
            time.sleep(0.05)
    return ctx.wait(proc, ctx.config["timings"]["reap"])


class Runner:
    """What the diagnostics run their debugger with."""

    def __init__(self, ctx):
        self.ctx = ctx

    def start(self, argv, name):
        return self.ctx.start(argv, name)

    def wait(self, proc, seconds):
        return self.ctx.wait(proc, seconds)

    def kill(self, proc, wait):
        kill(self.ctx, proc, wait)


class Launch:
    """One launch of HAProxy: its evalsync manager and its server process."""

    def __init__(self, name):
        self.name = name
        self.experiment = f"haproxy-{name}-{uuid.uuid4().hex[:16]}"
        self.sync = self.state_path = None
        self.proc = self.log = None
        self.started = None
        self.ready = None   # the ready check's record once evaluated

    def sync_state(self):
        return read_json(self.state_path) or {}


class State:
    """The plugin's state of one case (ctx.haproxy)."""

    def __init__(self, ctx):
        self.results = ctx.out / "results"
        self.upstream = self.upstream_log = None
        self.upstream_stopped = False
        # the measurement's h2o (proc, log) while it runs
        self.h2o = None
        self.control = ctx.work / "upstream.sock"
        self.config = None
        self.launches = []
        self.cases = []
        self.receiver = self.watcher = None
        self.failure_noted = False
        self.summary = dict(checks={})
        root = Path(ctx.paths["roots"]["guest"])
        debugger = root / DEBUGGER
        usable = debugger.is_file() and os.access(debugger, os.X_OK)
        self.summary["debugger"] = dict(path=str(debugger), usable=usable)
        t = ctx.config["timings"]
        self.diagnostics = haproxy_diagnostics.Diagnostics(
            Runner(ctx), ctx.out, [str(debugger)] if usable else None, ctx.config["captures"],
            gdb_seconds=t["gdb"], signal_wait=t["debugger_signal_wait"])

    @property
    def launch(self):
        return self.launches[-1]


class Haproxy(GuestPlugin):
    # -- context -----------------------------------------------------------

    def state(self, ctx):
        if getattr(ctx, "haproxy", None) is None:
            ctx.haproxy = State(ctx)
        return ctx.haproxy

    def root(self, ctx):
        return Path(ctx.paths["roots"]["guest"])

    def python(self, ctx):
        return str(self.root(ctx) / PYTHON)

    def ports(self, ctx):
        return dict(frontend=ctx.config["frontends"], upstream=ctx.config["upstreams"])

    def peer_cpus(self, ctx):
        """(client CPUs, upstream CPUs) of the peer CPUs (launch/stacks roles)."""
        peer = ctx.cpus["peer"]
        return peer[:CLIENT_CPUS], peer[CLIENT_CPUS:]

    def load_cpus(self, ctx):
        """Xylem's load threads' CPUs: the first of the peer CPUs (host.py LOAD_THREADS), h2o takes
        the rest."""
        return ctx.cpus["peer"][:ctx.config["load"]["threads"]]

    def upstream_cpus(self, ctx):
        """The measurement's h2o: one peer CPU per thread after Xylem's load threads."""
        threads, after = ctx.config["load"]["upstream"]["threads"], ctx.config["load"]["threads"]
        cpus = ctx.cpus["peer"][after:after + threads]
        if len(cpus) != threads:
            raise RuntimeError(f"{threads} h2o threads need {threads} peer CPUs after Xylem's "
                               f"{after}, the peer has {ctx.cpus['peer']}")
        return cpus

    def frontend_ports(self, ctx):
        """Every frontend port of the case's configuration, the load frontend's in a measured case."""
        return sorted(ctx.config["frontends"].values()) + ([ctx.config["load"]["frontend"]]
                                                            if ctx.case.get("measure") else [])

    def label(self, ctx):
        return f"{ctx.case['variant']} owners={ctx.case['owners']}"

    # -- checks ------------------------------------------------------------

    def save_result(self, ctx, name, record):
        save(self.state(ctx).results / f"{name}.json", dict(passed=bool(record.get("passed")), **{
            k: v for k, v in record.items() if k != "passed"}))

    def phase(self, ctx, name, function, *args):
        """Runs one check; its failure is recorded, not raised, and an interruption
        is recorded, then raised. A check beyond its budget fails. Captures within
        it are not counted, and the watcher's are taken once it ended."""
        st = self.state(ctx)
        record = dict(passed=False)
        self.mark(ctx, name)
        started, captured = time.monotonic(), st.diagnostics.seconds
        value = None
        try:
            value = function(ctx, record, *args)
            record["passed"] = True
        except Exception as error:
            record.update(error=describe(error), traceback=traceback.format_exc())
        except BaseException as error:
            record.update(error="interrupted: " + describe(error), interrupted=True)
            raise
        finally:
            record["seconds"] = round(time.monotonic() - started, 3)
            record["budget"] = budget = ctx.config["checks"][name]
            diagnostics = round(st.diagnostics.seconds - captured, 3)
            if diagnostics:
                record["diagnostics_seconds"] = diagnostics
            spent = round(record["seconds"] - diagnostics, 3)
            if spent > budget:
                overrun = (f"took {spent} s" + (f" besides {diagnostics} s of diagnostics" if diagnostics else "")
                           + f", beyond its {budget} s budget")
                record.update(passed=False, error=f"{record['error']}; {overrun}" if "error" in record else overrun)
            st.summary["checks"][name] = dict(passed=record["passed"], seconds=record["seconds"])
            self.save_result(ctx, name, record)
            print(f"{'PASS' if record['passed'] else 'FAIL'} {self.label(ctx)} {name}"
                  f"{'' if record['passed'] else ': ' + str(record.get('error'))}", flush=True)
        self.checkpoint(ctx, name)
        return value

    # -- diagnostics -------------------------------------------------------

    def start_diagnostics(self, ctx):
        """The session log receiver and, on a watched daemon (TAS), the slow-path
        watcher. If either cannot start, the case goes on without it."""
        st = self.state(ctx)
        try:
            st.receiver = haproxy_diagnostics.LogReceiver(ctx.out, ctx.work / "haproxy-log.sock")
            st.receiver.start()
        except Exception as error:
            st.summary["session_log"] = dict(error=describe(error))
            st.receiver = None
        if ctx.config["watched"] and ctx.daemon is not None:
            def stalled(event):
                st.diagnostics.note("slow-path-stalled", event, ctx.daemon.pid, lambda: self.daemon_roles(ctx))

            try:
                st.watcher = haproxy_diagnostics.SlowPathWatcher(ctx.daemon.log, stalled,
                                                                 stall=ctx.config["timings"]["stall"])
                st.watcher.start()
            except Exception as error:
                st.summary["slow_path"] = dict(error=describe(error))
                st.watcher = None

    def mark(self, ctx, label):
        """Session log lines from now on belong to <label>; returns their file."""
        st = self.state(ctx)
        return st.receiver.begin(label) if st.receiver else None

    def daemon_roles(self, ctx):
        return haproxy_diagnostics.daemon_roles(ctx.daemon.log)

    def watched(self, ctx):
        return ctx.config["watched"] and ctx.daemon is not None

    def capture_daemon(self, ctx, reasons, label):
        return self.state(ctx).diagnostics.capture("daemon", ctx.daemon.pid, reasons, label,
                                                   lambda: self.daemon_roles(ctx))

    def checkpoint(self, ctx, label):
        """Between checks: the capture the watcher asked for."""
        reasons = self.state(ctx).diagnostics.take_pending()
        if reasons and self.watched(ctx):
            self.capture_daemon(ctx, reasons, "after-" + label)

    def after_case(self, ctx, record):
        """Between cases: the capture the watcher asked for, and the daemon's at the
        first failing case. Returns the seconds they took."""
        st = self.state(ctx)
        if not self.watched(ctx):
            return 0.0
        before = st.diagnostics.seconds
        reasons = st.diagnostics.take_pending()
        if record.get("run") and not record.get("passed") and not st.failure_noted:
            st.failure_noted = True
            reasons.append("first failing case " + record["name"])
        if reasons:
            capture = self.capture_daemon(ctx, reasons, "after-" + record["name"])
            if capture:
                record.setdefault("diagnostics", []).append(capture)
        return st.diagnostics.seconds - before

    def stuck(self, ctx, reason, proc, label):
        """A lifecycle wait timed out with HAProxy running: HAProxy, then the watched
        daemon, are captured before HAProxy is killed."""
        st = self.state(ctx)
        captures = [st.diagnostics.capture("haproxy", proc.pid, [reason], label)]
        if self.watched(ctx):
            reasons = st.diagnostics.take_pending()
            if not st.failure_noted:
                st.failure_noted = True
                reasons.append(reason)
            if reasons:
                captures.append(self.capture_daemon(ctx, reasons, label))
        return [capture for capture in captures if capture]

    # -- Caladan's native TLS ----------------------------------------------

    def before_daemon(self, ctx):
        self.state(ctx)
        if not (ctx.config["native_tls"] and ctx.case["kind"] == "serve"):
            return
        state = {}
        self.phase(ctx, "worker-tls", self.worker_tls, state)
        if not state.get("daemon_stopped"):
            raise RuntimeError("the worker-TLS probe's daemon may still run: the case's own cannot start")

    def worker_tls(self, ctx, record, state):
        """Caladan's per-worker native TLS blocks, live: the stack-executor's
        worker-tls-probe, with its borrowers on TLS blocks of their own, each forced
        to migrate between kthreads and checking %fs:0, its TLS values, errno and
        getcpu after every wake, and its donors released after the join. It runs on
        Caladan's runtime of two kthreads with an iokerneld of its own (both from
        launch/stacks probe_runtime), stopped before this returns. <state> gets
        'daemon_stopped': false only if that iokerneld may still run."""
        w, t = ctx.config["worker_tls"], ctx.config["timings"]
        state["daemon_stopped"] = True
        probe = Path(ctx.paths["roots"]["workerTls"]) / "bin/worker-tls-probe"
        if not (probe.is_file() and os.access(probe, os.X_OK)):
            raise RuntimeError(f"the worker-TLS probe {probe} is missing")
        stack = ctx.case["stack"]
        native = stack_native.probe_runtime(stack, w["kthreads"], ctx.work / "worker-tls", ctx.paths["passthru"])
        target = stacks.roles(stack, w["kthreads"])["target"]
        record.update(probe=str(probe), kthreads=w["kthreads"], args=native.args, files=native.files,
                      daemon=dict(argv=native.daemon.argv, cpus=native.daemon.cpus), cpus=target)
        started = time.monotonic()
        state["daemon_stopped"] = False
        daemon, log = ctx.start_daemon(native.daemon, "worker-tls-daemon")
        record["daemon"].update(log=str(log), pid=daemon.pid, ready_after=round(time.monotonic() - started, 3))
        try:
            arguments = [w["borrowers"], w["migrations"], w["wakers"], w["deadline"]]
            argv = ctx.pinned(target, [str(probe), *map(str, arguments), "--", *native.args])
            started = time.monotonic()
            tested, output = ctx.start(argv, "worker-tls-probe", env=base_environment())
            record.update(argv=argv, log=str(output))
            try:
                code = ctx.wait(tested, t["tls_probe"])
            except Exception:
                if tested.poll() is None:
                    kill(ctx, tested, t["signal_wait"])
                    raise RuntimeError(f"the worker-TLS probe outlived its {t['tls_probe']} s: {tail(output)}")
                raise
            text = Path(output).read_text(errors="replace")
            record.update(returncode=code, seconds_to_exit=round(time.monotonic() - started, 3), output=text[-4000:])
            record["borrowers"], problems = haproxy_caladan.probe_verdict(text, code, w["borrowers"], w["migrations"])
            if problems:
                raise AssertionError("the worker-TLS probe failed: " + "; ".join(problems))
            record["verdict"] = haproxy_caladan.PROBE_PASSED
        finally:
            if daemon.poll() is None:
                kill(ctx, daemon, t["signal_wait"])
            record["daemon"]["exit_status"] = daemon.returncode
            state["daemon_stopped"] = daemon.poll() is not None

    def kthread_signals(self, ctx, record):
        """Caladan's preemption signals reach its kernel threads in HAProxy, which
        carried every case (haproxy_caladan.caladan_kthreads)."""
        launch = self.state(ctx).launch
        if launch.proc.poll() is not None:
            raise RuntimeError(f"HAProxy had already exited with status {launch.proc.returncode}: {tail(launch.log)}")
        evidence, problems = haproxy_caladan.caladan_kthreads(launch.proc.pid, ctx.case["owners"])
        record.update(evidence)
        if problems:
            raise AssertionError("; ".join(problems))

    # -- the upstream ------------------------------------------------------

    def start_upstream(self, ctx, record):
        st = self.state(ctx)
        t = ctx.config["timings"]
        _, cpus = self.peer_cpus(ctx)
        argv = ctx.client_argv([self.python(ctx), "-B", str(PEER), "upstream", "--control", str(st.control),
                                "--address", ctx.client_address, "--haproxy-address", ctx.server_address,
                                "--ports", json.dumps(self.ports(ctx))], cpus)
        st.upstream, st.upstream_log = ctx.start(argv, "upstream", env=base_environment())
        record.update(argv=argv, log=str(st.upstream_log), cpus=cpus)
        end = time.monotonic() + t["upstream_start"]
        while True:
            if st.upstream.poll() is not None:
                raise RuntimeError(f"the upstream exited ({st.upstream.returncode}): {tail(st.upstream_log)}")
            try:
                haproxy_peer.control(st.control, dict(op="ping"), min(1, max(0.05, end - time.monotonic())))
                return True
            except OSError:
                if time.monotonic() >= end:
                    raise RuntimeError("the upstream did not answer on its control socket")
                time.sleep(0.05)

    def upstream_stats(self, ctx):
        return haproxy_peer.control(self.state(ctx).control, dict(op="stats"), ctx.config["timings"]["control"])

    def stop_upstream(self, ctx, record):
        st = self.state(ctx)
        t = ctx.config["timings"]
        if st.upstream is None:
            raise RuntimeError("the upstream never started")
        stats = haproxy_peer.control(st.control, dict(op="stop"), t["control"])
        record.update(accepted=stats["accepted"], unexpected=stats["unexpected"])
        code = ctx.wait(st.upstream, t["upstream_exit"])
        st.upstream_stopped = True
        if code != 0:
            raise RuntimeError(f"the upstream exited with status {code}")

    # -- HAProxy -----------------------------------------------------------

    def write_config(self, ctx, owners):
        st = self.state(ctx)
        path = ctx.work / "haproxy.cfg"
        path.write_text(haproxy_peer.haproxy_config(owners, ctx.server_address, ctx.client_address, self.ports(ctx),
                                                    log=st.receiver.target if st.receiver else None,
                                                    load=(ctx.config["load"]["frontend"],
                                                          ctx.config["load"]["upstream"]["port"])
                                                    if ctx.case.get("measure") else None))
        return path

    def start_sync(self, ctx, launch, measuring, end):
        """The launch's evalsync manager (the framework's, run by the guest root's interpreter)."""
        launch.state_path = ctx.work / f"evalsync-{launch.name}.json"
        launch.state_path.unlink(missing_ok=True)
        argv = [self.python(ctx), "-B", ctx.framework_script(EVALSYNC_MANAGER), "--experiment", launch.experiment,
                "--client", CLIENT_ID, "--state", str(launch.state_path), "--measuring-seconds", str(measuring),
                "--end-seconds", str(end)]
        launch.sync, _ = ctx.start(argv, "evalsync-" + launch.name)
        deadline = time.monotonic() + ctx.config["timings"]["sync"]
        while not launch.sync_state().get("listening"):
            if launch.sync.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"the evalsync manager of {launch.name} did not start (exit {launch.sync.poll()})")
            time.sleep(0.05)

    def new_launch(self, ctx, name, measuring, end):
        st = self.state(ctx)
        launch = Launch(name)
        st.launches.append(launch)
        # upstream HAProxy reports to no evalsync manager (check_stock_ready())
        if not ctx.config["stock"]:
            self.start_sync(ctx, launch, measuring, end)
        return launch

    def prepare(self, ctx):
        st = self.state(ctx)
        t = ctx.config["timings"]
        if ctx.case["kind"] == "serve":
            self.start_diagnostics(ctx)
        if self.phase(ctx, "upstream-start", self.start_upstream) is None:
            raise RuntimeError("the upstream did not start")
        if ctx.case["kind"] == "serve":
            # the measurement runs between the client phase and the stop
            measure = ctx.budget.measure if ctx.case.get("measure") else 0
            self.new_launch(ctx, "haproxy", t["ready"],
                            ctx.budget.client + measure + ctx.budget.stop + t["evalsync_end"])
        else:
            # It must see no worker: stopped once the server exited (refusal()).
            self.new_launch(ctx, "unsupported-owners", t["reject"] + ctx.budget.refuse, t["evalsync_end"])
        st.config = self.write_config(ctx, ctx.case["owners"])

    def server(self, ctx):
        st = self.state(ctx)
        launch = st.launch
        argv = [f"{ctx.paths['variant']}/bin/haproxy", "-f", str(st.config)]
        launch.started = time.monotonic()
        launch.argv = argv
        if ctx.config["stock"]:
            # no evalsync, and none of the stack's native arguments: they are its engine's, which
            # upstream HAProxy has not (after '--' it reads configuration files)
            return Server(argv)
        if ctx.native.get("args"):
            argv += ["--", *ctx.native["args"]]
        return Server(argv, env=dict(EVALSYNC_EXPERIMENT_ID=launch.experiment, EVALSYNC_CLIENT_ID=CLIENT_ID))

    def ready(self, ctx):
        st = self.state(ctx)
        launch = st.launch
        if ctx.case["kind"] != "serve":
            # a refused configuration that still served
            return bool(launch.sync_state().get("measuring"))
        launch.proc, launch.log = ctx.server.proc, ctx.server.log
        if launch.ready is None:
            launch.ready = self.check_ready(ctx, launch)
            if launch.ready is None:
                return False
            launch.ready["seconds"] = round(time.monotonic() - launch.started, 3)
            launch.ready["budget"] = ctx.config["checks"]["ready"]
            st.summary["checks"]["ready"] = dict(passed=launch.ready["passed"], seconds=launch.ready["seconds"])
            self.save_result(ctx, "ready", launch.ready)
            print(f"{'PASS' if launch.ready['passed'] else 'FAIL'} {self.label(ctx)} ready"
                  f"{'' if launch.ready['passed'] else ': ' + str(launch.ready.get('error'))}", flush=True)
        return True

    def check_ready(self, ctx, launch):
        """None while HAProxy is starting; then the ready check's record. Traffic may
        start only once HAProxy reported readiness and measurement through evalsync,
        that is once every owner listens. Beyond the readiness wait, HAProxy is
        captured and killed."""
        if ctx.config["stock"]:
            return self.check_stock_ready(ctx, launch)
        t = ctx.config["timings"]
        proc = launch.proc
        record = dict(passed=False, argv=launch.argv, config=str(self.state(ctx).config), log=str(launch.log))
        if not launch.sync_state().get("measuring"):
            if proc.poll() is not None:
                record["error"] = f"HAProxy exited with status {proc.returncode} before readiness: {tail(launch.log)}"
                return record
            if time.monotonic() - launch.started < t["ready"]:
                return None
            reason = f"no evalsync readiness within {t['ready']} s"
            captures = self.stuck(ctx, reason, proc, launch.name + "-ready")
            if captures:
                record["diagnostics"] = captures
            kill(ctx, proc, t["signal_wait"])
            record["error"] = f"{reason}: {tail(launch.log)}"
            return record
        try:
            if proc.poll() is not None:
                raise RuntimeError(f"HAProxy exited right after readiness: {tail(launch.log)}")
            record["ready_after"] = round(time.monotonic() - launch.started, 3)
            record["evalsync"] = dict(ready=True, measuring=True, experiment=launch.experiment)
            owners = ctx.case["owners"]
            tasks = len(os.listdir(f"/proc/{proc.pid}/task"))
            record["threads"] = tasks
            if tasks < owners + 1:
                raise AssertionError(f"{tasks} threads for {owners} owners and the controller")
            if ctx.case["stack"] in stacks.KERNEL_SOCKETS:
                # Reported ready: every owner already listens on every frontend.
                frontends = self.frontend_ports(ctx)
                listeners = kernel_listeners(proc.pid, ctx.server_address, frontends)
                record["kernel_listeners"] = listeners
                if len(listeners) != len(frontends) * owners:
                    raise AssertionError(f"{len(listeners)} kernel listeners when ready instead of "
                                         f"{len(frontends) * owners}")
            record["passed"] = True
        except Exception as error:
            record["error"] = describe(error)
        return record

    def check_stock_ready(self, ctx, launch):
        """check_ready() of upstream HAProxy, which has no evalsync: None while it is
        starting; ready once it listens on every frontend and runs 'nbthread' threads (the
        plugin's own probe, through /proc). Its threads share one kernel listener per
        frontend ('shards' by-group, one thread group), bound before they start; once
        ready it must have exactly that many of both. Beyond the readiness wait, HAProxy
        is captured and killed."""
        t = ctx.config["timings"]
        proc = launch.proc
        record = dict(passed=False, argv=launch.argv, config=str(self.state(ctx).config), log=str(launch.log))
        if proc.poll() is not None:
            record["error"] = f"HAProxy exited with status {proc.returncode} before readiness: {tail(launch.log)}"
            return record
        threads, frontends = ctx.case["owners"], self.frontend_ports(ctx)
        try:
            listeners = kernel_listeners(proc.pid, ctx.server_address, frontends)
            tasks = len(os.listdir(f"/proc/{proc.pid}/task"))
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            # an exiting or zombie process hides /proc/<pid>/net and refuses /proc/<pid>/fd
            if proc.poll() is not None or time.monotonic() - launch.started < t["ready"]:
                return None
            raise
        if len(listeners) < len(frontends) or tasks < threads:
            if time.monotonic() - launch.started < t["ready"]:
                return None
            reason = (f"no kernel listener on every frontend with {threads} threads within {t['ready']} s "
                      f"({len(listeners)} listeners of {len(frontends)}, {tasks} threads)")
            captures = self.stuck(ctx, reason, proc, launch.name + "-ready")
            if captures:
                record["diagnostics"] = captures
            kill(ctx, proc, t["signal_wait"])
            record["error"] = f"{reason}: {tail(launch.log)}"
            return record
        record.update(ready_after=round(time.monotonic() - launch.started, 3), threads=tasks,
                      kernel_listeners=listeners)
        try:
            if len(listeners) != len(frontends):
                raise AssertionError(f"{len(listeners)} kernel listeners when ready instead of one per frontend, "
                                     f"{len(frontends)}")
            if tasks != threads:
                raise AssertionError(f"{tasks} threads for 'nbthread {threads}'")
            record["passed"] = True
        except Exception as error:
            record["error"] = describe(error)
        return record

    def stop_launch(self, ctx, record, launch, sig):
        t = ctx.config["timings"]
        proc = launch.proc
        try:
            if proc.poll() is not None:
                raise RuntimeError(f"HAProxy had already exited with status {proc.returncode}: {tail(launch.log)}")
            started = time.monotonic()
            try:
                # also fails if any process of HAProxy's session remains
                code = ctx.stop_server(sig, t["stop"])
            except Exception:
                if proc.poll() is None:
                    # before the kill below
                    captures = self.stuck(ctx, f"no exit within {t['stop']} s of {sig.name}", proc,
                                          launch.name + "-stop")
                    if captures:
                        record["diagnostics"] = captures
                raise
            record.update(signal=sig.name, exit_status=code, seconds_to_exit=round(time.monotonic() - started, 3))
            if ctx.config["stock"]:
                # upstream's hard stop: no handler of SIGTERM or SIGINT, the signal ends it
                if code != -sig:
                    raise AssertionError(f"exit status {code} after {sig.name}, not its end by {sig.name}: "
                                         f"{tail(launch.log)}")
            elif code != 0:
                raise AssertionError(f"exit status {code} after {sig.name}: {tail(launch.log)}")
        finally:
            if proc.poll() is None:
                kill(ctx, proc, t["signal_wait"])
        if ctx.config["stock"]:
            return
        try:
            sync = ctx.wait(launch.sync, t["evalsync_end"])
        except Exception as error:
            raise AssertionError(f"the evalsync manager did not end: {error}") from None
        state = launch.sync_state()
        record["evalsync"] = dict(exit_status=sync, **{k: state.get(k) for k in ("ended", "done", "measurement_done",
                                                                                 "workers")})
        if not state.get("done"):
            raise AssertionError(f"evalsync DONE missing: {state}")
        if not state.get("measurement_done"):
            raise AssertionError(f"evalsync end of measurement missing: {state}")

    def release(self, ctx, record, launch):
        proc = launch.proc
        if proc.poll() is None:
            raise RuntimeError("HAProxy is still running")
        ctx.wait(proc, ctx.config["timings"]["reap"])
        record["processes_released"] = True
        if ctx.case["stack"] in stacks.KERNEL_SOCKETS:
            for port in self.frontend_ports(ctx):
                with socket.socket() as released:
                    released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    released.bind((ctx.server_address, port))
                    released.listen()
            record["kernel_ports_released"] = True
        else:
            # The engine's own sockets cannot be seen from Linux: the restart on
            # the same engine and ports shows them released.
            record["engine_release"] = "checked by the restart"

    def restart(self, ctx, record):
        """HAProxy again on the same engine and ports: a new evalsync manager, the
        framework's restart, and the same readiness and checks as the first launch."""
        t = ctx.config["timings"]
        launch = self.new_launch(ctx, "haproxy-restart", t["ready"],
                                 ctx.config["checks"]["restart-exchange"] + ctx.config["checks"]["restart-stop"]
                                 + t["evalsync_end"])
        ctx.restart_server(SIGTERM, t["reap"])
        launch.proc, launch.log = ctx.server.proc, ctx.server.log
        while True:
            ready = self.check_ready(ctx, launch)
            if ready is not None:
                break
            time.sleep(0.05)
        record.update({k: v for k, v in ready.items() if k != "passed"})
        if not ready["passed"]:
            raise RuntimeError(ready.get("error"))
        launch.ready = ready
        return launch

    # -- traffic -----------------------------------------------------------

    def client(self, ctx):
        st = self.state(ctx)
        launch = st.launch
        cases = ctx.config["cases"]
        if not (launch.ready and launch.ready["passed"]):
            st.cases = [not_run(c, "HAProxy did not become ready") for c in cases]
            for case in st.cases:
                self.save_result(ctx, case["name"], case)
            return dict(cases=list(st.cases))
        st.cases = (self.phase(ctx, "traffic", self.traffic_phase, launch, cases)
                    or [not_run(c, "the traffic phase failed") for c in cases])
        # what verdict() judges: the traffic cases (stop() adds restart-exchange to st.cases)
        return dict(cases=list(st.cases))

    def traffic_phase(self, ctx, record, launch, cases):
        results = self.traffic(ctx, launch, cases)
        # each case has its own result; this check is the phase's own run
        record.update(cases_run=sum(bool(c["run"]) for c in results),
                      cases_passed=sum(bool(c["passed"]) for c in results),
                      failed=[c["name"] for c in results if not c["passed"]])
        return results

    def traffic(self, ctx, launch, cases):
        """Runs every case within the traffic budget. A case starts only with its
        worst overrun (case_tail) left beyond its slot, and gets its own deadline
        unless less is left; the budget holds every slot, so a case stalled to its
        deadline never shortens a later one."""
        t = ctx.config["timings"]
        results = []
        end = time.monotonic() + t["traffic"]
        reason = None
        for case in cases:
            proc = launch.proc
            if reason is None and proc.poll() is not None:
                reason = f"HAProxy exited with status {proc.returncode} during an earlier case: {tail(launch.log, 600)}"
            left = end - time.monotonic() - (t["client_grace"] + t["case_overhead"] + t["case_tail"])
            seconds = min(case["seconds"], math.floor(left * 10) / 10)
            if reason is None and seconds < t["min_case"]:
                reason = f"the traffic budget of {t['traffic']} s is exhausted"
            if reason is not None:
                results.append(not_run(case, reason))
                self.save_result(ctx, case["name"], results[-1])
                print(f"FAIL {self.label(ctx)} {case['name']}: {results[-1]['error']}", flush=True)
                continue
            results.append(self.run_case(ctx, launch, case, seconds))
            # captures between cases take no case's time
            end += self.after_case(ctx, results[-1])
        return results

    def run_case(self, ctx, launch, case, seconds, budget=None):
        """One case's client against HAProxy, its result in results/<case>.json.
        With a <budget>, beyond it fails."""
        st = self.state(ctx)
        t = ctx.config["timings"]
        name = case["name"]
        output = ctx.work / "cases" / f"{name}.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        record = dict(name=name, mode=case["mode"], seconds=seconds, planned_seconds=case["seconds"], passed=False,
                      run=True)
        session_log = self.mark(ctx, name)
        if session_log:
            record["haproxy_log"] = session_log
        started = time.monotonic()
        before = None
        try:
            before = ctx.client_counters()
            cpus, _ = self.peer_cpus(ctx)
            argv = ctx.client_argv([self.python(ctx), "-B", str(PEER), "client", "--case", name, "--case-id", name,
                                    "--control", str(st.control), "--address", ctx.client_address,
                                    "--haproxy-address", ctx.server_address, "--ports", json.dumps(self.ports(ctx)),
                                    "--owners", str(ctx.case["owners"]), "--seconds", str(seconds),
                                    "--half-closed-seconds", str(stacks.HALF_CLOSED_SECONDS),
                                    "--output", str(output)], cpus)
            proc, log = ctx.start(argv, "client-" + name, env=base_environment())
            record["log"] = str(log)
            try:
                code = ctx.wait(proc, seconds + t["client_grace"])
            except Exception:
                if proc.poll() is None:
                    kill(ctx, proc, t["signal_wait"])
                    raise AssertionError(f"the client outlived its {seconds} s deadline")
                raise
            if not output.is_file():
                raise AssertionError(f"the client exited with status {code} without a result: {tail(log)}")
            client = json.loads(output.read_text())
            record.update({key: client.get(key) for key in ("details", "duration", "client_bytes", "upstream_bytes")})
            records = client.get("upstream_records", [])
            record["upstream_connections"] = len({r.get("conn") for r in records})
            record["upstream_peers"] = sorted({r.get("peer") for r in records if r.get("peer")})
            record["result"] = str(output)
            if not (client.get("passed") and code == 0):
                raise AssertionError(client.get("error") or f"client exit status {code}")
            record["passed"] = True
        except Exception as error:
            record["error"] = str(error) if isinstance(error, AssertionError) else describe(error)
        finally:
            record["wall_seconds"] = round(time.monotonic() - started, 3)
            if before is not None:
                try:
                    record["vf_counter_delta"] = vf_delta(before, ctx.client_counters())
                except Exception as error:
                    record.update(passed=False, error=record.get("error") or "VF counters: " + describe(error))
            record["haproxy_running"] = launch.proc.poll() is None
            if not record["haproxy_running"] and record["passed"]:
                record.update(passed=False, error=f"HAProxy exited with status {launch.proc.returncode}")
            if budget is not None:
                record["budget"] = budget
                total = round(time.monotonic() - started, 3)
                if total > budget:
                    overrun = f"took {total} s, beyond its {budget} s budget"
                    record.update(passed=False, error=f"{record['error']}; {overrun}" if record.get("error")
                                  else overrun)
            self.save_result(ctx, name, record)
            print(f"{'PASS' if record['passed'] else 'FAIL'} {self.label(ctx)} {name} ({record['wall_seconds']} s)"
                  f"{'' if record['passed'] else ': ' + str(record.get('error'))[:500]}", flush=True)
        return record

    def data_path(self, ctx, record, cases):
        """The client VF counters moved in both directions during the cases (the sum
        of their own deltas)."""
        deltas = [case["vf_counter_delta"] for case in cases if case.get("vf_counter_delta")]
        record["cases_counted"] = len(deltas)
        record["vf_counter_delta"] = total = {key: sum(delta.get(key, 0) for delta in deltas) for key in VF_KEYS}
        for direction in ("rx", "tx"):
            if total[direction + "_packets"] <= 0:
                raise AssertionError("no client VF " + direction + " packet delta")

    # -- measurement -------------------------------------------------------

    def start_h2o(self, ctx, record):
        """h2o (the guest root's upstream.json) in the client namespace on upstream_cpus(), its
        version first; returns once it reports ready."""
        st = self.state(ctx)
        u = ctx.config["load"]["upstream"]
        upstream = read_json(self.root(ctx) / UPSTREAM)
        if upstream is None:
            raise RuntimeError(f"the guest root has no {UPSTREAM}")
        cpus = self.upstream_cpus(ctx)
        record.update(executable=upstream["executable"], path=upstream["path"], package=upstream["package"],
                      build=upstream["build"], docs=upstream["docs"], manifest=upstream["manifest"],
                      address=ctx.client_address, port=u["port"], cpus=cpus, threads=u["threads"])
        build = (ctx.case.get("build") or {}).get("requested")
        if upstream["build"]["requested"] != build:
            raise RuntimeError(f"h2o was built {upstream['build']['requested']}, the case {build}")
        code, output = load.bounded(ctx, ctx.client_argv([upstream["executable"], "--version"], cpus),
                                    "upstream-h2o-version", u["version"])
        if code != 0:
            raise RuntimeError(f"h2o --version exited with status {code}: {output}")
        record["version"] = output.strip().splitlines()[0] if output.strip() else None
        conf = ctx.work / "upstream-h2o.conf"
        conf.write_text(h2o_conf(ctx.client_address, u["port"], upstream["docs"], u["threads"],
                                 "root" if os.geteuid() == 0 else None))
        stats = ctx.work / H2O_STATS
        stats.unlink(missing_ok=True)
        argv = ctx.client_argv([upstream["executable"], "-c", str(conf)], cpus)
        record.update(argv=argv, conf=conf.read_text(), stats=str(stats))
        proc, log = ctx.start(argv, "upstream-h2o", env=dict(base_environment(), H2O_MUX_STATS=str(stats)))
        st.h2o = proc, log
        record["log"] = str(log)
        end = time.monotonic() + u["ready"]
        while H2O_READY not in tail(log, 100000):
            if proc.poll() is not None:
                raise RuntimeError(f"h2o exited with status {proc.returncode}: {tail(log)}")
            if time.monotonic() >= end:
                raise RuntimeError(f"h2o did not report ready within {u['ready']} s: {tail(log)}")
            time.sleep(0.05)

    def h2o_accepted(self, ctx):
        """h2o's accepted connections per thread, from its statistics file (None while it has none)."""
        stats = load.OwnerStats(ctx.work / H2O_STATS).read()
        return None if stats is None else [owner["accepted"] for owner in stats["owners"]]

    def stop_h2o(self, ctx, record):
        """SIGTERM and h2o's clean exit within its bound, else SIGKILL; its problems. Its statistics, written
        once more at its exit, give its accepted connections per thread."""
        st = self.state(ctx)
        if st.h2o is None:
            return []
        proc, log = st.h2o
        u = ctx.config["load"]["upstream"]
        if proc.poll() is not None:
            st.h2o = None
            code = ctx.wait(proc, ctx.config["timings"]["reap"])
            record.update(stop=dict(signal=None, exit_status=code), accepted=self.h2o_accepted(ctx))
            return [f"h2o exited with status {code} before its stop: {tail(log)}"]
        problems = []
        ctx.signal(proc, SIGTERM)
        try:
            code, signal = ctx.wait(proc, u["stop"]), "SIGTERM"
        except Exception:
            ctx.signal(proc, SIGKILL)
            code, signal = ctx.wait(proc, ctx.config["timings"]["signal_wait"]), "SIGKILL"
            problems.append(f"h2o did not exit within {u['stop']} s of SIGTERM")
        st.h2o = None
        record["stop"] = dict(signal=signal, exit_status=code)
        if signal == "SIGTERM" and code != 0:
            problems.append(f"h2o exited with status {code} on SIGTERM")
        record["accepted"] = self.h2o_accepted(ctx)
        return problems

    def load_workloads(self, ctx):
        """The load workloads: a GET of each one's h2o document, HAProxy's Host header."""
        return [load.Workload(name, "http", dict(method="GET", path=LOAD_DOCUMENTS[name], host="haproxy.test"),
                              dict(document=LOAD_DOCUMENTS[name]))
                for name in ctx.config["load"]["workloads"]]

    def load_check(self, ctx, record, manifest):
        """Each load document once through the load frontend: status, framing and its bytes
        against h2o's manifest (haproxy_peer load-check)."""
        l, t = ctx.config["load"], ctx.config["timings"]
        output = ctx.work / "load-check.json"
        output.unlink(missing_ok=True)
        cpus, _ = self.peer_cpus(ctx)
        paths = [LOAD_DOCUMENTS[name] for name in l["workloads"]]
        argv = ctx.client_argv([self.python(ctx), "-B", str(PEER), "load-check", "--address", ctx.client_address,
                                "--haproxy-address", ctx.server_address, "--port", str(l["frontend"]),
                                "--manifest", manifest, "--paths", ",".join(paths), "--seconds", str(l["check"]),
                                "--output", str(output)], cpus)
        proc, log = ctx.start(argv, "load-check", env=base_environment())
        record.update(argv=argv, log=str(log))
        try:
            code = ctx.wait(proc, l["check"] + t["client_grace"])
        except Exception:
            if proc.poll() is None:
                kill(ctx, proc, t["signal_wait"])
                raise AssertionError(f"the load check outlived its {l['check']} s")
            raise
        result = read_json(output)
        record.update(exit_status=code, result=result)
        if not (code == 0 and result and result.get("passed")):
            raise AssertionError((result or {}).get("error") or f"exit status {code} without a result: {tail(log)}")

    def calibrate(self, ctx, workload):
        """Xylem straight at h2o (from the client namespace to the peer address): a closed loop of the
        calibration concurrency on Xylem's load threads, a warmup and a window of the sweep's lengths.
        Returns the window's record; a run that is not clean raises."""
        l, settings = ctx.config["load"], ctx.config["measure"]
        concurrency = l["calibration"]["concurrency"]
        total, pending = load.point_connections(concurrency, workload.pending)
        threads = load.load_threads(self.load_cpus(ctx), total, f"h2o-{workload.name}")
        target = f"{ctx.client_address}:{l['upstream']['port']}"
        xylem = Path(ctx.paths["roots"][load.LOAD_ROOT]) / load.XYLEM
        record = dict(target=target, concurrency=concurrency, threads=threads["cpus"], connections=total,
                      pending=pending, load_threads=threads)
        for phase in ("warmup", "window"):
            label = f"calibration-{workload.name}-{phase}"
            profile, output = ctx.work / f"{label}.toml", ctx.work / f"{label}.json"
            output.unlink(missing_ok=True)
            profile.write_text(load.profile(f"h2o-{workload.name}", target, workload, threads["cpus"],
                                            threads["connections_per_thread"], load.CLOSED_LOOP, None,
                                            settings[phase], output, pending))
            code, log = load.bounded(ctx, ctx.client_argv([str(xylem), "-P", str(profile)], cpus=threads["cpus"]),
                                     label, settings[phase] + load.GRACE_SECONDS)
            try:
                run = load.summary(json.loads(output.read_text()), load.CONNECTION_DISPATCH, len(threads["groups"]))
            except (OSError, ValueError, KeyError, TypeError) as error:
                raise AssertionError(f"{label}: xylem exited with status {code}, no readable output "
                                     f"({describe(error)}): {log}")
            found = load.issues(code, run, False)
            if found:
                raise AssertionError(f"{label}: {load.describe(found, log)}")
            fields = dict(throughput_rps=run["throughput_rps"], p50_us=run["p50_us"], p99_us=run["p99_us"],
                          p999_us=run["p999_us"], mean_us=run["mean_us"], completed=run["requests"]["completed"],
                          exit_status=code, verdict=run["verdict"])
            if phase == "warmup":
                record["warmup"] = fields
            else:
                record.update(fields, window=label)
        return record

    def measure(self, ctx):
        ctx.measure_results(points=[])
        upstream, deviations = dict(), []
        problems = []
        try:
            problems = self.measure_through_haproxy(ctx, upstream, deviations)
        finally:
            problems += self.stop_h2o(ctx, upstream)
            before, after = upstream.get("accepted_before_sweep"), upstream.get("accepted")
            if before is not None:
                accepted = None if after is None or len(after) != len(before) else sum(after) - sum(before)
                upstream["accepted_in_sweep"] = accepted
                if not accepted:
                    problems.append(f"h2o accepted no connection from HAProxy during the sweep "
                                    f"(its threads' accepted connections {before} before it, {after} at its exit)")
            ctx.case_fields(upstream=upstream, deviations=deviations)
            ctx.measure_results(upstream=upstream, upstream_deviations=deviations)
        return problems

    def measure_through_haproxy(self, ctx, upstream, deviations):
        """h2o, the load check, h2o's calibration and the sweep through HAProxy; returns the problems,
        records into `upstream` and adds the upstream_bound `deviations`."""
        st = self.state(ctx)
        l = ctx.config["load"]
        try:
            self.start_h2o(ctx, upstream)
        except Exception as error:
            upstream["error"] = describe(error)
            if st.h2o is not None:
                # its failure is this problem: stopped, not judged again by stop_h2o()
                proc, _ = st.h2o
                st.h2o = None
                upstream["stop"] = dict(exit_status=kill(ctx, proc, ctx.config["timings"]["signal_wait"]))
            return [f"load upstream: {upstream['error']}"]
        check = dict(passed=False)
        st.summary["load_check"] = check
        try:
            self.load_check(ctx, check, upstream["manifest"])
            check["passed"] = True
        except Exception as error:
            check["error"] = describe(error)
            return [f"load check: {check['error']}"]
        workloads = self.load_workloads(ctx)
        upstream["calibration"] = calibration = {}
        for workload in workloads:
            try:
                calibration[workload.name] = self.calibrate(ctx, workload)
            except Exception as error:
                calibration[workload.name] = dict(error=describe(error))
                return [f"calibration of {workload.name}: {describe(error)}"]
        upstream["accepted_before_sweep"] = self.h2o_accepted(ctx)
        if upstream["accepted_before_sweep"] is None:
            return [f"h2o wrote no statistics ({H2O_STATS}) before the sweep"]
        sweep = load.Sweep(ctx, "haproxy", l["frontend"], cpus=self.load_cpus(ctx))
        problems = sweep.sweep(workloads)
        upstream["haproxy_peaks"] = peaks = closed_loop_peaks(sweep.repetitions)
        deviations += upstream_bound(peaks, calibration, l["calibration"]["bound"])
        return problems

    # -- a stack's status file -----------------------------------------------

    def first_launch_status(self, ctx, record):
        """The stopped first launch's status, judged on the case phase's counter snapshot as the case
        phase judges a status file, kept as status-haproxy.json; then the snapshot request is withdrawn."""
        native = ctx.native
        token = stack_native.requested_snapshot(native)
        status = stack_native.server_status(native)
        record.update(token=token, written=status is not None)
        stack_native.withdraw_snapshot(native)
        if status is None:
            raise AssertionError("the first launch wrote no status")
        save(ctx.out / "status-haproxy.json", status)
        record.update(deviations=stack_native.status_deviations(status, token), tso=stack_native.tso(status))
        if token is None:
            raise AssertionError("the case phase asked the first launch for no counter snapshot")
        problems = stack_native.status_problems(status, token, native["lcores"],
                                                residence=bool(native.get("residence")),
                                                autocorking=native["autocorking"])
        if problems:
            raise AssertionError("; ".join(problems))
        return token

    def restart_snapshot(self, ctx, record, token):
        """The case phase's counter snapshot, asked of the restarted owners."""
        if token is None:
            raise RuntimeError("no snapshot token: first-launch-status failed")
        status, waiting, seconds = stack_native.snapshot(ctx.native, token)
        record.update(token=token, unanswered=waiting, seconds=seconds)
        if waiting:
            raise AssertionError(f"restarted owners {waiting} did not answer the counter snapshot")

    # -- lifecycle ---------------------------------------------------------

    def stop(self, ctx):
        st = self.state(ctx)
        first = st.launch
        restart_case = ctx.config["restart_case"]
        if ctx.config["native_tls"]:
            self.phase(ctx, "kthread-signals", self.kthread_signals)
        # Today's rule: one owner stops on SIGTERM, then SIGINT; two the other way.
        sigs = (SIGTERM, SIGINT) if ctx.case["owners"] == 1 else (SIGINT, SIGTERM)
        self.phase(ctx, "stop", self.stop_launch, first, sigs[0])
        self.phase(ctx, "release", self.release, first)
        status = "first-launch-status" in ctx.config["checks"]
        token = self.phase(ctx, "first-launch-status", self.first_launch_status) if status else None
        again = self.phase(ctx, "restart", self.restart)
        if again is None:
            result = not_run(restart_case, "the restarted HAProxy did not become ready")
            self.save_result(ctx, restart_case["name"], result)
        else:
            result = self.run_case(ctx, again, restart_case, restart_case["seconds"],
                                   budget=ctx.config["checks"]["restart-exchange"])
            self.after_case(ctx, result)
            if status:
                self.phase(ctx, "restart-snapshot", self.restart_snapshot, token)
            self.phase(ctx, "restart-stop", self.stop_launch, again, sigs[1])
            self.phase(ctx, "restart-release", self.release, again)
        st.cases.append(result)
        return []

    def verdict(self, ctx, result):
        st = self.state(ctx)
        self.phase(ctx, "data-path", self.data_path, result["cases"])
        self.phase(ctx, "upstream-stop", self.stop_upstream)
        self.save_summary(ctx)
        expected = list(ctx.config["checks"]) + [c["name"] for c in ctx.config["cases"]]
        expected.append(ctx.config["restart_case"]["name"])
        return self.problems(st, expected)

    def problems(self, st, expected):
        problems = []
        for name in expected:
            record = read_json(st.results / f"{name}.json")
            if record is None:
                problems.append(f"{name}: no result")
            elif record.get("passed") is not True:
                problems.append(f"{name}: {str(record.get('error'))[:300]}")
        return problems

    def save_summary(self, ctx):
        st = self.state(ctx)
        if st.watcher:
            st.summary["slow_path"] = st.watcher.stop()
            st.watcher = None
        if st.receiver:
            st.summary["session_log"] = st.receiver.stop()
            st.receiver = None
        st.summary.update(
            diagnostics=st.diagnostics.summary(),
            half_close=haproxy_peer.half_close_plan(stacks.HALF_CLOSED_SECONDS, ctx.config["half_close_timers"]),
            launches=[dict(name=launch.name, experiment=launch.experiment, argv=getattr(launch, "argv", None),
                           pid=launch.proc.pid if launch.proc else None, ready=launch.ready) for launch in st.launches],
            cases_passed=sum(bool(c["passed"]) for c in st.cases), cases=len(st.cases),
            cpus=dict(zip(("client", "upstream"), self.peer_cpus(ctx))), build=ctx.config.get("build"))
        save(ctx.out / "haproxy.json", st.summary)

    # -- refusal -----------------------------------------------------------

    def refusal(self, ctx, record):
        st = self.state(ctx)
        self.phase(ctx, "unsupported-owners", self.reject_owners, record)
        self.phase(ctx, "upstream-stop", self.stop_upstream)
        self.save_summary(ctx)
        return self.problems(st, ["unsupported-owners", "upstream-stop"])

    def reject_owners(self, ctx, check, record):
        """A single-owner engine refuses the requested owners explicitly, before any
        owner starts: an [ALERT] naming the owner rule, a failure exit, never ready,
        no evalsync worker, nothing at the upstream."""
        st = self.state(ctx)
        t = ctx.config["timings"]
        launch = st.launch
        tag, rule = ctx.config["owner_tag"], ctx.config["owner_rule"]
        text = Path(ctx.server.log).read_text(errors="replace")
        line = next((entry for entry in text.splitlines() if tag in entry), "")
        check.update(owners=ctx.case["owners"], argv=getattr(launch, "argv", None), config=str(st.config),
                     log=str(ctx.server.log), exit_status=record["exit_status"], rejection=line)
        # its evalsync manager: stopped now, it reports the workers it saw
        if launch.sync.poll() is None:
            ctx.signal(launch.sync, SIGTERM)
        ctx.wait(launch.sync, t["evalsync_end"])
        state = launch.sync_state()
        check["evalsync"] = dict(measuring=state.get("measuring"), workers=state.get("workers"))
        stats = self.upstream_stats(ctx)
        check["upstream_accepted"] = stats["accepted"]
        if not (isinstance(record["exit_status"], int) and record["exit_status"] > 0):
            raise AssertionError(f"exit status {record['exit_status']}, not a failure exit: {text[-2000:]}")
        if not (line.startswith("[ALERT]") or "[ALERT]" in line) or rule not in line:
            raise AssertionError(f"{ctx.case['owners']} owners not rejected by the owner rule ({rule}): {text[-2000:]}")
        if re.search(r"thread \d+:|Starting \[", text[:text.index(line)]):
            raise AssertionError("an owner started before the rejection")
        if state.get("measuring") or CLIENT_ID in (state.get("workers") or {}):
            raise AssertionError(f"the rejected configuration reported to evalsync: {state}")
        if any(stats["accepted"].values()):
            raise AssertionError(f"connections reached the upstream: {stats['accepted']}")
        check["upstream_accepted_none"] = True

    # -- cleanup -----------------------------------------------------------

    def cleanup(self, ctx):
        st = getattr(ctx, "haproxy", None)
        if st is None:
            return
        errors = []
        if st.upstream is not None and not st.upstream_stopped and st.upstream.poll() is None:
            try:
                haproxy_peer.control(st.control, dict(op="stop"), ctx.config["timings"]["control"])
                ctx.wait(st.upstream, ctx.config["timings"]["upstream_exit"])
            except Exception as error:
                errors.append(f"upstream: {describe(error)}")
        if st.h2o is not None and st.h2o[0].poll() is None:
            try:
                kill(ctx, st.h2o[0], ctx.config["timings"]["signal_wait"])
            except Exception as error:
                errors.append(f"h2o: {describe(error)}")
        try:
            self.save_summary(ctx)
        except Exception as error:
            errors.append(f"summary: {describe(error)}")
        if errors:
            raise RuntimeError("; ".join(errors))


PLUGIN = Haproxy()
