#!/usr/bin/env python3
"""HAProxy on one fresh mlx5 VM, the guest side of runtime_matrix.py.

    runtime_guest.py --manifest MANIFEST

Knot's guest provisioning is reused unchanged: mlx5_guest.Guest (identity
guard, RDMA modules, the two VFs, the peer namespace, hugepages, Caladan
modules, and their restoration), and mlx5_backends (per-backend native
configuration and CPU roles). Only Knot's workload is replaced, and its two
read-only queries (the peer VF counters, the target VF addresses) are
bounded. HAProxy runs on the target VF with the selected variant, as Knot
runs its server: on mTCP within Knot's discovery namespace. An independent
upstream and the case clients (runtime_peer.py) run as separate processes in
the peer namespace, on peer CPUs. HAProxy's servers are the upstream's
listeners. Every phase, Knot's provisioning included, is bounded by its
budget in runtime_peer.guest_budget(). runtime_selftest.py rehearses the same
Workload on loopback.

On Caladan, whose owners run on native TLS blocks of their own, the
stack-executor's live worker-TLS probe runs before HAProxy's own daemon
starts (worker_tls), and the signal masks of Caladan's kernel threads in
HAProxy are read once the cases ran (caladan_kthreads).

Diagnostics, which never change a result: HAProxy logs one line per session
to a UDP receiver on the loopback of HAProxy's network namespace
(LogReceiver); the TAS daemon's slow path is watched (SlowPathWatcher); and a
stuck HAProxy or TAS daemon is captured (Diagnostics: every thread's /proc
state and backtraces), each capture bounded and within a fixed allowance.
"""
import argparse
import collections
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import socket
import sys
import threading
import time
import traceback
import uuid

HERE = Path(__file__).resolve().parent
if not (HERE / "mlx5_guest.py").exists():
    # In the repository. On the VM, Knot's modules are staged next to this one.
    sys.path.append(str(HERE.parents[1] / "knot/tests"))

from evalsync.manager import ExperimentManager  # noqa: E402
from evalsync.proto.sync_pb2 import ServiceState  # noqa: E402
import mlx5_guest  # noqa: E402
from mlx5_backends import configure, roles  # noqa: E402
from mlx5_common import (CANCELLATION_SIGNALS, Failure, defer_cancellation, require,  # noqa: E402
                         save_evidence, session_members, sha, signal_exact)
import runtime_peer  # noqa: E402

PEER_SCRIPT = HERE / "runtime_peer.py"
TARGET, PEER = "198.18.0.1", "198.18.0.2"
# Knot's peer CPUs (9-15), split between the two peer processes.
CLIENT_CPUS, UPSTREAM_CPUS = "9-11", "12-15"
CLIENT_ID = "haproxy"
# F-Stack and Demikernel run exactly one network owner. The rule text is in
# default.nix (fstackOwnerRule, for both), and runtime_selftest.py checks
# that the two agree.
OWNER_TAG = "[socket-mux:owners]"
FSTACK_OWNER_RULE = "'nbthread' above 1 (the number of network owners this backend runs)"
# Backends that run a single owner and must refuse a second one.
SINGLE_OWNER = ("fstack", "demikernel")
# Backends whose native daemon's slow path is watched and captured.
WATCHED = ("tas",)
# Backends whose owners run on native TLS blocks of their own: the live
# worker-TLS probe runs before HAProxy, and the kernel threads' signal masks
# are read during its run.
NATIVE_TLS = ("caladan",)
# Backends run in Knot's discovery namespace (mlx5_guest.Guest.platform: the
# VF without a kernel address, and a dummy port data0 with its MAC and
# HAProxy's address, from which mTCP takes its configuration), with HAProxy's
# session log receiver on that namespace's loopback.
DISCOVERY = ("mtcp",)
NETNS = Path("/run/netns")
# Caladan's preemption signals (runtime/preempt.c), which ksched sends to the
# kthread running on a core.
PREEMPTION = (signal.SIGUSR1, signal.SIGUSR2)
# never blocked: by the kernel (SIGKILL, SIGSTOP), and by glibc's
# pthread_sigmask() (its internal SIGCANCEL and SIGSETXID, 32 and 33)
UNBLOCKABLE = (signal.SIGKILL, signal.SIGSTOP, 32, 33)
# One line per borrower of the worker-TLS probe (worker_tls_probe.c).
BORROWER_LINE = re.compile(r"^borrower (\d+): (\d+) wakes, (\d+) migrations over (\d+) kthreads, (\d+) stale "
                           r"sched_getcpu, donor (-?\d+) (released after join|NOT released)(.*)$", re.M)
PROBE_PASSED = "PASS (LIVE) worker-tls-probe"
# The TAS slow path prints this once a second (slowpath_main,
# stacks/tas/tas/slow/kernel.c), and its thread id as 'slow_thread=<tid>'.
SLOW_PATH_MARK = b"stats: drops="
WATCH_POLL = 0.25
# Commands of one debugger run, in batch mode on an attached process.
GDB_COMMANDS = ("set pagination off", "set confirm off", "set print frame-arguments scalars", "info threads",
                "thread apply all bt full")
SAMPLE_GAP = 0.5            # between the two /proc samples of a capture
LOG_LINES = 200000          # session log lines kept, beyond them only counted


class Interrupted(BaseException):
    """A signal or the guest deadline. Not an Exception, so that no phase
    records it and moves on."""


def describe(error):
    return f"{type(error).__name__}: {error}"


def tail(path, size=2000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError as error:
        return f"<{error}>"


def owner_of(commands, proc):
    return next(o for p, o in commands.owned if p is proc)


def kill(commands, proc, wait=None):
    """Stops one owned process session, SIGTERM then SIGKILL, waiting <wait>
    seconds (runtime_peer.SIGNAL_WAIT) after each."""
    owner = owner_of(commands, proc)
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for member in session_members(owner):
            signal_exact(member, sig)
        end = time.monotonic() + (runtime_peer.SIGNAL_WAIT if wait is None else wait)
        while session_members(owner) and time.monotonic() < end:
            proc.poll()
            time.sleep(0.05)
    require(not session_members(owner), f"process survived SIGKILL: {proc.args}")
    proc.wait(timeout=runtime_peer.REAP_SECONDS)


def taskset(cpus):
    return ["taskset", "-c", ",".join(map(str, cpus))]


def haproxy_prefix(cpus, namespace=None):
    """HAProxy's argv prefix: its CPUs, within the network namespace
    <namespace> if any (DISCOVERY), as Knot runs its server."""
    return (["ip", "netns", "exec", namespace] if namespace else []) + taskset(cpus)


def namespace_socket(namespace, root=NETNS):
    """A UDP socket of the network namespace <namespace> (ip netns'
    <root>/<namespace>). The calling thread creates it there, then returns
    to its own namespace: a socket stays in the namespace it was created in,
    and no other thread changes namespace."""
    with open("/proc/thread-self/ns/net", "rb", buffering=0) as own, \
            open(Path(root) / namespace, "rb", buffering=0) as target:
        os.setns(target.fileno(), os.CLONE_NEWNET)
        try:
            return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        finally:
            os.setns(own.fileno(), os.CLONE_NEWNET)


def blocked(mask, sig):
    return bool(mask >> (int(sig) - 1) & 1)


def blocks_every_signal(mask):
    return all(blocked(mask, sig) for sig in range(1, 65) if sig not in UNBLOCKABLE)


def caladan_kthreads(pid, owners, proc=Path("/proc")):
    """Caladan's kernel threads in HAProxy's process <pid>, from
    /proc/<pid>/task/*/status only, and whether they may receive SIGUSR1 and
    SIGUSR2 (PREEMPTION). HAProxy's threads on Caladan: the controller, the
    main thread, which must block both (their handlers only work on a
    kthread; 03-owner-lifecycle.patch); helpers that block every signal, the
    executor's donor of each owner's TLS block (stack-executor worker_tls.c)
    and the threads of the controller's evalsync client (libzmq); and the
    kthreads, all other threads, as many as runtime_kthreads of Knot's
    runtime.config, the owner count. Returns (evidence, problems)."""
    threads = []
    for task in sorted((Path(proc) / str(pid) / "task").iterdir(), key=lambda path: int(path.name)):
        try:
            text = (task / "status").read_text()
        except FileNotFoundError:
            # a thread that exited meanwhile
            continue
        fields = {key: value.strip() for key, value in (line.split(":", 1) for line in text.splitlines()
                                                         if ":" in line)}
        mask = int(fields["SigBlk"], 16)
        role = ("controller" if int(task.name) == pid else "helper (blocks every signal)"
                if blocks_every_signal(mask) else "kthread")
        threads.append(dict(tid=int(task.name), role=role, sigblk=fields["SigBlk"],
                            cpus_allowed=fields.get("Cpus_allowed_list"),
                            preemption_blocked=[sig.name for sig in PREEMPTION if blocked(mask, sig)]))
    kthreads = [t for t in threads if t["role"] == "kthread"]
    helpers = [t for t in threads if t["role"].startswith("helper")]
    controller = [t for t in threads if t["role"] == "controller"]
    problems = []
    if len(kthreads) != owners:
        problems.append(f"{len(kthreads)} threads besides the controller and the helpers blocking every signal, "
                        f"instead of Caladan's {owners} kthreads")
    problems += [f"kthread {t['tid']} blocks {' and '.join(t['preemption_blocked'])} (SigBlk {t['sigblk']})"
                 for t in kthreads if t["preemption_blocked"]]
    if not controller:
        problems.append(f"HAProxy's controller thread {pid} is gone")
    elif len(controller[0]["preemption_blocked"]) != len(PREEMPTION):
        problems.append(f"the controller {pid} does not block SIGUSR1 and SIGUSR2 (SigBlk {controller[0]['sigblk']})")
    if len(helpers) < owners:
        problems.append(f"{len(helpers)} threads block every signal, fewer than the {owners} owners' TLS donors")
    evidence = dict(pid=pid, owners=owners, kthreads=[t["tid"] for t in kthreads], threads=threads,
                    preemption=[sig.name for sig in PREEMPTION])
    return evidence, problems


def probe_verdict(text, code):
    """What the worker-TLS probe's output and exit status show. Returns
    (borrowers, problems)."""
    borrowers = [dict(index=int(m[0]), wakes=int(m[1]), migrations=int(m[2]), kthreads=int(m[3]),
                      stale_sched_getcpu=int(m[4]), donor=int(m[5]), released=m[6] == "released after join",
                      failure=m[7].lstrip(", ") or None) for m in BORROWER_LINE.findall(text)]
    problems = [] if code == 0 else [f"exit status {code}"]
    if not re.search("^" + re.escape(PROBE_PASSED) + "$", text, re.M):
        problems.append(f"no '{PROBE_PASSED}'")
    if [b["index"] for b in borrowers] != list(range(runtime_peer.TLS_BORROWERS)):
        problems.append(f"{len(borrowers)} borrower reports instead of {runtime_peer.TLS_BORROWERS}")
    for b in borrowers:
        if (b["migrations"] < runtime_peer.TLS_MIGRATIONS or b["kthreads"] < 2 or not b["released"]
                or b["failure"]):
            problems.append(f"borrower {b['index']}: {b['migrations']} migrations over {b['kthreads']} kthreads "
                            f"(at least {runtime_peer.TLS_MIGRATIONS} over 2 wanted), donor "
                            f"{'released' if b['released'] else 'NOT released'}"
                            + (f", {b['failure']}" if b["failure"] else ""))
    return borrowers, problems


def worker_tls(cmd, out, probe, build, env, record, pin=taskset):
    """Caladan's per-worker native TLS blocks, live: the stack-executor's
    worker-tls-probe (<probe>: its build), with TLS_BORROWERS workers on TLS
    blocks of their own, each forced to migrate TLS_MIGRATIONS times between
    kthreads and checking %fs:0, its TLS values, errno and getcpu after every
    wake, and its donors released after the join. It runs on Knot's Caladan
    configuration for TLS_KTHREADS owners (runtime_peer), written to
    <out>/worker-tls, with an iokerneld of its own started as Knot starts it
    (<pin>: on its helper and target CPUs), which is stopped before this
    returns. <record> gets the evidence; 'daemon_stopped' is false only if
    that iokerneld may still run. Raises Failure if the probe failed."""
    p = runtime_peer
    record["daemon_stopped"] = True
    require(probe, "no live worker-TLS probe in the case manifest")
    executable = Path(probe["probe"])
    require(executable.is_file() and os.access(executable, os.X_OK), f"the worker-TLS probe {executable} is missing")
    directory = Path(out) / "worker-tls"
    directory.mkdir()
    _, extra, daemon = configure("caladan", p.TLS_KTHREADS, directory, build)
    cpu = roles("caladan", p.TLS_KTHREADS)
    config = directory / "runtime.config"
    record.update(build=probe, probe=str(executable), probe_sha256=sha(executable), kthreads=p.TLS_KTHREADS,
                  config=str(config), config_sha256=sha(config), cpu_roles=cpu)
    argv = [*pin(sorted(set(cpu["helper"] + cpu["target"]))), *daemon]
    started = time.monotonic()
    proc, log = cmd.start(argv, "worker-tls-daemon", env=env)
    record.update(daemon=dict(argv=argv, log=str(log), pid=proc.pid), daemon_stopped=False)
    try:
        end = started + p.TLS_DAEMON_SECONDS
        while "running dataplane" not in log.read_text(errors="replace"):
            require(proc.poll() is None, f"the probe's iokerneld exited with status {proc.returncode} before "
                    f"'running dataplane': {tail(log)}")
            require(time.monotonic() < end, f"the probe's iokerneld printed no 'running dataplane' within "
                    f"{p.TLS_DAEMON_SECONDS} s: {tail(log)}")
            time.sleep(0.1)
        record["daemon"]["ready_after"] = round(time.monotonic() - started, 3)
        arguments = [p.TLS_BORROWERS, p.TLS_MIGRATIONS, p.TLS_WAKERS, p.TLS_DEADLINE]
        probe_argv = [*pin(cpu["target"]), str(executable), *map(str, arguments), "--", *extra]
        started = time.monotonic()
        tested, output = cmd.start(probe_argv, "worker-tls-probe", env=env)
        record.update(argv=probe_argv, log=str(output))
        try:
            code = cmd.wait(tested, p.tls_probe_wait())
        except Failure:
            if tested.poll() is None:
                kill(cmd, tested)
                raise Failure(f"the worker-TLS probe outlived its {p.tls_probe_wait()} s: {tail(output)}")
            raise
        text = output.read_text(errors="replace")
        record.update(returncode=code, seconds_to_exit=round(time.monotonic() - started, 3), output=text[-4000:])
        record["borrowers"], problems = probe_verdict(text, code)
        require(not problems, "the worker-TLS probe failed: " + "; ".join(problems))
        record["verdict"] = PROBE_PASSED
    finally:
        if proc.poll() is None:
            kill(cmd, proc)
        record["daemon"]["exit_status"] = proc.returncode
        record["daemon_stopped"] = True


def kernel_listeners(pid, address, ports):
    """Listening kernel TCP sockets of <pid> on <address>:<ports>."""
    local = {"%s:%04X" % (socket.inet_aton(address)[::-1].hex().upper(), port) for port in ports}
    inodes = set()
    for line in Path(f"/proc/{pid}/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[3] == "0A" and fields[1] in local:
            inodes.add("socket:[" + fields[9] + "]")
    owned = set()
    for descriptor in Path(f"/proc/{pid}/fd").iterdir():
        try:
            owned.add(os.readlink(descriptor))
        except FileNotFoundError:
            pass
    return sorted(inodes & owned)


VF_KEYS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes")


def vf_delta(before, after):
    delta = {key: after[key] - before[key] for key in VF_KEYS if key in before and key in after}
    require(all(value >= 0 for value in delta.values()), "VF counter reset")
    return delta


def not_run(case, reason):
    return dict(name=case["name"], mode=case["mode"], passed=False, run=False, error="not run: " + reason)


# How 'show tcp config' prints VPP's half-close timers (format_tcp_cfg,
# stacks/vpp/src/vnet/tcp/tcp_cli.c).
VPP_TCP_SHOWN = {"closewait-time": "close_wait time", "finwait2-time": "fin_wait2 time"}


def vpp_startup(daemon, out):
    """HAProxy's own copy of the startup.conf that Knot's configure() wrote
    for VPP (left unchanged), with VPP's half-close timers set to
    runtime_peer.VPP_TCP_TIMERS, and the daemon's argv using the copy.
    Returns (argv, record)."""
    require("-c" in daemon[:-1], f"no startup configuration in VPP's argv {daemon}")
    index = daemon.index("-c") + 1
    knot = Path(daemon[index])
    text = knot.read_text()
    require(not re.search(r"^\s*tcp\s*\{", text, re.M), f"{knot} already configures VPP's TCP")
    timers = " ".join(f"{name} {seconds}" for name, seconds in runtime_peer.VPP_TCP_TIMERS.items())
    path = Path(out) / "haproxy-vpp-startup.conf"
    path.write_text(text + f"tcp {{ {timers} }}\n")
    argv = [*daemon[:index], str(path), *daemon[index + 1:]]
    return argv, dict(startup=str(path), startup_sha256=sha(path), knot_startup=str(knot),
                      knot_startup_sha256=sha(knot), configured=dict(runtime_peer.VPP_TCP_TIMERS),
                      defaults=dict(runtime_peer.VPP_TCP_DEFAULTS), reason=runtime_peer.VPP_TCP_REASON)


def vpp_tcp_in_force(text):
    """VPP's half-close timers in seconds, as 'show tcp config' prints them
    (None if missing)."""
    found = {}
    for name, label in VPP_TCP_SHOWN.items():
        match = re.search(rf"^\s*{label}:\s*(\d+)\s*sec\b", text, re.M)
        found[name] = int(match.group(1)) if match else None
    return found


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------

def read_task(task):
    """One thread's /proc files, each its text or why it could not be read."""
    entry = dict(tid=int(task.name))
    for name in ("stat", "status", "wchan", "syscall", "stack"):
        try:
            entry[name] = (task / name).read_text(errors="replace")
        except OSError as error:
            entry[name] = f"<{error}>"
    try:
        head, rest = entry["stat"].rsplit(") ", 1)
        fields = rest.split()
        entry.update(comm=head.split(" (", 1)[1], state=fields[0], cpu_ticks=int(fields[11]) + int(fields[12]),
                     processor=int(fields[36]))
    except (ValueError, IndexError):
        pass
    return entry


def threads(pid, roles=None, gap=SAMPLE_GAP):
    """Every thread of <pid>, from /proc only (nothing is signalled or
    stopped): stat, status, wchan, syscall and kernel stack, read twice <gap>
    seconds apart, with the CPU ticks each thread spent in between (a
    spinning thread spends them, a blocked one does not). <roles> names
    threads by id."""
    tasks = Path(f"/proc/{pid}/task")
    first = {}
    for task in tasks.iterdir():
        first[int(task.name)] = read_task(task).get("cpu_ticks")
    time.sleep(gap)
    result = []
    for task in sorted(tasks.iterdir(), key=lambda path: int(path.name)):
        entry = read_task(task)
        if entry.get("cpu_ticks") is not None and first.get(entry["tid"]) is not None:
            entry["cpu_ticks_between_samples"] = entry["cpu_ticks"] - first[entry["tid"]]
        if roles and entry["tid"] in roles:
            entry["role"] = roles[entry["tid"]]
        result.append(entry)
    return dict(pid=pid, sample_gap=gap, threads=result)


def stopped(pid):
    """Whether a thread of <pid> is stopped or in a tracing stop."""
    states = []
    for task in Path(f"/proc/{pid}/task").iterdir():
        states.append(read_task(task).get("state"))
    return any(state in ("T", "t") for state in states)


def daemon_roles(log):
    """The TAS daemon's slow-path and fast-path threads, named by its log."""
    text = Path(log).read_text(errors="replace")
    roles = {int(tid): "fast path (fast_thread)" for tid in re.findall(r"^fast_thread=(\d+)$", text, re.M)}
    roles.update({int(tid): "slow path (slow_thread)" for tid in re.findall(r"^slow_thread=(\d+)$", text, re.M)})
    return roles


class Diagnostics:
    """Captures of a stuck process: every thread's /proc state (threads())
    and, with a debugger, every thread's backtrace (GDB_COMMANDS).

    They never change a result. A capture never raises an Exception and
    takes at most runtime_peer.CAPTURE_SECONDS: the debugger is stopped
    beyond runtime_peer.GDB_SECONDS, and a process it left stopped is
    continued. Each kind of capture has an allowance
    (runtime_peer.capture_allowance()); their time is accounted in
    <seconds>, which the guest's 'diagnostics' budget holds, and the
    Workload never counts it in a phase or case. Only the main thread
    captures; a watcher thread may only note() a reason and take a /proc
    snapshot, which the next checkpoint captures."""

    def __init__(self, cmd, out, debugger=None, allowance=None):
        self.cmd, self.out = cmd, Path(out) / "diagnostics"
        self.debugger = list(debugger) if debugger else None
        self.allowance = dict(runtime_peer.capture_allowance() if allowance is None else allowance)
        self.seconds = 0.0
        self.records = []
        self.pending = []
        self.lock = threading.Lock()
        self.counter = 0

    def path(self, name):
        with self.lock:
            self.counter += 1
            self.out.mkdir(parents=True, exist_ok=True)
            return self.out / f"{self.counter:02d}-{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}"

    def snapshot(self, pid, name, roles=None):
        """Saves threads() of <pid>; returns the file, or why it failed."""
        try:
            path = self.path(name).with_suffix(".threads.json")
            path.write_text(json.dumps(threads(pid, roles() if callable(roles) else roles), indent=1) + "\n")
            return str(path)
        except Exception as error:
            return f"<{describe(error)}>"

    def note(self, reason, event=None, pid=None, roles=None):
        """From a watcher thread: a reason for the next checkpoint to
        capture, with a /proc snapshot taken now."""
        record = dict(reason=reason, time=time.time(), event=event)
        if pid is not None:
            record["threads"] = self.snapshot(pid, "noted-" + reason, roles)
        with self.lock:
            self.records.append(dict(kind="note", **record))
            self.pending.append(reason)

    def take_pending(self):
        with self.lock:
            reasons, self.pending = self.pending, []
        return reasons

    def capture(self, kind, pid, reasons, label, roles=None):
        """Captures process <pid> for <reasons>, if the allowance of <kind>
        is not spent. Returns the capture's record, or None."""
        with self.lock:
            if self.allowance.get(kind, 0) <= 0:
                return None
            self.allowance[kind] -= 1
        started = time.monotonic()
        record = dict(kind=kind, pid=pid, reasons=list(reasons), label=label, time=time.time())
        try:
            record["threads"] = self.snapshot(pid, f"{kind}-{label}", roles)
            self.backtraces(pid, f"{kind}-{label}", record)
        except Exception as error:
            record["error"] = describe(error)
        finally:
            elapsed = time.monotonic() - started
            record["seconds"] = round(elapsed, 3)
            self.seconds += elapsed
            with self.lock:
                self.records.append(record)
            print(f"DIAG capture of {kind} {pid} ({'; '.join(reasons)}): {record.get('backtraces')} "
                  f"{record.get('debugger') or record.get('error', '')} in {record['seconds']} s", flush=True)
        return record

    def backtraces(self, pid, name, record):
        """Every thread's backtrace, by the debugger, within GDB_SECONDS,
        into <record>. On an interruption, the debugger is left to the
        guest's cleanup."""
        if not self.debugger:
            record["debugger"] = "no debugger: /proc state only"
            return
        path = self.path(name).with_suffix(".gdb.txt")
        argv = [*self.debugger, "-nx", "-batch", "-iex", "set debuginfod enabled off",
                "-iex", "set auto-load safe-path /", *[a for c in GDB_COMMANDS for a in ("-ex", c)], "-p", str(pid)]
        record.update(debugger="not started", debugger_argv=argv)
        with path.open("xb") as output:
            proc, log = self.cmd.start(argv, "debugger", stdout=output)
        record.update(backtraces=str(path), debugger_log=str(log), debugger="did not finish")
        try:
            record["debugger"] = f"exit status {self.cmd.wait(proc, runtime_peer.GDB_SECONDS)}"
        except Failure as error:
            record["debugger"] = str(error)
        if proc.poll() is None:
            record["debugger"] += f"; stopped after {runtime_peer.GDB_SECONDS} s"
            kill(self.cmd, proc, runtime_peer.DEBUGGER_SIGNAL_WAIT)
        # A debugger stopped while it attached may leave <pid> stopped.
        if stopped(pid):
            os.kill(pid, signal.SIGCONT)
            record["continued"] = True

    def summary(self):
        with self.lock:
            return dict(debugger=self.debugger, allowance_left=dict(self.allowance), seconds=round(self.seconds, 3),
                        records=list(self.records))


class SlowPathWatcher(threading.Thread):
    """Watches the TAS slow path through the daemon's log: once its first
    SLOW_PATH_MARK line was seen, no new one for <stall> seconds is a stall,
    reported once to <on_stall>(event). A later line is recorded as the
    resumption. Reads the log only; never raises."""

    def __init__(self, log, on_stall, stall=None, poll=WATCH_POLL, clock=time.monotonic):
        super().__init__(name="slow-path-watcher", daemon=True)
        self.log, self.on_stall, self.poll, self.clock = Path(log), on_stall, poll, clock
        self.stall = runtime_peer.STALL_SECONDS if stall is None else stall
        self.halt = threading.Event()
        self.offset, self.partial = 0, b""
        self.lines, self.last, self.last_line = 0, None, None
        self.event, self.error = None, None

    def check(self):
        """Reads what the log gained since the last check; returns the stall
        event once a stall is noted."""
        with self.log.open("rb") as source:
            source.seek(self.offset)
            data = source.read(1 << 20)
        self.offset += len(data)
        lines = (self.partial + data).split(b"\n")
        self.partial = lines.pop()
        seen = [line for line in lines if SLOW_PATH_MARK in line]
        now = self.clock()
        if seen:
            if self.event is not None and "resumed_after" not in self.event:
                self.event["resumed_after"] = round(now - self.last, 3)
            self.lines += len(seen)
            self.last, self.last_line = now, seen[-1].decode(errors="replace")
        elif self.last is not None and self.event is None and now - self.last >= self.stall:
            self.event = dict(silent_for=round(now - self.last, 3), threshold=self.stall, stats_lines=self.lines,
                              last_line=self.last_line, log_offset=self.offset, time=time.time())
            try:
                self.on_stall(self.event)
            except Exception as error:
                self.event["error"] = describe(error)
            return self.event
        return None

    def run(self):
        while not self.halt.wait(self.poll):
            try:
                self.check()
            except Exception as error:
                self.error = describe(error)
                return

    def stop(self):
        self.halt.set()
        if self.is_alive():
            self.join(2 * self.poll + 1)
        return dict(log=str(self.log), stats_lines=self.lines, last_line=self.last_line, stall=self.event,
                    threshold=self.stall, error=self.error)


class LogReceiver(threading.Thread):
    """HAProxy's per-session log lines (runtime_peer.haproxy_config(log=)),
    received over UDP on the native loopback of HAProxy's network namespace:
    the guest's, or <namespace> (DISCOVERY). Each line is saved as it
    arrives, after its arrival time, in <out>/haproxy-log/<label>.log: the
    label is the case or phase running when it arrived (begin()), so a line
    arriving after its case ended belongs to the next label, and the lines
    themselves carry client ports and HTTP request paths. Beyond <limit>
    lines, lines are only counted. Never raises once started."""

    def __init__(self, out, address="127.0.0.1", limit=LOG_LINES, namespace=None):
        super().__init__(name="haproxy-log-receiver", daemon=True)
        self.out, self.limit, self.namespace = Path(out) / "haproxy-log", limit, namespace
        self.sock = (namespace_socket(namespace) if namespace else
                     socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.sock.bind((address, 0))
        self.target = "%s:%d" % self.sock.getsockname()
        self.label = "start"
        self.counts = collections.Counter()
        self.files = {}
        self.dropped = 0
        self.error = None
        self.lock = threading.Lock()
        self.halt = threading.Event()

    def file(self, label):
        return self.out / (re.sub(r"[^A-Za-z0-9_.-]", "_", label) + ".log")

    def begin(self, label):
        with self.lock:
            self.label = label
        return str(self.file(label))

    def store(self, data, arrived):
        with self.lock:
            if sum(self.counts.values()) >= self.limit:
                self.dropped += 1
                return
            label = self.label
            if label not in self.files:
                self.out.mkdir(parents=True, exist_ok=True)
                self.files[label] = self.file(label).open("a", encoding="utf-8")
            for line in data.decode(errors="replace").splitlines() or [""]:
                self.files[label].write(f"{arrived:.6f} {line}\n")
            self.files[label].flush()
            self.counts[label] += 1

    def run(self):
        try:
            while not self.halt.is_set():
                readable, _, _ = select.select([self.sock], [], [], 0.2)
                if readable:
                    self.store(self.sock.recv(65535), time.time())
        except Exception as error:
            self.error = describe(error)

    def stop(self):
        self.halt.set()
        if self.is_alive():
            self.join(1)
        self.sock.close()
        with self.lock:
            for handle in self.files.values():
                handle.close()
            return dict(target=self.target, directory=str(self.out), lines=dict(self.counts),
                        dropped=self.dropped, error=self.error,
                        **(dict(namespace=self.namespace) if self.namespace else {}))


class Workload:
    """One backend at one owner count: the upstream, for a single-owner
    engine the explicit rejection of a second owner before HAProxy's first
    launch, HAProxy under evalsync, every case of runtime_peer.CASES, the
    stop, the release, and a restart on the same engine with one more
    exchange. With <native_tls> (Caladan), once the cases ran, the signal
    masks of the engine's kernel threads in HAProxy (caladan_kthreads). Each
    phase is bounded by its budget in runtime_peer.guest_budget(); a phase
    beyond it fails.

    <cmd> runs every process (mlx5_common.Commands); <counters> returns the
    peer VF counters and <network> the data-path evidence of HAProxy's
    process, both None on loopback; each is one query bounded by
    runtime_peer.QUERY_SECONDS.

    Diagnostics, none of which changes a result: with <session_log>, HAProxy
    logs every session to a LogReceiver (in the network namespace
    <log_namespace>, where HAProxy runs, if any); with <daemon> (the TAS
    daemon's pid and log), its slow path is watched and the daemon captured;
    with <debugger> (an argv prefix), captures include backtraces. HAProxy is
    captured at its first lifecycle timeout, before it is killed; the
    daemon once its slow path stalled, at the next case or phase boundary
    (never during one, as a debugger stops the fast path too), and at the
    first failing case or lifecycle timeout. No capture's time counts in a
    phase or case: later cases keep their deadlines.
    """

    def __init__(self, cmd, out, *, python, binary, backend, owners, haproxy_address, peer_address,
                 ports=runtime_peer.PORTS, haproxy_prefix=(), upstream_prefix=(), client_prefix=(),
                 haproxy_env=None, peer_env=None, extra=(), counters=None, network=None, reject_rule=None,
                 result=None, label=None, debugger=None, daemon=None, session_log=False, log_namespace=None,
                 native_tls=False):
        self.cmd, self.out = cmd, Path(out)
        self.python, self.binary = str(python), str(binary)
        self.backend, self.owners = backend, owners
        self.haproxy_address, self.peer_address, self.ports = haproxy_address, peer_address, ports
        self.haproxy_prefix, self.upstream_prefix, self.client_prefix = (list(haproxy_prefix), list(upstream_prefix),
                                                                         list(client_prefix))
        self.haproxy_env = dict(os.environ if haproxy_env is None else haproxy_env)
        self.peer_env = dict(os.environ if peer_env is None else peer_env)
        self.extra = list(extra)
        self.counters, self.network, self.reject_rule = counters, network, reject_rule
        self.result = {} if result is None else result
        self.label = label or f"{backend} owners={owners}"
        self.native_tls = native_tls
        self.budget = runtime_peer.guest_budget(reject=reject_rule is not None, daemon=daemon is not None,
                                                native_tls=native_tls)["phases"]
        self.control = self.out / "upstream.sock"
        self.upstream = None
        self.managers = []
        self.daemon = dict(daemon) if daemon else None
        self.diagnostics = Diagnostics(cmd, self.out, debugger,
                                       runtime_peer.capture_allowance(self.daemon is not None))
        self.session_log, self.log_namespace = session_log, log_namespace
        self.receiver = self.watcher = None
        self.failure_noted = False
        (self.out / "cases").mkdir(parents=True, exist_ok=True)

    # -- phases ------------------------------------------------------------

    def phase(self, name, function, *args):
        """Runs one lifecycle check; its failure is recorded, not raised, and
        an interruption is recorded, then raised. A phase beyond its budget
        fails: the guest's time plan relies on it. Captures within the phase
        are not counted, and the watcher's are taken once it ended."""
        record = dict(passed=False)
        self.result.setdefault("lifecycle", {})[name] = record
        self.mark(name)
        started, captured = time.monotonic(), self.diagnostics.seconds
        value = None
        try:
            value = function(record, *args)
            record["passed"] = True
        except Exception as error:
            record.update(error=describe(error), traceback=traceback.format_exc())
        except BaseException as error:
            # a signal or the guest deadline (Interrupted): no later phase runs
            record.update(error="interrupted: " + describe(error), interrupted=True)
            raise
        finally:
            record["seconds"] = round(time.monotonic() - started, 3)
            record["budget"] = budget = self.budget[name]
            diagnostics = round(self.diagnostics.seconds - captured, 3)
            if diagnostics:
                record["diagnostics_seconds"] = diagnostics
            spent = round(record["seconds"] - diagnostics, 3)
            if spent > budget:
                overrun = (f"took {spent} s" + (f" besides {diagnostics} s of diagnostics" if diagnostics else "")
                           + f", beyond its {budget} s budget")
                record.update(passed=False, error=f"{record['error']}; {overrun}" if "error" in record else overrun)
            print(f"{'PASS' if record['passed'] else 'FAIL'} {self.label} {name}"
                  f"{'' if record['passed'] else ': ' + str(record.get('error'))}", flush=True)
        self.checkpoint(name)
        return value

    def run(self):
        r = self.result
        self.start_diagnostics()
        cases = runtime_peer.plan()
        restart_case = dict(zip(("name", "mode", "seconds"), runtime_peer.RESTART_CASE))
        r["cases"] = []
        r["case_plan"] = cases + [restart_case]
        if self.phase("upstream-start", self.start_upstream) is None:
            r["cases"] = [not_run(c, "the upstream did not start") for c in r["case_plan"]]
        else:
            # Before HAProxy's first launch and any traffic: no earlier stall
            # can take this evidence's time.
            if self.reject_rule:
                self.phase("unsupported-owners", self.reject_owners)
            config = self.write_config("haproxy.cfg", self.owners)
            first, then = ((signal.SIGTERM, signal.SIGINT) if self.owners == 1 else (signal.SIGINT, signal.SIGTERM))
            state = self.phase("ready", self.launch, "haproxy", config)
            if state is None:
                r["cases"] = [not_run(c, "HAProxy did not become ready") for c in r["case_plan"]]
            else:
                r["cases"] = (self.phase("traffic", self.traffic_phase, state, cases)
                              or [not_run(c, "the traffic phase failed") for c in cases])
                if self.counters:
                    self.phase("data-path", self.data_path, r["cases"])
                if self.native_tls:
                    self.phase("kthread-signals", self.kthread_signals, state)
                self.phase("stop", self.stop, state, first)
                self.phase("release", self.release, state)
                again = self.phase("restart", self.launch, "haproxy-restart", config)
                if again is None:
                    r["cases"].append(not_run(restart_case, "the restarted HAProxy did not become ready"))
                else:
                    r["cases"].append(self.run_case(again, restart_case, restart_case["seconds"],
                                                    budget=self.budget["restart-exchange"]))
                    self.after_case(r["cases"][-1])
                    self.phase("restart-stop", self.stop, again, then)
                    self.phase("restart-release", self.release, again)
            self.phase("upstream-stop", self.stop_upstream)
        r["cases_passed"] = sum(bool(c["passed"]) for c in r["cases"])
        r["passed"] = (len(r["cases"]) == len(r["case_plan"]) and all(c["passed"] for c in r["cases"])
                       and all(p["passed"] for p in r["lifecycle"].values()))
        return r["passed"]

    def close(self):
        for manager in self.managers:
            manager.cleanup()
        self.managers.clear()
        if self.watcher:
            self.result["slow_path"] = self.watcher.stop()
            self.watcher = None
        if self.receiver:
            self.result["session_log"] = self.receiver.stop()
            self.receiver = None
        self.result["diagnostics"] = self.diagnostics.summary()

    # -- diagnostics -------------------------------------------------------

    def start_diagnostics(self):
        """The session log receiver and the slow-path watcher. If either
        cannot start, the run goes on without it."""
        if self.session_log:
            try:
                self.receiver = LogReceiver(self.out, namespace=self.log_namespace)
                self.receiver.start()
            except Exception as error:
                self.result["session_log"] = dict(error=describe(error))
                self.receiver = None
        if self.daemon:
            def stalled(event):
                self.diagnostics.note("slow-path-stalled", event, self.daemon["pid"], self.daemon_roles)

            try:
                self.watcher = SlowPathWatcher(self.daemon["log"], stalled)
                self.watcher.start()
            except Exception as error:
                self.result["slow_path"] = dict(error=describe(error))
                self.watcher = None

    def mark(self, label):
        """Session log lines from now on belong to <label>; returns their file."""
        return self.receiver.begin(label) if self.receiver else None

    def daemon_roles(self):
        return daemon_roles(self.daemon["log"])

    def capture_daemon(self, reasons, label):
        return self.diagnostics.capture("daemon", self.daemon["pid"], reasons, label, self.daemon_roles)

    def checkpoint(self, label):
        """Between phases: the capture the watcher asked for."""
        reasons = self.diagnostics.take_pending()
        if reasons and self.daemon:
            self.capture_daemon(reasons, "after-" + label)

    def after_case(self, record):
        """Between cases: the capture the watcher asked for, and the
        daemon's at the first failing case. Returns the seconds they took."""
        if not self.daemon:
            return 0.0
        before = self.diagnostics.seconds
        reasons = self.diagnostics.take_pending()
        if record.get("run") and not record.get("passed") and not self.failure_noted:
            self.failure_noted = True
            reasons.append("first failing case " + record["name"])
        if reasons:
            capture = self.capture_daemon(reasons, "after-" + record["name"])
            if capture:
                record.setdefault("diagnostics", []).append(capture)
        return self.diagnostics.seconds - before

    def stuck(self, reason, proc, label):
        """A lifecycle wait timed out with HAProxy running: HAProxy, then the
        watched daemon, are captured before HAProxy is killed."""
        captures = [self.diagnostics.capture("haproxy", proc.pid, [reason], label)]
        if self.daemon:
            reasons = self.diagnostics.take_pending()
            if not self.failure_noted:
                self.failure_noted = True
                reasons.append(reason)
            if reasons:
                captures.append(self.capture_daemon(reasons, label))
        return [capture for capture in captures if capture]

    # -- upstream ----------------------------------------------------------

    def start_upstream(self, record):
        argv = [*self.upstream_prefix, self.python, "-B", str(PEER_SCRIPT), "upstream", "--control", str(self.control),
                "--address", self.peer_address, "--haproxy-address", self.haproxy_address,
                "--ports", json.dumps(self.ports)]
        self.upstream, log = self.cmd.start(argv, "upstream", env=self.peer_env)
        record.update(argv=argv, log=str(log))
        end = time.monotonic() + runtime_peer.UPSTREAM_START_SECONDS
        while True:
            require(self.upstream.poll() is None, f"the upstream exited ({self.upstream.returncode}): {tail(log)}")
            try:
                runtime_peer.control(self.control, dict(op="ping"), min(1, max(0.05, end - time.monotonic())))
                return True
            except OSError:
                require(time.monotonic() < end, "the upstream did not answer on its control socket")
                time.sleep(0.05)

    def upstream_stats(self):
        return runtime_peer.control(self.control, dict(op="stats"), runtime_peer.CONTROL_SECONDS)

    def stop_upstream(self, record):
        stats = runtime_peer.control(self.control, dict(op="stop"), runtime_peer.CONTROL_SECONDS)
        record.update(accepted=stats["accepted"], unexpected=stats["unexpected"])
        code = self.cmd.wait(self.upstream, runtime_peer.UPSTREAM_EXIT_SECONDS)
        require(code == 0, f"the upstream exited with status {code}")

    # -- HAProxy -----------------------------------------------------------

    def write_config(self, name, owners):
        path = self.out / name
        path.write_text(runtime_peer.haproxy_config(owners, self.haproxy_address, self.peer_address, self.ports,
                                                    log=self.receiver.target if self.receiver else None))
        return path

    def argv(self, config):
        return ([*self.haproxy_prefix, self.binary, "-f", str(config)] +
                (["--", *self.extra] if self.extra else []))

    def coordinated(self, name):
        experiment = f"haproxy-{name}-{uuid.uuid4().hex[:16]}"
        manager = ExperimentManager(experiment, 1)
        self.managers.append(manager)
        env = {k: v for k, v in self.haproxy_env.items() if not k.startswith("EVALSYNC_")}
        env.update(EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID=CLIENT_ID)
        return manager, env

    def launch(self, record, name, config):
        """Starts HAProxy under evalsync. Traffic may start only once it
        reported readiness and measurement, that is once every owner
        listens."""
        manager, env = self.coordinated(name)
        argv = self.argv(config)
        started = time.monotonic()
        proc, log = self.cmd.start(argv, name, env=env)
        state = dict(name=name, proc=proc, log=log, manager=manager)
        record.update(argv=argv, config_sha256=sha(config), log=str(log), executable_sha256=sha(self.binary))
        end = started + runtime_peer.READY_SECONDS
        while not manager.all_workers_entered_measurement():
            if proc.poll() is not None:
                raise Failure(f"HAProxy exited with status {proc.returncode} before readiness: {tail(log)}")
            if time.monotonic() >= end:
                reason = f"no evalsync readiness within {runtime_peer.READY_SECONDS} s"
                captures = self.stuck(reason, proc, name + "-ready") if proc.poll() is None else None
                if captures:
                    record["diagnostics"] = captures
                kill(self.cmd, proc)
                raise Failure(f"{reason}: {tail(log)}")
            manager.wait_for_all_measuring(timeout=min(0.2, max(0.01, end - time.monotonic())))
        require(proc.poll() is None, f"HAProxy exited right after readiness: {tail(log)}")
        record["ready_after"] = round(time.monotonic() - started, 3)
        record["evalsync"] = dict(ready=True, measuring=True)
        tasks = len(os.listdir(f"/proc/{proc.pid}/task"))
        record["threads"] = tasks
        require(tasks >= self.owners + 1, f"{tasks} threads for {self.owners} owners and the controller")
        frontends = sorted(self.ports["frontend"].values())
        if self.backend == "linux":
            # Reported ready: every owner already listens on every frontend.
            listeners = kernel_listeners(proc.pid, self.haproxy_address, frontends)
            record["kernel_listeners"] = listeners
            require(len(listeners) == len(frontends) * self.owners,
                    f"{len(listeners)} kernel listeners when ready instead of {len(frontends) * self.owners}")
        if self.network:
            record["network"] = self.network(proc.pid)
        return state

    def stop(self, record, state, sig):
        proc, manager = state["proc"], state["manager"]
        try:
            require(proc.poll() is None, f"HAProxy had already exited with status {proc.returncode}: "
                    f"{tail(state['log'])}")
            signal_exact(owner_of(self.cmd, proc), sig)
            started = time.monotonic()
            try:
                # also fails if any process of HAProxy's session remains
                code = self.cmd.wait(proc, runtime_peer.STOP_SECONDS)
            except Failure:
                captures = None
                if proc.poll() is None:
                    # before the kill below
                    captures = self.stuck(f"no exit within {runtime_peer.STOP_SECONDS} s of {sig.name}", proc,
                                          state["name"] + "-stop")
                if captures:
                    record["diagnostics"] = captures
                raise
            record.update(signal=sig.name, exit_status=code, seconds_to_exit=round(time.monotonic() - started, 3))
            require(code == 0, f"exit status {code} after {sig.name}: {tail(state['log'])}")
        finally:
            if proc.poll() is None:
                kill(self.cmd, proc)
        manager.wait_for_end_of_all_workers(timeout=runtime_peer.EVALSYNC_END_SECONDS)
        require(manager.connected_workers.get(CLIENT_ID) == ServiceState.DONE, "evalsync DONE missing")
        require(CLIENT_ID in manager.measurement_done_workers, "evalsync end of measurement missing")
        record["evalsync"] = dict(measurement_ended=True, done=True)

    def release(self, record, state):
        proc = state["proc"]
        require(proc.poll() is not None and not session_members(owner_of(self.cmd, proc)),
                "HAProxy processes remain")
        record["processes_released"] = True
        if self.backend == "linux":
            for port in sorted(self.ports["frontend"].values()):
                with socket.socket() as released:
                    released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    released.bind((self.haproxy_address, port))
                    released.listen()
            record["kernel_ports_released"] = True
        else:
            # The engine's own sockets cannot be seen from Linux: the restart
            # on the same engine and ports shows them released.
            record["engine_release"] = "checked by the restart"

    def kthread_signals(self, record, state):
        """Caladan's preemption signals reach its kernel threads in HAProxy,
        which carried every case (caladan_kthreads)."""
        proc = state["proc"]
        require(proc.poll() is None, f"HAProxy had already exited with status {proc.returncode}: "
                f"{tail(state['log'])}")
        evidence, problems = caladan_kthreads(proc.pid, self.owners)
        record.update(evidence)
        require(not problems, "; ".join(problems))

    def reject_owners(self, record):
        """A single-owner engine must refuse 'nbthread 2' explicitly, before
        any owner starts: never ready, nothing reaches the upstream. Run
        before HAProxy's first launch."""
        tag, rule = self.reject_rule
        config = self.write_config("haproxy-2-owners.cfg", 2)
        before = self.upstream_stats()["accepted"]
        manager, env = self.coordinated("unsupported-owners")
        argv = self.argv(config)
        started = time.monotonic()
        proc, log = self.cmd.start(argv, "unsupported-owners", env=env)
        try:
            code = self.cmd.wait(proc, runtime_peer.REJECT_SECONDS)
        finally:
            if proc.poll() is None:
                kill(self.cmd, proc)
        text = log.read_text(errors="replace")
        line = next((entry for entry in text.splitlines() if tag in entry), "")
        record.update(workers=2, argv=argv, config_sha256=sha(config), log=str(log), returncode=code,
                      seconds=round(time.monotonic() - started, 3), rejection=line)
        require(code != 0, f"nbthread 2 started and exited with status 0: {text[-2000:]}")
        require(rule in line, f"nbthread 2 not rejected by the owner rule ({rule}): {text[-2000:]}")
        require(not re.search(r"thread \d+:|Starting \[", text[:text.index(line)]),
                "an owner started before the rejection")
        time.sleep(0.5)
        require(CLIENT_ID not in manager.connected_workers, "the rejected configuration reported to evalsync")
        after = self.upstream_stats()["accepted"]
        require(after == before, f"connections reached the upstream: {before} before, {after} after")
        record["upstream_accepted_unchanged"] = True

    # -- traffic -----------------------------------------------------------

    def data_path(self, record, cases):
        """The peer VF counters moved in both directions during the cases
        (the sum of their own deltas)."""
        deltas = [case["vf_counter_delta"] for case in cases if case.get("vf_counter_delta")]
        record["cases_counted"] = len(deltas)
        record["vf_counter_delta"] = total = {key: sum(delta.get(key, 0) for delta in deltas) for key in VF_KEYS}
        for direction in ("rx", "tx"):
            require(total[direction + "_packets"] > 0, "no data VF " + direction + " packet delta")

    def traffic_phase(self, record, state, cases):
        results = self.traffic(state, cases)
        record.update(cases_run=sum(bool(c["run"]) for c in results),
                      cases_passed=sum(bool(c["passed"]) for c in results))
        return results

    def traffic(self, state, cases):
        """Runs every case within runtime_peer.TRAFFIC_SECONDS. A case starts
        only with its worst overrun (CASE_TAIL) left beyond its slot, and gets
        its own deadline unless less is left; the budget holds every slot, so
        a case stalled to its deadline never shortens a later one."""
        results = []
        end = time.monotonic() + runtime_peer.TRAFFIC_SECONDS
        reason = None
        for case in cases:
            proc = state["proc"]
            if reason is None and proc.poll() is not None:
                reason = f"HAProxy exited with status {proc.returncode} during an earlier case: {tail(state['log'], 600)}"
            left = end - time.monotonic() - runtime_peer.case_bound(0)
            seconds = min(case["seconds"], math.floor(left * 10) / 10)
            if reason is None and seconds < runtime_peer.MIN_CASE_SECONDS:
                reason = f"the traffic budget of {runtime_peer.TRAFFIC_SECONDS} s is exhausted"
            if reason is not None:
                results.append(not_run(case, reason))
                print(f"FAIL {self.label} {case['name']}: {results[-1]['error']}", flush=True)
                continue
            results.append(self.run_case(state, case, seconds))
            # captures between cases take no case's time
            end += self.after_case(results[-1])
        return results

    def run_case(self, state, case, seconds, budget=None):
        """One case's client against HAProxy. At most
        runtime_peer.case_bound(<seconds>); with a <budget>, beyond it fails."""
        name = case["name"]
        output = self.out / "cases" / f"{name}.json"
        record = dict(name=name, mode=case["mode"], seconds=seconds, planned_seconds=case["seconds"], passed=False,
                      run=True)
        session_log = self.mark(name)
        if session_log:
            record["haproxy_log"] = session_log
        started = time.monotonic()
        before = None
        try:
            if self.counters:
                before = self.counters()
            argv = [*self.client_prefix, self.python, "-B", str(PEER_SCRIPT), "client", "--case", name,
                    "--case-id", name, "--control", str(self.control), "--address", self.peer_address,
                    "--haproxy-address", self.haproxy_address, "--ports", json.dumps(self.ports),
                    "--owners", str(self.owners), "--seconds", str(seconds), "--output", str(output)]
            proc, log = self.cmd.start(argv, "client-" + name, env=self.peer_env)
            record["log"] = str(log)
            try:
                code = self.cmd.wait(proc, seconds + runtime_peer.CLIENT_GRACE)
            except Failure:
                if proc.poll() is None:
                    kill(self.cmd, proc)
                    raise Failure(f"the client outlived its {seconds} s deadline")
                raise
            require(output.is_file(), f"the client exited with status {code} without a result: {tail(log)}")
            client = json.loads(output.read_text())
            record.update({key: client.get(key) for key in ("details", "duration", "client_bytes", "upstream_bytes")})
            records = client.get("upstream_records", [])
            record["upstream_connections"] = len({r.get("conn") for r in records})
            record["upstream_peers"] = sorted({r.get("peer") for r in records if r.get("peer")})
            record["result"] = str(output)
            require(client.get("passed") and code == 0, client.get("error") or f"client exit status {code}")
            record["passed"] = True
        except Exception as error:
            record["error"] = describe(error) if not isinstance(error, (Failure, AssertionError)) else str(error)
        finally:
            record["wall_seconds"] = round(time.monotonic() - started, 3)
            if before is not None:
                try:
                    record["vf_counter_delta"] = vf_delta(before, self.counters())
                except Exception as error:
                    record.update(passed=False, error=record.get("error") or "VF counters: " + describe(error))
            record["haproxy_running"] = state["proc"].poll() is None
            if not record["haproxy_running"] and record["passed"]:
                record.update(passed=False, error=f"HAProxy exited with status {state['proc'].returncode}")
            if budget is not None:
                record["budget"] = budget
                total = round(time.monotonic() - started, 3)
                if total > budget:
                    overrun = f"took {total} s, beyond its {budget} s budget"
                    message = f"{record['error']}; {overrun}" if record.get("error") else overrun
                    record.update(passed=False, error=message)
            print(f"{'PASS' if record['passed'] else 'FAIL'} {self.label} {name} ({record['wall_seconds']} s)"
                  f"{'' if record['passed'] else ': ' + str(record.get('error'))[:500]}", flush=True)
        return record


class HaproxyGuest(mlx5_guest.Guest):
    """Knot's guest provisioning and restoration, with HAProxy's workload in
    place of Knot's."""

    def __init__(self, manifest):
        super().__init__(manifest)
        self.peer = "haproxy-peer-" + manifest["uuid"].replace("-", "")[:12]
        self.rejects = self.backend in SINGLE_OWNER
        self.watched = self.backend in WATCHED
        self.native_tls = self.backend in NATIVE_TLS
        self.budget = runtime_peer.guest_budget(reject=self.rejects, daemon=self.watched, native_tls=self.native_tls)
        require(manifest["guest_seconds"] == self.budget["total"], "guest time budget mismatch")
        self.work_seconds = runtime_peer.work_seconds(reject=self.rejects, daemon=self.watched,
                                                      native_tls=self.native_tls)
        self.work_end = time.monotonic() + self.work_seconds
        self.cmd.deadline = self.work_end
        self.workload = None
        self.daemon = None

    def query(self, argv):
        """A read-only guest query, bounded by runtime_peer.QUERY_SECONDS.
        Knot's call() would first run its identity guard again, whose probe
        alone may take 5 s; it already ran before every provisioning step."""
        return self.cmd.output(argv, "query", runtime_peer.QUERY_SECONDS)[1]

    def counters(self):
        # mlx5_guest.Guest.counters, with a bounded query
        text = self.query(["ip", "netns", "exec", self.peer, "ethtool", "-S", "enp0s4"])
        return {key: int(value) for key, value in re.findall(r"^\s+([\w]+):\s*(\d+)\s*$", text, re.M)
                if "packets" in key or "bytes" in key}

    def data_evidence(self, pid):
        # the VF is in Knot's discovery namespace on mTCP (mlx5_guest.Guest.data_evidence)
        prefix = ["ip", "netns", "exec", self.discovery] if self.backend in DISCOVERY else []
        addresses = json.loads(self.query([*prefix, "ip", "-j", "addr", "show", "dev", "enp0s3"]))
        sockets = mlx5_guest.net_sockets(pid)
        if self.backend == "linux":
            require(sockets, "Linux HAProxy owns no kernel INET socket")
        else:
            require(not any(n.get("addr_info") for n in addresses), "native target VF has a kernel IP")
            require(not sockets, "userspace HAProxy owns Linux INET sockets")
        return dict(addresses=addresses, kernel_inet_descriptors=sockets,
                    tasks=[dict(tid=int(p.name), affinity=sorted(os.sched_getaffinity(int(p.name))))
                           for p in Path(f"/proc/{pid}/task").iterdir()])

    def start_daemon(self, argv, cpu, env, build):
        # Knot's native daemon start and readiness (mlx5_guest.Guest.run):
        # Caladan's iokerneld also on the target CPUs, which it hands out
        cpus = cpu["helper"] + (cpu["target"] if self.backend == "caladan" else [])
        daemon, log = self.cmd.start([*taskset(sorted(set(cpus))), *argv], "daemon", env=env)
        end = min(self.cmd.deadline, time.monotonic() + 60)
        while True:
            require(daemon.poll() is None and time.monotonic() < end, "native daemon readiness failed: " + tail(log))
            text = log.read_text(errors="replace")
            if self.backend == "vpp":
                ready = (self.out / "cli.sock").exists() and Path("/run/vpp/app_ns_sockets/default").exists()
            elif self.backend == "tas":
                info = Path("/dev/shm/tas_info")
                ready = (len(re.findall(r"^fast_thread=\d+$", text, re.M)) == self.workers
                         and info.is_file() and bool(int.from_bytes(info.read_bytes()[:8], "little") & 1))
            elif self.backend == "caladan":
                ready = "running dataplane" in text
            else:
                raise Failure("no native daemon expected for " + self.backend)
            if ready:
                break
            time.sleep(0.1)
        if self.backend == "vpp":
            for command in ("set interface state native0 up", "set interface ip address native0 198.18.0.1/24"):
                reply = self.call([build["backendLibs"] + "/bin/vppctl", "-s", str(self.out / "cli.sock"),
                                   *command.split()])
                require(not re.search("unknown input|not found|error:", reply, re.I), "VPP CLI failed")
            # the half-close timers in force (vpp_startup)
            record = self.result["native"]["vpp_tcp"]
            text = self.query([build["backendLibs"] + "/bin/vppctl", "-s", str(self.out / "cli.sock"),
                               "show", "tcp", "config"])
            record.update(show_tcp_config=text[-4000:], in_force=vpp_tcp_in_force(text))
            require(record["in_force"] == record["configured"], f"VPP's half-close timers in force "
                    f"{record['in_force']} instead of {record['configured']}")
        # taskset executes the daemon: the same process
        self.daemon = dict(pid=daemon.pid, log=log)
        self.result["daemon"] = dict(argv=argv, log=str(log), pid=daemon.pid)

    def worker_tls_phase(self, build, env):
        """Caladan's live worker-TLS probe (worker_tls) within the setup, as
        the lifecycle check 'worker-tls', with a budget of its own, which the
        setup's deadline gives back; beyond it, the check fails. Raises if
        the probe's iokerneld may still run."""
        budget = self.budget["phases"]["worker-tls"]
        record = dict(passed=False)
        self.result.setdefault("lifecycle", {})["worker-tls"] = record
        setup_deadline, started = self.cmd.deadline, time.monotonic()
        self.cmd.deadline = min(self.work_end, started + budget - runtime_peer.STEP_SECONDS)
        try:
            worker_tls(self.cmd, self.out, self.m.get("worker_tls"), build, env, record)
            record["passed"] = True
        except Exception as error:
            record.update(error=describe(error), traceback=traceback.format_exc())
        except BaseException as error:
            record.update(error="interrupted: " + describe(error), interrupted=True)
            raise
        finally:
            record.update(seconds=round(time.monotonic() - started, 3), budget=budget)
            if record["seconds"] > budget:
                overrun = f"took {record['seconds']} s, beyond its {budget} s budget"
                record.update(passed=False, error=f"{record['error']}; {overrun}" if "error" in record else overrun)
            # the setup goes on with the time it had left
            self.cmd.deadline = min(self.work_end, setup_deadline + record["seconds"])
            print(f"{'PASS' if record['passed'] else 'FAIL'} {self.backend} owners={self.workers} worker-tls"
                  f"{'' if record['passed'] else ': ' + str(record.get('error'))}", flush=True)
        require(record.get("daemon_stopped"), "the worker-TLS probe's iokerneld may still run: HAProxy's "
                "cannot start")

    def run(self):
        # The setup phase, bounded by its budget through the command deadline
        # (Knot's provisioning runs every step as a command), besides the
        # worker-TLS probe's own (worker_tls_phase).
        started = time.monotonic()
        self.cmd.deadline = min(self.work_end, started + self.budget["phases"]["setup"] - runtime_peer.STEP_SECONDS)
        try:
            arguments = self.setup()
        finally:
            self.cmd.deadline = self.work_end
            probe = self.result.get("lifecycle", {}).get("worker-tls", {}).get("seconds", 0)
            self.result["setup"] = dict(seconds=round(time.monotonic() - started - probe, 3),
                                        budget=self.budget["phases"]["setup"])
        self.workload = Workload(self.cmd, self.out, **arguments)
        try:
            self.workload.run()
        finally:
            self.workload.close()

    def setup(self):
        """Knot's platform provisioning and native daemon, and before that
        daemon on Caladan the live worker-TLS probe. Returns the Workload's
        arguments."""
        self.platform()
        build = self.m["build"]
        executable = Path(build["executable"])
        require(sha(executable) == build["executable_sha256"], "guest HAProxy ELF hash mismatch")
        info = json.loads((Path(build["output"]) / "share/haproxy/build.json").read_text())
        for key in ("backend", "backendLibs", "custom_dpdk", "version", "release_sha256", "known_deviations"):
            require(info[key] == build[key], "guest installed build identity mismatch: " + key)
        self.result["installed_build"] = info
        env = {k: v for k, v in os.environ.items() if not k.startswith(("EVALSYNC_", "LD_", "GVISOR_", "VCL_"))
               and k not in ("LIBOS", "CONFIG_PATH")}
        # Knot's native configuration: for Seastar, '--smp' is the owner count
        extra_env, extra, daemon = configure(self.backend, self.workers, self.out, build)
        cpu = roles(self.backend, self.workers)
        self.result["cpu_roles"] = dict(cpu, client=CLIENT_CPUS, upstream=UPSTREAM_CPUS)
        self.result["native"] = dict(env=extra_env, args=extra)
        if self.backend == "vpp":
            # VPP's half-close timers, which the slow-response cases outlast
            daemon, self.result["native"]["vpp_tcp"] = vpp_startup(daemon, self.out)
        namespace = self.discovery if self.backend in DISCOVERY else None
        if namespace:
            self.result["native"]["namespace"] = namespace
        if self.native_tls:
            # before HAProxy's own iokerneld: one at a time owns the VF
            self.worker_tls_phase(build, env)
        if daemon:
            self.start_daemon(daemon, cpu, env, build)
        # the debugger of the diagnostic captures, in the staged closure
        debugger = self.m.get("debugger")
        usable = bool(debugger) and Path(debugger).is_file() and os.access(debugger, os.X_OK)
        self.result["debugger"] = dict(path=debugger, usable=usable)
        peer = ["ip", "netns", "exec", self.peer, "taskset", "-c"]
        return dict(python=self.m["test_python"], binary=executable, backend=self.backend,
                    owners=self.workers, haproxy_address=TARGET, peer_address=PEER,
                    haproxy_prefix=haproxy_prefix(cpu["target"], namespace),
                    upstream_prefix=peer + [UPSTREAM_CPUS], client_prefix=peer + [CLIENT_CPUS],
                    haproxy_env={**env, **extra_env}, peer_env=env, extra=extra, counters=self.counters,
                    network=self.data_evidence, reject_rule=(OWNER_TAG, FSTACK_OWNER_RULE) if self.rejects else None,
                    result=self.result, label=f"{self.backend} owners={self.workers}",
                    debugger=[debugger] if usable else None, daemon=self.daemon if self.watched else None,
                    session_log=True, log_namespace=namespace, native_tls=self.native_tls)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    guest = HaproxyGuest(manifest)

    def interrupted(*_):
        raise Interrupted("guest case interrupted/deadline")

    handlers = {sig: signal.getsignal(sig) for sig in CANCELLATION_SIGNALS}
    try:
        for sig in handlers:
            signal.signal(sig, interrupted)
        signal.setitimer(signal.ITIMER_REAL, guest.work_seconds)
        try:
            guest.run()
        except BaseException as error:
            guest.result.update(passed=False, error=describe(error), traceback=traceback.format_exc())
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            finished = False
            try:
                with defer_cancellation():
                    guest.cleanup()
                    finished = True
            except BaseException as error:
                guest.result.update(passed=False, finalization_error=str(error))
                if not finished:
                    guest.result["cleanup"] = dict(passed=False, unconfirmed=True, errors=[str(error)])
            save_evidence(guest.out / "guest-result.json", guest.result)
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    return 0 if guest.result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
