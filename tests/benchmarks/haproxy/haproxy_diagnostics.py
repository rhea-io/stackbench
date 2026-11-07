"""Diagnostics of HAProxy's cases, none of which changes a result (moved from
benchmarks/haproxy/tests/runtime_guest.py): bounded captures of a stuck process
(every thread's /proc state and, with the guest root's debugger, every thread's
backtrace), the TAS daemon's slow-path watcher, and the receiver of HAProxy's
per-session log lines.

Standard library only: imported by guest.py in the guest agent's Python.
"""
import collections
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import threading
import time

# The TAS slow path prints this once a second (slowpath_main,
# stacks/tas/tas/slow/kernel.c), and its thread id as 'slow_thread=<tid>'.
SLOW_PATH_MARK = b"stats: drops="
WATCH_POLL = 0.25
# Commands of one debugger run, in batch mode on an attached process.
GDB_COMMANDS = ("set pagination off", "set confirm off", "set print frame-arguments scalars", "info threads",
                "thread apply all bt full")
SAMPLE_GAP = 0.5            # between the two /proc samples of a capture
LOG_LINES = 200000          # session log lines kept, beyond them only counted


def describe(error):
    return f"{type(error).__name__}: {error}"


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
    takes at most host.py CAPTURE_SECONDS: the debugger is stopped beyond
    <gdb_seconds>, and a process it left stopped is continued. Each kind of
    capture has an allowance (host.py capture_allowance()); their time is
    accounted in <seconds>, which the case's 'diagnostics' allowance holds,
    and no check or case counts it. Only the main thread captures; a watcher
    thread may only note() a reason and take a /proc snapshot, which the next
    checkpoint captures.

    <runner> runs the debugger: start(argv, name) -> (proc, log path),
    wait(proc, seconds) (raises beyond them) and kill(proc, wait)."""

    def __init__(self, runner, out, debugger=None, allowance=None, gdb_seconds=5, signal_wait=1):
        self.runner, self.out = runner, Path(out) / "diagnostics"
        self.debugger = list(debugger) if debugger else None
        self.allowance = dict(allowance or {})
        self.gdb_seconds, self.signal_wait = gdb_seconds, signal_wait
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
        """Every thread's backtrace, by the debugger, within <gdb_seconds>,
        into <record> (its output, in the debugger's log). On an
        interruption, the debugger is left to the case's cleanup."""
        if not self.debugger:
            record["debugger"] = "no debugger: /proc state only"
            return
        argv = [*self.debugger, "-nx", "-batch", "-iex", "set debuginfod enabled off",
                "-iex", "set auto-load safe-path /", *[a for c in GDB_COMMANDS for a in ("-ex", c)], "-p", str(pid)]
        record.update(debugger="not started", debugger_argv=argv)
        proc, log = self.runner.start(argv, "debugger-" + re.sub(r"[^A-Za-z0-9_.-]", "_", name))
        record.update(backtraces=str(log), debugger="did not finish")
        try:
            record["debugger"] = f"exit status {self.runner.wait(proc, self.gdb_seconds)}"
        except Exception as error:
            record["debugger"] = str(error)
        if proc.poll() is None:
            record["debugger"] += f"; stopped after {self.gdb_seconds} s"
            self.runner.kill(proc, self.signal_wait)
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
        self.stall = 4 if stall is None else stall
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
    """HAProxy's per-session log lines (haproxy_peer.haproxy_config(log=)),
    received on the Unix datagram socket <path>, which HAProxy reaches from
    any network namespace and which is no kernel INET socket of HAProxy's (the
    framework checks that a userspace stack's server holds none while
    serving). Each line is saved as it
    arrives, after its arrival time, in <out>/haproxy-log/<label>.log: the
    label is the case or phase running when it arrived (begin()), so a line
    arriving after its case ended belongs to the next label, and the lines
    themselves carry client ports and HTTP request paths. Beyond <limit>
    lines, lines are only counted. Never raises once started."""

    def __init__(self, out, path, limit=LOG_LINES):
        super().__init__(name="haproxy-log-receiver", daemon=True)
        self.out, self.limit, self.path = Path(out) / "haproxy-log", limit, Path(path)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.path.unlink(missing_ok=True)
        self.sock.bind(str(self.path))
        self.target = str(self.path)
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
        self.path.unlink(missing_ok=True)
        with self.lock:
            for handle in self.files.values():
                handle.close()
            return dict(target=self.target, directory=str(self.out), lines=dict(self.counts),
                        dropped=self.dropped, error=self.error)


