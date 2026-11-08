"""Bounded external commands, process ownership and cancellation.

Every external command crosses Commands: it runs in its own session, its output
goes to a numbered log, it is bounded by the command's and the owner's deadline,
and cleanup() kills every session it started (exact processes only, via pidfds).
Tests substitute a fake with the same methods.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import subprocess
import time

CANCELLATION_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM)


class Failure(RuntimeError):
    pass


class CleanupFailure(Failure):
    pass


class Cancelled(BaseException):
    """A cancellation signal or the overall deadline; never caught as an ordinary failure."""


def require(value, message):
    if not value:
        raise Failure(message)


def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        return {"pid": pid, "start": int(fields[19]), "session": int(fields[3]), "state": fields[0]}
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return None


def same_process(expected, current):
    return current is not None and all(current[k] == expected[k] for k in ("pid", "start", "session"))


def signal_exact(owner, sig):
    # A pidfd closes the race between the identity check and a recycled PID.
    # Some Python builds lack pidfds; then the identity check right before kill() has to do.
    if getattr(os, "pidfd_open", None) is None or getattr(signal, "pidfd_send_signal", None) is None:
        current = identity(owner["pid"])
        if current is None:
            return
        require(same_process(owner, current), "process identity changed; refusing to signal")
        try:
            os.kill(owner["pid"], sig)
        except ProcessLookupError:
            pass
        return
    try:
        descriptor = os.pidfd_open(owner["pid"])
    except ProcessLookupError:
        return
    try:
        require(same_process(owner, identity(owner["pid"])), "process identity changed; refusing to signal")
        signal.pidfd_send_signal(descriptor, sig)
    except ProcessLookupError:
        pass
    finally:
        os.close(descriptor)


def session_members(owner):
    leader = identity(owner["session"])
    # Linux keeps a PID number reserved while any task uses it as a PID, group or session id,
    # so a leader PID that names another process means the session has ended.
    if leader is not None and not same_process(owner, leader):
        return []
    members = []
    for path in Path("/proc").iterdir():
        if path.name.isdecimal():
            current = identity(int(path.name))
            if current and current["session"] == owner["session"] and current["state"] != "Z":
                require(current["start"] >= owner["start"], "session id reused")
                members.append(current)
    return members


@contextmanager
def defer_cancellation():
    """Hold cancellation signals (delivered afterwards) while ownership is recorded or cleanup runs."""
    pending = []
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
    handlers = {sig: signal.getsignal(sig) for sig in CANCELLATION_SIGNALS if callable(signal.getsignal(sig))}
    try:
        for sig in handlers:
            signal.signal(sig, lambda number, frame: pending.append((number, frame)))
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    failed = None
    try:
        yield
    except BaseException as error:
        failed = error
        raise
    finally:
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
        try:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        if pending:
            if failed is not None:
                failed.add_note("deferred cancellation signals: " + str([number for number, _ in pending]))
            else:
                number, frame = pending[0]
                handlers[number](number, frame)


@contextmanager
def cancellation(seconds=None):
    """Turn cancellation signals and, if given, an overall deadline into Cancelled."""
    def cancel(number, _):
        raise Cancelled("deadline exceeded" if number == signal.SIGALRM else f"cancelled by {signal.Signals(number).name}")
    handlers = {sig: signal.getsignal(sig) for sig in CANCELLATION_SIGNALS}
    try:
        for sig in handlers:
            signal.signal(sig, cancel)
        if seconds is not None:
            signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


class Commands:
    def __init__(self, directory, deadline):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.deadline = deadline
        self.owned = []
        self.counter = 0

    def log_path(self, name, suffix):
        self.counter += 1
        return self.directory / f"{self.counter:03d}-{name}.{suffix}"

    def start(self, argv, name, *, env=None, stdin=None, stdout=None, cwd=None):
        require(time.monotonic() < self.deadline, f"deadline exceeded before {name}")
        log_path = self.log_path(name, "log")
        with defer_cancellation():
            with log_path.open("xb") as log:
                proc = subprocess.Popen(argv, stdin=stdin if stdin is not None else subprocess.DEVNULL,
                                        stdout=stdout if stdout is not None else log, stderr=log,
                                        env=env, cwd=cwd, start_new_session=True)
                # Keep the unreaped child even if reading /proc fails: its PID cannot be recycled.
                index = len(self.owned)
                self.owned.append((proc, None))
            owner = identity(proc.pid)
            require(owner is not None, f"{name}: process identity missing")
            self.owned[index] = (proc, owner)
            save(self.directory / "processes.json", [{"argv": [str(a) for a in p.args], "identity": o}
                                                     for p, o in self.owned])
        return proc, log_path

    def wait(self, proc, seconds):
        end = min(self.deadline, time.monotonic() + seconds)
        while proc.poll() is None:
            require(time.monotonic() < end, f"command timed out after {seconds}s: {proc.args}")
            time.sleep(0.05)
        owner = next(o for p, o in self.owned if p is proc)
        require(not session_members(owner), f"command left processes behind: {proc.args}")
        return proc.returncode

    def run(self, argv, name="command", seconds=30, *, check=True, stdin=None, stdout=None, cwd=None):
        proc, log = self.start(argv, name, stdin=stdin, stdout=stdout, cwd=cwd)
        code = self.wait(proc, seconds)
        text = log.read_text(errors="replace")
        require(not check or code == 0, f"{name} failed ({code}): {' '.join(map(str, argv))}\n{text[-4000:]}")
        return code, text

    def output(self, argv, name="query", seconds=30, *, check=True, cwd=None):
        path = self.log_path(name, "stdout")
        with path.open("xb") as destination:
            code, _ = self.run(argv, name, seconds, check=check, stdout=destination, cwd=cwd)
        return code, path.read_text()

    def cleanup(self):
        errors = []
        for index in reversed(range(len(self.owned))):
            proc, owner = self.owned[index]
            try:
                if owner is None:
                    owner = identity(proc.pid)
                    require(owner is not None and owner["session"] == proc.pid, "unregistered child identity missing")
                    self.owned[index] = (proc, owner)
                for sig, grace in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
                    for member in session_members(owner):
                        signal_exact(member, sig)
                    end = time.monotonic() + grace
                    while session_members(owner) and time.monotonic() < end:
                        proc.poll()
                        time.sleep(0.05)
                require(not session_members(owner), f"owned process remains: {proc.args}")
                proc.wait(timeout=2)
            except Exception as error:
                errors.append(str(error))
        if errors:
            raise CleanupFailure("; ".join(errors))
