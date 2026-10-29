"""Bounded commands and ownership checks shared by the Knot VM test processes."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import traceback

CANCELLATION_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM)


class Failure(RuntimeError):
    pass


class CleanupFailure(Failure):
    pass


def require(value, message):
    if not value:
        raise Failure(message)


def sha(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def save(path, value):
    path = Path(path)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def save_evidence(path, record):
    try:
        save(path, record)
    except Exception as error:
        record["passed"] = False
        record.setdefault("artifact_errors", []).append(f"{path}: {error}")
        return False
    return True


def identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        return {"pid": pid, "start": int(fields[19]), "session": int(fields[3]), "state": fields[0]}
    except (FileNotFoundError, ProcessLookupError):
        return None


def same_process(expected, current):
    return current is not None and all(current[k] == expected[k] for k in ("pid", "start", "session"))


def signal_exact(owner, sig):
    # A pidfd prevents the check/signal race from targeting a recycled PID.
    try:
        descriptor = os.pidfd_open(owner["pid"])
    except ProcessLookupError:
        return
    try:
        require(same_process(owner, identity(owner["pid"])), "process identity changed; refusing signal")
        signal.pidfd_send_signal(descriptor, sig)
    finally:
        os.close(descriptor)


def session_members(owner):
    leader = identity(owner["session"])
    require(leader is None or same_process(owner, leader), "session leader identity changed; refusing takeover")
    result = []
    for path in Path("/proc").iterdir():
        if path.name.isdecimal():
            current = identity(int(path.name))
            if current and current["session"] == owner["session"] and current["state"] != "Z":
                require(current["start"] >= owner["start"], "session identity reused")
                result.append(current)
    return result


@contextmanager
def defer_cancellation():
    # Defer Python's handled cancellation until ownership is recorded. Blocking
    # signals across Popen would leave the executed child with a blocked mask.
    signals = CANCELLATION_SIGNALS
    pending = []
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, signals)
    handlers = {sig: signal.getsignal(sig) for sig in signals if callable(signal.getsignal(sig))}
    try:
        for sig in handlers:
            signal.signal(sig, lambda number, frame: pending.append((number, frame)))
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    exception = None
    try:
        yield
    except BaseException as error:
        exception = error
        raise
    finally:
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, signals)
        try:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        if pending:
            if exception is not None:
                exception.add_note("deferred cancellation signals: " + str([number for number, _ in pending]))
            else:
                number, frame = pending[0]
                handlers[number](number, frame)


class Commands:
    """All external commands cross this boundary; tests can supply a fake boundary."""
    def __init__(self, directory, deadline):
        self.directory = Path(directory)
        self.deadline = deadline
        self.owned = []
        self.counter = 0

    def start(self, argv, name, *, env=None, stdin=None, stdout=None):
        require(time.monotonic() < self.deadline, "command deadline exceeded")
        self.counter += 1
        log_path = self.directory / f"{self.counter:03d}-{name}.log"
        with defer_cancellation():
            with log_path.open("xb") as log:
                proc = subprocess.Popen(argv, stdin=stdin if stdin is not None else subprocess.DEVNULL,
                                        stdout=stdout if stdout is not None else log, stderr=log,
                                        env=env, start_new_session=True)
                # Keep the unreaped child even if closing the log, reading /proc
                # or saving the record fails. Its PID cannot be recycled.
                index = len(self.owned)
                self.owned.append((proc, None))
            owner = identity(proc.pid)
            require(owner is not None, "command identity missing")
            self.owned[index] = (proc, owner)
            save(self.directory / "processes.json", [{"argv": p.args, "identity": o} for p, o in self.owned])
        return proc, log_path

    def wait(self, proc, seconds):
        end = min(self.deadline, time.monotonic() + seconds)
        while proc.poll() is None:
            require(time.monotonic() < end, f"command timed out: {proc.args}")
            time.sleep(0.05)
        owner = next(o for p, o in self.owned if p is proc)
        require(not session_members(owner), "command leaked descendants")
        return proc.returncode

    def run(self, argv, name="command", seconds=30, *, check=True, stdin=None, stdout=None):
        proc, log = self.start(argv, name, stdin=stdin, stdout=stdout)
        code = self.wait(proc, seconds)
        text = log.read_text(errors="replace") if stdout is None else ""
        require(not check or code == 0, f"command failed ({code}): {argv}: {text[-4000:]}")
        return code, text

    def output(self, argv, name="query", seconds=30, *, check=True):
        self.counter += 1
        path = self.directory / f"{self.counter:03d}-{name}.stdout"
        with path.open("xb") as destination:
            code, _ = self.run(argv, name, seconds, check=check, stdout=destination)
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
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    for member in session_members(owner):
                        signal_exact(member, sig)
                    end = time.monotonic() + (3 if sig == signal.SIGTERM else 2)
                    while session_members(owner) and time.monotonic() < end:
                        proc.poll()
                        time.sleep(0.05)
                require(not session_members(owner), "owned process remains")
                proc.wait(timeout=2)
            except Exception as error:
                errors.append(str(error))
        if errors:
            raise CleanupFailure("; ".join(errors))


def verify_vm(manifest, observed):
    for field in ("uuid", "boot_id"):
        require(observed[field].lower() == manifest[field].lower(), f"wrong VM {field}")
    require(observed["virtualization"] in ("kvm", "qemu"), "not a QEMU guest")
    require(observed["uid"] == 0, "guest root required")


def run_matrix(cases, execute, records=None):
    if records is None:
        records = []
    for backend, workers in cases:
        # Retain evidence before construction, artifact writes or acquisition.
        record = dict(backend=backend, workers=workers, passed=False, stage="admission",
                      cleanup=dict(passed=False, unconfirmed=True))
        records.append(record)
        try:
            execute((backend, workers), record)
        except BaseException as error:
            record.update(passed=False, case_error=str(error), traceback=traceback.format_exc(),
                          cleanup=dict(passed=False, unconfirmed=True, errors=[str(error)]))
        # Never acquire another lease after failure or uncertain restoration.
        if not record.get("passed") or not record.get("cleanup", {}).get("passed"):
            break
    return records
