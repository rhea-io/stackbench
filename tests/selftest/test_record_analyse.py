# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
from contextlib import suppress
import ctypes
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
import time
import unittest

analyse = runpy.run_path(str(Path(__file__).resolve().parents[2] / "launch/record/record.py"))["analyse"]
SECONDS = 5
PR_SET_CHILD_SUBREAPER, PR_GET_CHILD_SUBREAPER = 36, 37

# Block before announcing readiness so an interrupt arriving before sigtimedwait stays pending.
MTD = f'''import signal, sys
assert signal.getsignal(signal.SIGINT) == signal.default_int_handler
interrupt = {{signal.SIGINT}}
signal.pthread_sigmask(signal.SIG_BLOCK, interrupt)
print("ready", flush=True)
if signal.sigtimedwait(interrupt, {2 * SECONDS}) is None:
    sys.exit("no group interrupt")
sys.exit(int(sys.argv[1]))
'''


def prctl(option, value):
    if ctypes.CDLL(None, use_errno=True).prctl(option, value, 0, 0, 0):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def reap(child):
    """Kill any unfinished session and reap the supervisor and any descendants it orphaned."""
    if child.returncode is None:
        with suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGKILL)
        child.wait(timeout=SECONDS)
    end = time.monotonic() + SECONDS
    while time.monotonic() < end:
        try:
            pid, _ = os.waitpid(-child.pid, os.WNOHANG)
        except ChildProcessError:
            return
        if not pid:
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            time.sleep(0.01)
    raise TimeoutError(f"process group {child.pid} did not exit")


class AnalyseTest(unittest.TestCase):
    def setUp(self):
        # On a group kill the supervisor cannot reap the split process. Adopt it for this test only.
        previous = ctypes.c_int()
        prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(previous))
        prctl(PR_SET_CHILD_SUBREAPER, 1)
        self.addCleanup(prctl, PR_SET_CHILD_SUBREAPER, previous.value)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def ready(self, child, log, expected):
        end = time.monotonic() + SECONDS
        while time.monotonic() < end and child.poll() is None:
            if os.pread(log.fileno(), 4096, 0) == expected:
                # The server can print before the supervisor installs SIG_IGN after Popen.
                with open(f"/proc/{child.pid}/status") as status:
                    ignored = int(status.read(4096).split("SigIgn:")[1].split()[0], 16)
                if ignored & (1 << (signal.SIGINT - 1)):
                    return
            time.sleep(0.01)
        self.fail(f"waiting for {expected!r}, status {child.returncode}, output {os.pread(log.fileno(), 4096, 0)!r}")

    def check_analysis(self, server_status, result, interruptions):
        run = self.root / "run"
        run.mkdir()
        raw, taken, split = (self.root / f for f in ("raw/latency.rec", "raw/taken.rec", "split"))
        raw.parent.mkdir()
        table = run / "latency.csv"
        files = [raw, taken] if interruptions else [raw]
        for path in files:
            path.touch()
        args = (["--taken", str(taken)] if interruptions else []) + [str(raw), str(table)]
        split.write_text(f'''#!{sys.executable} -IB
import signal, sys
assert sys.argv[1:] == {args!r}
signal.signal(signal.SIGTERM, signal.SIG_DFL)
print("analysis", flush=True)
if {result} < 0:
    signal.alarm({2 * SECONDS})
    signal.pause()
if {result}: sys.exit({result})
with open(sys.argv[-1], "w") as f: f.write("table")
''')
        split.chmod(0o700)
        server = dict(argv=[sys.executable, "-IBc", MTD, str(server_status)])
        analyse(server, str(split), str(run), str(raw), interruptions)
        # A regular file keeps both output streams readable even if a child never writes a newline or exits.
        with TemporaryFile(dir=self.root) as log:
            child = subprocess.Popen(server["argv"], start_new_session=True, stdin=subprocess.DEVNULL,
                                     stdout=log, stderr=subprocess.STDOUT)
            self.addCleanup(reap, child)
            self.ready(child, log, b"ready\n")
            os.killpg(child.pid, signal.SIGINT)
            expected = b"ready\n" if server_status else b"ready\nanalysis\n"
            if result < 0:
                self.ready(child, log, expected)
                os.killpg(child.pid, signal.SIGTERM)
            self.assertEqual(child.wait(timeout=SECONDS), result, os.pread(log.fileno(), 4096, 0))
            self.assertEqual(os.pread(log.fileno(), 4096, 0), expected)
        # Only a killed analysis leaves its files.
        for path in [raw.parent, *files]:
            self.assertEqual(path.exists(), result < 0, path)
        if result:
            self.assertFalse(table.exists())
        else:
            with table.open() as output:
                self.assertEqual(output.read(6), "table")

    def test_with_interruptions(self):
        self.check_analysis(0, 0, True)

    def test_without_interruptions(self):
        self.check_analysis(0, 0, False)

    def test_split_failure(self):
        self.check_analysis(0, 3, True)

    def test_server_failure_skips_analysis(self):
        self.check_analysis(1, 1, True)

    def test_killed_analysis(self):
        self.check_analysis(0, -signal.SIGTERM, False)

    def test_recreates_missing_scratch_dir(self):
        run = self.root / "run"
        run.mkdir()
        raw, split, table = self.root / "missing/latency.rec", self.root / "split", run / "latency.csv"
        split.write_text(f"#!{sys.executable} -IB\nimport sys\nopen(sys.argv[-1], 'w').write('ok')\n")
        split.chmod(0o700)
        server = dict(argv=[sys.executable, "-IBc",
                            f"from pathlib import Path; Path({str(raw)!r}).write_text('rec')"])
        analyse(server, str(split), str(run), str(raw), False)
        self.assertFalse(raw.parent.exists())
        done = subprocess.run(server["argv"], capture_output=True, text=True, timeout=SECONDS)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(table.read_text(), "ok")
        self.assertFalse(raw.parent.exists())


if __name__ == "__main__":
    unittest.main()
