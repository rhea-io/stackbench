"""Bounded commands, process ownership and cancellation with real child processes."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from selftest.support import Failure

from harness import process
from harness.process import Cancelled, Commands, cancellation, defer_cancellation


def alive(pid):
    state = process.identity(pid)
    return state is not None and state["state"] != "Z"


class CommandsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.commands = Commands(self.tmp / "logs", time.monotonic() + 60)
        self.addCleanup(self.commands.cleanup)

    def test_run_logs_and_checks(self):
        code, text = self.commands.run([sys.executable, "-c", "print('hi')"], "hello")
        self.assertEqual((code, text), (0, "hi\n"))
        self.assertTrue((self.tmp / "logs/001-hello.log").exists())
        with self.assertRaisesRegex(Failure, r"failing failed \(3\).*boom"):
            self.commands.run([sys.executable, "-c", "import sys; print('boom'); sys.exit(3)"], "failing")
        self.assertEqual(self.commands.output([sys.executable, "-c", "print(42)"], "answer"), (0, "42\n"))

    def test_timeout_then_cleanup_kills_the_session(self):
        script = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); time.sleep(60)"
        with self.assertRaisesRegex(Failure, "timed out"):
            self.commands.run([sys.executable, "-c", script], "sleeper", 0.5)
        owner = self.commands.owned[0][1]
        members = process.session_members(owner)
        self.assertEqual(len(members), 2)
        self.commands.cleanup()
        self.assertFalse(any(alive(m["pid"]) for m in members))
        self.assertEqual(process.session_members(owner), [])

    def test_leaked_descendants_fail_the_command(self):
        script = "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])"
        with self.assertRaisesRegex(Failure, "left processes behind"):
            self.commands.run([sys.executable, "-c", script], "leaker", 10)

    def test_deadline_refuses_new_commands(self):
        self.commands.deadline = time.monotonic() - 1
        with self.assertRaisesRegex(Failure, "deadline exceeded before late"):
            self.commands.start([sys.executable, "-c", "pass"], "late")
        self.assertEqual(self.commands.owned, [])

    def test_cleanup_without_pidfds(self):
        proc, _ = self.commands.start([sys.executable, "-c", "import time; time.sleep(60)"], "sleeper")
        with mock.patch.object(process.os, "pidfd_open", None, create=True):
            self.commands.cleanup()
        self.assertIsNotNone(proc.returncode)

    def test_a_recycled_session_leader_pid_means_the_session_has_ended(self):
        # A command that finished long ago (the prepare phase cleans up after the whole matrix)
        # whose PID now names an unrelated session leader: nothing is ours, nothing is signalled.
        proc, _ = self.commands.start([sys.executable, "-c", "import time; time.sleep(60)"], "unrelated")
        unrelated = self.commands.owned[0][1]
        finished = dict(unrelated, start=unrelated["start"] - 1)
        self.assertEqual(process.session_members(finished), [])
        done = subprocess.Popen([sys.executable, "-c", "pass"])
        done.wait()
        earlier = Commands(self.tmp / "earlier", time.monotonic() + 60)
        earlier.owned.append((done, finished))
        earlier.cleanup()
        self.assertIsNone(proc.poll())

    def test_signal_exact_refuses_a_recycled_pid(self):
        proc, _ = self.commands.start([sys.executable, "-c", "import time; time.sleep(60)"], "sleeper")
        owner = dict(self.commands.owned[0][1], start=0)
        with self.assertRaisesRegex(Failure, "identity changed"):
            process.signal_exact(owner, signal.SIGKILL)
        with mock.patch.object(process.os, "pidfd_open", None, create=True), \
                self.assertRaisesRegex(Failure, "identity changed"):
            process.signal_exact(owner, signal.SIGKILL)
        self.assertIsNone(proc.poll())


class LaunchTest(unittest.TestCase):
    """A child stays owned and is cleaned up whatever interrupts its start: a cancellation
    signal while its identity is recorded, a failing /proc read, a failing record write
    (benchmarks/knot/tests/mlx5_selftest.py ProcessLaunchTests at fd8ed93c)."""

    SLEEPER = [sys.executable, "-c", "import time; time.sleep(60)"]

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.commands = Commands(self.tmp / "logs", time.monotonic() + 60)

    def cleaned(self):
        proc, _ = self.commands.owned[0]
        self.commands.cleanup()
        self.assertIsNotNone(proc.returncode)
        self.assertFalse(alive(proc.pid))

    def test_a_signal_while_the_identity_is_recorded_is_held_until_the_child_is_owned(self):
        real = process.identity

        def identified(pid):
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertEqual(len(self.commands.owned), 1)
            return real(pid)

        with mock.patch.object(process, "identity", identified), self.assertRaisesRegex(Cancelled, "SIGTERM"):
            with cancellation():
                self.commands.start(self.SLEEPER, "sleeper")
        proc, owner = self.commands.owned[0]
        self.assertEqual(owner["pid"], proc.pid)
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)
        recorded = json.loads((self.tmp / "logs/processes.json").read_text())
        self.assertEqual(recorded[0]["identity"], owner)
        self.cleaned()

    def test_an_identity_read_failure_keeps_the_unreaped_child_for_cleanup(self):
        real, calls = process.identity, []

        def failing(pid):
            calls.append(pid)
            if len(calls) == 1:
                raise OSError("injected /proc failure")
            return real(pid)

        with mock.patch.object(process, "identity", failing):
            with self.assertRaisesRegex(OSError, "injected /proc failure"):
                self.commands.start(self.SLEEPER, "sleeper")
            self.assertIsNone(self.commands.owned[0][1])
            self.assertFalse((self.tmp / "logs/processes.json").exists())
            self.cleaned()

    def test_a_record_write_failure_keeps_the_child_owned(self):
        with mock.patch.object(process, "save", side_effect=OSError("injected record write failure")):
            with self.assertRaisesRegex(OSError, "injected record write failure"):
                self.commands.start(self.SLEEPER, "sleeper")
        self.assertIsNotNone(self.commands.owned[0][1])
        self.cleaned()


class CancellationTest(unittest.TestCase):
    def test_signals_become_cancelled(self):
        with self.assertRaisesRegex(Cancelled, "SIGTERM"):
            with cancellation():
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(5)

    def test_deadline(self):
        started = time.monotonic()
        with self.assertRaisesRegex(Cancelled, "deadline exceeded"):
            with cancellation(0.2):
                time.sleep(5)
        self.assertLess(time.monotonic() - started, 4)

    def test_deferred_until_the_block_ends(self):
        reached = []
        with self.assertRaises(Cancelled):
            with cancellation():
                with defer_cancellation():
                    os.kill(os.getpid(), signal.SIGHUP)
                    time.sleep(0.1)
                    reached.append(True)
        self.assertEqual(reached, [True])


if __name__ == "__main__":
    unittest.main()
