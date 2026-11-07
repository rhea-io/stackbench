"""Bounded commands, process ownership and cancellation with real child processes."""
import os
from pathlib import Path
import shutil
import signal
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

    def test_signal_exact_refuses_a_recycled_pid(self):
        proc, _ = self.commands.start([sys.executable, "-c", "import time; time.sleep(60)"], "sleeper")
        owner = dict(self.commands.owned[0][1], start=0)
        with self.assertRaisesRegex(Failure, "identity changed"):
            process.signal_exact(owner, signal.SIGKILL)
        with mock.patch.object(process.os, "pidfd_open", None, create=True), \
                self.assertRaisesRegex(Failure, "identity changed"):
            process.signal_exact(owner, signal.SIGKILL)
        self.assertIsNone(proc.poll())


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
