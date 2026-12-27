"""The privilege split: manifests, the sudo re-execution and signal forwarding."""
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from selftest.support import Failure

from harness import cli, privilege


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.run_dir = self.tmp / "runs/r1"
        self.run_dir.mkdir(parents=True, mode=0o700)
        self.uid = os.getuid()

    def write(self, kind="boot", timeout=60, **body):
        return privilege.write_manifest(self.run_dir, kind, dict(out="/o", **body), timeout, self.uid, os.getgid())

    def test_round_trip(self):
        path = self.write(extra=1)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        manifest = privilege.load_manifest(path, {"boot"}, self.uid)
        self.assertEqual((manifest["kind"], manifest["extra"], manifest["run_dir"]), ("boot", 1, str(self.run_dir)))

    def test_never_overwrites(self):
        self.write()
        with self.assertRaises(FileExistsError):
            self.write()

    def test_refusals(self):
        path = self.write()
        cases = [(dict(kinds={"matrix"}), "unknown manifest kind"),
                 (dict(uid=self.uid + 1), "not owned by the invoking user"),
                 (dict(now=lambda: time.time() + 3600), "expired")]
        for change, message in cases:
            arguments = dict(path=path, kinds={"boot"}, uid=self.uid) | change
            with self.subTest(message), self.assertRaisesRegex(Failure, message):
                privilege.load_manifest(**arguments)

    def test_refuses_manifest_of_another_run_directory(self):
        path = self.write()
        other = self.tmp / "runs/r2"
        other.mkdir(mode=0o700)
        shutil.copy(path, other / privilege.MANIFEST)
        with self.assertRaisesRegex(Failure, "another run directory"):
            privilege.load_manifest(other / privilege.MANIFEST, {"boot"}, self.uid)

    def test_refuses_writable_or_linked_manifest(self):
        path = self.write()
        path.chmod(0o620)
        with self.assertRaisesRegex(Failure, "writable by others"):
            privilege.load_manifest(path, {"boot"}, self.uid)
        path.chmod(0o600)
        link = self.tmp / "link"
        link.symlink_to(self.run_dir)
        with self.assertRaisesRegex(Failure, "canonical"):
            privilege.load_manifest(link / privilege.MANIFEST, {"boot"}, self.uid)
        with self.assertRaisesRegex(Failure, "canonical"):
            privilege.load_manifest(Path("runs/r1") / privilege.MANIFEST, {"boot"}, self.uid)

    def test_matrix_manifests_are_executable(self):
        self.assertIn("matrix", cli.EXECUTORS)

    def test_changed_sources_are_refused(self):
        tree = self.tmp / "tests"
        (tree / "harness").mkdir(parents=True)
        (tree / "selftest").mkdir()
        (tree / "harness/cli.py").write_text("planned = True\n")
        (tree / "selftest/test_x.py").write_text("x = 1\n")
        path = privilege.write_manifest(self.run_dir, "boot", dict(out="/o"), 60, self.uid, os.getgid(), root=tree)
        self.assertEqual(set(privilege.load_manifest(path, {"boot"}, self.uid, root=tree)["sources"]), {"harness/cli.py"})
        (tree / "selftest/test_x.py").write_text("x = 2\n")
        privilege.load_manifest(path, {"boot"}, self.uid, root=tree)
        (tree / "harness/cli.py").write_text("planned = False\n")
        with self.assertRaisesRegex(Failure, "harness sources changed since planning: harness/cli.py"):
            privilege.load_manifest(path, {"boot"}, self.uid, root=tree)
        (tree / "harness/cli.py").write_text("planned = True\n")
        (tree / "harness/extra.py").write_text("")
        with self.assertRaisesRegex(Failure, "changed since planning: harness/extra.py"):
            privilege.load_manifest(path, {"boot"}, self.uid, root=tree)

    def test_the_real_tree_is_covered(self):
        sources = privilege.source_digests()
        for name in ("run.py", "harness/matrix.py", "harness/lease.py", "../launch/stacks/__init__.py", "guest/agent/case.py",
                     "smoke/host.py"):
            self.assertIn(name, sources)
        self.assertFalse([name for name in sources if name.startswith("selftest/")])

    def test_reexec_argv(self):
        argv = privilege.reexec_argv(Path("/repo/tests/run.py"), self.run_dir / privilege.MANIFEST)
        self.assertEqual(argv, ["sudo", "-n", "--", "python3", "-I", "-B", "/repo/tests/run.py",
                                "--execute-manifest", str(self.run_dir / privilege.MANIFEST)])

    def test_invoking_user(self):
        self.assertEqual(privilege.invoking_user({"SUDO_UID": "1000", "SUDO_GID": "100"}), (1000, 100))
        with self.assertRaisesRegex(Failure, "only under sudo"):
            privilege.invoking_user({})

    def test_privileged_phase_requires_root_and_sudo(self):
        path = self.write()
        with mock.patch.object(cli.os, "geteuid", return_value=1000):
            self.assertEqual(cli.main(["--execute-manifest", str(path)]), 1)
        executed = []
        executors = {"boot": lambda manifest, uid, gid: executed.append((manifest["kind"], uid)) or 0}
        environment = {"SUDO_UID": str(self.uid), "SUDO_GID": str(os.getgid())}
        with mock.patch.object(cli.os, "geteuid", return_value=0), mock.patch.dict(cli.EXECUTORS, executors, clear=True), \
                mock.patch.dict(os.environ, environment):
            self.assertEqual(cli.main(["--execute-manifest", str(path)]), 0)
            self.assertEqual(executed, [("boot", self.uid)])
            with mock.patch.dict(cli.EXECUTORS, {"other": None}, clear=True):
                self.assertEqual(cli.main(["--execute-manifest", str(path)]), 1)
        self.assertEqual(len(executed), 1)


class WaitHostTest(unittest.TestCase):
    SLEEPER = [sys.executable, "-c", "import time; time.sleep(60)"]

    def test_passes_the_exit_status(self):
        self.assertEqual(privilege.wait_host([sys.executable, "-c", "raise SystemExit(7)"], 30), 7)

    def test_forwards_cancellation_and_fails(self):
        timer = threading.Timer(0.5, os.kill, (os.getpid(), signal.SIGTERM))
        timer.start()
        self.addCleanup(timer.cancel)
        before, started = signal.getsignal(signal.SIGTERM), time.monotonic()
        self.assertEqual(privilege.wait_host(self.SLEEPER, 30), 1)
        self.assertLess(time.monotonic() - started, 20)
        self.assertIs(signal.getsignal(signal.SIGTERM), before)

    def test_timeout_stops_the_privileged_phase(self):
        procs = []
        def popen(argv, **kwargs):
            procs.append(privilege.subprocess.Popen(argv, **kwargs))
            return procs[-1]
        with self.assertRaises(privilege.subprocess.TimeoutExpired):
            privilege.wait_host(self.SLEEPER, 0.5, popen=popen)
        self.assertEqual(procs[0].returncode, -signal.SIGTERM)


if __name__ == "__main__":
    unittest.main()
