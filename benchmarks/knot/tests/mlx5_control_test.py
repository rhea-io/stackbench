#!/usr/bin/env python3
"""Subprocess cancellation and failure regressions at a fake hardware boundary."""
import copy
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest.mock import MagicMock, patch

import mlx5_common as common
import mlx5_guest as guest_driver
import mlx5_vm as driver


# The host controller, wrapper, signal handlers, process ownership and artifact
# writes are real. Only asset admission and the hardware-owning Case are faked.
CHILD = textwrap.dedent(r'''
    import copy, json, os, signal, sys, time
    from pathlib import Path
    from unittest.mock import patch
    import mlx5_common as common
    import mlx5_vm as driver

    out, mode, failed_worker = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
    p = dict(schema="stackbench-knot-mlx5-v1", pf=driver.PF,
             backends=list(driver.BACKENDS), workers=[1, 2],
             workers_by_backend=copy.deepcopy(driver.WORKERS_BY_BACKEND),
             require_real_hardware=True, allow_skipped_backends=False,
             allow_host_management_changes=False, allow_external_harness_execution=False,
             hardware_lock=str(out / "hardware.lock"), artifacts=str(out))
    Path(p["hardware_lock"]).touch()
    manifest = dict(profile=p, artifact_root=str(out), backends=["linux", "ix"], workers=[1, 2],
                    timeout=90, expires=time.time()+90, source={}, case_seconds=10,
                    boot_seconds=1, churn_seconds=1, builds={"linux": {}, "ix": {}},
                    test_python=sys.executable, roots={"linux": [], "ix": []})
    path = out / "run-manifest.json"
    common.save(path, manifest)
    OriginalCommands = common.Commands
    class MatrixCommands(OriginalCommands):
        def cleanup(self):
            super().cleanup()
            (out / "matrix-restored").touch()
    class FakeCase:
        def __init__(self, m, directory, assets):
            self.m, self.out, self.vm = m, directory, None
            self.cmd = OriginalCommands(directory, time.monotonic()+60)
            self.result = dict(passed=False, backend=m["backend"], workers=m["workers"])
        def execute(self):
            # Evidence must already exist in the matrix before acquisition.
            assert any(c is self.result for c in captured["cases"])
            (self.out / "leased").touch()
            proc, _ = self.cmd.start([sys.executable, "-c", "import time; time.sleep(600)"], "fake-qemu")
            (self.out / "owned-pid").write_text(str(proc.pid))
            (self.out / "started").touch()
            if mode == "hup-execute":
                print("ACQUIRED", flush=True)
                signal.pause()
            self.result["passed"] = True
        def finish(self):
            if mode == "hup-finish":
                print("ACQUIRED", flush=True)
                signal.pause()
            self.cmd.cleanup()
            (self.out / "leased").unlink()
            (self.out / "finish-restored").touch()
            self.result["cleanup"] = dict(passed=True)
            if self.m["workers"] == failed_worker:
                if mode == "finish-error" or mode == "error-artifacts-fail" or mode == "hup-and-finish-error":
                    if mode == "hup-and-finish-error":
                        signal.raise_signal(signal.SIGHUP)
                    raise RuntimeError("original finalization failure")
                if mode == "explicit-cleanup-failure":
                    self.result.update(passed=False, cleanup=dict(passed=False, errors=["uncertain VF release"]))
            driver.save(self.out / "result.json", self.result)
            return self.result
    original_save, original_write = common.save, Path.write_text
    captured = {}
    original_run = driver.run_matrix
    def run(cases, execute, records):
        captured["cases"] = records
        return original_run(cases, execute, records)
    def write(path, text, *args, **kwargs):
        if (mode in ("partial-artifact-write", "error-artifacts-fail")
                and path.name == "result.tmp" and path.parent.name == f"linux-{failed_worker}"):
            original_write(path, text[:13], *args, **kwargs)
            raise OSError("partial artifact write failed")
        return original_write(path, text, *args, **kwargs)
    with patch.object(driver.os, "geteuid", return_value=0), \
         patch.object(driver, "admit_assets", return_value={}), \
         patch.object(driver, "Case", FakeCase), \
         patch.object(driver, "Commands", MatrixCommands), \
         patch.object(driver, "run_matrix", run), \
         patch.object(Path, "write_text", write):
        status = driver.execute_manifest(path)
    print("MEMORY=" + json.dumps(captured["cases"]), flush=True)
    sys.exit(status)
''')


class SubprocessTests(unittest.TestCase):
    def run_boundary(self, mode, worker=1):
        with tempfile.TemporaryDirectory(prefix="knot-control-") as directory:
            out = Path(directory)
            # Use the public wrapper's actual forwarding path, including the
            # signal arriving after its child has acquired an independent session.
            argv = [sys.executable, "-B", "-c", CHILD, str(out), mode, str(worker)]
            launcher = "import sys, mlx5_vm; sys.exit(mlx5_vm.wait_host(sys.argv[1:], 100))"
            env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent) + os.pathsep
                   + os.environ.get("PYTHONPATH", "")}
            proc = subprocess.Popen([sys.executable, "-B", "-c", launcher, *argv],
                                    cwd=Path(__file__).resolve().parent, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            prefix = b""
            try:
                if mode in ("hup-execute", "hup-finish"):
                    deadline = time.monotonic() + 10
                    while b"ACQUIRED\n" not in prefix:
                        remaining = deadline - time.monotonic()
                        self.assertGreater(remaining, 0, prefix.decode())
                        ready, _, _ = select.select([proc.stdout], [], [], remaining)
                        self.assertTrue(ready, prefix.decode())
                        data = os.read(proc.stdout.fileno(), 4096)
                        self.assertTrue(data, prefix.decode())
                        prefix += data
                    proc.send_signal(signal.SIGHUP)
                rest, _ = proc.communicate(timeout=20)
                output = (prefix + rest).decode()
                self.assertNotEqual(proc.returncode, 0, output)
                self.assertTrue((out / "matrix-restored").exists(), output)
                matrix = json.loads((out / "matrix.json").read_text())
                memory = json.loads(next(line.removeprefix("MEMORY=") for line in output.splitlines()
                                         if line.startswith("MEMORY=")))
                self.assertEqual(memory, matrix["cases"])
                self.assertFalse(matrix["passed"], output)
                self.assertTrue(matrix["cleanup"]["hardware_lock_released"])
                self.assertEqual(len(memory), worker)
                self.assertFalse((out / "ix-1").exists(), output)
                if worker == 1:
                    self.assertFalse((out / "linux-2").exists(), output)
                else:
                    self.assertTrue(memory[0]["passed"])
                    self.assertTrue(memory[0]["cleanup"]["passed"])
                for count in range(1, worker + 1):
                    case = out / f"linux-{count}"
                    self.assertTrue((case / "finish-restored").exists(), output)
                    self.assertFalse((case / "leased").exists(), output)
                    self.assertIsNone(common.identity(int((case / "owned-pid").read_text())), output)
                if mode in ("hup-execute", "hup-finish"):
                    self.assertTrue(matrix["cleanup"]["passed"])
                    self.assertFalse(memory[-1]["passed"])
                    self.assertTrue("error" in memory[-1] or "cancellation" in memory[-1])
                else:
                    self.assertFalse(matrix["cleanup"]["passed"])
                    self.assertFalse(memory[-1]["cleanup"]["passed"])
                if mode in ("partial-artifact-write", "error-artifacts-fail"):
                    failed = out / f"linux-{worker}"
                    self.assertEqual((failed / "result.tmp").stat().st_size, 13)
                    self.assertIn("partial artifact write failed", memory[-1]["artifact_errors"][0])
                if mode in ("finish-error", "error-artifacts-fail", "hup-and-finish-error"):
                    self.assertEqual(memory[-1]["finalization_error"], "original finalization failure")
                if mode == "hup-and-finish-error":
                    self.assertIn("deferred cancellation", memory[-1]["finalization_traceback"])
                return matrix
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                # Bound test failures too; these are synthetic child processes.
                for pid_file in out.glob("*/owned-pid"):
                    pid = int(pid_file.read_text())
                    if common.identity(pid):
                        os.kill(pid, signal.SIGKILL)

    def test_hup_after_acquisition_and_during_finish_restores_and_stops(self):
        for mode in ("hup-execute", "hup-finish"):
            with self.subTest(mode=mode):
                self.run_boundary(mode)

    def test_first_and_later_finish_errors_partial_writes_and_cleanup_failure(self):
        for mode in ("finish-error", "partial-artifact-write", "error-artifacts-fail",
                     "explicit-cleanup-failure", "hup-and-finish-error"):
            for worker in (1, 2):
                with self.subTest(mode=mode, worker=worker):
                    self.run_boundary(mode, worker)


class GuestAndWrapperCancellationTests(unittest.TestCase):
    def test_guest_hup_during_run_or_cleanup_restores_handlers_and_retains_failure(self):
        for location in ("run", "cleanup", "cleanup-error"):
            with self.subTest(location=location):
                original = {sig: signal.getsignal(sig) for sig in common.CANCELLATION_SIGNALS}
                guest = MagicMock(out=Path("/fake-guest"), result=dict(passed=True))
                restored = []
                def run():
                    if location == "run":
                        signal.raise_signal(signal.SIGHUP)
                def cleanup():
                    if location == "cleanup":
                        signal.raise_signal(signal.SIGHUP)
                    elif location == "cleanup-error":
                        raise RuntimeError("guest cleanup failed")
                    restored.append(True)
                    guest.result["cleanup"] = dict(passed=True)
                guest.run.side_effect, guest.cleanup.side_effect = run, cleanup
                with patch.object(sys, "argv", ["mlx5_guest.py", "--manifest", "/fake-manifest"]), \
                     patch.object(Path, "read_text", return_value='{"case_seconds": 10}'), \
                     patch.object(guest_driver, "Guest", return_value=guest), \
                     patch.object(guest_driver, "save_evidence"), \
                     patch.object(signal, "setitimer"):
                    self.assertEqual(guest_driver.main(), 1)
                self.assertEqual({sig: signal.getsignal(sig) for sig in original}, original)
                self.assertFalse(guest.result["passed"])
                self.assertEqual(guest.result["cleanup"]["passed"], location != "cleanup-error")
                self.assertEqual(restored, [] if location == "cleanup-error" else [True])

    def test_wrapper_forwards_pending_hup_after_launch_and_restores_handlers(self):
        original = {sig: signal.getsignal(sig) for sig in common.CANCELLATION_SIGNALS}
        proc = MagicMock()
        proc.poll.return_value = None
        proc.wait.return_value = 0
        def launch(*args, **kwargs):
            signal.raise_signal(signal.SIGHUP)
            return proc
        with patch.object(driver.subprocess, "Popen", side_effect=launch):
            self.assertEqual(driver.wait_host(["fake-host"], 10), 1)
        proc.send_signal.assert_called_once_with(signal.SIGHUP)
        self.assertEqual({sig: signal.getsignal(sig) for sig in original}, original)


class NativeRejectionTests(unittest.TestCase):
    def test_negative_launch_reuses_validated_inputs_and_requires_native_diagnostic(self):
        for backend in ("fstack", "demikernel"):
            for code, text, accepted in (
                    (1, "Knot worker lifecycle failed: start/join=-22 network=0\n", True),
                    (1, "invalid configuration\n", False),
                    (1, "Knot worker lifecycle failed: start/join=-95 network=0\n", False),
                    (0, "Knot worker lifecycle failed: start/join=-22 network=0\n", False),
                    (-15, "Knot worker lifecycle failed: start/join=-22 network=0\n", False)):
                with self.subTest(backend=backend, code=code, text=text):
                    guest = guest_driver.Guest.__new__(guest_driver.Guest)
                    guest.backend, guest.result = backend, {}
                    guest.m = dict(build=dict(executable_sha256="current-binary"))
                    guest.cmd = MagicMock()
                    log = MagicMock()
                    log.read_text.return_value = text
                    guest.cmd.start.return_value = ("proc", log)
                    guest.cmd.wait.return_value = code
                    argv = ["taskset", "-c", "0", "/current-binary", "--config", "/validated-config",
                            "--workers", "1", "--port", "5353", "--", "--native-conf=/validated-backend"]
                    env = {"CONFIG_PATH": "/validated-backend"}
                    with patch.object(guest_driver, "sha", return_value="validated-config-hash"):
                        if accepted:
                            guest.reject_unsupported_owners(argv, env)
                            self.assertTrue(guest.result["unsupported_owner_check"]["passed"])
                        else:
                            with self.assertRaisesRegex(common.Failure, "native group-count EINVAL"):
                                guest.reject_unsupported_owners(argv, env)
                            self.assertFalse(guest.result["unsupported_owner_check"]["passed"])
                    expected = argv.copy()
                    expected[expected.index("--workers") + 1] = "2"
                    guest.cmd.start.assert_called_once_with(expected, "unsupported-owners", env=env)
                    guest.cmd.wait.assert_called_once_with("proc", 30)
                    self.assertEqual(argv[argv.index("--workers") + 1], "1")

    def test_unsupported_cli_fails_before_hardware_or_artifact_writes(self):
        p = dict(schema="stackbench-knot-mlx5-v1", pf=driver.PF.copy(), backends=list(driver.BACKENDS),
                 workers=[1, 2], workers_by_backend=copy.deepcopy(driver.WORKERS_BY_BACKEND),
                 require_real_hardware=True, allow_skipped_backends=False,
                 allow_host_management_changes=False, allow_external_harness_execution=False)
        for backend in ("fstack", "demikernel"):
            with self.subTest(backend=backend), \
                 patch.object(sys, "argv", ["mlx5_vm.py", "--profile", "/fake-profile", "--backend", backend,
                                            "--workers", "2", "--require-hardware"]), \
                 patch.object(Path, "read_text", return_value=json.dumps(p)), \
                 patch.object(Path, "mkdir") as mkdir, \
                 patch.object(driver.subprocess, "run") as external, \
                 patch.object(driver, "build") as build:
                with self.assertRaisesRegex(common.Failure, "unsupported owner count selection"):
                    driver.main()
                mkdir.assert_not_called()
                external.assert_not_called()
                build.assert_not_called()


if __name__ == "__main__":
    unittest.main()
