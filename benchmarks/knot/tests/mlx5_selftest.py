#!/usr/bin/env python3
"""Supplemental driver admission/cleanup tests; never hardware evidence."""
import copy
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import signal
import stat
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import mlx5_client as client_driver
import mlx5_common as common
import mlx5_guest as guest_driver
import mlx5_vm as driver
from mlx5_common import CleanupFailure, Failure, run_matrix, sha, verify_vm


class FakeCommands:
    """Only simulated external results; no command or hardware mutation runs."""
    def __init__(self, chain=None, users=1):
        self.chain = chain or [{"filename": str(Path(__file__).resolve()), "format": "qcow2"}]
        self.users = users
        self.calls = []

    def output(self, argv, *args, **kwargs):
        self.calls.append(argv)
        if "info" in argv:
            return 0, json.dumps(self.chain)
        return self.users, ""


def profile():
    return dict(schema="stackbench-knot-mlx5-v1", pf=driver.PF.copy(), backends=list(driver.BACKENDS), workers=[1, 2],
                workers_by_backend=copy.deepcopy(driver.WORKERS_BY_BACKEND),
                require_real_hardware=True, allow_skipped_backends=False, allow_host_management_changes=False,
                allow_external_harness_execution=False,
                seed_asset_manifest=dict(path=str(Path(__file__).resolve()), sha256=sha(__file__)))


class DriverTests(unittest.TestCase):
    def catalog(self):
        path = Path(__file__).resolve()
        item = dict(path=str(path), sha256=sha(path), mode=stat.S_IMODE(path.stat().st_mode))
        return dict(bases=[item], seed=item, key={**item, "mode": 0o600}, tools={
            "qemu_img": item, "fuser": item}, firmware=dict(path=str(path.parent), files={}))

    def test_exact_approved_expansion_and_explicit_counts(self):
        cases = driver.policy(profile(), driver.BACKENDS, [1, 2])
        self.assertEqual(cases, [(b, n) for b in driver.BACKENDS
                                 for n in ([1] if b in ("fstack", "demikernel") else [1, 2])])
        plan = driver.matrix_plan(profile(), driver.BACKENDS, [1, 2])
        self.assertEqual(len(cases), 20)
        self.assertEqual(plan["requested_combinations"], 22)
        self.assertEqual(plan["supported_traffic_cases"], 20)
        self.assertEqual(plan["unsupported_requested_count"], 2)
        self.assertEqual(plan["unsupported_requested"], plan["unsupported_count_checks"])
        for backend in ("fstack", "demikernel"):
            with self.assertRaisesRegex(Failure, "unsupported owner count"):
                driver.supported(backend, 2)
            with self.assertRaisesRegex(Failure, "unsupported owner count selection"):
                driver.policy(profile(), [backend], [2])
            driver.supported(backend, 1)

    def test_tampered_missing_empty_or_incomplete_policy_is_rejected(self):
        invalid = [None, {}, {"fstack": [1]}]
        for backend in driver.BACKENDS:
            missing = copy.deepcopy(driver.WORKERS_BY_BACKEND)
            del missing[backend]
            invalid.append(missing)
            for counts in ([], [2], [1, 2, 3], [True, 2], [1] if backend == "linux" else [1, 2, 1]):
                altered = copy.deepcopy(driver.WORKERS_BY_BACKEND)
                altered[backend] = counts
                invalid.append(altered)
        for approved in invalid:
            p = profile()
            if approved is None:
                del p["workers_by_backend"]
            else:
                p["workers_by_backend"] = approved
            with self.subTest(approved=approved), self.assertRaisesRegex(Failure, "exact approved"):
                driver.policy(p, driver.BACKENDS, [1, 2])
        for key in ("allow_external_harness_execution", "allow_skipped_backends", "allow_host_management_changes"):
            p = profile()
            p[key] = True
            with self.assertRaisesRegex(Failure, "admission policy"):
                driver.policy(p, ["linux"], [1])
        for backend in driver.BACKENDS:
            p = profile()
            p["backends"].remove(backend)
            with self.assertRaisesRegex(Failure, "eleven"):
                driver.policy(p, ["linux"], [1])

    def test_default_herder_artifacts_and_metadata_boundary(self):
        p = profile()
        p["repository_host_root"] = str(driver.ROOT)
        common = driver.ROOT / ".git"
        target = common / "herder/runs/20261028-171749-9240/artifacts/mlx5"
        p["artifacts"] = str(target)
        self.assertEqual(driver.artifact_scope(target, p, common, False), driver.ROOT)
        for path in (common / "refs/heads/main", common / "herder/runs/20261028-171749-9240/state"):
            p["artifacts"] = str(path)
            with self.assertRaises(Failure):
                driver.artifact_scope(path, p, common, False)
        with self.assertRaises(Failure):
            driver.artifact_scope(driver.ROOT / "unignored-output", p, common, False)
        with self.assertRaisesRegex(Failure, "durable run directory"):
            driver.artifact_scope(driver.ROOT / ".cache/knot", p, common, True)

    def test_wrong_manifest_hash_before_any_external_command(self):
        p = profile()
        p["seed_asset_manifest"]["sha256"] = "0" * 64
        commands = FakeCommands()
        with self.assertRaisesRegex(Failure, "manifest SHA256"):
            driver.admit_assets(p, commands)
        self.assertEqual(commands.calls, [])

    def test_wrong_asset_hash(self):
        item = self.catalog()["bases"][0]
        item["sha256"] = "0" * 64
        with self.assertRaisesRegex(Failure, "asset SHA256"):
            driver.descriptor(item)

    def test_asset_admission_checks_backing_chain(self):
        # Asset metadata/files are synthetic. The image-tool response crosses
        # exactly the same command boundary used by live admission.
        commands = FakeCommands(chain=[dict(filename="/wrong-base", format="qcow2")])
        with patch.object(Path, "read_text", return_value=json.dumps(self.catalog())), \
             patch.object(driver, "descriptor"), patch.object(Path, "rglob", return_value=[]):
            with self.assertRaisesRegex(Failure, "backing-chain identity"):
                driver.admit_assets(profile(), commands)
        self.assertEqual(len(commands.calls), 1)
        self.assertIn("info", commands.calls[0])

    def test_in_use_base_rejected_before_modules_or_vfs(self):
        commands = FakeCommands(users=0)
        with patch.object(Path, "read_text", return_value=json.dumps(self.catalog())), \
             patch.object(driver, "descriptor"), patch.object(Path, "rglob", return_value=[]):
            with self.assertRaisesRegex(Failure, "base image in use"):
                driver.admit_assets(profile(), commands)
        self.assertEqual(len(commands.calls), 2)

    def test_missing_hardware_cannot_be_skip_or_pass(self):
        lease = driver.Lease(FakeCommands(), {"tools": {"ip": {"path": "/fake/ip"}}})
        with patch.object(Path, "is_char_device", return_value=False):
            with self.assertRaisesRegex(Failure, "missing hardware: /dev/kvm"):
                lease.create()
        self.assertFalse(lease.created)
        self.assertEqual(lease.vfs, [])
        self.assertEqual(lease.cmd.calls, [])

    def test_wrong_vm_identity_before_guest_mutation(self):
        expected = dict(uuid="a", boot_id="b")
        correct = dict(uuid="a", boot_id="b", virtualization="kvm", uid=0)
        verify_vm(expected, correct)
        for key, value in (("uuid", "other"), ("boot_id", "other"), ("virtualization", "none"), ("uid", 1000)):
            observed = copy.copy(correct)
            observed[key] = value
            with self.assertRaises(Failure):
                verify_vm(expected, observed)

    def test_cleanup_failure_stops_matrix_even_after_valid_traffic(self):
        executed = []
        def execute(case, record):
            executed.append(case)
            record.update(passed=True, cleanup=dict(passed=False, errors=["owned VM remains"]))
        records = run_matrix([("linux", 1), ("linux", 2)], execute)
        self.assertEqual(executed, [("linux", 1)])
        self.assertEqual(len(records), 1)

    def test_traffic_failure_stops_matrix(self):
        commands = FakeCommands()
        def execute(case, record):
            commands.output(["fake-case", *map(str, case)])
            record.update(passed=False, cleanup=dict(passed=True))
        self.assertEqual(len(run_matrix([("linux", 1), ("linux", 2)], execute)), 1)
        self.assertEqual(len(commands.calls), 1)

    def test_vf_cleanup_refuses_busy_device(self):
        commands = FakeCommands(users=0)
        lease = driver.Lease(commands, {"tools": {"ip": {"path": "/fake/ip"}, "fuser": {"path": "/fake/fuser"}}})
        lease.created = True
        with patch.object(Path, "resolve", return_value=lease.pf), \
             patch.object(Path, "read_text", return_value="2\n"), \
             patch.object(Path, "write_text") as write:
            with self.assertRaisesRegex(Failure, "VF still in use"):
                lease.cleanup()
        write.assert_not_called()

    def test_process_identity_reuse_never_signals(self):
        from mlx5_common import signal_exact
        owner = dict(pid=1, start=3, session=1)
        with patch("mlx5_common.os.pidfd_open", return_value=7, create=True), patch("mlx5_common.os.close"), \
             patch("mlx5_common.identity", return_value=dict(pid=1, start=4, session=1)), \
             patch("mlx5_common.signal.pidfd_send_signal", create=True) as send:
            with self.assertRaisesRegex(Failure, "identity changed"):
                signal_exact(owner, 15)
        send.assert_not_called()


class HostCancellationTests(unittest.TestCase):
    def namespace_boundary(self, stack, after_add=None, *, preexisting=False, stop_error=False):
        state = dict(namespace=preexisting, overlay=False, running=False, leased=0, events=[])
        commands = MagicMock()
        lease = MagicMock(vfs=[dict(bdf="0000:3b:00.2"), dict(bdf="0000:3b:00.3")])
        lease.create.side_effect = lambda: state.update(leased=2)
        assets = dict(bases=[dict(path="/fake-base")], tools={"ip": dict(path="/fake/ip"),
                      "qemu_img": dict(path="/fake/qemu-img")})
        manifest = dict(uuid="00000000-0000-0000-0000-000000000001", case_seconds=300,
                        backend="linux", workers=1, build={})
        stack.enter_context(patch.object(driver, "Commands", return_value=commands))
        stack.enter_context(patch.object(driver, "Lease", return_value=lease))
        stack.enter_context(patch.object(driver.Case, "snapshot", return_value={}))
        stack.enter_context(patch.object(driver, "descriptor"))
        stack.enter_context(patch.object(driver, "save"))
        runner = driver.Case(manifest, Path("/fake-artifacts/case"), assets)
        ns_path = Path("/run/netns") / runner.namespace
        overlay = runner.out / "overlay.qcow2"
        stack.enter_context(patch.object(Path, "exists", autospec=True,
            side_effect=lambda p: state["namespace"] if p == ns_path else state["overlay"] if p == overlay else False))
        def inode(path):
            self.assertEqual(path, ns_path)
            self.assertTrue(state["namespace"])
            self.assertFalse(state["running"], "stop the creation command before reconciling its namespace")
            state["events"].append("namespace-recorded")
            return SimpleNamespace(st_ino=41)
        stack.enter_context(patch.object(Path, "stat", autospec=True, side_effect=inode))
        stack.enter_context(patch.object(Path, "unlink", side_effect=lambda **_: state.update(overlay=False)))
        def run(argv, *args, **kwargs):
            if argv[0] == "/fake/qemu-img":
                state["overlay"] = True
            elif argv[1:3] == ["netns", "add"]:
                state.update(namespace=True, running=True)
                state["events"].append("namespace-created")
                if after_add:
                    after_add()
                state["running"] = False
            elif argv[1:3] == ["netns", "del"]:
                self.assertEqual(runner.ns_inode, 41)
                self.assertFalse(state["running"])
                state["namespace"] = False
                state["events"].append("namespace-deleted")
            else:
                self.fail("unexpected provisioning after cancellation: " + str(argv))
            return 0, ""
        commands.run.side_effect = run
        commands.output.return_value = (0, "")
        def stop():
            if stop_error:
                raise CleanupFailure("injected owned command remains")
            state["running"] = False
            state["events"].append("commands-stopped")
        commands.cleanup.side_effect = stop
        def release():
            self.assertFalse(state["namespace"])
            self.assertFalse(state["running"])
            state["leased"] = 0
            state["events"].append("vfs-released")
            return dict(passed=True, vfs_removed=True)
        lease.cleanup.side_effect = release
        return runner, state

    def test_signal_after_namespace_creation_records_inode_and_releases_both_vfs(self):
        for sig in common.CANCELLATION_SIGNALS:
            with self.subTest(sig=sig), ExitStack() as stack:
                original = signal.getsignal(sig)
                stack.callback(signal.signal, sig, original)
                def interrupted(*_):
                    raise TimeoutError("injected namespace cancellation")
                signal.signal(sig, interrupted)
                def after_add():
                    self.assertEqual(state["leased"], 2)
                    self.assertIsNone(runner.ns_inode)
                    signal.raise_signal(sig)
                runner, state = self.namespace_boundary(stack, after_add)
                with self.assertRaisesRegex(TimeoutError, "injected namespace cancellation"):
                    runner.boot()
                self.assertEqual(runner.ns_inode, 41)
                self.assertIs(signal.getsignal(sig), interrupted)
                runner.cmd.start.assert_not_called()
                record = runner.finish()
                self.assertTrue(record["cleanup"]["passed"], record)
                self.assertTrue(record["cleanup"]["management_namespace_removed"])
                self.assertTrue(record["cleanup"]["overlay_removed"])
                self.assertEqual(state["leased"], 0)
                runner.lease.cleanup.assert_called_once()

    def test_partial_namespace_creation_reconciled_only_after_owned_command_stops(self):
        def timed_out():
            raise TimeoutError("injected namespace command deadline")
        with ExitStack() as stack:
            runner, state = self.namespace_boundary(stack, timed_out)
            with self.assertRaisesRegex(TimeoutError, "namespace command deadline"):
                runner.boot()
            self.assertIsNone(runner.ns_inode)
            self.assertTrue(state["running"])
            record = runner.finish()
            self.assertTrue(record["cleanup"]["passed"], record)
            self.assertEqual(state["leased"], 0)
            events = state["events"]
            for before, after in zip(["namespace-created", "commands-stopped", "namespace-recorded", "namespace-deleted"],
                                     ["commands-stopped", "namespace-recorded", "namespace-deleted", "vfs-released"]):
                self.assertLess(events.index(before), events.index(after))
            runner.cmd.start.assert_not_called()

    def test_namespace_reconciliation_refuses_preexisting_name_or_live_command(self):
        def timed_out():
            raise TimeoutError("injected namespace command deadline")
        for preexisting in (False, True):
            with self.subTest(preexisting=preexisting), ExitStack() as stack:
                runner, state = self.namespace_boundary(stack, timed_out, preexisting=preexisting,
                                                        stop_error=not preexisting)
                with self.assertRaises((Failure, TimeoutError)):
                    runner.boot()
                record = runner.finish()
                self.assertFalse(record["cleanup"]["passed"])
                self.assertIsNone(runner.ns_inode)
                self.assertTrue(state["namespace"])
                self.assertEqual(state["leased"], 2)
                self.assertEqual(runner.ns_creation_started, not preexisting)
                runner.lease.cleanup.assert_not_called()
                runner.cmd.start.assert_not_called()

    def matrix_boundary(self, stack, sig, location, *, failure_worker=1, save_error=False):
        out = Path("/fake-artifacts/matrix")
        p = profile()
        p["hardware_lock"] = "/fake-hardware-lock"
        p["artifacts"] = str(out.parent)
        manifest = dict(profile=p, artifact_root=str(out.parent), backends=["linux"], workers=[1, 2],
                        timeout=1800, expires=time.time() + 1800, source={}, case_seconds=300,
                        boot_seconds=120, churn_seconds=600, builds={"linux": {}}, test_python="/fake-python",
                        roots={"linux": []})
        commands = MagicMock(deadline=time.monotonic() + 1800)
        lock = MagicMock(closed=False)
        lock.close.side_effect = lambda: setattr(lock, "closed", True)
        stack.enter_context(patch.object(driver.os, "geteuid", return_value=0))
        stack.enter_context(patch.object(Path, "resolve", autospec=True, side_effect=lambda p: p))
        stack.enter_context(patch.object(Path, "read_text", return_value=json.dumps(manifest)))
        stack.enter_context(patch.object(Path, "is_file", return_value=True))
        stack.enter_context(patch.object(Path, "is_symlink", return_value=False))
        stack.enter_context(patch.object(Path, "mkdir"))
        stack.enter_context(patch.object(Path, "open", return_value=lock))
        stack.enter_context(patch.object(driver.fcntl, "flock"))
        stack.enter_context(patch.object(driver.signal, "setitimer"))
        stack.enter_context(patch.object(driver, "admit_assets", return_value={}))
        stack.enter_context(patch.object(driver, "Commands", return_value=commands))
        stack.enter_context(patch("builtins.print"))
        saved, executed, restored = {}, [], []
        def save_record(path, value):
            saved[str(path)] = copy.deepcopy(value)
            if save_error and str(path).endswith(f"linux-{failure_worker}/result.json"):
                raise OSError("injected artifact write failure")
        stack.enter_context(patch.object(driver, "save", side_effect=save_record))
        stack.enter_context(patch.object(common, "save", side_effect=save_record))
        def make_case(current, *args):
            runner = MagicMock(vm=None, result=dict(passed=False, workers=current["workers"]))
            def execute():
                executed.append(current["workers"])
                runner.result["passed"] = True
                if location == "execute":
                    signal.raise_signal(sig)
            def finish():
                if location == "finish-error" and current["workers"] == failure_worker:
                    raise RuntimeError("injected finish failure")
                if location == "finish":
                    signal.raise_signal(sig)
                # Restoration must continue past receipt of the signal.
                runner.result["cleanup"] = dict(passed=True)
                restored.append(current["workers"])
                return runner.result
            runner.execute.side_effect, runner.finish.side_effect = execute, finish
            return runner
        stack.enter_context(patch.object(driver, "Case", side_effect=make_case))
        if location == "matrix-cleanup":
            commands.cleanup.side_effect = lambda: signal.raise_signal(sig)
        return out, commands, lock, saved, executed, restored

    def test_cleanup_signals_fail_and_stop_matrix_after_restoration(self):
        for sig in common.CANCELLATION_SIGNALS:
            for location in ("finish", "matrix-cleanup", "execute", "finish-error"):
                with self.subTest(sig=sig, location=location), ExitStack() as stack:
                    original = {s: signal.getsignal(s) for s in common.CANCELLATION_SIGNALS}
                    out, commands, lock, saved, executed, restored = self.matrix_boundary(stack, sig, location)
                    self.assertEqual(driver.execute_manifest(out / "run-manifest.json"), 1)
                    self.assertEqual({s: signal.getsignal(s) for s in original}, original)
                    self.assertTrue(lock.closed)
                    commands.cleanup.assert_called_once()
                    matrix = saved[str(out / "matrix.json")]
                    self.assertFalse(matrix["passed"])
                    self.assertEqual(matrix["cleanup"]["passed"], location != "finish-error")
                    self.assertEqual(executed, [1, 2] if location == "matrix-cleanup" else [1])
                    self.assertEqual(restored, [] if location == "finish-error" else executed)
                    if location == "finish":
                        record = saved[str(out / "linux-1/result.json")]
                        self.assertFalse(record["passed"])
                        self.assertIn("signal/deadline", record["cancellation"])
                        self.assertEqual(matrix["cases"], [record])
                    elif location == "matrix-cleanup":
                        self.assertIn("signal/deadline", matrix["cancellation"])


    def test_first_and_later_finalization_errors_retain_records_even_when_error_artifacts_fail(self):
        for worker in (1, 2):
            for save_error in (False, True):
                with self.subTest(worker=worker, save_error=save_error), ExitStack() as stack:
                    out, commands, lock, saved, executed, restored = self.matrix_boundary(
                        stack, signal.SIGHUP, "finish-error", failure_worker=worker, save_error=save_error)
                    self.assertEqual(driver.execute_manifest(out / "run-manifest.json"), 1)
                    matrix = saved[str(out / "matrix.json")]
                    self.assertEqual(executed, list(range(1, worker + 1)))
                    self.assertEqual(len(matrix["cases"]), worker)
                    if worker == 2:
                        self.assertTrue(matrix["cases"][0]["passed"])
                        self.assertTrue(matrix["cases"][0]["cleanup"]["passed"])
                    failed = matrix["cases"][-1]
                    self.assertFalse(matrix["passed"])
                    self.assertFalse(matrix["cleanup"]["passed"])
                    self.assertFalse(failed["cleanup"]["passed"])
                    self.assertTrue(failed["cleanup"]["unconfirmed"])
                    self.assertEqual(failed["finalization_error"], "injected finish failure")
                    self.assertEqual(bool(failed.get("artifact_errors")), save_error)
                    self.assertTrue(lock.closed)
                    commands.cleanup.assert_called_once()


class CapacityTests(unittest.TestCase):
    @contextmanager
    def boundary(self, outcomes, *, connect_seconds=0.001, receive_error=None, data=b""):
        now, sockets, deadlines = [0.0], [], []

        class Socket:
            def __init__(self, closes_at):
                self.closes_at, self.closes, self.timeout = closes_at, 0, None
                sockets.append(self)

            def getsockname(self):
                return "198.18.0.2", 32768

            def settimeout(self, timeout):
                self.timeout = timeout

            def recv(self, count):
                self_test.assertEqual(count, 1)
                if self.closes_at > now[0]:
                    now[0] += self.timeout
                    raise TimeoutError("unexpected receive timeout")
                if receive_error is not None:
                    raise receive_error
                return data

            def close(self):
                self.closes += 1

        self_test = self
        outcomes = iter(outcomes)
        def create(address, timeout):
            self.assertEqual(address, ("198.18.0.1", 5353))
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 0.4 - now[0])
            deadlines.append(now[0] + timeout)
            now[0] += connect_seconds
            outcome = next(outcomes)
            if isinstance(outcome, BaseException):
                # socket.create_connection closes its socket when connect fails.
                Socket(float("inf")).close()
                raise outcome
            return Socket(outcome)

        def poll(pending, write, exceptional, timeout):
            self.assertGreaterEqual(timeout, 0)
            next_close = min(s.closes_at for s in pending)
            now[0] = min(now[0] + timeout, max(now[0], next_close))
            return [s for s in pending if s.closes_at <= now[0]], [], []

        with patch.object(client_driver.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(client_driver.time, "sleep", side_effect=lambda s: now.__setitem__(0, now[0] + s)), \
             patch.object(client_driver.socket, "create_connection", side_effect=create), \
             patch.object(client_driver.select, "select", side_effect=poll):
            yield lambda end: client_driver.connect_peer("198.18.0.1", 5353, end), sockets, now, deadlines

    def reset(self):
        return ConnectionResetError(client_driver.errno.ECONNRESET, "rejected during connect")

    def test_handshake_established_and_mixed_rejections_have_exact_counts(self):
        for workers in (1, 2):
            for resets in (0, 4, 8):
                with self.subTest(workers=workers, resets=resets):
                    outcomes = [0.72] * (16 * workers) + [0.08] * (8 - resets) + [self.reset() for _ in range(resets)]
                    with self.boundary(outcomes) as (connect, sockets, now, deadlines):
                        result = client_driver.capacity_phase(connect, workers)
                        self.assertEqual(result, dict(attempts=16 * workers + 8,
                            established=16 * workers + 8 - resets, handshake_resets=resets,
                            established_rejections=8 - resets, rejections=8,
                            admitted=16 * workers, expired=16 * workers))
                        self.assertEqual(now[0], 0.72)
                        self.assertTrue(all(abs(d - 0.4) < 1e-9 for d in deadlines))
                        self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_established_reset_is_counted_as_a_rejection(self):
        with self.boundary([0.72] * 16 + [0.08] * 8, receive_error=self.reset()) as (connect, sockets, _, _):
            result = client_driver.capacity_phase(connect, 1)
            self.assertEqual(result["handshake_resets"], 0)
            self.assertEqual(result["established_rejections"], 8)
            self.assertEqual(result["admitted"], 16)
            self.assertEqual(result["expired"], 16)
            self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_no_enforcement_or_only_idle_closures_cannot_pass(self):
        for closes_at in (0.7, float("inf")):
            with self.subTest(closes_at=closes_at), self.boundary([closes_at] * 24) as (connect, sockets, now, _):
                with self.assertRaisesRegex(AssertionError, "cap failed before idle expiry"):
                    client_driver.capacity_phase(connect, 1)
                self.assertLess(now[0], 0.7)
                self.assertEqual(len(sockets), 24)
                self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_late_connect_reset_and_no_retained_clients_fail(self):
        for outcomes, seconds, message in (([0.72] * 15 + [self.reset()] * 9, 0.025, "connection deadline"),
                                           ([self.reset()] * 24, 0.001, "retained no clients")):
            with self.subTest(message=message), self.boundary(outcomes, connect_seconds=seconds) as (connect, sockets, _, _):
                with self.assertRaisesRegex(AssertionError, message):
                    client_driver.capacity_phase(connect, 1)
                self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_unexpected_connect_errors_propagate_and_close_earlier_sockets(self):
        for error in (TimeoutError("connect timed out"),
                      OSError(client_driver.errno.ECONNREFUSED, "refused"),
                      OSError(client_driver.errno.ENETUNREACH, "unreachable")):
            with self.subTest(error=error), self.boundary([0.72, 0.72, error]) as (connect, sockets, _, _):
                with self.assertRaises(type(error)) as raised:
                    client_driver.capacity_phase(connect, 1)
                self.assertIs(raised.exception, error)
                self.assertEqual(len(sockets), 3)
                self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_unexpected_receive_failure_or_data_is_not_rejection(self):
        for error, data in ((TimeoutError("receive timed out"), b""),
                            (OSError(client_driver.errno.EIO, "transport failed"), b""), (None, b"x")):
            with self.subTest(error=error, data=data), \
                 self.boundary([0.72] * 16 + [0.08] * 8, receive_error=error, data=data) as (connect, sockets, _, _):
                with self.assertRaises(type(error) if error else AssertionError):
                    client_driver.capacity_phase(connect, 1)
                self.assertTrue(all(s.closes == 1 for s in sockets))

    def test_retained_clients_must_expire_with_one_absolute_deadline(self):
        with self.boundary([float("inf")] * 16 + [self.reset()] * 8) as (connect, sockets, now, _):
            with self.assertRaisesRegex(AssertionError, "retained clients did not expire"):
                client_driver.capacity_phase(connect, 1)
            self.assertAlmostEqual(now[0], 3.4)
            self.assertTrue(all(s.closes == 1 for s in sockets))


class GuestModuleCleanupTests(unittest.TestCase):
    @contextmanager
    def boundary(self, *, state="loaded", failure=None):
        guest = guest_driver.Guest.__new__(guest_driver.Guest)
        guest.backend, guest.m = "caladan", {"owned": True}
        guest.modules, guest.namespaces, guest.mounts = ["fake_idle", "ksched"], {}, []
        guest.huge_files, guest.huge, guest.result, guest.out = {}, {}, {"passed": True}, Path("/fake-guest/output")
        loaded, events, hook_state = set(guest.modules), [], [state]
        def guard(manifest):
            self.assertIs(manifest, guest.m)
            events.append("guard")
            if failure == "identity":
                raise Failure("wrong VM identity")
        def stop():
            events.append("stop-processes")
            if failure == "processes":
                raise CleanupFailure("owned process remains")
        def run(argv):
            self.assertEqual(argv[0], "rmmod")
            self.assertEqual(events[-1], "guard")
            name = argv[1]
            if failure == "ksched" and name == "ksched":
                raise Failure("ksched busy")
            if name == "fake_idle":
                self.assertNotIn("ksched", loaded)
                self.assertEqual(hook_state[0], "unloaded", "CPUidle reference still held")
                if failure == "busy":
                    raise Failure("fake_idle busy")
            events.append(name + "-remove")
            if failure != "removal-unconfirmed":
                loaded.remove(name)
        def read(path):
            self.assertEqual(path, Path("/sys/fake_idle/unload"))
            self.assertNotIn("ksched", loaded)
            self.assertEqual(events[-1], "guard")
            if failure == "missing":
                raise FileNotFoundError("unload hook missing")
            events.append("fake_idle-verify-" + hook_state[0])
            return hook_state[0] + "\n"
        def write(path, text):
            self.assertEqual(path, Path("/sys/fake_idle/unload"))
            self.assertEqual(text, "1\n")
            self.assertEqual(events[-1], "guard")
            self.assertNotIn("ksched", loaded)
            events.append("fake_idle-unregister")
            if failure == "hook":
                raise OSError("unregister busy")
            if failure != "unconfirmed":
                hook_state[0] = "unloaded"
            return 1 if failure == "short-write" else 2
        guest.cmd = MagicMock()
        guest.cmd.cleanup.side_effect, guest.cmd.run.side_effect = stop, run
        with patch.object(guest_driver, "guard", side_effect=guard), \
             patch.object(Path, "exists", autospec=True, side_effect=lambda p: p.parent == Path("/sys/module") and p.name in loaded), \
             patch.object(Path, "read_text", autospec=True, side_effect=read), \
             patch.object(Path, "write_text", autospec=True, side_effect=write), \
             patch.object(guest_driver, "save"):
            yield guest, events, loaded

    def test_refheld_module_uses_verified_unregister_after_ksched_then_rmmod(self):
        with self.boundary() as (guest, events, loaded):
            guest.cleanup()
            self.assertTrue(guest.result["passed"], guest.result)
            self.assertTrue(guest.result["cleanup"]["passed"])
            ordered = ["stop-processes", "ksched-remove", "fake_idle-verify-loaded", "fake_idle-unregister",
                       "fake_idle-verify-unloaded", "fake_idle-remove"]
            positions = [events.index(event) for event in ordered]
            self.assertEqual(positions, sorted(positions))
            self.assertFalse(loaded)
            self.assertEqual(guest.result["module_cleanup"][-1], dict(name="fake_idle", removed=True,
                             unload_before="loaded", unload_after="unloaded"))
            before = events.copy()
            guest.cleanup()
            self.assertEqual(events, before + ["stop-processes", "stop-processes"])

    def test_already_unregistered_is_verified_without_writing_hook(self):
        with self.boundary(state="unloaded") as (guest, events, loaded):
            guest.cleanup()
            self.assertTrue(guest.result["cleanup"]["passed"], guest.result)
            self.assertNotIn("fake_idle-unregister", events)
            self.assertIn("fake_idle-verify-unloaded", events)
            self.assertFalse(loaded)

    def test_failed_hook_identity_process_stop_or_removal_never_reports_cleanup_pass(self):
        for failure in ("missing", "hook", "unconfirmed", "short-write", "busy", "identity", "processes", "ksched",
                        "removal-unconfirmed", "state"):
            with self.subTest(failure=failure), \
                 self.boundary(state="unexpected" if failure == "state" else "loaded", failure=failure) as (guest, events, loaded):
                guest.cleanup()
                self.assertFalse(guest.result["passed"])
                self.assertFalse(guest.result["cleanup"]["passed"])
                self.assertTrue(guest.result["cleanup"]["errors"])
                self.assertIn("fake_idle", loaded)
                self.assertNotIn("fake_idle-remove", events)
                if failure in ("identity", "processes", "ksched", "removal-unconfirmed", "missing", "state"):
                    self.assertNotIn("fake_idle-unregister", events)


class ClientPortTests(unittest.TestCase):
    def clock(self, stack):
        now = [0.0]
        stack.enter_context(patch.object(client_driver.time, "monotonic", side_effect=lambda: now[0]))
        sleep = stack.enter_context(patch.object(client_driver.time, "sleep",
                                                side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)))
        return now, sleep

    def test_temporary_port_exhaustion_waits_then_returns_normal_socket(self):
        sock = MagicMock()
        sock.getsockname.return_value = ("198.18.0.2", 32768)
        exhausted = OSError(client_driver.errno.EADDRNOTAVAIL, "ephemeral ports in TIME_WAIT")
        with ExitStack() as stack:
            now, sleep = self.clock(stack)
            create = stack.enter_context(patch.object(client_driver.socket, "create_connection",
                                                      side_effect=[exhausted, exhausted, sock]))
            self.assertIs(client_driver.connect_peer("198.18.0.1", 5353, deadline=61), sock)
            self.assertEqual(create.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
            self.assertEqual(now[0], 0.5)
        sock.close.assert_not_called()
        sock.shutdown.assert_not_called()
        sock.setsockopt.assert_not_called()

    def test_port_wait_is_bounded_by_churn_deadline(self):
        with ExitStack() as stack:
            now, _ = self.clock(stack)
            create = stack.enter_context(patch.object(client_driver.socket, "create_connection",
                side_effect=OSError(client_driver.errno.EADDRNOTAVAIL, "no ports")))
            with self.assertRaisesRegex(AssertionError, "churn deadline waiting for client port"):
                client_driver.connect_peer("198.18.0.1", 5353, deadline=1)
            self.assertEqual(now[0], 1)
            self.assertEqual(create.call_count, 4)
            self.assertTrue(all(0 < call.kwargs["timeout"] <= 1 for call in create.call_args_list))

    def test_protocol_and_non_port_failures_are_not_retried(self):
        for code, deadline in [(client_driver.errno.ECONNREFUSED, 61),
                               (client_driver.errno.ECONNRESET, None),
                               (client_driver.errno.ECONNRESET, 61),
                               (client_driver.errno.EADDRNOTAVAIL, None)]:
            with self.subTest(code=code, deadline=deadline), \
                 patch.object(client_driver.socket, "create_connection", side_effect=OSError(code, "failed")) as create, \
                 patch.object(client_driver.time, "monotonic", return_value=0), \
                 patch.object(client_driver.time, "sleep") as sleep:
                with self.assertRaises(OSError):
                    client_driver.connect_peer("198.18.0.1", 5353, deadline)
                create.assert_called_once()
                sleep.assert_not_called()


class ProcessLaunchTests(unittest.TestCase):
    def boundary(self, stack):
        commands = common.Commands(Path("/fake-artifacts"), time.monotonic() + 60)
        owner = dict(pid=12345, start=99, session=12345, state="S")
        proc = MagicMock(pid=owner["pid"], args=["fake-qemu"])
        stack.enter_context(patch.object(Path, "open"))
        create = stack.enter_context(patch.object(common.subprocess, "Popen", return_value=proc))
        saved = stack.enter_context(patch.object(common, "save"))
        alive = [owner]
        stack.enter_context(patch.object(common, "session_members", side_effect=lambda _: alive.copy()))
        send = stack.enter_context(patch.object(common, "signal_exact", side_effect=lambda *_: alive.clear()))
        return commands, owner, proc, create, saved, send

    def test_cancellation_at_identity_boundary_tracks_and_cleans_child(self):
        for sig in common.CANCELLATION_SIGNALS:
            with self.subTest(sig=sig), ExitStack() as stack:
                commands, owner, proc, create, saved, send = self.boundary(stack)
                original = signal.getsignal(sig)
                def interrupted(*_):
                    raise TimeoutError("injected launch cancellation")
                signal.signal(sig, interrupted)
                mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
                def launched(*args, **kwargs):
                    self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []), mask)
                    return proc
                create.side_effect = launched
                def identified(_):
                    signal.raise_signal(sig)
                    self.assertEqual(commands.owned, [(proc, None)])
                    return owner
                stack.enter_context(patch.object(common, "identity", side_effect=identified))
                try:
                    with self.assertRaisesRegex(TimeoutError, "injected launch cancellation"):
                        commands.start(["fake-qemu"], "qemu")
                    self.assertEqual(commands.owned, [(proc, owner)])
                    self.assertIs(signal.getsignal(sig), interrupted)
                    saved.assert_called_once()
                    self.assertEqual(saved.call_args.args[1][0]["identity"], owner)
                    commands.cleanup()
                    send.assert_called_once_with(owner, signal.SIGTERM)
                    proc.wait.assert_called_once_with(timeout=2)
                finally:
                    signal.signal(sig, original)

    def test_identity_read_failure_retains_unreaped_child_for_cleanup(self):
        with ExitStack() as stack:
            commands, owner, proc, _, saved, send = self.boundary(stack)
            stack.enter_context(patch.object(common, "identity", side_effect=[OSError("injected /proc failure"), owner]))
            with self.assertRaisesRegex(OSError, "injected /proc failure"):
                commands.start(["fake-qemu"], "qemu")
            self.assertEqual(commands.owned, [(proc, None)])
            saved.assert_not_called()
            commands.cleanup()
            self.assertEqual(commands.owned, [(proc, owner)])
            send.assert_called_once_with(owner, signal.SIGTERM)
            proc.wait.assert_called_once_with(timeout=2)

    def test_record_write_failure_keeps_child_owned(self):
        with ExitStack() as stack:
            commands, owner, proc, _, saved, send = self.boundary(stack)
            stack.enter_context(patch.object(common, "identity", return_value=owner))
            saved.side_effect = OSError("injected record write failure")
            with self.assertRaisesRegex(OSError, "injected record write failure"):
                commands.start(["fake-qemu"], "qemu")
            self.assertEqual(commands.owned, [(proc, owner)])
            commands.cleanup()
            send.assert_called_once_with(owner, signal.SIGTERM)
            proc.wait.assert_called_once_with(timeout=2)


class FakeGuestCommands:
    """Fresh VFs start with all server aggregation features enabled."""
    FEATURES = dict(tso="tcp-segmentation-offload", gso="generic-segmentation-offload",
                    gro="generic-receive-offload", lro="large-receive-offload")

    def __init__(self, stuck=None, missing=None, fixed=False):
        self.features = dict.fromkeys(self.FEATURES, "on")
        self.stuck, self.missing, self.fixed = stuck, missing, fixed
        self.calls = []

    def output(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:3] == ["ethtool", "-K", "enp0s3"]:
            for feature, value in zip(argv[3::2], argv[4::2]):
                if feature != self.stuck:
                    self.features[feature] = value
        if argv == ["ethtool", "-k", "enp0s3"]:
            suffix = " [fixed]" if self.fixed else ""
            return 0, "\n".join(f"{name}: {self.features[feature]}{suffix}"
                                for feature, name in self.FEATURES.items() if feature != self.missing) + "\n"
        if argv[-3:] == ["ethtool", "-k", "enp0s4"]:
            return 0, "\n".join(f"{name}: off" for name in [
                *list(self.FEATURES.values())[:3], "tx-checksumming"]) + "\n"
        return 0, ""


class RuntimeBoundary(Exception):
    pass


class GuestPlatformTests(unittest.TestCase):
    def exercise(self, workers, *, stuck=None, missing=None, fixed=False):
        guest = guest_driver.Guest.__new__(guest_driver.Guest)
        guest.backend, guest.workers = "gvisor", workers
        guest.peer = "knot-peer-test"
        guest.namespaces, guest.result = {}, {}
        guest.out = Path("/fresh-guest/output")
        build = dict(backend="gvisor", backendLibs="/nix/store/gvisor", custom_dpdk="/nix/store/dpdk",
                     version="3.6.2", release_sha256="release", output="/nix/store/knot",
                     executable="/nix/store/knot/bin/knot-bench", executable_sha256="elf")
        guest.m = dict(build=build)
        guest.cmd = FakeGuestCommands(stuck, missing, fixed)
        self.assertEqual(set(guest.cmd.features.values()), {"on"})
        files, directories = {}, {}
        for pci, nic, mac in [(guest_driver.PCI, "enp0s3", "52:54:00:51:00:01"),
                              ("0000:00:04.0", "enp0s4", "52:54:00:51:00:02")]:
            device = Path("/sys/bus/pci/devices") / pci
            files[str(device / "vendor")] = "0x15b3\n"
            files[str(device / "device")] = "0x1018\n"
            files[f"/sys/class/net/{nic}/address"] = mac + "\n"
            directories[str(device / "net")] = [Path("/sys/class/net") / nic]
        files[build["output"] + "/share/knot/build.json"] = json.dumps(build)
        # Only filesystem, identity and external-command boundaries are faked.
        # Guest.run() and platform() keep their real provisioning/startup order.
        with ExitStack() as stack:
            stack.enter_context(patch.object(guest_driver, "guard"))
            stack.enter_context(patch.object(guest_driver.os, "uname", return_value=SimpleNamespace(release="6.8.0-142-generic")))
            stack.enter_context(patch.object(guest_driver.os, "sched_getaffinity", return_value=set(range(17))))
            stack.enter_context(patch.object(guest_driver.os, "sched_setaffinity"))
            stack.enter_context(patch.object(guest_driver, "sha", side_effect=lambda p:
                guest_driver.MODULE_HASHES[p.name] if p.name == "rdma-kernel-modules.tar" else "elf"))
            archive = stack.enter_context(patch.object(guest_driver.tarfile, "open"))
            archive.return_value.__enter__.return_value = []
            stack.enter_context(patch.object(Path, "resolve", autospec=True,
                side_effect=lambda p: Path("/sys/bus/pci/drivers/mlx5_core")))
            stack.enter_context(patch.object(Path, "iterdir", autospec=True,
                side_effect=lambda p: iter(directories[str(p)])))
            stack.enter_context(patch.object(Path, "read_text", autospec=True,
                side_effect=lambda p: files[str(p)]))
            stack.enter_context(patch.object(Path, "write_text"))
            stack.enter_context(patch.object(Path, "read_bytes", return_value=b""))
            stack.enter_context(patch.object(Path, "write_bytes"))
            stack.enter_context(patch.object(Path, "exists", return_value=False))
            stack.enter_context(patch.object(Path, "stat", return_value=SimpleNamespace(st_ino=42)))
            runtime = stack.enter_context(patch.object(guest_driver, "configure", side_effect=RuntimeBoundary))
            if stuck or missing:
                feature = FakeGuestCommands.FEATURES[stuck or missing]
                with self.assertRaisesRegex(Failure, "gvisor server offload not disabled: " + feature):
                    guest.run()
                runtime.assert_not_called()
            else:
                with self.assertRaises(RuntimeBoundary):
                    guest.run()
                runtime.assert_called_once()
                self.assertEqual(set(guest.cmd.features.values()), {"off"})
                calls = guest.cmd.calls
                disable = next(i for i, argv in enumerate(calls) if argv[:3] == ["ethtool", "-K", "enp0s3"])
                verify = calls.index(["ethtool", "-k", "enp0s3"])
                up = calls.index(["ip", "link", "set", "enp0s3", "up"])
                self.assertLess(disable, verify)
                self.assertLess(verify, up)

    def test_gvisor_disables_and_verifies_server_offloads_before_runtime(self):
        for workers in (1, 2):
            for fixed in (False, True):
                with self.subTest(workers=workers, fixed=fixed):
                    self.exercise(workers, fixed=fixed)

    def test_gvisor_rejects_enabled_or_missing_server_offloads_before_runtime(self):
        for feature in FakeGuestCommands.FEATURES:
            for failure in ("stuck", "missing"):
                with self.subTest(feature=feature, failure=failure):
                    self.exercise(2, **{failure: feature})


class FakeMtcpCommands(FakeGuestCommands):
    """Model namespace-local IPv6 settings and address creation on link-up."""
    def __init__(self, *, residual=(), ignore=None):
        super().__init__()
        self.residual, self.ignore = residual, ignore
        self.guarded = False
        self.namespaces, self.moves, self.queries = set(), [], []
        self.links = {("root", nic): dict(disabled=False, up=False, addr_info=[], mac=mac)
                      for nic, mac in [("enp0s3", "52:54:00:51:00:01"), ("enp0s4", "52:54:00:51:00:02")]}

    def output(self, argv, **kwargs):
        if not self.guarded:
            raise AssertionError("guest command without a fresh identity guard")
        self.guarded = False
        result = super().output(argv, **kwargs)
        ns, tail = "root", argv
        if argv[:3] == ["ip", "netns", "exec"]:
            ns, tail = argv[3], argv[4:]
        elif argv[:2] == ["ip", "-n"]:
            ns, tail = argv[2], ["ip", *argv[3:]]
        if tail[:3] == ["sysctl", "-w", "net.ipv6.conf.enp0s3.disable_ipv6=1"]:
            link = self.links[ns, "enp0s3"]
            if self.ignore != "disable":
                link["disabled"] = True
                link["addr_info"] = [a for a in link["addr_info"] if a["family"] != "inet6"]
        elif tail[:3] == ["ip", "netns", "add"]:
            self.namespaces.add(tail[3])
        elif tail[:4] == ["ip", "-j", "addr", "show"]:
            nic = tail[5]
            addresses = copy.deepcopy(self.links[ns, nic]["addr_info"])
            self.queries.append((ns, nic, addresses))
            return 0, json.dumps([dict(ifname=nic, addr_info=addresses)])
        elif tail[:2] == ["ip", "addr"]:
            action, nic = tail[2], tail[tail.index("dev") + 1]
            link = self.links[ns, nic]
            if action == "flush":
                if not (ns != "root" and nic == "enp0s3" and self.ignore == "flush"):
                    link["addr_info"].clear()
            else:
                local, prefix = tail[3].split("/")
                address = dict(family="inet6" if ":" in local else "inet", local=local, prefixlen=int(prefix))
                if action == "add":
                    link["addr_info"].append(address)
                elif action == "del":
                    link["addr_info"].remove(address)
                else:
                    raise AssertionError("unexpected address command: " + str(argv))
        elif tail[:3] == ["ip", "link", "add"]:
            self.links[ns, tail[3]] = dict(disabled=False, up=False, addr_info=[], mac=None)
        elif tail[:3] == ["ip", "link", "set"] and tail[3] != "lo":
            nic, action = tail[3:5]
            link = self.links[ns, nic]
            if action == "netns":
                destination = tail[5]
                before = link["disabled"]
                del self.links[ns, nic]
                self.links[destination, nic] = link
                link.update(disabled=False, up=False)
                self.moves.append((nic, destination, before, link["disabled"]))
                if nic == "enp0s3":
                    link["addr_info"].extend(copy.deepcopy(self.residual))
            elif action == "up":
                link["up"] = True
                if not link["disabled"] and not any(a["family"] == "inet6" for a in link["addr_info"]):
                    link["addr_info"].append(dict(family="inet6", local="fe80::5054:ff:fe51:1", prefixlen=64))
            elif action == "down":
                link["up"] = False
            elif action == "address":
                link["mac"] = tail[5]
            else:
                raise AssertionError("unexpected link command: " + str(argv))
        return result


class GuestMtcpPlatformTests(unittest.TestCase):
    @contextmanager
    def boundary(self, workers, *, residual=(), ignore=None, reject_after_move=False):
        guest = guest_driver.Guest.__new__(guest_driver.Guest)
        guest.backend, guest.workers = "mtcp", workers
        guest.peer, guest.discovery = "knot-peer-test", "knot-mtcp-test"
        guest.namespaces, guest.result, guest.huge, guest.huge_files, guest.mounts = {}, {}, {}, {}, []
        guest.m = dict(build={})
        commands = guest.cmd = FakeMtcpCommands(residual=residual, ignore=ignore)
        files, directories = {}, {"/dev/hugepages": [], "/dev/hugepages1G": [],
                                  "/proc/123/task": [Path("/proc/123/task/123")]}
        for pci, nic, mac in [(guest_driver.PCI, "enp0s3", "52:54:00:51:00:01"),
                              ("0000:00:04.0", "enp0s4", "52:54:00:51:00:02")]:
            device = Path("/sys/bus/pci/devices") / pci
            files[str(device / "vendor")], files[str(device / "device")] = "0x15b3\n", "0x1018\n"
            files[f"/sys/class/net/{nic}/address"] = mac + "\n"
            directories[str(device / "net")] = [Path("/sys/class/net") / nic]
        for size in (2048, 1048576):
            files[f"/sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages"] = "0\n"
        def write(path, text):
            files[str(path)] = text
            if str(path).startswith("/proc/sys/net/ipv6/conf/"):
                commands.links["root", path.parent.name]["disabled"] = text.strip() == "1"
            return len(text)
        def guard(manifest):
            self.assertIs(manifest, guest.m)
            if reject_after_move and any(nic == "enp0s3" for nic, *_ in commands.moves):
                raise Failure("injected VM identity changed")
            commands.guarded = True
        with ExitStack() as stack:
            stack.enter_context(patch.object(guest_driver, "guard", side_effect=guard))
            stack.enter_context(patch.object(guest_driver.os, "uname", return_value=SimpleNamespace(release="6.8.0-142-generic")))
            stack.enter_context(patch.object(guest_driver.os, "sched_getaffinity", return_value=set(range(17))))
            stack.enter_context(patch.object(guest_driver.os, "sched_setaffinity"))
            stack.enter_context(patch.object(guest_driver, "sha", side_effect=lambda p: guest_driver.MODULE_HASHES[p.name]))
            archive = stack.enter_context(patch.object(guest_driver.tarfile, "open"))
            archive.return_value.__enter__.return_value = []
            stack.enter_context(patch.object(Path, "resolve", return_value=Path("/sys/bus/pci/drivers/mlx5_core")))
            stack.enter_context(patch.object(Path, "iterdir", autospec=True,
                side_effect=lambda p: iter(directories[str(p)])))
            stack.enter_context(patch.object(Path, "read_text", autospec=True, side_effect=lambda p: files[str(p)]))
            stack.enter_context(patch.object(Path, "write_text", autospec=True, side_effect=write))
            stack.enter_context(patch.object(Path, "exists", autospec=True,
                side_effect=lambda p: p.parent == Path("/run/netns") and p.name in commands.namespaces))
            stack.enter_context(patch.object(Path, "stat", return_value=SimpleNamespace(st_ino=42)))
            stack.enter_context(patch.object(Path, "glob", return_value=[Path("/dev/infiniband/uverbs0")]))
            stack.enter_context(patch.object(Path, "mkdir"))
            stack.enter_context(patch.object(Path, "is_mount", return_value=True))
            stack.enter_context(patch.object(guest_driver, "net_sockets", return_value=[]))
            yield guest, commands

    def test_mtcp_disables_and_flushes_vf_in_destination_before_up(self):
        stale = [dict(family="inet", local="192.0.2.1", prefixlen=24),
                 dict(family="inet6", local="fe80::dead", prefixlen=64)]
        for workers in (1, 2):
            with self.subTest(workers=workers), self.boundary(workers, residual=stale) as (guest, commands):
                guest.platform()
                self.assertIn(("enp0s3", guest.discovery, True, False), commands.moves)
                server = commands.links[guest.discovery, "enp0s3"]
                self.assertTrue(server["disabled"])
                self.assertTrue(server["up"])
                self.assertEqual(server["addr_info"], [])
                calls = commands.calls
                ordered = [["ip", "link", "set", "enp0s3", "netns", guest.discovery],
                           ["ip", "netns", "exec", guest.discovery, "sysctl", "-w", "net.ipv6.conf.enp0s3.disable_ipv6=1"],
                           ["ip", "-n", guest.discovery, "addr", "flush", "dev", "enp0s3"],
                           ["ip", "-n", guest.discovery, "link", "set", "enp0s3", "up"],
                           ["ip", "-n", guest.discovery, "-j", "addr", "show", "dev", "enp0s3"]]
                positions = [calls.index(argv) for argv in ordered]
                self.assertEqual(positions, sorted(positions))
                self.assertEqual(commands.queries, [(guest.discovery, "enp0s3", [])])
                dummy = commands.links[guest.discovery, "data0"]
                self.assertEqual(dummy["mac"], "52:54:00:51:00:01")
                self.assertTrue(dummy["up"])
                self.assertFalse(dummy["disabled"])
                self.assertIn(dict(family="inet", local="198.18.0.1", prefixlen=24), dummy["addr_info"])
                peer = commands.links[guest.peer, "enp0s4"]
                self.assertTrue(peer["up"])
                self.assertFalse(peer["disabled"])
                self.assertIn(dict(family="inet", local="198.18.0.2", prefixlen=24), peer["addr_info"])

    def test_mtcp_platform_rejects_ineffective_disable_or_flush(self):
        for ignore in ("disable", "flush"):
            residual = [dict(family="inet", local="192.0.2.1", prefixlen=24)] if ignore == "flush" else []
            with self.subTest(ignore=ignore), self.boundary(1, residual=residual, ignore=ignore) as (guest, commands):
                with self.assertRaisesRegex(Failure, "native server VF has a kernel IP"):
                    guest.platform()
                self.assertTrue(commands.links[guest.discovery, "enp0s3"]["up"])
                ns, nic, addresses = commands.queries[-1]
                self.assertEqual((ns, nic), (guest.discovery, "enp0s3"))
                self.assertEqual(addresses[0]["family"], "inet6" if ignore == "disable" else "inet")

    def test_mtcp_data_evidence_rejects_injected_addresses_and_inet_sockets(self):
        with self.boundary(2) as (guest, commands):
            guest.platform()
            self.assertEqual(guest.data_evidence(123)["addresses"][0]["addr_info"], [])
            for address in ("198.18.0.1/24", "fe80::5054:ff:fe51:1/64"):
                with self.subTest(address=address):
                    guest.call(["ip", "-n", guest.discovery, "addr", "add", address, "dev", "enp0s3"])
                    with self.assertRaisesRegex(Failure, "native server VF has a kernel IP"):
                        guest.data_evidence(123)
                    self.assertTrue(commands.queries[-1][2])
                    self.assertEqual(commands.queries[-1][:2], (guest.discovery, "enp0s3"))
                    guest.call(["ip", "-n", guest.discovery, "addr", "flush", "dev", "enp0s3"])
            with patch.object(guest_driver, "net_sockets", return_value=["socket:[42]"]):
                with self.assertRaisesRegex(Failure, "userspace server owns Linux INET sockets"):
                    guest.data_evidence(123)

    def test_mtcp_identity_change_after_move_prevents_destination_mutations(self):
        with self.boundary(1, reject_after_move=True) as (guest, commands):
            with self.assertRaisesRegex(Failure, "VM identity changed"):
                guest.platform()
            self.assertEqual(commands.calls[-1], ["ip", "link", "set", "enp0s3", "netns", guest.discovery])
            server = commands.links[guest.discovery, "enp0s3"]
            self.assertFalse(server["disabled"])
            self.assertFalse(server["up"])


if __name__ == "__main__":
    unittest.main()
