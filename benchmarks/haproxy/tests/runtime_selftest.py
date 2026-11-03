#!/usr/bin/env python3
"""Unprivileged tests of the HAProxy mlx5 runtime matrix harness. Never
hardware evidence: no VM, VF, privilege or userspace stack is involved.

    runtime_selftest.py [--haproxy LINUX_VARIANT] [--owner-limit-probe PROBE] [--fstack-rule TEXT]

The unit tests cover profile discovery and derivation, the profile and
artifact policies, the read-only preflight (with a mode-000 directory), the
matrix plan and its time bounds, the guest's phase and case budgets (with a
fake clock), how the matrix continues after failures, the staged files, and
build_matrix.py's link and failure records. They use fake profiles, records,
clocks, Nix results and processes.

With --haproxy, the guest Workload (upstream, evalsync readiness, every case,
stop, release, restart) runs on loopback with the real Linux socket-mux
variant. That is real traffic through the real case logic, but over
loopback, not over a VF. With --owner-limit-probe, a TEST BUILD (the Linux
variant compiled with F-Stack's owner limit), the second owner must be
rejected.
"""
import argparse
import base64
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import runtime_matrix as matrix
import runtime_guest as guest
import runtime_peer as peer
import build_matrix
from mlx5_backends import MODULE_HASHES
from mlx5_common import Commands, Failure, sha

ARGS = None


def knot_profile(main, **changes):
    profile = dict(schema=matrix.KNOT_SCHEMA, repository_host_root=str(main),
                   seed_asset_manifest=dict(path=str(main / ".cache/seed/approval.json"), sha256="a" * 64),
                   pf=dict(matrix.PF), backends=list(matrix.mlx5_vm.BACKENDS), workers=[1, 2],
                   workers_by_backend=copy.deepcopy(matrix.mlx5_vm.WORKERS_BY_BACKEND),
                   artifacts=str(main / ".git/herder/runs/r1/artifacts/mlx5"),
                   hardware_lock=str(main / ".cache/seed/.lock"), require_real_hardware=True,
                   allow_skipped_backends=False, allow_host_management_changes=False,
                   allow_external_harness_execution=False)
    profile.update(changes)
    return profile


class Checkout(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="haproxy-selftest-")
        self.main = Path(self.tmp.name).resolve() / "repo"
        self.common = self.main / ".git"
        (self.common / "herder/runs").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, run, profile):
        path = self.common / "herder/runs" / run / "mlx5-profile.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(profile if isinstance(profile, str) else json.dumps(profile))
        return path

    def derived(self):
        return matrix.derive(self.write("r1", knot_profile(self.main)), self.main)


class ProfileTests(Checkout):
    def test_no_profile_is_a_named_missing_prerequisite(self):
        with self.assertRaisesRegex(Failure, "missing prerequisite: no Knot mlx5 host profile"):
            matrix.discover(self.common, self.main)
        # other schemas and unreadable files are not Knot's profile
        self.write("other", knot_profile(self.main, schema="stackbench-spdk-mlx5-v1"))
        self.write("broken", "{")
        with self.assertRaisesRegex(Failure, "no Knot mlx5 host profile"):
            matrix.discover(self.common, self.main)

    def test_derivation_keeps_hardware_assets_and_lock_with_six_backends(self):
        source = self.write("r1", knot_profile(self.main))
        path, profile, candidates = matrix.discover(self.common, self.main)
        knot = json.loads(source.read_text())
        self.assertEqual((path, candidates), (source, [str(source)]))
        self.assertEqual(profile["schema"], matrix.SCHEMA)
        self.assertEqual(profile["source_profile"], dict(path=str(source), sha256=sha(source)))
        for key in ("pf", "seed_asset_manifest", "hardware_lock", "repository_host_root"):
            self.assertEqual(profile[key], knot[key])
        self.assertEqual(tuple(profile["backends"]), ("linux", "gvisor", "tas", "vpp", "fstack", "seastar"))
        self.assertEqual(profile["workers_by_backend"],
                         dict(linux=[1, 2], gvisor=[1, 2], tas=[1, 2], vpp=[1, 2], fstack=[1], seastar=[1, 2]))
        self.assertEqual(profile["unsupported_owner_checks"], [dict(backend="fstack", workers=2)])
        self.assertEqual(profile["artifacts"], str(self.main / ".cache/haproxy-mlx5/artifacts"))
        self.assertEqual(len(matrix.policy(profile, matrix.BACKENDS, [1, 2])), 11)

    def test_invalid_knot_profile_or_other_checkout_is_named(self):
        bad = self.write("r1", knot_profile(self.main, backends=["linux"]))
        with self.assertRaisesRegex(Failure, "invalid Knot mlx5 profile " + str(bad)):
            matrix.discover(self.common, self.main)
        for change in (dict(allow_skipped_backends=True), dict(pf=dict(matrix.PF, bdf="0000:00:00.0")),
                       dict(seed_asset_manifest=dict(path="x"))):
            with self.subTest(change=change), self.assertRaisesRegex(Failure, "invalid Knot mlx5 profile"):
                matrix.derive(self.write("r1", knot_profile(self.main, **change)), self.main)
        with self.assertRaisesRegex(Failure, "not " + str(self.main)):
            matrix.derive(self.write("r1", knot_profile(self.main, repository_host_root="/elsewhere")), self.main)

    def test_equivalent_profiles_are_accepted_and_differing_ones_are_ambiguous(self):
        self.write("20261028-a", knot_profile(self.main))
        newest = self.write("20261029-b", knot_profile(self.main))
        path, profile, candidates = matrix.discover(self.common, self.main)
        self.assertEqual(path, newest)
        self.assertEqual(len(candidates), 2)
        self.assertEqual(profile["source_profile"]["path"], str(newest))
        self.write("20261030-c", knot_profile(self.main, hardware_lock=str(self.main / "other.lock")))
        with self.assertRaisesRegex(Failure, "ambiguous Knot mlx5 host profiles"):
            matrix.discover(self.common, self.main)


class PolicyTests(Checkout):
    def test_expansion_runs_fstack_with_one_owner_only(self):
        cases = matrix.policy(self.derived(), matrix.BACKENDS, [1, 2])
        self.assertEqual(cases, [(b, n) for b in matrix.BACKENDS for n in ([1] if b == "fstack" else [1, 2])])
        self.assertEqual(matrix.policy(self.derived(), ["fstack", "linux"], [1, 2]),
                         [("fstack", 1), ("linux", 1), ("linux", 2)])

    def test_tampered_profiles_are_rejected(self):
        profile = self.derived()
        changes = [dict(schema=matrix.KNOT_SCHEMA), dict(pf=dict(profile["pf"], fresh_vfs=3)),
                   dict(backends=profile["backends"] + ["caladan"]), dict(backends=profile["backends"][:-1]),
                   dict(workers=[1]), dict(workers_by_backend=dict(profile["workers_by_backend"], fstack=[1, 2])),
                   dict(unsupported_owner_checks=[]), dict(source_profile=None), dict(hardware_lock=None),
                   dict(source_profile=dict(path="p", sha256="short"))]
        changes += [{key: not value} for key, value in matrix.POLICY_FLAGS]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(Failure):
                matrix.policy(dict(profile, **change), matrix.BACKENDS, [1, 2])

    def test_selection_is_checked(self):
        profile = self.derived()
        for selected, workers in ((["caladan"], [1]), (["linux", "linux"], [1]), ([], [1]), (["linux"], [3]),
                                  (["linux"], [1, 1]), (["fstack"], [2])):
            with self.subTest(selected=selected, workers=workers), self.assertRaises(Failure):
                matrix.policy(profile, selected, workers)

    def test_plan_fits_well_within_the_check(self):
        plan = matrix.matrix_plan(self.derived(), list(matrix.BACKENDS), [1, 2], matrix.DEFAULT_TIMEOUT)
        seconds = plan["seconds"]
        self.assertEqual(plan["vm_case_count"], 11)
        self.assertEqual(plan["unsupported_owner_checks"], [dict(backend="fstack", workers=2)])
        self.assertEqual(plan["unsupported_requested"], [dict(backend="fstack", workers=2)])
        cases = matrix.policy(self.derived(), list(matrix.BACKENDS), [1, 2])
        self.assertEqual(seconds["matrix_worst"], sum(matrix.vm_case_worst(b) for b, _ in cases))
        self.assertGreaterEqual(seconds["build_budget"], matrix.MIN_BUILD_SECONDS)
        # the worst case of every VM case, builds and restoration leave the
        # check's timeout a margin
        self.assertLessEqual(seconds["run_worst"], matrix.CHECK_SECONDS - matrix.MARGIN_SECONDS)
        self.assertGreaterEqual(matrix.MARGIN_SECONDS, 900)
        self.assertEqual(seconds["run_worst"], seconds["matrix_worst"] + seconds["build_budget"]
                         + matrix.SLACK_SECONDS + matrix.WRAPPER_GRACE)
        for backend in matrix.BACKENDS:
            reject = backend == "fstack"
            self.assertEqual(matrix.guest_seconds(backend), peer.guest_budget(reject)["total"])
            self.assertEqual("unsupported-owners" in peer.guest_budget(reject)["phases"], reject)
            self.assertEqual(seconds["vm_case_worst"][backend], matrix.vm_case_worst(backend))
            # A VM case's commands end <reserve> early: they must hold the VF
            # lease, boot, staging, the guest and its collection.
            times = matrix.TIMES
            self.assertGreaterEqual(matrix.case_seconds(backend) - times["reserve"],
                                    times["lease"] + times["boot"] + times["stage"]
                                    + matrix.guest_seconds(backend) + times["guest_grace"] + times["collect"])
        self.assertEqual(matrix.REJECTING, guest.SINGLE_OWNER)
        text = matrix.describe_plan(plan)
        for line in ("worst case", "guest phases", "unsupported-owners 35 (fstack only)",
                     "traffic: 21 cases", "never shortens a later one"):
            self.assertIn(line, text)
        with self.assertRaisesRegex(Failure, "leaves"):
            matrix.matrix_plan(self.derived(), list(matrix.BACKENDS), [1, 2], 10000)
        with self.assertRaisesRegex(Failure, "exceeds"):
            matrix.matrix_plan(self.derived(), list(matrix.BACKENDS), [1, 2], matrix.CHECK_SECONDS)

    def test_every_planned_case_has_a_client(self):
        names = [c["name"] for c in peer.plan()] + [peer.RESTART_CASE[0]]
        self.assertEqual(sorted(names), sorted(peer.CASE_FUNCTIONS))
        self.assertEqual(len(set(names)), len(names))
        for case in peer.plan():
            self.assertGreaterEqual(case["seconds"], peer.MIN_CASE_SECONDS)
        # the HTTP/1.1 reverse proxy and the owners' evidence come before the
        # long cases that stall when half-close or backpressure is broken
        order = [c["name"] for c in peer.plan()]
        self.assertEqual(order[:2], ["owners-served", "http-keepalive-reuse"])
        self.assertTrue(all(c["seconds"] <= 8 for c in peer.plan()[:9]))
        self.assertTrue(all("backpressure" in name for name in order[-4:]))


class BudgetTests(unittest.TestCase):
    """The guest's time plan: each phase budget is derived from the waits of
    its phase, the traffic budget holds every case's deadline."""

    def test_phase_budgets_sum_to_the_guest_total(self):
        for reject in (False, True):
            budget = peer.guest_budget(reject)
            self.assertEqual(budget["total"], sum(budget["phases"].values()))
            # the workload ends early enough for Knot's restoration
            self.assertEqual(peer.work_seconds(reject) + budget["phases"]["cleanup"], budget["total"])
            self.assertEqual(sum(v for k, v in budget["phases"].items() if k not in ("setup", "cleanup")),
                             peer.work_seconds(reject) - peer.SETUP_SECONDS)
        self.assertEqual(peer.guest_budget(True)["total"] - peer.guest_budget(False)["total"],
                         peer.guest_budget(True)["phases"]["unsupported-owners"])

    def test_phase_budgets_are_the_sums_of_their_waits(self):
        p = peer
        phases = p.guest_budget(reject=True)["phases"]
        # runtime_guest.kill(): SIGTERM, SIGKILL, reaping
        self.assertEqual(p.KILL_SECONDS, 2 * p.SIGNAL_WAIT + p.REAP_SECONDS)
        launch = p.READY_SECONDS + max(p.KILL_SECONDS, p.QUERY_SECONDS) + p.STEP_SECONDS
        stop = p.STOP_SECONDS + p.KILL_SECONDS + p.EVALSYNC_END_SECONDS + p.STEP_SECONDS
        expected = {
            "setup": p.SETUP_SECONDS,
            "upstream-start": p.UPSTREAM_START_SECONDS + p.STEP_SECONDS,
            # two control requests, the rejected process, its kill, the settle
            "unsupported-owners": 2 * p.CONTROL_SECONDS + p.REJECT_SECONDS + p.KILL_SECONDS + 2 * p.STEP_SECONDS,
            "ready": launch, "traffic": p.TRAFFIC_SECONDS, "data-path": p.STEP_SECONDS, "stop": stop,
            "release": p.STEP_SECONDS, "restart": launch,
            # both counter queries, the client with its grace, its kill
            "restart-exchange": (p.RESTART_CASE[2] + p.CLIENT_GRACE + p.CASE_OVERHEAD + 2 * p.QUERY_SECONDS
                                 + p.KILL_SECONDS),
            "restart-stop": stop, "restart-release": p.STEP_SECONDS,
            "upstream-stop": p.CONTROL_SECONDS + p.UPSTREAM_EXIT_SECONDS + p.STEP_SECONDS,
            "cleanup": p.CLEANUP_SECONDS}
        self.assertEqual(phases, expected)
        # the phases in the order the guest runs them
        self.assertEqual(list(phases), list(expected))

    def test_traffic_budget_holds_every_case_deadline(self):
        cases = peer.plan()
        self.assertLessEqual(sum(c["seconds"] + peer.CLIENT_GRACE for c in cases), peer.TRAFFIC_SECONDS)
        self.assertEqual(peer.TRAFFIC_SECONDS,
                         sum(peer.case_slot(c["seconds"]) for c in cases) + 2 * peer.CASE_TAIL)
        self.assertEqual(peer.CASE_TAIL, 2 * peer.QUERY_SECONDS + peer.KILL_SECONDS)

    def traffic(self, run_case, clock):
        """Workload.traffic() on the fake <clock> with a fake run_case."""
        with tempfile.TemporaryDirectory(prefix="hm-budget-") as directory:
            workload = guest.Workload(None, directory, python=sys.executable, binary="/bin/true", backend="linux",
                                      owners=1, haproxy_address="127.0.0.1", peer_address="127.0.0.1",
                                      label="[unit test, fake clock]")
            with patch.object(guest.time, "monotonic", lambda: clock[0]), \
                    patch.object(workload, "run_case", run_case), contextlib.redirect_stdout(io.StringIO()):
                return workload.traffic(dict(proc=FakeProcess(), log=Path(directory) / "log"), peer.plan())

    def simulate(self, overrun_at=None, stall=True):
        """Every case takes its whole slot (stalled to its deadline) or 0.2 s,
        and the case <overrun_at> also its worst overrun. Returns (results,
        the deadlines given, the phase's duration)."""
        clock = [1000.0]
        given = []

        def run_case(state, case, seconds):
            given.append(seconds)
            clock[0] += peer.case_slot(seconds) if stall else 0.2
            if case["name"] == overrun_at:
                clock[0] += peer.CASE_TAIL
            return dict(name=case["name"], passed=False, run=True, seconds=seconds)

        results = self.traffic(run_case, clock)
        return results, given, clock[0] - 1000.0

    def test_a_stalled_case_never_shortens_a_later_one(self):
        planned = [c["seconds"] for c in peer.plan()]
        for overrun_at in [None] + [c["name"] for c in peer.plan()]:
            with self.subTest(overrun_at=overrun_at):
                results, given, elapsed = self.simulate(overrun_at)
                # every case ran, each with its own full deadline
                self.assertTrue(all(r["run"] for r in results))
                self.assertEqual(given, planned)
                self.assertLessEqual(elapsed, peer.TRAFFIC_SECONDS)
        results, given, elapsed = self.simulate(stall=False)
        self.assertEqual(given, planned)

    def test_the_traffic_phase_stays_within_its_budget(self):
        # with less time than planned, a case runs shortened (at least
        # MIN_CASE_SECONDS) or is reported as not run, and the phase still
        # ends within the budget even if every case overran
        for budget in (peer.TRAFFIC_SECONDS, peer.TRAFFIC_SECONDS // 2, 60, 0):
            with self.subTest(budget=budget), patch.object(peer, "TRAFFIC_SECONDS", budget):
                clock = [0.0]

                def run_case(state, case, seconds):
                    self.assertGreaterEqual(seconds, peer.MIN_CASE_SECONDS)
                    self.assertLessEqual(seconds, case["seconds"])
                    clock[0] += peer.case_bound(seconds)
                    return dict(name=case["name"], passed=False, run=True)

                results = self.traffic(run_case, clock)
                self.assertLessEqual(clock[0], budget)
                self.assertEqual(len(results), len(peer.plan()))
                skipped = [r for r in results if not r["run"]]
                self.assertTrue(all("traffic budget" in r["error"] for r in skipped))
                if budget == 0:
                    self.assertEqual(len(skipped), len(peer.plan()))


class ArtifactTests(Checkout):
    def test_state_directory_must_be_git_ignored(self):
        self.assertEqual(matrix.state_directory(self.main, lambda path: 0), self.main / ".cache/haproxy-mlx5")
        with self.assertRaisesRegex(Failure, "not Git-ignored"):
            matrix.state_directory(self.main, lambda path: 1)
        with self.assertRaisesRegex(Failure, "cannot establish"):
            matrix.state_directory(self.main, lambda path: 128)

    def test_knot_artifact_scope_policy_is_kept(self):
        profile = self.derived()
        parent = Path(profile["artifacts"])
        self.assertEqual(matrix.mlx5_vm.artifact_scope(parent, profile, self.common, True), self.main)
        with self.assertRaisesRegex(Failure, "Git-ignored or the profile's Herder run artifacts"):
            matrix.mlx5_vm.artifact_scope(parent, profile, self.common, False)
        with self.assertRaisesRegex(Failure, "profile's durable run directory"):
            matrix.mlx5_vm.artifact_scope(parent / "elsewhere", profile, self.common, True)
        with self.assertRaisesRegex(Failure, "outside the repository"):
            matrix.mlx5_vm.artifact_scope(Path("/elsewhere"), dict(profile, artifacts="/elsewhere"), self.common, True)

    def test_profile_is_written_once(self):
        directory = matrix.state_directory(self.main, lambda path: 0)
        profile = self.derived()
        path, written = matrix.keep_profile(directory, profile)
        self.assertTrue(written)
        self.assertEqual(json.loads(path.read_text()), profile)
        self.assertEqual(matrix.keep_profile(directory, profile), (path, False))
        self.assertTrue(matrix.keep_profile(directory, dict(profile, hardware_lock="/other"))[1])


class AdmissionTests(Checkout):
    """main() up to the privileged wrapper. Git, sudo, the builds and the
    wrapper are faked: nothing is built, elevated or leased."""

    def admit(self, preflight=None, failing=()):
        self.write("r1", knot_profile(self.main))
        calls = dict(wrapper=[], preflight=[], builds=[])

        def build(backend, deadline, build_timeout):
            calls["builds"].append(backend)
            if backend in failing:
                raise ValueError(f"nix build of {backend} failed")
            return dict(backend=backend, output=f"/nix/store/{backend}", custom_dpdk="/nix/store/dpdk",
                        backendLibs=None if backend == "linux" else f"/nix/store/{backend}-libs",
                        executable=f"/nix/store/{backend}/bin/haproxy", executable_sha256="e")

        def checked(profile):
            calls["preflight"].append(profile["schema"])
            if preflight:
                preflight(profile)

        def run(argv, **kwargs):
            raise AssertionError(f"unexpected command {argv}")

        def wrapper(argv, timeout):
            calls["wrapper"].append((argv, timeout))
            return 0

        with patch.object(sys, "argv", ["runtime_matrix.py", "--all"]), \
                patch.object(matrix, "git_common_dir", lambda: self.common), \
                patch.object(matrix, "git_ignored", lambda main: lambda path: 0), \
                patch.object(matrix, "preflight", checked), \
                patch.object(matrix.subprocess, "run", run), patch.object(matrix, "build", build), \
                patch.object(matrix, "nix_build", lambda *args: (None, "/nix/store/tools")), \
                patch.object(matrix.mlx5_vm, "wait_host", wrapper), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            code = matrix.main()
        runs = list((self.main / ".cache/haproxy-mlx5/artifacts").iterdir())
        self.assertEqual(len(runs), 1)
        return code, runs[0], calls

    def test_missing_prerequisite_fails_before_builds_and_privilege(self):
        def preflight(profile):
            raise Failure("missing prerequisite: KVM (/dev/kvm)")
        code, run, calls = self.admit(preflight)
        self.assertEqual(code, 1)
        self.assertEqual(calls, dict(wrapper=[], preflight=[matrix.SCHEMA], builds=[]))
        failure = json.loads((run / "admission-failure.json").read_text())
        self.assertIn("missing prerequisite: KVM", failure["error"])
        self.assertEqual(json.loads((self.main / ".cache/haproxy-mlx5/mlx5-profile.json").read_text()),
                         json.loads((run / "mlx5-profile.json").read_text()))

    def test_manifest_for_the_privileged_matrix(self):
        code, run, calls = self.admit(failing=("tas",))
        self.assertEqual(code, 0)
        self.assertEqual(calls["preflight"], [matrix.SCHEMA])
        (argv, timeout), = calls["wrapper"]
        path = run / "run-manifest.json"
        self.assertEqual(argv, ["sudo", "-n", "python3", "-B", str(matrix.HERE / "runtime_matrix.py"),
                                "--execute-manifest", str(path)])
        manifest = json.loads(path.read_text())
        self.assertEqual(timeout, manifest["timeout"] + matrix.WRAPPER_GRACE)
        self.assertEqual(manifest["build_failures"], dict(tas="nix build of tas failed"))
        self.assertEqual(sorted(manifest["builds"]), sorted(set(matrix.BACKENDS) - {"tas"}))
        self.assertEqual(manifest["roots"]["linux"], ["/nix/store/linux", "/nix/store/tools", "/nix/store/dpdk"])
        self.assertEqual(manifest["roots"]["vpp"][-1], "/nix/store/vpp-libs")
        self.assertEqual(manifest["test_python"], "/nix/store/tools/bin/haproxy-test-python")
        self.assertEqual(manifest["guest_seconds"], {b: peer.guest_budget(b == "fstack")["total"]
                                                     for b in matrix.BACKENDS})
        self.assertEqual(manifest["case_seconds"], {b: matrix.case_seconds(b) for b in matrix.BACKENDS})
        self.assertGreater(manifest["timeout"], manifest["matrix_plan"]["seconds"]["matrix_worst"])
        self.assertEqual(manifest["artifact_root"], str(self.main / ".cache/haproxy-mlx5/artifacts"))
        self.assertEqual(manifest["source"], matrix.source_hashes())
        self.assertEqual(matrix.policy(manifest["profile"], manifest["backends"], manifest["workers"]),
                         matrix.policy(manifest["profile"], list(matrix.BACKENDS), [1, 2]))

    def test_preflight_names_missing_prerequisites(self):
        def no_sudo(argv, **kwargs):
            self.assertEqual(argv, ["sudo", "-n", "true"])
            return subprocess.CompletedProcess(argv, 1, "", "sudo: a password is required")
        with self.assertRaises(Failure) as raised, contextlib.redirect_stdout(io.StringIO()):
            matrix.preflight(self.derived(), no_sudo)
        for name in ("seed asset manifest", "guest module asset", "hardware lock file",
                     "passwordless sudo ('sudo -n true' failed: sudo: a password is required)"):
            self.assertIn(name, str(raised.exception))
        self.assertTrue(str(raised.exception).startswith("missing prerequisite: "))


class PreflightTests(unittest.TestCase):
    """The read-only preflight with assets in a mode-000 directory, as the
    seed catalog's root-only VM bases are. 'sudo -n' is faked: the fake runs
    the root probe as this user with the directory opened up, as root would
    see it. Nothing is elevated."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hm-preflight-")
        root = Path(self.tmp.name).resolve()
        self.hidden = root / "vm36-hidden"
        self.hidden.mkdir()
        self.base = self.hidden / "overlay.qcow2"
        self.base.write_bytes(b"base")
        self.absent = root / "vm36-absent/overlay.qcow2"
        self.visible = root / "disk.qcow2"
        self.visible.write_bytes(b"disk")
        self.gone = root / "seed.iso"
        self.lost = self.hidden / "lost.qcow2"
        catalog = dict(bases=[dict(path=str(p)) for p in (self.base, self.lost, self.absent, self.visible)],
                       seed=dict(path=str(self.gone)), key=dict(path=str(self.visible)),
                       tools=dict(ip=dict(path=str(self.visible))), firmware=dict(path=str(root), files={}))
        self.seed = root / "approval.json"
        self.seed.write_text(json.dumps(catalog))
        self.repository = root / "repo"
        self.recipe = self.repository / ".cache/spdk-sriov-20261028/harness/recipe"
        self.recipe.mkdir(parents=True)
        self.lock = root / ".lock"
        self.lock.touch()
        self.profile = dict(seed_asset_manifest=dict(path=str(self.seed), sha256=sha(self.seed)),
                            repository_host_root=str(self.repository), hardware_lock=str(self.lock))
        self.locked = [self.hidden]
        self.hidden.chmod(0)
        try:
            os.stat(self.base)
        except PermissionError:
            pass
        else:
            self.skipTest("a mode-000 directory is readable here (running as root?)")

    def tearDown(self):
        for directory in self.locked:
            directory.chmod(0o700)
        self.tmp.cleanup()

    def sudo(self, works=True, calls=None):
        def run(argv, **kwargs):
            if calls is not None:
                calls.append(argv)
            if argv == ["sudo", "-n", "true"]:
                return subprocess.CompletedProcess(argv, 0 if works else 1, "", "" if works else "no sudo")
            self.assertTrue(works)
            self.assertEqual(argv[:6], ["sudo", "-n", "python3", "-I", "-c", matrix.ROOT_PROBE])
            # what root sees: the directories are open to it
            for directory in self.locked:
                directory.chmod(0o700)
            try:
                return subprocess.run([sys.executable, *argv[3:]], **kwargs)
            finally:
                for directory in self.locked:
                    directory.chmod(0)
        return run

    def test_unreadable_directory_is_checked_as_root_without_a_crash(self):
        calls = []
        missing, notes = matrix.prerequisites(self.profile, self.sudo(calls=calls))
        # genuinely missing, whether visible to this user or not
        self.assertIn(f"VM asset {self.lost} (as root: missing)", missing)
        self.assertIn(f"VM asset {self.absent}", missing)
        self.assertIn(f"VM asset {self.gone}", missing)
        # present, though only root can see it
        self.assertFalse([m for m in missing if str(self.base) in m])
        self.assertFalse([m for m in missing if str(self.visible) in m])
        self.assertIn(f"2 root-only path(s) checked through 'sudo -n': {self.base}, {self.lost}", notes)
        for name in MODULE_HASHES:
            self.assertIn(f"guest module asset {self.recipe / name} with its pinned SHA256", missing)
        self.assertFalse([m for m in missing if "lock" in m or "sudo" in m])
        self.assertEqual([argv[:3] for argv in calls], [["sudo", "-n", "true"], ["sudo", "-n", "python3"]])

    def test_root_only_assets_are_named_when_sudo_is_missing(self):
        missing, notes = matrix.prerequisites(self.profile, self.sudo(works=False))
        self.assertIn("passwordless sudo ('sudo -n true' failed: no sudo)", missing)
        for path in (self.base, self.lost):
            self.assertIn(f"VM asset {path} (root-only; not checked without sudo)", missing)

    def test_root_only_module_assets_are_hashed_as_root(self):
        good, bad = self.recipe / "good.ko", self.recipe / "bad.ko"
        good.write_bytes(b"pinned module")
        bad.write_bytes(b"another module")
        pinned = {"good.ko": sha(good), "bad.ko": hashlib.sha256(b"pinned module").hexdigest()}
        self.recipe.chmod(0)
        self.locked.append(self.recipe)
        with patch.object(matrix, "MODULE_HASHES", pinned):
            missing, notes = matrix.prerequisites(self.profile, self.sudo())
        self.assertIn(f"guest module asset {bad} with its pinned SHA256 (as root: another SHA256)", missing)
        self.assertFalse([m for m in missing if str(good) in m])
        self.assertIn(str(good), notes[-1])

    def test_root_only_seed_manifest_and_lock_are_left_to_the_privileged_run(self):
        self.hidden.chmod(0o700)
        seed, lock = self.hidden / "approval.json", self.hidden / ".lock"
        seed.write_bytes(self.seed.read_bytes())
        lock.touch()
        self.hidden.chmod(0)
        profile = dict(self.profile, seed_asset_manifest=dict(path=str(seed), sha256=sha(self.seed)),
                       hardware_lock=str(lock))
        output = io.StringIO()
        with self.assertRaises(Failure) as raised, contextlib.redirect_stdout(output):
            matrix.preflight(profile, self.sudo())
        self.assertIn(f"preflight: the seed asset manifest {seed} is root-only", output.getvalue())
        self.assertIn(f"preflight: the hardware lock {lock} is root-only: the privileged run takes it",
                      output.getvalue())
        self.assertNotIn(str(seed), str(raised.exception))
        self.assertNotIn("VM asset", str(raised.exception))


class ExecutionTests(Checkout):
    """execute_manifest() with a fake hardware-owning case (no VF, VM or
    privilege; only euid and asset admission are faked). The hardware lock,
    signal handling, evidence files and summary are real."""

    def execute(self, outcomes, backends=("linux", "fstack"), failures=None):
        profile = self.derived()
        root = Path(profile["artifacts"])
        out = root / "run"
        out.mkdir(parents=True)
        Path(profile["hardware_lock"]).parent.mkdir(parents=True, exist_ok=True)
        Path(profile["hardware_lock"]).touch()
        plan = matrix.matrix_plan(profile, list(backends), [1, 2], matrix.DEFAULT_TIMEOUT)
        manifest = dict(profile=profile, artifact_root=str(root), backends=list(backends), workers=[1, 2],
                        builds={b: dict(backend=b) for b in backends}, build_failures=failures or {},
                        matrix_plan=plan, test_python=sys.executable, timeout=3600, expires=time.time() + 3600,
                        case_seconds={b: matrix.case_seconds(b) for b in backends},
                        guest_seconds={b: matrix.guest_seconds(b) for b in backends},
                        boot_seconds=1, source={}, roots={b: [] for b in backends})
        path = out / "run-manifest.json"
        path.write_text(json.dumps(manifest))
        leased = []

        class FakeCase:
            def __init__(self, m, directory, assets):
                self.m, self.vm = m, None
                self.result = dict(passed=False, backend=m["backend"], workers=m["workers"])

            def execute(self):
                key = f"{self.m['backend']}-{self.m['workers']}"
                leased.append(key)
                lifecycle = dict(stop=dict(passed=True))
                if self.m["backend"] == "fstack":
                    lifecycle["unsupported-owners"] = dict(passed=True, workers=2, rejection="rejected")
                ok = outcomes.get(key, "pass") != "fail"
                self.result["guest"] = dict(passed=ok, lifecycle=lifecycle,
                                            cases=[dict(name="tcp-large-fragmented", passed=ok, error=None if ok else "stall")])
                if not ok:
                    raise Failure("HAProxy guest cases or lifecycle checks failed")
                self.result["passed"] = True

            def finish(self):
                key = f"{self.m['backend']}-{self.m['workers']}"
                certain = outcomes.get(key) != "uncertain"
                return dict(cleanup=dict(passed=certain), passed=self.result["passed"] and certain)

        output = io.StringIO()
        with patch.object(matrix.os, "geteuid", lambda: 0), \
                patch.object(matrix.mlx5_vm, "admit_assets", lambda profile, commands: {}), \
                patch.object(matrix, "HaproxyCase", FakeCase), contextlib.redirect_stdout(output), \
                contextlib.redirect_stderr(io.StringIO()):
            code = matrix.execute_manifest(path)
        result = json.loads((out / "matrix.json").read_text())
        return code, result, leased, output.getvalue()

    def test_all_cases_pass(self):
        code, result, leased, output = self.execute({})
        self.assertEqual((code, result["passed"]), (0, True))
        self.assertEqual(leased, ["linux-1", "linux-2", "fstack-1"])
        self.assertEqual([(c["backend"], c["workers"]) for c in result["unsupported_owner_checks"]], [("fstack", 2)])
        self.assertTrue(result["cleanup"]["passed"] and result["cleanup"]["hardware_lock_released"])
        self.assertIn("PASS HAProxy mlx5 runtime matrix", output)

    def test_a_failed_case_continues_and_fails_the_matrix(self):
        code, result, leased, output = self.execute({"linux-2": "fail"})
        self.assertEqual((code, result["passed"]), (1, False))
        self.assertEqual(leased, ["linux-1", "linux-2", "fstack-1"])
        self.assertIn("FAIL linux    owners=2 tcp-large-fragmented: stall", output)
        self.assertIn("FAIL HAProxy mlx5 runtime matrix", output)

    def test_uncertain_restoration_stops_leasing(self):
        code, result, leased, output = self.execute({"linux-1": "uncertain"})
        self.assertEqual((code, result["passed"]), (1, False))
        self.assertEqual(leased, ["linux-1"])
        self.assertEqual([c["stage"] for c in result["cases"][1:]], ["not-run", "not-run"])

    def test_build_failures_fail_without_a_lease(self):
        code, result, leased, output = self.execute({}, failures=dict(fstack="nix build failed"))
        self.assertEqual((code, result["passed"]), (1, False))
        self.assertEqual(leased, ["linux-1", "linux-2"])
        self.assertEqual(result["cases"][-1]["error"], "build failed: nix build failed")


class MatrixTests(unittest.TestCase):
    CASES = [("linux", 1), ("linux", 2), ("gvisor", 1), ("fstack", 1)]

    def execute(self, outcomes):
        def execute(case, record):
            outcome = outcomes.get(case, "pass")
            if outcome == "raise":
                raise RuntimeError("lease failed")
            record.update(passed=outcome == "pass", cleanup=dict(passed=outcome != "uncertain"))
            if outcome == "cancel":
                record["cancellation"] = "SIGTERM"
        return execute

    def test_ordinary_failures_continue_to_the_next_case(self):
        records = matrix.run_cases(self.CASES, self.execute({("linux", 2): "fail", ("gvisor", 1): "fail"}), [])
        self.assertEqual([(r["backend"], r["workers"]) for r in records], self.CASES)
        self.assertEqual([r["passed"] for r in records], [True, False, False, True])

    def test_uncertain_cleanup_cancellation_or_error_stops_at_once(self):
        for outcome, reason in (("uncertain", "unconfirmed"), ("cancel", "cancelled"), ("raise", "unconfirmed")):
            with self.subTest(outcome=outcome):
                records = matrix.run_cases(self.CASES, self.execute({("linux", 2): outcome}), [])
                self.assertEqual(len(records), len(self.CASES))
                self.assertFalse(any(r["passed"] for r in records[1:]))
                for later in records[2:]:
                    self.assertEqual(later["stage"], "not-run")
                    self.assertIn(reason, later["error"])
                    self.assertTrue(later["cleanup"]["nothing_leased"])

    def test_summary_lists_every_case_and_check(self):
        rows = matrix.summary([
            dict(backend="vpp", workers=1, passed=False, cleanup=dict(passed=True),
                 guest=dict(cases=[dict(name="a", passed=True), dict(name="b", passed=False, error="stall")],
                            lifecycle=dict(stop=dict(passed=True)))),
            dict(backend="tas", workers=2, passed=False, error="build failed: x", cleanup=dict(passed=True))])
        self.assertEqual([(r["check"], r["passed"]) for r in rows],
                         [("a", True), ("b", False), ("lifecycle:stop", True), ("vm-case", False)])
        self.assertEqual(rows[-1]["error"], "build failed: x")

    def test_rejection_checks_and_per_case_results(self):
        rejection = dict(passed=True, workers=2, rejection="[ALERT] ... [socket-mux:owners]")
        hardware = {"0000:00:03.0": dict(driver="mlx5_core", device="0x1018")}
        guest_result = dict(passed=True, hardware=hardware, installed_build=dict(backend="fstack"),
                            cases=[dict(name="tcp-large-fragmented", passed=True,
                                        vf_counter_delta=dict(rx_packets=9, tx_packets=7))],
                            lifecycle={"unsupported-owners": rejection, "stop": dict(passed=True)})
        records = [dict(backend="fstack", workers=1, guest=guest_result, host_vfs=[dict(bdf="0000:3b:00.4")]),
                   dict(backend="linux", workers=1, guest=dict(lifecycle={}))]
        self.assertEqual(matrix.owner_checks(records), [dict(rejection, backend="fstack", workers=2)])
        with tempfile.TemporaryDirectory() as directory:
            client = Path(directory) / "guest/cases/tcp-large-fragmented.json"
            client.parent.mkdir(parents=True)
            client.write_text(json.dumps(dict(passed=True, client_bytes=dict(sent=1, received=2))))
            build = dict(drvPath="/nix/store/x.drv", executable_sha256="e", elf_build_id="b", unrelated=1)
            matrix.write_case_results(directory, records[0], build)
            case = json.loads((Path(directory) / "results/tcp-large-fragmented.json").read_text())
            self.assertEqual(case["guest_vfs"], hardware)
            self.assertEqual(case["host_vfs"], [dict(bdf="0000:3b:00.4")])
            self.assertEqual(case["build"]["drvPath"], "/nix/store/x.drv")
            self.assertNotIn("unrelated", case["build"])
            self.assertEqual(case["case"]["vf_counter_delta"], dict(rx_packets=9, tx_packets=7))
            self.assertEqual(case["client"]["client_bytes"], dict(sent=1, received=2))
            lifecycle = json.loads((Path(directory) / "results/lifecycle.json").read_text())
            self.assertEqual(lifecycle["lifecycle"]["unsupported-owners"], rejection)


class StagingTests(unittest.TestCase):
    def test_staged_files_are_this_harness_and_knot_modules_unchanged(self):
        self.assertEqual(set(matrix.STAGED), {"runtime_guest.py", "runtime_peer.py", "baseline.py",
                                              "mlx5_guest.py", "mlx5_backends.py", "mlx5_common.py"})
        for name, path in matrix.STAGED.items():
            self.assertTrue(path.is_file(), name)
        knot = matrix.HERE.parents[1] / "knot/tests"
        for module in (guest.mlx5_guest, matrix.mlx5_vm, sys.modules["mlx5_common"], sys.modules["mlx5_backends"]):
            self.assertEqual(Path(module.__file__).resolve().parent, knot)
        # HAProxy's build_matrix stays HAProxy's
        self.assertEqual(matrix.build.__module__, "build_matrix")
        self.assertEqual(Path(sys.modules["build_matrix"].__file__).resolve().parent, matrix.HERE)
        self.assertEqual(set(matrix.source_hashes()), {str(p.relative_to(matrix.ROOT)) for p in matrix.SOURCES})

    def test_haproxy_config_names_the_upstream(self):
        text = peer.haproxy_config(2, "198.18.0.1", "198.18.0.2")
        self.assertIn("nbthread 2\n", text)
        for name, port in peer.PORTS["frontend"].items():
            self.assertIn(f"frontend {name}\n", text)
            self.assertIn(f"bind 198.18.0.1:{port}\n", text)
        for name, port in peer.PORTS["upstream"].items():
            self.assertIn(f"backend {name}\n", text)
            self.assertIn(f"server upstream 198.18.0.2:{port}\n", text)
        self.assertIn("set-header x-owner %[thread]", text)

    def test_fstack_owner_rule_matches_the_build(self):
        if ARGS.fstack_rule is None:
            self.skipTest("--fstack-rule not given")
        self.assertEqual(guest.FSTACK_OWNER_RULE, ARGS.fstack_rule)


class FakeProcess:
    def __init__(self, exits_after=None):
        self.calls = 0
        self.exits_after = exits_after
        self.returncode = None

    def poll(self):
        if self.exits_after is not None and self.calls >= self.exits_after:
            self.returncode = 139
        return self.returncode


class GuestTests(unittest.TestCase):
    def workload(self, directory):
        return guest.Workload(None, directory, python=sys.executable, binary="/bin/true", backend="linux",
                              owners=1, haproxy_address="127.0.0.1", peer_address="127.0.0.1",
                              label="[unit test, fake HAProxy process]")

    def test_cases_after_an_exit_or_beyond_the_budget_fail_as_not_run(self):
        with tempfile.TemporaryDirectory() as directory:
            workload = self.workload(directory)
            proc = FakeProcess(exits_after=2)
            state = dict(proc=proc, log=Path(directory) / "log")

            def run_case(state, case, seconds):
                proc.calls += 1
                return dict(name=case["name"], passed=True)

            # the fake's progress lines are not printed
            with patch.object(workload, "run_case", run_case), contextlib.redirect_stdout(io.StringIO()):
                results = workload.traffic(state, peer.plan())
            self.assertEqual([r["passed"] for r in results[:2]], [True, True])
            self.assertTrue(all(not r["passed"] and r["run"] is False and "HAProxy exited with status 139" in r["error"]
                                for r in results[2:]))
            self.assertEqual(len(results), len(peer.plan()))
            with patch.object(workload, "run_case", run_case), patch.object(peer, "TRAFFIC_SECONDS", 0), \
                    contextlib.redirect_stdout(io.StringIO()):
                results = workload.traffic(dict(proc=FakeProcess(), log=state["log"]), peer.plan())
            self.assertTrue(all("traffic budget" in r["error"] for r in results))

    def test_rejection_runs_before_the_first_launch_and_survives_stalls(self):
        """F-Stack's rejected second owner comes right after the upstream,
        before HAProxy's first launch and any traffic; every case stalls."""
        with tempfile.TemporaryDirectory() as directory:
            workload = guest.Workload(None, directory, python=sys.executable, binary="/bin/true", backend="fstack",
                                      owners=1, haproxy_address="127.0.0.1", peer_address="127.0.0.1",
                                      reject_rule=(guest.OWNER_TAG, guest.FSTACK_OWNER_RULE),
                                      label="[unit test, fake HAProxy process]")
            order = []

            def step(name, value=True):
                def function(record, *args):
                    order.append(name)
                    return value
                return function

            def launch(record, name, config):
                order.append(name)
                return dict(proc=FakeProcess(), log=Path(directory) / "log")

            def traffic(state, cases):
                order.append("traffic")
                return [dict(name=c["name"], passed=False, run=True, error="stalled to its deadline") for c in cases]

            def run_case(state, case, seconds, budget=None):
                order.append(case["name"])
                return dict(name=case["name"], passed=True, run=True)

            with patch.object(workload, "start_upstream", step("upstream-start")), \
                    patch.object(workload, "reject_owners", step("unsupported-owners")), \
                    patch.object(workload, "launch", launch), patch.object(workload, "traffic", traffic), \
                    patch.object(workload, "stop", step("stop")), patch.object(workload, "release", step("release")), \
                    patch.object(workload, "run_case", run_case), \
                    patch.object(workload, "stop_upstream", step("upstream-stop")), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(workload.run())
            self.assertEqual(order, ["upstream-start", "unsupported-owners", "haproxy", "traffic", "stop", "release",
                                     "haproxy-restart", "restart-exchange", "stop", "release", "upstream-stop"])
            lifecycle = workload.result["lifecycle"]
            self.assertTrue(lifecycle["unsupported-owners"]["passed"])
            self.assertEqual(list(lifecycle)[:3], ["upstream-start", "unsupported-owners", "ready"])
            self.assertEqual(lifecycle["unsupported-owners"]["budget"],
                             peer.guest_budget(reject=True)["phases"]["unsupported-owners"])
            self.assertEqual(len(workload.result["cases"]), len(peer.plan()) + 1)

    def test_a_phase_beyond_its_budget_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            workload = self.workload(directory)
            self.assertNotIn("unsupported-owners", workload.budget)
            clock = [0.0]

            def slow(record):
                clock[0] += workload.budget["release"] + 0.5
                return True

            with patch.object(guest.time, "monotonic", lambda: clock[0]), contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(workload.phase("release", slow))
                workload.phase("stop", lambda record: 1 / 0)
            release = workload.result["lifecycle"]["release"]
            self.assertFalse(release["passed"])
            self.assertIn(f"beyond its {workload.budget['release']} s budget", release["error"])
            stop = workload.result["lifecycle"]["stop"]
            self.assertEqual((stop["passed"], stop["budget"]), (False, peer.stop_bound()))
            self.assertIn("ZeroDivisionError", stop["error"])

    def test_vf_counters_and_kernel_listeners(self):
        self.assertEqual(guest.vf_delta(dict(rx_packets=1, tx_packets=2), dict(rx_packets=5, tx_packets=2)),
                         dict(rx_packets=4, tx_packets=0))
        with self.assertRaisesRegex(Failure, "VF counter reset"):
            guest.vf_delta(dict(rx_packets=5), dict(rx_packets=1))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            self.assertEqual(guest.kernel_listeners(os.getpid(), "127.0.0.1", [port]), [])
            listener.listen()
            self.assertEqual(len(guest.kernel_listeners(os.getpid(), "127.0.0.1", [port])), 1)
            self.assertEqual(guest.kernel_listeners(os.getpid(), "127.0.0.2", [port]), [])


class BuildMatrixTests(unittest.TestCase):
    """build_matrix.py's static checks with fake symbol tables and Nix
    results; nothing is built."""

    def test_linux_is_told_apart_from_epoll_uring(self):
        identity = dict(backendLibs=None)
        linux = {"linux_init_global", "linux_init_perfect_locality", "create_perfect_locality_map",
                 "insert_locality_bpf_program"}
        build_matrix.check_link("linux", identity, linux, set(), {}, time.monotonic() + 60)
        # socket-mux's epoll_uring backend defines the same locality helpers
        epoll_uring = {"epoll_uring_init_global", "create_perfect_locality_map", "insert_locality_bpf_program"}
        with self.assertRaisesRegex(ValueError, "linux_init_global not defined"):
            build_matrix.check_link("linux", identity, epoll_uring, set(), {}, time.monotonic() + 60)
        with self.assertRaisesRegex(ValueError, "epoll_uring_init_global"):
            build_matrix.check_link("linux", identity, linux | {"epoll_uring_init_global"}, set(), {},
                                    time.monotonic() + 60)
        self.assertEqual(build_matrix.EXCLUSIVE["linux"], ("defined", "linux_init_global"))

    def test_the_source_is_realised_and_a_failure_keeps_what_was_established(self):
        # a fake pinned release (default.nix is not part of this harness copy)
        version = build_matrix.VERSION
        pinned = "sha256-" + base64.b64encode(hashlib.sha256(b"the release").digest()).decode()
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory)
            output = store / "haproxy-socket-mux-linux"
            (output / "bin").mkdir(parents=True)
            (output / "bin/haproxy").write_bytes(b"\x7fELF")
            (output / "bin/haproxy").chmod(0o755)
            tarball = store / "haproxy-3.2.0.tar.gz"   # not in the store until realised
            evaluated = dict(backend="linux", drvPath="/nix/store/x.drv", output=str(output), backendLibs=None,
                             custom_dpdk="/nix/store/dpdk", known_deviations=[], version=version, src=str(tarball),
                             source=str(tarball), source_hash=pinned)
            built = []

            def nix_build(attribute, deadline, build_timeout, *flags):
                built.append(attribute)
                if attribute.endswith(".source"):
                    tarball.write_bytes(b"fetched again")
                    return dict(drvPath="/nix/store/s.drv"), str(tarball)
                return dict(drvPath=evaluated["drvPath"]), str(output)

            progress = {}
            with patch.object(build_matrix, "run", lambda *args, **kwargs: json.dumps(evaluated)), \
                    patch.object(build_matrix, "nix_build", nix_build), \
                    patch.object(build_matrix, "pinned_source", lambda: (version, pinned)), \
                    self.assertRaisesRegex(ValueError, "pinned source checksum mismatch") as raised:
                build_matrix.build("linux", time.monotonic() + 60, 60, progress=progress)
        self.assertEqual(built, [".#benchmarks.haproxy.linux", ".#benchmarks.haproxy.linux.source"])
        record = build_matrix.failure_record("linux", raised.exception, progress, 1.26)
        self.assertEqual({key: record[key] for key in ("backend", "status", "drvPath", "output", "checks")},
                         dict(backend="linux", status="failed", drvPath="/nix/store/x.drv", output=str(output),
                              checks=["identity", "executable"]))
        self.assertEqual(record["error"], "pinned source checksum mismatch")
        self.assertEqual(set(record["durations"]), {"eval", "build", "source", "total"})
        self.assertEqual(record["durations"]["total"], 1.3)


def free_ports():
    sockets = []
    try:
        for _ in range(8):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        ports = [s.getsockname()[1] for s in sockets]
    finally:
        for sock in sockets:
            sock.close()
    names = list(peer.PORTS["frontend"])
    return dict(frontend=dict(zip(names, ports[:4])), upstream=dict(zip(list(peer.PORTS["upstream"]), ports[4:])))


def loopback(directory, binary, owners, **options):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("EVALSYNC_", "GVISOR_"))}
    out = Path(directory)
    cmd = Commands(out, time.monotonic() + 900)
    workload = guest.Workload(cmd, out, python=sys.executable, binary=binary, backend="linux", owners=owners,
                              haproxy_address="127.0.0.1", peer_address="127.0.0.1", ports=free_ports(),
                              haproxy_env=env, peer_env=env, **options)
    return cmd, workload


def rehearse(binary, owners):
    with tempfile.TemporaryDirectory(prefix="hm-") as directory:
        cmd, workload = loopback(directory, binary, owners, label=f"loopback linux owners={owners}")
        try:
            passed = workload.run()
        finally:
            workload.close()
            cmd.cleanup()
        result = workload.result
        owners_case = next((c for c in result["cases"] if c["name"] == "owners-served"), {})
        print(f"{'PASS' if passed else 'FAIL'} loopback rehearsal, real Linux socket-mux HAProxy, owners={owners}: "
              f"{result['cases_passed']} of {len(result['case_plan'])} cases, lifecycle "
              f"{sorted(n for n, p in result['lifecycle'].items() if p['passed'])} passed; owners served "
              f"{(owners_case.get('details') or {}).get('owners')} (not VF or userspace-stack evidence)", flush=True)
        return passed


def rehearse_rejection(probe, rule):
    with tempfile.TemporaryDirectory(prefix="hm-") as directory:
        cmd, workload = loopback(directory, probe, 1, reject_rule=(guest.OWNER_TAG, rule),
                                 label="loopback owner-limit probe (TEST BUILD)")
        try:
            workload.phase("upstream-start", workload.start_upstream)
            workload.phase("unsupported-owners", workload.reject_owners)
            workload.phase("upstream-stop", workload.stop_upstream)
        finally:
            workload.close()
            cmd.cleanup()
        phases = workload.result["lifecycle"]
        passed = all(p["passed"] for p in phases.values())
        print(f"{'PASS' if passed else 'FAIL'} loopback rejection of nbthread 2, TEST BUILD with F-Stack's owner "
              f"limit (not F-Stack): {phases['unsupported-owners'].get('rejection', '')[:160]}", flush=True)
        return passed


def main():
    global ARGS
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--haproxy", help="the Linux socket-mux variant, for the loopback rehearsal")
    parser.add_argument("--owner-limit-probe", help="TEST BUILD with F-Stack's owner limit")
    parser.add_argument("--fstack-rule", help="default.nix's fstackOwnerRule")
    parser.add_argument("--owners", default="1,2", help="owner counts of the loopback rehearsal")
    ARGS = parser.parse_args()
    print("Runtime matrix harness unit tests (fakes only; not hardware evidence)", flush=True)
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=2).result
    ok = result.wasSuccessful()
    if ARGS.haproxy:
        for owners in (int(n) for n in ARGS.owners.split(",")):
            ok &= rehearse(ARGS.haproxy, owners)
    if ARGS.owner_limit_probe:
        if not ARGS.fstack_rule:
            parser.error("--owner-limit-probe needs --fstack-rule")
        ok &= rehearse_rejection(ARGS.owner_limit_probe, ARGS.fstack_rule)
    print("PASS runtime matrix harness self-tests" if ok else "FAIL runtime matrix harness self-tests", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
