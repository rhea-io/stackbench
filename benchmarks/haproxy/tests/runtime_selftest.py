#!/usr/bin/env python3
"""Unprivileged tests of the HAProxy mlx5 runtime matrix harness. Never
hardware evidence: no VM, VF, privilege or userspace stack is involved.

    runtime_selftest.py [--haproxy LINUX_VARIANT] [--owner-limit-probe PROBE] [--fstack-rule TEXT]
                        [--debugger GDB]

The unit tests cover profile discovery and derivation, the profile and
artifact policies, the read-only preflight (with a mode-000 directory), the
matrix plan and its time bounds, the guest's phase and case budgets (with a
fake clock), how the matrix continues after failures, the staged files,
build_matrix.py's link and failure records, and the guest's diagnostics: the
slow-path watcher, the bound and isolation of captures (with fake debuggers,
a fake TAS daemon and a fake stuck HAProxy), the session log receiver (also
in a network namespace, with a faked setns), how an interrupted phase is
reported, the guest's commands and arguments per backend (Knot's
provisioning faked), Caladan's live worker-TLS probe run against a fake
iokerneld and a fake probe, and the Caladan kthreads' signal check on a fake
/proc. They use fake profiles, records, clocks, Nix results, processes,
debuggers and /proc trees: none of it is evidence of any userspace stack.
The slow-response half-close
cases also run against a SIMULATION of VPP's half-close timers (a relay
standing in for HAProxy, no VPP): they must fail when a CLOSE_WAIT or
FIN_WAIT_2 timer ends a connection still in use, and pass without timers.
The slow-reader half-close cases run against a SIMULATION of a stack's 1 MiB
transmit buffer after HAProxy's close (a relay, no HAProxy, no VPP): they
must fail when what is still queued a closewait-time after that close is
discarded, and pass when the drain is unbounded or extended by ACK progress.

With --debugger (the staged gdb), one capture of a local Python process
runs with the real debugger: not a stuck HAProxy or TAS daemon.

With --haproxy, the guest Workload (upstream, evalsync readiness, every case,
stop, release, restart) runs on loopback with the real Linux socket-mux
variant. That is real traffic through the real case logic, but over
loopback, not over a VF. For the slow-reader cases it also shows, from the
Linux socket state (/proc/net/tcp) and HAProxy's session log, that HAProxy
closed its client connection with the response still queued, long before
the client finished reading. With --owner-limit-probe, a TEST BUILD (the Linux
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
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import runtime_matrix as matrix
import runtime_guest as guest
import runtime_peer as peer
import build_matrix
from mlx5_backends import MODULE_HASHES, configure, roles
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

    def test_derivation_keeps_hardware_assets_and_lock_with_ten_backends(self):
        source = self.write("r1", knot_profile(self.main))
        path, profile, candidates = matrix.discover(self.common, self.main)
        knot = json.loads(source.read_text())
        self.assertEqual((path, candidates), (source, [str(source)]))
        self.assertEqual(profile["schema"], matrix.SCHEMA)
        self.assertEqual(profile["source_profile"], dict(path=str(source), sha256=sha(source)))
        for key in ("pf", "seed_asset_manifest", "hardware_lock", "repository_host_root"):
            self.assertEqual(profile[key], knot[key])
        self.assertEqual(tuple(profile["backends"]), ("linux", "gvisor", "tas", "vpp", "fstack", "seastar", "mtcp",
                                                      "ix", "demikernel", "caladan"))
        self.assertEqual(tuple(profile["backends"]), build_matrix.BACKENDS)
        self.assertEqual(profile["workers_by_backend"],
                         dict(linux=[1, 2], gvisor=[1, 2], tas=[1, 2], vpp=[1, 2], fstack=[1], seastar=[1, 2],
                              mtcp=[1, 2], ix=[1, 2], demikernel=[1], caladan=[1, 2]))
        self.assertEqual(profile["unsupported_owner_checks"],
                         [dict(backend="fstack", workers=2), dict(backend="demikernel", workers=2)])
        self.assertEqual(profile["artifacts"], str(self.main / ".cache/haproxy-mlx5/artifacts"))
        self.assertEqual(len(matrix.policy(profile, matrix.BACKENDS, [1, 2])), 18)
        # Knot's own policy for the same engines: one owner on F-Stack and Demikernel
        self.assertEqual({b: n for b, n in matrix.mlx5_vm.WORKERS_BY_BACKEND.items() if b in matrix.BACKENDS},
                         matrix.WORKERS_BY_BACKEND)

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
    def test_expansion_runs_fstack_and_demikernel_with_one_owner_only(self):
        cases = matrix.policy(self.derived(), matrix.BACKENDS, [1, 2])
        self.assertEqual(cases, [(b, n) for b in matrix.BACKENDS
                                 for n in ([1] if b in ("fstack", "demikernel") else [1, 2])])
        self.assertEqual(matrix.policy(self.derived(), ["fstack", "linux"], [1, 2]),
                         [("fstack", 1), ("linux", 1), ("linux", 2)])
        self.assertEqual(matrix.policy(self.derived(), ["demikernel", "mtcp", "ix", "caladan"], [1, 2]),
                         [("demikernel", 1), ("mtcp", 1), ("mtcp", 2), ("ix", 1), ("ix", 2), ("caladan", 1),
                          ("caladan", 2)])
        self.assertEqual(matrix.policy(self.derived(), ["mtcp", "ix", "caladan"], [2]),
                         [("mtcp", 2), ("ix", 2), ("caladan", 2)])

    def test_tampered_profiles_are_rejected(self):
        profile = self.derived()
        changes = [dict(schema=matrix.KNOT_SCHEMA), dict(pf=dict(profile["pf"], fresh_vfs=3)),
                   dict(backends=profile["backends"] + ["iip"]), dict(backends=profile["backends"][:-1]),
                   dict(backends=profile["backends"][:6]),
                   dict(workers=[1]), dict(workers_by_backend=dict(profile["workers_by_backend"], fstack=[1, 2])),
                   dict(workers_by_backend=dict(profile["workers_by_backend"], demikernel=[1, 2])),
                   dict(workers_by_backend=dict(profile["workers_by_backend"], mtcp=[1])),
                   dict(unsupported_owner_checks=[]), dict(unsupported_owner_checks=[dict(backend="fstack", workers=2)]),
                   dict(source_profile=None), dict(hardware_lock=None),
                   dict(source_profile=dict(path="p", sha256="short"))]
        changes += [{key: not value} for key, value in matrix.POLICY_FLAGS]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(Failure):
                matrix.policy(dict(profile, **change), matrix.BACKENDS, [1, 2])

    def test_selection_is_checked(self):
        profile = self.derived()
        for selected, workers in ((["iip"], [1]), (["linux", "linux"], [1]), ([], [1]), (["linux"], [3]),
                                  (["linux"], [1, 1]), (["fstack"], [2]), (["demikernel"], [2]),
                                  (["fstack", "demikernel"], [2])):
            with self.subTest(selected=selected, workers=workers), self.assertRaises(Failure):
                matrix.policy(profile, selected, workers)

    def test_plan_fits_well_within_the_check(self):
        plan = matrix.matrix_plan(self.derived(), list(matrix.BACKENDS), [1, 2], matrix.DEFAULT_TIMEOUT)
        seconds = plan["seconds"]
        self.assertEqual(plan["vm_case_count"], 18)
        rejected = [dict(backend="fstack", workers=2), dict(backend="demikernel", workers=2)]
        self.assertEqual(plan["unsupported_owner_checks"], rejected)
        self.assertEqual(plan["unsupported_requested"], rejected)
        self.assertEqual(plan["native_tls_checks"], [dict(backend="caladan", workers=1),
                                                     dict(backend="caladan", workers=2)])
        self.assertEqual(plan["worker_tls"]["attribute"], ".#frameworks.stack-executor.caladan.tests.worker-tls")
        self.assertEqual(plan["worker_tls"]["bound"], peer.tls_probe_bound())
        # the rejections in the order of the VM cases
        self.assertEqual(matrix.matrix_plan(self.derived(), ["demikernel", "linux", "fstack"], [1, 2],
                                            matrix.DEFAULT_TIMEOUT)["unsupported_owner_checks"], rejected[::-1])
        cases = matrix.policy(self.derived(), list(matrix.BACKENDS), [1, 2])
        self.assertEqual(seconds["matrix_worst"], sum(matrix.vm_case_worst(b) for b, _ in cases))
        self.assertGreaterEqual(seconds["build_budget"], matrix.MIN_BUILD_SECONDS)
        # the worst case of every VM case, builds and restoration leave the
        # check's timeout a margin
        self.assertLessEqual(seconds["run_worst"], matrix.CHECK_SECONDS - matrix.MARGIN_SECONDS)
        # the runtime-matrix check's 8 h timeout (goal.md), half an hour of it to spare
        self.assertEqual(matrix.CHECK_SECONDS, 8 * 3600)
        self.assertGreaterEqual(matrix.MARGIN_SECONDS, 1800)
        # every VM case at its worst, each with its restoration, and the builds' minimum
        self.assertLessEqual(sum(matrix.vm_case_worst(b) for b, _ in cases) + matrix.MIN_BUILD_SECONDS
                             + matrix.SLACK_SECONDS + matrix.WRAPPER_GRACE + matrix.MARGIN_SECONDS,
                             matrix.CHECK_SECONDS)
        self.assertEqual(seconds["matrix_worst"], sum(matrix.case_seconds(b) + matrix.TIMES["finish"]
                                                      for b, _ in cases))
        self.assertEqual(seconds["run_worst"], seconds["matrix_worst"] + seconds["build_budget"]
                         + matrix.SLACK_SECONDS + matrix.WRAPPER_GRACE)
        self.assertEqual(matrix.WATCHED, guest.WATCHED)
        self.assertEqual(matrix.NATIVE_TLS, guest.NATIVE_TLS)
        for backend in matrix.BACKENDS:
            reject, native_tls = backend in ("fstack", "demikernel"), backend == "caladan"
            self.assertEqual(matrix.guest_seconds(backend),
                             peer.guest_budget(reject, daemon=backend == "tas", native_tls=native_tls)["total"])
            self.assertEqual(seconds["diagnostics"]["budget"][backend],
                             (3 if backend == "tas" else 1) * peer.CAPTURE_SECONDS)
            self.assertEqual("unsupported-owners" in peer.guest_budget(reject)["phases"], reject)
            phases = peer.guest_budget(reject, native_tls=native_tls)["phases"]
            self.assertEqual("worker-tls" in phases and "kthread-signals" in phases, native_tls)
            self.assertEqual(seconds["vm_case_worst"][backend], matrix.vm_case_worst(backend))
            # A VM case's commands end <reserve> early: they must hold the VF
            # lease, boot, staging, the guest and its collection.
            times = matrix.TIMES
            self.assertGreaterEqual(matrix.case_seconds(backend) - times["reserve"],
                                    times["lease"] + times["boot"] + times["stage"]
                                    + matrix.guest_seconds(backend) + times["guest_grace"] + times["collect"])
        self.assertEqual(matrix.REJECTING, guest.SINGLE_OWNER)
        text = matrix.describe_plan(plan)
        for line in ("worst case", "guest phases", "unsupported-owners 35 (fstack, demikernel only)",
                     f"worker-tls {peer.tls_probe_bound()} (caladan only)", "kthread-signals 1 (caladan only)",
                     "explicit rejection checks, before HAProxy's first launch: fstack with 2 owners, demikernel "
                     "with 2 owners", "native TLS checks (caladan): before HAProxy's first launch, the "
                     "stack-executor's live worker-TLS probe", "SIGUSR1 and SIGUSR2 unblocked on every Caladan "
                     "kthread", "of the check's 8 h",
                     "traffic: 25 cases", "never shortens a later one",
                     "half-close timers: VPP closewait-time 1 s, finwait2-time 1 s (defaults 2 s, 30 s)",
                     "the shortest meaningful values",
                     "slow readers: tcp-client-half-close-slow-reader and http-client-half-close-slow-reader "
                     "(every backend) read 1179655 bytes at 349525 B/s behind a 16384-byte receive buffer",
                     "FIFO) still queued drain 3 s after HAProxy's close, 3 x closewait-time",
                     f"diagnostics: captures of <= {peer.CAPTURE_SECONDS} s each",
                     f"{peer.CAPTURE_SECONDS} s (tas {3 * peer.CAPTURE_SECONDS} s) per guest"):
            self.assertIn(line, text)
        self.assertEqual(plan["half_close"], peer.half_close_plan())
        self.assertEqual(plan["half_close"]["vpp_tcp"], {"closewait-time": 1, "finwait2-time": 1})
        self.assertNotIn("accepts", text)
        self.assertEqual(plan["half_close"]["readers"]["cases"], list(peer.READER_CASES))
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
            for daemon in (False, True):
                for native_tls in (False, True):
                    budget = peer.guest_budget(reject, daemon, native_tls)
                    work = peer.work_seconds(reject, daemon, native_tls)
                    self.assertEqual(budget["total"], sum(budget["phases"].values()))
                    # the workload ends early enough for Knot's restoration
                    self.assertEqual(work + budget["phases"]["cleanup"], budget["total"])
                    self.assertEqual(sum(v for k, v in budget["phases"].items() if k not in ("setup", "cleanup")),
                                     work - peer.SETUP_SECONDS)
        # Caladan adds its probe and the kthreads' signal check, nothing else
        self.assertEqual(peer.guest_budget(native_tls=True)["total"] - peer.guest_budget()["total"],
                         peer.tls_probe_bound() + peer.STEP_SECONDS)
        self.assertEqual(peer.guest_budget(True)["total"] - peer.guest_budget(False)["total"],
                         peer.guest_budget(True)["phases"]["unsupported-owners"])
        # a watched daemon adds its two captures, nothing else
        self.assertEqual(peer.guest_budget(daemon=True)["total"] - peer.guest_budget()["total"],
                         2 * peer.CAPTURE_SECONDS)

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
            # HAProxy's capture at its first lifecycle timeout
            "diagnostics": p.CAPTURE_SECONDS,
            "cleanup": p.CLEANUP_SECONDS}
        self.assertEqual(phases, expected)
        # the phases in the order the guest runs them
        self.assertEqual(list(phases), list(expected))
        # Caladan: the worker-TLS probe right after the setup, before the
        # upstream; the kthreads' signal masks once the cases ran, before the stop
        caladan = list(p.guest_budget(native_tls=True)["phases"])
        self.assertEqual(caladan[:3], ["setup", "worker-tls", "upstream-start"])
        self.assertEqual(caladan[caladan.index("data-path") + 1:][:2], ["kthread-signals", "stop"])
        # the probe's iokerneld readiness, the probe (its start, its deadline,
        # the release of each borrower's donor), its kill, the iokerneld's stop
        self.assertEqual(p.tls_probe_wait(), p.TLS_START_SECONDS + p.TLS_DEADLINE
                         + p.TLS_BORROWERS * p.TLS_RELEASE_SECONDS)
        self.assertEqual(p.tls_probe_bound(), p.STEP_SECONDS + p.TLS_DAEMON_SECONDS + p.tls_probe_wait()
                         + 2 * p.KILL_SECONDS)
        self.assertEqual(p.guest_budget(native_tls=True)["phases"]["kthread-signals"], p.STEP_SECONDS)
        # what worker_tls_probe.c requires: at least 8 migrations; borrowers
        # and wakers within its limits; two kthreads to migrate between
        self.assertGreaterEqual(p.TLS_MIGRATIONS, 8)
        self.assertTrue(1 <= p.TLS_BORROWERS <= 64 and p.TLS_WAKERS >= 1 and p.TLS_DEADLINE >= 1)
        self.assertEqual(p.TLS_KTHREADS, 2)
        # Knot's readiness wait (60 s) is the most HAProxy's may need
        self.assertLessEqual(p.READY_SECONDS, 60)
        # one capture: two /proc samples, the debugger, its SIGTERM and
        # SIGKILL waits, its reaping
        self.assertEqual(p.CAPTURE_SECONDS, p.STEP_SECONDS + p.GDB_SECONDS + 2 * p.DEBUGGER_SIGNAL_WAIT
                         + p.REAP_SECONDS)
        self.assertGreaterEqual(p.STEP_SECONDS, guest.SAMPLE_GAP + 0.25)
        self.assertEqual(p.capture_allowance(), dict(haproxy=1))
        self.assertEqual(p.capture_allowance(daemon=True), dict(haproxy=1, daemon=2))
        self.assertEqual(p.guest_budget(daemon=True)["phases"]["diagnostics"], 3 * p.CAPTURE_SECONDS)

    def test_traffic_budget_holds_every_case_deadline(self):
        cases = peer.plan()
        self.assertLessEqual(sum(c["seconds"] + peer.CLIENT_GRACE for c in cases), peer.TRAFFIC_SECONDS)
        self.assertEqual(peer.TRAFFIC_SECONDS,
                         sum(peer.case_slot(c["seconds"]) for c in cases) + 2 * peer.CASE_TAIL)
        self.assertEqual(peer.CASE_TAIL, 2 * peer.QUERY_SECONDS + peer.KILL_SECONDS)

    def traffic(self, run_case, clock, after_case=None):
        """Workload.traffic() on the fake <clock> with a fake run_case (and
        fake captures between cases)."""
        with tempfile.TemporaryDirectory(prefix="hm-budget-") as directory:
            workload = guest.Workload(None, directory, python=sys.executable, binary="/bin/true", backend="linux",
                                      owners=1, haproxy_address="127.0.0.1", peer_address="127.0.0.1",
                                      label="[unit test, fake clock]")
            with patch.object(guest.time, "monotonic", lambda: clock[0]), \
                    patch.object(workload, "run_case", run_case), \
                    patch.object(workload, "after_case", after_case or workload.after_case), \
                    contextlib.redirect_stdout(io.StringIO()):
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

    def test_captures_between_cases_never_shorten_a_later_case(self):
        """Every case stalls to its deadline, one overruns, and the TAS
        daemon's two captures (fake, at their bound) come between cases."""
        planned = [c["seconds"] for c in peer.plan()]
        names = [c["name"] for c in peer.plan()]
        clock, given = [1000.0], []

        def run_case(state, case, seconds):
            given.append(seconds)
            clock[0] += peer.case_slot(seconds) + (peer.CASE_TAIL if case["name"] == names[5] else 0)
            return dict(name=case["name"], passed=False, run=True, seconds=seconds)

        def after_case(record):
            if record["name"] in (names[0], names[-2]):
                clock[0] += peer.CAPTURE_SECONDS
                return peer.CAPTURE_SECONDS
            return 0.0

        results = self.traffic(run_case, clock, after_case)
        self.assertTrue(all(r["run"] for r in results))
        self.assertEqual(given, planned)
        self.assertLessEqual(clock[0] - 1000.0, peer.TRAFFIC_SECONDS + 2 * peer.CAPTURE_SECONDS)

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
        calls = dict(wrapper=[], preflight=[], builds=[], nix=[])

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

        def nix_build(attribute, deadline, build_timeout):
            calls["nix"].append(attribute)
            if attribute == matrix.WORKER_TLS:
                if "worker-tls" in failing:
                    raise ValueError(f"nix build {attribute} failed")
                return dict(drvPath="/nix/store/worker-tls.drv"), "/nix/store/worker-tls"
            return None, "/nix/store/tools"

        with patch.object(sys, "argv", ["runtime_matrix.py", "--all"]), \
                patch.object(matrix, "git_common_dir", lambda: self.common), \
                patch.object(matrix, "git_ignored", lambda main: lambda path: 0), \
                patch.object(matrix, "preflight", checked), \
                patch.object(matrix.subprocess, "run", run), patch.object(matrix, "build", build), \
                patch.object(matrix, "nix_build", nix_build), \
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
        self.assertEqual(calls, dict(wrapper=[], preflight=[matrix.SCHEMA], builds=[], nix=[]))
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
        self.assertEqual(manifest["debugger"], "/nix/store/tools/bin/haproxy-test-gdb")
        self.assertEqual(manifest["guest_seconds"], {b: peer.guest_budget(b in ("fstack", "demikernel"), b == "tas",
                                                                          b == "caladan")["total"]
                                                     for b in matrix.BACKENDS})
        # Caladan's live worker-TLS probe: built once, in Caladan's closure only
        self.assertEqual(calls["nix"], [matrix.WORKER_TLS, matrix.TOOLS])
        self.assertEqual(manifest["worker_tls"], dict(attribute=matrix.WORKER_TLS, drvPath="/nix/store/worker-tls.drv",
                                                      output="/nix/store/worker-tls",
                                                      probe="/nix/store/worker-tls/bin/worker-tls-probe"))
        self.assertEqual(manifest["roots"]["caladan"][-1], "/nix/store/worker-tls")
        self.assertEqual([b for b, roots in manifest["roots"].items() if "/nix/store/worker-tls" in roots],
                         ["caladan"])
        self.assertEqual(manifest["matrix_plan"]["native_tls_checks"],
                         [dict(backend="caladan", workers=1), dict(backend="caladan", workers=2)])
        self.assertEqual(manifest["case_seconds"], {b: matrix.case_seconds(b) for b in matrix.BACKENDS})
        self.assertGreater(manifest["timeout"], manifest["matrix_plan"]["seconds"]["matrix_worst"])
        self.assertEqual(manifest["artifact_root"], str(self.main / ".cache/haproxy-mlx5/artifacts"))
        self.assertEqual(manifest["source"], matrix.source_hashes())
        self.assertEqual(matrix.policy(manifest["profile"], manifest["backends"], manifest["workers"]),
                         matrix.policy(manifest["profile"], list(matrix.BACKENDS), [1, 2]))

    def test_a_failed_probe_build_fails_caladan_only(self):
        code, run, calls = self.admit(failing=("worker-tls",))
        self.assertEqual(code, 0)
        manifest = json.loads((run / "run-manifest.json").read_text())
        self.assertEqual(list(manifest["build_failures"]), ["caladan"])
        self.assertIn(matrix.WORKER_TLS, manifest["build_failures"]["caladan"])
        self.assertIsNone(manifest["worker_tls"])
        self.assertEqual(sorted(manifest["builds"]), sorted(matrix.BACKENDS))

    def test_every_built_backend_is_selectable(self):
        for backend in build_matrix.BACKENDS:
            self.assertEqual(matrix.backend_name(backend), backend)
        with self.assertRaisesRegex(matrix.argparse.ArgumentTypeError, "never offered"):
            matrix.backend_name("iip")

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
                        matrix_plan=plan, test_python=sys.executable, debugger="/fake/haproxy-test-gdb",
                        worker_tls=dict(probe="/fake/worker-tls-probe"), timeout=3600, expires=time.time() + 3600,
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
                # the guest gets the staged debugger, and on Caladan the probe
                assert self.m["debugger"] == "/fake/haproxy-test-gdb", self.m
                assert self.m["worker_tls"] == (dict(probe="/fake/worker-tls-probe")
                                                if self.m["backend"] == "caladan" else None), self.m
                lifecycle = dict(stop=dict(passed=True))
                if self.m["backend"] in ("fstack", "demikernel"):
                    lifecycle["unsupported-owners"] = dict(passed=True, workers=2, rejection="rejected")
                if self.m["backend"] == "caladan":
                    # a probe or signal check that failed and a guest that did not say so
                    lifecycle["worker-tls"] = dict(passed=outcomes.get(key) != "tls")
                    lifecycle["kthread-signals"] = dict(passed=True)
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

    def test_new_backends_run_their_rejection_and_native_tls_checks(self):
        backends = ("mtcp", "ix", "demikernel", "caladan")
        code, result, leased, output = self.execute({}, backends)
        self.assertEqual((code, result["passed"]), (0, True))
        self.assertEqual(leased, ["mtcp-1", "mtcp-2", "ix-1", "ix-2", "demikernel-1", "caladan-1", "caladan-2"])
        self.assertEqual([(c["backend"], c["workers"]) for c in result["unsupported_owner_checks"]],
                         [("demikernel", 2)])
        self.assertEqual(result["native_tls_checks"],
                         [dict(backend="caladan", workers=n, passed=True, **{"worker-tls": True,
                                                                               "kthread-signals": True})
                          for n in (1, 2)])

    def test_a_failed_native_tls_check_fails_the_matrix(self):
        # even if the guest claimed success
        code, result, leased, output = self.execute({"caladan-2": "tls"}, ("linux", "caladan"))
        self.assertEqual((code, result["passed"]), (1, False))
        self.assertEqual([c["passed"] for c in result["native_tls_checks"]], [True, False])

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
        self.assertEqual(matrix.native_tls_checks(records), [])
        probe = dict(passed=True, verdict=guest.PROBE_PASSED, borrowers=[dict(index=0, migrations=16)])
        caladan = [dict(backend="caladan", workers=1, guest=dict(lifecycle={"worker-tls": probe})),
                   dict(backend="caladan", workers=2, guest=None)]
        # a missing check fails; a guest that never ran has none to report
        self.assertEqual(matrix.native_tls_checks(caladan),
                         [dict(backend="caladan", workers=1, passed=False,
                               **{"worker-tls": True, "kthread-signals": False})])
        with tempfile.TemporaryDirectory() as directory:
            record = dict(caladan[0], guest=dict(caladan[0]["guest"], cases=[]))
            matrix.write_case_results(directory, record, {}, dict(attribute=matrix.WORKER_TLS, output="/nix/store/w"))
            saved = json.loads((Path(directory) / "results/worker-tls.json").read_text())
            self.assertEqual((saved["worker_tls"], saved["worker_tls_build"]["output"]), (probe, "/nix/store/w"))
            self.assertEqual(saved["backend"], "caladan")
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
        self.assertNotIn("log", text)
        logged = peer.haproxy_config(1, "198.18.0.1", "198.18.0.2", log="127.0.0.1:5514")
        self.assertIn("defaults\n    log 127.0.0.1:5514 format raw local0 info\n", logged)
        self.assertEqual(logged.count("    option tcplog\n"), 2)
        self.assertEqual(logged.count("    option httplog\n"), 2)
        self.assertEqual(logged.count("    log-format \""), 4)
        # bytes from and to the client, termination state, timers and events
        for field in ("U=%U", "B=%B", "ts=%ts", "Tt=%Tt", "Tc=%Tc", "tevts=%[term_events]"):
            self.assertIn(field, peer.TCP_LOG_FORMAT)
            self.assertIn(field, peer.HTTP_LOG_FORMAT)
        for field in ("ts=%tsc", "TR=%TR", "Ta=%Ta", "ST=%ST", "%{+Q}r"):
            self.assertIn(field, peer.HTTP_LOG_FORMAT)
        # the targets the socket-mux validator rejects are never used
        for line in logged.splitlines():
            if line.startswith("    log "):
                self.assertNotRegex(line, r"stdout|stderr|fd@|ring@|backend@|tcp@")

    def test_slow_responses_outlast_the_vpp_timers_before_any_haproxy_timeout(self):
        timers = peer.VPP_TCP_TIMERS
        self.assertEqual(set(timers), {"closewait-time", "finwait2-time"})
        self.assertEqual(set(peer.VPP_TCP_DEFAULTS), set(timers))
        for name, seconds in timers.items():
            # whole seconds of at least one timer tick (tcp_cli.c, tw_timer_template.c), below VPP's default
            self.assertIs(type(seconds), int)
            self.assertGreaterEqual(seconds, 1)
            self.assertLess(seconds, peer.VPP_TCP_DEFAULTS[name])
        # the slow response clearly outlasts both timers
        self.assertGreaterEqual(peer.SLOW_SECONDS, 3 * max(timers.values()))
        self.assertEqual(peer.SLOW_SECONDS, (peer.SLOW_CHUNKS - 1) * peer.SLOW_PAUSE)
        # HAProxy's timeouts: only these, so 'timeout client-fin', 'server-fin', 'tunnel' and 'http-request'
        # fall back to them
        text = peer.haproxy_config(2, "198.18.0.1", "198.18.0.2", log="127.0.0.1:5514")
        timeouts = {name: int(value) for name, value in re.findall(r"^    timeout (\S+) (\d+)s$", text, re.M)}
        self.assertEqual(set(timeouts), {"connect", "client", "server"})
        self.assertEqual(len(re.findall(r"timeout", text)), 3)
        inactivity = min(timeouts["client"], timeouts["server"])
        deadlines = {name: seconds for name, _, seconds in peer.CASES}
        for name in peer.SLOW_CASES:
            # twice the slow response, and a stuck exchange ends by the client's deadline before any
            # HAProxy timeout could end it
            self.assertGreaterEqual(deadlines[name], 2 * peer.SLOW_SECONDS)
            self.assertLess(deadlines[name] + peer.CLIENT_GRACE, inactivity)
        self.assertLess(peer.SLOW_PAUSE * 10, inactivity)
        # with the half-closes, before the backpressure cases
        order = [c["name"] for c in peer.plan()]
        self.assertEqual(order[order.index("http-client-half-close") + 1:][:2], list(peer.SLOW_CASES))
        self.assertEqual([dict(c, seconds=None) for c in peer.plan() if c["name"] in peer.SLOW_CASES],
                         [dict(name=peer.SLOW_CASES[0], mode="tcp", seconds=None),
                          dict(name=peer.SLOW_CASES[1], mode="http", seconds=None)])

    def test_slow_readers_leave_the_transmit_buffer_queued_beyond_closewait_time(self):
        closewait = peer.VPP_TCP_TIMERS["closewait-time"]
        # VPP's default VCL transmit FIFO (vcl_cfg.c), which the harness's vcl.conf keeps
        self.assertEqual(peer.READER_QUEUED, 1 << 20)
        # draining it at the reader's rate takes three times VPP's drain bound after the close
        self.assertAlmostEqual(peer.READER_QUEUED / peer.READER_RATE, peer.READER_DRAIN, places=3)
        self.assertGreaterEqual(peer.READER_DRAIN, 3 * closewait)
        self.assertLessEqual(peer.READER_DRAIN, 4)
        # beyond the FIFO: more than the client's buffer (twice SO_RCVBUF in Linux) and one
        # HAProxy buffer (16 KiB), so that the FIFO is full when HAProxy closes; HAProxy closes
        # within a third of closewait-time
        self.assertGreater(peer.READER_EXTRA, 2 * peer.READER_RCVBUF + 16384 + 4 * peer.READER_READ)
        self.assertLess(peer.READER_EXTRA / peer.READER_RATE, closewait / 2)
        self.assertEqual(peer.READER_BYTES, peer.READER_QUEUED + peer.READER_EXTRA)
        self.assertAlmostEqual(peer.READER_SECONDS, peer.READER_BYTES / peer.READER_RATE)
        # the reader never pauses near closewait-time: its ACKs keep coming
        self.assertLess(peer.READER_READ / peer.READER_RATE, closewait / 50)
        text = peer.haproxy_config(2, "198.18.0.1", "198.18.0.2", log="127.0.0.1:5514")
        timeouts = {name: int(value) for name, value in re.findall(r"^    timeout (\S+) (\d+)s$", text, re.M)}
        inactivity = min(timeouts["client"], timeouts["server"])
        deadlines = {name: seconds for name, _, seconds in peer.CASES}
        for name in peer.READER_CASES:
            # twice the slow reading, and a stuck exchange ends by the client's deadline before any
            # HAProxy timeout ('timeout client-fin' falls back to 'timeout client') could end it
            self.assertGreaterEqual(deadlines[name], 2 * peer.READER_SECONDS)
            self.assertLess(deadlines[name] + peer.CLIENT_GRACE, inactivity)
        # after the slow responses, before the backpressure cases; TCP mode, then HTTP/1.1
        order = [c["name"] for c in peer.plan()]
        self.assertEqual(order[order.index(peer.SLOW_CASES[-1]) + 1:][:2], list(peer.READER_CASES))
        self.assertEqual([c["mode"] for c in peer.plan() if c["name"] in peer.READER_CASES], ["tcp", "http"])
        self.assertEqual(peer.half_close_plan()["readers"]["cases"], list(peer.READER_CASES))

    def test_vpp_startup_copy_sets_the_half_close_timers(self):
        with tempfile.TemporaryDirectory(prefix="hm-vpp-") as directory:
            out = Path(directory)
            # Knot's configuration, unchanged (a fake runtime path: nothing runs)
            _, _, daemon = configure("vpp", 2, out, dict(backendLibs="/nix/store/unit-test-vpp"))
            knot = out / "startup.conf"
            before = knot.read_text()
            argv, record = guest.vpp_startup(daemon, out)
            self.assertEqual(knot.read_text(), before)
            copy = out / "haproxy-vpp-startup.conf"
            self.assertEqual(argv, [daemon[0], "-c", str(copy)])
            self.assertEqual(copy.read_text(), before + "tcp { closewait-time 1 finwait2-time 1 }\n")
            self.assertEqual((record["configured"], record["defaults"]), (peer.VPP_TCP_TIMERS, peer.VPP_TCP_DEFAULTS))
            self.assertEqual((record["startup_sha256"], record["knot_startup_sha256"]), (sha(copy), sha(knot)))
            self.assertIn("1 s is the shortest meaningful value", record["reason"])
            # VPP parses 0 (tcp_cli.c) and only debug builds assert against a 0-tick timer
            self.assertIn("only rejects with an assertion of debug builds", record["reason"])
            self.assertNotRegex(record["reason"], r"refused|accepts")
            with self.assertRaisesRegex(Failure, "already configures VPP's TCP"):
                guest.vpp_startup([daemon[0], "-c", str(copy)], out)
            with self.assertRaisesRegex(Failure, "no startup configuration"):
                guest.vpp_startup([daemon[0]], out)
        # 'show tcp config' as format_tcp_cfg (tcp_cli.c) prints it
        shown = ("-----------\ntcp config\n-----------\nmax rx fifo size: 32m\n"
                 "close_wait time: {} sec\ntime_wait time: 10 sec\nfin_wait1 time: 60 sec\n"
                 "fin_wait2 time: {} sec\nlast_ack time: 30 sec\nfin_ack time: 30 sec\n")
        self.assertEqual(guest.vpp_tcp_in_force(shown.format(1, 1)), peer.VPP_TCP_TIMERS)
        self.assertEqual(guest.vpp_tcp_in_force(shown.format(2, 30)), peer.VPP_TCP_DEFAULTS)
        self.assertEqual(guest.vpp_tcp_in_force("unknown input"), {"closewait-time": None, "finwait2-time": None})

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
        """F-Stack's and Demikernel's rejected second owner comes right
        after the upstream, before HAProxy's first launch and any traffic;
        every case stalls."""
        self.assertEqual(guest.SINGLE_OWNER, ("fstack", "demikernel"))
        for backend in guest.SINGLE_OWNER:
            with self.subTest(backend=backend):
                self.rejection_before_the_first_launch(backend)

    def rejection_before_the_first_launch(self, backend):
        with tempfile.TemporaryDirectory() as directory:
            workload = guest.Workload(None, directory, python=sys.executable, binary="/bin/true", backend=backend,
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

    def test_an_interrupted_phase_is_reported_and_raised(self):
        """An Interrupted (a signal or the guest deadline) used to surface as
        KeyError: 'error' from the phase's own report."""
        with tempfile.TemporaryDirectory() as directory:
            workload = self.workload(directory)
            clock = [0.0]

            def interrupted(record):
                raise guest.Interrupted("guest case interrupted/deadline")

            def late(record):
                clock[0] += workload.budget["release"] + 1
                raise guest.Interrupted("guest case interrupted/deadline")

            with patch.object(guest.time, "monotonic", lambda: clock[0]), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(guest.Interrupted, "interrupted/deadline"):
                    workload.phase("stop", interrupted)
                with self.assertRaises(guest.Interrupted):
                    workload.phase("release", late)
            stop = workload.result["lifecycle"]["stop"]
            self.assertEqual((stop["passed"], stop["interrupted"]), (False, True))
            self.assertEqual(stop["error"], "interrupted: Interrupted: guest case interrupted/deadline")
            release = workload.result["lifecycle"]["release"]
            self.assertTrue(release["error"].startswith("interrupted: Interrupted: "))
            self.assertIn("beyond its", release["error"])

    def test_captures_are_not_counted_in_a_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            workload = self.workload(directory)
            clock = [0.0]

            def stuck(captured):
                def function(record):
                    # the phase's own work at its budget, and a capture
                    clock[0] += workload.budget["stop"] + captured
                    workload.diagnostics.seconds += peer.CAPTURE_SECONDS
                return function

            with patch.object(guest.time, "monotonic", lambda: clock[0]), contextlib.redirect_stdout(io.StringIO()):
                workload.phase("stop", stuck(peer.CAPTURE_SECONDS))
                workload.phase("restart-stop", stuck(peer.CAPTURE_SECONDS + 1))
            stop = workload.result["lifecycle"]["stop"]
            self.assertEqual((stop["passed"], stop["diagnostics_seconds"]), (True, peer.CAPTURE_SECONDS))
            again = workload.result["lifecycle"]["restart-stop"]
            self.assertFalse(again["passed"])
            self.assertRegex(again["error"], rf"^took {workload.budget['restart-stop'] + 1}(\.0)? s besides "
                             rf"{peer.CAPTURE_SECONDS}(\.0)? s of diagnostics, beyond its "
                             rf"{workload.budget['restart-stop']} s budget$")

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


def status_text(sigblk, cpus="2-3"):
    return f"Name:\thaproxy\nState:\tS (sleeping)\nSigBlk:\t{sigblk:016x}\nCpus_allowed_list:\t{cpus}\n"


def signal_mask(signals):
    return sum(1 << (sig - 1) for sig in signals)


# The signal masks of HAProxy's threads on Caladan (unit tests only, a fake
# /proc): the kernel never shows SIGKILL and SIGSTOP blocked, glibc never
# blocks its SIGCANCEL and SIGSETXID (32, 33), the executor's TLS donors
# block them too (raw rt_sigprocmask).
EVERY = set(range(1, 65)) - {9, 19}
GLIBC_EVERY = EVERY - {32, 33}
# the controller's mask while the owners run (03-owner-lifecycle.patch):
# SIGUSR1 and SIGUSR2 only; the kthreads': the start mask without them
CONTROLLER_MASK = signal_mask({10, 12})
KTHREAD_MASK = signal_mask(GLIBC_EVERY - {27, 7, 8, 4, 11, 10, 12})
DONOR_MASK = signal_mask(EVERY)
ZMQ_MASK = signal_mask(GLIBC_EVERY)


class GuestCommandTests(unittest.TestCase):
    """The guest's commands and arguments per backend, Caladan's live
    worker-TLS probe run against a fake iokerneld and a fake probe, its
    kthreads' signal check on a fake /proc, and the session log receiver in
    a network namespace with a faked setns: unit tests, no userspace stack,
    VM or namespace is involved."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hm-guest-")
        self.dir = Path(self.tmp.name)
        self.quiet = contextlib.redirect_stdout(io.StringIO())
        self.quiet.__enter__()

    def tearDown(self):
        self.quiet.__exit__(None, None, None)
        self.tmp.cleanup()

    # -- mTCP's namespace --------------------------------------------------

    def test_haproxy_runs_in_the_discovery_namespace_on_mtcp_only(self):
        self.assertEqual(guest.DISCOVERY, ("mtcp",))
        self.assertEqual(guest.haproxy_prefix([0, 1]), ["taskset", "-c", "0,1"])
        self.assertEqual(guest.haproxy_prefix([0], "knot-mtcp-0123456789ab"),
                         ["ip", "netns", "exec", "knot-mtcp-0123456789ab", "taskset", "-c", "0"])

    def test_a_namespace_socket_is_created_there_and_the_thread_returns(self):
        """setns is faked: entering a namespace needs privilege."""
        (self.dir / "knot-mtcp-x").write_bytes(b"")
        calls = []

        def setns(fd, kind):
            calls.append((os.readlink(f"/proc/self/fd/{fd}"), kind))

        with patch.object(guest.os, "setns", setns):
            sock = guest.namespace_socket("knot-mtcp-x", self.dir)
        with sock:
            self.assertEqual((sock.family, sock.type), (socket.AF_INET, socket.SOCK_DGRAM))
        self.assertEqual([kind for _, kind in calls], [os.CLONE_NEWNET, os.CLONE_NEWNET])
        # into the namespace, then back into the thread's own
        self.assertEqual(calls[0][0], str(self.dir / "knot-mtcp-x"))
        self.assertTrue(calls[1][0].startswith("net:["), calls)

        def refused(fd, kind):
            raise PermissionError("setns refused")

        with patch.object(guest.os, "setns", refused), self.assertRaises(PermissionError):
            guest.namespace_socket("knot-mtcp-x", self.dir)

    def test_the_session_log_receiver_lives_in_haproxys_namespace(self):
        made = []

        def namespace_socket(namespace):
            made.append(namespace)
            return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        with patch.object(guest, "namespace_socket", namespace_socket):
            workload = guest.Workload(None, self.dir, python=sys.executable, binary="/bin/true", backend="mtcp",
                                      owners=1, haproxy_address="127.0.0.1", peer_address="127.0.0.1",
                                      session_log=True, log_namespace="knot-mtcp-x",
                                      label="[unit test, faked namespace]")
            workload.start_diagnostics()
        try:
            self.assertEqual(made, ["knot-mtcp-x"])
            host, port = workload.receiver.target.split(":")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(b"session\n", (host, int(port)))
            wait_for(lambda: workload.receiver.counts["start"] == 1, 5)
        finally:
            workload.close()
        self.assertEqual(workload.result["session_log"]["namespace"], "knot-mtcp-x")
        # elsewhere the guest's own loopback, as before
        receiver = guest.LogReceiver(self.dir / "plain")
        self.assertNotIn("namespace", receiver.stop())

    # -- the guest's setup per backend ---------------------------------------

    def haproxy_guest(self, backend, workers):
        """A HaproxyGuest without Knot's provisioning (its identity guard and
        platform are left out), with a fake build."""
        out = self.dir / f"{backend}-{workers}"
        output, libs, dpdk = out / "haproxy", out / "libs", out / "dpdk"
        for path in (output / "bin", output / "share/haproxy", libs, dpdk / "lib"):
            path.mkdir(parents=True)
        (output / "bin/haproxy").write_bytes(b"fake HAProxy, unit test")
        (dpdk / "lib/librte_net_mlx5.so").write_bytes(b"")
        build = dict(backend=backend, backendLibs=str(libs), custom_dpdk=str(dpdk), version="3.2.0",
                     release_sha256="r", known_deviations=[], output=str(output),
                     executable=str(output / "bin/haproxy"), executable_sha256=sha(output / "bin/haproxy"))
        (output / "share/haproxy/build.json").write_text(json.dumps(build))
        g = guest.HaproxyGuest.__new__(guest.HaproxyGuest)
        g.m = dict(build=build, test_python=sys.executable, debugger=None, uuid="0" * 32)
        g.out, g.backend, g.workers, g.result, g.daemon = out, backend, workers, {}, None
        g.peer, g.discovery = "haproxy-peer-x", "knot-mtcp-x"
        g.rejects, g.watched = backend in guest.SINGLE_OWNER, backend in guest.WATCHED
        g.native_tls = backend in guest.NATIVE_TLS
        g.order = []
        g.platform = lambda: g.order.append("platform")

        def start_daemon(argv, cpu, env, build):
            g.order.append("daemon")
            g.daemon_argv = argv
            g.daemon = dict(pid=0, log="fake")

        g.start_daemon = start_daemon
        g.worker_tls_phase = lambda build, env: g.order.append("worker-tls")
        return g

    def test_the_setup_of_every_backend(self):
        for backend in matrix.BACKENDS:
            for workers in matrix.WORKERS_BY_BACKEND[backend]:
                with self.subTest(backend=backend, workers=workers):
                    g = self.haproxy_guest(backend, workers)
                    arguments = g.setup()
                    cpus = ",".join(map(str, roles(backend, workers)["target"]))
                    namespace = "knot-mtcp-x" if backend == "mtcp" else None
                    self.assertEqual(arguments["haproxy_prefix"],
                                     (["ip", "netns", "exec", namespace] if namespace else [])
                                     + ["taskset", "-c", cpus])
                    self.assertEqual(arguments["log_namespace"], namespace)
                    self.assertEqual(arguments["session_log"], True)
                    self.assertEqual(arguments["native_tls"], backend == "caladan")
                    self.assertEqual(arguments["reject_rule"],
                                     (guest.OWNER_TAG, guest.FSTACK_OWNER_RULE)
                                     if backend in ("fstack", "demikernel") else None)
                    self.assertEqual(arguments["daemon"], g.daemon if backend == "tas" else None)
                    # the peers stay in the peer namespace, on the peer CPUs
                    self.assertEqual(arguments["upstream_prefix"],
                                     ["ip", "netns", "exec", "haproxy-peer-x", "taskset", "-c", guest.UPSTREAM_CPUS])
                    self.assertEqual(arguments["client_prefix"],
                                     ["ip", "netns", "exec", "haproxy-peer-x", "taskset", "-c", guest.CLIENT_CPUS])
                    # the probe before HAProxy's own daemon, on Caladan only
                    daemon = backend in ("tas", "vpp", "caladan")
                    self.assertEqual(g.order, ["platform"] + (["worker-tls"] if backend == "caladan" else [])
                                     + (["daemon"] if daemon else []))
                    env, extra = arguments["haproxy_env"], arguments["extra"]
                    if backend == "mtcp":
                        # one mTCP core per owner
                        config = (g.out / "mtcp.conf").read_text()
                        self.assertIn(f"num_cores = {workers}\n", config)
                        self.assertEqual(extra, ["--mtcp-config", str(g.out / "mtcp.conf")])
                        self.assertEqual(g.result["native"]["namespace"], "knot-mtcp-x")
                    elif backend == "ix":
                        self.assertIn(f"cpu=[{cpus}]\n", (g.out / "ix.cfg").read_text())
                        self.assertEqual(extra, ["--config", str(g.out / "ix.cfg")])
                    elif backend == "demikernel":
                        self.assertEqual({k: env[k] for k in ("LIBOS", "CONFIG_PATH", "MTU", "MSS")},
                                         dict(LIBOS="catnip", CONFIG_PATH=str(g.out / "catnip.yaml"), MTU="1500",
                                              MSS="1460"))
                        self.assertEqual(extra, [])
                    elif backend == "caladan":
                        config = (g.out / "runtime.config").read_text()
                        for key in ("runtime_kthreads", "runtime_guaranteed_kthreads", "runtime_spinning_kthreads"):
                            self.assertIn(f"{key} {workers}\n", config)
                        self.assertEqual(extra, ["--config", str(g.out / "runtime.config")])
                        self.assertEqual(g.daemon_argv, [str(g.out / "libs/bin/iokerneld"), "ias", "noht",
                                                         f"0-{workers + 1}", "nicpci", "0000:00:03.0"])
                    if backend != "mtcp":
                        self.assertNotIn("namespace", g.result["native"])

    def test_the_vf_address_query_runs_in_the_discovery_namespace_on_mtcp_only(self):
        """The guest's query and its INET socket scan are faked: on mTCP,
        Knot moves enp0s3 into its discovery namespace."""
        for backend, prefix in (("mtcp", ["ip", "netns", "exec", "knot-mtcp-x"]), ("ix", [])):
            with self.subTest(backend=backend):
                g = self.haproxy_guest(backend, 1)
                queries = []
                g.query = lambda argv: queries.append(argv) or "[]"
                with patch.object(guest.mlx5_guest, "net_sockets", lambda pid: []):
                    evidence = g.data_evidence(os.getpid())
                self.assertEqual(queries, [[*prefix, "ip", "-j", "addr", "show", "dev", "enp0s3"]])
                self.assertEqual((evidence["addresses"], evidence["kernel_inet_descriptors"]), ([], []))

    def test_caladans_iokerneld_runs_on_its_helper_and_target_cpus(self):
        g = self.haproxy_guest("caladan", 2)
        started = []

        class FakeCommands:
            deadline = time.monotonic() + 30

            def start(self, argv, name, env=None):
                started.append(argv)
                log = g.out / "fake-daemon.log"
                log.write_text("main: core 1 running dataplane. [Ctrl+C to quit]\n")
                proc = FakeProcess()
                proc.pid = 4242
                return proc, log

        g.cmd = FakeCommands()
        guest.HaproxyGuest.start_daemon(g, ["iokerneld", "ias"], roles("caladan", 2), {}, g.m["build"])
        self.assertEqual(started, [["taskset", "-c", "0,1,2,3", "iokerneld", "ias"]])
        self.assertEqual(g.result["daemon"]["argv"], ["iokerneld", "ias"])

    # -- Caladan's kthreads --------------------------------------------------

    def fake_proc(self, threads):
        root = self.dir / "proc"
        for tid, mask in threads.items():
            task = root / "100/task" / str(tid)
            task.mkdir(parents=True)
            if mask is not None:
                (task / "status").write_text(status_text(mask))
        return root

    def test_kthreads_must_receive_caladans_preemption_signals(self):
        haproxy = {100: CONTROLLER_MASK, 101: KTHREAD_MASK, 102: KTHREAD_MASK, 103: DONOR_MASK,
                   104: DONOR_MASK, 105: ZMQ_MASK, 106: ZMQ_MASK}
        evidence, problems = guest.caladan_kthreads(100, 2, self.fake_proc(haproxy))
        self.assertEqual(problems, [])
        self.assertEqual(evidence["kthreads"], [101, 102])
        self.assertEqual([t["role"] for t in evidence["threads"]],
                         ["controller", "kthread", "kthread"] + 4 * ["helper (blocks every signal)"])
        self.assertEqual(evidence["threads"][0]["preemption_blocked"], ["SIGUSR1", "SIGUSR2"])
        self.assertEqual(evidence["threads"][1]["cpus_allowed"], "2-3")
        cases = {
            "blocks SIGUSR2": {**haproxy, 102: KTHREAD_MASK | signal_mask({12})},
            "blocks SIGUSR1 and SIGUSR2": {**haproxy, 101: KTHREAD_MASK | signal_mask({10, 12})},
            "instead of Caladan's 2 kthreads": {**haproxy, 102: None},
            "does not block SIGUSR1 and SIGUSR2": {**haproxy, 100: 0},
            "fewer than the 2 owners' TLS donors": {100: CONTROLLER_MASK, 101: KTHREAD_MASK, 102: KTHREAD_MASK,
                                                     103: DONOR_MASK},
        }
        for expected, threads in cases.items():
            with self.subTest(expected=expected):
                shutil.rmtree(self.dir / "proc", ignore_errors=True)
                _, problems = guest.caladan_kthreads(100, 2, self.fake_proc(threads))
                self.assertTrue(any(expected in problem for problem in problems), problems)
        # a kthread that blocks every signal is no kthread: the count shows it
        shutil.rmtree(self.dir / "proc")
        _, problems = guest.caladan_kthreads(100, 2, self.fake_proc({**haproxy, 102: DONOR_MASK}))
        self.assertEqual(problems, ["1 threads besides the controller and the helpers blocking every signal, "
                                    "instead of Caladan's 2 kthreads"])

    def test_the_kthread_check_runs_on_the_running_haproxy(self):
        workload = guest.Workload(None, self.dir, python=sys.executable, binary="/bin/true", backend="caladan",
                                  owners=2, haproxy_address="127.0.0.1", peer_address="127.0.0.1", native_tls=True,
                                  label="[unit test, fake HAProxy process]")
        self.assertEqual(workload.budget["kthread-signals"], peer.STEP_SECONDS)
        state = dict(proc=FakeProcess(), log=self.dir / "log")
        state["proc"].pid = 100
        found = (dict(pid=100, kthreads=[101]), ["kthread 101 blocks SIGUSR1 (SigBlk 0)"])
        with patch.object(guest, "caladan_kthreads", lambda pid, owners: found):
            workload.phase("kthread-signals", workload.kthread_signals, state)
        record = workload.result["lifecycle"]["kthread-signals"]
        self.assertEqual((record["passed"], record["kthreads"]), (False, [101]))
        self.assertIn("kthread 101 blocks SIGUSR1", record["error"])
        exited = dict(state, proc=FakeProcess(exits_after=0))
        workload.phase("kthread-signals", workload.kthread_signals, exited)
        self.assertIn("already exited", workload.result["lifecycle"]["kthread-signals"]["error"])

    def test_the_kthread_check_comes_after_the_cases_and_before_the_stop(self):
        workload = guest.Workload(None, self.dir, python=sys.executable, binary="/bin/true", backend="caladan",
                                  owners=1, haproxy_address="127.0.0.1", peer_address="127.0.0.1", native_tls=True,
                                  counters=lambda: {}, label="[unit test, fake HAProxy process]")
        order = []

        def step(name):
            def function(record, *args):
                order.append(name)
                return True
            return function

        def launch(record, name, config):
            order.append(name)
            return dict(proc=FakeProcess(), log=self.dir / "log")

        def traffic(state, cases):
            order.append("traffic")
            return [dict(name=c["name"], passed=True, run=True) for c in cases]

        def run_case(state, case, seconds, budget=None):
            order.append(case["name"])
            return dict(name=case["name"], passed=True, run=True)

        with patch.object(workload, "start_upstream", step("upstream-start")), \
                patch.object(workload, "launch", launch), patch.object(workload, "traffic", traffic), \
                patch.object(workload, "data_path", step("data-path")), \
                patch.object(workload, "kthread_signals", step("kthread-signals")), \
                patch.object(workload, "stop", step("stop")), patch.object(workload, "release", step("release")), \
                patch.object(workload, "run_case", run_case), \
                patch.object(workload, "stop_upstream", step("upstream-stop")):
            self.assertTrue(workload.run())
        self.assertEqual(order, ["upstream-start", "haproxy", "traffic", "data-path", "kthread-signals", "stop",
                                 "release", "haproxy-restart", "restart-exchange", "stop", "release",
                                 "upstream-stop"])
        # a failed probe in the setup fails the guest
        workload.result["lifecycle"]["worker-tls"] = dict(passed=False)
        with patch.object(workload, "start_upstream", step("upstream-start")), \
                patch.object(workload, "launch", launch), patch.object(workload, "traffic", traffic), \
                patch.object(workload, "data_path", step("data-path")), \
                patch.object(workload, "kthread_signals", step("kthread-signals")), \
                patch.object(workload, "stop", step("stop")), patch.object(workload, "release", step("release")), \
                patch.object(workload, "run_case", run_case), \
                patch.object(workload, "stop_upstream", step("upstream-stop")):
            self.assertFalse(workload.run())

    # -- Caladan's live worker-TLS probe, against fakes ----------------------

    def test_probe_verdict(self):
        line = ("borrower {}: 17 wakes, {} migrations over 2 kthreads, 0 stale sched_getcpu, donor 4{} "
                "{}\n")
        passed = ("LIVE: 2 borrowers\n" + line.format(0, 16, 0, "released after join")
                  + line.format(1, 17, 1, "released after join") + guest.PROBE_PASSED + "\n")
        borrowers, problems = guest.probe_verdict(passed, 0)
        self.assertEqual(problems, [])
        self.assertEqual([(b["index"], b["migrations"], b["kthreads"], b["donor"], b["released"], b["failure"])
                          for b in borrowers], [(0, 16, 2, 40, True, None), (1, 17, 2, 41, True, None)])
        failed = (line.format(0, 16, 0, "released after join")
                  + line.format(1, 16, 1, "NOT released, line 140: fs0() == tp")
                  + "FAIL (LIVE) worker-tls-probe\n")
        _, problems = guest.probe_verdict(failed, 1)
        self.assertEqual(problems[:2], ["exit status 1", f"no '{guest.PROBE_PASSED}'"])
        self.assertIn("borrower 1: 16 migrations over 2 kthreads (at least 16 over 2 wanted), donor NOT "
                      "released, line 140: fs0() == tp", problems[2])
        # fewer migrations than asked for, one borrower missing, or no output
        few = line.format(0, 9, 0, "released after join") + guest.PROBE_PASSED + "\n"
        _, problems = guest.probe_verdict(few, 0)
        self.assertEqual(problems[0], "1 borrower reports instead of 2")
        self.assertIn("borrower 0: 9 migrations", problems[1])
        self.assertEqual(guest.probe_verdict("", 0)[1], [f"no '{guest.PROBE_PASSED}'",
                                                          "0 borrower reports instead of 2"])

    def fake_build(self, daemon_mode, probe_mode):
        """A fake Caladan build: bin/iokerneld prints 'running dataplane'
        ('ready'), never does ('silent') or exits ('exits'); and a fake
        probe that passes ('pass'), fails ('fail'), hangs ('hang') or passes
        with too few migrations ('few')."""
        root = self.dir / f"{daemon_mode}-{probe_mode}"
        (root / "libs/bin").mkdir(parents=True)
        daemon = {"ready": "print('main: core 1 running dataplane. [Ctrl+C to quit]', flush=True)\n"
                           "time.sleep(60)\n",
                  "silent": "time.sleep(60)\n", "exits": "sys.exit(3)\n"}[daemon_mode]
        line = "borrower {}: 17 wakes, {} migrations over 2 kthreads, 0 stale sched_getcpu, donor 7{} {}"
        probe = {"pass": [line.format(0, 16, 0, "released after join"), line.format(1, 16, 1, "released after join"),
                          guest.PROBE_PASSED],
                 "few": [line.format(0, 3, 0, "released after join"), line.format(1, 16, 1, "released after join"),
                         guest.PROBE_PASSED],
                 "fail": [line.format(0, 16, 0, "NOT released"), line.format(1, 16, 1, "released after join"),
                          "FAIL (LIVE) worker-tls-probe"],
                 "hang": []}[probe_mode]
        body = {"pass": "sys.exit(0)\n", "few": "sys.exit(0)\n", "fail": "sys.exit(1)\n",
                "hang": "time.sleep(60)\n"}[probe_mode]
        for path, text in ((root / "libs/bin/iokerneld", daemon),
                           (root / "worker-tls/bin/worker-tls-probe",
                            "".join(f"print({entry!r}, flush=True)\n" for entry in probe) + body)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"#!{sys.executable} -I\n# fake, unit test only\nimport sys, time\n" + text)
            path.chmod(0o755)
        build = dict(backend="caladan", backendLibs=str(root / "libs"))
        probe = dict(attribute=matrix.WORKER_TLS, output=str(root / "worker-tls"),
                     probe=str(root / "worker-tls/bin/worker-tls-probe"))
        return root, build, probe

    def run_probe(self, daemon_mode, probe_mode):
        root, build, probe = self.fake_build(daemon_mode, probe_mode)
        out = root / "out"
        out.mkdir()
        cmd = Commands(out, time.monotonic() + 60)
        record, error = {}, None
        # a stuck probe gets the probe's real arguments, but a short wait
        deadline = 0.5 if probe_mode == "hang" else peer.TLS_DEADLINE
        try:
            with patch.object(peer, "TLS_START_SECONDS", 0.5), patch.object(peer, "TLS_DEADLINE", deadline), \
                    patch.object(peer, "TLS_RELEASE_SECONDS", 0.25), patch.object(peer, "TLS_DAEMON_SECONDS", 3), \
                    patch.object(peer, "SIGNAL_WAIT", 0.5):
                guest.worker_tls(cmd, out, probe, build, dict(os.environ), record, pin=lambda cpus: [])
        except Failure as failure:
            error = str(failure)
        finally:
            # the probe's iokerneld is stopped before the call returns
            daemons = [proc for proc, _ in cmd.owned if "iokerneld" in proc.args[0]]
            alive = [proc.args for proc in daemons if proc.poll() is None]
            cmd.cleanup()
        self.assertEqual(alive, [])
        self.assertTrue(record["daemon_stopped"])
        return out, record, error

    def test_the_probe_runs_on_knots_two_owner_caladan_configuration(self):
        out, record, error = self.run_probe("ready", "pass")
        self.assertIsNone(error)
        config = out / "worker-tls/runtime.config"
        for key in ("runtime_kthreads", "runtime_guaranteed_kthreads", "runtime_spinning_kthreads"):
            self.assertIn(f"{key} 2\n", config.read_text())
        self.assertEqual(record["argv"], [record["probe"], "2", "16", "4", "20", "--", "--config", str(config)])
        self.assertEqual(record["daemon"]["argv"][1:], ["ias", "noht", "0-3", "nicpci", "0000:00:03.0"])
        self.assertEqual(record["cpu_roles"]["target"], [2, 3])
        self.assertEqual((record["returncode"], record["verdict"]), (0, guest.PROBE_PASSED))
        self.assertEqual([b["migrations"] for b in record["borrowers"]], [16, 16])
        self.assertEqual(record["build"]["attribute"], matrix.WORKER_TLS)
        self.assertEqual(record["probe_sha256"], sha(record["probe"]))

    def test_a_failing_or_stuck_probe_or_daemon_fails_the_check(self):
        for daemon_mode, probe_mode, expected in (
                ("ready", "fail", "donor NOT released"), ("ready", "few", "borrower 0: 3 migrations"),
                ("ready", "hang", "the worker-TLS probe outlived its 1.5 s"),
                ("silent", "pass", "printed no 'running dataplane' within 3 s"),
                ("exits", "pass", "exited with status 3 before 'running dataplane'")):
            with self.subTest(daemon=daemon_mode, probe=probe_mode):
                _, record, error = self.run_probe(daemon_mode, probe_mode)
                self.assertIn(expected, error or "")
                self.assertNotIn("verdict", record)

    def test_a_missing_probe_fails_the_check(self):
        for probe, expected in ((None, "no live worker-TLS probe"),
                                (dict(probe=str(self.dir / "missing")), "is missing")):
            with self.subTest(probe=probe), self.assertRaisesRegex(Failure, expected):
                guest.worker_tls(None, self.dir, probe, {}, {}, {})

    def test_the_probe_check_has_its_own_budget_within_the_setup(self):
        g = self.haproxy_guest("caladan", 1)
        g.budget = peer.guest_budget(native_tls=True)
        g.work_end = time.monotonic() + 3600
        g.cmd = type("FakeCommands", (), {})()
        setup_deadline = g.cmd.deadline = time.monotonic() + 10
        given = []

        def failing(cmd, out, probe, build, env, record):
            given.append(cmd.deadline - time.monotonic())
            record["daemon_stopped"] = True
            raise Failure("the worker-TLS probe failed: borrower 0: 3 migrations")

        with patch.object(guest, "worker_tls", failing):
            guest.HaproxyGuest.worker_tls_phase(g, {}, {})
        record = g.result["lifecycle"]["worker-tls"]
        self.assertEqual((record["passed"], record["budget"]), (False, peer.tls_probe_bound()))
        self.assertIn("3 migrations", record["error"])
        # the probe's own deadline, then the setup's back with the probe's time
        self.assertAlmostEqual(given[0], peer.tls_probe_bound() - peer.STEP_SECONDS, delta=1)
        self.assertAlmostEqual(g.cmd.deadline, setup_deadline + record["seconds"], delta=0.01)

        def stuck(cmd, out, probe, build, env, record):
            record["daemon_stopped"] = False
            raise Failure("command timed out")

        with patch.object(guest, "worker_tls", stuck), self.assertRaisesRegex(Failure, "may still run"):
            guest.HaproxyGuest.worker_tls_phase(g, {}, {})
        with patch.object(guest, "worker_tls", lambda *args: args[-1].update(daemon_stopped=True)):
            guest.HaproxyGuest.worker_tls_phase(g, {}, {})
        self.assertTrue(g.result["lifecycle"]["worker-tls"]["passed"])


# A fake debugger (unit tests only): reports the process it was given, then
# exits 0 ('ok'), fails ('fail'), hangs ignoring SIGTERM ('hang'), or stops
# its process and hangs ('stop-and-hang', as a debugger killed mid-attach).
FAKE_DEBUGGER = """import os, signal, sys, time
mode, pid = sys.argv[1], int(sys.argv[sys.argv.index("-p") + 1])
print("[fake debugger, unit test] attached to", pid, flush=True)
print("Thread 1 (LWP %d)" % pid, flush=True)
print("#0  fake_frame ()", flush=True)
if mode == "fail":
    sys.exit(1)
if mode in ("hang", "stop-and-hang"):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if mode == "stop-and-hang":
        os.kill(pid, signal.SIGSTOP)
    time.sleep(60)
"""

# A fake TAS daemon (unit tests only): names its slow-path thread, prints
# four slow-path stats lines, then falls silent as a stopped slow path does.
FAKE_DAEMON = """import os, time
print("slow_thread=%d" % os.getpid(), flush=True)
for i in range(4):
    print("stats: drops=0(0) k_rexmit=0(0) ecn=0(0) acks=%d(1)" % i, flush=True)
    time.sleep(0.1)
time.sleep(60)
"""

# A fake HAProxy stuck at stop (unit tests only): ignores SIGTERM and SIGINT.
FAKE_STUCK = """import signal, time
for sig in (signal.SIGTERM, signal.SIGINT):
    signal.signal(sig, signal.SIG_IGN)
print("ready", flush=True)
time.sleep(60)
"""


def wait_for(predicate, seconds=10):
    end = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= end:
            raise AssertionError("timed out waiting")
        time.sleep(0.05)


class DiagnosticsTests(unittest.TestCase):
    """runtime_guest's diagnostics with fake debuggers, a fake TAS daemon and
    a fake stuck HAProxy (local Python processes): never hardware evidence."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hm-diag-")
        self.dir = Path(self.tmp.name)
        self.cmd = Commands(self.dir, time.monotonic() + 300)
        (self.dir / "fake_debugger.py").write_text(FAKE_DEBUGGER)
        self.quiet = contextlib.redirect_stdout(io.StringIO())
        self.quiet.__enter__()

    def tearDown(self):
        self.quiet.__exit__(None, None, None)
        self.cmd.cleanup()
        self.tmp.cleanup()

    def debugger(self, mode):
        return [sys.executable, "-I", str(self.dir / "fake_debugger.py"), mode]

    def process(self, code, name, ready=None):
        proc, log = self.cmd.start([sys.executable, "-I", "-c", code], name)
        if ready:
            wait_for(lambda: ready in log.read_text())
        return proc, log

    def workload(self, **options):
        return guest.Workload(self.cmd, self.dir, python=sys.executable, binary="/bin/true", backend="tas",
                              owners=1, haproxy_address="127.0.0.1", peer_address="127.0.0.1",
                              label="[unit test, fake processes]", **options)

    def test_slow_path_watcher_notes_one_stall_after_the_first_line(self):
        log = self.dir / "daemon.log"
        log.write_text("EAL: probing\nslow_thread=7\n")
        clock, events = [0.0], []
        watcher = guest.SlowPathWatcher(log, events.append, stall=4, clock=lambda: clock[0])

        def advance(seconds, text=""):
            clock[0] += seconds
            with log.open("a") as handle:
                handle.write(text)
            return watcher.check()

        # silent before its first stats line: not armed
        self.assertIsNone(advance(10))
        stats = "stats: drops=0(0) k_rexmit=0(0) ecn=0(0) acks=1(1)\n"
        for _ in range(5):
            self.assertIsNone(advance(1, stats))
        # a line split across two reads counts once
        self.assertIsNone(advance(1, stats[:9]))
        self.assertIsNone(advance(1, stats[9:]))
        self.assertEqual(watcher.lines, 6)
        self.assertIsNone(advance(3.9))
        event = advance(0.2)
        self.assertEqual((event["stats_lines"], event["threshold"]), (6, 4))
        self.assertGreaterEqual(event["silent_for"], 4)
        self.assertIn("acks=1(1)", event["last_line"])
        # reported once; a later line is recorded as the resumption
        self.assertIsNone(advance(30))
        self.assertIsNone(advance(1, stats))
        self.assertEqual(events, [event])
        self.assertEqual(event["resumed_after"], 35.1)
        self.assertEqual(watcher.stop()["stall"], event)

    def test_slow_path_watcher_thread_survives_a_failing_callback(self):
        log = self.dir / "daemon.log"
        log.write_text("stats: drops=0(0)\n")

        def failing(event):
            raise RuntimeError("callback failure")

        watcher = guest.SlowPathWatcher(log, failing, stall=0.3, poll=0.05)
        watcher.start()
        wait_for(lambda: watcher.event is not None, 5)
        summary = watcher.stop()
        self.assertFalse(watcher.is_alive())
        self.assertIn("RuntimeError: callback failure", summary["stall"]["error"])
        self.assertIsNone(summary["error"])

    def test_captures_are_bounded_isolated_and_leave_the_process_running(self):
        target, _ = self.process("import time; time.sleep(60)", "target")
        with patch.object(peer, "GDB_SECONDS", 1):
            bound = peer.STEP_SECONDS + peer.GDB_SECONDS + 2 * peer.DEBUGGER_SIGNAL_WAIT + peer.REAP_SECONDS
            for mode, expected in (("ok", "exit status 0"), ("fail", "exit status 1"),
                                   ("hang", "command timed out"), ("stop-and-hang", "command timed out"),
                                   ("missing", None)):
                with self.subTest(mode=mode):
                    debugger = ["/nonexistent/gdb"] if mode == "missing" else self.debugger(mode)
                    diagnostics = guest.Diagnostics(self.cmd, self.dir / mode, debugger, dict(haproxy=1))
                    started = time.monotonic()
                    record = diagnostics.capture("haproxy", target.pid, [mode], "unit-test")
                    self.assertLessEqual(time.monotonic() - started, bound)
                    self.assertLessEqual(record["seconds"], bound)
                    self.assertAlmostEqual(diagnostics.seconds, record["seconds"], places=2)
                    # the process still runs, not stopped
                    self.assertIsNone(target.poll())
                    wait_for(lambda: not guest.stopped(target.pid), 2)
                    snapshot = json.loads(Path(record["threads"]).read_text())
                    self.assertEqual(snapshot["threads"][0]["tid"], target.pid)
                    self.assertIn("cpu_ticks_between_samples", snapshot["threads"][0])
                    for name in ("stat", "status", "wchan", "syscall"):
                        self.assertIn(name, snapshot["threads"][0])
                    if expected is None:
                        self.assertIn("FileNotFoundError", record["error"])
                    else:
                        self.assertIn(expected, record["debugger"])
                        self.assertIn(f"attached to {target.pid}", Path(record["backtraces"]).read_text())
                        self.assertIn("-p", record["debugger_argv"])
                    if mode.endswith("hang"):
                        self.assertIn("stopped after 1 s", record["debugger"])
                    self.assertEqual(record.get("continued", False), mode == "stop-and-hang")
                    # the allowance is spent: no further capture
                    self.assertIsNone(diagnostics.capture("haproxy", target.pid, [mode], "unit-test"))
                    self.assertIsNone(diagnostics.capture("daemon", target.pid, [mode], "unit-test"))
        # a process that no longer exists: recorded, not raised
        diagnostics = guest.Diagnostics(self.cmd, self.dir / "gone", self.debugger("ok"))
        record = diagnostics.capture("haproxy", 2 ** 22 + 1, ["gone"], "unit-test")
        self.assertTrue(record["threads"].startswith("<"))

    def test_a_stop_timeout_captures_haproxy_before_the_kill(self):
        workload = self.workload(debugger=self.debugger("ok"))
        proc, log = self.process(FAKE_STUCK, "fake-haproxy", ready="ready")
        state = dict(name="haproxy", proc=proc, log=log, manager=None)
        with patch.object(peer, "STOP_SECONDS", 0.5), patch.object(peer, "SIGNAL_WAIT", 0.5):
            workload.phase("stop", workload.stop, state, guest.signal.SIGTERM)
        stop = workload.result["lifecycle"]["stop"]
        self.assertFalse(stop["passed"])
        self.assertIn("command timed out", stop["error"])
        self.assertNotIn("budget", stop["error"])
        capture, = stop["diagnostics"]
        self.assertEqual((capture["kind"], capture["pid"], capture["label"]), ("haproxy", proc.pid, "haproxy-stop"))
        self.assertEqual(capture["reasons"], ["no exit within 0.5 s of SIGTERM"])
        self.assertEqual(stop["diagnostics_seconds"], capture["seconds"])
        # captured while it still ran, killed afterwards
        snapshot = json.loads(Path(capture["threads"]).read_text())
        self.assertIn(snapshot["threads"][0]["state"], ("S", "R"))
        self.assertIn(f"attached to {proc.pid}", Path(capture["backtraces"]).read_text())
        self.assertIsNotNone(proc.poll())
        # the allowance is spent: a second stuck stop is not captured
        again, log = self.process(FAKE_STUCK, "fake-haproxy", ready="ready")
        with patch.object(peer, "STOP_SECONDS", 0.5), patch.object(peer, "SIGNAL_WAIT", 0.5):
            workload.phase("restart-stop", workload.stop, dict(state, proc=again, log=log), guest.signal.SIGINT)
        self.assertNotIn("diagnostics", workload.result["lifecycle"]["restart-stop"])
        self.assertIsNotNone(again.poll())

    def test_the_tas_daemon_is_captured_after_a_stall_and_the_first_failure(self):
        log = self.dir / "fake-daemon.log"
        with log.open("wb") as output:
            daemon = subprocess.Popen([sys.executable, "-I", "-c", FAKE_DAEMON], stdout=output)
        try:
            workload = self.workload(debugger=self.debugger("ok"), daemon=dict(pid=daemon.pid, log=log))
            self.assertEqual(workload.diagnostics.allowance, dict(haproxy=1, daemon=2))
            self.assertEqual(workload.budget["diagnostics"], 3 * peer.CAPTURE_SECONDS)
            with patch.object(peer, "STALL_SECONDS", 0.6):
                workload.start_diagnostics()
            wait_for(lambda: workload.diagnostics.pending, 10)
            note = workload.diagnostics.records[0]
            self.assertEqual((note["kind"], note["reason"]), ("note", "slow-path-stalled"))
            self.assertEqual(note["event"]["stats_lines"], 4)
            # the watcher took a /proc snapshot at once, naming the slow path
            noted = json.loads(Path(note["threads"]).read_text())
            self.assertEqual([t.get("role") for t in noted["threads"] if t["tid"] == daemon.pid],
                             ["slow path (slow_thread)"])
            # captured at the next case boundary, then at the first failure
            passed = dict(name="case-a", run=True, passed=True)
            self.assertGreater(workload.after_case(passed), 0)
            self.assertEqual(passed["diagnostics"][0]["reasons"], ["slow-path-stalled"])
            not_run = dict(name="case-b", run=False, passed=False)
            self.assertEqual(workload.after_case(not_run), 0)
            failed = dict(name="case-c", run=True, passed=False)
            self.assertGreater(workload.after_case(failed), 0)
            capture, = failed["diagnostics"]
            self.assertEqual((capture["kind"], capture["reasons"]), ("daemon", ["first failing case case-c"]))
            self.assertIn(f"attached to {daemon.pid}", Path(capture["backtraces"]).read_text())
            later = dict(name="case-d", run=True, passed=False)
            self.assertEqual(workload.after_case(later), 0)
            # a later lifecycle timeout: HAProxy only, the daemon's are spent
            stuck, _ = self.process("import time; time.sleep(60)", "fake-haproxy")
            captures = workload.stuck("no exit within 15 s of SIGTERM", stuck, "haproxy-stop")
            self.assertEqual([c["kind"] for c in captures], ["haproxy"])
            self.assertIsNone(daemon.poll())
            self.assertFalse(guest.stopped(daemon.pid))
            workload.close()
            summary = workload.result["diagnostics"]
            self.assertEqual(summary["allowance_left"], dict(haproxy=0, daemon=0))
            self.assertEqual([r["kind"] for r in summary["records"]], ["note", "daemon", "daemon", "haproxy"])
            self.assertEqual(workload.result["slow_path"]["stall"]["stats_lines"], 4)
        finally:
            daemon.kill()
            daemon.wait()

    def test_a_lifecycle_timeout_takes_the_daemon_capture_left(self):
        log = self.dir / "quiet-daemon.log"
        log.write_text("slow_thread=1\n")
        target, _ = self.process("import time; time.sleep(60)", "fake-daemon")
        workload = self.workload(daemon=dict(pid=target.pid, log=log))
        stuck, _ = self.process("import time; time.sleep(60)", "fake-haproxy")
        captures = workload.stuck("no evalsync readiness within 40 s", stuck, "haproxy-ready")
        self.assertEqual([(c["kind"], c["reasons"]) for c in captures],
                         [("haproxy", ["no evalsync readiness within 40 s"]),
                          ("daemon", ["no evalsync readiness within 40 s"])])
        self.assertEqual(captures[0]["debugger"], "no debugger: /proc state only")
        # the first failing case after it is not captured again
        self.assertEqual(workload.after_case(dict(name="x", run=True, passed=False)), 0)

    def test_session_log_receiver(self):
        receiver = guest.LogReceiver(self.dir, limit=4)
        receiver.start()
        host, port = receiver.target.split(":")
        self.assertEqual(host, "127.0.0.1")

        def send(data):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(data, (host, int(port)))

        send(b"before any case\n")
        wait_for(lambda: receiver.counts["start"] == 1, 5)
        path = receiver.begin("tcp-large-fragmented")
        send(b"tcp tcp/upstream U=4194427 B=3145785 ts=--\n")
        send(b"\xff\xfe undecodable\n")
        wait_for(lambda: receiver.counts["tcp-large-fragmented"] == 2, 5)
        receiver.begin("stop/../x")
        send(b"Proxy tcp stopped\n")
        send(b"beyond the limit\n")
        wait_for(lambda: receiver.dropped == 1, 5)
        summary = receiver.stop()
        self.assertFalse(receiver.is_alive())
        self.assertEqual(summary["lines"], {"start": 1, "tcp-large-fragmented": 2, "stop/../x": 1})
        self.assertEqual((summary["dropped"], summary["error"]), (1, None))
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        arrived, line = lines[0].split(" ", 1)
        self.assertGreater(float(arrived), 0)
        self.assertEqual(line, "tcp tcp/upstream U=4194427 B=3145785 ts=--")
        self.assertIn("undecodable", lines[1])
        # labels never leave the log directory
        self.assertEqual(sorted(p.name for p in (self.dir / "haproxy-log").iterdir()),
                         ["start.log", "stop_.._x.log", "tcp-large-fragmented.log"])

    def test_a_workload_writes_the_receiver_into_its_configuration(self):
        workload = self.workload(session_log=True)
        workload.start_diagnostics()
        try:
            text = workload.write_config("haproxy.cfg", 1).read_text()
            self.assertIn(f"log {workload.receiver.target} format raw local0 info\n", text)
            self.assertEqual(workload.mark("owners-served"), str(self.dir / "haproxy-log/owners-served.log"))
        finally:
            workload.close()
        self.assertEqual(workload.result["session_log"]["lines"], {})
        self.assertIsNone(workload.receiver)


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


class TimerRelay:
    """SIMULATION (unit tests only; no HAProxy, no VPP): a TCP relay standing
    in for HAProxy on a VPP whose half-close timers end connections the
    application still holds. It relays both directions of the 'tcp' and
    'http' frontends to the upstream and forwards each half-close. With
    <closewait>, it ends the client's connection that many seconds after the
    client's FIN (CLOSE_WAIT expiry); with <finwait2>, it resets the upstream
    connection that many seconds after it forwarded that FIN (FIN_WAIT_2
    expiry), then ends the client's connection, as HAProxy does once its
    server connection failed."""

    def __init__(self, ports, closewait=None, finwait2=None):
        self.closewait, self.finwait2 = closewait, finwait2
        self.stop = threading.Event()
        self.events, self.threads, self.listeners = [], [], []
        for name in ("tcp", "http"):
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", ports["frontend"][name]))
            listener.listen(16)
            listener.settimeout(0.1)
            self.listeners.append(listener)
            self.spawn(self.accept, listener, ports["upstream"][name])

    def spawn(self, function, *args):
        thread = threading.Thread(target=function, args=args, daemon=True)
        self.threads.append(thread)
        thread.start()

    def accept(self, listener, port):
        while not self.stop.is_set():
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.spawn(self.relay, client, port)

    def relay(self, client, port):
        try:
            server = socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            client.close()
            return
        sockets = (client, server)
        other = {client: server, server: client}
        outgoing = {client: bytearray(), server: bytearray()}
        reading = {client: True, server: True}
        shut = {client: False, server: False}
        client_fin = None
        try:
            for sock in sockets:
                sock.setblocking(False)
            while not self.stop.is_set():
                now = time.monotonic()
                if client_fin is not None and self.closewait is not None and now >= client_fin + self.closewait:
                    self.events.append("closewait")
                    return
                if client_fin is not None and self.finwait2 is not None and now >= client_fin + self.finwait2:
                    server.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.events.append("finwait2")
                    return
                if not any(reading.values()) and not any(outgoing.values()):
                    return
                readable, writable, _ = select.select([s for s in sockets if reading[s]],
                                                      [s for s in sockets if outgoing[s]], [], 0.05)
                for sock in readable:
                    try:
                        data = sock.recv(1 << 16)
                    except BlockingIOError:
                        continue
                    if data:
                        outgoing[other[sock]].extend(data)
                    else:
                        reading[sock] = False
                        if sock is client:
                            client_fin = now
                for sock in writable:
                    try:
                        del outgoing[sock][:sock.send(outgoing[sock])]
                    except BlockingIOError:
                        pass
                for sock in sockets:
                    if not reading[other[sock]] and not outgoing[sock] and not shut[sock]:
                        sock.shutdown(socket.SHUT_WR)
                        shut[sock] = True
        except OSError:
            return
        finally:
            client.close()
            server.close()

    def close(self):
        self.stop.set()
        for listener in self.listeners:
            listener.close()
        for thread in self.threads:
            thread.join(5)


class DrainRelay(TimerRelay):
    """SIMULATION (unit tests only; no HAProxy, no VPP): a TCP relay standing
    in for HAProxy on a stack whose transmit buffer toward the client holds
    <queued> bytes (VPP's VCL transmit FIFO), kept here in user space behind
    a small kernel send buffer. It forwards the request and the client's
    half-close to the upstream, reads the response only while that buffer
    has room and, as HAProxy closes a half-closed client once the response
    is written, 'closes' the client connection once the upstream ended and
    the whole rest is in the buffer. The buffer then drains to the client.
    With <bound>, what is still queued <bound> seconds after that close is
    discarded and the client gets a FIN (VPP's closewait-time armed at the
    application's close, tcp.c); with <extend>, each progress of the drain
    (the client's ACKs) restarts the bound. Each close is recorded in
    <closes>: what was queued, what was discarded, how long the drain took."""

    def __init__(self, ports, queued, bound=None, extend=False):
        self.queued, self.bound, self.extend = queued, bound, extend
        self.closes = []
        super().__init__(ports)

    def relay(self, client, port):
        try:
            server = socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            client.close()
            return
        to_server, queue = bytearray(), bytearray()
        client_open = server_open = True
        server_shut = False
        close = expires = None
        try:
            # the stack's buffer is <queue>, not the kernel's
            client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
            for sock in (client, server):
                sock.setblocking(False)
            while not self.stop.is_set():
                now = time.monotonic()
                if close is not None and not queue:
                    close["drain"] = round(now - close["at"], 3)
                    return
                if expires is not None and now >= expires:
                    close.update(discarded=len(queue), drain=round(now - close["at"], 3))
                    self.events.append("discarded")
                    return
                readable = [s for s, open_ in ((client, client_open), (server, server_open)) if open_]
                if len(queue) >= self.queued and server in readable:
                    readable.remove(server)
                writable = [s for s, data in ((server, to_server), (client, queue)) if data]
                readable, writable, _ = select.select(readable, writable, [], 0.02)
                for sock in readable:
                    try:
                        data = sock.recv(min(1 << 16, self.queued - len(queue)) if sock is server else 1 << 16)
                    except BlockingIOError:
                        continue
                    if sock is client:
                        to_server.extend(data)
                        client_open = bool(data)
                    elif data:
                        queue.extend(data)
                    else:
                        # the application's close: everything is queued
                        server_open = False
                        close = dict(at=now, queued=len(queue), discarded=0, drain=None)
                        self.closes.append(close)
                        if self.bound is not None:
                            expires = now + self.bound
                for sock in writable:
                    try:
                        sent = sock.send(to_server if sock is server else queue[:1 << 16])
                    except BlockingIOError:
                        continue
                    del (to_server if sock is server else queue)[:sent]
                    if sock is client and sent and self.extend and expires is not None:
                        expires = time.monotonic() + self.bound
                if not client_open and not to_server and not server_shut:
                    server.shutdown(socket.SHUT_WR)
                    server_shut = True
        except OSError:
            return
        finally:
            # a FIN after what the kernel still holds, as the stack's after a discard
            try:
                client.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            client.close()
            server.close()


def relay_exchange(name, relay_factory, seconds=10):
    """Case <name>'s client and the real upstream through the relay
    <relay_factory>(ports) (a SIMULATION). Returns (details, error, seconds,
    relay)."""
    with tempfile.TemporaryDirectory(prefix="hm-relay-") as directory:
        ports = free_ports()
        upstream = peer.Upstream("127.0.0.1", "127.0.0.1", ports, Path(directory) / "upstream.sock")
        serving = threading.Thread(target=upstream.serve, daemon=True)
        serving.start()
        relay = relay_factory(ports)
        try:
            client = peer.Client(argparse.Namespace(
                case=name, case_id=name, control=str(upstream.control_path), address="127.0.0.1",
                haproxy_address="127.0.0.1", ports=json.dumps(ports), owners=1, seconds=seconds))
            started = time.monotonic()
            details, error = None, None
            try:
                details = peer.CASE_FUNCTIONS[name](client)
            except Exception as failure:
                error = peer.describe(failure)
            return details, error, time.monotonic() - started, relay
        finally:
            relay.close()
            upstream.stop.set()
            serving.join(10)


class HalfCloseTimerTests(unittest.TestCase):
    """The slow-response half-close cases (runtime_peer.SLOW_CASES), with the
    real upstream and client logic, through a SIMULATION of VPP's half-close
    timers (TimerRelay) at the values the guest configures: they fail when a
    timer ends a connection still in use, and pass without timers."""

    def exchange(self, name, closewait=None, finwait2=None):
        """(details, error, seconds, relay events) of case <name>."""
        details, error, seconds, relay = relay_exchange(name, lambda ports: TimerRelay(ports, closewait, finwait2))
        return details, error, seconds, list(relay.events)

    def test_the_cases_pass_through_a_relay_without_timers(self):
        for name in peer.SLOW_CASES:
            with self.subTest(name=name):
                details, error, seconds, events = self.exchange(name)
                self.assertIsNone(error)
                self.assertEqual(events, [])
                self.assertGreaterEqual(details["half_close_to_eof"], peer.SLOW_SECONDS)
                self.assertLess(seconds, 10)

    def test_a_close_wait_timeout_fails_both_cases(self):
        for name in peer.SLOW_CASES:
            with self.subTest(name=name):
                details, error, seconds, events = self.exchange(name, closewait=peer.VPP_TCP_TIMERS["closewait-time"])
                self.assertEqual(events, ["closewait"])
                self.assertIsNone(details)
                self.assertRegex(error, r"response after the client's half-close: "
                                        r"(\d+ bytes instead of \d+|ConnectionResetError)")
                # the early end itself, not the deadline
                self.assertLess(seconds, peer.SLOW_SECONDS)

    def test_a_fin_wait_2_reset_fails_the_tcp_case(self):
        # only TCP mode forwards the client's half-close to the server
        details, error, seconds, events = self.exchange(peer.SLOW_CASES[0],
                                                        finwait2=peer.VPP_TCP_TIMERS["finwait2-time"])
        self.assertEqual(events, ["finwait2"])
        self.assertIsNone(details)
        self.assertRegex(error, r"response after the client's half-close: "
                                r"(\d+ bytes instead of \d+|ConnectionResetError)")
        self.assertLess(seconds, peer.SLOW_SECONDS)


class CloseDrainTests(unittest.TestCase):
    """The slow-reader half-close cases (runtime_peer.READER_CASES), with the
    real upstream and client logic, through a SIMULATION of a stack's
    transmit buffer after HAProxy's close (DrainRelay, READER_QUEUED bytes
    as VPP's VCL transmit FIFO): they fail when what is still queued
    closewait-time after the close is discarded, and pass when the drain is
    unbounded or each ACK progress extends the bound."""

    deadlines = {name: seconds for name, _, seconds in peer.CASES}

    def exchange(self, name, **options):
        """(details, error, seconds, the relay's one close) of case <name>."""
        details, error, seconds, relay = relay_exchange(
            name, lambda ports: DrainRelay(ports, peer.READER_QUEUED, **options), self.deadlines[name])
        self.assertEqual(len(relay.closes), 1, relay.closes)
        return details, error, seconds, relay.closes[0]

    def test_discarding_what_is_queued_a_closewait_time_after_the_close_fails_both_cases(self):
        bound = peer.VPP_TCP_TIMERS["closewait-time"]
        for name in peer.READER_CASES:
            with self.subTest(name=name):
                details, error, seconds, close = self.exchange(name, bound=bound)
                self.assertIsNone(details)
                self.assertGreater(close["discarded"], 0)
                self.assertAlmostEqual(close["drain"], bound, delta=0.2)
                # a truncated response, its bytes and its timing
                self.assertRegex(error, r"response after the client's half-close: \d+ bytes instead of \d+, first "
                                        r"difference at byte \d+, before the end of the connection; \d+ bytes read, "
                                        r"the last [\d.]+ s and the end [\d.]+ s after the client's half-close")
                # the early end itself, not the deadline
                self.assertLess(seconds, peer.READER_SECONDS)

    def test_the_cases_pass_when_the_drain_is_unbounded_or_extended_by_ack_progress(self):
        bound = peer.VPP_TCP_TIMERS["closewait-time"]
        for options in (dict(), dict(bound=bound, extend=True)):
            for name in peer.READER_CASES:
                with self.subTest(name=name, **options):
                    details, error, seconds, close = self.exchange(name, **options)
                    self.assertIsNone(error)
                    self.assertEqual(close["discarded"], 0)
                    # about the whole transmit buffer was still queued at the
                    # close, and its drain took three times closewait-time
                    self.assertGreaterEqual(close["queued"], 0.9 * peer.READER_QUEUED)
                    self.assertGreaterEqual(close["drain"], 0.9 * peer.READER_DRAIN)
                    self.assertGreaterEqual(close["drain"], 2.5 * bound)
                    self.assertGreaterEqual(details["half_close_to_eof"], 0.95 * peer.READER_SECONDS)
                    self.assertLessEqual(details["read_rate"], 1.05 * peer.READER_RATE)
                    self.assertLess(seconds, self.deadlines[name])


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


def session_log_evidence(summary):
    """Whether HAProxy's session lines reached the receiver with the bytes of
    tcp-large-fragmented (from the client 4 MiB + 123, to it 3 MiB + 57) and
    an HTTP request path of owners-served."""
    lines = []
    for path in sorted(Path(summary.get("directory", "/nonexistent")).glob("*.log")):
        lines += [(path.stem, line) for line in path.read_text(encoding="utf-8").splitlines()]
    large = [line for _, line in lines if " U=4194427 B=3145785 " in line and " tcp/upstream " in line]
    http = [line for _, line in lines if "/c/owners-served/" in line and " ST=200 " in line]
    ok = bool(large and http) and not summary.get("error")
    return ok, (f"{len(lines)} session lines in {len(summary.get('lines') or {})} labels; "
                f"tcp-large-fragmented: {large[0].split(' ', 1)[1] if large else 'MISSING'}")


class OrphanWatch(threading.Thread):
    """Loopback only (the rehearsal): samples /proc/net/tcp every 20 ms for
    the Linux sockets of HAProxy's frontends that HAProxy already closed:
    orphaned (inode 0) in FIN_WAIT1, LAST_ACK or CLOSING. Per client port,
    one sighting per connection (a port seen again after 0.5 s is another
    one): the wall-clock time of the first and last sight, the most bytes
    queued (tx_queue, unacknowledged and unsent, the FIN included) and the
    states."""

    STATES = {"04": "FIN_WAIT1", "09": "LAST_ACK", "0B": "CLOSING"}

    def __init__(self, ports):
        super().__init__(name="orphan-watch", daemon=True)
        self.ports = set(ports)
        self.seen = {}
        self.error = None
        self.halt = threading.Event()

    def sample(self):
        now = time.time()
        for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            local, remote, state, queues, inode = fields[1], fields[2], fields[3], fields[4], fields[9]
            if state not in self.STATES or inode != "0" or int(local.split(":")[1], 16) not in self.ports:
                continue
            sightings = self.seen.setdefault(int(remote.split(":")[1], 16), [])
            if not sightings or now - sightings[-1]["last"] > 0.5:
                sightings.append(dict(first=now, queued=0, states=[]))
            entry = sightings[-1]
            entry["last"] = now
            entry["queued"] = max(entry["queued"], int(queues.split(":")[0], 16))
            if self.STATES[state] not in entry["states"]:
                entry["states"].append(self.STATES[state])

    def run(self):
        try:
            while not self.halt.wait(0.02):
                self.sample()
        except Exception as error:
            self.error = peer.describe(error)

    def stop(self):
        self.halt.set()
        self.join(2)


def reader_evidence(cases, watch, summary):
    """For each slow-reader case of a loopback rehearsal (READER_CASES):
    passed, and HAProxy closed its client connection long before the client
    finished reading. Its Linux socket was seen orphaned with at least 3/4
    of READER_QUEUED still queued, two closewait-times or more before the
    client's EOF, and HAProxy logged the session as long before it.
    Sightings and log lines count only between the client's half-close and
    its EOF. Returns (ok, text)."""
    lead = 2 * peer.VPP_TCP_TIMERS["closewait-time"]
    logged = {}
    for path in sorted(Path(summary.get("directory", "/nonexistent")).glob("*.log")):
        for line in path.read_text(encoding="utf-8").splitlines():
            match = re.search(r" ci=127\.0\.0\.1:(\d+) .* Tt=(\d+) ", line)
            if match:
                logged.setdefault(int(match.group(1)), []).append((float(line.split(" ", 1)[0]), int(match.group(2))))
    ok, texts = watch.error is None and not summary.get("error"), []
    for name in peer.READER_CASES:
        case = next((c for c in cases if c["name"] == name), {})
        details = case.get("details") or {}
        port, start, eof = details.get("client_port"), details.get("half_closed_at"), details.get("eof_at")
        within = (lambda at: start <= at <= eof) if start and eof else (lambda at: False)
        orphan = next((s for s in watch.seen.get(port, []) if within(s["first"])), None)
        log = next((entry for entry in logged.get(port, []) if within(entry[0])), None)
        if not (case.get("passed") and eof and orphan and log):
            ok = False
            texts.append(f"{name}: passed={case.get('passed')}, client port {port}, orphaned socket {orphan}, "
                         f"session log {log}, watch error {watch.error}")
            continue
        closed, logged_before = eof - orphan["first"], eof - log[0]
        ok &= closed >= lead and logged_before >= lead and orphan["queued"] >= 3 * peer.READER_QUEUED // 4
        texts.append(f"{name}: HAProxy's socket closed ({'/'.join(orphan['states'])}, no inode) {closed:.2f} s "
                     f"before the client's EOF with up to {orphan['queued']} bytes queued, session logged "
                     f"{logged_before:.2f} s before it (Tt={log[1]} ms), EOF {details.get('half_close_to_eof')} s "
                     f"after the half-close")
    return ok, "; ".join(texts)


def rehearse(binary, owners):
    with tempfile.TemporaryDirectory(prefix="hm-") as directory:
        cmd, workload = loopback(directory, binary, owners, label=f"loopback linux owners={owners}",
                                 session_log=True)
        watch = OrphanWatch(workload.ports["frontend"].values())
        watch.start()
        try:
            passed = workload.run()
        finally:
            watch.stop()
            workload.close()
            cmd.cleanup()
        result = workload.result
        owners_case = next((c for c in result["cases"] if c["name"] == "owners-served"), {})
        print(f"{'PASS' if passed else 'FAIL'} loopback rehearsal, real Linux socket-mux HAProxy, owners={owners}: "
              f"{result['cases_passed']} of {len(result['case_plan'])} cases, lifecycle "
              f"{sorted(n for n, p in result['lifecycle'].items() if p['passed'])} passed; owners served "
              f"{(owners_case.get('details') or {}).get('owners')} (not VF or userspace-stack evidence)", flush=True)
        logged, text = session_log_evidence(result.get("session_log") or {})
        print(f"{'PASS' if logged else 'FAIL'} loopback session log over UDP, owners={owners}: {text}", flush=True)
        slow = [c for c in result["cases"] if c["name"] in peer.SLOW_CASES]
        held = {c["name"]: (c.get("details") or {}).get("half_close_to_eof") for c in slow}
        slow_ok = (len(slow) == len(peer.SLOW_CASES) and all(c["passed"] for c in slow)
                   and all((seconds or 0) >= peer.SLOW_SECONDS for seconds in held.values()))
        print(f"{'PASS' if slow_ok else 'FAIL'} loopback slow responses after the client's half-close, "
              f"owners={owners}: complete by digest, then EOF, {held} s after the half-close (at least "
              f"{peer.SLOW_SECONDS} s; real Linux socket-mux HAProxy on loopback, no VPP timer involved)", flush=True)
        readers_ok, text = reader_evidence(result["cases"], watch, result.get("session_log") or {})
        print(f"{'PASS' if readers_ok else 'FAIL'} loopback slow readers after the client's half-close, "
              f"owners={owners}, complete by digest, then EOF: {text} (real Linux socket-mux HAProxy on "
              f"loopback, Linux socket state from /proc/net/tcp; not VPP)", flush=True)
        captures = result["diagnostics"]["records"]
        print(f"{'PASS' if not captures else 'FAIL'} loopback rehearsal took no diagnostic capture: "
              f"{[c.get('reasons') for c in captures]}", flush=True)
        return passed and logged and slow_ok and readers_ok and not captures


# A process the real debugger may attach to (PR_SET_PTRACER_ANY), as
# Yama's ptrace scope 1 otherwise only allows ancestors.
DEBUGGEE = """import ctypes, threading, time
ctypes.CDLL(None).prctl(0x59616d61, ctypes.c_ulong(-1), 0, 0, 0)
threading.Thread(target=time.sleep, args=(60,), daemon=True).start()
print("ready", flush=True)
time.sleep(60)
"""


def debugger_capture(debugger):
    """One capture with the staged debugger of a local Python process with
    two threads (not a stuck HAProxy or TAS daemon): within its bound, both
    threads' backtraces, the process left running. Where ptrace is not
    permitted, the refusal must be recorded instead of the backtraces."""
    with tempfile.TemporaryDirectory(prefix="hm-gdb-") as directory:
        cmd = Commands(Path(directory), time.monotonic() + 120)
        try:
            target, log = cmd.start([sys.executable, "-I", "-c", DEBUGGEE], "debuggee")
            end = time.monotonic() + 10
            while "ready" not in log.read_text() and time.monotonic() < end:
                time.sleep(0.05)
            diagnostics = guest.Diagnostics(cmd, directory, [debugger])
            started = time.monotonic()
            record = diagnostics.capture("haproxy", target.pid, ["self-test"], "self-test")
            elapsed = time.monotonic() - started
            text = Path(record["backtraces"]).read_text(errors="replace") if record.get("backtraces") else ""
            text += Path(record["debugger_log"]).read_text(errors="replace") if record.get("debugger_log") else ""
            attached = len(re.findall(r"^Thread \d+ ", text, re.M)) == 2 and "#0 " in text
            refused = bool(re.search(r"ptrace: Operation not permitted", text))
            running = target.poll() is None and not guest.stopped(target.pid)
            passed = (elapsed <= peer.CAPTURE_SECONDS and running and (attached or refused)
                      and "Undefined command" not in text and record.get("debugger") == "exit status 0"
                      and not record.get("error"))
            what = ("both threads' backtraces" if attached else "ptrace refused in this environment, recorded"
                    if refused else "neither backtraces nor a refusal")
            print(f"{'PASS' if passed else 'FAIL'} capture of a local Python process with the staged debugger "
                  f"(not HAProxy or TAS): {what}, {record.get('debugger')}, {elapsed:.2f} s of at most "
                  f"{peer.CAPTURE_SECONDS} s, process {'still running' if running else 'NOT running'}", flush=True)
            if not passed:
                print(text[-3000:], flush=True)
            return passed
        finally:
            cmd.cleanup()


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
        print(f"{'PASS' if passed else 'FAIL'} loopback rejection of nbthread 2, TEST BUILD with the owner limit of "
              f"F-Stack and Demikernel (neither of them): {phases['unsupported-owners'].get('rejection', '')[:160]}",
              flush=True)
        return passed


def main():
    global ARGS
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--haproxy", help="the Linux socket-mux variant, for the loopback rehearsal")
    parser.add_argument("--owner-limit-probe", help="TEST BUILD with F-Stack's owner limit")
    parser.add_argument("--fstack-rule", help="default.nix's fstackOwnerRule")
    parser.add_argument("--owners", default="1,2", help="owner counts of the loopback rehearsal")
    parser.add_argument("--debugger", help="the staged debugger (tests.vmTools' haproxy-test-gdb)")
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
    if ARGS.debugger:
        ok &= debugger_capture(ARGS.debugger)
    print("PASS runtime matrix harness self-tests" if ok else "FAIL runtime matrix harness self-tests", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
