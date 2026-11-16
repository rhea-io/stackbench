"""Measure mode's settings, /proc readers, the intrusion sampler and the per-window intrusion
computed from a canned series."""
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from selftest.support import Failure

from harness import measure


def stat(user, nice, system, idle, iowait, irq, softirq):
    return dict(user=user, nice=nice, system=system, idle=idle, iowait=iowait, irq=irq, softirq=softirq)


def thread(comm, run_ns, wait_ns, nonvoluntary, cpu=None):
    if cpu is None:
        cpu = {"CPU 0/KVM": 2, "CPU 1/KVM": 4}.get(comm, 6)
    return dict(comm=comm, run_ns=run_ns, wait_ns=wait_ns, nonvoluntary=nonvoluntary, affinity=[cpu])


def series():
    """vCPUs 0 and 1 on host CPUs 2 and 4, the emulator on 6; CLK_TCK 100. The window 100..104
    is measured from the samples at 101 and 103. rq_cpu_time disagrees with the ticks on CPUs 2 and 6."""
    samples = []
    for t, k in ((99.0, 0), (101.0, 1), (102.0, 2), (103.0, 3), (105.0, 4)):
        threads = {1: thread("qemu-system-x86", 10**8 * k, 1000 * k, 2 * k),
                   2: thread("IO mon_iothread", 5 * 10**7 * k, 10 * k, k),
                   10: thread("CPU 0/KVM", 75 * 10**7 * k, 5000 * k, 7 * k),
                   11: thread("CPU 1/KVM", 5 * 10**8 * k, 300 * k, 0)}
        if k >= 1:
            threads[3] = dict(thread("worker", 10**8 if k >= 3 else 0, 30 if k >= 3 else 0,
                                     1 if k >= 3 else 0), starttime=10000)
        samples.append(dict(time=t, boot=0, cpus={
            2: stat(75 * k, 2.5 * k, 10 * k, 10 * k, 50 * k, 1 * k, 1.5 * k),
            4: stat(50 * k, 0, 0, 50 * k, 0, 0, 0),
            6: stat(20 * k, 0, 5 * k, 75 * k, 0, 0, 0)},
            rq_cpu_time={2: 8 * 10**8 * k, 4: 5 * 10**8 * k, 6: 15 * 10**7 * k}, threads=threads))
    return samples


class SettingsTest(unittest.TestCase):
    def test_defaults_and_overrides(self):
        self.assertIsNone(measure.settings(False, None, None, None, 17))
        self.assertEqual(measure.settings(True, "W1", None, None, 17),
                         dict(window="W1", vcpus=list(range(2, 36, 2)), emulator=36, repeats=1, open_loop_rps={}))
        self.assertEqual(measure.settings(True, "W1", "0,1,2", "5", 3),
                         dict(window="W1", vcpus=[0, 1, 2], emulator=5, repeats=1, open_loop_rps={}))
        self.assertEqual(measure.settings(True, "W1", None, None, 17, "10", "id=15403, and00=4758.5"),
                         dict(window="W1", vcpus=list(range(2, 36, 2)), emulator=36, repeats=10,
                              open_loop_rps={"id": 15403.0, "and00": 4758.5}))
        self.assertEqual(measure.settings(True, "W1", None, None, 17, None, None, " 128=10, 8=8,1=1"),
                         dict(window="W1", vcpus=list(range(2, 36, 2)), emulator=36, repeats=1, open_loop_rps={},
                              repeats_at={1: 1, 8: 8, 128: 10}))

    def test_cpu_lists(self):
        self.assertEqual(measure.parse_cpu_list("0-3,8,10-11\n"), {0, 1, 2, 3, 8, 10, 11})
        self.assertEqual(measure.parse_cpu_list(""), set())
        self.assertEqual(measure.cpu_list([11, 0, 1, 2, 3, 8, 10]), "0-3,8,10-11")
        self.assertEqual(measure.cpu_list([2, 4, 6]), "2,4,6")

    def test_placement(self):
        self.assertEqual([measure.placement(c, [2, 4], 6) for c in ("CPU 0/KVM", "CPU 1/KVM", "CPU 2/KVM", "worker")],
                         [2, 4, 6, 6])

    def test_a_window_id_is_letters_digits_dots_underscores_and_dashes_only(self):
        # A trailing newline is none of these: the id names the lab's LAB BUSY window verbatim.
        for window in ("W1\n", "lab.busy_2-x\n"):
            with self.subTest(window=window), self.assertRaisesRegex(Failure, "--measure-window"):
                measure.settings(True, window, None, None, 17)


class IntrusionTest(unittest.TestCase):
    def test_foreign_time_wait_and_switches_per_window(self):
        windows = [dict(name="steady", start=100.0, end=104.0, clock="CLOCK_REALTIME")]
        (window,) = measure.intrusion(series(), windows, [2, 4], 6, 100)
        self.assertEqual((window["name"], window["status"]), ("steady", "sampled"))
        self.assertEqual(window["interval"], dict(start=101.0, end=103.0, samples=3))
        # CPU 2: (150 user + 5 nice + 20 system + 2 irq + 3 softirq) ticks = 1.8 s busy, 1.5 s of it CPU 0/KVM;
        # its rq_cpu_time grew 1.6 s. CPU 6's 300 ms rq_cpu_time is below its QEMU time, kept negative.
        self.assertEqual(window["cpus"], {
            "2": dict(role="vcpu", busy_us=1_800_000, qemu_us=1_500_000, foreign_us=300_000,
                      rq_busy_us=1_600_000, rq_foreign_us=100_000),
            "4": dict(role="vcpu", busy_us=1_000_000, qemu_us=1_000_000, foreign_us=0,
                      rq_busy_us=1_000_000, rq_foreign_us=0),
            "6": dict(role="emulator", busy_us=500_000, qemu_us=400_000, foreign_us=100_000,
                      rq_busy_us=300_000, rq_foreign_us=-100_000)})
        self.assertEqual([(t["comm"], t["role"], t["vcpu"], t["cpu"], t["wait_ns"], t["nonvoluntary_switches"])
                          for t in window["threads"]],
                         [("qemu-system-x86", "emulator", None, 6, 2000, 4), ("IO mon_iothread", "emulator", None, 6, 20, 2),
                          ("worker", "emulator", None, 6, 30, 1),
                          ("CPU 0/KVM", "vcpu", 0, 2, 10000, 14), ("CPU 1/KVM", "vcpu", 1, 4, 600, 0)])

    def test_worker_affinity_and_uncertain_segments(self):
        windows = [dict(name="w", start=101, end=103)]
        samples = series()[1:4]
        for sample in samples:
            sample["threads"][2] = thread("worker", int((sample["time"] - 101) * 250_000_000),
                                          int((sample["time"] - 101) * 10), int(sample["time"] - 101), 2)
        (window,) = measure.intrusion(samples, windows, [2, 4], 6, 100)
        self.assertEqual(window["status"], "sampled")
        self.assertEqual((window["cpus"]["2"]["qemu_us"], window["cpus"]["6"]["qemu_us"]), (2_000_000, 300_000))
        self.assertEqual(next(t for t in window["threads"] if t["tid"] == 2)["cpu"], 2)

        for affinities in (([2], [6], [2]), ([2, 6], [2, 6], [2, 6]),
                           ([8], [8], [8]), ([], [], [])):
            with self.subTest(affinities=affinities):
                for sample, affinity in zip(samples, affinities):
                    sample["threads"][2]["affinity"] = affinity
                (window,) = measure.intrusion(samples, windows, [2, 4], 6, 100)
                self.assertEqual(window["status"], "incomplete")
                self.assertIn(dict(tid=2, start=101.0, end=103.0, reason="thread affinity uncertain"),
                              window["incomplete"])
                worker = next(t for t in window["threads"] if t["tid"] == 2)
                self.assertEqual((worker["cpu"], worker["run_ns"], worker["wait_ns"],
                                  worker["nonvoluntary_switches"]), (None, 500_000_000, 20, 2))
                self.assertEqual((window["cpus"]["2"]["qemu_us"], window["cpus"]["6"]["qemu_us"]),
                                 (1_500_000, 300_000))

    def test_new_worker_on_different_cpu_uses_observed_deltas_only(self):
        # A worker born inside the window may have run elsewhere before its first affinity read.
        def at(t, main_ns, worker_ns, ticks6):
            threads = {1: thread("qemu-system-x86", main_ns, 0, 0), 10: thread("CPU 0/KVM", 10**9 * int(t), 0, 0)}
            if worker_ns is not None:
                threads[3] = dict(thread("worker", worker_ns, worker_ns // 1000, worker_ns // 100_000_000, 2),
                                  starttime=10200)
            return dict(time=t, boot=0, threads=threads, cpus={2: stat(110 * int(t), 0, 0, 0, 0, 0, 0),
                                                       6: stat(ticks6, 0, 0, 0, 0, 0, 0)},
                        rq_cpu_time={2: 11 * 10**8 * int(t), 6: ticks6 * 10**7})

        samples = [at(101.0, 10**8, None, 1000), at(102.0, 2 * 10**8, 3 * 10**8, 1025),
                   at(103.0, 3 * 10**8, 5 * 10**8, 1050)]
        windows = [dict(name="steady", start=100.0, end=104.0)]
        (window,) = measure.intrusion(samples, windows, [2], 6, 100)
        self.assertEqual(window["status"], "incomplete")
        self.assertEqual(window["interval"], dict(start=101.0, end=103.0, samples=3))
        self.assertEqual(window["cpus"]["2"], dict(role="vcpu", busy_us=2_200_000, qemu_us=2_200_000, foreign_us=0,
                                                   rq_busy_us=2_200_000, rq_foreign_us=0))
        self.assertEqual(window["cpus"]["6"], dict(role="emulator", busy_us=500_000, qemu_us=200_000, foreign_us=300_000,
                                                   rq_busy_us=500_000, rq_foreign_us=300_000))
        worker = next(t for t in window["threads"] if t["tid"] == 3)
        self.assertEqual((worker["cpu"], worker["run_ns"], worker["wait_ns"], worker["nonvoluntary_switches"]),
                         (2, 200_000_000, 200_000, 2))
        self.assertIn(dict(tid=3, start=101.0, end=102.0, reason="thread prior activity uncertain"), window["incomplete"])

    def test_exiting_and_short_lived_threads_are_accounted_up_to_last_observation(self):
        def at(t, threads):
            return dict(time=t, boot=0, threads=threads,
                        cpus={2: stat(0, 0, 0, 0, 0, 0, 0), 6: stat(100 * t, 0, 0, 0, 0, 0, 0)},
                        rq_cpu_time={2: 0, 6: 10**9 * t})

        samples = [at(0, {1: thread("old", 100_000_000, 10, 1)}),
                   at(1, {1: thread("old", 300_000_000, 30, 3),
                          2: dict(thread("new", 150_000_000, 15, 2), starttime=50)}),
                   at(2, {})]
        (window,) = measure.intrusion(samples, [dict(name="w", start=0, end=2)], [2], 6, 100)
        self.assertEqual(window["cpus"]["6"], dict(role="emulator", busy_us=2_000_000, qemu_us=200_000,
                                                   foreign_us=1_800_000, rq_busy_us=2_000_000,
                                                   rq_foreign_us=1_800_000, bound="upper"))
        self.assertEqual([(t["tid"], t["run_ns"], t["wait_ns"], t["nonvoluntary_switches"])
                          for t in window["threads"]], [(1, 200_000_000, 20, 2), (2, 0, 0, 0)])
        self.assertEqual(window["status"], "sampled")
        self.assertNotIn("incomplete", window)
        self.assertEqual(window["emulator_churn"], [
            dict(tid=1, comm="old", start=1, end=2, reason="thread disappeared"),
            dict(tid=2, comm="new", start=0, end=1, reason="thread prior activity uncertain"),
            dict(tid=2, comm="new", start=1, end=2, reason="thread disappeared")])

    def test_reused_tid_is_not_subtracted_from_the_previous_thread(self):
        def observed(starttime, run):
            return dict(thread("worker", run, run // 10, 0), starttime=starttime)

        def at(t, threads):
            return dict(time=t, boot=0, threads=threads,
                        cpus={2: stat(0, 0, 0, 0, 0, 0, 0), 6: stat(100 * t, 0, 0, 0, 0, 0, 0)},
                        rq_cpu_time={2: 0, 6: 10**9 * t})

        samples = [at(0, {3: observed(10, 100_000_000)}), at(1, {3: observed(10, 200_000_000)}),
                   at(2, {3: observed(20, 500_000_000)}), at(3, {3: observed(20, 600_000_000)})]
        (window,) = measure.intrusion(samples, [dict(name="w", start=0, end=3)], [2], 6, 100)
        self.assertEqual([t["run_ns"] for t in window["threads"]], [100_000_000, 100_000_000])
        self.assertEqual(window["cpus"]["6"]["qemu_us"], 200_000)
        self.assertNotIn("incomplete", window)
        self.assertEqual(window["emulator_churn"], [
            dict(tid=3, comm="worker", start=1, end=2, reason="thread identity changed"),
            dict(tid=3, comm="worker", start=1, end=2, reason="thread prior activity uncertain")])

    def test_preexisting_thread_missing_from_first_sample_uses_first_observation_as_baseline(self):
        def at(t, threads):
            return dict(time=t, boot=0, threads=threads,
                        cpus={2: stat(0, 0, 0, 0, 0, 0, 0), 6: stat(100 * t, 0, 0, 0, 0, 0, 0)},
                        rq_cpu_time={2: 0, 6: 10**9 * t})

        samples = [at(10, {}),
                   at(11, {7: dict(thread("worker", 9_000_000_000, 900, 90), starttime=100)}),
                   at(12, {7: dict(thread("worker", 9_200_000_000, 920, 92), starttime=100)})]
        (window,) = measure.intrusion(samples, [dict(name="w", start=10, end=12)], [2], 6, 100)
        self.assertEqual(window["status"], "sampled")
        self.assertEqual(window["cpus"]["6"]["qemu_us"], 200_000)
        self.assertEqual(window["cpus"]["6"]["foreign_us"], 1_800_000)
        self.assertEqual(window["cpus"]["6"]["bound"], "upper")
        self.assertEqual((window["threads"][0]["wait_ns"], window["threads"][0]["nonvoluntary_switches"]), (20, 2))
        self.assertEqual(window["emulator_churn"],
                         [dict(tid=7, comm="worker", start=10, end=11, reason="thread prior activity uncertain")])

    def test_first_observation_without_a_proven_start_is_incomplete(self):
        for boot, starttime in ((None, 1100), (0, None), (0, 1000)):
            with self.subTest(boot=boot, starttime=starttime):
                idle = stat(0, 0, 0, 0, 0, 0, 0)
                samples = [dict(time=10, boot=boot, threads={}, cpus={2: idle, 6: idle}, rq_cpu_time={2: 0, 6: 0}),
                           dict(time=11, boot=boot, threads={7: dict(thread("worker", 500, 5, 1, 2),
                                                                    starttime=starttime)},
                                cpus={2: stat(100, 0, 0, 0, 0, 0, 0), 6: idle}, rq_cpu_time={2: 10**9, 6: 0})]
                (window,) = measure.intrusion(samples, [dict(name="w", start=10, end=11)], [2], 6, 100)
                self.assertEqual(window["status"], "incomplete")
                self.assertEqual(window["incomplete"],
                                 [dict(tid=7, start=10, end=11, reason="thread prior activity uncertain")])
                self.assertEqual(window["cpus"]["2"]["qemu_us"], 0)

    def test_reappearance_without_identity_does_not_double_count(self):
        samples = series()[1:4]
        samples[1]["threads"].pop(2)
        (window,) = measure.intrusion(samples, [dict(name="w", start=101, end=103)], [2, 4], 6, 100)
        self.assertEqual([t["run_ns"] for t in window["threads"] if t["tid"] == 2], [0, 0])
        self.assertEqual(window["emulator_churn"], [
            dict(tid=2, comm="IO mon_iothread", start=101.0, end=102.0, reason="thread disappeared"),
            dict(tid=2, comm="IO mon_iothread", start=102.0, end=103.0, reason="thread prior activity uncertain")])

    @staticmethod
    def churn(present, affinity=(6,), comm="worker"):
        """series()'s window 101..103 with a thread pool worker (tid 20, run_ns 0 while seen) present in the
        samples at the times `present`; the emulator CPU 6 is 500 ms busy, 400 ms of it observed QEMU time."""
        samples = series()[1:4]
        for sample in samples:
            if sample["time"] in present:
                sample["threads"][20] = dict(thread(comm, 0, 0, 0), affinity=list(affinity), starttime=20000)
        return samples

    def test_an_emulator_worker_that_disappears_bounds_the_emulator_cpu(self):
        samples = self.churn((101.0, 102.0))
        (window,) = measure.intrusion(samples, [dict(name="w", start=101, end=103)], [2, 4], 6, 100)
        self.assertEqual(window["status"], "sampled")
        self.assertNotIn("incomplete", window)
        self.assertEqual(window["emulator_churn"],
                         [dict(tid=20, comm="worker", start=102.0, end=103.0, reason="thread disappeared")])
        self.assertEqual(window["cpus"]["6"], dict(role="emulator", busy_us=500_000, qemu_us=400_000,
                                                   foreign_us=100_000, rq_busy_us=300_000,
                                                   rq_foreign_us=-100_000, bound="upper"))
        self.assertEqual({"bound" in window["cpus"][cpu] for cpu in ("2", "4")}, {False})

        alignment = measure.clock_alignment(ClockAlignmentTest.probe(95, 85, 0),
                                            ClockAlignmentTest.probe(110, 100, 15), [])
        samples = series()
        samples[1:4] = self.churn((101.0, 102.0))
        for sample in samples:
            sample["time_after"] = sample["time"]
        sampler = type("Sampler", (), dict(samples=samples, errors=[]))()
        report = measure.host_report(sampler, [dict(name="w", start=90, end=94)], [2, 4], 6, 100, alignment)
        self.assertTrue(report["complete"])
        self.assertEqual(report["windows"][0]["status"], "sampled")
        self.assertEqual(report["windows"][0]["cpus"]["6"]["bound"], "upper")

    def test_an_emulator_worker_that_appears_bounds_the_emulator_cpu(self):
        (window,) = measure.intrusion(self.churn((102.0, 103.0)), [dict(name="w", start=101, end=103)],
                                      [2, 4], 6, 100)
        self.assertEqual(window["status"], "sampled")
        self.assertNotIn("incomplete", window)
        self.assertEqual(window["emulator_churn"],
                         [dict(tid=20, comm="worker", start=101.0, end=102.0, reason="thread prior activity uncertain")])
        self.assertEqual(window["cpus"]["6"]["bound"], "upper")

    def test_a_vcpu_thread_that_disappears_is_incomplete(self):
        # Even pinned to the emulator CPU, a vCPU thread's unobserved run time may be the guest's.
        for comm, affinity in (("CPU 0/KVM", (2,)), ("CPU 2/KVM", (6,))):
            with self.subTest(comm=comm):
                (window,) = measure.intrusion(self.churn((101.0, 102.0), affinity, comm),
                                              [dict(name="w", start=101, end=103)], [2, 4], 6, 100)
                self.assertEqual(window["status"], "incomplete")
                self.assertEqual(window["incomplete"],
                                 [dict(tid=20, start=102.0, end=103.0, reason="thread disappeared")])
                self.assertNotIn("emulator_churn", window)
                self.assertNotIn("bound", window["cpus"]["6"])

    def test_a_worker_not_confined_to_the_emulator_cpu_that_disappears_is_incomplete(self):
        for affinity in ((2, 6), (6, 8), (2,)):
            with self.subTest(affinity=affinity):
                (window,) = measure.intrusion(self.churn((101.0, 102.0), affinity),
                                              [dict(name="w", start=101, end=103)], [2, 4], 6, 100)
                self.assertEqual(window["status"], "incomplete")
                self.assertIn(dict(tid=20, start=102.0, end=103.0, reason="thread disappeared"), window["incomplete"])
                self.assertNotIn("emulator_churn", window)
        # Confined to the emulator CPU in only some observations is not confined.
        samples = self.churn((101.0, 102.0))
        samples[0]["threads"][20]["affinity"] = [2, 6]
        (window,) = measure.intrusion(samples, [dict(name="w", start=101, end=103)], [2, 4], 6, 100)
        self.assertEqual(window["status"], "incomplete")
        self.assertIn(dict(tid=20, start=102.0, end=103.0, reason="thread disappeared"), window["incomplete"])
        self.assertNotIn("emulator_churn", window)

    def vanishing(self, affinity=(6,), comm="worker"):
        """churn()'s worker read whole at 101 and 102 (50 ms more run time at 102), then exiting while the sample
        at 103 reads its /proc files (a sampling gap)."""
        samples = self.churn((101.0, 102.0), affinity, comm)
        samples[1]["threads"][20]["run_ns"] = 50 * 10**6
        samples[2]["gaps"] = [20]
        return samples

    def test_an_emulator_worker_that_vanishes_mid_read_has_exited(self):
        (window,) = measure.intrusion(self.vanishing(), [dict(name="w", start=101, end=103)], [2, 4], 6, 100)
        self.assertEqual(window["status"], "sampled")
        self.assertNotIn("incomplete", window)
        self.assertEqual(window["vanished_mid_read"], [dict(tid=20, comm="worker", last_read=102.0, vanished=103.0)])
        self.assertEqual(window["emulator_churn"],
                         [dict(tid=20, comm="worker", start=102.0, end=103.0, reason="thread disappeared")])
        # counted up to its last whole read: its 50 ms beside the 400 ms of the other QEMU threads
        self.assertEqual([t["run_ns"] for t in window["threads"] if t["tid"] == 20], [50 * 10**6])
        self.assertEqual(window["cpus"]["6"], dict(role="emulator", busy_us=500_000, qemu_us=450_000,
                                                   foreign_us=50_000, rq_busy_us=300_000,
                                                   rq_foreign_us=-150_000, bound="upper"))

        alignment = measure.clock_alignment(ClockAlignmentTest.probe(95, 85, 0),
                                            ClockAlignmentTest.probe(110, 100, 15), [])
        samples = series()
        samples[1:4] = self.vanishing()
        for sample in samples:
            sample["time_after"] = sample["time"]
        sampler = type("Sampler", (), dict(samples=samples, errors=[]))()
        report = measure.host_report(sampler, [dict(name="w", start=90, end=94)], [2, 4], 6, 100, alignment)
        self.assertTrue(report["complete"])
        self.assertEqual(len(report["windows"][0]["vanished_mid_read"]), 1)
        self.assertIn("vanished_mid_read", report["limitations"])

    def test_a_vcpu_thread_that_vanishes_mid_read_is_incomplete(self):
        # the negative control: a vCPU thread's lost run time may be the guest's, wherever it is pinned
        for comm, affinity in (("CPU 0/KVM", (2,)), ("CPU 2/KVM", (6,))):
            with self.subTest(comm=comm):
                (window,) = measure.intrusion(self.vanishing(affinity, comm), [dict(name="w", start=101, end=103)],
                                              [2, 4], 6, 100)
                self.assertEqual(window["status"], "incomplete")
                self.assertEqual(window["incomplete"], [
                    dict(tid=20, start=103.0, end=103.0, reason="thread sampling gap"),
                    dict(tid=20, start=102.0, end=103.0, reason="thread disappeared")])
                self.assertNotIn("vanished_mid_read", window)
                self.assertNotIn("bound", window["cpus"]["6"])

    def test_a_worker_not_confined_to_the_emulator_cpu_or_never_read_whole_that_vanishes_is_incomplete(self):
        for affinity in ((2, 6), (2,)):
            with self.subTest(affinity=affinity):
                (window,) = measure.intrusion(self.vanishing(affinity), [dict(name="w", start=101, end=103)],
                                              [2, 4], 6, 100)
                self.assertEqual(window["status"], "incomplete")
                self.assertIn(dict(tid=20, start=103.0, end=103.0, reason="thread sampling gap"), window["incomplete"])
                self.assertNotIn("vanished_mid_read", window)
        # read whole only after the gap: nothing tells where it ran before
        samples = self.churn((103.0,))
        samples[1]["gaps"] = [20]
        (window,) = measure.intrusion(samples, [dict(name="w", start=101, end=103)], [2, 4], 6, 100)
        self.assertIn(dict(tid=20, start=102.0, end=102.0, reason="thread sampling gap"), window["incomplete"])
        self.assertNotIn("vanished_mid_read", window)

    def test_a_tid_reused_by_a_vcpu_thread_is_incomplete(self):
        samples = self.churn((101.0, 102.0, 103.0))
        samples[2]["threads"][20] = dict(thread("CPU 2/KVM", 10, 0, 0), affinity=[6], starttime=20500)
        (window,) = measure.intrusion(samples, [dict(name="w", start=101, end=103)], [2, 4], 6, 100)
        self.assertEqual(window["incomplete"], [dict(tid=20, start=102.0, end=103.0, reason="thread identity changed"),
                                                dict(tid=20, start=102.0, end=103.0,
                                                     reason="thread prior activity uncertain")])
        self.assertNotIn("emulator_churn", window)

    def test_windows_with_fewer_than_two_samples_are_unsampled(self):
        windows = [dict(name="late", start=200.0, end=300.0), dict(name="short", start=101.5, end=102.5)]
        self.assertEqual([(w["name"], w["status"]) for w in measure.intrusion(series(), windows, [2, 4], 6, 100)],
                         [("late", "unsampled"), ("short", "unsampled")])
        self.assertEqual(measure.intrusion(series(), [], [2, 4], 6, 100), [])


class ClockAlignmentTest(unittest.TestCase):
    @staticmethod
    def probe(host, guest, mono):
        return dict(host_before=host, host_after=host + 0.02,
                    host_monotonic_before=mono, host_monotonic_after=mono + 0.02,
                    guest=dict(realtime=guest, monotonic_before=mono + 0.01, monotonic_after=mono + 0.01))

    def test_nonzero_offset_converts_only_safe_edges(self):
        before, after = self.probe(95, 85, 0), self.probe(110, 100, 15)
        samples = series()
        for sample in samples:
            sample.update(time_after=sample["time"], monotonic_before=sample["time"] - 95,
                          monotonic_after=sample["time"] - 95)
        alignment = measure.clock_alignment(before, after, samples)
        self.assertTrue(alignment["adequate"], alignment)
        self.assertAlmostEqual(alignment["offset"], 10.01)
        self.assertAlmostEqual(alignment["uncertainty"], 0.06)
        sampler = type("Sampler", (), dict(samples=samples, errors=[]))()
        windows = [dict(name="w", start=90, end=94)]
        report = measure.host_report(sampler, windows, [2, 4], 6, 100, alignment)
        window = report["windows"][0]
        self.assertEqual((window["guest_start"], window["guest_end"]), (90, 94))
        self.assertNotIn("start", window)
        self.assertNotIn("end", window)
        self.assertAlmostEqual(window["safe_start"], 100.07)
        self.assertAlmostEqual(window["safe_end"], 103.95)
        self.assertTrue(report["complete"])
        self.assertEqual(report["sample_interval_seconds"], 1.0)
        self.assertEqual(window["interval"], dict(start=101.0, end=103.0, samples=3, last_read_end=103.0))
        self.assertIn("does not mean full-window coverage", report["limitations"])
        self.assertEqual(window["cpus"]["2"]["foreign_us"], 300000)
        self.assertEqual((window["cpus"]["2"]["rq_busy_us"], window["cpus"]["2"]["rq_foreign_us"]), (1_600_000, 100_000))
        self.assertIn("rq_cpu_time", report["limitations"])
        self.assertEqual(windows[0]["start"], 90)

    def test_sampling_gap_in_interior_window_prevents_completion(self):
        alignment = measure.clock_alignment(self.probe(95, 85, 0), self.probe(110, 100, 15), [])
        samples = series()
        for sample in samples:
            sample["time_after"] = sample["time"]
        samples[2]["gaps"] = [77]
        sampler = type("Sampler", (), dict(samples=samples, errors=[]))()
        report = measure.host_report(sampler, [dict(name="w", start=90, end=94)], [2, 4], 6, 100, alignment)
        self.assertFalse(report["complete"])
        window = report["windows"][0]
        self.assertEqual(window["status"], "incomplete")
        self.assertEqual(window["interval"], dict(start=101.0, end=103.0, samples=3, last_read_end=103.0))
        self.assertIn(dict(tid=77, start=102.0, end=102.0, reason="thread sampling gap"), window["incomplete"])

    def test_sampling_errors_prevent_completion_and_are_all_recorded(self):
        alignment = measure.clock_alignment(self.probe(95, 85, 0), self.probe(110, 100, 15), [])
        samples = series()
        for sample in samples:
            sample["time_after"] = sample["time"]
        errors = [f"failure {i}" for i in range(7)]
        sampler = type("Sampler", (), dict(samples=samples, errors=errors))()
        report = measure.host_report(sampler, [dict(name="w", start=90, end=94)], [2, 4], 6, 100, alignment)
        self.assertEqual(report["windows"][0]["status"], "sampled")
        self.assertEqual(report["errors"], errors)
        self.assertFalse(report["complete"])

    def test_counter_read_crossing_safe_end_is_excluded(self):
        alignment = measure.clock_alignment(self.probe(95, 85, 0), self.probe(110, 100, 15), [])
        samples = series()
        for sample in samples:
            sample["time_after"] = sample["time"]
        samples[3]["time_after"] = 104
        sampler = type("Sampler", (), dict(samples=samples, errors=[]))()
        report = measure.host_report(sampler, [dict(name="w", start=90, end=94)], [2, 4], 6, 100, alignment)
        self.assertEqual(report["windows"][0]["interval"],
                         dict(start=101.0, end=102.0, samples=2, last_read_end=102.0))

    def test_drift_jump_and_missing_probes_are_unsampled(self):
        before = self.probe(95, 85, 0)
        for after in (self.probe(110, 99, 15), self.probe(111, 100, 15), None):
            with self.subTest(after=after):
                alignment = measure.clock_alignment(before, after, [])
                self.assertFalse(alignment["adequate"])
                sampler = type("Sampler", (), dict(samples=series(), errors=[]))()
                window = measure.host_report(sampler, [dict(name="w", start=90, end=94)],
                                             [2, 4], 6, 100, alignment)["windows"][0]
                self.assertEqual(window["status"], "unsampled")
                self.assertNotIn("cpus", window)

    def test_invalid_and_outside_windows_are_unsampled_in_order(self):
        alignment = measure.clock_alignment(self.probe(95, 85, 0), self.probe(110, 100, 15), [])
        samples = series()
        for sample in samples:
            sample["time_after"] = sample["time"]
        sampler = type("Sampler", (), dict(samples=samples, errors=[]))()
        windows = [dict(name="outside", start=84, end=90), dict(name="reversed", start=94, end=90),
                   dict(name="nan", start=float("nan"), end=94), dict(name="missing", end=94),
                   dict(name="short", start=90, end=90.01)]
        report = measure.host_report(sampler, windows, [2, 4], 6, 100, alignment)
        self.assertFalse(report["complete"])
        self.assertEqual([w["name"] for w in report["windows"]], [w["name"] for w in windows])
        self.assertTrue(all(w["status"] == "unsampled" and "cpus" not in w for w in report["windows"]))

    def test_host_step_during_sampling_is_rejected(self):
        before, after = self.probe(95, 85, 0), self.probe(110, 100, 15)
        samples = [dict(time=100, time_after=100, monotonic_before=5, monotonic_after=5),
                   dict(time=102, time_after=102, monotonic_before=6, monotonic_after=6)]
        self.assertFalse(measure.clock_alignment(before, after, samples)["adequate"])
        samples[1]["time"] = float("nan")
        self.assertFalse(measure.clock_alignment(before, after, samples)["adequate"])


class SamplerTest(unittest.TestCase):
    def setUp(self):
        self.proc = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.proc)
        (self.proc / "stat").write_text("cpu  1 2 3 4 5 6 7 0 0 0\ncpu2 10 1 5 900 3 1 2 0 0 0\n"
                                        "cpu4 20 0 6 800 0 0 0 0 0 0\ncpu6 30 0 7 700 0 0 0 0 0 0\nintr 5\nbtime 5\n")
        self.schedstat(16)
        for tid, comm, run, wait, switches, cpu in ((1, "qemu-system-x86", 100, 7, 3, 6),
                                                     (10, "CPU 0/KVM", 900, 11, 5, 2)):
            task = self.proc / f"1/task/{tid}"
            task.mkdir(parents=True)
            (task / "comm").write_text(comm + "\n")
            (task / "stat").write_text(f"{tid} ({comm}) S " + "0 " * 18 + f"{tid * 10} 0\n")
            (task / "schedstat").write_text(f"{run} {wait} 4\n")
            (task / "status").write_text(f"Name:\t{comm}\nvoluntary_ctxt_switches:\t9\n"
                                         f"nonvoluntary_ctxt_switches:\t{switches}\nCpus_allowed_list:\t{cpu}\n")

    def schedstat(self, version, rq_cpu_time=(2000, 4000, 6000)):
        """A /proc/schedstat of `version` with CPUs 2, 4 and 6 (and their domain lines)."""
        lines = [f"version {version}", "timestamp 4295000000"]
        for cpu, ns in zip((2, 4, 6), rq_cpu_time):
            lines += [f"cpu{cpu} 0 0 11 12 13 14 {ns} {ns + 1} 17",
                      f"domain0 00000000,00000055 " + " ".join(["0"] * 45)]
        (self.proc / "schedstat").write_text("\n".join(lines) + "\n")

    def tree(self):
        return {str(p): p.read_text() if p.is_file() else None for p in sorted(self.proc.rglob("*"))}

    def test_one_sample(self):
        value = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 42.0)
        self.assertEqual((value["time"], value["boot"]), (42.0, 5))
        self.assertEqual(value["cpus"][2], stat(10, 1, 5, 900, 3, 1, 2))
        self.assertEqual(value["rq_cpu_time"], {2: 2000, 4: 4000, 6: 6000})
        self.assertEqual(value["threads"], {1: dict(thread("qemu-system-x86", 100, 7, 3), starttime=10),
                                            10: dict(thread("CPU 0/KVM", 900, 11, 5), starttime=100)})
        with self.assertRaisesRegex(Failure, "no line of CPUs 8"):
            measure.sample(self.proc, 1, [2, 8])

    def test_rq_cpu_time_of_schedstat_versions_15_and_16(self):
        for version in (15, 16):
            with self.subTest(version=version):
                self.schedstat(version, (729011558656548, 5, 0))
                self.assertEqual(measure.sample(self.proc, 1, [2, 4, 6])["rq_cpu_time"],
                                 {2: 729011558656548, 4: 5, 6: 0})
        with self.assertRaisesRegex(Failure, "/proc/schedstat has no line of CPUs 8"):
            measure.schedstat_cpus((self.proc / "schedstat").read_text(), [2, 8])

    def test_other_schedstat_versions_and_cpu_lines_fail(self):
        for text, message in (("version 14\ncpu2 0 0 0 0 0 0 1 2 3\n", "'version 14', not version 15 or 16"),
                              ("version 17\ncpu2 0 0 0 0 0 0 1 2 3\n", "'version 17', not version 15 or 16"),
                              ("cpu2 0 0 0 0 0 0 1 2 3\n", "starts 'cpu2 .*', not version"),
                              ("", "starts '', not version"),
                              ("version 16\ncpu2 0 0 0 0 0 0 1 2\n", "has 8 fields, not 9"),
                              ("version 16\ncpu2 0 0 0 0 0 0 1 2 3 4\n", "has 10 fields, not 9")):
            with self.subTest(text=text):
                (self.proc / "schedstat").write_text(text)
                with self.assertRaisesRegex(Failure, message):
                    measure.sample(self.proc, 1, [2])

    def test_an_unreadable_or_mismatched_schedstat_is_a_sampler_error(self):
        for setup in (lambda: (self.proc / "schedstat").unlink(), lambda: self.schedstat(17)):
            with self.subTest(setup=setup):
                self.schedstat(16)
                setup()
                with measure.Sampler(1, [2, 4, 6], proc=self.proc, interval=0.01) as sampler:
                    pass
                self.assertEqual(sampler.samples, [])
                self.assertTrue(sampler.errors)

    def test_fake_proc_rq_cpu_time_per_window(self):
        first = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 1)
        self.schedstat(16, (2000 + 1_200_000_000, 4000, 6000 + 50_000_000))
        (self.proc / "1/task/10/schedstat").write_text(f"{900 + 1_000_000_000} 11 4\n")
        (self.proc / "1/task/1/schedstat").write_text(f"{100 + 80_000_000} 7 4\n")
        second = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 2)
        (window,) = measure.intrusion([first, second], [dict(name="w", start=1, end=2)], [2, 4], 6, 100)
        # The fake /proc/stat ticks are unchanged: busy_us 0 while QEMU ran, rq_cpu_time saw it.
        self.assertEqual(window["cpus"]["2"], dict(role="vcpu", busy_us=0, qemu_us=1_000_000, foreign_us=-1_000_000,
                                                   rq_busy_us=1_200_000, rq_foreign_us=200_000))
        self.assertEqual(window["cpus"]["4"], dict(role="vcpu", busy_us=0, qemu_us=0, foreign_us=0,
                                                   rq_busy_us=0, rq_foreign_us=0))
        self.assertEqual(window["cpus"]["6"], dict(role="emulator", busy_us=0, qemu_us=80_000, foreign_us=-80_000,
                                                   rq_busy_us=50_000, rq_foreign_us=-30_000))

    def test_fake_proc_affinity_drives_attribution(self):
        task = self.proc / "1/task/3"
        task.mkdir()
        (task / "comm").write_text("worker\n")
        (task / "schedstat").write_text("0 0 0\n")
        (task / "status").write_text("Cpus_allowed_list:\t2\nnonvoluntary_ctxt_switches:\t0\n")
        first = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 1)
        (task / "schedstat").write_text("500000000 100 1\n")
        (task / "status").write_text("Cpus_allowed_list:\t2\nnonvoluntary_ctxt_switches:\t3\n")
        second = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 2)
        windows = [dict(name="w", start=1, end=2)]
        (window,) = measure.intrusion([first, second], windows, [2, 4], 6, 100)
        self.assertEqual(window["status"], "sampled")
        self.assertEqual((window["cpus"]["2"]["qemu_us"], window["cpus"]["6"]["qemu_us"]), (500_000, 0))
        for affinity in ("6", "2,6", "8"):
            with self.subTest(affinity=affinity):
                (task / "status").write_text(f"Cpus_allowed_list:\t{affinity}\nnonvoluntary_ctxt_switches:\t3\n")
                changed = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 2)
                (window,) = measure.intrusion([first, changed], windows, [2, 4], 6, 100)
                self.assertEqual(window["status"], "incomplete")
                worker = next(t for t in window["threads"] if t["tid"] == 3)
                self.assertEqual((worker["cpu"], worker["wait_ns"], worker["nonvoluntary_switches"]), (None, 100, 3))
                self.assertEqual(window["cpus"]["2"]["qemu_us"], 0)

    def test_fake_proc_new_worker_uses_first_observation_as_baseline(self):
        first = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 10)
        task = self.proc / "1/task/3"
        task.mkdir()
        (task / "comm").write_text("worker\n")
        (task / "stat").write_text("3 (worker) S " + "0 " * 18 + "550 0\n")
        (task / "schedstat").write_text("300000000 30 1\n")
        (task / "status").write_text("Cpus_allowed_list:\t2\nnonvoluntary_ctxt_switches:\t3\n")
        second = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 11)
        (task / "schedstat").write_text("500000000 50 1\n")
        (task / "status").write_text("Cpus_allowed_list:\t2\nnonvoluntary_ctxt_switches:\t5\n")
        third = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 12)
        (window,) = measure.intrusion([first, second, third], [dict(name="w", start=10, end=12)], [2, 4], 6, 100)
        self.assertEqual(window["status"], "incomplete")
        self.assertEqual(window["cpus"]["2"]["qemu_us"], 200_000)
        worker = next(t for t in window["threads"] if t["tid"] == 3)
        self.assertEqual((worker["wait_ns"], worker["nonvoluntary_switches"]), (20, 2))

    def test_vanished_enumerated_task_records_gap_even_if_never_observed(self):
        first = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 10)
        task = self.proc / "1/task/3"
        task.mkdir()
        original = Path.read_text
        for filename in ("comm", "schedstat", "status"):
            for error in (FileNotFoundError, ProcessLookupError):
                with self.subTest(filename=filename, error=error):
                    for name, value in (("comm", "worker\n"), ("schedstat", "1 2 3\n"),
                                        ("status", "Cpus_allowed_list:\t2\nnonvoluntary_ctxt_switches:\t0\n")):
                        (task / name).write_text(value)
                    def read_text(path, *args, **kwargs):
                        if path == task / filename:
                            raise error()
                        return original(path, *args, **kwargs)
                    with patch.object(Path, "read_text", read_text):
                        second = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 11)
                    self.assertEqual(second["gaps"], [3])
                    self.assertNotIn(3, second["threads"])
                    (window,) = measure.intrusion([first, second], [dict(name="w", start=10, end=11)],
                                                  [2, 4], 6, 100)
                    self.assertEqual(window["status"], "incomplete")
                    self.assertIn(dict(tid=3, start=11, end=11, reason="thread sampling gap"), window["incomplete"])

    def test_an_emulator_worker_vanishing_while_read_has_exited_and_a_vcpu_thread_fails(self):
        # read whole once, then gone while the next sample reads its status (ENOENT or ESRCH)
        original = Path.read_text
        for comm, cpu, vanished in (("worker", 6, True), ("CPU 2/KVM", 6, False), ("worker", 2, False)):
            for error in (FileNotFoundError, ProcessLookupError):
                with self.subTest(comm=comm, cpu=cpu, error=error):
                    task = self.proc / "1/task/3"
                    task.mkdir(exist_ok=True)
                    (task / "comm").write_text(f"{comm}\n")
                    (task / "stat").write_text(f"3 ({comm}) S " + "0 " * 18 + "550 0\n")
                    (task / "schedstat").write_text("300000000 30 1\n")
                    (task / "status").write_text(f"Cpus_allowed_list:\t{cpu}\nnonvoluntary_ctxt_switches:\t3\n")
                    first = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 10)
                    (task / "schedstat").write_text("400000000 40 1\n")
                    second = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 11)

                    def read_text(path, *args, **kwargs):
                        if path == task / "status":
                            raise error()
                        return original(path, *args, **kwargs)
                    with patch.object(Path, "read_text", read_text):
                        third = measure.sample(self.proc, 1, [2, 4, 6], clock=lambda: 12)
                    self.assertEqual(third["gaps"], [3])
                    (window,) = measure.intrusion([first, second, third], [dict(name="w", start=10, end=12)],
                                                  [2, 4], 6, 100)
                    worker = next(t for t in window["threads"] if t["tid"] == 3)
                    self.assertEqual(worker["run_ns"], 100_000_000)
                    if vanished:
                        self.assertEqual(window["status"], "sampled")
                        self.assertEqual(window["vanished_mid_read"],
                                         [dict(tid=3, comm="worker", last_read=11, vanished=12)])
                        self.assertEqual(window["cpus"]["6"]["bound"], "upper")
                    else:
                        self.assertEqual(window["status"], "incomplete")
                        self.assertIn(dict(tid=3, start=12, end=12, reason="thread sampling gap"),
                                      window["incomplete"])
                        self.assertNotIn("vanished_mid_read", window)

    def test_samples_while_running_and_writes_nothing(self):
        before = self.tree()
        with measure.Sampler(1, [2, 4, 6], proc=self.proc, interval=0.01) as sampler:
            while len(sampler.samples) < 3:
                pass
        count = len(sampler.samples)
        self.assertFalse(sampler.is_alive())
        self.assertEqual(sampler.errors, [])
        self.assertEqual(self.tree(), before)
        times = [s["time"] for s in sampler.samples]
        self.assertEqual(times, sorted(times))
        report = measure.host_report(sampler, [dict(name="w", start=times[0], end=times[-1])], [2, 4], 6, clk_tck=100)
        self.assertEqual((report["clock"], report["samples"], report["windows"][0]["status"]),
                         ("CLOCK_REALTIME", count, "unsampled"))

    def test_a_vanished_qemu_is_an_error_not_a_crash(self):
        shutil.rmtree(self.proc / "1")
        with measure.Sampler(1, [2], proc=self.proc, interval=0.01) as sampler:
            pass
        self.assertEqual(sampler.samples, [])
        self.assertTrue(sampler.errors)



class GuestBesideTest(unittest.TestCase):
    def host(self):
        cpu = lambda: dict(role="vcpu", busy_us=1, qemu_us=1, foreign_us=0, rq_busy_us=1, rq_foreign_us=0)
        return dict(vcpus=[2, 4], windows=[dict(name="w", status="sampled", cpus={"2": cpu(), "4": cpu(), "6": cpu()}),
                                           dict(name="u", status="unsampled")])

    def test_each_guest_vcpus_counts_go_beside_its_host_cpu(self):
        host = self.host()
        guest = dict(cpus={"0": dict(loc=100, steal_ticks=3, steal_us=30_000),
                           "1": dict(loc=7, steal_ticks=0, steal_us=0)})
        points = [dict(window="w", stack=dict(vcpus=guest)), dict(window="u", stack=dict(vcpus=guest)),
                  dict(window="w", stack=dict()), dict(window="w", stack=None)]
        measure.guest_beside(host, points)
        cpus = host["windows"][0]["cpus"]
        self.assertEqual(cpus["2"]["guest"], dict(vcpu=0, loc=100, steal_ticks=3, steal_us=30_000))
        self.assertEqual(cpus["4"]["guest"], dict(vcpu=1, loc=7, steal_ticks=0, steal_us=0))
        self.assertEqual(cpus["2"]["rq_foreign_us"], 0)
        self.assertNotIn("guest", cpus["6"])
        # an unsampled window has no CPUs to put them beside
        self.assertNotIn("cpus", host["windows"][1])

    def test_a_guest_cpu_without_a_vcpu_is_refused(self):
        with self.assertRaisesRegex(Failure, "guest CPU 2 of window w has no vCPU"):
            measure.guest_beside(self.host(), [dict(window="w", stack=dict(vcpus=dict(cpus={"2": dict(loc=1)})))])


if __name__ == "__main__":
    unittest.main()
