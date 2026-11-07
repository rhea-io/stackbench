"""The guest's caladan-modules phase against a simulated kernel."""
from pathlib import Path
import shutil
import tempfile
import unittest

import selftest.support  # noqa: F401  (paths)
import guest

RELEASE = "6.12.58"


class FakeKernel:
    """modinfo/insmod/rmmod over a temporary /sys; fake_idle stays busy until its driver is released."""

    def __init__(self, sysfs, vermagic=RELEASE, failing=()):
        self.sysfs, self.vermagic, self.failing = sysfs, vermagic, failing
        self.calls = []

    def __call__(self, argv, timeout=60):
        self.calls.append(argv)
        command, target = argv[0], argv[-1] if argv[0] != "insmod" else argv[1]
        if command == "modinfo":
            return f"{self.vermagic} SMP preempt mod_unload modversions \n"
        name = Path(target).stem
        if name in self.failing:
            raise guest.PhaseError(f"{command} {name}: Operation not permitted")
        module = self.sysfs / "module" / name
        if command == "insmod":
            module.mkdir(parents=True)
            (module / "initstate").write_text("live\n")
            if name == "fake_idle":
                (self.sysfs / "fake_idle").mkdir()
                (self.sysfs / "fake_idle/unload").write_text("loaded\n")
        elif command == "rmmod":
            if name == "fake_idle" and (self.sysfs / "fake_idle/unload").read_text().strip() == "loaded":
                raise guest.PhaseError("rmmod fake_idle: Resource temporarily unavailable")
            shutil.rmtree(module)
            if name == "fake_idle":
                shutil.rmtree(self.sysfs / "fake_idle")
        return ""


class FakeCaladan(guest.Caladan):
    def release_idle_driver(self):
        (self.sysfs / "fake_idle/unload").write_text("unloaded\n")


class CaladanModulesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.sysfs, self.dev = self.tmp / "sys", self.tmp / "dev"
        self.sysfs.mkdir()
        self.dev.mkdir()
        self.modules = self.tmp / "modules"
        extra = self.modules / "lib/modules" / RELEASE / "extra"
        extra.mkdir(parents=True)
        for name in guest.CALADAN_MODULES:
            (extra / f"{name}.ko").write_bytes(b"\x7fELF")
        self.opened = []

    def caladan(self, kernel):
        return FakeCaladan(self.modules, RELEASE, run=kernel, sysfs=self.sysfs, dev=self.dev,
                           mknod=lambda path, mode, device: Path(path).write_text(""),
                           open_device=lambda node, major, minor: self.opened.append((node, major, minor)))

    def test_cycle_loads_checks_and_unloads_both(self):
        kernel = FakeKernel(self.sysfs)
        report = self.caladan(kernel).cycle()
        self.assertTrue(report["passed"], report["errors"])
        for name in guest.CALADAN_MODULES:
            self.assertEqual(report[name], dict(loaded=True, unloaded=True))
        commands = [(argv[0], Path(argv[1]).stem if argv[0] == "insmod" else argv[-1]) for argv in kernel.calls
                    if argv[0] != "modinfo"]
        self.assertEqual(commands, [("insmod", "fake_idle"), ("insmod", "ksched"), ("rmmod", "ksched"),
                                    ("rmmod", "fake_idle")])
        ksched = next(argv for argv in kernel.calls if argv[0] == "insmod" and "ksched" in argv[1])
        self.assertEqual(ksched[2:], ["enable_pmu=0", "nouintr=1"])
        self.assertEqual(self.opened, [(self.dev / "ksched", 280, 0)])
        self.assertTrue(report["device"]["created"] and report["device"]["removed"])
        self.assertFalse((self.dev / "ksched").exists())
        self.assertFalse((self.sysfs / "module/fake_idle").exists())

    def test_wrong_vermagic_inserts_nothing(self):
        kernel = FakeKernel(self.sysfs, vermagic="6.6.116")
        report = self.caladan(kernel).cycle()
        self.assertFalse(report["passed"])
        self.assertIn("vermagic", report["errors"][0])
        self.assertFalse(any(argv[0] in ("insmod", "rmmod") for argv in kernel.calls))
        self.assertEqual(report["ksched"], dict(loaded=False, unloaded=False))

    def test_failed_ksched_still_unloads_fake_idle(self):
        kernel = FakeKernel(self.sysfs, failing=("ksched",))
        report = self.caladan(kernel).cycle()
        self.assertFalse(report["passed"])
        self.assertEqual(report["fake_idle"], dict(loaded=True, unloaded=True))
        self.assertFalse(report["ksched"]["loaded"])
        self.assertFalse((self.sysfs / "module/fake_idle").exists())
        self.assertNotIn(["rmmod", "ksched"], kernel.calls)

    def test_refuses_preloaded_module(self):
        (self.sysfs / "module/ksched").mkdir(parents=True)
        kernel = FakeKernel(self.sysfs)
        report = self.caladan(kernel).cycle()
        self.assertIn("ksched is loaded before the phase", report["errors"][0])
        self.assertFalse(any(argv[0] in ("insmod", "rmmod") for argv in kernel.calls))
        self.assertTrue((self.sysfs / "module/ksched").exists())

    def test_modules_for_another_kernel_are_missing(self):
        report = FakeCaladan(self.modules, "6.6.116", run=FakeKernel(self.sysfs), sysfs=self.sysfs,
                             dev=self.dev).cycle()
        self.assertIn("for kernel 6.6.116 is missing", report["errors"][0])

    def test_unregister_failure_is_reported(self):
        class Stuck(FakeCaladan):
            def release_idle_driver(self):
                pass
        kernel = FakeKernel(self.sysfs)
        report = Stuck(self.modules, RELEASE, run=kernel, sysfs=self.sysfs, dev=self.dev,
                       mknod=lambda *a: Path(a[0]).write_text(""), open_device=lambda *a: None).cycle()
        self.assertFalse(report["passed"])
        self.assertEqual(report["ksched"], dict(loaded=True, unloaded=True))
        self.assertFalse(report["fake_idle"]["unloaded"])
        self.assertIn("did not unregister", " ".join(report["errors"]))


if __name__ == "__main__":
    unittest.main()
