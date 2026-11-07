"""`run.py boot`: both phases with the Nix, sudo and VM boundaries faked."""
import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from selftest.support import Failure, FakeCommands, spec, store

from harness import boot, privilege
from harness.process import Cancelled, CleanupFailure

KERNELS = {"6_12": "6.12.58", "6_6": "6.6.116"}


def entry(name, output="out"):
    return dict(drv=store(name + ".drv", "d"), output=output, path=store(name))


PLAN = dict(host=dict(qemu=entry("qemu"), squashfsTools=entry("squashfs"), utilLinux=entry("util-linux", "bin")),
            guest=dict(system=entry("system"), agent=entry("agent"), caladanModules=entry("caladan-ksched")))


class PrepareTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = self.tmp / "repo"
        self.args = argparse.Namespace(kernel=None, out=self.tmp / "out", state=self.tmp / "state", timeout=900,
                                       boot_timeout=300, phase_timeout=120, build_timeout=60, image_timeout=60,
                                       build_cores=4)
        self.images = []

        def evaluate(argv):
            attr = next(a for a in argv if "#" in a).split("#")[1]
            return json.dumps({"tests.kernels": KERNELS, "tests.defaultKernel": "6_12", "tests.bootPlan": PLAN}[attr])

        def image(argv):
            path = Path(argv[argv.index("-keep-as-directory") - 1])
            path.write_bytes(b"hsqs")
            self.images.append(path)
            return ""

        built = [dict(drvPath=e["drv"], outputs={e["output"]: e["path"]}) for g in PLAN.values() for e in g.values()]
        self.commands = FakeCommands({"nix-eval": evaluate, "nix-build": json.dumps(built),
                                      "nix-closure": "\n".join(e["path"] for e in PLAN["guest"].values()) + "\n"
                                      + store("glibc"), "store-image": image})
        self.waited = []

    def prepare(self, wait=lambda argv, timeout, cwd: 0):
        def waiting(argv, timeout, cwd=None):
            self.waited.append(argv)
            return wait(argv, timeout, cwd)
        with mock.patch.object(boot, "Commands", lambda directory, deadline: self.commands), \
                mock.patch.object(boot, "spec_from_system", lambda qemu, system, agent, image: spec(store_image=str(image))), \
                mock.patch.object(boot, "wait_host", waiting):
            return boot.prepare(self.args, self.root)

    def test_builds_then_reexecutes_only_the_manifest(self):
        self.assertEqual(self.prepare(), 0)
        self.assertEqual(self.commands.names()[:2], ["sudo-check", "nix-eval"])
        self.assertEqual(self.commands.calls[0][1], ["sudo", "-n", "true"])
        closure = next(argv for name, argv in self.commands.calls if name == "store-image")
        self.assertEqual(closure[1:5], sorted([store("glibc")] + [e["path"] for e in PLAN["guest"].values()]))
        argv = self.waited[0]
        self.assertEqual(argv[:7], ["sudo", "-n", "--", "python3", "-I", "-B", str(self.root / "tests/run.py")])
        manifest_path = Path(argv[-1])
        manifest = privilege.load_manifest(manifest_path, {"boot"}, os.getuid())
        self.assertEqual(manifest["kernel"], dict(name="6_12", version="6.12.58"))
        self.assertEqual(manifest["guest"]["caladanModules"], store("caladan-ksched"))
        self.assertEqual(manifest["tools"]["mount"], store("util-linux") + "/bin/mount")
        self.assertEqual(manifest["out"], str(self.args.out))
        self.assertTrue(self.commands.cleaned)
        self.assertFalse(self.images[0].exists())

    def test_unknown_kernel_stops_before_building(self):
        self.args.kernel = "5_4"
        with self.assertRaisesRegex(Failure, "unknown kernel '5_4'"):
            self.prepare()
        self.assertNotIn("nix-build", self.commands.names())
        self.assertEqual(self.waited, [])

    def test_cancellation_removes_the_image(self):
        def cancelled(argv, timeout, cwd):
            raise Cancelled("cancelled by SIGTERM")
        with self.assertRaises(Cancelled):
            self.prepare(cancelled)
        self.assertTrue(self.commands.cleaned)
        self.assertFalse(self.images[0].exists())

    def test_refuses_used_out_directory(self):
        self.args.out.mkdir()
        (self.args.out / "boot.json").write_text("{}")
        with self.assertRaisesRegex(Failure, "not empty"):
            self.prepare()
        self.assertEqual(self.commands.calls, [])


class FakeAgent:
    def __init__(self, report, returncode=0):
        self.report, self.returncode, self.calls = report, returncode, []

    def run(self, argv, timeout):
        self.calls.append(argv)
        return dict(returncode=self.returncode, timed_out=False, stdout="", stderr="")

    def fetch(self, path, destination):
        destination.mkdir(parents=True)
        (destination / "caladan-modules.json").write_text(json.dumps(self.report))


class FakeVm:
    instances = []

    def __init__(self, spec, run_dir, out_dir, commands, tools, kernel="6.12.58", report=None, fail=None,
                 close_error=None):
        self.kernel, self.fail, self.close_error = kernel, fail, close_error
        self.agent = FakeAgent(report or {})
        self.closed = self.shut_down = False
        FakeVm.instances.append(self)

    def start(self, timeout):
        if self.fail:
            raise self.fail
        return dict(kernel=self.kernel, os="nixos", boot_id="b", nonce="n")

    def shutdown(self, timeout):
        self.shut_down = True

    def close(self):
        self.closed = True
        if self.close_error:
            raise self.close_error


GOOD = dict(passed=True, errors=[], ksched=dict(loaded=True, unloaded=True), fake_idle=dict(loaded=True, unloaded=True))


class ExecuteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "out").mkdir()
        self.manifest = dict(out=str(self.tmp / "out"), run_dir=str(self.tmp), timeout=60, boot_timeout=30,
                             phase_timeout=30, kernel=dict(name="6_12", version="6.12.58"), spec=spec().to_json(),
                             tools={}, guest=dict(agent=store("agent"), caladanModules=store("caladan-ksched"),
                                                  system=store("system")))
        FakeVm.instances.clear()

    def execute(self, **vm):
        with mock.patch.object(boot, "Vm", lambda *args: FakeVm(*args, **vm)):
            code = boot.execute(self.manifest, os.getuid(), os.getgid())
        return code, json.loads((self.tmp / "out/boot.json").read_text())

    def test_reports_the_contract(self):
        code, result = self.execute(report=GOOD)
        self.assertEqual(code, 0)
        self.assertEqual({k: result[k] for k in ("kernel", "os", "modules", "passed")},
                         dict(kernel="6.12.58", os="nixos", passed=True,
                              modules=dict(ksched=dict(loaded=True, unloaded=True), fake_idle=dict(loaded=True, unloaded=True))))
        vm = FakeVm.instances[0]
        self.assertTrue(vm.shut_down and vm.closed)
        self.assertEqual(vm.agent.calls[0], [store("agent") + "/bin/stackbench-guest", "caladan-modules", "--modules",
                                             store("caladan-ksched"), "--out", "/run/stackbench/out/caladan-modules.json"])

    def test_failed_phase(self):
        report = dict(GOOD, passed=False, errors=["load: insmod failed"], ksched=dict(loaded=False, unloaded=False))
        code, result = self.execute(report=report)
        self.assertEqual(code, 1)
        self.assertIn("insmod failed", result["error"])
        self.assertEqual(result["modules"]["ksched"], dict(loaded=False, unloaded=False))
        self.assertTrue(FakeVm.instances[0].closed)

    def test_wrong_kernel(self):
        code, result = self.execute(kernel="6.6.116", report=GOOD)
        self.assertEqual(code, 1)
        self.assertIn("is not 6.12.58", result["error"])

    def test_boot_failure_and_cancellation_still_clean_up(self):
        for error in (Failure("QEMU exited"), Cancelled("cancelled by SIGTERM")):
            with self.subTest(error=error):
                (self.tmp / "out/boot.json").unlink(missing_ok=True)
                code, result = self.execute(fail=error)
                self.assertEqual(code, 1)
                self.assertEqual(result["error"], str(error))
                self.assertEqual(result["cleanup"], dict(passed=True))
                self.assertTrue(FakeVm.instances[-1].closed)

    def test_unconfirmed_cleanup_fails_the_boot(self):
        code, result = self.execute(report=GOOD, close_error=CleanupFailure("owned process remains"))
        self.assertEqual(code, 1)
        self.assertFalse(result["passed"])
        self.assertEqual(result["cleanup"], dict(passed=False, error="owned process remains"))


if __name__ == "__main__":
    unittest.main()
