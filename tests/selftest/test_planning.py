"""Kernel selection, Nix argv and plans, closure-image planning."""
import json
import unittest

from selftest.support import Failure, store

from harness import nix
from harness.image import image_argv


def entry(name, output="out"):
    return dict(drv=store(name + ".drv", "d"), output=output, path=store(name if output == "out" else f"{name}-{output}"))


PLAN = dict(host=dict(qemu=entry("qemu"), utilLinux=entry("util-linux", "bin")),
            guest=dict(system=entry("system"), agent=entry("agent")))


class KernelTest(unittest.TestCase):
    KERNELS = {"6_12": "6.12.58", "6_6": "6.6.116"}

    def test_select(self):
        self.assertEqual(nix.select_kernel(self.KERNELS, "6_6"), ("6_6", "6.6.116"))

    def test_unknown_kernel_names_the_choices(self):
        with self.assertRaisesRegex(Failure, r"unknown kernel '5_4'; tests.kernels has 6_12, 6_6"):
            nix.select_kernel(self.KERNELS, "5_4")

    def test_malformed_attrset(self):
        for kernels in ({}, [], {"6_12": 6.12}):
            with self.assertRaises(Failure):
                nix.select_kernel(kernels, "6_12")

    def test_pick_refuses_expression_injection(self):
        self.assertEqual(nix.pick("6_12"), 'x: x."6_12"')
        with self.assertRaisesRegex(Failure, "invalid attribute"):
            nix.pick('6_12"; builtins.abort "x')


class NixArgvTest(unittest.TestCase):
    def test_eval(self):
        argv = nix.eval_argv("/repo", "tests.bootPlan", nix.pick("6_12"))
        self.assertEqual(argv[:3], ["nix", "--extra-experimental-features", "nix-command flakes"])
        self.assertEqual(argv[3:], ["eval", "--json", "/repo#tests.bootPlan", "--apply", 'x: x."6_12"'])

    def test_build_realises_planned_outputs(self):
        argv = nix.build_argv(PLAN, 16)
        self.assertEqual(argv[3:9], ["build", "--no-link", "--json", "--cores", "16", "--max-jobs"])
        self.assertIn(f"{store('util-linux.drv', 'd')}^bin", argv)
        self.assertEqual(len([a for a in argv if "^" in a]), 4)

    def test_check_build_maps_and_verifies(self):
        built = [dict(drvPath=e["drv"], outputs={e["output"]: e["path"]}) for g in PLAN.values() for e in g.values()]
        paths = nix.check_build(PLAN, json.dumps(built))
        self.assertEqual(paths["host"]["utilLinux"], store("util-linux-bin"))
        built[0]["outputs"] = {"out": store("other")}
        with self.assertRaisesRegex(Failure, "planned"):
            nix.check_build(PLAN, json.dumps(built))

    def test_validate_plan(self):
        self.assertIs(nix.validate_plan(PLAN), PLAN)
        for bad in ({}, dict(guest={}), dict(guest=dict(x=dict(drv="/tmp/x.drv", output="out", path=store("x")))),
                    dict(guest=dict(x=dict(entry("x"), extra=1))),
                    dict(guest=dict(x=dict(entry("x"), drv=store("x"))))):
            with self.assertRaises(Failure):
                nix.validate_plan(bad)

    def test_closure(self):
        roots = [store("system"), store("agent")]
        text = "\n".join([store("glibc"), *roots, store("glibc")]) + "\n"
        self.assertEqual(nix.parse_closure(text, roots), sorted({store("glibc"), *roots}))
        with self.assertRaisesRegex(Failure, "lacks a root"):
            nix.parse_closure(store("glibc"), roots)
        with self.assertRaisesRegex(Failure, "not a store path"):
            nix.parse_closure("/usr/lib\n" + "\n".join(roots), roots)


class ImageTest(unittest.TestCase):
    def test_argv_holds_exactly_the_closure(self):
        closure = [store("b"), store("a"), store("b")]
        argv = image_argv("/nix/store/x-squashfs/bin/mksquashfs", closure, "/state/runs/r/store.squashfs", 8)
        self.assertEqual(argv[1:4], [store("a"), store("b"), "/state/runs/r/store.squashfs"])
        for flags in (["-keep-as-directory"], ["-all-root"], ["-noappend"], ["-comp", "lz4"], ["-processors", "8"]):
            index = argv.index(flags[0])
            self.assertEqual(argv[index:index + len(flags)], flags)

    def test_refuses_foreign_paths(self):
        for closure, image in (([], "/s/i"), (["/etc/passwd"], "/s/i"), ([store("a")], "relative"),
                               ([store("a")], "/nix/store/i")):
            with self.assertRaises(Failure):
                image_argv("mksquashfs", closure, image, 1)


if __name__ == "__main__":
    unittest.main()
