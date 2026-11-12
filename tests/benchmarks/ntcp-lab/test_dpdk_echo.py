"""ntcp-lab against the real dpdk_echo (.#stacks.ntcp.dpdkEcho): its usage passes the plugin's
build check, and dpdk_echo's own argument parser takes the argument list of every run of the
matrix. Each list gets one more `--eal` option EAL does not know, so rte_eal_init fails at its
first step (eal_collate_args), before it reads CPUs, buses or hugepages: dpdk_echo has taken the
list once it prints its `EAL ...` line; a list it refuses ends in `dpdk_echo: ...` before that.
No device, hugepage or network is touched.

Runs where NTCP_LAB_DPDK_ECHO names the variant's output; skipped elsewhere.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

import selftest.support  # noqa: F401  (paths)

from harness import plan as planning, plugins
from harness.process import Commands
import stacks

import ntcp_lab_runs as runs  # next to this file

VARIANT = os.environ.get("NTCP_LAB_DPDK_ECHO")
PLUGIN = plugins.load("ntcp-lab")
CASES = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2])}
UNKNOWN_EAL = "--stackbench-not-an-eal-option"
CLIENT_MAC = "52:54:00:51:00:02"


@unittest.skipUnless(VARIANT, "needs NTCP_LAB_DPDK_ECHO (.#stacks.ntcp.dpdkEcho)")
class RealDpdkEchoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.program = str(Path(VARIANT) / "bin/dpdk_echo")

    def parsed(self, argv):
        result = subprocess.run([*argv, "--eal", UNKNOWN_EAL], capture_output=True, text=True, timeout=60)
        return result.returncode, result.stderr.splitlines()

    def test_the_build_check_takes_its_usage(self):
        root = self.tmp / "root"
        (root / "bin").mkdir(parents=True)
        for program in ("ntcp-lab-python", "ntcp-lab-tcpdump"):
            (root / "bin" / program).write_text("#!/bin/sh\n")
            (root / "bin" / program).chmod(0o755)
        passthru = {name: str(self.tmp / name) for name in stacks.guest_roots("ntcp")}
        for path in passthru.values():
            Path(path).mkdir()
        built = dict(variant=VARIANT, passthru=passthru, roots=dict(guest=str(root)))
        plugin = type(PLUGIN)()
        plugin.check_build(CASES["ntcp-1"], built, Commands(self.tmp / "logs", time.monotonic() + 120))
        self.assertEqual(plugin.guest_config(CASES["ntcp-1"], built)["build"]["executable"], self.program)

    def test_its_parser_takes_every_run(self):
        config = PLUGIN.guest_config(CASES["ntcp-1"], {})
        matrix = runs.matrix(self.program, stacks.SERVER_PCI, stacks.SERVER_ADDRESS, stacks.CLIENT_ADDRESS,
                             stacks.PREFIX, PLUGIN.ports[0], CLIENT_MAC, stacks.roles("ntcp", 1)["server"],
                             config["duration"], config["connections"])
        self.assertEqual(len(matrix), len(runs.specs()))
        for run in matrix:
            with self.subTest(run["name"]):
                code, lines = self.parsed(run["argv"])
                self.assertNotEqual(code, 0)
                self.assertTrue(lines and lines[0].startswith(f"EAL -a {stacks.SERVER_PCI},dv_flow_en=1 "), lines)
                self.assertIn("--in-memory", lines[0].split())
                self.assertIn(UNKNOWN_EAL, lines[0].split())
        # the probe tells a refused list apart: one --cpu more than members
        self.assertEqual(self.parsed(matrix[0]["argv"] + ["--cpu", "9"]),
                         (1, ["dpdk_echo: --cpu given once per member"]))


if __name__ == "__main__":
    unittest.main()
