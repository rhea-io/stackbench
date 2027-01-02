"""DPDK's recorder of every frame (frameworks/record/sb_frames.h), without EAL and card: test_frames.c."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

CFLAGS = os.environ.get("STACKBENCH_DPDK_CFLAGS")


@unittest.skipUnless(CFLAGS, "needs STACKBENCH_DPDK_CFLAGS (libdpdk.pc's, set by tests.selftest)")
class FramesTest(unittest.TestCase):
    def test_recorded_file(self):
        here = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as d:
            subprocess.run([shutil.which("cc") or "gcc", "-O2", "-Wall", "-Wextra", "-Werror", *CFLAGS.split(),
                            f"-I{here.parents[1] / 'frameworks/record'}", str(here / "test_frames.c"), "-o", f"{d}/test"],
                           check=True)
            subprocess.run([f"{d}/test"], check=True, timeout=60)
