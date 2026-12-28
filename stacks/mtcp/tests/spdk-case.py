#!/usr/bin/env python3
# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT
"""Run spdk-case.c on both versions of mTCP. A case with a message is a fault: the original must fail it with that
message, or the authors' code no longer shows it and the repair can go."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

TESTS = Path(__file__).resolve().parent
SOURCE = TESTS.parent / "mtcp/src"
# The card, the pools and the way out are the test's; core.c is part of spdk-case.c.
FILES = ("addr_pool api config cpu debug eventpoll fhash pipe rss socket tcp_in tcp_out tcp_rb_frag_queue "
         "tcp_ring_buffer tcp_sb_queue tcp_send_buffer tcp_stream tcp_stream_queue tcp_util timer").split()
CASES = {
    "steady": None,
    "away": None,
    "one-lost": None,
    "two-lost": None,
    "resent-at-once": None,
    "update-lost": None,
    "edge": None,
    "edge-64-kib": None,
    "written-early": None,
    "written-early-plain": None,
    "written-before-ack": None,
    "written-before-ack-plain": None,
    "written-late": "stands still for good .* 131072 in the send buffer",
    "written-late-plain": "stands still for good .* 131072 in the send buffer",
    "overtaken": "nothing arrived for 501.1 ms",
    "overtaken-and-lost": "976 bytes sent beyond the offered window",
    "old-acks": "stands still for good after 65160 bytes",
    "request-lost": "28584 bytes sent beyond the offered window",
    "late-request": "nothing arrived for 199.8 ms",
    "old-duplicate": None,
    "4-gib-after-loss": "stands still for good after 4295169264 bytes",
    "4-gib-after-7-losses": "stands still for good after 4297327984 bytes",
    "window": "the client can have 8388480 bytes under way, not 32 MiB",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--dpdk", type=Path, required=True)
    args = parser.parse_args()
    failed = False
    with tempfile.TemporaryDirectory(prefix="mtcp-spdk-case-") as directory:
        for version in ("original", "fixed"):
            # The flags with which CMake builds the installed library, warnings apart.
            subprocess.run([args.cc, "-O3", "-DNDEBUG", "-fPIC", "-fgnu89-inline", "-w", "-DNETSTAT", "-DINFO",
                            "-DDBGERR", "-DDBGCERR", "-D__USRLIB__", "-DDISABLE_PSIO", "-DDISABLE_NETMAP",
                            "-DALLOW_EXPERIMENTAL_API", "-include", "rte_config.h", "-mrtm",
                            *(["-DNETSTACKBENCH_FIXED"] if version == "fixed" else []),
                            *(f"-I{path}" for path in (SOURCE / "include", SOURCE, TESTS.parent / "util/include",
                                                       args.dpdk / "include")),
                            TESTS / "spdk-case.c", *(SOURCE / f"{name}.c" for name in FILES),
                            "-ffunction-sections", "-Wl,--gc-sections,--wrap=pthread_spin_lock,"
                            "--wrap=pthread_spin_unlock,--wrap=rand_r",
                            "-lgmp", "-lm", "-lpthread", "-o", f"{directory}/{version}"], check=True)
            for case, fault in CASES.items():
                run = subprocess.run([f"{directory}/{version}", case], cwd=directory, text=True, timeout=100,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                said = run.stdout.strip()
                print(f"{version:8} {case:24} {said}", flush=True)
                if version == "original" and fault:
                    if run.returncode != 1 or not re.search(f"^{fault}", said, re.MULTILINE):
                        print(f"  the authors' code no longer shows this fault: expected {fault!r}")
                        failed = True
                elif run.returncode:
                    failed = True
    return failed


if __name__ == "__main__":
    raise SystemExit(main())
