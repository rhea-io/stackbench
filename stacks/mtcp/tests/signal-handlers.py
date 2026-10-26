#!/usr/bin/env python3
"""Run the offline mTCP signal dispatch regression.

Compiles the production core.c into the test and keeps only configuration and
signal setup; the dataplane is dropped by section collection. No EAL, NIC,
peer or VM is started.
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

DEFAULT_DPDK = "/nix/store/f4hf6srld3f96i7z49vrw125pyd2qk2s-dpdk"
TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dpdk-sdk", type=Path,
                        default=Path(os.environ.get("DPDK_SDK", DEFAULT_DPDK)))
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    args = parser.parse_args()
    if not (args.dpdk_sdk / "include/rte_config.h").is_file():
        raise SystemExit(f"DPDK SDK headers not found under {args.dpdk_sdk}; pass --dpdk-sdk")
    with tempfile.TemporaryDirectory(prefix="mtcp-signal-handlers-") as tmp:
        binary = Path(tmp) / "test"
        command = shlex.split(args.cc) + [
            "-std=gnu11", "-O0", "-g", "-Wall", "-Wextra",
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-DMTCP_CORE_SOURCE=\"" + str(TESTS / ".." / "mtcp/core.c") + "\"",
            "-I" + str(ROOT / "mtcp/include"), "-I" + str(ROOT / "util/include"),
            "-I" + str(args.dpdk_sdk / "include"),
            str(TESTS / "signal-handlers.c"), "-o", str(binary), "-lpthread",
        ]
        subprocess.run(command, check=True)
        subprocess.run([str(binary)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
