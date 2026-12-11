#!/usr/bin/env python3
"""Run the offline mTCP RX checksum classification regression.

Compiles the production dpdk_module.c into the test and keeps only
dpdk_get_rptr; mbufs carry crafted RX checksum flags. No EAL, NIC, peer or VM
is started.
"""
import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dpdk-sdk", type=Path, default=os.environ.get("DPDK_SDK") or None)
    parser.add_argument("--cc", default=os.environ.get("CC"))
    parser.add_argument("--no-sanitize", action="store_true")
    parser.add_argument("--source", type=Path, default=ROOT / "mtcp/dpdk_module.c",
                        help="the dpdk_module.c to test (default: this tree's)")
    args = parser.parse_args()
    if not args.dpdk_sdk:
        parser.error("DPDK SDK required; pass --dpdk-sdk or set DPDK_SDK")
    if not (args.dpdk_sdk / "include/rte_config.h").is_file():
        parser.error(f"DPDK SDK headers not found under {args.dpdk_sdk}; pass --dpdk-sdk or set DPDK_SDK")
    if not args.cc:
        parser.error("C compiler required; pass --cc or set CC")
    try:
        compiler = shlex.split(args.cc)
    except ValueError as error:
        parser.error(f"invalid C compiler command: {error}")
    if not compiler or not shutil.which(compiler[0]):
        parser.error(f"C compiler not found: {args.cc!r}; pass --cc or set CC")
    if not args.source.is_file():
        parser.error(f"no dpdk_module.c at {args.source}")
    with tempfile.TemporaryDirectory(prefix="mtcp-rx-checksum-") as tmp:
        binary = Path(tmp) / "test"
        command = compiler + [
            "-std=gnu11", "-O0", "-g", "-Wall", "-Wextra",
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-DMTCP_DPDK_MODULE_SOURCE=\"" + str(args.source.resolve()) + "\"",
            "-I" + str(ROOT / "mtcp/include"), "-I" + str(ROOT / "util/include"),
            "-I" + str(args.dpdk_sdk / "include"),
            str(TESTS / "rx-checksum.c"), "-o", str(binary), "-lpthread",
        ]
        if not args.no_sanitize:
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        subprocess.run(command, check=True)
        subprocess.run([str(binary)], check=True, timeout=120)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
