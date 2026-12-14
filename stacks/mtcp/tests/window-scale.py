#!/usr/bin/env python3
"""Check the production window encoding advertises a 32 MiB rcvbuf in full.

Compiles the production SendTCPPacket and ParseTCPOptions with simulated IP
output. No EAL, NIC, peer or VM is started.
"""
import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"


def section(source, signature):
    start = source.index(signature)
    return source[start:source.index("/*---", start)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dpdk-sdk", type=Path, default=os.environ.get("DPDK_SDK") or None)
    parser.add_argument("--cc", default=os.environ.get("CC"))
    parser.add_argument("--no-sanitize", action="store_true")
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

    out = (ROOT / "mtcp/tcp_out.c").read_text()
    util = (ROOT / "mtcp/tcp_util.c").read_text()
    functions = {
        "options": (out, ["static inline uint16_t\nCalculateOptionLength(",
                          "static inline void\nGenerateTCPTimestamp(",
                          "static inline void\nGenerateTCPOptions("]),
        "packet": (out, ["int\nSendTCPPacket("]),
        "parse": (util, ["void\nParseTCPOptions("]),
    }
    with tempfile.TemporaryDirectory(prefix="mtcp-window-scale-") as tmp:
        directory = Path(tmp)
        for name, (source, signatures) in functions.items():
            text = "\n".join(section(source, sig) for sig in signatures)
            (directory / (name + ".inc")).write_text(text)
        command = compiler + [
            "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra",
            "-Wno-unused-parameter", "-Wno-unused-but-set-variable", "-Wno-sign-compare",
            "-DDISABLE_HWCSUM", "-DDBGERR", "-I" + str(directory),
            "-I" + str(ROOT / "mtcp/include"), "-I" + str(ROOT / "util/include"),
            "-I" + str(args.dpdk_sdk / "include"),
        ]
        if not args.no_sanitize:
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        binary = directory / "test"
        command += [str(TESTS / "window-scale.c"), "-o", str(binary), "-lpthread"]
        subprocess.run(command, check=True)
        subprocess.run([str(binary)], check=True, timeout=120)


if __name__ == "__main__":
    main()
