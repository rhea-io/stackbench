#!/usr/bin/env python3
"""Build src/iip.c with iip's TCP, DPDK's mbufs and a software port and put a
backlog on it (iip-backlog.c). Needs iip.pc, numactl and a C compiler ($CC), as
in the package's development environment. EAL starts without PCI devices and
hugepages, but reads the host's CPU topology, which Nix's build sandbox lacks.

    iip-backlog.py [--test NAME] [ADAPTER]
"""
import argparse
import importlib.util
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

TESTS = Path(__file__).resolve().parent
FRAMEWORKS = TESTS.parents[1]


def fakes():
    """The headers of libevent that iip-ready.py stands in for."""
    spec = importlib.util.spec_from_file_location("iip_ready", TESTS / "iip-ready.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.FAKES


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("adapter", nargs="?", type=Path, default=TESTS.parent / "src/iip.c")
    parser.add_argument("--test", help="only this one")
    args = parser.parse_args()

    def config(what):
        return shlex.split(subprocess.run(["pkg-config", what, "iip"], check=True, text=True,
                                          stdout=subprocess.PIPE).stdout)

    with tempfile.TemporaryDirectory(prefix="iip-backlog-") as temp:
        for name, text in fakes().items():
            path = Path(temp, "include", name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        binary = Path(temp, "iip-backlog")
        # iip reads its headers unaligned, as x86-64 allows.
        subprocess.run([*shlex.split(os.environ.get("CC", "cc")), *config("--cflags"),
                        "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Wno-unused-parameter",
                        "-fsanitize=address,undefined", "-fno-sanitize=alignment",
                        "-fno-sanitize-recover=all", "-DUSE_IIP", f'-DADAPTER="{args.adapter.resolve()}"',
                        "-I", f"{temp}/include", "-I", str(TESTS.parent / "src"),
                        "-I", str(TESTS.parent / "include"),
                        "-I", str(FRAMEWORKS / "stack-executor/include"),
                        str(TESTS / "iip-backlog.c"), "-o", str(binary),
                        *config("--libs"), "-lnuma"], check=True)
        # LeakSanitizer needs ptrace, which a container may refuse.
        done = subprocess.run([str(binary), *([args.test] if args.test else [])], timeout=600,
                              env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    sys.exit(1 if done.returncode else 0)


if __name__ == "__main__":
    main()
