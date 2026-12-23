#!/usr/bin/env python3
"""Build src/seastar.cc against doubles of Seastar and compare its ready list
with the walk over all interests (seastar-ready.cc). Needs Boost's headers and
a C++23 compiler ($CXX), as in the package's development environment.

    seastar-ready.py [--seeds N] [ADAPTER]
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

TESTS = Path(__file__).resolve().parent
FRAMEWORKS = TESTS.parents[1]
# The doubles in seastar-ready.cc stand for these.
SEASTAR = ("core/condition-variable", "core/iostream", "core/reactor", "core/thread",
           "net/api", "net/inet_address")
EVENT = """#pragma once
#define EV_READ 0x02
#define EV_WRITE 0x04
#define EV_CLOSED 0x80
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("adapter", nargs="?", type=Path, default=TESTS.parent / "src/seastar.cc")
    parser.add_argument("--seeds", type=int, default=200)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="seastar-ready-") as temp:
        fakes = {f"seastar/{name}.hh": "" for name in SEASTAR}
        fakes |= {"event2/event.h": EVENT, "event2/util.h": "typedef int evutil_socket_t;\n"}
        for name, text in fakes.items():
            path = Path(temp, "include", name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        binary = Path(temp, "seastar-ready")
        subprocess.run([*shlex.split(os.environ.get("CXX", "c++")), "-std=c++23", "-O1", "-g",
                        "-Wall", "-Wextra", "-Wno-missing-field-initializers",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        "-DUSE_SEASTAR", f'-DADAPTER="{args.adapter.resolve()}"',
                        "-I", f"{temp}/include", "-I", str(TESTS.parent / "src"),
                        "-I", str(TESTS.parent / "include"),
                        "-I", str(FRAMEWORKS / "stack-executor/include"),
                        str(TESTS / "seastar-ready.cc"), "-o", str(binary)], check=True)
        subprocess.run([str(binary), str(args.seeds)], check=True, timeout=600)


if __name__ == "__main__":
    main()
