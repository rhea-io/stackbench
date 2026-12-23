#!/usr/bin/env python3
"""Build src/iip.c with doubles of DPDK and libevent and check the order of its
ready list (iip-ready.c). Needs iip.pc and a C compiler ($CC), as in the
package's development environment. No DPDK code is linked or started.

    iip-ready.py [--seeds N] [ADAPTER]
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

TESTS = Path(__file__).resolve().parent
FRAMEWORKS = TESTS.parents[1]
# What the adapter uses of libevent's private headers.
FAKES = {
    "event2/event-config.h": "",
    "evconfig-private.h": "",
    "event2/util.h": "typedef int evutil_socket_t;\n",
    "event-internal.h": """#pragma once
#define EV_READ 0x02
#define EV_WRITE 0x04
#define EV_CLOSED 0x80
struct event_base { void *evbase; };
""",
    "evmap-internal.h": "void evmap_io_active_(struct event_base *, evutil_socket_t, short);\n",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("adapter", nargs="?", type=Path, default=TESTS.parent / "src/iip.c")
    parser.add_argument("--seeds", type=int, default=200)
    args = parser.parse_args()
    flags = subprocess.run(["pkg-config", "--cflags", "iip"], check=True, text=True,
                           stdout=subprocess.PIPE).stdout
    with tempfile.TemporaryDirectory(prefix="iip-ready-") as temp:
        for name, text in FAKES.items():
            path = Path(temp, "include", name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        binary = Path(temp, "iip-ready")
        # What the test doesn't reach of the engine is dropped at the link; the
        # rest of DPDK stays without an address, so that a call would crash.
        subprocess.run([*shlex.split(os.environ.get("CC", "cc")), *shlex.split(flags),
                        "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Wno-unused-parameter",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                        "-no-pie", "-fno-pie", "-Wl,--unresolved-symbols=ignore-all",
                        "-DUSE_IIP", f'-DADAPTER="{args.adapter.resolve()}"',
                        "-I", f"{temp}/include", "-I", str(TESTS.parent / "src"),
                        "-I", str(TESTS.parent / "include"),
                        "-I", str(FRAMEWORKS / "stack-executor/include"),
                        str(TESTS / "iip-ready.c"), "-o", str(binary)], check=True)
        subprocess.run([str(binary), str(args.seeds)], check=True, timeout=600)


if __name__ == "__main__":
    main()
