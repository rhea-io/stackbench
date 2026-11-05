#!/usr/bin/env python3
"""SIMULATED TCP write half-close over production mTCP engine and API code.

The production api.c, tcp_in.c, tcp_out.c, timer.c, tcp_stream.c, eventpoll.c,
socket.c, fhash.c, tcp_util.c and the stream-queue, send- and receive-buffer
sources are compiled whole, with the engine-loop functions extracted verbatim
from core.c, under AddressSanitizer and UndefinedBehaviorSanitizer. The test
plays the NIC and the peer: it builds IPv4/TCP packets for ProcessTCPPacket and
captures transmitted segments at IPOutput. Memory pools and the address/route
lookups are test doubles. No EAL, NIC, peer kernel or VM is involved.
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

WHOLE = ("api.c", "eventpoll.c", "socket.c", "pipe.c", "tcp_stream.c",
         "tcp_in.c", "tcp_out.c", "timer.c", "tcp_util.c", "fhash.c",
         "tcp_stream_queue.c", "tcp_send_buffer.c", "tcp_sb_queue.c",
         "tcp_ring_buffer.c", "tcp_rb_frag_queue.c")
CORE = ("struct mtcp_sender *\nCreateMTCPSender(",
        "void\nFlushEpollEvents(",
        "static void\nEnterFINState(",
        "static void\nAbortStream(",
        "void\nHandleApplicationCalls(",
        "void\nWritePacketsToChunks(",
        "struct listener_command {")
# The harness replays one RunMainLoop iteration in this order.
LOOP = ("ProcessPacket(", "CheckRtmTimeout(", "CheckTimewaitExpire(",
        "CheckConnectionTimeout(", "FlushEpollEvents(",
        "HandleApplicationCalls(", "WritePacketsToChunks(")


def section(source, signature):
    start = source.index(signature)
    return source[start:source.index("/*---", start)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dpdk-sdk", type=Path, default=os.environ.get("DPDK_SDK") or None)
    parser.add_argument("--cc", default=os.environ.get("CC"))
    parser.add_argument("groups", nargs="*", help="case groups to run (default: all)")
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

    core = (ROOT / "mtcp/core.c").read_text()
    loop = section(core, "void\nRunMainLoop(")
    positions = [loop.index(call) for call in LOOP]
    if positions != sorted(positions):
        raise SystemExit("RunMainLoop no longer runs " + " -> ".join(LOOP))
    parts = []
    for signature in CORE:
        text = section(core, signature)
        if signature.startswith("struct listener_command"):
            # Shutdown reporting is not part of the harness.
            text = text[:text.index("static void\nCompleteShutdown(")]
        parts.append(text)

    print("SIMULATED: production mTCP engine/API, test NIC and peer; no EAL, NIC, peer kernel or VM")
    with tempfile.TemporaryDirectory(prefix="mtcp-half-close-") as tmp:
        directory = Path(tmp)
        (directory / "core.inc").write_text("\n".join(parts))
        flags = compiler + [
            "-std=gnu11", "-O1", "-g", "-DDISABLE_HWCSUM",
            "-ffunction-sections", "-fdata-sections",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            "-fno-omit-frame-pointer",
            "-I" + str(directory), "-I" + str(ROOT / "mtcp/include"),
            "-I" + str(ROOT / "util/include"), "-I" + str(args.dpdk_sdk / "include"),
        ]
        objects = []
        for name in WHOLE:
            obj = directory / (name + ".o")
            subprocess.run(flags + ["-c", str(ROOT / "mtcp" / name), "-o", str(obj)],
                           check=True)
            objects.append(str(obj))
        binary = directory / "test"
        subprocess.run(flags + [
            "-Wall", "-Wextra", "-Wno-unused-parameter",
            "-Wl,--gc-sections", "-Wl,--wrap=StreamDequeue", "-Wl,--wrap=usleep",
            str(TESTS / "half-close.c")] + objects + ["-o", str(binary), "-lpthread"],
            check=True)
        subprocess.run([str(binary)] + args.groups, check=True, timeout=300)


if __name__ == "__main__":
    main()
