#!/usr/bin/env python3
"""Test production epoll queues and registrations with simulated TCP packets."""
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

    stream = (ROOT / "mtcp/tcp_stream.c").read_text()
    tcp_in = (ROOT / "mtcp/tcp_in.c").read_text()
    core = (ROOT / "mtcp/core.c").read_text()
    api = (ROOT / "mtcp/api.c").read_text()
    with tempfile.TemporaryDirectory(prefix="mtcp-fin-epoll-") as tmp:
        directory = Path(tmp)
        (directory / "read-event.inc").write_text("\n".join(
            section(stream, signature).replace("inline void\n", "void\n", 1)
            for signature in ("inline void\nRaiseReadEvent(",
                              "inline void\nRaiseWriteEvent(",
                              "inline void\nRaiseCloseEvent(",
                              "inline void\nRaiseErrorEvent(")))
        (directory / "receive.inc").write_text(section(
            tcp_in, "static inline int\nProcessTCPPayload("))
        (directory / "fin-handler.inc").write_text("\n".join(
            section(tcp_in, signature) for signature in (
                "static inline void\nKeepFINAlive(",
                "static inline void\nHandle_TCP_ST_ESTABLISHED (",
                "static inline void\nHandle_TCP_ST_FIN_WAIT_1 (",
                "static inline void\nHandle_TCP_ST_FIN_WAIT_2 (")))
        (directory / "flush.inc").write_text(section(
            core, "void\nFlushEpollEvents("))
        (directory / "close.inc").write_text("\n".join(
            section(api, signature) for signature in (
                "static inline int\nCloseStreamSocket(", "int\nmtcp_close(")))
        command = compiler + [
            "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra",
            "-Wno-unused-parameter", "-ffunction-sections", "-fdata-sections",
            "-Wl,--gc-sections", "-Wl,--wrap=AddEpollStreamCloseEvent",
            "-Wl,--wrap=AddEpollStreamEvent",
            "-I" + str(directory),
            "-I" + str(ROOT / "mtcp/include"), "-I" + str(ROOT / "util/include"),
            "-I" + str(args.dpdk_sdk / "include"),
        ]
        if not args.no_sanitize:
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        binary = directory / "test"
        command += [str(TESTS / "fin-epoll.c"), str(ROOT / "mtcp/eventpoll.c"),
                    str(ROOT / "mtcp/socket.c"), str(ROOT / "mtcp/pipe.c"),
                    str(ROOT / "mtcp/tcp_rb_frag_queue.c"),
                    "-o", str(binary), "-lpthread"]
        subprocess.run(command, check=True)
        subprocess.run([str(binary)], check=True, timeout=120)


if __name__ == "__main__":
    main()
