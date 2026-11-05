#!/usr/bin/env python3
"""Simulate packet/timer I/O around production simultaneous-FIN send paths."""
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

    api = (ROOT / "mtcp/api.c").read_text()
    out = (ROOT / "mtcp/tcp_out.c").read_text()
    inp = (ROOT / "mtcp/tcp_in.c").read_text()
    timer = (ROOT / "mtcp/timer.c").read_text()
    core = (ROOT / "mtcp/core.c").read_text()
    sendbuf = (ROOT / "mtcp/tcp_send_buffer.c").read_text()
    functions = {
        "options": (out, ["static inline uint16_t\nCalculateOptionLength(",
                          "static inline void\nGenerateTCPTimestamp(",
                          "static inline void\nGenerateTCPOptions("]),
        "packet": (out, ["int\nSendTCPPacket("]),
        "output": (out, ["int\nFlushTCPSendingBuffer(",
                         "int\nSendControlPacket(",
                         "inline int\nWriteTCPControlList(",
                         "int\nWriteTCPDataList(",
                         "inline int\nWriteTCPACKList(",
                         "struct mtcp_sender *\nGetSender(",
                         "inline void\nAddtoControlList(",
                         "inline void\nAddtoSendList(",
                         "void\nAddtoACKList(",
                         "inline void\nRemoveFromControlList(",
                         "inline void\nRemoveFromSendList(",
                         "inline void\nRemoveFromACKList(",
                         "inline void\nEnqueueACK("]),
        "ack": (inp, ["static inline void\nProcessACK(",
                      "static inline void\nKeepFINAlive(",
                      "static inline void\nHandle_TCP_ST_FIN_WAIT_1 (",
                      "static inline void\nHandle_TCP_ST_CLOSING ("]),
        "close": (api, ["static inline int\nCloseStreamSocket("]),
        "appcalls": (core, ["static void\nEnterFINState(",
                            "static void\nAbortStream(",
                            "void\nHandleApplicationCalls("]),
        "rto": (timer, ["int\nHandleRTO("]),
        "sendbuf": (sendbuf, ["size_t\nSBRemove("]),
    }
    with tempfile.TemporaryDirectory(prefix="mtcp-closing-send-") as tmp:
        directory = Path(tmp)
        for name, (source, signatures) in functions.items():
            text = "\n".join(section(source, sig) for sig in signatures)
            if name == "packet":
                text = text.replace("SendTCPPacket(", "NativeSendTCPPacket(", 1)
            # External definitions avoid C99 inline linkage depending on optimization.
            text = text.replace("\ninline int\n", "\nint\n").replace(
                "\ninline void\n", "\nvoid\n")
            if text.startswith("inline int\n") or text.startswith("inline void\n"):
                text = text[len("inline "):]
            (directory / (name + ".inc")).write_text(text)
        command = compiler + [
            "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra",
            "-Wno-unused-parameter", "-Wno-unused-but-set-variable",
            "-DDISABLE_HWCSUM", "-I" + str(directory),
            "-I" + str(ROOT / "mtcp/include"), "-I" + str(ROOT / "util/include"),
            "-I" + str(args.dpdk_sdk / "include"),
        ]
        if not args.no_sanitize:
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        binary = directory / "test"
        command += [str(TESTS / "closing-send.c"),
                    str(ROOT / "mtcp/tcp_stream_queue.c"),
                    "-o", str(binary), "-lpthread"]
        subprocess.run(command, check=True)
        subprocess.run([str(binary)], check=True, timeout=120)


if __name__ == "__main__":
    main()
