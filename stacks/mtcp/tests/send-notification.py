#!/usr/bin/env python3
"""Run the offline mTCP send-notification regressions.

The engine functions under test are extracted verbatim from mtcp/{api.c,core.c,
tcp_in.c,tcp_stream.c} and the real stream queue implementation from
mtcp/tcp_stream_queue.c. Packet and timer paths are simulated; the test starts
no EAL, NIC, peer or VM.

Three binaries are built from that single extraction:
  fixed              publication and lifetime scenarios (must pass)
  old-publication    the historical on_sendq/on_send_list guard (must strand)
  old-lifetime       DestroyTCPStream without the pending-notification drain
                     (AddressSanitizer must report the use-after-free)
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
SEPARATOR = "/*---"

OLD_GUARD = """\tif (ret > 0 && !__atomic_exchange_n(&sndvar->on_sendq, TRUE,
\t\t\t__ATOMIC_ACQ_REL)) {
\t\tSQ_LOCK(&mtcp->ctx->sendq_lock);
\t\tStreamEnqueue(mtcp->sendq, cur_stream);\t\t/* this always success */"""
HISTORICAL_GUARD = """\tif (ret > 0 && !(sndvar->on_sendq || sndvar->on_send_list)) {
\t\tSQ_LOCK(&mtcp->ctx->sendq_lock);
\t\tsndvar->on_sendq = TRUE;
\t\tStreamEnqueue(mtcp->sendq, cur_stream);\t\t/* this always success */"""

GUARD_START = "\t/* A write that raced the send-list retirement can publish a notification"
GUARD_END = "\n#if BLOCKING_SUPPORT\n"
LATE_CLOSE_START = "\t\t/* The owner publishes every successful write before enqueueing close."
LATE_CLOSE_END = "\n\t\tif (request & (STREAM_REQ_CLOSE | STREAM_REQ_ABORT)) {"


def section(text, signature):
    start = text.index(signature)
    return text[start:text.index(SEPARATOR, start)]


def extract(mutation):
    api = (ROOT / "mtcp/api.c").read_text()
    core = (ROOT / "mtcp/core.c").read_text()
    tcp_in = (ROOT / "mtcp/tcp_in.c").read_text()
    tcp_stream = (ROOT / "mtcp/tcp_stream.c").read_text()
    queue = (ROOT / "mtcp/tcp_stream_queue.c").read_text()
    sendbuf = (ROOT / "mtcp/tcp_send_buffer.c").read_text()
    write = section(api, "ssize_t\nmtcp_write(")
    if "on_sendq" not in write:
        raise SystemExit("mtcp_write no longer publishes a send notification")
    # A successful write must claim the notification itself, not defer to the
    # send list that the engine retires without the application's knowledge.
    if OLD_GUARD not in write:
        raise SystemExit("mtcp_write lost the atomic send notification publication")
    if mutation == "old-publication":
        write = write.replace(OLD_GUARD, HISTORICAL_GUARD)
    drain = section(core, "void\nHandleApplicationCalls(")
    if "__atomic_store_n(&stream->sndvar->on_sendq, FALSE" not in drain:
        raise SystemExit("HandleApplicationCalls must clear on_sendq atomically")
    if mutation == "old-close-order":
        start = drain.index(LATE_CLOSE_START)
        end = drain.index(LATE_CLOSE_END, start)
        drain = (drain[:start] + drain[end:]).replace("\t\ttcp_stream *pending;\n", "", 1)
    destroy = section(tcp_stream, "void\nDestroyTCPStream(")
    start = destroy.index(GUARD_START)
    end = destroy.index(GUARD_END, start)
    if "__ATOMIC_ACQUIRE" not in destroy[start:end] or "AddtoSendList(mtcp, pending)" not in destroy[start:end]:
        raise SystemExit("DestroyTCPStream lost the pending send notification drain")
    if mutation == "old-lifetime":
        destroy = destroy[:start] + destroy[end + 1:]
    return dict(
        queue=queue.replace("StreamDequeue(stream_queue_t sq)", "NativeStreamDequeue(stream_queue_t sq)"),
        put=section(sendbuf, "size_t\nSBPut("),
        copy=section(api, "static inline int\nCopyFromUser(") +
        section(api, "static inline int\nStreamSendError("),
        write=write,
        close=section(api, "static inline int\nCloseStreamSocket("),
        closeq=section(core, "static void\nEnterFINState(") +
        section(core, "static void\nAbortStream("),
        appcalls=drain,
        rst=section(tcp_in, "static inline int\nProcessRST("),
        destroy=destroy,
    )


def compile(parts, tmp, name, compiler, includes, sanitize):
    directory = tmp / name
    directory.mkdir()
    for key, text in parts.items():
        (directory / (key + ".inc")).write_text(text)
    command = compiler + [
        "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
        "-I" + str(directory), "-I" + str(ROOT / "mtcp/include"),
        "-I" + str(ROOT / "util/include"),
    ] + ["-I" + path for path in includes]
    if sanitize:
        command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    command += [str(TESTS / "send-notification.c"), "-o", str(directory / "test"), "-lpthread"]
    subprocess.run(command, check=True)
    return directory / "test"


def run(binary, scenario):
    return subprocess.run([str(binary), scenario], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)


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
    includes = [str(args.dpdk_sdk / "include")]
    sanitize = not args.no_sanitize
    with tempfile.TemporaryDirectory(prefix="mtcp-send-notification-") as tmp:
        print("SIMULATION: packet/timer paths, no NIC or peer")
        tmp = Path(tmp)
        fixed = compile(extract("fixed"), tmp, "fixed", compiler, includes, sanitize)
        for scenario in ("publication", "lifetime", "queue-concurrency"):
            result = run(fixed, scenario)
            assert result.returncode == 0 and "PASS" in result.stdout, (scenario, result.stdout)
            print(result.stdout.strip())

        stranded = compile(extract("old-publication"), tmp, "old-publication", compiler, includes, sanitize)
        result = run(stranded, "publication")
        assert result.returncode == 23 and "STRANDED" in result.stdout, ("historical publication", result.returncode, result.stdout)
        print("PASS historical guard strands the write (negative control)")

        early_fin = compile(extract("old-close-order"), tmp, "old-close-order", compiler, includes, sanitize)
        result = run(early_fin, "lifetime")
        assert result.returncode != 0 and "Assertion" in result.stdout, ("historical close order", result.returncode, result.stdout)
        print("PASS historical close ordering misses the late write (negative control)")

        if not sanitize:
            print("SKIP lifetime negative control: needs AddressSanitizer")
            return 0
        broken = compile(extract("old-lifetime"), tmp, "old-lifetime", compiler, includes, sanitize)
        result = run(broken, "lifetime")
        assert result.returncode != 0 and "heap-use-after-free" in result.stdout, ("historical lifetime", result.returncode, result.stdout)
        print("PASS historical destroy frees a still-queued stream (negative control)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
