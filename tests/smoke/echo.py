"""The smoke plugin's TCP echo server, its readiness probe and its client.

    echo.py serve --address A --port P --owners N --max-owners M --stats FILE
        N listeners on A:P with SO_REUSEPORT (one per owner), each echoing
        every connection it accepts; refuses (exit 2, before listening) more
        owners than M. On SIGTERM it writes per-owner statistics and exits 0.
    echo.py probe --address A --port P
        exit 0 if a connection succeeds within a second
    echo.py client --address A --port P --connections C --bytes B --out FILE
        C concurrent connections, each sending B bytes of a per-connection
        pattern and checking that exactly those bytes come back.
"""
import argparse
import hashlib
import json
from pathlib import Path
import signal
import socket
import sys
import threading
import time

CHUNK = 1 << 16
REFUSED = 2


def serve(args):
    if args.owners > args.max_owners:
        print(f"smoke echo: refusing {args.owners} owners: the stack supports at most {args.max_owners}", flush=True)
        return REFUSED
    owners = [dict(accepted=0, bytes=0) for _ in range(args.owners)]
    lock = threading.Lock()

    def echo(connection, owner):
        with connection:
            while data := connection.recv(CHUNK):
                connection.sendall(data)
                with lock:
                    owner["bytes"] += len(data)

    def accept(listener, owner):
        while True:
            connection, _ = listener.accept()
            with lock:
                owner["accepted"] += 1
            threading.Thread(target=echo, args=(connection, owner), daemon=True).start()

    listeners = []
    for owner in owners:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        listener.bind((args.address, args.port))
        listener.listen(128)
        listeners.append(listener)
        threading.Thread(target=accept, args=(listener, owner), daemon=True).start()
    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    print(f"smoke echo: {args.owners} owners ready on {args.address}:{args.port}", flush=True)
    stopped.wait()
    with lock:
        text = json.dumps(dict(owners=owners), indent=2) + "\n"
    Path(args.stats).write_text(text)
    return 0


def probe(args):
    try:
        with socket.create_connection((args.address, args.port), timeout=1):
            return 0
    except OSError:
        return 1


def pattern(index, size):
    seed = hashlib.sha256(f"stackbench-smoke-{index}".encode()).digest() * (CHUNK // 32)
    return memoryview(seed * (size // len(seed) + 1))[:size]


def connection(args, index, results):
    data = pattern(index, args.bytes)
    result = dict(index=index, sent=0, received=0, matches=False, error=None)
    received = hashlib.sha256()
    try:
        with socket.create_connection((args.address, args.port), timeout=30) as sock:
            def send():
                for start in range(0, len(data), CHUNK):
                    sock.sendall(data[start:start + CHUNK])
                    result["sent"] += len(data[start:start + CHUNK])
                sock.shutdown(socket.SHUT_WR)
            sender = threading.Thread(target=send, daemon=True)
            sender.start()
            while chunk := sock.recv(CHUNK):
                received.update(chunk)
                result["received"] += len(chunk)
            sender.join()
        result["matches"] = received.digest() == hashlib.sha256(data).digest()
    except OSError as error:
        result["error"] = str(error)
    results[index] = result


def client(args):
    results = [None] * args.connections
    started = time.monotonic()
    threads = [threading.Thread(target=connection, args=(args, i, results)) for i in range(args.connections)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    seconds = time.monotonic() - started
    passed = all(r and r["matches"] and r["received"] == args.bytes and not r["error"] for r in results)
    total = sum(r["received"] for r in results if r)
    report = dict(connections=args.connections, bytes_per_connection=args.bytes, received=total,
                  seconds=round(seconds, 3), gbit_per_second=round(8 * total / seconds / 1e9, 3) if seconds else None,
                  passed=passed, results=results)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    return 0 if passed else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="stackbench-smoke-echo", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("serve", "probe", "client"):
        command = commands.add_parser(name)
        command.add_argument("--address", required=True)
        command.add_argument("--port", type=int, required=True)
    commands.choices["serve"].add_argument("--owners", type=int, required=True)
    commands.choices["serve"].add_argument("--max-owners", type=int, required=True)
    commands.choices["serve"].add_argument("--stats", required=True)
    commands.choices["client"].add_argument("--connections", type=int, required=True)
    commands.choices["client"].add_argument("--bytes", type=int, required=True)
    commands.choices["client"].add_argument("--out", required=True)
    args = parser.parse_args(argv)
    return dict(serve=serve, probe=probe, client=client)[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
