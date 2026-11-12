#!/usr/bin/env python3
"""Real TCP text/binary, feature boundary, concurrency, and signal-stop smoke test.

--backend-args must be last; use --restricted with a non-native-socket runtime.
"""
import argparse
import concurrent.futures
import os
import signal
import select
import socket
import struct
import subprocess
import tempfile
import threading
import time


def exact(s, n):
    result = b""
    while len(result) < n:
        part = s.recv(n - len(result))
        assert part, (n, result)
        result += part
    return result


def line(s, ending=b"\r\n"):
    result = b""
    while not result.endswith(ending):
        result += exact(s, 1)
    return result


def connect(host, port):
    return socket.create_connection((host, port), timeout=5)


def text(s, key, value):
    s.sendall(b"set " + key + b" 7 0 " + str(len(value)).encode() + b"\r\n" + value + b"\r\n")
    assert line(s) == b"STORED\r\n"
    s.sendall(b"get " + key + b"\r\n")
    assert line(s) == b"VALUE " + key + b" 7 " + str(len(value)).encode() + b"\r\n"
    assert exact(s, len(value) + 2) == value + b"\r\n"
    assert line(s) == b"END\r\n"


def binary(s, key, value):
    for opcode in (1, 0):  # SET, GET
        extras = struct.pack("!II", 9, 0) if opcode == 1 else b""
        body = extras + key + (value if opcode == 1 else b"")
        s.sendall(struct.pack("!BBHBBHIIQ", 0x80, opcode, len(key), len(extras), 0, 0,
                             len(body), 0x12345678, 0) + body)
        magic, op, keylen, extlen, datatype, status, size, opaque, cas = struct.unpack("!BBHBBHIIQ", exact(s, 24))
        assert (magic, op, keylen, status, opaque) == (0x81, opcode, 0, 0, 0x12345678)
        response = exact(s, size)
        assert response == (b"" if opcode == 1 else struct.pack("!I", 9) + value)
        assert extlen == (0 if opcode == 1 else 4)


def owners(host, port, threads):
    """stats conns names the owner of every connection: one listener per thread."""
    fields = {}
    with connect(host, port) as s:
        s.sendall(b"stats conns\r\n")
        while (response := line(s)) != b"END\r\n":
            prefix, key, value = response[:-2].split(b" ", 2)
            assert prefix == b"STAT", response
            identity, _, name = key.rpartition(b":")
            fields.setdefault(identity, {})[name] = value
    listeners = sorted(int(f[b"owner"]) for f in fields.values() if f[b"state"] == b"conn_listening")
    assert listeners == list(range(threads)), fields
    assert all(0 <= int(f[b"owner"]) < threads for f in fields.values()), fields


def accepted(host, port, threads, opened):
    """stats owners counts every TCP connection accepted, this one too, per owner, and names
    the owner serving it."""
    fields = {}
    with connect(host, port) as s:
        s.sendall(b"stats owners\r\n")
        while (response := line(s)) != b"END\r\n":
            prefix, key, value = response[:-2].split(b" ")
            assert prefix == b"STAT", response
            fields[key] = int(value)
    assert sorted(fields) == sorted([b"self"] + [b"%d:accepted" % i for i in range(threads)]), fields
    assert 0 <= fields[b"self"] < threads, fields
    assert sum(fields[b"%d:accepted" % i] for i in range(threads)) == opened + 1, (opened, fields)
    assert fields[b"%d:accepted" % fields[b"self"]] >= 1, fields


def features(host, port, restricted):
    commands = (b"watch", b"lru_crawler metadump all", b"lru_crawler mgdump all")
    for cmd in commands:
        with connect(host, port) as s:
            s.sendall(cmd + b"\r\n")
            if restricted:
                response = line(s)
                expected = b"CLIENT_ERROR " + (b"watch" if cmd == b"watch" else b"lru_crawler dump") + b" requires native sockets\r\n"
                assert response == expected, (cmd, response)
                # Rejection must leave the connection usable, not handed off.
                text(s, b"after-reject", b"still-owned")
            elif cmd == b"watch":
                assert line(s) == b"OK\r\n"
            else:
                metadump = b"metadump" in cmd
                terminator = b"END\r\n" if metadump else b"EN\r\n"
                seen = set()
                while True:
                    response = line(s, b"\n" if metadump else b"\r\n")
                    if response == terminator:
                        break
                    if metadump:
                        assert response.startswith(b"key=") and response.endswith(b" \n"), response
                        fields = dict(part.split(b"=", 1) for part in response.split())
                        assert fields[b"exp"] == b"-1" and fields[b"fetch"] == b"yes", fields
                        assert int(fields[b"cas"]) > 0 and int(fields[b"size"]) > 0, fields
                        key = fields[b"key"]
                        if key.startswith((b"text-", b"binary-")):
                            assert fields[b"flags"] == (b"7" if key.startswith(b"text-") else b"9"), fields
                    else:
                        assert response.startswith(b"mg ") and response.endswith(b"\r\n"), response
                        key = response[3:-2]
                    assert key not in seen, (cmd, "duplicate key", key)
                    seen.add(key)
                expected_keys = {f"{protocol}-{i}-{j}".encode()
                                 for protocol in ("text", "binary") for i in range(16) for j in range(12)}
                if not metadump:
                    expected_keys.add(b"after-dump")
                assert seen == expected_keys, (cmd, "missing", expected_keys - seen, "extra", seen - expected_keys)
                text(s, b"after-dump", b"redispatched")


def near_limit(host, port, fast, restricted):
    """Race eight clients for the last slots; then exceed the limit."""
    sockets = []

    def opened():
        s = connect(host, port)
        sockets.append(s)
        return s

    def version(s):
        s.sendall(b"version\r\n")
        assert line(s).startswith(b"VERSION "), "unexpected near-limit rejection"

    def stats(control):
        control.sendall(b"stats\r\n")
        result = {}
        while (response := line(control)) != b"END\r\n":
            prefix, key, value = response.split()
            assert prefix == b"STAT", response
            result[key] = int(value) if value.isdigit() else value
        return result

    def wait_count(control, expected):
        deadline = time.monotonic() + 5
        while True:
            current = stats(control)
            if current[b"curr_connections"] == expected:
                return current
            assert time.monotonic() < deadline, (expected, current)
            time.sleep(0.01)

    try:
        control = opened()
        initial = wait_count(control, 1)
        control.sendall(b"stats conns\r\n")
        listeners = 0
        while (response := line(control)) != b"END\r\n":
            listeners += response.endswith(b":state conn_listening\r\n")
        assert listeners == 4, listeners
        capacity = initial[b"max_connections"]
        if not restricted:
            capacity -= 1 + initial[b"reserved_fds"] + listeners
        width = 8
        assert capacity > width + 1, capacity
        for _ in range(capacity - width - 1):
            version(opened())
        wait_count(control, capacity - width)

        with concurrent.futures.ThreadPoolExecutor(max_workers=width) as pool:
            for _ in range(30):
                barrier = threading.Barrier(width)

                def race(_):
                    barrier.wait(timeout=5)
                    s = opened()
                    version(s)
                    return s

                batch = list(pool.map(race, range(width)))
                full = wait_count(control, capacity)
                if fast:
                    assert full[b"rejected_connections"] == initial[b"rejected_connections"]
                # Race an oversized burst for the last slot in slow mode.
                # Fast mode must reject only the overflow, never the exact fill.
                if not fast:
                    released = batch.pop()
                    released.close()
                    sockets.remove(released)
                    wait_count(control, capacity - 1)

                def overflow(_):
                    barrier.wait(timeout=5)
                    try:
                        return opened()
                    except ConnectionResetError:
                        if not fast:
                            raise
                        return None

                extra = list(pool.map(overflow, range(width)))
                if fast:
                    # Immediate rejection may close a not-yet-established TCP
                    # connection. The error line is best effort; verify that
                    # every overflow was rejected, not silently admitted.
                    for s in extra:
                        response = b""
                        if s is not None:
                            try:
                                while not response.endswith(b"\r\n"):
                                    part = s.recv(128)
                                    if not part:
                                        break
                                    response += part
                            except ConnectionResetError:
                                pass
                        assert response in (b"", b"ERROR Too many open connections\r\n"), response
                    initial[b"rejected_connections"] += width
                    deadline = time.monotonic() + 5
                    while True:
                        current = stats(control)
                        assert current[b"curr_connections"] == capacity, current
                        rejected = current[b"rejected_connections"]
                        if rejected == initial[b"rejected_connections"]:
                            break
                        assert rejected < initial[b"rejected_connections"] and time.monotonic() < deadline, current
                        time.sleep(0.01)
                else:
                    for s in extra:
                        s.sendall(b"version\r\n")
                    ready = select.select(extra, [], [], 5)[0]
                    assert ready, "last available slot was not admitted"
                    admitted = ready[0]
                    assert line(admitted).startswith(b"VERSION "), "last-slot client rejected"
                    queued = [s for s in extra if s is not admitted]
                    assert not select.select(queued, [], [], 0.1)[0], "slow mode rejected/over-admitted"
                    assert stats(control)[b"curr_connections"] == capacity
                for s in batch:
                    s.close()
                    sockets.remove(s)
                if not fast:
                    for s in queued:
                        assert line(s).startswith(b"VERSION "), "queued client rejected"
                    wait_count(control, capacity)
                for s in extra:
                    if s is not None:
                        s.close()
                        sockets.remove(s)
                wait_count(control, capacity - width)
    finally:
        for s in sockets:
            s.close()


def wait_closed(sockets):
    pending = set(sockets)
    deadline = time.monotonic() + 10
    while pending:
        remaining = deadline - time.monotonic()
        assert remaining > 0, f"{len(pending)} clients received neither EOF nor RST"
        ready, _, _ = select.select(list(pending), [], [], remaining)
        for s in ready:
            try:
                data = s.recv(4096)
            except ConnectionResetError:
                data = b""
            assert not data, ("unexpected shutdown response", data)
            pending.remove(s)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--restricted", action="store_true")
    parser.add_argument("--near-limit", action="store_true",
                        help="run concurrent capacity/recovery regression in fast and slow modes")
    parser.add_argument("--backend-args", nargs=argparse.REMAINDER, default=[])
    args = parser.parse_args()
    for sig in (signal.SIGTERM, signal.SIGINT):
        port = args.port
        if not port:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
        command = [args.binary, "-l", args.host, "-p", str(port), "-U", "0", "-t", "4", "-m", "32", "-o", "hashpower=13"]
        if args.near_limit:
            command += ["-c", "64", "-o", "maxconns_fast" if sig == signal.SIGTERM else "no_maxconns_fast"]
        if os.geteuid() == 0:
            command += ["-u", "root"]
        command += ["--"] + args.backend_args
        with tempfile.TemporaryFile() as log:
            proc = subprocess.Popen(command, stdout=log, stderr=log)
            pending = []
            try:
                deadline = time.monotonic() + 20
                while True:
                    assert proc.poll() is None, "server exited during startup"
                    try:
                        with connect(args.host, port):
                            break
                    except OSError:
                        assert time.monotonic() < deadline, "listener did not start"
                        time.sleep(0.05)

                if args.near_limit:
                    near_limit(args.host, port, fast=sig == signal.SIGTERM, restricted=args.restricted)
                    proc.send_signal(sig)
                    assert proc.wait(timeout=15) == 0, "unclean signal exit"
                    continue

                def client(i):
                    value = (b"value\x00\xff\r\n" * 128) + str(i).encode()
                    with connect(args.host, port) as s:
                        for j in range(12):
                            text(s, f"text-{i}-{j}".encode(), value)
                    with connect(args.host, port) as s:
                        for j in range(12):
                            binary(s, f"binary-{i}-{j}".encode(), value)

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(client, range(16)))
                owners(args.host, port, 4)
                # the startup probe's, the clients' and owners()'s
                accepted(args.host, port, 4, 1 + 16 * 2 + 1)
                features(args.host, port, args.restricted)
                # Exercise native hash maintenance and its cooperative pause /
                # resume handshake before shutting down with sockets queued.
                with connect(args.host, port) as s:
                    s.sendall(b"".join(f"set growth-{i} 0 0 1\r\nx\r\n".encode() for i in range(13000)))
                    assert exact(s, 8 * 13000) == b"STORED\r\n" * 13000
                    deadline = time.monotonic() + 10
                    while True:
                        s.sendall(b"stats\r\n")
                        stats = {}
                        while (response := line(s)) != b"END\r\n":
                            prefix, key, value = response[:-2].split()
                            assert prefix == b"STAT", response
                            stats[key] = value
                        if int(stats[b"hash_power_level"]) > 13:
                            break
                        assert time.monotonic() < deadline, "hash expansion stalled"
                        time.sleep(0.01)
                    text(s, b"after-growth", b"maintenance-completed")
                # Leave both accepted/incomplete connections and an accept burst
                # outstanding when shutdown begins. Never require clients to QUIT.
                for _ in range(64):
                    s = connect(args.host, port)
                    s.sendall(b"set unfinished 0 0 10000\r\npartial")
                    pending.append(s)
                proc.send_signal(sig)
                assert proc.wait(timeout=15) == 0, "unclean signal exit"
                wait_closed(pending)
            except BaseException:
                log.seek(0)
                print(log.read().decode(errors="replace"))
                raise
            finally:
                for s in pending:
                    s.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
    print("PASS: concurrent near-limit fast/slow admission and recovery" if args.near_limit else
          "PASS: text/binary TCP, concurrent clients, capability gates, TERM/INT")


if __name__ == "__main__":
    main()
