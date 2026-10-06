#!/usr/bin/env python3
"""Real RESP smoke test. --server launches Linux; --restricted checks a running worker backend."""
import argparse
import socket
import subprocess
import tempfile
import time


def command(sock, *args):
    args = [str(a).encode() for a in args]
    sock.sendall(b"*%d\r\n" % len(args) + b"".join(
        b"$%d\r\n%s\r\n" % (len(a), a) for a in args))
    return reply(sock.makefile("rb"))


def reply(stream):
    line = stream.readline()
    assert line.endswith(b"\r\n"), line
    if line[:1] == b"*":
        return [reply(stream) for _ in range(int(line[1:]))]
    if line[:1] == b"$":
        size = int(line[1:])
        if size == -1:
            return None
        value = stream.read(size)
        assert stream.read(2) == b"\r\n"
        return value
    return line[:-2]


def check(host, port, restricted):
    def rejected_config(sock, expected, *args):
        result = command(sock, "CONFIG", "SET", *args)
        assert result.startswith(b"-ERR") and expected in result, result
        # Same-connection success cannot detect a destroyed listening socket.
        assert command(sock, "PING") == b"+PONG"
        with socket.create_connection((host, port), timeout=5) as fresh:
            assert command(fresh, "PING") == b"+PONG"

    with socket.create_connection((host, port), timeout=5) as sock:
        assert command(sock, "PING") == b"+PONG"
        assert command(sock, "SET", "mux:key", "real Redis") == b"+OK"
        assert command(sock, "GET", "mux:key") == b"real Redis"
        assert command(sock, "GET", "mux:absent") is None
        assert b"wrong number of arguments" in command(sock, "SET", "key")
        assert b"unknown command" in command(sock, "not-a-command")
        rejected_config(sock, b"wrong number of arguments", "save")
        rejected_config(sock, b"syntax", "save", "", "appendonly")
        rejected_config(sock, b"Unknown option", "not-a-config", 1)
        if restricted:
            for args in [("SAVE",), ("BGSAVE",), ("BGREWRITEAOF",),
                         ("REPLICAOF", "192.0.2.3", 6379), ("SHUTDOWN", "SAVE")]:
                assert b"unsupported" in command(sock, *args), args
            for key, value in [("port", "not-an-integer"),
                               ("save", "1 1"), ("appendonly", "yes"),
                               ("bind", "::1"), ("tcp-keepalive", 300),
                               ("watchdog-period", 1), ("crash-log-enabled", "yes")]:
                before = command(sock, "CONFIG", "GET", key)
                rejected_config(sock, b"-ERR", key, value)
                assert command(sock, "CONFIG", "GET", key) == before
            for key, value in [("port", "not-an-integer"),
                               ("appendonly", "yes"), ("bind", "::1")]:
                before = command(sock, "CONFIG", "GET", "maxmemory", key)
                rejected_config(sock, b"-ERR", "maxmemory", 99999999, key, value)
                assert command(sock, "CONFIG", "GET", "maxmemory", key) == before
            assert command(sock, "MULTI") == b"+OK"
            assert b"unsupported" in command(sock, "BGSAVE")
            assert command(sock, "EXEC").startswith(b"-EXECABORT")
        else:
            # Linux keeps persistence available; don't actually write a file.
            assert command(sock, "CONFIG", "SET", "save", "1 1") == b"+OK"
            assert command(sock, "CONFIG", "SET", "save", "") == b"+OK"
        # Exercise partial reads and a larger writev reply.
        value = "x" * 131072
        assert command(sock, "SET", "mux:large", value) == b"+OK"
        assert command(sock, "GET", "mux:large") == value.encode()
        assert command(sock, "UNLINK", "mux:large").startswith(b":")
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(b"*nope\r\n")
        assert b"Protocol error" in reply(sock.makefile("rb"))
    with socket.create_connection((host, port), timeout=5) as sock:
        assert command(sock, "PING") == b"+PONG"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", help="Linux redis-server executable to launch")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=6379)
    parser.add_argument("--restricted", action="store_true")
    args = parser.parse_args()
    if not args.server:
        check(args.host, args.port, args.restricted)
        print("RESP and feature checks passed")
        return
    assert not args.restricted, "--server is for Linux; use --host for the real worker backend"
    with socket.socket() as reserve:
        reserve.bind((args.host, 0))
        port = reserve.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="redis-mux-") as work, tempfile.TemporaryFile() as log:
        proc = subprocess.Popen([args.server, "--bind", args.host, "--port", str(port),
                                 "--save", "", "--appendonly", "no", "--protected-mode", "no",
                                 "--dir", work], stdout=log, stderr=log)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    log.seek(0)
                    raise AssertionError(log.read().decode())
                try:
                    with socket.create_connection((args.host, port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise AssertionError("Redis did not start")
            check(args.host, port, False)
            with socket.create_connection((args.host, port), timeout=5) as sock, \
                    socket.create_connection((args.host, port), timeout=5) as idle:
                assert command(idle, "PING") == b"+PONG"
                sock.sendall(b"SHUTDOWN NOSAVE\r\n")
                assert sock.recv(1) == b"", "shutdown client did not receive EOF"
                assert idle.recv(1) == b"", "idle client did not receive EOF"
            assert proc.wait(timeout=10) == 0
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
    print("Linux Redis RESP, config and shutdown checks passed")


if __name__ == "__main__":
    main()
