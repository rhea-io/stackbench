#!/usr/bin/env python3
"""Real iperf TCP protocol smoke tests; no echo server or socket substitution.

Usage: python3 tests/tcp.py /path/to/iperf3 [artifact-directory]
IPERF_HOST, IPERF_PORT, IPERF_SERVER_BACKEND_ARGS and
IPERF_CLIENT_BACKEND_ARGS optionally select a configured provider pair.
"""
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time

binary = sys.argv[1]
artifacts = Path(sys.argv[2] if len(sys.argv) > 2 else tempfile.mkdtemp(prefix="iperf-tcp-"))
artifacts.mkdir(parents=True, exist_ok=True)
host = os.environ.get("IPERF_HOST", "127.0.0.1")
port = int(os.environ.get("IPERF_PORT", "15379"))
server_backend = shlex.split(os.environ.get("IPERF_SERVER_BACKEND_ARGS", ""))
client_backend = shlex.split(os.environ.get("IPERF_CLIENT_BACKEND_ARGS", ""))

for streams in (1, 2):
    for reverse in (False, True):
        name = f"{'reverse' if reverse else 'forward'}-P{streams}"
        server_log = artifacts / f"{name}-server.log"
        with server_log.open("w") as log:
            server = subprocess.Popen(
                [binary, "-s", "-1", "-4", "-p", str(port), "--forceflush", "--", *server_backend],
                stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 15
                while "Server listening" not in server_log.read_text():
                    assert server.poll() is None, server_log.read_text()
                    assert time.monotonic() < deadline, "listener startup timed out"
                    time.sleep(.05)
                command = [binary, "-c", host, "-4", "-p", str(port), "-t", "1",
                           "-P", str(streams), "-J"]
                if reverse:
                    command += ["-R"]
                command += ["--", *client_backend]
                client = subprocess.run(command, capture_output=True, text=True, timeout=15)
                (artifacts / f"{name}-client.log").write_text(client.stdout + client.stderr)
                assert client.returncode == 0, client.stdout + client.stderr
                start = re.search(r"(?m)^\{", client.stdout)
                assert start, client.stdout
                result = json.loads(client.stdout[start.start():])
                assert "error" not in result, result
                assert len(result["end"]["streams"]) == streams, result
                for stream in result["end"]["streams"]:
                    assert stream["sender"]["bytes"] > 0, stream
                    assert stream["receiver"]["bytes"] > 0, stream
                    assert stream["sender"]["socket"] >= 0, stream
                assert server.wait(timeout=5) == 0, server_log.read_text()
                assert "error" not in server_log.read_text().lower(), server_log.read_text()
                print(f"{name}: PASS")
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
        port += 1

# Idle signal handling must not longjmp onto another worker's stack.
with (artifacts / "interrupt-server.log").open("w") as log:
    server = subprocess.Popen([binary, "-s", "-4", "-p", str(port), "--forceflush", "--", *server_backend],
                              stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 15
        while "Server listening" not in (artifacts / "interrupt-server.log").read_text():
            assert server.poll() is None
            assert time.monotonic() < deadline
            time.sleep(.05)
        server.send_signal(signal.SIGTERM)
        assert server.wait(timeout=3) == 1
        print("idle cooperative interrupt: PASS")
    finally:
        if server.poll() is None:
            server.kill()
            server.wait()
# Stop two active receivers while the peer is still sending. This exercises
# bounded nonblocking waits, join, and ownership return before close.
port += 1
server_log = artifacts / "interrupt-active-server.log"
client_log = artifacts / "interrupt-active-client.log"
with server_log.open("w") as out, client_log.open("w") as client_out:
    server = subprocess.Popen([binary, "-s", "-1", "-4", "-p", str(port), "--forceflush", "--", *server_backend],
                              stdout=out, stderr=subprocess.STDOUT)
    client = None
    try:
        deadline = time.monotonic() + 15
        while "Server listening" not in server_log.read_text():
            assert server.poll() is None, server_log.read_text()
            assert time.monotonic() < deadline
            time.sleep(.05)
        client = subprocess.Popen([binary, "-c", host, "-4", "-p", str(port), "-t", "30", "-P", "2",
                                   "-R", "-i", "0.1", "--forceflush", "--", *client_backend],
                                  stdout=client_out, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 15
        while "connected to" not in client_log.read_text():
            assert client.poll() is None, client_log.read_text()
            assert time.monotonic() < deadline
            time.sleep(.05)
        client.send_signal(signal.SIGTERM)
        assert client.wait(timeout=3) == 1, client_log.read_text()
        assert "interrupt" in client_log.read_text(), client_log.read_text()
        assert server.wait(timeout=5) == 0, server_log.read_text()
        print("active P2 reverse cooperative interrupt: PASS")
    finally:
        for process in (client, server):
            if process is not None and process.poll() is None:
                process.kill()
                process.wait()
print(f"Artifacts: {artifacts}")
