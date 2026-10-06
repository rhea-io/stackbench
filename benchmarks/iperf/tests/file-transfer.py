#!/usr/bin/env python3
"""Native -F byte-for-byte regression.

Usage: python3 tests/file-transfer.py /path/to/iperf3 [artifact-directory]
"""
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

binary = sys.argv[1]
artifacts = Path(sys.argv[2] if len(sys.argv) > 2 else tempfile.mkdtemp(prefix="iperf-file-"))
artifacts.mkdir(parents=True, exist_ok=True)
artifacts = artifacts.resolve()
for size in (8191, 2 * 131072 + 8191):
    payload = bytes((i * 37 + i // 251) % 256 for i in range(size))
    source = artifacts / f"source-{size}"
    source.write_bytes(payload)
    name = f"file-{size}-normal"
    received = artifacts / f"{name}.received"
    server_log = artifacts / f"{name}-server.log"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = str(listener.getsockname()[1])
    with server_log.open("w") as log:
        server = subprocess.Popen([binary, "-s", "-1", "-4", "-p", port,
                                   "-F", str(received), "--forceflush"],
                                  stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 10
            while "Server listening" not in server_log.read_text():
                assert server.poll() is None, server_log.read_text()
                assert time.monotonic() < deadline, "listener startup timeout"
                time.sleep(.05)
            client = subprocess.run([binary, "-c", "127.0.0.1", "-4", "-p", port,
                                     "-F", str(source), "-l", "131072", "-t", "2"],
                                    capture_output=True, text=True, timeout=15)
            (artifacts / f"{name}-client.log").write_text(client.stdout + client.stderr)
            assert client.returncode == 0, client.stdout + client.stderr
            assert server.wait(timeout=5) == 0, server_log.read_text()
            assert received.read_bytes() == payload, name
            print(f"{name}: PASS")
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
print(f"Artifacts: {artifacts}")
