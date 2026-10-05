#!/usr/bin/env python3
"""Linux HTTP smoke test; --evalsync also checks real evalsync IPC messages."""
import argparse
import concurrent.futures
import http.client
import os
from pathlib import Path
import pwd
import socket
import subprocess
import tempfile
import time
import uuid

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", help="path to the installed h2o binary")
parser.add_argument("--evalsync", action="store_true", help="requires evalsync's Python environment")
args = parser.parse_args()
binary = str(Path(args.binary).resolve())

for threads in (1, 2):
    with tempfile.TemporaryDirectory(prefix="h2o-smoke-") as directory:
        root = Path(directory)
        (root / "index.html").write_text("stackbench-h2o-ok\n")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = root / "h2o.conf"
        user = f"user: {pwd.getpwuid(os.getuid()).pw_name}\n" if os.getuid() == 0 else ""
        config.write_text(f'''num-threads: {threads}
tcp-reuseport: ON
{user}listen:
  host: 127.0.0.1
  port: {port}
hosts:
  "localhost":
    paths:
      "/":
        file.dir: {directory}
''')
        env = {k: v for k, v in os.environ.items() if not k.startswith("EVALSYNC_")}
        context = None
        if args.evalsync:
            import zmq
            from evalsync.proto import sync_pb2
            experiment = "h2o-smoke-" + uuid.uuid4().hex
            context = zmq.Context()
            state = context.socket(zmq.ROUTER)
            command = context.socket(zmq.ROUTER)
            for channel, name in ((state, "STATE"), (command, "COMMAND")):
                channel.bind(f"ipc:///tmp/{experiment}-{name}")
            env.update(EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID="h2o")
        with (root / "server.log").open("w+") as log:
            server = subprocess.Popen([binary, "-c", str(config)], stdout=log, stderr=log, env=env)
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    log.seek(0)
                    output = log.read()
                    if f"ready to serve requests with {threads} threads" in output:
                        break
                    assert server.poll() is None, output
                    time.sleep(0.05)
                else:
                    raise AssertionError("readiness timeout: " + output)
                assert "failed to load the default certificates file" not in output, output
                if args.evalsync:
                    states = []
                    while not states or states[-1] != sync_pb2.MEASURING:
                        assert state.poll(5000), f"evalsync readiness timeout: {states}"
                        identity, empty, payload = state.recv_multipart()
                        assert identity == b"h2o" and empty == b""
                        states.append(sync_pb2.StateSync.FromString(payload).state)
                    assert states == [sync_pb2.READY, sync_pb2.RUNNING, sync_pb2.MEASURING], states

                def request(_):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        # Exercise keep-alive and connection disposal through mux_close.
                        for _ in range(2):
                            conn.request("GET", "/", headers={"Host": "localhost"})
                            response = conn.getresponse()
                            assert response.status == 200
                            assert response.read() == b"stackbench-h2o-ok\n"
                    finally:
                        conn.close()

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(request, range(32)))
                assert server.poll() is None
                print(f"PASS: {threads} worker(s), readiness, 64 HTTP requests" + (", evalsync IPC" if args.evalsync else ""))
            finally:
                server.terminate()
                try:
                    server.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
                if context is not None:
                    state.close(linger=0)
                    command.close(linger=0)
                    context.term()
                    for name in ("STATE", "COMMAND"):
                        Path(f"/tmp/{experiment}-{name}").unlink(missing_ok=True)
