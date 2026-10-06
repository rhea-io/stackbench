#!/usr/bin/env python3
"""Linux HTTP/HTTPS/proxy and strict shutdown smoke; --evalsync checks real IPC.

Requires openssl on PATH for a temporary self-signed certificate. No privileged
ports or host network configuration changes. Userspace backends need their own
runtime setup and cannot be validated with this loopback test.
"""
import argparse
import concurrent.futures
import http.client
import http.server
import os
from pathlib import Path
import pwd
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", help="path to the installed h2o binary")
parser.add_argument("--evalsync", action="store_true", help="requires evalsync's Python environment")
args = parser.parse_args()
binary = str(Path(args.binary).resolve())
env = {k: v for k, v in os.environ.items() if not k.startswith("EVALSYNC_")}
body = b"stackbench-h2o-ok\n"


def unused_port():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/slow":
            with self.server.condition:
                self.server.pending += 1
                self.server.condition.notify_all()
            assert self.server.release.wait(10), "slow upstream was not released"
        payload = body * 8192 if self.path == "/large" else body
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # The benchmark fork uses abortive SO_LINGER for upstream teardown.
            pass

    def log_message(self, *_):
        pass


with tempfile.TemporaryDirectory(prefix="h2o-smoke-") as directory:
    root = Path(directory)
    (root / "index.html").write_bytes(body)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", str(root / "key.pem"),
                    "-out", str(root / "cert.pem")], check=True, capture_output=True)
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    upstream.condition = threading.Condition()
    upstream.release = threading.Event()
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    try:
        for threads in (1, 2):
            for mode in ("http", "https", "proxy"):
                port = unused_port()
                config = root / "h2o.conf"
                user = f"user: {pwd.getpwuid(os.getuid()).pw_name}\n" if os.getuid() == 0 else ""
                tls = (f"  ssl:\n    certificate-file: {root / 'cert.pem'}\n"
                       f"    key-file: {root / 'key.pem'}\n") if mode == "https" else ""
                # A hostname deliberately exercises asynchronous DNS delivery, not just numeric-IP connect.
                handler = (f"proxy.reverse.url: http://localhost:{upstream.server_port}/" if mode == "proxy"
                           else f"file.dir: {directory}")
                # Deliberately omit tcp-reuseport: the mux default must work with two workers.
                text = f'''num-threads: {threads}
{user}listen:
  host: 127.0.0.1
  port: {port}
{tls}hosts:
  "localhost":
    paths:
      "/":
        {handler}
'''
                config.write_text(text)
                if mode == "https":
                    tls_text = text
                context = None
                child_env = env.copy()
                if args.evalsync:
                    import zmq
                    from evalsync.proto import sync_pb2
                    experiment = "h2o-smoke-" + uuid.uuid4().hex
                    context = zmq.Context()
                    state = context.socket(zmq.ROUTER)
                    command = context.socket(zmq.ROUTER)
                    for channel, name in ((state, "STATE"), (command, "COMMAND")):
                        channel.bind(f"ipc:///tmp/{experiment}-{name}")
                    child_env.update(EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID="h2o")

                    def expect_states(expected):
                        actual = []
                        for _ in expected:
                            assert state.poll(5000), f"evalsync timeout: {actual}, wanted {expected}"
                            identity, empty, payload = state.recv_multipart()
                            assert identity == b"h2o" and empty == b""
                            actual.append(sync_pb2.StateSync.FromString(payload).state)
                        assert actual == expected, (actual, expected)

                with (root / "server.log").open("w+") as log:
                    server = subprocess.Popen([binary, "-c", str(config)], stdout=log, stderr=log, env=child_env)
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
                        if mode == "https":
                            # Verify the secure default actually spawned the isolated key process.
                            children = Path(f"/proc/{server.pid}/task/{server.pid}/children").read_text().split()
                            assert any(Path(f"/proc/{pid}/cmdline").read_bytes().startswith(b"neverbleed\0")
                                       for pid in children), "HTTPS did not start neverbleed isolation"
                        if args.evalsync:
                            expect_states([sync_pb2.READY, sync_pb2.RUNNING, sync_pb2.MEASURING])

                        def connection():
                            if mode == "https":
                                return http.client.HTTPSConnection("127.0.0.1", port, timeout=10,
                                                                   context=ssl._create_unverified_context())
                            return http.client.HTTPConnection("127.0.0.1", port, timeout=10)

                        def request(_, path="/"):
                            conn = connection()
                            try:
                                for _ in range(2 if path == "/" else 1):
                                    conn.request("GET", path, headers={"Host": "localhost"})
                                    response = conn.getresponse()
                                    assert response.status == 200, (response.status, response.read())
                                    assert response.read() == (body * 8192 if path == "/large" else body)
                            finally:
                                conn.close()

                        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                            list(pool.map(request, range(32)))
                            assert server.poll() is None
                            if mode == "proxy":
                                request(0, "/large")  # catches unsafe splice/pipe forwarding
                                upstream.pending = 0
                                upstream.release.clear()
                                pending = [pool.submit(request, i, "/slow") for i in range(8)]
                                with upstream.condition:
                                    assert upstream.condition.wait_for(lambda: upstream.pending == 8, timeout=10)
                                server.terminate()
                                time.sleep(0.2)
                                assert server.poll() is None, "server exited before in-flight responses drained"
                                upstream.release.set()
                                for future in pending:
                                    future.result()
                            else:
                                # Leave an idle keep-alive connection open during shutdown.
                                idle = connection()
                                idle.request("GET", "/", headers={"Host": "localhost"})
                                assert idle.getresponse().read() == body
                                server.terminate()
                            # A SIGKILL fallback is cleanup only, never a successful shutdown.
                            assert server.wait(timeout=5) == 0, "unclean SIGTERM exit"
                            if mode != "proxy":
                                idle.close()
                        if args.evalsync:
                            expect_states([sync_pb2.DONE])
                            assert not state.poll(200), "duplicate evalsync state after DONE"
                        print(f"PASS: {threads} worker(s), {mode}, 64 requests, strict SIGTERM drain"
                              + (", evalsync READY/RUNNING/MEASURING/DONE" if args.evalsync else ""), flush=True)
                    except BaseException:
                        log.seek(0)
                        print(log.read())
                        raise
                    finally:
                        upstream.release.set()
                        if server.poll() is None:
                            server.kill()
                            server.wait()
                        if context is not None:
                            state.close(linger=0)
                            command.close(linger=0)
                            context.term()
                            for name in ("STATE", "COMMAND"):
                                Path(f"/tmp/{experiment}-{name}").unlink(missing_ok=True)

        # Unsupported FD ownership paths must fail before spawning or creating files.
        for mode in ("master", "daemon"):
            result = subprocess.run([binary, "-c", str(config), "-m", mode], env=env,
                                    capture_output=True, text=True, timeout=5, cwd=root)
            assert result.returncode != 0 and "does not support master/daemon" in result.stderr, result
        for option, diagnostic in (("tcp-reuseport: OFF", "requires tcp-reuseport: ON"),
                                   ("ssl-offload: kernel", "requires ssl-offload: OFF")):
            config.write_text(option + "\n" + text)
            result = subprocess.run([binary, "-t", "-c", str(config)], env=env,
                                    capture_output=True, text=True, timeout=5, cwd=root)
            assert result.returncode != 0 and diagnostic in result.stderr, result
        for kind in ("unix", "quic"):
            config.write_text(f"listen:\n  type: {kind}\n  port: {root / 'blocked.sock' if kind == 'unix' else unused_port()}\n")
            result = subprocess.run([binary, "-t", "-c", str(config)], env=env,
                                    capture_output=True, text=True, timeout=5, cwd=root)
            assert result.returncode != 0 and "supports only TCP listeners" in result.stderr, result
        config.write_text(tls_text.replace("    key-file:", "    neverbleed: ON\n    key-file:"))
        result = subprocess.run([binary, "-t", "-c", str(config)], env=env,
                                capture_output=True, text=True, timeout=5, cwd=root)
        assert result.returncode == 0 and "configuration OK" in result.stdout, result
        result = subprocess.run([binary, "-c", str(config)], env=dict(env, SERVER_STARTER_PORT="invalid"),
                                capture_output=True, text=True, timeout=5, cwd=root)
        assert result.returncode != 0 and "invalid $SERVER_STARTER_PORT" in result.stderr, result
        print("PASS: unsupported master/daemon, malformed inherited FDs, reuseport OFF, SSL offload and UNIX/QUIC rejected; Linux neverbleed ON accepted")
    finally:
        upstream.release.set()
        upstream.shutdown()
        upstream.server_close()
