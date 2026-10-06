#!/usr/bin/env python3
"""Real nginx regression: buffered/sendfile bodies, keepalive, POST, graceful quit.
Usage: python3 tests/native.py /path/to/nginx [--single]
"""
import http.client
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
modes = [('off', 'off', 'off')] if '--single' in sys.argv[2:] else [
    ('off', 'off', 'off'), ('on', 'on', 'off'), ('off', 'off', 'threads')]
for master, sendfile, aio in modes:
    with tempfile.TemporaryDirectory(prefix='nginx-mux-') as directory:
        root = Path(directory)
        # Master workers may drop privileges when this test runs as root.
        root.chmod(0o755)
        (root / 'logs').mkdir()
        payload = bytes(range(256)) * 8192
        (root / 'body').write_bytes(payload)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        (root / 'nginx.conf').write_text(f'''
            daemon off;
            master_process {master};
            worker_processes 1;
            pid logs/nginx.pid;
            error_log logs/error.log notice;
            events {{ worker_connections 128; use epoll; }}
            http {{
                access_log off;
                sendfile {sendfile};
                aio {aio};
                tcp_nodelay off;
                server {{
                    listen 127.0.0.1:{port};
                    root {root};
                    location /symlinks/ {{
                        alias {root}/;
                        disable_symlinks on;
                    }}
                    location /cached/ {{
                        alias {root}/;
                        open_file_cache max=8 inactive=10s;
                        open_file_cache_errors on;
                        open_file_cache_valid 10s;
                    }}
                    location /reply {{ return 200 "nginx mux HTTP\\n"; }}
                }}
            }}
        ''')
        proc = subprocess.Popen([binary, '-p', str(root) + '/', '-c', 'nginx.conf', '--'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while True:
                assert proc.poll() is None, proc.communicate()
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.2):
                        break
                except OSError:
                    assert time.monotonic() < deadline, 'listener startup timed out'
                    time.sleep(.02)
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            conn.connect()
            original_socket = conn.sock
            for _ in range(3):
                conn.request('GET', '/body')
                response = conn.getresponse()
                assert response.status == 200
                assert response.read() == payload
                assert conn.sock is original_socket, 'keepalive connection was replaced'
            # Both uncached and cached errors must retain native ENOENT/ENOTDIR.
            for path in ('/missing', '/body/not-a-directory', '/cached/missing', '/symlinks/missing') * 4:
                conn.request('GET', path)
                response = conn.getresponse()
                assert response.status == 404, (path, response.status)
                response.read()
            conn.request('POST', '/reply', b'request body' * 1024)
            response = conn.getresponse()
            assert response.status == 200
            assert response.read() == b'nginx mux HTTP\n'
            conn.request('GET', '/reply')
            assert conn.getresponse().read() == b'nginx mux HTTP\n'
            conn.close()
            if aio == 'threads':
                # A level-triggered eventfd left readable spins the nginx thread.
                # This is an idle regression bound, not a throughput benchmark.
                def cpu_ticks():
                    fields = Path(f'/proc/{proc.pid}/stat').read_text().rsplit(')', 1)[1].split()
                    return int(fields[11]) + int(fields[12])
                time.sleep(.2)
                before = cpu_ticks()
                time.sleep(.8)
                used = (cpu_ticks() - before) / os.sysconf('SC_CLK_TCK')
                assert used < .2, f'aio completion left busy readiness: {used}s CPU'
            # QUIT must drain an in-flight request, not drop it.
            with socket.create_connection(('127.0.0.1', port), timeout=5) as slow:
                slow.sendall(b'GET /body HTTP/1.1\r\nHost: localhost\r\n')
                time.sleep(.15)
                os.kill(proc.pid, signal.SIGQUIT)
                time.sleep(.25)
                assert proc.poll() is None, 'QUIT dropped an active request'
                slow.sendall(b'Connection: close\r\n\r\n')
                response = http.client.HTTPResponse(slow)
                response.begin()
                assert response.status == 200
                assert response.read() == payload
            assert proc.wait(timeout=5) == 0
            log = (root / 'logs/error.log').read_text()
            assert '[alert]' not in log and '[emerg]' not in log, log
            print(f'PASS master_process={master}, sendfile={sendfile}, aio={aio}')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if proc.returncode:
                print((root / 'logs/error.log').read_text(), file=sys.stderr)
