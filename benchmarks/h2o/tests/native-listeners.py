#!/usr/bin/env python3
"""Native inherited listeners and pre-setuid setup: BINARY [--privileged].
Default uses only an unprivileged inherited socket with SO_REUSEPORT disabled.
--privileged additionally requires root and a free port 81, then drops to nobody.
"""
import http.client
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
privileged = '--privileged' in sys.argv[2:]
if privileged:
    assert os.getuid() == 0, '--privileged requires root'
env = {k: v for k, v in os.environ.items()
       if not k.startswith('EVALSYNC_') and k != 'SERVER_STARTER_PORT'}
for inherited in ([True, False] if privileged else [True]):
    with tempfile.TemporaryDirectory(prefix='h2o-listeners-') as directory, socket.socket() as listener:
        root = Path(directory)
        root.chmod(0o755)
        (root / 'index.html').write_text('native listener preserved\n')
        if inherited:
            # Keeping this bound without reuseport prevents accidental rebind.
            listener.bind(('127.0.0.1', 0))
            listener.listen(128)
            port = listener.getsockname()[1]
            child_env = dict(env, SERVER_STARTER_PORT=f'127.0.0.1:{port}={listener.fileno()}')
            pass_fds = (listener.fileno(),)
        else:
            port, child_env, pass_fds = 81, env, ()
        user = 'user: nobody\n' if privileged else ''
        config = root / 'h2o.conf'
        config.write_text(f'''num-threads: 2
{user}listen:
  host: 127.0.0.1
  port: {port}
hosts:
  default:
    paths:
      /:
        file.dir: {root}
''')
        with (root / 'log').open('w+') as log:
            proc = subprocess.Popen([binary, '-c', str(config)], env=child_env,
                                    pass_fds=pass_fds, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 10
                for request in range(8):
                    while True:
                        assert proc.poll() is None, 'server exited before response'
                        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=.5)
                        try:
                            conn.request('GET', '/')
                            response = conn.getresponse()
                            assert response.status == 200
                            assert response.read() == b'native listener preserved\n'
                            break
                        except (OSError, http.client.HTTPException):
                            assert time.monotonic() < deadline, 'listener response timed out'
                            time.sleep(.05)
                        finally:
                            conn.close()
                if privileged:
                    status = Path(f'/proc/{proc.pid}/status').read_text()
                    assert '\nUid:\t0\t' not in status, 'privileges were not dropped'
                proc.terminate()
                assert proc.wait(timeout=10) == 0
                print(f'PASS inherited={inherited}, privilege-drop={privileged}, workers=2')
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                log.seek(0)
                if proc.returncode:
                    print(log.read(), file=sys.stderr)
if not privileged:
    print('SKIP privileged-port/setuid runtime check (requires explicit --privileged)')
