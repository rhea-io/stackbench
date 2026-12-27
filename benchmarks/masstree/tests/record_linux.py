"""A real mtd and loopback client with this script as the loader. No BPF."""
import mmap
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time

if len(sys.argv) == 11:
    _, tid, cpu, reader, out, port, fd, interface, after, delay, window = sys.argv
    assert Path(f"/proc/{os.getppid()}/task/{tid}").exists() and int(tid) != os.getppid()
    assert os.getpid() == os.getpgrp() and not signal.pthread_sigmask(signal.SIG_BLOCK, [])
    assert {p.name for p in Path('/proc/self/fd').iterdir() if p.exists()} == {'0', '1', '2', fd}
    assert f"00000000:{int(port):04X} " not in Path('/proc/net/tcp').read_text()
    assert os.sched_getaffinity(0) == {int(cpu)} and interface == 'lo'
    os.sched_setaffinity(0, {int(reader)})
    data = memoryview(mmap.mmap(int(fd), 0)).cast('Q')
    assert data.nbytes == 1314816
    Path(out).write_text(str(os.getpid()))
    if out == 'unready':
        sys.exit(0)  # A clean exit without ready must still fail startup.
    if out == 'unfinished':
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
        print('ready', flush=True)
        Path(out).write_text(signal.sigwait({signal.SIGTERM}).name)
        sys.exit(0)
    print('ready', flush=True)
    while data[9] < int(after):
        time.sleep(.001)
    time.sleep((int(delay) + int(window)) / 1000)
    s, r, x, requests = data[4], data[7], data[8], data[9]
    assert s == requests + 1 == int(after) + 1 and r > 1
    for start, count in [(4096, s), (528384, r)]:
        entries = data[start // 8:start // 8 + count]
        assert all(0 < (b - a) % 2**32 < 2**31 for a, b in zip(entries, entries[1:]))
    writes = [w for w in entries if w & (1 << 62)]
    assert len(writes) == s < r and all(w >> 32 == 1 << 30 for w in writes)
    assert all(0 < (w - a) % 2**32 < 2**31 for a, w in zip(data[4096 // 8:][:s], writes))
    assert any(w & 0xffffffff == 5 and w >> 48 for w in data[1052672 // 8::8][:x])
    print(f'{out}: requests={requests} handshakes=1 S={s} R={r} X={x}', file=sys.stderr)
    sys.exit(int(out == 'failed'))

from epoll_uring_loopback import Connection, free_port

cpu, reader = min(os.sched_getaffinity(0)), max(os.sched_getaffinity(0))
with tempfile.TemporaryDirectory() as tmp:
    loader = Path(tmp) / 'stackbench-linux-record'
    loader.write_text(f'#!{sys.executable} -B\n' + Path(__file__).read_text())
    loader.chmod(0o700)
    for case, status in [('ok', 0), ('unready', 1), ('failed', 1), ('unfinished', 1), ('off', 0)]:
        port, result = free_port(), Path(tmp) / case
        env = dict(os.environ, SB_RECORD=str(loader) if case != 'off' else '', SB_OUT=case, SB_PORT=str(port),
                   SB_SERVER=str(cpu), SB_READER=str(reader), SB_INTERFACE='lo', SB_AFTER='128', SB_DELAY='0', SB_WINDOW='10')
        server = subprocess.Popen([sys.argv[1], '--no-log', '--threads=1', f'--port={port}'], cwd=tmp, env=env,
                                  stdout=subprocess.DEVNULL, preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
        try:
            if case != 'unready':
                while f'00000000:{port:04X} ' not in Path('/proc/net/tcp').read_text():
                    assert server.poll() is None
                    time.sleep(.001)
                client = Connection(port)
                client.replace(b'key', b'value')
                for i in range(127):
                    client.get(b'key', b'value')
                if case in ('ok', 'failed'):
                    pidfd = os.pidfd_open(int(result.read_text()))
                    assert select.select([pidfd], [], [], 10)[0]
                    os.close(pidfd)
                    client.get(b'key', b'value')  # still serving after either exit
                client.close()
                server.send_signal(signal.SIGINT)
            assert server.wait(10) == status and result.exists() == (case != 'off')
            if case == 'unfinished':
                assert result.read_text() == 'SIGTERM'
            print(f'{case}: mtd={server.returncode}')
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
