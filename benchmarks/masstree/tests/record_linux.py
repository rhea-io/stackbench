# SPDX-License-Identifier: MIT
# Copyright (c) 2025-2026 Minhu Wang
"""A real mtd and loopback client with this script as the loader. No BPF."""
import mmap
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

KIND_OPENED, KIND_CLOSED = 5, 6
SBL_LINUX_VERSION = 7
ON, REQUESTS, WANTED, INVALID_ADMISSION = 0, 9, 16, 32


def wait_for(predicate):
    deadline = time.monotonic() + 5
    while not predicate():
        assert time.monotonic() < deadline, 'timed out'
        time.sleep(.001)


def listening(port):
    return f'00000000:{int(port):04X} ' in Path('/proc/net/tcp').read_text()


def before(a, b):
    return 0 < (b - a) % 2**32 < 2**31


def check_marks(served, rounds, rare):
    # The only client stays connected until the owner acknowledges close.
    changes = [rare[i:i+8] for i in range(0, len(rare), 8) if rare[i] & 0xffffffff in (KIND_OPENED, KIND_CLOSED)]
    assert len(changes) == 1
    what, opened, _, s_at, r_at, _, _, version = changes[0]
    assert what & 0xffffffff == KIND_OPENED and what >> 48 and version == SBL_LINUX_VERSION
    fd = what >> 32 & 0xffff
    assert 0 < fd < 1 << 14 and s_at == 0 and 0 < r_at < len(rounds)
    assert before(rounds[r_at-1], opened) and before(opened, rounds[r_at]) and before(opened, served[0])
    for entries in (served, rounds):
        assert all(before(a, b) for a, b in zip(entries, entries[1:]))

    # Each small reply, including the handshake, leaves in one send before the next request.
    assert all(w >> 32 & 0xffff == fd for w in served)  # neither kept nor flushed
    writes = []
    for i, w in enumerate(rounds):
        if w & (1 << 62):
            assert i >= r_at and w >> 61 == 0b110  # new format, SEND, no continuation
            assert w >> 32 & 0x3fff == fd and w >> 46 & 0x7fff == 1
            writes.append(w)
        else:
            assert w >> 32 & 0xffff == 0 and w >> 48 <= 100  # epoll_wait, max_events
    assert len(writes) == len(served)
    assert all(before(a, w) for a, w in zip(served, writes))
    assert all(before(w, b) for w, b in zip(writes, served[1:]))


if len(sys.argv) == 11:
    _, tid, cpu, reader, out, port, fd, interface, after, delay, window = sys.argv
    assert Path(f"/proc/{os.getppid()}/task/{tid}").exists() and int(tid) != os.getppid()
    assert os.getpid() == os.getpgrp() and not signal.pthread_sigmask(signal.SIG_BLOCK, [])
    assert {p.name for p in Path('/proc/self/fd').iterdir() if p.exists()} == {'0', '1', '2', fd}
    assert not listening(port)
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
    wait_for(lambda: data[REQUESTS] == int(after))
    assert data[ON] == data[WANTED] == 1
    if out == 'early':
        sys.exit(0)  # A clean exit without acknowledgment must also fail.
    if out == 'invalid':
        wait_for(lambda: data[INVALID_ADMISSION] == 1)
    # Let any queued turn finish. Further progress requires idle epoll timeouts.
    idle = data[7] + 2
    wait_for(lambda: data[7] >= idle)
    data[WANTED] = 0
    wait_for(lambda: not data[ON])
    assert not data[WANTED] and data[INVALID_ADMISSION] == (out == 'invalid')
    if out != 'invalid':
        s, r, x, requests = data[4], data[7], data[8], data[REQUESTS]
        assert s == requests + 1 == int(after) + 1 and s < r <= 65536 and 0 < x <= 4096
        check_marks(data[4096 // 8:][:s], data[528384 // 8:][:r], data[1052672 // 8:][:8*x])
        print(f'{out}: requests={requests} handshakes=1 S={s} R={r} X={x}', file=sys.stderr)
    frozen = bytes(data)
    Path(out + '.closed').touch()
    if out == 'interrupted':
        os.kill(os.getpid(), signal.SIGTERM)
    if out == 'closing':
        # SIGINT closes the listener. The worker must still exist for snapshot B.
        wait_for(lambda: not listening(port))
        assert Path(f'/proc/{tid}/schedstat').read_text()
        assert bytes(data) == frozen
    # Even a clean loader exit must not hide an in-window admission failure.
    sys.exit(int(out == 'failed'))

from epoll_uring_loopback import Connection, free_port, GET, pack


def bad_handshake(port):
    # The request starts a reply but fails validation before serialization.
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall(pack([0, GET, b'key']))
        try:
            assert not sock.recv(1)
        except ConnectionResetError:
            pass


cpu, reader = min(os.sched_getaffinity(0)), max(os.sched_getaffinity(0))
with tempfile.TemporaryDirectory() as tmp:
    loader = Path(tmp) / 'stackbench-linux-record'
    loader.write_text(f'#!{sys.executable} -B\n' + Path(__file__).read_text())
    loader.chmod(0o700)
    for case, status in [('ok', 0), ('closing', 0), ('invalid', 1), ('unready', 1), ('failed', 1),
                         ('unfinished', 1), ('early', 1), ('interrupted', 1), ('off', 0)]:
        port, result = free_port(), Path(tmp) / case
        env = dict(os.environ, SB_RECORD=str(loader) if case != 'off' else '', SB_OUT=case, SB_PORT=str(port),
                   SB_SERVER=str(cpu), SB_READER=str(reader), SB_INTERFACE='lo', SB_AFTER='128', SB_DELAY='0', SB_WINDOW='10')
        server = subprocess.Popen([sys.argv[1], '--no-log', '--threads=1', f'--port={port}'], cwd=tmp, env=env,
                                  stdout=subprocess.DEVNULL, preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
        try:
            if case != 'unready':
                wait_for(lambda: listening(port) or server.poll() is not None)
                assert server.poll() is None
                client = Connection(port)
                client.replace(b'key', b'value')
                for i in range(127):
                    client.get(b'key', b'value')
                if case == 'invalid':
                    bad_handshake(port)
                if case in ('ok', 'failed', 'invalid', 'closing', 'interrupted'):
                    wait_for(result.with_suffix('.closed').exists)
                if case in ('ok', 'failed', 'invalid', 'early', 'interrupted'):
                    pidfd = os.pidfd_open(int(result.read_text()))
                    assert select.select([pidfd], [], [], 10)[0]
                    os.close(pidfd)
                if case in ('ok', 'failed', 'closing'):
                    client.get(b'key', b'value')  # keep serving, even with existing reply tracking
                    bad_handshake(port)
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
