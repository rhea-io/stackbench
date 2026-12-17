"""mtd's epoll_uring completion paths on loopback, each case against a fresh one-owner mtd:

    epoll_uring_loopback.py MTD SNDBUF_PRELOAD REALLOC_PRELOAD [CASE...]

split: requests that arrive split across receives, one of them across mtd's 20 KiB input buffer,
are answered. short-send: a response larger than the connection's send buffer (SO_SNDBUF set by
SNDBUF_PRELOAD, the client's window closed) completes as a short send; the rest must follow.
churn: more connections over time than mtd's fixed-file slots (8192), at most WINDOW open at once,
are each answered. big-answer: answers past mtd's 20 KiB output buffer, one alone and several
pipelined behind a send in flight, arrive intact: the buffer grows while a send reads it. In every
case mtd runs with REALLOC_PRELOAD (each realloc moves and junk-fills the old block) and jemalloc's
junk filling (MALLOC_CONF), so a send from freed memory delivers junk. Every case ends with SIGINT
and mtd's exit status 0. Standard library only; exits 0 only when every case passed.
"""
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

GET, REPLACE, HANDSHAKE = 2, 8, 14
INSERTED = 1
# Seconds to wait for one answer: a stalled connection never answers.
ANSWER_TIMEOUT = 5
# mtd's fixed-file slots per owner (mtd.cc FIXED_FILES), and the churn's connections past them.
FIXED_FILES = 8192
CHURN, WINDOW = FIXED_FILES + 808, 64


def pack(value):
    if type(value) is int:
        if 0 <= value < 0x80:
            return bytes([value])
        if -32 <= value < 0:
            return struct.pack(">b", value)
        return b"\xd3" + struct.pack(">q", value)
    if isinstance(value, str):
        value = value.encode()
    if isinstance(value, bytes):
        n = len(value)
        return (bytes([0xa0 + n]) if n < 32 else b"\xd9" + struct.pack(">B", n) if n < 1 << 8 else
                b"\xda" + struct.pack(">H", n) if n < 1 << 16 else b"\xdb" + struct.pack(">I", n)) + value
    if isinstance(value, list):
        return bytes([0x90 + len(value)]) + b"".join(map(pack, value))
    if isinstance(value, dict):
        return bytes([0x80 + len(value)]) + b"".join(pack(k) + pack(v) for k, v in value.items())
    raise ValueError(value)


class Incomplete(Exception):
    pass


def unpack(data, i=0):
    if len(data) <= i:
        raise Incomplete()
    code = data[i]
    i += 1
    if code < 0x80:
        return code, i
    if code >= 0xe0:
        return code - 0x100, i
    if code in (0xc2, 0xc3):
        return code == 0xc3, i
    if code == 0xc0:
        return None, i
    if 0x90 <= code < 0xa0:
        items = []
        for _ in range(code - 0x90):
            item, i = unpack(data, i)
            items.append(item)
        return items, i
    lengths = {0xd9: ">B", 0xda: ">H", 0xdb: ">I", 0xc4: ">B", 0xc5: ">H", 0xc6: ">I"}
    if 0xa0 <= code < 0xc0 or code in lengths:
        if code in lengths:
            size = struct.calcsize(lengths[code])
            if len(data) < i + size:
                raise Incomplete()
            n, i = struct.unpack_from(lengths[code], data, i)[0], i + size
        else:
            n = code - 0xa0
        if len(data) < i + n:
            raise Incomplete()
        return bytes(data[i:i + n]), i + n
    fixed = {0xcc: ">B", 0xcd: ">H", 0xce: ">I", 0xcf: ">Q", 0xd0: ">b", 0xd1: ">h", 0xd2: ">i", 0xd3: ">q"}
    if code in fixed:
        size = struct.calcsize(fixed[code])
        if len(data) < i + size:
            raise Incomplete()
        return struct.unpack_from(fixed[code], data, i)[0], i + size
    raise ValueError(f"MessagePack form 0x{code:02x}")


class Failure(Exception):
    pass


class Connection:
    def __init__(self, port, rcvbuf=None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if rcvbuf is not None:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.settimeout(ANSWER_TIMEOUT)
        self.sock.connect(("127.0.0.1", port))
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buffer, self.seq = b"", 1
        self.sock.sendall(pack([0, HANDSHAKE, {"core": -1, "maxkeylen": 255}]))
        answer = self.receive("handshake")
        if answer[:3] != [0, HANDSHAKE + 1, True]:
            raise Failure(f"handshake answered {answer!r}")

    def receive(self, what):
        while True:
            try:
                value, end = unpack(self.buffer)
            except Incomplete:
                try:
                    chunk = self.sock.recv(1 << 20)
                except socket.timeout:
                    raise Failure(f"{what}: no answer in {ANSWER_TIMEOUT} s ({len(self.buffer)} bytes of it)")
                if not chunk:
                    raise Failure(f"{what}: mtd closed the connection")
                self.buffer += chunk
                continue
            except ValueError as error:
                raise Failure(f"{what}: not MessagePack ({error})")
            self.buffer = self.buffer[end:]
            return value

    def request(self, *arguments):
        seq, self.seq = self.seq, self.seq + 1
        return seq, pack([seq, *arguments])

    def answer(self, seq, command, what):
        answer = self.receive(what)
        if not isinstance(answer, list) or answer[:2] != [seq, command + 1]:
            raise Failure(f"{what}: answered {repr(answer)[:200]}")
        return answer[2:]

    def replace(self, key, value, chunks=1, gap=0.0):
        seq, data = self.request(REPLACE, key, value)
        step = -(-len(data) // chunks)
        for first in range(0, len(data), step):
            if first:
                time.sleep(gap)
            self.sock.sendall(data[first:first + step])
        what = f"REPLACE {key!r} ({len(data)} bytes in {chunks} sends)"
        if self.answer(seq, REPLACE, what) != [INSERTED]:
            raise Failure(f"{what}: not inserted")

    def get(self, key, value, pause=0.0):
        seq, data = self.request(GET, key)
        self.sock.sendall(data)
        time.sleep(pause)
        what = f"GET {key!r} ({len(value)} bytes)"
        answer = self.answer(seq, GET, what)
        if answer != [value]:
            raise Failure(f"{what}: answered {len(answer[0]) if answer and isinstance(answer[0], bytes) else answer!r}"
                          f" bytes, not the value")

    def close(self):
        self.sock.close()


def value(n, seed):
    return (seed * (n // len(seed) + 1))[:n]


def split(port):
    c = Connection(port)
    c.replace(b"split-small", b"one value", chunks=2, gap=0.2)
    c.get(b"split-small", b"one value")
    # 20000 bytes from a position past the start of mtd's 20 KiB input buffer: the request
    # continues in a new one.
    big = value(20000, b"split-across-buffers:")
    c.replace(b"split-big", big, chunks=6, gap=0.05)
    c.get(b"split-big", big)
    c.close()


def short_send(port):
    # The client's window closed while it sleeps: the 15000-byte answer outgrows mtd's send buffer.
    c = Connection(port, rcvbuf=1024)
    payload = value(15000, b"short-send:")
    c.replace(b"short-send", payload)
    for _ in range(3):
        c.get(b"short-send", payload, pause=0.3)
    c.close()


def big_answer(port):
    c = Connection(port)
    # Below 65536: masstree's values have 16-bit lengths (kvrow.hh row_type).
    for n in (30000, 60000):
        payload = value(n, f"big-answer-{n}:".encode())
        c.replace(f"big-{n}".encode(), payload)
        c.get(f"big-{n}".encode(), payload)
    # Pipelined: the first answer's send is in flight while the next ones outgrow the buffer.
    payload = value(8000, b"pipelined:")
    c.replace(b"pipelined", payload)
    requests = [c.request(GET, b"pipelined") for _ in range(16)]
    c.sock.sendall(b"".join(data for _, data in requests))
    for k, (seq, _) in enumerate(requests):
        answer = c.answer(seq, GET, f"pipelined GET {k} of {len(requests)}")
        if answer != [payload]:
            raise Failure(f"pipelined GET {k} of {len(requests)}: not the value")
    c.close()


def churn(port):
    open_, started = [], time.monotonic()
    for k in range(CHURN):
        try:
            open_.append(Connection(port))
        except (Failure, OSError) as error:
            raise Failure(f"connection {k} of {CHURN}: {error}")
        if len(open_) == WINDOW:
            open_.pop(0).close()
    for c in open_:
        c.close()
    c = Connection(port)
    c.replace(b"after-churn", b"still serving")
    c.get(b"after-churn", b"still serving")
    c.close()
    print(f"churn: {CHURN} connections in {time.monotonic() - started:.1f} s")


CASES = {"split": (split, False), "short-send": (short_send, True), "churn": (churn, False),
         "big-answer": (big_answer, False)}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(mtd, sndbuf_preload, realloc_preload, name, logdir):
    case, sndbuf = CASES[name]
    port = free_port()
    # Freed memory filled with junk (jemalloc's opt.junk): a send from it delivers junk.
    env = dict(os.environ, MALLOC_CONF="junk:true", LD_PRELOAD=realloc_preload)
    if sndbuf:
        env.update(LD_PRELOAD=f"{realloc_preload}:{sndbuf_preload}", MTD_TEST_SNDBUF="4096")
    log = logdir / f"{name}.log"
    with open(log, "wb") as out:
        server = subprocess.Popen([mtd, "--no-log", "--threads=1", f"--port={port}"], stdout=out, stderr=out,
                                  env=env, cwd=logdir)
    problem = None
    try:
        deadline = time.monotonic() + 60
        while True:
            if server.poll() is not None:
                raise Failure(f"mtd exited with {server.returncode} before serving")
            try:
                Connection(port).close()
                break
            except (OSError, Failure):
                if time.monotonic() > deadline:
                    raise Failure("mtd did not answer a handshake in 60 s")
                time.sleep(0.1)
        case(port)
        if server.poll() is not None:
            raise Failure(f"mtd exited with {server.returncode}")
    except Failure as error:
        problem = str(error)
    finally:
        if server.poll() is None:
            server.send_signal(signal.SIGINT)
            try:
                server.wait(30)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                problem = problem or "mtd did not exit in 30 s of SIGINT"
    if problem is None and server.returncode != 0:
        problem = f"mtd exited with {server.returncode} at SIGINT"
    if problem:
        tail = log.read_bytes()[-2000:].decode(errors="replace")
        print(f"FAIL {name}: {problem}\n--- mtd's output (tail) ---\n{tail}", flush=True)
        return False
    print(f"ok {name}", flush=True)
    return True


def main(argv):
    if len(argv) < 4:
        sys.exit(__doc__)
    mtd, names = argv[1], argv[4:] or list(CASES)
    # Absolute: mtd runs in the log directory, and ld.so only warns about a preload it can't open.
    sndbuf_preload, realloc_preload = (str(Path(p).resolve(strict=True)) for p in argv[2:4])
    with tempfile.TemporaryDirectory() as logdir:
        results = [run(mtd, sndbuf_preload, realloc_preload, name, Path(logdir)) for name in names]
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main(sys.argv)
