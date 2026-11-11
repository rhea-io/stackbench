"""Guest agent: serves the host harness over the virtio-serial port named `stackbench`.

Requests are JSON objects {"id", "op", ...}; every request gets one reply
{"id", "ok", "result" | "error"}. Operations:
  hello     identity of this boot (kernel, os, boot_id, uuid) and the nonce from
            the kernel command line, which the host checks against its own
  run       run argv with a timeout; returns returncode, timed_out, stdout, stderr
  fetch     tar of a guest path; the reply is followed by the archive as data frames
  put       write a new guest file (text, at most a message) with the given mode
  poweroff  reply, then power the guest off
Later phases add operations to OPERATIONS; the transport stays the same.
"""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

import protocol

PORT = "stackbench"
PATH = "/run/current-system/sw/bin:/run/current-system/sw/sbin"
OUTPUT_LIMIT = 1 << 20


def parameters(cmdline):
    return dict(arg.split("=", 1) for arg in cmdline.split() if arg.startswith("stackbench.") and "=" in arg)


def os_release_id(text):
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key == "ID":
            return value.strip().strip('"')
    return None


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def identity(root=Path("/")):
    return dict(kernel=os.uname().release, os=os_release_id(read(root / "etc/os-release") or ""),
                boot_id=read(root / "proc/sys/kernel/random/boot_id"),
                uuid=read(root / "sys/class/dmi/id/product_uuid"))


def tail(data):
    return data[-OUTPUT_LIMIT:].decode(errors="replace")


def find_port(name, sysfs=Path("/sys/class/virtio-ports")):
    if sysfs.is_dir():
        for port in sorted(sysfs.iterdir()):
            if read(port / "name") == name:
                return Path("/dev") / port.name
    return None


class Agent:
    def __init__(self, nonce, root=Path("/"), poweroff=("systemctl", "poweroff", "--no-block")):
        self.nonce, self.root, self.poweroff_argv = nonce, root, list(poweroff)
        self.operations = dict(hello=self.hello, run=self.run, fetch=self.fetch, put=self.put, poweroff=self.poweroff,
                               clock=self.clock)

    def serve(self, channel):
        """Serve until poweroff (returns True) or until the host goes away (raises ProtocolError)."""
        while True:
            request = channel.receive_json()
            ident, op = request.get("id"), request.get("op")
            handler = self.operations.get(op)
            try:
                if handler is None:
                    raise ValueError(f"unknown operation {op!r}")
                stream = handler(channel, ident, request)
            except protocol.ProtocolError:
                raise
            except Exception as error:
                channel.send_json(dict(id=ident, ok=False, error=f"{type(error).__name__}: {error}"))
                continue
            if stream is not None:
                with stream:
                    channel.send_stream(stream)
            if op == "poweroff":
                return True

    @staticmethod
    def reply(channel, ident, result):
        channel.send_json(dict(id=ident, ok=True, result=result))

    def hello(self, channel, ident, request):
        self.reply(channel, ident, dict(nonce=self.nonce, **identity(self.root)))

    def clock(self, channel, ident, request):
        monotonic_before = time.monotonic()
        realtime = time.time()
        monotonic_after = time.monotonic()
        self.reply(channel, ident, dict(realtime=realtime, monotonic_before=monotonic_before,
                                       monotonic_after=monotonic_after))

    def run(self, channel, ident, request):
        argv = request.get("argv")
        if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)):
            raise ValueError("argv must be a non-empty list of strings")
        timeout = float(request.get("timeout", 60))
        env = dict(PATH=PATH, HOME="/root", LANG="C.UTF-8", **request.get("env", {}))
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, cwd=request.get("cwd", "/"), start_new_session=True)
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGKILL)
            stdout, stderr = proc.communicate()
        finally:
            # Nothing a phase starts outlives it unless it leaves the session itself.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.reply(channel, ident, dict(returncode=proc.returncode, timed_out=timed_out,
                                        stdout=tail(stdout), stderr=tail(stderr)))

    def fetch(self, channel, ident, request):
        path = Path(request.get("path", ""))
        if not path.is_absolute() or not path.exists():
            raise ValueError(f"no such guest path: {path}")
        archive = tempfile.TemporaryFile()
        try:
            with tarfile.open(fileobj=archive, mode="w") as tar:
                tar.add(path, arcname=".")
            size = archive.tell()
            archive.seek(0)
        except BaseException:
            archive.close()
            raise
        self.reply(channel, ident, dict(size=size))
        return archive

    def put(self, channel, ident, request):
        path, data = Path(request.get("path", "")), request.get("data")
        if not path.is_absolute() or ".." in path.parts or not isinstance(data, str):
            raise ValueError("put needs an absolute path and text data")
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, int(request.get("mode", 0o600)) & 0o777)
        with os.fdopen(descriptor, "w") as sink:
            sink.write(data)
        self.reply(channel, ident, dict(size=len(data.encode())))

    def poweroff(self, channel, ident, request):
        self.reply(channel, ident, dict(poweroff=True))
        subprocess.run(self.poweroff_argv, stdin=subprocess.DEVNULL, timeout=30, check=False)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def main():
    params = parameters(read("/proc/cmdline") or "")
    nonce = params.get("stackbench.nonce")
    # The agent and every phase it runs stay on the observer CPU the host names.
    if params.get("stackbench.observer", "").isdecimal():
        os.sched_setaffinity(0, {int(params["stackbench.observer"])})
    agent = Agent(nonce)
    while True:
        port = find_port(PORT)
        if port is None or not port.exists():
            time.sleep(0.2)
            continue
        fd = os.open(port, os.O_RDWR)
        try:
            # read() returns nothing while the host side is not connected.
            if agent.serve(protocol.Channel(lambda size: os.read(fd, size), lambda data: write_all(fd, data))):
                return 0
        except protocol.ProtocolError as error:
            # An unconnected or departed host reads as a closed channel: wait for the next one.
            if str(error) != "channel closed":
                print(f"stackbench-agent: {error}; reopening {port}", file=sys.stderr, flush=True)
            time.sleep(0.2)
        finally:
            os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
