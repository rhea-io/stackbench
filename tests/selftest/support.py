"""Fakes and paths shared by the framework's self-tests."""
from pathlib import Path
import sys
import uuid

TESTS = Path(__file__).resolve().parents[1]
AGENT = TESTS / "guest/agent"
# The guest agent imports `protocol` as a top-level module, as in its derivation.
for path in (TESTS, AGENT, TESTS / "harness"):
    if str(path) not in sys.path:
        sys.path.append(str(path))

from harness.process import Failure  # noqa: E402
from harness.vm import VmSpec  # noqa: E402

STORE = "/nix/store/"


def store(name, digest="a"):
    return f"{STORE}{digest * 32}-{name}"


def spec(**changes):
    values = dict(qemu=store("qemu") + "/bin/qemu-system-x86_64", kernel=store("linux") + "/bzImage",
                  initrd=store("initrd") + "/initrd", cmdline=(f"init={store('system')}/init", "console=ttyS0"),
                  store_image="/state/runs/r/store.squashfs", uuid=str(uuid.uuid4()), nonce="0123456789abcdef" * 2)
    values.update(changes)
    return VmSpec(**values)


class FakeProc:
    def __init__(self, argv, returncode=None):
        self.args, self.returncode, self.pid = argv, returncode, 1

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        self.returncode = -sig


class FakeCommands:
    """Records commands; `responses` maps a command name to output text or an exception."""

    def __init__(self, responses=None, cleanup_error=None):
        self.responses = responses or {}
        self.cleanup_error = cleanup_error
        self.calls = []
        self.procs = []
        self.cleaned = False

    def respond(self, argv, name):
        self.calls.append((name, [str(a) for a in argv]))
        response = self.responses.get(name, "")
        if isinstance(response, BaseException):
            raise response
        return response(argv) if callable(response) else response

    def start(self, argv, name, **_):
        self.respond(argv, name)
        proc = FakeProc(argv)
        self.procs.append(proc)
        return proc, Path("/dev/null")

    def wait(self, proc, seconds):
        if proc.returncode is None:
            proc.returncode = 0
        return proc.returncode

    def run(self, argv, name="command", seconds=30, **_):
        return 0, self.respond(argv, name)

    def output(self, argv, name="query", seconds=30, **_):
        return 0, self.respond(argv, name)

    def cleanup(self):
        self.calls.append(("cleanup", []))
        self.cleaned = True
        if self.cleanup_error:
            raise self.cleanup_error
        for proc in self.procs:
            if proc.returncode is None:
                proc.returncode = -15

    def names(self):
        return [name for name, _ in self.calls]


__all__ = ["AGENT", "Failure", "FakeCommands", "FakeProc", "TESTS", "spec", "store"]
