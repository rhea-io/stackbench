"""One guest VM: specification, QEMU argv, hugepage memory, the agent and cleanup.

The unprivileged phase describes a VM as a VmSpec (from the built system's
toplevel and the store image) and writes it into the manifest; the privileged
phase rebuilds the argv from the spec and drives the VM:

    with Vm(spec, run_dir, out_dir, commands, tools) as vm:
        hello = vm.start(boot_timeout)       # mounts hugetlbfs, starts QEMU, checks the agent
        vm.agent.run([...], timeout)         # a guest phase
        vm.agent.fetch(guest_dir, host_dir)  # its results
        vm.shutdown(timeout)
    # close(): kill QEMU, unmount hugetlbfs, remove the store image

VFs: spec.vfio lists host PCI addresses, attached in order at guest slots
00:03.0 and 00:04.0. Per-case roots: extra guest roots go into the closure image.
"""
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import socket
import tarfile
import time
import uuid as uuidlib

from . import protocol
from .nix import store_path
from .process import CleanupFailure, defer_cancellation, require, save

GUEST_SLOTS = ("03.0", "04.0")
STORE_SERIAL = "nix-store"
AGENT_PORT = "stackbench"
AGENT_SOCKET = "agent.sock"
HUGEPAGES_1G = Path("/sys/kernel/mm/hugepages/hugepages-1048576kB")
BDF = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")
NONCE = re.compile(r"^[0-9a-f]{32}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@dataclass(frozen=True)
class VmSpec:
    qemu: str
    kernel: str
    initrd: str
    cmdline: tuple
    store_image: str
    uuid: str
    nonce: str
    cpus: int = 17
    memory_gib: int = 32
    vfio: tuple = field(default=())

    def __post_init__(self):
        for name in ("qemu", "kernel", "initrd"):
            require(getattr(self, name).startswith("/nix/store/"), f"VM {name} is not in the store")
        require(isinstance(self.cmdline, tuple) and all(isinstance(a, str) and a and " " not in a for a in self.cmdline),
                "kernel command line must be a tuple of words")
        require(Path(self.store_image).is_absolute(), "store image path must be absolute")
        require(isinstance(self.uuid, str) and UUID.match(self.uuid), "VM uuid must be a canonical lower-case UUID")
        require(NONCE.match(self.nonce), "VM nonce must be 32 hex digits")
        require(type(self.cpus) is int and self.cpus > 0 and type(self.memory_gib) is int and self.memory_gib > 0,
                "VM cpus and memory must be positive integers")
        require(isinstance(self.vfio, tuple) and len(self.vfio) <= len(GUEST_SLOTS)
                and len(set(self.vfio)) == len(self.vfio) and all(isinstance(b, str) and BDF.match(b) for b in self.vfio),
                f"at most {len(GUEST_SLOTS)} distinct VF PCI addresses (dddd:bb:dd.f)")

    def to_json(self):
        return asdict(self) | dict(cmdline=list(self.cmdline), vfio=list(self.vfio))

    @classmethod
    def from_json(cls, value):
        require(isinstance(value, dict) and set(value) == {f for f in cls.__dataclass_fields__}, "malformed VM spec")
        return cls(**value | dict(cmdline=tuple(value["cmdline"]), vfio=tuple(value["vfio"])))


def kernel_cmdline(toplevel, kernel_params, agent, nonce, extra=()):
    """The system's own parameters, the case's `extra` ones, init and the agent the guest is to start."""
    return (f"init={store_path(toplevel, 'system')}/init", *kernel_params.split(), *extra,
            f"stackbench.agent={store_path(agent, 'agent')}/bin/stackbench-agent", f"stackbench.nonce={nonce}")


def spec_from_system(qemu, toplevel, agent, store_image, parameters=(), **shape):
    """A VmSpec booting `toplevel` (a built NixOS system) directly, with a fresh uuid and nonce."""
    system = Path(toplevel)
    nonce = os.urandom(16).hex()
    return VmSpec(qemu=f"{store_path(qemu, 'qemu')}/bin/qemu-system-x86_64",
                  kernel=os.path.realpath(system / "kernel"), initrd=os.path.realpath(system / "initrd"),
                  cmdline=kernel_cmdline(toplevel, (system / "kernel-params").read_text(), agent, nonce,
                                         tuple(parameters)),
                  store_image=str(store_image), uuid=str(uuidlib.uuid4()), nonce=nonce, **shape)


def qemu_argv(spec, hugepages, serial_log):
    """QEMU's argv; it runs with the run directory as its working directory (agent socket)."""
    argv = [spec.qemu, "-name", f"stackbench-{spec.uuid}", "-uuid", spec.uuid,
            "-nodefaults", "-no-user-config", "-display", "none", "-no-reboot",
            "-machine", "q35,accel=kvm", "-cpu", "host,pmu=off",
            "-smp", f"{spec.cpus},sockets=1,cores={spec.cpus},threads=1",
            "-m", f"{spec.memory_gib}G", "-mem-path", str(hugepages), "-mem-prealloc",
            "-kernel", spec.kernel, "-initrd", spec.initrd, "-append", " ".join(spec.cmdline),
            "-chardev", f"file,id=serial,path={serial_log}", "-serial", "chardev:serial",
            "-drive", f"file={spec.store_image},format=raw,if=none,id=store,readonly=on",
            "-device", f"virtio-blk-pci,drive=store,serial={STORE_SERIAL},addr=05.0",
            "-device", "virtio-serial-pci,id=vser,addr=06.0",
            "-chardev", f"socket,id=agent,path={AGENT_SOCKET},server=on,wait=off",
            "-device", f"virtserialport,bus=vser.0,chardev=agent,name={AGENT_PORT}"]
    for bdf, slot in zip(spec.vfio, GUEST_SLOTS):
        argv += ["-device", f"vfio-pci,host={bdf},addr={slot},rombar=0"]
    return argv


def available_hugepages(sysfs=HUGEPAGES_1G):
    """Free 1 GiB pages not already promised to another mapping."""
    counts = {name: int((sysfs / name).read_text()) for name in ("free_hugepages", "resv_hugepages")}
    return counts["free_hugepages"] - counts["resv_hugepages"]


class Hugetlbfs:
    """A private 1 GiB hugetlbfs mount for one VM. Never changes the host's page pool."""

    def __init__(self, commands, path, tools, pages, sysfs=HUGEPAGES_1G, is_mount=os.path.ismount):
        self.cmd, self.path, self.tools, self.pages = commands, Path(path), tools, pages
        self.sysfs, self.is_mount = sysfs, is_mount
        self.created = False

    def mount(self):
        available = available_hugepages(self.sysfs)
        require(available >= self.pages, f"{self.pages} free 1 GiB hugepages required, {available} available")
        self.path.mkdir(mode=0o700)
        self.created = True
        self.cmd.run([self.tools["mount"], "-t", "hugetlbfs", "-o", f"pagesize=1G,size={self.pages}G,mode=0700",
                      "stackbench-hugetlbfs", str(self.path)], "hugetlbfs-mount")
        require(self.is_mount(self.path), "hugetlbfs is not mounted")

    def unmount(self):
        if not self.created:
            return
        if self.is_mount(self.path):
            self.cmd.run([self.tools["umount"], str(self.path)], "hugetlbfs-umount")
            require(not self.is_mount(self.path), "hugetlbfs is still mounted")
        self.path.rmdir()
        self.created = False


def connect(run_dir, deadline, alive):
    """Connect to QEMU's agent socket in run_dir; the /proc/self/fd path avoids the sun_path limit."""
    directory = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        while True:
            require(alive(), "QEMU exited before its agent socket appeared")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(f"/proc/self/fd/{directory}/{AGENT_SOCKET}")
                return sock
            except (FileNotFoundError, ConnectionRefusedError):
                sock.close()
            require(time.monotonic() < deadline, "QEMU did not create its agent socket")
            time.sleep(0.1)
    finally:
        os.close(directory)


def extract(archive, destination, limit_files=100000):
    """Extract regular files and directories only, never outside destination."""
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as tar:
        for count, member in enumerate(tar):
            path = Path(member.name)
            require(count < limit_files, "too many files in guest archive")
            require(not path.is_absolute() and ".." not in path.parts and (member.isfile() or member.isdir()),
                    f"unsafe guest archive member {member.name!r}")
            target = destination / path
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as source, target.open("xb") as sink:
                    while chunk := source.read(protocol.CHUNK):
                        sink.write(chunk)


class AgentClient:
    """Requests to the guest agent (tests/guest/agent/agent.py) over one stream socket."""

    def __init__(self, sock, alive, poll=0.5):
        self.sock, self.alive = sock, alive
        self.sock.settimeout(poll)
        self.deadline = time.monotonic()
        self.channel = protocol.Channel(self.recv, self.sock.sendall)
        self.counter = 0

    def recv(self, size):
        while True:
            require(time.monotonic() < self.deadline, "guest agent did not answer in time")
            require(self.alive(), "QEMU exited")
            try:
                return self.sock.recv(size)
            except socket.timeout:
                continue

    def request(self, op, wait, **fields):
        """Send one request and return its result; `wait` bounds the whole exchange."""
        self.counter += 1
        self.deadline = time.monotonic() + wait
        self.channel.send_json(dict(id=self.counter, op=op, **fields))
        reply = self.channel.receive_json()
        require(reply.get("id") == self.counter, f"agent reply {reply.get('id')!r} to request {self.counter}")
        require(reply.get("ok") is True, f"guest {op} failed: {reply.get('error')}")
        return reply["result"]

    def hello(self, timeout):
        return self.request("hello", timeout)

    def run(self, argv, timeout, env=None, cwd=None):
        fields = dict(argv=[str(a) for a in argv], timeout=timeout)
        fields.update({k: v for k, v in dict(env=env, cwd=cwd).items() if v is not None})
        return self.request("run", timeout + 30, **fields)

    def fetch(self, path, destination, timeout=120, limit=8 << 30):
        """Copy guest `path` (a file or directory) into the host directory `destination`."""
        result = self.request("fetch", timeout, path=str(path))
        archive = Path(destination).with_name(Path(destination).name + ".tar")
        with archive.open("xb") as sink:
            size = self.channel.receive_stream(sink, limit)
        require(size == result["size"], f"fetched {size} of {result['size']} bytes")
        try:
            extract(archive, Path(destination))
        finally:
            archive.unlink()
        return size

    def put(self, path, text, mode=0o600, timeout=30):
        """Write the new guest file `path` with `text`."""
        return self.request("put", timeout, path=str(path), data=text, mode=mode)

    def poweroff(self, timeout=30):
        return self.request("poweroff", timeout)

    def close(self):
        self.sock.close()


class Vm:
    def __init__(self, spec, run_dir, out_dir, commands, tools, remove_image=True, connect=connect,
                 hugepages=Hugetlbfs, kvm=Path("/dev/kvm")):
        self.spec, self.run_dir, self.out_dir = spec, Path(run_dir), Path(out_dir)
        self.cmd, self.tools, self.remove_image, self.connect = commands, tools, remove_image, connect
        self.hugepages = hugepages(commands, self.run_dir / "hugepages", tools, spec.memory_gib)
        self.kvm = kvm
        self.process = None
        self.agent = None
        self.hello = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def start(self, boot_timeout):
        require(self.kvm.exists(), f"{self.kvm} is missing")
        self.hugepages.mount()
        argv = qemu_argv(self.spec, self.hugepages.path, self.out_dir / "serial.log")
        save(self.out_dir / "qemu.json", argv)
        deadline = time.monotonic() + boot_timeout
        self.process, _ = self.cmd.start(argv, "qemu", cwd=self.run_dir)
        sock = self.connect(self.run_dir, deadline, self.alive)
        self.agent = AgentClient(sock, self.alive)
        hello = self.agent.hello(max(1.0, deadline - time.monotonic()))
        require(hello.get("nonce") == self.spec.nonce, "the agent that answered is not of this boot")
        require(str(hello.get("uuid", "")).lower() == self.spec.uuid, "guest product uuid differs from the VM's")
        self.hello = hello
        return hello

    def shutdown(self, timeout):
        """Power the guest off through the agent and wait for QEMU to exit."""
        self.agent.poweroff()
        return self.cmd.wait(self.process, timeout)

    def close(self):
        """Stop QEMU and release what start() acquired; every step runs even if one fails."""
        errors = []
        with defer_cancellation():
            if self.agent is not None:
                self.agent.close()
            try:
                self.cmd.cleanup()
            except Exception as error:
                errors.append(f"processes: {error}")
            if not errors:
                # Pages stay mapped until QEMU is gone: never unmount under a live VM.
                try:
                    self.hugepages.unmount()
                except Exception as error:
                    errors.append(f"hugetlbfs: {error}")
            if self.remove_image:
                try:
                    Path(self.spec.store_image).unlink(missing_ok=True)
                except OSError as error:
                    errors.append(f"store image: {error}")
        if errors:
            raise CleanupFailure("; ".join(errors))
