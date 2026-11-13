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

A spec with pmu set (a case with a profile point, harness/plan.py) gives the guest KVM's
virtual PMU (-cpu host,pmu=on) for perf's hardware counters; every other runs pmu=off.

VFs: spec.vfio lists host PCI addresses, attached in order at guest slots
00:03.0 and 00:04.0. Per-case roots: extra guest roots go into the closure image.

A measure spec (vcpu_cpus, emulator_cpu, numa_node set) gives QEMU named threads
and its RAM bound to the PF's NUMA node; QEMU starts on the emulator CPU, each
'CPU n/KVM' thread is pinned to vcpu_cpus[n] as soon as it exists, and after the
agent's hello the placement of every thread and of the RAM is verified
(<host dir>/measure-host.json). It changes the affinity of its own QEMU only.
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

from . import measure, protocol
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
# The fields of a measure spec; a spec without them is as before measure mode.
MEASURE_FIELDS = ("vcpu_cpus", "emulator_cpu", "numa_node")
# Fields a spec names only where set; one without them is as before them.
OPTIONAL_FIELDS = ("pmu",)
HUGEPAGE_KIB = 1048576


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
    vcpu_cpus: tuple = field(default=())
    emulator_cpu: int = -1
    numa_node: int = -1
    pmu: bool = False

    @property
    def measured(self):
        return bool(self.vcpu_cpus)

    def __post_init__(self):
        for name in ("qemu", "kernel", "initrd"):
            require(getattr(self, name).startswith("/nix/store/"), f"VM {name} is not in the store")
        require(isinstance(self.cmdline, tuple) and all(isinstance(a, str) and a and " " not in a for a in self.cmdline),
                "kernel command line must be a tuple of words")
        require(Path(self.store_image).is_absolute(), "store image path must be absolute")
        require(isinstance(self.uuid, str) and UUID.match(self.uuid), "VM uuid must be a canonical lower-case UUID")
        require(NONCE.match(self.nonce), "VM nonce must be 32 hex digits")
        require(type(self.pmu) is bool, "VM pmu must be a bool")
        require(type(self.cpus) is int and self.cpus > 0 and type(self.memory_gib) is int and self.memory_gib > 0,
                "VM cpus and memory must be positive integers")
        require(isinstance(self.vfio, tuple) and len(self.vfio) <= len(GUEST_SLOTS)
                and len(set(self.vfio)) == len(self.vfio) and all(isinstance(b, str) and BDF.match(b) for b in self.vfio),
                f"at most {len(GUEST_SLOTS)} distinct VF PCI addresses (dddd:bb:dd.f)")
        require(isinstance(self.vcpu_cpus, tuple) and all(type(c) is int and c >= 0 for c in self.vcpu_cpus),
                "VM vcpu_cpus must be a tuple of host CPU numbers")
        if self.vcpu_cpus or self.emulator_cpu != -1 or self.numa_node != -1:
            require(len(self.vcpu_cpus) == self.cpus and len(set(self.vcpu_cpus)) == self.cpus,
                    f"a measure VM pins its {self.cpus} vCPUs to as many distinct host CPUs, not {list(self.vcpu_cpus)}")
            require(type(self.emulator_cpu) is int and self.emulator_cpu >= 0
                    and self.emulator_cpu not in self.vcpu_cpus,
                    f"a measure VM's emulator CPU {self.emulator_cpu} must be a host CPU none of its vCPUs uses")
            require(type(self.numa_node) is int and self.numa_node >= 0,
                    f"a measure VM's NUMA node {self.numa_node} must be a node number")

    def to_json(self):
        value = asdict(self) | dict(cmdline=list(self.cmdline), vfio=list(self.vfio), vcpu_cpus=list(self.vcpu_cpus))
        if not self.pmu:
            del value["pmu"]
        return value if self.measured else {k: v for k, v in value.items() if k not in MEASURE_FIELDS}

    @classmethod
    def from_json(cls, value):
        fields = set(cls.__dataclass_fields__)
        require(isinstance(value, dict) and set(value) - set(OPTIONAL_FIELDS) in
                (fields - set(OPTIONAL_FIELDS), fields - set(OPTIONAL_FIELDS) - set(MEASURE_FIELDS)),
                "malformed VM spec")
        return cls(**value | dict(cmdline=tuple(value["cmdline"]), vfio=tuple(value["vfio"]),
                                  vcpu_cpus=tuple(value.get("vcpu_cpus", ()))))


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
    if spec.measured:
        # Named threads ('CPU n/KVM') to pin; the RAM bound to the PF's node.
        name, machine = f"stackbench-{spec.uuid},debug-threads=on", "q35,accel=kvm,memory-backend=ram"
        memory = ["-m", f"{spec.memory_gib}G", "-object",
                  f"memory-backend-file,id=ram,size={spec.memory_gib}G,mem-path={hugepages},prealloc=on,"
                  f"host-nodes={spec.numa_node},policy=bind"]
    else:
        name, machine = f"stackbench-{spec.uuid}", "q35,accel=kvm"
        memory = ["-m", f"{spec.memory_gib}G", "-mem-path", str(hugepages), "-mem-prealloc"]
    argv = [spec.qemu, "-name", name, "-uuid", spec.uuid,
            "-nodefaults", "-no-user-config", "-display", "none", "-no-reboot",
            "-machine", machine, "-cpu", f"host,pmu={'on' if spec.pmu else 'off'}",
            "-smp", f"{spec.cpus},sockets=1,cores={spec.cpus},threads=1",
            *memory,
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
        # min_size: the kernel reserves the pages at mount.
        self.cmd.run([self.tools["mount"], "-t", "hugetlbfs", "-o",
                      f"pagesize=1G,size={self.pages}G,min_size={self.pages}G,mode=0700",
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


def numa_check(text, directory, node, memory_gib):
    """/proc/<qemu>/numa_maps: the mappings of the RAM file under `directory` (the private
    hugetlbfs) are of 1 GiB pages, all on `node`, `memory_gib` of them."""
    # numa_maps prints a file path with '\n', '\t', ' ' and '=' as octal escapes ("\040").
    escaped = "".join(f"\\{ord(c):03o}" if c in "\n\t =" else c for c in str(directory))
    prefix = f"file={escaped}/"
    mappings, pages, problems = [], {}, []
    for line in text.splitlines():
        fields = line.split()
        if not any(f.startswith(prefix) for f in fields):
            continue
        size = next((f.split("=", 1)[1] for f in fields if f.startswith("kernelpagesize_kB=")), None)
        nodes = {int(f[1:].split("=")[0]): int(f.split("=")[1]) for f in fields if re.fullmatch(r"N\d+=\d+", f)}
        mappings.append(dict(address=fields[0], policy=fields[1], kernelpagesize_kB=size,
                             nodes={str(n): c for n, c in sorted(nodes.items())}))
        if size != str(HUGEPAGE_KIB):
            problems.append(f"guest RAM mapping {fields[0]} has {size} KiB pages, not {HUGEPAGE_KIB}")
        for number, count in nodes.items():
            pages[number] = pages.get(number, 0) + count
    remote = {str(n): c for n, c in sorted(pages.items()) if n != node}
    if not mappings:
        problems.append(f"numa_maps shows no guest RAM mapping under {directory}")
    if remote:
        problems.append(f"guest RAM pages on NUMA nodes other than {node}: {remote}")
    if pages.get(node, 0) != memory_gib:
        problems.append(f"{pages.get(node, 0)} 1 GiB pages of guest RAM on NUMA node {node}, not {memory_gib}")
    return dict(passed=not problems, node=node, pages={str(n): c for n, c in sorted(pages.items())},
                mappings=mappings, problems=problems)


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

    def clock(self, timeout=5, realtime=time.time, monotonic=time.monotonic):
        before_mono = monotonic()
        before = realtime()
        guest = self.request("clock", timeout)
        after = realtime()
        after_mono = monotonic()
        return dict(host_before=before, host_after=after, host_monotonic_before=before_mono,
                    host_monotonic_after=after_mono, guest=guest)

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
                 hugepages=Hugetlbfs, kvm=Path("/dev/kvm"), host_dir=None, proc=Path("/proc"),
                 setaffinity=os.sched_setaffinity, sleep=time.sleep):
        self.spec, self.run_dir, self.out_dir = spec, Path(run_dir), Path(out_dir)
        self.cmd, self.tools, self.remove_image, self.connect = commands, tools, remove_image, connect
        self.hugepages = hugepages(commands, self.run_dir / "hugepages", tools, spec.memory_gib)
        self.kvm = kvm
        self.host_dir = Path(host_dir) if host_dir is not None else self.out_dir
        self.proc, self.setaffinity, self.sleep = Path(proc), setaffinity, sleep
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
        if self.spec.measured:
            # taskset execs QEMU: the PID stays QEMU's, and every thread starts on the emulator CPU.
            argv = [self.tools["taskset"], "-c", str(self.spec.emulator_cpu), *argv]
        save(self.out_dir / "qemu.json", argv)
        deadline = time.monotonic() + boot_timeout
        self.process, _ = self.cmd.start(argv, "qemu", cwd=self.run_dir)
        if self.spec.measured:
            self.pin_vcpus(deadline)
        sock = self.connect(self.run_dir, deadline, self.alive)
        self.agent = AgentClient(sock, self.alive)
        hello = self.agent.hello(max(1.0, deadline - time.monotonic()))
        require(hello.get("nonce") == self.spec.nonce, "the agent that answered is not of this boot")
        require(str(hello.get("uuid", "")).lower() == self.spec.uuid, "guest product uuid differs from the VM's")
        self.hello = hello
        if self.spec.measured:
            record = self.verify_placement(self.pin_threads())
            save(self.host_dir / "measure-host.json", record)
            require(record["passed"], "measure placement verification failed: " + "; ".join(record["problems"]))
        return hello

    # -- measure mode: this VM's own QEMU threads only ------------------------

    def vcpu_threads(self):
        """{vCPU index: tid} of QEMU's 'CPU n/KVM' threads."""
        found = {}
        for tid, comm in measure.threads(self.proc, self.process.pid).items():
            match = measure.VCPU_THREAD.match(comm)
            if match:
                found[int(match.group(1))] = tid
        return found

    def pin_vcpus(self, deadline):
        """Pin each vCPU thread to its CPU as soon as all of them exist, so that the guest boots pinned."""
        while True:
            found = self.vcpu_threads()
            if set(found) == set(range(self.spec.cpus)):
                break
            require(self.alive(), "QEMU exited before its vCPU threads appeared")
            require(time.monotonic() < deadline, f"QEMU has {len(found)} of its {self.spec.cpus} vCPU threads "
                    "('CPU n/KVM') at the boot deadline")
            self.sleep(0.01)
        for index, tid in sorted(found.items()):
            self.setaffinity(tid, {self.spec.vcpu_cpus[index]})

    def pin_threads(self):
        """Every QEMU thread on its CPU: 'CPU n/KVM' on vcpu_cpus[n], every other one on the emulator CPU."""
        pinned = {}
        for tid, comm in sorted(measure.threads(self.proc, self.process.pid).items()):
            cpu = measure.placement(comm, self.spec.vcpu_cpus, self.spec.emulator_cpu)
            try:
                self.setaffinity(tid, {cpu})
            except ProcessLookupError:
                continue
            pinned[tid] = dict(comm=comm, cpu=cpu)
        return pinned

    def verify_placement(self, pinned):
        """Each thread's allowed CPUs and the RAM's NUMA placement; the record of measure-host.json."""
        pid = self.process.pid
        problems, threads = [], []
        for tid, comm in sorted(measure.threads(self.proc, pid).items()):
            expected = measure.placement(comm, self.spec.vcpu_cpus, self.spec.emulator_cpu)
            try:
                allowed = sorted(measure.allowed_cpus(self.proc, pid, tid))
            except (FileNotFoundError, ProcessLookupError):
                continue
            threads.append(dict(tid=tid, comm=comm, cpu=expected, allowed=allowed))
            if allowed != [expected]:
                problems.append(f"QEMU thread {tid} '{comm}' may run on CPUs {measure.cpu_list(allowed)}, "
                                f"not only on {expected}")
        missing = sorted(set(range(self.spec.cpus)) - set(self.vcpu_threads()))
        if missing:
            problems.append(f"QEMU has no vCPU threads {measure.cpu_list(missing)}")
        numa = numa_check((self.proc / str(pid) / "numa_maps").read_text(),
                          os.path.realpath(self.hugepages.path), self.spec.numa_node, self.spec.memory_gib)
        problems += numa["problems"]
        return dict(passed=not problems, node=self.spec.numa_node,
                    map=dict(vcpus=list(self.spec.vcpu_cpus), emulator=self.spec.emulator_cpu),
                    pinned={str(tid): value for tid, value in pinned.items()}, threads=threads, numa=numa,
                    problems=problems)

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
