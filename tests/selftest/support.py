"""Fakes and paths shared by the framework's self-tests."""
import json
from pathlib import Path
import sys
import time
import uuid

TESTS = Path(__file__).resolve().parents[1]
AGENT = TESTS / "guest/agent"
# The guest agent imports `protocol` as a top-level module, as in its derivation.
for path in (TESTS.parent / "launch", TESTS, TESTS / "stacks", AGENT, TESTS / "harness"):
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


# ---------------------------------------------------------------------------
# The guest side of a case: a fake guest system around real owned processes
# ---------------------------------------------------------------------------

import case as guest_case  # noqa: E402
import observe as guest_observe  # noqa: E402
import process as guest_process  # noqa: E402

SERVER_MAC, CLIENT_MAC = "52:54:00:51:00:01", "52:54:00:51:00:02"
VF_DEVICE = "0x101e"


# The server VF's mlx5 IRQs in a guest_root: its async vector, then completion vectors 0 to 7.
SERVER_IRQS = dict(async_=40, completions=tuple(range(41, 49)))
# The client VF's: its async vector, then one completion vector per queue (case.CLIENT_QUEUES).
CLIENT_IRQS = dict(async_=60, completions=tuple(range(61, 68)))
# The guest's CPUs (stacks.roles places every role on 0 to 16).
GUEST_CPUS = range(17)
# The guest kernel's TCP buffer sysctls (stacks.native.kernel_buffers()), as Linux 6.12 boots them
# (tcp_init: tcp_rmem max min(6 MiB, free/128), tcp_wmem max min(4 MiB, ...); SK_RMEM_MAX), and the
# files under the guest root that hold them.
GUEST_KERNEL_BUFFERS = dict(tcp_rmem=[4096, 131072, 6291456], tcp_wmem=[4096, 16384, 4194304], rmem_max=212992,
                            wmem_max=212992)


def kernel_buffer_files(root, buffers=None):
    """Write the guest kernel's TCP buffer sysctls <buffers> (None: GUEST_KERNEL_BUFFERS) under <root>, tab
    separated as the kernel prints the triples."""
    import stacks.native
    for name, value in (buffers or GUEST_KERNEL_BUFFERS).items():
        path = Path(root) / stacks.native.KERNEL_BUFFERS[name]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\t".join(map(str, value)) + "\n" if isinstance(value, list) else f"{value}\n")


def mlx5_lines(pci, async_irq, completions):
    """The /proc/interrupts lines (two CPUs) of <pci>'s mlx5 async and completion IRQs."""
    lines = [f" {async_irq}:  1  0  PCI-MSIX-{pci}   0-edge      mlx5_async0@pci:{pci}"]
    return lines + [f" {irq}:  5  7  PCI-MSIX-{pci}  {k + 1}-edge      mlx5_comp{k}@pci:{pci}"
                    for k, irq in enumerate(completions)]


def mlx5_vf_stats(frames):
    """A few of an mlx5 VF's `ethtool -S` counters of each kind once it took `frames` frames each way: its own, its
    drops, a per-queue one and the port's (PPCNT), which a VF lists at 0."""
    return dict(rx_packets=frames, tx_packets=frames, tx_queue_dropped=0, rx_buff_alloc_err=0, rx_out_of_buffer=0,
                rx_if_down_packets=0, rx_steer_missed_packets=0, rx_vport_unicast_packets=frames, rx0_packets=frames,
                rx0_buff_alloc_err=0, rx_packets_phy=0, rx_crc_errors_phy=0, rx_discards_phy=0, rx_prio0_discards=0)


def mlx5_ring(most, rx):
    """`ethtool -g` (6.14) of an mlx5 VF whose RX ring is `rx` of at most `most`."""
    absent = "RX Mini:\t\tn/a\nRX Jumbo:\t\tn/a\n"
    return (f"Ring parameters for enp0s4:\nPre-set maximums:\nRX:\t\t\t{most}\n{absent}TX:\t\t\t8192\n"
            f"TX push buff len:\tn/a\nCurrent hardware settings:\nRX:\t\t\t{rx}\n{absent}TX:\t\t\t1024\n"
            "RX Buf Len:\t\tn/a\nCQE Size:\t\tn/a\nTX Push:\t\toff\nRX Push:\t\toff\nTX push buff len:\tn/a\n"
            "TCP data split:\t\toff\n")


def interrupts(pci, async_irq, completions, other=()):
    """A /proc/interrupts of two CPUs with <pci>'s mlx5 async and completion IRQs and <other> lines."""
    lines = ["           CPU0       CPU1", *mlx5_lines(pci, async_irq, completions)]
    return "\n".join([*lines, *other, "NMI:  0  0   Non-maskable interrupts"]) + "\n"


def guest_root(root, server="enp0s3", client="enp0s4", driver="mlx5_core", macs=(SERVER_MAC, CLIENT_MAC)):
    """A guest /sys with both VFs at their PCI addresses, both VFs' MSI-X IRQs in /proc, the
    GUEST_CPUS' /proc/stat and /proc/schedstat (idle, unchanging), its TCP
    buffer sysctls (GUEST_KERNEL_BUFFERS), and the other paths the case phase touches."""
    root = Path(root)
    drivers = root / "sys/bus/pci/drivers"
    (drivers / driver).mkdir(parents=True, exist_ok=True)
    for pci, interface, mac in (("0000:00:03.0", server, macs[0]), ("0000:00:04.0", client, macs[1])):
        device = root / "sys/bus/pci/devices" / pci
        (device / "net" / interface).mkdir(parents=True)
        (device / "driver").symlink_to(drivers / driver)
        (device / "vendor").write_text("0x15b3\n")
        (device / "device").write_text(VF_DEVICE + "\n")
        (device / "net" / interface / "address").write_text(mac + "\n")
        (device / "net" / interface / "mtu").write_text("1500\n")
        (root / "proc/sys/net/ipv6/conf" / interface).mkdir(parents=True)
    for directory in ("run/netns", "dev/infiniband", "dev/shm", "sys/module"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    server_pci, client_pci = "0000:00:03.0", "0000:00:04.0"
    for pci, irqs in ((server_pci, SERVER_IRQS), (client_pci, CLIENT_IRQS)):
        (root / "sys/bus/pci/devices" / pci / "msi_irqs").mkdir()
        for irq in (irqs["async_"], *irqs["completions"]):
            (root / "sys/bus/pci/devices" / pci / "msi_irqs" / str(irq)).write_text("msix\n")
            (root / f"proc/irq/{irq}").mkdir(parents=True)
            (root / f"proc/irq/{irq}/smp_affinity_list").write_text("0-16\n")
    # the client VF's completion IRQs are no server IRQs
    (root / "proc/interrupts").write_text(interrupts(server_pci, SERVER_IRQS["async_"], SERVER_IRQS["completions"],
                                                     mlx5_lines(client_pci, CLIENT_IRQS["async_"],
                                                                CLIENT_IRQS["completions"])))
    (root / "proc/stat").write_text("cpu  0 0 0 1700 0 0 0 0 0 0\n" + "".join(
        f"cpu{cpu} 0 0 0 100 0 0 0 0 0 0\n" for cpu in GUEST_CPUS))
    (root / "proc/schedstat").write_text("version 16\ntimestamp 4295000000\n" + "".join(
        f"cpu{cpu} 0 0 0 0 0 0 0 0 0\n" for cpu in GUEST_CPUS))
    kernel_buffer_files(root)
    for size in (2048, 1048576):
        pool = root / f"sys/kernel/mm/hugepages/hugepages-{size}kB"
        pool.mkdir(parents=True)
        (pool / "nr_hugepages").write_text("0\n")
    return root


# The ntcp revision of the fake run's sources (harness/plan.py sources()).
NTCP_REV = "b03d72ab1f159d9871af6edd0331a725f4f0db48"
NTCP_INPUT = "github:minhuw/ntcp"
# The shim an ntcp case runs (harness/matrix.py ntcp_mux()): its store path, the variant's backendLibs, and
# the fake run's stackbench commit.
NTCP_MUX = dict(path=store("ntcp-mux-0.0.1", "m"), commit="7e26e26c4a25c62ba0b01ffc79d3196b70bdb666", dirty=False)


def case_spec(stack="linux", owners=1, kind="serve", variant="v", ports=(7007,), config=None, budget=None,
              server="127.0.0.1", client="127.0.0.1", paths=None, requirements=()):
    """A guest case spec as the host writes it, on loopback addresses; an ntcp case's names NTCP_REV and the
    shim NTCP_MUX, its backendLibs unless <paths> names its passthru."""
    import stacks
    return dict(schema=guest_case.SCHEMA, benchmark="fake", out="/unused",
                network=dict(server=server, client=client, prefix=24),
                case=dict(name=f"{variant}-{owners}", variant=variant, stack=stack, owners=owners,
                          native_owners=stacks.native_owners(stack, owners), kind=kind, flamegraphs=False)
                | (dict(ntcp_rev=NTCP_REV, ntcp_input=NTCP_INPUT, ntcp_mux=dict(NTCP_MUX))
                   if stack == "ntcp" else {}),
                vfs=dict(server=dict(pci="0000:00:03.0", mac=SERVER_MAC, vendor="0x15b3", device=VF_DEVICE),
                         client=dict(pci="0000:00:04.0", mac=CLIENT_MAC, vendor="0x15b3", device=VF_DEVICE)),
                paths=dict(dict(variant=store("variant"), roots={},
                                passthru=dict(backendLibs=NTCP_MUX["path"]) if stack == "ntcp" else {},
                                framework={}), **(paths or {})),
                plugin=dict(module="/unused", config=config or {}, ports=list(ports)),
                requirements=stacks.requirements(requirements),
                budget=budget or dict(ready=10, client=30, stop=10, refuse=10),
                timeouts=dict(guest=120, cleanup=30))


def reason(record):
    """The message of a whole case that should have passed: what its record calls the problem, whole, then the
    record's end."""
    said = dict(error=record.get("error"), problems=record["problems"], cleanup=record["cleanup"]["errors"])
    return json.dumps(said, indent=1) + "\nThe record's end:\n" + json.dumps(record, indent=1)[-3000:]


class FakeGuest(guest_case.System):
    """The guest's configuration commands answered by a fake kernel; owned processes are real and local
    (namespaces and CPU pinning are left out), so their sockets and threads are sampled from the real
    /proc, the kernel's files (/proc/stat, /proc/schedstat, /proc/interrupts) from the guest `root`;
    the observer's ss (observe.SS) prints `ss` instead; `ethtool -S` lists mlx5_vf_stats() and what `ethtool`
    gives its read (0, 1, ...): {counter: value, None to list it not}; the client VF's RX ring is `ring` (its
    maximum, its default) until `ethtool -G` sets it."""

    def __init__(self, root, logs, fail=None, offloads_on=(), counters_step=1000, addresses=None, ss="", ethtool=None,
                 ring=(8192, 1024)):
        commands = guest_process.Commands(logs, time.monotonic() + 300)
        mounted = set()
        super().__init__(commands, root=root, caladan=None, is_mount=lambda p: Path(p) in mounted)
        self.proc = Path("/proc")
        self.mounted, self.fail, self.offloads_on = mounted, fail or {}, offloads_on
        self.counters_step, self.addresses = counters_step, addresses or {}
        self.calls, self.counter, self.ss = [], 0, ss
        self.ethtool, self.ethtool_reads = ethtool or (lambda read: {}), 0
        self.ring_max, self.ring = ring

    def call(self, argv, name="command", seconds=30, check=True):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        for word, error in self.fail.items():
            if word in " ".join(argv):
                raise guest_process.Failure(error)
        if argv[:3] == ["ip", "netns", "add"]:
            self.path("/run/netns").joinpath(argv[3]).touch()
        elif argv[:3] == ["ip", "netns", "del"]:
            self.path("/run/netns").joinpath(argv[3]).unlink()
        elif argv[:1] == ["mount"]:
            self.mounted.add(Path(argv[-1]))
        elif argv[:1] == ["umount"]:
            self.mounted.discard(Path(argv[-1]))
        elif argv[:2] == ["modprobe", "ib_uverbs"]:
            self.path("/dev/infiniband/uverbs0").touch()
        elif "ethtool" in argv and "-k" in argv:
            from stacks.platform import OFFLOAD_FEATURES
            return "".join(f"{feature}: {'on' if key in self.offloads_on else 'off'}\n"
                           for key, feature in OFFLOAD_FEATURES.items())
        elif "ethtool" in argv and "-g" in argv:
            return mlx5_ring(self.ring_max, self.ring)
        elif "ethtool" in argv and "-G" in argv:
            self.ring = int(argv[argv.index("rx") + 1])
        elif "ethtool" in argv and "-S" in argv:
            counters = dict(mlx5_vf_stats(self.counter), **self.ethtool(self.ethtool_reads))
            self.ethtool_reads += 1
            return "NIC statistics:\n" + "".join(f"     {name}: {value}\n" for name, value in counters.items()
                                                if value is not None)
        elif "-s" in argv and "link" in argv:
            self.counter += self.counters_step
            n = self.counter
            return json.dumps([dict(stats64=dict(rx=dict(bytes=n * 100, packets=n), tx=dict(bytes=n * 90, packets=n)))])
        elif "-j" in argv and "addr" in argv:
            return json.dumps([dict(addr_info=self.addresses.get(argv[-1], []))])
        elif "nstat" in argv:
            self.counter += self.counters_step
            n = self.counter
            return "".join(f"{name} {n} 0.0\n" for name in ("TcpInSegs", "TcpOutSegs", "TcpRetransSegs",
                                                             "TcpExtDelayedACKs", "TcpExtTCPOrigDataSent",
                                                             "TcpExtTCPAutoCorking", "TcpExtTCPTimeouts",
                                                             "TcpExtTCPLossProbes", "TcpExtTCPRcvQDrop",
                                                             "TcpExtTCPOFOQueue", "TcpExtTCPBacklogDrop",
                                                             "TcpExtListenDrops"))
        return ""

    def status(self, argv, name="command", seconds=30):
        self.calls.append([str(a) for a in argv])
        return 0

    def start(self, argv, name, env=None, cwd=None, stdout=None):
        argv, ss = [str(a) for a in argv], list(guest_observe.SS)
        if argv[-len(ss):] == ss:
            argv = [*argv[:-len(ss)], "printf", "%s", self.ss]
        return super().start(argv, name, env=env, cwd=cwd, stdout=stdout)

    @staticmethod
    def in_namespace(namespace, argv):
        return list(argv)

    @staticmethod
    def pinned(cpus, argv):
        return list(argv)

    def commands_named(self, word):
        return [argv for argv in self.calls if word in argv]


def perf_script(samples):
    """A canned 'perf script -F comm,pid,tid,time,event,ip,sym,dso' of `samples`:
    [(comm, pid, frames (leaf first), count)]; kernel frames (entry_, asm_, __x64_sys_,
    tcp_, do_, ep_) get the kernel's DSO."""
    lines, index = [], 0
    for comm, pid, frames, count in samples:
        for _ in range(count):
            index += 1
            lines.append(f"{comm} {pid}/{pid + index % 4} 1000.{index:06d}: cpu-clock: ")
            for depth, frame in enumerate(frames):
                kernel = frame.startswith(("entry_", "asm_", "__x64_sys_", "tcp_", "do_", "ep_"))
                dso = "[kernel.kallsyms]" if kernel else "/nix/store/x/bin/server"
                lines.append(f"\t    {0xffff0000 + depth:x} {frame} ({dso})")
            lines.append("")
    return "\n".join(lines) + "\n"


__all__ = ["AGENT", "CLIENT_IRQS", "Failure", "FakeCommands", "FakeGuest", "FakeProc", "SERVER_IRQS", "TESTS",
           "case_spec", "guest_root", "interrupts", "mlx5_lines", "mlx5_ring", "mlx5_vf_stats", "perf_script", "spec",
           "store"]


# ---------------------------------------------------------------------------
# ELF64 images and ar archives for the build-identity checks (harness/elf.py)
# ---------------------------------------------------------------------------

def elf_image(defined=(), exported=(), imported=(), needed=(), runpath=None, build_id=b"\x01" * 20, extra=b""):
    """A minimal ELF64 little-endian image: .symtab with `defined`, .dynsym with
    `exported` (defined) and `imported` (undefined), .dynamic with DT_NEEDED and
    DT_RUNPATH, a GNU build-ID note unless build_id is None, and `extra` bytes in
    a section of their own (strings a check greps)."""
    import struct

    def table(names_defined):
        strings, entries = b"\0", [bytes(24)]
        for name, is_defined in names_defined:
            entries.append(struct.pack("<IBBHQQ", len(strings), 0x12, 0, 1 if is_defined else 0, 0x1000, 0))
            strings += name.encode() + b"\0"
        return b"".join(entries), strings

    symtab, strtab = table([(s, True) for s in defined])
    dynsym, dynstr = table([(s, True) for s in exported] + [(s, False) for s in imported])
    dynamic = b""
    for name in needed:
        dynamic += struct.pack("<qQ", 1, len(dynstr))
        dynstr += name.encode() + b"\0"
    if runpath is not None:
        dynamic += struct.pack("<qQ", 29, len(dynstr))
        dynstr += runpath.encode() + b"\0"
    dynamic += struct.pack("<qQ", 0, 0)
    note = b"" if build_id is None else struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id
    blobs = [symtab, strtab, dynsym, dynstr, dynamic, note, extra]
    # (type, link, entsize) of each section after the null one
    kinds = [(2, 2, 24), (3, 0, 0), (11, 4, 24), (3, 0, 0), (6, 4, 16), (7, 0, 0), (1, 0, 0)]
    body, offsets = b"", []
    for blob in blobs:
        offsets.append(64 + len(body))
        body += blob + bytes(-len(blob) % 8)
    shoff = 64 + len(body)
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(blobs) + 1, 0)
    sections = [bytes(64)] + [struct.pack("<IIQQQQIIQQ", 0, kind, 0, 0, offset, len(blob), link, 0, 8, entsize)
                              for (kind, link, entsize), offset, blob in zip(kinds, offsets, blobs)]
    return header + body + b"".join(sections)


def ar_archive(symbols, members=(("a.o", b"\x7fELF"),)):
    """An ar archive whose index ('/' member) lists `symbols`, all in its first member."""
    import struct
    names = b"".join(s.encode() + b"\0" for s in symbols)
    index = struct.pack(">I", len(symbols)) + struct.pack(">I", 0) * len(symbols) + names

    def member(name, data):
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode()
        return header + data + (b"\n" if len(data) % 2 else b"")

    return b"!<arch>\n" + member("/", index) + b"".join(member(n + "/", d) for n, d in members)
