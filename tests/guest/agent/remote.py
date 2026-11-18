"""Bare-metal sites (tests/harness/bare.py, `run.py --site`): the client node's side of a case, the
server node's wrapper of each client command, and the harness's file transfers to either node.

`stackbench-guest remote <op>` runs as root (sudo) on a site's node, every tool from the site's
Nix tools on PATH:
  run        one client command (client_run() starts it from the server node): the files it
             names under the case's root arrive first (a length-prefixed tar on standard input),
             the command runs in a session of its own, killed when standard input ends (the
             server node's ssh went away), and the files it changed under the root are spooled
             for `collect`; exits with the command's status (128 + N for signal N)
  collect    the spooled changes of one `run` as a tar on standard output (then removed)
  snapshot   the node's /proc/stat, /proc/schedstat, /proc/interrupts with the affinity of each
             IRQ of the port (its MSI vectors), the port's counters, nstat's TCP counters and every
             thread's run time, as JSON
  port       the configured experiment port's identity: its PCI address must hold the configured
             interface, bound to the site's NIC driver, at the configured speed, on the configured
             NUMA node (nothing is enumerated)
  topology   the CPUs a case uses (topology()): refused unless each of its own CPUs has a physical
             core of its own on the port's NUMA node, CPU 0's core not among them
  setup      the client port's queues, offloads, IRQ pins and XPS, each TX queue on its pair's
             IRQ CPU (after checking that the node's control route leaves through its control
             port, not the experiment port), as JSON with what it was before and the queue map;
             `restore` sets that back
  queues     the port's queue map (queue_map(): per queue pair its IRQ CPUs and XPS)
  stats      the port's counters; `affinity` IRQs' affinities; `facts` the node's host facts
  hold       prints "held" and waits until standard input ends (the node's measure lock is
             held by whoever runs it through ~/bin/measure)
  put, get   a file from standard input / a directory as a tar on standard output, under ROOT
  purge      removes a case root under ROOT
Every path these touch lies under ROOT_PREFIX, and every port write names the configured
interface alone (check_port()). No op binds a device to another driver: only the server node's
case phase does (bare_node.bind_vfio()), never the client node.

Standard library and `stacks` only: installed by the agent derivation beside case.py.
"""
import argparse
import io
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tarfile
import threading
import time
import uuid

import stacks
from stacks import platform as stack_platform

ROOT_PREFIX = "/tmp/stackbench-"
SPOOL = Path("/run/stackbench-remote")
HEADER = 16
NSTAT = ("nstat", "-a", "-s", "-z")
COMMAND_SECONDS = 30
# A TX queue's XPS files in sysfs (queues/tx-N): the CPUs whose senders take it and, where the kernel has it, the RX
# queues whose sockets do.
XPS_FILES = ("xps_cpus", "xps_rxqs")
# /proc/cpuinfo flags a case records of the node's TSC (host_facts()).
TSC_FLAGS = ("constant_tsc", "nonstop_tsc", "tsc_known_freq", "rdtscp")


class RemoteError(RuntimeError):
    pass


def require(value, message):
    if not value:
        raise RemoteError(message)


def check_root(root):
    """A case root: absolute, normalized, under ROOT_PREFIX."""
    text = str(root)
    require(text.startswith(ROOT_PREFIX) and os.path.normpath(text) == text and ".." not in Path(text).parts,
            f"{text!r} is not a case root under {ROOT_PREFIX}")
    return Path(text)


def check_port(interface, configured):
    """Refuses a write to any interface but the site's configured experiment port."""
    require(interface == configured, f"refusing to touch interface {interface!r}: only the configured experiment "
            f"port {configured!r} may be changed")
    return interface


def under(path, root):
    path = Path(os.path.normpath(path))
    return path == root or root in path.parents


# -- tar of files under a root ----------------------------------------------------

def pack(paths, root):
    """A tar (bytes) of the regular files `paths` (absolute, under `root`)."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for path in paths:
            path = Path(path)
            require(under(path, root) and path.is_file() and not path.is_symlink(),
                    f"{path} is not a regular file under {root}")
            tar.add(str(path), arcname=str(path).lstrip("/"), recursive=False)
    return data.getvalue()


def unpack(data, root):
    """Extracts tar `data` (paths relative to /) in place: regular files and directories under `root`
    only; anything else is refused. Returns the files written."""
    written = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r") as tar:
        for member in tar.getmembers():
            target = Path(os.path.normpath(Path("/") / member.name))
            require(member.isfile() or member.isdir(), f"tar member {member.name} is neither file nor directory")
            require(under(target, root), f"tar member {member.name} lies outside {root}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as source:
                target.write_bytes(source.read())
            written.append(str(target))
    return written


def listing(root):
    """{path: (size, mtime_ns)} of the regular files under `root`."""
    found = {}
    for directory, _, names in os.walk(root):
        for name in names:
            path = Path(directory) / name
            if path.is_file() and not path.is_symlink():
                stat = path.stat()
                found[str(path)] = (stat.st_size, stat.st_mtime_ns)
    return found


# -- the server node: one client command ------------------------------------------

def remote_argv(ssh, helper, op, *args):
    """The ssh argv of helper op `op` on the client node: ssh's own words, then one remote command
    line, every word quoted (ssh hands the remote shell one string)."""
    return [*ssh, " ".join(shlex.quote(word) for word in [*helper, op, *map(str, args)])]


def client_run(ssh, helper, root, argv):
    """Runs `argv` on the client node (helper `run`): the existing files under `root` that it names go
    first, the files it changed under `root` come back. Returns its exit status."""
    root = check_root(root)
    named = [word for word in argv if word.startswith("/") and under(word, root)]
    files = [word for word in named if Path(word).is_file()]
    # a directory it names exists on the client node too
    directories = [word for word in named if Path(word).is_dir()]
    data = pack(files, root)
    token = uuid.uuid4().hex
    proc = subprocess.Popen(remote_argv(ssh, helper, "run", "--token", token, "--root", root,
                                        *[f"--mkdir={d}" for d in directories], "--", *argv),
                            stdin=subprocess.PIPE)
    stopping = []

    def stop(signum, _frame):
        stopping.append(signum)
        # The client node kills the command once its standard input ends.
        try:
            proc.stdin.close()
        except OSError:
            pass
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, stop)
    try:
        proc.stdin.write(f"{len(data):0{HEADER}d}".encode() + data)
        proc.stdin.flush()
    except (BrokenPipeError, ValueError):
        pass
    code = proc.wait()
    if stopping:
        return 128 + stopping[0]
    collected = subprocess.run(remote_argv(ssh, helper, "collect", "--token", token), stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=COMMAND_SECONDS)
    if collected.returncode != 0:
        sys.stderr.write(f"remote: collecting the files of {argv[0]} failed ({collected.returncode}): "
                         f"{collected.stderr.decode(errors='replace')[-2000:]}\n")
        return code if code != 0 else 1
    unpack(collected.stdout, root)
    return code


# -- the client node --------------------------------------------------------------

def read_exactly(fd, size):
    data = b""
    while len(data) < size:
        chunk = os.read(fd, size - len(data))
        require(chunk, "standard input ended early")
        data += chunk
    return data


def run(args):
    root = check_root(args.root)
    # unbuffered: the watcher below reads it in a daemon thread until it ends
    stdin = sys.stdin.fileno()
    size = int(read_exactly(stdin, HEADER))
    root.mkdir(parents=True, exist_ok=True)
    unpack(read_exactly(stdin, size), root)
    for directory in args.mkdir:
        require(under(directory, root), f"{directory} lies outside {root}")
        Path(directory).mkdir(parents=True, exist_ok=True)
    before = listing(root)
    require(args.argv[:1] == ["--"] and len(args.argv) > 1, "run needs -- and a command")
    child = subprocess.Popen(args.argv[1:], stdin=subprocess.DEVNULL, start_new_session=True)

    def watch():
        # The server node's ssh went away: nothing it started outlives it.
        while os.read(stdin, 65536):
            pass
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
    threading.Thread(target=watch, daemon=True).start()
    code = child.wait()
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    changed = [path for path, stat in listing(root).items() if before.get(path) != stat]
    SPOOL.mkdir(mode=0o700, exist_ok=True)
    (SPOOL / f"{args.token}.tar").write_bytes(pack(changed, root))
    return 128 - code if code < 0 else code


def collect(args):
    require(args.token.isalnum(), f"token {args.token!r}")
    path = SPOOL / f"{args.token}.tar"
    sys.stdout.buffer.write(path.read_bytes())
    sys.stdout.buffer.flush()
    path.unlink()
    return 0


def call(argv, seconds=COMMAND_SECONDS):
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=seconds)
    require(proc.returncode == 0, f"{' '.join(argv)} failed ({proc.returncode}): {proc.stderr.strip()[-2000:]}")
    return proc.stdout


class Node:
    """What stacks.platform needs of a system: call(argv, name) and path(text)."""

    def __init__(self, root=Path("/"), runner=call):
        self.root, self.runner = Path(root), runner

    def call(self, argv, name="command", seconds=COMMAND_SECONDS, check=True):
        return self.runner(list(argv), seconds)

    def path(self, text):
        return self.root / str(text).lstrip("/")


def same_device(pci, other):
    """Whether PCI addresses `pci` and `other` are functions of one device (domain, bus, device alike)."""
    return pci.rpartition(".")[0] == other.rpartition(".")[0]


def port_identity(node, pci, interface, driver, mac=None, numa_node=None):
    """The configured port: its PCI address holds `interface`, bound to `driver` (the site's NIC's), with the
    MAC address `mac` and on NUMA node `numa_node` where given. Nothing is enumerated."""
    device = node.path(f"/sys/bus/pci/devices/{pci}")
    require((device / "net" / interface).is_dir(), f"PCI device {pci} has no interface {interface}")
    bound = Path(os.readlink(device / "driver")).name
    require(bound == driver, f"{pci} is bound to {bound}, not {driver}")
    vendor, product = ((device / key).read_text().strip() for key in ("vendor", "device"))
    address = (device / "net" / interface / "address").read_text().strip()
    require(mac is None or address == mac, f"{interface} ({pci}) has the MAC address {address}, not {mac}")
    node_of = int((device / "numa_node").read_text())
    require(numa_node is None or node_of == numa_node, f"{pci} is on NUMA node {node_of}, not {numa_node}")
    return dict(pci=pci, interface=interface, driver=bound, vendor=vendor, device=product, mac=address,
                numa_node=node_of)


def firmware(node, interface):
    """The port's firmware version, the first word of ethtool -i's firmware-version (i40e: the NVM version)."""
    text = node.call(["ethtool", "-i", interface], "ethtool-driver")
    found = [line.split(":", 1)[1].split() for line in text.splitlines() if line.startswith("firmware-version:")]
    require(len(found) == 1 and found[0], f"{interface}: ethtool -i shows no firmware-version")
    return found[0][0]


def check_firmware(node, interface, expected):
    """Refuses a port whose firmware (firmware()) is not the site's `expected`."""
    found = firmware(node, interface)
    require(found == expected, f"{interface}: firmware {found}, not the site's {expected}")
    return found


def link_speed(node, interface):
    """The port's link speed in Mb/s, as `ethtool <interface>` prints it (Speed: 25000Mb/s); a port whose
    speed ethtool does not know (no link) is refused."""
    text = node.call(["ethtool", interface], "ethtool-speed")
    found = [line.split(":", 1)[1].strip() for line in text.splitlines() if line.strip().startswith("Speed:")]
    require(len(found) == 1 and found[0].endswith("Mb/s") and found[0][:-4].isdecimal(),
            f"{interface}: ethtool shows the speed {found}, not one in Mb/s")
    return int(found[0][:-4])


def check_speed(node, interface, speed_mbps):
    """Refuses a port whose link speed (link_speed()) is not the site's `speed_mbps`."""
    found = link_speed(node, interface)
    require(found == speed_mbps, f"{interface}: the link runs at {found} Mb/s, not the site's {speed_mbps} Mb/s")
    return found


def cpu_topology(node, cpu):
    """CPU `cpu`'s core and package, its SMT siblings (thread_siblings_list) and its NUMA node."""
    base = node.path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
    require(base.is_dir(), f"CPU {cpu} has no topology (no such CPU?)")
    nodes = [int(path.name[4:]) for path in node.path(f"/sys/devices/system/cpu/cpu{cpu}").glob("node[0-9]*")]
    require(len(nodes) == 1, f"CPU {cpu} is on the NUMA nodes {nodes}, not one")
    return dict(cpu=cpu, core=int((base / "core_id").read_text()), package=int((base / "physical_package_id").read_text()),
                siblings=sorted(stack_platform.cpu_set((base / "thread_siblings_list").read_text().strip())),
                numa_node=nodes[0])


def topology(node, numa_node, cores, others):
    """The CPUs of a case on a node: each CPU of `cores` (role: CPUs, the owners or the load) must have a physical
    core of its own on NUMA node `numa_node` (the port's), its SMT siblings in no role, not CPU 0's core; each
    CPU of `others` (role: CPUs, e.g. the observer) must share no core with a CPU of `cores`. Returns each CPU's
    cpu_topology() by role."""
    found = {role: [cpu_topology(node, cpu) for cpu in cpus] for role, cpus in {**cores, **others}.items()}
    zero = set(cpu_topology(node, 0)["siblings"])
    used = [row for role in cores for row in found[role]]
    every = {row["cpu"] for rows in found.values() for row in rows}
    for row in used:
        require(row["numa_node"] == numa_node, f"CPU {row['cpu']} is on NUMA node {row['numa_node']}, "
                f"not the port's {numa_node}")
        require(row["cpu"] not in zero, f"CPU {row['cpu']} is on CPU 0's core")
        twins = set(row["siblings"]) - {row["cpu"]}
        require(not twins & every, f"CPU {row['cpu']} shares its core with CPUs {sorted(twins & every)} of the case")
    cpus = [row["cpu"] for row in used]
    require(len(set(cpus)) == len(cpus), f"CPUs {cpus} are not one per role")
    shared = sorted(set(cpus) & {cpu for listed in others.values() for cpu in listed})
    require(not shared, f"CPUs {shared} are in a role of a core of its own and in another")
    return found


def route_device(node, address):
    """The device the node routes `address` through (ip route get), and that device's PCI address
    (None for a device without one)."""
    routes = json.loads(node.call(["ip", "-j", "route", "get", address], "ip-route"))
    require(len(routes) == 1 and routes[0].get("dev"), f"ip route get {address}: {routes}")
    dev = routes[0]["dev"]
    link = node.path(f"/sys/class/net/{dev}/device")
    pci = Path(os.readlink(link)).name if link.is_symlink() else None
    return dict(address=address, dev=dev, pci=pci)


def control_route(node, address, interface, pci, what, control=None):
    """Refuses a control connection (`what`, from `address`) the node routes through the experiment
    port, by interface or by PCI address (any function of its device): a DPDK process on that port, or
    its bind to vfio-pci, would cut it. With `control` (the site's control port of the node: interface,
    pci) the route must leave through that port."""
    route = route_device(node, address)
    require(route["dev"] != interface and (route["pci"] is None or not same_device(route["pci"], pci)),
            f"{what}: the route to {address} leaves through {route['dev']} ({route['pci']}), the experiment port "
            f"{interface} ({pci})")
    if control is not None:
        require((route["dev"], route["pci"]) == (control["interface"], control["pci"]),
                f"{what}: the route to {address} leaves through {route['dev']} ({route['pci']}), not the control "
                f"port {control['interface']} ({control['pci']})")
    return dict(route, what=what, passed=True)


def channels(node, interface):
    """ethtool -l's current combined channel count."""
    text = node.call(["ethtool", "-l", interface], "ethtool-channels")
    current = text.split("Current hardware settings:")[-1]
    for line in current.splitlines():
        name, _, value = line.partition(":")
        if name.strip() == "Combined":
            return int(value)
    raise RemoteError(f"{interface}: ethtool -l shows no current combined channels")


def port_irqs(node, pci):
    """{IRQ: smp_affinity_list} of every IRQ of the device at `pci`: its MSI vectors (msi_irqs) that have
    an affinity, whatever its driver names them."""
    irqs = {}
    for irq in sorted(stack_platform.msi_vectors(node, pci)):
        path = node.path(f"/proc/irq/{irq}/smp_affinity_list")
        if path.exists():
            irqs[str(irq)] = path.read_text().strip()
    return irqs


def mask_bits(text):
    """The bits of a kernel bitmap as sysfs prints it (hex, in comma-separated 32-bit words: '00000000,00000006')."""
    digits = text.strip().replace(",", "")
    require(digits and all(c in "0123456789abcdefABCDEF" for c in digits), f"unreadable bitmap {text!r}")
    value = int(digits, 16)
    return sorted(bit for bit in range(value.bit_length()) if value >> bit & 1)


def mask_text(bits):
    """A kernel bitmap of `bits` as sysfs takes it (mask_bits()' format)."""
    digits = format(sum(1 << bit for bit in set(bits)), "x")
    digits = digits.zfill(-(-len(digits) // 8) * 8)
    return ",".join(digits[start:start + 8] for start in range(0, len(digits), 8))


def port_queues(node, interface, kind):
    """The port's `kind` ("rx", "tx") queue numbers, from sysfs queues/<kind>-N: 0 to n-1, else refused."""
    base = node.path(f"/sys/class/net/{interface}/queues")
    require(base.is_dir(), f"{interface} has no sysfs queues")
    found = sorted(int(entry.name[len(kind) + 1:]) for entry in base.iterdir() if entry.name.startswith(f"{kind}-"))
    require(found and found == list(range(len(found))), f"{interface}: {kind} queues {found} are not 0 to n-1")
    return found


def xps_state(node, interface):
    """Each TX queue's XPS as sysfs prints it: {queue: {xps_cpus: bitmap, xps_rxqs: bitmap}}, xps_rxqs only where
    the kernel has it; a TX queue without xps_cpus (a kernel without XPS) is refused."""
    found = {}
    for queue in port_queues(node, interface, "tx"):
        base = node.path(f"/sys/class/net/{interface}/queues/tx-{queue}")
        require((base / "xps_cpus").exists(), f"{interface}: tx-{queue} has no xps_cpus")
        found[str(queue)] = {name: (base / name).read_text().strip() for name in XPS_FILES if (base / name).exists()}
    return found


def write_mask(path, text):
    """Writes bitmap `text` to sysfs `path` and reads it back: refused unless it holds the same bits."""
    path.write_text(f"{text}\n")
    now = path.read_text().strip()
    require(mask_bits(now) == mask_bits(text), f"{path} is {now!r} after writing {text!r}")


def set_xps(node, interface, configured, cpus):
    """TX queue q's XPS: CPU cpus[q] alone (xps_cpus) and RX queue q alone (xps_rxqs, where the kernel has it), so a
    sender on the CPU of queue q's IRQ, or a socket last fed by rx-q, transmits on tx-q, and a NIC that steers a
    flow's RX after its TX (i40e's Flow Director ATR) brings the flow's RX back to that queue and CPU. Refused
    unless the port has as many TX and RX queues as `cpus`; each write is read back. Returns xps_state()."""
    check_port(interface, configured)
    queues = port_queues(node, interface, "tx")
    require(len(queues) == len(cpus) and port_queues(node, interface, "rx") == queues,
            f"{interface}: tx queues {queues}, rx queues {port_queues(node, interface, 'rx')} for the CPUs {list(cpus)}")
    for queue, cpu in zip(queues, cpus):
        base = node.path(f"/sys/class/net/{interface}/queues/tx-{queue}")
        write_mask(base / "xps_cpus", mask_text([cpu]))
        if (base / "xps_rxqs").exists():
            write_mask(base / "xps_rxqs", mask_text([queue]))
    return xps_state(node, interface)


def restore_xps(node, interface, configured, before):
    """Sets each TX queue's XPS back as xps_state() found it (after the channels: a driver may set its own XPS
    when they change), each written and read back. Returns the errors (each queue is tried)."""
    check_port(interface, configured)
    errors, now = [], {str(queue) for queue in port_queues(node, interface, "tx")}
    gone = sorted(int(queue) for queue in set(before) - now)
    if gone:
        errors.append(f"{len(gone)} tx queues are gone (tx-{gone[0]} to tx-{gone[-1]}; {len(now)} of {len(before)} "
                      "left): their XPS is not set back")
    for queue, files in before.items():
        if queue not in now:
            continue
        for name, text in files.items():
            try:
                write_mask(node.path(f"/sys/class/net/{interface}/queues/tx-{int(queue)}/{name}"), text)
            except Exception as error:
                errors.append(f"tx-{queue} {name}: {error}")
    return errors


def queue_map(node, pci, interface, driver):
    """The port's queue pairs as the node has them: per pair q (rx-q and tx-q, its driver's completion IRQ of
    channel q, stacks.platform.completion_irqs) the IRQ, the CPUs it is pinned to (smp_affinity_list) and those it
    fires on (effective_affinity_list, where the kernel has it), and tx-q's XPS CPUs and RX queues (None without
    xps_rxqs)."""
    irqs = stack_platform.completion_irqs(node, pci, driver, interface)
    xps = xps_state(node, interface)
    rx = port_queues(node, interface, "rx")
    rows = []
    for queue in sorted(int(q) for q in xps):
        irq, pinned, effective = irqs.get(queue), None, None
        if irq is not None:
            base = node.path(f"/proc/irq/{irq}")
            pinned = sorted(stack_platform.cpu_set((base / "smp_affinity_list").read_text().strip()))
            text = (base / "effective_affinity_list").read_text().strip() \
                if (base / "effective_affinity_list").exists() else ""
            effective = sorted(stack_platform.cpu_set(text)) if text else None
        rows.append(dict(queue=queue, rx_queue=f"rx-{queue}" if queue in rx else None, tx_queue=f"tx-{queue}",
                         irq=irq, irq_cpus=pinned, effective_cpus=effective,
                         xps_cpus=mask_bits(xps[str(queue)]["xps_cpus"]),
                         xps_rxqs=mask_bits(xps[str(queue)]["xps_rxqs"]) if "xps_rxqs" in xps[str(queue)] else None))
    return rows


def alignment_problems(rows, cpus):
    """What keeps queue_map()'s `rows` from being aligned on `cpus`: one queue pair per CPU, pair q's IRQ pinned
    to cpus[q] alone, tx-q's XPS on that CPU alone and, where the kernel has xps_rxqs, on rx-q alone."""
    problems = []
    if [row["queue"] for row in rows] != list(range(len(cpus))):
        problems.append(f"queues {[row['queue'] for row in rows]} for the CPUs {list(cpus)}, not one each")
    for row, cpu in zip(rows, cpus):
        name = f"queue {row['queue']}"
        if row["rx_queue"] is None or row["irq"] is None:
            problems.append(f"{name}: rx queue {row['rx_queue']}, IRQ {row['irq']}: not a pair")
            continue
        if row["irq_cpus"] != [cpu]:
            problems.append(f"{name}: IRQ {row['irq']} pinned to CPUs {row['irq_cpus']}, not CPU {cpu}")
        if row["xps_cpus"] != [cpu]:
            problems.append(f"{name}: {row['tx_queue']} XPS on CPUs {row['xps_cpus']}, not on CPU {cpu}, where "
                            f"its RX IRQ {row['irq']} is pinned")
        if row["xps_rxqs"] is not None and row["xps_rxqs"] != [row["queue"]]:
            problems.append(f"{name}: {row['tx_queue']} XPS on RX queues {row['xps_rxqs']}, not {row['rx_queue']}")
    return problems


def check_alignment(rows, cpus, what):
    """Refuses `what` (a port's queue_map() rows) unless they are aligned on `cpus` (alignment_problems())."""
    problems = alignment_problems(rows, cpus)
    require(not problems, f"{what}'s queues are not aligned on the CPUs {list(cpus)}: {'; '.join(problems)}")
    return rows


def setup_port(node, interface, configured, pci, queues, cpus, offloads, driver="mlx5_core"):
    """The client port: `queues` combined channels, `offloads` off, completion IRQs pinned one per CPU
    of `cpus` (round robin, stacks.platform.pin_queue_irqs, as `driver` names them), its other IRQ
    to all of them and each TX queue's XPS on its pair's IRQ CPU (set_xps()), checked as read back
    (check_alignment()). Returns what it was before (restore_port()), the pins and the queue map; a
    setup that fails sets the port back before it raises."""
    check_port(interface, configured)
    features = stack_platform.offload_state(node, interface)
    before = dict(interface=interface, pci=pci, channels=channels(node, interface), irqs=port_irqs(node, pci),
                  offloads={name: features.get(stack_platform.OFFLOAD_FEATURES[name]) for name in offloads},
                  xps=xps_state(node, interface))
    try:
        node.call(["ethtool", "-L", interface, "combined", str(queues)], "ethtool-queues")
        require(channels(node, interface) == queues, f"{interface}: not {queues} combined channels")
        stack_platform.offloads_off(node, interface, offloads)
        pinned = stack_platform.pin_queue_irqs(node, pci, cpus, driver, interface)
        irq, name = stack_platform.async_irq(node, pci, driver, interface)
        stack_platform.pin_irq(node, irq, name, cpus)
        xps = set_xps(node, interface, configured, cpus)
        rows = check_alignment(queue_map(node, pci, interface, driver), cpus, f"the client port {interface}")
    except Exception as error:
        errors = restore_port(node, before, configured)
        raise RemoteError(f"{error}; setting the port back failed too: {'; '.join(errors)}" if errors
                          else f"{error} (the port was set back)") from None
    return dict(before=before, pinned=pinned, async_irqs={str(irq): dict(name=name, cpus=list(cpus))},
                offloads=stack_platform.offload_state(node, interface), xps=xps, queues=rows)


def restore_port(node, before, configured):
    """Sets the port back as setup_port() found it: channels, offloads, IRQ affinities, then XPS. Returns the
    errors (each step is tried)."""
    interface, errors = check_port(before["interface"], configured), []
    try:
        node.call(["ethtool", "-L", interface, "combined", str(before["channels"])], "ethtool-queues")
    except Exception as error:
        errors.append(f"channels: {error}")
    words = [word for name, state in before["offloads"].items() if state and "fixed" not in state
             for word in (name, state.split()[0])]
    try:
        if words:
            node.call(["ethtool", "-K", interface, *words], "ethtool-offloads")
    except Exception as error:
        errors.append(f"offloads: {error}")
    for irq, affinity in before["irqs"].items():
        try:
            path = node.path(f"/proc/irq/{irq}/smp_affinity_list")
            path.write_text(f"{affinity}\n")
            require(stack_platform.cpu_set(path.read_text().strip()) == stack_platform.cpu_set(affinity),
                    f"IRQ {irq} not back on {affinity}")
        except Exception as error:
            errors.append(f"IRQ {irq}: {error}")
    return errors + restore_xps(node, interface, configured, before["xps"])


def link_stats(node, interface):
    stats = json.loads(node.call(["ip", "-j", "-s", "link", "show", "dev", interface], "link-stats"))[0]["stats64"]
    return dict(rx_bytes=stats["rx"]["bytes"], rx_packets=stats["rx"]["packets"],
                tx_bytes=stats["tx"]["bytes"], tx_packets=stats["tx"]["packets"])


def all_threads(proc=Path("/proc")):
    """Every thread on the node: [dict(pid, tid, comm, cpu, run_ns)] (gone ones skipped)."""
    found = []
    for entry in Path(proc).iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            tasks = list((entry / "task").iterdir())
        except OSError:
            continue
        for task in tasks:
            try:
                stat = (task / "stat").read_text()
                run_ns = int((task / "schedstat").read_text().split()[0])
            except (OSError, ValueError, IndexError):
                continue
            fields = stat[stat.rindex(")") + 2:].split()
            found.append(dict(pid=int(entry.name), tid=int(task.name), comm=stat[stat.index("(") + 1:stat.rindex(")")],
                              cpu=int(fields[36]), run_ns=run_ns))
    return found


def snapshot(node, pci, interface, with_nstat=True):
    started = time.monotonic()
    found = dict(realtime=time.time(), monotonic=started, stat=node.path("/proc/stat").read_text(),
                 schedstat=node.path("/proc/schedstat").read_text() if node.path("/proc/schedstat").exists() else None,
                 interrupts=node.path("/proc/interrupts").read_text(), affinity=port_irqs(node, pci),
                 link=link_stats(node, interface), threads=all_threads(node.path("/proc")))
    if with_nstat:
        found["nstat"] = node.call(list(NSTAT), "nstat")
    return found


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError as error:
        return f"unreadable: {error}"


def tsc_facts(node):
    """Whether the node's first CPU's /proc/cpuinfo flags name each of TSC_FLAGS, and its clocksource."""
    flags = next((line.split(":", 1)[1].split() for line in read(node.path("/proc/cpuinfo")).splitlines()
                  if line.startswith("flags")), None)
    require(flags is not None, "/proc/cpuinfo has no flags line")
    return dict({flag: flag in flags for flag in TSC_FLAGS},
                clocksource=read(node.path("/sys/devices/system/clocksource/clocksource0/current_clocksource")))


def iommu_facts(node, pci):
    """Whether the node's IOMMU is on (/sys/class/iommu has a unit, /sys/kernel/iommu_groups a group), the
    IOMMU group of the device at `pci` with every member and its driver, and whether vfio-pci is loaded."""
    units = node.path("/sys/class/iommu")
    groups = node.path("/sys/kernel/iommu_groups")
    link = node.path(f"/sys/bus/pci/devices/{pci}/iommu_group")
    group = Path(os.readlink(link)).name if link.is_symlink() else None
    members = None
    if group is not None:
        members = {}
        for entry in sorted((groups / group / "devices").iterdir()):
            driver = node.path(f"/sys/bus/pci/devices/{entry.name}/driver")
            members[entry.name] = dict(driver=Path(os.readlink(driver)).name if driver.is_symlink() else None,
                                       class_=read(node.path(f"/sys/bus/pci/devices/{entry.name}/class")))
    return dict(units=sorted(entry.name for entry in units.iterdir()) if units.is_dir() else [],
                groups=len(list(groups.iterdir())) if groups.is_dir() else 0, group=group, members=members,
                vfio_pci=node.path("/sys/bus/pci/drivers/vfio-pci").is_dir())


def hugepage_facts(node):
    """The node's hugepages, overall and per NUMA node: {size directory: nr_hugepages}."""
    found = {}
    for base, name in [(node.path("/sys/kernel/mm/hugepages"), "all")] + [
            (path / "hugepages", path.name) for path in sorted(node.path("/sys/devices/system/node").glob("node[0-9]*"))]:
        if base.is_dir():
            found[name] = {entry.name: read(entry / "nr_hugepages") for entry in sorted(base.iterdir())}
    return found


def host_facts(node, interface, pci, driver):
    """What a case records of a node: kernel, the port's identity, driver and firmware (ethtool -i), its link
    (ethtool), offloads, private flags (i40e's Flow Director ATR among them), channels, rings and interrupt
    coalescing (all read only), lspci's view of it, lscpu's topology and caches
    (which CPUs share an L3), the NUMA nodes' CPUs, hugepages overall and per node, the IOMMU and the port's
    IOMMU group (iommu_facts()), the CPU frequency governor and idle states (read only), the TSC's flags
    (TSC_FLAGS) and the clocksource, the kernel command line and whether irqbalance runs."""
    facts = dict(kernel=os.uname().release, cmdline=read(node.path("/proc/cmdline")))
    for name, argv in (("ethtool_i", ["ethtool", "-i", interface]), ("ethtool_k", ["ethtool", "-k", interface]),
                       ("ethtool", ["ethtool", interface]), ("ethtool_priv_flags", ["ethtool", "--show-priv-flags",
                                                                                    interface]),
                       ("ethtool_l", ["ethtool", "-l", interface]), ("ethtool_g", ["ethtool", "-g", interface]),
                       ("ethtool_c", ["ethtool", "-c", interface]),
                       ("lspci", ["lspci", "-vvv", "-s", pci]),
                       ("lscpu", ["lscpu", "-J"]), ("lscpu_e", ["lscpu", "-e=CPU,CORE,SOCKET,NODE,CACHE,ONLINE"]),
                       ("lscpu_caches", ["lscpu", "-C"])):
        try:
            facts[name] = node.call(argv, name)
        except Exception as error:
            facts[name] = f"failed: {error}"
    facts["numa_nodes"] = {path.name: read(path / "cpulist")
                           for path in sorted(node.path("/sys/devices/system/node").glob("node[0-9]*"))}
    facts["hugepages"] = hugepage_facts(node)
    facts["iommu"] = iommu_facts(node, pci)
    cpus = node.path("/sys/devices/system/cpu")
    facts["governors"] = sorted({read(path / "cpufreq/scaling_governor") for path in cpus.glob("cpu[0-9]*")})
    facts["idle_states"] = {path.name: dict(name=read(path / "name"), disable=read(path / "disable"))
                            for path in sorted(cpus.glob("cpu0/cpuidle/state*"))}
    facts["siblings"] = {path.name: read(path / "topology/thread_siblings_list")
                         for path in sorted(cpus.glob("cpu[0-9]*"), key=lambda p: int(p.name[3:]))}
    facts["tsc"] = tsc_facts(node)
    facts["irqbalance"] = sorted(entry.name for entry in node.path("/proc").iterdir() if entry.name.isdecimal()
                                 and read(entry / "comm") == "irqbalance")
    facts["port"] = port_identity(node, pci, interface, driver)
    return facts


def emit(value):
    print(json.dumps(value))
    return 0


def main(argv=None, node=None):
    node = node or Node()
    parser = argparse.ArgumentParser(prog="stackbench-guest remote")
    ops = parser.add_subparsers(dest="op", required=True)
    op = ops.add_parser("run")
    op.add_argument("--token", required=True)
    op.add_argument("--root", required=True)
    op.add_argument("--mkdir", action="append", default=[])
    op.add_argument("argv", nargs=argparse.REMAINDER)
    op = ops.add_parser("collect")
    op.add_argument("--token", required=True)
    op = ops.add_parser("client-run")
    op.add_argument("--ssh", required=True, help="JSON: ssh's words up to the host")
    op.add_argument("--helper", required=True, help="JSON: the helper's words on the client node")
    op.add_argument("--root", required=True)
    op.add_argument("argv", nargs=argparse.REMAINDER)
    for name in ("snapshot", "port", "stats", "facts", "setup", "restore", "topology", "queues"):
        op = ops.add_parser(name)
        op.add_argument("--interface")
        op.add_argument("--pci")
        if name in ("port", "facts", "setup", "queues"):
            op.add_argument("--driver", required=True, help="the site's NIC driver")
        if name == "snapshot":
            op.add_argument("--no-nstat", action="store_true")
        if name == "port":
            op.add_argument("--mac", required=True)
            op.add_argument("--numa-node", type=int, required=True)
            op.add_argument("--speed", type=int, required=True, help="the site's link speed (Mb/s)")
            op.add_argument("--firmware", required=True, help="the site's firmware of the port")
        if name == "topology":
            op.add_argument("--numa-node", type=int, required=True)
            op.add_argument("--cores", required=True, help="JSON: {role: CPUs} each of a core of its own")
            op.add_argument("--others", required=True, help="JSON: {role: CPUs} on no core of --cores")
        if name == "setup":
            op.add_argument("--queues", type=int, required=True)
            op.add_argument("--irq-cpus", required=True, help="the CPUs the port's IRQs go to")
            op.add_argument("--offloads", required=True)
            op.add_argument("--control", required=True, help="the address this node's control connection comes from")
            op.add_argument("--control-interface", required=True, help="the node's control port")
            op.add_argument("--control-pci", required=True)
    op = ops.add_parser("affinity")
    op.add_argument("irqs", nargs="+")
    op = ops.add_parser("route")
    op.add_argument("address")
    op = ops.add_parser("ping")
    op.add_argument("address")
    ops.add_parser("hold")
    op = ops.add_parser("put")
    op.add_argument("path")
    op = ops.add_parser("get")
    op.add_argument("path")
    op = ops.add_parser("purge")
    op.add_argument("root")
    args = parser.parse_args(argv)
    if args.op == "run":
        return run(args)
    if args.op == "collect":
        return collect(args)
    if args.op == "client-run":
        require(args.argv[:1] == ["--"] and len(args.argv) > 1, "client-run needs -- and a command")
        return client_run(json.loads(args.ssh), json.loads(args.helper), args.root, args.argv[1:])
    if args.op == "snapshot":
        return emit(snapshot(node, args.pci, args.interface, not args.no_nstat))
    if args.op == "port":
        found = port_identity(node, args.pci, args.interface, args.driver, args.mac, args.numa_node)
        return emit(dict(found, speed_mbps=check_speed(node, args.interface, args.speed),
                         firmware=check_firmware(node, args.interface, args.firmware)))
    if args.op == "topology":
        return emit(topology(node, args.numa_node, json.loads(args.cores), json.loads(args.others)))
    if args.op == "stats":
        return emit(link_stats(node, args.interface))
    if args.op == "queues":
        return emit(queue_map(node, args.pci, args.interface, args.driver))
    if args.op == "facts":
        return emit(host_facts(node, args.interface, args.pci, args.driver))
    if args.op == "setup":
        route = control_route(node, args.control, args.interface, args.pci, "the client node's control connection",
                              dict(interface=args.control_interface, pci=args.control_pci))
        cpus = sorted(stack_platform.cpu_set(args.irq_cpus))
        require(len(cpus) == args.queues, f"{args.queues} queues for the IRQ CPUs {cpus}")
        return emit(dict(setup_port(node, args.interface, args.interface, args.pci, args.queues, cpus,
                                    args.offloads.split(","), args.driver), control_route=route))
    if args.op == "restore":
        before = json.loads(sys.stdin.read())
        require(before["pci"] == args.pci, f"the state names {before['pci']}, not {args.pci}")
        return emit(dict(errors=restore_port(node, before, args.interface)))
    if args.op == "affinity":
        return emit({irq: node.path(f"/proc/irq/{int(irq)}/smp_affinity_list").read_text().strip() for irq in args.irqs})
    if args.op == "route":
        return emit(route_device(node, args.address))
    if args.op == "ping":
        return subprocess.run(["ping", "-c", "2", "-W", "2", args.address], stdin=subprocess.DEVNULL).returncode
    if args.op == "hold":
        print("held", flush=True)
        while sys.stdin.buffer.read(65536):
            pass
        return 0
    if args.op == "put":
        path = Path(args.path)
        check_root(path.parent)
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as sink:
            sink.write(sys.stdin.buffer.read())
        return 0
    if args.op == "get":
        root = check_root(args.path)
        with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
            tar.add(str(root), arcname=".")
        return 0
    if args.op == "purge":
        root = check_root(args.root)
        subprocess.run(["rm", "-rf", "--one-file-system", "--", str(root)], check=True)
        return 0
    raise RemoteError(f"unknown op {args.op}")


if __name__ == "__main__":
    sys.exit(main())
