"""The guest side of one matrix case: `stackbench-guest case --spec FILE`.

The host leases two VFs and boots a fresh VM with them at guest PCI 00:03.0
(server) and 00:04.0 (client), writes the case spec through the agent and runs
this phase. It
  1. identifies both VFs by PCI address (driver mlx5_core, vendor, device, the
     MACs the host set) and resolves their interfaces from sysfs;
  2. moves the client VF into its own network namespace with CLIENT_ADDRESS
     and its RX rings at the device's maximum (client_ring()), gives the server
     VF SERVER_ADDRESS and checks reachability, records both VFs' offloads
     (ethtool -k, read-only) and, for the kernel stack with an owner count,
     pins the server VF's completion IRQs to the owners' CPUs;
     for every stack it pins the client VF's completion IRQs one per peer CPU
     and its async IRQ to all of them (both VFs' pins checked again after the
     client phase); a kernel stack's server VF gets RX hardware timestamps of
     every packet (hwtstamp.py; set back at cleanup), unless ethtool -T lists
     no hardware-receive; userspace stacks then lose the kernel address (their
     native configuration has it);
  3. sets up the stack's platform, writes its native configuration, runs the
     plugin's before_daemon and starts the stack's daemon, ready, before the
     server (launch/stacks/);
  4. drives the plugin (tests/harness/plugin.py): serving cases sample the
     client VF's counters around the client phase, with its `ethtool -S` and
     the client namespace's TCP counters (nstat) as evidence of drops, never
     judged (client_drops(): "client_vf"'s "ethtool" and "client_tcp"; a
     counter not counted is None with why; a failed read fails the case), and
     the kernel INET sockets of the server's processes during it; a server
     whose stack keeps a status
     file (ntcp) is ready only once every owner listens on the plugin's ports,
     and its owners' counters are recorded after stop, a dropped handoff, a
     SYN dropped for room or a refusal for room failing the case; each
     measured window of the plugin's load gets the evidence of observe.py
     (threads, CPUs, connections; on ntcp each owner's counters); refusal
     cases start the server with the requested owners and poll readiness until
     it exits; a case that
     measures (case["measure"]) runs the plugin's measure step after the client
     phase and its checks, before stop, and writes OUT/measure.json; with a
     profile point (case["profile_point"]) its load's profile window gets perf
     on the owners (profile_window(), profiling.WindowProfile: owner PROFILE_OWNER's
     CPU sampled, every owner's counted; with case["profile_counters"] the misses too)
     into OUT/case/profile/<window>/;
  5. cleans up, bounded and verified: processes, namespaces, Caladan's modules,
     hugepage files and mounts, kernel settings (sysctls of a flamegraph).
Results: OUT/guest/case.json (this phase's record) and logs, OUT/case/ (the
plugin's files for cases/<name>/), OUT/top/ (the plugin's files for --out),
OUT/measure.json (a measured case's windows, the plugin's results, the variant's build
record, the spec's case "build", and its "diagnostic" (stacks.DIAGNOSTICS, None: none):
measurements of different build types or diagnostics are never compared; a case with a
profile point names it as "profile_point", there and in case.json, and its counters beyond
instructions and cycles (--profile-counters) as "profile_counters"). A case of a
diagnostic configures its stack as the diagnostic says (stacks.native.configure) and its
case.json names it.
A case of the launcher (case["launcher"], run.py --launcher) starts the server as the output of its
bin/stackbench-launch says instead of step 3's configuration and daemon and the plugin's server(), ready()
and stop() (launcher.py); the plugin's client phase and verdict stay as they are.
"""
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
from signal import SIGKILL, SIGTERM
import sys
import threading
import time
import traceback

import bare_node
import hwtstamp
import latency_trace
import launcher
import observe
import plugin as interface
import process
from process import Failure, cancellation, defer_cancellation, require, save
import profiling
import stacks
from stacks import native as stack_native
from stacks import platform as stack_platform

SCHEMA = "stackbench-tests-case-v1"
GUEST_OUT = "/run/stackbench/out"
CLIENT_NAMESPACE = "stackbench-client"
CLIENT_QUEUES = 7
# The client VF's IRQ placement of a plugin that chooses none (GuestPlugin.client_irq_cpus): completion vector k
# on peer CPU k, each load thread's CPU taking its own queue's completions, the async vector on every peer CPU.
CLIENT_IRQ_RULE = "load"
CLIENT_OFFLOADS = ("tso", "gso", "gro", "tx")
VF_DRIVER = "mlx5_core"
COUNTERS = ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets")
# The client's drop evidence around the client phase (client_drops()), recorded, never judged. The client VF's
# `ethtool -S` counters of frames it dropped, discarded or took in error: these two always, every other one it lists
# whose name says so, but the per-queue ones (rx<N>_, tx<N>_, ch<N>_: their sums are listed).
VF_DROPS = ("rx_out_of_buffer", "rx_discards_phy")
VF_DROP = re.compile(r"drop|discard|out_of_buffer|missed|err|oversize|if_down")
VF_PER_QUEUE = re.compile(r"(rx|tx|ch)\d+_")
# The port's counters (mlx5's PPCNT register: <name>_phy, [rt]x_prio<N>_<name>), which only the port's owner reads:
# an mlx5 VF lists them, but its PPCNT reads fail unchecked and leave them 0 (mlx5e_nic_stats_grps, en_stats.c of
# kernel 6.12). A VF whose rx_packets_phy reads 0 once it received frames reads none of them.
PORT_COUNTER = re.compile(r"_phy$|^[rt]x_prio\d+_")
# The client's TCP counters of loss and drops (nstat's names: /proc/net/snmp Tcp, /proc/net/netstat TcpExt).
TCP_DROPS = ("TcpExtTCPTimeouts", "TcpExtTCPLossProbes", "TcpRetransSegs", "TcpExtTCPRcvQDrop", "TcpExtTCPOFOQueue",
             "TcpExtTCPBacklogDrop", "TcpExtListenDrops")
# The RX ring in each of `ethtool -g`'s two sections: the device's maximum and the one set.
RX_RING = re.compile(r"^Pre-set maximums:\nRX:[ \t]+(\d+)\n(?:.*\n)*?Current hardware settings:\nRX:[ \t]+(\d+)$", re.M)
ETHTOOL_SECONDS = 30
INET_TABLES = ("tcp", "tcp6", "udp", "udp6", "raw", "raw6")
DEVICE_SECONDS = 30
REACHABLE_SECONDS = 30
POLL = 0.2
SNAPSHOT_POLL = 0.02
TAIL = 4000
# The owner a profile window samples: owner 0, whose CPU target[0] its stack pins it to
# (stacks.PINNED_OWNERS); the window's connections are new, so which owner gets most of them
# is known only after it (its owner_stats and the ntcp counters say), or once they are up to a
# plugin that sets Context.profile_owner (profiling.WindowProfile `choose`).
PROFILE_OWNER = 0
PROFILE_DIRECTORY = "profile"


def tail(path, size=TAIL):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError:
        return ""


def ethtool_stats(text):
    """`ethtool -S` output `text`: {counter: value}."""
    lines = text.splitlines()
    require(lines[:1] == ["NIC statistics:"], f"ethtool -S: no NIC statistics in {text[:200]!r}")
    found = {}
    for line in lines[1:]:
        name, _, value = line.strip().rpartition(": ")
        require(name and value.isdecimal(), f"ethtool -S: unreadable line {line!r}")
        found[name] = int(value)
    return found


def rx_ring(text):
    """The RX ring `ethtool -g` output `text` shows: (the device's maximum, the one set)."""
    found = RX_RING.search(text)
    require(found, f"ethtool -g: no RX ring in {text[:400]!r}")
    return tuple(map(int, found.groups()))


def vf_unread(counters, names):
    """Why the VF does not count each of `names` it does not count, from its `ethtool -S` `counters`: one it does
    not list, or a port counter (PORT_COUNTER) where its rx_packets_phy is 0 although it received frames."""
    port = counters.get("rx_packets_phy") == 0 and counters.get("rx_packets", 0) > 0
    unread = {}
    for name in names:
        if name not in counters:
            unread[name] = "ethtool -S does not list it"
        elif port and PORT_COUNTER.search(name):
            unread[name] = (f"a port counter it lists but does not read: its rx_packets_phy is 0 after it received "
                            f"{counters['rx_packets']} frames (mlx5: only the port's owner reads PPCNT)")
    return unread


def growth(before, after, names, unread, what, problems):
    """`what`'s counters grown from `before` to `after` (observe.deltas(): a count that went back is a problem):
    every one that changed ("nonzero") and each of `names` ("drops"), None where unread, with why ("unread")."""
    grown = observe.deltas(before, after, what, None, problems)
    return dict(nonzero={name: value for name, value in grown.items() if value},
                drops={name: None if name in unread else grown[name] for name in names}, unread=unread)


def client_drops(before, after, problems):
    """The client's drop evidence over the client phase, from CaseRunner.client_reads() `before` and `after`: the
    VF's ("ethtool": its drops VF_DROPS and each one it lists that VF_DROP names, but VF_PER_QUEUE's) and the TCP
    counters' ("tcp": its drops TCP_DROPS), each as growth() records it."""
    vf, tcp = after["ethtool"], after["nstat"]
    names = list(dict.fromkeys([*VF_DROPS, *(name for name in vf if VF_DROP.search(name)
                                             and not VF_PER_QUEUE.match(name))]))
    return dict(ethtool=growth(before["ethtool"], vf, names, vf_unread(vf, names), "client VF ethtool -S", problems),
                tcp=growth(before["nstat"], tcp, TCP_DROPS,
                           {name: "nstat does not show it" for name in TCP_DROPS if name not in tcp},
                           "client nstat", problems))


def net_sockets(proc, pid):
    """Kernel INET sockets (tcp, udp, raw; v4 and v6) process <pid> holds."""
    inet = set()
    for table in INET_TABLES:
        try:
            lines = (proc / str(pid) / "net" / table).read_text().splitlines()[1:]
        except OSError:
            continue
        inet.update("socket:[" + line.split()[9] + "]" for line in lines if len(line.split()) > 9)
    held = set()
    try:
        descriptors = list((proc / str(pid) / "fd").iterdir())
    except OSError:
        return held
    for descriptor in descriptors:
        try:
            target = os.readlink(descriptor)
        except OSError:
            continue
        if target in inet:
            held.add(target)
    return held


class SocketSampler(threading.Thread):
    """The most kernel INET sockets the server's processes (its session; not
    the stack's daemons) held at once while the client phase ran."""

    def __init__(self, system, server, interval=POLL):
        super().__init__(daemon=True)
        # `server()` is the current server process: a plugin may restart it during the client phase.
        self.system, self.server, self.interval = system, server, interval
        self.stopped = threading.Event()
        self.maximum, self.samples, self.errors = 0, 0, []

    def sample(self):
        held = set()
        for pid in self.system.session_pids(self.server()):
            held |= net_sockets(self.system.proc, pid)
        self.maximum = max(self.maximum, len(held))
        self.samples += 1

    def run(self):
        while not self.stopped.wait(self.interval):
            try:
                self.sample()
            except Exception as error:
                self.errors.append(str(error))

    def __enter__(self):
        self.sample()
        self.start()
        return self

    def __exit__(self, *_):
        self.stopped.set()
        self.join()


class System:
    """Commands and resources of the case in the guest; cleanup() releases what it acquired."""

    def __init__(self, commands, root=Path("/"), caladan=None, is_mount=os.path.ismount):
        self.cmd, self.root, self.caladan_class, self.is_mount = commands, Path(root), caladan, is_mount
        self.proc = self.root / "proc"
        self.namespaces = {}
        self.mounts = []
        self.tracked = {}
        self.sysctls = {}
        self.caladan = None
        # (name, function) of what a bare-metal case changed on its node, set back last at cleanup
        self.restorers = []

    def path(self, text):
        return self.root / str(text).lstrip("/")

    def hwtstamp(self, interface, config=None):
        """SIOCGHWTSTAMP of <interface>, or SIOCSHWTSTAMP of <config> (hwtstamp.ioctl())."""
        return hwtstamp.ioctl(interface, config)

    def call(self, argv, name="command", seconds=30, check=True):
        return self.cmd.output(argv, name, seconds, check=check)[1]

    def status(self, argv, name="command", seconds=30):
        return self.cmd.output(argv, name, seconds, check=False)[0]

    def start(self, argv, name, env=None, cwd=None, stdout=None):
        if stdout is None:
            return self.cmd.start(argv, name, env=env, cwd=cwd)
        with Path(stdout).open("wb") as destination:
            return self.cmd.start(argv, name, env=env, cwd=cwd, stdout=destination)

    def run(self, argv, name, seconds, env=None, check=False, stdout=None):
        proc, log = self.start(argv, name, env=env, stdout=stdout)
        code = self.cmd.wait(proc, seconds)
        text = Path(log).read_text(errors="replace")
        require(not check or code == 0, f"{name} failed ({code}): {text[-TAIL:]}")
        return code, text

    def wait(self, proc, seconds):
        return self.cmd.wait(proc, seconds)

    def owner(self, proc):
        return next(o for p, o in self.cmd.owned if p is proc)

    def signal(self, proc, sig):
        if proc.poll() is None:
            process.signal_exact(self.owner(proc), sig)

    def session_pids(self, proc):
        return [member["pid"] for member in process.session_members(self.owner(proc))]

    @staticmethod
    def in_namespace(namespace, argv):
        return ["ip", "netns", "exec", namespace, *argv] if namespace else list(argv)

    @staticmethod
    def pinned(cpus, argv):
        return ["taskset", "-c", stacks.cpu_list(cpus), *argv]

    def add_namespace(self, name):
        path = self.path("/run/netns") / name
        require(not path.exists(), f"network namespace {name} already exists")
        with defer_cancellation():
            self.namespaces[name] = None
            self.call(["ip", "netns", "add", name], "netns-add")
            self.namespaces[name] = path.stat().st_ino

    def mount_hugetlbfs(self, mountpoint, kib):
        path = self.path(mountpoint)
        path.mkdir(parents=True, exist_ok=True)
        if not self.is_mount(path):
            self.call(["mount", "-t", "hugetlbfs", "-o", f"pagesize={kib}K", "stackbench-hugetlbfs", str(path)],
                      "hugetlbfs-mount")
            self.mounts.append(path)
        self.tracked[path] = {p.name for p in path.iterdir()}

    def set_sysctl(self, key, value):
        """Set a kernel setting (e.g. kernel.kptr_restrict), restored by restore_sysctls() or cleanup."""
        path = self.path("/proc/sys") / key.replace(".", "/")
        with defer_cancellation():
            self.sysctls.setdefault(key, path.read_text())
            path.write_text(f"{value}\n")
        require(path.read_text().strip() == str(value), f"cannot set {key} to {value}")

    def restore_sysctls(self):
        for key, before in list(self.sysctls.items()):
            path = self.path("/proc/sys") / key.replace(".", "/")
            path.write_text(before)
            require(path.read_text() == before, f"{key} not restored")
            del self.sysctls[key]

    def load_caladan(self, modules):
        require(self.caladan_class is not None, "no Caladan module support in this phase")
        self.caladan = self.caladan_class(modules, run=lambda argv, timeout=60: self.call(argv, argv[0], timeout),
                                          sysfs=self.path("/sys"), dev=self.path("/dev"))
        self.caladan.load()

    def cleanup(self, seconds=60):
        """Release everything, each step even if another failed; returns the errors."""
        errors = []
        self.cmd.deadline = time.monotonic() + seconds
        stopped = False
        try:
            self.cmd.cleanup()
            stopped = True
        except Exception as error:
            errors.append(f"processes: {error}")
        for name, inode in reversed(list(self.namespaces.items())):
            try:
                path = self.path("/run/netns") / name
                if inode is None:
                    require(not path.exists(), f"creation of namespace {name} is unconfirmed")
                    continue
                require(stopped, f"namespace {name} kept: processes may remain")
                require(path.stat().st_ino == inode, f"namespace {name} changed identity")
                require(not self.call(["ip", "netns", "pids", name], "netns-pids").strip(),
                        f"namespace {name} has processes the case does not own")
                self.call(["ip", "netns", "del", name], "netns-del")
                require(not path.exists(), f"namespace {name} remains")
            except Exception as error:
                errors.append(f"namespace {name}: {error}")
        if self.caladan is not None:
            if stopped:
                self.caladan.unload()
                errors += [f"caladan: {e}" for e in self.caladan.errors]
            else:
                errors.append("caladan: modules kept: processes may remain")
        try:
            self.restore_sysctls()
        except Exception as error:
            errors.append(f"sysctls: {error}")
        for path, before in self.tracked.items():
            try:
                for entry in path.iterdir():
                    if entry.name not in before:
                        require(entry.is_file() and not entry.is_symlink(), f"unexpected hugepage object {entry}")
                        entry.unlink()
            except Exception as error:
                errors.append(f"hugepage files {path}: {error}")
        for path in reversed(self.mounts):
            try:
                self.call(["umount", str(path)], "hugetlbfs-umount")
                require(not self.is_mount(path), f"{path} is still mounted")
            except Exception as error:
                errors.append(f"mount {path}: {error}")
        for name, restore in reversed(self.restorers):
            try:
                if not stopped:
                    raise Failure("kept: processes may remain")
                restore()
            except Exception as error:
                errors.append(f"restore {name}: {error}")
        return errors


class Running:
    def __init__(self, proc, log):
        self.proc, self.log = proc, log

    @property
    def pid(self):
        return self.proc.pid


class CaseRunner:
    def __init__(self, spec, system, guest_plugin, out=Path(GUEST_OUT), work=None, sleep=time.sleep):
        require(spec.get("schema") == SCHEMA, "unknown case spec schema")
        self.spec, self.system, self.plugin, self.sleep = spec, system, guest_plugin, sleep
        self.out = Path(out)
        self.work = Path(work) if work else self.out.parent / "work"
        self.case = spec["case"]
        self.net = spec["network"]
        self.stack, self.kind = self.case["stack"], self.case["kind"]
        self.budget = interface.Budget(**spec["budget"])
        self.ctx = None
        self.daemon = None
        self.latency_trace = None
        self.fields = {}
        self.windows, self.results = [], {}
        self.diagnostic = stacks.diagnostic(self.case.get("diagnostic"), self.stack)
        # A bare-metal site's case (bare_node.py), None in a guest.
        self.site = spec.get("site")
        self.client = None
        self.record = dict(name=self.case["name"], kind=self.kind, stack=self.stack, owners=self.case["owners"],
                           native_owners=self.case["native_owners"], diagnostic=self.diagnostic, passed=False,
                           problems=[], steps={})
        for key in ("profile_point", "profile_counters"):
            if self.case.get(key):
                self.record[key] = self.case[key]
        if self.site is not None:
            self.record["site"] = self.site["site"]
        limitations = stacks.known_limitations(self.stack, self.diagnostic)
        if limitations:
            self.record["known_limitations"] = limitations
        self.unserved = []
        # The token of the counter snapshot asked for before the server was stopped.
        self.snapshot_token = None
        # The server's launcher (launcher.py) in a case of it, None in every other.
        self.launched = launcher.Launched(self) if self.case.get("launcher") else None

    # -- steps ---------------------------------------------------------------

    def step(self, name, function, *args):
        started = time.monotonic()
        try:
            return function(*args)
        finally:
            self.record["steps"][name] = round(time.monotonic() - started, 3)

    def identify(self):
        """Both VFs by guest PCI address; their interfaces from sysfs. On a bare-metal site its two
        experiment ports by the PCI addresses and interfaces it names, once its control routes are
        shown to leave through the control ports (bare_node.check_routes()), and its CPUs as the site
        places them (bare_node.topology())."""
        if self.site is not None:
            self.client = bare_node.Client(self.system, self.site)
            self.record["control_routes"] = bare_node.check_routes(self.system, self.site, self.client)
            found = bare_node.identify(self.system, self.site, self.client)
            self.record["ports"] = found
            self.record["topology"] = bare_node.topology(self.system, self.site, self.client)
            self.record["host_facts"] = bare_node.facts(self.system, self.site, self.client)
            return found
        self.system.call(["modprobe", VF_DRIVER], "modprobe")
        found = {}
        for role in ("server", "client"):
            expected = self.spec["vfs"][role]
            device = self.system.path("/sys/bus/pci/devices") / expected["pci"]
            end = time.monotonic() + DEVICE_SECONDS
            while not ((device / "driver").exists() and (device / "net").is_dir() and any((device / "net").iterdir())):
                require(time.monotonic() < end, f"{role} VF {expected['pci']}: no {VF_DRIVER} network interface")
                self.sleep(POLL)
            driver = Path(os.readlink(device / "driver")).name
            require(driver == VF_DRIVER, f"{role} VF {expected['pci']} is bound to {driver}, not {VF_DRIVER}")
            vendor, product = ((device / key).read_text().strip() for key in ("vendor", "device"))
            require(vendor == expected["vendor"] and product == expected["device"],
                    f"{role} VF {expected['pci']} is {vendor}:{product}, not {expected['vendor']}:{expected['device']}")
            names = sorted(p.name for p in (device / "net").iterdir())
            require(len(names) == 1, f"{role} VF {expected['pci']} has interfaces {names}")
            mac = (device / "net" / names[0] / "address").read_text().strip()
            require(mac == expected["mac"], f"{role} VF {expected['pci']} has MAC {mac}, not {expected['mac']}")
            found[role] = dict(pci=expected["pci"], driver=driver, vendor=vendor, device=product,
                               interface=names[0], mac=mac)
        self.record["vfs"] = found
        return found

    def bare_network(self, ports):
        """A bare-metal site's ports: the server port keeps its kernel address (the site's; checked) and
        offloads; a Linux case gets queues = owners, their completion IRQs pinned one per owner CPU and each
        TX queue's XPS on its pair's IRQ CPU (bare_node.align_server_queues()); the client port gets one queue
        per load CPU of the site, CLIENT_OFFLOADS off and its IRQs and XPS likewise on those CPUs
        (bare_node.setup_client()); the queue map of each, as read back, is the record's queue_map; the client
        reaches the server's address before any stack starts.
        Each change is set back at cleanup. A DPDK stack's server takes a bifurcated PF's traffic from
        the kernel only while it runs; a port the kernel cannot share is bound to vfio-pci later, in
        the platform step (bare_node.bind_vfio())."""
        site, server = self.site, ports["server"]["interface"]
        address = f"{self.net['server']}/{self.net['prefix']}"
        found = bare_node.interface_address(self.system, server)
        require(found == [address], f"{server} has the kernel addresses {found}, not [{address}]")
        cpus = stacks.roles(self.stack, self.case["native_owners"], site)
        queues = self.record["queue_map"] = {}
        if self.stack == "linux":
            aligned = bare_node.align_server_queues(self.system, site, server, cpus["target"])
            self.record["server_channels"] = aligned["channels"]
            irqs = aligned["irqs"]
            self.record["server_irqs"] = dict(cpus=cpus["target"], pinned=irqs["pinned"], before=irqs["before"])
            self.record["server_xps"] = dict(before=aligned["xps_before"])
            queues["server"] = aligned["queues"]
        mine, _ = self.client.connection()
        state = bare_node.setup_client(self.system, self.client, site, CLIENT_OFFLOADS, mine)
        self.record["client_irqs"] = {"cpus": list(site["client"]["irq_cpus"]), "pinned": state["pinned"],
                                      "async": state["async_irqs"]}
        self.record["client_port"] = dict(before=state["before"], control_route=state["control_route"])
        queues["client"] = state["queues"]
        end = time.monotonic() + REACHABLE_SECONDS
        ping = self.client.wrap(["ping", "-c", "2", "-W", "2", self.net["server"]])
        while self.system.status(ping, "ping", 30) != 0:
            require(time.monotonic() < end, f"{self.net['server']} unreachable from the client node")
            self.sleep(1)
        self.record["reachable"] = True
        self.record["offloads"] = dict(server=stack_platform.offload_state(self.system, server),
                                       client=state["offloads"])

    def client_ring(self, client, ns):
        """Set the client VF's RX rings to the device's maximum and read them back: a burst of the server's lost in
        the load's own NIC is not the stack's result. The VF is still down, so its channels open with them and no
        queue, IRQ or offload is set anew. The server's rings and a bare-metal site's client port are left alone.
        mlx5e (kernel 6.12) counts a ring in frames of the MTU, 1024 a queue by default and at most 8192, each in
        2 KiB of its own at MTU 1500: 16 MiB a queue. It posts all but one of its 128-frame WQEs (striding RQ), so
        8064 frames (of 1024: 896). At 100 Gb/s to one queue whose CPU does not poll they last 0.39 ms of 512-byte
        segments (0.04 ms) and 0.99 ms of 1448-byte ones (0.11 ms); a CPU away for longer, or too slow for a longer
        burst, still drops (client_drops())."""
        def read():
            return rx_ring(self.system.call([*ns, "ethtool", "-g", client], "ethtool-ring"))
        most, default = read()
        self.system.call([*ns, "ethtool", "-G", client, "rx", str(most)], "ethtool-ring-set")
        _, now = read()
        require(now == most, f"client VF {client}: its RX ring is {now} after ethtool -G rx {most}")
        self.record["client_ring"] = dict(queues=CLIENT_QUEUES, rx=now, rx_max=most, rx_default=default)

    def network(self, vfs):
        if self.site is not None:
            return self.bare_network(vfs)
        server, client = vfs["server"]["interface"], vfs["client"]["interface"]
        ns = ["ip", "netns", "exec", CLIENT_NAMESPACE]
        call = self.system.call
        for name in (server, client):
            call(["ip", "link", "set", name, "down"], "ip-link")
            call(["ip", "addr", "flush", "dev", name], "ip-addr")
        self.system.path(f"/proc/sys/net/ipv6/conf/{server}/disable_ipv6").write_text("1\n")
        stack_platform.server_interface(self.stack, self.case["owners"], self.system, server)
        if self.stack in hwtstamp.STACKS:
            self.record["hwtstamp"] = hwtstamp.rx_all(self.system, server)
        self.system.add_namespace(CLIENT_NAMESPACE)
        call(["ip", "link", "set", client, "netns", CLIENT_NAMESPACE], "ip-link")
        call([*ns, "sysctl", "-w", f"net.ipv6.conf.{client}.disable_ipv6=1"], "sysctl")
        call([*ns, "ethtool", "-L", client, "combined", str(CLIENT_QUEUES)], "ethtool-queues")
        self.client_ring(client, ns)
        stack_platform.offloads_off(self.system, client, CLIENT_OFFLOADS, prefix=ns)
        call(["ip", "-n", CLIENT_NAMESPACE, "addr", "add", f"{self.net['client']}/{self.net['prefix']}", "dev", client],
             "ip-addr")
        call(["ip", "-n", CLIENT_NAMESPACE, "link", "set", client, "up"], "ip-link")
        call(["ip", "-n", CLIENT_NAMESPACE, "link", "set", "lo", "up"], "ip-link")
        call(["ip", "link", "set", server, "up"], "ip-link")
        call(["ip", "addr", "add", f"{self.net['server']}/{self.net['prefix']}", "dev", server], "ip-addr")
        # Linux owns the VF until here: reachability is checked before any userspace stack takes it.
        end = time.monotonic() + REACHABLE_SECONDS
        while self.system.status([*ns, "ping", "-c", "2", "-W", "2", self.net["server"]], "ping", 15) != 0:
            require(time.monotonic() < end, f"{self.net['server']} unreachable from the client namespace")
            self.sleep(1)
        self.record["reachable"] = True
        # Read-only: what each VF offloads as the case starts.
        self.record["offloads"] = dict(server=stack_platform.offload_state(self.system, server),
                                       client=stack_platform.offload_state(self.system, client, prefix=ns))
        if self.stack == "linux" and self.case["owners"] is not None:
            # The kernel stack's owners take their queues' completions on their own CPUs.
            cpus = stacks.roles(self.stack, self.case["native_owners"])["target"]
            pinned = stack_platform.pin_queue_irqs(self.system, vfs["server"]["pci"], cpus)
            self.record["server_irqs"] = dict(cpus=cpus, pinned=pinned)
        # The client VF's completions on the load's CPUs, not the server's, or round robin on the peer CPUs the
        # plugin chose (GuestPlugin.client_irq_cpus); with the rule and the affinity each vector took.
        peer = stacks.roles(self.stack, self.case["native_owners"])["peer"]
        chosen = self.plugin.client_irq_cpus(list(peer))
        require(chosen is None or (type(chosen) is dict and type(chosen.get("rule")) is str and chosen.get("cpus")
                                   and set(chosen["cpus"]) <= set(peer)),
                f"the plugin's client IRQ CPUs {chosen!r}: no rule, or not among the peer CPUs {peer}")
        placement = dict(rule=CLIENT_IRQ_RULE, cpus=peer) if chosen is None else dict(chosen)
        pinned, async_ = stack_platform.pin_client_irqs(self.system, vfs["client"]["pci"], placement["cpus"],
                                                        round_robin=chosen is not None)
        applied = stack_platform.irq_affinity(self.system, [*pinned, *async_])
        self.record["client_irqs"] = {**placement, "pinned": pinned, "async": async_, "applied": applied}
        if self.stack not in stacks.KERNEL_SOCKETS:
            call(["ip", "addr", "del", f"{self.net['server']}/{self.net['prefix']}", "dev", server], "ip-addr")

    def paths(self):
        paths = self.spec["paths"]
        return {**paths.get("passthru", {}), **paths.get("framework", {})}

    def plugin_hugepages(self):
        """The hugepages the plugin's server takes itself (HostPlugin.hugepages()), as the spec names them."""
        return {int(size): count for size, count in self.spec["plugin"].get("hugepages", {}).items()}

    def platform(self, vfs):
        # An ntcp case records the ntcp revision it was built from (harness/plan.py sources()).
        rev = self.case.get("ntcp_rev") if self.stack == "ntcp" else None
        require(self.stack != "ntcp" or (type(rev) is str and len(rev) == 40 and set(rev) <= set("0123456789abcdef")),
                f"the ntcp case's spec names no ntcp revision (ntcp_rev {rev!r})")
        # and the flake input it was taken from (github, or an unmerged local branch as git+file)
        source = self.case.get("ntcp_input") if self.stack == "ntcp" else None
        require(self.stack != "ntcp" or (type(source) is str and source.startswith(("github:", "git+"))),
                f"the ntcp case's spec names no ntcp input (ntcp_input {source!r})")
        # and the shim it runs: the variant's backendLibs, built from that stackbench commit
        shim = self.case.get("ntcp_mux") if self.stack == "ntcp" else None
        require(self.stack != "ntcp" or (
            isinstance(shim, dict) and set(shim) == {"path", "commit", "dirty"}
            and shim["path"] == self.paths().get("backendLibs") and type(shim["dirty"]) is bool
            and type(shim["commit"]) is str and len(shim["commit"]) == 40
            and set(shim["commit"]) <= set("0123456789abcdef")),
            f"the ntcp case's spec names not the shim of its backendLibs {self.paths().get('backendLibs')!r} "
            f"(ntcp_mux {shim!r})")
        # Every stack's case: the guest kernel's TCP buffer sizes, beside which ntcp's are recorded.
        self.record["kernel_buffers"] = stack_native.kernel_buffers(self.system.root)
        record = self.record.setdefault("platform", {})
        if self.site is not None:
            if self.stack in stacks.DPDK:
                if self.site["nic"]["dpdk"] == bare_node.VFIO:
                    bare_node.bind_vfio(self.system, self.site, record)
                else:
                    for module in stacks.RDMA_MODULES:
                        self.system.call(["modprobe", module], "modprobe")
                    record["rdma_modules"] = list(stacks.RDMA_MODULES)
            bare_node.reserve_hugepages(self.stack, self.system, record, self.site["server"]["numa_node"],
                                        self.plugin_hugepages())
        else:
            stack_platform.setup(self.stack, self.case["owners"], self.system, vfs["server"]["interface"],
                                 vfs["server"]["mac"], self.paths(), record, self.plugin_hugepages())
        directory = self.work / "native"
        directory.mkdir(parents=True, exist_ok=True)
        native = stack_native.configure(self.stack, self.case["owners"], directory, self.paths(),
                                        vfs["server"]["interface"], (self.spec["plugin"]["ports"] or [0])[0],
                                        self.spec.get("requirements", ()), self.diagnostic, self.site,
                                        vfs["server"]["mac"])
        self.record["native"] = native.to_json() | (dict(ntcp_rev=rev, ntcp_input=source, ntcp_mux=shim)
                                                    if self.stack == "ntcp" else {})
        return native

    def run_daemon(self, daemon, name):
        """A daemon of launch/stacks on its CPUs, polled until ready; returns (proc, log)."""
        env = interface.base_environment()
        if self.latency_trace is not None:
            env.update(self.latency_trace.env_vars())
        proc, log = self.system.start(self.system.pinned(daemon.cpus, daemon.argv), name, env=env)
        end = time.monotonic() + stack_native.DAEMON_READY_SECONDS
        while not stack_native.daemon_ready(daemon, Path(log).read_text(errors="replace"), self.system.root):
            require(proc.poll() is None, f"{daemon.stack} {name} exited ({proc.returncode}) before ready: "
                    f"{tail(log)}")
            require(time.monotonic() < end, f"{daemon.stack} {name} not ready in "
                    f"{stack_native.DAEMON_READY_SECONDS} s: {tail(log)}")
            self.sleep(POLL)
        return proc, log

    def start_daemon(self, native):
        daemon = native.daemon
        if daemon is None:
            return
        proc, log = self.run_daemon(daemon, "daemon")
        self.daemon = Running(proc, log)
        evidence = stack_native.after_ready(daemon, lambda argv: self.system.call(argv, "daemon-cli", 15))
        self.record["daemon"] = dict(argv=daemon.argv, cpus=daemon.cpus, pid=proc.pid, **evidence)

    def context(self, vfs, native):
        paths = self.spec["paths"]
        directory = self.work / "plugin"
        directory.mkdir(parents=True, exist_ok=True)
        # Each measured window's evidence: every stack's threads, CPUs and connections, ntcp's owner counters.
        observer = observe.Observer(self.system, vfs["client"]["pci"], self.client)
        hooks = [observe.NtcpCounters(observer, self.sleep), observer] if native.status else [observer]
        if self.latency_trace is not None:
            hooks.append(latency_trace.LatencyTraceHook(self.latency_trace))
        return interface.Context(
            self, case=dict(self.case, benchmark=self.spec["benchmark"]), config=self.spec["plugin"]["config"],
            paths=dict(variant=paths["variant"], roots=paths.get("roots", {}), passthru=paths.get("passthru", {})),
            ports=list(self.spec["plugin"]["ports"]), server_address=self.net["server"],
            client_address=self.net["client"], prefix=self.net["prefix"], server_interface=vfs["server"]["interface"],
            client_interface=vfs["client"]["interface"],
            client_namespace=CLIENT_NAMESPACE if self.site is None else None, vfs=vfs,
            cpus=stacks.roles(self.stack, self.case["native_owners"], self.site), native=native.to_json(), daemon=None,
            budget=self.budget, out=self.out / "case", top=self.out / "top", work=directory, load_hook=hooks)

    def counters(self):
        if self.site is not None:
            return self.client.json("stats", "--interface", self.client.port["interface"])
        text = self.system.call(["ip", "-n", CLIENT_NAMESPACE, "-j", "-s", "link", "show", "dev",
                                 self.record["vfs"]["client"]["interface"]], "client-counters")
        stats = json.loads(text)[0]["stats64"]
        return dict(rx_bytes=stats["rx"]["bytes"], rx_packets=stats["rx"]["packets"],
                    tx_bytes=stats["tx"]["bytes"], tx_packets=stats["tx"]["packets"])

    def client_reads(self):
        """The client VF's `ethtool -S` and the client namespace's TCP counters (observe.NSTAT); on a bare-metal
        site the client port's and the client node's. A read that fails fails the phase."""
        if self.site is not None:
            run, interface = self.client.wrap, self.client.port["interface"]
        else:
            run = lambda argv: self.system.in_namespace(CLIENT_NAMESPACE, argv)
            interface = self.record["vfs"]["client"]["interface"]
        return dict(ethtool=ethtool_stats(self.system.call(run(["ethtool", "-S", interface]), "client-ethtool",
                                                           ETHTOOL_SECONDS)),
                    nstat=observe.nstat(self.system.call(run(list(observe.NSTAT)), "client-nstat",
                                                         observe.NSTAT_SECONDS), ()))

    def serving(self, proc, log):
        self.ctx.server = Running(proc, log)

    def start_server(self):
        if self.launched is not None:
            return self.launched.start()
        server = self.plugin.server(self.ctx)
        require(isinstance(server, interface.Server), "the plugin's server() must return a plugin.Server")
        require(server.cpus in ("target", "server"), f"the server's CPUs are the role target or server, not {server.cpus!r}")
        argv = self.ctx.server_argv(server.argv, server.cpus)
        if self.site is not None:
            # Refused before it starts unless its EAL may probe the site's server port alone.
            self.record["eal"] = bare_node.check_eal(self.ctx.native, self.site)
        env = self.ctx.environment(server.env)
        if self.latency_trace is not None:
            env.update(self.latency_trace.env_vars())
        proc, log = self.system.start(argv, "server", env=env, cwd=server.cwd)
        self.serving(proc, log)
        self.record["server"] = dict(argv=argv, pid=proc.pid, cpus=self.ctx.cpus[server.cpus])
        return proc

    def irqs_still_pinned(self):
        """Problems if a pinned IRQ of either VF moved during the client phase."""
        problems = []
        irqs = self.record.get("server_irqs")
        if irqs is not None:
            now = stack_platform.irq_affinity(self.system, irqs["pinned"])
            irqs["after_client"] = now
            problems += [f"server VF IRQ {irq} moved to CPUs {now[irq]} during the client phase (pinned to "
                         f"{pin['cpu']})" for irq, pin in irqs["pinned"].items() if now[irq] != str(pin["cpu"])]
        client = self.record["client_irqs"]
        expected = {irq: [pin["cpu"]] for irq, pin in client["pinned"].items()}
        expected.update({irq: pin["cpus"] for irq, pin in client["async"].items()})
        now = (stack_platform.irq_affinity(self.system, expected) if self.site is None
               else self.client.json("affinity", *expected))
        client["after_client"] = now
        problems += [f"client VF IRQ {irq} moved to CPUs {now[irq]} during the client phase (pinned to "
                     f"{stacks.cpu_list(cpus)})" for irq, cpus in expected.items()
                     if stack_platform.cpu_set(now[irq]) != set(cpus)]
        return problems

    def queues_still_aligned(self, phase):
        """On a bare-metal site, problems if either port's queue map (IRQ CPUs, XPS) is not as it was set up once
        `phase` ran: the map then is queue_map's after_<phase>."""
        if self.site is None:
            return []
        queues = self.record["queue_map"]
        after = dict(client=self.client.json("queues", "--pci", self.client.port["pci"], "--interface",
                                             self.client.port["interface"], "--driver", self.client.port["driver"]))
        if "server" in queues:
            after["server"] = bare_node.server_queues(self.system, self.site)
        queues[f"after_{phase}"] = after
        return [f"the {role} port's queue map changed during the {phase} phase: {queues[role]} -> {rows}"
                for role, rows in after.items() if rows != queues[role]]

    def server_ready(self):
        """Whether the server serves: every owner listens on the plugin's ports, as
        far as the stack's status file tells (stacks.native.unserved), and the
        plugin's own probe answers. A launcher's server is ready as its output says,
        once start_server() returned."""
        if self.launched is not None:
            return True
        status = stack_native.server_status(self.ctx.native)
        self.unserved = stack_native.unserved(status, self.ctx.ports) if status is not None else []
        if self.unserved or not self.plugin.ready(self.ctx):
            return False
        if status is None and (status := stack_native.server_status(self.ctx.native)) is not None:
            self.unserved = stack_native.unserved(status, self.ctx.ports)
        return not self.unserved

    def server_status(self):
        """Record the stopped server's status file, if its stack keeps one, its
        deviations, whether it segmented TCP (None: unknown), its TCP checksum offload and the
        owners' checksum counters (stacks.native.checksum_offload()), the owners' discards by reason
        (stacks.native.drop_counts()) and what their counter "discarded" counts
        (stacks.native.DISCARDED_DEFINITION, as "discarded_definition"), how the owners' shared buffer
        memory was sized (stacks.native.buffer_memory(), against the connections of its configuration) and what they counted of it at the
        counter snapshot (stacks.native.memory_counters()), the buffer sizes each owner ran with and
        where they differ from the guest kernel's (stacks.native.tcp_buffers(), buffer_differences()),
        how the shim took SO_RCVBUF and SO_SNDBUF against the guest kernel's rmem_max and wmem_max
        (stacks.native.socket_buffers(): a mismatch is a problem), the mbufs of each port queue's pool
        (stacks.native.mbufs_per_queue()), each owner's frame budget F (stacks.native.rx_frame_budgets(): a DPDK owner
        without one fails the case), the owners' timer wheel (stacks.native.timer_wheel()) and the packet
        buffers the port ran short of at the counter snapshot
        (stacks.native.snapshot_shortages()), and return its problems."""
        path = self.ctx.native.get("status")
        if not path:
            return []
        status = stack_native.server_status(self.ctx.native)
        # None: the server never wrote it, as one that does not run the stack's library.
        written = status is not None
        self.record["server_status"] = dict(path=path, written=written, status=status)
        self.record["shim_build"] = status["build"] if written else None
        self.record["tso"] = stack_native.tso(status) if written else None
        self.record["buffer_memory"] = stack_native.buffer_memory(status, json.loads(Path(
            self.ctx.native["env"]["NTCP_MUX_CONFIG"]).read_text())["max_connections"]) if written else None
        if written:
            owners = stack_native.tcp_buffers(status)
            self.record["tcp_buffers"] = dict(owners=owners, differences=stack_native.buffer_differences(
                owners, self.record["kernel_buffers"]))
        else:
            self.record["tcp_buffers"] = None
        buffer_problems = []
        if written:
            taken, buffer_problems = stack_native.socket_buffers(status, self.record["kernel_buffers"])
            self.record["socket_buffers"] = taken
        else:
            self.record["socket_buffers"] = None
        token = self.snapshot_token
        self.record["checksum_offload"] = stack_native.checksum_offload(status, token) if written else None
        self.record["discarded_definition"] = stack_native.DISCARDED_DEFINITION if written else None
        self.record["drops"] = stack_native.drop_counts(status, token) if written else None
        self.record["mbufs_per_queue"] = stack_native.mbufs_per_queue(status) if written else None
        self.record["rx_frame_budget"] = stack_native.rx_frame_budgets(status) if written else None
        self.record["timer_wheel"] = stack_native.timer_wheel(status) if written else None
        self.record["buffer_shortages"] = stack_native.snapshot_shortages(
            status, token, "the counter snapshot") if written else None
        self.record["memory"] = stack_native.memory_counters(status, token) if written else None
        self.record["deviations"] = stack_native.status_deviations(status, token) if written else None
        residence = bool(self.ctx.native.get("residence"))
        if residence:
            self.record["residence"] = stack_native.residence_of_status(status, token) if written else None
        return (buffer_problems + stack_native.status_problems(status, token,
                                                               self.ctx.native["lcores"],
                                                               residence, self.ctx.native["autocorking"])
                if written else [])

    def counter_snapshot(self):
        """Before the server of a stack that keeps a status file is stopped, while
        all its owners run: ask them for a snapshot of their counters, which the
        case is judged on (server_status()), and wait until every owner answered
        or NTCP_SNAPSHOT_SECONDS passed. Records each owner's listen backlogs as ntcp
        took them (stacks.native.backlogs), which the owners name only while they run."""
        status = stack_native.server_status(self.ctx.native)
        if status is None:
            # A server without the stack's library writes no status (ntcp-lab's dpdk_echo).
            self.record["counter_snapshot"] = self.record["listen_backlogs"] = None
            return
        token = f"{self.case['name']}-before-stop"
        self.snapshot_token = token
        status, waiting, seconds = stack_native.snapshot(self.ctx.native, token, self.sleep, SNAPSHOT_POLL)
        self.record["counter_snapshot"] = dict(token=token, unanswered=waiting, seconds=seconds)
        self.record["listen_backlogs"] = stack_native.backlogs(status)

    def serve(self):
        proc = self.start_server()
        started, end = time.monotonic(), time.monotonic() + self.budget.ready
        while not self.server_ready():
            require(proc.poll() is None, f"the server exited ({proc.returncode}) before it was ready: "
                    f"{self.server_output()}")
            require(time.monotonic() < end, f"the server was not ready in {self.budget.ready} s"
                    + "".join(f"; {reason}" for reason in self.unserved))
            self.sleep(POLL)
        self.record["steps"]["ready"] = round(time.monotonic() - started, 3)
        started_problems = []
        if self.site is not None:
            started_problems, held = bare_node.started_problems(
                self.system, self.ctx.native, self.site, self.system.session_pids(proc),
                Path(self.ctx.server.log).read_text(errors="replace"),
                (self.record["platform"].get("vfio") or {}).get("group"))
            self.record["eal_started"] = dict(problems=started_problems, **(held or {}))
            require(not started_problems, "; ".join(started_problems))
        before = self.counters()
        reads = self.client_reads()
        with SocketSampler(self.system, lambda: self.ctx.server.proc) as sampler:
            if self.latency_trace is not None and not self.case.get("measure"):
                self.latency_trace.open_window()
                try:
                    result = self.step("client", self.plugin.client, self.ctx)
                finally:
                    self.latency_trace.close_window()
            else:
                result = self.step("client", self.plugin.client, self.ctx)
        after = self.counters()
        problems = []
        drops = client_drops(reads, self.client_reads(), problems)
        problems += self.irqs_still_pinned() + self.queues_still_aligned("client")
        delta = {key: after[key] - before[key] for key in COUNTERS}
        self.record["client_vf"] = dict(before=before, after=after, delta=delta, ethtool=drops["ethtool"])
        self.record["client_tcp"] = dict(namespace=CLIENT_NAMESPACE if self.site is None else None, **drops["tcp"])
        self.record["server_kernel_inet_sockets"] = sampler.maximum
        self.record["socket_samples"] = dict(count=sampler.samples, errors=sampler.errors[-5:])
        problems += [f"client VF {key} did not grow ({before[key]} -> {after[key]})" for key in COUNTERS
                     if delta[key] <= 0]
        if self.stack in stacks.KERNEL_SOCKETS:
            if sampler.maximum < 1:
                problems.append(f"the {self.stack} server held no kernel INET socket while serving")
        elif sampler.maximum:
            problems.append(f"the {self.stack} server held {sampler.maximum} kernel INET sockets while serving")
        if self.case.get("measure"):
            try:
                problems += self.step("measure", self.plugin.measure, self.ctx) or []
                problems += self.queues_still_aligned("measure")
            finally:
                save(self.out / "measure.json", dict(build=self.case.get("build"), diagnostic=self.diagnostic,
                                                     windows=self.windows, results=self.results)
                     | {key: self.case[key] for key in ("profile_point", "profile_counters") if self.case.get(key)})
        if self.ctx.native.get("status"):
            self.step("snapshot", self.counter_snapshot)
        stop = self.plugin.stop if self.launched is None else self.launched.stop
        problems += self.step("stop", stop, self.ctx) or []
        problems += self.server_status()
        if self.latency_trace is not None:
            summary, trace_problems = self.step("latency-trace", self.latency_trace.finish)
            if summary is not None:
                self.record["latency_breakdown"] = summary
            problems += trace_problems
        problems += self.step("verdict", self.plugin.verdict, self.ctx, result) or []
        return problems

    def refuse(self):
        proc = self.start_server()
        served, probes, end = False, 0, time.monotonic() + self.budget.refuse
        while proc.poll() is None and time.monotonic() < end:
            probes += 1
            served = self.plugin.ready(self.ctx) or served
            self.sleep(POLL)
        exited = proc.poll() is not None
        if not exited:
            self.stop_server(SIGKILL, 10)
        record = dict(refused=exited and proc.returncode != 0 and not served, served=served,
                      exit_status=proc.returncode if exited else None, diagnostic=self.server_output(), probes=probes)
        self.record.update(record)
        if self.ctx.native.get("status"):
            # A refusing shim may write no status, or one of owners that never started.
            status = stack_native.server_status(self.ctx.native)
            self.record["shim_build"] = status["build"] if status is not None else None
        problems = [] if record["refused"] else [
            f"the server did not refuse {self.case['owners']} owners: "
            + ("it served" if served else f"exit status {record['exit_status']}" if exited
               else f"still running after {self.budget.refuse} s")]
        problems += self.step("refusal", self.plugin.refusal, self.ctx, record) or []
        return problems

    def start_latency_trace(self, vfs, native):
        trace_tools = self.spec["paths"].get("framework", {}).get("traceTools")
        require(trace_tools, "no traceTools root in this case's guest")
        roles = stacks.roles(self.stack, self.case["native_owners"], self.site)
        cpus = sorted(set(roles.get("target", ())) | set(roles.get("server", ())) | set(roles.get("helper", ())))
        port = (self.spec["plugin"]["ports"] or [0])[0]
        session = latency_trace.LatencyTraceSession(
            system=self.system,
            stack=self.stack,
            work_dir=self.work / "latency-trace",
            out_dir=self.out / "case",
            trace_tools=trace_tools,
            server_interface=vfs["server"]["interface"],
            cpus=cpus,
            port=port,
            sleep=self.sleep,
        )
        session.start()
        self.latency_trace = session

    def execute(self):
        vfs = self.step("identify", self.identify)
        self.step("network", self.network, vfs)
        native = self.step("platform", self.platform if self.launched is None else self.launched.prepare, vfs)
        if self.diagnostic == stacks.LATENCY_BREAKDOWN:
            self.step("latency-trace-start", self.start_latency_trace, vfs, native)
        self.ctx = self.context(vfs, native)
        if self.launched is None:
            self.step("before-daemon", self.plugin.before_daemon, self.ctx)
        self.step("daemon", self.start_daemon, native)
        self.ctx.daemon = self.daemon
        self.step("prepare", self.plugin.prepare, self.ctx)
        problems = self.serve() if self.kind == "serve" else self.refuse()
        self.record["problems"] += problems
        self.record["passed"] = not problems

    # -- the plugin's context ------------------------------------------------

    def in_namespace(self, namespace, argv):
        return self.system.in_namespace(namespace, argv)

    def client_argv(self, argv, cpus):
        """plugin.Context.client_argv: in the client namespace, or on a bare-metal site's client node,
        on `cpus` (the client node's)."""
        if self.site is not None:
            return self.client.wrap(self.system.pinned(cpus, list(argv)))
        return self.system.in_namespace(self.ctx.client_namespace, self.system.pinned(cpus, list(argv)))

    def pinned(self, cpus, argv):
        return self.system.pinned(cpus, argv)

    def framework_script(self, name):
        path = Path(__file__).resolve().parent / name
        require(path.is_file(), f"no framework script {name}")
        return str(path)

    def start(self, argv, name, env=None, cwd=None, stdout=None):
        return self.system.start(argv, name, env=env, cwd=cwd, stdout=stdout)

    def run(self, argv, name, seconds, env=None, check=False, stdout=None):
        return self.system.run(argv, name, seconds, env=env, check=check, stdout=stdout)

    def case_fields(self, fields):
        reserved_names = interface.RESERVED_FIELDS + (("measure",) if self.case.get("measure") else ())
        reserved = sorted(set(fields) & set(reserved_names))
        require(not reserved, f"case.json fields {reserved} belong to the framework")
        json.dumps(fields)
        self.fields.update(fields)
        self.record["fields"] = dict(self.fields)

    @contextmanager
    def measure_window(self, name):
        """plugin.Context.measure_window: the window's CLOCK_REALTIME start and end, once it completes."""
        require(self.case.get("measure"), "this case does not measure")
        require(isinstance(name, str) and name and name not in [w["name"] for w in self.windows],
                f"measure window {name!r}: a name of its own is required")
        start = time.time()
        yield
        self.record_measure_window(name, start, time.time())

    def record_measure_window(self, name, start, end):
        require(self.case.get("measure"), "this case does not measure")
        require(isinstance(name, str) and name and name not in [w["name"] for w in self.windows],
                f"measure window {name!r}: a name of its own is required")
        self.windows.append(dict(name=name, start=start, end=end, clock="CLOCK_REALTIME"))

    def measure_results(self, fields):
        require(self.case.get("measure"), "this case does not measure")
        json.dumps(fields)
        self.results.update(fields)

    def profile(self, name, directory, title, seconds, program, **settings):
        """plugin.Context.profile: the server's processes running `program` and the stack's daemon."""
        require(self.case.get("flamegraphs"), "this case records no flamegraph")
        tools = self.spec["paths"].get("framework", {}).get("profileTools")
        require(tools, "no profileTools root in this case's guest")
        targets = {pid: "server" for pid in self.system.session_pids(self.ctx.server.proc)
                   if profiling.executable(self.system.proc, pid) == program}
        require(targets, f"no {program} process in the server's session")
        if self.daemon is not None:
            require(self.daemon.proc.poll() is None, f"the {self.stack} daemon is not running")
            targets[self.daemon.pid] = "daemon"
        profiler = profiling.Profiler(self.system, tools, self.ctx.cpus["observer"], self.work / "profiles")
        return profiler.record(targets, name, directory, title, seconds, **settings)

    def profile_window(self, name):
        """plugin.Context.profile_window: perf on the owners of a stack that pins them, started."""
        point = self.case.get("profile_point")
        require(point and self.case.get("measure"), "this case runs no profile point")
        require(self.stack in stacks.PINNED_OWNERS, f"{self.stack} does not pin owner k to target CPU k")
        require(self.ctx.server is not None and self.ctx.server.proc.poll() is None, "the server is not running")
        place = f"{PROFILE_DIRECTORY}/{name}"
        binary = profiling.executable_path(self.system.proc, self.ctx.server.pid)
        require(binary, f"the server's executable (pid {self.ctx.server.pid}) is unknown")
        choose = self.ctx.profile_owner
        profile = profiling.WindowProfile(self.system, self.ctx.cpus["observer"], self.ctx.cpus["target"],
                                          None if choose else PROFILE_OWNER, self.out / "case" / place,
                                          self.work / "profiles" / name, binary.name, binary, place, choose=choose,
                                          counters=self.case.get("profile_counters"))
        return profile.start()

    def wait(self, proc, seconds):
        return self.system.wait(proc, seconds)

    def signal(self, proc, sig):
        self.system.signal(proc, sig)

    def stop_server(self, sig=SIGTERM, seconds=None):
        proc = self.ctx.server.proc
        self.system.signal(proc, sig)
        return self.system.wait(proc, seconds or self.budget.stop)

    def restart_server(self, sig=SIGTERM, seconds=None):
        code = self.stop_server(sig, seconds)
        self.start_server()
        return code

    def server_output(self):
        return tail(self.ctx.server.log) if self.ctx and self.ctx.server else ""

    def remaining(self):
        return max(0.0, self.system.cmd.deadline - time.monotonic())

    # -- whole case ----------------------------------------------------------

    def cleanup(self):
        errors = []
        if self.ctx is not None:
            try:
                self.plugin.cleanup(self.ctx)
            except Exception as error:
                errors.append(f"plugin cleanup: {error}")
        errors += self.system.cleanup(self.spec["timeouts"]["cleanup"])
        self.record["cleanup"] = dict(passed=not errors, errors=errors)
        if errors:
            self.record["passed"] = False

    def run_case(self, seconds=None):
        """Run the case within `seconds` (then cleanup) and return its record."""
        for directory in (self.out / "guest", self.out / "case", self.out / "top", self.work):
            directory.mkdir(parents=True, exist_ok=True)
        self.record["guest"] = dict(kernel=os.uname().release)
        try:
            with cancellation(seconds):
                self.execute()
        except BaseException as error:
            self.record.update(passed=False, error=str(error) or type(error).__name__,
                               traceback=traceback.format_exc())
        finally:
            with defer_cancellation():
                try:
                    self.cleanup()
                except Exception as error:
                    self.record.update(passed=False, cleanup=dict(passed=False, errors=[f"cleanup: {error}"]))
                save(self.out / "guest" / "case.json", self.record)
        return self.record


def load_plugin(path):
    """PLUGIN of a guest root's GUEST_MODULE; its directory also holds the plugin's helper modules."""
    path = Path(path)
    require(path.is_absolute() and path.is_file(), f"plugin guest module {path} is missing")
    sys.path.insert(0, str(path.parent))
    module_spec = importlib.util.spec_from_file_location("stackbench_plugin_guest", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    guest_plugin = getattr(module, "PLUGIN", None)
    require(isinstance(guest_plugin, interface.GuestPlugin), f"{path} defines no PLUGIN (a plugin.GuestPlugin)")
    return guest_plugin


def main(spec_path, caladan=None):
    spec = json.loads(Path(spec_path).read_text())
    out = Path(spec.get("out", GUEST_OUT))
    (out / "guest/logs").mkdir(parents=True, exist_ok=True)
    site = spec.get("site")
    os.sched_setaffinity(0, {stacks.OBSERVER if site is None else site["server"]["observer_cpu"]})
    seconds = spec["timeouts"]["guest"]
    commands = process.Commands(out / "guest/logs", time.monotonic() + seconds)
    runner = CaseRunner(spec, System(commands, caladan=caladan), None, out)
    try:
        runner.plugin = load_plugin(spec["plugin"]["module"])
    except Exception as error:
        runner.record.update(error=f"plugin: {error}", cleanup=dict(passed=True, errors=[]))
        save(out / "guest" / "case.json", runner.record)
        return 1
    record = runner.run_case(seconds)
    print(json.dumps({k: record.get(k) for k in ("name", "passed", "error", "problems")}))
    return 0 if record["passed"] else 1


__all__ = ["CaseRunner", "Failure", "System", "load_plugin", "main", "net_sockets"]
