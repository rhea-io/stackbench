"""A case on a bare-metal site (the spec's "site", tests/harness/bare.py): the server node's side.

The case phase (case.py) runs as root on the site's server node instead of a guest. Its server
port is the site's experiment port, a PF named by PCI address and interface in the spec (never
found by enumerating devices); its client is the site's client node, reached over ssh from the
server node (Client): every client command runs there through remote.py's `run`, pinned as in a
guest, and the client node's port, counters, IRQs and /proc come back through remote.py's ops.

Before anything touches either port, check_routes() refuses a site whose control connections do
not leave through the node's control port or leave through an experiment port (the harness's ssh
to the server node, the server node's ssh to the client node, and back): a DPDK process on the
port, or the port's bind to vfio-pci, takes it from the kernel. Both ports must be the site's
(identify(): PCI address, interface, driver, MAC, NUMA node, link speed) and the case's CPUs one
physical core each on the port's NUMA node (topology(), remote.topology()). A DPDK stack's server
starts only once its EAL arguments, as its configuration files give them (stacks.native.eal_argv()),
name exactly the site's server PCI address with its NIC's device arguments and nothing of the
control port's device (stacks.native.check_eal_devices()); once it serves, what it says of its EAL
and the devices its processes hold (RDMA verbs of a bifurcated port, the VFIO group of a bound one)
are checked again (started_problems()).

On a site whose NIC the kernel cannot share with DPDK (stacks.NICS "vfio-pci": i40e, ixgbe), a
DPDK case binds the server port alone to vfio-pci (bind_vfio()), only on the server node and only
with the IOMMU on (never changed here: that is the host's), loading vfio-pci for it if it is not (recorded,
unloaded again after), and binds
it back to its driver at cleanup with its addresses, refusing loud if the netdev does not return
as it was.

What the case changes on either node it records first and sets back at cleanup: the server
port's channels, IRQ affinities and XPS (Linux), its driver (vfio-pci), the client port's channels,
offloads, IRQ affinities and XPS, the hugepages a DPDK stack needs on the port's NUMA node (sysfs, at
run time). Each case records both nodes' host facts (remote.host_facts()) and a `top -H` snapshot
of each at its start.

Each kernel port a case uses has its queues aligned (align_server_queues(), remote.setup_port()):
queue pair q's IRQ on the CPU of the owner or load thread that uses it (the server's owner CPU
q, the client's load CPU q) and tx-q's XPS on that same CPU (and rx-q), checked as read back
and recorded as the case's queue_map. A reply then leaves on the queue whose RX interrupts its
own CPU, where a NIC that steers a flow's RX after its TX (i40e's Flow Director ATR, on by the
driver's default, recorded only) brings the flow back.
"""
import json
import os
import re
from pathlib import Path
import sys
import time

import remote
from process import require
import stacks
from stacks import native as stack_native
from stacks import platform as stack_platform

# The client port's offloads every stack's load runs without (case.CLIENT_OFFLOADS).
TOP = ("top", "-H", "-b", "-n", "1", "-w", "512")
FOREIGN_TOP = 20
VFIO = "vfio-pci"
# How long a port bound back to its driver may take to show its netdev again, and how often it is looked for.
NETDEV_SECONDS = 30
NETDEV_POLL = 0.2
# The server log's lines of the PMD's start a case keeps (the first PMD_LOG_LINES): EAL's and the NIC drivers'.
PMD_LOG = re.compile(r"EAL|i40e|ixgbe|mlx5|FW .*API", re.I)
PMD_LOG_LINES = 200
# The PCI class of a bridge (an IOMMU group may hold one beside the port, bound to pcieport).
BRIDGE_CLASS = "0x0604"


class LocalNode(remote.Node):
    """remote.Node over the case's System (its root and logged commands)."""

    def __init__(self, system):
        super().__init__(system.root, lambda argv, seconds: system.call(argv, argv[0], seconds))


class Client:
    """The site's client node, from the server node: helper ops (json()) and client commands
    (wrap(): remote.py client-run, which ships the files under the case root they name and fetches
    back the ones they change)."""

    def __init__(self, system, site):
        self.system, self.site = system, site
        self.ssh, self.helper = list(site["client"]["ssh"]), list(site["client"]["helper"])
        self.root = str(remote.check_root(site["root"]))
        self.port = dict(pci=site["client"]["pci"], interface=site["client"]["interface"],
                         driver=site["nic"]["driver"])

    def argv(self, op, *args):
        return remote.remote_argv(self.ssh, self.helper, op, *args)

    def json(self, op, *args, seconds=60, stdin=None):
        if stdin is None:
            text = self.system.call(self.argv(op, *args), f"client-{op}", seconds)
        else:
            path = self.system.cmd.log_path(f"client-{op}", "stdin")
            path.write_text(stdin)
            log = self.system.cmd.log_path(f"client-{op}", "stdout")
            with path.open("rb") as source, log.open("xb") as sink:
                self.system.cmd.run(self.argv(op, *args), f"client-{op}", seconds, stdin=source, stdout=sink)
            text = log.read_text()
        return json.loads(text)

    def wrap(self, argv):
        """`argv` run on the client node (pin it first: the CPUs are the client node's)."""
        return [sys.executable, "-B", "-E", "-s", str(Path(remote.__file__).resolve()), "client-run",
                "--ssh", json.dumps(self.ssh), "--helper", json.dumps(self.helper), "--root", self.root,
                "--", *map(str, argv)]

    def connection(self):
        """The server node's ssh to the client node: SSH_CONNECTION as the client node sees it,
        (this node's address, the client node's)."""
        text = self.system.call([*self.ssh, "echo $SSH_CONNECTION"], "client-connection", 60).split()
        require(len(text) == 4, f"the client node's SSH_CONNECTION is {text}")
        return text[0], text[2]


def check_routes(system, site, client):
    """The control routes, each refused unless it leaves through the node's control port (the site's) and
    no function of its experiment port's device: on the server node to the harness (the spec's
    ssh_client) and to the client node; the client node's back to the server node is checked by its
    setup op. Returns their records."""
    node, server = LocalNode(system), site["server"]
    mine, theirs = client.connection()
    return dict(
        harness=remote.control_route(node, site["ssh_client"], server["interface"], server["pci"],
                                     "the harness's ssh to the server node", server["control"]),
        client=remote.control_route(node, theirs, server["interface"], server["pci"],
                                    "the server node's ssh to the client node", server["control"]),
        server_address_seen_by_client=mine)


def identify(system, site, client):
    """Both experiment ports, by the PCI address and interface the site names, bound to its NIC's driver,
    with the site's MAC addresses, on its NUMA nodes and at its link speed."""
    node, server, nic = LocalNode(system), site["server"], site["nic"]
    found = remote.port_identity(node, server["pci"], server["interface"], nic["driver"], server["mac"],
                                 server["numa_node"])
    found["speed_mbps"] = remote.check_speed(node, server["interface"], nic["speed_mbps"])
    found["firmware"] = remote.check_firmware(node, server["interface"], server["firmware"])
    other = client.json("port", "--pci", client.port["pci"], "--interface", client.port["interface"], "--driver",
                        nic["driver"], "--mac", site["client"]["mac"], "--numa-node", site["client"]["numa_node"],
                        "--speed", nic["speed_mbps"], "--firmware", site["client"]["firmware"])
    return dict(server=found, client=other)


def client_cores(site):
    """The client node's roles of remote.topology(): (cores, others)."""
    client = site["client"]
    return dict(load=list(client["load_cpus"])), dict(observer=[client["observer_cpu"]])


def topology(system, site, client):
    """Both nodes' CPUs of the site (remote.topology()): on the server every owner CPU a physical core of
    its own on the port's NUMA node (their SMT siblings idle, whatever the stack) and the observer on
    none of theirs; on the client the load CPUs so, and the observer and IRQ CPUs on none of theirs."""
    server = site["server"]
    cores, others = client_cores(site)
    return dict(server=remote.topology(LocalNode(system), server["numa_node"], dict(owners=list(server["owner_cpus"])),
                                       dict(observer=[server["observer_cpu"]])),
                client=client.json("topology", "--numa-node", site["client"]["numa_node"], "--cores",
                                   json.dumps(cores), "--others", json.dumps(others)))


def interface_address(system, interface):
    """The kernel's IPv4 addresses of `interface`: ["address/prefix"]."""
    found = json.loads(system.call(["ip", "-j", "addr", "show", "dev", interface], "ip-addr"))
    return [f"{entry['local']}/{entry['prefixlen']}" for link in found for entry in link.get("addr_info", [])
            if entry.get("family") == "inet"]


def channels(system, interface):
    return remote.channels(LocalNode(system), interface)


def set_server_channels(system, site, interface, count):
    """The server port's combined channels (a Linux case's queues = owners); the count before is set
    back at cleanup."""
    remote.check_port(interface, site["server"]["interface"])
    before = channels(system, interface)
    system.restorers.append(("server channels", lambda: system.call(
        ["ethtool", "-L", remote.check_port(interface, site["server"]["interface"]), "combined", str(before)],
        "ethtool-queues")))
    system.call(["ethtool", "-L", interface, "combined", str(count)], "ethtool-queues")
    require(channels(system, interface) == count, f"{interface}: not {count} combined channels")
    return dict(before=before, now=count)


def pin_server_irqs(system, site, cpus):
    """The server port's completion IRQs on the owners' CPUs (stacks.platform.pin_queue_irqs, as the site's
    NIC driver names them); every IRQ of the port is set back at cleanup."""
    node, server = LocalNode(system), site["server"]
    before = remote.port_irqs(node, server["pci"])

    def restore():
        for irq, affinity in before.items():
            system.path(f"/proc/irq/{irq}/smp_affinity_list").write_text(f"{affinity}\n")
    system.restorers.append(("server IRQs", restore))
    return dict(before=before, pinned=stack_platform.pin_queue_irqs(system, server["pci"], cpus, site["nic"]["driver"],
                                                                    server["interface"]))


def align_server_queues(system, site, interface, cpus):
    """A Linux case's server port: one queue pair per owner CPU of `cpus` (set_server_channels()), pair q's IRQ
    pinned to cpus[q] (pin_server_irqs()) and tx-q's XPS on that CPU and rx-q (remote.set_xps()), checked as
    read back (remote.check_alignment()). The XPS it had is recorded before the channels change (a driver sets
    its own XPS when they do) and set back after them at cleanup, each queue read back. Returns the channels,
    the IRQs, the XPS before and the queue map."""
    node, server = LocalNode(system), site["server"]
    remote.check_port(interface, server["interface"])
    before = remote.xps_state(node, interface)

    def restore():
        errors = remote.restore_xps(node, interface, server["interface"], before)
        require(not errors, f"server XPS not restored: {errors}")
    system.restorers.append(("server XPS", restore))
    counts = set_server_channels(system, site, interface, len(cpus))
    irqs = pin_server_irqs(system, site, cpus)
    remote.set_xps(node, interface, server["interface"], cpus)
    queues = remote.check_alignment(remote.queue_map(node, server["pci"], interface, site["nic"]["driver"]), cpus,
                                    f"the server port {interface}")
    return dict(channels=counts, irqs=irqs, xps_before=before, queues=queues)


def server_queues(system, site):
    """The server port's queue map now (remote.queue_map())."""
    server = site["server"]
    return remote.queue_map(LocalNode(system), server["pci"], server["interface"], site["nic"]["driver"])


def setup_client(system, client, site, offloads, control):
    """The client port's queues (one per load CPU, the site's irq_cpus), offloads, IRQs and XPS
    (remote.setup_port(), which sets back a setup that fails), its control route checked first, all set back
    at cleanup."""
    cpus = list(site["client"]["irq_cpus"])
    state = client.json("setup", "--pci", client.port["pci"], "--interface", client.port["interface"], "--driver",
                        client.port["driver"], "--queues", len(cpus), "--irq-cpus", stacks.cpu_list(cpus),
                        "--offloads", ",".join(offloads), "--control", control, "--control-interface",
                        site["client"]["control"]["interface"], "--control-pci", site["client"]["control"]["pci"])

    def restore():
        errors = client.json("restore", "--pci", client.port["pci"], "--interface", client.port["interface"],
                             stdin=json.dumps(state["before"]))["errors"]
        require(not errors, f"client port not restored: {errors}")
    system.restorers.append(("client port", restore))
    return state


def write_sysfs(system, path, text):
    """Writes `text` to the sysfs file `path` (bind_vfio()'s default writer)."""
    system.path(path).write_text(text)


def bound_driver(system, pci):
    """The driver the device at `pci` is bound to, None if none."""
    link = system.path(f"/sys/bus/pci/devices/{pci}/driver")
    return Path(os.readlink(link)).name if link.is_symlink() else None


def iommu_group(system, site):
    """The server port's IOMMU group, refused (the IOMMU is the host's to switch on: nothing here changes it)
    unless the IOMMU is on and every other member of the group is unbound, bound to vfio-pci or a bridge:
    vfio-pci takes a group whole, and no device but the port is ever bound here."""
    pci = site["server"]["pci"]
    groups = system.path("/sys/kernel/iommu_groups")
    require(groups.is_dir() and any(groups.iterdir()),
            f"the server node's IOMMU is off (no /sys/kernel/iommu_groups): vfio-pci cannot take {pci}; switching "
            "it on (intel_iommu=on) is the host's decision, not changed here")
    link = system.path(f"/sys/bus/pci/devices/{pci}/iommu_group")
    require(link.is_symlink(), f"{pci} is in no IOMMU group")
    group = Path(os.readlink(link)).name
    members = {}
    for entry in sorted((groups / group / "devices").iterdir()):
        if entry.name == pci:
            continue
        driver = bound_driver(system, entry.name)
        kind = system.path(f"/sys/bus/pci/devices/{entry.name}/class").read_text().strip()
        members[entry.name] = dict(driver=driver, class_=kind)
        require(driver in (None, VFIO) or kind.startswith(BRIDGE_CLASS),
                f"IOMMU group {group} of {pci} also holds {entry.name} (class {kind}) bound to {driver}: vfio-pci "
                "would need it too, and nothing but the experiment port is ever bound")
    return group, members


def bind_vfio(system, site, record, write=write_sysfs, sleep=time.sleep):
    """Binds the server port, and nothing else, to vfio-pci for a DPDK case on a site whose NIC the kernel
    cannot share (stacks.NICS "vfio-pci"), after checking that this is the server node (the port holds the
    site's server address and MAC), that the harness's control route leaves through the control port, not
    this one, and that the IOMMU is on (iommu_group()); vfio-pci is loaded if it is not (and unloaded at
    cleanup). What it was (driver, addresses, MTU, link state) is recorded in `record` first; at cleanup the
    port goes back to its driver, its netdev must return under its name, up, with its addresses (set again
    with `ip addr replace`), and anything short of that fails loud. Writes go through `write` (sysfs)."""
    server = site["server"]
    pci, interface = server["pci"], server["interface"]
    require(site["nic"]["dpdk"] == VFIO, f"site {site['site']}'s NIC {site['nic']['driver']} is not bound to vfio-pci")
    control = server["control"]["pci"]
    require(not remote.same_device(pci, control),
            f"refusing to bind {pci}: a function of the control port's device {control}")
    node = LocalNode(system)
    identity = remote.port_identity(node, pci, interface, site["nic"]["driver"], server["mac"], server["numa_node"])
    addresses = interface_address(system, interface)
    require(f"{server['address']}/{site['prefix']}" in addresses,
            f"{interface} has the addresses {addresses}, not the server's {server['address']}: not the server node")
    route = remote.control_route(node, site["ssh_client"], interface, pci, "the harness's ssh, before the bind",
                                 server["control"])
    group, members = iommu_group(system, site)
    # vfio-pci is the one module a case may load (and only here, on the server node, for its bind), unloaded
    # again at cleanup if it was not loaded before
    loaded = system.path(f"/sys/bus/pci/drivers/{VFIO}").is_dir()
    module = dict(loaded_before=loaded, loaded=False)
    if not loaded:
        system.call(["modprobe", "vfio-pci"], "modprobe-vfio-pci")
        require(system.path(f"/sys/bus/pci/drivers/{VFIO}").is_dir(), "vfio-pci is not loaded after modprobe")
        module["loaded"] = True

        def unload():
            system.call(["modprobe", "-r", "vfio-pci"], "modprobe-r-vfio-pci")
            require(not system.path(f"/sys/bus/pci/drivers/{VFIO}").is_dir(), "vfio-pci is still loaded")
        system.restorers.append(("vfio-pci module", unload))
    link = json.loads(system.call(["ip", "-j", "link", "show", "dev", interface], "ip-link"))[0]
    override = system.path(f"/sys/bus/pci/devices/{pci}/driver_override").read_text().strip()
    before = dict(pci=pci, interface=interface, driver=identity["driver"], mac=identity["mac"], addresses=addresses,
                  mtu=link["mtu"], up="UP" in link.get("flags", []), driver_override=override)
    record["vfio"] = dict(before=before, group=group, group_members=members, control_route=route, module=module,
                          bound=False)
    require(override in ("", "(null)"), f"{pci} has the driver_override {override!r} already")

    def restore():
        if bound_driver(system, pci) == VFIO:
            write(system, f"/sys/bus/pci/drivers/{VFIO}/unbind", pci)
        write(system, f"/sys/bus/pci/devices/{pci}/driver_override", "\n")
        if bound_driver(system, pci) is None:
            write(system, f"/sys/bus/pci/drivers/{before['driver']}/bind", pci)
        driver = bound_driver(system, pci)
        require(driver == before["driver"], f"{pci} is bound to {driver}, not back to {before['driver']}")
        end = time.monotonic() + NETDEV_SECONDS
        while not system.path(f"/sys/bus/pci/devices/{pci}/net/{interface}").is_dir():
            require(time.monotonic() < end, f"{pci} bound to {driver} shows no netdev {interface} in "
                    f"{NETDEV_SECONDS} s")
            sleep(NETDEV_POLL)
        system.call(["ip", "link", "set", "dev", remote.check_port(interface, server["interface"]), "mtu",
                     str(before["mtu"])] + (["up"] if before["up"] else []), "ip-link-restore")
        for address in before["addresses"]:
            system.call(["ip", "addr", "replace", address, "dev", interface], "ip-addr-restore")
        now = interface_address(system, interface)
        require(sorted(now) == sorted(before["addresses"]),
                f"{interface} came back with the addresses {now}, not {before['addresses']}")
        identity_now = remote.port_identity(node, pci, interface, before["driver"], before["mac"])
        record["vfio"]["restored"] = dict(driver=identity_now["driver"], addresses=now)
    system.restorers.append((f"{pci} back to {before['driver']}", restore))
    write(system, f"/sys/bus/pci/devices/{pci}/driver_override", VFIO)
    write(system, f"/sys/bus/pci/devices/{pci}/driver/unbind", pci)
    write(system, f"/sys/bus/pci/drivers/{VFIO}/bind", pci)
    driver = bound_driver(system, pci)
    require(driver == VFIO, f"{pci} is bound to {driver}, not {VFIO}")
    require(system.path(f"/dev/vfio/{group}").exists(), f"/dev/vfio/{group} is missing after binding {pci}")
    record["vfio"]["bound"] = True
    return record["vfio"]


def reserve_hugepages(stack, system, record, numa_node, more=None):
    """The hugepages stacks.HUGEPAGES gives the stack and the server's own <more>, reserved at run time on the port's
    NUMA node (sysfs nr_hugepages of node<N>; a guest's come from its kernel parameters), each count set back at
    cleanup, and mounted (stacks.HUGEPAGE_MOUNTS)."""
    for size, count in sorted(stacks.hugepages(stack, more).items()):
        path = system.path(f"/sys/devices/system/node/node{numa_node}/hugepages/hugepages-{size}kB/nr_hugepages")
        before = int(path.read_text())

        def restore(path=path, before=before):
            path.write_text(f"{before}\n")
            require(int(path.read_text()) == before, f"{path} not back at {before}")
        system.restorers.append((f"{size} kB hugepages", restore))
        path.write_text(f"{count}\n")
        now = int(path.read_text())
        require(now == count, f"{now} of {count} {size} kB hugepages reserved on NUMA node {numa_node} "
                "(fragmented memory?)")
        system.mount_hugetlbfs(stacks.HUGEPAGE_MOUNTS[size], size)
        record.setdefault("hugepages", {})[str(size)] = dict(count=count, before=before, numa_node=numa_node,
                                                             mount=stacks.HUGEPAGE_MOUNTS[size], runtime=True)


def eal_guard(site):
    """check_eal_devices()'s device arguments and control port of the site's server."""
    return dict(devargs=stacks.NICS[site["nic"]["driver"]]["devargs"], control=site["server"]["control"]["pci"])


def check_eal(native, site):
    """Refuses a DPDK stack's server whose EAL would probe anything but the site's server port with its NIC's
    device arguments, or name the control port's device: its argument vector as its configuration files give
    it (stacks.native.eal_argv()). Returns its record (None for Linux)."""
    argv = stack_native.eal_argv(native)
    if argv is None:
        return None
    guard = eal_guard(site)
    device = stack_native.check_eal_devices(argv, site["server"]["pci"], f"{native['stack']}'s EAL arguments",
                                            guard["devargs"], guard["control"])
    return dict(argv=argv, device=device, pci=site["server"]["pci"], **guard)


def started_problems(system, native, site, pids, log_text, group=None):
    """Once a DPDK stack's server serves: what it says of its EAL (stacks.native.started_eal_problems()) and
    the devices its processes hold: on a bifurcated port the RDMA devices, the site's server port alone; on a
    port bound to vfio-pci the VFIO groups, its `group` alone."""
    if stack_native.eal_argv(native) is None:
        return [], None
    status = stack_native.server_status(native)
    guard = eal_guard(site)
    problems = stack_native.started_eal_problems(native, status, log_text, site["server"]["pci"], guard["devargs"],
                                                 guard["control"])
    port = None
    if native["stack"] == "ntcp":
        # What the port offers, as ntcp found it (its status: the PMD, each member's TCP segmentation, e.g. i40e's
        # allow_psh false: PSH and FIN segments leave unsegmented).
        pmd = stacks.NICS[site["nic"]["driver"]]["pmd"]
        port = dict(driver=(status or {}).get("driver"), tso=(status or {}).get("tso"),
                    checksum_offload=(status or {}).get("checksum_offload"),
                    tcp_segmentation=[member.get("tcp_segmentation") for member in (status or {}).get("members", [])])
        if port["driver"] != pmd:
            problems.append(f"ntcp's port is served by {port['driver']!r}, not {site['nic']['driver']}'s PMD {pmd!r}")
        # Every NIC a site may have offers both (stacks.NICS): one the port did not take is a broken start.
        checksums = port["checksum_offload"] or {}
        if not (port["tso"] or {}).get("active") or not (checksums.get("rx") and checksums.get("tx")):
            problems.append(f"ntcp's port took TSO {port['tso']} and checksum offload {checksums}: not all of them")
    # The PMD's own lines of its start (i40e's firmware and API versions among them), verbatim.
    port = dict(port or {}, pmd_log=[line for line in log_text.splitlines()
                                     if PMD_LOG.search(line)][:PMD_LOG_LINES])
    if site["nic"]["dpdk"] == VFIO:
        held = stack_native.vfio_groups(system.proc, pids)
        groups = sorted({found for listed in held.values() for found in listed})
        if groups != [group]:
            problems.append(f"the server's processes hold the VFIO groups {groups}, not only {group}")
        return problems, dict(vfio={str(pid): found for pid, found in held.items()}, groups=groups, port=port)
    held = stack_native.uverbs_devices(system.proc, system.path("/sys"), pids)
    devices = sorted({pci for found in held.values() for pci in found})
    if devices != [site["server"]["pci"]]:
        problems.append(f"the server's processes hold the RDMA devices of {devices}, not only {site['server']['pci']}")
    return problems, dict(uverbs={str(pid): found for pid, found in held.items()}, devices=devices, port=port)


def facts(system, site, client):
    """Both nodes' host facts (remote.host_facts()) and a top -H snapshot of each (logs)."""
    driver = site["nic"]["driver"]
    server = remote.host_facts(LocalNode(system), site["server"]["interface"], site["server"]["pci"], driver)
    system.call(list(TOP), "server-top")
    other = client.json("facts", "--interface", client.port["interface"], "--pci", client.port["pci"], "--driver",
                        driver)
    system.call(client.wrap(TOP), "client-top", 60)
    return dict(server=server, client=other)


def siblings(system, cpus):
    """The SMT siblings of `cpus` on the server node (thread_siblings_list), `cpus` among them."""
    found = set()
    for cpu in cpus:
        found |= stack_platform.cpu_set(
            system.path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list").read_text().strip())
    return sorted(found)


def foreign(before, after, cpus, excluded):
    """The threads of `after` (remote.all_threads()) outside the processes `excluded` that ran on `cpus`
    (by their CPU at the end) between `before` and `after`: per CPU their run time, and the busiest
    FOREIGN_TOP of them (comm, pid, tid, cpu, run_ns). A thread that appeared counts from its start."""
    old = {(row["pid"], row["tid"]): row["run_ns"] for row in before}
    rows = [dict(row, run_ns=row["run_ns"] - old.get((row["pid"], row["tid"]), 0)) for row in after
            if row["pid"] not in excluded and row["cpu"] in cpus]
    rows = [row for row in rows if row["run_ns"] > 0]
    per_cpu = {str(cpu): sum(row["run_ns"] for row in rows if row["cpu"] == cpu) for cpu in cpus}
    return dict(cpus=list(cpus), by="last_cpu", run_ns=per_cpu, total_ns=sum(per_cpu.values()),
                threads=sorted(rows, key=lambda row: -row["run_ns"])[:FOREIGN_TOP])


def load_pids(threads):
    """The client node's load processes: those whose main thread's comm starts with xylem."""
    return {row["pid"] for row in threads if row["pid"] == row["tid"] and row["comm"].startswith("xylem")}


__all__ = ["Client", "align_server_queues", "bind_vfio", "check_eal", "check_routes", "facts", "foreign", "identify",
           "interface_address", "load_pids", "pin_server_irqs", "reserve_hugepages", "server_queues",
           "set_server_channels", "setup_client", "siblings", "started_problems", "topology"]
