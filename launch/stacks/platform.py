"""Per-stack guest platform setup, done through the case phase's guest system.

The guest object (tests/guest/agent/case.py System) runs the commands and owns
every resource it creates, which its cleanup releases in reverse order:
    call(argv, name)            bounded command, returns its output
    path(text)                  the guest path (tests use a temporary root)
    add_namespace(name)         a new network namespace
    mount_hugetlbfs(path, kib)  a hugetlbfs mount (files created in it are removed)
    load_caladan(modules)       Caladan's fake_idle and ksched (unloaded ksched first)

It also reads what the case records of the VFs: their offload state
(offload_state(), read-only) and, for a kernel stack's server, pins the
server VF's completion IRQs to the owners' CPUs (pin_queue_irqs()); for every stack it
pins the client VF's IRQs to the load's CPUs, or round robin to the CPUs a plugin
chose (pin_client_irqs()).
"""
import json
import re

from . import (DPDK, HUGEPAGE_MOUNTS, PREFIX, RDMA_MODULES, SERVER_ADDRESS, StackError, cpu_list,
               hugepages as stack_hugepages, native_owners, require)
from .native import MTCP_NAMESPACE, MTCP_PORT

GVISOR_OFFLOADS = ("lro",)
OFFLOAD_FEATURES = {"tso": "tcp-segmentation-offload", "gso": "generic-segmentation-offload",
                    "gro": "generic-receive-offload", "lro": "large-receive-offload", "tx": "tx-checksumming"}
CALADAN_SYSCTLS = ("vm.max_map_count=16777216", "kernel.shm_rmid_forced=1")
# A /proc/interrupts line of an mlx5 completion vector: IRQ, channel, PCI address.
COMPLETION_IRQ = re.compile(r"^\s*(\d+):.*\smlx5_comp(\d+)@pci:(\S+)\s*$")
# A /proc/interrupts line of an mlx5 async vector: IRQ, its name, PCI address.
ASYNC_IRQ = re.compile(r"^\s*(\d+):.*\s(mlx5_async\d+)@pci:(\S+)\s*$")
# How the kernel driver of a bare-metal site's NIC (stacks.NICS) names its port's IRQs (/proc/interrupts' last
# word), for the port at {pci} whose netdev is {interface}: a queue's (channel k's, the group) and the port's one
# other vector (mlx5's async one; i40e's misc one, i40e_vsi_request_irq_msix and i40e_setup_misc_vector; ixgbe's
# link vector, named as the netdev). i40e requests no IRQ of a vector without a queue.
IRQ_NAMES = {"mlx5_core": (r"mlx5_comp(\d+)@pci:{pci}", r"mlx5_async\d+@pci:{pci}"),
             "i40e": (r"i40e-{interface}-TxRx-(\d+)", r"i40e-{pci}:misc"),
             "ixgbe": (r"{interface}-TxRx-(\d+)", r"{interface}")}


def offloads_off(guest, interface, offloads, prefix=()):
    """Turn the offloads off and verify ethtool reports each one off."""
    arguments = [word for offload in offloads for word in (offload, "off")]
    guest.call([*prefix, "ethtool", "-K", interface, *arguments], "ethtool-offloads")
    features = guest.call([*prefix, "ethtool", "-k", interface], "ethtool-features")
    for offload in offloads:
        feature = OFFLOAD_FEATURES[offload]
        require(re.search(rf"^{feature}: off(?: \[fixed\])?$", features, re.M),
                f"{interface}: {feature} is not off")


def offload_state(guest, interface, prefix=()):
    """What `ethtool -k <interface>` reports (in a namespace through <prefix>):
    {feature: state}, the state as printed ('on', 'off [fixed]', ...). Read-only."""
    text = guest.call([*prefix, "ethtool", "-k", interface], "ethtool-features")
    features = {}
    for line in text.splitlines():
        name, separator, state = line.strip().partition(":")
        if separator and state.strip() and not line.startswith("Features for"):
            features[name] = state.strip()
    require(features, f"{interface}: ethtool -k reported no feature")
    return features


def msi_vectors(guest, pci):
    """The MSI vectors (IRQs) of the device at <pci>, from its msi_irqs."""
    msi = guest.path(f"/sys/bus/pci/devices/{pci}/msi_irqs")
    require(msi.is_dir(), f"{pci} has no msi_irqs")
    return {int(entry.name) for entry in msi.iterdir()}


def irq_names(driver, pci, interface):
    """IRQ_NAMES of <driver> for the port at <pci> with netdev <interface>: (queue, other) regexes of a whole
    IRQ name, the queue's with the channel as its group."""
    require(driver in IRQ_NAMES, f"no IRQ naming known of driver {driver!r} (only {', '.join(IRQ_NAMES)})")
    return tuple(re.compile(pattern.format(pci=re.escape(pci), interface=re.escape(interface or "")))
                 for pattern in IRQ_NAMES[driver])


def named_irqs(guest, pci, pattern):
    """(IRQ, name, match) of each /proc/interrupts line whose action name (its last word) <pattern> matches
    whole, each one of the MSI vectors of the device at <pci>."""
    vectors = msi_vectors(guest, pci)
    found = []
    for line in guest.path("/proc/interrupts").read_text().splitlines():
        words = line.split()
        if len(words) < 2 or not words[0][:-1].isdecimal() or not words[0].endswith(":"):
            continue
        match = pattern.fullmatch(words[-1])
        if match:
            irq = int(words[0][:-1])
            require(irq in vectors, f"{pci}: IRQ {irq} ({words[-1]}) is not one of its MSI vectors")
            found.append((irq, words[-1], match))
    return found


def completion_irqs(guest, pci, driver="mlx5_core", interface=None):
    """The completion (queue) IRQs of the device at <pci>, {channel: IRQ}, from
    /proc/interrupts, each one of the device's MSI vectors (its msi_irqs) and
    their channels numbered 0 to n-1: mlx5's (the guest's VFs) or, on a
    bare-metal site, its NIC driver's (IRQ_NAMES; i40e and ixgbe name them by
    the netdev <interface>)."""
    if driver != "mlx5_core":
        found = {}
        for irq, name, match in named_irqs(guest, pci, irq_names(driver, pci, interface)[0]):
            channel = int(match.group(1))
            require(channel not in found, f"{pci}: {name} on IRQs {found.get(channel)} and {irq}")
            found[channel] = irq
        require(found, f"{pci}: no {driver} queue IRQ of {interface} in /proc/interrupts")
        require(sorted(found) == list(range(len(found))),
                f"{pci}: completion channels {sorted(found)} are not 0 to {len(found) - 1}")
        return found
    vectors = msi_vectors(guest, pci)
    found = {}
    for line in guest.path("/proc/interrupts").read_text().splitlines():
        match = COMPLETION_IRQ.match(line)
        if not match or match.group(3) != pci:
            continue
        irq, channel = int(match.group(1)), int(match.group(2))
        require(irq in vectors, f"{pci}: IRQ {irq} (mlx5_comp{channel}) is not one of its MSI vectors")
        require(channel not in found, f"{pci}: mlx5_comp{channel} on IRQs {found.get(channel)} and {irq}")
        found[channel] = irq
    require(found, f"{pci}: no mlx5_comp IRQ in /proc/interrupts")
    require(sorted(found) == list(range(len(found))),
            f"{pci}: completion channels {sorted(found)} are not 0 to {len(found) - 1}")
    return found


def pin_queue_irqs(guest, pci, cpus, driver="mlx5_core", interface=None):
    """Pin the completion IRQs of the device at <pci> (completion_irqs() of
    <driver>) to <cpus>, one per queue: mlx5e's channel i completes on vector
    i, so vector k goes to cpus[k % len(cpus)], those beyond the queues too
    (mlx5 allocates vectors per CPU, not per channel). Each write is read
    back; any mismatch, or fewer vectors than queues, fails. Returns {IRQ:
    {channel, cpu}}."""
    irqs = completion_irqs(guest, pci, driver, interface)
    require(len(irqs) >= len(cpus), f"{pci}: {len(irqs)} completion IRQs for {len(cpus)} queues")
    pinned = {}
    for channel, irq in sorted(irqs.items()):
        cpu = cpus[channel % len(cpus)]
        pin_irq(guest, irq, f"mlx5_comp{channel}" if driver == "mlx5_core" else f"{driver} channel {channel}", [cpu])
        pinned[str(irq)] = dict(channel=channel, cpu=cpu)
    return pinned


def async_irq(guest, pci, driver="mlx5_core", interface=None):
    """The one mlx5 async IRQ of the device at <pci>, (IRQ, name), one of its MSI vectors; of another
    <driver>, its one other vector (IRQ_NAMES)."""
    if driver != "mlx5_core":
        found = [(irq, name) for irq, name, _ in named_irqs(guest, pci, irq_names(driver, pci, interface)[1])]
        require(len(found) == 1, f"{pci}: {driver} other IRQs {found} in /proc/interrupts, not one")
        return found[0]
    vectors = msi_vectors(guest, pci)
    found = [(int(match.group(1)), match.group(2)) for match in map(ASYNC_IRQ.match,
                                                                     guest.path("/proc/interrupts").read_text().splitlines())
             if match and match.group(3) == pci]
    require(len(found) == 1, f"{pci}: mlx5 async IRQs {found} in /proc/interrupts, not one")
    (irq, name), = found
    require(irq in vectors, f"{pci}: IRQ {irq} ({name}) is not one of its MSI vectors")
    return irq, name


def pin_client_irqs(guest, pci, cpus, round_robin=False):
    """Pin the IRQs of the client VF at <pci> to the load's <cpus>: completion vector k
    (channel k) to cpus[k], as many vectors as CPUs, else it fails; with <round_robin>
    to cpus[k % len(cpus)], at least as many vectors as CPUs. Its async vector to all
    of <cpus>. Each write is read back. Returns ({IRQ: {name, channel, cpu}}, {IRQ: {name,
    cpus}}) of the completion and the async vectors."""
    irqs = completion_irqs(guest, pci)
    if round_robin:
        require(cpus and len(irqs) >= len(cpus), f"{pci}: {len(irqs)} completion IRQs for CPUs {cpus}")
    else:
        require(len(irqs) == len(cpus), f"{pci}: {len(irqs)} completion IRQs for {len(cpus)} load CPUs {cpus}")
    pinned = {}
    for channel, irq in sorted(irqs.items()):
        cpu = cpus[channel % len(cpus)]
        pin_irq(guest, irq, f"mlx5_comp{channel}", [cpu])
        pinned[str(irq)] = dict(name=f"mlx5_comp{channel}@pci:{pci}", channel=channel, cpu=cpu)
    irq, name = async_irq(guest, pci)
    pin_irq(guest, irq, name, cpus)
    return pinned, {str(irq): dict(name=f"{name}@pci:{pci}", cpus=list(cpus))}


def pin_irq(guest, irq, name, cpus):
    """Write <cpus> to IRQ <irq>'s (<name>) smp_affinity_list and read it back: it must
    name exactly <cpus>."""
    text = cpu_list(cpus)
    path = guest.path(f"/proc/irq/{irq}/smp_affinity_list")
    try:
        path.write_text(f"{text}\n")
        now = path.read_text().strip()
    except OSError as error:
        raise StackError(f"IRQ {irq} ({name}): pinning to CPU{'s' if len(cpus) > 1 else ''} {text}: {error}") from None
    require(cpu_set(now) == set(cpus), f"IRQ {irq} ({name}): smp_affinity_list is {now!r} after writing {text}")


def cpu_set(text):
    """The CPUs of a CPU list as the kernel prints it ('0-2,5')."""
    cpus = set()
    for part in text.split(","):
        first, _, last = part.partition("-")
        require(first.isdecimal() and (last.isdecimal() or not last), f"unreadable CPU list {text!r}")
        cpus.update(range(int(first), int(last or first) + 1))
    return cpus


def irq_affinity(guest, irqs):
    """The smp_affinity_list of each IRQ in <irqs>: {IRQ: CPU list as the kernel prints it}."""
    return {irq: guest.path(f"/proc/irq/{irq}/smp_affinity_list").read_text().strip() for irq in irqs}


def server_interface(stack, owners, guest, interface):
    """The server VF's queues and offloads, while it still has its kernel address."""
    guest.call(["ethtool", "-L", interface, "combined", str(native_owners(stack, owners))], "ethtool-queues")
    if stack == "gvisor":
        # TSO, GSO and GRO stay as they are, as with the authors' sandbox. LRO names the size of the
        # packets it joined only as an average (mlx5), and the stack reckons with that size.
        offloads_off(guest, interface, GVISOR_OFFLOADS)


def hugepages(stack, guest, record, more=None):
    """Check the pages the case's kernel parameters reserved, the application's own <more> among them, and
    mount them."""
    for size, count in sorted(stack_hugepages(stack, more).items()):
        path = guest.path(f"/sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages")
        reserved = int(path.read_text())
        require(reserved == count, f"{reserved} guest {size} kB hugepages reserved, {count} expected")
        guest.mount_hugetlbfs(HUGEPAGE_MOUNTS[size], size)
        record.setdefault("hugepages", {})[str(size)] = dict(count=count, mount=HUGEPAGE_MOUNTS[size])


def discovery_namespace(guest, interface, mac, record):
    """mTCP finds its port by name, address and MAC in its namespace: a dummy
    interface carries them, and the VF, without a kernel address, joins it."""
    namespace = MTCP_NAMESPACE
    guest.add_namespace(namespace)
    for tail in (["link", "set", "lo", "up"], ["link", "add", MTCP_PORT, "type", "dummy"],
                 ["link", "set", MTCP_PORT, "address", mac], ["addr", "add", f"{SERVER_ADDRESS}/{PREFIX}", "dev", MTCP_PORT],
                 ["link", "set", MTCP_PORT, "up"]):
        guest.call(["ip", "-n", namespace, *tail], "mtcp-namespace")
    guest.call(["ip", "link", "set", interface, "netns", namespace], "mtcp-namespace")
    # Moving a netdev resets its IPv6 configuration: disable it before link-up.
    guest.call(["ip", "netns", "exec", namespace, "sysctl", "-w", f"net.ipv6.conf.{interface}.disable_ipv6=1"],
               "mtcp-namespace")
    guest.call(["ip", "-n", namespace, "addr", "flush", "dev", interface], "mtcp-namespace")
    guest.call(["ip", "-n", namespace, "link", "set", interface, "up"], "mtcp-namespace")
    addresses = json.loads(guest.call(["ip", "-n", namespace, "-j", "addr", "show", "dev", interface], "mtcp-namespace"))
    require(not any(entry.get("addr_info") for entry in addresses), f"{interface} keeps a kernel address in {namespace}")
    record["namespace"] = namespace


def setup(stack, owners, guest, interface, mac, paths, record, more=None):
    """The stack's platform after the reachability check and the removal of the
    server VF's kernel address: RDMA modules for DPDK stacks, the hugepages (with the
    application's own, <more>), mTCP's discovery namespace, Caladan's modules."""
    if stack in DPDK:
        for module in RDMA_MODULES:
            guest.call(["modprobe", module], "modprobe")
        require(list(guest.path("/dev/infiniband").glob("uverbs*")), "no RDMA userspace verbs device")
        record["rdma_modules"] = list(RDMA_MODULES)
    hugepages(stack, guest, record, more)
    if stack == "mtcp":
        discovery_namespace(guest, interface, mac, record)
    if stack == "caladan":
        modules = paths.get("caladanModules")
        require(modules, "caladan needs tests.caladanModules in the guest")
        guest.load_caladan(modules)
        guest.call(["sysctl", "-w", *CALADAN_SYSCTLS], "sysctl")
        record["caladan"] = dict(modules=modules, sysctls=list(CALADAN_SYSCTLS))
