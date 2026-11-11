"""The host: the PF given by --pf, its admission and profile, the hardware lock.

probe() reads sysfs only (the unprivileged phase runs it before building, the
privileged one again before every lease) and refuses, naming the failed
requirement, before anything is written:
  an mlx5 PF (driver mlx5_core, vendor 0x15b3) with SR-IOV, at least two VFs
  supported and none present (foreign VFs are never adopted), an IOMMU group,
  VFIO not in its unsafe no-IOMMU mode, /dev/kvm, VMX or SVM, and the free
  1 GiB hugepages one guest needs. The result is the run's host profile.
measure_admission() admits a run that measures (--measure), reading /proc and
sysfs only, before any lease.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import stat

from .measure import VCPU_THREAD, cpu_list, parse_cpu_list, status_field
from .process import require

SCHEMA = "stackbench-tests-host-v1"
SYSFS = Path("/sys")
PF_DRIVER = "mlx5_core"
MLX5_VENDOR = "0x15b3"
VFS = 2
LOCK_DIRECTORY = Path("/run/lock")
BDF = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")
INTERFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
HUGEPAGES = "kernel/mm/hugepages"
HUGEPAGES_1G = "hugepages-1048576kB"
HUGEPAGE_COUNTS = ("nr_hugepages", "free_hugepages", "resv_hugepages", "surplus_hugepages")
UNSAFE_NOIOMMU = "module/vfio/parameters/enable_unsafe_noiommu_mode"


def read(path):
    return Path(path).read_text().strip()


def resolve_pf(name, sysfs=SYSFS):
    """The PCI device directory of --pf (an interface name or a PCI address)."""
    if isinstance(name, str) and BDF.match(name):
        device = sysfs / "bus/pci/devices" / name
    else:
        require(isinstance(name, str) and INTERFACE.match(name), f"--pf {name!r} is neither an interface nor a PCI address")
        device = sysfs / "class/net" / name / "device"
    require(device.exists(), f"--pf {name}: no such network interface or PCI device")
    return device.resolve()


def interface_of(device):
    names = sorted(p.name for p in (device / "net").iterdir()) if (device / "net").is_dir() else []
    require(len(names) == 1, f"PF {device.name} has network interfaces {names}, not one")
    return names[0]


def unsafe_noiommu(sysfs=SYSFS):
    path = sysfs / UNSAFE_NOIOMMU
    return path.exists() and read(path) not in ("N", "0")


def hugepage_snapshot(sysfs=SYSFS):
    """{pool: {nr, free, resv, surplus}} of every host hugepage pool."""
    pools = sysfs / HUGEPAGES
    return {pool.name: {key: int(read(pool / key)) for key in HUGEPAGE_COUNTS}
            for pool in sorted(pools.iterdir()) if pool.name.startswith("hugepages-")}


def hugepages_restored(before, after):
    """Pool sizes never change; the 1 GiB pool's free and reserved pages are back."""
    if set(before) != set(after):
        return False
    for pool, counts in before.items():
        keys = HUGEPAGE_COUNTS if pool == HUGEPAGES_1G else ("nr_hugepages", "surplus_hugepages")
        if any(after[pool][key] != counts[key] for key in keys):
            return False
    return True


def probe(pf, pages, sysfs=SYSFS, proc=Path("/proc"), dev=Path("/dev")):
    """Admit the host for a matrix of VMs with `pages` 1 GiB pages each; returns the profile."""
    device = resolve_pf(pf, sysfs)
    bdf = device.name
    require(BDF.match(bdf), f"--pf {pf} resolves to {bdf}, not a PCI device")
    driver = (device / "driver").resolve().name if (device / "driver").exists() else None
    require(driver == PF_DRIVER, f"PF {bdf} is bound to {driver}, not {PF_DRIVER}: an mlx5 PF is required")
    vendor, product = read(device / "vendor"), read(device / "device")
    require(vendor == MLX5_VENDOR, f"PF {bdf} vendor {vendor} is not Mellanox ({MLX5_VENDOR}): an mlx5 PF is required")
    require(not (device / "physfn").exists(), f"{bdf} is a VF, not a PF")
    require((device / "sriov_totalvfs").exists(), f"PF {bdf} has no SR-IOV capability")
    total = int(read(device / "sriov_totalvfs"))
    require(total >= VFS, f"PF {bdf} supports {total} VFs, {VFS} are required")
    present = int(read(device / "sriov_numvfs"))
    require(present == 0, f"PF {bdf} already has {present} VFs; refusing to adopt VFs this run did not create")
    require((device / "iommu_group").exists(), f"PF {bdf} has no IOMMU group: the IOMMU is off")
    require(not unsafe_noiommu(sysfs), "VFIO runs in its unsafe no-IOMMU mode")
    kvm = dev / "kvm"
    require(kvm.exists() and stat.S_ISCHR(kvm.stat().st_mode), f"{kvm} is missing: KVM is required")
    flags = set()
    for line in (proc / "cpuinfo").read_text().splitlines():
        if line.startswith("flags"):
            flags.update(line.split(":", 1)[1].split())
    virtualization = "vmx" if "vmx" in flags else "svm" if "svm" in flags else None
    require(virtualization, "the CPU has neither VMX nor SVM")
    snapshot = hugepage_snapshot(sysfs)
    require(HUGEPAGES_1G in snapshot, "the host has no 1 GiB hugepage pool")
    pool = snapshot[HUGEPAGES_1G]
    available = pool["free_hugepages"] - pool["resv_hugepages"]
    require(available >= pages, f"{pages} free 1 GiB hugepages required, {available} available")
    interface = interface_of(device)
    numa = device / "numa_node"
    return dict(schema=SCHEMA, pf=dict(requested=pf, bdf=bdf, interface=interface, vendor=vendor, device=product,
                                       driver=driver, sriov_totalvfs=total, iommu_group=(device / "iommu_group").resolve().name,
                                       numa_node=int(read(numa)) if numa.exists() else None),
                kvm=str(kvm), virtualization=virtualization, hugepages_1g=pool, guest_pages=pages,
                host_kernel=os.uname().release)


def measure_admission(profile, measure, pages, sysfs=SYSFS, proc=Path("/proc")):
    """Refuse a measure run, naming the cause, unless every listed CPU (the vCPUs' and the
    emulator's) is online, listed once and on the PF's NUMA node, no other process's
    'CPU n/KVM' thread is pinned (narrower than all online CPUs) onto one of them, and the
    node has `pages` free unreserved 1 GiB pages. Returns what it found."""
    bdf = profile["pf"]["bdf"]
    listed = [*measure["vcpus"], measure["emulator"]]
    repeated = sorted({cpu for cpu in listed if listed.count(cpu) > 1})
    require(not repeated, f"--measure: CPUs {cpu_list(repeated)} are listed more than once")
    online = parse_cpu_list(read(sysfs / "devices/system/cpu/online"))
    offline = sorted(set(listed) - online)
    require(not offline, f"--measure: CPUs {cpu_list(offline)} are offline")
    node = profile["pf"].get("numa_node")
    require(type(node) is int and node >= 0, f"--measure: PF {bdf} has no NUMA node (numa_node {node})")
    node_dir = sysfs / f"devices/system/node/node{node}"
    local = parse_cpu_list(read(node_dir / "cpulist"))
    remote = sorted(set(listed) - local)
    require(not remote, f"--measure: CPUs {cpu_list(remote)} are not on NUMA node {node} of PF {bdf}")
    def vanished(path, error):
        try:
            path.stat()
        except (FileNotFoundError, ProcessLookupError):
            return True
        except OSError as check_error:
            require(False, f"--measure: cannot check {path} after {error}: {check_error}")
        return False

    try:
        processes = sorted(Path(proc).iterdir(), key=lambda p: p.name)
    except OSError as error:
        require(False, f"--measure: cannot scan processes in {proc}: {error}")
    for process in processes:
        if not process.name.isdecimal() or int(process.name) == os.getpid():
            continue
        try:
            tasks = list((process / "task").iterdir())
        except (FileNotFoundError, ProcessLookupError) as error:
            if vanished(process, error):
                continue
            require(False, f"--measure: cannot scan tasks of process {process.name}: {error}")
        except OSError as error:
            require(False, f"--measure: cannot scan tasks of process {process.name}: {error}")
        for task in tasks:
            try:
                comm = (task / "comm").read_text().rstrip("\n")
                text = status_field((task / "status").read_text(), "Cpus_allowed_list")
                valid = re.fullmatch(r"[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*", text)
                require(valid and all(int(part.split('-')[0]) <= int(part.split('-')[-1])
                                      for part in text.split(',')),
                        f"--measure: invalid Cpus_allowed_list {text!r} for thread {task.name} of process {process.name}")
                allowed = parse_cpu_list(text)
            except (FileNotFoundError, ProcessLookupError) as error:
                if vanished(task, error):
                    continue
                require(False, f"--measure: cannot read thread {task.name} of process {process.name}: {error}")
            except (OSError, UnicodeError, KeyError) as error:
                require(False, f"--measure: cannot read thread {task.name} of process {process.name}: {error}")
            if not VCPU_THREAD.match(comm):
                continue
            overlap = sorted(allowed & set(listed))
            require(online <= allowed or not overlap,
                    f"--measure: thread {task.name} '{comm}' of process {process.name} is pinned to CPUs "
                    f"{cpu_list(sorted(allowed))}, among them the listed {cpu_list(overlap)}")
    free = int(read(node_dir / f"hugepages/{HUGEPAGES_1G}/free_hugepages"))
    reserved = int(read(sysfs / HUGEPAGES / HUGEPAGES_1G / "resv_hugepages"))
    require(free - reserved >= pages, f"--measure: NUMA node {node} has {free - reserved} free unreserved 1 GiB "
            f"hugepages ({free} free, {reserved} reserved), the guest needs {pages}")
    return dict(node=node, cpus=listed, online=cpu_list(sorted(online)), node_cpus=cpu_list(sorted(local)),
                node_free_1g=free, reserved_1g=reserved, pages=pages)


def same_pf(profile, current):
    keys = ("bdf", "interface", "vendor", "device", "driver")
    return all(profile["pf"][key] == current["pf"][key] for key in keys)


def pf_state(commands, ip, interface):
    """PF identity, link and addresses; leasing VFs must leave them as they are."""
    _, links = commands.output([ip, "-j", "link", "show", "dev", interface], "pf-link")
    _, addresses = commands.output([ip, "-j", "addr", "show", "dev", interface], "pf-addresses")
    link, address = json.loads(links)[0], json.loads(addresses)[0]
    return dict(ifindex=link["ifindex"], address=link["address"], flags=link["flags"], operstate=link["operstate"],
                mtu=link["mtu"], addr_info=address.get("addr_info", []))


class HardwareLock:
    """Host-global lock of one PF, outside any checkout, taken without waiting."""

    def __init__(self, bdf, directory=LOCK_DIRECTORY):
        require(BDF.match(bdf), f"lock of {bdf!r}: not a PCI address")
        self.bdf, self.path, self.fd = bdf, Path(directory) / f"stackbench-tests-{bdf}.lock", None

    def __enter__(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid(),
                    f"hardware lock {self.path} is not a regular file of this user")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                require(False, f"hardware lock {self.path} is held: another run is using PF {self.bdf}")
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd
        return self

    def __exit__(self, *_):
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None
