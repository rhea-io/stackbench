"""Two fresh VFs of the PF for one case, and the PF restored afterwards.

    lease = Lease(commands, profile, tools)
    vfs = lease.acquire()   # admission again, then create, MAC, IOMMU check, bind vfio-pci
    ...                     # the VM gets [vf["bdf"] for vf in vfs]
    lease.release()         # only once QEMU is gone: unbind, delete, unload, verify

acquire() refuses before writing anything if the PF fails admission (in
particular if it already has VFs: foreign VFs are never adopted). release()
deletes only VFs this lease created, unloads only modules it loaded, and
raises CleanupFailure unless the PF and the hugepage pools are as before.
"""
import os
from pathlib import Path
import time

from . import host
from .process import CleanupFailure, defer_cancellation, require, save

MACS = ("52:54:00:51:00:01", "52:54:00:51:00:02")
VFIO_DRIVER = "vfio-pci"


class Lease:
    def __init__(self, commands, profile, tools, sysfs=host.SYSFS, proc=Path("/proc"), dev=Path("/dev"),
                 sleep=time.sleep, timeout=30, settle=10):
        self.cmd, self.profile, self.tools = commands, profile, tools
        self.sysfs, self.proc, self.dev, self.sleep = Path(sysfs), Path(proc), Path(dev), sleep
        self.timeout, self.settle = timeout, settle
        self.pf = self.sysfs / "bus/pci/devices" / profile["pf"]["bdf"]
        self.interface = profile["pf"]["interface"]
        self.created = False
        self.vfs = []
        self.loaded = []
        self.before = self.hugepages = None
        self.record = None

    def write(self, path, text):
        Path(path).write_text(text)

    def save(self):
        save(self.cmd.directory / "lease.json", dict(pf=self.profile["pf"], vfs=self.vfs, created=self.created,
                                                    loaded=self.loaded, pf_state=self.before, hugepages=self.hugepages))

    def numvfs(self):
        return int(host.read(self.pf / "sriov_numvfs"))

    def modules(self):
        return {p.name for p in (self.sysfs / "module").iterdir()}

    def acquire(self):
        current = host.probe(self.profile["pf"]["bdf"], self.profile["guest_pages"], self.sysfs, self.proc, self.dev)
        require(host.same_pf(self.profile, current), f"PF {self.profile['pf']['bdf']} is not the profiled one")
        self.before = host.pf_state(self.cmd, self.tools["ip"], self.interface)
        self.hugepages = host.hugepage_snapshot(self.sysfs)
        with defer_cancellation():
            self.created = True
            self.save()
            self.write(self.pf / "sriov_numvfs", f"{host.VFS}\n")
        end = time.monotonic() + self.timeout
        for index in range(host.VFS):
            link = self.pf / f"virtfn{index}"
            while not (link.exists() and (link / "iommu_group").exists()):
                require(time.monotonic() < end, f"VF {index} of {self.pf.name} did not appear with an IOMMU group")
                self.sleep(0.1)
            vf = link.resolve()
            require((vf / "physfn").resolve() == self.pf.resolve(), f"{vf.name} is not a VF of {self.pf.name}")
            group = (vf / "iommu_group").resolve()
            members = sorted(p.name for p in (group / "devices").iterdir())
            require(members == [vf.name], f"VF {vf.name} shares IOMMU group {group.name} with {members}")
            require(group.name not in [v["iommu_group"] for v in self.vfs], f"VFs share IOMMU group {group.name}")
            info = dict(index=index, bdf=vf.name, iommu_group=group.name, mac=MACS[index],
                        vendor=host.read(vf / "vendor"), device=host.read(vf / "device"))
            self.vfs.append(info)
            self.save()
            self.cmd.run([self.tools["ip"], "link", "set", "dev", self.interface, "vf", str(index), "mac", MACS[index]],
                         "vf-mac")
        if not (self.sysfs / "bus/pci/drivers" / VFIO_DRIVER).is_dir():
            before = self.modules()
            try:
                self.cmd.run([self.tools["modprobe"], VFIO_DRIVER], "modprobe")
            finally:
                self.loaded = sorted(self.modules() - before)
                self.save()
        require(not host.unsafe_noiommu(self.sysfs), "VFIO runs in its unsafe no-IOMMU mode")
        for info in self.vfs:
            vf = self.sysfs / "bus/pci/devices" / info["bdf"]
            self.write(vf / "driver_override", VFIO_DRIVER + "\n")
            if (vf / "driver").exists():
                self.write(vf / "driver/unbind", info["bdf"] + "\n")
            self.write(self.sysfs / "bus/pci/drivers_probe", info["bdf"] + "\n")
            driver = (vf / "driver").resolve().name if (vf / "driver").exists() else None
            require(driver == VFIO_DRIVER, f"VF {info['bdf']} is bound to {driver}, not {VFIO_DRIVER}")
            info["host_driver"] = driver
        require(host.pf_state(self.cmd, self.tools["ip"], self.interface) == self.before,
                f"PF {self.interface} changed while its VFs were created")
        self.save()
        return self.vfs

    def holders(self, node):
        """PIDs holding `node` open."""
        pids = []
        for entry in self.proc.iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                if any(os.readlink(fd) == str(node) for fd in (entry / "fd").iterdir()):
                    pids.append(int(entry.name))
            except OSError:
                continue
        return pids

    def delete_vfs(self):
        for link in sorted(self.pf.glob("virtfn*")):
            vf = link.resolve()
            require((vf / "physfn").resolve() == self.pf.resolve(), f"{vf.name} changed identity; refusing to delete it")
            if (vf / "iommu_group").exists():
                node = self.dev / "vfio" / (vf / "iommu_group").resolve().name
                users = self.holders(node)
                require(not users, f"{node} is still open by {users}; refusing to delete {vf.name}")
            if (vf / "driver").exists():
                self.write(vf / "driver/unbind", vf.name + "\n")
            self.write(vf / "driver_override", "\n")
        self.write(self.pf / "sriov_numvfs", "0\n")
        require(self.numvfs() == 0 and not list(self.pf.glob("virtfn*")), f"the VFs of {self.pf.name} remain")
        self.created = False

    def unload(self):
        remaining = list(self.loaded)
        while remaining:
            free = [m for m in remaining if int(host.read(self.sysfs / "module" / m / "refcnt") or 0) == 0]
            require(free, f"modules {remaining} this lease loaded are still in use")
            for module in free:
                self.cmd.run([self.tools["rmmod"], module], "rmmod")
                require(not (self.sysfs / "module" / module).exists(), f"module {module} remains")
                remaining.remove(module)
        self.loaded = []

    def release(self):
        """Delete what acquire() created and verify the host is as before; returns the evidence."""
        errors = []
        record = dict(vfs=[dict(v) for v in self.vfs], created=self.created, modules_loaded=list(self.loaded))
        with defer_cancellation():
            if self.created:
                try:
                    self.delete_vfs()
                except Exception as error:
                    errors.append(f"VFs: {error}")
            try:
                self.unload()
            except Exception as error:
                errors.append(f"modules: {error}")
            if self.before is not None:
                try:
                    after = host.pf_state(self.cmd, self.tools["ip"], self.interface)
                    require(after == self.before, f"PF {self.interface} is not restored: {after} != {self.before}")
                except Exception as error:
                    errors.append(f"PF: {error}")
            if self.hugepages is not None:
                end = time.monotonic() + self.settle
                while not host.hugepages_restored(self.hugepages, host.hugepage_snapshot(self.sysfs)) \
                        and time.monotonic() < end:
                    self.sleep(0.2)
                after = host.hugepage_snapshot(self.sysfs)
                record.update(hugepages_before=self.hugepages, hugepages_after=after)
                if not host.hugepages_restored(self.hugepages, after):
                    errors.append("host hugepage pools are not as before the lease")
            record.update(passed=not errors, errors=errors, vfs_left=self.numvfs() if self.pf.exists() else None)
            self.record = record
            self.save()
        if errors:
            raise CleanupFailure("; ".join(errors))
        return record
