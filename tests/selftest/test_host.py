"""Host admission and profile, the hardware lock, and the VF lease over a simulated sysfs."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from selftest.support import Failure, FakeCommands

from harness import host
from harness.lease import MACS, Lease
from harness.process import CleanupFailure

PF = "0000:af:00.0"
VF_BDFS = ("0000:af:00.2", "0000:af:00.3")
LINK = dict(ifindex=8, ifname="ens1f1", flags=["UP"], mtu=1500, operstate="UP", address="04:3f:72:00:00:01")


class FakeHost:
    """A sysfs with one mlx5 PF; writes to it behave like the kernel's."""

    def __init__(self, root, numvfs=0, totalvfs=2, shared_group=False, vfio_loaded=False, driver="mlx5_core"):
        self.root = Path(root)
        self.sys, self.proc, self.dev = self.root / "sys", self.root / "proc", self.root / "dev"
        self.shared_group = shared_group
        self.devices = self.sys / "bus/pci/devices"
        self.drivers = self.sys / "bus/pci/drivers"
        for directory in (self.devices, self.drivers / "mlx5_core", self.sys / "module", self.proc, self.dev / "vfio",
                          self.sys / "kernel/iommu_groups/40/devices"):
            directory.mkdir(parents=True, exist_ok=True)
        pf = self.pf = self.devices / PF
        (pf / "net/ens1f1").mkdir(parents=True)
        (pf / "driver").symlink_to(self.drivers / driver)
        (self.drivers / driver).mkdir(exist_ok=True)
        for name, value in (("vendor", "0x15b3"), ("device", "0x1017"), ("sriov_totalvfs", str(totalvfs)),
                            ("sriov_numvfs", str(numvfs)), ("numa_node", "0")):
            (pf / name).write_text(value + "\n")
        (pf / "iommu_group").symlink_to(self.sys / "kernel/iommu_groups/40")
        (self.sys / "class/net/ens1f1").mkdir(parents=True)
        (self.sys / "class/net/ens1f1/device").symlink_to(pf)
        self.pool = self.sys / "kernel/mm/hugepages/hugepages-1048576kB"
        self.pool.mkdir(parents=True)
        self.set_pages(nr=144, free=143)
        (self.proc / "cpuinfo").write_text("processor\t: 0\nflags\t\t: fpu vme vmx sse\n")
        (self.dev / "kvm").symlink_to("/dev/null")
        if vfio_loaded:
            self.load_vfio()
        self.writes = []

    def set_pages(self, nr=144, free=143, resv=0, surplus=0):
        for key, value in (("nr", nr), ("free", free), ("resv", resv), ("surplus", surplus)):
            (self.pool / f"{key}_hugepages").write_text(f"{value}\n")

    def load_vfio(self):
        (self.drivers / "vfio-pci").mkdir(exist_ok=True)
        for module, users in (("vfio", 1), ("vfio_pci", 0)):
            (self.sys / "module" / module).mkdir(exist_ok=True)
            (self.sys / "module" / module / "refcnt").write_text(f"{users}\n")

    def write(self, path, text):
        path = Path(path)
        self.writes.append((str(path.relative_to(self.sys)), text))
        if path == self.pf / "sriov_numvfs":
            count = int(text)
            if count:
                for index, bdf in enumerate(VF_BDFS[:count]):
                    vf = self.devices / bdf
                    group = self.sys / "kernel/iommu_groups" / ("50" if self.shared_group else str(41 + index))
                    (group / "devices").mkdir(parents=True, exist_ok=True)
                    (group / "devices" / bdf).touch()
                    vf.mkdir()
                    (vf / "physfn").symlink_to(self.pf)
                    (vf / "iommu_group").symlink_to(group)
                    (vf / "vendor").write_text("0x15b3\n")
                    (vf / "device").write_text("0x1018\n")
                    (vf / "driver").symlink_to(self.drivers / "mlx5_core")
                    (self.pf / f"virtfn{index}").symlink_to(vf)
            else:
                for link in self.pf.glob("virtfn*"):
                    shutil.rmtree(link.resolve())
                    link.unlink()
            (self.pf / "sriov_numvfs").write_text(f"{count}\n")
        elif path.name == "unbind":
            vf = self.devices / text.strip()
            (vf / "driver").unlink()
        elif path.name == "drivers_probe":
            vf = self.devices / text.strip()
            override = (vf / "driver_override").read_text().strip() if (vf / "driver_override").exists() else ""
            (vf / "driver").symlink_to(self.drivers / (override or "mlx5_core"))
        else:
            path.write_text(text)

    def commands(self, link=None):
        state = dict(link=dict(LINK), addresses=[dict(addr_info=[])])

        def rmmod(argv):
            shutil.rmtree(self.sys / "module" / argv[-1])
            if argv[-1] == "vfio_pci":
                shutil.rmtree(self.drivers / "vfio-pci")
                (self.sys / "module/vfio/refcnt").write_text("0\n")
            return ""

        commands = FakeCommands({"pf-link": lambda argv: json.dumps([state["link"]]),
                                 "pf-addresses": lambda argv: json.dumps(state["addresses"]),
                                 "modprobe": lambda argv: self.load_vfio() or "", "rmmod": rmmod})
        commands.directory = self.root / "logs"
        commands.directory.mkdir(exist_ok=True)
        return commands, state

    def probe(self, pf="ens1f1", pages=32):
        return host.probe(pf, pages, self.sys, self.proc, self.dev)


TOOLS = dict(ip="ip", modprobe="modprobe", rmmod="rmmod")


class FakeLease(Lease):
    def __init__(self, fake, commands, profile):
        super().__init__(commands, profile, TOOLS, sysfs=fake.sys, proc=fake.proc, dev=fake.dev, sleep=lambda s: None,
                         timeout=1, settle=0)
        self.fake = fake

    def write(self, path, text):
        self.fake.write(path, text)


class AdmissionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def fake(self, **changes):
        return FakeHost(self.tmp / f"host{len(list(self.tmp.iterdir()))}", **changes)

    def test_profile(self):
        fake = self.fake()
        for name in ("ens1f1", PF):
            profile = fake.probe(name)
            self.assertEqual(profile["pf"], dict(requested=name, bdf=PF, interface="ens1f1", vendor="0x15b3",
                                                 device="0x1017", driver="mlx5_core", sriov_totalvfs=2,
                                                 iommu_group="40", numa_node=0))
            self.assertEqual((profile["virtualization"], profile["guest_pages"]), ("vmx", 32))
            self.assertEqual(profile["hugepages_1g"]["free_hugepages"], 143)

    def test_refusals_name_the_requirement(self):
        cases = [
            (dict(numvfs=1), {}, "already has 1 VFs; refusing to adopt"),
            (dict(totalvfs=1), {}, "supports 1 VFs, 2 are required"),
            (dict(driver="ixgbe"), {}, "bound to ixgbe, not mlx5_core"),
            ({}, dict(vendor="0x8086"), "is not Mellanox"),
            ({}, dict(iommu=True), "no IOMMU group"),
            ({}, dict(unsafe=True), "unsafe no-IOMMU mode"),
            ({}, dict(kvm=True), "KVM is required"),
            ({}, dict(vmx=True), "neither VMX nor SVM"),
            ({}, dict(pages=True), "32 free 1 GiB hugepages required, 4 available"),
        ]
        for changes, damage, message in cases:
            with self.subTest(message=message):
                fake = self.fake(**changes)
                if damage.get("vendor"):
                    (fake.pf / "vendor").write_text(damage["vendor"])
                if damage.get("iommu"):
                    (fake.pf / "iommu_group").unlink()
                if damage.get("unsafe"):
                    (fake.sys / "module/vfio/parameters").mkdir(parents=True)
                    (fake.sys / host.UNSAFE_NOIOMMU).write_text("Y\n")
                if damage.get("kvm"):
                    (fake.dev / "kvm").unlink()
                if damage.get("vmx"):
                    (fake.proc / "cpuinfo").write_text("flags\t: fpu sse\n")
                if damage.get("pages"):
                    fake.set_pages(free=6, resv=2)
                with self.assertRaisesRegex(Failure, message):
                    fake.probe()

    def test_unknown_pf(self):
        fake = self.fake()
        for name, message in (("ens9", "no such network interface"), ("../x", "neither an interface"),
                              ("0000:af:00.7", "no such")):
            with self.subTest(name=name), self.assertRaisesRegex(Failure, message):
                fake.probe(name)

    def test_a_vf_is_not_a_pf(self):
        fake = self.fake()
        (fake.pf / "physfn").symlink_to(fake.pf)
        with self.assertRaisesRegex(Failure, "is a VF, not a PF"):
            fake.probe()


class MeasureAdmissionTest(unittest.TestCase):
    """host.measure_admission over a fake sysfs and /proc: each refusal names its cause."""

    MEASURE = dict(window="W1", vcpus=list(range(2, 36, 2)), emulator=36)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.fake = FakeHost(self.tmp / "host")
        self.profile = self.fake.probe()
        cpu = self.fake.sys / "devices/system/cpu"
        cpu.mkdir(parents=True)
        (cpu / "online").write_text("0-71\n")
        self.node = self.fake.sys / "devices/system/node/node0"
        (self.node / "hugepages/hugepages-1048576kB").mkdir(parents=True)
        (self.node / "cpulist").write_text("0-53\n")
        self.node_pages(40)
        # Another VM's vCPU threads: unpinned, and pinned to CPUs this run does not use.
        self.thread(700, 701, "CPU 0/KVM", "0-71")
        self.thread(800, 801, "CPU 1/KVM", "60-63")
        self.thread(900, 901, "qemu-system-x86", "2")

    def node_pages(self, free):
        (self.node / "hugepages/hugepages-1048576kB/free_hugepages").write_text(f"{free}\n")

    def thread(self, pid, tid, comm, allowed):
        task = self.fake.proc / str(pid) / "task" / str(tid)
        task.mkdir(parents=True)
        (task / "comm").write_text(comm + "\n")
        (task / "status").write_text(f"Name:\t{comm}\nCpus_allowed:\tff\nCpus_allowed_list:\t{allowed}\n")

    def admit(self, measure=None, profile=None):
        return host.measure_admission(profile or self.profile, measure or self.MEASURE, 32, self.fake.sys, self.fake.proc)

    def test_admitted(self):
        record = self.admit()
        self.assertEqual((record["node"], record["node_free_1g"], record["reserved_1g"]), (0, 40, 0))
        self.assertEqual(record["cpus"], [*range(2, 36, 2), 36])

    def test_unreadable_proc_entries_refuse(self):
        task = self.fake.proc / "700/task/701"
        cases = [(self.fake.proc, "iterdir", "cannot scan processes"),
                 (task.parent, "iterdir", "cannot scan tasks of process 700"),
                 (task / "comm", "read_text", "cannot read thread 701 of process 700"),
                 (task / "status", "read_text", "cannot read thread 701 of process 700"),
                 (self.fake.proc / "900/task/901/status", "read_text", "cannot read thread 901 of process 900")]
        for target, method, message in cases:
            original = getattr(Path, method)

            def denied(path, *args, **kwargs):
                if path == target:
                    raise PermissionError("injected permission failure")
                return original(path, *args, **kwargs)

            with self.subTest(target=target), patch.object(Path, method, denied):
                with self.assertRaisesRegex(Failure, message + ".*injected permission failure"):
                    self.admit()

    def test_invalid_or_missing_kvm_affinity_refuses(self):
        status = self.fake.proc / "700/task/701/status"
        for value in ("", "1,,2", "2-", "3-1", "1-x", "1,2,", "missing"):
            with self.subTest(value=value):
                status.write_text("Name:\tCPU 0/KVM\n" +
                                  ("" if value == "missing" else f"Cpus_allowed_list:\t{value}\n"))
                with self.assertRaisesRegex(Failure, "--measure: .*thread 701 of process 700"):
                    self.admit()

    def test_invalid_or_missing_non_vcpu_affinity_refuses(self):
        status = self.fake.proc / "900/task/901/status"
        for value in ("", "3-1", "missing"):
            with self.subTest(value=value):
                status.write_text("Name:\tqemu-system-x86\n" +
                                  ("" if value == "missing" else f"Cpus_allowed_list:\t{value}\n"))
                with self.assertRaisesRegex(Failure, "--measure: .*thread 901 of process 900"):
                    self.admit()

    def test_missing_files_of_extant_entries_refuse(self):
        for relative in ("700/task/701/comm", "700/task/701/status", "900/task/901/status", "800/task"):
            with self.subTest(relative=relative):
                path = self.fake.proc / relative
                saved = path.with_name(path.name + ".saved")
                path.rename(saved)
                try:
                    with self.assertRaisesRegex(Failure, "--measure: cannot (read thread|scan tasks)"):
                        self.admit()
                finally:
                    saved.rename(path)

    def test_disappearance_races_continue_scanning(self):
        for relative, method, vanished, exception in (
                ("700/task", "iterdir", "700", FileNotFoundError),
                ("700/task/701/comm", "read_text", "700/task/701", ProcessLookupError),
                ("700/task/701/status", "read_text", "700/task/701", FileNotFoundError)):
            with self.subTest(relative=relative):
                target = self.fake.proc / relative
                original = getattr(Path, method)
                self.thread(1000, 1001, "CPU 3/KVM", "4")

                def disappear(path, *args, **kwargs):
                    if path == target:
                        shutil.rmtree(self.fake.proc / vanished)
                        raise exception("injected disappearance")
                    return original(path, *args, **kwargs)

                with patch.object(Path, method, disappear):
                    with self.assertRaisesRegex(Failure, "thread 1001 .* is pinned"):
                        self.admit()
                shutil.rmtree(self.fake.proc / "1000")
                shutil.rmtree(self.fake.proc / "700", ignore_errors=True)
                self.thread(700, 701, "CPU 0/KVM", "0-71")
                self.assertTrue(self.admit())

    def test_non_vcpu_disappears_during_status_read(self):
        target = self.fake.proc / "900/task/901/status"
        original = Path.read_text

        def disappear(path, *args, **kwargs):
            if path == target:
                shutil.rmtree(target.parent)
                raise FileNotFoundError("injected disappearance")
            return original(path, *args, **kwargs)

        with patch.object(Path, "read_text", disappear):
            self.assertTrue(self.admit())

    def test_refusals_name_the_cause(self):
        vcpus = list(range(2, 36, 2))
        cases = [
            (dict(measure=dict(self.MEASURE, vcpus=[2, *vcpus[1:-1], 2])), "CPUs 2 are listed more than once"),
            (dict(measure=dict(self.MEASURE, emulator=4)), "CPUs 4 are listed more than once"),
            (dict(measure=dict(self.MEASURE, emulator=72)), "CPUs 72 are offline"),
            (dict(measure=dict(self.MEASURE, emulator=60)), "CPUs 60 are not on NUMA node 0 of PF 0000:af:00.0"),
            (dict(profile=dict(self.profile, pf=dict(self.profile["pf"], numa_node=-1))), "has no NUMA node"),
            (dict(profile=dict(self.profile, pf=dict(self.profile["pf"], numa_node=None))), "has no NUMA node"),
            (dict(pinned="4-5"), "thread 1001 'CPU 3/KVM' of process 1000 is pinned to CPUs 4-5, among them the "
                                 "listed 4"),
            (dict(pages=31), "NUMA node 0 has 31 free unreserved 1 GiB hugepages \\(31 free, 0 reserved\\), "
                             "the guest needs 32"),
            (dict(pages=40, reserved=9), "has 31 free unreserved 1 GiB hugepages \\(40 free, 9 reserved\\)"),
        ]
        for changes, message in cases:
            with self.subTest(message=message):
                if "pinned" in changes:
                    self.thread(1000, 1001, "CPU 3/KVM", changes["pinned"])
                if "pages" in changes:
                    self.node_pages(changes["pages"])
                    self.fake.set_pages(resv=changes.get("reserved", 0))
                with self.assertRaisesRegex(Failure, "^--measure: .*" + message):
                    self.admit(changes.get("measure"), changes.get("profile"))
                if "pinned" in changes:
                    shutil.rmtree(self.fake.proc / "1000")
                self.node_pages(40)
                self.fake.set_pages()
        self.assertTrue(self.admit())


class HardwareLockTest(unittest.TestCase):
    def test_busy_lock_fails_without_waiting(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        first = host.HardwareLock(PF, tmp)
        self.assertEqual(first.path, tmp / f"stackbench-tests-{PF}.lock")
        with first:
            with self.assertRaisesRegex(Failure, "is held: another run is using PF"):
                with host.HardwareLock(PF, tmp):
                    pass
            with host.HardwareLock("0000:af:00.1", tmp):
                pass
        with host.HardwareLock(PF, tmp) as again:
            self.assertIsNotNone(again.fd)
        self.assertIsNone(again.fd)
        with self.assertRaises(Failure):
            host.HardwareLock("../../etc/passwd", tmp)

    def test_refuses_a_symlinked_lock(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / f"stackbench-tests-{PF}.lock").symlink_to(tmp / "elsewhere")
        with self.assertRaises(OSError):
            with host.HardwareLock(PF, tmp):
                pass


class LeaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def lease(self, **changes):
        fake = FakeHost(self.tmp / "host", **changes)
        profile = fake.probe() if not changes.get("numvfs") else dict(
            pf=dict(bdf=PF, interface="ens1f1", vendor="0x15b3", device="0x1017", driver="mlx5_core"), guest_pages=32)
        commands, state = fake.commands()
        return fake, FakeLease(fake, commands, profile), commands, state

    def test_create_bind_and_restore(self):
        fake, lease, commands, _ = self.lease()
        vfs = lease.acquire()
        self.assertEqual([v["bdf"] for v in vfs], list(VF_BDFS))
        self.assertEqual([v["iommu_group"] for v in vfs], ["41", "42"])
        self.assertEqual([v["host_driver"] for v in vfs], ["vfio-pci", "vfio-pci"])
        macs = [argv for name, argv in commands.calls if name == "vf-mac"]
        self.assertEqual(macs, [["ip", "link", "set", "dev", "ens1f1", "vf", str(i), "mac", MACS[i]] for i in range(2)])
        self.assertEqual(lease.loaded, ["vfio", "vfio_pci"])
        self.assertTrue(json.loads((commands.directory / "lease.json").read_text())["created"])
        record = lease.release()
        self.assertTrue(record["passed"])
        self.assertEqual(record["vfs_left"], 0)
        self.assertEqual((fake.pf / "sriov_numvfs").read_text(), "0\n")
        self.assertFalse((fake.sys / "module/vfio_pci").exists())
        self.assertEqual([argv[-1] for name, argv in commands.calls if name == "rmmod"], ["vfio_pci", "vfio"])

    def test_preloaded_vfio_is_left_alone(self):
        fake, lease, commands, _ = self.lease(vfio_loaded=True)
        lease.acquire()
        self.assertEqual(lease.loaded, [])
        lease.release()
        self.assertTrue((fake.sys / "module/vfio_pci").exists())
        self.assertNotIn("modprobe", commands.names())
        self.assertNotIn("rmmod", commands.names())

    def test_foreign_vfs_are_refused_before_any_write_and_never_deleted(self):
        fake, lease, commands, _ = self.lease(numvfs=1)
        with self.assertRaisesRegex(Failure, "refusing to adopt"):
            lease.acquire()
        self.assertEqual(fake.writes, [])
        lease.release()
        self.assertEqual(fake.writes, [])
        self.assertEqual((fake.pf / "sriov_numvfs").read_text(), "1\n")

    def test_shared_iommu_group_is_refused_and_the_vfs_deleted(self):
        fake, lease, _, _ = self.lease(shared_group=True)
        with self.assertRaisesRegex(Failure, "shares IOMMU group 50"):
            lease.acquire()
        self.assertTrue(lease.release()["passed"])
        self.assertEqual((fake.pf / "sriov_numvfs").read_text(), "0\n")

    def test_an_open_vfio_group_keeps_the_vfs(self):
        fake, lease, _, _ = self.lease()
        lease.acquire()
        fd = fake.proc / "4242/fd"
        fd.mkdir(parents=True)
        (fd / "9").symlink_to(fake.dev / "vfio/41")
        with self.assertRaisesRegex(CleanupFailure, "still open by \\[4242\\]"):
            lease.release()
        self.assertFalse(lease.record["passed"])
        self.assertEqual((fake.pf / "sriov_numvfs").read_text(), "2\n")

    def test_pf_change_and_hugepages_fail_restoration(self):
        fake, lease, _, state = self.lease()
        lease.acquire()
        state["addresses"] = [dict(addr_info=[dict(local="10.0.0.1")])]
        fake.set_pages(free=142)
        with self.assertRaises(CleanupFailure) as caught:
            lease.release()
        self.assertIn("PF: PF ens1f1 is not restored", str(caught.exception))
        self.assertIn("hugepage pools are not as before", str(caught.exception))
        self.assertEqual((fake.pf / "sriov_numvfs").read_text(), "0\n")

    def test_pf_change_during_acquire(self):
        fake, lease, commands, state = self.lease()
        original = commands.responses["vf-mac"] = lambda argv: state["link"].update(mtu=9000) or ""
        self.assertTrue(original)
        with self.assertRaisesRegex(Failure, "changed while its VFs were created"):
            lease.acquire()
        state["link"]["mtu"] = 1500
        self.assertTrue(lease.release()["passed"])


class HugepageTest(unittest.TestCase):
    def test_restored_compares_pool_sizes_and_the_1g_pool(self):
        before = {"hugepages-1048576kB": dict(nr_hugepages=144, free_hugepages=143, resv_hugepages=0, surplus_hugepages=0),
                  "hugepages-2048kB": dict(nr_hugepages=8, free_hugepages=8, resv_hugepages=0, surplus_hugepages=0)}
        after = json.loads(json.dumps(before))
        after["hugepages-2048kB"]["free_hugepages"] = 2
        self.assertTrue(host.hugepages_restored(before, after))
        after["hugepages-1048576kB"]["free_hugepages"] = 111
        self.assertFalse(host.hugepages_restored(before, after))


if __name__ == "__main__":
    unittest.main()
