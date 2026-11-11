"""VM spec, QEMU argv, hugetlbfs handling and the VM's cleanup on every path; a measure VM's argv,
thread pinning and placement verification against a fake QEMU thread tree."""
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import threading
import unittest

from selftest.support import Failure, FakeCommands, spec, store

from harness.process import CleanupFailure
from harness.vm import Hugetlbfs, Vm, VmSpec, kernel_cmdline, numa_check, qemu_argv
import agent as guest_agent
import protocol as guest_protocol


def option(argv, flag):
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


class SpecTest(unittest.TestCase):
    def test_round_trip(self):
        value = spec(vfio=("0000:af:00.2", "0000:af:00.3"))
        self.assertEqual(VmSpec.from_json(value.to_json()), value)

    def test_rejects(self):
        for changes in (dict(vfio=("0000:af:00.2", "0000:af:00.3", "0000:af:00.4")),
                        dict(vfio=("0000:af:00.2", "0000:af:00.2")), dict(vfio=("af:00.2",)),
                        dict(kernel="/boot/vmlinuz"), dict(nonce="short"), dict(uuid="not-a-uuid"),
                        dict(cmdline=("a b",)), dict(cpus=0), dict(store_image="relative.img")):
            with self.subTest(changes=changes), self.assertRaises(Failure):
                spec(**changes)
        with self.assertRaisesRegex(Failure, "malformed"):
            VmSpec.from_json(dict(spec().to_json(), extra=1))
        with self.assertRaisesRegex(Failure, "malformed"):
            VmSpec.from_json(dict(spec().to_json(), numa_node=0))

    def test_a_spec_without_measure_settings_keeps_its_json(self):
        self.assertEqual(set(spec().to_json()), {"qemu", "kernel", "initrd", "cmdline", "store_image", "uuid", "nonce",
                                                 "cpus", "memory_gib", "vfio"})
        self.assertFalse(spec().measured)

    def test_measure_spec(self):
        value = spec(**MEASURE)
        self.assertTrue(value.measured)
        self.assertEqual(value.to_json()["vcpu_cpus"], list(range(2, 36, 2)))
        self.assertEqual(VmSpec.from_json(json.loads(json.dumps(value.to_json()))), value)
        for changes, message in ((dict(vcpu_cpus=tuple(range(2, 34, 2))), "pins its 17 vCPUs"),
                                 (dict(vcpu_cpus=(2,) * 17), "pins its 17 vCPUs"),
                                 (dict(emulator_cpu=2), "emulator CPU 2"), (dict(emulator_cpu=-1), "emulator CPU -1"),
                                 (dict(numa_node=-1), "NUMA node -1")):
            with self.subTest(changes=changes), self.assertRaisesRegex(Failure, message):
                spec(**dict(MEASURE, **changes))
        with self.assertRaisesRegex(Failure, "pins its 17 vCPUs"):
            spec(numa_node=0)

    def test_kernel_cmdline(self):
        line = kernel_cmdline(store("system"), "console=ttyS0 panic=1\n", store("agent"), "ab" * 16)
        self.assertEqual(line, (f"init={store('system')}/init", "console=ttyS0", "panic=1",
                                f"stackbench.agent={store('agent')}/bin/stackbench-agent", "stackbench.nonce=" + "ab" * 16))
        with self.assertRaises(Failure):
            kernel_cmdline(store("system"), "", "/usr/bin/agent", "ab" * 16)


MEASURE = dict(vcpu_cpus=tuple(range(2, 36, 2)), emulator_cpu=36, numa_node=1)


class ArgvTest(unittest.TestCase):
    def test_the_argv_without_measure_settings_is_unchanged(self):
        value = spec(vfio=("0000:af:00.2", "0000:af:00.3"))
        self.assertEqual(qemu_argv(value, Path("/state/runs/r/hugepages"), Path("/out/serial.log")), [
            value.qemu, "-name", f"stackbench-{value.uuid}", "-uuid", value.uuid,
            "-nodefaults", "-no-user-config", "-display", "none", "-no-reboot",
            "-machine", "q35,accel=kvm", "-cpu", "host,pmu=off", "-smp", "17,sockets=1,cores=17,threads=1",
            "-m", "32G", "-mem-path", "/state/runs/r/hugepages", "-mem-prealloc",
            "-kernel", value.kernel, "-initrd", value.initrd, "-append", " ".join(value.cmdline),
            "-chardev", "file,id=serial,path=/out/serial.log", "-serial", "chardev:serial",
            "-drive", f"file={value.store_image},format=raw,if=none,id=store,readonly=on",
            "-device", "virtio-blk-pci,drive=store,serial=nix-store,addr=05.0",
            "-device", "virtio-serial-pci,id=vser,addr=06.0",
            "-chardev", "socket,id=agent,path=agent.sock,server=on,wait=off",
            "-device", "virtserialport,bus=vser.0,chardev=agent,name=stackbench",
            "-device", "vfio-pci,host=0000:af:00.2,addr=03.0,rombar=0",
            "-device", "vfio-pci,host=0000:af:00.3,addr=04.0,rombar=0"])

    def test_measure_argv(self):
        plain = spec()
        measured = spec(uuid=plain.uuid, **MEASURE)
        paths = (Path("/state/runs/r/hugepages"), Path("/out/serial.log"))
        argv = qemu_argv(measured, *paths)
        # The argv without measure settings, but for named threads and the RAM backend bound to node 1.
        expected = qemu_argv(plain, *paths)
        expected[expected.index(f"stackbench-{plain.uuid}")] = f"stackbench-{plain.uuid},debug-threads=on"
        expected[expected.index("q35,accel=kvm")] = "q35,accel=kvm,memory-backend=ram"
        index = expected.index("-mem-path")
        expected[index:index + 3] = ["-object", "memory-backend-file,id=ram,size=32G,mem-path=/state/runs/r/hugepages,"
                                                "prealloc=on,host-nodes=1,policy=bind"]
        self.assertEqual(argv, expected)
        self.assertEqual(option(argv, "-m"), ["32G"])
        self.assertNotIn("-mem-prealloc", argv)

    def test_production_shape(self):
        value = spec()
        argv = qemu_argv(value, Path("/state/runs/r/hugepages"), Path("/out/serial.log"))
        self.assertEqual(argv[0], value.qemu)
        self.assertEqual(option(argv, "-cpu"), ["host,pmu=off"])
        self.assertEqual(option(argv, "-smp"), ["17,sockets=1,cores=17,threads=1"])
        self.assertEqual(option(argv, "-m"), ["32G"])
        self.assertEqual(option(argv, "-mem-path"), ["/state/runs/r/hugepages"])
        self.assertIn("-mem-prealloc", argv)
        self.assertIn("-no-reboot", argv)
        self.assertEqual(option(argv, "-kernel"), [value.kernel])
        self.assertEqual(option(argv, "-append"), [" ".join(value.cmdline)])
        self.assertIn(f"file={value.store_image},format=raw,if=none,id=store,readonly=on", option(argv, "-drive"))
        devices = option(argv, "-device")
        self.assertIn("virtio-blk-pci,drive=store,serial=nix-store,addr=05.0", devices)
        self.assertIn("virtserialport,bus=vser.0,chardev=agent,name=stackbench", devices)
        self.assertIn("socket,id=agent,path=agent.sock,server=on,wait=off", option(argv, "-chardev"))
        self.assertFalse([d for d in devices if d.startswith("vfio-pci")])
        self.assertFalse([a for a in argv if "hostfwd" in a or a.startswith("tcp:")])

    def test_vfs_at_fixed_guest_slots(self):
        argv = qemu_argv(spec(vfio=("0000:af:00.2", "0000:af:00.3")), Path("/h"), Path("/s"))
        self.assertEqual([d for d in option(argv, "-device") if d.startswith("vfio-pci")],
                         ["vfio-pci,host=0000:af:00.2,addr=03.0,rombar=0", "vfio-pci,host=0000:af:00.3,addr=04.0,rombar=0"])


class HugetlbfsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.sysfs = self.tmp / "sysfs"
        self.sysfs.mkdir()
        self.free(40, 4)
        self.mounted = set()

    def free(self, free, reserved):
        (self.sysfs / "free_hugepages").write_text(f"{free}\n")
        (self.sysfs / "resv_hugepages").write_text(f"{reserved}\n")

    def mounts(self, commands, path):
        return Hugetlbfs(commands, path, dict(mount="mount", umount="umount"), 32, self.sysfs,
                         is_mount=lambda p: Path(p) in self.mounted)

    def commands(self, **responses):
        path = self.tmp / "hugepages"
        def mount(argv):
            self.mounted.add(path)
            return ""
        def umount(argv):
            self.mounted.discard(path)
            return ""
        return FakeCommands({"hugetlbfs-mount": mount, "hugetlbfs-umount": umount, **responses}), path

    def test_mount_and_unmount(self):
        commands, path = self.commands()
        mounts = self.mounts(commands, path)
        mounts.mount()
        name, argv = commands.calls[0]
        self.assertEqual(argv, ["mount", "-t", "hugetlbfs", "-o", "pagesize=1G,size=32G,min_size=32G,mode=0700",
                                "stackbench-hugetlbfs", str(path)])
        mounts.unmount()
        self.assertEqual(commands.names(), ["hugetlbfs-mount", "hugetlbfs-umount"])
        self.assertFalse(path.exists())

    def test_refuses_without_free_pages(self):
        self.free(35, 4)
        commands, path = self.commands()
        with self.assertRaisesRegex(Failure, "32 free 1 GiB hugepages required, 31 available"):
            self.mounts(commands, path).mount()
        self.assertEqual(commands.calls, [])
        self.assertFalse(path.exists())

    def test_failed_mount_leaves_nothing(self):
        commands, path = self.commands(**{"hugetlbfs-mount": Failure("mount failed")})
        mounts = self.mounts(commands, path)
        with self.assertRaises(Failure):
            mounts.mount()
        mounts.unmount()
        self.assertEqual(commands.names(), ["hugetlbfs-mount"])
        self.assertFalse(path.exists())


class FakeHugepages:
    def __init__(self, commands, path, tools, pages):
        self.commands, self.path, self.state = commands, path, "new"

    def mount(self):
        self.state = "mounted"

    def unmount(self):
        self.state = "unmounted"


class VmTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.image = self.tmp / "store.squashfs"
        self.image.write_bytes(b"hsqs")
        self.spec = spec(store_image=str(self.image))
        (self.tmp / "kvm").touch()

    def vm(self, commands, connect):
        return Vm(self.spec, self.tmp, self.tmp, commands, {}, connect=connect, hugepages=FakeHugepages,
                  kvm=self.tmp / "kvm")

    def agent(self, nonce, uuid):
        """A real agent on one end of a socket pair; the VM connects to the other."""
        root = self.tmp / "root"
        for path, text in (("etc/os-release", "ID=nixos\n"), ("sys/class/dmi/id/product_uuid", uuid.upper())):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)
        host, guest = socket.socketpair()
        server = guest_agent.Agent(nonce, root=root, poweroff=(sys.executable, "-c", "pass"))
        def serve():
            try:
                server.serve(guest_protocol.Channel(guest.recv, guest.sendall))
            except guest_protocol.ProtocolError:
                pass
            finally:
                guest.close()
        threading.Thread(target=serve, daemon=True).start()
        return lambda run_dir, deadline, alive: host

    def test_boot_run_and_shutdown(self):
        commands = FakeCommands()
        with self.vm(commands, self.agent(self.spec.nonce, self.spec.uuid)) as vm:
            hello = vm.start(10)
            self.assertEqual(hello["os"], "nixos")
            self.assertEqual(vm.hugepages.state, "mounted")
            self.assertEqual(vm.agent.run([sys.executable, "-c", "print(1)"], 10)["stdout"], "1\n")
            self.assertEqual(vm.shutdown(10), 0)
        self.assertEqual(commands.names(), ["qemu", "cleanup"])
        self.assertEqual(vm.hugepages.state, "unmounted")
        self.assertFalse(self.image.exists())
        self.assertTrue((self.tmp / "qemu.json").exists())

    def test_agent_of_another_boot_is_refused_and_cleaned_up(self):
        commands = FakeCommands()
        vm = self.vm(commands, self.agent("e" * 32, self.spec.uuid))
        with self.assertRaisesRegex(Failure, "not of this boot"):
            with vm:
                vm.start(10)
        self.assertTrue(commands.cleaned)
        self.assertEqual(commands.procs[0].returncode, -15)
        self.assertEqual(vm.hugepages.state, "unmounted")
        self.assertFalse(self.image.exists())

    def test_wrong_product_uuid_is_refused(self):
        vm = self.vm(FakeCommands(), self.agent(self.spec.nonce, "00000000-0000-4000-8000-000000000000"))
        with self.assertRaisesRegex(Failure, "product uuid"):
            with vm:
                vm.start(10)

    def test_qemu_start_failure_still_unmounts(self):
        commands = FakeCommands({"qemu": Failure("qemu: no such file")})
        vm = self.vm(commands, None)
        with self.assertRaisesRegex(Failure, "no such file"):
            with vm:
                vm.start(10)
        self.assertEqual(vm.hugepages.state, "unmounted")
        self.assertFalse(self.image.exists())

    def test_unconfirmed_process_cleanup_keeps_the_mount(self):
        commands = FakeCommands(cleanup_error=CleanupFailure("owned process remains"))
        vm = self.vm(commands, self.agent(self.spec.nonce, self.spec.uuid))
        vm.start(10)
        with self.assertRaisesRegex(CleanupFailure, "processes: owned process remains"):
            vm.close()
        self.assertEqual(vm.hugepages.state, "mounted")
        self.assertFalse(self.image.exists())

    def test_missing_kvm(self):
        (self.tmp / "kvm").unlink()
        commands = FakeCommands()
        vm = self.vm(commands, None)
        with self.assertRaisesRegex(Failure, "kvm is missing"):
            vm.start(10)
        self.assertEqual(vm.hugepages.state, "new")
        self.assertEqual(commands.calls, [])


class FakeQemu:
    """/proc/<pid> of a QEMU with named threads; setaffinity() on its threads rewrites their allowed
    CPUs, except for `stuck` ones."""

    def __init__(self, root, pid=1, others=((2, "IO mon_iothread"), (3, "worker"))):
        self.root, self.pid = Path(root), pid
        self.calls, self.stuck = [], set()
        self.add(pid, "qemu-system-x86")
        for tid, comm in others:
            self.add(tid, comm)

    def add(self, tid, comm, allowed="0-63"):
        task = self.root / str(self.pid) / "task" / str(tid)
        task.mkdir(parents=True)
        (task / "comm").write_text(comm + "\n")
        self.allow(tid, allowed)

    def allow(self, tid, allowed):
        (self.root / str(self.pid) / "task" / str(tid) / "status").write_text(
            f"Name:\tx\nCpus_allowed:\tff\nCpus_allowed_list:\t{allowed}\nnonvoluntary_ctxt_switches:\t0\n")

    def add_vcpus(self, count=17):
        for index in range(count):
            if not (self.root / str(self.pid) / "task" / str(10 + index)).exists():
                self.add(10 + index, f"CPU {index}/KVM")

    def tids(self):
        return {int(p.name) for p in (self.root / str(self.pid) / "task").iterdir()}

    def setaffinity(self, tid, cpus):
        self.calls.append((tid, sorted(cpus)))
        if tid not in self.stuck:
            self.allow(tid, ",".join(map(str, sorted(cpus))))

    def numa_maps(self, directory, nodes, kib=1048576):
        counts = " ".join(f"N{n}={c}" for n, c in nodes.items())
        (self.root / str(self.pid) / "numa_maps").write_text(
            "55d0c0000000 default file=/nix/store/x-qemu/bin/qemu-system-x86_64 mapped=10 N0=10 kernelpagesize_kB=4\n"
            f"7f0000000000 bind:1 file={directory}/qemu_back_mem.ram.Xa1b2c\\040(deleted) huge dirty={sum(nodes.values())} "
            f"{counts} kernelpagesize_kB={kib}\n"
            "7fff00000000 default stack anon=3 dirty=3 N1=3 kernelpagesize_kB=4\n")


class MeasureVmTest(unittest.TestCase):
    agent = VmTest.agent

    def setUp(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "kvm").touch()
        (self.tmp / "host").mkdir()
        self.spec = spec(store_image=str(self.tmp / "store.squashfs"), **MEASURE)
        self.qemu = FakeQemu(self.tmp / "proc")
        self.qemu.numa_maps(self.tmp / "hugepages", {1: 32})
        self.commands = FakeCommands()

    def vm(self):
        # The vCPU threads appear only after QEMU started: pinning polls for them.
        return Vm(self.spec, self.tmp, self.tmp, self.commands, dict(taskset="/nix/store/x-util-linux/bin/taskset"),
                  connect=self.agent(self.spec.nonce, self.spec.uuid), hugepages=FakeHugepages, kvm=self.tmp / "kvm",
                  host_dir=self.tmp / "host", proc=self.tmp / "proc", setaffinity=self.qemu.setaffinity,
                  sleep=lambda seconds: self.qemu.add_vcpus())

    def record(self):
        return json.loads((self.tmp / "host/measure-host.json").read_text())

    def test_pinned_from_boot_and_verified(self):
        with self.vm() as vm:
            vm.start(10)
        name, argv = self.commands.calls[0]
        self.assertEqual((name, argv[:4]), ("qemu", ["/nix/store/x-util-linux/bin/taskset", "-c", "36", self.spec.qemu]))
        self.assertEqual(argv[4:], qemu_argv(self.spec, self.tmp / "hugepages", self.tmp / "serial.log")[1:])
        vcpus = {10 + n: 2 + 2 * n for n in range(17)}
        # Before the agent's hello: each vCPU thread on its CPU; after it every thread again.
        self.assertEqual(self.qemu.calls[:17], [(tid, [cpu]) for tid, cpu in sorted(vcpus.items())])
        self.assertEqual(dict((tid, cpus) for tid, cpus in self.qemu.calls[17:]),
                         {**{tid: [cpu] for tid, cpu in vcpus.items()}, 1: [36], 2: [36], 3: [36]})
        # Only this VM's own QEMU threads.
        self.assertLessEqual({tid for tid, _ in self.qemu.calls}, self.qemu.tids())
        record = self.record()
        self.assertTrue(record["passed"], record["problems"])
        self.assertEqual((record["node"], record["map"]), (1, dict(vcpus=list(range(2, 36, 2)), emulator=36)))
        self.assertEqual({t["comm"]: t["allowed"] for t in record["threads"]},
                         {**{f"CPU {n}/KVM": [2 + 2 * n] for n in range(17)}, "qemu-system-x86": [36],
                          "IO mon_iothread": [36], "worker": [36]})
        self.assertEqual((record["numa"]["passed"], record["numa"]["pages"]), (True, {"1": 32}))

    def test_a_thread_left_elsewhere_fails_the_start(self):
        self.qemu.stuck = {3}
        vm = self.vm()
        with self.assertRaisesRegex(Failure, "measure placement verification failed: QEMU thread 3 'worker' may run "
                                             "on CPUs 0-63, not only on 36"):
            with vm:
                vm.start(10)
        self.assertFalse(self.record()["passed"])
        self.assertTrue(self.commands.cleaned)
        self.assertEqual(vm.hugepages.state, "unmounted")

    def test_guest_ram_off_the_node_fails_the_start(self):
        self.qemu.numa_maps(self.tmp / "hugepages", {0: 8, 1: 24})
        vm = self.vm()
        with self.assertRaisesRegex(Failure, "guest RAM pages on NUMA nodes other than 1: \\{'0': 8\\}"):
            with vm:
                vm.start(10)
        record = self.record()
        self.assertFalse(record["numa"]["passed"])
        self.assertIn("24 1 GiB pages of guest RAM on NUMA node 1, not 32", record["problems"])

    def test_vcpu_threads_that_never_appear(self):
        vm = Vm(self.spec, self.tmp, self.tmp, self.commands, dict(taskset="taskset"), connect=None,
                hugepages=FakeHugepages, kvm=self.tmp / "kvm", proc=self.tmp / "proc",
                setaffinity=self.qemu.setaffinity, sleep=lambda seconds: None)
        with self.assertRaisesRegex(Failure, "QEMU has 0 of its 17 vCPU threads"):
            with vm:
                vm.start(0.05)
        self.assertEqual(self.qemu.calls, [])


class NumaCheckTest(unittest.TestCase):
    def test_pages_size_and_node(self):
        qemu = FakeQemu(Path(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, qemu.root)
        maps = qemu.root / "1/numa_maps"
        qemu.numa_maps("/h", {1: 32})
        self.assertTrue(numa_check(maps.read_text(), "/h", 1, 32)["passed"])
        self.assertEqual(numa_check(maps.read_text(), "/h", 1, 32)["mappings"][0]["nodes"], {"1": 32})
        qemu.numa_maps("/h", {1: 32}, kib=2048)
        self.assertIn("has 2048 KiB pages, not 1048576", numa_check(maps.read_text(), "/h", 1, 32)["problems"][0])
        qemu.numa_maps("/elsewhere", {1: 32})
        self.assertIn("numa_maps shows no guest RAM mapping under /h", numa_check(maps.read_text(), "/h", 1, 32)["problems"])

    def test_a_hugetlbfs_path_the_kernel_escapes(self):
        # The private hugetlbfs lies under --state (default: <checkout>/.cache/stackbench-tests). numa_maps
        # prints file paths with ' ', '=', tab and newline escaped as octal (seq_file_path(m, file, "\n\t= ")).
        directory = "/home/u/my projects/stackbench/.cache/stackbench-tests/runs/r/hugepages"
        text = ("7f0000000000 bind:1 file=/home/u/my\\040projects/stackbench/.cache/stackbench-tests/runs/r/hugepages/"
                "qemu_back_mem.ram.Xa1b2c\\040(deleted) huge dirty=32 N1=32 kernelpagesize_kB=1048576\n")
        check = numa_check(text, directory, 1, 32)
        self.assertEqual((check["passed"], check["pages"], check["problems"]), (True, {"1": 32}, []))


if __name__ == "__main__":
    unittest.main()
