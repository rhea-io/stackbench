"""VM spec, QEMU argv, hugetlbfs handling and the VM's cleanup on every path."""
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import threading
import unittest

from selftest.support import Failure, FakeCommands, spec, store

from harness.process import CleanupFailure
from harness.vm import Hugetlbfs, Vm, VmSpec, kernel_cmdline, qemu_argv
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

    def test_kernel_cmdline(self):
        line = kernel_cmdline(store("system"), "console=ttyS0 panic=1\n", store("agent"), "ab" * 16)
        self.assertEqual(line, (f"init={store('system')}/init", "console=ttyS0", "panic=1",
                                f"stackbench.agent={store('agent')}/bin/stackbench-agent", "stackbench.nonce=" + "ab" * 16))
        with self.assertRaises(Failure):
            kernel_cmdline(store("system"), "", "/usr/bin/agent", "ab" * 16)


class ArgvTest(unittest.TestCase):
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
        self.assertEqual(argv, ["mount", "-t", "hugetlbfs", "-o", "pagesize=1G,size=32G,mode=0700",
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


if __name__ == "__main__":
    unittest.main()
