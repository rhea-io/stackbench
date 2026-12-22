"""bin/stackbench-launch (tests/launch) on the stacks with a daemon of their own: what each cell prints and writes."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from selftest import test_launch

import stack_caladan
import stacks

VARIANT, PCI, RDMA = test_launch.VARIANT, test_launch.PCI, test_launch.RDMA
MTD = [f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117"]
# The port's MTU, which the daemon changes and the runner restores.
MTU = {"/sys/class/net/eno1/mtu": "1500"}


class CaladanHost(test_launch.Host):
    """The node with what Caladan's launcher reads of it and a make of its own."""
    LEFTOVERS = ["/dev/ksched", "/run/iokernel.sock", "/dev/hugepages/rtemap_*", "/var/run/dpdk/rte",
                 "/var/tmp/dpdk_net_mlx5_*"]
    CONFIG = ("host_addr 10.10.1.2\nhost_netmask 255.255.255.0\nhost_gateway 10.10.1.3\nruntime_kthreads 1\n"
              "runtime_guaranteed_kthreads 1\nruntime_spinning_kthreads 1\nruntime_priority lc\nlog_level 5\n")

    def setUp(self):
        super().setUp()
        self.cpuidle("intel_idle", "menu")
        # the store's sources, and a make that builds the module it is asked for
        self.libs = str(self.tmp / "libs")
        source = Path(self.libs) / "share/caladan/ksched"
        source.mkdir(parents=True)
        (source / "Kbuild").write_text("obj-m += ksched.o fake_idle.o\n")
        (source / "Kbuild").chmod(0o444)
        source.chmod(0o555)
        self.addCleanup(source.chmod, 0o755)
        self.make('echo "$@" > "${3#M=}/arguments" && touch "${3#M=}/ksched.ko"')
        for patch in (mock.patch.object(stack_caladan.STACK, "root", self.root),
                      mock.patch.dict(stack_caladan.BUILD_ENVIRONMENT, PATH=f"{self.tmp / 'bin'}:{os.environ['PATH']}")):
            patch.start()
            self.addCleanup(patch.stop)

    def cpuidle(self, driver, governor):
        path = self.root / "sys/devices/system/cpu/cpuidle"
        path.mkdir(parents=True, exist_ok=True)
        (path / "current_driver").write_text(f"{driver}\n")
        (path / "current_governor_ro").write_text(f"{governor}\n")

    def make(self, script):
        path = self.tmp / "bin/make"
        path.parent.mkdir(exist_ok=True)
        path.write_text(f"#!/bin/sh\n{script}\n")
        path.chmod(0o755)


class CaladanTest(CaladanHost):
    def test_directpath(self):
        ksched, config = self.dir / "ksched", self.dir / "runtime.config"
        device = "rm -f /dev/ksched && mknod -m 600 /dev/ksched c 280 0"
        self.assertEqual(self.launch("caladan", cpus=[1, 2, 3, 4]), dict(
            nic="shared", modules=[*RDMA, [str(ksched / "ksched.ko"), "enable_pmu=0", "nouintr=1"]],
            files={"/sys/class/net/eno1/mtu": "1500", "/proc/sys/vm/max_map_count": "16777216",
                   "/proc/sys/kernel/shm_rmid_forced": "1"},
            leftovers=self.LEFTOVERS, processes=[
                dict(name="ksched-device", argv=["/bin/sh", "-c", device], env={}, cpus=[2, 3], ready=dict(exit=0),
                     stop="SIGINT"),
                dict(name="iokerneld", argv=[f"{self.libs}/bin/iokerneld", "ias", "noht", "1-3", "iokcores", "2:3",
                                             "nicpci", PCI],
                     env={}, cpus=[2, 3], ready=dict(log="running dataplane"), stop="SIGINT"),
                dict(name="mtd", argv=[*MTD, "--", "--config", str(config)], env={}, cpus=[1],
                     ready=dict(evalsync=True, log="directpath: qs ready rxq=1 txq=1"), stop="SIGINT")]))
        self.assertEqual(config.read_text(), self.CONFIG + "enable_directpath qs\n")
        self.assertEqual((ksched / "arguments").read_text(),
                         f"-C {self.root}/lib/modules/{os.uname().release}/build M={ksched} modules\n")
        self.assertEqual((ksched / "Kbuild").read_text(), "obj-m += ksched.o fake_idle.o\n")

    def test_iokernel(self):
        # one line of the configuration and the log line expected of the application, nothing else
        direct = self.launch("caladan", cpus=[1, 2, 3])
        directory = self.tmp / "iokernel"
        directory.mkdir()
        found = self.launch("caladan", cpus=[1, 2, 3], stack=dict(datapath="iokernel"), dir=str(directory))
        self.assertEqual((directory / "runtime.config").read_text(), self.CONFIG)
        self.assertEqual(found["processes"][-1]["ready"], dict(evalsync=True, log="WARNING: DIRECTPATH DISABLED"))
        found["processes"][-1].update(ready=direct["processes"][-1]["ready"])
        self.assertEqual(json.loads(json.dumps(found).replace(str(directory), str(self.dir))), direct)

    def test_two_threads_at_9000(self):
        found = self.launch("caladan", cpus=[4, 6, 8, 9], app=dict(threads=2), mtu=9000)
        self.assertIn("\nhost_mtu 9000\nenable_directpath qs\n", (self.dir / "runtime.config").read_text())
        _, iokerneld, mtd = found["processes"]
        self.assertEqual((iokerneld["argv"][3:6], iokerneld["cpus"]), (["4,6,8-9", "iokcores", "8:9"], [8, 9]))
        self.assertEqual((mtd["cpus"], mtd["ready"]["log"]), ([4, 6], "directpath: qs ready rxq=2 txq=2"))

    def test_a_module_root(self):
        extra = self.tmp / "modules/lib/modules" / os.uname().release / "extra"
        extra.mkdir(parents=True)
        given = dict(cpus=[1, 2, 3], stack=dict(modules=str(self.tmp / "modules")))
        with self.assertRaisesRegex(stacks.StackError, "stack: modules has no .*/extra/ksched.ko"):
            self.launch("caladan", **given)
        for name in ("ksched.ko", "fake_idle.ko"):
            (extra / name).touch()
        ksched = [str(extra / "ksched.ko"), "enable_pmu=0", "nouintr=1"]
        self.assertEqual(self.launch("caladan", **given)["modules"], [*RDMA, ksched])
        self.cpuidle("none", "menu")
        self.assertEqual(self.launch("caladan", **given)["modules"], [*RDMA, [str(extra / "fake_idle.ko")], ksched])
        self.assertFalse((self.dir / "ksched").exists())

    def test_what_it_refuses(self):
        self.refused(r"caladan needs 3 CPUs \(1 for the application's threads, 2 for its daemon\); cpus names 2", "caladan",
                     cpus=[1, 2])
        self.refused("stack: datapath is 'qs', not one of directpath, iokernel", "caladan", cpus=[1, 2, 3],
                     stack=dict(datapath="qs"))
        self.refused("DirectPath drives mlx5 queues, not a NIC of i40e", "caladan", cpus=[1, 2, 3],
                     nic=dict(interface="eno1", pci=PCI, driver="i40e"))
        self.pages(4000, 16)
        self.refused(f"caladan needs {stacks.CALADAN_PAGES} free hugepages of 2048 kB; the host has 4000", "caladan",
                     cpus=[1, 2, 3])

    def test_a_host_ksched_does_not_run_on(self):
        for driver, governor, message in (("none", "menu", "the host has no cpuidle driver"),
                                          ("intel_idle", "ladder", "the host's cpuidle governor is ladder")):
            with self.subTest(driver=driver, governor=governor):
                self.cpuidle(driver, governor)
                with self.assertRaisesRegex(stacks.StackError, message):
                    self.launch("caladan", cpus=[1, 2, 3], dir=str(Path(tempfile.mkdtemp(dir=self.tmp))))

    def test_a_build_that_fails_says_why(self):
        self.make("echo 'No rule to make target' >&2; exit 2")
        with self.assertRaisesRegex(stacks.StackError, r"ksched was not built for .*`make -C .* modules` exited with "
                                    r"status 2:\nNo rule to make target"):
            self.launch("caladan", cpus=[1, 2, 3])


class TasTest(test_launch.Host):
    LEFTOVERS = ["/dev/shm/tas_info", "/dev/hugepages1G/tas_memory", "/dev/hugepages1G/tas_internal",
                 "/dev/hugepages1G/rtemap_*", "/dev/hugepages/rtemap_*", "/var/run/dpdk/rte",
                 "/var/tmp/dpdk_net_mlx5_*"]

    def test_masstree(self):
        self.assertEqual(self.launch("tas", cpus=[1, 2, 3, 4]), dict(
            nic="shared", modules=RDMA, leftovers=self.LEFTOVERS, files=MTU, processes=[
                dict(name="tas-dp", argv=["/libs/bin/tas-dp", "--ip-addr=10.10.1.2/24", "--fp-cores-max=1",
                                          "--fp-no-autoscale", "--fp-no-ints", "--shm-len=4294967296", "--dpdk-extra=-a",
                                          f"--dpdk-extra={PCI}", "--dpdk-extra=--socket-mem=1024", "--dpdk-extra=-l",
                                          "--dpdk-extra=2,3", "--dpdk-extra=--main-lcore=2"],
                     env={}, cpus=[2, 3], ready=dict(log="TAS ready"), stop="SIGTERM"),
                dict(name="mtd", argv=MTD, env={}, cpus=[1], ready=dict(evalsync=True), stop="SIGINT")]))
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_two_threads_at_9000(self):
        found = self.launch("tas", cpus=[1, 2, 5, 7, 9], app=dict(threads=2), mtu=9000)
        self.assertEqual(found["files"], {"/sys/class/net/eno1/mtu": "9000"})
        tas, mtd = found["processes"]
        self.assertEqual((tas["cpus"], tas["argv"][2], tas["argv"][6], tas["argv"][-2:]), (
            [5, 7, 9], "--fp-cores-max=2", "--mtu=9000", ["--dpdk-extra=5,7,9", "--dpdk-extra=--main-lcore=5"]))
        self.assertEqual(mtd["cpus"], [1, 2])

    def test_what_it_refuses(self):
        self.refused(r"tas needs 3 CPUs \(1 for the application's threads, 2 for its daemon\); cpus names 2", "tas",
                     cpus=[1, 2])
        self.pages(4700, 7)
        self.refused("tas needs 8 free hugepages of 1048576 kB; the host has 7", "tas", cpus=[1, 2, 3])


if __name__ == "__main__":
    unittest.main()
