"""bin/stackbench-launch (launch) on the stacks with a daemon of their own: what each cell prints and writes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import selftest.support as support
from selftest import test_launch

sys.path.append(str(support.TESTS.parent / "launch"))

import stack_caladan  # noqa: E402
import stack_vpp  # noqa: E402
import stacks  # noqa: E402
from stacks import native  # noqa: E402

VARIANT, PCI, RDMA, EAL = test_launch.VARIANT, test_launch.PCI, test_launch.RDMA, test_launch.EAL
MTD = [f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117"]
# The port's MTU, which the daemon changes and the runner restores.
MTU = {"/sys/class/net/eno1/mtu": "1500"}
# SPDK's cell, whose 16 connections must hold 32 MiB each way.
SPDK = dict(app="spdk", stack="linux", variant=support.store("spdk"), paths={},
            workload=dict(port=4420, connections=16, subnqn="nqn.2016-06.io.spdk:stackbench", nsid=1, blocks=262144,
                          bdev="null", block_size=4096, in_capsule_data_size=4096, c2h_success=True))
SPDK_LOAD = dict(port=4420, connections=16, mtu=1500)
JUMBO = SPDK_LOAD | dict(mtu=9000)


class CaladanHost(test_launch.Host):
    """The node with what Caladan's launcher reads of it and a make of its own."""
    LEFTOVERS = ["/dev/ksched", "/run/iokernel.sock", "/dev/hugepages/rtemap_*", "/dev/hugepages1G/rtemap_*",
                 "/var/run/dpdk/rte", "/var/tmp/dpdk_net_mlx5_*"]
    CONFIG = ("host_addr 10.10.1.2\nhost_netmask 255.255.255.0\nhost_gateway 10.10.1.3\nruntime_kthreads 1\n"
              "runtime_guaranteed_kthreads 1\nruntime_priority lc\nlog_level 5\n")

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
                dict(name="ksched-device", argv=["/bin/sh", "-c", device], env=EAL, cpus=[2, 3], ready=dict(exit=0),
                     stop="SIGINT"),
                dict(name="iokerneld", argv=[f"{self.libs}/bin/iokerneld", "ias", "noht", "1-3", "iokcores", "2:3",
                                             "nicpci", PCI],
                     env=EAL, cpus=[2, 3], ready=dict(log="running dataplane"), stop="SIGINT"),
                dict(name="mtd", argv=[*MTD, "--", "--config", str(config)], env=EAL, cpus=[1],
                     ready=dict(evalsync=True, log="directpath: qs ready rxq=1 txq=1"), stop="SIGINT")]))
        self.assertEqual(config.read_text(), self.CONFIG + "enable_directpath qs\n")
        self.assertEqual((ksched / "arguments").read_text(),
                         f"-C {self.root}/lib/modules/{os.uname().release}/build M={ksched} modules\n")
        self.assertEqual((ksched / "Kbuild").read_text(), "obj-m += ksched.o fake_idle.o\n")

    def test_directpaths_ring_losses(self):
        # its queues are Verbs' on any card: the kernel's count, without a look at DPDK's
        argv, count = self.output("caladan", cpus=[1, 2, 3])["ring_losses"], self.tmp / "out_of_buffer"
        self.assertEqual(argv[-1], f"/sys/bus/pci/devices/{PCI}/infiniband/*/ports/1/hw_counters/out_of_buffer")
        argv[-1] = str(count)
        for text, want in ((None, ""), ("1_0", ""), ("0", "0\n"), ("7", "7\n")):
            if text:
                count.write_text(f"{text}\n")
            run = subprocess.run(argv, cwd="/", env={}, capture_output=True, text=True, timeout=10)
            self.assertEqual((run.returncode, run.stdout, bool(run.stderr)), (int(not want), want, not want))
            self.assertFalse((self.dir / "ring_losses.source").exists())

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

    def test_the_receive_window(self):
        # SPDK's 32 MiB, only in the version with our repairs; the others keep the authors' constant in both
        for cell, load, fixed, window in ((SPDK, SPDK_LOAD, True, dict(CALADAN_RECEIVE_WINDOW="33554432")),
                                          (SPDK, SPDK_LOAD, False, {}), (self.cell, {}, True, {})):
            with self.subTest(app=cell["app"], fixed=fixed), mock.patch.object(self, "cell", cell | dict(fixed=fixed)):
                directory = Path(tempfile.mkdtemp(dir=self.tmp))
                found = self.launch("caladan", cpus=[1, 2, 3], dir=str(directory), **load)
                self.assertEqual(found["processes"][-1]["env"], EAL | window)

    def test_what_it_refuses(self):
        self.refused(r"caladan needs 3 CPUs \(1 for the application's threads, 2 for its daemon\); cpus names 2", "caladan",
                     cpus=[1, 2])
        self.refused("stack: datapath is 'qs', not one of directpath, iokernel", "caladan", cpus=[1, 2, 3],
                     stack=dict(datapath="qs"))
        self.refused("DirectPath drives mlx5 queues, not a NIC of i40e", "caladan", cpus=[1, 2, 3],
                     nic=dict(interface="eno1", pci=PCI, driver="i40e"))
        short = stacks.CALADAN_PAGES - 1
        self.pages(short, 16)
        self.refused(f"caladan needs {stacks.CALADAN_PAGES} free hugepages of 2048 kB; the host has {short}", "caladan",
                     cpus=[1, 2, 3])

    def test_default_hugepage_size(self):
        # The runtime's memfd_create() takes the host's default size: refused before anything is written or built.
        self.meminfo(1048576)
        self.refused("caladan needs a default hugepage size of 2048 kB; .*/proc/meminfo reports 1048576 kB", "caladan",
                     cpus=[1, 2, 3])
        self.meminfo(None)
        self.refused("caladan needs a default hugepage size of 2048 kB; .*/proc/meminfo reports no Hugepagesize",
                     "caladan", cpus=[1, 2, 3])
        (self.root / "proc/meminfo").unlink()
        self.refused("caladan needs a default hugepage size of 2048 kB; .*/proc/meminfo reports no Hugepagesize",
                     "caladan", cpus=[1, 2, 3])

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
    LEFTOVERS = ["/dev/shm/tas_info", "/dev/hugepages/tas_memory", "/dev/hugepages/tas_internal",
                 "/dev/hugepages1G/rtemap_*", "/dev/hugepages/rtemap_*", "/var/run/dpdk/rte",
                 "/var/tmp/dpdk_net_mlx5_*"]

    # tas-dp on CPUs 2 and 3, for every application: the window has no scale, so no connection has more than 64 KiB.
    DAEMON = dict(name="tas-dp", argv=[
        "/libs/bin/tas-dp", "--ip-addr=10.10.1.2/24", "--fp-cores-max=1", "--nic-rx-descriptor=1024",
        "--nic-tx-descriptor=1024", "--tcp-link-bw=25", "--shm-len=4294967296", "--tcp-rxbuf-len=65536",
        "--tcp-txbuf-len=65536", "--dpdk-extra=-a", f"--dpdk-extra={PCI}", "--dpdk-extra=--socket-mem=1024",
        "--dpdk-extra=-l", "--dpdk-extra=2,3", "--dpdk-extra=--main-lcore=2"],
        env=EAL, cpus=[2, 3], ready=dict(log="TAS ready"), stop="SIGTERM")

    def test_masstree(self):
        self.assertEqual(self.launch("tas", cpus=[1, 2, 3, 4]), dict(
            nic="shared", modules=RDMA, leftovers=self.LEFTOVERS, processes=[
                self.DAEMON,
                dict(name="mtd", argv=MTD, env=EAL, cpus=[1], ready=dict(evalsync=True), stop="SIGINT")]))
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_two_threads(self):
        tas, mtd = self.launch("tas", cpus=[1, 2, 5, 7, 9], app=dict(threads=2))["processes"]
        self.assertEqual((tas["cpus"], tas["argv"][2], tas["argv"][-2:]), (
            [5, 7, 9], "--fp-cores-max=2", ["--dpdk-extra=5,7,9", "--dpdk-extra=--main-lcore=5"]))
        self.assertEqual(mtd["cpus"], [1, 2])

    def test_spdk(self):
        with mock.patch.object(self, "cell", SPDK):
            # 64 I/O and as many admin queue pairs still fit into the 4 GiB
            for load in (SPDK_LOAD, SPDK_LOAD | dict(connections=64)):
                self.assertEqual(self.launch("tas", cpus=[1, 2, 3], **load)["processes"][0], self.DAEMON)

    def test_the_fixed_version_gives_spdk_its_32_mib(self):
        with mock.patch.object(self, "cell", SPDK | dict(fixed=True)):
            daemon = self.launch("tas", cpus=[1, 2, 3], **SPDK_LOAD)["processes"][0]
            self.assertEqual(daemon["argv"], [
                {"--tcp-rxbuf-len=65536": "--tcp-rxbuf-len=33554432",
                 "--tcp-txbuf-len=65536": "--tcp-txbuf-len=33554432"}.get(arg, arg) for arg in self.DAEMON["argv"]])
            # 64 I/O and as many admin queue pairs of 64 MiB, and 1 GiB for the queues: 5 GiB beyond the live tests' 4
            self.pages(6656, 0)
            found = self.launch("tas", cpus=[1, 2, 3], **SPDK_LOAD | dict(connections=64))
            self.assertIn(f"--shm-len={9 << 30}", found["processes"][0]["argv"])
            self.pages(6655, 16)
            with self.assertRaisesRegex(stacks.StackError, "tas needs 6656 free hugepages of 2048 kB; the host has 6655"):
                self.launch("tas", cpus=[1, 2, 3], **SPDK_LOAD | dict(connections=64))
        # the small applications have 64 KiB in both versions
        with mock.patch.object(self, "cell", self.cell | dict(fixed=True)):
            self.assertEqual(self.launch("tas", cpus=[1, 2, 3])["processes"][0], self.DAEMON)

    def test_its_shared_memory_grows_with_the_connections(self):
        # 16,384 of 128 KiB, twice, and 1 GiB for the queues: 512 pages more than the live tests' for a GiB more
        found = self.launch("tas", cpus=[1, 2, 3], connections=16384)
        self.assertIn(f"--shm-len={5 << 30}", found["processes"][0]["argv"])
        self.pages(4607, 16)
        self.refused("tas needs 4608 free hugepages of 2048 kB; the host has 4607", "tas", cpus=[1, 2, 3],
                     connections=16384)

    def test_what_it_refuses(self):
        self.refused(r"tas needs 3 CPUs \(1 for the application's threads, 2 for its daemon\); cpus names 2", "tas",
                     cpus=[1, 2])
        self.refused("tas runs at MTU 1500, not 9000", "tas", cpus=[1, 2, 3], mtu=9000)
        self.pages(4095, 16)
        self.refused("tas needs 4096 free hugepages of 2048 kB; the host has 4095", "tas", cpus=[1, 2, 3])


class VppTest(test_launch.Host):
    def startup(self, main, workers, count, tail, rings=" num-rx-desc 1024 num-tx-desc 1024"):
        return (f"unix {{ nodaemon runtime-dir /run/vpp log {self.dir}/vpp.log cli-listen {self.dir}/cli.sock }}\n"
                f"cpu {{ main-core {main} corelist-workers {workers} }}\n"
                "plugins { path /libs/lib/vpp_plugins plugin dpdk_plugin.so { enable } }\n"
                f"dpdk {{ dev {PCI} {{ name native0 num-rx-queues {count} num-tx-queues {count}{rings} }} }}\n"
                f"session {{ enable }}\n{tail}")

    def test_masstree(self):
        found = self.launch("vpp", cpus=[1, 2, 3, 4])
        cli = ["/libs/bin/vppctl", "-s", f"{self.dir}/cli.sock"]
        shell = ["/bin/sh", "-c"]
        self.assertEqual(found, dict(
            nic="shared", modules=RDMA, leftovers=["/run/vpp", "/var/run/dpdk/vpp", "/var/tmp/dpdk_net_mlx5_*"], files=MTU,
            retransmits=[*shell, stack_vpp.RETRANSMITS, "sh", *cli, "show", "tcp", "stats"], processes=[
                dict(name="vpp", argv=["/libs/bin/vpp", "-c", f"{self.dir}/startup.conf"], env=EAL, cpus=[2, 3],
                     ready=dict(exec=[*shell, '[ -S "$1" ] && [ -S "$2" ]', "sh", cli[-1],
                                      "/run/vpp/app_ns_sockets/default"]), stop="SIGTERM"),
                dict(name="vpp-cli-1", argv=[*shell, stack_vpp.OBEYED, "sh", *cli, "set", "interface", "state", "native0",
                                             "up"], env=EAL, cpus=[2, 3], ready=dict(exit=0), stop="SIGTERM"),
                dict(name="vpp-cli-2", argv=[*shell, stack_vpp.OBEYED, "sh", *cli, "set", "interface", "ip", "address",
                                             "native0", "10.10.1.2/24"],
                     env=EAL, cpus=[2, 3], ready=dict(exit=0), stop="SIGTERM"),
                dict(name="mtd", argv=MTD, env=EAL | dict(VCL_CONFIG=f"{self.dir}/vcl.conf"), cpus=[1],
                     ready=dict(evalsync=True), stop="SIGINT")]))
        # 256 connections of 64 KiB each way (buffered twice), beside VPP's own 256 MiB
        self.assertEqual({path.name: path.read_text() for path in self.dir.iterdir()}, {
            "startup.conf": self.startup(2, 3, 1, "ethernet { default-mtu 1500 }\n"),
            "vcl.conf": ("vcl {\n  app-socket-api /run/vpp/app_ns_sockets/default\n  rx-fifo-size 65536\n"
                         "  tx-fifo-size 65536\n  segment-size 335544320\n}\n")})

    def test_two_threads_at_9000(self):
        found = self.launch("vpp", cpus=[1, 2, 5, 7, 9], app=dict(threads=2), mtu=9000)
        self.assertEqual((self.dir / "startup.conf").read_text(),
                         self.startup(5, "7,9", 2,
                                      "buffers { buffers-per-numa 65536 }\nethernet { default-mtu 9000 }\ntcp { mtu 9000 }\n",
                                      " num-rx-desc 8192 num-tx-desc 8192"))
        self.assertEqual((self.dir / "vcl.conf").read_text(),
                         ("vcl {\n  app-socket-api /run/vpp/app_ns_sockets/default\n  rx-fifo-size 65536\n"
                          "  tx-fifo-size 65536\n  segment-size 335544320\n}\n"))
        self.assertEqual((found["processes"][0]["cpus"], found["processes"][-1]["cpus"]), ([5, 7, 9], [1, 2]))

    def test_spdks_buffers(self):
        # rings of 1,024 frames each way, of a buffer each at 1500 and of 5, for which the port sets 8 aside, at 9000;
        # buffers-per-numa is named only when twice the rings exceed VPP's own 16,384
        rings = " num-rx-desc {0} num-tx-desc {0}"
        with mock.patch.object(self, "cell", SPDK):
            for load, tail, descriptors, one, two in (
                    (SPDK_LOAD, "ethernet { default-mtu 1500 }\n", 1024, "", ""),
                    (JUMBO, "ethernet { default-mtu 9000 }\ntcp { mtu 9000 }\n", 8192,
                     "buffers { buffers-per-numa 32768 }\n", "buffers { buffers-per-numa 65536 }\n")):
                self.launch("vpp", cpus=[1, 2, 3], **load)
                self.assertEqual((self.dir / "startup.conf").read_text(),
                                 self.startup(2, 3, 1, one + tail, rings.format(descriptors)))
                # 16 I/O and as many admin queue pairs of 64 MiB, and VPP's own 256 MiB
                self.assertEqual((self.dir / "vcl.conf").read_text(), (
                    "vcl {\n  app-socket-api /run/vpp/app_ns_sockets/default\n  rx-fifo-size 33554432\n"
                    "  tx-fifo-size 33554432\n  segment-size 2415919104\n}\n"))
                self.launch("vpp", cpus=[1, 2, 3, 4, 5], app=dict(threads=2), **load)
                self.assertEqual((self.dir / "startup.conf").read_text(),
                                 self.startup(3, "4,5", 2, two + tail, rings.format(descriptors)))

    def test_its_rings_at_other_mtus(self):
        # a frame is sent from one buffer up to 1948 and received into one up to 2034; at 4000 sent from 3, received into 2
        self.assertEqual([native.vpp_rings(mtu) for mtu in (1948, 1949, 2034, 2035, 4000)],
                         [(1024, 1024), (1024, 2048), (1024, 2048), (2048, 2048), (2048, 4096)])

    def test_what_it_refuses(self):
        self.refused(r"vpp needs 3 CPUs \(1 for the application's threads, 2 for its daemon\); cpus names 2", "vpp",
                     cpus=[1, 2])
        self.refused(r"stack has unknown fields: unknown", "vpp", cpus=[1, 2, 3], stack=dict(unknown=1))
        self.pages(4095, 16)
        self.refused("vpp needs 4096 free hugepages of 2048 kB; the host has 4095", "vpp", cpus=[1, 2, 3])
        server = native.Server(address="10.10.1.2", peer="10.10.1.3", prefix=24, pci=PCI, interface="eno1",
                               driver="mlx5_core", mtu=1500, connections=16, application=[1], daemon=[2, 3])
        paths = dict(backendLibs=self.libs, custom_dpdk=self.dpdk)
        for bad_settings, message in (
                ({"dpdk": {"foo": 1}}, "VPP settings sections are tcp, not dpdk"),
                ({"tcp": {"unknown-timer": 1}}, "VPP TCP timers are closewait-time, finwait2-time"),
                ({"tcp": {"closewait-time": 0}}, "VPP TCP timers must be whole seconds >= 1"),
                ({"tcp": {"closewait-time": True}}, "VPP TCP timers must be whole seconds >= 1")):
            with self.subTest(bad_settings=bad_settings), mock.patch.object(native, "required_settings",
                                                                           return_value=bad_settings):
                with self.assertRaisesRegex(stacks.StackError, message):
                    native.render("vpp", server, self.dir, paths, 2117)
        for bad_buffers in (2048, 0, True, 1 << 32):
            with self.subTest(bad_buffers=bad_buffers):
                with self.assertRaisesRegex(stacks.StackError, "VPP FIFO size .* is not 4096 to 4294967295"):
                    native.render("vpp", native.Server(**(vars(server) | dict(buffers=bad_buffers))),
                                  self.dir, paths, 2117)

    def answered(self, script, answer, status=0):
        """What <script> makes of a vppctl that answers <answer> with exit status <status>: (status, output)."""
        vppctl = self.tmp / "vppctl"
        (self.tmp / "answer").write_bytes(answer)
        vppctl.write_text(f"#!/bin/sh\ncat {self.tmp}/answer\nexit {status}\n")
        vppctl.chmod(0o755)
        found = subprocess.run(stack_vpp.shell(script, str(vppctl), "show"), capture_output=True, text=True)
        return found.returncode, found.stdout

    def test_a_refused_cli_command_fails_its_step(self):
        self.assertEqual(self.answered(stack_vpp.OBEYED, b"")[0], 0)
        # as VPP 25.06 answers, with exit status 0
        for answer in (b"set interface state: Interface in the error state\r\n",
                       b"set interface state: unknown interface `native0 up'\r\n"):
            with self.subTest(answer=answer):
                status, output = self.answered(stack_vpp.OBEYED, answer)
                self.assertEqual((status, output.strip()), (1, answer.decode().strip()))
        self.assertEqual(self.answered(stack_vpp.OBEYED, b"", 1)[0], 1)

    def test_the_retransmits(self):
        for answer, found in ((b"Thread 0:\r\nThread 1:\r\n", (0, "0\n")),
                              (b"Thread 0:\r\nThread 1:\r\n 7 timer expirations\r\n 12 segments retransmitted\r\n"
                               b"Thread 2:\r\n 30 segments retransmitted\r\n 2 timer retransmit events\r\n", (0, "42\n")),
                              (b"show: unknown input `tcp stats'\r\n", (1, "")), (b"", (1, ""))):
            with self.subTest(answer=answer):
                self.assertEqual(self.answered(stack_vpp.RETRANSMITS, answer), found)
        self.assertEqual(self.answered(stack_vpp.RETRANSMITS, b"Thread 0:\r\n", 1), (1, ""))


if __name__ == "__main__":
    unittest.main()
