"""bin/stackbench-launch (launch) on the stacks that live in the application, with no daemon: what each cell
prints and writes."""
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
from unittest import mock

from selftest import test_launch
from selftest.test_launch_daemons import JUMBO, SPDK, SPDK_LOAD

from parts import counter_output, in_directory, port_losses
import stack_ntcp
import stacks
from stacks import StackError, native

VARIANT, PCI, RDMA = test_launch.VARIANT, test_launch.PCI, test_launch.RDMA
MTD = [f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117"]
# The port's MTU, restored after a stack that sets its own.
MTU = {"/sys/class/net/eno1/mtu": "1500"}
# What an EAL of the default --file-prefix leaves behind.
LEFTOVERS = ["/dev/hugepages/rtemap_*", "/dev/hugepages1G/rtemap_*", "/var/run/dpdk/rte", "/var/tmp/dpdk_net_mlx5_*"]


def mtd(args, env):
    """mtd as every stack here starts it, on CPU 1, with the stack's arguments and environment."""
    return dict(name="mtd", argv=[*MTD, "--", *args] if args else MTD, env=env, cpus=[1], ready=dict(evalsync=True),
                stop="SIGINT")


def in_dir(output, directory):
    """<output> with its application started in <directory>."""
    process = output["processes"][-1]
    process["argv"] = ["/bin/sh", "-c", 'cd "$0" && exec "$@"', str(directory), *process["argv"]]
    return output


class GvisorTest(test_launch.Host):
    def test_masstree(self):
        expected = dict(nic="shared", offloads=["lro"], processes=[mtd([], dict(
            GOMAXPROCS="1", GVISOR_INTERFACE="eno1", GVISOR_ADDRESS="10.10.1.2/24", GVISOR_GATEWAY="10.10.1.3",
            GVISOR_SEND_BUFFER="65536", GVISOR_RECEIVE_BUFFER="131072"))])
        self.assertEqual(self.launch("gvisor"), expected)
        self.assertEqual(list(self.dir.iterdir()), [])
        # it takes its interface's MTU, no hugepages, and any NIC's kernel driver
        self.pages(0, 0)
        self.assertEqual(self.launch("gvisor", mtu=9000, nic=dict(interface="eno1", pci=PCI, driver="e1000")), expected)

    def test_spdks_buffers(self):
        # receiving, its request alone sizes them: 32 MiB, which gVisor doubles to a window of 32 MiB; sending, the
        # variable fixes the send range at the larger size
        found = self.launch("gvisor", **SPDK_LOAD)
        with mock.patch.object(self, "cell", SPDK):
            spdk = self.launch("gvisor", **SPDK_LOAD)
        self.assertEqual([path.name for path in self.dir.iterdir()], ["config.json"])
        self.assertEqual({key: spdk[key] for key in found if key != "processes"},
                         {key: value for key, value in found.items() if key != "processes"})
        small = found["processes"][0]["env"]
        self.assertEqual((small["GVISOR_SEND_BUFFER"], small.pop("GVISOR_RECEIVE_BUFFER")), ("65536", "131072"))
        self.assertEqual(spdk["processes"][0]["env"], small | dict(GVISOR_SEND_BUFFER="33554432"))
        sock, = (s for s in json.loads((self.dir / "config.json").read_text())["subsystems"] if s["subsystem"] == "sock")
        self.assertEqual(sock["config"][1:], [dict(method="sock_impl_set_options", params=dict(
            impl_name="utcp", recv_buf_size=33554432, send_buf_size=33554432))])

    def test_too_few_cpus(self):
        self.refused(r"gvisor needs 2 CPUs \(2 for the application's threads\); cpus names 1", "gvisor",
                     app=dict(threads=2))
        self.refused("gvisor serves with 1, 2 threads, not 4", "gvisor", cpus=[1, 2, 3, 4], app=dict(threads=4))


class RdmaTest(test_launch.Host):
    def config(self):
        path, = self.dir.iterdir()
        self.assertEqual(path.name, "rdma.json")
        return json.loads(path.read_text())

    def test_masstree(self):
        # the port stays the kernel's, with its address
        process = mtd([], dict(RDMA_MUX_CONFIG=str(self.dir / "rdma.json")))
        process["argv"] = [*MTD, "--pin", "--cores=1"]
        self.pages(0, 0)
        self.assertEqual(self.launch("rdma"), dict(nic="kernel", modules=RDMA, processes=[process]))
        config = self.config()
        self.assertEqual(config, dict(address="10.10.1.2", max_connections=384, slots=32))
        # a ConnectX-4 Lx's max_srq_wr, against what the engine asks for (stacks/rdma/include/rdma_mux.h)
        self.assertLessEqual(config["max_connections"] * (config["slots"] + 3), 32767)

    def test_it_follows_its_input(self):
        self.launch("rdma", connections=1000, stack=dict(slots=12, spare=1000), mtu=9000)
        self.assertEqual(self.config(), dict(address="10.10.1.2", max_connections=2000, slots=12))
        self.launch("rdma", stack=dict(spare=0))
        self.assertEqual(self.config(), dict(address="10.10.1.2", max_connections=256, slots=32))

    def test_what_it_refuses(self):
        self.refused("rdma serves with 1 threads, not 2", "rdma", cpus=[1, 2], app=dict(threads=2))
        self.refused(r"1025 connections, more than 1024 \(rdma: listen\(\) backlog 4096 clamped to "
                     "net.rdma_ucm.max_backlog 1024", "rdma", connections=1025)
        for slots in (0, 65536):
            self.refused(f"stack: slots {slots} is not 1 to 65535", "rdma", stack=dict(slots=slots))
        self.refused("stack: spare -1 is negative", "rdma", stack=dict(spare=-1))
        self.refused("stack has unknown fields: slot ", "rdma", stack=dict(slot=1))

    def test_no_list_of_the_live_tests_names_it(self):
        self.assertEqual(len(stacks.STACKS), 12)
        for names in (stacks.STACKS, stacks.BARE_STACKS, stacks.DPDK, stacks.KNOWN_LIMITATIONS, stacks.PASSTHRU_ROOTS,
                      *(diagnostic["stacks"] for diagnostic in stacks.DIAGNOSTICS.values())):
            self.assertNotIn("rdma", names)


class Eal(test_launch.Host):
    """The host fields and the refusals of a stack whose library starts EAL in the application."""

    def spdk(self, on, **changes):
        """The output for SPDK's cell, whose connections hold 32 MiB each way, for its load."""
        with mock.patch.object(self, "cell", SPDK):
            return self.launch(on, **SPDK_LOAD | changes)

    def expected(self, args, env, leftovers=LEFTOVERS):
        return dict(nic="shared", modules=RDMA, leftovers=leftovers, processes=[mtd(args, test_launch.EAL | env)])

    def refusals(self, stack, small=4096, large=0):
        self.refused(rf"{stack} needs 1 CPUs \(1 for the application's threads\); cpus names 0", stack, cpus=[])
        for mtu in (1499, 9001):
            self.refused(rf"not {mtu}$", stack, mtu=mtu)
        self.refused("no DPDK stack is known to run on a NIC of e1000 ", stack,
                     nic=dict(interface="eno1", pci=PCI, driver="e1000"))
        self.pages(small - 1, 16)
        self.refused(rf"{stack} needs {small} free hugepages of 2048 kB; the host has {small - 1} ", stack)
        if large:
            self.pages(small, large - 1)
            self.refused(rf"{stack} needs {large} free hugepages of 1048576 kB; the host has {large - 1} ", stack)
        self.pages(small, large)
        self.launch(stack)


class IipTest(Eal):
    ARGS = ["-l", "1", "--main-lcore", "1", "-a", PCI, "--iova-mode", "pa", "--", "-a", "0,10.10.1.2", "-e", "0"]

    def test_masstree(self):
        env = dict(IIP_SOCKET_BUFFERS="65536")
        self.assertEqual(self.launch("iip"), self.expected(self.ARGS, env))
        self.assertEqual(self.launch("iip", mtu=9000), self.expected([*self.ARGS, "-m", "9000"], env))
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_spdks_buffers(self):
        # what SPDK asks for on every stack; iip keeps its 1 MiB window and its 7 slots to send
        for mtu in (1500, 9000):
            self.assertEqual(self.spdk("iip", mtu=mtu)["processes"][0]["env"],
                             test_launch.EAL | dict(IIP_SOCKET_BUFFERS="33554432"))

    def test_refusals(self):
        self.refusals("iip")


class IxTest(Eal):
    CONFIG = """host_addr="10.10.1.2/24"
gateway_addr="10.10.1.3"
devices="0000:03:00.1,dv_flow_en=1"
cpu=[1]
batch=64
loader_path="/lib64/ld-linux-x86-64.so.2"
mtu=1500
rx_descriptor=1024
tx_descriptor=1024
maximum_flow=1024
"""

    def test_masstree(self):
        config = self.dir / "ix.cfg"
        self.assertEqual(self.launch("ix"), self.expected(["--config", str(config)], {}, LEFTOVERS[:-1] + [
            "/dev/shm/ix", LEFTOVERS[-1]]))
        self.assertEqual(config.read_text(), self.CONFIG)
        self.assertEqual(list(self.dir.iterdir()), [config])
        self.launch("ix", mtu=9000, connections=3000, cpus=[4, 6], app=dict(threads=2))
        self.assertEqual(config.read_text(), self.CONFIG.replace("mtu=1500", "mtu=9000").replace("[1]", "[4,6]")
                         .replace("maximum_flow=1024", "maximum_flow=3000"))

    def test_spdks_buffers(self):
        # no setting of IX reaches 32 MiB: SPDK runs with the authors' 64 KiB to send and 2.85 MiB to receive, in the same
        # pages as every application
        self.spdk("ix")
        self.assertEqual((self.dir / "ix.cfg").read_text(), self.CONFIG)
        self.pages(4096, 2)
        self.spdk("ix", connections=32)
        self.pages(4095, 2)
        with self.assertRaisesRegex(StackError, "ix needs 4096 free hugepages of 2048 kB; the host has 4095 "):
            self.spdk("ix", connections=32)

    def test_the_fixed_version_gives_spdk_its_32_mib(self):
        fixed, config = SPDK | dict(fixed=True), self.dir / "ix.cfg"
        with mock.patch(f"{__name__}.SPDK", fixed), mock.patch.object(native, "ix_tcp", wraps=native.ix_tcp) as record:
            # 64 rings of 32 MiB fit where the original has 1,024 of 64 KiB, enough for 32 I/O and as many admin queue pairs
            for connections in (16, 32):
                self.pages(4096, 2)
                self.spdk("ix", connections=connections)
                self.assertEqual(config.read_text(), self.CONFIG.replace("maximum_flow=1024", "maximum_flow=64")
                                 + "tcp_buffer=33554432\n")
                self.assertEqual(record.call_args, mock.call(32 << 20))
            self.pages(5120, 2)
            self.spdk("ix", connections=64)
            self.assertIn("maximum_flow=128\n", config.read_text())
            self.pages(5119, 2)
            with self.assertRaisesRegex(StackError, "ix needs 5120 free hugepages of 2048 kB; the host has 5119 "):
                self.spdk("ix", connections=64)
        # every other application has the authors' sizes in both versions
        self.pages(4096, 2)
        with mock.patch.object(self, "cell", self.cell | dict(fixed=True)):
            self.launch("ix")
        self.assertEqual(config.read_text(), self.CONFIG)

    def test_the_record_of_its_tcp(self):
        # (receive window, its scale, lwIP's and the socket's send buffer) as stacks/ix has them (tests/tcp_buffer_key.c)
        def sizes(*args):
            tcp = native.ix_tcp(*args)
            self.assertEqual(tcp["reported_socket_buffers"],
                             dict(so_rcvbuf=tcp["receive_window"], so_sndbuf=tcp["socket_send_buffer"]))
            return [tcp[name] for name in ("receive_window", "receive_window_scale", "lwip_send_buffer",
                                           "socket_send_buffer")]
        self.assertEqual(sizes(), [2990080, 7, 65536, 65536])
        self.assertEqual(sizes(32 << 20), [32 << 20, 10, 32 << 20, 32 << 20])

    def test_refusals(self):
        # its listener resets beyond listen()'s backlog
        self.refused(r"5000 connections, more than 4096 \(IX: ", "ix", connections=5000)
        self.refusals("ix", large=2)


class DemikernelTest(Eal):
    CONFIG = f"""demikernel:
  local_ipv4_addr: "10.10.1.2"
  local_link_addr: "{test_launch.MAC}"
dpdk:
  eal_init: ["stackbench", "-l", "1", "-n", "4", "-a", "{PCI}", "--proc-type=auto", "--file-prefix=cell"]
inetstack_config:
  mtu: 1500
  enable_jumbo_frames: false
  udp_checksum_offload: false
  tcp_checksum_offload: false
  arp_table: {{}}
  arp_request_retries: 5
  arp_request_timeout: 20
  arp_cache_ttl: 15
"""
    # 64 KiB each way
    SIZES = "  receive_window_size: 32768\n  window_scale: 1\n  send_buffer_size: 65536\n"

    def test_masstree(self):
        config = self.dir / "catnip.yaml"
        env = dict(LIBOS="catnip", CONFIG_PATH=str(config))
        leftovers = ["/dev/hugepages/cellmap_*", "/dev/hugepages1G/cellmap_*", "/var/run/dpdk/cell", "/var/tmp/dpdk_net_mlx5_*"]
        self.assertEqual(self.launch("demikernel"), self.expected([], env, leftovers))
        self.assertEqual(config.read_text(), self.CONFIG + self.SIZES)
        self.assertEqual(list(self.dir.iterdir()), [config])
        self.assertEqual(self.launch("demikernel", mtu=9000), self.expected([], env, leftovers))
        self.assertEqual(config.read_text(), self.CONFIG.replace("mtu: 1500", "mtu: 9000").replace(
            "jumbo_frames: false", "jumbo_frames: true") + self.SIZES)

    def test_spdks_buffers(self):
        # 32 MiB don't fit the original's fixed 8,191 packet buffers: SPDK runs with the authors' own window and send limit
        for mtu in (1500, 9000):
            with self.subTest(mtu=mtu):
                self.spdk("demikernel", mtu=mtu)
                self.assertNotRegex((self.dir / "catnip.yaml").read_text(),
                                    "receive_window_size|window_scale|send_buffer_size|body_pool_size")

    def test_the_fixed_version_gives_spdk_its_32_mib(self):
        for connections, pool in (16, 381327), (64, 1492095):
            with self.subTest(connections=connections), mock.patch.object(self, "cell", SPDK | dict(fixed=True)):
                self.launch("demikernel", **SPDK_LOAD | dict(connections=connections))
                self.assertEqual((self.dir / "catnip.yaml").read_text(), self.CONFIG + "  receive_window_size: 32768\n"
                                 f"  window_scale: 10\n  send_buffer_size: 33554432\n  body_pool_size: {pool}\n")
        # the small applications have 64 KiB in both versions, and the original's packet buffers
        with mock.patch.object(self, "cell", self.cell | dict(fixed=True)):
            self.launch("demikernel")
            self.assertEqual((self.dir / "catnip.yaml").read_text(), self.CONFIG + self.SIZES)

    def test_every_key_is_one_the_library_reads(self):
        # its YAML parser passes over a key nobody asks for
        with mock.patch.object(self, "cell", SPDK | dict(fixed=True)):
            self.launch("demikernel", **SPDK_LOAD)
        root = Path(__file__).resolve().parents[2] / "stacks/demikernel/src"
        if not root.is_dir():
            self.skipTest("needs the checkout's stacks/")
        source = "".join((root / name).read_text() for name in ("demikernel/config.rs", "inetstack/config/tcp.rs",
                                                                   "catnip/runtime/mod.rs"))
        keys = re.findall(r"^ *(\w+):", (self.dir / "catnip.yaml").read_text(), re.M)
        self.assertEqual([key for key in keys if f'"{key}"' not in source], [])

    def test_refusals(self):
        self.refused("demikernel serves with 1 threads, not 2", "demikernel", cpus=[1, 2], app=dict(threads=2))
        self.refusals("demikernel")


class FStackTest(Eal):
    def test_masstree(self):
        config = self.dir / "fstack.ini"
        self.assertEqual(self.launch("fstack"), self.expected(
            [f"--conf={config}", "--proc-id=0", "--proc-type=primary"], {},
            LEFTOVERS[:-1] + ["/var/run/ff_primary.conf", LEFTOVERS[-1]]))
        self.assertEqual(config.read_text(), f"""[dpdk]
lcore_mask=2
channel=4
promiscuous=1
numa_on=1
tx_csum_offoad_skip=0
tso=0
lro=0
vlan_strip=1
idle_sleep=0
pkt_tx_delay=100
idle_loop_interval=100
symmetric_rss=0
port_list=0
nb_vdev=0
nb_bond=0
allow={PCI}
[pcap]
enable=0
snaplen=96
savelen=16777216
savepath=.
timestamp_precision=0
[kni]
enable=0
[port0]
addr=10.10.1.2
netmask=255.255.255.0
broadcast=10.10.1.255
gateway=10.10.1.3
[freebsd.boot]
hz=100
fd_reserve=1024
kern.ipc.maxsockets=262144
net.inet.tcp.syncache.hashsize=4096
net.inet.tcp.syncache.bucketlimit=100
net.inet.tcp.tcbhashsize=65536
kern.ncallout=262144
kern.features.inet6=1
[freebsd.sysctl]
kern.ipc.somaxconn=32768
kern.ipc.maxsockbuf=73728
net.add_addr_allfibs=1
net.link.ether.inet.maxhold=5
net.inet.tcp.fast_finwait2_recycle=1
net.inet.tcp.finwait2_timeout=5000
net.inet.tcp.sendspace=65536
net.inet.tcp.recvspace=65536
net.inet.tcp.cc.algorithm=cubic
net.inet.tcp.sendbuf_max=65536
net.inet.tcp.recvbuf_max=65536
net.inet.tcp.sendbuf_auto=0
net.inet.tcp.recvbuf_auto=0
net.inet.tcp.sendbuf_inc=16384
net.inet.tcp.sack.enable=1
net.inet.tcp.blackhole=1
net.inet.tcp.msl=2000
net.inet.tcp.delayed_ack=1
net.inet.tcp.rfc1323=1
net.inet.udp.blackhole=1
net.inet.ip.redirect=0
net.inet.ip.forwarding=0
net.inet.ip.portrange.randomized=1
net.inet6.ip6.auto_linklocal=1
net.inet6.ip6.accept_rtadv=2
net.inet6.icmp6.rediraccept=1
net.inet6.ip6.forwarding=0
net.inet6.ip6.dad_count=0
net.inet.tcp.functions_default=freebsd
net.inet.tcp.hpts.minsleep=250
net.inet.tcp.hpts.maxsleep=51200
""")
        self.assertEqual(list(self.dir.iterdir()), [config])
        at_1500 = config.read_text()
        self.launch("fstack", mtu=9000)
        self.assertEqual(config.read_text(), at_1500.replace(
            "[pcap]\n", "mtu_enable=1\nmax_mtu=9000\nmbuf_mode=large\n[pcap]\n").replace(
            "[freebsd.boot]\n", "mtu=9000\n[freebsd.boot]\n"))

    def test_spdks_buffers(self):
        # SPDK's connections start at the authors' sizes and grow to 32 MiB. Both MTUs use the native packet pool.
        for load in (SPDK_LOAD, JUMBO):
            self.spdk("fstack", **load)
            spdk = (self.dir / "fstack.ini").read_text()
            self.launch("fstack", **load)
            own = (self.dir / "fstack.ini").read_text()
            self.assertNotIn("nb_mbuf", own)
            for small, its in (("ipc.maxsockbuf=73728", "ipc.maxsockbuf=67108864"),
                               ("sendspace=65536", "sendspace=16384"), ("recvspace=65536", "recvspace=8192"),
                               ("sendbuf_max=65536", "sendbuf_max=33554432"), ("recvbuf_max=65536", "recvbuf_max=33554432"),
                               ("sendbuf_auto=0", "sendbuf_auto=1"), ("recvbuf_auto=0", "recvbuf_auto=1")):
                self.assertEqual(own.count(small), 1)
                own = own.replace(small, its)
            self.assertEqual(spdk, own)

    def test_the_fixed_version_asks_about_a_closed_window_sooner(self):
        # after one resend timeout, which FreeBSD's rexmit_slop and rexmit_min keep at 230 ms; on every application
        def config(fixed, launch):
            with mock.patch(f"{__name__}.SPDK", SPDK | dict(fixed=fixed)), \
                    mock.patch.object(self, "cell", self.cell | dict(fixed=fixed)):
                launch("fstack")
            return (self.dir / "fstack.ini").read_text()
        for launch in (self.launch, self.spdk):
            original = config(False, launch)
            self.assertNotIn("persmin", original)
            self.assertEqual(config(True, launch), original + "net.inet.tcp.persmin=230\n")
        root = Path(__file__).resolve().parents[2] / "stacks/fstack"
        if not root.is_dir():
            self.skipTest("needs the checkout's stacks/")
        timer = (root / "freebsd/netinet/tcp_timer.h").read_text()
        slop, least = (int(re.search(rf"^#define\s+{name}\s+MSEC_2_TICKS\((\d+)\)", timer, re.M)[1])
                       for name in ("TCPTV_CPU_VAR", "TCPTV_MIN"))
        self.assertEqual(native.FSTACK_PERSMIN, slop + least)
        # the stack's own tests run with the same value
        self.assertIn(f'"net.inet.tcp.persmin={native.FSTACK_PERSMIN}\\n"', (root / "tests/faults/loss.h").read_text())

    def test_refusals(self):
        self.refused("fstack serves with 1 threads, not 2", "fstack", cpus=[1, 2], app=dict(threads=2))
        self.refusals("fstack")


class MtcpTest(Eal):
    CONFIG = f"""io = dpdk
num_cores = 1
core_mask = 0002
num_mem_ch = 4
port = mtcp0
max_concurrency = 10000
max_num_buffers = 10000
rcvbuf = 65536
sndbuf = 65536
mtu = 1500
rx_descriptor = 1024
tx_descriptor = 1024
tcp_timeout = 30
tcp_timewait = 0
stat_print = mtcp0
eal_allow = {PCI}
"""

    def test_masstree(self):
        config = self.dir / "mtcp.conf"
        self.assertEqual(self.launch("mtcp"), in_dir(self.expected(["--mtcp-config", str(config)], {}), self.dir)
                         | dict(dummy="mtcp0", files=MTU))
        self.assertEqual(config.read_text(), self.CONFIG)
        self.assertEqual(list(self.dir.iterdir()), [config])
        self.launch("mtcp", mtu=9000, connections=16, cpus=[4, 6], app=dict(threads=2))
        self.assertEqual(config.read_text(), self.CONFIG.replace("mtu = 1500", "mtu = 9000")
                         .replace("num_cores = 1\ncore_mask = 0002", "num_cores = 2\ncore_mask = 0050"))

    def test_spdks_buffers(self):
        # 64 buffers each way: 16 connections, as many admin queue pairs and as many of both closing
        config = self.dir / "mtcp.conf"
        wanted = (self.CONFIG.replace("max_num_buffers = 10000", "max_num_buffers = 64")
                  .replace("buf = 65536", "buf = 33554432"))
        for mtu in (1500, 9000):
            self.spdk("mtcp", mtu=mtu)
            self.assertEqual(config.read_text(), wanted.replace("mtu = 1500", f"mtu = {mtu}"))
        # each pool in 1 GiB pages of its own: 2 x 3 and one of packet buffers
        config.unlink()
        self.pages(4700, 6)
        with self.assertRaisesRegex(StackError, "mtcp needs 7 free hugepages of 1048576 kB; the host has 6 "):
            self.spdk("mtcp")
        self.pages(4096, 7)
        self.spdk("mtcp")
        # 100 connections: 400 buffers of 34 MiB, 14 pages a pool
        with self.assertRaisesRegex(StackError, "mtcp needs 29 free hugepages of 1048576 kB; the host has 7 "):
            self.spdk("mtcp", connections=100)

    def test_refusals(self):
        # its buffers' pages: 31 of 2 x 40,000 in each, 2 x 2,581 + 10 + 512
        self.refused("mtcp needs 5684 free hugepages of 2048 kB; the host has 4700 ", "mtcp", connections=40000)
        self.refusals("mtcp", large=2)


class SeastarTest(Eal):
    def args(self, mtu="1500", memory="4028M"):
        # with the authors' default backend it doesn't end on the stop signal (tests/launch/seastar_stop.py)
        return ["--reactor-backend", "linux-aio", "--network-stack", "native", "--dpdk-pmd", "--lro", "off",
                "--hw-fc", "off", "--dhcp", "0",
                "--host-ipv4-addr", "10.10.1.2", "--gw-ipv4-addr", "10.10.1.3", "--netmask-ipv4-addr", "255.255.255.0",
                "--smp", "1", "--cpuset", "1", "--memory", memory, "--mtu", mtu, "--dpdk-allow", PCI]

    def test_masstree(self):
        self.assertEqual(self.launch("seastar"), self.expected(self.args(), {}))
        # the largest MTU whose frames fit a receive buffer
        self.assertEqual(self.launch("seastar", mtu=2026, connections=16), self.expected(self.args("2026"), {}))
        # beyond 256 connections its memory grows with them, in ordinary pages
        self.assertEqual(self.launch("seastar", connections=600), self.expected(self.args(memory="8156M"), {}))
        self.assertEqual(self.launch("seastar", connections=1000), self.expected(self.args(memory="12956M"), {}))
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_the_fixed_version(self):
        # its memory in hugepages with EAL's part in it, and no buffer size: masstree keeps the authors'
        def expected(memory):
            return self.expected([*self.args(memory=memory), "--hugepages", "/dev/hugepages"],
                                 dict(LD_PRELOAD="/dpdk/lib/librte_net_mlx5.so"))
        with mock.patch.object(self, "cell", self.cell | dict(fixed=True)):
            self.assertEqual(self.launch("seastar"), expected("4096M"))
            self.assertEqual(self.launch("seastar", connections=600), expected("8224M"))
            # 1024 + 12 x 1000 MiB, and 256 pages
            self.refused("seastar needs 6768 free hugepages of 2048 kB; the host has 4700 ", "seastar", connections=1000)
            self.refusals("seastar")

    def test_refusals(self):
        for mtu in (2027, 9000):
            self.refused(f"seastar runs at an MTU of up to 2026, whose frames fit one receive buffer, not {mtu}$", "seastar",
                         mtu=mtu)
        self.refusals("seastar")


class CounterOutputTest(test_launch.Host):
    measured = dict(count=0, source="rx_missed")

    def setUp(self):
        super().setUp()
        self.pin = self.dir / "ring_losses.source"

    def test_only_valid_readings_pin_a_source(self):
        verbs = dict(count=7, source="verbs.out_of_buffer")
        path = "/sys/mlx5_0/out_of_buffer"
        invalid = [dict(self.measured, count=value) for value in (True, False, 0.0, -1, None, "7")]
        invalid += [dict(source="rx_missed"), dict(count=7), dict(self.measured, source="unknown"),
                    dict(self.measured, path=path), dict(self.measured, extra=1), dict(verbs, path=path, extra=1),
                    dict(self.measured, rx_missed_unmeasured="no DevX"), verbs]
        invalid += [dict(verbs, path=value) for value in (None, 7, "", " ", "relative", f"{path} ", f"{path}\0")]
        invalid += [dict(verbs, path=path, rx_missed_unmeasured=value)
                    for value in (None, 7, "", "   ", "\t\n", " no DevX", "no DevX ")]
        for number, reading in enumerate(invalid):
            with self.subTest(reading=reading):
                pin = self.dir / str(number)
                with self.assertRaises(StackError):
                    counter_output(reading, pin)
                self.assertFalse(pin.exists())
        reason = dict(rx_missed_unmeasured="no DevX")
        self.assertEqual(json.loads(counter_output(dict(verbs, path=path, **reason), self.pin)), verbs | reason)
        self.assertEqual(self.pin.read_text(), f"verbs.out_of_buffer at {path}")

    def test_only_an_unmeasured_rx_missed_takes_a_reason(self):
        kernel = self.tmp / "out_of_buffer"
        kernel.write_text("7")
        for name, counters, reason in (("rx_missed", dict(rx_missed=0), "no DevX"), ("rx_missed", {}, "no DevX"),
                                       ("rx_missed", dict(rx_missed=None), " "), ("rx_out_of_buffer", {}, ""),
                                       ("rx_out_of_buffer", {}, "no DevX")):
            with self.subTest(name=name, counters=counters, reason=reason), self.assertRaises(StackError):
                port_losses(counters, name, str(kernel), reason)

    def test_failed_encoding_or_publication_leaves_no_pin(self):
        for module, name, error in ((json, "dumps", ValueError("encoding")), (os, "link", OSError("publication")),
                                    (os, "fchmod", PermissionError("permissions"))):
            with self.subTest(name=name), mock.patch.object(module, name, side_effect=error):
                with self.assertRaisesRegex(type(error), str(error)):
                    counter_output(self.measured, self.pin)
                self.assertEqual(list(self.dir.iterdir()), [])
        self.assertEqual(json.loads(counter_output(self.measured, self.pin)), self.measured)
        self.dir.chmod(0o555)
        self.addCleanup(self.dir.chmod, 0o755)
        self.assertEqual(json.loads(counter_output(self.measured, self.pin)), self.measured)
        if not os.access(self.dir, os.W_OK):
            with self.assertRaises(PermissionError):
                counter_output(self.measured, self.dir / "new")
            self.assertEqual(list(self.dir.iterdir()), [self.pin])

    def test_another_reader_publishes_first(self):
        self.addCleanup(os.umask, os.umask(0o077))
        link = os.link

        def publish(temporary, destination):
            # Both readers see no pin. The second finishes just before the first tries to publish.
            self.assertFalse(self.pin.exists())
            self.assertEqual(Path(temporary).parent, self.dir)
            self.assertEqual(Path(temporary).read_text(), "rx_missed")
            self.assertEqual(Path(temporary).stat().st_mode & 0o7777, 0o644)
            with mock.patch.object(os, "link", link):
                self.assertEqual(json.loads(counter_output(other, self.pin)), other)
            link(temporary, destination)

        for source in ("rx_missed", "rx_missed_errors"):
            other = dict(count=9, source=source)
            self.pin.unlink(missing_ok=True)
            with self.subTest(source=source), mock.patch.object(os, "link", side_effect=publish) as attempt:
                if source == "rx_missed":
                    self.assertEqual(json.loads(counter_output(self.measured, self.pin)), self.measured)
                else:
                    with self.assertRaisesRegex(StackError, "source changed"):
                        counter_output(self.measured, self.pin)
                attempt.assert_called_once()
                self.assertEqual(self.pin.read_text(), source)
                self.assertEqual(self.pin.stat().st_mode & 0o7777, 0o644)
                self.assertEqual(list(self.dir.iterdir()), [self.pin])

    def test_an_unreadable_or_corrupt_pin_is_never_replaced(self):
        target = self.tmp / "target"
        self.pin.symlink_to(target)
        for exists in (False, True):
            if exists:
                target.write_text("rx_missed")
            with self.subTest(exists=exists):
                with self.assertRaises(OSError) as error:
                    counter_output(self.measured, self.pin)
                self.assertEqual(error.exception.errno, errno.ELOOP)
                self.assertTrue(self.pin.is_symlink())
        self.pin.unlink()
        for data in (b"", b"rx_miss", b"\xff"):
            self.pin.write_bytes(data)
            with self.subTest(data=data), self.assertRaises(ValueError):
                counter_output(self.measured, self.pin)
            self.assertEqual(self.pin.read_bytes(), data)
        self.pin.unlink()
        self.pin.mkdir()
        with self.assertRaises(IsADirectoryError):
            counter_output(self.measured, self.pin)


class Shim(threading.Thread):
    """ntcp's status writer (stacks/ntcp/src/status.rs): it answers the latest request alone, each token once, owner o
    <delays>[o] seconds after the request (None: never) with its counters, <counts>[o] more segments retransmitted at each
    answer. `tokens`: the requests it took."""

    def __init__(self, path, counts, delays=None, **header):
        super().__init__(daemon=True)
        self.path, self.counts, self.delays = path, counts, delays or [0] * len(counts)
        self.header = dict(schema=native.NTCP_STATUS_SCHEMA, address="10.10.1.2") | header
        self.members = [dict(owner=owner, address="10.10.1.2", state="running", listening=[2117], snapshot=None)
                        for owner in range(len(counts))]
        self.tokens, self.total, self.ended = [], [0] * len(counts), threading.Event()
        self.write()

    def write(self):
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(json.dumps(dict(self.header, members=self.members)))
        temporary.replace(self.path)

    def counters(self, owner):
        self.total[owner] += self.counts[owner]
        return dict(retransmitted_segments=self.total[owner], timeout_retransmitted_segments=1)

    def run(self):
        since, waiting = 0, []
        while not self.ended.wait(0.001):
            token = native.requested_snapshot(dict(status=str(self.path)))
            if token is not None and token not in self.tokens[-1:]:
                self.tokens.append(token)
                since, waiting = time.monotonic(), list(range(len(self.members)))
            due = [owner for owner in waiting if self.delays[owner] is not None
                   and time.monotonic() >= since + self.delays[owner]]
            for owner in due:
                self.members[owner]["snapshot"] = dict(token=self.tokens[-1], counters=self.counters(owner))
                waiting.remove(owner)
            if due:
                if "port" in self.header:
                    self.header["port"]["since_start"]["snapshot"]["token"] = token
                self.write()


class NtcpRetransmitsTest(test_launch.Host):
    def setUp(self):
        super().setUp()
        self.status = self.dir / native.NTCP_STATUS
        self.pin = self.dir / "ring_losses.source"

    def shim(self, *args, **options):
        shim = Shim(self.status, *args, **options)
        shim.start()
        self.addCleanup(shim.join)
        self.addCleanup(shim.ended.set)
        return shim

    def count(self):
        return stack_ntcp.retransmitted(str(self.status))

    def fails(self, message, seconds=0.1):
        with mock.patch.object(native, "NTCP_SNAPSHOT_SECONDS", seconds), \
                self.assertRaisesRegex(StackError, message):
            self.count()

    def losses(self, argv, want, source=None, **details):
        run = subprocess.run(argv, cwd="/", env={}, capture_output=True, text=True, timeout=10)
        if want is None:
            self.assertTrue(run.returncode and run.stderr and not run.stdout, run)
            return run.stderr
        if source is not None:
            self.assertEqual((run.returncode, run.stderr), (0, ""))
            result = json.loads(run.stdout)
            self.assertEqual(result, dict(count=want, source=source, **details))
            self.assertIs(type(result["count"]), int)
        else:
            self.assertEqual((run.returncode, run.stdout, run.stderr), (0, f"{want}\n", ""))

    def kernel(self, argv):
        """<argv>, its kernel counter the file returned, not yet there."""
        pattern = f"/sys/bus/pci/devices/{PCI}/infiniband/*/ports/1/hw_counters/out_of_buffer"
        path = self.tmp / "mlx5_0/out_of_buffer"
        path.parent.mkdir(exist_ok=True)
        path.unlink(missing_ok=True)
        argv[argv.index(pattern)] = str(self.tmp / "*/out_of_buffer")
        return path

    def test_ring_losses(self):
        def answers(text):
            fake.write_text(f"#!{sys.executable} -IB\nprint({text!r})\n")
            fake.chmod(0o755)

        argv, fake = self.output()["ring_losses"], self.tmp / "ethtool"
        argv[argv.index("/ethtool")] = str(fake)
        for line, want in (("rx_out_of_buffer: 0", 0), ("rx_out_of_buffer: 7", 7), ("unknown interface", None),
                           ("rx_out_of_buffer: ?", None)):
            answers(line)
            self.losses(argv, want)

        def vpp(**changes):
            argv = self.output("vpp", cpus=[1, 2, 3], **changes)["ring_losses"]
            argv[argv.index("/libs/bin/vppctl")] = str(fake)
            return argv

        fake = self.tmp / "vppctl"
        stats = "native0 1 up native0\n  extended stats:\n    rx_good_packets  5"
        for source in ("verbs.out_of_buffer", "rx_out_of_buffer"):
            directory = self.tmp / source
            directory.mkdir()
            argv = vpp(dir=str(directory))
            kernel = self.kernel(argv)
            answers(stats)
            self.losses(argv, None)
            for count in (0, 9):
                kernel.write_text(f"{count}\n")
                for text in ("unknown interface", f"{stats}\n    rx_out_of_buffer  ?", f"{stats}\n    rx_out_of_buffer",
                             f"{stats}\n    rx_out_of_buffer  0\n    rx_out_of_buffer  9"):
                    answers(text)
                    self.losses(argv, None)
                if source == "verbs.out_of_buffer":
                    answers(stats)
                    self.losses(argv, count, source)
                else:
                    for value in (0, 7):
                        answers(f"{stats}\n    rx_out_of_buffer  {value}")
                        self.losses(argv, value, source)
            # Use the source a misparsed line would select, so a source change cannot mask the error.
            if source == "verbs.out_of_buffer":
                invalid = ("    rx_good_bytes  -5", "    rx_out_of_buffer  7 extra", "rx_out_of_buffer  7")
            else:
                invalid = [f"    rx_out_of_buffer  {n}" for n in ("-1", "+7", "1_0", "٥")]
            for line in invalid:
                with self.subTest(line=line):
                    answers(f"{stats}\n{line}")
                    self.losses(argv, None)
            answers(stats if source == "rx_out_of_buffer" else f"{stats}\n    rx_out_of_buffer  9")
            self.assertIn("source changed", self.losses(argv, None))
        argv = vpp(nic=dict(interface="eno1", pci=PCI, driver="i40e"))
        answers(stats)
        self.losses(argv, None)
        answers(f"{stats}\n    rx_missed_errors  0")
        self.losses(argv, 0, "rx_missed_errors")

    def ntcp_losses(self, **changes):
        argv = self.output("ntcp", cpus=[1000, min(os.sched_getaffinity(0))], **changes)["ring_losses"]
        self.losses(argv, None)
        read = dict(rx_nombuf=9)
        shim = self.shim([1], port=dict(since_start=dict(snapshot=read)))
        return argv, read, shim

    def test_ntcp_rx_missed_including_zero_never_uses_verbs(self):
        argv, read, shim = self.ntcp_losses()
        kernel = self.kernel(argv)
        for value, count in ((0, 9), (7, 0), (7, 9)):
            kernel.write_text(f"{count}\n")
            read.update(rx_missed=value)
            self.losses(argv, value, "rx_missed")
        read.update(rx_missed=None, rx_missed_unmeasured="no DevX")
        self.assertIn("source changed", self.losses(argv, None))
        self.assertEqual(len(shim.tokens), 4)

    def test_ntcp_unmeasured_preserves_the_reason_and_verbs_count(self):
        argv, read, shim = self.ntcp_losses()
        kernel = self.kernel(argv)
        reason = dict(rx_missed_unmeasured="no DevX")
        read.update(rx_missed=None, **reason)
        self.assertIn("no DevX", self.losses(argv, None))
        for count in (0, 7):
            kernel.write_text(f"{count}\n")
            self.losses(argv, count, "verbs.out_of_buffer", **reason)
        read.update(rx_missed=7, rx_missed_unmeasured=None)
        self.assertIn("source changed", self.losses(argv, None))
        self.assertEqual(len(shim.tokens), 4)

    def test_ntcp_fallback_requires_one_stable_verbs_counter(self):
        argv, read, _ = self.ntcp_losses()
        read.update(rx_missed=None, rx_missed_unmeasured="no DevX")
        kernel = self.kernel(argv)
        for text in ("?", "-1", "1_0"):
            kernel.write_text(text)
            self.assertIn("no DevX", self.losses(argv, None))
        kernel.write_text("0")
        self.losses(argv, 0, "verbs.out_of_buffer", rx_missed_unmeasured="no DevX")
        other = self.tmp / "mlx5_1/out_of_buffer"
        other.parent.mkdir()
        other.write_text("0")
        self.assertIn("2 files", self.losses(argv, None))
        kernel.unlink()
        self.assertIn("source changed", self.losses(argv, None))

    def test_ntcp_no_fallback_for_an_invalid_read(self):
        argv, read, _ = self.ntcp_losses()
        self.kernel(argv).write_text("7\n")
        self.losses(argv, None)
        for value, reason in ((None, None), (None, ""), (None, 7), (0, "no DevX"), (False, None), (True, None),
                              (0.0, None), (-1, None), ("7", None), (None, "   "), (None, "\n"), (None, " no DevX ")):
            with self.subTest(value=value, reason=reason):
                read.update(rx_missed=value, rx_missed_unmeasured=reason)
                self.losses(argv, None)
                self.assertFalse(self.pin.exists())
        read.update(rx_missed=None, rx_missed_unmeasured="no DevX")
        self.losses(argv, 7, "verbs.out_of_buffer", rx_missed_unmeasured="no DevX")

    def test_ntcp_unknown_source_and_no_verbs_on_an_intel_nic(self):
        argv, read, _ = self.ntcp_losses(nic=dict(interface="eno1", pci=PCI, driver="i40e"))
        read.update(rx_missed=None, rx_missed_unmeasured="unmeasured")
        self.assertIn("no Verbs counter", self.losses(argv, None))
        read.update(rx_missed=0, rx_missed_unmeasured=None)
        self.losses(argv, 0, "rx_missed")
        self.pin.write_text("unknown")
        self.assertIn("source changed", self.losses(argv, None))

    def test_telemetry(self):
        path = str(self.tmp / "socket")

        def command(**changes):
            argv = self.output("iip", **changes)["ring_losses"]
            argv[argv.index("/var/run/dpdk/rte/dpdk_telemetry.v2")] = path
            self.assertFalse(self.pin.exists())
            return argv

        def read(stats, want=None, source=None, **invalid):
            run = pool.submit(self.losses, argv, want, source)
            with server.accept()[0] as client:
                client.sendall(b'{"max_output_len":16384}')
                self.assertEqual(client.recv(100), b"/ethdev/info,0")
                info = dict(name=PCI, port_id=0, dev_started=1) | invalid
                client.sendall(json.dumps({"/ethdev/info": info}).encode())
                if invalid:
                    self.assertEqual(client.recv(100), b"")
                else:
                    self.assertEqual(client.recv(100), b"/ethdev/xstats,0")
                    client.sendall(b"?" if stats is None else json.dumps({"/ethdev/xstats": stats}).encode())
            return run.result()

        argv = command()
        kernel = self.kernel(argv)
        self.losses(argv, None)
        absent = dict(rx_missed_errors=0)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server, ThreadPoolExecutor(1) as pool:
            server.bind(path)
            server.listen()
            server.settimeout(10)
            read(absent)
            kernel.write_text("9")
            for invalid in (dict(port_id=1), dict(port_id=False), dict(port_id=0.0), dict(dev_started=True),
                            dict(dev_started=1.0)):
                with self.subTest(info=invalid):
                    read(None, **invalid)
            for stats in (None, {}, dict(rx_out_of_buffer=None), dict(rx_out_of_buffer=False),
                          dict(rx_good_packets=-1), dict(rx_good_packets=False, rx_out_of_buffer=0)):
                with self.subTest(stats=stats):
                    read(stats)
            self.assertFalse(self.pin.exists())
            for value, count in ((0, None), (7, None), (0, 9), (7, 0), (7, 9)):
                kernel.unlink(missing_ok=True)
                if count is not None:
                    kernel.write_text(f"{count}\n")
                read(dict(rx_out_of_buffer=value), value, "rx_out_of_buffer")
            self.assertIn("source changed", read(absent))

            # Generating the command again in the same directory starts a new cell with no previous source.
            argv = command()
            kernel = self.kernel(argv)
            for count in (0, 7):
                kernel.write_text(f"{count}\n")
                read(absent, count, "verbs.out_of_buffer")
            self.assertIn("source changed", read(dict(rx_out_of_buffer=0)))
            kernel.unlink()
            read(absent)
            kernel.write_text("7")
            kernel.parent.rename(self.tmp / "mlx5_1")
            self.assertIn("source changed", read(absent))

            argv = command(nic=dict(interface="eno1", pci=PCI, driver="i40e"))
            read(dict(rx_out_of_buffer=0))
            read(dict(rx_missed_errors=0), 0, "rx_missed_errors")

    def test_the_command_from_outside(self):
        # as a runner starts it: nothing but the output's own words, on a CPU this test may run on
        cpu = min(os.sched_getaffinity(0))
        for threads, counts in ((1, [3]), (2, [3, 40])):
            with self.subTest(threads=threads):
                argv = self.launch("ntcp", app=dict(threads=threads),
                                   cpus=[*range(1000, 1000 + threads), cpu])["retransmits"]
                shim = Shim(self.status, counts, delays=[0.03 * owner for owner in range(threads)])
                shim.start()
                try:
                    # each call has a snapshot of its own
                    for calls in (1, 2):
                        found = subprocess.run(argv, cwd="/", env={}, capture_output=True, text=True)
                        self.assertEqual((found.returncode, found.stdout, found.stderr),
                                         (0, f"{calls * sum(counts)}\n", ""))
                    self.assertEqual(len(set(shim.tokens)), 2)
                finally:
                    shim.ended.set()
                    shim.join()
                self.assertEqual({path.name for path in self.dir.iterdir()},
                                 {"ntcp.json", "ntcp-status.json", "ntcp-status.json.snapshot"})
                for path in self.dir.iterdir():
                    path.unlink()
        # no count is never 0
        found = subprocess.run(argv, cwd="/", env={}, capture_output=True, text=True)
        self.assertEqual((found.returncode, found.stdout, found.stderr), (
            1, "", f"ntcp's retransmitted segments: {self.status}: no such file: ntcp has not started\n"))

    def test_what_is_no_count(self):
        self.fails("no such file: ntcp has not started")
        self.shim([1], schema="ntcp-mux-status-v4")
        self.fails("not an ntcp-mux-status-v5 status")

    def test_an_owner_that_does_not_answer(self):
        self.shim([1, 1], delays=[0, None])
        self.fails(r"owner 1 did not answer the counter snapshot in [\d.]+ s")

    def test_a_status_left_by_a_server_that_is_gone(self):
        # killed after it answered a request
        native.request_snapshot(dict(status=str(self.status)), "old")
        shim = Shim(self.status, [5])
        shim.members[0]["snapshot"] = dict(token="old", counters=shim.counters(0))
        shim.write()
        self.fails(r"owner 0 did not answer the counter snapshot in [\d.]+ s")
        # and stopped
        shim.members[0]["state"] = "finished"
        shim.write()
        self.fails("owner 0 is finished, not running")

    def test_an_answer_without_the_count(self):
        for counters in (dict(timeouts=1), dict(retransmitted_segments=None)):
            with self.subTest(counters=counters):
                shim = Shim(self.status, [1, 1])
                shim.counters = lambda owner: counters if owner else dict(retransmitted_segments=1)
                shim.start()
                try:
                    self.fails("owner 1 has no count retransmitted_segments", 5)
                finally:
                    shim.ended.set()
                    shim.join()
        self.shim([])
        self.fails("names no owner")

    def test_beside_another_reader(self):
        # the status holds the latest request's answers alone: whoever asks second waits until the first has read its own
        server = dict(status=str(self.status))
        for first in ("command", "other"):
            with self.subTest(first=first), ThreadPoolExecutor(2) as pool:
                shim = Shim(self.status, [1, 1], delays=[0, 0.05])
                shim.start()
                try:
                    readers = dict(command=self.count, other=lambda: native.snapshot(server, "other")[1])
                    begun = {first: pool.submit(readers.pop(first))}
                    while not shim.tokens and not begun[first].done():
                        time.sleep(0.001)
                    begun |= {name: pool.submit(reader) for name, reader in readers.items()}
                    self.assertEqual((begun["other"].result(), begun["command"].result()),
                                     ([], 2 if first == "command" else 4))
                    self.assertEqual((len(shim.tokens), shim.tokens.index("other")), (2, first == "command"))
                finally:
                    shim.ended.set()
                    shim.join()
                for path in self.dir.iterdir():
                    path.unlink()

    def test_several_at_once(self):
        shim = self.shim([1, 1], delays=[0, 0.01])
        with ThreadPoolExecutor(8) as pool:
            found = [future.result() for future in [pool.submit(self.count) for _ in range(8)]]
        self.assertEqual(sorted(found), [2 * n for n in range(1, 9)])
        self.assertEqual(len(set(shim.tokens)), 8)

    def test_several_without_an_answer_take_no_longer_than_one(self):
        self.shim([1], delays=[None])
        # Let every reader set its deadline before any takes the lock. Only the holder advances the clock.
        readers = threading.Barrier(8, timeout=30)
        fcntl = native.fcntl
        now, timeout = 0, 0.5

        def lock(fd, operation):
            readers.wait()
            fcntl.flock(fd, operation)

        def sleep(seconds):
            nonlocal now
            now += seconds

        def snapshot(server, token):
            return native.snapshot(server, token, sleep=sleep, poll=timeout)

        with mock.patch.object(native, "time", monotonic=lambda: now), \
                mock.patch.object(native, "fcntl", flock=lock, LOCK_EX=fcntl.LOCK_EX), \
                mock.patch.object(native, "NTCP_SNAPSHOT_SECONDS", timeout), \
                mock.patch.object(stack_ntcp, "snapshot", snapshot), ThreadPoolExecutor(readers.parties) as pool:
            for future in [pool.submit(self.count) for _ in range(readers.parties)]:
                self.assertRaisesRegex(StackError, "owner 0 did not answer", future.result)
        self.assertEqual(now, timeout)


class InDirectoryTest(test_launch.Host):
    def test_the_process_is_the_applications_own_in_the_directory(self):
        directory = self.tmp / "a cell's $directory"
        directory.mkdir()
        argv = in_directory(str(directory), [sys.executable, "-c", "import os, sys; print(os.getpid(), os.getcwd(), "
                                             "sys.argv[1:])", "a b", "$c", ""])
        found = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True)
        self.assertEqual((found.communicate()[0], found.returncode),
                         (f"{found.pid} {directory} ['a b', '$c', '']\n", 0))
        gone = subprocess.run(in_directory(str(self.tmp / "none"), ["true"]), stderr=subprocess.DEVNULL)
        self.assertNotEqual(gone.returncode, 0)
