"""bin/stackbench-launch (launch) on the stacks that live in the application, with no daemon: what each cell
prints and writes."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from unittest import mock

from selftest import test_launch
from selftest.test_launch_daemons import JUMBO, SPDK, SPDK_LOAD

from parts import in_directory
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
        expected = dict(nic="shared", offloads=["tso", "gso", "gro", "lro"], processes=[mtd([], dict(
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
        return dict(nic="shared", modules=RDMA, leftovers=leftovers, processes=[mtd(args, env)])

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
        self.assertEqual(self.launch("iip"), self.expected(self.ARGS, {}))
        self.assertEqual(self.launch("iip", mtu=9000), self.expected([*self.ARGS, "-m", "9000"], {}))
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_spdks_buffers(self):
        # each way, for every connection; no other application's launcher names them
        for mtu in (1500, 9000):
            self.assertEqual(self.spdk("iip", mtu=mtu)["processes"][0]["env"], dict(IIP_SOCKET_BUFFERS="33554432"))

    def test_refusals(self):
        self.refusals("iip")


class IxTest(Eal):
    CONFIG = """host_addr="10.10.1.2/24"
gateway_addr="10.10.1.3"
port=2117
devices="0000:03:00.1,dv_flow_en=1"
cpu=[1]
batch=64
loader_path="/lib64/ld-linux-x86-64.so.2"
send_buffer=524288
recv_buffer=524288
mtu=1500
rx_descriptor=1024
tx_descriptor=1024
maximum_flow=1024
"""

    def test_masstree(self):
        config = self.dir / "ix.cfg"
        self.assertEqual(self.launch("ix"), self.expected(["--config", str(config)], {}, LEFTOVERS[:-1] + [
            "/dev/shm/ix", LEFTOVERS[-1]]) | dict(files=MTU))
        self.assertEqual(config.read_text(), self.CONFIG)
        self.assertEqual(list(self.dir.iterdir()), [config])
        self.launch("ix", mtu=9000, connections=3000, cpus=[4, 6], app=dict(threads=2))
        self.assertEqual(config.read_text(), self.CONFIG.replace("mtu=1500", "mtu=9000").replace("[1]", "[4,6]")
                         .replace("maximum_flow=1024", "maximum_flow=3000"))

    def test_spdks_buffers(self):
        # the window is whole segments, the first count that holds 32 MiB: 22983 of 1460 bytes, 3745 of 8960
        # IX's own packet pool holds 16 of them at 9000; at 1500 a frame fits 2 KiB and the pools hold 23174 of each window
        config = self.dir / "ix.cfg"
        pools = "packet_buffers=376832\npbufs=638976\ntcp_segs=507904\nsock_bufs=376832\n"
        for mtu, window, sized in ((9000, 33555200, ""), (1500, 33555180, pools)):
            wanted = (self.CONFIG.replace("port=2117", "port=4420").replace("mtu=1500", f"mtu={mtu}")
                      .replace("send_buffer=524288", "send_buffer=33554432")
                      .replace("recv_buffer=524288", f"recv_buffer={window}")) + sized
            self.spdk("ix", mtu=mtu)
            self.assertEqual(config.read_text(), wanted.replace("maximum_flow=1024", "maximum_flow=64"))
            tcp = native.ix_tcp(native.parse_ix_cfg(config.read_text()))
            self.assertEqual((tcp["receive_window"], tcp["socket_send_buffer"], tcp["lwip_send_buffer"]),
                             (window, 32 << 20, 32 << 20))
        # a send ring for each of 4 x 32 connections: 128 of 32 MiB, 2049 pages, 1750 and 371 for the larger pools
        self.pages(4170, 2)
        self.spdk("ix", connections=32)
        self.assertEqual(config.read_text(), wanted.replace("maximum_flow=1024", "maximum_flow=128").replace(
            pools, "packet_buffers=745472\npbufs=1269760\ntcp_segs=1007616\nsock_bufs=745472\n"))
        self.pages(4169, 2)
        with self.assertRaisesRegex(StackError, "ix needs 4170 free hugepages of 2048 kB; the host has 4169 "):
            self.spdk("ix", connections=32)
        # 1490944 packet buffers of 2 KiB are 2.8 GiB
        self.pages(8192, 2)
        with self.assertRaisesRegex(StackError, "ix needs 3 free hugepages of 1048576 kB; the host has 2 "):
            self.spdk("ix", connections=64)

    def test_refusals(self):
        # its listener resets beyond listen()'s backlog
        self.refused(r"5000 connections, more than 4096 \(IX: ", "ix", connections=5000)
        self.refusals("ix", large=2)


class DemikernelTest(Eal):
    def test_masstree(self):
        config = self.dir / "catnip.yaml"
        env = dict(LIBOS="catnip", CONFIG_PATH=str(config), MTU="1500", MSS="1460")
        leftovers = ["/dev/hugepages/cellmap_*", "/dev/hugepages1G/cellmap_*", "/var/run/dpdk/cell", "/var/tmp/dpdk_net_mlx5_*"]
        self.assertEqual(self.launch("demikernel"), self.expected([], env, leftovers))
        self.assertEqual(config.read_text(), f'''catnip:
  my_ipv4_addr: "10.10.1.2"
dpdk:
  eal_init: ["stackbench", "-l", "1", "-n", "4", "-a", "{PCI}", "--proc-type=primary", "--huge-dir=/dev/hugepages", "--file-prefix=cell"]
''')
        self.assertEqual(list(self.dir.iterdir()), [config])
        self.assertEqual(self.launch("demikernel", mtu=9000), self.expected(
            [], env | dict(MTU="9000", MSS="8960", USE_JUMBO="1"), leftovers))

    def test_spdks_buffers(self):
        # 32 MiB each way: 22983 segments of 1460 bytes, 3745 of 8960, on 16 connections with four packet buffers each
        for mtu, pool, element in ((1500, 32767 + 16 * 4 * 22983, 2496), (9000, 32767 + 16 * 4 * 3745, 16448)):
            with self.subTest(mtu=mtu):
                argv = self.spdk("demikernel", mtu=mtu)["processes"][0]["argv"]
                self.assertEqual((self.dir / "catnip.yaml").read_text().partition("dpdk:\n")[0], f'''catnip:
  my_ipv4_addr: "10.10.1.2"
  receive_window_size: 32768
  window_scale: 10
  send_buffer_size: 33554432
  body_pool_size: {pool}
''')
                # The 4,096 pages of 2 MiB hold that pool, whose buffers (with DPDK's headers) don't cross a page, SPDK's
                # memory and a hundred for all else
                pages = -(-pool // ((2 << 20) // element)) + int(argv[argv.index("--mem-size") + 1]) // 2 + 100
                self.assertLess(pages, 4096)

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
kern.ipc.maxsockbuf=16777216
net.add_addr_allfibs=1
net.link.ether.inet.maxhold=5
net.inet.tcp.fast_finwait2_recycle=1
net.inet.tcp.finwait2_timeout=5000
net.inet.tcp.sendspace=16384
net.inet.tcp.recvspace=8192
net.inet.tcp.cc.algorithm=cubic
net.inet.tcp.sendbuf_max=16777216
net.inet.tcp.recvbuf_max=16777216
net.inet.tcp.sendbuf_auto=1
net.inet.tcp.recvbuf_auto=1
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
        # Only SPDK raises the socket limits. Both MTUs use the native packet pool.
        for load in (SPDK_LOAD, JUMBO):
            self.spdk("fstack", **load)
            spdk = (self.dir / "fstack.ini").read_text()
            self.launch("fstack", **load)
            own = (self.dir / "fstack.ini").read_text()
            self.assertNotIn("nb_mbuf", own)
            self.assertEqual(spdk, own.replace("maxsockbuf=16777216", "maxsockbuf=67108864")
                             .replace("recvbuf_max=16777216", "recvbuf_max=33554432")
                             .replace("sendbuf_max=16777216", "sendbuf_max=33554432"))

    def test_refusals(self):
        self.refused("fstack serves with 1 threads, not 2", "fstack", cpus=[1, 2], app=dict(threads=2))
        self.refusals("fstack")


class MtcpTest(Eal):
    CONFIG = f"""io = dpdk
num_cores = 1
core_mask = 0002
num_mem_ch = 4
port = mtcp0
max_concurrency = 512
max_num_buffers = 512
rcvbuf = 1048576
sndbuf = 1048576
mtu = 1500
rx_descriptor = 1024
tx_descriptor = 1024
tcp_timeout = -1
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
        self.assertEqual(config.read_text(), self.CONFIG.replace("mtu = 1500", "mtu = 9000").replace("512", "256")
                         .replace("num_cores = 1\ncore_mask = 0002", "num_cores = 2\ncore_mask = 0050"))

    def test_spdks_buffers(self):
        # 64 buffers each way: 16 connections, as many admin queue pairs and as many of both closing
        config = self.dir / "mtcp.conf"
        wanted = (self.CONFIG.replace("max_concurrency = 512", "max_concurrency = 256")
                  .replace("max_num_buffers = 512", "max_num_buffers = 64").replace("buf = 1048576", "buf = 33554432"))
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
        # its buffers' pages: 2 x 2 x 1200 + 132 + 512
        self.refused("mtcp needs 5444 free hugepages of 2048 kB; the host has 4700 ", "mtcp", connections=1200)
        self.refusals("mtcp", large=2)


class SeastarTest(Eal):
    def setUp(self):
        super().setUp()
        # the preload must exist
        self.dpdk = str(self.tmp / "dpdk")
        self.pmd = Path(self.dpdk) / "lib/librte_net_mlx5.so"
        self.pmd.parent.mkdir(parents=True)
        self.pmd.touch()

    def args(self, mtu="1500", memory="4096M"):
        return ["--reactor-backend", "epoll", "--network-stack", "native", "--dpdk-pmd", "--lro", "off", "--dhcp", "0",
                "--host-ipv4-addr", "10.10.1.2", "--gw-ipv4-addr", "10.10.1.3", "--netmask-ipv4-addr", "255.255.255.0",
                "--smp", "1", "--cpuset", "1", "--memory", memory, "--hugepages", "/dev/hugepages", "--mtu", mtu,
                "--dpdk-allow", PCI]

    def test_masstree(self):
        env = dict(LD_PRELOAD=str(self.pmd))
        self.assertEqual(self.launch("seastar"), self.expected(self.args(), env))
        self.assertEqual(self.launch("seastar", mtu=9000, connections=16), self.expected(self.args("9000"), env))
        # beyond 256 connections its memory grows with them
        self.assertEqual(self.launch("seastar", connections=600), self.expected(self.args(memory="8224M"), env))
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_refusals(self):
        # 1024 + 12 x 1000 MiB, and 256 pages
        self.refused("seastar needs 6768 free hugepages of 2048 kB; the host has 4700 ", "seastar", connections=1000)
        self.refusals("seastar")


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

    def losses(self, argv, want):
        run = subprocess.run(argv, cwd="/", env={}, capture_output=True, text=True, timeout=10)
        if want is None:
            self.assertTrue(run.returncode and run.stderr and not run.stdout, run)
        else:
            self.assertEqual((run.returncode, run.stdout, run.stderr), (0, f"{want}\n", ""))

    def test_ring_losses(self):
        for stack, tool, key in (("linux", "ethtool", "rx_out_of_buffer:"), ("vpp", "vppctl", "rx_out_of_buffer")):
            argv = self.output(stack, cpus=[1, 2, 3])["ring_losses"]
            fake = self.tmp / tool
            argv[argv.index("/ethtool" if stack == "linux" else "/libs/bin/vppctl")] = str(fake)
            for line, want in ((f"{key} 0", 0), (f"{key} 7", 7), ("unknown interface", None), (f"{key} ?", None)):
                fake.write_text(f"#!/bin/sh\necho '{line}'\n")
                fake.chmod(0o755)
                self.losses(argv, want)
        argv = self.output("ntcp", cpus=[1000, min(os.sched_getaffinity(0))])["ring_losses"]
        self.losses(argv, None)
        read = dict(rx_nombuf=9)
        self.shim([1], port=dict(since_start=dict(snapshot=read)))
        for count in (0, 7, None):
            read.update(rx_missed=count, rx_missed_unmeasured="no DevX" if count is None else None)
            self.losses(argv, count)

    def test_telemetry(self):
        argv = self.output("iip")["ring_losses"]
        argv[argv.index("/var/run/dpdk/rte/dpdk_telemetry.v2")] = str(self.tmp / "socket")
        self.losses(argv, None)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server, ThreadPoolExecutor(1) as pool:
            server.bind(argv[-3])
            server.listen()
            server.settimeout(10)
            for value, want in ((0, 0), (7, 7), (None, None), (False, None), ("absent", None), ("wrong", None), ("bad", None)):
                run = pool.submit(self.losses, argv, want)
                with server.accept()[0] as client:
                    client.sendall(b'{"max_output_len":16384}')
                    self.assertEqual(client.recv(100), b"/ethdev/info,0")
                    info = dict(name=PCI, port_id=int(value == "wrong"), dev_started=1)
                    client.sendall(json.dumps({"/ethdev/info": info}).encode())
                    if value != "wrong":
                        self.assertEqual(client.recv(100), b"/ethdev/xstats,0")
                        stats = dict(rx_missed_errors=0) if value == "absent" else dict(rx_out_of_buffer=value)
                        client.sendall(b"?" if value == "bad" else json.dumps({"/ethdev/xstats": stats}).encode())
                run.result()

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
        started = time.monotonic()
        with ThreadPoolExecutor(8) as pool, mock.patch.object(native, "NTCP_SNAPSHOT_SECONDS", 0.5):
            for future in [pool.submit(self.count) for _ in range(8)]:
                self.assertRaisesRegex(StackError, "owner 0 did not answer", future.result)
        self.assertLess(time.monotonic() - started, 2)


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
