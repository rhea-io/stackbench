"""bin/stackbench-launch (tests/launch) on the stacks that live in the application, with no daemon: what each cell
prints and writes."""
from selftest import test_launch

VARIANT, PCI, RDMA = test_launch.VARIANT, test_launch.PCI, test_launch.RDMA
MTD = [f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117"]
# What an EAL of the default --file-prefix leaves behind.
LEFTOVERS = ["/dev/hugepages/rtemap_*", "/dev/hugepages1G/rtemap_*", "/var/run/dpdk/rte"]


def mtd(args, env):
    """mtd as every stack here starts it, on CPU 1, with the stack's arguments and environment."""
    return dict(name="mtd", argv=[*MTD, "--", *args] if args else MTD, env=env, cpus=[1], ready=dict(evalsync=True),
                stop="SIGINT")


class GvisorTest(test_launch.Host):
    def test_masstree(self):
        expected = dict(nic="shared", offloads=["tso", "gso", "gro", "lro"], processes=[mtd([], dict(
            GOMAXPROCS="1", GVISOR_INTERFACE="eno1", GVISOR_ADDRESS="10.10.1.2/24", GVISOR_GATEWAY="10.10.1.3"))])
        self.assertEqual(self.launch("gvisor"), expected)
        self.assertEqual(list(self.dir.iterdir()), [])
        # it takes its interface's MTU, no hugepages, and any NIC's kernel driver
        self.pages(0, 0)
        self.assertEqual(self.launch("gvisor", mtu=9000, nic=dict(interface="eno1", pci=PCI, driver="e1000")), expected)

    def test_too_few_cpus(self):
        self.refused(r"gvisor needs 2 CPUs \(2 for the application's threads\); cpus names 1", "gvisor",
                     app=dict(threads=2))
        self.refused("gvisor serves with 1, 2 threads, not 4", "gvisor", cpus=[1, 2, 3, 4], app=dict(threads=4))


class Eal(test_launch.Host):
    """The host fields and the refusals of a stack whose library starts EAL in the application."""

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
        self.assertEqual(self.launch("ix"), self.expected(["--config", str(config)], {}))
        self.assertEqual(config.read_text(), self.CONFIG)
        self.assertEqual(list(self.dir.iterdir()), [config])
        self.launch("ix", mtu=9000, connections=3000, cpus=[4, 6], app=dict(threads=2))
        self.assertEqual(config.read_text(), self.CONFIG.replace("mtu=1500", "mtu=9000").replace("[1]", "[4,6]")
                         .replace("maximum_flow=1024", "maximum_flow=3000"))

    def test_refusals(self):
        # its listener resets beyond listen()'s backlog
        self.refused(r"5000 connections, more than 4096 \(IX: ", "ix", connections=5000)
        self.refusals("ix", large=2)


class DemikernelTest(Eal):
    def test_masstree(self):
        config = self.dir / "catnip.yaml"
        env = dict(LIBOS="catnip", CONFIG_PATH=str(config), MTU="1500", MSS="1460")
        leftovers = ["/dev/hugepages/cellmap_*", "/dev/hugepages1G/cellmap_*", "/var/run/dpdk/cell"]
        self.assertEqual(self.launch("demikernel"), self.expected([], env, leftovers))
        self.assertEqual(config.read_text(), f'''catnip:
  my_ipv4_addr: "10.10.1.2"
dpdk:
  eal_init: ["stackbench", "-l", "1", "-n", "4", "-a", "{PCI}", "--proc-type=primary", "--huge-dir=/dev/hugepages", "--file-prefix=cell"]
''')
        self.assertEqual(list(self.dir.iterdir()), [config])
        self.assertEqual(self.launch("demikernel", mtu=9000), self.expected(
            [], env | dict(MTU="9000", MSS="8960", USE_JUMBO="1"), leftovers))

    def test_refusals(self):
        self.refused("demikernel serves with 1 threads, not 2", "demikernel", cpus=[1, 2], app=dict(threads=2))
        self.refusals("demikernel")
