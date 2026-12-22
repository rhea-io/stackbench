"""bin/stackbench-launch (tests/launch) on the stacks that live in the application, with no daemon: what each cell
prints and writes."""
from selftest import test_launch

VARIANT, PCI, RDMA = test_launch.VARIANT, test_launch.PCI, test_launch.RDMA
MTD = [f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117"]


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
