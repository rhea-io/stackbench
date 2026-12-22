"""Bare-metal sites: the EAL device guard, site roles and configurations, the control-route and port
guards, the client node's helper (remote.py) and the harness's site file (harness/bare.py)."""
import io
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from selftest.support import interrupts
import selftest.support  # noqa: F401  (paths)
import bare_node
import case as guest_case
import observe as guest_observe
import process as guest_process
import remote
import stacks
from stacks import native
import stacks.platform
from harness import bare as harness_bare
from harness.process import Failure

PCI = "0000:5e:00.0"
SSH_PCI = "0000:3b:00.0"
PORT = "enp94s0f0np0"
CONTROL = dict(interface="eno1", pci=SSH_PCI)
NODE = dict(pci=PCI, interface=PORT, numa_node=0, control=CONTROL)
NODE_ACCESS = dict(ssh_options="-F cfg", measure="/users/minhuw/bin/measure", gcroots="/mydata/stackbench/gcroots",
                   nix_store="/nix/var/nix/profiles/default/bin/nix-store", idle_units=["rhea-worker.service"])
SITE = dict(site="c220g5", prefix=24, root="/tmp/stackbench-c220g5", irqbalance="stop", machine="skylake-avx512",
            nic=dict(driver="i40e", dpdk="vfio-pci", speed_mbps=10000),
            server=dict(NODE, address="10.10.1.2", mac="3c:fd:fe:b0:f1:18", firmware="5.05", owner_cpus=[2, 4, 6, 8], observer_cpu=10),
            client=dict(NODE, address="10.10.1.1", mac="3c:fd:fe:b0:f1:ec", firmware="8.50", load_cpus=[2, 4, 6, 8, 10, 12],
                        irq_cpus=[2, 4, 6, 8, 10, 12], observer_cpu=18, ssh=["-i", "/users/minhuw/.ssh/c220", "minhuw@10.0.0.1"]),
            notes=["server FW 5.05, below DPDK's validated 9.56"],
            nodes=dict(server=dict(NODE_ACCESS, ssh=["ssh", "-F", "cfg", "node-1"], store="ssh-ng://node-1",
                                   agent_identity="/home/x/id_ed25519"),
                       client=dict(NODE_ACCESS, ssh=["ssh", "-F", "cfg", "node-0"], store="ssh-ng://node-0")))
# What the guest agent's modules (bare_node, case) raise: harness/process.py imported as the agent's `process`.
GuestFailure = guest_process.Failure
MLX5_SITE = dict(SITE, nic=dict(driver="mlx5_core", dpdk="bifurcated", speed_mbps=25000))


class EalDeviceGuardTest(unittest.TestCase):
    def check(self, argv, pci=PCI):
        return native.check_eal_devices(argv, pci, "test")

    def test_exactly_one_allowed_device_passes(self):
        self.assertEqual(self.check(["-a", f"{PCI},dv_flow_en=1", "--in-memory", "--lcores=0@1"]),
                         f"{PCI},dv_flow_en=1")
        self.assertEqual(self.check(["./ix", "-l", "1,2", "-a", PCI, "--iova-mode=pa"]), PCI)

    def test_a_wrong_pci_is_refused(self):
        for device in (SSH_PCI, "0000:5e:00.1", f"{SSH_PCI},dv_flow_en=1", ""):
            with self.subTest(device=device), self.assertRaisesRegex(stacks.StackError, "may probe"):
                self.check(["-a", device, "--in-memory"])

    def test_a_second_allow_is_refused(self):
        with self.assertRaisesRegex(stacks.StackError, r"2 -a arguments"):
            self.check(["-a", PCI, "--in-memory", "-a", SSH_PCI])
        with self.assertRaisesRegex(stacks.StackError, r"2 -a arguments"):
            self.check(["-a", PCI, "-a", PCI])

    def test_a_missing_allow_is_refused(self):
        with self.assertRaisesRegex(stacks.StackError, r"0 -a arguments"):
            self.check(["--in-memory", "--lcores=0@1"])
        with self.assertRaisesRegex(stacks.StackError, "without a device"):
            self.check(["--in-memory", "-a"])

    def test_other_device_options_are_refused(self):
        for extra in ("-b", f"-b{SSH_PCI}", f"-a{SSH_PCI}", "-w", "--vdev=net_tap0", "--allow", f"--allow={SSH_PCI}",
                      "--al", "--block", "--bl=x", "--no-pci", "--no-p", "--pci-whitelist", "-va"):
            with self.subTest(extra=extra), self.assertRaisesRegex(stacks.StackError, "pick devices"):
                self.check(["-a", PCI, extra])

    def test_a_pci_that_is_not_one_is_refused(self):
        with self.assertRaisesRegex(stacks.StackError, "not a PCI address"):
            self.check(["-a", PCI], pci="")


class SiteConfigurationTest(unittest.TestCase):
    def setUp(self):
        self.out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.out)

    def test_site_roles_keep_the_owners_on_their_cpus(self):
        roles = stacks.roles("ntcp", 4, SITE)
        self.assertEqual(roles, dict(target=[2, 4, 6, 8], helper=[], peer=[2, 4, 6, 8, 10, 12], observer=[10],
                                     server=[2, 4, 6, 8]))
        self.assertEqual(stacks.roles("linux", 1, SITE)["target"], [2])
        with self.assertRaisesRegex(stacks.StackError, "does not run on bare-metal site"):
            stacks.roles("vpp", 1, SITE)
        with self.assertRaisesRegex(stacks.StackError, "5 owners"):
            stacks.site_roles("linux", 5, SITE)
        # the guest's roles are unchanged
        self.assertEqual(stacks.roles("ntcp", 4), stacks.roles("ntcp", 4, None))

    def test_ntcp_on_a_site_names_its_port_and_its_eal_probes_it_alone(self):
        found = native.configure("ntcp", 4, self.out, {}, PORT, 2117, site=SITE)
        config = json.loads((self.out / "ntcp.json").read_text())
        self.assertEqual((config["pci"], config["devargs"], config["address"], config["gateway"], config["prefix_len"],
                          config["cpus"], config["housekeeping_cpus"]),
                         (PCI, "", "10.10.1.2", "10.10.1.1", 24, [2, 4, 6, 8], [10]))
        argv = native.eal_argv(found.to_json())
        # i40e: the bare PCI address, no mlx5 device argument
        self.assertEqual(argv, ["-a", PCI, "--in-memory", "--lcores=0@2", "--log-level=pmd.net.i40e.init:info"])
        self.assertEqual(bare_node.check_eal(found.to_json(), SITE)["device"], PCI)

    def test_ntcp_on_an_mlx5_site_keeps_the_dv_flow_engine(self):
        found = native.configure("ntcp", 1, self.out, {}, PORT, 2117, site=MLX5_SITE)
        self.assertEqual(native.eal_argv(found.to_json())[:2], ["-a", f"{PCI},dv_flow_en=1"])
        self.assertEqual(bare_node.check_eal(found.to_json(), MLX5_SITE)["device"], f"{PCI},dv_flow_en=1")
        # the same configuration on the i40e site: its device arguments are wrong there
        with self.assertRaisesRegex(stacks.StackError, "device arguments"):
            bare_node.check_eal(found.to_json(), SITE)

    def test_a_guest_ntcp_configuration_is_unchanged(self):
        found = native.configure("ntcp", 4, self.out, {}, "enp0s3", 2117)
        config = json.loads((self.out / "ntcp.json").read_text())
        self.assertNotIn("devargs", config)
        self.assertEqual(native.eal_argv(found.to_json())[:2], ["-a", f"{stacks.SERVER_PCI},dv_flow_en=1"])

    def test_an_ntcp_configuration_with_device_extras_is_refused_before_start(self):
        found = native.configure("ntcp", 1, self.out, {}, PORT, 2117, site=SITE)
        path = self.out / "ntcp.json"
        config = json.loads(path.read_text())
        for extras in ([f"-a{SSH_PCI}"], ["-a", SSH_PCI], ["--vdev=net_tap0"]):
            with self.subTest(extras=extras):
                path.write_text(json.dumps(dict(config, eal_args=extras)))
                with self.assertRaises(stacks.StackError):
                    bare_node.check_eal(found.to_json(), SITE)
        path.write_text(json.dumps(dict(config, pci="0000:af:00.0")))
        with self.assertRaisesRegex(stacks.StackError, "may probe"):
            bare_node.check_eal(found.to_json(), SITE)
        # the control port's device, by any function, in the device or in any argument
        for change in (dict(pci=SSH_PCI), dict(pci="0000:3b:00.1"), dict(eal_args=["--log-level=0000:3b:00.0"])):
            with self.subTest(change=change):
                path.write_text(json.dumps(dict(config, **change)))
                with self.assertRaisesRegex(stacks.StackError, "control port's device 0000:3b:00.0"):
                    bare_node.check_eal(found.to_json(), SITE)

    def test_ix_on_a_site_names_its_port(self):
        found = native.configure("ix", 2, self.out, {}, PORT, 2117, site=SITE)
        config = native.parse_ix_cfg((self.out / "ix.cfg").read_text())
        self.assertEqual((config["devices"], config["host_addr"], config["gateway_addr"], config["cpu"]),
                         (PCI, "10.10.1.2/24", "10.10.1.1", [2, 4]))
        self.assertEqual(native.eal_argv(found.to_json()), ["./ix", "-l", "2,4", "-a", PCI, "--iova-mode=pa"])
        self.assertEqual(bare_node.check_eal(found.to_json(), SITE)["device"], PCI)
        (self.out / "ix.cfg").write_text((self.out / "ix.cfg").read_text().replace(PCI, f"{PCI} {SSH_PCI}"))
        with self.assertRaises(stacks.StackError):
            bare_node.check_eal(found.to_json(), SITE)

    def test_ix_on_an_mlx5_site_gives_the_nics_device_arguments(self):
        found = native.configure("ix", 1, self.out, {}, PORT, 2117, site=MLX5_SITE).to_json()
        self.assertEqual(bare_node.check_eal(found, MLX5_SITE)["device"], f"{PCI},dv_flow_en=1")
        config = (self.out / "ix.cfg").read_text()
        for device in (f"{PCI},{SSH_PCI}", f"{SSH_PCI},dv_flow_en=1", PCI):
            (self.out / "ix.cfg").write_text(config.replace(f"{PCI},dv_flow_en=1", device))
            with self.subTest(device=device), self.assertRaises(stacks.StackError):
                bare_node.check_eal(found, MLX5_SITE)

    def test_linux_starts_no_eal(self):
        found = native.configure("linux", 1, self.out, {}, PORT, 2117, site=SITE)
        self.assertIsNone(bare_node.check_eal(found.to_json(), SITE))

    def test_started_ntcp_must_name_the_same_eal_arguments(self):
        found = native.configure("ntcp", 1, self.out, {}, PORT, 2117, site=SITE).to_json()
        argv = native.eal_argv(found)
        self.assertEqual(native.started_eal_problems(found, dict(eal_args=argv), "", PCI, "", SSH_PCI), [])
        self.assertEqual(len(native.started_eal_problems(found, dict(eal_args=[*argv, "-a", SSH_PCI]), "", PCI)), 1)
        self.assertEqual(len(native.started_eal_problems(found, {}, "", PCI)), 1)

    def test_started_ix_must_log_its_device(self):
        found = native.configure("ix", 1, self.out, {}, PORT, 2117, site=SITE).to_json()
        self.assertEqual(native.started_eal_problems(found, None, f"dpdk: given cores 2, given devices {PCI}\n", PCI), [])
        self.assertEqual(len(native.started_eal_problems(found, None, f"dpdk: given cores 2, given devices {SSH_PCI}\n",
                                                         PCI)), 1)

    def test_uverbs_devices_name_the_pci_devices_held(self):
        proc, sys_root = self.out / "proc", self.out / "sys"
        (proc / "7/fd").mkdir(parents=True)
        for index, pci in ((0, SSH_PCI), (2, PCI)):
            device = sys_root / "devices" / pci
            device.mkdir(parents=True)
            verbs = sys_root / "class/infiniband_verbs" / f"uverbs{index}"
            verbs.mkdir(parents=True)
            (verbs / "device").symlink_to(device)
        (proc / "7/fd/3").symlink_to("/dev/infiniband/uverbs2")
        (proc / "7/fd/4").symlink_to("/dev/null")
        self.assertEqual(native.uverbs_devices(proc, sys_root, [7]), {7: [PCI]})


class FakeNode(remote.Node):
    def __init__(self, root, routes):
        super().__init__(root, self.respond)
        self.routes, self.calls = routes, []

    def respond(self, argv, seconds):
        self.calls.append(argv)
        if argv[:4] == ["ip", "-j", "route", "get"]:
            return json.dumps([dict(dst=argv[4], dev=self.routes[argv[4]])])
        return ""


class ControlRouteTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        for dev, pci in (("eno1", SSH_PCI), (PORT, PCI), ("alias0", PCI), ("eno2", "0000:3b:00.1"),
                         ("other1", "0000:5e:00.1"), ("ib0", "0000:af:00.0")):
            (self.root / "sys/devices" / pci).mkdir(parents=True, exist_ok=True)
            net = self.root / "sys/class/net" / dev
            net.mkdir(parents=True)
            (net / "device").symlink_to(self.root / "sys/devices" / pci)
        self.node = FakeNode(self.root, {"128.105.144.10": "eno1", "10.10.1.1": PORT, "10.0.0.9": "alias0",
                                         "10.0.0.10": "other1", "10.0.0.11": "eno2", "10.0.0.12": "ib0"})

    def test_a_route_through_the_control_interface_passes(self):
        found = remote.control_route(self.node, "128.105.144.10", PORT, PCI, "ssh", CONTROL)
        self.assertEqual((found["dev"], found["pci"], found["passed"]), ("eno1", SSH_PCI, True))

    def test_a_route_through_the_experiment_port_is_refused(self):
        with self.assertRaisesRegex(remote.RemoteError, "leaves through enp94s0f0np0"):
            remote.control_route(self.node, "10.10.1.1", PORT, PCI, "ssh")

    def test_a_route_through_another_netdev_of_the_port_is_refused(self):
        with self.assertRaisesRegex(remote.RemoteError, r"leaves through alias0 \(0000:5e:00.0\)"):
            remote.control_route(self.node, "10.0.0.9", PORT, PCI, "ssh")

    def test_a_route_through_another_function_of_the_ports_device_is_refused(self):
        with self.assertRaisesRegex(remote.RemoteError, r"leaves through other1 \(0000:5e:00.1\)"):
            remote.control_route(self.node, "10.0.0.10", PORT, PCI, "ssh")

    def test_a_route_through_anything_but_the_control_port_is_refused(self):
        for address, dev in (("10.0.0.11", "eno2"), ("10.0.0.12", "ib0")):
            with self.subTest(dev=dev), self.assertRaisesRegex(remote.RemoteError, "not the control port eno1"):
                remote.control_route(self.node, address, PORT, PCI, "ssh", CONTROL)


class PortGuardTest(unittest.TestCase):
    def test_only_the_configured_port_is_touched(self):
        self.assertEqual(remote.check_port(PORT, PORT), PORT)
        for other in ("eno33np0", "enp65s0f1np1", ""):
            with self.subTest(other=other), self.assertRaisesRegex(remote.RemoteError, "refusing to touch"):
                remote.check_port(other, PORT)

    def test_setup_and_restore_refuse_another_interface(self):
        node = FakeNode(Path("/nonexistent"), {})
        with self.assertRaisesRegex(remote.RemoteError, "refusing to touch interface 'eno33np0'"):
            remote.setup_port(node, "eno33np0", PORT, SSH_PCI, 15, [1], ["tso"])
        with self.assertRaisesRegex(remote.RemoteError, "refusing to touch"):
            remote.restore_port(node, dict(interface="eno33np0", channels=1, offloads={}, irqs={}), PORT)
        self.assertEqual(node.calls, [])

    def test_server_channels_refuse_another_interface(self):
        system = SimpleNamespace(restorers=[], call=mock.Mock(side_effect=AssertionError("no command")))
        with self.assertRaisesRegex(remote.RemoteError, "refusing to touch"):
            bare_node.set_server_channels(system, SITE, "eno33np0", 4)
        self.assertEqual(system.restorers, [])


class FakeEthtool(remote.Node):
    """A node whose ethtool keeps the port's channels and offloads, with the port's IRQs in /proc and its queues in
    sysfs: each change of the channels makes as many rx-/tx- queue pairs, tx-q's XPS on CPU q (as i40e sets it) and
    on no RX queue."""

    def __init__(self, root, irqs, channels=32):
        super().__init__(root, self.respond)
        self.channels, self.features, self.calls = channels, dict(tso="on", gso="on", gro="on", tx="on"), []
        self.refuse = set()
        root = self.root
        names = remote.stack_platform.OFFLOAD_FEATURES
        self.names = {value: key for key, value in names.items()}
        (root / "proc").mkdir(parents=True)
        (root / "proc/interrupts").write_text(interrupts(PCI, irqs[0], irqs[1:]))
        for irq in irqs:
            (root / f"sys/bus/pci/devices/{PCI}/msi_irqs").mkdir(parents=True, exist_ok=True)
            (root / f"sys/bus/pci/devices/{PCI}/msi_irqs/{irq}").write_text("msix\n")
            (root / f"proc/irq/{irq}").mkdir(parents=True)
            (root / f"proc/irq/{irq}/smp_affinity_list").write_text("0-31\n")
        self.make_queues()

    def make_queues(self):
        base = self.root / f"sys/class/net/{PORT}/queues"
        if base.exists():
            shutil.rmtree(base)
        for queue in range(self.channels):
            (base / f"rx-{queue}").mkdir(parents=True)
            (base / f"tx-{queue}").mkdir(parents=True)
            (base / f"tx-{queue}/xps_cpus").write_text(remote.mask_text([queue]) + "\n")
            (base / f"tx-{queue}/xps_rxqs").write_text("00000000\n")

    def xps(self):
        """Each tx queue's (CPUs, RX queues) as sysfs holds them."""
        base = self.root / f"sys/class/net/{PORT}/queues"
        return {int(entry.name[3:]): tuple(remote.mask_bits((entry / name).read_text()) for name in remote.XPS_FILES)
                for entry in base.iterdir() if entry.name.startswith("tx-")}

    def respond(self, argv, seconds):
        self.calls.append(argv)
        assert argv[0] == "ethtool" and argv[2] == PORT, argv
        if argv[1] == "-l":
            return f"Channel parameters for {PORT}:\nPre-set maximums:\nCombined:\t63\nCurrent hardware settings:\n" \
                   f"Combined:\t{self.channels}\n"
        if argv[1] == "-L":
            if int(argv[4]) in self.refuse:
                raise remote.RemoteError(f"ethtool -L {argv[4]} failed")
            self.channels = int(argv[4])
            self.make_queues()
            return ""
        if argv[1] == "-k":
            names = remote.stack_platform.OFFLOAD_FEATURES
            return f"Features for {PORT}:\n" + "".join(f"{names[key]}: {value}\n" for key, value in self.features.items())
        if argv[1] == "-K":
            words = argv[3:]
            self.features.update(zip(words[::2], words[1::2]))
            return ""
        raise AssertionError(argv)


class FakeI40e(FakeEthtool):
    """FakeEthtool of an i40e port with 40 queue pairs, as c220g5's X710: the misc IRQ 46 and the TxRx IRQs 47 on,
    one per channel, each named i40e-<interface>-TxRx-<channel> in /proc/interrupts."""

    def __init__(self, root):
        super().__init__(root, list(range(46, 87)), channels=40)
        self.write_interrupts()

    def write_interrupts(self):
        lines = ["           CPU0       CPU1", f" 46:  1  0  IR-PCI-MSIX-{PCI}  0-edge      i40e-{PCI}:misc"]
        lines += [f" {47 + k}:  5  7  IR-PCI-MSIX-{PCI}  {k + 1}-edge      i40e-{PORT}-TxRx-{k}"
                  for k in range(self.channels)]
        (self.root / "proc/interrupts").write_text("\n".join(lines) + "\n")

    def respond(self, argv, seconds):
        found = super().respond(argv, seconds)
        if argv[1] == "-L":
            self.write_interrupts()
        return found

    def system(self):
        """The case's System over this node, as bare_node takes it."""
        return SimpleNamespace(root=self.root, path=self.path, restorers=[],
                               call=lambda argv, name="command", seconds=30, check=True: self.respond(argv, seconds))

    def affinity(self, irqs):
        return {irq: (self.root / f"proc/irq/{irq}/smp_affinity_list").read_text().strip() for irq in irqs}


def cleanup(system):
    """System.cleanup()'s restorers: each tried, last first; their errors."""
    errors = []
    for name, restore in reversed(system.restorers):
        try:
            restore()
        except Exception as error:
            errors.append(f"restore {name}: {error}")
    return errors


class ClientPortTest(unittest.TestCase):
    def test_setup_pins_and_restore_sets_everything_back(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        irqs = [154, *range(155, 159)]
        node = FakeEthtool(root, irqs)
        state = remote.setup_port(node, PORT, PORT, PCI, 3, [1, 2, 3], ["tso", "gso", "gro", "tx"])
        self.assertEqual(node.channels, 3)
        self.assertEqual(node.features, dict(tso="off", gso="off", gro="off", tx="off"))
        affinity = {irq: (root / f"proc/irq/{irq}/smp_affinity_list").read_text().strip() for irq in irqs}
        # completion vector k on CPU k % 3, those beyond the queues too; the async one on all of them
        self.assertEqual(affinity, {154: "1,2,3", 155: "1", 156: "2", 157: "3", 158: "1"})
        # tx-q's XPS on its pair's IRQ CPU and on rx-q
        self.assertEqual(node.xps(), {0: ([1], [0]), 1: ([2], [1]), 2: ([3], [2])})
        self.assertEqual(state["before"]["channels"], 32)
        self.assertEqual(state["before"]["irqs"], {str(irq): "0-31" for irq in irqs})
        self.assertEqual(remote.restore_port(node, state["before"], PORT), [])
        self.assertEqual((node.channels, node.features), (32, dict(tso="on", gso="on", gro="on", tx="on")))
        self.assertEqual({(root / f"proc/irq/{irq}/smp_affinity_list").read_text().strip() for irq in irqs}, {"0-31"})
        self.assertEqual(node.xps(), {q: ([q], []) for q in range(32)})


class QueueAlignmentTest(unittest.TestCase):
    """c199: each queue pair's IRQ and its TX queue's XPS on the CPU of the owner or load thread that uses it."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.node = FakeI40e(self.root)
        # the c220g5 site's layout: owners on CPUs 1-4, the client's six load CPUs 1-6
        self.site = dict(SITE, server=dict(SITE["server"], owner_cpus=[1, 2, 3, 4]),
                         client=dict(SITE["client"], load_cpus=[1, 2, 3, 4, 5, 6], irq_cpus=[1, 2, 3, 4, 5, 6]))

    def test_masks_read_and_write_as_sysfs_prints_them(self):
        self.assertEqual(remote.mask_text([1]), "00000002")
        self.assertEqual(remote.mask_text([33, 0]), "00000002,00000001")
        self.assertEqual(remote.mask_bits("00000000,00000006\n"), [1, 2])
        self.assertEqual(remote.mask_bits("0"), [])
        with self.assertRaisesRegex(remote.RemoteError, "unreadable bitmap"):
            remote.mask_bits("0x2")

    def test_the_server_port_is_aligned_for_1_2_and_4_owners_and_set_back(self):
        before = self.node.xps()
        for owners in (1, 2, 4):
            with self.subTest(owners=owners):
                cpus = self.site["server"]["owner_cpus"][:owners]
                system = self.node.system()
                found = bare_node.align_server_queues(system, self.site, PORT, cpus)
                self.assertEqual(self.node.channels, owners)
                self.assertEqual([(row["queue"], row["rx_queue"], row["tx_queue"], row["irq"], row["irq_cpus"],
                                   row["xps_cpus"], row["xps_rxqs"]) for row in found["queues"]],
                                 [(q, f"rx-{q}", f"tx-{q}", 47 + q, [cpu], [cpu], [q]) for q, cpu in enumerate(cpus)])
                self.assertEqual(self.node.xps(), {q: ([cpu], [q]) for q, cpu in enumerate(cpus)})
                self.assertEqual(found["xps_before"]["0"], dict(xps_cpus="00000001", xps_rxqs="00000000"))
                self.assertEqual(len(found["xps_before"]), 40)
                self.assertEqual(remote.alignment_problems(bare_node.server_queues(system, self.site), cpus), [])
                # XPS is set back last, after the channels the driver reset it with
                self.assertEqual([name for name, _ in system.restorers], ["server XPS", "server channels",
                                                                          "server IRQs"])
                self.assertEqual(cleanup(system), [])
                self.assertEqual((self.node.channels, self.node.xps()), (40, before))

    def test_the_client_port_is_aligned_on_its_load_cpus_and_set_back(self):
        cpus = self.site["client"]["load_cpus"]
        state = remote.setup_port(self.node, PORT, PORT, PCI, len(cpus), cpus, ["tso"], "i40e")
        self.assertEqual([(row["irq"], row["irq_cpus"], row["xps_cpus"], row["xps_rxqs"]) for row in state["queues"]],
                         [(47 + q, [cpu], [cpu], [q]) for q, cpu in enumerate(cpus)])
        self.assertEqual(self.node.affinity([46]), {46: "1,2,3,4,5,6"})
        self.assertEqual(remote.restore_port(self.node, state["before"], PORT), [])
        self.assertEqual((self.node.channels, self.node.xps()), (40, {q: ([q], []) for q in range(40)}))
        self.assertEqual(set(self.node.affinity(range(46, 87)).values()), {"0-31"})

    def test_the_old_off_by_one_is_refused(self):
        # bare-c220 (addendum B): queue q's IRQ on owner CPU q + 1, its XPS left at the driver's CPU q, CPU 4 on none
        cpus = self.site["server"]["owner_cpus"]
        system = self.node.system()
        bare_node.set_server_channels(system, self.site, PORT, 4)
        bare_node.pin_server_irqs(system, self.site, cpus)
        rows = bare_node.server_queues(system, self.site)
        self.assertEqual([(row["irq_cpus"], row["xps_cpus"]) for row in rows], [([1], [0]), ([2], [1]), ([3], [2]),
                                                                                ([4], [3])])
        problems = remote.alignment_problems(rows, cpus)
        self.assertEqual(len(problems), 8)
        self.assertIn("queue 0: tx-0 XPS on CPUs [0], not on CPU 1, where its RX IRQ 47 is pinned", problems)
        self.assertIn("queue 3: tx-3 XPS on RX queues [], not rx-3", problems)
        with self.assertRaisesRegex(remote.RemoteError, "not aligned on the CPUs \\[1, 2, 3, 4\\]: queue 0: tx-0 XPS"):
            remote.check_alignment(rows, cpus, "the server port")
        # and the IRQs the other way round: XPS right, IRQ q on CPU q
        remote.set_xps(self.node, PORT, PORT, cpus)
        bare_node.pin_server_irqs(system, self.site, [0, 1, 2, 3])
        self.assertIn("queue 0: IRQ 47 pinned to CPUs [0], not CPU 1",
                      remote.alignment_problems(bare_node.server_queues(system, self.site), cpus))
        self.assertEqual(cleanup(system), [])

    def test_a_queue_count_that_is_not_one_per_cpu_is_refused(self):
        system = self.node.system()
        bare_node.set_server_channels(system, self.site, PORT, 2)
        with self.assertRaisesRegex(remote.RemoteError, r"tx queues \[0, 1\], rx queues \[0, 1\] for the CPUs \[1, 2, 3\]"):
            remote.set_xps(self.node, PORT, PORT, [1, 2, 3])
        self.assertIn("queues [0, 1] for the CPUs [1, 2, 3], not one each",
                      remote.alignment_problems(bare_node.server_queues(system, self.site), [1, 2, 3]))
        with self.assertRaisesRegex(remote.RemoteError, "refusing to touch"):
            remote.set_xps(self.node, "eno1", PORT, [1, 2])
        self.assertEqual(cleanup(system), [])

    def test_a_server_alignment_that_fails_is_set_back_at_cleanup(self):
        before = self.node.xps()
        system = self.node.system()
        with mock.patch.object(remote, "queue_map", return_value=[]), \
                self.assertRaisesRegex(remote.RemoteError, "the server port enp94s0f0np0's queues are not aligned"):
            bare_node.align_server_queues(system, self.site, PORT, [1, 2])
        self.assertEqual(self.node.channels, 2)
        self.assertEqual(cleanup(system), [])
        self.assertEqual((self.node.channels, self.node.xps()), (40, before))
        self.assertEqual(set(self.node.affinity(range(47, 87)).values()), {"0-31"})

    def test_a_client_setup_that_fails_sets_the_port_back_before_it_raises(self):
        before = self.node.xps()
        with mock.patch.object(remote, "queue_map", return_value=[]), \
                self.assertRaisesRegex(remote.RemoteError, r"not aligned .*\(the port was set back\)"):
            remote.setup_port(self.node, PORT, PORT, PCI, 2, [1, 2], ["tso"], "i40e")
        self.assertEqual((self.node.channels, self.node.features["tso"], self.node.xps()), (40, "on", before))
        self.assertEqual(set(self.node.affinity(range(46, 87)).values()), {"0-31"})

    def test_xps_that_cannot_be_set_back_fails_loud(self):
        system = self.node.system()
        bare_node.align_server_queues(system, self.site, PORT, [1, 2])
        self.node.refuse.add(40)
        errors = cleanup(system)
        # the channels stay at 2, so tx-2 to tx-39 are not there to take their XPS back
        self.assertEqual(errors[0], "restore server channels: ethtool -L 40 failed")
        self.assertEqual(errors[1], "restore server XPS: server XPS not restored: ['38 tx queues are gone (tx-2 to "
                                    "tx-39; 2 of 40 left): their XPS is not set back']")
        self.assertEqual(len(errors), 2)
        # the client's: restore_port returns every queue's error
        self.node.refuse.clear()
        self.node.respond(["ethtool", "-L", PORT, "combined", "40"], 30)
        state = remote.setup_port(self.node, PORT, PORT, PCI, 2, [1, 2], ["tso"], "i40e")
        self.node.refuse.add(40)
        errors = remote.restore_port(self.node, state["before"], PORT)
        self.assertEqual(errors, ["channels: ethtool -L 40 failed",
                                  "38 tx queues are gone (tx-2 to tx-39; 2 of 40 left): their XPS is not set back"])

    def test_a_queue_map_that_changes_during_a_phase_is_a_problem(self):
        system = self.node.system()
        server = bare_node.align_server_queues(system, self.site, PORT, [1, 2])["queues"]
        client = [dict(row, irq_cpus=[5]) for row in server]
        answers = [client]
        runner = SimpleNamespace(site=self.site, system=system, record=dict(queue_map=dict(server=server, client=client)),
                                 client=SimpleNamespace(port=dict(pci=PCI, interface=PORT, driver="i40e"),
                                                        json=lambda op, *args: answers[0]))
        self.assertEqual(guest_case.CaseRunner.queues_still_aligned(runner, "client"), [])
        self.assertEqual(runner.record["queue_map"]["after_client"], dict(client=client, server=server))
        # the driver resets tx-1's XPS to its own CPU 1 during the measure phase
        (self.root / f"sys/class/net/{PORT}/queues/tx-1/xps_cpus").write_text("00000002\n")
        problems = guest_case.CaseRunner.queues_still_aligned(runner, "measure")
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith("the server port's queue map changed during the measure phase"))
        self.assertEqual(runner.record["queue_map"]["after_measure"]["server"][1]["xps_cpus"], [1])
        # a guest case has no queue map
        self.assertEqual(guest_case.CaseRunner.queues_still_aligned(SimpleNamespace(site=None), "client"), [])
        self.assertEqual(cleanup(system), [])

    def test_the_queues_op_reads_the_map(self):
        cpus = [1, 2]
        remote.setup_port(self.node, PORT, PORT, PCI, 2, cpus, ["tso"], "i40e")
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(remote.main(["queues", "--pci", PCI, "--interface", PORT, "--driver", "i40e"], self.node), 0)
        rows = json.loads(out.getvalue())
        self.assertEqual(remote.alignment_problems(rows, cpus), [])
        self.assertEqual([row["irq"] for row in rows], [47, 48])


class RemoteRunTest(unittest.TestCase):
    """client_run() to remote.py's run and collect through a fake ssh that runs them here."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base)
        self.prefix = str(self.base / "stackbench-")
        self.root = Path(self.prefix + "case")
        self.spool = self.base / "spool"
        fake = self.base / "fake_ssh.py"
        fake.write_text(
            "import shlex, sys\n"
            f"sys.path[:0] = [{str(Path(remote.__file__).parent)!r}, {str(Path(stacks.__file__).parents[1])!r}]\n"
            "import remote\n"
            f"remote.ROOT_PREFIX, remote.SPOOL = {self.prefix!r}, remote.Path({str(self.spool)!r})\n"
            "words = shlex.split(sys.argv[1])\n"
            "sys.exit(remote.main(words[1:]))\n")
        self.ssh, self.helper = [sys.executable, str(fake)], ["remote"]
        patch = mock.patch.multiple(remote, ROOT_PREFIX=self.prefix, SPOOL=self.spool)
        patch.start()
        self.addCleanup(patch.stop)
        # client_run() takes over these signals, as the process `remote.py client-run` it is; here it runs in the
        # test process, whose own handlers come back after each test.
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))

    def test_named_files_go_and_changed_files_come_back(self):
        work = self.root / "work"
        work.mkdir(parents=True)
        (work / "profile.toml").write_text("output = 'out.json'\n")
        script = ("import pathlib, sys; p = pathlib.Path(sys.argv[1]); "
                  "(p.parent / 'out.json').write_text(p.read_text().upper()); print('ran')")
        # The client node is this host: its root is the same directory, so make it differ first.
        code = remote.client_run(self.ssh, self.helper, str(self.root),
                                 [sys.executable, "-c", script, str(work / "profile.toml")])
        self.assertEqual(code, 0)
        self.assertEqual((work / "out.json").read_text(), "OUTPUT = 'OUT.JSON'\n")
        self.assertEqual(list(self.spool.iterdir()), [])

    def test_the_exit_status_is_the_commands(self):
        self.root.mkdir(parents=True)
        self.assertEqual(remote.client_run(self.ssh, self.helper, str(self.root),
                                           [sys.executable, "-c", "raise SystemExit(3)"]), 3)

    def test_a_root_outside_the_prefix_is_refused(self):
        with self.assertRaisesRegex(remote.RemoteError, "not a case root"):
            remote.client_run(self.ssh, self.helper, str(self.base / "elsewhere"), ["true"])
        with self.assertRaisesRegex(remote.RemoteError, "not a case root"):
            remote.check_root(self.prefix + "case/../../etc")

    def test_tar_members_outside_the_root_are_refused(self):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as tar:
            info = tarfile.TarInfo("etc/passwd")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        with self.assertRaisesRegex(remote.RemoteError, "outside"):
            remote.unpack(data.getvalue(), self.root)

    def test_the_remote_command_line_quotes_every_word(self):
        argv = remote.remote_argv(["ssh", "host"], ["sudo", "-n", "x"], "run", "--", "sh", "-c", "sleep 1 && exec \"$@\"")
        self.assertEqual(argv[:2], ["ssh", "host"])
        self.assertEqual(argv[2], "sudo -n x run -- sh -c 'sleep 1 && exec \"$@\"'")

    def test_the_client_wrapper_is_a_client_run(self):
        site = dict(SITE, root=self.prefix + "case")
        site["client"] = dict(site["client"], ssh=["ssh", "host"], helper=["remote"])
        client = bare_node.Client(SimpleNamespace(), site)
        argv = client.wrap(["taskset", "-c", "1", "xylem", "-P", "/x.toml"])
        self.assertEqual(argv[4:5], [str(Path(remote.__file__).resolve())])
        self.assertEqual(argv[5], "client-run")
        self.assertEqual(argv[argv.index("--") + 1:], ["taskset", "-c", "1", "xylem", "-P", "/x.toml"])
        self.assertEqual(json.loads(argv[argv.index("--ssh") + 1]), ["ssh", "host"])


class ForeignTest(unittest.TestCase):
    def test_foreign_threads_ran_on_the_watched_cpus_outside_the_excluded(self):
        before = [dict(pid=1, tid=1, comm="a", cpu=2, run_ns=100), dict(pid=9, tid=9, comm="mtd", cpu=1, run_ns=0)]
        after = [dict(pid=1, tid=1, comm="a", cpu=2, run_ns=600), dict(pid=9, tid=9, comm="mtd", cpu=1, run_ns=9000),
                 dict(pid=5, tid=6, comm="kworker", cpu=17, run_ns=50), dict(pid=4, tid=4, comm="far", cpu=12, run_ns=7)]
        found = bare_node.foreign(before, after, [1, 2, 17, 18], {9})
        self.assertEqual(found["run_ns"], {"1": 0, "2": 500, "17": 50, "18": 0})
        self.assertEqual([row["comm"] for row in found["threads"]], ["a", "kworker"])

    def test_load_pids_are_xylems(self):
        rows = [dict(pid=3, tid=3, comm="xylem"), dict(pid=3, tid=4, comm="worker"), dict(pid=5, tid=5, comm="sshd")]
        self.assertEqual(bare_node.load_pids(rows), {3})


class TscFactsTest(unittest.TestCase):
    def test_flags_and_clocksource_are_read(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        (root / "proc").mkdir()
        (root / "proc/cpuinfo").write_text("processor\t: 0\nflags\t\t: fpu tsc rdtscp constant_tsc nonstop_tsc\n")
        source = root / "sys/devices/system/clocksource/clocksource0"
        source.mkdir(parents=True)
        (source / "current_clocksource").write_text("tsc\n")
        self.assertEqual(remote.tsc_facts(remote.Node(root, None)),
                         dict(constant_tsc=True, nonstop_tsc=True, tsc_known_freq=False, rdtscp=True, clocksource="tsc"))


class MachineTreeTest(unittest.TestCase):
    def test_a_site_evaluates_in_its_machines_tree(self):
        from harness import plan as planning
        seen = []

        class Nix:
            def eval(self, attr, apply):
                seen.append(attr)
                return {"variant.linux": {}}
        requests = {"variant.linux": (("benchmarks", "masstree", "linux"), ())}
        planning.evaluate(Nix(), requests, "release")
        planning.evaluate(Nix(), requests, "release", "skylake-avx512")
        self.assertEqual(seen, ["buildTypes.release.benchmarks", "machines.skylake-avx512.release.benchmarks"])


class SiteFileTest(unittest.TestCase):
    def load(self, site):
        path = Path(tempfile.mkdtemp()) / "site.json"
        self.addCleanup(shutil.rmtree, path.parent)
        path.write_text(json.dumps(site))
        return harness_bare.load_site(path)

    def test_a_complete_site_loads(self):
        self.assertEqual(self.load(SITE), SITE)

    def test_a_site_without_its_device_or_ssh_is_refused(self):
        for change, why in ((dict(server=dict(SITE["server"], pci=None)), "server pci"),
                            (dict(server=dict(SITE["server"], pci="41:00.0")), "server pci"),
                            (dict(client=dict(SITE["client"], interface=None)), "client interface"),
                            (dict(client=dict(SITE["client"], ssh=[])), "client ssh"),
                            (dict(nodes=dict(server=SITE["nodes"]["server"])), "nodes"),
                            (dict(root="/var/tmp/x"), "root"),
                            (dict(server=dict(SITE["server"], owner_cpus=[2, 4])), "owner CPUs"),
                            (dict(server=dict(SITE["server"], observer_cpu=2)), "observer_cpu"),
                            (dict(irqbalance=None), "irqbalance"),
                            (dict(machine=None), "machine"), (dict(machine="Skylake SP"), "machine"),
                            (dict(nic=dict(SITE["nic"], speed_mbps=None)), "speed_mbps"),
                            (dict(nic={k: v for k, v in SITE["nic"].items() if k != "speed_mbps"}), "nic"),
                            (dict(nic=dict(SITE["nic"], speed_mbps="10G")), "speed_mbps"),
                            (dict(nic=dict(SITE["nic"], dpdk="bifurcated")), "nic dpdk"),
                            (dict(nic=dict(SITE["nic"], driver="ice")), "nic driver"),
                            (dict(server=dict(SITE["server"], mac=None)), "server mac"),
                            (dict(server=dict(SITE["server"], numa_node=None)), "server numa_node"),
                            (dict(server=dict(SITE["server"], control=None)), "server control"),
                            (dict(server=dict(SITE["server"], pci="0000:3b:00.1")), "on the control port's device"),
                            (dict(client=dict(SITE["client"], interface="eno1")), "on the control port's device"),
                            (dict(client=dict(SITE["client"], irq_cpus=[12, 14])), "irq_cpus"),
                            # c199: IRQ CPUs apart from the load's (the c220g5 site's 7, 8) cannot be aligned
                            (dict(client=dict(SITE["client"], irq_cpus=[14, 16])), "not the load CPUs"),
                            (dict(client=dict(SITE["client"], irq_cpus=[2, 4])), "not the load CPUs"),
                            (dict(extra=1), "unknown keys")):
            with self.subTest(why=why), self.assertRaisesRegex(Failure, why):
                self.load(dict(SITE, **change))
        missing = {key: value for key, value in SITE.items() if key != "server"}
        with self.assertRaisesRegex(Failure, "no server"):
            self.load(missing)

    def test_firmware_notes_and_node_access_are_required(self):
        for change, why in ((dict(server=dict(SITE["server"], firmware="")), "server firmware"),
                            (dict(notes=[""]), "notes"),
                            (dict(nodes=dict(SITE["nodes"], client=dict(SITE["nodes"]["client"], gcroots="gc"))),
                             "gcroots"),
                            (dict(nodes=dict(SITE["nodes"], client=dict(SITE["nodes"]["client"],
                                                                       idle_units=["rhea worker"]))), "idle_units"),
                            (dict(nodes=dict(SITE["nodes"], client=dict(SITE["nodes"]["client"],
                                                                       agent_identity="/k"))), "only the server")):
            with self.subTest(why=why), self.assertRaisesRegex(Failure, why):
                self.load(dict(SITE, **change))

    def test_a_site_case_gets_a_cleanup_bound_for_a_host(self):
        from harness import plan as planning
        base = planning.Timeouts(plugin=100, guest=200, agent=290, case=900, boot=300)
        grown = harness_bare.site_timeouts(base)
        extra = harness_bare.SITE_CLEANUP_SECONDS - planning.GUEST_CLEANUP_SECONDS
        self.assertEqual((grown.guest, grown.agent, grown.case), (200, 290 + extra, 900 + extra))
        spec = harness_bare.bare_spec(dict(out="/x", network={}, case={}, timeouts=dict(guest=200, cleanup=60)), SITE,
                                      "/tmp/stackbench-c220g5/r/linux-1", "128.105.144.10", "/nix/store/t",
                                      "/nix/store/a")
        self.assertEqual(spec["timeouts"], dict(guest=200, cleanup=harness_bare.SITE_CLEANUP_SECONDS))

    def test_the_spec_names_the_site(self):
        spec = harness_bare.bare_spec(dict(out="/run/stackbench/out", network={}, case={}, timeouts=dict(cleanup=60)),
                                      SITE,
                                      "/tmp/stackbench-c220g5/r/linux-1", "128.105.144.10", "/nix/store/t", "/nix/store/a")
        self.assertEqual(spec["out"], "/tmp/stackbench-c220g5/r/linux-1/out")
        self.assertEqual(spec["network"], dict(server="10.10.1.2", client="10.10.1.1", prefix=24))
        self.assertEqual(spec["site"]["site"], "c220g5")
        self.assertEqual(spec["site"]["nic"], SITE["nic"])
        self.assertEqual(spec["site"]["server"]["control"], CONTROL)
        self.assertEqual(spec["site"]["client"]["irq_cpus"], [2, 4, 6, 8, 10, 12])
        self.assertEqual(spec["site"]["client"]["ssh"][0], "/nix/store/t/bin/ssh")
        self.assertEqual(spec["site"]["client"]["helper"][-2:], ["/nix/store/a/bin/stackbench-guest", "remote"])
        self.assertEqual(spec["site"]["ssh_client"], "128.105.144.10")


class ControlPortGuardTest(unittest.TestCase):
    """No function of the control port's device (0000:3b:00.x, ixgbe, the nodes' ssh) in an EAL argv or a bind."""

    def test_any_control_function_in_the_eal_arguments_is_refused(self):
        for argv in (["-a", SSH_PCI], ["-a", "0000:3b:00.1"], ["-a", PCI, "--file-prefix=0000:3b:00.0"]):
            with self.subTest(argv=argv), self.assertRaisesRegex(stacks.StackError, "control port's device"):
                native.check_eal_devices(argv, argv[1], "test", "", SSH_PCI)
        self.assertEqual(native.check_eal_devices(["-a", PCI, "--in-memory"], PCI, "test", "", SSH_PCI), PCI)

    def test_the_nics_device_arguments_are_required_exactly(self):
        with self.assertRaisesRegex(stacks.StackError, "device arguments"):
            native.check_eal_devices(["-a", f"{PCI},dv_flow_en=1"], PCI, "test", "")
        with self.assertRaisesRegex(stacks.StackError, "device arguments"):
            native.check_eal_devices(["-a", PCI], PCI, "test", "dv_flow_en=1")

    def test_a_bind_of_the_control_ports_device_is_refused(self):
        for pci in (SSH_PCI, "0000:3b:00.1"):
            site = dict(SITE, server=dict(SITE["server"], pci=pci))
            system = SimpleNamespace(restorers=[], call=mock.Mock(side_effect=AssertionError("no command")),
                                     path=mock.Mock(side_effect=AssertionError("no path")))
            with self.subTest(pci=pci), self.assertRaisesRegex(GuestFailure, "refusing to bind"):
                bare_node.bind_vfio(system, site, {}, write=mock.Mock(side_effect=AssertionError("no write")))
            self.assertEqual(system.restorers, [])


class FakeBareSystem:
    """A server node's sysfs and ip for bind_vfio(): its experiment port bound to i40e, an IOMMU group of its
    own, vfio-pci loaded; `write` binds and unbinds as the kernel does."""

    def __init__(self, root, address="10.10.1.2", iommu=True, vfio=True, group_mate=None, comes_back=True):
        self.root, self.calls, self.writes, self.comes_back = Path(root), [], [], comes_back
        self.refuse_bind = False
        self.proc, self.restorers = self.root / "proc", []
        self.addresses = [f"{address}/24"]
        self.mtu, self.up = 1500, True
        devices = self.root / "sys/bus/pci/devices"
        for driver in ("i40e", "ixgbe", *(["vfio-pci"] if vfio else [])):
            (self.root / "sys/bus/pci/drivers" / driver).mkdir(parents=True)
        for pci, driver, netdev, mac in ((PCI, "i40e", PORT, SITE["server"]["mac"]),
                                         (SSH_PCI, "ixgbe", "eno1", "ac:1f:6b:00:00:01")):
            device = devices / pci
            device.mkdir(parents=True)
            (device / "driver").symlink_to(self.root / "sys/bus/pci/drivers" / driver)
            (device / "driver_override").write_text("(null)\n")
            for key, value in (("vendor", "0x8086"), ("device", "0x1572"), ("numa_node", "0"), ("class", "0x020000")):
                (device / key).write_text(f"{value}\n")
            (device / "net" / netdev).mkdir(parents=True)
            (device / "net" / netdev / "address").write_text(f"{mac}\n")
            net = self.root / "sys/class/net" / netdev
            net.mkdir(parents=True)
            (net / "device").symlink_to(device)
        if iommu:
            group = self.root / "sys/kernel/iommu_groups/30/devices"
            group.mkdir(parents=True)
            (group / PCI).symlink_to(devices / PCI)
            (devices / PCI / "iommu_group").symlink_to(self.root / "sys/kernel/iommu_groups/30")
            if group_mate:
                (group / group_mate).symlink_to(devices / group_mate)
            (self.root / "dev/vfio").mkdir(parents=True)
            (self.root / "dev/vfio/30").write_text("")

    def path(self, text):
        return self.root / str(text).lstrip("/")

    def device(self, pci):
        return self.root / "sys/bus/pci/devices" / pci

    def call(self, argv, name="command", seconds=30, check=True):
        self.calls.append(list(argv))
        if argv[:4] == ["ip", "-j", "addr", "show"]:
            return json.dumps([dict(addr_info=[dict(family="inet", local=a.split("/")[0], prefixlen=int(a.split("/")[1]))
                                               for a in self.addresses])])
        if argv[:4] == ["ip", "-j", "route", "get"]:
            return json.dumps([dict(dst=argv[4], dev="eno1")])
        if argv[:4] == ["ip", "-j", "link", "show"]:
            return json.dumps([dict(mtu=self.mtu, flags=["BROADCAST", "UP"] if self.up else ["BROADCAST"])])
        if argv[:3] == ["ip", "addr", "replace"]:
            self.addresses.append(argv[3])
            return ""
        if argv[:3] == ["ip", "link", "set"]:
            return ""
        raise AssertionError(argv)

    def write(self, system, path, text):
        self.writes.append((path, text.strip()))
        pci = text.strip()
        if path.endswith("/driver_override"):
            (self.root / path.lstrip("/")).write_text(f"{text.strip() or '(null)'}\n")
        elif path.endswith("/unbind"):
            (self.device(pci) / "driver").unlink()
            if (self.device(pci) / "net").exists():
                shutil.rmtree(self.device(pci) / "net")
                self.addresses = []
        elif path.endswith("/bind"):
            driver = path.split("/")[-2]
            if driver != "vfio-pci" and self.refuse_bind:
                raise OSError(19, "No such device")
            (self.device(pci) / "driver").symlink_to(self.root / "sys/bus/pci/drivers" / driver)
            if driver != "vfio-pci" and self.comes_back:
                (self.device(pci) / "net" / PORT).mkdir(parents=True)
                (self.device(pci) / "net" / PORT / "address").write_text(f"{SITE['server']['mac']}\n")
        else:
            raise AssertionError(path)


class VfioBindTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.site = dict(SITE, ssh_client="128.105.144.10")

    def system(self, **changes):
        return FakeBareSystem(self.root, **changes)

    def test_the_port_alone_is_bound_and_comes_back_with_its_address(self):
        system, record = self.system(), {}
        found = bare_node.bind_vfio(system, self.site, record, write=system.write, sleep=lambda _: None)
        self.assertTrue(found["bound"])
        self.assertEqual(found["before"]["driver"], "i40e")
        self.assertEqual(found["group"], "30")
        self.assertEqual(Path(os.readlink(system.device(PCI) / "driver")).name, "vfio-pci")
        # the control port is never written
        self.assertEqual({text for _, text in system.writes} - {"vfio-pci", ""}, {PCI})
        self.assertEqual(Path(os.readlink(system.device(SSH_PCI) / "driver")).name, "ixgbe")
        (name, restore), = system.restorers
        restore()
        self.assertEqual(Path(os.readlink(system.device(PCI) / "driver")).name, "i40e")
        self.assertEqual(system.addresses, ["10.10.1.2/24"])
        self.assertEqual(record["vfio"]["restored"]["addresses"], ["10.10.1.2/24"])
        self.assertEqual((system.device(PCI) / "driver_override").read_text().strip(), "(null)")

    def test_a_restore_that_does_not_bring_the_netdev_back_fails_loud(self):
        system, record = self.system(comes_back=False), {}
        bare_node.bind_vfio(system, self.site, record, write=system.write, sleep=lambda _: None)
        (name, restore), = system.restorers
        with mock.patch.object(bare_node, "NETDEV_SECONDS", 0), \
                self.assertRaisesRegex(GuestFailure, "shows no netdev enp94s0f0np0"):
            restore()
        self.assertNotIn("restored", record["vfio"])

    def test_a_restore_whose_bind_fails_fails_loud(self):
        system, record = self.system(), {}
        bare_node.bind_vfio(system, self.site, record, write=system.write, sleep=lambda _: None)
        system.refuse_bind = True
        (name, restore), = system.restorers
        with self.assertRaisesRegex(OSError, "No such device"):
            restore()
        self.assertIsNone(bare_node.bound_driver(system, PCI))
        self.assertNotIn("restored", record["vfio"])

    def test_the_client_node_is_refused(self):
        system = self.system(address="10.10.1.1")
        with self.assertRaisesRegex(GuestFailure, "not the server node"):
            bare_node.bind_vfio(system, self.site, {}, write=system.write)
        self.assertEqual(system.writes, [])

    def test_no_iommu_or_no_vfio_stops_before_any_write(self):
        for changes, why in ((dict(iommu=False), "IOMMU is off"),):
            with self.subTest(why=why):
                root = Path(tempfile.mkdtemp())
                self.addCleanup(shutil.rmtree, root)
                system = FakeBareSystem(root, **changes)
                with self.assertRaisesRegex(GuestFailure, why):
                    bare_node.bind_vfio(system, self.site, {}, write=system.write)
                self.assertEqual(system.writes, [])
                self.assertEqual(system.restorers, [])

    def test_vfio_pci_is_loaded_for_the_bind_and_unloaded_after(self):
        system = self.system(vfio=False)
        driver = self.root / "sys/bus/pci/drivers/vfio-pci"
        call = system.call

        def modprobe(argv, name="command", seconds=30, check=True):
            if argv[:1] == ["modprobe"]:
                system.calls.append(list(argv))
                if "-r" in argv:
                    driver.rmdir()
                else:
                    driver.mkdir()
                return ""
            return call(argv, name, seconds, check)
        system.call, record = modprobe, {}
        bare_node.bind_vfio(system, self.site, record, write=system.write, sleep=lambda _: None)
        self.assertEqual(record["vfio"]["module"], dict(loaded_before=False, loaded=True))
        for name, restore in reversed(system.restorers):
            restore()
        self.assertIn(["modprobe", "-r", "vfio-pci"], system.calls)
        self.assertFalse(driver.exists())

    def test_a_restore_that_cannot_unload_vfio_pci_fails_loud(self):
        system = self.system(vfio=False)
        driver = self.root / "sys/bus/pci/drivers/vfio-pci"
        call = system.call

        def modprobe(argv, name="command", seconds=30, check=True):
            if argv[:1] == ["modprobe"]:
                if "-r" not in argv:
                    driver.mkdir()
                return ""
            return call(argv, name, seconds, check)
        system.call = modprobe
        bare_node.bind_vfio(system, self.site, {}, write=system.write, sleep=lambda _: None)
        name, unload = system.restorers[0]
        with self.assertRaisesRegex(GuestFailure, "still loaded"):
            unload()

    def test_a_group_that_holds_a_bound_device_is_refused(self):
        system = self.system(group_mate=SSH_PCI)
        with self.assertRaisesRegex(GuestFailure, "also holds 0000:3b:00.0"):
            bare_node.bind_vfio(system, self.site, {}, write=system.write)
        self.assertEqual(system.writes, [])

    def test_a_bifurcated_site_never_binds(self):
        system = self.system()
        with self.assertRaisesRegex(GuestFailure, "not bound to vfio-pci"):
            bare_node.bind_vfio(system, dict(MLX5_SITE, ssh_client="128.105.144.10"), {}, write=system.write)

    def test_the_client_helper_has_no_bind(self):
        source = Path(remote.__file__).read_text()
        self.assertNotIn("bind_vfio", source.replace("bare_node.bind_vfio()", ""))
        self.assertNotIn("/bind", source)


class TimestampSiteTest(unittest.TestCase):
    def test_hardware_timestamps_and_residence_are_refused_on_i40e(self):
        for measure, diagnostic in ((dict(client_timestamps="hardware"), None),
                                    (None, stacks.NTCP_OWNER_RESIDENCE), (None, stacks.XYLEM_HARDWARE_TIMESTAMPS)):
            with self.subTest(measure=measure, diagnostic=diagnostic), \
                    self.assertRaisesRegex(Failure, "timestamps PTP frames only"):
                harness_bare.check_timestamps(SITE, measure, diagnostic)

    def test_plain_runs_and_mlx5_sites_pass(self):
        harness_bare.check_timestamps(SITE, dict(repeats=3), None)
        harness_bare.check_timestamps(SITE, dict(client_timestamps="kernel"), stacks.NTCP_NO_AUTOCORK)
        harness_bare.check_timestamps(MLX5_SITE, dict(client_timestamps="hardware"), stacks.NTCP_OWNER_RESIDENCE)


class LinkBoundTest(unittest.TestCase):
    def test_utilisation_counts_every_frames_wire_bytes(self):
        # 1 s of 1e6 frames of 1000 bytes each way: (1000 + 24) * 8 * 1e6 = 8.192 Gb/s of 10
        found = guest_observe.link_utilisation(dict(rx_bytes=10 ** 9, rx_packets=10 ** 6, tx_bytes=10 ** 8,
                                                    tx_packets=10 ** 5), 1.0, 10000)
        self.assertAlmostEqual(found["directions"]["rx"]["utilisation"], 0.8192)
        self.assertAlmostEqual(found["utilisation"], 0.8192)
        self.assertFalse(found["bound"])
        found = guest_observe.link_utilisation(dict(rx_bytes=1.2 * 10 ** 9, rx_packets=10 ** 5, tx_bytes=0,
                                                    tx_packets=0), 1.0, 10000)
        self.assertTrue(found["bound"])

    def test_a_missing_speed_fails_loud(self):
        for speed in (None, 0, "10000", 10.0):
            with self.subTest(speed=speed), self.assertRaisesRegex(Exception, "not a speed"):
                guest_observe.link_utilisation(dict(rx_bytes=0, rx_packets=0, tx_bytes=0, tx_packets=0), 1.0, speed)


class FakeTopology(remote.Node):
    """Two sockets of 10 cores with SMT, as a c220g5: CPU c on node c % 2, core c % 20, siblings c and c + 20."""

    def __init__(self, root):
        super().__init__(root, None)
        for cpu in range(40):
            base = Path(root) / f"sys/devices/system/cpu/cpu{cpu}"
            (base / "topology").mkdir(parents=True)
            (base / f"node{cpu % 2}").mkdir()
            (base / "topology/core_id").write_text(f"{cpu % 20}\n")
            (base / "topology/physical_package_id").write_text(f"{cpu % 2}\n")
            low = cpu % 20
            (base / "topology/thread_siblings_list").write_text(f"{low},{low + 20}\n")


class TopologyTest(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        self.node = FakeTopology(root)

    def test_one_core_each_on_the_ports_node(self):
        found = remote.topology(self.node, 0, dict(owners=[2, 4, 6, 8]), dict(observer=[10]))
        self.assertEqual([row["siblings"] for row in found["owners"]], [[2, 22], [4, 24], [6, 26], [8, 28]])

    def test_a_wrong_layout_is_refused(self):
        for cores, others, why in ((dict(owners=[3, 5]), {}, "NUMA node 1"), (dict(owners=[0, 2]), {}, "CPU 0's core"),
                                   (dict(owners=[2, 22]), {}, "shares its core"),
                                   (dict(owners=[2, 4]), dict(observer=[24]), "shares its core"),
                                   (dict(owners=[2, 4]), dict(observer=[4]), "in another"),
                                   (dict(owners=[2, 99]), {}, "no topology")):
            with self.subTest(why=why), self.assertRaisesRegex(remote.RemoteError, why):
                remote.topology(self.node, 0, cores, others)


class NicIrqTest(unittest.TestCase):
    def test_i40e_queue_and_misc_irqs_by_name(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        (root / "proc").mkdir()
        lines = ["           CPU0       CPU1", f" 80:  1  0  IR-PCI-MSIX-{PCI}  0-edge      i40e-{PCI}:misc"]
        lines += [f" {81 + k}:  5  7  IR-PCI-MSIX-{PCI}  {k + 1}-edge      i40e-{PORT}-TxRx-{k}" for k in range(4)]
        lines += [" 90:  5  7  IR-PCI-MSIX-0000:3b:00.0  1-edge      eno1-TxRx-0"]
        (root / "proc/interrupts").write_text("\n".join(lines) + "\n")
        (root / f"sys/bus/pci/devices/{PCI}/msi_irqs").mkdir(parents=True)
        for irq in range(80, 85):
            (root / f"sys/bus/pci/devices/{PCI}/msi_irqs/{irq}").write_text("msix\n")
        node = remote.Node(root, None)
        self.assertEqual(stacks.platform.completion_irqs(node, PCI, "i40e", PORT), {0: 81, 1: 82, 2: 83, 3: 84})
        self.assertEqual(stacks.platform.async_irq(node, PCI, "i40e", PORT), (80, f"i40e-{PCI}:misc"))
        self.assertEqual(sorted(remote.port_irqs(node, PCI)), [])  # no affinity files: none listed


class StartedPortTest(unittest.TestCase):
    def test_ntcps_port_must_be_served_by_the_nics_pmd(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        found = native.configure("ntcp", 1, root, {}, PORT, 2117, site=SITE).to_json()
        argv = native.eal_argv(found)
        system = SimpleNamespace(proc=root / "proc", path=lambda text: root / str(text).lstrip("/"))
        (root / "proc/7/fd").mkdir(parents=True)
        (root / "proc/7/fd/5").symlink_to("/dev/vfio/30")
        for driver, problems in (("net_i40e", 0), ("mlx5_pci", 1)):
            status = dict(eal_args=argv, driver=driver, tso=dict(active=True), checksum_offload=dict(rx=True, tx=True),
                          members=[dict(tcp_segmentation=dict(allow_psh=False, max_aggregate_len=16384))])
            with self.subTest(driver=driver), mock.patch.object(native, "server_status", return_value=status):
                found_problems, record = bare_node.started_problems(system, found, SITE, [7], "", "30")
                self.assertEqual(len(found_problems), problems, found_problems)
                self.assertEqual(record["groups"], ["30"])
                self.assertEqual(record["port"]["tcp_segmentation"][0]["allow_psh"], False)
        good = dict(eal_args=argv, driver="net_i40e", tso=dict(active=True), checksum_offload=dict(rx=True, tx=True))
        with mock.patch.object(native, "server_status", return_value=good):
            found_problems, record = bare_node.started_problems(
                system, found, SITE, [7], "EAL: Detected 40 lcore(s)\nother\ni40e_init: FW 5.5 API 1.5 NVM 05.05.02\n", "31")
            self.assertEqual(found_problems, ["the server's processes hold the VFIO groups ['30'], not only 31"])
            self.assertEqual(record["port"]["pmd_log"], ["EAL: Detected 40 lcore(s)", "i40e_init: FW 5.5 API 1.5 NVM 05.05.02"])
        for broken in (dict(tso=dict(active=False)), dict(checksum_offload=dict(rx=True, tx=False))):
            with self.subTest(broken=broken), mock.patch.object(native, "server_status", return_value=dict(good, **broken)):
                found_problems, _ = bare_node.started_problems(system, found, SITE, [7], "", "30")
                self.assertEqual(len(found_problems), 1)
                self.assertIn("not all of them", found_problems[0])


class MergeGuestTest(unittest.TestCase):
    def test_the_queue_map_reaches_case_json(self):
        queues = dict(server=[dict(queue=0, irq=47, irq_cpus=[1], xps_cpus=[1], xps_rxqs=[0])], client=[])
        record = {}
        harness_bare.merge_guest(record, dict(passed=True, queue_map=queues), False)
        self.assertEqual(record["queue_map"], queues)
        record = {}
        harness_bare.merge_guest(record, dict(passed=False), False)
        self.assertIsNone(record["queue_map"])


class GuestGateTest(unittest.TestCase):
    def test_the_site_path_never_reaches_the_data1_pf_gate(self):
        import ast
        import inspect
        from harness import host, matrix
        tree = ast.parse(Path(harness_bare.__file__).read_text())
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names}
        self.assertNotIn("host", imported)
        # what bare.py takes from matrix.py calls nothing of host.py
        for name in ("distribute", "guest_spec", "built_view", "report"):
            self.assertNotIn("host.", inspect.getsource(getattr(matrix, name)), name)
        self.assertNotIn("host.", Path(harness_bare.__file__).read_text().replace('"host.")', ""))
        self.assertTrue(callable(host.probe))


class HarnessNodesTest(unittest.TestCase):
    def test_the_agent_is_forwarded_to_the_server_alone_and_its_socket_expanded(self):
        nodes = harness_bare.Nodes(SITE, None, forward=True)
        self.assertEqual(nodes.argv("server", ["sudo", harness_bare.AGENT_SOCKET, "a b"])[:2], ["ssh", "-A"])
        self.assertEqual(nodes.argv("server", ["sudo", harness_bare.AGENT_SOCKET, "a b"])[-1],
                         'sudo SSH_AUTH_SOCK="$SSH_AUTH_SOCK" \'a b\'')
        self.assertNotIn("-A", nodes.argv("client", ["true"]))
        self.assertNotIn("-A", harness_bare.Nodes(SITE, None).argv("server", ["true"]))

    def test_gc_roots_and_idle_units(self):
        calls = []

        class Commands:
            def output(self, argv, name, seconds, check=True):
                calls.append(argv)
                if name.startswith("idle"):
                    return 0, "usage_usec 1000\nusage_usec 2000\n"
                return 0, ""
        nodes = harness_bare.Nodes(SITE, Commands())
        harness_bare.add_gc_roots(nodes, "server", ["/nix/store/" + "a" * 32 + "-x"])
        self.assertIn("--add-root /mydata/stackbench/gcroots/" + "a" * 32 + "-x --indirect -r", calls[0][-1])
        self.assertIn(" && ", calls[0][-1])
        found = harness_bare.units_idle(nodes, "client", SITE)
        self.assertEqual(found["rhea-worker.service"]["idle"], True)

    def test_a_unit_that_stays_busy_fails_and_is_never_stopped(self):
        calls = []

        class Commands:
            def output(self, argv, name, seconds, check=True):
                calls.append(argv[-1])
                return 0, "usage_usec 0\nusage_usec 5000000\n"
        with mock.patch.object(harness_bare, "IDLE_WAIT_SECONDS", 0), \
                self.assertRaisesRegex(Failure, "stayed busy"):
            harness_bare.units_idle(harness_bare.Nodes(SITE, Commands()), "server", SITE)
        self.assertFalse(any("systemctl" in call or "kill" in call for call in calls))


if __name__ == "__main__":
    unittest.main()
