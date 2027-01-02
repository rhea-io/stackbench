"""launch/stacks/: owner rules, CPU roles, roots, kernel parameters, native configuration and daemon readiness."""
import hashlib
import json
import math
import os
import random
from pathlib import Path
import re
import shutil
import tempfile
import unittest
from unittest import mock

from selftest.support import GUEST_KERNEL_BUFFERS, kernel_buffer_files
import stacks
from stacks import native

TWELVE = ("linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "iip", "fstack", "demikernel",
          "ntcp")


class OwnerRuleTest(unittest.TestCase):
    def test_twelve_stacks(self):
        self.assertEqual(stacks.STACKS, TWELVE)

    def test_supported_owner_counts(self):
        for stack in TWELVE:
            expected = (1,) if stack in ("fstack", "demikernel") else (1, 2, 4) if stack in ("linux", "ntcp", "ix") \
                else (1, 2)
            self.assertEqual(stacks.supported_owners(stack), expected, stack)
        self.assertEqual(stacks.REQUESTABLE, (1, 2, 4))

    def test_case_kind_and_native_owners(self):
        self.assertEqual([stacks.case_kind("fstack", n) for n in (1, 2, 4)], ["serve", "refuse", None])
        self.assertEqual([stacks.case_kind("demikernel", n) for n in (1, 2, 4)], ["serve", "refuse", None])
        self.assertEqual([stacks.case_kind("vpp", n) for n in (1, 2, 4)], ["serve", "serve", None])
        self.assertEqual([stacks.case_kind("linux", n) for n in (1, 2, 4)], ["serve", "serve", "serve"])
        # four owners make no case of a stack that does not claim them, never a refusal
        for stack in TWELVE:
            self.assertNotEqual(stacks.case_kind(stack, 4), "refuse", stack)
        self.assertEqual(stacks.REFUSES, {stack: (2,) if stack in ("fstack", "demikernel") else () for stack in TWELVE})
        # A refusal case configures the stack natively for what it supports; the server must refuse.
        self.assertEqual(stacks.native_owners("fstack", 2), 1)
        self.assertEqual(stacks.native_owners("mtcp", 2), 2)
        # a variant without owner counts (stock, ntcp-lab's ntcp): the stack's largest supported count
        self.assertEqual([stacks.native_owners(s, None) for s in ("linux", "ntcp", "mtcp", "fstack")], [4, 4, 2, 1])
        # a count of no case is refused, never clamped to a supported one
        for stack, owners, served, refused in (("mtcp", 4, [1, 2], []), ("fstack", 4, [1], [2])):
            with self.subTest(stack=stack), self.assertRaisesRegex(
                    stacks.StackError, rf"^{stack} neither serves nor must refuse {owners} owners \(serves "
                    rf"{re.escape(str(served))}, refuses {re.escape(str(refused))}\)$"):
                stacks.native_owners(stack, owners)

    def test_ix_serves_one_two_or_four_owners(self):
        # one CPU of its configuration, a queue pair and the RSS flow groups j % owners of 512 each (stacks/ix)
        self.assertEqual([stacks.case_kind("ix", n) for n in (1, 2, 4)], ["serve", "serve", "serve"])
        self.assertEqual([stacks.native_owners("ix", n) for n in (1, 2, 4)], [1, 2, 4])
        self.assertEqual(stacks.roles("ix", 4)["target"], [0, 1, 2, 3])
        self.assertEqual(stacks.REFUSES["ix"], ())
        # every ix case records how IX works beside its results
        self.assertEqual(len(stacks.KNOWN_LIMITATIONS["ix"]), 6)
        for limitation, words in zip(stacks.KNOWN_LIMITATIONS["ix"], (
                "busy-poll and never idle", "only inside calls into the stack", "counts nothing of its TCP",
                "has no write half-close", "cannot be used again in the same process", "mux_fini reports no failure")):
            self.assertIn(words, limitation)
        self.assertEqual(stacks.known_limitations("ix"), list(stacks.KNOWN_LIMITATIONS["ix"]))

    def test_ntcp_owners_share_the_server_address(self):
        # the owners share the one server address (stacks/ntcp): one, two or four
        self.assertEqual(stacks.supported_owners("ntcp"), (1, 2, 4))
        self.assertEqual([stacks.case_kind("ntcp", n) for n in (1, 2, 4)], ["serve", "serve", "serve"])
        self.assertEqual([stacks.native_owners("ntcp", n) for n in (1, 2, 4)], [1, 2, 4])
        self.assertEqual(stacks.roles("ntcp", 4)["target"], [0, 1, 2, 3])
        self.assertIn("only inside calls into the stack", stacks.KNOWN_LIMITATIONS["ntcp"][0])
        self.assertEqual(stacks.KNOWN_LIMITATIONS["ntcp"][1:], (stacks.NTCP_SHARED_CPU_WAKEUPS,))
        self.assertEqual({s for s in TWELVE if stacks.KNOWN_LIMITATIONS[s]}, {"ntcp", "ix"})
        # a DPDK stack without a daemon or a kernel socket: its one owner on CPU 0
        self.assertIn("ntcp", stacks.DPDK)
        self.assertNotIn("ntcp", stacks.KERNEL_SOCKETS)
        self.assertEqual(stacks.roles("ntcp", 1), dict(target=[0], helper=[], peer=list(range(9, 16)), observer=[16],
                                                       server=list(range(9))))
        self.assertEqual(stacks.daemon_cpus("ntcp", 1), [])

    def test_unknown_stack_and_owner_count(self):
        with self.assertRaisesRegex(stacks.StackError, "unknown stack 'lwip'"):
            stacks.supported_owners("lwip")
        with self.assertRaisesRegex(stacks.StackError, "owner count 3"):
            stacks.case_kind("linux", 3)

    def test_requirements(self):
        self.assertEqual(stacks.requirements(()), [])
        self.assertEqual(stacks.requirements((stacks.HALF_CLOSED_RECLAIMED,)), [stacks.HALF_CLOSED_RECLAIMED])
        self.assertEqual(stacks.HALF_CLOSED_SECONDS, 1)
        for bad in (("colour",), ({"closewait-time": 1},), "half-closed-reclaimed-promptly",
                    (stacks.HALF_CLOSED_RECLAIMED, stacks.HALF_CLOSED_RECLAIMED)):
            with self.subTest(bad=bad), self.assertRaises(stacks.StackError):
                stacks.requirements(bad)


class RolesTest(unittest.TestCase):
    # benchmarks/knot/tests/mlx5_backends.roles at fd8ed93c
    def test_roles(self):
        self.assertEqual(stacks.roles("linux", 2), dict(target=[0, 1], helper=[], peer=list(range(9, 16)), observer=[16],
                                                        server=list(range(9))))
        self.assertEqual(stacks.roles("caladan", 2)["target"], [2, 3])
        self.assertEqual(stacks.roles("caladan", 2)["helper"], [0, 1])
        self.assertEqual(stacks.roles("tas", 2), dict(target=[1, 2], helper=[0, 5, 6], peer=list(range(9, 16)),
                                                      observer=[16], server=[1, 2, 3, 4, 7, 8]))
        self.assertEqual(stacks.roles("vpp", 1), dict(target=[0], helper=[4, 5], peer=list(range(9, 16)), observer=[16],
                                                      server=[0, 1, 2, 3, 6, 7, 8]))
        self.assertEqual(stacks.daemon_cpus("caladan", 2), [0, 1, 2, 3])
        self.assertEqual(stacks.daemon_cpus("tas", 1), [0, 5])
        self.assertEqual(stacks.OBSERVER, 16)

    def test_roles_fit_the_guest(self):
        for stack in TWELVE:
            for owners in stacks.supported_owners(stack):
                role = stacks.roles(stack, owners)
                cpus = [c for key in ("target", "peer", "observer") for c in role[key]]
                self.assertTrue(all(0 <= c < stacks.GUEST_CPUS for c in cpus + role["helper"]), stack)
                self.assertEqual(len(cpus), len(set(cpus)), stack)
                # the server role: every CPU but the peer, observer and helper ones, the owners among them
                # (benchmarks/tensorflow-serving/tests/tfs_live.py cpu_budget at fd8ed93c)
                reserved = set(role["peer"] + role["observer"] + role["helper"])
                self.assertEqual(role["server"], [c for c in range(stacks.GUEST_CPUS) if c not in reserved], stack)
                self.assertLessEqual(set(role["target"]), set(role["server"]), stack)
        self.assertEqual(stacks.roles("caladan", 1)["server"], list(range(2, 9)))
        self.assertEqual(stacks.roles("tas", 1)["server"], [1, 2, 3, 4, 6, 7, 8])


class RootsAndKernelTest(unittest.TestCase):
    def test_guest_roots(self):
        self.assertEqual(stacks.guest_roots("linux"), ())
        self.assertEqual(stacks.guest_roots("tas"), ("backendLibs", "custom_dpdk"))
        self.assertEqual(stacks.framework_roots("caladan"), ("caladanModules",))
        self.assertEqual(stacks.framework_roots("vpp"), ())
        self.assertEqual(stacks.guest_roots("ntcp"), ("backendLibs", "custom_dpdk"))
        self.assertEqual(stacks.framework_roots("ntcp"), ())

    def test_hugepages_by_kernel_parameters(self):
        self.assertEqual(stacks.kernel_params("linux"), ())
        self.assertEqual(stacks.kernel_params("gvisor"), ())
        for stack in ("vpp", "tas"):
            self.assertEqual(stacks.kernel_params(stack), ("hugepagesz=2M", "hugepages=4096"))
        for stack in ("ix", "mtcp"):
            self.assertEqual(stacks.kernel_params(stack)[2:], ("hugepagesz=1G", "hugepages=2"))
        self.assertEqual(stacks.kernel_params("ntcp"), ("hugepagesz=2M", "hugepages=4096"))
        # those a server takes itself come on top
        self.assertEqual(stacks.kernel_params("linux", {2048: 1536}), ("hugepagesz=2M", "hugepages=1536"))
        self.assertEqual(stacks.kernel_params("tas", {2048: 1536}),
                         ("hugepagesz=2M", "hugepages=5632"))
        self.assertEqual(stacks.kernel_params("vpp"), ("hugepagesz=2M", "hugepages=4096"))


class ConfigureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.libs = self.tmp / "backend-libs"
        self.paths = dict(backendLibs=str(self.libs), custom_dpdk=str(self.tmp / "dpdk"))

    def configure(self, stack, owners=1, requirements=()):
        # a directory of its own: a test may configure a stack and owner count more than once
        out = Path(tempfile.mkdtemp(prefix=f"{stack}-{owners}-", dir=self.tmp))
        return native.configure(stack, owners, out, self.paths, "enp0s3", 5353, requirements, mac="52:54:00:51:00:01")

    def test_every_stack(self):
        for stack in TWELVE:
            with self.subTest(stack=stack):
                result = self.configure(stack)
                self.assertEqual(result.kernel_address, stack == "linux")
                self.assertEqual(result.daemon is not None, stack in ("tas", "caladan", "vpp"))
                self.assertEqual(result.namespace, native.MTCP_NAMESPACE if stack == "mtcp" else None)

    def test_native_files_and_arguments(self):
        ix = self.configure("ix", 2)
        text = Path(ix.args[1]).read_text()
        self.assertIn('devices="0000:00:03.0"', text)
        self.assertIn("cpu=[0,1]", text)
        mtcp = self.configure("mtcp", 2)
        self.assertIsNone(mtcp.ix)
        text = Path(mtcp.args[1]).read_text()
        self.assertIn("num_cores = 2\ncore_mask = 0003\n", text)
        self.assertIn(f"port = {native.MTCP_PORT}\n", text)
        # User decision D1: 1,024 packets per queue, RX and TX (mTCP's buffers hold one frame each).
        self.assertIn("rx_descriptor = 1024\ntx_descriptor = 1024\n", text)
        seastar = self.configure("seastar", 2)
        self.assertEqual(seastar.env, {})
        self.assertNotIn("--hugepages", seastar.args)
        self.assertEqual(seastar.args[seastar.args.index("--smp") + 1], "2")
        self.assertEqual(seastar.args[seastar.args.index("--cpuset") + 1], "0,1")
        self.assertEqual(seastar.args[seastar.args.index("--mtu") + 1], "1500")
        self.assertEqual(seastar.args[seastar.args.index("--lro") + 1], "off")
        self.assertEqual(seastar.args[seastar.args.index("--hw-fc") + 1], "off")
        gvisor = self.configure("gvisor", 2)
        self.assertEqual(gvisor.env, dict(GOMAXPROCS="2", GVISOR_INTERFACE="enp0s3", GVISOR_ADDRESS="198.18.0.1/24",
                                          GVISOR_GATEWAY="198.18.0.2"))
        demikernel = self.configure("demikernel")
        self.assertEqual(demikernel.env["LIBOS"], "catnip")
        config = Path(demikernel.env["CONFIG_PATH"]).read_text()
        self.assertIn('"-a", "0000:00:03.0"', config)
        self.assertIn('\n  local_link_addr: "52:54:00:51:00:01"\n', config)
        with self.assertRaisesRegex(stacks.StackError, "names the port's MAC address, which is not known"):
            native.configure("demikernel", 1, self.tmp, self.paths, "enp0s3", 5353)
        iip = self.configure("iip", 2)
        self.assertEqual(iip.args[:2], ["-l", "0,1"])

    def test_ix_configuration_and_tcp_are_recorded(self):
        # case.json's native.ix: the ix.cfg it runs with, parsed, and IX's TCP read from its sources
        for owners in (1, 2, 4):
            with self.subTest(owners=owners):
                ix = self.configure("ix", owners)
                config = dict(host_addr="198.18.0.1/24", gateway_addr="198.18.0.2",
                              devices="0000:00:03.0", cpu=list(range(owners)), batch=64,
                              loader_path="/lib64/ld-linux-x86-64.so.2", mtu=1500, rx_descriptor=1024, tx_descriptor=1024, maximum_flow=1024)
                self.assertEqual(ix.to_json()["ix"]["config"], config)
                self.assertEqual(native.parse_ix_cfg(Path(ix.args[1]).read_text()), config)
                self.assertEqual(ix.to_json()["ix"]["tcp"], dict(
                    source=native.IX_SOURCE, mss=1460, receive_window=2990080, receive_window_scale=7,
                    lwip_send_buffer=65536, socket_send_buffer=65536, initial_window=2920,
                    congestion_control="reno", delayed_ack_us=1000, delayed_ack_segments=2,
                    rto_tick_us=500000, initial_rto_us=3000000, min_rto_us=1500000,
                    sack=False, tso=False, timestamps=False, nagle=False,
                    tcp_nodelay_settable=False, reported_socket_buffers=dict(so_rcvbuf=2990080, so_sndbuf=65536),
                    rx_checksums_verified=True,
                    paws=False, tx_copies=2, rx_copies=1, listen_backlog="listen()'s, then reset",
                    native_listen_backlog=None, rss_flow_groups=512,
                    rss_group_owner="j % owners"))
        for bad in ("cpu=[0,1]\ncpu=[2]\n", "devices=0000:00:03.0\n", "mtu = 1500\n"):
            with self.subTest(bad=bad), self.assertRaisesRegex(stacks.StackError, "is not one new name=value"):
                native.parse_ix_cfg(bad)

    def test_ix_cpu_list_is_the_owners_cpus_ascending(self):
        # owner i binds cpu[i] and, on SPDK, is the i-th lowest lcore of IX's EAL: the two agree only so
        self.assertEqual(native.ix_owner_cpus([0, 1, 2, 3], [0, 1, 2, 3]), [0, 1, 2, 3])
        for cpu, target in (([1, 0], [1, 0]), ([0, 1], [0, 1, 2]), ([0, 2], [0, 1]), ([0, 0], [0, 0])):
            with self.subTest(cpu=cpu, target=target), self.assertRaisesRegex(
                    stacks.StackError, "is not the owners' CPUs .+ ascending, each once"):
                native.ix_owner_cpus(cpu, target)
        # configure() refuses an ix.cfg whose cpu list is not the owners' CPUs ascending
        real = stacks.roles
        with mock.patch.object(native, "roles", lambda stack, owners: dict(real(stack, owners),
                                                                           target=[3, 2, 1, 0])), \
                self.assertRaisesRegex(stacks.StackError, r"IX's cpu list \[3, 2, 1, 0\] is not the owners' CPUs "
                                       r"\[3, 2, 1, 0\] ascending"):
            self.configure("ix", 4)

    def test_the_ix_record_is_keyed_to_its_sources(self):
        # the SHA-256 of IX_SOURCE_FILES' lines '<path> NUL <SHA-256> LF'; any other source is refused
        root = self.tmp / "ix"
        for name in native.IX_SOURCE_FILES:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(name)
        expected = hashlib.sha256("".join(f"{name}\0{hashlib.sha256(name.encode()).hexdigest()}\n"
                                          for name in native.IX_SOURCE_FILES).encode()).hexdigest()
        self.assertEqual(native.ix_source(root), expected)
        with self.assertRaisesRegex(stacks.StackError, f"IX's TCP sources .+ are {expected}, not {native.IX_SOURCE} "
                                    "from which launch/stacks/native.py ix_tcp\\(\\) was read: read it again"):
            native.check_ix_source(root)
        with mock.patch.object(native, "IX_SOURCE", expected):
            self.assertEqual(native.check_ix_source(root), expected)
        (root / native.IX_SOURCE_FILES[0]).unlink()
        with self.assertRaises(FileNotFoundError):
            native.check_ix_source(root)

    def test_ntcp_configuration(self):
        # stacks/ntcp/include/ntcp_mux.h: socket-mux reads the file NTCP_MUX_CONFIG names
        for owners in (1, 2, 4):
            with self.subTest(owners=owners):
                ntcp = self.configure("ntcp", owners)
                self.assertEqual((ntcp.owners, ntcp.args, ntcp.daemon, ntcp.namespace), (owners, [], None, None))
                self.assertEqual(list(ntcp.env), ["NTCP_MUX_CONFIG"])
                self.assertEqual(ntcp.files, [ntcp.env["NTCP_MUX_CONFIG"]])
                self.assertEqual(Path(ntcp.env["NTCP_MUX_CONFIG"]).name, "ntcp.json")
                self.assertEqual(Path(ntcp.status), Path(ntcp.env["NTCP_MUX_CONFIG"]).parent / native.NTCP_STATUS)
                self.assertEqual(ntcp.to_json()["status"], ntcp.status)
                config = json.loads(Path(ntcp.env["NTCP_MUX_CONFIG"]).read_text())
                # one address the owners share, each owner on its target CPU, ntcp's default buffer memory
                self.assertEqual(config, {"io": "dpdk", "pci": "0000:00:03.0", "address": "198.18.0.1",
                                          "owners": owners, "prefix_len": 24, "gateway": "198.18.0.2", "mtu": 1500,
                                          "cpus": stacks.roles("ntcp", owners)["target"],
                                          "housekeeping_cpus": [stacks.OBSERVER], "max_connections": 1024,
                                          "status": ntcp.status})
        linux = self.configure("linux", 4)
        self.assertIsNone(linux.status)

    def test_the_owner_residence_diagnostic(self):
        # stacks/ntcp/src/config.rs "residence": the default configuration names none, the diagnostic true
        name = stacks.NTCP_OWNER_RESIDENCE
        baseline = self.configure("ntcp", 4)
        self.assertEqual((baseline.diagnostic, baseline.residence, baseline.to_json()["residence"]), (None, False, False))
        self.assertNotIn("residence", json.loads(Path(baseline.env["NTCP_MUX_CONFIG"]).read_text()))
        out = self.tmp / "residence"
        out.mkdir()
        diagnostic = native.configure("ntcp", 4, out, self.paths, "enp0s3", 7000, (), name)
        self.assertEqual((diagnostic.diagnostic, diagnostic.residence, diagnostic.autocorking),
                         (name, True, True))
        self.assertEqual((diagnostic.to_json()["diagnostic"], diagnostic.to_json()["residence"]), (name, True))
        config = json.loads(Path(diagnostic.env["NTCP_MUX_CONFIG"]).read_text())
        self.assertEqual(config, dict(json.loads(Path(baseline.env["NTCP_MUX_CONFIG"]).read_text()),
                                      status=diagnostic.status, residence=True))
        # the no-autocork diagnostic records no residence
        uncorked = self.tmp / "uncorked"
        uncorked.mkdir()
        no_autocork = native.configure("ntcp", 4, uncorked, self.paths, "enp0s3", 7000, (), stacks.NTCP_NO_AUTOCORK)
        self.assertFalse(no_autocork.residence)
        self.assertNotIn("residence", json.loads(Path(no_autocork.env["NTCP_MUX_CONFIG"]).read_text()))
        self.assertIsNone(self.configure("linux", 4).residence)
        for stack in TWELVE:
            if stack == "ntcp":
                continue
            with self.subTest(stack=stack), self.assertRaisesRegex(stacks.StackError, f"not {stack}"):
                native.configure(stack, 1, self.tmp, self.paths, "enp0s3", 7000, (), name)
        # it lifts no known limitation
        self.assertEqual(stacks.known_limitations("ntcp", name), list(stacks.KNOWN_LIMITATIONS["ntcp"]))
        self.assertEqual(stacks.DIAGNOSTICS[name]["stacks"], ("ntcp",))

    def test_refusal_case_keeps_the_supported_native_owners(self):
        fstack = self.configure("fstack", 2)
        self.assertEqual(fstack.owners, 1)
        self.assertIn("lcore_mask=1\n", Path(fstack.args[0].split("=", 1)[1]).read_text())

    def test_fstack_admits_mtds_listen_backlog(self):
        # FreeBSD clamps listen() to somaxconn. The shipped value admits mtd's full backlog.
        ini = Path(self.configure("fstack").args[0].split("=", 1)[1]).read_text()
        sections = re.findall(r"^\[([^]]+)\]\n((?:[^[\n][^\n]*\n)*)", ini, re.M)
        sysctl = dict(line.split("=", 1) for line in dict(sections)["freebsd.sysctl"].splitlines())
        self.assertEqual(sysctl["kern.ipc.somaxconn"], "32768")
        self.assertGreaterEqual(int(sysctl["kern.ipc.somaxconn"]), 4096)

    def test_daemons(self):
        tas = self.configure("tas", 2)
        self.assertEqual(tas.daemon.argv[0], f"{self.libs}/bin/tas-dp")
        self.assertIn("--fp-cores-max=2", tas.daemon.argv)
        self.assertEqual(tas.daemon.cpus, [0, 5, 6])
        caladan = self.configure("caladan", 2)
        self.assertEqual(caladan.daemon.argv[1:], ["ias", "noht", "0-3", "nicpci", "0000:00:03.0"])
        self.assertIn("runtime_kthreads 2\n", Path(caladan.args[1]).read_text())
        vpp = self.configure("vpp", 2)
        startup = Path(vpp.daemon.argv[2]).read_text()
        self.assertIn("corelist-workers 5,6", startup)
        self.assertNotIn("plugin default { disable }", startup)
        self.assertIn("plugin dpdk_plugin.so { enable }", startup)
        self.assertIn("num-rx-desc 1024 num-tx-desc 1024", startup)
        self.assertIn("session { enable }\n", startup)
        self.assertIn("ethernet { default-mtu 1500 }\n", startup)
        self.assertNotIn("tcp {", startup)
        self.assertNotIn("fifo-size", Path(vpp.env["VCL_CONFIG"]).read_text())
        vpp1 = self.configure("vpp", 1)
        self.assertIn("corelist-workers 5", Path(vpp1.daemon.argv[2]).read_text())

    def test_half_closed_reclaimed_requirement(self):
        # VPP meets it with both half-close timers at 1 s, every other stack as it is
        required = (stacks.HALF_CLOSED_RECLAIMED,)
        vpp = self.configure("vpp", 1, required)
        self.assertTrue(Path(vpp.daemon.argv[2]).read_text().endswith("tcp { closewait-time 1 finwait2-time 1 }\n"))
        self.assertEqual(vpp.daemon.vpp_tcp_timers, {"closewait-time": 1, "finwait2-time": 1})
        self.assertEqual(vpp.to_json()["requirements"], [stacks.HALF_CLOSED_RECLAIMED])
        self.assertEqual(vpp.to_json()["settings"], {"tcp": {"closewait-time": 1, "finwait2-time": 1}})
        self.assertEqual(native.half_close_timers("vpp", required), {"CLOSE_WAIT": 1, "FIN_WAIT_2": 1})
        # without it, VPP's defaults (2 s and 30 s): no tcp section, nothing checked after ready
        plain = self.configure("vpp", 2)
        self.assertNotIn("tcp {", Path(plain.daemon.argv[2]).read_text())
        self.assertIsNone(plain.daemon.vpp_tcp_timers)
        self.assertEqual(plain.to_json()["settings"], {})
        self.assertEqual(native.half_close_timers("vpp", ()), {})
        for stack in TWELVE:
            if stack == "vpp":
                continue
            with self.subTest(stack=stack):
                self.assertEqual(native.required_settings(stack, required), {})
                self.assertEqual(native.half_close_timers(stack, required), {})
                self.assertEqual(self.configure(stack, 1, required).settings, {})
        with self.assertRaisesRegex(stacks.StackError, "unknown requirements"):
            native.configure("vpp", 1, self.tmp, self.paths, "enp0s3", 5353, ("short-timers",))

    def test_owners_on_eal_lcores_requirement(self):
        # ntcp's shim starts an EAL lcore per owner (stacks/ntcp/src/config.rs Lcores); every other stack as it is
        required = (stacks.OWNERS_ON_EAL_LCORES,)
        self.assertEqual(stacks.requirements(required), [stacks.OWNERS_ON_EAL_LCORES])
        baseline = self.configure("ntcp", 4)
        self.assertEqual(baseline.lcores, native.NTCP_LCORES)
        self.assertNotIn("lcores", json.loads(Path(baseline.env["NTCP_MUX_CONFIG"]).read_text()))
        out = self.tmp / "lcores"
        out.mkdir()
        ntcp = native.configure("ntcp", 4, out, self.paths, "enp0s3", 4420, required)
        self.assertEqual(ntcp.lcores, native.NTCP_OWNER_LCORES)
        self.assertEqual((ntcp.to_json()["lcores"], ntcp.to_json()["requirements"], ntcp.to_json()["settings"]),
                         ("owners", [stacks.OWNERS_ON_EAL_LCORES], {"shim": {"lcores": "owners"}}))
        config = json.loads(Path(ntcp.env["NTCP_MUX_CONFIG"]).read_text())
        self.assertEqual(config, dict(json.loads(Path(baseline.env["NTCP_MUX_CONFIG"]).read_text()),
                                      status=ntcp.status, lcores="owners"))
        self.assertEqual(config["cpus"], stacks.roles("ntcp", 4)["target"])
        for stack in TWELVE:
            if stack in ("ntcp", "ix"):
                continue
            with self.subTest(stack=stack):
                self.assertEqual(native.required_settings(stack, required), {})
                configured = self.configure(stack, 1, required)
                self.assertEqual((configured.settings, configured.lcores), ({}, None))
        # IX meets it with its own EAL's -l lcores: owner i on lcore cpu[i], recorded with the case
        for owners in (1, 2, 4):
            with self.subTest(ix=owners):
                ix = self.configure("ix", owners, required)
                self.assertEqual((ix.settings, ix.to_json()["requirements"]), ({}, [stacks.OWNERS_ON_EAL_LCORES]))
                self.assertEqual(ix.to_json()["met"], {stacks.OWNERS_ON_EAL_LCORES: native.MEETS_HOW[
                    ("ix", stacks.OWNERS_ON_EAL_LCORES)]})
                self.assertTrue(ix.met[stacks.OWNERS_ON_EAL_LCORES].startswith("via its own EAL -l lcores"))
                self.assertEqual(ix.ix["config"]["cpu"], stacks.roles("ix", owners)["target"])
        self.assertEqual(self.configure("ix", 2).met, {})
        self.assertEqual(self.configure("linux", 4, required).met, {})

    def test_every_stack_stands_explicitly_to_every_requirement(self):
        # (stack, requirement): settings of launch/stacks, as it is, or not shown to meet it (refused)
        def standing(stack, requirement):
            if requirement in native.REQUIRED_SETTINGS.get(stack, {}):
                return "settings"
            if stack in native.MEETS_AS_IS[requirement]:
                return "as-is"
            return "unmet" if requirement in native.UNMET.get(stack, {}) else None

        expected = {(stack, requirement): "as-is" for stack in TWELVE for requirement in stacks.REQUIREMENTS}
        expected.update({("vpp", stacks.HALF_CLOSED_RECLAIMED): "settings",
                         ("ntcp", stacks.OWNERS_ON_EAL_LCORES): "settings"})
        self.assertEqual({key: standing(*key) for key in expected}, expected)
        self.assertEqual(native.UNMET, {})
        for stack in TWELVE:
            self.assertEqual(native.unmet(stack, tuple(stacks.REQUIREMENTS)), {})
        # a stack not shown to meet one: only that one, with why
        with mock.patch.dict(native.UNMET, {"ix": {stacks.HALF_CLOSED_RECLAIMED: "why"}}):
            self.assertEqual(native.unmet("ix", ()), {})
            self.assertEqual(native.unmet("ix", (stacks.OWNERS_ON_EAL_LCORES, stacks.HALF_CLOSED_RECLAIMED)),
                             {stacks.HALF_CLOSED_RECLAIMED: "why"})
            with self.assertRaisesRegex(stacks.StackError, "^ix is not shown to meet the workload's requirements: "
                                        "half-closed-reclaimed-promptly: why$"):
                self.configure("ix", 1, (stacks.HALF_CLOSED_RECLAIMED,))
            with self.assertRaisesRegex(stacks.StackError, "ix stands to requirement .+ in "
                                        r"\['MEETS_AS_IS', 'UNMET'\]"):
                native._standings()
        self.assertEqual(native.met("ix", tuple(stacks.REQUIREMENTS)),
                         {stacks.OWNERS_ON_EAL_LCORES: native.MEETS_HOW[("ix", stacks.OWNERS_ON_EAL_LCORES)]})
        # how a stack meets a requirement is only named of one that meets it as it is
        with mock.patch.dict(native.MEETS_HOW, {("vpp", stacks.HALF_CLOSED_RECLAIMED): "x"}), \
                self.assertRaisesRegex(stacks.StackError, "MEETS_HOW names .+vpp"):
            native._standings()
        with self.assertRaisesRegex(stacks.StackError, "unknown stack 'lwip'"):
            native.unmet("lwip", ())
        # a stack named twice, or nowhere, is refused when launch/stacks is read
        for as_is in (native.MEETS_AS_IS[stacks.HALF_CLOSED_RECLAIMED] + ("vpp",),
                      tuple(s for s in native.MEETS_AS_IS[stacks.HALF_CLOSED_RECLAIMED] if s != "linux")):
            with self.subTest(as_is=as_is), \
                    mock.patch.dict(native.MEETS_AS_IS, {stacks.HALF_CLOSED_RECLAIMED: as_is}), \
                    self.assertRaisesRegex(stacks.StackError, "not in one"):
                native._standings()

    def test_the_autocorking_the_shim_took(self):
        # the status names the configuration's; an owner that does not autocork counts no autocorked push
        self.assertEqual(native.status_problems(ntcp_status(finished()), TOKEN), [])
        self.assertEqual(native.status_problems(ntcp_status(finished()), TOKEN, autocorking=False),
                         ["ntcp's status names autocorking True, the configuration False"])
        off = ntcp_status(finished(), finished(autocorked=3))
        off["autocorking"] = False
        self.assertEqual(native.status_problems(off, TOKEN, autocorking=False),
                         ["ntcp owner 1: 3 pushes autocorked with autocorking off"])
        # autocorked pushes are the default's own: only recorded
        self.assertEqual(native.status_problems(ntcp_status(finished(autocorked=3)), TOKEN), [])
        # a status of a shim before it, which names none, is refused
        old = ntcp_status(finished())
        del old["autocorking"]
        self.assertEqual(native.status_problems(old, TOKEN),
                         ["ntcp's status names autocorking None, the configuration True"])

    def test_the_no_autocork_diagnostic(self):
        # stacks/ntcp/src/config.rs "autocorking": the default configuration names none, the diagnostic false
        name = stacks.NTCP_NO_AUTOCORK
        baseline = self.configure("ntcp", 4)
        self.assertEqual((baseline.diagnostic, baseline.autocorking, baseline.to_json()["autocorking"]),
                         (None, True, True))
        self.assertNotIn("autocorking", json.loads(Path(baseline.env["NTCP_MUX_CONFIG"]).read_text()))
        out = self.tmp / "no-autocork"
        out.mkdir()
        diagnostic = native.configure("ntcp", 4, out, self.paths, "enp0s3", 7000, (), name)
        self.assertEqual((diagnostic.diagnostic, diagnostic.autocorking, diagnostic.residence),
                         (name, False, False))
        self.assertEqual((diagnostic.to_json()["diagnostic"], diagnostic.to_json()["autocorking"]), (name, False))
        config = json.loads(Path(diagnostic.env["NTCP_MUX_CONFIG"]).read_text())
        self.assertEqual(config, dict(json.loads(Path(baseline.env["NTCP_MUX_CONFIG"]).read_text()),
                                      status=diagnostic.status, autocorking=False))
        # the other ntcp diagnostics autocork; other stacks record none and refuse it
        for other in (stacks.NTCP_OWNER_RESIDENCE,):
            other_out = self.tmp / other
            other_out.mkdir()
            self.assertTrue(native.configure("ntcp", 4, other_out, self.paths, "enp0s3", 7000, (), other).autocorking)
        self.assertIsNone(self.configure("linux", 4).autocorking)
        for stack in TWELVE:
            if stack == "ntcp":
                continue
            with self.subTest(stack=stack), self.assertRaisesRegex(stacks.StackError, f"not {stack}"):
                native.configure(stack, 1, self.tmp, self.paths, "enp0s3", 7000, (), name)
        # it lifts no known limitation and applies to ntcp alone
        self.assertEqual(stacks.known_limitations("ntcp", name), list(stacks.KNOWN_LIMITATIONS["ntcp"]))
        self.assertEqual(stacks.DIAGNOSTICS[name]["stacks"], ("ntcp",))

    def test_the_eal_lcores_the_shim_took(self):
        self.assertEqual(native.status_problems(ntcp_status(finished()), TOKEN, native.NTCP_LCORES), [])
        self.assertEqual(native.status_problems(ntcp_status(finished()), TOKEN, native.NTCP_OWNER_LCORES),
                         ["ntcp's status names EAL lcores 'main', the configuration 'owners'"])
        owners = ntcp_status(finished())
        owners["lcores"] = native.NTCP_OWNER_LCORES
        self.assertEqual(native.status_problems(owners, TOKEN, native.NTCP_OWNER_LCORES), [])
        old = ntcp_status(finished())
        del old["lcores"]
        self.assertEqual(native.status_problems(old, TOKEN),
                         ["ntcp's status names EAL lcores None, the configuration 'main'"])

    def test_probe_runtime(self):
        # a check's own Caladan runtime of two kthreads, beside the case's configuration
        probe = native.probe_runtime("caladan", 2, self.tmp / "probe", self.paths)
        self.assertEqual(probe.daemon.argv[1:], ["ias", "noht", "0-3", "nicpci", "0000:00:03.0"])
        self.assertEqual(probe.daemon.cpus, stacks.daemon_cpus("caladan", 2))
        self.assertEqual(probe.args, ["--config", str(self.tmp / "probe/runtime.config")])
        self.assertIn("runtime_kthreads 2\n", Path(probe.args[1]).read_text())
        for stack in ("linux", "vpp"):
            with self.subTest(stack=stack), self.assertRaisesRegex(stacks.StackError, "no probe runtime"):
                native.probe_runtime(stack, 1, self.tmp / stack, self.paths)

    def test_missing_runtime_paths(self):
        self.paths = {}
        with self.assertRaises(stacks.StackError):
            self.configure("tas")


# Each owner's buffer memory in 1 MiB batches: a limit of four times the 36 GiB that 1024 connections hold with
# BUFFERS full, about what ntcp's formula gives (stacks/ntcp/src/lib.rs build()), with ntcp's thresholds at 1/2 and
# 2/3 of it; and an owner's floor of 1024 connections at ntcp a0b81eed.
BUFFER_MEMORY = dict(low=72 << 30, pressure=96 << 30, max=144 << 30, batch_bytes=1 << 20)
BUFFER_FLOOR = 1_748_480
# An owner's buffer sizes as the shim records them at ntcp 0947bc8: NetworkConfig::new's, send tuned up to
# 4 MiB, receive up to 32 MiB (window scale 10).
BUFFERS = dict(send=dict(min=4096, initial=65536, max=4 << 20, tuned=True),
               receive=dict(min=4096, initial=65536, max=32 << 20, tuned=True), window_scale=10)


# ntcp's Datacenter timer wheel in nanoseconds, as a shim at ntcp f8fabc1 names it (since ntcp 9ec0cd9 Internet's
# geometry).
TIMER_WHEEL = dict(preset="datacenter", tick_ns=1024, slots=64, levels=13, coverage_ns=63 << 46)


def ntcp_status(*members, address="198.18.0.1", port=None):
    """An ntcp-mux-status-v5 object (stacks/ntcp/src/status.rs) with <members>, whose port's device counters
    the status writer read as <port> with a snapshot (port.since_start.snapshot; None: no shortage with the
    snapshot answering TOKEN)."""
    port = dict(token=TOKEN, rx_nombuf=0, rx_missed=0) if port is None else port
    return {"schema": native.NTCP_STATUS_SCHEMA, "address": address, "owners": len(members),
            "port": {"since_start": {"snapshot": port, "finish": None}},
            "threads": len(members), "steering": {"mode": "rss"}, "tso": {"requested": True, "active": False},
            "checksum_offload": {"requested": True, "rx": True, "tx": True}, "mbufs_per_queue": 16383,
            "timer_wheel": dict(TIMER_WHEEL), "lcores": native.NTCP_LCORES, "autocorking": True,
            "memory_bytes": None,
            "memory_source": "ntcp", "buffer_memory": BUFFER_MEMORY,
            "members": [dict(dict(owner=i, address=address, state="running", max_buffer_bytes=BUFFER_MEMORY["max"],
                                  buffer_floor=BUFFER_FLOOR, buffers=BUFFERS,
                                  tcp_segmentation=None, rx_frame_budget=11775, listening=[], backlogs={},
                                  counters=None, refusals=None,
                                  shim=None, snapshot=None), **m)
                        for i, m in enumerate(members)]}


# The Microsoft RSS verification suite for IPv4 as ntcp's toeplitz.rs quotes it (test
# matches_the_rss_verification_suite, crates/adapters/ntcp-native/src/toeplitz.rs at the pinned
# 73895792, from DPDK's app/test/test_thash.c): the key, then per row the destination and source
# address, the destination and source port, and the hashes without and with ports.
VERIFICATION_KEY = bytes([
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f,
    0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30,
    0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa])
VERIFICATION_SUITE = (
    ("161.142.100.80", "66.9.149.187", 1766, 2794, 0x323e8fc2, 0x51ccc178),
    ("65.69.140.83", "199.92.111.2", 4739, 14230, 0xd718262a, 0xc626b0ea),
    ("12.22.207.184", "24.19.198.95", 38024, 12898, 0xd2d0a5de, 0x5c2b394a),
    ("209.142.163.6", "38.27.205.30", 2217, 48228, 0x82989176, 0xafc7327f),
    ("202.188.127.2", "153.39.163.191", 1303, 44251, 0x5d1809c5, 0x10e828a2),
)


class FlowOwnerTest(unittest.TestCase):
    def test_toeplitz_matches_the_rss_verification_suite(self):
        for destination, source, destination_port, source_port, l3, l4 in VERIFICATION_SUITE:
            with self.subTest(source=source):
                addresses = native.ipv4_ports(source, destination, 0, 0)[:8]
                self.assertEqual(native.toeplitz(VERIFICATION_KEY, addresses), l3)
                self.assertEqual(native.toeplitz(VERIFICATION_KEY, native.ipv4_ports(
                    source, destination, source_port, destination_port)), l4)
        with self.assertRaisesRegex(stacks.StackError, "does not cover"):
            native.toeplitz(VERIFICATION_KEY[:15], bytes(12))

    def test_a_flow_belongs_to_the_owner_its_received_packets_hash_to(self):
        # a packet the server receives comes from the remote (source) to the local address (destination)
        table = [3, 1, 4, 1, 5, 9, 2, 6]
        owner = native.flow_owner(dict(steering=dict(mode="rss", table=table, key=list(VERIFICATION_KEY))))
        for destination, source, destination_port, source_port, _, l4 in VERIFICATION_SUITE:
            with self.subTest(source=source):
                self.assertEqual(owner(source, source_port, destination, destination_port), table[l4 & 7])
        # one owner's single queue owns every flow
        self.assertEqual(native.flow_owner(dict(steering=dict(mode="single-queue")))("1.2.3.4", 1, "5.6.7.8", 2), 0)

    def test_a_v2_status_under_rss_names_each_flows_owner(self):
        # the status file as the shim writes it since it records the key (stacks/ntcp/src/dpdk.rs mirror())
        table = [0, 1, 2, 3, 3, 2, 1, 0]
        status = ntcp_status({}, {}, {}, {})
        status["steering"] = dict(mode="rss", algorithm="Default", key_octets=len(VERIFICATION_KEY),
                                  key=list(VERIFICATION_KEY), table=table)
        owner = native.flow_owner(json.loads(json.dumps(status)))
        self.assertEqual([owner(source, source_port, destination, destination_port)
                          for destination, source, destination_port, source_port, _, _ in VERIFICATION_SUITE],
                         [table[l4 & 7] for *_, l4 in VERIFICATION_SUITE])
        # a key of other than key_octets octets is refused
        status["steering"]["key_octets"] = 52
        with self.assertRaisesRegex(stacks.StackError, "has 40 octets, not its key_octets 52"):
            native.flow_owner(status)

    def test_a_status_that_does_not_tell_has_no_flow_owner(self):
        # a status under rss with the key's length but not the key (a shim before it recorded the key)
        rss = dict(mode="rss", algorithm="Default", key_octets=40, table=[0, 1, 2, 3])
        for steering, why in ((rss, "records no RSS key"), (dict(rss, key=list(range(40)), table=[0, 1, 2]),
                                                            "power-of-two"),
                              (dict(mode="tagged"), "unknown ntcp steering")):
            with self.subTest(why=why), self.assertRaisesRegex(stacks.StackError, why):
                native.flow_owner(dict(steering=steering))


TOKEN = "case-before-stop"

# Four of the 19 timeouts had no category.
LOSS_COUNTS = dict(retransmitted_segments=31, timeout_retransmitted_segments=21, timeouts=19,
                   reno_failures=1, sack_failures=2, reno_recovery_failures=3, sack_recovery_failures=4,
                   loss_failures=5, loss_probes=9, loss_probe_recoveries=6, sack_recoveries=7,
                   reno_recoveries=8, dsack_received=10)


def shim(events=None, received=None, **counts):
    """An owner's shim counts: <counts>, the epoll_waits of each bucket of <events> over none and the full
    drives of each bucket of <received> over none but polls_empty's, the empty ones."""
    events = dict({bucket: 0 for bucket in native.NTCP_EVENT_BUCKETS}, **(events or {}))
    received = dict({bucket: 0 for bucket in native.NTCP_RECEIVE_BUCKETS}, **{"0": counts.get("polls_empty", 0)},
                    **(received or {}))
    quiet = dict(dict.fromkeys(native.NTCP_SHIM_COUNTS, 0), epoll_waits=sum(events.values()))
    return dict(quiet, events_per_wait=events, received_per_drive=received, **QUIET_HISTOGRAMS, **counts)


# The shim's other histograms, all zero (stacks/ntcp/src/owner.rs TRANSMIT_BUCKETS and the write buckets).
QUIET_HISTOGRAMS = {name: dict.fromkeys(buckets, 0) for name, buckets in native.NTCP_SHIM_HISTOGRAMS.items()
                    if name not in ("events_per_wait", "received_per_drive")}


def drops(**counts):
    """An owner's discards by reason: <counts> over none."""
    return dict(dict.fromkeys(native.NTCP_DROP_REASONS, 0), **counts)


def finished(refusals=None, final=None, token=TOKEN, shim_counts=None, **counters):
    """A finished owner whose snapshot answering <token> holds <counters>,
    <refusals> and <shim_counts> over quiet defaults; its counters at stop are those, or <final>. Its drops
    are, unless given, its discarded all for NO_SOCKET."""
    counters = dict(dict(handed_off=3, handoffs_received=2, handoffs_dropped=0, redirected=0, redirects_dropped=0,
                         listen_overflows=0, listen_drops=0, time_wait_connections=7, time_wait_overflows=0,
                         segmented=0, segmentation_refused=0, discarded=1, memory_throttled_writes=0,
                         buffer_bytes=1 << 20, memory_pressure=False, memory_pressures=0, memory_pressure_us=0,
                         memory_refused_opens=0, memory_refused_growths=0, ledger_split_refusals=0,
                         drop_events_lost=0, tx_nombuf=0,
                         **{name: 0 for name in (*native.LOSS_COUNTERS, *native.CHECKSUM_COUNTERS,
                                                 *native.AUTOCORK_COUNTERS, *native.RECEIVE_MEMORY_COUNTERS,
                                                 *native.RX_FRAME_COUNTERS, *native.ICMP_COUNTERS)}),
                    **counters)
    counters.setdefault("drops", drops(NO_SOCKET=counters["discarded"]))
    refusals = dict(dict(emfile=0, enomem=0, eaddrnotavail=0), **(refusals or {}))
    counts = shim_counts or shim()
    return dict(state="finished", refusals=refusals, counters=dict(counters, **(final or {})), shim=counts,
                snapshot=dict(token=token, counters=counters, refusals=refusals, shim=counts))


def residence(samples=0, lower=None, upper=None, deferral=None, supported=True, fit=True, pickup=None, in_owner=None,
              ahead=None, drives=None, longest=None, tick_ns=1_000_000_000, **counts):
    """An owner's residence record (stacks/ntcp/src/residence.rs): <counts> over none, <samples> of
    them from flush drives, each a response, histograms {lower bound: count} (each by default all samples in the
    1024 ns bucket; the split ones in the 512 ns one), ahead rows {lower bound: {count: samples}} (by default all
    samples none ahead, in the 1024 ns row), drive histograms {kind: {lower bound: count}} (by default 4 idle drives
    in the 512 ns bucket and one rx drive per sample in the 1024 ns one), the longest of each kind (by default one
    of each counted kind at its bucket's lower bound, at tick 5) and <tick_ns>."""
    without = counts.pop("counts_without", None)
    counts = dict(dict.fromkeys(native.NTCP_RESIDENCE_COUNTS, 0), samples=samples, samples_flush=samples,
                  responses=samples, calibrations=12) | counts
    split = counts["samples"] - counts["unsplit"]
    histogram = lambda given, default: {str(k): v for k, v in (given if given is not None else
                                                                ({default: samples} if samples else {})).items()}
    splitted = lambda given: {str(k): v for k, v in (given if given is not None else
                                                      ({512: split} if split else {})).items()}
    known = split - counts["ahead_unknown"]
    ahead = ahead if ahead is not None else ({1024: {0: known}} if known else {})
    drives = drives if drives is not None else dict(idle={512: 4}, rx={1024: samples} if samples else {}, flush={})
    longest = longest if longest is not None else {kind: dict(ns=min(h), tick_ns=5) if h else None
                                                    for kind, h in drives.items()}
    return dict(rx_timestamps=dict(supported=supported, queue_enabled=True), counts=counts,
                fit=dict(rate_ns_per_tick=0.8, residual_rms_ns=12.5, max_residual_ns=30.0, rate_stderr=1e-9,
                         inliers=16, outliers=0, samples=16) if fit else None,
                bucket_scheme="ns: ...", tick_ns=tick_ns,
                histograms=dict(lower_ns=histogram(lower, 1024), upper_ns=histogram(upper, 1024),
                                deferral_ns=histogram(deferral, 1024), pickup_ns=splitted(pickup),
                                in_owner_ns=splitted(in_owner)),
                ahead=dict(columns="requests: ...",
                           by_lower_ns={str(row): {str(c): n for c, n in columns.items()}
                                        for row, columns in ahead.items()}),
                drives=dict({f"{kind}_ns": {str(k): v for k, v in h.items()} for kind, h in drives.items()},
                            longest=longest)) | ({} if without is None else dict(
        counts={k: v for k, v in counts.items() if k != without}))


# Owner 0's final shim "tx" in a status file of ntcp's r650-campaign2 pilot9k run 7eb31596.
TX_7EB31596 = {
    "accepted_per_burst": [0, 2485051, 633191, 198491, 80155, 37584, 18386, 8688, 7267, 0, 0, 1] + [0] * 21,
    "burst_calls": 3468814, "completion_cleanup_calls": 0, "completion_descriptor_status_calls": 28301,
    "empty_flushes": 12499773, "external": 6, "flush_attempts": 15968587, "packets_accepted": 5084725,
    "packets_offered": 5084725, "partial_bursts": 0, "zero_bursts": 0, "zero_copy": True}
# TX_7EB31596 as the shim reports it since it names its copy refusals (stacks/ntcp/src/status.rs tx_copied(), after
# that run): here a queue that copied 2 heap payloads of 300 bytes.
TX_COPIED = dict(TX_7EB31596, copied=dict(head_room=dict(packets=0, bytes=0), segment_limit=dict(packets=0, bytes=0),
                                          not_dma_backed=dict(packets=2, bytes=600)))

RESIDENCE_SETTINGS = dict(tx_timestamp_phases=8, rx_timestamp_ranges=8, calibration_period_ns=100_000_000,
                          calibration_window=16, calibration_reads=3, emissions=1024)


def residing(*records):
    """A residence status whose owner i finished with <records>[i] in its snapshot and final shim counts."""
    status = ntcp_status(*[finished(shim_counts=dict(shim(), residence=record)) for record in records])
    status["residence"] = dict(RESIDENCE_SETTINGS)
    return status


class StatusFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.path = self.tmp / native.NTCP_STATUS
        self.native = dict(status=str(self.path))

    def test_reading(self):
        # no status file named, or none written yet (or ever, by a server without the shim)
        self.assertIsNone(native.server_status(dict(status=None)))
        self.assertIsNone(native.server_status(self.native))
        self.path.write_text(json.dumps(ntcp_status({})))
        self.assertEqual(native.server_status(self.native)["owners"], 1)
        for text, why in (("{", "not JSON"), (json.dumps({"schema": "other"}), "not an ntcp-mux-status-v5"),
                          (json.dumps({"schema": "ntcp-mux-status-v4"}), "not an ntcp-mux-status-v5")):
            self.path.write_text(text)
            with self.assertRaisesRegex(stacks.StackError, why):
                native.server_status(self.native)

    def test_ready_once_every_owner_listens_on_every_port(self):
        waiting = ntcp_status(dict(listening=[9308, 9306]), dict(state="waiting"))
        self.assertEqual(native.unserved(waiting, [9306, 9308]), ["owner 1 is waiting"])
        partial = ntcp_status(dict(listening=[9306, 9308]), dict(listening=[9306]))
        self.assertEqual(native.unserved(partial, [9306, 9308]), ["owner 1 does not listen on 9308"])
        self.assertEqual(native.unserved(ntcp_status(*[dict(listening=[9306, 9308, 22])] * 4), [9306, 9308]), [])
        # loopback-pair's peer, on another address, is no owner of the server's
        peer = ntcp_status(dict(listening=[80]), {})
        peer["members"][1]["address"] = "198.18.0.2"
        self.assertEqual(native.unserved(peer, [80]), [])

    def test_backlogs_of_each_owner_as_ntcp_took_them(self):
        status = ntcp_status(dict(listening=[9306, 9308], backlogs={"9306": 0, "9308": 4096}),
                             dict(state="waiting"))
        self.assertEqual(native.backlogs(status), {"0": {"9306": 0, "9308": 4096}, "1": {}})
        # loopback-pair's peer, on another address, is no owner of the server's
        status["members"][1]["address"] = "198.18.0.2"
        self.assertEqual(native.backlogs(status), {"0": {"9306": 0, "9308": 4096}})
        old = ntcp_status(dict(listening=[80]))
        del old["members"][0]["backlogs"]
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: the status names no listen backlogs"):
            native.backlogs(old)
        for backlogs in ({"80": 4}, {"80": 4, "81": 4, "82": 1}, {"80": -1, "81": 2}, {"80": True, "81": 2}):
            with self.subTest(backlogs=backlogs), self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: backlogs"):
                native.backlogs(ntcp_status(dict(listening=[80, 81], backlogs=backlogs)))

    def test_counters_that_invalidate_a_case(self):
        self.assertEqual(native.status_problems(ntcp_status(finished(), finished()), TOKEN), [])
        # time_wait_connections and the other counters are only recorded, listen_overflows too (alone: ntcp counts
        # each in listen_drops as well)
        quiet = ntcp_status(finished(time_wait_connections=900, discarded=50, listen_overflows=3))
        self.assertEqual(native.status_problems(quiet, TOKEN), [])
        bad = ntcp_status(finished(handoffs_dropped=2), finished(listen_drops=5, listen_overflows=5),
                          finished(refusals=dict(emfile=1, enomem=3, eaddrnotavail=2)), dict(state="running"),
                          finished(redirected=9, redirects_dropped=3), finished(memory_throttled_writes=6),
                          finished(memory_refused_opens=2))
        self.assertEqual(native.status_problems(bad, TOKEN), [
            "ntcp owner 0: handoffs_dropped = 2", "ntcp owner 1: listen_drops = 5",
            "ntcp owner 2: 2 calls refused with EADDRNOTAVAIL", "ntcp owner 2: 1 calls refused with EMFILE",
            "ntcp owner 2: 3 calls refused with ENOMEM",
            "ntcp owner 3 did not finish (running): no counters",
            "ntcp owner 3 did not answer the counter snapshot", "ntcp owner 4: redirects_dropped = 3",
            "ntcp owner 5: memory_throttled_writes = 6", "ntcp owner 6: memory_refused_opens = 2"])
        # SYNs redirected to a listening owner, retransmissions and checksum errors are only recorded
        self.assertCountEqual(native.LOSS_COUNTERS, LOSS_COUNTS)
        lossy = ntcp_status(finished(redirected=12, **LOSS_COUNTS, **dict.fromkeys(native.CHECKSUM_COUNTERS, 5)))
        self.assertEqual((native.status_problems(lossy, TOKEN), native.status_deviations(lossy, TOKEN)), ([], []))
        # a snapshot of a shim before ntcp cdcd692, without the checksum counters, is refused
        old = ntcp_status(finished())
        del old["members"][0]["snapshot"]["counters"]["ip_header_errors"]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the counter snapshot has no \['ip_header_errors'\]"):
            native.status_problems(old, TOKEN)
        # a snapshot of a shim before ntcp 785e80f, without them, is refused
        old = ntcp_status(finished())
        del old["members"][0]["snapshot"]["counters"]["redirects_dropped"]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the counter snapshot has no \['redirects_dropped'\]"):
            native.status_problems(old, TOKEN)
        # autocorking is only recorded; a snapshot of a shim before ntcp aa41627, without its counts, is refused
        corked = ntcp_status(finished(autocorked=9, out_segments=90))
        self.assertEqual((native.status_problems(corked, TOKEN), native.status_deviations(corked, TOKEN)), ([], []))
        old = ntcp_status(finished())
        for name in native.AUTOCORK_COUNTERS:
            del old["members"][0]["snapshot"]["counters"][name]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the counter snapshot has no "
                                                       r"\['autocorked', 'out_segments'\]"):
            native.status_problems(old, TOKEN)
        # receive memory counts are only recorded; a snapshot of a shim before ntcp 239fc292, without them, is refused
        pruned = ntcp_status(finished(prune_called=3, rcv_pruned=1, ofo_pruned=1, rcv_collapsed=5, rcv_queue_drops=2,
                                      ofo_drops=4))
        self.assertEqual((native.status_problems(pruned, TOKEN), native.status_deviations(pruned, TOKEN)), ([], []))
        old = ntcp_status(finished())
        for name in native.RECEIVE_MEMORY_COUNTERS:
            del old["members"][0]["snapshot"]["counters"][name]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the counter snapshot has no "
                                                       r"\['prune_called', 'rcv_pruned', 'ofo_pruned', 'rcv_collapsed', "
                                                       r"'rcv_queue_drops', 'ofo_drops'\]"):
            native.status_problems(old, TOKEN)
        # received-frame counts too; copies are only recorded; a snapshot of a shim before ntcp 26a5e79a is refused
        copied = ntcp_status(finished(rx_frames_held=900, rx_frames_copied=12))
        self.assertEqual((native.status_problems(copied, TOKEN), native.status_deviations(copied, TOKEN)), ([], []))
        old = ntcp_status(finished())
        for name in native.RX_FRAME_COUNTERS:
            del old["members"][0]["snapshot"]["counters"][name]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the counter snapshot has no "
                                                       r"\['rx_frames_held', 'rx_frames_copied'\]"):
            native.status_problems(old, TOKEN)
        # nor one of a shim before ntcp c703dfa, which counts no memory
        old = ntcp_status(finished())
        for name in ("memory_throttled_writes", "memory_pressures"):
            del old["members"][0]["snapshot"]["counters"][name]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the counter snapshot has no "
                                                       r"\['memory_throttled_writes', 'memory_pressures'\]"):
            native.status_problems(old, TOKEN)
        # a shim that sized its buffer memory from a test's cap, which the configuration cannot name
        sized = dict(ntcp_status(finished()), memory_bytes=1 << 30, memory_source="test")
        self.assertEqual(native.status_problems(sized, TOKEN),
                         [f"ntcp's status names memory_bytes {1 << 30}, the configuration none (ntcp works its "
                          "buffer memory out)"])

    def test_tcp_buffers_of_the_owners(self):
        status = ntcp_status({}, dict(state="waiting", max_buffer_bytes=None, buffers=None))
        self.assertEqual(native.tcp_buffers(status), {"0": BUFFERS, "1": None})
        # loopback-pair's peer, on another address, is no owner of the server's
        status["members"][1]["address"] = "198.18.0.2"
        self.assertEqual(native.tcp_buffers(status), {"0": BUFFERS})
        old = ntcp_status({})
        del old["members"][0]["buffers"]
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: the status names no buffers"):
            native.tcp_buffers(old)
        fixed = dict(send=dict(min=4096, initial=65536, max=65536, tuned=False),
                     receive=dict(min=4096, initial=65536, max=65536, tuned=False), window_scale=1)
        self.assertEqual(native.tcp_buffers(ntcp_status(dict(buffers=fixed)))["0"], fixed)
        for buffers, why in (
                (None, fr"buffers None with max_buffer_bytes {144 << 30}"),
                (dict(BUFFERS, window_scale=1), r"window_scale 1 is not the receive max 33554432's, 10"),
                (dict(BUFFERS, receive=dict(BUFFERS["receive"], tuned=False)), r"receive buffers .* are not"),
                (dict(BUFFERS, send=dict(BUFFERS["send"], min=65537)), r"send buffers .* are not min <= initial"),
                (dict(BUFFERS, send=dict(BUFFERS["send"], max=True)), r"send buffers .* are not"),
                (dict(send=BUFFERS["send"], receive=BUFFERS["receive"]),
                 r"buffers .* are not send, receive and window_scale")):
            with self.subTest(buffers=buffers), self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: " + why):
                native.tcp_buffers(ntcp_status(dict(buffers=buffers)))
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: buffers .* with max_buffer_bytes None"):
            native.tcp_buffers(ntcp_status(dict(state="waiting", max_buffer_bytes=None)))

    def test_window_scale_follows_ntcps(self):
        # stacks/ntcp/src/status.rs window_scale's table
        for maximum, shift in ((1, 0), (65535, 0), (65536, 1), (131070, 1), (131071, 2), ((32 << 20) - 1, 10),
                               (32 << 20, 10), (65535 << 14, 14), (1 << 40, 14)):
            with self.subTest(maximum=maximum):
                self.assertEqual(native.window_scale(maximum), shift)

    def test_kernel_buffers_of_the_guest(self):
        kernel_buffer_files(self.tmp)
        self.assertEqual(native.kernel_buffers(self.tmp), GUEST_KERNEL_BUFFERS)
        for name, text, why in (("tcp_rmem", "4096 131072\n", r"tcp_rmem is not three sizes: \['4096', '131072'\]"),
                                ("tcp_wmem", "4096 -1 4194304\n", "tcp_wmem is not three sizes"),
                                ("rmem_max", "212992 1\n", "rmem_max is not a size"),
                                ("wmem_max", "\n", "wmem_max is not a size")):
            with self.subTest(name=name):
                root = self.tmp / name
                kernel_buffer_files(root)
                (root / native.KERNEL_BUFFERS[name]).write_text(text)
                with self.assertRaisesRegex(stacks.StackError, why):
                    native.kernel_buffers(root)
        root = self.tmp / "missing"
        kernel_buffer_files(root)
        (root / native.KERNEL_BUFFERS["wmem_max"]).unlink()
        with self.assertRaisesRegex(stacks.StackError, "the guest kernel names no wmem_max"):
            native.kernel_buffers(root)

    def test_buffer_differences_from_the_guest_kernel(self):
        owners = {"0": BUFFERS, "1": BUFFERS, "2": None}
        # Linux 6.12's tcp_rmem max is 6 MiB and its default 128 KiB of memory, ntcp's 32 MiB and 64 KiB of
        # window; its tcp_wmem default 16 KiB of memory, ntcp's 64 KiB of payload (both maxima 4 MiB)
        self.assertEqual(native.buffer_differences(owners, GUEST_KERNEL_BUFFERS), [
            dict(direction="send", ntcp=[4096, 65536, 4 << 20], kernel=[4096, 16384, 4194304], owners=["0", "1"]),
            dict(direction="receive", ntcp=[4096, 65536, 32 << 20], kernel=[4096, 131072, 6291456],
                 owners=["0", "1"])])
        same = dict(GUEST_KERNEL_BUFFERS, tcp_rmem=[4096, 65536, 32 << 20], tcp_wmem=[4096, 65536, 4 << 20])
        self.assertEqual(native.buffer_differences(owners, same), [])
        other = dict(BUFFERS, receive=dict(min=4096, initial=65536, max=65536, tuned=False), window_scale=1)
        self.assertEqual(native.buffer_differences({"0": BUFFERS, "1": other}, same), [
            dict(direction="receive", ntcp=[4096, 65536, 65536], kernel=[4096, 65536, 32 << 20], owners=["1"])])

    def test_buffer_memory_of_the_owners(self):
        waiting = dict(state="waiting", max_buffer_bytes=None, buffer_floor=None, buffers=None)
        status = ntcp_status({}, waiting)
        connections = native.NTCP_MAX_CONNECTIONS
        self.assertEqual(native.buffer_memory(status, connections), dict(
            memory_bytes=None, memory_source="ntcp", **BUFFER_MEMORY, floors={"0": BUFFER_FLOOR, "1": None}))
        # loopback-pair's peer, on another address, is no owner of the server's
        status["members"][1]["address"] = "198.18.0.2"
        self.assertEqual(list(native.buffer_memory(status, connections)["floors"]), ["0"])
        # ntcp's formula asks an owner's backend: no thresholds before one started, and none missing after
        unstarted = dict(ntcp_status(waiting, waiting), buffer_memory=None)
        self.assertEqual(native.buffer_memory(unstarted, connections), dict(
            memory_bytes=None, memory_source="ntcp", **dict.fromkeys(BUFFER_MEMORY), floors={"0": None, "1": None}))
        with self.assertRaisesRegex(stacks.StackError, "buffer_memory None is not low < pressure <= max"):
            native.buffer_memory(dict(ntcp_status({}), buffer_memory=None), connections)
        # the configured connections, all with full buffers, stay below the end of memory pressure: 36 MiB each, so
        # 72 GiB hold 2047 of them; ntcp's old default of 256 MiB held 3
        self.assertEqual(native.buffer_memory(ntcp_status({}), 2047)["low"], 72 << 30)
        old = dict(low=134_217_728, pressure=178_956_970, max=268_435_456, batch_bytes=1 << 20)
        old = dict(ntcp_status(dict(max_buffer_bytes=old["max"])), buffer_memory=old)
        self.assertEqual(native.buffer_memory(old, 3)["max"], 268_435_456)
        for limited, many in ((ntcp_status({}), 2048), (old, 4), (old, connections)):
            with self.subTest(many=many), self.assertRaisesRegex(
                    stacks.StackError, f"ntcp owner 0: its {many} connections hold {many * (36 << 20)} bytes with full"):
                native.buffer_memory(limited, many)
        old = ntcp_status({})
        del old["buffer_memory"]
        with self.assertRaisesRegex(stacks.StackError, "the ntcp status names no memory_bytes and buffer_memory"):
            native.buffer_memory(old, connections)
        # "config" is retired: no configuration sizes the buffer memory
        for memory, source in ((0, "test"), (True, "test"), (None, "test"), (1 << 30, "ntcp"), (None, "guess"),
                               (1 << 30, "config")):
            with self.subTest(memory=memory, source=source), \
                    self.assertRaisesRegex(stacks.StackError, "memory_bytes .* is neither a test's cap"):
                native.buffer_memory(dict(ntcp_status({}), memory_bytes=memory, memory_source=source), connections)
        for change in (dict(low=BUFFER_MEMORY["pressure"]), dict(pressure=BUFFER_MEMORY["max"] + 1),
                       dict(batch_bytes=0), dict(max=True), dict(batch_bytes=None)):
            with self.subTest(change=change), \
                    self.assertRaisesRegex(stacks.StackError, "buffer_memory .* is not low < pressure <= max"):
                native.buffer_memory(dict(ntcp_status({}), buffer_memory=dict(BUFFER_MEMORY, **change)), connections)
        old = ntcp_status({})
        del old["members"][0]["buffer_floor"]
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: the status names no buffer_floor"):
            native.buffer_memory(old, connections)
        # ntcp's limit: each owner's floor fits its own cap, the max; the group sums them
        fits = BUFFER_MEMORY["max"]
        both = ntcp_status(dict(buffer_floor=fits), dict(buffer_floor=fits))
        self.assertEqual(native.buffer_memory(both, connections)["floors"], {"0": fits, "1": fits})
        for member in (dict(buffer_floor=fits + 1), dict(max_buffer_bytes=BUFFER_MEMORY["max"] // 2),
                       dict(buffer_floor=-1), dict(buffer_floor=None)):
            with self.subTest(member=member), \
                    self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: buffer_floor .* do not hold together"):
                native.buffer_memory(ntcp_status(dict(dict(buffer_floor=fits), **member), dict(buffer_floor=fits)),
                                     connections)
        # sized from a test's cap: the owners share one cap, which holds every owner's floor
        sized = lambda *members: dict(ntcp_status(*members), memory_bytes=1 << 30, memory_source="test")
        half = BUFFER_MEMORY["max"] // 2
        both = sized(dict(buffer_floor=half), dict(buffer_floor=half))
        self.assertEqual(native.buffer_memory(both, connections)["floors"], {"0": half, "1": half})
        # which need not hold what its connections could
        self.assertEqual(native.buffer_memory(both, 2048)["memory_source"], "test")
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: buffer_floor .* do not hold together"):
            native.buffer_memory(sized(dict(buffer_floor=half + 1), dict(buffer_floor=half)), connections)

    def test_a_status_that_names_a_flush_mode_is_a_shim_before_the_retirement(self):
        # since the hybrid flush's retirement the shim names no flush mode; one that does deferred writes
        self.assertEqual(native.status_problems(ntcp_status(finished()), TOKEN), [])
        old = ntcp_status(finished())
        old["flush"] = "deferred"
        self.assertEqual(native.status_problems(old, TOKEN),
                         ["ntcp's status names flush mode 'deferred': a shim from before the hybrid flush's "
                          "retirement"])

    def test_residence_buckets_and_quantiles(self):
        # one bucket per nanosecond below 16, then 8 per power of two (stacks/ntcp/src/residence.rs)
        for lower, bucket in ((0, (0, 1)), (15, (15, 16)), (16, (16, 18)), (30, (30, 32)), (32, (32, 36)),
                              (9216, (9216, 10240)), (15 << 60, (15 << 60, 1 << 64))):
            self.assertEqual(native.residence_bucket(lower), bucket)
        for lower in (17, 33, 10000, -1, "16", 1.0):
            with self.subTest(lower=lower), self.assertRaisesRegex(stacks.StackError, "residence bucket|lower bound"):
                native.residence_bucket(lower)
        # each the upper bound of the bucket holding it
        self.assertEqual(native.residence_quantiles({}), dict(p50_ns=None, p99_ns=None))
        self.assertEqual(native.residence_quantiles({1024: 1}), dict(p50_ns=1152, p99_ns=1152))
        self.assertEqual(native.residence_quantiles({1024: 50, 2048: 49, 1 << 20: 1}), dict(p50_ns=1152, p99_ns=2304))
        self.assertEqual(native.residence_quantiles({1024: 50, 2048: 48, 1 << 20: 2}),
                         dict(p50_ns=1152, p99_ns=(1 << 20) + (1 << 17)))
        self.assertEqual(native.residence_quantiles({8: 1, 9: 1}), dict(p50_ns=9, p99_ns=10))

    def test_a_residence_record_is_checked_and_grows(self):
        record = native.residence_record(residence(4, lower={1024: 3, 4096: 1}, samples_service=0), "owner 0")
        self.assertEqual(record["histograms"]["lower_ns"], {1024: 3, 4096: 1})
        self.assertEqual(record["counts"]["samples"], 4)
        for broken, why in (
                (dict(residence(1), extra=1), "residence record keys"),
                (dict(residence(1), counts=dict(samples=1)), "residence counts"),
                (residence(2, lower={1024: 1}), "holds 1 of 2 samples"),
                (residence(1, lower={1000: 1}), "no residence bucket's lower bound"),
                (residence(1, lower={1024: 0, 2048: 1}), "bucket 1024: 0"),
                (residence(2, samples_flush=1), "not samples_flush \\+ samples_service"),
                (dict(residence(1), fit=dict(rate=1)), "residence fit"),
                (dict(residence(1), rx_timestamps=dict(supported="yes", queue_enabled=None)), "rx_timestamps"),
                (None, "no residence record"),
                # the pickup split, ahead, drives and tick each fail loud when missing or inconsistent
                ({k: v for k, v in residence(1).items() if k != "ahead"}, "residence record keys"),
                ({k: v for k, v in residence(1).items() if k != "drives"}, "residence record keys"),
                ({k: v for k, v in residence(1).items() if k != "tick_ns"}, "residence record keys"),
                (dict(residence(1), tick_ns=-1), "residence tick_ns"),
                (residence(1, counts_without="responses"), "residence counts"),
                (dict(residence(1), histograms={k: v for k, v in residence(1)["histograms"].items()
                                                if k != "in_owner_ns"}), "residence histograms"),
                (residence(2, unsplit=1, pickup={512: 2}), "pickup_ns holds 2 of 1 samples"),
                (residence(2, ahead_unknown=1, ahead={1024: {0: 2}}), "ahead holds 2 of 1 samples"),
                (residence(1, ahead={1024: {8192: 1}}), "column 8192 is past 4096"),
                (residence(1, ahead={1000: {0: 1}}), "no residence bucket's lower bound"),
                (residence(2, responses=1), "samples 2 exceed the responses 1"),
                (residence(2, unsplit=3), "exceed the samples 2"),
                (residence(1, longest=dict(idle=dict(ns=4096, tick_ns=1), rx=None, flush=None)),
                 "longest idle drive of 4096 ns is in no bucket"),
                (residence(1, longest=dict(idle=None, rx=None)), "residence longest drives"),
                (dict(residence(1), drives=dict(residence(1)["drives"], busy_ns={})), "residence drives")):
            with self.subTest(why=why), self.assertRaisesRegex(stacks.StackError, why):
                native.residence_record(broken, "owner 0")
        # the growth over a window: counts and buckets grown, their quantiles, the fit at both ends
        before = native.residence_record(residence(2, lower={1024: 2}, deferral={0: 2}, fit=False,
                                                   uncalibrated_reads=3), "o")
        after = native.residence_record(residence(5, lower={1024: 3, 65536: 2}, upper={1024: 2, 2048: 3},
                                                  deferral={0: 5}, uncalibrated_reads=3, tx_blocked=1), "o")
        grown = native.residence_growth(before, after, "ntcp owner 0")
        self.assertEqual((grown["counts"]["samples"], grown["counts"]["tx_blocked"], grown["counts"]["calibrations"]),
                         (3, 1, 0))
        self.assertEqual(grown["counts"]["uncalibrated_reads"], 0)
        self.assertEqual(grown["histograms"]["lower_ns"], {1024: 1, 65536: 2})
        self.assertEqual(grown["histograms"]["upper_ns"], {2048: 3})
        self.assertEqual(grown["quantiles"]["lower_ns"], dict(p50_ns=73728, p99_ns=73728))
        self.assertEqual(grown["quantiles"]["deferral_ns"], dict(p50_ns=1, p99_ns=1))
        self.assertEqual(grown["fit"], dict(begin=None, end=after["fit"]))
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: residence counts \\['responses', 'samples', "
                                    "'samples_flush', 'tx_blocked'\\] went back"):
            native.residence_growth(after, before, "ntcp owner 0")
        shrunk = native.residence_record(residence(5, lower={1024: 5}, upper={1024: 2, 2048: 3}, deferral={0: 5},
                                                   uncalibrated_reads=3, tx_blocked=1), "o")
        with self.assertRaisesRegex(stacks.StackError, "histogram lower_ns went back"):
            native.residence_growth(after, shrunk, "ntcp owner 0")
        # summed over owners
        summed = native.residence_summed([grown, grown])
        self.assertEqual(summed["counts"]["samples"], 6)
        self.assertEqual(summed["histograms"]["lower_ns"], {1024: 2, 65536: 4})
        self.assertEqual(summed["quantiles"]["lower_ns"], dict(p50_ns=73728, p99_ns=73728))

    def test_a_residence_window_grows_its_split_ahead_and_drives(self):
        before = native.residence_record(residence(
            2, lower={1024: 2}, pickup={0: 2}, in_owner={1024: 2}, ahead={1024: {0: 2}},
            drives=dict(idle={512: 10}, rx={1024: 2}, flush={256: 1}), tick_ns=1_000_000_000), "o")
        # 100 samples more: 98 at ~1 us none ahead, 2 at 64 us with 3 and 5 ahead; one unsplit, one ahead_unknown
        after = native.residence_record(residence(
            104, lower={1024: 100, 65536: 4}, unsplit=1, ahead_unknown=1, pickup={0: 99, 61440: 4},
            in_owner={1024: 103}, ahead={1024: {0: 100}, 65536: {3: 1, 5: 1}},
            drives=dict(idle={512: 30, 1 << 20: 1}, rx={1024: 104}, flush={256: 1}),
            longest=dict(idle=dict(ns=(1 << 20) + 5, tick_ns=1_200_000_000), rx=dict(ns=1100, tick_ns=1_100_000_000),
                         flush=None), tick_ns=1_500_000_000), "o")
        grown = native.residence_growth(before, after, "ntcp owner 0")
        self.assertEqual(grown["window_ns"], 500_000_000)
        self.assertEqual((grown["counts"]["samples"], grown["counts"]["unsplit"], grown["counts"]["ahead_unknown"]),
                         (102, 1, 1))
        self.assertEqual(grown["histograms"]["pickup_ns"], {0: 97, 61440: 4})
        self.assertEqual(grown["ahead"]["by_lower_ns"], {1024: {0: 98}, 65536: {3: 1, 5: 1}})
        self.assertEqual(grown["ahead"]["overall"], dict(columns={0: 98, 3: 1, 5: 1}, samples=100, mean=0.08))
        # the window's lower p99 falls in the 65536 bucket: the samples at or above it had 3 and 5 ahead
        self.assertEqual(grown["quantiles"]["lower_ns"]["p99_ns"], 73728)
        self.assertEqual(grown["ahead"]["above_p99"], dict(from_lower_ns=65536, columns={3: 1, 5: 1}, samples=2,
                                                           mean=4.0))
        self.assertEqual(grown["drives"]["idle"], dict(histogram={512: 20, 1 << 20: 1}, count=21,
                                                       quantiles=dict(p50_ns=576, p99_ns=(1 << 20) + (1 << 17))))
        self.assertEqual(grown["drives"]["flush"]["count"], 0)
        self.assertEqual(grown["longest"]["idle"], dict(ns=(1 << 20) + 5, tick_ns=1_200_000_000))
        with self.assertRaisesRegex(stacks.StackError, "ahead row 1024 went back"):
            native.residence_growth(after, native.residence_record(residence(
                104, lower={1024: 100, 65536: 4}, unsplit=1, ahead_unknown=1, pickup={0: 99, 61440: 4},
                in_owner={1024: 103}, ahead={1024: {0: 2}, 65536: {3: 100}}, tick_ns=2_000_000_000), "o"),
                "ntcp owner 0")
        # the same counts at an earlier tick: only the tick went back
        earlier = dict(after, tick_ns=after["tick_ns"] - 500_000_000)
        with self.assertRaisesRegex(stacks.StackError, "tick_ns went back by 500000000"):
            native.residence_growth(after, earlier, "ntcp owner 0")
        summed = native.residence_summed([grown, grown])
        self.assertEqual(summed["ahead"]["above_p99"]["columns"], {3: 2, 5: 2})
        self.assertEqual(summed["drives"]["idle"]["count"], 42)
        self.assertEqual(summed["longest"], dict(idle=dict(ns=(1 << 20) + 5, tick_ns=1_200_000_000),
                                                 rx=dict(ns=1100, tick_ns=1_100_000_000), flush=None))

    def test_the_md1_prediction(self):
        # P(W = 0) = 1 - rho; P(W <= S) = (1 - rho) e^rho (Erlang's first term alone)
        service, rho = 1000.0, 0.5
        self.assertAlmostEqual(native.md1_wait_cdf(0, rho / service, service), 0.5)
        self.assertAlmostEqual(native.md1_wait_cdf(service, rho / service, service), 0.5 * math.exp(0.5), places=12)
        self.assertEqual(native.md1_sojourn_cdf(service - 1, rho / service, service), 0.0)
        # a quantile in the atom at W = 0 is S itself
        self.assertEqual(native.md1_sojourn_quantile([(1.0, 0.005 / service, service)], 99), service)
        # unstable and malformed queues
        self.assertIsNone(native.md1_sojourn_quantile([(1.0, 1 / service, service)], 99))
        with self.assertRaisesRegex(stacks.StackError, "mixture weights"):
            native.md1_sojourn_quantile([(0.5, rho / service, service)], 99)
        # against a seeded simulation of FCFS (Lindley's recursion) at n0cd's per-owner rates, S = 6.44 us
        rng = random.Random(1)
        for rate in (43.1e3, 76.8e3, 87.2e3):
            lam, service = rate / 1e9, 6440.0
            wait, sojourns = 0.0, []
            for _ in range(400_000):
                wait = max(0.0, wait + service - rng.expovariate(lam))
                sojourns.append(wait + service)
            sojourns.sort()
            simulated = sojourns[int(0.99 * len(sojourns))]
            model = native.md1_sojourn_quantile([(1.0, lam, service)], 99)
            with self.subTest(rate=rate):
                self.assertLess(abs(model - simulated) / simulated, 0.03, (model, simulated))
        # n0cd's numbers (mg1.out, simulated per owner): 17.9, 27.7, 32.1 us
        self.assertEqual([round(native.md1_sojourn_quantile([(1.0, r / 1e9, 6440.0)], 99) / 1000, 1)
                          for r in (43.1e3, 76.8e3, 87.2e3)], [17.9, 27.6, 32.3])
        # several owners' requests together lie between the owners'
        alone = [native.md1_sojourn_quantile([(1.0, r / 1e9, 6440.0)], 99) for r in (43.1e3, 87.2e3)]
        both = native.md1_sojourn_quantile([(0.5, 43.1e3 / 1e9, 6440.0), (0.5, 87.2e3 / 1e9, 6440.0)], 99)
        self.assertTrue(alone[0] < both < alone[1], (alone, both))

    def test_an_owners_queueing(self):
        quantiles = dict(lower_ns=dict(p50_ns=8192, p99_ns=30720), upper_ns=dict(p50_ns=9216, p99_ns=32768))
        # 2.3M responses in 30 s, 14.8 s of work: S 6.43 us, 76.7k/s, rho 0.49
        row = native.queueing(2_300_000, 14_800_000_000, 30_000_000_000, quantiles)
        self.assertAlmostEqual(row["service_ns"], 6434.78, places=2)
        self.assertAlmostEqual(row["rate_per_second"], 76666.67, places=2)
        self.assertAlmostEqual(row["rho"], 14.8 / 30)
        self.assertEqual(row["model_p99_ns"], native.md1_sojourn_quantile([(1.0, 2.3e6 / 30e9, 14.8e9 / 2.3e6)], 99))
        self.assertEqual((row["lower_p99_ns"], row["upper_p99_ns"]), (30720, 32768))
        self.assertAlmostEqual(row["lower_over_model"], 30720 / row["model_p99_ns"])
        # nothing to divide by, or an unstable queue: no model
        for requests, work, window in ((0, 1, 1), (10, 1, 0), (10, 2_000, 1_000)):
            with self.subTest(requests=requests, work=work, window=window):
                self.assertIsNone(native.queueing(requests, work, window, quantiles)["model_p99_ns"])
        summed = native.queueing_summed([row, native.queueing(1_300_000, 8_400_000_000, 30_000_000_000, quantiles)],
                                        quantiles)
        self.assertEqual(summed["requests"], 3_600_000)
        self.assertTrue(native.queueing(1_300_000, 8_400_000_000, 30_000_000_000, quantiles)["model_p99_ns"]
                        < summed["model_p99_ns"] < row["model_p99_ns"])
        self.assertIsNone(native.queueing_summed([row, native.queueing(0, 0, 1, quantiles)], quantiles)["model_p99_ns"])

    def test_the_residence_the_shim_recorded(self):
        on = dict(residence=True)
        status = residing(residence(3), residence(0))
        self.assertEqual(native.status_problems(status, TOKEN, **on), [])
        summary = native.residence_of_status(status, TOKEN)
        self.assertEqual(summary["diagnostic"], stacks.NTCP_OWNER_RESIDENCE)
        self.assertEqual((summary["owners"]["0"]["counts"]["samples"], summary["owners"]["1"]["counts"]["samples"]),
                         (3, 0))
        self.assertEqual(summary["summed"]["quantiles"]["lower_ns"], dict(p50_ns=1152, p99_ns=1152))
        self.assertEqual(summary["owners"]["0"]["rx_timestamps"], dict(supported=True, queue_enabled=True))
        self.assertIsNone(native.residence_of_status(status, "another token"))
        # no sample at all fails the case
        self.assertEqual(native.status_problems(residing(residence(0), residence(0)), TOKEN, **on),
                         [f"the {stacks.NTCP_OWNER_RESIDENCE} diagnostic recorded no sample"])
        # an unsupported queue, failed clock reads
        self.assertEqual(native.status_problems(residing(residence(2, supported=False), residence(1, clock_errors=2)),
                                                TOKEN, **on),
                         ["ntcp owner 0: its queue does not support RX timestamps",
                          "ntcp owner 1: 2 device clock reads failed"])
        # the header's settings, and the final shim counts' record
        unsettled = residing(residence(1))
        del unsettled["residence"]
        self.assertEqual(native.status_problems(unsettled, TOKEN, **on),
                         [f"ntcp's status names residence settings None, not {list(native.NTCP_RESIDENCE_SETTINGS)}"])
        bare = residing(residence(1))
        bare["members"][0]["shim"] = shim()
        self.assertEqual(native.status_problems(bare, TOKEN, **on),
                         ["ntcp owner 0: its final shim counts hold no residence record"])
        missing = ntcp_status(finished())
        missing["residence"] = dict(RESIDENCE_SETTINGS)
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 0's snapshot: no residence record"):
            native.status_problems(missing, TOKEN, **on)
        # a record the configuration did not ask for, in the header or the shim counts
        self.assertEqual(native.status_problems(ntcp_status(finished()), TOKEN), [])
        for unasked, where in ((residing(residence(1)), "ntcp owner 0"), (dict(ntcp_status(finished()),
                                                                               residence={}), "header")):
            with self.subTest(where=where):
                self.assertEqual(native.status_problems(unasked, TOKEN),
                                 [f"ntcp's status holds a residence record ({where}), the configuration names none"])
        # the shim counts beside it are those of every case
        self.assertEqual(native.shim_counts(dict(shim(epoll_waits=0), residence=residence(1)), "o"),
                         native.shim_counts(shim(epoll_waits=0), "o"))

    def test_a_dpdk_owners_tx_record_is_recorded_not_judged(self):
        tx = json.loads(json.dumps(TX_COPIED))
        self.assertEqual(native.shim_counts(dict(shim(epoll_waits=0), tx=tx), "o"),
                         native.shim_counts(shim(epoll_waits=0), "o"))
        self.assertEqual(tx, TX_COPIED)
        # the sums wrap as ntcp's u64 counts do
        wrapped = dict(TX_COPIED, burst_calls=0, accepted_per_burst=[0, 1 << 63, 1 << 63] + [0] * 30,
                       packets_accepted=1 << 63, zero_bursts=0)
        native.shim_counts(dict(shim(epoll_waits=0), tx=wrapped), "o")
        bins = TX_COPIED["accepted_per_burst"]
        missing = {k: v for k, v in TX_COPIED.items() if k != "flush_attempts"}
        for bad, error in (
                (missing, r"missing \['flush_attempts'\], unknown \[\]"),
                (dict(TX_COPIED, tx_spare=0), r"missing \[\], unknown \['tx_spare'\]"),
                (dict(zero_copy=True, external=7), r"missing \['accepted_per_burst', .+\], unknown \[\]"),
                ([], r"is not \['zero_copy'"),
                (dict(TX_COPIED, zero_copy=1), "is not zero_copy a bool"),
                (dict(TX_COPIED, external=-1), "is not zero_copy a bool"),
                (dict(TX_COPIED, partial_bursts=True), "is not zero_copy a bool"),
                (dict(TX_COPIED, accepted_per_burst=bins[:-1]), "is not zero_copy a bool"),
                (dict(TX_COPIED, burst_calls=TX_COPIED["burst_calls"] + 1), "does not sum to burst_calls"),
                (dict(TX_COPIED, packets_accepted=TX_COPIED["packets_accepted"] - 1), "weighted"),
                (dict(TX_COPIED, zero_bursts=1), "in bin 0"),
                # a status from before the shim named its copy refusals
                (TX_7EB31596, r"missing \['copied'\], unknown \[\]"),
                (dict(TX_COPIED, copied=None), "copied None is not each of"),
                (dict(TX_COPIED, copied={k: v for k, v in TX_COPIED["copied"].items() if k != "head_room"}),
                 "copied .* is not each of"),
                (dict(TX_COPIED, copied=dict(TX_COPIED["copied"], other=dict(packets=0, bytes=0))),
                 "copied .* is not each of"),
                (dict(TX_COPIED, copied=dict(TX_COPIED["copied"], head_room=dict(packets=0))),
                 "copied .* is not each of"),
                (dict(TX_COPIED, copied=dict(TX_COPIED["copied"], head_room=dict(packets=0, bytes=-1))),
                 "copied .* is not each of"),
                (dict(TX_COPIED, copied=dict(TX_COPIED["copied"], head_room=dict(packets=True, bytes=0))),
                 "copied .* is not each of")):
            with self.subTest(tx=bad), self.assertRaisesRegex(stacks.StackError, "o: shim tx .*" + error):
                native.shim_counts(dict(shim(epoll_waits=0), tx=bad), "o")

    def test_the_snapshot_is_judged_not_the_counters_at_stop(self):
        # handoffs dropped and refusals during the shutdown, after the snapshot, are only recorded
        shutdown = ntcp_status(finished(final=dict(handoffs_dropped=4)), dict(finished(), refusals=dict(emfile=2)))
        self.assertEqual(native.status_problems(shutdown, TOKEN), [])
        # an owner that never answered, or answered another request
        silent = ntcp_status(finished(), dict(finished(), snapshot=None), finished(token="older"))
        self.assertEqual(native.status_problems(silent, TOKEN), [
            "ntcp owner 1 did not answer the counter snapshot", "ntcp owner 2 did not answer the counter snapshot"])
        # none asked for
        self.assertEqual(native.status_problems(ntcp_status(finished()), None),
                         ["ntcp owner 0 did not answer the counter snapshot"])

    def test_asking_for_a_snapshot(self):
        self.path.write_text(json.dumps(ntcp_status({}, {})))
        native.request_snapshot(self.native, TOKEN)
        self.assertEqual(Path(str(self.path) + ".snapshot").read_text(), TOKEN + "\n")
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), [native.NTCP_STATUS, native.NTCP_STATUS + ".snapshot"])
        status = ntcp_status(finished(), dict(state="running"), finished(token="older"))
        self.assertEqual(native.unanswered(status, TOKEN), [1, 2])
        self.assertEqual(native.unanswered(ntcp_status(finished(), finished()), TOKEN), [])

    def test_the_request_is_read_back_and_withdrawn_before_another_server_starts(self):
        # a server started next would answer a request left behind as its owners start
        self.assertIsNone(native.requested_snapshot(self.native))
        native.request_snapshot(self.native, TOKEN)
        self.assertEqual(native.requested_snapshot(self.native), TOKEN)
        native.withdraw_snapshot(self.native)
        self.assertIsNone(native.requested_snapshot(self.native))
        self.assertEqual(list(self.tmp.iterdir()), [])
        native.withdraw_snapshot(self.native)
        Path(str(self.path) + ".snapshot").write_text("\n")
        with self.assertRaisesRegex(stacks.StackError, "an empty snapshot request"):
            native.requested_snapshot(self.native)

    def test_time_wait_overflows_are_a_deviation_not_a_problem(self):
        status = ntcp_status(finished(time_wait_overflows=12), finished(), finished(time_wait_overflows=1),
                             dict(state="running"))
        self.assertEqual(native.status_problems(status, TOKEN), [
            "ntcp owner 3 did not finish (running): no counters", "ntcp owner 3 did not answer the counter snapshot"])
        self.assertEqual(native.status_deviations(status, TOKEN), [
            dict(stack="ntcp", owner=0, counter="time_wait_overflows", value=12),
            dict(stack="ntcp", owner=2, counter="time_wait_overflows", value=1)])
        self.assertEqual(native.status_deviations(ntcp_status(finished(), finished()), TOKEN), [])
        # overflows of the shutdown alone, or of another snapshot, are none
        late = ntcp_status(finished(final=dict(time_wait_overflows=3)), finished(token="older", time_wait_overflows=2))
        self.assertEqual(native.status_deviations(late, TOKEN), [])
        self.assertEqual(native.status_deviations(ntcp_status(finished(time_wait_overflows=2)), None), [])

    def test_memory_pressure_refused_growths_and_ledger_splits_are_a_deviation_not_a_problem(self):
        # the group's pressure, repeated in every owner, once; an owner's refused growths and refused ledger
        # splits its own
        pressure = dict(memory_pressures=2, memory_pressure_us=500)
        status = ntcp_status(finished(**pressure), finished(memory_refused_growths=7, **pressure),
                             finished(buffer_bytes=1 << 30, ledger_split_refusals=3, **pressure))
        self.assertEqual(native.status_problems(status, TOKEN), [])
        self.assertEqual(native.status_deviations(status, TOKEN), [
            dict(stack="ntcp", owner=1, counter="memory_refused_growths", value=7),
            dict(stack="ntcp", owner=2, counter="ledger_split_refusals", value=3),
            dict(stack="ntcp", scope="group", counter="memory_pressures", value=2)])
        self.assertEqual(native.memory_counters(status, TOKEN), dict(
            group=dict(memory_pressure=False, memory_pressures=2, memory_pressure_us=500, memory_pressure_us_spread=0),
            members=dict(buffer_bytes=(1 << 30) + 2 * (1 << 20), memory_throttled_writes=0, memory_refused_opens=0,
                         memory_refused_growths=7, ledger_split_refusals=3), notes=[]))
        # a shim before ntcp 0947bc8 counts no refused ledger splits
        old = ntcp_status(finished())
        del old["members"][0]["snapshot"]["counters"]["ledger_split_refusals"]
        with self.assertRaisesRegex(stacks.StackError, r"the counter snapshot has no \['ledger_split_refusals'\]"):
            native.status_problems(old, TOKEN)
        self.assertIsNone(native.memory_counters(status, None))

    def test_icmp_messages_not_sent_are_a_deviation_not_a_problem(self):
        # ntcp 401e56c4's ICMP output: what an owner queued is only recorded, each message it did not send (dropped,
        # unsent, rate limited, refused for its route) a deviation of the owner's own
        sent = ntcp_status(finished(icmp_echo_replies=40, icmp_errors=9))
        self.assertEqual((native.status_problems(sent, TOKEN), native.status_deviations(sent, TOKEN)), ([], []))
        status = ntcp_status(finished(icmp_errors=5, icmp_dropped=1, icmp_unsent=2),
                             finished(icmp_rate_limited_global=3, icmp_rate_limited_host=4),
                             finished(icmp_echo_replies=6, icmp_unauthorized_routes=7))
        self.assertEqual(native.status_problems(status, TOKEN), [])
        self.assertEqual(native.status_deviations(status, TOKEN), [
            dict(stack="ntcp", owner=0, counter="icmp_dropped", value=1),
            dict(stack="ntcp", owner=0, counter="icmp_unsent", value=2),
            dict(stack="ntcp", owner=1, counter="icmp_rate_limited_global", value=3),
            dict(stack="ntcp", owner=1, counter="icmp_rate_limited_host", value=4),
            dict(stack="ntcp", owner=2, counter="icmp_unauthorized_routes", value=7)])
        # of the shutdown alone, or of another snapshot, none
        late = ntcp_status(finished(final=dict(icmp_unsent=3)), finished(token="older", icmp_dropped=2))
        self.assertEqual(native.status_deviations(late, TOKEN), [])
        # a snapshot of a shim before ntcp 401e56c4's counters is refused
        old = ntcp_status(finished())
        for name in native.ICMP_COUNTERS:
            del old["members"][0]["snapshot"]["counters"][name]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the counter snapshot has no "
                                                       r"\['icmp_echo_replies', 'icmp_errors', 'icmp_dropped', "
                                                       r"'icmp_unauthorized_routes', 'icmp_unsent', "
                                                       r"'icmp_rate_limited_global', 'icmp_rate_limited_host'\]"):
            native.status_problems(old, TOKEN)

    def test_owners_that_disagree_on_their_groups_pressure_fail_the_case(self):
        for name, values in (("memory_pressures", (2, 3)), ("memory_pressure", (True, False))):
            with self.subTest(name=name):
                status = ntcp_status(finished(**{name: values[0]}), finished(**{name: values[1]}))
                self.assertEqual(native.status_problems(status, TOKEN), [
                    f"the counter snapshot: the ntcp owners disagree on their group's {name}: "
                    f"{{0: {values[0]!r}, 1: {values[1]!r}}}"])
        # out of pressure the time in it is the group's ended total, the same in every owner
        apart = ntcp_status(finished(memory_pressure_us=500), finished(memory_pressure_us=400))
        self.assertEqual(native.status_problems(apart, TOKEN), [
            "the counter snapshot: the ntcp owners' readings of their group's memory_pressure_us differ by 100: "
            "{0: 500, 1: 400}"])
        # in pressure each owner reads it at its own last call: the largest stands, the spread is noted
        during = ntcp_status(finished(memory_pressure=True, memory_pressure_us=500),
                             finished(memory_pressure=True, memory_pressure_us=400))
        self.assertEqual(native.status_problems(during, TOKEN), [])
        counted = native.memory_counters(during, TOKEN)
        self.assertEqual((counted["group"]["memory_pressure_us"], counted["group"]["memory_pressure_us_spread"]),
                         (500, 100))
        self.assertEqual(len(counted["notes"]), 1)

    def test_connection_limits_of_a_load_point(self):
        # mtd's backlog of 4096: ntcp's owner table, IX's flow table, Linux's somaxconn
        self.assertEqual([native.connection_limit(stack, 4096)[0] for stack in ("ntcp", "ix", "linux")],
                         [1024, 1024, 4096])
        self.assertIn("ntcp: 1024 connections per owner", native.connection_limit("ntcp", 4096)[1])
        self.assertIn("IX: maximum_flow 1024", native.connection_limit("ix", 4096)[1])
        # a small backlog bounds them: ntcp's listener holds backlog + 1 unaccepted ones
        self.assertEqual([native.connection_limit(stack, 128)[0] for stack in ("ntcp", "ix", "linux")],
                         [129, 128, 128])
        self.assertEqual(native.connection_limit("linux", 1 << 20)[0], native.SOMAXCONN)
        # tables sized for more connections than their own sizes admit those (RenderTest renders them)
        self.assertEqual([native.connection_limit(stack, 4096, connections)[0] for stack in ("ntcp", "ix", "linux")
                          for connections in (256, 3000)], [1024, 3000, 1024, 3000, 4096, 4096])
        # ntcp's owners have as many as they are configured with, whatever a connection holds
        for connections, buffers, table in ((16, 64 << 10, 1024), (16, 32 << 20, 32), (1000, 32 << 20, 2000)):
            with self.subTest(connections=connections, buffers=buffers):
                most, why = native.connection_limit("ntcp", 4096, connections, buffers)
                self.assertEqual(most, table)
                self.assertIn(f"ntcp: {table} connections per owner", why)
        for stack in ("mtcp", "fstack", "caladan", "gvisor"):
            self.assertIsNone(native.connection_limit(stack, 4096), stack)

    def test_a_shims_connections_are_checked_and_only_recorded(self):
        listed = [dict(local="198.18.0.1:4420", peer="198.18.0.2:40000", nodelay=True),
                  dict(local="198.18.0.1:4420", peer=None, nodelay=False)]
        counts = shim(connections=dict(open=2, nagle=1, listed=listed))
        self.assertEqual(native.shim_connections(counts, "owner 0"), dict(open=2, nagle=1, listed=listed))
        # beside the counts, not one of them
        self.assertNotIn("connections", native.shim_counts(counts, "owner 0"))
        self.assertIsNone(native.shim_connections(shim(), "owner 0"))
        # at most NTCP_CONNECTIONS_LISTED are named
        many = [dict(listed[0], peer=f"198.18.0.2:{40000 + i}") for i in range(native.NTCP_CONNECTIONS_LISTED)]
        self.assertEqual(native.shim_connections(shim(connections=dict(open=100, nagle=0, listed=many)), "o")["open"],
                         100)
        for broken, why in ((dict(open=2, nagle=3, listed=listed), "are not open"),
                            (dict(open=3, nagle=1, listed=listed), "are not open"),
                            (dict(open=2, nagle=1, listed=listed, extra=1), "are not open"),
                            (dict(open=2, nagle=0, listed=listed), "more with TCP_NODELAY off"),
                            (dict(open=1, nagle=0, listed=[dict(listed[0], nodelay=1)]), "is not local, peer"),
                            (dict(open=1, nagle=0, listed=[dict(listed[0], local="198.18.0.1")]),
                             "is not local, peer")):
            with self.assertRaisesRegex(stacks.StackError, f"owner 0: .*{why}"):
                native.shim_connections(shim(connections=broken), "owner 0")

    def test_shim_counts_are_parsed_and_only_recorded(self):
        counts = shim(events={"1": 40, "4": 2, "5-8": 3, "17+": 1}, received={"1": 9, "2-3": 6, "32-64": 4},
                      empty_epoll_waits=5, aborts=6, wait_ns=9000, spin_ns=7000,
                      clock_reads=181, drives_flush=50, drives_service=80, polls_empty=60, run_ns=12000)
        parsed = native.shim_counts(json.loads(json.dumps(counts)), "owner 0")
        self.assertEqual(parsed, dict(epoll_waits=46, empty_epoll_waits=5, aborts=6, wait_ns=9000, spin_ns=7000, clock_reads=181, drives_flush=50,
                                      drives_service=80,
                                      polls_empty=60, run_ns=12000, send_buffer_locks=0, receive_buffer_locks=0,
                                      buffer_refusals=0, readable_after_flush_only=0, accepted_nodelay=0,
                                      accepted_nagle=0, connected_nodelay=0, connected_nagle=0, nodelay_calls=0,
                                      nodelay_failures=0,
                                      events_per_wait={"1": 40, "2": 0, "3": 0, "4": 2, "5-8": 3, "9-16": 0,
                                                       "17+": 1},
                                      received_per_drive={"0": 60, "1": 9, "2-3": 6, "4-7": 0, "8-15": 0,
                                                          "16-31": 0, "32-64": 4}, **QUIET_HISTOGRAMS))
        self.assertEqual(list(parsed["events_per_wait"]), list(native.NTCP_EVENT_BUCKETS))
        self.assertEqual(list(parsed["received_per_drive"]), list(native.NTCP_RECEIVE_BUCKETS))
        # the epoll_waits that returned at least 4 (ntcp's 1 / 2 / 3 / >=4) or 5 events
        self.assertEqual([native.events_at_least(parsed["events_per_wait"], n) for n in (1, 2, 4, 5, 17)],
                         [46, 6, 6, 4, 1])
        with self.assertRaisesRegex(stacks.StackError, "no bucket of ntcp's events_per_wait starts at 6"):
            native.events_at_least(parsed["events_per_wait"], 6)
        # a malformed count is refused
        for broken, why in ((None, "are not"), (dict(counts, extra=1), "are not"),
                            (dict(counts, events_per_wait={"1": 46}), "has not the buckets"),
                            (dict(counts, aborts=-1), "non-negative integers"),
                            (dict(counts, aborts=True), "non-negative integers"),
                            # a shim before the hybrid flush's retirement counts its deferrals
                            (dict(counts, deferred_writes=0, deferred_flushes=0), "are not"),
                            (dict(counts, epoll_waits=45), "is not the sum"),
                            # a shim before the spin counts has none of them
                            ({k: v for k, v in counts.items() if k not in ("spin_ns", "run_ns")}, "are not"),
                            (dict(counts, spin_ns=9001), "spin_ns 9001 exceeds wait_ns 9000"),
                            # a shim before the clock count has none; every drive reads the clock
                            ({k: v for k, v in counts.items() if k != "clock_reads"}, "are not"),
                            (dict(counts, clock_reads=129), "clock_reads 129 are fewer than the drives 130"),
                            (dict(counts, polls_empty=81), "polls_empty 81 exceeds drives_service 80"),
                            # a shim before the received buckets has none of them
                            ({k: v for k, v in counts.items() if k != "received_per_drive"}, "are not"),
                            (dict(counts, received_per_drive={"0": 60}), "received_per_drive .* has not the buckets"),
                            (dict(counts, received_per_drive=dict(counts["received_per_drive"], **{"1": -1})),
                             "non-negative integers"),
                            # the empty bucket is polls_empty
                            (dict(counts, polls_empty=59), 'polls_empty 59 is not received_per_drive\'s "0" 60'),
                            # no more drives received than ran
                            (dict(counts, received_per_drive=dict(counts["received_per_drive"], **{"8-15": 2})),
                             "counts more drives than drives_service 80"),
                            # a shim before the transmit and write histograms has none of them
                            ({k: v for k, v in counts.items() if k != "write_slices"}, "are not"),
                            (dict(counts, write_bytes={"0": 0}), "write_bytes .* has not the buckets"),
                            # no more drives transmitted than ran, of either kind
                            (dict(counts, transmitted_per_flush_drive=dict(QUIET_HISTOGRAMS[
                                "transmitted_per_flush_drive"], **{"3": 51})), "counts more drives than drives_flush 50"),
                            (dict(counts, transmitted_per_service_drive=dict(QUIET_HISTOGRAMS[
                                "transmitted_per_service_drive"], **{"0": 81})),
                             "counts more drives than drives_service 80")):
            with self.subTest(why=why), self.assertRaisesRegex(stacks.StackError, f"owner 0: .*{why}"):
                native.shim_counts(broken, "owner 0")
        # the shim counts are not judged
        counted = ntcp_status(finished(shim_counts=counts), finished())
        self.assertEqual((native.status_problems(counted, TOKEN), native.status_deviations(counted, TOKEN)),
                         ([], []))

    def test_the_timer_wheel_is_recorded_and_a_status_without_one_refused(self):
        status = ntcp_status(finished(), finished())
        self.assertEqual(native.timer_wheel(status), TIMER_WHEEL)
        with self.assertRaisesRegex(stacks.StackError, "names no timer_wheel .a shim before ntcp 2ebe2dd"):
            native.timer_wheel({k: v for k, v in status.items() if k != "timer_wheel"})
        for broken in (None, dict(TIMER_WHEEL, slots=0), dict(TIMER_WHEEL, preset=""), dict(TIMER_WHEEL, extra=1),
                       {k: v for k, v in TIMER_WHEEL.items() if k != "levels"}, dict(TIMER_WHEEL, tick_ns=True)):
            with self.subTest(broken=broken), self.assertRaisesRegex(stacks.StackError, "is not .'preset'"):
                native.timer_wheel(dict(status, timer_wheel=broken))

    def test_each_owners_frame_budget_is_recorded_and_a_dpdk_owner_needs_one(self):
        # ntcp 26a5e79a's F per owner, as the shim started it: 4 queues of 16383 mbufs
        status = ntcp_status({}, {}, {}, {})
        self.assertEqual(native.rx_frame_budgets(status), {str(o): 11775 for o in range(4)})
        # an owner that never started has none yet
        waiting = ntcp_status({}, dict(state="waiting", max_buffer_bytes=None, rx_frame_budget=None))
        self.assertEqual(native.rx_frame_budgets(waiting), {"0": 11775, "1": None})
        # the loopback link copies: no owner has one
        loopback = dict(ntcp_status(dict(rx_frame_budget=None)), mbufs_per_queue=None)
        self.assertEqual(native.rx_frame_budgets(loopback), {"0": None})
        # a started DPDK owner without a positive F would copy every arrival: refused
        for frames in (0, None, -1, "11775", True):
            with self.subTest(frames=frames), self.assertRaisesRegex(
                    stacks.StackError, f"ntcp owner 1: rx_frame_budget {re.escape(repr(frames))} on a DPDK port: "
                                       f"ntcp holds no received frame"):
                native.rx_frame_budgets(ntcp_status({}, dict(rx_frame_budget=frames)))
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 0: rx_frame_budget 64 on the loopback link"):
            native.rx_frame_budgets(dict(ntcp_status(dict(rx_frame_budget=64)), mbufs_per_queue=None))
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 1: rx_frame_budget 8 before it started"):
            native.rx_frame_budgets(ntcp_status({}, dict(state="waiting", max_buffer_bytes=None, rx_frame_budget=8)))
        # a shim before ntcp 26a5e79a names none
        old = ntcp_status({})
        del old["members"][0]["rx_frame_budget"]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the status names no rx_frame_budget \(a shim "
                                                       r"before ntcp 26a5e79a\)"):
            native.rx_frame_budgets(old)

    def test_the_mbufs_per_queue_and_the_buffer_shortages_are_only_recorded(self):
        status = ntcp_status(finished(tx_nombuf=1), finished(tx_nombuf=2),
                             port=dict(token=TOKEN, rx_nombuf=3, rx_missed=9))
        self.assertEqual(native.mbufs_per_queue(status), 16383)
        self.assertIsNone(native.mbufs_per_queue(dict(status, mbufs_per_queue=None)))
        for value in (0, -1, "16383", True):
            with self.subTest(value=value), self.assertRaisesRegex(stacks.StackError, "no count of mbufs"):
                native.mbufs_per_queue(dict(status, mbufs_per_queue=value))
        with self.assertRaisesRegex(stacks.StackError, "names no mbufs_per_queue .a shim before ntcp 814c331"):
            native.mbufs_per_queue({k: v for k, v in status.items() if k != "mbufs_per_queue"})
        # the port's read once, with the snapshot (port.since_start.snapshot), never summed; tx_nombuf per owner
        # and summed
        self.assertEqual(native.snapshot_shortages(status, TOKEN, "the snapshot"), dict(
            port=dict(rx_nombuf=3, rx_missed=9), owners={"0": dict(tx_nombuf=1), "1": dict(tx_nombuf=2)},
            tx_nombuf=3))
        self.assertEqual(native.port_snapshot(status, TOKEN, "the snapshot"), dict(rx_nombuf=3, rx_missed=9))
        # no owner answered: none
        self.assertIsNone(native.snapshot_shortages(status, "another", "the snapshot"))
        self.assertIsNone(native.buffer_shortages(None, {}, "the snapshot"))
        old = ntcp_status(finished(), finished())
        for member in old["members"]:
            del member["snapshot"]["counters"]["tx_nombuf"]
        with self.assertRaisesRegex(stacks.StackError, r"the snapshot: ntcp owner 0's counters have no count "
                                                       r"\['tx_nombuf'\] \(a shim before ntcp 814c331\)"):
            native.snapshot_shortages(old, TOKEN, "the snapshot")
        # the port's read: none on the loopback link, one for another request, or one without counts (a port
        # without device counters) is refused
        no_port, unread = ntcp_status(finished()), ntcp_status(finished())
        no_port["port"] = None
        unread["port"]["since_start"]["snapshot"] = None
        for broken, why in ((no_port, "names no port"), (unread, "were not read for"),
                            (ntcp_status(finished(), port=dict(token="other", rx_nombuf=0, rx_missed=0)),
                             "were not read for"),
                            (ntcp_status(finished(), port=dict(token=TOKEN)),
                             r"has no count \['rx_nombuf', 'rx_missed'\]")):
            with self.subTest(why=why), self.assertRaisesRegex(stacks.StackError, f"the snapshot: .*{why}"):
                native.snapshot_shortages(broken, TOKEN, "the snapshot")
        # none of them is a deviation or a problem
        shortage = ntcp_status(finished(tx_nombuf=100), port=dict(token=TOKEN, rx_nombuf=100, rx_missed=100))
        self.assertEqual((native.status_problems(shortage, TOKEN), native.status_deviations(shortage, TOKEN)),
                         ([], []))

    def test_an_unmeasured_rx_missed_is_recorded_as_such_never_as_0(self):
        # ntcp 6ca0f79a: an mlx5 port without its DevX q-counter reads rx_missed null with ntcp's reason
        why = "mlx5 PMD has no DevX q-counter on 0000:03:00.0"
        unmeasured = dict(token=TOKEN, rx_nombuf=3, rx_missed=None, rx_missed_unmeasured=why)
        status = ntcp_status(finished(tx_nombuf=1), port=unmeasured)
        self.assertEqual(native.port_snapshot(status, TOKEN, "the snapshot"),
                         dict(rx_nombuf=3, rx_missed=None, rx_missed_unmeasured=why))
        self.assertEqual(native.snapshot_shortages(status, TOKEN, "the snapshot"), dict(
            port=dict(rx_nombuf=3, rx_missed=None, rx_missed_unmeasured=why), owners={"0": dict(tx_nombuf=1)},
            tx_nombuf=1))
        self.assertEqual((native.status_problems(status, TOKEN), native.status_deviations(status, TOKEN)), ([], []))
        # neither a count with a reason nor a null without one, nor a reason that is not one
        reasons = (None, "", " ", "\t\n", " no DevX", "no DevX ", 7)
        for port in (dict(unmeasured, rx_missed=0), {k: v for k, v in unmeasured.items() if k != "rx_missed_unmeasured"},
                     *(dict(unmeasured, rx_missed_unmeasured=value) for value in reasons)):
            with self.subTest(port=port), self.assertRaisesRegex(
                    stacks.StackError, "the snapshot: the port's read for .* has rx_missed .* with "
                                       "rx_missed_unmeasured .*: a count has no reason, an unmeasured one needs one"):
                native.port_snapshot(ntcp_status(finished(), port=port), TOKEN, "the snapshot")
        for port in (dict(unmeasured, rx_missed="0"), {k: v for k, v in unmeasured.items() if k != "rx_missed"}):
            with self.subTest(port=port), self.assertRaisesRegex(stacks.StackError, r"has no count \['rx_missed'\]"):
                native.port_snapshot(ntcp_status(finished(), port=port), TOKEN, "the snapshot")

    def test_the_ports_growth_over_a_window(self):
        why = "mlx5 PMD has no DevX q-counter on 0000:03:00.0"
        measured = lambda nombuf, missed: dict(rx_nombuf=nombuf, rx_missed=missed)
        unmeasured = lambda nombuf, reason=why: dict(rx_nombuf=nombuf, rx_missed=None, rx_missed_unmeasured=reason)
        problems = []
        self.assertEqual(native.port_growth(measured(1, 2), measured(4, 9), "the port's counter", problems),
                         dict(rx_nombuf=3, rx_missed=7))
        self.assertEqual(native.port_growth(measured(4, 9), measured(1, 2), "the port's counter", problems),
                         dict(rx_nombuf=-3, rx_missed=-7))
        self.assertEqual(problems, ["the port's counter rx_nombuf went back by 3",
                                    "the port's counter rx_missed went back by 7"])
        # unmeasured at both edges: not measured, with the end's reason, no problem; never 0
        problems = []
        self.assertEqual(native.port_growth(unmeasured(1), unmeasured(5, "later"), "the port's counter", problems),
                         dict(rx_nombuf=4, rx_missed=None, rx_missed_unmeasured="later"))
        self.assertEqual(problems, [])
        # measured at only one edge: a problem, and not measured
        for before, after, edge in ((measured(1, 2), unmeasured(1), "end"), (unmeasured(1), measured(1, 2),
                                                                              "beginning")):
            problems = []
            with self.subTest(edge=edge):
                self.assertEqual(native.port_growth(before, after, "the port's counter", problems), dict(
                    rx_nombuf=0, rx_missed=None,
                    rx_missed_unmeasured=f"measured at only one edge of the window, not at its {edge}: {why}"))
                self.assertEqual(problems, [f"the port's counter rx_missed was measured at only one edge of the "
                                            f"window, not at its {edge} ({why})"])

    def test_socket_buffers_against_the_guest_kernels(self):
        taken = dict(rmem_max=212992, wmem_max=212992, source="proc", min_rcvbuf=2304, min_sndbuf=4608,
                     scaling_ratio=128)
        status = dict(ntcp_status(finished()), socket_buffers=taken)
        self.assertEqual(native.socket_buffers(status, GUEST_KERNEL_BUFFERS), (taken, []))
        for change, why in ((dict(rmem_max=4 << 20), f"rmem_max {4 << 20}, the guest kernel's is 212992"),
                            (dict(wmem_max=1), "wmem_max 1, the guest kernel's is 212992"),
                            (dict(source="config"), "from 'config', not 'proc'"),
                            (dict(min_rcvbuf=1), "min_rcvbuf 1, Linux's is 2304"),
                            (dict(scaling_ratio=256), "scaling_ratio 256, Linux's is 128")):
            with self.subTest(why=why):
                _, problems = native.socket_buffers(dict(status, socket_buffers=dict(taken, **change)),
                                                    GUEST_KERNEL_BUFFERS)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(why, problems[0])
        with self.assertRaisesRegex(stacks.StackError, "a shim before SO_RCVBUF/SO_SNDBUF"):
            native.socket_buffers(ntcp_status(finished()), GUEST_KERNEL_BUFFERS)
        # a locked receive buffer is a deviation of the case, counted over the owners; none, no deviation
        locked = ntcp_status(finished(shim_counts=shim(receive_buffer_locks=2)),
                             finished(shim_counts=shim(receive_buffer_locks=1)))
        self.assertEqual(native.receive_buffer_locks(locked, TOKEN), {0: 2, 1: 1})
        self.assertEqual([(d["kind"], d["sockets"]) for d in native.status_deviations(locked, TOKEN)],
                         [(native.SCALING_RATIO_DEVIATION, 3)])
        self.assertEqual(native.status_problems(locked, TOKEN), [])
        self.assertEqual(native.status_deviations(ntcp_status(finished(), finished()), TOKEN), [])

    def test_checksum_offload_of_the_port_and_the_owners_checksum_counters(self):
        status = ntcp_status(finished(tcp_checksum_errors=2, ip_header_errors=1, discarded=3), finished(),
                             dict(state="waiting", max_buffer_bytes=None))
        status["checksum_offload"] = dict(requested=True, rx=True, tx=False)
        self.assertEqual(native.checksum_offload(status, TOKEN), dict(
            requested=True, rx=True, tx=False,
            owners={"0": dict(tcp_checksum_errors=2, ip_header_errors=1),
                    "1": dict(tcp_checksum_errors=0, ip_header_errors=0), "2": None}))
        # only recorded
        self.assertEqual(native.status_problems(status, TOKEN), ["ntcp owner 2 did not finish (waiting): no counters",
                                                                 "ntcp owner 2 did not answer the counter snapshot"])
        # no owner answered another token
        self.assertEqual(native.checksum_offload(status, "other")["owners"], {"0": None, "1": None, "2": None})
        # a status of a shim before ntcp cdcd692, without the header or the counters, is refused
        for broken in (None, dict(requested=True, rx=True), dict(requested=True, rx=1, tx=False)):
            with self.subTest(broken=broken):
                old = ntcp_status(finished())
                old["checksum_offload"] = broken
                with self.assertRaisesRegex(stacks.StackError, r"names no checksum_offload"):
                    native.checksum_offload(old, TOKEN)
        old = ntcp_status(finished())
        del old["members"][0]["snapshot"]["counters"]["tcp_checksum_errors"]
        with self.assertRaisesRegex(stacks.StackError, r"ntcp owner 0: the counter snapshot has no "
                                                       r"\['tcp_checksum_errors'\]"):
            native.checksum_offload(old, TOKEN)

    def test_discards_by_reason_are_recorded_and_sum_to_discarded(self):
        status = ntcp_status(finished(discarded=3, drops=drops(NO_SOCKET=1, TCP_RESET=2), drop_events_lost=4),
                             finished(), dict(state="waiting", max_buffer_bytes=None))
        self.assertEqual(native.drop_counts(status, TOKEN), dict(
            owners={"0": dict(reasons=dict(NO_SOCKET=1, TCP_RESET=2), total=3, events_lost=4),
                    "1": dict(reasons=dict(NO_SOCKET=1), total=1, events_lost=0), "2": None},
            summed=dict(reasons=dict(NO_SOCKET=2, TCP_RESET=2), total=4, events_lost=4)))
        # in Linux's order of the reasons, as ntcp names them
        self.assertEqual(list(native.drop_counts(status, TOKEN)["owners"]["0"]["reasons"]), ["NO_SOCKET", "TCP_RESET"])
        self.assertEqual(len(native.NTCP_DROP_REASONS), len(set(native.NTCP_DROP_REASONS)))
        # only recorded: no problem and no deviation
        self.assertEqual(native.status_problems(status, TOKEN), ["ntcp owner 2 did not finish (waiting): no counters",
                                                                 "ntcp owner 2 did not answer the counter snapshot"])
        self.assertEqual(native.status_deviations(status, TOKEN), [])
        self.assertEqual(native.drop_counts(status, "other"), dict(owners={"0": None, "1": None, "2": None},
                                                                   summed=None))
        # a snapshot of a shim before ntcp fb2ae25, without them, is refused
        for name in native.DROP_COUNTERS:
            with self.subTest(missing=name):
                old = ntcp_status(finished())
                del old["members"][0]["snapshot"]["counters"][name]
                message = rf"ntcp owner 0: the counter snapshot has no \['{name}'\]"
                with self.assertRaisesRegex(stacks.StackError, message):
                    native.status_problems(old, TOKEN)
        # drops that are not ntcp's reasons, each a count, summing to discarded
        for broken, message in ((dict(drops(), TCP_NEW=0), r"drop reasons, each a count \(\['TCP_NEW'\]\)"),
                                ({k: v for k, v in drops().items() if k != "TCP_CLOSE"}, r"\(\['TCP_CLOSE'\]\)"),
                                (drops(NO_SOCKET=-1), "each a count"), (drops(NO_SOCKET=True), "each a count"),
                                (None, r"each a count \(None\)"), (drops(), "the drops sum to 0, discarded is 1"),
                                (drops(NO_SOCKET=2), "the drops sum to 2, discarded is 1")):
            with self.subTest(broken=broken), self.assertRaisesRegex(stacks.StackError, message):
                native.drop_counts(ntcp_status(finished(drops=broken)), TOKEN)
        with self.assertRaisesRegex(stacks.StackError, "drop_events_lost is no count"):
            native.drop_counts(ntcp_status(finished(drop_events_lost=None)), TOKEN)

    def test_ipv6disabled_follows_ip_noproto(self):
        # ntcp 6579535: an IPv6 packet at a port that receives only IPv4, in DropReason::ALL order
        reasons = native.NTCP_DROP_REASONS
        self.assertEqual(reasons[reasons.index("IP_NOPROTO"):reasons.index("IP_NOPROTO") + 3],
                         ("IP_NOPROTO", "IPV6DISABLED", "IPV6_BAD_EXTHDR"))
        self.assertEqual(len(reasons), 70)
        status = ntcp_status(finished(discarded=2, drops=drops(IPV6DISABLED=2)))
        self.assertEqual(native.drop_counts(status, TOKEN)["summed"],
                         dict(reasons=dict(IPV6DISABLED=2), total=2, events_lost=0))
        # a shim before ntcp 6579535, without it, is refused
        old = {reason: count for reason, count in drops().items() if reason != "IPV6DISABLED"}
        with self.assertRaisesRegex(stacks.StackError,
                                    r"drops does not name ntcp's 70 drop reasons, each a count \(\['IPV6DISABLED'\]\)"):
            native.drop_counts(ntcp_status(finished(discarded=0, drops=old)), TOKEN)

    def test_ntcp_239fc292_reasons_follow_icmp_invalid_and_tcp_ofomerge(self):
        # ntcp bf37551 and n0bw stage 1, in DropReason::ALL order
        reasons = native.NTCP_DROP_REASONS
        self.assertEqual(len(reasons), 70)
        self.assertEqual(reasons[reasons.index("ICMP_INVALID"):reasons.index("ICMP_INVALID") + 3],
                         ("ICMP_INVALID", "IPV6_NDISC_IGNORED", "ICMP_SOURCE_QUENCH"))
        self.assertEqual(reasons[reasons.index("TCP_OFOMERGE"):reasons.index("TCP_OFOMERGE") + 4],
                         ("TCP_OFOMERGE", "PROTO_MEM", "TCP_OFO_QUEUE_PRUNE", "TCP_ABORT_ON_DATA"))
        status = ntcp_status(finished(discarded=6, drops=drops(IPV6_NDISC_IGNORED=1, PROTO_MEM=2,
                                                               TCP_OFO_QUEUE_PRUNE=3)))
        self.assertEqual(native.drop_counts(status, TOKEN)["summed"],
                         dict(reasons=dict(IPV6_NDISC_IGNORED=1, PROTO_MEM=2, TCP_OFO_QUEUE_PRUNE=3), total=6,
                              events_lost=0))
        # in Linux's order of the reasons, as ntcp names them
        self.assertEqual(list(native.drop_counts(status, TOKEN)["owners"]["0"]["reasons"]),
                         ["IPV6_NDISC_IGNORED", "PROTO_MEM", "TCP_OFO_QUEUE_PRUNE"])
        # a shim before ntcp 239fc292, without them, is refused: the set is exact
        new = ("IPV6_NDISC_IGNORED", "PROTO_MEM", "TCP_OFO_QUEUE_PRUNE")
        old = {reason: count for reason, count in drops().items() if reason not in new}
        with self.assertRaisesRegex(stacks.StackError,
                                    r"drops does not name ntcp's 70 drop reasons, each a count "
                                    r"\(\['IPV6_NDISC_IGNORED', 'PROTO_MEM', 'TCP_OFO_QUEUE_PRUNE'\]\)"):
            native.drop_counts(ntcp_status(finished(discarded=0, drops=old)), TOKEN)

    def test_ntcp_f51c6a52_reasons_follow_invalid_metadata(self):
        # ntcp f51c6a52, in DropReason::ALL order
        reasons = native.NTCP_DROP_REASONS
        self.assertEqual(len(reasons), 70)
        self.assertEqual(reasons[reasons.index("INVALID_METADATA"):reasons.index("INVALID_METADATA") + 3],
                         ("INVALID_METADATA", "FAST_PATH_SYNC_PENDING", "FAST_PATH_RX_REWIND"))
        status = ntcp_status(finished(discarded=3, drops=drops(FAST_PATH_SYNC_PENDING=2, FAST_PATH_RX_REWIND=1)))
        self.assertEqual(native.drop_counts(status, TOKEN)["summed"],
                         dict(reasons=dict(FAST_PATH_SYNC_PENDING=2, FAST_PATH_RX_REWIND=1), total=3, events_lost=0))
        # a shim before ntcp f51c6a52, without them, is refused: the set is exact
        new = ("FAST_PATH_SYNC_PENDING", "FAST_PATH_RX_REWIND")
        old = {reason: count for reason, count in drops().items() if reason not in new}
        with self.assertRaisesRegex(stacks.StackError,
                                    r"drops does not name ntcp's 70 drop reasons, each a count "
                                    r"\(\['FAST_PATH_RX_REWIND', 'FAST_PATH_SYNC_PENDING'\]\)"):
            native.drop_counts(ntcp_status(finished(discarded=0, drops=old)), TOKEN)

    def test_ntcp_76a6f567_reason_follows_fast_path_rx_rewind(self):
        # ntcp 76a6f567, in DropReason::ALL order: 70 reasons
        reasons = native.NTCP_DROP_REASONS
        self.assertEqual(len(reasons), 70)
        self.assertEqual(reasons[reasons.index("FAST_PATH_RX_REWIND"):reasons.index("FAST_PATH_RX_REWIND") + 3],
                         ("FAST_PATH_RX_REWIND", "FAST_PATH_FLIGHT_MISMATCH", "IP_OUTNOROUTES"))
        status = ntcp_status(finished(discarded=1, drops=drops(FAST_PATH_FLIGHT_MISMATCH=1)))
        self.assertEqual(native.drop_counts(status, TOKEN)["summed"],
                         dict(reasons=dict(FAST_PATH_FLIGHT_MISMATCH=1), total=1, events_lost=0))
        # a shim before ntcp 76a6f567, without it, is refused: the set is exact
        old = {reason: count for reason, count in drops().items() if reason != "FAST_PATH_FLIGHT_MISMATCH"}
        with self.assertRaisesRegex(stacks.StackError,
                                    r"drops does not name ntcp's 70 drop reasons, each a count "
                                    r"\(\['FAST_PATH_FLIGHT_MISMATCH'\]\)"):
            native.drop_counts(ntcp_status(finished(discarded=0, drops=old)), TOKEN)

    def test_the_growth_of_discards_by_reason_is_only_recorded(self):
        before = dict(discarded=3, drops=drops(NO_SOCKET=1, TCP_RESET=2), drop_events_lost=0)
        after = dict(discarded=7, drops=drops(NO_SOCKET=1, TCP_RESET=5, TCP_CLOSE=1), drop_events_lost=2)
        notes = []
        grown = native.drop_growth(before, after, "ntcp owner 1", notes)
        self.assertEqual((grown, notes), (dict(reasons=dict(TCP_RESET=3, TCP_CLOSE=1), total=4, events_lost=2), []))
        # a count that went back is a note, never a problem
        back = native.drop_growth(after, before, "ntcp owner 1", notes)
        self.assertEqual(back, dict(reasons=dict(TCP_RESET=-3, TCP_CLOSE=-1), total=-4, events_lost=-2))
        # in ntcp's order of the reasons: TCP_CLOSE before TCP_RESET
        self.assertEqual(notes, ["ntcp owner 1: drops TCP_CLOSE went back by 1",
                                 "ntcp owner 1: drops TCP_RESET went back by 3",
                                 "ntcp owner 1: drop_events_lost went back by 2"])
        self.assertEqual(native.drop_summed([grown, None, grown]),
                         dict(reasons=dict(TCP_RESET=6, TCP_CLOSE=2), total=8, events_lost=4))
        self.assertIsNone(native.drop_summed([None]))
        with self.assertRaisesRegex(stacks.StackError,
                                    "ntcp owner 1's end counters: the drops sum to 4, discarded is 7"):
            native.drop_growth(before, dict(after, drops=drops(TCP_RESET=4)), "ntcp owner 1", [])

    def test_tso_of_the_port_and_its_owners(self):
        segmenting = dict(max_aggregate_len=65535, max_segments=64)
        # a device without the offloads: the port starts without, and no queue offers it
        self.assertEqual(native.tso(ntcp_status({}, {})),
                         dict(requested=True, active=False, owners={"0": False, "1": False}))
        self.assertEqual(native.tso_problems(ntcp_status({}, {})), [])
        on = ntcp_status(dict(tcp_segmentation=segmenting), dict(tcp_segmentation=segmenting))
        on["tso"]["active"] = True
        self.assertEqual(native.tso(on), dict(requested=True, active=True, owners={"0": True, "1": True}))
        self.assertEqual(native.tso_problems(on), [])
        # an owner that never started has no queue yet: unknown, and no problem
        waiting = ntcp_status({}, dict(state="waiting", max_buffer_bytes=None))
        self.assertEqual(native.tso(waiting)["owners"], {"0": False, "1": None})
        self.assertEqual(native.tso_problems(waiting), [])
        # loopback-pair's peer is no owner of the server's
        peer = ntcp_status({}, dict(tcp_segmentation=segmenting))
        peer["members"][1]["address"] = "198.18.0.2"
        self.assertEqual(native.tso(peer)["owners"], {"0": False})

    def test_a_queue_that_disagrees_with_the_port_fails_the_case(self):
        segmenting = dict(max_aggregate_len=65535, max_segments=64)
        off = ntcp_status(finished(), dict(finished(), tcp_segmentation=segmenting))
        self.assertEqual(native.status_problems(off, TOKEN),
                         ["ntcp owner 1: the port does not segment TCP but its queue offers it"])
        on = ntcp_status(dict(finished(), tcp_segmentation=segmenting), finished())
        on["tso"]["active"] = True
        self.assertEqual(native.status_problems(on, TOKEN),
                         ["ntcp owner 1: the port segments TCP but its queue does not offer it"])


def emitted_tx(source):
    """The keys stacks/ntcp/src/status.rs tx() emits, engine.rs's TX_BURST_BINS, and the reasons and the keys of
    each that status.rs tx_copied() emits for tx()'s "copied", read from the sources in <source>."""
    status, engine = ((source / name).read_text() for name in ("status.rs", "engine.rs"))
    body = re.search(r"^pub fn tx\(tx: &crate::engine::TxExternal\) -> Value \{\n.*?json!\(\{\n(.*?)\n    \}\)\n\}",
                     status, re.M | re.S)
    bins = re.search(r"^pub const TX_BURST_BINS: usize = (\d+);$", engine, re.M)
    copied = re.search(r"^pub fn tx_copied\(copied: &crate::engine::TxCopyRefusals\) -> Value \{\n"
                       r"    let reason = \|c: &crate::engine::TxCopied\| json!\(\{(.*?)\}\);\n"
                       r"    json!\(\{\n(.*?)\n    \}\)\n\}", status, re.M | re.S)
    assert body and bins and copied, (f"{source}: no tx() json! in status.rs, no TX_BURST_BINS in engine.rs or no "
                                      f"tx_copied() reason and json! in status.rs")
    lines = body[1].splitlines()
    keys = [re.fullmatch(r' {8}"(\w+)": .+,', line) for line in lines]
    assert all(keys), f"{source}: tx()'s json! has a line that names no key: {lines}"
    counts = re.findall(r'"(\w+)": c\.\w+', copied[1])
    lines = copied[2].splitlines()
    reasons = [re.fullmatch(r' {8}"(\w+)": reason\(&copied\.\w+\),', line) for line in lines]
    assert counts and all(reasons), f"{source}: tx_copied() names no count, or has a line that names no reason: {lines}"
    return [key[1] for key in keys], int(bins[1]), [reason[1] for reason in reasons], counts


class ShimTxSourceTest(unittest.TestCase):
    """native.NTCP_SHIM_TX and NTCP_TX_BURST_BINS are what the shim's sources emit: a key added, renamed or
    dropped in stacks/ntcp/src/status.rs tx() fails here. The sources are tests.selftest's
    STACKBENCH_NTCP_SRC, else the checkout's."""
    SOURCE = Path(os.environ.get("STACKBENCH_NTCP_SRC") or Path(__file__).resolve().parents[2] / "stacks/ntcp/src")

    def check(self, source):
        keys, bins, reasons, counts = emitted_tx(source)
        self.assertEqual(len(keys), len(set(keys)), keys)
        self.assertEqual(set(keys), set(native.NTCP_SHIM_TX))
        self.assertEqual(bins, native.NTCP_TX_BURST_BINS)
        self.assertEqual(len(reasons), len(set(reasons)), reasons)
        self.assertEqual(set(reasons), set(native.NTCP_TX_COPY_REASONS))
        self.assertEqual(len(counts), len(set(counts)), counts)
        self.assertEqual(set(counts), set(native.NTCP_TX_COPIED))

    def test_the_validator_names_every_key_tx_emits(self):
        self.check(self.SOURCE)
        self.assertEqual(set(TX_COPIED), set(native.NTCP_SHIM_TX))
        self.assertEqual(set(TX_COPIED["copied"]), set(native.NTCP_TX_COPY_REASONS))

    def test_a_key_added_to_tx_fails_the_check(self):
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            (scratch / "engine.rs").write_text((self.SOURCE / "engine.rs").read_text())
            status = (self.SOURCE / "status.rs").read_text()
            marker = '        "zero_copy": tx.zero_copy,\n'
            self.assertEqual(status.count(marker), 1)
            (scratch / "status.rs").write_text(status.replace(marker, marker + '        "tx_spare": 0,\n'))
            with self.assertRaisesRegex(AssertionError, "'tx_spare'"):
                self.check(scratch)

    def test_a_copy_reason_or_count_renamed_in_tx_copied_fails_the_check(self):
        status = (self.SOURCE / "status.rs").read_text()
        for marker, renamed, error in (
                ('        "segment_limit": reason(&copied.segment_limit),\n',
                 '        "descriptor_limit": reason(&copied.segment_limit),\n', "'descriptor_limit'"),
                ('"bytes": c.bytes', '"octets": c.bytes', "'octets'")):
            with self.subTest(renamed=renamed), tempfile.TemporaryDirectory() as scratch:
                scratch = Path(scratch)
                (scratch / "engine.rs").write_text((self.SOURCE / "engine.rs").read_text())
                self.assertEqual(status.count(marker), 1)
                (scratch / "status.rs").write_text(status.replace(marker, renamed))
                with self.assertRaisesRegex(AssertionError, error):
                    self.check(scratch)


# What stacks.caladan_hugepage_bytes() mirrors of stacks/caladan: {file: {constant regex: value}}, and the
# code that sizes the memory or the structs it counts, by its first line, with the sha256 (16 hex digits)
# of it through its closing brace (a #define through its last continued line) at bd68defc. A change to
# any of them fails CaladanHugepagesTest until stacks.CALADAN_* are re-derived and these updated.
CALADAN_CONSTANTS = {
    "inc/asm/cpu.h": {r"#define\s+CACHE_LINE_SIZE\s+(\S+)": stacks.CALADAN_CACHE_LINE},
    "inc/net/ethernet.h": {r"#define\s+ETH_DEFAULT_MTU\s+(\S+)": stacks.CALADAN_MTU},
    "inc/net/mbuf.h": {r"#define\s+MBUF_DEFAULT_LEN\s+(\S+)": stacks.CALADAN_MBUF},
    "runtime/net/directpath/defs.h": {r"#define\s+RQ_NUM_DESC\s+(\S+)": stacks.CALADAN_RING,
                                      r"#define\s+SQ_NUM_DESC\s+(\S+)": stacks.CALADAN_RING},
    "runtime/net/tcp.h": {r"#define\s+TCP_DEFAULT_WIN\s+(\S+)": stacks.CALADAN_WINDOW},
    "runtime/ioqueues.c": {r"#define\s+PACKET_QUEUE_MCOUNT\s+(\S+)": stacks.CALADAN_QUEUE,
                           r"ret \+= PGSIZE_2MB \* (\d+);\n\t\tif \(is_directpath_strided\(\)\)":
                               stacks.CALADAN_DIRECTPATH_PAGES},
    "inc/iokernel/shm.h": {r"#define\s+INGRESS_MBUF_SHM_SIZE\s+(\S+)": stacks.CALADAN_INGRESS},
    "iokernel/dpdk.c": {r'ARGV\("--socket-mem=(\d+)"\);': stacks.CALADAN_SOCKET_MEM >> 20},
    "inc/base/page.h": {r"#define\s+LGPAGE_META_NR_LGPAGES\s+(\S+)": stacks.CALADAN_PAGE_META // stacks.CALADAN_PAGE},
}
CALADAN_SIZING = {
    "runtime/ioqueues.c": {"static size_t calculate_egress_pool_size(void)": "5f1a2eaa00ec65fd",
                           "static size_t estimate_shm_space(void)": "902457aaca3f2ab8",
                           "int ioqueues_init(void)": "c62db3baad16a1c1"},
    "runtime/net/directpath/common.c": {"size_t directpath_rx_buf_pool_sz(unsigned int nrqs)": "a16888b2c5cc1568"},
    "inc/base/lrpc.h": {"struct lrpc_msg {": "7f10723e7325b7e8"},
    "inc/iokernel/shm.h": {"struct queue_spec {": "612ba1e1497ed4d9"},
    "inc/iokernel/control.h": {"struct q_ptrs {": "155d28ceecd7cbb9", "struct runtime_info {": "a996dd76553cf660",
                               "struct hardware_queue_spec {": "ff76d3deb61ad0f2", "struct thread_spec {": "e2a6f252954039e9",
                               "struct sched_spec {": "45b5e278faf822c3", "struct control_hdr {": "ebfbb4f2acbc6311"},
    "iokernel/control.c": {"int control_init(void)": "38af9a2fd1eeaacf"},
    "base/page.c": {"int page_init(void)": "8c7cf0f7c6cc8440"},
}


def c_block(text, first):
    """The code of <text> from the line <first> through its closing brace at the start of a line (a
    #define, the line that begins with it: through its last continued line)."""
    lines = text.splitlines()
    define = first.startswith("#define")
    starts = [i for i, line in enumerate(lines) if line == first or define and re.match(re.escape(first) + r"\b", line)]
    if len(starts) != 1:
        raise AssertionError(f"{first!r}: {len(starts)} lines")
    end = start = starts[0]
    if define:
        while lines[end].endswith("\\"):
            end += 1
    else:
        while lines[end] not in ("}", "};"):
            end += 1
    return "\n".join(lines[start:end + 1]) + "\n"


def caladan_drift(source):
    """Where <source> (a stacks/caladan tree) differs from what stacks.CALADAN_* mirror of it."""
    drift = []
    for name, constants in CALADAN_CONSTANTS.items():
        text = (source / name).read_text()
        for pattern, value in constants.items():
            found = re.findall(pattern, text)
            if found != [str(value)] and [int(v, 0) for v in found] != [value]:
                drift.append(f"{name}: {pattern} is {found}, not {value}")
    for name, blocks in CALADAN_SIZING.items():
        text = (source / name).read_text()
        for first, digest in blocks.items():
            found = hashlib.sha256(c_block(text, first).encode()).hexdigest()[:16]
            if found != digest:
                drift.append(f"{name}: {first} is {found}, not {digest}")
    return drift


class CaladanHugepagesTest(unittest.TestCase):
    """stacks.HUGEPAGES["caladan"] holds what stacks/caladan maps of 2 MiB pages for the configuration
    native.configure() renders, recomputed from the constants and code it mirrors. The sources are
    tests.selftest's STACKBENCH_CALADAN_SRC, else the checkout's."""
    SOURCE = Path(os.environ.get("STACKBENCH_CALADAN_SRC") or Path(__file__).resolve().parents[2] / "stacks/caladan")

    def test_the_mirrored_constants_and_sizing_code_are_caladans(self):
        self.assertEqual(caladan_drift(self.SOURCE), [])

    def test_a_changed_constant_or_sizing_line_is_drift(self):
        for name, old, new, error in (
                ("inc/net/mbuf.h", "#define MBUF_DEFAULT_LEN\t2048\n", "#define MBUF_DEFAULT_LEN\t4096\n",
                 "MBUF_DEFAULT_LEN.* is \\['4096'\\], not 2048"),
                ("runtime/ioqueues.c", "\t\t\tbuflen * MAX(1, guaranteedks) * 8UL,\n",
                 "\t\t\tbuflen * MAX(1, guaranteedks) * 16UL,\n",
                 "runtime/ioqueues.c: static size_t calculate_egress_pool_size"),
                ("runtime/ioqueues.c", "\t\tret += PGSIZE_2MB * 4;\n", "\t\tret += PGSIZE_2MB * 5;\n",
                 r"PGSIZE_2MB.* is \['5'\], not 4")):
            with self.subTest(name=name, new=new), tempfile.TemporaryDirectory() as scratch:
                scratch = Path(scratch)
                for copied in set(CALADAN_CONSTANTS) | set(CALADAN_SIZING):
                    (scratch / copied).parent.mkdir(parents=True, exist_ok=True)
                    (scratch / copied).write_text((self.SOURCE / copied).read_text())
                text = (scratch / name).read_text()
                self.assertEqual(text.count(old), 1, old)
                (scratch / name).write_text(text.replace(old, new))
                self.assertRegex("\n".join(caladan_drift(scratch)), error)

    def test_the_reservation_is_the_sum_and_the_spare(self):
        # the MiB of launch/stacks/__init__.py's comment; the runtime's shm as estimate_shm_space returns it, built
        # with this tree's headers (586 and 650 MiB at 1 and 2 kthreads; 1034 MiB at 8, independent of MTU)
        shm = ("control", "egress", "directpath", "rx")
        for kthreads, mtu, runtime, total in ((1, 1500, 586, 2766), (2, 1500, 650, 2830), (8, 1500, 1034, 3214),
                                              (8, 9000, 1034, 3214)):
            with self.subTest(kthreads=kthreads, mtu=mtu):
                parts = stacks.caladan_hugepage_bytes(kthreads, mtu)
                self.assertEqual(sum(parts[p] for p in shm) >> 20, runtime)
                self.assertEqual(sum(parts.values()) >> 20, total)
        two = stacks.caladan_hugepage_bytes(2)
        self.assertEqual({p: v >> 20 for p, v in two.items()},
                         dict(control=2, egress=128, directpath=8, rx=512, ingress=2048, socket_mem=128, page_meta=4))
        self.assertEqual(stacks.HUGEPAGES["caladan"], {2048: 1415 + stacks.CALADAN_SPARE_PAGES})
        self.assertEqual(stacks.kernel_params("caladan"), ("hugepagesz=2M", f"hugepages={1415 + 512}"))
        # the most kthreads a case renders: the largest owner count
        self.assertEqual(max(stacks.supported_owners("caladan")), 2)

    def test_the_rendered_configuration_is_the_one_sized(self):
        # DirectPath qs, unstrided, at the runtime's default MTU, runtime_kthreads = owners; iokerneld
        # maps its ingress region (no vfio)
        with tempfile.TemporaryDirectory() as scratch:
            for owners in stacks.supported_owners("caladan"):
                out = Path(scratch) / str(owners)
                out.mkdir()
                caladan = native.configure("caladan", owners, out, dict(backendLibs="/libs"), "enp0s3", 5353)
                config = Path(caladan.args[1]).read_text()
                self.assertIn("enable_directpath qs\n", config)
                self.assertIn(f"runtime_kthreads {owners}\n", config)
                self.assertNotIn("host_mtu", config)
                self.assertNotIn("directpath_strided_rx", config)
                self.assertNotIn("vfio", caladan.daemon.argv)


class RenderTest(unittest.TestCase):
    """native.render() on a server that is not the guest: its facts, and none of the guest's."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def render(self, stack, **changes):
        values = dict(address="10.10.1.130", peer="10.10.1.131", prefix=25, pci="0000:03:00.1", interface="eno1",
                      application=[5], daemon=[7, 8][:stacks.helper_count(stack, 1)], housekeeping=[9],
                      driver="mlx5_core", memory="4G", mac="52:54:00:51:00:01")
        out = Path(tempfile.mkdtemp(dir=self.tmp))
        found = native.render(stack, native.Server(**values | changes), out,
                              dict(backendLibs="/libs", custom_dpdk=str(self.tmp / "dpdk")), 7000)
        files = {path.name: path.read_text() for path in out.iterdir()}
        return found, files, json.dumps([found.to_json(), files, native.ready_commands(found.daemon)
                                         if found.daemon else []])

    def test_no_stack_names_the_guest(self):
        for stack in TWELVE:
            with self.subTest(stack=stack):
                found, _, text = self.render(stack)
                for constant in (stacks.SERVER_ADDRESS, stacks.CLIENT_ADDRESS, stacks.SERVER_PCI, "198.18.",
                                 "255.255.255.0"):
                    self.assertNotIn(constant, text)
                self.assertEqual("10.10.1.130" in text, stack not in ("linux", "mtcp"))
                # EAL is told the one port on every DPDK stack
                self.assertEqual("0000:03:00.1" in text, stack in stacks.DPDK)
                self.assertIsNone(found.namespace)

    def test_the_port_is_the_only_one_eal_probes(self):
        seastar = self.render("seastar")[0].args
        self.assertEqual(seastar[seastar.index("--dpdk-allow") + 1], "0000:03:00.1")
        self.assertIn("\neal_allow = 0000:03:00.1\n", self.render("mtcp")[1]["mtcp.conf"])
        self.assertIn("\nallow=0000:03:00.1\n", self.render("fstack")[1]["fstack.ini"])
        config = json.loads(self.render("ntcp")[1]["ntcp.json"])
        self.assertEqual((config["pci"], config["devargs"], config["eal_args"]), ("0000:03:00.1", "dv_flow_en=1", []))

    def test_the_cpus_of_each_role(self):
        self.assertIn("\nnum_cores = 1\ncore_mask = 0020\n", self.render("mtcp")[1]["mtcp.conf"])
        self.assertIn("\ncore_mask = 0140\n", self.render("mtcp", application=[6, 8])[1]["mtcp.conf"])
        self.assertIn("\nlcore_mask=20\n", self.render("fstack")[1]["fstack.ini"])
        self.assertIn('"-l", "5"', self.render("demikernel")[1]["catnip.yaml"])
        self.assertEqual(self.render("iip", application=[5, 6])[0].args[:4], ["-l", "5,6", "--main-lcore", "5"])
        config = json.loads(self.render("ntcp")[1]["ntcp.json"])
        self.assertEqual((config["cpus"], config["housekeeping_cpus"]), ([5], [9]))
        tas = self.render("tas")[0].daemon
        self.assertEqual((tas.argv[-2:], tas.cpus), (["--dpdk-extra=7,8", "--dpdk-extra=--main-lcore=7"], [7, 8]))
        vpp, files, _ = self.render("vpp")
        self.assertIn("cpu { main-core 7 corelist-workers 8 }", files["startup.conf"])
        self.assertEqual(vpp.daemon.cpus, [7, 8])
        caladan = self.render("caladan")[0].daemon
        self.assertEqual((caladan.argv[1:6], caladan.cpus), (["ias", "noht", "5,7-8", "iokcores", "7:8"], [5, 7, 8]))
        for changes, message in ((dict(daemon=[7]), r"tas's daemon needs 2 CPUs of its own beside 1 owners, not \[7\]"),
                                 (dict(application=[1, 2, 3]), "tas serves with 1, 2 owners, not on 3 application")):
            with self.subTest(changes=changes), self.assertRaisesRegex(stacks.StackError, message):
                self.render("tas", **changes)

    def test_the_network(self):
        ini = self.render("fstack")[1]["fstack.ini"]
        self.assertIn("addr=10.10.1.130\nnetmask=255.255.255.128\nbroadcast=10.10.1.255\ngateway=10.10.1.131\n", ini)
        self.assertEqual([command[3:] for command in native.ready_commands(self.render("vpp")[0].daemon)],
                         [["set", "interface", "state", "native0", "up"],
                          ["set", "interface", "ip", "address", "native0", "10.10.1.130/25"]])

    def test_the_mtu_is_named_or_refused(self):
        self.assertIn("\nmtu=9000\n", self.render("ix", mtu=9000)[1]["ix.cfg"])
        self.assertIn("\nmtu = 9000\n", self.render("mtcp", mtu=9000)[1]["mtcp.conf"])
        seastar = self.render("seastar", mtu=2026)[0].args
        self.assertEqual(seastar[seastar.index("--mtu") + 1], "2026")
        with self.assertRaisesRegex(stacks.StackError, "seastar runs at an MTU of up to 2026, .*, not 2027"):
            self.render("seastar", mtu=2027)
        self.assertIn("\n  mtu: 9000\n  enable_jumbo_frames: true\n", self.render("demikernel", mtu=9000)[1]["catnip.yaml"])
        self.assertIn("\n  mtu: 1500\n  enable_jumbo_frames: false\n", self.render("demikernel")[1]["catnip.yaml"])
        self.assertEqual(json.loads(self.render("ntcp", mtu=9000)[1]["ntcp.json"])["mtu"], 9000)
        self.assertIn("\nhost_mtu 9000\n", self.render("caladan", mtu=9000)[1]["runtime.config"])
        with self.assertRaisesRegex(stacks.StackError, "tas runs at MTU 1500, not 9000"):
            self.render("tas", mtu=9000)
        self.assertEqual(self.render("iip", mtu=9000)[0].args[-4:], ["-e", "0", "-m", "9000"])
        # named only where it is not the stack's own
        self.assertNotIn("-m", self.render("iip")[0].args)
        self.assertNotIn("--mtu", self.render("tas")[2])
        # an Ethernet port's own is 9000 on VPP, so that off the guest it is always named
        vpp9k = self.render("vpp", mtu=9000)[1]["startup.conf"]
        self.assertIn("num-rx-desc 8192 num-tx-desc 8192", vpp9k)
        self.assertIn("buffers { buffers-per-numa 32768 }\n", vpp9k)
        self.assertTrue(vpp9k.endswith("\nethernet { default-mtu 9000 }\ntcp { mtu 9000 }\n"))
        vpp9k2 = self.render("vpp", application=[5, 6], daemon=[7, 8, 9], mtu=9000)[1]["startup.conf"]
        self.assertIn("buffers { buffers-per-numa 65536 }\n", vpp9k2)
        self.assertTrue(self.render("vpp")[1]["startup.conf"].endswith("\nethernet { default-mtu 1500 }\n"))
        self.assertEqual(stacks.CALADAN_MTU, stacks.MTU)
        self.assertNotIn("host_mtu", self.render("caladan")[1]["runtime.config"])
        ini = self.render("fstack", mtu=9000)[1]["fstack.ini"]
        self.assertIn("allow=0000:03:00.1\nmtu_enable=1\nmax_mtu=9000\nmbuf_mode=large\n[pcap]\n", ini)
        self.assertIn("gateway=10.10.1.131\nmtu=9000\n[freebsd.boot]\n", ini)
        self.assertNotIn("mtu", self.render("fstack")[1]["fstack.ini"])
        for stack in stacks.DPDK:
            for mtu in (1499, 9001):
                with self.subTest(stack=stack, mtu=mtu), self.assertRaisesRegex(stacks.StackError, f"not {mtu}$"):
                    self.render(stack, mtu=mtu)

    def test_tables_hold_the_connections(self):
        # never below the stack's own size, never below the connections
        for connections, ix, ntcp, mtcp in ((0, 1024, 1024, 10000), (256, 1024, 1024, 10000),
                                            (3000, 3000, 3000, 10000), (6000, 6000, 6000, 12000)):
            with self.subTest(connections=connections):
                self.assertIn(f"\nmaximum_flow={ix}\n", self.render("ix", connections=connections)[1]["ix.cfg"])
                config = json.loads(self.render("ntcp", connections=connections)[1]["ntcp.json"])
                self.assertEqual(config["max_connections"], ntcp)
                self.assertIn(f"\nmax_concurrency = {mtcp}\nmax_num_buffers = {mtcp}\n",
                              self.render("mtcp", connections=connections)[1]["mtcp.conf"])

    def test_seastars_guest_memory_is_not_another_servers(self):
        seastar = self.render("seastar")[0].args
        self.assertEqual(seastar[seastar.index("--memory") + 1], "4G")
        with self.assertRaisesRegex(stacks.StackError, "seastar needs its server's memory: 1G is the guest's"):
            self.render("seastar", memory=None)


class DaemonReadinessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def daemon(self, stack, owners=2, **changes):
        values = dict(stack=stack, argv=["d"], cpus=[0], owners=owners, directory=str(self.tmp / "native"))
        values.update(changes)
        return native.Daemon(**values)

    def tas_info(self, flags):
        info = self.tmp / "dev/shm/tas_info"
        info.parent.mkdir(parents=True, exist_ok=True)
        info.write_bytes(flags.to_bytes(8, "little"))

    def test_tas_one_fast_thread_per_owner_and_the_ready_bit(self):
        three = "fast_thread=0\nfast_thread=1\nfast_thread=2\n"
        self.tas_info(1)
        self.assertFalse(native.daemon_ready(self.daemon("tas"), three, self.tmp))
        self.assertFalse(native.daemon_ready(self.daemon("tas"), "fast_thread=0\n", self.tmp))
        self.assertFalse(native.daemon_ready(self.daemon("tas"), "fast_thread=0 x\nfast_thread=1\n", self.tmp))
        self.assertTrue(native.daemon_ready(self.daemon("tas"), "fast_thread=0\nfast_thread=1\n", self.tmp))
        self.assertTrue(native.daemon_ready(self.daemon("tas", owners=1), "x\nfast_thread=3\n", self.tmp))
        self.tas_info(0)
        self.assertFalse(native.daemon_ready(self.daemon("tas"), "fast_thread=0\nfast_thread=1\n", self.tmp))

    def test_caladan_and_vpp(self):
        self.assertFalse(native.daemon_ready(self.daemon("caladan"), "starting", self.tmp))
        self.assertTrue(native.daemon_ready(self.daemon("caladan"), "x\nrunning dataplane\n", self.tmp))
        vpp = self.daemon("vpp")
        (self.tmp / "native").mkdir()
        (self.tmp / "native/cli.sock").touch()
        self.assertFalse(native.daemon_ready(vpp, "", self.tmp))
        (self.tmp / "run/vpp/app_ns_sockets").mkdir(parents=True)
        (self.tmp / "run/vpp/app_ns_sockets/default").touch()
        self.assertTrue(native.daemon_ready(vpp, "", self.tmp))

    def test_vpp_configuration_after_ready(self):
        vpp = self.daemon("vpp", backend_libs="/libs", vpp_tcp_timers={"closewait-time": 1, "finwait2-time": 1})
        calls = []
        shown = "TCP configuration:\n  close_wait time: 1 sec\n  fin_wait2 time: 1 sec\n"
        evidence = native.after_ready(vpp, lambda argv: calls.append(argv[3:]) or (shown if "show" in argv else ""))
        self.assertEqual(calls, [["set", "interface", "state", "native0", "up"],
                                 ["set", "interface", "ip", "address", "native0", "198.18.0.1/24"],
                                 ["show", "tcp", "config"]])
        self.assertEqual(evidence["vpp_tcp_timers"]["in_force"], {"closewait-time": 1, "finwait2-time": 1})
        with self.assertRaisesRegex(stacks.StackError, "in force"):
            native.after_ready(vpp, lambda argv: "close_wait time: 15 sec\n" if "show" in argv else "")
        with self.assertRaisesRegex(stacks.StackError, "VPP CLI"):
            native.after_ready(vpp, lambda argv: "unknown input `native0'")
        self.assertEqual(native.after_ready(self.daemon("tas"), lambda argv: self.fail("no CLI")), {})
        # VPP's defaults: nothing configured, nothing checked
        plain = self.daemon("vpp", backend_libs="/libs")
        calls.clear()
        self.assertEqual(native.after_ready(plain, lambda argv: calls.append(argv[3:]) or ""), {})
        self.assertNotIn(["show", "tcp", "config"], calls)

    def test_vpp_tcp_timers_as_show_tcp_config_prints_them(self):
        # format_tcp_cfg (stacks/vpp/src/vnet/tcp/tcp_cli.c)
        shown = ("-----------\ntcp config\n-----------\nmax rx fifo size: 32m\n"
                 "close_wait time: {} sec\ntime_wait time: 10 sec\nfin_wait1 time: 60 sec\n"
                 "fin_wait2 time: {} sec\nlast_ack time: 30 sec\nfin_ack time: 30 sec\n")
        self.assertEqual(native.vpp_tcp_in_force(shown.format(1, 1)), {"closewait-time": 1, "finwait2-time": 1})
        self.assertEqual(native.vpp_tcp_in_force(shown.format(2, 30)), native.VPP_TCP_DEFAULTS)
        self.assertEqual(native.vpp_tcp_in_force("unknown input"), {"closewait-time": None, "finwait2-time": None})
        # under the requirement: whole seconds of at least one timer tick, below VPP's defaults
        for name, seconds in native.REQUIRED_SETTINGS["vpp"][stacks.HALF_CLOSED_RECLAIMED]["tcp"].items():
            self.assertIs(type(seconds), int)
            self.assertGreaterEqual(seconds, 1)
            self.assertLess(seconds, native.VPP_TCP_DEFAULTS[name])


class StackSettingsTest(unittest.TestCase):
    def test_ntcp_receive_buckets_only_adds_65_128_above_64(self):
        self.assertEqual(list(native.NTCP_RECEIVE_BUCKETS),
                         ["0", "1", "2-3", "4-7", "8-15", "16-31", "32-64"])
        self.assertNotIn("65-128", native.NTCP_RECEIVE_BUCKETS)
        self.assertEqual(native.ntcp_receive_buckets(32), native.NTCP_RECEIVE_BUCKETS)
        self.assertEqual(native.ntcp_receive_buckets(64), native.NTCP_RECEIVE_BUCKETS)
        self.assertEqual(list(native.ntcp_receive_buckets(65)),
                         [*native.NTCP_RECEIVE_BUCKETS, "65-128"])
        self.assertEqual(native.ntcp_receive_buckets(128)["65-128"], (65, 128))

        base = shim(drives_service=10, clock_reads=10, polls_empty=5, received={"1": 2, "32-64": 3})
        self.assertEqual(list(native.shim_counts(base, "owner 0")["received_per_drive"]),
                         list(native.NTCP_RECEIVE_BUCKETS))
        wide = dict(base, received_per_drive=dict(base["received_per_drive"], **{"32-64": 2, "65-128": 1}))
        with self.assertRaisesRegex(stacks.StackError, "has not the buckets"):
            native.shim_counts(wide, "owner 0")
        with self.assertRaisesRegex(stacks.StackError, "has not the buckets"):
            native.shim_counts(base, "owner 0", work_budget_receive=128)
        parsed = native.shim_counts(wide, "owner 0", work_budget_receive=128)
        self.assertEqual(list(parsed["received_per_drive"]), list(native.NTCP_RECEIVE_BUCKETS_WIDE))
        self.assertEqual(parsed["received_per_drive"]["65-128"], 1)

        r7 = native.received_per_drive(100, base["received_per_drive"])
        self.assertEqual(list(r7["shares"]), list(native.NTCP_RECEIVE_BUCKETS))
        r8 = native.received_per_drive(200, wide["received_per_drive"])
        self.assertEqual(list(r8["shares"]), list(native.NTCP_RECEIVE_BUCKETS_WIDE))
        self.assertEqual(r8["shares"]["65-128"], 0.1)

        status = ntcp_status(finished(shim_counts=wide))
        status["settings"] = {"work_budget_receive": 128}
        self.assertEqual(native.receive_buffer_locks(status, TOKEN), {0: 0})

    def test_eal_device_and_check_eal_devices(self):
        pci = "0000:03:00.1"
        self.assertEqual(stacks.eal_device(pci, "mlx5_core", {}, include_nic_devargs=False), pci)
        self.assertEqual(stacks.eal_device(pci, "mlx5_core", {}, include_nic_devargs=True), f"{pci},dv_flow_en=1")
        self.assertEqual(stacks.eal_device(pci, "i40e", {}, include_nic_devargs=True), pci)
        switches = dict(txqs_min_inline=0, rxq_cqe_comp_en=0, sq_db_nc=1, batch=32)
        self.assertEqual(stacks.eal_device(pci, "mlx5_core", switches, include_nic_devargs=False),
                         f"{pci},txqs_min_inline=0,rxq_cqe_comp_en=0,sq_db_nc=1")
        self.assertEqual(stacks.eal_device(pci, "mlx5_core", switches, include_nic_devargs=True),
                         f"{pci},dv_flow_en=1,txqs_min_inline=0,rxq_cqe_comp_en=0,sq_db_nc=1")
        expected = f"{pci},dv_flow_en=1,txqs_min_inline=0"
        self.assertEqual(native.check_eal_devices(["-a", expected], pci, "test", driver="mlx5_core",
                                                  settings=dict(txqs_min_inline=0), include_nic_devargs=True),
                         expected)
        with self.assertRaisesRegex(stacks.StackError, "NIC's device arguments"):
            native.check_eal_devices(["-a", f"{pci},dv_flow_en=1"], pci, "test", driver="mlx5_core",
                                     settings=dict(txqs_min_inline=0), include_nic_devargs=True)

    def test_txqs_min_inline_values_and_types(self):
        for valid in (0, 8):
            self.assertEqual(
                stacks.validate_settings("ntcp", "masstree", False, dict(txqs_min_inline=valid), driver="mlx5_core"),
                dict(txqs_min_inline=valid),
            )
        for bad in (1, 7, -1, 9):
            with self.subTest(bad=bad), self.assertRaisesRegex(stacks.StackError, r"txqs_min_inline.*not one of 8, 0"):
                stacks.validate_settings("ntcp", "masstree", False, dict(txqs_min_inline=bad), driver="mlx5_core")
        for wrong_type in (True, False, "0", "8", 0.0):
            with self.subTest(wrong_type=wrong_type), \
                    self.assertRaisesRegex(stacks.StackError, r"txqs_min_inline.*not an integer"):
                stacks.validate_settings("ntcp", "masstree", False, dict(txqs_min_inline=wrong_type),
                                         driver="mlx5_core")

    def test_meta_json_matches_workloads_tuning_toml(self):
        try:
            import tomllib
        except ModuleNotFoundError:
            self.skipTest("tomllib requires Python 3.11+")
        root = Path(__file__).resolve().parents[2]
        tuning_dir = root / "workloads/tuning"
        meta = json.loads((root / "launch/stacks/meta.json").read_text())

        def parse_toml_default(raw, spec):
            if spec["type"] == "integer":
                if type(raw) is int:
                    return raw
                found = re.fullmatch(r"unset \((\d+)\)", raw)
                self.assertIsNotNone(found, f"cannot parse integer default from {raw!r}")
                return int(found.group(1))
            if raw in spec["values"]:
                return raw
            return raw.split()[0].lower()

        def check_domain(spec, trials, label):
            if "values" in spec:
                self.assertNotIn("min", spec, label)
                self.assertNotIn("max", spec, label)
                self.assertEqual(sorted(trials), sorted(spec["values"]), label)
            else:
                self.assertEqual(spec["type"], "integer", label)
                self.assertEqual((spec["min"], spec["max"]), (min(trials), max(trials)), label)

        mlx5_doc = tomllib.loads((tuning_dir / "mlx5.toml").read_text())
        mlx5_stacks_meta = sorted(
            f"{name}-fixed" if info["has_fixed"] else name
            for name, info in meta["stacks"].items() if info["mlx5"]
        )
        self.assertEqual(sorted(mlx5_doc["driver"]["stacks"]), mlx5_stacks_meta)
        self.assertEqual(set(mlx5_doc["settings"]), set(meta["mlx5_settings"]))
        self.assertEqual(meta["mlx5_settings"]["txqs_min_inline"]["values"], [8, 0])
        for name, spec in meta["mlx5_settings"].items():
            entry = mlx5_doc["settings"][name]
            default = parse_toml_default(entry["value"], spec)
            self.assertEqual(default, spec["default"], name)
            trials = [default, *entry["neighbors"]]
            check_domain(spec, trials, name)
            self.assertEqual(spec["driver"], "mlx5_core", name)
        self.assertEqual(meta["stacks"]["fstack"].get("mlx5_exclude"), ["rxq_cqe_comp_en"])
        self.assertEqual(mlx5_doc["settings"]["rxq_cqe_comp_en"]["value_by_stack"], {"fstack-fixed": 0})

        seen_files = {"mlx5.toml"}
        for stack in stacks.STACKS:
            info = meta["stacks"][stack]
            filename = f"{stack}-fixed.toml" if info["has_fixed"] else f"{stack}.toml"
            seen_files.add(filename)
            doc = tomllib.loads((tuning_dir / filename).read_text())
            self.assertEqual(doc["stack"]["name"], filename.removesuffix(".toml"))
            toml_settings = doc.get("settings", {})
            meta_settings = info["settings"]
            self.assertEqual(set(toml_settings), set(meta_settings), stack)
            for key, spec in meta_settings.items():
                entry = toml_settings[key]
                default = parse_toml_default(entry["value"], spec)
                trials = [default, *entry["neighbors"]]
                self.assertEqual(default, spec["default"], f"{stack}.{key}")
                check_domain(spec, trials, f"{stack}.{key}")
        self.assertEqual(seen_files, {p.name for p in tuning_dir.glob("*.toml")})


if __name__ == "__main__":
    unittest.main()
