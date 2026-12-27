"""The guest's case phase: VF identity, network, per-stack platform, daemons, the plugin lifecycle,
kernel-socket sampling, refusal handling and cleanup, against a fake guest kernel with real processes."""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from selftest.support import (CLIENT_IRQS, GUEST_KERNEL_BUFFERS, NTCP_INPUT, NTCP_MUX, NTCP_REV,
                              SERVER_IRQS, TESTS, FakeGuest, case_spec, guest_root, interrupts, mlx5_lines, mlx5_ring)

import case
import plugin
import stacks

CLEAN_EXIT = "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); "
LISTENER = (CLEAN_EXIT + "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(); "
            "print('ready', flush=True); time.sleep(600)")
NO_SOCKET = CLEAN_EXIT + "print('ready', flush=True); time.sleep(600)"


class FakePlugin(plugin.GuestPlugin):
    """A server from `code`, ready once it printed 'ready'."""

    def __init__(self, code=LISTENER, exit_code=None):
        self.code, self.exit_code, self.events = code, exit_code, []

    def prepare(self, ctx):
        self.events.append("prepare")

    def server(self, ctx):
        self.events.append("server")
        code = self.code if self.exit_code is None else f"import sys; print('two owners refused'); sys.exit({self.exit_code})"
        return plugin.Server([sys.executable, "-c", code], env=dict(FAKE="1"))

    def ready(self, ctx):
        return "ready" in ctx.server_output()

    def client(self, ctx):
        self.events.append("client")
        code, output = ctx.run(ctx.client_argv([sys.executable, "-c", "import time; time.sleep(0.6); print('done')"]),
                               "client", 30)
        return dict(code=code, output=output)

    def verdict(self, ctx, result):
        self.events.append("verdict")
        (ctx.out / "result.json").write_text(json.dumps(result))
        (ctx.top / "flamegraphs").mkdir(exist_ok=True)
        (ctx.top / "flamegraphs/v.svg").write_text("<svg/>")
        return [] if result["code"] == 0 else ["client failed"]

    def refusal(self, ctx, record):
        self.events.append("refusal")
        return []

    def cleanup(self, ctx):
        self.events.append("cleanup")


class CaseTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = guest_root(self.tmp / "root")
        self.out = self.tmp / "out"

    def guest(self, **kwargs):
        (self.out / "guest/logs").mkdir(parents=True, exist_ok=True)
        self.system = FakeGuest(self.root, self.out / "guest/logs", **kwargs)
        return self.system

    def run_case(self, spec, guest_plugin, system=None):
        runner = case.CaseRunner(spec, system or self.guest(), guest_plugin, self.out, sleep=lambda s: None)
        record = runner.run_case()
        self.assertEqual(json.loads((self.out / "guest/case.json").read_text())["passed"], record["passed"])
        return record

    def hugepages(self, stack):
        for size, count in stacks.HUGEPAGES[stack].items():
            (self.root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")


class ServeTest(CaseTestBase):
    def test_linux_case_lifecycle(self):
        fake = FakePlugin()
        record = self.run_case(case_spec("linux", 2), fake)
        self.assertTrue(record["passed"], record)
        self.assertEqual(fake.events, ["prepare", "server", "client", "verdict", "cleanup"])
        self.assertEqual(record["vfs"]["server"], dict(pci="0000:00:03.0", driver="mlx5_core", vendor="0x15b3",
                                                       device="0x101e", interface="enp0s3", mac="52:54:00:51:00:01"))
        self.assertEqual(record["vfs"]["client"]["interface"], "enp0s4")
        self.assertTrue(all(v > 0 for v in record["client_vf"]["delta"].values()))
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
        self.assertEqual(record["cleanup"], dict(passed=True, errors=[]))
        # the guest kernel's TCP buffer sizes, read at case start in a linux case too; no shim, no owners' sizes
        self.assertEqual(record["kernel_buffers"], GUEST_KERNEL_BUFFERS)
        self.assertNotIn("tcp_buffers", record)
        calls = self.system.calls
        self.assertIn(["ip", "link", "set", "enp0s4", "netns", case.CLIENT_NAMESPACE], calls)
        self.assertIn(["ip", "netns", "exec", case.CLIENT_NAMESPACE, "ethtool", "-L", "enp0s4", "combined", "7"], calls)
        self.assertIn(["ethtool", "-L", "enp0s3", "combined", "2"], calls)
        self.assertIn(["ip", "addr", "add", "127.0.0.1/24", "dev", "enp0s3"], calls)
        self.assertFalse([c for c in calls if c[:3] == ["ip", "addr", "del"]], "linux keeps its kernel address")
        self.assertIn(["ip", "netns", "del", case.CLIENT_NAMESPACE], calls)
        self.assertEqual((self.root / "proc/sys/net/ipv6/conf/enp0s3/disable_ipv6").read_text(), "1\n")
        self.assertTrue((self.out / "case/result.json").exists() and (self.out / "top/flamegraphs/v.svg").exists())

    def test_userspace_stack_loses_the_kernel_address_and_must_hold_no_kernel_socket(self):
        self.hugepages("iip")
        record = self.run_case(case_spec("iip", 1), FakePlugin(NO_SOCKET))
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["server_kernel_inet_sockets"], 0)
        calls = self.system.calls
        self.assertIn(["ip", "addr", "del", "127.0.0.1/24", "dev", "enp0s3"], calls)
        self.assertEqual([c[1] for c in calls if c[0] == "modprobe"], ["mlx5_core", *stacks.RDMA_MODULES])
        self.assertIn(["umount", str(self.root / "dev/hugepages")], calls)
        record = self.run_again(case_spec("iip", 1), FakePlugin(LISTENER))
        self.assertFalse(record["passed"])
        self.assertTrue(any("kernel INET sockets while serving" in p for p in record["problems"]), record["problems"])

    def run_again(self, spec, guest_plugin):
        shutil.rmtree(self.out)
        shutil.rmtree(self.root)
        self.root = guest_root(self.tmp / "root")
        self.hugepages(spec["case"]["stack"])
        return self.run_case(spec, guest_plugin)

    def test_a_plugin_restarts_its_server_during_the_client_phase(self):
        class Restarting(FakePlugin):
            def client(self, ctx):
                first = ctx.server.pid
                self.restarted = ctx.restart_server()
                while not self.ready(ctx):
                    pass
                self.pids = (first, ctx.server.pid)
                return super().client(ctx)

        fake = Restarting()
        record = self.run_case(case_spec("linux", 1), fake)
        self.assertTrue(record["passed"], record)
        self.assertEqual(fake.restarted, 0)
        self.assertNotEqual(*fake.pids)
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)

    def test_kernel_stack_without_kernel_sockets_fails(self):
        record = self.run_case(case_spec("linux", 1), FakePlugin(NO_SOCKET))
        self.assertFalse(record["passed"])
        self.assertIn("the linux server held no kernel INET socket while serving", record["problems"])

    def test_unmoved_counters_fail(self):
        record = self.run_case(case_spec("linux", 1), FakePlugin(), self.guest(counters_step=0))
        self.assertFalse(record["passed"])
        self.assertTrue(any("tx_packets did not grow" in p for p in record["problems"]))

    def test_server_exit_before_ready(self):
        record = self.run_case(case_spec("linux", 1), FakePlugin("import sys; print('bad config'); sys.exit(3)"))
        self.assertFalse(record["passed"])
        self.assertIn("exited (3) before it was ready", record["error"])
        self.assertIn("bad config", record["error"])
        self.assertTrue(record["cleanup"]["passed"])


class ClientRingTest(CaseTestBase):
    NS = ["ip", "netns", "exec", case.CLIENT_NAMESPACE]

    def test_every_case_sets_the_client_vfs_rx_rings_to_its_maximum_before_it_is_up(self):
        self.hugepages("iip")
        for stack, server in (("linux", LISTENER), ("iip", NO_SOCKET)):
            with self.subTest(stack=stack):
                self.out = self.tmp / f"out-{stack}"
                record = self.run_case(case_spec(stack, 2), FakePlugin(server))
                self.assertTrue(record["passed"], record)
                self.assertEqual(record["client_ring"], dict(queues=case.CLIENT_QUEUES, rx=8192, rx_max=8192,
                                                             rx_default=1024))
                calls = self.system.calls
                show = [*self.NS, "ethtool", "-g", "enp0s4"]
                first = calls.index([*self.NS, "ethtool", "-L", "enp0s4", "combined", str(case.CLIENT_QUEUES)])
                self.assertEqual(calls[first + 1:first + 4],
                                 [show, [*self.NS, "ethtool", "-G", "enp0s4", "rx", "8192"], show])
                self.assertGreater(calls.index(["ip", "-n", case.CLIENT_NAMESPACE, "link", "set", "enp0s4", "up"]),
                                   first + 3)
                # the server VF's ring is neither read nor set
                self.assertFalse([c for c in calls if "enp0s3" in c and {"-g", "-G"} & set(c)])

    def test_the_maximum_is_the_devices(self):
        record = self.run_case(case_spec("linux", 1), FakePlugin(), self.guest(ring=(4096, 512)))
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["client_ring"], dict(queues=case.CLIENT_QUEUES, rx=4096, rx_max=4096, rx_default=512))
        self.assertIn([*self.NS, "ethtool", "-G", "enp0s4", "rx", "4096"], self.system.calls)

    def test_a_ring_not_set_fails_the_case_before_its_server_starts(self):
        class Ignoring(FakeGuest):
            def call(self, argv, *args, **kwargs):
                return "" if "-G" in argv else super().call(argv, *args, **kwargs)

        (self.out / "guest/logs").mkdir(parents=True)
        for name, system, why in (
                ("ignored", Ignoring(self.root, self.out / "guest/logs"),
                 "client VF enp0s4: its RX ring is 1024 after ethtool -G rx 8192"),
                ("refused", self.guest(fail={"ethtool -G": "netlink error: Cannot allocate memory"}),
                 "netlink error: Cannot allocate memory"),
                ("unreadable", self.guest(fail={"ethtool -g": "netlink error: Operation not supported"}),
                 "netlink error: Operation not supported")):
            with self.subTest(name):
                fake = FakePlugin()
                record = self.run_case(case_spec("linux", 1), fake, system)
                self.assertFalse(record["passed"])
                self.assertIn(why, record["error"])
                self.assertNotIn("server", fake.events)
                self.assertNotIn("client_ring", record)
                self.assertTrue(record["cleanup"]["passed"], record["cleanup"])

    def test_a_bare_metal_sites_ports_keep_their_rings(self):
        # network() leaves a site to bare_network(): this runner has no client_ring() to call
        runner = SimpleNamespace(site={}, bare_network=lambda ports: ("bare", ports))
        self.assertEqual(case.CaseRunner.network(runner, {}), ("bare", {}))

    def test_the_rx_ring_as_ethtool_prints_it(self):
        self.assertEqual(case.rx_ring(mlx5_ring(8192, 1024)), (8192, 1024))
        # the mini and jumbo rings of a NIC that has them are not the RX ring
        self.assertEqual(case.rx_ring("Ring parameters for eth0:\nPre-set maximums:\nRX:\t\t\t2047\nRX Mini:\t\tn/a\n"
                                      "RX Jumbo:\t\t1023\nTX:\t\t\t511\nCurrent hardware settings:\nRX:\t\t\t200\n"
                                      "RX Mini:\t\tn/a\nRX Jumbo:\t\t100\nTX:\t\t\t511\n"), (2047, 200))
        for text in ("", mlx5_ring("n/a", 1024), mlx5_ring(8192, "n/a"),
                     mlx5_ring(8192, 1024).partition("Current")[0]):
            with self.subTest(text=text), self.assertRaisesRegex(case.Failure, "ethtool -g: no RX ring in"):
                case.rx_ring(text)


class ClientDropsTest(CaseTestBase):
    def test_the_client_phase_records_the_vfs_and_its_tcps_drops_never_judged(self):
        class Namespaced(FakeGuest):
            namespaced = []

            def in_namespace(self, namespace, argv):
                self.namespaced.append([namespace, *argv])
                return list(argv)

        (self.out / "guest/logs").mkdir(parents=True)
        # the VF ran out of buffers 5 times, its queue 0 failed 3 allocations
        system = Namespaced(self.root, self.out / "guest/logs",
                            ethtool=lambda read: dict(rx_out_of_buffer=5 * read, rx0_buff_alloc_err=3 * read))
        record = self.run_case(case_spec("linux", 1), FakePlugin(), system)
        self.assertTrue(record["passed"], record)
        vf = record["client_vf"]["ethtool"]
        # its own drops counted, its per-queue ones only among those that changed, the port's (PPCNT) not read
        self.assertEqual(vf["drops"], dict(rx_out_of_buffer=5, rx_discards_phy=None, tx_queue_dropped=0,
                                           rx_buff_alloc_err=0, rx_if_down_packets=0, rx_steer_missed_packets=0,
                                           rx_crc_errors_phy=None, rx_prio0_discards=None))
        self.assertEqual(list(vf["unread"]), ["rx_discards_phy", "rx_crc_errors_phy", "rx_prio0_discards"])
        for reason in vf["unread"].values():
            self.assertRegex(reason, r"^a port counter it lists but does not read: its rx_packets_phy is 0 after it "
                                     r"received [1-9]\d* frames \(mlx5: only the port's owner reads PPCNT\)$")
        self.assertEqual(sorted(vf["nonzero"]), ["rx0_buff_alloc_err", "rx0_packets", "rx_out_of_buffer", "rx_packets",
                                                 "rx_vport_unicast_packets", "tx_packets"])
        self.assertEqual(vf["nonzero"]["rx0_buff_alloc_err"], 3)
        tcp = record["client_tcp"]
        self.assertEqual((tcp["namespace"], list(tcp["drops"]), tcp["unread"]),
                         (case.CLIENT_NAMESPACE, list(case.TCP_DROPS), {}))
        self.assertTrue(all(value > 0 for value in tcp["drops"].values()), tcp)
        self.assertEqual(tcp["nonzero"]["TcpExtTCPTimeouts"], tcp["drops"]["TcpExtTCPTimeouts"])
        # read before and after the client phase, in the client namespace
        reads = [[case.CLIENT_NAMESPACE, "ethtool", "-S", "enp0s4"], [case.CLIENT_NAMESPACE, "nstat", "-a", "-s", "-z"]]
        self.assertEqual([argv for argv in system.namespaced if argv in reads], reads * 2)

    def test_a_port_that_reads_its_counters_records_them(self):
        record = self.run_case(case_spec("linux", 1), FakePlugin(), self.guest(
            ethtool=lambda read: dict(rx_packets_phy=100 + 50 * read, rx_discards_phy=2 * read)))
        self.assertTrue(record["passed"], record)
        vf = record["client_vf"]["ethtool"]
        self.assertEqual((vf["drops"]["rx_discards_phy"], vf["drops"]["rx_prio0_discards"], vf["unread"]), (2, 0, {}))

    def test_a_counter_not_listed_or_shown_is_absent_with_why_never_0(self):
        with mock.patch.object(case, "TCP_DROPS", (*case.TCP_DROPS, "TcpExtNone")):
            record = self.run_case(case_spec("linux", 1), FakePlugin(),
                                   self.guest(ethtool=lambda read: dict(rx_out_of_buffer=None)))
        self.assertTrue(record["passed"], record)
        vf, tcp = record["client_vf"]["ethtool"], record["client_tcp"]
        self.assertEqual((vf["drops"]["rx_out_of_buffer"], vf["unread"]["rx_out_of_buffer"]),
                         (None, "ethtool -S does not list it"))
        self.assertEqual((tcp["drops"]["TcpExtNone"], tcp["unread"]), (None, dict(TcpExtNone="nstat does not show it")))

    def test_a_failed_ethtool_fails_the_case_before_its_client_phase(self):
        fake = FakePlugin()
        record = self.run_case(case_spec("linux", 1), fake,
                               self.guest(fail={"ethtool -S": "no stats available"}))
        self.assertFalse(record["passed"])
        self.assertIn("no stats available", record["error"])
        self.assertNotIn("client", fake.events)
        self.assertNotIn("client_vf", record)

    def test_a_count_that_went_back_is_a_problem(self):
        record = self.run_case(case_spec("linux", 1), FakePlugin(),
                               self.guest(ethtool=lambda read: dict(rx_out_of_buffer=5 - 5 * read)))
        self.assertFalse(record["passed"])
        self.assertIn("client VF ethtool -S rx_out_of_buffer went back by 5", record["problems"])

    def test_a_bare_metal_site_reads_its_client_port_on_the_client_node(self):
        calls = []

        def call(argv, name, seconds):
            calls.append(argv)
            return "NIC statistics:\n     rx_packets: 3\n" if "ethtool" in argv else "TcpRetransSegs 1 0.0\n"
        runner = SimpleNamespace(site={}, system=SimpleNamespace(call=call),
                                 client=SimpleNamespace(wrap=lambda argv: ["client-run", *argv],
                                                        port=dict(interface="ens1f0")))
        self.assertEqual(case.CaseRunner.client_reads(runner),
                         dict(ethtool=dict(rx_packets=3), nstat=dict(TcpRetransSegs=1)))
        self.assertEqual(calls, [["client-run", "ethtool", "-S", "ens1f0"], ["client-run", "nstat", "-a", "-s", "-z"]])

    def test_ethtool_statistics(self):
        self.assertEqual(case.ethtool_stats("NIC statistics:\n     rx_packets: 3\n     rx0_xdp_drop: 0\n"),
                         dict(rx_packets=3, rx0_xdp_drop=0))
        with self.assertRaisesRegex(case.Failure, "ethtool -S: no NIC statistics"):
            case.ethtool_stats("")
        with self.assertRaisesRegex(case.Failure, "ethtool -S: unreadable line"):
            case.ethtool_stats("NIC statistics:\n     rx_packets: -\n")


# A server that keeps ntcp's status file as the shim does (stacks/ntcp/src/status.rs): its owners
# listen one after another (the last only after `late` seconds, or never), each with backlog 128, answer counter snapshot
# requests with FAKE_COUNTERS (unless FAKE_ANSWER is 0), and at SIGTERM each finishes with FAKE_COUNTERS
# updated by FAKE_FINAL.
NTCP_SERVER = """
import json, os, signal, sys, time
config = json.load(open(os.environ["NTCP_MUX_CONFIG"]))
owners, port, late = config["owners"], int(os.environ["FAKE_PORT"]), float(os.environ["FAKE_LATE"])
counters = json.loads(os.environ["FAKE_COUNTERS"])
final = dict(counters, **json.loads(os.environ["FAKE_FINAL"]))
answer = os.environ["FAKE_ANSWER"] == "1"
# No flush mode since the hybrid flush's retirement; FAKE_FLUSH names one, as a shim from before it.
flush = os.environ.get("FAKE_FLUSH")
# The EAL lcores the shim takes from its configuration, unless FAKE_LCORES overrides them.
lcores = os.environ.get("FAKE_LCORES") or config.get("lcores", "main")
# Whether the shim's pushes autocork, from its configuration, unless FAKE_AUTOCORKING ("0", "1") overrides it.
autocorking = os.environ["FAKE_AUTOCORKING"] == "1" if os.environ.get("FAKE_AUTOCORKING") else \
    config.get("autocorking", True)
# The residence diagnostic the shim takes from its configuration, unless FAKE_RESIDENCE ("0", "1") overrides it:
# its settings in the header and each owner's record in its shim counts, of FAKE_RESIDENCE_SAMPLES samples.
residence = os.environ.get("FAKE_RESIDENCE", "") == "1" if os.environ.get("FAKE_RESIDENCE") else \
    config.get("residence", False)
samples = int(os.environ.get("FAKE_RESIDENCE_SAMPLES") or 2)
record = dict(rx_timestamps=dict(supported=True, queue_enabled=True),
              counts=dict({name: 0 for name in ("responses", "samples", "unsplit", "stamped_in_pickup",
                                                "ahead_unknown", "samples_flush", "samples_service", "tx_blocked",
                                                "stamped_reads", "unstamped_reads", "uncalibrated_reads",
                                                "coalesced_reads", "continuation_writes", "capacity_writes",
                                                "partial_writes", "open_writes", "cancelled", "closed",
                                                "closed_events", "unmatched", "negative", "calibrations",
                                                "calibration_rejected", "clock_errors")},
                          responses=samples, samples=samples, samples_flush=samples, stamped_reads=samples,
                          calibrations=20),
              fit=dict(rate_ns_per_tick=0.8, residual_rms_ns=9.0, max_residual_ns=20.0, rate_stderr=1e-9, inliers=16,
                       outliers=0, samples=16),
              bucket_scheme="ns: one bucket per value below 16, then 8 per power of two; keys are lower bounds",
              tick_ns=5_000_000_000,
              histograms=dict(lower_ns={"9216": samples} if samples else {},
                              upper_ns={"11264": samples} if samples else {},
                              deferral_ns={"512": samples} if samples else {},
                              pickup_ns={"1024": samples} if samples else {},
                              in_owner_ns={"7680": samples} if samples else {}),
              ahead=dict(columns="requests: ...", by_lower_ns={"9216": {"1": samples}} if samples else {}),
              drives=dict(idle_ns={"512": 40}, rx_ns={"4096": samples} if samples else {}, flush_ns={},
                          longest=dict(idle=dict(ns=560, tick_ns=4_000_000_000),
                                       rx=dict(ns=4100, tick_ns=4_500_000_000) if samples else None, flush=None)))
members = [dict(owner=i, address=config["address"], state="waiting", max_buffer_bytes=None, buffer_floor=None,
                buffers=None, tcp_segmentation=None, rx_frame_budget=None, listening=[], backlogs={}, counters=None, refusals=None,
                shim=None, snapshot=None)
           for i in range(owners)]
# Each owner's buffer sizes once it runs: ntcp 0947bc8's NetworkConfig::new, send tuned up to 4 MiB, receive up
# to 32 MiB.
buffers = dict(send=dict(min=4096, initial=65536, max=4 << 20, tuned=True),
               receive=dict(min=4096, initial=65536, max=32 << 20, tuned=True), window_scale=10)
shim = dict(epoll_waits=3, empty_epoll_waits=1, aborts=0,
            wait_ns=900, spin_ns=600, clock_reads=13, drives_flush=4, drives_service=5, polls_empty=2, run_ns=1000,
            send_buffer_locks=0, receive_buffer_locks=int(os.environ.get("FAKE_RECEIVE_LOCKS", "0")),
            buffer_refusals=0, readable_after_flush_only=0, accepted_nodelay=1, accepted_nagle=0,
            connected_nodelay=0, connected_nagle=0, nodelay_calls=1, nodelay_failures=0,
            connections=dict(open=1, nagle=0, listed=[dict(local="198.18.0.1:7007", peer="198.18.0.2:40000",
                                                           nodelay=True)]),
            events_per_wait={"1": 2, "2": 0, "3": 0, "4": 1, "5-8": 0, "9-16": 0, "17+": 0},
            received_per_drive={"0": 2, "1": 1, "2-3": 1, "4-7": 0, "8-15": 0, "16-31": 0, "32-64": 0},
            transmitted_per_flush_drive=dict.fromkeys([*map(str, range(9)), "9-16", "17-32", "33-64", "65-128",
                                                       "129+"], 0),
            transmitted_per_service_drive=dict.fromkeys([*map(str, range(9)), "9-16", "17-32", "33-64", "65-128",
                                                         "129+"], 0),
            write_bytes=dict.fromkeys(["0", *(f"{1 << (k - 1)}-{(1 << k) - 1}" for k in range(1, 21)), "1048576+"], 0),
            write_slices=dict.fromkeys(["0", "1", "2", "3", "4", "5-8", "9-16", "17+"], 0))
if residence:
    shim["residence"] = record
# Keys sorted, as the shim's serde_json writes them.
refusals = dict(eaddrnotavail=0, emfile=0, enomem=0)
# The memory the shim sizes its owners' buffers from, a test's cap (FAKE_MEMORY's; no configuration names one), and
# tcp_init_mem's thresholds of it (in 4 KiB pages: limit / 16, low 3/4 of it, max twice low); without one, ntcp's
# defaults.
memory_bytes = int(os.environ.get("FAKE_MEMORY") or 0) or None
if memory_bytes is None:
    group = dict(low=134_217_728, pressure=178_956_970, max=268_435_456, batch_bytes=1 << 20)
else:
    limit = memory_bytes // 4096 // 16
    group = dict(low=limit // 4 * 3 * 4096, pressure=limit * 4096, max=limit // 4 * 6 * 4096, batch_bytes=1 << 20)
build = dict(profile="release", opt_level="3", debug=False, debug_level="0", debug_assertions=False)
# The guest kernel's rmem_max and wmem_max (the fake guest root's, selftest.support.GUEST_KERNEL_BUFFERS) read
# from /proc, unless FAKE_RMEM_MAX names another rmem_max.
socket_buffers = dict(rmem_max=int(os.environ.get("FAKE_RMEM_MAX", "212992")), wmem_max=212992, source="proc",
                      min_rcvbuf=2304, min_sndbuf=4608, scaling_ratio=128)
# The port's device counters as the status writer last read them with snapshot answers (none before).
port_read = None
def write():
    status = dict(schema="ntcp-mux-status-v5", address=config["address"], owners=owners, threads=owners,
                  port=dict(since_start=dict(snapshot=port_read, finish=None)),
                  steering=dict(mode="rss"), tso=dict(requested=True, active=False),
                  checksum_offload=dict(requested=True, rx=True, tx=False), mbufs_per_queue=16383, build=build,
                  timer_wheel=dict(preset="datacenter", tick_ns=1024, slots=64, levels=13, coverage_ns=63 << 46),
                  lcores=lcores, autocorking=autocorking, max_connections_per_owner=config["max_connections"],
                  memory_bytes=memory_bytes, memory_source="ntcp" if memory_bytes is None else "test",
                  buffer_memory=group,
                  socket_buffers=socket_buffers, members=members)
    if flush:
        status["flush"] = flush
    if residence:
        status["residence"] = dict(tx_timestamp_phases=8, rx_timestamp_ranges=8, calibration_period_ns=100000000,
                                   calibration_window=16, calibration_reads=3, emissions=1024)
    with open(config["status"] + ".tmp", "w") as f:
        json.dump(status, f)
    os.replace(config["status"] + ".tmp", config["status"])
def stop(*_):
    for m in members:
        m.update(state="finished", listening=[], backlogs={}, counters=final, refusals=refusals,
                 shim=shim)
    write()
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
write()
for m in members:
    m.update(state="running", max_buffer_bytes=group["max"], buffer_floor=1 << 20, buffers=buffers,
             rx_frame_budget=11775)
for m in members[:-1]:
    m.update(listening=[port], backlogs={str(port): 128})
write()
print("ready", flush=True)
start, request = time.monotonic(), config["status"] + ".snapshot"
while True:
    if 0 <= late <= time.monotonic() - start and not members[-1]["listening"]:
        members[-1].update(listening=[port], backlogs={str(port): 128})
        write()
    if answer and os.path.exists(request):
        token = open(request).read().strip()
        if any((m["snapshot"] or {}).get("token") != token for m in members):
            for m in members:
                m["snapshot"] = dict(token=token, counters=counters, refusals=refusals, shim=shim)
            port_read = dict(token=token, rx_nombuf=5, rx_missed=6)
            write()
    time.sleep(0.01)
"""
COUNTERS = dict(received=10, transmitted=10, discarded=0, backend_backpressure=0, handed_off=1,
                handoffs_received=1, handoffs_dropped=0, redirected=0, redirects_dropped=0, listen_overflows=0,
                listen_drops=0, time_wait_connections=4, time_wait_overflows=0, segmented=0, segmentation_refused=0,
                retained_input=0, memory_throttled_writes=0, buffer_bytes=4096, memory_pressure=False,
                memory_pressures=0, memory_pressure_us=0, memory_refused_opens=0, memory_refused_growths=0,
                ledger_split_refusals=0, tcp_checksum_errors=0, ip_header_errors=0,
                drops={name: 0 for name in case.stack_native.NTCP_DROP_REASONS}, drop_events_lost=0,
                tx_nombuf=1, autocorked=0, out_segments=10,
                **{name: 0 for name in (*case.stack_native.LOSS_COUNTERS,
                                        *case.stack_native.RECEIVE_MEMORY_COUNTERS,
                                        *case.stack_native.RX_FRAME_COUNTERS,
                                        *case.stack_native.ICMP_COUNTERS)})


class NtcpStatusTest(CaseTestBase):
    """ntcp's status file: the server is ready once every owner listens, its counters are recorded and judged."""

    class Probing(FakePlugin):
        def __init__(self, code=None):
            super().__init__(code or NTCP_SERVER)
            self.unserved_at_probe = []

        def ready(self, ctx):
            status = case.stack_native.server_status(ctx.native)
            self.unserved_at_probe.append(None if status is None else case.stack_native.unserved(status, ctx.ports))
            return super().ready(ctx)

    def run_ntcp(self, guest_plugin, late=0.3, budget=None, final=None, answer=True, diagnostic=None, flush="",
                 lcores="", memory="", requirements=(), rmem_max="212992", receive_locks="0",
                 residence="", samples="", autocorking="", **counters):
        self.hugepages("ntcp")
        fake = dict(FAKE_PORT="7007", FAKE_LATE=str(late), FAKE_COUNTERS=json.dumps(dict(COUNTERS, **counters)),
                    FAKE_FINAL=json.dumps(final or {}), FAKE_ANSWER="1" if answer else "0", FAKE_FLUSH=flush,
                    FAKE_LCORES=lcores, FAKE_MEMORY=str(memory),
                    FAKE_RMEM_MAX=str(rmem_max), FAKE_RECEIVE_LOCKS=str(receive_locks),
                    FAKE_RESIDENCE=residence, FAKE_RESIDENCE_SAMPLES=str(samples), FAKE_AUTOCORKING=autocorking)
        os.environ.update(fake)
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in fake])
        spec = case_spec("ntcp", 4, ports=(7007,), budget=budget, requirements=requirements)
        if diagnostic:
            spec["case"]["diagnostic"] = diagnostic
        return self.run_case(spec, guest_plugin)

    def test_an_ntcp_case_without_its_ntcp_revision_fails(self):
        self.hugepages("ntcp")
        for rev in (None, "", "b03d72a", NTCP_REV.upper()):
            with self.subTest(rev=rev):
                spec = case_spec("ntcp", 4, ports=(7007,))
                if rev is None:
                    del spec["case"]["ntcp_rev"]
                else:
                    spec["case"]["ntcp_rev"] = rev
                fake = FakePlugin()
                record = self.run_case(spec, fake)
                self.assertFalse(record["passed"])
                self.assertIn(f"the ntcp case's spec names no ntcp revision (ntcp_rev {rev!r})", record["error"])
                # before the server
                self.assertNotIn("server", fake.events)

    def test_an_ntcp_case_without_its_ntcp_input_fails(self):
        self.hugepages("ntcp")
        for source in (None, "", "path:/x", 7):
            with self.subTest(source=source):
                spec = case_spec("ntcp", 4, ports=(7007,))
                if source is None:
                    del spec["case"]["ntcp_input"]
                else:
                    spec["case"]["ntcp_input"] = source
                fake = FakePlugin()
                record = self.run_case(spec, fake)
                self.assertFalse(record["passed"])
                self.assertIn(f"the ntcp case's spec names no ntcp input (ntcp_input {source!r})", record["error"])
                self.assertNotIn("server", fake.events)

    def test_an_ntcp_case_without_the_shim_of_its_backendlibs_fails(self):
        self.hugepages("ntcp")
        other = dict(NTCP_MUX, path=NTCP_MUX["path"].replace("m" * 32, "o" * 32))
        for shim in (None, dict(NTCP_MUX, commit="7e26e26"), dict(NTCP_MUX, dirty=None), other,
                     dict(NTCP_MUX, extra=1)):
            with self.subTest(shim=shim):
                spec = case_spec("ntcp", 4, ports=(7007,))
                if shim is None:
                    del spec["case"]["ntcp_mux"]
                else:
                    spec["case"]["ntcp_mux"] = shim
                fake = FakePlugin()
                record = self.run_case(spec, fake)
                self.assertFalse(record["passed"])
                self.assertIn(f"the ntcp case's spec names not the shim of its backendLibs {NTCP_MUX['path']!r} "
                              f"(ntcp_mux {shim!r})", record["error"])
                self.assertNotIn("server", fake.events)

    def test_ready_only_once_every_owner_listens_and_the_counters_are_recorded(self):
        fake = self.Probing()
        record = self.run_ntcp(fake)
        self.assertTrue(record["passed"], record)
        # the server prints 'ready', which the plugin's probe takes, before its last owner listens, 0.3 s
        # later: only the status file held the case back until every owner served the port
        self.assertEqual(fake.unserved_at_probe[-1], [])
        self.assertGreaterEqual(record["steps"]["ready"], 0.3)
        status = record["server_status"]
        self.assertTrue(status["written"])
        self.assertEqual([m["counters"] for m in status["status"]["members"]], [COUNTERS] * 4)
        self.assertEqual(record["known_limitations"], list(stacks.KNOWN_LIMITATIONS["ntcp"]))
        # the ntcp revision the case was built from (the run's sources)
        self.assertEqual(record["native"]["ntcp_rev"], NTCP_REV)
        # and the flake input it was taken from
        self.assertEqual(record["native"]["ntcp_input"], NTCP_INPUT)
        # and the shim it ran: the variant's backendLibs and the stackbench commit it was built from
        self.assertEqual(record["native"]["ntcp_mux"], NTCP_MUX)
        self.assertEqual(record["tso"], dict(requested=True, active=False, owners={str(o): False for o in range(4)}))
        # the port's TCP checksum offload and each owner's checksum counters at the snapshot, only recorded
        self.assertEqual(record["checksum_offload"], dict(
            requested=True, rx=True, tx=False,
            owners={str(o): dict(tcp_checksum_errors=0, ip_header_errors=0) for o in range(4)}))
        # each owner's discards by reason at the snapshot, and what its discarded counts, only recorded
        self.assertEqual(record["discarded_definition"], "drops.total")
        none = dict(reasons={}, total=0, events_lost=0)
        self.assertEqual(record["drops"], dict(owners={str(o): none for o in range(4)}, summed=none))
        # the port's mbufs per queue, and its buffer shortages at the snapshot: the port's once, read with it
        # (port.since_start.snapshot), never summed; each owner's tx_nombuf and their sum
        self.assertEqual(record["mbufs_per_queue"], 16383)
        # each owner's frame budget F as it started, the received frames its Network may hold by reference
        self.assertEqual(record["rx_frame_budget"], {str(o): 11775 for o in range(4)})
        self.assertEqual(record["timer_wheel"], dict(preset="datacenter", tick_ns=1024, slots=64, levels=13,
                                                     coverage_ns=63 << 46))
        self.assertEqual(record["buffer_shortages"], dict(
            port=dict(rx_nombuf=5, rx_missed=6),
            owners={str(o): dict(tx_nombuf=1) for o in range(4)}, tx_nombuf=4))
        self.assertEqual(record["deviations"], [])
        # the owners keep ntcp's default buffer memory: the configuration names none
        self.assertNotIn("memory", record["native"])
        config = json.loads(Path(record["native"]["env"]["NTCP_MUX_CONFIG"]).read_text())
        self.assertNotIn("memory_bytes", config)
        memory = record["buffer_memory"]
        self.assertEqual((memory["memory_bytes"], memory["memory_source"]), (None, "ntcp"))
        self.assertEqual((memory["max"], memory["batch_bytes"]), (268_435_456, 1 << 20))
        self.assertEqual(memory["floors"], {str(o): 1 << 20 for o in range(4)})
        # the guest kernel's TCP buffer sizes, read at case start, and each owner's beside them
        self.assertEqual(record["kernel_buffers"], GUEST_KERNEL_BUFFERS)
        sizes = dict(send=dict(min=4096, initial=65536, max=4 << 20, tuned=True),
                     receive=dict(min=4096, initial=65536, max=32 << 20, tuned=True), window_scale=10)
        self.assertEqual(record["tcp_buffers"], dict(owners={str(o): sizes for o in range(4)}, differences=[
            dict(direction="send", ntcp=[4096, 65536, 4 << 20], kernel=[4096, 16384, 4194304],
                 owners=["0", "1", "2", "3"]),
            dict(direction="receive", ntcp=[4096, 65536, 32 << 20], kernel=[4096, 131072, 6291456],
                 owners=["0", "1", "2", "3"])]))
        # the group's memory counters once, the owners' own summed
        self.assertEqual(record["memory"], dict(
            group=dict(memory_pressure=False, memory_pressures=0, memory_pressure_us=0, memory_pressure_us_spread=0),
            members=dict(buffer_bytes=4 * 4096, memory_throttled_writes=0, memory_refused_opens=0,
                         memory_refused_growths=0, ledger_split_refusals=0), notes=[]))
        # the owners' counters were asked for before the server was stopped, and every owner answered
        snapshot = record["counter_snapshot"]
        self.assertEqual((snapshot["token"], snapshot["unanswered"]), (f"{record['name']}-before-stop", []))
        self.assertLess(list(record["steps"]).index("snapshot"), list(record["steps"]).index("stop"))
        self.assertEqual([m["snapshot"]["counters"] for m in status["status"]["members"]], [COUNTERS] * 4)
        # each owner's listen backlog, which the status names only while the owners run
        self.assertEqual(record["listen_backlogs"], {str(owner): {"7007": 128} for owner in range(4)})
        self.assertEqual({str(m["backlogs"]) for m in status["status"]["members"]}, {"{}"})
        self.assertEqual(record["shim_build"], dict(profile="release", opt_level="3", debug=False, debug_level="0",
                                                    debug_assertions=False))

    def test_the_owner_residence_diagnostic_configures_the_shim_and_records_each_owners_residence(self):
        name = stacks.NTCP_OWNER_RESIDENCE
        record = self.run_ntcp(self.Probing(), late=0, diagnostic=name)
        self.assertTrue(record["passed"], record)
        self.assertEqual((record["diagnostic"], record["native"]["diagnostic"], record["native"]["residence"]),
                         (name, name, True))
        self.assertTrue(json.loads(Path(record["native"]["env"]["NTCP_MUX_CONFIG"]).read_text())["residence"])
        # it lifts no known limitation, and autocorks
        self.assertEqual(record["known_limitations"], list(stacks.KNOWN_LIMITATIONS["ntcp"]))
        self.assertTrue(record["native"]["autocorking"])
        residence = record["residence"]
        self.assertEqual(residence["diagnostic"], name)
        self.assertEqual(sorted(residence["owners"]), ["0", "1", "2", "3"])
        self.assertEqual(residence["summed"]["counts"]["samples"], 8)
        self.assertEqual(residence["summed"]["quantiles"]["lower_ns"], dict(p50_ns=10240, p99_ns=10240))
        self.assertEqual(residence["summed"]["quantiles"]["upper_ns"], dict(p50_ns=12288, p99_ns=12288))
        self.assertEqual(residence["owners"]["2"]["fit"]["rate_ns_per_tick"], 0.8)
        # the pickup split, the requests served ahead and the drives, per owner and summed
        self.assertEqual(residence["summed"]["histograms"]["pickup_ns"], {1024: 8})
        self.assertEqual(residence["summed"]["ahead"]["above_p99"],
                         dict(from_lower_ns=9216, columns={1: 8}, samples=8, mean=1.0))
        self.assertEqual(residence["summed"]["drives"]["idle"]["count"], 160)
        self.assertEqual(residence["owners"]["0"]["longest"]["rx"], dict(ns=4100, tick_ns=4_500_000_000))
        self.assertEqual(residence["owners"]["0"]["tick_ns"], 5_000_000_000)

    def test_an_owner_residence_case_without_a_sample_fails(self):
        record = self.run_ntcp(self.Probing(), late=0, diagnostic=stacks.NTCP_OWNER_RESIDENCE, samples=0)
        self.assertFalse(record["passed"])
        self.assertIn(f"the {stacks.NTCP_OWNER_RESIDENCE} diagnostic recorded no sample", record["problems"])
        self.assertEqual(record["residence"]["summed"]["counts"]["samples"], 0)

    def test_a_residence_the_configuration_did_not_ask_for_fails_the_case(self):
        record = self.run_ntcp(self.Probing(), late=0, residence="1")
        self.assertFalse(record["passed"])
        self.assertIn("ntcp's status holds a residence record (ntcp owner 0, ntcp owner 1, ntcp owner 2, ntcp owner 3), "
                      "the configuration names none", record["problems"])
        self.assertNotIn("residence", record)

    def test_a_shim_that_did_not_take_the_residence_fails_the_case(self):
        record = self.run_ntcp(self.Probing(), late=0, diagnostic=stacks.NTCP_OWNER_RESIDENCE, residence="0")
        self.assertFalse(record["passed"])
        self.assertIn("ntcp owner 0's snapshot: no residence record (None)", record["error"])

    def test_a_baseline_case_names_no_diagnostic_and_no_flush_mode(self):
        record = self.run_ntcp(self.Probing(), late=0)
        self.assertTrue(record["passed"], record)
        self.assertIsNone(record["diagnostic"])
        self.assertNotIn("flush", record["native"])
        self.assertNotIn("flush", record["server_status"]["status"])
        self.assertEqual((record["native"]["lcores"], record["server_status"]["status"]["lcores"]), ("main", "main"))

    def test_owners_on_eal_lcores_configures_an_lcore_per_owner(self):
        record = self.run_ntcp(self.Probing(), late=0, requirements=(stacks.OWNERS_ON_EAL_LCORES,))
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["native"]["lcores"], "owners")
        self.assertEqual(record["server_status"]["status"]["lcores"], "owners")

    def test_a_shim_that_did_not_take_the_eal_lcores_fails_the_case(self):
        record = self.run_ntcp(self.Probing(), late=0, lcores="main", requirements=(stacks.OWNERS_ON_EAL_LCORES,))
        self.assertFalse(record["passed"])
        self.assertIn("ntcp's status names EAL lcores 'main', the configuration 'owners'", record["problems"])

    def test_a_no_autocork_case_records_it(self):
        record = self.run_ntcp(self.Probing(), late=0, diagnostic=stacks.NTCP_NO_AUTOCORK)
        self.assertTrue(record["passed"], record.get("problems"))
        self.assertEqual((record["native"]["autocorking"], record["server_status"]["status"]["autocorking"]),
                         (False, False))

    def test_a_default_case_autocorks(self):
        record = self.run_ntcp(self.Probing(), late=0)
        self.assertTrue(record["passed"], record.get("problems"))
        self.assertEqual((record["native"]["autocorking"], record["server_status"]["status"]["autocorking"]),
                         (True, True))

    def test_a_shim_that_autocorks_in_a_no_autocork_case_fails_it(self):
        record = self.run_ntcp(self.Probing(), late=0, diagnostic=stacks.NTCP_NO_AUTOCORK, autocorking="1")
        self.assertFalse(record["passed"])
        self.assertIn("ntcp's status names autocorking True, the configuration False", record["problems"])

    def test_an_autocorked_push_in_a_no_autocork_case_fails_it(self):
        record = self.run_ntcp(self.Probing(), late=0, diagnostic=stacks.NTCP_NO_AUTOCORK, autocorked=2)
        self.assertFalse(record["passed"])
        self.assertNotIn("error", record)
        self.assertIn("ntcp owner 0: 2 pushes autocorked with autocorking off", record["problems"])

    def test_a_shim_from_before_the_flush_retirement_fails_the_case(self):
        record = self.run_ntcp(self.Probing(), late=0, flush="deferred")
        self.assertFalse(record["passed"])
        self.assertIn("ntcp's status names flush mode 'deferred': a shim from before the hybrid flush's retirement",
                      record["problems"])

    def test_a_diagnostic_of_another_stack_is_refused(self):
        spec = case_spec("linux", 1)
        spec["case"]["diagnostic"] = stacks.NTCP_NO_AUTOCORK
        with self.assertRaisesRegex(stacks.StackError, "changes ntcp only, not linux"):
            self.run_case(spec, FakePlugin())

    def test_drops_of_the_shutdown_alone_are_recorded_and_pass(self):
        record = self.run_ntcp(self.Probing(), late=0, final=dict(handoffs_dropped=3))
        self.assertTrue(record["passed"], record)
        members = record["server_status"]["status"]["members"]
        self.assertEqual({m["counters"]["handoffs_dropped"] for m in members}, {3})
        self.assertEqual({m["snapshot"]["counters"]["handoffs_dropped"] for m in members}, {0})

    DROPS = dict(COUNTERS["drops"], NO_SOCKET=2, TCP_RESET=1, TCP_LISTEN_OVERFLOW=4)

    def test_discards_by_reason_are_recorded_never_judged(self):
        record = self.run_ntcp(self.Probing(), late=0, drops=self.DROPS, discarded=7, drop_events_lost=5)
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["problems"], [])
        self.assertEqual(record["deviations"], [])
        owner = dict(reasons=dict(NO_SOCKET=2, TCP_RESET=1, TCP_LISTEN_OVERFLOW=4), total=7, events_lost=5)
        self.assertEqual(record["drops"], dict(owners={str(o): owner for o in range(4)},
                                               summed=dict(reasons=dict(NO_SOCKET=8, TCP_RESET=4,
                                                                        TCP_LISTEN_OVERFLOW=16),
                                                           total=28, events_lost=20)))

    def test_drops_that_do_not_sum_to_discarded_are_no_status_of_this_shim(self):
        record = self.run_ntcp(self.Probing(), late=0, drops=self.DROPS, discarded=6)
        self.assertFalse(record["passed"])
        self.assertIn("ntcp owner 0's counter snapshot: the drops sum to 7, discarded is 6", record["error"])

    def test_a_snapshot_without_drops_is_refused(self):
        # a shim before ntcp fb2ae25
        record = self.run_ntcp(self.Probing(), late=0, drops=None)
        self.assertFalse(record["passed"])
        self.assertIn("drops does not name ntcp's 70 drop reasons", record["error"])

    def test_owners_that_do_not_answer_the_snapshot_fail_the_case(self):
        with mock.patch.object(case.stack_native, "NTCP_SNAPSHOT_SECONDS", 0.5):
            record = self.run_ntcp(self.Probing(), late=0, answer=False)
        self.assertFalse(record["passed"])
        self.assertEqual(record["counter_snapshot"]["unanswered"], [0, 1, 2, 3])
        self.assertGreaterEqual(record["counter_snapshot"]["seconds"], 0.5)
        for owner in range(4):
            self.assertIn(f"ntcp owner {owner} did not answer the counter snapshot", record["problems"])

    def test_time_wait_overflows_are_recorded_deviations_that_pass(self):
        record = self.run_ntcp(self.Probing(), late=0, time_wait_overflows=7, segmented=40)
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["deviations"], [dict(stack="ntcp", owner=o, counter="time_wait_overflows", value=7)
                                                for o in range(4)])

    def test_memory_pressure_refused_growths_and_ledger_splits_are_recorded_deviations_that_pass(self):
        record = self.run_ntcp(self.Probing(), late=0, memory_pressures=2, memory_refused_growths=9,
                               ledger_split_refusals=5, memory_pressure=True)
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["deviations"], [dict(stack="ntcp", owner=o, counter=name, value=value)
                                                for o in range(4) for name, value in (("memory_refused_growths", 9),
                                                                                      ("ledger_split_refusals", 5))]
                         + [dict(stack="ntcp", scope="group", counter="memory_pressures", value=2)])
        # the group's entries once, not summed over the owners
        self.assertEqual(record["memory"]["group"]["memory_pressures"], 2)
        self.assertEqual(record["memory"]["members"]["memory_refused_growths"], 4 * 9)
        self.assertEqual(record["memory"]["members"]["ledger_split_refusals"], 4 * 5)

    def test_the_shims_socket_buffers_are_the_guest_kernels_and_a_locked_receive_buffer_is_a_deviation(self):
        record = self.run_ntcp(self.Probing(), late=0, receive_locks=3)
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["socket_buffers"], dict(rmem_max=212992, wmem_max=212992, source="proc",
                                                        min_rcvbuf=2304, min_sndbuf=4608, scaling_ratio=128))
        [deviation] = record["deviations"]
        self.assertEqual((deviation["kind"], deviation["sockets"]), (stacks.native.SCALING_RATIO_DEVIATION, 4 * 3))
        self.assertIn("tcp_input.c:255-287", deviation["why"])

    def test_no_locked_receive_buffer_is_no_deviation(self):
        # negative control of the deviation above
        record = self.run_ntcp(self.Probing(), late=0)
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["deviations"], [])

    def test_a_shim_whose_rmem_max_is_not_the_guest_kernels_fails_the_case(self):
        record = self.run_ntcp(self.Probing(), late=0, rmem_max=4 << 20)
        self.assertFalse(record["passed"])
        self.assertIn(f"ntcp's status names rmem_max {4 << 20}, the guest kernel's is 212992", record["problems"])

    def test_a_shim_that_sized_its_memory_from_memory_bytes_fails_the_case(self):
        record = self.run_ntcp(self.Probing(), late=0, memory=1 << 30)
        self.assertFalse(record["passed"])
        self.assertIn(f"ntcp's status names memory_bytes {1 << 30}, the configuration none (ntcp's default buffer "
                      "memory)", record["problems"])

    def test_listen_overflows_alone_are_recorded_and_pass(self):
        # a handshake's last ACK a full accept queue held back (ntcp e5f309e) is an overflow; listen_drops,
        # which counts it too, is what fails a case
        record = self.run_ntcp(self.Probing(), late=0, listen_overflows=3)
        self.assertTrue(record["passed"], record)
        members = record["server_status"]["status"]["members"]
        self.assertEqual({m["snapshot"]["counters"]["listen_overflows"] for m in members}, {3})
        self.assertEqual(record["deviations"], [])

    def test_dropped_handoffs_redirects_listen_drops_and_memory_refusals_fail_the_case(self):
        record = self.run_ntcp(self.Probing(), late=0, handoffs_dropped=2, listen_drops=1, redirects_dropped=3,
                               memory_throttled_writes=5, memory_refused_opens=6)
        self.assertFalse(record["passed"])
        for owner in range(4):
            self.assertIn(f"ntcp owner {owner}: memory_throttled_writes = 5", record["problems"])
            self.assertIn(f"ntcp owner {owner}: memory_refused_opens = 6", record["problems"])
            self.assertIn(f"ntcp owner {owner}: handoffs_dropped = 2", record["problems"])
            self.assertIn(f"ntcp owner {owner}: listen_drops = 1", record["problems"])
            self.assertIn(f"ntcp owner {owner}: redirects_dropped = 3", record["problems"])

    def test_an_owner_that_never_listens_is_never_ready(self):
        record = self.run_ntcp(self.Probing(), late=-1, budget=dict(ready=1, client=30, stop=10, refuse=10))
        self.assertFalse(record["passed"])
        self.assertIn("not ready in 1 s; owner 3 does not listen on 7007", record["error"])

    def test_a_server_without_the_shim_writes_no_status_and_is_not_gated(self):
        # ntcp-lab's dpdk_echo: an ntcp case whose server never runs the shim
        fake = self.Probing(NO_SOCKET)
        record = self.run_ntcp(fake)
        self.assertTrue(record["passed"], record)
        self.assertEqual(set(fake.unserved_at_probe), {None})
        self.assertFalse(record["server_status"]["written"])
        self.assertIsNone(record["server_status"]["status"])
        # nothing tells whether it segmented, what it counted, or how the shim was built
        self.assertIsNone(record["tso"])
        self.assertIsNone(record["checksum_offload"])
        self.assertIsNone(record["mbufs_per_queue"])
        self.assertIsNone(record["rx_frame_budget"])
        self.assertIsNone(record["timer_wheel"])
        self.assertIsNone(record["buffer_shortages"])
        self.assertIsNone(record["discarded_definition"])
        self.assertIsNone(record["drops"])
        self.assertIsNone(record["buffer_memory"])
        self.assertIsNone(record["tcp_buffers"])
        self.assertEqual(record["kernel_buffers"], GUEST_KERNEL_BUFFERS)
        self.assertIsNone(record["deviations"])
        self.assertIsNone(record["counter_snapshot"])
        self.assertIsNone(record["listen_backlogs"])
        self.assertIsNone(record["shim_build"])

    def test_other_stacks_record_no_status_and_no_limitations(self):
        record = self.run_case(case_spec("linux", 1), FakePlugin())
        self.assertNotIn("server_status", record)
        self.assertNotIn("known_limitations", record)
        self.assertNotIn("tso", record)
        self.assertNotIn("deviations", record)
        self.assertNotIn("counter_snapshot", record)
        self.assertNotIn("listen_backlogs", record)
        self.assertNotIn("shim_build", record)


ETHTOOL_K = """Features for enp0s3:
rx-checksumming: on
tx-checksumming: on
	tx-checksum-ipv4: off [fixed]
	tx-checksum-ip-generic: on
tcp-segmentation-offload: on
	tx-tcp-segmentation: on
generic-receive-offload: on
large-receive-offload: off [fixed]
"""


class VfIrqAndOffloadTest(CaseTestBase):
    """The server VF's completion IRQs pinned to a kernel stack's owner CPUs; both VFs' offloads recorded."""
    PCI = "0000:00:03.0"

    def affinity(self, irq):
        return (self.root / f"proc/irq/{irq}/smp_affinity_list").read_text().strip()

    def test_pinning_each_completion_vector_to_its_queues_cpu(self):
        guest = self.guest()
        pinned = case.stack_platform.pin_queue_irqs(guest, self.PCI, [2, 3, 5, 7])
        completions = SERVER_IRQS["completions"]
        self.assertEqual(pinned, {str(irq): dict(channel=k, cpu=[2, 3, 5, 7][k % 4]) for k, irq in enumerate(completions)})
        self.assertEqual([self.affinity(irq) for irq in completions], ["2", "3", "5", "7"] * 2)
        # the async vector and the client VF's are left alone
        self.assertEqual(self.affinity(SERVER_IRQS["async_"]), "0-16")
        self.assertEqual(case.stack_platform.irq_affinity(guest, ["41", "42"]), {"41": "2", "42": "3"})

    def broken(self, text, cpus=(0, 1), why=""):
        (self.root / "proc/interrupts").write_text(text)
        with self.assertRaisesRegex(stacks.StackError, why):
            case.stack_platform.pin_queue_irqs(self.guest(), self.PCI, list(cpus))

    def test_mismatched_vectors_fail(self):
        self.broken(interrupts(self.PCI, 40, (41, 42)), cpus=(0, 1, 2, 3), why="2 completion IRQs for 4 queues")
        self.broken(interrupts(self.PCI, 40, ()), why="no mlx5_comp IRQ")
        self.broken(interrupts(self.PCI, 40, (41, 99)), why="IRQ 99 \\(mlx5_comp1\\) is not one of its MSI vectors")
        gap = interrupts(self.PCI, 40, (41,), [f" 43:  0  0  PCI-MSIX  3-edge  mlx5_comp2@pci:{self.PCI}"])
        self.broken(gap, why=r"completion channels \[0, 2\] are not 0 to 1")

    def test_a_write_that_does_not_hold_fails(self):
        (self.root / "proc/irq/42/smp_affinity_list").unlink()
        (self.root / "proc/irq/42/smp_affinity_list").mkdir()
        with self.assertRaisesRegex(stacks.StackError, "IRQ 42 \\(mlx5_comp1\\): pinning to CPU 1"):
            case.stack_platform.pin_queue_irqs(self.guest(), self.PCI, [0, 1])

        class Ignoring(type(self.root)):
            def write_text(self, *_):
                return 0

        guest = self.guest()
        real = guest.path
        guest.path = lambda text: Ignoring(real(text)) if "smp_affinity" in text else real(text)
        (self.root / "proc/irq/42/smp_affinity_list").rmdir()
        (self.root / "proc/irq/42/smp_affinity_list").write_text("0-16\n")
        # IRQ 41 holds 0 from the first attempt; 42's write does not hold
        with self.assertRaisesRegex(stacks.StackError, "IRQ 42 \\(mlx5_comp1\\): smp_affinity_list is '0-16' after "
                                                       "writing 1"):
            case.stack_platform.pin_queue_irqs(guest, self.PCI, [0, 1])

    def test_offload_state_as_ethtool_prints_it(self):
        guest = self.guest()
        guest.call = lambda argv, name="", seconds=30, check=True: ETHTOOL_K
        state = case.stack_platform.offload_state(guest, "enp0s3")
        self.assertEqual(state["tx-checksum-ipv4"], "off [fixed]")
        self.assertEqual(state["generic-receive-offload"], "on")
        self.assertEqual(len(state), 8)
        guest.call = lambda *_, **__: "Features for enp0s3:\n"
        with self.assertRaisesRegex(stacks.StackError, "reported no feature"):
            case.stack_platform.offload_state(guest, "enp0s3")

    def test_a_linux_case_pins_its_irqs_and_every_case_records_offloads(self):
        record = self.run_case(case_spec("linux", 2), FakePlugin())
        self.assertTrue(record["passed"], record)
        irqs = record["server_irqs"]
        self.assertEqual(irqs["cpus"], [0, 1])
        self.assertEqual({p["cpu"] for p in irqs["pinned"].values()}, {0, 1})
        self.assertEqual(irqs["after_client"], {irq: str(p["cpu"]) for irq, p in irqs["pinned"].items()})
        for side in ("server", "client"):
            self.assertEqual(set(record["offloads"][side]), set(case.stack_platform.OFFLOAD_FEATURES.values()))
        # read-only on the server VF, and the client's own settings come before its record
        calls = self.system.calls
        self.assertIn(["ethtool", "-k", "enp0s3"], calls)
        self.assertFalse([c for c in calls if c[:2] == ["ethtool", "-K"] and "enp0s3" in c])
        self.assertIn(["ip", "netns", "exec", case.CLIENT_NAMESPACE, "ethtool", "-k", "enp0s4"], calls)

    def test_a_userspace_stack_records_offloads_and_pins_nothing(self):
        self.hugepages("iip")
        record = self.run_case(case_spec("iip", 2), FakePlugin(NO_SOCKET))
        self.assertTrue(record["passed"], record)
        self.assertNotIn("server_irqs", record)
        self.assertIn("server", record["offloads"])
        self.assertEqual({self.affinity(irq) for irq in SERVER_IRQS["completions"]}, {"0-16"})

    def test_an_irq_moved_during_the_client_phase_fails_the_case(self):
        root = self.root

        class Moving(FakePlugin):
            def client(self, ctx):
                (root / "proc/irq/42/smp_affinity_list").write_text("9\n")
                return super().client(ctx)

        record = self.run_case(case_spec("linux", 2), Moving())
        self.assertFalse(record["passed"])
        self.assertIn("server VF IRQ 42 moved to CPUs 9 during the client phase (pinned to 1)", record["problems"])

    def test_pinning_the_client_vfs_irqs_to_the_load_cpus(self):
        guest = self.guest()
        pci, peer = "0000:00:04.0", list(range(9, 16))
        pinned, async_ = case.stack_platform.pin_client_irqs(guest, pci, peer)
        completions = CLIENT_IRQS["completions"]
        self.assertEqual(pinned, {str(irq): dict(name=f"mlx5_comp{k}@pci:{pci}", channel=k, cpu=9 + k)
                                  for k, irq in enumerate(completions)})
        self.assertEqual(async_, {"60": dict(name=f"mlx5_async0@pci:{pci}", cpus=peer)})
        self.assertEqual([self.affinity(irq) for irq in completions], [str(cpu) for cpu in peer])
        self.assertEqual(self.affinity(60), "9,10,11,12,13,14,15")
        # the server VF's are left alone
        self.assertEqual({self.affinity(irq) for irq in (SERVER_IRQS["async_"], *SERVER_IRQS["completions"])},
                         {"0-16"})
        self.assertEqual(case.stack_platform.cpu_set("9-11,13"), {9, 10, 11, 13})

    def test_pinning_the_client_vfs_irqs_round_robin_to_chosen_cpus(self):
        # 7 completion vectors over 3 CPUs: channel k on cpus[k % 3], the async vector on all 3
        guest = self.guest()
        pci = "0000:00:04.0"
        pinned, async_ = case.stack_platform.pin_client_irqs(guest, pci, [13, 14, 15], round_robin=True)
        completions = CLIENT_IRQS["completions"]
        self.assertEqual([(p["channel"], p["cpu"]) for p in pinned.values()],
                         [(0, 13), (1, 14), (2, 15), (3, 13), (4, 14), (5, 15), (6, 13)])
        self.assertEqual([self.affinity(irq) for irq in completions], ["13", "14", "15", "13", "14", "15", "13"])
        self.assertEqual((async_, self.affinity(60)), ({"60": dict(name=f"mlx5_async0@pci:{pci}", cpus=[13, 14, 15])},
                                                        "13,14,15"))
        # (negative controls) no CPU, or more CPUs than vectors, fails
        for cpus, why in (([], r"7 completion IRQs for CPUs \[\]"), (list(range(8, 16)), "7 completion IRQs for CPUs")):
            with self.assertRaisesRegex(stacks.StackError, why):
                case.stack_platform.pin_client_irqs(guest, pci, cpus, round_robin=True)

    def test_client_irqs_that_do_not_match_the_load_cpus_fail(self):
        pci = "0000:00:04.0"

        def broken(lines, why, cpus=range(9, 16)):
            (self.root / "proc/interrupts").write_text(interrupts(self.PCI, 40, (41,), lines))
            with self.assertRaisesRegex(stacks.StackError, why):
                case.stack_platform.pin_client_irqs(self.guest(), pci, list(cpus))
        broken(mlx5_lines(pci, 60, range(61, 67)), r"6 completion IRQs for 7 load CPUs \[9, 10, 11, 12, 13, 14, 15\]")
        broken(mlx5_lines(pci, 60, range(61, 68)), "7 completion IRQs for 8 load CPUs", cpus=range(8, 16))
        no_async = mlx5_lines(pci, 60, range(61, 68))[1:]
        broken(no_async, r"mlx5 async IRQs \[\] in /proc/interrupts, not one")
        two = [*mlx5_lines(pci, 60, range(61, 68)), f" 69:  0  0  PCI-MSIX  9-edge  mlx5_async1@pci:{pci}"]
        broken(two, "not one")
        foreign = [f" 70:  0  0  PCI-MSIX  0-edge  mlx5_async0@pci:{pci}", *no_async]
        broken(foreign, r"IRQ 70 \(mlx5_async0\) is not one of its MSI vectors")

        class Ignoring(type(self.root)):
            def write_text(self, *_):
                return 0
        (self.root / "proc/interrupts").write_text(interrupts(self.PCI, 40, (41,), mlx5_lines(pci, 60, range(61, 68))))
        guest = self.guest()
        real = guest.path
        guest.path = lambda text: Ignoring(real(text)) if "irq/60/" in text else real(text)
        with self.assertRaisesRegex(stacks.StackError, "IRQ 60 \\(mlx5_async0\\): smp_affinity_list is '0-16' after "
                                                       "writing 9,10,11,12,13,14,15"):
            case.stack_platform.pin_client_irqs(guest, pci, list(range(9, 16)))

    def test_every_case_pins_the_client_vfs_irqs_and_checks_them_after_the_client_phase(self):
        self.hugepages("iip")
        for stack in ("linux", "iip"):
            with self.subTest(stack=stack):
                self.out = self.tmp / f"out-{stack}"
                record = self.run_case(case_spec(stack, 2), FakePlugin(LISTENER if stack == "linux" else NO_SOCKET))
                self.assertTrue(record["passed"], record)
                irqs = record["client_irqs"]
                # a plugin that chooses no placement: the default rule, as before
                self.assertEqual((irqs["rule"], irqs["cpus"]), (case.CLIENT_IRQ_RULE, list(range(9, 16))))
                self.assertNotIn("load", irqs)
                self.assertEqual(irqs["applied"], {**{irq: str(p["cpu"]) for irq, p in irqs["pinned"].items()},
                                                   "60": "9,10,11,12,13,14,15"})
                self.assertEqual([(p["channel"], p["cpu"]) for p in irqs["pinned"].values()],
                                 [(k, 9 + k) for k in range(7)])
                self.assertEqual(irqs["async"], {"60": dict(name="mlx5_async0@pci:0000:00:04.0",
                                                            cpus=list(range(9, 16)))})
                self.assertEqual(irqs["after_client"], {**{irq: str(p["cpu"]) for irq, p in irqs["pinned"].items()},
                                                        "60": "9,10,11,12,13,14,15"})
                # pinned after the client VF's queues are set
                calls = self.system.calls
                self.assertIn(["ip", "netns", "exec", case.CLIENT_NAMESPACE, "ethtool", "-L", "enp0s4", "combined",
                               str(case.CLIENT_QUEUES)], calls)

    def test_a_plugin_that_chooses_the_client_irq_cpus_gets_them_round_robin_and_recorded(self):
        class Spare(FakePlugin):
            def client_irq_cpus(self, peer):
                self.events.append(("client_irq_cpus", peer))
                return dict(rule="peer-minus-load", load=peer[:4], cpus=peer[4:])

        chooser = Spare()
        record = self.run_case(case_spec("linux", 2), chooser)
        self.assertTrue(record["passed"], record)
        self.assertIn(("client_irq_cpus", list(range(9, 16))), chooser.events)
        irqs = record["client_irqs"]
        self.assertEqual((irqs["rule"], irqs["load"], irqs["cpus"]), ("peer-minus-load", [9, 10, 11, 12], [13, 14, 15]))
        self.assertEqual([(p["channel"], p["cpu"]) for p in irqs["pinned"].values()],
                         [(0, 13), (1, 14), (2, 15), (3, 13), (4, 14), (5, 15), (6, 13)])
        self.assertEqual(irqs["async"], {"60": dict(name="mlx5_async0@pci:0000:00:04.0", cpus=[13, 14, 15])})
        # the affinity each vector took, and still had after the client phase
        applied = {**{irq: str(p["cpu"]) for irq, p in irqs["pinned"].items()}, "60": "13,14,15"}
        self.assertEqual((irqs["applied"], irqs["after_client"]), (applied, applied))

        # (negative controls) CPUs outside the peer ones, or none, fail the case before its server starts
        for chosen in (dict(rule="x", cpus=[16]), dict(rule="x", cpus=[]), dict(cpus=[13])):
            class Wrong(FakePlugin):
                def client_irq_cpus(self, peer, chosen=chosen):
                    return chosen
            with self.subTest(chosen=chosen):
                self.out = self.tmp / f"out-wrong-{len(chosen)}-{chosen['cpus']}"
                record = self.run_case(case_spec("linux", 2), Wrong())
                self.assertFalse(record["passed"])
                self.assertIn("the plugin's client IRQ CPUs", record["error"])
                self.assertNotIn("client_irqs", record)

    def test_a_client_irq_moved_during_the_client_phase_fails_the_case(self):
        root = self.root

        class Moving(FakePlugin):
            def client(self, ctx):
                (root / "proc/irq/62/smp_affinity_list").write_text("1\n")
                (root / "proc/irq/60/smp_affinity_list").write_text("9-14\n")
                return super().client(ctx)

        record = self.run_case(case_spec("linux", 2), Moving())
        self.assertFalse(record["passed"])
        self.assertIn("client VF IRQ 62 moved to CPUs 1 during the client phase (pinned to 10)", record["problems"])
        self.assertIn("client VF IRQ 60 moved to CPUs 9-14 during the client phase (pinned to 9,10,11,12,13,14,15)",
                      record["problems"])

        class Compact(FakePlugin):
            def client(self, ctx):
                (root / "proc/irq/60/smp_affinity_list").write_text("9-15\n")
                return super().client(ctx)

        # the kernel's compact form of the same CPUs is no move
        self.out = self.tmp / "out-compact"
        record = self.run_case(case_spec("linux", 2), Compact())
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["client_irqs"]["after_client"]["60"], "9-15")

    def test_missing_completion_irqs_fail_a_linux_case_loudly(self):
        (self.root / "proc/interrupts").write_text(interrupts(self.PCI, 40, (41,)))
        record = self.run_case(case_spec("linux", 2), FakePlugin())
        self.assertFalse(record["passed"])
        self.assertIn("1 completion IRQs for 2 queues", record["error"])


class CancellationTest(CaseTestBase):
    """A cancellation signal in the case phase (benchmarks/knot/tests/mlx5_control_test.py
    GuestAndWrapperCancellationTests at fd8ed93c): during the case it fails the case after the
    whole cleanup; during the cleanup it is held until the cleanup ended; a failing cleanup is
    recorded; the signal handlers are those of before."""

    def test_a_signal_during_the_case_or_its_cleanup_fails_it_after_cleanup_and_restores_handlers(self):
        received = []
        previous = signal.signal(signal.SIGHUP, lambda number, frame: received.append(number))
        self.addCleanup(signal.signal, signal.SIGHUP, previous)
        before = {sig: signal.getsignal(sig) for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
        for where in ("client", "cleanup", "cleanup-error"):
            class Signalled(FakePlugin):
                def client(self, ctx):
                    if where == "client":
                        os.kill(os.getpid(), signal.SIGHUP)
                        time.sleep(5)
                    return super().client(ctx)

                def cleanup(self, ctx):
                    if where == "cleanup":
                        os.kill(os.getpid(), signal.SIGHUP)
                        time.sleep(0.2)
                        self.events.append("cleanup-after-signal")
                    elif where == "cleanup-error":
                        raise RuntimeError("plugin cleanup failed")
                    super().cleanup(ctx)

            with self.subTest(where=where):
                received.clear()
                self.out = self.tmp / f"out-{where}"
                fake = Signalled()
                record = self.run_case(case_spec("linux", 1), fake)
                self.assertEqual({sig: signal.getsignal(sig) for sig in before}, before)
                server = record["server"]["pid"]
                self.assertFalse(Path(f"/proc/{server}").exists() and
                                 "zombie" not in Path(f"/proc/{server}/status").read_text(), "server left running")
                if where == "client":
                    self.assertFalse(record["passed"])
                    self.assertEqual(record["error"], "cancelled by SIGHUP")
                    self.assertNotIn("verdict", fake.events)
                    self.assertIn("cleanup", fake.events)
                    self.assertTrue(record["cleanup"]["passed"], record["cleanup"])
                    self.assertEqual(received, [])
                elif where == "cleanup":
                    # held during the cleanup, delivered to the handler of before once it ended
                    self.assertTrue(record["passed"], record)
                    self.assertEqual(fake.events[-2:], ["cleanup-after-signal", "cleanup"])
                    self.assertEqual(received, [signal.SIGHUP])
                else:
                    self.assertFalse(record["passed"])
                    self.assertEqual(record["cleanup"], dict(passed=False,
                                                             errors=["plugin cleanup: plugin cleanup failed"]))


class IdentityTest(CaseTestBase):
    def test_wrong_driver(self):
        shutil.rmtree(self.root)
        self.root = guest_root(self.tmp / "root", driver="vfio-pci")
        record = self.run_case(case_spec(), FakePlugin())
        self.assertIn("is bound to vfio-pci, not mlx5_core", record["error"])
        self.assertFalse([c for c in self.system.calls if "netns" in c], "nothing configured before identity")

    def test_wrong_mac(self):
        shutil.rmtree(self.root)
        self.root = guest_root(self.tmp / "root", macs=("52:54:00:51:00:01", "52:54:00:00:00:99"))
        record = self.run_case(case_spec(), FakePlugin())
        self.assertIn("has MAC 52:54:00:00:00:99, not 52:54:00:51:00:02", record["error"])


class PlatformTest(CaseTestBase):
    def test_gvisor_offloads_disabled_and_verified(self):
        record = self.run_case(case_spec("gvisor", 1), FakePlugin(NO_SOCKET))
        self.assertTrue(record["passed"], record)
        self.assertIn(["ethtool", "-K", "enp0s3", "tso", "off", "gso", "off", "gro", "off", "lro", "off"],
                      self.system.calls)
        self.assertFalse(self.system.commands_named("mlx5_ib"), "gvisor needs no RDMA")

    def test_gvisor_refuses_an_offload_left_on(self):
        record = self.run_case(case_spec("gvisor", 1), FakePlugin(NO_SOCKET), self.guest(offloads_on=("gro",)))
        self.assertIn("enp0s3: generic-receive-offload is not off", record["error"])
        self.assertFalse(self.system.commands_named("server"))

    def test_mtcp_discovery_namespace(self):
        self.hugepages("mtcp")
        record = self.run_case(case_spec("mtcp", 1), FakePlugin(NO_SOCKET))
        self.assertTrue(record["passed"], record)
        ns = stacks.native.MTCP_NAMESPACE
        calls = self.system.calls
        expected = [["ip", "netns", "add", ns], ["ip", "-n", ns, "link", "add", "mtcp0", "type", "dummy"],
                    ["ip", "-n", ns, "link", "set", "mtcp0", "address", "52:54:00:51:00:01"],
                    ["ip", "-n", ns, "addr", "add", "198.18.0.1/24", "dev", "mtcp0"],
                    ["ip", "link", "set", "enp0s3", "netns", ns],
                    ["ip", "netns", "exec", ns, "sysctl", "-w", "net.ipv6.conf.enp0s3.disable_ipv6=1"],
                    ["ip", "-n", ns, "addr", "flush", "dev", "enp0s3"], ["ip", "-n", ns, "link", "set", "enp0s3", "up"]]
        positions = [calls.index(c) for c in expected]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(record["native"]["namespace"], ns)
        self.assertEqual(record["platform"]["hugepages"], {"2048": dict(count=4096, mount="/dev/hugepages"),
                                                           "1048576": dict(count=2, mount="/dev/hugepages1G")})
        self.assertIn(["ip", "netns", "del", ns], calls)

    def test_mtcp_refuses_a_kernel_address_in_its_namespace(self):
        self.hugepages("mtcp")
        guest = self.guest(addresses={"enp0s3": [dict(local="198.18.0.1")]})
        record = self.run_case(case_spec("mtcp", 1), FakePlugin(NO_SOCKET), guest)
        self.assertIn("keeps a kernel address", record["error"])

    def test_hugepages_must_be_reserved_by_the_kernel_parameters(self):
        record = self.run_case(case_spec("tas", 1), FakePlugin(NO_SOCKET))
        self.assertIn("0 guest 2048 kB hugepages reserved, 4096 expected", record["error"])

    def test_the_servers_own_hugepages_come_beside_the_stacks(self):
        self.hugepages("vpp")
        spec = case_spec("vpp", 1)
        spec["plugin"]["hugepages"] = {"2048": 1536}
        self.assertIn("4096 guest 2048 kB hugepages reserved, 5632 expected",
                      self.run_case(spec, FakePlugin(NO_SOCKET))["error"])
        for stack, count in (("vpp", 5632), ("linux", 1536)):
            shutil.rmtree(self.out)
            shutil.rmtree(self.root)
            self.root = guest_root(self.tmp / "root")
            (self.root / "sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages").write_text(f"{count}\n")
            spec = case_spec(stack, 1)
            spec["plugin"]["hugepages"] = {"2048": 1536}
            record = self.run_case(spec, FakePlugin())
            self.assertEqual(record["platform"]["hugepages"], {"2048": dict(count=count, mount="/dev/hugepages")})
            self.assertIn(["umount", str(self.root / "dev/hugepages")], self.system.calls)

    def test_hugepage_files_and_mounts_are_cleaned_up(self):
        self.hugepages("vpp")
        guest = self.guest()
        guest.mount_hugetlbfs("/dev/hugepages", 2048)
        (self.root / "dev/hugepages/rtemap_0").write_text("x")
        self.assertEqual(guest.cleanup(), [])
        self.assertFalse((self.root / "dev/hugepages/rtemap_0").exists())
        self.assertIn(["umount", str(self.root / "dev/hugepages")], guest.calls)

    def test_namespace_with_foreign_processes_is_kept(self):
        guest = self.guest()
        guest.add_namespace("other")
        guest.call = lambda argv, name="", seconds=30, check=True: "4242\n" if "pids" in argv else ""
        errors = guest.cleanup()
        self.assertEqual(len(errors), 1)
        self.assertIn("processes the case does not own", errors[0])

    def test_caladan_modules_load_and_unload_in_order(self):
        self.hugepages("caladan")
        events = []

        class Modules:
            def __init__(self, modules, **_):
                self.modules, self.errors = modules, []

            def load(self):
                events.append(("load", self.modules))

            def unload(self):
                events.append(("unload", self.modules))

        guest = self.guest()
        guest.caladan_class = Modules
        record = self.run_case(case_spec("caladan", 1, paths=dict(framework=dict(caladanModules="/modules")),
                                         budget=dict(ready=10, client=30, stop=10, refuse=10)),
                               FakePlugin(NO_SOCKET), guest)
        # The daemon (iokerneld) is missing here: the case fails, and the modules are still unloaded.
        self.assertIn("caladan", record["platform"])
        self.assertEqual(events, [("load", "/modules"), ("unload", "/modules")])
        self.assertIn(["sysctl", "-w", "vm.max_map_count=16777216", "kernel.shm_rmid_forced=1"], guest.calls)


class DaemonTest(CaseTestBase):
    def daemon_script(self, body):
        libs = self.tmp / "libs"
        (libs / "bin").mkdir(parents=True)
        for name in ("tas-dp", "iokerneld", "vpp"):
            path = libs / "bin" / name
            path.write_text(f"#!{sys.executable}\n{body}\n")
            path.chmod(0o755)
        return str(libs)

    def test_tas_daemon_ready_before_the_server(self):
        self.hugepages("tas")
        info = self.root / "dev/shm/tas_info"
        libs = self.daemon_script(f"import time\nprint('fast_thread=0', flush=True)\n"
                                  f"open({str(info)!r}, 'wb').write((1).to_bytes(8, 'little'))\ntime.sleep(600)")
        fake = FakePlugin(NO_SOCKET)
        record = self.run_case(case_spec("tas", 1, paths=dict(passthru=dict(backendLibs=libs, custom_dpdk=libs))), fake)
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["daemon"]["cpus"], [0, 5])
        self.assertLess(record["steps"]["daemon"], 30)

    def test_vpp_meets_the_plugins_requirements_and_shows_them_in_force(self):
        """The spec's workload requirements reach the stack's native configuration: VPP's
        half-close timers under HALF_CLOSED_RECLAIMED, checked in force and recorded; VPP's
        defaults without it."""
        app = self.root / "run/vpp/app_ns_sockets/default"
        libs = self.daemon_script(
            "import re, sys, time\nfrom pathlib import Path\n"
            "startup = Path(sys.argv[sys.argv.index('-c') + 1]).read_text()\n"
            "Path(re.search(r'cli-listen (\\S+)', startup).group(1)).touch()\n"
            f"Path({str(app)!r}).parent.mkdir(parents=True, exist_ok=True)\nPath({str(app)!r}).touch()\n"
            "time.sleep(600)")
        shown = "TCP configuration:\n  close_wait time: 1 sec\n  fin_wait2 time: 1 sec\n"
        for requirements in ((stacks.HALF_CLOSED_RECLAIMED,), ()):
            with self.subTest(requirements=requirements):
                self.out = self.tmp / f"out-{len(requirements)}"
                self.hugepages("vpp")
                app.unlink(missing_ok=True)
                guest = self.guest()
                answer = guest.call
                guest.call = lambda argv, name="command", seconds=30, check=True: (
                    shown if list(map(str, argv[-3:])) == ["show", "tcp", "config"]
                    else answer(argv, name, seconds, check))
                spec = case_spec("vpp", 1, paths=dict(passthru=dict(backendLibs=libs, custom_dpdk=libs)),
                                 requirements=requirements)
                record = self.run_case(spec, FakePlugin(NO_SOCKET), guest)
                self.assertTrue(record["passed"], record)
                startup = Path(record["native"]["files"][0]).read_text()
                self.assertEqual(record["native"]["requirements"], list(requirements))
                if requirements:
                    self.assertIn("tcp { closewait-time 1 finwait2-time 1 }", startup)
                    self.assertEqual(record["native"]["settings"], {"tcp": {"closewait-time": 1, "finwait2-time": 1}})
                    self.assertEqual(record["daemon"]["vpp_tcp_timers"],
                                     dict(configured={"closewait-time": 1, "finwait2-time": 1},
                                          in_force={"closewait-time": 1, "finwait2-time": 1}))
                else:
                    self.assertNotIn("tcp {", startup)
                    self.assertEqual(record["native"]["settings"], {})
                    self.assertNotIn("vpp_tcp_timers", record["daemon"])

    def test_a_daemon_never_ready_fails_within_its_bound(self):
        from unittest import mock
        from stacks import native as stack_native
        self.hugepages("caladan")
        libs = self.daemon_script("import time\nprint('starting', flush=True)\ntime.sleep(600)")
        guest = self.guest()
        guest.caladan_class = lambda modules, **_: type("M", (), dict(load=lambda s: None, unload=lambda s: None,
                                                                      errors=[]))()
        spec = case_spec("caladan", 1, paths=dict(passthru=dict(backendLibs=libs, custom_dpdk=libs),
                                                  framework=dict(caladanModules="/m")))
        fake = FakePlugin(NO_SOCKET)
        with mock.patch.object(stack_native, "DAEMON_READY_SECONDS", 0.5):
            record = self.run_case(spec, fake, guest)
        self.assertIn("caladan daemon not ready in 0.5 s", record["error"])
        self.assertNotIn("server", fake.events)
        self.assertTrue(record["cleanup"]["passed"], record["cleanup"])

    def test_daemon_exit_before_ready(self):
        self.hugepages("caladan")
        libs = self.daemon_script("import sys\nprint('no NIC')\nsys.exit(1)")
        guest = self.guest()
        guest.caladan_class = lambda modules, **_: type("M", (), dict(load=lambda s: None, unload=lambda s: None,
                                                                      errors=[]))()
        spec = case_spec("caladan", 1, paths=dict(passthru=dict(backendLibs=libs, custom_dpdk=libs),
                                                  framework=dict(caladanModules="/m")))
        record = self.run_case(spec, FakePlugin(NO_SOCKET), guest)
        self.assertIn("caladan daemon exited (1) before ready", record["error"])
        self.assertIn("no NIC", record["error"])

    def test_a_plugin_check_runs_its_own_runtime_before_the_daemon(self):
        """before_daemon: a runtime of launch/stacks (probe_runtime) started with ctx.start_daemon
        and stopped, then the case's own daemon; ctx.daemon only from then on."""
        self.hugepages("caladan")
        log = self.tmp / "daemons.log"
        libs = self.daemon_script(f"import sys, time\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
                                  "print('main: core 1 running dataplane. [Ctrl+C to quit]', flush=True)\n"
                                  "time.sleep(600)")
        guest = self.guest()
        guest.caladan_class = lambda modules, **_: type("M", (), dict(load=lambda s: None, unload=lambda s: None,
                                                                      errors=[]))()
        from stacks import native as stack_native

        class Probing(FakePlugin):
            def before_daemon(self, ctx):
                self.events.append(("before_daemon", ctx.daemon))
                native = stack_native.probe_runtime("caladan", 2, ctx.work / "probe", ctx.paths["passthru"])
                proc, _ = ctx.start_daemon(native.daemon, "probe-daemon")
                ctx.signal(proc, 15)
                self.events.append(("probe", ctx.wait(proc, 10), native.args))

            def prepare(self, ctx):
                self.events.append(("prepare", ctx.daemon.pid > 0, Path(ctx.framework_script(plugin.EVALSYNC_MANAGER))
                                    .is_file(), sorted(ctx.client_counters())))

        fake = Probing(NO_SOCKET)
        spec = case_spec("caladan", 1, paths=dict(passthru=dict(backendLibs=libs, custom_dpdk=libs),
                                                  framework=dict(caladanModules="/m")))
        record = self.run_case(spec, fake, guest)
        self.assertTrue(record["passed"], record)
        self.assertEqual(fake.events[0], ("before_daemon", None))
        self.assertEqual(fake.events[1][:2], ("probe", -15))
        self.assertIn("runtime_kthreads 2\n", Path(fake.events[1][2][1]).read_text())
        self.assertEqual(fake.events[2], ("prepare", True, True, ["rx_bytes", "rx_packets", "tx_bytes", "tx_packets"]))
        # the probe's iokerneld for two kthreads, then the case's for one
        self.assertEqual([line.split()[2] for line in log.read_text().splitlines()], ["0-3", "0-2"])
        self.assertLess(list(record["steps"]).index("before-daemon"), list(record["steps"]).index("daemon"))
        with self.assertRaisesRegex(Exception, "no framework script"):
            case.CaseRunner(spec, guest, fake, self.out).framework_script("missing.py")


class PluginRequestsTest(CaseTestBase):
    """What a plugin may ask of the case phase: its server on the stack's server CPU role, fields
    for case.json, a profile only when the case records a flamegraph."""

    def test_the_server_on_the_server_role_and_fields_for_case_json(self):
        class Asking(FakePlugin):
            def server(self, ctx):
                return plugin.Server(super().server(ctx).argv, cpus="server")

            def client(self, ctx):
                ctx.case_fields(loads=dict(one=dict(requests=3)))
                with self_test.assertRaisesRegex(Exception, "belong to the framework"):
                    ctx.case_fields(passed=True)
                with self_test.assertRaisesRegex(Exception, "records no flamegraph"):
                    ctx.profile("v", ctx.top, "t", 1, "python3")
                return super().client(ctx)

        self_test = self
        record = self.run_case(case_spec("linux", 1), Asking())
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["server"]["cpus"], stacks.roles("linux", 1)["server"])
        self.assertEqual(record["fields"], dict(loads=dict(one=dict(requests=3))))

    def test_measure_field_is_reserved_only_for_measured_cases(self):
        for measured in (False, True):
            with self.subTest(measured=measured):
                spec = case_spec("linux", 1)
                if measured:
                    spec["case"]["measure"] = True
                runner = case.CaseRunner(spec, None, None, self.out)
                if measured:
                    with self.assertRaisesRegex(case.Failure, "case.json fields .*measure.* belong to the framework"):
                        runner.case_fields(dict(measure="plugin value"))
                    self.assertNotIn("fields", runner.record)
                else:
                    runner.case_fields(dict(measure="plugin value"))
                    self.assertEqual(runner.record["fields"], dict(measure="plugin value"))
                with self.assertRaisesRegex(case.Failure, "belong to the framework"):
                    runner.case_fields(dict(passed=True))

    def test_measurement_complete_field_is_reserved_only_for_measured_cases(self):
        for measured in (False, True):
            with self.subTest(measured=measured):
                spec = case_spec("linux", 1)
                spec["case"]["measure"] = measured
                runner = case.CaseRunner(spec, None, None, self.out)
                ctx = plugin.Context(runner, case=spec["case"])
                if measured:
                    with self.assertRaisesRegex(ValueError, "measurement_complete.*belong to the framework"):
                        ctx.case_fields(measurement_complete=True)
                    self.assertNotIn("fields", runner.record)
                else:
                    ctx.case_fields(measurement_complete="plugin value")
                    self.assertEqual(runner.record["fields"], dict(measurement_complete="plugin value"))

    def test_the_target_role_by_default_and_no_other_role(self):
        record = self.run_case(case_spec("linux", 2), FakePlugin())
        self.assertEqual(record["server"]["cpus"], [0, 1])
        self.assertNotIn("fields", record)

        class Helper(FakePlugin):
            def server(self, ctx):
                return plugin.Server(super().server(ctx).argv, cpus="helper")

        shutil.rmtree(self.out)
        record = self.run_case(case_spec("linux", 1), Helper())
        self.assertFalse(record["passed"])
        self.assertIn("role target or server", record["error"])


class RefusalTest(CaseTestBase):
    def test_refusal_is_recorded(self):
        fake = FakePlugin(exit_code=1)
        record = self.run_case(case_spec("linux", 2, kind="refuse"), fake)
        self.assertTrue(record["passed"], record)
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 1))
        self.assertIn("two owners refused", record["diagnostic"])
        self.assertEqual(fake.events, ["prepare", "server", "refusal", "cleanup"])
        self.assertNotIn("client_vf", record)

    def test_a_server_that_serves_does_not_refuse(self):
        record = self.run_case(case_spec("linux", 2, kind="refuse", budget=dict(ready=5, client=5, stop=5, refuse=1)),
                               FakePlugin(NO_SOCKET))
        self.assertFalse(record["passed"])
        self.assertTrue(record["served"])
        self.assertIsNone(record["exit_status"])


class Measuring(FakePlugin):
    """Measures one window after the client phase; `fail` raises inside a second window."""

    def __init__(self, fail=False, problems=()):
        super().__init__()
        self.fail, self.problems = fail, list(problems)

    def measure(self, ctx):
        self.events.append("measure")
        # The client VF's counters were sampled around the client phase before this step.
        self.counters_before_measure = ctx._runner.record.get("client_vf")
        with ctx.measure_window("steady"):
            time.sleep(0.01)
        ctx.measure_results(p99_us=17, loads=[1, 2])
        if self.fail:
            with ctx.measure_window("broken"):
                raise RuntimeError("the measured load failed")
        return self.problems

    def stop(self, ctx):
        self.events.append("stop")
        return super().stop(ctx)


class Hooking(Measuring):
    """Takes the context's load hooks and runs ntcp's counters over one window."""

    def __init__(self, code=LISTENER):
        super().__init__()
        self.code = code

    def measure(self, ctx):
        self.hooks = ctx.load_hook
        if isinstance(ctx.load_hook[0], case.observe.NtcpCounters):
            counters = ctx.load_hook[0]
            self.window = counters.end(ctx, "w", counters.begin(ctx, "w"))
        return super().measure(ctx)


class MeasureTest(CaseTestBase):
    def measured(self, kind="serve", owners=1):
        spec = case_spec("linux", owners, kind=kind)
        spec["case"]["measure"] = True
        spec["case"]["build"] = dict(requested="release", layers={})
        spec["budget"]["measure"] = 20
        return spec

    def test_measure_runs_after_the_client_checks_and_before_stop(self):
        fake = Measuring()
        record = self.run_case(self.measured(), fake)
        self.assertTrue(record["passed"], record)
        self.assertEqual(fake.events, ["prepare", "server", "client", "measure", "stop", "verdict", "cleanup"])
        self.assertTrue(all(v > 0 for v in fake.counters_before_measure["delta"].values()))
        self.assertEqual(list(record["steps"])[-4:], ["client", "measure", "stop", "verdict"])
        written = json.loads((self.out / "measure.json").read_text())
        self.assertEqual(written["results"], dict(p99_us=17, loads=[1, 2]))
        # the measurement names the build it measured
        self.assertEqual(written["build"], dict(requested="release", layers={}))
        (window,) = written["windows"]
        self.assertEqual((window["name"], window["clock"]), ("steady", "CLOCK_REALTIME"))
        self.assertLess(abs(window["start"] - time.time()), 60)
        self.assertGreaterEqual(window["end"] - window["start"], 0.01)

    def test_every_stack_observes_its_windows_and_ntcp_counts_them(self):
        fake = Hooking()
        record = self.run_case(self.measured(), fake)
        self.assertTrue(record["passed"], record)
        self.assertEqual([type(hook) for hook in fake.hooks], [case.observe.Observer])
        # ntcp's owners answer each window's two snapshots, and the one before stop as well
        self.hugepages("ntcp")
        shutil.rmtree(self.out)
        fake = Hooking(NTCP_SERVER)
        values = dict(FAKE_PORT="7007", FAKE_LATE="0", FAKE_COUNTERS=json.dumps(COUNTERS), FAKE_FINAL="{}",
                      FAKE_ANSWER="1")
        spec = case_spec("ntcp", 4, ports=(7007,))
        spec["case"]["measure"], spec["budget"]["measure"] = True, 20
        with mock.patch.dict(os.environ, values):
            record = self.run_case(spec, fake)
        self.assertTrue(record["passed"], record)
        counters, observer = fake.hooks
        self.assertEqual((type(counters), type(observer)), (case.observe.NtcpCounters, case.observe.Observer))
        self.assertIs(counters.observer, observer)
        fields, problems = fake.window
        self.assertEqual(problems, [])
        self.assertEqual({phase: s["unanswered"] for phase, s in fields["snapshots"].items() if s is not None},
                         dict(begin=[], end=[]))
        # the fake's windows end before their middle: no mid-window snapshot was taken
        self.assertIsNone(fields["snapshots"]["mid"])
        self.assertEqual(fields["owners"]["3"]["counters"], {name: 0 for name in COUNTERS
                                                             if name not in (*case.observe.GAUGES,
                                                                             *case.observe.GROUP,
                                                                             *case.stack_native.DROP_COUNTERS)})
        # the discards by reason apart, none grown
        self.assertEqual(fields["owners"]["3"]["drops"], dict(reasons={}, total=0, events_lost=0))
        self.assertEqual(fields["owners"]["3"]["gauges"], dict(time_wait_connections=dict(begin=4, end=4),
                                                               retained_input=dict(begin=0, end=0),
                                                               buffer_bytes=dict(begin=4096, end=4096),
                                                               rx_frames_held=dict(begin=0, end=0)))
        # and the received frames: none held, copied or collapsed, none flagged
        self.assertEqual(fields["rx_frames"]["summed"], dict(rx_frames_held=dict(begin=0, end=0), rx_frames_copied=0,
                                                             rx_frames_collapsed=0))
        self.assertEqual(fields["rx_frames"]["flagged"], [])
        # and the ICMP output: none originated, none not sent
        self.assertEqual(fields["icmp"]["summed"], dict.fromkeys(case.stack_native.ICMP_COUNTERS, 0))
        memory = fields["memory"]
        self.assertEqual((memory["owners"], memory["group"]["memory_pressures"], memory["notes"]),
                         ([0, 1, 2, 3], 0, []))
        self.assertEqual(memory["members"]["buffer_bytes"], dict(begin=4 * 4096, end=4 * 4096))
        self.assertEqual(record["counter_snapshot"]["unanswered"], [])

    def test_the_measure_problems_and_failures_fail_the_case(self):
        record = self.run_case(self.measured(), Measuring(problems=["p99 too high"]))
        self.assertEqual((record["passed"], record["problems"]), (False, ["p99 too high"]))
        shutil.rmtree(self.out)
        record = self.run_case(self.measured(), Measuring(fail=True))
        self.assertFalse(record["passed"])
        self.assertIn("the measured load failed", record["error"])
        # What was measured before the failure is kept; the failed window is not.
        written = json.loads((self.out / "measure.json").read_text())
        self.assertEqual([w["name"] for w in written["windows"]], ["steady"])

    def test_cases_that_do_not_measure_never_do(self):
        fake = Measuring()
        record = self.run_case(case_spec("linux", 1), fake)
        self.assertTrue(record["passed"], record)
        self.assertNotIn("measure", fake.events)
        self.assertNotIn("measure", record["steps"])
        self.assertFalse((self.out / "measure.json").exists())
        shutil.rmtree(self.out)
        refusing = Measuring()
        refusing.exit_code = 1
        record = self.run_case(self.measured(kind="refuse", owners=2), refusing)
        self.assertTrue(record["passed"], record)
        self.assertEqual(refusing.events, ["prepare", "server", "refusal", "cleanup"])
        self.assertFalse((self.out / "measure.json").exists())

    def test_windows_and_results_only_in_a_measured_case(self):
        class Asking(FakePlugin):
            def client(self, ctx):
                for call in (lambda: ctx.measure_window("w").__enter__(),
                             lambda: ctx.record_measure_window("w", 1, 2), lambda: ctx.measure_results(x=1)):
                    try:
                        call()
                    except Exception as error:
                        self.events.append(str(error))
                return super().client(ctx)

        fake = Asking()
        self.assertTrue(self.run_case(case_spec("linux", 1), fake)["passed"])
        self.assertEqual(fake.events.count("this case does not measure"), 3)

    def test_external_window_uses_the_same_record_and_name_rules(self):
        spec = self.measured()
        runner = case.CaseRunner(spec, None, None, self.out)
        ctx = plugin.Context(runner, case=spec["case"])
        ctx.record_measure_window("external", 1700000000.25, 1700000030.5)
        self.assertEqual(runner.windows, [dict(name="external", start=1700000000.25,
                                               end=1700000030.5, clock="CLOCK_REALTIME")])
        with self.assertRaisesRegex(case.Failure, "a name of its own is required"):
            with ctx.measure_window("external"):
                pass

    def test_window_names_are_distinct(self):
        class Twice(Measuring):
            def measure(self, ctx):
                with ctx.measure_window("w"):
                    pass
                with ctx.measure_window("w"):
                    pass
                return []

        record = self.run_case(self.measured(), Twice())
        self.assertIn("measure window 'w': a name of its own is required", record["error"])


class SmokePluginTest(CaseTestBase):
    """The smoke plugin's guest side and echo program through the case phase, on loopback."""

    def setUp(self):
        super().setUp()
        variant = self.tmp / "echo"
        (variant / "bin").mkdir(parents=True)
        echo = variant / "bin/stackbench-smoke-echo"
        echo.write_text(f"#!/bin/sh\nexec {sys.executable} -B {TESTS / 'smoke/echo.py'} \"$@\"\n")
        echo.chmod(0o755)
        self.variant = str(variant)
        self.smoke = case.load_plugin(TESTS / "smoke/guest.py")

    def spec(self, owners, kind, max_owners):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        spec = case_spec("linux", owners, kind=kind, ports=(port,),
                         config=dict(connections=32, bytes=1 << 16, max_owners=max_owners))
        spec["paths"]["variant"] = self.variant
        return spec

    def test_echo_serves_through_every_owner(self):
        record = self.run_case(self.spec(2, "serve", 2), self.smoke)
        self.assertTrue(record["passed"], record)
        client = json.loads((self.out / "case/client.json").read_text())
        self.assertEqual(client["received"], 32 << 16)
        verdict = json.loads((self.out / "case/verdict.json").read_text())
        self.assertEqual(len(verdict["server"]["owners"]), 2)

    def test_refusal_rehearsal(self):
        # A smoke server allowed one owner and started with two exits non-zero before serving.
        record = self.run_case(self.spec(2, "refuse", 1), self.smoke)
        self.assertTrue(record["passed"], record)
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 2))
        self.assertIn("refusing 2 owners", record["diagnostic"])


class SocketsTest(unittest.TestCase):
    def test_net_sockets_of_this_process(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            held = case.net_sockets(Path("/proc"), os.getpid())
            self.assertIn(f"socket:[{os.fstat(listener.fileno()).st_ino}]", held)
        self.assertEqual(case.net_sockets(Path("/proc"), 2 ** 22 + 1), set())


if __name__ == "__main__":
    unittest.main()
