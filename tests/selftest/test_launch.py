"""bin/stackbench-launch (launch): the input's schema, the CPU split, what each cell prints and writes."""
import contextlib
import ctypes
import errno
import importlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib.parse import quote

import selftest.support as support

for path in (support.TESTS.parent / "launch",):
    if str(path) not in sys.path:
        sys.path.append(str(path))

import launch  # noqa: E402
import launcher  # noqa: E402
import parts  # noqa: E402
import plan  # noqa: E402
import stack_ntcp  # noqa: E402
import stacks  # noqa: E402
from stacks import StackError, native  # noqa: E402

with mock.patch.object(sys, "path", [str(support.TESTS.parent / "launch" / "record"), *sys.path]):
    import pack  # noqa: E402

VARIANT = support.store("masstree")
CELL = dict(app="masstree", stack="linux", ethtool="/ethtool", variant=VARIANT, paths={},
            workload=dict(port=2117, connections=256, logging=False))
PCI, MAC = "0000:03:00.1", "52:54:00:51:00:01"
RDMA = [["mlx5_ib"], ["ib_uverbs"], ["rdma_ucm"]]
# What every process of a DPDK stack gets, so that EAL's telemetry and leftovers are where the output says.
EAL = dict(RUNTIME_DIRECTORY="/var/run")


class Host(unittest.TestCase):
    """A runner's input on an xl170 node, and the launcher run on it."""
    cell = CELL
    TCP_LIMITS = {"/proc/sys/net/ipv4/tcp_wmem": "4096 65536 65536",
                  "/proc/sys/net/ipv4/tcp_rmem": "4096 131072 131072"}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dir = self.tmp / "cell"
        self.dir.mkdir()
        # a host with 4,700 free pages of 2 MiB and 16 of 1 GiB, as the xl170 nodes have
        self.root = self.tmp / "root"
        self.pages(4700, 16)
        self.mounts("hugetlbfs /dev/hugepages hugetlbfs rw,relatime,pagesize=2M 0 0")
        self.transparent()
        self.meminfo(2048)
        port = self.root / "sys/class/net/eno1"
        port.mkdir(parents=True)
        (port / "address").write_text(f"{MAC}\n")
        self.libs, self.dpdk = "/libs", "/dpdk"

    def pages(self, small, large):
        for size, free in ((2048, small), (1048576, large)):
            path = self.root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/free_hugepages"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{free}\n")

    def transparent(self, enabled="always [madvise] never"):
        for name, text in (("enabled", enabled), ("defrag", "always defer [defer+madvise] madvise never")):
            path = self.root / "sys/kernel/mm/transparent_hugepage" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{text}\n")

    def mounts(self, *lines):
        path = self.root / "proc/mounts"
        path.parent.mkdir(exist_ok=True)
        path.write_text("".join(f"{line}\n" for line in ("proc /proc proc rw 0 0", *lines)))

    def meminfo(self, hugepagesize_kib):
        path = self.root / "proc/meminfo"
        path.parent.mkdir(exist_ok=True)
        text = "MemTotal:       65536000 kB\n"
        if hugepagesize_kib is not None:
            text += f"Hugepagesize:       {hugepagesize_kib} kB\n"
        path.write_text(text)

    def given(self, **changes):
        return dict(dir=str(self.dir), address="10.10.1.2", prefix=24, peers=["10.10.1.3"], port=2117, connections=256,
                    mtu=1500, cpus=[1], nic=dict(interface="eno1", pci="0000:03:00.1", driver="mlx5_core"), app={},
                    stack={}) | changes

    def launch(self, on="linux", **changes):
        output = self.output(on, **changes)
        self.assertEqual(set(output.pop("settings")), {"app", "stack"})
        for key in (["ring_losses"] if on != "rdma" else []) + (
                ["anon_huge_pages"] if self.cell["app"] == "masstree" else []):
            argv = output.pop(key)
            self.assertTrue(type(argv) is list and argv and all(type(word) is str for word in argv))
        return output

    def output(self, on="linux", **changes):
        paths = {} if on == "linux" else dict(backendLibs=self.libs, custom_dpdk=self.dpdk)
        cell = dict(self.cell, stack=on, paths=paths, ethtool="/ethtool")
        return launch.launch(cell, json.dumps(self.given(**changes)), self.root)

    def ntcp_retransmits(self, cpus):
        """ntcp's "retransmits", read on the CPUs <cpus>."""
        return [sys.executable, "-IBc", stack_ntcp.COUNT, str(self.dir / "ntcp-status.json"), cpus,
                str(support.TESTS.parent / "launch")]

    def refused(self, message, on="linux", **changes):
        with self.assertRaisesRegex(StackError, message):
            self.launch(on, **changes)
        self.assertEqual(list(self.dir.iterdir()), [])


class RecorderTest(Host):
    def setUp(self):
        super().setUp()
        with mock.patch.object(sys, "path", [str(support.TESTS.parent / "launch" / "record"), *sys.path]):
            import linux
            import record
        self.linux, self.record = linux, record
        self.scratch_root = self.tmp / "scratch"
        self.scratch_root.mkdir()

    def app(self, **changes):
        options = dict(delay_ms=0, duration_ms=500)
        return dict(record=options, threads=1) | changes

    def wrapped(self, on, app, cpus=None, default_delay_ms="10000", core_fn=None):
        """Run the native launcher on the fixture host in place of the subprocess, then check the cell as the guest.
        On linux it is the eBPF recorder's: PlanTest.test_sniffer_plan has the sniffer there."""
        module = self.linux if on == "linux" else self.record
        given = self.given(cpus=[1, 2, 3, 4] if cpus is None else cpus, app=app)
        paths = {} if on == "linux" else dict(backendLibs=self.libs, custom_dpdk=self.dpdk)

        def native(argv, *, input, **_):
            self.assertEqual(argv, ["launcher"] if on == "linux" else ["launcher", "/", "privileged"])
            stdout = io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO(input)), contextlib.redirect_stdout(stdout):
                status = launch.main(dict(self.cell, stack=on, paths=paths), self.root, *argv[2:])
            if not status:
                self.native = json.loads(stdout.getvalue())
            return subprocess.CompletedProcess(argv, status, stdout.getvalue())

        self.errors = io.StringIO()
        lookup = (lambda n: {n}) if core_fn is None else core_fn
        with contextlib.redirect_stderr(self.errors), mock.patch.object(module, "core", side_effect=lookup), \
                mock.patch.object(self.record, "SCRATCH_ROOT", self.scratch_root), \
                mock.patch("subprocess.run", side_effect=native):
            if on == "linux":
                cell = module.launch("launcher", "loader", "split", "12345", default_delay_ms, given)
            else:
                cell = json.loads(module.launch("launcher", on, "sniffer", json.dumps(given)))
        return launcher.check(cell, given["cpus"])

    def test_recorder_starts_after_the_fill(self):
        cell = self.wrapped("linux", self.app())
        raw, = self.scratch_root.iterdir()
        self.assertEqual(list(raw.iterdir()), [])
        self.assertIn("anon_huge_pages", self.native)
        self.assertNotIn("anon_huge_pages", cell)
        self.assertEqual(cell["ring_losses"], self.native["ring_losses"])
        # Scratch dir must NEVER be placed in leftovers, or pre-start cleanup deletes it before writers open it.
        self.assertNotIn(str(raw), cell.get("leftovers", []))
        self.assertEqual(self.errors.getvalue(), "")
        server, = cell["processes"]
        self.assertEqual(server["stop_timeout_s"], 120)
        self.assertEqual(Path(server["argv"][2]).name, "analyse.py")
        self.assertEqual(server["argv"][3:], ["split", str(raw / "latency.rec"), str(self.dir / "latency.csv"),
                                              *self.native["processes"][0]["argv"]])
        self.assertEqual(server["env"]["SB_SERVER"], "1")
        self.assertEqual(server["env"]["SB_READER"], "2")
        self.assertEqual(server["env"]["SB_AFTER"], "12345")
        self.assertEqual(server["env"]["SB_DELAY"], "0")
        self.assertEqual(server["env"]["SB_WINDOW"], "500")
        self.assertEqual(server["env"]["SB_OUT"], str(raw / "latency.rec"))

    def test_default_delay_ms_from_warmup(self):
        cell = self.wrapped("linux", self.app(record=dict(duration_ms=5000)), default_delay_ms="10000")
        server, = cell["processes"]
        self.assertEqual(server["env"]["SB_DELAY"], "10000")
        self.assertEqual(server["env"]["SB_WINDOW"], "5000")

    def test_silent_controls_keep_the_native_cell(self):
        for on, app in (("linux", self.app(record=None)), ("linux", self.app(record=False)),
                        ("ntcp", self.app(record="off")), ("ntcp", dict(threads=1))):
            with self.subTest(on=on, app=app):
                cell = self.wrapped(on, app, cpus=[1] if on == "linux" else [1, 2])
                self.assertEqual(cell, self.native)
                self.assertIn("anon_huge_pages", cell)
                self.assertNotIn("stop_timeout_s", cell["processes"][0])
                self.assertEqual(self.errors.getvalue(), "")
                self.assertEqual(list(self.scratch_root.iterdir()), [])

    def test_ntcp_server_beside_the_sniffer(self):
        config = self.dir / "ntcp.json"
        self.wrapped("ntcp", self.app(record="off"))
        off = config.read_text()
        for mode, marks, sniff in (("discard", "/dev/null", "/dev/null"),
                                   ("keep", str(self.dir / "marks.bin"), str(self.dir / "sniff.bin"))):
            with self.subTest(mode=mode):
                cell = self.wrapped("ntcp", self.app(record=mode), cpus=[1, 2, 3])
                self.assertEqual(config.read_text(), off)
                # But for these the cell is the native one: the same program with the same arguments and CPUs.
                server, = self.native["processes"]
                server["env"]["SB_MARKS"] = marks
                server["stop_timeout_s"] = 120
                self.native["processes"].insert(0, dict(
                    name="nic-sniffer", argv=["sniffer", PCI, "eno1", "2117"], env=dict(SB_SNIFF=sniff), cpus=[3],
                    ready=dict(log="sniffing "), stop="SIGTERM", stop_timeout_s=120))
                self.assertEqual(cell, self.native)
        self.assertEqual(list(self.scratch_root.iterdir()), [])

    def test_legacy_interface_transition_compat(self):
        raw = self.tmp / "legacy-linux"
        app = dict(record=dict(dir=str(raw), delay_ms=1000, window_ms=500, max_requests=100, interruptions=True), threads=1)
        cell = self.wrapped("linux", app)
        self.assertTrue(raw.is_dir())
        self.assertNotIn(str(raw), cell.get("leftovers", []))
        server, = cell["processes"]
        self.assertEqual(server["env"]["SB_OUT"], str(raw / "latency.rec"))
        self.assertEqual(server["env"]["SB_READER"], "4")
        self.assertIn("without enforcing max_requests", self.errors.getvalue())
        # Existing legacy directory is preserved and rejected on retry.
        with self.assertRaises(FileExistsError):
            self.wrapped("linux", app)

    def test_recorder_input(self):
        options, error = self.app()["record"], self.linux.RecordError
        for app, reason in (({}, "record.*missing"),
                            (self.app(threads=2), "one thread"),
                            (self.app(threads=True), "one thread"),
                            (self.app(record=True), "null, false, or an object"),
                            (self.app(record={}), "missing.*duration_ms"),
                            (self.app(record=dict(options, dir="/var/tmp/x")), "unknown fields.*dir"),
                            (self.app(record=dict(options, window_ms=500)), "unknown fields.*window_ms"),
                            (self.app(record=dict(options, max_requests=100)), "unknown fields.*max_requests"),
                            (self.app(record=dict(options, interruptions=True)), "unknown fields.*interruptions"),
                            (self.app(record=dict(options, after_requests=12345)), "unknown fields.*after_requests")):
            with self.subTest(app=app), self.assertRaisesRegex(error, reason):
                self.wrapped("linux", app)
        with self.subTest(legacy_inside=True), self.assertRaisesRegex(error, "inside"):
            self.wrapped("linux", dict(record=dict(dir=str(self.dir / "inside"), delay_ms=0, window_ms=500, max_requests=100,
                                                   interruptions=True), threads=1))
        for bad_duration in (None, True, 0, -1, 1.5, "500", 1 << 32):
            with self.subTest(duration=bad_duration), self.assertRaisesRegex(error, "duration_ms"):
                self.wrapped("linux", self.app(record=dict(duration_ms=bad_duration)))
        for bad_delay in (None, True, -1, 1.5, "0", 1 << 32):
            with self.subTest(delay=bad_delay), self.assertRaisesRegex(error, "delay_ms"):
                self.wrapped("linux", self.app(record=dict(duration_ms=500, delay_ms=bad_delay)))
        for app, reason in ((self.app(record="keep", threads=2), "one thread"),
                            *((self.app(record=bad), "not one of off, discard, keep")
                              for bad in (None, False, True, "on", options))):
            with self.subTest(on="ntcp", app=app), self.assertRaisesRegex(error, reason):
                self.wrapped("ntcp", app)
        for on, app, too_few in (("linux", self.app(), [1]), ("ntcp", self.app(record="discard"), [1, 2])):
            with self.subTest(on=on, cpus=too_few), self.assertRaisesRegex(error, f"record needs {len(too_few) + 1} CPUs"):
                self.wrapped(on, app, cpus=too_few)
            with self.subTest(on=on, smt=True), self.assertRaisesRegex(error, "on the core of"):
                self.wrapped(on, app, core_fn=lambda _: {1, 2, 3, 4})
        self.assertEqual(list(self.scratch_root.iterdir()), [])

    def test_retry_after_rejection_or_setup_failure(self):
        app = self.app()
        self.transparent("always madvise [never]")
        for on, record in (("linux", app["record"]), ("ntcp", "keep")):
            with self.subTest(on=on), self.assertRaisesRegex(self.linux.RecordError, "launcher ended with 1"):
                self.wrapped(on, self.app(record=record))
            self.assertIn("mtd needs huge pages", self.errors.getvalue())
        self.transparent()
        with mock.patch.object(self.linux, "analyse", side_effect=OSError("setup failed")), \
                self.assertRaisesRegex(OSError, "setup failed"):
            self.wrapped("linux", app)
        self.assertEqual(list(self.scratch_root.iterdir()), [])
        first = self.wrapped("linux", app)
        second = self.wrapped("linux", app)
        self.assertNotEqual(first["processes"][0]["argv"][4], second["processes"][0]["argv"][4])


RHEA_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class PlanHost(Host):
    def request(self, **changes):
        return dict(
            version=1,
            role="server",
            options={},
            cpus=[1, 2, 3, 4],
            workdir=str(self.dir),
            duration=30,
            endpoint=dict(address="10.10.1.2", port=2117,
                          nic=dict(interface="eno1", pci=PCI, driver="mlx5_core", prefix=24)),
            peers=dict(client=dict(address="10.10.1.3", port=2117)),
        ) | changes

    def run_plan(self, on="linux", cell=None, delegate=None, recorder=False, tools=None, **changes):
        paths = {} if on in ("linux", "rdma") else dict(backendLibs=self.libs, custom_dpdk=self.dpdk)
        target = dict(self.cell if cell is None else cell, stack=on, paths=paths, ethtool="/ethtool")
        text = json.dumps(self.request(**changes))
        if recorder is True:  # the sniffer's, as launch/record/default.nix has it
            result = pack.plan(target, text, self.root, packer="packer", delegate=delegate, tools=tools)
        else:
            result = plan.plan(target, text, self.root, delegate=delegate, recorder=recorder, tools=tools)
        for task in result["tasks"]:
            self.assertRegex(task["name"], RHEA_NAME)
            self.assertNotIn("..", task["name"])
            self.assertEqual(len(task["cpus"]), len(set(task["cpus"])))
        for event, hooks in result["hooks"].items():
            for hook in hooks:
                self.assertRegex(hook["name"], RHEA_NAME)
                self.assertNotIn("..", hook["name"])
                self.assertIsInstance(hook["privileged"], bool)
        if on == "linux":
            ready = result["hooks"]["ApplicationReady"]
            base = [("ring_losses", False), ("retransmits", False)]
            if "settings" in result:
                self.assertEqual([(h["name"], h["privileged"]) for h in ready], [*base, ("read-settings", False)])
                self.assertEqual([(h["name"], h["privileged"]) for h in result["hooks"]["WorkloadDone"]], base)
            else:
                self.assertEqual([(h["name"], h["privileged"]) for h in ready], base)
                self.assertEqual(result["hooks"]["WorkloadDone"], ready)
        return result

    def helper_payload(self, item):
        self.assertEqual(item["argv"][3], "_helper")
        return item["argv"][4], json.loads(item["argv"][5])

    def caladan_modules(self):
        """The host made ready for Caladan, without a cpuidle driver; returns the root of its modules."""
        import stack_caladan
        cpuidle = self.root / "sys/devices/system/cpu/cpuidle"
        cpuidle.mkdir(parents=True)
        (cpuidle / "current_driver").write_text("none\n")
        (cpuidle / "current_governor_ro").write_text("menu\n")
        extra = self.tmp / "caladan-mods/lib/modules" / os.uname().release / "extra"
        extra.mkdir(parents=True)
        for ko in ("fake_idle.ko", "ksched.ko"):
            (extra / ko).touch()
        patch = mock.patch.object(stack_caladan.STACK, "root", self.root)
        patch.start()
        self.addCleanup(patch.stop)
        return self.tmp / "caladan-mods"


class PlanTest(PlanHost):
    def test_linux_masstree_plan(self):
        result = self.run_plan("linux", cpus=[1])
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["host"], dict(
            vfio_bind=False,
            hugepages={"1G": 0, "2M": 0},
            sysctls={"net.ipv4.tcp_wmem": "4096 65536 65536", "net.ipv4.tcp_rmem": "4096 131072 131072"},
        ))
        self.assertEqual(result["tasks"], [dict(
            name="mtd",
            argv=[f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117", "--pin", "--cores=1"],
            env={},
            cpus=[1],
            completion="daemon",
            ready=None,
            sync_agents=["server"],
            stop=dict(signal="SIGINT", timeout_s=10),
            privileged=True,
        )])
        self.assertEqual(result["hooks"]["postprocess"], [])
        if os.access("/proc/net/snmp", os.R_OK):
            argv = result["hooks"]["ApplicationReady"][1]["argv"]
            self.assertRegex(subprocess.check_output(argv, text=True, timeout=10), r"^[0-9]+$")

    def test_server_user_follows_daemon_privilege(self):
        from selftest.test_launch_apps import H2OTest, MemcachedTest

        with mock.patch.object(os, "geteuid", return_value=1000):
            memcached = self.run_plan("linux", cell=MemcachedTest.cell)["tasks"][-1]
            h2o = self.run_plan("linux", cell=H2OTest.cell)["tasks"][-1]
        self.assertIs(memcached["privileged"], True)
        argv = memcached["argv"]
        self.assertEqual(argv[argv.index("-u") + 1], "root")
        self.assertIs(h2o["privileged"], True)
        argv = h2o["argv"]
        self.assertIn("user: root", Path(argv[argv.index("-c") + 1]).read_text().splitlines())

    def test_ntcp_hooks_and_vfio_bind(self):
        mlx5 = self.run_plan("ntcp", cpus=[1, 2])
        self.assertEqual(mlx5["host"], dict(vfio_bind=False, hugepages={"1G": 0, "2M": 4096}, sysctls={}))
        self.assertEqual([t["name"] for t in mlx5["tasks"]], ["setup-modules", "setup-nic", "mtd"])
        self.assertEqual([t["completion"] for t in mlx5["tasks"]], ["oneshot", "oneshot", "daemon"])
        self.assertTrue(all(t["privileged"] for t in mlx5["tasks"]))
        self.assertEqual([(h["name"], h["privileged"]) for h in mlx5["hooks"]["ApplicationReady"]],
                         [("ring_losses", True), ("retransmits", True)])
        self.assertEqual(mlx5["hooks"]["WorkloadDone"], mlx5["hooks"]["ApplicationReady"])
        self.assertEqual([h["name"] for h in mlx5["hooks"]["postprocess"]], ["cleanup-leftovers", "cleanup-nic"])

        i40e = self.run_plan("ntcp", cpus=[1, 2], endpoint=dict(
            address="10.10.1.2/24", port=2117, nic=dict(interface="eno1", pci=PCI, driver="i40e")))
        self.assertIs(i40e["host"]["vfio_bind"], True)
        self.assertEqual([t["name"] for t in i40e["tasks"]], ["setup-modules", "mtd"])
        self.assertEqual([h["name"] for h in i40e["hooks"]["postprocess"]], ["cleanup-leftovers"])

    def test_mtcp_dummy_interface_lifecycle(self):
        result = self.run_plan("mtcp", cpus=[1])
        self.assertEqual([t["name"] for t in result["tasks"]],
                         ["setup-modules", "setup-nic", "setup-dummy", "setup-files", "mtd"])
        self.assertEqual([t["completion"] for t in result["tasks"]],
                         ["oneshot", "oneshot", "oneshot", "oneshot", "daemon"])
        self.assertEqual([h["name"] for h in result["hooks"]["postprocess"]],
                         ["cleanup-leftovers", "restore-files", "cleanup-dummy", "cleanup-nic"])
        dummy_task = next(t for t in result["tasks"] if t["name"] == "setup-dummy")
        cmd, payload = self.helper_payload(dummy_task)
        self.assertEqual(cmd, "setup-dummy")
        self.assertEqual((payload["dummy"], payload["interface"], payload["cidr"]), ("mtcp0", "eno1", "10.10.1.2/24"))
        # Exercise the setup-dummy and cleanup-dummy helpers with mocked ip calls.
        calls = []
        with mock.patch.object(plan, "_run", side_effect=lambda argv, check=True: calls.append(argv)), \
                mock.patch.object(Path, "is_dir", return_value=True):
            self.assertEqual(plan.run_helper("setup-dummy", json.dumps(payload | dict(mac=MAC))), 0)
            cleanup_hook = next(h for h in result["hooks"]["postprocess"] if h["name"] == "cleanup-dummy")
            c_cmd, c_payload = self.helper_payload(cleanup_hook)
            self.assertEqual(plan.run_helper(c_cmd, json.dumps(c_payload)), 0)
        self.assertEqual(calls, [
            ["ip", "link", "del", "mtcp0"],
            ["ip", "link", "add", "mtcp0", "type", "dummy"],
            ["ip", "link", "set", "mtcp0", "address", MAC],
            ["ip", "addr", "add", "10.10.1.2/24", "dev", "mtcp0"],
            ["ip", "link", "set", "mtcp0", "up"],
            ["ip", "link", "del", "mtcp0"],
        ])

    def test_caladan_ksched_lifecycle(self):
        modules = self.caladan_modules()
        extra = modules / "lib/modules" / os.uname().release / "extra"
        result = self.run_plan("caladan", cpus=[1, 2, 3], options=dict(modules=str(modules)))
        self.assertEqual([t["name"] for t in result["tasks"]],
                         ["setup-modules", "setup-nic", "setup-files", "ksched-device", "iokerneld", "mtd"])
        self.assertEqual(result["host"]["sysctls"],
                         {"vm.max_map_count": "16777216", "kernel.shm_rmid_forced": "1"})
        self.assertEqual([h["name"] for h in result["hooks"]["postprocess"]],
                         ["cleanup-leftovers", "restore-files", "cleanup-nic", "cleanup-modules"])
        mod_cmd, mod_payload = self.helper_payload(result["tasks"][0])
        self.assertEqual(mod_cmd, "setup-modules")
        self.assertEqual(mod_payload["modules"][-2:], [
            [str(extra / "fake_idle.ko")],
            [str(extra / "ksched.ko"), "enable_pmu=0", "nouintr=1"],
        ])
        calls = []
        with mock.patch.object(plan, "_run", side_effect=lambda argv, check=True: calls.append(argv)), \
                mock.patch.object(Path, "is_dir", return_value=True):
            self.assertEqual(plan.run_helper(mod_cmd, json.dumps(mod_payload)), 0)
            c_cmd, c_payload = self.helper_payload(result["hooks"]["postprocess"][-1])
            self.assertEqual(c_payload["modules"], ["ksched", "fake_idle"])
            self.assertEqual(plan.run_helper(c_cmd, json.dumps(c_payload)), 0)
        self.assertEqual(calls, [
            ["rmmod", "ksched"], ["rmmod", "fake_idle"],
            ["modprobe", "mlx5_ib"], ["modprobe", "ib_uverbs"], ["modprobe", "rdma_ucm"],
            ["insmod", str(extra / "fake_idle.ko")],
            ["insmod", str(extra / "ksched.ko"), "enable_pmu=0", "nouintr=1"],
            ["rmmod", "ksched"], ["rmmod", "fake_idle"],
        ])

    def test_gvisor_address_flush_and_lro_lifecycle(self):
        self.pages(0, 0)
        result = self.run_plan("gvisor", cpus=[1])
        self.assertEqual([t["name"] for t in result["tasks"]], ["setup-nic", "mtd"])
        self.assertEqual([t["completion"] for t in result["tasks"]], ["oneshot", "daemon"])
        self.assertEqual([h["name"] for h in result["hooks"]["postprocess"]], ["cleanup-nic"])
        cmd, payload = self.helper_payload(result["tasks"][0])
        self.assertEqual((cmd, payload["flush_ipv4"], payload["offloads"]), ("setup-nic", True, ["lro"]))
        calls = []
        ethtool_reads = iter(["large-receive-offload: on\n", "large-receive-offload: off\n"])

        def fake_run(argv, check=True):
            calls.append(argv)
            if argv[:2] == ["ip", "-4"] and "show" in argv:
                return subprocess.CompletedProcess(
                    argv, 0,
                    "2: eno1    inet 10.10.1.2/24 brd 10.10.1.255 scope global eno1\n"
                    "2: eno1    inet 10.10.9.9/32 scope global eno1\n",
                    "",
                )
            if argv[:2] == ["ethtool", "-k"]:
                return subprocess.CompletedProcess(argv, 0, next(ethtool_reads), "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.object(plan, "_run", side_effect=fake_run):
            self.assertEqual(plan.run_helper(cmd, json.dumps(payload)), 0)
            c_cmd, c_payload = self.helper_payload(result["hooks"]["postprocess"][0])
            self.assertEqual(plan.run_helper(c_cmd, json.dumps(c_payload)), 0)
        self.assertEqual(calls, [
            ["ip", "-4", "-o", "addr", "show", "dev", "eno1"],
            ["ethtool", "-k", "eno1"],
            ["ip", "-4", "addr", "flush", "dev", "eno1"],
            ["ip", "link", "set", "eno1", "up"],
            ["ethtool", "-K", "eno1", "lro", "off"],
            ["ethtool", "-k", "eno1"],
            ["ip", "addr", "replace", "10.10.1.2/24", "brd", "10.10.1.255", "dev", "eno1"],
            ["ip", "addr", "replace", "10.10.9.9/32", "dev", "eno1"],
            ["ethtool", "-K", "eno1", "lro", "on"],
        ])
        # Verification fails loudly if LRO remains on after ethtool -K.
        with mock.patch.object(plan, "_run", return_value=subprocess.CompletedProcess([], 0, "large-receive-offload: on\n", "")):
            self.assertEqual(plan.run_helper(cmd, json.dumps(payload)), 1)

    def test_cleanup_nic_reports_failure_and_keeps_state_for_retry(self):
        result = self.run_plan("gvisor", cpus=[1])
        cmd, payload = self.helper_payload(result["hooks"]["postprocess"][0])
        state = Path(payload["state"])
        saved = dict(ipv4=[dict(cidr="10.10.1.2/24")], offloads=dict(lro="on"))
        state.write_text(json.dumps(saved))

        def run(argv, check=False, **_):
            failed = argv[:3] == ["ip", "addr", "replace"]
            output = "large-receive-offload: on\n" if argv[:2] == ["ethtool", "-k"] else ""
            result = subprocess.CompletedProcess(argv, int(failed), output, "device busy" if failed else "")
            if check:
                result.check_returncode()
            return result

        with mock.patch("subprocess.run", side_effect=run) as tools, contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(plan.run_helper(cmd, json.dumps(payload)), 1)
        self.assertIn("device busy", errors.getvalue())
        self.assertEqual(tools.call_args.args[0], ["ethtool", "-K", "eno1", "lro", "on"])
        self.assertEqual(json.loads(state.read_text()), saved)

    def test_cleanup_skips_absent_modules_and_dummy_but_reports_removal_failure(self):
        for cmd, payload in (("cleanup-modules", dict(modules=["ksched"], tools=dict(rmmod="false"))),
                             ("cleanup-dummy", dict(dummy="mtcp0", tools=dict(ip="false")))):
            with self.subTest(cmd=cmd), mock.patch.object(Path, "is_dir", return_value=False) as present, \
                    mock.patch("subprocess.run", wraps=subprocess.run) as run, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(plan.run_helper(cmd, json.dumps(payload)), 0)
                run.assert_not_called()
                present.return_value = True
                self.assertEqual(plan.run_helper(cmd, json.dumps(payload)), 1)

    def test_restore_files_continues_after_failure_and_retries(self):
        first, second, state = self.dir / "first", self.dir / "second", self.dir / "state"
        for path in (first, second):
            path.write_text("old\n")
        payload = json.dumps(dict(files={str(first): "new", str(second): "new"}, state=str(state)))
        self.assertEqual(plan.run_helper("setup-files", payload), 0)
        first.unlink()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(plan.run_helper("restore-files", payload), 1)
        self.assertEqual(second.read_text(), "old\n")
        first.write_text("new\n")
        self.assertEqual(json.loads(state.read_text()), {str(first): "old", str(second): "old"})
        self.assertEqual(plan.run_helper("restore-files", payload), 0)
        self.assertEqual((first.read_text(), second.read_text()), ("old\n", "old\n"))
        self.assertFalse(state.exists())

    def test_vpp_two_socket_readiness_and_hooks(self):
        result = self.run_plan("vpp", cpus=[1, 2, 3])
        self.assertEqual(result["host"], dict(vfio_bind=False, hugepages={"1G": 0, "2M": 4096}, sysctls={}))
        self.assertEqual([(t["name"], t["completion"], t["ready"], t["sync_agents"], t["stop"]) for t in result["tasks"]], [
            ("setup-modules", "oneshot", None, [], None),
            ("setup-nic", "oneshot", None, [], None),
            ("setup-files", "oneshot", None, [], None),
            ("vpp", "daemon", dict(kind="file", path="/run/vpp/app_ns_sockets/default"), [],
             dict(signal="SIGTERM", timeout_s=10)),
            ("vpp-ready", "oneshot", None, [], None),
            ("vpp-cli-1", "oneshot", None, [], None),
            ("vpp-cli-2", "oneshot", None, [], None),
            ("mtd", "daemon", None, ["server"], dict(signal="SIGINT", timeout_s=10)),
        ])
        vpp_ready = next(t for t in result["tasks"] if t["name"] == "vpp-ready")
        w_cmd, w_payload = self.helper_payload(vpp_ready)
        self.assertEqual(w_cmd, "wait-exec")
        self.assertIn(f"{self.dir}/cli.sock", w_payload["argv"])
        self.assertIn("/run/vpp/app_ns_sockets/default", w_payload["argv"])
        # Run the actual isolated python3 -IB helper against real Unix sockets: fails with one, passes with both.
        sock1, sock2 = self.tmp / "s1.sock", self.tmp / "s2.sock"
        check_argv = ["/bin/sh", "-c", '[ -S "$1" ] && [ -S "$2" ]', "sh", str(sock1), str(sock2)]
        helper_cmd = [sys.executable, "-IB", str(Path(plan.__file__).resolve()), "_helper", "wait-exec",
                      json.dumps(dict(argv=check_argv, timeout_s=0.15))]
        s1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(s1.close)
        s1.bind(str(sock1))
        self.assertNotEqual(subprocess.run(helper_cmd, capture_output=True).returncode, 0)
        s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(s2.close)
        s2.bind(str(sock2))
        self.assertEqual(subprocess.run(helper_cmd, capture_output=True).returncode, 0)
        self.assertEqual([h["name"] for h in result["hooks"]["ApplicationReady"]], ["ring_losses", "retransmits"])

    def test_spdk_stderr_readiness_and_hugepages(self):
        from selftest.test_launch_daemons import SPDK
        linux_spdk = self.run_plan("linux", cell=SPDK, cpus=[1], endpoint=dict(
            address="10.10.1.2", port=4420, nic=dict(interface="eno1", pci=PCI, driver="mlx5_core")))
        self.assertEqual(linux_spdk["host"]["hugepages"], {"1G": 0, "2M": 445})
        # Rhea combines stdout+stderr on one log_fd and regex-searches it via kind="stdout".
        self.assertEqual(linux_spdk["tasks"][-1]["ready"], dict(kind="stdout", pattern=r"bench ready\."))
        self.assertEqual(linux_spdk["tasks"][-1]["sync_agents"], [])
        self.assertIs(linux_spdk["tasks"][-1]["privileged"], True)

        mtcp_spdk = self.run_plan("mtcp", cell=SPDK, cpus=[1], endpoint=dict(
            address="10.10.1.2", port=4420, nic=dict(interface="eno1", pci=PCI, driver="mlx5_core")))
        self.assertEqual(mtcp_spdk["host"]["hugepages"], {"1G": 7, "2M": 4096})
        self.assertIn("setup-dummy", [t["name"] for t in mtcp_spdk["tasks"]])

    def test_rdma_has_empty_hooks(self):
        self.pages(0, 0)
        result = self.run_plan("rdma", cpus=[1])
        self.assertEqual(result["host"], dict(vfio_bind=False, hugepages={"1G": 0, "2M": 0}, sysctls={}))
        self.assertEqual([t["name"] for t in result["tasks"]], ["setup-modules", "mtd"])
        self.assertEqual(result["hooks"], dict(ApplicationReady=[], WorkloadDone=[], postprocess=[]))

    def test_recorder_plan_strict_minimal_and_postprocess_scratch(self):
        with mock.patch.object(sys, "path", [str(support.TESTS.parent / "launch" / "record"), *sys.path]):
            import linux as rec_linux
            import record
        scratch_root = self.tmp / "plan-scratch"
        scratch_root.mkdir()

        def no_hwtstamp(result):
            self.assertNotIn("SB_HWTSTAMP_STATE", result["tasks"][-1]["env"])
            self.assertNotIn("save-hwtstamp", [t["name"] for t in result["tasks"]])
            self.assertNotIn("restore-hwtstamp", [h["name"] for h in result["hooks"]["postprocess"]])

        def run_delegate(legacy):
            def native_run(argv, *, input, **_):
                stdout = io.StringIO()
                with mock.patch.object(sys, "stdin", io.StringIO(input)), contextlib.redirect_stdout(stdout):
                    status = launch.main(dict(self.cell, stack="linux", paths={}, ethtool="/ethtool"), self.root)
                return subprocess.CompletedProcess(argv, status, stdout.getvalue())

            with mock.patch.object(rec_linux, "core", side_effect=lambda n: {n}), \
                    mock.patch.object(record, "SCRATCH_ROOT", scratch_root), \
                    mock.patch("subprocess.run", side_effect=native_run):
                return rec_linux.launch("launcher", "loader", "split", "12345", "10000", legacy)

        with self.subTest(mode="silent"):
            silent = self.run_plan("linux", delegate=run_delegate, recorder="ebpf", options={})
            no_hwtstamp(silent)
            no_hwtstamp(self.run_plan("linux", delegate=run_delegate, recorder="ebpf", options=dict(record=False)))
            self.assertEqual(silent["tasks"][-1]["stop"], dict(signal="SIGINT", timeout_s=10))
            self.assertEqual(silent["hooks"]["postprocess"], [])
            self.assertEqual(list(scratch_root.iterdir()), [])
        with self.subTest(mode="recording"):
            active = self.run_plan("linux", delegate=run_delegate, recorder="ebpf",
                                   options=dict(record=dict(duration_ms=5000)))
            raw, = scratch_root.iterdir()
            self.assertEqual(active["tasks"][-1]["stop"], dict(signal="SIGINT", timeout_s=120))
            self.assertEqual(Path(active["tasks"][-1]["argv"][2]).name, "analyse.py")
            self.assertEqual([h["name"] for h in active["hooks"]["postprocess"]],
                             ["restore-hwtstamp", "cleanup-leftovers"])  # nothing to pack
            # Scratch dir is cleaned ONLY in postprocess, never pre-start.
            cleanup = next(h for h in active["hooks"]["postprocess"] if h["name"] == "cleanup-leftovers")
            c_cmd, c_payload = self.helper_payload(cleanup)
            self.assertEqual(c_cmd, "cleanup-leftovers")
            self.assertIn(str(raw), c_payload["patterns"])
            self.check_hwtstamp_recovery(active)
        # plan.py strictly rejects legacy recorder fields, the sniffer's modes and arrival_stamps.
        for bad_opts in (
            *(dict(record=mode) for mode in ("off", "discard", "keep")),
            dict(record=dict(dir="/var/tmp/x", delay_ms=0, window_ms=500, max_requests=100, interruptions=True)),
            dict(arrival_stamps=True),
        ):
            with self.subTest(bad_opts=bad_opts), self.assertRaises(StackError):
                self.run_plan("linux", delegate=run_delegate, recorder="ebpf", options=bad_opts)

    def test_sniffer_plan_of_h2o(self):
        from selftest.test_launch_apps import H2OTest
        with mock.patch.object(self, "cell", H2OTest.cell):
            self.test_sniffer_plan()

    def test_spdk_sniffer_plan(self):
        """SPDK's target also writes its PDUs, and is mTCP's poller as mtd is."""
        with mock.patch.object(sys, "path", [str(support.TESTS.parent / "launch" / "record"), *sys.path]):
            import record
        from selftest.test_launch_daemons import SPDK

        with mock.patch.object(self, "cell", SPDK):
            self.check_sniffer_plan(record, "ntcp", [1, 2], {})
            self.check_sniffer_plan(record, "iip", [1], dict(SB_ADDRESS="10.10.1.2", SB_PORT="2117"))
            self.check_sniffer_plan(record, "mtcp", [1], dict(SB_ADDRESS="10.10.1.2", SB_PORT="2117"), True,
                                    loader="loader")

    def test_sniffer_plan(self):
        with mock.patch.object(sys, "path", [str(support.TESTS.parent / "launch" / "record"), *sys.path]):
            import record

        self.check_sniffer_plan(record, "ntcp", [1, 2], {})
        # frameworks/record takes the server's address from the environment. In mTCP, TAS and VPP another thread than the
        # server's polls the NIC and shares memory with it: one of its process, or the daemon's on the CPUs after it.
        # Linux, gVisor and Caladan share none, even where iokerneld polls: they record no receive bursts.
        caladan = dict(modules=str(self.caladan_modules()), datapath="iokernel")
        for on, cpus, shared in (*((on, [1], False) for on in ("demikernel", "fstack", "iip", "ix", "seastar")),
                                 ("linux", [1], False), ("gvisor", [1], False), ("caladan", [1, 2, 3], False),
                                 ("mtcp", [1], True), ("tas", [1, 2, 3], True), ("vpp", [1, 2, 3], True)):
            for fixed in (False, True) if on != "linux" else (False,):
                with self.subTest(on=on, fixed=fixed), mock.patch.object(self, "cell", self.cell | dict(fixed=fixed)):
                    self.check_sniffer_plan(record, on, cpus, dict(SB_ADDRESS="10.10.1.2", SB_PORT="2117"), shared,
                                            loader="loader" if on == "mtcp" else None,
                                            settings=caladan if on == "caladan" else {})

        # Bad options are refused before the native launcher runs, by code that every sniffed stack shares.
        def refuse(legacy):
            return record.launch("launcher", "ntcp", "sniffer", json.dumps(legacy))

        for bad_opts in (*(dict(record=bad) for bad in (None, False, "on", dict(duration_ms=5000))),
                         dict(arrival_stamps=True)):
            for on in ("ntcp", "linux"):  # linux.py's options are not the sniffer's
                with self.subTest(on=on, bad_opts=bad_opts), self.assertRaises(StackError):
                    self.run_plan(on, delegate=refuse, recorder=True, options=bad_opts)
        with self.subTest(threads=2), self.assertRaisesRegex(record.RecordError, "one thread"):
            self.run_plan("ntcp", delegate=refuse, recorder=True, options=dict(threads=2, record="keep"))

    def check_sniffer_plan(self, record, on, cpus, address, shared=False, loader=None, settings={}):
        """The plans of <on>, whose server and daemon have <cpus>: the native one, and with the sniffer on the next CPU.
        <shared>: what polls the NIC and the server have the same SB_SHM.
        <loader>: the server starts it with its reader on the next CPU, and the sniffer has the one after.
        <settings>: the stack's own options."""
        paths = {} if on == "linux" else dict(backendLibs=self.libs, custom_dpdk=self.dpdk)
        cell = dict(self.cell, stack=on, paths=paths, ethtool="/ethtool")

        def run_delegate(legacy):
            def native_run(argv, *, input, **_):
                # The launcher's program with the recorder's arguments but for the root, run by another user than root.
                stdout = io.StringIO()
                with mock.patch.object(sys, "stdin", io.StringIO(input)), contextlib.redirect_stdout(stdout), \
                        mock.patch.object(os, "geteuid", return_value=1000):
                    status = launch.main(cell, self.root, *argv[2:])
                return subprocess.CompletedProcess(argv, status, stdout.getvalue())

            with mock.patch.object(record, "core", side_effect=lambda n: {n}), \
                    mock.patch("subprocess.run", side_effect=native_run):
                launched = json.loads(record.launch("launcher", on, "sniffer", json.dumps(legacy), loader=loader))
            if self.cell["app"] == "h2o":  # root starts it, and it must stay root
                self.assertIn("user: root", (self.dir / "h2o.conf").read_text().splitlines())
            return launched

        native_plan = json.loads(json.dumps(self.run_plan(on, cpus=cpus, options=settings)))
        self.assertEqual(native_plan["tasks"][-1]["cpus"], [1])
        for options in ({}, dict(record="off")):
            with self.subTest(options=options):
                self.assertEqual(self.run_plan(on, cpus=cpus, delegate=run_delegate, recorder=True,
                                               options=settings | options), native_plan)
        recorder_cpus = [cpus[-1] + 1, cpus[-1] + 2] if loader else [cpus[-1] + 1]
        for mode, marks, sniff, taken in (
                ("discard", "/dev/null", "/dev/null", "/dev/null"),
                ("keep", *(str(self.dir / name) for name in ("marks.bin", "sniff.bin", "taken.bin")))):
            with self.subTest(mode=mode):
                expected = json.loads(json.dumps(native_plan))
                tasks = expected["tasks"]
                server = tasks[-1]
                server["env"] |= dict(SB_MARKS=marks) | address
                if self.cell["app"] == "spdk":
                    server["env"]["SB_PDUS"] = marks.replace("marks.bin", "pdus.bin")
                if loader:
                    server["env"] |= dict(SB_RECORD=loader, SB_SERVER="1", SB_READER=str(recorder_cpus[0]),
                                          SB_OUT=taken)
                server["stop"]["timeout_s"] = 120
                running = [task for task in tasks if task["completion"] == "daemon"]  # the stack's daemon, the server
                if shared:
                    shm = f"/stackbench-{on}-{quote(str(self.dir), safe='')}"
                    for task in running:
                        task["env"]["SB_SHM"] = shm
                    cleanup, = (h for h in expected["hooks"]["postprocess"] if h["name"] == "cleanup-leftovers")
                    _, payload = self.helper_payload(cleanup)
                    payload["patterns"].append("/dev/shm" + shm)
                    cleanup["argv"][5] = json.dumps(payload)
                if on in ("linux", "gvisor"):  # no modules of their own: the sniffer's are those of a DPDK stack
                    tasks.insert(0, self.run_plan("iip", cpus=cpus)["tasks"][0])
                # After the host's setup, before all that runs beside it.
                setup = [task for task in tasks if task["name"].startswith("setup-")]
                tasks.insert(len(setup), dict(
                    name="nic-sniffer", argv=["sniffer", PCI, "eno1", "2117"], env=dict(SB_SNIFF=sniff),
                    cpus=recorder_cpus[-1:],
                    completion="daemon", ready=dict(kind="stdout", pattern="sniffing "), sync_agents=[],
                    stop=dict(signal="SIGTERM", timeout_s=120), privileged=True))
                if mode == "keep":
                    names = ["sniff.bin", "marks.bin", *(["pdus.bin"] if self.cell["app"] == "spdk" else []),
                             *(["taken.bin"] if on == "mtcp" else [])]
                    expected["hooks"]["postprocess"].append(dict(
                        name="pack-recordings", argv=["packer", "pack", *(str(self.dir / name) for name in names)],
                        privileged=True))
                self.assertEqual(self.run_plan(on, cpus=[*cpus, *recorder_cpus], delegate=run_delegate, recorder=True,
                                               options=settings | dict(record=mode)), expected)

    def check_hwtstamp_recovery(self, active):
        save = active["tasks"][0]
        restore, = [h for h in active["hooks"]["postprocess"] if h["name"] == "restore-hwtstamp"]
        self.assertEqual((save["name"], save["completion"], save["privileged"]), ("save-hwtstamp", "oneshot", True))
        self.assertTrue(restore["privileged"])
        cmd, payload = self.helper_payload(save)
        self.assertEqual(cmd, "save-hwtstamp")
        self.assertEqual(self.helper_payload(restore), ("restore-hwtstamp", payload))
        state = Path(payload["state"])
        self.assertEqual((payload["interface"], state.parent), ("eno1", self.dir))
        self.assertTrue(state.is_absolute())
        self.assertEqual(active["tasks"][-1]["env"]["SB_HWTSTAMP_STATE"], str(state))
        args = json.dumps(payload)
        original = [1, 2, 12]
        current = original.copy()
        apply_set = False

        def ioctl(fd, request, ifreq):
            name, address = struct.unpack_from("16sP", ifreq)
            self.assertEqual(name.rstrip(b"\0"), b"eno1")
            config = (ctypes.c_int * 3).from_address(address)
            if request == plan.SIOCGHWTSTAMP:
                config[:] = current
            else:
                self.assertEqual(request, plan.SIOCSHWTSTAMP)
                self.assertEqual(config[:], original)
                if apply_set:
                    current[:] = config[:]
            return 0

        with mock.patch("socket.socket"), mock.patch("fcntl.ioctl", side_effect=ioctl):
            self.assertEqual(plan.run_helper(cmd, args), 0)
            current[2] = 1  # Reader killed with HWTSTAMP_FILTER_ALL still enabled.
            with contextlib.redirect_stderr(io.StringIO()):
                # SET succeeds but the NIC still reports the changed filter.
                self.assertEqual(plan.run_helper("restore-hwtstamp", args), 1)
            self.assertEqual(json.loads(state.read_text()), original)
            apply_set = True
            self.assertEqual(plan.run_helper("restore-hwtstamp", args), 0)
        self.assertEqual(current, original)
        self.assertFalse(state.exists())

    def test_hwtstamp_unsupported_probe_skips_snapshot(self):
        state = self.dir / "state"
        payload = dict(interface="eno1", state=str(state))
        for code in (errno.EOPNOTSUPP, errno.ERANGE, errno.EINVAL):
            with self.subTest(code=code), mock.patch("socket.socket"), \
                    mock.patch("fcntl.ioctl", side_effect=OSError(code, os.strerror(code))) as ioctl:
                plan._helper_save_hwtstamp(payload)
                self.assertFalse(state.exists())
                plan._helper_restore_hwtstamp(payload)
                ioctl.assert_called_once_with(mock.ANY, plan.SIOCGHWTSTAMP, mock.ANY)

    def test_hwtstamp_probe_hard_errors(self):
        state = self.dir / "state"
        payload = dict(interface="eno1", state=str(state))
        for code in (errno.EIO, errno.EPERM):
            with self.subTest(code=code), mock.patch("socket.socket"), \
                    mock.patch("fcntl.ioctl", side_effect=OSError(code, os.strerror(code))), self.assertRaises(OSError):
                plan._helper_save_hwtstamp(payload)
        with mock.patch("socket.socket", side_effect=OSError(errno.EINVAL, "socket")), self.assertRaises(OSError):
            plan._helper_save_hwtstamp(payload)
        self.assertFalse(state.exists())

    def test_hwtstamp_restore_never_ignores_unsupported_ioctl(self):
        state = self.dir / "state"
        state.write_text("[0, 0, 1]")
        payload = dict(interface="eno1", state=str(state))
        # GET reports zeros, so restore must SET and read back the saved filter.
        for step in range(3):
            calls = [0] * step + [OSError(errno.EOPNOTSUPP, "restore")]
            with self.subTest(step=step), mock.patch("socket.socket"), mock.patch("fcntl.ioctl", side_effect=calls), \
                    self.assertRaises(OSError):
                plan._helper_restore_hwtstamp(payload)
            self.assertEqual(state.read_text(), "[0, 0, 1]")

    def test_version_1_ignores_unknown_fields_and_reads_nic_prefix_and_role_peers(self):
        result = self.run_plan("mtcp", cpus=[1], extra_ignored={"k": 1},
                               endpoint=dict(address="10.10.1.2",
                                             nic=dict(interface="eno1", pci=PCI, driver="mlx5_core",
                                                      mac=MAC, prefix=16)),
                               peers=dict(client_a=dict(address="10.10.2.3", port=2117),
                                          client_b=dict(address="10.10.3.4/16")))
        self.assertEqual(result["version"], 1)
        dummy_task = next(t for t in result["tasks"] if t["name"] == "setup-dummy")
        _, payload = self.helper_payload(dummy_task)
        self.assertEqual(payload["cidr"], "10.10.1.2/16")

    def test_plan_rejects_invalid_requests(self):
        for changes, message in (
                (dict(version=2), "unsupported plan version"),
                (dict(version=True), "unsupported plan version"),
                (dict(role="client"), "unsupported role"),
                (dict(peers=["10.10.1.3"]), "role-keyed object"),
                (dict(peers=dict(client="10.10.1.3")), "entry must be an object"),
                (dict(options=dict(bogus=1)), "unknown field 'bogus'"),
                (dict(endpoint=dict(address="10.10.1.2/24",
                                    nic=dict(interface="eno1", pci=PCI, driver="mlx5_core", prefix=16))),
                 "conflicts with CIDR"),
                (dict(endpoint=dict(address="10.10.1.2", prefix=24,
                                    nic=dict(interface="eno1", pci=PCI, driver="mlx5_core", prefix=16))),
                 "conflicts with endpoint.nic.prefix")):
            with self.subTest(changes=changes), self.assertRaisesRegex(StackError, message):
                self.run_plan("linux", **changes)

    def test_seastar_and_tas_mtu_constraints(self):
        meta = json.loads((support.TESTS.parent / "launch/stacks/meta.json").read_text())
        self.assertEqual(meta["stacks"]["seastar"]["mtu_min"], stacks.MTU)
        self.assertEqual(meta["stacks"]["seastar"]["mtu_max"], native.SEASTAR_MTU_MAX)
        self.assertEqual(meta["stacks"]["tas"]["mtu_min"], stacks.MTU)
        self.assertEqual(meta["stacks"]["tas"]["mtu_max"], stacks.MTU)
        self.assertEqual(meta["stacks"]["caladan"]["hugepages_2m"], stacks.CALADAN_PAGES)
        for name in stacks.DPDK:
            if name not in ("seastar", "tas"):
                self.assertEqual((meta["stacks"][name]["mtu_min"], meta["stacks"][name]["mtu_max"]),
                                 (stacks.MTU, native.MTU_MAX), name)
        with self.assertRaisesRegex(StackError, f"up to {native.SEASTAR_MTU_MAX}"):
            self.run_plan("seastar", cpus=[1], options=dict(mtu=9000))
        with self.assertRaisesRegex(StackError, f"MTU {stacks.MTU}, not 9000"):
            self.run_plan("tas", cpus=[1, 2, 3], options=dict(mtu=9000))
        ok = self.run_plan("seastar", cpus=[1], options=dict(mtu=native.SEASTAR_MTU_MAX))
        self.assertIn(str(native.SEASTAR_MTU_MAX), ok["tasks"][-1]["argv"])


class LaunchTest(Host):
    def test_masstree_on_linux(self):
        self.assertEqual(self.launch(), dict(nic="kernel", files=self.TCP_LIMITS, processes=[
            dict(name="mtd", argv=[f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117", "--pin", "--cores=1"],
                 env={}, cpus=[1], ready=dict(evalsync=True), stop="SIGINT")]))
        # The runner applies the sysctls; the launcher writes no files.
        self.assertEqual({p.name for p in self.tmp.iterdir()}, {"cell", "root"})
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_masstree_on_ntcp(self):
        config = str(self.dir / "ntcp.json")
        self.assertEqual(self.launch("ntcp", cpus=[1, 2, 3]), dict(
            nic="shared", modules=RDMA, leftovers=["/var/run/dpdk/rte", "/var/tmp/dpdk_net_mlx5_*"],
            retransmits=self.ntcp_retransmits("2"), processes=[
            dict(name="mtd", argv=[f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117"],
                 env=EAL | dict(NTCP_MUX_CONFIG=config), cpus=[1], ready=dict(evalsync=True), stop="SIGINT")]))
        self.assertEqual([path.name for path in self.dir.iterdir()], ["ntcp.json"])
        self.assertEqual(json.loads(Path(config).read_text()), dict(
            io="dpdk", pci=PCI, address="10.10.1.2", owners=1, prefix_len=24, gateway="10.10.1.3", mtu=1500, cpus=[1],
            housekeeping_cpus=[2], max_connections=1024, status=str(self.dir / "ntcp-status.json"),
            send_capacity=65536, receive_capacity=65536,
            devargs="dv_flow_en=1", eal_args=[]))

    def test_ntcp_follows_its_input(self):
        found = self.launch("ntcp", cpus=[4, 6, 8], app=dict(threads=2), mtu=9000, connections=3000)
        config = json.loads((self.dir / "ntcp.json").read_text())
        self.assertEqual((config["cpus"], config["housekeeping_cpus"], config["owners"], config["mtu"],
                          config["max_connections"]), ([4, 6], [8], 2, 9000, 3000))
        self.assertEqual((found["processes"][0]["cpus"], found["processes"][0]["argv"][2]), ([4, 6], "--threads=2"))
        # its retransmissions are read on the status writer's CPU
        self.assertEqual(found["retransmits"], self.ntcp_retransmits("8"))
        # an Intel port leaves its kernel driver, and takes no mlx5 device argument
        found = self.launch("ntcp", cpus=[1, 2], nic=dict(interface="eno1", pci=PCI, driver="i40e"))
        self.assertEqual((found["nic"], found["modules"]), ("vfio-pci", [["vfio-pci"]]))
        self.assertEqual(json.loads((self.dir / "ntcp.json").read_text())["devargs"], "")

    def test_what_ntcp_refuses(self):
        self.refused(r"ntcp needs 2 CPUs \(1 for the application's threads, 1 for its housekeeping\); cpus names 1", "ntcp")
        self.refused("no DPDK stack is known to run on a NIC of e1000 ", "ntcp", cpus=[1, 2],
                     nic=dict(interface="eno1", pci=PCI, driver="e1000"))
        self.refused("5000 connections, more than 4097 \\(ntcp: 5000 connections per owner, backlog 4096", "ntcp",
                     cpus=[1, 2], connections=5000)
        self.pages(4095, 16)
        self.refused(r"ntcp needs 4096 free hugepages of 2048 kB; the host has 4095 \(.*free_hugepages\)", "ntcp",
                     cpus=[1, 2])
        shutil.rmtree(self.root)
        self.refused("ntcp needs 4096 free hugepages of 2048 kB; the host has 0", "ntcp", cpus=[1, 2])

    def test_the_cpus_of_every_stack(self):
        # the application's first on each, so that every stack's runs on the same ones
        cpus = list(range(1, 9))
        for stack in stacks.STACKS:
            with self.subTest(stack=stack):
                self.assertEqual(launch.split(stack, cpus, 1, 1)["application"], [1])
        self.assertEqual(launch.split("caladan", cpus, 1), dict(application=[1], daemon=[2, 3], housekeeping=[]))
        self.assertEqual(launch.split("tas", cpus, 2, 1), dict(application=[1, 2], daemon=[3, 4, 5], housekeeping=[6]))
        with self.assertRaisesRegex(StackError, r"vpp needs 3 CPUs \(1 for the application's threads, 2 for its daemon\); "
                                    "cpus names 2"):
            launch.split("vpp", [1, 2], 1)

    def test_a_dpdk_stacks_leftovers(self):
        given = self.given()
        self.assertEqual(parts.dpdk_host(given), dict(nic="shared", modules=RDMA, leftovers=["/var/tmp/dpdk_net_mlx5_*"]))
        self.assertEqual(parts.dpdk_host(given, ["/dev/hugepages/rtemap_*"])["leftovers"],
                         ["/dev/hugepages/rtemap_*", "/var/tmp/dpdk_net_mlx5_*"])

    def test_the_application_gets_the_first_cpus(self):
        process, = self.launch(cpus=[4, 2, 7, 9, 11], app=dict(threads=2), port=7000)["processes"]
        self.assertEqual((process["cpus"], process["argv"][2:]), ([4, 2], ["--threads=2", "--port=7000", "--pin", "--cores=4,2"]))
        # one application core unless told otherwise, however many CPUs the server has
        process, = self.launch(cpus=[4, 2])["processes"]
        self.assertEqual((process["cpus"], process["argv"][2:]), ([4], ["--threads=1", "--port=2117", "--pin",
                                                                        "--cores=4"]))

    def test_too_few_cpus(self):
        self.refused(r"linux needs 1 CPUs \(1 for the application's threads\); cpus names 0", cpus=[])
        self.refused(r"linux needs 4 CPUs \(4 for the application's threads\); cpus names 3", cpus=[1, 2, 3],
                     app=dict(threads=4))
        self.refused("linux serves with 1, 2, 4 threads, not 3", cpus=[1, 2, 3], app=dict(threads=3))

    def test_the_schema(self):
        for changes, message in (
                (dict(gateway=None), r"the input has unknown fields: gateway"),
                (dict(app=dict(thread=1)), r"app has unknown fields: thread \(it takes threads\)"),
                (dict(stack=dict(tso=True)), r"stack has unknown fields: tso \(it takes none\)"),
                (dict(app=dict(threads=True)), r"app: threads is true, not of type int"),
                (dict(nic=dict(interface="eno1", pci="0000:03:00.1")), r"nic lacks driver"),
                (dict(nic=dict(interface="eno1", pci="03:00.1", driver="mlx5_core")), r"nic: pci '03:00.1' is not a PCI"),
                (dict(nic=dict(interface="", pci="0000:03:00.1", driver="mlx5_core")), r"nic: interface is empty"),
                (dict(port="2117"), r"port is \"2117\", not of type int"),
                (dict(port=0), r"port 0 is not 1 to 65535"),
                (dict(mtu=0), r"mtu 0 is not positive"),
                (dict(connections=5000), r"5000 connections, more than 4096 \(Linux: listen\(\) backlog"),
                (dict(prefix=33), r"prefix 33 is not 1 to 32"),
                (dict(address="10.10.1"), r"address: .*10\.10\.1"),
                (dict(peers=[]), r"peers names no client"),
                (dict(peers=["10.10.2.3"]), r"peers: 10\.10\.2\.3 is not on the server's link 10\.10\.1\.0/24"),
                (dict(peers=["10.10.1.2"]), r"peers: 10\.10\.1\.2 is the server's own address"),
                (dict(cpus=[1, 1]), r"cpus \[1, 1\] are not distinct CPU numbers"),
                (dict(cpus=["1"]), r"cpus \[\"1\"\] are not distinct CPU numbers"),
                (dict(cpus=[True]), r"cpus \[true\] are not distinct CPU numbers"),
                (dict(dir="cell"), r"dir 'cell' is not an existing absolute directory"),
                (dict(dir=str(self.tmp / "none")), r"dir '.*none' is not an existing absolute directory")):
            with self.subTest(changes=changes):
                self.refused(message, **changes)
        for text, message in (("", "the input is not JSON"), ("[]", r"the input is \[\], not an object"),
                              ("{}", "the input lacks dir, address, prefix, peers, port, connections, mtu, cpus, nic, "
                                     "app, stack")):
            with self.subTest(text=text), self.assertRaisesRegex(StackError, message):
                launch.launch(CELL, text)

    def test_settings(self):
        found = self.output(cpus=[1, 2], app=dict(threads=2), port=7000, connections=32)
        self.assertEqual(found["settings"], dict(stack={}, app=dict(
            threads=dict(value=2, source="passed"), buffers=dict(value=65536, source="passed"),
            logging=dict(value=False, source="passed"),
            port=dict(value=7000, source="passed"), connections=dict(value=32, source="passed"),
            transparent_hugepage_enabled=dict(value="madvise", source="read"),
            transparent_hugepage_defrag=dict(value="defer+madvise", source="read"))))

    def test_masstree_needs_transparent_huge_pages(self):
        for on in ("linux", "gvisor", "ntcp"):
            self.transparent("always madvise [never]")
            self.refused("mtd needs huge pages; .*/transparent_hugepage/enabled says never", on, cpus=[1, 2])
            self.transparent("[always] madvise never")
            self.assertEqual(self.output(on, cpus=[1, 2])["settings"]["app"]["transparent_hugepage_enabled"],
                             dict(value="always", source="read"))
        (self.root / "sys/kernel/mm/transparent_hugepage/enabled").unlink()
        with self.assertRaises(FileNotFoundError):
            self.output()

    def test_anon_huge_pages(self):
        argv = self.output()["anon_huge_pages"]

        def read(*pid):
            run = subprocess.run([*argv, *pid], cwd="/", env={}, capture_output=True, text=True, timeout=10)
            return run.returncode, run.stdout, run.stderr

        # a process whose program is called mtd, with 8 MiB it asked huge pages for, says what the kernel says of it
        program, code = self.tmp / "mtd", ("import mmap; m = mmap.mmap(-1, 8 << 20); m.madvise(mmap.MADV_HUGEPAGE); "
                                           "m.write(b'x' * (8 << 20)); print(flush=True); input()")
        shutil.copy(os.path.realpath(sys.executable), program)
        with subprocess.Popen([sys.executable, "-c", code], executable=program, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as server:
            server.stdout.readline()
            kernel = Path(f"/proc/{server.pid}/smaps_rollup").read_text().split("AnonHugePages:")[1].split()[0]
            self.assertEqual(read(str(server.pid)), (0, f"{kernel}\n", ""))
            server.communicate(b"\n")
        # another process, as a wrapper around the server would be; one that has ended; none
        for pid, message in (([str(os.getpid())], f"process {os.getpid()} is .*, not mtd"),
                             ([str(server.pid)], "No such file or directory"), ([], "missing 1 required positional")):
            status, out, error = read(*pid)
            self.assertEqual((status, out), (1, ""))
            self.assertRegex(error, f"^anon_huge_pages: .*{message}")

    def test_workload_keywords(self):
        for workload, error in ((dict(port=2117, connections=256), "missing.*logging"),
                                (dict(CELL["workload"], log=False), "unexpected keyword argument 'log'")):
            with self.subTest(workload=workload), self.assertRaisesRegex(TypeError, error):
                launch.launch(dict(CELL, workload=workload), json.dumps(self.given()), self.root)

    def test_main(self):
        for changes, status in ((dict(), 0), (dict(cpus=[]), 1)):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(self.given(**changes)))), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(launch.main(CELL, self.root), status)
            if status:
                self.assertEqual((out.getvalue(), err.getvalue()), (
                    "", "stackbench-launch masstree.linux: linux needs 1 CPUs (1 for the application's threads); cpus "
                        "names 0\n"))
            else:
                self.assertEqual((json.loads(out.getvalue()), err.getvalue()), (self.output(), ""))


class StackSettingsPlanTest(PlanHost):
    def setUp(self):
        super().setUp()
        self.pages(8192, 16)
        self.caladan_mods = str(self.caladan_modules())

    def all_cells(self):
        from selftest.test_launch_apps import H2OTest, KnotTest, MemcachedTest
        from selftest.test_launch_daemons import SPDK
        return [CELL, MemcachedTest.cell, H2OTest.cell, KnotTest.cell, SPDK]

    def stack_opts(self, on):
        return dict(modules=self.caladan_mods) if on == "caladan" else {}

    def run_into(self, workdir, cell, on, req_changes, *, drop_options=False):
        paths = {} if on in ("linux", "rdma") else dict(backendLibs=self.libs, custom_dpdk=self.dpdk)
        target = dict(cell, stack=on, paths=paths, ethtool="/ethtool")
        req = self.request(workdir=str(workdir), cpus=[1, 2, 3, 4], **req_changes)
        if drop_options:
            req.pop("options", None)
        result = plan.plan(target, json.dumps(req), self.root)
        written = {str(p.relative_to(workdir)): p.read_bytes() for p in workdir.rglob("*") if p.is_file()}
        return result, written

    def test_empty_settings_identical_for_every_stack_and_application(self):
        only = {"rdma": {"masstree"}}
        idx = 0
        for cell in self.all_cells():
            app = cell["app"]
            for stack in (*stacks.STACKS, *stacks.LAUNCHED):
                fixed_choices = (False, True) if stacks.has_fixed(stack) else (False,)
                for fixed in fixed_choices:
                    if not fixed and stack in only and app not in only[stack]:
                        continue
                    idx += 1
                    with self.subTest(app=app, stack=stack, fixed=fixed):
                        # Same basename ("cell") because demikernel uses dir.name as DPDK --file-prefix.
                        dir_none = self.tmp / f"e{idx}a" / "cell"
                        dir_empty = self.tmp / f"e{idx}b" / "cell"
                        dir_none.mkdir(parents=True)
                        dir_empty.mkdir(parents=True)
                        c = dict(cell, fixed=fixed)
                        base_opts = self.stack_opts(stack)
                        req_base = dict(endpoint=dict(
                            address="10.10.1.2", port=cell["workload"]["port"],
                            nic=dict(interface="eno1", pci=PCI, driver="mlx5_core", prefix=24)))
                        req_no_opts = req_base | (dict(options=base_opts) if base_opts else {})
                        req_empty = req_base | dict(options=dict(base_opts))
                        plan_none, files_none = self.run_into(dir_none, c, stack, req_no_opts,
                                                              drop_options=not base_opts)
                        plan_empty, files_empty = self.run_into(dir_empty, c, stack, req_empty)
                        norm = lambda obj, d: json.loads(json.dumps(obj).replace(str(d), "<DIR>"))
                        norm_files = lambda fs, d: {k: v.replace(str(d).encode(), b"<DIR>") for k, v in fs.items()}
                        self.assertEqual(norm(plan_none, dir_none), norm(plan_empty, dir_empty))
                        self.assertEqual(norm_files(files_none, dir_none), norm_files(files_empty, dir_empty))
                        self.assertNotIn("settings", plan_empty)
                        self.assertNotIn("read-settings", [h["name"] for h in plan_empty["hooks"]["ApplicationReady"]])
                        self.assertNotIn("check-settings", [h["name"] for h in plan_empty["hooks"]["postprocess"]])

    def test_top_level_settings_field_pinned(self):
        plain = self.run_plan("linux", cpus=[1], options=dict(threads=1, connections=64, mtu=1500))
        self.assertNotIn("settings", plain)
        tuned = self.run_plan("linux", cpus=[1], options=dict(gro_normal_batch=16, enable_busy_polling="on"))
        self.assertEqual(tuned["settings"], dict(gro_normal_batch=16, enable_busy_polling="on"))

    def test_every_setting_reaches_its_place(self):
        from selftest.test_launch_daemons import SPDK

        # All 9 DPDK stacks: mlx5 devargs (fstack omits rxq_cqe_comp_en and uses extra_eal_args=--allow=...)
        dpdk_stacks = ("demikernel", "fstack", "iip", "ix", "mtcp", "ntcp", "seastar", "tas", "vpp")
        for on in dpdk_stacks:
            with self.subTest(mlx5=on):
                d = Path(tempfile.mkdtemp(dir=self.tmp))
                c = dict(CELL, fixed=stacks.has_fixed(on))
                switches = dict(txqs_min_inline=0, sq_db_nc=1)
                if on != "fstack":
                    switches["rxq_cqe_comp_en"] = 0
                result, files = self.run_into(d, c, on, dict(options=switches))
                self.assertEqual(result["settings"], switches)
                self.assertIn("check-settings", [h["name"] for h in result["hooks"]["postprocess"]])
                want_tail = "txqs_min_inline=0,sq_db_nc=1" if on == "fstack" else "txqs_min_inline=0,rxq_cqe_comp_en=0,sq_db_nc=1"
                if on == "ix":
                    self.assertIn(f'devices="{PCI},dv_flow_en=1,{want_tail}"\n', files["ix.cfg"].decode())
                elif on == "mtcp":
                    self.assertIn(f"eal_allow = {PCI},{want_tail}\n", files["mtcp.conf"].decode())
                elif on == "iip":
                    argv = result["tasks"][-1]["argv"]
                    self.assertEqual(argv[argv.index("-a") + 1], f"{PCI},{want_tail}")
                elif on == "seastar":
                    argv = result["tasks"][-1]["argv"]
                    self.assertEqual(argv[argv.index("--dpdk-allow") + 1], f"{PCI},{want_tail}")
                elif on == "fstack":
                    ini = files["fstack.ini"].decode()
                    self.assertIn(f"\nextra_eal_args=--allow={PCI},{want_tail}\n", ini)
                    self.assertNotIn("\nallow=", ini)
                elif on == "demikernel":
                    self.assertIn(f'"-a", "{PCI},{want_tail}"', files["catnip.yaml"].decode())
                elif on == "ntcp":
                    self.assertEqual(json.loads(files["ntcp.json"])["devargs"], f"dv_flow_en=1,{want_tail}")
                elif on == "tas":
                    daemon = next(t for t in result["tasks"] if t["name"] == "tas-dp")
                    self.assertIn(f"--dpdk-extra={PCI},{want_tail}", daemon["argv"])
                elif on == "vpp":
                    self.assertIn(f" devargs {want_tail} }}", files["startup.conf"].decode())

        # fstack without switches stays in allow=
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        _, f_plain = self.run_into(d, dict(CELL, fixed=True), "fstack", dict(options={}))
        self.assertIn(f"\nallow={PCI}\n", f_plain["fstack.ini"].decode())
        self.assertNotIn("extra_eal_args=", f_plain["fstack.ini"].decode())

        # caladan-fixed: runtime_spinning_kthreads + SPDK flush_bytes
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        cal_opts = dict(modules=self.caladan_mods, runtime_spinning_kthreads=1, flush_bytes=131072)
        res, files = self.run_into(d, dict(SPDK, fixed=True), "caladan", dict(
            options=cal_opts, endpoint=dict(address="10.10.1.2", port=4420,
                                            nic=dict(interface="eno1", pci=PCI, driver="mlx5_core", prefix=24))))
        self.assertIn("runtime_spinning_kthreads 1\n", files["runtime.config"].decode())
        self.assertEqual(res["tasks"][-1]["env"]["SB_SET_FLUSH_BYTES"], "131072")
        self.assertEqual(res["settings"], dict(runtime_spinning_kthreads=1, flush_bytes=131072))

        # demikernel-fixed: tx_limit
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        res, _ = self.run_into(d, dict(CELL, fixed=True), "demikernel", dict(options=dict(tx_limit=480)))
        self.assertEqual(res["tasks"][-1]["env"]["SB_SET_TX_LIMIT"], "480")

        # gvisor-fixed: yield_cadence, qdisc, packet_buf_size, gogc
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        gv = dict(yield_cadence=4, qdisc="none", packet_buf_size=8388608, gogc=200)
        res, _ = self.run_into(d, dict(CELL, fixed=True), "gvisor", dict(options=gv))
        env = res["tasks"][-1]["env"]
        self.assertEqual((env["SB_SET_YIELD_CADENCE"], env["SB_SET_QDISC"],
                          env["SB_SET_PACKET_BUF_SIZE"], env["GOGC"]), ("4", "none", "8388608", "200"))

        # iip-fixed: receive_budget, receive_gap_ns
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        res, _ = self.run_into(d, dict(CELL, fixed=True), "iip",
                               dict(options=dict(receive_budget=150, receive_gap_ns=100000)))
        self.assertEqual((res["tasks"][-1]["env"]["SB_SET_RECEIVE_BUDGET"],
                          res["tasks"][-1]["env"]["SB_SET_RECEIVE_GAP_NS"]), ("150", "100000"))

        # ix-fixed: batch
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        _, files = self.run_into(d, dict(CELL, fixed=True), "ix", dict(options=dict(batch=128)))
        self.assertIn("\nbatch=128\n", files["ix.cfg"].decode())

        # linux: sysctls + gro_flush_timeout via setup-files/restore-files + --enable-busy-polling
        lx_opts = dict(gro_normal_batch=16, busy_poll=50, busy_read=100,
                       gro_flush_timeout=2000, enable_busy_polling="on")
        res = self.run_plan("linux", cpus=[1], options=lx_opts)
        self.assertEqual(res["settings"], lx_opts)
        self.assertEqual(res["host"]["sysctls"],
                         {"net.ipv4.tcp_wmem": "4096 65536 65536", "net.ipv4.tcp_rmem": "4096 131072 131072"})
        self.assertEqual(res["tasks"][-1]["argv"][-2:], ["--", "--enable-busy-polling"])
        setup = next(t for t in res["tasks"] if t["name"] == "setup-files")
        cmd, payload = self.helper_payload(setup)
        self.assertEqual(cmd, "setup-files")
        self.assertEqual(payload["files"], {
            "/proc/sys/net/core/gro_normal_batch": "16",
            "/proc/sys/net/core/busy_poll": "50",
            "/proc/sys/net/core/busy_read": "100",
            "/sys/class/net/eno1/gro_flush_timeout": "2000",
        })
        self.assertEqual([h["name"] for h in res["hooks"]["postprocess"]], ["restore-files", "check-settings"])
        # Exercise real save and rollback of all four Linux host files.
        fake_files = {}
        for idx, (orig, new) in enumerate((("8", "16"), ("0", "50"), ("0", "100"), ("0", "2000"))):
            p = self.tmp / f"lx_{idx}"
            p.write_text(f"{orig}\n")
            fake_files[str(p)] = new
        state = str(self.tmp / "lx_state.json")
        fake_payload = json.dumps(dict(files=fake_files, state=state))
        self.assertEqual(plan.run_helper("setup-files", fake_payload), 0)
        self.assertEqual([Path(p).read_text().strip() for p in fake_files], ["16", "50", "100", "2000"])
        self.assertEqual(plan.run_helper("restore-files", fake_payload), 0)
        self.assertEqual([Path(p).read_text().strip() for p in fake_files], ["8", "0", "0", "0"])
        self.assertFalse(Path(state).exists())
        # enable_busy_polling="off" adds no --enable-busy-polling flag
        res_off = self.run_plan("linux", cpus=[1], options=dict(enable_busy_polling="off"))
        self.assertNotIn("--enable-busy-polling", res_off["tasks"][-1]["argv"])

        # ntcp: four own settings in ntcp.json "settings" + SPDK flush_bytes in env
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        ntcp_opts = dict(receive_gap_ns=100000, receive_budget=600, work_budget_receive=128,
                         tx_flush_threshold=16, flush_bytes=524288)
        res, files = self.run_into(d, SPDK, "ntcp", dict(
            options=ntcp_opts, endpoint=dict(address="10.10.1.2", port=4420,
                                             nic=dict(interface="eno1", pci=PCI, driver="mlx5_core", prefix=24))))
        cfg = json.loads(files["ntcp.json"])
        self.assertEqual(cfg["settings"], dict(receive_gap_ns=100000, receive_budget=600,
                                               work_budget_receive=128, tx_flush_threshold=16))
        self.assertEqual(res["tasks"][-1]["env"]["SB_SET_FLUSH_BYTES"], "524288")

        # seastar-fixed: force_poll_cadence, native_send_queue_space
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        res, _ = self.run_into(d, dict(CELL, fixed=True), "seastar",
                               dict(options=dict(force_poll_cadence=2, native_send_queue_space=425984)))
        self.assertEqual((res["tasks"][-1]["env"]["SB_SET_FORCE_POLL_CADENCE"],
                          res["tasks"][-1]["env"]["SB_SET_NATIVE_SEND_QUEUE_SPACE"]), ("2", "425984"))

        # tas-fixed: SPDK max_events_per_poll in server env (not tas-dp daemon)
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        res, _ = self.run_into(d, dict(SPDK, fixed=True), "tas", dict(
            options=dict(max_events_per_poll=16),
            endpoint=dict(address="10.10.1.2", port=4420,
                          nic=dict(interface="eno1", pci=PCI, driver="mlx5_core", prefix=24))))
        self.assertEqual(res["tasks"][-1]["env"]["SB_SET_MAX_EVENTS_PER_POLL"], "16")
        tas_dp = next(t for t in res["tasks"] if t["name"] == "tas-dp")
        self.assertNotIn("SB_SET_MAX_EVENTS_PER_POLL", tas_dp["env"])

        # vpp: no_multi_seg modes
        for mode, expect, forbid in (
                ("off", None, "no-multi-seg"),
                ("no-multi-seg", " } no-multi-seg }", "enable-mbuf-fast-free"),
                ("no-multi-seg-fast-free", " } no-multi-seg enable-mbuf-fast-free }", None)):
            with self.subTest(vpp_no_multi_seg=mode):
                d = Path(tempfile.mkdtemp(dir=self.tmp))
                res, files = self.run_into(d, CELL, "vpp", dict(options=dict(no_multi_seg=mode)))
                startup = files["startup.conf"].decode()
                if expect:
                    self.assertIn(expect, startup)
                if forbid:
                    self.assertNotIn(forbid, startup)
                self.assertIn("read-settings", [h["name"] for h in res["hooks"]["ApplicationReady"]])
                self.assertNotIn("read-settings", [h["name"] for h in res["hooks"]["WorkloadDone"]])

    def test_refusals(self):
        # Unknown setting names (including rxq_cqe_comp_en on fstack-fixed)
        for on, fixed, opts, needle in (
                ("linux", False, dict(bogus_knob=1), "bogus_knob"),
                ("fstack", True, dict(rxq_cqe_comp_en=0), "rxq_cqe_comp_en"),
                ("mtcp", True, dict(batch=64), "batch")):
            with self.subTest(unknown=(on, opts)):
                with self.assertRaisesRegex(StackError, needle):
                    self.run_plan(on, cell=dict(CELL, fixed=fixed), options=opts)
                with mock.patch.object(self, "cell", dict(CELL, fixed=fixed)):
                    self.refused(needle, on, cpus=[1, 2, 3], stack=opts)

        # Wrong types (including bool for int)
        for on, fixed, opts, needle in (
                ("ix", True, dict(batch="64"), "batch.*integer"),
                ("ix", True, dict(batch=True), "batch.*integer"),
                ("ntcp", False, dict(txqs_min_inline=True), "txqs_min_inline.*integer"),
                ("ntcp", False, dict(txqs_min_inline=False), "txqs_min_inline.*integer"),
                ("linux", False, dict(gro_normal_batch=False), "gro_normal_batch.*integer"),
                ("gvisor", True, dict(qdisc=0), "qdisc.*string"),
                ("vpp", False, dict(no_multi_seg=1), "no_multi_seg.*string")):
            with self.subTest(wrong_type=(on, opts)):
                with self.assertRaisesRegex(StackError, needle):
                    self.run_plan(on, cell=dict(CELL, fixed=fixed), options=opts)
                with mock.patch.object(self, "cell", dict(CELL, fixed=fixed)):
                    self.refused(needle, on, cpus=[1, 2, 3], stack=opts)

        # Out of range / invalid word
        for on, fixed, opts, needle in (
                ("ix", True, dict(batch=31), "batch.*32..128"),
                ("ix", True, dict(batch=129), "batch.*32..128"),
                ("linux", False, dict(gro_normal_batch=3), "gro_normal_batch.*4..16"),
                ("linux", False, dict(enable_busy_polling="yes"), "enable_busy_polling"),
                ("gvisor", True, dict(qdisc="fq"), "qdisc"),
                ("vpp", False, dict(no_multi_seg="fast-free"), "no_multi_seg"),
                ("ntcp", False, dict(txqs_min_inline=1), "txqs_min_inline.*not one of 8, 0"),
                ("ntcp", False, dict(txqs_min_inline=7), "txqs_min_inline.*not one of 8, 0"),
                ("ntcp", False, dict(txqs_min_inline=9), "txqs_min_inline.*not one of 8, 0"),
                ("ntcp", False, dict(sq_db_nc=-1), "sq_db_nc.*0..1")):
            with self.subTest(out_of_range=(on, opts)):
                with self.assertRaisesRegex(StackError, needle):
                    self.run_plan(on, cell=dict(CELL, fixed=fixed), options=opts)
                with mock.patch.object(self, "cell", dict(CELL, fixed=fixed)):
                    self.refused(needle, on, cpus=[1, 2, 3], stack=opts)

        # VPP no_multi_seg other than "off" is refused at any MTU other than 1500
        for mode in ("no-multi-seg", "no-multi-seg-fast-free"):
            for bad_mtu in (9000, 1501):
                with self.subTest(vpp_no_multi_seg=mode, mtu=bad_mtu):
                    needle = rf"no_multi_seg.*MTU 1500, not {bad_mtu}"
                    with self.assertRaisesRegex(StackError, needle):
                        self.run_plan("vpp", cpus=[1, 2, 3], options=dict(mtu=bad_mtu, no_multi_seg=mode))
                    self.refused(needle, "vpp", cpus=[1, 2, 3], mtu=bad_mtu, stack=dict(no_multi_seg=mode))
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        vpp_off_9k = self.run_plan("vpp", workdir=str(d), cpus=[1, 2, 3], options=dict(mtu=9000, no_multi_seg="off"))
        self.assertEqual(vpp_off_9k["settings"], dict(no_multi_seg="off"))
        self.assertNotIn("no-multi-seg", (d / "startup.conf").read_text())
        self.assertIn("tcp { mtu 9000 }\n", (d / "startup.conf").read_text())

        # Wrong application (spdk-only settings on masstree)
        for on, fixed, opts in (
                ("caladan", True, dict(modules=self.caladan_mods, flush_bytes=131072)),
                ("ntcp", False, dict(flush_bytes=131072)),
                ("tas", True, dict(max_events_per_poll=16))):
            with self.subTest(wrong_app=(on, opts)):
                with self.assertRaisesRegex(StackError, "only for spdk, not masstree"):
                    self.run_plan(on, cell=dict(CELL, fixed=fixed), options=opts)
                with mock.patch.object(self, "cell", dict(CELL, fixed=fixed)):
                    self.refused("only for spdk, not masstree", on, cpus=[1, 2, 3], stack=opts)

        # Original (not -fixed) stacks that have a -fixed build refuse any setting
        for on, opts in (
                ("caladan", dict(modules=self.caladan_mods, runtime_spinning_kthreads=1)),
                ("demikernel", dict(tx_limit=480)),
                ("fstack", dict(txqs_min_inline=0)),
                ("gvisor", dict(gogc=200)),
                ("iip", dict(receive_budget=150)),
                ("ix", dict(batch=32)),
                ("mtcp", dict(sq_db_nc=1)),
                ("seastar", dict(force_poll_cadence=2)),
                ("tas", dict(txqs_min_inline=0))):
            with self.subTest(original=on):
                with self.assertRaisesRegex(StackError, f"requires {on}-fixed, not original {on}"):
                    self.run_plan(on, cell=dict(CELL, fixed=False), options=opts)
                with mock.patch.object(self, "cell", dict(CELL, fixed=False)):
                    self.refused(f"requires {on}-fixed, not original {on}", on, cpus=[1, 2, 3], stack=opts)

        # mlx5 switches refused on any non-mlx5_core NIC (i40e, ixgbe), while non-mlx5 settings still work
        for driver in ("i40e", "ixgbe"):
            nic = dict(interface="eno1", pci=PCI, driver=driver, prefix=24)
            for on, fixed, opt in (
                    ("ntcp", False, dict(txqs_min_inline=0)),
                    ("ix", True, dict(rxq_cqe_comp_en=0)),
                    ("vpp", False, dict(sq_db_nc=1))):
                with self.subTest(driver=driver, on=on, opt=opt):
                    with self.assertRaisesRegex(StackError, f"requires a mlx5_core NIC, not {driver}"):
                        self.run_plan(on, cell=dict(CELL, fixed=fixed), options=opt,
                                      endpoint=dict(address="10.10.1.2", port=2117, nic=nic))
                    with mock.patch.object(self, "cell", dict(CELL, fixed=fixed)):
                        self.refused(f"requires a mlx5_core NIC, not {driver}", on, cpus=[1, 2, 3],
                                     nic=dict(interface="eno1", pci=PCI, driver=driver), stack=opt)
        ok_i40e = self.run_plan("ix", cell=dict(CELL, fixed=True), options=dict(batch=32),
                                endpoint=dict(address="10.10.1.2", port=2117,
                                              nic=dict(interface="eno1", pci=PCI, driver="i40e", prefix=24)))
        self.assertEqual(ok_i40e["settings"], dict(batch=32))

    def test_read_settings_linux_and_vpp(self):
        # Linux ApplicationReady hook reads sysctls + sysfs into settings-ready.log
        net_core = self.root / "proc/sys/net/core"
        net_core.mkdir(parents=True)
        for name, val in (("gro_normal_batch", "16"), ("busy_poll", "50"), ("busy_read", "100")):
            (net_core / name).write_text(f"{val}\n")
        (self.root / "sys/class/net/eno1/gro_flush_timeout").write_text("2000\n")
        lx = self.run_plan("linux", cpus=[1], options=dict(gro_normal_batch=16))
        hook = next(h for h in lx["hooks"]["ApplicationReady"] if h["name"] == "read-settings")
        cmd, payload = self.helper_payload(hook)
        self.assertEqual(cmd, "read-settings")
        self.assertEqual(plan.run_helper(cmd, json.dumps(payload | dict(root=str(self.root)))), 0)
        self.assertEqual((self.dir / "settings-ready.log").read_text().splitlines(), [
            "sb: setting gro_normal_batch=16",
            "sb: setting busy_poll=50",
            "sb: setting busy_read=100",
            "sb: setting gro_flush_timeout=2000",
        ])
        check_hook = next(h for h in lx["hooks"]["postprocess"] if h["name"] == "check-settings")
        c_cmd, c_payload = self.helper_payload(check_hook)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(plan.run_helper(c_cmd, json.dumps(c_payload)), 0)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(json.loads(out.getvalue())["gro_normal_batch"], dict(requested=16, in_force=16))

        # VPP ApplicationReady hook is privileged, passes the cell's cli.sock to vppctl,
        # and reads `show hardware-interfaces native0` (including wrapped lines)
        vppctl = self.tmp / "vppctl"
        for expected_mode, output in (
                ("off",
                 "  rx offload active: ipv4-cksum udp-cksum tcp-cksum\n"
                 "                     scatter\n"
                 "  tx offload active: ipv4-cksum udp-cksum tcp-cksum\n"
                 "                     multi-segs\n"
                 "  rss avail:         ipv4-tcp\n"),
                ("no-multi-seg",
                 "  rx offload active: ipv4-cksum udp-cksum tcp-cksum\n"
                 "  tx offload active: ipv4-cksum udp-cksum tcp-cksum\n"
                 "  rss avail:         ipv4-tcp\n"),
                ("no-multi-seg-fast-free",
                 "  rx offload active: none\n"
                 "  tx offload active: ipv4-cksum udp-cksum\n"
                 "                     mbuf-fast-free\n"
                 "  rss avail:         ipv4-tcp\n")):
            with self.subTest(expected_mode=expected_mode):
                vpp_dir = Path(tempfile.mkdtemp(dir=self.tmp))
                vpp_res, _ = self.run_into(vpp_dir, CELL, "vpp", dict(options=dict(no_multi_seg=expected_mode)))
                vpp_hook = next(h for h in vpp_res["hooks"]["ApplicationReady"] if h["name"] == "read-settings")
                self.assertIs(vpp_hook["privileged"], True)
                self.assertNotIn("read-settings", [h["name"] for h in vpp_res["hooks"]["WorkloadDone"]])
                v_cmd, v_payload = self.helper_payload(vpp_hook)
                self.assertEqual(v_cmd, "read-settings")
                self.assertEqual(v_payload, dict(
                    stack="vpp",
                    cli=[f"{self.libs}/bin/vppctl", "-s", str(vpp_dir / "cli.sock")],
                    workdir=str(vpp_dir),
                ))
                vppctl.write_text(
                    f"#!{sys.executable} -IB\n"
                    f"import sys\n"
                    f"assert sys.argv[1:] == ['-s', {str(vpp_dir / 'cli.sock')!r}, 'show', 'hardware-interfaces', 'native0'], sys.argv\n"
                    f"print({output!r})\n"
                )
                vppctl.chmod(0o755)
                run_payload = v_payload | dict(cli=[str(vppctl), *v_payload["cli"][1:]])
                self.assertEqual(plan.run_helper(v_cmd, json.dumps(run_payload)), 0)
                self.assertEqual((vpp_dir / "settings-ready.log").read_text(),
                                 f"sb: setting no_multi_seg={expected_mode}\n")
                out, err = io.StringIO(), io.StringIO()
                check_p = dict(stack="vpp", app="masstree", workdir=str(vpp_dir),
                               requested=dict(no_multi_seg=expected_mode), status=None)
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    self.assertEqual(plan.run_helper("check-settings", json.dumps(check_p)), 0)
                self.assertEqual((json.loads(out.getvalue()), err.getvalue()),
                                 ({"no_multi_seg": {"requested": expected_mode, "in_force": expected_mode}}, ""))
        vppctl.write_text(f"#!{sys.executable} -IB\nprint('unknown interface')\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(plan.run_helper("read-settings", json.dumps(run_payload)), 1)

    def test_enable_busy_polling_all_socket_mux_apps(self):
        from selftest.test_launch_apps import H2OTest, KnotTest, MemcachedTest
        from selftest.test_launch_daemons import SPDK

        for cell, expected_tail in (
                (CELL, ["--", "--enable-busy-polling"]),
                (H2OTest.cell, ["--", "--enable-busy-polling"]),
                (KnotTest.cell, ["--", "--enable-busy-polling"]),
                (SPDK, ["--socket-mux-extras", "--enable-busy-polling"])):
            app = cell["app"]
            endpoint = dict(address="10.10.1.2", port=cell["workload"]["port"],
                            nic=dict(interface="eno1", pci=PCI, driver="mlx5_core", prefix=24))
            with self.subTest(app=app, mode="on"):
                d = self.tmp / f"bp_{app}_on"
                d.mkdir()
                res, _ = self.run_into(d, cell, "linux", dict(endpoint=endpoint, options=dict(enable_busy_polling="on")))
                self.assertEqual(res["settings"], dict(enable_busy_polling="on"))
                self.assertEqual(res["tasks"][-1]["argv"][-2:], expected_tail)
            with self.subTest(app=app, mode="off"):
                d = self.tmp / f"bp_{app}_off"
                d.mkdir()
                res, _ = self.run_into(d, cell, "linux", dict(endpoint=endpoint, options=dict(enable_busy_polling="off")))
                self.assertNotIn("--enable-busy-polling", res["tasks"][-1]["argv"])
        with self.subTest(app="memcached"), self.assertRaisesRegex(StackError, "enable_busy_polling.*not memcached"):
            self.run_plan("linux", cell=MemcachedTest.cell, cpus=[1], options=dict(enable_busy_polling="on"))

    def test_recorder_keeps_settings(self):
        with mock.patch.object(sys, "path", [str(support.TESTS.parent / "launch" / "record"), *sys.path]):
            import record

        def make_delegate(on):
            paths = {} if on == "linux" else dict(backendLibs=self.libs, custom_dpdk=self.dpdk)
            cell = dict(self.cell, stack=on, paths=paths, ethtool="/ethtool")

            def run_delegate(legacy):
                def native_run(argv, *, input, **_):
                    stdout = io.StringIO()
                    with mock.patch.object(sys, "stdin", io.StringIO(input)), contextlib.redirect_stdout(stdout), \
                            mock.patch.object(os, "geteuid", return_value=1000):
                        status = launch.main(cell, self.root, *argv[2:])
                    return subprocess.CompletedProcess(argv, status, stdout.getvalue())

                with mock.patch.object(record, "core", side_effect=lambda n: {n}), \
                        mock.patch("subprocess.run", side_effect=native_run):
                    return json.loads(record.launch("launcher", on, "sniffer", json.dumps(legacy)))

            return run_delegate

        for mode in ("keep", "discard"):
            with self.subTest(stack="linux", mode=mode):
                workdir = Path(tempfile.mkdtemp(dir=self.tmp))
                tuning = dict(gro_normal_batch=16, enable_busy_polling="on")
                res = self.run_plan("linux", workdir=str(workdir), cpus=[1, 2], delegate=make_delegate("linux"),
                                    recorder=True, options=dict(record=mode) | tuning)
                self.assertIn("nic-sniffer", [t["name"] for t in res["tasks"]])
                self.assertEqual(res["settings"], tuning)
                self.assertEqual(res["tasks"][-1]["argv"][-2:], ["--", "--enable-busy-polling"])
                setup = next(t for t in res["tasks"] if t["name"] == "setup-files")
                self.assertEqual(self.helper_payload(setup)[1]["files"], {"/proc/sys/net/core/gro_normal_batch": "16"})
                read_hook = next(h for h in res["hooks"]["ApplicationReady"] if h["name"] == "read-settings")
                self.assertIs(read_hook["privileged"], False)
                self.assertEqual(self.helper_payload(read_hook)[1], dict(
                    stack="linux", interface="eno1", workdir=str(workdir)))
                check_hook = next(h for h in res["hooks"]["postprocess"] if h["name"] == "check-settings")
                self.assertEqual(self.helper_payload(check_hook)[1]["requested"], tuning)
                self.assertEqual("pack-recordings" in [h["name"] for h in res["hooks"]["postprocess"]], mode == "keep")

            with self.subTest(stack="vpp", mode=mode):
                workdir = Path(tempfile.mkdtemp(dir=self.tmp))
                tuning = dict(no_multi_seg="no-multi-seg", txqs_min_inline=0)
                res = self.run_plan("vpp", workdir=str(workdir), cpus=[1, 2, 3, 4], delegate=make_delegate("vpp"),
                                    recorder=True, options=dict(record=mode) | tuning)
                self.assertIn("nic-sniffer", [t["name"] for t in res["tasks"]])
                self.assertEqual(res["settings"], tuning)
                startup = (workdir / "startup.conf").read_text()
                self.assertIn("devargs txqs_min_inline=0", startup)
                self.assertIn(" } no-multi-seg }", startup)
                read_hook = next(h for h in res["hooks"]["ApplicationReady"] if h["name"] == "read-settings")
                self.assertIs(read_hook["privileged"], True)
                self.assertEqual(self.helper_payload(read_hook)[1]["cli"],
                                 [f"{self.libs}/bin/vppctl", "-s", str(workdir / "cli.sock")])
                check_hook = next(h for h in res["hooks"]["postprocess"] if h["name"] == "check-settings")
                self.assertEqual(self.helper_payload(check_hook)[1]["requested"], tuning)
                self.assertEqual("pack-recordings" in [h["name"] for h in res["hooks"]["postprocess"]], mode == "keep")

    def run_check(self, stack, requested, logs, *, app="masstree", status=None):
        workdir = Path(tempfile.mkdtemp(dir=self.tmp))
        for name, text in logs.items():
            (workdir / name).write_text(text)
        status_path = None
        if status is not None:
            status_path = str(workdir / native.NTCP_STATUS)
            Path(status_path).write_text(json.dumps(status))
        payload = dict(stack=stack, app=app, workdir=str(workdir), requested=requested, status=status_path)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = plan.run_helper("check-settings", json.dumps(payload))
        written = json.loads((workdir / f"{app}_settings.json").read_text())
        self.assertEqual(json.loads(out.getvalue()), written)
        self.assertLessEqual(len(err.getvalue()), 1000)
        return code, written, err.getvalue()

    def test_check_settings_right_differing_missing_and_contradictory(self):
        # Right requested values + unrequested setting reported (even contradictory unrequested does not fail)
        code, report, err = self.run_check(
            "gvisor", dict(yield_cadence=2, qdisc="none"),
            {"server.log": "sb: setting yield_cadence=2\nsb: setting qdisc=none\nsb: setting gogc=100\n",
             "extra.log": "sb: setting yield_cadence=2\nsb: setting gogc=200\n"},
        )
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(report, {
            "gogc": {"requested": None, "in_force": [200, 100]},
            "qdisc": {"requested": "none", "in_force": "none"},
            "yield_cadence": {"requested": 2, "in_force": 2},
        })

        # Differing + missing requested settings: stderr mentions ONLY failing ones, not matching or unrequested
        code, report, err = self.run_check(
            "gvisor", dict(yield_cadence=2, qdisc="none", packet_buf_size=8388608),
            {"server.log": "sb: setting yield_cadence=4\nsb: setting qdisc=none\nsb: setting gogc=100\n"},
        )
        self.assertEqual(code, 1)
        self.assertEqual(report["yield_cadence"], {"requested": 2, "in_force": 4})
        self.assertEqual(report["packet_buf_size"], {"requested": 8388608, "in_force": None})
        self.assertIn("yield_cadence", err)
        self.assertIn("packet_buf_size", err)
        self.assertNotIn("qdisc", err)
        self.assertNotIn("gogc", err)

        # Contradictory requested setting across logs -> exit 1
        code, report, err = self.run_check(
            "iip", dict(receive_budget=150),
            {"a.log": "sb: setting receive_budget=150\n", "b.log": "sb: setting receive_budget=300\n"},
        )
        self.assertEqual(code, 1)
        self.assertEqual(report["receive_budget"], {"requested": 150, "in_force": [150, 300]})
        self.assertIn("receive_budget", err)

        # Caladan cfg: provisioned line
        code, report, err = self.run_check(
            "caladan", dict(runtime_spinning_kthreads=1),
            {"server.log": "[info] cfg: provisioned 1 cores (1 guaranteed, 0 burstable, 1 spinning)\n"},
        )
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(report["runtime_spinning_kthreads"], {"requested": 1, "in_force": 1})
        code, _, err = self.run_check(
            "caladan", dict(runtime_spinning_kthreads=1),
            {"server.log": "cfg: provisioned 1 cores (1 guaranteed, 0 burstable, 0 spinning)\n"},
        )
        self.assertEqual(code, 1)
        self.assertIn("runtime_spinning_kthreads", err)

        # mlx5 read-back: cqe_comp_en, inlen_send (18 -> 8, 290 -> 0), doorbell (bf for 0, nc for 1)
        code, report, err = self.run_check(
            "ix", dict(rxq_cqe_comp_en=0, txqs_min_inline=0, sq_db_nc=1),
            {"server.log": "sb: mlx5 port=0 cqe_comp_en=0 inlen_send=290 doorbell=nc\n"},
        )
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(report, {
            "rxq_cqe_comp_en": {"requested": 0, "in_force": 0},
            "sq_db_nc": {"requested": 1, "in_force": "nc"},
            "txqs_min_inline": {"requested": 0, "in_force": 0},
        })
        code, report, err = self.run_check(
            "ix", dict(txqs_min_inline=8, sq_db_nc=0),
            {"server.log": "sb: mlx5 port=0 cqe_comp_en=1 inlen_send=18 doorbell=bf\n"},
        )
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(report["sq_db_nc"], {"requested": 0, "in_force": "bf"})
        # sq_db_nc=0 with doorbell=nc fails (DPDK fell back from bf to nc)
        code, report, err = self.run_check(
            "ix", dict(txqs_min_inline=8, sq_db_nc=0),
            {"server.log": "sb: mlx5 port=0 cqe_comp_en=1 inlen_send=18 doorbell=nc\n"},
        )
        self.assertEqual(code, 1)
        self.assertEqual(report["sq_db_nc"], {"requested": 0, "in_force": "nc"})
        self.assertIn("sq_db_nc", err)
        self.assertNotIn("txqs_min_inline", err)
        # doorbell=unknown still records cqe_comp_en and inlen_send, failing only a requested sq_db_nc
        code, report, err = self.run_check(
            "ix", dict(rxq_cqe_comp_en=0, txqs_min_inline=0),
            {"server.log": "sb: mlx5 port=0 cqe_comp_en=0 inlen_send=290 doorbell=unknown\n"},
        )
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(report, {
            "rxq_cqe_comp_en": {"requested": 0, "in_force": 0},
            "sq_db_nc": {"requested": None, "in_force": "unknown"},
            "txqs_min_inline": {"requested": 0, "in_force": 0},
        })
        for req in (0, 1):
            with self.subTest(doorbell_unknown_sq_db_nc=req):
                code, report, err = self.run_check(
                    "ix", dict(txqs_min_inline=8, sq_db_nc=req),
                    {"server.log": "sb: mlx5 port=0 cqe_comp_en=1 inlen_send=18 doorbell=unknown\n"},
                )
                self.assertEqual(code, 1)
                self.assertEqual(report["sq_db_nc"], {"requested": req, "in_force": "unknown"})
                self.assertIn("sq_db_nc", err)
                self.assertNotIn("txqs_min_inline", err)
        # Interleaved stdout/stderr chunks: glued prefix matches, strict end still rejects trailing text
        code, report, err = self.run_check(
            "iip", dict(receive_budget=150),
            {"server.log": "confsb: setting receive_budget=150\n"},
        )
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(report["receive_budget"], {"requested": 150, "in_force": 150})
        code, report, err = self.run_check(
            "iip", dict(receive_budget=150),
            {"server.log": "confsb: setting receive_budget=150 trailing\n"},
        )
        self.assertEqual(code, 1)
        self.assertEqual(report["receive_budget"], {"requested": 150, "in_force": None})
        code, report, err = self.run_check(
            "caladan", dict(runtime_spinning_kthreads=1),
            {"server.log": "halfcfg: provisioned 1 cores (1 guaranteed, 0 burstable, 1 spinning)\n"},
        )
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(report["runtime_spinning_kthreads"], {"requested": 1, "in_force": 1})
        code, report, err = self.run_check(
            "ix", dict(rxq_cqe_comp_en=0, txqs_min_inline=0, sq_db_nc=1),
            {"server.log": "halfsb: mlx5 port=0 cqe_comp_en=0 inlen_send=290 doorbell=nc\n"},
        )
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(report["sq_db_nc"], {"requested": 1, "in_force": "nc"})
        code, report, err = self.run_check(
            "ix", dict(rxq_cqe_comp_en=0),
            {"server.log": "halfsb: mlx5 port=0 cqe_comp_en=0 inlen_send=290 doorbell=ncx\n"},
        )
        self.assertEqual(code, 1)
        self.assertEqual(report["rxq_cqe_comp_en"], {"requested": 0, "in_force": None})
        # sq_db_nc=1 with doorbell=bf fails; txqs_min_inline=0 with inlen_send=18 fails; unexpected inlen_send fails
        code, _, err = self.run_check(
            "ix", dict(txqs_min_inline=0, sq_db_nc=1),
            {"server.log": "sb: mlx5 port=0 cqe_comp_en=1 inlen_send=18 doorbell=bf\n"},
        )
        self.assertEqual(code, 1)
        self.assertIn("txqs_min_inline", err)
        self.assertIn("sq_db_nc", err)
        code, _, err = self.run_check(
            "ix", dict(txqs_min_inline=8),
            {"server.log": "sb: mlx5 port=0 cqe_comp_en=1 inlen_send=64 doorbell=bf\n"},
        )
        self.assertEqual(code, 1)
        self.assertIn("inlen_send=64", err)
        # Two ports disagreeing on doorbell -> contradiction fails when requested
        code, _, err = self.run_check(
            "ix", dict(sq_db_nc=0),
            {"server.log": "sb: mlx5 port=0 cqe_comp_en=1 inlen_send=18 doorbell=bf\n"
                           "sb: mlx5 port=1 cqe_comp_en=1 inlen_send=18 doorbell=nc\n"},
        )
        self.assertEqual(code, 1)
        self.assertIn("contradictory", err)

        # ntcp status file "settings" + contradiction with log
        code, report, err = self.run_check(
            "ntcp", dict(receive_budget=150, tx_flush_threshold=4),
            {"server.log": "sb: setting receive_budget=150\n"},
            app="spdk",
            status=dict(settings=dict(receive_budget=150, tx_flush_threshold=4, work_budget_receive=64),
                        fast_path=dict(supported=True, active=False)),
        )
        self.assertEqual((code, err), (0, ""))
        # Without the fast path ntcp ignores the threshold, whatever the status file repeats.
        code, _, err = self.run_check(
            "ntcp", dict(tx_flush_threshold=4), {}, app="spdk",
            status=dict(settings=dict(tx_flush_threshold=4), fast_path=dict(supported=False, active=False)),
        )
        self.assertEqual(code, 1)
        self.assertIn("no fast path", err)
        self.assertEqual(report["work_budget_receive"], {"requested": None, "in_force": 64})
        code, _, err = self.run_check(
            "ntcp", dict(receive_budget=150),
            {"server.log": "sb: setting receive_budget=300\n"},
            status=dict(settings=dict(receive_budget=150)),
        )
        self.assertEqual(code, 1)
        self.assertIn("contradictory", err)

        # linux's adapter prints a line of its own, and only if it polls busily
        for asked, log, code in (("on", "enable epoll busy polling\n", 0), ("on", "halfenable epoll busy polling\n", 0),
                                 ("on", "", 1), ("off", "", 0), ("off", "enable epoll busy polling\n", 1)):
            with self.subTest(asked=asked, log=log):
                self.assertEqual(self.run_check("linux", dict(enable_busy_polling=asked), {"masstree.log": log})[0], code)

        # Stderr cap at 1,000 characters
        many = {f"setting_{i:03d}_very_long_name_for_truncation_check": i for i in range(40)}
        code, _, err = self.run_check("linux", many, {})
        self.assertEqual(code, 1)
        self.assertLessEqual(len(err), 1000)
        self.assertTrue(err.endswith("...\n"))


if __name__ == "__main__":
    unittest.main()
