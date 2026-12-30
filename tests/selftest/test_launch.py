"""bin/stackbench-launch (launch): the input's schema, the CPU split, what each cell prints and writes."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import selftest.support as support

for path in (support.TESTS.parent / "launch",):
    if str(path) not in sys.path:
        sys.path.append(str(path))

import launch  # noqa: E402
import launcher  # noqa: E402
import parts  # noqa: E402
import stack_ntcp  # noqa: E402
import stacks  # noqa: E402
from stacks import StackError  # noqa: E402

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
        self.wrappers = dict(linux=linux, ntcp=record)
        self.config = self.dir / "ntcp.json"

    def app(self, on, **changes):
        options = dict(dir=str(self.tmp / on), delay_ms=0, window_ms=500, max_requests=100, interruptions=True)
        app = dict(record=options, threads=1)
        if on == "ntcp":
            app["arrival_stamps"] = True
        return app | changes

    def wrapped(self, on, app):
        """Run the native launcher on the fixture host in place of the subprocess, then check the cell as the guest."""
        module = self.wrappers[on]
        given = self.given(cpus=[1, 2, 3, 4], app=app)
        paths = {} if on == "linux" else dict(backendLibs=self.libs, custom_dpdk=self.dpdk)

        def native(argv, *, input, **_):
            self.assertEqual(argv, ["launcher"])
            stdout = io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO(input)), contextlib.redirect_stdout(stdout):
                status = launch.main(dict(self.cell, stack=on, paths=paths), self.root)
            if not status:
                self.native = json.loads(stdout.getvalue())
            return subprocess.CompletedProcess(argv, status, stdout.getvalue())

        self.errors = io.StringIO()
        request = given if on == "linux" else json.dumps(given)
        with contextlib.redirect_stderr(self.errors), mock.patch.object(module, "core", side_effect=lambda n: {n}), \
                mock.patch("subprocess.run", side_effect=native):
            result = module.launch("launcher", "loader", "split", "12345", request)
        return launcher.check(result if on == "linux" else json.loads(result), given["cpus"])

    def test_recorder_starts_after_the_fill(self):
        for on in self.wrappers:
            with self.subTest(on=on):
                cell = self.wrapped(on, self.app(on))
                raw = self.tmp / on
                self.assertEqual(list(raw.iterdir()), [])
                self.assertIn("anon_huge_pages", self.native)
                self.assertNotIn("anon_huge_pages", cell)
                self.assertEqual(cell["ring_losses"], self.native["ring_losses"])
                server, = cell["processes"]
                self.assertEqual(server["stop_timeout_s"], 120)
                self.assertEqual(Path(server["argv"][2]).name, "analyse.py")
                self.assertEqual(server["argv"][3:], ["split", str(raw / "latency.rec"), str(self.dir / "latency.csv"),
                                 str(raw / "taken.rec") if on == "ntcp" else "", *self.native["processes"][0]["argv"]])
                if on == "linux":
                    self.assertEqual(server["env"]["SB_AFTER"], "12345")
                    self.assertEqual(server["env"]["SB_OUT"], str(raw / "latency.rec"))
                    self.assertIn("without enforcing max_requests", self.errors.getvalue())
                else:
                    config = json.loads(self.config.read_text())
                    self.assertIs(config["arrival_stamps"], True)
                    self.assertEqual(config["latency_record"], dict(after_requests=12345, file=str(raw / "latency.rec"),
                                     cpu=3, delay_ms=0, window_ms=500, max_requests=100,
                                     interruptions=dict(program="loader", cpu=4)))

    def test_ntcp_without_interruptions_still_runs_analysis(self):
        app = self.app("ntcp")
        app["record"]["interruptions"] = False
        error = self.wrappers["ntcp"].RecordError
        for stamps in (None, False, 1):
            with self.subTest(stamps=stamps), self.assertRaisesRegex(error, "arrival_stamps"):
                self.wrapped("ntcp", dict(app, arrival_stamps=stamps))
        cell = self.wrapped("ntcp", app)
        self.assertNotIn("anon_huge_pages", cell)
        server, = cell["processes"]
        self.assertEqual(server["stop_timeout_s"], 120)
        self.assertEqual(server["argv"][6], "")
        self.assertIsNone(json.loads(self.config.read_text())["latency_record"]["interruptions"])

    def test_silent_controls_keep_the_native_cell(self):
        for on, stamps in (("linux", None), ("ntcp", False), ("ntcp", True)):
            with self.subTest(on=on, stamps=stamps):
                app = self.app(on, record=None)
                if on == "ntcp":
                    app["arrival_stamps"] = stamps
                cell = self.wrapped(on, app)
                self.assertEqual(cell, self.native)
                self.assertIn("anon_huge_pages", cell)
                self.assertNotIn("stop_timeout_s", cell["processes"][0])
                self.assertEqual(self.errors.getvalue(), "")
                self.assertFalse((self.tmp / on).exists())
                if on == "ntcp":
                    config = json.loads(self.config.read_text())
                    self.assertIsNone(config["latency_record"])
                    self.assertIs(config["arrival_stamps"], stamps)

    def test_recorder_input(self):
        for on, module in self.wrappers.items():
            options = self.app(on)["record"]
            for app, reason in (({}, "record.*missing"), (self.app(on, threads=2), "one thread"),
                                (self.app(on, threads=True), "one thread"),
                                (self.app(on, record=dict(options, after_requests=12345)), "after_requests"),
                                (self.app(on, record=dict(options, dir=str(self.dir / "record"))), "inside")):
                with self.subTest(on=on, app=app), self.assertRaisesRegex(module.RecordError, reason):
                    self.wrapped(on, app)
            for maximum in (None, True, 0, -1, 1.5, "100", 1 << 64):
                with self.subTest(on=on, maximum=maximum), self.assertRaisesRegex(module.RecordError, "max_requests"):
                    self.wrapped(on, self.app(on, record=dict(options, max_requests=maximum)))
            del options["max_requests"]
            with self.assertRaisesRegex(module.RecordError, "max_requests"):
                self.wrapped(on, self.app(on, record=options))
            self.assertFalse((self.tmp / on).exists())

    def test_retry_after_rejection_or_setup_failure(self):
        for on, module in self.wrappers.items():
            with self.subTest(on=on):
                raw, app = self.tmp / on, self.app(on)
                self.transparent("always madvise [never]")
                with self.assertRaisesRegex(module.RecordError, "launcher ended with 1"):
                    self.wrapped(on, app)
                self.assertIn("mtd needs huge pages", self.errors.getvalue())
                self.assertFalse(raw.exists())
                self.transparent()
                with mock.patch.object(module, "analyse", side_effect=OSError("setup failed")), \
                        self.assertRaisesRegex(OSError, "setup failed"):
                    self.wrapped(on, app)
                self.assertFalse(raw.exists())
                self.wrapped(on, app)
                with self.assertRaises(FileExistsError):
                    self.wrapped(on, app)
                self.assertTrue(raw.is_dir())
                saved = raw / "latency.rec"
                saved.write_text("preserved")
                with self.assertRaises(FileExistsError):
                    self.wrapped(on, app)
                self.assertEqual(saved.read_text(), "preserved")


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


if __name__ == "__main__":
    unittest.main()
