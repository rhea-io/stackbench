"""bin/stackbench-launch (launch) for memcached, h2o and knot-bench: the command lines on every stack that has a
launcher, the files h2o serves, knot-bench's configuration, their limits and how their threads get onto their CPUs."""
import hashlib
import json
import os
import shutil
import unittest
from unittest import mock

import selftest.support as support
from selftest.test_launch import CELL, EAL, Host

import h2o_documents as documents
import stack_caladan
import stacks

ROOT = ((1000, False), (0, True))
# The stacks with a launcher, which default.nix finds the same way, but those that don't serve every application (its
# "only").
STACKS = sorted({path.stem.removeprefix("stack_") for path in (support.TESTS.parent / "launch").glob("stack_*.py")}
                - set(stacks.LAUNCHED))


class AppHost(Host):
    """The host also ready for Caladan, its modules in a root of their own (stack_caladan.py)."""

    def setUp(self):
        super().setUp()
        cpuidle = self.root / "sys/devices/system/cpu/cpuidle"
        extra = self.tmp / "modules/lib/modules" / os.uname().release / "extra"
        for path, text in ((cpuidle / "current_driver", "intel_idle\n"), (cpuidle / "current_governor_ro", "menu\n"),
                           (extra / "ksched.ko", "")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        patch = mock.patch.object(stack_caladan.STACK, "root", self.root)
        patch.start()
        self.addCleanup(patch.stop)

    def on(self, stack, cell, threads):
        """The output of the cell <cell> on the stack <stack>, started by no root, and the files it wrote."""
        for path in self.dir.iterdir():
            shutil.rmtree(path) if path.is_dir() else path.unlink()
        with mock.patch.object(self, "cell", cell), mock.patch.object(os, "geteuid", return_value=1000):
            output = self.launch(stack, cpus=list(range(1, 9)), app=dict(threads=threads),
                                 stack=dict(modules=str(self.tmp / "modules")) if stack == "caladan" else {})
        return output, {str(p.relative_to(self.dir)): p.read_bytes() for p in self.dir.rglob("*") if p.is_file()}

    def check_every_stack(self, command, own=(), name=None):
        """On every stack, with every number of threads it serves with, the cell is Masstree's (which each stack's own
        test states whole) but for the application: its name (the cell's, or <name>), its stop signal, its command <command>(threads, cpus),
        cpus the CPUs the launcher has it bind its threads to (Stack.app_pins), and its own files, <own>."""
        self.assertLessEqual({"linux", "ntcp", "caladan", "tas", "gvisor", "iip"}, set(STACKS))
        for stack in STACKS:
            for threads in (n for n in (1, 2) if n in stacks.supported_owners(stack)):
                cpus = list(range(1, threads + 1)) if stack == "linux" else []
                expected = command(threads, cpus)
                if expected is None:
                    continue
                with self.subTest(stack=stack, threads=threads):
                    masstree, wanted = self.on(stack, CELL, threads)
                    found, written = self.on(stack, self.cell, threads)
                    mtd = [f"{CELL['variant']}/bin/mtd", "--no-log", f"--threads={threads}", "--port=2117",
                           *(["--pin", f"--cores={','.join(map(str, cpus))}"] if cpus else [])]
                    last = masstree["processes"][-1]
                    at = last["argv"].index(mtd[0])
                    self.assertEqual(last["argv"][at:at + len(mtd)], mtd)
                    last.update(name=name or self.cell["app"], stop="SIGTERM",
                                argv=[*last["argv"][:at], *expected, *last["argv"][at + len(mtd):]])
                    self.assertEqual(found, masstree)
                    self.assertEqual({name: written.pop(name) for name in wanted}, wanted)
                    self.assertEqual({name.split("/")[0] for name in written}, set(own))


# memcached without its background threads, its hash table large enough for the load's 1,000,000 keys.
NO_BACKGROUND = "hashpower=20,no_hashexpand,no_lru_crawler,no_lru_maintainer,no_slab_reassign"


class BufferTest(AppHost):
    def test_only_the_sizes_the_adapter_uses_are_reported(self):
        for self.cell in (CELL, MemcachedTest.cell, H2OTest.cell, KnotTest.cell):
            for stack in STACKS:
                with self.subTest(app=self.cell["app"], stack=stack):
                    options = dict(modules=str(self.tmp / "modules")) if stack == "caladan" else {}
                    output = self.output(stack, cpus=[1, 2, 3], stack=options)
                    app = output["settings"]["app"]
                    for group in output["settings"].values():
                        for key, setting in group.items():
                            self.assertIsInstance(setting["value"], (int, float, str), f"the runner refuses {key}")
                    if stack in ("linux", "gvisor", "ntcp", "tas", "mtcp", "fstack", "vpp", "demikernel"):
                        self.assertEqual(app["buffers"], dict(value=65536, source="passed"))
                        if stack == "ntcp":
                            config = json.loads((self.dir / "ntcp.json").read_text())
                            self.assertEqual((config["send_capacity"], config["receive_capacity"]), (65536, 65536))
                            self.assertFalse({"rmem_max", "wmem_max"} & config.keys())
                        if stack == "mtcp":
                            self.assertIn("\nmax_num_buffers = 10000\nrcvbuf = 65536\nsndbuf = 65536\n",
                                          (self.dir / "mtcp.conf").read_text())
                        if stack == "demikernel":
                            # its field for the window holds at most 65,535
                            self.assertTrue((self.dir / "catnip.yaml").read_text().endswith(
                                "\n  receive_window_size: 32768\n  window_scale: 1\n  send_buffer_size: 65536\n"))
                        if stack == "fstack":
                            config = dict(line.split("=", 1) for line in (self.dir / "fstack.ini").read_text().splitlines()
                                          if "=" in line)
                            tcp = {key: int(config[f"net.inet.tcp.{key}"]) for key in (
                                "sendspace", "recvspace", "sendbuf_auto", "recvbuf_auto")}
                            self.assertEqual(tcp, dict(sendspace=65536, recvspace=65536, sendbuf_auto=0, recvbuf_auto=0))
                            # A buffer may be 8/9 of maxsockbuf (uipc_sockbuf.c BUF_MAX_ADJ()): exactly this size, so that
                            # tcp_mss() can't round it up to whole segments.
                            self.assertEqual(int(config["kern.ipc.maxsockbuf"]) * 2048 // (256 + 2048), 65536)
                        if stack == "vpp":
                            self.assertIn("\n  rx-fifo-size 65536\n  tx-fifo-size 65536\n",
                                          (self.dir / "vcl.conf").read_text())
                    elif stack == "iip":
                        self.assertEqual(app["buffers"], dict(value="65536 to receive only", source="passed"))
                        self.assertEqual(output["processes"][0]["env"], EAL | dict(IIP_SOCKET_BUFFERS="65536"))
                    else:
                        self.assertNotIn("buffers", app)


class MemcachedTest(AppHost):
    cell = dict(app="memcached", stack="linux", variant=support.store("memcached"), paths={},
                workload=dict(port=11211, connections=256, memory_mb=1024, hashpower=20))

    def test_on_linux(self):
        for euid, root in ROOT:
            with self.subTest(euid=euid), mock.patch.object(os, "geteuid", return_value=euid):
                self.assertEqual(self.launch(port=11211), dict(nic="kernel", files=self.TCP_LIMITS, processes=[
                    dict(name="memcached", argv=[f"{self.cell['variant']}/bin/memcached", "-U", "0", "-l", "10.10.1.2",
                                                 "-p", "11211", "-t", "1", "-m", "1024", "-c", "1280", "-o", NO_BACKGROUND,
                                                 *(["-u", "root"] if root else [])],
                         env={}, cpus=[1], ready=dict(evalsync=True), stop="SIGTERM")]))
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_on_every_stack(self):
        # two threads are refused where the launcher would have it bind them
        self.check_every_stack(lambda threads, cpus: None if len(cpus) > 1 else [
            f"{self.cell['variant']}/bin/memcached", "-U", "0", "-l", "10.10.1.2", "-p", "2117", "-t", str(threads),
            "-m", "1024", "-c", "1280", "-o", NO_BACKGROUND])

    def test_its_connections(self):
        # the input's and room to spare, up to what its listener holds
        process, = self.launch(connections=1024)["processes"]
        self.assertEqual(process["argv"][process["argv"].index("-c") + 1], "2048")
        self.refused(r"1025 connections, more than 1024 \(Linux: listen\(\) backlog 1024", connections=1025)

    def test_it_binds_no_thread(self):
        # one thread is on its CPU by the process's affinity, whichever CPUs are left over
        process, = self.launch(cpus=[4, 2])["processes"]
        self.assertEqual(process["cpus"], [4])
        self.refused(r"memcached can't bind its threads to CPUs on linux: it serves with 1 thread there, on the process's "
                     r"own CPU, not 2", cpus=[4, 2], app=dict(threads=2))


class H2OTest(AppHost):
    cell = dict(app="h2o", stack="linux", variant=support.store("h2o"), paths={},
                workload=dict(port=18080, connections=256, path="/small", body_bytes=64))

    def conf(self, threads, root=False):
        return [*(["user: root"] if root else []), f"num-threads: {threads}", "tcp-reuseport: ON", "tcp-fastopen: 0",
                "http1-upgrade-to-http2: OFF", "max-connections: 1280", "http1-request-timeout: 3600",
                "http1-request-io-timeout: 3600", "listen:", "  host: 10.10.1.2", "  port: 8080", "hosts:", "  default:",
                "    paths:", '      "/":', f"        file.dir: {self.dir}/docs"]

    def test_on_linux(self):
        for euid, root in ROOT:
            # twice into one directory: the same files
            with self.subTest(euid=euid), mock.patch.object(os, "geteuid", return_value=euid):
                self.assertEqual(self.launch(port=8080), dict(nic="kernel", files=self.TCP_LIMITS, processes=[
                    dict(name="h2o", argv=[f"{self.cell['variant']}/bin/h2o", "-c", str(self.dir / "h2o.conf")], env={},
                         cpus=[1], ready=dict(evalsync=True), stop="SIGTERM")]))
                self.assertEqual((self.dir / "h2o.conf").read_text().splitlines(), self.conf("[1]", root))

    def test_on_every_stack(self):
        def command(threads, cpus):
            return [f"{self.cell['variant']}/bin/h2o", "-c", str(self.dir / "h2o.conf")]
        self.check_every_stack(command, own=("docs", "documents.json", "h2o.conf"))

    def test_its_threads_on_every_stack(self):
        # a list of CPUs asks the executor to bind the threads, which it does on Linux, TAS, VPP and gVisor only; the
        # launcher asks for it on Linux alone
        for stack in STACKS:
            for threads in (n for n in (1, 2) if n in stacks.supported_owners(stack)):
                with self.subTest(stack=stack, threads=threads):
                    _, written = self.on(stack, self.cell, threads)
                    self.assertEqual(written["h2o.conf"].decode().splitlines()[0],
                                     f"num-threads: {list(range(1, threads + 1)) if stack == 'linux' else threads}")

    def test_what_it_refuses(self):
        # before it writes a file
        self.refused(r"4097 connections, more than 4096 \(Linux: listen\(\) backlog 65535", connections=4097)

    def test_it_serves_the_live_documents_and_small(self):
        self.launch()
        self.assertEqual({p.name for p in self.dir.iterdir()}, {"docs", "documents.json", "h2o.conf"})
        manifest = json.loads((self.dir / "documents.json").read_text())
        self.assertEqual(manifest[:-1], documents.manifest())
        self.assertEqual((manifest[-1]["path"], manifest[-1]["size"]), ("/small", 64))
        self.assertEqual({p.name for p in (self.dir / "docs").iterdir()}, {entry["file"] for entry in manifest})
        for entry in manifest:
            body = (self.dir / "docs" / entry["file"]).read_bytes()
            self.assertEqual((len(body), hashlib.sha256(body).hexdigest()), (entry["size"], entry["sha256"]))
        # what the runner's client expects of /small, by its owner's digest
        self.assertEqual(manifest[-1]["sha256"], "66274eba8c5ef79ed66de01dbe2f04033030964c651121b0341583d480ba262c")

    def test_it_binds_its_threads(self):
        process, = self.launch(cpus=[4, 2, 7], app=dict(threads=2))["processes"]
        self.assertEqual(process["cpus"], [4, 2])
        self.assertIn("num-threads: [4, 2]\n", (self.dir / "h2o.conf").read_text())


class KnotTest(AppHost):
    FILE = "/nix/store/zone/bench.test.zone"
    cell = dict(app="knot", stack="linux", variant=support.store("knot"), paths={}, data=dict(file=FILE),
                workload=dict(port=53, connections=256, zone="bench.test.",
                              pattern="h{key}.bench.test.", names=1000000))

    def argv(self, port=2117, threads=1, clients=576):
        """256 connections, as many again while those close and 64 to spare; none is closed for idling in any run."""
        return [f"{self.cell['variant']}/bin/knot-bench", "--config", str(self.dir / "knot.conf"), "--address", "10.10.1.2",
                "--port", str(port), "--workers", str(threads), "--idle-ms", "600000", "--max-clients", str(clients)]

    def test_on_linux(self):
        self.assertEqual(self.launch(port=53), dict(nic="kernel", files=self.TCP_LIMITS, processes=[
            dict(name="knot-bench", argv=self.argv(53), env={}, cpus=[1], ready=dict(evalsync=True), stop="SIGTERM")]))
        # the zone is the store's, not a copy of it
        self.assertEqual({path.name: path.read_text() for path in self.dir.iterdir()}, {"knot.conf": (
            f'database:\n  storage: "{self.dir}"\nzone:\n  - domain: bench.test.\n    file: "{self.FILE}"\n')})

    def test_on_every_stack(self):
        # two threads are refused where the launcher would have it bind them
        self.check_every_stack(lambda threads, cpus: None if len(cpus) > 1 else self.argv(threads=threads),
                               own=("knot.conf",), name="knot-bench")

    def test_its_connections(self):
        # up to --max-clients' most, which must leave the 64 beside the load's
        for connections, clients in ((1, 66), (2016, 4096), (4032, 4096)):
            process, = self.launch(connections=connections)["processes"]
            self.assertEqual(process["argv"], self.argv(clients=clients))
        (self.dir / "knot.conf").unlink()
        self.refused(r"4033 connections, more than 4032 \(knot-bench: --max-clients 4096 at most\)", connections=4033)
        self.refused(r"4097 connections, more than 4096 \(Linux: listen\(\) backlog 4096", connections=4097)

    def test_it_binds_no_thread(self):
        self.refused(r"knot-bench can't bind its threads to CPUs on linux: it serves with 1 thread there", cpus=[4, 2],
                     app=dict(threads=2))


if __name__ == "__main__":
    unittest.main()
