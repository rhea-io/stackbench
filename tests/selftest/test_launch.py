"""bin/stackbench-launch (tests/launch): the input's schema, the CPU split, what each cell prints and writes."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import selftest.support as support

for path in (support.TESTS / "launch", *(support.TESTS / "benchmarks" / app for app in ("masstree", "memcached", "h2o"))):
    if str(path) not in sys.path:
        sys.path.append(str(path))

import h2o_documents as documents  # noqa: E402
import launch  # noqa: E402
from stacks import StackError  # noqa: E402

VARIANT = support.store("masstree")
CELL = dict(app="masstree", stack="linux", variant=VARIANT, paths={})
MEMCACHED = dict(app="memcached", stack="linux", variant=support.store("memcached"), paths={})
H2O = dict(app="h2o", stack="linux", variant=support.store("h2o"), paths={})


class LaunchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dir = self.tmp / "cell"
        self.dir.mkdir()

    def given(self, **changes):
        return dict(dir=str(self.dir), address="10.10.1.2", prefix=24, peers=["10.10.1.3"], port=2117, connections=256,
                    mtu=1500, cpus=[1], nic=dict(interface="eno1", pci="0000:03:00.1", driver="mlx5_core"), app={},
                    stack={}) | changes

    def launch(self, cell=CELL, **changes):
        return launch.launch(cell, json.dumps(self.given(**changes)))

    def refused(self, message, cell=CELL, **changes):
        before = {path: path.stat().st_mtime_ns for path in self.dir.rglob("*")}
        with self.assertRaisesRegex(StackError, message):
            self.launch(cell, **changes)
        self.assertEqual({path: path.stat().st_mtime_ns for path in self.dir.rglob("*")}, before)

    def test_masstree_on_linux(self):
        self.assertEqual(self.launch(), dict(nic="kernel", processes=[
            dict(name="mtd", argv=[f"{VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=2117", "--pin", "--cores=1"],
                 env={}, cpus=[1], ready=dict(evalsync=True), stop="SIGINT")]))
        # nothing to configure, and nothing written beside the cell's directory either
        self.assertEqual([p.name for p in self.tmp.rglob("*")], ["cell"])

    def test_memcached_on_linux(self):
        for euid, user in ((1000, []), (0, ["-u", "root"])):
            with self.subTest(euid=euid), mock.patch.object(os, "geteuid", return_value=euid):
                self.assertEqual(self.launch(MEMCACHED, port=11211), dict(nic="kernel", processes=[
                    dict(name="memcached", argv=[f"{MEMCACHED['variant']}/bin/memcached", "-U", "0", "-l", "10.10.1.2",
                                                 "-p", "11211", "-t", "1", "-m", "1024", "-c", "1280", *user],
                         env={}, cpus=[1], ready=dict(evalsync=True), stop="SIGTERM")]))
        self.assertEqual([p.name for p in self.tmp.rglob("*")], ["cell"])
        # the connections and room to spare, up to what its listener holds
        process, = self.launch(MEMCACHED, connections=1024)["processes"]
        self.assertEqual(process["argv"][process["argv"].index("-c") + 1], "2048")
        self.refused(r"1025 connections, more than 1024 \(Linux: listen\(\) backlog 1024", MEMCACHED, connections=1025)

    def test_memcached_binds_no_thread(self):
        # one thread is on its CPU by the process's affinity, whichever CPUs are left over
        process, = self.launch(MEMCACHED, cpus=[4, 2])["processes"]
        self.assertEqual(process["cpus"], [4])
        self.refused(r"memcached can't bind its threads to CPUs on linux: it serves with 1 thread there, on the "
                     r"process's own CPU, not 2", MEMCACHED, cpus=[4, 2], app=dict(threads=2))

    def test_h2o_on_linux(self):
        for euid, user in ((1000, []), (0, ["user: root"])):
            # twice into one directory: the same files
            with self.subTest(euid=euid), mock.patch.object(os, "geteuid", return_value=euid):
                self.assertEqual(self.launch(H2O, port=8080), dict(nic="kernel", processes=[
                    dict(name="h2o", argv=[f"{H2O['variant']}/bin/h2o", "-c", str(self.dir / "h2o.conf")], env={},
                         cpus=[1], ready=dict(evalsync=True), stop="SIGTERM")]))
                self.assertEqual((self.dir / "h2o.conf").read_text().splitlines(), [
                    *user, "num-threads: [1]", "tcp-reuseport: ON", "tcp-fastopen: 0", "http1-upgrade-to-http2: OFF",
                    "max-connections: 1280", "http1-request-timeout: 3600", "http1-request-io-timeout: 3600", "listen:",
                    "  host: 10.10.1.2", "  port: 8080", "hosts:", "  default:", "    paths:", '      "/":',
                    f"        file.dir: {self.dir}/docs"])
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["cell"])
        self.refused(r"4097 connections, more than 4096 \(Linux: listen\(\) backlog 65535", H2O, connections=4097)

    def test_h2o_serves_the_live_documents_and_small(self):
        self.launch(H2O)
        self.assertEqual({p.name for p in self.dir.iterdir()}, {"docs", "documents.json", "h2o.conf"})
        manifest = json.loads((self.dir / "documents.json").read_text())
        self.assertEqual(manifest[:-1], documents.manifest())
        self.assertEqual((manifest[-1]["path"], manifest[-1]["size"]), ("/small", 64))
        self.assertEqual({p.name for p in (self.dir / "docs").iterdir()}, {entry["file"] for entry in manifest})
        for entry in manifest:
            body = (self.dir / "docs" / entry["file"]).read_bytes()
            self.assertEqual((len(body), hashlib.sha256(body).hexdigest()), (entry["size"], entry["sha256"]))
        # the live tests' small document under the runner's name
        self.assertEqual((self.dir / "docs/small").read_bytes(), documents.content("b64.bin", 64))

    def test_h2o_binds_its_threads(self):
        process, = self.launch(H2O, cpus=[4, 2, 7], app=dict(threads=2))["processes"]
        self.assertEqual(process["cpus"], [4, 2])
        self.assertIn("num-threads: [4, 2]\n", (self.dir / "h2o.conf").read_text())

    def test_an_application_without_a_command_line(self):
        with self.assertRaisesRegex(StackError, "no command line for 'other'"):
            launch.command("other", VARIANT, self.given(), 1, [], [1])

    def test_the_application_gets_the_first_cpus(self):
        process, = self.launch(cpus=[4, 2, 7, 9, 11], app=dict(threads=2), port=7000)["processes"]
        self.assertEqual((process["cpus"], process["argv"][2:]), ([4, 2], ["--threads=2", "--port=7000", "--pin", "--cores=4,2"]))
        # one application core unless told otherwise, however many CPUs the server has
        process, = self.launch(cpus=[4, 2])["processes"]
        self.assertEqual((process["cpus"], process["argv"][2:]), ([4], ["--threads=1", "--port=2117", "--pin",
                                                                        "--cores=4"]))

    def test_too_few_cpus(self):
        self.refused("linux needs 1 CPUs, one per application thread; cpus names 0", cpus=[])
        self.refused("linux needs 4 CPUs, one per application thread; cpus names 3", cpus=[1, 2, 3],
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

    def test_main(self):
        for changes, status in ((dict(), 0), (dict(cpus=[]), 1)):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(self.given(**changes)))), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(launch.main(CELL), status)
            if status:
                self.assertEqual((out.getvalue(), err.getvalue()), (
                    "", "stackbench-launch masstree.linux: linux needs 1 CPUs, one per application thread; cpus names "
                        "0\n"))
            else:
                self.assertEqual((json.loads(out.getvalue()), err.getvalue()), (self.launch(), ""))


if __name__ == "__main__":
    unittest.main()
