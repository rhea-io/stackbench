"""bin/stackbench-launch (tests/launch) for memcached and h2o: the command lines, the files h2o serves, their limits
and how their threads get onto their CPUs."""
import hashlib
import json
import os
import unittest
from unittest import mock

import selftest.support as support
from selftest.test_launch import Host

import h2o_documents as documents

ROOT = ((1000, False), (0, True))


class MemcachedTest(Host):
    cell = dict(app="memcached", stack="linux", variant=support.store("memcached"), paths={})

    def test_on_linux(self):
        for euid, root in ROOT:
            with self.subTest(euid=euid), mock.patch.object(os, "geteuid", return_value=euid):
                self.assertEqual(self.launch(port=11211), dict(nic="kernel", processes=[
                    dict(name="memcached", argv=[f"{self.cell['variant']}/bin/memcached", "-U", "0", "-l", "10.10.1.2",
                                                 "-p", "11211", "-t", "1", "-m", "1024", "-c", "1280",
                                                 *(["-u", "root"] if root else [])],
                         env={}, cpus=[1], ready=dict(evalsync=True), stop="SIGTERM")]))
        self.assertEqual(list(self.dir.iterdir()), [])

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


class H2OTest(Host):
    cell = dict(app="h2o", stack="linux", variant=support.store("h2o"), paths={})

    def conf(self, threads, root=False):
        return [*(["user: root"] if root else []), f"num-threads: {threads}", "tcp-reuseport: ON", "tcp-fastopen: 0",
                "http1-upgrade-to-http2: OFF", "max-connections: 1280", "http1-request-timeout: 3600",
                "http1-request-io-timeout: 3600", "listen:", "  host: 10.10.1.2", "  port: 8080", "hosts:", "  default:",
                "    paths:", '      "/":', f"        file.dir: {self.dir}/docs"]

    def test_on_linux(self):
        for euid, root in ROOT:
            # twice into one directory: the same files
            with self.subTest(euid=euid), mock.patch.object(os, "geteuid", return_value=euid):
                self.assertEqual(self.launch(port=8080), dict(nic="kernel", processes=[
                    dict(name="h2o", argv=[f"{self.cell['variant']}/bin/h2o", "-c", str(self.dir / "h2o.conf")], env={},
                         cpus=[1], ready=dict(evalsync=True), stop="SIGTERM")]))
                self.assertEqual((self.dir / "h2o.conf").read_text().splitlines(), self.conf("[1]", root))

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
        # the live tests' small document under the runner's name
        self.assertEqual((self.dir / "docs/small").read_bytes(), documents.content("b64.bin", 64))

    def test_it_binds_its_threads(self):
        process, = self.launch(cpus=[4, 2, 7], app=dict(threads=2))["processes"]
        self.assertEqual(process["cpus"], [4, 2])
        self.assertIn("num-threads: [4, 2]\n", (self.dir / "h2o.conf").read_text())


if __name__ == "__main__":
    unittest.main()
