"""bin/stackbench-launch (tests/launch) for SPDK's target: the configuration it writes, the buffers and memory it sizes
by the load, and how the target says that it is ready on each stack."""
import json
import re
import sys
import unittest

import selftest.support as support
from selftest import test_launch
from selftest.test_launch_daemons import CaladanHost

sys.path.append(str(support.TESTS / "benchmarks/spdk"))

import app_spdk  # noqa: E402
import spdk_server  # noqa: E402
from harness import plugins  # noqa: E402

CELL = dict(app="spdk", stack="linux", variant=support.store("spdk"), paths={})
LOAD = dict(port=4420, connections=16, mtu=9000)
SPDK_EAL = "/var/run/dpdk/spdk_pid*"
READY = "[2026-12-22 00:34:19.463214] nvmf_main.c: 290:nvmf_tgt_started: *WARNING*: bench ready.\n"


def target(directory, *extras):
    """The one-owner target's argument vector on CPU 1 for LOAD."""
    return [f"{CELL['variant']}/bin/nvmf_tgt_userspace", "--owners", "1", "--no-pci", "--mem-size", "890", "--lcores",
            "0@1", "--env-context=--no-huge --legacy-mem", "--iova-mode", "va", "--num-trace-entries", "0",
            "--disable-cpumask-locks", "--rpc-socket", f"{directory}/rpc.sock", "--config", f"{directory}/config.json",
            *extras]


class SpdkTest(test_launch.Host):
    cell = CELL

    def calls(self, on="linux", **changes):
        """The target's process, and its configuration's calls by method."""
        process = self.launch(on, **LOAD | changes)["processes"][-1]
        config = json.loads((self.dir / "config.json").read_text())
        return process, {call["method"]: call["params"] for s in config["subsystems"] for call in s["config"]}

    def test_on_linux(self):
        self.assertEqual(self.launch(**LOAD), dict(nic="kernel", leftovers=[SPDK_EAL], processes=[
            dict(name="nvmf_tgt_userspace", argv=target(self.dir), env={}, cpus=[1], ready=dict(log=r"bench ready\."),
                 stop="SIGINT")]))
        self.assertEqual([path.name for path in self.dir.iterdir()], ["config.json"])

    def test_on_ntcp(self):
        # the target's reactors are the lcores of ntcp's EAL, one per owner
        self.assertEqual(self.launch("ntcp", cpus=[1, 2], **LOAD), dict(
            nic="shared", modules=test_launch.RDMA, leftovers=["/var/run/dpdk/rte", "/var/tmp/dpdk_net_mlx5_*", SPDK_EAL], processes=[
                dict(name="nvmf_tgt_userspace", argv=target(self.dir), env=dict(NTCP_MUX_CONFIG=f"{self.dir}/ntcp.json"),
                     cpus=[1], ready=dict(log=r"bench ready\."), stop="SIGINT")]))
        config = json.loads((self.dir / "ntcp.json").read_text())
        self.assertEqual((config["mtu"], config["lcores"], config["cpus"]), (9000, "owners", [1]))

    def test_its_configuration(self):
        # a null device of 1 GiB, 128 KiB commands, 127 in flight on a queue pair
        _, calls = self.calls()
        self.assertEqual(calls["bdev_null_create"], dict(name="Null0", num_blocks=262144, block_size=4096))
        self.assertEqual(calls["nvmf_subsystem_add_ns"], dict(nqn="nqn.2016-06.io.spdk:stackbench",
                                                              namespace=dict(bdev_name="Null0", nsid=1)))
        self.assertEqual(calls["nvmf_subsystem_add_listener"]["listen_address"],
                         dict(trtype="TCP", adrfam="IPv4", traddr="10.10.1.2", trsvcid="4420"))
        self.assertEqual(calls["nvmf_create_transport"], dict(
            trtype="TCP", max_queue_depth=128, max_io_qpairs_per_ctrlr=64, in_capsule_data_size=4096,
            max_io_size=131072, io_unit_size=131072, num_shared_buffers=2048, buf_cache_size=32, c2h_success=True))
        # a large buffer for each of 16 x 128 commands, and what one owner's and the app thread's caches may hold
        self.assertEqual(calls["iobuf_set_options"], dict(small_pool_count=8192, large_pool_count=2048 + 2 * 96))

    def test_its_buffers_follow_the_load(self):
        def memory(process):
            return int(process["argv"][5])
        base, _ = self.calls()
        for changes, buffers, large, small, unit, queues in (
                (dict(connections=100), 12800, 12992, 13440, 131072, 100),
                (dict(app=dict(max_queue_depth=256)), 4096, 4288, 8192, 131072, 64),
                (dict(app=dict(max_io_size=262144)), 4096, 4288, 8192, 131072, 64),
                (dict(app=dict(max_io_size=65536)), 2048, 2240, 8192, 65536, 64),
                (dict(cpus=[1, 2], app=dict(threads=2)), 2048, 2336, 8192, 131072, 64)):
            with self.subTest(changes=changes):
                process, calls = self.calls(**changes)
                transport = calls["nvmf_create_transport"]
                self.assertEqual((transport["num_shared_buffers"], transport["io_unit_size"],
                                  transport["max_io_qpairs_per_ctrlr"]), (buffers, unit, queues))
                self.assertEqual(calls["iobuf_set_options"], dict(small_pool_count=small, large_pool_count=large))
                self.assertGreaterEqual(memory(process), memory(base))
        # a malloc device lies in the same memory
        process, calls = self.calls(app=dict(bdev="malloc"))
        self.assertEqual((calls["bdev_malloc_create"]["name"], memory(process)), ("Malloc0", memory(base) + 1024))
        self.assertEqual(calls["nvmf_subsystem_add_ns"]["namespace"]["bdev_name"], "Malloc0")

    def test_its_reactors_are_on_the_owners_cpus(self):
        for on, cpus in (("linux", [4, 2, 7]), ("ntcp", [4, 2, 7])):
            with self.subTest(on=on):
                process, _ = self.calls(on, cpus=cpus, app=dict(threads=2))
                self.assertEqual((process["argv"][2], process["argv"][7], process["cpus"]), ("2", "0@4,1@2", [4, 2]))

    def test_what_it_refuses(self):
        self.refused(r"app: bdev is 'nvme', not one of malloc, null", app=dict(bdev="nvme"))
        self.refused(r"app: max_queue_depth 1 is not 2 to 65535", app=dict(max_queue_depth=1))
        self.refused(r"app: in_capsule_data_size 262144 is not 0 to max_io_size, 131072",
                     app=dict(in_capsule_data_size=262144))
        self.refused(r"513 connections, more than 512 \(Linux: listen\(\) backlog 512", connections=513)
        self.dir = self.dir / ("d" * 100)
        self.dir.mkdir()
        self.refused(r"dir is too long: .*/rpc\.sock is over the 107 bytes of a Unix socket's path")

    def test_it_is_the_live_tests_target(self):
        host = plugins.load("spdk")
        live = host.guest_config.__globals__
        self.assertEqual((spdk_server.NQN, spdk_server.SERIAL, spdk_server.EXECUTABLE, spdk_server.STOCK_EXECUTABLE),
                         tuple(live[name] for name in ("NQN", "SERIAL", "EXECUTABLE", "STOCK_EXECUTABLE")))
        self.assertEqual((app_spdk.APP.listen_backlog, app_spdk.APP.requirements),
                         (host.listen_backlog, host.requirements))
        self.assertRegex(READY, re.escape(spdk_server.READY_LINE))

    def test_ready(self):
        # evalsync's MEASURING never comes; every other condition of the stack's stays
        self.assertEqual(app_spdk.APP.ready(dict(evalsync=True)), dict(log=r"bench ready\."))
        self.assertEqual(app_spdk.APP.ready(dict(exec=["/bin/true"])), dict(exec=["/bin/true"], log=r"bench ready\."))


class SpdkOnCaladanTest(CaladanHost):
    cell = CELL

    def test_on_caladan(self):
        found = self.launch("caladan", cpus=[1, 2, 3], **LOAD)
        self.assertEqual(found["leftovers"], [*self.LEFTOVERS, SPDK_EAL])
        process = found["processes"][-1]
        self.assertEqual(process["argv"],
                         target(self.dir, "--socket-mux-extras", f"--config {self.dir}/runtime.config"))
        self.assertEqual((process["env"], process["cpus"], process["stop"]), ({}, [1], "SIGINT"))
        self.assertIn("\nhost_mtu 9000\n", (self.dir / "runtime.config").read_text())

    def test_ready_needs_the_datapath_and_the_target(self):
        for datapath, line in (("directpath", "directpath: qs ready rxq=1 txq=1\n"),
                               ("iokernel", "WARNING: DIRECTPATH DISABLED\n")):
            directory = self.tmp / datapath
            directory.mkdir()
            ready = self.launch("caladan", cpus=[1, 2, 3], dir=str(directory), stack=dict(datapath=datapath),
                                **LOAD)["processes"][-1]["ready"]
            self.assertEqual(set(ready), {"log"})
            for log, holds in ((line, False), (READY, False), (line + "other\n" + READY, True),
                               (READY + line, True), ("directpath enabled\n" + READY, False)):
                with self.subTest(datapath=datapath, log=log):
                    self.assertEqual(re.search(ready["log"], log, re.M) is not None, holds)


if __name__ == "__main__":
    unittest.main()
