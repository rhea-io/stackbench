"""bin/stackbench-launch (launch) for SPDK's target: the configuration it writes, the buffers and memory it sizes
by the load, and how the target says that it is ready on each stack."""
import importlib
import json
import re
import sys
import unittest
from unittest import mock

import selftest.support as support
from selftest import test_launch
from selftest.test_launch_apps import STACKS, AppHost
from selftest.test_launch_daemons import CaladanHost, SPDK as CELL

sys.path.append(str(support.TESTS.parent / "launch"))

import app_masstree  # noqa: E402
import app_spdk  # noqa: E402
import spdk_server  # noqa: E402
import stacks  # noqa: E402
from harness import plugins  # noqa: E402

LOAD = dict(port=4420, connections=16, mtu=1500)
SPDK_EAL = "/var/run/dpdk/spdk_pid*"
# The stacks whose library starts EAL in the target (on TAS as a secondary process of tas-dp's), as the live target
# logs on each ("nvmf: EAL initialized by the stack"). SPDK then starts none and its memory is of that EAL's hugepages;
# on the others it starts the target's only one, which probes no port and takes its --mem-size of 2 MiB pages.
STACK_EAL = ("demikernel", "fstack", "iip", "ix", "mtcp", "ntcp", "seastar", "tas")
# The 2 MiB pages SPDK on Caladan needs: Caladan's and SPDK's own.
CALADAN_PAGES = stacks.CALADAN_PAGES + 445
READY = "[2026-12-22 00:34:19.463214] nvmf_main.c: 290:nvmf_tgt_started: *WARNING*: bench ready.\n"


def target(directory, *extras):
    """The one-owner target's argument vector on CPU 1 for LOAD."""
    return [f"{CELL['variant']}/bin/nvmf_tgt_userspace", "--owners", "1", "--no-pci", "--mem-size", "890", "--huge-dir",
            "/dev/hugepages", "--lcores", "0@1", "--iova-mode", "va", "--num-trace-entries", "0",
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
        # the limits SPDK's request of 32 MiB each way is held to, which the kernel's own cut to 208 KiB
        limits = {f"/proc/sys/net/core/{name}": "33554432" for name in ("rmem_max", "wmem_max")}
        self.assertEqual(self.launch(**LOAD), dict(nic="kernel", files=limits, leftovers=[SPDK_EAL], processes=[
            dict(name="nvmf_tgt_userspace", argv=target(self.dir), env={}, cpus=[1], ready=dict(log=r"bench ready\."),
                 stop="SIGINT")]))
        self.assertEqual([path.name for path in self.dir.iterdir()], ["config.json"])

    def test_on_ntcp(self):
        # the target's reactors are the lcores of ntcp's EAL, one per owner
        self.assertEqual(self.launch("ntcp", cpus=[1, 2], **LOAD), dict(
            nic="shared", modules=test_launch.RDMA, leftovers=["/var/run/dpdk/rte", "/var/tmp/dpdk_net_mlx5_*", SPDK_EAL],
            retransmits=self.ntcp_retransmits("2"), processes=[
                dict(name="nvmf_tgt_userspace", argv=target(self.dir), env=test_launch.EAL | dict(NTCP_MUX_CONFIG=f"{self.dir}/ntcp.json"),
                     cpus=[1], ready=dict(log=r"bench ready\."), stop="SIGINT")]))
        config = json.loads((self.dir / "ntcp.json").read_text())
        self.assertEqual((config["mtu"], config["lcores"], config["cpus"]), (1500, "owners", [1]))
        # 16 I/O queue pairs, an admin queue pair beside each: ntcp's buffer limit is for this many with full buffers
        self.assertEqual(config["max_connections"], 32)
        self.assertFalse({"send_capacity", "receive_capacity"} & config.keys())
        # doubled, 64 MiB to receive, half of it window, and 32 MiB to send
        self.assertEqual((config["rmem_max"], config["wmem_max"]), (33554432, 16777216))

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
        # the buffers it asks the stack for on every connection, before it listens
        self.assertEqual(calls["sock_impl_set_options"], dict(impl_name="utcp", recv_buf_size=32 << 20,
                                                              send_buf_size=32 << 20))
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
                self.assertEqual((process["argv"][2], process["argv"][9], process["cpus"]), ("2", "0@4,1@2", [4, 2]))

    def test_what_it_refuses(self):
        self.refused(r"app: bdev is 'nvme', not one of malloc, null", app=dict(bdev="nvme"))
        self.refused(r"app: max_queue_depth 1 is not 2 to 65535", app=dict(max_queue_depth=1))
        self.refused(r"app: in_capsule_data_size 262144 is not 0 to max_io_size, 131072",
                     app=dict(in_capsule_data_size=262144))
        self.refused(r"513 connections, more than 512 \(Linux: listen\(\) backlog 512", connections=513)
        # the table it configures ntcp with, not the small applications'
        self.refused(r"600 connections, more than 513 \(ntcp: 1200 connections per owner, backlog 512", "ntcp", cpus=[1, 2],
                     connections=600)
        self.dir = self.dir / ("d" * 100)
        self.dir.mkdir()
        self.refused(r"dir is too long: .*/rpc\.sock is over the 107 bytes of a Unix socket's path")

    def test_its_hugepages(self):
        self.assertNotRegex(" ".join(self.calls()[0]["argv"]), "no-huge|legacy-mem|env-context")
        # SPDK's EAL takes 890 MiB of 2 MiB pages beside the stack's, and nothing starts on a host without them
        for on, own, changes, more in (("linux", 0, {}, 445), ("linux", 0, dict(app=dict(bdev="malloc")), 957),
                                       ("gvisor", 0, {}, 445), ("vpp", 4096, dict(cpus=[1, 2, 3]), 445)):
            with self.subTest(on=on, changes=changes):
                self.pages(own + more, 0)
                self.calls(on, **changes)
                self.pages(own + more - 1, 16)
                with self.assertRaisesRegex(stacks.StackError, rf"{on} needs {own + more} free hugepages of 2048 kB "
                                            rf"\({more} of them for the application\); the host has {own + more - 1} "):
                    self.calls(on, **changes)
        # where the stack's EAL has SPDK's memory, the stack's alone
        self.pages(4095, 16)
        with self.assertRaisesRegex(stacks.StackError, "ntcp needs 4096 free hugepages of 2048 kB; the host has 4095 "):
            self.calls("ntcp", cpus=[1, 2])
        self.pages(4096, 0)
        self.calls("ntcp", cpus=[1, 2])

    def test_its_hugepages_mount(self):
        # nothing starts where EAL would find no 2 MiB pages, or others in their place
        small, large = (f"none /dev/hugepages hugetlbfs rw,relatime,pagesize={size} 0 0" for size in ("2M", "1024M"))
        for lines, has in (([], "nothing"), (["none /dev/hugepages1G hugetlbfs rw,pagesize=1024M 0 0"], "nothing"),
                           (["none /dev/hugepages tmpfs rw 0 0"], r"tmpfs \(rw\)"),
                           ([large], r"hugetlbfs \(rw,relatime,pagesize=1024M\)"),
                           ([small, large], r"hugetlbfs \(.*=2M\) and hugetlbfs \(.*=1024M\)")):
            for on, cpus in (("linux", [1]), ("gvisor", [1]), ("vpp", [1, 2, 3])):
                with self.subTest(lines=lines, on=on):
                    self.mounts(*lines)
                    with self.assertRaisesRegex(stacks.StackError, "nvmf_tgt_userspace takes its hugepages from "
                                                rf"/dev/hugepages, a hugetlbfs with pagesize=2M; the host has {has} "
                                                "mounted there"):
                        self.calls(on, cpus=cpus)
            # not asked where the stack's EAL has its memory
            self.calls("ntcp", cpus=[1, 2])
        self.mounts(small, small)
        self.calls()

    def test_where_spdk_starts_eal(self):
        self.assertEqual(sorted(spdk_server.SPDK_EAL + STACK_EAL), sorted(stacks.STACKS))
        self.assertEqual([spdk_server.own_pages(stack, 891) for stack in ("linux", "seastar")], [{2048: 446}, {}])

    def test_it_is_the_live_tests_target(self):
        host = plugins.load("spdk")
        live = host.guest_config.__globals__
        for stack in stacks.STACKS:
            self.assertEqual(live["own_pages"](stack), spdk_server.own_pages(stack, live["MEM_MIB"]))
        self.assertEqual((CELL["workload"]["subnqn"], spdk_server.SERIAL, spdk_server.EXECUTABLE,
                          spdk_server.STOCK_EXECUTABLE),
                         tuple(live[name] for name in ("NQN", "SERIAL", "EXECUTABLE", "STOCK_EXECUTABLE")))
        self.assertEqual((app_spdk.APP.listen_backlog, app_spdk.APP.requirements),
                         (host.listen_backlog, host.requirements))
        self.assertRegex(READY, re.escape(spdk_server.READY_LINE))

    def test_ready(self):
        app = app_spdk.APP(**CELL["workload"])
        # evalsync's MEASURING never comes; every other condition of the stack's stays
        self.assertEqual(app.ready(dict(evalsync=True)), dict(log=r"bench ready\."))
        self.assertEqual(app.ready(dict(exec=["/bin/true"])), dict(exec=["/bin/true"], log=r"bench ready\."))


class SpdkOnEveryStackTest(AppHost):
    cell = CELL
    mtu = LOAD["mtu"]

    def given(self, **changes):
        return super().given(**LOAD | dict(mtu=self.mtu) | changes)

    def on_each(self, check):
        """<check>(stack) for every stack with a launcher, at an MTU of 1500, the campaign's, and at 9000 (except TAS and
        Seastar, which refuse it)."""
        for self.mtu in (1500, 9000):
            for stack in STACKS:
                if stack in ("tas", "seastar") and self.mtu != 1500:
                    continue
                with self.subTest(stack=stack, mtu=self.mtu):
                    check(stack)

    def test_the_cell(self):
        # Masstree's for the same input, which each stack's own test states whole, but for the target: its command, with
        # the stack's arguments in one word, its readiness, stop signal and configuration, and what its EAL leaves
        mtd = [f"{test_launch.VARIANT}/bin/mtd", "--no-log", "--threads=1", "--port=4420"]
        datapath = "directpath: qs ready rxq=1 txq=1\n"

        def check(stack):
            with mock.patch.object(app_masstree.APP, "buffers", app_spdk.APP.buffers):
                expected, wanted = self.on(stack, test_launch.CELL, 1)
            found, written = self.on(stack, CELL, 1)
            process = expected["processes"][-1]
            at = process["argv"].index(mtd[0])
            before, extras = process["argv"][:at], process["argv"][at + len(mtd):]
            self.assertEqual(extras[:1], {"linux": ["--pin"]}.get(stack, ["--"] if extras else []))
            words = [] if stack == "linux" or not extras else ["--socket-mux-extras", " ".join(extras[1:])]
            process.update(name="nvmf_tgt_userspace", stop="SIGINT", argv=[*before, *target(self.dir, *words)])
            expected["leftovers"] = [*expected.get("leftovers", []), SPDK_EAL]
            process.pop("ready")
            ready = found["processes"][-1].pop("ready")
            self.assertEqual(found, expected)
            # the target's own line, and on Caladan the datapath's
            self.assertEqual(set(ready), {"log"})
            for log, holds in ((READY, stack != "caladan"), (datapath + READY, True), (datapath, False)):
                self.assertEqual(re.search(ready["log"], log, re.M) is not None, holds, log)
            written.pop("config.json")
            if stack == "ntcp":
                # its EAL has an lcore per owner, the target's reactors
                wanted["ntcp.json"], written["ntcp.json"] = (
                    json.loads(wanted["ntcp.json"]) | dict(lcores="owners"), json.loads(written["ntcp.json"]))
            self.assertEqual(written, wanted)
        self.on_each(check)

    def test_only_the_fixed_seastar_gets_its_buffers(self):
        for cell, size in ((CELL, []), (CELL | dict(fixed=True), ["--tcpv4-buffer-size", "33554432"])):
            argv = self.on("seastar", cell, 1)[0]["processes"][-1]["argv"]
            words = argv[argv.index("--socket-mux-extras") + 1].split()
            at = words.index("--tcpv4-buffer-size") if size else len(words)
            self.assertEqual(words[at:at + 2], size)
            self.assertEqual("--hugepages" in words, bool(size))

    def test_no_eal_is_given_another_port(self):
        def check(stack):
            found, written = self.on(stack, CELL, 1)
            text = json.dumps(found) + b"\n".join(written.values()).decode()
            ports = set(re.findall(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", text))
            self.assertEqual(ports, set() if stack in ("linux", "gvisor") else {test_launch.PCI})
            # SPDK's own EAL, which would probe every port
            self.assertIn("--no-pci", found["processes"][-1]["argv"])
        self.on_each(check)

    def test_the_hosts_pages_are_enough_for_every_stack(self):
        self.pages(4700, 16)

        def check(stack):
            self.on(stack, CELL, 1)
        self.on_each(check)
        short = CALADAN_PAGES - 1
        self.pages(short, 16)
        with self.assertRaisesRegex(stacks.StackError, rf"caladan needs {CALADAN_PAGES} free hugepages of 2048 kB "
                                    rf"\(445 of them for the application\); the host has {short} "):
            self.on("caladan", CELL, 1)

    def test_the_hugepages_hold_the_stack_and_spdk(self):
        # The pages asked for are the live tests', in which the live target takes more: its malloc device and its pools
        # alone, where --mem-size here bounds all of it; and on mTCP more of 1 GiB, for its buffers
        live = plugins.load("spdk").guest_config.__globals__
        iobuf = live["IOBUF"]
        most = (live["BLOCKS"] * live["BLOCK_SIZE"] >> 20) + (iobuf["small_pool_count"] * spdk_server.SMALL_KIB
                                                              + iobuf["large_pool_count"] * spdk_server.LARGE_KIB >> 10)
        self.assertLessEqual(set(STACK_EAL), set(STACKS))

        def check(stack):
            found, _ = self.on(stack, CELL, 1)
            argv = found["processes"][-1]["argv"]
            spdk = int(argv[argv.index("--mem-size") + 1])
            self.assertLess(spdk, most)
            self.assertEqual(argv[argv.index("--huge-dir") + 1], "/dev/hugepages")
            if stack not in STACK_EAL:
                return
            more = importlib.import_module(f"stack_{stack}").STACK.hugepages(
                self.given(app=dict(threads=1)) | dict(buffers=app_spdk.APP.buffers, fixed=True))
            self.assertEqual({size: count for size, count in more.items() if count},
                             {1048576: 5} if stack == "mtcp" else {})
        self.on_each(check)


class SpdkOnCaladanTest(CaladanHost):
    cell = CELL

    def setUp(self):
        super().setUp()
        self.pages(CALADAN_PAGES, 16)

    def test_settings(self):
        found = self.output("caladan", cpus=[1, 2, 3], **LOAD, app=dict(blocks=8192), stack=dict(datapath="iokernel"))
        app = dict(CELL["workload"], threads=1, blocks=8192, max_queue_depth=128, max_io_size=131072)
        self.assertEqual(found["settings"], dict(
            app={key: dict(value=value, source="passed") for key, value in app.items()},
            stack=dict(datapath=dict(value="iokernel", source="passed"), modules=dict(value="", source="passed"))))

    def test_on_caladan(self):
        found = self.launch("caladan", cpus=[1, 2, 3], **LOAD)
        self.assertEqual(found["leftovers"], [*self.LEFTOVERS, SPDK_EAL])
        process = found["processes"][-1]
        self.assertEqual(process["argv"],
                         target(self.dir, "--socket-mux-extras", f"--config {self.dir}/runtime.config"))
        self.assertEqual((process["env"], process["cpus"], process["stop"]), (test_launch.EAL, [1], "SIGINT"))
        # no MTU named at the runtime's own
        self.assertEqual((self.dir / "runtime.config").read_text(), self.CONFIG + "enable_directpath qs\n")
        # ksched is built once in a directory
        directory = self.tmp / "9000"
        directory.mkdir()
        self.launch("caladan", cpus=[1, 2, 3], dir=str(directory), **LOAD | dict(mtu=9000))
        self.assertEqual((directory / "runtime.config").read_text(),
                         self.CONFIG + "host_mtu 9000\nenable_directpath qs\n")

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
