"""A case whose server its launcher starts (run.py --launcher, tests/guest/agent/launcher.py): the launcher's input,
its host changes, its processes' readiness and stop, what it leaves behind, on the fake guest with real processes."""
import json
from pathlib import Path
import shutil
import sys
import textwrap
import unittest
from unittest import mock

from selftest.support import SERVER_MAC, case_spec, guest_root
from selftest.test_case import CLEAN_EXIT, LISTENER, NO_SOCKET, CaseTestBase, FakePlugin

import launcher
import stacks

IGNORES_SIGTERM = LISTENER.replace("lambda *_: sys.exit(0)", "signal.SIG_IGN")
# The evalsync manager's stand-in: listening at once, measuring once the client made the experiment's file.
MANAGER = """
import json, pathlib, sys, time
state = pathlib.Path(sys.argv[sys.argv.index("--state") + 1])
experiment = sys.argv[sys.argv.index("--experiment") + 1]
def save(**value):
    state.with_suffix(".tmp").write_text(json.dumps(value))
    state.with_suffix(".tmp").replace(state)
save(listening=True, measuring=False)
while not pathlib.Path(TMP, experiment + "-STATE").exists():
    time.sleep(0.02)
save(listening=True, measuring=True)
time.sleep(600)
"""


def process(name="app", code=LISTENER, ready=None, stop="SIGTERM", **changes):
    return dict(name=name, argv=[sys.executable, "-c", code], env={}, cpus=[0], ready=ready or dict(log="^ready$"),
                stop=stop) | changes


class StopTimeoutTest(unittest.TestCase):
    def test_optional_positive_integer(self):
        server = process()
        cell = dict(nic="kernel", processes=[server])
        launcher.check(cell, [0])
        for value in (1, 120, 3600):
            server["stop_timeout_s"] = value
            launcher.check(cell, [0])
        for value in (None, False, True, 0, -1, 1.5, "120", []):
            server["stop_timeout_s"] = value
            with self.subTest(value=value), self.assertRaisesRegex(launcher.Failure, "stop_timeout_s"):
                launcher.check(cell, [0])
        server["stop_timeout_s"] = 120
        del server["stop"]
        with self.assertRaisesRegex(launcher.Failure, "lacks stop"):
            launcher.check(cell, [0])

    def test_stop_uses_each_process_timeout(self):
        runner = mock.Mock(work=Path("/work"), record={})
        launched = launcher.Launched(runner)
        launched.strays = mock.Mock(return_value=[])
        processes = [process("daemon"), process(stop="SIGINT", stop_timeout_s=120)]
        launched.output = launcher.check(dict(nic="kernel", processes=processes), [0])
        daemon, app = mock.Mock(), mock.Mock()
        for spec, proc in zip(processes, (daemon, app)):
            proc.poll.return_value = None
            launched.started[spec["name"]] = spec, proc, None
            launched.record["processes"].append(dict(name=spec["name"]))
        runner.system.wait.side_effect = [launcher.Failure("timeout"), 0]
        self.assertEqual(launched.stop(), ["app did not exit within 120 s of SIGINT"])
        self.assertEqual(runner.system.wait.call_args_list, [mock.call(app, 120), mock.call(daemon, 10)])
        runner.system.signal.assert_any_call(app, launcher.SIGKILL)
        app.wait.assert_called_once_with(launcher.KILL_SECONDS)


class LaunchedPlugin(FakePlugin):
    """The plugin's client phase, against a server that is not its own."""

    def server(self, ctx):
        raise AssertionError("the plugin's server() started")

    def ready(self, ctx):
        raise AssertionError("the plugin's ready() polled")

    def stop(self, ctx):
        raise AssertionError("the plugin's stop() ran")

    def launched(self, ctx, process):
        self.events.append(f"launched {process['name']}")


class LaunchedCaseTest(CaseTestBase):
    def setUp(self):
        super().setUp()
        (self.root / "tmp").mkdir()
        for name, seconds in (("READY_SECONDS", 1.5), ("STOP_SECONDS", 1.5)):
            patch = mock.patch.object(launcher, name, seconds)
            patch.start()
            self.addCleanup(patch.stop)

    def script(self, path, code):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!{sys.executable} -B\n{textwrap.dedent(code)}")
        path.chmod(0o755)

    def launch(self, processes=None, code="", stack="linux", owners=1, plugin=None, caladan=None, hugepages=None,
               **output):
        """The record of a case whose launcher runs <code> and prints <output> with <processes>."""
        output = dict(nic="kernel" if stack in stacks.KERNEL_SOCKETS else "shared",
                      processes=[process()] if processes is None else processes) | output
        self.script(self.tmp / "package/bin/stackbench-launch",
                    f"import json, pathlib, sys\ngiven = json.load(sys.stdin)\n{code}\n"
                    f"print(json.dumps(json.loads({json.dumps(output)!r})))\n")
        self.script(self.tmp / "tools/bin/stackbench-evalsync-python", f"TMP = {str(self.root / 'tmp')!r}\n{MANAGER}")
        spec = case_spec(stack, owners, paths=dict(framework=dict(launchTools=str(self.tmp / "tools"))
                                                      | (dict(caladanModules=caladan) if caladan else {})))
        spec["case"]["launcher"] = dict(connections=256, app=dict(bdev="malloc"))
        spec["paths"]["launcher"] = str(self.tmp / "package")
        spec["plugin"].update(dict(hugepages=hugepages) if hugepages else {})
        self.hugepages(stack)
        self.plugin = plugin or LaunchedPlugin()
        return self.run_case(spec, self.plugin)

    def fails(self, message, **case):
        """The case's record, failed with <message>, everything it started and mounted gone."""
        record = self.launch(**case)
        self.assertFalse(record["passed"])
        self.assertRegex("\n".join([record.get("error", ""), *record["problems"]]), message)
        self.assertEqual(record["cleanup"], dict(passed=True, errors=[]))
        return record

    def test_the_plugins_client_phase_runs_against_the_launchers_server(self):
        settings = dict(app=dict(threads=dict(value=2, source="passed")), stack={})
        record = self.launch(owners=2, settings=settings, code="pathlib.Path(given['dir'], 'app.conf').write_text('x')")
        self.assertTrue(record["passed"], record)
        self.assertEqual(self.plugin.events, ["prepare", "launched app", "client", "verdict", "cleanup"])
        found = record["launcher"]
        self.assertEqual(found["input"], dict(
            dir=str(self.tmp / "work/launcher"), address="127.0.0.1", prefix=24, peers=["127.0.0.1"], port=7007,
            connections=256, mtu=1500, cpus=list(range(9)), nic=dict(interface="enp0s3", pci="0000:00:03.0",
                                                             driver="mlx5_core"), app=dict(threads=2, bdev="malloc"), stack={}))
        self.assertEqual(found["output"]["settings"], settings)
        self.assertEqual(found["output"]["processes"][0]["name"], "app")
        app, = found["processes"]
        self.assertEqual((app["name"], app["stop"], app["exit_status"], app["cpus"]), ("app", "SIGTERM", 0, [0]))
        self.assertTrue(app["ready_seconds"] >= 0 and app["stop_seconds"] >= 0 and found["seconds"] > 0)
        self.assertEqual((found["problems"], found["skipped"]), ([], list(launcher.SKIPPED)))
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)

    def test_the_servers_own_hugepages_are_mounted_before_the_launcher_runs(self):
        (self.root / "sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages").write_text("1536\n")
        record = self.launch(code=f"assert pathlib.Path({str(self.root / 'dev/hugepages')!r}).is_dir()",
                             hugepages={"2048": 1536})
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["launcher"]["host"]["hugepages"], {"2048": dict(count=1536, mount="/dev/hugepages")})

    def test_processes_start_in_order_and_stop_in_reverse(self):
        log = self.tmp / "order"
        mark = f"log = open({str(log)!r}, 'a', buffering=1); "
        end = mark + "signal.signal(signal.SIGTERM, lambda *_: (log.write('NAME ends\\n'), sys.exit(0))); "
        record = self.launch([
            process("step", mark + "log.write('step\\n')", dict(exit=0)),
            process("daemon", CLEAN_EXIT + end.replace("NAME", "daemon") + "log.write('daemon\\n'); time.sleep(600)",
                    dict(exec=["grep", "-q", "^daemon$", str(log)])),
            process("app", CLEAN_EXIT + end.replace("NAME", "app") + "log.write('app\\n'); " + LISTENER.replace(
                CLEAN_EXIT, ""))])
        self.assertTrue(record["passed"], record)
        self.assertEqual(log.read_text().split("\n")[:-1], ["step", "daemon", "app", "app ends", "daemon ends"])

    def test_death_by_the_signal_is_a_stop(self):
        record = self.launch([process(code=LISTENER.replace("lambda *_: sys.exit(0)", "signal.SIG_DFL"))])
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["launcher"]["processes"][0]["exit_status"], -15)

    def test_evalsync_readiness(self):
        tmp = self.root / "tmp"
        code = LISTENER.replace("print('ready'", f"import os; open({str(tmp)!r} + '/' + "
                                "os.environ['EVALSYNC_EXPERIMENT_ID'] + '-STATE', 'w').close(); print('ready'")
        record = self.launch([process(code=code, ready=dict(evalsync=True))])
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["launcher"]["evalsync"], [dict(listening=True, measuring=True)])
        self.assertEqual(list(tmp.iterdir()), [])

    def test_every_condition_of_ready_must_hold(self):
        def ready(condition):
            return [process(ready=dict(log="^ready$", exec=condition))]
        self.assertTrue(self.launch(ready(["true"]))["passed"])
        self.again()
        self.fails("app was not ready", processes=ready(["false"]))
        self.again()
        self.fails("app was not ready", processes=[process(ready=dict(log="^never$", exec=["true"]))])

    def test_caladans_launcher_is_told_the_guests_modules(self):
        modules = "/nix/store/caladan-modules"
        record = self.launch([process(code=NO_SOCKET, cpus=[2])], stack="caladan", caladan=modules)
        self.assertTrue(record["passed"], record)
        given = record["launcher"]["input"]
        # its owners' CPUs first, then iokerneld's, then what the server may use beside them
        self.assertEqual((given["cpus"], given["stack"]), ([2, 0, 1, 3, 4, 5, 6, 7, 8], dict(modules=modules)))

    def test_a_launcher_that_fails(self):
        record = self.fails("the launcher exited with status 1: .*more than the backlog",
                            code="sys.exit('300 connections, more than the backlog')")
        self.assertEqual((record["launcher"]["input"]["connections"], record["launcher"]["processes"]), (256, []))

    def test_a_launcher_that_writes_outside_its_directory(self):
        for place in ("pathlib.Path(given['dir']).parent", f"pathlib.Path({str(self.root)!r}, 'tmp')"):
            with self.subTest(place):
                record = self.fails("the launcher wrote outside .*/stray$", code=f"({place} / 'stray').write_text('x')")
                self.assertEqual(record["launcher"]["processes"], [])
            self.again()

    def again(self):
        """A fresh guest for another case of the same test."""
        for directory in (self.root, self.out, self.tmp / "work"):
            shutil.rmtree(directory)
        guest_root(self.root)
        (self.root / "tmp").mkdir()

    def test_an_output_that_breaks_the_contract(self):
        for message, output in (
                ("fields the case does not know: tcp", dict(tcp=1)),
                (r"starts on CPUs \[9\], not among those it was given: \[0, 1, ", dict(processes=[process(cpus=[9])])),
                ("stop 'TERM' is no signal", dict(processes=[process(stop="TERM")])),
                ("ready has fields the case does not know: tcp", dict(processes=[process(ready=dict(tcp=7007))])),
                ("ready {} is not evalsync true, log and exec", dict(processes=[process() | dict(ready={})])),
                ("exit 0 alone", dict(processes=[process(ready=dict(exit=0, log="x")), process("b")])),
                ("the application, is a one-shot step", dict(processes=[process(ready=dict(exit=0))])),
                ("starts no process", dict(processes=[])),
                ("retransmits is an empty command", dict(retransmits=[])),
                ("anon_huge_pages is an empty command", dict(anon_huge_pages=[])),
                ("wants the NIC 'vfio-pci'; the guest's VF on linux is 'kernel'", dict(nic="vfio-pci")),
                ("the launcher's file /etc/hosts is no kernel setting", dict(files={"/etc/hosts": "x"})),
                (r"the launcher's offloads \['ufo'\] are none of", dict(offloads=["ufo"]))):
            with self.subTest(message):
                record = self.fails(message, **output)
                self.assertEqual(record["launcher"]["processes"], [])
            self.again()

    def test_a_userspace_stacks_host_changes(self):
        setting = self.root / "proc/sys/vm/max_map_count"
        setting.parent.mkdir(parents=True)
        setting.write_text("65530\n")
        hugepage = self.root / "dev/hugepages/rtemap_0"
        lock = self.root / "run/dpdk/rte/config"
        code = (f"import pathlib; pathlib.Path({str(hugepage)!r}).write_text('x'); "
                f"p = pathlib.Path({str(lock)!r}); p.parent.mkdir(parents=True); p.write_text('x'); ") + NO_SOCKET
        record = self.launch([process(code=code)], stack="iip", modules=[["mlx5_ib"], ["ib_uverbs", "disable=0"],
                                                                         ["/x/ksched.ko", "nouintr=1"]],
                             files={"/proc/sys/vm/max_map_count": "16777216"}, dummy="mtcp0", offloads=["lro"],
                             leftovers=["/dev/hugepages/rtemap_*", "/run/dpdk/rte"])
        self.assertTrue(record["passed"], record)
        calls = self.system.calls
        for argv in (["modprobe", "mlx5_ib"], ["modprobe", "ib_uverbs", "disable=0"],
                     ["insmod", "/x/ksched.ko", "nouintr=1"], ["ip", "link", "add", "mtcp0", "type", "dummy"],
                     ["ip", "link", "set", "mtcp0", "address", SERVER_MAC],
                     ["ip", "addr", "add", "127.0.0.1/24", "dev", "mtcp0"], ["ethtool", "-K", "enp0s3", "lro", "off"]):
            self.assertIn(argv, calls)
        # its modules are the launcher's alone, not launch/stacks'
        self.assertNotIn(["modprobe", "rdma_ucm"], calls)
        self.assertEqual(record["launcher"]["host"]["files"],
                         {"/proc/sys/vm/max_map_count": dict(before="65530\n", now="16777216\n")})

    def test_the_retransmits_are_counted_when_ready_and_before_the_stop(self):
        count = self.tmp / "count"
        count.write_text("3")
        # each call prints the count and adds 4 to it
        code = f"import pathlib; p = pathlib.Path({str(count)!r}); n = int(p.read_text()); p.write_text(str(n + 4)); print(n)"
        record = self.launch(retransmits=[sys.executable, "-c", code])
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["launcher"]["retransmits"], [3, 7])

    def test_the_applications_huge_pages_are_read_once_by_its_pid(self):
        code = "import os, sys; os.kill(int(sys.argv[1]), 0); print(sys.argv[1])"
        record = self.launch(anon_huge_pages=[sys.executable, "-c", code])
        self.assertTrue(record["passed"], record)
        self.assertEqual(record["launcher"]["anon_huge_pages"], [record["launcher"]["processes"][-1]["pid"]])

    def test_retransmits_that_are_no_count(self):
        for code in ("print('none')", "print(1); raise SystemExit(1)", "pass"):
            with self.subTest(code):
                self.fails("the launcher's retransmits printed no count", retransmits=[sys.executable, "-c", code])
            self.again()

    def test_a_file_left_behind(self):
        code = f"open({str(self.root / 'tmp/stray')!r}, 'w').close(); " + LISTENER
        self.fails("left behind outside .*: .*/tmp/stray$", processes=[process(code=code)])

    def test_a_process_never_ready(self):
        record = self.fails(r'app was not ready \({"log": "\^never\$"}\) in 1.5 s: ready',
                            processes=[process(ready=dict(log="^never$"))])
        self.assertNotIn("client", self.plugin.events)
        self.assertIsNone(record["launcher"]["processes"][0]["ready_seconds"])

    def test_a_process_that_exits_before_it_is_ready(self):
        self.fails("app exited with status 3 before it was ready: no port",
                   processes=[process(code="import sys; print('no port'); sys.exit(3)")])

    def test_a_one_shot_step_that_fails(self):
        self.fails("step exited with status 2, not 0",
                   processes=[process("step", "raise SystemExit(2)", dict(exit=0)), process()])

    def test_a_process_that_does_not_stop_in_time(self):
        record = self.fails("app did not exit within 1.5 s of SIGTERM", processes=[process(code=IGNORES_SIGTERM)])
        self.assertEqual(record["launcher"]["processes"][0]["exit_status"], -9)
        self.assertIn("verdict", self.plugin.events)

    def test_a_process_that_stops_with_a_failure(self):
        self.fails("app exited with status 4 on SIGTERM",
                   processes=[process(code=LISTENER.replace("sys.exit(0)", "sys.exit(4)"))])

    def test_the_application_a_plugin_stops_starts_again_beside_its_daemon(self):
        class Restarting(LaunchedPlugin):
            def client(self, ctx):
                ctx.restart_server()
                return super().client(ctx)

        record = self.launch([process("daemon", NO_SOCKET), process()], plugin=Restarting())
        self.assertTrue(record["passed"], record)
        self.assertEqual([entry["name"] for entry in record["launcher"]["processes"]], ["daemon", "app", "app"])
