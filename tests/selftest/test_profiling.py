"""The flamegraph pipeline (tests/guest/agent/profiling.py): perf record and perf script
(a fake perf), the real inferno tools of tests.profileTools on a canned perf script, the
kernel settings it sets and restores, and the analysis of folded stacks with the stacks'
frames (tests/stacks/frames.py), user-space and kernel scopes apart."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from selftest.support import FakeGuest, guest_root, perf_script

import plugin
import profiling
from stacks import frames as stack_frames
import stacks

TOOLS = os.environ.get("STACKBENCH_PROFILE_TOOLS")

FAKE_PERF = """#!{python}
import json, sys
from pathlib import Path
args = sys.argv[1:]
root = Path({root!r})
if args[0] == "record":
    Path(args[args.index("-o") + 1]).write_text("perf data")
    settings = {{k: (root / "proc/sys/kernel" / k).read_text().strip() for k in ("perf_event_paranoid", "kptr_restrict")}}
    Path({log!r}).write_text(json.dumps(dict(args=args, settings=settings)))
elif args[0] == "script":
    sys.stdout.write(Path({script!r}).read_text())
else:
    sys.exit(2)
"""


class AnalysisTest(unittest.TestCase):
    def test_parse_and_samples_by_pid(self):
        stacks_found = profiling.parse_folded("srv;main;tensorflow::Run 7\n\nsrv;main;mux_epoll_wait 3\n")
        self.assertEqual(stacks_found, [(["srv", "main", "tensorflow::Run"], 7), (["srv", "main", "mux_epoll_wait"], 3)])
        with self.assertRaises(Exception):
            profiling.parse_folded("no count here\n")
        text = perf_script([("tensorflow_mode", 42, ["a", "b"], 3), ("iokerneld", 7, ["c"], 2)])
        self.assertEqual(profiling.samples_by_pid(text.splitlines(True)), {42: 3, 7: 2})

    def test_user_space_part_ends_at_the_first_kernel_entry(self):
        frames = ["srv", "main", "tcp_rx_conn", "entry_SYSCALL_64_after_hwframe", "tcp_v4_rcv"]
        self.assertEqual(profiling.user_part(frames), ["main", "tcp_rx_conn"])
        self.assertEqual(profiling.user_part(["srv", "asm_common_interrupt", "tcp_rx_conn"]), [])
        self.assertEqual(profiling.user_part(["srv", "main"]), ["main"])

    def test_native_frames_count_in_user_space_kernel_frames_everywhere(self):
        caladan = list(stack_frames.native("caladan"))
        linux = list(stack_frames.native("linux"))
        folded = profiling.parse_folded(
            "srv;main;tcp_readv2 30\n"                                         # Caladan's runtime
            "srv;main;entry_SYSCALL_64;tcp_v4_rcv;tcp_rx_conn 50\n"            # under a kernel entry
            "srv;asm_sysvec_apic_timer_interrupt;tcp_shutdown 40\n"            # a kernel name, not Caladan's
            "iokerneld;main;dataplane_loop 25\n"
            "srv;main;entry_SYSCALL_64;__x64_sys_epoll_wait;do_epoll_wait 60\n")
        found = profiling.count(folded, caladan + linux)
        self.assertEqual(found, {"caladan runtime": 30, "caladan iokernel": 25, "linux kernel sockets": 110})
        analysis = profiling.analyze(folded, caladan)
        self.assertEqual((analysis["samples"], analysis["stacks"]), (205, 5))
        self.assertEqual(analysis["threads"], {"srv": 180, "iokerneld": 25})
        self.assertEqual(analysis["patterns"]["caladan runtime"], caladan[0].pattern)

    def test_ntcp_frames_are_the_shim_s_and_ntcp_s(self):
        ntcp = list(stack_frames.native("ntcp"))
        folded = profiling.parse_folded(
            "searchd;main;ntcp_mux_epoll_wait 20\n"                            # the shim's C ABI
            "searchd;main;ntcp_mux::owner::Owner::poll 5\n"                    # its crate
            "searchd;main;<ntcp_native::Network>::drive 30\n"                  # ntcp's own crates
            "searchd;main;ntcp::tcp::Endpoint::on_segment 7\n"
            "searchd;main;ntcp_io_dpdk::Port::rx_burst 4\n"
            "searchd;main;mlx5_rx_burst_vec 50\n"                              # DPDK's PMD alone
            "searchd;main;entry_SYSCALL_64;ntcp_mux_sync 9\n")                # under a kernel entry
        self.assertEqual(profiling.count(folded, ntcp), {"ntcp": 66})

    def test_every_stack_has_its_frames(self):
        for stack in stacks.STACKS:
            self.assertTrue(stack_frames.native(stack), stack)
        self.assertEqual([f.kernel for f in stack_frames.native("linux")], [True])
        # the stacks with a daemon show its dataplane too
        self.assertEqual({s for s in stacks.STACKS if len(stack_frames.native(s)) == 2}, {"tas", "vpp", "caladan"})
        with self.assertRaises(Exception):
            stack_frames.native("lwip")

    def test_profile_bounds(self):
        self.assertEqual(plugin.profile_seconds(20), 20 + 120 + 1200 + 600)


@unittest.skipUnless(TOOLS, "needs STACKBENCH_PROFILE_TOOLS (tests.profileTools, set by tests.selftest)")
class PipelineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = guest_root(self.tmp / "root")
        kernel = self.root / "proc/sys/kernel"
        kernel.mkdir(parents=True)
        (kernel / "perf_event_paranoid").write_text("2\n")
        (kernel / "kptr_restrict").write_text("1\n")
        (self.tmp / "logs").mkdir()
        self.system = FakeGuest(self.root, self.tmp / "logs")
        self.addCleanup(self.system.cleanup, 30)

    def fake_perf(self, script):
        (self.tmp / "canned.script").write_text(script)
        perf = self.tmp / "perf"
        perf.write_text(FAKE_PERF.format(python=sys.executable, root=str(self.root), log=str(self.tmp / "record.json"),
                                         script=str(self.tmp / "canned.script")))
        perf.chmod(0o755)
        return str(perf)

    def test_record_folds_and_draws_and_restores_the_kernel_settings(self):
        server, _ = self.system.start(["sleep", "60"], "server")
        daemon, _ = self.system.start(["sleep", "60"], "daemon")
        script = perf_script([("sleep", server.pid, ["mux_epoll_wait", "main"], 2100),
                              ("sleep", daemon.pid, ["dataplane_loop", "main"], 50)])
        profiler = profiling.Profiler(self.system, TOOLS, [16], self.tmp / "work", perf=self.fake_perf(script))
        record = profiler.record({server.pid: "server", daemon.pid: "daemon"}, "v", self.tmp / "flamegraphs",
                                 "title", 20, mmap="64M")
        recorded = json.loads((self.tmp / "record.json").read_text())
        self.assertEqual(recorded["args"][:10], ["record", "-e", "cpu-clock", "-F", "499", "--call-graph", "dwarf",
                                                 "-m", "64M", "-p"])
        self.assertEqual(recorded["args"][10], f"{server.pid},{daemon.pid}")
        self.assertEqual(recorded["args"][-3:], ["--", "sleep", "20"])
        self.assertEqual(recorded["settings"], dict(perf_event_paranoid="-1", kptr_restrict="0"))
        self.assertEqual((self.root / "proc/sys/kernel/perf_event_paranoid").read_text(), "2\n")
        self.assertEqual((self.root / "proc/sys/kernel/kptr_restrict").read_text(), "1\n")
        self.assertEqual(record["samples_by_pid"], {str(server.pid): 2100, str(daemon.pid): 50})
        # (sleep's executable: `sleep`, or a multi-call coreutils)
        command = profiling.executable(Path("/proc"), server.pid)
        self.assertIn(command, ("sleep", "coreutils"))
        self.assertEqual(record["commands"], [command, command])
        self.assertEqual(record["targets"][str(daemon.pid)], dict(role="daemon", command=command))
        self.assertIn(b"<svg", Path(record["svg"]).read_bytes()[:2000])
        folded = profiling.parse_folded(Path(record["folded"]).read_text())
        self.assertEqual(sum(n for _, n in folded), 2150)
        self.assertEqual(profiling.count(folded, [stack_frames.Frame("mux", r"\bmux_[a-z_]+")]), {"mux": 2100})
        self.assertEqual(Path(record["folded"]).parent, self.tmp / "flamegraphs")

    def test_a_failed_perf_record_fails_and_cleanup_restores_the_settings(self):
        server, _ = self.system.start(["sleep", "60"], "server")
        perf = self.tmp / "perf"
        perf.write_text("#!/bin/sh\necho 'perf_event_open failed' >&2\nexit 1\n")
        perf.chmod(0o755)
        profiler = profiling.Profiler(self.system, TOOLS, [16], self.tmp / "work", perf=str(perf))
        with self.assertRaisesRegex(Exception, "perf record failed"):
            profiler.record({server.pid: "server"}, "v", self.tmp / "flamegraphs", "title", 1)
        self.assertEqual((self.root / "proc/sys/kernel/kptr_restrict").read_text(), "0\n")
        self.assertEqual(self.system.cleanup(30), [])
        self.assertEqual((self.root / "proc/sys/kernel/kptr_restrict").read_text(), "1\n")
        self.assertEqual((self.root / "proc/sys/kernel/perf_event_paranoid").read_text(), "2\n")


if __name__ == "__main__":
    unittest.main()
