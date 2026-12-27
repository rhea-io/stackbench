"""HAProxy's host plugin: its variants and cases, budgets, workload requirement, guest
configuration, and the build-identity and link checks before any VM boots (moved from
benchmarks/haproxy/tests/runtime_selftest.py BudgetTests and BuildMatrixTests, and
build_matrix.py build())."""
import base64
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from types import SimpleNamespace
import unittest

from selftest.support import ar_archive, elf_image
from harness import load, plan as planning, plugins
from harness.process import Failure
import stacks
from stacks import native as stack_native

HERE = Path(__file__).resolve().parent
STACKS = ["linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "fstack", "demikernel", "ntcp"]
VARIANTS = ["stock"] + STACKS
RESETLESS = ("vpp", "seastar")
RELEASE = bytes(range(256)) * 4
UPSTREAM_HASH = "sha256-" + base64.b64encode(hashlib.sha256(RELEASE).digest()).decode()
OTHER_HASH = "sha256-" + base64.b64encode(b"\xcd" * 32).decode()
REV = "e134140d282c006417945d78e7964cc8fa14586a"
DEFAULT_NIX = '''  version = "3.2.0";
'''
UPSTREAM = dict(dir="upstream", url="https://example.invalid/haproxy/archive/refs/tags/v3.2.0.tar.gz", rev=REV,
                fetch="archive", hash=UPSTREAM_HASH)


def peer():
    import sys
    sys.path.insert(0, str(HERE))
    import haproxy_peer
    return haproxy_peer


class PlanTest(unittest.TestCase):
    def setUp(self):
        self.plugin = plugins.load("haproxy")
        self.host = SimpleNamespace(**type(self.plugin).budget.__globals__)

    def test_stock_and_one_variant_per_supported_stack_and_two_owner_counts_each(self):
        self.assertEqual([v.name for v in self.plugin.variants], VARIANTS)
        self.assertEqual([v.attribute for v in self.plugin.variants],
                         [("benchmarks", "haproxy", s) for s in VARIANTS])
        self.assertEqual([v.stack for v in self.plugin.variants], ["linux"] + STACKS)
        self.assertTrue(all(v.per_owner for v in self.plugin.variants))
        cases = planning.make_cases(self.plugin, self.plugin.variants, [1, 2])
        # every stack meets HALF_CLOSED_RECLAIMED (IX by the ix variant's build, stack_native.REQUIRED_SETTINGS)
        self.assertEqual(len(cases), 24)
        self.assertEqual([c.name for c in cases if c.stack == "ix"], ["ix-1", "ix-2"])
        self.assertEqual(planning.refused(self.plugin, self.plugin.variants, [1, 2]), [])
        self.assertEqual(stack_native.half_close_timers("ix", self.plugin.requirements), {"FIN_WAIT_2": 1})
        refused = sorted(c.name for c in cases if c.kind == "refuse")
        self.assertEqual(refused, sorted(f"{s}-2" for s in STACKS if 2 not in stacks.supported_owners(s)))
        self.assertEqual(refused, ["demikernel-2", "fstack-2"])
        self.assertEqual(self.plugin.ports, (8001, 8002, 8080, 8081))

    def test_iip_and_unknown_stacks_are_refused_by_name(self):
        for name, message in (("iip", "does not support stack 'iip'"),
                              ("lyco", "unknown stack or variant 'lyco'")):
            with self.subTest(name=name):
                with self.assertRaisesRegex(Failure, message):
                    planning.select(self.plugin, False, [name])
        self.assertEqual([v.name for v in planning.select(self.plugin, False, ["stock,linux"])], ["stock", "linux"])

    def test_a_stock_case_per_thread_count_as_the_linux_case_of_that_count(self):
        """Upstream HAProxy with 'nbthread' the case's count, on the Linux stack's CPUs and
        budget, with the Linux case's traffic cases, checks and measurement but the owners'
        evidence."""
        cases = {c.name: c for c in planning.make_cases(self.plugin, self.plugin.variants, [1, 2, 4],
                                                         everything=True)}
        for owners in (1, 2, 4):
            with self.subTest(owners=owners):
                stock, linux = cases[f"stock-{owners}"], cases[f"linux-{owners}"]
                self.assertEqual((stock.stack, stock.kind, stock.owners, stock.native_owners),
                                 ("linux", "serve", owners, owners))
                self.assertEqual(stacks.roles(stock.stack, stock.native_owners),
                                 stacks.roles(linux.stack, linux.native_owners))
                self.assertEqual(self.plugin.budget(stock), self.plugin.budget(linux))
                self.assertEqual(self.plugin.case_roots(stock), self.plugin.case_roots(linux))
                self.assertTrue(self.plugin.measures(stock))
                config, reference = self.plugin.guest_config(stock, {}), self.plugin.guest_config(linux, {})
                self.assertEqual((config["stock"], reference["stock"]), (True, False))
                self.assertEqual(config["cases"], [c for c in reference["cases"] if c["name"] != "owners-served"])
                self.assertEqual(len(config["cases"]), 24)
                self.assertEqual({k: v for k, v in config.items() if k not in ("stock", "cases")},
                                 {k: v for k, v in reference.items() if k not in ("stock", "cases")})
        self.assertEqual(self.host.OWNER_CASES, ("owners-served",))
        measured = replace(cases["stock-4"], measure=True)
        self.assertEqual(self.plugin.guest_config(measured, {})["load"]["frontend"], self.host.LOAD_FRONTEND)

    def test_case_roots_requirement_and_timeouts(self):
        cases = {c.name: c for c in planning.make_cases(self.plugin, self.plugin.variants, [1, 2])}
        self.assertEqual(self.plugin.case_roots(cases["caladan-1"]), ("guest", "workerTls"))
        self.assertEqual(self.plugin.case_roots(cases["linux-2"]), ("guest",))
        # the plugin declares what its workload needs; launch/stacks decides what that is on each stack
        self.assertEqual(self.plugin.requirements, (stacks.HALF_CLOSED_RECLAIMED,))
        for case in cases.values():
            timeouts = planning.timeouts(case, self.plugin.budget(case), 300)
            self.assertLessEqual(timeouts.case, planning.MAX_CASE_SECONDS)
        # today's guest budgets: about 698 s per Linux case and 781 s per Caladan case,
        # here without the old harness's own setup and cleanup (the framework's now)
        self.assertEqual(self.plugin.budget(cases["linux-1"]).seconds("serve"), 611)
        self.assertEqual(self.plugin.budget(cases["caladan-2"]).seconds("serve"), 724)
        self.assertEqual(self.plugin.budget(cases["tas-1"]).seconds("serve"), 631)
        self.assertEqual(self.plugin.budget(cases["fstack-2"]).seconds("refuse"), 85)

    def test_budgets_are_the_sums_of_their_checks(self):
        h = self.host
        for stack in STACKS:
            checks = h.checks(stack)
            budget = h.budget(stack)
            captures = sum(h.capture_allowance(stack).values()) * h.CAPTURE_SECONDS
            self.assertEqual(budget.seconds("serve"), sum(checks.values()) - checks["ready"] + budget.ready
                             + h.SYNC_SECONDS + captures + h.STEP_SECONDS)
            self.assertEqual(checks["ready"], h.SYNC_SECONDS + h.READY_SECONDS + h.KILL_SECONDS + h.STEP_SECONDS)
            self.assertEqual(checks["restart"], checks["ready"])
            self.assertEqual(checks["stop"], h.STOP_SECONDS + h.KILL_SECONDS + h.EVALSYNC_END_SECONDS
                             + h.STEP_SECONDS)
            self.assertEqual(checks["restart-exchange"], h.case_bound(h.RESTART_CASE[2]))
            self.assertEqual("worker-tls" in checks and "kthread-signals" in checks, stack == "caladan")
        self.assertEqual(h.checks("caladan")["worker-tls"], h.STEP_SECONDS + h.TLS_DAEMON_SECONDS
                         + h.tls_probe_wait() + 2 * h.KILL_SECONDS)
        # the probe's iokerneld is ready within launch/stacks' bound, not one of the plugin's
        self.assertEqual(h.TLS_DAEMON_SECONDS, stack_native.DAEMON_READY_SECONDS)
        self.assertEqual(h.capture_allowance("tas"), dict(haproxy=1, daemon=2))
        self.assertEqual(h.capture_allowance("vpp"), dict(haproxy=1))

    def test_ntcp_judges_each_launchs_status_around_the_restart(self):
        h = self.host
        for stack in STACKS:
            checks = list(h.checks(stack))
            if stack != "ntcp":
                self.assertNotIn("first-launch-status", checks)
                self.assertNotIn("restart-snapshot", checks)
                continue
            # after the first launch is released and before the restart; before the restart's stop
            self.assertEqual(checks[checks.index("release") + 1:][:2], ["first-launch-status", "restart"])
            self.assertEqual(checks[checks.index("restart-exchange") + 1:][:2], ["restart-snapshot", "restart-stop"])
            self.assertEqual(h.checks(stack)["restart-snapshot"], h.STEP_SECONDS + stack_native.NTCP_SNAPSHOT_SECONDS)
            self.assertEqual(h.checks(stack)["first-launch-status"], h.STEP_SECONDS)
        cases = {c.name: c for c in planning.make_cases(self.plugin, self.plugin.variants, [1, 2, 4], everything=True)}
        self.assertEqual(sorted(name for name in cases if name.startswith("ntcp")), ["ntcp-1", "ntcp-2", "ntcp-4"])
        self.assertTrue(all(cases[name].kind == "serve" for name in ("ntcp-1", "ntcp-2", "ntcp-4")))
        self.assertEqual(self.plugin.budget(cases["ntcp-4"]).seconds("serve"),
                         self.plugin.budget(cases["linux-4"]).seconds("serve") + 2 * h.STEP_SECONDS
                         + stack_native.NTCP_SNAPSHOT_SECONDS)

    def test_measured_cases_sweep_two_h2o_documents_through_the_load_frontend(self):
        h = self.host
        p = peer()
        cases = {c.name: c for c in planning.make_cases(self.plugin, self.plugin.variants, [4], everything=True)}
        linux = cases["linux-4"]
        self.assertTrue(self.plugin.measures(linux))
        self.assertEqual(self.plugin.load_workloads, ("small", "16k"))
        self.assertEqual(h.LOAD_WORKLOADS, ("small", "16k"))
        # not measured: no load root, no load frontend, no measure budget
        self.assertEqual(self.plugin.case_roots(linux), ("guest",))
        self.assertEqual(self.plugin.budget(linux).measure, 0)
        config = self.plugin.guest_config(linux, {})
        self.assertNotIn("measure", config)
        self.assertNotIn("load", config)
        self.assertNotIn(h.LOAD_FRONTEND, self.plugin.ports)
        self.assertNotIn(h.LOAD_FRONTEND, list(h.FRONTENDS.values()) + list(h.UPSTREAMS.values()))
        self.assertNotIn(h.UPSTREAM_PORT, list(h.FRONTENDS.values()) + list(h.UPSTREAMS.values())
                         + [h.LOAD_FRONTEND])
        # h2o on the peer CPUs after Xylem's load threads (launch/stacks roles: peer 9-15, load 9-12)
        self.assertEqual(stacks.roles("linux", 4)["peer"][h.LOAD_THREADS:][:h.UPSTREAM_THREADS], [13, 14, 15])
        self.assertEqual((h.UPSTREAM_THREADS, h.CALIBRATION_CONCURRENCY, h.UPSTREAM_BOUND), (3, 128, 0.7))
        self.assertEqual(h.calibration_seconds(), 2 * (load.WARMUP_SECONDS + load.WINDOW_SECONDS
                                                       + 2 * load.GRACE_SECONDS))
        for name in ("linux-4", "ntcp-4"):
            case = replace(cases[name], measure=True, measure_repeats=3,
                           measure_repeats_at=((8, 8),), open_loop_rps=(("small", 1000.0),))
            self.assertEqual(self.plugin.case_roots(case), ("guest", "load"))
            seconds = (h.UPSTREAM_VERSION_SECONDS + h.UPSTREAM_READY_SECONDS + h.LOAD_CHECK_SECONDS
                       + h.CLIENT_GRACE + h.KILL_SECONDS + h.calibration_seconds()
                       + load.seconds(2, repeats=3, fixed=1, at={8: 8}) + h.UPSTREAM_STOP_SECONDS + h.KILL_SECONDS)
            self.assertEqual(self.plugin.budget(case).measure, seconds)
            self.assertEqual(self.plugin.budget(case).seconds("serve", measure=True),
                             self.plugin.budget(cases[name]).seconds("serve") + seconds)
            config = self.plugin.guest_config(case, {})
            self.assertEqual(config["measure"], load.settings(3, {"small": 1000.0}, {8: 8}))
            self.assertEqual(config["load"], dict(
                frontend=h.LOAD_FRONTEND, workloads=["small", "16k"], check=h.LOAD_CHECK_SECONDS, threads=4,
                upstream=dict(port=h.UPSTREAM_PORT, threads=3, version=h.UPSTREAM_VERSION_SECONDS,
                              ready=h.UPSTREAM_READY_SECONDS, stop=h.UPSTREAM_STOP_SECONDS),
                calibration=dict(concurrency=128, bound=0.7)))
        refusal = [c for c in planning.make_cases(self.plugin, self.plugin.variants, [2]) if c.kind == "refuse"]
        self.assertTrue(refusal and not any(self.plugin.measures(c) for c in refusal))
        # the load frontend: HTTP/1.1 to h2o's listener on the peer address, no session log
        text = p.haproxy_config(4, "198.18.0.1", "198.18.0.2", log="/run/x.sock",
                                load=(h.LOAD_FRONTEND, h.UPSTREAM_PORT))
        load_section = text[text.index("frontend load\n"):]
        self.assertEqual(load_section, "frontend load\n    mode http\n    bind 198.18.0.1:8090\n    no log\n"
                                       "    default_backend load\nbackend load\n    mode http\n"
                                       "    server h2o 198.18.0.2:9090\n")
        self.assertEqual(text[:text.index("frontend load\n")], p.haproxy_config(4, "198.18.0.1", "198.18.0.2",
                                                                                 log="/run/x.sock"))

    def test_traffic_budget_holds_every_case_deadline(self):
        h = self.host
        self.assertEqual(h.TRAFFIC_SECONDS, sum(s + h.CLIENT_GRACE + h.CASE_OVERHEAD for _, _, s in h.CASES)
                         + 2 * h.CASE_TAIL)
        self.assertEqual(h.CASE_TAIL, 2 * h.QUERY_SECONDS + h.KILL_SECONDS)
        self.assertTrue(all(seconds >= h.MIN_CASE_SECONDS for _, _, seconds in h.CASES))

    def test_the_guest_gets_todays_cases_and_the_stacks_half_close_timers(self):
        p = peer()
        cases = {c.name: c for c in planning.make_cases(self.plugin, self.plugin.variants, [1, 2])}
        config = self.plugin.guest_config(cases["vpp-2"], {})
        names = [c["name"] for c in config["cases"]]
        self.assertEqual(len(names), 25)
        self.assertEqual(sorted(names + [config["restart_case"]["name"]]), sorted(p.CASE_FUNCTIONS))
        for case in cases.values():
            self.assertEqual(self.plugin.guest_config(case, {})["half_close_timers"],
                             stack_native.half_close_timers(case.stack, self.plugin.requirements))
        self.assertEqual(dict(frontend=config["frontends"], upstream=config["upstreams"]), p.PORTS)
        self.assertEqual(self.host.CONTROL_SECONDS, p.CONTROL_SECONDS)
        self.assertEqual(config["checks"], self.host.checks("vpp"))
        self.assertTrue(set(p.SLOW_CASES + p.READER_CASES) <= set(names))
        # the HTTP/1.1 reverse proxy and the owners' evidence first, short cases before the long
        # ones that stall when half-close or backpressure is broken (runtime_selftest.py
        # PolicyTests.test_every_planned_case_has_a_client at fd8ed93c)
        self.assertEqual(names[:2], ["owners-served", "http-keepalive-reuse"])
        self.assertEqual(len(set(names)), len(names))
        self.assertTrue(all(c["seconds"] <= 8 for c in config["cases"][:9]))
        self.assertFalse(config["native_tls"] or config["watched"])
        caladan = self.plugin.guest_config(cases["caladan-1"], {})
        self.assertTrue(caladan["native_tls"])
        self.assertEqual(caladan["worker_tls"], dict(kthreads=2, borrowers=2, migrations=16, wakers=4, deadline=20))
        refusal = self.plugin.guest_config(cases["fstack-2"], {})
        self.assertEqual(list(refusal["checks"]), ["upstream-start", "unsupported-owners", "upstream-stop"])
        self.assertEqual(refusal["owner_tag"], "[socket-mux:owners]")

    def test_the_slow_cases_outlast_the_stacks_half_close_timers_before_any_haproxy_timeout(self):
        p = peer()
        deadlines = {name: seconds for name, _, seconds in self.host.CASES}
        bound = stacks.HALF_CLOSED_SECONDS
        timers = [t for stack in stacks.STACKS for t in stack_native.half_close_timers(stack, self.plugin.requirements)
                  .values()]
        self.assertTrue(timers and max(timers) <= bound)
        self.assertGreaterEqual(p.SLOW_SECONDS, 4 * bound)
        self.assertLess(p.SLOW_PAUSE, p.CONNECT_TIMEOUT)
        for name in p.SLOW_CASES:
            self.assertGreater(deadlines[name], p.SLOW_SECONDS + 2)
        # the slow readers leave the transmit buffer queued beyond the bound, today 3 s at 349525 B/s
        self.assertGreaterEqual(p.reader_drain(bound), 3 * bound)
        self.assertEqual((p.reader_drain(bound), p.reader_rate(bound)), (3, 349525))
        self.assertEqual(p.reader_rate(bound), p.READER_QUEUED // p.reader_drain(bound))
        for name in p.READER_CASES:
            self.assertGreater(deadlines[name], p.READER_BYTES / p.reader_rate(bound) + 2)
        config = p.haproxy_config(2, "198.18.0.1", "198.18.0.2", log="/run/x.sock")
        self.assertIn("nbthread 2", config)
        self.assertIn("timeout client 30s", config)
        for name, port in p.PORTS["upstream"].items():
            self.assertIn(f"server upstream 198.18.0.2:{port}\n", config)
        for name, port in p.PORTS["frontend"].items():
            self.assertIn(f"bind 198.18.0.1:{port}\n", config)
        self.assertIn("log /run/x.sock format raw local0 info", config)

    @unittest.skipUnless((HERE.parents[2] / "frameworks/socket-mux/src").is_dir(),
                         "needs the checkout's frameworks/ and stacks/ (the plugin's selftest derivation has them)")
    def test_the_backpressure_cases_need_more_than_any_stack_holds(self):
        """haproxy_peer's derivation of BLOCK_LIMIT, from the sources it names: a stack that
        grows its buffers beyond the limit fails here, not in a run."""
        p = peer()

        def constant(path, pattern):
            found = re.findall(pattern, (HERE.parents[2] / path).read_text())
            self.assertEqual(len(found), 1, f"{path}: {pattern}")
            return int(found[0], 0)

        tcp = "stacks/seastar/include/seastar/net/tcp.hh"
        gvisor = "stacks/gvisor/upstream/pkg/tcpip/transport/tcp/protocol.go"
        held = dict(
            # the receive queue, the data source's packet, the send queue and its last write
            seastar=2 * constant(tcp, r"size_t max_receive_buf_size = (\d+);")
            + constant(tcp, r"size_t max_queue_space = (\d+);")
            + constant("frameworks/socket-mux/src/seastar.cc", r"native_send_queue_space = (\d+);"),
            # the send buffer and the window, half the receive buffer
            gvisor=(constant(gvisor, r"\bMaxBufferSize = (\d+) << 20") << 20)
            + (constant(gvisor, r"\bMaxReceiveBufferSize = (\d+) << 20") << 19),
            caladan=constant("stacks/caladan/runtime/net/tcp.h", r"#define TCP_DEFAULT_WIN\s+(0x[0-9a-fA-F]+)"))
        # HAProxy's three buffers, the sending peer's, and the upstream's of the HTTP upload
        around = 3 * 16384 + 2 * 16384 + 6 * p.MiB
        self.assertLess(max(held.values()) + around, 103 * p.MiB)
        self.assertGreater(p.BLOCK_LIMIT, 103 * p.MiB)
        # the length settled after the block leaves every chunk sent before it whole
        self.assertEqual(p.BLOCK_LIMIT % p.CHUNK, 0)
        self.assertGreater(p.RESUMED_BYTES, p.CHUNK)

    def test_haproxy_config_names_the_upstream_and_logs_each_session(self):
        """runtime_selftest.py StagingTests.test_haproxy_config_names_the_upstream at fd8ed93c."""
        p = peer()
        text = p.haproxy_config(2, "198.18.0.1", "198.18.0.2")
        self.assertIn("nbthread 2\n", text)
        for name, port in p.PORTS["frontend"].items():
            self.assertIn(f"frontend {name}\n", text)
            self.assertIn(f"bind 198.18.0.1:{port}\n", text)
        for name, port in p.PORTS["upstream"].items():
            self.assertIn(f"backend {name}\n", text)
            self.assertIn(f"server upstream 198.18.0.2:{port}\n", text)
        self.assertIn("set-header x-owner %[thread]", text)
        self.assertNotIn("log", text)
        logged = p.haproxy_config(1, "198.18.0.1", "198.18.0.2", log="/run/x.sock")
        self.assertIn("defaults\n    log /run/x.sock format raw local0 info\n", logged)
        self.assertEqual(logged.count("    option tcplog\n"), 2)
        self.assertEqual(logged.count("    option httplog\n"), 2)
        self.assertEqual(logged.count("    log-format \""), 4)
        # bytes from and to the client, termination state, timers and events
        for field in ("U=%U", "B=%B", "Tt=%Tt", "Tc=%Tc", "tevts=%[term_events]"):
            self.assertIn(field, p.TCP_LOG_FORMAT)
            self.assertIn(field, p.HTTP_LOG_FORMAT)
        self.assertIn("ts=%ts", p.TCP_LOG_FORMAT)
        for field in ("ts=%tsc", "TR=%TR", "Ta=%Ta", "ST=%ST", "%{+Q}r"):
            self.assertIn(field, p.HTTP_LOG_FORMAT)
        # the targets the socket-mux validator rejects are never used
        for line in logged.splitlines():
            if line.startswith("    log "):
                self.assertNotRegex(line, r"stdout|stderr|fd@|ring@|backend@|tcp@")

    def test_the_half_close_cases_end_before_any_haproxy_timeout_in_their_order(self):
        """runtime_selftest.py StagingTests.test_slow_responses_outlast_the_vpp_timers_before_any_haproxy_timeout
        and test_slow_readers_leave_the_transmit_buffer_queued_beyond_closewait_time at fd8ed93c,
        against the half-closed bound of launch/stacks."""
        p = peer()
        bound = stacks.HALF_CLOSED_SECONDS
        rate = p.reader_rate(bound)
        reader_seconds = p.READER_BYTES / rate
        self.assertIs(type(bound), int)
        self.assertGreaterEqual(bound, 1)
        self.assertEqual(p.SLOW_SECONDS, (p.SLOW_CHUNKS - 1) * p.SLOW_PAUSE)
        # HAProxy's timeouts: only these, so 'timeout client-fin', 'server-fin', 'tunnel' and
        # 'http-request' fall back to them
        text = p.haproxy_config(2, "198.18.0.1", "198.18.0.2", log="/run/x.sock")
        timeouts = {name: int(value) for name, value in re.findall(r"^    timeout (\S+) (\d+)s$", text, re.M)}
        self.assertEqual(set(timeouts), {"connect", "client", "server"})
        self.assertEqual(len(re.findall(r"timeout", text)), 3)
        inactivity = min(timeouts["client"], timeouts["server"])
        deadlines = {name: seconds for name, _, seconds in self.host.CASES}
        for name in p.SLOW_CASES:
            # twice the slow response, and a stuck exchange ends by the client's deadline first
            self.assertGreaterEqual(deadlines[name], 2 * p.SLOW_SECONDS)
            self.assertLess(deadlines[name] + self.host.CLIENT_GRACE, inactivity)
        self.assertLess(p.SLOW_PAUSE * 10, inactivity)
        # VPP's default VCL transmit FIFO (vcl_cfg.c), which launch/stacks' vcl.conf keeps
        self.assertEqual(p.READER_QUEUED, 1 << 20)
        self.assertAlmostEqual(p.READER_QUEUED / rate, p.reader_drain(bound), places=3)
        self.assertLessEqual(p.reader_drain(bound), 4 * bound)
        # beyond the FIFO: more than the client's buffer (twice SO_RCVBUF in Linux) and one
        # HAProxy buffer (16 KiB), so that the FIFO is full when HAProxy closes, within half the bound
        self.assertGreater(p.READER_EXTRA, 2 * p.READER_RCVBUF + 16384 + 4 * p.READER_READ)
        self.assertLess(p.READER_EXTRA / rate, bound / 2)
        self.assertEqual(p.READER_BYTES, p.READER_QUEUED + p.READER_EXTRA)
        # the reader never pauses near the bound: its ACKs keep coming
        self.assertLess(p.READER_READ / rate, bound / 50)
        for name in p.READER_CASES:
            self.assertGreaterEqual(deadlines[name], 2 * reader_seconds)
            self.assertLess(deadlines[name] + self.host.CLIENT_GRACE, inactivity)
        # the slow responses right after the other half-closes, then the slow readers (TCP
        # mode, then HTTP/1.1), before the backpressure cases
        order = [name for name, _, _ in self.host.CASES]
        self.assertEqual(order[order.index("http-client-half-close") + 1:][:4], list(p.SLOW_CASES + p.READER_CASES))
        self.assertEqual([mode for name, mode, _ in self.host.CASES if name in p.SLOW_CASES + p.READER_CASES],
                         ["tcp", "http", "tcp", "http"])
        self.assertTrue(all("backpressure" in name for name in order[-4:]))
        plan = p.half_close_plan(bound, {"CLOSE_WAIT": 1})
        self.assertEqual(plan["readers"], dict(cases=list(p.READER_CASES), bytes=p.READER_BYTES, rate=349525,
                                               receive_buffer=p.READER_RCVBUF, queued=p.READER_QUEUED,
                                               drain_seconds=3, seconds=round(reader_seconds, 3)))
        self.assertEqual((plan["half_closed_seconds"], plan["timers"]), (bound, {"CLOSE_WAIT": 1}))

class BuildTest(unittest.TestCase):
    """build_identity() on fake variants: everything build_matrix.py checked after the build."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.plugin = plugins.load("haproxy")
        self.host = SimpleNamespace(**type(self.plugin).budget.__globals__)
        self.cases = {c.name: c for c in planning.make_cases(self.plugin, self.plugin.variants, [1, 2])}
        self.default_nix = self.tmp / "default.nix"
        self.default_nix.write_text(DEFAULT_NIX)
        self.upstream_json = self.tmp / "upstream.json"
        self.upstream_json.write_text(json.dumps(dict(sources=[UPSTREAM])))
        self.root = self.tmp / "guest-root"
        share = self.root / "share/stackbench-plugin"
        share.mkdir(parents=True)
        (share / "release.json").write_text(json.dumps(dict(version="3.2.0", haproxy_version="3.2.0-e134140d282c",
                                                            date="2025/05/28", commit="e134140d282c",
                                                            upstream_hash=UPSTREAM_HASH)))
        (share / "builds.json").write_text(json.dumps({s: dict(known_deviations=["fin-for-reset"] if s in (
            RESETLESS) else []) for s in STACKS}))
        self.dpdk = self.tmp / "dpdk"
        (self.dpdk / "lib/pkgconfig").mkdir(parents=True)
        (self.dpdk / "lib/pkgconfig/libdpdk.pc").write_text("")
        (self.dpdk / "lib/librte_eal.so.24").write_bytes(b"")

    def variant(self, backend, info=None, symbols=None, drop=(), extra=b"", needed=None, library_symbols=None,
                archive=None):
        """A fake variant of <backend> and its backendLibs, consistent unless told otherwise."""
        name = f"{backend}-{len(list(self.tmp.iterdir()))}"
        out, libs = self.tmp / name, self.tmp / (name + "-libs")
        (out / "bin").mkdir(parents=True)
        (out / "share/haproxy").mkdir(parents=True)
        (libs / "lib").mkdir(parents=True)
        spec = self.host.LINKS[backend]
        defined = set(self.host.SOCKET_MUX_SYMBOLS) | set(spec.get("defined", ())) | set(spec.get("archived", ()))
        defined |= set(symbols or ())
        defined -= set(drop)
        imported = set(spec.get("undefined", ())) | {"memcpy"}
        libraries = ["librte_eal.so.24"]
        if "library" in spec:
            libraries.append(spec["library"])
            (libs / "lib" / spec["library"]).write_bytes(elf_image(
                exported=library_symbols if library_symbols is not None else spec["undefined"]))
        if "archived" in spec:
            (libs / "lib/libstack.a").write_bytes(ar_archive(archive if archive is not None else spec["archived"]))
        strings = (b"\0socket-mux\0[socket-mux:%s]\0[socket-mux:daemon]\0USE_EPOLL= USE_POLL= USE_LINUX_SPLICE=\0"
                   + f"-DUSE_SOCKET_MUX -DUSE_{backend.upper()} -DSOCKET_MUX_USE_NOTIFICATION\0".encode()
                   + b"3.2.0-e134140d282c\0" + b"2025/05/28\0")
        if 2 not in stacks.supported_owners(backend):
            strings += self.host.OWNER_RULE.encode() + b"\0"
        runpath = f"{libs}/lib:{self.dpdk}/lib"
        executable = out / "bin/haproxy"
        executable.write_bytes(elf_image(defined=sorted(defined), imported=sorted(imported),
                                         needed=needed if needed is not None else libraries, runpath=runpath,
                                         extra=strings + extra))
        executable.chmod(0o755)
        backend_libs = None if backend == "linux" else str(libs)
        build = dict(schema_version=2, backend=backend, version="3.2.0", upstream_hash=UPSTREAM_HASH,
                     backendLibs=backend_libs, custom_dpdk=str(self.dpdk),
                     known_deviations=["fin-for-reset"] if backend in RESETLESS else [])
        build.update(info or {})
        (out / "share/haproxy/build.json").write_text(json.dumps(build))
        passthru = {} if backend == "linux" else dict(backendLibs=str(libs), custom_dpdk=str(self.dpdk))
        return dict(variant=str(out), passthru=passthru, roots={"guest": str(self.root)})

    def stock(self, symbols=(), imported=(), needed=(), extra=b"", drop=b"", info=None):
        """A fake stock build: upstream HAProxy of the pinned release, libc only, unless told otherwise
        (<needed> libraries beside libc in its RUNPATH)."""
        name = f"stock-{len(list(self.tmp.iterdir()))}"
        out, libs = self.tmp / name, self.tmp / (name + "-libs")
        (out / "bin").mkdir(parents=True)
        libs.mkdir()
        for library in ("libc.so.6", *needed):
            (libs / library).write_bytes(b"")
        strings = b"3.2.0-e134140d282c\0" + b"2025/05/28\0" + b"USE_LIBCRYPT= USE_CRYPT_H= USE_SLZ=\0" + extra
        if drop:
            strings = strings.replace(drop, b"")
        executable = out / "bin/haproxy"
        executable.write_bytes(elf_image(defined=sorted({"main", "listener_accept", "run_poll_loop", *symbols}),
                                         imported=sorted({"memcpy", "epoll_wait", *imported}),
                                         needed=["libc.so.6", *needed], runpath=str(libs), extra=strings))
        executable.chmod(0o755)
        if info is not None:
            (out / "share/haproxy").mkdir(parents=True)
            (out / "share/haproxy/build.json").write_text(json.dumps(info))
        return dict(variant=str(out), passthru={}, roots={"guest": str(self.root)})

    def check(self, name, built):
        return self.host.build_identity(self.cases[name], built, self.default_nix, self.upstream_json)

    def test_the_stock_build_passes_without_anything_of_socket_mux(self):
        for name in ("stock-1", "stock-2"):
            with self.subTest(case=name):
                identity = self.check(name, self.stock())
                self.assertEqual((identity["variant"], identity["backend"], identity["version"]),
                                 ("stock", None, "3.2.0"))
                self.assertEqual(identity["haproxy_version"], "3.2.0-e134140d282c")
                self.assertEqual(identity["upstream_hash"], UPSTREAM_HASH)
                self.assertEqual(identity["libraries"], ["libc.so.6"])
                self.assertEqual(len(identity["executable_sha256"]), 64)

    def test_the_stock_check_refuses_a_socket_mux_build(self):
        # every socket-mux variant, as installed
        for backend in STACKS:
            with self.subTest(backend=backend):
                with self.assertRaisesRegex(ValueError, r"installs share/haproxy/build.json, as the socket-mux build"):
                    self.check("stock-1", self.variant(backend))
                built = self.variant(backend)
                (Path(built["variant"]) / "share/haproxy/build.json").unlink()
                with self.assertRaisesRegex(ValueError, r"stock binary carries socket-mux symbols \['mux_socket'"):
                    self.check("stock-1", built)
        # and any trace of it in a binary otherwise upstream's
        stack_exec = "stack_exec_backend_init"
        for changes, message in (
                (dict(symbols=("mux_epoll_wait",)), r"carries socket-mux symbols \['mux_epoll_wait'\]"),
                (dict(imported=(stack_exec,)), rf"carries socket-mux symbols \['{stack_exec}'\]"),
                (dict(extra=b"[socket-mux:daemon]\0"), r"carries socket-mux strings \['\[socket-mux:daemon\]'\]"),
                (dict(extra=b"USE_EPOLL= USE_POLL= USE_LINUX_SPLICE=\0"), "carries socket-mux strings"),
                (dict(extra=b"-DUSE_SOCKET_MUX -DUSE_LINUX -DSOCKET_MUX_USE_NOTIFICATION\0"),
                 "compiled with -DUSE_SOCKET_MUX"),
                (dict(symbols=("ff_socket",)), r"carries the fstack backend \(ff_socket\)"),
                (dict(symbols=("linux_init_global",)), r"carries the linux backend \(linux_init_global\)"),
                (dict(needed=("libvppcom.so",)), r"carries the vpp backend \(libvppcom.so\)"),
                (dict(needed=("librte_eal.so.24",)), r"links \['librte_eal.so.24'\]"),
                (dict(needed=("libevalsync.so",)), r"links \['libevalsync.so'\]"),
                (dict(info=dict(schema_version=2, backend="linux")), "installs share/haproxy/build.json"),
                (dict(drop=b"2025/05/28\0"), "does not embed '2025/05/28'")):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError, message):
                    self.check("stock-2", self.stock(**changes))
        # the pinned source and the executable, as for every variant
        self.default_nix.write_text(DEFAULT_NIX.replace('"3.2.0"', '"3.2.1"'))
        with self.assertRaisesRegex(ValueError, "is not the one benchmarks/haproxy/default.nix and upstream.json pin"):
            self.check("stock-1", self.stock())
        self.default_nix.write_text(DEFAULT_NIX)
        built = self.stock()
        os.chmod(Path(built["variant"]) / "bin/haproxy", 0o644)
        with self.assertRaisesRegex(ValueError, "is not an executable"):
            self.check("stock-1", built)

    def test_every_backend_refuses_the_stock_build(self):
        for backend in STACKS:
            with self.subTest(backend=backend):
                with self.assertRaisesRegex(ValueError, r"stock-\d+ is not a socket-mux build: it installs no "
                                                        r"share/haproxy/build.json"):
                    self.check(f"{backend}-1", self.stock())

    def test_check_build_verifies_the_stock_build_once_for_every_thread_count(self):
        globals_ = type(self.plugin).budget.__globals__
        for name, path in (("DEFAULT_NIX", self.default_nix), ("UPSTREAM_JSON", self.upstream_json)):
            self.addCleanup(globals_.__setitem__, name, globals_[name])
            globals_[name] = path
        plugin = type(self.plugin)()
        built = self.stock()
        for name in ("stock-1", "stock-2"):
            plugin.check_build(self.cases[name], built, commands=None)
        self.assertEqual(list(plugin.verified), [built["variant"]])
        self.assertEqual(plugin.guest_config(self.cases["stock-2"], {})["build"]["variant"], "stock")

    def test_every_backend_passes_with_its_identity(self):
        for backend in STACKS:
            with self.subTest(backend=backend):
                identity = self.check(f"{backend}-1", self.variant(backend))
                self.assertEqual((identity["backend"], identity["version"]), (backend, "3.2.0"))
                self.assertEqual(identity["haproxy_version"], "3.2.0-e134140d282c")
                self.assertEqual(identity["upstream_hash"], UPSTREAM_HASH)
                self.assertEqual(identity["elf_build_id"], "01" * 20)
                self.assertEqual(len(identity["executable_sha256"]), 64)

    def test_check_build_verifies_each_variant_once_and_records_it_for_the_guest(self):
        globals_ = type(self.plugin).budget.__globals__
        for name, path in (("DEFAULT_NIX", self.default_nix), ("UPSTREAM_JSON", self.upstream_json)):
            self.addCleanup(globals_.__setitem__, name, globals_[name])
            globals_[name] = path
        plugin = type(self.plugin)()
        built = self.variant("vpp")
        for name in ("vpp-1", "vpp-2"):
            plugin.check_build(self.cases[name], built, commands=None)
        self.assertEqual(list(plugin.verified), [built["variant"]])
        self.assertEqual(plugin.guest_config(self.cases["vpp-2"], {})["build"]["backend"], "vpp")

    def test_identity_and_build_mismatches_are_refused_before_any_vm(self):
        other = str(self.tmp)
        for name, changes, message in (
                ("linux-1", dict(info=dict(version="3.1.0")), "installed build.json"),
                ("linux-1", dict(info=dict(upstream_hash=OTHER_HASH)), "installed build.json"),
                # the release named both ways
                ("linux-1", dict(info=dict(release_sha256=hashlib.sha256(RELEASE).hexdigest())),
                 "installed build.json"),
                ("linux-1", dict(info=dict(schema_version=1)), "has schema 1, expected schema 2"),
                ("tas-1", dict(info=dict(backend="linux")), "installed build.json"),
                ("tas-1", dict(info=dict(backendLibs=other)), "installed build.json"),
                ("vpp-2", dict(info=dict(custom_dpdk=other)), "installed build.json"),
                ("vpp-2", dict(info=dict(known_deviations=[])), "installed build.json"),
                ("linux-1", dict(info=dict(custom_dpdk=other)), "missing matching DPDK root"),
                ("mtcp-1", dict(drop=("mux_socket",)), r"not the socket-mux build, missing \['mux_socket'\]"),
                ("ix-1", dict(extra=b"-DUSE_SOCKET_MUX -DUSE_TAS -DSOCKET_MUX_USE_NOTIFICATION\0"),
                 "compiled for backends"),
                # linux is told apart from epoll_uring
                ("linux-1", dict(symbols=("epoll_uring_init_global",)), "also carries epoll_uring_init_global"),
                ("gvisor-1", dict(needed=["librte_eal.so.24"]), "libgvisor_netstack.so is not NEEDED"),
                ("vpp-1", dict(library_symbols=("vppcom_app_create",)), "libvppcom.so does not define"),
                ("fstack-1", dict(archive=("ff_init",)), "no backendLibs archive defines"),
                ("tas-1", dict(symbols=("ff_socket",)), "also carries the fstack backend"),
                ("seastar-1", dict(drop=("mux_seastar_error",)), "mux_seastar_error not defined"),
                ("caladan-1", dict(symbols=("__wrap___errno_location",)), "__wrap___errno_location"),
                ("ntcp-1", dict(archive=("ntcp_mux_init",)), "no backendLibs archive defines"),
                ("ntcp-2", dict(drop=("mux_ntcp_owners",)), "mux_ntcp_owners not defined"),
                ("ntcp-1", dict(info=dict(known_deviations=["fin-for-reset"])), "installed build.json"),
                ("linux-1", dict(symbols=("ntcp_mux_socket",)), "also carries the ntcp backend")):
            with self.subTest(case=name, changes=changes):
                with self.assertRaisesRegex(ValueError, message):
                    self.check(name, self.variant(self.cases[name].stack, **changes))

    def test_a_schema_1_build_is_refused_naming_both_schemas(self):
        built = self.variant("linux")
        build = Path(built["variant"]) / "share/haproxy/build.json"
        info = json.loads(build.read_text())
        del info["upstream_hash"]
        info.update(schema_version=1, release_sha256=hashlib.sha256(RELEASE).hexdigest())
        build.write_text(json.dumps(info))
        refused = (r"installed build.json has schema 1, expected schema 2 \(upstream_hash: upstream.json's hash; "
                   r"schema 1 named the release by release_sha256\)")
        with self.assertRaisesRegex(ValueError, refused):
            self.check("linux-1", built)

    def test_the_pinned_source_the_embedded_release_and_the_owner_rule(self):
        built = self.variant("fstack")
        executable = Path(built["variant"]) / "bin/haproxy"
        rule = self.host.OWNER_RULE.encode()
        executable.write_bytes(executable.read_bytes().replace(rule, b"x" * len(rule)))
        with self.assertRaisesRegex(ValueError, "lacks the owner rule"):
            self.check("fstack-1", built)
        built = self.variant("linux")
        data = (Path(built["variant"]) / "bin/haproxy").read_bytes()
        (Path(built["variant"]) / "bin/haproxy").write_bytes(data.replace(b"2025/05/28\0", b"2025/05/29\0"))
        with self.assertRaisesRegex(ValueError, "does not embed '2025/05/28'"):
            self.check("linux-1", built)
        pinned = "is not the one benchmarks/haproxy/default.nix and upstream.json pin"
        self.default_nix.write_text(DEFAULT_NIX.replace('"3.2.0"', '"3.2.1"'))
        with self.assertRaisesRegex(ValueError, pinned):
            self.check("linux-1", self.variant("linux"))
        self.default_nix.write_text(DEFAULT_NIX)
        # release facts of the old form, naming the release by its sha256 in hex
        release = self.root / "share/stackbench-plugin/release.json"
        facts = json.loads(release.read_text())
        release.write_text(json.dumps(dict(version="3.2.0", haproxy_version="3.2.0-e134140d282c", date="2025/05/28",
                                           commit="e134140d282c", sha256=hashlib.sha256(RELEASE).hexdigest())))
        with self.assertRaisesRegex(ValueError, pinned):
            self.check("linux-1", self.variant("linux"))
        release.write_text(json.dumps(facts))
        # another release archive, another commit
        for changes in (dict(hash=OTHER_HASH), dict(rev="e134140d282d" + "0" * 28)):
            with self.subTest(changes=changes):
                self.upstream_json.write_text(json.dumps(dict(sources=[{**UPSTREAM, **changes}])))
                with self.assertRaisesRegex(ValueError, pinned):
                    self.check("linux-1", self.variant("linux"))
        for changes in (dict(rev="e134140d282c"), dict(hash="sha256-")):
            with self.subTest(changes=changes):
                self.upstream_json.write_text(json.dumps(dict(sources=[{**UPSTREAM, **changes}])))
                with self.assertRaisesRegex(ValueError, "upstream/ has no full commit and sha256 hash"):
                    self.check("linux-1", self.variant("linux"))
        self.upstream_json.write_text(json.dumps(dict(sources=[{**UPSTREAM, "dir": "other"}])))
        with self.assertRaisesRegex(ValueError, "cannot find the pinned HAProxy source"):
            self.check("linux-1", self.variant("linux"))
        self.upstream_json.write_text(json.dumps(dict(sources=[UPSTREAM])))
        self.default_nix.write_text("{ }")
        with self.assertRaisesRegex(ValueError, "cannot find the pinned HAProxy source"):
            self.check("linux-1", self.variant("linux"))
        built = self.variant("ix")
        os.chmod(Path(built["variant"]) / "bin/haproxy", 0o644)
        with self.assertRaisesRegex(ValueError, "is not an executable"):
            self.check("ix-1", built)

    def test_release_facts_of_the_tree(self):
        import sys
        sys.path.insert(0, str(HERE))
        import haproxy_release

        def tree(version, subvers="-e134140d282c\n\n"):
            path = Path(tempfile.mkdtemp(dir=self.tmp))
            for name, text in (("VERSION", f"{version}\n"), ("SUBVERS", subvers),
                               ("VERDATE", "$Format:%ci$\n2025-05-28 16:43:45 +0200\n"),
                               ("src/haproxy.c", "int main(void) { return 0; }\n"), ("scripts/build", "#!/bin/sh\n")):
                (path / name).parent.mkdir(exist_ok=True)
                (path / name).write_text(text)
            (path / "scripts/build").chmod(0o755)
            (path / "include").symlink_to("src")
            return path

        # upstream_hash: `nix hash path` of the same tree
        self.assertEqual(haproxy_release.facts(tree("3.2.0"), "3.2.0"), dict(
            version="3.2.0", haproxy_version="3.2.0-e134140d282c", date="2025/05/28", commit="e134140d282c",
            upstream_hash="sha256-wSlYN2CTcjQWupJ2g+Z24wWvDxPlnPCRtl9VsC70S7w="))
        with self.assertRaisesRegex(ValueError, "release VERSION mismatch"):
            haproxy_release.facts(tree("3.1.0"), "3.2.0")
        with self.assertRaisesRegex(ValueError, "release SUBVERS names no commit"):
            haproxy_release.facts(tree("3.2.0", "-$Format:%h$\n"), "3.2.0")


if __name__ == "__main__":
    unittest.main()
