"""The profile point's report (tests/harness/perf_report.py) on real perf 6.12.58 text: fixtures/perf/
holds perf report and perf stat output recorded on the build host (release masstree-linux mtd under a
Xylem get95 load on loopback; Xylem's Rust echo server; a system-wide perf record and perf stat -A of
two CPUs), with perf's trailing column padding stripped by the repository's whitespace hook. The
classification runs on real symbol names of the release masstree-ntcp and masstree-ix mtd."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from selftest import support  # noqa: F401 (the guest agent's modules on sys.path)

from harness import perf_report as report
import profiling

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "perf"


def fixture(name):
    return (FIXTURES / name).read_text()


class ParseTest(unittest.TestCase):
    def test_a_masstree_report(self):
        parsed = report.parse_report(fixture("linux-mtd-report.txt"))
        self.assertEqual((parsed["event"], parsed["samples"], len(parsed["rows"])), ("cpu-clock:u", 361, 25))
        self.assertEqual(parsed["rows"][0], dict(
            percent=23.82, samples=86, dso="mtd", kernel=False,
            symbol="Masstree::unlocked_tcursor<Masstree::default_query_table_params>::find_unlocked(threadinfo&) "
                   "[clone .isra.0]"))
        self.assertEqual(parsed["rows"][1]["dso"], "libc.so.6")

    def test_kernel_rows_and_unresolved_addresses(self):
        parsed = report.parse_report(fixture("system-report.txt"))
        self.assertEqual((parsed["event"], parsed["samples"]), ("cpu-clock", 1905))
        self.assertEqual(parsed["rows"][0], dict(percent=13.02, samples=248, dso="[kernel.kallsyms]", kernel=True,
                                                 symbol="rep_stos_alternative"))
        unresolved = [row for row in parsed["rows"] if row["symbol"].startswith("0x")]
        self.assertTrue(unresolved)

    def test_threads(self):
        parsed = report.parse_threads(fixture("linux-mtd-threads.txt"))
        self.assertEqual(parsed["threads"], [dict(percent=100.0, samples=361, tid=7017, comm="mtd")])
        parsed = report.parse_threads(fixture("system-threads.txt"))
        self.assertEqual(parsed["samples"], 1905)
        self.assertEqual(parsed["threads"][1]["comm"], "dd")

    def test_rows_that_disagree_with_the_header_are_refused(self):
        text = fixture("linux-mtd-report.txt").replace("           86  mtd", "           85  mtd")
        with self.assertRaisesRegex(report.ReportError, "its rows count 360 samples, its header 361"):
            report.parse_report(text)
        with self.assertRaisesRegex(report.ReportError, "unreadable row"):
            report.parse_report(fixture("linux-mtd-report.txt") + "garbage\n")
        with self.assertRaisesRegex(report.ReportError, "no '# Samples"):
            report.parse_report("    1.00%  1  mtd  [.] main\n")

    def test_a_scaled_header_count(self):
        rows = "".join(f"     0.10%  1  mtd  [.] f{i}\n" for i in range(12345))
        self.assertEqual(report.parse_report("# Samples: 12K  of event 'cpu-clock'\n" + rows)["samples"], 12345)

    def test_perf_stat_per_cpu_intervals(self):
        stat = report.parse_stat(fixture("system-stat.csv"))
        self.assertEqual(sorted(stat), [35, 37])
        self.assertEqual(stat[35]["instructions"][0], (1.001019723, 7959413559, None, 100.0))
        self.assertEqual(len(stat[37]["cycles"]), 4)
        counted = report.counted_in(stat, 1000.0, 1000.5, 1003.2)
        self.assertEqual(counted[35]["instructions"], dict(count=7959221616 + 7958164324,
                                                           seconds=round(3.005072343 - 1.001019723, 6), intervals=2))
        self.assertEqual(report.counted_in(stat, 1000.0, 1000.5, 1001.5)[35]["cycles"],
                         dict(unavailable="no whole interval inside the load loop"))
        # an interval perf multiplexed (it counted the event 62.5% of the time and scaled the count)
        shared = report.parse_stat("1.0,CPU1,100,,cycles,625000000,62.50,,\n2.0,CPU1,100,,cycles,1000000000,100.00,,\n")
        self.assertEqual(report.counted_in(shared, 0.0, 0.0, 2.0)[1]["cycles"],
                         dict(count=200, seconds=2.0, intervals=2, multiplexed=62.5))

    def test_counters_a_guest_without_a_pmu_cannot_count(self):
        # perf's <not supported> (real: perf stat -e cycles:pp on the host), in the -A layout
        stat = report.parse_stat("1.000500000,CPU0,<not supported>,,instructions,0,100.00,,\n"
                                 "2.001000000,CPU0,<not supported>,,instructions,0,100.00,,\n")
        self.assertEqual(report.counted_in(stat, 0.0, 0.0, 3.0)[0]["instructions"], dict(unavailable="<not supported>"))
        with self.assertRaisesRegex(report.ReportError, "not an -A -I -x , row"):
            report.parse_stat(fixture("linux-mtd-stat-process.csv"))

    def test_the_guest_reads_the_sample_span_from_perfs_header(self):
        self.assertEqual(profiling.sample_span(fixture("system-header.txt")),
                         dict(first=1794609117.444834, last=1794609121.260465))
        with self.assertRaises(Exception):
            profiling.sample_span("# perf version : 6.12.58\n")


class ClassifyTest(unittest.TestCase):
    def test_rust_crates_of_v0_names(self):
        # Xylem's echo server (perf leaves its v0 names mangled) and the release masstree-ntcp mtd
        rows = report.parse_report(fixture("rust-v0-report.txt"))["rows"]
        self.assertEqual(report.rust_crates(rows[2]["symbol"]), ["xylem_echo_server"])
        self.assertEqual(report.rust_crates(rows[3]["symbol"]), ["tokio"])
        groups = {report.classify("ntcp", "xylem-echo-server", row["dso"], row["kernel"], row["symbol"])
                  for row in rows}
        self.assertEqual(groups, {report.RUST_STD, report.LIBC})
        self.assertEqual(report.rust_crates(
            "_RNvXsc_NtCs71F1m3wIn2I_12ntcp_io_dpdk4hostNtB5_11HostedQueueNtCs60c8knRl4fT_7ntcp_io8PacketIo7receive"),
            ["ntcp_io_dpdk", "ntcp_io"])
        self.assertEqual(report.rust_crates("_RNvMsb_NtCshdVmhNb03h2_4ntcp8endpointNtB5_8Endpoint15accept_transmit"),
                         ["ntcp"])

    NTCP = {
        "_RNvXsc_NtCs71F1m3wIn2I_12ntcp_io_dpdk4hostNtB5_11HostedQueueNtCs60c8knRl4fT_7ntcp_io8PacketIo21receive_"
        "with_metadata": report.NTCP_IO_DPDK,
        # a VecDeque of the adapter's, instantiated in it
        "_RNvMs4_NtNtCsd4BzUTOtUt7_5alloc11collections9vec_dequeINtB5_8VecDequeTyyEE4growCs71F1m3wIn2I_"
        "12ntcp_io_dpdk": report.NTCP_IO_DPDK,
        # a VecDeque of ntcp_native's events, instantiated in the shim: of its first ntcp crate
        "_RNvMs4_NtNtCsd4BzUTOtUt7_5alloc11collections9vec_dequeINtB5_8VecDequeNtNtCsbJX1ohOpS5T_11ntcp_native5"
        "types5EventE4growCsk0tBXoWrFRX_8ntcp_mux": report.NTCP_CORE,
        "_RNvXs_NtCsk0tBXoWrFRX_8ntcp_mux6engineNtB4_4WireNtCs60c8knRl4fT_7ntcp_io8PacketIo7receive": report.NTCP_MUX,
        "_RNvMsb_NtCshdVmhNb03h2_4ntcp8endpointNtB5_8Endpoint15accept_transmit": report.NTCP_CORE,
        "_RNvMs4_NtCsd4BzUTOtUt7_5alloc7raw_vecINtB5_6RawVecINtNtCsisuUV0RDZeZ_9addr2line8function12LazyFunctionINtNtNt"
        "CsbmVswVubMxC_5gimli4read12endian_slice11EndianSliceNtNtB1J_9endianity12LittleEndianEEE8grow_oneCslFiH2a2mmHe"
        "_3std": report.RUST_STD,
        "ntcp_dpdk_receive": report.NTCP_IO_DPDK, "ntcp_dpdk_transmit": report.NTCP_IO_DPDK,
        "external_free": report.NTCP_IO_DPDK, "ntcp_mux_epoll_wait": report.NTCP_MUX, "mux_epoll_wait": report.MUX,
        "mlx5_rx_burst_vec": report.MLX5, "mlx5_tx_burst_i": report.MLX5, "rxq_cq_process_v": report.MLX5,
        "__mlx5_tx_free_mbuf": report.MLX5, "rte_pktmbuf_free_bulk": report.EAL,
        "rte_mempool_ops_enqueue_bulk.isra.0": report.EAL, "__rte_pktmbuf_read": report.EAL,
        "Masstree::tcursor<Masstree::default_query_table_params>::find_locked(threadinfo&) [clone .isra.0]":
            report.APP,
        "masstree_worker_stopping": report.APP,
        # another DPDK driver's function, never on the mlx5 path, and an unresolved address
        "bnxt_free_ring": report.UNCLASSIFIED, "0x0000000000012374": report.UNCLASSIFIED,
    }
    IX = {
        "eth_process_poll": report.IX_DPDK, "eth_rx_poll": report.IX_DPDK, "eth_tx_xmit": report.IX_DPDK,
        "dpdk_init": report.IX_DPDK, "tcp_input": report.IX_CORE, "ix_poll": report.IX_CORE,
        "kern_sys_bpoll": report.IX_CORE, "ix_sock_epoll_wait": report.IX_CORE, "on_tcp_recv": report.IX_CORE,
        "pbuf_free": report.IX_CORE, "eth_input": report.IX_CORE, "eth_recv_at_target": report.IX_CORE,
        "spin_lock.constprop.0": report.IX_CORE, "parse_cpu": report.IX_CORE, "parse_int": report.APP,
        "mux_epoll_wait": report.MUX, "stack_worker_run": report.MUX, "worker_run.constprop.0": report.MUX,
        "rte_pktmbuf_free": report.EAL, "Clp_Next": report.APP, "frame_dummy": report.UNCLASSIFIED,
    }

    def test_ntcp_symbols_of_its_release_mtd(self):
        for name, group in self.NTCP.items():
            self.assertEqual(report.classify("ntcp", "mtd", "mtd", False, name), group, name)

    def test_ix_symbols_of_its_release_mtd(self):
        for name, group in self.IX.items():
            self.assertEqual(report.classify("ix", "mtd", "mtd", False, name), group, name)

    def test_shared_objects(self):
        for dso, group in (("librte_net_mlx5.so.25.2", report.MLX5), ("librte_common_mlx5.so.25.2", report.MLX5),
                           ("libmlx5.so.1.25.56.0", report.MLX5), ("librte_mempool.so.25.2", report.EAL),
                           ("librte_eal.so.25.2", report.EAL), ("libc.so.6", report.LIBC),
                           ("libjemalloc.so.2", report.LIBC), ("[vdso]", report.LIBC),
                           ("libevalsync.so", report.UNCLASSIFIED), ("[unknown]", report.UNCLASSIFIED),
                           ("[kernel.kallsyms]", report.KERNEL), ("[mlx5_core]", report.KERNEL)):
            for stack in ("ix", "ntcp"):
                self.assertEqual(report.classify(stack, "mtd", dso, False, "f"), group, (stack, dso))
        # the server's own rules apply to its executable only
        self.assertEqual(report.classify("ntcp", "mtd", "dash", False, "ntcp_dpdk_receive"), report.UNCLASSIFIED)
        self.assertEqual(report.classify("ix", "mtd", "mtd", True, "tcp_input"), report.KERNEL)

    def test_the_masstree_fixture(self):
        groups = {}
        for row in report.parse_report(fixture("linux-mtd-report.txt"))["rows"]:
            group = report.classify("ntcp", "mtd", row["dso"], row["kernel"], row["symbol"])
            groups[group] = groups.get(group, 0) + row["samples"]
        self.assertEqual(groups, {report.APP: 238, report.LIBC: 118, report.MUX: 5})

    def test_every_rule_is_printed(self):
        text = report.rules_text()
        for stack, rules in report.RULES.items():
            self.assertIn(f"{stack}: kernel", text)
            for rule in rules:
                self.assertIn(rule.why, text)


class BuildTest(unittest.TestCase):
    LOOP = dict(start=1000.5, end=1003.2)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def case(self, stack, point_stack, pmu=True):
        directory = self.tmp / f"{stack}-2"
        files = dict(stat="perf-stat.csv", report="perf-report.txt", threads="perf-threads.txt", folded="perf.folded",
                     svg="perf.svg")
        place = directory / "profile/q-poisson-32-fixed-profile"
        place.mkdir(parents=True)
        if not pmu:
            del files["stat"]
        for name, source in (("stat", "system-stat.csv"), ("report", "system-report.txt"),
                             ("threads", "system-threads.txt")):
            if name in files:
                shutil.copy(FIXTURES / source, place / files[name])
        event = "cycles" if pmu else "cpu-clock"
        if pmu:
            # the host's cpu-clock report as a cycles one: only its header names the event
            report_file = place / files["report"]
            report_file.write_text(report_file.read_text().replace("of event 'cpu-clock'", "of event 'cycles:P'"))
        perf = dict(directory="profile/q-poisson-32-fixed-profile", owner=0, cpu=35, owner_cpus=[35, 37],
                    executable="mtd", counters=["instructions", "cycles"], event=event, event_fallback=not pmu,
                    pmu=dict(available=pmu, device="/sys/bus/event_source/devices/cpu", name="skylake" if pmu else None),
                    frequency=499, call_graph="dwarf", stat_started=1000.0, loop=self.LOOP, files=files)
        point = dict(completed=27000, throughput_rps=10000.0, offered_rate=10000.0, p99_us=80.0, valid=True,
                     connections=32, **point_stack)
        (directory / "case.json").write_text(json.dumps(dict(name=f"{stack}-2", stack=stack,
                                                             build=dict(requested="release"),
                                                             profile_point="q:fixed")))
        (directory / "measure.json").write_text(json.dumps(dict(results=dict(profile=dict(
            workload="q", point="fixed", window="q-poisson-32-fixed-profile", record=point, perf=perf)))))
        return directory

    def test_ntcp_counts_per_own_flow_frame(self):
        directory = self.case("ntcp", dict(stack=dict(plausibility=dict(owners={
            "0": dict(connections=20, own_flow_frames=20250), "1": dict(connections=12, own_flow_frames=6750)}))))
        result = report.build(directory)
        self.assertEqual((result["stack"], result["build_type"], result["profile_point"]), ("ntcp", "release", "q:fixed"))
        self.assertEqual(sum(g["samples"] for g in result["groups"].values()), 1905)
        self.assertEqual(list(result["groups"]), list(report.GROUPS["ntcp"]))
        self.assertGreater(result["groups"][report.UNCLASSIFIED]["samples"], 0)
        self.assertEqual(result["groups"][report.KERNEL]["symbols"][0]["symbol"], "rep_stos_alternative")
        owner = result["owners"]["0"]
        seconds = 3.005072343 - 1.001019723
        rate = 20250 / 2.7
        self.assertEqual((owner["cpu"], owner["estimate"], owner["basis"]), (35, False, "own-flow frames received"))
        self.assertEqual(owner["instructions_per_request"],
                         round((7959221616 + 7958164324) / round(seconds, 6) / rate, 1))
        self.assertEqual(owner["ipc"], round((7959221616 + 7958164324) / (2998981546 + 2998980197), 3))
        self.assertEqual(result["groups"][report.KERNEL]["percent"],
                         round(sum(row["percent"] for row in report.parse_report(fixture("system-report.txt"))["rows"]
                                   if row["kernel"]), 2))
        text = report.text(result)
        self.assertIn("(c) group", text)
        self.assertIn("samples of cycles (hardware, guest PMU skylake)", text)
        self.assertNotIn("ESTIMATE]", text)
        self.assertNotIn("FALLBACK", text)
        self.assertNotIn("MULTIPLEXED", text)

    def test_without_a_pmu_the_samples_are_a_labelled_cpu_clock_fallback_and_nothing_is_counted(self):
        directory = self.case("ntcp", dict(stack=dict(plausibility=dict(owners={
            "0": dict(connections=20, own_flow_frames=20250), "1": dict(connections=12, own_flow_frames=6750)}))),
            pmu=False)
        result = report.build(directory)
        self.assertTrue(result["sampled"]["fallback"])
        self.assertEqual(result["owners"]["0"]["counters_unavailable"],
                         "the guest has no PMU (no /sys/bus/event_source/devices/cpu)")
        self.assertNotIn("instructions_per_request", result["owners"]["0"])
        text = report.text(result)
        self.assertIn("samples of cpu-clock (FALLBACK: the guest has no PMU)", text)
        self.assertIn("counters unavailable (the guest has no PMU", text)
        self.assertIn("note: FALLBACK", text)

    def test_a_report_of_another_event_than_the_profiles_is_refused(self):
        directory = self.case("ix", dict(owner_stats=dict(owners={"0": dict(accepted=1), "1": dict(accepted=1)})))
        place = directory / "profile/q-poisson-32-fixed-profile/perf-report.txt"
        place.write_text(place.read_text().replace("'cycles:P'", "'cpu-clock'"))
        with self.assertRaisesRegex(report.ReportError, "the profile recorded 'cycles'"):
            report.build(directory)

    def test_ix_estimates_requests_by_connection_share(self):
        directory = self.case("ix", dict(owner_stats=dict(owners={"0": dict(accepted=24), "1": dict(accepted=8)})))
        result = report.build(directory)
        self.assertEqual((result["owners"]["0"]["requests"], result["owners"]["1"]["requests"]), (20250.0, 6750.0))
        self.assertTrue(result["owners"]["1"]["estimate"])
        self.assertIn("[ESTIMATE]", report.text(result))
        self.assertEqual(list(result["groups"]), list(report.GROUPS["ix"]))

    def test_main_writes_json_and_refuses_a_case_without_a_profile(self):
        directory = self.case("ix", dict(owner_stats=dict(owners={"0": dict(accepted=1), "1": dict(accepted=1)})))
        with redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(report.main([str(directory), "--json", str(self.tmp / "r.json")]), 0)
        self.assertIn("ix-2: profile point q:fixed", printed.getvalue())
        self.assertEqual(json.loads((self.tmp / "r.json").read_text())["case"], "ix-2")
        (directory / "measure.json").write_text(json.dumps(dict(results={})))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(report.main([str(directory)]), 1)
            self.assertEqual(report.main(["--rules"]), 0)
        self.assertIn("no profile point", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
