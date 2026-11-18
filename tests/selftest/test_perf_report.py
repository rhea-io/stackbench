"""The profile point's report (tests/harness/perf_report.py) on real perf 6.12.58 text: fixtures/perf/
holds perf report and perf stat output recorded on the build host (release masstree-linux mtd under a
Xylem get95 load on loopback; Xylem's Rust echo server; a system-wide perf record and perf stat -A of
two CPUs), with perf's trailing column padding stripped by the repository's whitespace hook. mtd-dwarf-*
are of the window profile's own record (perf record -e cycles -F 999 -a -C 35 --call-graph dwarf,16384
-m 64M -k monotonic -N -D 5000 -- sleep 15, as root) of release masstree-linux mtd pinned to CPU 35
under four local Python GET clients, its header's sample and reference times alone; python-user-report.txt
is of the same record of a pinned Python process (SHA-256, copies, sorting), reported by a user who
could not read the kernel's symbols (kptr_restrict 1). ntcp-vdso-raw-report.txt is the window profile's
own perf-report.txt of release masstree-ntcp's owner 0 on the data1 guest (mt-fb2a p2, perf record -N,
no vDSO in any build-id cache), ntcp-vdso-report.txt the same perf.data reported by the same perf on the
build host with the guest's vDSO (fixtures/perf/guest-vdso.elf) in the build-id cache of --buildid-dir.
The classification runs on real symbol names of the release masstree-ntcp and masstree-ix mtd."""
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

    def test_perf_stat_names_a_cache_events_pmu_after_it(self):
        # perf stat -A -I -x , in the data1 guest (push-prof's perf-stat.csv); its plain output names none
        stat = report.parse_stat("1.001025329,CPU0,7497977,,L1-icache-load-misses [cpu],1006025808,100.00,,\n"
                                 "1.001025329,CPU0,5471,,mem_load_retired.l3_miss,1005907885,100.00,,\n")
        self.assertEqual(sorted(stat[0]), ["L1-icache-load-misses", "mem_load_retired.l3_miss"])
        self.assertEqual(report.stat_event("cycles"), "cycles")

    def test_counters_a_guest_without_a_pmu_cannot_count(self):
        # perf's <not supported> (real: perf stat -e cycles:pp on the host), in the -A layout
        stat = report.parse_stat("1.000500000,CPU0,<not supported>,,instructions,0,100.00,,\n"
                                 "2.001000000,CPU0,<not supported>,,instructions,0,100.00,,\n")
        self.assertEqual(report.counted_in(stat, 0.0, 0.0, 3.0)[0]["instructions"], dict(unavailable="<not supported>"))
        with self.assertRaisesRegex(report.ReportError, "not an -A -I -x , row"):
            report.parse_stat(fixture("linux-mtd-stat-process.csv"))

    def test_the_guest_reads_the_sample_span_from_perfs_header_in_realtime(self):
        # perf records CLOCK_MONOTONIC; its reference time relates it to CLOCK_REALTIME
        offset = 1794621992.907793 - 10600314.219773913
        self.assertEqual(profiling.sample_span(fixture("mtd-dwarf-header.txt")),
                         dict(first=round(10600320.685033 + offset, 6), last=round(10600330.686554 + offset, 6),
                              monotonic=dict(first=10600320.685033, last=10600330.686554), offset=round(offset, 6)))
        with self.assertRaises(Exception):
            profiling.sample_span("# perf version : 6.12.58\n")
        # perf record -z leaves both times 0 (perf 6.12.58)
        with self.assertRaisesRegex(Exception, "no sample times"):
            profiling.sample_span(fixture("mtd-dwarf-header.txt").replace("10600320.685033", "0.000000"))
        with self.assertRaisesRegex(Exception, "no reference time"):
            profiling.sample_span("".join(fixture("mtd-dwarf-header.txt").splitlines(True)[:2]))

    def test_the_window_records_report(self):
        parsed = report.parse_report(fixture("mtd-dwarf-report.txt"))
        self.assertEqual((parsed["event"], parsed["samples"], parsed["lost"], len(parsed["rows"])),
                         ("cycles", 9995, 0, 369))
        self.assertEqual(parsed["rows"][0], dict(percent=2.6, samples=259, dso="[kernel.kallsyms]", kernel=True,
                                                 symbol="tcp_sendmsg_locked"))
        mtd = [row for row in parsed["rows"] if row["dso"] == "mtd"]
        self.assertEqual(mtd[0]["symbol"], "msgpack::streaming_parser::consume(unsigned char const*, unsigned char "
                                           "const*, lcdf::String const&)")
        self.assertEqual(report.parse_threads(fixture("mtd-dwarf-threads.txt"))["threads"][0],
                         dict(percent=99.31, samples=9922, tid=32120, comm="mtd"))

    def test_resolution(self):
        # with the kernel's symbols: all named but a stripped git's beside mtd
        self.assertEqual(report.resolution(report.parse_report(fixture("mtd-dwarf-report.txt"))["rows"]),
                         dict(unresolved_percent=0.05, unresolved_samples=5, unresolved_by_dso={"git": 0.05},
                              limit_percent=report.UNRESOLVED_LIMIT))
        # without them (kptr_restrict 1): every kernel sample, above the limit; the vDSO has no .symtab
        found = report.resolution(report.parse_report(fixture("python-user-report.txt"))["rows"])
        self.assertEqual((found["unresolved_percent"], found["unresolved_samples"], found["unresolved_by_dso"]),
                         (1.72, 173, {"[kernel.kallsyms]": 1.61, "[vdso]": 0.11}))
        self.assertGreater(found["unresolved_percent"], report.UNRESOLVED_LIMIT)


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

    def case(self, stack, point_stack, pmu=True, report_fixture="system-report.txt"):
        directory = self.tmp / f"{stack}-2"
        files = dict(profiling.WINDOW_FILES)
        place = directory / "profile/q-poisson-32-fixed-profile"
        place.mkdir(parents=True, exist_ok=True)
        if not pmu:
            del files["stat"]
        for name, source in (("stat", "system-stat.csv"), ("report", report_fixture),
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
                    frequency=profiling.WINDOW_FREQUENCY, call_graph=profiling.WINDOW_CALL_GRAPH,
                    record_seconds=profiling.WINDOW_RECORD_SECONDS, stat_started=1000.0, loop=self.LOOP, files=files,
                    checks=dict(kernel_symbols=91234, sections=[".eh_frame", ".symtab"]), rerun=profiling.RERUN)
        point = dict(completed=27000, throughput_rps=10000.0, offered_rate=10000.0, p99_us=80.0, valid=True,
                     connections=32, **point_stack)
        (directory / "case.json").write_text(json.dumps(dict(name=f"{stack}-2", stack=stack,
                                                             build=dict(requested="release"),
                                                             profile_point="q:fixed")))
        (directory / "measure.json").write_text(json.dumps(dict(results=dict(profiles=[dict(
            workload="q", point="fixed", window="q-poisson-32-fixed-profile", record=point, perf=perf)]))))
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
        # the host's system-wide record: two thirds of dash's and libc's samples have no symbol
        self.assertEqual(result["resolution"]["unresolved_percent"], 45.13)
        self.assertEqual(result["resolution"]["kernel_symbols"], 91234)
        text = report.text(result)
        self.assertIn("(c) group", text)
        self.assertIn("samples of cycles (hardware, guest PMU skylake) at 999 Hz over 10 s, 0 lost, dwarf,16384 "
                      "call graphs kept: ", text)
        self.assertIn("45.13% of the samples unresolved (at most 1.0%, ABOVE THE LIMIT): dash 33.63%", text)
        self.assertIn(profiling.RERUN, text)
        self.assertNotIn("ESTIMATE]", text)
        self.assertNotIn("FALLBACK", text)
        self.assertNotIn("MULTIPLEXED", text)

    def test_misses_must_be_counted_on_every_owner_and_never_multiplexed(self):
        point = dict(stack=dict(plausibility=dict(owners={
            "0": dict(connections=20, own_flow_frames=20250), "1": dict(connections=12, own_flow_frames=6750)})))
        directory = self.case("ntcp", point)
        place = directory / "profile/q-poisson-32-fixed-profile"
        measure = json.loads((directory / "measure.json").read_text())
        perf = measure["results"]["profiles"][0]["perf"]
        events = [dict(event="branch-misses", side="front end", spec="branch-misses", counted="branch-misses",
                       substitute=False)]
        perf.update(counters=["instructions", "cycles", "branch-misses"], misses=dict(
            events=events, substitutions={}, stat_seconds=16, cpu=35, frequency=499, record_seconds=10,
            totals={"branch-misses": dict(samples=9000, count=40000)},
            files=dict(misses_data="perf-misses.data.gz", misses_report="perf-misses-report.txt")))
        (directory / "measure.json").write_text(json.dumps(measure))
        rows = "".join(f"{t:.9f},CPU{cpu},{100 * cpu},,branch-misses,1002014872,{share},,\n"
                       for t in (1.001019723, 2.003298376, 3.005072343) for cpu in (35, 37)
                       for share in ["62.50" if (t, cpu) == (2.003298376, 37) else "100.00"])
        stat = place / "perf-stat.csv"
        stat.write_text(fixture("system-stat.csv") + rows)
        with self.assertRaisesRegex(report.ReportError, r"owner 1 \(CPU 37\): perf stat multiplexed branch-misses "
                                                        r"\(counted 62.5% of an interval\)"):
            report.build(directory)
        stat.write_text(fixture("system-stat.csv") + rows.replace("62.50", "100.00"))
        result = report.build(directory)
        self.assertEqual(result["owners"]["1"]["branch-misses_per_request"],
                         round(2 * 3700 / round(3.005072343 - 1.001019723, 6) / (6750 / 2.7), 1))
        self.assertEqual(result["misses"]["intervals"], 2)
        self.assertNotIn("SUBSTITUTED", report.text(result))
        stat.write_text(fixture("system-stat.csv"))
        with self.assertRaisesRegex(report.ReportError, "perf stat did not count branch-misses in the load loop: "
                                                        "not counted"):
            report.build(directory)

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

    def test_the_hottest_unclassified_symbols(self):
        point = dict(stack=dict(plausibility=dict(owners={"0": dict(connections=1, own_flow_frames=1)})))
        result = report.build(self.case("ntcp", point, report_fixture="python-user-report.txt"))
        unclassified = result["unclassified"]
        self.assertEqual(len(unclassified), report.UNCLASSIFIED_TOP)
        self.assertEqual(unclassified[:2], [
            dict(percent=60.8, samples=6076, dso="libcrypto.so.3", symbol="sha256_block_data_order_avx2"),
            dict(percent=3.51, samples=351, dso="libpython3.10.so.1.0", symbol="list_sort_impl")])
        self.assertEqual([row["percent"] for row in unclassified],
                         sorted((row["percent"] for row in unclassified), reverse=True))
        rows = report.parse_report(fixture("python-user-report.txt"))["rows"]
        left = [row["percent"] for row in rows if report.classify("ntcp", "mtd", row["dso"], row["kernel"],
                                                                  row["symbol"]) == report.UNCLASSIFIED]
        self.assertEqual(len(left), 146)
        self.assertEqual(result["groups"][report.UNCLASSIFIED]["percent"], round(sum(left), 2))
        self.assertLessEqual(max(sorted(left, reverse=True)[report.UNCLASSIFIED_TOP:]), unclassified[-1]["percent"])
        text = report.text(result)
        self.assertIn("(d) the 50 hottest unclassified symbols (at most 50):", text)
        self.assertIn("     60.80     6076  libcrypto.so.3        sha256_block_data_order_avx2", text)
        # the window record's own: mtd's PLT stubs are what no rule names
        result = report.build(self.case("ntcp", point, report_fixture="mtd-dwarf-report.txt"))
        self.assertEqual(len(result["unclassified"]), 14)
        self.assertIn(dict(percent=0.02, samples=2, dso="mtd", symbol="memcpy@plt"), result["unclassified"])

    def test_ix_estimates_requests_by_connection_share(self):
        directory = self.case("ix", dict(owner_stats=dict(owners={"0": dict(accepted=24), "1": dict(accepted=8)})))
        result = report.build(directory)
        self.assertEqual((result["owners"]["0"]["requests"], result["owners"]["1"]["requests"]), (20250.0, 6750.0))
        self.assertTrue(result["owners"]["1"]["estimate"])
        self.assertIn("[ESTIMATE]", report.text(result))
        self.assertEqual(list(result["groups"]), list(report.GROUPS["ix"]))

    def test_ntcp_gives_each_owners_shim_counts(self):
        shim = dict(run_ns=30_000_000_000, spin_ns=17_000_000_000, wait_ns=24_000_000_000, epoll_waits=5)
        directory = self.case("ntcp", dict(stack=dict(
            plausibility=dict(owners={"0": dict(connections=20, own_flow_frames=20250),
                                      "1": dict(connections=12, own_flow_frames=6750)}),
            owners={"0": dict(shim=shim), "1": dict(shim=None)})))
        result = report.build(directory)
        self.assertEqual(result["owners"]["0"]["shim"], dict(run_ns=30_000_000_000, spin_ns=17_000_000_000,
                                                             wait_ns=24_000_000_000, work_ns=13_000_000_000,
                                                             spin_share=0.5667))
        self.assertIsNone(result["owners"]["1"]["shim"])
        text = report.text(result)
        self.assertIn("     0   30,000,000,000  17,000,000,000  24,000,000,000  13,000,000,000 0.5667", text)
        self.assertIn("     1  shim counts unavailable", text)
        # none on IX
        directory = self.case("ix", dict(owner_stats=dict(owners={"0": dict(accepted=1), "1": dict(accepted=1)})))
        self.assertNotIn("shim", report.build(directory)["owners"]["0"])

    def test_the_vdso_names_its_functions_once_perf_has_it(self):
        raw, named = (report.parse_report(fixture(name))["rows"] for name in ("ntcp-vdso-raw-report.txt",
                                                                               "ntcp-vdso-report.txt"))
        self.assertEqual(report.resolution(raw), dict(unresolved_percent=8.48, unresolved_samples=849,
                                                      unresolved_by_dso={"[vdso]": 8.48}, limit_percent=1.0))
        self.assertEqual(report.resolution(named), dict(unresolved_percent=0.0, unresolved_samples=0,
                                                        unresolved_by_dso={}, limit_percent=1.0))
        vdso = [row for row in named if row["dso"] == "[vdso]"]
        self.assertEqual(vdso, [dict(percent=8.49, samples=849, dso="[vdso]", kernel=False,
                                     symbol="__vdso_clock_gettime")])
        self.assertEqual(report.classify("ntcp", "mtd", "[vdso]", False, "__vdso_clock_gettime"), "libc")
        # every other row as before
        self.assertEqual([row for row in raw if row["dso"] != "[vdso]" and row["symbol"] != "pvclock_gtod_notify"],
                         [row for row in named if row["dso"] != "[vdso]" and row["symbol"] != "pvclock_gtod_notify"])

    def test_one_report_per_profile_point(self):
        directory = self.case("ix", dict(owner_stats=dict(owners={"0": dict(accepted=24), "1": dict(accepted=8)})))
        measure = json.loads((directory / "measure.json").read_text())
        fixed = measure["results"]["profiles"][0]
        closed = dict(fixed, point="closed-loop-128", window="q-closed-loop-128-profile",
                      record=dict(fixed["record"], mode="closed-loop", concurrency=128, client_bound=True,
                                  connections=128))
        measure["results"]["profiles"].append(closed)
        measure["results"]["deviations"] = [dict(window="q-closed-loop-128-profile", kind="client_bound",
                                                 phase="window", cpu=9, busy=0.97, by="ticks")]
        (directory / "measure.json").write_text(json.dumps(measure))
        self.assertEqual(report.windows(directory), ["q-poisson-32-fixed-profile", "q-closed-loop-128-profile"])
        with self.assertRaisesRegex(report.ReportError, "profile points of windows q-poisson-32-fixed-profile, "
                                                        "q-closed-loop-128-profile: name one"):
            report.build(directory)
        with self.assertRaisesRegex(report.ReportError, "no profile point of window 'w'"):
            report.build(directory, window="w")
        result = report.build(directory, window="q-closed-loop-128-profile")
        self.assertEqual((result["profile_point"], result["point"]["concurrency"], result["point"]["client_bound"]),
                         ("q:closed-loop-128", 128, True))
        text = report.text(result)
        self.assertIn("ix-2: profile point q:closed-loop-128 (q-closed-loop-128-profile)", text)
        self.assertIn("CLIENT-BOUND", text)
        self.assertIn("deviations of the window: client_bound (phase=window, cpu=9, busy=0.97, by=ticks)", text)
        self.assertIn("deviations of the window: none",
                      report.text(report.build(directory, window="q-poisson-32-fixed-profile")))
        with redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(report.main([str(directory), "--json", str(self.tmp / "r.json"), "--unclassified",
                                          str(self.tmp / "u.json")]), 0)
        self.assertEqual([r["window"] for r in json.loads((self.tmp / "r.json").read_text())],
                         ["q-poisson-32-fixed-profile", "q-closed-loop-128-profile"])
        self.assertIn("profile point q:fixed", printed.getvalue())
        self.assertIn("profile point q:closed-loop-128", printed.getvalue())
        with redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(report.main([str(directory), "--window", "q-closed-loop-128-profile"]), 0)
        self.assertNotIn("profile point q:fixed", printed.getvalue())

    def test_main_writes_json_and_refuses_a_case_without_a_profile(self):
        directory = self.case("ix", dict(owner_stats=dict(owners={"0": dict(accepted=1), "1": dict(accepted=1)})))
        with redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(report.main([str(directory), "--json", str(self.tmp / "r.json"), "--unclassified",
                                          str(self.tmp / "u.json")]), 0)
        self.assertIn("ix-2: profile point q:fixed", printed.getvalue())
        result, = json.loads((self.tmp / "r.json").read_text())
        self.assertEqual(result["case"], "ix-2")
        self.assertEqual(json.loads((self.tmp / "u.json").read_text()),
                         {"q-poisson-32-fixed-profile": result["unclassified"]})
        (directory / "measure.json").write_text(json.dumps(dict(results={})))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(report.main([str(directory)]), 1)
            self.assertEqual(report.main(["--rules"]), 0)
        self.assertIn("no profile point", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
