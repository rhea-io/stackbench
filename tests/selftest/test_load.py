"""The Xylem load layer: profiles, the reading and judging of Xylem's JSON (verdict, validity,
thresholds, requests, dispatch), and whole sweeps against a fake Xylem: points and windows, the
open-loop rate and connections, open-loop deviations (failed arrival checks), accumulated problems,
the stack's hook, repetitions (more of them at chosen closed-loop concurrencies), fixed open-loop
rates and the results' summary; a server's owners' statistics file over a measured window
(OwnerStats) with a fake clock."""
import json
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from selftest import profile_toml

from harness import load, plugin

WORKLOADS = (load.Workload("a", "http", dict(method="GET", path="/a?x=1"), dict(query="a")),
             load.Workload("b", "http", dict(method="GET", path="/b"), dict(query="b")))
START, END = 1700000000123456, 1700000030123456
LATE = dict(check="late_sends", group="g", observed=0.5, limit=0.01, ok=False,
            reason="5 of 10 sends lagged their intended time by more than 100 us")
UNSENT = dict(check="unsent", group="g", observed=0.5, limit=0.001, ok=False, reason="half never went out")
SEND_LAG = dict(sample_count=10, mean_us=60.0, p99_us=150.0, max_us=300.0, late_threshold_us=100.0)
WORKER_THREADS = [dict(thread_id=11, memory_policy="bind", memory_nodes=[1], window_run_ns=20000000000,
                       window_wait_ns=1000000),
                  dict(thread_id=17, memory_policy="none", memory_nodes=[], window_run_ns=9000000000,
                       window_wait_ns=0)]
# Xylem 8597913's worker_threads entries of a closed and an open loop of 5 s (memcached on loopback): every thread's
# cap_blocked_sends, write_blocked_sends and max_pending_depth (8a6f884) and its run and run-queue wait over its load
# loop beside f1d056f's, an open loop's send_lag too.
CLOSED_LOOP_THREAD = dict(thread_id=35, memory_policy="bind", memory_nodes=[1], cap_blocked_sends=0,
                          write_blocked_sends=0, max_pending_depth=1, window_run_ns=3394997713, window_wait_ns=774833)
OPEN_LOOP_THREAD = dict(thread_id=35, memory_policy="bind", memory_nodes=[1],
                        send_lag=dict(max_us=188.51600000000002, max_at_unix_us=1797873972647817,
                                      late_sends_per_sec=[4, 3, 0, 0, 0]),
                        cap_blocked_sends=1327, write_blocked_sends=0, max_pending_depth=1, window_run_ns=4972844552,
                        window_wait_ns=56445)
# Xylem 5fe14e8's reading thread of an ntcp DPDK run: its NIC receive drops over the window, rx_missed
# measured, or null with ntcp's reason where the NIC does not measure it (xylem's output-formats.md); a kernel TCP
# thread has none (CLOSED_LOOP_THREAD, OPEN_LOOP_THREAD).
NTCP_READING_THREAD = dict(CLOSED_LOOP_THREAD, nic_rx_drops=dict(scope="DPDK port 0", rx_missed=0, rx_nombuf=0))
NTCP_UNMEASURED_THREAD = dict(CLOSED_LOOP_THREAD, nic_rx_drops=dict(
    scope="DPDK port 0", rx_missed=None, rx_nombuf=0,
    rx_missed_unmeasured="mlx5 PMD has no DevX q-counter on 0000:03:00.0 (its allocation failed, or DevX is off); its "
                         "out_of_buffer (imissed) is unmeasured"))
# Xylem 8a6f884's failures of its own: requests that timed out fail its default threshold (0e22204, exit 2), a
# connection the peer ended after setup its lost_connections check (98961d7, exit 3), as memcached on loopback
# stopped (SIGSTOP) and killed mid-run made them.
TIMED_OUT = dict(metric="requests.timed_out", group=None, expression="<= 0", field="requests.timed_out", observed=8.0,
                 ok=False)
LOST = dict(check="lost_connections", group="g", observed=8.0, limit=0.0, ok=False,
            reason="the peer ended 8 connection(s) after setup, which were not reconnected: recv: Connection reset by "
                   "peer (os error 104) (8)")
# Xylem's validity check of an open loop's group that recorded no request.
NOTHING = dict(group="g", observed=None, limit=0.01, ok=False, reason="the group recorded no requests")


def result(throughput=100.0, verdict="pass", validity=(), thresholds=(), dispatch="connection", mean_us=1.5,
           **requests):
    counts = dict(sent=10, completed=10, errors=0, timed_out=0, failed=0, late_sends=0, unsent=0, unsent_capped=False)
    counts.update(requests)
    return {"experiment": dict(actual_load_loop_start_unix_us=START, actual_load_loop_end_unix_us=END),
            "verdict": verdict, "validity": list(validity), "thresholds": list(thresholds),
            "global": dict(throughput_rps=throughput, latency=dict(p50_us=1, p99_us=2, p999_us=3, mean_us=mean_us),
                           send_lag=SEND_LAG, requests=counts),
            "traffic_groups": [dict(name="bench", dispatch=dispatch)], "worker_threads": WORKER_THREADS}


def part(p50, p99, samples=10):
    """A part of Xylem's latency_breakdown (6687195 xylem-cli/src/output.rs BreakdownPartStats)."""
    return dict(sample_count=samples, mean_us=p50 + 1.0, p50_us=p50, p99_us=p99, p999_us=p99 + 5.0, max_us=p99 + 9.0)


def round_trip(samples=10):
    """Xylem 0ded393's user_round_trip_us of `samples` split requests."""
    return part(20.0, 41.0, samples)


# Xylem's latency_breakdown of a run of NIC timestamps (6687195 xylem-cli/src/output.rs LatencyBreakdownStats).
BREAKDOWN = dict(clock="nic_hardware", kernel_split_count=10, kernel_split_missing=dict(tx=0, rx=0, clock_mismatch=0),
                 service_us=part(20.0, 40.0), host_stack_us=part(6.0, 12.0), network_server_us=part(14.0, 30.0),
                 user_round_trip_us=round_trip())
# One whose 10 requests none split: Xylem 6687195 on mt-105 (bk)'s mlx5 VF, which makes no software TX timestamp.
UNSPLIT = dict(BREAKDOWN, clock="user_space", kernel_split_count=0,
               kernel_split_missing=dict(tx=10, rx=0, clock_mismatch=0), host_stack_us=None, network_server_us=None,
               user_round_trip_us=None)


def with_breakdown(value, breakdown=BREAKDOWN):
    """Xylem's result `value` with `breakdown` as its global and every traffic group's latency_breakdown."""
    value = json.loads(json.dumps(value))
    value["global"]["latency_breakdown"] = breakdown
    for group in value["traffic_groups"]:
        group["stats"] = dict(latency_breakdown=breakdown)
    return value


def late(validity=(dict(UNSENT, ok=True, observed=0.0), LATE), **requests):
    """An open-loop run whose arrivals deviated: by default 5 of its 10 sends were late."""
    return result(throughput=400.0, verdict="invalid_run", validity=validity, dispatch="group",
                  **dict(dict(late_sends=5), **requests))


def arrival(value, rate=450.0):
    """The arrival block of the open-loop run `value` offered `rate`."""
    requests = value["global"]["requests"]
    sent, unsent = requests["sent"], requests["unsent"]
    return dict(dispatch="group", offered_rps=rate, achieved_rps=value["global"]["throughput_rps"],
                achieved_ratio=value["global"]["throughput_rps"] / rate, sent=sent,
                late_sends=requests["late_sends"], late_fraction=requests["late_sends"] / sent, unsent=unsent,
                unsent_fraction=unsent / (sent + unsent), unsent_capped=False, send_lag=SEND_LAG,
                validity=value["validity"])


class ProfileTest(unittest.TestCase):
    def test_rejects_invalid_profiles(self):
        for text in ('[experiment]\nname = "unterminated\n', '[experiment]\nseed = 01\n',
                     '[experiment]\nseed = 1\nseed = 2\n', '[experiment]\n[experiment]\n',
                     '[traffic_groups.protocol_config]\nmethod = "GET"\n',
                     '[[traffic_groups]]\n[traffic_groups.traffic_policy]\n[traffic_groups.traffic_policy]\n',
                     '[output]\n[[traffic_groups]]\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                profile_toml.loads(text)

    def test_the_harness_owns_all_but_the_protocol(self):
        text = load.profile("bench", "198.18.0.1:80", WORKLOADS[0], [3, 5], 4, "poisson", 450, 30, "/w/o.json")
        profile = profile_toml.loads(text)
        self.assertEqual(profile["experiment"], dict(name="bench", seed=1, duration="30s"))
        group = profile["traffic_groups"][0]
        self.assertEqual({k: v for k, v in group.items() if not isinstance(v, dict)},
                         dict(name="bench", protocol="http", target="198.18.0.1:80", transport="tcp", threads=[3, 5],
                              connections_per_thread=4, max_pending_per_connection=1))
        self.assertEqual(group["protocol_config"], dict(method="GET", path="/a?x=1"))
        self.assertEqual(group["sampling_policy"], dict(type="unlimited"))
        self.assertEqual(group["traffic_policy"], dict(type="poisson", rate=450.0, dispatch="group"))
        self.assertEqual(profile["output"], dict(format="json", file="/w/o.json"))
        closed = profile_toml.loads(load.profile("bench", "t:1", WORKLOADS[0], [3], 1, "closed-loop", None, 10, "o"))
        self.assertEqual(closed["traffic_groups"][0]["traffic_policy"], {"type": "closed-loop"})
        streams = profile_toml.loads(load.profile("bench", "t:1", WORKLOADS[0], [3], 2, "closed-loop", None, 10, "o",
                                                  pending=4))
        self.assertEqual(streams["traffic_groups"][0]["max_pending_per_connection"], 4)

    def test_a_workload_keeps_a_positive_number_of_requests_in_flight_per_connection(self):
        self.assertEqual(WORKLOADS[0].pending, 1)
        self.assertEqual(load.Workload("g", "grpc", {}, pending=4).pending, 4)
        for pending in (0, -1, 2.0, True, "4"):
            with self.subTest(pending=pending), self.assertRaisesRegex(ValueError, "not a positive integer"):
                load.Workload("g", "grpc", {}, pending=pending)

    def test_values(self):
        self.assertEqual([load.toml(v) for v in (True, 3, 2.5, 'a"\n', [1, "x"], {}, dict(a=1, b=[dict(c="d")]))],
                         ["true", "3", "2.5", '"a\\"\\n"', '[1, "x"]', "{}", '{ a = 1, b = [{ c = "d" }] }'])
        for bad in (float("nan"), float("inf"), None, {"a b": 1}, dict(a=None)):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                load.toml(bad)
        # Xylem's inline tables, as the profiles' parser reads them
        config = dict(keys=dict(strategy="random", max=10, value_size=64), operations=dict(
            strategy="weighted", commands=[dict(name="get", weight=0.95), dict(name="put", weight=0.05)]), e={})
        text = load.profile("b", "t:1", load.Workload("w", "masstree", config), [1], 1, "closed-loop", None, 1, "o")
        self.assertEqual(profile_toml.loads(text)["traffic_groups"][0]["protocol_config"], config)
        for bad in ("a = [1,]", "a = { b = 1 ", "a = { b = 1, b = 2 }", "a = tru", 'a = "x" y', "a = 1."):
            with self.subTest(text=bad), self.assertRaises(ValueError):
                profile_toml.loads(f"[experiment]\n{bad}\n")
        with self.assertRaisesRegex(ValueError, "bare TOML keys"):
            load.profile("b", "t:1", load.Workload("w", "http", {"a b": 1}), [1], 1, "closed-loop", None, 1, "o")

    def test_load_threads(self):
        # one thread per peer CPU, as many as there are connections, spread as evenly as they go: the
        # first connections % threads threads one more, one traffic group per count
        peer = list(range(9, 16))
        found = {c: load.load_threads(peer, c, "bench") for c in (1, 8, 32, 128)}
        self.assertEqual({c: (t["threads"], t["cpus"], t["connections_per_thread"]) for c, t in found.items()}, {
            1: (1, [9], [1]),
            8: (7, peer, [2, 1, 1, 1, 1, 1, 1]),
            32: (7, peer, [5, 5, 5, 5, 4, 4, 4]),
            128: (7, peer, [19, 19, 18, 18, 18, 18, 18])})
        self.assertEqual({c: sum(t["connections_per_thread"]) for c, t in found.items()}, {c: c for c in found})
        self.assertEqual(found[1]["groups"], [dict(name="bench", threads=[9], connections_per_thread=1)])
        self.assertEqual(found[8]["groups"], [dict(name="bench-1", threads=[9], connections_per_thread=2),
                                              dict(name="bench-2", threads=list(range(10, 16)),
                                                   connections_per_thread=1)])
        self.assertEqual(found[128]["groups"], [dict(name="bench-1", threads=[9, 10], connections_per_thread=19),
                                                dict(name="bench-2", threads=list(range(11, 16)),
                                                     connections_per_thread=18)])
        # an even split is one group
        self.assertEqual(load.load_threads(peer, 14)["groups"], [dict(name="load", threads=peer,
                                                                      connections_per_thread=2)])
        self.assertEqual(load.load_threads([3, 4, 5, 6], 6)["connections_per_thread"], [2, 2, 1, 1])
        for cpus, connections in (([], 1), ([3, 3], 2), ([3], 0), ([3], 1.0), ([3], True)):
            with self.subTest(cpus=cpus, connections=connections), self.assertRaises(ValueError):
                load.load_threads(cpus, connections)

    def test_an_uneven_split_is_one_traffic_group_per_count(self):
        text = load.profile("bench", "198.18.0.1:80", WORKLOADS[0], [9, 10, 11], [2, 1, 1], "closed-loop", None, 30,
                            "/w/o.json", pending=4)
        groups = profile_toml.loads(text)["traffic_groups"]
        self.assertEqual([(g["name"], g["threads"], g["connections_per_thread"], g["max_pending_per_connection"],
                           g["traffic_policy"]) for g in groups],
                         [("bench-1", [9], 2, 4, dict(type="closed-loop")),
                          ("bench-2", [10, 11], 1, 4, dict(type="closed-loop"))])
        self.assertTrue(all(g["protocol_config"] == dict(method="GET", path="/a?x=1") and g["target"] == "198.18.0.1:80"
                            for g in groups))
        # the same count on every thread is one group of the experiment's name
        same = profile_toml.loads(load.profile("bench", "t:1", WORKLOADS[0], [9, 10], [3, 3], "closed-loop", None, 1,
                                               "o"))["traffic_groups"]
        self.assertEqual([(g["name"], g["threads"], g["connections_per_thread"]) for g in same],
                         [("bench", [9, 10], 3)])
        # an open loop's connections are alike on every thread
        with self.assertRaisesRegex(ValueError, "alike on every thread"):
            load.profile("bench", "t:1", WORKLOADS[0], [9, 10], [2, 1], "poisson", 450, 1, "o")
        for threads, connections in (([9, 10], [1]), ([9], [0]), ([], 1), ([9], 1.5)):
            with self.subTest(threads=threads, connections=connections), self.assertRaises(ValueError):
                load.profile("bench", "t:1", WORKLOADS[0], threads, connections, "closed-loop", None, 1, "o")

    def test_point_connections(self):
        self.assertEqual([load.point_connections(c, 1) for c, in ((1,), (8,), (128,))], [(1, 1), (8, 1), (128, 1)])
        # as many requests in flight on each connection as the concurrency allows
        self.assertEqual([load.point_connections(c, 4) for c, in ((1,), (8,), (32,), (128,))],
                         [(1, 1), (2, 4), (8, 4), (32, 4)])
        self.assertEqual(load.point_connections(2, 4), (1, 2))
        with self.assertRaisesRegex(ValueError, "does not divide"):
            load.point_connections(6, 4)
        with self.assertRaisesRegex(ValueError, "does not divide"):
            load.point_connections(0, 4)

    def test_open_loop_sizing(self):
        closed = [dict(window="w-1", concurrency=1, throughput_rps=100.0, mean_us=10.0),
                  dict(window="w-8", concurrency=8, throughput_rps=900.0, mean_us=21000.0),
                  dict(window="w-32", concurrency=32, throughput_rps=400.0, mean_us=5.0)]
        # the lowest concurrency that reached the rate: 4 x 450/s x 21 ms = 37.8, 10 on each of 4 threads
        self.assertEqual(load.open_loop_sizing(450.0, closed, 32, 4),
                         dict(offered_rps=450.0, reference=closed[1], in_flight=450.0 * 21000.0 / 1e6, headroom=4,
                              minimum=32, threads=4, pending=1, connections_per_thread=10, connections=40))
        self.assertEqual(load.open_loop_sizing(50.0, closed, 32, 4)["reference"], closed[0])
        # at least the minimum
        sizing = load.open_loop_sizing(450.0, [dict(closed[1], mean_us=1000.0)], 32, 4)
        self.assertEqual((sizing["connections_per_thread"], sizing["connections"]), (8, 32))
        # room for 4 x 37.8 requests on connections of 4 each: 3 on each of 4 threads
        sizing = load.open_loop_sizing(450.0, closed, 32, 4, pending=4)
        self.assertEqual((sizing["pending"], sizing["connections_per_thread"], sizing["connections"]), (4, 3, 12))
        sizing = load.open_loop_sizing(450.0, [dict(closed[1], mean_us=1000.0)], 32, 4, pending=4)
        self.assertEqual((sizing["connections_per_thread"], sizing["connections"]), (2, 8))
        with self.assertRaisesRegex(ValueError, "reached the offered rate 901"):
            load.open_loop_sizing(901.0, closed, 32, 4)
        with self.assertRaisesRegex(ValueError, "w-8: no mean latency"):
            load.open_loop_sizing(450.0, [dict(closed[1], mean_us=0.0)], 32, 4)

    def test_budget(self):
        self.assertEqual(load.seconds(2), 2 * 5 * (10 + 30 + 2 * 20))
        self.assertEqual(load.settings(), dict(warmup=10, window=30, repeats=1, open_loop_rps={}))
        # a warmup and 3 windows of each of 2 x 5 points and 2 fixed-rate ones
        self.assertEqual(load.seconds(2, repeats=3, fixed=2), 12 * (10 + 20 + 3 * (30 + 20)))
        self.assertEqual(load.settings(3, dict(id=15403, and00=4758.5)),
                         dict(warmup=10, window=30, repeats=3, open_loop_rps=dict(id=15403.0, and00=4758.5)))
        for repeats in (0, 11, True, "3", 2.0):
            with self.subTest(repeats=repeats), self.assertRaisesRegex(ValueError, "an integer from 1 to 10"):
                load.settings(repeats)
        for rates in ({"id": 0}, {"id": -1.0}, {"id": float("nan")}, {"id": float("inf")}, {"id": True},
                      {"id": "5"}, {"": 5.0}, {3: 5.0}):
            with self.subTest(rates=rates), self.assertRaisesRegex(ValueError, "positive finite rate"):
                load.settings(1, rates)

    def test_budget_of_more_repetitions_at_a_concurrency(self):
        self.assertEqual(load.CLOSED_LOOP_CONCURRENCIES, (1, 8, 32, 128))
        # without any, as before
        self.assertEqual(load.seconds(2, repeats=3, fixed=2, at={}), load.seconds(2, repeats=3, fixed=2))
        self.assertEqual(load.settings(3, None, {}), load.settings(3))
        self.assertNotIn("repeats_at", load.settings(3))
        # 8 windows at closed-loop concurrency 8, 3 at every other point (the open loop's 32 too)
        # and the fixed-rate ones: a warmup each of 12 points, 2 x (3 + 8 + 3 + 3 + 3) + 2 x 3 windows
        self.assertEqual(load.seconds(2, repeats=3, fixed=2, at={8: 8}), 12 * (10 + 20) + 46 * (30 + 20))
        self.assertEqual(load.seconds(1, at={1: 2, 128: 10}), 5 * (10 + 20) + (2 + 1 + 1 + 10 + 1) * (30 + 20))
        self.assertEqual(load.settings(3, dict(id=15403), {128: 2, 8: 8}),
                         dict(warmup=10, window=30, repeats=3, open_loop_rps=dict(id=15403.0),
                              repeats_at={"8": 8, "128": 2}))
        for at in ({16: 2}, {0: 2}, {8: 0}, {8: 11}, {"8": 2}, {8.0: 2}, {8: True}, {True: 2}, {8: "2"}):
            for call in (lambda: load.settings(1, None, at), lambda: load.seconds(2, at=at)):
                with self.subTest(at=at), self.assertRaisesRegex(
                        ValueError, "a closed-loop concurrency of the sweep \\(1, 8, 32, 128\\) and an integer "
                                    "from 1 to 10 each"):
                    call()


    def test_the_runs_own_closed_loop_concurrencies(self):
        # without, the sweep's own; the run's replace them, the Poisson point still after them
        self.assertEqual(load.concurrencies(), load.CLOSED_LOOP_CONCURRENCIES)
        self.assertEqual(load.concurrencies(()), load.CLOSED_LOOP_CONCURRENCIES)
        self.assertEqual(load.sweep_points(), load.SWEEP)
        self.assertEqual(load.sweep_points([1, 8, 32, 128, 256]), (*load.SWEEP[:4], ("closed-loop", 256),
                                                                    load.SWEEP[4]))
        for bad in ([8, 1], [1, 1], [0, 8], [1, 8.0], [True], ["8"]):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "ascending order, each once"):
                load.concurrencies(bad)
        # the settings carry them only if given, and repeats at them
        self.assertEqual(load.settings(3, None, {}, ()), load.settings(3))
        self.assertEqual(load.settings(3, None, {256: 2, 8: 8}, (1, 8, 32, 128, 256)),
                         dict(load.settings(3), repeats_at={"8": 8, "256": 2}, concurrencies=[1, 8, 32, 128, 256]))
        with self.assertRaisesRegex(ValueError, "a closed-loop concurrency of the sweep \\(1, 8, 32, 128\\)"):
            load.settings(1, None, {256: 2})
        with self.assertRaisesRegex(ValueError, "a closed-loop concurrency of the sweep \\(1, 8\\)"):
            load.settings(1, None, {32: 2}, (1, 8))
        # the budget counts every point and window: 2 x 6 points and the fixed one, 3 windows each but 8 at
        # concurrency 8
        self.assertEqual(load.seconds(2, repeats=3, fixed=1, at={8: 8}, closed=(1, 8, 32, 128, 256)),
                         13 * (10 + 20) + (2 * (3 + 8 + 3 + 3 + 3 + 3) + 3) * (30 + 20))
        self.assertEqual(load.seconds(2, repeats=3, fixed=1, closed=()), load.seconds(2, repeats=3, fixed=1))
        # 256 connections over 7 load threads: as evenly as they go, two traffic groups
        threads = load.load_threads(list(range(9, 16)), 256, "bench")
        self.assertEqual(threads["connections_per_thread"], [37, 37, 37, 37, 36, 36, 36])
        self.assertEqual(threads["groups"], [dict(name="bench-1", threads=[9, 10, 11, 12], connections_per_thread=37),
                                             dict(name="bench-2", threads=[13, 14, 15], connections_per_thread=36)])

    def test_the_fixed_rate_connections_and_points_settings(self):
        self.assertEqual(load.settings(3, dict(id=1.0), connections=105),
                         dict(load.settings(3, dict(id=1.0)), open_loop_connections=105))
        self.assertEqual(load.settings(3, dict(id=1.0), connections=42, points="fixed"),
                         dict(load.settings(3, dict(id=1.0)), open_loop_connections=42, points="fixed"))
        self.assertFalse({"open_loop_connections", "points", "concurrencies"} & set(load.settings(3, dict(id=1.0))))
        for rates, connections in ((None, 10), (dict(id=1.0), 0), (dict(id=1.0), 1.0), (dict(id=1.0), True)):
            with self.subTest(rates=rates, connections=connections), \
                    self.assertRaisesRegex(ValueError, "a positive integer, for fixed open-loop rates"):
                load.settings(1, rates, connections=connections)
        for rates, connections, points in ((dict(id=1.0), None, "fixed"), (dict(id=1.0), 4, "peak")):
            with self.subTest(points=points), self.assertRaisesRegex(ValueError, "with fixed open-loop rates and "
                                                                                 "connections"):
                load.settings(1, rates, connections=connections, points=points)
        # only the fixed-rate windows: a warmup and 3 windows of each of 2 fixed-rate points
        self.assertEqual(load.seconds(2, repeats=3, fixed=2, points="fixed"), 2 * (10 + 20) + 6 * (30 + 20))

    def test_forced_sizing(self):
        little = load.open_loop_sizing(450.0, [dict(window="w-8", concurrency=8, throughput_rps=900.0,
                                                    mean_us=21000.0)], 32, 7)
        self.assertEqual(little["connections"], 42)
        # 105 over 7 threads: 15 each, not short of little's 42
        self.assertEqual(load.forced_sizing(450.0, 7, 1, 105, little),
                         dict(offered_rps=450.0, forced=105, threads=7, pending=1, connections_per_thread=15,
                              connections=105, little=little, short=False))
        # 40 rounds up to 42: as many as little's
        self.assertEqual({k: v for k, v in load.forced_sizing(450.0, 7, 1, 40, little).items()
                          if k in ("connections_per_thread", "connections", "short")},
                         dict(connections_per_thread=6, connections=42, short=False))
        self.assertTrue(load.forced_sizing(450.0, 7, 1, 35, little)["short"])
        # no Little's-law sizing: none to be short of
        self.assertEqual(load.forced_sizing(450.0, 7, 1, 42, None, "why"),
                         dict(offered_rps=450.0, forced=42, threads=7, pending=1, connections_per_thread=6,
                              connections=42, little=None, short=None, little_unknown="why"))


# ethtool -T of the guest's ethtool (6.14) on data1's host: its mlx5_core ConnectX-5 port (the client VF's
# driver), lo and a tg3 port.
ETHTOOL_MLX5 = """Time stamping parameters for data1:
Capabilities:
\thardware-transmit
\thardware-receive
\tsoftware-receive
\tsoftware-system-clock
\thardware-raw-clock
PTP Hardware Clock: 5
Hardware Transmit Timestamp Modes:
\toff
\ton
Hardware Receive Filter Modes:
\tnone
\tall
"""
ETHTOOL_LO = """Time stamping parameters for lo:
Capabilities:
\tsoftware-transmit
\tsoftware-receive
\tsoftware-system-clock
PTP Hardware Clock: none
Hardware Transmit Timestamp Modes: none
Hardware Receive Filter Modes: none
"""
ETHTOOL_TG3 = """Time stamping parameters for eno1:
Capabilities:
\thardware-transmit
\tsoftware-transmit
\thardware-receive
\tsoftware-receive
\tsoftware-system-clock
\thardware-raw-clock
PTP Hardware Clock: 0
Hardware Transmit Timestamp Modes:
\toff
\ton
Hardware Receive Filter Modes:
\tnone
\tptpv1-l4-event
\tptpv2-l4-event
\tptpv2-l2-event
"""


def ethtool_of(text, interface):
    """ethtool -T output `text` of another interface, as of `interface`."""
    return text.replace(text.splitlines()[0], f"Time stamping parameters for {interface}:")


class TimestampsTest(unittest.TestCase):
    """Xylem's client timestamps (6687195): the profile's `timestamps`, the breakdown and hwstamp_ctl's output."""

    def test_profiles_take_the_timestamps(self):
        for timestamps, expected in ((None, None), ("kernel", "kernel"), (dict(hardware="ens5"), dict(hardware="ens5"))):
            text = load.profile("bench", "t:1", WORKLOADS[0], [9, 10], [2, 1], "closed-loop", None, 1, "o",
                                timestamps=timestamps)
            groups = profile_toml.loads(text)["traffic_groups"]
            self.assertEqual([g.get("timestamps") for g in groups], [expected] * 2)
            # Xylem 1a3225f's wait for TX timestamps and the drain outlasting it are the profile's own
            experiment = profile_toml.loads(text)["experiment"]
            self.assertEqual((experiment.get("tx_timestamp_timeout"), experiment.get("drain_timeout")),
                             (None, None) if timestamps is None else ("10ms", "1000ms"))
            # Xylem's validity checks stay on: kernel_split fails a run of timestamps that split nothing
            self.assertNotIn("validity", profile_toml.loads(text))
        self.assertIn('timestamps = { hardware = "ens5" }\n', load.profile(
            "bench", "t:1", WORKLOADS[0], [9], 1, "closed-loop", None, 1, "o", timestamps=dict(hardware="ens5")))
        self.assertEqual(load.settings(1, timestamps="hardware"), dict(load.settings(), client_timestamps="hardware"))
        self.assertNotIn("client_timestamps", load.settings())
        with self.assertRaisesRegex(ValueError, "client timestamps 'nic': one of \\['hardware', 'kernel'\\]"):
            load.settings(1, timestamps="nic")
        self.assertEqual(load.timestamp_timeouts(), dict(tx_timestamp_timeout_ms=10, drain_timeout_ms=1000))
        # a drain that does not outlast the wait for TX timestamps fails the plan (its settings) and the profile
        for tx, drain in ((1000, 1000), (2000, 1000), (0, 1000), (10, 1.5), ("10ms", 1000)):
            with self.subTest(tx=tx, drain=drain), patch.object(load, "TX_TIMESTAMP_TIMEOUT_MS", tx), \
                    patch.object(load, "DRAIN_TIMEOUT_MS", drain):
                message = (f"Xylem's drain_timeout {drain!r} ms must outlast its tx_timestamp_timeout {tx!r} ms "
                           "\\(positive integers\\)")
                with self.assertRaisesRegex(ValueError, message):
                    load.settings(1, timestamps="kernel")
                with self.assertRaisesRegex(ValueError, message):
                    load.profile("bench", "t:1", WORKLOADS[0], [9], 1, "closed-loop", None, 1, "o", timestamps="kernel")
                # without timestamps neither is Xylem's to use
                self.assertNotIn("drain_timeout", load.profile("bench", "t:1", WORKLOADS[0], [9], 1, "closed-loop",
                                                               None, 1, "o"))
                self.assertNotIn("client_timestamps", load.settings(1))
        # reading the capabilities and switching hardware timestamps on and back is budgeted
        self.assertEqual(load.seconds(2, timestamps="hardware"), load.seconds(2) + 10 + 4 * 10)
        self.assertEqual(load.seconds(2, timestamps="kernel"), load.seconds(2) + 10)

    def test_breakdown(self):
        found = load.breakdown(with_breakdown(result()), "hardware")
        self.assertEqual(found, {"groups": {"bench": BREAKDOWN}, "global": BREAKDOWN})
        self.assertIsNone(load.unsplit(found, "hardware"))
        # only the parts' and the missing splits' fields Xylem documents are kept
        extra = dict(BREAKDOWN, clock="kernel_software", host_stack_us=dict(part(6.0, 12.0), other=1))
        self.assertEqual(load.breakdown(with_breakdown(result(), extra), "kernel")["global"]["host_stack_us"],
                         part(6.0, 12.0))
        # missing, or a part or the missing splits not Xylem's shape, it fails
        for value, message in ((result(), "no latency_breakdown of group bench"),
                               (with_breakdown(result(), dict(BREAKDOWN, service_us=dict(p50_us=1))), "service_us"),
                               (with_breakdown(result(), {k: v for k, v in BREAKDOWN.items()
                                                          if k != "kernel_split_missing"}),
                                "group bench: kernel_split_missing None is not counts of \\['tx', 'rx', "
                                "'clock_mismatch'\\]"),
                               (with_breakdown(result(), dict(BREAKDOWN, kernel_split_missing=dict(tx=0, rx=0))),
                                "kernel_split_missing"),
                               (with_breakdown(result(), dict(BREAKDOWN, kernel_split_missing=dict(
                                   tx=0, rx=0, clock_mismatch=0, other=0))), "kernel_split_missing"),
                               (with_breakdown(result(), dict(BREAKDOWN, kernel_split_missing=dict(
                                   tx=-1, rx=0, clock_mismatch=0))), "kernel_split_missing"),
                               (with_breakdown(result(), dict(BREAKDOWN, kernel_split_missing=dict(
                                   tx=1.0, rx=0, clock_mismatch=0))), "kernel_split_missing"),
                               # a clock of every latency's yet one unsplit: Xylem 1a3225f measures that one in
                               # cycles and reports "mixed", so this contradicts itself
                               (with_breakdown(result(), dict(BREAKDOWN, kernel_split_count=9, kernel_split_missing=dict(
                                   tx=1, rx=0, clock_mismatch=0), user_round_trip_us=round_trip(9))),
                                "group bench: clock 'nic_hardware' contradicts kernel_split_count 9 of 10 and "
                                "kernel_split_missing \\{'tx': 1, 'rx': 0, 'clock_mismatch': 0\\}"),
                               (with_breakdown(result(), dict(BREAKDOWN, clock="kernel_software", kernel_split_count=0,
                                                              user_round_trip_us=None)),
                                "clock 'kernel_software' contradicts kernel_split_count 0 of 10"),
                               (with_breakdown(result(), dict(BREAKDOWN, kernel_split_missing=dict(
                                   tx=0, rx=0, clock_mismatch=1))), "clock 'nic_hardware' contradicts"),
                               (with_breakdown(result(), dict(BREAKDOWN, service_us=None)),
                                "clock 'nic_hardware' contradicts kernel_split_count 10 of None")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                load.breakdown(value, "hardware")
        # Xylem 0ded393's user-space round trip: kept per group and globally where requests split, null where none did
        self.assertEqual(found["groups"]["bench"]["user_round_trip_us"], round_trip())
        self.assertEqual(found["global"]["user_round_trip_us"], round_trip())
        self.assertEqual(load.breakdown(with_breakdown(result(), dict(
            BREAKDOWN, user_round_trip_us=dict(round_trip(), other=1))), "hardware")["global"]["user_round_trip_us"],
                         round_trip())
        self.assertIsNone(load.breakdown(with_breakdown(result(), UNSPLIT), "kernel")["global"]["user_round_trip_us"])
        # without it, or of other requests than the split ones, it fails, in any scope
        without = {k: v for k, v in BREAKDOWN.items() if k != "user_round_trip_us"}
        global_short = with_breakdown(result())
        global_short["global"]["latency_breakdown"] = dict(BREAKDOWN, user_round_trip_us=round_trip(9))
        for value, message in (
                (with_breakdown(result(), without),
                 "latency_breakdown of group bench has no \\['user_round_trip_us'\\] "
                 "\\(Xylem's output of timestamps 'hardware'\\)"),
                (with_breakdown(result(), {k: v for k, v in UNSPLIT.items() if k != "user_round_trip_us"}),
                 "group bench has no \\['user_round_trip_us'\\]"),
                (with_breakdown(result(), dict(BREAKDOWN, user_round_trip_us=round_trip(9))),
                 "latency_breakdown of group bench: user_round_trip_us of 9 samples is not of the kernel_split_count "
                 "10 split requests"),
                (with_breakdown(result(), dict(BREAKDOWN, user_round_trip_us=round_trip(11))), "of 11 samples"),
                (with_breakdown(result(), dict(BREAKDOWN, user_round_trip_us=None)),
                 "user_round_trip_us of None samples is not of the kernel_split_count 10"),
                (with_breakdown(result(), dict(UNSPLIT, user_round_trip_us=round_trip(0))),
                 "user_round_trip_us of 0 samples is not of the kernel_split_count 0"),
                (with_breakdown(result(), dict(BREAKDOWN, user_round_trip_us=dict(p50_us=1))), "user_round_trip_us"),
                (global_short, "latency_breakdown of the run: user_round_trip_us of 9 samples")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                load.breakdown(value, "hardware")
        # splitting no latency, or some on another clock, is wrong, with the counts of why
        for value, timestamps, message in (
                (UNSPLIT, "kernel", "the run's latency_breakdown splits no latency with timestamps 'kernel' "
                 "(kernel_split_count 0 of 10; without, no TX timestamp 10 (within tx_timestamp_timeout 10 ms), "
                 "no RX timestamp 0, clock mismatch 0; no ['host_stack_us', 'network_server_us', "
                 "'user_round_trip_us'])"),
                (dict(UNSPLIT, kernel_split_missing=dict(tx=0, rx=10, clock_mismatch=0)), "hardware",
                 "(kernel_split_count 0 of 10; without, no TX timestamp 0, no RX timestamp 10, clock mismatch 0; "),
                # mt-105 (b) before Xylem 1a3225f; since, the TX timestamps of 3 came later than the wait
                (dict(BREAKDOWN, clock="mixed", kernel_split_count=7, kernel_split_missing=dict(
                    tx=3, rx=0, clock_mismatch=0), user_round_trip_us=round_trip(7)), "hardware",
                 "the run's latency_breakdown is of clock 'mixed', not 'nic_hardware' of timestamps 'hardware' "
                 "(kernel_split_count 7 of 10; without, no TX timestamp 3 (within tx_timestamp_timeout 10 ms), "
                 "no RX timestamp 0, clock mismatch 0)"),
                # one of 10 alone is as wrong
                (dict(BREAKDOWN, clock="mixed", kernel_split_count=9, kernel_split_missing=dict(
                    tx=1, rx=0, clock_mismatch=0), user_round_trip_us=round_trip(9)), "kernel",
                 "is of clock 'mixed', not 'kernel_software' of timestamps 'kernel' (kernel_split_count 9 of 10; "
                 "without, no TX timestamp 1 (within tx_timestamp_timeout 10 ms), no RX timestamp 0"),
                (BREAKDOWN, "kernel", "is of clock 'nic_hardware', not 'kernel_software' of timestamps 'kernel'")):
            with self.subTest(message=message):
                found = load.breakdown(with_breakdown(result(), value), timestamps)
                self.assertEqual(found["global"]["kernel_split_missing"], value["kernel_split_missing"])
                self.assertIn(message, load.unsplit(found, timestamps))

    def test_ethtool_timestamping_capabilities(self):
        self.assertEqual(load.timestamping(ETHTOOL_MLX5, "data1"), ["hardware-transmit", "hardware-receive",
                                                                     "software-receive", "software-system-clock",
                                                                     "hardware-raw-clock"])
        self.assertEqual(load.timestamping(ETHTOOL_LO, "lo"), ["software-transmit", "software-receive",
                                                               "software-system-clock"])
        self.assertEqual(len(load.timestamping(ETHTOOL_TG3, "eno1")), 6)
        self.assertEqual(load.timestamping(ethtool_of(ETHTOOL_TG3, "ens5"), "ens5"), load.timestamping(ETHTOOL_TG3,
                                                                                                       "eno1"))
        # none listed is readable
        self.assertEqual(load.timestamping("Time stamping parameters for x:\nCapabilities:\nPTP Hardware Clock: none\n",
                                           "x"), [])
        lines = ETHTOOL_MLX5.splitlines(keepends=True)
        for text, message in ((ETHTOOL_MLX5, "names no capabilities of ens5"),
                              ("", "names no capabilities of data1"),
                              ("netlink error: Operation not supported\n", "names no capabilities of data1"),
                              ("".join(lines[1:]), "names no capabilities of data1"),
                              ("".join(lines[:2] + lines[5:]).replace("PTP", "Hardware"), "after the capabilities"),
                              ("".join(lines[:5]), "no PTP Hardware Clock"),
                              (ETHTOOL_MLX5.replace("\thardware-receive", "    hardware-receive"),
                               "unreadable capability"),
                              (ETHTOOL_MLX5.replace("\thardware-receive", "\thardware-receive (x)"),
                               "unreadable capability"),
                              (ETHTOOL_MLX5.replace("\thardware-receive", "\tHardware_Receive"),
                               "unreadable capability")):
            with self.subTest(message=message, text=text[:40]), self.assertRaisesRegex(ValueError, message):
                load.timestamping(text, "ens5" if text is ETHTOOL_MLX5 else "data1")

    def test_hwstamp_ctl_output(self):
        text = "current settings:\ntx_type 0\nrx_filter 0\nnew settings:\ntx_type 1\nrx_filter 1\n"
        self.assertEqual(load.hwstamp_settings(text, "current settings"), (0, 0))
        self.assertEqual(load.hwstamp_settings(text, "new settings"), (1, 1))
        with self.assertRaisesRegex(ValueError, "names no new settings"):
            load.hwstamp_settings("current settings:\ntx_type 0\nrx_filter 0\n", "new settings")


class JudgeTest(unittest.TestCase):
    def test_summary(self):
        run = load.summary(late(), "group")
        self.assertEqual((run["verdict"], run["throughput_rps"], run["p999_us"], run["mean_us"], run["requests"]["sent"],
                          run["dispatch"], run["send_lag"]), ("invalid_run", 400.0, 3, 1.5, 10, "group", SEND_LAG))
        self.assertEqual(load.loop(result()), (START / 1e6, END / 1e6))
        # Xylem leaves out a traffic group without requests
        run = load.summary(dict(result(sent=0, completed=0, throughput=0), traffic_groups=[]), "group")
        self.assertIsNone(run["dispatch"])
        self.assertEqual(load.summary(result(), "connection")["worker_threads"], WORKER_THREADS)
        # Xylem 8597913's, verbatim, and 5fe14e8's reading thread with its NIC receive drops beside the others
        for thread in (CLOSED_LOOP_THREAD, OPEN_LOOP_THREAD):
            value = dict(result(), worker_threads=[thread, dict(thread, thread_id=43)])
            self.assertEqual(load.summary(value, "connection")["worker_threads"], value["worker_threads"])
        for thread in (NTCP_READING_THREAD, NTCP_UNMEASURED_THREAD):
            value = dict(result(), worker_threads=[thread, dict(CLOSED_LOOP_THREAD, thread_id=43)])
            self.assertEqual(load.summary(value, "connection")["worker_threads"], value["worker_threads"])
        # a profile of two traffic groups (an uneven split): both, or one of them, of its dispatch
        two = result()
        two["traffic_groups"] = [dict(name="bench-1", dispatch="connection"), dict(name="bench-2", dispatch="connection")]
        self.assertEqual(load.summary(two, "connection", 2)["dispatch"], "connection")
        self.assertEqual(load.summary(result(), "connection", 2)["dispatch"], "connection")
        with self.assertRaisesRegex(ValueError, "invalid traffic_groups"):
            load.summary(two, "connection")
        two["traffic_groups"][1]["dispatch"] = "group"
        with self.assertRaisesRegex(ValueError, "dispatch 'group', not the profile's 'connection'"):
            load.summary(two, "connection", 2)

    def test_arrival(self):
        run = load.summary(late(), "group")
        self.assertEqual(load.arrival(run, 450.0), arrival(late()))
        self.assertEqual(load.arrival(run, 450.0)["late_fraction"], 0.5)
        run = load.summary(result(sent=0, completed=0, throughput=0, dispatch="group"), "group")
        self.assertEqual((load.arrival(run, 450.0)["late_fraction"], load.arrival(run, 450.0)["unsent_fraction"]),
                         (None, None))
        run = load.summary(result(sent=6, unsent=4, dispatch="group"), "group")
        self.assertEqual(load.arrival(run, 200.0)["unsent_fraction"], 0.4)

    def test_invalid_results(self):
        changes = (("no verdict", lambda r: r.pop("verdict")),
                   ("unknown verdict", lambda r: r.update(verdict="fine")),
                   ("no validity", lambda r: r.pop("validity")),
                   ("no thresholds", lambda r: r.pop("thresholds")),
                   ("validity not a list", lambda r: r.update(validity={})),
                   ("check without ok", lambda r: r.update(validity=[dict(check="unsent")])),
                   ("check without name", lambda r: r.update(validity=[dict(ok=True)])),
                   ("pass with a failed check", lambda r: r.update(validity=[LATE])),
                   ("invalid without a failed check", lambda r: r.update(verdict="invalid_run")),
                   ("failed threshold, pass", lambda r: r.update(thresholds=[dict(metric="m", expression="e",
                                                                                   ok=False)])),
                   ("boolean count", lambda r: r["global"]["requests"].update(failed=False)),
                   ("missing latency", lambda r: r["global"].pop("latency")),
                   ("missing mean latency", lambda r: r["global"]["latency"].pop("mean_us")),
                   ("missing sent", lambda r: r["global"]["requests"].pop("sent")),
                   ("missing late sends", lambda r: r["global"]["requests"].pop("late_sends")),
                   ("negative unsent", lambda r: r["global"]["requests"].update(unsent=-1)),
                   ("integer unsent_capped", lambda r: r["global"]["requests"].update(unsent_capped=0)),
                   ("missing send lag", lambda r: r["global"].pop("send_lag")),
                   ("missing traffic groups", lambda r: r.pop("traffic_groups")),
                   ("no traffic group, completions", lambda r: r.update(traffic_groups=[])),
                   ("more traffic groups than the profile's",
                    lambda r: r["traffic_groups"].append(r["traffic_groups"][0])),
                   ("missing dispatch", lambda r: r["traffic_groups"][0].pop("dispatch")),
                   ("another dispatch", lambda r: r["traffic_groups"][0].update(dispatch="group")),
                   ("missing worker threads", lambda r: r.pop("worker_threads")),
                   ("no worker thread", lambda r: r.update(worker_threads=[])),
                   ("worker threads not a list", lambda r: r.update(worker_threads={})),
                   ("worker thread not a dict", lambda r: r.update(worker_threads=[11])),
                   ("boolean thread id", lambda r: r.update(worker_threads=[dict(WORKER_THREADS[0], thread_id=True)])),
                   ("negative thread id", lambda r: r.update(worker_threads=[dict(WORKER_THREADS[0], thread_id=-1)])),
                   ("missing memory policy", lambda r: r.update(worker_threads=[
                       dict(thread_id=11, memory_nodes=[1])])),
                   ("empty memory policy", lambda r: r.update(worker_threads=[
                       dict(WORKER_THREADS[0], memory_policy="")])),
                   ("memory nodes not a list", lambda r: r.update(worker_threads=[
                       dict(WORKER_THREADS[0], memory_nodes=1)])),
                   ("string memory node", lambda r: r.update(worker_threads=[
                       dict(WORKER_THREADS[0], memory_nodes=["1"])])),
                   ("missing thread id", lambda r: r.update(worker_threads=[
                       dict(memory_policy="bind", memory_nodes=[1])])),
                   ("missing memory nodes", lambda r: r.update(worker_threads=[
                       dict(thread_id=11, memory_policy="bind")])),
                   ("8597913 thread without memory policy", lambda r: r.update(worker_threads=[
                       {key: value for key, value in OPEN_LOOP_THREAD.items() if key != "memory_policy"}])),
                   ("8597913 thread of a null thread id", lambda r: r.update(worker_threads=[
                       dict(CLOSED_LOOP_THREAD, thread_id=None)])),
                   # Xylem before 8597913 (or off Linux) reports neither; both are required
                   ("8a6f884 thread", lambda r: r.update(worker_threads=[
                       {key: value for key, value in CLOSED_LOOP_THREAD.items() if key not in load.WINDOW_SCHEDSTAT}])),
                   ("missing run", lambda r: r.update(worker_threads=[
                       {key: value for key, value in WORKER_THREADS[0].items() if key != "window_run_ns"}])),
                   ("missing wait", lambda r: r.update(worker_threads=[
                       {key: value for key, value in OPEN_LOOP_THREAD.items() if key != "window_wait_ns"}])),
                   ("null wait", lambda r: r.update(worker_threads=[dict(WORKER_THREADS[0], window_wait_ns=None)])),
                   ("negative run", lambda r: r.update(worker_threads=[dict(WORKER_THREADS[0], window_run_ns=-1)])),
                   ("float wait", lambda r: r.update(worker_threads=[dict(WORKER_THREADS[0], window_wait_ns=1.5)])),
                   ("boolean run", lambda r: r.update(worker_threads=[dict(WORKER_THREADS[0], window_run_ns=True)])))
        for description, change in changes:
            with self.subTest(change=description):
                value = result()
                change(value)
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    load.summary(value, "connection")

    def test_issues(self):
        self.assertEqual(load.issues(0, load.summary(result(), "connection"), False), [])
        # an open loop's failed arrival checks are its deviation, not issues
        run = load.summary(late(validity=[UNSENT, LATE]), "group")
        self.assertEqual(load.issues(3, run, True), [])
        self.assertEqual(load.deviation_checks(run, True), [UNSENT, LATE])
        # but a closed loop's (Xylem checks none) and any other failed check are
        self.assertEqual(load.deviation_checks(run, False), [])
        found = load.issues(3, run, False)
        self.assertEqual([kind for kind, _ in found], ["validity", "validity"])
        self.assertIn("late_sends{group=g}: 5 of 10 sends", found[1][1])
        bogus = dict(LATE, check="bogus", reason=None)
        run = load.summary(late(validity=[bogus, LATE]), "group")
        self.assertEqual(load.issues(3, run, True), [("validity", "invalid run: bogus{group=g}: observed 0.5, "
                                                                  "limit 0.01")])
        self.assertEqual(load.deviation_checks(run, True), [LATE])
        # the exit status must be the verdict's
        found = load.issues(0, load.summary(late(), "group"), True)
        self.assertEqual(found, [("exit", "xylem exited with status 0")])
        found = load.issues(3, load.summary(late(timed_out=1), "group"), True)
        self.assertEqual([kind for kind, _ in found], ["requests"])
        found = load.issues(2, load.summary(result(verdict="thresholds_failed", thresholds=[
            dict(metric="latency", group=None, expression="p99 < 1ms", field="latency.p99_us", observed=5000.0,
                 ok=False)]), "connection"), False)
        self.assertEqual(found, [("threshold", "threshold failed: latency: p99 < 1ms (observed 5000.0)")])
        found = load.issues(0, load.summary(result(throughput=0, completed=0), "connection"), False)
        self.assertEqual([kind for kind, _ in found], ["requests", "throughput"])
        # Xylem 8a6f884's own failures: a default threshold of the requests that timed out, exit 2
        run = load.summary(result(verdict="thresholds_failed", thresholds=[TIMED_OUT], timed_out=8), "connection")
        self.assertEqual(load.issues(2, run, False), [
            ("threshold", "threshold failed: requests.timed_out: <= 0 (observed 8.0)"),
            ("requests", "errors 0, timed_out 8, failed 0, completed 10")])
        # and lost connections, exit 3, of an open loop too: no deviation
        for open_loop, dispatch in ((False, "connection"), (True, "group")):
            run = load.summary(result(verdict="invalid_run", validity=[LOST], dispatch=dispatch, failed=8), dispatch)
            self.assertEqual(load.deviation_checks(run, open_loop), [])
            self.assertEqual(load.issues(3, run, open_loop), [
                ("validity", f"invalid run: lost_connections{{group=g}}: {LOST['reason']}"),
                ("requests", "errors 0, timed_out 0, failed 8, completed 10")])
        # whose verdicts are checked as any other's
        for verdict, validity, thresholds, expected in (("pass", [], [TIMED_OUT], "thresholds_failed"),
                                                        ("thresholds_failed", [LOST], [TIMED_OUT], "invalid_run"),
                                                        ("pass", [LOST], [], "invalid_run")):
            with self.subTest(verdict=verdict, validity=validity, thresholds=thresholds), \
                    self.assertRaisesRegex(ValueError, f"contradicts its checks \\('{expected}'\\)"):
                load.summary(result(verdict=verdict, validity=validity, thresholds=thresholds), "connection")
        self.assertEqual(load.describe([("exit", "xylem exited with status 1"), ("throughput", "zero throughput")],
                                       "log"), "xylem exited with status 1: log; zero throughput")


class Hook(load.StackHook):
    def __init__(self, problems=None):
        self.events, self.problems = [], problems or {}

    def begin(self, ctx, window):
        self.events.append(("begin", window))
        return window

    def end(self, ctx, window, state):
        self.events.append(("end", window, state))
        return dict(owners=[dict(accepted=1)]), list(self.problems.get(window, ()))


class SweepTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.runs, self.windows, self.results = [], [], {}
        self.outcomes = {}
        # ethtool -T's (exit status, output) of the client interface
        self.ethtool = (0, ethtool_of(ETHTOOL_TG3, "ens5"))
        self.ctx = SimpleNamespace(work=self.tmp, paths=dict(roots=dict(load=str(self.tmp / "load"))),
                                   case=dict(name="bench-4"), client_interface="ens5",
                                   cpus=dict(peer=[11, 17, 23, 29]), server_address="198.18.0.9",
                                   config=dict(measure=load.settings()), load_hook=None,
                                   client_argv=lambda argv, cpus=None: ["ns", *map(str, cpus or self.ctx.cpus["peer"]),
                                                                        *argv],
                                   record_measure_window=lambda *window: self.windows.append(window),
                                   measure_results=lambda **fields: self.results.update(
                                       json.loads(json.dumps(fields))))

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        """Xylem's run of `name` (<window>-<phase>): outcomes[name] is (exit status, result or None)
        (or with its log after them) or an exception; by default a clean run of the profile's dispatch, its throughput by
        concurrency (an open loop's 400/s); ethtool -T's is self.ethtool."""
        if name == "ethtool-timestamps":
            self.runs.append((name, argv, seconds, None))
            return self.ethtool
        profile = profile_toml.loads(Path(argv[argv.index("-P") + 1]).read_text())
        self.runs.append((name, argv, seconds, profile))
        group = profile["traffic_groups"][0]
        outcome = self.outcomes.get(name)
        if isinstance(outcome, BaseException):
            raise outcome
        concurrency = sum(len(g["threads"]) * g["connections_per_thread"] * g["max_pending_per_connection"]
                          for g in profile["traffic_groups"])
        code, value, *log = outcome or (0, result(throughput={1: 100.0, 8: 900.0, 128: 200.0}.get(concurrency, 400.0),
                                                  dispatch=group["traffic_policy"].get("dispatch", "connection")))
        if value is not None and "timestamps" in group and outcome is None:
            source = load.KERNEL if group["timestamps"] == load.KERNEL else load.HARDWARE
            value = with_breakdown(value, dict(BREAKDOWN, clock=load.TIMESTAMP_CLOCK[source]))
        if value is not None:
            Path(profile["output"]["file"]).write_text(json.dumps(value))
        return code, log[0] if log else f"log of {name}"

    def sweep(self, workloads=WORKLOADS):
        with patch.object(load, "bounded", side_effect=self.bounded):
            return load.sweep(self.ctx, "bench", 9308, workloads)

    def test_clean_sweep(self):
        self.assertEqual(self.sweep(), [])
        self.assertEqual([run[0] for run in self.runs],
                         [f"{w}-{p}-{c}-{phase}" for w in "ab" for p, c in load.SWEEP for phase in ("warmup", "window")])
        points = self.results["points"]
        self.assertEqual((len(points), self.results["deviations"], self.results["problems"]), (10, [], []))
        self.assertEqual(self.windows, [(p["window"], START / 1e6, END / 1e6) for p in points])
        for point in points:
            self.assertEqual((point["valid"], point["exit_status"], point["verdict"], point["validity"],
                              point["thresholds"], point["requests"]["sent"]), (True, 0, "pass", [], [], 10))
            # verbatim, Xylem's own
            self.assertEqual(point["worker_threads"], WORKER_THREADS)
            threads = [11] if point["concurrency"] == 1 else [11, 17, 23, 29]
            per_thread = point["connections"] // len(threads)
            self.assertEqual(point["load_threads"], dict(threads=len(threads), cpus=threads,
                                                 connections_per_thread=[per_thread] * len(threads),
                                                 groups=[dict(name="bench", threads=threads,
                                                              connections_per_thread=per_thread)]))
            self.assertNotIn("stack", point)
            # the closed loop's points are as before
            open_loop = {"sizing", "arrival", "deviation", "deviation_checks"}
            if point["mode"] == "closed-loop":
                self.assertFalse(open_loop & set(point))
            else:
                self.assertEqual((point["deviation"], point["deviation_checks"]), (False, []))
                self.assertEqual(point["arrival"], dict(arrival(result(throughput=400.0, dispatch="group")),
                                                        late_fraction=0.0, unsent_fraction=0.0))
                self.assertEqual(point["sizing"], dict(
                    offered_rps=450.0, reference=dict(window=f"{point['query']}-closed-loop-8", concurrency=8,
                                                      throughput_rps=900.0, mean_us=1.5),
                    in_flight=450.0 * 1.5 / 1e6, headroom=4, minimum=32, threads=4, pending=1, connections_per_thread=8,
                    connections=32))
        self.assertEqual([(p["query"], p["mode"], p["concurrency"], p["offered_rate"]) for p in points[:5]],
                         [("a", "closed-loop", 1, None), ("a", "closed-loop", 8, None), ("a", "closed-loop", 32, None),
                          ("a", "closed-loop", 128, None), ("a", "poisson", 32, 450.0)])
        for name, argv, seconds, profile in self.runs:
            group = profile["traffic_groups"][0]
            self.assertEqual(argv[:len(group["threads"]) + 2],
                             ["ns", *map(str, group["threads"]), str(self.tmp / "load/bin/xylem")])
            self.assertEqual((group["target"], group["name"]), ("198.18.0.9:9308", "bench"))
            self.assertEqual(seconds, (10 if name.endswith("warmup") else 30) + load.GRACE_SECONDS)
            self.assertEqual(group["threads"], [11] if "-1-" in name else [11, 17, 23, 29])
        self.assertEqual(self.runs[-1][3]["traffic_groups"][0]["traffic_policy"],
                         dict(type="poisson", rate=450.0, dispatch="group"))
        self.assertTrue(all("dispatch" not in run[3]["traffic_groups"][0]["traffic_policy"]
                            for run in self.runs if "closed-loop" in run[0]))

    def test_several_requests_in_flight_per_connection(self):
        # a workload of 4 streams per connection: concurrency counts requests in flight
        streams = [load.Workload(w.name, "grpc", dict(call="a.B/C"), w.fields, pending=4) for w in WORKLOADS]
        self.assertEqual(self.sweep(streams), [])
        self.assertEqual([run[0] for run in self.runs],
                         [f"{w}-{p}-{c}-{phase}" for w in "ab" for p, c in load.SWEEP for phase in ("warmup", "window")])
        groups = {run[0]: run[3]["traffic_groups"][0] for run in self.runs}
        self.assertEqual([(g["threads"], g["connections_per_thread"], g["max_pending_per_connection"])
                          for name, g in groups.items() if name.startswith("a-") and name.endswith("-window")],
                         [([11], 1, 1), ([11, 17], 1, 4), ([11, 17, 23, 29], 2, 4), ([11, 17, 23, 29], 8, 4),
                          ([11, 17, 23, 29], 2, 4)])
        points = self.results["points"]
        self.assertEqual([(p["window"], p["concurrency"], p["connections"], p["pending"]) for p in points[:5]],
                         [("a-closed-loop-1", 1, 1, 1), ("a-closed-loop-8", 8, 2, 4), ("a-closed-loop-32", 32, 8, 4),
                          ("a-closed-loop-128", 128, 32, 4), ("a-poisson-32", 32, 8, 4)])
        # room for 4 x 450/s x 1.5 us, at least 32 requests: 2 connections of 4 on each of 4 threads
        self.assertEqual({k: points[4]["sizing"][k] for k in ("minimum", "threads", "pending",
                                                              "connections_per_thread", "connections")},
                         dict(minimum=32, threads=4, pending=4, connections_per_thread=2, connections=8))
        self.assertEqual(groups["a-poisson-32-window"]["traffic_policy"],
                         dict(type="poisson", rate=450.0, dispatch="group"))

    def test_a_concurrency_the_requests_per_connection_do_not_divide_is_a_problem(self):
        streams = [load.Workload("a", "grpc", dict(call="a.B/C"), pending=3)]
        problems = self.sweep(streams)
        self.assertEqual(problems, ["a-closed-loop-8 warmup: ValueError: concurrency 8 does not divide over "
                                    "connections of 3 requests in flight"])
        self.assertEqual([p["window"] for p in self.results["points"]], ["a-closed-loop-1"])

    def test_open_loop_connections_cover_its_requests_in_flight(self):
        # 4 x 450/s x 20 ms of the 8-connection closed loop = 36 connections, 9 per thread
        self.outcomes["a-closed-loop-8-window"] = (0, result(throughput=900.0, mean_us=20000.0))
        self.assertEqual(self.sweep(), [])
        point = self.results["points"][4]
        self.assertEqual((point["window"], point["concurrency"], point["sizing"]["connections_per_thread"],
                          point["sizing"]["reference"]["mean_us"]), ("a-poisson-36", 36, 9, 20000.0))
        for name in ("a-poisson-36-warmup", "a-poisson-36-window"):
            group = next(run[3] for run in self.runs if run[0] == name)["traffic_groups"][0]
            self.assertEqual((group["threads"], group["connections_per_thread"], group["traffic_policy"]),
                             ([11, 17, 23, 29], 9, dict(type="poisson", rate=450.0, dispatch="group")))
        self.assertEqual(self.results["points"][9]["window"], "b-poisson-32")

    def test_a_failed_closed_loop_point_is_kept_and_stops_the_sweep(self):
        # Xylem f1d056f passes a run whose requests timed out; 8a6f884 fails its default threshold (exit 2) and
        # invalidates one that lost a connection (exit 3)
        for code, value, diagnostic in (
                (0, result(timed_out=1), "errors 0, timed_out 1, failed 0, completed 10"),
                (2, result(timed_out=1, verdict="thresholds_failed", thresholds=[dict(TIMED_OUT, observed=1.0)]),
                 "threshold failed: requests.timed_out: <= 0 (observed 1.0); errors 0, timed_out 1, failed 0, "
                 "completed 10"),
                (3, result(failed=8, verdict="invalid_run", validity=[LOST]),
                 f"invalid run: lost_connections{{group=g}}: {LOST['reason']}; errors 0, timed_out 0, failed 8, "
                 "completed 10")):
            with self.subTest(code=code):
                self.runs.clear()
                self.results.clear()
                self.outcomes["a-closed-loop-8-window"] = (code, value)
                problems = self.sweep()
                self.assertEqual(problems, [f"a-closed-loop-8 window: {diagnostic}"])
                points = self.results["points"]
                self.assertEqual([(p["window"], p["valid"]) for p in points], [("a-closed-loop-1", True),
                                                                               ("a-closed-loop-8", False)])
                self.assertEqual((points[-1]["exit_status"], points[-1]["verdict"], points[-1]["validity"],
                                  points[-1]["thresholds"], points[-1]["requests"]),
                                 (code, value["verdict"], value["validity"], value["thresholds"],
                                  value["global"]["requests"]))
                self.assertEqual(self.runs[-1][0], "a-closed-loop-8-window")
                self.assertEqual(self.results["problems"], problems)

    def test_an_exit_status_other_than_the_verdicts_fails_the_point(self):
        self.outcomes["a-closed-loop-1-window"] = (3, result())
        problems = self.sweep()
        self.assertEqual(problems, ["a-closed-loop-1 window: xylem exited with status 3: log of a-closed-loop-1-window"])
        self.assertEqual([(p["valid"], p["exit_status"]) for p in self.results["points"]], [(False, 3)])

    def test_a_measured_open_loops_late_sends_are_a_deviation_of_a_valid_point(self):
        for validity in ((dict(UNSENT, ok=True, observed=0.0), LATE), (UNSENT, LATE)):
            with self.subTest(validity=validity):
                self.windows.clear()
                value = late(validity=validity, unsent=4 if validity[0] is UNSENT else 0)
                self.outcomes["a-poisson-32-window"] = (3, value)
                self.assertEqual(self.sweep(), [])
                points = self.results["points"]
                self.assertEqual(len(points), 10)
                self.assertTrue(all(p["valid"] for p in points))
                point = points[4]
                failed = [check for check in validity if not check["ok"]]
                self.assertEqual((point["window"], point["exit_status"], point["verdict"], point["validity"],
                                  point["deviation"], point["deviation_checks"], point["arrival"]),
                                 ("a-poisson-32", 3, "invalid_run", list(validity), True, failed, arrival(value)))
                self.assertFalse(points[9]["deviation"])
                self.assertEqual(self.results["deviations"],
                                 [dict(window="a-poisson-32", kind="arrival", phase="window", checks=failed,
                                       arrival=arrival(value))])
                self.assertEqual(len(self.windows), 10)

    def test_an_open_loop_warmups_late_sends_are_a_deviation(self):
        self.outcomes["b-poisson-32-warmup"] = (3, late())
        self.assertEqual(self.sweep(), [])
        self.assertEqual(len(self.results["points"]), 10)
        self.assertTrue(all(p["valid"] and not p.get("deviation") for p in self.results["points"]))
        self.assertEqual(self.results["deviations"],
                         [dict(window="b-poisson-32", kind="arrival", phase="warmup", checks=[LATE],
                               arrival=arrival(late()))])

    def test_a_deviation_stays_beside_a_later_failure(self):
        self.outcomes["a-poisson-32-window"] = (3, late())
        for failure in ((0, result(failed=2)), (1, None), OSError("cannot launch xylem")):
            with self.subTest(failure=failure):
                self.runs.clear()
                self.results.clear()
                self.outcomes["b-closed-loop-8-window"] = failure
                problems = self.sweep()
                self.assertEqual(len(problems), 1)
                self.assertTrue(problems[0].startswith("b-closed-loop-8 window: "), problems[0])
                self.assertEqual(self.results["problems"], problems)
                self.assertEqual([d["window"] for d in self.results["deviations"]], ["a-poisson-32"])
                self.assertEqual(self.runs[-1][0], "b-closed-loop-8-window")
                kept = [(p["window"], p["valid"]) for p in self.results["points"]]
                self.assertIn(("a-poisson-32", True), kept)
                measured = isinstance(failure, tuple) and failure[1] is not None
                self.assertEqual(kept[-1], ("b-closed-loop-8", False) if measured else ("b-closed-loop-1", True))
        self.assertIn("OSError: cannot launch xylem", problems[0])

    def test_other_open_loop_failures_still_fail_the_point_and_stop_the_sweep(self):
        bogus = dict(LATE, check="bogus")
        for outcome, diagnostic, deviations in (
                ((3, late(timed_out=1)), "a-poisson-32 window: errors 0, timed_out 1, failed 0, completed 10", 1),
                ((0, late()), "a-poisson-32 window: xylem exited with status 0: log of a-poisson-32-window", 1),
                ((3, late(validity=[bogus, LATE])), "a-poisson-32 window: invalid run: bogus{group=g}: 5 of 10", 1),
                ((2, late()), "a-poisson-32 window: xylem exited with status 2: log of a-poisson-32-window", 1),
                ((3, late(validity=[LOST, LATE], failed=8)),
                 "a-poisson-32 window: invalid run: lost_connections{group=g}: the peer ended 8", 1),
                ((3, result(throughput=0, completed=0, dispatch="group", verdict="invalid_run", validity=[LATE])),
                 "a-poisson-32 window: errors 0, timed_out 0, failed 0, completed 0; zero throughput", 1)):
            with self.subTest(outcome=outcome):
                self.runs.clear()
                self.results.clear()
                self.outcomes["a-poisson-32-window"] = outcome
                problems = self.sweep()
                self.assertEqual(len(problems), 1)
                self.assertTrue(problems[0].startswith(diagnostic), problems[0])
                self.assertNotIn("late_sends", problems[0])
                points = self.results["points"]
                self.assertEqual((len(points), points[-1]["valid"], points[-1]["deviation"]), (5, False, True))
                self.assertEqual(len(self.results["deviations"]), deviations)
                self.assertEqual(self.runs[-1][0], "a-poisson-32-window")

    def test_open_loop_warmup_failures_stop_the_sweep(self):
        for outcome, diagnostic in (((3, late(validity=[dict(LATE, check="bogus")])), "invalid run: bogus"),
                                    ((0, late()), "xylem exited with status 0"), ((1, None), "status 1"),
                                    ((3, late(failed=1)), "failed 1")):
            with self.subTest(outcome=outcome):
                self.runs.clear()
                self.results.clear()
                self.outcomes["a-poisson-32-warmup"] = outcome
                problems = self.sweep()
                self.assertEqual(len(problems), 1)
                self.assertTrue(problems[0].startswith("a-poisson-32 warmup: "))
                self.assertIn(diagnostic, problems[0])
                self.assertEqual(len(self.results["points"]), 4)
                self.assertEqual(self.runs[-1][0], "a-poisson-32-warmup")

    def test_a_closed_loops_failed_arrival_check_stops_the_sweep(self):
        self.outcomes["a-closed-loop-8-window"] = (3, result(verdict="invalid_run", validity=[LATE]))
        self.assertEqual(self.sweep(), ["a-closed-loop-8 window: invalid run: late_sends{group=g}: 5 of 10 sends "
                                        "lagged their intended time by more than 100 us"])
        self.assertEqual(self.results["deviations"], [])
        self.assertEqual([p["valid"] for p in self.results["points"]], [True, False])
        self.assertNotIn("deviation", self.results["points"][-1])

    def test_a_run_of_another_dispatch_is_unreadable(self):
        self.outcomes["a-poisson-32-window"] = (0, result(throughput=400.0))
        self.assertEqual(self.sweep(), ["a-poisson-32 window: invalid xylem output: dispatch 'connection', "
                                        "not the profile's 'group'"])
        self.assertEqual((len(self.results["points"]), len(self.windows)), (4, 5))

    def test_unreadable_results_record_no_point(self):
        for name, outcome, diagnostic, windows in (
                ("a-closed-loop-1-window", (0, None), "invalid xylem output", 0),
                ("a-closed-loop-1-window", (2, None), "xylem exited with status 2: log of", 0),
                ("a-closed-loop-1-window", (0, dict(result(), verdict="invalid_run")), "contradicts", 1),
                ("a-closed-loop-1-warmup", (0, dict(result(), validity=None)), "invalid validity", 0)):
            with self.subTest(name=name, outcome=outcome):
                self.windows.clear()
                self.outcomes = {name: outcome}
                problems = self.sweep()
                self.assertEqual(len(problems), 1)
                self.assertIn(diagnostic, problems[0])
                self.assertEqual(self.results["points"], [])
                self.assertEqual(len(self.windows), windows)

    def test_a_failed_connection_setup_is_a_problem_without_a_point(self):
        # Xylem fails a run whose connection closed or outlasted its setup timeout during setup: exit 1,
        # its error on stderr, no JSON
        for name in ("a-closed-loop-8-warmup", "a-closed-loop-8-window", "a-poisson-32-warmup", "a-poisson-32-window"):
            with self.subTest(name=name):
                self.outcomes = {name: (1, None)}
                problems = self.sweep()
                window, phase = name.rsplit("-", 1)
                self.assertEqual(problems, [f"{window} {phase}: xylem exited with status 1: log of {name}"])
                self.assertNotIn(window, [p["window"] for p in self.results["points"]])
                self.assertEqual(self.runs[-1][0], name)

    def test_an_open_loop_group_that_recorded_nothing_fails_its_point(self):
        # Xylem leaves the group out and fails both arrival checks: an invalid run, exit 3; the
        # point's failure is that nothing completed, the failed checks its deviation; Xylem 8a6f884 fails
        # requests_sent too (1921284, 18ade4b), which is no arrival check
        arrival_checks = [dict(NOTHING, check="unsent"), dict(NOTHING, check="late_sends")]
        sent = dict(NOTHING, check="requests_sent", limit=0.0)
        for validity, diagnostic in (
                (arrival_checks, ""),
                ([sent, *arrival_checks], "invalid run: requests_sent{group=g}: the group recorded no requests; ")):
            with self.subTest(validity=validity):
                self.results.clear()
                value = dict(result(throughput=0, sent=0, completed=0, verdict="invalid_run", validity=validity),
                             traffic_groups=[])
                self.outcomes["a-poisson-32-window"] = (3, value)
                self.assertEqual(self.sweep(), [f"a-poisson-32 window: {diagnostic}errors 0, timed_out 0, failed 0, "
                                                "completed 0; zero throughput"])
                point = self.results["points"][-1]
                self.assertEqual((point["window"], point["valid"], point["exit_status"], point["verdict"],
                                  point["deviation_checks"], point["worker_threads"]),
                                 ("a-poisson-32", False, 3, "invalid_run", arrival_checks, WORKER_THREADS))
                self.assertEqual((point["arrival"]["dispatch"], point["arrival"]["late_fraction"],
                                  point["arrival"]["unsent_fraction"]), (None, None, None))
                self.assertEqual([(d["window"], d["checks"]) for d in self.results["deviations"]],
                                 [("a-poisson-32", arrival_checks)])

    def test_one_load_thread_per_peer_cpu(self):
        # 7 peer CPUs (launch/stacks roles: 9-15): every one a load thread from 7 connections on, the
        # connections spread as evenly as they go, one traffic group per count, c the total
        self.ctx.cpus["peer"] = list(range(9, 16))
        self.assertEqual(self.sweep(WORKLOADS[:1]), [])
        points = self.results["points"]
        self.assertEqual([(p["window"], p["connections"], p["load_threads"]["threads"], p["load_threads"]["cpus"],
                           p["load_threads"]["connections_per_thread"]) for p in points],
                         [("a-closed-loop-1", 1, 1, [9], [1]),
                          ("a-closed-loop-8", 8, 7, list(range(9, 16)), [2, 1, 1, 1, 1, 1, 1]),
                          ("a-closed-loop-32", 32, 7, list(range(9, 16)), [5, 5, 5, 5, 4, 4, 4]),
                          ("a-closed-loop-128", 128, 7, list(range(9, 16)), [19, 19, 18, 18, 18, 18, 18]),
                          # the open loop: room for at least 32 requests, 5 connections on each of 7 threads
                          ("a-poisson-35", 35, 7, list(range(9, 16)), [5] * 7)])
        self.assertEqual(points[4]["sizing"]["threads"], 7)
        profiles = {name: profile for name, _, _, profile in self.runs}
        for point in points:
            for phase in ("warmup", "window"):
                name, (argv, profile) = f"{point['window']}-{phase}", next(
                    (run[1], run[3]) for run in self.runs if run[0] == f"{point['window']}-{phase}")
                groups = profile["traffic_groups"]
                # the profile's traffic groups are the point's record
                self.assertEqual([dict(name=g["name"], threads=g["threads"],
                                       connections_per_thread=g["connections_per_thread"]) for g in groups],
                                 point["load_threads"]["groups"], name)
                self.assertEqual(argv[:len(point["load_threads"]["cpus"]) + 1], ["ns", *map(str, point["load_threads"]["cpus"])])
        self.assertEqual([(g["name"], g["threads"], g["connections_per_thread"])
                          for g in profiles["a-closed-loop-32-window"]["traffic_groups"]],
                         [("bench-1", [9, 10, 11, 12], 5), ("bench-2", [13, 14, 15], 4)])
        self.assertEqual(profiles["a-poisson-35-window"]["traffic_groups"][0]["traffic_policy"],
                         dict(type="poisson", rate=450.0, dispatch="group"))

    def test_a_workload_field_the_point_record_has_is_a_problem(self):
        clash = load.Workload("a", "http", dict(method="GET", path="/a"), dict(load_threads="mine"))
        self.assertEqual(self.sweep([clash]), ["a-closed-loop-1 window: ValueError: workload a: fields ['load_threads'] "
                                               "are the point record's own"])
        self.assertEqual(self.results["points"], [])

    def test_a_plugins_share_of_the_peer_cpus(self):
        self.ctx.cpus["peer"] = list(range(9, 16))
        with patch.object(load, "bounded", side_effect=self.bounded):
            self.assertEqual(load.sweep(self.ctx, "bench", 9308, WORKLOADS[:1], cpus=[9, 10, 11, 12]), [])
        self.assertEqual({tuple(p["load_threads"]["cpus"]) for p in self.results["points"]}, {(9,), (9, 10, 11, 12)})
        with self.assertRaisesRegex(ValueError, "outside the peer CPUs"):
            load.Sweep(self.ctx, "bench", 9308, cpus=[8, 9])

    def test_stack_hook(self):
        self.ctx.load_hook = Hook()
        self.assertEqual(self.sweep(), [])
        windows = [p["window"] for p in self.results["points"]]
        self.assertEqual(self.ctx.load_hook.events,
                         [event for w in windows for event in (("begin", w), ("end", w, w))])
        self.assertTrue(all(p["stack"] == dict(owners=[dict(accepted=1)]) for p in self.results["points"]))
        # its problems fail the point, join the case's and stop the sweep
        self.ctx.load_hook = Hook({"a-closed-loop-8": ["owner 1 accepted no connection"]})
        self.assertEqual(self.sweep(), ["a-closed-loop-8: owner 1 accepted no connection"])
        self.assertEqual([p["valid"] for p in self.results["points"]], [True, False])
        # beside the open loop's deviation
        self.outcomes["a-poisson-32-window"] = (3, late())
        self.ctx.load_hook = Hook({"a-poisson-32": ["owner 0 dropped"]})
        self.assertEqual(self.sweep(), ["a-poisson-32: owner 0 dropped"])
        self.assertEqual([(p["valid"], p.get("deviation")) for p in self.results["points"]][3:],
                         [(True, None), (False, True)])
        self.assertEqual([d["window"] for d in self.results["deviations"]], ["a-poisson-32"])

    def test_a_list_of_hooks(self):
        # each begins in order and ends in reverse order, its fields under its own key
        events = []

        class Keyed(load.StackHook):
            def __init__(self, key, problems=()):
                self.key, self.problems = key, list(problems)

            def begin(self, ctx, window):
                events.append(("begin", self.key, window))
                return self.key

            def end(self, ctx, window, state):
                events.append(("end", self.key, window))
                return dict(seen=state), list(self.problems)
        self.ctx.load_hook = [Keyed("stack", ["owner 0 dropped"]), Keyed("observe", ["ss failed"])]
        self.assertEqual(self.sweep(), ["a-closed-loop-1: ss failed", "a-closed-loop-1: owner 0 dropped"])
        self.assertEqual(events, [("begin", "stack", "a-closed-loop-1"), ("begin", "observe", "a-closed-loop-1"),
                                  ("end", "observe", "a-closed-loop-1"), ("end", "stack", "a-closed-loop-1")])
        (point,) = self.results["points"]
        self.assertEqual((point["stack"], point["observe"], point["valid"]),
                         (dict(seen="stack"), dict(seen="observe"), False))
        self.ctx.load_hook = [Keyed("observe"), Keyed("observe")]
        with self.assertRaisesRegex(ValueError, "share a point record key"):
            self.sweep()

    def test_a_hook_completes_its_fields_marks_the_point_and_adds_deviations(self):
        class Marking(load.StackHook):
            key = "observe"

            def __init__(self, marks=None):
                self.marks = marks

            def end(self, ctx, window, state):
                return dict(window=window), []

            def complete(self, fields, point):
                bound = point["concurrency"] == 8
                marks = self.marks if self.marks is not None else dict(client_bound=bound)
                return (dict(fields, completed=point["completed"]), marks,
                        [dict(phase="window", kind="client_bound", cpu=11, busy=0.95)] if bound else [])
        self.ctx.load_hook = Marking()
        self.assertEqual(self.sweep(), [])
        points = self.results["points"]
        self.assertEqual([(p["concurrency"], p["client_bound"], p["valid"]) for p in points[:3]],
                         [(1, False, True), (8, True, True), (32, False, True)])
        self.assertEqual(points[1]["observe"], dict(window="a-closed-loop-8", completed=10))
        self.assertEqual([d for d in self.results["deviations"] if d["kind"] == "client_bound"],
                         [dict(window=f"{w}-closed-loop-8", phase="window", kind="client_bound", cpu=11, busy=0.95)
                          for w in "ab"])
        # a mark may not replace the point's own fields
        self.ctx.load_hook = Marking(dict(valid=True))
        self.assertEqual(self.sweep(), ["a-closed-loop-1 window: ValueError: load hook marks ['valid'] are the point "
                                        "record's already"])
        # a hook's deviation needs a kind of its own, readers filter by it
        for kind in (None, "arrival"):
            with self.subTest(kind=kind):
                class Unkinded(Marking):
                    def complete(self, fields, point):
                        return fields, {}, [dict(phase="window", kind=kind)] if kind else [dict(phase="window")]
                self.ctx.load_hook = Unkinded()
                self.assertEqual(self.sweep(), [f"a-closed-loop-1 window: ValueError: load hook observe deviations need "
                                                f"a kind of their own, not [{kind!r}]"])

    def test_a_failing_hook_stops_the_sweep(self):
        class Broken(load.StackHook):
            def end(self, ctx, window, state):
                raise RuntimeError("no counters")
        self.ctx.load_hook = Broken()
        self.assertEqual(self.sweep(), ["a-closed-loop-1 window: RuntimeError: no counters"])

    def test_defaults_record_one_repetition_and_a_summary(self):
        self.assertEqual(self.sweep(), [])
        points = self.results["points"]
        self.assertEqual([(p["window"], p["repeat"]) for p in points],
                         [(f"{w}-{p}-{c}", 1) for w in "ab" for p, c in load.SWEEP])
        self.assertEqual([p.get("rate_source") for p in points], ([None] * 4 + ["case-peak"]) * 2)
        self.assertEqual(self.results["settings"], load.settings())
        summary = self.results["summary"]
        self.assertEqual(len(summary), 10)
        self.assertEqual(summary[4], dict(workload="a", mode="poisson", concurrency=32, rate_source="case-peak",
                                          offered_rate=450.0, n=1, valid=1, windows=["a-poisson-32"],
                                          throughput_rps=dict(median=400.0, min=400.0, max=400.0),
                                          p50_us=dict(median=1, min=1, max=1), p99_us=dict(median=2, min=2, max=2),
                                          p999_us=dict(median=3, min=3, max=3),
                                          # no Observer, no server CPU time per request, colocation or switches
                                          server_cpu_us_per_request=None, colocated_ns_per_request=None,
                                          owner_involuntary_switches_per_second=None,
                                          owner_involuntary_switches_per_request=None,
                                          by_placement=[dict(placement=None, n=1, valid=1, windows=["a-poisson-32"],
                                                             throughput_rps=dict(median=400.0, min=400.0, max=400.0),
                                                             p99_us=dict(median=2, min=2, max=2),
                                                             server_cpu_us_per_request=None)]))

    def test_repetitions(self):
        self.ctx.config["measure"] = load.settings(3)
        self.ctx.load_hook = Hook()
        self.outcomes["a-closed-loop-8-r1-window"] = (0, result(throughput=1000.0, mean_us=10.0))
        self.outcomes["a-closed-loop-8-r2-window"] = (0, result(throughput=600.0, mean_us=30.0))
        self.outcomes["a-closed-loop-8-r3-window"] = (0, result(throughput=2000.0, mean_us=20.0))
        self.assertEqual(self.sweep(), [])
        # one warmup, then three measured windows of each point
        self.assertEqual([run[0] for run in self.runs[:4]], ["a-closed-loop-1-warmup", "a-closed-loop-1-r1-window",
                                                            "a-closed-loop-1-r2-window", "a-closed-loop-1-r3-window"])
        self.assertEqual(len(self.runs), 10 * 4)
        points = self.results["points"]
        self.assertEqual([(p["window"], p["repeat"]) for p in points],
                         [(f"{w}-{p}-{c}-r{k}", k) for w in "ab" for p, c in load.SWEEP for k in (1, 2, 3)])
        self.assertEqual(self.windows, [(p["window"], START / 1e6, END / 1e6) for p in points])
        self.assertEqual(self.ctx.load_hook.events,
                         [event for p in points for event in (("begin", p["window"]), ("end", p["window"],
                                                                                      p["window"]))])
        # the open loop is offered half the peak of the closed loops' medians (1000/s), sized by
        # the median mean latency
        open_loop = [p for p in points if p["window"].startswith("a-poisson")]
        self.assertEqual({(p["offered_rate"], p["rate_source"]) for p in open_loop}, {(500.0, "case-peak")})
        self.assertEqual(open_loop[0]["sizing"]["reference"],
                         dict(window="a-closed-loop-8", concurrency=8, throughput_rps=1000.0, mean_us=20.0))
        self.assertEqual(open_loop[0]["sizing"]["connections"], 32)
        entry = self.results["summary"][1]
        self.assertEqual({k: entry[k] for k in ("workload", "mode", "concurrency", "rate_source", "n", "valid",
                                                "windows")},
                         dict(workload="a", mode="closed-loop", concurrency=8, rate_source=None, n=3, valid=3,
                              windows=["a-closed-loop-8-r1", "a-closed-loop-8-r2", "a-closed-loop-8-r3"]))
        self.assertEqual(entry["throughput_rps"], dict(median=1000.0, min=600.0, max=2000.0))

    def test_an_invalid_repetition_is_counted_but_not_summarized(self):
        self.ctx.config["measure"] = load.settings(3)
        self.outcomes["a-closed-loop-8-r1-window"] = (0, result(throughput=1000.0))
        self.outcomes["a-closed-loop-8-r2-window"] = (0, result(throughput=600.0))
        self.outcomes["a-closed-loop-8-r3-window"] = (0, result(throughput=5000.0, timed_out=1))
        self.assertEqual(self.sweep(), ["a-closed-loop-8-r3 window: errors 0, timed_out 1, failed 0, completed 10"])
        self.assertEqual([(p["window"], p["valid"]) for p in self.results["points"]][3:],
                         [("a-closed-loop-8-r1", True), ("a-closed-loop-8-r2", True), ("a-closed-loop-8-r3", False)])
        entry = self.results["summary"][1]
        self.assertEqual((entry["n"], entry["valid"]), (3, 2))
        self.assertEqual(entry["throughput_rps"], dict(median=800.0, min=600.0, max=1000.0))
        self.assertEqual(entry["p99_us"], dict(median=2, min=2, max=2))
        self.assertEqual(self.runs[-1][0], "a-closed-loop-8-r3-window")
        # a point without a valid repetition has no statistics
        self.runs.clear()
        self.ctx.config["measure"] = load.settings(1)
        self.outcomes = {"a-closed-loop-1-window": (0, result(failed=1))}
        self.sweep()
        self.assertEqual({k: self.results["summary"][0][k] for k in ("n", "valid", "throughput_rps", "p999_us")},
                         dict(n=1, valid=0, throughput_rps=None, p999_us=None))

    def test_repetitions_are_summarized_by_their_placement_too(self):
        # a hook's placement mark: r1 and r3 of the closed loop at 8 on three owners, r2 on four
        class Placing(load.StackHook):
            key = "observe"

            def complete(self, fields, point):
                placement = "3/4 active" if point["window"] in ("a-closed-loop-8-r1", "a-closed-loop-8-r3") \
                    else "4/4 active"
                return fields, dict(placement=placement), []
        self.ctx.config["measure"] = load.settings(3)
        self.ctx.load_hook = Placing()
        self.outcomes["a-closed-loop-8-r1-window"] = (0, result(throughput=1000.0))
        self.outcomes["a-closed-loop-8-r2-window"] = (0, result(throughput=2000.0))
        self.outcomes["a-closed-loop-8-r3-window"] = (0, result(throughput=600.0, timed_out=1))
        self.assertEqual(self.sweep(), ["a-closed-loop-8-r3 window: errors 0, timed_out 1, failed 0, completed 10"])
        self.assertEqual([p["placement"] for p in self.results["points"][3:]], ["3/4 active", "4/4 active",
                                                                               "3/4 active"])
        entry = self.results["summary"][1]
        # beside the median over every valid repetition
        self.assertEqual(entry["throughput_rps"], dict(median=1500.0, min=1000.0, max=2000.0))
        self.assertEqual(entry["by_placement"], [
            dict(placement="3/4 active", n=2, valid=1, windows=["a-closed-loop-8-r1", "a-closed-loop-8-r3"],
                 throughput_rps=dict(median=1000.0, min=1000.0, max=1000.0), p99_us=dict(median=2, min=2, max=2),
                 server_cpu_us_per_request=None),
            dict(placement="4/4 active", n=1, valid=1, windows=["a-closed-loop-8-r2"],
                 throughput_rps=dict(median=2000.0, min=2000.0, max=2000.0), p99_us=dict(median=2, min=2, max=2),
                 server_cpu_us_per_request=None)])

    def test_the_servers_cpu_time_per_request_is_summarized_beside_the_throughput(self):
        # the Observer's mark, per point and per placement, over the valid repetitions
        class Costing(load.StackHook):
            key = "observe"

            def complete(self, fields, point):
                cost = {1: 30.0, 2: 50.0, 3: 10.0}[point["repeat"]]
                return fields, dict(placement="odd" if point["repeat"] % 2 else "even",
                                    server_cpu_us_per_request=cost, colocated_ns_per_request=cost * 100,
                                    owner_involuntary_switches_per_second=cost / 10,
                                    owner_involuntary_switches_per_request=None), []
        self.ctx.config["measure"] = load.settings(3)
        self.ctx.load_hook = Costing()
        self.outcomes["a-closed-loop-8-r3-window"] = (0, result(timed_out=1))
        self.sweep()
        entry = self.results["summary"][1]
        self.assertEqual((entry["valid"], entry["server_cpu_us_per_request"]),
                         (2, dict(median=40.0, min=30.0, max=50.0)))
        # the colocation and the owners' switches in the summary, not per placement
        self.assertEqual((entry["colocated_ns_per_request"], entry["owner_involuntary_switches_per_second"],
                          entry["owner_involuntary_switches_per_request"]),
                         (dict(median=4000.0, min=3000.0, max=5000.0), dict(median=4.0, min=3.0, max=5.0), None))
        self.assertNotIn("colocated_ns_per_request", entry["by_placement"][0])
        self.assertEqual([(e["placement"], e["server_cpu_us_per_request"]) for e in entry["by_placement"]],
                         [("odd", dict(median=30.0, min=30.0, max=30.0)), ("even", dict(median=50.0, min=50.0, max=50.0))])

    def test_a_cpu_time_per_request_on_only_some_valid_repetitions_is_refused(self):
        points = [dict(window="w-r1", valid=True, server_cpu_us_per_request=3.0),
                  dict(window="w-r2", valid=True, server_cpu_us_per_request=None),
                  dict(window="w-r3", valid=False)]
        with self.assertRaisesRegex(ValueError, r"server_cpu_us_per_request: only some valid repetitions of "
                                                r"\['w-r1', 'w-r2', 'w-r3'\]"):
            load.spread(points, ("server_cpu_us_per_request",))
        # none, or only an invalid one, has it: no statistics
        self.assertIsNone(load.spread([dict(window="w", valid=True), dict(window="v", valid=False,
                                                                        server_cpu_us_per_request=1.0)],
                                      ("server_cpu_us_per_request",))["server_cpu_us_per_request"])

    def test_a_hook_completes_its_point_marked_by_the_hooks_before_it(self):
        # the first hook's placement is the one the summary groups by; the second sees it and marks beside it
        class Marking(load.StackHook):
            key = "owner_stats"

            def complete(self, fields, point):
                return fields, dict(placement="3-3-1-1" if point["repeat"] == 2 else "2-2-2-2"), []

        class Beside(load.StackHook):
            key = "observe"

            def complete(self, fields, point):
                return fields, dict(placement_threads=f"seen {point['placement']}"), []
        self.ctx.config["measure"] = load.settings(3)
        self.ctx.load_hook = [Marking(), Beside()]
        self.assertEqual(self.sweep(), [])
        points = self.results["points"][3:6]
        self.assertEqual([(p["placement"], p["placement_threads"]) for p in points],
                         [("2-2-2-2", "seen 2-2-2-2"), ("3-3-1-1", "seen 3-3-1-1"), ("2-2-2-2", "seen 2-2-2-2")])
        self.assertEqual([(e["placement"], e["windows"]) for e in self.results["summary"][1]["by_placement"]],
                         [("2-2-2-2", ["a-closed-loop-8-r1", "a-closed-loop-8-r3"]),
                          ("3-3-1-1", ["a-closed-loop-8-r2"])])

    def test_more_repetitions_at_one_concurrency(self):
        # 4 windows of each workload's closed loop at 8, 2 of every other point
        class Placing(load.StackHook):
            key = "observe"

            def complete(self, fields, point):
                return fields, dict(placement="odd" if point["repeat"] % 2 else "even"), []
        self.ctx.config["measure"] = load.settings(2, dict(b=300.0), {8: 4})
        self.ctx.load_hook = Placing()
        for repeat, (throughput, mean_us) in enumerate(((1000.0, 10.0), (600.0, 30.0), (2000.0, 20.0),
                                                        (3000.0, 40.0)), 1):
            self.outcomes[f"a-closed-loop-8-r{repeat}-window"] = (0, result(throughput=throughput, mean_us=mean_us))
        self.assertEqual(self.sweep(), [])
        counts = {8: 4}
        self.assertEqual([run[0] for run in self.runs],
                         [f"{w}-{p}-{c}{s}-{phase}" for w, fixed in (("a", ()), ("b", ((load.POISSON, 32),)))
                          for p, c, s in [(p, c, "") for p, c in load.SWEEP] + [(p, c, "-fixed") for p, c in fixed]
                          for phase in ["warmup"] + [f"r{k}-window" for k in range(1, (
                              counts.get(c, 2) if p == load.CLOSED_LOOP else 2) + 1)]])
        points = self.results["points"]
        self.assertEqual([(p["window"], p["repeat"]) for p in points if p["query"] == "a"],
                         [("a-closed-loop-1-r1", 1), ("a-closed-loop-1-r2", 2),
                          *((f"a-closed-loop-8-r{k}", k) for k in (1, 2, 3, 4)),
                          ("a-closed-loop-32-r1", 1), ("a-closed-loop-32-r2", 2),
                          ("a-closed-loop-128-r1", 1), ("a-closed-loop-128-r2", 2),
                          ("a-poisson-32-r1", 1), ("a-poisson-32-r2", 2)])
        self.assertEqual(self.windows, [(p["window"], START / 1e6, END / 1e6) for p in points])
        # the open loop is offered half the peak of the closed loops' medians (1500/s at 8), sized
        # by the median mean latency there
        open_loop = [p for p in points if p["window"].startswith("a-poisson")]
        self.assertEqual({(p["offered_rate"], p["rate_source"]) for p in open_loop}, {(750.0, "case-peak")})
        self.assertEqual(open_loop[0]["sizing"]["reference"],
                         dict(window="a-closed-loop-8", concurrency=8, throughput_rps=1500.0, mean_us=25.0))
        self.assertEqual([(e["workload"], e["mode"], e["concurrency"], e["rate_source"], e["n"], e["valid"])
                          for e in self.results["summary"]],
                         [(w, p, c, s, 4 if (p, c) == (load.CLOSED_LOOP, 8) else 2, 4 if (p, c) == (load.CLOSED_LOOP, 8)
                           else 2) for w in "ab" for p, c, s in [(p, c, None if p == load.CLOSED_LOOP else "case-peak")
                                                                  for p, c in load.SWEEP]
                          + ([(load.POISSON, 32, "fixed")] if w == "b" else [])])
        entry = self.results["summary"][1]
        self.assertEqual((entry["windows"], entry["throughput_rps"]),
                         ([f"a-closed-loop-8-r{k}" for k in (1, 2, 3, 4)], dict(median=1500.0, min=600.0, max=3000.0)))
        self.assertEqual(entry["by_placement"], [
            dict(placement="odd", n=2, valid=2, windows=["a-closed-loop-8-r1", "a-closed-loop-8-r3"],
                 throughput_rps=dict(median=1500.0, min=1000.0, max=2000.0), p99_us=dict(median=2, min=2, max=2),
                 server_cpu_us_per_request=None),
            dict(placement="even", n=2, valid=2, windows=["a-closed-loop-8-r2", "a-closed-loop-8-r4"],
                 throughput_rps=dict(median=1800.0, min=600.0, max=3000.0), p99_us=dict(median=2, min=2, max=2),
                 server_cpu_us_per_request=None)])
        self.assertEqual(self.results["settings"], dict(load.settings(), repeats=2, open_loop_rps=dict(b=300.0),
                                                        repeats_at={"8": 4}))

    def test_repetitions_at_a_concurrency_name_their_windows_as_repeats_do(self):
        # one window by default, 3 at 8; 3 by default, one at 128
        self.ctx.config["measure"] = load.settings(1, None, {8: 3})
        self.assertEqual(self.sweep(), [])
        self.assertEqual([(p["window"], p["repeat"]) for p in self.results["points"][:6]],
                         [("a-closed-loop-1", 1), ("a-closed-loop-8-r1", 1), ("a-closed-loop-8-r2", 2),
                          ("a-closed-loop-8-r3", 3), ("a-closed-loop-32", 1), ("a-closed-loop-128", 1)])
        self.runs.clear()
        self.ctx.config["measure"] = load.settings(3, None, {128: 1})
        self.assertEqual(self.sweep(), [])
        self.assertEqual([run[0] for run in self.runs[11:17]],
                         ["a-closed-loop-32-r3-window", "a-closed-loop-128-warmup", "a-closed-loop-128-window",
                          "a-poisson-32-warmup", "a-poisson-32-r1-window", "a-poisson-32-r2-window"])

    def test_fixed_open_loop_rates(self):
        self.ctx.config["measure"] = load.settings(2, dict(b=300.0))
        self.assertEqual(self.sweep(), [])
        points = self.results["points"]
        self.assertEqual([p["window"] for p in points[-4:]],
                         ["b-poisson-32-r1", "b-poisson-32-r2", "b-poisson-32-fixed-r1", "b-poisson-32-fixed-r2"])
        self.assertEqual(len(points), 2 * (10 + 1))
        fixed = points[-1]
        self.assertEqual((fixed["mode"], fixed["concurrency"], fixed["offered_rate"], fixed["rate_source"],
                          fixed["repeat"], fixed["valid"]), ("poisson", 32, 300.0, "fixed", 2, True))
        # sized like the case's own open loop, from the lowest closed loop that reached 300/s
        self.assertEqual(fixed["sizing"], dict(
            offered_rps=300.0, reference=dict(window="b-closed-loop-8", concurrency=8, throughput_rps=900.0, mean_us=1.5),
            in_flight=300.0 * 1.5 / 1e6, headroom=4, minimum=32, threads=4, pending=1, connections_per_thread=8,
            connections=32))
        self.assertEqual(fixed["arrival"]["offered_rps"], 300.0)
        self.assertEqual(points[-3]["rate_source"], "case-peak")
        self.assertEqual([run[0] for run in self.runs[-3:]],
                         ["b-poisson-32-fixed-warmup", "b-poisson-32-fixed-r1-window", "b-poisson-32-fixed-r2-window"])
        self.assertEqual(self.runs[-1][3]["traffic_groups"][0]["traffic_policy"],
                         dict(type="poisson", rate=300.0, dispatch="group"))
        self.assertEqual([(e["workload"], e["mode"], e["concurrency"], e["rate_source"], e["offered_rate"], e["n"])
                          for e in self.results["summary"][-2:]],
                         [("b", "poisson", 32, "case-peak", 450.0, 2), ("b", "poisson", 32, "fixed", 300.0, 2)])
        self.assertEqual(self.results["settings"], dict(load.settings(), repeats=2, open_loop_rps=dict(b=300.0)))

    def test_the_runs_own_closed_loop_concurrencies_are_swept(self):
        self.ctx.cpus = dict(peer=list(range(9, 16)))
        self.ctx.config["measure"] = load.settings(1, dict(b=300.0), {256: 2}, (1, 8, 32, 128, 256))
        self.assertEqual(self.sweep(), [])
        windows = [p["window"] for p in self.results["points"]]
        self.assertEqual(windows[:8], ["a-closed-loop-1", "a-closed-loop-8", "a-closed-loop-32", "a-closed-loop-128",
                                       "a-closed-loop-256-r1", "a-closed-loop-256-r2", "a-poisson-35",
                                       "b-closed-loop-1"])
        point = self.results["points"][4]
        self.assertEqual((point["mode"], point["concurrency"], point["connections"], point["repeat"]),
                         ("closed-loop", 256, 256, 1))
        self.assertEqual(point["load_threads"], load.load_threads(list(range(9, 16)), 256, "bench"))
        profile = next(run[3] for run in self.runs if run[0] == "a-closed-loop-256-r1-window")
        self.assertEqual([(g["threads"], g["connections_per_thread"]) for g in profile["traffic_groups"]],
                         [([9, 10, 11, 12], 37), ([13, 14, 15], 36)])
        # the open loops' reference is still the lowest concurrency that reached the rate
        fixed = self.results["points"][-1]
        self.assertEqual((fixed["window"], fixed["sizing"]["reference"]["window"]),
                         ("b-poisson-35-fixed", "b-closed-loop-8"))
        self.assertEqual(self.results["settings"]["concurrencies"], [1, 8, 32, 128, 256])

    def test_fixed_rate_connections_replace_the_sizing(self):
        self.ctx.config["measure"] = load.settings(1, dict(b=300.0), connections=10)
        self.assertEqual(self.sweep(), [])
        fixed, peak = self.results["points"][-1], self.results["points"][-2]
        # 10 over 4 threads rounds up to 3 each: fewer than the 32 Little's law sizes, a deviation
        self.assertEqual((fixed["window"], fixed["connections"], fixed["load_threads"]["connections_per_thread"]),
                         ("b-poisson-12-fixed", 12, [3, 3, 3, 3]))
        little = dict(offered_rps=300.0, reference=dict(window="b-closed-loop-8", concurrency=8, throughput_rps=900.0,
                                                        mean_us=1.5),
                      in_flight=300.0 * 1.5 / 1e6, headroom=4, minimum=32, threads=4, pending=1,
                      connections_per_thread=8, connections=32)
        self.assertEqual(fixed["sizing"], dict(offered_rps=300.0, forced=10, threads=4, pending=1,
                                               connections_per_thread=3, connections=12, little=little, short=True))
        self.assertTrue(fixed["valid"])
        self.assertEqual(self.results["deviations"], [dict(window="b-poisson-12-fixed", kind="sizing", phase="plan",
                                                           connections=12, little_connections=32, offered_rps=300.0)])
        self.assertEqual(self.results["problems"], [])
        # the case-peak open loop keeps its own sizing
        self.assertEqual((peak["rate_source"], peak["connections"], "forced" in peak["sizing"]), ("case-peak", 32, False))
        # enough connections: no deviation
        self.setUp()
        self.ctx.config["measure"] = load.settings(1, dict(b=300.0), connections=105)
        self.assertEqual(self.sweep(), [])
        fixed = self.results["points"][-1]
        self.assertEqual((fixed["window"], fixed["sizing"]["connections"], fixed["sizing"]["short"]),
                         ("b-poisson-108-fixed", 108, False))
        self.assertEqual(self.results["deviations"], [])

    def test_the_fixed_rate_points_alone(self):
        self.ctx.config["measure"] = load.settings(2, dict(b=300.0, a=200.0), connections=42, points="fixed")
        self.ctx.load_hook = [Hook()]
        self.assertEqual(self.sweep(), [])
        # no closed loop, no case-peak open loop: a warmup and the repetitions of each fixed rate
        self.assertEqual([run[0] for run in self.runs],
                         [f"{w}-poisson-44-fixed-only-{phase}" for w in "ab"
                          for phase in ("warmup", "r1-window", "r2-window")])
        points = self.results["points"]
        self.assertEqual([(p["window"], p["offered_rate"], p["rate_source"], p["repeat"]) for p in points],
                         [("a-poisson-44-fixed-only-r1", 200.0, "fixed", 1), ("a-poisson-44-fixed-only-r2", 200.0,
                                                                                "fixed", 2),
                          ("b-poisson-44-fixed-only-r1", 300.0, "fixed", 1), ("b-poisson-44-fixed-only-r2", 300.0,
                                                                                "fixed", 2)])
        self.assertEqual(points[0]["sizing"], dict(
            offered_rps=200.0, forced=42, threads=4, pending=1, connections_per_thread=11, connections=44, little=None,
            short=None, little_unknown="a run of fixed-rate points alone measures no closed loop to size by"))
        self.assertTrue(all(p["valid"] and p["stack"] == dict(owners=[dict(accepted=1)]) for p in points))
        self.assertEqual((self.results["deviations"], self.results["problems"]), ([], []))
        self.assertEqual([(e["workload"], e["rate_source"], e["n"]) for e in self.results["summary"]],
                         [("a", "fixed", 2), ("b", "fixed", 2)])
        self.assertEqual(self.results["settings"]["points"], "fixed")

    def test_the_fixed_rate_points_alone_of_the_workloads_named_only(self):
        # c200: a fixed rate for b alone runs b's point alone; a, without a rate, has none (no warmup of it)
        self.ctx.config["measure"] = load.settings(2, dict(b=300.0), connections=42, points="fixed")
        self.assertEqual(self.sweep(), [])
        self.assertEqual([run[0] for run in self.runs],
                         [f"b-poisson-44-fixed-only-{phase}" for phase in ("warmup", "r1-window", "r2-window")])
        self.assertEqual([(p["window"], p["offered_rate"]) for p in self.results["points"]],
                         [("b-poisson-44-fixed-only-r1", 300.0), ("b-poisson-44-fixed-only-r2", 300.0)])
        self.assertEqual([(e["workload"], e["n"]) for e in self.results["summary"]], [("b", 2)])
        self.assertEqual((self.results["deviations"], self.results["problems"]), ([], []))

    def hwstamp(self, settings, fail=()):
        """A fake hwstamp_ctl whose interface's setting starts at `settings` (tx_type, rx_filter), as
        bounded() of its calls: those of `fail` exit 1."""
        state = dict(settings=settings)
        sweep_bounded = self.bounded

        def bounded(ctx, argv, name, seconds, stdout=None):
            if not name.startswith("hwstamp-"):
                return sweep_bounded(ctx, argv, name, seconds, stdout)
            self.runs.append((name, argv, seconds, None))
            if name in fail:
                return 1, "SIOCSHWTSTAMP failed: Operation not supported"
            text = "current settings:\ntx_type {}\nrx_filter {}\n".format(*state["settings"])
            if "-t" in argv:
                state["settings"] = (int(argv[argv.index("-t") + 1]), int(argv[argv.index("-r") + 1]))
                text += "new settings:\ntx_type {}\nrx_filter {}\n".format(*state["settings"])
            return 0, text
        return bounded

    def timestamped_sweep(self, bounded):
        with patch.object(load, "bounded", side_effect=bounded):
            return load.sweep(self.ctx, "bench", 9308, WORKLOADS)

    def test_client_hardware_timestamps(self):
        self.ctx.client_interface = "ens5"
        self.ctx.paths["roots"]["timestamps"] = str(self.tmp / "ptp")
        self.ctx.config["measure"] = load.settings(2, dict(b=300.0, a=200.0), connections=42, points="fixed",
                                                   timestamps="hardware")
        self.assertEqual(self.timestamped_sweep(self.hwstamp((0, 0))), [])
        names = [run[0] for run in self.runs]
        # its capabilities read and switched on before the first run, back after the last, read before and after
        self.assertEqual(names[:3], ["ethtool-timestamps", "hwstamp-before", "hwstamp-on"])
        self.assertEqual(names[-2:], ["hwstamp-back", "hwstamp-after"])
        self.assertEqual(self.runs[0][1:3], (["ns", "11", "17", "23", "29", "ethtool", "-T", "ens5"], 10))
        self.assertEqual(self.runs[2][1], ["ns", "11", "17", "23", "29", str(self.tmp / "ptp/bin/hwstamp_ctl"), "-i",
                                           "ens5", "-t", "1", "-r", "1"])
        self.assertEqual(self.runs[-2][1][-4:], ["-t", "0", "-r", "0"])
        self.assertEqual(self.results["client_timestamps"], dict(
            interface="ens5", capabilities=load.timestamping(ETHTOOL_TG3, "eno1"), before=[0, 0], on=[1, 1],
            after=[0, 0], restored=True))
        # every profile takes the client interface's NIC timestamps, every point its breakdown, labelled
        profiles = [run[3] for run in self.runs if run[3] is not None]
        self.assertTrue(profiles and all(g["timestamps"] == dict(hardware="ens5")
                                         for p in profiles for g in p["traffic_groups"]))
        points = self.results["points"]
        self.assertEqual([p["window"] for p in points],
                         [f"{w}-poisson-44-fixed-only-hwts-r{k}" for w in "ab" for k in (1, 2)])
        self.assertTrue(all(p["valid"] and p["client_timestamps"] == "hardware" and
                            p["latency_breakdown"] == {"groups": {"bench": BREAKDOWN}, "global": BREAKDOWN}
                            for p in points))
        # with Xylem 1a3225f's wait for TX timestamps and the drain, each point's own record of them
        self.assertTrue(all(p["experiment"]["tx_timestamp_timeout"] == "10ms" and
                            p["experiment"]["drain_timeout"] == "1000ms" for p in profiles))
        self.assertTrue(all(p["timestamp_timeouts"] == dict(tx_timestamp_timeout_ms=10, drain_timeout_ms=1000)
                            for p in points))
        self.assertEqual(points[0]["sizing"]["little"], None)

    def test_client_kernel_timestamps_switch_nothing(self):
        self.ctx.config["measure"] = load.settings(1, timestamps="kernel")
        self.assertEqual(self.sweep(), [])
        self.assertFalse(any(run[0].startswith("hwstamp") for run in self.runs))
        # its capabilities read before the first run
        self.assertEqual(self.runs[0][0], "ethtool-timestamps")
        self.assertEqual(self.results["client_timestamps"], dict(interface="ens5",
                                                                 capabilities=load.timestamping(ETHTOOL_TG3, "eno1")))
        self.assertTrue(all(g["timestamps"] == "kernel" for run in self.runs[1:] for g in run[3]["traffic_groups"]))
        self.assertEqual([p["window"] for p in self.results["points"][:5]],
                         [f"a-{p}-{c}-kts" for p, c in load.SWEEP])
        # without timestamps, no breakdown and no record of them
        self.setUp()
        self.assertEqual(self.sweep(), [])
        self.assertFalse({"client_timestamps", "timestamp_timeouts", "latency_breakdown"} &
                         {k for p in self.results["points"] for k in p})
        self.assertNotIn("client_timestamps", self.results)
        self.assertFalse(any(run[0] == "ethtool-timestamps" for run in self.runs))
        self.assertFalse(any("timestamps" in g for run in self.runs for g in run[3]["traffic_groups"]))

    def test_timestamps_the_client_interface_cannot_take_stop_the_sweep_before_any_run(self):
        self.ctx.paths["roots"]["timestamps"] = str(self.tmp / "ptp")
        missing = ("ens5 has no {} \\(ethtool -T lists {}\\): no request of timestamps '{}' would split its "
                   "latency")
        mlx5 = load.timestamping(ETHTOOL_MLX5, "data1")
        lo = load.timestamping(ETHTOOL_LO, "lo")
        for timestamps, ethtool, message, capabilities in (
                # mt-105 (bk): the mlx5 VF makes no software TX timestamps
                ("kernel", (0, ethtool_of(ETHTOOL_MLX5, "ens5")),
                 missing.format("software-transmit", ", ".join(mlx5), "kernel"), mlx5),
                ("hardware", (0, ethtool_of(ETHTOOL_LO, "ens5")),
                 missing.format("hardware-transmit, hardware-receive, hardware-raw-clock", ", ".join(lo), "hardware"),
                 lo),
                ("kernel", (0, "Time stamping parameters for ens5:\nCapabilities:\nPTP Hardware Clock: none\n"),
                 missing.format("software-transmit, software-receive", "none", "kernel"), []),
                ("hardware", (1, "netlink error: No such device"),
                 "ethtool -T ens5 exited with status 1: netlink error: No such device", None),
                ("kernel", (None, ""), "ethtool -T ens5 exited with status None", None),
                ("kernel", (0, ETHTOOL_TG3), "ethtool -T names no capabilities of ens5", None)):
            with self.subTest(timestamps=timestamps, message=message):
                self.setUp()
                self.ctx.paths["roots"]["timestamps"] = str(self.tmp / "ptp")
                self.ctx.config["measure"] = load.settings(1, timestamps=timestamps)
                self.ethtool = ethtool
                problems = self.timestamped_sweep(self.hwstamp((0, 0)))
                self.assertEqual(len(problems), 1)
                self.assertRegex(problems[0], "^the client interface's timestamping: ValueError: " + message)
                # no Xylem run and no hwstamp_ctl call
                self.assertEqual([run[0] for run in self.runs], ["ethtool-timestamps"])
                self.assertEqual(self.results["points"], [])
                self.assertEqual(self.results["client_timestamps"],
                                 None if capabilities is None else dict(interface="ens5", capabilities=capabilities))

    def test_a_missing_breakdown_fails_the_point(self):
        self.ctx.config["measure"] = load.settings(1, timestamps="kernel")
        self.outcomes["a-closed-loop-8-kts-window"] = (0, result(throughput=900.0))
        problems = self.sweep()
        self.assertEqual(problems, ["a-closed-loop-8-kts window: latency breakdown: no latency_breakdown of group "
                                    "bench (Xylem's output of timestamps 'kernel')"])
        point = self.results["points"][-1]
        self.assertEqual((point["window"], point["valid"], point["latency_breakdown"]),
                         ("a-closed-loop-8-kts", False, None))

    def test_a_breakdown_without_the_split_requests_round_trip_fails_the_point(self):
        # Xylem 0ded393's user_round_trip_us: every point of timestamps keeps it, per group and globally
        self.ctx.config["measure"] = load.settings(1, timestamps="kernel")
        self.assertEqual(self.sweep(), [])
        points = self.results["points"]
        self.assertTrue(points and all(p["valid"] and p["latency_breakdown"]["global"]["user_round_trip_us"] ==
                                       p["latency_breakdown"]["groups"]["bench"]["user_round_trip_us"] == round_trip()
                                       for p in points))
        # a run of every request split that lacks it, or whose round trip is not of the split requests, fails
        kernel = dict(BREAKDOWN, clock="kernel_software")
        for value, message in (
                ({k: v for k, v in kernel.items() if k != "user_round_trip_us"},
                 "latency_breakdown of group bench has no ['user_round_trip_us'] (Xylem's output of timestamps "
                 "'kernel')"),
                (dict(kernel, user_round_trip_us=round_trip(9)),
                 "latency_breakdown of group bench: user_round_trip_us of 9 samples is not of the kernel_split_count "
                 "10 split requests")):
            with self.subTest(message=message):
                self.setUp()
                self.ctx.config["measure"] = load.settings(1, timestamps="kernel")
                self.outcomes["a-closed-loop-8-kts-window"] = (0, with_breakdown(result(throughput=900.0), value))
                problems = self.sweep()
                self.assertEqual(problems, [f"a-closed-loop-8-kts window: latency breakdown: {message}"])
                point = self.results["points"][-1]
                self.assertEqual((point["window"], point["valid"], point["exit_status"], point["latency_breakdown"]),
                                 ("a-closed-loop-8-kts", False, 0, None))
                # the point before stands with its round trip
                before = self.results["points"][0]
                self.assertEqual((before["window"], before["valid"]), ("a-closed-loop-1-kts", True))
                self.assertEqual(before["latency_breakdown"]["global"]["user_round_trip_us"], round_trip())

    def test_hardware_timestamps_that_miss_one_tx_timestamp_fail_the_point(self):
        # Xylem 1a3225f: a TX timestamp later than tx_timestamp_timeout leaves its latency in cycles, the run's
        # clock "mixed" (xylem-core/src/stats/breakdown.rs BreakdownClock::from_bits), its run still clean
        mixed = dict(BREAKDOWN, clock="mixed", kernel_split_count=9, kernel_split_missing=dict(tx=1, rx=0,
                                                                                              clock_mismatch=0),
                     user_round_trip_us=round_trip(9))
        # Xylem never reports its NIC clock with a latency unsplit; if it did, the point fails on that
        contradicting = dict(BREAKDOWN, kernel_split_count=9, user_round_trip_us=round_trip(9),
                             kernel_split_missing=dict(tx=1, rx=0, clock_mismatch=0))
        for value, message in (
                (mixed, "latency breakdown: the run's latency_breakdown is of clock 'mixed', not 'nic_hardware' of "
                 "timestamps 'hardware' (kernel_split_count 9 of 10; without, no TX timestamp 1 (within "
                 "tx_timestamp_timeout 10 ms), no RX timestamp 0, clock mismatch 0)"),
                (contradicting, "latency breakdown: latency_breakdown of group bench: clock 'nic_hardware' contradicts "
                 "kernel_split_count 9 of 10 and kernel_split_missing {'tx': 1, 'rx': 0, 'clock_mismatch': 0}")):
            with self.subTest(clock=value["clock"]):
                self.setUp()
                self.ctx.paths["roots"]["timestamps"] = str(self.tmp / "ptp")
                self.ctx.config["measure"] = load.settings(2, dict(b=300.0, a=200.0), connections=42, points="fixed",
                                                           timestamps="hardware")
                self.outcomes["a-poisson-44-fixed-only-hwts-r2-window"] = (0, with_breakdown(result(
                    throughput=200.0, dispatch="group"), value))
                problems = self.timestamped_sweep(self.hwstamp((0, 0)))
                self.assertEqual(problems, [f"a-poisson-44-fixed-only-hwts-r2 window: {message}"])
                points = {p["window"]: p for p in self.results["points"]}
                point = points["a-poisson-44-fixed-only-hwts-r2"]
                self.assertEqual((point["valid"], point["exit_status"], point["verdict"]), (False, 0, "pass"))
                # the point keeps its timeouts, and its breakdown where Xylem's output holds together
                self.assertEqual(point["timestamp_timeouts"], dict(tx_timestamp_timeout_ms=10, drain_timeout_ms=1000))
                self.assertEqual(point["latency_breakdown"],
                                 {"groups": {"bench": mixed}, "global": mixed} if value is mixed else None)
                self.assertTrue(points["a-poisson-44-fixed-only-hwts-r1"]["valid"])
                # the interface's timestamping is set back
                self.assertEqual([run[0] for run in self.runs][-2:], ["hwstamp-back", "hwstamp-after"])

    def test_timestamps_that_split_no_request_fail_the_run(self):
        # Xylem 6687195's kernel_split check (exit 3, results written) of mt-105 (bk)'s mlx5 VF
        reason = ('none of the 10 completed requests had a kernel split with timestamps = "kernel": 10 lacked a '
                  "kernel TX timestamp, 0 a kernel RX timestamp, and 0 had TX and RX timestamps of different "
                  "clocks. Likely fix: no TX timestamps: the interface lacks software-transmit timestamping")
        check = dict(check="kernel_split", group="bench", observed=0.0, limit=0.0, ok=False, reason=reason)
        invalid = with_breakdown(result(throughput=900.0, verdict="invalid_run", validity=[check]), UNSPLIT)
        self.ctx.config["measure"] = load.settings(1, timestamps="kernel")
        self.outcomes["a-closed-loop-8-kts-window"] = (3, invalid)
        problems = self.sweep()
        self.assertEqual(problems, [
            f"a-closed-loop-8-kts window: invalid run: kernel_split{{group=bench}}: {reason}; latency breakdown: the "
            "run's latency_breakdown splits no latency with timestamps 'kernel' (kernel_split_count 0 of 10; "
            "without, no TX timestamp 10 (within tx_timestamp_timeout 10 ms), no RX timestamp 0, clock mismatch 0; "
            "no ['host_stack_us', 'network_server_us', 'user_round_trip_us'])"])
        # the point keeps its breakdown, with the counts of why none split
        point = self.results["points"][-1]
        self.assertEqual((point["window"], point["valid"], point["exit_status"], point["verdict"]),
                         ("a-closed-loop-8-kts", False, 3, "invalid_run"))
        self.assertEqual(point["validity"], [check])
        self.assertEqual(point["latency_breakdown"]["global"]["kernel_split_missing"], dict(tx=10, rx=0,
                                                                                          clock_mismatch=0))
        self.assertEqual(point["latency_breakdown"]["groups"]["bench"], UNSPLIT)
        # in a warmup, open loop too, it stops the sweep before the window
        self.setUp()
        self.ctx.config["measure"] = load.settings(1, dict(b=300.0, a=200.0), connections=42, points="fixed",
                                                   timestamps="kernel")
        self.outcomes["a-poisson-44-fixed-only-kts-warmup"] = (3, with_breakdown(result(
            throughput=200.0, verdict="invalid_run", validity=[check], dispatch="group"), UNSPLIT))
        problems = self.sweep()
        self.assertEqual(len(problems), 1)
        self.assertIn(f"a-poisson-44-fixed-only-kts warmup: invalid run: kernel_split{{group=bench}}: {reason}",
                      problems[0])
        self.assertEqual([run[0] for run in self.runs], ["ethtool-timestamps", "a-poisson-44-fixed-only-kts-warmup"])
        self.assertEqual(self.results["points"], [])

    def test_timestamps_a_socket_refuses_fail_the_run_with_xylems_error(self):
        # Xylem 6687195: SO_TIMESTAMPING (or SO_BINDTODEVICE of hardware timestamps) refused, exit 1, no results
        for timestamps, error in (
                ("kernel", "Error: Configuration error: traffic group 'bench': Could not enable kernel software "
                 "timestamps on TCP connection 0: setsockopt(SOL_SOCKET, SO_TIMESTAMPING, 0x89a) failed: Operation "
                 "not permitted (os error 1)"),
                ("hardware", "Error: Configuration error: traffic group 'bench': Could not bind TCP connection 0 to "
                 "'ens5' for its hardware timestamps: Failed to bind to device 'ens5': No such device (os error 19)")):
            with self.subTest(timestamps=timestamps):
                self.setUp()
                self.ctx.paths["roots"]["timestamps"] = str(self.tmp / "ptp")
                self.ctx.config["measure"] = load.settings(1, timestamps=timestamps)
                suffix = load.TIMESTAMP_SUFFIX[timestamps]
                self.outcomes[f"a-closed-loop-1{suffix}-warmup"] = (1, None, f"INFO starting\n{error}\n")
                problems = self.timestamped_sweep(self.hwstamp((0, 0)))
                self.assertEqual(len(problems), 1)
                self.assertTrue(problems[0].startswith(f"a-closed-loop-1{suffix} warmup: xylem exited with status 1: "
                                                       f"INFO starting\n{error}\n"), problems[0])
                self.assertEqual(self.results["points"], [])

    def test_hardware_timestamps_that_do_not_switch_on_stop_the_sweep_and_are_set_back(self):
        self.ctx.client_interface = "ens5"
        self.ctx.paths["roots"]["timestamps"] = str(self.tmp / "ptp")
        self.ctx.config["measure"] = load.settings(1, timestamps="hardware")
        problems = self.timestamped_sweep(self.hwstamp((0, 0), fail=("hwstamp-on",)))
        self.assertEqual(problems, ["the client interface's hardware timestamps: ValueError: hwstamp_ctl -t 1 -r 1 "
                                    "exited with status 1: SIOCSHWTSTAMP failed: Operation not supported"])
        self.assertEqual([run[0] for run in self.runs], ["ethtool-timestamps", "hwstamp-before", "hwstamp-on",
                                                         "hwstamp-back", "hwstamp-after"])
        self.assertEqual(self.results["client_timestamps"]["restored"], True)
        self.assertEqual(self.results["points"], [])
        # one that cannot be read leaves it alone
        self.setUp()
        self.ctx.client_interface = "ens5"
        self.ctx.paths["roots"]["timestamps"] = str(self.tmp / "ptp")
        self.ctx.config["measure"] = load.settings(1, timestamps="hardware")
        problems = self.timestamped_sweep(self.hwstamp((0, 0), fail=("hwstamp-before",)))
        self.assertEqual([run[0] for run in self.runs], ["ethtool-timestamps", "hwstamp-before"])
        self.assertNotIn("before", self.results["client_timestamps"])
        self.assertEqual(len(problems), 1)
        # one not set back as it was is a problem beside the points
        self.setUp()
        self.ctx.client_interface = "ens5"
        self.ctx.paths["roots"]["timestamps"] = str(self.tmp / "ptp")
        self.ctx.config["measure"] = load.settings(1, timestamps="hardware")
        problems = self.timestamped_sweep(self.hwstamp((1, 4), fail=("hwstamp-back",)))
        self.assertEqual(problems, ["the client interface's hardware timestamps: ValueError: hwstamp_ctl -t 1 -r 4 "
                                    "exited with status 1: SIOCSHWTSTAMP failed: Operation not supported"])
        self.assertEqual(len(self.results["points"]), 10)
        self.assertEqual(self.results["client_timestamps"]["restored"], False)

    def test_hooks_run_around_every_repetition_and_fixed_rate_window(self):
        self.ctx.config["measure"] = load.settings(2, dict(b=300.0))
        self.ctx.load_hook = [Hook()]
        self.assertEqual(self.sweep(), [])
        windows = [p["window"] for p in self.results["points"]]
        self.assertEqual(self.ctx.load_hook[0].events, [event for w in windows for event in (("begin", w), ("end", w, w))])
        self.assertEqual(windows[-4:], ["b-poisson-32-r1", "b-poisson-32-r2", "b-poisson-32-fixed-r1",
                                        "b-poisson-32-fixed-r2"])
        self.assertTrue(all(p["stack"] == dict(owners=[dict(accepted=1)]) for p in self.results["points"]))

    def test_a_fixed_rate_no_closed_loop_reached_is_a_problem_of_its_point(self):
        self.ctx.config["measure"] = load.settings(1, dict(a=5000.0))
        problems = self.sweep()
        self.assertEqual(problems, ["a-poisson-32-fixed warmup: ValueError: no valid closed-loop point reached "
                                    "the offered rate 5000.0"])
        self.assertEqual([p["window"] for p in self.results["points"]], [f"a-{p}-{c}" for p, c in load.SWEEP])
        self.assertTrue(all(p["valid"] for p in self.results["points"]))
        self.assertEqual(self.results["problems"], problems)
        self.assertEqual(self.runs[-1][0], "a-poisson-32-window")

    def test_a_fixed_rate_of_an_unknown_workload_is_refused(self):
        self.ctx.config["measure"] = load.settings(1, dict(c=1.0, a=2.0))
        self.assertEqual(self.sweep(), ["fixed open-loop rates of workloads ['c'] the sweep has not (workloads: a, b)"])
        self.assertEqual((self.runs, self.windows, self.results["points"]), ([], [], []))

    def test_a_plugins_first_hooks_go_before_the_cases_for_its_sweep(self):
        class Keyed(Hook):
            def __init__(self, key):
                super().__init__()
                self.key = key
        first, case = Keyed("owner_stats"), Keyed("observe")
        self.ctx.load_hook = case
        with patch.object(load, "bounded", side_effect=self.bounded):
            self.assertEqual(load.sweep(self.ctx, "bench", 9308, WORKLOADS[:1], [first]), [])
        # both around each window, the plugin's record first
        self.assertEqual((first.events[:2], case.events[:2]),
                         ([("begin", "a-closed-loop-1"), ("end", "a-closed-loop-1", "a-closed-loop-1")],) * 2)
        self.assertEqual(list(self.results["points"][0])[-2:], ["owner_stats", "observe"])
        self.assertIs(self.ctx.load_hook, case)

    def test_the_context_has_no_hook_by_default(self):
        self.assertIsNone(plugin.Context(None).load_hook)
        self.assertEqual(plugin.Context(None, load_hook="h").load_hook, "h")


def owner_stats(path, accepted, mtime_ns=None, received=None, sent=None):
    """An owners' statistics file (as Manticore's owner.c writes it), at `mtime_ns` if given."""
    owners = [dict(accepted=a, received_bytes=(received or [0] * len(accepted))[i],
                   sent_bytes=(sent or [0] * len(accepted))[i]) for i, a in enumerate(accepted)]
    Path(path).write_text(json.dumps(dict(backend="linux", owners=owners)))
    if mtime_ns is not None:
        os.utime(path, ns=(mtime_ns, mtime_ns))


class OwnerStatsTest(unittest.TestCase):
    """The owners' statistics of a measured window, with a fake clock: `now` the wall clock in ns (BEGAN
    at the window's beginning, ENDED at its end), the monotonic one advanced by each sleep, which may
    rewrite the file (`rewrite`)."""
    ENDED = 1_700_000_100 * 10 ** 9
    BEGAN = ENDED - 30 * 10 ** 9
    COUNTERS = ("accepted", "received_bytes", "sent_bytes")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.path = self.tmp / "stats.json"
        self.now, self.monotonic, self.sleeps, self.rewrite = self.BEGAN, 0.0, 0, None
        self.hook = self.make(self.COUNTERS)

    def make(self, *counters):
        return load.OwnerStats(self.path, *counters, sleep=self.sleep, clock=lambda: self.now,
                               monotonic=lambda: self.monotonic)

    def sleep(self, seconds):
        self.assertEqual(seconds, load.OWNER_STATS_POLL)
        self.monotonic += seconds
        self.sleeps += 1
        if self.rewrite is not None and self.sleeps == self.rewrite[0]:
            owner_stats(self.path, *self.rewrite[1:])

    def window(self, begin, end=None, connections=8, pending=1):
        if begin is not None:
            owner_stats(self.path, *begin)
        self.now = self.BEGAN
        state = self.hook.begin(None, "w")
        self.now = self.ENDED
        if end is not None:
            owner_stats(self.path, *end)
        fields, problems = self.hook.end(None, "w", state)
        fields, marks, deviations = self.hook.complete(fields, dict(concurrency=connections * pending,
                                                                    connections=connections))
        self.assertEqual(deviations, [])
        json.dumps(fields)
        return fields, marks, problems

    def test_the_accepted_deltas_once_rewritten_after_the_run(self):
        # at the end the file still holds the counts of before the run's end: waited for until rewritten past it
        self.rewrite = (3, [12, 7, 9, 5], self.ENDED + 1, [100, 0, 30, 1], [7, 7, 7, 7])
        fields, marks, problems = self.window(([9, 5, 7, 4], self.ENDED - 10 ** 9),
                                              ([9, 5, 7, 4], self.ENDED - 10 ** 6))
        self.assertEqual((problems, self.sleeps), ([], 3))
        self.assertEqual(marks, dict(placement="3-2-2-1"))
        self.assertEqual(fields["placement"], dict(by="accepted", signature="3-2-2-1",
                                                   accepted={"0": 3, "1": 2, "2": 2, "3": 1}))
        self.assertEqual(fields["owners"]["0"], dict(accepted=3, received_bytes=100, sent_bytes=7))
        self.assertEqual((fields["accepted"], fields["connections"], fields["flags"]), (8, 8, []))
        self.assertEqual(fields["wait_seconds"], round(3 * load.OWNER_STATS_POLL, 3))
        # as many accepted as the run opened, or a flag (not a problem)
        fields, marks, problems = self.window(([0, 0], self.ENDED - 1), ([5, 4], self.ENDED + 1))
        self.assertEqual((problems, marks, fields["flags"]),
                         ([], dict(placement="5-4"), ["9 connections accepted in the window, the point's run "
                                                      "opened 8"]))
        # a point's connections, not its requests in flight: 9 connections of 4 pending each
        fields, marks, problems = self.window(([0, 0], self.ENDED - 1), ([5, 4], self.ENDED + 1), connections=9,
                                              pending=4)
        self.assertEqual((problems, marks, fields["connections"], fields["flags"]), ([], dict(placement="5-4"), 9, []))

    def test_a_connection_accepted_before_the_window_does_not_count_into_it(self):
        # owner 1 accepted one after the server's last file before the window: waited for until rewritten past the
        # window's beginning. A file at the clock's very value may be of before it (timestamps are the last tick's)
        for before in (self.BEGAN - 10 ** 8, self.BEGAN):
            with self.subTest(before=before - self.BEGAN):
                self.sleeps, self.rewrite = 0, (3, [2, 1], self.BEGAN + 1)
                fields, marks, problems = self.window(([2, 0], before), ([2, 5], self.ENDED + 1), connections=4)
                self.assertEqual((problems, marks, fields["flags"], self.sleeps), ([], dict(placement="4-0"), [], 3))
                self.assertEqual({owner: row["accepted"] for owner, row in fields["owners"].items()}, {"0": 0, "1": 4})
                # the end's wait alone
                self.assertEqual(fields["wait_seconds"], 0)
        # rewritten since: no wait
        self.sleeps, self.rewrite = 0, None
        self.assertEqual(self.window(([2, 1], self.BEGAN + 1), ([2, 5], self.ENDED + 1), connections=4)[1:],
                         (dict(placement="4-0"), []))
        self.assertEqual(self.sleeps, 0)

    def test_accepted_alone_by_default(self):
        # h2o's and mtd's files: {"owners": [{"accepted": N}]}
        self.hook = self.make()
        self.assertEqual(self.hook.counters, ("accepted",))
        self.path.write_text(json.dumps(dict(owners=[dict(accepted=4), dict(accepted=1)])))
        os.utime(self.path, ns=(self.ENDED - 1, self.ENDED - 1))
        state = self.hook.begin(None, "w")
        self.now = self.ENDED
        self.path.write_text(json.dumps(dict(owners=[dict(accepted=5), dict(accepted=8)])))
        os.utime(self.path, ns=(self.ENDED + 1, self.ENDED + 1))
        fields, problems = self.hook.end(None, "w", state)
        self.assertEqual((problems, fields["owners"]), ([], {"0": dict(accepted=1), "1": dict(accepted=7)}))
        self.assertEqual(self.hook.complete(fields, dict(concurrency=8, connections=8))[1], dict(placement="7-1"))
        with self.assertRaisesRegex(ValueError, "`accepted` first"):
            self.make(("sent_bytes",))

    def test_no_statistics_file_leaves_the_point_to_the_observer(self):
        fields, marks, problems = self.window(None)
        self.assertEqual((problems, marks, self.sleeps), ([], {}, 0))
        self.assertEqual((fields["owners"], fields["unknown"]), (None, "the server wrote no statistics"))

    def test_statistics_at_one_boundary_only_are_a_problem(self):
        self.assertEqual(self.hook.end(None, "w", None)[1], [])
        owner_stats(self.path, [1], self.ENDED + 1)
        fields, problems = self.hook.end(None, "w", None)
        self.assertEqual(problems, ["the owners' statistics were not written at the window's beginning and at its end"])
        self.assertEqual(self.hook.complete(fields, dict(concurrency=1, connections=1))[1], {})
        state = self.hook.begin(None, "w")
        self.path.unlink()
        fields, problems = self.hook.end(None, "w", state)
        self.assertEqual(problems, ["the owners' statistics were written at the window's beginning and not at its end"])

    def test_statistics_not_rewritten_in_time_are_a_problem(self):
        fields, marks, problems = self.window(([1, 1], self.ENDED - 5), ([2, 2], self.ENDED))
        self.assertEqual(problems, [f"the owners' statistics were not rewritten within "
                                    f"{load.OWNER_STATS_REWRITE_SECONDS} s of the window's end"])
        self.assertEqual((marks, fields["owners"]), ({}, None))
        # it polled up to the bound, no longer
        self.assertGreaterEqual(self.monotonic, load.OWNER_STATS_REWRITE_SECONDS)
        self.assertLess(self.monotonic, load.OWNER_STATS_REWRITE_SECONDS + 2 * load.OWNER_STATS_POLL)

    def test_statistics_not_rewritten_at_the_beginning_are_a_problem_too(self):
        fields, marks, problems = self.window(([1, 1], self.BEGAN), ([2, 2], self.ENDED + 1))
        why = f"the owners' statistics were not rewritten within {load.OWNER_STATS_REWRITE_SECONDS} s of the window's "
        self.assertEqual(problems, [why + "beginning"])
        self.assertEqual((marks, fields["owners"], fields["unknown"]), ({}, None, why + "beginning"))
        self.assertGreaterEqual(self.monotonic, load.OWNER_STATS_REWRITE_SECONDS)
        self.assertLess(self.monotonic, load.OWNER_STATS_REWRITE_SECONDS + 2 * load.OWNER_STATS_POLL)
        # a server that stopped writing altogether
        self.assertEqual(self.window(([1, 1], self.BEGAN))[2], [why + "beginning and end"])

    def test_counts_that_went_back_or_another_owner_count_are_problems(self):
        fields, marks, problems = self.window(([5, 5], self.ENDED - 5), ([6, 4], self.ENDED + 5))
        self.assertEqual((problems, marks), (["the owners' statistics: owner 1: accepted went back by 1"], {}))
        fields, marks, problems = self.window(([5, 5], self.ENDED - 5), ([6, 6, 0], self.ENDED + 5))
        self.assertEqual((problems, marks), (["the owners' statistics list 2 owners at the window's beginning, 3 at "
                                              "its end"], {}))
        # an unreadable file raises: the hook fails its point
        self.path.write_text(json.dumps(dict(owners=[dict(accepted="1", received_bytes=0, sent_bytes=0)])))
        with self.assertRaisesRegex(ValueError, "unreadable owners"):
            self.hook.read()


if __name__ == "__main__":
    unittest.main()
