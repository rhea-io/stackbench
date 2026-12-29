"""Each measured window's evidence (guest/agent/observe.py): /proc threads and CPU ticks, the
client's connections from ss and their ntcp owners, and ntcp's owner counter deltas, their
per-window invalidity and their plausibility against the connections."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import selftest.support  # noqa: F401  (paths)
from selftest.test_stacks import LOSS_COUNTS, VERIFICATION_KEY, VERIFICATION_SUITE

import load
import observe
from process import Failure
import stacks
from stacks import native

# The load threads of a one-connection point on the peer CPU 2.
LOAD = load.load_threads([2], 1)


def workers(threads, run=None, wait=None):
    """Xylem's worker_threads of `threads` (load.load_threads()): per CPU one of that thread_id, which ran and waited
    the ns `run` and `wait` give it ({cpu: ns}, 0 without) over its load loop."""
    return [dict(thread_id=cpu, memory_policy="none", memory_nodes=[], window_run_ns=(run or {}).get(cpu, 0),
                 window_wait_ns=(wait or {}).get(cpu, 0)) for cpu in threads["cpus"]]


# Xylem's thread of LOAD, which neither ran nor waited.
WORKERS = workers(LOAD)
STAT = """cpu  10 0 10 100 0 0 0 0 0 0
cpu0 1 2 3 4 5 6 7 8 0 0
cpu1 10 20 30 40 50 60 70 80 0 0
cpu2 9 9 9 9 9 9 9 9 0 0
intr 1 2 3
"""
SS = """0      0           198.18.0.2:40002          198.18.0.1:9308
0      0           198.18.0.2:40001          198.18.0.1:9308
0      0           198.18.0.2:40003          198.18.0.1:9312
0      0           198.18.0.2:50000          198.18.0.7:22
0      0                [::1]:51000               [::1]:22
"""
SCHEDSTAT = """version 16
timestamp 4295000000
cpu0 0 0 10 5 7 3 1000 200 9
domain0 00000003 1 2 3
cpu1 0 0 10 5 7 3 5000 600 9
cpu2 0 0 0 0 0 0 0 0 0
"""
CLIENT_PCI = "0000:00:04.0"
INTERRUPTS = """           CPU0       CPU1       CPU2
 40:          1          0          0  PCI-MSIX-0000:00:03.0   1-edge      mlx5_comp0@pci:0000:00:03.0
 60:          2          0          0  PCI-MSIX-0000:00:04.0   0-edge      mlx5_async0@pci:0000:00:04.0
 61:          5        {c1}          0  PCI-MSIX-0000:00:04.0   1-edge      mlx5_comp0@pci:0000:00:04.0
NMI:          0          0          0   Non-maskable interrupts
LOC:        {l0}        {l1}         30   Local timer interrupts
"""
NSTAT = """#kernel
IpInReceives                    {i}         0.0
TcpInSegs                       {i}         0.0
TcpOutSegs                      {o}         0.0
TcpRetransSegs                  0         0.0
TcpExtDelayedACKs               3         0.0
TcpExtTCPPureAcks               {i}         0.0
"""
# The server namespace's nstat on a linux case (every counter shown, -z).
SERVER_NSTAT = """#kernel
TcpInSegs                       {i}         0.0
TcpOutSegs                      {o}         0.0
TcpRetransSegs                  {r}         0.0
TcpExtTCPOrigDataSent           {d}         0.0
TcpExtTCPAutoCorking            {c}         0.0
"""
# The colocation and switch marks of a point without an owner thread.
UNOWNED = dict(colocated_ns_per_request=None, owner_involuntary_switches_per_second=None,
               owner_involuntary_switches_per_request=None)
QUIET = dict(received=0, transmitted=0, discarded=0, handed_off=0, handoffs_received=0, handoffs_dropped=0, redirected=0,
             redirects_dropped=0, listen_overflows=0, listen_drops=0, time_wait_connections=0, time_wait_overflows=0,
             retained_input=0, memory_throttled_writes=0, buffer_bytes=0, memory_pressure=False, memory_pressures=0,
             memory_pressure_us=0, memory_refused_opens=0, memory_refused_growths=0, ledger_split_refusals=0,
             drops=dict.fromkeys(native.NTCP_DROP_REASONS, 0), drop_events_lost=0,
             fast_path=dict(supported=True, active=False, retx_ring_live=0, rx_fallbacks=dict(seq_out_of_order=0)),
             **{name: 0 for name in (*native.LOSS_COUNTERS, *native.CHECKSUM_COUNTERS,
                                     *native.OWNER_BUFFER_COUNTERS, *native.AUTOCORK_COUNTERS,
                                     *native.RECEIVE_MEMORY_COUNTERS, *native.RX_FRAME_COUNTERS,
                                     *native.ICMP_COUNTERS)})


def task(root, pid, tid, comm, start, run, wait, cpu=3, affinity="0-8", voluntary=0, nonvoluntary=0):
    """A /proc/<pid>/task/<tid> of a thread as the kernel prints it."""
    directory = Path(root) / str(pid) / "task" / str(tid)
    directory.mkdir(parents=True, exist_ok=True)
    fields = ["S", "1", str(pid), str(pid), "0", "-1"] + ["0"] * 13 + [str(start)] + ["0"] * 16 + [str(cpu)] + ["0"] * 13
    (directory / "stat").write_text(f"{tid} ({comm}) {' '.join(fields)}\n")
    (directory / "schedstat").write_text(f"{run} {wait} {run // 1000}\n")
    (directory / "status").write_text(f"Name:\t{comm}\nCpus_allowed:\tff\nCpus_allowed_list:\t{affinity}\n"
                                      f"voluntary_ctxt_switches:\t{voluntary}\n"
                                      f"nonvoluntary_ctxt_switches:\t{nonvoluntary}\n")
    return directory


class ProcTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_cpu_ticks(self):
        self.assertEqual(observe.cpu_times(STAT, [1, 0]), {
            0: dict(user=1, nice=2, system=3, idle=4, iowait=5, irq=6, softirq=7, steal=8),
            1: dict(user=10, nice=20, system=30, idle=40, iowait=50, irq=60, softirq=70, steal=80)})
        with self.assertRaisesRegex(Failure, r"no CPUs \[5\]"):
            observe.cpu_times(STAT, [0, 5])

    def test_threads_and_their_window(self):
        # a comm with spaces and parentheses, as the kernel allows
        task(self.tmp, 100, 100, "searchd", 50, 1000, 10)
        task(self.tmp, 100, 101, "work (1) x", 60, 5000, 20, cpu=1, affinity="1", voluntary=7, nonvoluntary=2)
        task(self.tmp, 100, 102, "gone", 70, 7000, 30)
        before = observe.threads(self.tmp, [100, 999])
        self.assertEqual(before[(100, 101, 60)], dict(pid=100, tid=101, start=60, comm="work (1) x", cpu=1,
                                                      affinity="1", run_ns=5000, wait_ns=20, timeslices=5,
                                                      voluntary_switches=7, nonvoluntary_switches=2))
        task(self.tmp, 100, 100, "searchd", 50, 4000, 15, affinity="0-3")
        task(self.tmp, 100, 101, "work (1) x", 60, 9000, 120, cpu=2, affinity="1", voluntary=19, nonvoluntary=5)
        shutil.rmtree(self.tmp / "100/task/102")
        # tid 103 is new; tid 102 came back as another thread (another start)
        task(self.tmp, 100, 103, "new", 80, 300, 3)
        task(self.tmp, 100, 102, "reused", 90, 200, 2)
        rows = observe.thread_deltas(before, observe.threads(self.tmp, [100]))
        self.assertEqual([(r["tid"], r["comm"], r["state"], r["run_ns"], r["wait_ns"]) for r in rows], [
            (100, "searchd", "kept", 3000, 5), (101, "work (1) x", "kept", 4000, 100),
            (102, "gone", "disappeared", 7000, 30), (102, "reused", "appeared", 200, 2), (103, "new", "appeared", 300, 3)])
        self.assertEqual((rows[0]["affinity"], rows[0]["affinity_before"]), ("0-3", "0-8"))
        self.assertEqual(rows[1]["cpu"], 2)
        self.assertNotIn("affinity_before", rows[1])
        # the context switches grown; a thread seen on another CPU at the beginning says which
        self.assertEqual((rows[1]["voluntary_switches"], rows[1]["nonvoluntary_switches"], rows[1]["cpu_before"]),
                         (12, 3, 1))
        self.assertNotIn("cpu_before", rows[0])

    def test_a_thread_status_without_context_switches_is_refused(self):
        directory = task(self.tmp, 1, 1, "x", 1, 1, 1)
        (directory / "status").write_text("Name:\tx\nCpus_allowed_list:\t0\nvoluntary_ctxt_switches:\t1\n")
        with self.assertRaisesRegex(Failure, "no context switches in its status"):
            observe.threads(self.tmp, [1])

    def test_a_thread_that_is_there_must_be_readable(self):
        (task(self.tmp, 1, 1, "x", 1, 1, 1) / "schedstat").unlink()
        with self.assertRaises(FileNotFoundError):
            observe.threads(self.tmp, [1])

    def test_schedstat_nstat_and_interrupts(self):
        self.assertEqual(observe.schedstat(SCHEDSTAT), (16, {
            0: dict(rq_cpu_time_ns=1000, run_delay_ns=200), 1: dict(rq_cpu_time_ns=5000, run_delay_ns=600),
            2: dict(rq_cpu_time_ns=0, run_delay_ns=0)}))
        self.assertEqual(observe.schedstat("version 14\ncpu0 1 2 3\n"), (14, None))
        self.assertEqual(observe.nstat(NSTAT.format(i=7, o=9))["TcpOutSegs"], 9)
        with self.assertRaisesRegex(Failure, r"nstat shows no \['TcpRetransSegs'\]"):
            observe.nstat("TcpInSegs 1 0.0\nTcpOutSegs 1 0.0\nTcpExtDelayedACKs 1 0.0\n")
        self.assertEqual(observe.interrupts(INTERRUPTS.format(c1=4, l0=10, l1=20), CLIENT_PCI), {
            60: dict(name="mlx5_async0@pci:0000:00:04.0", counts={0: 2, 1: 0, 2: 0}),
            61: dict(name="mlx5_comp0@pci:0000:00:04.0", counts={0: 5, 1: 4, 2: 0})})

    def test_busy(self):
        # a 1 s window of 100 ticks: all but its 20 idle and 5 iowait ones, so its irq, softirq and steal ticks and
        # the 10 ticks of short runs the tick missed (the fields sum to 90) too
        ticks = dict(dict.fromkeys(observe.CPU_FIELDS, 0), user=30, softirq=30, irq=2, steal=3, idle=20, iowait=5)
        self.assertEqual(observe.busy(ticks, None, 1.0, 100), dict(busy=0.75, by="idle", busy_ticks=65 / 90,
                                                                   busy_rq_cpu_time=None, irq=2, softirq=30,
                                                                   irq_softirq_share=0.32))
        # rq_cpu_time, beside it, leaves out the interrupts and softirqs taken while the CPU idled
        rq = observe.busy(ticks, dict(rq_cpu_time_ns=3e8, run_delay_ns=0), 1.0, 100)
        self.assertEqual((rq["busy"], rq["by"], rq["busy_rq_cpu_time"]), (0.75, "idle", 0.3))
        # the same ticks over 2 s: the CPU idled the 100 ticks /proc/stat has not counted yet
        self.assertEqual(observe.busy(ticks, None, 2.0, 100)["busy"], 0.875)
        # no window, or no tick counted in it: not known
        self.assertEqual(observe.busy(ticks, None, 0.0, 100)["busy"], None)
        self.assertEqual(observe.busy(dict.fromkeys(observe.CPU_FIELDS, 0), None, 1.0, 100),
                         dict(busy=None, by="idle", busy_ticks=None, busy_rq_cpu_time=None, irq=0, softirq=0,
                              irq_softirq_share=0.0))

    def test_the_real_proc(self):
        # the kernel's own format: this process's threads and CPU 0
        found = observe.threads(Path("/proc"), [os.getpid()])
        self.assertIn(os.getpid(), [key[1] for key in found])
        self.assertTrue(all(row["run_ns"] > 0 or row["timeslices"] >= 0 for row in found.values()))
        self.assertEqual(set(observe.cpu_times(Path("/proc/stat").read_text(), [0])[0]), set(observe.CPU_FIELDS))


class ConnectionsTest(unittest.TestCase):
    def test_the_clients_connections_to_the_server_address(self):
        self.assertEqual(observe.connections(SS, "198.18.0.1"), [
            dict(remote="198.18.0.2", remote_port=40001, remote_interface=None, local="198.18.0.1", local_port=9308),
            dict(remote="198.18.0.2", remote_port=40002, remote_interface=None, local="198.18.0.1", local_port=9308),
            dict(remote="198.18.0.2", remote_port=40003, remote_interface=None, local="198.18.0.1", local_port=9312)])
        self.assertEqual(observe.connections("", "198.18.0.1"), [])
        with self.assertRaisesRegex(Failure, "unreadable line"):
            observe.connections("0 0 198.18.0.1:1\n", "198.18.0.1")
        with self.assertRaisesRegex(Failure, "unreadable line"):
            observe.connections("0 0 [::1]:5 198.18.0.1:9308\n", "198.18.0.1")

    def test_a_socket_bound_to_a_device_names_it(self):
        # mt-105 (b): Xylem's sockets of hardware timestamps are bound to the client interface
        line = "0      18     198.18.0.2%enp0s4:45688 198.18.0.1:2117"
        self.assertEqual(observe.connections(line + "\n" + SS, "198.18.0.1")[0],
                         dict(remote="198.18.0.2", remote_port=45688, remote_interface="enp0s4", local="198.18.0.1",
                              local_port=2117))
        # a scope on the peer too, and bound IPv6 connections elsewhere, are read
        self.assertEqual(observe.connections("0 0 198.18.0.2%eth1:7 198.18.0.1%eth1:9\n"
                                             "0 0 [fe80::1]%eth0:51000 [fe80::2]:22\n", "198.18.0.1"),
                         [dict(remote="198.18.0.2", remote_port=7, remote_interface="eth1", local="198.18.0.1",
                               local_port=9)])
        # an empty, double or slashed scope, none before the port, a bare or IPv6 address to the server
        for words in ("198.18.0.2%:1 198.18.0.1:9", "198.18.0.2%eth0 198.18.0.1:9", "198.18.0.2%a%b:1 198.18.0.1:9",
                      "198.18.0.2%eth0:x 198.18.0.1:9", "198.18.0.2:1%eth0 198.18.0.1:9",
                      "198.18.0.2 %eth0:1 198.18.0.1:9", "198.18.0.2%eth/0:1 198.18.0.1:9",
                      "fe80::1%eth0:1 198.18.0.1:9", "[fe80::1]%eth0:1 198.18.0.1:9",
                      "198.18.0.2%eth0:1 198.18.0.1%:9", "198.18.0.2:1 *:*"):
            with self.subTest(words), self.assertRaisesRegex(Failure, "unreadable line"):
                observe.connections(f"0 0 {words}\n", "198.18.0.1")

    def test_the_owner_of_each_connection(self):
        # the verification suite's flows, the server at their destination address
        table = [0, 1, 2, 3, 3, 2, 1, 0]
        status = dict(address="x", steering=dict(mode="rss", table=table, key=list(VERIFICATION_KEY)),
                      members=[dict(owner=o, address="x") for o in range(4)])
        flows = [dict(remote=source, remote_port=sport, local=destination, local_port=dport)
                 for destination, source, dport, sport, _, _ in VERIFICATION_SUITE]
        counts, why = observe.placement(status, flows)
        expected = [table[l4 & 7] for *_, l4 in VERIFICATION_SUITE]
        self.assertEqual(([f["owner"] for f in flows], why), (expected, None))
        self.assertEqual(counts, {str(o): expected.count(o) for o in range(4)})
        # a status that does not tell gives no owners, and says why
        status["steering"] = dict(mode="rss", key_octets=40, table=table)
        self.assertEqual(observe.placement(status, flows)[0], None)
        self.assertIn("records no RSS key", observe.placement(status, flows)[1])
        self.assertEqual(observe.placement(None, flows), (None, "the server wrote no status"))


class FakeSystem:
    """case.System's side for Observer under the guest `root`: ss's output is `ss`, its exit
    `code`; a `slow` ss outlives its bound; nstat shows `tcp` (TcpInSegs, TcpOutSegs), and in the server's
    namespace `server_tcp` (SERVER_NSTAT's i, o, r, d, c)."""

    def __init__(self, root, pids, ss=SS, code=0, slow=False):
        self.root, self.proc, self.pids = Path(root), Path(root) / "proc", pids
        self.ss_text, self.code, self.slow = ss, code, slow
        self.started, self.signals, self.calls = [], [], []
        self.tcp = [100, 200]
        self.server_tcp = dict(i=200, o=100, r=0, d=90, c=5)

    def path(self, text):
        return self.root / text.lstrip("/")

    def call(self, argv, name, seconds):
        self.calls.append((name, argv))
        if "-server-nstat-" in name:
            return SERVER_NSTAT.format(**self.server_tcp)
        return NSTAT.format(i=self.tcp[0], o=self.tcp[1])

    def session_pids(self, proc):
        return list(self.pids)

    def in_namespace(self, namespace, argv):
        return ["ip", "netns", "exec", namespace, *argv] if namespace else list(argv)

    def pinned(self, cpus, argv):
        return ["taskset", "-c", stacks.cpu_list(cpus), *argv]

    def start(self, argv, name, stdout=None):
        self.started.append((name, argv))
        Path(stdout).write_text("" if self.slow else self.ss_text)
        log = Path(stdout).with_suffix(".log")
        log.write_text("ss: errors\n")
        return SimpleNamespace(returncode=None), log

    def wait(self, proc, seconds):
        if self.slow and not self.signals:
            raise Failure(f"command timed out after {seconds}s")
        return None if self.signals else self.code

    def signal(self, proc, sig):
        self.signals.append(sig)


class Owners:
    """ntcp's owners answering snapshot requests: on each poll (the snapshot's sleep), every
    owner in `answering` answers the requested token with its counters, which grow by
    `growth` (owner -> {counter: per answer}) at each answer: a drop reason's name grows it and
    discarded, an events bucket's name grows it and epoll_waits, polls_empty grows the empty received bucket too,
    drives_flush and drives_service grow clock_reads too (each drive reads the clock), and "received_per_drive"
    ({bucket: per answer}) grows the received buckets. With `residence`, each owner's shim counts hold a residence
    record (stacks/ntcp/src/residence.rs), whose growth "residence" is the samples per answer: each a
    response, a lower bound in the 1024 ns bucket, an upper in the 2048 ns one, no deferral, a pickup wait of 0, its
    time in the owner in the 1024 ns bucket, none ahead, and one rx drive in the 1024 ns bucket (the longest rx drive);
    its tick_ns grows by a second at every answer. The port's device counters (PORT_BUFFER_COUNTERS), read once
    per poll that answers a token, grow by `port_growth` ({counter: per read}) and are written as the status
    writer does: port.since_start.snapshot with the token, none in an owner's counters. With
    `rx_missed_unmeasured` (a reason) the port does not measure rx_missed: null, with the reason beside it."""

    def __init__(self, path, owners=4, answering=None, growth=None, steering=None, residence=False,
                 port_growth=None, rx_missed_unmeasured=None):
        self.path, self.owners = Path(path), owners
        self.answering = set(range(owners) if answering is None else answering)
        self.growth = growth or {}
        self.port_growth = port_growth or {}
        self.port = dict.fromkeys(native.PORT_BUFFER_COUNTERS, 0)
        if rx_missed_unmeasured is not None:
            self.port.update(rx_missed=None, rx_missed_unmeasured=rx_missed_unmeasured)
        self.port_read = None
        self.counters = {o: json.loads(json.dumps(QUIET)) for o in range(owners)}
        # keys sorted, as the shim's serde_json writes them
        self.refusals = {o: dict(eaddrnotavail=0, emfile=0, enomem=0) for o in range(owners)}
        self.shims = {o: dict(dict.fromkeys(native.NTCP_SHIM_COUNTS, 0),
                              events_per_wait=dict.fromkeys(native.NTCP_EVENT_BUCKETS, 0),
                              received_per_drive=dict.fromkeys(native.NTCP_RECEIVE_BUCKETS, 0),
                              **{name: dict.fromkeys(buckets, 0) for name, buckets in native.NTCP_SHIM_HISTOGRAMS.items()
                                 if name not in ("events_per_wait", "received_per_drive")})
                      for o in range(owners)}
        if residence:
            for shim in self.shims.values():
                shim["residence"] = dict(
                    rx_timestamps=dict(supported=True, queue_enabled=True),
                    counts=dict.fromkeys(native.NTCP_RESIDENCE_COUNTS, 0), fit=None, bucket_scheme="ns: ...",
                    tick_ns=1_000_000_000,
                    histograms={name: {} for name in (*native.NTCP_RESIDENCE_HISTOGRAMS, *native.NTCP_RESIDENCE_SPLIT)},
                    ahead=dict(columns="requests: ...", by_lower_ns={}),
                    drives=dict({f"{kind}_ns": {} for kind in native.NTCP_RESIDENCE_DRIVES},
                                longest=dict.fromkeys(native.NTCP_RESIDENCE_DRIVES)))
        self.snapshots = {o: None for o in range(owners)}
        self.steering = steering or dict(mode="rss", algorithm="Default", key_octets=40, table=[0, 1, 2, 3])
        self.write()

    def write(self):
        self.path.write_text(json.dumps(dict(
            schema=native.NTCP_STATUS_SCHEMA, address="198.18.0.1", owners=self.owners, steering=self.steering,
            port=dict(since_start=dict(snapshot=self.port_read, finish=None)),
            members=[dict(owner=o, address="198.18.0.1", state="running", snapshot=self.snapshots[o])
                     for o in range(self.owners)])))

    def poll(self, _seconds):
        token = Path(str(self.path) + ".snapshot").read_text().strip()
        if any((self.snapshots[owner] or {}).get("token") != token for owner in self.answering):
            for name, step in self.port_growth.items():
                self.port[name] += step
            self.port_read = dict(self.port, token=token)
        for owner in self.answering:
            if (self.snapshots[owner] or {}).get("token") != token:
                shim = self.shims[owner]
                # (a test may have taken either away from the record, for the hook to refuse)
                if "tick_ns" in shim.get("residence", {}):
                    shim["residence"]["tick_ns"] += 1_000_000_000
                if "drives" in shim.get("residence", {}):
                    # a snapshot starts the longest drives anew
                    shim["residence"]["drives"]["longest"] = dict.fromkeys(native.NTCP_RESIDENCE_DRIVES)
                for name, step in self.growth.get(owner, {}).items():
                    if name == "residence":
                        record = shim["residence"]
                        for count in ("responses", "samples", "samples_flush", "stamped_reads"):
                            record["counts"][count] += step
                        for histogram, lower in (("lower_ns", "1024"), ("upper_ns", "2048"), ("deferral_ns", "0"),
                                                 ("pickup_ns", "0"), ("in_owner_ns", "1024")):
                            buckets = record["histograms"][histogram]
                            buckets[lower] = buckets.get(lower, 0) + step
                        row = record["ahead"]["by_lower_ns"].setdefault("1024", {})
                        row["0"] = row.get("0", 0) + step
                        drives = record["drives"]
                        drives["rx_ns"]["1024"] = drives["rx_ns"].get("1024", 0) + step
                        drives["longest"]["rx"] = dict(ns=1024, tick_ns=record["tick_ns"])
                        continue
                    if name in native.NTCP_EVENT_BUCKETS:
                        # an epoll_wait of that bucket counts in epoll_waits too
                        shim["events_per_wait"][name] += step
                        shim["epoll_waits"] += step
                        continue
                    if name in native.NTCP_SHIM_HISTOGRAMS:
                        # a histogram ({bucket: per answer}); a drive by its frames counts as a drive too
                        for bucket, drives in step.items():
                            shim[name][bucket] += drives
                        kind = dict(transmitted_per_flush_drive="drives_flush",
                                    transmitted_per_service_drive="drives_service").get(name)
                        if kind:
                            shim[kind] += sum(step.values())
                            shim["clock_reads"] += sum(step.values())
                        continue
                    if name in native.NTCP_DROP_REASONS:
                        # a discard counts in discarded too
                        self.counters[owner]["drops"][name] += step
                        self.counters[owner]["discarded"] += step
                        continue
                    if name == "polls_empty":
                        shim["received_per_drive"]["0"] += step
                    if name in ("drives_flush", "drives_service"):
                        shim["clock_reads"] += step
                    target = (self.refusals if name in self.refusals[owner] else
                              self.shims if name in native.NTCP_SHIM_COUNTS else self.counters)
                    target[owner][name] += step
                self.snapshots[owner] = dict(token=token, counters=json.loads(json.dumps(self.counters[owner])),
                                             refusals=dict(self.refusals[owner]),
                                             shim=json.loads(json.dumps(shim)))
        self.write()


class HooksTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.proc = self.tmp / "proc"
        self.proc.mkdir()
        (self.proc / "stat").write_text(STAT)
        (self.proc / "interrupts").write_text(INTERRUPTS.format(c1=4, l0=10, l1=20))
        for irq in (60, 61):
            (self.proc / f"irq/{irq}").mkdir(parents=True)
            (self.proc / f"irq/{irq}/smp_affinity_list").write_text("0-2\n")
        task(self.proc, 7, 7, "searchd", 1, 100, 10)
        cpus = dict(stacks.roles("ntcp", 4), target=[0, 1], server=[0, 1], peer=[2])
        self.status = self.tmp / native.NTCP_STATUS
        self.ctx = SimpleNamespace(case=dict(name="v-4"), cpus=cpus, work=self.tmp, client_namespace="client-ns",
                                   server_address="198.18.0.1", server=SimpleNamespace(proc=None),
                                   native=dict(status=str(self.status)), config={})

    def observe(self, system, window="w", during=None):
        observer = observe.Observer(system, CLIENT_PCI)
        state = observer.begin(self.ctx, window)
        if during:
            during()
        return observer, observer.end(self.ctx, window, state)

    def test_threads_cpus_and_connections_of_a_window(self):
        system = FakeSystem(self.tmp, [7])
        self.ctx.native = {}
        (self.proc / "schedstat").write_text(SCHEDSTAT)

        def during():
            task(self.proc, 7, 7, "searchd", 1, 900, 30)
            (self.proc / "stat").write_text(STAT.replace("cpu1 10 20 30", "cpu1 15 20 33")
                                            .replace("cpu2 9 9 9 9 9 9 9 9", "cpu2 99 9 9 9 9 9 19 9"))
            (self.proc / "schedstat").write_text(SCHEDSTAT.replace("cpu1 0 0 10 5 7 3 5000 600", "cpu1 0 0 10 5 7 3 7000 650"))
            (self.proc / "interrupts").write_text(INTERRUPTS.format(c1=40, l0=10, l1=20))
            (self.proc / "irq/61/smp_affinity_list").write_text("1\n")
            system.tcp = [1100, 2700]
        observer, (fields, problems) = self.observe(system, during=during)
        self.assertEqual(problems, [])
        # nstat at both boundaries, in the client namespace on the observer CPU
        self.assertEqual(system.calls, [(f"w-nstat-{phase}", ["ip", "netns", "exec", "client-ns", "taskset", "-c",
                                                              "16", "nstat", "-a", "-s", "-z"])
                                        for phase in ("begin", "end")])
        self.assertEqual((fields["client_tcp"]["counters"]["TcpInSegs"], fields["client_tcp"]["counters"]["TcpOutSegs"],
                          fields["client_tcp"]["counters"]["TcpExtDelayedACKs"]), (1000, 2500, 0))
        self.assertEqual(fields["schedstat_version"], 16)
        self.assertEqual(fields["cpus"]["1"]["schedstat"], dict(rq_cpu_time_ns=2000, run_delay_ns=50))
        # the client VF's IRQs, not the server VF's: affinity and interrupts per CPU over the window
        self.assertEqual(fields["client_irqs"], {
            "60": dict(name="mlx5_async0@pci:0000:00:04.0", affinity="0-2", counts={"0": 0, "1": 0, "2": 0}),
            "61": dict(name="mlx5_comp0@pci:0000:00:04.0", affinity="1", affinity_before="0-2",
                       counts={"0": 0, "1": 36, "2": 0})})
        # the one read inside the window: ss after its delay, in the client namespace, on the observer CPU
        (name, argv), = system.started
        self.assertEqual(name, "w-ss")
        self.assertEqual(argv, ["ip", "netns", "exec", "client-ns", "taskset", "-c", "16", "sh", "-c",
                                f'sleep {observe.SS_DELAY_SECONDS} && exec "$@"', "sh", "ss", "-tnH", "state",
                                "established"])
        zero = dict(rq_cpu_time_ns=0, run_delay_ns=0)
        self.assertEqual(fields["cpus"], {
            "0": dict(dict.fromkeys(observe.CPU_FIELDS, 0), schedstat=zero),
            "1": dict(dict.fromkeys(observe.CPU_FIELDS, 0), user=5, system=3,
                      schedstat=dict(rq_cpu_time_ns=2000, run_delay_ns=50)),
            "2": dict(dict.fromkeys(observe.CPU_FIELDS, 0), user=90, softirq=10, schedstat=zero)})
        # with the point, over a window of 1 s: segments per request; the load CPU 2, 90 user and 10 softirq ticks
        # and none idle, is busy all of the window though schedstat's rq_cpu_time saw no task run there: a closed
        # loop's client bound. The load threads go by the connections: one, with 4 requests in flight
        hz = os.sysconf("SC_CLK_TCK")
        fields["seconds"] = 1.0
        completed, marks, deviations = observer.complete(fields, dict(completed=500, concurrency=4, connections=1,
                                                                      load_threads=LOAD, worker_threads=WORKERS,
                                                                      mode="closed-loop"))
        self.assertIs(completed, fields)
        self.assertEqual(fields["client_tcp"]["per_request"], dict(TcpInSegs=2.0, TcpOutSegs=5.0, TcpRetransSegs=0.0))
        self.assertEqual(fields["client"]["load"], [2])
        self.assertEqual(fields["client"]["cpus"]["2"], dict(busy=1.0, by="idle", busy_ticks=1.0, busy_rq_cpu_time=0.0,
                                                             irq=0, softirq=10, irq_softirq_share=10 / hz))
        # the server CPUs 0 and 1: CPU 1's 5 user and 3 system ticks over 500 requests
        self.assertEqual((marks, deviations, fields["client"]["bound"]),
                         (dict(client_bound=True, placement=None, server_cpu_us_per_request=8e6 / hz / 500,
                               **UNOWNED), [dict(phase="window", kind="client_bound", cpu=2, busy=1.0, by="idle",
                                                 run_delay_share=0.0, window_run_ns=0, window_wait_ns=0,
                                                 rq_cpu_time_ns=0, judged_wait_ns=0, wait_share=0.0, rules=["busy"])],
                          True))
        # load thread 0 on CPU 2 waited none of it to run, nor did its CPU's run queue
        self.assertEqual(fields["client"]["wait"], dict(threshold=observe.RUN_DELAY_BOUND, source=observe.WAIT_SOURCE,
                                                        threads=[dict(thread=0, cpu=2, window_run_ns=0, window_wait_ns=0,
                                                                      rq_cpu_time_ns=0, other_run_ns=0, judged_wait_ns=0,
                                                                      share=0.0)]))
        self.assertEqual(fields["client"]["run_delay"], dict(source=observe.RUN_DELAY_SOURCE, threads=[
            dict(thread=0, cpu=2, run_delay_ns=0, share=0.0)]))
        self.assertEqual(fields["client"]["rules"], ["busy"])
        # searchd alone: no owner thread to place the load by
        self.assertEqual(fields["placement"], dict(by="owner_threads", signature=None, unknown=observe.NO_OWNER_THREAD))
        (row,) = fields["threads"]
        self.assertEqual((row["comm"], row["state"], row["run_ns"], row["wait_ns"]), ("searchd", "kept", 800, 20))
        connections = fields["connections"]
        self.assertEqual((connections["exit_status"], connections["count"]), (0, 3))
        self.assertEqual(connections["flows"][0], dict(remote="198.18.0.2", remote_port=40001, remote_interface=None,
                                                       local="198.18.0.1", local_port=9308))
        # a stack without a status file: no owners
        self.assertNotIn("owners", connections)
        self.assertEqual(observer.placements, {})
        json.dumps(fields)

    def test_a_linux_server_namespaces_tcp_counters_of_a_window(self):
        # the server on the guest kernel's TCP, in the root namespace: its nstat there too, at both boundaries
        system = FakeSystem(self.tmp, [7])
        self.ctx.native = dict(stack="linux", namespace=None)

        def during():
            system.server_tcp = dict(i=1200, o=2100, r=3, d=1590, c=405)
        observer, (fields, problems) = self.observe(system, during=during)
        self.assertEqual(problems, [])
        nstat = ["taskset", "-c", "16", "nstat", "-a", "-s", "-z"]
        self.assertEqual(system.calls, [call for phase in ("begin", "end")
                                        for call in ((f"w-nstat-{phase}", ["ip", "netns", "exec", "client-ns", *nstat]),
                                                     (f"w-server-nstat-{phase}", nstat))])
        self.assertEqual((fields["server_tcp"]["namespace"], fields["server_tcp_unknown"]), (None, None))
        counters = fields["server_tcp"]["counters"]
        self.assertEqual({name: counters[name] for name in observe.SERVER_NSTAT_REQUIRED},
                         dict(TcpOutSegs=2000, TcpRetransSegs=3, TcpExtTCPOrigDataSent=1500, TcpExtTCPAutoCorking=400))
        # the client's are its own namespace's
        self.assertEqual(fields["client_tcp"]["counters"]["TcpOutSegs"], 0)
        observer.complete(fields, dict(completed=500, concurrency=1, connections=1, load_threads=LOAD,
                                       worker_threads=WORKERS,
                                       mode="closed-loop"))
        self.assertEqual(fields["server_tcp"]["per_request"],
                         dict(TcpOutSegs=4.0, TcpRetransSegs=0.006, TcpExtTCPOrigDataSent=3.0,
                              TcpExtTCPAutoCorking=0.8))
        observer.complete(fields, dict(completed=0, concurrency=1, connections=1, load_threads=LOAD,
                                       worker_threads=WORKERS, mode="poisson"))
        self.assertEqual(fields["server_tcp"]["per_request"], dict.fromkeys(observe.SERVER_NSTAT_REQUIRED))
        json.dumps(fields)

    def test_the_server_namespaces_counters_are_checked(self):
        # (negative controls) an nstat without a required counter is refused; a counter that went back is a
        # problem of the window
        system = FakeSystem(self.tmp, [7])
        self.ctx.native = dict(stack="linux", namespace=None)
        with self.assertRaisesRegex(Failure, r"nstat shows no \['TcpExtTCPAutoCorking'\]"):
            observe.nstat(SERVER_NSTAT.format(i=1, o=1, r=0, d=1, c=0).replace("TcpExtTCPAutoCorking", "TcpExtX"),
                          observe.SERVER_NSTAT_REQUIRED)
        # the client's nstat need not show them
        self.assertNotIn("TcpExtTCPAutoCorking", observe.nstat(NSTAT.format(i=1, o=1)))

        def during():
            system.server_tcp = dict(system.server_tcp, o=90)
        _, (fields, problems) = self.observe(system, during=during)
        self.assertEqual(problems, ["server nstat TcpOutSegs went back by 10"])
        self.assertEqual(fields["server_tcp"]["counters"]["TcpOutSegs"], -10)

    def test_no_server_tcp_counters_off_the_kernels_tcp(self):
        # ntcp (or any userspace stack) and a case naming no stack: no nstat in the server's namespace, the
        # reason recorded instead
        for native, why in ((dict(stack="ntcp", namespace=None),
                             "the server runs on ntcp's TCP, not the guest kernel's: nstat does not count it"),
                            (dict(stack="mtcp", namespace="mtcp-ns"),
                             "the server runs on mtcp's TCP, not the guest kernel's: nstat does not count it"),
                            ({}, "the case names no stack")):
            with self.subTest(native=native):
                system = FakeSystem(self.tmp, [7])
                self.ctx.native = native
                observer, (fields, problems) = self.observe(system)
                self.assertEqual(problems, [])
                self.assertEqual([name for name, _ in system.calls], ["w-nstat-begin", "w-nstat-end"])
                self.assertEqual((fields["server_tcp"], fields["server_tcp_unknown"]), (None, why))
                observer.complete(fields, dict(completed=5, concurrency=1, connections=1, load_threads=LOAD,
                                               worker_threads=WORKERS,
                                               mode="poisson"))
                self.assertIsNone(fields["server_tcp"])

    def test_the_servers_cpu_time_per_request(self):
        # user, system, irq and softirq ticks of every server CPU, the target ones among them; not nice, idle,
        # iowait or steal, and no peer CPU's
        self.ctx.native = {}
        self.ctx.cpus = dict(self.ctx.cpus, target=[0], server=[0, 1], peer=[2])

        def during():
            (self.proc / "stat").write_text(STAT.replace("cpu0 1 2 3 4 5 6 7 8", "cpu0 5 9 5 54 5 7 10 8")
                                            .replace("cpu1 10 20 30 40 50 60 70 80", "cpu1 12 20 30 40 55 60 72 89")
                                            .replace("cpu2 9 9 9 9 9 9 9 9", "cpu2 99 9 9 9 9 9 9 9"))
        observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]), during=during)
        self.assertEqual(fields["server"], dict(cpus=[0, 1], target=[0]))
        tick = 1e6 / os.sysconf("SC_CLK_TCK")
        _, marks, _ = observer.complete(fields, dict(completed=200, concurrency=1, connections=1, load_threads=LOAD,
                                                     worker_threads=WORKERS, mode="poisson"))
        self.assertEqual(fields["server_cpu"], dict(
            fields=["user", "system", "irq", "softirq"], by="ticks", cpus=[0, 1], target=[0], other=[1],
            per_cpu_us={"0": 10 * tick, "1": 4 * tick}, us=dict(total=14 * tick, target=10 * tick, other=4 * tick),
            completed=200, us_per_request=dict(total=14 * tick / 200, target=10 * tick / 200, other=4 * tick / 200)))
        self.assertEqual(marks["server_cpu_us_per_request"], 14 * tick / 200)
        # no completed request: nothing to divide by
        observer.complete(fields, dict(completed=0, concurrency=1, connections=1, load_threads=LOAD,
                                       worker_threads=WORKERS, mode="poisson"))
        self.assertEqual(fields["server_cpu"]["us_per_request"], dict(total=None, target=None, other=None))
        self.assertEqual(fields["server_cpu"]["us"]["total"], 14 * tick)
        json.dumps(fields)

    def test_owner_cpus_outside_the_server_cpus_are_refused(self):
        self.ctx.native = {}
        self.ctx.cpus = dict(self.ctx.cpus, target=[0, 2], server=[0, 1])
        observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]))
        with self.assertRaisesRegex(Failure, r"owner CPUs \[0, 2\] outside the server CPUs \[0, 1\]"):
            observer.complete(fields, dict(completed=1, concurrency=1, connections=1, load_threads=LOAD,
                                           worker_threads=WORKERS, mode="poisson"))

    def test_the_kernels_files_under_its_root_and_the_servers_threads_under_its_proc(self):
        # a guest root apart from the /proc of the server's processes (the selftests' FakeGuest)
        system = FakeSystem(self.tmp, [7])
        system.proc = self.tmp / "processes"
        task(system.proc, 7, 7, "elsewhere", 1, 100, 10)
        self.ctx.native = {}
        _, (fields, problems) = self.observe(system)
        self.assertEqual(([row["comm"] for row in fields["threads"]], problems), (["elsewhere"], []))
        self.assertEqual(sorted(fields["cpus"]), ["0", "1", "2"])
        self.assertEqual(sorted(fields["client_irqs"]), ["60", "61"])

    def test_a_busy_load_cpu_marks_the_point_client_bound(self):
        self.ctx.native = {}

        def during():
            (self.proc / "stat").write_text(STAT.replace("cpu2 9 9 9 9 9 9 9 9", "cpu2 99 9 9 10 9 9 9 9"))
        system = FakeSystem(self.tmp, [7])
        observer, (fields, _) = self.observe(system, during=during)
        # without /proc/schedstat; over a window of 1 s, all but its one idle tick
        self.assertEqual(fields["schedstat_version"], None)
        hz = os.sysconf("SC_CLK_TCK")
        fields["seconds"] = 1.0
        _, marks, deviations = observer.complete(fields, dict(completed=0, concurrency=1, connections=1,
                                                              load_threads=LOAD,
                                                              worker_threads=workers(LOAD, run={2: 900000000},
                                                                                     wait={2: 2000000}),
                                                              mode="closed-loop"))
        self.assertEqual(fields["client_tcp"]["per_request"], dict.fromkeys(observe.PER_REQUEST))
        self.assertEqual(marks, dict(client_bound=True, placement=None, server_cpu_us_per_request=None, **UNOWNED))
        # without schedstat neither the CPU's run queue delay nor its rq_cpu_time is known: the thread's own wait
        # (0.2%) alone is judged, and the busy rule marks the point
        self.assertEqual(deviations, [dict(phase="window", kind="client_bound", cpu=2, busy=1 - 1 / hz, by="idle",
                                           run_delay_share=None, window_run_ns=900000000, window_wait_ns=2000000,
                                           rq_cpu_time_ns=None, judged_wait_ns=2000000, wait_share=0.002,
                                           rules=["busy"])])
        self.assertEqual((fields["client"]["bound"], fields["client"]["threshold"]), (True, observe.CLIENT_BOUND))
        self.assertEqual(fields["client"]["run_delay"]["threads"],
                         [dict(thread=0, cpu=2, run_delay_ns=None, share=None)])
        self.assertEqual(fields["client"]["wait"]["threads"],
                         [dict(thread=0, cpu=2, window_run_ns=900000000, window_wait_ns=2000000, rq_cpu_time_ns=None,
                               other_run_ns=None, judged_wait_ns=2000000, share=0.002)])

    def test_every_load_cpu_of_the_point_may_mark_it_client_bound(self):
        # Xylem's threads on the peer CPUs 1 and 2, 4 connections each: the second one's CPU is busy
        self.ctx.native = {}
        self.ctx.cpus = dict(self.ctx.cpus, target=[0], server=[0], peer=[1, 2])

        def during():
            (self.proc / "stat").write_text(STAT.replace("cpu2 9 9 9 9 9 9 9 9", "cpu2 99 9 9 10 9 9 9 9"))
        observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]), during=during)
        hz = os.sysconf("SC_CLK_TCK")
        fields["seconds"] = 1.0
        threads = load.load_threads([1, 2], 8)
        _, marks, deviations = observer.complete(fields, dict(completed=10, concurrency=8, connections=8,
                                                              load_threads=threads, worker_threads=workers(threads),
                                                              mode="closed-loop"))
        self.assertEqual((fields["client"]["load"], sorted(fields["client"]["cpus"])), ([1, 2], ["1", "2"]))
        self.assertEqual(deviations, [dict(phase="window", kind="client_bound", cpu=2, busy=1 - 1 / hz, by="idle",
                                           run_delay_share=None, window_run_ns=0, window_wait_ns=0,
                                           rq_cpu_time_ns=None, judged_wait_ns=0, wait_share=0.0, rules=["busy"])])
        self.assertTrue(marks["client_bound"])
        for record in ("run_delay", "wait"):
            self.assertEqual([(row["thread"], row["cpu"]) for row in fields["client"][record]["threads"]],
                             [(0, 1), (1, 2)])

    def test_a_load_cpu_busy_with_interrupts_marks_the_point_client_bound_and_an_idle_one_does_not(self):
        # Xylem's CPU 2 takes the client VF's interrupts: over a window of 1 s its thread runs 15% of it, the only task
        # there (rq_cpu_time), irq and softirq take 82% and it idles 3%; its thread counts 0.8 s waiting behind them.
        # rq_cpu_time leaves out softirqs taken while the CPU idled, so the judged wait is none of it: the busy
        # rule, which counts them, marks the point. The negative control idles 50% and waits for I/O 20% beside 20%
        # softirq, its thread running 10% beside another task's 5% and waiting 1% of it to run.
        self.ctx.native = {}
        hz = os.sysconf("SC_CLK_TCK")
        for line, delay, run, wait, judged, busy, share, rules in (
                ("cpu2 19 9 14 12 9 19 81 9", 900000000, 150000000, 800000000, 0, 1 - 3 / hz, 82 / hz, ["busy"]),
                ("cpu2 19 9 9 59 29 9 29 9", 10000000, 100000000, 10000000, 10000000, 1 - 70 / hz, 20 / hz, [])):
            with self.subTest(line=line):
                bound = bool(rules)
                (self.proc / "stat").write_text(STAT)
                (self.proc / "schedstat").write_text(SCHEDSTAT)

                def during():
                    (self.proc / "stat").write_text(STAT.replace("cpu2 9 9 9 9 9 9 9 9", line))
                    (self.proc / "schedstat").write_text(SCHEDSTAT.replace("cpu2 0 0 0 0 0 0 0 0 0",
                                                                            f"cpu2 0 0 0 0 0 0 150000000 {delay} 0"))
                observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]), during=during)
                fields["seconds"] = 1.0
                _, marks, deviations = observer.complete(fields, dict(completed=10, concurrency=1, connections=1,
                                                                      load_threads=LOAD,
                                                                      worker_threads=workers(LOAD, run={2: run},
                                                                                             wait={2: wait}),
                                                                      mode="closed-loop"))
                row = fields["client"]["cpus"]["2"]
                self.assertEqual((row["busy"], row["by"], row["busy_rq_cpu_time"], row["irq_softirq_share"]),
                                 (busy, "idle", 0.15, share))
                self.assertEqual(fields["client"]["wait"]["threads"],
                                 [dict(thread=0, cpu=2, window_run_ns=run, window_wait_ns=wait, rq_cpu_time_ns=150000000,
                                       other_run_ns=150000000 - run, judged_wait_ns=judged, share=judged / 1e9)])
                self.assertEqual((marks["client_bound"], fields["client"]["bound"]), (bound, bound))
                self.assertEqual(deviations, [dict(phase="window", kind="client_bound", cpu=2, busy=busy, by="idle",
                                                   run_delay_share=delay / 1e9, window_run_ns=run, window_wait_ns=wait,
                                                   rq_cpu_time_ns=150000000, judged_wait_ns=judged,
                                                   wait_share=judged / 1e9, rules=rules)] if bound else [])
                self.assertEqual(fields["client"]["rules"], rules)

    def test_a_load_thread_that_waited_to_run_marks_the_point_client_bound_though_its_cpu_idled(self):
        # (c178) Xylem's threads on CPUs 1 and 2: CPU 2 idles 30% of the 1 s window while ksoftirqd takes the client's
        # softirqs (50%), so it is 70% busy, under CLIENT_BOUND, but its load thread, which ran 20% of it, waited 40% of
        # it to run, less than ksoftirqd ran; the negative control waited 4.9%, just under RUN_DELAY_BOUND, the edge
        # case 5% of it. CPU 1's thread ran 0.29 s of its CPU's 0.3 s and waited 0.1% each time. An open loop is not
        # judged, however long its thread waited.
        self.ctx.native = {}
        self.ctx.cpus = dict(self.ctx.cpus, target=[0], server=[0], peer=[1, 2])
        hz = os.sysconf("SC_CLK_TCK")
        threads = load.load_threads([1, 2], 2)
        for mode, delay, rules in (("closed-loop", 400000000, ["run_delay"]), ("closed-loop", 49000000, []),
                                   ("closed-loop", 50000000, ["run_delay"]), ("poisson", 400000000, None)):
            with self.subTest(mode=mode, delay=delay):
                (self.proc / "stat").write_text(STAT)
                (self.proc / "schedstat").write_text(SCHEDSTAT)

                def during():
                    (self.proc / "stat").write_text(STAT.replace("cpu2 9 9 9 9 9 9 9 9", "cpu2 29 9 9 39 9 9 59 9"))
                    (self.proc / "schedstat").write_text(
                        SCHEDSTAT.replace("cpu1 0 0 10 5 7 3 5000 600 9", "cpu1 0 0 10 5 7 3 300005000 1000600 9")
                        .replace("cpu2 0 0 0 0 0 0 0 0 0", f"cpu2 0 0 0 0 0 0 700000000 {delay} 0"))
                observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]), during=during)
                fields["seconds"] = 1.0
                worker_threads = workers(threads, run={1: 290000000, 2: 200000000}, wait={1: 1000000, 2: delay})
                _, marks, deviations = observer.complete(fields, dict(completed=10, concurrency=2, connections=2,
                                                                      load_threads=threads,
                                                                      worker_threads=worker_threads, mode=mode))
                client = fields["client"]
                self.assertEqual((client["cpus"]["2"]["busy"], client["cpus"]["2"]["irq_softirq_share"]),
                                 (1 - 30 / hz, 50 / hz))
                self.assertEqual(client["run_delay"], dict(source=observe.RUN_DELAY_SOURCE, threads=[
                    dict(thread=0, cpu=1, run_delay_ns=1000000, share=0.001),
                    dict(thread=1, cpu=2, run_delay_ns=delay, share=delay / 1e9)]))
                self.assertEqual(client["wait"]["threads"],
                                 [dict(thread=0, cpu=1, window_run_ns=290000000, window_wait_ns=1000000,
                                       rq_cpu_time_ns=300000000, other_run_ns=10000000, judged_wait_ns=1000000,
                                       share=0.001),
                                  dict(thread=1, cpu=2, window_run_ns=200000000, window_wait_ns=delay,
                                       rq_cpu_time_ns=700000000, other_run_ns=500000000, judged_wait_ns=delay,
                                       share=delay / 1e9)])
                self.assertEqual(client["rules"], rules)
                if rules is None:
                    self.assertEqual((client["bound"], client["wait"]["threshold"], deviations), (None, None, []))
                    self.assertNotIn("client_bound", marks)
                    continue
                self.assertEqual(client["wait"]["threshold"], observe.RUN_DELAY_BOUND)
                self.assertEqual((marks["client_bound"], client["bound"]), (bool(rules), bool(rules)))
                self.assertEqual(deviations, [dict(phase="window", kind="client_bound", cpu=2, busy=1 - 30 / hz,
                                                   by="idle", run_delay_share=delay / 1e9, window_run_ns=200000000,
                                                   window_wait_ns=delay, rq_cpu_time_ns=700000000,
                                                   judged_wait_ns=delay, wait_share=delay / 1e9, rules=rules)]
                                 if rules else [])
                json.dumps(fields)

    def test_a_load_threads_wait_is_judged_at_most_what_other_tasks_ran_on_its_cpu(self):
        # (c43) TF Serving's linux-4 closed loop of 32 (ten-closed-loop-32, CPU 11): over a window of 30.26 s the guest
        # kernel 6.12.58 ran the load CPU's tasks 2.56 s (rq_cpu_time) and idled it 2526 ticks, but counted its run
        # queue's delay 30.06 s, 99% of the window. Its thread ran 2.45 s of those 2.56 s and counts 30 s waiting: it
        # waited at most the 0.11 s other tasks ran there, under RUN_DELAY_BOUND, and its CPU is 17% busy, so the
        # point is not client_bound. A contended CPU 80% busy whose other tasks ran 20% of a 1 s window, its thread
        # waiting 14% of it to run, is client_bound by its wait, and still by the 20% other tasks ran where its
        # thread counts 90%.
        self.ctx.native = {}
        hz = os.sysconf("SC_CLK_TCK")
        for name, seconds, line, ran, delay, run, wait, judged, rules in (
                ("miscounted", 30.262571, "cpu2 54 9 129 2535 9 85 190 10", 2560210593, 30059872384, 2450000000,
                 30000000000, 110210593, []),
                ("contended", 1.0, "cpu2 69 9 19 29 9 9 19 9", 750000000, 150000000, 550000000, 140000000,
                 140000000, ["run_delay"]),
                ("contended, miscounted", 1.0, "cpu2 69 9 19 29 9 9 19 9", 750000000, 150000000, 550000000,
                 900000000, 200000000, ["run_delay"])):
            with self.subTest(name):
                (self.proc / "stat").write_text(STAT)
                (self.proc / "schedstat").write_text(SCHEDSTAT)

                def during():
                    (self.proc / "stat").write_text(STAT.replace("cpu2 9 9 9 9 9 9 9 9", line))
                    (self.proc / "schedstat").write_text(SCHEDSTAT.replace("cpu2 0 0 0 0 0 0 0 0 0",
                                                                            f"cpu2 0 0 0 0 0 0 {ran} {delay} 0"))
                observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]), during=during)
                fields["seconds"] = seconds
                _, marks, deviations = observer.complete(fields, dict(completed=10, concurrency=1, connections=1,
                                                                      load_threads=LOAD,
                                                                      worker_threads=workers(LOAD, run={2: run},
                                                                                             wait={2: wait}),
                                                                      mode="closed-loop"))
                client = fields["client"]
                busy = client["cpus"]["2"]["busy"]
                idle = int(line.split()[4]) - 9
                self.assertEqual((busy, client["cpus"]["2"]["busy_rq_cpu_time"]),
                                 (1 - idle / (seconds * hz), ran / (seconds * 1e9)))
                self.assertLess(busy, observe.CLIENT_BOUND)
                self.assertEqual(client["run_delay"]["threads"],
                                 [dict(thread=0, cpu=2, run_delay_ns=delay, share=delay / (seconds * 1e9))])
                share = judged / (seconds * 1e9)
                self.assertEqual(client["wait"]["threads"],
                                 [dict(thread=0, cpu=2, window_run_ns=run, window_wait_ns=wait, rq_cpu_time_ns=ran,
                                       other_run_ns=ran - run, judged_wait_ns=judged, share=share)])
                self.assertEqual((marks["client_bound"], client["bound"], client["rules"]), (bool(rules), bool(rules),
                                                                                             rules))
                self.assertEqual(deviations, [dict(phase="window", kind="client_bound", cpu=2, busy=busy, by="idle",
                                                   run_delay_share=delay / (seconds * 1e9), window_run_ns=run,
                                                   window_wait_ns=wait, rq_cpu_time_ns=ran, judged_wait_ns=judged,
                                                   wait_share=share, rules=rules)] if rules else [])
        # the miscounted CPU's run queue delay alone would have marked it
        self.assertGreater(30059872384 / 30.262571e9, 0.99)

    def test_xylems_worker_threads_must_be_the_load_threads_with_their_run_and_wait(self):
        # (negative controls) Xylem's threads are the load threads by thread_id, their CPU, each with both fields
        self.ctx.native = {}
        self.ctx.cpus = dict(self.ctx.cpus, target=[0], server=[0], peer=[1, 2])
        observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]))
        threads = load.load_threads([1, 2], 2)
        both = workers(threads)
        for mode in ("closed-loop", "poisson"):
            for change, error in (
                    (both[:1], r"Xylem's worker threads \[1\] are not the load threads on CPUs \[1, 2\]"),
                    ([both[0], dict(both[1], thread_id=3)], r"worker threads \[1, 3\] are not"),
                    ([both[0], both[0], both[1]], r"worker threads \[1, 1, 2\] are not"),
                    (workers(load.load_threads([1, 2, 3], 3)), r"worker threads \[1, 2, 3\] are not"),
                    ([both[0], {key: value for key, value in both[1].items() if key != "window_wait_ns"}],
                     r"Xylem's worker thread 2 has no window_wait_ns"),
                    ([{key: value for key, value in both[0].items() if key not in load.WINDOW_SCHEDSTAT}, both[1]],
                     r"Xylem's worker thread 1 has no window_run_ns, window_wait_ns")):
                with self.subTest(mode=mode, error=error):
                    with self.assertRaisesRegex(Failure, error):
                        observer.complete(fields, dict(completed=1, concurrency=2, connections=2, load_threads=threads,
                                                       worker_threads=change, mode=mode))
        # in any order
        observer.complete(fields, dict(completed=1, concurrency=2, connections=2, load_threads=threads,
                                       worker_threads=both[::-1], mode="closed-loop"))
        self.assertEqual([row["cpu"] for row in fields["client"]["wait"]["threads"]], [1, 2])

    def test_an_open_loop_point_is_never_client_bound(self):
        # Xylem's pacing spins the load CPU busy: recorded, but the arrival checks judge an open loop
        self.ctx.native = {}

        def during():
            (self.proc / "stat").write_text(STAT.replace("cpu2 9 9 9 9 9 9 9 9", "cpu2 99 9 9 10 9 9 19 9"))
        observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]), during=during)
        hz = os.sysconf("SC_CLK_TCK")
        fields["seconds"] = 1.0
        _, marks, deviations = observer.complete(fields, dict(completed=10, concurrency=1, connections=1,
                                                              load_threads=LOAD, worker_threads=WORKERS,
                                                              mode="poisson"))
        # not client_bound, but placed like a closed loop's point
        self.assertEqual((marks, deviations), (dict(placement=None, server_cpu_us_per_request=0.0, **UNOWNED), []))
        self.assertEqual(fields["placement"], dict(by="owner_threads", signature=None, unknown=observe.NO_OWNER_THREAD))
        client = fields["client"]
        self.assertEqual((client["bound"], client["threshold"], client["load"], client["rules"]), (None, None, [2], None))
        self.assertEqual(client["run_delay"]["threads"], [dict(thread=0, cpu=2, run_delay_ns=None, share=None)])
        self.assertEqual((client["wait"]["threshold"], client["wait"]["threads"]),
                         (None, [dict(thread=0, cpu=2, window_run_ns=0, window_wait_ns=0, rq_cpu_time_ns=None,
                                      other_run_ns=None, judged_wait_ns=0, share=0.0)]))
        self.assertEqual(client["cpus"]["2"], dict(busy=1 - 1 / hz, by="idle", busy_ticks=100 / 101,
                                                   busy_rq_cpu_time=None, irq=0, softirq=10, irq_softirq_share=10 / hz))

    def test_the_placement_of_a_window_by_its_active_owner_threads(self):
        # owners 0, 2 and 3 run most of the 10 s window, owner 1 under ACTIVE_OWNER of it; one that
        # disappeared is not active; other threads do not count
        self.ctx.native = {}
        for tid, comm in ((8, "owner_0"), (9, "owner_1"), (10, "owner_2"), (11, "owner_3"), (12, "owner_4"),
                          (13, "Timer")):
            task(self.proc, 7, tid, comm, 1, 0, 0)
        system = FakeSystem(self.tmp, [7])
        observer = observe.Observer(system, CLIENT_PCI)
        state = observer.begin(self.ctx, "w")
        for tid, comm, run in ((8, "owner_0", 9e9), (9, "owner_1", 0.99e9), (10, "owner_2", 1e9),
                               (11, "owner_3", 8e9), (13, "Timer", 9e9)):
            task(self.proc, 7, tid, comm, 1, int(run), 0)
        shutil.rmtree(self.proc / "7/task/12")
        fields, problems = observer.end(self.ctx, "w", state)
        fields["seconds"] = 10.0
        # an open loop's point is placed too, though never client_bound
        for mode, expected in (("closed-loop", dict(client_bound=False)), ("poisson", {})):
            with self.subTest(mode=mode):
                _, marks, _ = observer.complete(fields, dict(completed=10, concurrency=1, connections=1,
                                                             load_threads=LOAD,
                                                             worker_threads=WORKERS, mode=mode))
                # the Timer ran on CPU 3, no owner's; no owner was preempted
                self.assertEqual(marks, dict(expected, placement="3/5 active", server_cpu_us_per_request=0.0,
                                             colocated_ns_per_request=0.0, owner_involuntary_switches_per_second=0.0,
                                             owner_involuntary_switches_per_request=0.0))
                placement = fields["placement"]
                self.assertEqual((placement["by"], placement["threshold"], placement["active"]),
                                 ("owner_threads", observe.ACTIVE_OWNER, ["owner_0", "owner_2", "owner_3"]))
                self.assertEqual(placement["threads"]["9"], dict(comm="owner_1", share=0.099, state="kept"))
                self.assertEqual(placement["threads"]["12"]["state"], "disappeared")
                json.dumps(fields)

    def test_what_ran_beside_the_owners_on_their_cpus_and_the_threads_switches(self):
        # target CPUs 0 and 1, a 10 s window of 1000 requests: owner_0 and owner_1, the Timer moving from CPU 0
        # to 1 and waking once per request, work_0 on CPU 1, stats off them on CPU 5, one thread moving onto
        # CPU 0 and one off CPU 1, work_1 appearing on CPU 0, and one disappearing from CPU 0
        self.ctx.native = {}
        ms = 10 ** 6
        # (tid, comm, CPU, run ns, voluntary and nonvoluntary switches)
        begin = ((8, "owner_0", 0, 0, 0, 5), (9, "owner_1", 1, 0, 0, 1), (13, "Timer", 0, 0, 100, 0),
                 (14, "work_0", 1, 0, 10, 0), (15, "stats", 5, 0, 0, 0), (16, "gone", 0, 5 * ms, 0, 0),
                 (17, "mover", 5, 0, 0, 0), (18, "leaver", 1, 0, 0, 0))
        end = ((8, "owner_0", 0, 9000 * ms, 0, 25), (9, "owner_1", 1, 8000 * ms, 0, 31), (13, "Timer", 1, 3 * ms, 1100, 0),
               (14, "work_0", 1, 2 * ms, 60, 4), (15, "stats", 5, 7 * ms, 0, 0), (17, "mover", 0, ms, 0, 0),
               (18, "leaver", 6, 4 * ms, 0, 0), (19, "work_1", 0, ms // 2, 3, 0))
        for tid, comm, cpu, run, voluntary, nonvoluntary in begin:
            task(self.proc, 7, tid, comm, 1, run, 0, cpu=cpu, voluntary=voluntary, nonvoluntary=nonvoluntary)
        observer = observe.Observer(FakeSystem(self.tmp, [7]), CLIENT_PCI)
        state = observer.begin(self.ctx, "w")
        for tid, comm, cpu, run, voluntary, nonvoluntary in end:
            task(self.proc, 7, tid, comm, 1, run, 0, cpu=cpu, voluntary=voluntary, nonvoluntary=nonvoluntary)
        shutil.rmtree(self.proc / "7/task/16")
        fields, problems = observer.end(self.ctx, "w", state)
        fields["seconds"] = 10.0
        _, marks, _ = observer.complete(fields, dict(completed=1000, concurrency=1, connections=1, load_threads=LOAD,
                                                     worker_threads=WORKERS, mode="poisson"))
        # by the CPU each ran on last: CPU 0 the mover (moved there) and work_1, CPU 1 the Timer (moved there)
        # and work_0; not the owners, stats, the leaver or searchd on CPU 3; the one gone counts nothing
        colocation = fields["colocation"]
        self.assertEqual(colocation, dict(
            by="last_cpu", target=[0, 1], completed=1000, owners=["owner_0", "owner_1"], cpus={
                "0": dict(ns=3 * ms // 2, migrated_ns=ms, threads=[dict(tid=17, comm="mover", run_ns=ms),
                                                                    dict(tid=19, comm="work_1", run_ns=ms // 2)]),
                "1": dict(ns=5 * ms, migrated_ns=3 * ms, threads=[dict(tid=13, comm="Timer", run_ns=3 * ms),
                                                                   dict(tid=14, comm="work_0", run_ns=2 * ms)])},
            ns=13 * ms // 2, migrated_ns=4 * ms, ns_per_request=6500.0,
            migrated=[dict(tid=13, comm="Timer", cpu_before=0, cpu=1, run_ns=3 * ms),
                      dict(tid=17, comm="mover", cpu_before=5, cpu=0, run_ns=ms),
                      dict(tid=18, comm="leaver", cpu_before=1, cpu=6, run_ns=4 * ms)],
            unaccounted=[dict(tid=16, comm="gone", cpu=0)]))
        # the Timer wakes once per request; the owners were preempted 20 and 30 times
        switches = fields["switches"]
        self.assertEqual(switches["by_comm"]["Timer"], dict(owner=False, threads=1, wakes=1000, nonvoluntary=0,
                                                           wakes_per_request=1.0, switches_per_request=1.0))
        self.assertEqual(switches["by_comm"]["work_0"], dict(owner=False, threads=1, wakes=50, nonvoluntary=4,
                                                            wakes_per_request=0.05, switches_per_request=0.054))
        self.assertEqual(switches["by_comm"]["work_1"]["wakes"], 3)
        self.assertTrue(switches["by_comm"]["owner_0"]["owner"])
        self.assertNotIn("gone", switches["by_comm"])
        self.assertEqual(switches["unaccounted"], [dict(tid=16, comm="gone", cpu=0)])
        self.assertEqual(switches["owners"], dict(threads={"8": dict(comm="owner_0", nonvoluntary=20),
                                                           "9": dict(comm="owner_1", nonvoluntary=30)},
                                                  nonvoluntary=50, nonvoluntary_per_second=5.0,
                                                  nonvoluntary_per_request=0.05))
        self.assertEqual({name: marks[name] for name in UNOWNED},
                         dict(colocated_ns_per_request=6500.0, owner_involuntary_switches_per_second=5.0,
                              owner_involuntary_switches_per_request=0.05))
        # no completed request: nothing per request, the times and switches stay
        observer.complete(fields, dict(completed=0, concurrency=1, connections=1, load_threads=LOAD,
                                       worker_threads=WORKERS, mode="poisson"))
        self.assertEqual((fields["colocation"]["ns"], fields["colocation"]["ns_per_request"]), (13 * ms // 2, None))
        self.assertEqual((fields["switches"]["owners"]["nonvoluntary_per_second"],
                          fields["switches"]["owners"]["nonvoluntary_per_request"],
                          fields["switches"]["by_comm"]["Timer"]["wakes_per_request"]), (5.0, None, None))
        json.dumps(fields)

    def test_tf_servings_owner_threads_are_owners(self):
        # the owner core's tfs_owner_<k> count as owners as Manticore's owner_<k> do: not colocated with
        # themselves, their preemptions the owners', and the window placed by them
        self.ctx.native = {}
        for tid, comm, cpu in ((8, "tfs_owner_0", 0), (9, "tfs_owner_1", 1), (13, "grpc_global_tim", 1)):
            task(self.proc, 7, tid, comm, 1, 0, 0, cpu=cpu)
        observer = observe.Observer(FakeSystem(self.tmp, [7]), CLIENT_PCI)
        state = observer.begin(self.ctx, "w")
        for tid, comm, cpu, run, voluntary, nonvoluntary in ((8, "tfs_owner_0", 0, 9 * 10 ** 9, 0, 4),
                                                             (9, "tfs_owner_1", 1, 8 * 10 ** 9, 0, 6),
                                                             (13, "grpc_global_tim", 1, 2 * 10 ** 6, 10, 0)):
            task(self.proc, 7, tid, comm, 1, run, 0, cpu=cpu, voluntary=voluntary, nonvoluntary=nonvoluntary)
        fields, _ = observer.end(self.ctx, "w", state)
        fields["seconds"] = 10.0
        _, marks, _ = observer.complete(fields, dict(completed=10, concurrency=1, connections=1, load_threads=LOAD,
                                                     worker_threads=WORKERS, mode="poisson"))
        self.assertEqual(fields["colocation"]["owners"], ["tfs_owner_0", "tfs_owner_1"])
        self.assertEqual(fields["colocation"]["cpus"]["1"]["threads"],
                         [dict(tid=13, comm="grpc_global_tim", run_ns=2 * 10 ** 6)])
        switches = fields["switches"]
        self.assertEqual((switches["owners"]["nonvoluntary"], switches["by_comm"]["tfs_owner_0"]["owner"]), (10, True))
        self.assertEqual((marks["placement"], marks["colocated_ns_per_request"],
                          marks["owner_involuntary_switches_per_second"]), ("2/2 active", 2 * 10 ** 5, 1.0))

    def test_without_an_owner_thread_nothing_is_colocated_but_the_switches_are_counted(self):
        # stock searchd, or a server whose owners have no names of their own
        self.ctx.native = {}
        task(self.proc, 7, 13, "Timer", 1, 0, 0, cpu=0, voluntary=4)
        observer = observe.Observer(FakeSystem(self.tmp, [7]), CLIENT_PCI)
        state = observer.begin(self.ctx, "w")
        task(self.proc, 7, 13, "Timer", 1, 10 ** 6, 0, cpu=0, voluntary=14)
        fields, _ = observer.end(self.ctx, "w", state)
        _, marks, _ = observer.complete(fields, dict(completed=10, concurrency=1, connections=1, load_threads=LOAD,
                                                     worker_threads=WORKERS, mode="poisson"))
        self.assertEqual(fields["colocation"], dict(by="last_cpu", target=[0, 1], completed=10, ns=None,
                                                    ns_per_request=None, unknown=observe.NO_OWNER_THREAD))
        self.assertEqual(fields["switches"]["by_comm"]["Timer"]["wakes_per_request"], 1.0)
        self.assertEqual(fields["switches"]["owners"], dict(threads={}, nonvoluntary=None, nonvoluntary_per_second=None,
                                                             nonvoluntary_per_request=None))
        self.assertEqual({name: marks[name] for name in UNOWNED}, UNOWNED)

    def test_the_placement_of_an_ntcp_window_by_its_connections_per_owner(self):
        rows = [dict(tid=8, comm="owner_0", run_ns=10 ** 10, state="kept")]
        fields = dict(seconds=10.0, threads=rows, connections=dict(owners={"0": 1, "1": 3, "2": 0, "3": 3}))
        self.assertEqual(observe.placement_of(fields), dict(by="connections", signature="3-3-1-0",
                                                            owners={"0": 1, "1": 3, "2": 0, "3": 3}))
        # an ntcp window whose owners are unknown is not placed by its threads
        fields["connections"] = dict(owners=None, owners_unknown="the server wrote no status")
        self.assertEqual(observe.placement_of(fields), dict(by="connections", signature=None,
                                                            unknown="the server wrote no status"))

    def test_a_placement_marked_before_stands_with_the_windows_own_beside_it(self):
        rows = [dict(tid=8, comm="owner_0", run_ns=10 ** 10, state="kept"),
                dict(tid=9, comm="owner_1", run_ns=0, state="kept")]
        fields = dict(seconds=10.0, threads=rows, connections=dict(count=8))
        # unmarked: the window's own, as before
        record, marks = observe.placed(fields, dict(window="w"))
        self.assertEqual((record["by"], marks), ("owner_threads", dict(placement="1/2 active")))
        # marked (Manticore's accepted connections): it stands, the owner threads beside it
        record, marks = observe.placed(fields, dict(window="w", placement="5-3"))
        self.assertEqual(marks, dict(placement_threads="1/2 active"))
        self.assertEqual((record["by"], record["signature"], record["threads"]["signature"]),
                         ("marked", "5-3", "1/2 active"))
        self.assertNotIn("connections", record)
        # on ntcp the connections per owner (ss and the flows' owners) are a cross-check
        fields["connections"] = dict(owners={"0": 3, "1": 5})
        record, marks = observe.placed(fields, dict(placement="5-3"))
        self.assertEqual(marks, dict(placement_threads="1/2 active", placement_connections="5-3",
                                     placement_agrees=True))
        self.assertEqual((record["agrees"], record["flags"], record["connections"]["owners"]),
                         (True, [], {"0": 3, "1": 5}))
        # a disagreement is a flag of the window, not a problem
        record, marks = observe.placed(fields, dict(placement="6-2"))
        self.assertNotIn("placement", marks)
        self.assertIs(marks["placement_agrees"], False)
        self.assertEqual(record["flags"], ["connections per owner 5-3 (ss and the flows' owners), placement 6-2"])
        # either unknown: no verdict either way
        fields["connections"] = dict(owners=None, owners_unknown="no connections read")
        record, marks = observe.placed(fields, dict(placement="5-3"))
        self.assertEqual((marks["placement_connections"], marks["placement_agrees"], record["flags"]),
                         (None, None, []))
        fields["connections"] = dict(owners={"0": 3, "1": 5})
        self.assertEqual(observe.placed(fields, dict(placement=None))[1]["placement_agrees"], None)
        json.dumps(record)

    def test_the_observer_completes_a_point_marked_before(self):
        # through complete(): the marked placement is not marked again, the window's own are beside it
        self.ctx.native = {}
        observer, (fields, _) = self.observe(FakeSystem(self.tmp, [7]))
        _, marks, _ = observer.complete(fields, dict(completed=10, concurrency=1, connections=1, load_threads=LOAD,
                                                     worker_threads=WORKERS, mode="closed-loop",
                                                     placement="3-2-2-1"))
        self.assertEqual(marks, dict(client_bound=False, placement_threads=None, server_cpu_us_per_request=0.0,
                                     **UNOWNED))
        self.assertEqual((fields["placement"]["by"], fields["placement"]["signature"]), ("marked", "3-2-2-1"))

    def test_a_client_vf_without_irqs_is_a_problem(self):
        self.ctx.native = {}
        (self.proc / "interrupts").write_text("           CPU0\n 1: 0 x y\n")
        _, (_, problems) = self.observe(FakeSystem(self.tmp, [7]))
        self.assertEqual(problems, ["the client VF 0000:00:04.0 has no IRQ in /proc/interrupts"])

    def test_an_ss_that_fails_or_outlives_its_bound_is_a_problem(self):
        self.ctx.native = {}
        _, (fields, problems) = self.observe(FakeSystem(self.tmp, [7], code=1))
        self.assertEqual(problems, ["ss in the client namespace exited with status 1: ss: errors\n"])
        self.assertNotIn("flows", fields["connections"])
        system = FakeSystem(self.tmp, [7], slow=True)
        with mock.patch.object(observe, "SS_DELAY_SECONDS", 0), mock.patch.object(observe, "SS_SECONDS", 0):
            _, (fields, problems) = self.observe(system)
        self.assertEqual(system.signals, [9])
        self.assertEqual(problems, ["ss in the client namespace outlived its bound: ss: errors\n"])

    def hooks(self, owners, system=None, later=None):
        observer = observe.Observer(system or FakeSystem(self.tmp, [7]), CLIENT_PCI)
        return [observe.NtcpCounters(observer, owners.poll, later or observe.Later), observer]

    def window(self, hooks, window="w"):
        states = [hook.begin(self.ctx, window) for hook in hooks]
        return [hook.end(self.ctx, window, state) for hook, state in reversed(list(zip(hooks, states)))]

    def test_ntcp_owner_deltas_over_a_window(self):
        growth = {0: dict(received=100, transmitted=90, time_wait_connections=1), 1: dict(received=50, handed_off=50),
                  2: dict(received=3), 3: dict(handoffs_received=50, received=10)}
        owners = Owners(self.status, growth=growth)
        (_, observed), (fields, problems) = self.window(self.hooks(owners))
        self.assertEqual((observed, problems), ([], []))
        snapshots = fields["snapshots"]
        self.assertEqual((snapshots["begin"]["token"], snapshots["end"]["token"]), ("v-4-w-begin", "v-4-w-end"))
        self.assertEqual((snapshots["begin"]["unanswered"], snapshots["end"]["unanswered"]), ([], []))
        # each owner's counters grew once between the window's two snapshots; the gauges are levels, at both
        counts = {name: 0 for name in QUIET if name not in (*observe.GAUGES, *observe.GROUP, *native.DROP_COUNTERS,
                                                            *native.FAST_PATH_COUNTERS)}
        self.assertEqual(fields["owners"]["0"]["counters"], dict(counts, received=100, transmitted=90))
        self.assertEqual(fields["owners"]["0"]["gauges"], dict(time_wait_connections=dict(begin=1, end=2),
                                                               retained_input=dict(begin=0, end=0),
                                                               buffer_bytes=dict(begin=0, end=0),
                                                               rx_frames_held=dict(begin=0, end=0)))
        # the owners' group memory once (no pressure), their own summed
        quiet = dict(memory_pressure=False, memory_pressures=0, memory_pressure_us=0, memory_pressure_us_spread=0)
        self.assertEqual(fields["memory"], dict(
            owners=[0, 1, 2, 3], group=dict(begin=quiet, end=quiet, memory_pressures=0, memory_pressure_us=0),
            members=dict(memory_throttled_writes=0, memory_refused_opens=0, memory_refused_growths=0,
                         ledger_split_refusals=0, buffer_bytes=dict(begin=0, end=0)), notes=[]))
        self.assertEqual(fields["owners"]["0"]["refusals"], dict(emfile=0, enomem=0, eaddrnotavail=0))
        # the status records no RSS key: the connections' owners are unknown, the frames are kept
        plausibility = fields["plausibility"]
        self.assertEqual(plausibility["owners"], {"0": dict(connections=None, own_flow_frames=100),
                                                  "1": dict(connections=None, own_flow_frames=0),
                                                  "2": dict(connections=None, own_flow_frames=3),
                                                  "3": dict(connections=None, own_flow_frames=60)})
        self.assertIn("records no RSS key", plausibility["connections_unknown"])
        self.assertEqual(plausibility["flags"], [])

    def test_connections_beside_own_flow_frames(self):
        # the three flows to 198.18.0.1 of SS hash to table entries 0, 1 and 2 under the verification key:
        # owners 0, 0 and 1, owners 2 and 3 have none
        flows = observe.connections(SS, "198.18.0.1")
        steering = dict(mode="rss", table=[0, 0, 1, 1], key=list(VERIFICATION_KEY))
        owner = native.flow_owner(dict(steering=steering))
        expected = [owner(f["remote"], f["remote_port"], f["local"], f["local_port"]) for f in flows]
        self.assertEqual(expected, [0, 0, 1])
        counts = {str(o): expected.count(o) for o in range(4)}
        busy = [o for o in range(4) if counts[str(o)]]
        idle = [o for o in range(4) if not counts[str(o)]]
        # a busy owner without frames of its own, an idle one with more than ARP, an idle one with ARP alone
        growth = {busy[0]: dict(received=40), idle[0]: dict(received=observe.ARP_ALLOWANCE + 1),
                  idle[1]: dict(received=observe.ARP_ALLOWANCE)}
        owners = Owners(self.status, growth=growth, steering=steering)
        (observe_fields, _), (fields, problems) = self.window(self.hooks(owners))
        self.assertEqual(problems, [])
        self.assertEqual(observe_fields["connections"]["owners"], counts)
        self.assertEqual([f["owner"] for f in observe_fields["connections"]["flows"]], expected)
        rows = fields["plausibility"]["owners"]
        self.assertEqual(rows[str(busy[0])], dict(connections=counts[str(busy[0])], own_flow_frames=40))
        self.assertEqual(sorted(fields["plausibility"]["flags"]), sorted(
            [f"ntcp owner {o}: {counts[str(o)]} connections but no frames of its own" for o in busy[1:]] +
            [f"ntcp owner {idle[0]}: no connections but {observe.ARP_ALLOWANCE + 1} frames of its own"]))
        self.assertIsNone(fields["plausibility"]["connections_unknown"])

    def test_the_residence_of_a_window_per_owner_and_summed(self):
        self.ctx.native = dict(status=str(self.status), residence=True)
        owners = Owners(self.status, growth={0: dict(residence=3, run_ns=30_000, wait_ns=10_000, spin_ns=10_000,
                                                     readable_after_flush_only=2),
                                             1: dict(residence=1, run_ns=5_000)}, residence=True)
        # guest CPUs 0-2's LOC interrupts and steal grow over the window (steal: /proc/stat's 8th field)
        hooks = self.hooks(owners)
        states = [hook.begin(self.ctx, "w") for hook in hooks]
        (self.proc / "interrupts").write_text(INTERRUPTS.format(c1=4, l0=110, l1=20))
        (self.proc / "stat").write_text(STAT.replace("cpu1 10 20 30 40 50 60 70 80", "cpu1 10 20 30 40 50 60 70 83"))
        _, (fields, problems) = [hook.end(self.ctx, "w", state) for hook, state in reversed(list(zip(hooks, states)))]
        self.assertEqual(problems, [])
        ticks = os.sysconf("SC_CLK_TCK")
        self.assertEqual(fields["vcpus"], dict(clock_ticks_per_second=ticks, cpus={
            "0": dict(loc=100, steal_ticks=0, steal_us=0), "1": dict(loc=0, steal_ticks=3, steal_us=3_000_000 // ticks),
            "2": dict(loc=0, steal_ticks=0, steal_us=0)}))
        self.assertNotIn("vcpus", fields["snapshots"]["begin"])
        # the split, ahead and drives of the window, and the owner's queueing beside its measured p99
        zero = fields["residence"]["owners"]["0"]
        self.assertEqual((zero["histograms"]["pickup_ns"], zero["histograms"]["in_owner_ns"]), ({0: 3}, {1024: 3}))
        self.assertEqual(zero["ahead"]["overall"], dict(columns={0: 3}, samples=3, mean=0.0))
        self.assertEqual(zero["ahead"]["above_p99"], dict(from_lower_ns=1024, columns={0: 3}, samples=3, mean=0.0))
        self.assertEqual((zero["drives"]["rx"]["count"], zero["longest"]["rx"]),
                         (3, dict(ns=1024, tick_ns=3_000_000_000)))
        self.assertEqual(zero["window_ns"], 1_000_000_000)
        # the arrivals' Readables a flush drive raised (no pickup), per owner and summed
        self.assertEqual(zero["readable_after_flush_only"], 2)
        self.assertEqual(fields["residence"]["owners"]["1"]["readable_after_flush_only"], 0)
        self.assertEqual(fields["residence"]["summed"]["readable_after_flush_only"], 2)
        queueing = zero["queueing"]
        self.assertEqual((queueing["requests"], queueing["work_ns"], queueing["window_ns"]), (3, 20_000, 1_000_000_000))
        self.assertAlmostEqual(queueing["service_ns"], 20_000 / 3)
        self.assertAlmostEqual(queueing["rho"], 2e-5)
        self.assertEqual(queueing["model_p99_ns"], native.md1_sojourn_quantile([(1.0, 3e-9, 20_000 / 3)], 99))
        self.assertEqual(queueing["lower_p99_ns"], 1152)
        # an owner without a request has no model, and so has the owners' sum then
        self.assertIsNone(fields["residence"]["owners"]["2"]["queueing"]["model_p99_ns"])
        self.assertIsNone(fields["residence"]["summed"]["queueing"]["model_p99_ns"])
        self.assertEqual(fields["residence"]["model"], native.NTCP_RESIDENCE_MODEL)
        residence = fields["residence"]
        self.assertEqual(residence["diagnostic"], stacks.NTCP_OWNER_RESIDENCE)
        self.assertEqual(sorted(residence["owners"]), ["0", "1", "2", "3"])
        zero = residence["owners"]["0"]
        self.assertEqual((zero["counts"]["samples"], zero["counts"]["samples_flush"]), (3, 3))
        self.assertEqual(zero["histograms"]["lower_ns"], {1024: 3})
        self.assertEqual(zero["quantiles"], dict(lower_ns=dict(p50_ns=1152, p99_ns=1152),
                                                 upper_ns=dict(p50_ns=2304, p99_ns=2304),
                                                 deferral_ns=dict(p50_ns=1, p99_ns=1),
                                                 pickup_ns=dict(p50_ns=1, p99_ns=1),
                                                 in_owner_ns=dict(p50_ns=1152, p99_ns=1152)))
        self.assertEqual(zero["fit"], dict(begin=None, end=None))
        self.assertEqual(residence["owners"]["2"]["quantiles"]["lower_ns"], dict(p50_ns=None, p99_ns=None))
        self.assertEqual(residence["summed"]["counts"]["samples"], 4)
        self.assertEqual(residence["summed"]["histograms"]["upper_ns"], {2048: 4})
        json.dumps(fields)
        # a window in which no owner recorded a sample fails its point
        owners.growth = {}
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(problems, [f"the {stacks.NTCP_OWNER_RESIDENCE} diagnostic recorded no sample"])
        self.assertEqual(fields["residence"]["summed"]["counts"]["samples"], 0)
        # every owner with a request: the sum's model is that of all their requests
        owners.growth = {o: dict(residence=1 + o, run_ns=10_000) for o in range(4)}
        _, (fields, problems) = self.window(self.hooks(owners), "w2b")
        self.assertEqual(problems, [])
        summed = fields["residence"]["summed"]["queueing"]
        self.assertEqual(summed["requests"], 10)
        self.assertIsNotNone(summed["model_p99_ns"])
        # an owner whose record is missing, or lacks a new field, fails the window loudly
        owners.growth = {}
        for field in ("ahead", "drives", "tick_ns"):
            removed = owners.shims[3]["residence"].pop(field)
            why = "ntcp owner 3's beginning snapshot: residence record keys"
            with self.subTest(field=field), self.assertRaisesRegex(stacks.StackError, why):
                self.window(self.hooks(owners), f"w-{field}")
            owners.shims[3]["residence"][field] = removed
        del owners.shims[3]["residence"]["histograms"]["pickup_ns"]
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 3's beginning snapshot: residence histograms"):
            self.window(self.hooks(owners), "w-pickup")
        del owners.shims[3]["residence"]
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 3's beginning snapshot: no residence record"):
            self.window(self.hooks(owners), "w3")
        # a guest without a LOC row fails a residence window loudly
        (self.proc / "interrupts").write_text("\n".join(INTERRUPTS.format(c1=4, l0=1, l1=1).splitlines()[:-1]))
        owners = Owners(self.status, growth={0: dict(residence=1)}, residence=True)
        with self.assertRaisesRegex(Failure, "/proc/interrupts has 0 LOC rows"):
            self.window(self.hooks(owners), "w4")

    def test_a_residence_record_without_the_diagnostic_is_a_problem(self):
        owners = Owners(self.status, growth={0: dict(residence=1)}, residence=True)
        _, (fields, problems) = self.window(self.hooks(owners))
        self.assertNotIn("residence", fields)
        self.assertEqual(problems, [f"ntcp owner {o}: a residence record without the {stacks.NTCP_OWNER_RESIDENCE} "
                                    "diagnostic" for o in range(4)])
        # and none without it, as before
        _, (fields, problems) = self.window(self.hooks(Owners(self.status, growth={0: dict(received=1)})), "w2")
        self.assertEqual((problems, "residence" in fields), ([], False))

    def test_drops_and_refusals_in_a_window_are_its_problems(self):
        owners = Owners(self.status, growth={1: dict(handoffs_dropped=2, memory_throttled_writes=7,
                                                 memory_refused_opens=1),
                                             2: dict(listen_drops=1, emfile=3, eaddrnotavail=1),
                                             3: dict(redirected=4, redirects_dropped=1)})
        _, (fields, problems) = self.window(self.hooks(owners))
        self.assertEqual(problems, ["ntcp owner 1: handoffs_dropped grew by 2",
                                    "ntcp owner 1: memory_throttled_writes grew by 7",
                                    "ntcp owner 1: memory_refused_opens grew by 1",
                                    "ntcp owner 2: listen_drops grew by 1",
                                    "ntcp owner 2: 1 calls refused with EADDRNOTAVAIL",
                                    "ntcp owner 2: 3 calls refused with EMFILE",
                                    "ntcp owner 3: redirects_dropped grew by 1"])
        self.assertEqual(fields["owners"]["1"]["counters"]["memory_throttled_writes"], 7)
        self.assertEqual(fields["owners"]["2"]["refusals"], dict(emfile=3, enomem=0, eaddrnotavail=1))
        # counters that went back are a problem too
        owners.growth = {0: dict(received=-5)}
        _, (_, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(problems, ["ntcp owner 0: counter received went back by 5"])

    def test_redirects_overflows_retransmissions_and_checksum_errors_in_a_window_are_only_recorded(self):
        # listen_overflows alone: ntcp counts each in listen_drops too, which is the window's problem; a TCP
        # checksum or IPv4 header error is in discarded too (TCP_CSUM, IP_INHDR: a reason grows discarded in
        # the fake), recorded as well
        growth = dict(redirected=3, listen_overflows=4, tcp_checksum_errors=2, ip_header_errors=3, **LOSS_COUNTS)
        owners = Owners(self.status, growth={0: dict(growth, TCP_CSUM=2, IP_INHDR=3)})
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(problems, [])
        _, marks, deviations = hooks[0].complete(fields, dict(completed=100))
        self.assertEqual((marks, deviations), (dict(memory_constrained=False), []))
        counters = fields["owners"]["0"]["counters"]
        self.assertEqual({name: counters[name] for name in growth}, growth)
        self.assertEqual(counters["discarded"], 5)
        self.assertEqual(fields["owners"]["0"]["drops"], dict(reasons=dict(IP_INHDR=3, TCP_CSUM=2), total=5,
                                                              events_lost=0))
        # they only grow: one that went back is a problem
        owners.growth = {0: dict(timeouts=-1)}
        _, (_, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(problems, ["ntcp owner 0: counter timeouts went back by 1"])

    def test_the_ports_buffer_shortages_are_taken_once_and_the_owners_tx_ones_summed(self):
        # the port's counters are read once per snapshot (port.since_start.snapshot), in no owner's counters;
        # tx_nombuf is each owner's own; none is a discard
        port = dict(rx_nombuf=7, rx_missed=11)
        owners = Owners(self.status, growth={o: dict(tx_nombuf=o) for o in range(4)}, port_growth=port)
        _, (fields, problems) = self.window(self.hooks(owners))
        self.assertEqual(problems, [])
        self.assertEqual(fields["buffers"], dict(port=port, owners={str(o): dict(tx_nombuf=o) for o in range(4)},
                                                 tx_nombuf=6))
        self.assertEqual({phase: set(fields["snapshots"][phase]["port"]) for phase in ("begin", "end")},
                         {phase: set(native.PORT_BUFFER_COUNTERS) for phase in ("begin", "end")})
        for o in range(4):
            for name in native.PORT_BUFFER_COUNTERS:
                self.assertNotIn(name, fields["owners"][str(o)]["counters"])
        self.assertEqual(fields["drops"]["summed"]["total"], 0)
        self.assertEqual({fields["owners"][str(o)]["counters"]["discarded"] for o in range(4)}, {0})
        # an owner without both snapshots: the port's read once all the same
        owners = Owners(self.status, answering=[1, 2, 3], growth={o: dict(tx_nombuf=1) for o in range(4)},
                        port_growth=port)
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(len(problems), 2, problems)
        self.assertEqual((fields["buffers"]["port"], fields["buffers"]["tx_nombuf"]), (port, 3))
        # they only grow: one that went back is a problem
        owners = Owners(self.status, port_growth=dict(rx_missed=-1))
        _, (_, problems) = self.window(self.hooks(owners), "w3")
        self.assertEqual(problems, ["the port's counter rx_missed went back by 1"])

    def test_an_unmeasured_rx_missed_is_recorded_as_not_measured_never_as_0(self):
        # ntcp 6ca0f79a: a port without its mlx5 DevX q-counter reads rx_missed null with the reason, at both
        # edges: the window's growth is not measured, with the reason, and no problem; rx_nombuf grows as ever
        why = "mlx5 PMD has no DevX q-counter on 0000:03:00.0"
        owners = Owners(self.status, growth={o: dict(tx_nombuf=1) for o in range(4)}, port_growth=dict(rx_nombuf=7),
                        rx_missed_unmeasured=why)
        _, (fields, problems) = self.window(self.hooks(owners))
        self.assertEqual(problems, [])
        unmeasured = dict(rx_missed=None, rx_missed_unmeasured=why)
        self.assertEqual(fields["buffers"], dict(port=dict(rx_nombuf=7, **unmeasured),
                                                 owners={str(o): dict(tx_nombuf=1) for o in range(4)}, tx_nombuf=4))
        self.assertEqual([fields["snapshots"][phase]["port"] for phase in ("begin", "end")],
                         [dict(rx_nombuf=7, **unmeasured), dict(rx_nombuf=14, **unmeasured)])
        # measured at one edge only: a problem, and not measured
        owners = Owners(self.status, port_growth=dict(rx_nombuf=1))
        poll = owners.poll

        def later_unmeasured(seconds):
            poll(seconds)
            owners.port.update(unmeasured)

        owners.poll = later_unmeasured
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(fields["buffers"]["port"], dict(
            rx_nombuf=1, rx_missed=None,
            rx_missed_unmeasured=f"measured at only one edge of the window, not at its end: {why}"))
        self.assertEqual(problems, [f"the port's counter rx_missed was measured at only one edge of the window, not "
                                    f"at its end ({why})"])

    def test_a_port_read_for_another_request_or_without_counts_is_refused(self):
        # a status whose port read names another token than the snapshot's (or none), or holds no counts (a
        # port without device counters), fails the window's snapshot: nothing is taken from it
        for read, why in ((lambda token: dict(token="other", rx_nombuf=0, rx_missed=0), "were not read for"),
                          (lambda token: dict(token=token), "has no count")):
            with self.subTest(why=why):
                owners = Owners(self.status)
                poll = owners.poll

                def broken(seconds, poll=poll, owners=owners, read=read):
                    poll(seconds)
                    token = Path(str(owners.path) + ".snapshot").read_text().strip()
                    owners.port_read = read(token)
                    owners.write()
                owners.poll = broken
                with self.assertRaisesRegex(stacks.StackError, why):
                    self.window(self.hooks(owners))

    def test_autocorking_per_owner_and_summed_beside_out_segments(self):
        growth = {0: dict(autocorked=3, out_segments=40), 1: dict(out_segments=20), 2: dict(autocorked=1, out_segments=10),
                  3: dict(out_segments=10)}
        owners = Owners(self.status, growth=growth)
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(problems, [])
        self.assertEqual(fields["autocork"]["owners"], {str(o): dict(dict(autocorked=0), **row) for o, row in growth.items()})
        self.assertEqual(fields["autocork"]["summed"], dict(autocorked=4, out_segments=80, autocorked_per_out_segment=0.05))
        # with the point, the sum per completed request; neither a deviation nor a mark
        _, marks, deviations = hooks[0].complete(fields, dict(completed=20))
        self.assertEqual(fields["autocork"]["per_request"], dict(autocorked=0.2, out_segments=4.0))
        self.assertEqual((marks, deviations), (dict(memory_constrained=False), []))
        # no segment out: no ratio; no request: no per-request value
        _, (fields, _) = self.window(self.hooks(Owners(self.status)), "w2")
        self.assertEqual(fields["autocork"]["summed"], dict(autocorked=0, out_segments=0, autocorked_per_out_segment=None))
        hooks[0].complete(fields, dict(completed=0))
        self.assertEqual(fields["autocork"]["per_request"], dict(autocorked=None, out_segments=None))
        # an owner without both snapshots: its row None, no sum
        _, (fields, problems) = self.window(self.hooks(Owners(self.status, answering=[0, 1, 2], growth=growth)), "w3")
        self.assertEqual(len(problems), 2, problems)
        self.assertEqual((fields["autocork"]["owners"]["3"], fields["autocork"]["summed"]), (None, None))
        hooks[0].complete(fields, dict(completed=20))
        self.assertNotIn("per_request", fields["autocork"])
        # they only grow: one that went back is a problem
        owners.growth = {1: dict(out_segments=-1)}
        _, (_, problems) = self.window(self.hooks(owners), "w4")
        self.assertEqual(problems, ["ntcp owner 1: counter out_segments went back by 1"])
        # a snapshot without them, of a shim before ntcp aa41627, is refused
        del owners.counters[2]["autocorked"]
        with self.assertRaisesRegex(Failure, r"ntcp owner 2: the counter snapshots have no \['autocorked'\]"):
            self.window(self.hooks(owners), "w5")

    def test_received_frames_per_owner_summed_and_their_copies_flagged(self):
        # ntcp 26a5e79a's frames held by reference (a level) and the arrivals copied or held frames collapsed instead
        growth = {0: dict(rx_frames_held=3), 1: dict(rx_frames_held=1, rx_frames_copied=5), 2: dict(rx_frames_collapsed=2),
                  3: {}}
        owners = Owners(self.status, growth=growth)
        for o, held in enumerate((100, 40, 7, 0)):
            owners.counters[o]["rx_frames_held"] = held
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(problems, [])
        frames = fields["rx_frames"]
        # each owner answers once at either boundary: held grows by its step, the copies by theirs
        self.assertEqual(frames["owners"], {
            "0": dict(rx_frames_held=dict(begin=103, end=106), rx_frames_copied=0, rx_frames_collapsed=0),
            "1": dict(rx_frames_held=dict(begin=41, end=42), rx_frames_copied=5, rx_frames_collapsed=0),
            "2": dict(rx_frames_held=dict(begin=7, end=7), rx_frames_copied=0, rx_frames_collapsed=2),
            "3": dict(rx_frames_held=dict(begin=0, end=0), rx_frames_copied=0, rx_frames_collapsed=0)})
        self.assertEqual(frames["summed"], dict(rx_frames_held=dict(begin=151, end=155), rx_frames_copied=5,
                                                rx_frames_collapsed=2))
        self.assertEqual(frames["flagged"], [dict(owner=1, counter="rx_frames_copied", value=5),
                                             dict(owner=2, counter="rx_frames_collapsed", value=2)])
        # held is a level, recorded at both boundaries, not a count's growth
        self.assertEqual(fields["owners"]["0"]["gauges"]["rx_frames_held"], dict(begin=103, end=106))
        self.assertNotIn("rx_frames_held", fields["owners"]["0"]["counters"])
        self.assertEqual(fields["owners"]["1"]["counters"]["rx_frames_copied"], 5)
        # the shared-flow handoffs are each owner's counters' growth, as every count
        self.assertEqual(fields["owners"]["1"]["counters"]["handed_off"], 0)
        self.assertEqual(fields["owners"]["1"]["counters"]["handoffs_received"], 0)
        # flagged copies are only recorded: neither a problem, a deviation nor a mark
        _, marks, deviations = hooks[0].complete(fields, dict(completed=20))
        self.assertEqual((marks, deviations), (dict(memory_constrained=False), []))
        # a window without copies flags none, and held may fall
        owners.growth = {0: dict(rx_frames_held=-50)}
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual((problems, fields["rx_frames"]["flagged"]), ([], []))
        self.assertEqual(fields["rx_frames"]["owners"]["0"]["rx_frames_held"], dict(begin=56, end=6))
        # an owner without both snapshots: its row None, no sum
        _, (fields, problems) = self.window(self.hooks(Owners(self.status, answering=[0, 1, 2], growth=growth)), "w3")
        self.assertEqual(len(problems), 2, problems)
        self.assertEqual((fields["rx_frames"]["owners"]["3"], fields["rx_frames"]["summed"]), (None, None))
        self.assertEqual(len(fields["rx_frames"]["flagged"]), 2)
        # a count that went back is a problem, as for every count
        owners.growth = {2: dict(rx_frames_copied=-1)}
        _, (_, problems) = self.window(self.hooks(owners), "w4")
        self.assertEqual(problems, ["ntcp owner 2: counter rx_frames_copied went back by 1"])
        # a snapshot without them, of a shim before ntcp 26a5e79a, is refused
        del owners.counters[3]["rx_frames_held"]
        with self.assertRaisesRegex(Failure, r"ntcp owner 3: the counter snapshots have no \['rx_frames_held'\]"):
            self.window(self.hooks(owners), "w5")

    def test_receive_memory_counts_per_owner_and_summed(self):
        # ntcp 239fc292's prunes, collapses and drops for receive memory: each owner's growth and their sum
        growth = {0: dict(prune_called=4, rcv_collapsed=7, ofo_pruned=1), 1: dict(rcv_queue_drops=2),
                  2: dict(ofo_drops=3, rcv_pruned=1), 3: {}}
        owners = Owners(self.status, growth=growth)
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(problems, [])
        quiet = dict.fromkeys(native.RECEIVE_MEMORY_COUNTERS, 0)
        self.assertEqual(fields["receive_memory"]["owners"], {str(o): dict(quiet, **row) for o, row in growth.items()})
        self.assertEqual(fields["receive_memory"]["summed"], dict(prune_called=4, rcv_pruned=1, ofo_pruned=1,
                                                                  rcv_collapsed=7, rcv_queue_drops=2, ofo_drops=3))
        self.assertEqual(fields["owners"]["0"]["counters"]["rcv_collapsed"], 7)
        # only recorded: neither a deviation nor a mark
        _, marks, deviations = hooks[0].complete(fields, dict(completed=20))
        self.assertEqual((marks, deviations), (dict(memory_constrained=False), []))
        # an owner without both snapshots: its row None, no sum
        _, (fields, problems) = self.window(self.hooks(Owners(self.status, answering=[0, 1, 2], growth=growth)), "w2")
        self.assertEqual(len(problems), 2, problems)
        self.assertEqual((fields["receive_memory"]["owners"]["3"], fields["receive_memory"]["summed"]), (None, None))
        # they only grow: one that went back is a problem
        owners.growth = {2: dict(ofo_drops=-1)}
        _, (_, problems) = self.window(self.hooks(owners), "w3")
        self.assertEqual(problems, ["ntcp owner 2: counter ofo_drops went back by 1"])
        # a snapshot without them, of a shim before ntcp 239fc292, is refused
        del owners.counters[1]["prune_called"]
        with self.assertRaisesRegex(Failure, r"ntcp owner 1: the counter snapshots have no \['prune_called'\]"):
            self.window(self.hooks(owners), "w4")

    def test_icmp_output_per_owner_summed_and_each_message_not_sent_a_deviation(self):
        # ntcp 401e56c4's ICMP output: each owner's growth and their sum
        growth = {0: dict(icmp_echo_replies=5, icmp_errors=2), 1: dict(icmp_errors=1, icmp_unsent=3),
                  2: dict(icmp_rate_limited_global=4, icmp_rate_limited_host=1, icmp_dropped=2),
                  3: dict(icmp_unauthorized_routes=6)}
        owners = Owners(self.status, growth=growth)
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(problems, [])
        quiet = dict.fromkeys(native.ICMP_COUNTERS, 0)
        self.assertEqual(fields["icmp"]["owners"], {str(o): dict(quiet, **row) for o, row in growth.items()})
        self.assertEqual(fields["icmp"]["summed"], dict(icmp_echo_replies=5, icmp_errors=3, icmp_dropped=2,
                                                       icmp_unauthorized_routes=6, icmp_unsent=3,
                                                       icmp_rate_limited_global=4, icmp_rate_limited_host=1))
        self.assertEqual(fields["owners"]["1"]["counters"]["icmp_unsent"], 3)
        # a message not sent is a deviation of the window, each owner's and counter's; the queued ones are not;
        # none marks the point
        _, marks, deviations = hooks[0].complete(fields, dict(completed=20))
        self.assertEqual(marks, dict(memory_constrained=False))
        self.assertEqual(deviations, [
            dict(phase="window", kind="icmp", owner=1, counter="icmp_unsent", value=3),
            dict(phase="window", kind="icmp", owner=2, counter="icmp_dropped", value=2),
            dict(phase="window", kind="icmp", owner=2, counter="icmp_rate_limited_global", value=4),
            dict(phase="window", kind="icmp", owner=2, counter="icmp_rate_limited_host", value=1),
            dict(phase="window", kind="icmp", owner=3, counter="icmp_unauthorized_routes", value=6)])
        # a window in which only queued messages grew has none
        owners.growth = {0: dict(icmp_echo_replies=9), 1: dict(icmp_errors=1)}
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(problems, [])
        self.assertEqual(hooks[0].complete(fields, dict(completed=20))[1:], (dict(memory_constrained=False), []))
        # an owner without both snapshots: its row None, no sum
        _, (fields, problems) = self.window(self.hooks(Owners(self.status, answering=[0, 1, 2], growth=growth)), "w3")
        self.assertEqual(len(problems), 2, problems)
        self.assertEqual((fields["icmp"]["owners"]["3"], fields["icmp"]["summed"]), (None, None))
        # they only grow: one that went back is a problem
        owners.growth = {2: dict(icmp_unsent=-1)}
        _, (_, problems) = self.window(self.hooks(owners), "w4")
        self.assertEqual(problems, ["ntcp owner 2: counter icmp_unsent went back by 1"])
        # a snapshot without them, of a shim before ntcp 401e56c4's counters, is refused
        del owners.counters[0]["icmp_errors"]
        with self.assertRaisesRegex(Failure, r"ntcp owner 0: the counter snapshots have no \['icmp_errors'\]"):
            self.window(self.hooks(owners), "w5")

    def test_discards_by_reason_in_a_window_are_only_recorded(self):
        owners = Owners(self.status, growth={0: dict(NO_SOCKET=2, TCP_RESET=1),
                                             2: dict(TCP_CLOSE=3, drop_events_lost=1)})
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(problems, [])
        self.assertEqual(fields["discarded_definition"], "drops.total")
        none = dict(reasons={}, total=0, events_lost=0)
        self.assertEqual({o: row["drops"] for o, row in fields["owners"].items()}, {
            "0": dict(reasons=dict(NO_SOCKET=2, TCP_RESET=1), total=3, events_lost=0), "1": none,
            "2": dict(reasons=dict(TCP_CLOSE=3), total=3, events_lost=1), "3": none})
        self.assertEqual(fields["drops"], dict(summed=dict(reasons=dict(NO_SOCKET=2, TCP_CLOSE=3, TCP_RESET=1),
                                                           total=6, events_lost=1), notes=[]))
        # discarded, their sum, grows with every other counter; the drops are no counter of their own
        counters = fields["owners"]["0"]["counters"]
        self.assertEqual(counters["discarded"], 3)
        self.assertFalse(set(native.DROP_COUNTERS) & set(counters))
        # neither a deviation nor a mark of the point
        _, marks, deviations = hooks[0].complete(fields, dict(completed=10))
        self.assertEqual((marks, deviations), (dict(memory_constrained=False), []))
        # a reason that went back is a note of the window's drops, never a problem
        owners.growth = {0: dict(NO_SOCKET=-1, TCP_RESET=1)}
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(problems, [])
        self.assertEqual(fields["drops"]["notes"], ["ntcp owner 0: drops NO_SOCKET went back by 1"])
        self.assertEqual(fields["owners"]["0"]["drops"], dict(reasons=dict(NO_SOCKET=-1, TCP_RESET=1), total=0,
                                                              events_lost=0))
        # a snapshot without them, of a shim before ntcp fb2ae25, is refused
        del owners.counters[1]["drops"]
        with self.assertRaisesRegex(Failure, r"ntcp owner 1: the counter snapshots have no \['drops'\]"):
            self.window(self.hooks(owners), "w3")

    def test_memory_pressure_and_refused_growths_mark_the_point_memory_constrained(self):
        # the group entered pressure (repeated in every owner) and an owner had growths refused: recorded,
        # deviations (the group's once), no problem
        group = dict(memory_pressures=1, memory_pressure_us=300)
        owners = Owners(self.status, growth={0: group, 1: group, 3: group,
                                             2: dict(group, memory_refused_growths=4, buffer_bytes=1 << 20)})
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(problems, [])
        self.assertNotIn("memory_pressures", fields["owners"]["1"]["counters"])
        group_fields = fields["memory"]["group"]
        self.assertEqual((group_fields["memory_pressures"], group_fields["memory_pressure_us"]), (1, 300))
        self.assertEqual(fields["memory"]["members"]["memory_refused_growths"], 4)
        self.assertEqual(fields["owners"]["2"]["gauges"]["buffer_bytes"], dict(begin=1 << 20, end=2 << 20))
        self.assertEqual(fields["memory"]["members"]["buffer_bytes"], dict(begin=1 << 20, end=2 << 20))
        _, marks, deviations = hooks[0].complete(fields, dict(completed=10))
        self.assertEqual(marks, dict(memory_constrained=True))
        self.assertEqual(deviations, [
            dict(phase="window", kind="memory_constrained", owner=2, counter="memory_refused_growths", value=4),
            dict(phase="window", kind="memory_constrained", scope="group", counter="memory_pressures", value=1)])
        # owners that disagree on the group's entries are a problem of the point
        owners.growth = {1: dict(memory_pressures=1)}
        _, (_, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(problems, [f"the window's {at}: the ntcp owners disagree on their group's memory_pressures: "
                                    f"{{0: 2, 1: {one}, 2: 2, 3: 2}}" for at, one in (("beginning", 3), ("end", 4))])

    def test_refused_ledger_splits_mark_the_point_memory_constrained(self):
        # SACK splits of a ledger entry refused (ntcp's TCPWQUEUETOOBIG) in the window, without pressure: a
        # deviation of the window and its memory_constrained mark, no problem, not an invalid point
        owners = Owners(self.status, growth={1: dict(ledger_split_refusals=3)})
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(problems, [])
        self.assertEqual(fields["owners"]["1"]["counters"]["ledger_split_refusals"], 3)
        self.assertEqual(fields["memory"]["members"]["ledger_split_refusals"], 3)
        _, marks, deviations = hooks[0].complete(fields, dict(completed=10))
        self.assertEqual(marks, dict(memory_constrained=True))
        self.assertEqual(deviations, [dict(phase="window", kind="memory_constrained", owner=1,
                                           counter="ledger_split_refusals", value=3)])
        # none refused: unconstrained
        hooks = self.hooks(Owners(self.status))
        _, (fields, _) = self.window(hooks, "w2")
        self.assertEqual(hooks[0].complete(fields, dict(completed=10))[1:], (dict(memory_constrained=False), []))
        # without the window's snapshots, nothing to mark
        self.assertEqual(hooks[0].complete(dict(snapshots=None), dict(completed=10))[1:], ({}, []))

    def test_a_gauge_that_falls_is_no_problem(self):
        # TIME-WAIT connections pile up over one window and expire over the next
        owners = Owners(self.status, growth={o: dict(time_wait_connections=56, retained_input=2, buffer_bytes=4096,
                                                     rx_frames_held=24)
                                             for o in range(4)})
        _, (_, problems) = self.window(self.hooks(owners))
        self.assertEqual(problems, [])
        owners.growth = {o: dict(time_wait_connections=-56, retained_input=-2, buffer_bytes=-4096, rx_frames_held=-24,
                                 received=-1)
                         for o in range(4)}
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(fields["owners"]["0"]["gauges"], dict(time_wait_connections=dict(begin=56, end=0),
                                                               retained_input=dict(begin=2, end=0),
                                                               buffer_bytes=dict(begin=4096, end=0),
                                                               rx_frames_held=dict(begin=24, end=0)))
        self.assertNotIn("time_wait_connections", fields["owners"]["0"]["counters"])
        # a count that went back beside them still is
        self.assertEqual(problems, [f"ntcp owner {o}: counter received went back by 1" for o in range(4)])

    def test_shim_counts_over_a_window_are_recorded_only(self):
        quiet = dict(dict.fromkeys(native.NTCP_SHIM_COUNTS, 0), events_per_wait=dict.fromkeys(native.NTCP_EVENT_BUCKETS, 0),
                     received_per_drive=dict.fromkeys(native.NTCP_RECEIVE_BUCKETS, 0), events_4_plus=0,
                     **{name: dict.fromkeys(buckets, 0) for name, buckets in native.NTCP_SHIM_HISTOGRAMS.items()
                        if name not in ("events_per_wait", "received_per_drive")})
        growth = {0: {"1": 30, "2": 4, "4": 2, "5-8": 1, "17+": 1, "empty_epoll_waits": 3, "nodelay_calls": 12,
                      "send_buffer_locks": 5, "aborts": 7}, 2: {"3": 2, "nodelay_calls": 5}}
        owners = Owners(self.status, growth=growth)
        _, (fields, problems) = self.window(self.hooks(owners))
        self.assertEqual((problems, fields["shim_notes"]), ([], []))
        self.assertEqual(fields["owners"]["0"]["shim"], dict(
            quiet, epoll_waits=38, empty_epoll_waits=3, nodelay_calls=12, send_buffer_locks=5, aborts=7,
            events_4_plus=4,
            events_per_wait=dict(quiet["events_per_wait"], **{"1": 30, "2": 4, "4": 2, "5-8": 1, "17+": 1})))
        self.assertEqual(fields["owners"]["1"]["shim"], quiet)
        # a shim count that went back is a note of the window, not a problem
        owners.growth = {2: dict(nodelay_calls=-2, **{"3": -1})}
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(problems, [])
        self.assertEqual(fields["shim_notes"], ["ntcp owner 2: shim epoll_waits went back by 1",
                                                "ntcp owner 2: shim nodelay_calls went back by 2",
                                                "ntcp owner 2: shim events_per_wait 3 went back by 1"])
        self.assertEqual(fields["owners"]["2"]["shim"]["nodelay_calls"], -2)
        # a snapshot whose shim counts are malformed is refused
        owners.shims[3]["epoll_waits"] += 1
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 3.s beginning snapshot: epoll_waits 1 is not the sum"):
            self.window(self.hooks(owners), "w3")

    def test_a_mid_window_snapshot_lists_each_owners_connections_with_their_tcp_state(self):
        tcp = dict(dict.fromkeys(native.NTCP_TRANSPORT_COUNTS, 3), state="Established", recovery=False, loss=False,
                   delivered_segments_valid=True, rtt_us=41, min_rtt_us=None)
        growth = {1: dict(transmitted_per_flush_drive={"1": 4, "3": 2}, transmitted_per_service_drive={"0": 5},
                          write_bytes={"4096-8191": 6}, write_slices={"2": 6}),
                  2: dict(transmitted_per_flush_drive={"3": 1})}
        owners = Owners(self.status, growth=growth)
        for owner in range(4):
            owners.shims[owner]["connections"] = dict(open=0, nagle=0, listed=[])
        listed = [dict(local="198.18.0.1:4420", peer="198.18.0.2:40000", nodelay=True, tcp=tcp)]
        owners.shims[1]["connections"] = dict(open=1, nagle=0, listed=listed)
        delays = []

        class Now:
            """The task at once, as if its delay had passed."""

            def __init__(self, delay, task):
                delays.append(delay)
                self.result = task()

            def finish(self, timeout):
                return self.result

        self.ctx.config = dict(measure=dict(window=30))
        _, (fields, problems) = self.window(self.hooks(owners, later=Now))
        self.assertEqual((problems, delays), ([], [15.0]))
        self.assertEqual(fields["snapshots"]["mid"], dict(token="v-4-w-mid", unanswered=[],
                                                          seconds=fields["snapshots"]["mid"]["seconds"],
                                                          port=dict(rx_nombuf=0, rx_missed=0)))
        self.assertEqual(fields["owners"]["1"]["connections_mid"], dict(open=1, nagle=0, listed=listed))
        self.assertEqual(fields["owners"]["0"]["connections_mid"], dict(open=0, nagle=0, listed=[]))
        # the window's histograms grew by two answers each (mid and end), summed over the owners
        transmit = dict.fromkeys(native.NTCP_TRANSMIT_BUCKETS, 0)
        self.assertEqual(fields["histograms"]["transmitted_per_flush_drive"], dict(transmit, **{"1": 8, "3": 6}))
        self.assertEqual(fields["histograms"]["transmitted_per_service_drive"], dict(transmit, **{"0": 10}))
        self.assertEqual(fields["histograms"]["write_bytes"]["4096-8191"], 12)
        self.assertEqual(fields["histograms"]["write_slices"], dict(dict.fromkeys(native.NTCP_WRITE_SLICE_BUCKETS, 0),
                                                                    **{"2": 12}))
        self.assertEqual(fields["owners"]["1"]["shim"]["drives_flush"], 12)
        # a listed connection whose TCP state ntcp refused to read is a problem, at the middle and at the end
        owners.shims[1]["connections"]["listed"] = [dict(listed[0], tcp=dict(error="InvalidHandle"))]
        _, (fields, problems) = self.window(self.hooks(owners, later=Now), "w2")
        self.assertEqual(problems, [f"ntcp owner 1's {phase} snapshot: ntcp refused the TCP state of listed connection "
                                    f"198.18.0.1:4420 -> 198.18.0.2:40000: InvalidHandle"
                                    for phase in ("end", "mid-window")])
        # an owner that does not answer it is a problem; malformed TCP state is refused
        owners.answering = {0, 1, 2}
        _, (fields, problems) = self.window(self.hooks(owners, later=Now), "w3")
        self.assertIn("ntcp owner 3 did not answer the counter snapshot halfway through the window in "
                      f"{native.NTCP_SNAPSHOT_SECONDS} s", problems)
        owners.answering = {0, 1, 2, 3}
        owners.shims[1]["connections"]["listed"] = [dict(listed[0], tcp=dict(tcp, cwnd=-1))]
        with self.assertRaisesRegex(stacks.StackError, "listed connection .* is not .* with a state, flags and counts"):
            self.window(self.hooks(owners, later=Now), "w4")
        # without a measured window's length, no mid snapshot
        self.ctx.config = {}
        owners.shims[1]["connections"]["listed"] = listed
        _, (fields, problems) = self.window(self.hooks(owners, later=Now), "w5")
        self.assertEqual((problems, fields["snapshots"]["mid"], fields["owners"]["1"]["connections_mid"]),
                         ([], None, None))

    def test_the_mid_window_snapshot_runs_later_in_a_thread_and_not_once_cancelled(self):
        ran = []
        later = observe.Later(0.05, lambda: ran.append(1) or "taken")
        time.sleep(0.5)
        self.assertEqual((later.finish(1), ran), ("taken", [1]))
        cancelled = observe.Later(60, lambda: ran.append(2))
        self.assertIsNone(cancelled.finish(1))
        self.assertEqual(ran, [1])

        def failing():
            raise ValueError("the status went away")
        broken = observe.Later(0, failing)
        time.sleep(0.2)
        with self.assertRaisesRegex(ValueError, "the status went away"):
            broken.finish(1)

    def test_each_owners_connections_and_the_windows_nodelay_are_recorded_only(self):
        growth = {1: dict(accepted_nodelay=2, accepted_nagle=1, nodelay_calls=3, nodelay_failures=1),
                  3: dict(connected_nagle=2)}
        owners = Owners(self.status, growth=growth)
        listed = [dict(local="198.18.0.1:4420", peer="198.18.0.2:40000", nodelay=True),
                  dict(local="198.18.0.1:4420", peer="198.18.0.2:40002", nodelay=False)]
        for owner in range(4):
            owners.shims[owner]["connections"] = dict(open=0, nagle=0, listed=[])
        owners.shims[1]["connections"] = dict(open=2, nagle=1, listed=listed)
        _, (fields, problems) = self.window(self.hooks(owners))
        self.assertEqual((problems, fields["shim_notes"]), ([], []))
        self.assertEqual(fields["owners"]["1"]["connections"], dict(open=2, nagle=1, listed=listed))
        self.assertEqual(fields["owners"]["0"]["connections"], dict(open=0, nagle=0, listed=[]))
        self.assertEqual(fields["owners"]["1"]["shim"]["nodelay_failures"], 1)
        self.assertEqual(fields["nodelay"], dict(accepted_nagle=1, connected_nagle=2, nodelay_failures=1, owners=4,
                                                 unknown_owners=0, open=2, nagle=1))
        # a shim that names no connections leaves them unknown
        del owners.shims[2]["connections"]
        _, (fields, problems) = self.window(self.hooks(owners), "w2")
        self.assertEqual(problems, [])
        self.assertIsNone(fields["owners"]["2"]["connections"])
        self.assertEqual((fields["nodelay"]["open"], fields["nodelay"]["nagle"]), (None, None))
        # malformed ones are refused
        owners.shims[1]["connections"] = dict(open=1, nagle=2, listed=listed[:1])
        with self.assertRaisesRegex(stacks.StackError, "ntcp owner 1's end snapshot: connections"):
            self.window(self.hooks(owners), "w3")

    def test_the_owners_cost_splits_their_run_time_into_spin_and_work(self):
        # owner 0 woke 4 times with 10 drives, spinning 3 of its 10 ms; owner 1 spun 9 of its 10 ms
        # and woke twice with 6 drives; owners 2 and 3 never ran. Each read the clock once per drive and
        # once per epoll_wait's entry.
        growth = {0: {"1": 4, "wait_ns": 4_000_000, "spin_ns": 3_000_000, "run_ns": 10_000_000, "drives_flush": 4,
                      "drives_service": 6, "polls_empty": 2, "clock_reads": 4},
                  1: {"1": 1, "2": 1, "empty_epoll_waits": 7, "wait_ns": 9_500_000, "spin_ns": 9_000_000,
                      "run_ns": 10_000_000, "drives_flush": 1, "drives_service": 5, "polls_empty": 5,
                      "clock_reads": 9}}
        owners = Owners(self.status, growth=growth)
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual((problems, fields["shim_notes"]), ([], []))
        self.assertEqual(fields["owners"]["0"]["cost"], dict(run_ns=10_000_000, spin_ns=3_000_000, work_ns=7_000_000,
                                                             spin_share=0.3, clock_reads=14, wakes=4, drives=10,
                                                             drives_per_wake=2.5))
        self.assertEqual(fields["owners"]["1"]["shim"]["polls_empty"], 5)
        idle = dict(run_ns=0, spin_ns=0, work_ns=0, spin_share=None, clock_reads=0, wakes=0, drives=0,
                    drives_per_wake=None)
        self.assertEqual(fields["owners"]["3"]["cost"], idle)
        # the point's: all owners' over its completed requests
        completed, marks, deviations = hooks[0].complete(fields, dict(completed=800))
        self.assertEqual((marks, deviations), (dict(memory_constrained=False), []))
        self.assertEqual(completed["cost"], dict(run_ns=20_000_000, spin_ns=12_000_000, work_ns=8_000_000,
                                                 spin_share=0.6, clock_reads=29, wakes=6, drives=16,
                                                 drives_per_wake=16 / 6, completed=800, work_ns_per_request=10_000,
                                                 clock_reads_per_request=29 / 800))
        # nothing completed: no work or clock reads per request
        idle_point = hooks[0].complete(fields, dict(completed=0))[0]["cost"]
        self.assertEqual((idle_point["work_ns_per_request"], idle_point["clock_reads_per_request"]), (None, None))

    def test_a_cost_without_every_owners_snapshots_is_unknown(self):
        owners = Owners(self.status, answering=[0, 1, 2], growth={0: {"run_ns": 5, "drives_service": 1}})
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual(len(problems), 2, problems)
        self.assertIsNone(fields["owners"]["3"])
        self.assertEqual(fields["owners"]["0"]["cost"]["run_ns"], 5)
        cost = hooks[0].complete(fields, dict(completed=10))[0]["cost"]
        self.assertEqual(cost, dict(run_ns=None, spin_ns=None, work_ns=None, spin_share=None, clock_reads=None,
                                    wakes=None, drives=None, drives_per_wake=None, completed=10,
                                    work_ns_per_request=None, clock_reads_per_request=None))
        # nor are its received frames per drive
        self.assertIsNone(hooks[0].complete(fields, dict(completed=10))[0]["receive"])
        # a server without the shim's status has no cost at all
        self.assertIsNone(hooks[0].complete(dict(snapshots=None), dict(completed=10))[0]["cost"])
        self.assertIsNone(hooks[0].complete(dict(snapshots=None), dict(completed=10))[0]["receive"])

    def test_the_owners_full_drives_are_counted_by_the_frames_they_received(self):
        # owner 0: 10 full drives, 4 empty, 3 of 1 frame, 2 of 2-3 and 1 of 32-64, 80 frames in all; owner 1:
        # 2 empty drives; owners 2 and 3 drove none
        growth = {0: {"drives_service": 10, "polls_empty": 4, "received": 80,
                      "received_per_drive": {"1": 3, "2-3": 2, "32-64": 1}},
                  1: {"drives_service": 2, "polls_empty": 2}}
        owners = Owners(self.status, growth=growth)
        hooks = self.hooks(owners)
        _, (fields, problems) = self.window(hooks)
        self.assertEqual((problems, fields["shim_notes"]), ([], []))
        none = dict.fromkeys(native.NTCP_RECEIVE_BUCKETS, 0)
        self.assertEqual(fields["owners"]["0"]["shim"]["received_per_drive"],
                         dict(none, **{"0": 4, "1": 3, "2-3": 2, "32-64": 1}))
        shares = dict.fromkeys(native.NTCP_RECEIVE_BUCKETS, 0.0)
        self.assertEqual(fields["owners"]["0"]["receive"],
                         dict(drives=10, nonempty=6, received=80, received_per_nonempty_drive=80 / 6,
                              shares=dict(shares, **{"0": 0.4, "1": 0.3, "2-3": 0.2, "32-64": 0.1})))
        self.assertEqual(fields["owners"]["1"]["receive"],
                         dict(drives=2, nonempty=0, received=0, received_per_nonempty_drive=None,
                              shares=dict(shares, **{"0": 1.0})))
        # an owner that drove none has no shares and no mean
        self.assertEqual(fields["owners"]["3"]["receive"],
                         dict(drives=0, nonempty=0, received=0, received_per_nonempty_drive=None,
                              shares=dict.fromkeys(native.NTCP_RECEIVE_BUCKETS)))
        # the point's: every owner's drives together
        completed = hooks[0].complete(fields, dict(completed=800))[0]
        self.assertEqual(completed["receive"],
                         dict(drives=12, nonempty=6, received=80, received_per_nonempty_drive=80 / 6,
                              shares=dict(shares, **{"0": 0.5, "1": 0.25, "2-3": 2 / 12, "32-64": 1 / 12})))
        # nothing arrives in a window: only the empty bucket fills
        owners.growth = {o: {"drives_service": 5, "polls_empty": 5} for o in range(4)}
        _, (fields, problems) = self.window(hooks, "w2")
        completed = hooks[0].complete(fields, dict(completed=0))[0]
        self.assertEqual(completed["receive"], dict(drives=20, nonempty=0, received=0, received_per_nonempty_drive=None,
                                                    shares=dict(shares, **{"0": 1.0})))
        # a bucket that went back is a note, and leaves the shares and the mean unknown
        owners.growth = {0: {"drives_service": 2, "received": 5, "received_per_drive": {"1": -1, "4-7": 1}}}
        _, (fields, problems) = self.window(hooks, "w3")
        self.assertEqual((problems, fields["shim_notes"]), ([], ["ntcp owner 0: shim received_per_drive 1 went back by 1"]))
        self.assertEqual(fields["owners"]["0"]["receive"],
                         dict(drives=0, nonempty=0, received=5, received_per_nonempty_drive=None,
                              shares=dict.fromkeys(native.NTCP_RECEIVE_BUCKETS)))

    def test_a_snapshot_without_a_gauge_is_refused(self):
        owners = Owners(self.status)
        del owners.counters[2]["retained_input"]
        with self.assertRaisesRegex(Failure, r"ntcp owner 2: the counter snapshots have no \['retained_input'\]"):
            self.window(self.hooks(owners))
        # nor one of a shim before ntcp 785e80f, without the redirect and loss counters
        owners = Owners(self.status)
        for name in ("redirects_dropped", "dsack_received"):
            del owners.counters[1][name]
        with self.assertRaisesRegex(Failure, r"ntcp owner 1: the counter snapshots have no "
                                             r"\['redirects_dropped', 'dsack_received'\]"):
            self.window(self.hooks(owners))
        # nor one of a shim before ntcp c703dfa, which counts no memory
        owners = Owners(self.status)
        del owners.counters[3]["memory_throttled_writes"]
        with self.assertRaisesRegex(Failure,
                                    r"ntcp owner 3: the counter snapshots have no \['memory_throttled_writes'\]"):
            self.window(self.hooks(owners))

    def test_an_unanswered_snapshot_is_a_problem(self):
        owners = Owners(self.status, answering=[0, 1, 2])
        with mock.patch.object(native, "NTCP_SNAPSHOT_SECONDS", 0.05):
            _, (fields, problems) = self.window(self.hooks(owners))
        self.assertEqual(problems, [f"ntcp owner 3 did not answer the counter snapshot at the window's {phase} in "
                                    "0.05 s" for phase in ("beginning", "end")])
        self.assertEqual(fields["snapshots"]["end"]["unanswered"], [3])
        self.assertIsNone(fields["owners"].get("3"))
        self.assertEqual(fields["plausibility"]["owners"]["3"], dict(connections=None, own_flow_frames=None))

    def test_a_server_without_the_shim_has_no_snapshots(self):
        hooks = self.hooks(SimpleNamespace(poll=None))
        (observed, _), (fields, problems) = self.window(hooks)
        self.assertEqual((fields, problems), (dict(snapshots=None), []))
        self.assertEqual(observed["connections"]["owners_unknown"], "the server wrote no status")


class SnapshotScriptTest(unittest.TestCase):
    def test_the_snapshot_waits_for_owners_that_answer_on_their_own(self):
        # an owner process answering as the shim does, every 10 ms of its drives
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        status = tmp / native.NTCP_STATUS
        Owners(status, owners=1)
        code = ("import json, os, sys, time\np = sys.argv[1]\nwhile True:\n"
                "    if os.path.exists(p + '.snapshot'):\n        t = open(p + '.snapshot').read().strip()\n"
                "        s = json.load(open(p))\n        s['members'][0]['snapshot'] = dict(token=t, counters={}, refusals={})\n"
                "        open(p + '.tmp', 'w').write(json.dumps(s)); os.replace(p + '.tmp', p); sys.exit(0)\n"
                "    time.sleep(0.01)\n")
        proc = subprocess.Popen([sys.executable, "-c", code, str(status)])
        self.addCleanup(proc.wait, 10)
        found, waiting, seconds = native.snapshot(dict(status=str(status)), "t1")
        self.assertEqual((waiting, found["members"][0]["snapshot"]["token"]), ([], "t1"))
        self.assertLess(seconds, native.NTCP_SNAPSHOT_SECONDS)


if __name__ == "__main__":
    unittest.main()
