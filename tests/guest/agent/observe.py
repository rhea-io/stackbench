"""Evidence of each measured window beside its load (load.StackHooks the case phase hands
the plugin as Context.load_hook): what the server's threads and CPUs did, where its
connections went and, on ntcp, what each owner counted.

Observer (every stack; the point record's "observe"): at the window's boundaries the
schedstat run and wait times of every thread of the server's processes (its session), with
comm, last CPU and affinity; the /proc/stat ticks and, where /proc/schedstat has them, the
run and wait times of each server CPU (stacks.roles target and server) and peer CPU; the
client namespace's TCP counters (nstat) and the client VF's IRQs (affinity, interrupts per
CPU); all as deltas. Where the server runs on the guest kernel's TCP (stacks.KERNEL_SOCKETS: linux),
the server namespace's TCP counters too (nstat in the stack's namespace, SERVER_NSTAT_REQUIRED among
them; with the point, those per completed request), as "server_tcp"; on any other stack nstat does not
count the server's TCP, and "server_tcp" is None with the reason in "server_tcp_unknown". Threads that
appeared or disappeared in the window are listed. Once inside the window, SS_DELAY_SECONDS after it
begins, one bounded `ss` in the client namespace records the established connections to the server
address. On a stack that keeps
a status file (ntcp) each connection gets the owner its flow belongs to
(stacks.native.flow_owner), where the status tells. With the point: the TCP segments per
completed request, and how busy each load CPU (each of the point's load threads' CPUs, its
record's `load_threads`) was: all of the window but its idle and iowait time (busy()), so with its irq, softirq
and steal time, with its irq and softirq ticks and their share of the window beside it, its run queue delay
(run_delays(): RUN_DELAY_SOURCE and its share of the window, recorded only), and how long each load thread waited
to run (thread_waits(), WAIT_SOURCE: the smaller of the thread's own wait over its load loop, from the point's
worker_threads, and its CPU's rq_cpu_time less the thread's own run, and its share of the window). In
a closed loop, a load CPU at least CLIENT_BOUND busy (rule "busy") or a load thread whose judged wait is at least
RUN_DELAY_BOUND of the window (rule "run_delay") marks the point client_bound and is a deviation of the window
(the comparison there may be limited by the client), not a problem; the window records which rules fired. An open-loop point is never
marked client_bound: Xylem's pacing spins its load CPUs busy whatever the load, and its arrival
conformance (load.arrival) is what tells there whether the client kept up. Each point, either mode, is also marked with its window's
`placement` signature (placement_of(); the results' summary groups repetitions by it): on ntcp
its connections per owner, elsewhere how many owner threads were active (Manticore's and TF
Serving's socket-mux variants name their owner threads; no other server does, and those threads'
placement is None, NO_OWNER_THREAD).
Where a hook before it marked the point's placement (every plugin's owners' accepted connections:
Manticore's, h2o's, mtd's and memcached's), that one stands and these are recorded beside it,
ntcp's connections as a cross-check (placed()). Each point, either mode, also gets the server's CPU
time per completed request (server_cpu()): the user, system, irq and softirq ticks (SERVER_CPU_FIELDS) of
every server CPU (stacks.roles server, the target CPUs among them) in microseconds, divided by its
completed requests, as the point's `server_cpu_us_per_request`, with the same split into the target
CPUs and the other server CPUs and each CPU's time in its "server_cpu". Beside it what ran with the
owners on their CPUs (colocation()): the run time of every server thread that is not an owner on each
target CPU, by the CPU each ran on last, per completed request as `colocated_ns_per_request` (None where
no thread is an owner by name); and each thread's context switches from its status (switches()): the
wakes (voluntary switches) and switches per request of each comm, and the owners' nonvoluntary switches
per second and per request (`owner_involuntary_switches_per_second` and `_per_request`).

NtcpCounters (ntcp; the point record's "stack"): an owner counter snapshot at both
boundaries (stacks.native.snapshot), the per-owner deltas of every counter and refusal, and
the begin and end values of the GAUGES, which are levels, not counts; a dropped handoff, a
SYN dropped beyond its share's redirected flows, a listen drop (a SYN or a handshake's last
ACK a listener dropped for room), a write the buffer budget throttled
(memory_throttled_writes), an open it refused (memory_refused_opens), or a refusal in the
window, a count that went back, or a
snapshot not answered, is a problem of the point. listen_overflows (each also a listen drop)
and the loss and retransmission counters (stacks.native.LOSS_COUNTERS) and the checksum counters
(stacks.native.CHECKSUM_COUNTERS: TCP checksum and IPv4 header errors) only grow and are only recorded.
So are the owners' discards by reason (stacks.native.DROP_COUNTERS): per owner the growth of each reason
and of drop_events_lost (stacks.native.drop_growth(), a count that went back a note of the window's
"drops", never a problem) and their sum, as the window's "drops"; the window names what the counter
"discarded" counts (stacks.native.DISCARDED_DEFINITION, as "discarded_definition"). So are the packet
buffers the port ran short of (stacks.native.buffer_shortages(), as the window's "buffers"): the growth of the
port's rx_nombuf and rx_missed, read once with each boundary's snapshot (stacks.native.port_snapshot(), the
snapshot's "port"; stacks.native.port_growth(), a count that went back a problem), and of each owner's tx_nombuf
and their sum, none of them in "drops". A port that does not measure rx_missed (ntcp 6ca0f79a) has it None with
its reason (stacks.native.RX_MISSED_UNMEASURED), in the snapshots and the growth: not measured, never 0; one
measured at only one edge is a problem. So is autocorking (autocorking(), as the window's "autocork"): each owner's growth of
autocorked and out_segments (stacks.native.AUTOCORK_COUNTERS) and their sum with autocorked per out segment, as a
linux case's server_tcp gives TcpExtTCPAutoCorking and TcpOutSegs; with the point, the sum per completed request.
So are the receive memory counts (receive_memory(), as the window's "receive_memory"): each owner's growth of
stacks.native.RECEIVE_MEMORY_COUNTERS (ntcp 239fc292's prunes, collapses and drops for receive memory) and their sum.
So are the received frames (rx_frames(), as the window's "rx_frames", beside "buffers"' rx_nombuf and rx_missed): each
owner's rx_frames_held (ntcp 26a5e79a's frames of its DPDK queue held by reference, a level) at both boundaries and its
growth of rx_frames_copied and rx_frames_collapsed (stacks.native.RX_FRAME_COPIES), their sum, and "flagged", every
owner's copy or collapse in the window (frames ntcp copied instead of holding them by reference): an observation,
never a problem, a deviation or a mark. So is the owners' ICMP output (icmp(), as the window's "icmp"): each
owner's growth of stacks.native.ICMP_COUNTERS (ntcp 401e56c4's ICMP messages originated, dropped, unsent, rate limited
or refused for their route) and their sum; each owner's message not sent (stacks.native.ICMP_DEVIATION_COUNTERS) is a
deviation of the window of kind "icmp", neither a problem nor a mark. The owners' fast path state
(stacks.native.FAST_PATH_COUNTERS) is left out: it stays in the status file. The shared-flow handoffs (handed_off,
handoffs_received) are each owner's counters' growth, as every count.
So are the shim's
counts, and from them the owners' cost: their run time split
into spin (inside epoll_waits with nothing ready) and work, the work and the clock reads per completed
request and the drives per wake (cost()). The owners' shared buffer memory ("memory"): its group counters
(stacks.native.GROUP_COUNTERS) read once at each boundary, never summed (owners that disagree on the
pressure state or its entries are a problem of the point), and the owners' own memory counters
summed. A storage growth refused for memory, a refused SACK split of a ledger entry or an entry of
the group into memory pressure (stacks.native.MEMORY_CONSTRAINED) in the window is a deviation of the
window and marks its point memory_constrained, not a problem.
In a case of the ntcp-owner-residence diagnostic (Native.residence) each owner's residence record
(stacks.native.residence_record()) grows over the window too: per owner its counts and histograms grown
with their quantiles and the fit at both ends, and the owners' sums ("residence", labelled with the
diagnostic); a window in which no owner recorded a sample is a problem of the point, and so is a
residence record in a case without the diagnostic. Per owner (and summed) it also records the residence's split at
the pickup (pickup_ns, in_owner_ns), the arrivals' Readables that a flush drive raised and that are no pickup
(readable_after_flush_only, the growth of the owner's shim count), the requests served ahead overall and of the samples at or above the window's
lower-bound p99 bucket, the drive durations by kind with the longest of each in the window, and its "queueing":
the owner's requests (responses), work (run_ns less spin_ns of its shim counts), the window's length (its record's
tick_ns growth), S, the arrival rate, rho and the M/D/1 p99 beside the measured p99s (stacks.native.queueing(),
NTCP_RESIDENCE_MODEL; summed: the M/D/1 p99 of all owners' requests). With it, each guest vCPU's local timer
interrupts (/proc/interrupts LOC) and steal time (/proc/stat steal, USER_HZ ticks and microseconds) grown over the
window are the window's "vcpus" (vcpu_counts()); the host puts each beside its vCPU's CPU in the window's intrusion
(harness.measure.guest_beside()).
Each window also takes a snapshot halfway through its run (the case's measure "window" over 2,
NtcpCounters.mid_snapshot(), in a thread of the observer's): per owner its listed connections with
their TCP state then ("connections_mid", while Xylem's connections are open; the end snapshot comes
after they closed), and the window's shim histograms summed over the owners ("histograms": drives by
the frames they transmitted, write calls by bytes and slices). An owner that does not answer the
mid snapshot, or a listed connection whose TCP state ntcp refused to read (in any snapshot), is a
problem of the point.
Beside it, per owner, its connections as computed and its own-flow frames (received -
handed_off + handoffs_received): an owner with connections but no frames of its own, or
none but more than ARP_ALLOWANCE frames, is flagged.

Every read is in the case phase, which runs on the observer CPU, and `ss` runs pinned
there: nothing runs on the server or peer CPUs, nothing on the server's path.

On a bare-metal site (bare_node.py) the client is another node: its /proc/stat, schedstat,
interrupts and nstat come from one remote snapshot at each boundary (remote.py snapshot), the
load CPUs' times as the window's "client_cpus" (the client node's CPU numbers), and `ss` runs
there pinned to the client node's observer CPU. Each window also records the foreign threads
(bare_node.foreign(), "foreign"): on the server node those outside the server's processes that ran on
its owner CPUs or their SMT siblings; on the client node those outside Xylem
that ran on the load CPUs. They take the place of a guest's host intrusion. The client port's
counters grown over the window give how much of the link it used (link_utilisation(), the window's
"link", at the site's speed): either direction at least LINK_BOUND of it marks the point link_bound
(and link_utilisation), in either mode, a deviation of kind "link_bound" apart from client_bound.
"""
import os
from pathlib import Path
import re
from signal import SIGKILL
import threading
import time

import bare_node
import load
from process import require
import stacks
from stacks import native as stack_native

# When the one read inside a window runs, after the window's run starts, and its bound.
SS_DELAY_SECONDS = 1.5
SS_SECONDS = 10
KILL_SECONDS = 10
SS = ("ss", "-tnH", "state", "established")
# /proc/stat's per-CPU fields, in its order (USER_HZ ticks).
CPU_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
# /proc/schedstat versions whose cpu<N> lines have rq_cpu_time and run_delay (ns) as fields 7 and 8.
SCHEDSTAT_VERSIONS = (15, 16)
NSTAT = ("nstat", "-a", "-s", "-z")
NSTAT_SECONDS = 10
# Client TCP counters nstat must show (TcpExtTCPPureAcks and TcpExtTCPHPAcks are recorded where shown),
# and those counted per completed request.
NSTAT_REQUIRED = ("TcpInSegs", "TcpOutSegs", "TcpRetransSegs", "TcpExtDelayedACKs")
PER_REQUEST = ("TcpInSegs", "TcpOutSegs", "TcpRetransSegs")
# Server TCP counters nstat must show where the server runs on the guest kernel's TCP, each also counted per
# completed request: the segments it sent and retransmitted, those of them carrying new data, and the sends
# Linux held back to cork small writes while earlier data sat in the qdisc or the driver (tcp_should_autocork).
SERVER_NSTAT_REQUIRED = ("TcpOutSegs", "TcpRetransSegs", "TcpExtTCPOrigDataSent", "TcpExtTCPAutoCorking")
# The /proc/stat fields of a server CPU's time that count in the server's CPU time per request.
SERVER_CPU_FIELDS = ("user", "system", "irq", "softirq")
# The busy fraction of a load CPU that marks its window client_bound.
CLIENT_BOUND = 0.9
# The share of the window a load thread waited on its CPU's run queue that marks its window client_bound: the
# thread was runnable but not run, e.g. behind ksoftirqd taking the client's receive softirqs while the CPU
# still idles between them, which its busy fraction does not see.
RUN_DELAY_BOUND = 0.05
# How long a load thread waited to run, as the rule judges it: Xylem's threads live only inside the window's run,
# between the hooks' begin() and end(), so Xylem (8597913) reads each one's own /proc/thread-self/schedstat run and
# run-queue wait (fields 1 and 2) right before its load loop's first measured send and right after the loop, as
# its worker_threads entry's window_run_ns and window_wait_ns (load.worker_threads()). Each load thread runs pinned
# to a CPU of its own (load.load_threads(); Xylem's thread_id is that CPU), so it waits only while that CPU runs
# another task, at most the CPU's rq_cpu_time over the observer's span, which holds the loop, less the thread's own
# run, or takes interrupts and softirqs while it idles, which rq_cpu_time leaves out with the rest of the idle
# task's time (the busy rule counts them). The rule judges the smaller of the thread's wait and what other tasks
# ran: where the kernel miscounts the wait (the guest kernel 6.12.58 ran a load CPU's tasks 2.56 s of a 30.26 s
# window and counted its run queue's delay 30.06 s) the other tasks' run still bounds what the thread waited for
# them, but not a wait behind softirqs taken while the CPU idled.
WAIT_SOURCE = ("the smaller of Xylem's worker_threads[].window_wait_ns (the load thread's own run-queue wait over "
               "its load loop) and its CPU's /proc/schedstat rq_cpu_time (field 7) over the window less the thread's "
               "window_run_ns (what other tasks ran there); window_wait_ns alone where /proc/schedstat was not read")
# A load thread's CPU's run queue delay, recorded beside it only: it counts every task of the queue, and the guest
# kernel miscounts it.
RUN_DELAY_SOURCE = ("/proc/schedstat cpu<N> run_delay (field 8) of the load thread's CPU: the time every task "
                    "of its run queue waited, the load thread's and any other's queued there (e.g. ksoftirqd)")
# The client port's counters a bare-metal site's window grows (remote.link_stats()), for link_utilisation().
LINK_COUNTERS = ("rx_bytes", "rx_packets", "tx_bytes", "tx_packets")
# What each Ethernet frame takes on the wire beyond the bytes a netdev counts of it (from its MAC header, without
# the FCS): the preamble and start delimiter (8), the FCS (4) and the interframe gap (12).
WIRE_OVERHEAD_BYTES = 24
# The share of the link's speed either direction must carry in a window to mark it link_bound.
LINK_BOUND = 0.9
# The frames an owner without connections may take in one window: ARP (always queue 0).
ARP_ALLOWANCE = 16
# ntcp counters that, grown in a window, invalidate its point; refusals do too.
LIMITED = stack_native.LIMITED_COUNTERS
# An owner's ntcp counters that are levels, not counts (ntcp_native::Counters): the connections in TIME-WAIT
# now, the input frames retained now, the buffer bytes it charged now and its queue's received frames it holds now. They rise and fall in a window; every
# other counter only grows. The group's (stacks.native.GROUP_COUNTERS) are recorded apart.
GAUGES = ("time_wait_connections", "retained_input", "buffer_bytes", "rx_frames_held")
GROUP = stack_native.GROUP_COUNTERS
SNAPSHOT_POLL = 0.02
# How long end() waits for a mid-window snapshot that already began, beyond its own bound.
MID_GRACE_SECONDS = 5
# The socket-mux owner threads of Manticore (comm owner_<k>) and TF Serving's owner core (tfs_owner_<k>), and the
# share of a window one must have run to count as active in its placement.
OWNER_THREAD = re.compile(r"(?:tfs_)?owner_\d+")
ACTIVE_OWNER = 0.1
# A thread's context switches in its /proc/<pid>/task/<tid>/status (<kind>_ctxt_switches): a voluntary one
# is the thread blocking, so each is one wake of it; a nonvoluntary one is the scheduler preempting it.
SWITCHES = ("voluntary", "nonvoluntary")
# A thread's counts a window grows.
COUNTED = ("run_ns", "wait_ns", "timeslices", *(f"{kind}_switches" for kind in SWITCHES))
# Why the owner threads tell nothing on any other server.
NO_OWNER_THREAD = ("no thread named owner_<k> or tfs_owner_<k>: only Manticore's and TF Serving's socket-mux owners "
                   "are; elsewhere a hook's placement stands")
# An address of ss -n: IPv4 or bracketed IPv6, the device its socket is bound to (SO_BINDTODEVICE, e.g. Xylem's
# sockets of hardware timestamps) as a %<interface> scope, then its port.
SS_ADDRESS = re.compile(r"(\d+\.\d+\.\d+\.\d+|\[[0-9A-Fa-f:.]+\])(?:%([^\s/:%]+))?:(\d+)")


# -- /proc --------------------------------------------------------------------

def cpu_times(text, cpus):
    """The CPU_FIELDS ticks of each of `cpus` in /proc/stat `text`: {cpu: {field: ticks}}."""
    found = {}
    for line in text.splitlines():
        name, *values = line.split()
        if name.startswith("cpu") and name[3:].isdecimal() and int(name[3:]) in cpus:
            require(len(values) >= len(CPU_FIELDS), f"/proc/stat: short line {line!r}")
            found[int(name[3:])] = dict(zip(CPU_FIELDS, map(int, values)))
    missing = sorted(set(cpus) - set(found))
    require(not missing, f"/proc/stat has no CPUs {missing}")
    return found


def schedstat(text):
    """/proc/schedstat `text`: (its version, {cpu: dict(rq_cpu_time_ns, run_delay_ns)}, None
    for a version not in SCHEDSTAT_VERSIONS)."""
    lines = text.splitlines()
    version = lines[0].split()
    require(version[:1] == ["version"] and len(version) == 2, f"/proc/schedstat: no version in {lines[:1]}")
    version = int(version[1])
    if version not in SCHEDSTAT_VERSIONS:
        return version, None
    found = {}
    for line in lines:
        name, *values = line.split()
        if name.startswith("cpu") and name[3:].isdecimal():
            require(len(values) >= 8, f"/proc/schedstat: short line {line!r}")
            found[int(name[3:])] = dict(rq_cpu_time_ns=int(values[6]), run_delay_ns=int(values[7]))
    return version, found


def nstat(text, required=NSTAT_REQUIRED):
    """`nstat -a -s -z` output `text`: {counter: value}, which must show every one of `required`."""
    found = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        words = line.split()
        require(len(words) >= 2 and words[1].isdecimal(), f"nstat: unreadable line {line!r}")
        found[words[0]] = int(words[1])
    missing = [name for name in required if name not in found]
    require(not missing, f"nstat shows no {missing}")
    return found


def interrupts(text, pci, irqs=None):
    """The IRQs of the device at `pci` in /proc/interrupts `text`: {irq: dict(name, counts:
    {cpu: interrupts})}; those named <...>@pci:<pci> (mlx5's), or with `irqs` those IRQ numbers (the
    device's MSI vectors, whatever its driver names them)."""
    lines = text.splitlines()
    cpus = [int(word[3:]) for word in lines[0].split()]
    require(cpus and all(word.startswith("CPU") for word in lines[0].split()), "/proc/interrupts: no CPU header")
    found = {}
    for line in lines[1:]:
        words = line.split()
        if not words or not words[0][:-1].isdecimal():
            continue
        if not (words[-1].endswith(f"@pci:{pci}") if irqs is None else words[0][:-1] in irqs):
            continue
        counts = words[1:1 + len(cpus)]
        require(all(c.isdecimal() for c in counts), f"/proc/interrupts: unreadable line {line!r}")
        found[int(words[0][:-1])] = dict(name=words[-1], counts=dict(zip(cpus, map(int, counts))))
    return found


def vcpu_counts(interrupts_text, stat_text):
    """Each guest CPU's local timer interrupts (/proc/interrupts `interrupts_text`, its LOC row) and steal ticks
    (/proc/stat `stat_text`): {cpu: dict(loc=, steal_ticks=)}; a CPU one names and the other not is refused."""
    lines = interrupts_text.splitlines()
    cpus = [int(word[3:]) for word in lines[0].split()]
    require(cpus and all(word.startswith("CPU") for word in lines[0].split()), "/proc/interrupts: no CPU header")
    rows = [line.split() for line in lines[1:] if line.split()[:1] == ["LOC:"]]
    require(len(rows) == 1, f"/proc/interrupts has {len(rows)} LOC rows")
    counts = rows[0][1:1 + len(cpus)]
    require(len(counts) == len(cpus) and all(c.isdecimal() for c in counts), f"/proc/interrupts: LOC row {rows[0]}")
    steal = {}
    for line in stat_text.splitlines():
        name, *values = line.split()
        if name.startswith("cpu") and name[3:].isdecimal():
            require(len(values) >= len(CPU_FIELDS), f"/proc/stat: short line {line!r}")
            steal[int(name[3:])] = int(values[CPU_FIELDS.index("steal")])
    require(sorted(steal) == sorted(cpus), f"/proc/stat names CPUs {sorted(steal)}, /proc/interrupts {cpus}")
    return {cpu: dict(loc=int(count), steal_ticks=steal[cpu]) for cpu, count in zip(cpus, counts)}


def vcpu_growth(before, after, ticks_per_second):
    """vcpu_counts() <before> to <after>: per guest CPU (a string) the LOC interrupts and steal ticks grown and the
    steal in microseconds (whole ticks: USER_HZ resolution); a count that went back or a CPU that came or went is
    refused."""
    require(set(before) == set(after), f"guest CPUs {sorted(before)} became {sorted(after)}")
    grown = {}
    for cpu in sorted(after):
        loc, steal = (after[cpu][k] - before[cpu][k] for k in ("loc", "steal_ticks"))
        require(loc >= 0 and steal >= 0, f"guest CPU {cpu}: LOC or steal went back ({loc}, {steal})")
        grown[str(cpu)] = dict(loc=loc, steal_ticks=steal, steal_us=steal * 1_000_000 // ticks_per_second)
    return grown


def busy(ticks, schedstat, seconds, ticks_per_second):
    """A CPU's busy fraction over a window of `seconds`: all of it but its idle and iowait time (by="idle"), so
    its user, nice, system, irq, softirq and steal time and the short runs between idles the tick does not
    sample. /proc/stat's idle and iowait are exact (the guest's NO_HZ idle accounting), the other fields
    tick-sampled. With it its irq and softirq ticks and their share of the window (irq_softirq_share), and for
    comparison its busy fraction by its ticks (busy_ticks: all but idle and iowait of their sum, which misses
    those short runs) and by its rq_cpu_time where schedstat has it (busy_rq_cpu_time: the time tasks ran, which
    leaves out interrupts and softirqs taken while the CPU idles). A CPU /proc/stat counted no tick of is not
    known busy (None)."""
    total = sum(ticks[name] for name in CPU_FIELDS)
    by_ticks = (total - ticks["idle"] - ticks["iowait"]) / total if total else None
    by_time = schedstat["rq_cpu_time_ns"] / (seconds * 1e9) if schedstat is not None and seconds > 0 else None
    window = seconds * ticks_per_second
    by_idle = 1 - (ticks["idle"] + ticks["iowait"]) / window if window > 0 and total else None
    share = (ticks["irq"] + ticks["softirq"]) / window if window > 0 else None
    return dict(busy=by_idle, by="idle", busy_ticks=by_ticks, busy_rq_cpu_time=by_time, irq=ticks["irq"],
                softirq=ticks["softirq"], irq_softirq_share=share)


def run_delays(fields, cpus):
    """The run queue delay of each load thread's CPU (one per CPU of `cpus`, in order: load_threads()) over the
    window of Observer.end()'s `fields`: [dict(thread, cpu, run_delay_ns, share)], its CPU's run queue delay
    (RUN_DELAY_SOURCE; on a bare-metal site the client node's, its "client_cpus") and its share of the window;
    both None where /proc/schedstat was not read. Recorded only: thread_waits() is what the rule judges."""
    rows = []
    for thread, cpu in enumerate(cpus):
        schedstat = fields.get("client_cpus", fields["cpus"])[str(cpu)]["schedstat"]
        delay = None if schedstat is None else schedstat["run_delay_ns"]
        share = delay / (fields["seconds"] * 1e9) if delay is not None and fields["seconds"] > 0 else None
        rows.append(dict(thread=thread, cpu=cpu, run_delay_ns=delay, share=share))
    return rows


def thread_waits(fields, point):
    """How long each load thread of `point` (one per CPU of its load_threads, in order) waited to run over the
    window of Observer.end()'s `fields` (WAIT_SOURCE): [dict(thread, cpu, window_run_ns, window_wait_ns,
    rq_cpu_time_ns, other_run_ns, judged_wait_ns, share)], its worker_threads entry's window_run_ns and
    window_wait_ns (by its thread_id, its CPU), its CPU's rq_cpu_time (on a bare-metal site the client node's, its
    "client_cpus") and that less the thread's run, both None where /proc/schedstat was not read, the smaller of
    that and its wait, and the smaller's share of the window. Xylem's threads must be the load threads, each
    with both fields."""
    cpus = list(point["load_threads"]["cpus"])
    workers = {worker["thread_id"]: worker for worker in point["worker_threads"]}
    require(len(workers) == len(point["worker_threads"]) and sorted(workers) == sorted(cpus),
            f"Xylem's worker threads {[worker['thread_id'] for worker in point['worker_threads']]} are not the load "
            f"threads on CPUs {cpus}")
    rows = []
    for thread, cpu in enumerate(cpus):
        worker = workers[cpu]
        missing = [name for name in load.WINDOW_SCHEDSTAT if name not in worker]
        require(not missing, f"Xylem's worker thread {cpu} has no {', '.join(missing)}: {worker}")
        run, wait = worker["window_run_ns"], worker["window_wait_ns"]
        schedstat = fields.get("client_cpus", fields["cpus"])[str(cpu)]["schedstat"]
        ran = None if schedstat is None else schedstat["rq_cpu_time_ns"]
        other = None if ran is None else ran - run
        judged = wait if other is None else min(wait, other)
        share = judged / (fields["seconds"] * 1e9) if fields["seconds"] > 0 else None
        rows.append(dict(thread=thread, cpu=cpu, window_run_ns=run, window_wait_ns=wait, rq_cpu_time_ns=ran,
                         other_run_ns=other, judged_wait_ns=judged, share=share))
    return rows


def link_utilisation(counters, seconds, speed_mbps):
    """How much of the link a window used, from the client port's grown LINK_COUNTERS `counters` over `seconds`
    at the site's `speed_mbps` (refused unless a positive integer: a site's speed is never guessed): per
    direction (the client port's rx and tx) its wire bits per second, each frame's bytes and WIRE_OVERHEAD_BYTES,
    and its share of the speed; `utilisation` the larger share and `bound` whether it is at least LINK_BOUND.
    Whatever the payload sizes (masstree's, h2o's 16 KiB bodies, SPDK's 64 KiB I/O), the same frames count."""
    require(type(speed_mbps) is int and speed_mbps > 0, f"the link speed {speed_mbps!r} is not a speed in Mb/s")
    require(seconds > 0, f"a window of {seconds} s")
    directions = {}
    for direction in ("rx", "tx"):
        frames, octets = counters[f"{direction}_packets"], counters[f"{direction}_bytes"]
        require(frames >= 0 and octets >= 0, f"the client port's {direction} counters went back: {counters}")
        bits = (octets + WIRE_OVERHEAD_BYTES * frames) * 8 / seconds
        directions[direction] = dict(wire_bits_per_second=bits, utilisation=bits / (speed_mbps * 1e6))
    utilisation = max(row["utilisation"] for row in directions.values())
    return dict(speed_mbps=speed_mbps, overhead_bytes_per_frame=WIRE_OVERHEAD_BYTES, threshold=LINK_BOUND,
                directions=directions, utilisation=utilisation, bound=utilisation >= LINK_BOUND)


def client_bound(client):
    """The client_bound deviations of a closed loop's window from the Observer's `client` record (its load CPUs'
    busy fractions and threads' waits): one per load CPU at least CLIENT_BOUND busy (rule "busy") or whose load
    thread's judged wait (thread_waits()) is at least RUN_DELAY_BOUND of the window (rule "run_delay"), with its
    CPU's run queue delay share (recorded only), the thread's run and wait, its CPU's rq_cpu_time, the judged wait
    and its share, and the rules that fired."""
    delays = {row["cpu"]: row for row in client["run_delay"]["threads"]}
    waits = {row["cpu"]: row for row in client["wait"]["threads"]}
    bound = []
    for cpu in client["load"]:
        row, delay, wait = client["cpus"][str(cpu)], delays[cpu], waits[cpu]
        rules = [name for name, value, threshold in (("busy", row["busy"], CLIENT_BOUND),
                                                     ("run_delay", wait["share"], RUN_DELAY_BOUND))
                 if value is not None and value >= threshold]
        if rules:
            bound.append(dict(phase="window", kind="client_bound", cpu=cpu, busy=row["busy"], by=row["by"],
                              run_delay_share=delay["share"], window_run_ns=wait["window_run_ns"],
                              window_wait_ns=wait["window_wait_ns"], rq_cpu_time_ns=wait["rq_cpu_time_ns"],
                              judged_wait_ns=wait["judged_wait_ns"], wait_share=wait["share"], rules=rules))
    return bound


def thread(task):
    """One thread from its /proc/<pid>/task/<tid> directory: tid, start (clock ticks after
    boot), comm, last CPU, affinity (Cpus_allowed_list), schedstat's run_ns, wait_ns and
    timeslices, its status's voluntary and nonvoluntary context switches; None if it is gone."""
    try:
        stat = (task / "stat").read_text()
        schedstat = (task / "schedstat").read_text().split()
        status = (task / "status").read_text()
    except (FileNotFoundError, ProcessLookupError):
        if task.exists():
            raise
        return None
    fields = stat[stat.rindex(")") + 2:].split()
    affinity = re.search(r"^Cpus_allowed_list:\s*(\S+)$", status, re.M)
    switches = {name: re.search(rf"^{name}_ctxt_switches:\s*(\d+)$", status, re.M) for name in SWITCHES}
    require(affinity is not None and len(schedstat) == 3, f"{task}: no affinity or schedstat")
    require(None not in switches.values(), f"{task}: no context switches in its status")
    return dict(tid=int(task.name), start=int(fields[19]), comm=stat[stat.index("(") + 1:stat.rindex(")")],
                cpu=int(fields[36]), affinity=affinity.group(1), run_ns=int(schedstat[0]),
                wait_ns=int(schedstat[1]), timeslices=int(schedstat[2]),
                **{f"{name}_switches": int(match.group(1)) for name, match in switches.items()})


def threads(proc, pids):
    """Every thread of processes `pids` under `proc`: {(pid, tid, start): thread}."""
    found = {}
    for pid in pids:
        try:
            tasks = sorted((Path(proc) / str(pid) / "task").iterdir(), key=lambda p: int(p.name))
        except FileNotFoundError:
            continue
        for task in tasks:
            record = thread(task)
            if record is not None:
                found[(pid, record["tid"], record["start"])] = dict(record, pid=pid)
    return found


def thread_deltas(before, after):
    """Each thread's window: run_ns, wait_ns, timeslices and context switches grown, its comm,
    last CPU and affinity at the end (`kept`, with `cpu_before` and `affinity_before` where they
    changed); a thread that `appeared` counts from its start, one that `disappeared` keeps what it
    was at the beginning."""
    rows = []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        row = dict(new or old, state="kept" if old and new else "appeared" if new else "disappeared")
        if old and new:
            row.update({name: new[name] - old[name] for name in COUNTED})
            if old["cpu"] != new["cpu"]:
                row["cpu_before"] = old["cpu"]
            if old["affinity"] != new["affinity"]:
                row["affinity_before"] = old["affinity"]
        rows.append(row)
    return rows


# -- connections ----------------------------------------------------------------

def connections(text, server_address):
    """The client's established connections to `server_address` in `ss -tnH state
    established` output `text` (Recv-Q Send-Q Local Peer ...), from the server's view:
    [dict(remote, remote_port, remote_interface, local, local_port)], sorted; remote_interface
    is the device the client's socket is bound to (SS_ADDRESS's scope), None where unbound.
    Connections to other addresses are left out; a line it cannot read, or one to the server
    from no IPv4 address, is refused."""
    found = []
    for line in text.splitlines():
        if not line.strip():
            continue
        words = line.split()
        require(len(words) >= 4, f"ss: unreadable line {line!r}")
        local, peer = SS_ADDRESS.fullmatch(words[2]), SS_ADDRESS.fullmatch(words[3])
        require(local is not None and peer is not None, f"ss: unreadable line {line!r}")
        if peer.group(1) != server_address:
            continue
        require(not local.group(1).startswith("["), f"ss: unreadable line {line!r}")
        found.append(dict(remote=local.group(1), remote_port=int(local.group(3)), remote_interface=local.group(2),
                          local=peer.group(1), local_port=int(peer.group(3))))
    return sorted(found, key=lambda c: (c["local_port"], c["remote"], c["remote_port"]))


def placement(status, flows):
    """The owner of each of `flows` (connections()) on the server of ntcp `status`, set
    on each flow, and the connections per owner: ({owner: count}, None), or (None, why)
    when the status does not tell."""
    if status is None:
        return None, "the server wrote no status"
    try:
        owner = stack_native.flow_owner(status)
    except stack_native.StackError as error:
        return None, str(error)
    counts = {str(member["owner"]): 0 for member in stack_native.owners_of(status)}
    for flow in flows:
        flow["owner"] = owner(flow["remote"], flow["remote_port"], flow["local"], flow["local_port"])
        counts[str(flow["owner"])] += 1
    return counts, None


def signature(owners):
    """The placement signature of counts per owner: sorted down, "3-3-1-1"."""
    return "-".join(map(str, sorted(owners.values(), reverse=True)))


def placement_of(fields):
    """Where a window's load went, from Observer.end()'s `fields`: on a stack that keeps a
    status file (ntcp) its connections per owner, the counts sorted down as `signature`
    ("3-3-1-1"); elsewhere the owner threads (OWNER_THREAD) that ran at least ACTIVE_OWNER of
    the window ("3/4 active"; one that disappeared in it is not active). The signature is
    None, and `unknown` says why, where the window does not tell."""
    connections = fields["connections"]
    if "owners" in connections:
        owners = connections["owners"]
        if owners is None:
            return dict(by="connections", signature=None, unknown=connections["owners_unknown"])
        return dict(by="connections", signature=signature(owners), owners=owners)
    return owner_threads(fields)


def owner_threads(fields):
    """placement_of() by the owner threads that ran, on any stack."""
    rows = [row for row in fields["threads"] if OWNER_THREAD.fullmatch(row["comm"])]
    if not rows:
        return dict(by="owner_threads", signature=None, unknown=NO_OWNER_THREAD)
    share = {str(row["tid"]): dict(comm=row["comm"], share=round(row["run_ns"] / (fields["seconds"] * 1e9), 3),
                                   state=row["state"]) for row in rows}
    active = sorted(row["comm"] for row in rows if row["state"] != "disappeared"
                    and row["run_ns"] >= ACTIVE_OWNER * fields["seconds"] * 1e9)
    return dict(by="owner_threads", signature=f"{len(active)}/{len(rows)} active", threshold=ACTIVE_OWNER,
                active=active, threads=share)


# -- hooks ----------------------------------------------------------------------

class Observer(load.StackHook):
    """Threads, CPUs and connections of each measured window, through the case's `system`
    (case.System: path for the kernel's /proc files, proc for its processes' /proc/<pid>,
    session_pids, call, start, wait, signal, in_namespace, pinned)."""
    key = "observe"

    def __init__(self, system, client_pci, client=None):
        # `client`: a bare-metal site's client node (bare_node.Client), None in a guest
        self.system, self.client_pci, self.client = system, client_pci, client
        # The connections per owner of each window, None if unknown, for NtcpCounters.
        self.placements = {}

    def observer_argv(self, ctx, argv):
        """`argv` in the client namespace on the observer CPU (on a bare-metal site: on the client
        node's observer CPU)."""
        if self.client is not None:
            return self.client.wrap(self.system.pinned([self.client.site["client"]["observer_cpu"]], list(argv)))
        return self.system.in_namespace(ctx.client_namespace, self.system.pinned(ctx.cpus["observer"], list(argv)))

    def server_nstat(self, ctx, window, phase):
        """The server namespace's nstat counters (SERVER_NSTAT_REQUIRED among them), None where nstat does
        not count the server's TCP (server_tcp_unknown())."""
        if server_tcp_unknown(ctx) is not None:
            return None
        argv = self.system.in_namespace(ctx.native.get("namespace"),
                                        self.system.pinned(ctx.cpus["observer"], list(NSTAT)))
        return nstat(self.system.call(argv, f"{window}-server-nstat-{phase}", NSTAT_SECONDS), SERVER_NSTAT_REQUIRED)

    def sample(self, ctx, window, phase):
        if self.client is not None:
            return self.bare_sample(ctx, window, phase)
        cpus = sorted(set(ctx.cpus["target"]) | set(ctx.cpus["server"]) | set(ctx.cpus["peer"]))
        started = time.monotonic()
        stat = self.system.path("/proc/stat").read_text()
        schedstat_path = self.system.path("/proc/schedstat")
        version, schedstats = schedstat(schedstat_path.read_text()) if schedstat_path.exists() else (None, None)
        irqs = interrupts(self.system.path("/proc/interrupts").read_text(), self.client_pci)
        for irq, record in irqs.items():
            record["affinity"] = self.system.path(f"/proc/irq/{irq}/smp_affinity_list").read_text().strip()
        found = threads(self.system.proc, self.system.session_pids(ctx.server.proc))
        counters = nstat(self.system.call(self.observer_argv(ctx, NSTAT), f"{window}-nstat-{phase}", NSTAT_SECONDS))
        server = self.server_nstat(ctx, window, phase)
        return dict(monotonic=started, cpus=cpu_times(stat, cpus), schedstat_version=version,
                    schedstat=None if schedstats is None else {cpu: schedstats[cpu] for cpu in cpus
                                                               if require(cpu in schedstats, f"/proc/schedstat has no "
                                                                          f"cpu{cpu}") is None},
                    irqs=irqs, threads=found, nstat=counters, server_nstat=server)

    def bare_sample(self, ctx, window, phase):
        """sample() on a bare-metal site: the server node's CPUs and threads here, the client node's
        through one remote snapshot; every thread of both nodes for the foreign threads."""
        cpus = sorted(set(ctx.cpus["target"]) | set(ctx.cpus["server"]))
        started = time.monotonic()
        stat = self.system.path("/proc/stat").read_text()
        version, schedstats = schedstat(self.system.path("/proc/schedstat").read_text())
        found = threads(self.system.proc, self.system.session_pids(ctx.server.proc))
        everything = bare_node.remote.all_threads(self.system.proc)
        remote = self.client.json("snapshot", "--pci", self.client_pci, "--interface", self.client.port["interface"])
        irqs = interrupts(remote["interrupts"], self.client_pci, set(remote["affinity"]))
        for irq, record in irqs.items():
            record["affinity"] = remote["affinity"][str(irq)]
        peer = list(ctx.cpus["peer"])
        client_version, client_schedstats = schedstat(remote["schedstat"])
        return dict(monotonic=started, cpus=cpu_times(stat, cpus), schedstat_version=version,
                    schedstat=None if schedstats is None else {cpu: schedstats[cpu] for cpu in cpus},
                    client_cpus=cpu_times(remote["stat"], peer), client_schedstat_version=client_version,
                    client_schedstat=None if client_schedstats is None else {cpu: client_schedstats[cpu]
                                                                             for cpu in peer},
                    irqs=irqs, threads=found, nstat=nstat(remote["nstat"]), all_threads=everything,
                    client_threads=remote["threads"], client_realtime=remote["realtime"], client_link=remote["link"],
                    server_nstat=self.server_nstat(ctx, window, phase))

    def bare_end(self, ctx, before, after, fields):
        """The client node's load CPU times and both nodes' foreign threads of a bare-metal window."""
        client = {str(cpu): {name: ticks[name] - before["client_cpus"][cpu][name] for name in CPU_FIELDS}
                  for cpu, ticks in after["client_cpus"].items()}
        both = before["client_schedstat"] is not None and after["client_schedstat"] is not None
        for cpu, row in client.items():
            row["schedstat"] = {name: value - before["client_schedstat"][int(cpu)][name]
                                for name, value in after["client_schedstat"][int(cpu)].items()} if both else None
        fields["client_cpus"] = client
        fields["link"] = dict(speed_mbps=self.client.site["nic"]["speed_mbps"], port=self.client.port["interface"],
                              counters={name: after["client_link"][name] - before["client_link"][name]
                                        for name in LINK_COUNTERS})
        server = bare_node.siblings(self.system, ctx.cpus["target"])
        mine = set(self.system.session_pids(ctx.server.proc)) | {os.getpid()}
        fields["foreign"] = dict(
            server=bare_node.foreign(before["all_threads"], after["all_threads"], server, mine),
            client=bare_node.foreign(before["client_threads"], after["client_threads"], list(ctx.cpus["peer"]),
                                bare_node.load_pids(after["client_threads"]) | bare_node.load_pids(before["client_threads"])),
            client_skew_seconds=round(after["client_realtime"] - before["client_realtime"]
                                      - (after["monotonic"] - before["monotonic"]), 6))

    def begin(self, ctx, window):
        output = Path(ctx.work) / f"{window}-ss.txt"
        argv = self.observer_argv(ctx, ["sh", "-c", f'sleep {SS_DELAY_SECONDS} && exec "$@"', "sh", *SS])
        before = self.sample(ctx, window, "begin")
        proc, log = self.system.start(argv, f"{window}-ss", stdout=output)
        return dict(before=before, proc=proc, log=log, output=output, started=time.monotonic(), argv=argv)

    def ss(self, state):
        """`ss`'s (exit status, None if it was killed; output; error output)."""
        proc = state["proc"]
        left = SS_DELAY_SECONDS + SS_SECONDS - (time.monotonic() - state["started"])
        try:
            code = self.system.wait(proc, max(left, 0.1))
        except Exception:
            self.system.signal(proc, SIGKILL)
            self.system.wait(proc, KILL_SECONDS)
            code = None
        return code, Path(state["output"]).read_text(errors="replace"), load.tail(state["log"])

    def end(self, ctx, window, state):
        after = self.sample(ctx, window, "end")
        before = state["before"]
        problems = []
        cpus = {str(cpu): {name: ticks[name] - before["cpus"][cpu][name] for name in CPU_FIELDS}
                for cpu, ticks in after["cpus"].items()}
        both = before["schedstat"] is not None and after["schedstat"] is not None
        for cpu, row in cpus.items():
            row["schedstat"] = {name: value - before["schedstat"][int(cpu)][name]
                                for name, value in after["schedstat"][int(cpu)].items()} if both else None
        irqs = {}
        for irq in sorted(set(before["irqs"]) | set(after["irqs"])):
            old, new = before["irqs"].get(irq), after["irqs"].get(irq)
            irqs[str(irq)] = dict((new or old), counts={str(cpu): count - old["counts"][cpu]
                                                        for cpu, count in new["counts"].items()} if old and new else None)
            if old and new and old["affinity"] != new["affinity"]:
                irqs[str(irq)]["affinity_before"] = old["affinity"]
        if not irqs:
            problems.append(f"the client VF {self.client_pci} has no IRQ in /proc/interrupts")
        code, text, errors = self.ss(state)
        record = dict(argv=state["argv"], delay_seconds=SS_DELAY_SECONDS, exit_status=code)
        if code != 0:
            problems.append(f"ss in the client namespace {'outlived its bound' if code is None else f'exited with status {code}'}: "
                            f"{errors}")
            flows = None
        else:
            flows = connections(text, ctx.server_address)
            record.update(count=len(flows), flows=flows)
        if ctx.native.get("status"):
            owners, why = placement(stack_native.server_status(ctx.native), flows) if flows is not None else \
                (None, "no connections read")
            record.update(owners=owners, owners_unknown=why)
            self.placements[window] = owners, why
        counters = deltas(before["nstat"], after["nstat"], "client nstat", None, problems)
        server_unknown = server_tcp_unknown(ctx)
        server_tcp = None if server_unknown else dict(
            namespace=ctx.native.get("namespace"),
            counters=deltas(before["server_nstat"], after["server_nstat"], "server nstat", None, problems))
        fields = dict(seconds=round(after["monotonic"] - before["monotonic"], 6),
                      clock_ticks_per_second=os.sysconf("SC_CLK_TCK"), schedstat_version=after["schedstat_version"],
                      cpus=cpus, threads=thread_deltas(before["threads"], after["threads"]), connections=record,
                      client_irqs=irqs, client_tcp=dict(counters=counters), server_tcp=server_tcp,
                      server_tcp_unknown=server_unknown, client=dict(peer=list(ctx.cpus["peer"])),
                      server=dict(cpus=list(ctx.cpus["server"]), target=list(ctx.cpus["target"])))
        if self.client is not None:
            self.bare_end(ctx, before, after, fields)
        return fields, problems

    def complete(self, fields, point):
        """The client's TCP segments per completed request, the server's SERVER_NSTAT_REQUIRED counts per
        completed request where recorded, the busy fraction of each load CPU, its run queue delay (run_delays(),
        recorded only) and how long each load thread waited to run (thread_waits(), from the point's
        worker_threads); in a closed loop, a CPU at least CLIENT_BOUND busy or a thread whose judged wait is at
        least RUN_DELAY_BOUND of the window marks the point client_bound, a deviation of its window
        (client_bound()), the rules that fired as the client's `rules`. An open loop's point is not marked so
        (client bound and rules None, no thresholds).
        Either's placement marks are placed()'s, its server_cpu_us_per_request server_cpu()'s, its
        colocated_ns_per_request colocation()'s and its owner_involuntary_switches_per_second and
        _per_request switches()'s."""
        completed = point["completed"]
        counters = fields["client_tcp"]["counters"]
        fields["client_tcp"]["per_request"] = {name: counters[name] / completed if completed else None
                                               for name in PER_REQUEST}
        if fields["server_tcp"] is not None:
            server = fields["server_tcp"]["counters"]
            fields["server_tcp"]["per_request"] = {name: server[name] / completed if completed else None
                                                   for name in SERVER_NSTAT_REQUIRED}
        fields["server_cpu"] = server_cpu(fields, completed)
        fields["colocation"] = colocation(fields, completed)
        fields["switches"] = switches(fields, completed)
        owners = fields["switches"]["owners"]
        cpu_marks = dict(server_cpu_us_per_request=fields["server_cpu"]["us_per_request"]["total"],
                         colocated_ns_per_request=fields["colocation"]["ns_per_request"],
                         owner_involuntary_switches_per_second=owners["nonvoluntary_per_second"],
                         owner_involuntary_switches_per_request=owners["nonvoluntary_per_request"])
        client = fields["client"]
        require(point["mode"] in (load.CLOSED_LOOP, load.POISSON), f"a point of mode {point['mode']!r}")
        closed = point["mode"] == load.CLOSED_LOOP
        client.update(load=list(point["load_threads"]["cpus"]),
                      threshold=CLIENT_BOUND if closed else None)
        # On a bare-metal site the load CPUs are the client node's (Observer.bare_end()).
        load_cpus = fields.get("client_cpus", fields["cpus"])
        client["cpus"] = {str(cpu): busy(load_cpus[str(cpu)], load_cpus[str(cpu)]["schedstat"],
                                         fields["seconds"], fields["clock_ticks_per_second"])
                          for cpu in client["load"]}
        client["run_delay"] = dict(source=RUN_DELAY_SOURCE, threads=run_delays(fields, client["load"]))
        client["wait"] = dict(threshold=RUN_DELAY_BOUND if closed else None, source=WAIT_SOURCE,
                              threads=thread_waits(fields, point))
        fields["placement"], marks = placed(fields, point)
        marks.update(cpu_marks)
        # On a bare-metal site (Observer.bare_end()): whether the window used up the link, either mode, a mark of
        # its own beside client_bound.
        link = []
        if "link" in fields:
            fields["link"].update(link_utilisation(fields["link"]["counters"], fields["seconds"],
                                                   fields["link"]["speed_mbps"]))
            marks.update(link_bound=fields["link"]["bound"], link_utilisation=fields["link"]["utilisation"])
            if fields["link"]["bound"]:
                link.append(dict(phase="window", kind="link_bound", utilisation=fields["link"]["utilisation"],
                                 speed_mbps=fields["link"]["speed_mbps"]))
        if not closed:
            client.update(bound=None, rules=None)
            return fields, marks, link
        bound = client_bound(client)
        client.update(bound=bool(bound), rules=sorted({rule for row in bound for rule in row["rules"]}))
        return fields, dict(client_bound=bool(bound), **marks), bound + link


def server_cpu(fields, completed):
    """The server's CPU time over a window, from Observer.end()'s `fields`: the SERVER_CPU_FIELDS ticks
    of each server CPU in microseconds (`per_cpu_us`), their sum over every server CPU (`total`), its
    target CPUs and the other ones, and each of those per one of `completed` requests (None without
    one)."""
    server, target = fields["server"]["cpus"], fields["server"]["target"]
    require(set(target) <= set(server), f"owner CPUs {target} outside the server CPUs {server}")
    hz = fields["clock_ticks_per_second"]
    per_cpu = {str(cpu): sum(fields["cpus"][str(cpu)][name] for name in SERVER_CPU_FIELDS) * 1e6 / hz
               for cpu in server}
    other = [cpu for cpu in server if cpu not in target]
    us = dict(total=sum(per_cpu.values()), target=sum(per_cpu[str(cpu)] for cpu in target),
              other=sum(per_cpu[str(cpu)] for cpu in other))
    return dict(fields=list(SERVER_CPU_FIELDS), by="ticks", cpus=server, target=target, other=other,
                per_cpu_us=per_cpu, us=us, completed=completed,
                us_per_request={name: value / completed if completed else None for name, value in us.items()})


def counted(rows):
    """Of thread rows (Observer.end()'s "threads"): those whose window counts are known (kept or
    appeared), and those that disappeared in it, whose counts after the beginning are unknown, as
    [dict(tid, comm, cpu)] (its CPU at the beginning)."""
    known = [row for row in rows if row["state"] != "disappeared"]
    gone = [dict(tid=row["tid"], comm=row["comm"], cpu=row["cpu"]) for row in rows if row["state"] == "disappeared"]
    return known, gone


def colocation(fields, completed):
    """What ran beside the owners on their CPUs over a window, from Observer.end()'s `fields`: the run
    time of every server thread that is not an owner (OWNER_THREAD) on each target CPU, attributed to
    the CPU it ran on last (`by` "last_cpu": a window's threads are read at its two boundaries only, so
    one that migrated in between is put on its CPU at the end). Each target CPU's `ns`, its `threads`
    and, of its ns, `migrated_ns`: those of threads seen on another CPU at the beginning (`migrated`
    lists every such thread that either CPU of is a target one); their sum `ns` and `ns_per_request` over
    `completed`. A thread that disappeared in the window counts nothing (its run time after the beginning
    is unknown) and is listed in `unaccounted`. Without an owner thread, which server threads are owners
    is unknown: no times, `unknown` says why."""
    target = fields["server"]["target"]
    rows, gone = counted(fields["threads"])
    record = dict(by="last_cpu", target=target, completed=completed, ns=None, ns_per_request=None)
    if not any(OWNER_THREAD.fullmatch(row["comm"]) for row in fields["threads"]):
        return dict(record, unknown=NO_OWNER_THREAD)
    others = [row for row in rows if not OWNER_THREAD.fullmatch(row["comm"])]
    cpus = {str(cpu): dict(ns=0, migrated_ns=0, threads=[]) for cpu in target}
    migrated = []
    for row in others:
        moved = "cpu_before" in row
        if moved and (row["cpu_before"] in target or row["cpu"] in target):
            migrated.append(dict(tid=row["tid"], comm=row["comm"], cpu_before=row["cpu_before"], cpu=row["cpu"],
                                 run_ns=row["run_ns"]))
        if row["cpu"] not in target or not row["run_ns"]:
            continue
        entry = cpus[str(row["cpu"])]
        entry["ns"] += row["run_ns"]
        entry["migrated_ns"] += row["run_ns"] if moved else 0
        entry["threads"].append(dict(tid=row["tid"], comm=row["comm"], run_ns=row["run_ns"]))
    ns = sum(entry["ns"] for entry in cpus.values())
    return dict(record, owners=sorted(row["comm"] for row in fields["threads"] if OWNER_THREAD.fullmatch(row["comm"])),
                cpus=cpus, ns=ns, migrated_ns=sum(entry["migrated_ns"] for entry in cpus.values()),
                ns_per_request=ns / completed if completed else None, migrated=migrated,
                unaccounted=[thread for thread in gone if not OWNER_THREAD.fullmatch(thread["comm"])])


def switches(fields, completed):
    """The server threads' context switches over a window, from Observer.end()'s `fields`: per comm
    (`by_comm`) its threads, voluntary switches (`wakes`: each is the thread blocking until a wake) and
    nonvoluntary ones, whether those are owners (OWNER_THREAD), and the wakes and switches per one of
    `completed` requests; the owners' (`owners`) nonvoluntary switches, each owner's, their sum and that
    per second of the window and per request (None without an owner thread, or without a request). A
    thread that disappeared in the window counts nothing and is listed in `unaccounted`."""
    rows, gone = counted(fields["threads"])

    def per(value):
        return value / completed if completed else None
    by_comm = {}
    for row in rows:
        entry = by_comm.setdefault(row["comm"], dict(owner=bool(OWNER_THREAD.fullmatch(row["comm"])), threads=0,
                                                     wakes=0, nonvoluntary=0))
        entry["threads"] += 1
        entry["wakes"] += row["voluntary_switches"]
        entry["nonvoluntary"] += row["nonvoluntary_switches"]
    for entry in by_comm.values():
        entry.update(wakes_per_request=per(entry["wakes"]),
                     switches_per_request=per(entry["wakes"] + entry["nonvoluntary"]))
    owners = {str(row["tid"]): dict(comm=row["comm"], nonvoluntary=row["nonvoluntary_switches"])
              for row in rows if OWNER_THREAD.fullmatch(row["comm"])}
    total = sum(owner["nonvoluntary"] for owner in owners.values()) if owners else None
    return dict(by="status", completed=completed, seconds=fields["seconds"], by_comm=by_comm, unaccounted=gone,
                owners=dict(threads=owners, nonvoluntary=total,
                            nonvoluntary_per_second=None if total is None or not fields["seconds"]
                            else total / fields["seconds"],
                            nonvoluntary_per_request=None if total is None else per(total)))


def placed(fields, point):
    """A window's placement record and the marks of its point: placement_of()'s signature as
    `placement`. Where a hook before the Observer marked `placement` already (the Manticore
    plugin's, by the owners' accepted connections), that one stands (`by` "marked") and the
    window's own are beside it: the owner threads as `placement_threads` and, on ntcp, the
    connections per owner as `placement_connections`, with `placement_agrees` whether its
    signature is the marked one (None where either is unknown); a disagreement is flagged,
    not a problem."""
    own = placement_of(fields)
    if "placement" not in point:
        return own, dict(placement=own["signature"])
    marked, threads = point["placement"], owner_threads(fields)
    record, marks = dict(by="marked", signature=marked, threads=threads), dict(placement_threads=threads["signature"])
    if own["by"] == "connections":
        agrees = None if marked is None or own["signature"] is None else own["signature"] == marked
        flags = [f"connections per owner {own['signature']} (ss and the flows' owners), placement {marked}"] \
            if agrees is False else []
        record.update(connections=own, agrees=agrees, flags=flags)
        marks.update(placement_connections=own["signature"], placement_agrees=agrees)
    return record, marks


def server_tcp_unknown(ctx):
    """Why the server namespace's nstat does not count the server's TCP: None where the server runs on the
    guest kernel's (stacks.KERNEL_SOCKETS)."""
    stack = ctx.native.get("stack")
    if stack in stacks.KERNEL_SOCKETS:
        return None
    if stack is None:
        return "the case names no stack"
    return f"the server runs on {stack}'s TCP, not the guest kernel's: nstat does not count it"


def deltas(before, after, name, owner, problems):
    """The growth of each of `after`'s counts over `before`'s (of ntcp's `owner`, if any); a
    count that went back is a problem."""
    whose = f"{name}" if owner is None else f"ntcp owner {owner}: {name}"
    require(set(before) == set(after), f"{whose} {sorted(before)} became {sorted(after)}")
    grown = {key: after[key] - before[key] for key in sorted(after)}
    problems += [f"{whose} {key} went back by {-value}" for key, value in grown.items() if value < 0]
    return grown


def cost(shims, completed=None):
    """What the owners whose shim counts grew by `shims` (a list; None for an owner without both
    snapshots) spent: their run time (run_ns), the part of it spinning with nothing ready
    (spin_ns), the rest (work_ns), the spin share of the run time, their CLOCK_MONOTONIC reads
    (clock_reads), the wakes (epoll_waits that returned events), the drives (flush and full) and the
    drives per wake; given `completed` requests, the work and the clock reads per request. None where a count is unknown or a ratio has nothing to divide
    by. spin_ns is time inside epoll_waits: on DPDK, which is busy-polled, it all runs, so work_ns is
    the owners' work; on a backend with a descriptor (the loopback link) it includes their sleeps,
    and work_ns is none of that."""
    known = None not in shims
    total = (lambda name: sum(shim[name] for shim in shims)) if known else (lambda name: None)
    run, spin, wakes, clock = total("run_ns"), total("spin_ns"), total("epoll_waits"), total("clock_reads")
    drives = total("drives_flush") + total("drives_service") if known else None
    work = run - spin if known else None
    ratio = lambda part, whole: part / whole if part is not None and whole else None
    record = dict(run_ns=run, spin_ns=spin, work_ns=work, spin_share=ratio(spin, run), clock_reads=clock, wakes=wakes,
                  drives=drives, drives_per_wake=ratio(drives, wakes))
    if completed is not None:
        record.update(completed=completed, work_ns_per_request=ratio(work, completed),
                      clock_reads_per_request=ratio(clock, completed))
    return record


def receive(owners):
    """The full drives of the owners whose counter and shim count growth are `owners` (a list of their
    rows: counters, shim; None for an owner without both snapshots) by the frames each received from the
    backend (stack_native.received_per_drive(): the frames per nonempty drive and each bucket's share of
    the drives), summed over them; None where an owner's is unknown."""
    if None in owners:
        return None
    buckets = {bucket: sum(row["shim"]["received_per_drive"][bucket] for row in owners)
               for bucket in stack_native.NTCP_RECEIVE_BUCKETS}
    return stack_native.received_per_drive(sum(row["counters"]["received"] for row in owners), buckets)


class Later:
    """`task` run in a thread `delay` seconds from now, unless finish() comes first."""

    def __init__(self, delay, task):
        self.task, self.result, self.error = task, None, None
        self.cancelled = threading.Event()
        self.thread = threading.Thread(target=self.run, args=(delay,), daemon=True)
        self.thread.start()

    def run(self, delay):
        if self.cancelled.wait(delay):
            return
        try:
            self.result = self.task()
        except Exception as error:  # re-raised by finish()
            self.error = error

    def finish(self, timeout):
        """The task's result, None if it had not begun; its error re-raised. One that outlives `timeout` fails."""
        self.cancelled.set()
        self.thread.join(timeout)
        require(not self.thread.is_alive(), f"a mid-window snapshot outlived {timeout} s")
        if self.error is not None:
            raise self.error
        return self.result


def histograms(owners):
    """The shim histograms (stack_native.NTCP_SHIM_HISTOGRAMS but events and received, which the owners'
    rows keep) grown over a window, summed over the owners whose rows are `owners` ({owner: row}, None for an
    owner without both snapshots); None where an owner's is unknown."""
    rows = list(owners.values())
    names = [name for name in stack_native.NTCP_SHIM_HISTOGRAMS if name not in ("events_per_wait",
                                                                                 "received_per_drive")]
    if not rows or None in rows:
        return None
    return {name: {bucket: sum(row["shim"][name][bucket] for row in rows)
                   for bucket in stack_native.NTCP_SHIM_HISTOGRAMS[name]} for name in names}


def nodelay(owners):
    """TCP_NODELAY over a window of the owners whose rows are `owners` ({owner: row}, None for an owner without
    both snapshots): the connections accepted and connects established with it off and the set_nodelay calls
    ntcp refused (their growth, summed), and the established connections at the window's end with it off of
    those open (summed; None where an owner's shim names none). Recorded only."""
    rows = [row for row in owners.values() if row is not None]
    grown = {name: sum(row["shim"][name] for row in rows)
             for name in ("accepted_nagle", "connected_nagle", "nodelay_failures")}
    ends = [row["connections"] for row in rows]
    known = bool(ends) and None not in ends
    return dict(grown, owners=len(rows), unknown_owners=len(owners) - len(rows),
                open=sum(c["open"] for c in ends) if known else None,
                nagle=sum(c["nagle"] for c in ends) if known else None)


class NtcpCounters(load.StackHook):
    """ntcp's owner counters over each measured window, and their plausibility against
    `observer`'s connections (which ends first). The shim counts' growth (stack_native.shim_counts(),
    with the epoll_waits that returned at least 4 events) is recorded only: one that went back is a
    note of the window's "shim_notes", not a problem. From it each owner's cost() and receive() (its
    full drives by the frames they received, with its counter "received") and, once the point stands, the
    point's (all owners', the cost with its completed requests) as the record's "cost" and "receive". Each
    owner's established connections at the window's end with their TCP_NODELAY (shim_connections():
    "connections", matched to a capture by their tuple) and the window's nodelay() are recorded only."""
    # The fewest events of an epoll_wait counted in a window's events_4_plus.
    LEAST_EVENTS = 4
    key = "stack"

    def __init__(self, observer, sleep=time.sleep, later=Later):
        self.observer, self.sleep, self.later = observer, sleep, later

    def snapshot(self, ctx, window, phase):
        token = f"{ctx.case['name']}-{window}-{phase}"
        if stack_native.server_status(ctx.native) is None:
            # A server without the stack's library writes no status (ntcp-lab's dpdk_echo).
            return None
        status, waiting, seconds = stack_native.snapshot(ctx.native, token, self.sleep, SNAPSHOT_POLL)
        answers = {member["owner"]: None if member["owner"] in waiting else member["snapshot"]
                   for member in stack_native.owners_of(status)}
        # The port's device counters, read by the status writer with the answers (none: no owner answered).
        port = (stack_native.port_snapshot(status, token, f"the window's {phase} snapshot")
                if any(answer is not None for answer in answers.values()) else None)
        taken = dict(token=token, unanswered=waiting, seconds=seconds, port=port, answers=answers)
        if ctx.native.get("residence"):
            system = self.observer.system
            taken["vcpus"] = vcpu_counts(system.path("/proc/interrupts").read_text(),
                                         system.path("/proc/stat").read_text())
        return taken

    def begin(self, ctx, window):
        taken = self.snapshot(ctx, window, "begin")
        seconds = (ctx.config.get("measure") or {}).get("window")
        if taken is not None and seconds:
            taken["mid"] = self.later(seconds / 2, lambda: self.snapshot(ctx, window, "mid"))
        return taken

    def mid_snapshot(self, state, problems):
        """The mid-window snapshot begin() scheduled in `state` (None where it took none or the run ended
        first), its unanswered owners a problem."""
        later = state.pop("mid", None) if state is not None else None
        if later is None:
            return None
        taken = later.finish(stack_native.NTCP_SNAPSHOT_SECONDS + MID_GRACE_SECONDS)
        if taken is not None:
            problems += [f"ntcp owner {owner} did not answer the counter snapshot halfway through the window in "
                         f"{stack_native.NTCP_SNAPSHOT_SECONDS} s" for owner in taken["unanswered"]]
        return taken

    def end(self, ctx, window, state):
        problems = []
        mid = self.mid_snapshot(state, problems)
        last = self.snapshot(ctx, window, "end")
        if state is None and last is None:
            return dict(snapshots=None), problems
        if state is None or last is None:
            return dict(snapshots=None), problems + [f"the ntcp status was {'not ' if state is None else ''}written at the "
                                          f"window's beginning and {'not ' if last is None else ''}at its end"]
        for phase, taken in (("beginning", state), ("end", last)):
            problems += [f"ntcp owner {owner} did not answer the counter snapshot at the window's {phase} in "
                         f"{stack_native.NTCP_SNAPSHOT_SECONDS} s" for owner in taken["unanswered"]]
        owners, notes, residences, drop_notes = {}, [], {}, []
        for owner in sorted(set(state["answers"]) | set(last["answers"])):
            old, new = state["answers"].get(owner), last["answers"].get(owner)
            # None: an owner that did not answer one of them (a problem already)
            if old is None or new is None:
                owners[str(owner)] = residences[str(owner)] = None
                continue
            missing = [name for name in dict.fromkeys((*GAUGES, *GROUP, *LIMITED, *stack_native.LOSS_COUNTERS,
                                                       *stack_native.CHECKSUM_COUNTERS, *stack_native.DROP_COUNTERS,
                                                       *stack_native.MEMBER_MEMORY_COUNTERS,
                                                       *stack_native.OWNER_BUFFER_COUNTERS,
                                                       *stack_native.AUTOCORK_COUNTERS,
                                                       *stack_native.RECEIVE_MEMORY_COUNTERS,
                                                       *stack_native.RX_FRAME_COUNTERS,
                                                       *stack_native.ICMP_COUNTERS))
                       if name not in old["counters"] or name not in new["counters"]]
            require(not missing, f"ntcp owner {owner}: the counter snapshots have no {missing}")
            gauges = {name: dict(begin=old["counters"][name], end=new["counters"][name]) for name in GAUGES}
            counts = [{k: v for k, v in taken["counters"].items()
                       if k not in (*GAUGES, *GROUP, *stack_native.DROP_COUNTERS, *stack_native.FAST_PATH_COUNTERS)}
                      for taken in (old, new)]
            counters = deltas(*counts, "counter", owner, problems)
            drops = stack_native.drop_growth(old["counters"], new["counters"], f"ntcp owner {owner}", drop_notes)
            refusals = deltas(old["refusals"], new["refusals"], "refusals", owner, problems)
            problems += [f"ntcp owner {owner}: {name} grew by {counters[name]}" for name in LIMITED if counters[name] > 0]
            problems += [f"ntcp owner {owner}: {count} calls refused with {name.upper()}"
                         for name, count in refusals.items() if count > 0]
            shims = [stack_native.shim_counts(taken["shim"], f"ntcp owner {owner}'s {phase} snapshot")
                     for phase, taken in (("beginning", old), ("end", new))]
            named = stack_native.NTCP_SHIM_HISTOGRAMS
            shim = deltas(*[{k: v for k, v in s.items() if k not in named} for s in shims], "shim",
                          owner, notes)
            for name in named:
                shim[name] = deltas(*[s[name] for s in shims], f"shim {name}", owner, notes)
            shim["events_4_plus"] = stack_native.events_at_least(shim["events_per_wait"], self.LEAST_EVENTS)
            connections = stack_native.shim_connections(new["shim"], f"ntcp owner {owner}'s end snapshot")
            problems += stack_native.transport_errors(connections, f"ntcp owner {owner}'s end snapshot")
            middle = (mid or {}).get("answers", {}).get(owner)
            connections_mid = None if middle is None else stack_native.shim_connections(
                middle["shim"], f"ntcp owner {owner}'s mid-window snapshot")
            problems += stack_native.transport_errors(connections_mid, f"ntcp owner {owner}'s mid-window snapshot")
            owners[str(owner)] = dict(counters=counters, gauges=gauges, refusals=refusals, drops=drops, shim=shim,
                                      cost=cost([shim]), receive=receive([dict(counters=counters, shim=shim)]),
                                      connections=connections, connections_mid=connections_mid)
            residences[str(owner)] = self.residence(ctx, owner, old, new, shim, problems)
        snapshots = {phase: {k: v for k, v in taken.items() if k not in ("answers", "vcpus")}
                     for phase, taken in (("begin", state), ("end", last))}
        snapshots["mid"] = None if mid is None else {k: v for k, v in mid.items() if k not in ("answers", "vcpus")}
        memory = self.memory(state, last, owners, problems)
        summed = stack_native.drop_summed([None if row is None else row["drops"] for row in owners.values()])
        drops = dict(summed=summed, notes=drop_notes)
        both = {owner: row["counters"] for owner, row in owners.items() if row is not None}
        port = (None if state["port"] is None or last["port"] is None
                else stack_native.port_growth(state["port"], last["port"], "the port's counter", problems))
        buffers = stack_native.buffer_shortages(port, {int(o): c for o, c in both.items()}, "the window's growth")
        fields = dict(snapshots=snapshots, owners=owners, memory=memory, shim_notes=notes, buffers=buffers,
                      rx_frames=rx_frames(owners), icmp=icmp(owners), autocork=autocorking(owners), receive_memory=receive_memory(owners), nodelay=nodelay(owners),
                      histograms=histograms(owners),
                      discarded_definition=stack_native.DISCARDED_DEFINITION, drops=drops,
                      plausibility=plausibility(owners, *self.observer.placements.get(window, (None, "not observed"))))
        if ctx.native.get("residence"):
            fields["residence"] = self.residences(residences, problems)
            fields["vcpus"] = dict(clock_ticks_per_second=os.sysconf("SC_CLK_TCK"),
                                   cpus=vcpu_growth(state["vcpus"], last["vcpus"], os.sysconf("SC_CLK_TCK")))
        return fields, problems

    @staticmethod
    def residence(ctx, owner, old, new, shim, problems):
        """Owner `owner`'s residence over the window from its snapshots `old` to `new`
        (stack_native.residence_growth()) with its queueing (stack_native.queueing(): its responses, its work, the
        run_ns less spin_ns of its shim counts' growth `shim`, and the window's length), None in a case without the
        diagnostic, where a residence record is a problem."""
        if not ctx.native.get("residence"):
            if any("residence" in taken["shim"] for taken in (old, new)):
                problems.append(f"ntcp owner {owner}: a residence record without the "
                                f"{stacks.NTCP_OWNER_RESIDENCE} diagnostic")
            return None
        whose = f"ntcp owner {owner}"
        records = [stack_native.residence_record(taken["shim"].get("residence"), f"{whose}'s {phase} snapshot")
                   for phase, taken in (("beginning", old), ("end", new))]
        grown = stack_native.residence_growth(*records, whose)
        grown["readable_after_flush_only"] = shim["readable_after_flush_only"]
        grown["queueing"] = stack_native.queueing(grown["counts"]["responses"], shim["run_ns"] - shim["spin_ns"],
                                                  grown["window_ns"], grown["quantiles"])
        return grown

    @staticmethod
    def residences(owners, problems):
        """The window's residence ({owner: residence()}, None for an owner without both snapshots):
        each owner's and their sum, labelled with the diagnostic; one without a sample is a problem."""
        known = [row for row in owners.values() if row is not None]
        summed = stack_native.residence_summed(known) if known else None
        if summed is not None and not summed["counts"]["samples"]:
            problems.append(f"the {stacks.NTCP_OWNER_RESIDENCE} diagnostic recorded no sample")
        if summed is not None:
            summed["readable_after_flush_only"] = (sum(row["readable_after_flush_only"] for row in known)
                                                   if len(known) == len(owners) else None)
            summed["queueing"] = (stack_native.queueing_summed([row["queueing"] for row in known], summed["quantiles"])
                                  if len(known) == len(owners) else None)
        return dict(diagnostic=stacks.NTCP_OWNER_RESIDENCE, model=stack_native.NTCP_RESIDENCE_MODEL, owners=owners,
                    summed=summed)

    @staticmethod
    def memory(state, last, owners, problems):
        """The window's buffer memory: the group's counters at both boundaries, from the owners that
        answered both (stack_native.group_counters(): read once, never summed; a disagreement is a problem),
        their growth (memory_pressures and memory_pressure_us; a count that went back is a problem), and
        the owners' own memory counters summed (MEMBER_MEMORY_COUNTERS: growth, buffer_bytes at both
        boundaries). None without an owner that answered both."""
        both = [o for o in sorted(set(state["answers"]) & set(last["answers"]))
                if state["answers"][o] is not None and last["answers"][o] is not None]
        if not both:
            return None
        group, notes = {}, []
        for phase, taken, at in (("begin", state, "beginning"), ("end", last, "end")):
            group[phase], found, noted = stack_native.group_counters(
                {o: taken["answers"][o]["counters"] for o in both}, f"the window's {at}")
            problems += found
            notes += noted
        growth = deltas(*[{k: group[p][k] for k in ("memory_pressures", "memory_pressure_us")}
                          for p in ("begin", "end")], "the owners' group", None, problems)
        members = {name: sum(owners[str(o)]["counters"][name] for o in both)
                   for name in stack_native.MEMBER_MEMORY_COUNTERS if name not in GAUGES}
        members["buffer_bytes"] = {p: sum(owners[str(o)]["gauges"]["buffer_bytes"][p] for o in both)
                                   for p in ("begin", "end")}
        return dict(owners=both, group=dict(group, **growth), members=members, notes=notes)

    def complete(self, fields, point):
        """The point's cost(): every owner's shim counts with its completed requests (None without
        the window's snapshots), and its receive(): every owner's full drives by the frames they received;
        and, with the window's snapshots, its memory_constrained mark: whether
        an owner's refused growths or refused ledger splits, or the group's entries into memory pressure
        (MEMORY_CONSTRAINED), grew, each such one a deviation of the window (the group's once). Each owner's
        ICMP message not sent (stack_native.ICMP_DEVIATION_COUNTERS: dropped, unsent, rate limited or refused for
        its route) that grew is a deviation of the window too, of kind "icmp"; it marks nothing."""
        owners = fields.get("owners")
        shims = [None if row is None else row["shim"] for row in owners.values()] if owners else None
        fields["cost"] = None if shims is None else cost(shims, point["completed"])
        summed = (fields.get("autocork") or {}).get("summed")
        if summed is not None:
            completed = point["completed"]
            fields["autocork"]["per_request"] = {name: summed[name] / completed if completed else None
                                                 for name in stack_native.AUTOCORK_COUNTERS}
        fields["receive"] = receive(list(owners.values())) if owners else None
        if not owners:
            return fields, {}, []
        constrained = [dict(phase="window", kind="memory_constrained", owner=int(owner), counter=name,
                            value=row["counters"][name])
                       for owner, row in owners.items() if row is not None
                       for name in stack_native.MEMORY_CONSTRAINED if name not in GROUP
                       and row["counters"][name] > 0]
        memory = fields.get("memory")
        if memory and memory["group"]["memory_pressures"] > 0:
            constrained.append(dict(phase="window", kind="memory_constrained", scope="group",
                                    counter="memory_pressures", value=memory["group"]["memory_pressures"]))
        unsent = [dict(phase="window", kind="icmp", owner=int(owner), counter=name, value=row["counters"][name])
                  for owner, row in owners.items() if row is not None
                  for name in stack_native.ICMP_DEVIATION_COUNTERS if row["counters"][name] > 0]
        return fields, dict(memory_constrained=bool(constrained)), constrained + unsent


def autocorking(owners):
    """The window's autocorking from `owners` ({owner: its row of NtcpCounters.end, None without both snapshots}):
    each owner's growth of stack_native.AUTOCORK_COUNTERS (None for such an owner) and, where every owner has it,
    their sum with autocorked per out segment (None without a segment out), the ratio a linux case's server_tcp
    gives as TcpExtTCPAutoCorking / TcpOutSegs; the sum is None otherwise."""
    rows = {owner: None if row is None else {name: row["counters"][name] for name in stack_native.AUTOCORK_COUNTERS}
            for owner, row in owners.items()}
    summed = None
    if rows and all(row is not None for row in rows.values()):
        summed = {name: sum(row[name] for row in rows.values()) for name in stack_native.AUTOCORK_COUNTERS}
        summed["autocorked_per_out_segment"] = (summed["autocorked"] / summed["out_segments"]
                                                if summed["out_segments"] else None)
    return dict(owners=rows, summed=summed)


def receive_memory(owners):
    """The window's receive memory counts from `owners` ({owner: its row of NtcpCounters.end, None without both
    snapshots}): each owner's growth of stack_native.RECEIVE_MEMORY_COUNTERS (None for such an owner) and, where every
    owner has it, their sum (None otherwise), Linux's TcpExtPruneCalled, TcpExtRcvPruned, TcpExtOfoPruned, TcpExtTCPRcvCollapsed,
    TcpExtTCPRcvQDrop and TcpExtTCPOFODrop, which a linux case's server_tcp counts."""
    rows = {owner: None if row is None else {name: row["counters"][name]
                                             for name in stack_native.RECEIVE_MEMORY_COUNTERS}
            for owner, row in owners.items()}
    summed = None
    if rows and all(row is not None for row in rows.values()):
        summed = {name: sum(row[name] for row in rows.values()) for name in stack_native.RECEIVE_MEMORY_COUNTERS}
    return dict(owners=rows, summed=summed)


def icmp(owners):
    """The window's ICMP output from `owners` ({owner: its row of NtcpCounters.end, None without both snapshots}):
    each owner's growth of stack_native.ICMP_COUNTERS (ntcp 401e56c4's ICMP messages queued, dropped, unsent, rate
    limited or refused for their route; None for such an owner) and, where every owner has it, their sum (None
    otherwise). Those not sent are deviations of the window (NtcpCounters.complete())."""
    rows = {owner: None if row is None else {name: row["counters"][name] for name in stack_native.ICMP_COUNTERS}
            for owner, row in owners.items()}
    summed = None
    if rows and all(row is not None for row in rows.values()):
        summed = {name: sum(row[name] for row in rows.values()) for name in stack_native.ICMP_COUNTERS}
    return dict(owners=rows, summed=summed)


def rx_frames(owners):
    """The window's received frames from `owners` ({owner: its row of NtcpCounters.end, None without both
    snapshots}): per owner (None for such an owner) rx_frames_held at both boundaries, {begin, end}, and the growth of
    each of stack_native.RX_FRAME_COPIES; where every owner has them, their sum (None otherwise); and "flagged",
    {owner, counter, value} for each owner's copy or collapse above 0, frames ntcp copied instead of holding them by
    reference (past 3/4 of the owner's frame budget, or a scatter chain). Only recorded."""
    rows = {owner: None if row is None else dict(rx_frames_held=row["gauges"]["rx_frames_held"],
                                                 **{name: row["counters"][name] for name in stack_native.RX_FRAME_COPIES})
            for owner, row in owners.items()}
    summed = None
    if rows and all(row is not None for row in rows.values()):
        summed = dict(rx_frames_held={phase: sum(row["rx_frames_held"][phase] for row in rows.values())
                                      for phase in ("begin", "end")},
                      **{name: sum(row[name] for row in rows.values()) for name in stack_native.RX_FRAME_COPIES})
    flagged = [dict(owner=int(owner), counter=name, value=row[name]) for owner, row in rows.items()
               if row is not None for name in stack_native.RX_FRAME_COPIES if row[name] > 0]
    return dict(owners=rows, summed=summed, flagged=flagged)


def plausibility(owners, connections, unknown):
    """Each owner's connections (as placement() computed them, None if unknown) beside its
    own-flow frames of the window (received - handed_off + handoffs_received; None without
    both snapshots), and the flags: an owner with connections but no frames of its own,
    one without connections but more than ARP_ALLOWANCE."""
    rows, flags = {}, []
    for owner, delta in owners.items():
        frames = None
        if delta is not None:
            counters = delta["counters"]
            frames = counters["received"] - counters["handed_off"] + counters["handoffs_received"]
        count = None if connections is None else connections.get(owner, 0)
        rows[owner] = dict(connections=count, own_flow_frames=frames)
        if count is None or frames is None:
            continue
        if count > 0 and frames == 0:
            flags.append(f"ntcp owner {owner}: {count} connections but no frames of its own")
        elif count == 0 and frames > ARP_ALLOWANCE:
            flags.append(f"ntcp owner {owner}: no connections but {frames} frames of its own")
    return dict(arp_allowance=ARP_ALLOWANCE, owners=rows, flags=flags, connections_unknown=unknown)
