"""Each stack's native configuration on a server, its daemon and the daemon's readiness.

render() configures a stack for a Server: its addresses, port, MTU and the CPUs of each role.
configure() does so for a case of the live tests, whose Server is the guest or a bare-metal site's.
Both write the stack's configuration files into a directory and return
a Native: the environment and extra arguments of the server, the daemon to start
before it (or None), the network namespace the server runs in (mTCP's discovery
namespace, else None), whether the server VF keeps its kernel address, the
native settings it applies for the plugin's workload requirements and the
run's diagnostic (stacks.DIAGNOSTICS, None: none) with what it changed (ntcp's
"autocorking", which the stopped server's status must name: status_problems(), or its
"residence", whose record the status must hold: residence_record()), and
ntcp's EAL lcores (its "lcores", one per owner where a plugin requires
OWNERS_ON_EAL_LCORES, which the status must name too).

A stack whose server keeps a status file (Native.status: ntcp's shim,
stacks/ntcp/src/status.rs) tells through it whether every owner serves the
plugin's ports (unserved(), part of the server's readiness), what each owner
counted while all of them ran (a snapshot asked for before the server is
stopped, or at a measured window's boundaries: request_snapshot(),
unanswered(), snapshot()) and each listener's backlog as ntcp took it
(backlogs()), judged once it stopped: problems
(status_problems()) and deviations (status_deviations()), whether its
backend segmented TCP (tso()), the owners' buffer memory thresholds, which
ntcp works out (buffer_memory()), and what they
counted of it (memory_counters()), the buffer sizes each owner ran with
(tcp_buffers()) and where they differ from the guest kernel's TCP buffer
sysctls (kernel_buffers(), read in every case: buffer_differences()), and
which owner a TCP flow belongs to (flow_owner(), toeplitz()).
"""
from dataclasses import dataclass, field
import decimal
from decimal import Decimal
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import time

from . import (CLIENT_ADDRESS, DPDK, HALF_CLOSED_RECLAIMED, HALF_CLOSED_SECONDS, HUGEPAGE_MOUNTS, MTU,
               NICS, NTCP_NO_AUTOCORK, NTCP_OWNER_RESIDENCE, OWNERS_ON_EAL_LCORES, PREFIX, REQUIREMENTS, SERVER_ADDRESS,
               SERVER_PCI, STACKS, StackError, cpu_list, cpu_ranges, daemon_cpus, diagnostic as stack_diagnostic,
               eal_device, helper_count, known, native_owners, require, requirements as declared_requirements, roles,
               supported_owners)

# mTCP finds its port by interface name, address and MAC: a dummy interface of
# this name in the discovery namespace carries them while DPDK owns the VF.
MTCP_NAMESPACE = "stackbench-mtcp"
MTCP_PORT = "mtcp0"
VPP_APP_SOCKET = "/run/vpp/app_ns_sockets/default"
TAS_INFO = "/dev/shm/tas_info"
DAEMON_READY_SECONDS = 60
# How `show tcp config` prints VPP's timers (format_tcp_cfg, stacks/vpp/src/vnet/tcp/tcp_cli.c).
VPP_TCP_SHOWN = {"closewait-time": "close_wait time", "finwait2-time": "fin_wait2 time"}
# Half-close timers of VPP's native TCP (stacks/vpp/src/vnet/tcp), which end
# a half-closed connection whatever data still flows on it:
# 'closewait-time' runs from the peer's FIN (tcp_rcv_fin, tcp_input.c) and
# closes a connection in CLOSE_WAIT whose application did not close it
# (tcp_timer_waitclose_handler, tcp.c); 'finwait2-time' runs once the
# connection's own FIN is acknowledged and ends FIN_WAIT_2 with a reset. Once
# the application closed a connection in CLOSE_WAIT with data still queued,
# 'closewait-time' also bounds the drain of that data (tcp_connection_close,
# tcp.c). Their defaults are 2 s and 30 s (tcp_configuration_init, tcp.c),
# which every case without HALF_CLOSED_RECLAIMED keeps. Under it both are
# HALF_CLOSED_SECONDS, 1 s: tcp_config_fn (tcp_cli.c) parses whole seconds
# with no lower bound, and 0 would arm a timer of no tick, which the timer
# wheel only rejects with an assertion of debug builds (tw_timer_template.c;
# VPP is built RelWithDebInfo, without assertions) and whose behaviour is
# undefined otherwise, so 1 s is the shortest meaningful value. Outlasting the
# default 30 s of FIN_WAIT_2 instead would take workload cases of about 40 s
# each to run the same timer code.
VPP_TCP_DEFAULTS = {"closewait-time": 2, "finwait2-time": 30}
# The TCP state each of VPP's half-close timers ends.
VPP_TCP_STATES = {"closewait-time": "CLOSE_WAIT", "finwait2-time": "FIN_WAIT_2"}
# The native settings with which a stack meets a workload requirement
# (stacks.REQUIREMENTS) it does not meet as it is: {stack: {requirement:
# {section: {name: value}}}}; VPP's "tcp" section goes into startup.conf as
# `tcp { <name> <seconds> }`; ntcp's "shim" section goes into its NTCP_MUX_CONFIG
# (stacks/ntcp/src/config.rs).
REQUIRED_SETTINGS = {
    "vpp": {HALF_CLOSED_RECLAIMED: {"tcp": {"closewait-time": HALF_CLOSED_SECONDS,
                                            "finwait2-time": HALF_CLOSED_SECONDS}}},
    # The shim's EAL gets an lcore per owner (config.rs Lcores), the default only its main one.
    "ntcp": {OWNERS_ON_EAL_LCORES: {"shim": {"lcores": "owners"}}},
}
# The stacks that meet a requirement as they are, without settings of launch/stacks. IX runs no timer on a half-closed
# connection: its close is a reset (stacks/ix/dp/net/tcp_api.c bsys_tcp_close), so that FIN_WAIT_2 and its 20 s are never
# reached, and CLOSE_WAIT has none (dp/net/tcp.c tcp_slowtmr).
MEETS_AS_IS = {
    HALF_CLOSED_RECLAIMED: ("linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "iip", "fstack", "demikernel",
                            "ntcp"),
    OWNERS_ON_EAL_LCORES: ("linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "iip", "fstack",
                           "demikernel"),
}
# How a stack meets a requirement as it is, where that rests on its configuration: recorded with every case
# of a plugin declaring it (Native.met, case.json's native.met).
MEETS_HOW = {
    # IX's library starts EAL with -l cpu (stacks/ix/dp/core/dpdk.c dpdk_init), an lcore per configured CPU,
    # lcore id = CPU; SPDK takes that EAL's lcores as its reactors (benchmarks/spdk/src/nvmf_main.c
    # external_dpdk_init, refusing another count), reactor i the i-th lowest lcore
    # (userspace_tcp.c ensure_thread_init_barrier over spdk_env_get_next_core, rte_get_next_lcore upward), and
    # owner i binds IX's cpu[i] (frameworks/socket-mux/src/ix.c mux_thread_init -> ix_init_thread,
    # dp/core/syscall.c kern_sys_query_gsbase); an EAL lcore registers as no other thread (syscall.c
    # kern_sys_register_thread). Owner i is lcore i on its CPU because cpu is the owners' CPUs ascending
    # (ix_owner_cpus(), checked by configure()).
    ("ix", OWNERS_ON_EAL_LCORES): "via its own EAL -l lcores: cpu=[the owners' CPUs, ascending], owner i on lcore "
                                  "cpu[i]",
}
# The stacks that are not shown to meet a requirement, and why: a case of such a stack for a plugin
# declaring it is refused by the plan (plan.make_cases: the plan's "refused") and by configure(), never
# run under-compliant.
UNMET = {}


def _standings():
    """Every stack, for every requirement, in exactly one of REQUIRED_SETTINGS, MEETS_AS_IS and UNMET."""
    for requirement in REQUIREMENTS:
        for stack in STACKS:
            where = [name for name, holds in (
                ("REQUIRED_SETTINGS", requirement in REQUIRED_SETTINGS.get(stack, {})),
                ("MEETS_AS_IS", stack in MEETS_AS_IS[requirement]),
                ("UNMET", requirement in UNMET.get(stack, {}))) if holds]
            require(len(where) == 1, f"{stack} stands to requirement {requirement} in {where or 'none'} of "
                    "REQUIRED_SETTINGS, MEETS_AS_IS and UNMET, not in one")
    strays = [key for key in MEETS_HOW if key[1] not in MEETS_AS_IS or key[0] not in MEETS_AS_IS[key[1]]]
    require(not strays, f"MEETS_HOW names {strays}, which do not meet their requirement as they are")


_standings()


def ix_owner_cpus(cpu, target):
    """IX's configured cpu list <cpu>, refused unless it is the owners' CPUs <target> (stacks.roles target)
    ascending, each once: owner i binds cpu[i] (ix_init_thread) and, on SPDK, runs as the i-th lowest
    lcore of IX's EAL (MEETS_HOW), the same CPU only so."""
    require(list(cpu) == list(target) and list(target) == sorted(set(target)),
            f"IX's cpu list {list(cpu)} is not the owners' CPUs {list(target)} ascending, each once: owner i "
            "would not run on cpu[i] as EAL lcore i")
    return list(cpu)


def met(stack, requirements):
    """{requirement: how} of the workload requirements <requirements> <stack> meets as it is where that rests
    on its configuration (MEETS_HOW)."""
    return {name: MEETS_HOW[(known(stack), name)] for name in declared_requirements(requirements)
            if (stack, name) in MEETS_HOW}


def unmet(stack, requirements):
    """{requirement: why} of the workload requirements <requirements> (stacks.REQUIREMENTS names)
    <stack> is not shown to meet (UNMET); empty for a stack that meets them all."""
    reasons = UNMET.get(known(stack), {})
    return {name: reasons[name] for name in declared_requirements(requirements) if name in reasons}
# Stacks whose runtime a plugin's check may start on its own (probe_runtime()).
PROBE_RUNTIMES = ("caladan",)
# ntcp's status file, in the native configuration's directory, and its schema.
NTCP_STATUS = "ntcp-status.json"
NTCP_STATUS_SCHEMA = "ntcp-mux-status-v5"
# Each owner's shim counts in the status ("shim" of a member and of its snapshot; stacks/ntcp/src/owner.rs
# Shim), each only growing: the epoll_waits that returned events and, in "events_per_wait", how many of
# them returned the counts each bucket holds (first, last; None: no bound), the epoll_waits that returned
# none, the writes ntcp accepted but the shim did not drive at once (each one after the first since the last
# flush), the drives that took such deferred writes out and the closes that aborted their connection
# (SO_LINGER on with a zero time: a reset, no TIME-WAIT); the nanoseconds inside epoll_waits and the part of
# them in which nothing was ready (from an epoll_wait's first full drive to the one that found its events, or
# to its timeout: on a busy-polled backend, DPDK, run time; on one with a descriptor, the loopback link, its
# sleeps too); the owner's CLOCK_MONOTONIC reads (clock_reads: at least one per drive, for its tick; the shim's
# owner.rs Shim names the others); the drives with the flush budget (transmit only) and the full ones, and the
# full ones that received no packet; the arrivals' Readables a drain handed out with no full drive since the
# last drain, which a flush drive raised as it released the connection's output reservation
# (readable_after_flush_only: woken as arrivals, but no pickup for the residence diagnostic); and the owner
# thread's CPU time when the counts were taken
# (CLOCK_THREAD_CPUTIME_ID, schedstat's run time), so that on DPDK its growth less spin_ns's is the owner's work.
# An epoll_wait that returned events is a wake. In "received_per_drive", the full drives that returned a report by how many
# frames they received from the backend (first, last: at most 64, a drive's receive budget), so that "0" is
# polls_empty, and ntcp's counter "received" over the drives of the others is the mean of those that
# received any (received_per_drive()). TCP_NODELAY (stacks/ntcp/src/owner.rs): the connections accepted with it
# on (from their listener) and off (Nagle holds their sub-MSS tails), the connects established with it on and
# off, the calls of ntcp's set_nodelay and those ntcp refused (an accept or connect it refuses fails with the
# errno). Beside the counts, a shim at this stackbench's ntcp-mux names its established connections when the
# counts were taken ("connections", shim_connections()): no count.
NTCP_EVENT_BUCKETS = {"1": (1, 1), "2": (2, 2), "3": (3, 3), "4": (4, 4), "5-8": (5, 8), "9-16": (9, 16),
                      "17+": (17, None)}
NTCP_RECEIVE_BUCKETS = {"0": (0, 0), "1": (1, 1), "2-3": (2, 3), "4-7": (4, 7), "8-15": (8, 15), "16-31": (16, 31),
                        "32-64": (32, 64)}
# Added to received_per_drive only when work_budget_receive exceeds 64.
NTCP_RECEIVE_BUCKETS_WIDE = NTCP_RECEIVE_BUCKETS | {"65-128": (65, 128)}


def ntcp_receive_buckets(work_budget_receive=64):
    """The received_per_drive buckets for <work_budget_receive>: the seven buckets up to 64 by default,
    and '65-128' only when work_budget_receive exceeds 64."""
    return NTCP_RECEIVE_BUCKETS_WIDE if work_budget_receive > 64 else NTCP_RECEIVE_BUCKETS
NTCP_SHIM_COUNTS = ("epoll_waits", "empty_epoll_waits", "aborts",
                    "wait_ns", "spin_ns", "clock_reads", "drives_flush", "drives_service", "polls_empty", "run_ns",
                    "send_buffer_locks", "receive_buffer_locks", "buffer_refusals", "readable_after_flush_only",
                    "accepted_nodelay", "accepted_nagle", "connected_nodelay", "connected_nagle", "nodelay_calls",
                    "nodelay_failures")
# The most established connections a shim's "connections" names per owner (owner.rs CONNECTIONS_LISTED).
NTCP_CONNECTIONS_LISTED = 64
# The shim's histograms of the drives by the frames each transmitted (stacks/ntcp/src/owner.rs TRANSMIT_BUCKETS: a TSO
# aggregate counts its segments), one of the drives with the flush budget and one of the full drives; of the write calls
# on a socket by the bytes they asked to write (WRITE_BYTE_BUCKETS: powers of two) and by their non-empty slices
# (WRITE_SLICE_BUCKETS). Each bucket by its name: (first, last), last None for the open end.
NTCP_TRANSMIT_BUCKETS = {**{str(n): (n, n) for n in range(9)}, "9-16": (9, 16), "17-32": (17, 32), "33-64": (33, 64),
                         "65-128": (65, 128), "129+": (129, None)}
NTCP_WRITE_BYTE_BUCKETS = {"0": (0, 0), **{f"{1 << (k - 1)}-{(1 << k) - 1}": (1 << (k - 1), (1 << k) - 1)
                                           for k in range(1, 21)}, "1048576+": (1 << 20, None)}
NTCP_WRITE_SLICE_BUCKETS = {"0": (0, 0), "1": (1, 1), "2": (2, 2), "3": (3, 3), "4": (4, 4), "5-8": (5, 8),
                            "9-16": (9, 16), "17+": (17, None)}
# A listed connection's "tcp" (stacks/ntcp/src/status.rs transport(), ntcp's TransportInfo): its state's name, flags,
# counts, and RTTs that are None without a sample.
NTCP_TRANSPORT_FLAGS = ("recovery", "loss", "delivered_segments_valid")
NTCP_TRANSPORT_COUNTS = ("cwnd", "ssthresh", "mss", "max_send_window", "unacked", "sacked", "lost", "retransmitted",
                         "total_retrans", "reordering_events", "rto_backoff", "rttvar_us", "rto_us", "notsent_bytes",
                         "send_used", "send_capacity", "send_space", "receive_used", "receive_capacity",
                         "buffer_charge", "busy_time_us", "rwnd_limited_us", "sndbuf_limited_us", "delivered_segments")
NTCP_TRANSPORT_SAMPLES = ("rtt_us", "min_rtt_us")
# Every histogram of the shim counts, by its buckets (shim_counts()).
NTCP_SHIM_HISTOGRAMS = {"events_per_wait": NTCP_EVENT_BUCKETS, "received_per_drive": NTCP_RECEIVE_BUCKETS,
                        "transmitted_per_flush_drive": NTCP_TRANSMIT_BUCKETS,
                        "transmitted_per_service_drive": NTCP_TRANSMIT_BUCKETS,
                        "write_bytes": NTCP_WRITE_BYTE_BUCKETS, "write_slices": NTCP_WRITE_SLICE_BUCKETS}
# Whether the shim's pushes autocork (its configuration's and status's "autocorking", stacks/ntcp/src/config.rs;
# ntcp's tcp.autocorking): the default, on, and the ntcp-no-autocork diagnostic's, off, which the configuration
# names (the default configuration names none). An owner that does not autocork counts no autocorked push.
NTCP_AUTOCORKING = True
# The ntcp-owner-residence diagnostic (stacks/ntcp/src/residence.rs), which the configuration names
# ("residence": true; the default configuration names none). Its status header names its settings
# (NTCP_RESIDENCE_SETTINGS) and every owner's shim counts hold its record, "residence": whether the queue's
# RX timestamps are supported and enabled, its counts (NTCP_RESIDENCE_COUNTS, each only growing: the
# requests sampled, by the kind of the drive that emitted the response (flush budget or full) and those
# whose drive's transmit was blocked, an underestimate; reads with a mapped RX timestamp, without one,
# before the clock calibration fitted and after a read with no write between; write calls with no read since
# the last, writes not timestamped for want of room, a call's writes before its last, timestamps that came
# before their call ended, ntcp cancelled, of writes of a connection closed before, that matched no write,
# and negative residences; the clock pairs taken, rejected and the device clock reads that failed), the
# calibration's latest fit (NTCP_RESIDENCE_FIT, None before one) and three histograms (NTCP_RESIDENCE_HISTOGRAMS:
# the residence's lower bound, from the RX timestamp to the emitting drive's tick, its upper bound, to that
# drive's return, and the deferral, from the write's acceptance to that tick), {lower bound in ns: count}
# with one bucket per nanosecond below 16, then 8 per power of two (residence_bucket()).
# Beside them (stacks/ntcp/src/residence.rs, its module docs): every write call that answered a read
# ("responses", sampled or not); each sample's lower bound split at its request's pickup, the tick of the full
# drive that received its last byte (NTCP_RESIDENCE_SPLIT: pickup_ns, pickup tick - rx; in_owner_ns, emitting
# tick - pickup tick; a frame stamped while its pickup drive ran waited 0, "stamped_in_pickup"; a sample with no
# pickup, or one not between its rx and its tick, is "unsplit"); of a split sample the requests served ahead, the
# owner's samples emitted at a tick t with rx < t <= pickup tick ("ahead": rows by the sample's lower-bound bucket,
# columns by the count's, the last, 4096, for 4096 or more; "ahead_unknown" where the rx predates the 1024
# emissions the owner keeps, NTCP_RESIDENCE_SETTINGS "emissions"); every drive's duration, tick to return, by kind
# (NTCP_RESIDENCE_DRIVES: flush budget; a full drive that received a frame; one that received none or failed),
# the longest of each since the owner last answered a snapshot ("longest", {ns, tick_ns} or None); and the latest
# drive's tick ("tick_ns"; a snapshot is answered after the drive of that tick).
NTCP_RESIDENCE_SETTINGS = ("tx_timestamp_phases", "rx_timestamp_ranges", "calibration_period_ns",
                           "calibration_window", "calibration_reads", "emissions")
NTCP_RESIDENCE_COUNTS = ("responses", "samples", "unsplit", "stamped_in_pickup", "ahead_unknown", "samples_flush",
                         "samples_service", "tx_blocked", "stamped_reads",
                         "unstamped_reads", "uncalibrated_reads", "coalesced_reads", "continuation_writes",
                         "capacity_writes", "partial_writes", "open_writes", "cancelled", "closed", "closed_events",
                         "unmatched", "negative", "calibrations", "calibration_rejected", "clock_errors")
NTCP_RESIDENCE_FIT = ("rate_ns_per_tick", "residual_rms_ns", "max_residual_ns", "rate_stderr", "inliers", "outliers",
                      "samples")
# The histograms of every sample, and those of the split ones (each holding samples - unsplit).
NTCP_RESIDENCE_HISTOGRAMS = ("lower_ns", "upper_ns", "deferral_ns")
NTCP_RESIDENCE_SPLIT = ("pickup_ns", "in_owner_ns")
NTCP_RESIDENCE_DRIVES = ("idle", "rx", "flush")
# The ahead histogram's last column: 4096 or more requests.
NTCP_RESIDENCE_AHEAD_LAST = 4096
# The M/D/1 prediction of an owner's residence p99 a window records (md1_sojourn_quantile()), by percent.
NTCP_RESIDENCE_MODEL_PERCENT = 99
NTCP_RESIDENCE_MODEL = ("M/D/1 FCFS per owner: Poisson arrivals at lam = requests / window (requests: the owner's "
                        "responses; window: the growth of its record's tick_ns), deterministic service S = work_ns / "
                        "requests (work_ns: its run_ns less spin_ns), rho = lam * S = work_ns / window; sojourn T = W "
                        "+ S, P(W <= t) = (1 - rho) * sum_{k=0}^{floor(t/S)} (lam * (k*S - t))^k / k! * "
                        "exp(-lam * (k*S - t)) (Erlang 1909); p99 = the least t with P(T <= t) >= 0.99, to 1 ns; None "
                        "without a request or with rho >= 1")
# The quantiles of each histogram a window and a case record (residence_quantiles()), by percent.
NTCP_RESIDENCE_QUANTILES = (("p50_ns", 50), ("p99_ns", 99))
# Which EAL lcores the shim starts (its configuration's and status's "lcores", config.rs Lcores): the
# default, its main lcore alone, and one per owner, which OWNERS_ON_EAL_LCORES configures.
NTCP_LCORES = "main"
NTCP_OWNER_LCORES = "owners"
# The device arguments the shim gives its port without a "devargs" (config.rs DEFAULT_DEVARGS): mlx5's DV flow
# engine. A bare-metal site's ntcp.json names its NIC's (stacks.NICS).
NTCP_DEVARGS = "dv_flow_en=1"
# The seconds the owners have to answer a counter snapshot request; they look
# for it every 10 ms of their drives (stacks/ntcp/src/status.rs).
NTCP_SNAPSHOT_SECONDS = 5
# Each ntcp owner's connection limit (the address admits owners times this), but for a server of large buffers
# (ntcp_connections()).
NTCP_MAX_CONNECTIONS = 1024
# IX's send rings (its configuration's maximum_flow, stacks/ix/sockets/kern.c ix_enable()), one per connection. Their size
# and the receive window are the authors' constants, which no setting changes (ix_tcp()) but the tcp_buffer of the version
# with our repairs (ix_tables()): with SPDK's 32 MiB, 64 rings are the 1,025 pages of 2 MiB there is room for beside the
# authors' pools, which hold every packet of its 512 KiB each way per connection many times over (stack_ix.py).
IX_MAXIMUM_FLOW = 1024
IX_BUFFERED_FLOWS = 64
IX_BATCH = 64
# mTCP's streams per core (its configuration's max_concurrency) and their send and receive buffers (max_num_buffers),
# both its authors' default (mtcp/src/config.c).
MTCP_MAX_CONCURRENCY = 10000
MTCP_MAX_NUM_BUFFERS = 10000
# Both for each connection a server must hold at once: the listener and the epoll instance take streams' socket slots
# (stacks/mtcp/mtcp/src/api.c), and a closing connection keeps its stream and buffers until it is destroyed
# (tcp_stream.c DestroyTCPStream()), so that as many may close as are opened in their place.
MTCP_PER_CONNECTION = 2
# The connections that need their buffers at once for each one a server of a named size (Server.buffers) must hold: an
# I/O queue pair of SPDK's has an admin queue pair beside it at most (launch/spdk_server.py launch_config()).
BUFFERED_PER_CONNECTION = 2
# TAS's shared memory (tas-dp's --shm-len) in GiB, mapped in 2 MiB pages (tas/shm.c). Every connection's two
# buffers lie in it, allocated whole as it opens (tas/slow/tcp.c conn_alloc()), beside the queues: 12.5 MiB a fast-path
# core (nicif.c adminq_init_core()), 2 MiB an application thread and 16.5 MiB for each core it talks to (appif.c), which
# TAS_QUEUES_GIB hold.
TAS_SHARED_GIB, TAS_QUEUES_GIB = 4, 1
# A connection's receive and send buffer where its window has no scale (tas_buffer()).
TAS_BUFFER = 64 << 10
# Add to the authors' pool three buffers per outstanding push while the card holds them (socket-mux/src/demikernel.c
# TX_LIMIT) and one per segment of each receive window at Demikernel's advertised MSS (inetstack/consts.rs), at any MTU.
CATNIP_BUFFERS, CATNIP_MSS, CATNIP_PUSHES = 8191, 1450, 960
# VPP's rings, in frames each way, and its buffers, one of 2 KiB a descriptor, of which a frame takes as many as its
# MTU needs (vpp_rings()). VPP's own 1,024 descriptors (512 without an L3 cache to read, plugins/dpdk/device/init.c
# dpdk_lib_init()) hold 1,024 frames each way at MTU 1500, 128 and 204 at 9000.
VPP_RING_FRAMES, VPP_BUFFER = 1024, 2048
# VPP's own number of them (buffers-per-numa), the least it gets here: at MTU 1500 twice the rings of four workers.
VPP_BUFFERS = 16384
# The memory a listener's connections have their fifos from (vcl.conf's segment-size) beside those of a named size: its
# default. A fifo takes its memory as it fills (svm/svm_fifo.c f_try_chunk_alloc()) but advertises its whole size, so a
# segment that did not hold them all full would drop what the window let in.
VPP_SEGMENT = 256 << 20
# How long F-Stack with our repairs waits at least before it asks about a closed window (net.inet.tcp.persmin, in ms):
# one resend timeout, which FreeBSD doesn't let fall below rexmit_slop + rexmit_min = 200 + 30 (stacks/fstack
# freebsd/netinet/tcp_timer.h). The original keeps FreeBSD's 5,000.
FSTACK_PERSMIN = 230
# Seastar's memory in the guest (--memory); any other Server names its own.
# Native profile: 1-2 owners at MTU 1500, in ordinary memory; BUF32 ran Rhea's render (9G).
SEASTAR_MEMORY = "1G"
# The largest MTU whose frames, with 14 bytes of Ethernet header, 4 of a VLAN tag and 4 of CRC, fit one of its receive
# buffers of 2,048 (stacks/seastar/src/net/dpdk.cc inline_mbuf_data_size, init_port_start()).
SEASTAR_MTU_MAX = 2048 - 14 - 4 - 4
# The largest MTU any DPDK stack runs at here (linux and gvisor take their interface's), jumbo frames': the most iip (stacks/iip/main.c IIP_DPDK_MTU_MAX) and IX
# (inc/lwip/lwip/pbuf.h PBUF_MAX_MTU) take; mTCP takes up to its mbuf room (dpdk_module.c dpdk_load_module). MTU is the
# least: iip takes no smaller one, and no link here has one.
MTU_MAX = 9000
# The guest kernel's net.core.somaxconn: Linux clamps listen()'s backlog to it, and the ntcp shim compares
# listen()'s against it as Linux does.
SOMAXCONN = 4096
# The kernel's limit of an RDMA listener's backlog, net.rdma_ucm.max_backlog's default (drivers/infiniband/core/ucma.c).
RDMA_MAX_BACKLOG = 1024
# The guest kernel's TCP buffer sysctls under its root (kernel_buffers()), read at case start in every case:
# net.ipv4.tcp_rmem and tcp_wmem ("min default max" in bytes) and net.core.rmem_max and wmem_max (where
# SO_RCVBUF and SO_SNDBUF requests are clamped before they are doubled).
KERNEL_BUFFERS = dict(tcp_rmem="proc/sys/net/ipv4/tcp_rmem", tcp_wmem="proc/sys/net/ipv4/tcp_wmem",
                      rmem_max="proc/sys/net/core/rmem_max", wmem_max="proc/sys/net/core/wmem_max")
# How the shim takes SO_RCVBUF and SO_SNDBUF (its status's "socket_buffers", stacks/ntcp/src/owner.rs
# SocketBuffers): the rmem_max and wmem_max it clamps a request to, read from the guest's
# /proc/sys/net/core at ntcp_mux_init, Linux's floors of the doubled size (SOCK_MIN_RCVBUF, SOCK_MIN_SNDBUF)
# and the scaling ratio of 256 at which a receive buffer's memory allows a window.
NTCP_SOCKET_BUFFER_SOURCE = "proc"
NTCP_SOCKET_BUFFER_FLOORS = dict(min_rcvbuf=2304, min_sndbuf=4608)
NTCP_SCALING_RATIO = 128
# Where ntcp's window departs from Linux's once SO_RCVBUF locked a socket's receive buffer: Linux measures its
# scaling ratio again from the first segment larger than rcv_mss and resets window_clamp from it, also under
# the lock (net/ipv4/tcp_input.c:255-287, tcp_measure_rcv_mss); ntcp keeps the default ratio
# (include/net/tcp.h:1784-1813, 1828), a window of half the locked memory. A deviation of every ntcp case
# whose owners locked a receive buffer (status_deviations()).
SCALING_RATIO_DEVIATION = "receive_window_scaling_ratio"
# The kernel triple each of an ntcp owner's buffer directions corresponds to (buffer_differences()).
KERNEL_TRIPLES = dict(send="tcp_wmem", receive="tcp_rmem")


# IX's TCP as stacks/ix builds it (NO_DUNE, release: no counters to read it from at run time; ix_tcp()): what every ix case records beside its parsed ix.cfg (Native.ix,
# case.json's native.ix), read from these files of stacks/ix, whose contents IX_SOURCE pins
# (ix_source()). A plan with an ix case is refused once they differ (check_ix_source()): the record is
# read again, never assumed of another IX.
IX_SOURCE_FILES = ("dp/core/cfg.c", "dp/core/dpdk.c", "dp/core/init.c", "dp/lwip/misc.c", "dp/net/ip.c",
                   "dp/net/tcp.c", "dp/net/tcp_api.c", "dp/net/tcp_in.c", "dp/net/tcp_out.c", "inc/ix/ethfg.h",
                   "inc/ix/ethqueue.h", "inc/lwip/lwip/opt.h", "inc/lwip/lwip/tcp.h", "inc/lwip/lwip/tcp_impl.h",
                   "inc/lwip/lwipopts.h",
                   "sockets/events.c", "sockets/internal.h", "sockets/kern.c", "sockets/sock.c")
IX_SOURCE = "a2b17b26d7dfcddade29ee841e88396e82995d2e1aa5d7476576662282091209"
# ix.cfg's values as configure() writes them: strings quoted, lists of integers bracketed, integers.
IX_CFG_LINE = re.compile(r'^([a-z_]+)=("[^"]*"|\[[0-9, ]*\]|-?[0-9]+)$')


def ix_source(root):
    """The SHA-256 of IX_SOURCE_FILES under <root> (stacks/ix of a checkout): of their lines
    '<path> NUL <file's SHA-256 hex> LF' in IX_SOURCE_FILES' order."""
    text = "".join(f"{name}\0{hashlib.sha256((Path(root) / name).read_bytes()).hexdigest()}\n"
                   for name in IX_SOURCE_FILES)
    return hashlib.sha256(text.encode()).hexdigest()


def check_ix_source(root):
    """Refuses an IX source <root> other than the one ix_tcp() was read from (IX_SOURCE)."""
    found = ix_source(root)
    require(found == IX_SOURCE, f"{root}: IX's TCP sources ({', '.join(IX_SOURCE_FILES)}) are {found}, not "
            f"{IX_SOURCE} from which launch/stacks/native.py ix_tcp() was read: read it again")
    return found


def parse_ix_cfg(text):
    """The values of an ix.cfg configure() wrote: {name: str, int or list of ints}; any other line is
    refused."""
    values = {}
    for line in text.splitlines():
        found = IX_CFG_LINE.match(line)
        require(found and found.group(1) not in values, f"ix.cfg: line {line!r} is not one new name=value")
        name, value = found.groups()
        values[name] = (value[1:-1] if value.startswith('"') else
                        [int(cpu) for cpu in value[1:-1].split(",") if cpu.strip()] if value.startswith("[")
                        else int(value))
    return values


def ix_tables(connections, buffers, fixed):
    """IX's maximum_flow for a server that must hold <connections>, and its tcp_buffer, the bytes of each one's send ring
    and receive window: <buffers>, on the version with our repairs, <fixed>, alone; None: the authors' sizes."""
    if fixed and buffers:
        return max(IX_BUFFERED_FLOWS, BUFFERED_PER_CONNECTION * connections), buffers
    return max(IX_MAXIMUM_FLOW, connections), None


def ix_tcp(buffer=None):
    """IX's effective TCP, as read from the sources IX_SOURCE pins (stacks/ix, file:line at IX_SOURCE): the authors'
    constants, whatever the configuration, but for the <buffer> it names as tcp_buffer (ix_tables())."""
    mss = 1460
    return dict(
        source=IX_SOURCE,
        # inc/lwip/lwipopts.h:62 TCP_MSS, at any MTU
        mss=mss,
        # lwipopts.h:63 TCP_WND, 2.85 MiB, fixed (no autotuning); :59-60 window scaling, shift 7; :64-74 with a tcp_buffer
        receive_window=buffer or 2048 * mss,
        receive_window_scale=10 if buffer else 7,
        # lwipopts.h:61 TCP_SND_BUF: lwIP's own send window per connection
        lwip_send_buffer=buffer or 65536,
        # sockets/internal.h SND_BUF_SIZE: the socket's send ring, one per connection of maximum_flow (sockets/kern.c
        # ix_enable()); a connect or accept beyond them fails with ENOBUFS (sockets/sock.c)
        socket_send_buffer=buffer or 65536,
        # dp/net/tcp_in.c:798,867: cwnd 1 at creation (dp/net/tcp.c:1542) becomes 2 MSS at the handshake
        initial_window=2 * mss,
        # tcp_in.c:1110-1119: fast retransmit at 3 duplicate ACKs, inflation beyond, recovery left at the first new ACK
        # (Reno: no NewReno partial-ACK retransmit, no limited transmit)
        congestion_control="reno",
        # inc/lwip/lwip/tcp_impl.h:591: a delayed ACK after TCP_ACK_DELAY, 1 ms (lwipopts.h:78), at once on the 2nd
        # in-order segment of any length (tcp_impl.h:577,582 MAX_PACKETS_DELAYED_ACK)
        delayed_ack_us=1000,
        delayed_ack_segments=2,
        # The RTO counts tcp_slowtmr ticks of 500 ms (tcp_impl.h:146 TCP_SLOW_INTERVAL, lwipopts.h:79 RTO_UNITS): rto =
        # srtt + 4 rttvar (tcp_in.c:1147,1312, tcp.c:1164) from 6 ticks, 3 s, at creation (tcp.c:1539), shifted per
        # retransmit by tcp_backoff, at most 7 (tcp.c:129,1185). No explicit floor: the variance term decays by a
        # quarter, which is 0 from 3 ticks down, so the RTO stays at least 1.5 s
        rto_tick_us=500000,
        initial_rto_us=3000000,
        min_rto_us=1500000,
        # tcp_in.c tcp_parseopt reads EOL, NOP, MSS and window scale only: no SACK
        sack=False,
        # dp/core/dpdk.c port_conf: TX offloads are the IPv4, UDP and TCP checksums: no TSO
        tso=False,
        # inc/lwip/lwip/opt.h:1133 LWIP_TCP_TIMESTAMPS 0
        timestamps=False,
        # dp/net/tcp_api.c:550,677: Nagle off on every PCB; sockets/sock.c:538 TCP_NODELAY reads 1, sock.c:558 setting it
        # does nothing
        nagle=False,
        tcp_nodelay_settable=False,
        # sockets/sock.c:540-541: SO_RCVBUF and SO_SNDBUF read both sizes; setting them does nothing (sock.c:571-574)
        reported_socket_buffers=dict(so_rcvbuf=buffer or 2048 * mss, so_sndbuf=buffer or 65536),
        # inc/ix/ethqueue.h:76-77: a frame whose IP or TCP checksum the NIC found bad is dropped
        rx_checksums_verified=True,
        # without timestamps there is no PAWS (RFC 7323 section 5)
        paws=False,
        # TX: the application's bytes into the socket's send ring (sockets/sock.c send_simple()), which tcp_write
        # references without copying (dp/net/tcp_api.c bsys_tcp_sendv, apiflags 0), then into a fresh mbuf per segment
        # (tcp_api.c tcp_output_packet).
        # RX: the TCP payload stays in its mbuf (dp/lwip/misc.c tcp_input_tmp, PBUF_ROM) until the application's recv
        # copies it out (sockets/sock.c copy_to_buf())
        tx_copies=2,
        rx_copies=1,
        # The listen backlog is listen()'s own: beyond it sockets/events.c:227 resets a connection. lwIP's own is never
        # enforced: TCP_LISTEN_BACKLOG is 0 (inc/lwip/lwip/opt.h:1096)
        listen_backlog="listen()'s, then reset",
        native_listen_backlog=None,
        # dp/core/init.c:358-360: min(the port's RETA size, ETH_MAX_NUM_FG 512, inc/ix/ethfg.h:39) RSS flow groups (512
        # where it reports 1); the mlx5 VF reports 512. init.c:382: group j on owner j % owners
        rss_flow_groups=512,
        rss_group_owner="j % owners",
    )


@dataclass(frozen=True)
class Server:
    """What a stack's native configuration names of the server it runs on."""
    address: str
    # The client's address, the gateway of a stack that insists on one.
    peer: str
    prefix: int
    # The port: its PCI address and its kernel interface.
    pci: str
    interface: str
    # The CPUs by role: one per owner, owner k on the k-th; the stack's daemon's (stacks.helper_count() of them, its
    # main one first); those of a stack's threads that must stay off both (ntcp's status writer).
    application: list
    daemon: list = field(default_factory=list)
    housekeeping: list = field(default_factory=list)
    mtu: int = MTU
    # The port's MAC address, which mTCP's dummy interface carries (platform.discovery_namespace()) and Demikernel's
    # configuration names.
    mac: str = None
    # The port's kernel driver (stacks.NICS), whose device and EAL arguments ntcp's configuration names; None: the
    # shim's own.
    driver: str = None
    # The connections the server must hold at once, below which no table sized by a configuration here goes; 0: the
    # tables' own sizes (NTCP_MAX_CONNECTIONS, IX_MAXIMUM_FLOW, MTCP_MAX_CONCURRENCY and MTCP_MAX_NUM_BUFFERS).
    connections: int = 0
    # The bytes a connection must hold in each direction: the window the stack can advertise and what it takes from the
    # application unacknowledged; None: the sizes each configuration here names, or the stack's own.
    buffers: int = None
    # The memory of a stack that takes a fixed amount (Seastar's --memory).
    memory: str = None
    # Whether the variant is the one with our repairs: of TAS (tas_buffer()), IX (ix_tables()), Demikernel
    # (catnip_sizes()), Caladan, whose receive window it sets, F-Stack (FSTACK_PERSMIN), or Seastar (render()).
    fixed: bool = False
    # rdma's receive slots per connection, the messages a client may have on their way to it, and its places beyond the
    # load's connections: one that ended keeps its place until the server has closed it. Every place takes slots + 3
    # buffers of the one shared receive queue, of which a ConnectX-4 Lx holds 32,767 (max_srq_wr).
    slots: int = 32
    spare: int = 128
    # Caladan's datapath: DirectPath's queue steering, else every packet through iokerneld.
    directpath: bool = True
    # The live tests' guest: both its ports are the test's, so Seastar's and mTCP's EAL may probe every one, and mTCP
    # runs in its discovery namespace. Elsewhere EAL is told the one port: probing an mlx5 port takes its traffic
    # from the kernel, the control port's too.
    guest: bool = False
    # Requested tuning settings (meta.json): empty when nothing was requested.
    settings: dict = field(default_factory=dict)

    @property
    def network(self):
        return ipaddress.IPv4Network((self.address, self.prefix), strict=False)


def case_server(stack, owners, interface, site=None, mac=None):
    """The Server of a case of the live tests with <owners> owners: the guest, whose server VF is <interface> with the
    MAC address <mac>, or bare-metal <site>'s server node."""
    cpu = roles(stack, owners) if site is None else roles(stack, owners, site)
    cpus = dict(application=cpu["target"], daemon=cpu["helper"], housekeeping=cpu["observer"])
    if site is None:
        return Server(address=SERVER_ADDRESS, peer=CLIENT_ADDRESS, prefix=PREFIX, pci=SERVER_PCI, interface=interface,
                      mac=mac, guest=True, **cpus)
    node = site["server"]
    return Server(address=node["address"], peer=site["client"]["address"], prefix=site["prefix"], pci=node["pci"],
                  interface=interface, mac=node["mac"], driver=site["nic"]["driver"], **cpus)


# EAL's options that pick the devices it probes (lib/eal/common/eal_common_options.c): -a (allow),
# -b (block) and the legacy -w as short options (also after its argument-less -v and -h in one
# cluster, "-va..."), and these long ones, which getopt_long also takes abbreviated ("--al").
EAL_DEVICE_SHORT = "abw"
EAL_FLAGS_SHORT = "vh"
EAL_DEVICE_LONG = ("allow", "block", "vdev", "no-pci", "pci-whitelist", "pci-blacklist")
PCI_ADDRESS = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")


def same_device(pci, other):
    """Whether PCI addresses <pci> and <other> are functions of one device (domain, bus and device alike)."""
    return pci.rpartition(".")[0] == other.rpartition(".")[0]


def check_eal_devices(argv, pci, what, devargs=None, control=None, *, driver=None, settings=None,
                      include_nic_devargs=False):
    """Refuses an EAL argument vector <argv> (<what> names it) that does not give EAL exactly one
    device, the PCI address <pci>: one `-a <pci>[,devargs]`, as a separate argument, and no other
    option that picks devices (EAL_DEVICE_SHORT, EAL_DEVICE_LONG, abbreviated or with an attached
    value). EAL without -a probes every device it finds; on a bifurcated mlx5 port a DPDK process
    takes the port's traffic from the kernel. With <driver>/<settings> (checked via eal_device()) or
    <devargs> (a site's NIC's, stacks.NICS; "" for none) the -a value must match exactly. With
    <control> (the PCI address of the node's control port, which carries its ssh) no argument may
    name any function of that device, nor may <pci> be one. Returns the -a value."""
    require(PCI_ADDRESS.fullmatch(pci or ""), f"{what}: {pci!r} is not a PCI address")
    args, devices, forbidden = list(argv), [], []
    require(all(isinstance(arg, str) for arg in args), f"{what}: {args!r} is not a list of strings")
    if control is not None:
        require(PCI_ADDRESS.fullmatch(control), f"{what}: control port {control!r} is not a PCI address")
        named = sorted({found for arg in args for found in PCI_ADDRESS.findall(arg) if same_device(found, control)}
                       | ({pci} if same_device(pci, control) else set()))
        require(not named, f"{what}: EAL arguments name {named}, a function of the control port's device {control}")
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "-a":
            require(index + 1 < len(args), f"{what}: -a without a device")
            devices.append(args[index + 1])
            index += 2
            continue
        if arg.startswith("--"):
            name = arg[2:].partition("=")[0]
            if name and any(option.startswith(name) for option in EAL_DEVICE_LONG):
                forbidden.append(arg)
        elif arg.startswith("-") and arg[1:].lstrip(EAL_FLAGS_SHORT)[:1] in tuple(EAL_DEVICE_SHORT):
            forbidden.append(arg)
        index += 1
    require(not forbidden, f"{what}: EAL arguments {forbidden} pick devices beside the one -a {pci}")
    require(len(devices) == 1, f"{what}: {len(devices)} -a arguments {devices}, not exactly one -a {pci}")
    device = devices[0].partition(",")[0]
    require(device == pci, f"{what}: EAL may probe {device!r}, not {pci}")
    if driver is not None or settings is not None:
        expected = eal_device(pci, driver, settings, include_nic_devargs=include_nic_devargs)
    elif devargs is not None:
        expected = f"{pci},{devargs}" if devargs else pci
    else:
        expected = None
    if expected is not None:
        require(devices[0] == expected, f"{what}: -a {devices[0]!r}, not {expected!r} (the NIC's device arguments)")
    return devices[0]


def ntcp_eal_argv(config):
    """The arguments the ntcp-mux shim hands EAL for its parsed ntcp.json <config> (stacks/ntcp/src/dpdk.rs
    eal_args): the device with its devargs (NTCP_DEVARGS, mlx5's DV flow engine, unless the configuration names
    them; none if empty), --in-memory, the lcores ("main": lcore 0 on cpus[0]; "owners": lcore i on cpus[i]),
    then the configuration's eal_args."""
    cpus = config["cpus"]
    lcores = (f"0@{cpus[0]}" if config.get("lcores", NTCP_LCORES) == NTCP_LCORES
              else ",".join(f"{lcore}@{cpu}" for lcore, cpu in enumerate(cpus)))
    devargs = config.get("devargs", NTCP_DEVARGS)
    device = f"{config['pci']},{devargs}" if devargs else config["pci"]
    return ["-a", device, "--in-memory", f"--lcores={lcores}", *config.get("eal_args", [])]


def ix_eal_argv(config):
    """The arguments IX hands EAL for its parsed ix.cfg <config> (parse_ix_cfg()), as stacks/ix
    dp/core/dpdk.c:152-172 dpdk_init builds them (one of IX_SOURCE_FILES): its cpu list and its first
    device, CFG.ethdev[0], with its device arguments (a `devices` of more than one PCI address is refused)."""
    devices = config["devices"]
    require(PCI_ADDRESS.fullmatch(devices.partition(",")[0]) and len(PCI_ADDRESS.findall(devices)) == 1,
            f"ix.cfg devices {devices!r} is not one PCI address")
    return ["./ix", "-l", ",".join(map(str, config["cpu"])), "-a", devices, "--iova-mode=pa"]


def eal_argv(native):
    """The EAL argument vector of a DPDK stack's server for its Native <native> (to_json() form), read
    back from the configuration files configure() wrote; None for a stack whose server starts no EAL of
    its own (Linux)."""
    files = {Path(path).name: Path(path) for path in native["files"]}
    if native["stack"] == "ntcp":
        return ntcp_eal_argv(json.loads(files["ntcp.json"].read_text()))
    if native["stack"] == "ix":
        return ix_eal_argv(parse_ix_cfg(files["ix.cfg"].read_text()))
    require(native["stack"] == "linux", f"no EAL argument vector known for {native['stack']}")
    return None


# IX's log line of the EAL arguments it gives (stacks/ix dp/core/dpdk.c:169).
IX_EAL_LOG = re.compile(r"dpdk: given cores (\S+), given devices (\S+)")


def started_eal_problems(native, status, log_text, pci, devargs=None, control=None):
    """What a started DPDK server says of the EAL it initialized, against the argument vector
    configure()'s files give it (eal_argv()) and the one device <pci> (with <devargs>, never a function of
    <control>'s device: check_eal_devices()): ntcp's status file names its arguments ("eal_args"), IX logs
    its cores and device (IX_EAL_LOG). Problems, none for Linux."""
    expected = eal_argv(native)
    if expected is None:
        return []
    if native["stack"] == "ntcp":
        found = (status or {}).get("eal_args")
        if found != expected:
            return [f"ntcp's status names EAL arguments {found}, not {expected}"]
        check_eal_devices(found, pci, "ntcp's EAL arguments (status file)", devargs, control)
        return []
    logged = IX_EAL_LOG.findall(log_text)
    if logged != [(expected[2], expected[4])]:
        return [f"IX logged EAL cores and devices {logged}, not [{(expected[2], expected[4])}]"]
    return []


def vfio_groups(proc, pids):
    """The VFIO groups (/dev/vfio/<N>) processes <pids> hold open, from their /proc/<pid>/fd: {pid: [N]}."""
    found = {}
    for pid in pids:
        try:
            descriptors = list((Path(proc) / str(pid) / "fd").iterdir())
        except FileNotFoundError:
            continue
        held = set()
        for descriptor in descriptors:
            try:
                target = Path(descriptor.readlink())
            except OSError:
                continue
            if target.parent == Path("/dev/vfio") and target.name.isdecimal():
                held.add(target.name)
        found[pid] = sorted(held, key=int)
    return found


def uverbs_devices(proc, sys, pids):
    """The PCI devices whose RDMA verbs (/dev/infiniband/uverbs<N>) processes <pids> hold open, from
    their /proc/<pid>/fd and /sys/class/infiniband_verbs/uverbs<N>/device: {pid: [PCI address]}."""
    found = {}
    for pid in pids:
        held = set()
        try:
            descriptors = list((Path(proc) / str(pid) / "fd").iterdir())
        except FileNotFoundError:
            continue
        for descriptor in descriptors:
            try:
                target = Path(descriptor.readlink())
            except OSError:
                continue
            if target.parent == Path("/dev/infiniband") and target.name.startswith("uverbs"):
                device = Path(sys) / "class/infiniband_verbs" / target.name / "device"
                held.add(device.resolve().name)
        found[pid] = sorted(held)
    return found


@dataclass
class Daemon:
    stack: str
    argv: list
    cpus: list
    owners: int
    directory: str
    vpp_tcp_timers: dict = None
    backend_libs: str = None
    # The server's address/prefix, which VPP takes through its CLI once it runs (ready_commands()).
    address: str = f"{SERVER_ADDRESS}/{PREFIX}"


@dataclass
class Native:
    stack: str
    owners: int
    env: dict = field(default_factory=dict)
    args: list = field(default_factory=list)
    daemon: Daemon = None
    namespace: str = None
    kernel_address: bool = False
    files: list = field(default_factory=list)
    requirements: list = field(default_factory=list)
    settings: dict = field(default_factory=dict)
    status: str = None
    diagnostic: str = None
    # Whether ntcp's pushes autocork (NTCP_AUTOCORKING, False with NTCP_NO_AUTOCORK); None on every other stack.
    autocorking: bool = None
    # Whether ntcp's owners record their residence (NTCP_OWNER_RESIDENCE); None on every other stack.
    residence: bool = None
    # ntcp's EAL lcores (NTCP_LCORES, NTCP_OWNER_LCORES); None on every other stack.
    lcores: str = None
    # IX's parsed ix.cfg and effective TCP (dict(config=parse_ix_cfg(), tcp=ix_tcp())); None on every other stack.
    ix: dict = None
    # How it meets the declared requirements it meets as it is by its configuration (met()).
    met: dict = field(default_factory=dict)

    def to_json(self):
        return dict(stack=self.stack, owners=self.owners, env=self.env, args=self.args, namespace=self.namespace,
                    kernel_address=self.kernel_address, files=self.files, requirements=self.requirements,
                    settings=self.settings, status=self.status, diagnostic=self.diagnostic,
                    autocorking=self.autocorking,
                    residence=self.residence, lcores=self.lcores, ix=self.ix, met=self.met,
                    daemon=None if self.daemon is None else dict(argv=self.daemon.argv, cpus=self.daemon.cpus))


def required_settings(stack, requirements):
    """The native settings <stack> applies for the workload requirements
    <requirements> (stacks.REQUIREMENTS names), merged: {section: {name: value}}."""
    chosen = {}
    by_requirement = REQUIRED_SETTINGS.get(stack, {})
    for requirement in declared_requirements(requirements):
        for section, values in by_requirement.get(requirement, {}).items():
            chosen.setdefault(section, {}).update(values)
    return chosen


def half_close_timers(stack, requirements):
    """The timers {TCP state: seconds} after which <stack> ends a half-closed
    connection as launch/stacks configures it, or requires of its build, for the
    workload requirements <requirements>; empty where launch/stacks sets none
    (the stack's own)."""
    settings = required_settings(stack, requirements)
    if stack == "vpp":
        return {VPP_TCP_STATES[name]: seconds for name, seconds in settings.get("tcp", {}).items()}
    return {}


def mtcp_tables(connections, buffers):
    """mTCP's max_concurrency and max_num_buffers, each per core, and the size of a buffer, for a server that must hold
    <connections> of <buffers> bytes in each direction (Server.buffers) at once: all of them may reach one core. It
    takes the buffers at the start (mtcp/src/core.c InitializeMTCPManager()): the authors' 10,000 each way are 1.3 GiB
    an owner at the small applications' 64 KiB, but would be 625 GiB at SPDK's 32 MiB, which gets as many as its
    connections need. A guest's server names no size and gets the small applications'."""
    needed = MTCP_PER_CONNECTION * connections
    if buffers in (None, 64 << 10):
        return max(MTCP_MAX_CONCURRENCY, needed), max(MTCP_MAX_NUM_BUFFERS, needed), 64 << 10
    needed *= BUFFERED_PER_CONNECTION
    return max(MTCP_MAX_CONCURRENCY, needed), needed, buffers


def tas_buffer(buffers, fixed):
    """The receive and send buffer of a TAS connection for a server that asks for <buffers> bytes: the original's window
    has no scale (tas/fast/fast_flows.c flow_tx_ack()), the one with our repairs, <fixed>, has."""
    return buffers if fixed and buffers else TAS_BUFFER


def ntcp_connections(connections, buffers):
    """Each ntcp owner's connection limit (its configuration's max_connections) for a server that must hold <connections>
    of <buffers> bytes in each direction (Server.buffers) at once: all of them may reach one owner. The shim has ntcp work
    out the owner's buffer limit for as many with full buffers (stacks/ntcp/src/lib.rs build()), which 1,024 would make
    hundreds of GiB at SPDK's 32 MiB: it gets as many as its connections need. A guest's server names no size and gets
    the small applications'."""
    if buffers in (None, 64 << 10):
        return max(NTCP_MAX_CONNECTIONS, connections)
    return BUFFERED_PER_CONNECTION * connections


def tas_shared_gib(connections, buffers):
    """TAS's shared memory in GiB for a server that must hold <connections> of <buffers> bytes in each direction
    (Server.buffers)."""
    needed = BUFFERED_PER_CONNECTION * connections * 2 * buffers
    return max(TAS_SHARED_GIB, TAS_QUEUES_GIB + -(-needed >> 30))


def vpp_rings(mtu):
    """The descriptors VPP receives into and sends from for rings of VPP_RING_FRAMES frames at an MTU of <mtu>. The mlx5
    PMD sets a power of two of buffers aside for a received frame, the first of them behind its headroom (DPDK 25.07
    mlx5_rxq.c mlx5_rxq_new()), and rounds a send ring up to a power of two (mlx5_txq.c). At 1500 a frame takes one
    buffer. At 9000 it takes 5: 8,192 descriptors each way, the most ConnectX-4 Lx has, hold 1,024 and 1,638 frames."""
    # a port's MTU is VPP's less 4 (dpdk/device/common.c), its frame 18 more; a segment leaves 140 bytes for its headers
    # (vnet/session/transport_types.h TRANSPORT_MAX_HDRS_LEN)
    received = 1 + -(-max(0, mtu + 14 - VPP_BUFFER) // (VPP_BUFFER + 128))
    sent = -(-(mtu - 40 + 140) // VPP_BUFFER)
    return tuple(VPP_RING_FRAMES << (buffers - 1).bit_length() for buffers in (received, sent))


def catnip_sizes(buffers, connections, fixed):
    """Catnip's settings (catnip.yaml's inetstack_config) for <connections> of <buffers> bytes in each direction
    (Server.buffers). SPDK's 32 MiB don't reach the original: its 8,191 packet buffers are fixed (stacks/demikernel
    src/catnip/runtime/consts.rs), and an empty pool ends the server. The version with our repairs, <fixed>, takes them
    and the number of its packet buffers. SPDK on the original and a server without a size have the authors' own: 65,535
    bytes to receive, 1,024 waiting segments to send."""
    pool = {}
    if buffers != 64 << 10:
        if not (fixed and buffers):
            return {}
        per_connection = -(-buffers // CATNIP_MSS)
        pool = dict(body_pool_size=CATNIP_BUFFERS + 3 * CATNIP_PUSHES + per_connection * connections)
    scale = window_scale(buffers)
    return dict(receive_window_size=-(-buffers >> scale), window_scale=scale, send_buffer_size=buffers) | pool


def configure(stack, owners, out, paths, server_interface, port, requirements=(), diagnostic=None,
              site=None, mac=None):
    """render() for a case of the live tests: <stack> with <owners> owners (a refusal case's
    count is clamped to the supported one: the server must refuse by itself) in the guest, whose
    server VF is <server_interface> with the MAC address <mac>, or on a bare-metal <site>
    (stacks.site_roles()), where the server's port, addresses and CPUs are the site's and only
    stacks.BARE_STACKS configure."""
    workers = native_owners(stack, owners)
    return render(stack, case_server(stack, workers, server_interface, site, mac), out, paths, port, requirements,
                  diagnostic)


def render(stack, server, out, paths, port, requirements=(), diagnostic=None):
    """The native configuration of <stack> on <server> (a Server), an owner on each of its application
    CPUs, written into <out>. <paths> holds the variant's passthru store paths
    (backendLibs, custom_dpdk), <port> the application's first listen port, <requirements> the
    workload's requirements (stacks.REQUIREMENTS names), <diagnostic>
    the run's diagnostic (stacks.DIAGNOSTICS, None: none), refused for a
    stack it does not apply to. ntcp works its owners' buffer memory out from
    their connections and buffers (stacks/ntcp/src/lib.rs build()); nothing here names it."""
    diagnostic = stack_diagnostic(diagnostic, stack)
    missing = unmet(stack, requirements)
    require(not missing, f"{stack} is not shown to meet the workload's requirements: "
            + "; ".join(f"{name}: {why}" for name, why in missing.items()))
    settings = required_settings(stack, requirements)
    target = list(server.application)
    workers = len(target)
    require(workers in supported_owners(stack), f"{stack} serves with {', '.join(map(str, supported_owners(stack)))} "
            f"owners, not on {workers} application CPUs")
    require(len(server.daemon) == helper_count(stack, workers), f"{stack}'s daemon needs {helper_count(stack, workers)} "
            f"CPUs of its own beside {workers} owners, not {list(server.daemon)}")
    require(stack not in DPDK or MTU <= server.mtu <= MTU_MAX,
            f"{stack} runs at an MTU of {MTU} to {MTU_MAX} here, not {server.mtu}")
    out = Path(out)
    runtime = paths.get("backendLibs")
    cpus = cpu_list(target)
    native = Native(stack=stack, owners=workers, kernel_address=stack == "linux",
                    requirements=declared_requirements(requirements), settings=settings, diagnostic=diagnostic,
                    met=met(stack, requirements))

    def write(name, text):
        path = out / name
        path.write_text(text)
        native.files.append(str(path))
        return str(path)

    def daemon(argv):
        require(runtime, f"{stack} needs the variant's backendLibs in the guest")
        return Daemon(stack=stack, argv=argv, owners=workers, directory=str(out),
                      cpus=daemon_cpus(stack, workers, dict(target=target, helper=list(server.daemon))),
                      vpp_tcp_timers=settings.get("tcp"), backend_libs=runtime,
                      address=f"{server.address}/{server.prefix}")

    tuning = server.settings
    if stack == "ix":
        # The device with the NIC's arguments, as ntcp's: IX hands the string to EAL's -a as it is (dp/core/cfg.c
        # add_dev(), dpdk.c dpdk_init()).
        device = eal_device(server.pci, server.driver, tuning, include_nic_devargs=True)
        flows, buffer = ix_tables(server.connections, server.buffers, server.fixed)
        batch = tuning.get("batch", IX_BATCH)
        config = write("ix.cfg", f'''host_addr="{server.address}/{server.prefix}"
gateway_addr="{server.peer}"
devices="{device}"
cpu=[{cpus}]
batch={batch}
loader_path="/lib64/ld-linux-x86-64.so.2"
mtu={server.mtu}
rx_descriptor=1024
tx_descriptor=1024
maximum_flow={flows}
''' + (f"tcp_buffer={buffer}\n" if buffer else ""))
        values = parse_ix_cfg(Path(config).read_text())
        ix_owner_cpus(values["cpu"], target)
        native.ix = dict(config=values, tcp=ix_tcp(buffer))
        native.args = ["--config", config]
    elif stack == "mtcp":
        device = eal_device(server.pci, server.driver, tuning)
        max_concurrency, max_num_buffers, buffer = mtcp_tables(server.connections, server.buffers)
        config = write("mtcp.conf", f'''io = dpdk
num_cores = {workers}
core_mask = {sum(1 << cpu for cpu in target):04x}
num_mem_ch = 4
port = {MTCP_PORT}
max_concurrency = {max_concurrency}
max_num_buffers = {max_num_buffers}
rcvbuf = {buffer}
sndbuf = {buffer}
mtu = {server.mtu}
rx_descriptor = 1024
tx_descriptor = 1024
tcp_timeout = 30
tcp_timewait = 0
stat_print = {MTCP_PORT}
''' + ("" if server.guest else f"eal_allow = {device}\n"))
        native.args = ["--mtcp-config", config]
        native.namespace = MTCP_NAMESPACE if server.guest else None
    elif stack == "iip":
        device = eal_device(server.pci, server.driver, tuning)
        native.args = ["-l", cpus, "--main-lcore", str(target[0]), "-a", device, "--iova-mode", "pa",
                       "--", "-a", f"0,{server.address}", "-e", "0"]
        # MTU is iip's own (RTE_ETHER_MTU); -m sets port MTU and TSO size, not the TCP path MTU (1360).
        native.args += ([] if server.mtu == MTU else ["-m", str(server.mtu)])
        # The receive window: 64 KiB for the four small applications. Sending keeps its 7 slots, and more than 1 MiB
        # (SPDK's 32 MiB) takes effect in iip-fixed alone (frameworks/socket-mux/src/iip.c mux_init()).
        native.env.update({} if server.buffers is None else dict(IIP_SOCKET_BUFFERS=str(server.buffers)))
        for name in ("receive_budget", "receive_gap_ns"):
            if name in tuning:
                native.env[f"SB_SET_{name.upper()}"] = str(tuning[name])
    elif stack == "seastar":
        require(server.guest or server.memory, f"seastar needs its server's memory: {SEASTAR_MEMORY} is the guest's")
        require(server.mtu <= SEASTAR_MTU_MAX, f"seastar runs at an MTU of up to {SEASTAR_MTU_MAX}, whose frames fit "
                f"one receive buffer, not {server.mtu}")
        # The reactor backend is always named. The authors' default, io_uring where the host allows it, loses its timers
        # while the reactor never sleeps, and with --dpdk-pmd it never does: it watches the timer again only when a task
        # runs (reactor_backend.cc preempt_io_context::reset_preemption_monitor()). A worker that waits with a timeout
        # then wakes up for packets alone, and none comes after the load: it never sees that it shall stop. linux-aio,
        # the next one the authors take, watches the timer in every poll (reactor_backend_aio::kernel_submit_work()).
        # Without --hugepages it copies each frame. LRO is on by default: the card would merge segments before its ring
        # of 1,024 packets. So are pause frames in both directions, which every stack's port has off (T9 in
        # stacks/linux/CHANGES.md): it sets them on the port itself, whatever the host had.
        device = eal_device(server.pci, server.driver, tuning)
        native.args = ["--reactor-backend", "linux-aio", "--network-stack", "native", "--dpdk-pmd", "--lro", "off",
                       "--hw-fc", "off", "--dhcp", "0",
                       "--host-ipv4-addr", server.address, "--gw-ipv4-addr", server.peer,
                       "--netmask-ipv4-addr", str(server.network.netmask), "--smp", str(workers), "--cpuset", cpus,
                       "--memory", server.memory or SEASTAR_MEMORY,
                       "--mtu", str(server.mtu), *([] if server.guest else ["--dpdk-allow", device])]
        if server.fixed:
            native.args += ["--hugepages", HUGEPAGE_MOUNTS[2048]]
            # It finds the mlx5 driver's rte_pmd_mlx5_rx_mempool_register_range() with dlsym(RTLD_DEFAULT) (src/net/dpdk.cc
            # init_local_queue()), but EAL opens its drivers RTLD_NOW alone, which keeps their symbols from that search.
            native.env["LD_PRELOAD"] = f"{paths['custom_dpdk']}/lib/librte_net_mlx5.so"
            if server.buffers:
                native.args += ["--tcpv4-buffer-size", str(server.buffers)]
        for name in ("force_poll_cadence", "native_send_queue_space"):
            if name in tuning:
                native.env[f"SB_SET_{name.upper()}"] = str(tuning[name])
    elif stack == "fstack":
        # One buffer per frame: scatter would leave only 128 jumbo frames in the 1,024-descriptor ring.
        jumbo = ("", "") if server.mtu == MTU else (f"mtu_enable=1\nmax_mtu={server.mtu}\nmbuf_mode=large\n",
                                                    f"mtu={server.mtu}\n")
        # v2.0 config.ini, except SPDK needs 32 MiB per direction (limited to 8/9 of maxsockbuf).
        buffers = 16777216 if server.buffers is None else server.buffers
        maxsockbuf = buffers if server.buffers is None else 2 * buffers
        sendspace, recvspace, auto = 16384, 8192, 1
        if server.buffers == 64 << 10:
            # The small applications' connections start at this size and keep it. maxsockbuf is the least that allows
            # it: with more, tcp_mss() rounds both buffers up to whole segments, and with the scale of 9 that 16 MiB
            # give, every ACK rounds the window up to 512 bytes (tcp_output.c), so that small segments never fill it.
            sendspace, recvspace, auto, maxsockbuf = buffers, buffers, 0, buffers * 9 // 8
        # F-Stack splits allow= at commas (lib/ff_config.c), so devargs move into extra_eal_args=--allow=<device>.
        device = eal_device(server.pci, server.driver, tuning)
        allow = f"allow={server.pci}" if device == server.pci else f"extra_eal_args=--allow={device}"
        stream = "net.inet.tcp.soreceive_stream=1\n" if tuning.get("soreceive_stream") else ""
        # Both F-Stack versions deliberately keep the authors' default 100 µs send timer (pkt_tx_delay=100).
        config = write("fstack.ini", f'''[dpdk]
lcore_mask={1 << target[0]:x}
channel=4
promiscuous=1
numa_on=1
tx_csum_offoad_skip=0
tso=0
lro=0
vlan_strip=1
idle_sleep=0
pkt_tx_delay=100
idle_loop_interval=100
symmetric_rss=0
port_list=0
nb_vdev=0
nb_bond=0
{allow}
{jumbo[0]}[pcap]
enable=0
snaplen=96
savelen=16777216
savepath=.
timestamp_precision=0
[kni]
enable=0
[port0]
addr={server.address}
netmask={server.network.netmask}
broadcast={server.network.broadcast_address}
gateway={server.peer}
{jumbo[1]}[freebsd.boot]
hz=100
fd_reserve=1024
kern.ipc.maxsockets=262144
net.inet.tcp.syncache.hashsize=4096
net.inet.tcp.syncache.bucketlimit=100
kern.ncallout=262144
kern.features.inet6=1
{stream}[freebsd.sysctl]
kern.ipc.somaxconn=32768
kern.ipc.maxsockbuf={maxsockbuf}
net.add_addr_allfibs=1
net.link.ether.inet.maxhold=5
net.inet.tcp.fast_finwait2_recycle=1
net.inet.tcp.finwait2_timeout=5000
net.inet.tcp.sendspace={sendspace}
net.inet.tcp.recvspace={recvspace}
net.inet.tcp.cc.algorithm=cubic
net.inet.tcp.sendbuf_max={buffers}
net.inet.tcp.recvbuf_max={buffers}
net.inet.tcp.sendbuf_auto={auto}
net.inet.tcp.recvbuf_auto={auto}
net.inet.tcp.sendbuf_inc=16384
net.inet.tcp.sack.enable=1
net.inet.tcp.blackhole=1
net.inet.tcp.msl=2000
net.inet.tcp.delayed_ack=1
net.inet.tcp.rfc1323=1
net.inet.udp.blackhole=1
net.inet.ip.redirect=0
net.inet.ip.forwarding=0
net.inet.ip.portrange.randomized=1
net.inet6.ip6.auto_linklocal=1
net.inet6.ip6.accept_rtadv=2
net.inet6.icmp6.rediraccept=1
net.inet6.ip6.forwarding=0
net.inet6.ip6.dad_count=0
net.inet.tcp.functions_default=freebsd
net.inet.tcp.hpts.minsleep=250
net.inet.tcp.hpts.maxsleep=51200
''' + (f"net.inet.tcp.persmin={FSTACK_PERSMIN}\n" if server.fixed else ""))
        native.args = ["--conf=" + config, "--proc-id=0", "--proc-type=primary"]
    elif stack == "demikernel":
        # The keys src/demikernel/config.rs requires, the settings with the values of the authors' template
        # (scripts/config-templates/baremetal-config-template.yaml) and their own MSS, 1,450 at any MTU. An ARP table,
        # even an empty one, is what turns ARP on.
        require(server.mac, "demikernel's configuration names the port's MAC address, which is not known")
        device = eal_device(server.pci, server.driver, tuning)
        inetstack = dict(mtu=server.mtu, enable_jumbo_frames=str(server.mtu != MTU).lower(),
                         udp_checksum_offload="false", tcp_checksum_offload="false", arp_table="{}",
                         arp_request_retries=5, arp_request_timeout=20, arp_cache_ttl=15) \
            | catnip_sizes(server.buffers, server.connections, server.fixed)
        config = write("catnip.yaml", f'demikernel:\n  local_ipv4_addr: "{server.address}"\n'
                       f'  local_link_addr: "{server.mac}"\ndpdk:\n  eal_init: '
                       f'["stackbench", "-l", "{target[0]}", "-n", "4", "-a", "{device}", '
                       f'"--proc-type=auto", "--file-prefix={out.name}"]\ninetstack_config:\n'
                       + "".join(f"  {name}: {value}\n" for name, value in inetstack.items()))
        native.env.update(LIBOS="catnip", CONFIG_PATH=config)
        if "tx_limit" in tuning:
            native.env["SB_SET_TX_LIMIT"] = str(tuning["tx_limit"])
    elif stack == "ntcp":
        # The owners share the one server address, one port queue each. The shim's status writer runs on
        # the observer CPU (stacks/ntcp/src/config.rs "housekeeping_cpus"), never an owner's: the server is
        # started on the owners' CPUs alone, which leaves the shim none of its own.
        native.status = str(out / NTCP_STATUS)
        native.autocorking = diagnostic != NTCP_NO_AUTOCORK
        native.residence = diagnostic == NTCP_OWNER_RESIDENCE
        shim = settings.get("shim", {})
        native.lcores = shim.get("lcores", NTCP_LCORES)
        if server.driver is not None:
            device = eal_device(server.pci, server.driver, tuning, include_nic_devargs=True)
            nic_config = dict(devargs=device.partition(",")[2], eal_args=list(NICS[server.driver]["eal_args"]))
        else:
            nic_config = {}
        ntcp_tuning = {name: tuning[name] for name in ("receive_gap_ns", "receive_budget", "work_budget_receive",
                                                       "tx_flush_threshold") if name in tuning}
        config = write("ntcp.json", json.dumps(dict(
            io="dpdk", pci=server.pci, address=server.address, owners=workers, prefix_len=server.prefix,
            gateway=server.peer, mtu=server.mtu, cpus=target, housekeeping_cpus=list(server.housekeeping),
            max_connections=ntcp_connections(server.connections, server.buffers), status=native.status)
            | (dict(residence=True) if native.residence else {})
            | ({} if native.autocorking else dict(autocorking=False))
            # Only SPDK requests SO_*BUF: the shim doubles a clamped request, then halves receive memory.
            | ({} if server.buffers is None else
               dict(send_capacity=server.buffers, receive_capacity=server.buffers) if server.buffers == 64 << 10 else
               dict(rmem_max=server.buffers, wmem_max=server.buffers // 2))
            | nic_config
            | shim
            | (dict(settings=ntcp_tuning) if ntcp_tuning else {})) + "\n")
        native.env["NTCP_MUX_CONFIG"] = config
        if "flush_bytes" in tuning:
            native.env["SB_SET_FLUSH_BYTES"] = str(tuning["flush_bytes"])
    elif stack == "gvisor":
        native.env.update(GOMAXPROCS=str(workers), GVISOR_INTERFACE=server.interface,
                          GVISOR_ADDRESS=f"{server.address}/{server.prefix}", GVISOR_GATEWAY=server.peer)
        if server.buffers is not None:
            # all of it payload, which an accepted connection has from its start on; its receive buffer is what the
            # application asks its listener for (stacks/gvisor/bridge/core.go fixedSendBuffer())
            native.env["GVISOR_SEND_BUFFER"] = str(server.buffers)
            # The small applications ask for no receive buffer; the peer may fill half of it.
            if server.buffers == 64 << 10:
                native.env["GVISOR_RECEIVE_BUFFER"] = str(2 * server.buffers)
        for name in ("yield_cadence", "qdisc", "packet_buf_size"):
            if name in tuning:
                native.env[f"SB_SET_{name.upper()}"] = str(tuning[name])
        if "gogc" in tuning:
            native.env["GOGC"] = str(tuning["gogc"])
    elif stack == "tas":
        require(server.mtu == MTU, f"tas runs at MTU {MTU}, not {server.mtu}")
        buffer = tas_buffer(server.buffers, server.fixed)
        device = eal_device(server.pci, server.driver, tuning)
        native.daemon = daemon([f"{runtime}/bin/tas-dp", f"--ip-addr={server.address}/{server.prefix}",
                                f"--fp-cores-max={workers}", "--nic-rx-descriptor=1024", "--nic-tx-descriptor=1024",
                                "--tcp-link-bw=25", f"--shm-len={tas_shared_gib(server.connections, buffer) << 30}",
                                f"--tcp-rxbuf-len={buffer}", f"--tcp-txbuf-len={buffer}",
                                "--dpdk-extra=-a", "--dpdk-extra=" + device, "--dpdk-extra=--socket-mem=1024",
                                "--dpdk-extra=-l", "--dpdk-extra=" + cpu_list(server.daemon),
                                f"--dpdk-extra=--main-lcore={server.daemon[0]}"])
        if "max_events_per_poll" in tuning:
            native.env["SB_SET_MAX_EVENTS_PER_POLL"] = str(tuning["max_events_per_poll"])
    elif stack == "caladan":
        config = write("runtime.config", f"host_addr {server.address}\nhost_netmask {server.network.netmask}\n"
                       f"host_gateway {server.peer}\n"
                       f"runtime_kthreads {workers}\nruntime_guaranteed_kthreads {workers}\n"
                       + "runtime_priority lc\nlog_level 5\n"
                       # MTU is the runtime's own (ETH_DEFAULT_MTU)
                       + ("" if server.mtu == MTU else f"host_mtu {server.mtu}\n")
                       + ("enable_directpath qs\n" if server.directpath else "")
                       + (f"runtime_spinning_kthreads {tuning['runtime_spinning_kthreads']}\n"
                          if "runtime_spinning_kthreads" in tuning else ""))
        native.args = ["--config", config]
        # The original's is a constant (TCP_DEFAULT_WIN); what a connection sends has no limit of its own.
        if server.fixed and server.buffers is not None:
            native.env["CALADAN_RECEIVE_WINDOW"] = str(server.buffers)
        if "flush_bytes" in tuning:
            native.env["SB_SET_FLUSH_BYTES"] = str(tuning["flush_bytes"])
        # iokerneld's control and dataplane threads take the lowest CPUs of the list, the guest's daemon's; elsewhere
        # they are named, or the application's CPU becomes the control thread's.
        named = [] if server.guest else ["iokcores", ":".join(map(str, server.daemon))]
        native.daemon = daemon([f"{runtime}/bin/iokerneld", "ias", "noht", cpu_ranges([*server.daemon, *target]), *named,
                                "nicpci", server.pci])
    elif stack == "vpp":
        unknown_sections = sorted(set(settings) - {"tcp"})
        require(not unknown_sections, f"VPP settings sections are tcp, not {', '.join(unknown_sections)}")
        timers = settings.get("tcp")
        require(not timers or set(timers) <= set(VPP_TCP_SHOWN), f"VPP TCP timers are {', '.join(VPP_TCP_SHOWN)}")
        require(all(type(seconds) is int and seconds >= 1 for seconds in (timers or {}).values()),
                f"VPP TCP timers must be whole seconds >= 1, not {timers!r}")
        # VPP names its MTU twice: TCP's own (tcp_configuration_init()) is MTU, an Ethernet port's 9000.
        options = [] if server.mtu == MTU else [f"mtu {server.mtu}"]
        options += [f"{name} {seconds}" for name, seconds in (timers or {}).items()]
        tcp_offload = tuning.get("tcp_offload", "off")
        tso = tcp_offload == "checksum-tso"
        if tso:
            options.append("tso")
        rings = vpp_rings(server.mtu)
        ring_options = " num-rx-desc {} num-tx-desc {}".format(*rings)
        # as many again as the rings take, for the frames between them and the threads' caches
        needed_buffers = workers * 2 * sum(rings)
        tail = f"buffers {{ buffers-per-numa {needed_buffers} }}\n" if needed_buffers > VPP_BUFFERS else ""
        tail += f"ethernet {{ default-mtu {server.mtu} }}\n"
        tail += "tcp { " + " ".join(options) + " }\n" if options else ""
        # VCL's own fifos are 1 MiB each way (stacks/vpp/src/vcl/vcl_cfg.c)
        buffers, fifos = server.buffers, ""
        if buffers is not None:
            require(type(buffers) is int and 4096 <= buffers <= 0xffffffff,
                    f"VPP FIFO size {buffers!r} is not 4096 to {0xffffffff}")
            # TCP advertises the receive fifo's free part, its scale chosen for max-rx-fifo, 32 MiB unless "tcp" names
            # another: up to 64 MiB (tcp_output.c tcp_window_compute_scale(), tcp_update_rcv_wnd()).
            segment = VPP_SEGMENT + BUFFERED_PER_CONNECTION * server.connections * 2 * buffers
            fifos = (f"  rx-fifo-size {buffers}\n  tx-fifo-size {buffers}\n"
                     f"  segment-size {segment}\n")
        device = eal_device(server.pci, server.driver, tuning)
        devargs = device.partition(",")[2]
        devargs_opt = f" devargs {devargs}" if devargs else ""
        no_multi_seg = tuning.get("no_multi_seg", "off")
        require(no_multi_seg == "off" or server.mtu == MTU,
                f"vpp: no_multi_seg={no_multi_seg!r} runs at MTU {MTU}, not {server.mtu}")
        # A segment for the card to cut is a chain of buffers.
        require(no_multi_seg == "off" or not tso, f"vpp: tcp_offload={tcp_offload!r} needs no_multi_seg='off'")
        dpdk_extra = ("" if no_multi_seg == "off"
                      else " no-multi-seg" if no_multi_seg == "no-multi-seg"
                      else " no-multi-seg enable-mbuf-fast-free")
        if tcp_offload != "off":
            dpdk_extra += " enable-tcp-udp-checksum"
        startup = write("startup.conf", f'''unix {{ nodaemon runtime-dir /run/vpp log {out}/vpp.log cli-listen {out}/cli.sock }}
cpu {{ main-core {server.daemon[0]} corelist-workers {cpu_list(server.daemon[1:])} }}
plugins {{ path {runtime}/lib/vpp_plugins plugin dpdk_plugin.so {{ enable }} }}
dpdk {{ dev {server.pci} {{ name native0 num-rx-queues {workers} num-tx-queues {workers}{ring_options}{devargs_opt}{' tso on' if tso else ''} }}{dpdk_extra} }}
session {{ enable }}
''' + tail)
        native.env["VCL_CONFIG"] = write("vcl.conf", "vcl {\n  app-socket-api " + VPP_APP_SOCKET + "\n" + fifos + "}\n")
        native.daemon = daemon([f"{runtime}/bin/vpp", "-c", startup])
    elif stack == "rdma":
        # stacks/rdma/include/rdma_mux.h. What the device can't hold, the server refuses as it starts.
        native.env["RDMA_MUX_CONFIG"] = write("rdma.json", json.dumps(dict(
            address=server.address, max_connections=server.connections + server.spare,
            slots=server.slots)) + "\n")
    else:
        require(stack == "linux", f"no native configuration for {stack!r}")
        if tuning.get("enable_busy_polling") == "on":
            native.args = ["--enable-busy-polling"]
    return native


def server_status(native):
    """The status file of the server of <native> (Native.to_json()), read: None if
    the stack keeps none, or the server has not written it, as a server that does
    not run the stack's library never does (ntcp-lab's dpdk_echo). It is renamed
    over whole, so a read sees one version."""
    path = native.get("status")
    if not path:
        return None
    try:
        text = Path(path).read_text()
    except FileNotFoundError:
        return None
    try:
        status = json.loads(text)
    except ValueError as error:
        raise StackError(f"{path}: not JSON: {error}") from None
    require(isinstance(status, dict) and status.get("schema") == NTCP_STATUS_SCHEMA,
            f"{path}: not an {NTCP_STATUS_SCHEMA} status")
    return status


def owners_of(status):
    """The members of <status> that are owners of the shared address."""
    return [m for m in status["members"] if m["address"] == status["address"]]


def unserved(status, ports):
    """Why the server of <status> does not serve <ports> yet: one line per owner
    that is not running or does not listen on every port (a connection belongs
    to the owner its flow hashes to, which answers a SYN with a reset until it
    listens); empty once every owner serves them."""
    reasons = []
    for member in owners_of(status):
        missing = sorted(set(ports) - set(member["listening"]))
        if member["state"] != "running":
            reasons.append(f"owner {member['owner']} is {member['state']}")
        elif missing:
            reasons.append(f"owner {member['owner']} does not listen on {', '.join(map(str, missing))}")
    return reasons


def connection_limit(stack, backlog, connections=0, buffers=None):
    """(The most connections a load point may open to a server of <stack> whose load port listens with
    <backlog> (listen()'s argument) were they all to reach one owner at once, why), or None for a stack
    of no known limit; the server's tables were sized for <connections> of <buffers> (Server.connections and
    Server.buffers). ntcp: an owner's connection table (ntcp_connections()), its listener holding
    backlog + 1 unaccepted connections of a backlog clamped to the table; IX: its flow table
    (IX_MAXIMUM_FLOW) and listen()'s backlog, beyond which it resets; Linux: listen()'s backlog clamped to
    somaxconn (its descriptors are unlimited for the load: the agent's LimitNOFILE); rdma: listen()'s backlog
    clamped to the kernel's limit, beyond which a client connects only after 4 s."""
    if stack == "ntcp":
        table = ntcp_connections(connections, buffers)
        return (min(table, min(backlog, SOMAXCONN, table) + 1),
                f"ntcp: {table} connections per owner, backlog {backlog} clamped to them")
    if stack == "ix":
        table = max(IX_MAXIMUM_FLOW, connections)
        return min(table, backlog), f"IX: maximum_flow {table}, listen() backlog {backlog}"
    if stack == "linux":
        return min(backlog, SOMAXCONN), f"Linux: listen() backlog {backlog} clamped to somaxconn {SOMAXCONN}"
    if stack == "rdma":
        return (min(backlog, RDMA_MAX_BACKLOG),
                f"rdma: listen() backlog {backlog} clamped to net.rdma_ucm.max_backlog {RDMA_MAX_BACKLOG}")
    return None


def backlogs(status):
    """The listen backlog of each port of each owner of <status> as ntcp took it ("backlogs" of a
    shim at ntcp 2ec7b62: listen()'s, compared as unsigned against somaxconn 4096 as Linux's
    __sys_listen does, then clamped to max_connections; its listener holds backlog + 1 half-open and
    backlog + 1 unaccepted connections): {owner: {port: backlog}}. Read while the owners run: an owner
    that has not listened or has finished names none. Raises StackError for an owner without them, as
    of a shim before 2ec7b62, or whose ports are not those it lists as listening."""
    found = {}
    for member in owners_of(status):
        owner = f"ntcp owner {member['owner']}"
        require("backlogs" in member, f"{owner}: the status names no listen backlogs (a shim before ntcp 2ec7b62)")
        taken = member["backlogs"]
        require(isinstance(taken, dict) and set(taken) == {str(port) for port in member["listening"]},
                f"{owner}: backlogs {taken!r} are not of its listening ports {member['listening']}")
        require(all(isinstance(b, int) and not isinstance(b, bool) and b >= 0 for b in taken.values()),
                f"{owner}: backlogs {taken!r} are not all non-negative integers")
        found[str(member["owner"])] = dict(taken)
    return found


def buffer_memory(status, connections):
    """How the shim of <status>, whose configuration named <connections> of an owner (its "max_connections"), sized its
    owners' buffer memory (stacks/ntcp/src/lib.rs build()):
    dict(memory_bytes=, memory_source=, low=, pressure=, max=, batch_bytes=, floors={owner: floor}), an
    owner's floor None until it started. low, pressure and max are each owner's thresholds (where memory
    pressure ends and begins, and its cap), each owner publishing its charge to the group they share
    batch_bytes at a time; all four None while no owner has started. memory_source "ntcp" (memory_bytes None: the shim
    refuses a configuration naming memory_bytes): what ntcp's NetworkConfig::memory_for gives for the owner's connections
    with full buffers, and room for its inbox and batch, the group's thresholds the owners' sum; "test": what Linux's
    tcp_init_mem gives a shim test's cap memory_bytes (ntcp_mux_init_sized), the group's and every owner's alike. An owner's
    floor is ntcp's buffer_budget of its max_connections, what admits them at their open charge. Raises
    StackError for a status without them, as of a shim before c703dfa, or whose numbers do not hold
    together (low < pressure <= max, a batch, every owner's max_buffer_bytes the max, which holds that
    owner's floor, or with memory_bytes every owner's), or, but for a test's cap, whose low threshold is no more than the
    octets <connections> connections hold with the largest buffers the owner ran with (tcp_buffers()): memory pressure
    would begin or last with them full."""
    require(all(key in status for key in ("memory_bytes", "memory_source", "buffer_memory")),
            "the ntcp status names no memory_bytes and buffer_memory (a shim before ntcp c703dfa)")
    size = lambda b: isinstance(b, int) and not isinstance(b, bool) and b >= 0
    sized = status["memory_source"] == "test"
    require((sized and size(status["memory_bytes"]) and status["memory_bytes"] > 0)
            or (status["memory_source"] == "ntcp" and status["memory_bytes"] is None),
            f"the ntcp status's memory_bytes {status['memory_bytes']!r} ({status['memory_source']!r}) is neither "
            "a test's cap nor left to ntcp")
    owners, buffers = owners_of(status), tcp_buffers(status)
    group = status["buffer_memory"]
    if group is None and not sized and not any(buffers.values()):
        return dict(memory_bytes=None, memory_source="ntcp", low=None, pressure=None, max=None, batch_bytes=None,
                    floors=dict.fromkeys(buffers))
    require(isinstance(group, dict) and set(group) == {"low", "pressure", "max", "batch_bytes"}
            and all(size(b) for b in group.values()) and group["low"] < group["pressure"] <= group["max"]
            and group["batch_bytes"] > 0,
            f"the ntcp status's buffer_memory {group!r} is not low < pressure <= max and a batch")
    sharing = len(owners) if sized else 1
    floors = {}
    for member in owners:
        owner = f"ntcp owner {member['owner']}"
        require("buffer_floor" in member, f"{owner}: the status names no buffer_floor (a shim before ntcp c703dfa)")
        floor, budget = member["buffer_floor"], member["max_buffer_bytes"]
        require((floor is None and budget is None)
                or (size(floor) and budget == group["max"] and floor * sharing <= group["max"]),
                f"{owner}: buffer_floor {floor!r} and max_buffer_bytes {budget!r} do not hold together with "
                f"the cap {group['max']} of {sharing} owners' floors")
        if not sized and budget is not None:
            held = connections * sum(buffers[str(member["owner"])][direction]["max"] for direction in KERNEL_TRIPLES)
            require(held < group["low"], f"{owner}: its {connections} connections hold {held} bytes with full buffers, "
                    f"not below the low threshold {group['low']} of its buffer memory")
        floors[str(member["owner"])] = floor
    return dict(memory_bytes=status["memory_bytes"], memory_source=status["memory_source"], **group, floors=floors)


def kernel_buffers(root):
    """The guest kernel's TCP buffer sysctls (KERNEL_BUFFERS) under the guest root <root>: dict(tcp_rmem=[min,
    default, max], tcp_wmem=[min, default, max], rmem_max=, wmem_max=), in bytes. Raises StackError for one
    that is missing or is not three sizes (the triples) or one size."""
    found = {}
    for name, relative in KERNEL_BUFFERS.items():
        path = Path(root) / relative
        require(path.is_file(), f"{path}: the guest kernel names no {name}")
        fields = path.read_text().split()
        triple = name in KERNEL_TRIPLES.values()
        require(len(fields) == (3 if triple else 1) and all(f.isdigit() for f in fields),
                f"{path}: {name} is not {'three sizes' if triple else 'a size'}: {fields!r}")
        found[name] = [int(f) for f in fields] if triple else int(fields[0])
    return found


def socket_buffers(status, kernel):
    """How the shim of <status> took SO_RCVBUF and SO_SNDBUF (its "socket_buffers": rmem_max, wmem_max,
    source, min_rcvbuf, min_sndbuf, scaling_ratio) against the guest kernel's <kernel> (kernel_buffers()):
    (the record, problems). Its rmem_max and wmem_max must be the kernel's, read from /proc
    (NTCP_SOCKET_BUFFER_SOURCE), and its floors and ratio Linux's: else SPDK's requests, say, would not get
    on ntcp what they get on Linux. Raises StackError for a status without them (a shim before them)."""
    taken = status.get("socket_buffers")
    keys = {"rmem_max", "wmem_max", "source", *NTCP_SOCKET_BUFFER_FLOORS, "scaling_ratio"}
    require(isinstance(taken, dict) and set(taken) == keys,
            f"the ntcp status's socket_buffers {taken!r} are not {sorted(keys)} (a shim before SO_RCVBUF/SO_SNDBUF)")
    problems = [f"ntcp's status names {name} {taken[name]!r}, the guest kernel's is {kernel[name]!r}"
                for name in ("rmem_max", "wmem_max") if taken[name] != kernel[name]]
    if taken["source"] != NTCP_SOCKET_BUFFER_SOURCE:
        problems.append(f"ntcp took rmem_max and wmem_max from {taken['source']!r}, not "
                        f"{NTCP_SOCKET_BUFFER_SOURCE!r}")
    expected = dict(NTCP_SOCKET_BUFFER_FLOORS, scaling_ratio=NTCP_SCALING_RATIO)
    problems += [f"ntcp's status names {name} {taken[name]!r}, Linux's is {value}"
                 for name, value in expected.items() if taken[name] != value]
    return dict(taken), problems


def receive_buffer_locks(status, token):
    """{owner: the sockets whose receive buffer SO_RCVBUF locked} of the owners of <status> whose snapshot
    answers <token> (shim counts' receive_buffer_locks)."""
    budget = (status.get("settings") or {}).get("work_budget_receive", 64)
    return {member["owner"]: shim_counts(member["snapshot"]["shim"], f"ntcp owner {member['owner']}'s snapshot",
                                         work_budget_receive=budget)["receive_buffer_locks"]
            for member in owners_of(status)
            if token is not None and member["snapshot"] and member["snapshot"]["token"] == token}


def window_scale(maximum):
    """The window scale a SYN offers for a receive maximum of <maximum> bytes, as ntcp's (connection.rs
    window_scale): the smallest shift whose largest window holds it, at most 14 (RFC 7323 section 2.3)."""
    return next((shift for shift in range(15) if maximum <= 65535 << shift), 14)


def tcp_buffers(status):
    """The buffer sizes each owner of <status> ran with (a shim at ntcp 0947bc8, stacks/ntcp/src/status.rs
    "buffers": its Network's tcp.buffers()): {owner: dict(send=dict(min=, initial=, max=, tuned=),
    receive=dict(...), window_scale=)}, None for an owner that never started. A connection opens each
    direction at initial bytes, autotuning grows a tuned one (max above initial) up to max and memory pressure
    moderates it down to min; window_scale is the shift every SYN of the owner offers, from the receive max.
    ntcp's sizes are window and payload bytes, where Linux's tcp_rmem and tcp_wmem count memory. Raises
    StackError for a member without "buffers" (a shim before ntcp 0947bc8), one whose "buffers" disagree
    with whether it started (max_buffer_bytes), or sizes that do not hold together (min <= initial <= max,
    tuned exactly when max exceeds initial, window_scale the receive max's)."""
    size = lambda b: isinstance(b, int) and not isinstance(b, bool) and b > 0
    found = {}
    for member in owners_of(status):
        owner = f"ntcp owner {member['owner']}"
        require("buffers" in member, f"{owner}: the status names no buffers (a shim before ntcp 0947bc8)")
        buffers, started = member["buffers"], member["max_buffer_bytes"] is not None
        require((buffers is not None) == started,
                f"{owner}: buffers {buffers!r} with max_buffer_bytes {member['max_buffer_bytes']!r}")
        if buffers is not None:
            require(isinstance(buffers, dict) and set(buffers) == {"send", "receive", "window_scale"},
                    f"{owner}: buffers {buffers!r} are not send, receive and window_scale")
            for direction in KERNEL_TRIPLES:
                sizes = buffers[direction]
                require(isinstance(sizes, dict) and set(sizes) == {"min", "initial", "max", "tuned"}
                        and all(size(sizes[k]) for k in ("min", "initial", "max"))
                        and sizes["min"] <= sizes["initial"] <= sizes["max"]
                        and sizes["tuned"] is (sizes["max"] > sizes["initial"]),
                        f"{owner}: {direction} buffers {sizes!r} are not min <= initial <= max, tuned when "
                        f"max exceeds initial")
            require(buffers["window_scale"] == window_scale(buffers["receive"]["max"]),
                    f"{owner}: window_scale {buffers['window_scale']!r} is not the receive max "
                    f"{buffers['receive']['max']}'s, {window_scale(buffers['receive']['max'])}")
        found[str(member["owner"])] = buffers
    return found


def buffer_differences(buffers, kernel):
    """Where the ntcp owners' buffer sizes <buffers> (tcp_buffers()) differ from the guest kernel's
    <kernel> (kernel_buffers()), recorded with the case but no problem: one dict(direction=, ntcp=[min,
    initial, max], kernel=[min, default, max], owners=[...]) per direction (send: tcp_wmem, receive:
    tcp_rmem) and distinct triple of the started owners that is not the kernel's. ntcp follows Linux
    master's maxima, which a guest kernel need not have (6.12's tcp_rmem max is at most 6 MiB, master's
    32 MiB), opens both directions at 64 KiB (Linux's tcp_wmem[1] is 16 KiB and tcp_rmem[1] 128 KiB of
    memory), and counts window and payload bytes where Linux counts memory."""
    differences = []
    for direction, sysctl in KERNEL_TRIPLES.items():
        by_triple = {}
        for owner, sizes in buffers.items():
            if sizes is not None:
                triple = [sizes[direction][k] for k in ("min", "initial", "max")]
                by_triple.setdefault(tuple(triple), []).append(owner)
        differences += [dict(direction=direction, ntcp=list(triple), kernel=kernel[sysctl], owners=owners)
                        for triple, owners in by_triple.items() if list(triple) != kernel[sysctl]]
    return differences


def group_counters(counters, whose):
    """The GROUP_COUNTERS of the owners whose snapshot counters are <counters> ({owner: counters}), which
    ntcp keeps once for the owners' shared buffer memory and repeats in every owner (ntcp c703dfa): read
    once, never summed. Returns (dict(memory_pressure=, memory_pressures=, memory_pressure_us=,
    memory_pressure_us_spread=), problems, notes). The pressure state and its entries must be the same in
    every owner, a disagreement a problem of <whose>. The time in pressure is each owner's reading of the
    group's at its own last call, so owners asked at different moments while the group is in pressure
    differ: then the largest stands and their spread is noted; out of pressure they must be equal."""
    if not counters:
        return None, [], []
    values = {name: {owner: c[name] for owner, c in counters.items()} for name in GROUP_COUNTERS}
    problems, notes = [], []
    for name in ("memory_pressure", "memory_pressures"):
        if len(set(values[name].values())) > 1:
            problems.append(f"{whose}: the ntcp owners disagree on their group's {name}: {values[name]}")
    times = values["memory_pressure_us"]
    spread = max(times.values()) - min(times.values())
    if spread:
        line = f"{whose}: the ntcp owners' readings of their group's memory_pressure_us differ by {spread}: {times}"
        (notes if any(values["memory_pressure"].values()) else problems).append(line)
    return dict(memory_pressure=any(values["memory_pressure"].values()),
                memory_pressures=max(values["memory_pressures"].values()), memory_pressure_us=max(times.values()),
                memory_pressure_us_spread=spread), problems, notes


def memory_counters(status, token):
    """The memory counters of a stopped server's <status> in its owners' snapshots answering <token>:
    dict(group=group_counters()'s, members=the sum over the owners of MEMBER_MEMORY_COUNTERS, notes=),
    None without any answer."""
    counters = answered(status, token)
    if not counters:
        return None
    group, _, notes = group_counters(counters, "the counter snapshot")
    return dict(group=group, members={name: sum(c[name] for c in counters.values()) for name in MEMBER_MEMORY_COUNTERS},
                notes=notes)


def answered(status, token):
    """{owner: snapshot counters} of the owners of <status> whose snapshot answers <token>."""
    return {member["owner"]: member["snapshot"]["counters"] for member in owners_of(status)
            if token is not None and member["snapshot"] and member["snapshot"]["token"] == token}


def request_snapshot(native, token):
    """Ask every owner of the server of <native> (Native.to_json()) for a snapshot
    of its counters, answered with <token> in its status member: the token is
    written to "<status>.snapshot", renamed over it whole."""
    path = Path(native["status"] + ".snapshot")
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(token + "\n")
    temporary.replace(path)


def requested_snapshot(native):
    """The token of the snapshot request of the server of <native> (Native.to_json()),
    None if there is none."""
    try:
        token = Path(native["status"] + ".snapshot").read_text().strip()
    except FileNotFoundError:
        return None
    require(token, f"{native['status']}.snapshot: an empty snapshot request")
    return token


def withdraw_snapshot(native):
    """Remove the snapshot request of <native>'s status file, so that the owners of
    a server started next do not answer it as they start (an owner answers each
    token once, the first it sees)."""
    Path(native["status"] + ".snapshot").unlink(missing_ok=True)


def unanswered(status, token):
    """The owners of <status> whose snapshot does not answer <token> yet."""
    return [m["owner"] for m in owners_of(status) if (m["snapshot"] or {}).get("token") != token]


def snapshot(native, token, sleep=time.sleep, poll=0.02):
    """Ask every owner of the server of <native> for a counter snapshot answering
    <token> and wait until each answered or NTCP_SNAPSHOT_SECONDS passed. Returns
    (the status then, the owners that did not answer, the seconds waited). A request
    takes the place of the one before and its answers that of theirs, so one reader
    asks at a time, whatever its process: each locks the status file's directory until
    it has read its answers, and its seconds count the wait for that lock."""
    started = time.monotonic()
    end = started + NTCP_SNAPSHOT_SECONDS
    directory = os.open(Path(native["status"]).parent, os.O_RDONLY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        request_snapshot(native, token)
        while True:
            status = server_status(native)
            waiting = unanswered(status, token)
            if not waiting or time.monotonic() >= end:
                return status, waiting, round(time.monotonic() - started, 3)
            sleep(poll)
    finally:
        os.close(directory)


def toeplitz(key, data):
    """The Toeplitz hash of RSS under <key> (octets) of <data> (octets): the XOR, over
    every set bit i of <data> (most significant bit of the first octet first), of the
    32-bit window of <key> starting at bit i (ntcp's
    crates/adapters/ntcp-native/src/toeplitz.rs, bit for bit)."""
    key, data = bytes(key), bytes(data)
    require(len(key) >= len(data) + 4, f"a {len(key)}-octet key does not cover {len(data)} octets of input")
    bits, value = len(key) * 8, int.from_bytes(key, "big")
    result = 0
    for i in range(len(data) * 8):
        if data[i // 8] >> (7 - i % 8) & 1:
            result ^= value >> (bits - 32 - i) & 0xFFFFFFFF
    return result


def ipv4_ports(source, destination, source_port, destination_port):
    """RSS's IPv4 TCP input: source and destination address, source and destination
    port, 12 octets in network order."""
    octets = [int(part) for address in (source, destination) for part in address.split(".")]
    require(len(octets) == 8 and all(0 <= o < 256 for o in octets), f"not IPv4 addresses: {source}, {destination}")
    return bytes(octets) + source_port.to_bytes(2, "big") + destination_port.to_bytes(2, "big")


def flow_owner(status):
    """The owner of a TCP flow of the server of <status>, as ntcp routes it
    (ntcp-native's SharedFlows::owner, flows.rs at the pinned rev): a function of
    (remote address, remote port, local address, local port), local being the
    server's. The header's "steering" tells how: "single-queue" (one owner) owns
    every flow; "rss" mirrors the port's RSS, the flow belonging to
    table[h & (len(table) - 1)], h the Toeplitz hash under the key of the input of
    a packet the server receives: remote address, local address, remote port,
    local port, the key's octets the status's "key" (stacks/ntcp/src/dpdk.rs
    mirror()), as many as its "key_octets". Raises StackError when the status does
    not tell, as one under "rss" without "key" (a shim before d1493d4c) does not."""
    steering = status["steering"]
    mode = steering.get("mode")
    if mode == "single-queue":
        return lambda remote, remote_port, local, local_port: 0
    require(mode == "rss", f"unknown ntcp steering {steering}")
    table, key = steering.get("table"), steering.get("key")
    require(isinstance(table, list) and table and not len(table) & (len(table) - 1),
            f"ntcp steering table {table!r} is not of a power-of-two length")
    require(isinstance(key, list) and all(isinstance(o, int) and 0 <= o < 256 for o in key),
            f"the status records no RSS key (steering {steering})")
    require(steering.get("key_octets", len(key)) == len(key),
            f"the status's RSS key has {len(key)} octets, not its key_octets {steering.get('key_octets')}")
    key = bytes(key)
    toeplitz(key, bytes(12))
    return lambda remote, remote_port, local, local_port: table[
        toeplitz(key, ipv4_ports(remote, local, remote_port, local_port)) & (len(table) - 1)]


# A DPDK owner's shim "tx", every key stacks/ntcp/src/status.rs tx() emits: counts, but "zero_copy" (a bool),
# "accepted_per_burst" (NTCP_TX_BURST_BINS counts, stacks/ntcp/src/engine.rs TX_BURST_BINS) and "copied" (each
# reason of NTCP_TX_COPY_REASONS, status.rs tx_copied(), its NTCP_TX_COPIED counts). The selftest reads them from
# those sources (test_stacks.ShimTxSourceTest), so a key added, renamed or dropped there fails it.
NTCP_SHIM_TX = ("zero_copy", "external", "copied", "flush_attempts", "empty_flushes", "burst_calls",
                "packets_offered", "packets_accepted", "accepted_per_burst", "partial_bursts", "zero_bursts",
                "completion_cleanup_calls", "completion_descriptor_status_calls")
NTCP_TX_BURST_BINS = 33
NTCP_TX_COPY_REASONS = ("head_room", "segment_limit", "not_dma_backed")
NTCP_TX_COPIED = ("packets", "bytes")


def shim_counts(shim, whose, work_budget_receive=64):
    """<shim>, the shim counts of an owner (<whose>, for errors) in a status, checked: dict(<each of
    NTCP_SHIM_COUNTS>, events_per_wait={<each bucket of NTCP_EVENT_BUCKETS>: count},
    received_per_drive={<each bucket of ntcp_receive_buckets(work_budget_receive)>: count}), every count a
    non-negative integer, epoll_waits the sum of the events buckets, spin_ns at most wait_ns, clock_reads at
    least the drives (each reads the clock for its tick), polls_empty at most drives_service and
    the received buckets' "0", which they sum to at most drives_service. They are recorded, never judged."""
    # The residence diagnostic's record beside them is residence_record()'s, the connections
    # shim_connections()'. A DPDK owner's "tx" is its queue's TX (NTCP_SHIM_TX, stacks/ntcp/src/status.rs tx()),
    # checked for its keys, its types and the sums status.rs names (its bins sum to burst_calls, and n times each
    # to packets_accepted, both wrapping as ntcp's u64 counts do; bin 0 is zero_bursts), and its "copied" for its
    # reasons and their counts, recorded, never judged.
    histograms = NTCP_SHIM_HISTOGRAMS | {"received_per_drive": ntcp_receive_buckets(work_budget_receive)}
    require(isinstance(shim, dict)
            and set(shim) - {"residence", "connections", "tx"} == {*NTCP_SHIM_COUNTS, *histograms},
            f"{whose}: shim counts {shim!r} are not {[*NTCP_SHIM_COUNTS, *histograms]}")
    if "tx" in shim:
        tx = shim["tx"]
        keys = set(tx) if isinstance(tx, dict) else set()
        require(isinstance(tx, dict) and keys == set(NTCP_SHIM_TX),
                f"{whose}: shim tx {tx!r} is not {list(NTCP_SHIM_TX)}: missing "
                f"{sorted(set(NTCP_SHIM_TX) - keys)}, unknown {sorted(keys - set(NTCP_SHIM_TX))}")
        count = lambda n: isinstance(n, int) and not isinstance(n, bool) and n >= 0
        bins = tx["accepted_per_burst"]
        require(isinstance(tx["zero_copy"], bool) and isinstance(bins, list) and len(bins) == NTCP_TX_BURST_BINS
                and all(count(n) for n in bins)
                and all(count(tx[k]) for k in NTCP_SHIM_TX if k not in ("zero_copy", "accepted_per_burst", "copied")),
                f"{whose}: shim tx {tx!r} is not zero_copy a bool, accepted_per_burst {NTCP_TX_BURST_BINS} "
                f"non-negative integers and the rest non-negative integers")
        copied = tx["copied"]
        require(isinstance(copied, dict) and set(copied) == set(NTCP_TX_COPY_REASONS)
                and all(isinstance(c, dict) and set(c) == set(NTCP_TX_COPIED) and all(count(n) for n in c.values())
                        for c in copied.values()),
                f"{whose}: shim tx copied {copied!r} is not each of {list(NTCP_TX_COPY_REASONS)} with "
                f"{list(NTCP_TX_COPIED)} non-negative integers")
        wrap = 1 << 64
        require(sum(bins) % wrap == tx["burst_calls"]
                and sum(n * c for n, c in enumerate(bins)) % wrap == tx["packets_accepted"]
                and bins[0] == tx["zero_bursts"],
                f"{whose}: shim tx accepted_per_burst {bins} does not sum to burst_calls {tx['burst_calls']}, "
                f"weighted to packets_accepted {tx['packets_accepted']}, or hold zero_bursts {tx['zero_bursts']} "
                f"in bin 0")
    for name, buckets in histograms.items():
        require(isinstance(shim[name], dict) and set(shim[name]) == set(buckets),
                f"{whose}: {name} {shim[name]!r} has not the buckets {list(buckets)}")
    events, received = shim["events_per_wait"], shim["received_per_drive"]
    counts = [shim[name] for name in NTCP_SHIM_COUNTS] + [c for name in histograms for c in shim[name].values()]
    require(all(isinstance(c, int) and not isinstance(c, bool) and c >= 0 for c in counts),
            f"{whose}: shim counts {shim!r} are not all non-negative integers")
    require(shim["epoll_waits"] == sum(events.values()),
            f"{whose}: epoll_waits {shim['epoll_waits']} is not the sum of events_per_wait {events}")
    for part, whole in (("spin_ns", "wait_ns"), ("polls_empty", "drives_service")):
        require(shim[part] <= shim[whole], f"{whose}: {part} {shim[part]} exceeds {whole} {shim[whole]}")
    drives = shim["drives_flush"] + shim["drives_service"]
    require(shim["clock_reads"] >= drives, f"{whose}: clock_reads {shim['clock_reads']} are fewer than the drives {drives}")
    require(shim["polls_empty"] == received["0"],
            f"{whose}: polls_empty {shim['polls_empty']} is not received_per_drive's \"0\" {received['0']}")
    require(sum(received.values()) <= shim["drives_service"],
            f"{whose}: received_per_drive {received} counts more drives than drives_service {shim['drives_service']}")
    for name, drives in (("transmitted_per_flush_drive", "drives_flush"),
                         ("transmitted_per_service_drive", "drives_service")):
        require(sum(shim[name].values()) <= shim[drives],
                f"{whose}: {name} {shim[name]} counts more drives than {drives} {shim[drives]}")
    return dict({name: shim[name] for name in NTCP_SHIM_COUNTS},
                **{name: {bucket: shim[name][bucket] for bucket in buckets} for name, buckets in histograms.items()})


def shim_connections(shim, whose):
    """<shim>'s "connections", the established connections of an owner (<whose>, for errors) when its
    shim counts were taken, checked: dict(open=, nagle= those with TCP_NODELAY off, listed=[dict(local=,
    peer=, nodelay=[, tcp=])], the first NTCP_CONNECTIONS_LISTED by descriptor, each address "a.b.c.d:port" or
    None, "tcp" its TCP state (transport(): since ntcp 2ebe2dd), or dict(error=) where ntcp refused to read it),
    None for a shim that names none (before stackbench's ntcp-mux recorded them). Recorded; transport_errors()
    names the errors."""
    if "connections" not in shim:
        return None
    taken = shim["connections"]
    count = lambda n: isinstance(n, int) and not isinstance(n, bool) and n >= 0
    require(isinstance(taken, dict) and set(taken) == {"open", "nagle", "listed"} and count(taken["open"])
            and count(taken["nagle"]) and taken["nagle"] <= taken["open"] and isinstance(taken["listed"], list)
            and len(taken["listed"]) == min(taken["open"], NTCP_CONNECTIONS_LISTED),
            f"{whose}: connections {taken!r} are not open, nagle (at most open) and the first "
            f"{NTCP_CONNECTIONS_LISTED} of them listed")
    address = lambda a: a is None or isinstance(a, str) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+:\d+", a)
    for entry in taken["listed"]:
        require(isinstance(entry, dict) and set(entry) - {"tcp"} == {"local", "peer", "nodelay"}
                and address(entry["local"]) and address(entry["peer"]) and isinstance(entry["nodelay"], bool),
                f"{whose}: a listed connection {entry!r} is not local, peer and nodelay")
        if "tcp" in entry:
            transport(entry["tcp"], f"{whose}: listed connection {entry['local']} -> {entry['peer']}")
    require(sum(not entry["nodelay"] for entry in taken["listed"]) <= taken["nagle"],
            f"{whose}: connections lists more with TCP_NODELAY off than nagle {taken['nagle']}")
    return dict(open=taken["open"], nagle=taken["nagle"], listed=[dict(entry) for entry in taken["listed"]])


def transport(tcp, whose):
    """<tcp>, a listed connection's TCP state (<whose>, for errors), checked: its state's name, the flags
    NTCP_TRANSPORT_FLAGS, the non-negative NTCP_TRANSPORT_COUNTS and NTCP_TRANSPORT_SAMPLES (None without a
    sample); or dict(error=) where ntcp refused to read it."""
    if isinstance(tcp, dict) and set(tcp) == {"error"}:
        require(isinstance(tcp["error"], str) and tcp["error"], f"{whose}: tcp error {tcp['error']!r} is no message")
        return dict(tcp)
    keys = {"state", *NTCP_TRANSPORT_FLAGS, *NTCP_TRANSPORT_COUNTS, *NTCP_TRANSPORT_SAMPLES}
    count = lambda n: isinstance(n, int) and not isinstance(n, bool) and n >= 0
    require(isinstance(tcp, dict) and set(tcp) == keys and isinstance(tcp["state"], str) and tcp["state"]
            and all(isinstance(tcp[k], bool) for k in NTCP_TRANSPORT_FLAGS)
            and all(count(tcp[k]) for k in NTCP_TRANSPORT_COUNTS)
            and all(tcp[k] is None or count(tcp[k]) for k in NTCP_TRANSPORT_SAMPLES),
            f"{whose}: tcp {tcp!r} is not {sorted(keys)} with a state, flags and counts")
    return dict(tcp)


def transport_errors(connections, whose):
    """The problems of <connections> (shim_connections()'s, of <whose>; None names none): each listed
    connection whose TCP state ntcp refused to read (InvalidHandle: the shim lists one ntcp no longer has)."""
    return [f"{whose}: ntcp refused the TCP state of listed connection {entry['local']} -> {entry['peer']}: "
            f"{entry['tcp']['error']}" for entry in (connections or {}).get("listed", ())
            if "error" in entry.get("tcp", {})]


def received_per_drive(received, buckets):
    """The full drives of <buckets> (received_per_drive's counts or their growth, {bucket of
    NTCP_RECEIVE_BUCKETS or NTCP_RECEIVE_BUCKETS_WIDE: drives}) that received <received> frames from the backend
    (ntcp's counter "received", or its growth, over the same span): the drives, those that received any (`nonempty`),
    the frames, the frames per nonempty drive (None without one) and each bucket's share of the drives (None
    without one). Counts that went back (a note already) leave the shares and the mean unknown."""
    drives = sum(buckets.values())
    nonempty = drives - buckets["0"]
    known = received >= 0 and all(count >= 0 for count in buckets.values())
    expected = NTCP_RECEIVE_BUCKETS_WIDE if "65-128" in buckets else NTCP_RECEIVE_BUCKETS
    return dict(drives=drives, nonempty=nonempty, received=received,
                received_per_nonempty_drive=received / nonempty if known and nonempty else None,
                shares={bucket: buckets[bucket] / drives if known and drives else None
                        for bucket in expected})


def events_at_least(events_per_wait, least):
    """The epoll_waits of <events_per_wait> ({bucket: count}) that returned at least <least> events, <least>
    the first count of a bucket of NTCP_EVENT_BUCKETS."""
    firsts = [first for first, _ in NTCP_EVENT_BUCKETS.values()]
    require(least in firsts, f"no bucket of ntcp's events_per_wait starts at {least} (they start at {firsts})")
    return sum(events_per_wait[bucket] for bucket, (first, _) in NTCP_EVENT_BUCKETS.items() if first >= least)


def residence_bucket(lower):
    """The bucket of a residence histogram whose lower bound is <lower> ns, (lower, upper) with the
    upper bound exclusive: one nanosecond wide below 16, else an eighth of its power of two; refused
    for a value that is no bucket's lower bound."""
    require(isinstance(lower, int) and lower >= 0, f"residence bucket {lower!r} is not a non-negative integer")
    width = 1 if lower < 16 else 1 << (lower.bit_length() - 4)
    require(lower % width == 0, f"{lower} ns is no residence bucket's lower bound")
    return lower, lower + width


def residence_lower(value):
    """The lower bound of the residence bucket (residence_bucket()) that holds <value> ns."""
    require(isinstance(value, int) and not isinstance(value, bool) and value >= 0, f"{value!r} is no nanosecond count")
    width = 1 if value < 16 else 1 << (value.bit_length() - 4)
    return value - value % width


def residence_histogram(buckets, whose, name, columns=False):
    """<buckets>, a residence histogram of the status ({lower bound as a string: count}), checked and parsed
    ({lower bound: count}): every key a bucket's lower bound (residence_bucket()), every count positive; with
    <columns>, an ahead row's (none past NTCP_RESIDENCE_AHEAD_LAST)."""
    require(isinstance(buckets, dict) and all(isinstance(k, str) and k.isdigit() for k in buckets),
            f"{whose}: residence histogram {name} {buckets!r}")
    parsed = {int(k): v for k, v in buckets.items()}
    for lower, count in parsed.items():
        residence_bucket(lower)
        require(isinstance(count, int) and not isinstance(count, bool) and count > 0,
                f"{whose}: residence histogram {name} bucket {lower}: {count!r}")
        require(not columns or lower <= NTCP_RESIDENCE_AHEAD_LAST,
                f"{whose}: residence histogram {name} column {lower} is past {NTCP_RESIDENCE_AHEAD_LAST}")
    return parsed


def residence_record(record, whose):
    """<record>, the residence diagnostic's record in an owner's shim counts (<whose>, for errors),
    checked: dict(rx_timestamps=dict(supported=, queue_enabled=), counts={each of
    NTCP_RESIDENCE_COUNTS: count}, fit=None or {each of NTCP_RESIDENCE_FIT}, bucket_scheme, tick_ns (an int),
    histograms={each of NTCP_RESIDENCE_HISTOGRAMS and NTCP_RESIDENCE_SPLIT: {lower bound in ns: count}},
    ahead=dict(columns, by_lower_ns={row's lower bound: {column's lower bound: count}}),
    drives={"<kind>_ns" of each of NTCP_RESIDENCE_DRIVES: histogram, longest={kind: None or dict(ns=, tick_ns=)}}),
    every count a non-negative integer, every key a bucket's lower bound (residence_bucket()), each sample
    histogram holding the samples, which the drive kinds split, each split one the samples less the unsplit,
    the ahead rows those less the ahead_unknown, and each longest drive in a bucket its kind's histogram
    counted. A record that lacks any of them is refused."""
    require(isinstance(record, dict), f"{whose}: no residence record ({record!r})")
    require(set(record) == {"rx_timestamps", "counts", "fit", "bucket_scheme", "tick_ns", "histograms", "ahead",
                            "drives"},
            f"{whose}: residence record keys {sorted(record)}")
    stamps = record["rx_timestamps"]
    require(isinstance(stamps, dict) and set(stamps) == {"supported", "queue_enabled"}
            and isinstance(stamps["supported"], bool) and stamps["queue_enabled"] in (True, False, None),
            f"{whose}: residence rx_timestamps {stamps!r}")
    counts = record["counts"]
    require(isinstance(counts, dict) and set(counts) == set(NTCP_RESIDENCE_COUNTS),
            f"{whose}: residence counts {sorted(counts) if isinstance(counts, dict) else counts!r} are not "
            f"{list(NTCP_RESIDENCE_COUNTS)}")
    require(all(isinstance(counts[n], int) and not isinstance(counts[n], bool) and counts[n] >= 0
                for n in NTCP_RESIDENCE_COUNTS), f"{whose}: residence counts {counts} are not all non-negative")
    fit = record["fit"]
    require(fit is None or (isinstance(fit, dict) and set(fit) == set(NTCP_RESIDENCE_FIT)),
            f"{whose}: residence fit {fit!r}")
    tick = record["tick_ns"]
    require(isinstance(tick, int) and not isinstance(tick, bool) and tick >= 0, f"{whose}: residence tick_ns {tick!r}")
    histograms = record["histograms"]
    require(isinstance(histograms, dict) and set(histograms) == {*NTCP_RESIDENCE_HISTOGRAMS, *NTCP_RESIDENCE_SPLIT},
            f"{whose}: residence histograms {histograms!r}")
    split = counts["samples"] - counts["unsplit"]
    require(split >= 0 and counts["stamped_in_pickup"] <= split and counts["ahead_unknown"] <= split,
            f"{whose}: residence unsplit {counts['unsplit']}, stamped_in_pickup {counts['stamped_in_pickup']} or "
            f"ahead_unknown {counts['ahead_unknown']} exceed the samples {counts['samples']}")
    require(counts["samples"] <= counts["responses"],
            f"{whose}: residence samples {counts['samples']} exceed the responses {counts['responses']}")
    parsed = {}
    for name in (*NTCP_RESIDENCE_HISTOGRAMS, *NTCP_RESIDENCE_SPLIT):
        parsed[name] = residence_histogram(histograms[name], whose, name)
        holds = counts["samples"] if name in NTCP_RESIDENCE_HISTOGRAMS else split
        require(sum(parsed[name].values()) == holds,
                f"{whose}: residence histogram {name} holds {sum(parsed[name].values())} of {holds} samples")
    require(counts["samples_flush"] + counts["samples_service"] == counts["samples"],
            f"{whose}: residence samples {counts['samples']} are not samples_flush + samples_service")
    ahead = record["ahead"]
    require(isinstance(ahead, dict) and set(ahead) == {"columns", "by_lower_ns"}
            and isinstance(ahead["by_lower_ns"], dict), f"{whose}: residence ahead {ahead!r}")
    rows = {}
    for row, columns in ahead["by_lower_ns"].items():
        require(isinstance(row, str) and row.isdigit(), f"{whose}: residence ahead row {row!r}")
        residence_bucket(int(row))
        rows[int(row)] = residence_histogram(columns, whose, f"ahead row {row}", columns=True)
        require(rows[int(row)], f"{whose}: residence ahead row {row} is empty")
    known = split - counts["ahead_unknown"]
    require(sum(sum(r.values()) for r in rows.values()) == known,
            f"{whose}: residence ahead holds {sum(sum(r.values()) for r in rows.values())} of {known} samples")
    drives = record["drives"]
    require(isinstance(drives, dict) and set(drives) == {*(f"{k}_ns" for k in NTCP_RESIDENCE_DRIVES), "longest"},
            f"{whose}: residence drives {drives!r}")
    timed = {kind: residence_histogram(drives[f"{kind}_ns"], whose, f"drives {kind}_ns")
             for kind in NTCP_RESIDENCE_DRIVES}
    longest = drives["longest"]
    require(isinstance(longest, dict) and set(longest) == set(NTCP_RESIDENCE_DRIVES),
            f"{whose}: residence longest drives {longest!r}")
    for kind, drive in longest.items():
        if drive is None:
            continue
        require(isinstance(drive, dict) and set(drive) == {"ns", "tick_ns"}
                and all(isinstance(drive[k], int) and drive[k] >= 0 for k in drive),
                f"{whose}: residence longest {kind} drive {drive!r}")
        require(residence_lower(drive["ns"]) in timed[kind],
                f"{whose}: residence longest {kind} drive of {drive['ns']} ns is in no bucket its histogram counted")
    return dict(rx_timestamps=dict(stamps), counts=dict(counts), fit=None if fit is None else dict(fit),
                histograms=parsed, ahead=rows, drives=timed, longest={k: v and dict(v) for k, v in longest.items()},
                tick_ns=tick)


def residence_quantiles(histogram):
    """{name: ns} of NTCP_RESIDENCE_QUANTILES of <histogram> ({lower bound: count}): each the upper
    bound of the bucket that holds it (at most an eighth above the value, residence_bucket()), None
    for an empty one."""
    return {name: None if lower is None else residence_bucket(lower)[1]
            for name, lower in ((name, residence_quantile_bucket(histogram, percent))
                                for name, percent in NTCP_RESIDENCE_QUANTILES)}


def residence_quantile_bucket(histogram, percent):
    """The lower bound of the bucket of <histogram> ({lower bound: count}) that holds its <percent> % quantile,
    the smallest sample with at least <percent> % of them at or below it; None for an empty one."""
    total = sum(histogram.values())
    if not total:
        return None
    rank, seen = -(-percent * total // 100), 0
    for lower in sorted(histogram):
        seen += histogram[lower]
        if seen >= rank:
            return lower
    raise AssertionError("unreachable")


def grown_histogram(old, new, whose, name):
    """<new> less <old> ({lower bound: count}), the buckets that grew; one that went back is refused."""
    grown = {lower: new.get(lower, 0) - old.get(lower, 0) for lower in sorted(set(old) | set(new))}
    require(all(v >= 0 for v in grown.values()), f"{whose}: residence histogram {name} went back")
    return {lower: count for lower, count in grown.items() if count}


def residence_growth(before, after, whose):
    """The growth of an owner's residence record <before> to <after> (residence_record()s; <whose>,
    for errors): its counts, histograms, ahead rows and drive histograms grown (a count or bucket that went back
    is refused: they only grow), their summary (residence_summary()), the fit at both ends, the window's length
    (window_ns: the growth of tick_ns, the ticks of the drives after which the owner answered each) and the longest
    drive of each kind since the owner answered <before> (<after>'s "longest", when <before> is the snapshot it
    answered last, as a window's beginning one is)."""
    counts = {name: after["counts"][name] - before["counts"][name] for name in NTCP_RESIDENCE_COUNTS}
    back = [name for name, grown in counts.items() if grown < 0]
    require(not back, f"{whose}: residence counts {back} went back")
    histograms = {name: grown_histogram(before["histograms"][name], after["histograms"][name], whose, name)
                  for name in (*NTCP_RESIDENCE_HISTOGRAMS, *NTCP_RESIDENCE_SPLIT)}
    ahead = {}
    for row in sorted(set(before["ahead"]) | set(after["ahead"])):
        grown = grown_histogram(before["ahead"].get(row, {}), after["ahead"].get(row, {}), whose, f"ahead row {row}")
        if grown:
            ahead[row] = grown
    drives = {kind: grown_histogram(before["drives"][kind], after["drives"][kind], whose, f"drives {kind}_ns")
              for kind in NTCP_RESIDENCE_DRIVES}
    window = after["tick_ns"] - before["tick_ns"]
    require(window >= 0, f"{whose}: residence tick_ns went back by {-window}")
    return residence_summary(counts, histograms, ahead, drives) | dict(
        fit=dict(begin=before["fit"], end=after["fit"]), window_ns=window, longest=after["longest"])


def ahead_summary(ahead, lower):
    """The requests served ahead (<ahead>, rows {lower-bound bucket: {count's bucket: samples}}) of all split
    samples and of those whose lower bound lies in the bucket of <lower>'s (the lower_ns histogram's) p99 or
    above (residence_quantile_bucket()): each {count's bucket: samples}, their samples and the mean of the
    columns' lower bounds (exact below 16 requests)."""
    def summed(rows):
        columns = {}
        for row in rows:
            for column, count in row.items():
                columns[column] = columns.get(column, 0) + count
        n = sum(columns.values())
        return dict(columns=dict(sorted(columns.items())), samples=n,
                    mean=sum(c * k for c, k in columns.items()) / n if n else None)
    threshold = residence_quantile_bucket(lower, NTCP_RESIDENCE_MODEL_PERCENT)
    return dict(overall=summed(ahead.values()),
                above_p99=dict(from_lower_ns=threshold,
                               **summed(r for b, r in ahead.items() if threshold is not None and b >= threshold)))


def residence_summary(counts, histograms, ahead, drives):
    """dict(counts=<counts>, histograms=<histograms>, quantiles={name: residence_quantiles()}, ahead=<ahead> rows
    with ahead_summary(), drives=<drives> histograms with their counts and quantiles)."""
    return dict(counts=counts, histograms=histograms,
                quantiles={name: residence_quantiles(h) for name, h in histograms.items()},
                ahead=dict(by_lower_ns=ahead, **ahead_summary(ahead, histograms["lower_ns"])),
                drives={kind: dict(histogram=h, count=sum(h.values()), quantiles=residence_quantiles(h))
                        for kind, h in drives.items()})


def residence_summed(rows):
    """The residence summaries <rows> (residence_summary()s of owners) summed: counts, histogram buckets, ahead
    cells and drive buckets added, the summary of the sums, and the longest drive of each kind over the rows
    that name one."""
    counts = {name: sum(row["counts"][name] for row in rows) for name in NTCP_RESIDENCE_COUNTS}
    add = lambda target, source: [target.__setitem__(k, target.get(k, 0) + v) for k, v in source.items()]
    histograms = {name: {} for name in (*NTCP_RESIDENCE_HISTOGRAMS, *NTCP_RESIDENCE_SPLIT)}
    ahead, drives = {}, {kind: {} for kind in NTCP_RESIDENCE_DRIVES}
    for row in rows:
        for name in histograms:
            add(histograms[name], row["histograms"][name])
        for lower, columns in row["ahead"]["by_lower_ns"].items():
            add(ahead.setdefault(lower, {}), columns)
        for kind in drives:
            add(drives[kind], row["drives"][kind]["histogram"])
    ordered = lambda h: dict(sorted(h.items()))
    summary = residence_summary(counts, {n: ordered(h) for n, h in histograms.items()},
                                {lower: ordered(c) for lower, c in sorted(ahead.items())},
                                {kind: ordered(h) for kind, h in drives.items()})
    named = [row["longest"] for row in rows if "longest" in row]
    if named:
        summary["longest"] = {kind: max((l[kind] for l in named if l[kind] is not None), key=lambda d: d["ns"],
                                        default=None) for kind in NTCP_RESIDENCE_DRIVES}
    return summary


def md1_wait_cdf(t, rate, service):
    """P(W <= <t>) of the M/D/1 queue's FCFS wait W, arrivals at <rate> per ns, service <service> ns (rate *
    service < 1): (1 - rho) * sum_{k=0}^{floor(t/S)} (rate * (k*S - t))^k / k! * exp(-rate * (k*S - t)) (Erlang),
    summed in decimal arithmetic precise enough for its alternating terms (each at most exp(2 * rate * t))."""
    if t < 0:
        return 0.0
    rho = rate * service
    x = rate * t
    with decimal.localcontext() as context:
        context.prec = 40 + int(2 * x / 2.302585)
        lam, s, at = Decimal(repr(rate)), Decimal(repr(service)), Decimal(repr(t))
        total, factorial = (lam * at).exp(), Decimal(1)
        for k in range(1, int(t // service) + 1):
            factorial *= k
            y = lam * (k * s - at)
            total += y ** k / factorial * (-y).exp()
        p = (1 - Decimal(repr(rho))) * total
    return min(max(float(p), 0.0), 1.0)


def md1_sojourn_cdf(t, rate, service):
    """P(T <= <t>) of the M/D/1 sojourn T = W + S (md1_wait_cdf())."""
    return md1_wait_cdf(t - service, rate, service) if t >= service else 0.0


def md1_sojourn_quantile(owners, percent):
    """The least t in ns (to 1 ns) with sum_i w_i * P(T_i <= t) >= <percent> % over <owners> [(w_i, rate per ns,
    service ns)], weights summing to 1, each queue an M/D/1 (md1_sojourn_cdf()): one owner's sojourn quantile, or
    that of the requests of several; None if any queue has rate * service >= 1."""
    require(owners and abs(sum(w for w, _, _ in owners) - 1) < 1e-9, f"M/D/1 mixture weights {owners!r}")
    if any(rate * service >= 1 for _, rate, service in owners):
        return None
    q = percent / 100
    cdf = lambda t: sum(w * md1_sojourn_cdf(t, rate, service) for w, rate, service in owners)
    low = min(service for _, _, service in owners)
    if cdf(low) >= q:
        return low
    high = 2 * max(service for _, _, service in owners)
    while cdf(high) < q:
        low, high = high, high * 2
    while high - low > 1:
        middle = (low + high) / 2
        low, high = (middle, high) if cdf(middle) < q else (low, middle)
    return math.ceil(high)


def queueing(requests, work_ns, window_ns, quantiles):
    """An owner's queueing over a window (NTCP_RESIDENCE_MODEL): its <requests> (responses), <work_ns> (run_ns
    less spin_ns) and <window_ns>, the service time S = work / requests, the arrival rate per second, rho = work /
    window, the M/D/1 sojourn p99 at that rate and S (md1_sojourn_quantile()) and beside it the measured lower and
    upper bounds' p99 (<quantiles>: residence_quantiles() of lower_ns and upper_ns, bucket upper bounds) and the
    lower p99 over the model's. None where unknown (no request, an empty window, rho >= 1)."""
    service = work_ns / requests if requests and work_ns is not None else None
    rate = requests / window_ns if window_ns else None
    model = (md1_sojourn_quantile([(1.0, rate, service)], NTCP_RESIDENCE_MODEL_PERCENT)
             if service and rate else None)
    measured = quantiles["lower_ns"]["p99_ns"]
    return dict(requests=requests, work_ns=work_ns, window_ns=window_ns, service_ns=service,
                rate_per_second=None if rate is None else rate * 1e9,
                rho=work_ns / window_ns if window_ns and work_ns is not None else None,
                model_p99_ns=model, lower_p99_ns=measured, upper_p99_ns=quantiles["upper_ns"]["p99_ns"],
                lower_over_model=measured / model if measured and model else None)


def queueing_summed(owners, quantiles):
    """The owners' queueing() rows <owners> together: their requests, work and the M/D/1 p99 of all their
    requests (each owner's queue weighted by its requests: md1_sojourn_quantile()) beside the summed record's
    measured p99s (<quantiles>); None where any owner's is unknown."""
    known = all(o["service_ns"] and o["rate_per_second"] for o in owners)
    total = sum(o["requests"] for o in owners)
    queues = [(o["requests"] / total, o["rate_per_second"] / 1e9, o["service_ns"]) for o in owners] if total else []
    model = md1_sojourn_quantile(queues, NTCP_RESIDENCE_MODEL_PERCENT) if known and total else None
    measured = quantiles["lower_ns"]["p99_ns"]
    return dict(requests=total, work_ns=sum(o["work_ns"] for o in owners) if known else None, model_p99_ns=model,
                lower_p99_ns=measured, upper_p99_ns=quantiles["upper_ns"]["p99_ns"],
                lower_over_model=measured / model if measured and model else None)


def residence_of_status(status, token):
    """What the owners of a stopped server's <status> recorded of their residence in their snapshots
    answering <token> (residence_record()): dict(diagnostic=NTCP_OWNER_RESIDENCE, owners={owner:
    residence_summary() and rx_timestamps, fit, longest and tick_ns}, summed=residence_summed()); None without an
    answer."""
    owners = {}
    for member in owners_of(status):
        snapshot = member["snapshot"]
        if token is None or not snapshot or snapshot["token"] != token:
            continue
        record = residence_record(snapshot["shim"].get("residence"), f"ntcp owner {member['owner']}'s snapshot")
        owners[str(member["owner"])] = residence_summary(record["counts"], record["histograms"], record["ahead"],
                                                         record["drives"]) \
            | dict(rx_timestamps=record["rx_timestamps"], fit=record["fit"], longest=record["longest"],
                   tick_ns=record["tick_ns"])
    if not owners:
        return None
    return dict(diagnostic=NTCP_OWNER_RESIDENCE, owners=owners, summed=residence_summed(list(owners.values())))


def residence_problems(status, token, residence):
    """status_problems()'s of the residence diagnostic (<residence>: the configuration's)."""
    problems = []
    settings = status.get("residence")
    if not residence:
        named = [f"ntcp owner {m['owner']}" for m in owners_of(status) for shim in (m["shim"], (m["snapshot"] or {})
                 .get("shim")) if shim and "residence" in shim]
        if settings is not None or named:
            problems.append(f"ntcp's status holds a residence record ({', '.join(sorted(set(named))) or 'header'}), "
                            "the configuration names none")
        return problems
    if not (isinstance(settings, dict) and set(settings) == set(NTCP_RESIDENCE_SETTINGS)):
        problems.append(f"ntcp's status names residence settings {settings!r}, not {list(NTCP_RESIDENCE_SETTINGS)}")
    for member in owners_of(status):
        owner = f"ntcp owner {member['owner']}"
        if member["shim"] is not None and "residence" not in member["shim"]:
            problems.append(f"{owner}: its final shim counts hold no residence record")
        snapshot = member["snapshot"]
        if token is None or snapshot is None or snapshot["token"] != token:
            continue
        record = residence_record(snapshot["shim"].get("residence"), f"{owner}'s snapshot")
        if not record["rx_timestamps"]["supported"]:
            problems.append(f"{owner}: its queue does not support RX timestamps")
        if record["counts"]["clock_errors"]:
            problems.append(f"{owner}: {record['counts']['clock_errors']} device clock reads failed")
    summed = residence_of_status(status, token)
    if summed is not None and not summed["summed"]["counts"]["samples"]:
        problems.append(f"the {NTCP_OWNER_RESIDENCE} diagnostic recorded no sample")
    return problems


def status_problems(status, token, lcores=NTCP_LCORES, residence=False, autocorking=NTCP_AUTOCORKING):
    """Problems of a stopped server's <status>, whose owners were asked for a
    counter snapshot with <token> (None: never asked) before it was stopped and
    whose configuration named the EAL lcores <lcores> (Native.lcores), no memory_bytes (configure()), and the
    residence diagnostic if <residence> (Native.residence), and whether its pushes autocork, <autocorking>
    (Native.autocorking):
    a status that names other lcores, another autocorking or a
    memory_bytes (a test's cap, not ntcp's own limit), or a flush mode (a shim from before the
    hybrid flush's retirement, which deferred writes), a residence record
    (header or shim counts) where the configuration named none or none where it
    named one, and of a residence one an owner whose queue does not support RX
    timestamps or whose device clock reads failed, and owners that recorded no
    sample in their snapshots, an owner that does not autocork whose
    snapshot counts autocorked pushes, an
    owner that did not finish, or did not answer, and, in its snapshot, handoffs
    dropped, SYNs dropped beyond the share's redirected flows (redirects_dropped),
    writes that took fewer bytes than offered, or none, because ntcp's buffer
    budget refused their send storage (memory_throttled_writes, ntcp 3a78553),
    opens it refused for memory (memory_refused_opens, ntcp e1664ba),
    what a listener dropped for lack of room (listen_drops: SYNs its full SYN
    queue, a connection slot or the buffer budget refused, and listen_overflows)
    and calls the shim refused for room (EMFILE, ENOMEM, EADDRNOTAVAIL), and owners
    that disagree on their group's memory pressure (group_counters()): any of them
    invalidates the case. listen_overflows alone, the SYNs and handshakes' last
    ACKs a full accept queue dropped (ntcp e5f309e: the child stays half-open and
    completes on the peer's next ACK), is only recorded; each is also in
    listen_drops. The retransmission counters
    (LOSS_COUNTERS), the checksum counters (CHECKSUM_COUNTERS) and the discards by reason (DROP_COUNTERS) are
    only recorded. The snapshot is taken while
    every owner runs: the counters at stop (status["members"][i]["counters"])
    also count the server's shutdown, when an owner may drop or never take in
    the packets handed to an owner that already stopped, and are only recorded, as
    are the shim counts (shim_counts())."""
    problems = tso_problems(status)
    if "flush" in status:
        problems.append(f"ntcp's status names flush mode {status['flush']!r}: a shim from before the hybrid "
                        "flush's retirement")
    if status.get("lcores") != lcores:
        problems.append(f"ntcp's status names EAL lcores {status.get('lcores')!r}, the configuration {lcores!r}")
    if status.get("autocorking") is not autocorking:
        problems.append(f"ntcp's status names autocorking {status.get('autocorking')!r}, the configuration "
                        f"{autocorking!r}")
    if status.get("memory_bytes") is not None:
        problems.append(f"ntcp's status names memory_bytes {status.get('memory_bytes')!r}, the configuration "
                        "none (ntcp works its buffer memory out)")
    problems += residence_problems(status, token, residence)
    for member in owners_of(status):
        owner = f"ntcp owner {member['owner']}"
        if member["state"] != "finished" or member["counters"] is None or member["refusals"] is None:
            problems.append(f"{owner} did not finish ({member['state']}): no counters")
        snapshot = member["snapshot"]
        if token is None or snapshot is None or snapshot["token"] != token:
            problems.append(f"{owner} did not answer the counter snapshot")
            continue
        counters, refusals = snapshot["counters"], snapshot["refusals"]
        missing = [name for name in (*LIMITED_COUNTERS, *LOSS_COUNTERS, *CHECKSUM_COUNTERS, *DROP_COUNTERS,
                                     *DEVIATION_COUNTERS, *GROUP_COUNTERS, *AUTOCORK_COUNTERS,
                                     *RECEIVE_MEMORY_COUNTERS, *RX_FRAME_COUNTERS, *ICMP_COUNTERS)
                   if name not in counters]
        require(not missing, f"{owner}: the counter snapshot has no {missing}")
        for name in LIMITED_COUNTERS:
            if counters[name]:
                problems.append(f"{owner}: {name} = {counters[name]}")
        for name, count in sorted(refusals.items()):
            if count:
                problems.append(f"{owner}: {count} calls refused with {name.upper()}")
        if not autocorking and counters["autocorked"]:
            problems.append(f"{owner}: {counters['autocorked']} pushes autocorked with autocorking off")
    problems += group_counters(answered(status, token), "the counter snapshot")[1]
    return problems


# ntcp counters that, above zero, invalidate the case (or, grown in a measured
# window, its point): handoffs dropped, SYNs of an owner's share dropped because
# redirected_flows of them were held by other owners (ntcp 46ce18d), what a
# listener dropped for room (listen_drops, listen_overflows included; that one
# alone is only recorded), writes the buffer budget throttled
# (memory_throttled_writes, ntcp 3a78553: partial or EAGAIN for want of memory,
# not of send buffer) and opens it refused (memory_refused_opens, ntcp e1664ba):
# the owners' memory, not the client's pace, limited the case.
LIMITED_COUNTERS = ("handoffs_dropped", "redirects_dropped", "listen_drops", "memory_throttled_writes",
                    "memory_refused_opens")
# ntcp's loss and retransmission counters (ntcp 374013c, after Linux's MIB),
# cumulative per owner: only recorded.
LOSS_COUNTERS = ("retransmitted_segments", "timeout_retransmitted_segments", "timeouts",
                 "reno_failures", "sack_failures", "reno_recovery_failures", "sack_recovery_failures", "loss_failures",
                 "loss_probes", "loss_probe_recoveries", "sack_recoveries", "reno_recoveries", "dsack_received")
# ntcp's checksum counters (ntcp 7a7316f, after Linux's MIBs), cumulative per owner and each also in
# discarded: segments discarded for a wrong TCP checksum (Tcp InCsumErrors) and arriving IPv4 packets and
# fragments discarded for an error in their header (Ip InHdrErrors). Only recorded: in the case
# (checksum_offload()) and per measured window as each owner's growth (tests/guest/agent/observe.py
# NtcpCounters); never a problem or a deviation.
CHECKSUM_COUNTERS = ("tcp_checksum_errors", "ip_header_errors")
# ntcp's autocorking counts (ntcp aa41627, after Linux's MIB), cumulative per owner: the pushes that began holding a
# connection's small write while its last data frame was still in the device (autocorked, Linux's TCPAutoCorking) and
# the TCP segments the backend took less retransmissions (out_segments, Linux's Tcp OutSegs). Only recorded: per
# measured window as each owner's growth and their sum, autocorked per out segment beside a linux case's
# TcpExtTCPAutoCorking / TcpOutSegs (tests/guest/agent/observe.py NtcpCounters, autocorking()); never a problem or a
# deviation.
AUTOCORK_COUNTERS = ("autocorked", "out_segments")
# ntcp's receive memory counts (ntcp 239fc292, n0bw stage 1, after Linux's TcpExt MIB), cumulative per owner and each
# the owner's own: prunes started because a segment found its connection's receive memory past its limit or the
# budget without room (prune_called, PruneCalled), prunes that could not bring the queue within its limit
# (rcv_pruned, RcvPruned), prunes that dropped out-of-order data and reset SACK (ofo_pruned, OfoPruned; those
# frames are drops' TCP_OFO_QUEUE_PRUNE), received frames freed by copying them into 4 KiB frames (rcv_collapsed,
# TCPRcvCollapsed), and in-order and out-of-order segments refused for memory (rcv_queue_drops, TCPRcvQDrop;
# ofo_drops, TCPOFODrop; both drops' PROTO_MEM). Only recorded: per measured window as each owner's growth and their
# sum (tests/guest/agent/observe.py NtcpCounters, receive_memory()); never a problem or a deviation.
RECEIVE_MEMORY_COUNTERS = ("prune_called", "rcv_pruned", "ofo_pruned", "rcv_collapsed", "rcv_queue_drops",
                           "ofo_drops")
# Each owner's received frames (since ntcp 26a5e79a). rx_frames_held is the number of frames from its DPDK queue's
# pool that ntcp holds by reference. rx_frames_copied is cumulative and can include arrivals that needed no copy
# (see stacks/ntcp/src/status.rs). NtcpCounters in tests/guest/agent/observe.py records the level at both boundaries
# and the growth of the count per owner and in total. Positive growth is flagged for observation only.
RX_FRAME_COUNTERS = ("rx_frames_held", "rx_frames_copied")
# ntcp's ICMP output counts (ntcp 401e56c4: Network::icmp_counters, the ICMP messages an owner's Network originates
# within Linux's rate limits), cumulative per owner and each the owner's own: Echo Replies and errors queued
# (icmp_echo_replies, icmp_errors), messages not queued for a full queue or a message past a slot (icmp_dropped), Echo
# Requests not answered for an unauthorized reversed source route (icmp_unauthorized_routes), queued messages
# discarded at the drain (icmp_unsent) and messages the rate limits refused (icmp_rate_limited_global and
# icmp_rate_limited_host, Linux's Icmp RateLimitGlobal and RateLimitHost). Recorded per measured window as each
# owner's growth and their sum (tests/guest/agent/observe.py NtcpCounters, icmp()). Each of ICMP_DEVIATION_COUNTERS, a
# message the owner did not send, above zero is a deviation of the case (status_deviations()) and, grown in a
# measured window, of the window; none is a problem.
ICMP_COUNTERS = ("icmp_echo_replies", "icmp_errors", "icmp_dropped", "icmp_unauthorized_routes", "icmp_unsent",
                 "icmp_rate_limited_global", "icmp_rate_limited_host")
ICMP_DEVIATION_COUNTERS = ("icmp_dropped", "icmp_unauthorized_routes", "icmp_unsent", "icmp_rate_limited_global",
                           "icmp_rate_limited_host")
# ntcp's discards by reason (ntcp fb2ae25: ntcp::DropReason, after Linux's enum skb_drop_reason): every owner's
# counters, a snapshot's and the final ones, hold "drops", {reason: count} with one count per reason under its
# Linux SKB_DROP_REASON_* name without the prefix (NTCP_DROP_REASONS, ntcp's DropReason::ALL order), each only
# growing, and "drop_events_lost", the discards ntcp's opt-in per-discard feed had no room to report (the shim
# never enables the feed). Only recorded: in the case (drop_counts()) and per measured window as each owner's
# growth and their sum (tests/guest/agent/observe.py NtcpCounters); never a problem or a deviation. Knot's churn
# judges two reasons of its own (tests/benchmarks/knot/guest.py CHURN_FLAT_DROPS). Since ntcp 6579535, IPV6DISABLED
# (Linux's ip6_rcv_core with disable_ipv6: an IPv6 packet at a port that receives only IPv4) follows IP_NOPROTO.
# Since ntcp 239fc292: IPV6_NDISC_IGNORED (bf37551, an ND or MLD message ntcp does not process, Linux's
# ndisc_rcv/igmp6 ignoring it; ICMP_INVALID before) follows ICMP_INVALID, and PROTO_MEM (an in-order or out-of-order
# segment refused for receive memory, Linux's TCPRcvQDrop/TCPOFODrop with SKB_DROP_REASON_PROTO_MEM) and
# TCP_OFO_QUEUE_PRUNE (out-of-order data a prune dropped, Linux's tcp_prune_ofo_queue) follow TCP_OFOMERGE. Since
# ntcp f51c6a52: FAST_PATH_SYNC_PENDING (a segment on the cold path for a connection parked for its fast-to-cold
# sync, left for the peer to retransmit) and FAST_PATH_RX_REWIND (a connection aborted at that sync, which would
# have moved RCV.NXT back) follow INVALID_METADATA. Since ntcp 76a6f567: FAST_PATH_FLIGHT_MISMATCH (a connection
# aborted at that sync, as its flights contradict the sequence state) follows FAST_PATH_RX_REWIND: 70.
DROP_COUNTERS = ("drops", "drop_events_lost")
NTCP_DROP_REASONS = (
    "NOT_SPECIFIED", "DEV_HDR", "OTHERHOST", "UNHANDLED_PROTO", "PKT_TOO_SMALL", "PKT_TOO_BIG", "CPU_BACKLOG",
    "SOCKET_BACKLOG", "REDIRECT_TABLE_FULL", "ARP_INVALID", "IP_CSUM", "IP_INHDR", "IP_INADDRERRORS",
    "IP_INVALID_SOURCE", "IP_INVALID_DEST", "IP_NOPROTO", "IPV6DISABLED", "IPV6_BAD_EXTHDR",
    "IP_SOURCE_ROUTE_REFUSED", "ADDRESS_POLICY", "FRAG_REASM_TIMEOUT", "DUP_FRAG", "FRAG_INVALID", "FRAG_REASM_CAPACITY",
    "FRAG_UNSUPPORTED", "ICMP_CSUM", "ICMP_INVALID", "IPV6_NDISC_IGNORED", "ICMP_SOURCE_QUENCH", "ICMP_NO_SOCKET", "ICMP_OUT_OF_WINDOW",
    "ICMP_OUTPUT_DROPPED", "UDP_CSUM", "SOCKET_RCVBUFF", "TCP_CSUM", "NO_SOCKET", "TCP_INVALID_OPTION", "TCP_FLAGS",
    "TCP_CLOSE", "TCP_RESET", "TCP_INVALID_SYN", "TCP_OLD_SEQUENCE", "TCP_INVALID_SEQUENCE",
    "TCP_INVALID_ACK_SEQUENCE", "TCP_TOO_OLD_ACK", "TCP_ACK_UNSENT_DATA", "TCP_RFC7323_PAWS", "TCP_RFC7323_TW_PAWS",
    "TCP_MISSING_TIMESTAMP", "TCP_LISTEN_OVERFLOW", "TCP_SYN_QUEUE_OVERFLOW", "TCP_CONNECTION_LIMIT",
    "MEMORY_REFUSED", "TCP_ZEROWINDOW", "TCP_OVERWINDOW", "TCP_OLD_DATA", "TCP_OFOMERGE", "PROTO_MEM", "TCP_OFO_QUEUE_PRUNE", "TCP_ABORT_ON_DATA",
    "INVALID_METADATA", "FAST_PATH_SYNC_PENDING", "FAST_PATH_RX_REWIND", "FAST_PATH_FLIGHT_MISMATCH", "IP_OUTNOROUTES",
    "BACKEND_REFUSED", "NEIGH_FAILED", "NEIGH_QUEUEFULL", "STALE_EGRESS", "SOCKET_CLOSE")
# Since ntcp 5d36da54 the shim's counters, a snapshot's and the final ones, hold "fast_path", the owner's fast
# path state and counts (stacks/ntcp/src/status.rs: booleans, levels and per-reason objects, not counts). Only in
# the status file: left out of each measured window's counter growth (tests/guest/agent/observe.py NtcpCounters).
FAST_PATH_COUNTERS = ("fast_path",)
# The packet buffers an ntcp server's port ran short of (ntcp 814c331, ntcp_io::DeviceCounters), none of them a
# discard (not in drops or discarded). rx_nombuf (receive buffer allocation failures, DPDK rx_nombuf) and rx_missed
# (packets the device dropped with no receive buffer posted, DPDK imissed) are the port's: since
# ntcp-mux-status-v4 in no owner's counters but once in the status's port.since_start.snapshot, read by the
# status writer with the snapshot answers of its "token" (port_snapshot()), never summed. tx_nombuf counts each
# owner's own transmit attempts that found its queue's pool empty (also in backend_backpressure), in its counters,
# summed over the owners. Only recorded: in the case (snapshot_shortages() of the counter snapshot) and per
# measured window (tests/guest/agent/observe.py NtcpCounters, port_growth()); never a problem or a deviation.
PORT_BUFFER_COUNTERS = ("rx_nombuf", "rx_missed")
# Since ntcp 6ca0f79a (ntcp-mux-status-v5) a port may not measure rx_missed (ntcp_io::Measurement::Unmeasured: an
# mlx5 port started without its DevX q-counter, which CloudLab xl170's ConnectX-4 Lx firmware refuses): its read
# then has rx_missed null and RX_MISSED_UNMEASURED, ntcp's reason, never 0 or the kernel's sysfs count. Every record
# keeps both, so that no report reads an unmeasured rx_missed as 0 or as no loss.
RX_MISSED_UNMEASURED = "rx_missed_unmeasured"
OWNER_BUFFER_COUNTERS = ("tx_nombuf",)
# What an ntcp owner's counter "discarded" counts since ntcp fb2ae25: drops.total(), every frame, datagram and
# segment discarded, received or to be sent, and segments a connection answered but did not take; before, only
# received ones. Every record of ntcp counters names it (a case's "discarded_definition", a window's), so that no
# report compares the counter with an earlier shim's narrower count.
DISCARDED_DEFINITION = "drops.total"


# ntcp counters that, above zero, are a deviation of the case from the stack's
# ideal behaviour but do not invalidate it: time_wait_overflows counts released
# connections closed without TIME-WAIT because ntcp already kept its
# max_time_wait records (Linux's TCPTimeWaitOverflow, which Linux counts and
# lives with as well); memory_refused_growths, storage growths refused (by the
# cap, pressure or the allocator; ntcp e1664ba), an owner's own; and
# ledger_split_refusals, SACK splits of a RACK ledger entry refused (ntcp dda568b,
# Linux's TCPWQUEUETOOBIG: the entry stays whole and that SACK block informs no
# loss), an owner's own.
DEVIATION_COUNTERS = ("time_wait_overflows", "memory_refused_growths", "ledger_split_refusals")
# ntcp's counters of the owners' shared buffer memory (ntcp c703dfa), the same in every owner: under
# pressure now, entries into pressure (Linux's TCPMemoryPressures) and the time in it. Read once
# (group_counters()), never summed.
GROUP_COUNTERS = ("memory_pressure", "memory_pressures", "memory_pressure_us")
# ntcp's memory counters that are each owner's own, summed over the owners (buffer_bytes, the bytes an owner
# charged now, a level).
MEMBER_MEMORY_COUNTERS = ("buffer_bytes", "memory_throttled_writes", "memory_refused_opens", "memory_refused_growths",
                          "ledger_split_refusals")
# The counters that, above zero, show the owners were constrained by their memory without a write or open
# refused for it: an owner's refused growths and refused ledger splits, and the group's entries into
# pressure. A deviation of the case (status_deviations()) and of a measured window, whose point they mark
# memory_constrained (tests/guest/agent/observe.py); none invalidates it.
MEMORY_CONSTRAINED = ("memory_refused_growths", "ledger_split_refusals", "memory_pressures")


def status_deviations(status, token):
    """The deviations of a stopped server's <status>, recorded with the case but
    no problem: one dict(stack="ntcp", owner=, counter=, value=) per owner and
    DEVIATION_COUNTERS or ICMP_DEVIATION_COUNTERS counter above zero in its snapshot answering <token>,
    one dict(stack="ntcp", scope="group", counter="memory_pressures", value=) if
    the owners' group entered memory pressure, and one dict(stack="ntcp",
    kind=SCALING_RATIO_DEVIATION, sockets=, why=) if its owners locked a receive
    buffer (SO_RCVBUF). Owners without a snapshot have none (status_problems()
    fails them)."""
    counters = answered(status, token)
    deviations = [dict(stack="ntcp", owner=owner, counter=name, value=found[name])
                  for owner, found in counters.items() for name in (*DEVIATION_COUNTERS, *ICMP_DEVIATION_COUNTERS)
                  if found[name]]
    group = group_counters(counters, "the counter snapshot")[0]
    if group and group["memory_pressures"]:
        deviations.append(dict(stack="ntcp", scope="group", counter="memory_pressures",
                               value=group["memory_pressures"]))
    locked = sum(receive_buffer_locks(status, token).values())
    if locked:
        deviations.append(dict(stack="ntcp", kind=SCALING_RATIO_DEVIATION, sockets=locked,
                               why="Linux resets window_clamp from the scaling ratio it measures from the first "
                                   "segment larger than rcv_mss, also under SO_RCVBUF's lock (net/ipv4/tcp_input.c:"
                                   "255-287); ntcp keeps the default ratio, 128 of 256 (include/net/tcp.h:1784-1813, "
                                   "1828)"))
    return deviations


def tso(status):
    """Whether the server of <status> segmented TCP (TSO): dict(requested=, active=,
    owners={owner: bool or None}). requested and active are the status header's
    "tso": whether the shim asked its port for it (DPDK does) and whether the port
    took it (ntcp's Port::tcp_segmentation; a device without the offloads starts
    without). owners tells whether each owner's queue offered it to ntcp, None
    for an owner that never started. The aggregates sent and refused are in the
    owners' counters (segmented, segmentation_refused)."""
    owners = {str(m["owner"]): None if m["max_buffer_bytes"] is None else m["tcp_segmentation"] is not None
              for m in owners_of(status)}
    return dict(requested=status["tso"]["requested"], active=status["tso"]["active"], owners=owners)


def checksum_offload(status, token):
    """The TCP checksum offload of the server of <status> (a shim at ntcp cdcd692 or later) and what its
    owners counted against it: dict(requested=, rx=, tx=, owners={owner: {counter: value} or None}). requested,
    rx and tx are the status header's "checksum_offload": whether the shim asked its port for it (DPDK does)
    and whether the port verifies received TCP checksums (rx: ntcp trusts the device's good verdict and
    verifies the rest in software) and completes transmitted ones (tx), ntcp's Port::rx_checksum and
    Port::tx_checksum. owners holds each owner's CHECKSUM_COUNTERS in its snapshot answering <token>, None for
    an owner without one. Only recorded. Raises StackError for a status without them (a shim before
    cdcd692)."""
    offload = status.get("checksum_offload")
    require(isinstance(offload, dict) and set(offload) == {"requested", "rx", "tx"}
            and all(isinstance(offload[k], bool) for k in offload),
            f"the ntcp status names no checksum_offload {{requested, rx, tx}} ({offload!r}; a shim before ntcp "
            f"cdcd692)")
    counters = answered(status, token)
    owners = {}
    for member in owners_of(status):
        found = counters.get(member["owner"])
        if found is not None:
            missing = [name for name in CHECKSUM_COUNTERS if name not in found]
            require(not missing, f"ntcp owner {member['owner']}: the counter snapshot has no {missing}")
        owners[str(member["owner"])] = None if found is None else {name: found[name] for name in CHECKSUM_COUNTERS}
    return dict(offload, owners=owners)


def drops_of(counters, whose):
    """The discards by reason in the ntcp counters <counters> of <whose> (an owner's snapshot or final ones):
    ({reason: count} in NTCP_DROP_REASONS order, drop_events_lost). Raises StackError unless "drops" names exactly
    NTCP_DROP_REASONS, each a count, and they sum to "discarded" (ntcp's Counters::discarded is drops.total())."""
    found, lost = counters.get("drops"), counters.get("drop_events_lost")
    named = isinstance(found, dict) and set(found) == set(NTCP_DROP_REASONS)
    require(named and all(type(count) is int and count >= 0 for count in found.values()),
            f"{whose}: drops does not name ntcp's {len(NTCP_DROP_REASONS)} drop reasons, each a count "
            f"({sorted(set(found) ^ set(NTCP_DROP_REASONS)) if isinstance(found, dict) and not named else found!r})")
    require(type(lost) is int and lost >= 0, f"{whose}: drop_events_lost is no count ({lost!r})")
    total = sum(found.values())
    require(total == counters.get("discarded"),
            f"{whose}: the drops sum to {total}, discarded is {counters.get('discarded')!r}")
    return {reason: found[reason] for reason in NTCP_DROP_REASONS}, lost


def mbufs_per_queue(status):
    """The mbufs of each port queue's pool the shim of <status> started its port with (the status header's
    "mbufs_per_queue", ntcp's PortConfig::mbufs_per_queue: 16383 by default since ntcp 814c331, about 40 MB of
    hugepages a queue), None on the loopback link. Raises StackError for a status without it (a shim before ntcp
    814c331) or a value that is no positive count."""
    require("mbufs_per_queue" in status,
            "the ntcp status names no mbufs_per_queue (a shim before ntcp 814c331)")
    value = status["mbufs_per_queue"]
    require(value is None or (type(value) is int and value > 0),
            f"the ntcp status's mbufs_per_queue {value!r} is no count of mbufs")
    return value


def rx_frame_budgets(status):
    """Each owner's frame budget F the shim of <status> started it with (its member's "rx_frame_budget", since ntcp
    26a5e79a: how many received frames its Network may hold by reference, ntcp's PacketIo::rx_frame_budget of its
    DPDK queue, F = mbufs_per_queue - rx_desc - 2 x tx_desc - 1.5 x cache x queues), {owner: F}; None for an owner
    that never started and for every owner on the loopback link (mbufs_per_queue None), whose frames are copied.
    Raises StackError for a status without it (a shim before ntcp 26a5e79a), for a started owner on a DPDK port
    without a positive F (with none, every arrival is copied; the shim refuses to start such an owner) and for one on
    the loopback link with one."""
    dpdk = mbufs_per_queue(status) is not None
    budgets = {}
    for member in owners_of(status):
        owner = f"ntcp owner {member['owner']}"
        require("rx_frame_budget" in member,
                f"{owner}: the status names no rx_frame_budget (a shim before ntcp 26a5e79a)")
        frames = member["rx_frame_budget"]
        if dpdk and member["max_buffer_bytes"] is not None:
            require(type(frames) is int and frames > 0,
                    f"{owner}: rx_frame_budget {frames!r} on a DPDK port: ntcp holds no received frame, every "
                    f"arrival is copied")
        else:
            require(frames is None, f"{owner}: rx_frame_budget {frames!r} "
                                    f"{'on the loopback link' if not dpdk else 'before it started'}")
        budgets[str(member["owner"])] = frames
    return budgets


# The owners' timer wheel a shim names (ntcp's EndpointConfig::timer_wheel, stacks/ntcp/src/lib.rs TIMER_WHEEL):
# the preset and the geometry ntcp resolved it to in the owners' nanosecond timebase.
NTCP_TIMER_WHEEL_KEYS = ("preset", "tick_ns", "slots", "levels", "coverage_ns")


def timer_wheel(status):
    """The owners' timer wheel the shim of <status> configured (the status header's "timer_wheel", since ntcp
    2ebe2dd): dict(preset=, tick_ns=, slots=, levels=, coverage_ns=). Raises StackError for a status without it
    (a shim before ntcp 2ebe2dd) or one that is malformed."""
    require("timer_wheel" in status, "the ntcp status names no timer_wheel (a shim before ntcp 2ebe2dd)")
    wheel = status["timer_wheel"]
    require(isinstance(wheel, dict) and set(wheel) == set(NTCP_TIMER_WHEEL_KEYS)
            and isinstance(wheel["preset"], str) and wheel["preset"]
            and all(type(wheel[k]) is int and wheel[k] > 0 for k in NTCP_TIMER_WHEEL_KEYS[1:]),
            f"the ntcp status's timer_wheel {wheel!r} is not {list(NTCP_TIMER_WHEEL_KEYS)} with a name and counts")
    return {key: wheel[key] for key in NTCP_TIMER_WHEEL_KEYS}


def valid_rx_missed_reason(reason):
    return type(reason) is str and bool(reason) and reason == reason.strip()


def port_snapshot(status, token, whose):
    """The port's PORT_BUFFER_COUNTERS in <status> as the status writer read them with the snapshot answers of
    <token> (port.since_start.snapshot, whose "token" names that request; <whose> names it in errors):
    {name: count}, and where the port does not measure rx_missed, rx_missed None and RX_MISSED_UNMEASURED its
    reason. Raises StackError for a status without a port (the loopback link), a read for another request, one
    without a count (a port without device counters, ErrorKind::Unsupported), or an rx_missed neither a count nor
    null with a reason."""
    port = status.get("port")
    require(isinstance(port, dict), f"{whose}: the ntcp status names no port ({port!r}: the loopback link)")
    read = port["since_start"]["snapshot"]
    require(isinstance(read, dict) and read.get("token") == token,
            f"{whose}: the port's device counters were not read for {token!r} ({read!r})")
    missing = [n for n in PORT_BUFFER_COUNTERS if type(read.get(n)) is not int and not (n == "rx_missed" and
                                                                                      n in read and read[n] is None)]
    require(not missing, f"{whose}: the port's read for {token!r} has no count {missing} (a port without device "
                         f"counters)")
    unmeasured = read.get(RX_MISSED_UNMEASURED)
    require(unmeasured is None if read["rx_missed"] is not None else valid_rx_missed_reason(unmeasured),
            f"{whose}: the port's read for {token!r} has rx_missed {read['rx_missed']!r} with "
            f"{RX_MISSED_UNMEASURED} {unmeasured!r}: a count has no reason, an unmeasured one needs one")
    found = {n: read[n] for n in PORT_BUFFER_COUNTERS}
    return found if unmeasured is None else dict(found, **{RX_MISSED_UNMEASURED: unmeasured})


def port_growth(before, after, whose, problems):
    """The growth of the port's PORT_BUFFER_COUNTERS from <before> to <after> (port_snapshot()'s at a window's
    edges; <whose> names them in problems): {name: growth}, a count that went back a problem. An rx_missed
    unmeasured at both edges grows by None with RX_MISSED_UNMEASURED its reason at the end; one measured at only
    one edge is a problem and grows by None, its reason saying so."""
    grown = {}
    for name in PORT_BUFFER_COUNTERS:
        old, new = before[name], after[name]
        if old is not None and new is not None:
            grown[name] = new - old
            if grown[name] < 0:
                problems.append(f"{whose} {name} went back by {-grown[name]}")
    if "rx_missed" in grown:
        return grown
    grown["rx_missed"] = None
    if before["rx_missed"] is None and after["rx_missed"] is None:
        grown[RX_MISSED_UNMEASURED] = after[RX_MISSED_UNMEASURED]
        return grown
    edge, reason = (("end", after[RX_MISSED_UNMEASURED]) if after["rx_missed"] is None
                    else ("beginning", before[RX_MISSED_UNMEASURED]))
    grown[RX_MISSED_UNMEASURED] = f"measured at only one edge of the window, not at its {edge}: {reason}"
    problems.append(f"{whose} rx_missed was measured at only one edge of the window, not at its {edge} "
                    f"({reason})")
    return grown


def buffer_shortages(port, counters, whose):
    """The packet buffer shortages of <port> ({PORT_BUFFER_COUNTERS}, port_snapshot()'s or their growth over a
    window, port_growth()'s, either with RX_MISSED_UNMEASURED where rx_missed is None) and <counters> ({owner: ntcp counters}, a snapshot's or their growth over a window; <whose> names
    them in errors): dict(port={PORT_BUFFER_COUNTERS}, owners={owner: {OWNER_BUFFER_COUNTERS}}, tx_nombuf= their
    sum). None without counters. Raises StackError for an owner whose counters lack one or hold no count (a shim
    before ntcp 814c331)."""
    if not counters:
        return None
    for owner, found in counters.items():
        missing = [n for n in OWNER_BUFFER_COUNTERS if type(found.get(n)) is not int]
        require(not missing, f"{whose}: ntcp owner {owner}'s counters have no count {missing} (a shim before ntcp "
                             f"814c331)")
    owners = {str(owner): {n: counters[owner][n] for n in OWNER_BUFFER_COUNTERS} for owner in sorted(counters)}
    return dict(port={n: port[n] for n in (*PORT_BUFFER_COUNTERS, RX_MISSED_UNMEASURED) if n in port},
                owners=owners, tx_nombuf=sum(row["tx_nombuf"] for row in owners.values()))


def snapshot_shortages(status, token, whose):
    """buffer_shortages() of the snapshot of <status> answering <token>: the port's read with it
    (port_snapshot()) and the owners' counters that answer it (answered()). None without an answer."""
    counters = answered(status, token)
    if not counters:
        return None
    return buffer_shortages(port_snapshot(status, token, whose), counters, whose)


def drop_record(reasons, lost):
    """The record of discards by reason <reasons> ({reason: count}) and the feed's lost events <lost>:
    dict(reasons= the reasons of a count other than 0, in NTCP_DROP_REASONS order, total=, events_lost=)."""
    return dict(reasons={reason: count for reason, count in reasons.items() if count}, total=sum(reasons.values()),
                events_lost=lost)


def drop_growth(before, after, whose, notes):
    """The growth of the discards by reason of <whose> from its ntcp counters <before> to <after> (drops_of()), a
    drop_record(). Only recorded: a count that went back is a note of <notes>, never a problem."""
    (old, old_lost), (new, new_lost) = (drops_of(counters, f"{whose}'s {phase} counters")
                                        for phase, counters in (("beginning", before), ("end", after)))
    grown = {reason: new[reason] - old[reason] for reason in NTCP_DROP_REASONS}
    lost = new_lost - old_lost
    notes += [f"{whose}: drops {reason} went back by {-count}" for reason, count in grown.items() if count < 0]
    notes += [f"{whose}: drop_events_lost went back by {-lost}"] if lost < 0 else []
    return drop_record(grown, lost)


def drop_summed(records):
    """The sum of the drop_record()s <records> (a list; None for an owner without one), None without any."""
    known = [record for record in records if record is not None]
    if not known:
        return None
    reasons = {reason: sum(record["reasons"].get(reason, 0) for record in known) for reason in NTCP_DROP_REASONS}
    return drop_record(reasons, sum(record["events_lost"] for record in known))


def drop_counts(status, token):
    """The discards by reason of a stopped server's <status> in its owners' snapshots answering <token>:
    dict(owners={owner: drop_record() or None for an owner without one}, summed=drop_summed()). Only recorded,
    beside DISCARDED_DEFINITION (the case's "discarded_definition")."""
    counters = answered(status, token)
    owners = {}
    for member in owners_of(status):
        found = counters.get(member["owner"])
        owners[str(member["owner"])] = None if found is None else drop_record(
            *drops_of(found, f"ntcp owner {member['owner']}'s counter snapshot"))
    return dict(owners=owners, summed=drop_summed(list(owners.values())))


def tso_problems(status):
    """Owners of <status> whose queue disagrees with the port on TSO: ntcp opts
    every queue of a segmenting port in when it is attached, so either way the
    shim is broken."""
    active = status["tso"]["active"]
    return [f"ntcp owner {owner}: the port {'segments' if active else 'does not segment'} TCP "
            f"but its queue {'does not offer' if active else 'offers'} it"
            for owner, offered in tso(status)["owners"].items() if offered is not None and offered != active]


def probe_runtime(stack, owners, out, paths):
    """The native runtime configuration and daemon of <stack> for <owners> owners,
    written into <out>, for a plugin's check that runs a program of its own on the
    stack before the case's daemon starts (plugin.GuestPlugin.before_daemon), e.g.
    HAProxy's worker-TLS probe on Caladan's configuration of two kthreads. Only
    stacks with a daemon have one; the case's own configuration is untouched."""
    require(stack in PROBE_RUNTIMES, f"no probe runtime for {stack!r}; stacks: {', '.join(PROBE_RUNTIMES)}")
    Path(out).mkdir(parents=True, exist_ok=True)
    native = configure(stack, owners, out, paths, None, 0)
    require(native.daemon is not None, f"{stack} has no daemon")
    return native


def daemon_ready(daemon, log_text, root=Path("/")):
    """Whether the stack's daemon is ready, from its log and its files."""
    if daemon.stack == "vpp":
        return (Path(daemon.directory) / "cli.sock").exists() and (root / VPP_APP_SOCKET.lstrip("/")).exists()
    if daemon.stack == "tas":
        # one fast-path thread per owner, exactly, and the ready bit
        threads = len(re.findall(r"^fast_thread=\d+$", log_text, re.M))
        info = root / TAS_INFO.lstrip("/")
        ready = info.is_file() and bool(int.from_bytes(info.read_bytes()[:8], "little") & 1)
        return threads == daemon.owners and ready
    if daemon.stack == "caladan":
        return "running dataplane" in log_text
    raise StackError(f"{daemon.stack} has no daemon")


def vpp_tcp_in_force(text):
    """VPP's timers in seconds as `show tcp config` prints them (None if missing)."""
    found = {}
    for name, label in VPP_TCP_SHOWN.items():
        match = re.search(rf"^\s*{label}:\s*(\d+)\s*sec\b", text, re.M)
        found[name] = int(match.group(1)) if match else None
    return found


def vpp_cli(daemon):
    return [f"{daemon.backend_libs}/bin/vppctl", "-s", str(Path(daemon.directory) / "cli.sock")]


def ready_commands(daemon):
    """The commands that configure the ready daemon, in order, each an argument vector: VPP's through its CLI, whose
    exit status is 0 also for a refused one (after_ready() reads its reply). None for any other daemon."""
    if daemon.stack != "vpp":
        return []
    return [[*vpp_cli(daemon), *command.split()] for command in
            ("set interface state native0 up", f"set interface ip address native0 {daemon.address}")]


def after_ready(daemon, call):
    """Configuration through the ready daemon; `call(argv)` returns its output.
    Returns evidence for the case record."""
    if daemon.stack != "vpp":
        return {}
    cli = vpp_cli(daemon)
    for argv in ready_commands(daemon):
        reply, command = call(argv), " ".join(argv[len(cli):])
        require(not re.search("unknown input|not found|error:", reply, re.I), f"VPP CLI {command!r} failed: {reply}")
    evidence = {}
    if daemon.vpp_tcp_timers:
        in_force = vpp_tcp_in_force(call([*cli, "show", "tcp", "config"]))
        evidence["vpp_tcp_timers"] = dict(configured=daemon.vpp_tcp_timers, in_force=in_force)
        wanted = {name: in_force.get(name) for name in daemon.vpp_tcp_timers}
        require(wanted == daemon.vpp_tcp_timers, f"VPP's TCP timers in force {in_force}, configured "
                f"{daemon.vpp_tcp_timers}")
    return evidence
