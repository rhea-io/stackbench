"""SPDK's guest side: nvmf_tgt_userspace on the server VF, its NVMe/TCP initiator for the gate
(spdk_client.py), Xylem and spdk_nvmf_perf in the client namespace.

The target runs on the stack's owner CPUs (target), `--owners <owners>` reactors (one EAL lcore per
owner CPU), each a socket-mux owner with a listener of its own on PORT (SO_REUSEPORT; on ntcp the
owners' listeners share the one address, flows divided among them by hash); the stack's native
arguments go through `--socket-mux-extras`. Its JSON configuration (spdk_server.target_config(), config.json in
the case's directory) makes one Malloc namespace, the TCP transport and the subsystem's listener on
the server address. Its JSON-RPC socket is in a directory of its own. A target whose stack's
library initialized EAL takes that EAL's lcores and refuses another owner count itself
(nvmf_main.c); the plugin requires stacks.OWNERS_ON_EAL_LCORES, so that ntcp's shim starts one
per owner on its CPU and each reactor is the owner of its lcore's index. Readiness: the target's ready line, its subsystem's listener over RPC, then an
ICReq/ICResp exchange from the client namespace. The client phase checks the reactors over RPC
(one per owner), then runs the correctness gate: integrity runs (spdk_client.integrity: one
controller, an I/O queue per owner, each writing in capsule and by R2T and reading back) until
every owner's poll group (nvmf_get_stats) completed I/O. Measure mode runs Xylem's readback-compare
mode once, sweeps WORKLOADS through the harness's Xylem load (load.py) on the first LOAD_THREADS peer CPUs, the
client VF's IRQs on the other peer CPUs (client_irq_cpus(), CLIENT_IRQ_RULE), each measured window's
point placed by its connections per owner from the owners' statistics (SPDK_MUX_STATS names
STATS_FILE in the work directory, rewritten every 500 ms; its admin queues counted beside the I/O
queues: NvmeOwnerStats) and recorded with each poll group's I/O queues and completed I/O
(PollGroups); a profile window samples the owner whose poll groups hold the most of its I/O queues
(qpair_owner), then, per workload, runs spdk_nvmf_perf at the Xylem point of PARITY concurrency's
queues, depth, block size and mix and records both side by side (results' `parity`; no tolerance),
on the same CPUs as that point's load threads, with their busy fraction over the run (spdk_nvmf_perf
polls, so it marks no parity run client_bound: PERF_POLLS). The results' `client_bound` says per point
whether its throughput is a lower bound of the target's (client_bounds()) and `cpu_accounting` what
CPU time means where SPDK's reactors poll (REACTORS_POLL); case.json's `socket_buffers` what the logged
sizes are on the stack (SIZES_ARE) and, on IX, on a stack without a per-socket receive buffer
(FIXED_RECEIVE_BUFFERS) and where one refused a size above its maximum (CAPPED_RECEIVE_BUFFERS), the
buffers it runs with (`effective`). Opt-in labelled
diagnostics (host.py CAPTURE_ENV, WORKLOADS_ENV): a headers-only capture of each measured window's segments
both ways on the client VF, kept in the case's output (SegmentCapture), and a sweep of some WORKLOADS only.
SIGINT stops the target: it must exit 0 within the stop budget, and on a stack whose owners utcp ends
on their reactors (OWNER_ENDS) every owner must have logged its end. A functional case stops it twice:
idle after the gate (its connections closed), then, started again, under the active client
(spdk_client.active: an I/O queue per owner, writing and reading back without pause), whose queues
must each end by the target closing or resetting them, with no read differing. The helper modules
spdk_client, spdk_windows and spdk_server (the target's command line and configuration) are installed next to
this file.

Stock (config "stock"): upstream's nvmf_tgt with the same SPDK options, its reactors (its thread knob:
`--lcores`, reactor k on the Linux case's owner CPU k) the case's owner count, SPDK's posix sock (kernel
TCP) in the same configuration, no socket-mux options or statistics. It logs no ready line: its readiness
is the subsystem's listener over RPC and the probe. The gate, the stops and the measurement are the
variants', with a reactor's poll group for an owner's; the owners' statistics and their placement marks
are left out.
"""
import json
import os
from pathlib import Path
import re
import shutil
import socket
from signal import SIGKILL, SIGTERM
import statistics
import tempfile
import time

import load
from plugin import GuestPlugin, Server
import spdk_server
import spdk_windows as windows
import stacks
from stacks import native as stack_native

HERE = Path(__file__).resolve().parent
# In the guest root: the client's interpreter; in the client root: SPDK's initiator.
PYTHON = "bin/spdk-test-python"
PERF = "bin/spdk_nvmf_perf"
CLIENT = HERE / "spdk_client.py"
# The receive-window records of each measured window (ReceiveWindows): the target's kernel sockets'
# sampler, run by the guest root's interpreter, and tcpdump in the guest root.
WINDOWS = HERE / "spdk_windows.py"
TCPDUMP = "bin/spdk-tcpdump"
ATTEMPT_INTERVAL = 1.0
# The server log's markers are found anywhere in a line, each up to its line's end: the target's
# stderr lines are whole (one write each), but a stack's own buffered stdout (IX's) shares the log and
# may leave a partial line before one, as `CPU 03 | Threanvmf: EAL initialized by the stack: ...`.
# The target's line naming who initialized EAL (nvmf_main.c; stock logs neither line).
EAL_LINE = re.compile(r"nvmf: EAL (initialized by (?:the stack|SPDK))")
# How the target refuses an owner count: its own check of the stack's EAL lcores (nvmf_main.c), its
# reactor count, or the stack executor's refusal of the owner group.
REFUSAL = re.compile(r"(nvmf: \d+ owners requested, the stack's EAL runs \d+ lcores$)|"
                     r"(nvmf: \d+ owners requested, SPDK runs \d+ reactors$)|(mux_workers_start: .+ \(\d+\)$)", re.M)
# The stacks whose owners utcp ends, each on its reactor once the owner's last sock group and socket
# closed (userspace_tcp.c utcp_owner_release), and the line it logs for each: ntcp's shim and IX have
# an end per owner thread; IX has no status file, so the lines are what shows its owners ended.
OWNER_ENDS = ("ntcp", "ix")
OWNER_ENDED = re.compile(r"utcp: owner (\d+) ended$", re.M)
# The active client writes this file in the work directory once every I/O queue read back a round.
ACTIVE_READY = "active.ready"
# The idle stop's status file (a stack that keeps one: ntcp), kept in the case's directory.
IDLE_STATUS_FILE = "idle-status.json"
# The owners' statistics (SPDK_MUX_STATS), in the work directory.
STATS_FILE = "owner-stats.json"
# Xylem's workloads over the whole namespace: a block size, the share of reads, the access and the
# commands each I/O queue keeps in flight (its depth: max_pending_per_connection).
WORKLOADS = {"4k-randread": dict(block_size=4096, read_percent=100, access="random", pending=16),
             "4k-randwrite": dict(block_size=4096, read_percent=0, access="random", pending=16),
             "64k-write": dict(block_size=65536, read_percent=0, access="sequential", pending=8)}
# Xylem's load threads on the first LOAD_THREADS peer CPUs only (load.Sweep cpus), not on every one as
# the other plugins': the parity run of spdk_nvmf_perf mirrors a point with as many I/O queues on each
# of its workers, and host.py PARITY_CONCURRENCY's 8 or 16 queues split evenly over 4 threads, not over
# the 7 peer CPUs.
LOAD_THREADS = 4
# The client VF's IRQs (Spdk.client_irq_cpus) go round robin to the peer CPUs that run no load thread, not
# one to each peer CPU as every other plugin's: with 4 load threads, a load CPU taking an I/O queue's receive
# softirqs delayed its thread for 40% of a window (c178).
CLIENT_IRQ_RULE = "peer-minus-load"
# Xylem's readback-compare run: threads x connections x depth, a 50% mix, random, over the first
# verify_blocks blocks.
VERIFY = dict(threads=4, connections=2, pending=4, read_percent=50)
# spdk_nvmf_perf's sock implementation: SPDK's own posix one over the client namespace's kernel TCP.
PERF_SOCK = "posix"
# utcp's line per queue pair (utcp_sock_set_recvbuf): the sizes the stack took for SO_RCVBUF and
# SO_SNDBUF (Linux's sk_rcvbuf and sk_sndbuf) after the request.
BUFFERS_LINE = re.compile(r"utcp buffers: source port (?P<port>-?\d+) owner (?P<owner>-?\d+) requested (?P<requested>-?\d+) "
                          r"SO_RCVBUF (?P<rcvbuf>-?\d+) \(errno (?P<rcv_errno>\d+)\) "
                          r"SO_SNDBUF (?P<sndbuf>-?\d+) \(errno (?P<snd_errno>\d+)\)$", re.M)
# SPDK's nvmf TCP transport's warning when the sock refused SO_RCVBUF (lib/nvmf/tcp.c
# nvmf_tcp_icreq_handle), once per queue pair, with the size the transport asked the sock for. A problem
# except where the stack's own buffer covers that size on FIXED_RECEIVE_BUFFERS' and CAPPED_RECEIVE_BUFFERS'
# stacks (receive_buffer_problems()).
RECEIVE_BUFFER_WARNING = "Unable to allocate enough memory for receive buffer"
RECEIVE_BUFFER_SIZE = re.compile(re.escape(RECEIVE_BUFFER_WARNING) + r" on tqpair=\S+ with size=(\d+)")
# What utcp makes of that size: at least its sock's recv_buf_size (userspace_tcp.c utcp_sock_set_recvbuf,
# sock_internal.h DEFAULT_SO_RCVBUF_SIZE; target_config() sets another only for a launcher's target, whose
# config.json launched_buffers() reads). Recorded as what the stack was
# asked for, but not what its buffer must cover: nvmf needs the transport's size, the 2 MiB is only utcp's
# default wish, and Linux does not meet it either (it clamps the request to rmem_max and passes with an
# sk_rcvbuf of 425984), so that bar would be stricter than the baseline.
UTCP_RECEIVE_BUFFER = 2 << 20
# The stacks whose socket-mux adapter has no SO_RCVBUF, by name: their setsockopt refuses it with `errno`
# (frameworks/socket-mux/src/<stack> mux_setsockopt; utcp logs no errno of a refusal, so it is the source's,
# not the run's), and every connection has the one receive buffer of `size` bytes that `by` sets.
# test_guest.py compares the list, the errnos and the sizes with the sources.
FIXED_RECEIVE_BUFFERS = {
    "mtcp": dict(size=64 << 10, errno="ENOTSUP",
                 by="mtcp.conf's rcvbuf (stacks.native.configure()), the ring of every stream (stacks/mtcp "
                    "mtcp/src/core.c:1134)"),
    "caladan": dict(size=32 << 20, errno="ENOPROTOOPT",
                    by="TCP_DEFAULT_WIN, every connection's window (stacks/caladan runtime/net/tcp.h:20)"),
    "seastar": dict(size=32 << 20, errno="ENOPROTOOPT",
                    by="max_receive_buf_size, the window at scale 10 (stacks/seastar include/seastar/net/tcp.hh:395)"),
    "vpp": dict(size=1 << 20, errno="ENOPROTOOPT",
                by="VCL's default rx_fifo_size, vcl.conf naming none (stacks/vpp src/vcl/vcl_cfg.c:40)"),
    "iip": dict(size=32 << 20, errno="ENOPROTOOPT",
                by="IIP_CONF_TCP_RX_BUF_BYTES, rounded up to whole segments (stacks/iip iip/main.c:39)"),
    "demikernel": dict(size=65535, errno="ENOPROTOOPT",
                       by="catnip's default receive_window_size at window scale 0, catnip.yaml naming neither "
                          "(stacks/demikernel src/rust/runtime/network/config/tcp.rs:204)")}
# The stacks that have SO_RCVBUF but refuse a size above `maximum`, which `maximum_by` sets, where Linux clamps
# it: with `errno` (the source's too), and the connection keeps its receive buffer of `size` bytes, which `by`
# sets. An SO_RCVBUF they take is no problem, a refusal of a size up to the maximum is. test_guest.py compares
# these with the sources as well.
CAPPED_RECEIVE_BUFFERS = {
    "tas": dict(maximum=1 << 20, errno="ENOMEM",
                maximum_by="tas_setsockopt's limit (stacks/tas lib/sockets/control.c:810)",
                size=64 << 10,
                by="tas-dp's --tcp-rxbuf-len (stacks.native.configure()), the ring of every connection (stacks/tas "
                   "tas/config.c:327)"),
    "fstack": dict(maximum=14913080, errno="ENOBUFS",
                   maximum_by="fstack.ini's kern.ipc.maxsockbuf less the mbufs' overhead "
                              "(stacks/fstack freebsd/kern/uipc_sockbuf.c:66)",
                   size=8192,
                   by="fstack.ini's initial net.inet.tcp.recvspace (stacks/fstack config.ini:417), before autotuning "
                      "or a listener override")}
# What the sizes utcp logs are, per stack (socket_buffers()'s `sizes_are`). IX's are its configuration's: its
# setsockopt of SO_RCVBUF and SO_SNDBUF returns 0 and changes nothing (stacks/ix sockets/sock.c:603-606) and its
# getsockopt reads ix.cfg's recv_buffer and send_buffer (sock.c:572-573), the same for every connection
# (native.ix, stacks.native.ix_tcp()), which an ix case records as `effective`.
SIZES_ARE = {"linux": "the kernel socket's sk_rcvbuf and sk_sndbuf (getsockopt after the request)",
             "ntcp": "the ntcp-mux shim's SO_RCVBUF and SO_SNDBUF, ntcp's buffers with Linux's semantics (getsockopt "
                     "after the request)",
             "ix": "ix.cfg's recv_buffer and send_buffer, whatever was asked for: IX ignores SO_RCVBUF and SO_SNDBUF "
                   "(stacks/ix sockets/sock.c:603-606) and reads its configuration's (sock.c:572-573)"}
SIZES_UNCHECKED = "the stack's getsockopt after the request, not checked against its buffers"
SIZES_FIXED = ("none logged: utcp logs sizes only once the stack took SO_RCVBUF, which this stack's adapter refuses (with "
               "effective's refused_with by its source: utcp logs no errno); its receive buffer is effective's, whatever "
               "is asked for")
SIZES_CAPPED = ("the stack's getsockopt after a request it took, not checked against its buffers; none logged for a "
                "refused one, whose queue pair keeps effective's receive buffer (refused_with is the source's: utcp logs "
                "no errno)")
# Stock's: SPDK's posix sock logs no queue pair's sizes (the lines are utcp's), only the warning.
SIZES_NOT_LOGGED = "none logged: stock's posix sock logs no sizes, only SPDK's warning of a refused SO_RCVBUF"
# What CPU time means on SPDK's target (the measure results' `cpu_accounting`): its reactors poll, on every
# stack.
REACTORS_POLL = ("SPDK's reactors poll without pause (SPDK v23.05 lib/event/reactor.c reactor_run; the target "
                 "enables no interrupt mode): every target CPU is busy whatever the load, so a point's server CPU "
                 "time per request is its reactors' wall time per request, not their work, on every stack (and on "
                 "ntcp the owners' work_ns, run time outside epoll_wait, holds the reactor's own polling between "
                 "its epoll_waits)")
# spdk_nvmf_perf's workers poll their I/O queues without pause (nvmf_perf.c work_fn): a worker's CPU is busy
# whatever the load, so its busy time cannot show the client limits a parity run (its `client`: bound None,
# each CPU's busy fraction over the run from PROC_STAT's ticks as the evidence).
PERF_POLLS = ("spdk_nvmf_perf's workers poll their queues without pause (nvmf_perf.c work_fn): their CPUs are "
              "busy whatever the load, so CPU busy cannot show the client limits the run")
PROC_STAT = Path("/proc/stat")
# /proc/stat's per-CPU fields, in its order, and those of an idle CPU.
CPU_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
IDLE_FIELDS = ("idle", "iowait")
# The capture of each measured window (ReceiveWindows): the target's segments to the client on the
# client VF, headers only, at most CAPTURE_PACKETS, started before the window's run connects, so that it
# has each connection's SYN-ACK; how long tcpdump has to start capturing, and to exit once signalled.
CAPTURE_SNAPLEN = 14 + 60 + 60
CAPTURE_PACKETS = 4000
CAPTURE_BUFFER_KIB = 4096
CAPTURE_START_SECONDS = 10
CAPTURE_STOP_SECONDS = 5
CAPTURE_POLL = 0.02
# The opt-in segment capture of each measured window (config "capture", host.py CAPTURE_ENV; SegmentCapture), a
# labelled diagnostic: both directions of the load port on the client VF, headers only (SEGMENT_SNAPLEN), from
# before the window's run connects for at most SEGMENT_SECONDS (tcpdump -G/-W: it stops at the first packet after
# them) and SEGMENT_PACKETS, kept in the case's output as <window>-segments.pcap; and the client VF's offloads
# that merge received segments before the capture taps them (MERGING_OFFLOADS, from `ethtool -k`).
SEGMENT_SNAPLEN = 128
SEGMENT_SECONDS = 5
SEGMENT_PACKETS = 400_000
SEGMENT_BUFFER_KIB = 65536
SEGMENT_FILE = "{window}-segments.pcap"
MERGING_OFFLOADS = ("generic-receive-offload", "large-receive-offload", "rx-gro-hw")
COMMAND_SECONDS = 10
# When the sampler of the target's kernel sockets samples, in seconds after the window's run starts:
# once early, after the first data, and once WINDOW_LATE_MARGIN before its end; and how long it has
# to exit once signalled, a sample's ss (at most SS_SECONDS) included.
WINDOW_EARLY_SECONDS = 1.5
WINDOW_LATE_MARGIN = 2.0
SAMPLER_STOP_SECONDS = windows.SS_SECONDS + 5
# Its output's table rows and each table's header (perf_totals()), found anywhere in a line as the
# server log's markers.
PERF_LINE = re.compile(r"(?P<what>Total|.+ from core\s+(?P<core>\d+))\s*:\s+(?P<values>(?:-?[0-9.]+\s+){4}-?[0-9.]+)"
                       r"\s*$")
PERF_HEADER = "Device Information"


def save(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, indent=2) + "\n")


def eal_initializer(text):
    """Who initialized EAL, as the target's log `text` names it (EAL_LINE), or None."""
    found = EAL_LINE.search(text)
    return found[1] if found else None


def tail(path, size=4000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError:
        return ""


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


class RpcError(Exception):
    pass


def rpc(path, method, params=None, timeout=10.0):
    """One JSON-RPC request on the target's socket: its result; an error answer raises RpcError."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        request = dict(jsonrpc="2.0", id=1, method=method, **({"params": params} if params is not None else {}))
        sock.sendall(json.dumps(request).encode())
        data = b""
        while True:
            chunk = sock.recv(1 << 16)
            if not chunk:
                raise RpcError(f"{method}: the target closed the RPC connection")
            data += chunk
            try:
                response = json.loads(data)
                break
            except ValueError:
                continue
    if "error" in response:
        raise RpcError(f"{method}: {response['error']}")
    return response["result"]


def served_groups(stats):
    """The poll groups (in their order) that completed I/O on an I/O queue pair."""
    return [index for index, group in enumerate(stats["poll_groups"])
            if group.get("io_qpairs", 0) > 0 and group.get("completed_nvme_io", 0) > 0]


def thread_lcores(reactors):
    """{SPDK thread name (a poll group's): the lcore of the reactor running it} of framework_get_reactors'
    `reactors` (owner k runs on lcore k, spdk_server.lcores())."""
    return {thread["name"]: reactor["lcore"] for reactor in reactors for thread in reactor["lw_threads"]}


def qpair_owner(reactors, stats):
    """The owner a profile window samples (Context.profile_owner), from framework_get_reactors' `reactors`
    (each lcore's lw_threads: where each poll group runs) and nvmf_get_stats' `stats`: the lcore (owner k
    runs on lcore k, spdk_server.lcores()) whose poll groups hold the most I/O queue pairs now (current_io_qpairs; the
    lowest lcore of a tie), and how it chose: each owner's I/O queue pairs and each poll group's lcore."""
    where = thread_lcores(reactors)
    qpairs = {lcore: 0 for lcore in where.values()}
    for group in stats["poll_groups"]:
        if group["name"] not in where:
            raise ValueError(f"poll group {group['name']!r} runs on no reactor framework_get_reactors names")
        qpairs[where[group["name"]]] += group["current_io_qpairs"]
    if not any(qpairs.values()):
        raise ValueError("no poll group holds an I/O queue pair")
    owner = min(qpairs, key=lambda lcore: (-qpairs[lcore], lcore))
    groups = {group["name"]: where[group["name"]] for group in stats["poll_groups"]}
    return owner, dict(by="current_io_qpairs", io_qpairs={str(k): v for k, v in sorted(qpairs.items())},
                       poll_groups=groups)


def gate_problems(gate, owners):
    """The gate's record against the case: its attempts' own problems, a poll group per owner, every
    one completing I/O, every write read back."""
    if not isinstance(gate, dict):
        return ["no gate record"]
    problems = list(gate.get("problems") or [])
    attempts = gate.get("attempts") or []
    for attempt in attempts:
        problems += [f"attempt {attempt.get('attempt')}: {text}" for text in attempt.get("problems") or []]
    if problems:
        return problems
    if not attempts:
        return ["the gate ran no integrity run"]
    groups = gate.get("poll_groups") or []
    if len(groups) != owners:
        return [f"the target has {len(groups)} poll groups, not one per owner ({owners})"]
    served = gate.get("served") or []
    if served != list(range(owners)):
        problems.append(f"poll groups {served} completed I/O, not all of {owners} owners'")
    if sum(a.get("reads", 0) for a in attempts) == 0 or any(a.get("reads") != a.get("writes") for a in attempts):
        problems.append("the gate did not read back every write")
    if not any(a.get("r2t_writes") for a in attempts) or not any(a.get("in_capsule_writes") for a in attempts):
        problems.append("the gate wrote no data in capsule or none by R2T")
    return problems


def refusal_problems(record, owners):
    """A refused owner count: the target exited by itself, non-zero, without serving, with its
    refusal (or the stack executor's) of the owner count."""
    problems = []
    if record.get("exit_status") is None:
        problems.append(f"the target did not exit by itself with {owners} owners")
    elif record["exit_status"] == 0:
        problems.append(f"the target exited with status 0 with {owners} owners")
    if record.get("served"):
        problems.append(f"the target answered an ICReq with {owners} owners")
    if not REFUSAL.search(record.get("diagnostic") or ""):
        problems.append(f"the refusal is not the target's or the executor's refusal of the owner count: "
                        f"{(record.get('diagnostic') or '')[-400:]!r}")
    return problems


def write_data(spec, config):
    """How a workload's writes carry their data: None without writes, "in_capsule" where a block fits the
    transport's in-capsule size, else "r2t" (after the target's R2Ts): Xylem's (xylem-protocols nvme_tcp
    mod.rs:349, by the controller's IOCCSZ) and spdk_nvmf_perf's choice alike."""
    if spec["read_percent"] == 100:
        return None
    return "in_capsule" if spec["block_size"] <= config["transport"]["in_capsule_data_size"] else "r2t"


def workloads(config):
    """The load.Workloads of WORKLOADS over the whole namespace (its LBAs); with config "workloads" (host.py
    WORKLOADS_ENV, a labelled diagnostic), only those named there."""
    chosen = config.get("workloads")
    if chosen is not None:
        unknown = [name for name in chosen if name not in WORKLOADS]
        if unknown or not chosen:
            raise ValueError(f"workloads {chosen!r}: some of {list(WORKLOADS)}")
    found = []
    for name, spec in WORKLOADS.items():
        if chosen is not None and name not in chosen:
            continue
        protocol = dict(subnqn=config["nqn"], nsid=config["nsid"], block_size=spec["block_size"],
                        read_percent=spec["read_percent"], access=spec["access"], lba_start=0,
                        lba_count=config["blocks"], verify=False)
        found.append(load.Workload(name, "nvme-tcp", protocol,
                                   dict(block_size=spec["block_size"], read_percent=spec["read_percent"],
                                        access=spec["access"], write_data=write_data(spec, config)),
                                   pending=spec["pending"]))
    return found


def verify_workload(config):
    return load.Workload("verify", "nvme-tcp", dict(subnqn=config["nqn"], nsid=config["nsid"],
                                                    block_size=config["block_size"],
                                                    read_percent=VERIFY["read_percent"], access="random",
                                                    lba_start=0, lba_count=config["verify_blocks"], verify=True),
                         pending=VERIFY["pending"])


def perf_pattern(spec):
    """spdk_nvmf_perf's -w (and -M for a mix) of a workload."""
    random = spec["access"] == "random"
    if spec["read_percent"] == 100:
        return ["randread" if random else "read"]
    if spec["read_percent"] == 0:
        return ["randwrite" if random else "write"]
    return ["randrw" if random else "rw", "-M", str(spec["read_percent"])]


def parity_shape(spec, concurrency, cpus):
    """The Xylem point's shape at `concurrency` on load CPUs `cpus`: (load threads' CPUs, I/O queues
    per thread, depth); a split that is not even raises ValueError (spdk_nvmf_perf has as many queues
    on every worker)."""
    total, pending = load.point_connections(concurrency, spec["pending"])
    threads = load.load_threads(cpus, total)
    if len(set(threads["connections_per_thread"])) > 1:
        raise ValueError(f"{total} I/O queues do not split evenly over {threads['threads']} load threads: "
                         f"{threads['connections_per_thread']}")
    return threads["cpus"], threads["connections_per_thread"][0], pending


def perf_argv(path, config, spec, threads, queues, pending, address, settings):
    """spdk_nvmf_perf with Xylem's point shape: a worker per load thread, `queues` I/O queues each
    (-P) with `pending` commands on each (-q counts a worker's commands over its queues)."""
    trid = (f"trtype:TCP adrfam:IPv4 traddr:{address} trsvcid:{config['port']} subnqn:{config['nqn']}")
    return [path, "--no-pci", "--env-context=--no-huge --legacy-mem", "--iova-mode", "va",
            "--lcores", spdk_server.lcores(len(threads), threads), "-s", str(config["perf_mem_mib"]),
            "-q", str(queues * pending), "-P", str(queues), "-o", str(spec["block_size"]), "-w", *perf_pattern(spec),
            "-t", str(settings["window"]), "-a", str(settings["warmup"]), "-S", PERF_SOCK, "-r", trid]


def perf_totals(text):
    """spdk_nvmf_perf's results (nvmf_perf.c print_performance): each worker's and the Total row's
    IOPS, MiB/s and average, min and max latency (us), of its last table, and how many tables it
    printed. nvmf_perf.c prints the window's table twice: once from the main core's worker at the
    window's end (work_fn) and once after every worker returned (main), the last one with every
    worker's final counts. No Total row raises ValueError."""
    tables, rows, total = 0, [], None
    for line in re.split(r"[\r\n]", text):
        if PERF_HEADER in line:
            tables, rows, total = tables + 1, [], None
            continue
        match = PERF_LINE.search(line)
        if not match:
            continue
        values = [float(v) for v in match["values"].split()]
        row = dict(zip(("iops", "mib_s", "mean_us", "min_us", "max_us"), values))
        if match["what"] == "Total":
            total = row
        else:
            rows.append(dict(row, core=int(match["core"])))
    if total is None:
        raise ValueError("no Total row in spdk_nvmf_perf's output")
    return dict(total=total, workers=rows, tables=tables)


class NvmeOwnerStats(load.OwnerStats):
    """OwnerStats whose connections are a Xylem run's I/O queues and its admin queues: one
    controller per load thread (io_queues_per_controller left to Xylem: all of a thread's queues)."""

    def complete(self, fields, point):
        if fields["owners"] is None or "unknown" in fields:
            return fields, {}, []
        controllers = point["load_threads"]["threads"]
        fields, marks, deviations = super().complete(fields, dict(point, connections=point["connections"]
                                                                  + controllers))
        fields.update(io_connections=point["connections"], admin_connections=controllers)
        return fields, marks, deviations


class PollGroups(load.StackHook):
    """Each poll group's I/O queue pairs and completed NVMe I/O in the window (nvmf_get_stats around
    it; the target answers on its first reactor, outside the window)."""
    key = "poll_groups"

    def __init__(self, path, seconds):
        self.path, self.seconds = path, seconds

    def read(self):
        return {group["name"]: dict(io_qpairs=group["io_qpairs"], completed_nvme_io=group["completed_nvme_io"])
                for group in rpc(self.path, "nvmf_get_stats", timeout=self.seconds)["poll_groups"]}

    def begin(self, ctx, window):
        try:
            return self.read()
        except (OSError, RpcError, KeyError, ValueError) as error:
            return error

    def end(self, ctx, window, state):
        try:
            last = self.read()
        except (OSError, RpcError, KeyError, ValueError) as error:
            last = error
        failed = [value for value in (state, last) if isinstance(value, Exception)]
        if failed:
            return dict(groups=None), [f"nvmf_get_stats: {type(e).__name__}: {e}" for e in failed]
        if set(state) != set(last):
            return dict(groups=None), [f"the poll groups changed in the window: {sorted(state)}, {sorted(last)}"]
        return dict(groups={name: {key: last[name][key] - state[name][key] for key in last[name]}
                            for name in sorted(last)}), []


def buffer_lines(text):
    """utcp's lines (BUFFERS_LINE) in the target's log `text`: [dict(source_port=, owner=, requested=,
    so_rcvbuf=, so_rcvbuf_errno=, so_sndbuf=, so_sndbuf_errno=)], in order."""
    return [dict(source_port=int(m["port"]), owner=int(m["owner"]), requested=int(m["requested"]),
                 so_rcvbuf=int(m["rcvbuf"]), so_rcvbuf_errno=int(m["rcv_errno"]), so_sndbuf=int(m["sndbuf"]),
                 so_sndbuf_errno=int(m["snd_errno"])) for m in BUFFERS_LINE.finditer(text)]


def size_counts(lines):
    """How many of utcp's `lines` name each (SO_RCVBUF, SO_SNDBUF): {"<rcvbuf>/<sndbuf>": count}."""
    counts = {}
    for line in lines:
        key = f"{line['so_rcvbuf']}/{line['so_sndbuf']}"
        counts[key] = counts.get(key, 0) + 1
    return counts


def launched_buffers(stack, argv, env):
    """What a launcher's target runs with where the live tests' has the sizes above, from the files its `argv` names and
    its `env`: the size utcp asks for at least (`requested`), and mTCP's receive buffer (`receive_buffer`), the largest
    size F-Stack takes (`maximum`), the sizes in Demikernel's catnip.yaml, with what sets the receive buffer (`by`), or
    that iip takes the request, which it does with IIP_SOCKET_BUFFERS alone (`takes_request`)."""
    def native(option):
        return Path(re.search(rf"{option}[ =](\S+)", argv[argv.index("--socket-mux-extras") + 1])[1]).read_text()
    target = json.loads(Path(argv[argv.index("--config") + 1]).read_text())
    calls = {call["method"]: call["params"] for subsystem in target["subsystems"] for call in subsystem["config"]}
    found = dict(requested=calls.get("sock_impl_set_options", {}).get("recv_buf_size", UTCP_RECEIVE_BUFFER))
    if stack == "mtcp":
        found["receive_buffer"] = int(re.search(r"^rcvbuf = (\d+)$", native("--mtcp-config"), re.M)[1])
    elif stack == "fstack":
        # sb_max_adj: less the mbufs' overhead, MCLBYTES / (MSIZE + MCLBYTES)
        config = native("--conf")
        limit = re.search(r"^kern\.ipc\.maxsockbuf=(\d+)$", config, re.M)
        space = re.search(r"^net\.inet\.tcp\.recvspace=(\d+)$", config, re.M)
        found["maximum"] = (int(limit[1]) if limit else 8 << 20) * 2048 // (256 + 2048)
        if not limit:
            found["maximum_by"] = "FreeBSD's SB_MAX (8 MiB) less the mbufs' overhead"
        if space:
            found["receive_buffer"] = int(space[1])
        else:
            found.update(receive_buffer=64 << 10, by="FreeBSD's initial tcp_recvspace")
    elif stack == "demikernel":
        config = Path(env["CONFIG_PATH"]).read_text()
        sizes = {name: int(size) for name, size in re.findall(r"^  (\w+): (\d+)$", config, re.M)}
        if sizes:
            found.update(receive_buffer=sizes["receive_window_size"] << sizes["window_scale"],
                         send_buffer=sizes["send_buffer_size"], packet_buffers=sizes["body_pool_size"],
                         by="catnip.yaml's receive_window_size and window_scale (stacks.native.catnip_sizes())")
    elif stack == "iip" and "IIP_SOCKET_BUFFERS" in env:
        found["takes_request"] = True
    return found


def socket_buffers(text, stack, ix=None, stock=False, launched=None):
    """What the target's log `text` on `stack` (`stock`: stock's nvmf_tgt) tells of its queue pairs' socket
    buffers, for case.json: the
    first accepted queue pair's request and the sizes the stack took (`qpair`, None without one), every
    distinct (SO_RCVBUF, SO_SNDBUF) with its queue pairs, SPDK's warnings of a refused SO_RCVBUF and what
    those sizes are (`sizes_are`, SIZES_ARE). On IX (`ix`: native.ix, its parsed ix.cfg and effective TCP)
    they are ix.cfg's, and `effective` has the buffers it runs every connection with: ix.cfg's recv_buffer
    and send_buffer, the fixed receive window and its scale, the socket's send ring and lwIP's send window,
    beside the sizes its getsockopt reports and whether every logged size is that report. On a stack of
    FIXED_RECEIVE_BUFFERS `effective` has the receive buffer of every connection, what sets it, the errno its
    adapter refuses SO_RCVBUF with, the sizes SPDK's transport asked for (`transport_requested`), what utcp
    made of them (`requested`) and whether the buffer covers the transport's largest (None without a refusal);
    on one of CAPPED_RECEIVE_BUFFERS that refused, the same of the buffer a refused connection keeps, with the
    largest size the stack takes (`maximum`) and what sets it. `launched` (launched_buffers()) has the sizes a
    launcher's target runs with instead. (ntcp's departure
    from Linux's window under a locked SO_RCVBUF is a deviation of every such case:
    stacks.native.status_deviations().)"""
    lines, launched = buffer_lines(text), launched or {}
    takes = launched.get("takes_request", False)
    record = dict(qpair=lines[0] if lines else None, qpairs=len(lines), sizes=size_counts(lines),
                  receive_buffer_warnings=text.count(RECEIVE_BUFFER_WARNING),
                  sizes_are=SIZES_NOT_LOGGED if stock else SIZES_FIXED if stack in FIXED_RECEIVE_BUFFERS and not takes
                  else SIZES_CAPPED if stack in CAPPED_RECEIVE_BUFFERS else SIZES_ARE.get(stack, SIZES_UNCHECKED))
    if (stack == "ix") != (ix is not None):
        raise ValueError(f"socket buffers on {stack} with{'out' if ix is None else ''} IX's configuration")
    warnings, capped = record["receive_buffer_warnings"], CAPPED_RECEIVE_BUFFERS.get(stack)
    kept = capped if warnings else None
    if takes:
        record["takes_request"] = True
    elif stack in FIXED_RECEIVE_BUFFERS:
        kept = FIXED_RECEIVE_BUFFERS[stack]
    if kept:
        size = launched.get("receive_buffer", kept["size"])
        asked = [int(size) for size in RECEIVE_BUFFER_SIZE.findall(text)]
        if len(asked) != warnings:
            raise ValueError(f"{warnings} warnings of a refused SO_RCVBUF, {len(asked)} name the size SPDK asked for")
        record["effective"] = dict(by=launched.get("by", kept["by"]), receive_buffer=size, refused_with=kept["errno"],
                                   transport_requested=sorted(set(asked)),
                                   requested=sorted({max(ask, launched.get("requested", UTCP_RECEIVE_BUFFER))
                                                     for ask in asked}),
                                   covers_request=size >= max(asked) if asked else None)
        if kept is capped:
            record["effective"].update(maximum=launched.get("maximum", capped["maximum"]),
                                       maximum_by=launched.get("maximum_by", capped["maximum_by"]))
    if ix is None:
        return record
    tcp, config = ix["tcp"], ix["config"]
    reported = tcp["reported_socket_buffers"]
    record["effective"] = dict(
        by="ix.cfg", recv_buffer=config["recv_buffer"], send_buffer=config["send_buffer"],
        receive_window=tcp["receive_window"], receive_window_scale=tcp["receive_window_scale"],
        socket_send_buffer=tcp["socket_send_buffer"], lwip_send_buffer=tcp["lwip_send_buffer"], reported=reported,
        logged_as_reported=all(line[name] == size for line in lines for name, size in reported.items())
        if lines else None)
    return record


def receive_buffer_problems(record, stack):
    """The problems of the socket buffers `record` (socket_buffers()) of a case on `stack`: every refused
    SO_RCVBUF, but on a stack of FIXED_RECEIVE_BUFFERS or CAPPED_RECEIVE_BUFFERS only where the buffer it has
    instead is below what SPDK's transport asked for or, on the latter, where the stack was asked for no more than
    its maximum; and on the former an SO_RCVBUF the stack took (its adapter gained the option: the buffer is no
    longer the fixed one)."""
    warnings = record["receive_buffer_warnings"]
    fixed = stack in FIXED_RECEIVE_BUFFERS and not record.get("takes_request")
    refused = f"SPDK warned {warnings} times that the sock refused SO_RCVBUF ({RECEIVE_BUFFER_WARNING!r})"
    if not fixed and stack not in CAPPED_RECEIVE_BUFFERS:
        return [refused] if warnings else []
    problems, effective = [], record.get("effective")
    if warnings and not effective["covers_request"]:
        problems.append(f"{refused}, and {stack}'s receive buffer of {effective['receive_buffer']} bytes is below the "
                        f"{effective['transport_requested'][-1]} SPDK's transport asked for: {effective['by']}")
    if warnings and not fixed and effective["requested"][0] <= effective["maximum"]:
        problems.append(f"{refused}, though {stack} was asked for {effective['requested'][0]} bytes and takes up to "
                        f"{effective['maximum']}: {effective['maximum_by']}")
    if fixed and record["qpairs"]:
        problems.append(f"{stack} took SO_RCVBUF of {record['qpairs']} queue pairs: its receive buffer is not the fixed "
                        f"one of FIXED_RECEIVE_BUFFERS")
    return problems


def cpu_ticks(text, cpus):
    """The CPU_FIELDS ticks of each of `cpus` in /proc/stat `text`: {cpu: {field: ticks}}; a CPU it has
    not raises ValueError."""
    found = {}
    for line in text.splitlines():
        name, *values = line.split()
        if name.startswith("cpu") and name[3:].isdecimal() and int(name[3:]) in cpus:
            found[int(name[3:])] = dict(zip(CPU_FIELDS, map(int, values[:len(CPU_FIELDS)])))
    missing = sorted(set(cpus) - set(found))
    if missing:
        raise ValueError(f"/proc/stat has no CPUs {missing}")
    return found


def busy_fractions(before, after):
    """Each CPU's busy fraction from its cpu_ticks() `before` to `after`: all but IDLE_FIELDS over all
    CPU_FIELDS ticks (None without a tick): {str(cpu): fraction}."""
    found = {}
    for cpu, ticks in after.items():
        grown = {name: ticks[name] - before[cpu][name] for name in CPU_FIELDS}
        total = sum(grown.values())
        found[str(cpu)] = (total - sum(grown[name] for name in IDLE_FIELDS)) / total if total else None
    return found


def client_bounds(repetitions):
    """Per point of the sweep (load.Sweep's `repetitions`: {(workload, mode, concurrency, rate source): its
    repetitions' records}, in order) whether its throughput is a lower bound of the target's: `lower_bound`
    True where a valid repetition is client_bound (observe.py's mark: a load CPU at least its threshold
    busy or a load thread that waited to run at least its share of the window, the client limited it), False where every valid one is marked not, None (`why`) for an open loop
    (never marked: its arrival conformance tells whether the client kept up) or a point without a valid
    marked repetition; with each repetition's window and mark."""
    entries = []
    for (workload, mode, concurrency, source), repetitions in repetitions.items():
        entry = dict(workload=workload, mode=mode, concurrency=concurrency, rate_source=source,
                     windows=[point["window"] for point in repetitions],
                     client_bound=[point.get("client_bound") for point in repetitions])
        bound = lower_bound([point.get("client_bound") for point in repetitions if point["valid"]])
        if mode != load.CLOSED_LOOP:
            entry.update(lower_bound=None, why="an open loop is not marked client_bound: its arrival conformance "
                                               "(deviation) tells whether the client kept up")
        elif bound is None:
            entry.update(lower_bound=None, why="no valid repetition marked client_bound or not")
        else:
            entry.update(lower_bound=bound)
        entries.append(entry)
    return entries


def lower_bound(marks):
    """Whether repetitions of client_bound `marks` (True, False or None each) make their throughput a lower
    bound: True with one True, False with every one False, else None."""
    if True in marks:
        return True
    return False if marks and all(mark is False for mark in marks) else None


def stop_bounded(ctx, proc, seconds):
    """Signal `proc` if it still runs: its exit status (None if it outlived the bound and was killed)."""
    if proc.poll() is None:
        ctx.signal(proc, SIGTERM)
    try:
        return ctx.wait(proc, seconds)
    except Exception:
        ctx.signal(proc, SIGKILL)
        ctx.wait(proc, ctx.config["seconds"]["kill"])
        return None


def merging_offloads(text):
    """`ethtool -k` output's MERGING_OFFLOADS: {name: dict(on=, fixed=)}, those it lists."""
    found = {}
    for line in text.splitlines():
        name, _, state = line.strip().partition(": ")
        if name in MERGING_OFFLOADS:
            found[name] = dict(on=state.split()[0] == "on", fixed="[fixed]" in state)
    return found


class SegmentCapture(load.StackHook):
    """Each measured window's segments on the client VF, a labelled diagnostic (config "capture"): tcpdump in
    the client namespace on the observer CPU, both directions of the load port, headers only, from before the
    run connects (each connection's handshake names its tuple, matched to the ntcp shim's connections by it)
    for at most SEGMENT_SECONDS and SEGMENT_PACKETS, the pcap kept in the case's output; with the client VF's
    MERGING_OFFLOADS when it started (on, received segments reach the capture merged: a gap inside a burst of
    the target's shows as separate packets, segments of one burst as one). tcpdump that does not capture, or
    exits other than 0 or by SIGTERM, is a problem of the window."""
    key = "segment_capture"

    def __init__(self, root, sleep=time.sleep):
        self.root, self.sleep = Path(root), sleep

    def begin(self, ctx, window):
        _, text = ctx.run(ctx.client_argv(["ethtool", "-k", ctx.client_interface]), f"{window}-ethtool-k",
                          COMMAND_SECONDS, check=True)
        pcap = ctx.out / SEGMENT_FILE.format(window=window)
        pcap.unlink(missing_ok=True)
        argv = ctx.client_argv([str(self.root / TCPDUMP), "-i", ctx.client_interface, "-n", "-s", str(SEGMENT_SNAPLEN),
                                "-c", str(SEGMENT_PACKETS), "-B", str(SEGMENT_BUFFER_KIB), "-G", str(SEGMENT_SECONDS),
                                "-W", "1", "--immediate-mode", "--time-stamp-precision=nano", "-w", str(pcap),
                                f"tcp and host {ctx.server_address} and port {ctx.config['port']}"],
                               cpus=ctx.cpus["observer"])
        proc, log = ctx.start(argv, f"{window}-segments")
        end = time.monotonic() + CAPTURE_START_SECONDS
        while "listening on" not in tail(log):
            if proc.poll() is not None or time.monotonic() > end:
                stop_bounded(ctx, proc, CAPTURE_STOP_SECONDS)
                raise RuntimeError(f"{window}: segment capture did not start within {CAPTURE_START_SECONDS} s: "
                                   f"{tail(log, 500)}")
            self.sleep(CAPTURE_POLL)
        return dict(proc=proc, log=log, pcap=pcap, argv=argv, started=time.time(), offloads=merging_offloads(text))

    def end(self, ctx, window, state):
        proc = state["proc"]
        ended_by_itself = proc.poll() is not None
        status = stop_bounded(ctx, proc, CAPTURE_STOP_SECONDS)
        pcap = Path(state["pcap"])
        if pcap.exists():
            os.chmod(pcap, 0o644)
        record = dict(argv=state["argv"], pcap=pcap.name, bytes=pcap.stat().st_size if pcap.exists() else None,
                      snaplen=SEGMENT_SNAPLEN, seconds_bound=SEGMENT_SECONDS, packets_bound=SEGMENT_PACKETS,
                      started=state["started"], stopped=time.time(), ended_by_itself=ended_by_itself,
                      exit_status=status, output=tail(state["log"], 500), offloads=state["offloads"])
        problems = [] if status in (0, -SIGTERM) else [f"segment capture: tcpdump exited with status {status}: "
                                                       f"{tail(state['log'], 300)}"]
        return record, problems


class ReceiveWindows(load.StackHook):
    """Each measured window's receive windows, recorded only (never a problem): a capture on the client
    VF of the target's segments to the client (tcpdump in the client namespace on the observer CPU,
    headers only, at most CAPTURE_PACKETS, from before the run connects; the window each connection
    advertised: spdk_windows.advertised()), on a stack of kernel sockets the target's connections as
    `ss -tmie` and TCP_WINDOW_CLAMP show them early in the window and near its end (spdk_windows run in
    the stack's namespace on the observer CPU), and the socket buffers utcp logged for the window's
    queue pairs. What a stack does not have is None with the reason. While tcpdump runs (from before the
    run connects until CAPTURE_PACKETS or the window's end; `started` and `stopped` beside the window's
    load loop in measure.json tell how long), its packets are tapped in the client VF's receive path, on
    the CPUs the VF's IRQs are pinned to."""
    key = "receive_windows"

    def __init__(self, root, python, kernel_sockets, seconds, sleep=time.sleep):
        self.root, self.python, self.kernel_sockets = Path(root), python, kernel_sockets
        self.seconds, self.sleep = seconds, sleep

    def begin(self, ctx, window):
        state = dict(log_offset=len(tail(ctx.server.log, 1 << 30)) if ctx.server else 0, capture=None, sampler=None)
        state["capture"] = self.start_capture(ctx, window)
        if self.kernel_sockets:
            out = Path(ctx.work) / f"{window}-sockets.json"
            out.unlink(missing_ok=True)
            argv = ctx.server_argv([self.python, "-I", str(WINDOWS), "--port", str(ctx.config["port"]), "--at",
                                    str(WINDOW_EARLY_SECONDS), str(max(WINDOW_EARLY_SECONDS,
                                                                       self.seconds - WINDOW_LATE_MARGIN)),
                                    "--out", str(out)], cpus="observer")
            try:
                proc, log = ctx.start(argv, f"{window}-sockets")
                state["sampler"] = dict(proc=proc, log=log, out=out, argv=argv)
            except OSError as error:
                state["sampler"] = dict(error=f"{type(error).__name__}: {error}", argv=argv)
        return state

    def start_capture(self, ctx, window):
        tcpdump = self.root / TCPDUMP
        if not os.access(tcpdump, os.X_OK):
            return dict(error=f"the guest root has no {TCPDUMP}")
        pcap = Path(ctx.work) / f"{window}-windows.pcap"
        pcap.unlink(missing_ok=True)
        argv = ctx.client_argv([str(tcpdump), "-i", ctx.client_interface, "-n", "-Q", "in", "-s", str(CAPTURE_SNAPLEN),
                                "-c", str(CAPTURE_PACKETS), "-B", str(CAPTURE_BUFFER_KIB), "--immediate-mode",
                                "--time-stamp-precision=nano", "-w", str(pcap),
                                f"tcp and src host {ctx.server_address} and src port {ctx.config['port']}"],
                               cpus=ctx.cpus["observer"])
        try:
            proc, log = ctx.start(argv, f"{window}-capture")
        except OSError as error:
            return dict(error=f"{type(error).__name__}: {error}", argv=argv)
        end = time.monotonic() + CAPTURE_START_SECONDS
        while "listening on" not in tail(log):
            if proc.poll() is not None or time.monotonic() > end:
                return dict(proc=proc, log=log, pcap=pcap, argv=argv,
                            error=f"tcpdump did not capture within {CAPTURE_START_SECONDS} s: {tail(log, 500)}")
            self.sleep(CAPTURE_POLL)
        return dict(proc=proc, log=log, pcap=pcap, argv=argv, started=time.time())

    def stop(self, ctx, proc, seconds):
        return stop_bounded(ctx, proc, seconds)

    def end(self, ctx, window, state):
        capture = state["capture"]
        record = dict(argv=capture.get("argv"), packets_bound=CAPTURE_PACKETS, error=capture.get("error"))
        if "proc" in capture:
            ended_by_itself = capture["proc"].poll() is not None
            record.update(exit_status=self.stop(ctx, capture["proc"], CAPTURE_STOP_SECONDS),
                          ended_by_itself=ended_by_itself, started=capture.get("started"), stopped=time.time(),
                          output=tail(capture["log"], 500))
            try:
                found = windows.advertised(windows.read_pcap(Path(capture["pcap"]).read_bytes()), ctx.server_address,
                                           ctx.config["port"])
                record.update(connections=found, summary=windows.capture_summary(found))
            except (OSError, windows.ReadError) as error:
                record.update(connections=None, summary=None, error=record["error"] or f"{type(error).__name__}: {error}")
        sockets = self.sockets(ctx, state["sampler"])
        text = tail(ctx.server.log, 1 << 30)[state["log_offset"]:] if ctx.server else ""
        lines = buffer_lines(text)
        return dict(capture=record, sockets=sockets, buffers=dict(qpairs=len(lines), sizes=size_counts(lines))), []

    def sockets(self, ctx, sampler):
        if not self.kernel_sockets:
            return dict(samples=None, unknown="the stack's sockets are not the kernel's: no ss, no TCP_WINDOW_CLAMP")
        record = dict(argv=sampler.get("argv"), error=sampler.get("error"))
        if "proc" in sampler:
            record["exit_status"] = self.stop(ctx, sampler["proc"], SAMPLER_STOP_SECONDS)
            try:
                record["samples"] = json.loads(Path(sampler["out"]).read_text())["samples"]
            except (OSError, ValueError, KeyError) as error:
                record.update(samples=None, error=record["error"] or f"no samples: {type(error).__name__}: {error} "
                                                                     f"{tail(sampler['log'], 500)}")
        else:
            record["samples"] = None
        return record

    def complete(self, fields, point):
        """Per kernel-socket sample, the spread over its connections of rcv_ssthresh / rb, of the
        scaling ratio TCP_WINDOW_CLAMP gives and of its gap from Linux's default (the early sample is
        after the first data); the capture's summary stands as end() made it."""
        samples = (fields.get("sockets") or {}).get("samples")
        if samples:
            fields["sockets"]["summary"] = [
                dict(after_seconds=s.get("after_seconds"), connections=None if s["connections"] is None
                     else len(s["connections"]),
                     ssthresh_per_rb=windows.spread([c["ssthresh_per_rb"] for c in s["connections"] or []]),
                     ratio=windows.spread([(c["ratio"] or {}).get("r") for c in s["connections"] or []]),
                     gap=windows.spread([(c["ratio"] or {}).get("gap") for c in s["connections"] or []]))
                for s in samples]
        return fields, {}, []


class Spdk(GuestPlugin):
    def root(self, ctx, name):
        return Path(ctx.paths["roots"][name])

    def client_irq_cpus(self, peer):
        """The client VF's IRQs on the peer CPUs no load thread of the case runs on (CLIENT_IRQ_RULE: the peer
        CPUs less the measured windows' and the parity runs' first LOAD_THREADS and the verify run's first
        VERIFY threads), so the client's receive softirqs never queue ahead of a load thread on its CPU (c178).
        None left raises."""
        load_cpus = sorted(set(peer[:LOAD_THREADS]) | set(peer[:VERIFY["threads"]]))
        spare = [cpu for cpu in peer if cpu not in load_cpus]
        if not spare:
            raise ValueError(f"spdk: no peer CPU of {peer} runs no load thread (load CPUs {load_cpus}) to take the "
                             "client VF's IRQs")
        return dict(rule=CLIENT_IRQ_RULE, load=load_cpus, cpus=spare)

    def save_record(self, ctx):
        save(ctx.out / "spdk.json", ctx.spdk)

    def rpc(self, ctx, method, params=None):
        return rpc(ctx.spdk_rpc, method, params, ctx.config["seconds"]["rpc"])

    def prepare(self, ctx):
        directory = Path(tempfile.mkdtemp(prefix="spdk-rpc-"))
        ctx.spdk_rpc_dir, ctx.spdk_rpc = directory, directory / "rpc.sock"
        config = spdk_server.target_config(ctx.config, ctx.server_address)
        save(ctx.out / spdk_server.CONFIG_FILE, config)
        ctx.spdk = dict(build=ctx.config.get("build"), memory=ctx.config["memory"], probes=0, rpc=str(ctx.spdk_rpc),
                        config=str(ctx.out / spdk_server.CONFIG_FILE))
        ctx.spdk_last_probe, ctx.spdk_ready_line = 0.0, False
        # the active client (start_active()); whether the idle stop left the target stopped; the logs
        # of the targets the idle stop stopped and started again
        ctx.spdk_active, ctx.spdk_down, ctx.spdk_stopped_logs = None, False, []

    def server(self, ctx):
        config = ctx.config
        argv = spdk_server.argv(ctx.paths["variant"], ctx.case["owners"], ctx.cpus["target"], config["mem_mib"],
                                ctx.spdk_rpc, ctx.out / spdk_server.CONFIG_FILE, list(ctx.native.get("args") or []),
                                config["stock"])
        env = {} if config["stock"] else dict(SPDK_MUX_STATS=str(ctx.work / STATS_FILE))
        ctx.spdk.update(argv=argv, env=env, cpus=ctx.cpus["target"])
        return Server(argv, env=env)

    def launched(self, ctx, process):
        ctx.spdk_rpc = Path(process["argv"][process["argv"].index("--rpc-socket") + 1])
        ctx.spdk.update(argv=process["argv"], env=process["env"], cpus=process["cpus"], rpc=str(ctx.spdk_rpc))
        # the buffers its connections run with, which record_socket_buffers() needs: the launcher's configurations
        ctx.spdk["launched_buffers"] = launched_buffers(ctx.case["stack"], process["argv"], process["env"])
        if ctx.case["stack"] == "ix":
            extras = process["argv"][process["argv"].index("--socket-mux-extras") + 1].split()
            config = stack_native.parse_ix_cfg(Path(extras[extras.index("--config") + 1]).read_text())
            ctx.native["ix"] = dict(config=config, tcp=stack_native.ix_tcp(config))

    # -- client namespace ----------------------------------------------------

    def client_command(self, ctx, command, *argv):
        return ctx.client_argv([str(self.root(ctx, "guest") / PYTHON), "-B", "-s", str(CLIENT), command, "--host",
                                ctx.server_address, "--port", str(ctx.config["port"]), *map(str, argv)])

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        """A command: (exit status or None if it outlived <seconds>, its output)."""
        proc, log = ctx.start(argv, name, stdout=stdout)
        try:
            code = ctx.wait(proc, seconds)
        except Exception:
            ctx.signal(proc, SIGKILL)
            ctx.wait(proc, ctx.config["seconds"]["kill"])
            code = None
        return code, tail(log)

    def ready(self, ctx):
        # at most one probe a second
        wait = ctx.spdk_last_probe + ATTEMPT_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.spdk_last_probe = time.monotonic()
        ctx.spdk["probes"] += 1
        log = tail(ctx.server.log, 1 << 20)
        eal = eal_initializer(log)
        if eal:
            ctx.spdk["eal"] = eal
        refusal = ctx.case["kind"] == "refuse"
        if not ctx.spdk_ready_line:
            # stock logs no ready line: its listener over RPC and the probe alone
            ctx.spdk_ready_line = ctx.config["stock"] or spdk_server.READY_LINE in log
            if not ctx.spdk_ready_line and not refusal:
                return False
        try:
            subsystems = self.rpc(ctx, "nvmf_get_subsystems")
        except (OSError, RpcError, ValueError) as error:
            ctx.spdk["last_rpc_error"] = f"{type(error).__name__}: {error}"
            if not refusal:
                return False
            subsystems = []
        listening = any(s.get("nqn") == ctx.config["nqn"] and any(
            a.get("traddr") == ctx.server_address and a.get("trsvcid") == str(ctx.config["port"])
            for a in s.get("listen_addresses") or []) for s in subsystems)
        if not listening and not refusal:
            return False
        seconds = ctx.config["seconds"]["probe"]
        code, output = self.bounded(ctx, self.client_command(ctx, "probe", "--timeout", seconds), "probe",
                                    seconds + 5)
        if refusal:
            with (ctx.out / "refusal.log").open("a") as record:
                record.write(f"probe {ctx.spdk['probes']}: exit status {code}: {output.strip()[-300:]}\n")
        return code == 0

    def client(self, ctx):
        config, seconds, owners = ctx.config, ctx.config["seconds"], ctx.case["owners"]
        problems = []
        try:
            reactors = self.rpc(ctx, "framework_get_reactors")["reactors"]
            ctx.spdk["reactors"] = [r.get("lcore") for r in reactors]
            if len(reactors) != owners:
                problems.append(f"the target runs {len(reactors)} reactors, not one per owner ({owners})")
        except (OSError, RpcError, KeyError, ValueError) as error:
            problems.append(f"framework_get_reactors: {type(error).__name__}: {error}")
        gate = dict(owners=owners, attempts=[], poll_groups=[], served=[], problems=[])
        end = time.monotonic() + seconds["gate"]
        for attempt in range(config["gate"]["attempts"]):
            if problems or time.monotonic() > end:
                break
            out = ctx.out / f"integrity-{attempt}.json"
            out.unlink(missing_ok=True)
            code, output = self.bounded(ctx, self.client_command(
                ctx, "integrity", "--nqn", config["nqn"], "--qpairs", owners, "--attempt", attempt,
                "--blocks", config["blocks"], "--block-size", config["block_size"],
                "--region-blocks", config["gate"]["region_blocks"], "--timeout", seconds["request"],
                "--out", out), f"integrity-{attempt}", seconds["attempt"])
            record = read_json(out)
            if record is None:
                gate["problems"].append(f"integrity run {attempt} exited with status {code} without a record: "
                                        f"{output[-1500:]}")
                break
            gate["attempts"].append(record)
            if record["problems"] or code != 0:
                if not record["problems"]:
                    gate["problems"].append(f"integrity run {attempt} exited with status {code}")
                break
            try:
                stats = self.rpc(ctx, "nvmf_get_stats")
            except (OSError, RpcError, ValueError) as error:
                gate["problems"].append(f"nvmf_get_stats: {type(error).__name__}: {error}")
                break
            gate["poll_groups"] = stats["poll_groups"]
            gate["served"] = served_groups(stats)
            if len(gate["served"]) >= owners:
                break
        save(ctx.out / "gate.json", gate)
        ctx.spdk["gate"] = dict(attempts=len(gate["attempts"]), served=gate["served"])
        if not problems:
            problems += gate_problems(gate, owners)
        if ctx.server.proc.poll() is not None:
            problems.append(f"the target exited with status {ctx.server.proc.returncode} during the client phase")
        if not problems and not ctx.case.get("measure"):
            problems += self.idle_stop(ctx) or self.start_active(ctx)
        return dict(problems=problems)

    # -- the functional case's stops -------------------------------------------

    def owner_ends(self, ctx, log):
        """The owners whose end the target's `log` names, and problems unless that is every owner
        once; (None, []) on a stack whose owners utcp does not end (OWNER_ENDS)."""
        if ctx.case["stack"] not in OWNER_ENDS:
            return None, []
        ended = sorted(int(n) for n in OWNER_ENDED.findall(tail(log, 1 << 20)))
        owners = list(range(ctx.case["owners"]))
        return ended, ([] if ended == owners else
                       [f"the owners that logged their end (utcp: owner N ended) are {ended}, not {owners}"])

    def idle_stop(self, ctx):
        """SIGINT to the gate's target, idle: a clean exit within the stop budget, every owner ended
        and, where the stack keeps a status file (ntcp), that status judged as the case phase judges
        the last one (a counter snapshot before the stop, stacks.native.status_problems); then the
        target starts again, without the stale status, and serves (every owner listens, as far as
        the status tells, and ready()) within the ready budget."""
        seconds = ctx.config["seconds"]
        log = ctx.server.log
        record = ctx.spdk["idle_stop"] = dict(signal="SIGINT")
        path, token = ctx.native.get("status"), None
        # as the case phase: a server that wrote no status runs no stack library keeping one
        if path and stack_native.server_status(ctx.native) is None:
            path = None
        if path:
            token = f"{ctx.case['name']}-idle-before-stop"
            _, waiting, waited = stack_native.snapshot(ctx.native, token)
            record["snapshot"] = dict(token=token, unanswered=waiting, seconds=waited)
        ctx.spdk_down = True
        try:
            code = ctx.stop_server(spdk_server.STOP, seconds["stop"])
        except Exception:
            ctx.stop_server(SIGKILL, seconds["kill"])
            record.update(signal="SIGKILL", exit_status=None)
            return [f"idle stop: the target did not exit within {seconds['stop']} s of SIGINT"]
        record["exit_status"] = code
        if code != 0:
            return [f"idle stop: the target exited with status {code} on SIGINT"]
        ended, problems = self.owner_ends(ctx, log)
        if ended is not None:
            record["owners_ended"] = ended
        if path:
            status = stack_native.server_status(ctx.native)
            shutil.copyfile(path, ctx.out / IDLE_STATUS_FILE)
            problems += stack_native.status_problems(status, token, ctx.native["lcores"],
                                                     autocorking=ctx.native["autocorking"])
            for stale in (Path(path), Path(path + ".snapshot")):
                stale.unlink(missing_ok=True)
        if problems:
            return [f"idle stop: {problem}" for problem in problems]
        # the target exited: this starts it again (server())
        ctx.spdk_stopped_logs.append(log)
        ctx.restart_server(spdk_server.STOP, seconds["stop"])
        ctx.spdk_down = False
        ctx.spdk_ready_line = False
        end = time.monotonic() + ctx.budget.ready
        while not (self.listening(ctx) and self.ready(ctx)):
            if ctx.server.proc.poll() is not None:
                return [f"the restarted target exited with status {ctx.server.proc.returncode} before it was ready"]
            if time.monotonic() > end:
                return [f"the restarted target was not ready in {ctx.budget.ready} s"]
            time.sleep(0.05)
        return []

    def listening(self, ctx):
        """Whether every owner listens on the plugin's ports, as far as the stack's status file tells
        (none: True), as the case phase's readiness."""
        status = stack_native.server_status(ctx.native) if ctx.native.get("status") else None
        return status is None or not stack_native.unserved(status, ctx.ports)

    def start_active(self, ctx):
        """The active client against the restarted target, until every I/O queue read back a round
        (within seconds["active"]); stop() stops the target under it."""
        config, seconds = ctx.config, ctx.config["seconds"]
        ready, out = ctx.work / ACTIVE_READY, ctx.out / "active.json"
        ready.unlink(missing_ok=True)
        out.unlink(missing_ok=True)
        proc, log = ctx.start(self.client_command(
            ctx, "active", "--nqn", config["nqn"], "--qpairs", ctx.case["owners"], "--blocks", config["blocks"],
            "--block-size", config["block_size"], "--region-blocks", config["gate"]["region_blocks"],
            "--timeout", seconds["request"], "--seconds", seconds["active_limit"], "--ready", ready, "--out", out),
            "active")
        ctx.spdk_active = dict(proc=proc, log=log, out=out)
        ctx.spdk["active_stop"] = dict(ready=False)
        end = time.monotonic() + seconds["active"]
        while not ready.exists():
            if proc.poll() is not None:
                return [f"the active client exited with status {proc.returncode} before every I/O queue read back "
                        f"a round: {tail(log)[-1500:]}"]
            if time.monotonic() > end:
                return [f"the active client's I/O queues did not all read back a round in {seconds['active']} s"]
            time.sleep(0.05)
        ctx.spdk["active_stop"]["ready"] = True
        return []

    def end_active(self, ctx, active, stopped):
        """The active client after the target's exit (at `stopped`): it must exit within
        seconds["request"] (and kill), every I/O queue ended by the target, no read differing."""
        seconds = ctx.config["seconds"]
        proc = active["proc"]
        try:
            code = ctx.wait(proc, seconds["request"] + seconds["kill"])
        except Exception:
            ctx.signal(proc, SIGKILL)
            ctx.wait(proc, seconds["kill"])
            code = None
        record = ctx.spdk["active_stop"]
        record.update(exit_status=code, seconds_after_stop=round(time.monotonic() - stopped, 3))
        if code is None:
            return [f"active stop: the client's I/O queues did not end within "
                    f"{seconds['request'] + seconds['kill']} s of the target's exit"]
        run = read_json(active["out"])
        if run is None:
            return [f"active stop: the client exited with status {code} without a record: "
                    f"{tail(active['log'])[-1500:]}"]
        record.update(rounds=run["rounds"], ends=run["ends"], writes=run["writes"], reads=run["reads"],
                      mismatches=run["mismatches"])
        problems = [f"active stop: {problem}" for problem in run["problems"]]
        if code != 0 and not problems:
            problems.append(f"active stop: the client exited with status {code}")
        return problems

    # -- measurement ---------------------------------------------------------

    def verify(self, ctx):
        """Xylem's readback-compare mode once over the first verify_blocks blocks: (record, problems)."""
        config, seconds = ctx.config, ctx.config["seconds"]
        workload = verify_workload(config)
        threads = list(ctx.cpus["peer"][:VERIFY["threads"]])
        output = ctx.work / "verify.json"
        output.unlink(missing_ok=True)
        profile = ctx.work / "verify.toml"
        profile.write_text(load.profile("spdk", f"{ctx.server_address}:{config['port']}", workload, threads,
                                        VERIFY["connections"], load.CLOSED_LOOP, None, seconds["verify"], output,
                                        VERIFY["pending"]))
        xylem = self.root(ctx, load.LOAD_ROOT) / load.XYLEM
        code, log = load.bounded(ctx, ctx.client_argv([str(xylem), "-P", str(profile)], cpus=threads), "verify",
                                 seconds["verify"] + load.GRACE_SECONDS)
        record = dict(threads=len(threads), connections_per_thread=VERIFY["connections"], pending=VERIFY["pending"],
                      read_percent=VERIFY["read_percent"], lba_count=config["verify_blocks"], exit_status=code)
        try:
            run = load.summary(json.loads(output.read_text()), load.CONNECTION_DISPATCH)
        except (OSError, ValueError, KeyError, TypeError) as error:
            return record, [f"Xylem's readback-compare run: exit status {code}, no valid output ({error}): {log}"]
        record.update(throughput_rps=run["throughput_rps"], verdict=run["verdict"], requests=run["requests"])
        found = load.issues(code, run, False)
        return record, [f"Xylem's readback-compare run: {load.describe(found, log)}"] if found else []

    def parity(self, ctx, points, workload):
        """spdk_nvmf_perf at the shape of the workload's Xylem point of parity concurrency, beside
        that point's median throughput, MiB/s and mean latency over its valid repetitions, its load CPUs
        and client_bound marks (and lower_bound()), and the ratio of each; perf's CPUs (`client`, the
        point's load CPUs) with their busy fraction over the run, bound None (PERF_POLLS), and each poll
        group's I/O queue pairs and completed I/O over the run with its reactor's lcore (`poll_groups`: where
        perf's queues were placed): (record, problems)."""
        config, settings = ctx.config, ctx.config["measure"]
        spec = WORKLOADS[workload.name]
        concurrency = config["parity_concurrency"]
        threads, queues, pending = parity_shape(spec, concurrency, ctx.cpus["peer"][:LOAD_THREADS])
        argv = perf_argv(str(self.root(ctx, "client") / PERF), config, spec, threads, queues, pending,
                         ctx.server_address, settings)
        record = dict(workload=workload.name, concurrency=concurrency, threads=len(threads),
                      queues_per_thread=queues, pending=pending, block_size=spec["block_size"],
                      read_percent=spec["read_percent"], access=spec["access"], sock_impl=PERF_SOCK,
                      warmup=settings["warmup"], window=settings["window"], argv=argv)
        window = re.compile(re.escape(f"{workload.name}-{load.CLOSED_LOOP}-{concurrency}") + r"(-r\d+)?")
        mine = [p for p in points if window.fullmatch(p["window"]) and p["mode"] == load.CLOSED_LOOP and p["valid"]]
        means = []
        for point in mine:
            result = read_json(ctx.work / f"{point['window']}-window.json")
            try:
                means.append(load.summary(result, load.CONNECTION_DISPATCH, len(point["load_threads"]["groups"]))["mean_us"])
            except (ValueError, KeyError, TypeError) as error:
                return record, [f"parity {workload.name}: {point['window']}: unreadable Xylem output ({error})"]
        if mine:
            throughput = statistics.median(p["throughput_rps"] for p in mine)
            record["xylem"] = dict(windows=[p["window"] for p in mine], throughput_rps=throughput,
                                   mib_s=throughput * spec["block_size"] / (1 << 20), mean_us=statistics.median(means),
                                   load_cpus=mine[0]["load_threads"]["cpus"],
                                   client_bound=[p.get("client_bound") for p in mine],
                                   lower_bound=lower_bound([p.get("client_bound") for p in mine]))
        else:
            record["xylem"] = None
        output = ctx.out / f"perf-{workload.name}.txt"
        groups = PollGroups(ctx.spdk_rpc, config["seconds"]["rpc"])
        try:
            lcores = thread_lcores(rpc(ctx.spdk_rpc, "framework_get_reactors",
                                       timeout=config["seconds"]["rpc"])["reactors"])
            served = groups.read()
        except (OSError, RpcError, KeyError, ValueError) as error:
            return record, [f"parity {workload.name}: poll groups: {type(error).__name__}: {error}"]
        before = cpu_ticks(PROC_STAT.read_text(), threads)
        code, log = self.bounded(ctx, ctx.client_argv(argv, cpus=threads), f"perf-{workload.name}",
                                 settings["warmup"] + settings["window"] + config["seconds"]["perf_grace"],
                                 stdout=output)
        record["client"] = dict(cpus=list(threads), bound=None, why=PERF_POLLS,
                                busy=busy_fractions(before, cpu_ticks(PROC_STAT.read_text(), threads)))
        record["exit_status"] = code
        try:
            last = groups.read()
        except (OSError, RpcError, KeyError, ValueError) as error:
            return record, [f"parity {workload.name}: poll groups: {type(error).__name__}: {error}"]
        record["poll_groups"] = {name: dict({key: last[name][key] - served.get(name, {}).get(key, 0)
                                             for key in last[name]}, lcore=lcores.get(name)) for name in sorted(last)}
        try:
            perf = perf_totals(tail(output, 1 << 20))
        except ValueError as error:
            return record, [f"parity {workload.name}: spdk_nvmf_perf exited with status {code}: {error}: {log}"]
        if code != 0:
            return dict(record, perf=perf), [f"parity {workload.name}: spdk_nvmf_perf exited with status {code}: "
                                             f"{log}"]
        record["perf"] = perf
        if record["xylem"]:
            xylem, total = record["xylem"], perf["total"]
            record["ratio"] = dict(iops=xylem["throughput_rps"] / total["iops"] if total["iops"] else None,
                                   mib_s=xylem["mib_s"] / total["mib_s"] if total["mib_s"] else None,
                                   mean_latency=xylem["mean_us"] / total["mean_us"] if total["mean_us"] else None)
        return record, []

    def measure(self, ctx):
        record, problems = self.verify(ctx)
        ctx.spdk["verify"] = record
        if problems:
            ctx.measure_results(points=[], problems=problems, verify=record)
            return problems
        ctx.measure_results(verify=record)
        found = workloads(ctx.config)
        seconds = ctx.config["seconds"]["rpc"]
        ctx.profile_owner = lambda: qpair_owner(
            rpc(ctx.spdk_rpc, "framework_get_reactors", timeout=seconds)["reactors"],
            rpc(ctx.spdk_rpc, "nvmf_get_stats", timeout=seconds))
        # the owners' statistics first: they mark the placement the Observer's stands beside (stock has none)
        owner_stats = [] if ctx.config["stock"] else [NvmeOwnerStats(ctx.work / STATS_FILE)]
        sweep = load.Sweep(ctx, "spdk", ctx.config["port"],
                           owner_stats
                           + [PollGroups(ctx.spdk_rpc, ctx.config["seconds"]["rpc"]),
                              ReceiveWindows(self.root(ctx, "guest"), str(self.root(ctx, "guest") / PYTHON),
                                             ctx.case["stack"] in stacks.KERNEL_SOCKETS,
                                             ctx.config["measure"]["window"])]
                           + ([SegmentCapture(self.root(ctx, "guest"))] if ctx.config.get("capture") else []),
                           ctx.cpus["peer"][:LOAD_THREADS])
        problems = sweep.sweep(found)
        ctx.measure_results(client_bound=client_bounds(sweep.repetitions), cpu_accounting=REACTORS_POLL)
        if problems:
            return problems
        parity = []
        for workload in found:
            entry, more = self.parity(ctx, sweep.points, workload)
            parity.append(entry)
            problems += more
            ctx.measure_results(parity=parity, problems=sweep.problems + problems)
            if more:
                break
        return problems

    # -- lifecycle and verdicts ----------------------------------------------

    def stop(self, ctx):
        """SIGINT (the target's shutdown) and a clean exit within the stop budget, else SIGKILL and a
        problem; every owner ended (owner_ends()); under the active client, its end (end_active())."""
        seconds = ctx.config["seconds"]
        if ctx.spdk_down:
            # the idle stop failed and recorded why
            ctx.spdk["stop"] = None
            return []
        log = ctx.server.log
        try:
            code, signal = ctx.stop_server(spdk_server.STOP, seconds["stop"]), "SIGINT"
        except Exception:
            code, signal = ctx.stop_server(SIGKILL, seconds["kill"]), "SIGKILL"
        stopped = time.monotonic()
        ctx.spdk["stop"] = dict(signal=signal, exit_status=code)
        if signal != "SIGINT":
            problems = [f"the target did not exit within {seconds['stop']} s of SIGINT"]
        elif code != 0:
            problems = [f"the target exited with status {code} on SIGINT"]
        else:
            ended, problems = self.owner_ends(ctx, log)
            if ended is not None:
                ctx.spdk["stop"]["owners_ended"] = ended
        if ctx.spdk_active is not None:
            problems += self.end_active(ctx, ctx.spdk_active, stopped)
        return problems

    def keep_stats(self, ctx):
        text = tail(ctx.work / STATS_FILE, 200000)
        if text:
            (ctx.out / STATS_FILE).write_text(text)

    def record_socket_buffers(self, ctx):
        """The queue pairs' socket buffers (socket_buffers()) of every target the case ran into
        case.json and spdk.json; returns their problems (receive_buffer_problems())."""
        logs = ctx.spdk_stopped_logs + ([ctx.server.log] if ctx.server else [])
        record = socket_buffers("".join(tail(log, 1 << 30) for log in logs), ctx.case["stack"], ctx.native.get("ix"),
                                ctx.config["stock"], ctx.spdk.get("launched_buffers"))
        ctx.spdk["socket_buffers"] = record
        ctx.case_fields(socket_buffers=record)
        return receive_buffer_problems(record, ctx.case["stack"])

    def verdict(self, ctx, result):
        problems = list(result["problems"]) + self.record_socket_buffers(ctx)
        ctx.spdk["problems"] = problems
        self.keep_stats(ctx)
        self.save_record(ctx)
        return problems

    def refusal(self, ctx, record):
        problems = refusal_problems(record, ctx.case["owners"])
        ctx.spdk.update(refusal=dict(record, problems=problems))
        self.keep_stats(ctx)
        self.save_record(ctx)
        return problems

    def cleanup(self, ctx):
        directory = getattr(ctx, "spdk_rpc_dir", None)
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)


PLUGIN = Spdk()
