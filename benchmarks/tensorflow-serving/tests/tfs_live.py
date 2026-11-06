"""TensorFlow Serving's live mlx5 matrix: the plan, the server configuration
and every verdict, shared by the host (runtime_matrix.py), the guest
(runtime_guest.py) and the sandbox self-test (selftest.py).

Nothing here touches hardware, starts a process or reads the guest: the
functions take values and return values (or problems, a list of strings,
empty when the check passed). The per-backend native configuration and CPU
roles are Knot's (mlx5_backends), unchanged.
"""
import collections
import json
import math
import re
import time

from mlx5_backends import PCI, configure, roles

# Every variant the matrix runs: the stock binary on kernel sockets with
# gRPC's own engine, then the socket-mux backends, Knot's eleven.
STOCK = "stock"
BACKENDS = ("linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "iip", "fstack", "demikernel")
VARIANTS = (STOCK, *BACKENDS)
# One native EAL owner: they serve with one owner and must refuse two.
SINGLE_OWNER = ("fstack", "demikernel")
WORKERS_BY_BACKEND = {b: [1] if b in SINGLE_OWNER else [1, 2] for b in BACKENDS}
# The native dataplane process sampled with the server, by its executable name.
DATAPLANE = {"tas": "tas", "vpp": "vpp", "caladan": "iokerneld"}
# Backends run in Knot's mlx5 discovery namespace (mlx5_guest.Guest.platform).
DISCOVERY = ("mtcp",)

TARGET, PEER, PORT = "198.18.0.1", "198.18.0.2", 8500
SERVER_PCI, CLIENT_PCI = PCI, "0000:00:04.0"
MODEL_NAME = "ranking"
METHOD = "tensorflow.serving.PredictionService/Predict"
# Knot's fixed 17-vCPU guest (mlx5_backends.roles): the peer CPUs run the
# clients, the observer CPU the guest harness and perf. The server gets
# every other CPU but the backend's daemon (helper) CPUs.
GUEST_CPUS = 17

LOADS = {
    "one": dict(requests=20000, candidates=1, connections=8, concurrency=32),
    "ten": dict(requests=2000, candidates=10, connections=8, concurrency=32),
}
LOAD_SEEDS = {"one": 1, "ten": 2}
# The flamegraph run: closed-loop one-candidate load for load_seconds, and
# perf from <delay> seconds into it for <seconds>.
FLAME = dict(event="cpu-clock", frequency=499, call_graph="dwarf", seconds=20, delay=10, load_seconds=45,
             connections=8, concurrency=32, candidates=1, pool=1000, seed=7)

# gRPC's synchronous server runs every call on a thread of its quota
# (--grpc_max_threads) and answers RESOURCE_EXHAUSTED ("Server Threadpool
# Exhausted") when its last poller takes a call without quota for another
# one. A thread that answered a call holds its quota until it runs again,
# while the client's next call is already in flight: the quota covers the
# clients' calls in flight twice. It is a ceiling only (gRPC starts threads
# on demand and keeps at most two idle pollers).
GRPC_MIN_THREADS = 2 * max(load["concurrency"] for load in (*LOADS.values(), FLAME))

# The engine rewrites its statistics file (by rename) every 500 ms.
STATS_REWRITES, STATS_WAIT_SECONDS = 2, 10

TOLERANCE = 1e-4
MIN_ACCEPTED = 18
MIN_BYTES = 440000
MIN_SAMPLES = 2000
MIN_MATCHES = 20

# Frames a flamegraph must show, each in at least MIN_MATCHES samples.
TENSORFLOW = r"tensorflow::"
GRPC = r"grpc_core::|grpc::|grpc_event_engine::"
SOCKET_MUX = r"mux_|run_owner"
KERNEL = (r"tcp_sendmsg|tcp_recvmsg|tcp_v4_rcv|tcp_v4_do_rcv|ep_poll|do_epoll_wait|__x64_sys_|"
          r"entry_SYSCALL_64")
POSIX_ENGINE = r"PosixEndpoint|PosixEventEngine|Epoll1Poller|PollPoller|posix_engine"
DPDK = r"rte_|mlx5_"
# The stack's own native frames.
NATIVE = {
    STOCK: KERNEL,
    "linux": KERNEL,
    "gvisor": r"gvisor\.dev/|gvisor_|tcpip\.|stack\.\(\*",
    # IX's socket layer, batched system calls and Dune: lwIP's TCP and DPDK
    # alone are not IX's own frames.
    "ix": r"\bix_[a-z_]+|\bbsys_[a-z_]+|\bdune_[a-z_]+",
    # mTCP's API and its per-core run loop: DPDK alone is not mTCP's own
    # frames.
    "mtcp": r"\bmtcp_[A-Za-z_]+|MTCPRunThread|RunMainLoop",
    # TAS's application library (in the server): DPDK alone is not TAS's
    # own frames.
    "tas": r"\btas_[a-z_]+|\bflextcp_[a-z_]+",
    # Caladan's runtime in the server: its TCP, softirq and green-thread
    # scheduler. The guest kernel's TCP (tcp_v4_rcv, ...) and DPDK alone
    # are not Caladan's own frames.
    "caladan": (r"\btcp_(rx|tx|conn)_[a-z_]+|\btcp_(readv2|writev2|read_wait|write_wait|read_finish|"
                r"write_finish|queue_recv|handle_timeouts)\b|\bsoftirq_[a-z_]+|\bthread_(yield|ready|"
                r"park_and_preempt_enable)\b"),
    # Seastar's reactor, network stack and futures: DPDK alone is not
    # Seastar's own frames.
    "seastar": r"\bseastar::",
    # VPP's communications library (in the server): DPDK alone is not
    # VPP's own frames.
    "vpp": r"\bvppcom_[a-z_]+|\bvls_[a-z_]+",
    # IIP's run loop and its packet, TCP and ARP operations: DPDK alone is
    # not IIP's own frames.
    "iip": r"\biip_[a-z_]+",
    # F-Stack's API and its run loop: FreeBSD's TCP and DPDK alone are not
    # F-Stack's own frames.
    "fstack": r"\bff_[a-z_]+",
    # Demikernel's API and its Rust crate (Catnip, its inetstack): DPDK
    # alone is not Demikernel's own frames.
    "demikernel": r"\bdemi_[a-z_]+|demikernel|catnip",
}
# The native dataplane's own frames, in its process (DATAPLANE).
DATAPLANE_FRAMES = {
    # TAS's fast path: its flow, application-context and kernel-queue
    # handling, and its per-core loop.
    "tas": r"\bfast_(flows|appctx|actx|kernel)_[a-z_]+|\bdataplane_loop\b",
    # VPP's graph dispatch, TCP and session layers.
    "vpp": r"\bvlib_[a-z_]+|\bdispatch_node\b|\btcp4_[a-z_]+|\bsession_[a-z_]+",
    # iokerneld's dataplane loop, its NIC receive and its runtimes' command
    # and control queues.
    "caladan": r"\bdataplane_loop\b|\bdp_clients_[a-z_]+|\brx_burst\b|\bcommands_rx\b",
}


# ---------------------------------------------------------------------------
# Plan
# ---------------------------------------------------------------------------

def case_name(variant, owners):
    return variant if variant == STOCK else f"{variant}-{owners}"


def plan_cases(variants, workers, flamegraphs=False):
    """The cases of <variants> at the owner counts <workers>, in order. A
    serving case runs the model on its owners; a refusal case starts a
    single-owner backend with two owners, which must exit non-zero without
    serving. With <flamegraphs>, each variant's one-owner case (stock: its
    only one) also records the flamegraph."""
    if not variants or len(set(variants)) != len(variants) or any(v not in VARIANTS for v in variants):
        raise ValueError(f"unknown, empty or duplicate variant selection {variants}; variants: "
                         + ", ".join(VARIANTS))
    if not workers or len(set(workers)) != len(workers) or any(type(n) is not int or n not in (1, 2)
                                                                 for n in workers):
        raise ValueError("workers must be 1, 2 or 1,2")
    cases = []
    for variant in variants:
        if variant == STOCK:
            cases.append(dict(name=STOCK, variant=STOCK, backend=None, owners=None, kind="serve",
                              flamegraph=flamegraphs))
            continue
        for owners in workers:
            kind = "serve" if owners in WORKERS_BY_BACKEND[variant] else "refuse"
            cases.append(dict(name=case_name(variant, owners), variant=variant, backend=variant, owners=owners,
                              kind=kind, flamegraph=flamegraphs and kind == "serve" and owners == 1))
    return cases


# ---------------------------------------------------------------------------
# Server configuration
# ---------------------------------------------------------------------------

def cpu_budget(variant, owners):
    """The server's CPUs and thread counts in Knot's guest. Knot's roles for
    the backend at <owners> (stock: Linux's with one owner) give the target
    (owner) CPUs, the native daemon's helper CPUs, the peer CPUs (the
    clients) and the observer CPU (the guest harness, perf). The server
    gets every CPU but the peer, observer and helper ones; its owners are
    among them. TF's intra- and inter-op pools and the engine's callback
    pool get one thread per server CPU left by the owners, and the gRPC
    server at most four threads per server CPU, but never fewer than
    GRPC_MIN_THREADS."""
    role = roles("linux" if variant == STOCK else variant, owners or 1)
    reserved = set(role["peer"]) | set(role["observer"]) | set(role["helper"])
    server = [cpu for cpu in range(GUEST_CPUS) if cpu not in reserved]
    if not set(role["target"]) <= set(server):
        raise ValueError(f"{variant}: owner CPUs {role['target']} outside the server CPUs {server}")
    compute = max(1, len(server) - (owners or 0))
    return dict(server=server, target=role["target"], helper=role["helper"], client=role["peer"],
                observer=role["observer"], tf_intra_op=compute, tf_inter_op=compute,
                engine_threads=None if variant == STOCK else compute,
                grpc_max_threads=max(4 * len(server), GRPC_MIN_THREADS))


def cpu_list(cpus):
    return ",".join(map(str, cpus))


def server_config(variant, owners, out, build, model, stats_path, port=PORT, discovery=None):
    """The server's argv and environment, and the native daemon's argv.

    The engine owners <owners> (TFS_ENGINE_OWNERS) are the native owners of
    Knot's configuration for the backend at that count (mTCP num_cores,
    Seastar --smp/--cpuset, IX cpu, IIP lcores, the TAS/VPP/Caladan
    daemons), written to <out>. Single-owner backends keep their one native
    EAL owner whatever <owners> asks for: the engine must refuse a second
    owner itself. On mTCP the server runs in Knot's discovery namespace
    <discovery>."""
    budget = cpu_budget(variant, owners if variant == STOCK or variant not in SINGLE_OWNER else 1)
    env, extra, daemon = {}, [], None
    if variant != STOCK:
        native = 1 if variant in SINGLE_OWNER else owners
        env, extra, daemon = configure(variant, native, out, build)
        env = dict(env, TFS_ENGINE_OWNERS=str(owners), TFS_ENGINE_STATS=str(stats_path),
                   TFS_ENGINE_THREADS=str(budget["engine_threads"]))
    prefix = []
    if variant in DISCOVERY:
        if not discovery:
            raise ValueError(f"{variant} runs in Knot's discovery namespace, none given")
        prefix = ["ip", "netns", "exec", discovery]
    argv = [*prefix, "taskset", "-c", cpu_list(budget["server"]), build["executable"], f"--port={port}",
            "--rest_api_port=0", f"--model_name={MODEL_NAME}", f"--model_base_path={model}",
            f"--tensorflow_intra_op_parallelism={budget['tf_intra_op']}",
            f"--tensorflow_inter_op_parallelism={budget['tf_inter_op']}",
            f"--grpc_max_threads={budget['grpc_max_threads']}"]
    if extra:
        argv += ["--", *extra]
    return dict(argv=argv, env=env, daemon=daemon, cpus=budget, native_owners=None if variant == STOCK else
                (1 if variant in SINGLE_OWNER else owners))


def daemon_cpus(variant, budget):
    """Knot's daemon CPUs: the helper ones, and on Caladan also the target
    CPUs iokerneld hands out."""
    return sorted(set(budget["helper"] + (budget["target"] if variant == "caladan" else [])))


# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------

def ratings(response):
    """The served ratings of a grpcurl Predict response (JSON text or object)."""
    value = json.loads(response) if isinstance(response, str) else response
    rating = value["outputs"]["rating"]
    if rating.get("dtype") != "DT_FLOAT":
        raise ValueError(f"rating dtype {rating.get('dtype')}")
    return [float(v) for v in rating.get("floatVal", [])]


def check_ratings(expected, response):
    """Returns (served ratings, largest difference, problems)."""
    try:
        served = ratings(response)
    except (ValueError, KeyError, TypeError) as error:
        return None, None, [f"unreadable Predict response: {error}"]
    if len(served) != len(expected):
        return served, None, [f"{len(served)} ratings served for {len(expected)} inputs"]
    worst = max((abs(a - b) for a, b in zip(served, expected)), default=0.0)
    if not math.isfinite(worst) or worst > TOLERANCE:
        return served, worst, [f"served ratings differ from the SavedModel's by {worst} (> {TOLERANCE})"]
    return served, worst, []


def check_load(summary, requests=None):
    """tfs-ranking-load's summary: every request completed, no error, a
    positive rate and the four latency percentiles."""
    problems = []
    if not isinstance(summary, dict):
        return ["no load summary"]
    count, errors = summary.get("count"), summary.get("errors")
    if type(count) is not int or count < (requests or 1):
        problems.append(f"{count} requests completed of {requests}")
    if errors != 0:
        problems.append(f"{errors} errors")
    if not isinstance(summary.get("rps"), (int, float)) or not summary["rps"] > 0:
        problems.append(f"rps {summary.get('rps')}")
    latency = summary.get("latency_ms") or {}
    for key in ("p50", "p90", "p99", "p999"):
        if not isinstance(latency.get(key), (int, float)) or not latency[key] > 0:
            problems.append(f"latency {key} {latency.get(key)}")
    return problems


def stats_totals(stats):
    owners = stats.get("owners") or []
    return {key: sum(int(o.get(key, 0)) for o in owners)
            for key in ("accepted", "connected", "received_bytes", "sent_bytes")}


def check_stats(stats, backend, owners, client_vf):
    """The engine statistics after the case's last client request: the
    backend, every one of the case's owners having accepted a connection, at
    least MIN_ACCEPTED connections and MIN_BYTES each way, and the client
    VF's counters, read after the statistics, at least the owners' totals (it
    sent what they received, received what they sent)."""
    if not isinstance(stats, dict):
        return ["no engine statistics"]
    problems = []
    if stats.get("backend") != backend:
        problems.append(f"statistics name the backend {stats.get('backend')!r}, not {backend!r}")
    listed = stats.get("owners")
    if not isinstance(listed, list) or len(listed) != owners:
        return problems + [f"statistics list {len(listed) if isinstance(listed, list) else None} owners, "
                           f"not {owners}"]
    idle = [i for i, o in enumerate(listed) if int(o.get("accepted", 0)) < 1]
    if idle:
        problems.append(f"owners {idle} accepted no connection")
    total = stats_totals(stats)
    if total["accepted"] < MIN_ACCEPTED:
        problems.append(f"{total['accepted']} connections accepted, fewer than {MIN_ACCEPTED}")
    for key in ("received_bytes", "sent_bytes"):
        if total[key] < MIN_BYTES:
            problems.append(f"{total[key]} {key.replace('_', ' ')}, fewer than {MIN_BYTES}")
    if client_vf is None:
        problems.append("no client VF counters")
    else:
        if client_vf["tx_bytes"] < total["received_bytes"]:
            problems.append(f"client VF sent {client_vf['tx_bytes']} bytes, fewer than the owners received "
                            f"({total['received_bytes']})")
        if client_vf["rx_bytes"] < total["sent_bytes"]:
            problems.append(f"client VF received {client_vf['rx_bytes']} bytes, fewer than the owners sent "
                            f"({total['sent_bytes']})")
    return problems


def check_client_vf(client_vf):
    """Kernel-socket servers (stock) have no engine statistics: the client
    VF itself must have moved MIN_BYTES each way."""
    if client_vf is None:
        return ["no client VF counters"]
    return [f"client VF {key} {client_vf[key]}, fewer than {MIN_BYTES}"
            for key in ("tx_bytes", "rx_bytes") if client_vf[key] < MIN_BYTES]


def counter_delta(before, after):
    """The client VF's netdev counter deltas; a counter that went back
    (reset) is a failure."""
    delta = {key: after[key] - before[key] for key in ("tx_bytes", "rx_bytes")}
    if any(value < 0 for value in delta.values()):
        raise ValueError(f"client VF counters went back: {before} -> {after}")
    return delta


def client_window(before, after, **narrower):
    """case.json's client_vf counters: the deltas from <before> (before the
    first client request) to <after> (after the last one), and under
    "windows" the deltas from <before> to each <narrower> snapshot."""
    record = dict(counter_delta(before, after), before=before, after=after)
    record["windows"] = {name: dict(counter_delta(before, snapshot), after=snapshot)
                         for name, snapshot in narrower.items()}
    return record


class StatsTimeout(Exception):
    """The statistics file was not rewritten in time."""


def await_rewrites(identity, rewrites=STATS_REWRITES, seconds=STATS_WAIT_SECONDS, poll=0.05, sleep=time.sleep,
                   clock=time.monotonic):
    """Waits until <identity>() (the statistics file's identity, None while
    absent) has changed <rewrites> times; returns the seconds waited. Called
    after the last client request: the first rewrite may come from a write
    that read the counters before that request ended, the second one was
    started after the first one's rename, so after the call. Raises
    StatsTimeout after <seconds>."""
    started, last, seen = clock(), identity(), 0
    while seen < rewrites:
        if clock() - started > seconds:
            raise StatsTimeout(f"the statistics file was rewritten {seen} times in {seconds} s, not {rewrites}")
        sleep(poll)
        current = identity()
        if current is not None and current != last:
            seen += 1
            last = current
    return round(clock() - started, 3)


def refusal_problems(exit_status, served):
    """A refused second owner: the server exited by itself with a non-zero
    status (<exit_status> None if it had to be stopped) and never served."""
    problems = []
    if exit_status is None:
        problems.append("the server did not exit by itself")
    elif type(exit_status) is not int or exit_status == 0:
        problems.append(f"the server exited with status {exit_status}")
    if served:
        problems.append("the server served a Predict")
    return problems


# ---------------------------------------------------------------------------
# Flamegraphs
# ---------------------------------------------------------------------------

def parse_folded(text):
    """Folded stacks ('frame;frame;... count' per line) as (frames, count)."""
    stacks = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        stack, _, count = line.rpartition(" ")
        if not stack or not count.isdigit():
            raise ValueError(f"folded line {number} is not 'stack count': {line[:200]!r}")
        stacks.append((stack.split(";"), int(count)))
    return stacks


def required_frames(variant):
    """The frame patterns a variant's flamegraph must show, by name."""
    wanted = dict(tensorflow=TENSORFLOW, grpc=GRPC)
    if variant != STOCK:
        wanted["socket_mux"] = SOCKET_MUX
    wanted["native"] = NATIVE[variant]
    if variant in DATAPLANE_FRAMES:
        wanted["dataplane"] = DATAPLANE_FRAMES[variant]
    if variant in (STOCK, "linux"):
        wanted["kernel"] = KERNEL
    if variant == STOCK:
        wanted["posix_engine"] = POSIX_ENGINE
    return wanted


def analyze_folded(text, variant, top=15):
    """Samples, samples per required frame pattern, and the hottest frames
    (leaf: self samples; inclusive: samples with the frame anywhere)."""
    stacks = parse_folded(text)
    patterns = {name: re.compile(pattern) for name, pattern in required_frames(variant).items()}
    matches = dict.fromkeys(patterns, 0)
    leaf, inclusive, roots = collections.Counter(), collections.Counter(), collections.Counter()
    for frames, count in stacks:
        roots[frames[0]] += count
        leaf[frames[-1]] += count
        for frame in set(frames[1:]):
            inclusive[frame] += count
        for name, pattern in patterns.items():
            if any(pattern.search(frame) for frame in frames[1:]):
                matches[name] += count
    return dict(samples=sum(count for _, count in stacks), stacks=len(stacks), matches=matches,
                patterns=required_frames(variant), threads=dict(roots.most_common(top)),
                top_leaf=leaf.most_common(top), top_inclusive=inclusive.most_common(top))


def flame_problems(analysis, variant, commands):
    problems = []
    if analysis["samples"] < MIN_SAMPLES:
        problems.append(f"{analysis['samples']} samples, fewer than {MIN_SAMPLES}")
    for name, count in analysis["matches"].items():
        if count < MIN_MATCHES:
            problems.append(f"{count} samples with {name} frames ({analysis['patterns'][name]}), "
                            f"fewer than {MIN_MATCHES}")
    if not any("tensorflow_model" in c for c in commands):
        problems.append(f"the server is not among the sampled processes {commands}")
    if variant in DATAPLANE and not any(DATAPLANE[variant] in c for c in commands):
        problems.append(f"the {DATAPLANE[variant]} dataplane is not among the sampled processes {commands}")
    return problems


HEADER = re.compile(r"^\S.*?\s(\d+)/(\d+)\s")


def samples_by_pid(lines):
    """Samples per process id in 'perf script -F +pid' output (the header
    line of every sample: 'comm pid/tid ...')."""
    counts = collections.Counter()
    for line in lines:
        if line[:1] not in ("", " ", "\t", "\n"):
            match = HEADER.match(line)
            if match:
                counts[int(match.group(1))] += 1
    return counts


def flame_meta(owners, load, commands, analysis, call_graph=None, **extra):
    """<variant>.meta.json."""
    return dict(event=FLAME["event"], frequency=FLAME["frequency"], seconds=FLAME["seconds"],
                call_graph=call_graph or FLAME["call_graph"], owners=owners,
                load_args=dict(connections=FLAME["connections"], concurrency=FLAME["concurrency"],
                               candidates=FLAME["candidates"], seconds=FLAME["load_seconds"]),
                load=load, commands=list(commands), samples=analysis["samples"], matches=analysis["matches"],
                top_leaf=analysis["top_leaf"], top_inclusive=analysis["top_inclusive"],
                threads=analysis["threads"], **extra)
