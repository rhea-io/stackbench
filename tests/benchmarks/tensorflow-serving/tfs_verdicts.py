"""TF Serving's verdicts, moved from benchmarks/tensorflow-serving/tests/tfs_live.py at
fd8ed93c: the served ratings, the loads, the engine statistics against the client
VF's counters, the stock binary's client VF, the refusal diagnostic and the
flamegraph's frames. Pure functions over values (problems: a list of strings,
empty when the check passed), beside the waits on the statistics file.

Standard library, `stacks` and the framework's `profiling` (the guest agent's).
"""
import json
import math
from pathlib import Path
import time

from stacks.frames import Frame, native

# TF Serving's own frames, matched in the user-space part of a stack.
TENSORFLOW = Frame("tensorflow", r"tensorflow::")
GRPC = Frame("grpc", r"grpc_core::|grpc::|grpc_event_engine::")
SOCKET_MUX = Frame("socket-mux", r"\bmux_[a-z0-9_]+|\brun_owner\b")
# gRPC's own POSIX engine, the stock binary's.
POSIX_ENGINE = Frame("posix engine", r"PosixEndpoint|PosixEventEngine|Epoll1Poller|PollPoller|posix_engine")
SERVER_COMMAND = "tensorflow_model"
REFUSAL = "tfs-engine: cannot start {owners} owners on {stack}:"


# ---------------------------------------------------------------------------
# Ratings, loads, statistics and counters
# ---------------------------------------------------------------------------

def ratings(response):
    """The served ratings of a grpcurl Predict response (JSON text or object)."""
    value = json.loads(response) if isinstance(response, str) else response
    rating = value["outputs"]["rating"]
    if rating.get("dtype") != "DT_FLOAT":
        raise ValueError(f"rating dtype {rating.get('dtype')}")
    return [float(v) for v in rating.get("floatVal", [])]


def check_ratings(expected, response, tolerance):
    """Returns (served ratings, largest difference, problems)."""
    try:
        served = ratings(response)
        outputs = sorted(json.loads(response)["outputs"]) if isinstance(response, str) else sorted(response["outputs"])
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        return None, None, [f"unreadable Predict response: {error}"]
    if outputs != ["rating"]:
        return served, None, [f"Predict outputs {outputs}, not exactly rating"]
    if len(served) != len(expected):
        return served, None, [f"{len(served)} ratings served for {len(expected)} inputs"]
    worst = max((abs(a - b) for a, b in zip(served, expected)), default=0.0)
    if not math.isfinite(worst) or worst > tolerance:
        return served, worst, [f"served ratings differ from the SavedModel's by {worst} (> {tolerance})"]
    return served, worst, []


def check_load(summary, requests=None):
    """tfs-ranking-load's summary: every request completed, no error, a positive rate
    and the four latency percentiles."""
    if not isinstance(summary, dict):
        return ["no load summary"]
    problems = []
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


def check_stats(stats, backend, owners, client_vf, min_accepted, min_bytes):
    """The engine statistics after the case's last client request: the backend, every
    one of the case's owners having accepted a connection, at least `min_accepted`
    connections and `min_bytes` each way, and the client VF's counters, read after the
    statistics, at least the owners' totals (it sent what they received, received
    what they sent)."""
    if not isinstance(stats, dict):
        return ["no engine statistics"]
    problems = []
    if stats.get("backend") != backend:
        problems.append(f"statistics name the backend {stats.get('backend')!r}, not {backend!r}")
    listed = stats.get("owners")
    if not isinstance(listed, list) or len(listed) != owners:
        return problems + [f"statistics list {len(listed) if isinstance(listed, list) else None} owners, not {owners}"]
    idle = idle_owners(listed)
    if idle:
        problems.append(f"owners {idle} accepted no connection")
    total = stats_totals(stats)
    if total["accepted"] < min_accepted:
        problems.append(f"{total['accepted']} connections accepted, fewer than {min_accepted}")
    for key in ("received_bytes", "sent_bytes"):
        if total[key] < min_bytes:
            problems.append(f"{total[key]} {key.replace('_', ' ')}, fewer than {min_bytes}")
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


def idle_owners(listed):
    """The indices of the statistics' owners that accepted no connection."""
    return [i for i, o in enumerate(listed) if int(o.get("accepted", 0)) < 1]


def spread(read_stats, owners, connect, limit):
    """Connections beyond the client phase's, at most `limit`, until the engine statistics show
    every one of the case's owners having accepted one: the owners divide the flows by hash, so
    the client phase's few connections leave one of 4 owners without any now and then.
    read_stats() returns the statistics once rewritten since the last connection ended (None when
    unreadable), connect() opens one more connection, completes a request on it and returns its
    problems. Returns (the record: the connections opened, the owners idle at the last reading,
    None where the statistics are unreadable or list other owners; problems: a failed
    connection's). Owners still idle are check_stats()'s problem."""
    opened = 0
    while True:
        stats = read_stats()
        listed = stats.get("owners") if isinstance(stats, dict) else None
        idle = idle_owners(listed) if isinstance(listed, list) and len(listed) == owners else None
        if not idle or opened == limit:
            return dict(connections=opened, limit=limit, idle=idle), []
        opened += 1
        problems = connect()
        if problems:
            return dict(connections=opened, limit=limit, idle=idle), problems


def check_client_vf(client_vf, min_bytes):
    """Kernel-socket servers (stock) have no engine statistics: the client VF itself
    must have moved `min_bytes` each way."""
    if client_vf is None:
        return ["no client VF counters"]
    return [f"client VF {key} {client_vf[key]}, fewer than {min_bytes}"
            for key in ("tx_bytes", "rx_bytes") if client_vf[key] < min_bytes]


def counter_delta(before, after):
    """The client VF's counter deltas; a counter that went back (reset) is a failure."""
    delta = {key: after[key] - before[key] for key in ("tx_bytes", "rx_bytes")}
    if any(value < 0 for value in delta.values()):
        raise ValueError(f"client VF counters went back: {before} -> {after}")
    return delta


def client_window(before, after, **narrower):
    """The client VF's deltas from <before> (before the first client request) to
    <after> (after the last one and the statistics), and under "windows" the deltas
    from <before> to each <narrower> snapshot."""
    record = dict(counter_delta(before, after), before=before, after=after)
    record["windows"] = {name: dict(counter_delta(before, snapshot), after=snapshot)
                         for name, snapshot in narrower.items()}
    return record


class StatsTimeout(Exception):
    """The statistics file was not rewritten in time."""


def file_identity(path):
    """A file's identity: (inode, modification time), None while absent."""
    try:
        status = Path(path).stat()
    except FileNotFoundError:
        return None
    return status.st_ino, status.st_mtime_ns


def await_rewrites(identity, rewrites, seconds, poll=0.05, sleep=time.sleep, clock=time.monotonic):
    """Waits until <identity>() (the statistics file's identity, None while absent) has
    changed <rewrites> times; returns the seconds waited. Called after the last client
    request: the first rewrite may come from a write that read the counters before
    that request ended, the second one started after the first one's rename, so
    after the call. Raises StatsTimeout after <seconds>."""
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


def refusal_problems(record, stack, owners):
    """A refused owner count: the engine's diagnostic in the server's output."""
    wanted = REFUSAL.format(owners=owners, stack=stack)
    if wanted not in (record.get("diagnostic") or ""):
        return [f"no {wanted!r} diagnostic in the server's output"]
    return []


# ---------------------------------------------------------------------------
# Flamegraphs
# ---------------------------------------------------------------------------

def required_frames(stack, stock):
    """The frames a variant's flamegraph must show: TF Serving's, socket-mux's (every
    socket-mux variant), gRPC's POSIX engine (stock) and the stack's own (tests/stacks)."""
    frames = [TENSORFLOW, GRPC]
    if not stock:
        frames.append(SOCKET_MUX)
    frames += list(native(stack))
    if stock:
        frames.append(POSIX_ENGINE)
    return frames


def flame_problems(analysis, record, daemon, min_samples, min_matches):
    """The analysis (profiling.analyze) and the profile's record: enough samples, every
    required frame in enough of them, the server sampled and the stack's daemon too."""
    problems = []
    if analysis["samples"] < min_samples:
        problems.append(f"{analysis['samples']} samples, fewer than {min_samples}")
    for label, found in analysis["matches"].items():
        if found < min_matches:
            problems.append(f"{found} samples with {label} frames ({analysis['patterns'][label]}), "
                            f"fewer than {min_matches}")
    if not any(SERVER_COMMAND in c for c in record["commands"]):
        problems.append(f"the server is not among the sampled processes {record['commands']}")
    if daemon:
        sampled = [t for pid, t in record["targets"].items()
                   if t["role"] == "daemon" and record["samples_by_pid"].get(pid)]
        if not sampled:
            problems.append(f"the stack's daemon is not among the sampled processes {record['commands']}")
    return problems


def flame_meta(flame, owners, load, record, analysis):
    """<variant>.meta.json."""
    return dict(event=flame["event"], frequency=flame["frequency"], seconds=flame["seconds"],
                call_graph=flame["call_graph"], owners=owners,
                load_args=dict(connections=flame["connections"], concurrency=flame["concurrency"],
                               candidates=flame["candidates"], seconds=flame["load_seconds"]),
                load=load, commands=list(record["commands"]),
                samples_by_pid=record["samples_by_pid"], targets=record["targets"],
                samples=analysis["samples"], matches=analysis["matches"], patterns=analysis["patterns"],
                top_leaf=analysis["top_leaf"], top_inclusive=analysis["top_inclusive"], threads=analysis["threads"],
                perf={k: record[k] for k in ("argv", "exit_status", "seconds", "data_bytes", "script_bytes",
                                             "folded_bytes", "svg_bytes")})


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
