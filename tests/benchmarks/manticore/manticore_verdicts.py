"""Manticore's guest-side verdicts: functions of values (problems are lists of
strings, empty when a check passed), shared by guest.py and the self-tests.
Standard library only; installed next to guest.py in the guest root.
"""
import json
import os
from pathlib import Path
import re
import time

import manticore_workload as workload

# How searchd names the one-owner rule when it refuses a second owner
# (benchmarks/manticore/upstream/src/mux_owner/owner.c).
REFUSAL = re.compile(r"exactly one network owner|net_workers must be 1")


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


def check_client(summary, connections, churn):
    """client.json: the whole setup ran, <connections> keep-alive connections
    answered every query while all of them were open at once, and every one of
    <churn> one-query connections was answered and closed by the server."""
    if not isinstance(summary, dict):
        return ["no client summary (client.json)"]
    problems = list(summary.get("problems") or [])
    setup, keep, short = (summary.get(k) or {} for k in ("setup", "keepalive", "churn"))
    if not integer(setup.get("statements")) or setup.get("completed") != setup["statements"]:
        problems.append(f"the setup ran {setup.get('completed')} of {setup.get('statements')} statements")
    if not (integer(keep.get("connections")) and keep["connections"] >= connections):
        problems.append(f"{keep.get('connections')} keep-alive connections, expected at least {connections}")
    elif keep.get("completed") != keep["connections"]:
        problems.append(f"{keep.get('completed')} of {keep['connections']} keep-alive connections answered every query")
    if not (integer(keep.get("max_open")) and keep["max_open"] >= connections):
        problems.append(f"{keep.get('max_open')} keep-alive connections open at once, expected at least {connections}")
    if not (integer(short.get("connections")) and short["connections"] >= churn):
        problems.append(f"{short.get('connections')} one-query connections, expected at least {churn}")
    elif short.get("server_closed") != short["connections"]:
        problems.append(f"{short.get('server_closed')} of {short['connections']} one-query connections "
                        "answered and closed by the server")
    return problems


def check_responses(directory, expected, connections):
    """responses/connNN.json (every query answered as expected.json says on each
    of <connections> keep-alive connections) and responses/churn.json (every
    one-query connection's answer)."""
    directory = Path(directory)
    files = sorted(directory.glob("conn*.json"))
    problems = []
    if len(files) != connections:
        problems.append(f"{len(files)} keep-alive response files, expected {connections}")
    for path in files:
        answers = read_json(path)
        if not isinstance(answers, dict):
            problems.append(f"{path.name}: not a JSON object")
            continue
        missing = sorted(set(expected) - set(answers))
        if missing:
            problems.append(f"{path.name}: no answer for {missing[:5]}")
        problems += [f"{path.name}: {p}" for p in (workload.answer_problem(expected, name, body)
                                                    for name, body in sorted(answers.items())) if p]
    entries = read_json(directory / "churn.json")
    if not isinstance(entries, list):
        return problems + ["churn.json: not a JSON list"]
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            problems.append(f"churn.json entry {index}: {entry!r}")
            continue
        problem = workload.answer_problem(expected, entry.get("name"), entry.get("body"))
        if problem:
            problems.append(f"churn.json entry {index}: {problem}")
    return problems


def check_mysql(text, expected, name=workload.MYSQL_QUERY):
    """mariadb's --batch --skip-column-names output of the count query <name>."""
    value = expected[name]["value"]
    if text is None or text.strip() != str(value):
        return [f"MySQL protocol answer for {name}: {(text or '').strip()[:200]!r}, expected {value}"]
    return []


def stats_totals(stats):
    owners = stats.get("owners") or []
    return {key: sum(int(o.get(key, 0)) for o in owners) for key in ("accepted", "received_bytes", "sent_bytes")}


def check_stats(stats, backend, owners, client_vf, opened, min_bytes):
    """The engine statistics after the case's last client request: the backend,
    the case's <owners> each having accepted a connection, at least the
    <opened> connections the client opened and <min_bytes> each way; and the
    client VF's counters, read after the statistics, at least the owners' totals
    (it sent what they received and received what they sent)."""
    if not isinstance(stats, dict):
        return ["no engine statistics"]
    problems = []
    if stats.get("backend") != backend:
        problems.append(f"statistics name the backend {stats.get('backend')!r}, not {backend!r}")
    listed = stats.get("owners")
    if not isinstance(listed, list) or len(listed) != owners or not all(
            isinstance(o, dict) and all(integer(o.get(k)) and o[k] >= 0
                                        for k in ("accepted", "received_bytes", "sent_bytes")) for o in listed):
        return problems + [f"statistics list owners {listed!r}, expected {owners}"]
    idle = [i for i, o in enumerate(listed) if o["accepted"] < 1]
    if idle:
        problems.append(f"owners {idle} accepted no connection")
    total = stats_totals(stats)
    if total["accepted"] < opened:
        problems.append(f"owners accepted {total['accepted']} connections, fewer than the client's {opened}")
    for key in ("received_bytes", "sent_bytes"):
        if total[key] < min_bytes:
            problems.append(f"owners {key.replace('_', ' ')} {total[key]}, fewer than {min_bytes}")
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


def check_client_vf(client_vf, min_bytes):
    """A kernel-socket server (stock) has no engine statistics: the client VF
    itself moved <min_bytes> each way."""
    if client_vf is None:
        return ["no client VF counters"]
    return [f"client VF {key} {client_vf[key]}, fewer than {min_bytes}"
            for key in ("tx_bytes", "rx_bytes") if client_vf[key] < min_bytes]


def counter_delta(before, after):
    """The client VF's byte counter deltas; a counter that went back is an error."""
    delta = {key: after[key] - before[key] for key in ("tx_bytes", "rx_bytes")}
    if any(value < 0 for value in delta.values()):
        raise ValueError(f"client VF counters went back: {before} -> {after}")
    return dict(delta, before=before, after=after)


def file_identity(path):
    """The statistics file's identity (every rewrite renames a new file over it), None while absent."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_ino, st.st_mtime_ns, st.st_size


class StatsTimeout(Exception):
    pass


def await_rewrites(identity, rewrites, seconds, poll=0.05, sleep=time.sleep, clock=time.monotonic):
    """Wait until <identity>() has changed <rewrites> times; returns the seconds
    waited. Called after the last client request: the first rewrite may come
    from a write that read the counters before that request ended, the second
    one began after the first one's rename, so after the call. Raises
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


def refusal_problems(record, owners):
    """A refused owner count: searchd exited by itself, non-zero, without
    serving, naming the one-owner rule."""
    problems = []
    if record.get("exit_status") is None:
        problems.append(f"searchd did not exit by itself with {owners} owners")
    elif record["exit_status"] == 0:
        problems.append(f"searchd exited with status 0 with {owners} owners")
    if record.get("served"):
        problems.append(f"searchd answered HTTP with {owners} owners")
    if not REFUSAL.search(record.get("diagnostic") or ""):
        problems.append(f"the refusal does not name the one-owner rule: {(record.get('diagnostic') or '')[-400:]!r}")
    return problems
