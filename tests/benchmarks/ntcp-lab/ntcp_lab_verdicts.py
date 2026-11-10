"""ntcp-lab's reading of dpdk_echo's output and its verdicts.

A run fails when it did not exit 0, reports errors > 0, requests = 0 or
handoffs_dropped > 0, or reports a steering code other than the one it requested
(none 1, rss 2, rules 3). Without --isolate, handed_off above 2% of requests
fails rss and rules (the device's hash, or the members' rules, put each segment
on its owner's queue), and handed_off below half of (N-1)/N of requests fails
none (queue 0 receives everything and member 0 hands off the flows of the other
N-1). dpdk_echo has no total of received segments, so the ratios are taken
against requests. Reported, not judged: the STEERING, FLOW and RSS lines, what
auto chose and the isolated run's handed_off/requests.
"""
import json
from pathlib import Path

from ntcp_lab_runs import STEERING_CODES, STEERING_NAMES

# stderr lines of dpdk_echo kept per run, by their first word.
LINES = ("EAL", "PORT", "STEERING", "FLOW", "RSS", "MEMBER", "ERROR", "NOTE")
# Most handed_off per request under rss and rules: 2 / 100.
ALIGNED = (2, 100)


def read(path):
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


def value(text):
    for kind in (int, float):
        try:
            return kind(text)
        except ValueError:
            pass
    return text


def metrics(stdout):
    """METRIC name=value lines: {name: int, float or text}."""
    found = {}
    for line in stdout.splitlines():
        if line.startswith("METRIC ") and "=" in line:
            name, _, text = line[len("METRIC "):].partition("=")
            found[name.strip()] = value(text.strip())
    return found


def lines(stderr):
    """dpdk_echo's LINES by kind, and its fatal 'dpdk_echo: ...' lines."""
    found = {kind: [] for kind in (*LINES, "fatal")}
    for line in stderr.splitlines():
        kind = line.split(" ", 1)[0]
        if kind in LINES:
            found[kind].append(line)
        elif line.startswith("dpdk_echo: "):
            found["fatal"].append(line)
    return found


def problems(run):
    """A run's problems: run = {name, members, steering, isolate, exit_status, timed_out, metrics}."""
    name, found = run["name"], run["metrics"]
    out = []

    def metric(key):
        number = found.get(key)
        if type(number) is not int:
            out.append(f"{name}: no METRIC {key} (got {number!r})")
            return None
        return number

    if run.get("timed_out"):
        out.append(f"{name}: dpdk_echo did not finish in time and was killed")
    elif run["exit_status"] != 0:
        out.append(f"{name}: dpdk_echo exited with status {run['exit_status']}")
    errors, requests = metric("errors"), metric("requests")
    if errors:
        out.append(f"{name}: {errors} errors")
    if requests == 0:
        out.append(f"{name}: no request completed")
    members = run["members"]
    if members is None:
        return out
    dropped, handed, code = metric("handoffs_dropped"), metric("handed_off"), metric("steering")
    if dropped:
        out.append(f"{name}: {dropped} handoffs dropped")
    steering = run["steering"]
    if steering in STEERING_CODES and code is not None and code != STEERING_CODES[steering]:
        out.append(f"{name}: METRIC steering={code} ({STEERING_NAMES.get(code, 'unknown')}), "
                   f"not {STEERING_CODES[steering]} ({steering})")
    if run["isolate"] or not requests or handed is None:
        return out
    if steering in ("rss", "rules") and handed * ALIGNED[1] > ALIGNED[0] * requests:
        out.append(f"{name}: handed off {handed} packets for {requests} requests, above "
                   f"{ALIGNED[0]}% under {steering}")
    if steering == "none" and 2 * members * handed < (members - 1) * requests:
        out.append(f"{name}: handed off {handed} packets for {requests} requests, below half of "
                   f"({members}-1)/{members} under none")
    return out


def ratio(run):
    handed, requests = run["metrics"].get("handed_off"), run["metrics"].get("requests")
    if type(handed) is int and type(requests) is int and requests:
        return round(handed / requests, 6)
    return None


def report(runs):
    """What the case reports without judging: auto's choice and the isolated runs' handed_off/requests."""
    auto = {run["name"]: dict(steering=run["metrics"].get("steering"),
                              chosen=STEERING_NAMES.get(run["metrics"].get("steering")),
                              lines=run["lines"]["STEERING"])
            for run in runs if run["steering"] == "auto"}
    isolate = {run["name"]: dict(handed_off=run["metrics"].get("handed_off"),
                                 requests=run["metrics"].get("requests"), ratio=ratio(run))
               for run in runs if run["isolate"]}
    return dict(auto=auto, isolate=isolate)


def save(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, indent=2) + "\n")
