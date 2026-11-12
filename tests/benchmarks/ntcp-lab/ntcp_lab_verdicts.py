"""ntcp-lab's reading of dpdk_echo's output and its verdicts.

A run fails when it did not exit 0, reports errors > 0 (a differing echo
among them), requests = 0 or handoffs_dropped > 0, or reports a steering code
other than the one it requested (none 1, rss 2, rules 3). Without --isolate,
handed_off above 2% fails rss and rules (the device's hash, or the members'
rules, put each segment on its owner's queue), and handed_off below half of
(N-1)/N fails none (queue 0 receives everything and member 0 hands off the
flows of the other N-1). A 16-octet run takes these ratios against requests,
one segment each way; a TSO run (--request-size 65536, 16384 or 2000: 46, 12
or 2 segments a request) against METRIC received, the frames its queues
received.

A TSO run also fails unless echoed_bytes is requests x the request size, every
worker's queue offers TSO (t<k>_tso = 1), every worker with requests had
aggregates segmented (t<k>_segmented > 0), segmentation_refused = 0, and the
peer's TcpInCsumErrors and IpExtInCsumErrors did not grow over the run (nstat
in the client namespace before and after it: `nstat -a -s -z`, absolute
values). Not every segment is aggregated (a request's short tail leaves alone
where the device takes no PSH in an aggregate, every PMD but mlx5), so only
the 2000-octet run asks it, and off mlx5 that run is not asked for aggregates
at all (t<k>_segmented > 0 included: 1448 octets alone form none).

Every TSO run on mlx5 (mlx5()) also fails unless each worker whose queue
offers TSO reports t<k>_tso_psh = 1: ntcp lets an aggregate carry PSH and FIN
on its last segment on mlx5 alone (ntcp 0c80f05), so 0 or no metric there is
a broken opt-in.

A TSO run's capture at the peer (ntcp_lab_capture.py) is read into its
segmentation's `capture`: tcpdump's record and the analysis of its runs, with
their problems (PSH or FIN before the last segment of a run, a step other than
MSS, a capture not taken, cut short by drops or empty). The 64 KiB runs only
record them. A segment run's (--request-size 16384 or 2000, CAPTURE_FAILS)
capture is also read aggregate by aggregate (ntcp_lab_capture.aggregates()),
and fails the run when it was not taken, tcpdump failed or dropped, it holds
no data segment, or any aggregate carries flags other than ACK alone before
its last segment, a payload other than MSS before it, or a frame above the
peer's MTU; on mlx5 also when a judged message is not one aggregate of the
request's shape (12 segments ending in 456 octets, 2 ending in 552) or no
message could be judged. The 2000-octet run on mlx5 fails unless segmented is
within 10% of requests: each request is one aggregate there, and without PSH
in an aggregate it would be none (1448 alone is no aggregate; the 552-octet
tail leaves scalar), so this is the counters' proof that no tail leaves on its
own. Off mlx5, or where no queue offers TSO, the mlx5-only checks are skipped
and the skip recorded (skipped()).

mlx5 is known from the server VF's device record: vendor 0x15b3 bound to
mlx5_core, whose DPDK PMD is the mlx5 PCI driver (ethdev driver_name
"mlx5_pci", one of the two names ntcp keeps PSH for); dpdk_echo prints no
driver name.

Reported, not judged: the STEERING, FLOW and RSS lines, what auto chose, the
isolated runs' handed_off/requests, and per run its segmentation (the PORT
line's tso=, tso_queues, segmented, segmentation_refused, segmented/requests,
the workers' backend_backpressure, requests, and transmitted and received
frames per request; for a segment run per worker its frames beyond its
aggregates' segments per request, (t<k>_transmitted - n t<k>_segmented) /
t<k>_requests with n the request's segments, 12 or 2), the PMD, the mlx5-only
checks skipped, the workers' t<k>_tso_psh and the peer's deltas of TcpRetransSegs,
TcpExtTCPOFOQueue, TcpExtTCPDSACK* and its VF's `ethtool -S` *csum_none and
*wqe_err counters, whichever its driver has; for a segment run the capture's
gap before each aggregate's last segment, the gaps inside an aggregate above
ntcp_lab_capture.GAP_NS (none cuts it), the segments carrying CWR and the
flows' first requests left under the initial window (exempt from the shape).
"""
import json
from pathlib import Path
import re

import ntcp_lab_capture
from ntcp_lab_runs import MSS, REQUEST_SIZE, SEGMENT_RUNS, STEERING_CODES, STEERING_NAMES, shape

# stderr lines of dpdk_echo kept per run, by their first word.
LINES = ("EAL", "PORT", "STEERING", "FLOW", "RSS", "MEMBER", "ERROR", "NOTE")
# Most handed_off per request (per received frame in a TSO run) under rss and rules: 2 / 100.
ALIGNED = (2, 100)
# The peer's snapshots around a run, and its counters: those that fail a TSO run when they grow,
# and those recorded (by name, and by prefix in nstat's; ethtool's by the end of their name).
SNAPSHOTS = ("before", "after")
CHECKSUM_ERRORS = ("TcpInCsumErrors", "IpExtInCsumErrors")
RECORDED = ("TcpRetransSegs", "TcpExtTCPOFOQueue")
RECORDED_PREFIX = "TcpExtTCPDSACK"
ETHTOOL_RECORDED = re.compile(r"(csum_none|wqe_err)$")
NSTAT_LINE = re.compile(r"(\w+)\s+(\d+)(\s|$)")
ETHTOOL_LINE = re.compile(r"\s*([^:\s]+):\s+(\d+)\s*$")
PORT_TSO = re.compile(r"\stso=(\S+)")
# The request sizes whose TSO runs' capture problems fail them; the others' are only recorded.
CAPTURE_FAILS = frozenset(SEGMENT_RUNS)
# The server VF's device record (the guest's identify()) of mlx5, and the ethdev driver name of its PMD.
MLX5_VENDOR, MLX5_DRIVER, MLX5_PMD = "0x15b3", "mlx5_core", "mlx5_pci"
# The 2000-octet run's segmented, within this fraction of its requests on mlx5: one aggregate a request.
SEGMENTED_TOLERANCE = (1, 10)
TWO_SEGMENTS = 2000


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


def nstat(text):
    """`nstat -a -s -z`'s counters: {name: value}."""
    return {m[1]: int(m[2]) for line in text.splitlines() if not line.startswith("#")
            for m in [NSTAT_LINE.match(line)] if m}


def ethtool(text):
    """`ethtool -S`'s counters: {name: value}."""
    return {m[1]: int(m[2]) for line in text.splitlines() for m in [ETHTOOL_LINE.match(line)] if m}


def recorded(name):
    return name in CHECKSUM_ERRORS or name in RECORDED or name.startswith(RECORDED_PREFIX)


def peer(paths):
    """The peer's snapshots around a run: paths = {before, after: {done, nstat, ethtool}} (guest.py).
    {probes: {before, after: each probe's exit status or error, None: not taken}, nstat, ethtool:
    the recorded counters' deltas, None unless both snapshots of the probe exited 0}."""
    taken = {}
    for when in SNAPSHOTS:
        text = read(paths[when]["done"])
        taken[when] = json.loads(text) if text else None
    deltas = {}
    for probe, parse, keep in (("nstat", nstat, recorded), ("ethtool", ethtool, ETHTOOL_RECORDED.search)):
        if not all(taken[when] and taken[when].get(probe) == 0 for when in SNAPSHOTS):
            deltas[probe] = None
            continue
        before, after = (parse(read(paths[when][probe])) for when in SNAPSHOTS)
        deltas[probe] = {k: after[k] - before[k] for k in sorted(after) if k in before and keep(k)}
    return dict(probes=taken, **deltas)


def capture(record, request_size, mtu):
    """A TSO run's capture: guest.py's record of its tcpdump with the pcap's `analysis`
    (ntcp_lab_capture.analyse(); None when it could not be read, the reason in `errors`) and, for a
    segment run, its `aggregates` (ntcp_lab_capture.aggregates() at MSS and the peer's `mtu`); None
    when none was started."""
    if record is None:
        return None
    found = dict(record, errors=list(record.get("errors", [])), analysis=None, partial=None)
    if request_size in SEGMENT_RUNS:
        found["aggregates"] = None
    try:
        packets, found["partial"] = ntcp_lab_capture.read_pcap(Path(record["pcap"]).read_bytes())
        found["analysis"] = ntcp_lab_capture.analyse(packets)
        if request_size in SEGMENT_RUNS:
            found["aggregates"] = ntcp_lab_capture.aggregates(packets, *shape(request_size), MSS, mtu)
    except (OSError, ntcp_lab_capture.CaptureError) as error:
        found["errors"].append(f"{record['pcap']}: {error}")
    return found


def pmd(device):
    """The DPDK PMD of the server VF's device record {pci, driver, vendor, device}: MLX5_PMD for an
    mlx5 VF bound to mlx5_core, else None (unknown)."""
    return MLX5_PMD if device and (device.get("vendor"), device.get("driver")) == (MLX5_VENDOR, MLX5_DRIVER) else None


def mlx5(run):
    return pmd(run.get("device")) == MLX5_PMD


def tso_queues(run):
    """The workers whose queue offers TSO (METRIC t<k>_tso = 1)."""
    return [k for k in range(workers(run)) if run["metrics"].get(f"t{k}_tso") == 1]


def skipped(run):
    """The mlx5-only checks a TSO run skipped, each {check, reason}: t<k>_tso_psh, and for a segment
    run the request's shape and (2000 octets) segmented against requests and per worker."""
    if run["request_size"] == REQUEST_SIZE:
        return []
    checks = ["tso_psh"]
    if run["request_size"] in SEGMENT_RUNS:
        checks.append("shape")
    if run["request_size"] == TWO_SEGMENTS:
        checks += ["segmented_requests", "segmented_workers"]
    reason = (None if mlx5(run) and tso_queues(run) else
              f"not mlx5 (device {run.get('device')})" if not mlx5(run) else "no queue offers TSO")
    return [] if reason is None else [dict(check=check, reason=reason) for check in checks]


def workers(run):
    """dpdk_echo's workers: one per member, or per --ip."""
    return run["members"] or len(run["ips"])


def problems(run):
    """A run's problems: run = {name, members, steering, isolate, request_size, ips, exit_status,
    timed_out, metrics, peer (peer())}."""
    name, found = run["name"], run["metrics"]
    tso = run["request_size"] != REQUEST_SIZE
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
    received = None
    if tso:
        received = metric("received")
        out += segmentation_problems(run, metric, requests)
        out += capture_problems(run)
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
    base, against = (received, f"of {received} received") if tso else (requests, f"for {requests} requests")
    if run["isolate"] or not requests or handed is None or base is None:
        return out
    if steering in ("rss", "rules") and handed * ALIGNED[1] > ALIGNED[0] * base:
        out.append(f"{name}: handed off {handed} packets {against}, above {ALIGNED[0]}% under {steering}")
    if steering == "none" and 2 * members * handed < (members - 1) * base:
        out.append(f"{name}: handed off {handed} packets {against}, below half of "
                   f"({members}-1)/{members} under none")
    return out


def segmentation_problems(run, metric, requests):
    """A TSO run's problems beyond the shared ones (see the module's description)."""
    name, size = run["name"], run["request_size"]
    out = []
    echoed, refused = metric("echoed_bytes"), metric("segmentation_refused")
    if echoed is not None and requests is not None and echoed != requests * size:
        out.append(f"{name}: echoed {echoed} bytes for {requests} requests of {size} octets, "
                   f"not {requests * size}")
    if refused:
        out.append(f"{name}: {refused} aggregates refused segmentation")
    judged = not skipped(run)
    for k in range(workers(run)):
        queue, served, segmented = metric(f"t{k}_tso"), metric(f"t{k}_requests"), metric(f"t{k}_segmented")
        if queue is not None and queue != 1:
            out.append(f"{name}: worker {k}'s queue offers no TSO (t{k}_tso={queue})")
        if served and segmented == 0 and (judged or size != TWO_SEGMENTS):
            out.append(f"{name}: worker {k} completed {served} requests and segmented no aggregate")
    if judged:
        for k in tso_queues(run):
            psh = metric(f"t{k}_tso_psh")
            if psh is not None and psh != 1:
                out.append(f"{name}: worker {k}'s queue on {MLX5_PMD} takes no PSH in an aggregate "
                           f"(t{k}_tso_psh={psh})")
    segmented = metric("segmented")
    if judged and size == TWO_SEGMENTS and segmented is not None and requests:
        part, whole = SEGMENTED_TOLERANCE
        if abs(segmented - requests) * whole > part * requests:
            out.append(f"{name}: segmented {segmented} aggregates for {requests} requests of {size} octets, "
                       f"not within {100 * part // whole}% of one each")
    deltas = run["peer"]["nstat"]
    for counter in CHECKSUM_ERRORS:
        if deltas is None or counter not in deltas:
            out.append(f"{name}: no peer nstat {counter} over the run (snapshots: {run['peer']['probes']})")
        elif deltas[counter]:
            out.append(f"{name}: the peer counted {deltas[counter]} {counter} over the run")
    return out


def capture_problems(run):
    """A TSO run's capture problems if they fail it (CAPTURE_FAILS), else none."""
    if run["request_size"] not in CAPTURE_FAILS:
        return []
    return ntcp_lab_capture.segment_problems(run["name"], run.get("capture"), shape=not skipped(run))


def recorded_problems(run):
    """A TSO run's capture problems as its segmentation records them, whether or not they fail it."""
    if run["request_size"] in SEGMENT_RUNS:
        return ntcp_lab_capture.segment_problems(run["name"], run.get("capture"), shape=not skipped(run))
    return ntcp_lab_capture.problems(run["name"], run.get("capture"))


def ratio(run):
    handed, requests = run["metrics"].get("handed_off"), run["metrics"].get("requests")
    if type(handed) is int and type(requests) is int and requests:
        return round(handed / requests, 6)
    return None


def port_tso(run):
    """tso= of the run's PORT line (true or false), None without one."""
    found = [m[1] for line in run["lines"]["PORT"] for m in [PORT_TSO.search(line)] if m]
    return found[0] if found else None


def per_request(found, key):
    count, requests = found.get(key), found.get("requests")
    return round(count / requests, 6) if type(count) is int and type(requests) is int and requests else None


def segmentation(run):
    """A run's segmentation: its counters (aggregates, and the frames each way, per request) and,
    for a TSO run, its capture with the capture's problems."""
    found = run["metrics"]
    pressure = [found.get(f"t{k}_backend_backpressure") for k in range(workers(run))]
    taken = run.get("capture")
    tso = run["request_size"] != REQUEST_SIZE
    if tso:
        taken = dict(taken or {}, problems=recorded_problems(run), fails=run["request_size"] in CAPTURE_FAILS)
    reported = dict(request_size=run["request_size"], port_tso=port_tso(run), tso_queues=found.get("tso_queues"),
                    segmented=found.get("segmented"), segmentation_refused=found.get("segmentation_refused"),
                    segmented_per_request=per_request(found, "segmented"),
                    backend_backpressure=sum(pressure) if all(type(p) is int for p in pressure) else None,
                    requests=found.get("requests"), transmitted_per_request=per_request(found, "transmitted"),
                    received_per_request=per_request(found, "received"),
                    peer_nstat=run["peer"]["nstat"], peer_ethtool=run["peer"]["ethtool"], capture=taken)
    if tso:
        reported.update(pmd=pmd(run.get("device")), skipped=skipped(run),
                        tso_psh=[found.get(f"t{k}_tso_psh") for k in range(workers(run))])
    if run["request_size"] in SEGMENT_RUNS:
        segments = shape(run["request_size"])[0]
        reported["scalar_per_request"] = [
            round((t - segments * g) / r, 6) if all(type(v) is int for v in (t, g, r)) and r else None
            for k in range(workers(run))
            for t, g, r in [(found.get(f"t{k}_transmitted"), found.get(f"t{k}_segmented"),
                             found.get(f"t{k}_requests"))]]
    return reported


def report(runs):
    """What the case reports without judging: auto's choice, the isolated runs' handed_off/requests
    and every run's segmentation."""
    auto = {run["name"]: dict(steering=run["metrics"].get("steering"),
                              chosen=STEERING_NAMES.get(run["metrics"].get("steering")),
                              lines=run["lines"]["STEERING"])
            for run in runs if run["steering"] == "auto"}
    isolate = {run["name"]: dict(handed_off=run["metrics"].get("handed_off"),
                                 requests=run["metrics"].get("requests"), ratio=ratio(run))
               for run in runs if run["isolate"]}
    return dict(auto=auto, isolate=isolate, segmentation={run["name"]: segmentation(run) for run in runs})


def save(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, indent=2) + "\n")
