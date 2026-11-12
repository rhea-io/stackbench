"""ntcp-lab's capture of dpdk_echo's TSO output at the peer, and its reading.

During each TSO run (--request-size 65536, 16384 or 2000) guest.py captures, with tcpdump in
the client namespace on the observer CPU, what the client VF receives from the
server address to the echo peer's port: the server's segments as the wire
carries them, since the peer's GRO, LRO and hardware GRO are off for the case
(offloads() reads `ethtool -k`; the case's network step already turns GRO off,
guest.py turns off whatever of OFFLOADS is still on at prepare, records them and
restores them at stop). The capture keeps headers only (SNAPLEN) and ends after
PACKETS packets, when the run ended, or after the run's bound, whichever comes
first.

analyse() splits each flow's segments into runs, its reading of the aggregates:
a segment carrying sequence space (payload or FIN) joins the flow's current run
when its sequence number is the run's end, no other packet of the flow (a pure
ACK, SYN or RST) came between, and it came at most GAP_NS after the run's
previous segment; otherwise it starts a new run. mlx5 puts the segments of one
LSO WQE on the wire contiguous and back to back, and a queue sends its WQEs in
order, so one aggregate is never split by a packet of its own flow nor by
another sequence; the gap bound splits ACK-clocked bursts, which leave a round
trip apart. Two aggregates of one flow sent back to back fall into one run: a
closed-loop echo connection has one request in flight, written once, so only a
sender that pushes an aggregate before the request's end puts a PSH inside such
a run. A run boundary taken only for the gap (contiguous, nothing between, the
run not ended pushed) is counted, to show whether the bound splits what one WQE
sent. The timestamps are the peer's software receive times, taken per receive
queue, so a gap between them is no gap on the wire: run 20261112T220230Z split
segments of one WQE (contiguous, nothing of the flow between, the IP ID + 1)
up to 146 us apart while other flows' packets were stamped inside the gap.

What a run must hold (problems()): PSH and FIN only on its last segment, and
every segment but the last of MSS octets, the flow's largest payload, so the
sequence steps by MSS. mlx5, like Linux's GSO, numbers an aggregate's segments
with consecutive IP IDs, so a PSH or FIN before a run's last segment is also
counted apart where the next segment's IP ID is its own + 1 (*_id_step: inside
one aggregate, unless the sender numbers its aggregates on from each other's
last segment); one at an IP ID break is likely the end of an aggregate sent
right before the next. Messages are a flow's runs up to one ending in PSH or
FIN, one request each: their segments, runs and octets, and how many end in a
lone short segment after another run (a tail sent apart), are reported.

A segment run (--request-size 16384 or 2000, ntcp_lab_runs.SEGMENT_RUNS) is
also read aggregate by aggregate (aggregates()), from the runs above without
the gap bound: contiguous segments of a flow with nothing of that flow between
them are never split by time (the gaps inside an aggregate above GAP_NS are
only counted). Such a run can join two aggregates of one flow sent back to
back, so each run is cut further: a segment starts a new aggregate when its IP
ID is not the previous segment's + 1 (mod 2^16), mlx5 numbering one LSO WQE's
segments on from the header's IP ID as Linux's GSO does (ntcp sends every
aggregate with IP ID 0, so each WQE's segments are 0 to n-1 and the next WQE
starts at 0 again); or when the aggregate already holds the segments one
request makes (12 or 2), which cuts aggregates even where the sender numbers
one on from the last. So no aggregate is longer than a request's, and a pushed
segment before the end of one is inside it. Every aggregate must carry
exactly ACK (0x10) on every segment but its last, PSH and FIN at most there,
MSS octets on every segment but its last (so the sequence steps by MSS) and no
frame above the peer's MTU (IP total length). Messages, a flow's aggregates up
to one ending in PSH or FIN, must each be one aggregate of the request's shape
(12 segments ending in 456 octets, 2 ending in 552), where the device puts PSH
in an aggregate (mlx5; verdicts skip it elsewhere), except a flow's first
request when it leaves in more than one aggregate and a message holding a
retransmitted segment (one whose end is not past the flow's highest end yet),
which are counted apart; a message of no octets (a bare FIN) and one still
open when the capture ended are not judged. The first request leaves under
the initial congestion window: 10 segments, PSH on the last of them or not
(ntcp pushes what the window lets it send), and the rest a round trip later.
So a flow's first message runs on past a PSH until its octets reach the
request's (or a FIN ends it), and is exempt from the request's shape when
they are exactly the request's, recorded as "first request, window-limited"
with its aggregates' segments and octets; it is judged as any other message
when it is one aggregate or its octets run past the request's. Every
aggregate of it still holds the aggregate rules.
"""
import ipaddress
import re
import struct

# Ethernet (14) + IPv4 (at most 60) + TCP (at most 60): headers only.
SNAPLEN = 14 + 60 + 60
PACKETS = 50000
BUFFER_KIB = 32768
# tcpdump's line once it captures, and its totals on exit.
LISTENING = "listening on"
STATS = dict(captured=re.compile(r"(\d+) packets? captured"),
             received=re.compile(r"(\d+) packets? received by filter"),
             dropped=re.compile(r"(\d+) packets? dropped by kernel"))
# The longest gap between two segments of one run.
GAP_NS = 20_000
EXAMPLES = 5
# The peer's receive offloads that merge segments: `ethtool -k` names (each also an -K name).
OFFLOADS = ("generic-receive-offload", "large-receive-offload", "rx-gro-hw")
OFFLOAD_LINE = re.compile(r"([\w-]+):\s+(on|off)(\s+\[fixed\])?")

PCAP_MAGIC = {0xa1b2c3d4: ("<", 1000), 0xa1b23c4d: ("<", 1), 0xd4c3b2a1: (">", 1000), 0x4d3cb2a1: (">", 1)}
LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4, ETHERTYPE_VLAN = 0x0800, 0x8100
PROTOCOL_TCP = 6
FIN, SYN, RST, PSH, ACK, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x80
SEQUENCE = 1 << 32
IP_ID = 1 << 16


class CaptureError(ValueError):
    pass


def require(value, message):
    if not value:
        raise CaptureError(message)


def tcpdump(program, interface, server, client, port, path, packets=PACKETS):
    """tcpdump's argv: the server's packets to the peer's port, received on `interface`, to `path`.
    In immediate mode: else what waits in the ring's current block when it stops on SIGTERM is lost,
    uncounted (seen on a veth: 1182 of 1896 packets written)."""
    return [program, "-i", interface, "-n", "-Q", "in", "-s", str(SNAPLEN), "-c", str(packets),
            "-B", str(BUFFER_KIB), "--immediate-mode", "--time-stamp-precision=nano", "-w", path,
            f"tcp and src host {server} and dst host {client} and dst port {port}"]


def stats(text):
    """tcpdump's totals on exit: {captured, received, dropped}, each None if it printed none."""
    return {key: int(m[1]) if (m := pattern.search(text)) else None for key, pattern in STATS.items()}


def offloads(text):
    """`ethtool -k`'s OFFLOADS that the device has: {name: {on, fixed}}."""
    found = {m[1]: dict(on=m[2] == "on", fixed=bool(m[3])) for line in text.splitlines()
             for m in [OFFLOAD_LINE.match(line.strip())] if m}
    return {name: found[name] for name in OFFLOADS if name in found}


def read_pcap(data):
    """A pcap file's packets: [(timestamp ns, captured bytes, original length)], and whether it
    ends in a partial record (a capture cut off as it wrote)."""
    require(len(data) >= 24, f"a pcap file of {len(data)} octets has no header")
    magic, = struct.unpack("<I", data[:4])
    require(magic in PCAP_MAGIC, f"not a pcap file (magic {magic:#010x})")
    order, scale = PCAP_MAGIC[magic]
    linktype = struct.unpack(f"{order}I", data[20:24])[0] & 0x0fffffff
    require(linktype == LINKTYPE_ETHERNET, f"pcap link type {linktype}, not Ethernet ({LINKTYPE_ETHERNET})")
    packets, offset, partial = [], 24, False
    while offset < len(data):
        if offset + 16 > len(data):
            partial = True
            break
        seconds, fraction, caplen, length = struct.unpack(f"{order}IIII", data[offset:offset + 16])
        if offset + 16 + caplen > len(data):
            partial = True
            break
        packets.append((seconds * 1_000_000_000 + fraction * scale, data[offset + 16:offset + 16 + caplen], length))
        offset += 16 + caplen
    return packets, partial


def segment(timestamp, frame):
    """An Ethernet frame's TCP over IPv4: {ts, flow, seq, length, flags, ip_id, ip_length}, None for
    another protocol, or "short" when its headers are cut off."""
    offset = 12
    if len(frame) < offset + 2:
        return "short"
    ethertype, = struct.unpack("!H", frame[offset:offset + 2])
    offset += 2
    if ethertype == ETHERTYPE_VLAN:
        if len(frame) < offset + 4:
            return "short"
        ethertype, = struct.unpack("!H", frame[offset + 2:offset + 4])
        offset += 4
    if ethertype != ETHERTYPE_IPV4:
        return None
    if len(frame) < offset + 20:
        return "short"
    ihl = (frame[offset] & 0x0f) * 4
    total, ip_id = struct.unpack("!HH", frame[offset + 2:offset + 6])
    if frame[offset + 9] != PROTOCOL_TCP:
        return None
    source, destination = (str(ipaddress.IPv4Address(frame[offset + k:offset + k + 4])) for k in (12, 16))
    tcp = offset + ihl
    if len(frame) < tcp + 20:
        return "short"
    sport, dport, seq = struct.unpack("!HHI", frame[tcp:tcp + 8])
    doff = (frame[tcp + 12] >> 4) * 4
    if len(frame) < tcp + doff:
        return "short"
    return dict(ts=timestamp, flow=(source, sport, destination, dport), seq=seq, length=total - ihl - doff,
                flags=frame[tcp + 13], ip_id=ip_id, ip_length=total)


def histogram(values):
    counts = {}
    for value in values:
        counts[str(value)] = counts.get(str(value), 0) + 1
    return dict(sorted(counts.items(), key=lambda item: int(item[0])))


def flow_name(flow):
    return f"{flow[0]}:{flow[1]}>{flow[2]}:{flow[3]}"


def parse(packets):
    """The captured packets' TCP segments by flow, in order, and the counts of what was not one."""
    found = dict(packets=len(packets), other=0, short=0)
    flows = {}
    for timestamp, frame, _ in packets:
        parsed = segment(timestamp, frame)
        if parsed is None or parsed == "short":
            found["other" if parsed is None else "short"] += 1
            continue
        flows.setdefault(parsed["flow"], []).append(parsed)
    return found, flows


def runs_of(flows, gap_ns):
    """Each flow's runs (see the module's description), a flow's in order: [(flow, segments)], what
    ended them and the longest gap inside one. With gap_ns None no gap ends a run."""
    runs, breaks = [], dict(packet=0, sequence=0, message=0, gap=0)
    max_inner_gap = 0
    for flow, segments in flows.items():
        current = []
        for s in segments:
            carries = s["length"] > 0 or s["flags"] & FIN
            if not carries or s["flags"] & (SYN | RST):
                if current:
                    runs.append((flow, current))
                    breaks["packet"] += 1
                current = []
                continue
            if current:
                last = current[-1]
                # a FIN takes a sequence number, but LSO steps every segment's by its payload only
                contiguous = s["seq"] == (last["seq"] + last["length"]) % SEQUENCE
                gap = s["ts"] - last["ts"]
                if contiguous and (gap_ns is None or gap <= gap_ns):
                    current.append(s)
                    max_inner_gap = max(max_inner_gap, gap)
                    continue
                breaks["sequence" if not contiguous else "message" if last["flags"] & (PSH | FIN) else "gap"] += 1
                runs.append((flow, current))
            current = [s]
        if current:
            runs.append((flow, current))
    return runs, breaks, max_inner_gap


def analyse(packets, gap_ns=GAP_NS):
    """The runs of the captured packets (see the module's description): their counts, what breaks
    the rules and the messages."""
    found, flows = parse(packets)
    mss = {flow: max((s["length"] for s in segments), default=0) for flow, segments in flows.items()}
    runs, breaks, max_inner_gap = runs_of(flows, gap_ns)
    counts = dict(psh_not_last=0, fin_not_last=0, non_mss_steps=0, psh_not_last_id_step=0,
                  fin_not_last_id_step=0, psh_last=0, fin_last=0, last_without_psh=0, ip_id_breaks=0)
    examples = dict(psh_not_last=[], fin_not_last=[], non_mss_steps=[])
    messages, pending = [], {}
    for flow, run in runs:
        for index, s in enumerate(run[:-1]):
            for key, bad in (("psh_not_last", s["flags"] & PSH), ("fin_not_last", s["flags"] & FIN),
                             ("non_mss_steps", s["length"] != mss[flow])):
                if bad:
                    counts[key] += 1
                    if len(examples[key]) < EXAMPLES:
                        examples[key].append(dict(flow=flow_name(flow), seq=s["seq"], index=index,
                                                  run_segments=len(run), length=s["length"], mss=mss[flow]))
            if run[index + 1]["ip_id"] != (s["ip_id"] + 1) % 65536:
                counts["ip_id_breaks"] += 1
            else:
                counts["psh_not_last_id_step"] += bool(s["flags"] & PSH)
                counts["fin_not_last_id_step"] += bool(s["flags"] & FIN)
        tail = run[-1]
        counts["psh_last"] += bool(tail["flags"] & PSH)
        counts["fin_last"] += bool(tail["flags"] & FIN)
        counts["last_without_psh"] += not tail["flags"] & (PSH | FIN)
        message = pending.setdefault(flow, [])
        message.append(run)
        if tail["flags"] & (PSH | FIN):
            messages.append((flow, pending.pop(flow)))
    lone_tails = sum(1 for flow, message in messages
                     if len(message) > 1 and len(message[-1]) == 1 and message[-1][0]["length"] < mss[flow])
    return dict(found, flows=len(flows), segments=sum(len(run) for _, run in runs), runs=len(runs),
                gap_ns=gap_ns, breaks=breaks, max_inner_gap_ns=max_inner_gap,
                mss=sorted(set(mss.values())), **counts, examples=examples,
                run_segments=histogram(len(run) for _, run in runs),
                messages=len(messages), unterminated=sum(len(m) for m in pending.values()),
                message_segments=histogram(sum(len(run) for run in m) for _, m in messages),
                message_runs=histogram(len(m) for _, m in messages),
                message_bytes=histogram(sum(s["length"] for run in m for s in run) for _, m in messages),
                lone_tails=lone_tails)


def cut(run, segments):
    """A run's aggregates (see the module's description): a segment starts a new one at an IP ID
    other than the previous segment's + 1, or once the current one holds `segments`. Returns the
    aggregates and how many cuts each rule made."""
    aggregates, cuts = [[run[0]]], dict(ip_id=0, count=0)
    for s in run[1:]:
        current = aggregates[-1]
        if s["ip_id"] != (current[-1]["ip_id"] + 1) % IP_ID:
            cuts["ip_id"] += 1
        elif len(current) == segments:
            cuts["count"] += 1
        else:
            current.append(s)
            continue
        aggregates.append([s])
    return aggregates, cuts


def beyond(end, high):
    """Whether sequence number `end` is past `high` (serial arithmetic, RFC 1982)."""
    return high is None or 0 < (end - high) % SEQUENCE < SEQUENCE // 2


def median(values):
    ordered = sorted(values)
    return ordered[len(ordered) // 2] if ordered else None


def aggregates(packets, segments, last, mss, mtu, gap_ns=GAP_NS):
    """A segment run's aggregates and messages (see the module's description), for requests that
    leave as one aggregate of `segments` segments, the last of `last` octets, the others of `mss`;
    `mtu` bounds every frame's IP total length. Counts what breaks each rule, with examples. No gap
    cuts an aggregate: those inside one above `gap_ns` are only counted."""
    found, flows = parse(packets)
    runs, _, _ = runs_of(flows, None)
    request = (segments - 1) * mss + last
    keys = ("flags_not_ack", "psh_not_last", "fin_not_last", "non_mss_steps", "over_mtu", "split_messages",
            "wrong_count", "wrong_tail")
    counts, examples = dict.fromkeys(keys, 0), {key: [] for key in keys}
    cuts, tail_gaps, inner_gaps, sizes = dict(ip_id=0, count=0), [], [], []
    apart = dict(first_messages=0, retransmitted_messages=0, bare_fins=0, unterminated=0)
    first_pieces, first_examples = {}, []
    judged = cwr = 0

    def bad(key, flow, aggregate, index, **detail):
        counts[key] += 1
        if len(examples[key]) < EXAMPLES:
            s = aggregate[index]
            examples[key].append(dict(flow=flow_name(flow), seq=s["seq"], index=index, segments=len(aggregate),
                                      length=s["length"], flags=s["flags"], **detail))

    by_flow = {}
    for flow, run in runs:
        pieces, made = cut(run, segments)
        cuts = {k: cuts[k] + made[k] for k in cuts}
        by_flow.setdefault(flow, []).extend(pieces)
    for flow, pieces in by_flow.items():
        high, first, message, retransmitted = None, True, [], False
        for aggregate in pieces:
            sizes.append(len(aggregate))
            for index, s in enumerate(aggregate):
                cwr += bool(s["flags"] & CWR)
                if s["ip_length"] > mtu:
                    bad("over_mtu", flow, aggregate, index, ip_length=s["ip_length"], mtu=mtu)
                end = (s["seq"] + s["length"] + bool(s["flags"] & FIN)) % SEQUENCE
                retransmitted |= not beyond(end, high)
                high = end if beyond(end, high) else high
                if index == len(aggregate) - 1:
                    continue
                if s["flags"] != ACK:
                    bad("flags_not_ack", flow, aggregate, index)
                    counts["psh_not_last"] += bool(s["flags"] & PSH)
                    counts["fin_not_last"] += bool(s["flags"] & FIN)
                if s["length"] != mss:
                    bad("non_mss_steps", flow, aggregate, index, mss=mss)
            if len(aggregate) > 1:
                tail_gaps.append(aggregate[-1]["ts"] - aggregate[-2]["ts"])
            inner_gaps += [b["ts"] - a["ts"] for a, b in zip(aggregate, aggregate[1:])]
            message.append(aggregate)
            if not aggregate[-1]["flags"] & (PSH | FIN):
                continue
            octets = sum(s["length"] for piece in message for s in piece)
            # a flow's first request, pushed or not where the window ends it, ends at the request's octets
            if first and 0 < octets < request and not aggregate[-1]["flags"] & FIN:
                continue
            if not octets:
                apart["bare_fins"] += 1
            elif first and len(message) > 1 and octets == request:
                apart["first_messages"] += 1
                key = "+".join(str(len(piece)) for piece in message)
                first_pieces[key] = first_pieces.get(key, 0) + 1
                if len(first_examples) < EXAMPLES:
                    first_examples.append(dict(flow=flow_name(flow), seq=message[0][0]["seq"],
                                               segments=[len(piece) for piece in message],
                                               octets=[sum(s["length"] for s in piece) for piece in message],
                                               pushed=[bool(piece[-1]["flags"] & PSH) for piece in message]))
            elif retransmitted:
                apart["retransmitted_messages"] += 1
            else:
                judged += 1
                head = message[0]
                if len(message) > 1:
                    bad("split_messages", flow, head, 0, aggregates=[len(piece) for piece in message])
                else:
                    if len(head) != segments:
                        bad("wrong_count", flow, head, len(head) - 1, expected=segments)
                    if head[-1]["length"] != last:
                        bad("wrong_tail", flow, head, len(head) - 1, expected=last)
            first = first and not octets
            message, retransmitted = [], False
        apart["unterminated"] += bool(message)
    return dict(found, flows=len(flows), aggregates=len(sizes), segments=sum(sizes), expected_segments=segments,
                expected_last=last, mss=mss, mtu=mtu, cuts=cuts, aggregate_segments=histogram(sizes),
                judged=judged, **apart, **counts, examples=examples, cwr_segments=cwr,
                first_requests=dict(what="first request, window-limited", segments=dict(sorted(first_pieces.items())),
                                    examples=first_examples),
                tail_gap_ns=dict(median=median(tail_gaps), max=max(tail_gaps, default=None)),
                inner_gap_ns=dict(max=max(inner_gaps, default=None), bound=gap_ns,
                                  over_bound=sum(gap > gap_ns for gap in inner_gaps)))


# What breaks a segment run's aggregates, wherever it runs, and what breaks only the request's shape
# (where PSH joins an aggregate: mlx5).
AGGREGATE_RULES = (("flags_not_ack", "with flags other than ACK alone before the last of their aggregate"),
                   ("non_mss_steps", "not of MSS octets before the last of their aggregate"),
                   ("over_mtu", "above the MTU"))
SHAPE_RULES = (("split_messages", "messages of more than one aggregate"),
               ("wrong_count", "aggregates of a message with a segment count other than the request's"),
               ("wrong_tail", "aggregates of a message whose last segment is not the request's last octets"))


def capture_problems(name, capture):
    """A TSO run's capture's own problems: not taken, tcpdump failing or dropping, not read; else the
    record's `analysis` (analyse()'s)."""
    if capture is None:
        return [f"{name}: capture: not taken"], None
    out = [f"{name}: capture: {p}" for p in capture.get("errors", [])]
    if capture.get("exit_status") not in (0, None):
        out.append(f"{name}: capture: tcpdump exited with status {capture['exit_status']}")
    dropped = (capture.get("stats") or {}).get("dropped")
    if dropped:
        out.append(f"{name}: capture: tcpdump's socket dropped {dropped} packets")
    analysis = capture.get("analysis")
    if analysis is None:
        return out or [f"{name}: capture: not read"], None
    if not analysis["segments"]:
        out.append(f"{name}: capture: no data segment of the server's")
    return out, analysis


def segment_problems(name, capture, shape):
    """A segment run's capture problems: capture_problems() and what breaks the rules of its
    aggregates (the record's `aggregates`, aggregates()'s), and with `shape` (the device puts PSH in
    an aggregate) those of the request's shape."""
    out, analysis = capture_problems(name, capture)
    found = capture and capture.get("aggregates")
    if analysis is None or found is None:
        return out
    for key, what in AGGREGATE_RULES + (SHAPE_RULES if shape else ()):
        if found[key]:
            detail = f" (PSH {found['psh_not_last']}, FIN {found['fin_not_last']})" if key == "flags_not_ack" else ""
            out.append(f"{name}: capture: {found[key]} segments {what}{detail} (e.g. {found['examples'][key][:1]})"
                       if key in ("flags_not_ack", "non_mss_steps", "over_mtu") else
                       f"{name}: capture: {found[key]} {what} (e.g. {found['examples'][key][:1]})")
    if shape and not found["judged"]:
        out.append(f"{name}: capture: no message of one request to judge ({found['aggregates']} aggregates)")
    return out


def problems(name, capture):
    """A TSO run's capture problems: capture = guest.py's record, its `analysis` analyse()'s or None."""
    out, analysis = capture_problems(name, capture)
    if analysis is None:
        return out
    for key, what in (("psh_not_last", "with PSH"), ("fin_not_last", "with FIN"),
                      ("non_mss_steps", "not of MSS octets")):
        if analysis[key]:
            out.append(f"{name}: capture: {analysis[key]} segments {what} before the last of their run "
                       f"(e.g. {analysis['examples'][key][:1]})")
    return out
