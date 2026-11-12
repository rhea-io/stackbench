"""ntcp-lab's capture of dpdk_echo's TSO output at the peer, and its reading.

During each TSO run (--request-size 65536) guest.py captures, with tcpdump in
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
sent.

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
FIN, SYN, RST, PSH = 0x01, 0x02, 0x04, 0x08
SEQUENCE = 1 << 32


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
    """An Ethernet frame's TCP over IPv4: {ts, flow, seq, length, flags, ip_id}, None for another
    protocol, or "short" when its headers are cut off."""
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
                flags=frame[tcp + 13], ip_id=ip_id)


def histogram(values):
    counts = {}
    for value in values:
        counts[str(value)] = counts.get(str(value), 0) + 1
    return dict(sorted(counts.items(), key=lambda item: int(item[0])))


def flow_name(flow):
    return f"{flow[0]}:{flow[1]}>{flow[2]}:{flow[3]}"


def analyse(packets, gap_ns=GAP_NS):
    """The runs of the captured packets (see the module's description): their counts, what breaks
    the rules and the messages."""
    found = dict(packets=len(packets), other=0, short=0)
    flows = {}
    for timestamp, frame, _ in packets:
        parsed = segment(timestamp, frame)
        if parsed is None or parsed == "short":
            found["other" if parsed is None else "short"] += 1
            continue
        flows.setdefault(parsed["flow"], []).append(parsed)
    runs, breaks = [], dict(packet=0, sequence=0, message=0, gap=0)
    max_inner_gap = 0
    mss = {}
    for flow, segments in flows.items():
        mss[flow] = max((s["length"] for s in segments), default=0)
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
                if contiguous and gap <= gap_ns:
                    current.append(s)
                    max_inner_gap = max(max_inner_gap, gap)
                    continue
                breaks["sequence" if not contiguous else "message" if last["flags"] & (PSH | FIN) else "gap"] += 1
                runs.append((flow, current))
            current = [s]
        if current:
            runs.append((flow, current))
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


def problems(name, capture):
    """A TSO run's capture problems: capture = guest.py's record, its `analysis` analyse()'s or None."""
    if capture is None:
        return [f"{name}: capture: not taken"]
    out = [f"{name}: capture: {p}" for p in capture.get("errors", [])]
    if capture.get("exit_status") not in (0, None):
        out.append(f"{name}: capture: tcpdump exited with status {capture['exit_status']}")
    dropped = (capture.get("stats") or {}).get("dropped")
    if dropped:
        out.append(f"{name}: capture: tcpdump's socket dropped {dropped} packets")
    analysis = capture.get("analysis")
    if analysis is None:
        return out or [f"{name}: capture: not read"]
    if not analysis["segments"]:
        out.append(f"{name}: capture: no data segment of the server's")
    for key, what in (("psh_not_last", "with PSH"), ("fin_not_last", "with FIN"),
                      ("non_mss_steps", "not of MSS octets")):
        if analysis[key]:
            out.append(f"{name}: capture: {analysis[key]} segments {what} before the last of their run "
                       f"(e.g. {analysis['examples'][key][:1]})")
    return out
