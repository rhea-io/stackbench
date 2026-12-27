"""SPDK's receive-window records of each measured window (guest.py ReceiveWindows), for sizing the
effective receive-window ratio of each stack: what the target's accepted connections advertise to
the client, and on Linux the kernel's view of them.

Run as a script (in the target's namespace, on the observer CPU), it samples the target's kernel
sockets: at each of `--at` seconds after it starts, `ss -tmie` of the established connections from
`--port` (parse_ss(): rcv_space, rcv_ssthresh, skmem rb and r, rcv_wnd where ss shows it, wscale)
and each one's TCP_WINDOW_CLAMP, read through a duplicate of the target's descriptor (pidfd_getfd)
found by the socket's inode; it rewrites `--out` (a rename) after every sample, so a sampler stopped
early leaves those it took. Imported, it also reads the client VF's headers-only capture of the
target's segments (advertised()): per connection the window it advertised, the raw window shifted by
the scale of its SYN-ACK.

Linux's window of a receive buffer is sk_rcvbuf * scaling_ratio >> 8 (include/net/tcp.h,
__tcp_win_from_space), scaling_ratio starting at 128 of 256 and measured again from the first segment
larger than rcv_mss (net/ipv4/tcp_input.c, tcp_measure_rcv_mss), which resets window_clamp from it:
ratio() gives a connection's r = 256 * window_clamp / sk_rcvbuf and its gap from the default, r / 128 - 1.

Standard library only: the guest root's interpreter runs it.
"""
import argparse
import ctypes
import errno as errnos
import json
import os
from pathlib import Path
import re
import signal
import socket
import statistics
import struct
import subprocess
import time

SS = ("ss", "-tmieHn", "state", "established")
SS_SECONDS = 10
# pidfd_open(2) and pidfd_getfd(2), the same numbers on x86-64 and in the generic table (called
# directly: not every Python's os has pidfd_open).
SYS_PIDFD_OPEN, SYS_PIDFD_GETFD = 434, 438
TCP_WINDOW_CLAMP = getattr(socket, "TCP_WINDOW_CLAMP", 10)
# Linux's TCP_RMEM_TO_WIN_SCALE and TCP_DEFAULT_SCALING_RATIO (include/net/tcp.h).
TCP_RMEM_TO_WIN_SCALE = 8
TCP_DEFAULT_SCALING_RATIO = 1 << (TCP_RMEM_TO_WIN_SCALE - 1)
# What ss names in a connection's lines, each a non-negative integer.
SS_NUMBERS = ("rcv_space", "rcv_ssthresh", "rcv_wnd", "rcvmss", "advmss", "bytes_received")
SKMEM = re.compile(r"([a-z]+)(\d+)")

PCAP_MAGIC = {0xa1b2c3d4: "<", 0xa1b23c4d: "<", 0xd4c3b2a1: ">", 0x4d3cb2a1: ">"}
LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4, ETHERTYPE_VLAN = 0x0800, 0x8100
PROTOCOL_TCP = 6
SYN, ACK = 0x02, 0x10
WSCALE_OPTION = 3


class ReadError(ValueError):
    pass


def endpoint(text):
    """ss's "address:port": (address, port)."""
    address, _, port = text.rpartition(":")
    if not address or not port.isdigit():
        raise ReadError(f"ss: not an address and port: {text!r}")
    return address.strip("[]"), int(port)


def ratio(clamp, rcvbuf):
    """A connection's scaling ratio, of 256, from its window clamp and sk_rcvbuf, and its gap from
    Linux's default ratio: dict(r=, gap=), None where either is unknown or rcvbuf is 0."""
    if clamp is None or not rcvbuf:
        return None
    r = (clamp << TCP_RMEM_TO_WIN_SCALE) / rcvbuf
    return dict(r=r, gap=r / TCP_DEFAULT_SCALING_RATIO - 1)


def parse_ss(text):
    """`ss -tmieHn state established` output: per connection dict(local=, peer=, peer_port=, ino=,
    rb=, r=, wscale=dict(send=, receive=), and SS_NUMBERS, each None where ss shows none (rcv_wnd
    only from iproute2 6.x on a kernel that reports it), ssthresh_per_rb=)."""
    found, current = [], None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            fields = line.split()
            if len(fields) < 4:
                raise ReadError(f"ss: short connection line {line!r}")
            local, peer = endpoint(fields[2]), endpoint(fields[3])
            ino = next((int(f[4:]) for f in fields[4:] if f.startswith("ino:") and f[4:].isdigit()), None)
            current = dict(local=f"{local[0]}:{local[1]}", peer=f"{peer[0]}:{peer[1]}", peer_port=peer[1],
                           ino=ino, tokens=[])
            found.append(current)
        elif current is None:
            raise ReadError(f"ss: a detail line before any connection: {line!r}")
        else:
            current["tokens"] += line.split()
    return [connection(record) for record in found]


def connection(record):
    tokens = record.pop("tokens")
    values = dict(token.split(":", 1) for token in tokens if ":" in token)
    record.update({name: int(values[name]) if values.get(name, "").isdigit() else None for name in SS_NUMBERS})
    skmem = values.get("skmem", "")
    memory = {key: int(value) for key, value in SKMEM.findall(skmem.strip("()"))} if skmem else {}
    record.update(rb=memory.get("rb"), r=memory.get("r"))
    scales = values.get("wscale", "").split(",")
    record["wscale"] = dict(send=int(scales[0]), receive=int(scales[1])) \
        if len(scales) == 2 and all(s.isdigit() for s in scales) else None
    record["ssthresh_per_rb"] = record["rcv_ssthresh"] / record["rb"] \
        if record["rcv_ssthresh"] is not None and record["rb"] else None
    return record


def socket_fds(ino, proc=Path("/proc")):
    """The (pid, descriptor) pairs that hold the socket of inode `ino`."""
    target, found = f"socket:[{ino}]", []
    for pid in proc.iterdir():
        if not pid.name.isdigit():
            continue
        try:
            for fd in (pid / "fd").iterdir():
                try:
                    if os.readlink(fd) == target:
                        found.append((int(pid.name), int(fd.name)))
                except OSError:
                    continue
        except OSError:
            continue
    return found


def window_clamp(ino):
    """TCP_WINDOW_CLAMP of the socket of inode `ino`, read through a duplicate of a descriptor that
    holds it (pidfd_getfd): (clamp, None) or (None, why not)."""
    holders = socket_fds(ino)
    if not holders:
        return None, f"no process holds socket inode {ino}"
    pid, fd = holders[0]
    libc = ctypes.CDLL(None, use_errno=True)
    why = lambda call: f"{call}: {errnos.errorcode.get(ctypes.get_errno(), ctypes.get_errno())}"
    pidfd = libc.syscall(SYS_PIDFD_OPEN, pid, 0)
    if pidfd < 0:
        return None, why(f"pidfd_open({pid})")
    try:
        duplicate = libc.syscall(SYS_PIDFD_GETFD, pidfd, fd, 0)
        if duplicate < 0:
            return None, why(f"pidfd_getfd({pid}, {fd})")
        sock = socket.socket(fileno=duplicate)
        try:
            return sock.getsockopt(socket.IPPROTO_TCP, TCP_WINDOW_CLAMP), None
        finally:
            sock.close()
    finally:
        os.close(pidfd)


def sample(port, run=subprocess.run, clamp=window_clamp):
    """One sample of the established connections from local port `port`."""
    taken = time.time()
    try:
        proc = run([*SS, f"( sport = :{port} )"], capture_output=True, text=True, timeout=SS_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        return dict(at=taken, connections=None, error=f"ss: {type(error).__name__}: {error}")
    if proc.returncode != 0:
        return dict(at=taken, connections=None, error=f"ss exited with status {proc.returncode}: "
                                                       f"{proc.stderr[-500:]}")
    try:
        connections = parse_ss(proc.stdout)
    except ReadError as error:
        return dict(at=taken, connections=None, error=str(error))
    for record in connections:
        value, why = clamp(record["ino"]) if record["ino"] is not None else (None, "ss named no inode")
        record.update(window_clamp=value, window_clamp_error=why, ratio=ratio(value, record["rb"]))
    return dict(at=taken, connections=connections, error=None)


def spread(values):
    """dict(median=, min=, max=, count=) of `values` (None entries left out), None for none."""
    values = [v for v in values if v is not None]
    if not values:
        return None
    return dict(median=statistics.median(values), min=min(values), max=max(values), count=len(values))


# -- the capture --------------------------------------------------------------

def read_pcap(data):
    """A pcap file's packets' captured bytes; a record cut off at the end is left out."""
    if len(data) < 24:
        raise ReadError(f"a pcap file of {len(data)} octets has no header")
    magic, = struct.unpack("<I", data[:4])
    if magic not in PCAP_MAGIC:
        raise ReadError(f"not a pcap file (magic {magic:#010x})")
    order = PCAP_MAGIC[magic]
    linktype = struct.unpack(f"{order}I", data[20:24])[0] & 0x0fffffff
    if linktype != LINKTYPE_ETHERNET:
        raise ReadError(f"pcap link type {linktype}, not Ethernet")
    packets, offset = [], 24
    while offset + 16 <= len(data):
        caplen = struct.unpack(f"{order}I", data[offset + 8:offset + 12])[0]
        if offset + 16 + caplen > len(data):
            break
        packets.append(data[offset + 16:offset + 16 + caplen])
        offset += 16 + caplen
    return packets


def tcp_segment(frame):
    """An Ethernet frame's IPv4 TCP header: dict(source=, destination=, source_port=,
    destination_port=, flags=, window=, wscale=) (wscale: a SYN's option, else None), None for
    any other frame or a header cut short."""
    offset, ethertype = 14, struct.unpack("!H", frame[12:14])[0] if len(frame) >= 14 else None
    if ethertype == ETHERTYPE_VLAN and len(frame) >= 18:
        offset, ethertype = 18, struct.unpack("!H", frame[16:18])[0]
    if ethertype != ETHERTYPE_IPV4 or len(frame) < offset + 20:
        return None
    ihl = (frame[offset] & 0x0f) * 4
    if frame[offset + 9] != PROTOCOL_TCP or len(frame) < offset + ihl + 20:
        return None
    tcp = frame[offset + ihl:]
    source_port, destination_port = struct.unpack("!HH", tcp[:4])
    flags, window = tcp[13], struct.unpack("!H", tcp[14:16])[0]
    scale = None
    if flags & SYN:
        options = tcp[20:min(len(tcp), (tcp[12] >> 4) * 4)]
        at = 0
        while at < len(options):
            kind = options[at]
            if kind == 0:
                break
            if kind == 1:
                at += 1
                continue
            if at + 1 >= len(options) or options[at + 1] < 2:
                break
            if kind == WSCALE_OPTION and at + 2 < len(options):
                scale = options[at + 2]
            at += options[at + 1]
    return dict(source=socket.inet_ntoa(frame[offset + 12:offset + 16]),
                destination=socket.inet_ntoa(frame[offset + 16:offset + 20]), source_port=source_port,
                destination_port=destination_port, flags=flags, window=window, wscale=scale)


def advertised(packets, server, port):
    """The windows the target (`server`:`port`) advertised per connection in the captured
    `packets`: {client port: dict(wscale=, syn_ack_window=, segments=, median=, max=)}, the windows
    the raw window shifted by the scale of the connection's SYN-ACK (0 where it offered none); a
    connection whose SYN-ACK the capture missed has no scale and no windows (None)."""
    found = {}
    for frame in packets:
        segment = tcp_segment(frame)
        if segment is None or segment["source"] != server or segment["source_port"] != port:
            continue
        record = found.setdefault(segment["destination_port"], dict(wscale=None, syn_ack_window=None, windows=[]))
        if segment["flags"] & (SYN | ACK) == SYN | ACK:
            record.update(wscale=segment["wscale"] or 0, syn_ack_window=segment["window"], windows=[])
        elif record["wscale"] is not None:
            record["windows"].append(segment["window"] << record["wscale"])
    for record in found.values():
        windows = record.pop("windows")
        record.update(segments=len(windows), median=statistics.median(windows) if windows else None,
                      max=max(windows) if windows else None)
    return {str(port): record for port, record in sorted(found.items())}


def capture_summary(connections):
    """The capture's windows over its connections: the median of their medians, the largest."""
    medians = [c["median"] for c in connections.values() if c["median"] is not None]
    return dict(connections=len(connections), with_syn_ack=sum(c["wscale"] is not None for c in connections.values()),
                median=statistics.median(medians) if medians else None,
                max=max((c["max"] for c in connections.values() if c["max"] is not None), default=None),
                wscales=sorted({c["wscale"] for c in connections.values() if c["wscale"] is not None}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--at", type=float, nargs="+", required=True, help="seconds after start, ascending")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    start, samples, out = time.monotonic(), [], Path(args.out)
    for at in args.at:
        time.sleep(max(0.0, start + at - time.monotonic()))
        # SIGTERM waits for the sample's end: its ss would outlive this process
        signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGTERM,))
        samples.append(dict(sample(args.port), after_seconds=round(time.monotonic() - start, 3)))
        temporary = out.with_name(out.name + ".tmp")
        temporary.write_text(json.dumps(dict(port=args.port, samples=samples)) + "\n")
        temporary.replace(out)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, (signal.SIGTERM,))


if __name__ == "__main__":
    main()
