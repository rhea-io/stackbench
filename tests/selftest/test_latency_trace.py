"""Comprehensive offline synthetic unit tests for Stackbench's per-request
latency breakdown tracer (ctrl, ring format, clock calibration, join.py,
and 5-bucket conservation).

Runs completely offline with zero QEMU VMs, zero NIC access, and zero eBPF
kernel loading. Uses only Python 3 stdlib (+ compiled stackbench-trace-ctrl
binary from PATH or freshly compiled in a TemporaryDirectory).
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from collections import Counter
from fractions import Fraction

TESTS_ROOT = Path(__file__).resolve().parents[1]
for _p in (TESTS_ROOT.parent / "launch", TESTS_ROOT, TESTS_ROOT / "guest" / "agent", TESTS_ROOT / "harness"):
    if str(_p) not in sys.path:
        sys.path.append(str(_p))

TRACE_DIR_SRC = TESTS_ROOT / "trace"
JOIN_PY_PATH = TRACE_DIR_SRC / "join.py"
CTRL_C_PATH = TRACE_DIR_SRC / "ebpf" / "stackbench_trace_ctrl.c"
EBPF_INC_DIR = TRACE_DIR_SRC / "ebpf"


def _find_trace_tool(name: str) -> str | None:
    tools_dir = os.environ.get("STACKBENCH_TRACE_TOOLS")
    if tools_dir:
        candidate = Path(tools_dir) / "bin" / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def _load_join_module():
    spec = importlib.util.spec_from_file_location("stackbench_trace_join", JOIN_PY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["stackbench_trace_join"] = mod
    spec.loader.exec_module(mod)
    return mod


join = _load_join_module()


def ip4(text: str) -> int:
    """Host-byte-order uint32 IPv4 address matching ntohl() wire contract."""
    return struct.unpack("!I", socket.inet_aton(text))[0]


def write_ctrl_file(
    trace_dir: Path,
    *,
    active: int = 0,
    window_id: int = 1,
    open_mono_ns: int = 1_000_000_000,
    close_mono_ns: int = 1_100_000_000,
) -> Path:
    path = trace_dir / "ctrl"
    raw = join.CTRL_STRUCT.pack(
        join.SB_CTRL_MAGIC,
        join.SB_CTRL_VERSION,
        active,
        window_id,
        open_mono_ns,
        close_mono_ns,
        b"\x00" * 32,
    )
    path.write_bytes(raw)
    return path


# CompactRingTest sets COMPACT_RINGS, and write_ring_file() then writes every DPDK and
# socket-mux ring in the compact format (version 2) instead, converted by compact_ring(); COMPACTED counts them.
COMPACT_RINGS = False
COMPACTED = Counter()
# CONN records the compact socket-mux rings of a trace directory hold beyond its version-1 records (the
# expected mux_records_total of a scenario grows by these in CompactRingTest)
CONN_ADDED: Counter = Counter()


class NotCompactable(Exception):
    """A version-1 ring compact_ring() cannot express (a record of another thread, port, queue or worker than the
    header's: compact rings keep those in the header only)."""


def compact_ring(records: list[bytes], *, kind: int, tid: int, port_or_worker: int,
                 queue_id: int) -> tuple[bytes, int, int, int]:
    """Version-1 64-byte records of a DPDK or socket-mux ring as a compact ring's record bytes, header cpu2 and
    flags2, and the number of compact records, as the tracers write them: the header CPU is the commonest CPU of
    the per-request records (records on another CPU carry theirs, flagged), a socket-mux request names its
    4-tuple by a conn id whose CONN record comes before its first request, a DPDK packet with a HW timestamp or
    a payload of 0xFFFF bytes or more is followed by an EXT record, empty (type 0) slots are left out."""
    cpus = Counter()
    for rec in records:
        if rec[0] in (join.SB_REC_DPDK_RX, join.SB_REC_DPDK_TX, join.SB_REC_MUX_REQ, join.SB_REC_IDLE_EDGE,
                      join.SB_REC_CONN_ISN, join.SB_REC_TX_SUBMIT):
            cpus[struct.unpack_from("<H", rec, 2)[0]] += 1
    hdr_cpu = cpus.most_common(1)[0][0] if cpus else 0

    def cpu_flag(cpu: int) -> tuple[int, int]:
        return (0, 0) if cpu == hdr_cpu else (cpu, join.SB_REC2_F_CPU)

    def same(what: str, got: int, want: int) -> None:
        if got != want:
            raise NotCompactable(f"{what} {got} != header's {want}")

    out: list[bytes] = []
    conn_ids: dict[tuple[int, int, int, int], int] = {}
    for rec in records:
        rtype = rec[0]
        if rtype == join.SB_REC_NONE:
            continue
        if rtype == join.SB_REC_CLOCK_SYNC:
            out.append(rec)
        elif rtype == join.SB_REC_CONN_ISN:
            (_t, direction, cpu, rtid, ts, cli_ip, srv_ip, cli_port, srv_port, first_data_seq, byte_offset,
             _) = join.REC_CONN_ISN_STRUCT.unpack(rec)
            same("tid", rtid, tid)
            same("byte_offset", byte_offset, 0)
            c, f = cpu_flag(cpu)
            out.append(join.REC2_CONN_ISN_STRUCT.pack(rtype, direction, c, first_data_seq, ts, cli_ip, srv_ip,
                                                      cli_port, srv_port, f))
        elif rtype in (join.SB_REC_DPDK_RX, join.SB_REC_DPDK_TX):
            (_t, flags, cpu, rtid, rdtsc, t0_raw, cli_ip, srv_ip, cli_port, srv_port, tcp_seq, payload_len,
             port_id, qid, batch_len, _batch_idx, _) = join.REC_DPDK_PKT_STRUCT.unpack(rec)
            same("tid", rtid, tid)
            same("port", port_id, port_or_worker)
            same("queue", qid, queue_id)
            c, f = cpu_flag(cpu)
            ext = bool(flags & 1) or t0_raw != 0 or payload_len >= 0xFFFF
            out.append(join.REC2_DPDK_PKT_STRUCT.pack(rtype, flags | f | (join.SB_REC2_F_EXT if ext else 0), c,
                                                      tcp_seq, rdtsc, cli_ip, srv_ip, cli_port, srv_port,
                                                      min(payload_len, 0xFFFF), batch_len))
            if ext:
                out.append(join.REC2_DPDK_EXT_STRUCT.pack(join.SB_REC_DPDK_EXT, 0, 0, payload_len, t0_raw))
        elif rtype == join.SB_REC_IDLE_EDGE:
            (_t, layer, state, _p0, cpu, _p1, ts, rtid, pow_id, qid, _p2, enter_ts,
             _) = join.REC_IDLE_EDGE_STRUCT.unpack(rec)
            same("tid", rtid, tid)
            same("port_or_worker", pow_id, port_or_worker)
            same("queue", qid, queue_id)
            c, f = cpu_flag(cpu)
            out.append(join.REC2_IDLE_EDGE_STRUCT.pack(rtype, layer, state, f, c, 0, ts, enter_ts))
        elif rtype == join.SB_REC_MUX_REQ:
            (_t, flags, cpu, rtid, t5, dt3, dt4e, dt4x, dt5, cli_ip, srv_ip, cli_port, srv_port, rx_end, tx_end,
             _rx_len, _tx_len, worker_id) = join.REC_MUX_REQ_STRUCT.unpack(rec)
            same("tid", rtid, tid)
            same("worker", worker_id, port_or_worker)
            key = (cli_ip, srv_ip, cli_port, srv_port)
            if key not in conn_ids:
                conn_ids[key] = len(conn_ids) + 1
                out.append(join.REC2_CONN_STRUCT.pack(join.SB_REC_CONN, 0, 0, conn_ids[key], *key, 0))
            c, f = cpu_flag(cpu)
            out.append(join.REC2_MUX_REQ_STRUCT.pack(rtype, flags | f, c, conn_ids[key], t5, dt3, dt4e, dt4x, dt5,
                                                     rx_end, tx_end))
        elif rtype == join.SB_REC_TX_SUBMIT:
            (_t, _f, cpu, rtid, enter_ts, exit_ts, worker_id, submitted, _) = join.REC_TX_SUBMIT_STRUCT.unpack(rec)
            same("tid", rtid, tid)
            same("worker", worker_id, port_or_worker)
            c, f = cpu_flag(cpu)
            out.append(join.REC2_TX_SUBMIT_STRUCT.pack(rtype, f, c, submitted, enter_ts, exit_ts))
        else:
            raise NotCompactable(f"record type {rtype}")
    return b"".join(out), hdr_cpu, join.SB_RING2_F_CPU if cpus else 0, len(out)


def write_ring_file(
    path: Path,
    *,
    kind: int,
    pid: int,
    tid: int,
    port_or_worker: int,
    queue_id: int,
    hw_rx_ts: bool,
    records: list[bytes],
    tsc_hz_hint: int = 2_000_000_000,
    driver_name: str = "",
    capacity: int | None = None,
    dropped: int = 0,
    clock_domain: int = 0,
) -> Path:
    cap = capacity if capacity is not None else max(len(records), 16)
    assert cap >= len(records)
    drv = driver_name.encode("utf-8")[:31].ljust(32, b"\x00")
    if COMPACT_RINGS and kind in (join.SB_RING_DPDK_RX, join.SB_RING_DPDK_TX, join.SB_RING_MUX):
        try:
            body, cpu2, flags2, _n = compact_ring(records, kind=kind, tid=tid, port_or_worker=port_or_worker,
                                                  queue_id=queue_id)
        except NotCompactable as why:
            COMPACTED["kept version 1: " + str(why).split(" ")[0]] += 1
        else:
            COMPACTED["compact"] += 1
            if kind == join.SB_RING_MUX:
                CONN_ADDED[Path(path).parent] += _n - sum(1 for rec in records if rec[0] != join.SB_REC_NONE)
            # capacity in bytes; a full version-1 ring (cap == len(records)) stays full
            cap_bytes = len(body) + (cap - len(records)) * 32
            hdr = join.RING_HDR_STRUCT.pack(
                join.SB_RING_MAGIC, join.SB_RING_VERSION_COMPACT, kind, pid, tid, port_or_worker, queue_id,
                1 if hw_rx_ts else 0, cap_bytes, len(body), dropped, tsc_hz_hint, drv,
                join.RING2_TAIL_STRUCT.pack(cpu2, flags2))
            path.write_bytes(hdr + body + b"\x00" * (cap_bytes - len(body)))
            return path
    hdr = join.RING_HDR_STRUCT.pack(
        join.SB_RING_MAGIC,
        join.SB_RING_VERSION,
        kind,
        pid,
        tid,
        port_or_worker,
        queue_id,
        1 if hw_rx_ts else 0,
        cap,
        len(records),
        dropped,
        tsc_hz_hint,
        drv,
        clock_domain.to_bytes(4, "little") + b"\x00" * 28,
    )
    body = b"".join(records) + b"\x00" * ((cap - len(records)) * join.REC_SIZE)
    path.write_bytes(hdr + body)
    return path


def rec_clock_sync(
    *,
    flags: int,
    cpu: int,
    tid: int,
    rdtsc_lo: int,
    mono_ns: int,
    rdtsc_mid: int,
    nic_clk_ticks: int = 0,
    rdtsc_hi: int | None = None,
    aux: int = 0,
) -> bytes:
    if rdtsc_hi is None:
        rdtsc_hi = rdtsc_mid
    return join.REC_CLOCK_SYNC_STRUCT.pack(
        join.SB_REC_CLOCK_SYNC,
        flags,
        cpu,
        tid,
        rdtsc_lo,
        mono_ns,
        rdtsc_mid,
        nic_clk_ticks,
        rdtsc_hi,
        aux,
        b"\x00" * 8,
    )


def rec_conn_isn(
    *,
    direction: int,
    cpu: int,
    tid: int,
    ts: int,
    cli_ip: int,
    srv_ip: int,
    cli_port: int,
    srv_port: int,
    first_data_seq: int,
    byte_offset: int = 0,
) -> bytes:
    return join.REC_CONN_ISN_STRUCT.pack(
        join.SB_REC_CONN_ISN,
        direction,
        cpu,
        tid,
        ts,
        cli_ip,
        srv_ip,
        cli_port,
        srv_port,
        first_data_seq & 0xFFFFFFFF,
        byte_offset,
        b"\x00" * 24,
    )


def rec_dpdk_pkt(
    *,
    is_rx: bool,
    flags: int,
    cpu: int,
    tid: int,
    rdtsc: int,
    t0_nic_raw: int,
    cli_ip: int,
    srv_ip: int,
    cli_port: int,
    srv_port: int,
    tcp_seq: int,
    payload_len: int,
    port_id: int = 0,
    queue_id: int = 0,
    batch_len: int = 1,
    batch_idx: int = 0,
) -> bytes:
    return join.REC_DPDK_PKT_STRUCT.pack(
        join.SB_REC_DPDK_RX if is_rx else join.SB_REC_DPDK_TX,
        flags,
        cpu,
        tid,
        rdtsc,
        t0_nic_raw,
        cli_ip,
        srv_ip,
        cli_port,
        srv_port,
        tcp_seq & 0xFFFFFFFF,
        payload_len,
        port_id,
        queue_id,
        batch_len,
        batch_idx,
        b"\x00" * 12,
    )


def rec_idle_edge(
    *,
    layer: int,
    state: int,
    cpu: int,
    ts: int,
    tid: int,
    port_or_worker: int,
    queue_id: int = 0,
    enter_ts: int = 0,
) -> bytes:
    return join.REC_IDLE_EDGE_STRUCT.pack(
        join.SB_REC_IDLE_EDGE,
        layer,
        state,
        0,
        cpu,
        0,
        ts,
        tid,
        port_or_worker,
        queue_id,
        0,
        enter_ts,
        b"\x00" * 24,
    )


def rec_mux_req(
    *,
    cpu: int,
    tid: int,
    t5_send_exit: int,
    dt3_epoll_ret: int,
    dt4_recv_enter: int,
    dt4_recv_exit: int,
    dt5_send_enter: int,
    cli_ip: int,
    srv_ip: int,
    cli_port: int,
    srv_port: int,
    rx_bytes_end: int,
    tx_bytes_end: int,
    rx_len: int,
    tx_len: int,
    worker_id: int,
    has_t3: bool = True,
) -> bytes:
    flags = join.SB_MUX_FLAG_HAS_T3 if has_t3 else 0
    return join.REC_MUX_REQ_STRUCT.pack(
        join.SB_REC_MUX_REQ,
        flags,
        cpu,
        tid,
        t5_send_exit,
        dt3_epoll_ret if has_t3 else join.SB_DELTA_NONE,
        dt4_recv_enter,
        dt4_recv_exit,
        dt5_send_enter,
        cli_ip,
        srv_ip,
        cli_port,
        srv_port,
        rx_bytes_end & 0xFFFFFFFF,
        tx_bytes_end & 0xFFFFFFFF,
        rx_len,
        tx_len,
        worker_id,
    )


def rec_ebpf_pkt(
    *,
    is_rx: bool,
    flags: int,
    cpu: int,
    tid: int,
    t2_or_t6_mono_ns: int,
    t0_hwtstamp_ns: int,
    t1_skb_tstamp_ns: int,
    cli_ip: int,
    srv_ip: int,
    cli_port: int,
    srv_port: int,
    tcp_seq: int,
    payload_len: int,
) -> bytes:
    return join.REC_EBPF_PKT_STRUCT.pack(
        join.SB_REC_EBPF_RX if is_rx else join.SB_REC_EBPF_TX,
        flags,
        cpu,
        tid,
        t2_or_t6_mono_ns,
        t0_hwtstamp_ns,
        t1_skb_tstamp_ns,
        cli_ip,
        srv_ip,
        cli_port,
        srv_port,
        tcp_seq & 0xFFFFFFFF,
        payload_len,
        b"\x00" * 12,
    )


def rec_ebpf_sched(
    *,
    subtype: int,
    cpu: int,
    tid: int,
    mono_ns: int,
    prev_pid: int = 0,
    next_pid: int = 0,
    prev_state: int = 0,
    prev_tgid: int = 0,
    next_tgid: int = 0,
) -> bytes:
    return join.REC_EBPF_SCHED_STRUCT.pack(
        join.SB_REC_EBPF_SCHED,
        subtype,
        cpu,
        tid,
        mono_ns,
        prev_pid,
        next_pid,
        prev_state,
        prev_tgid,
        next_tgid,
    )


def rec_tx_submit(
    *,
    cpu: int,
    tid: int,
    enter_ts: int,
    exit_ts: int,
    worker_id: int,
    submitted: int,
    flags: int = 0,
) -> bytes:
    return join.REC_TX_SUBMIT_STRUCT.pack(
        join.SB_REC_TX_SUBMIT,
        flags,
        cpu,
        tid,
        enter_ts,
        exit_ts,
        worker_id,
        submitted,
        b"\x00" * 32,
    )


def validate_report_schema(tc: unittest.TestCase, report: dict) -> None:
    """Validate required JSON schema fields and 5-bucket conservation invariants."""
    for top_key in ("metadata", "stages_ns", "buckets_ns", "waterfalls"):
        tc.assertIn(top_key, report)

    meta = report["metadata"]
    for key in (
        "stack",
        "driver_name",
        "hw_rx_ts",
        "window_ms",
        "matched_requests",
        "unmatched_mux_requests",
        "unmatched_rate",
        "clock_sync_pairs",
        "clock_sync_dropped_wide",
        "conservation_max_err_ns",
        "clock_bit_width",
        "mux_ring_count",
        "ebpf_ring_count",
        "dpdk_ring_count",
        "mux_records_total",
        "mux_records_dropped",
        "ebpf_records_dropped",
        "dpdk_records_dropped",
        "tx_submit_count",
        "t1_sw_matched_count",
        "ebpf_bpf_dropped",
        "ebpf_records_by_type",
        "ebpf_sched_by_subtype",
        "ktrace_ring_count",
        "ktrace_records_dropped",
        "ktrace_records_by_type",
        "mux_framed_requests",
        "mux_stamp_alloc_fail",
        "degraded",
        "rx_packets_claimed",
        "rx_shared_requests",
        "rx_end_packets_unclaimed",
        "tx_packets_claimed",
        "tx_end_packets_unclaimed",
        "sync_tx_clipped_at_ring_coverage",
        "conn_tuples_multi_isn",
    ):
        tc.assertIn(key, meta)
    tc.assertIsInstance(meta["hw_rx_ts"], bool)
    tc.assertIsInstance(meta["degraded"], bool)
    for int_key in (
        "clock_sync_dropped_wide",
        "mux_ring_count",
        "ebpf_ring_count",
        "dpdk_ring_count",
        "mux_records_total",
        "mux_records_dropped",
        "ebpf_records_dropped",
        "dpdk_records_dropped",
        "tx_submit_count",
        "t1_sw_matched_count",
        "ebpf_bpf_dropped",
        "mux_framed_requests",
        "mux_stamp_alloc_fail",
        "rx_packets_claimed",
        "rx_shared_requests",
        "rx_end_packets_unclaimed",
        "tx_packets_claimed",
        "tx_end_packets_unclaimed",
        "sync_tx_clipped_at_ring_coverage",
        "conn_tuples_multi_isn",
    ):
        tc.assertIsInstance(meta[int_key], int)
    tc.assertIsInstance(meta["ebpf_records_by_type"], dict)
    tc.assertIsInstance(meta["ebpf_sched_by_subtype"], dict)
    tc.assertEqual(meta["conservation_max_err_ns"], 0)

    stages = report["stages_ns"]
    for sname in join.STAGE_NAMES:
        tc.assertIn(sname, stages)
        for stat_k in ("count", "mean", "min", "p50", "p90", "p95", "p99", "p999", "max"):
            tc.assertIn(stat_k, stages[sname])

    buckets = report["buckets_ns"]
    for bname in join.BUCKET_NAMES:
        tc.assertIn(bname, buckets)
        for stat_k in ("mean", "share_pct", "p50", "p95", "p99", "tail_p99_mean"):
            tc.assertIn(stat_k, buckets[bname])

    if meta["matched_requests"] > 0:
        share_sum = sum(buckets[b]["share_pct"] for b in join.BUCKET_NAMES)
        tc.assertAlmostEqual(share_sum, 100.0, delta=0.05)

    for wf in report["waterfalls"]:
        for key in ("request_id", "conn", "total_ns", "stages_ns", "buckets_ns", "preceding_requests"):
            tc.assertIn(key, wf)
        bsum = sum(wf["buckets_ns"][b] for b in join.BUCKET_NAMES)
        tc.assertEqual(bsum, wf["total_ns"])
        for b in join.BUCKET_NAMES:
            tc.assertGreaterEqual(wf["buckets_ns"][b], 0)


def build_ring_fill_trace(tdir: Path, *, conns_q0: int, conns_q1: int, per_conn: int, rx_q0_fill: int,
                          rx_q0_dropped: bool = True, mux_beyond: bool = True, mux_fill: int | None = None,
                          lost_q1: tuple[int, int] | None = None) -> dict:
    """An ntcp-like DPDK trace (one worker, RX rings of queues 0 and 1, one TX ring), its requests round-robin
    over the connections, 2 us apart. The queue-0 RX ring keeps the packets of each connection's first
    rx_q0_fill requests and an idle span after the last, its last record; with rx_q0_dropped it counts the rest
    as dropped (it filled), and with mux_beyond the socket-mux ring keeps their requests. mux_fill: the
    socket-mux ring keeps only the first mux_fill requests and counts the rest as dropped. lost_q1 (connection,
    request): a queue-1 RX packet missing from a ring that dropped nothing. Returns what the join should see."""
    tdir.mkdir(parents=True, exist_ok=True)
    mono_base = 30_000_000_000
    step = 2_000
    req_len, resp_len = 64, 128
    tsc = lambda m: 2 * m
    pid = tid = 5001
    cpu = 7
    cli, srv = ip4("10.0.2.9"), ip4("10.0.2.1")
    sport = 2117
    n_conns = conns_q0 + conns_q1
    n_reqs = n_conns * per_conn
    t_first = mono_base + 2_000_000
    mono_end = t_first + (n_reqs + 10) * step
    write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)

    def sync(m: int) -> bytes:
        return rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(m), mono_ns=m, rdtsc_mid=tsc(m))

    # A full ring holds no late clock sync: the early pair calibrates it (TSC = 2 x CLOCK_MONOTONIC exactly)
    early = [sync(mono_base), sync(mono_base + 1_000_000)]
    rx = {0: list(early), 1: list(early)}
    tx = list(early)
    mux = list(early)
    for c in range(n_conns):
        cport = 40_000 + c
        rx[0 if c < conns_q0 else 1].append(rec_conn_isn(
            direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=tid, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv,
            cli_port=cport, srv_port=sport, first_data_seq=1_000_000 * (c + 1)))
        tx.append(rec_conn_isn(
            direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=tid, ts=tsc(mono_base + 200), cli_ip=cli, srv_ip=srv,
            cli_port=cport, srv_port=sport, first_data_seq=500_000_000 + 1_000_000 * (c + 1)))

    rx_q0_dropped_n = 0
    mux_dropped_n = 0
    last_q0_t1 = None
    beyond = 0
    for i in range(n_reqs):
        c, k = i % n_conns, i // n_conns
        q = 0 if c < conns_q0 else 1
        cport = 40_000 + c
        t1 = t_first + i * step
        t3, t4e, t4x, t5e, t5x, t6 = t1 + 200, t1 + 300, t1 + 400, t1 + 600, t1 + 700, t1 + 800
        pkt = rec_dpdk_pkt(is_rx=True, flags=0, cpu=cpu, tid=tid, rdtsc=tsc(t1), t0_nic_raw=0, cli_ip=cli, srv_ip=srv,
                           cli_port=cport, srv_port=sport, tcp_seq=1_000_000 * (c + 1) + k * req_len,
                           payload_len=req_len, port_id=0, queue_id=q)
        keep_mux = True
        if q == 0 and k >= rx_q0_fill:
            rx_q0_dropped_n += 1
            beyond += 1
            keep_mux = mux_beyond
        elif (c, k) != lost_q1:
            rx[q].append(pkt)
            if q == 0:
                last_q0_t1 = t1
        tx.append(rec_dpdk_pkt(is_rx=False, flags=0, cpu=cpu, tid=tid, rdtsc=tsc(t6), t0_nic_raw=0, cli_ip=cli,
                               srv_ip=srv, cli_port=cport, srv_port=sport,
                               tcp_seq=500_000_000 + 1_000_000 * (c + 1) + k * resp_len, payload_len=resp_len))
        if mux_fill is not None and i >= mux_fill:
            mux_dropped_n += 1
            continue
        if not keep_mux:
            continue
        mux.append(rec_mux_req(
            cpu=cpu, tid=tid, t5_send_exit=tsc(t5x), dt3_epoll_ret=tsc(t5x) - tsc(t3),
            dt4_recv_enter=tsc(t5x) - tsc(t4e), dt4_recv_exit=tsc(t5x) - tsc(t4x), dt5_send_enter=tsc(t5x) - tsc(t5e),
            cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, rx_bytes_end=(k + 1) * req_len,
            tx_bytes_end=(k + 1) * resp_len, rx_len=req_len, tx_len=resp_len, worker_id=0))
    assert last_q0_t1 is not None
    # The queue-0 ring's last record: a poll loop's idle span after its last packet
    q0_end = last_q0_t1 + 900
    rx[0].append(rec_idle_edge(layer=join.SB_IDLE_LAYER_DPDK_RX, state=join.SB_IDLE_STATE_SPAN, cpu=cpu,
                               ts=tsc(q0_end), tid=tid, port_or_worker=0, queue_id=0,
                               enter_ts=tsc(last_q0_t1 + 150)))
    for recs in (tx, rx[1]) if mux_fill is not None else (tx, rx[1], mux):
        recs.append(sync(mono_end))

    common = dict(kind=join.SB_RING_DPDK_RX, pid=pid, tid=tid, port_or_worker=0, hw_rx_ts=False,
                  driver_name="net_ice")
    write_ring_file(tdir / "dpdk_5001_rx_p0_q0.ring", queue_id=0, records=rx[0],
                    dropped=rx_q0_dropped_n if rx_q0_dropped else 0, **common)
    write_ring_file(tdir / "dpdk_5001_rx_p0_q1.ring", queue_id=1, records=rx[1], **common)
    write_ring_file(tdir / "dpdk_5001_tx_p0_q0.ring", kind=join.SB_RING_DPDK_TX, pid=pid, tid=tid, port_or_worker=0,
                    queue_id=0, hw_rx_ts=False, driver_name="net_ice", records=tx)
    write_ring_file(tdir / "mux_5001_w0.ring", kind=join.SB_RING_MUX, pid=pid, tid=tid, port_or_worker=0, queue_id=0,
                    hw_rx_ts=False, driver_name="ntcp", records=mux, dropped=mux_dropped_n)
    last_mux_t5x = t_first + ((mux_fill if mux_fill is not None else n_reqs) - 1) * step + 700
    return dict(n_reqs=n_reqs, beyond=beyond, q0_end=q0_end, rx_q0_dropped=rx_q0_dropped_n,
                mux_dropped=mux_dropped_n, last_mux_t5x=last_mux_t5x)


def old_find_covering(ix, cli_ip: int, cli_port: int, srv_ip: int, srv_port: int, end_seq: int, ref_ts: int,
                      prefer_before: bool):
    """PacketIndex.find_covering as it was before its scan fallback was bounded (main 22c74c36): the reference
    the bounded lookup must equal."""
    target_seq = (end_seq - 1) & 0xFFFFFFFF
    if srv_ip != 0:
        cands = ix.by_4t_end.get((cli_ip, cli_port, srv_ip, srv_port, end_seq))
        if cands:
            return ix._pick_closest(cands, ref_ts, prefer_before)
    cands3 = ix.by_3t_end.get((cli_ip, cli_port, srv_port, end_seq))
    if cands3 and (srv_ip == 0 or not ix.by_4t_ts.get((cli_ip, cli_port, srv_ip, srv_port))):
        return ix._pick_closest(cands3, ref_ts, prefer_before)
    entry = ix.by_4t_ts.get((cli_ip, cli_port, srv_ip, srv_port)) if srv_ip != 0 else None
    if entry is None:
        entry = ix.by_3t_ts.get((cli_ip, cli_port, srv_port))
    if entry is None:
        return None
    ts_list, pkt_list = entry
    n = len(pkt_list)
    pos = join.bisect_right(ts_list, ref_ts)
    lo, hi = max(0, pos - 64), min(n, pos + 64)
    matches = [p for p in pkt_list[lo:hi] if join.seq_in_packet(target_seq, p.tcp_seq, p.payload_len)]
    if matches:
        return ix._pick_closest(matches, ref_ts, prefer_before)
    matches = [p for p in pkt_list[:lo] + pkt_list[hi:] if join.seq_in_packet(target_seq, p.tcp_seq, p.payload_len)]
    return ix._pick_closest(matches, ref_ts, prefer_before)


class LatencyTraceTest(unittest.TestCase):
    """Offline synthetic tests covering DPDK (64-bit, 40-bit wrap, ixgbe fallback),
    Linux eBPF (PHC T0 + full preemption/indirect preemption, ixgbe fallback),
    and end-to-end CLI execution."""

    def test_1_dpdk_mlx5_with_64bit_t0(self) -> None:
        """DPDK (ntcp) WITH 64-bit mlx5 NIC HW RX timestamps: exact stage times & 5-bucket conservation."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t1_") as tmp:
            tdir = Path(tmp)
            # 2 GHz TSC: tsc = 2 * mono_ns; 1 GHz NIC clock: nic = 500_000_000_000 + mono_ns
            nic_base = 500_000_000_000
            mono_base = 10_000_000_000
            tsc = lambda m: 2 * m
            nic = lambda m: nic_base + m

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 100_000_000)

            cli = ip4("10.0.0.2")
            srv = ip4("10.0.0.1")
            cport, sport = 41000, 2117
            cli_isn = 0x10000000
            srv_isn = 0x20000000

            rx_recs: list[bytes] = []
            tx_recs: list[bytes] = []
            mux_recs: list[bytes] = []

            # Clock sync anchors spanning the window
            for off in (0, 50_000_000, 100_000_000):
                m = mono_base + off
                rx_recs.append(
                    rec_clock_sync(
                        flags=join.SB_CLOCK_SYNC_HAS_NIC_CLK,
                        cpu=33,
                        tid=1001,
                        rdtsc_lo=tsc(m) - 20,
                        mono_ns=m,
                        rdtsc_mid=tsc(m) + 20,
                        nic_clk_ticks=nic(m + 20),
                        rdtsc_hi=tsc(m) + 60,
                    )
                )
                mux_recs.append(
                    rec_clock_sync(
                        flags=0,
                        cpu=33,
                        tid=1001,
                        rdtsc_lo=tsc(m) - 10,
                        mono_ns=m,
                        rdtsc_mid=tsc(m) + 10,
                    )
                )

            # SYN and SYN-ACK ISNs
            rx_recs.append(
                rec_conn_isn(
                    direction=join.SB_CONN_ISN_CLI_SYN,
                    cpu=33,
                    tid=1001,
                    ts=tsc(mono_base + 1_000),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    first_data_seq=cli_isn,
                )
            )
            tx_recs.append(
                rec_conn_isn(
                    direction=join.SB_CONN_ISN_SRV_SYNACK,
                    cpu=33,
                    tid=1001,
                    ts=tsc(mono_base + 2_000),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    first_data_seq=srv_isn,
                )
            )

            # Request 0: arrives while DPDK RX was idle [t0-500, t1], mux epoll idle [t1, t3]
            # Stages:
            #   t0 -> t1 = 1_500 ns  (idle -> notify_sync)
            #   t1 -> t2 = 0 ns      (DPDK: T2 == T1)
            #   t2 -> t3 = 800 ns    (mux idle -> notify_sync)
            #   t3 -> t4_enter = 200 ns (notify_sync)
            #   t4_enter -> t4_exit = 400 ns (exec)
            #   t4_exit -> t5_enter = 3_000 ns (exec)
            #   t5_enter -> t5_exit = 500 ns (exec)
            #   t5_exit -> t6 = 1_100 ns (exec)
            # Total L = T6 - T0 = 7_500 ns: notify_sync = 2_500, exec = 5_000, queue = 0
            r0_t0 = mono_base + 10_000_000
            r0_t1 = r0_t0 + 1_500
            r0_t3 = r0_t1 + 800
            r0_t4e = r0_t3 + 200
            r0_t4x = r0_t4e + 400
            r0_t5e = r0_t4x + 3_000
            r0_t5x = r0_t5e + 500
            r0_t6 = r0_t5x + 1_100

            rx_recs.append(
                rec_idle_edge(
                    layer=join.SB_IDLE_LAYER_DPDK_RX,
                    state=join.SB_IDLE_STATE_ENTER,
                    cpu=33,
                    ts=tsc(r0_t0 - 500),
                    tid=1001,
                    port_or_worker=0,
                    queue_id=0,
                )
            )
            rx_recs.append(
                rec_idle_edge(
                    layer=join.SB_IDLE_LAYER_DPDK_RX,
                    state=join.SB_IDLE_STATE_EXIT,
                    cpu=33,
                    ts=tsc(r0_t1),
                    tid=1001,
                    port_or_worker=0,
                    queue_id=0,
                )
            )
            mux_recs.append(
                rec_idle_edge(
                    layer=join.SB_IDLE_LAYER_MUX_EPOLL,
                    state=join.SB_IDLE_STATE_ENTER,
                    cpu=33,
                    ts=tsc(r0_t0 - 200),
                    tid=1001,
                    port_or_worker=0,
                )
            )
            mux_recs.append(
                rec_idle_edge(
                    layer=join.SB_IDLE_LAYER_MUX_EPOLL,
                    state=join.SB_IDLE_STATE_EXIT,
                    cpu=33,
                    ts=tsc(r0_t3),
                    tid=1001,
                    port_or_worker=0,
                )
            )

            rx_recs.append(
                rec_dpdk_pkt(
                    is_rx=True,
                    flags=join.SB_DPDK_FLAG_HAS_T0_HW,
                    cpu=33,
                    tid=1001,
                    rdtsc=tsc(r0_t1),
                    t0_nic_raw=nic(r0_t0),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=cli_isn,
                    payload_len=64,
                )
            )
            tx_recs.append(
                rec_dpdk_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=33,
                    tid=1001,
                    rdtsc=tsc(r0_t6),
                    t0_nic_raw=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=srv_isn,
                    payload_len=128,
                )
            )
            mux_recs.append(
                rec_mux_req(
                    cpu=33,
                    tid=1001,
                    t5_send_exit=tsc(r0_t5x),
                    dt3_epoll_ret=tsc(r0_t5x) - tsc(r0_t3),
                    dt4_recv_enter=tsc(r0_t5x) - tsc(r0_t4e),
                    dt4_recv_exit=tsc(r0_t5x) - tsc(r0_t4x),
                    dt5_send_enter=tsc(r0_t5x) - tsc(r0_t5e),
                    cli_ip=cli,
                    srv_ip=0,  # verify 3-tuple fallback when mux srv_ip == 0
                    cli_port=cport,
                    srv_port=sport,
                    rx_bytes_end=64,
                    tx_bytes_end=128,
                    rx_len=64,
                    tx_len=128,
                    worker_id=0,
                )
            )

            # Request 1: queued behind Request 0 while worker is busy!
            # Arrives at r1_t0 = r0_t4x + 1_000 (while r0 is executing), T1 = r1_t0 + 600 (busy -> queue),
            # processed immediately after r0 finishes: r1_t4e = r0_t6 + 300
            r1_t0 = r0_t4x + 1_000
            r1_t1 = r1_t0 + 600
            r1_t3 = r0_t6 + 100
            r1_t4e = r0_t6 + 300
            r1_t4x = r1_t4e + 400
            r1_t5e = r1_t4x + 2_000
            r1_t5x = r1_t5e + 400
            r1_t6 = r1_t5x + 900

            rx_recs.append(
                rec_dpdk_pkt(
                    is_rx=True,
                    flags=join.SB_DPDK_FLAG_HAS_T0_HW,
                    cpu=33,
                    tid=1001,
                    rdtsc=tsc(r1_t1),
                    t0_nic_raw=nic(r1_t0),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=cli_isn + 64,
                    payload_len=64,
                )
            )
            tx_recs.append(
                rec_dpdk_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=33,
                    tid=1001,
                    rdtsc=tsc(r1_t6),
                    t0_nic_raw=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=srv_isn + 128,
                    payload_len=128,
                )
            )
            mux_recs.append(
                rec_mux_req(
                    cpu=33,
                    tid=1001,
                    t5_send_exit=tsc(r1_t5x),
                    dt3_epoll_ret=tsc(r1_t5x) - tsc(r1_t3),
                    dt4_recv_enter=tsc(r1_t5x) - tsc(r1_t4e),
                    dt4_recv_exit=tsc(r1_t5x) - tsc(r1_t4x),
                    dt5_send_enter=tsc(r1_t5x) - tsc(r1_t5e),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    rx_bytes_end=128,
                    tx_bytes_end=256,
                    rx_len=64,
                    tx_len=128,
                    worker_id=0,
                )
            )

            write_ring_file(
                tdir / "dpdk_1001_rx_p0_q0.ring",
                kind=join.SB_RING_DPDK_RX,
                pid=1001,
                tid=1001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=True,
                driver_name="mlx5_pci",
                records=rx_recs,
            )
            write_ring_file(
                tdir / "dpdk_1001_tx_p0_q0.ring",
                kind=join.SB_RING_DPDK_TX,
                pid=1001,
                tid=1001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=True,
                driver_name="mlx5_pci",
                records=tx_recs,
            )
            write_ring_file(
                tdir / "mux_1001_w0.ring",
                kind=join.SB_RING_MUX,
                pid=1001,
                tid=1001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="ntcp",
                records=mux_recs,
            )

            report = join.join_trace(tdir, stack="ntcp", waterfalls_k=10)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertEqual(meta["stack"], "ntcp")
            self.assertEqual(meta["driver_name"], "mlx5_pci")
            self.assertTrue(meta["hw_rx_ts"])
            self.assertEqual(meta["matched_requests"], 2)
            self.assertEqual(meta["unmatched_mux_requests"], 0)
            self.assertEqual(meta["clock_bit_width"], 64)
            self.assertAlmostEqual(meta["window_ms"], 100.0, places=3)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            w0 = wf_by_id[0]
            self.assertEqual(w0["total_ns"], 7_500)
            self.assertEqual(w0["stages_ns"]["t0_to_t1"], 1_500)
            self.assertEqual(w0["stages_ns"]["t1_to_t2"], 0)
            self.assertEqual(w0["stages_ns"]["t2_to_t3"], 800)
            self.assertEqual(w0["stages_ns"]["t3_to_t4_enter"], 200)
            self.assertEqual(w0["stages_ns"]["t4_enter_to_t4_exit"], 400)
            self.assertEqual(w0["stages_ns"]["t4_exit_to_t5_enter"], 3_000)
            self.assertEqual(w0["stages_ns"]["t5_enter_to_t5_exit"], 500)
            self.assertEqual(w0["stages_ns"]["t5_exit_to_t6"], 1_100)
            self.assertEqual(w0["buckets_ns"], {
                "exec": 4_900,
                "notify_sync": 1_500,
                "queue": 1_100,
                "preempt_direct": 0,
                "preempt_indirect": 0,
            })

            w1 = wf_by_id[1]
            expected_r1_total = r1_t6 - r1_t0
            self.assertEqual(w1["total_ns"], expected_r1_total)
            self.assertEqual(w1["preceding_requests"], [0])
            self.assertGreater(w1["buckets_ns"]["queue"], 0)
            self.assertEqual(sum(w1["buckets_ns"].values()), expected_r1_total)

            # The DPDK hw_rx_ts ring starts both requests at T0, with the same rule as K2's, and reports the
            # NIC-tick calibration: three anchors, read_clock bracket [tsc + 20, tsc + 60] = 20 ns, all on one
            # line. --t-start sw starts them at T1 and keeps the T0 information.
            self.assertEqual(meta["t_start_source"], {"nic": 2, "sw": 0})
            self.assertEqual(meta["t0_to_t1_ns"], {"p50": 1_050.0, "p90": 1_410.0, "p99": 1_491.0})
            self.assertEqual((meta["nic_cal_anchor_count"], meta["nic_cal_width_min_ns"],
                              meta["nic_cal_fit_residual_ns"]), (3, 20, 0))
            self.assertEqual((meta["phc_anchor_count"], meta["phc_width_min_ns"], meta["phc_fit_residual_ns"]),
                             (0, None, None))
            self.assertEqual(self._join_both(tdir, "ntcp"), report)
            sw = self._join_both(tdir, "ntcp", "sw")
            self.assertEqual(sw["metadata"]["t_start_source"], {"nic": 0, "sw": 2})
            for key in ("t0_to_t1_ns", "nic_cal_anchor_count", "nic_cal_width_min_ns", "nic_cal_fit_residual_ns"):
                self.assertEqual(sw["metadata"][key], meta[key], key)
            self.assertEqual({w["request_id"]: w["total_ns"] for w in sw["waterfalls"]},
                             {0: r0_t6 - r0_t1, 1: r1_t6 - r1_t1})

            # The 50 ms anchor's NIC clock read 300 ticks late: its distance from the least-squares line.
            m = mono_base + 50_000_000
            rx_recs[1] = rec_clock_sync(flags=join.SB_CLOCK_SYNC_HAS_NIC_CLK, cpu=33, tid=1001,
                                        rdtsc_lo=tsc(m) - 20, mono_ns=m, rdtsc_mid=tsc(m) + 20,
                                        nic_clk_ticks=nic(m + 20) + 300, rdtsc_hi=tsc(m) + 60)
            write_ring_file(tdir / "dpdk_1001_rx_p0_q0.ring", kind=join.SB_RING_DPDK_RX, pid=1001, tid=1001,
                            port_or_worker=0, queue_id=0, hw_rx_ts=True, driver_name="mlx5_pci", records=rx_recs)
            xs = [Fraction(0), Fraction(50_000_300), Fraction(100_000_000)]
            ys = [Fraction(0), Fraction(50_000_000), Fraction(100_000_000)]
            mx, my = sum(xs) / 3, sum(ys) / 3
            b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
            worst = max(abs(y - (my + b * (x - mx))) for x, y in zip(xs, ys))
            skewed = self._join_both(tdir, "ntcp")["metadata"]
            self.assertEqual(skewed["nic_cal_fit_residual_ns"], round(worst))
            self.assertEqual(skewed["nic_cal_fit_residual_ns"], 200)
            self.assertEqual(skewed["t_start_source"], {"nic": 2, "sw": 0})
        self._skip_without_c_joiner()

    def test_2_dpdk_e810_40bit_wrap_and_split_process(self) -> None:
        """Split-process Caladan/DPDK (different PIDs) with Intel E810 40-bit counter crossing (1 << 40)."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t2_") as tmp:
            tdir = Path(tmp)
            # 2 GHz TSC; 40-bit NIC counter at 1 tick/ns wrapping across 2^40 right in the middle!
            mask40 = (1 << 40) - 1
            mono_base = 50_000_000_000
            # At mono_base, nic_clk = (1 << 40) - 20_000_000 (20 ms before 40-bit wrap)
            nic_offset = (1 << 40) - 20_000_000
            tsc = lambda m: 2 * m
            nic40 = lambda m: (nic_offset + (m - mono_base)) & mask40

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 60_000_000)

            cli = ip4("10.10.0.5")
            srv = ip4("10.10.0.1")
            cport, sport = 52000, 2117
            cli_isn = 0xFFFFFFE0  # Also exercise 32-bit TCP seq wraparound!
            srv_isn = 0xFFFFFFF0

            rx_recs: list[bytes] = []
            tx_recs: list[bytes] = []
            mux_recs: list[bytes] = []

            # Split PIDs: iokernel DPDK is pid 2001, app mux is pid 2002
            for off in (0, 15_000_000, 30_000_000, 45_000_000, 60_000_000):
                m = mono_base + off
                rx_recs.append(
                    rec_clock_sync(
                        flags=join.SB_CLOCK_SYNC_HAS_NIC_CLK,
                        cpu=35,
                        tid=2001,
                        rdtsc_lo=tsc(m) - 10,
                        mono_ns=m,
                        rdtsc_mid=tsc(m) + 10,
                        nic_clk_ticks=nic40(m + 10),
                        rdtsc_hi=tsc(m) + 30,
                    )
                )
                mux_recs.append(
                    rec_clock_sync(
                        flags=0,
                        cpu=37,
                        tid=2002,
                        rdtsc_lo=tsc(m) - 10,
                        mono_ns=m,
                        rdtsc_mid=tsc(m) + 10,
                    )
                )

            rx_recs.append(
                rec_conn_isn(
                    direction=join.SB_CONN_ISN_CLI_SYN,
                    cpu=35,
                    tid=2001,
                    ts=tsc(mono_base + 500),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    first_data_seq=cli_isn,
                )
            )
            tx_recs.append(
                rec_conn_isn(
                    direction=join.SB_CONN_ISN_SRV_SYNACK,
                    cpu=35,
                    tid=2001,
                    ts=tsc(mono_base + 800),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    first_data_seq=srv_isn,
                )
            )

            # 3 requests: before wrap, straddling exact 2^40 wrap (t0 before wrap, t1 after wrap!), and after wrap
            req_offsets_and_t0_dt = [
                (10_000_000, 2_000),   # well before 2^40 wrap
                (19_999_200, 1_500),   # t0 = 2^40 - 800, t1 = +700 (straddles wrap!)
                (25_000_000, 1_200),   # after 2^40 wrap
            ]
            rx_cum = 0
            tx_cum = 0
            for idx, (off, t0_dt) in enumerate(req_offsets_and_t0_dt):
                t0 = mono_base + off
                t1 = t0 + t0_dt
                t3 = t1 + 500
                t4e = t3 + 200
                t4x = t4e + 300
                t5e = t4x + 2_500
                t5x = t5e + 400
                t6 = t5x + 800

                rx_len = 64
                tx_len = 96
                rx_seq = (cli_isn + rx_cum) & 0xFFFFFFFF
                tx_seq = (srv_isn + tx_cum) & 0xFFFFFFFF
                rx_cum += rx_len
                tx_cum += tx_len

                rx_recs.append(
                    rec_dpdk_pkt(
                        is_rx=True,
                        flags=join.SB_DPDK_FLAG_HAS_T0_HW,
                        cpu=35,
                        tid=2001,
                        rdtsc=tsc(t1),
                        t0_nic_raw=nic40(t0),
                        cli_ip=cli,
                        srv_ip=srv,
                        cli_port=cport,
                        srv_port=sport,
                        tcp_seq=rx_seq,
                        payload_len=rx_len,
                    )
                )
                tx_recs.append(
                    rec_dpdk_pkt(
                        is_rx=False,
                        flags=0,
                        cpu=35,
                        tid=2001,
                        rdtsc=tsc(t6),
                        t0_nic_raw=0,
                        cli_ip=cli,
                        srv_ip=srv,
                        cli_port=cport,
                        srv_port=sport,
                        tcp_seq=tx_seq,
                        payload_len=tx_len,
                    )
                )
                mux_recs.append(
                    rec_mux_req(
                        cpu=37,
                        tid=2002,
                        t5_send_exit=tsc(t5x),
                        dt3_epoll_ret=tsc(t5x) - tsc(t3),
                        dt4_recv_enter=tsc(t5x) - tsc(t4e),
                        dt4_recv_exit=tsc(t5x) - tsc(t4x),
                        dt5_send_enter=tsc(t5x) - tsc(t5e),
                        cli_ip=cli,
                        srv_ip=srv,
                        cli_port=cport,
                        srv_port=sport,
                        rx_bytes_end=rx_cum,
                        tx_bytes_end=tx_cum,
                        rx_len=rx_len,
                        tx_len=tx_len,
                        worker_id=0,
                    )
                )

            # Verify test fixture actually crosses 2^40
            self.assertGreater(nic40(mono_base + 19_999_200), (1 << 40) - 10_000)
            self.assertLess(nic40(mono_base + 19_999_200 + 1_500), 10_000)

            write_ring_file(
                tdir / "dpdk_2001_rx_p0_q0.ring",
                kind=join.SB_RING_DPDK_RX,
                pid=2001,
                tid=2001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=True,
                driver_name="net_ice",
                records=rx_recs,
            )
            write_ring_file(
                tdir / "dpdk_2001_tx_p0_q0.ring",
                kind=join.SB_RING_DPDK_TX,
                pid=2001,
                tid=2001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=True,
                driver_name="net_ice",
                records=tx_recs,
            )
            write_ring_file(
                tdir / "mux_2002_w0.ring",
                kind=join.SB_RING_MUX,
                pid=2002,
                tid=2002,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="caladan",
                records=mux_recs,
            )

            report = join.join_trace(tdir, stack="caladan", waterfalls_k=10)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertEqual(meta["clock_bit_width"], 40)
            self.assertTrue(meta["hw_rx_ts"])
            self.assertEqual(meta["matched_requests"], 3)
            self.assertEqual(meta["t0_invalid_count"], 0)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            for idx, (_off, expected_t0_dt) in enumerate(req_offsets_and_t0_dt):
                w = wf_by_id[idx]
                self.assertEqual(w["stages_ns"]["t0_to_t1"], expected_t0_dt)
                self.assertEqual(w["total_ns"], expected_t0_dt + 500 + 200 + 300 + 2_500 + 400 + 800)

    def test_2b_dpdk_bug1961_32bit_truncation_and_sanity_fallback(self) -> None:
        """DPDK Bug 1961: 32-bit truncated mbuf timestamps vs 64-bit read_clock + >50ms sanity fallback."""
        anchors = [
            (1_000_000_000, (1 << 42) + 100_000),
            (1_050_000_000, (1 << 42) + 50_100_000),
        ]
        # Packet t0 truncated to low 32 bits, 2_500 ns before t1 = 1_020_000_000
        t1 = 1_020_000_000
        true_nic_t0 = (1 << 42) + 20_100_000 - 2_500
        t0_trunc32 = true_nic_t0 & 0xFFFFFFFF

        width = join.detect_nic_clock_bit_width(anchors, [t0_trunc32])
        self.assertEqual(width, 32)
        cal = join.NicClockCalibrator(anchors, width)
        self.assertEqual(cal.convert(t0_trunc32, t1), t1 - 2_500)

        # Bogus t0 (80 ms in the past -> exceeds 50 ms MAX_T0_SANITY_NS) must return None, not negative/huge
        bogus_t0 = ((1 << 42) + 20_100_000 - 80_000_000) & 0xFFFFFFFF
        self.assertIsNone(cal.convert(bogus_t0, t1))

        # Bogus t0 in the future (T1 - T0 < 0) must also return None
        future_t0 = ((1 << 42) + 20_100_000 + 5_000) & 0xFFFFFFFF
        self.assertIsNone(cal.convert(future_t0, t1))

    def test_3_dpdk_ixgbe_without_t0(self) -> None:
        """DPDK (ixgbe X520 fallback) WITHOUT T0: L = T6 - T1, hw_rx_ts == False."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t3_") as tmp:
            tdir = Path(tmp)
            mono_base = 20_000_000_000
            tsc = lambda m: 2 * m

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 50_000_000)

            cli = ip4("10.0.1.9")
            srv = ip4("10.0.1.1")
            cport, sport = 33000, 2117
            cli_isn, srv_isn = 10_000, 20_000

            rx_recs = [
                rec_clock_sync(flags=0, cpu=39, tid=3001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_clock_sync(flags=0, cpu=39, tid=3001, rdtsc_lo=tsc(mono_base + 50_000_000), mono_ns=mono_base + 50_000_000, rdtsc_mid=tsc(mono_base + 50_000_000)),
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=39, tid=3001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
            ]
            tx_recs = [
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=39, tid=3001, ts=tsc(mono_base + 200), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=39, tid=3001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_clock_sync(flags=0, cpu=39, tid=3001, rdtsc_lo=tsc(mono_base + 50_000_000), mono_ns=mono_base + 50_000_000, rdtsc_mid=tsc(mono_base + 50_000_000)),
            ]

            t1 = mono_base + 5_000_000
            t3 = t1 + 600
            t4e = t3 + 150
            t4x = t4e + 250
            t5e = t4x + 1_800
            t5x = t5e + 300
            t6 = t5x + 700

            rx_recs.append(
                rec_dpdk_pkt(
                    is_rx=True,
                    flags=0,  # no HAS_T0_HW
                    cpu=39,
                    tid=3001,
                    rdtsc=tsc(t1),
                    t0_nic_raw=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=cli_isn,
                    payload_len=48,
                )
            )
            tx_recs.append(
                rec_dpdk_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=39,
                    tid=3001,
                    rdtsc=tsc(t6),
                    t0_nic_raw=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=srv_isn,
                    payload_len=64,
                )
            )
            mux_recs.append(
                rec_mux_req(
                    cpu=39,
                    tid=3001,
                    t5_send_exit=tsc(t5x),
                    dt3_epoll_ret=tsc(t5x) - tsc(t3),
                    dt4_recv_enter=tsc(t5x) - tsc(t4e),
                    dt4_recv_exit=tsc(t5x) - tsc(t4x),
                    dt5_send_enter=tsc(t5x) - tsc(t5e),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    rx_bytes_end=48,
                    tx_bytes_end=64,
                    rx_len=48,
                    tx_len=64,
                    worker_id=0,
                )
            )

            write_ring_file(
                tdir / "dpdk_3001_rx_p0_q0.ring",
                kind=join.SB_RING_DPDK_RX,
                pid=3001,
                tid=3001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="net_ixgbe",
                records=rx_recs,
            )
            write_ring_file(
                tdir / "dpdk_3001_tx_p0_q0.ring",
                kind=join.SB_RING_DPDK_TX,
                pid=3001,
                tid=3001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="net_ixgbe",
                records=tx_recs,
            )
            write_ring_file(
                tdir / "mux_3001_w0.ring",
                kind=join.SB_RING_MUX,
                pid=3001,
                tid=3001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="ntcp",
                records=mux_recs,
            )

            report = join.join_trace(tdir, stack="ntcp", waterfalls_k=5)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertFalse(meta["hw_rx_ts"])
            self.assertEqual(meta["driver_name"], "net_ixgbe")
            self.assertEqual(meta["matched_requests"], 1)
            self.assertEqual(report["stages_ns"]["t0_to_t1"]["count"], 0)

            wf = report["waterfalls"][0]
            self.assertNotIn("t0_to_t1", wf["stages_ns"])
            self.assertEqual(wf["total_ns"], t6 - t1)
            self.assertEqual(wf["buckets_ns"]["exec"], (t5x - t1))
            self.assertEqual(wf["buckets_ns"]["queue"], (t6 - t5x))
            self.assertEqual(wf["buckets_ns"]["notify_sync"], 0)
            self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)

    def test_4_linux_ebpf_with_phc_t0_and_all_5_buckets(self) -> None:
        """Linux eBPF WITH PHC T0 + sched_switch(prev_state==0), irq, softirq, sched_waking,
        and queued preceding request preemption (preempt_indirect) -> exact 5-bucket conservation."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t4_") as tmp:
            tdir = Path(tmp)
            mono_base = 100_000_000_000
            phc_offset = 1_700_000_000_000_000_000  # PHC epoch in ns
            tsc = lambda m: 2 * m
            phc = lambda m: phc_offset + m

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 100_000_000)

            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "mode": "linux",
                        "pid": 4000,
                        "iface": "enp5s0f0np0",
                        "driver_name": "mlx5_core",
                        "hw_rx_ts": True,
                        "phc_index": 0,
                        "mono_minus_realtime_ns": -phc_offset,
                        "phc_sync": [
                            {"phc_ns": phc(mono_base), "mono_ns": mono_base, "bracket_ns": 80, "method": "ptp_sys_offset_extended"},
                            {"phc_ns": phc(mono_base + 50_000_000), "mono_ns": mono_base + 50_000_000, "bracket_ns": 75, "method": "ptp_sys_offset_extended"},
                            {"phc_ns": phc(mono_base + 100_000_000), "mono_ns": mono_base + 100_000_000, "bracket_ns": 90, "method": "ptp_sys_offset_extended"},
                        ],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            cli = ip4("10.20.0.10")
            srv = ip4("10.20.0.1")
            cport, sport = 45000, 2117
            cli_isn, srv_isn = 500_000, 900_000
            worker_tid = 4101
            worker_cpu = 41

            ebpf_recs: list[bytes] = [
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=worker_cpu, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=worker_cpu, tid=0, ts=mono_base + 200, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
            ]
            mux_recs: list[bytes] = [
                rec_clock_sync(flags=0, cpu=worker_cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_clock_sync(flags=0, cpu=worker_cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base + 100_000_000), mono_ns=mono_base + 100_000_000, rdtsc_mid=tsc(mono_base + 100_000_000)),
            ]

            # === Request 0 (preceding request on worker_tid/worker_cpu) ===
            # T0 = 10_000_000
            # T1 = +1_000   (T0->T1 = 1_000 notify_sync)
            # T2 = +1_500   (T1->T2 = 500 exec)
            # T3 = +2_500   (T2->T3 = 1_000: sched_waking [T2+100, T3-100] + mux idle -> notify_sync)
            # T4e = +2_700  (T3->T4e = 200 notify_sync)
            # T4x = +3_000  (300)
            # T5e = +13_000 (10_000 window during which R0 gets involuntarily preempted + IRQ + softirq!)
            #   - Involuntary sched_switch (prev_state=0): [T4x+1_000, T4x+4_000) -> 3_000 ns preempt_direct
            #   - IRQ on worker_cpu:                       [T4x+5_000, T4x+5_800) -> 800 ns
            #   - Softirq overlapping IRQ:                 [T4x+5_500, T4x+6_200) -> merged [5_000, 6_200) = 1_200 ns
            #   - Voluntary sleep (prev_state=1) elsewhere (outside R0) should NOT count as preemption
            # T5x = +13_400 (400)
            # T6  = +14_000 (600)
            # Total R0 = 14_000 ns:
            #   preempt_direct = 3_000 + 1_200 = 4_200 ns
            #   preempt_indirect = 0 ns
            #   notify_sync = 1_000 (t0->t1) + 1_000 (t2->t3) + 200 (t3->t4e) = 2_200 ns
            #   exec = 500 (t1->t2) + (14_000 - 2_700 - 4_200) = 500 + 7_100 = 7_600 ns
            #   queue = 0 ns
            #   Sum = 4_200 + 0 + 2_200 + 7_600 + 0 = 14_000 ns!
            r0_t0 = mono_base + 10_000_000
            r0_t1 = r0_t0 + 1_000
            r0_t2 = r0_t0 + 1_500
            r0_t3 = r0_t0 + 2_500
            r0_t4e = r0_t0 + 2_700
            r0_t4x = r0_t0 + 3_000
            r0_t5e = r0_t0 + 13_000
            r0_t5x = r0_t0 + 13_400
            r0_t6 = r0_t0 + 14_000

            # Voluntary sleep before R0 arrives (prev_state == 1 -> TASK_INTERRUPTIBLE, must NOT count as preempt)
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=worker_cpu, tid=worker_tid, mono_ns=r0_t0 - 5_000, prev_pid=worker_tid, next_pid=0, prev_state=1))
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_WAKING, cpu=worker_cpu, tid=0, mono_ns=r0_t2 + 100, prev_pid=0, next_pid=worker_tid))
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=worker_cpu, tid=0, mono_ns=r0_t3 - 100, prev_pid=0, next_pid=worker_tid, prev_state=0))

            # Involuntary preemption of worker_tid during R0 compute [r0_t4x+1_000, r0_t4x+4_000)
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=worker_cpu, tid=worker_tid, mono_ns=r0_t4x + 1_000, prev_pid=worker_tid, next_pid=9999, prev_state=0))
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=worker_cpu, tid=9999, mono_ns=r0_t4x + 4_000, prev_pid=9999, next_pid=worker_tid, prev_state=0))

            # Overlapping IRQ + softirq on worker_cpu during R0 compute -> merged [r0_t4x+5_000, r0_t4x+6_200)
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_IRQ_ENTRY, cpu=worker_cpu, tid=worker_tid, mono_ns=r0_t4x + 5_000, prev_pid=42))
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_ENTRY, cpu=worker_cpu, tid=worker_tid, mono_ns=r0_t4x + 5_500, prev_pid=1))
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_IRQ_EXIT, cpu=worker_cpu, tid=worker_tid, mono_ns=r0_t4x + 5_800, prev_pid=42))
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_EXIT, cpu=worker_cpu, tid=worker_tid, mono_ns=r0_t4x + 6_200, prev_pid=1))

            mux_recs.append(rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=worker_cpu, ts=tsc(r0_t0 - 1_000), tid=worker_tid, port_or_worker=0))
            mux_recs.append(rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=worker_cpu, ts=tsc(r0_t3), tid=worker_tid, port_or_worker=0))

            ebpf_recs.append(
                rec_ebpf_pkt(
                    is_rx=True,
                    flags=join.SB_EBPF_FLAG_HAS_T0_HW | join.SB_EBPF_FLAG_HAS_T1_SW,
                    cpu=worker_cpu,
                    tid=0,
                    t2_or_t6_mono_ns=r0_t2,
                    t0_hwtstamp_ns=phc(r0_t0),
                    t1_skb_tstamp_ns=r0_t1,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=cli_isn,
                    payload_len=64,
                )
            )
            ebpf_recs.append(
                rec_ebpf_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=worker_cpu,
                    tid=worker_tid,
                    t2_or_t6_mono_ns=r0_t6,
                    t0_hwtstamp_ns=0,
                    t1_skb_tstamp_ns=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=srv_isn,
                    payload_len=80,
                )
            )
            mux_recs.append(
                rec_mux_req(
                    cpu=worker_cpu,
                    tid=worker_tid,
                    t5_send_exit=tsc(r0_t5x),
                    dt3_epoll_ret=tsc(r0_t5x) - tsc(r0_t3),
                    dt4_recv_enter=tsc(r0_t5x) - tsc(r0_t4e),
                    dt4_recv_exit=tsc(r0_t5x) - tsc(r0_t4x),
                    dt5_send_enter=tsc(r0_t5x) - tsc(r0_t5e),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    rx_bytes_end=64,
                    tx_bytes_end=80,
                    rx_len=64,
                    tx_len=80,
                    worker_id=0,
                )
            )

            # === Request 1 (arrives while R0 is executing -> gets BOTH queue AND preempt_indirect,
            #     PLUS its own notify_sync, exec, and preempt_direct!) ===
            # R1 arrives at r1_t0 = r0_t4x + 500 (right before R0's involuntary preempt & IRQ/softirq!)
            # During [r1_t0, r0_t6) = [r0_t4x+500, r0_t4x+11_000) (10_500 ns):
            #   - R0 is preempted for 3_000 + 1_200 = 4_200 ns -> R1 preempt_indirect = 4_200 ns!
            #   - R0 executes cleanly for 10_500 - 4_200 = 6_300 ns -> R1 queue = 6_300 ns!
            # After R0 finishes at r0_t6:
            #   - r1_t3 = r0_t6 + 200 (mux handoff after R0) -> 200 ns queue/notify
            #   - r1_t4e = r0_t6 + 500 (300 ns notify_sync)
            #   - r1_t4x = r1_t4e + 300
            #   - r1_t5e = r1_t4x + 2_000 (during which a 500 ns IRQ hits worker_cpu -> preempt_direct = 500 ns!)
            #   - r1_t5x = r1_t5e + 400
            #   - r1_t6  = r1_t5x + 600
            r1_t0 = r0_t4x + 500
            r1_t1 = r1_t0 + 400
            r1_t2 = r1_t1 + 300
            r1_t3 = r0_t6 + 200
            r1_t4e = r0_t6 + 500
            r1_t4x = r1_t4e + 300
            r1_t5e = r1_t4x + 2_000
            r1_t5x = r1_t5e + 400
            r1_t6 = r1_t5x + 600

            # Direct IRQ preemption during R1's own execution [r1_t4x+500, r1_t4x+1_000) = 500 ns
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_IRQ_ENTRY, cpu=worker_cpu, tid=worker_tid, mono_ns=r1_t4x + 500, prev_pid=43))
            ebpf_recs.append(rec_ebpf_sched(subtype=join.SB_SCHED_IRQ_EXIT, cpu=worker_cpu, tid=worker_tid, mono_ns=r1_t4x + 1_000, prev_pid=43))

            ebpf_recs.append(
                rec_ebpf_pkt(
                    is_rx=True,
                    flags=join.SB_EBPF_FLAG_HAS_T0_HW | join.SB_EBPF_FLAG_HAS_T1_SW,
                    cpu=worker_cpu,
                    tid=0,
                    t2_or_t6_mono_ns=r1_t2,
                    t0_hwtstamp_ns=phc(r1_t0),
                    t1_skb_tstamp_ns=r1_t1,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=cli_isn + 64,
                    payload_len=64,
                )
            )
            ebpf_recs.append(
                rec_ebpf_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=worker_cpu,
                    tid=worker_tid,
                    t2_or_t6_mono_ns=r1_t6,
                    t0_hwtstamp_ns=0,
                    t1_skb_tstamp_ns=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=srv_isn + 80,
                    payload_len=80,
                )
            )
            mux_recs.append(
                rec_mux_req(
                    cpu=worker_cpu,
                    tid=worker_tid,
                    t5_send_exit=tsc(r1_t5x),
                    dt3_epoll_ret=tsc(r1_t5x) - tsc(r1_t3),
                    dt4_recv_enter=tsc(r1_t5x) - tsc(r1_t4e),
                    dt4_recv_exit=tsc(r1_t5x) - tsc(r1_t4x),
                    dt5_send_enter=tsc(r1_t5x) - tsc(r1_t5e),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    rx_bytes_end=128,
                    tx_bytes_end=160,
                    rx_len=64,
                    tx_len=80,
                    worker_id=0,
                )
            )

            write_ring_file(
                tdir / "ebpf_4000.ring",
                kind=join.SB_RING_EBPF,
                pid=4000,
                tid=4000,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=True,
                driver_name="mlx5_core",
                records=ebpf_recs,
            )
            write_ring_file(
                tdir / "mux_4100_w0.ring",
                kind=join.SB_RING_MUX,
                pid=4100,
                tid=worker_tid,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="linux",
                records=mux_recs,
            )

            report = join.join_trace(tdir, stack="linux", waterfalls_k=10)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertEqual(meta["stack"], "linux")
            self.assertEqual(meta["driver_name"], "mlx5_core")
            self.assertTrue(meta["hw_rx_ts"])
            self.assertEqual(meta["matched_requests"], 2)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            w0 = wf_by_id[0]
            self.assertEqual(w0["total_ns"], 14_000)
            self.assertEqual(
                w0["buckets_ns"],
                {
                    "exec": 7_000,
                    "notify_sync": 2_200,
                    "queue": 600,
                    "preempt_direct": 4_200,
                    "preempt_indirect": 0,
                },
            )

            w1 = wf_by_id[1]
            expected_r1_total = r1_t6 - r1_t0
            self.assertEqual(w1["total_ns"], expected_r1_total)
            self.assertEqual(w1["preceding_requests"], [0])
            # All 5 buckets are non-zero on R1 and sum identically to T6 - T0!
            self.assertEqual(w1["buckets_ns"]["preempt_indirect"], 4_200)
            self.assertEqual(w1["buckets_ns"]["preempt_direct"], 500)
            self.assertEqual(w1["buckets_ns"]["exec"], (r1_t5x - r1_t4e) - 500)
            self.assertEqual(w1["buckets_ns"]["notify_sync"], 300)  # [r1_t3, r1_t4e)
            self.assertEqual(w1["buckets_ns"]["queue"], (6_300 + 200) + (r1_t6 - r1_t5x))
            self.assertEqual(sum(w1["buckets_ns"].values()), expected_r1_total)

    def test_5_linux_ebpf_ixgbe_without_t0(self) -> None:
        """Linux eBPF WITHOUT T0 (ixgbe fallback, hw_rx_ts=False): L = T6 - T1 conservation."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5_") as tmp:
            tdir = Path(tmp)
            mono_base = 200_000_000_000
            tsc = lambda m: 2 * m

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 50_000_000)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "mode": "linux",
                        "pid": 5000,
                        "iface": "enp3s0f0",
                        "driver_name": "ixgbe",
                        "hw_rx_ts": False,
                        "phc_index": -1,
                        "phc_sync": [],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            cli = ip4("10.30.0.7")
            srv = ip4("10.30.0.1")
            cport, sport = 55000, 2117
            cli_isn, srv_isn = 777_000, 888_000

            t1 = mono_base + 4_000_000
            t2 = t1 + 600
            t3 = t2 + 900
            t4e = t3 + 200
            t4x = t4e + 300
            t5e = t4x + 2_200
            t5x = t5e + 400
            t6 = t5x + 700

            ebpf_recs = [
                # Also verify LINUX_RX_BASE fallback (dir=2) when SYN wasn't seen!
                rec_conn_isn(direction=join.SB_CONN_ISN_LINUX_RX_BASE, cpu=43, tid=0, ts=t2, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn, byte_offset=0),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=43, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                rec_ebpf_pkt(
                    is_rx=True,
                    flags=join.SB_EBPF_FLAG_HAS_T1_SW,  # no HAS_T0_HW
                    cpu=43,
                    tid=0,
                    t2_or_t6_mono_ns=t2,
                    t0_hwtstamp_ns=0,
                    t1_skb_tstamp_ns=t1,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=cli_isn,
                    payload_len=32,
                ),
                rec_ebpf_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=43,
                    tid=5101,
                    t2_or_t6_mono_ns=t6,
                    t0_hwtstamp_ns=0,
                    t1_skb_tstamp_ns=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=srv_isn,
                    payload_len=64,
                ),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=43, tid=5101, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_clock_sync(flags=0, cpu=43, tid=5101, rdtsc_lo=tsc(mono_base + 50_000_000), mono_ns=mono_base + 50_000_000, rdtsc_mid=tsc(mono_base + 50_000_000)),
                rec_mux_req(
                    cpu=43,
                    tid=5101,
                    t5_send_exit=tsc(t5x),
                    dt3_epoll_ret=tsc(t5x) - tsc(t3),
                    dt4_recv_enter=tsc(t5x) - tsc(t4e),
                    dt4_recv_exit=tsc(t5x) - tsc(t4x),
                    dt5_send_enter=tsc(t5x) - tsc(t5e),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    rx_bytes_end=32,
                    tx_bytes_end=64,
                    rx_len=32,
                    tx_len=64,
                    worker_id=0,
                ),
            ]

            write_ring_file(
                tdir / "ebpf_5000.ring",
                kind=join.SB_RING_EBPF,
                pid=5000,
                tid=5000,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="ixgbe",
                records=ebpf_recs,
            )
            write_ring_file(
                tdir / "mux_5100_w0.ring",
                kind=join.SB_RING_MUX,
                pid=5100,
                tid=5101,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="linux",
                records=mux_recs,
            )

            report = join.join_trace(tdir, stack="linux", waterfalls_k=5)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertFalse(meta["hw_rx_ts"])
            self.assertEqual(meta["driver_name"], "ixgbe")
            self.assertEqual(meta["matched_requests"], 1)
            self.assertEqual(report["stages_ns"]["t0_to_t1"]["count"], 0)

            wf = report["waterfalls"][0]
            self.assertEqual(wf["total_ns"], t6 - t1)
            self.assertEqual(wf["buckets_ns"]["exec"], (t2 - t1) + (t5x - t4e))
            self.assertEqual(wf["buckets_ns"]["queue"], (t6 - t5x))
            self.assertEqual(wf["buckets_ns"]["notify_sync"], (t4e - t2))
            self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)

    def test_5b_inline_synchronous_tx_no_clamp(self) -> None:
        """Inline synchronous TX (t5_enter <= t6 < t5_exit, as in Linux/ntcp) must NOT clamp t6 or inflate total_ns."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5b_") as tmp:
            tdir = Path(tmp)
            mono_base = 50_000_000_000
            tsc = lambda m: 2 * m  # 2 GHz
            cli, srv = ip4("10.50.0.2"), ip4("10.50.0.1")
            cport, sport = 52000, 2117
            cli_isn, srv_isn = 50_000, 80_000

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 100_000_000)

            # Req 0: t5_enter < t6 < t5_exit (post-TX return tail = 1,500 ns)
            r0_t1 = mono_base + 1_000_000
            r0_t4e = r0_t1 + 200
            r0_t4x = r0_t4e + 400
            r0_t5e = r0_t4x + 600
            r0_t6 = r0_t5e + 1_800
            r0_t5x = r0_t6 + 1_500  # send() returns 1,500 ns AFTER tx_burst

            # Req 1 arrives during Req 0's post-TX send() return tail [r0_t6, r0_t5x]
            r1_t1 = r0_t6 + 300
            r1_t4e = r0_t5x + 100  # queued behind r0 until r0_t5x (1,200 ns), then 100 ns before recv
            r1_t4x = r1_t4e + 400
            r1_t5e = r1_t4x + 600
            r1_t6 = r1_t5e + 1_700
            r1_t5x = r1_t6 + 1_100

            dpdk_rx_recs = [
                rec_clock_sync(flags=0, cpu=1, tid=5001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=1, tid=5001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=1, tid=5001, rdtsc=tsc(r0_t1), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=1, tid=5001, rdtsc=tsc(r1_t1), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn + 64, payload_len=64),
                rec_clock_sync(flags=0, cpu=1, tid=5001, rdtsc_lo=tsc(mono_base + 100_000_000), mono_ns=mono_base + 100_000_000, rdtsc_mid=tsc(mono_base + 100_000_000)),
            ]
            dpdk_tx_recs = [
                rec_clock_sync(flags=0, cpu=1, tid=5001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=1, tid=5001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=1, tid=5001, rdtsc=tsc(r0_t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=1, tid=5001, rdtsc=tsc(r1_t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn + 64, payload_len=64),
                rec_clock_sync(flags=0, cpu=1, tid=5001, rdtsc_lo=tsc(mono_base + 100_000_000), mono_ns=mono_base + 100_000_000, rdtsc_mid=tsc(mono_base + 100_000_000)),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=1, tid=5001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_mux_req(
                    cpu=1, tid=5001, t5_send_exit=tsc(r0_t5x),
                    dt3_epoll_ret=0,
                    dt4_recv_enter=tsc(r0_t5x) - tsc(r0_t4e),
                    dt4_recv_exit=tsc(r0_t5x) - tsc(r0_t4x),
                    dt5_send_enter=tsc(r0_t5x) - tsc(r0_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=64, tx_bytes_end=64, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=False,
                ),
                rec_mux_req(
                    cpu=1, tid=5001, t5_send_exit=tsc(r1_t5x),
                    dt3_epoll_ret=0,
                    dt4_recv_enter=tsc(r1_t5x) - tsc(r1_t4e),
                    dt4_recv_exit=tsc(r1_t5x) - tsc(r1_t4x),
                    dt5_send_enter=tsc(r1_t5x) - tsc(r1_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=128, tx_bytes_end=128, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=False,
                ),
                rec_clock_sync(flags=0, cpu=1, tid=5001, rdtsc_lo=tsc(mono_base + 100_000_000), mono_ns=mono_base + 100_000_000, rdtsc_mid=tsc(mono_base + 100_000_000)),
            ]

            write_ring_file(tdir / "dpdk_5000_rx_p0_q0.ring", kind=join.SB_RING_DPDK_RX, pid=5000, tid=5001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_rx_recs)
            write_ring_file(tdir / "dpdk_5000_tx_p0_q0.ring", kind=join.SB_RING_DPDK_TX, pid=5000, tid=5001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_tx_recs)
            write_ring_file(tdir / "mux_5000_w0.ring", kind=join.SB_RING_MUX, pid=5000, tid=5001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="ntcp", records=mux_recs)

            report = join.join_trace(tdir, stack="ntcp", waterfalls_k=5)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertEqual(meta["matched_requests"], 2)
            self.assertEqual(meta["monotonic_clamp_count"], 0)
            self.assertEqual(meta["conservation_max_err_ns"], 0)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            w0 = wf_by_id[0]
            self.assertEqual(w0["total_ns"], r0_t6 - r0_t1)  # 3,000 ns (NOT r0_t5x - r0_t1 = 4,500 ns)
            self.assertEqual(w0["stages_ns"]["t5_enter_to_t6"], 1_800)
            self.assertEqual(w0["stages_ns"]["t5_enter_to_t5_exit"], 3_300)
            self.assertEqual(w0["stages_ns"]["t5_exit_to_t6"], 0)

            w1 = wf_by_id[1]
            self.assertEqual(w1["total_ns"], r1_t6 - r1_t1)
            self.assertEqual(w1["preceding_requests"], [0])
            self.assertEqual(w1["buckets_ns"]["queue"], r0_t5x - r1_t1)  # 1,200 ns queued behind r0's send() return
            self.assertEqual(w1["buckets_ns"]["exec"], (r1_t4e - r0_t5x) + (r1_t6 - r1_t4e))
            self.assertEqual(w1["buckets_ns"]["notify_sync"], 0)

    def test_5c_split_process_shared_tsc_and_stale_t3(self) -> None:
        """Split-process Caladan: shared host TSC avoids cross-ring skew and stale t3 < t2 is dropped cleanly."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5c_") as tmp:
            tdir = Path(tmp)
            mono_base = 60_000_000_000
            mono_end = mono_base + 150_000_000
            tsc = lambda m: 2 * m  # 2 GHz shared hardware invariant TSC
            cli, srv = ip4("10.60.0.2"), ip4("10.60.0.1")
            cport, sport = 53000, 2117
            cli_isn, srv_isn = 90_000, 120_000

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)

            r_t3_stale = mono_base + 2_000_000
            r_t1 = r_t3_stale + 5_000
            r_t4e = r_t1 + 3_000
            r_t4x = r_t4e + 120
            r_t5e = r_t4x + 550
            r_t6 = r_t5e + 180
            r_t5x = r_t5e + 220

            dpdk_rx_recs = [
                rec_clock_sync(flags=0, cpu=2, tid=6001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base) + 40),
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=2, tid=6001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=2, tid=6001, rdtsc=tsc(r_t1), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64),
                rec_clock_sync(flags=0, cpu=2, tid=6001, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end) + 40),
            ]
            dpdk_tx_recs = [
                rec_clock_sync(flags=0, cpu=2, tid=6001, rdtsc_lo=tsc(mono_base + 1_000), mono_ns=mono_base + 1_000 - 250, rdtsc_mid=tsc(mono_base + 1_000) + 600),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=2, tid=6001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=2, tid=6001, rdtsc=tsc(r_t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64),
                rec_clock_sync(flags=0, cpu=2, tid=6001, rdtsc_lo=tsc(mono_end + 1_000), mono_ns=mono_end + 1_000 - 250, rdtsc_mid=tsc(mono_end + 1_000) + 600),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=4, tid=6002, rdtsc_lo=tsc(mono_base + 2_000), mono_ns=mono_base + 2_000, rdtsc_mid=tsc(mono_base + 2_000) + 20),
                rec_mux_req(
                    cpu=4, tid=6002, t5_send_exit=tsc(r_t5x),
                    dt3_epoll_ret=tsc(r_t5x) - tsc(r_t3_stale),
                    dt4_recv_enter=tsc(r_t5x) - tsc(r_t4e),
                    dt4_recv_exit=tsc(r_t5x) - tsc(r_t4x),
                    dt5_send_enter=tsc(r_t5x) - tsc(r_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=64, tx_bytes_end=64, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_clock_sync(flags=0, cpu=4, tid=6002, rdtsc_lo=tsc(mono_end + 2_000), mono_ns=mono_end + 2_000, rdtsc_mid=tsc(mono_end + 2_000) + 20),
            ]

            write_ring_file(tdir / "dpdk_6000_rx_p0_q0.ring", kind=join.SB_RING_DPDK_RX, pid=6000, tid=6001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_rx_recs)
            write_ring_file(tdir / "dpdk_6000_tx_p0_q0.ring", kind=join.SB_RING_DPDK_TX, pid=6000, tid=6001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_tx_recs)
            write_ring_file(tdir / "mux_6001_w0.ring", kind=join.SB_RING_MUX, pid=6001, tid=6002, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="caladan", records=mux_recs)

            report = join.join_trace(tdir, stack="caladan", waterfalls_k=5)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertEqual(meta["matched_requests"], 1)
            self.assertEqual(meta["monotonic_clamp_count"], 0)
            self.assertEqual(meta["stale_t3_dropped_count"], 1)
            self.assertEqual(meta["monotonic_clamps_by_stage"], {})
            self.assertEqual(meta["conservation_max_err_ns"], 0)

            wf = report["waterfalls"][0]
            self.assertNotIn("t2_to_t3", wf["stages_ns"])
            self.assertNotIn("t3_to_t4_enter", wf["stages_ns"])
            self.assertEqual(wf["stages_ns"]["t5_enter_to_t6"], 180)
            self.assertEqual(wf["stages_ns"]["t5_enter_to_t5_exit"], 220)
            self.assertEqual(wf["stages_ns"]["t5_exit_to_t6"], 0)
            self.assertEqual(wf["total_ns"], r_t6 - r_t1)

    def test_5d_ntcp_same_thread_rtc_burst_attribution(self) -> None:
        """Same-thread RTC DPDK (ntcp) multi-packet rx_burst splits [T2,T3) into 1/B exec + (B-1)/B queue, with notify_sync == 0."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5d_") as tmp:
            tdir = Path(tmp)
            mono_base = 70_000_000_000
            mono_end = mono_base + 100_000_000
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.70.0.2"), ip4("10.70.0.1")
            cport, sport = 54000, 2117
            cli_isn, srv_isn = 10_000, 20_000

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)

            # Burst of B=4 packets pulled in one rte_eth_rx_burst at t1; Network::drive() takes 12,000 ns
            # -> 3,000 ns (1/4) RX exec + 9,000 ns (3/4) intra-burst queue, and 0 notify_sync.
            # Also verify a second epoll_wait returning 2 requests from two B=1 rx_bursts sharing the
            # same t3 divides by max(batch_len, n_sharing_t3) = 2 so total RX exec <= wall clock.
            t1 = mono_base + 1_000_000
            t3 = t1 + 12_000
            t4e = t3 + 200
            t4x = t4e + 500
            t5e = t4x + 600
            t6 = t5e + 2_400
            t5x = t6 + 400

            b2_t1a = mono_base + 2_000_000
            b2_t1b = b2_t1a + 2_000
            b2_t3 = b2_t1a + 6_000  # 2 separate batch_len=1 rx_bursts before same epoll_wait return
            b2_r1_t4e = b2_t3 + 100
            b2_r1_t4x = b2_r1_t4e + 400
            b2_r1_t5e = b2_r1_t4x + 500
            b2_r1_t6 = b2_r1_t5e + 2_000
            b2_r1_t5x = b2_r1_t6 + 200
            b2_r2_t4e = b2_r1_t5x + 100
            b2_r2_t4x = b2_r2_t4e + 400
            b2_r2_t5e = b2_r2_t4x + 500
            b2_r2_t6 = b2_r2_t5e + 2_000
            b2_r2_t5x = b2_r2_t6 + 200

            dpdk_rx_recs = [
                rec_clock_sync(flags=0, cpu=1, tid=7001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=1, tid=7001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=1, tid=7001, rdtsc=tsc(t1), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64, batch_len=4, batch_idx=2),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=1, tid=7001, rdtsc=tsc(b2_t1a), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn + 64, payload_len=64, batch_len=1, batch_idx=0),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=1, tid=7001, rdtsc=tsc(b2_t1b), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn + 128, payload_len=64, batch_len=1, batch_idx=0),
                rec_clock_sync(flags=0, cpu=1, tid=7001, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]
            dpdk_tx_recs = [
                rec_clock_sync(flags=0, cpu=1, tid=7001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=1, tid=7001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=1, tid=7001, rdtsc=tsc(t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=1, tid=7001, rdtsc=tsc(b2_r1_t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn + 64, payload_len=64),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=1, tid=7001, rdtsc=tsc(b2_r2_t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn + 128, payload_len=64),
                rec_clock_sync(flags=0, cpu=1, tid=7001, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=1, tid=7001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_mux_req(
                    cpu=1, tid=7001, t5_send_exit=tsc(t5x),
                    dt3_epoll_ret=tsc(t5x) - tsc(t3),
                    dt4_recv_enter=tsc(t5x) - tsc(t4e),
                    dt4_recv_exit=tsc(t5x) - tsc(t4x),
                    dt5_send_enter=tsc(t5x) - tsc(t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=64, tx_bytes_end=64, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_mux_req(
                    cpu=1, tid=7001, t5_send_exit=tsc(b2_r1_t5x),
                    dt3_epoll_ret=tsc(b2_r1_t5x) - tsc(b2_t3),
                    dt4_recv_enter=tsc(b2_r1_t5x) - tsc(b2_r1_t4e),
                    dt4_recv_exit=tsc(b2_r1_t5x) - tsc(b2_r1_t4x),
                    dt5_send_enter=tsc(b2_r1_t5x) - tsc(b2_r1_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=128, tx_bytes_end=128, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_mux_req(
                    cpu=1, tid=7001, t5_send_exit=tsc(b2_r2_t5x),
                    dt3_epoll_ret=tsc(b2_r2_t5x) - tsc(b2_t3),
                    dt4_recv_enter=tsc(b2_r2_t5x) - tsc(b2_r2_t4e),
                    dt4_recv_exit=tsc(b2_r2_t5x) - tsc(b2_r2_t4x),
                    dt5_send_enter=tsc(b2_r2_t5x) - tsc(b2_r2_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=192, tx_bytes_end=192, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_clock_sync(flags=0, cpu=1, tid=7001, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]

            write_ring_file(tdir / "dpdk_7000_rx_p0_q0.ring", kind=join.SB_RING_DPDK_RX, pid=7000, tid=7001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_rx_recs)
            write_ring_file(tdir / "dpdk_7000_tx_p0_q0.ring", kind=join.SB_RING_DPDK_TX, pid=7000, tid=7001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_tx_recs)
            write_ring_file(tdir / "mux_7000_w0.ring", kind=join.SB_RING_MUX, pid=7000, tid=7001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="ntcp", records=mux_recs)

            report = join.join_trace(tdir, stack="ntcp", waterfalls_k=5)
            validate_report_schema(self, report)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            wf = wf_by_id[0]
            self.assertEqual(wf["buckets_ns"]["notify_sync"], 0)
            self.assertEqual(wf["buckets_ns"]["queue"], 9_000)  # 3/4 of 12,000 ns burst
            self.assertEqual(wf["buckets_ns"]["exec"], 3_000 + 200 + (t6 - t4e))
            self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)

            # Second epoll_wait batch: chunk 1 at b2_t1a processed in [b2_t1a, b2_t1b) = 2,000 ns
            # (with [b2_t1b, b2_t3) = 4,000 ns intra-drive queue), chunk 2 at b2_t1b processed in
            # [b2_t1b, b2_t3) = 4,000 ns -> exact telescoping sum 2,000 + 4,000 == 6,000 ns!
            w1, w2 = wf_by_id[1], wf_by_id[2]
            self.assertEqual(w1["buckets_ns"]["exec"], 2_000 + 100 + (b2_r1_t6 - b2_r1_t4e))
            self.assertEqual(w1["buckets_ns"]["queue"], 4_000)
            self.assertEqual(w2["buckets_ns"]["exec"], 4_000 + (b2_r2_t6 - b2_r2_t4e))
            self.assertEqual(w1["buckets_ns"]["notify_sync"], 0)
            self.assertEqual(w2["buckets_ns"]["notify_sync"], 0)

    def test_5e_deferred_tx_post_t5_exit_goes_to_queue(self) -> None:
        """Deferred TX (Caladan iokerneld backlog / ntcp autocorking where t6 > t5_exit) attributes [t5_exit, t6) to queue, never exec."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5e_") as tmp:
            tdir = Path(tmp)
            mono_base = 80_000_000_000
            mono_end = mono_base + 100_000_000
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.80.0.2"), ip4("10.80.0.1")
            cport, sport = 55000, 2117
            cli_isn, srv_isn = 30_000, 40_000

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)

            # Caladan worker runs [t4e, t5x] = 865 ns, then iokerneld TX queue adds 50,000 ns ([t5x, t6]).
            t1 = mono_base + 1_000_000
            t3 = t1 + 1_000
            t4e = t3 + 100
            t4x = t4e + 111
            t5e = t4x + 544
            t5x = t5e + 210
            t6 = t5x + 50_000

            dpdk_rx_recs = [
                rec_clock_sync(flags=0, cpu=2, tid=8001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=2, tid=8001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=2, tid=8001, rdtsc=tsc(t1), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64),
                rec_clock_sync(flags=0, cpu=2, tid=8001, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]
            dpdk_tx_recs = [
                rec_clock_sync(flags=0, cpu=2, tid=8001, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=2, tid=8001, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=2, tid=8001, rdtsc=tsc(t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64),
                rec_clock_sync(flags=0, cpu=2, tid=8001, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=4, tid=8002, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_mux_req(
                    cpu=4, tid=8002, t5_send_exit=tsc(t5x),
                    dt3_epoll_ret=tsc(t5x) - tsc(t3),
                    dt4_recv_enter=tsc(t5x) - tsc(t4e),
                    dt4_recv_exit=tsc(t5x) - tsc(t4x),
                    dt5_send_enter=tsc(t5x) - tsc(t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=64, tx_bytes_end=64, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_clock_sync(flags=0, cpu=4, tid=8002, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]

            write_ring_file(tdir / "dpdk_8000_rx_p0_q0.ring", kind=join.SB_RING_DPDK_RX, pid=8000, tid=8001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_rx_recs)
            write_ring_file(tdir / "dpdk_8000_tx_p0_q0.ring", kind=join.SB_RING_DPDK_TX, pid=8000, tid=8001, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_tx_recs)
            write_ring_file(tdir / "mux_8001_w0.ring", kind=join.SB_RING_MUX, pid=8001, tid=8002, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="caladan", records=mux_recs)

            report = join.join_trace(tdir, stack="caladan", waterfalls_k=5)
            validate_report_schema(self, report)

            wf = report["waterfalls"][0]
            self.assertEqual(wf["buckets_ns"]["exec"], 865)          # strictly [t4e, t5x]
            self.assertEqual(wf["buckets_ns"]["queue"], 50_000)      # [t5x, t6] TX queue in iokerneld
            self.assertEqual(wf["buckets_ns"]["notify_sync"], 1_100) # [t1, t4e]
            self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)

    def test_5f_linux_own_net_rx_softirq_and_swapper_not_preempt(self) -> None:
        """On Linux with rx_cpu == mux_cpu, NET_RX_SOFTIRQ over [T1,T2) is own RX exec (not preempt_direct), and swapper/0 is never preempt."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5f_") as tmp:
            tdir = Path(tmp)
            mono_base = 90_000_000_000
            mono_end = mono_base + 50_000_000
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.90.0.2"), ip4("10.90.0.1")
            cport, sport = 56000, 2117
            cli_isn, srv_isn = 60_000, 70_000
            worker_tid, cpu = 9001, 0

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps({"mode": "linux", "pid": 9000, "iface": "enp6s0f1", "driver_name": "ixgbe", "hw_rx_ts": False, "phc_index": -1, "phc_sync": []}),
                encoding="utf-8",
            )

            t1 = mono_base + 5_000_000
            t2 = t1 + 3_700
            t3 = t2 + 4_000
            t4e = t3 + 150
            t4x = t4e + 1_500
            t5e = t4x + 1_000
            t6 = t5e + 3_000
            t5x = t6 + 500

            ebpf_recs = [
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                # Even if a sched_switch to swapper/0 (next_pid=0) had prev_state=0, it must never count as preemption.
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=worker_tid, mono_ns=t1 - 2_000, prev_pid=worker_tid, next_pid=0, prev_state=0),
                # NET_RX_SOFTIRQ (vec=3) wraps [t1 - 200, t2 + 500): [t1, t2) is own RX exec, only [t2, t2+500) after T2 delays mtd wakeup.
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_ENTRY, cpu=cpu, tid=0, mono_ns=t1 - 200, prev_pid=join.LINUX_NET_RX_SOFTIRQ),
                rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0, t2_or_t6_mono_ns=t2, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=t1, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64),
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_EXIT, cpu=cpu, tid=0, mono_ns=t2 + 500, prev_pid=join.LINUX_NET_RX_SOFTIRQ),
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=0, mono_ns=t3 - 200, prev_pid=0, next_pid=worker_tid, prev_state=0),
                rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=worker_tid, t2_or_t6_mono_ns=t6, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=cpu, ts=tsc(t1 - 3_000), tid=worker_tid, port_or_worker=0),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=cpu, ts=tsc(t3), tid=worker_tid, port_or_worker=0),
                rec_mux_req(
                    cpu=cpu, tid=worker_tid, t5_send_exit=tsc(t5x),
                    dt3_epoll_ret=tsc(t5x) - tsc(t3),
                    dt4_recv_enter=tsc(t5x) - tsc(t4e),
                    dt4_recv_exit=tsc(t5x) - tsc(t4x),
                    dt5_send_enter=tsc(t5x) - tsc(t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=64, tx_bytes_end=64, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]

            write_ring_file(tdir / "ebpf_9000.ring", kind=join.SB_RING_EBPF, pid=9000, tid=9000, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="ixgbe", records=ebpf_recs)
            write_ring_file(tdir / "mux_9001_w0.ring", kind=join.SB_RING_MUX, pid=9001, tid=worker_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="linux", records=mux_recs)

            report = join.join_trace(tdir, stack="linux", waterfalls_k=5)
            validate_report_schema(self, report)

            wf = report["waterfalls"][0]
            self.assertEqual(wf["buckets_ns"]["exec"], (t2 - t1) + (t6 - t4e))
            self.assertEqual(wf["buckets_ns"]["preempt_direct"], 500)  # only [t2, t2+500) post-T2 softirq
            self.assertEqual(wf["buckets_ns"]["notify_sync"], (t3 - (t2 + 500)) + (t4e - t3))
            self.assertEqual(wf["buckets_ns"]["queue"], 0)
            self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)

    def test_5g_multithreaded_stack_internal_switch_not_preempt(self) -> None:
        """Multi-threaded in-process stack (mtcp: mtd tid=9502 <-> mtcp_run_thread tid=9501) internal sched_switch is NOT preempt, while external task 9999 IS preempt."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5g_") as tmp:
            tdir = Path(tmp)
            mono_base = 95_000_000_000
            mono_end = mono_base + 50_000_000
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.95.0.2"), ip4("10.95.0.1")
            cport, sport = 57000, 2117
            cli_isn, srv_isn = 80_000, 90_000

            stack_pid = 9500
            mtcp_tid = 9501
            worker_tid = 9502
            ext_tid = 9999
            cpu = 0

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "mode": "dpdk",
                        "pid": 9590,
                        "iface": "",
                        "driver_name": "",
                        "hw_rx_ts": False,
                        "phc_index": -1,
                        "phc_sync": [],
                    }
                ),
                encoding="utf-8",
            )

            # Request 0: internal switch worker_tid (9502) -> mtcp_tid (9501) during exec -> preempt_direct == 0
            r0_t1 = mono_base + 5_000_000
            r0_t3 = r0_t1 + 2_000
            r0_t4e = r0_t3 + 200
            r0_t4x = r0_t4e + 500
            r0_t5e = r0_t4x + 2_000
            r0_t5x = r0_t5e + 500
            r0_t6 = r0_t5x + 1_000

            # Request 1: external switch worker_tid (9502) -> ext_tid (9999) for 1,200 ns during exec -> preempt_direct == 1,200
            r1_t1 = mono_base + 10_000_000
            r1_t3 = r1_t1 + 2_000
            r1_t4e = r1_t3 + 200
            r1_t4x = r1_t4e + 500
            r1_t5e = r1_t4x + 2_500
            r1_t5x = r1_t5e + 500
            r1_t6 = r1_t5x + 1_000

            dpdk_rx_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=mtcp_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=mtcp_tid, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=cpu, tid=mtcp_tid, rdtsc=tsc(r0_t1), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64),
                rec_dpdk_pkt(is_rx=True, flags=0, cpu=cpu, tid=mtcp_tid, rdtsc=tsc(r1_t1), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn + 64, payload_len=64),
                rec_clock_sync(flags=0, cpu=cpu, tid=mtcp_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]
            dpdk_tx_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=mtcp_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=mtcp_tid, ts=tsc(mono_base + 100), cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=cpu, tid=mtcp_tid, rdtsc=tsc(r0_t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64),
                rec_dpdk_pkt(is_rx=False, flags=0, cpu=cpu, tid=mtcp_tid, rdtsc=tsc(r1_t6), t0_nic_raw=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn + 64, payload_len=64),
                rec_clock_sync(flags=0, cpu=cpu, tid=mtcp_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_mux_req(
                    cpu=cpu, tid=worker_tid, t5_send_exit=tsc(r0_t5x),
                    dt3_epoll_ret=tsc(r0_t5x) - tsc(r0_t3),
                    dt4_recv_enter=tsc(r0_t5x) - tsc(r0_t4e),
                    dt4_recv_exit=tsc(r0_t5x) - tsc(r0_t4x),
                    dt5_send_enter=tsc(r0_t5x) - tsc(r0_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=64, tx_bytes_end=64, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_mux_req(
                    cpu=cpu, tid=worker_tid, t5_send_exit=tsc(r1_t5x),
                    dt3_epoll_ret=tsc(r1_t5x) - tsc(r1_t3),
                    dt4_recv_enter=tsc(r1_t5x) - tsc(r1_t4e),
                    dt4_recv_exit=tsc(r1_t5x) - tsc(r1_t4x),
                    dt5_send_enter=tsc(r1_t5x) - tsc(r1_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=128, tx_bytes_end=128, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]
            ebpf_recs = [
                # Internal switch during R0: mtd (9502) -> mtcp_run_thread (9501) -> mtd (9502)
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=worker_tid, mono_ns=r0_t4x + 300, prev_pid=worker_tid, next_pid=mtcp_tid, prev_state=0),
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=mtcp_tid, mono_ns=r0_t4x + 1_300, prev_pid=mtcp_tid, next_pid=worker_tid, prev_state=0),
                # External preemption during R1: mtd (9502) -> external (9999) -> mtd (9502) for 1,200 ns
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=worker_tid, mono_ns=r1_t4x + 400, prev_pid=worker_tid, next_pid=ext_tid, prev_state=0),
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=ext_tid, mono_ns=r1_t4x + 1_600, prev_pid=ext_tid, next_pid=worker_tid, prev_state=0),
            ]

            write_ring_file(tdir / "dpdk_9500_rx_p0_q0.ring", kind=join.SB_RING_DPDK_RX, pid=stack_pid, tid=mtcp_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_rx_recs)
            write_ring_file(tdir / "dpdk_9500_tx_p0_q0.ring", kind=join.SB_RING_DPDK_TX, pid=stack_pid, tid=mtcp_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ixgbe", records=dpdk_tx_recs)
            write_ring_file(tdir / "mux_9500_w0.ring", kind=join.SB_RING_MUX, pid=stack_pid, tid=worker_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="mtcp", records=mux_recs)
            write_ring_file(tdir / "ebpf_9590.ring", kind=join.SB_RING_EBPF, pid=9590, tid=9590, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="", records=ebpf_recs)

            report = join.join_trace(tdir, stack="mtcp", waterfalls_k=10)
            validate_report_schema(self, report)

            self.assertEqual(report["metadata"]["matched_requests"], 2)
            self.assertEqual(report["metadata"]["conservation_max_err_ns"], 0)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            w0 = wf_by_id[0]
            self.assertEqual(w0["total_ns"], r0_t6 - r0_t1)
            self.assertEqual(w0["buckets_ns"]["preempt_direct"], 0)
            self.assertEqual(w0["buckets_ns"]["preempt_indirect"], 0)
            self.assertEqual(w0["buckets_ns"]["exec"], r0_t5x - r0_t4e)
            self.assertEqual(sum(w0["buckets_ns"].values()), r0_t6 - r0_t1)

            w1 = wf_by_id[1]
            self.assertEqual(w1["total_ns"], r1_t6 - r1_t1)
            self.assertEqual(w1["buckets_ns"]["preempt_direct"], 1_200)
            self.assertEqual(w1["buckets_ns"]["preempt_indirect"], 0)
            self.assertEqual(w1["buckets_ns"]["exec"], (r1_t5x - r1_t4e) - 1_200)
            self.assertEqual(sum(w1["buckets_ns"].values()), r1_t6 - r1_t1)

    def test_5h_same_tgid_suppresses_preempt_while_external_tgid_counts(self) -> None:
        """Same-tgid sched_switch (e.g. gVisor worker <-> unlisted Go M thread) is NOT preempt; external tgid IS preempt."""
        # Direct unit check on build_sched_intervals (including legacy prev_tgid=next_tgid=0 compat)
        direct_recs = [
            # Same tgid=7000, unlisted go_m_tid=7055 -> must NOT be preemption
            join.SchedRec(join.SB_SCHED_SWITCH, 0, 7002, 10_000, 7002, 7055, 0, 7000, 7000),
            join.SchedRec(join.SB_SCHED_SWITCH, 0, 7055, 11_500, 7055, 7002, 0, 7000, 7000),
            # Different tgid (7000 -> 9999) -> MUST be preemption [20_000, 21_200)
            join.SchedRec(join.SB_SCHED_SWITCH, 0, 7002, 20_000, 7002, 9999, 0, 7000, 9999),
            join.SchedRec(join.SB_SCHED_SWITCH, 0, 9999, 21_200, 9999, 7002, 0, 9999, 7000),
            # Legacy record (tgid=0, 0) with unlisted next_pid=8888 -> still counts as preemption [30_000, 30_500)
            join.SchedRec(join.SB_SCHED_SWITCH, 0, 7002, 30_000, 7002, 8888, 0, 0, 0),
            join.SchedRec(join.SB_SCHED_SWITCH, 0, 8888, 30_500, 8888, 7002, 0, 0, 0),
        ]
        preempt_by_tid, _, _, _ = join.build_sched_intervals(direct_recs, internal_tids={7000, 7002})
        self.assertEqual(preempt_by_tid[7002], [(20_000, 21_200), (30_000, 30_500)])

        # Full join_trace check with gVisor worker tid=7002, unlisted Go M tid=7055 (same tgid=7000), external tid=9999 (tgid=9999)
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5h_") as tmp:
            tdir = Path(tmp)
            mono_base = 96_000_000_000
            mono_end = mono_base + 50_000_000
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.96.0.2"), ip4("10.96.0.1")
            cport, sport = 57100, 2117
            cli_isn, srv_isn = 120_000, 220_000

            gvisor_tgid = 7000
            worker_tid = 7002
            go_m_tid = 7055  # unlisted Go runtime OS thread, NOT in any ring header
            ext_tid = 9999
            ext_tgid = 9999
            cpu = 2

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "mode": "afpacket",
                        "pid": 7900,
                        "iface": "enp3s0f0",
                        "driver_name": "ixgbe",
                        "hw_rx_ts": False,
                        "phc_index": -1,
                        "phc_sync": [],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            # R0: switched to same-tgid Go M thread for 1,500 ns -> 0 preempt
            r0_t1 = mono_base + 2_000_000
            r0_t2 = r0_t1 + 400
            r0_t3 = r0_t2 + 800
            r0_t4e = r0_t3 + 100
            r0_t4x = r0_t4e + 500
            r0_t5e = r0_t4x + 3_000
            r0_t5x = r0_t5e + 500
            r0_t6 = r0_t5x + 300

            # R1: preempted by external tgid=9999 for 1,200 ns -> 1,200 preempt_direct
            r1_t1 = mono_base + 6_000_000
            r1_t2 = r1_t1 + 400
            r1_t3 = r1_t2 + 800
            r1_t4e = r1_t3 + 100
            r1_t4x = r1_t4e + 500
            r1_t5e = r1_t4x + 3_000
            r1_t5x = r1_t5e + 500
            r1_t6 = r1_t5x + 300

            ebpf_recs = [
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=go_m_tid, ts=mono_base + 200, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0, t2_or_t6_mono_ns=r0_t2, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=r0_t1, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64),
                rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=go_m_tid, t2_or_t6_mono_ns=r0_t6, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64),
                rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0, t2_or_t6_mono_ns=r1_t2, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=r1_t1, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn + 64, payload_len=64),
                rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=go_m_tid, t2_or_t6_mono_ns=r1_t6, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn + 64, payload_len=64),
                # R0: intra-process switch (worker_tid <-> unlisted go_m_tid, same tgid=7000)
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=worker_tid, mono_ns=r0_t4x + 500, prev_pid=worker_tid, next_pid=go_m_tid, prev_state=0, prev_tgid=gvisor_tgid, next_tgid=gvisor_tgid),
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=go_m_tid, mono_ns=r0_t4x + 2_000, prev_pid=go_m_tid, next_pid=worker_tid, prev_state=0, prev_tgid=gvisor_tgid, next_tgid=gvisor_tgid),
                # R1: external process preemption (tgid=7000 -> tgid=9999) for 1,200 ns
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=worker_tid, mono_ns=r1_t4x + 500, prev_pid=worker_tid, next_pid=ext_tid, prev_state=0, prev_tgid=gvisor_tgid, next_tgid=ext_tgid),
                rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=ext_tid, mono_ns=r1_t4x + 1_700, prev_pid=ext_tid, next_pid=worker_tid, prev_state=0, prev_tgid=ext_tgid, next_tgid=gvisor_tgid),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_mux_req(
                    cpu=cpu, tid=worker_tid, t5_send_exit=tsc(r0_t5x),
                    dt3_epoll_ret=tsc(r0_t5x) - tsc(r0_t3),
                    dt4_recv_enter=tsc(r0_t5x) - tsc(r0_t4e),
                    dt4_recv_exit=tsc(r0_t5x) - tsc(r0_t4x),
                    dt5_send_enter=tsc(r0_t5x) - tsc(r0_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=64, tx_bytes_end=64, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_mux_req(
                    cpu=cpu, tid=worker_tid, t5_send_exit=tsc(r1_t5x),
                    dt3_epoll_ret=tsc(r1_t5x) - tsc(r1_t3),
                    dt4_recv_enter=tsc(r1_t5x) - tsc(r1_t4e),
                    dt4_recv_exit=tsc(r1_t5x) - tsc(r1_t4x),
                    dt5_send_enter=tsc(r1_t5x) - tsc(r1_t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=128, tx_bytes_end=128, rx_len=64, tx_len=64,
                    worker_id=0, has_t3=True,
                ),
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]

            write_ring_file(tdir / "ebpf_7900.ring", kind=join.SB_RING_EBPF, pid=7900, tid=7900, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="ixgbe", records=ebpf_recs)
            write_ring_file(tdir / "mux_7000_w0.ring", kind=join.SB_RING_MUX, pid=gvisor_tgid, tid=worker_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="gvisor", records=mux_recs)

            report = join.join_trace(tdir, stack="gvisor", waterfalls_k=10)
            validate_report_schema(self, report)

            self.assertEqual(report["metadata"]["matched_requests"], 2)
            self.assertEqual(report["metadata"]["conservation_max_err_ns"], 0)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            w0 = wf_by_id[0]
            self.assertEqual(w0["buckets_ns"]["preempt_direct"], 0)
            self.assertEqual(w0["buckets_ns"]["exec"], (r0_t2 - r0_t1) + (r0_t5x - r0_t4e))
            self.assertEqual(sum(w0["buckets_ns"].values()), r0_t6 - r0_t1)

            w1 = wf_by_id[1]
            self.assertEqual(w1["buckets_ns"]["preempt_direct"], 1_200)
            self.assertEqual(w1["buckets_ns"]["exec"], (r1_t2 - r1_t1) + (r1_t5x - r1_t4e) - 1_200)
            self.assertEqual(sum(w1["buckets_ns"].values()), r1_t6 - r1_t1)

    def test_5i_afpacket_gvisor_join_and_own_softirq_exclusion(self) -> None:
        """Full synthetic afpacket join for gVisor: own NET_RX_SOFTIRQ covering t2 is excluded up to t3, while later NET_RX_SOFTIRQ during [T4_enter, T5_exit) counts in preempt_direct."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5i_") as tmp:
            tdir = Path(tmp)
            mono_base = 97_000_000_000
            mono_end = mono_base + 50_000_000
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.97.0.2"), ip4("10.97.0.1")
            cport, sport = 57200, 2117
            cli_isn, srv_isn = 300_000, 400_000

            gvisor_pid = 8100
            worker_tid = 8102
            go_tx_tid = 8110
            cpu = 3

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "mode": "afpacket",
                        "pid": 8900,
                        "iface": "enp3s0f0",
                        "driver_name": "ixgbe",
                        "hw_rx_ts": False,
                        "phc_index": -1,
                        "phc_sync": [],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            t1 = mono_base + 5_000_000
            t2 = t1 + 500
            t3 = t2 + 2_000
            t4e = t3 + 150
            t4x = t4e + 600
            t5e = t4x + 2_500
            t5x = t5e + 500
            t6 = t5x + 400

            ebpf_recs = [
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=go_tx_tid, ts=mono_base + 200, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                # Own NET_RX_SOFTIRQ wraps [t1 - 200, t2 + 600): in afpacket mode, packet_rcv runs
                # inside this same softirq right after netif_receive_skb (t2), so [t1, t2 + 600) is
                # own delivery and must NOT count as preempt_direct.
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_ENTRY, cpu=cpu, tid=0, mono_ns=t1 - 200, prev_pid=join.LINUX_NET_RX_SOFTIRQ),
                rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0, t2_or_t6_mono_ns=t2, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=t1, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64),
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_EXIT, cpu=cpu, tid=0, mono_ns=t2 + 600, prev_pid=join.LINUX_NET_RX_SOFTIRQ),
                # A second NET_RX_SOFTIRQ during [T4_enter, T5_exit) (800 ns) MUST count as preempt_direct.
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_ENTRY, cpu=cpu, tid=worker_tid, mono_ns=t4x + 300, prev_pid=join.LINUX_NET_RX_SOFTIRQ),
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_EXIT, cpu=cpu, tid=worker_tid, mono_ns=t4x + 1_100, prev_pid=join.LINUX_NET_RX_SOFTIRQ),
                rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=go_tx_tid, t2_or_t6_mono_ns=t6, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=80),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=cpu, ts=tsc(t1 - 3_000), tid=worker_tid, port_or_worker=0),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=cpu, ts=tsc(t3), tid=worker_tid, port_or_worker=0),
                rec_mux_req(
                    cpu=cpu, tid=worker_tid, t5_send_exit=tsc(t5x),
                    dt3_epoll_ret=tsc(t5x) - tsc(t3),
                    dt4_recv_enter=tsc(t5x) - tsc(t4e),
                    dt4_recv_exit=tsc(t5x) - tsc(t4x),
                    dt5_send_enter=tsc(t5x) - tsc(t5e),
                    cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                    rx_bytes_end=64, tx_bytes_end=80, rx_len=64, tx_len=80,
                    worker_id=0, has_t3=True,
                ),
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end)),
            ]

            write_ring_file(tdir / "ebpf_8900.ring", kind=join.SB_RING_EBPF, pid=8900, tid=8900, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="ixgbe", records=ebpf_recs)
            write_ring_file(tdir / "mux_8100_w0.ring", kind=join.SB_RING_MUX, pid=gvisor_pid, tid=worker_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="gvisor", records=mux_recs)

            report = join.join_trace(tdir, stack="gvisor", waterfalls_k=5)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertEqual(meta["stack"], "gvisor")
            self.assertEqual(meta["driver_name"], "ixgbe")
            self.assertEqual(meta["matched_requests"], 1)
            self.assertEqual(meta["unmatched_mux_requests"], 0)
            self.assertEqual(meta["conservation_max_err_ns"], 0)

            wf = report["waterfalls"][0]
            self.assertEqual(wf["total_ns"], t6 - t1)
            self.assertEqual(wf["buckets_ns"]["preempt_direct"], 800)
            self.assertEqual(wf["buckets_ns"]["preempt_indirect"], 0)
            self.assertEqual(wf["buckets_ns"]["exec"], (t2 - t1) + (t5x - t4e) - 800)
            self.assertEqual(wf["buckets_ns"]["notify_sync"], t4e - t2)
            self.assertEqual(wf["buckets_ns"]["queue"], t6 - t5x)
            self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)

    def test_5j_epoll_uring_batched_recv_and_sync_tx(self) -> None:
        """Batched-recv + batched io_uring_enter sync TX (epoll_uring): disjoint user exec,
        disjoint kernel TX slice per request, preempt_indirect on reqs 3..9, exact conservation."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5j_") as tmp:
            tdir = Path(tmp)
            mono_base = 98_000_000_000
            mono_end = mono_base + 50_000_000
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.98.0.2"), ip4("10.98.0.1")
            sport = 2117
            worker_pid = 8500
            worker_tid = 8501
            ext_tid = 9999
            cpu = 2

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "mode": "linux",
                        "pid": 8590,
                        "iface": "enp3s0f0",
                        "driver_name": "ixgbe",
                        "hw_rx_ts": False,
                        "phc_index": -1,
                        "phc_sync": [],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            batch_n = 10
            t3 = mono_base + 5_005_000
            t4e = t3 + 500  # shared across all 10 RECV CQEs reaped in mux_ring_poll()
            t4x = t4e + 50
            preempt_lo = t4e + 2_400
            preempt_hi = t4e + 3_900  # 1,500 ns involuntary preemption during request 2
            preempt_ns = preempt_hi - preempt_lo

            ebpf_recs: list[bytes] = []
            mux_recs: list[bytes] = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=cpu, ts=tsc(mono_base + 1_000_000), tid=worker_tid, port_or_worker=0),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=cpu, ts=tsc(t3), tid=worker_tid, port_or_worker=0),
            ]

            # Involuntary preemption of worker_tid during request 2's user execution
            ebpf_recs.append(
                rec_ebpf_sched(
                    subtype=join.SB_SCHED_SWITCH,
                    cpu=cpu,
                    tid=worker_tid,
                    mono_ns=preempt_lo,
                    prev_pid=worker_tid,
                    next_pid=ext_tid,
                    prev_state=0,
                    prev_tgid=worker_pid,
                    next_tgid=ext_tid,
                )
            )
            ebpf_recs.append(
                rec_ebpf_sched(
                    subtype=join.SB_SCHED_SWITCH,
                    cpu=cpu,
                    tid=ext_tid,
                    mono_ns=preempt_hi,
                    prev_pid=ext_tid,
                    next_pid=worker_tid,
                    prev_state=0,
                    prev_tgid=ext_tid,
                    next_tgid=worker_pid,
                )
            )

            # Staggered t5_exit (1,000 ns actual user exec each; req 2 spans the 1,500 ns preemption)
            t5x_list: list[int] = []
            cur = t4e
            for i in range(batch_n):
                cur += 1_000 + (preempt_ns if i == 2 else 0)
                t5x_list.append(cur)
            last_t5x = t5x_list[-1]  # t4e + 11,500

            t1_list: list[int] = []
            t2_list: list[int] = []
            t6_list: list[int] = []
            for i in range(batch_n):
                cport = 58000 + i
                cli_isn = 100_000 + i * 1_000
                srv_isn = 200_000 + i * 1_000
                t1 = mono_base + 5_000_000 + i * 200
                t2 = t1 + 150
                t5x = t5x_list[i]
                t5e = t5x - 30
                t6 = last_t5x + (i + 1) * 400  # staggered sync kernel TX in io_uring_enter()
                t1_list.append(t1)
                t2_list.append(t2)
                t6_list.append(t6)

                ebpf_recs.append(
                    rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn)
                )
                ebpf_recs.append(
                    rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=worker_tid, ts=mono_base + 200, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn)
                )
                ebpf_recs.append(
                    rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0, t2_or_t6_mono_ns=t2, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=t1, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64)
                )
                ebpf_recs.append(
                    rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=worker_tid, t2_or_t6_mono_ns=t6, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64)
                )
                mux_recs.append(
                    rec_mux_req(
                        cpu=cpu,
                        tid=worker_tid,
                        t5_send_exit=tsc(t5x),
                        dt3_epoll_ret=tsc(t5x) - tsc(t3),
                        dt4_recv_enter=tsc(t5x) - tsc(t4e),
                        dt4_recv_exit=tsc(t5x) - tsc(t4x),
                        dt5_send_enter=tsc(t5x) - tsc(t5e),
                        cli_ip=cli,
                        srv_ip=srv,
                        cli_port=cport,
                        srv_port=sport,
                        rx_bytes_end=64,
                        tx_bytes_end=64,
                        rx_len=64,
                        tx_len=64,
                        worker_id=0,
                        has_t3=True,
                    )
                )

            mux_recs.append(
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end))
            )

            write_ring_file(tdir / "ebpf_8590.ring", kind=join.SB_RING_EBPF, pid=8590, tid=8590, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="ixgbe", records=ebpf_recs)
            write_ring_file(tdir / "mux_8500_w0.ring", kind=join.SB_RING_MUX, pid=worker_pid, tid=worker_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="epoll_uring", records=mux_recs)

            report = join.join_trace(tdir, stack="linux", waterfalls_k=batch_n)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertEqual(meta["matched_requests"], batch_n)
            self.assertEqual(meta["conservation_max_err_ns"], 0)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            total_exec_ns = 0
            for i in range(batch_n):
                w = wf_by_id[i]
                b = w["buckets_ns"]
                self.assertEqual(w["total_ns"], t6_list[i] - t1_list[i])
                self.assertEqual(sum(b.values()), w["total_ns"])
                # Disjoint user exec (1,000 ns) + disjoint sync kernel TX (400 ns) + RX softirq (150 ns)
                self.assertEqual(b["exec"], 150 + 1_000 + 400, f"req {i}: {b}")
                self.assertEqual(b["notify_sync"], t4e - t2_list[i], f"req {i}: {b}")
                if i < 3:
                    self.assertEqual(b["preempt_indirect"], 0, f"req {i}: {b}")
                    self.assertEqual(b["preempt_direct"], preempt_ns, f"req {i}: {b}")
                else:
                    self.assertEqual(b["preempt_indirect"], preempt_ns, f"req {i}: {b}")
                    self.assertEqual(b["preempt_direct"], 0, f"req {i}: {b}")
                self.assertEqual(b["queue"], 9_000 + i * 400, f"req {i}: {b}")
                self.assertEqual(w["preceding_requests"], list(range(i)))
                total_exec_ns += b["exec"]

            # Total worker+RX CPU exec cannot exceed total non-preempted CPU wall time
            total_rx_cpu_ns = batch_n * 150
            total_worker_cpu_wall_ns = (t6_list[-1] - t4e) - preempt_ns
            self.assertLessEqual(total_exec_ns, total_rx_cpu_ns + total_worker_cpu_wall_ns)
            self.assertEqual(total_exec_ns - total_rx_cpu_ns, total_worker_cpu_wall_ns)

    def test_5l_tx_submit_bracket_and_rx_disjointness(self) -> None:
        """SB_REC_TX_SUBMIT auto-detection (independent of --stack / driver_name),
        pre-submit batching gap attributed to queue (not exec), disjoint sync TX slices,
        and per-CPU claimed_rx_exec disjointness for overlapping [t1, t2)."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5l_") as tmp:
            tdir = Path(tmp)
            mono_base = 99_000_000_000
            mono_end = mono_base + 50_000_000
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.99.0.2"), ip4("10.99.0.1")
            sport = 2117
            worker_pid = 8600
            worker_tid = 8601
            cpu = 2

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "mode": "linux",
                        "pid": 8690,
                        "iface": "enp3s0f0",
                        "driver_name": "ixgbe",
                        "hw_rx_ts": False,
                        "phc_index": -1,
                        "phc_sync": [],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            # Two requests with overlapping RX [t1, t2) on the same CPU:
            # r1: [0, 400), r2: [200, 600) -> overlap [200, 400) must not be double-counted.
            t1_1 = mono_base + 5_000_000
            t2_1 = t1_1 + 400
            t1_2 = t1_1 + 200
            t2_2 = t1_1 + 600

            t3 = t1_1 + 1_000
            t4e = t3 + 500
            t4x = t4e + 50
            t5x_1 = t4e + 1_000
            t5e_1 = t5x_1 - 30
            t5x_2 = t5x_1 + 1_000
            t5e_2 = t5x_2 - 30

            # 5 us pre-submit batching gap after r1.t5_exit (4 us after r2.t5_exit)
            submit_enter = t5x_1 + 5_000
            t6_1 = submit_enter + 400
            t6_2 = t6_1 + 500
            submit_exit = t6_2 + 100

            ebpf_recs: list[bytes] = []
            mux_recs: list[bytes] = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=cpu, ts=tsc(mono_base + 1_000_000), tid=worker_tid, port_or_worker=0),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=cpu, ts=tsc(t3), tid=worker_tid, port_or_worker=0),
            ]

            reqs_spec = [
                (59000, 100_000, 200_000, t1_1, t2_1, t5e_1, t5x_1, t6_1),
                (59001, 101_000, 201_000, t1_2, t2_2, t5e_2, t5x_2, t6_2),
            ]
            for cport, cli_isn, srv_isn, t1, t2, t5e, t5x, t6 in reqs_spec:
                ebpf_recs.append(
                    rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn)
                )
                ebpf_recs.append(
                    rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=worker_tid, ts=mono_base + 200, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn)
                )
                ebpf_recs.append(
                    rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0, t2_or_t6_mono_ns=t2, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=t1, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=64)
                )
                ebpf_recs.append(
                    rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=worker_tid, t2_or_t6_mono_ns=t6, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=64)
                )
                mux_recs.append(
                    rec_mux_req(
                        cpu=cpu,
                        tid=worker_tid,
                        t5_send_exit=tsc(t5x),
                        dt3_epoll_ret=tsc(t5x) - tsc(t3),
                        dt4_recv_enter=tsc(t5x) - tsc(t4e),
                        dt4_recv_exit=tsc(t5x) - tsc(t4x),
                        dt5_send_enter=tsc(t5x) - tsc(t5e),
                        cli_ip=cli,
                        srv_ip=srv,
                        cli_port=cport,
                        srv_port=sport,
                        rx_bytes_end=64,
                        tx_bytes_end=64,
                        rx_len=64,
                        tx_len=64,
                        worker_id=0,
                        has_t3=True,
                    )
                )

            mux_recs.append(
                rec_tx_submit(
                    cpu=cpu,
                    tid=worker_tid,
                    enter_ts=tsc(submit_enter),
                    exit_ts=tsc(submit_exit),
                    worker_id=0,
                    submitted=2,
                )
            )
            mux_recs.append(
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end))
            )

            write_ring_file(tdir / "ebpf_8690.ring", kind=join.SB_RING_EBPF, pid=8690, tid=8690, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="ixgbe", records=ebpf_recs)
            # Use driver_name="linux" + stack="linux" to prove SB_REC_TX_SUBMIT auto-detection
            # works completely independent of --stack and driver_name!
            write_ring_file(tdir / "mux_8600_w0.ring", kind=join.SB_RING_MUX, pid=worker_pid, tid=worker_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="linux", records=mux_recs)

            report = join.join_trace(tdir, stack="linux", waterfalls_k=2)
            validate_report_schema(self, report)

            meta = report["metadata"]
            self.assertEqual(meta["matched_requests"], 2)
            self.assertEqual(meta["conservation_max_err_ns"], 0)
            self.assertEqual(meta["mux_ring_count"], 1)
            self.assertEqual(meta["ebpf_ring_count"], 1)
            self.assertEqual(meta["dpdk_ring_count"], 0)
            self.assertEqual(meta["mux_records_total"], len(mux_recs) + CONN_ADDED[tdir])
            self.assertEqual(meta["mux_records_dropped"], 0)
            self.assertEqual(meta["ebpf_records_dropped"], 0)
            self.assertEqual(meta["dpdk_records_dropped"], 0)
            self.assertEqual(meta["tx_submit_count"], 1)

            wf_by_id = {w["request_id"]: w for w in report["waterfalls"]}
            w1, w2 = wf_by_id[0], wf_by_id[1]
            b1, b2 = w1["buckets_ns"], w2["buckets_ns"]

            self.assertEqual(sum(b1.values()), t6_1 - t1_1)
            self.assertEqual(sum(b2.values()), t6_2 - t1_2)

            # r1: rx_exec=[t1_1, t2_1)=400 + user_exec=[t4e, t5x_1)=1000 + sync_tx=[submit_enter, t6_1)=400
            # Pre-submit batching gap [r1.t5_exit, submit_enter)=5000 goes strictly to queue (NOT exec).
            self.assertEqual(b1["exec"], 400 + 1_000 + 400)
            self.assertEqual(b1["notify_sync"], t4e - t2_1)
            self.assertEqual(b1["queue"], submit_enter - t5x_1)
            self.assertEqual(b1["preempt_direct"], 0)
            self.assertEqual(b1["preempt_indirect"], 0)

            # r2: rx_exec=[t2_1, t2_2)=200 (overlap [t1_2, t2_1)=200 goes to queue!)
            #     + user_exec=[t5x_1, t5x_2)=1000
            #     + sync_tx=[t6_1, t6_2)=500 ([submit_enter, t6_1)=400 goes to queue!)
            self.assertEqual(b2["exec"], 200 + 1_000 + 500)
            self.assertEqual(b2["notify_sync"], t4e - t2_2)
            self.assertEqual(
                b2["queue"],
                (t2_1 - t1_2) + (t5x_1 - t4e) + (submit_enter - t5x_2) + (t6_1 - submit_enter),
            )
            self.assertEqual(b2["preempt_direct"], 0)
            self.assertEqual(b2["preempt_indirect"], 0)

            # Total attributed exec across both requests must not exceed active CPU time:
            # union RX softirq (600) + user exec (2000) + TX submit up to t6_2 (900) = 3500 ns.
            total_active_cpu_ns = (t2_2 - t1_1) + (t5x_2 - t4e) + (t6_2 - submit_enter)
            self.assertLessEqual(b1["exec"] + b2["exec"], total_active_cpu_ns)
            self.assertEqual(b1["exec"] + b2["exec"], total_active_cpu_ns)

    def test_5k_scale_15k_requests_c500_performance(self) -> None:
        """15 times the requests may take at most 25 times the CPU time: about 15 times if the join is linear, up to
        225 times if it is quadratic. It is this process's own CPU time, the least of three runs of each size, so
        that a busy machine doesn't matter."""
        runs = [[self._join_5k_cpu_s(n_reqs) for n_reqs in (1_000, 15_000)] for _ in range(3)]
        small_s, large_s = map(min, zip(*runs))
        self.assertLess(large_s / small_s, 25, f"join_trace CPU seconds for 1,000 and 15,000 requests: {runs}")

    def _join_5k_cpu_s(self, n_reqs: int) -> float:
        """CPU seconds of join_trace for n_reqs requests, C=500 overlapping in flight + scheduler preemptions, which
        must come out with 0 conservation error."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t5k_") as tmp:
            tdir = Path(tmp)
            conc = 500
            mono_base = 200_000_000_000
            step_ns = 1_000
            mono_end = mono_base + (n_reqs + conc + 100) * step_ns
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.99.0.2"), ip4("10.99.0.1")
            sport = 2117
            worker_pid = 9100
            worker_tid = 9101
            ext_tid = 9999
            cpu = 4

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "mode": "linux",
                        "pid": 9190,
                        "iface": "enp3s0f0",
                        "driver_name": "ixgbe",
                        "hw_rx_ts": False,
                        "phc_index": -1,
                        "phc_sync": [],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            ebpf_recs: list[bytes] = []
            mux_recs: list[bytes] = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=cpu, ts=tsc(mono_base + 1_000), tid=worker_tid, port_or_worker=0),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=cpu, ts=tsc(mono_base + conc * step_ns), tid=worker_tid, port_or_worker=0),
            ]

            for c in range(conc):
                cport = 40_000 + c
                cli_isn = 1_000_000 + c * 10_000
                srv_isn = 5_000_000 + c * 10_000
                ebpf_recs.append(
                    rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn)
                )
                ebpf_recs.append(
                    rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=worker_tid, ts=mono_base + 200, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn)
                )

            req_len = 64
            resp_len = 64
            for i in range(n_reqs):
                c = i % conc
                seq_idx = i // conc
                cport = 40_000 + c
                cli_isn = 1_000_000 + c * 10_000
                srv_isn = 5_000_000 + c * 10_000
                rx_off = seq_idx * req_len
                tx_off = seq_idx * resp_len

                t1 = mono_base + (i + 10) * step_ns
                t2 = t1 + 100
                # Worker processes req i ~conc steps later -> C=500 overlapping concurrent requests
                t4e = mono_base + (i + 10 + conc) * step_ns
                t4x = t4e + 100
                t5e = t4x + 500
                t5x = t5e + 200
                t6 = t5x + 150

                ebpf_recs.append(
                    rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0, t2_or_t6_mono_ns=t2, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=t1, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn + rx_off, payload_len=req_len)
                )
                ebpf_recs.append(
                    rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=worker_tid, t2_or_t6_mono_ns=t6, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn + tx_off, payload_len=resp_len)
                )
                mux_recs.append(
                    rec_mux_req(
                        cpu=cpu,
                        tid=worker_tid,
                        t5_send_exit=tsc(t5x),
                        dt3_epoll_ret=0,
                        dt4_recv_enter=tsc(t5x) - tsc(t4e),
                        dt4_recv_exit=tsc(t5x) - tsc(t4x),
                        dt5_send_enter=tsc(t5x) - tsc(t5e),
                        cli_ip=cli,
                        srv_ip=srv,
                        cli_port=cport,
                        srv_port=sport,
                        rx_bytes_end=rx_off + req_len,
                        tx_bytes_end=tx_off + resp_len,
                        rx_len=req_len,
                        tx_len=resp_len,
                        worker_id=0,
                        has_t3=False,
                    )
                )
                # Inject a scheduler preemption at every 100th request so every wait window
                # overlaps ~5 preemptions in worker_preempt_acc.
                if i % 100 == 50:
                    ebpf_recs.append(
                        rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=worker_tid, mono_ns=t4x + 100, prev_pid=worker_tid, next_pid=ext_tid, prev_state=0, prev_tgid=worker_pid, next_tgid=ext_tid)
                    )
                    ebpf_recs.append(
                        rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=ext_tid, mono_ns=t4x + 300, prev_pid=ext_tid, next_pid=worker_tid, prev_state=0, prev_tgid=ext_tid, next_tgid=worker_pid)
                    )

            mux_recs.append(
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end, rdtsc_mid=tsc(mono_end))
            )

            write_ring_file(tdir / "ebpf_9190.ring", kind=join.SB_RING_EBPF, pid=9190, tid=9190, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="ixgbe", records=ebpf_recs)
            write_ring_file(tdir / "mux_9100_w0.ring", kind=join.SB_RING_MUX, pid=worker_pid, tid=worker_tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="epoll_uring", records=mux_recs)

            t0_cpu = time.process_time()
            report = join.join_trace(tdir, stack="linux", waterfalls_k=10)
            cpu_s = time.process_time() - t0_cpu

            validate_report_schema(self, report)
            meta = report["metadata"]
            self.assertEqual(meta["matched_requests"], n_reqs)
            self.assertEqual(meta["conservation_max_err_ns"], 0)
            self.assertGreater(report["buckets_ns"]["preempt_indirect"]["mean"], 0.0)
            for wf in report["waterfalls"]:
                self.assertLessEqual(len(wf["preceding_requests"]), 32)
            return cpu_s

    def test_6_cli_ctrl_and_join_end_to_end(self) -> None:
        """End-to-end CLI integration: stackbench-trace-ctrl (init/open/close/pulse) + stackbench-trace-join."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t6_") as tmp:
            tmp_path = Path(tmp)
            tdir = tmp_path / "trace_data"
            out_json = tmp_path / "report.json"

            # Use stackbench-trace-ctrl from STACKBENCH_TRACE_TOOLS or PATH, otherwise compile it locally
            ctrl_bin = _find_trace_tool("stackbench-trace-ctrl")
            if ctrl_bin is None:
                cc = shutil.which("cc") or shutil.which("gcc")
                self.assertIsNotNone(cc, "C compiler required when stackbench-trace-ctrl is not on PATH")
                built_ctrl = tmp_path / "stackbench-trace-ctrl"
                subprocess.run(
                    [cc, "-O2", "-Wall", "-Wextra", "-Werror", f"-I{EBPF_INC_DIR}", str(CTRL_C_PATH), "-o", str(built_ctrl)],
                    check=True,
                )
                ctrl_bin = str(built_ctrl)

            # 1. init -> active=0, window_id=0
            subprocess.run([ctrl_bin, "init", str(tdir)], check=True)
            c0 = join.read_ctrl(tdir)
            self.assertIsNotNone(c0)
            assert c0 is not None
            self.assertEqual(c0.magic, join.SB_CTRL_MAGIC)
            self.assertEqual(c0.version, join.SB_CTRL_VERSION)
            self.assertEqual(c0.active, 0)
            self.assertEqual(c0.window_id, 0)

            # 2. open -> active=1, window_id=1, open_mono_ns > 0
            subprocess.run([ctrl_bin, "open", str(tdir)], check=True)
            c1 = join.read_ctrl(tdir)
            assert c1 is not None
            self.assertEqual(c1.active, 1)
            self.assertEqual(c1.window_id, 1)
            self.assertGreater(c1.open_mono_ns, 0)
            self.assertEqual(c1.close_mono_ns, 0)

            # 3. close -> active=0, close_mono_ns >= open_mono_ns
            subprocess.run([ctrl_bin, "close", str(tdir)], check=True)
            c2 = join.read_ctrl(tdir)
            assert c2 is not None
            self.assertEqual(c2.active, 0)
            self.assertEqual(c2.window_id, 1)
            self.assertGreaterEqual(c2.close_mono_ns, c2.open_mono_ns)

            # 4. pulse 15ms -> window_id=2, active=0, close - open >= 10ms
            subprocess.run([ctrl_bin, "pulse", str(tdir), "15"], check=True)
            c3 = join.read_ctrl(tdir)
            assert c3 is not None
            self.assertEqual(c3.active, 0)
            self.assertEqual(c3.window_id, 2)
            self.assertGreaterEqual(c3.close_mono_ns - c3.open_mono_ns, 10_000_000)

            # Write a synthetic trace inside the ctrl window and invoke CLI joiner
            mono_base = c3.open_mono_ns
            tsc = lambda m: 2 * m
            cli, srv = ip4("10.40.0.2"), ip4("10.40.0.1")
            cport, sport = 49000, 2117
            cli_isn, srv_isn = 100, 200

            t1 = mono_base + 1_000_000
            t2 = t1 + 400
            t3 = t2 + 500
            t4e = t3 + 100
            t4x = t4e + 200
            t5e = t4x + 1_500
            t5x = t5e + 300
            t6 = t5x + 600

            write_ring_file(
                tdir / "ebpf_6000.ring",
                kind=join.SB_RING_EBPF,
                pid=6000,
                tid=6000,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="ixgbe",
                records=[
                    rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=45, tid=0, ts=mono_base, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                    rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=45, tid=0, ts=mono_base, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                    rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=45, tid=0, t2_or_t6_mono_ns=t2, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=t1, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=cli_isn, payload_len=50),
                    rec_ebpf_pkt(is_rx=False, flags=0, cpu=45, tid=6101, t2_or_t6_mono_ns=t6, t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=srv_isn, payload_len=70),
                ],
            )
            write_ring_file(
                tdir / "mux_6100_w0.ring",
                kind=join.SB_RING_MUX,
                pid=6100,
                tid=6101,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="linux",
                records=[
                    rec_clock_sync(flags=0, cpu=45, tid=6101, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                    rec_clock_sync(flags=0, cpu=45, tid=6101, rdtsc_lo=tsc(c3.close_mono_ns), mono_ns=c3.close_mono_ns, rdtsc_mid=tsc(c3.close_mono_ns)),
                    rec_mux_req(
                        cpu=45,
                        tid=6101,
                        t5_send_exit=tsc(t5x),
                        dt3_epoll_ret=tsc(t5x) - tsc(t3),
                        dt4_recv_enter=tsc(t5x) - tsc(t4e),
                        dt4_recv_exit=tsc(t5x) - tsc(t4x),
                        dt5_send_enter=tsc(t5x) - tsc(t5e),
                        cli_ip=cli,
                        srv_ip=srv,
                        cli_port=cport,
                        srv_port=sport,
                        rx_bytes_end=50,
                        tx_bytes_end=70,
                        rx_len=50,
                        tx_len=70,
                        worker_id=0,
                    ),
                ],
            )

            join_bin = _find_trace_tool("stackbench-trace-join")
            cmd = (
                [join_bin]
                if join_bin is not None
                else [sys.executable, "-B", "-E", "-s", str(JOIN_PY_PATH)]
            )
            cmd.extend(["--trace-dir", str(tdir), "--stack", "linux", "--out", str(out_json), "--waterfalls", "5"])
            subprocess.run(cmd, check=True)

            self.assertTrue(out_json.is_file())
            report = json.loads(out_json.read_text(encoding="utf-8"))
            validate_report_schema(self, report)
            self.assertEqual(report["metadata"]["stack"], "linux")
            self.assertEqual(report["metadata"]["matched_requests"], 1)
            self.assertGreaterEqual(report["metadata"]["window_ms"], 10.0)
            self.assertEqual(report["metadata"]["mux_ring_count"], 1)
            self.assertEqual(report["metadata"]["ebpf_ring_count"], 1)
            self.assertEqual(report["metadata"]["dpdk_ring_count"], 0)
            self.assertEqual(report["metadata"]["mux_records_total"], 3 + CONN_ADDED[tdir])
            self.assertEqual(report["metadata"]["mux_records_dropped"], 0)
            self.assertEqual(report["metadata"]["ebpf_records_dropped"], 0)
            self.assertEqual(report["metadata"]["dpdk_records_dropped"], 0)
            self.assertEqual(report["metadata"]["tx_submit_count"], 0)
            self.assertEqual(len(report["waterfalls"]), 1)
            self.assertEqual(report["waterfalls"][0]["total_ns"], t6 - t1)

    def test_6b_ctrl_fail_fast_and_join_ring_observability(self) -> None:
        """stackbench-trace-ctrl open/close/pulse must fail fast when ctrl is missing or invalid,
        and join.py must report exact ring counters and warn on missing mux/clock_sync rings."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t6b_") as tmp:
            tmp_path = Path(tmp)

            ctrl_bin = _find_trace_tool("stackbench-trace-ctrl")
            if ctrl_bin is None:
                cc = shutil.which("cc") or shutil.which("gcc")
                self.assertIsNotNone(cc, "C compiler required when stackbench-trace-ctrl is not on PATH")
                built_ctrl = tmp_path / "stackbench-trace-ctrl"
                subprocess.run(
                    [cc, "-O2", "-Wall", "-Wextra", "-Werror", f"-I{EBPF_INC_DIR}", str(CTRL_C_PATH), "-o", str(built_ctrl)],
                    check=True,
                )
                ctrl_bin = str(built_ctrl)

            # 1. Missing trace_dir (e.g. deleted before pulse): open/close/pulse fail and do NOT recreate dir or ctrl
            missing_dir = tmp_path / "deleted_trace_dir"
            for argv in (
                [ctrl_bin, "open", str(missing_dir)],
                [ctrl_bin, "close", str(missing_dir)],
                [ctrl_bin, "pulse", str(missing_dir), "10"],
            ):
                res = subprocess.run(argv, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, f"{argv} unexpectedly succeeded")
                self.assertIn("open(", res.stderr)
                self.assertIn("init", res.stderr)
                self.assertFalse(missing_dir.exists(), f"{argv} recreated missing trace_dir")
                self.assertFalse((missing_dir / "ctrl").exists(), f"{argv} created ctrl")

            # 2. Existing trace_dir without ctrl: open/close/pulse fail and do NOT create ctrl
            empty_dir = tmp_path / "empty_trace_dir"
            empty_dir.mkdir()
            for argv in (
                [ctrl_bin, "open", str(empty_dir)],
                [ctrl_bin, "close", str(empty_dir)],
                [ctrl_bin, "pulse", str(empty_dir), "10"],
            ):
                res = subprocess.run(argv, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, f"{argv} unexpectedly succeeded")
                self.assertIn("init", res.stderr)
                self.assertFalse((empty_dir / "ctrl").exists(), f"{argv} created ctrl")

            # 3. Invalid/uninitialized ctrl (bad magic/version or truncated): fail fast, do NOT overwrite
            bad_dir = tmp_path / "bad_ctrl_dir"
            bad_dir.mkdir()
            bad_ctrl = bad_dir / "ctrl"
            zero_bytes = b"\x00" * 64
            bad_ctrl.write_bytes(zero_bytes)
            for argv in (
                [ctrl_bin, "open", str(bad_dir)],
                [ctrl_bin, "close", str(bad_dir)],
                [ctrl_bin, "pulse", str(bad_dir), "10"],
            ):
                res = subprocess.run(argv, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, f"{argv} unexpectedly succeeded on zeroed ctrl")
                self.assertIn("invalid", res.stderr)
                self.assertEqual(bad_ctrl.read_bytes(), zero_bytes)

            bad_ctrl.write_bytes(b"short")
            res = subprocess.run([ctrl_bin, "open", str(bad_dir)], capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("invalid", res.stderr)
            self.assertEqual(bad_ctrl.read_bytes(), b"short")

            # 4. join.py ring summary counters with non-zero drops across mux, ebpf, and dpdk rings
            ring_dir = tmp_path / "ring_counters"
            ring_dir.mkdir()
            mono_base = 10_000_000_000
            tsc = lambda m: 2 * m
            write_ctrl_file(ring_dir, open_mono_ns=mono_base, close_mono_ns=mono_base + 50_000_000)

            write_ring_file(
                ring_dir / "mux_100_w0.ring",
                kind=join.SB_RING_MUX,
                pid=100,
                tid=101,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="linux",
                records=[
                    rec_clock_sync(flags=0, cpu=1, tid=101, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                    rec_tx_submit(cpu=1, tid=101, enter_ts=tsc(mono_base + 1000), exit_ts=tsc(mono_base + 2000), worker_id=0, submitted=1),
                ],
                dropped=7,
            )
            write_ring_file(
                ring_dir / "mux_100_w1.ring",
                kind=join.SB_RING_MUX,
                pid=100,
                tid=102,
                port_or_worker=1,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="linux",
                records=[
                    rec_clock_sync(flags=0, cpu=2, tid=102, rdtsc_lo=tsc(mono_base + 50_000_000), mono_ns=mono_base + 50_000_000, rdtsc_mid=tsc(mono_base + 50_000_000)),
                    rec_tx_submit(cpu=2, tid=102, enter_ts=tsc(mono_base + 3000), exit_ts=tsc(mono_base + 4000), worker_id=1, submitted=2),
                    rec_tx_submit(cpu=2, tid=102, enter_ts=tsc(mono_base + 5000), exit_ts=tsc(mono_base + 6000), worker_id=1, submitted=1),
                ],
                dropped=11,
            )
            write_ring_file(
                ring_dir / "ebpf_200.ring",
                kind=join.SB_RING_EBPF,
                pid=200,
                tid=200,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="ixgbe",
                records=[],
                dropped=3,
            )
            write_ring_file(
                ring_dir / "dpdk_300_rx_p0_q0.ring",
                kind=join.SB_RING_DPDK_RX,
                pid=300,
                tid=301,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="net_ixgbe",
                records=[],
                dropped=5,
            )
            write_ring_file(
                ring_dir / "dpdk_300_tx_p0_q0.ring",
                kind=join.SB_RING_DPDK_TX,
                pid=300,
                tid=301,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="net_ixgbe",
                records=[],
                dropped=13,
            )

            report = join.join_trace(ring_dir, stack="linux", waterfalls_k=5)
            validate_report_schema(self, report)
            meta = report["metadata"]
            self.assertEqual(meta["mux_ring_count"], 2)
            self.assertEqual(meta["ebpf_ring_count"], 1)
            self.assertEqual(meta["dpdk_ring_count"], 2)
            self.assertEqual(meta["mux_records_total"], 5)
            self.assertEqual(meta["mux_records_dropped"], 18)
            self.assertEqual(meta["ebpf_records_dropped"], 3)
            self.assertEqual(meta["dpdk_records_dropped"], 18)
            self.assertEqual(meta["tx_submit_count"], 3)

            # 5. Missing mux rings / clock syncs emits a single-line warning to stderr and exits 0
            no_mux_dir = tmp_path / "no_mux"
            no_mux_dir.mkdir()
            write_ctrl_file(no_mux_dir, open_mono_ns=mono_base, close_mono_ns=mono_base + 50_000_000)
            write_ring_file(
                no_mux_dir / "ebpf_400.ring",
                kind=join.SB_RING_EBPF,
                pid=400,
                tid=400,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="ixgbe",
                records=[],
            )
            out_json = tmp_path / "no_mux_report.json"
            join_bin = _find_trace_tool("stackbench-trace-join")
            cmd = (
                [join_bin]
                if join_bin is not None
                else [sys.executable, "-B", "-E", "-s", str(JOIN_PY_PATH)]
            )
            cmd.extend(["--trace-dir", str(no_mux_dir), "--stack", "linux", "--out", str(out_json)])
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("WARNING:", res.stderr)
            self.assertIn("mux_rings=0", res.stderr)
            self.assertIn("clock_syncs=0", res.stderr)
            no_mux_report = json.loads(out_json.read_text(encoding="utf-8"))
            validate_report_schema(self, no_mux_report)
            self.assertEqual(no_mux_report["metadata"]["mux_ring_count"], 0)
            self.assertEqual(no_mux_report["metadata"]["ebpf_ring_count"], 1)

    def test_22_ebpf_span_provenance_and_c_joiner_parity(self) -> None:
        """SB_SCHED_IRQ_SPAN/SOFTIRQ_SPAN attribution, provenance metadata, and C-vs-Python exact parity."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t22_") as tmp:
            tdir = Path(tmp)
            mono_base = 20_000_000_000
            tsc = lambda m: 2 * m
            cli_ip = 0x0A000002
            srv_ip = 0x0A000001
            srv_port = 11211
            cli_port = 44000
            req_len = 64
            resp_len = 32
            tid = 501
            tgid = 500
            cpu = 4

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 50_000_000)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "driver_name": "mlx5_core",
                        "hw_rx_ts": False,
                        "sw_rx_ts": True,
                        "bpf_dropped": 42,
                        "mono_minus_realtime_ns": 0,
                        "phc_sync": [],
                    }
                ),
                encoding="utf-8",
            )

            t1 = mono_base + 1_000_000
            t2 = t1 + 4_000
            t3 = t2 + 6_000
            t4_en = t3 + 1_000
            t4_ex = t4_en + 2_000
            t5_en = t4_ex + 5_000
            t5_ex = t5_en + 2_000
            t6 = t5_ex + 3_000

            mux_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base, rdtsc_mid=tsc(mono_base)),
                rec_mux_req(
                    cpu=cpu,
                    tid=tid,
                    t5_send_exit=tsc(t5_ex),
                    dt3_epoll_ret=tsc(t5_ex) - tsc(t3),
                    dt4_recv_enter=tsc(t5_ex) - tsc(t4_en),
                    dt4_recv_exit=tsc(t5_ex) - tsc(t4_ex),
                    dt5_send_enter=tsc(t5_ex) - tsc(t5_en),
                    cli_ip=cli_ip,
                    srv_ip=srv_ip,
                    cli_port=cli_port,
                    srv_port=srv_port,
                    rx_bytes_end=req_len,
                    tx_bytes_end=resp_len,
                    rx_len=req_len,
                    tx_len=resp_len,
                    worker_id=0,
                    has_t3=True,
                ),
                rec_clock_sync(
                    flags=0,
                    cpu=cpu,
                    tid=tid,
                    rdtsc_lo=tsc(mono_base + 50_000_000),
                    mono_ns=mono_base + 50_000_000,
                    rdtsc_mid=tsc(mono_base + 50_000_000),
                ),
            ]
            write_ring_file(
                tdir / "mux_500_w0.ring",
                kind=join.SB_RING_MUX,
                pid=tgid,
                tid=tid,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="linux",
                records=mux_recs,
            )

            # Collapsed IRQ span [t4_ex+1000, t4_ex+2500] (dur=1500ns -> irq_preempt)
            # Collapsed NET_RX softirq span [t1+500, t1+2500] (dur=2000ns -> net_rx_softirq)
            # Collapsed non-NET_RX softirq span [t4_ex+3000, t4_ex+3800] (dur=800ns -> other_softirq)
            ebpf_recs = [
                rec_conn_isn(direction=0, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port, srv_port=srv_port, first_data_seq=1000),
                rec_conn_isn(direction=1, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port, srv_port=srv_port, first_data_seq=2000),
                rec_ebpf_pkt(
                    is_rx=True,
                    flags=join.SB_EBPF_FLAG_HAS_T1_SW,
                    cpu=cpu,
                    tid=tid,
                    t2_or_t6_mono_ns=t2,
                    t0_hwtstamp_ns=0,
                    t1_skb_tstamp_ns=t1,
                    cli_ip=cli_ip,
                    srv_ip=srv_ip,
                    cli_port=cli_port,
                    srv_port=srv_port,
                    tcp_seq=1000,
                    payload_len=req_len,
                ),
                rec_ebpf_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=cpu,
                    tid=tid,
                    t2_or_t6_mono_ns=t6,
                    t0_hwtstamp_ns=0,
                    t1_skb_tstamp_ns=0,
                    cli_ip=cli_ip,
                    srv_ip=srv_ip,
                    cli_port=cli_port,
                    srv_port=srv_port,
                    tcp_seq=2000,
                    payload_len=resp_len,
                ),
                rec_ebpf_sched(
                    subtype=join.SB_SCHED_SOFTIRQ_SPAN,
                    cpu=cpu,
                    tid=0,
                    mono_ns=t1 + 2500,
                    prev_pid=join.LINUX_NET_RX_SOFTIRQ,
                    next_pid=0,
                    prev_state=t1 + 500,
                ),
                rec_ebpf_sched(
                    subtype=join.SB_SCHED_IRQ_SPAN,
                    cpu=cpu,
                    tid=tid,
                    mono_ns=t4_ex + 2500,
                    prev_pid=42,
                    next_pid=0,
                    prev_state=t4_ex + 1000,
                ),
                rec_ebpf_sched(
                    subtype=join.SB_SCHED_SOFTIRQ_SPAN,
                    cpu=cpu,
                    tid=tid,
                    mono_ns=t4_ex + 3800,
                    prev_pid=1,  # TIMER_SOFTIRQ (non-NET_RX)
                    next_pid=0,
                    prev_state=t4_ex + 3000,
                ),
            ]
            write_ring_file(
                tdir / "ebpf_600.ring",
                kind=join.SB_RING_EBPF,
                pid=600,
                tid=600,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="mlx5_core",
                records=ebpf_recs,
            )

            py_report = join.join_trace(tdir, stack="linux", waterfalls_k=5)
            validate_report_schema(self, py_report)

            meta = py_report["metadata"]
            self.assertEqual(meta["matched_requests"], 1)
            self.assertEqual(meta["t1_sw_matched_count"], 1)
            self.assertEqual(meta["ebpf_bpf_dropped"], 42)
            self.assertEqual(
                meta["ebpf_records_by_type"],
                {"conn_isn": 2, "ebpf_rx": 1, "ebpf_tx": 1, "ebpf_sched": 3},
            )
            self.assertEqual(meta["ebpf_sched_by_subtype"]["irq_span"], 1)
            self.assertEqual(meta["ebpf_sched_by_subtype"]["softirq_span"], 2)

            wf = py_report["waterfalls"][0]
            # 1500 ns IRQ span + 800 ns non-NET_RX softirq span during app exec -> 2300 ns preempt_direct
            self.assertEqual(wf["buckets_ns"]["preempt_direct"], 2300)
            # 2000 ns NET_RX softirq span during T1->T2 -> part of stack_exec
            self.assertEqual(wf["stages_ns"]["t1_to_t2"], 4000)

            join_bin = _find_trace_tool("stackbench-trace-join")
            if join_bin is not None:
                out_json = tdir / "c_report.json"
                res = subprocess.run(
                    [join_bin, "--trace-dir", str(tdir), "--stack", "linux", "--out", str(out_json)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                c_report = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(c_report, py_report)

    def test_23_idle_state_span_and_c_parity(self) -> None:
        """Stage 2 SB_IDLE_STATE_SPAN wire layout, equivalence to ENTER/EXIT pairs, and C joiner parity."""
        self.assertEqual(join.REC_IDLE_EDGE_STRUCT.size, 64)
        sentinel_enter_ts = 0x1122334455667788
        packed = rec_idle_edge(
            layer=join.SB_IDLE_LAYER_DPDK_RX,
            state=join.SB_IDLE_STATE_SPAN,
            cpu=33,
            ts=sentinel_enter_ts + 1000,
            tid=1001,
            port_or_worker=0,
            queue_id=0,
            enter_ts=sentinel_enter_ts,
        )
        self.assertEqual(len(packed), 64)
        self.assertEqual(struct.unpack_from("<Q", packed, 32)[0], sentinel_enter_ts)

        mono_base = 10_000_000_000_000
        tsc_base = 50_000_000_000_000
        tsc_hz = 2_000_000_000  # 2 ticks/ns
        nic_base = 8_000_000_000_000

        def tsc(m: int) -> int:
            return tsc_base + (m - mono_base) * 2

        def nic(m: int) -> int:
            return nic_base + (m - mono_base)

        cli = ip4("10.0.0.2")
        srv = ip4("10.0.0.1")
        cport, sport = 41000, 2117
        cli_isn = 0x10000000
        srv_isn = 0x20000000

        r0_t0 = mono_base + 10_000_000
        r0_t1 = r0_t0 + 1_500
        r0_t3 = r0_t1 + 800
        r0_t4e = r0_t3 + 200
        r0_t4x = r0_t4e + 400
        r0_t5e = r0_t4x + 3_000
        r0_t5x = r0_t5e + 500
        r0_t6 = r0_t5x + 1_100
        # The mux worker wakes 300 ns into [t2, t3); a separate DPDK poller thread
        # (not run-to-completion) makes both idle layers drive notify_sync.
        r0_mux_idle_exit = r0_t1 + 300
        poll_tid = 2002

        r1_t0 = r0_t4x + 1_000
        r1_t1 = r1_t0 + 600
        r1_t3 = r0_t6 + 100
        r1_t4e = r0_t6 + 300
        r1_t4x = r1_t4e + 400
        r1_t5e = r1_t4x + 2_000
        r1_t5x = r1_t5e + 400
        r1_t6 = r1_t5x + 900

        def build_trace(tdir: Path, use_span: bool) -> None:
            tdir.mkdir(parents=True, exist_ok=True)
            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 100_000_000)

            rx_recs: list[bytes] = []
            tx_recs: list[bytes] = []
            mux_recs: list[bytes] = []

            for off in (0, 50_000_000, 100_000_000):
                m = mono_base + off
                rx_recs.append(
                    rec_clock_sync(
                        flags=join.SB_CLOCK_SYNC_HAS_NIC_CLK,
                        cpu=33,
                        tid=poll_tid,
                        rdtsc_lo=tsc(m) - 20,
                        mono_ns=m,
                        rdtsc_mid=tsc(m) + 20,
                        nic_clk_ticks=nic(m + 20),
                        rdtsc_hi=tsc(m) + 60,
                    )
                )
                mux_recs.append(
                    rec_clock_sync(
                        flags=0,
                        cpu=33,
                        tid=1001,
                        rdtsc_lo=tsc(m) - 10,
                        mono_ns=m,
                        rdtsc_mid=tsc(m) + 10,
                    )
                )

            rx_recs.append(
                rec_conn_isn(
                    direction=join.SB_CONN_ISN_CLI_SYN,
                    cpu=33,
                    tid=poll_tid,
                    ts=tsc(mono_base + 1_000),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    first_data_seq=cli_isn,
                )
            )
            tx_recs.append(
                rec_conn_isn(
                    direction=join.SB_CONN_ISN_SRV_SYNACK,
                    cpu=33,
                    tid=poll_tid,
                    ts=tsc(mono_base + 2_000),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    first_data_seq=srv_isn,
                )
            )

            if use_span:
                rx_recs.append(
                    rec_idle_edge(
                        layer=join.SB_IDLE_LAYER_DPDK_RX,
                        state=join.SB_IDLE_STATE_SPAN,
                        cpu=33,
                        ts=tsc(r0_t1),
                        tid=poll_tid,
                        port_or_worker=0,
                        queue_id=0,
                        enter_ts=tsc(r0_t0 - 500),
                    )
                )
                mux_recs.append(
                    rec_idle_edge(
                        layer=join.SB_IDLE_LAYER_MUX_EPOLL,
                        state=join.SB_IDLE_STATE_SPAN,
                        cpu=33,
                        ts=tsc(r0_mux_idle_exit),
                        tid=1001,
                        port_or_worker=0,
                        enter_ts=tsc(r0_t0 - 200),
                    )
                )
            else:
                rx_recs.append(
                    rec_idle_edge(
                        layer=join.SB_IDLE_LAYER_DPDK_RX,
                        state=join.SB_IDLE_STATE_ENTER,
                        cpu=33,
                        ts=tsc(r0_t0 - 500),
                        tid=poll_tid,
                        port_or_worker=0,
                        queue_id=0,
                    )
                )
                rx_recs.append(
                    rec_idle_edge(
                        layer=join.SB_IDLE_LAYER_DPDK_RX,
                        state=join.SB_IDLE_STATE_EXIT,
                        cpu=33,
                        ts=tsc(r0_t1),
                        tid=poll_tid,
                        port_or_worker=0,
                        queue_id=0,
                    )
                )
                mux_recs.append(
                    rec_idle_edge(
                        layer=join.SB_IDLE_LAYER_MUX_EPOLL,
                        state=join.SB_IDLE_STATE_ENTER,
                        cpu=33,
                        ts=tsc(r0_t0 - 200),
                        tid=1001,
                        port_or_worker=0,
                    )
                )
                mux_recs.append(
                    rec_idle_edge(
                        layer=join.SB_IDLE_LAYER_MUX_EPOLL,
                        state=join.SB_IDLE_STATE_EXIT,
                        cpu=33,
                        ts=tsc(r0_mux_idle_exit),
                        tid=1001,
                        port_or_worker=0,
                    )
                )

            # Request 0 (idle DPDK RX + idle mux epoll)
            rx_recs.append(
                rec_dpdk_pkt(
                    is_rx=True,
                    flags=join.SB_DPDK_FLAG_HAS_T0_HW,
                    cpu=33,
                    tid=poll_tid,
                    rdtsc=tsc(r0_t1),
                    t0_nic_raw=nic(r0_t0),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=cli_isn,
                    payload_len=64,
                )
            )
            tx_recs.append(
                rec_dpdk_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=33,
                    tid=poll_tid,
                    rdtsc=tsc(r0_t6),
                    t0_nic_raw=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=srv_isn,
                    payload_len=128,
                )
            )
            mux_recs.append(
                rec_mux_req(
                    cpu=33,
                    tid=1001,
                    t5_send_exit=tsc(r0_t5x),
                    dt3_epoll_ret=tsc(r0_t5x) - tsc(r0_t3),
                    dt4_recv_enter=tsc(r0_t5x) - tsc(r0_t4e),
                    dt4_recv_exit=tsc(r0_t5x) - tsc(r0_t4x),
                    dt5_send_enter=tsc(r0_t5x) - tsc(r0_t5e),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    rx_bytes_end=64,
                    tx_bytes_end=128,
                    rx_len=64,
                    tx_len=128,
                    worker_id=0,
                )
            )

            # Request 1 (busy worker -> non-zero queue + exec)
            rx_recs.append(
                rec_dpdk_pkt(
                    is_rx=True,
                    flags=join.SB_DPDK_FLAG_HAS_T0_HW,
                    cpu=33,
                    tid=poll_tid,
                    rdtsc=tsc(r1_t1),
                    t0_nic_raw=nic(r1_t0),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=cli_isn + 64,
                    payload_len=64,
                )
            )
            tx_recs.append(
                rec_dpdk_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=33,
                    tid=poll_tid,
                    rdtsc=tsc(r1_t6),
                    t0_nic_raw=0,
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    tcp_seq=srv_isn + 128,
                    payload_len=128,
                )
            )
            mux_recs.append(
                rec_mux_req(
                    cpu=33,
                    tid=1001,
                    t5_send_exit=tsc(r1_t5x),
                    dt3_epoll_ret=tsc(r1_t5x) - tsc(r1_t3),
                    dt4_recv_enter=tsc(r1_t5x) - tsc(r1_t4e),
                    dt4_recv_exit=tsc(r1_t5x) - tsc(r1_t4x),
                    dt5_send_enter=tsc(r1_t5x) - tsc(r1_t5e),
                    cli_ip=cli,
                    srv_ip=srv,
                    cli_port=cport,
                    srv_port=sport,
                    rx_bytes_end=128,
                    tx_bytes_end=256,
                    rx_len=64,
                    tx_len=128,
                    worker_id=0,
                )
            )

            write_ring_file(
                tdir / "dpdk_1001_rx_p0_q0.ring",
                kind=join.SB_RING_DPDK_RX,
                pid=1001,
                tid=poll_tid,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=True,
                driver_name="mlx5_pci",
                records=rx_recs,
                tsc_hz_hint=tsc_hz,
            )
            write_ring_file(
                tdir / "dpdk_1001_tx_p0_q0.ring",
                kind=join.SB_RING_DPDK_TX,
                pid=1001,
                tid=poll_tid,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=True,
                driver_name="mlx5_pci",
                records=tx_recs,
                tsc_hz_hint=tsc_hz,
            )
            write_ring_file(
                tdir / "mux_1001_w0.ring",
                kind=join.SB_RING_MUX,
                pid=1001,
                tid=1001,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="ntcp",
                records=mux_recs,
                tsc_hz_hint=tsc_hz,
            )

        # One SPAN per idle period yields the same intervals as its ENTER+EXIT pair,
        # per layer and key, and two back-to-back periods stay two intervals.
        def idle(layer: int, state: int, mono: int, enter_mono: int = 0) -> "join.IdleEdgeRec":
            return join.IdleEdgeRec(
                ring_idx=0, pid=1001, layer=layer, state=state, cpu=33, raw_ts=0,
                tid=1001, port_or_worker=0, queue_id=0, mono_ns=mono, enter_mono_ns=enter_mono,
            )

        periods = [(1_000, 2_000), (2_500, 4_000)]
        edge_recs = []
        span_recs = []
        for layer in (join.SB_IDLE_LAYER_DPDK_RX, join.SB_IDLE_LAYER_MUX_EPOLL):
            for lo, hi in periods:
                edge_recs.append(idle(layer, join.SB_IDLE_STATE_ENTER, lo))
                edge_recs.append(idle(layer, join.SB_IDLE_STATE_EXIT, hi))
                span_recs.append(idle(layer, join.SB_IDLE_STATE_SPAN, hi, lo))
        span_ivs = join.build_idle_intervals(span_recs)
        self.assertEqual(span_ivs, join.build_idle_intervals(edge_recs))
        self.assertEqual(
            span_ivs,
            ({(0, 0): periods}, {(1001, 0): periods}, {1001: periods}),
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            edge_dir = root / "edge"
            span_dir = root / "span"
            build_trace(edge_dir, use_span=False)
            build_trace(span_dir, use_span=True)

            edge_py_report = join.join_trace(edge_dir, stack="ntcp", waterfalls_k=10)
            span_py_report = join.join_trace(span_dir, stack="ntcp", waterfalls_k=10)
            validate_report_schema(self, span_py_report)
            # The mux ring holds one SPAN record where the edge trace holds ENTER+EXIT;
            # everything else, attribution included, is identical.
            self.assertEqual(span_py_report["metadata"]["mux_records_total"], 6 + CONN_ADDED[span_dir])
            self.assertEqual(edge_py_report["metadata"]["mux_records_total"], 7 + CONN_ADDED[edge_dir])
            edge_py_same = json.loads(json.dumps(edge_py_report))
            edge_py_same["metadata"]["mux_records_total"] = 6 + CONN_ADDED[span_dir]
            self.assertEqual(span_py_report, edge_py_same)

            # Both idle layers drive attribution: request 0's notify_sync is the
            # DPDK idle [t0, t1) 1500 + mux idle [t2, t2 + 300) 300 + [t3, t4_enter) 200;
            # the rest of [t2, t3) (500) and [t5_exit, t6) (1100) are queue. Dropping
            # the DPDK span would remove 1500 ns of notify_sync, dropping the mux span
            # would turn all 800 ns of [t2, t3) into notify_sync.
            self.assertEqual(span_py_report["metadata"]["matched_requests"], 2)
            wfs = sorted(span_py_report["waterfalls"], key=lambda w: w["request_id"])
            self.assertEqual(len(wfs), 2)
            self.assertEqual(
                wfs[0]["buckets_ns"],
                {"exec": 3900, "notify_sync": 2000, "queue": 1600, "preempt_direct": 0, "preempt_indirect": 0},
            )
            self.assertEqual(
                wfs[1]["buckets_ns"],
                {"exec": 2800, "notify_sync": 200, "queue": 4600, "preempt_direct": 0, "preempt_indirect": 0},
            )

            join_bin = _find_trace_tool("stackbench-trace-join")
            if join_bin is None:
                self.skipTest("stackbench-trace-join not found: C joiner parity not checked")
            for tdir, py_report in ((span_dir, span_py_report), (edge_dir, edge_py_report)):
                out_json = root / f"c_report_{tdir.name}.json"
                res = subprocess.run(
                    [join_bin, "--trace-dir", str(tdir), "--stack", "ntcp", "--out", str(out_json)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                c_report = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(c_report, py_report)

    def test_24_wide_bracket_clock_sync_dropped_and_c_parity(self) -> None:
        """A CLOCK_SYNC whose bracket an IRQ widened is not a calibration knot: no T6 < T5_enter clamp, C parity."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t24_") as tmp:
            tdir = Path(tmp)
            mono_base = 20_000_000_000
            tsc = lambda m: 2 * m  # tsc_hz_hint 2 GHz
            cli_ip = 0x0A000002
            srv_ip = 0x0A000001
            srv_port = 11211
            cli_port = 44000
            req_len = 64
            resp_len = 32
            tid = 501
            tgid = 500
            cpu = 4
            bad_m = mono_base + 100_000_000

            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 200_000_000)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps(
                    {
                        "driver_name": "mlx5_core",
                        "hw_rx_ts": False,
                        "sw_rx_ts": True,
                        "bpf_dropped": 0,
                        "mono_minus_realtime_ns": 0,
                        "phc_sync": [],
                    }
                ),
                encoding="utf-8",
            )

            # The request ends 1 us after the wide anchor's true read time.
            t1 = bad_m - 20_000
            t2 = t1 + 4_000
            t3 = t2 + 6_000
            t4_en = t3 + 1_000
            t4_ex = t4_en + 2_000
            t5_en = t4_ex + 5_000
            t5_ex = t5_en + 2_000
            t6 = t5_ex + 1_000

            mux_recs: list[bytes] = []
            for off in (0, 50_000_000, 100_000_000, 150_000_000, 200_000_000):
                m = mono_base + off
                if m == bad_m:
                    # An IRQ hit before clock_gettime: 23,000-cycle (11.5 us)
                    # bracket with mono_ns read 1,000 cycles before its end, so
                    # its midpoint sits 5.25 us before the true read time.
                    lo, mid = tsc(m) - 22_000, tsc(m) + 1_000
                else:
                    lo, mid = tsc(m) - 1_000, tsc(m) + 1_000
                mux_recs.append(rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=lo, mono_ns=m, rdtsc_mid=mid))
            mux_recs.append(
                rec_mux_req(
                    cpu=cpu,
                    tid=tid,
                    t5_send_exit=tsc(t5_ex),
                    dt3_epoll_ret=tsc(t5_ex) - tsc(t3),
                    dt4_recv_enter=tsc(t5_ex) - tsc(t4_en),
                    dt4_recv_exit=tsc(t5_ex) - tsc(t4_ex),
                    dt5_send_enter=tsc(t5_ex) - tsc(t5_en),
                    cli_ip=cli_ip,
                    srv_ip=srv_ip,
                    cli_port=cli_port,
                    srv_port=srv_port,
                    rx_bytes_end=req_len,
                    tx_bytes_end=resp_len,
                    rx_len=req_len,
                    tx_len=resp_len,
                    worker_id=0,
                    has_t3=True,
                )
            )
            write_ring_file(
                tdir / "mux_500_w0.ring",
                kind=join.SB_RING_MUX,
                pid=tgid,
                tid=tid,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="linux",
                records=mux_recs,
            )

            ebpf_recs = [
                rec_conn_isn(direction=0, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port, srv_port=srv_port, first_data_seq=1000),
                rec_conn_isn(direction=1, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port, srv_port=srv_port, first_data_seq=2000),
                rec_ebpf_pkt(
                    is_rx=True,
                    flags=join.SB_EBPF_FLAG_HAS_T1_SW,
                    cpu=cpu,
                    tid=tid,
                    t2_or_t6_mono_ns=t2,
                    t0_hwtstamp_ns=0,
                    t1_skb_tstamp_ns=t1,
                    cli_ip=cli_ip,
                    srv_ip=srv_ip,
                    cli_port=cli_port,
                    srv_port=srv_port,
                    tcp_seq=1000,
                    payload_len=req_len,
                ),
                rec_ebpf_pkt(
                    is_rx=False,
                    flags=0,
                    cpu=cpu,
                    tid=tid,
                    t2_or_t6_mono_ns=t6,
                    t0_hwtstamp_ns=0,
                    t1_skb_tstamp_ns=0,
                    cli_ip=cli_ip,
                    srv_ip=srv_ip,
                    cli_port=cli_port,
                    srv_port=srv_port,
                    tcp_seq=2000,
                    payload_len=resp_len,
                ),
            ]
            write_ring_file(
                tdir / "ebpf_600.ring",
                kind=join.SB_RING_EBPF,
                pid=600,
                tid=600,
                port_or_worker=0,
                queue_id=0,
                hw_rx_ts=False,
                driver_name="mlx5_core",
                records=ebpf_recs,
            )

            py_report = join.join_trace(tdir, stack="linux", waterfalls_k=5)
            validate_report_schema(self, py_report)

            meta = py_report["metadata"]
            self.assertEqual(meta["matched_requests"], 1)
            # Median bracket 2,000 cycles -> limit max(4,000, 2,000 + 2,000) = 4,000.
            self.assertEqual(meta["clock_sync_dropped_wide"], 1)
            self.assertEqual(meta["monotonic_clamp_count"], 0)
            self.assertEqual(meta["monotonic_clamps_by_stage"], {})
            self.assertEqual(
                py_report["waterfalls"][0]["stages_ns"],
                {
                    "total": 21_000,
                    "t1_to_t2": 4_000,
                    "t2_to_t3": 6_000,
                    "t3_to_t4_enter": 1_000,
                    "t4_enter_to_t4_exit": 2_000,
                    "t4_exit_to_t5_enter": 5_000,
                    "t5_enter_to_t5_exit": 2_000,
                    "t5_enter_to_t6": 3_000,
                    "t5_exit_to_t6": 1_000,
                },
            )

            join_bin = _find_trace_tool("stackbench-trace-join")
            if join_bin is None:
                self.skipTest("stackbench-trace-join not found: C joiner parity not checked")
            out_json = tdir / "c_report.json"
            res = subprocess.run(
                [join_bin, "--trace-dir", str(tdir), "--stack", "linux", "--out", str(out_json)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            c_report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(c_report, py_report)

    def test_25_ktrace_tsc_ring_and_c_parity(self) -> None:
        """An in-kernel tracer ring (SB_RING_KTRACE, SB_RING_CLOCK_TSC): RX/TX records and irq/softirq
        spans stamped with rdtsc, mapped with the CLOCK_SYNC anchors; T1 a TSC value (SB_EBPF_FLAG_T1_TSC,
        netstamp off). It attributes like test_22's eBPF records, with exact C-vs-Python parity; the same
        ring without the TSC clock domain does not."""
        mono_base = 20_000_000_000
        tsc = lambda m: 2 * m
        cli_ip, srv_ip, srv_port, cli_port = 0x0A000002, 0x0A000001, 11211, 44000
        req_len, resp_len, tid, tgid, cpu = 64, 32, 501, 500, 4
        t1 = mono_base + 1_000_000
        t2 = t1 + 4_000
        t3 = t2 + 6_000
        t4_en = t3 + 1_000
        t4_ex = t4_en + 2_000
        t5_en = t4_ex + 5_000
        t5_ex = t5_en + 2_000
        t6 = t5_ex + 3_000

        def build(tdir: Path, clock_domain: int) -> None:
            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 50_000_000)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps({"driver_name": "mlx5_core", "hw_rx_ts": False, "sw_rx_ts": False,
                            "mono_minus_realtime_ns": 0, "phc_sync": [], "ktrace": {"windows": 1, "dropped": 3}}),
                encoding="utf-8",
            )
            write_ring_file(
                tdir / "mux_500_w0.ring", kind=join.SB_RING_MUX, pid=tgid, tid=tid, port_or_worker=0,
                queue_id=0, hw_rx_ts=False, driver_name="linux",
                records=[
                    rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base,
                                   rdtsc_mid=tsc(mono_base)),
                    rec_mux_req(cpu=cpu, tid=tid, t5_send_exit=tsc(t5_ex), dt3_epoll_ret=tsc(t5_ex) - tsc(t3),
                                dt4_recv_enter=tsc(t5_ex) - tsc(t4_en), dt4_recv_exit=tsc(t5_ex) - tsc(t4_ex),
                                dt5_send_enter=tsc(t5_ex) - tsc(t5_en), cli_ip=cli_ip, srv_ip=srv_ip,
                                cli_port=cli_port, srv_port=srv_port, rx_bytes_end=req_len, tx_bytes_end=resp_len,
                                rx_len=req_len, tx_len=resp_len, worker_id=0),
                    rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(mono_base + 50_000_000),
                                   mono_ns=mono_base + 50_000_000, rdtsc_mid=tsc(mono_base + 50_000_000)),
                ],
            )
            # The eBPF collector keeps the per-connection ISN tracepoint (and the sched probes).
            write_ring_file(
                tdir / "ebpf_600.ring", kind=join.SB_RING_EBPF, pid=600, tid=600, port_or_worker=0, queue_id=0,
                hw_rx_ts=False, driver_name="mlx5_core",
                records=[
                    rec_conn_isn(direction=0, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip,
                                 cli_port=cli_port, srv_port=srv_port, first_data_seq=1000),
                    rec_conn_isn(direction=1, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip,
                                 cli_port=cli_port, srv_port=srv_port, first_data_seq=2000),
                ],
            )
            rx_flags, t1_raw = join.SB_EBPF_FLAG_HAS_T1_SW | join.SB_EBPF_FLAG_T1_TSC, tsc(t1)
            write_ring_file(
                tdir / "ktrace_600.ring", kind=join.SB_RING_KTRACE, pid=600, tid=600, port_or_worker=0,
                queue_id=0, hw_rx_ts=False, driver_name="mlx5_core", dropped=3, clock_domain=clock_domain,
                records=[
                    rec_clock_sync(flags=0, cpu=8, tid=600, rdtsc_lo=tsc(mono_base + 1_000),
                                   mono_ns=mono_base + 1_000, rdtsc_mid=tsc(mono_base + 1_000)),
                    rec_ebpf_pkt(is_rx=True, flags=rx_flags, cpu=cpu, tid=0, t2_or_t6_mono_ns=tsc(t2),
                                 t0_hwtstamp_ns=0, t1_skb_tstamp_ns=t1_raw, cli_ip=cli_ip, srv_ip=srv_ip,
                                 cli_port=cli_port, srv_port=srv_port, tcp_seq=1000, payload_len=req_len),
                    rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=tid, t2_or_t6_mono_ns=tsc(t6),
                                 t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli_ip, srv_ip=srv_ip,
                                 cli_port=cli_port, srv_port=srv_port, tcp_seq=2000, payload_len=resp_len),
                    rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_SPAN, cpu=cpu, tid=0, mono_ns=tsc(t1 + 2500),
                                   prev_pid=join.LINUX_NET_RX_SOFTIRQ, prev_state=tsc(t1 + 500)),
                    rec_ebpf_sched(subtype=join.SB_SCHED_IRQ_SPAN, cpu=cpu, tid=0, mono_ns=tsc(t4_ex + 2500),
                                   prev_pid=42, prev_state=tsc(t4_ex + 1000)),
                    rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_SPAN, cpu=cpu, tid=0, mono_ns=tsc(t4_ex + 3800),
                                   prev_pid=1, prev_state=tsc(t4_ex + 3000)),
                    rec_clock_sync(flags=0, cpu=8, tid=600, rdtsc_lo=tsc(mono_base + 49_000_000),
                                   mono_ns=mono_base + 49_000_000, rdtsc_mid=tsc(mono_base + 49_000_000)),
                ],
            )

        join_bin = _find_trace_tool("stackbench-trace-join")
        with tempfile.TemporaryDirectory(prefix="sb_trace_t25_") as tmp:
            tdir = Path(tmp)
            build(tdir, join.SB_RING_CLOCK_TSC)
            py_report = join.join_trace(tdir, stack="linux", waterfalls_k=5)
            validate_report_schema(self, py_report)
            meta = py_report["metadata"]
            self.assertEqual(meta["matched_requests"], 1)
            self.assertEqual(meta["t1_sw_matched_count"], 1)
            self.assertEqual(meta["monotonic_clamp_count"], 0)
            self.assertEqual(meta["ktrace_ring_count"], 1)
            self.assertEqual(meta["ktrace_records_dropped"], 3)
            self.assertEqual(meta["ktrace_records_by_type"],
                             {"clock_sync": 2, "rx": 1, "tx": 1, "irq_span": 1, "softirq_span": 2})
            self.assertEqual(meta["ebpf_records_by_type"],
                             {"conn_isn": 2, "ebpf_rx": 0, "ebpf_tx": 0, "ebpf_sched": 0})
            wf = py_report["waterfalls"][0]
            self.assertEqual(wf["total_ns"], t6 - t1)
            self.assertEqual(wf["stages_ns"]["t1_to_t2"], 4000)
            self.assertEqual(wf["stages_ns"]["t5_exit_to_t6"], 3000)
            # 1500 ns irq span + 800 ns TIMER softirq span during app exec, as test_22.
            self.assertEqual(wf["buckets_ns"]["preempt_direct"], 2300)

            if join_bin is not None:
                out_json = tdir / "c_report.json"
                res = subprocess.run(
                    [join_bin, "--trace-dir", str(tdir), "--stack", "linux", "--out", str(out_json)],
                    capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(json.loads(out_json.read_text(encoding="utf-8")), py_report)

        # Negative control: the same records read as CLOCK_MONOTONIC ns are not the request.
        with tempfile.TemporaryDirectory(prefix="sb_trace_t25n_") as tmp:
            tdir = Path(tmp)
            build(tdir, join.SB_RING_CLOCK_MONO_NS)
            report = join.join_trace(tdir, stack="linux", waterfalls_k=5)
            totals = [wf["total_ns"] for wf in report["waterfalls"]]
            self.assertNotIn(t6 - t1, totals)
        if join_bin is None:
            self.skipTest("stackbench-trace-join not found: C joiner parity not checked")

    def test_26_collector_ktrace_without_device_fails_loud(self) -> None:
        """--ktrace tsc on a kernel without /dev/sb_ktrace exits 1 naming the device, before anything
        else; --ktrace netstamp (not offered) is a usage error."""
        collector = _find_trace_tool("stackbench-ebpf-trace")
        if collector is None:
            self.skipTest("stackbench-ebpf-trace not found")
        if os.path.exists("/dev/sb_ktrace"):
            self.skipTest("/dev/sb_ktrace exists on this host")
        with tempfile.TemporaryDirectory(prefix="sb_trace_t26_") as tmp:
            base = [collector, "--trace-dir", tmp, "--mode", "linux", "--ktrace"]
            res = subprocess.run([*base, "tsc"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("--ktrace: /dev/sb_ktrace: No such file or directory", res.stderr)
            self.assertEqual(os.listdir(tmp), [])
            res = subprocess.run([*base, "netstamp"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("Invalid --ktrace: netstamp", res.stderr)
            # afpacket (gVisor) takes the in-kernel tracer too; dpdk has no kernel datapath to trace.
            res = subprocess.run([collector, "--trace-dir", tmp, "--mode", "afpacket", "--ktrace", "tsc"],
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("--ktrace: /dev/sb_ktrace: No such file or directory", res.stderr)
            res = subprocess.run([collector, "--trace-dir", tmp, "--mode", "dpdk", "--ktrace", "tsc"],
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("--ktrace needs --mode linux or --mode afpacket", res.stderr)
            self.assertEqual(os.listdir(tmp), [])

    def test_27_ktrace_afpacket_netif_rx_and_c_parity(self) -> None:
        """afpacket (gVisor) under --ktrace with SB_KTRACE_F_NETIF_RX: the ktrace ring has the RX record
        from netif_receive_skb (T1 the netstamp rdtsc in skb->tstamp, T2 rdtsc: one clock), the TX record
        and the irq/softirq spans; the eBPF ring keeps only the ISNs. It attributes like test_5i, with
        exact C-vs-Python parity and no clamp. Negative controls, in both joiners: RX or TX records from
        both sources fail; afpacket without SB_KTRACE_F_NETIF_RX (or a collector without ktrace_flags)
        fails, and so does the bit outside afpacket mode; a T1 read as ns (no SB_EBPF_FLAG_T1_TSC) is no
        T1; a TSC T1 after its TSC T2 is a counted clamp."""
        mono_base = 97_000_000_000
        mono_end = mono_base + 50_000_000
        tsc = lambda m: 2 * m
        cli, srv = ip4("10.97.0.2"), ip4("10.97.0.1")
        cport, sport = 57200, 2117
        cli_isn, srv_isn = 300_000, 400_000
        gvisor_pid, worker_tid, go_tx_tid, cpu = 8100, 8102, 8110, 3
        t1 = mono_base + 5_000_000
        t2 = t1 + 500
        t3 = t2 + 2_000
        t4e = t3 + 150
        t4x = t4e + 600
        t5e = t4x + 2_500
        t5x = t5e + 500
        t6 = t5x + 400
        rx_flags = join.SB_EBPF_FLAG_HAS_T1_SW | join.SB_EBPF_FLAG_T1_TSC
        netif_flags = join.SB_KTRACE_F_RX_TSC | join.SB_KTRACE_F_NETIF_RX

        def build(tdir: Path, *, flags: int = rx_flags, t1_raw: int = tsc(t1), dup: str = "",
                  mode: str = "afpacket", ktrace_flags: int | None = netif_flags) -> None:
            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            meta = {"mode": mode, "pid": 8900, "iface": "enp3s0f0", "driver_name": "iavf", "hw_rx_ts": False,
                    "sw_rx_ts": False, "mono_minus_realtime_ns": 0, "phc_sync": [],
                    "ktrace": {"windows": 1, "dropped": 0}}
            if ktrace_flags is not None:
                meta["ktrace_flags"] = ktrace_flags
            (tdir / "ebpf_meta.json").write_text(json.dumps(meta), encoding="utf-8")
            pkt = dict(cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, t0_hwtstamp_ns=0)
            ebpf_recs = [
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli,
                             srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=go_tx_tid, ts=mono_base + 200,
                             cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
            ]
            tx = dict(is_rx=False, flags=0, cpu=cpu, tid=go_tx_tid, t1_skb_tstamp_ns=0, tcp_seq=srv_isn,
                      payload_len=80, **pkt)
            if dup == "rx":
                ebpf_recs.append(rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0,
                                              t2_or_t6_mono_ns=t2, t1_skb_tstamp_ns=t1, tcp_seq=cli_isn,
                                              payload_len=64, **pkt))
            if dup == "tx":
                ebpf_recs.append(rec_ebpf_pkt(t2_or_t6_mono_ns=t6, **tx))
            kt_recs = [
                rec_clock_sync(flags=0, cpu=8, tid=8900, rdtsc_lo=tsc(mono_base + 1_000), mono_ns=mono_base + 1_000,
                               rdtsc_mid=tsc(mono_base + 1_000)),
                # Own NET_RX_SOFTIRQ wraps [t1 - 200, t2 + 600): own delivery up to t3, as test_5i.
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_SPAN, cpu=cpu, tid=0, mono_ns=tsc(t2 + 600),
                               prev_pid=join.LINUX_NET_RX_SOFTIRQ, prev_state=tsc(t1 - 200)),
                # The netif_receive_skb RX record: no socket, so tid 0 as the eBPF probe's.
                rec_ebpf_pkt(is_rx=True, flags=flags, cpu=cpu, tid=0, t2_or_t6_mono_ns=tsc(t2),
                             t1_skb_tstamp_ns=t1_raw, tcp_seq=cli_isn, payload_len=64, **pkt),
                # A second NET_RX_SOFTIRQ during [T4_exit, T5_enter) (800 ns) is preempt_direct.
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_SPAN, cpu=cpu, tid=worker_tid, mono_ns=tsc(t4x + 1_100),
                               prev_pid=join.LINUX_NET_RX_SOFTIRQ, prev_state=tsc(t4x + 300)),
                rec_ebpf_pkt(t2_or_t6_mono_ns=tsc(t6), **tx),
                rec_clock_sync(flags=0, cpu=8, tid=8900, rdtsc_lo=tsc(mono_end - 1_000), mono_ns=mono_end - 1_000,
                               rdtsc_mid=tsc(mono_end - 1_000)),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base,
                               rdtsc_mid=tsc(mono_base)),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=cpu,
                              ts=tsc(t1 - 3_000), tid=worker_tid, port_or_worker=0),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=cpu,
                              ts=tsc(t3), tid=worker_tid, port_or_worker=0),
                rec_mux_req(cpu=cpu, tid=worker_tid, t5_send_exit=tsc(t5x), dt3_epoll_ret=tsc(t5x) - tsc(t3),
                            dt4_recv_enter=tsc(t5x) - tsc(t4e), dt4_recv_exit=tsc(t5x) - tsc(t4x),
                            dt5_send_enter=tsc(t5x) - tsc(t5e), cli_ip=cli, srv_ip=srv, cli_port=cport,
                            srv_port=sport, rx_bytes_end=64, tx_bytes_end=80, rx_len=64, tx_len=80,
                            worker_id=0, has_t3=True),
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end,
                               rdtsc_mid=tsc(mono_end)),
            ]
            write_ring_file(tdir / "ebpf_8900.ring", kind=join.SB_RING_EBPF, pid=8900, tid=8900, port_or_worker=0,
                            queue_id=0, hw_rx_ts=False, driver_name="iavf", records=ebpf_recs)
            write_ring_file(tdir / "ktrace_8900.ring", kind=join.SB_RING_KTRACE, pid=8900, tid=8900,
                            port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="iavf",
                            clock_domain=join.SB_RING_CLOCK_TSC, records=kt_recs)
            write_ring_file(tdir / "mux_8100_w0.ring", kind=join.SB_RING_MUX, pid=gvisor_pid, tid=worker_tid,
                            port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="gvisor", records=mux_recs)

        join_bin = _find_trace_tool("stackbench-trace-join")

        def c_join(tdir: Path) -> subprocess.CompletedProcess:
            return subprocess.run([join_bin, "--trace-dir", str(tdir), "--stack", "gvisor",
                                   "--out", str(tdir / "c_report.json")], capture_output=True, text=True)

        def assert_parity(tdir: Path, py_report: dict) -> None:
            if join_bin is None:
                return
            res = c_join(tdir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads((tdir / "c_report.json").read_text(encoding="utf-8")), py_report)

        def assert_both_fail(tdir: Path, message: str) -> None:
            with self.assertRaises(ValueError) as cm:
                join.join_trace(tdir, stack="gvisor", waterfalls_k=5)
            self.assertIn(message, str(cm.exception))
            if join_bin is not None:
                res = c_join(tdir)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(message, res.stderr)

        with tempfile.TemporaryDirectory(prefix="sb_trace_t27_") as tmp:
            tdir = Path(tmp)
            build(tdir)
            report = join.join_trace(tdir, stack="gvisor", waterfalls_k=5)
            validate_report_schema(self, report)
            meta = report["metadata"]
            self.assertEqual(meta["matched_requests"], 1)
            self.assertEqual(meta["unmatched_mux_requests"], 0)
            self.assertEqual(meta["conservation_max_err_ns"], 0)
            self.assertEqual(meta["monotonic_clamp_count"], 0)
            self.assertEqual(meta["monotonic_clamps_by_stage"], {})
            self.assertEqual(meta["t1_sw_matched_count"], 1)
            self.assertEqual(meta["ktrace_records_by_type"],
                             {"clock_sync": 2, "rx": 1, "tx": 1, "irq_span": 0, "softirq_span": 2})
            self.assertEqual(meta["ebpf_records_by_type"],
                             {"conn_isn": 2, "ebpf_rx": 0, "ebpf_tx": 0, "ebpf_sched": 0})
            wf = report["waterfalls"][0]
            self.assertEqual(wf["total_ns"], t6 - t1)
            self.assertEqual(wf["stages_ns"]["t1_to_t2"], t2 - t1)
            self.assertEqual(wf["buckets_ns"]["preempt_direct"], 800)
            self.assertEqual(wf["buckets_ns"]["preempt_indirect"], 0)
            self.assertEqual(wf["buckets_ns"]["exec"], (t2 - t1) + (t5x - t4e) - 800)
            self.assertEqual(wf["buckets_ns"]["notify_sync"], t4e - t2)
            self.assertEqual(wf["buckets_ns"]["queue"], t6 - t5x)
            self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)
            assert_parity(tdir, report)

        # The tracer's TSC T1 without SB_EBPF_FLAG_T1_TSC (read as ns) is no T1.
        with tempfile.TemporaryDirectory(prefix="sb_trace_t27n_") as tmp:
            tdir = Path(tmp)
            build(tdir, flags=join.SB_EBPF_FLAG_HAS_T1_SW)
            report = join.join_trace(tdir, stack="gvisor", waterfalls_k=5)
            self.assertEqual(report["metadata"]["t1_sw_matched_count"], 0)
            self.assertEqual(report["waterfalls"][0]["total_ns"], t6 - t2)
            assert_parity(tdir, report)

        # A TSC T1 after its TSC T2 is a counted clamp, not silently moved.
        with tempfile.TemporaryDirectory(prefix="sb_trace_t27c_") as tmp:
            tdir = Path(tmp)
            build(tdir, t1_raw=tsc(t2 + 100))
            report = join.join_trace(tdir, stack="gvisor", waterfalls_k=5)
            self.assertEqual(report["metadata"]["monotonic_clamps_by_stage"], {"t2_lt_t1": 1})
            self.assertEqual(report["waterfalls"][0]["total_ns"], t6 - (t2 + 100))
            assert_parity(tdir, report)

        # One record kind from both sources fails both joiners.
        for dup in ("rx", "tx"):
            with tempfile.TemporaryDirectory(prefix=f"sb_trace_t27{dup}_") as tmp:
                tdir = Path(tmp)
                build(tdir, dup=dup)
                assert_both_fail(tdir, f"{dup.upper()} records from both the eBPF collector (1) and the "
                                       f"in-kernel tracer (1)")

        # The mode bit: afpacket needs SB_KTRACE_F_NETIF_RX (a collector without ktrace_flags set
        # SB_KTRACE_F_RX_TSC alone); outside afpacket the bit doubles every kernel RX record.
        for mode, kt_flags, message in (
            ("afpacket", join.SB_KTRACE_F_RX_TSC, "afpacket mode with the in-kernel tracer but without "
                                                  "SB_KTRACE_F_NETIF_RX (ktrace_flags 0x1)"),
            ("afpacket", None, "afpacket mode with the in-kernel tracer but without "
                               "SB_KTRACE_F_NETIF_RX (ktrace_flags 0x1)"),
            ("linux", netif_flags, "SB_KTRACE_F_NETIF_RX outside afpacket mode (ktrace_flags 0x3)"),
        ):
            with tempfile.TemporaryDirectory(prefix="sb_trace_t27m_") as tmp:
                tdir = Path(tmp)
                build(tdir, mode=mode, ktrace_flags=kt_flags)
                assert_both_fail(tdir, message)
        if join_bin is None:
            self.skipTest("stackbench-trace-join not found: C joiner parity not checked")

    def assert_k2_ring_versions(self, tdir: Path, mux_ring: str) -> None:
        """K2 keeps the kernel rings at version 1 (ktrace, eBPF) and writes the socket-mux ring in the
        format of the run: version 2 under CompactRingTest."""
        version = lambda name: struct.unpack_from("<II", (tdir / name).read_bytes())[1]
        self.assertEqual(version("ktrace_600.ring"), join.SB_RING_VERSION)
        self.assertEqual(version("ebpf_600.ring"), join.SB_RING_VERSION)
        self.assertEqual(version(mux_ring), join.SB_RING_VERSION_COMPACT if COMPACT_RINGS else join.SB_RING_VERSION)

    def test_28_linux_k2_mixed_rings_and_c_parity(self) -> None:
        """Linux K2: the in-kernel tracer ring (version 1, TSC: RX/TX, irq/softirq spans), the eBPF ring
        (version 1, ns: the ISNs and sched_switch) and the socket-mux ring (version 2 under
        CompactRingTest) join into one request with no clamp and exact C-vs-Python parity. A sched_switch
        to another tgid during app exec adds its 600 ns to test_25's 2300 ns preempt_direct; without the
        eBPF sched records (negative control) it does not."""
        mono_base = 21_000_000_000
        mono_end = mono_base + 50_000_000
        tsc = lambda m: 2 * m
        cli_ip, srv_ip, srv_port, cli_port = 0x0A000002, 0x0A000001, 11211, 44100
        req_len, resp_len, tid, tgid, cpu, ext_tid = 64, 32, 501, 500, 4, 9999
        t1 = mono_base + 1_000_000
        t2 = t1 + 4_000
        t3 = t2 + 6_000
        t4_en = t3 + 1_000
        t4_ex = t4_en + 2_000
        t5_en = t4_ex + 5_000
        t5_ex = t5_en + 2_000
        t6 = t5_ex + 3_000

        def build(tdir: Path, *, sched: bool = True) -> None:
            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(
                json.dumps({"mode": "linux", "driver_name": "mlx5_core", "hw_rx_ts": False, "sw_rx_ts": False,
                            "mono_minus_realtime_ns": 0, "phc_sync": [], "ktrace": {"windows": 1, "dropped": 0},
                            "ktrace_flags": join.SB_KTRACE_F_RX_TSC}),
                encoding="utf-8",
            )
            write_ring_file(
                tdir / "mux_500_w0.ring", kind=join.SB_RING_MUX, pid=tgid, tid=tid, port_or_worker=0,
                queue_id=0, hw_rx_ts=False, driver_name="linux",
                records=[
                    rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base,
                                   rdtsc_mid=tsc(mono_base)),
                    rec_mux_req(cpu=cpu, tid=tid, t5_send_exit=tsc(t5_ex), dt3_epoll_ret=tsc(t5_ex) - tsc(t3),
                                dt4_recv_enter=tsc(t5_ex) - tsc(t4_en), dt4_recv_exit=tsc(t5_ex) - tsc(t4_ex),
                                dt5_send_enter=tsc(t5_ex) - tsc(t5_en), cli_ip=cli_ip, srv_ip=srv_ip,
                                cli_port=cli_port, srv_port=srv_port, rx_bytes_end=req_len, tx_bytes_end=resp_len,
                                rx_len=req_len, tx_len=resp_len, worker_id=0, has_t3=True),
                    rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end,
                                   rdtsc_mid=tsc(mono_end)),
                ],
            )
            ebpf_recs = [
                rec_conn_isn(direction=0, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip,
                             cli_port=cli_port, srv_port=srv_port, first_data_seq=1000),
                rec_conn_isn(direction=1, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip,
                             cli_port=cli_port, srv_port=srv_port, first_data_seq=2000),
            ]
            if sched:
                # Worker (tgid 500) preempted by a runnable task of another tgid for 600 ns of app exec.
                ebpf_recs += [
                    rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=tid, mono_ns=t4_ex + 4_000,
                                   prev_pid=tid, next_pid=ext_tid, prev_state=0, prev_tgid=tgid, next_tgid=ext_tid),
                    rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=ext_tid, mono_ns=t4_ex + 4_600,
                                   prev_pid=ext_tid, next_pid=tid, prev_state=0, prev_tgid=ext_tid, next_tgid=tgid),
                ]
            write_ring_file(
                tdir / "ebpf_600.ring", kind=join.SB_RING_EBPF, pid=600, tid=600, port_or_worker=0, queue_id=0,
                hw_rx_ts=False, driver_name="mlx5_core", records=ebpf_recs,
            )
            rx_flags = join.SB_EBPF_FLAG_HAS_T1_SW | join.SB_EBPF_FLAG_T1_TSC
            write_ring_file(
                tdir / "ktrace_600.ring", kind=join.SB_RING_KTRACE, pid=600, tid=600, port_or_worker=0,
                queue_id=0, hw_rx_ts=False, driver_name="mlx5_core", clock_domain=join.SB_RING_CLOCK_TSC,
                records=[
                    rec_clock_sync(flags=0, cpu=8, tid=600, rdtsc_lo=tsc(mono_base + 1_000),
                                   mono_ns=mono_base + 1_000, rdtsc_mid=tsc(mono_base + 1_000)),
                    rec_ebpf_pkt(is_rx=True, flags=rx_flags, cpu=cpu, tid=0, t2_or_t6_mono_ns=tsc(t2),
                                 t0_hwtstamp_ns=0, t1_skb_tstamp_ns=tsc(t1), cli_ip=cli_ip, srv_ip=srv_ip,
                                 cli_port=cli_port, srv_port=srv_port, tcp_seq=1000, payload_len=req_len),
                    rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=tid, t2_or_t6_mono_ns=tsc(t6),
                                 t0_hwtstamp_ns=0, t1_skb_tstamp_ns=0, cli_ip=cli_ip, srv_ip=srv_ip,
                                 cli_port=cli_port, srv_port=srv_port, tcp_seq=2000, payload_len=resp_len),
                    rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_SPAN, cpu=cpu, tid=0, mono_ns=tsc(t1 + 2500),
                                   prev_pid=join.LINUX_NET_RX_SOFTIRQ, prev_state=tsc(t1 + 500)),
                    rec_ebpf_sched(subtype=join.SB_SCHED_IRQ_SPAN, cpu=cpu, tid=0, mono_ns=tsc(t4_ex + 2500),
                                   prev_pid=42, prev_state=tsc(t4_ex + 1000)),
                    rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_SPAN, cpu=cpu, tid=0, mono_ns=tsc(t4_ex + 3800),
                                   prev_pid=1, prev_state=tsc(t4_ex + 3000)),
                    rec_clock_sync(flags=0, cpu=8, tid=600, rdtsc_lo=tsc(mono_end - 1_000),
                                   mono_ns=mono_end - 1_000, rdtsc_mid=tsc(mono_end - 1_000)),
                ],
            )

        join_bin = _find_trace_tool("stackbench-trace-join")
        for sched, preempt in ((True, 2300 + 600), (False, 2300)):
            with tempfile.TemporaryDirectory(prefix="sb_trace_t28_") as tmp:
                tdir = Path(tmp)
                build(tdir, sched=sched)
                self.assert_k2_ring_versions(tdir, "mux_500_w0.ring")
                report = join.join_trace(tdir, stack="linux", waterfalls_k=5)
                validate_report_schema(self, report)
                meta = report["metadata"]
                self.assertEqual(meta["matched_requests"], 1)
                self.assertEqual(meta["unmatched_mux_requests"], 0)
                self.assertEqual(meta["conservation_max_err_ns"], 0)
                self.assertEqual(meta["monotonic_clamp_count"], 0)
                self.assertEqual(meta["monotonic_clamps_by_stage"], {})
                self.assertEqual(meta["t1_sw_matched_count"], 1)
                self.assertEqual(meta["ktrace_records_by_type"],
                                 {"clock_sync": 2, "rx": 1, "tx": 1, "irq_span": 1, "softirq_span": 2})
                self.assertEqual(meta["ebpf_records_by_type"],
                                 {"conn_isn": 2, "ebpf_rx": 0, "ebpf_tx": 0, "ebpf_sched": 2 if sched else 0})
                wf = report["waterfalls"][0]
                self.assertEqual(wf["total_ns"], t6 - t1)
                self.assertEqual(wf["stages_ns"]["t1_to_t2"], t2 - t1)
                self.assertEqual(wf["stages_ns"]["t5_exit_to_t6"], t6 - t5_ex)
                self.assertEqual(wf["buckets_ns"]["preempt_direct"], preempt)
                self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)
                if join_bin is not None:
                    res = subprocess.run([join_bin, "--trace-dir", str(tdir), "--stack", "linux",
                                          "--out", str(tdir / "c_report.json")], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(json.loads((tdir / "c_report.json").read_text(encoding="utf-8")), report)
        if join_bin is None:
            self.skipTest("stackbench-trace-join not found: C joiner parity not checked")

    def test_29_afpacket_k2_mixed_rings_and_c_parity(self) -> None:
        """gVisor afpacket K2: the in-kernel tracer ring (version 1, TSC, SB_KTRACE_F_NETIF_RX: the
        netif_receive_skb RX record, TX, softirq spans), the eBPF ring (version 1, ns: the ISNs and
        sched_switch) and the socket-mux ring (version 2 under CompactRingTest) join as test_27, with no
        clamp and exact C-vs-Python parity. A sched_switch to another tgid during app exec adds its 500 ns
        to test_27's 800 ns preempt_direct; one to a thread of the same tgid (a Go M thread) adds
        nothing; without the eBPF sched records (negative control) it stays 800 ns."""
        mono_base = 98_000_000_000
        mono_end = mono_base + 50_000_000
        tsc = lambda m: 2 * m
        cli, srv = ip4("10.98.0.2"), ip4("10.98.0.1")
        cport, sport = 57300, 2117
        cli_isn, srv_isn = 310_000, 410_000
        gvisor_pid, worker_tid, go_tx_tid, ext_tid, cpu = 8100, 8102, 8110, 9999, 3
        t1 = mono_base + 5_000_000
        t2 = t1 + 500
        t3 = t2 + 2_000
        t4e = t3 + 150
        t4x = t4e + 600
        t5e = t4x + 2_500
        t5x = t5e + 500
        t6 = t5x + 400
        rx_flags = join.SB_EBPF_FLAG_HAS_T1_SW | join.SB_EBPF_FLAG_T1_TSC

        def build(tdir: Path, *, sched: bool = True) -> None:
            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            meta = {"mode": "afpacket", "pid": 600, "iface": "enp3s0f0", "driver_name": "iavf", "hw_rx_ts": False,
                    "sw_rx_ts": False, "mono_minus_realtime_ns": 0, "phc_sync": [],
                    "ktrace": {"windows": 1, "dropped": 0},
                    "ktrace_flags": join.SB_KTRACE_F_RX_TSC | join.SB_KTRACE_F_NETIF_RX}
            (tdir / "ebpf_meta.json").write_text(json.dumps(meta), encoding="utf-8")
            pkt = dict(cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, t0_hwtstamp_ns=0)
            ebpf_recs = [
                rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli,
                             srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=go_tx_tid, ts=mono_base + 200,
                             cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
            ]
            if sched:
                ebpf_recs += [
                    # The worker switches to a Go M thread of its own tgid: not preemption.
                    rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=worker_tid, mono_ns=t4x + 1_200,
                                   prev_pid=worker_tid, next_pid=go_tx_tid, prev_state=0, prev_tgid=gvisor_pid,
                                   next_tgid=gvisor_pid),
                    rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=go_tx_tid, mono_ns=t4x + 1_400,
                                   prev_pid=go_tx_tid, next_pid=worker_tid, prev_state=0, prev_tgid=gvisor_pid,
                                   next_tgid=gvisor_pid),
                    # Preempted by a runnable task of another tgid for 500 ns.
                    rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=worker_tid, mono_ns=t4x + 1_600,
                                   prev_pid=worker_tid, next_pid=ext_tid, prev_state=0, prev_tgid=gvisor_pid,
                                   next_tgid=ext_tid),
                    rec_ebpf_sched(subtype=join.SB_SCHED_SWITCH, cpu=cpu, tid=ext_tid, mono_ns=t4x + 2_100,
                                   prev_pid=ext_tid, next_pid=worker_tid, prev_state=0, prev_tgid=ext_tid,
                                   next_tgid=gvisor_pid),
                ]
            tx = dict(is_rx=False, flags=0, cpu=cpu, tid=go_tx_tid, t1_skb_tstamp_ns=0, tcp_seq=srv_isn,
                      payload_len=80, **pkt)
            kt_recs = [
                rec_clock_sync(flags=0, cpu=8, tid=600, rdtsc_lo=tsc(mono_base + 1_000), mono_ns=mono_base + 1_000,
                               rdtsc_mid=tsc(mono_base + 1_000)),
                # Own NET_RX_SOFTIRQ wraps [t1 - 200, t2 + 600): own delivery up to t3, as test_27.
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_SPAN, cpu=cpu, tid=0, mono_ns=tsc(t2 + 600),
                               prev_pid=join.LINUX_NET_RX_SOFTIRQ, prev_state=tsc(t1 - 200)),
                rec_ebpf_pkt(is_rx=True, flags=rx_flags, cpu=cpu, tid=0, t2_or_t6_mono_ns=tsc(t2),
                             t1_skb_tstamp_ns=tsc(t1), tcp_seq=cli_isn, payload_len=64, **pkt),
                # A second NET_RX_SOFTIRQ during [T4_exit, T5_enter) (800 ns) is preempt_direct.
                rec_ebpf_sched(subtype=join.SB_SCHED_SOFTIRQ_SPAN, cpu=cpu, tid=worker_tid, mono_ns=tsc(t4x + 1_100),
                               prev_pid=join.LINUX_NET_RX_SOFTIRQ, prev_state=tsc(t4x + 300)),
                rec_ebpf_pkt(t2_or_t6_mono_ns=tsc(t6), **tx),
                rec_clock_sync(flags=0, cpu=8, tid=600, rdtsc_lo=tsc(mono_end - 1_000), mono_ns=mono_end - 1_000,
                               rdtsc_mid=tsc(mono_end - 1_000)),
            ]
            mux_recs = [
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base,
                               rdtsc_mid=tsc(mono_base)),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=cpu,
                              ts=tsc(t1 - 3_000), tid=worker_tid, port_or_worker=0),
                rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=cpu,
                              ts=tsc(t3), tid=worker_tid, port_or_worker=0),
                rec_mux_req(cpu=cpu, tid=worker_tid, t5_send_exit=tsc(t5x), dt3_epoll_ret=tsc(t5x) - tsc(t3),
                            dt4_recv_enter=tsc(t5x) - tsc(t4e), dt4_recv_exit=tsc(t5x) - tsc(t4x),
                            dt5_send_enter=tsc(t5x) - tsc(t5e), cli_ip=cli, srv_ip=srv, cli_port=cport,
                            srv_port=sport, rx_bytes_end=64, tx_bytes_end=80, rx_len=64, tx_len=80,
                            worker_id=0, has_t3=True),
                rec_clock_sync(flags=0, cpu=cpu, tid=worker_tid, rdtsc_lo=tsc(mono_end), mono_ns=mono_end,
                               rdtsc_mid=tsc(mono_end)),
            ]
            write_ring_file(tdir / "ebpf_600.ring", kind=join.SB_RING_EBPF, pid=600, tid=600, port_or_worker=0,
                            queue_id=0, hw_rx_ts=False, driver_name="iavf", records=ebpf_recs)
            write_ring_file(tdir / "ktrace_600.ring", kind=join.SB_RING_KTRACE, pid=600, tid=600,
                            port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="iavf",
                            clock_domain=join.SB_RING_CLOCK_TSC, records=kt_recs)
            write_ring_file(tdir / "mux_8100_w0.ring", kind=join.SB_RING_MUX, pid=gvisor_pid, tid=worker_tid,
                            port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="gvisor", records=mux_recs)

        join_bin = _find_trace_tool("stackbench-trace-join")
        for sched, preempt in ((True, 800 + 500), (False, 800)):
            with tempfile.TemporaryDirectory(prefix="sb_trace_t29_") as tmp:
                tdir = Path(tmp)
                build(tdir, sched=sched)
                self.assert_k2_ring_versions(tdir, "mux_8100_w0.ring")
                report = join.join_trace(tdir, stack="gvisor", waterfalls_k=5)
                validate_report_schema(self, report)
                meta = report["metadata"]
                self.assertEqual(meta["matched_requests"], 1)
                self.assertEqual(meta["unmatched_mux_requests"], 0)
                self.assertEqual(meta["conservation_max_err_ns"], 0)
                self.assertEqual(meta["monotonic_clamp_count"], 0)
                self.assertEqual(meta["monotonic_clamps_by_stage"], {})
                self.assertEqual(meta["t1_sw_matched_count"], 1)
                self.assertEqual(meta["ktrace_records_by_type"],
                                 {"clock_sync": 2, "rx": 1, "tx": 1, "irq_span": 0, "softirq_span": 2})
                self.assertEqual(meta["ebpf_records_by_type"],
                                 {"conn_isn": 2, "ebpf_rx": 0, "ebpf_tx": 0, "ebpf_sched": 4 if sched else 0})
                wf = report["waterfalls"][0]
                self.assertEqual(wf["total_ns"], t6 - t1)
                self.assertEqual(wf["stages_ns"]["t1_to_t2"], t2 - t1)
                self.assertEqual(wf["buckets_ns"]["preempt_direct"], preempt)
                self.assertEqual(wf["buckets_ns"]["preempt_indirect"], 0)
                self.assertEqual(wf["buckets_ns"]["exec"], (t2 - t1) + (t5x - t4e) - preempt)
                self.assertEqual(wf["buckets_ns"]["notify_sync"], t4e - t2)
                self.assertEqual(wf["buckets_ns"]["queue"], t6 - t5x)
                self.assertEqual(sum(wf["buckets_ns"].values()), t6 - t1)
                if join_bin is not None:
                    res = subprocess.run([join_bin, "--trace-dir", str(tdir), "--stack", "gvisor",
                                          "--out", str(tdir / "c_report.json")], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(json.loads((tdir / "c_report.json").read_text(encoding="utf-8")), report)
        if join_bin is None:
            self.skipTest("stackbench-trace-join not found: C joiner parity not checked")

    # --- K2 NIC hardware RX stamps: PHC -> TSC -> CLOCK_MONOTONIC T0 -------------------------------------

    K2_MONO_BASE = 22_000_000_000
    K2_PHC_OFF = 1_700_000_000_000_000_000  # epoch-scale PHC ns
    K2_PHC_SKEW_PPM = 50  # the PHC runs 50 ppm fast against CLOCK_MONOTONIC
    K2_PHC_LAG_NS = 20_000  # PHC sample midpoint (rdtsc_hi) after the anchor's clock_gettime bracket

    @classmethod
    def _k2_phc(cls, m: int) -> int:
        rel = m - cls.K2_MONO_BASE
        assert rel % 20_000 == 0, rel  # 50 ppm of a multiple of 20 us is a whole ns: exact expectations
        return cls.K2_PHC_OFF + rel + rel * cls.K2_PHC_SKEW_PPM // 1_000_000

    def _k2_hw_build(self, tdir: Path, *, t0s: list[int | None], hw_flag: bool,
                     phc_anchors: list[tuple[int, int, int]]) -> list[dict[str, int]]:
        """One connection, len(t0s) requests 2 ms apart (test_25's stage times), in the K2 ring (TSC = 2 x
        CLOCK_MONOTONIC). t0s[i]: request i's NIC stamp as CLOCK_MONOTONIC ns, written as PHC ns with
        SB_KTRACE_PKT_HAS_T0_HW; None: no stamp. phc_anchors: (mono ns, width ns, rdtsc_hi offset ticks) of
        SB_CLOCK_SYNC_HAS_PHC_NS anchors. Returns each request's T1 and T6."""
        mono_base = self.K2_MONO_BASE
        tsc = lambda m: 2 * m
        cli_ip, srv_ip, srv_port, cli_port = 0x0A000002, 0x0A000001, 11211, 44200
        req_len, resp_len, tid, tgid, cpu = 64, 32, 501, 500, 4
        write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_base + 50_000_000)
        (tdir / "ebpf_meta.json").write_text(
            json.dumps({"mode": "linux", "driver_name": "mlx5_core", "hw_rx_ts": False, "sw_rx_ts": False,
                        "mono_minus_realtime_ns": 0, "phc_sync": [], "ktrace": {"windows": 1, "dropped": 0},
                        "ktrace_flags": join.SB_KTRACE_F_RX_TSC,
                        "phc_tsc_sync": {"samples": len(phc_anchors),
                                         "width_ns": [w for _, w, _ in phc_anchors]},
                        "hwtstamp_config": {"rx_filter": 1, "tx_type": 0}}),
            encoding="utf-8",
        )
        mux_recs = [rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(mono_base), mono_ns=mono_base,
                                   rdtsc_mid=tsc(mono_base))]
        kt_recs = [rec_clock_sync(flags=0, cpu=8, tid=600, rdtsc_lo=tsc(mono_base + 1_000),
                                  mono_ns=mono_base + 1_000, rdtsc_mid=tsc(mono_base + 1_000))]
        for m, width, hi_off in phc_anchors:
            kt_recs.append(rec_clock_sync(
                flags=join.SB_CLOCK_SYNC_HAS_PHC_NS, cpu=8, tid=600, rdtsc_lo=tsc(m), mono_ns=m,
                rdtsc_mid=tsc(m), nic_clk_ticks=self._k2_phc(m + self.K2_PHC_LAG_NS),
                rdtsc_hi=tsc(m + self.K2_PHC_LAG_NS) + hi_off, aux=width))
        reqs: list[dict[str, int]] = []
        for i, t0 in enumerate(t0s):
            t1 = mono_base + 1_000_000 + i * 2_000_000
            t2 = t1 + 4_000
            t3 = t2 + 6_000
            t4_en = t3 + 1_000
            t4_ex = t4_en + 2_000
            t5_en = t4_ex + 5_000
            t5_ex = t5_en + 2_000
            t6 = t5_ex + 3_000
            reqs.append({"t1": t1, "t6": t6})
            mux_recs.append(rec_mux_req(
                cpu=cpu, tid=tid, t5_send_exit=tsc(t5_ex), dt3_epoll_ret=tsc(t5_ex) - tsc(t3),
                dt4_recv_enter=tsc(t5_ex) - tsc(t4_en), dt4_recv_exit=tsc(t5_ex) - tsc(t4_ex),
                dt5_send_enter=tsc(t5_ex) - tsc(t5_en), cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port,
                srv_port=srv_port, rx_bytes_end=(i + 1) * req_len, tx_bytes_end=(i + 1) * resp_len,
                rx_len=req_len, tx_len=resp_len, worker_id=0))
            rx_flags = join.SB_EBPF_FLAG_HAS_T1_SW | join.SB_EBPF_FLAG_T1_TSC
            if t0 is not None:
                rx_flags |= join.SB_KTRACE_PKT_HAS_T0_HW
            kt_recs.append(rec_ebpf_pkt(
                is_rx=True, flags=rx_flags, cpu=cpu, tid=0, t2_or_t6_mono_ns=tsc(t2),
                t0_hwtstamp_ns=self._k2_phc(t0) if t0 is not None else 0, t1_skb_tstamp_ns=tsc(t1),
                cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port, srv_port=srv_port,
                tcp_seq=1000 + i * req_len, payload_len=req_len))
            kt_recs.append(rec_ebpf_pkt(
                is_rx=False, flags=0, cpu=cpu, tid=tid, t2_or_t6_mono_ns=tsc(t6), t0_hwtstamp_ns=0,
                t1_skb_tstamp_ns=0, cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port, srv_port=srv_port,
                tcp_seq=2000 + i * resp_len, payload_len=resp_len))
        mux_recs.append(rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(mono_base + 50_000_000),
                                       mono_ns=mono_base + 50_000_000, rdtsc_mid=tsc(mono_base + 50_000_000)))
        kt_recs.append(rec_clock_sync(flags=0, cpu=8, tid=600, rdtsc_lo=tsc(mono_base + 49_000_000),
                                      mono_ns=mono_base + 49_000_000, rdtsc_mid=tsc(mono_base + 49_000_000)))
        write_ring_file(tdir / "mux_500_w0.ring", kind=join.SB_RING_MUX, pid=tgid, tid=tid, port_or_worker=0,
                        queue_id=0, hw_rx_ts=False, driver_name="linux", records=mux_recs)
        write_ring_file(
            tdir / "ebpf_600.ring", kind=join.SB_RING_EBPF, pid=600, tid=600, port_or_worker=0, queue_id=0,
            hw_rx_ts=False, driver_name="mlx5_core",
            records=[
                rec_conn_isn(direction=0, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip,
                             cli_port=cli_port, srv_port=srv_port, first_data_seq=1000),
                rec_conn_isn(direction=1, cpu=cpu, tid=tid, ts=mono_base + 100, cli_ip=cli_ip, srv_ip=srv_ip,
                             cli_port=cli_port, srv_port=srv_port, first_data_seq=2000),
            ],
        )
        write_ring_file(tdir / "ktrace_600.ring", kind=join.SB_RING_KTRACE, pid=600, tid=600, port_or_worker=0,
                        queue_id=0, hw_rx_ts=hw_flag, driver_name="mlx5_core", clock_domain=join.SB_RING_CLOCK_TSC,
                        records=kt_recs)
        return reqs

    def test_34_packet_ring_filled_beyond_coverage_and_c_parity(self) -> None:
        """The queue-0 RX ring fills halfway while the socket-mux ring keeps going: each later request of its
        connections is unmatched_beyond_ring_coverage (rx), past the ring's last record of any type (an idle
        span), with no scan of the connection's packets. The queue-1 ring did not fill: its connections all
        match, and its one missing packet is plain unmatched. Control: the same rings with nothing dropped and
        without the requests past the fill give the same matched requests, stages, buckets and waterfalls."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t34_") as tmp:
            shape = dict(conns_q0=2, conns_q1=1, per_conn=6000, rx_q0_fill=3000, lost_q1=(2, 5900))
            exp = build_ring_fill_trace(Path(tmp) / "fill", **shape)
            build_ring_fill_trace(Path(tmp) / "control", rx_q0_dropped=False, mux_beyond=False, **shape)
            fill = self._join_both(Path(tmp) / "fill", "ntcp")
            control = self._join_both(Path(tmp) / "control", "ntcp")

        self.assertEqual(exp["beyond"], 2 * 3000)
        meta = fill["metadata"]
        self.assertEqual(meta["unmatched_beyond_ring_coverage"], exp["beyond"])
        self.assertEqual(meta["unmatched_beyond_ring_coverage_by_dir"], {"rx": exp["beyond"], "tx": 0})
        self.assertEqual(meta["unmatched_mux_requests"], 1)
        self.assertEqual(meta["unmatched_rate"], round(1 / exp["n_reqs"], 6))
        self.assertEqual(meta["matched_requests"], exp["n_reqs"] - exp["beyond"] - 1)
        self.assertEqual(meta["ring_coverage_end_ns"], {"dpdk_5001_rx_p0_q0.ring": exp["q0_end"]})
        self.assertEqual(meta["dpdk_records_dropped"], exp["rx_q0_dropped"])

        cmeta = control["metadata"]
        self.assertEqual(cmeta["unmatched_beyond_ring_coverage"], 0)
        self.assertEqual(cmeta["unmatched_beyond_ring_coverage_by_dir"], {"rx": 0, "tx": 0})
        self.assertEqual(cmeta["ring_coverage_end_ns"], {})
        self.assertEqual(cmeta["unmatched_mux_requests"], 1)
        for part in ("stages_ns", "buckets_ns", "waterfalls"):
            self.assertEqual(fill[part], control[part], part)
        differ = {k for k in meta if meta[k] != cmeta[k]}
        self.assertEqual(differ, {"unmatched_rate", "unmatched_beyond_ring_coverage",
                                  "unmatched_beyond_ring_coverage_by_dir", "ring_coverage_end_ns",
                                  "dpdk_records_dropped", "mux_records_total", "tx_end_packets_unclaimed"})
        # The TX segments of the requests past the fill: their ends, unclaimed
        self.assertEqual(meta["tx_end_packets_unclaimed"], cmeta["tx_end_packets_unclaimed"] + exp["beyond"])

    def test_35_mux_ring_filled_first_unchanged_and_c_parity(self) -> None:
        """The benign direction: the socket-mux ring fills first while the packet rings keep everything. The
        requests it kept all match, none is beyond coverage, and only the drop counts and the mux ring's coverage
        end tell it from the same trace whose mux ring dropped nothing."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t35_") as tmp:
            shape = dict(conns_q0=2, conns_q1=1, per_conn=400, rx_q0_fill=400, rx_q0_dropped=False)
            exp = build_ring_fill_trace(Path(tmp) / "fill", mux_fill=700, **shape)
            build_ring_fill_trace(Path(tmp) / "control", **shape)
            fill = self._join_both(Path(tmp) / "fill", "ntcp")
            # Control: the same socket-mux records, nothing dropped
            ring = Path(tmp) / "control" / "mux_5001_w0.ring"
            (Path(tmp) / "fill" / "mux_5001_w0.ring").replace(ring)
            hdr = bytearray(ring.read_bytes()[:join.RING_HDR_STRUCT.size])
            fields = list(join.RING_HDR_STRUCT.unpack(bytes(hdr)))
            self.assertEqual(fields[10], exp["mux_dropped"])
            fields[10] = 0
            ring.write_bytes(join.RING_HDR_STRUCT.pack(*fields) + ring.read_bytes()[join.RING_HDR_STRUCT.size:])
            control = self._join_both(Path(tmp) / "control", "ntcp")

        meta, cmeta = fill["metadata"], control["metadata"]
        self.assertEqual(exp["mux_dropped"], exp["n_reqs"] - 700)
        self.assertEqual(meta["matched_requests"], 700)
        self.assertEqual(meta["unmatched_mux_requests"], 0)
        self.assertEqual(meta["unmatched_beyond_ring_coverage"], 0)
        self.assertEqual(meta["unmatched_beyond_ring_coverage_by_dir"], {"rx": 0, "tx": 0})
        self.assertEqual(meta["ring_coverage_end_ns"], {"mux_5001_w0.ring": exp["last_mux_t5x"]})
        self.assertEqual(meta["mux_records_dropped"], exp["mux_dropped"])
        for part in ("stages_ns", "buckets_ns", "waterfalls"):
            self.assertEqual(fill[part], control[part], part)
        self.assertEqual({k for k in meta if meta[k] != cmeta[k]}, {"ring_coverage_end_ns", "mux_records_dropped"})

    def test_36_covering_segment_outside_the_window_and_c_parity(self) -> None:
        """A request whose end byte is inside a segment (two requests coalesced) read after 100 later segments
        of its connection: no exact end, nothing in the +-64 window, the bounded search finds it in both
        joiners, as the full scan did."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t36_") as tmp:
            tdir = Path(tmp)
            mono_base = 40_000_000_000
            tsc = lambda m: 2 * m
            pid = tid = 5101
            cli, srv = ip4("10.0.3.9"), ip4("10.0.3.1")
            cport, sport = 41_000, 2117
            cli_isn, srv_isn = 7_000, 90_000
            t_end = mono_base + 10_000_000
            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=t_end)

            def sync(m: int) -> bytes:
                return rec_clock_sync(flags=0, cpu=3, tid=tid, rdtsc_lo=tsc(m), mono_ns=m, rdtsc_mid=tsc(m))

            rx = [sync(mono_base), sync(t_end),
                  rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=3, tid=tid, ts=tsc(mono_base + 100),
                               cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn)]
            tx = [sync(mono_base), sync(t_end),
                  rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=3, tid=tid, ts=tsc(mono_base + 200),
                               cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn)]
            mux = [sync(mono_base), sync(t_end)]

            def pkt(is_rx: bool, t: int, seq: int, length: int) -> bytes:
                return rec_dpdk_pkt(is_rx=is_rx, flags=0, cpu=3, tid=tid, rdtsc=tsc(t), t0_nic_raw=0, cli_ip=cli,
                                    srv_ip=srv, cli_port=cport, srv_port=sport, tcp_seq=seq, payload_len=length)

            # (RX time, end byte offset) per request, in the order the worker serves them: the second request of
            # the coalesced first segment [0, 200) is served first, the first one last.
            t0 = mono_base + 1_000_000
            rx.append(pkt(True, t0, cli_isn, 200))
            served = [(t0, 200)]
            for j in range(100):
                t = t0 + (j + 1) * 5_000
                rx.append(pkt(True, t, cli_isn + 200 + 64 * j, 64))
                served.append((t, 264 + 64 * j))
            served.append((t0 + 101 * 5_000, 100))
            tx_end = 0
            for t, rx_end in served:
                t4e, t4x, t5e, t5x, t6 = t + 300, t + 400, t + 600, t + 700, t + 800
                tx.append(pkt(False, t6, srv_isn + tx_end, 32))
                tx_end += 32
                mux.append(rec_mux_req(
                    cpu=3, tid=tid, t5_send_exit=tsc(t5x), dt3_epoll_ret=0, dt4_recv_enter=tsc(t5x) - tsc(t4e),
                    dt4_recv_exit=tsc(t5x) - tsc(t4x), dt5_send_enter=tsc(t5x) - tsc(t5e), cli_ip=cli, srv_ip=srv,
                    cli_port=cport, srv_port=sport, rx_bytes_end=rx_end, tx_bytes_end=tx_end, rx_len=0, tx_len=32,
                    worker_id=0, has_t3=False))
            for name, kind, recs in (("dpdk_5101_rx_p0_q0.ring", join.SB_RING_DPDK_RX, rx),
                                     ("dpdk_5101_tx_p0_q0.ring", join.SB_RING_DPDK_TX, tx),
                                     ("mux_5101_w0.ring", join.SB_RING_MUX, mux)):
                write_ring_file(tdir / name, kind=kind, pid=pid, tid=tid, port_or_worker=0, queue_id=0,
                                hw_rx_ts=False, driver_name="net_ice" if kind != join.SB_RING_MUX else "ntcp",
                                records=recs)
            report = self._join_both(tdir, "ntcp")
        meta = report["metadata"]
        self.assertEqual(meta["matched_requests"], 102)
        self.assertEqual(meta["unmatched_mux_requests"], 0)
        self.assertEqual(meta["unmatched_beyond_ring_coverage"], 0)
        self.assertEqual(meta["rx_shared_requests"], 2)
        # The late reader's packet is the coalesced segment: T1 = t0, so it waited 101 x 5 us
        self.assertEqual(report["stages_ns"]["total"]["max"], 101 * 5_000 + 800)

    def test_37_bounded_covering_search_equals_the_full_scan(self) -> None:
        """find_covering against the full-scan version it replaced, on random connections: segments of 1 to
        3000 bytes around the 2^32 sequence wrap, retransmissions, a 4-tuple reused with another ISN, lookups
        by 4-tuple and by 3-tuple (srv_ip 0) at random times and sequence numbers: the same packet each time."""
        import random
        rng = random.Random(1234)
        pkts: list = []
        conns = [(ip4("10.1.0.2"), 50_000 + c, ip4("10.1.0.1"), 2117) for c in range(3)]
        for ci, (cli_ip, cli_port, srv_ip, srv_port) in enumerate(conns):
            for base in (0xFFFF_F000 - 40_000 * ci, 123_456 + ci):
                seq, t = base, 1_000_000 * (ci + 1)
                for _ in range(700):
                    length = rng.choice((1, 64, 200, 1448, 3000, rng.randint(1, 3000)))
                    for _rep in range(rng.choice((1, 1, 1, 2))):
                        t += rng.randint(1, 3_000)
                        pkts.append(join.PktRec(
                            source="dpdk", is_rx=True, ring_idx=ci % 2, pid=1, flags=0, cpu=0, tid=1, raw_ts=t,
                            t0_raw=0, t1_sw_raw=0, cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port,
                            srv_port=srv_port, tcp_seq=seq & 0xFFFFFFFF, payload_len=length,
                            t2_or_t6_mono_ns=t))
                    seq += length if rng.random() < 0.9 else length + rng.randint(1, 500)
        rng.shuffle(pkts)
        ix = join.PacketIndex(pkts)
        outside = 0
        for _ in range(6000):
            cli_ip, cli_port, srv_ip, srv_port = rng.choice(conns)
            if rng.random() < 0.25:
                srv_ip = 0
            p = rng.choice(pkts)
            end_seq = (p.tcp_seq + rng.randint(-3_000, p.payload_len + 3_000)) & 0xFFFFFFFF
            ref_ts = rng.choice((p.t2_or_t6_mono_ns, rng.randint(0, 5_000_000)))
            prefer_before = rng.random() < 0.5
            args = (cli_ip, cli_port, srv_ip, srv_port, end_seq, ref_ts, prefer_before)
            want = old_find_covering(ix, *args)
            self.assertIs(ix.find_covering(*args), want, args)
            entry = ix.by_4t_ts.get((cli_ip, cli_port, srv_ip, srv_port)) if srv_ip else None
            ts_list, pkt_list = entry or ix.by_3t_ts[(cli_ip, cli_port, srv_port)]
            pos = join.bisect_right(ts_list, ref_ts)
            if want is not None and all(want is not q for q in pkt_list[max(0, pos - 64):pos + 64]):
                outside += 1
        # Lookups the +-64 window missed but the fallback answered
        self.assertGreater(outside, 100)

    def test_38_sync_tx_claim_stops_at_a_filled_mux_ring_and_c_parity(self) -> None:
        """epoll_uring sync TX: each request's kernel TX (T5_exit, T6) on the worker's thread is exec, minus its
        socket-mux idle. The socket-mux ring fills at the last request's T5_exit, before its T6: past that
        record the ring holds no idle edge, so the claim stops there and the 400 ns go to queue, the request
        counted in sync_tx_clipped_at_ring_coverage. Control: the same records, nothing dropped, claim all 400 ns."""
        mono_base = 99_000_000_000
        mono_end = mono_base + 50_000_000
        tsc = lambda m: 2 * m
        cli, srv = ip4("10.99.0.2"), ip4("10.99.0.1")
        sport, pid, tid, cpu = 2117, 8700, 8701, 2
        n = 3

        def build(tdir: Path, dropped: int) -> dict:
            tdir.mkdir()
            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            (tdir / "ebpf_meta.json").write_text(json.dumps(
                {"mode": "linux", "pid": 8790, "iface": "enp3s0f0", "driver_name": "ixgbe", "hw_rx_ts": False,
                 "phc_index": -1, "phc_sync": []}), encoding="utf-8")
            sync = lambda m: rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(m), mono_ns=m, rdtsc_mid=tsc(m))
            # A full ring holds no late clock sync: the early pair calibrates it
            mux = [sync(mono_base), sync(mono_base + 1_000_000)]
            ebpf: list[bytes] = []
            idle_enter = mono_base + 1_500_000
            exp: dict = {"t5x": [], "t6": []}
            for k in range(n):
                cport = 58_100 + k
                cli_isn, srv_isn = 300_000 + k * 1_000, 400_000 + k * 1_000
                t1 = mono_base + 2_000_000 + k * 10_000
                t2, t3 = t1 + 150, t1 + 300
                t4e = t3 + 100
                t4x, t5e, t5x = t4e + 50, t4e + 950, t4e + 1_000
                t6 = t5x + 400
                exp["t5x"].append(t5x)
                exp["t6"].append(t6)
                ebpf += [
                    rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, cpu=cpu, tid=0, ts=mono_base + 100, cli_ip=cli,
                                 srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=cli_isn),
                    rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, cpu=cpu, tid=tid, ts=mono_base + 200,
                                 cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport, first_data_seq=srv_isn),
                    rec_ebpf_pkt(is_rx=True, flags=join.SB_EBPF_FLAG_HAS_T1_SW, cpu=cpu, tid=0, t2_or_t6_mono_ns=t2,
                                 t0_hwtstamp_ns=0, t1_skb_tstamp_ns=t1, cli_ip=cli, srv_ip=srv, cli_port=cport,
                                 srv_port=sport, tcp_seq=cli_isn, payload_len=64),
                    rec_ebpf_pkt(is_rx=False, flags=0, cpu=cpu, tid=tid, t2_or_t6_mono_ns=t6, t0_hwtstamp_ns=0,
                                 t1_skb_tstamp_ns=0, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                                 tcp_seq=srv_isn, payload_len=64),
                ]
                # The worker waits in epoll_wait from after the previous request's TX until T3
                mux += [
                    rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_ENTER, cpu=cpu,
                                  ts=tsc(idle_enter), tid=tid, port_or_worker=0),
                    rec_idle_edge(layer=join.SB_IDLE_LAYER_MUX_EPOLL, state=join.SB_IDLE_STATE_EXIT, cpu=cpu,
                                  ts=tsc(t3), tid=tid, port_or_worker=0),
                    rec_mux_req(cpu=cpu, tid=tid, t5_send_exit=tsc(t5x), dt3_epoll_ret=tsc(t5x) - tsc(t3),
                                dt4_recv_enter=tsc(t5x) - tsc(t4e), dt4_recv_exit=tsc(t5x) - tsc(t4x),
                                dt5_send_enter=tsc(t5x) - tsc(t5e), cli_ip=cli, srv_ip=srv, cli_port=cport,
                                srv_port=sport, rx_bytes_end=64, tx_bytes_end=64, rx_len=64, tx_len=64,
                                worker_id=0, has_t3=True),
                ]
                idle_enter = t6 + 100
            write_ring_file(tdir / "ebpf_8790.ring", kind=join.SB_RING_EBPF, pid=8790, tid=8790, port_or_worker=0,
                            queue_id=0, hw_rx_ts=False, driver_name="ixgbe", records=ebpf)
            write_ring_file(tdir / "mux_8700_w0.ring", kind=join.SB_RING_MUX, pid=pid, tid=tid, port_or_worker=0,
                            queue_id=0, hw_rx_ts=False, driver_name="epoll_uring", records=mux, dropped=dropped)
            return exp

        with tempfile.TemporaryDirectory(prefix="sb_trace_t38_") as tmp:
            exp = build(Path(tmp) / "fill", dropped=5)
            build(Path(tmp) / "control", dropped=0)
            fill = self._join_both(Path(tmp) / "fill", "epoll_uring")
            control = self._join_both(Path(tmp) / "control", "epoll_uring")

        meta, cmeta = fill["metadata"], control["metadata"]
        self.assertEqual(meta["matched_requests"], n)
        self.assertEqual(meta["ring_coverage_end_ns"], {"mux_8700_w0.ring": exp["t5x"][-1]})
        self.assertEqual(meta["sync_tx_clipped_at_ring_coverage"], 1)
        self.assertEqual(cmeta["sync_tx_clipped_at_ring_coverage"], 0)
        wf, cwf = ({w["request_id"]: w["buckets_ns"] for w in r["waterfalls"]} for r in (fill, control))
        for k in range(n):
            # RX softirq [T1, T2) + user [T4_enter, T5_exit) + kernel TX (T5_exit, T6)
            self.assertEqual(cwf[k]["exec"], 150 + 1_000 + 400, cwf[k])
            self.assertEqual(cwf[k]["queue"], 0, cwf[k])
        for k in range(n - 1):
            self.assertEqual(wf[k], cwf[k])
        self.assertEqual(wf[n - 1]["exec"], 150 + 1_000, wf[n - 1])
        self.assertEqual(wf[n - 1]["queue"], 400, wf[n - 1])
        self.assertEqual({k: v for k, v in wf[n - 1].items() if k not in ("exec", "queue")},
                         {k: v for k, v in cwf[n - 1].items() if k not in ("exec", "queue")})
        self.assertEqual({k for k in meta if meta[k] != cmeta[k]},
                         {"ring_coverage_end_ns", "mux_records_dropped", "sync_tx_clipped_at_ring_coverage"})

    def test_39_reused_four_tuple_binds_each_request_to_its_connection_and_c_parity(self) -> None:
        """One 4-tuple carries three connections: a probe's SYN and SYN-ACK whose handshake never completes (its
        port freed without TIME_WAIT), then B and C, each with its own ISNs (B's SYN twice: a retransmission, one
        instance) and requests whose byte counts start at 0. Each request binds to the connection whose CONN_ISN
        is the latest at or before its receive, so all match and conn_tuples_multi_isn counts the 4-tuple once.
        Bound to the first ISN, the probe's, none would match. Two ISNs of the 4-tuple at one stamp fail both
        joiners."""
        mono_base = 40_000_000_000
        tsc = lambda m: 2 * m
        pid = tid = 5301
        cpu = 9
        cli, srv = ip4("10.0.3.9"), ip4("10.0.3.1")
        cport, sport = 41_000, 2117
        n, step, req_len, resp_len = 3, 2_000, 64, 128
        # (SYN stamp, client ISN, server ISN, first request's T1, requests): C's SYN after B's last request
        conns = [(mono_base + 100, 1_000_000, 500_000_000, 0, 0),
                 (mono_base + 1_000_000, 4_000_000, 700_000_000, mono_base + 2_000_000, n),
                 (mono_base + 3_000_000, 7_000_000, 900_000_000, mono_base + 3_100_000, n)]
        mono_end = mono_base + 4_000_000

        def build(tdir: Path, c_syn: int) -> None:
            tdir.mkdir()
            write_ctrl_file(tdir, open_mono_ns=mono_base, close_mono_ns=mono_end)
            sync = lambda m: rec_clock_sync(flags=0, cpu=cpu, tid=tid, rdtsc_lo=tsc(m), mono_ns=m, rdtsc_mid=tsc(m))
            rx, tx, mux = [sync(mono_base)], [sync(mono_base)], [sync(mono_base)]
            for c, (syn, cli_isn, srv_isn, t_first, n_reqs) in enumerate(conns):
                syn = c_syn if c == 2 else syn
                isn = dict(cpu=cpu, tid=tid, cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport)
                rx.append(rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, ts=tsc(syn), first_data_seq=cli_isn,
                                       **isn))
                if c == 1:
                    rx.append(rec_conn_isn(direction=join.SB_CONN_ISN_CLI_SYN, ts=tsc(syn + 1_000),
                                           first_data_seq=cli_isn, **isn))
                tx.append(rec_conn_isn(direction=join.SB_CONN_ISN_SRV_SYNACK, ts=tsc(syn + 100),
                                       first_data_seq=srv_isn, **isn))
                for k in range(n_reqs):
                    t1 = t_first + k * step
                    t3, t4e, t4x, t5e, t5x, t6 = t1 + 200, t1 + 300, t1 + 400, t1 + 600, t1 + 700, t1 + 800
                    rx.append(rec_dpdk_pkt(is_rx=True, flags=0, cpu=cpu, tid=tid, rdtsc=tsc(t1), t0_nic_raw=0,
                                           cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                                           tcp_seq=cli_isn + k * req_len, payload_len=req_len, port_id=0,
                                           queue_id=0))
                    tx.append(rec_dpdk_pkt(is_rx=False, flags=0, cpu=cpu, tid=tid, rdtsc=tsc(t6), t0_nic_raw=0,
                                           cli_ip=cli, srv_ip=srv, cli_port=cport, srv_port=sport,
                                           tcp_seq=srv_isn + k * resp_len, payload_len=resp_len))
                    mux.append(rec_mux_req(
                        cpu=cpu, tid=tid, t5_send_exit=tsc(t5x), dt3_epoll_ret=tsc(t5x) - tsc(t3),
                        dt4_recv_enter=tsc(t5x) - tsc(t4e), dt4_recv_exit=tsc(t5x) - tsc(t4x),
                        dt5_send_enter=tsc(t5x) - tsc(t5e), cli_ip=cli, srv_ip=srv, cli_port=cport,
                        srv_port=sport, rx_bytes_end=(k + 1) * req_len, tx_bytes_end=(k + 1) * resp_len,
                        rx_len=req_len, tx_len=resp_len, worker_id=0))
            for recs in (rx, tx, mux):
                recs.append(sync(mono_end))
            common = dict(pid=pid, tid=tid, port_or_worker=0, queue_id=0, hw_rx_ts=False, driver_name="net_ice")
            write_ring_file(tdir / "dpdk_5301_rx_p0_q0.ring", kind=join.SB_RING_DPDK_RX, records=rx, **common)
            write_ring_file(tdir / "dpdk_5301_tx_p0_q0.ring", kind=join.SB_RING_DPDK_TX, records=tx, **common)
            write_ring_file(tdir / "mux_5301_w0.ring", kind=join.SB_RING_MUX, records=mux,
                            **{**common, "driver_name": "ntcp"})

        with tempfile.TemporaryDirectory(prefix="sb_trace_t39_") as tmp:
            build(Path(tmp) / "reuse", conns[2][0])
            report = self._join_both(Path(tmp) / "reuse", "ntcp")
            meta = report["metadata"]
            self.assertEqual((meta["matched_requests"], meta["unmatched_mux_requests"]), (2 * n, 0))
            self.assertEqual(meta["conn_tuples_multi_isn"], 1)
            self.assertEqual((meta["rx_packets_claimed"], meta["tx_packets_claimed"]), (2 * n, 2 * n))
            self.assertEqual((meta["rx_end_packets_unclaimed"], meta["tx_end_packets_unclaimed"]), (0, 0))
            # Each request took its own packets: T1 to T6, 800 ns
            self.assertEqual([w["total_ns"] for w in report["waterfalls"]], [800] * (2 * n))

            tie = Path(tmp) / "tie"
            build(tie, conns[1][0])
            with self.assertRaisesRegex(ValueError, "at one stamp"):
                join.join_trace(tie, stack="ntcp")
            join_bin = _find_trace_tool("stackbench-trace-join")
            if join_bin is None:
                self.skipTest("stackbench-trace-join not found: C joiner parity not checked")
            res = subprocess.run([join_bin, "--trace-dir", str(tie), "--stack", "ntcp", "--out", str(tie / "c.json")],
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("at one stamp", res.stderr)

    def _join_both(self, tdir: Path, stack: str, t_start: str = "auto") -> dict:
        """The Python report, checked against the C joiner's when that is built (else the caller skips)."""
        py_report = join.join_trace(tdir, stack=stack, waterfalls_k=10, t_start_mode=t_start)
        validate_report_schema(self, py_report)
        self.assertEqual(py_report["metadata"]["t_start_mode"], t_start)
        join_bin = _find_trace_tool("stackbench-trace-join")
        if join_bin is not None:
            out_json = tdir / f"c_report_{t_start}.json"
            res = subprocess.run([join_bin, "--trace-dir", str(tdir), "--stack", stack, "--out", str(out_json),
                                  "--t-start", t_start], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(out_json.read_text(encoding="utf-8")), py_report)
        return py_report

    def _skip_without_c_joiner(self) -> None:
        if _find_trace_tool("stackbench-trace-join") is None:
            self.skipTest("stackbench-trace-join not found: C joiner parity not checked")

    def test_30_k2_without_hw_stamps_all_sw_and_c_parity(self) -> None:
        """K2 without NIC stamps: every request starts at T1 (t_start_source all sw), nothing counts as
        t0_invalid and the PHC keys are empty. Gate control: stamps and PHC anchors in a ring whose header
        hw flag (and the meta file's) is off give the same: the ktrace header flag opens the gate."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_t30_") as tmp:
            tdir = Path(tmp)
            reqs = self._k2_hw_build(tdir, t0s=[None, None, None], hw_flag=False, phc_anchors=[])
            meta = self._join_both(tdir, "linux")["metadata"]
            self.assertEqual(meta["matched_requests"], 3)
            self.assertEqual(meta["t_start_source"], {"nic": 0, "sw": 3})
            self.assertEqual(meta["t0_invalid_count"], 0)
            self.assertFalse(meta["hw_rx_ts"])
            self.assertEqual(meta["t0_to_t1_ns"], {"p50": None, "p90": None, "p99": None})
            self.assertEqual((meta["phc_anchor_count"], meta["phc_width_min_ns"], meta["phc_fit_residual_ns"]),
                             (0, None, None))
            self.assertEqual((meta["nic_cal_anchor_count"], meta["nic_cal_width_min_ns"],
                              meta["nic_cal_fit_residual_ns"]), (0, None, None))
        with tempfile.TemporaryDirectory(prefix="sb_trace_t30g_") as tmp:
            tdir = Path(tmp)
            mb = self.K2_MONO_BASE
            reqs = self._k2_hw_build(
                tdir, t0s=[mb + 960_000, mb + 2_960_000, mb + 4_960_000], hw_flag=False,
                phc_anchors=[(mb + 20_000, 500, 0), (mb + 49_000_000, 500, 0)])
            report = self._join_both(tdir, "linux")
            meta = report["metadata"]
            self.assertEqual(meta["t_start_source"], {"nic": 0, "sw": 3})
            self.assertEqual(meta["t0_invalid_count"], 0)
            self.assertEqual(meta["t0_to_t1_ns"], {"p50": None, "p90": None, "p99": None})
            self.assertEqual(meta["phc_anchor_count"], 2)
            self.assertEqual(sorted(wf["total_ns"] for wf in report["waterfalls"]),
                             sorted(r["t6"] - r["t1"] for r in reqs))
        self._skip_without_c_joiner()

    def test_31_k2_hw_stamps_phc_anchors_exact_t0_and_c_parity(self) -> None:
        """K2 NIC stamps in PHC ns (offset 1.7e18 ns, 50 ppm fast) with three PHC anchors (least squares):
        each T0 lands exactly on its CLOCK_MONOTONIC ns, the request starts there and notify_sync grows by
        T1 - T0 over the T1-start join; t0_to_t1_ns, the PHC width and the zero fit residual are reported.
        --t-start sw on the same ring starts every request at T1 again and still reports t0_to_t1_ns.
        Negative control: T0 read at the anchors' rdtsc_mid instead of rdtsc_hi would be 20 us early."""
        mb = self.K2_MONO_BASE
        ds = [20_000, 40_000, 60_000, 80_000]
        with tempfile.TemporaryDirectory(prefix="sb_trace_t31_") as tmp:
            tdir = Path(tmp)
            t1s = [mb + 1_000_000 + i * 2_000_000 for i in range(len(ds))]
            reqs = self._k2_hw_build(
                tdir, t0s=[t1 - d for t1, d in zip(t1s, ds)], hw_flag=True,
                phc_anchors=[(mb + 20_000, 600, 0), (mb + 25_000_000, 450, 0), (mb + 49_000_000, 700, 0)])
            nic = self._join_both(tdir, "linux", "auto")
            sw = self._join_both(tdir, "linux", "sw")
            meta = nic["metadata"]
            self.assertEqual(meta["matched_requests"], 4)
            self.assertTrue(meta["hw_rx_ts"])
            self.assertEqual(meta["t_start_source"], {"nic": 4, "sw": 0})
            self.assertEqual(meta["t0_invalid_count"], 0)
            self.assertEqual(meta["monotonic_clamp_count"], 0)
            # percentile p50 of 20/40/60/80 us: midway 40 and 60; p90: 60 + 0.7 x 20; p99: 60 + 0.97 x 20
            self.assertEqual(meta["t0_to_t1_ns"], {"p50": 50_000.0, "p90": 74_000.0, "p99": 79_400.0})
            self.assertEqual((meta["phc_anchor_count"], meta["phc_width_min_ns"], meta["phc_fit_residual_ns"]),
                             (3, 450, 0))
            self.assertEqual(nic["stages_ns"]["t0_to_t1"]["count"], 4)
            sw_meta = sw["metadata"]
            self.assertFalse(sw_meta["hw_rx_ts"])
            self.assertEqual(sw_meta["t_start_source"], {"nic": 0, "sw": 4})
            self.assertEqual(sw_meta["t0_invalid_count"], 0)
            for key in ("t0_to_t1_ns", "phc_anchor_count", "phc_width_min_ns", "phc_fit_residual_ns"):
                self.assertEqual(sw_meta[key], meta[key], key)
            self.assertEqual(sw["stages_ns"]["t0_to_t1"]["count"], 0)
            nic_wf = {wf["request_id"]: wf for wf in nic["waterfalls"]}
            sw_wf = {wf["request_id"]: wf for wf in sw["waterfalls"]}
            self.assertEqual(sorted(nic_wf), [0, 1, 2, 3])
            for i, (r, d) in enumerate(zip(reqs, ds)):
                self.assertEqual(nic_wf[i]["stages_ns"]["t0_to_t1"], d)
                self.assertEqual(nic_wf[i]["total_ns"], r["t6"] - (r["t1"] - d))
                self.assertEqual(sw_wf[i]["total_ns"], r["t6"] - r["t1"])
                self.assertNotIn("t0_to_t1", sw_wf[i]["stages_ns"])
                expected = dict(sw_wf[i]["buckets_ns"])
                expected["notify_sync"] += d
                self.assertEqual(nic_wf[i]["buckets_ns"], expected)
        with tempfile.TemporaryDirectory(prefix="sb_trace_t31n_") as tmp:
            tdir = Path(tmp)
            # rdtsc_hi shifted back to rdtsc_mid (the PHC sample's lag dropped): every T0 is 20 us early
            self._k2_hw_build(
                tdir, t0s=[t1 - d for t1, d in zip(t1s, ds)], hw_flag=True,
                phc_anchors=[(m, w, -2 * self.K2_PHC_LAG_NS)
                             for m, w in ((mb + 20_000, 600), (mb + 25_000_000, 450), (mb + 49_000_000, 700))])
            report = self._join_both(tdir, "linux")
            got = sorted(wf["stages_ns"]["t0_to_t1"] for wf in report["waterfalls"])
            self.assertEqual(got, [d + self.K2_PHC_LAG_NS for d in ds])
        self._skip_without_c_joiner()

    def test_32_k2_mixed_stamps_sanity_and_no_anchor_and_c_parity(self) -> None:
        """K2 with two PHC anchors (the exact two-point line): two stamped requests start at T0, an
        unstamped one and one whose T0 converts 60 ms before T1 (past MAX_T0_SANITY_NS) at T1, the latter
        counted in t0_invalid. Stamps without any PHC anchor: every request at T1, each stamp t0_invalid.
        Three anchors with the middle one's TSC 3000 ticks late: the residual is that anchor's distance
        from the least-squares line, in ns."""
        mb = self.K2_MONO_BASE
        t1s = [mb + 1_000_000 + i * 2_000_000 for i in range(4)]
        t0s = [t1s[0] - 40_000, t1s[1] - 20_000, None, t1s[3] - 60_000_000]
        with tempfile.TemporaryDirectory(prefix="sb_trace_t32_") as tmp:
            tdir = Path(tmp)
            reqs = self._k2_hw_build(tdir, t0s=t0s, hw_flag=True,
                                     phc_anchors=[(mb + 20_000, 800, 0), (mb + 49_000_000, 650, 0)])
            report = self._join_both(tdir, "linux")
            meta = report["metadata"]
            self.assertEqual(meta["matched_requests"], 4)
            self.assertEqual(meta["t_start_source"], {"nic": 2, "sw": 2})
            self.assertEqual(meta["t0_invalid_count"], 1)
            self.assertEqual(meta["t0_to_t1_ns"], {"p50": 30_000.0, "p90": 38_000.0, "p99": 39_800.0})
            self.assertEqual((meta["phc_anchor_count"], meta["phc_width_min_ns"], meta["phc_fit_residual_ns"]),
                             (2, 650, 0))
            wf = {w["request_id"]: w for w in report["waterfalls"]}
            self.assertEqual([wf[i]["total_ns"] for i in range(4)],
                             [reqs[0]["t6"] - t0s[0], reqs[1]["t6"] - t0s[1],
                              reqs[2]["t6"] - reqs[2]["t1"], reqs[3]["t6"] - reqs[3]["t1"]])
        with tempfile.TemporaryDirectory(prefix="sb_trace_t32a_") as tmp:
            tdir = Path(tmp)
            reqs = self._k2_hw_build(tdir, t0s=t0s[:2], hw_flag=True, phc_anchors=[])
            report = self._join_both(tdir, "linux")
            meta = report["metadata"]
            self.assertEqual(meta["t_start_source"], {"nic": 0, "sw": 2})
            self.assertEqual(meta["t0_invalid_count"], 2)
            self.assertFalse(meta["hw_rx_ts"])
            self.assertEqual(meta["t0_to_t1_ns"], {"p50": None, "p90": None, "p99": None})
            self.assertEqual((meta["phc_anchor_count"], meta["phc_width_min_ns"], meta["phc_fit_residual_ns"]),
                             (0, None, None))
            self.assertEqual(sorted(w["total_ns"] for w in report["waterfalls"]),
                             sorted(r["t6"] - r["t1"] for r in reqs))
        with tempfile.TemporaryDirectory(prefix="sb_trace_t32r_") as tmp:
            tdir = Path(tmp)
            anchors = [(mb + 20_000, 500, 0), (mb + 25_000_000, 500, 3_000), (mb + 49_000_000, 500, 0)]
            self._k2_hw_build(tdir, t0s=t0s[:2], hw_flag=True, phc_anchors=anchors)
            meta = self._join_both(tdir, "linux")["metadata"]
            self.assertEqual(meta["t_start_source"], {"nic": 2, "sw": 0})
            # Exact least squares of TSC on PHC: the largest residual (ticks) over the slope (ticks/ns).
            xs = [Fraction(self._k2_phc(m + self.K2_PHC_LAG_NS)) for m, _, _ in anchors]
            ys = [Fraction(2 * (m + self.K2_PHC_LAG_NS) + off) for m, _, off in anchors]
            mx, my = sum(xs) / 3, sum(ys) / 3
            b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
            worst = max(abs(y - (my + b * (x - mx))) for x, y in zip(xs, ys))
            self.assertEqual(meta["phc_fit_residual_ns"], round(worst / b))
            self.assertGreater(meta["phc_fit_residual_ns"], 900)
        self._skip_without_c_joiner()

    def test_33_rounding_matches_python_round_and_c_parity(self) -> None:
        """A summary value whose double lies just above a decimal tie (window 4680.2565 ms, as r4-lk2's
        exec tail_p99_mean 28081539 / 6000) rounds up in both joiners, as Python's round() does; the C
        joiner's former rint(v x 1000) took the exact product 4680256.5 to the even 4680.256."""
        self.assertEqual(round(4_680_256_500 / 1_000_000.0, 3), 4680.257)
        with tempfile.TemporaryDirectory(prefix="sb_trace_t33_") as tmp:
            tdir = Path(tmp)
            mb = self.K2_MONO_BASE
            self._k2_hw_build(tdir, t0s=[None], hw_flag=False, phc_anchors=[])
            write_ctrl_file(tdir, open_mono_ns=mb, close_mono_ns=mb + 4_680_256_500)
            meta = self._join_both(tdir, "linux")["metadata"]
            self.assertEqual(meta["window_ms"], 4680.257)
            self.assertEqual(meta["matched_requests"], 1)
        self._skip_without_c_joiner()

class TestLatencyTraceHarnessIntegration(unittest.TestCase):
    """Offline tests for Phase 1D wiring: plan/root_requests, bare.check_timestamps,
    and guest LatencyTraceSession / LatencyTraceHook lifecycle."""

    def test_plan_and_root_requests_latency_breakdown(self) -> None:
        from harness import plan as planning, plugins
        from harness.process import Failure
        import stacks

        plugin = plugins.load("masstree")
        selected = planning.select(plugin, False, ["linux,ntcp,caladan"])
        cases = planning.make_cases(
            plugin,
            selected,
            [1],
            diagnostic=stacks.LATENCY_BREAKDOWN,
            measure=True,
        )
        self.assertEqual(sorted(c.name for c in cases), ["caladan-1", "linux-1", "ntcp-1"])
        for case in cases:
            self.assertEqual(case.diagnostic, stacks.LATENCY_BREAKDOWN)
            self.assertEqual(case.variant.attribute, ("benchmarks-trace", "masstree", case.stack))

        requests, per_case = planning.root_requests(plugin, cases, "6_12")
        trace_key = f"framework.{planning.TRACE_TOOLS}"
        self.assertEqual(requests[trace_key], (("tests", planning.TRACE_TOOLS), ()))
        for case in cases:
            self.assertIn(trace_key, per_case[case.name])
            self.assertEqual(
                requests[f"variant.{case.variant.name}"][0],
                ("benchmarks-trace", "masstree", case.stack),
            )

        # Baseline run remains untouched
        baseline = planning.make_cases(plugin, selected, [1])
        base_requests, base_per_case = planning.root_requests(plugin, baseline, "6_12")
        self.assertNotIn(trace_key, base_requests)
        for case in baseline:
            self.assertIsNone(case.diagnostic)
            self.assertEqual(case.variant.attribute, ("benchmarks", "masstree", case.stack))
            self.assertNotIn(trace_key, base_per_case[case.name])

        # Unsupported stack (ix) is refused
        ix_only = planning.select(plugin, False, ["ix"])
        with self.assertRaisesRegex(Failure, "latency-breakdown"):
            planning.make_cases(plugin, ix_only, [1], diagnostic=stacks.LATENCY_BREAKDOWN)

        # Plugin without supports_latency_breakdown (smoke) is refused
        smoke = plugins.load("smoke")
        smoke_linux = planning.select(smoke, False, ["linux"])
        with self.assertRaisesRegex(Failure, "has no latency-trace build"):
            planning.make_cases(smoke, smoke_linux, [1], diagnostic=stacks.LATENCY_BREAKDOWN)

    def test_bare_check_timestamps_allows_latency_breakdown_without_hw_ts(self) -> None:
        from harness import bare
        import stacks

        self.assertFalse(stacks.NICS["ixgbe"]["hardware_timestamps"])
        ixgbe_site = {"site": "test-ixgbe", "nic": {"driver": "ixgbe"}}
        # Must NOT raise even though ixgbe has hardware_timestamps=False
        bare.check_timestamps(ixgbe_site, None, stacks.LATENCY_BREAKDOWN)
        bare.check_timestamps(ixgbe_site, {"client_timestamps": "kernel"}, stacks.LATENCY_BREAKDOWN)

    def test_latency_trace_session_and_hook_lifecycle(self) -> None:
        import latency_trace

        class StubProc:
            def __init__(self, argv: list[str]) -> None:
                self.args = argv
                self.pid = 4242
                self.returncode: int | None = None

            def poll(self) -> int | None:
                return self.returncode

        class StubSystem:
            def __init__(self, report_payload: dict, join_rc: int = 0) -> None:
                self.events: list[tuple] = []
                self.report_payload = report_payload
                self.join_rc = join_rc

            def run(self, argv, name, seconds, env=None, check=False, stdout=None):
                self.events.append(("run", name, list(argv)))
                if name == "latency-trace-join":
                    if self.join_rc == 0:
                        out_idx = argv.index("--out") + 1
                        out_path = Path(argv[out_idx])
                        out_path.parent.mkdir(parents=True, exist_ok=True)
                        out_path.write_text(json.dumps(self.report_payload), encoding="utf-8")
                    return self.join_rc, ""
                return 0, ""

            def start(self, argv, name, env=None, cwd=None, stdout=None):
                self.events.append(("start", name, list(argv)))
                proc = StubProc(list(argv))
                tdir_idx = argv.index("--trace-dir") + 1
                tdir = Path(argv[tdir_idx])
                (tdir / "ebpf_meta.json").write_text('{"mode": "test"}\n', encoding="utf-8")
                log_path = tdir / "ebpf.log"
                log_path.write_text("", encoding="utf-8")
                return proc, log_path

            def signal(self, proc, sig):
                self.events.append(("signal", int(sig)))
                if sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
                    proc.returncode = 0

            def wait(self, proc, seconds):
                self.events.append(("wait", seconds))
                if proc.returncode is None:
                    proc.returncode = 0
                return proc.returncode

        canned_report = {
            "metadata": {
                "stack": "linux",
                "driver_name": "ixgbe",
                "hw_rx_ts": False,
                "window_ms": 100.0,
                "matched_requests": 42,
                "unmatched_mux_requests": 0,
                "unmatched_rate": 0.0,
                "clock_sync_pairs": 4,
                "conservation_max_err_ns": 0,
                "ebpf_bpf_dropped": 0,
                "ebpf_records_dropped": 0,
                "ktrace_records_dropped": 0,
            },
            "stages_ns": {"total": {"count": 42, "p50": 5000.0, "p99": 9000.0}},
            "buckets_ns": {"exec": {"mean": 3000.0, "share_pct": 60.0}},
            "waterfalls": [],
        }

        with tempfile.TemporaryDirectory(prefix="sb_trace_sess_") as tmp:
            tmp_path = Path(tmp)
            tools_dir = tmp_path / "tools"
            work_dir = tmp_path / "work" / "latency-trace"
            out_dir = tmp_path / "out" / "case"

            # 1. Linux stack lifecycle + hook
            sys_linux = StubSystem(canned_report)
            sess_linux = latency_trace.LatencyTraceSession(
                system=sys_linux,
                stack="linux",
                work_dir=work_dir,
                out_dir=out_dir,
                trace_tools=tools_dir,
                server_interface="enp0s3",
                cpus=[0, 1, 2],
                port=2117,
                sleep=lambda _: None,
            )
            self.assertEqual(sess_linux.env_vars(), {"STACKBENCH_TRACE_DIR": str(work_dir)})

            sess_linux.start()
            hook = latency_trace.LatencyTraceHook(sess_linux)
            self.assertEqual(hook.key, "latency_trace")
            state = hook.begin(None, "get95-c8")
            fields, hook_problems = hook.end(None, "get95-c8", state)
            self.assertEqual(fields, {"window": "get95-c8", "traced": True})
            self.assertEqual(hook_problems, [])

            summary, problems = sess_linux.finish()
            self.assertEqual(problems, [])
            self.assertIsNotNone(summary)
            assert summary is not None
            self.assertEqual(summary["report"], "latency-breakdown.json")
            self.assertEqual(summary["metadata"]["matched_requests"], 42)
            self.assertTrue((out_dir / "latency-breakdown.json").is_file())

            # Verify exact ordering: init -> ebpf start -> open -> close -> finish(close -> SIGINT -> wait -> join)
            names = [e[1] if e[0] in ("run", "start") else e[0] for e in sys_linux.events]
            self.assertEqual(
                names,
                [
                    "latency-trace-init",
                    "latency-trace-ebpf",
                    "latency-trace-open",
                    "latency-trace-close",
                    "latency-trace-close",
                    "signal",
                    "wait",
                    "latency-trace-join",
                ],
            )
            ebpf_argv = sys_linux.events[1][2]
            self.assertIn("--mode", ebpf_argv)
            self.assertEqual(ebpf_argv[ebpf_argv.index("--mode") + 1], "linux")
            self.assertEqual(ebpf_argv[ebpf_argv.index("--iface") + 1], "enp0s3")
            self.assertEqual(ebpf_argv[ebpf_argv.index("--srv-port") + 1], "2117")
            self.assertEqual(ebpf_argv[ebpf_argv.index("--cpus") + 1], "0,1,2")

            # 2. DPDK stacks (ntcp / caladan) env vars & ebpf args
            for dpdk_stack in ("ntcp", "caladan"):
                sys_dpdk = StubSystem(canned_report)
                dpdk_work = tmp_path / f"work_{dpdk_stack}"
                dpdk_out = tmp_path / f"out_{dpdk_stack}"
                sess_dpdk = latency_trace.LatencyTraceSession(
                    system=sys_dpdk,
                    stack=dpdk_stack,
                    work_dir=dpdk_work,
                    out_dir=dpdk_out,
                    trace_tools=tools_dir,
                    server_interface="enp0s3",
                    cpus=[2, 0, 1],
                    port=2117,
                    sleep=lambda _: None,
                )
                self.assertEqual(
                    sess_dpdk.env_vars(),
                    {
                        "STACKBENCH_TRACE_DIR": str(dpdk_work),
                        "STACKBENCH_DPDK_TRACE": "1",
                    },
                )
                sess_dpdk.start()
                dpdk_ebpf_argv = sys_dpdk.events[1][2]
                self.assertEqual(dpdk_ebpf_argv[dpdk_ebpf_argv.index("--mode") + 1], "dpdk")
                self.assertNotIn("--iface", dpdk_ebpf_argv)
                self.assertNotIn("--srv-port", dpdk_ebpf_argv)
                self.assertEqual(dpdk_ebpf_argv[dpdk_ebpf_argv.index("--cpus") + 1], "0,1,2")
                _, dpdk_problems = sess_dpdk.finish()
                self.assertEqual(dpdk_problems, [])

            # 2b. gVisor stack launches --mode afpacket with --iface and --srv-port (no DPDK trace env)
            sys_gvisor = StubSystem(canned_report)
            gvisor_work = tmp_path / "work_gvisor"
            gvisor_out = tmp_path / "out_gvisor"
            sess_gvisor = latency_trace.LatencyTraceSession(
                system=sys_gvisor,
                stack="gvisor",
                work_dir=gvisor_work,
                out_dir=gvisor_out,
                trace_tools=tools_dir,
                server_interface="enp0s3",
                cpus=[2, 0, 1],
                port=2117,
                sleep=lambda _: None,
            )
            self.assertEqual(
                sess_gvisor.env_vars(),
                {"STACKBENCH_TRACE_DIR": str(gvisor_work)},
            )
            sess_gvisor.start()
            gvisor_ebpf_argv = sys_gvisor.events[1][2]
            self.assertEqual(gvisor_ebpf_argv[gvisor_ebpf_argv.index("--mode") + 1], "afpacket")
            self.assertEqual(gvisor_ebpf_argv[gvisor_ebpf_argv.index("--iface") + 1], "enp0s3")
            self.assertEqual(gvisor_ebpf_argv[gvisor_ebpf_argv.index("--srv-port") + 1], "2117")
            self.assertEqual(gvisor_ebpf_argv[gvisor_ebpf_argv.index("--cpus") + 1], "0,1,2")
            _, gvisor_problems = sess_gvisor.finish()
            self.assertEqual(gvisor_problems, [])

            # 3. Conservation error & join failure produce problems
            bad_report = json.loads(json.dumps(canned_report))
            bad_report["metadata"]["conservation_max_err_ns"] = 7
            sys_err = StubSystem(bad_report)
            sess_err = latency_trace.LatencyTraceSession(
                system=sys_err,
                stack="linux",
                work_dir=tmp_path / "work_err",
                out_dir=tmp_path / "out_err",
                trace_tools=tools_dir,
                server_interface="enp0s3",
                cpus=[0],
                port=2117,
                sleep=lambda _: None,
            )
            sess_err.start()
            _, err_problems = sess_err.finish()
            self.assertTrue(any("conservation" in p for p in err_problems), err_problems)

            # 3b. Records the tracer dropped fail the cell, each count by its name
            for key in ("ebpf_bpf_dropped", "ebpf_records_dropped", "ktrace_records_dropped"):
                drop_report = json.loads(json.dumps(canned_report))
                drop_report["metadata"][key] = 540_000
                sess_drop = latency_trace.LatencyTraceSession(
                    system=StubSystem(drop_report),
                    stack="mtcp",
                    work_dir=tmp_path / f"work_{key}",
                    out_dir=tmp_path / f"out_{key}",
                    trace_tools=tools_dir,
                    server_interface="enp0s3",
                    cpus=[0],
                    port=2117,
                    sleep=lambda _: None,
                )
                sess_drop.start()
                _, drop_problems = sess_drop.finish()
                self.assertEqual(drop_problems, [f"latency-breakdown {key} 540000 > 0: the tracer lost records"])

            sys_fail = StubSystem(canned_report, join_rc=2)
            sess_fail = latency_trace.LatencyTraceSession(
                system=sys_fail,
                stack="linux",
                work_dir=tmp_path / "work_fail",
                out_dir=tmp_path / "out_fail",
                trace_tools=tools_dir,
                server_interface="enp0s3",
                cpus=[0],
                port=2117,
                sleep=lambda _: None,
            )
            sess_fail.start()
            _, fail_problems = sess_fail.finish()
            self.assertTrue(any("stackbench-trace-join failed" in p for p in fail_problems), fail_problems)


class CompactRingTest(LatencyTraceTest):
    """Every LatencyTraceTest scenario again with its DPDK and socket-mux rings
    compact (version 2): the same exact stage times, buckets and C-vs-Python parity. mux_records_total counts
    the CONN records too."""

    def setUp(self) -> None:
        global COMPACT_RINGS
        COMPACT_RINGS = True

    def tearDown(self) -> None:
        global COMPACT_RINGS
        COMPACT_RINGS = False

    def test_zz_compact_rings_written(self) -> None:
        """Some scenario wrote compact rings (unittest runs this class's tests in name order, this one last)."""
        self.assertGreater(COMPACTED["compact"], 0, COMPACTED)
        print(f"compact rings: {dict(COMPACTED)}", file=sys.stderr)


class ConditionalBandsTest(unittest.TestCase):
    """conditional_bands_ns on synthetic per-request buckets, in join.py and in the C joiner's
    write_conditional_bands (a driver compiled with stackbench_trace_join.c feeds it MatchedRequests).

    Request i has rank p = 7919*i mod 1000 among 1000 (7919 is coprime with 1000) and buckets
    exec 1000+20p, notify_sync p%3, queue 7, preempt_direct 5(p%2), preempt_indirect 4[p%4==0]: the
    terms past exec add at most 11 < 20, so the bucket total strictly increases with p. A band
    [lo, hi) holds ranks floor(lo*n/100) <= r < floor(hi*n/100)."""

    NULL_BAND_MEANS = {"exec": None, "notify_sync": None, "queue": None, "preempt_direct": None,
                       "preempt_indirect": None}

    @staticmethod
    def _buckets(p: int) -> dict[str, int]:
        return {"exec": 1000 + 20 * p, "notify_sync": p % 3, "queue": 7, "preempt_direct": 5 * (p % 2),
                "preempt_indirect": 4 if p % 4 == 0 else 0}

    def _requests(self, n: int, step: int = 7919) -> list[tuple[int, dict[str, int]]]:
        return [(i, self._buckets(step * i % n)) for i in range(n)]

    def _empty(self, pct_lo: float, pct_hi: float) -> dict:
        return {"pct_lo": pct_lo, "pct_hi": pct_hi, "n": 0, "total_lo_ns": None, "total_hi_ns": None,
                "total_mean_ns": None, "mean_ns": dict(self.NULL_BAND_MEANS)}

    def _python(self, reqs: list[tuple[int, dict[str, int]]]) -> dict:
        from types import SimpleNamespace
        return join.conditional_bands([SimpleNamespace(request_id=rid, buckets_ns=b) for rid, b in reqs])

    _c_driver: str | None = None

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._c_driver is not None:
            shutil.rmtree(Path(cls._c_driver).parent)

    def _c(self, reqs: list[tuple[int, dict[str, int]]]) -> dict:
        cls = type(self)
        if cls._c_driver is None:
            cc = shutil.which("cc") or shutil.which("gcc")
            self.assertIsNotNone(cc, "a C compiler is required to build the C joiner's band driver")
            assert cc is not None
            build = Path(tempfile.mkdtemp(prefix="sb_trace_bands_"))
            driver = build / "bands_driver.c"
            driver.write_text(
                "#define main stackbench_trace_join_main\n"
                f'#include "{TRACE_DIR_SRC / "ebpf" / "stackbench_trace_join.c"}"\n'
                "#undef main\n"
                "int main(void) {\n"
                "    size_t n = 0, cap = 16;\n"
                "    MatchedRequest *m = (MatchedRequest *)xmalloc(cap * sizeof(*m));\n"
                "    unsigned rid;\n"
                "    long long b[NUM_BUCKETS];\n"
                '    while (scanf("%u %lld %lld %lld %lld %lld", &rid, &b[0], &b[1], &b[2], &b[3], &b[4]) == 6) {\n'
                "        if (n == cap) m = (MatchedRequest *)realloc(m, (cap *= 2) * sizeof(*m));\n"
                "        memset(&m[n], 0, sizeof(*m));\n"
                "        m[n].request_id = rid;\n"
                "        for (int k = 0; k < NUM_BUCKETS; k++) m[n].buckets[k] = b[k];\n"
                "        n++;\n"
                "    }\n"
                '    fputs("{\\n", stdout);\n'
                "    write_conditional_bands(stdout, m, n);\n"
                '    fputs("\\n}\\n", stdout);\n'
                "    free(m);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            exe = build / "bands_driver"
            res = subprocess.run(
                [cc, "-O2", "-std=c11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-pthread",
                 f"-I{EBPF_INC_DIR}", str(driver), "-o", str(exe), "-lm"],
                capture_output=True, text=True,
            )
            if res.returncode != 0:
                shutil.rmtree(build)
            self.assertEqual(res.returncode, 0, res.stderr)
            cls._c_driver = str(exe)
        stdin = "".join(f"{rid} " + " ".join(str(b[k]) for k in join.BUCKET_NAMES) + "\n" for rid, b in reqs)
        res = subprocess.run([cls._c_driver], input=stdin, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        return json.loads(res.stdout)["conditional_bands_ns"]

    def assert_bands(self, reqs: list[tuple[int, dict[str, int]]], expected: dict) -> None:
        self.assertEqual(self._python(reqs), expected)
        self.assertEqual(self._c(reqs), expected)

    def test_1000_requests(self) -> None:
        # p50: ranks 495..504; p99: ranks 985..994 (10 each). Means over the 10 ranks: exec 1000 + 20 x
        # mean rank; notify_sync, preempt_direct and preempt_indirect from p%3, p%2 and p%4 over the ranks.
        reqs = self._requests(1000)
        self.assertEqual(sorted(7919 * i % 1000 for i in range(1000)), list(range(1000)))
        expected = {
            "p50": {"pct_lo": 49.5, "pct_hi": 50.5, "n": 10, "total_lo_ns": 10912, "total_hi_ns": 11091,
                    "total_mean_ns": 11001.6,
                    "mean_ns": {"exec": 10990.0, "notify_sync": 0.9, "queue": 7.0, "preempt_direct": 2.5,
                                "preempt_indirect": 1.2}},
            "p99": {"pct_lo": 98.5, "pct_hi": 99.5, "n": 10, "total_lo_ns": 20713, "total_hi_ns": 20888,
                    "total_mean_ns": 20801.3,
                    "mean_ns": {"exec": 20790.0, "notify_sync": 1.0, "queue": 7.0, "preempt_direct": 2.5,
                                "preempt_indirect": 0.8}},
        }
        self.assert_bands(reqs, expected)
        # Input order does not matter, only (total, request_id).
        self.assert_bands(list(reversed(reqs)), expected)

    def test_ties_rank_by_request_id(self) -> None:
        # 100 requests of total 100 split exec = request_id, queue = 100 - request_id, given in
        # a scrambled order: p50 is rank 49 and p99 rank 98 (floor(49.5) .. floor(50.5), floor(98.5) ..
        # floor(99.5)), so request_ids 49 and 98.
        reqs = [(rid, {"exec": rid, "notify_sync": 0, "queue": 100 - rid, "preempt_direct": 0,
                       "preempt_indirect": 0}) for rid in (37 * i % 100 for i in range(100))]

        def one(rid: int, pct_lo: float, pct_hi: float) -> dict:
            return {"pct_lo": pct_lo, "pct_hi": pct_hi, "n": 1, "total_lo_ns": 100, "total_hi_ns": 100,
                    "total_mean_ns": 100.0,
                    "mean_ns": {"exec": float(rid), "notify_sync": 0.0, "queue": float(100 - rid),
                                "preempt_direct": 0.0, "preempt_indirect": 0.0}}

        self.assert_bands(reqs, {"p50": one(49, 49.5, 50.5), "p99": one(98, 98.5, 99.5)})

    def test_small_inputs(self) -> None:
        empty = {"p50": self._empty(49.5, 50.5), "p99": self._empty(98.5, 99.5)}
        # n = 0 and n = 1: floor(0.495) = floor(0.505) = 0, floor(0.985) = floor(0.995) = 0.
        self.assert_bands([], empty)
        self.assert_bands(self._requests(1), empty)
        # n = 99: p50 floor(49.005) = floor(49.995) = 49, empty; p99 floor(97.515) = 97 .. floor(98.505)
        # = 98, one request of rank 97: exec 2940, notify_sync 1, queue 7, preempt_direct 5.
        rank97 = {"pct_lo": 98.5, "pct_hi": 99.5, "n": 1, "total_lo_ns": 2953, "total_hi_ns": 2953,
                  "total_mean_ns": 2953.0,
                  "mean_ns": {"exec": 2940.0, "notify_sync": 1.0, "queue": 7.0, "preempt_direct": 5.0,
                              "preempt_indirect": 0.0}}
        self.assert_bands(self._requests(99, step=7), {"p50": self._empty(49.5, 50.5), "p99": rank97})


class CompactRingFormatTest(unittest.TestCase):
    """The compact format's own rules in both joiners: the header CPU, EXT records
    (HW timestamp, payload of 0xFFFF bytes or more), CONN records, and a malformed ring refused (negative
    controls: each joiner exits non-zero or raises)."""

    def _ring(self, tdir: Path, name: str, kind: int, body: bytes, *, tid: int = 7, pow_id: int = 0,
              cpu2: int = 3, flags2: int = 1, dropped: int = 0) -> Path:
        hdr = join.RING_HDR_STRUCT.pack(join.SB_RING_MAGIC, join.SB_RING_VERSION_COMPACT, kind, 70, tid, pow_id, 0,
                                        0, len(body), len(body), dropped, 2_000_000_000, b"x".ljust(32, b"\x00"),
                                        join.RING2_TAIL_STRUCT.pack(cpu2, flags2))
        path = tdir / name
        path.write_bytes(hdr + body)
        return path

    def test_decode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sb_trace_c2_") as tmp:
            tdir = Path(tmp)
            pkt = join.REC2_DPDK_PKT_STRUCT.pack(join.SB_REC_DPDK_RX, 1 | join.SB_REC2_F_EXT, 0, 100, 5000,
                                                 ip4("10.0.0.2"), ip4("10.0.0.1"), 40000, 80, 0xFFFF, 4)
            ext = join.REC2_DPDK_EXT_STRUCT.pack(join.SB_REC_DPDK_EXT, 0, 0, 70000, 123456)
            pkt2 = join.REC2_DPDK_PKT_STRUCT.pack(join.SB_REC_DPDK_RX, join.SB_REC2_F_CPU, 9, 200, 6000,
                                                  ip4("10.0.0.2"), ip4("10.0.0.1"), 40000, 80, 64, 1)
            path = self._ring(tdir, "dpdk_70_rx_p2_q0.ring", join.SB_RING_DPDK_RX, pkt + ext + pkt2, pow_id=2)
            hdr, _cs, _isn, rx, _tx, _idle, _mux, _s, _ts = join.read_ring_file(path, 0)
            self.assertEqual(hdr.records, 3)
            self.assertEqual([(p.payload_len, p.t0_raw, p.flags, p.cpu, p.tid, p.port_id, p.batch_len) for p in rx],
                             [(70000, 123456, 1, 3, 7, 2, 4), (64, 0, 0, 9, 7, 2, 1)])
            conn = join.REC2_CONN_STRUCT.pack(join.SB_REC_CONN, 0, 0, 5, ip4("10.0.0.2"), ip4("10.0.0.1"), 40000,
                                              80, 0)
            req = join.REC2_MUX_REQ_STRUCT.pack(join.SB_REC_MUX_REQ, 1, 0, 5, 9000, 10, 20, 30, 40, 64, 128)
            path = self._ring(tdir, "mux_70_w4.ring", join.SB_RING_MUX, conn + req, pow_id=4)
            hdr, _cs, _isn, _rx, _tx, _idle, mux, _s, _ts = join.read_ring_file(path, 1)
            m = mux[0]
            self.assertEqual((m.cli_ip, m.srv_ip, m.cli_port, m.srv_port, m.worker_id, m.tid, m.cpu, m.flags,
                              m.rx_bytes_end, m.tx_bytes_end, hdr.records),
                             (ip4("10.0.0.2"), ip4("10.0.0.1"), 40000, 80, 4, 7, 3, 1, 64, 128, 2))

    def test_malformed_refused(self) -> None:
        req = join.REC2_MUX_REQ_STRUCT.pack(join.SB_REC_MUX_REQ, 1, 0, 5, 9000, 10, 20, 30, 40, 64, 128)
        pkt_ext = join.REC2_DPDK_PKT_STRUCT.pack(join.SB_REC_DPDK_RX, join.SB_REC2_F_EXT, 0, 1, 2, 3, 4, 5, 6, 7, 1)
        pkt = join.REC2_DPDK_PKT_STRUCT.pack(join.SB_REC_DPDK_RX, 0, 0, 1, 2, 3, 4, 5, 6, 7, 1)
        cases = {
            "request without its CONN record": (join.SB_RING_MUX, req, 1),
            "EXT flag without an EXT record": (join.SB_RING_DPDK_RX, pkt_ext + pkt, 1),
            "no cpu anywhere": (join.SB_RING_DPDK_RX, pkt, 0),
            "zero type below write_idx": (join.SB_RING_DPDK_RX, pkt + b"\x00" * 32, 1),
        }
        join_bin = _find_trace_tool("stackbench-trace-join")
        for what, (kind, body, flags2) in cases.items():
            with self.subTest(what), tempfile.TemporaryDirectory(prefix="sb_trace_c2_bad_") as tmp:
                tdir = Path(tmp)
                write_ctrl_file(tdir, open_mono_ns=0, close_mono_ns=1)
                name = "mux_70_w0.ring" if kind == join.SB_RING_MUX else "dpdk_70_rx_p0_q0.ring"
                path = self._ring(tdir, name, kind, body, flags2=flags2)
                with self.assertRaises(ValueError):
                    join.read_ring_file(path, 0)
                if join_bin is not None:
                    res = subprocess.run([join_bin, "--trace-dir", str(tdir), "--stack", "ix", "--out",
                                          str(tdir / "out.json")], capture_output=True, text=True)
                    self.assertNotEqual(res.returncode, 0, what)
                    self.assertIn("compact ring", res.stderr)
        # the same request with its ring's drops counted is kept, 4-tuple unknown
        with tempfile.TemporaryDirectory(prefix="sb_trace_c2_drop_") as tmp:
            path = self._ring(Path(tmp), "mux_70_w0.ring", join.SB_RING_MUX, req, dropped=1)
            mux = join.read_ring_file(path, 0)[6]
            self.assertEqual((len(mux), mux[0].cli_port), (1, 0))


class FramedTrace:
    """A synthetic trace of one socket-mux worker over DPDK, as the tracers write it: compact (version 2) DPDK RX
    and TX rings, and the worker's ring, version 3 with one SB_REC_MUX_REQ_FRAMED per request (a framed worker)
    or version 2 with SB_REC_MUX_REQ. Times are ns (TSC = 2 * ns); a connection's byte offsets count from its
    first data byte, as the tracer's do. total() is a request's expected latency: from the RX packet holding
    its last byte to the TX packet holding its response's last byte."""

    BASE = 30_000_000_000
    SRV = ip4("10.0.2.1")
    SPORT = 2117
    CPU = 41
    PID = 4001

    def __init__(self) -> None:
        self.rx: list[bytes] = []
        self.tx: list[bytes] = []
        self.mux: list[bytes] = []
        self.conns: list[dict] = []
        self.requests: list[tuple[int, int, int]] = []  # (conn id, rx_end, tx_end) of each record

    @staticmethod
    def tsc(ns: int) -> int:
        return 2 * ns

    def conn(self) -> int:
        cid = len(self.conns) + 1
        c = {"cli": ip4("10.0.2.9"), "cport": 40000 + cid, "isn": {True: 1000 * cid, False: 7_000_000 * cid},
             "off": {True: 0, False: 0}, "pkts": {True: [], False: []}}
        self.conns.append(c)
        t = self.BASE + 100 * cid
        for is_rx, direction in ((True, join.SB_CONN_ISN_CLI_SYN), (False, join.SB_CONN_ISN_SRV_SYNACK)):
            (self.rx if is_rx else self.tx).append(join.REC2_CONN_ISN_STRUCT.pack(
                join.SB_REC_CONN_ISN, direction, 0, c["isn"][is_rx], self.tsc(t), c["cli"], self.SRV, c["cport"],
                self.SPORT, 0))
        self.mux.append(join.REC2_CONN_STRUCT.pack(join.SB_REC_CONN, 0, 0, cid, c["cli"], self.SRV, c["cport"],
                                                   self.SPORT, 0))
        return cid

    def pkt(self, cid: int, is_rx: bool, t: int, n: int) -> None:
        """The connection's next n data bytes in one direction, in one packet at time t."""
        c = self.conns[cid - 1]
        off = c["off"][is_rx]
        (self.rx if is_rx else self.tx).append(join.REC2_DPDK_PKT_STRUCT.pack(
            join.SB_REC_DPDK_RX if is_rx else join.SB_REC_DPDK_TX, 0, 0, (c["isn"][is_rx] + off) & 0xFFFFFFFF,
            self.tsc(t), c["cli"], self.SRV, c["cport"], self.SPORT, n, 1))
        c["pkts"][is_rx].append((off, off + n, t))
        c["off"][is_rx] = off + n

    def resend(self, cid: int, is_rx: bool, i: int, t: int) -> None:
        """A retransmitted copy of the connection's i-th packet in one direction, at time t: its sequence number
        and length, no new bytes. total() still takes the first copy's time."""
        c = self.conns[cid - 1]
        lo, hi, _t = c["pkts"][is_rx][i]
        (self.rx if is_rx else self.tx).append(join.REC2_DPDK_PKT_STRUCT.pack(
            join.SB_REC_DPDK_RX if is_rx else join.SB_REC_DPDK_TX, 0, 0, (c["isn"][is_rx] + lo) & 0xFFFFFFFF,
            self.tsc(t), c["cli"], self.SRV, c["cport"], self.SPORT, hi - lo, 1))

    def req(self, cid: int, rx_end: int, tx_end: int, *, t3: int | None, t4e: int, t4x: int, t5e: int, t5x: int,
            framed: bool = True) -> None:
        t = self.tsc
        self.mux.append(join.REC2_MUX_REQ_STRUCT.pack(
            join.SB_REC_MUX_REQ_FRAMED if framed else join.SB_REC_MUX_REQ,
            join.SB_MUX_FLAG_HAS_T3 if t3 is not None else 0, 0, cid, t(t5x),
            t(t5x) - t(t3) if t3 is not None else join.SB_DELTA_NONE, t(t5x) - t(t4e), t(t5x) - t(t4x),
            t(t5x) - t(t5e), rx_end & 0xFFFFFFFF, tx_end & 0xFFFFFFFF))
        self.requests.append((cid, rx_end, tx_end))

    def conn_name(self, cid: int) -> str:
        c = self.conns[cid - 1]
        return join.format_conn((c["cli"], c["cport"], self.SRV, self.SPORT))

    def total(self, cid: int, rx_end: int, tx_end: int) -> int:
        c = self.conns[cid - 1]
        t1 = next(t for lo, hi, t in c["pkts"][True] if lo < rx_end <= hi)
        t6 = next(t for lo, hi, t in c["pkts"][False] if lo < tx_end <= hi)
        return t6 - t1

    def _ring(self, path: Path, kind: int, version: int, recs: list[bytes], *, dropped: int = 0,
              stamp_alloc_fail: int = 0) -> None:
        body = b"".join(recs)
        tail = (join.RING3_TAIL_STRUCT.pack(self.CPU, join.SB_RING2_F_CPU, stamp_alloc_fail)
                if version == join.SB_RING_VERSION_FRAMED else join.RING2_TAIL_STRUCT.pack(self.CPU, join.SB_RING2_F_CPU))
        drv = (b"ntcp" if kind == join.SB_RING_MUX else b"net_ice").ljust(32, b"\x00")
        path.write_bytes(join.RING_HDR_STRUCT.pack(join.SB_RING_MAGIC, version, kind, self.PID, self.PID, 0, 0, 0,
                                                   len(body), len(body), dropped, 2_000_000_000, drv, tail) + body)

    def write(self, tdir: Path, *, mux_version: int = 3, dropped: int = 0, stamp_alloc_fail: int = 0,
              dpdk_version: int = 2) -> None:
        end = self.BASE + 100_000_000
        write_ctrl_file(tdir, open_mono_ns=self.BASE, close_mono_ns=end)
        cs = [join.REC_CLOCK_SYNC_STRUCT.pack(join.SB_REC_CLOCK_SYNC, 0, self.CPU, self.PID, self.tsc(m), m,
                                              self.tsc(m), 0, self.tsc(m), 0, b"\x00" * 8) for m in (self.BASE, end)]
        self._ring(tdir / f"dpdk_{self.PID}_rx_p0_q0.ring", join.SB_RING_DPDK_RX, dpdk_version, cs + self.rx)
        self._ring(tdir / f"dpdk_{self.PID}_tx_p0_q0.ring", join.SB_RING_DPDK_TX, dpdk_version, self.tx)
        self._ring(tdir / f"mux_{self.PID}_w0.ring", join.SB_RING_MUX, mux_version, cs + self.mux, dropped=dropped,
                   stamp_alloc_fail=stamp_alloc_fail)


class FramedRingTest(unittest.TestCase):
    """Version-3 socket-mux rings (a framed worker's: one record per request at its exact stream offsets) in both
    joiners, with exact C-vs-Python parity: pipelined batches of depth 2 to 200, requests split over recvs and
    packets, several requests per RX packet and responses per TX packet, interleaved connections, requests the
    tracer lost for want of stamp memory (degraded), requests and responses spanning several packets, requests
    sharing an RX segment (one of them a retransmitted copy), and a version-2 ring joined as before. Negative
    controls: the unframed records of the same pipelined traffic match
    one request per batch; a request whose response packet is missing leaves its RX end packet unclaimed; a
    ring holding the other version's request records, a version-3 DPDK ring and an unknown version are refused
    by both."""

    def setUp(self) -> None:
        self.join_bin = _find_trace_tool("stackbench-trace-join")

    def tearDown(self) -> None:
        if self.join_bin is None:
            self.skipTest("stackbench-trace-join not found: C joiner parity not checked")

    def join_both(self, tdir: Path, waterfalls: int = 1000) -> dict:
        report = join.join_trace(tdir, stack="ntcp", waterfalls_k=waterfalls)
        validate_report_schema(self, report)
        if self.join_bin is not None:
            res = subprocess.run([self.join_bin, "--trace-dir", str(tdir), "--stack", "ntcp", "--out",
                                  str(tdir / "c_report.json"), "--waterfalls", str(waterfalls)],
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads((tdir / "c_report.json").read_text(encoding="utf-8")), report)
        return report

    def assert_both_fail(self, tdir: Path, message: str) -> None:
        with self.assertRaises(ValueError) as cm:
            join.join_trace(tdir, stack="ntcp", waterfalls_k=5)
        self.assertIn(message, str(cm.exception))
        if self.join_bin is not None:
            res = subprocess.run([self.join_bin, "--trace-dir", str(tdir), "--stack", "ntcp", "--out",
                                  str(tdir / "c_report.json")], capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn(message, res.stderr)

    def assert_requests(self, report: dict, ft: FramedTrace, requests: list[tuple[int, int, int]] | None = None):
        """Every request matched to its own packets: each (connection, latency) once, none other."""
        requests = ft.requests if requests is None else requests
        got = Counter((wf["conn"], wf["total_ns"]) for wf in report["waterfalls"])
        want = Counter((ft.conn_name(c), ft.total(c, r, t)) for c, r, t in requests)
        self.assertEqual(report["metadata"]["matched_requests"], len(requests))
        self.assertEqual(got, want)

    @staticmethod
    def batches(ft: FramedTrace, cid: int, k: int, n_batches: int, *, framed: bool = True) -> None:
        """n_batches times: the client sends k requests, one packet each; one recv returns them all; the server
        answers each (one send, one TX packet) before it parses the next. Unframed (framed=False), the old
        tracer's view of it: one record per batch, its RX offset the batch's end, its TX offset and t5 those of
        the batch's first response."""
        c = ft.conns[cid - 1]
        t = ft.BASE + 1_000_000 + c["off"][True] * 1000
        rx_end, tx_end = c["off"][True], c["off"][False]
        for _b in range(n_batches):
            sizes = [20 + i % 5 for i in range(k)]
            for i in range(k):
                t += 100 + i
                ft.pkt(cid, True, t, sizes[i])
            t3 = t + 500
            t4e, t4x = t3 + 100, t3 + 300
            tcur = t4x
            batch_rx_end = rx_end + sum(sizes)
            for i in range(k):
                rx_end += sizes[i]
                t5e = tcur + 300 + 7 * i
                t5x = t5e + 150
                ft.pkt(cid, False, t5x + 50 + i, 40 + i % 3)
                tx_end += 40 + i % 3
                if framed:
                    ft.req(cid, rx_end, tx_end, t3=t3, t4e=t4e, t4x=t4x, t5e=t5e, t5x=t5x)
                elif i == 0:
                    ft.req(cid, batch_rx_end, tx_end, t3=t3, t4e=t4e, t4x=t4x, t5e=t5e, t5x=t5x, framed=False)
                tcur = t5x
            t = tcur + 10_000

    def assert_clean(self, meta: dict, n: int, rx_pkts: int, tx_pkts: int) -> None:
        self.assertEqual(meta["unmatched_mux_requests"], 0)
        self.assertEqual(meta["monotonic_clamp_count"], 0)
        self.assertEqual(meta["stale_t3_dropped_count"], 0)
        self.assertEqual(meta["mux_framed_requests"], n)
        self.assertEqual((meta["degraded"], meta["mux_stamp_alloc_fail"], meta["mux_records_dropped"]), (False, 0, 0))
        self.assertEqual((meta["rx_packets_claimed"], meta["rx_end_packets_unclaimed"]), (rx_pkts, 0))
        self.assertEqual(meta["rx_shared_requests"], 0)
        self.assertEqual((meta["tx_packets_claimed"], meta["tx_end_packets_unclaimed"]), (tx_pkts, 0))

    def test_depth_k_batches(self) -> None:
        """k requests in one recv: k records, each at its own RX and TX packet, every packet claimed once.
        The negative control, the same traffic as the unframed tracer recorded it (one record per batch),
        matches one request per batch; the end packets of its records are all claimed, so the end-packet counter
        cannot see the requests it never recorded."""
        for k in (2, 8, 32, 200):
            with self.subTest(k=k), tempfile.TemporaryDirectory(prefix="sb_trace_fr_k_") as tmp:
                tdir = Path(tmp)
                ft = FramedTrace()
                self.batches(ft, ft.conn(), k, 3)
                ft.write(tdir)
                report = self.join_both(tdir)
                self.assert_requests(report, ft)
                self.assert_clean(report["metadata"], 3 * k, 3 * k, 3 * k)
            with self.subTest(k=k, unframed=True), tempfile.TemporaryDirectory(prefix="sb_trace_fr_h1_") as tmp:
                tdir = Path(tmp)
                ft = FramedTrace()
                self.batches(ft, ft.conn(), k, 3, framed=False)
                ft.write(tdir, mux_version=join.SB_RING_VERSION_COMPACT)
                meta = self.join_both(tdir)["metadata"]
                self.assertEqual((meta["matched_requests"], meta["unmatched_mux_requests"]), (3, 0))
                self.assertEqual(meta["conservation_max_err_ns"], 0)
                self.assertEqual(meta["mux_framed_requests"], 0)
                self.assertEqual((meta["rx_packets_claimed"], meta["rx_end_packets_unclaimed"]), (3, 0))
                self.assertEqual(meta["rx_shared_requests"], 0)
                self.assertEqual((meta["tx_packets_claimed"], meta["tx_end_packets_unclaimed"]), (3, 0))

    def test_split_requests_and_shared_packets(self) -> None:
        """A request split over two RX packets and two recvs; three requests in one RX packet; three
        responses in one send and one TX packet. Each request anchors at the packet of its last byte."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_fr_split_") as tmp:
            tdir = Path(tmp)
            ft = FramedTrace()
            cid = ft.conn()
            t = ft.BASE + 2_000_000
            # P1: A (10) and B's first 4 bytes; recv 1; A answered.
            ft.pkt(cid, True, t, 14)
            t3a, t4ea, t4xa = t + 400, t + 500, t + 700
            ft.pkt(cid, False, t + 1250, 30)
            ft.req(cid, 10, 30, t3=t3a, t4e=t4ea, t4x=t4xa, t5e=t + 1000, t5x=t + 1200)
            # P2: B's last 6 bytes and C (12); recv 2 completes B (its t3 and t4 enter from recv 1, before P2).
            t += 5000
            ft.pkt(cid, True, t, 18)
            t3b, t4eb, t4xb = t + 400, t + 500, t + 700
            ft.pkt(cid, False, t + 1250, 31)
            ft.req(cid, 20, 61, t3=t3a, t4e=t4ea, t4x=t4xb, t5e=t + 1000, t5x=t + 1200)
            ft.pkt(cid, False, t + 1650, 32)
            ft.req(cid, 32, 93, t3=t3b, t4e=t4eb, t4x=t4xb, t5e=t + 1400, t5x=t + 1600)
            # P3: D, E, F (10 each) in one packet, one recv, each answered on its own.
            t += 5000
            ft.pkt(cid, True, t, 30)
            t3, t4e, t4x = t + 400, t + 500, t + 700
            tx_end = 93
            for i in range(3):
                t5e = t + 1000 + 400 * i
                ft.pkt(cid, False, t5e + 250, 20)
                tx_end += 20
                ft.req(cid, 42 + 10 * i, tx_end, t3=t3, t4e=t4e, t4x=t4x, t5e=t5e, t5x=t5e + 200)
            # P4: G, H, I in one packet, all parsed before one send carries their three responses.
            t += 5000
            ft.pkt(cid, True, t, 30)
            t3, t4e, t4x = t + 400, t + 500, t + 700
            ft.pkt(cid, False, t + 1250, 45)
            for i in range(3):
                ft.req(cid, 72 + 10 * i, tx_end + 15 * (i + 1), t3=t3, t4e=t4e, t4x=t4x, t5e=t + 1000, t5x=t + 1200)
            ft.write(tdir)
            report = self.join_both(tdir)
            self.assert_requests(report, ft)
            meta = report["metadata"]
            # B's recv 1 (t3, t4 enter) came before its last packet: one stale t3, one clamp, as for any request
            # split over recvs.
            self.assertEqual(meta["stale_t3_dropped_count"], 1)
            self.assertEqual(meta["monotonic_clamps_by_stage"], {"t4_enter_lt_t2": 1})
            self.assertEqual((meta["matched_requests"], meta["unmatched_mux_requests"]), (9, 0))
            self.assertEqual((meta["rx_packets_claimed"], meta["rx_end_packets_unclaimed"]), (4, 0))
            self.assertEqual(meta["rx_shared_requests"], 2 + 3 + 3)
            self.assertEqual((meta["tx_packets_claimed"], meta["tx_end_packets_unclaimed"]), (7, 0))

    def test_requests_sharing_an_rx_segment(self) -> None:
        """Three batches of k requests, each batch in one RX packet and each request answered by its own TX
        packet, then one request alone in its packet: every batch's k requests share their segment, the lone
        one shares none."""
        for k in (2, 8, 64):
            with self.subTest(k=k), tempfile.TemporaryDirectory(prefix="sb_trace_fr_shared_") as tmp:
                tdir = Path(tmp)
                ft = FramedTrace()
                cid = ft.conn()
                t = ft.BASE + 6_000_000
                rx_end = tx_end = 0
                for n in (k, k, k, 1):
                    ft.pkt(cid, True, t, 10 * n)
                    t3, t4e, t4x = t + 400, t + 500, t + 700
                    tcur = t4x
                    for _i in range(n):
                        rx_end += 10
                        t5e = tcur + 300
                        ft.pkt(cid, False, t5e + 250, 20)
                        tx_end += 20
                        ft.req(cid, rx_end, tx_end, t3=t3, t4e=t4e, t4x=t4x, t5e=t5e, t5x=t5e + 200)
                        tcur = t5e + 200
                    t = tcur + 10_000
                ft.write(tdir)
                report = self.join_both(tdir)
                self.assert_requests(report, ft)
                meta = report["metadata"]
                self.assertEqual((meta["matched_requests"], meta["unmatched_mux_requests"]), (3 * k + 1, 0))
                self.assertEqual((meta["rx_packets_claimed"], meta["rx_end_packets_unclaimed"]), (4, 0))
                self.assertEqual(meta["rx_shared_requests"], 3 * k)
                self.assertEqual((meta["tx_packets_claimed"], meta["tx_end_packets_unclaimed"]), (3 * k + 1, 0))

    def test_retransmitted_shared_segment_counts_once(self) -> None:
        """B, C and D arrive in one RX segment, which the client sends again 2 ms later; A came alone before.
        B is read before the copy and matches the first, C and D after it and match the copy: the two records
        are one segment of three requests, so all three share it (counting per packet record, B would share
        none and the count would be 2)."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_fr_rexmit_") as tmp:
            tdir = Path(tmp)
            ft = FramedTrace()
            cid = ft.conn()
            t = ft.BASE + 7_000_000
            ft.pkt(cid, True, t, 10)
            ft.pkt(cid, False, t + 1250, 20)
            ft.req(cid, 10, 20, t3=t + 400, t4e=t + 500, t4x=t + 700, t5e=t + 1000, t5x=t + 1200)
            t += 10_000
            t_first = t
            ft.pkt(cid, True, t_first, 30)
            ft.pkt(cid, False, t + 1250, 20)
            ft.req(cid, 20, 40, t3=t + 400, t4e=t + 500, t4x=t + 700, t5e=t + 1000, t5x=t + 1200)
            t_copy = t_first + 2_000_000
            ft.resend(cid, True, 1, t_copy)
            t = t_copy
            for i in range(2):
                t5e = t + 1000 + 400 * i
                ft.pkt(cid, False, t5e + 250, 20)
                ft.req(cid, 30 + 10 * i, 60 + 20 * i, t3=t + 400, t4e=t + 500, t4x=t + 700, t5e=t5e, t5x=t5e + 200)
            ft.write(tdir)
            report = self.join_both(tdir)
            got = Counter((wf["conn"], wf["total_ns"]) for wf in report["waterfalls"])
            name = ft.conn_name(cid)
            want = Counter([(name, 1250), (name, 1250), (name, 1250), (name, 1650)])
            self.assertEqual(got, want)
            meta = report["metadata"]
            self.assertEqual((meta["matched_requests"], meta["unmatched_mux_requests"]), (4, 0))
            self.assertEqual((meta["rx_packets_claimed"], meta["rx_end_packets_unclaimed"]), (2, 0))
            self.assertEqual(meta["rx_shared_requests"], 3)

    def test_interleaved_connections(self) -> None:
        """Two connections' batches of 4 arrive and are served interleaved: each request on its own
        connection's offsets and packets."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_fr_conns_") as tmp:
            tdir = Path(tmp)
            ft = FramedTrace()
            cids = (ft.conn(), ft.conn())
            t = ft.BASE + 3_000_000
            rx = {c: 0 for c in cids}
            tx = {c: 0 for c in cids}
            for _b in range(3):
                for i in range(4):
                    for c in cids:
                        t += 90 + 3 * c + i
                        ft.pkt(c, True, t, 25 + c)
                t3 = t + 300
                t4 = {c: (t3 + 100 * c, t3 + 100 * c + 50) for c in cids}
                tcur = t3 + 400
                for i in range(4):
                    for c in cids:
                        rx[c] += 25 + c
                        tcur += 300 + c
                        ft.pkt(c, False, tcur + 60, 50 + c)
                        tx[c] += 50 + c
                        ft.req(c, rx[c], tx[c], t3=t3, t4e=t4[c][0], t4x=t4[c][1], t5e=tcur - 100, t5x=tcur)
                t = tcur + 10_000
            ft.write(tdir)
            report = self.join_both(tdir)
            self.assert_requests(report, ft)
            self.assert_clean(report["metadata"], 24, 24, 24)

    def test_stamp_alloc_failure_degraded(self) -> None:
        """The tracer had no memory for the stamps of requests 3 and 4 of a batch of 8: no records for them,
        dropped 2, stamp_alloc_fail counted. degraded is set and the other six match their own packets; the
        lost requests' packets hold no record's end, so no end packet is unclaimed."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_fr_fail_") as tmp:
            tdir = Path(tmp)
            ft = FramedTrace()
            cid = ft.conn()
            self.batches(ft, cid, 8, 1)
            kept = [r for i, r in enumerate(ft.requests) if i not in (3, 4)]
            reqs = [rec for rec in ft.mux if rec[0] == join.SB_REC_MUX_REQ_FRAMED]
            ft.mux = [rec for rec in ft.mux if rec[0] != join.SB_REC_MUX_REQ_FRAMED]
            ft.mux += [rec for i, rec in enumerate(reqs) if i not in (3, 4)]
            ft.write(tdir, dropped=2, stamp_alloc_fail=3)
            report = self.join_both(tdir)
            self.assert_requests(report, ft, kept)
            meta = report["metadata"]
            self.assertEqual((meta["degraded"], meta["mux_stamp_alloc_fail"], meta["mux_records_dropped"]),
                             (True, 3, 2))
            self.assertEqual((meta["mux_framed_requests"], meta["unmatched_mux_requests"]), (6, 0))
            self.assertEqual((meta["rx_packets_claimed"], meta["rx_end_packets_unclaimed"]), (6, 0))
            self.assertEqual(meta["rx_shared_requests"], 0)
            self.assertEqual((meta["tx_packets_claimed"], meta["tx_end_packets_unclaimed"]), (6, 0))

    def test_requests_and_responses_spanning_packets(self) -> None:
        """Each of 5 requests arrives in 3 RX packets and its response leaves in 3 TX packets: each matches the
        packets of its last request and response byte, and no packet holding a request's end is unclaimed (the
        two before it in each direction hold none)."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_fr_span_") as tmp:
            tdir = Path(tmp)
            ft = FramedTrace()
            cid = ft.conn()
            t = ft.BASE + 5_000_000
            rx_end = tx_end = 0
            for i in range(5):
                for j, n in enumerate((1448, 1448, 300 + i)):
                    ft.pkt(cid, True, t + 100 * j, n)
                    rx_end += n
                t3, t4e, t4x = t + 600, t + 700, t + 900
                t5e, t5x = t + 2000, t + 2600
                for j, n in enumerate((1448, 1448, 500 + i)):
                    ft.pkt(cid, False, t5x + 50 + 40 * j, n)
                    tx_end += n
                ft.req(cid, rx_end, tx_end, t3=t3, t4e=t4e, t4x=t4x, t5e=t5e, t5x=t5x)
                t += 20_000
            ft.write(tdir)
            report = self.join_both(tdir)
            self.assert_requests(report, ft)
            self.assert_clean(report["metadata"], 5, 5, 5)

    def test_unmatched_request_leaves_its_end_unclaimed(self) -> None:
        """Negative control of the end-packet counter: the TX packet of request 2's response is missing from a
        batch of 4, so request 2 is unmatched and the RX packet holding its last byte, which no matched request
        took, counts once (its response's end packet is not there to count)."""
        with tempfile.TemporaryDirectory(prefix="sb_trace_fr_miss_") as tmp:
            tdir = Path(tmp)
            ft = FramedTrace()
            cid = ft.conn()
            self.batches(ft, cid, 4, 1)
            c = ft.conns[cid - 1]
            lo, _hi, _t = c["pkts"][False][2]
            seq = (c["isn"][False] + lo) & 0xFFFFFFFF
            txs = [rec for rec in ft.tx if rec[0] == join.SB_REC_DPDK_TX and
                   join.REC2_DPDK_PKT_STRUCT.unpack(rec)[3] == seq]
            self.assertEqual(len(txs), 1)
            ft.tx.remove(txs[0])
            ft.write(tdir)
            report = self.join_both(tdir)
            self.assert_requests(report, ft, [r for i, r in enumerate(ft.requests) if i != 2])
            meta = report["metadata"]
            self.assertEqual(meta["unmatched_mux_requests"], 1)
            self.assertEqual((meta["rx_packets_claimed"], meta["rx_end_packets_unclaimed"]), (3, 1))
            self.assertEqual(meta["rx_shared_requests"], 0)
            self.assertEqual((meta["tx_packets_claimed"], meta["tx_end_packets_unclaimed"]), (3, 0))

    def test_version2_ring_joins_as_before(self) -> None:
        """Unpipelined traffic, where the unframed tracer's records are per-request too: the version-2 ring of
        type-6 records and the version-3 ring of type-13 records with the same fields join to the same report
        (but for mux_framed_requests), every request matched."""
        reports = {}
        for framed in (False, True):
            with tempfile.TemporaryDirectory(prefix="sb_trace_fr_v2_") as tmp:
                tdir = Path(tmp)
                ft = FramedTrace()
                cid = ft.conn()
                t = ft.BASE + 4_000_000
                for i in range(20):
                    ft.pkt(cid, True, t, 30 + i)
                    ft.pkt(cid, False, t + 2100 + 3 * i, 60 + i)
                    ft.req(cid, ft.conns[0]["off"][True], ft.conns[0]["off"][False], t3=t + 300, t4e=t + 400,
                           t4x=t + 600, t5e=t + 1500, t5x=t + 2000 + i, framed=framed)
                    t += 20_000
                ft.write(tdir, mux_version=join.SB_RING_VERSION_FRAMED if framed else join.SB_RING_VERSION_COMPACT)
                report = self.join_both(tdir)
                self.assert_requests(report, ft)
                self.assert_clean(report["metadata"], 20 if framed else 0, 20, 20)
                report["metadata"].pop("mux_framed_requests")
                reports[framed] = report
        self.assertEqual(reports[False], reports[True])

    def test_mixed_or_unknown_versions_refused(self) -> None:
        """A version-3 ring holding an unframed record, a version-2 ring holding a framed one, a version-3 DPDK
        ring and a ring of an unknown version: both joiners refuse each."""
        def trace(framed: bool) -> FramedTrace:
            ft = FramedTrace()
            self.batches(ft, ft.conn(), 2, 1, framed=framed)
            return ft
        cases = (
            ("MUX_REQ type 6 in a version-3 ring", trace(False), {"mux_version": join.SB_RING_VERSION_FRAMED}),
            ("MUX_REQ type 13 in a version-2 ring", trace(True), {"mux_version": join.SB_RING_VERSION_COMPACT}),
            ("version-3 ring of kind 1, not socket-mux", trace(True), {"dpdk_version": join.SB_RING_VERSION_FRAMED}),
            ("Invalid ring header in", trace(True), {"mux_version": 4}),
        )
        for message, ft, kw in cases:
            with self.subTest(message), tempfile.TemporaryDirectory(prefix="sb_trace_fr_bad_") as tmp:
                tdir = Path(tmp)
                ft.write(tdir, **kw)
                self.assert_both_fail(tdir, message)


class ShortRingFileTest(unittest.TestCase):
    """A ring file cut to its header and written records, as rings are archived (128 + write_idx slots of 64 B in
    version 1, 128 + write_idx bytes in versions 2 and 3), reads and joins as its preallocated file does in both
    joiners, in version 1 also when write_idx ran past a full ring's capacity. A file holding fewer than
    min(write_idx, capacity) records, cut on a record boundary or inside a record, is refused by both instead of
    read as fewer records."""

    HDR = join.RING_HDR_STRUCT.size
    SLACK = 4096  # zero bytes a compact ring's file holds past write_idx

    join_both = FramedRingTest.join_both
    assert_both_fail = FramedRingTest.assert_both_fail

    def setUp(self) -> None:
        self.join_bin = _find_trace_tool("stackbench-trace-join")

    def tearDown(self) -> None:
        if self.join_bin is None:
            self.skipTest("stackbench-trace-join not found: the C joiner not checked")

    @staticmethod
    def header(path: Path) -> list:
        return list(join.RING_HDR_STRUCT.unpack_from(path.read_bytes(), 0))

    def set_header(self, path: Path, **fields: int) -> None:
        """Rewrites the header's capacity (field 8) or write_idx (field 9), keeping the records."""
        raw = path.read_bytes()
        hdr = self.header(path)
        for name, value in fields.items():
            hdr[{"capacity": 8, "write_idx": 9}[name]] = value
        path.write_bytes(join.RING_HDR_STRUCT.pack(*hdr) + raw[self.HDR:])

    def preallocate(self, path: Path) -> None:
        """A compact ring as its tracer's file holds it: SLACK zero bytes of capacity past write_idx."""
        self.set_header(path, capacity=self.header(path)[8] + self.SLACK)
        with path.open("ab") as f:
            f.write(b"\x00" * self.SLACK)

    @staticmethod
    def records(path: Path) -> tuple:
        hdr, *recs = join.read_ring_file(path, 0)
        return (hdr.version, hdr.capacity, hdr.write_idx, hdr.records, *recs)

    @staticmethod
    def trace(framed: bool) -> FramedTrace:
        ft = FramedTrace()
        cid = ft.conn()
        t = ft.BASE + 4_000_000
        for i in range(20):
            ft.pkt(cid, True, t, 30 + i)
            ft.pkt(cid, False, t + 2100 + 3 * i, 60 + i)
            ft.req(cid, ft.conns[0]["off"][True], ft.conns[0]["off"][False], t3=t + 300, t4e=t + 400,
                   t4x=t + 600, t5e=t + 1500, t5x=t + 2000 + i, framed=framed)
            t += 20_000
        return ft

    def test_compact_cut_to_written_length(self) -> None:
        """Version-2 DPDK rings with a version-2 or version-3 socket-mux ring: each ring cut to 128 + write_idx
        bytes reads the records of its preallocated file, and the cut trace joins to the same report, every
        request matched."""
        for mux_version in (join.SB_RING_VERSION_COMPACT, join.SB_RING_VERSION_FRAMED):
            with self.subTest(mux_version=mux_version), tempfile.TemporaryDirectory(prefix="sb_trace_cut_") as tmp:
                full, cut = Path(tmp) / "full", Path(tmp) / "cut"
                full.mkdir()
                ft = self.trace(mux_version == join.SB_RING_VERSION_FRAMED)
                ft.write(full, mux_version=mux_version)
                rings = sorted(p.name for p in full.glob("*.ring"))
                self.assertEqual(len(rings), 3)
                for name in rings:
                    self.preallocate(full / name)
                shutil.copytree(full, cut)
                for name in rings:
                    write_idx = self.header(cut / name)[9]
                    os.truncate(cut / name, self.HDR + write_idx)
                    self.assertEqual((full / name).stat().st_size - (cut / name).stat().st_size, self.SLACK)
                    self.assertEqual(self.records(cut / name), self.records(full / name))
                report = self.join_both(cut)
                self.assertEqual(report["metadata"]["matched_requests"], 20)
                self.assertEqual(report, self.join_both(full))

    def test_compact_cut_short_refused(self) -> None:
        """Each ring of the trace, preallocated, cut one record short of write_idx (its last record: a packet,
        or a request) or 5 bytes into its last record: both joiners refuse it, naming the bytes the file holds
        and write_idx."""
        pid = FramedTrace.PID
        last = {f"dpdk_{pid}_rx_p0_q0.ring": join.REC2_DPDK_PKT_STRUCT.size,
                f"dpdk_{pid}_tx_p0_q0.ring": join.REC2_DPDK_PKT_STRUCT.size,
                f"mux_{pid}_w0.ring": join.REC2_MUX_REQ_STRUCT.size}
        for mux_version in (join.SB_RING_VERSION_COMPACT, join.SB_RING_VERSION_FRAMED):
            ft = self.trace(mux_version == join.SB_RING_VERSION_FRAMED)
            for name, rec_size in last.items():
                for short in (rec_size, 5):
                    with self.subTest(mux_version=mux_version, ring=name, short=short), \
                            tempfile.TemporaryDirectory(prefix="sb_trace_short_") as tmp:
                        tdir = Path(tmp)
                        ft.write(tdir, mux_version=mux_version)
                        ring = tdir / name
                        self.preallocate(ring)
                        write_idx = self.header(ring)[9]
                        os.truncate(ring, self.HDR + write_idx - short)
                        self.assert_both_fail(
                            tdir, f"{write_idx - short} record bytes in the file, write_idx {write_idx} "
                                  f"claims {write_idx}")

    def v1_trace(self, tdir: Path, *, capacity: int, write_idx: int | None = None) -> Path:
        """A version-1 DPDK RX ring of 2 clock syncs and 3 packets in `capacity` slots; write_idx, if given,
        rewritten (past capacity: a full ring that went on counting)."""
        base = 30_000_000_000
        write_ctrl_file(tdir, open_mono_ns=base, close_mono_ns=base + 100_000_000)
        recs = [rec_clock_sync(flags=0, cpu=3, tid=7, rdtsc_lo=2 * m, mono_ns=m, rdtsc_mid=2 * m)
                for m in (base, base + 100_000_000)]
        recs += [rec_dpdk_pkt(is_rx=True, flags=0, cpu=3, tid=7, rdtsc=2 * (base + 1000 * i), t0_nic_raw=0,
                              cli_ip=ip4("10.0.0.2"), srv_ip=ip4("10.0.0.1"), cli_port=40000, srv_port=80,
                              tcp_seq=100 * i, payload_len=100) for i in range(3)]
        ring = write_ring_file(tdir / "dpdk_70_rx_p0_q0.ring", kind=join.SB_RING_DPDK_RX, pid=70, tid=7,
                               port_or_worker=0, queue_id=0, hw_rx_ts=False, records=recs, capacity=capacity)
        self.assertEqual(self.header(ring)[1], join.SB_RING_VERSION)
        if write_idx is not None:
            self.set_header(ring, write_idx=write_idx)
        return ring

    def test_v1_cut_to_written_length(self) -> None:
        """5 records in 16 slots, cut to 128 + 5 x 64 B; 5 records filling 5 slots with write_idx 9, the file
        exactly 128 + 5 x 64 B: each reads the records of the preallocated file, and joins to its report."""
        for capacity, write_idx in ((16, None), (5, 9)):
            with self.subTest(capacity=capacity, write_idx=write_idx), \
                    tempfile.TemporaryDirectory(prefix="sb_trace_cut1_") as tmp:
                full, cut = Path(tmp) / "full", Path(tmp) / "cut"
                full.mkdir()
                ring = self.v1_trace(full, capacity=capacity, write_idx=write_idx)
                shutil.copytree(full, cut)
                os.truncate(cut / ring.name, self.HDR + 5 * join.REC_SIZE)
                self.assertEqual(ring.stat().st_size, self.HDR + capacity * join.REC_SIZE)
                recs = self.records(cut / ring.name)
                self.assertEqual(recs, self.records(ring))
                self.assertEqual((len(recs[4]), len(recs[6])), (2, 3))  # clock syncs, RX packets
                self.assertEqual(self.join_both(cut), self.join_both(full))

    def test_v1_cut_short_refused(self) -> None:
        """The same rings cut one slot short of min(write_idx, capacity) = 5, or 5 bytes into the last slot: both
        joiners refuse each, naming the slots the file holds and write_idx."""
        for capacity, write_idx in ((16, None), (5, 9)):
            for size in (4 * join.REC_SIZE, 5 * join.REC_SIZE - 5):
                with self.subTest(capacity=capacity, write_idx=write_idx, size=size), \
                        tempfile.TemporaryDirectory(prefix="sb_trace_short1_") as tmp:
                    tdir = Path(tmp)
                    ring = self.v1_trace(tdir, capacity=capacity, write_idx=write_idx)
                    os.truncate(ring, self.HDR + size)
                    self.assert_both_fail(tdir, f"holds 4 record slots, write_idx {write_idx or 5} claims 5")


if __name__ == "__main__":
    unittest.main()
