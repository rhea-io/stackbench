#!/usr/bin/env python3
"""Offline joiner and 5-bucket latency attribution for Stackbench.

The buckets partition each request's [t_start, T6] by interval arithmetic, so their sum equals the latency
by construction; conservation_max_err_ns is a self-check of that arithmetic (nonzero only on a joiner
bookkeeping bug), not evidence that a trace is valid.

Reads binary trace files produced in STACKBENCH_TRACE_DIR:
  - ctrl                           (64B window control file)
  - ebpf_meta.json                 (optional eBPF/PHC metadata)
  - dpdk_<pid>_rx_p<port>_q<q>.ring
  - dpdk_<pid>_tx_p<port>_q<q>.ring
  - mux_<pid>_w<wid>.ring
  - ebpf_<pid>.ring
  - ktrace_<pid>.ring              (in-kernel tracer, TSC clock domain)

Pure Python 3.10+ stdlib only. Executable as CLI and importable as a module.
"""
from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import socket
import struct
import sys
from typing import Any, Iterable, Optional

# ============================================================================
# Binary Wire Format Constants (matches sb_trace_wire.h / DPDK / socket-mux)
# ============================================================================

SB_CTRL_MAGIC = 0x53425443  # "SBTC"
SB_CTRL_VERSION = 1

SB_RING_MAGIC = 0x53425247  # "SBRG"
SB_RING_VERSION = 1
# Compact rings (DPDK and socket-mux; sb_trace_wire.h's version-2 block): a byte
# stream of whole records, each sized by its type, with the per-ring constants in the header.
SB_RING_VERSION_COMPACT = 2
# Version 3: the socket-mux ring of a framed worker (sb_trace_wire.h): version 2's records but SB_REC_MUX_REQ_FRAMED
# for SB_REC_MUX_REQ (one per request, exact byte offsets), stamp_alloc_fail in the header.
SB_RING_VERSION_FRAMED = 3
SB_RING2_F_CPU = 1 << 0
SB_REC2_F_CPU = 0x80
SB_REC2_F_EXT = 0x40

SB_RING_DPDK_RX = 1
SB_RING_DPDK_TX = 2
SB_RING_MUX = 3
SB_RING_EBPF = 4
SB_RING_KTRACE = 5

SB_RING_CLOCK_MONO_NS = 0
SB_RING_CLOCK_TSC = 1

SB_REC_NONE = 0
SB_REC_CLOCK_SYNC = 1
SB_REC_CONN_ISN = 2
SB_REC_DPDK_RX = 3
SB_REC_DPDK_TX = 4
SB_REC_IDLE_EDGE = 5
SB_REC_MUX_REQ = 6
SB_REC_EBPF_RX = 7
SB_REC_EBPF_TX = 8
SB_REC_EBPF_SCHED = 9
SB_REC_TX_SUBMIT = 10
SB_REC_CONN = 11
SB_REC_DPDK_EXT = 12
SB_REC_MUX_REQ_FRAMED = 13

SB_DELTA_NONE = 0xFFFFFFFF

SB_CLOCK_SYNC_HAS_NIC_CLK = 1 << 0
SB_CLOCK_SYNC_HAS_PHC_NS = 1 << 1

SB_CONN_ISN_CLI_SYN = 0
SB_CONN_ISN_SRV_SYNACK = 1
SB_CONN_ISN_LINUX_RX_BASE = 2
SB_CONN_ISN_LINUX_TX_BASE = 3

SB_DPDK_FLAG_HAS_T0_HW = 1 << 0

SB_IDLE_LAYER_DPDK_RX = 0
SB_IDLE_LAYER_MUX_EPOLL = 1
SB_IDLE_STATE_EXIT = 0
SB_IDLE_STATE_ENTER = 1
SB_IDLE_STATE_SPAN = 2

SB_MUX_FLAG_HAS_T3 = 1 << 0

SB_EBPF_FLAG_HAS_T0_HW = 1 << 0
SB_EBPF_FLAG_HAS_T1_SW = 1 << 1
SB_EBPF_FLAG_T1_TSC = 1 << 2

SB_KTRACE_F_RX_TSC = 1 << 0
SB_KTRACE_F_NETIF_RX = 1 << 1
# K2 RX / netif-RX record flag: t0_hw holds the skb's NIC hardware stamp (PHC ns); the same bit as
# SB_EBPF_FLAG_HAS_T0_HW.
SB_KTRACE_PKT_HAS_T0_HW = 1 << 0
assert SB_KTRACE_PKT_HAS_T0_HW == SB_EBPF_FLAG_HAS_T0_HW

T_START_MODES = ("auto", "sw")

SB_SCHED_SWITCH = 1
SB_SCHED_WAKING = 2
SB_SCHED_IRQ_ENTRY = 3
SB_SCHED_IRQ_EXIT = 4
SB_SCHED_SOFTIRQ_ENTRY = 5
SB_SCHED_SOFTIRQ_EXIT = 6
SB_SCHED_IRQ_SPAN = 7
SB_SCHED_SOFTIRQ_SPAN = 8

LINUX_NET_RX_SOFTIRQ = 3  # enum { HI, TIMER, NET_TX, NET_RX, ... }

CTRL_STRUCT = struct.Struct("<IIIIQQ32s")
RING_HDR_STRUCT = struct.Struct("<IIIIIIIIQQQQ32s32s")

REC_SIZE = 64
REC_CLOCK_SYNC_STRUCT = struct.Struct("<BBHIQQQQQQ8s")
REC_CONN_ISN_STRUCT = struct.Struct("<BBHIQIIHHIQ24s")
REC_DPDK_PKT_STRUCT = struct.Struct("<BBHIQQIIHHIIHHHH12s")
REC_IDLE_EDGE_STRUCT = struct.Struct("<BBBBHHQIIIIQ24s")
REC_MUX_REQ_STRUCT = struct.Struct("<BBHIQIIIIIIHHIIIII")
REC_EBPF_PKT_STRUCT = struct.Struct("<BBHIQQQIIHHII12s")
REC_EBPF_SCHED_STRUCT = struct.Struct("<BBHIQIIQII24x")
REC_TX_SUBMIT_STRUCT = struct.Struct("<BBHIQQII32s")
RING2_TAIL_STRUCT = struct.Struct("<4xHH24x")
RING3_TAIL_STRUCT = struct.Struct("<4xHHQ16x")
REC2_CONN_ISN_STRUCT = struct.Struct("<BBHIQIIHHB3x")
REC2_DPDK_PKT_STRUCT = struct.Struct("<BBHIQIIHHHH")
REC2_DPDK_EXT_STRUCT = struct.Struct("<BBHIQ")
REC2_IDLE_EDGE_STRUCT = struct.Struct("<BBBBHHQQ")
REC2_MUX_REQ_STRUCT = struct.Struct("<BBHIQIIIIII")
REC2_CONN_STRUCT = struct.Struct("<BBHIIIHHI")
REC2_TX_SUBMIT_STRUCT = struct.Struct("<BBHIQQ")
REC2_SIZE = {
    SB_REC_CLOCK_SYNC: 64,
    SB_REC_CONN_ISN: REC2_CONN_ISN_STRUCT.size,
    SB_REC_DPDK_RX: REC2_DPDK_PKT_STRUCT.size,
    SB_REC_DPDK_TX: REC2_DPDK_PKT_STRUCT.size,
    SB_REC_IDLE_EDGE: REC2_IDLE_EDGE_STRUCT.size,
    SB_REC_MUX_REQ: REC2_MUX_REQ_STRUCT.size,
    SB_REC_TX_SUBMIT: REC2_TX_SUBMIT_STRUCT.size,
    SB_REC_CONN: REC2_CONN_STRUCT.size,
    SB_REC_DPDK_EXT: REC2_DPDK_EXT_STRUCT.size,
    SB_REC_MUX_REQ_FRAMED: REC2_MUX_REQ_STRUCT.size,
}

assert CTRL_STRUCT.size == 64
assert RING_HDR_STRUCT.size == 128
assert REC_CLOCK_SYNC_STRUCT.size == 64
assert REC_CONN_ISN_STRUCT.size == 64
assert REC_DPDK_PKT_STRUCT.size == 64
assert REC_IDLE_EDGE_STRUCT.size == 64
assert REC_MUX_REQ_STRUCT.size == 64
assert REC_EBPF_PKT_STRUCT.size == 64
assert REC_EBPF_SCHED_STRUCT.size == 64
assert REC_TX_SUBMIT_STRUCT.size == 64

MAX_T0_SANITY_NS = 50_000_000  # 50 ms upper sanity bound for T1 - T0
MAX_SKB_TS_DIFF_NS = 60_000_000_000  # 60 s tolerance for mono vs realtime check

BUCKET_NAMES = (
    "exec",
    "notify_sync",
    "queue",
    "preempt_direct",
    "preempt_indirect",
)

STAGE_NAMES = (
    "total",
    "t0_to_t1",
    "t1_to_t2",
    "t2_to_t3",
    "t3_to_t4_enter",
    "t4_enter_to_t4_exit",
    "t4_exit_to_t5_enter",
    "t5_enter_to_t5_exit",
    "t5_enter_to_t6",
    "t5_exit_to_t6",
)


# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class CtrlState:
    magic: int
    version: int
    active: int
    window_id: int
    open_mono_ns: int
    close_mono_ns: int


@dataclass
class RingHeader:
    path: Path
    kind: int
    pid: int
    tid: int
    port_or_worker: int
    queue_id: int
    hw_rx_ts: bool
    capacity: int
    write_idx: int
    dropped: int
    tsc_hz_hint: int
    driver_name: str
    clock_domain: int = SB_RING_CLOCK_MONO_NS
    version: int = SB_RING_VERSION
    records: int = 0  # records in the ring (write_idx for version 1, which counts slots)
    stamp_alloc_fail: int = 0  # version 3: stamps the tracer had no memory for


@dataclass
class ClockSyncRec:
    ring_idx: int
    pid: int
    port_id: int
    flags: int
    cpu: int
    tid: int
    rdtsc_lo: int
    mono_ns: int
    rdtsc_mid: int
    nic_clk_ticks: int
    rdtsc_hi: int
    aux: int


@dataclass
class ConnIsnRec:
    dir: int
    cpu: int
    tid: int
    ts: int
    cli_ip: int
    srv_ip: int
    cli_port: int
    srv_port: int
    first_data_seq: int
    byte_offset: int
    ring_idx: int
    pid: int
    mono_ns: int = 0


@dataclass
class PktRec:
    source: str  # "dpdk" or "ebpf"
    is_rx: bool
    ring_idx: int
    pid: int
    flags: int
    cpu: int
    tid: int
    raw_ts: int           # rdtsc for dpdk; t2_or_t6_mono_ns for ebpf
    t0_raw: int           # t0_nic_raw for dpdk; t0_hwtstamp_ns for ebpf
    t1_sw_raw: int        # 0 for dpdk; t1_skb_tstamp_ns for ebpf
    cli_ip: int
    srv_ip: int
    cli_port: int
    srv_port: int
    tcp_seq: int
    payload_len: int
    port_id: int = 0
    queue_id: int = 0
    batch_len: int = 0
    batch_idx: int = 0
    # Calibrated CLOCK_MONOTONIC timestamps (ns)
    t0_mono_ns: Optional[int] = None
    t1_mono_ns: int = 0
    t2_or_t6_mono_ns: int = 0
    t1_sw_valid: bool = False
    # TSC-domain rings: t0_raw (PHC ns) mapped PHC -> TSC -> CLOCK_MONOTONIC, before the sanity check
    t0_tsc_mono_ns: Optional[int] = None


@dataclass
class IdleEdgeRec:
    ring_idx: int
    pid: int
    layer: int
    state: int
    cpu: int
    raw_ts: int
    tid: int
    port_or_worker: int
    queue_id: int
    mono_ns: int = 0
    enter_raw_ts: int = 0
    enter_mono_ns: int = 0


@dataclass
class MuxReqRec:
    ring_idx: int
    pid: int
    flags: int
    cpu: int
    tid: int
    t5_send_exit_raw: int
    dt3_epoll_ret: int
    dt4_recv_enter: int
    dt4_recv_exit: int
    dt5_send_enter: int
    cli_ip: int
    srv_ip: int
    cli_port: int
    srv_port: int
    rx_bytes_end: int
    tx_bytes_end: int
    rx_len: int
    tx_len: int
    worker_id: int
    # Calibrated CLOCK_MONOTONIC timestamps (ns)
    t3_mono_ns: Optional[int] = None
    t4_enter_mono_ns: int = 0
    t4_exit_mono_ns: int = 0
    t5_enter_mono_ns: int = 0
    t5_exit_mono_ns: int = 0
    framed: bool = False  # SB_REC_MUX_REQ_FRAMED: one request, its exact offsets


@dataclass
class SchedRec:
    subtype: int
    cpu: int
    tid: int
    mono_ns: int
    prev_pid: int
    next_pid: int
    prev_state: int
    prev_tgid: int = 0
    next_tgid: int = 0
    ring_idx: int = 0
    pid: int = 0


@dataclass
class TxSubmitRec:
    ring_idx: int
    pid: int
    cpu: int
    tid: int
    enter_ts: int
    exit_ts: int
    worker_id: int
    submitted: int


@dataclass
class MatchedRequest:
    request_id: int
    source: str
    conn_key: tuple[int, int, int, int]
    mux: MuxReqRec
    rx_pkt: PktRec
    tx_pkt: PktRec
    t0: Optional[int]
    t1: int
    t2: int
    t3: Optional[int]
    t4_enter: int
    t4_exit: int
    t5_enter: int
    t5_exit: int
    t6: int
    t_start: int
    total_ns: int
    # T1 - T0 of a request whose NIC stamp converted (the start under --t-start auto), else None
    nic_t0_to_t1_ns: Optional[int] = None
    stages_ns: dict[str, Optional[int]] = field(default_factory=dict)
    buckets_ns: dict[str, int] = field(default_factory=dict)
    preceding_requests: list[int] = field(default_factory=list)


# ============================================================================
# Interval Algebra (exact half-open integer intervals [lo, hi))
# ============================================================================

Interval = tuple[int, int]


def merge_intervals(ivs: Iterable[Interval]) -> list[Interval]:
    cleaned = [(lo, hi) for lo, hi in ivs if hi > lo]
    if not cleaned:
        return []
    cleaned.sort()
    merged: list[Interval] = [cleaned[0]]
    for lo, hi in cleaned[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi:
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            merged.append((lo, hi))
    return merged


def intersect_intervals(a: list[Interval], b: list[Interval]) -> list[Interval]:
    if not a or not b:
        return []
    res: list[Interval] = []
    i = j = 0
    na, nb = len(a), len(b)
    while i < na and j < nb:
        a0, a1 = a[i]
        b0, b1 = b[j]
        lo = a0 if a0 > b0 else b0
        hi = a1 if a1 < b1 else b1
        if hi > lo:
            res.append((lo, hi))
        if a1 < b1:
            i += 1
        else:
            j += 1
    return res


def subtract_intervals(a: list[Interval], b: list[Interval]) -> list[Interval]:
    if not a or not b:
        return list(a)
    res: list[Interval] = []
    nb = len(b)
    a0 = a[0][0]
    if nb > 16 and b[0][1] <= a0:
        j = bisect_right(b, (a0, 1 << 63))
        if j > 0:
            j -= 1
    else:
        j = 0
    for lo, hi in a:
        cur = lo
        while j < nb and b[j][1] <= cur:
            j += 1
        k = j
        while k < nb and b[k][0] < hi:
            if b[k][0] > cur:
                res.append((cur, b[k][0]))
            if b[k][1] > cur:
                cur = b[k][1]
            if cur >= hi:
                break
            k += 1
        if cur < hi:
            res.append((cur, hi))
        j = k
    return res


def union_intervals(*lists: list[Interval]) -> list[Interval]:
    non_empty = [lst for lst in lists if lst]
    if not non_empty:
        return []
    if len(non_empty) == 1:
        return list(non_empty[0])
    combined: list[Interval] = []
    for lst in non_empty:
        combined.extend(lst)
    return merge_intervals(combined)


def total_interval_len(ivs: list[Interval]) -> int:
    total = 0
    for lo, hi in ivs:
        total += hi - lo
    return total


def take_interval_prefix(ivs: list[Interval], length: int) -> list[Interval]:
    """Return disjoint sub-intervals from the start of `ivs` totaling min(length, total_interval_len(ivs))."""
    if length <= 0 or not ivs:
        return []
    out: list[Interval] = []
    rem = length
    for lo, hi in ivs:
        span = hi - lo
        if span <= rem:
            out.append((lo, hi))
            rem -= span
            if rem == 0:
                break
        else:
            out.append((lo, lo + rem))
            break
    return out


def slice_intervals(ivs: list[Interval], lo: int, hi: int) -> list[Interval]:
    """Fast subset of sorted disjoint intervals overlapping [lo, hi)."""
    if not ivs or hi <= lo:
        return []
    # Find first interval with end > lo via binary search on start, stepping back 1
    idx = bisect_right(ivs, (lo, 1 << 63))
    if idx > 0:
        idx -= 1
    out: list[Interval] = []
    n = len(ivs)
    while idx < n:
        a, b = ivs[idx]
        if a >= hi:
            break
        if b > lo:
            out.append((a if a > lo else lo, b if b < hi else hi))
        idx += 1
    return out


def intervals_overlap(ivs: list[Interval], lo: int, hi: int) -> bool:
    """Return True iff sorted disjoint `ivs` overlaps [lo, hi)."""
    if not ivs or hi <= lo:
        return False
    idx = bisect_right(ivs, (lo, 1 << 63))
    if idx > 0 and ivs[idx - 1][1] > lo:
        return True
    if idx < len(ivs) and ivs[idx][0] < hi:
        return True
    return False


def insert_merged_interval(acc: list[Interval], lo: int, hi: int) -> None:
    """Insert [lo, hi) into a sorted disjoint non-adjacent interval list `acc`.

    Handles monotonic tail-append and tail-merge in amortized O(1); falls back
    to bisect_left merge when inserted out of order.
    """
    if hi <= lo:
        return
    if not acc:
        acc.append((lo, hi))
        return
    last_lo, last_hi = acc[-1]
    if lo > last_hi:
        acc.append((lo, hi))
        return
    if lo >= last_lo:
        if hi > last_hi:
            acc[-1] = (last_lo, hi)
        return
    pos = bisect_left(acc, (lo, hi))
    if pos > 0 and acc[pos - 1][1] >= lo:
        start = pos - 1
        lo = acc[start][0]
        if acc[start][1] > hi:
            hi = acc[start][1]
    else:
        start = pos
    end = pos
    n = len(acc)
    while end < n and acc[end][0] <= hi:
        if acc[end][1] > hi:
            hi = acc[end][1]
        end += 1
    if start == end:
        acc.insert(start, (lo, hi))
    elif end == start + 1:
        acc[start] = (lo, hi)
    else:
        acc[start:end] = [(lo, hi)]


def extend_merged_intervals(acc: list[Interval], ivs: Iterable[Interval]) -> None:
    """Merge an iterable of half-open intervals into sorted disjoint `acc`."""
    for lo, hi in ivs:
        insert_merged_interval(acc, lo, hi)


# ============================================================================
# Modular Arithmetic & Clock Calibrators
# ============================================================================

def mod_signed_diff(a: int, b: int, width_bits: int) -> int:
    """Compute signed difference (a - b) mod 2^W in [-2^(W-1), 2^(W-1) - 1]."""
    mask = (1 << width_bits) - 1
    half = 1 << (width_bits - 1)
    d = (a - b) & mask
    if d >= half:
        d -= 1 << width_bits
    return d


class TscCalibrator:
    """Piecewise-linear rdtsc -> CLOCK_MONOTONIC ns calibrator.

    Stores exact integer anchors (tsc_x2 = rdtsc_lo + rdtsc_mid, mono_ns) so
    large 64-bit RDTSC / CLOCK_MONOTONIC values never lose precision to float64.
    """

    MIN_ANCHOR_SPACING_NS = 10_000_000  # 10 ms between piecewise knots
    MAX_BRACKET_MEDIAN_FACTOR = 2
    MIN_BRACKET_SLACK_NS = 1_000

    def __init__(self, anchors: list[tuple[int, int, int]], tsc_hz_hint: int = 0):
        # anchors: (tsc_mid_x2, mono_ns, bracket_tsc)
        self.tsc_hz_hint = tsc_hz_hint
        self.tscs_x2: list[int] = []
        self.monos: list[int] = []
        self.dropped_wide = 0

        if not anchors:
            return

        # The anchor places mono_ns at the midpoint of its [rdtsc_lo, rdtsc_mid]
        # bracket, so its error is up to half the bracket. An IRQ or softirq that
        # hits the emitting CPU inside the bracket widens it to several us, and as
        # a knot that anchor bends both adjacent segments (T5 lands after T6).
        # Drop anchors wider than max(2 x median, median + 1 us).
        brackets = sorted(a[2] for a in anchors)
        median = brackets[len(brackets) // 2]
        if tsc_hz_hint > 0:
            slack = (tsc_hz_hint * self.MIN_BRACKET_SLACK_NS) // 1_000_000_000
        else:
            slack = self.MIN_BRACKET_SLACK_NS
        limit = max(self.MAX_BRACKET_MEDIAN_FACTOR * median, median + slack)
        tight = [a for a in anchors if a[2] <= limit]
        if len(tight) >= 2:
            self.dropped_wide = len(anchors) - len(tight)
            anchors = tight

        # Sort by tsc_mid_x2; on ties prefer smaller bracket
        sorted_a = sorted(anchors, key=lambda x: (x[0], x[2]))

        # Thin closely-spaced anchors (e.g. multiple processes emitting CLOCK_SYNC
        # within microseconds of window open/close) by keeping the tightest-bracket
        # anchor per >= 10 ms bucket. This prevents microsecond-wide segments with
        # clock_gettime jitter from distorting local slope.
        buckets: list[tuple[int, int, int]] = []
        for item in sorted_a:
            if not buckets:
                buckets.append(item)
            elif (item[1] - buckets[-1][1]) < self.MIN_ANCHOR_SPACING_NS:
                if item[2] < buckets[-1][2]:
                    buckets[-1] = item
            else:
                buckets.append(item)

        if len(buckets) < 2 and len(sorted_a) >= 2:
            # Short synthetic window (< 10 ms): keep earliest and latest anchors.
            buckets = [sorted_a[0], sorted_a[-1]]

        filtered: list[tuple[int, int]] = []
        for tsc_x2, mono, _br in buckets:
            if not filtered:
                filtered.append((tsc_x2, mono))
            else:
                prev_t, prev_m = filtered[-1]
                if tsc_x2 > prev_t and mono > prev_m:
                    filtered.append((tsc_x2, mono))

        self.tscs_x2 = [t for t, _ in filtered]
        self.monos = [m for _, m in filtered]

    def has_anchors(self) -> bool:
        return len(self.tscs_x2) > 0

    def to_mono_ns_from_x2(self, tsc_x2: int) -> int:
        n = len(self.tscs_x2)
        if n >= 2:
            idx = bisect_right(self.tscs_x2, tsc_x2) - 1
            if idx < 0:
                idx = 0
            elif idx >= n - 1:
                idx = n - 2
            t0, t1 = self.tscs_x2[idx], self.tscs_x2[idx + 1]
            m0, m1 = self.monos[idx], self.monos[idx + 1]
            dt = tsc_x2 - t0
            return m0 + int(round((dt * (m1 - m0)) / (t1 - t0)))
        if n == 1:
            dt = tsc_x2 - self.tscs_x2[0]
            if self.tsc_hz_hint > 0:
                return self.monos[0] + int(round((dt * 500_000_000.0) / self.tsc_hz_hint))
            return self.monos[0] + (dt // 2)
        if self.tsc_hz_hint > 0:
            return int(round((tsc_x2 * 500_000_000.0) / self.tsc_hz_hint))
        return tsc_x2 // 2

    def to_mono_ns(self, tsc: int) -> int:
        return self.to_mono_ns_from_x2(tsc * 2)


def detect_nic_clock_bit_width(
    anchors: list[tuple[int, int]],
    pkt_t0_values: list[int],
) -> int:
    """Detect effective NIC timestamp counter width W in {32, 40, 48, 64}.

    Handles DPDK Bug 1961 (truncated mbuf timestamps vs full 64-bit read_clock)
    and sub-64-bit NIC counter wraparound (e.g., Intel E810 40-bit counter).
    """
    if not anchors:
        return 64

    sorted_anc = sorted(anchors, key=lambda x: x[0])
    max_pkt = max(pkt_t0_values) if pkt_t0_values else 0
    max_anc = max(nic for _, nic in sorted_anc)

    def has_wrap_near(bits: int) -> bool:
        limit = 1 << bits
        half = 1 << (bits - 1)
        if max_anc >= limit:
            return False
        if pkt_t0_values and max_pkt >= limit:
            return False
        for i in range(len(sorted_anc) - 1):
            c0 = sorted_anc[i][1]
            c1 = sorted_anc[i + 1][1]
            if c0 > c1 and (c0 - c1) > half:
                return True
        # Check packet-vs-anchor wrap when packets straddle wrap edge
        if pkt_t0_values:
            anc0 = sorted_anc[0][1]
            for v in pkt_t0_values:
                if abs(v - anc0) > half and abs(mod_signed_diff(v, anc0, bits)) < (half // 4):
                    return True
        return False

    # Pass 1: detect explicit wraparound of a sub-64-bit counter (anchors & packets in [0, 2^W))
    for bits in (32, 40, 48):
        if has_wrap_near(bits):
            return bits

    # Pass 2: detect DPDK Bug 1961 (mbuf t0 truncated to W bits while read_clock >= 2^W)
    if pkt_t0_values:
        for bits in (32, 40, 48):
            limit = 1 << bits
            if max_pkt < limit and max_anc >= limit:
                return bits

    return 64


class NicClockCalibrator:
    """Wrap-safe DPDK NIC raw clock ticks -> CLOCK_MONOTONIC ns calibrator.

    Uses integer anchor timestamps + small-delta scaling to avoid float64 loss.
    """

    def __init__(self, anchors: list[tuple[int, int]], width_bits: int):
        # anchors: sorted list of (mono_ns, nic_clk_ticks)
        self.width_bits = width_bits
        self.anchors = sorted(anchors, key=lambda x: x[0])
        self.monos = [m for m, _ in self.anchors]

    def convert(self, t0_nic_raw: int, t1_mono_ns: int) -> Optional[int]:
        n = len(self.anchors)
        if n < 2 or t0_nic_raw == 0:
            return None

        idx = bisect_right(self.monos, t1_mono_ns) - 1
        if idx < 0:
            idx = 0
        elif idx >= n - 1:
            idx = n - 2

        m0, c0 = self.anchors[idx]
        m1, c1 = self.anchors[idx + 1]
        dt_ns = m1 - m0
        if dt_ns <= 0:
            return None

        d_ticks = mod_signed_diff(c1, c0, self.width_bits)
        if d_ticks <= 0:
            return None

        # Anchor to whichever endpoint is closer in time to t1_mono_ns
        if abs(t1_mono_ns - m0) <= abs(t1_mono_ns - m1):
            ref_m, ref_c = m0, c0
        else:
            ref_m, ref_c = m1, c1

        delta_ticks = mod_signed_diff(t0_nic_raw, ref_c, self.width_bits)
        t0_mono = ref_m + int(round((delta_ticks * dt_ns) / d_ticks))

        # Sanity check: 0 <= T1 - T0 <= 50 ms
        diff = t1_mono_ns - t0_mono
        if diff < 0 or diff > MAX_T0_SANITY_NS:
            return None
        return t0_mono


class PhcCalibrator:
    """Piecewise-linear Linux PHC ns -> CLOCK_MONOTONIC ns calibrator.

    Uses exact integer anchors because epoch PHC timestamps (~1.7e18 ns) exceed
    IEEE 754 float64 53-bit significand precision (~9e15).
    """

    def __init__(self, samples: list[tuple[int, int]]):
        # samples: (phc_ns, mono_ns)
        sorted_s = sorted(samples, key=lambda x: x[0])
        filtered: list[tuple[int, int]] = []
        for phc, mono in sorted_s:
            if not filtered:
                filtered.append((phc, mono))
            else:
                prev_p, prev_m = filtered[-1]
                if phc > prev_p and mono > prev_m:
                    filtered.append((phc, mono))
        self.phcs = [p for p, _ in filtered]
        self.monos = [m for _, m in filtered]

    def convert(self, t0_phc_ns: int, t_ref_mono_ns: int) -> Optional[int]:
        n = len(self.phcs)
        if n == 0 or t0_phc_ns == 0:
            return None
        if n >= 2:
            idx = bisect_right(self.phcs, t0_phc_ns) - 1
            if idx < 0:
                idx = 0
            elif idx >= n - 1:
                idx = n - 2
            p0, p1 = self.phcs[idx], self.phcs[idx + 1]
            m0, m1 = self.monos[idx], self.monos[idx + 1]
            dp = t0_phc_ns - p0
            t0_mono = m0 + int(round((dp * (m1 - m0)) / (p1 - p0)))
        else:
            # Single anchor: assume nominal 1:1 ns frequency
            t0_mono = self.monos[0] + (t0_phc_ns - self.phcs[0])

        diff = t_ref_mono_ns - t0_mono
        if diff < 0 or diff > MAX_T0_SANITY_NS:
            return None
        return t0_mono


def div_round_half_even(num: int, den: int) -> int:
    """Exact num / den rounded half to even (den > 0), as the C joiner's div_round_half_even_i128."""
    q, r = divmod(num, den)
    if 2 * r > den or (2 * r == den and q & 1):
        q += 1
    return q


def lsq_line(xs: list[int], ys: list[int]) -> tuple[float, float, float]:
    """Least-squares line y = my + b * (x - mx) over small integer deltas; returns (mx, my, b).

    Plain float64 operations in a fixed order (no sum(): Python 3.12 compensates it), so the C
    joiner's lsq_line gives bit-identical results.
    """
    n = len(xs)
    sx = 0.0
    sy = 0.0
    for x, y in zip(xs, ys):
        sx += float(x)
        sy += float(y)
    mx = sx / n
    my = sy / n
    sxx = 0.0
    sxy = 0.0
    for x, y in zip(xs, ys):
        dx = float(x) - mx
        sxx += dx * dx
        sxy += dx * (float(y) - my)
    return mx, my, sxy / sxx


def lsq_max_residual(xs: list[int], ys: list[int], mx: float, my: float, b: float) -> float:
    worst = 0.0
    for x, y in zip(xs, ys):
        r = abs(float(y) - (my + b * (float(x) - mx)))
        if r > worst:
            worst = r
    return worst


class PhcTscCalibrator:
    """Linux PHC ns -> RDTSC calibrator over one TSC-domain ring's SB_CLOCK_SYNC_HAS_PHC_NS anchors.

    An anchor pairs nic_clk_ticks (PHC ns) with rdtsc_hi (the TSC at the PHC sample's midpoint);
    aux is the sample's width in ns. Two anchors: the exact line through both. Three or more: a
    least-squares line (sampling noise averages out, the residual measures it). Fewer than two: none.
    """

    def __init__(self, anchors: list[tuple[int, int]]):
        # anchors: (phc_ns, tsc)
        filtered: list[tuple[int, int]] = []
        for phc, tsc in sorted(anchors):
            if not filtered or (phc > filtered[-1][0] and tsc > filtered[-1][1]):
                filtered.append((phc, tsc))
        self.anchors = filtered
        self.fit: Optional[tuple[float, float, float]] = None
        self.residual_ns: Optional[int] = None
        if len(filtered) < 2:
            return
        phc0, tsc0 = filtered[0]
        xs = [p - phc0 for p, _ in filtered]
        ys = [t - tsc0 for _, t in filtered]
        if len(filtered) == 2:
            self.residual_ns = 0
            return
        mx, my, b = lsq_line(xs, ys)
        self.fit = (mx, my, b)
        # residual in TSC ticks, over the slope (ticks per PHC ns) to ns
        self.residual_ns = int(round(lsq_max_residual(xs, ys, mx, my, b) / b))

    def to_tsc_x2(self, phc_ns: int) -> Optional[int]:
        if len(self.anchors) < 2:
            return None
        phc0, tsc0 = self.anchors[0]
        x = phc_ns - phc0
        if self.fit is None:
            phc1, tsc1 = self.anchors[1]
            return 2 * tsc0 + div_round_half_even(2 * x * (tsc1 - tsc0), phc1 - phc0)
        mx, my, b = self.fit
        return 2 * tsc0 + int(round(2.0 * (my + b * (float(x) - mx))))


def nic_cal_fit_residual_ns(cal: NicClockCalibrator) -> Optional[int]:
    """Largest deviation (ns) of a port's NIC-tick anchors from one least-squares line; None below 2 anchors."""
    n = len(cal.anchors)
    if n < 2:
        return None
    if n == 2:
        return 0
    m0, c0 = cal.anchors[0]
    xs = [0]
    ys = [0]
    prev_c = c0
    for m, c in cal.anchors[1:]:
        xs.append(xs[-1] + mod_signed_diff(c, prev_c, cal.width_bits))
        ys.append(m - m0)
        prev_c = c
    if min(xs) == max(xs):
        return None
    mx, my, b = lsq_line(xs, ys)
    return int(round(lsq_max_residual(xs, ys, mx, my, b)))


# ============================================================================
# Binary Readers
# ============================================================================

def read_ctrl(trace_dir: Path) -> Optional[CtrlState]:
    ctrl_path = trace_dir / "ctrl"
    if not ctrl_path.is_file():
        return None
    raw = ctrl_path.read_bytes()
    if len(raw) < CTRL_STRUCT.size:
        return None
    magic, version, active, window_id, open_ns, close_ns, _ = CTRL_STRUCT.unpack_from(raw, 0)
    if magic != SB_CTRL_MAGIC or version != SB_CTRL_VERSION:
        raise ValueError(f"Invalid ctrl header in {ctrl_path}: magic=0x{magic:08x} ver={version}")
    return CtrlState(
        magic=magic,
        version=version,
        active=active,
        window_id=window_id,
        open_mono_ns=open_ns,
        close_mono_ns=close_ns,
    )


def read_ebpf_meta(trace_dir: Path) -> dict[str, Any]:
    meta_path = trace_dir / "ebpf_meta.json"
    if not meta_path.is_file():
        return {}
    return json.loads(meta_path.read_text(encoding="utf-8"))


def read_ring_file(path: Path, ring_idx: int) -> tuple[
    RingHeader,
    list[ClockSyncRec],
    list[ConnIsnRec],
    list[PktRec],
    list[PktRec],
    list[IdleEdgeRec],
    list[MuxReqRec],
    list[SchedRec],
    list[TxSubmitRec],
]:
    raw = path.read_bytes()
    if len(raw) < RING_HDR_STRUCT.size:
        raise ValueError(f"Ring file {path} smaller than 128-byte header ({len(raw)} B)")

    (
        magic,
        version,
        kind,
        pid,
        tid,
        port_or_worker,
        queue_id,
        hw_rx_ts,
        capacity,
        write_idx,
        dropped,
        tsc_hz_hint,
        driver_bytes,
        reserved,
    ) = RING_HDR_STRUCT.unpack_from(raw, 0)

    if magic != SB_RING_MAGIC or version not in (SB_RING_VERSION, SB_RING_VERSION_COMPACT, SB_RING_VERSION_FRAMED):
        raise ValueError(f"Invalid ring header in {path}: magic=0x{magic:08x} ver={version}")

    driver_name = driver_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    hdr = RingHeader(
        path=path,
        kind=kind,
        pid=pid,
        tid=tid,
        port_or_worker=port_or_worker,
        queue_id=queue_id,
        hw_rx_ts=bool(hw_rx_ts),
        capacity=capacity,
        write_idx=write_idx,
        dropped=dropped,
        tsc_hz_hint=tsc_hz_hint,
        driver_name=driver_name,
        clock_domain=int.from_bytes(reserved[:4], "little"),
        version=version,
        records=write_idx,
    )
    if version in (SB_RING_VERSION_COMPACT, SB_RING_VERSION_FRAMED):
        return read_compact_ring(path, raw, hdr, ring_idx, reserved)

    file_slots = (len(raw) - RING_HDR_STRUCT.size) // REC_SIZE
    n_slots = min(write_idx, capacity)
    if file_slots < n_slots:
        raise ValueError(f"Ring file {path} holds {file_slots} record slots, write_idx {write_idx} claims {n_slots}")

    clock_syncs: list[ClockSyncRec] = []
    conn_isns: list[ConnIsnRec] = []
    rx_pkts: list[PktRec] = []
    tx_pkts: list[PktRec] = []
    idle_edges: list[IdleEdgeRec] = []
    mux_reqs: list[MuxReqRec] = []
    sched_recs: list[SchedRec] = []
    tx_submits: list[TxSubmitRec] = []

    mv = memoryview(raw)
    base = RING_HDR_STRUCT.size
    for i in range(n_slots):
        off = base + i * REC_SIZE
        rtype = mv[off]
        if rtype == SB_REC_NONE:
            continue
        elif rtype == SB_REC_CLOCK_SYNC:
            (
                _t,
                flags,
                cpu,
                rtid,
                rdtsc_lo,
                mono_ns,
                rdtsc_mid,
                nic_clk_ticks,
                rdtsc_hi,
                aux,
                _,
            ) = REC_CLOCK_SYNC_STRUCT.unpack_from(mv, off)
            clock_syncs.append(
                ClockSyncRec(
                    ring_idx=ring_idx,
                    pid=pid,
                    port_id=port_or_worker if kind in (SB_RING_DPDK_RX, SB_RING_DPDK_TX) else 0,
                    flags=flags,
                    cpu=cpu,
                    tid=rtid,
                    rdtsc_lo=rdtsc_lo,
                    mono_ns=mono_ns,
                    rdtsc_mid=rdtsc_mid,
                    nic_clk_ticks=nic_clk_ticks,
                    rdtsc_hi=rdtsc_hi,
                    aux=aux,
                )
            )
        elif rtype == SB_REC_CONN_ISN:
            (
                _t,
                direction,
                cpu,
                rtid,
                ts,
                cli_ip,
                srv_ip,
                cli_port,
                srv_port,
                first_data_seq,
                byte_offset,
                _,
            ) = REC_CONN_ISN_STRUCT.unpack_from(mv, off)
            conn_isns.append(
                ConnIsnRec(
                    dir=direction,
                    cpu=cpu,
                    tid=rtid,
                    ts=ts,
                    cli_ip=cli_ip,
                    srv_ip=srv_ip,
                    cli_port=cli_port,
                    srv_port=srv_port,
                    first_data_seq=first_data_seq,
                    byte_offset=byte_offset,
                    ring_idx=ring_idx,
                    pid=pid,
                )
            )
        elif rtype in (SB_REC_DPDK_RX, SB_REC_DPDK_TX):
            (
                _t,
                flags,
                cpu,
                rtid,
                rdtsc,
                t0_nic_raw,
                cli_ip,
                srv_ip,
                cli_port,
                srv_port,
                tcp_seq,
                payload_len,
                port_id,
                qid,
                batch_len,
                batch_idx,
                _,
            ) = REC_DPDK_PKT_STRUCT.unpack_from(mv, off)
            pkt = PktRec(
                source="dpdk",
                is_rx=(rtype == SB_REC_DPDK_RX),
                ring_idx=ring_idx,
                pid=pid,
                flags=flags,
                cpu=cpu,
                tid=rtid,
                raw_ts=rdtsc,
                t0_raw=t0_nic_raw,
                t1_sw_raw=0,
                cli_ip=cli_ip,
                srv_ip=srv_ip,
                cli_port=cli_port,
                srv_port=srv_port,
                tcp_seq=tcp_seq,
                payload_len=payload_len,
                port_id=port_id,
                queue_id=qid,
                batch_len=batch_len,
                batch_idx=batch_idx,
            )
            if pkt.is_rx:
                rx_pkts.append(pkt)
            else:
                tx_pkts.append(pkt)
        elif rtype == SB_REC_IDLE_EDGE:
            (
                _t,
                layer,
                state,
                _pad0,
                cpu,
                _pad1,
                ts,
                rtid,
                pow_id,
                qid,
                _pad2,
                enter_ts,
                _,
            ) = REC_IDLE_EDGE_STRUCT.unpack_from(mv, off)
            idle_edges.append(
                IdleEdgeRec(
                    ring_idx=ring_idx,
                    pid=pid,
                    layer=layer,
                    state=state,
                    cpu=cpu,
                    raw_ts=ts,
                    tid=rtid,
                    port_or_worker=pow_id,
                    queue_id=qid,
                    enter_raw_ts=enter_ts,
                )
            )
        elif rtype == SB_REC_MUX_REQ:
            (
                _t,
                flags,
                cpu,
                rtid,
                t5_send_exit,
                dt3,
                dt4_enter,
                dt4_exit,
                dt5_enter,
                cli_ip,
                srv_ip,
                cli_port,
                srv_port,
                rx_bytes_end,
                tx_bytes_end,
                rx_len,
                tx_len,
                worker_id,
            ) = REC_MUX_REQ_STRUCT.unpack_from(mv, off)
            mux_reqs.append(
                MuxReqRec(
                    ring_idx=ring_idx,
                    pid=pid,
                    flags=flags,
                    cpu=cpu,
                    tid=rtid,
                    t5_send_exit_raw=t5_send_exit,
                    dt3_epoll_ret=dt3,
                    dt4_recv_enter=dt4_enter,
                    dt4_recv_exit=dt4_exit,
                    dt5_send_enter=dt5_enter,
                    cli_ip=cli_ip,
                    srv_ip=srv_ip,
                    cli_port=cli_port,
                    srv_port=srv_port,
                    rx_bytes_end=rx_bytes_end,
                    tx_bytes_end=tx_bytes_end,
                    rx_len=rx_len,
                    tx_len=tx_len,
                    worker_id=worker_id,
                )
            )
        elif rtype in (SB_REC_EBPF_RX, SB_REC_EBPF_TX):
            (
                _t,
                flags,
                cpu,
                rtid,
                t2_or_t6,
                t0_hw,
                t1_sw,
                cli_ip,
                srv_ip,
                cli_port,
                srv_port,
                tcp_seq,
                payload_len,
                _,
            ) = REC_EBPF_PKT_STRUCT.unpack_from(mv, off)
            pkt = PktRec(
                source="ebpf",
                is_rx=(rtype == SB_REC_EBPF_RX),
                ring_idx=ring_idx,
                pid=pid,
                flags=flags,
                cpu=cpu,
                tid=rtid,
                raw_ts=t2_or_t6,
                t0_raw=t0_hw,
                t1_sw_raw=t1_sw,
                cli_ip=cli_ip,
                srv_ip=srv_ip,
                cli_port=cli_port,
                srv_port=srv_port,
                tcp_seq=tcp_seq,
                payload_len=payload_len,
            )
            if pkt.is_rx:
                rx_pkts.append(pkt)
            else:
                tx_pkts.append(pkt)
        elif rtype == SB_REC_EBPF_SCHED:
            (
                _t,
                subtype,
                cpu,
                rtid,
                mono_ns,
                prev_pid,
                next_pid,
                prev_state,
                prev_tgid,
                next_tgid,
            ) = REC_EBPF_SCHED_STRUCT.unpack_from(mv, off)
            sched_recs.append(
                SchedRec(
                    subtype=subtype,
                    cpu=cpu,
                    tid=rtid,
                    mono_ns=mono_ns,
                    prev_pid=prev_pid,
                    next_pid=next_pid,
                    prev_state=prev_state,
                    prev_tgid=prev_tgid,
                    next_tgid=next_tgid,
                    ring_idx=ring_idx,
                    pid=pid,
                )
            )
        elif rtype == SB_REC_TX_SUBMIT:
            (
                _t,
                _flags,
                cpu,
                rtid,
                enter_ts,
                exit_ts,
                worker_id,
                submitted,
                _,
            ) = REC_TX_SUBMIT_STRUCT.unpack_from(mv, off)
            tx_submits.append(
                TxSubmitRec(
                    ring_idx=ring_idx,
                    pid=pid,
                    cpu=cpu,
                    tid=rtid,
                    enter_ts=enter_ts,
                    exit_ts=exit_ts,
                    worker_id=worker_id,
                    submitted=submitted,
                )
            )

    return hdr, clock_syncs, conn_isns, rx_pkts, tx_pkts, idle_edges, mux_reqs, sched_recs, tx_submits


def read_compact_ring(path: Path, raw: bytes, hdr: RingHeader, ring_idx: int, tail: bytes):
    """read_ring_file() of a compact (version 2 or 3) ring: the same records, the per-ring constants (tid, port or
    worker id, queue, and the CPU of a pinned thread) taken from the header, a request's 4-tuple from its
    connection's CONN record. A record type the format lacks, a zero type below write_idx, an EXT record that
    does not follow a packet flagged for one, a record without a cpu in a ring without a header CPU, a
    request whose CONN record is missing from a ring that dropped nothing, a version-3 ring not of socket-mux,
    a request record of the other version (SB_REC_MUX_REQ in version 3, SB_REC_MUX_REQ_FRAMED in version 2),
    or a file shorter than the min(write_idx, capacity) bytes its header claims raises ValueError."""
    if hdr.version == SB_RING_VERSION_FRAMED:
        if hdr.kind != SB_RING_MUX:
            raise ValueError(f"{path}: version-3 ring of kind {hdr.kind}, not socket-mux")
        cpu2, flags2, hdr.stamp_alloc_fail = RING3_TAIL_STRUCT.unpack(tail)
    else:
        cpu2, flags2 = RING2_TAIL_STRUCT.unpack(tail)
    framed = hdr.version == SB_RING_VERSION_FRAMED
    hdr_cpu = cpu2 if flags2 & SB_RING2_F_CPU else None
    pid, tid, pow_id, qid, kind = hdr.pid, hdr.tid, hdr.port_or_worker, hdr.queue_id, hdr.kind

    def cpu_of(flags: int, cpu: int, off: int) -> int:
        if flags & SB_REC2_F_CPU:
            return cpu
        if hdr_cpu is None:
            raise ValueError(f"{path}: record at byte {off} has no cpu and the header none")
        return hdr_cpu

    clock_syncs: list[ClockSyncRec] = []
    conn_isns: list[ConnIsnRec] = []
    rx_pkts: list[PktRec] = []
    tx_pkts: list[PktRec] = []
    idle_edges: list[IdleEdgeRec] = []
    mux_reqs: list[MuxReqRec] = []
    tx_submits: list[TxSubmitRec] = []
    conns: dict[int, tuple[int, int, int, int]] = {}
    req_conn: list[int] = []

    n_bytes = min(hdr.write_idx, hdr.capacity)
    file_bytes = len(raw) - RING_HDR_STRUCT.size
    if file_bytes < n_bytes:
        raise ValueError(f"{path}: {file_bytes} record bytes in the file, write_idx {hdr.write_idx} claims {n_bytes}")
    mv = memoryview(raw)
    base = RING_HDR_STRUCT.size
    off, records, last_pkt = 0, 0, None
    while off < n_bytes:
        at = base + off
        rtype = mv[at]
        size = REC2_SIZE.get(rtype)
        if size is None or off + size > n_bytes:
            raise ValueError(f"{path}: compact record of type {rtype} at byte {off} (write_idx {n_bytes})")
        records += 1
        if rtype == SB_REC_DPDK_EXT:
            _t, _f, _p, payload_len, t0_raw = REC2_DPDK_EXT_STRUCT.unpack_from(mv, at)
            if last_pkt is None:
                raise ValueError(f"{path}: EXT record at byte {off} follows no packet flagged for one")
            last_pkt.payload_len = payload_len
            last_pkt.t0_raw = t0_raw
            last_pkt = None
            off += size
            continue
        if last_pkt is not None:
            raise ValueError(f"{path}: packet before byte {off} is flagged for an EXT record that is missing")
        if rtype == SB_REC_CLOCK_SYNC:
            (_t, flags, cpu, rtid, rdtsc_lo, mono_ns, rdtsc_mid, nic_clk_ticks, rdtsc_hi, aux,
             _) = REC_CLOCK_SYNC_STRUCT.unpack_from(mv, at)
            clock_syncs.append(ClockSyncRec(
                ring_idx=ring_idx, pid=pid, port_id=pow_id if kind in (SB_RING_DPDK_RX, SB_RING_DPDK_TX) else 0,
                flags=flags, cpu=cpu, tid=rtid, rdtsc_lo=rdtsc_lo, mono_ns=mono_ns, rdtsc_mid=rdtsc_mid,
                nic_clk_ticks=nic_clk_ticks, rdtsc_hi=rdtsc_hi, aux=aux))
        elif rtype == SB_REC_CONN_ISN:
            (_t, direction, cpu, first_data_seq, ts, cli_ip, srv_ip, cli_port, srv_port,
             flags) = REC2_CONN_ISN_STRUCT.unpack_from(mv, at)
            conn_isns.append(ConnIsnRec(
                dir=direction, cpu=cpu_of(flags, cpu, off), tid=tid, ts=ts, cli_ip=cli_ip, srv_ip=srv_ip,
                cli_port=cli_port, srv_port=srv_port, first_data_seq=first_data_seq, byte_offset=0, ring_idx=ring_idx,
                pid=pid))
        elif rtype in (SB_REC_DPDK_RX, SB_REC_DPDK_TX):
            (_t, flags, cpu, tcp_seq, rdtsc, cli_ip, srv_ip, cli_port, srv_port, payload_len,
             batch_len) = REC2_DPDK_PKT_STRUCT.unpack_from(mv, at)
            pkt = PktRec(
                source="dpdk", is_rx=(rtype == SB_REC_DPDK_RX), ring_idx=ring_idx, pid=pid,
                flags=flags & ~(SB_REC2_F_CPU | SB_REC2_F_EXT) & 0xFF, cpu=cpu_of(flags, cpu, off), tid=tid,
                raw_ts=rdtsc, t0_raw=0, t1_sw_raw=0, cli_ip=cli_ip, srv_ip=srv_ip, cli_port=cli_port,
                srv_port=srv_port, tcp_seq=tcp_seq, payload_len=payload_len, port_id=pow_id, queue_id=qid,
                batch_len=batch_len, batch_idx=0)
            (rx_pkts if pkt.is_rx else tx_pkts).append(pkt)
            if flags & SB_REC2_F_EXT:
                last_pkt = pkt
            elif payload_len == 0xFFFF:
                raise ValueError(f"{path}: packet at byte {off} has payload_len 0xFFFF and no EXT record")
        elif rtype == SB_REC_IDLE_EDGE:
            (_t, layer, state, flags, cpu, _p, ts, enter_ts) = REC2_IDLE_EDGE_STRUCT.unpack_from(mv, at)
            idle_edges.append(IdleEdgeRec(
                ring_idx=ring_idx, pid=pid, layer=layer, state=state, cpu=cpu_of(flags, cpu, off), raw_ts=ts,
                tid=tid, port_or_worker=pow_id, queue_id=qid, enter_raw_ts=enter_ts))
        elif rtype in (SB_REC_MUX_REQ, SB_REC_MUX_REQ_FRAMED):
            if (rtype == SB_REC_MUX_REQ_FRAMED) != framed:
                raise ValueError(f"{path}: MUX_REQ type {rtype} in a version-{hdr.version} ring at byte {off}")
            (_t, flags, cpu, conn_id, t5_send_exit, dt3, dt4_enter, dt4_exit, dt5_enter, rx_bytes_end,
             tx_bytes_end) = REC2_MUX_REQ_STRUCT.unpack_from(mv, at)
            mux_reqs.append(MuxReqRec(
                ring_idx=ring_idx, pid=pid, flags=flags & ~SB_REC2_F_CPU & 0xFF, cpu=cpu_of(flags, cpu, off),
                tid=tid, t5_send_exit_raw=t5_send_exit, dt3_epoll_ret=dt3, dt4_recv_enter=dt4_enter,
                dt4_recv_exit=dt4_exit, dt5_send_enter=dt5_enter, cli_ip=0, srv_ip=0, cli_port=0, srv_port=0,
                rx_bytes_end=rx_bytes_end, tx_bytes_end=tx_bytes_end, rx_len=0, tx_len=0, worker_id=pow_id,
                framed=framed))
            req_conn.append(conn_id)
        elif rtype == SB_REC_CONN:
            (_t, _f, _p, conn_id, cli_ip, srv_ip, cli_port, srv_port, _p2) = REC2_CONN_STRUCT.unpack_from(mv, at)
            conns[conn_id] = (cli_ip, srv_ip, cli_port, srv_port)
        elif rtype == SB_REC_TX_SUBMIT:
            (_t, flags, cpu, submitted, enter_ts, exit_ts) = REC2_TX_SUBMIT_STRUCT.unpack_from(mv, at)
            tx_submits.append(TxSubmitRec(
                ring_idx=ring_idx, pid=pid, cpu=cpu_of(flags, cpu, off), tid=tid, enter_ts=enter_ts,
                exit_ts=exit_ts, worker_id=pow_id, submitted=submitted))
        off += size
    if last_pkt is not None:
        raise ValueError(f"{path}: the last packet is flagged for an EXT record that is missing")
    for req, conn_id in zip(mux_reqs, req_conn):
        tup = conns.get(conn_id)
        if tup is None:
            if hdr.dropped == 0:
                raise ValueError(f"{path}: request of conn id {conn_id} without its CONN record")
            continue
        req.cli_ip, req.srv_ip, req.cli_port, req.srv_port = tup
    hdr.records = records
    return hdr, clock_syncs, conn_isns, rx_pkts, tx_pkts, idle_edges, mux_reqs, [], tx_submits


# ============================================================================
# Statistics Helpers
# ============================================================================

def percentile(sorted_vals: list[int | float], p: float) -> float:
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    idx = p * (n - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = idx - lo
    return float(sorted_vals[lo]) + frac * (float(sorted_vals[hi]) - float(sorted_vals[lo]))


def summarize_stage(values: list[int]) -> dict[str, Any]:
    n = len(values)
    if n == 0:
        return {
            "count": 0,
            "mean": 0.0,
            "min": 0,
            "p50": 0.0,
            "p90": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "p999": 0.0,
            "max": 0,
        }
    s = sorted(values)
    return {
        "count": n,
        "mean": round(sum(s) / n, 3),
        "min": int(s[0]),
        "p50": round(percentile(s, 0.50), 3),
        "p90": round(percentile(s, 0.90), 3),
        "p95": round(percentile(s, 0.95), 3),
        "p99": round(percentile(s, 0.99), 3),
        "p999": round(percentile(s, 0.999), 3),
        "max": int(s[-1]),
    }


# (name, pct_lo, pct_hi, lo_pm, hi_pm): the bounds again in per mille, for exact integer rank edges.
CONDITIONAL_BANDS = (
    ("p50", 49.5, 50.5, 495, 505),
    ("p99", 98.5, 99.5, 985, 995),
)


def conditional_bands(matched: list) -> dict[str, dict[str, Any]]:
    """Requests ranked ascending by bucket total (the sum of the 5 buckets), ties by request_id; a
    band [lo, hi) holds ranks floor(lo*n/100) <= r < floor(hi*n/100). Per band: size, min/max bucket
    total, and the mean of each bucket and of the total over its requests (None for an empty band)."""
    ranked = sorted(
        ((sum(r.buckets_ns[b] for b in BUCKET_NAMES), r.request_id, r) for r in matched),
        key=lambda e: (e[0], e[1]),
    )
    n = len(ranked)
    bands: dict[str, dict[str, Any]] = {}
    for name, pct_lo, pct_hi, lo_pm, hi_pm in CONDITIONAL_BANDS:
        band = ranked[lo_pm * n // 1000 : hi_pm * n // 1000]
        k = len(band)
        totals = [e[0] for e in band]
        bands[name] = {
            "pct_lo": pct_lo,
            "pct_hi": pct_hi,
            "n": k,
            "total_lo_ns": min(totals) if k else None,
            "total_hi_ns": max(totals) if k else None,
            "total_mean_ns": round(sum(totals) / k, 3) if k else None,
            "mean_ns": {
                b: round(sum(e[2].buckets_ns[b] for e in band) / k, 3) if k else None for b in BUCKET_NAMES
            },
        }
    return bands


def format_ipv4_host(ip_host: int) -> str:
    return socket.inet_ntoa(struct.pack(">I", ip_host & 0xFFFFFFFF))


def format_conn(conn_key: tuple[int, int, int, int]) -> str:
    cli_ip, cli_port, srv_ip, srv_port = conn_key
    return f"{format_ipv4_host(cli_ip)}:{cli_port}->{format_ipv4_host(srv_ip)}:{srv_port}"


# ============================================================================
# Packet Index & Matching
# ============================================================================

def seq_in_packet(target_seq: int, pkt_seq: int, payload_len: int) -> bool:
    if payload_len <= 0:
        return False
    return ((target_seq - pkt_seq) & 0xFFFFFFFF) < payload_len


class PacketIndex:
    """Fast per-connection TCP sequence matcher with 4-tuple + 3-tuple lookup.

    coverage_end_by_ring: the last record's time of each ring that dropped records (a full ring drops every
    later record, it overwrites none), for beyond_coverage()."""

    def __init__(self, pkts: list[PktRec], coverage_end_by_ring: Optional[dict[int, int]] = None):
        self.by_4t_end: dict[tuple[int, int, int, int, int], list[PktRec]] = defaultdict(list)
        self.by_3t_end: dict[tuple[int, int, int, int], list[PktRec]] = defaultdict(list)
        self.by_4t_ts: dict[tuple[int, int, int, int], tuple[list[int], list[PktRec]]] = {}
        self.by_3t_ts: dict[tuple[int, int, int], tuple[list[int], list[PktRec]]] = {}
        # The rings each connection's data segments came from, and those of all of them
        self.rings_4t: dict[tuple[int, int, int, int], set[int]] = defaultdict(set)
        self.rings_3t: dict[tuple[int, int, int], set[int]] = defaultdict(set)
        self.rings: set[int] = set()
        self.coverage_end_by_ring = coverage_end_by_ring or {}
        # id(pkt_list of by_4t_ts / by_3t_ts) -> (sequence numbers sorted, their positions in pkt_list, the
        # longest payload), built on the connection's first miss of the local window
        self._by_seq: dict[int, tuple[list[int], list[int], int]] = {}

        tmp_4t: dict[tuple[int, int, int, int], list[PktRec]] = defaultdict(list)
        tmp_3t: dict[tuple[int, int, int], list[PktRec]] = defaultdict(list)

        for p in pkts:
            if p.payload_len <= 0:
                continue
            end_seq = (p.tcp_seq + p.payload_len) & 0xFFFFFFFF
            k4 = (p.cli_ip, p.cli_port, p.srv_ip, p.srv_port)
            k3 = (p.cli_ip, p.cli_port, p.srv_port)
            self.by_4t_end[(*k4, end_seq)].append(p)
            self.by_3t_end[(*k3, end_seq)].append(p)
            tmp_4t[k4].append(p)
            tmp_3t[k3].append(p)
            self.rings_4t[k4].add(p.ring_idx)
            self.rings_3t[k3].add(p.ring_idx)
            self.rings.add(p.ring_idx)

        for k4, lst in tmp_4t.items():
            lst.sort(key=lambda x: x.t2_or_t6_mono_ns)
            self.by_4t_ts[k4] = ([x.t2_or_t6_mono_ns for x in lst], lst)

        for k3, lst in tmp_3t.items():
            lst.sort(key=lambda x: x.t2_or_t6_mono_ns)
            self.by_3t_ts[k3] = ([x.t2_or_t6_mono_ns for x in lst], lst)

    def beyond_coverage(self, cli_ip: int, cli_port: int, srv_ip: int, srv_port: int, ref_ts: int) -> bool:
        """Whether a segment of this connection at ref_ts cannot be on the rings: every ring the connection's
        segments came from (any ring, for a connection without one) dropped records, and ref_ts is after the
        last record of each. A ring that did not fill keeps the connection's later segments."""
        rings = self.rings_4t.get((cli_ip, cli_port, srv_ip, srv_port)) if srv_ip != 0 else None
        if rings is None:
            rings = self.rings_3t.get((cli_ip, cli_port, srv_port))
        if rings is None:
            rings = self.rings
        if not rings or any(r not in self.coverage_end_by_ring for r in rings):
            return False
        return ref_ts > max(self.coverage_end_by_ring[r] for r in rings)

    def _covering_positions(self, pkt_list: list[PktRec], target_seq: int) -> list[int]:
        """The positions in pkt_list, ascending, of the segments that hold target_seq. Such a segment starts in
        (target_seq - longest payload, target_seq] (mod 2^32), a bisect of the segments sorted by sequence
        number: the same segments as a scan of pkt_list, without its cost."""
        by_seq = self._by_seq.get(id(pkt_list))
        if by_seq is None:
            order = sorted(range(len(pkt_list)), key=lambda i: pkt_list[i].tcp_seq)
            by_seq = ([pkt_list[i].tcp_seq for i in order], order, max(p.payload_len for p in pkt_list))
            self._by_seq[id(pkt_list)] = by_seq
        seqs, order, max_len = by_seq
        lo_seq = (target_seq - max_len + 1) & 0xFFFFFFFF
        spans = [(lo_seq, target_seq)] if lo_seq <= target_seq else [(lo_seq, 0xFFFFFFFF), (0, target_seq)]
        found: list[int] = []
        for a, b in spans:
            for i in order[bisect_left(seqs, a):bisect_right(seqs, b)]:
                p = pkt_list[i]
                if seq_in_packet(target_seq, p.tcp_seq, p.payload_len):
                    found.append(i)
        found.sort()
        return found

    @staticmethod
    def _pick_closest(cands: list[PktRec], ref_ts: int, prefer_before: bool) -> Optional[PktRec]:
        if not cands:
            return None
        if len(cands) == 1:
            return cands[0]
        if prefer_before:
            before = [p for p in cands if p.t2_or_t6_mono_ns <= ref_ts + 500_000]
            pool = before if before else cands
        else:
            after = [p for p in cands if p.t2_or_t6_mono_ns >= ref_ts - 500_000]
            pool = after if after else cands
        return min(pool, key=lambda p: abs(p.t2_or_t6_mono_ns - ref_ts))

    def find_covering(
        self,
        cli_ip: int,
        cli_port: int,
        srv_ip: int,
        srv_port: int,
        end_seq: int,
        ref_ts: int,
        prefer_before: bool,
    ) -> Optional[PktRec]:
        target_seq = (end_seq - 1) & 0xFFFFFFFF

        # Fast path: exact end_seq match
        if srv_ip != 0:
            cands = self.by_4t_end.get((cli_ip, cli_port, srv_ip, srv_port, end_seq))
            if cands:
                return self._pick_closest(cands, ref_ts, prefer_before)
        cands3 = self.by_3t_end.get((cli_ip, cli_port, srv_port, end_seq))
        if cands3 and (srv_ip == 0 or not self.by_4t_ts.get((cli_ip, cli_port, srv_ip, srv_port))):
            return self._pick_closest(cands3, ref_ts, prefer_before)

        # Fallback: covering segment search (handles coalesced / segmented TCP streams)
        entry = (
            self.by_4t_ts.get((cli_ip, cli_port, srv_ip, srv_port))
            if srv_ip != 0
            else None
        )
        if entry is None:
            entry = self.by_3t_ts.get((cli_ip, cli_port, srv_port))
        if entry is None:
            return None

        ts_list, pkt_list = entry
        n = len(pkt_list)
        pos = bisect_right(ts_list, ref_ts)

        # Search outward in a local window first for O(1) amortized lookup
        matches: list[PktRec] = []
        lo = max(0, pos - 64)
        hi = min(n, pos + 64)
        for i in range(lo, hi):
            p = pkt_list[i]
            if seq_in_packet(target_seq, p.tcp_seq, p.payload_len):
                matches.append(p)
        if matches:
            return self._pick_closest(matches, ref_ts, prefer_before)

        # Every covering segment of the connection, in pkt_list order (none is in the window)
        matches = [pkt_list[i] for i in self._covering_positions(pkt_list, target_seq)]
        return self._pick_closest(matches, ref_ts, prefer_before)


# ============================================================================
# Scheduler / Idle Interval Builders
# ============================================================================

def build_sched_intervals(
    sched_recs: list[SchedRec],
    internal_tids: Optional[set[int]] = None,
) -> tuple[
    dict[int, list[Interval]],  # involuntary preempt intervals by tid
    dict[int, list[Interval]],  # hard irq + non-NET_RX softirq intervals by cpu
    dict[int, list[Interval]],  # NET_RX_SOFTIRQ (vec=3) intervals by cpu
    dict[int, list[Interval]],  # wakeup wait intervals (sched_waking -> sched_switch) by tid
]:
    ordered = sorted(sched_recs, key=lambda r: r.mono_ns)

    preempt_open: dict[int, int] = {}
    preempt_by_tid: dict[int, list[Interval]] = defaultdict(list)

    waking_open: dict[int, int] = {}
    wakeup_by_tid: dict[int, list[Interval]] = defaultdict(list)

    irq_open: dict[tuple[int, int], int] = {}
    softirq_open: dict[tuple[int, int], int] = {}
    irq_by_cpu: dict[int, list[Interval]] = defaultdict(list)
    net_rx_softirq_by_cpu: dict[int, list[Interval]] = defaultdict(list)

    for r in ordered:
        st = r.subtype
        if st == SB_SCHED_SWITCH:
            # Prev task switched out: switching to swapper (next_pid == 0) is idle,
            # never involuntary preemption. Switching between two threads in the
            # same process (prev_tgid == next_tgid != 0, e.g. gVisor Go runtime M
            # threads) or between traced stack/benchmark threads (internal_tids)
            # is internal execution/queueing, not external OS preemption.
            if r.prev_pid != 0 and r.next_pid != 0 and r.prev_state == 0:
                is_internal_switch = (
                    (r.prev_tgid != 0 and r.prev_tgid == r.next_tgid)
                    or (
                        internal_tids is not None
                        and r.prev_pid in internal_tids
                        and r.next_pid in internal_tids
                    )
                )
                # TASK_RUNNING -> involuntary preemption by another external runnable task
                if not is_internal_switch and r.prev_pid not in preempt_open:
                    preempt_open[r.prev_pid] = r.mono_ns
            # Next task switched in
            if r.next_pid != 0:
                t_pre = preempt_open.pop(r.next_pid, None)
                if t_pre is not None and r.mono_ns > t_pre:
                    preempt_by_tid[r.next_pid].append((t_pre, r.mono_ns))
                t_wake = waking_open.pop(r.next_pid, None)
                if t_wake is not None and r.mono_ns > t_wake:
                    wakeup_by_tid[r.next_pid].append((t_wake, r.mono_ns))
        elif st == SB_SCHED_WAKING:
            if r.next_pid != 0:
                waking_open[r.next_pid] = r.mono_ns
        elif st == SB_SCHED_IRQ_ENTRY:
            irq_open[(r.cpu, r.prev_pid)] = r.mono_ns
        elif st == SB_SCHED_IRQ_EXIT:
            t0 = irq_open.pop((r.cpu, r.prev_pid), None)
            if t0 is not None and r.mono_ns > t0:
                irq_by_cpu[r.cpu].append((t0, r.mono_ns))
        elif st == SB_SCHED_SOFTIRQ_ENTRY:
            softirq_open[(r.cpu, r.prev_pid)] = r.mono_ns
        elif st == SB_SCHED_SOFTIRQ_EXIT:
            t0 = softirq_open.pop((r.cpu, r.prev_pid), None)
            if t0 is not None and r.mono_ns > t0:
                if r.prev_pid == LINUX_NET_RX_SOFTIRQ:
                    net_rx_softirq_by_cpu[r.cpu].append((t0, r.mono_ns))
                else:
                    irq_by_cpu[r.cpu].append((t0, r.mono_ns))
        elif st == SB_SCHED_IRQ_SPAN:
            t0 = r.prev_state
            if r.mono_ns > t0:
                irq_by_cpu[r.cpu].append((t0, r.mono_ns))
        elif st == SB_SCHED_SOFTIRQ_SPAN:
            t0 = r.prev_state
            if r.mono_ns > t0:
                if r.prev_pid == LINUX_NET_RX_SOFTIRQ:
                    net_rx_softirq_by_cpu[r.cpu].append((t0, r.mono_ns))
                else:
                    irq_by_cpu[r.cpu].append((t0, r.mono_ns))

    return (
        {tid: merge_intervals(ivs) for tid, ivs in preempt_by_tid.items()},
        {cpu: merge_intervals(ivs) for cpu, ivs in irq_by_cpu.items()},
        {cpu: merge_intervals(ivs) for cpu, ivs in net_rx_softirq_by_cpu.items()},
        {tid: merge_intervals(ivs) for tid, ivs in wakeup_by_tid.items()},
    )


def build_idle_intervals(idle_edges: list[IdleEdgeRec]) -> tuple[
    dict[tuple[int, int], list[Interval]],  # dpdk_rx by (port_id, queue_id)
    dict[tuple[int, int], list[Interval]],  # mux_epoll by (pid, worker_id)
    dict[int, list[Interval]],              # mux_epoll by tid
]:
    ordered = sorted(idle_edges, key=lambda e: e.mono_ns)

    dpdk_open: dict[tuple[int, int], int] = {}
    dpdk_idle: dict[tuple[int, int], list[Interval]] = defaultdict(list)

    mux_pw_open: dict[tuple[int, int], int] = {}
    mux_pw_idle: dict[tuple[int, int], list[Interval]] = defaultdict(list)

    mux_tid_open: dict[int, int] = {}
    mux_tid_idle: dict[int, list[Interval]] = defaultdict(list)

    for e in ordered:
        if e.layer == SB_IDLE_LAYER_DPDK_RX:
            key = (e.port_or_worker, e.queue_id)
            if e.state == SB_IDLE_STATE_ENTER:
                if key not in dpdk_open:
                    dpdk_open[key] = e.mono_ns
            elif e.state == SB_IDLE_STATE_EXIT:
                t0 = dpdk_open.pop(key, None)
                if t0 is not None and e.mono_ns > t0:
                    dpdk_idle[key].append((t0, e.mono_ns))
            elif e.state == SB_IDLE_STATE_SPAN:
                if e.mono_ns > e.enter_mono_ns:
                    dpdk_idle[key].append((e.enter_mono_ns, e.mono_ns))
        elif e.layer == SB_IDLE_LAYER_MUX_EPOLL:
            key_pw = (e.pid, e.port_or_worker)
            if e.state == SB_IDLE_STATE_ENTER:
                if key_pw not in mux_pw_open:
                    mux_pw_open[key_pw] = e.mono_ns
                if e.tid != 0 and e.tid not in mux_tid_open:
                    mux_tid_open[e.tid] = e.mono_ns
            elif e.state == SB_IDLE_STATE_EXIT:
                t0 = mux_pw_open.pop(key_pw, None)
                if t0 is not None and e.mono_ns > t0:
                    mux_pw_idle[key_pw].append((t0, e.mono_ns))
                if e.tid != 0:
                    t0_tid = mux_tid_open.pop(e.tid, None)
                    if t0_tid is not None and e.mono_ns > t0_tid:
                        mux_tid_idle[e.tid].append((t0_tid, e.mono_ns))
            elif e.state == SB_IDLE_STATE_SPAN:
                if e.mono_ns > e.enter_mono_ns:
                    mux_pw_idle[key_pw].append((e.enter_mono_ns, e.mono_ns))
                    if e.tid != 0:
                        mux_tid_idle[e.tid].append((e.enter_mono_ns, e.mono_ns))

    return (
        {k: merge_intervals(v) for k, v in dpdk_idle.items()},
        {k: merge_intervals(v) for k, v in mux_pw_idle.items()},
        {k: merge_intervals(v) for k, v in mux_tid_idle.items()},
    )


# ============================================================================
# Main Join & 5-Bucket Analysis Pipeline
# ============================================================================

# A CONN_ISN map: per 4-tuple (or 3-tuple: client IP, client port, server port), the priority of its records and
# its connection instances' first stamps (CLOCK_MONOTONIC ns, ascending) and base sequence numbers
IsnMap = dict[tuple, tuple[int, list[int], list[int]]]


def isn_map_put(isn_map: IsnMap, key: tuple, prio: int, mono_ns: int, base_seq: int) -> None:
    """Adds a CONN_ISN record to `isn_map` (unordered until isn_map_finish()); a higher priority's records replace
    a lower one's."""
    cur = isn_map.get(key)
    if cur is None or prio > cur[0]:
        isn_map[key] = (prio, [mono_ns], [base_seq])
    elif prio == cur[0]:
        cur[1].append(mono_ns)
        cur[2].append(base_seq)


def isn_map_finish(isn_map: IsnMap) -> None:
    """Orders each key's records by stamp into connection instances: a run of records of one ISN (a retransmitted
    SYN, a handshake recorded twice) is one instance, at its first stamp. Two ISNs of one key at one stamp
    raise ValueError: neither connection comes first."""
    for key, (prio, stamps, bases) in isn_map.items():
        recs = sorted(zip(stamps, bases))
        ts: list[int] = []
        bs: list[int] = []
        for i, (t, b) in enumerate(recs):
            if i and recs[i - 1][0] == t and recs[i - 1][1] != b:
                raise ValueError(f"CONN_ISN: {key} carries base sequence numbers {recs[i - 1][1]} and {b} at one "
                                 f"stamp {t}")
            if bs and bs[-1] == b:
                continue
            ts.append(t)
            bs.append(b)
        isn_map[key] = (prio, ts, bs)


def isn_map_get(isn_map: IsnMap, key: tuple, t: int) -> Optional[int]:
    """The base sequence number of the connection instance on `key` whose CONN_ISN record is the latest at or
    before `t`, or None."""
    entry = isn_map.get(key)
    if entry is None:
        return None
    i = bisect_right(entry[1], t)
    return entry[2][i - 1] if i else None


def count_packet_claims(
    pkts: list[PktRec],
    claimed: Counter[int],
    end_offsets: dict[tuple[int, int, int], list[int]],
    isn_4t: IsnMap,
    isn_3t: IsnMap,
) -> tuple[int, int, int]:
    """The data segments (4-tuple, sequence number and length: a retransmission, or a second kernel record of
    one segment, counts once) that matched requests took as their RX or TX packet (`claimed` counts the
    matched requests that took each record, by id), the segments none took that hold a request record's end
    byte: the stream offsets `end_offsets` lists per (client IP, client port, server port), sorted, which a
    segment's sequence number meets through the ISN of its connection at its first record (isn_4t, else
    isn_3t), and the matched
    requests whose segment another matched request took too. A segment of several requests' bytes, or one of
    the segments a request spans, holds no unclaimed end when every request matched; an unclaimed end is a
    request whose record matched another segment, or none."""
    segs: dict[tuple[int, int, int, int, int, int], tuple[int, int]] = {}  # -> (hits, first record's stamp)
    for p in pkts:
        if p.payload_len <= 0:
            continue
        key = (p.cli_ip, p.cli_port, p.srv_ip, p.srv_port, p.tcp_seq, p.payload_len)
        hits, first = segs.get(key, (0, p.t2_or_t6_mono_ns))
        segs[key] = (hits + claimed.get(id(p), 0), min(first, p.t2_or_t6_mono_ns))
    n_claimed = n_unclaimed = n_shared = 0
    for (cli_ip, cli_port, srv_ip, srv_port, seq, plen), (hits, first) in segs.items():
        if hits:
            n_claimed += 1
            if hits >= 2:
                n_shared += hits
            continue
        offs = end_offsets.get((cli_ip, cli_port, srv_port))
        base = isn_map_get(isn_4t, (cli_ip, cli_port, srv_ip, srv_port), first)
        if base is None:
            base = isn_map_get(isn_3t, (cli_ip, cli_port, srv_port), first)
        if not offs or base is None:
            continue
        lo = (seq - base) & 0xFFFFFFFF
        i = bisect_left(offs, lo)
        if i < len(offs) and offs[i] < lo + plen:
            n_unclaimed += 1
    return n_claimed, n_unclaimed, n_shared


def end_byte_offsets(mux_reqs: list[MuxReqRec], tx: bool) -> dict[tuple[int, int, int], list[int]]:
    """Each request record's last request byte (or, tx, its response's last byte) as a stream offset, sorted per
    (client IP, client port, server port)."""
    ends: dict[tuple[int, int, int], set[int]] = defaultdict(set)
    for m in mux_reqs:
        ends[(m.cli_ip, m.cli_port, m.srv_port)].add(((m.tx_bytes_end if tx else m.rx_bytes_end) - 1) & 0xFFFFFFFF)
    return {k: sorted(v) for k, v in ends.items()}


def join_trace(
    trace_dir: Path,
    stack: str,
    waterfalls_k: int = 10,
    t_start_mode: str = "auto",
) -> dict[str, Any]:
    # auto: a request starts at its NIC stamp T0 when that converted, else at T1; sw: at T1 always
    # (T0 still converts and is reported, it only stays out of the request).
    if t_start_mode not in T_START_MODES:
        raise ValueError(f"t_start_mode {t_start_mode!r} not in {T_START_MODES}")
    ctrl = read_ctrl(trace_dir)
    ebpf_meta = read_ebpf_meta(trace_dir)

    ring_paths = sorted(trace_dir.glob("*.ring"))
    headers: list[RingHeader] = []
    all_clock_syncs: list[ClockSyncRec] = []
    all_conn_isns: list[ConnIsnRec] = []
    all_rx_pkts: list[PktRec] = []
    all_tx_pkts: list[PktRec] = []
    all_idle_edges: list[IdleEdgeRec] = []
    all_mux_reqs: list[MuxReqRec] = []
    all_sched_recs: list[SchedRec] = []
    all_tx_submits: list[TxSubmitRec] = []

    ebpf_records_by_type: dict[str, int] = {
        "conn_isn": 0,
        "ebpf_rx": 0,
        "ebpf_tx": 0,
        "ebpf_sched": 0,
    }
    ebpf_sched_by_subtype: dict[str, int] = {
        "sched_switch": 0,
        "sched_waking": 0,
        "irq_entry": 0,
        "irq_exit": 0,
        "softirq_entry": 0,
        "softirq_exit": 0,
    }
    ebpf_irq_span_count = 0
    ebpf_softirq_span_count = 0
    ktrace_records_by_type: dict[str, int] = {
        "clock_sync": 0,
        "rx": 0,
        "tx": 0,
        "irq_span": 0,
        "softirq_span": 0,
    }

    for ridx, rpath in enumerate(ring_paths):
        hdr, cs, isns, rxs, txs, idles, muxs, scheds, tx_subs = read_ring_file(rpath, ridx)
        headers.append(hdr)
        all_clock_syncs.extend(cs)
        all_conn_isns.extend(isns)
        all_rx_pkts.extend(rxs)
        all_tx_pkts.extend(txs)
        all_idle_edges.extend(idles)
        all_mux_reqs.extend(muxs)
        all_sched_recs.extend(scheds)
        all_tx_submits.extend(tx_subs)
        if hdr.kind == SB_RING_EBPF:
            ebpf_records_by_type["conn_isn"] += len(isns)
            ebpf_records_by_type["ebpf_rx"] += sum(1 for p in rxs if p.source == "ebpf")
            ebpf_records_by_type["ebpf_tx"] += sum(1 for p in txs if p.source == "ebpf")
            ebpf_records_by_type["ebpf_sched"] += len(scheds)
            for s in scheds:
                if s.subtype == SB_SCHED_SWITCH:
                    ebpf_sched_by_subtype["sched_switch"] += 1
                elif s.subtype == SB_SCHED_WAKING:
                    ebpf_sched_by_subtype["sched_waking"] += 1
                elif s.subtype == SB_SCHED_IRQ_ENTRY:
                    ebpf_sched_by_subtype["irq_entry"] += 1
                elif s.subtype == SB_SCHED_IRQ_EXIT:
                    ebpf_sched_by_subtype["irq_exit"] += 1
                elif s.subtype == SB_SCHED_SOFTIRQ_ENTRY:
                    ebpf_sched_by_subtype["softirq_entry"] += 1
                elif s.subtype == SB_SCHED_SOFTIRQ_EXIT:
                    ebpf_sched_by_subtype["softirq_exit"] += 1
                elif s.subtype == SB_SCHED_IRQ_SPAN:
                    ebpf_irq_span_count += 1
                elif s.subtype == SB_SCHED_SOFTIRQ_SPAN:
                    ebpf_softirq_span_count += 1
        elif hdr.kind == SB_RING_KTRACE:
            ktrace_records_by_type["clock_sync"] += len(cs)
            ktrace_records_by_type["rx"] += len(rxs)
            ktrace_records_by_type["tx"] += len(txs)
            ktrace_records_by_type["irq_span"] += sum(1 for s in scheds if s.subtype == SB_SCHED_IRQ_SPAN)
            ktrace_records_by_type["softirq_span"] += sum(1 for s in scheds if s.subtype == SB_SCHED_SOFTIRQ_SPAN)
    # The in-kernel tracer replaces eBPF programs, never runs beside them: one record kind
    # from both sources would count every packet or interrupt twice.
    ebpf_irq_recs = (sum(ebpf_sched_by_subtype[k] for k in ("irq_entry", "irq_exit", "softirq_entry", "softirq_exit"))
                     + ebpf_irq_span_count + ebpf_softirq_span_count)
    for kind, n_ebpf, n_kt in (
        ("RX", ebpf_records_by_type["ebpf_rx"], ktrace_records_by_type["rx"]),
        ("TX", ebpf_records_by_type["ebpf_tx"], ktrace_records_by_type["tx"]),
        ("irq/softirq", ebpf_irq_recs, ktrace_records_by_type["irq_span"] + ktrace_records_by_type["softirq_span"]),
    ):
        if n_ebpf and n_kt:
            raise ValueError(f"{kind} records from both the eBPF collector ({n_ebpf}) and the in-kernel tracer ({n_kt})")
    # The in-kernel tracer writes the RX records of AF_PACKET traffic only with SB_KTRACE_F_NETIF_RX,
    # and with it in linux mode two per packet (netif_receive_skb and tcp_queue_rcv). A collector
    # without ktrace_flags configured SB_KTRACE_F_RX_TSC alone.
    if any(h.kind == SB_RING_KTRACE for h in headers):
        ktrace_flags = int(ebpf_meta.get("ktrace_flags", SB_KTRACE_F_RX_TSC))
        afpacket = ebpf_meta.get("mode") == "afpacket"
        if afpacket and not ktrace_flags & SB_KTRACE_F_NETIF_RX:
            raise ValueError(f"afpacket mode with the in-kernel tracer but without SB_KTRACE_F_NETIF_RX "
                             f"(ktrace_flags {ktrace_flags:#x}): no RX record of AF_PACKET traffic")
        if not afpacket and ktrace_flags & SB_KTRACE_F_NETIF_RX:
            raise ValueError(f"SB_KTRACE_F_NETIF_RX outside afpacket mode (ktrace_flags {ktrace_flags:#x}): "
                             f"two kernel RX records per packet")
    if ebpf_irq_span_count > 0:
        ebpf_sched_by_subtype["irq_span"] = ebpf_irq_span_count
    if ebpf_softirq_span_count > 0:
        ebpf_sched_by_subtype["softirq_span"] = ebpf_softirq_span_count

    # 1. Build RDTSC -> CLOCK_MONOTONIC calibrators (per-ring, per-PID, global)
    ring_anchors: dict[int, list[tuple[int, int, int]]] = defaultdict(list)
    pid_anchors: dict[int, list[tuple[int, int, int]]] = defaultdict(list)
    global_anchors: list[tuple[int, int, int]] = []
    pid_tsc_hint: dict[int, int] = {}
    global_tsc_hint = 0

    for h in headers:
        if h.tsc_hz_hint > 0:
            pid_tsc_hint[h.pid] = h.tsc_hz_hint
            if global_tsc_hint == 0:
                global_tsc_hint = h.tsc_hz_hint

    for cs in all_clock_syncs:
        tsc_mid_x2 = cs.rdtsc_lo + cs.rdtsc_mid
        bracket = max(0, cs.rdtsc_mid - cs.rdtsc_lo)
        item = (tsc_mid_x2, cs.mono_ns, bracket)
        ring_anchors[cs.ring_idx].append(item)
        pid_anchors[cs.pid].append(item)
        global_anchors.append(item)

    ring_cal: dict[int, TscCalibrator] = {
        idx: TscCalibrator(ancs, headers[idx].tsc_hz_hint)
        for idx, ancs in ring_anchors.items()
    }
    pid_cal: dict[int, TscCalibrator] = {
        pid: TscCalibrator(ancs, pid_tsc_hint.get(pid, global_tsc_hint))
        for pid, ancs in pid_anchors.items()
    }
    global_cal = TscCalibrator(global_anchors, global_tsc_hint)

    def get_tsc_cal(ring_idx: int, pid: int) -> TscCalibrator:
        # All RDTSC rings on the same x86_64 host share one synchronized
        # invariant TSC. Prefer the host-wide calibrator so cross-process
        # pairs (e.g. Caladan iokerneld + mtd) have zero relative clock_gettime
        # offset/slope skew.
        if len(global_cal.tscs_x2) >= 2:
            return global_cal
        rc = ring_cal.get(ring_idx)
        if rc and len(rc.tscs_x2) >= 2:
            return rc
        pc = pid_cal.get(pid)
        if pc and len(pc.tscs_x2) >= 2:
            return pc
        if global_cal.has_anchors():
            return global_cal
        if rc and rc.has_anchors():
            return rc
        if pc and pc.has_anchors():
            return pc
        return TscCalibrator([], headers[ring_idx].tsc_hz_hint if ring_idx < len(headers) else global_tsc_hint)

    # 2. Build DPDK NIC clock calibrators (per-port + global) with wrap-width detection
    dpdk_rx_headers = [h for h in headers if h.kind == SB_RING_DPDK_RX]
    ebpf_headers = [h for h in headers if h.kind == SB_RING_EBPF]

    dpdk_hw_rx_ts = any(h.hw_rx_ts for h in dpdk_rx_headers)
    ktrace_headers = [h for h in headers if h.kind == SB_RING_KTRACE]
    ebpf_hw_rx_ts = (bool(ebpf_meta.get("hw_rx_ts", False)) or any(h.hw_rx_ts for h in ebpf_headers)
                     or any(h.hw_rx_ts for h in ktrace_headers))

    nic_anchors_by_port: dict[int, list[tuple[int, int]]] = defaultdict(list)
    nic_anchors_all: list[tuple[int, int]] = []
    # [rdtsc_mid, rdtsc_hi] brackets rte_eth_read_clock: its width bounds the anchor's error
    nic_cal_width_min_ns: Optional[int] = None
    for cs in all_clock_syncs:
        if cs.flags & SB_CLOCK_SYNC_HAS_NIC_CLK:
            cal = get_tsc_cal(cs.ring_idx, cs.pid)
            if cs.rdtsc_hi > cs.rdtsc_mid and len(cal.tscs_x2) >= 2:
                nic_mono = cal.to_mono_ns_from_x2(cs.rdtsc_mid + cs.rdtsc_hi)
                width = cal.to_mono_ns_from_x2(2 * cs.rdtsc_hi) - cal.to_mono_ns_from_x2(2 * cs.rdtsc_mid)
                if nic_cal_width_min_ns is None or width < nic_cal_width_min_ns:
                    nic_cal_width_min_ns = width
            else:
                nic_mono = cs.mono_ns
            pair = (nic_mono, cs.nic_clk_ticks)
            nic_anchors_by_port[cs.port_id].append(pair)
            nic_anchors_all.append(pair)

    dpdk_t0_raws_by_port: dict[int, list[int]] = defaultdict(list)
    dpdk_t0_raws_all: list[int] = []
    for p in all_rx_pkts:
        if p.source == "dpdk" and (p.flags & SB_DPDK_FLAG_HAS_T0_HW) and p.t0_raw != 0:
            dpdk_t0_raws_by_port[p.port_id].append(p.t0_raw)
            dpdk_t0_raws_all.append(p.t0_raw)

    nic_cal_by_port: dict[int, NicClockCalibrator] = {}
    detected_bit_width = 64
    if nic_anchors_all:
        detected_bit_width = detect_nic_clock_bit_width(nic_anchors_all, dpdk_t0_raws_all)
        for port_id, ancs in nic_anchors_by_port.items():
            w = detect_nic_clock_bit_width(ancs, dpdk_t0_raws_by_port.get(port_id, []))
            nic_cal_by_port[port_id] = NicClockCalibrator(ancs, w)
            detected_bit_width = min(detected_bit_width, w)
        nic_cal_global: Optional[NicClockCalibrator] = NicClockCalibrator(
            nic_anchors_all, detected_bit_width
        )
    else:
        nic_cal_global = None
    nic_cal_fit_residual: Optional[int] = None
    for ncal in nic_cal_by_port.values():
        res = nic_cal_fit_residual_ns(ncal)
        if res is not None and (nic_cal_fit_residual is None or res > nic_cal_fit_residual):
            nic_cal_fit_residual = res

    # 2b. Linux PHC -> TSC calibrators of the TSC-domain rings (the in-kernel tracer's PHC anchors)
    phc_anchors_by_ring: dict[int, list[tuple[int, int]]] = defaultdict(list)
    phc_width_min_ns: Optional[int] = None
    for cs in all_clock_syncs:
        if (cs.flags & SB_CLOCK_SYNC_HAS_PHC_NS) and headers[cs.ring_idx].clock_domain == SB_RING_CLOCK_TSC:
            phc_anchors_by_ring[cs.ring_idx].append((cs.nic_clk_ticks, cs.rdtsc_hi))
            if phc_width_min_ns is None or cs.aux < phc_width_min_ns:
                phc_width_min_ns = cs.aux
    phc_anchor_count = sum(len(a) for a in phc_anchors_by_ring.values())
    phc_tsc_cal: dict[int, PhcTscCalibrator] = {
        idx: PhcTscCalibrator(ancs) for idx, ancs in phc_anchors_by_ring.items()
    }
    phc_fit_residual: Optional[int] = None
    for pcal in phc_tsc_cal.values():
        if pcal.residual_ns is not None and (phc_fit_residual is None or pcal.residual_ns > phc_fit_residual):
            phc_fit_residual = pcal.residual_ns

    # 3. Build Linux PHC calibrator from ebpf_meta.json
    phc_samples_raw = ebpf_meta.get("phc_sync", []) or []
    phc_pairs: list[tuple[int, int]] = []
    for s in phc_samples_raw:
        if "phc_ns" in s and "mono_ns" in s:
            phc_pairs.append((int(s["phc_ns"]), int(s["mono_ns"])))
    phc_cal = PhcCalibrator(phc_pairs)
    mono_minus_rt_ns: Optional[int] = (
        int(ebpf_meta["mono_minus_realtime_ns"])
        if "mono_minus_realtime_ns" in ebpf_meta and ebpf_meta["mono_minus_realtime_ns"] is not None
        else None
    )

    # 4. Calibrate all packet, mux, and idle-edge timestamps to CLOCK_MONOTONIC ns
    t0_invalid_count = 0

    # Records of TSC-domain rings (the in-kernel tracer) to CLOCK_MONOTONIC first: from
    # here on they are eBPF records like any other (T1 of a netstamp skb stays realtime ns).
    for p in (*all_rx_pkts, *all_tx_pkts):
        if p.source == "ebpf" and headers[p.ring_idx].clock_domain == SB_RING_CLOCK_TSC:
            cal = get_tsc_cal(p.ring_idx, p.pid)
            p.raw_ts = cal.to_mono_ns(p.raw_ts)
            if (p.flags & SB_EBPF_FLAG_T1_TSC) and p.t1_sw_raw != 0:
                p.t1_sw_raw = cal.to_mono_ns(p.t1_sw_raw)
            # The NIC stamp (PHC ns) to TSC with the ring's PHC anchors, then with the TSC calibrator of
            # T1 and T2: the TSC -> CLOCK_MONOTONIC error cancels in T1 - T0. The sanity check follows T1.
            if p.is_rx and ebpf_hw_rx_ts and (p.flags & SB_KTRACE_PKT_HAS_T0_HW) and p.t0_raw != 0:
                pcal = phc_tsc_cal.get(p.ring_idx)
                tsc_x2 = pcal.to_tsc_x2(p.t0_raw) if pcal is not None else None
                if tsc_x2 is not None:
                    p.t0_tsc_mono_ns = cal.to_mono_ns_from_x2(tsc_x2)
    for s in all_sched_recs:
        if headers[s.ring_idx].clock_domain == SB_RING_CLOCK_TSC:
            cal = get_tsc_cal(s.ring_idx, s.pid)
            s.mono_ns = cal.to_mono_ns(s.mono_ns)
            if s.subtype in (SB_SCHED_IRQ_SPAN, SB_SCHED_SOFTIRQ_SPAN):
                s.prev_state = cal.to_mono_ns(s.prev_state)

    for p in all_rx_pkts:
        if p.source == "dpdk":
            cal = get_tsc_cal(p.ring_idx, p.pid)
            t1 = cal.to_mono_ns(p.raw_ts)
            p.t1_mono_ns = t1
            p.t2_or_t6_mono_ns = t1
            if dpdk_hw_rx_ts and (p.flags & SB_DPDK_FLAG_HAS_T0_HW) and p.t0_raw != 0:
                ncal = nic_cal_by_port.get(p.port_id) or nic_cal_global
                if ncal is not None:
                    t0 = ncal.convert(p.t0_raw, t1)
                    if t0 is None:
                        t0_invalid_count += 1
                    p.t0_mono_ns = t0
        else:  # ebpf
            t2 = p.raw_ts
            p.t2_or_t6_mono_ns = t2
            # Determine T1 (skb->tstamp may be CLOCK_MONOTONIC or CLOCK_REALTIME)
            t1 = t2
            if (p.flags & SB_EBPF_FLAG_HAS_T1_SW) and p.t1_sw_raw != 0:
                if abs(t2 - p.t1_sw_raw) <= MAX_SKB_TS_DIFF_NS:
                    t1 = p.t1_sw_raw
                    p.t1_sw_valid = True
                elif mono_minus_rt_ns is not None:
                    cand = p.t1_sw_raw + mono_minus_rt_ns
                    if abs(t2 - cand) <= MAX_SKB_TS_DIFF_NS:
                        t1 = cand
                        p.t1_sw_valid = True
            # The in-kernel tracer's TSC T1 shares its T2's clock: T2 < T1 is not moved here,
            # the join counts it as a monotonic clamp.
            if t1 > t2 and not (p.flags & SB_EBPF_FLAG_T1_TSC):
                t1 = t2
            p.t1_mono_ns = t1
            if ebpf_hw_rx_ts and (p.flags & SB_EBPF_FLAG_HAS_T0_HW) and p.t0_raw != 0:
                if headers[p.ring_idx].clock_domain == SB_RING_CLOCK_TSC:
                    t0 = p.t0_tsc_mono_ns
                    if t0 is not None and not 0 <= t1 - t0 <= MAX_T0_SANITY_NS:
                        t0 = None
                else:
                    t0 = phc_cal.convert(p.t0_raw, t1)
                if t0 is None:
                    t0_invalid_count += 1
                p.t0_mono_ns = t0

    for p in all_tx_pkts:
        if p.source == "dpdk":
            cal = get_tsc_cal(p.ring_idx, p.pid)
            t6 = cal.to_mono_ns(p.raw_ts)
            p.t1_mono_ns = t6
            p.t2_or_t6_mono_ns = t6
        else:
            p.t1_mono_ns = p.raw_ts
            p.t2_or_t6_mono_ns = p.raw_ts

    for m in all_mux_reqs:
        cal = get_tsc_cal(m.ring_idx, m.pid)
        t5_exit_raw = m.t5_send_exit_raw
        m.t5_exit_mono_ns = cal.to_mono_ns(t5_exit_raw)
        m.t5_enter_mono_ns = (
            cal.to_mono_ns(t5_exit_raw - m.dt5_send_enter)
            if m.dt5_send_enter != SB_DELTA_NONE
            else m.t5_exit_mono_ns
        )
        m.t4_exit_mono_ns = (
            cal.to_mono_ns(t5_exit_raw - m.dt4_recv_exit)
            if m.dt4_recv_exit != SB_DELTA_NONE
            else m.t5_enter_mono_ns
        )
        m.t4_enter_mono_ns = (
            cal.to_mono_ns(t5_exit_raw - m.dt4_recv_enter)
            if m.dt4_recv_enter != SB_DELTA_NONE
            else m.t4_exit_mono_ns
        )
        if (m.flags & SB_MUX_FLAG_HAS_T3) and m.dt3_epoll_ret != SB_DELTA_NONE:
            m.t3_mono_ns = cal.to_mono_ns(t5_exit_raw - m.dt3_epoll_ret)
        else:
            m.t3_mono_ns = None

    for e in all_idle_edges:
        cal = get_tsc_cal(e.ring_idx, e.pid)
        e.mono_ns = cal.to_mono_ns(e.raw_ts)
        if e.state == SB_IDLE_STATE_SPAN:
            e.enter_mono_ns = cal.to_mono_ns(e.enter_raw_ts)

    # CONN_ISN stamps: an eBPF ring's are CLOCK_MONOTONIC, every other ring's TSC
    for c in all_conn_isns:
        h = headers[c.ring_idx]
        if h.kind in (SB_RING_EBPF, SB_RING_KTRACE) and h.clock_domain != SB_RING_CLOCK_TSC:
            c.mono_ns = c.ts
        else:
            c.mono_ns = get_tsc_cal(c.ring_idx, c.pid).to_mono_ns(c.ts)

    # A ring that dropped records holds none after its last one, of any type (a full ring overwrites
    # nothing): its coverage end. CONN_ISN records do not count: a connection's comes before its data.
    coverage_end_by_ring: dict[int, int] = {}

    def cover(ring_idx: int, ts: int) -> None:
        if headers[ring_idx].dropped > 0 and ts > coverage_end_by_ring.get(ring_idx, ts - 1):
            coverage_end_by_ring[ring_idx] = ts

    for cs in all_clock_syncs:
        cover(cs.ring_idx, cs.mono_ns)
    for p in (*all_rx_pkts, *all_tx_pkts):
        cover(p.ring_idx, p.t2_or_t6_mono_ns)
    for e in all_idle_edges:
        cover(e.ring_idx, e.mono_ns)
    for m in all_mux_reqs:
        cover(m.ring_idx, m.t5_exit_mono_ns)
    for s in all_sched_recs:
        cover(s.ring_idx, s.mono_ns)

    _tx_sub_pw_raw: dict[tuple[int, int], list[Interval]] = defaultdict(list)
    _tx_sub_tid_raw: dict[int, list[Interval]] = defaultdict(list)
    for rec in all_tx_submits:
        cal = get_tsc_cal(rec.ring_idx, rec.pid)
        lo = cal.to_mono_ns(rec.enter_ts)
        hi = cal.to_mono_ns(rec.exit_ts)
        cover(rec.ring_idx, hi)
        if hi > lo:
            _tx_sub_pw_raw[(rec.pid, rec.worker_id)].append((lo, hi))
            if rec.tid != 0:
                _tx_sub_tid_raw[rec.tid].append((lo, hi))
    tx_submit_by_pw: dict[tuple[int, int], list[Interval]] = {
        k: merge_intervals(v) for k, v in _tx_sub_pw_raw.items()
    }
    tx_submit_by_tid: dict[int, list[Interval]] = {
        k: merge_intervals(v) for k, v in _tx_sub_tid_raw.items()
    }

    # 5. Build CONN_ISN lookup maps (exact SYN/SYN-ACK preferred over linux_rx/tx_base): each key's
    # connection instances in time order, as a 4-tuple a closed connection freed may carry a later one
    rx_isn_4t: IsnMap = {}
    rx_isn_3t: IsnMap = {}
    tx_isn_4t: IsnMap = {}
    tx_isn_3t: IsnMap = {}

    for rec in all_conn_isns:
        k4 = (rec.cli_ip, rec.cli_port, rec.srv_ip, rec.srv_port)
        k3 = (rec.cli_ip, rec.cli_port, rec.srv_port)
        base_seq = (rec.first_data_seq - rec.byte_offset) & 0xFFFFFFFF

        if rec.dir in (SB_CONN_ISN_CLI_SYN, SB_CONN_ISN_LINUX_RX_BASE):
            prio = 2 if rec.dir == SB_CONN_ISN_CLI_SYN else 1
            isn_map_put(rx_isn_4t, k4, prio, rec.mono_ns, base_seq)
            isn_map_put(rx_isn_3t, k3, prio, rec.mono_ns, base_seq)
        elif rec.dir in (SB_CONN_ISN_SRV_SYNACK, SB_CONN_ISN_LINUX_TX_BASE):
            prio = 2 if rec.dir == SB_CONN_ISN_SRV_SYNACK else 1
            isn_map_put(tx_isn_4t, k4, prio, rec.mono_ns, base_seq)
            isn_map_put(tx_isn_3t, k3, prio, rec.mono_ns, base_seq)
    for isn_map in (rx_isn_4t, rx_isn_3t, tx_isn_4t, tx_isn_3t):
        isn_map_finish(isn_map)
    # 4-tuples whose client SYNs, or server SYN-ACKs, carry more than one ISN
    conn_tuples_multi_isn = len({k for k, v in rx_isn_4t.items() if len(v[1]) > 1}
                                | {k for k, v in tx_isn_4t.items() if len(v[1]) > 1})

    rx_index = PacketIndex(all_rx_pkts, coverage_end_by_ring)
    tx_index = PacketIndex(all_tx_pkts, coverage_end_by_ring)

    # 6. Join each SB_REC_MUX_REQ with its RX and TX packets
    # Sort mux requests chronologically for deterministic request_id assignment
    all_mux_reqs.sort(key=lambda m: (m.t4_enter_mono_ns, m.t5_exit_mono_ns))

    matched: list[MatchedRequest] = []
    unmatched_count = 0
    # Requests whose every missing packet is past the coverage end of the rings it would be on, and of
    # those, the ones missing their RX and their TX packet
    beyond_coverage_count = 0
    beyond_coverage_by_dir = {"rx": 0, "tx": 0}
    stale_t3_dropped_count = 0
    monotonic_clamps_by_stage: dict[str, int] = defaultdict(int)

    for m in all_mux_reqs:
        k4 = (m.cli_ip, m.cli_port, m.srv_ip, m.srv_port)
        k3 = (m.cli_ip, m.cli_port, m.srv_port)

        # The request's connection: the one its 4-tuple carried when the worker entered its receive
        t = m.t4_enter_mono_ns
        rx_base = isn_map_get(rx_isn_4t, k4, t) if m.srv_ip != 0 else None
        if rx_base is None:
            rx_base = isn_map_get(rx_isn_3t, k3, t)
        tx_base = isn_map_get(tx_isn_4t, k4, t) if m.srv_ip != 0 else None
        if tx_base is None:
            tx_base = isn_map_get(tx_isn_3t, k3, t)

        if rx_base is None or tx_base is None:
            unmatched_count += 1
            continue

        rx_end_seq = (rx_base + m.rx_bytes_end) & 0xFFFFFFFF
        tx_end_seq = (tx_base + m.tx_bytes_end) & 0xFFFFFFFF

        rx_pkt = rx_index.find_covering(
            m.cli_ip, m.cli_port, m.srv_ip, m.srv_port,
            rx_end_seq, m.t4_exit_mono_ns, prefer_before=True,
        )
        tx_pkt = tx_index.find_covering(
            m.cli_ip, m.cli_port, m.srv_ip, m.srv_port,
            tx_end_seq, m.t5_enter_mono_ns, prefer_before=False,
        )
        if rx_pkt is None or tx_pkt is None:
            rx_beyond = rx_pkt is None and rx_index.beyond_coverage(
                m.cli_ip, m.cli_port, m.srv_ip, m.srv_port, m.t4_exit_mono_ns)
            tx_beyond = tx_pkt is None and tx_index.beyond_coverage(
                m.cli_ip, m.cli_port, m.srv_ip, m.srv_port, m.t5_enter_mono_ns)
            if (rx_pkt is not None or rx_beyond) and (tx_pkt is not None or tx_beyond):
                beyond_coverage_count += 1
                beyond_coverage_by_dir["rx"] += rx_beyond
                beyond_coverage_by_dir["tx"] += tx_beyond
            else:
                unmatched_count += 1
            continue

        # Enforce monotonic timestamp chain
        t0 = rx_pkt.t0_mono_ns
        t1 = rx_pkt.t1_mono_ns
        t2 = rx_pkt.t2_or_t6_mono_ns
        t3 = m.t3_mono_ns
        t4_enter = m.t4_enter_mono_ns
        t4_exit = m.t4_exit_mono_ns
        t5_enter = m.t5_enter_mono_ns
        t5_exit = m.t5_exit_mono_ns
        t6 = tx_pkt.t2_or_t6_mono_ns

        if t0 is not None and t1 < t0:
            t1 = t0
            monotonic_clamps_by_stage["t1_lt_t0"] += 1
        if t2 < t1:
            t2 = t1
            monotonic_clamps_by_stage["t2_lt_t1"] += 1
        if t3 is not None and t3 < t2:
            # Packet arrived after the worker's last epoll_wait returned (e.g.
            # Caladan iokerneld delivered it while mtd was already awake draining
            # a batch). That earlier epoll_wait did not wake this request.
            t3 = None
            stale_t3_dropped_count += 1
        if t3 is not None:
            if t4_enter < t3:
                t4_enter = t3
                monotonic_clamps_by_stage["t4_enter_lt_t3"] += 1
        else:
            if t4_enter < t2:
                t4_enter = t2
                monotonic_clamps_by_stage["t4_enter_lt_t2"] += 1
        if t4_exit < t4_enter:
            t4_exit = t4_enter
            monotonic_clamps_by_stage["t4_exit_lt_t4_enter"] += 1
        if t5_enter < t4_exit:
            t5_enter = t4_exit
            monotonic_clamps_by_stage["t5_enter_lt_t4_exit"] += 1
        if t5_exit < t5_enter:
            t5_exit = t5_enter
            monotonic_clamps_by_stage["t5_exit_lt_t5_enter"] += 1
        # Inline synchronous TX (Linux send()->net_dev_xmit and ntcp
        # write()->rte_eth_tx_burst) legitimately fires t6 inside
        # [t5_enter, t5_exit], whereas split-process / queued TX (e.g.
        # Caladan iokerneld) fires t6 after t5_exit. Only t6 < t5_enter
        # is a true monotonic violation.
        if t6 < t5_enter:
            t6 = t5_enter
            monotonic_clamps_by_stage["t6_lt_t5_enter"] += 1

        nic_t0 = (dpdk_hw_rx_ts if rx_pkt.source == "dpdk" else ebpf_hw_rx_ts) and (t0 is not None)
        use_t0 = nic_t0 and t_start_mode == "auto"
        t_start = t0 if use_t0 and t0 is not None else t1
        total_ns = t6 - t_start

        resolved_srv_ip = m.srv_ip if m.srv_ip != 0 else rx_pkt.srv_ip
        req_id = len(matched)
        stages = {
            "total": total_ns,
            "t0_to_t1": (t1 - t0) if (use_t0 and t0 is not None) else None,
            "t1_to_t2": t2 - t1,
            "t2_to_t3": (t3 - t2) if t3 is not None else None,
            "t3_to_t4_enter": (t4_enter - t3) if t3 is not None else None,
            "t4_enter_to_t4_exit": t4_exit - t4_enter,
            "t4_exit_to_t5_enter": t5_enter - t4_exit,
            "t5_enter_to_t5_exit": t5_exit - t5_enter,
            "t5_enter_to_t6": t6 - t5_enter,
            "t5_exit_to_t6": max(0, t6 - t5_exit),
        }

        matched.append(
            MatchedRequest(
                request_id=req_id,
                source=rx_pkt.source,
                conn_key=(m.cli_ip, m.cli_port, resolved_srv_ip, m.srv_port),
                mux=m,
                rx_pkt=rx_pkt,
                tx_pkt=tx_pkt,
                t0=t0 if use_t0 else None,
                t1=t1,
                t2=t2,
                t3=t3,
                t4_enter=t4_enter,
                t4_exit=t4_exit,
                t5_enter=t5_enter,
                t5_exit=t5_exit,
                t6=t6,
                t_start=t_start,
                total_ns=total_ns,
                nic_t0_to_t1_ns=(t1 - t0) if nic_t0 and t0 is not None else None,
                stages_ns=stages,
            )
        )

    # 7. Build scheduler & idle intervals for 5-bucket conservation attribution
    stack_tids: set[int] = (
        {
            h.pid
            for h in headers
            if h.kind in (SB_RING_DPDK_RX, SB_RING_DPDK_TX, SB_RING_MUX) and h.pid != 0
        }
        | {
            h.tid
            for h in headers
            if h.kind in (SB_RING_DPDK_RX, SB_RING_DPDK_TX, SB_RING_MUX) and h.tid != 0
        }
        | {m.tid for m in all_mux_reqs if m.tid != 0}
        | {p.tid for p in all_rx_pkts if p.source == "dpdk" and p.tid != 0}
        | {p.tid for p in all_tx_pkts if p.source == "dpdk" and p.tid != 0}
    )
    preempt_by_tid, irq_by_cpu, net_rx_softirq_by_cpu, wakeup_by_tid = build_sched_intervals(
        all_sched_recs,
        internal_tids=stack_tids,
    )
    dpdk_idle_by_pq, mux_idle_by_pw, mux_idle_by_tid = build_idle_intervals(all_idle_edges)

    # Group matched requests by worker (mux pid, worker_id) to find preceding requests
    reqs_by_worker: dict[tuple[int, int], list[MatchedRequest]] = defaultdict(list)
    for req in matched:
        reqs_by_worker[(req.mux.pid, req.mux.worker_id)].append(req)
    for w_reqs in reqs_by_worker.values():
        w_reqs.sort(key=lambda r: (r.t5_exit, r.t4_enter, r.t6))

    # Sorted unique DPDK RX burst timestamps per (port_id, queue_id), including
    # ACK-only/unmatched bursts, so multi-chunk RTC drive() calls telescope cleanly.
    dpdk_rx_burst_ts_by_pq: dict[tuple[int, int], list[int]] = {}
    _tmp_burst_ts: dict[tuple[int, int], set[int]] = defaultdict(set)
    for p in all_rx_pkts:
        if p.source == "dpdk":
            _tmp_burst_ts[(p.port_id, p.queue_id)].add(p.t1_mono_ns)
    for pq, ts_set in _tmp_burst_ts.items():
        dpdk_rx_burst_ts_by_pq[pq] = sorted(ts_set)

    ebpf_mode = str(ebpf_meta.get("mode", "") or "")

    # Precompute preemption intervals per request's serving tid/cpus
    def req_preempt_ivs(r: MatchedRequest, lo: int, hi: int) -> list[Interval]:
        ivs: list[Interval] = []
        t_ivs = preempt_by_tid.get(r.mux.tid)
        if t_ivs:
            ivs.extend(slice_intervals(t_ivs, lo, hi))
        cpus = {r.mux.cpu, r.rx_pkt.cpu, r.tx_pkt.cpu}
        for c in cpus:
            c_ivs = irq_by_cpu.get(c)
            if c_ivs:
                ivs.extend(slice_intervals(c_ivs, lo, hi))
            rx_s_ivs = net_rx_softirq_by_cpu.get(c)
            if rx_s_ivs:
                sliced = slice_intervals(rx_s_ivs, lo, hi)
                # On Linux, [T1, T2) runs inside NET_RX_SOFTIRQ on r.rx_pkt.cpu:
                # that softirq is this request's own kernel RX exec, not preemption.
                # In afpacket mode (gVisor), netif_receive_skb fires right before
                # packet_rcv inside that same RX softirq, so the remainder of that
                # single softirq up to t3_eff is also this request's own delivery.
                if r.source == "ebpf" and c == r.rx_pkt.cpu:
                    own_excl: list[Interval] = []
                    if r.t2 > r.t1:
                        own_excl.append((r.t1, r.t2))
                    if ebpf_mode == "afpacket":
                        t3_eff = r.t3 if r.t3 is not None else r.t4_enter
                        idx = bisect_right(rx_s_ivs, (r.t2, 1 << 63))
                        if idx > 0:
                            s_lo, s_hi = rx_s_ivs[idx - 1]
                            if s_lo <= r.t2 <= s_hi:
                                excl_hi = min(s_hi, t3_eff)
                                if excl_hi > s_lo:
                                    own_excl.append((s_lo, excl_hi))
                    if own_excl:
                        sliced = subtract_intervals(sliced, merge_intervals(own_excl))
                if sliced:
                    ivs.extend(sliced)
        return merge_intervals(ivs)

    def prev_exec_preempt_ivs(p: MatchedRequest, lo: int, hi: int) -> list[Interval]:
        ivs: list[Interval] = []
        t_ivs = preempt_by_tid.get(p.mux.tid)
        if t_ivs:
            ivs.extend(slice_intervals(t_ivs, lo, hi))
        for c in {p.mux.cpu, p.tx_pkt.cpu}:
            c_ivs = irq_by_cpu.get(c)
            if c_ivs:
                ivs.extend(slice_intervals(c_ivs, lo, hi))
            rx_s_ivs = net_rx_softirq_by_cpu.get(c)
            if rx_s_ivs:
                ivs.extend(slice_intervals(rx_s_ivs, lo, hi))
        return merge_intervals(ivs)

    conservation_max_err_ns = 0
    sync_tx_clipped_count = 0
    claimed_kernel_exec_by_cpu: dict[int, list[Interval]] = defaultdict(list)

    for w_key, w_reqs in reqs_by_worker.items():
        # Count matched requests per (port, queue, burst_t1) chunk so TCP-coalesced
        # multi-request packets never double-count wall-clock time within a chunk.
        chunk_req_counts: dict[tuple[int, int, int], int] = defaultdict(int)
        for req in w_reqs:
            if req.source == "dpdk":
                chunk_req_counts[(req.rx_pkt.port_id, req.rx_pkt.queue_id, req.rx_pkt.t1_mono_ns)] += 1

        # Precompute worker-wide user execution union and monotonic t5_exit list
        all_worker_user_exec = merge_intervals(
            (p.t4_enter, min(p.t6, p.t5_exit))
            for p in w_reqs
            if min(p.t6, p.t5_exit) > p.t4_enter
        )
        t5_exits = [p.t5_exit for p in w_reqs]

        # Running sorted disjoint interval accumulators across earlier requests p
        worker_busy_acc: list[Interval] = []
        worker_preempt_acc: list[Interval] = []
        worker_rtc_drive_acc: list[Interval] = []
        worker_rtc_drive_preempt_acc: list[Interval] = []
        claimed_sync_tx_acc: list[Interval] = []
        seen_t3s: list[int] = []
        preempt_queried_by_key: dict[tuple[int, int, int], list[Interval]] = defaultdict(list)
        rtc_preempt_queried_by_key: dict[tuple[int, int, int], list[Interval]] = defaultdict(list)
        mux_idle_pw = mux_idle_by_pw.get(w_key)
        tx_sub_pw = tx_submit_by_pw.get(w_key)

        for idx, r in enumerate(w_reqs):
            t_start = r.t_start
            t6 = r.t6
            L = r.total_ns
            full: list[Interval] = [(t_start, t6)] if t6 > t_start else []
            exec_end = min(t6, r.t5_exit)
            t3_eff = r.t3 if r.t3 is not None else r.t4_enter

            # For same-thread RTC (ntcp), scope [r.t2, rtc_burst_end) to r's own
            # Network::drive() burst if an earlier request returned from epoll_wait
            # after r.t2 and before r.t3.
            rtc_burst_end = t3_eff
            if seen_t3s and rtc_burst_end > r.t2:
                t3_pos = bisect_left(seen_t3s, r.t2)
                if t3_pos < len(seen_t3s) and seen_t3s[t3_pos] < rtc_burst_end:
                    rtc_burst_end = seen_t3s[t3_pos]

            # Up to 32 most recent overlapping preceding requests on this worker (ascending order)
            first_ov = bisect_right(t5_exits, t_start)
            if first_ov < idx:
                start_ov = max(first_ov, idx - 32)
                r.preceding_requests = [w_reqs[k].request_id for k in range(start_ov, idx)]
            else:
                r.preceding_requests = []

            # Bucket 1: preempt_indirect (preemption of preceding queued/batched requests
            # inside wait_and_batch_span = [t_start, exec_end))
            if exec_end > t_start:
                preempt_indirect_ivs = slice_intervals(worker_preempt_acc, t_start, exec_end)
                if t_start < r.t1 and worker_rtc_drive_preempt_acc:
                    rtc_pre = slice_intervals(worker_rtc_drive_preempt_acc, t_start, r.t1)
                    if rtc_pre:
                        preempt_indirect_ivs = union_intervals(preempt_indirect_ivs, rtc_pre)
            else:
                preempt_indirect_ivs = []
            rem = subtract_intervals(full, preempt_indirect_ivs)

            # Bucket 2: preempt_direct (preemption of this request / its active CPUs)
            r_pre = req_preempt_ivs(r, t_start, t6)
            preempt_direct_ivs = intersect_intervals(rem, r_pre)
            rem = subtract_intervals(rem, preempt_direct_ivs)

            # Gather worker idle intervals (lazily slice sub-ranges only where needed)
            mux_idle_full = mux_idle_pw or mux_idle_by_tid.get(r.mux.tid) or []
            has_mux_idle = len(mux_idle_full) > 0

            # Bucket 3: exec ([T4_enter, min(T6, T5_exit)) minus earlier worker busy +
            # non-queued RX stack execution + epoll_uring synchronous io_uring_enter TX)
            # - Stopping user exec at min(T6, T5_exit) handles inline synchronous TX
            #   (T6 <= T5_exit: exec ends at NIC submit T6) and deferred/corked/split-
            #   process TX (T6 > T5_exit: worker already returned from send() at T5_exit,
            #   enforcing the 1-core ceiling E[exec] <= 1 / RPS).
            # - Subtracting worker_busy_acc from [T4_enter, exec_end) keeps batched-recv
            #   backends (e.g. epoll_uring where B RECV CQEs share T4_enter before
            #   sequential processing) strictly disjoint across requests.
            # - For epoll_uring deferred synchronous io_uring_enter TX (source=="ebpf",
            #   T6 > T5_exit, tx_pkt.tid == mux.tid), claim only this request's own
            #   non-overlapping kernel TX CPU slice in (T5_exit, T6) minus all user exec,
            #   earlier claimed sync TX slices, and mux_idle.
            # - On Linux: [T1, T2) is kernel softirq/TCP RX stack execution while the
            #   mux worker may still sleep in epoll_wait (mux_idle), so mux_idle must
            #   NOT mask kernel RX execution.
            # - On same-thread run-to-completion DPDK stacks (e.g. ntcp, where
            #   rx_pkt.pid/tid == mux.pid/tid): [T2, T3) is inline TCP RX processing
            #   (Network::drive()) on the worker thread itself with zero cross-thread
            #   notification. For a burst of B packets, 1/B of [T2, T3) is this
            #   request's RX exec and (B-1)/B is intra-burst queueing; when not queued
            #   behind preceding requests, [T3, T4_enter) is userspace epoll dispatch.
            exec_tail = (
                subtract_intervals(slice_intervals(rem, r.t4_enter, exec_end), worker_busy_acc)
                if exec_end > r.t4_enter
                else []
            )
            rx_exec: list[Interval] = []
            is_linux = (r.source == "ebpf")
            is_same_thread_rtc = (
                r.source == "dpdk"
                and r.rx_pkt.pid == r.mux.pid
                and r.rx_pkt.tid == r.mux.tid
                and r.mux.tid != 0
            )
            if is_linux and r.t2 > r.t1:
                rx_cand = subtract_intervals(slice_intervals(rem, r.t1, r.t2), all_worker_user_exec)
                rx_claimed = claimed_kernel_exec_by_cpu.get(r.rx_pkt.cpu)
                if rx_cand and rx_claimed:
                    rx_cand = subtract_intervals(rx_cand, rx_claimed)
                if rx_cand:
                    rx_exec = rx_cand
                    extend_merged_intervals(claimed_kernel_exec_by_cpu[r.rx_pkt.cpu], rx_exec)
            elif is_same_thread_rtc:
                rtc_parts: list[Interval] = []
                # Telescope multi-chunk drive() calls (e.g. ntcp RX_BURST_LEN=8 inside
                # WORK_BUDGET=64): chunk c is processed strictly in [t2_c, t2_{c+1}),
                # while [t2_{c+1}, rtc_burst_end) is intra-drive queueing behind later chunks.
                pq_ts = dpdk_rx_burst_ts_by_pq.get((r.rx_pkt.port_id, r.rx_pkt.queue_id), ())
                next_idx = bisect_right(pq_ts, r.t2)
                rtc_chunk_end = rtc_burst_end
                if next_idx < len(pq_ts) and pq_ts[next_idx] < rtc_chunk_end:
                    rtc_chunk_end = pq_ts[next_idx]
                if rtc_chunk_end > r.t2:
                    rtc_rx_free = subtract_intervals(
                        slice_intervals(rem, r.t2, rtc_chunk_end),
                        worker_busy_acc,
                    )
                    n_chunk = chunk_req_counts.get(
                        (r.rx_pkt.port_id, r.rx_pkt.queue_id, r.rx_pkt.t1_mono_ns), 1
                    )
                    batch_len = max(1, r.rx_pkt.batch_len, n_chunk)
                    free_len = total_interval_len(rtc_rx_free)
                    if free_len > 0:
                        rtc_parts.extend(take_interval_prefix(rtc_rx_free, free_len // batch_len))
                if r.t3 is not None and r.t4_enter > r.t3:
                    has_prev_busy = intervals_overlap(worker_busy_acc, t_start, exec_end) or (
                        t_start < r.t1 and intervals_overlap(worker_rtc_drive_acc, t_start, r.t1)
                    )
                    if not has_prev_busy:
                        rtc_parts.extend(slice_intervals(rem, r.t3, r.t4_enter))
                rx_exec = merge_intervals(rtc_parts) if rtc_parts else []

            tx_sub_full = tx_sub_pw or tx_submit_by_tid.get(r.mux.tid) or []
            has_tx_submit = len(tx_sub_full) > 0
            sync_tx_exec: list[Interval] = []
            if (
                is_linux
                and (has_tx_submit or headers[r.mux.ring_idx].driver_name == "epoll_uring" or stack == "epoll_uring")
                and t6 > r.t5_exit
                and r.tx_pkt.tid == r.mux.tid
                and r.mux.tid != 0
            ):
                # A filled socket-mux ring holds no idle or TX-submit record after its last one: past it the
                # worker may have been idle, so the claim stops there (and the request is counted)
                tx_hi = t6
                mux_cov = coverage_end_by_ring.get(r.mux.ring_idx)
                if mux_cov is not None and mux_cov < t6:
                    tx_hi = mux_cov
                    sync_tx_clipped_count += 1
                tx_cand = slice_intervals(rem, r.t5_exit, tx_hi)
                if tx_cand and has_tx_submit:
                    tx_cand = intersect_intervals(tx_cand, slice_intervals(tx_sub_full, r.t5_exit, t6))
                if tx_cand and all_worker_user_exec:
                    tx_cand = subtract_intervals(tx_cand, all_worker_user_exec)
                if tx_cand and claimed_sync_tx_acc:
                    tx_cand = subtract_intervals(tx_cand, claimed_sync_tx_acc)
                tx_kern_claimed = claimed_kernel_exec_by_cpu.get(r.tx_pkt.cpu)
                if tx_cand and tx_kern_claimed:
                    tx_cand = subtract_intervals(tx_cand, tx_kern_claimed)
                if tx_cand and mux_idle_full:
                    tx_cand = subtract_intervals(tx_cand, mux_idle_full)
                if tx_cand:
                    sync_tx_exec = tx_cand
                    extend_merged_intervals(claimed_sync_tx_acc, sync_tx_exec)
                    extend_merged_intervals(claimed_kernel_exec_by_cpu[r.tx_pkt.cpu], sync_tx_exec)

            exec_ivs = union_intervals(exec_tail, rx_exec, sync_tx_exec)
            rem_wait = subtract_intervals(rem, exec_ivs)

            # Bucket 4: notify_sync (idle / wakeup / cross-boundary handoff in [t_start, r.t4_enter))
            notify_parts: list[Interval] = []
            if r.t1 > t_start:
                if is_linux:
                    span_01 = subtract_intervals([(t_start, r.t1)], worker_busy_acc)
                else:
                    dpdk_idle_01 = slice_intervals(
                        dpdk_idle_by_pq.get((r.rx_pkt.port_id, r.rx_pkt.queue_id), []),
                        t_start,
                        r.t1,
                    )
                    span_01 = subtract_intervals(dpdk_idle_01, worker_busy_acc) if dpdk_idle_01 else []
                if span_01 and worker_rtc_drive_acc:
                    span_01 = subtract_intervals(span_01, worker_rtc_drive_acc)
                if span_01:
                    notify_parts.extend(span_01)

            if not is_same_thread_rtc:
                if t3_eff > r.t2:
                    if has_mux_idle:
                        mux_idle_23 = slice_intervals(mux_idle_full, r.t2, t3_eff)
                        wake_23 = slice_intervals(wakeup_by_tid.get(r.mux.tid, []), r.t2, t3_eff)
                        idle_23 = union_intervals(mux_idle_23, wake_23)
                        if idle_23:
                            notify_parts.extend(subtract_intervals(idle_23, worker_busy_acc))
                    else:
                        notify_parts.extend(subtract_intervals([(r.t2, t3_eff)], worker_busy_acc))

                if r.t3 is not None and r.t4_enter > r.t3:
                    notify_parts.extend(subtract_intervals([(r.t3, r.t4_enter)], worker_busy_acc))

            if notify_parts:
                notify_mask = merge_intervals(notify_parts)
                notify_sync_ivs = intersect_intervals(rem_wait, notify_mask)
            else:
                notify_sync_ivs = []

            # Bucket 5: queue (remaining busy wait time)
            queue_ivs = subtract_intervals(rem_wait, notify_sync_ivs)

            b_exec = total_interval_len(exec_ivs)
            b_notify = total_interval_len(notify_sync_ivs)
            b_queue = total_interval_len(queue_ivs)
            b_pre_dir = total_interval_len(preempt_direct_ivs)
            b_pre_ind = total_interval_len(preempt_indirect_ivs)

            bucket_sum = b_exec + b_notify + b_queue + b_pre_dir + b_pre_ind
            err = abs(bucket_sum - L)
            if err > conservation_max_err_ns:
                conservation_max_err_ns = err

            if not (
                b_exec >= 0
                and b_notify >= 0
                and b_queue >= 0
                and b_pre_dir >= 0
                and b_pre_ind >= 0
                and bucket_sum == L
            ):
                raise AssertionError(
                    f"5-bucket conservation violated for req {r.request_id}: "
                    f"sum={bucket_sum} != L={L} "
                    f"(exec={b_exec}, notify={b_notify}, queue={b_queue}, "
                    f"pre_dir={b_pre_dir}, pre_ind={b_pre_ind})"
                )

            r.buckets_ns = {
                "exec": b_exec,
                "notify_sync": b_notify,
                "queue": b_queue,
                "preempt_direct": b_pre_dir,
                "preempt_indirect": b_pre_ind,
            }

            # Update per-worker running accumulators for subsequent requests
            if r.t5_exit > r.t4_enter:
                insert_merged_interval(worker_busy_acc, r.t4_enter, r.t5_exit)
                pkey = (r.mux.tid, r.mux.cpu, r.tx_pkt.cpu)
                queried = preempt_queried_by_key[pkey]
                new_spans = subtract_intervals([(r.t4_enter, r.t5_exit)], queried)
                if new_spans:
                    for s_lo, s_hi in new_spans:
                        p_pre = prev_exec_preempt_ivs(r, s_lo, s_hi)
                        if p_pre:
                            extend_merged_intervals(worker_preempt_acc, p_pre)
                    insert_merged_interval(queried, r.t4_enter, r.t5_exit)

            if is_same_thread_rtc and r.t3 is not None and r.t3 > r.t1:
                insert_merged_interval(worker_rtc_drive_acc, r.t1, r.t3)
                pkey = (r.mux.tid, r.mux.cpu, r.tx_pkt.cpu)
                rtc_queried = rtc_preempt_queried_by_key[pkey]
                new_rtc_spans = subtract_intervals([(r.t1, r.t3)], rtc_queried)
                if new_rtc_spans:
                    for s_lo, s_hi in new_rtc_spans:
                        p_pre_drv = prev_exec_preempt_ivs(r, s_lo, s_hi)
                        if p_pre_drv:
                            extend_merged_intervals(worker_rtc_drive_preempt_acc, p_pre_drv)
                    insert_merged_interval(rtc_queried, r.t1, r.t3)

            if r.t3 is not None:
                if not seen_t3s or r.t3 > seen_t3s[-1]:
                    seen_t3s.append(r.t3)
                elif r.t3 < seen_t3s[-1]:
                    t3_pos = bisect_left(seen_t3s, r.t3)
                    if t3_pos == len(seen_t3s) or seen_t3s[t3_pos] != r.t3:
                        seen_t3s.insert(t3_pos, r.t3)

    # 8. Aggregate statistics & metadata
    # Determine driver_name and hw_rx_ts
    has_dpdk_pkts = any(p.source == "dpdk" for p in all_rx_pkts)
    if has_dpdk_pkts:
        driver_name = next((h.driver_name for h in dpdk_rx_headers if h.driver_name), "unknown")
        hw_rx_ts_final = dpdk_hw_rx_ts and (
            any(r.t0 is not None for r in matched) if matched else True
        )
    else:
        driver_name = (
            str(ebpf_meta.get("driver_name") or "")
            or next((h.driver_name for h in ebpf_headers if h.driver_name), "unknown")
        )
        hw_rx_ts_final = ebpf_hw_rx_ts and (
            any(r.t0 is not None for r in matched) if matched else True
        )

    if ctrl is not None and ctrl.close_mono_ns > ctrl.open_mono_ns > 0:
        window_ms = round((ctrl.close_mono_ns - ctrl.open_mono_ns) / 1_000_000.0, 3)
    elif matched:
        t_min = min(r.t_start for r in matched)
        t_max = max(r.t6 for r in matched)
        window_ms = round((t_max - t_min) / 1_000_000.0, 3)
    else:
        window_ms = 0.0

    total_mux = len(all_mux_reqs)
    unmatched_rate = round((unmatched_count / total_mux), 6) if total_mux > 0 else 0.0

    stages_ns: dict[str, dict[str, Any]] = {}
    for sname in STAGE_NAMES:
        vals = [int(r.stages_ns[sname]) for r in matched if r.stages_ns.get(sname) is not None]
        stages_ns[sname] = summarize_stage(vals)

    totals_sorted = sorted(r.total_ns for r in matched)
    overall_p99 = percentile(totals_sorted, 0.99) if totals_sorted else 0.0
    tail_reqs = [r for r in matched if r.total_ns >= overall_p99]
    sum_total_ns = sum(r.total_ns for r in matched)

    buckets_ns: dict[str, dict[str, Any]] = {}
    for bname in BUCKET_NAMES:
        bvals = [r.buckets_ns[bname] for r in matched]
        bsorted = sorted(bvals)
        n = len(bvals)
        b_sum = sum(bvals)
        tail_vals = [r.buckets_ns[bname] for r in tail_reqs]
        buckets_ns[bname] = {
            "mean": round(b_sum / n, 3) if n > 0 else 0.0,
            "share_pct": round((100.0 * b_sum / sum_total_ns), 3) if sum_total_ns > 0 else 0.0,
            "p50": round(percentile(bsorted, 0.50), 3) if n > 0 else 0.0,
            "p95": round(percentile(bsorted, 0.95), 3) if n > 0 else 0.0,
            "p99": round(percentile(bsorted, 0.99), 3) if n > 0 else 0.0,
            "tail_p99_mean": round(sum(tail_vals) / len(tail_vals), 3) if tail_vals else 0.0,
        }

    # Top K slowest request waterfalls
    slowest = sorted(matched, key=lambda r: r.total_ns, reverse=True)[: max(0, waterfalls_k)]
    waterfalls: list[dict[str, Any]] = []
    for r in slowest:
        waterfalls.append(
            {
                "request_id": r.request_id,
                "conn": format_conn(r.conn_key),
                "total_ns": r.total_ns,
                "stages_ns": {k: v for k, v in r.stages_ns.items() if v is not None},
                "buckets_ns": dict(r.buckets_ns),
                "preceding_requests": list(r.preceding_requests),
            }
        )

    monotonic_clamp_count = sum(monotonic_clamps_by_stage.values())

    t_start_nic = sum(1 for r in matched if r.t0 is not None)
    nic_t0_to_t1 = sorted(r.nic_t0_to_t1_ns for r in matched if r.nic_t0_to_t1_ns is not None)
    t0_to_t1_ns: dict[str, Optional[float]] = {
        "p50": round(percentile(nic_t0_to_t1, 0.50), 3) if nic_t0_to_t1 else None,
        "p90": round(percentile(nic_t0_to_t1, 0.90), 3) if nic_t0_to_t1 else None,
        "p99": round(percentile(nic_t0_to_t1, 0.99), 3) if nic_t0_to_t1 else None,
    }

    mux_ring_count = sum(1 for h in headers if h.kind == SB_RING_MUX)
    ebpf_ring_count = sum(1 for h in headers if h.kind == SB_RING_EBPF)
    dpdk_ring_count = sum(1 for h in headers if h.kind in (SB_RING_DPDK_RX, SB_RING_DPDK_TX))
    mux_records_total = sum(h.records for h in headers if h.kind == SB_RING_MUX)
    mux_records_dropped = sum(h.dropped for h in headers if h.kind == SB_RING_MUX)
    mux_stamp_alloc_fail = sum(h.stamp_alloc_fail for h in headers if h.kind == SB_RING_MUX)
    mux_framed_requests = sum(1 for m in all_mux_reqs if m.framed)
    rx_packets_claimed, rx_end_packets_unclaimed, rx_shared_requests = count_packet_claims(
        all_rx_pkts, Counter(id(r.rx_pkt) for r in matched), end_byte_offsets(all_mux_reqs, False), rx_isn_4t,
        rx_isn_3t)
    tx_packets_claimed, tx_end_packets_unclaimed, _ = count_packet_claims(
        all_tx_pkts, Counter(id(r.tx_pkt) for r in matched), end_byte_offsets(all_mux_reqs, True), tx_isn_4t,
        tx_isn_3t)
    ebpf_records_dropped = sum(h.dropped for h in headers if h.kind == SB_RING_EBPF)
    ktrace_ring_count = sum(1 for h in headers if h.kind == SB_RING_KTRACE)
    ktrace_records_dropped = sum(h.dropped for h in headers if h.kind == SB_RING_KTRACE)
    dpdk_records_dropped = sum(h.dropped for h in headers if h.kind in (SB_RING_DPDK_RX, SB_RING_DPDK_TX))
    tx_submit_count = len(all_tx_submits)
    t1_sw_matched_count = sum(1 for r in matched if r.rx_pkt.source == "ebpf" and r.rx_pkt.t1_sw_valid)
    ebpf_bpf_dropped = int(ebpf_meta.get("bpf_dropped") or 0)

    if mux_ring_count == 0 or len(all_clock_syncs) == 0:
        print(
            f"stackbench-trace-join: WARNING: trace_dir={trace_dir} has "
            f"mux_rings={mux_ring_count} ebpf_rings={ebpf_ring_count} "
            f"dpdk_rings={dpdk_ring_count} clock_syncs={len(all_clock_syncs)}",
            file=sys.stderr,
        )

    return {
        "metadata": {
            "stack": stack,
            "driver_name": driver_name,
            "hw_rx_ts": bool(hw_rx_ts_final),
            "window_ms": window_ms,
            "matched_requests": len(matched),
            "unmatched_mux_requests": unmatched_count,
            "unmatched_rate": unmatched_rate,
            # Requests left out of unmatched_mux_requests: each packet they lack would be on rings that had
            # filled before it (ring_coverage_end_ns); by_dir counts those lacking the RX, the TX packet.
            "unmatched_beyond_ring_coverage": beyond_coverage_count,
            "unmatched_beyond_ring_coverage_by_dir": beyond_coverage_by_dir,
            # Each ring that dropped records: its last record's time (CLOCK_MONOTONIC ns), by file name
            "ring_coverage_end_ns": {headers[i].path.name: coverage_end_by_ring[i]
                                     for i in sorted(coverage_end_by_ring)},
            # Matched requests whose synchronous TX claim over (T5_exit, T6) stopped at their filled socket-mux
            # ring's coverage end, before T6
            "sync_tx_clipped_at_ring_coverage": sync_tx_clipped_count,
            "conn_tuples_multi_isn": conn_tuples_multi_isn,
            "clock_sync_pairs": len(all_clock_syncs) + len(phc_pairs),
            "clock_sync_dropped_wide": global_cal.dropped_wide,
            "conservation_max_err_ns": conservation_max_err_ns,
            "clock_bit_width": detected_bit_width if has_dpdk_pkts else 64,
            "t0_invalid_count": t0_invalid_count,
            "t_start_mode": t_start_mode,
            "t_start_source": {"nic": t_start_nic, "sw": len(matched) - t_start_nic},
            # T1 - T0 of the requests whose NIC stamp converted, whether or not they start at it
            "t0_to_t1_ns": t0_to_t1_ns,
            "phc_anchor_count": phc_anchor_count,
            "phc_width_min_ns": phc_width_min_ns,
            "phc_fit_residual_ns": phc_fit_residual,
            "nic_cal_anchor_count": len(nic_anchors_all),
            "nic_cal_width_min_ns": nic_cal_width_min_ns,
            "nic_cal_fit_residual_ns": nic_cal_fit_residual,
            "monotonic_clamp_count": monotonic_clamp_count,
            "stale_t3_dropped_count": stale_t3_dropped_count,
            "monotonic_clamps_by_stage": dict(sorted(monotonic_clamps_by_stage.items())),
            "mux_ring_count": mux_ring_count,
            "ebpf_ring_count": ebpf_ring_count,
            "dpdk_ring_count": dpdk_ring_count,
            "mux_records_total": mux_records_total,
            "mux_records_dropped": mux_records_dropped,
            "mux_framed_requests": mux_framed_requests,
            "mux_stamp_alloc_fail": mux_stamp_alloc_fail,
            # Requests the tracer lost for want of stamp memory: matched_requests undercounts the window.
            "degraded": mux_stamp_alloc_fail > 0,
            "rx_packets_claimed": rx_packets_claimed,
            "rx_shared_requests": rx_shared_requests,
            "rx_end_packets_unclaimed": rx_end_packets_unclaimed,
            "tx_packets_claimed": tx_packets_claimed,
            "tx_end_packets_unclaimed": tx_end_packets_unclaimed,
            "ebpf_records_dropped": ebpf_records_dropped,
            "dpdk_records_dropped": dpdk_records_dropped,
            "tx_submit_count": tx_submit_count,
            "t1_sw_matched_count": t1_sw_matched_count,
            "ebpf_bpf_dropped": ebpf_bpf_dropped,
            "ebpf_records_by_type": ebpf_records_by_type,
            "ebpf_sched_by_subtype": ebpf_sched_by_subtype,
            "ktrace_ring_count": ktrace_ring_count,
            "ktrace_records_dropped": ktrace_records_dropped,
            "ktrace_records_by_type": ktrace_records_by_type,
        },
        "stages_ns": stages_ns,
        "buckets_ns": buckets_ns,
        "conditional_bands_ns": conditional_bands(matched),
        "waterfalls": waterfalls,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stackbench-trace-join",
        description="Offline joiner and 5-bucket latency attribution for Stackbench",
    )
    parser.add_argument("--trace-dir", required=True, help="Directory containing trace files")
    parser.add_argument("--stack", required=True, help="Stack name (e.g. linux, ntcp, caladan)")
    parser.add_argument("--out", required=True, help="Output JSON report path")
    parser.add_argument(
        "--waterfalls",
        type=int,
        default=10,
        help="Number of slowest request waterfalls to emit (default: 10)",
    )
    parser.add_argument(
        "--t-start",
        choices=T_START_MODES,
        default="auto",
        help="Request start: auto = NIC stamp T0 when it converted, else T1; sw = T1 always (default: auto)",
    )
    args = parser.parse_args(argv)

    trace_dir = Path(args.trace_dir)
    if not trace_dir.is_dir():
        print(f"stackbench-trace-join: trace directory not found: {trace_dir}", file=sys.stderr)
        return 1

    report = join_trace(trace_dir=trace_dir, stack=args.stack, waterfalls_k=args.waterfalls,
                        t_start_mode=args.t_start)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
