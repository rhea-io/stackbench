# SPDX-License-Identifier: MIT
# Copyright (c) 2025-2026 Minhu Wang
from pathlib import Path
from socket import htonl, htons
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory

RX, TX, OPEN, CLOSE, READ, WRITE, REQUEST, PASS = range(1, 9)


def frame(tsc, kind, seq, length, stamp=0, flags=0x10):
    sport, dport, src, dst = (40000, 2117, 1, 2) if kind == RX else (2117, 40000, 2, 1)
    return pack("@QBBHHHQIII4x", tsc, kind, flags, htons(sport), htons(dport), length, stamp,
                htonl(src), htonl(dst), htonl(seq))


def app(tsc, kind, end=0, reply=0, turn_ticks=None):
    port, address = (40000, 1) if kind == OPEN else (0, turn_ticks or 0)
    return pack("@QBBHHHiIQQ", tsc, kind, turn_ticks is not None, port, 0, 0,
                0 if kind == PASS else 7, address, end, reply)


_, join = sys.argv
events = [
    frame(10, RX, 100, 0, flags=0x02), frame(20, TX, 500, 0, flags=0x12), app(30, OPEN),
    # The handshake contributes four request bytes and eight reply bytes before the window.
    frame(40, RX, 101, 4, 465), app(50, READ, 4), app(60, WRITE, 8), frame(70, TX, 501, 8),
    frame(140, RX, 105, 30, 515), app(150, PASS, 7), app(160, READ, 30),
    app(180, REQUEST, 14, 24, turn_ticks=20),
    app(194, REQUEST, 24, 40, turn_ticks=12),  # Buffered turn starts at 182 without another READ.
    app(196, REQUEST, 34, 56),
    # The pass inside send takes another request, transmits three replies and continues past TX.
    frame(220, RX, 135, 10, 550), frame(260, TX, 509, 48), app(265, PASS, 13),
    app(200, WRITE, 48),  # WRITE is appended only after send returns.
    frame(270, RX, 105, 30, 580),  # A late duplicate of bytes already delivered.
    app(275, READ, 10),
    app(277, REQUEST, 44, 72, turn_ticks=2), app(280, WRITE, 16), app(290, CLOSE),
]
# At 2 GHz, card tick 515 maps to TSC 130, five ns before RX.
header = pack("@15Q", 0x5342455448440002, len(events), 7, len(events), 2_000_000_000,
              1000, 1100, 100, 500, 300, 600, 11, 22, 33, 44)
with TemporaryDirectory() as tmp:
    trace, table = Path(tmp) / "trace", Path(tmp) / "table.csv"
    trace.write_bytes(header + b"".join(events))
    subprocess.run([join, trace, table], check=True)
    output = table.read_text()

assert output == (
    "row,event,fd,reason,start_ns,stop_ns,counted,assigned,unassigned,card_clock,"
    "valid_stamps,missing_stamps,invalid_stamps,mean_card_to_rx_ns,mean_rx_to_read_ns,"
    "mean_read_to_write_ns,mean_write_to_tx_ns,empty_rx,empty_tx,rx_acks,tx_acks,passes,"
    "timed_turns,mean_pass_us,mean_own_turn_us,mean_other_turn_us,mean_unassigned_us\n"
    "turn_unassigned,12,7,untimed_turn,,,,,,,,,,,,,,,,,,,,,,,\n"
    "unassigned,19,7,missing_tx_at_end,,,,,,,,,,,,,,,,,,,,,,,\n"
    "summary,,,,1000,1100,4,3,1,present,3,0,0,5.000,10.000,20.000,30.000,"
    "11,22,33,44,2,2,0.025,0.008,0.011,0.019\n"
), output
