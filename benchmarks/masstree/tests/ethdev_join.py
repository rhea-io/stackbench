# SPDX-License-Identifier: MIT
# Copyright (c) 2025-2026 Minhu Wang
from pathlib import Path
from socket import htonl, htons
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory

RX, TX, OPEN, CLOSE, READ, WRITE, REQUEST, PASS, END, QUIET, RESUME = range(1, 12)


def burst(kind, tsc, *frames, first=False, flags=0x10):
    data = pack("@QQ", kind | (len(frames) << 8) | (first << 32), tsc)
    for seq, length, stamp in frames:
        data += pack("@IIHHBBH", htonl(1), htonl(seq), htons(40000), length,
                     flags, bool(stamp), htons(2117))
        if kind == RX:
            data += pack("@Q", stamp)
    return data


def mark(kind, tsc):
    return pack("@Q", kind | (tsc << 8))


def app(kind, n=0, reply=0):
    return pack("@Q", kind | (7 << 8) | (n << 24) | (reply << 40))


_, join = sys.argv
warmup = b"".join([
    burst(RX, 10, (100, 0, 450), first=True, flags=0x02),
    burst(TX, 20, (500, 0, 0), flags=0x12), mark(PASS, 24),
    app(OPEN, 40000), pack("@Q", 1), mark(END, 26),
    # The handshake contributes four request bytes and eight reply bytes to the first deltas.
    burst(RX, 40, (101, 4, 465), first=True), mark(PASS, 50), app(READ, 4),
    app(WRITE, 8), burst(TX, 70, (501, 8, 0)), mark(END, 80),
])
active = b"".join([
    # Request ends 14, 24, 34, 44 and reply ends 24, 40, 56, 72.
    burst(RX, 140, (105, 10, 509), (115, 20, 515), first=True), mark(PASS, 200),
    app(READ, 30), app(REQUEST, 14, 24), app(REQUEST, 10, 16),
    # send reserves WRITE before a nested pass and the first inline TX.
    app(WRITE, 32),
    # A late duplicate of bytes already read precedes the fourth request.
    burst(RX, 260, (105, 30, 565), (135, 10, 575), first=True), mark(PASS, 320),
    burst(TX, 380, (509, 16, 0)), mark(QUIET, 440),
    burst(TX, 620, (525, 16, 0), first=True), mark(PASS, 680),
    app(REQUEST, 10, 16), mark(END, 800),  # Buffered since the first READ.
    mark(RESUME, 860), app(WRITE, 16), mark(QUIET, 980),
    burst(TX, 1160, (541, 16, 0), first=True), mark(PASS, 1220),
    app(READ, 10), app(REQUEST, 10, 16), app(WRITE, 16), mark(END, 1280),
])
count = (len(warmup) + len(active)) // 8
header = pack("@16Q", 0x5342455448440003, count, len(warmup) // 8, count, 2_000_000_000,
              1000, 1600, 100, 500, 1300, 1100, 11, 22, 33, 44, 5)
with TemporaryDirectory() as tmp:
    trace, table = Path(tmp) / "trace", Path(tmp) / "table.csv"
    trace.write_bytes(header + warmup + active)
    subprocess.run([join, trace, table], check=True)
    output = table.read_text()

# At 2 GHz the three card lags are 11, 5, 5 ns. RX to TX in ns by request:
#   pass + own + other + unassigned = elapsed
#     60 +  30 +    30 +          0 = 120  (shared batch clipped at inline TX)
#     60 +  45 +    45 +         90 = 240  (90 after WRITE)
#     90 +  60 +    90 +        270 = 510  (120 before, 60 around, 90 after WRITE)
assert output == (
    "row,event,fd,reason,start_ns,stop_ns,counted,assigned,unassigned,card_clock,"
    "valid_stamps,missing_stamps,invalid_stamps,mean_card_to_rx_ns,mean_rx_to_tx_ns,"
    "empty_rx,empty_tx,rx_acks,tx_acks,words,bytes,active_words,active_bytes,"
    "rx_bursts,tx_bursts,rx_frames,tx_frames,opens,closes,reads,writes,passes,ends,quiets,resumes,skips,"
    "mark_clocks,unlogged_rx,hot_clocks,estimated_turns,mean_pass_us,mean_estimated_own_turn_us,"
    "mean_estimated_other_turn_us,mean_unassigned_us,mean_unassigned_before_write_us,"
    "mean_unassigned_after_write_us,mean_unassigned_write_ambiguous_us,mean_awaiting_tx_quiet_us\n"
    "unassigned,69,7,missing_tx_at_end,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,\n"
    "summary,,,,1000,1600,4,3,1,present,3,0,0,7.000,290.000,11,22,33,44,72,576,46,368,"
    "2,3,4,3,0,0,2,3,4,2,2,1,0,9,5,19,3,0.070,0.045,0.055,0.120,0.040,0.060,0.020,0.060\n"
), output
