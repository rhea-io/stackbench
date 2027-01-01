# SPDX-License-Identifier: MIT
# Copyright (c) 2025-2026 Minhu Wang
from pathlib import Path
from socket import htonl, htons
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory

RX, TX, OPEN, CLOSE, READ, WRITE, REQUEST, PASS, END, QUIET, RESUME = range(1, 12)
A, B = 7, 8


def burst(kind, tsc, *frames, first=False, flags=0x10):
    data = pack("@QQ", kind | (len(frames) << 8) | (first << 32), tsc)
    for fd, seq, length, stamp in frames:
        data += pack("@IIHHBBH", htonl(1), htonl(seq), htons(40000 + fd), length,
                     flags, bool(stamp), htons(2117))
        if kind == RX:
            data += pack("@Q", stamp)
    return data


def mark(kind, tsc):
    return pack("@Q", kind | (tsc << 8))


def app(fd, kind, n=0, reply=0):
    return pack("@Q", kind | (fd << 8) | (n << 24) | (reply << 40))


def connect(fd, t):
    # The handshake adds four bytes to request ends and eight to the first reply delta.
    return b"".join([
        burst(RX, t + 10, (fd, 100, 0, 400 + t // 2), first=True, flags=0x02),
        burst(TX, t + 20, (fd, 500, 0, 0), flags=0x12), mark(PASS, t + 24),
        app(fd, OPEN, 40000 + fd), pack("@Q", 1), mark(END, t + 26),
        burst(RX, t + 40, (fd, 101, 4, 415 + t // 2), first=True), mark(PASS, t + 50),
        app(fd, READ, 4), app(fd, WRITE, 8), burst(TX, t + 70, (fd, 501, 8, 0)), mark(END, t + 80),
    ])


_, join = sys.argv
warmup = connect(A, 0) + connect(B, 100)
# Four 19-frame requests put A at byte 65516, twenty bytes short of wrapping.
for i in range(4):
    t = 190 + 10 * i
    frames = ((A, 105 + 16378 * i + offset, 862, 395 + t // 2) for offset in range(0, 16378, 862))
    warmup += b"".join([
        burst(RX, t, *frames, first=True), mark(PASS, t + 2),
        app(A, READ, 16378), app(A, REQUEST, 4 + 16378 * (i + 1), 24 if i == 0 else 16),
        app(A, WRITE, 16), burst(TX, t + 6, (A, 509 + 16 * i, 16, 0)), mark(END, t + 8),
    ])
active = b"".join([
    burst(RX, 240, (A, 65617, 10, 509), (B, 105, 10, 515), first=True), mark(PASS, 320),
    app(A, READ, 10), app(A, REQUEST, 65526, 16), app(A, WRITE, 16),
    app(B, READ, 10), app(B, REQUEST, 14, 24), app(B, WRITE, 16), mark(QUIET, 480),
    # One epoll_wait spins from 720 to 960 between passes while B1 awaits TX.
    burst(TX, 640, (A, 573, 16, 0), first=True), mark(PASS, 720),
    burst(RX, 960, (A, 65617, 10, 860), (A, 65627, 20, 870), first=True), mark(PASS, 1040),
    # Ignore the late copy of A1. A2 ends at 65536 with A3 buffered. Both flush next batch.
    app(A, READ, 20), app(A, REQUEST, 0, 16), mark(END, 1200),
    mark(RESUME, 1280), app(A, REQUEST, 10, 16), app(A, WRITE, 32),
    burst(TX, 1440, (A, 589, 32, 0)), mark(QUIET, 1520),
    burst(RX, 1640, (B, 115, 10, 1210), first=True), burst(TX, 1680, (B, 509, 16, 0)),
    mark(PASS, 1760), app(B, READ, 10), app(B, REQUEST, 24, 16), app(B, WRITE, 16), mark(END, 1840),
])
count = (len(warmup) + len(active)) // 8
header = pack("@16Q", 0x5342455448440004, count, len(warmup) // 8, count, 2_000_000_000,
              1000, 1900, 200, 500, 2000, 1400, 11, 22, 33, 44, 5)
with TemporaryDirectory() as tmp:
    trace, table = Path(tmp) / "trace", Path(tmp) / "table.csv"
    trace.write_bytes(header + warmup + active)
    subprocess.run([join, trace, table], check=True)
    output = table.read_text()

# At 2 GHz the fitted card lags are 11, 5, 10, 10 ns. RX to TX in ns:
#        pass + own + other + unassigned = elapsed
# A1       40 +  40 +    40 +         80 = 200  (quiet after WRITE)
# B1      140 +  40 +   240 +        300 = 720  (80 quiet + 120 spin + 40 wait + 60 quiet)
# A2, A3   40 +  80 +    80 +         40 = 240  (wait before WRITE, A3 clipped at inline TX)
assert output == (
    "row,event,fd,reason,start_ns,stop_ns,counted,assigned,unassigned,card_clock,"
    "valid_stamps,missing_stamps,invalid_stamps,mean_fitted_card_to_rx_ns,mean_rx_to_tx_ns,"
    "p50_rx_to_tx_ns,p99_rx_to_tx_ns,empty_rx,empty_tx,rx_acks,tx_acks,words,bytes,active_words,active_bytes,"
    "rx_bursts,tx_bursts,rx_frames,tx_frames,opens,closes,reads,writes,passes,ends,quiets,resumes,skips,"
    "mark_clocks,unlogged_rx,hot_clocks,estimated_turns,mean_pass_us,mean_estimated_own_turn_us,"
    "mean_estimated_other_turn_us,mean_unassigned_us,mean_unassigned_before_write_lower_bound_us,"
    "mean_unassigned_after_write_lower_bound_us,mean_unassigned_write_ambiguous_us,mean_awaiting_tx_quiet_us\n"
    "unassigned,376,8,missing_tx_at_end,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,\n"
    "summary,,,,1000,1900,5,4,1,present,4,0,0,9.000,350.000,240.000,720.000,11,22,33,44,379,3032,55,440,"
    "3,3,5,3,0,0,4,4,4,2,2,1,0,9,5,20,4,0.065,0.060,0.110,0.115,0.020,0.095,0.000,0.055\n"
), output
