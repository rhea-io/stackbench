"""stackbench-latency-split against records of a made-up server that knows the truth about every request
(latency_record_sim.py), and against damaged ones, which it must refuse.

`python3 test_latency_record.py --report` prints each case's largest errors.
"""
from __future__ import annotations

from bisect import bisect_right
import copy
import csv
import hashlib
from dataclasses import dataclass
import os
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from typing import Callable
import unittest

TESTS_ROOT = Path(__file__).resolve().parents[1]
if str(TESTS_ROOT) not in sys.path:
    sys.path.append(str(TESTS_ROOT))

from selftest.latency_record_sim import (  # noqa: E402
    CARD_HZ, FLAG_SOFTWARE_POLL, MS, PARTS, TSC_HZ, US, Frame, Loader, Record, Server, Setup, card_clock, spaced, steady)

NS = 1e9 / TSC_HZ
INVALID = 3
TIMES = ("arrival", "round", "work_start", "work_end", "handed_over")
# A round is divided by its number of frames. Where the frames cost the same that is the truth, but for a round that an
# arrival cuts: nobody knows where in it the frames without data were. The sum of these four is known all the same.
SPLIT_BY_COUNT = ("execution.receive", "queueing.earlier_requests", "queueing.batching.later_requests",
                  "queueing.frames_without_data")
ROUND_WORK = "round's work for anyone"
TICK_NS = 1e9 / CARD_HZ


def build_program(directory: Path) -> str:
    if program := shutil.which("stackbench-latency-split"):
        return program
    rustc = shutil.which("rustc")
    assert rustc, "rustc is required when stackbench-latency-split isn't on PATH"
    out = directory / "stackbench-latency-split"
    subprocess.run([rustc, "--edition", "2024", "-C", "opt-level=3", "-C", "codegen-units=1", "-C", "overflow-checks=on",
                    "-D", "warnings", str(TESTS_ROOT.parent / "launch" / "record" / "stackbench_latency_split.rs"), "-o", str(out)], check=True)
    return str(out)


@dataclass
class Outcome:
    server: Server
    table: dict[str, list[str]]
    errors: dict[str, float]  # largest difference to the truth, ns
    requests: int
    pieces_met: int  # of the loader's file, by one request at most

    def check(self, name: str) -> float:
        return float(self.table[f"check.{name}"][0])


def run_program(program: str, record: Record | bytes, unaligned: int | None, directory: Path,
                raw: bytes | None = None, taken: bytes | None = None) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    paths = [directory / name for name in ("record", "table.csv", "requests.csv", "taken")]
    for path in paths:
        path.unlink(missing_ok=True)
    paths[0].write_bytes(record if isinstance(record, bytes) else record.to_bytes() if raw is None else raw)
    argv = [program, "--requests", str(paths[2]), str(paths[0]), str(paths[1])]
    if unaligned is not None:
        argv += ["--unaligned", str(unaligned)]
    if taken is not None:
        paths[3].write_bytes(taken)
        argv += ["--taken", str(paths[3])]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    return done, paths[1], paths[2]


def by_place(rows: list[dict[str, float]]) -> dict[tuple[int, int], list[dict[str, float]]]:
    out: dict[tuple[int, int], list[dict[str, float]]] = {}
    for row in sorted(rows, key=lambda r: r["handed_over"]):
        out.setdefault((int(row["fd"]), int(row["end"])), []).append(row)
    return out


def quantile(values: list[float], share: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, -(-len(ordered) * round(share * 1e6) // 1_000_000) - 1)]


def compare(program: str, setup: Setup, directory: Path) -> Outcome:
    server = Server(setup)
    assert server.rec is not None
    done, table_path, requests_path = run_program(program, server.rec, server.unaligned(), directory,
                                                  taken=server.loader and server.loader.to_bytes())
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    with table_path.open() as f:
        table = {row[0]: row[1:] for row in csv.reader(f)}
    with requests_path.open() as f:
        got_rows = [{k: float(v) if "." in v else int(v) for k, v in row.items()} for row in csv.DictReader(f)]
    truth_rows = server.truth()
    count_from = server.rec.header["count_from"]
    if table["check.requests_before_count_from"][0] != str(sum(r["arrival"] < count_from for r in got_rows)):
        raise AssertionError(f"{table['check.requests_before_count_from'][0]} requests are said to be before the count")
    got_rows, truth_rows = ([r for r in rows if r["arrival"] >= count_from] for rows in (got_rows, truth_rows))
    if table["requests"][0] != str(len(got_rows)):
        raise AssertionError(f"{table['requests'][0]} requests counted, {len(got_rows)} arrived since the count began")
    got, truth = by_place(got_rows), by_place(truth_rows)
    if {k: len(v) for k, v in got.items()} != {k: len(v) for k, v in truth.items()}:
        missing, more = set(truth) - set(got), set(got) - set(truth)
        raise AssertionError(f"requests differ: {len(missing)} missing {sorted(missing)[:5]}, {len(more)} more {sorted(more)[:5]}")
    names = (*TIMES, *PARTS, "total", ROUND_WORK)
    errors = dict.fromkeys(names, 0.0)
    for key, rows in truth.items():
        for t, g in zip(rows, got[key]):
            for row in (t, g):
                row["total"] = row["handed_over"] - row["arrival"]
                row[ROUND_WORK] = sum(row[p] for p in SPLIT_BY_COUNT)
                if abs(sum(row[p] for p in PARTS) - row["total"]) > 0.05:
                    raise AssertionError(f"the parts of {key} don't add up: {row}")
            for name in names:
                errors[name] = max(errors[name], abs(t[name] - g[name]) * NS)
    totals = [row["total"] * NS for row in truth_rows]
    for name, share in (("p50_ns", 0.5), ("p99_ns", 0.99), ("p99.9_ns", 0.999)):
        errors[name] = abs(float(table[name][0]) - quantile(totals, share))
    errors["mean_ns"] = abs(float(table["mean_ns"][0]) - sum(totals) / len(totals))
    for part in PARTS:
        if part == "preemption.cpu_taken" and setup.taken is None:
            continue
        true_share = sum(row[part] for row in truth_rows) / sum(row["total"] for row in truth_rows)
        errors[f"share.{part}"] = abs(float(table[f"share.{part}"][0]) - true_share)
    met = max(sum(row["arrival"] < setup.start + b and setup.start + a < row["handed_over"] for a, b, _ in setup.taken or [])
              for row in truth_rows)
    return Outcome(server, table, errors, len(truth_rows), met)


# --- the cases ---

def octets(rng: random.Random) -> int:
    return rng.randrange(18, 30)


def quiet() -> Setup:
    """One request at a time."""
    rng = random.Random(1)
    frames, at, ends = [], {}, {c: [] for c in range(16)}
    for i in range(900):
        c, n = rng.randrange(16), octets(rng)
        frames.append(Frame(20 * US * i + rng.randrange(8 * US), c, at.get(c, 0), at.get(c, 0) + n))
        at[c] = at.get(c, 0) + n
        ends[c].append(at[c])
    return Setup(spaced(frames), ends, 19 * MS)


def load(seed: int = 2, rate: float = 650_000, length: int = 8 * MS, acks: float = 0.3, connections: int = 128, **more: object) -> Setup:
    rng = random.Random(seed)
    frames, ends = steady(rng, connections, rate, 0, length - 2 * MS, octets, acks)
    return Setup(spaced(frames), ends, length, seed=seed, **more)  # type: ignore[arg-type]


def backlog() -> Setup:
    """Bursts of 450 frames at once, some with several requests of one connection behind each other."""
    rng = random.Random(3)
    frames: list[Frame] = []
    at: dict[int, int] = {}
    ends: dict[int, list[int]] = {c: [] for c in range(256)}
    for burst in range(2):
        for _ in range(620):
            c, n = rng.randrange(256), octets(rng)
            frames.append(Frame(burst * 2 * MS + rng.randrange(5 * US), c, at.get(c, 0), at.get(c, 0) + n))
            at[c] = at.get(c, 0) + n
            ends[c].append(at[c])
            if rng.random() < 0.2:
                frames.append(Frame(burst * 2 * MS + rng.randrange(5 * US), c))
    # Order in a connection is order of arrival.
    frames = spaced(frames)
    places: dict[int, list[tuple[int, int]]] = {}
    for f in frames:
        if f.end > f.begin:
            places.setdefault(f.conn, []).append((f.begin, f.end))
    for c, p in places.items():
        for f, (b, e) in zip([f for f in frames if f.conn == c and f.end > f.begin], sorted(p)):
            f.begin, f.end = b, e
    return Setup(frames, ends, 5 * MS)


def machine_stop() -> Setup:
    return load(4, rate=350_000, stops=[(1 * MS, 3 * MS), (6 * MS, 6 * MS + 200 * US)])


def idle_stop() -> Setup:
    """Stops that hit an idle server, and one in the middle of a round."""
    s = quiet()
    s.stops = [(i * 2 * MS + 13 * US, i * 2 * MS + 60 * US) for i in range(9)]
    return s


def freeing() -> Setup:
    """280 turns in a row free old values, and one frees for 1 ms."""
    return load(5, freeing=lambda nth: 5 * US if 300 <= nth < 580 else MS if nth == 2500 else 0, rate=420_000)


def lost_frame() -> Setup:
    """Frames lost and sent again 1 to 3 ms later; what came behind them waits."""
    s = load(6, connections=24)
    rng = random.Random(6)
    lost = [f for f in s.frames if f.end > f.begin and MS < f.arrival < 4 * MS and rng.random() < 0.006]
    for f in lost:
        f.arrival += rng.randrange(MS, 3 * MS)
    spaced(s.frames)
    return s


def lost_and_doubled() -> Setup:
    """A frame sent again although it had arrived: the stack drops it."""
    s = lost_frame()
    rng = random.Random(7)
    again = [Frame(f.arrival + rng.randrange(MS), f.conn, f.begin, f.end) for f in s.frames if f.end > f.begin and rng.random() < 0.01]
    # Only behind the first copy's acceptance is it a plain duplicate.
    spaced(s.frames)
    late = {f.conn: 0 for f in s.frames}
    for f in s.frames:
        late[f.conn] = max(late[f.conn], f.arrival)
    s.frames += [f for f in again if f.arrival < 5 * MS]
    spaced(s.frames)
    return s


def out_of_order() -> Setup:
    """Neighbouring frames of a connection change places."""
    s = load(8, connections=12)
    rng = random.Random(8)
    last: dict[int, Frame] = {}
    for f in s.frames:
        if f.end == f.begin:
            continue
        before = last.get(f.conn)
        if before and rng.random() < 0.05:
            before.begin, before.end, f.begin, f.end = f.begin, f.end, before.begin, before.end
            last.pop(f.conn)
        else:
            last[f.conn] = f
    return s


def sent_again(seed: int) -> Setup:
    """Each connection loses a frame at times, and the client sends it again in another shape than the first time."""
    s = load(seed, rate=500_000, connections=40, length=12 * MS)
    rng = random.Random(seed)
    more: list[Frame] = []
    for c in range(40):
        data = [f for f in s.frames if f.conn == c and f.end > f.begin]
        for shape, at in enumerate(range(5 + c % 7, len(data) - 5, 20)):
            f = data[at:at + 5]
            back = f[4].arrival + rng.randrange(50 * US, 400 * US)
            if back > 11 * MS:
                break
            begin = f[1].begin
            sent = tuple(x.end for x in f)
            if shape % 7 == 0:  # f1 and what had come behind it, in one frame
                f[1].arrival, f[1].end, f[1].sent_as = back, f[2].end, sent
            elif shape % 7 == 1:  # with what was there already
                f[1].arrival, f[1].begin, f[1].sent_as = back, f[0].begin, sent
            elif shape % 7 == 2:  # f1 and f3 are lost, f2 isn't: one frame with all three
                f[1].arrival, f[1].end, f[1].sent_as = back, f[3].end, sent
                f[3].begin = f[3].end = begin
            elif shape % 7 == 3:  # f2 comes early twice
                more.append(Frame(f[4].arrival + 20 * US, c, f[2].begin, f[2].end))
                f[1].arrival = back
            elif shape % 7 == 4:  # f3 comes early, then f2 and f3 in one frame, then f1
                f[2].arrival, f[2].end, f[2].sent_as = f[4].arrival + 20 * US, f[3].end, sent
                f[1].arrival = back
            elif shape % 7 == 5:  # the stack has room for a part of f1 only: the rest comes again
                f[1].room = begin + 7
                more.append(Frame(back, c, begin + 7, f[1].end))
            else:  # f1 to f4 again, one behind the other, although only f1 was lost
                more += [Frame(back + i * 70, c, x.begin, x.end) for i, x in enumerate(f[2:5], 1)]
                f[1].arrival = back
    s.frames += more
    spaced(s.frames)
    return s


def merged() -> Setup:
    """The same, and the stack takes a connection's frames that follow each other in one go. Bursts of one connection, in
    which the frame that closes the gap comes first, in the middle or last, and others go on behind a second gap."""
    s = sent_again(23)
    s.merge = True
    s.taken = []
    rng = random.Random(23)
    at = 13 * MS
    for i in range(120):
        c = 100 + i
        places = [0]
        for _ in range(7):
            places.append(places[-1] + octets(rng))
        f = [Frame(0, c, a, b) for a, b in zip(places, places[1:])]
        again = [Frame(0, c, x.begin, x.end) for x in f]
        # f0 comes, f1 is lost, f2 (and f3) wait; then a burst; f4 or f5 is missing until later.
        early, burst, late = [([f[2]], [f[1], again[2], f[3]], [f[4], f[5], f[6]]),
                              ([f[2]], [f[1], f[5]], [f[3], f[4], f[6]]),
                              ([], [f[2], f[1], f[3]], [f[4], f[5], f[6]]),
                              ([f[2], f[3]], [f[1], again[2], again[3], f[4]], [f[5], f[6]]),
                              ([f[2], f[3]], [f[1], again[2]], [f[4], f[5], f[6]]),
                              ([f[3]], [f[1], f[5], f[2]], [f[4], f[6]])][i % 6]
        for frames, when in (([f[0]], at), (early, at + 5 * US), (burst, at + 60 * US), (late, at + 90 * US)):
            for k, x in enumerate(frames):
                x.arrival = when + k * 70
        s.taken.append((at + 60 * US + 500, at + 60 * US + 2500, 1))  # so that one round finds the whole burst
        s.frames += [f[0], *early, *burst, *late]
        s.requests[c] = places[1:]
        at += 25 * US
    s.length = at + MS
    spaced(s.frames)
    return s


def waiting_at_the_start() -> Setup:
    """Data waits behind gaps when the recorder begins: nothing tells when it came."""
    s = lost_frame()
    s.record_from = 5 * MS // 2
    return s


def counted_later() -> Setup:
    """The same, but the client sends what waits once more before the gap closes: only the copies have entries. The requests
    are counted from when all this is over."""
    s = load(24, connections=24, length=10 * MS)
    rng = random.Random(24)
    begin = 5 * MS // 2
    more: list[Frame] = []
    for c in range(0, 24, 2):
        data = [f for f in s.frames if f.conn == c and f.end > f.begin]
        lost = next(f for f in data if f.arrival > 2 * MS + rng.randrange(MS // 4))
        more += [Frame(begin + 100 * US + rng.randrange(200 * US), c, f.begin, f.end)
                 for f in data if f.begin > lost.begin and f.arrival < begin + 10 * US]
        lost.arrival = begin + rng.randrange(MS, 2 * MS)
    s.frames += more
    spaced(s.frames)
    s.record_from, s.count_from = begin, 5 * MS // 2
    return s


def many_in_a_frame() -> Setup:
    """One to seven requests in a frame."""
    rng = random.Random(9)
    s = load(9, rate=220_000)
    s.requests = {c: [] for c in s.requests}
    at = dict.fromkeys(s.requests, 0)
    for f in s.frames:
        if f.end == f.begin:
            continue
        f.begin = at[f.conn]
        for _ in range(rng.choice((1, 1, 2, 3, 7))):
            at[f.conn] += octets(rng)
            s.requests[f.conn].append(at[f.conn])
        f.end = at[f.conn]
    return s


def over_frames() -> Setup:
    """Requests over two and three frames, also behind whole ones in the same frame."""
    rng = random.Random(10)
    s = load(10, rate=350_000, connections=48)
    s.requests = {}
    for c in range(48):
        frames = [f for f in s.frames if f.conn == c and f.end > f.begin]
        at, end, ends = 0, 0, []
        for f in frames:
            f.begin = at
            at += rng.randrange(20, 60)
            f.end = at
        while (end := end + rng.choice((15, 25, 40, 70, 110))) <= at:
            ends.append(end)
        s.requests[c] = ends
    return s


def slow_path() -> Setup:
    """Frames in order that take the long entry."""
    s = load(11)
    for f in s.frames[::7]:
        f.slow = True
    return s


def drifting_clock() -> Setup:
    """The card's clock is 37 ppm off, swings by 60 ppm, and the pairs are 1.6 us wide and read off their middle."""
    s = load(12, length=12 * MS)
    s.clock = card_clock(s.start, 5 << 34, 37, 60, 0.01)
    s.pair_width, s.pair_jitter = round(1.6 * US), 0.1
    return s


def wraps() -> Setup:
    """The TSC's low half, the card's stamp and the sequence numbers wrap in the window, positions several times."""
    rng = random.Random(13)
    frames, ends = steady(rng, 4, 500_000, 0, 10 * MS, lambda r: r.randrange(150, 400), 0.2)
    start = (9 << 32) - 4 * MS
    return Setup(spaced(frames), ends, 12 * MS, start=start, first_seq=lambda c: (1 << 32) - 20_000 * (c + 1),
                 clock=card_clock(start, (3 << 32) - 5 * CARD_HZ // 1000))


def stamp_of_0() -> Setup:
    """The card's clock passes a multiple of 2^32 just as a frame comes: its stamp is good, and its low half is 0."""
    s = quiet()
    middle = s.frames[len(s.frames) // 2].arrival
    s.clock = card_clock(s.start, (4 << 32) - card_clock(s.start, 0)(s.start + middle))
    return s


def idle_seconds() -> Setup:
    """1 s and 4 s without a frame: longer than half a wrap of the TSC's low half, and than a whole one."""
    rng = random.Random(14)
    places: dict[int, int] = {}
    frames: list[Frame] = []
    ends: dict[int, list[int]] = {c: [] for c in range(20)}
    for begin in (0, TSC_HZ, 5 * TSC_HZ):
        more, their = steady(rng, 20, 400_000, begin, begin + 2 * MS, octets, 0.2, places)
        frames += more
        for c, e in their.items():
            ends[c] += e
    return Setup(spaced(frames), ends, 5 * TSC_HZ + 3 * MS, pair_every=TSC_HZ // 20)


def acks_only() -> Setup:
    """2.5 s in which only frames without data come: rounds go on, but the requests' own times leave a long gap."""
    rng = random.Random(15)
    places: dict[int, int] = {}
    frames, ends = steady(rng, 20, 400_000, 0, 2 * MS, octets, 0.2, places)
    late = 5 * TSC_HZ // 2
    more, their = steady(rng, 20, 400_000, late, late + 2 * MS, octets, 0.2, places)
    frames += more + [Frame(3 * MS + i * 5 * MS, 0) for i in range(495)]
    for c, e in their.items():
        ends[c] += e
    return Setup(spaced(frames), ends, late + 3 * MS, pair_every=TSC_HZ // 20)


def taken() -> Setup:
    """Interrupts, softirqs with an interrupt inside and another thread take the server's CPU, one next to a stop, and the
    server sleeps, with an interrupt inside."""
    s = load(16)
    s.stops = [(4 * MS, 4 * MS + 300 * US)]
    s.taken = [(i * 100 * US + 7 * US, i * 100 * US + 7 * US + (3 + i % 5) * US, 1) for i in range(39)]
    s.taken += [(4 * MS - 9 * US, 4 * MS, 1), (5 * MS, 5 * MS + 400 * US, 2), (5 * MS + 30 * US, 5 * MS + 33 * US, 1)]
    for i in range(30):
        s.taken += [(i * 100 * US + 50 * US, i * 100 * US + 60 * US, 3), (i * 100 * US + 52 * US, i * 100 * US + (54 + i % 7) * US, 1)]
    s.taken += [(5 * MS + 600 * US, 5 * MS + 800 * US, 5), (5 * MS + 650 * US, 5 * MS + 660 * US, 1)]
    return s


def taken_while_stopped() -> Setup:
    """Stops and pieces of the loader's file that claim the same time: a part, the whole, the middle, and two stops in one entry."""
    s = load(25)
    s.stops = [(MS, MS + 200 * US), (2 * MS, 2 * MS + 100 * US), (3 * MS, 3 * MS + 50 * US), (4 * MS, 4 * MS + 30 * US),
               (4 * MS + 60 * US, 4 * MS + 90 * US), (5 * MS, 5 * MS + 80 * US)]
    s.taken = [(MS - 20 * US, MS + 40 * US, 1), (MS + 150 * US, MS + 230 * US, 2), (2 * MS + 30 * US, 2 * MS + 60 * US, 1),
               (3 * MS - 20 * US, 3 * MS + 90 * US, 2), (4 * MS - 10 * US, 4 * MS + 120 * US, 2), (5 * MS, 5 * MS + 80 * US, 1)]
    return s


def not_recorded() -> Setup:
    """No loader's file, but the machine's stops."""
    return load(17, stops=[(4 * MS, 4 * MS + 300 * US)])


def openings() -> Setup:
    """Connections close and others open, on the same descriptor and slot too."""
    s = load(18, connections=40)
    s.record_from = 0
    for c in range(8):
        half = [f for f in s.frames if f.conn == c and f.end > f.begin and f.arrival > 3 * MS]
        if not half:
            continue
        base = half[0].begin
        new = 100 + c
        s.requests[new] = [e - base for e in s.requests[c] if e > base]
        s.requests[c] = [e for e in s.requests[c] if e <= base]
        for f in half:
            f.conn, f.begin, f.end = new, f.begin - base, f.end - base
        gap = half[0].arrival - 3 * MS
        for f in half:
            f.arrival += max(0, 2 * MS - gap)
        s.closings[c] = 3 * MS + 300 * US
        s.openings[new] = (3 + c, 3 * c + 1, 3 * MS + 400 * US)  # its predecessor's
    spaced(s.frames)
    return s


def held() -> Setup:
    """ntcp holds back every fifth answer until a later drive."""
    return load(19, hold=0.2)


def held_and_joined() -> Setup:
    """ntcp holds back every answer. Requests come in pairs, a part of the second one in the first one's frame: if the rest
    comes in time, the first answer is held when the second one is written, which joins it."""
    rng = random.Random(20)
    frames: list[Frame] = []
    ends: dict[int, list[int]] = {c: [0] for c in range(64)}
    t = 0
    for i in range(1200):
        t += round(rng.expovariate(200_000 / TSC_HZ))
        c = i % 64
        begin = ends[c][-1]
        first = begin + rng.randrange(20, 60)
        middle = first + rng.randrange(1, 20)
        end = middle + rng.randrange(1, 40)
        frames += [Frame(t, c, begin, middle), Frame(t + rng.randrange(500, 4 * US), c, middle, end)]
        ends[c] += [first, end]
    return Setup(spaced(frames), {c: e[1:] for c, e in ends.items()}, t + MS, hold=1)


def in_the_middle() -> Setup:
    """The recorder starts and ends while requests are open."""
    s = load(20, rate=780_000, connections=60)
    s.record_from, s.length = 2 * MS, 5 * MS
    return s


def other_order() -> Setup:
    """The stack takes a burst's frames in another order than they arrived in."""
    s = backlog()
    s.reorder_in_round = True
    return s


def everything(seed: int) -> Setup:
    """All of it at once, close to the knee."""
    rng = random.Random(seed)
    s = many_in_a_frame() if seed % 2 else over_frames()
    s.length = 10 * MS
    data = [f for f in s.frames if f.end > f.begin]
    for f in data:
        if MS < f.arrival < 5 * MS and rng.random() < 0.003:
            f.arrival += rng.randrange(100 * US, MS)
        f.slow = rng.random() < 0.05
    spaced(s.frames)
    s.seed = seed
    s.hold = 0.05
    s.stops = [(2 * MS, 2 * MS + 700 * US), (5 * MS + 11 * US, 5 * MS + 211 * US)]
    s.taken = [(i * 250 * US + 3 * US, i * 250 * US + 6 * US, 1) for i in range(34)]
    s.taken = [t for t in s.taken if all(t[1] <= a or t[0] >= b for a, b in s.stops)]
    s.freeing = lambda nth: 4 * US if 500 <= nth < 600 else 0
    s.record_from = MS // 2
    s.clock = card_clock(s.start, 5 << 34, -20, 30, 0.01)
    s.first_seq = lambda c: ((1 << 32) - 3000 * (c + 1)) & 0xFFFFFFFF
    return s


def uneven() -> Setup:
    """Frames that cost between 0.04 and 0.3 us: the division by K is an estimate."""
    return load(21, frame_cost=lambda rng: rng.randrange(100, 700))


def rounds_up_to(o: Outcome) -> int:
    assert o.server.rec is not None
    return max(frames for _, _, frames, _ in o.server.rec.r)


def without_read_or_write(o: Outcome) -> int:
    """Requests in the middle of a connection's buffer: their answer is kept, and the one's before was."""
    assert o.server.rec is not None
    kept: dict[int, int] = {}
    n = 0
    for _, fd, _, _, left in o.server.rec.s:
        is_kept = int(left != 0)
        n += is_kept and kept.get(fd, 0)
        kept[fd] = is_kept
    return n


def longest_gap(entries: list[list[int]]) -> int:
    """Between two rounds or requests in the file, in cycles."""
    return max(b[0] - a[0] for a, b in zip(entries, entries[1:]))


def rare(o: Outcome, kind: int, arg: int | None = None) -> int:
    assert o.server.rec is not None
    return sum(x[0] == kind and (arg is None or x[1] == arg) for x in o.server.rec.x)


def untold(o: Outcome) -> float:
    n = o.check("flushes_counted") - o.check("entries_with_a_flush")
    assert o.server.rec is not None and o.check("flush_excess") == o.server.rec.flush_excess
    assert n == o.check("flush_excess") + o.check("flush_remainder")
    return n


def joined(o: Outcome) -> int:
    """Held answers with the start of the one before: that moves on when an answer leaves."""
    assert o.server.rec is not None
    f = o.server.rec.f
    starts = [f[i + 1] for i, w in enumerate(f) if w >> 32 & 0xFFFF == 0xFFFF and f[i + 1] >> 49 & 1]
    return len(starts) - len(set(starts))


CASES: dict[str, tuple[Callable[[], Setup], Callable[[Outcome], bool]]] = {
    "quiet": (quiet, lambda o: rounds_up_to(o) == 1 and o.requests == 900),
    "load": (load, lambda o: o.check("requests_whose_answer_waited_after_its_write") > 100
             and o.check("requests_that_arrived_during_a_round") > 100),
    "backlog": (backlog, lambda o: rounds_up_to(o) >= 300 and without_read_or_write(o) > 100 and rare(o, 2, 1) + rare(o, 2, 2) > 0),
    "machine stop": (machine_stop, lambda o: o.check("machine_stops") == 2 and rounds_up_to(o) >= 300),
    "idle stop": (idle_stop, lambda o: float(o.table["share.preemption.machine_stopped"][0]) > 0),
    "freeing": (freeing, lambda o: rare(o, 3) == 281),
    "lost frame": (lost_frame, lambda o: o.check("requests_with_octets_missing_in_front") > 20),
    "lost and doubled": (lost_and_doubled, lambda o: o.check("requests_with_octets_missing_in_front") > 20),
    "out of order": (out_of_order, lambda o: o.check("requests_with_octets_missing_in_front") > 50),
    "sent again": (lambda: sent_again(22), lambda o: o.check("requests_with_octets_missing_in_front") > 200
                   and o.server.repeated_in_order == 0),
    "merged": (merged, lambda o: o.server.repeated_in_order >= 80),
    "waiting at the start": (waiting_at_the_start, lambda o: o.check("requests_left_out_octets_without_a_stamp")
                             == o.server.without_stamp() > 100),
    "counted later": (counted_later, lambda o: o.server.seen_again > 100 and o.check("requests_before_count_from") > 1000),
    "many in a frame": (many_in_a_frame, lambda o: o.check("requests_sharing_a_frame") > 1000 and without_read_or_write(o) > 500),
    "over frames": (over_frames, lambda o: o.check("requests_over_several_frames") > 500 and rare(o, 4) > 100),
    "slow path": (slow_path, lambda o: True),
    "drifting clock": (drifting_clock, lambda o: o.check("clock_pair_half_width_max_ns") > 700),
    "wraps": (wraps, lambda o: all(c.accepted > 1 << 17 for c in o.server.conns.values())),
    "stamp of 0": (stamp_of_0, lambda o: o.server.rec is not None and sum(w & 0xFFFFFFFF == 0 for w in o.server.rec.f) == 1),
    "idle seconds": (idle_seconds, lambda o: o.server.rec is not None and longest_gap(o.server.rec.r) > 1 << 31),
    "acks only": (acks_only, lambda o: o.server.rec is not None and longest_gap(o.server.rec.s) > 1 << 31),
    "taken": (taken, lambda o: float(o.table["share.preemption"][0]) > 0 and o.check("taken_softirq_pieces") == 30
              and o.check("taken_switches") == 1 and abs(o.check("taken_idle_ns") - 190 * US * NS) < 3),
    "taken while stopped": (taken_while_stopped, lambda o: all(
        float(o.table[f"share.preemption.{part}"][0]) > 0 for part in ("machine_stopped", "cpu_taken"))),
    "not recorded": (not_recorded, lambda o: o.table["share.preemption"] == ["not_recorded"] * 3
                     and o.table["share.preemption.cpu_taken"] == ["not_recorded"] * 3
                     and float(o.table["share.preemption.machine_stopped"][0]) > 0),
    "openings": (openings, lambda o: rare(o, 5) >= 5 and rare(o, 6) >= 5),
    "held": (held, lambda o: o.check("answers_held") > 500 and untold(o) > 100),
    "held and joined": (held_and_joined, lambda o: joined(o) > 20),
    "in the middle": (in_the_middle, lambda o: o.check("requests_left_out_arrived_before_window") > 0
                      and o.check("requests_left_out_answered_after_window") > 0),
    "other order": (other_order, lambda o: rounds_up_to(o) >= 300),
    "uneven": (uneven, lambda o: True),
    "everything 1": (lambda: everything(1), lambda o: o.check("requests_with_octets_missing_in_front") > 0 and untold(o) > 5),
    "everything 2": (lambda: everything(2), lambda o: o.check("requests_with_octets_missing_in_front") > 0),
}


class Program(unittest.TestCase):
    directory: tempfile.TemporaryDirectory[str]
    program: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.path = Path(cls.directory.name)
        cls.program = build_program(cls.path)


def longest_round_ns(o: Outcome) -> float:
    work: dict[int, int] = {}
    starts = sorted(int(r.round_start) for r in o.server.done)
    for begin, end, what, _ in o.server.diary:
        if what == "frame":
            at = starts[max(0, bisect_right(starts, begin) - 1)]
            work[at] = work.get(at, 0) + end - begin
    return max(work.values()) * NS


def by_hand(arrivals: list[int], turns: list[int], rounds: list[tuple[int, int, int]], stops: list[tuple[int, int]] = [],
            *, software_poll: bool = False) -> Record:
    """By hand, a cycle and a tick are 1 ns, and all times count from the begin of the window of 2,000 us. Request i is the
    only one of connection i. Rounds: begin, frames taken, whether answers left at the begin."""
    ghz, start, place, n = 1_000_000_000, 7 << 40, 500, len(arrivals)
    if software_poll:
        start -= 120000  # the low TSC word wraps 120 us into the window
    def word(t: int) -> int:
        return (start + t + (0 if software_poll else 5)) & 0xFFFFFFFF  # the card's clock is 5 ahead
    def flushes(t: int) -> int:
        return sum(left for begin, _, left in rounds if begin <= t)
    def table(octets: int) -> list[list[int]]:
        return [[3 + i, 1 + i, 1000, 1000 + octets, octets, octets, 1000 + octets] for i in range(n)]
    r = [[start + t, place + sum(frames for _, frames, _ in rounds[:i]), taken, flushes(t)] for i, (t, taken, _) in enumerate(rounds)]
    header = {"version": 8, "tsc_hz": ghz, "card_hz": ghz, "start": start, "end": start + 2_000_000, "count_from": start, "flags": 6,
              "max_data": 1448, "stop_threshold": 20_000, "place_start": place, "place_end": place + n}
    if software_poll:
        header['flags'] |= FLAG_SOFTWARE_POLL
        header['card_hz'] = 0
    return Record(
        header, [[0, n], [0, 0], [0, 0], [0, n], [0, n], [0, 1]], [0] * 7,
        f=[word(t) | 1 + i << 32 | 24 << 48 for i, t in enumerate(arrivals)],
        s=[[start + t, 3 + i, flushes(t), 24, 0] for i, t in enumerate(turns)], r=r, conn_start=table(0), conn_end=table(24),
        pairs=[] if software_poll else [[start + t, start + t + 5, start + t] for t in (-1000, 1_000_000, 2_001_000)],
        stops=[(start + a, start + b) for a, b in stops],
        reading_times=[start, start + 2_000_000], readings=[[0, 0] for _ in range(18)] + [[0, 2_000_000]])


def stop_until_a_rounds_end(short_by: int) -> Record:
    """A round from 100 to 1,164 us: it works for 64 us, then the machine stands still until its end, or until `short_by`
    before it. In the stop, from 264 us on, 64 requests arrive, 1 us apart, and the round takes them all. Then their turns,
    2 us each, and at 1,292 us a round sends all answers."""
    us = 1000
    return by_hand([(264 + i) * us for i in range(64)], [(1164 + 2 * i) * us for i in range(64)],
                   [(0, 0, 0), (100 * us, 64, 0), (1292 * us, 0, 1)], [(164 * us, 1164 * us - short_by)])


LINUX_UTC = (1_754_987_654_123_456_789, 1_754_987_655_123_456_803, 1_754_987_655_623_526_817)
M_BYTES = 17 * 8


def linux_file(fillers: int = 995, slow: int = 6, cork: int = 1, missed: int = 0, irq_off: int = 0,
               reverse: bool = False, reuse: bool = False, first4: int = 900000000, reordered: bool = False,
               blocked: bool = False, drop: str = '', early_ack: bool = False, stop: tuple[int, int] | None = None,
               admission: str = 'full', gro: bool = True, reschedule: tuple[int, int] | None = None, res_count: int = 1,
               threshold: int = 200_000, gaps: tuple[tuple[int, int], ...] = (), clipped: bool = False,
               full_time: bool = False, freeing: tuple[int, int] | None = None, receive: str = '',
               syn_words: int | None = None, mixed_edges: bool = False, software_poll: bool = False, count_from: int = -1) -> bytes:
    # One unit = 10 us, 20,000 TSC cycles, 10,002 card ticks. The low words wrap during the file.
    def tsc(t: int) -> int:
        return (8 << 40) + 20000 * t
    def mono(t: int) -> int:
        # In software mode the low word wraps inside A's receive, after its capture.
        return ((1 << 50) - 60000 if software_poll else 10**15) + 10000 * t
    def card(t: int) -> int:
        return (9 << 40) + 10002 * t + 4000000
    def block(tag: str, data: bytes) -> bytes:
        return struct.pack('<II', ord(tag), len(data)) + data
    def words(tag: str, *values: int) -> bytes:
        return block(tag, struct.pack(f'<{len(values)}Q', *values))

    rx, timer = 1 << 11, 1 << 9
    f, s, r, x, pieces = [], [], [], [], []
    seq = {fd: 0 for fd in (3, 4, 5)}
    served = seq.copy()
    # Wire order: fd 3 and 4 share a port on two addresses. fd 5 has a different port on fd 3's address.
    slots = {3: 0xab80, 4: 0xab81, 5: 0xab82}
    client = {**slots, 4: 0xab81 if reuse else 0xab80}
    addresses = {fd: 0x0200000a0100000a + ((fd == 4) << 25) for fd in seq}
    first = {3: 1000, 4: first4, 5: 1234}
    def syn(fd: int) -> None:
        f.extend([65535 << 32, client[fd] | 0x4508 << 16 | slots[fd] << 32, addresses[fd]])
    def opened(fd: int, at: int) -> None:
        x.extend([5 | fd << 32 | client[fd] << 48, tsc(at), 0, len(s), len(r), addresses[fd], 0x4508, 7])
    def stamp(at: int, capture: int) -> int:
        return (mono(capture) if software_poll else card(at)) & 0xffffffff
    def frame(fd: int, at: int, merged: bool = False, octets: int = 24, capture: int | None = None) -> None:
        ticks, start, slot = stamp(at, at + 2 if capture is None else capture), seq[fd], slots[fd]
        seq[fd] += 27 if not start else 48 if merged else octets
        if not start or merged:
            f.extend([ticks | 65535 << 32 | (seq[fd] - start) << 48,
                      first[fd] + start | slot << 32 | bool(start) << 48 | merged << 50,
                      first[fd] + seq[fd] | (24 << 32 | 2 << 48 if merged else 0)])
        else:
            f.append(ticks | slot << 32 | ((first[fd] + seq[fd]) & 65535) << 48)
    def piece(a: int, b: int, source: int) -> None:
        pieces.append((mono(a), mono(b), source, len(f) if source & 1 and source != 5 else 77 if source == 2 else 0))
    def turn(fd: int, at: int, keep: bool = False) -> None:
        served[fd] += 24 if served[fd] else 27
        s.append(tsc(at) & 0xffffffff | fd << 32 | keep << 46 | served[fd] << 48)
        if freeing and at == (12 if freeing[0] < 48 else 48):  # in A or G
            x.extend([3, tsc(freeing[0]), 0, len(s), len(r), tsc(freeing[1]), 0, 0])
    def sent(fd: int, at: int, completed: int = 1, more: bool = False) -> None:
        r.append(tsc(at) & 0xffffffff | fd << 32 | completed << 46 | more << 61 | 3 << 62)
    def poll(at: int, events: int = 1) -> None:
        r.append(tsc(at) & 0xffffffff | events << 48)
    def single(fd: int, at: int, length: int) -> None:
        frame(fd, at)
        piece(at + 1, at + 3, (3 if at == 150 else 1) | rx)
        piece(at, at + 3, 2 if at == 150 else 5)
        if at == 100:
            poll(103, 0)  # an empty poll after the frame has already been received
        turn(fd, at + 4)
        sent(fd, at + length)
        poll(at + length + 1)

    if clipped:
        # K's inner edge is five cycles after its midpoint. Both ends are still before it.
        pieces.append((mono(-100100) + 1, mono(-100100) + 2, 5, 0))
    if full_time:
        x.extend([1, tsc(-100090), 0, 0, 0, 0, 0, 0])  # the first poll is more than a wrap after K[0]
    poll(-100090)
    for fd in seq:
        syn(fd)
    for i, fd in enumerate((4, 3, 5) if reverse else (3, 4, 5)):
        opened(fd, -100080 + i)
    # Three handshakes. The third straddles M.begin. A fourth turn is inside the first second.
    single(3, -100060, 8)
    single(4, -100040, 8)
    single(5, -100003, 8)
    if reuse:
        x.extend([6 | 3 << 32, tsc(-80), 0, len(s), len(r), 0, 0, served[3]])
        slots[3], first[3], seq[3], served[3] = 0xab83, 700000000, 0, 0
        syn(3)
        opened(3, -60)
    single(3, -40, 19)
    if mixed_edges:  # move seven TIMER rounds here, one to the end
        piece(-2, 1, 3 | rx | timer | 6 << 18 | 6 << 25)
    frame(3, 0, capture=5)  # A
    piece(4, 10, 1 | rx)
    piece(-15, 10, 5)
    turn(3, 12)
    if reordered:
        # C jumps over B, then B fills the gap. Both long entries give the same highest end.
        b = first[4] + seq[4]
        for at, capture, start in [(-1, 21, b + 24), (16, 22, b)]:
            f.extend([stamp(at, capture) | 65535 << 32 | 24 << 48, start | slots[4] << 32, b + 48])
    else:
        frame(4, -1, capture=21)  # B arrived before A, processed in a later interrupt
        frame(4, {'tail': 29, 'middle': 27}.get(receive, 16), capture=22)  # C
    keep_h = admission in ('growth', 'close')
    if not receive:  # otherwise G and H come in a separate interrupt below
        if gro:
            frame(5, 19, True, capture=22)  # G, H: H's arrival is only bounded
        else:
            frame(5, 18, capture=26)
            frame(5, 19, octets=25 if keep_h else 24, capture=28)  # one byte past H keeps its reply
    piece(23, 25, 1)  # an interrupt nested in the receive, already seeing the new F position
    begin = {'tail': 12, 'middle': 16}.get(receive, 20)
    if mixed_edges:
        piece(begin, 30, 1 | rx | 90 << 18 | 9 << 25)  # ten NET_RX rounds alone
    else:
        piece(begin, 30, 1 | rx | timer | 97 << 18 | 16 << 25)  # ten NET_RX and eight TIMER rounds, still one receive
    piece(30, 31, 1 | timer)
    piece(33, 34, 3 | rx)
    piece(32, 36, 2)
    piece(36, 37, 3 | 1 << 17 | 4 << 25)  # five RCU rounds
    sent(3, 38)
    if receive in ('tail', 'middle'):
        frame(5, 28 if receive == 'tail' else 26)  # G arrives during the stop, just before C
        frame(5, 30)
        piece(38, 39, 1 | rx)
    else:
        piece(38, 39, 1)  # after A's write, before the next turn
    if receive in ('held', 'immediate'):
        frame(5, 15)  # G arrived before C and H after it
        frame(5, 19)
        write = 47 if receive == 'held' else 43
        pieces.append((mono(write - 2), mono(write) + 100, 1 | rx, len(f)))  # IRQ exit 100 ns past the send
    turn(4, 40)
    sent(4, 43)
    turn(4, 44)
    sent(4, 47)
    if early_ack:
        piece(47, 48, 1 | rx)
    turn(5, 48, True)
    poll(50, 0)
    turn(5, 52, keep_h)
    if admission in ('full', 'shutdown'):
        sent(5, 54, 2)  # 10/10, two five-byte replies
    elif admission in ('short', 'prefix'):
        completed = 1 if admission == 'short' else 0
        sent(5, 54, completed, True)  # 5/10 or 4/10. EAGAIN leaves no mark.
        sent(5, 55, 2 - completed)  # 5/5 or 6/6
    elif keep_h:
        growth = admission == 'growth'
        if growth:
            sent(5, 53, 1, True)  # a full buffer: G and a prefix of H, still being serialized
        poll(54, 0)
        # A pre-read flush has WROTE_KEPT. An invalid next request gives an empty turn, then a close flush.
        x.extend([4 | 5 << 32 | growth << 48, tsc(54) + 10000, 0, len(s), len(r), 0, 0, 0])
        sent(5, 55, 1 if growth else 2)
        x.extend([(4 if growth else 6) | 5 << 32, tsc(55) + 10000, 0, len(s), len(r), 0, 0, 0 if growth else served[5]])
    else:
        raise ValueError(admission)
    poll(56)
    if syn_words is not None:
        # The first NET_RX lasts 4,000 cycles, inside H's turn or just after its retry.
        # Only T.last varies: fd 6's assignment is here or with its first data below.
        slots[6] = client[6] = 0xab83
        addresses[6], first[6], seq[6], served[6] = addresses[3], 9090, 0, 0
        begin = mono(55 if admission == 'short' else 53) + 2500
        pieces.append((begin, begin + 2000, 1 | rx, len(f) + syn_words))
        syn(6)
        frame(6, 59)
    if reschedule is not None:
        pieces.append((mono(57), mono(59), *reschedule))  # source, last, nested in idle and written on exit
    piece(60, 62, 1 | rx)
    piece(56, 62, 5)
    if syn_words is not None:
        opened(6, 63)
        turn(6, 64)
        sent(6, 67)
        poll(68)
    for i in range(fillers):
        length = 9 if i == 1 else 8  # no tie at the lower edge of the p99 band
        single(3, 100 + i * 50, length if i < fillers - slow else [32, 34, 35, 36, 38, 39][i % 6])
    if admission == 'shutdown':
        # Stop with both fds still in ready. The server drains them in order without another poll.
        frame(3, 49980, octets=25)
        frame(4, 49981, octets=25)
        piece(49982, 49984, 1 | rx)
        piece(49980, 49984, 5)
        turn(3, 49985, True)
        turn(4, 49990, True)
        sent(3, 49995)
        sent(4, 50000)
    else:
        single(3, 49997 if blocked else 50000, 8)
        r.pop()  # a blocked epoll_wait has no entry
        if not blocked:
            r.pop()  # M.end is in the last turn, before its send

    if mixed_edges:
        piece(50005, 50008, 1 | rx | timer)
    # The card also took one pure ACK and optionally fd 6's SYN. GRO makes G and H one skb.
    packets = len(s) + 1 + (syn_words is not None)
    skbs = packets - gro
    def snapshots(tag: str, n: int) -> bytes:
        irq = sum(p[2] & 255 == 1 for p in pieces) + irq_off
        net = sum(bool(p[2] & rx) for p in pieces) + 9
        files = {'interrupts': f' CPU0 CPU7\n 88: 0 {n * irq} mlx5\n RES: 0 {n * res_count}\n',
                 'softirqs': f' CPU0 CPU7\n TIMER: 0 {9 * n}\n NET_RX: 0 {n * net}\n RCU: 0 {5 * n}\n',
                 '4321/status': f'nonvoluntary_ctxt_switches:\t{n}\n', '4321/schedstat': f'{750550000 * n} {100 * n} 2\n',
                 'net/netstat': f'TcpExt: TCPAutoCorking TCPOFOQueue ListenDrops {drop or "PruneCalled"}\n'
                                + f'TcpExt: {cork * n} 0 0 {7 + bool(drop) * n}\n'
                                + 'IpExt: InNoECTPkts InECT0Pkts InECT1Pkts InCEPkts\n' + f'IpExt: {packets*n} 0 0 0\n',
                 'net/snmp': f'Ip: InReceives\nIp: {skbs*n}\n',
                 'net/softnet_stat': f'{skbs*n:08x} ' + '00000000 ' * 11 + '00000007 00000000 00000000\n'}
        paths = {'/proc/' + path: text for path, text in files.items()}
        paths.update({f'/sys/class/net/eth0/statistics/rx_{k}': f'{v*n}\n' for k, v in [('packets', packets), ('dropped', 0)]})
        return b''.join(block(tag, (path + '\0' + text).encode()) for path, text in paths.items())

    pairs = [-101000, -51000, -1000, 49000, 51000]
    if full_time:
        pairs[:0] = range(-351000, -101000, 50000)
    if clipped:
        pairs[0], pairs[-1] = -100100, 50010
        pieces.append((mono(50010) - 2, mono(50010) - 1, 5, 0))
    raw = snapshots('A', 0)
    for t in pairs:
        raw += words('K', tsc(t) - 5, mono(t), tsc(t) + 5)
        if not software_poll:
            raw += words('P', tsc(t) - 22, card(t), tsc(t) + 22)
    raw += words('F', *f[:2]) + words('X', *x) + words('S', *s) + words('R', *r) + words('F', *f[2:])
    raw += block('T', b''.join(struct.pack('<QQII', *p) for p in pieces)) + snapshots('B', 1)
    counts = [len(s), len(r), len(x)//8]
    # Unlike `stop` in 10 us units, `gaps` gives exact cycle offsets, including calibration differences.
    if stop:
        gaps += ((stop[0] * 20000, stop[1] * 20000),)
    for begin, end in gaps:
        raw += words('W', tsc(0) + begin, tsc(0) + end)
    # Counting starts one second after M.begin.
    raw += words('M', mono(count_from - 100000), mono(50006), len(s)-len(seq)-reuse, *counts, *counts, len(pairs),
                 0 if software_poll else len(pairs), missed, len(gaps), threshold, *LINUX_UTC,
                 *([FLAG_SOFTWARE_POLL] if software_poll else []))
    c = [0] * 8243
    c[:4] = [4321 | 7 << 32, 2117 | 80 << 32, mono(-100100), mono(50010)]
    c[4] = c[35] = len(pieces)
    c[26] = 4321
    c[27] = 1 << 32
    c[36+1], c[36+3], c[36+9] = 7 - mixed_edges, 9, 4
    ring = 51 + 7 * 32
    c[ring] = c[ring+16] = len(f)
    c[ring+3] = skbs
    c[ring+5] = len(s) - gro
    c[ring+6] = len(s)
    c[ring+7] = gro
    return raw + words('C', *c)


class TruthTest(Program):
    def test_every_request_of_every_case(self) -> None:
        for name, (make, contains) in CASES.items():
            with self.subTest(name):
                setup = make()
                o = compare(self.program, setup, self.path)
                self.assertTrue(contains(o), "the case doesn't contain what it is for")
                # A stamp is a tick wide; the pairs are read up to jitter x half width off their middle.
                # Both edges of the loader's pieces are whole ns.
                clock = 1.3 * TICK_NS + setup.pair_width / 2 * setup.pair_jitter * NS + 2 * o.pieces_met
                for what in ("round", "work_start", "work_end", "handed_over"):
                    self.assertEqual(o.errors[what], 0, what)
                for what in ("arrival", "total", ROUND_WORK, "mean_ns", "p50_ns", "p99_ns", "p99.9_ns",
                             *(p for p in PARTS if p not in SPLIT_BY_COUNT)):
                    self.assertLessEqual(o.errors[what], clock, what)
                for what in SPLIT_BY_COUNT:
                    self.assertLessEqual(o.errors[what], longest_round_ns(o), what)
                for part in PARTS:
                    if f"share.{part}" in o.errors:
                        self.assertLessEqual(o.errors[f"share.{part}"], 0.002, part)

    def test_shares_add_up_in_every_column(self) -> None:
        table = compare(self.program, everything(2), self.path).table
        for column in range(3):
            whole = sum(float(table[f"share.{n}"][column])
                        for n in ("execution", "queueing", "sync", "preemption"))
            fine = sum(float(table[f"share.{n}"][column]) for n in PARTS)
            self.assertAlmostEqual(whole, 1, places=5)
            self.assertAlmostEqual(fine, 1, places=5)

    def rows(self, record: Record | bytes, unaligned: int | None, taken: bytes | None = None) -> tuple[dict[str, str], list[dict[str, str]]]:
        """The table's first column, and the requests."""
        done, table, requests = run_program(self.program, record, unaligned, self.path, taken=taken)
        self.assertEqual(done.returncode, 0, done.stderr)
        with table.open() as f, requests.open() as g:
            return {row[0]: row[1] for row in csv.reader(f)}, list(csv.DictReader(g))

    def test_ntcp_bytes(self) -> None:
        record = by_hand([60000, 62000], [140000, 150000], [(0, 0, 0), (100000, 2, 0), (180000, 0, 1)])
        done, table, rows = run_program(self.program, record, 0, self.path)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(hashlib.sha256(table.read_bytes()).hexdigest(),
                         "82c651f28d598e030f1670e10f3c9941c5edebefdee38821ff332114b412c669")
        self.assertEqual(hashlib.sha256(rows.read_bytes()).hexdigest(),
                         "f3c753060d758698d3d1a8f1e464e52f64a3143dd3c72cf40adf3f8bcb2e2c08")

    def test_ntcp_software_poll(self) -> None:
        # A deferred frame keeps its 90 us capture. The other is captured during the round, exactly at low-word wrap.
        r = by_hand([90000, 120000], [140000, 150000], [(0, 0, 0), (100000, 2, 0), (180000, 0, 1)], software_poll=True)
        start = r.header['start']
        self.assertEqual([word & 0xffffffff for word in r.f], [(1 << 32) - 30000, 0])
        # Only the deferred request sees the interrupt from 95 to 98 us. K still times it in the absence of P.
        ns = 10**15
        loader = Loader([(ns + 95000, ns + 98000, 1)],
                        [(start + t - 20, ns + t, start + t + 20) for t in (-1000, 1000000, 2001000)], ns - 500, ns + 2000500)
        table, rows = self.rows(r, 0, loader.to_bytes())
        self.assertEqual(table['check.taken_clock_pair_half_width_max_ns'], '20')
        for row, capture, expected in zip(rows, (90, 120), ([20, 10, 0, 20, 30, 0, 0, 0, 7, 0, 0, 3, 0],
                                                           [20, 30, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), strict=True):
            self.assertEqual([int(row[k]) - start for k in ('arrival', 'round', 'handed_over')], [capture * 1000, 100000, 180000])
            parts = [float(row[k]) for k in PARTS]
            self.assertEqual(parts, [t * 1000 for t in expected])
            self.assertEqual(sum(parts), (180 - capture) * 1000)

    def test_linux_software_poll(self) -> None:
        # K maps 10,000 ns to 20,000 cycles. A's capture at 5 cuts its receive at 4..10 and leaves no pre-poll time.
        # B was on the wire before A but captured later, so all eight units of that receive interrupt A.
        table, rows = self.rows(linux_file(software_poll=True, gro=False), 0)
        self.assertEqual(table['check.taken_clock_pair_half_width_max_ns'], '2.5')
        # The third handshake now counts as a warmup, captured exactly at M.begin.
        self.assertEqual([int(row['arrival']) - (8 << 40) for row in rows[:7]],
                         [t * 20000 for t in (-100001, -38, 5, 21, 22, 26, 28)])
        self.assertEqual([int(rows[2][k]) - (8 << 40) for k in ('round', 'handed_over')], [80000, 760000])
        self.check_linux_parts(rows[2], [t * 20000 for t in (5, 10, 0, 0, 0, 0, 0, 4, 0, 0, 0, 6, 0, 8)])

    def test_utc_windows(self) -> None:
        ntcp_utc = (1_700_000_000_123_456_789, 1_700_000_000_123_469_135, 1_700_000_000_125_456_789)
        names = ('active_start_unix_ns', 'counted_start_unix_ns', 'counted_end_unix_ns')
        nic = {'check.clock_pairs', 'check.clock_pair_half_width_max_ns', 'check.clock_pair_off_its_neighbours_max_ns',
               'check.card_clock_off_nominal_ppm'}
        cases = []
        for mode in ('nic_hw', 'software_poll'):
            software = mode == 'software_poll'
            record = by_hand([60000], [140000], [(0, 0, 0), (100000, 1, 0), (180000, 0, 1)], software_poll=software)
            record.header['count_from'] += 12_346
            linux = linux_file(software_poll=software)
            cases.extend([('ntcp', mode, record.to_bytes(), ntcp_utc), ('linux', mode, linux, LINUX_UTC)])
        for source, mode, raw, utc in cases:
            with self.subTest(source, mode=mode):
                done, table, _ = run_program(self.program, raw, 0, self.path)
                self.assertEqual(done.returncode, 0, done.stderr)
                with table.open() as f:
                    rows = list(csv.reader(f))
                self.assertCountEqual([r for r in rows if r[0].endswith('_unix_ns')], [[n, str(t), '', ''] for n, t in zip(names, utc)])
                self.assertEqual([r for r in rows if r[0] == 'evidence.arrival'], [['evidence.arrival', mode, '', '']])
                self.assertEqual(nic.intersection(r[0] for r in rows), nic if mode == 'nic_hw' else set())
            active, start, end = utc
            for bad in [(0, start, end), (start + 1, start, end), (active, start, start), (active, start, start - 1)]:
                with self.subTest(source, mode=mode, utc=bad):
                    data = raw.replace(struct.pack('<3Q', *utc), struct.pack('<3Q', *bad))
                    done, table, rows_path = run_program(self.program, data, 0, self.path)
                    self.assertEqual(done.returncode, INVALID, done.stderr)
                    self.assertIn('invalid UTC window', done.stderr)
                    self.assertFalse(table.exists() or rows_path.exists())

    def test_arrivals_in_complete_bins(self) -> None:
        r = by_hand([1955000, 1956000, 1958000, 1985000, 1996000], [1998000 + i * 100 for i in range(5)],
                    [(0, 0, 0), (1997000, 5, 0), (1999000, 0, 1)])
        # One request ends per frame, but the first frame also carries half of the second request.
        r.f[0] += 12 << 48
        r.f[1] = r.f[1] & 0xffffffff | 1 << 32 | 12 << 48
        r.s[1][1], r.s[1][3] = 3, 48
        r.conn_end[:2] = [[3, 1, 1000, 1048, 48, 48, 1048], r.conn_start[1]]
        names = ('check.arrival_variance_over_mean_10us', 'check.multi_request_frame_share')
        r.header['count_from'] += 1955000  # [3, 0, 0, 1] and a final 5 us excluded
        # The fourth turn frees for 60 ns while the first three answers await the flush.
        t = r.s[3][0] + 10
        r.x.append([3, 0, t, r.header['place_end'], 4, 2, t + 60, 0, 0])
        table, rows = self.rows(r, 1)
        self.assertEqual([table[k] for k in names], ['1.5', '0.25'])
        checks = ('check.requests_over_several_frames', 'check.requests_sharing_a_frame',
                  'check.requests_whose_answer_waited_after_its_write', 'check.answer_wait_freeing_ns_per_request')
        self.assertEqual([table[k] for k in checks], ['1', '2', '4', '36'])  # 3 * 60 / 5
        r.header['count_from'] += 2000  # omit the two that share a frame
        table, same = self.rows(r, 1)
        self.assertEqual(same, rows)
        self.assertEqual([table[k] for k in checks], ['0', '0', '2', '20'])  # 1 * 60 / 3
        r.header['count_from'] += 38000  # one answered request, no complete bins
        table, _ = self.rows(r, 1)
        self.assertEqual([table[k] for k in names], ['not_recorded', 'not_recorded'])

    def test_linux_by_hand(self) -> None:
        # A arrives at 0. Idle to 4, receives alone 4..10, epoll to 12, runs 12..20, 31..32, 37..38.
        # B, C, G, H arrive at -1, 16, 19, [19,30]. Their interrupt 20..30 loses 23..25 to another IRQ.
        # Eight units for four frames. A sees B (2) earlier and C,G,H (6) later by interrupt.
        # TIMER 30..31 and NET_RX 33..34 are system. The thread takes 32..33 and 34..36, RCU 36..37.
        # A's answer leaves at 38. IRQ 38..39 delays B,C,G, then A runs 39..40 for them only.
        # B sees A's receive (6) by interrupt, A's turn (11) and C,G,H (6) by batching. B writes at 43.
        # C waits for B's frame (2), A (4+1+1+1) and B (4), then G,H (4) by batching. Its write at 47
        # is held to 62. Idle 50..52 and 56..60, batching otherwise, NET_RX without data 60..62 releases it.
        # G waits for B,C frames (4), A (1+1+1+1), B,C turns (8), an empty poll (2) and H's frame and turn (2+2).
        # H writes G's kept answer at 54. H's 35 is only a bound. The first filler polls empty 103..104.
        done, table, rows = run_program(self.program, linux_file(), 0, self.path)
        self.assertEqual(done.returncode, 0, done.stderr)
        with table.open() as f, rows.open() as g:
            values = {r[0]: r[1:] for r in csv.reader(f)}
            data = list(csv.DictReader(g))
        self.assertEqual(len(data), 1000)  # one warmup, A B C G, 995 fillers
        self.assertEqual(values['evidence.admission'][0], 'send_return')
        self.assertEqual(values['evidence.handoff'][0], 'inferred')
        self.assertEqual(values['evidence.driver_acceptance'][0], 'not_recorded')
        self.assertEqual(values['requests'], ['999', '988', '3'])
        self.assertEqual(values['check.requests_before_count_from'][0], '1')
        self.assertEqual(values['check.requests_left_out_arrived_before_window'][0], '3')
        self.assertEqual(values['check.requests_left_out_answered_after_window'][0], '1')
        self.assertEqual(values['check.arrival_only_bounded'][0], '1')
        # Exclude the GRO follower, include the last arrival whose answer falls outside the window.
        self.assertAlmostEqual(float(values['check.arrival_variance_over_mean_10us'][0]), 1 - 1000 / 50007, places=11)
        self.assertEqual(values['check.multi_request_frame_share'], ['0', '', ''])
        # The raw IRQ includes 23..25 even though the nested interrupt gets that time in the split.
        self.assertEqual(values['check.mixed_net_rx_pieces'], ['1', '', ''])
        self.assertEqual(values['check.mixed_net_rx_ns'], ['100000', '', ''])
        self.assertEqual(values['check.answer_wait_freeing_ns_per_request'], ['0', '', ''])
        self.assertEqual(values['check.answers_held'][0], '1')
        self.assertEqual(values['kernel.TCPAutoCorking'][0], '1')
        self.assertEqual(values['check.data_frames'][0], '1005')
        self.assertEqual(values['check.frames_received'][0], '1006')
        self.assertEqual(values['check.softnet_processed_minus_skbs'][0], '0')
        self.assertEqual(values['kernel.thread_on_cpu_share_of_window'][0], '0.500000')  # 750550000/1501100000
        self.assertEqual(values['check.frames_without_data'][0], '1')
        self.assertEqual(values['check.machine_stops'][0], '0')
        self.assertEqual(values['check.machine_stop_threshold_ns'][0], '100000')
        # 988 eights, 9, 32, 34, 35, 35, 35 (H), 36, 38, 38, 39, 44, 46. Without H p99.9 would be 46.
        self.assertEqual([float(values[p + '_ns'][0]) for p in ('p50', 'p99', 'p99.9')], [80000, 320000, 440000])
        # receive, turn, earlier, later turns, held, no data, freeing, system, poll, gap, held idle, taken, stop, interrupt
        for row, times, parts in zip(data[1:6], [(0, 4, 12, 38, 38), (-1, 20, 40, 43, 43), (16, 20, 44, 47, 62),
                                                 (19, 20, 48, 50, 54), (100, 101, 104, 108, 108)], [
                [6, 10, 2, 0, 0, 0, 0, 4, 4, 0, 0, 6, 0, 6], [2, 3, 0, 17, 0, 0, 0, 4, 5, 0, 0, 7, 0, 6],
                [2, 3, 13, 4, 7, 0, 0, 4, 0, 0, 6, 7, 0, 0], [2, 2, 16, 4, 0, 0, 0, 2, 2, 0, 0, 7, 0, 0],
                [2, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0]], strict=True):
            self.assertEqual([int(row[k]) - (8 << 40) for k in TIMES], [20000*t for t in times])
            self.assertEqual([float(row[k]) for k in (*PARTS, 'queueing.interrupt')], [20000*t for t in parts])
        # ksoftirqd 150..153, NET_RX 151..153 inside it. Only 150..151 is preemption.
        self.assertEqual([float(data[6][k]) for k in ('execution.receive', 'preemption.cpu_taken')], [40000, 20000])
        # The six long fillers total 214, A+B+C+G total 163. A and B each see 6 by interrupt.
        self.assertAlmostEqual(float(values['share.queueing.interrupt'][0]), 12 / (988*8 + 9 + 214 + 163), places=6)
        self.assertEqual(float(values['share.queueing.interrupt'][2]), 0)
        for col in range(3):
            self.assertAlmostEqual(sum(float(values['share.' + p][col]) for p in ('execution', 'queueing', 'preemption', 'sync')),
                                   1.0, places=5)

        # Only [-1, 1) of the softirq and [50005, 50006) of the IRQ lie in the count.
        edges, after = self.rows(linux_file(mixed_edges=True, freeing=(49, 50)), 0)
        self.assertEqual((edges['check.mixed_net_rx_pieces'], edges['check.mixed_net_rx_ns']), ('2', '30000'))
        # C's answer waits through G's 10 us of freeing. That time stays in C's batching share.
        self.assertAlmostEqual(float(edges['check.answer_wait_freeing_ns_per_request']), 10000 / 999)
        self.assertEqual(after[3]['queueing.batching.answer_waits'], data[3]['queueing.batching.answer_waits'])

    def test_linux_gro_warmup(self) -> None:
        # G is stamped at 19 and H arrived in [19,30]. Including H brings the ranks to 1000,
        # so p99.9 is the second longest filler (38) instead of the longest (39).
        for count_from, warmup, exact, bounded, tail in [(19, 4, 999, 1, 380000), (31, 6, 998, 0, 390000)]:
            with self.subTest(count_from=count_from):
                table, _ = self.rows(linux_file(fillers=998, count_from=count_from), 0)
                self.assertEqual(int(table['check.requests_before_count_from']), warmup)
                self.assertEqual((int(table['requests']), int(table['check.arrival_only_bounded'])), (exact, bounded))
                self.assertEqual(float(table['p99.9_ns']), tail)
                accounted = ('requests', 'check.arrival_only_bounded', 'check.requests_before_count_from',
                             'check.requests_left_out_arrived_before_window', 'check.requests_left_out_answered_after_window',
                             'check.requests_left_out_octets_without_a_stamp')
                self.assertEqual(table['check.requests_served'], '1008')
                self.assertEqual(sum(int(table[k]) for k in accounted), 1008)

    def test_linux_admission(self) -> None:
        # With distinct frames both G and H have rows. A second positive send before NET_RX at 62
        # can hold the replies it completes, even when the first send finished no reply.
        for case, admitted, handed, end_h in [('full', (54, 54), (54, 54), 54),
                                             ('short', (54, 55), (54, 62), 55),
                                             ('prefix', (55, 55), (62, 62), 55),
                                             ('growth', (53, 55), (53, 62), 54),
                                             ('close', (55, 55), (55, 55), 54)]:
            with self.subTest(case=case):
                cork = 1 + (62 in handed)  # C, then possibly one more write
                raw = linux_file(admission=case, gro=False, cork=cork, blocked=True)
                table, rows = self.rows(raw, int(case in ('growth', 'close')))
                self.assertEqual(table['check.answers_held'], str(cork))
                self.assertEqual([(row['fd'], row['end']) for row in rows[4:6]], [('5', '51'), ('5', '75')])
                for key, times in [('admitted', admitted), ('handed_over', handed), ('work_end', (50, end_h))]:
                    self.assertEqual([int(row[key]) - (8 << 40) for row in rows[4:6]], [t * 20000 for t in times], key)
                if case == 'short':
                    # H is already admitted when RES interrupts the idle wait for its inferred handoff.
                    raw = linux_file(admission=case, gro=False, cork=cork, blocked=True, reschedule=(4, 0))
                    _, traced = self.rows(raw, 0)
                    for key, delta in [('admitted', 0), ('handed_over', 0), ('preemption.cpu_taken', 40000),
                                       ('sync.answer_held_while_idle', -40000)]:
                        self.assertEqual(float(traced[5][key]) - float(rows[5][key]), delta, key)

    def test_linux_short_send_with_gro(self) -> None:
        # H has no individual arrival stamp. Retrying H must leave G's entire row unchanged.
        full, before = self.rows(linux_file(blocked=True), 0)
        short, after = self.rows(linux_file(admission='short', cork=2, blocked=True), 0)
        for table in (full, short):
            self.assertEqual(table['check.arrival_only_bounded'], '1')
        self.assertEqual((before[4]['fd'], before[4]['end']), ('5', '51'))
        self.assertEqual(int(before[4]['admitted']), (8 << 40) + 54 * 20000)
        self.assertEqual(after[4], before[4])

    def check_linux_refused(self, raw: bytes, unaligned: int = 0) -> None:
        done, table, rows = run_program(self.program, raw, unaligned, self.path)
        self.assertEqual(done.returncode, INVALID, done.stderr)
        self.assertFalse(table.exists() or rows.exists())

    def test_linux_shutdown_drains_kept_replies(self) -> None:
        raw = linux_file(admission='shutdown', gro=False)
        _, rows = self.rows(raw, 2)  # a byte left after each of the two last requests
        self.assertEqual([row['fd'] for row in rows[-2:]], ['3', '4'])
        for key, times in [('work_end', (49990, 49995)), ('admitted', (49995, 50000))]:
            self.assertEqual([int(row[key]) - (8 << 40) for row in rows[-2:]], [t * 20000 for t in times], key)
        # fd 5 is live but has no pending reply.
        mark = 49995 * 20000 | 1 << 46 | 3 << 62
        damaged = raw.replace(struct.pack('<Q', mark | 3 << 32), struct.pack('<Q', mark | 5 << 32), 1)
        self.check_linux_refused(damaged, 2)

    def test_linux_admission_refusals(self) -> None:
        raw = linux_file(blocked=True)
        send = 54 * 20000 | 5 << 32 | 2 << 46 | 3 << 62
        for word in (send ^ 1 << 32, send ^ 1 << 63, 54 * 20000 | 1 << 62, send + (1 << 46)):
            with self.subTest(word=word):
                self.check_linux_refused(raw.replace(struct.pack('<Q', send), struct.pack('<Q', word), 1))

    def test_linux_reschedule(self) -> None:
        # C's held answer waits in idle from 56 to 60. Only the measured RES at 57..59 takes the CPU.
        baseline, before = self.rows(linux_file(), 0)
        traced, after = self.rows(linux_file(reschedule=(4, 0)), 0)
        for key in ('check.taken_interrupts', 'check.taken_softirq_pieces'):
            self.assertEqual(traced[key], baseline[key], key)
        delta = {'sync.answer_held_while_idle': -40000, 'preemption.cpu_taken': 40000}
        for key in (*TIMES, 'admitted', *PARTS, 'queueing.interrupt'):
            self.assertEqual(float(after[3][key]) - float(before[3][key]), delta.get(key, 0), key)
        self.assertEqual(sum(float(after[3][k]) for k in (*PARTS, 'queueing.interrupt')), 46 * 20000)
        self.assertEqual(after[:3] + after[4:], before[:3] + before[4:])
        # RES can also increment between the /proc snapshots and the ends of the tracing interval.
        for span, expected in ((None, before), ((4, 0), after)):
            with self.subTest(span=span):
                _, rows = self.rows(linux_file(reschedule=span, res_count=3), 0)
                self.assertEqual(rows, expected)

    def test_linux_reschedule_refusals(self) -> None:
        for source, last, count in ((4, 1, 1), (4 | 1 << 9, 0, 1), (4, 0, 0)):
            with self.subTest(source=source, last=last, count=count):
                self.check_linux_refused(linux_file(reschedule=(source, last), res_count=count))

    def test_linux_connection_keys(self) -> None:
        for reverse, reuse, first4 in [(False, False, 900000000), (True, False, 900000000), (False, False, 100), (False, True, 100)]:
            with self.subTest(reverse=reverse, reuse=reuse, first4=first4):
                _, data = self.rows(linux_file(reverse=reverse, reuse=reuse, first4=first4), 0)
                self.assertEqual(len(data), 1000)
                self.assertEqual([(int(r['fd']), int(r['end']), int(r['arrival']) - (8 << 40)) for r in data[:4]],
                                 [(3, 27 if reuse else 51, -800000), (3, 51 if reuse else 75, 0), (4, 51, -20000), (4, 75, 320000)])

    def test_linux_clipped_cuts(self) -> None:
        # Both T pieces and the outer W gaps are entirely outside the inner K edges. At either edge,
        # a further gap of exactly 100 us loses five cycles when clipped and no longer qualifies.
        spans = [(-100110, -100100), (-100100, -100090), (50000, 50010), (50010, 50020)]
        gaps = tuple((a * 20000, b * 20000) for a, b in spans)
        expected = self.rows(linux_file(), 0)
        self.assertEqual(self.rows(linux_file(clipped=True, gaps=gaps), 0), expected)

    def test_linux_reader_stalls(self) -> None:
        # The gaps cover the first poll after a full wrap, X opens, S, the end of a freeing (its
        # start alone wouldn't suffice), and a send return. No stretch reaches 100 us.
        spans = [(-100095, -100085), (-100085, -100071), (4, 14), (14, 26), (30, 40)]
        gaps = tuple((a * 20000, b * 20000) for a, b in spans)
        def record(w: tuple[tuple[int, int], ...]) -> bytes:
            return linux_file(full_time=True, freeing=(14, 18), gaps=w)
        self.assertEqual(self.rows(record(gaps), 0), self.rows(record(()), 0))

    def test_linux_filtered_stops(self) -> None:
        # The first W crosses a low-half wrap. Only 28..38 of the third survives the send at 38.
        # S at 12 and several S/R reads in the last W rule the other two out.
        spans = [(-4, 6), (7, 17), (28, 42), (42, 56)]
        gaps = tuple((a * 20000, b * 20000) for a, b in spans)
        table, rows = self.rows(linux_file(gaps=gaps), 0)
        self.assertEqual(table['check.machine_stops'], '2')
        self.assertEqual([float(r['preemption.machine_stopped']) for r in rows[1:5]], [t * 20000 for t in (16, 17, 10, 10)])
        for row in rows:
            self.assertEqual(sum(float(row[k]) for k in (*PARTS, 'queueing.interrupt')),
                             int(row['handed_over']) - int(row['arrival']))
        # The observation at 12 cuts a 20-unit gap exactly in half. Keep only the later stretch.
        self.assertEqual(self.rows(linux_file(stop=(2, 22)), 0), self.rows(linux_file(stop=(12, 22)), 0))

    def test_linux_stop_calibration(self) -> None:
        # An independent attach-time estimate can put the reader's threshold on either side of 200000.
        for threshold in (199999, 200001):
            with self.subTest(threshold=threshold):
                gaps = ((26 * 20000, 26 * 20000 + threshold),)
                table, rows = self.rows(linux_file(threshold=threshold, gaps=gaps), 0)
                self.assertEqual(table['check.machine_stops'], '1')
                self.assertEqual(float(table['check.machine_stop_threshold_ns']), threshold / 2)
                self.assertEqual(float(rows[1]['preemption.machine_stopped']), threshold)

    def test_linux_stop_refusals(self) -> None:
        raw = linux_file(full_time=True, stop=(4, 14))
        m = raw.index(struct.pack('<II', ord('M'), M_BYTES))
        end = m + 8 + M_BYTES
        def marks(size: int) -> bytes:
            return raw[:m+4] + struct.pack('<I', size) + raw[m+8:end][:size].ljust(size, b'\0') + raw[end:]
        x = raw.index(struct.pack('<II', ord('X'), 4 * 64)) + 8
        t = (8 << 40) - 100090 * 20000
        s = raw.index(struct.pack('<Q', 12 * 20000 | 3 << 32 | 75 << 48))
        send = 3 << 32 | 1 << 46 | 3 << 62
        r = raw.index(struct.pack('<Q', 38 * 20000 | send))
        def replace_word(at: int, value: int) -> bytes:
            return raw[:at] + struct.pack('<Q', value) + raw[at+8:]
        for size in (0, 96, 104, 105, 111, 112, 120, 135, 144):
            with self.subTest(size=size):
                self.check_linux_refused(marks(size))
        for reason, data in [('M block', raw[:end] + raw[m:]), ('request count in M', replace_word(m + 24, (1 << 64) - 1)),
                             *(('threshold', linux_file(threshold=n)) for n in (0, 1, 400000, (1 << 64) - 1)),
                             ('threshold', linux_file(stop=(4, 14), threshold=200001)),
                             ('threshold', linux_file(gaps=((0, 199999),))),
                             ('overlaps', linux_file(gaps=((200000, 200000),))),
                             ('overlaps', linux_file(gaps=((200000, 100000),))),
                             ('overlaps', linux_file(gaps=((80000, 280000), (260000, 460000)))),
                             ('overlaps', linux_file(gaps=((600000, 800000), (80000, 280000)))),
                             ('full time', replace_word(x + 8, t - 1)), ('full time', replace_word(x + 8, t + 1)),
                             ('order', replace_word(x + 3 * 8, 1)), ('order', replace_word(x + 3 * 64 + 3 * 8, 1)),
                             ('order', replace_word(s, (-37 * 20000 & 0xffffffff) | 3 << 32 | 75 << 48)),
                             ('order', replace_word(r, (-21 * 20000 & 0xffffffff) | send)),
                             ('freeing', linux_file(freeing=(14, 39), stop=(4, 14))),
                             ('freeing', linux_file(freeing=(14, 13), stop=(4, 14)))]:
            with self.subTest(reason=reason):
                done, table, rows = run_program(self.program, data, 0, self.path)
                self.assertEqual(done.returncode, INVALID, done.stderr)
                self.assertIn(reason, done.stderr)
                self.assertFalse(table.exists() or rows.exists())

    def test_linux_stop_in_turn(self) -> None:
        # 26..36 in A's turn hides 4 of the receive, TIMER, 1 of A and the other thread including NET_RX.
        # Four units remain to share. A sees 1 earlier and 3 by interrupt. Only IRQ 23..25 and RCU preempt it.
        done, table, rows = run_program(self.program, linux_file(stop=(26, 36)), 0, self.path)
        self.assertEqual(done.returncode, 0, done.stderr)
        with table.open() as f, rows.open() as g:
            values = {r[0]: r[1] for r in csv.reader(f)}
            a = list(csv.DictReader(g))[1]
        self.assertEqual(values['check.machine_stops'], '1')
        self.assertAlmostEqual(float(values['share.preemption.machine_stopped']), 40 / 8290, places=6)
        self.assertEqual([float(a[k]) for k in (*PARTS, 'queueing.interrupt')],
                         [20000*t for t in [6, 9, 1, 0, 0, 0, 0, 2, 4, 0, 0, 3, 10, 3]])
        done, _, rows = run_program(self.program, linux_file(stop=(20, 30)), 0, self.path)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(float(list(csv.DictReader(rows.read_text().splitlines()))[1]['queueing.interrupt']), 0)

    def test_linux_held_until_next_mark(self) -> None:
        # C writes at 47. An ACK before G starts at 48 releases C. Dating C's write at G would miss the hold.
        table, rows = self.rows(linux_file(early_ack=True), 0)
        self.assertEqual(table['check.answers_held'], '1')
        self.assertEqual([int(rows[3][k]) - (8 << 40) for k in ('work_end', 'admitted', 'handed_over')], [t * 20000 for t in (47, 47, 48)])

    def test_linux_last_write(self) -> None:
        _, rows = self.rows(linux_file(blocked=True), 0)
        self.assertEqual(rows[-1]['admitted'], rows[-1]['handed_over'])
        self.assertEqual(int(rows[-1]['handed_over']), (8 << 40) + 50005 * 20000)

    def test_linux_refusals(self) -> None:
        raw = linux_file()
        p = raw.index(struct.pack('<II', ord('P'), 24)) + 8
        before = struct.unpack_from('<Q', raw, p)[0]
        m = raw.index(struct.pack('<II', ord('M'), M_BYTES))
        end = m + 8 + M_BYTES
        c = end + 8
        ring = c + (51 + 7*32)*8
        damaged = bytearray(raw)
        t = raw.index(b'T\0\0\0' + struct.pack('<I', 24 * struct.unpack_from('<Q', raw, c + 32)[0]))
        size = struct.unpack_from('<I', raw, t+4)[0]
        rx = [i for i in range(t+8, t+8+size, 24) if raw[i+17] & 8]
        removed = rx[499::500]
        for offset in (c+4*8, c+35*8):
            struct.pack_into('<Q', damaged, offset, size//24 - len(removed))
        struct.pack_into('<I', damaged, t+4, size - 24*len(removed))
        for i in reversed(removed):
            del damaged[i:i+24]
        done, _, _ = run_program(self.program, bytes(damaged), 0, self.path)
        self.assertEqual(done.returncode, INVALID, done.stderr)
        self.assertEqual(len(done.stderr.splitlines()), 1)
        self.assertIn(f'TIMER 9/9 NET_TX 0/0 NET_RX {len(rx)+9-len(removed)}/{len(rx)+9}', done.stderr)
        self.assertIn('RCU 5/5', done.stderr)
        # Change one comparison at a time, leaving the presence bits and piece count intact.
        def fewer(delta: int) -> bytes:
            source = 1 | 1 << 11 | 1 << 9 | 97 << 18 | 16 << 25
            return raw.replace(struct.pack('<I', source), struct.pack('<I', source - delta), 1)
        def flip(offset: int) -> bytes:
            return raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset+1:]
        self.check_linux_refused(raw.replace(struct.pack('<QQ', 0x4508, 7), struct.pack('<QQ', 0x4508, 6)))
        self.check_linux_refused(flip(c + 27*8 + 4))  # no probes, even though there are no reschedule pieces
        for reason, data in [('incomplete', raw[:-8]), ('incomplete', raw + b'x'), ('incomplete', raw[:m] + raw[end:]),
                             ('P block', raw[:p-4] + struct.pack('<I', 48) + bytes(24) + raw[p:]),
                             ('clock pair 0 is 11000 ns wide', raw[:p+16] + struct.pack('<Q', before + 22000) + raw[p+24:]),
                             ('incomplete W', flip(m+104)), ('TIMER 8/9', fewer(1 << 18)),
                             ('NET_RX 1011/1013', fewer(20 << 18)), ('softirqs 1025/1027', fewer(2 << 25)),
                             ('incomplete', raw[8 + int.from_bytes(raw[4:8], 'little'):]),
                             ('recursion', linux_file(missed=1)), ('interrupt', linux_file(irq_off=5)),
                             ('TCPAutoCorking', linux_file(cork=4)), ('0.1 %', linux_file(fillers=994)),
                             ('around p99', linux_file(slow=12)),
                             # The old splitter omitted B. Keep 1,000 requests so the merged frame still passes.
                             ('1 segments arrived out of order', linux_file(reordered=True, fillers=996)),
                             *((name, linux_file(drop=name)) for name in ('TCPBacklogDrop', 'TCPRcvQDrop', 'TCPOFODrop',
                                                                         'PruneCalled', 'RcvPruned', 'OfoPruned')),
                             ('incomplete F', flip(ring)), ('incomplete F', flip(ring + 16*8)),
                             ('programs wrote', flip(c + 4*8)), ('programs wrote', flip(c + 35*8)),
                             ('lost 1 pieces', flip(c + 5*8)), ('incomplete F', flip(ring + 9*8)),
                             *(('incomplete', flip(m+i)) for i in range(32, 96, 8))]:
            with self.subTest(reason=reason):
                done, table, rows = run_program(self.program, data, 0, self.path)
                self.assertEqual(done.returncode, INVALID, done.stderr)
                self.assertIn(reason, done.stderr)
                self.assertFalse(table.exists() or rows.exists())

    def check_linux_parts(self, row: dict[str, str], expected: list[int]) -> None:
        parts = [float(row[k]) for k in (*PARTS, 'queueing.interrupt')]
        self.assertEqual(parts, expected)
        self.assertEqual(sum(parts), int(row['handed_over']) - int(row['arrival']))

    def test_linux_syn_only_receive(self) -> None:
        for admission, held in [('full', False), ('short', True)]:
            with self.subTest(admission=admission):
                def capture(words: int) -> bytes:
                    return linux_file(admission=admission, cork=1 + held, gro=False, syn_words=words)
                # Both a pure ACK and a SYN-only NET_RX count as system work. The 4,000
                # cycles either interrupt H's own turn or release H after a short send.
                control, expected = self.rows(capture(0), 0)
                table, rows = self.rows(capture(3), 0)
                h = rows[5]
                self.check_linux_parts(h, [40000, 60000 if held else 36000, 400000, 0, 5000 if held else 0,
                                           0, 0, 44000, 40000, 0, 0, 140000, 0, 0])
                self.assertEqual(int(h['handed_over']) - int(h['admitted']), 9000 if held else 0)
                self.assertEqual((rows[6]['fd'], rows[6]['end']), ('6', '27'))
                self.assertEqual(rows, expected)
                self.assertEqual(int(table['check.rounds']), int(control['check.rounds']) + 1)
                # A receive cannot split a three-word slot assignment.
                self.check_linux_refused(capture(2))

    def test_linux_receive_across_send(self) -> None:
        # C's held write cuts G,H's receive after 40,000 cycles. Its final 200 cycles release C.
        # Both sides count exactly once, half for G (earlier) and half for H (interrupt).
        table, rows = self.rows(linux_file(gro=False, receive='held'), 0)
        self.assertEqual(table['check.answers_held'], '1')
        c = rows[3]
        self.assertEqual(int(c['handed_over']) - int(c['admitted']), 200)
        self.check_linux_parts(c, [80000, 20000, 320100, 0, 0, 0, 0, 40000, 0, 0, 0, 140000, 0, 20100])
        # At B's immediate send only the prefix is in its life. Both G and H came after B.
        table, rows = self.rows(linux_file(gro=False, receive='immediate', cork=0), 0)
        self.assertEqual(table['check.answers_held'], '0')
        b = rows[2]
        self.assertEqual(b['handed_over'], b['admitted'])
        self.check_linux_parts(b, [20000*t for t in [4, 1, 0, 15, 0, 0, 0, 4, 5, 0, 0, 7, 0, 8]])

    def test_linux_receive_across_stop(self) -> None:
        # G arrives just before C inside the stop. B,C's receive either ended at 27 or resumes
        # at 28 for two units. Only that second fragment can delay G, all for C by interrupt.
        for receive, stop, g, c in [
                ('tail', (27, 37), [0.5, 2, 6, 6.5, 0, 0, 0, 0, 2, 0, 0, 0, 9, 0],
                 [0, 3, 6.5, 0, 7, 0, 0, 2, 0, 0, 6, 0, 8, 0.5]),
                ('middle', (18, 28), [0.5, 2, 7, 6.5, 0, 0, 0, 2, 2, 0, 0, 4, 2, 2],
                 [2, 3, 7.5, 0, 7, 0, 0, 4, 0, 0, 6, 4, 1, 0.5])]:
            with self.subTest(receive=receive):
                # A's S at 12 splits the reader gap at 7..17. The second gap lies entirely
                # between that S and the send at 38, so all 100 us must survive as a stop.
                table, rows = self.rows(linux_file(gro=False, receive=receive, stop=stop), 0)
                mixed = linux_file(gro=False, receive=receive, stop=stop, gaps=((7*20000, 17*20000),))
                self.assertEqual(self.rows(mixed, 0), (table, rows))
                self.assertEqual(table['requests'], '1000')
                self.assertEqual(table['check.machine_stops'], '1')
                self.assertEqual(table['check.machine_stop_threshold_ns'], '100000')
                self.assertEqual(float(rows[1]['preemption.machine_stopped']), 200000)
                self.assertEqual(table['check.requests_that_arrived_during_a_round'], '2' if receive == 'middle' else '0')
                self.check_linux_parts(rows[4], [int(20000*t) for t in g])
                self.check_linux_parts(rows[3], [int(20000*t) for t in c])

    def test_ntcp_receive_across_stop_with_ack(self) -> None:
        # Ten units per frame. Before the second arrival, the first frame and ACK share the
        # ten units already spent. The second turn waits for five more of each, then runs.
        r = by_hand([60000, 130000], [160000, 170000], [(0, 0, 0), (100000, 2, 0), (180000, 0, 1)], [(110000, 140000)])
        r.r[1][2] = r.counters[3][1] = 3  # one more frame, without an F entry
        _, rows = self.rows(r, 0)
        for row, expected in zip(rows, [[10, 10, 0, 10, 10, 10, 0, 0, 40, 0, 0, 0, 30],
                                        [10, 10, 15, 0, 0, 5, 0, 0, 0, 0, 0, 0, 10]], strict=True):
            parts = [float(row[k]) for k in PARTS]
            self.assertEqual(parts, [1000*t for t in expected])
            self.assertEqual(sum(parts), int(row['handed_over']) - int(row['arrival']))

    def test_a_stop_until_the_end_of_a_round(self) -> None:
        """What the round did was before the arrivals, so it is in nobody's life. If it goes on for 1 ns behind the stop, that
        ns is all that changes."""
        for short_by in (1, 0):
            with self.subTest(short_by):
                table, rows = self.rows(stop_until_a_rounds_end(short_by), 0)
                self.assertEqual(len(rows), 64)
                for i, row in enumerate(rows):
                    by_hand = dict.fromkeys(PARTS, 0) | {
                        "preemption.machine_stopped": 1_164_000 - (264_000 + 1000 * i),
                        "queueing.earlier_requests": 2000 * i,  # the turns before its own
                        "execution.own_turn": 2000,
                        "queueing.batching.answer_waits": 1_292_000 - (1_164_000 + 2000 * (i + 1))}
                    self.assertEqual(sum(by_hand.values()), 1_292_000 - (264_000 + 1000 * i))
                    for part, ns in by_hand.items():
                        self.assertAlmostEqual(float(row[part]), ns, delta=short_by, msg=f"request {i}: {part}")
                # Sums over the 64, in us: 63,776 in all, 55,584 stopped, 4,032 for earlier ones, 4,032 until the flush, 128 own.
                self.assertAlmostEqual(float(table["share.preemption.machine_stopped"]), 55_584 / 63_776, places=5)
                self.assertAlmostEqual(float(table["share.queueing"]), 8_064 / 63_776, places=5)
                self.assertAlmostEqual(float(table["share.execution"]), 128 / 63_776, places=5)

    def test_pieces_of_every_kind_by_hand(self) -> None:
        """Two requests arrive at 60 and 62 us. A round from 100 us takes both, their turns begin at 140 and 150 us, and at
        180 us both answers leave."""
        us = 1000
        record = by_hand([60 * us, 62 * us], [140 * us, 150 * us], [(0, 0, 0), (100 * us, 2, 0), (180 * us, 0, 1)])
        pieces = [(-25 * us, -22 * us, 1), (-30 * us, 20 * us, 5),  # an idle CPU over the window's begin, with an interrupt before it
                  (50 * us, 65 * us, 1),  # over both arrivals
                  (110 * us, 120 * us, 1),  # in the round
                  (142 * us, 145 * us, 1),  # in the first turn
                  (154 * us, 155 * us, 1), (152 * us, 157 * us, 3),  # in the second one: an interrupt inside softirqs,
                  (163 * us, 164 * us, 1), (160 * us, 165 * us, 2), (165 * us, 168 * us, 2),  # and inside the first of two threads,
                  (175 * us, 180 * us + 800, 1),  # and one over the hand-over, 0.8 us too long: 0.4 us of it the clocks' error
                  (1990 * us, 2010 * us, 2)]  # goes on behind the window's end; the loader writes it
        first = {"preemption.cpu_taken": 5 + 10 + 3 + (5 + 8 + 5), "sync.poll": 35, "execution.receive": 15,
                 "queueing.batching.later_requests": 15, "execution.own_turn": 7, "queueing.batching.answer_waits": 12}
        second = {"preemption.cpu_taken": 3 + 10 + 3 + (5 + 8 + 5), "sync.poll": 35, "execution.receive": 15,
                  "queueing.earlier_requests": 15 + 7, "execution.own_turn": 12}
        self.assertEqual((sum(first.values()), sum(second.values())), (180 - 60, 180 - 62))
        for ppm in (0, 50):  # 50: 2 us in the 40 ms since the loader's first clock triple
            def ns(t: int) -> int:
                return 10**15 + t + round(t * ppm / 10**6)
            loader = Loader([(ns(a), ns(b), kind) for a, b, kind in pieces],
                            [(record.header["start"] + t - 400, ns(t), record.header["start"] + t + 400) for t in (-40_000 * us, 10_000 * us, 60_000 * us)],
                            ns(-39_000 * us), ns(2010 * us), running=99)
            with self.subTest(ppm=ppm):
                table, rows = self.rows(record, 0, loader.to_bytes())
                for row, by_hand_us in zip(rows, (first, second), strict=True):
                    for part, value in (dict.fromkeys(PARTS, 0) | by_hand_us).items():
                        self.assertAlmostEqual(float(row[part]), value * us, delta=2, msg=part)
                self.assertAlmostEqual(float(table["share.preemption"]), (36 + 34) / 238, places=4)
                self.assertAlmostEqual(float(table["check.taken_idle_ns"]), 20 * us, delta=1)
                self.assertEqual([table[f"check.taken_{n}"] for n in ("interrupts", "softirq_pieces", "switches", "clock_pair_half_width_max_ns")],
                                 ["6", "1", "2", "400"])
                loader.clocks = [(before + 380, at, after - 380) for before, at, after in loader.clocks]
                done, _, _ = run_program(self.program, record, 0, self.path, taken=loader.to_bytes())
                self.assertEqual(done.returncode, INVALID)
                self.assertIn("in which its CPU is said to be taken", done.stderr)

    def check_marks(self, streams: list[tuple[int, list[tuple[str, int, int, int]], list[int]]], exact: bool) -> int:
        """One request per octet. Times are entry numbers starting at 1, zero means unknown."""
        r = by_hand([], [], [(0, 0, 0), (100000, 0, 0), (1900000, 0, 1)])
        frames, truth = 0, {}
        def seq(pos: int) -> int:
            return (0xfffffffc + pos) & 0xffffffff
        for fd, (early, entries, times) in enumerate(streams, 3):
            if early < 0:  # just accepted
                r.x.append([5, fd | fd << 16, r.header["start"] + 1, 500, 0, 1, seq(0) | seq(0) << 32, 0, seq(-early)])
            else:
                r.conn_start.append([fd, fd, seq(0), seq(0), 0, 0, seq(early)])
            at = 0
            for i, (kind, a, b, after) in enumerate(entries, 1):
                stamp = fd * 100 + i + 5  # card clock is 5 ahead
                if kind == 'X':
                    r.f.extend([0xffff << 32, seq(a) | fd << 32 | 1 << 52, 0])
                    continue
                frames += 1
                if kind == 'S':
                    r.f.append(stamp | fd << 32 | (b - a) << 48)
                else:
                    r.f.extend([stamp | 0xffff << 32 | (b - a) << 48,
                                seq(a) | fd << 32 | (a == at) << 48 | 'ANP'.index(kind) << 50, seq(after)])
                at = after
            r.conn_end.append([fd, fd, seq(0), seq(at), len(times), len(times), seq(at)])
            for end, time in enumerate(times, 1):
                r.s.append([r.header["start"] + 200000 + len(r.s), fd, 0, end, 0])
                truth[fd, end] = time
        r.r[1][2] = frames
        r.r[2][1] += len(r.f)
        r.header["place_end"] += len(r.f)
        r.counters[0][1] = r.counters[3][1] = frames
        r.counters[4][1] = len(r.s)
        table, rows = self.rows(r, None)
        got = {(int(row['fd']), int(row['end'])): int(row['arrival']) - r.header['start'] - int(row['fd']) * 100 for row in rows}
        unknown = int(table['check.requests_left_out_octets_without_a_stamp'])
        self.assertEqual(unknown + len(got), len(truth))
        for key in (truth if exact else got):
            self.assertEqual(got.get(key, 0), truth[key], (key, streams[key[0] - 3]))
        return unknown

    def test_arrival_marks_by_hand(self) -> None:
        # (early_end, [(All/Nothing/Part/Short/prune X, begin, end, next)], first kept entry per octet)
        self.check_marks([
            (0, [('A', 2, 4, 0), ('A', 0, 5, 5)], [2, 2, 1, 1, 2]),
            (0, [('P', 0, 4, 2), ('A', 0, 4, 4)], [1, 1, 2, 2]),
            (0, [('P', 2, 4, 0), ('A', 0, 4, 4)], [2, 2, 0, 0]),
            (0, [('P', 0, 2, 0), ('A', 0, 3, 3)], [0, 0, 2]),
            (0, [('N', 2, 4, 0), ('A', 0, 4, 4)], [2, 2, 2, 2]),
            (0, [('A', 1, 4, 0), ('X', 2, 0, 0), ('A', 2, 4, 0), ('A', 0, 1, 4)], [4, 1, 3, 3]),
            (0, [('A', 2, 4, 0), ('P', 1, 5, 0), ('X', 1, 0, 0), ('A', 0, 5, 5)], [4, 0, 4, 4, 0]),
            (0, [('A', 2, 4, 0), ('N', 1, 2, 4)], [0, 0, 1, 1]),
            (4, [('X', 1, 0, 0), ('A', 1, 4, 0), ('A', 0, 5, 5)], [0, 0, 0, 0, 3]),
            (65537, [('X', 2, 0, 0), ('A', 0, 4, 4)], [0, 0, 0, 0]),  # over 16 bits and across wrap
            (-3, [('A', 0, 4, 4)], [0, 0, 0, 1]),
            (3, [('S', 0, 2, 2), ('A', 2, 4, 4)], [1, 1, 0, 2]),
            (0, [('A', 2, 4, 0), ('A', 0, 2, 5)], [2, 2, 1, 1]),  # FIN behind the gap
        ], exact=True)

    def test_random_arrival_marks(self) -> None:
        rng = random.Random(739)
        def receiver() -> tuple[int, list[tuple[str, int, int, int]], list[int]]:
            def delivery(a: int) -> int:
                p = rng.random()  # lost frames are sent again after the burst, reordered ones one frame late
                return a + (16 if p < .01 else 3 if p < .02 else 0)
            order = sorted(range(0, 16, 2), key=delivery)
            have, entries, at = [0] * 16, [], 0
            early = order.pop(0) + 2 if order[0] > 0 and rng.random() < .5 else 0
            if early:
                have[early - 2:early] = [-1, -1]  # received before the log
            for a, b in [(i, i + 2) for i in order] + [(0, 16)]:  # a final retransmission fills any holes
                if at == 16:
                    break
                short = a == at and not any(have[at:]) and rng.random() < .5
                if any(have[at:]) and rng.random() < .1:
                    cut = rng.choice([j for j in range(at, 16) if have[j]])
                    have[cut:] = [0] * (16 - cut)
                    entries.append(('X', cut, 0, 0))
                end = rng.randrange(a, b) if a > at and rng.random() < .2 else b
                for j in range(a, end):
                    have[j] = have[j] or len(entries) + 1
                while at < 16 and have[at]:
                    at += 1
                entries.append(('S' if short else 'N' if end == a else 'P' if end < b else 'A', a, b, at))
            self.assertNotIn(0, have)
            return early, entries, have
        unknown = sum(self.check_marks([receiver() for _ in range(500)], exact=False) for _ in range(200))
        print(f'100000 streams, 1% loss and 1% reordering, unknown {unknown}/1600000 ({unknown/1600000:.4%})')

    def test_repeated_octets_waiting_at_the_start(self) -> None:
        """Neither the retransmission nor the gap it waits behind supplies the missing arrival."""
        server = Server(counted_later())
        record = server.rec
        assert record is not None
        known = {(r["fd"], r["end"]) for r in server.truth()}
        late, rows = self.rows(record, server.unaligned())
        self.assertEqual({(int(r["fd"]), int(r["end"])) for r in rows}, known)
        self.assertGreater(server.seen_again, 100)
        self.assertEqual(int(late["check.requests_left_out_octets_without_a_stamp"]), server.without_stamp())
        record.header["count_from"] = record.header["start"]
        early, same = self.rows(record, server.unaligned())
        self.assertEqual(same, rows)
        self.assertEqual((early["requests"], early["check.requests_before_count_from"]), (str(len(rows)), "0"))
        self.assertNotEqual(early["p99_ns"], late["p99_ns"])
        scoped = {"check.requests_that_arrived_during_a_round", "check.requests_with_octets_missing_in_front",
                  "check.requests_whose_answer_waited_after_its_write"}
        self.assertEqual({k for k in early if k.startswith("check.") and early[k] != late[k]},
                         {"check.requests_before_count_from", "check.arrival_variance_over_mean_10us"} | scoped)
        for name in scoped:
            self.assertLess(int(late[name]), int(early[name]), name)
        self.assertEqual(late["check.requests_with_octets_missing_in_front"], "0")

    def test_an_octet_without_an_entry_costs_its_request_only(self) -> None:
        server = Server(lost_frame())
        assert server.rec is not None
        before = self.rows(server.rec, server.unaligned())[1]
        drop_early(server.rec)
        table, after = self.rows(server.rec, server.unaligned())
        self.assertEqual(table["check.requests_left_out_octets_without_a_stamp"], "1")
        self.assertEqual(len(after), len(before) - 1)
        kept = {(r["fd"], r["end"]): r for r in after}
        for r in before:
            if (r["fd"], r["end"]) in kept:  # nobody else's times move
                self.assertEqual([r[t] for t in TIMES], [kept[r["fd"], r["end"]][t] for t in TIMES])

    def test_the_kernels_counts(self) -> None:
        """Each row by its name, and no figure made of them."""
        names = [f"interrupt.{n}" for n in ("timer", "reschedule", "function_call", "tlb", "devices", "other")]
        names += [f"softirq.{n}" for n in ("hi", "timer", "net_tx", "net_rx", "block", "irq_poll", "tasklet", "sched", "hrtimer", "rcu")]
        names += ["involuntary_switch", "run_queue_wait_ns"]
        server = Server(not_recorded())
        assert server.rec is not None
        server.rec.readings[:18] = [[70, 71 + row] for row in range(18)]
        done, path, _ = run_program(self.program, server.rec, server.unaligned(), self.path)
        self.assertEqual(done.returncode, 0, done.stderr)
        with path.open() as f:
            table = {row[0]: row[1] for row in csv.reader(f) if row[0].startswith("kernel.")}
        self.assertEqual(table, {"kernel.server_cpu": "7", "kernel.server_thread": "4321",
                                 **{f"kernel.{name}": str(row + 1) for row, name in enumerate(names)},
                                 "kernel.thread_on_cpu_share_of_window": "0.970000"})

    def test_an_old_table_is_kept_and_named(self) -> None:
        server = Server(quiet())
        assert server.rec is not None
        (self.path / "old").write_bytes(server.rec.to_bytes())
        table = self.path / "old.csv"
        table.write_text("an older result")
        done = subprocess.run([self.program, "--unaligned", "0", str(self.path / "old"), str(table)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn("exists already", done.stderr)
        self.assertEqual(table.read_text(), "an older result")

    def test_without_client_count(self) -> None:
        server = Server(many_in_a_frame())
        assert server.rec is not None
        self.assertGreater(server.unaligned(), 0)
        for record, found, served in [(server.rec, server.unaligned(), len(server.rec.s)), (linux_file(), 0, 1005)]:
            with self.subTest(served=served):
                done, table, _ = run_program(self.program, record, None, self.path)
                self.assertEqual(done.returncode, 0, done.stderr)
                with table.open() as f:
                    values = {row[0]: row[1] for row in csv.reader(f)}
                self.assertEqual(values["check.requests_served"], str(served))
                self.assertEqual(values["check.requests_not_ending_with_a_frame"], str(found))
                self.assertEqual(values["check.requests_not_ending_with_a_frame_expected"], "not_given")

    def test_unaligned_requires_its_argument(self) -> None:
        done = subprocess.run([self.program, "a", "b", "--unaligned"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn("--unaligned", done.stderr)


class DefinitionTest(unittest.TestCase):
    def test_the_header_for_c_says_the_same(self) -> None:
        """The recorder and the program share latency_record.rs; C and C++ write by latency_record.h."""
        directory = Path(os.environ.get("STACKBENCH_LATENCY_RECORD") or TESTS_ROOT.parent / "deps" / "latency-record")
        rust = dict(re.findall(r"^pub const (\w+): \w+ = (?:Field\()?([\d, ]+)\)?;", (directory / "latency_record.rs").read_text(), re.M))
        header = re.findall(r"^#define SBL_(\w+) (.*)$", (directory / "latency_record.h").read_text(), re.M)
        self.assertTrue(header)
        self.assertLessEqual({'VERSION', 'LINUX_VERSION', 'S_TSC', 'S_FD', 'S_KEPT', 'S_EXT', 'S_END', 'S_HIGH', 'S_LEFT',
                              'S_FLUSHES', 'R_TSC', 'R_SEND_FD', 'R_SEND_COUNT', 'R_SEND_MORE', 'R_SEND', 'R_ADMISSION'},
                             dict(header).keys())
        for name, numbers in header:
            with self.subTest(name):
                self.assertEqual(numbers, rust.get(name))


    def test_the_loaders_header_says_the_same(self) -> None:
        """The program's numbers of stackbench-linux-record's file, as the compiler lays out linux_record.h."""
        fields = {"L_TAG": "lr_block, tag", "L_BYTES": "lr_block, bytes", "L_BEGIN": "lr_taken, begin", "L_END": "lr_taken, end",
                  "PAIR_BEFORE": "lr_clock, tsc_before", "PAIR_CARD": "lr_clock, ns", "PAIR_AFTER": "lr_clock, tsc_after",
                  "L_STOP_THRESHOLD": "lr_marks, stop_threshold"}
        fields |= {f"L_{name}": f"lr_counters, {member}" for name, member in (
            ("TID", "tid"), ("CPU", "server_cpu"), ("PORT", "port"), ("FROM", "begin"), ("TO", "end"), ("WRITTEN", "cpu.head"),
            ("LOST", "cpu.lost"), ("RUNNING", "cpu.running"), ("UNMATCHED", "cpu.unmatched"), ("TOO_DEEP", "cpu.too_deep"),
            ("RESCHEDULE_TRACED", "cpu.reschedule_traced"), ("READ", "cpu.tail"))}
        numbers = {"L_PIECE_WORDS": "sizeof(struct lr_taken) / 8", "L_COUNTERS_WORDS": "sizeof(struct lr_counters) / 8",
                   "L_MARKS_WORDS": "sizeof(struct lr_marks) / 8", "L_RING_WORDS": "sizeof(struct lr_ring) / 8",
                   "L_REPEATS_AT": "offsetof(struct lr_counters, cpu.repeats) / 8",
                   "L_FRAMES_AT": "offsetof(struct lr_counters, rings) / 8", "L_INTERRUPT": "LR_IRQ", "L_THREAD": "LR_THREAD",
                   "L_SOFTIRQ": "LR_SOFTIRQ", "L_RESCHED": "LR_RESCHED", "L_IDLE": "LR_IDLE"}
        lines = [f'printf("{name} %zu, %zu, %zu\\n", offsetof(struct {of}) / 8, offsetof(struct {of}) % 8 * 8, 8 * sizeof(((struct '
                 f'{of.split(", ")[0]} *)0)->{of.split(", ")[1]}));' for name, of in fields.items()]
        lines += [f'printf("{name} %zu\\n", (size_t)({value}));' for name, value in numbers.items()]
        lines += ['printf("L_KIND %zu, 0, 8\\n", offsetof(struct lr_taken, source) / 8);']  # the header's comment: bits 0-7
        cc = shutil.which("cc") or shutil.which("gcc")
        assert cc, "a C compiler is required to lay out linux_record.h"
        with tempfile.TemporaryDirectory() as d:
            source = '#include <stddef.h>\n#include <stdio.h>\n#include "linux_record.h"\nint main(void)\n{\n' + "\n".join(lines) + "\n}\n"
            subprocess.run([cc, "-Wall", "-Werror", f"-I{TESTS_ROOT.parent / 'launch' / 'record'}", "-x", "c", "-", "-o", f"{d}/layout"],
                           input=source, text=True, check=True)
            layout = subprocess.run([f"{d}/layout"], capture_output=True, text=True, check=True).stdout
        directory = Path(os.environ.get("STACKBENCH_LATENCY_RECORD") or TESTS_ROOT.parent / "deps" / "latency-record")
        rust = (TESTS_ROOT.parent / "launch" / "record" / "stackbench_latency_split.rs").read_text() + (directory / "latency_record.rs").read_text()
        ours = dict(re.findall(r"^(?:pub )?const (L_\w+|PAIR_(?:BEFORE|CARD|AFTER)): \w+ = (?:Field\()?([\d, ]+)\)?;", rust, re.M))
        self.assertEqual(ours, dict(line.split(" ", 1) for line in layout.splitlines()))


# --- damaged records ---

def without_words(rec: Record, gone: set[int]) -> None:
    """Takes words out of F as if they had never been written: the places in R and X follow."""
    start = rec.header["place_start"]
    before = [0]
    for i in range(len(rec.f)):
        before.append(before[-1] + (i in gone))
    for w in rec.r:
        w[1] -= before[w[1] - start]
    for x in rec.x:
        x[3] -= before[x[3] - start]
    rec.header["place_end"] -= before[-1]
    rec.f = [w for i, w in enumerate(rec.f) if i not in gone]


def without_requests(rec: Record, gone: set[int]) -> None:
    before = [0]
    for i in range(len(rec.s)):
        before.append(before[-1] + (i in gone))
    for x in rec.x:
        x[4] -= before[x[4]]
    rec.s = [w for i, w in enumerate(rec.s) if i not in gone]


def count_down(rec: Record, counter: int, by: int) -> None:
    rec.counters[counter][1] -= by


def damaged() -> dict[str, tuple[str, Callable[[Record], object], str]]:
    """name: (record, damage, words of the reason)."""
    def lost(i: int) -> Callable[[Record], object]:
        return lambda r: r.lost.__setitem__(i, 1)

    def counter(i: int, share: float) -> Callable[[Record], object]:
        return lambda r: r.counters[i].__setitem__(1, r.counters[i][1] + max(1, round(share * (r.counters[i][1] - r.counters[i][0]))))

    def frames_not_logged(r: Record) -> None:
        gone = set(range(50, len(r.f), 100))
        without_words(r, gone)

    def accept_place_forgotten(r: Record) -> None:
        """Frames whose connection has another one in the same round: their requests then fall to that one, and only the
        number of requests that end inside a frame tells. ntcp's own count doesn't know them either."""
        gone: set[int] = set()
        at = 0
        for w, following in zip(r.r, r.r[1:]):
            words = following[1] - w[1]
            slots = [x >> 32 & 0xFFFF for x in r.f[at:at + words]]
            for i, slot in enumerate(slots):
                if slot in slots[i + 1:] and slot not in slots[:i]:
                    # The next frame must cover both lengths to hide the gap from the position checks.
                    r.f[at + slots.index(slot, i + 1)] += r.f[at + i] & (0xFFFF << 48)
                    gone.add(at + i)
            at += words
        assert len(gone) > 10
        without_words(r, gone)
        count_down(r, 0, len(gone))

    def last_frame_not_logged(r: Record) -> None:
        without_words(r, {len(r.f) - 1})
        count_down(r, 0, 1)

    def requests_not_logged(r: Record) -> None:
        without_requests(r, set(range(50, len(r.s), 100)))

    def last_request_not_logged(r: Record) -> None:
        without_requests(r, {len(r.s) - 1})
        count_down(r, 4, 1)

    def whole_turn_of_16_bits(r: Record) -> None:
        """65,536 octets of one connection in neither log: every later request would get a frame 256 requests off."""
        slot, fd = r.conn_start[0][1], r.conn_start[0][0]
        f = [i for i, w in enumerate(r.f) if w >> 32 & 0xFFFF == slot][100:356]
        s = [i for i, w in enumerate(r.s) if w[1] == fd][100:356]
        assert len(f) == len(s) == 256
        without_words(r, set(f))
        without_requests(r, set(s))
        count_down(r, 0, 256)
        count_down(r, 4, 256)

    def round_not_logged(r: Record) -> None:
        i = next(i for i, w in enumerate(r.r) if i > 20 and w[2] > 3)
        del r.r[i]
        for x in r.x:
            x[5] -= x[5] > i

    def stopped_early(r: Record) -> None:
        """The recorder ended in a turn, 1 ms before the window did, and every count and table agrees with it."""
        r.header["end"] += MS
        r.reading_times[1] += MS
        r.readings[18][1] += 1_000_000
        for p in range(3):
            r.pairs.append([v + (r.pairs[-1][0] - r.pairs[-2][0] if k != 1 else CARD_HZ // 1000) for k, v in enumerate(r.pairs[-1])])
        while r.r[-1][2] == 0:
            r.r.pop()

    def clock_jumps(r: Record) -> None:
        for p in r.pairs[len(r.pairs) // 2:]:
            p[1] += CARD_HZ // 1_000_000

    def twice_in_order_long(r: Record) -> None:
        i = next(i for i, w in enumerate(r.f) if i > 200 and w >> 32 & 0xFFFF == 0xFFFF and r.f[i + 1] >> 48 & 1)
        r.f[i + 1] = r.f[i + 1] & ~0xFFFFFFFF | ((r.f[i + 1] & 0xFFFFFFFF) - (r.f[i] >> 48)) & 0xFFFFFFFF

    def old_clock_rule(r: Record) -> None:
        """A turn without a read behind a round: the mark writes the port's last clock value, the round's start."""
        times = {w[0] for w in r.r}
        for i, w in enumerate(r.s):
            before = max((t for t in times if t < w[0]), default=None)
            if before and i > 50 and before > r.s[i - 1][0]:
                w[0] = before
                return
        raise AssertionError("no such turn")

    def late_stamp(r: Record) -> None:
        r.f[300] = r.f[300] & ~0xFFFFFFFF | (r.f[300] + 100 * CARD_HZ // 1_000_000) & 0xFFFFFFFF

    def fewer_frames_than_data(r: Record) -> None:
        i = next(i for i, w in enumerate(r.r) if i > 20 and w[2] == 1 and r.r[i + 1][1] - w[1] == 1)
        r.r[i][2] = 0

    def change(section: str, i: int, field: int, by: int) -> Callable[[Record], object]:
        return lambda r: getattr(r, section)[i].__setitem__(field, getattr(r, section)[i][field] + by)

    def header(**values: int) -> Callable[[Record], object]:
        return lambda r: r.header.update(values)

    def miscounted(stream: int, step: int) -> Callable[[Record], object]:
        return lambda r: r.miscounted[stream].__setitem__(step, 1)

    def read_at(i: int, by: int) -> Callable[[Record], object]:
        return lambda r: r.reading_times.__setitem__(i, r.header[("start", "end")[i]] + by)

    def count_goes_back(row: int) -> Callable[[Record], object]:
        return lambda r: r.readings.__setitem__(row, [5, 4])

    def another_thread(r: Record) -> None:
        r.readings[18][1] = r.readings[18][0] + round((r.header["end"] - r.header["start"]) * NS * 0.79)

    def at_a_closing(field: int) -> Callable[[Record], object]:
        return lambda r: next(x for x in r.x if x[0] == 6).__setitem__(field, 1 << 32)

    def held_answers(r: Record) -> list[int]:
        return [i for i, w in enumerate(r.f) if w >> 32 & 0xFFFF == 0xFFFF and r.f[i + 1] >> 49 & 1]

    def held_in_order(r: Record) -> None:
        r.f[held_answers(r)[5] + 1] |= 1 << 48

    def flushes_until(share: float) -> Callable[[Record], object]:
        """From some entry on ntcp's count stands still."""
        def damage(r: Record) -> None:
            entries = sorted([(w[0], w, 2) for w in r.s] + [(w[0], w, 3) for w in r.r], key=lambda e: e[0])
            _, last, field = entries[round(share * (len(entries) - 1))]
            for _, w, i in entries:
                w[i] = min(w[i], last[field])
        return damage

    def window_from_zero(r: Record) -> None:
        r.header["start"] = r.reading_times[0] = 0
        r.readings[18][1] = r.readings[18][0] + round(r.header["end"] * NS)

    def wider_window(r: Record) -> None:
        del r.pairs[-3:]

    out: dict[str, tuple[str, Callable[[Record], object], str]] = {
        f"lost {name}": ("load", lost(i), "the recorder lost 1") for i, name in enumerate(("F", "S", "R", "X", "pairs", "stops", "T"))}
    out |= {
        "ntcp dropped an entry": ("load", counter(1, 0), "ntcp dropped"),
        "a frame without a stamp, counted": ("load", counter(2, 0), "had no stamp"),
        "frames against their counter": ("load", counter(0, 0.002), "frames with data in the file, but the counter"),
        "frames received against their counter": ("load", counter(3, 0.002), "frames received by rounds in the file"),
        "requests against their counter": ("load", counter(4, 0.002), "requests in the file, but the counter"),
        "1 % of the frames not logged": ("load", frames_not_logged, "but frames brought only"),
        "an accept place forgotten": ("backlog", accept_place_forgotten, "don't end where a frame ends"),
        "the last frame not logged": ("load", last_frame_not_logged, "ends at octet|at the window's end, ntcp says"),
        "1 % of the requests not logged": ("load", requests_not_logged, "at the window's end, the application says"),
        "the last request not logged": ("load", last_request_not_logged, "at the window's end, the application says"),
        "65,536 octets in neither log": ("even", whole_turn_of_16_bits, "at the window's end, ntcp says"),
        "ntcp's position at the end": ("load", change("conn_end", 3, 3, 1), "at the window's end, ntcp says"),
        "the application's position at the end": ("load", change("conn_end", 3, 5, 65536), "at the window's end, the application says"),
        "a connection too few at the end": ("load", lambda r: r.conn_end.pop(), "connections are open at the window's end"),
        "a round not logged": ("load", round_not_logged, "F has [0-9]+ with data for it|after the end of the round"),
        "a round with more data than frames": ("load", fewer_frames_than_data, "received nothing, but F|with data for it"),
        "a round at another place": ("load", lambda r: r.r[40].__setitem__(1, r.r[40][1] ^ 1 << 8), "another place of F|beyond the end|with data for it|after the end of the round"),
        "no answer ever left": ("load", flushes_until(0), "flushes came after the last entry"),
        "half of the flushes not told": ("load", flushes_until(0.5), "flushes came after the last entry"),
        "more flushes than counted": ("load", lambda r: r.counters[5].__setitem__(1, r.counters[5][0] + 3), "more than ntcp counted"),
        "a count of flushes that goes back": ("load", lambda r: r.s[70].__setitem__(2, r.s[69][2] - 1), "more than ntcp counted"),
        "the recorder stopped early": ("busy end", stopped_early, "don't add up to the window"),
        "the window begins before the first round": ("load", window_from_zero, "outside the window|clock pair|first|begin"),
        "the card's clock jumps by 1 us": ("load", clock_jumps, "clock jumps"),
        "a pair of 12 us": ("load", lambda r: r.pairs.__setitem__(4, [r.pairs[4][0] - 6 * US, r.pairs[4][1], r.pairs[4][2] + 6 * US]), "ns wide"),
        "pairs that end before the window": ("load", wider_window, "don't cover the window"),
        "another rate than the card's": ("load", header(card_hz=1_000_000_000), "clock runs at"),
        "1.5 s without a pair": ("idle", lambda r: r.pairs.__setitem__(slice(20, 50), []), "without a clock pair"),
        "a short frame with no data": ("load", lambda r: r.f.__setitem__(200, r.f[200] & 0xFFFFFFFFFFFF), "0 octets"),
        "octets twice in order, long entry": ("slow", twice_in_order_long, "accepted twice in order"),
        "the mark takes the round's time": ("backlog", old_clock_rule, "its mark took the round's time"),
        "an arrival behind its round": ("load", late_stamp, "after the end of the round that took it"),
        "times out of order": ("load", lambda r: r.s.__setitem__(slice(80, 82), [r.s[81], r.s[80]]), "aren't in order|has no octets|ends at octet"),
        "a stop in which the server ran": ("load", lambda r: r.stops.append((r.header["start"] + MS, r.header["start"] + 2 * MS)),
                                          "said to have stood still"),
        "an entry in the unused section": ("load", lambda r: r.unused.append((1, 2, 1)), "section CPU taken has entries"),
        "the unused flag": ("load", header(flags=7), "unknown flags 0x7"),
        "an unknown slot": ("load", lambda r: r.f.__setitem__(70, r.f[70] | 0x7000 << 32), "isn't open"),
        "the end of a round inside a call twice": ("backlog", lambda r: r.x.insert(0, list(next(x for x in r.x if x[0] == 2))),
                                                  "is the end of no round"),
        "a descriptor above 16,383": ("load", lambda r: r.conn_start[0].__setitem__(0, 1 << 14), "fd 16384, slot 1 doesn't fit"),
        "a request of an unopened descriptor": ("load", lambda r: r.s[50].__setitem__(1, 16383), "is of fd 16383, which isn't open"),
        "a round of more than 16,383 frames": ("load", lambda r: r.r[50].__setitem__(2, 1 << 14), "received 16384 frames"),
        "a turn with the program's own bit": ("over frames", lambda r: change("x", next(i for i, x in enumerate(r.x) if x[0] == 4), 1, 1 << 17)(r),
                                              "has unknown bits"),
        "an unknown rare entry": ("backlog", lambda r: r.x[0].__setitem__(0, 9), "unknown kind"),
        "a full time as on Linux": ("backlog", lambda r: r.x[0].__setitem__(0, 1), "unknown kind"),
        "a held answer without a write": ("held", hold_nobody, "fit no write|wrote twice"),
        "a count from before the window": ("load", lambda r: r.header.update(count_from=r.header["start"] - 1), "isn't in the window"),
        "a count from after the window": ("load", lambda r: r.header.update(count_from=r.header["end"] + 1), "isn't in the window"),
        "no count from anywhere": ("load", header(count_from=0), "counted from 0, which isn't in the window"),
        "a frame with more data than one can carry": ("even", header(max_data=255), "a frame in order ends 256 octets on"),
        "ntcp's position at the end, 2^32 on": ("load", change("conn_end", 3, 4, 1 << 32), "at the window's end, ntcp says"),
        "ntcp's position at a closing": ("openings", at_a_closing(7), "differ at its closing: frames"),
        "the application's position at a closing": ("openings", at_a_closing(8), "differ at its closing: requests"),
        "a held answer in order": ("held", held_in_order, "a held answer of fd [0-9]+ with a frame's fields"),
        "held answers counted as frames": ("held", lambda r: count_down(r, 0, -len(held_answers(r))),
                                           "frames with data in the file, but the counter"),
        "version 1": ("load", header(version=1), "version 1 with a header"),
        "version 2": ("load", header(version=2), "version 2 with a header"),
        "version 3": ("load", header(version=3), "version 3 with a header"),
        "version 5": ("load", header(version=5), "this program reads version 8"),
        "version 6": ("load", header(version=6), "this program reads version 8"),
        "no counts per stream": ("load", header(flags=4), "didn't fill in its counts"),
        "no kernel's counts": ("load", header(flags=2), "didn't fill in the kernel's counts"),
        "the first reading in the window": ("load", read_at(0, 1), "read inside the window"),
        "the second reading in the window": ("load", read_at(1, -1), "read inside the window"),
        "another thread's time": ("load", another_thread, "ran for 79.0 % of the window"),
    }
    out |= {f"{stream} {what}": ("load", miscounted(i, step), f" {stream} entries in the file, but")
            for i, stream in enumerate(("F", "S", "R", "X", "clock pair", "stop", "CPU taken"))
            for step, what in enumerate(("produced", "taken out", "on disk"))}
    out |= {f"the kernel's count {row} goes back": ("load", count_goes_back(row), f"the kernel's count {row} goes back")
            for row in range(19)}
    out |= {f"counter {i} goes back": ("load", lambda r, i=i: r.counters[i].reverse(), f"counter {i} goes back") for i in (0, 3, 4)}
    out["counter 5 goes back"] = ("load", lambda r: r.counters[5].reverse(), "more than ntcp counted")
    return out


def damaged_loader() -> dict[str, tuple[Callable[[Loader], object], str]]:
    """name: (damage of the loader's file, or the bytes that are left of it, words of the reason)."""
    def put(**values: int) -> Callable[[Loader], object]:
        return lambda w: [setattr(w, name, value) for name, value in values.items()] and None

    def piece(i: int, by: tuple[int, int, int]) -> Callable[[Loader], object]:
        return lambda w: w.pieces.__setitem__(i, tuple(a + b for a, b in zip(w.pieces[i], by)))

    counters = 8 + 8 * 8243
    return {
        "no counters": (lambda w: w.to_bytes()[:-counters], "doesn't end with its counters"),
        "empty": (lambda w: b"", "doesn't end with its counters"),
        "cut in the counters": (lambda w: w.to_bytes()[:-8], "tag 0x43 and 65944 bytes .* doesn't fit"),
        "four bytes behind the counters": (lambda w: w.to_bytes() + bytes(4), "doesn't end with its counters"),
        "a block behind the counters": (lambda w: w.to_bytes() + w.to_bytes()[:32], "tag 0x4b .* doesn't fit"),
        "an unknown tag": (lambda w: b"X" + w.to_bytes()[1:], "tag 0x58 and 24 bytes at byte 0, .* doesn't fit"),
        "a clock triple of 16 bytes": (lambda w: b"K\0\0\0\x10" + w.to_bytes()[5:], "tag 0x4b and 16 bytes at byte 0, .* doesn't fit"),
        "a piece of 16 bytes": (lambda w: b"T\0\0\0\x10" + w.to_bytes()[5:], "tag 0x54 and 16 bytes at byte 0, .* doesn't fit"),
        "another thread": (put(tid=4322), "watched thread 4322 on CPU 7, the recording is of thread 4321 on CPU 7"),
        "another CPU": (put(cpu=8), "watched thread 4321 on CPU 8, the recording is of thread 4321 on CPU 7"),
        "a port": (put(port=80), "frames to port 80"),
        "frames without a port": (put(frames=1), "counted frames, but had no port"),
        "begun in the window": (lambda w: setattr(w, "begin", w.begin + 1_100_000), "loader's file runs from"),
        "ended in the window": (lambda w: setattr(w, "end", w.end - 600_000), "loader's file runs from"),
        "a piece not written": (lambda w: w.pieces.pop() and put(written_off=1, read_off=1)(w), "pieces, but its programs wrote"),
        "a piece not read": (put(read_off=-1), "pieces, but its programs wrote"),
        "a last piece that the loader didn't add": (put(running=99, written_off=1, read_off=1), "and added 1"),
        "lost pieces": (put(lost=1), "lost 1 pieces"),
        "an interrupt in two others": (put(too_deep=1), "1 interrupts were in two others"),
        "two ends without a begin": (put(unmatched=2), "2 had no begin"),
        "an unknown kind": (piece(3, (0, 0, 5)), "piece 3 has the unknown kind 6"),
        "a piece that ends before it begins": (piece(3, (10**6, 0, 0)), "piece 3 of the loader ends before it begins"),
        "two clock triples": (lambda w: w.clocks.__delitem__(slice(2, 5)), "CLOCK_MONOTONIC: 2 clock pairs"),
        "clock triples that end in the window": (lambda w: w.clocks.__delitem__(slice(3, 5)), "CLOCK_MONOTONIC: the clock pairs don't cover"),
        "a clock that jumps": (lambda w: w.clocks.__setitem__(2, (w.clocks[2][0], w.clocks[2][1] + 1000, w.clocks[2][2])), "CLOCK_MONOTONIC jumps"),
        "an interrupt in which the server ran": (lambda w: w.pieces.append((w.begin + 2_000_000, w.begin + 3_000_000, 1)), "CPU is said to be taken"),
        "a sleep in which the server ran": (lambda w: w.pieces.append((w.begin + 2_000_000, w.begin + 3_000_000, 5)), "is said to have slept"),
    }


def hold_nobody(rec: Record) -> None:
    """A held answer names a connection that wrote nothing then."""
    i = next(i for i, w in enumerate(rec.f) if w >> 32 & 0xFFFF == 0xFFFF and rec.f[i + 1] >> 49 & 1)
    slots = [c[1] for c in rec.conn_start]
    near = {w >> 32 & 0xFFFF for w in rec.f[max(0, i - 40):i]}
    other = next(s for s in slots if s not in near)
    rec.f[i + 1] = rec.f[i + 1] & ~(0xFFFF << 32) | other << 32


def drop_early(rec: Record) -> None:
    """The entry of a frame that came early is missing; what filled the gap in front of it isn't."""
    i = next(i for i, w in enumerate(rec.f) if w >> 32 & 0xFFFF == 0xFFFF and not rec.f[i + 1] >> 48)
    without_words(rec, {i, i + 1, i + 2})


def even_octets() -> Setup:
    """256 octets a request, all on two connections."""
    rng = random.Random(30)
    frames, ends = steady(rng, 2, 400_000, 0, 5 * MS, lambda r: 256, 0)
    return Setup(spaced(frames), ends, 6 * MS)


def busy_end() -> Setup:
    """The window ends in a backlog."""
    s = load(31, rate=1_200_000, length=6 * MS)
    s.length = 3 * MS
    return s


RECORDS: dict[str, Callable[[], Setup]] = {
    "load": lambda: load(length=6 * MS), "idle": idle_seconds, "backlog": backlog, "slow": slow_path,
    "held": lambda: load(19, hold=0.2, length=4 * MS), "lost": lost_frame, "over frames": over_frames, "even": even_octets, "busy end": busy_end,
    "openings": openings}


class DamageTest(Program):
    servers: dict[str, Server] = {}

    def record(self, name: str) -> tuple[Record, int]:
        if name not in self.servers:
            self.servers[name] = Server(RECORDS[name]())
        server = self.servers[name]
        assert server.rec is not None
        return copy.deepcopy(server.rec), server.unaligned()

    def refused(self, record: Record | bytes, unaligned: int, reason: str, raw: bytes | None = None, taken: bytes | None = None) -> None:
        done, table, requests = run_program(self.program, record, unaligned, self.path, raw, taken)
        self.assertEqual(done.returncode, INVALID, done.stderr or "it was accepted")
        self.assertRegex(done.stderr, "INVALID FILE: .*(" + reason + ")")
        self.assertFalse(table.exists() or requests.exists(), "a table was written")

    def test_ntcp_poll_refusals(self) -> None:
        rounds = [(0, 0, 0), (100000, 1, 0), (180000, 0, 1)]
        hw = by_hand([60000], [140000], rounds)
        sw = by_hand([120000], [140000], rounds, software_poll=True)
        sw.pairs, hw.pairs = hw.pairs, []
        self.refused(hw, 0, '0 clock pairs')  # missing P alone must never select software mode
        self.refused(sw, 0, 'software_poll with card clock pairs')
        sw.pairs = []
        sw.header['card_hz'] = hw.header['card_hz']
        self.refused(sw, 0, "software_poll with a card's clock")
        sw.header['card_hz'] = 0
        sw.miscounted[4][0] = 1
        self.refused(sw, 0, '0 clock pair entries')
        sw.miscounted[4][0] = 0
        for delta, reason in [(1, 'arrived after the end of the round'), (1 << 31, 'ambiguous software_poll stamp')]:
            sw.f[0] = sw.f[0] & ~0xffffffff | (sw.s[0][0] + delta) & 0xffffffff
            self.refused(sw, 0, reason)

    def test_request_extensions(self) -> None:
        r = by_hand([60000], [140000], [(0, 0, 0), (100000, 1, 0), (180000, 0, 1)])
        raw = bytearray(r.to_bytes())
        at, count, width = struct.unpack_from('<QQI', raw, 256 + 24)
        self.assertEqual((count, width), (1, 8))
        word, = struct.unpack_from('<Q', raw, at)
        struct.pack_into('<Q', raw, at, word | 1 << 47)
        self.refused(bytes(raw), 0, 'truncated S extension')
        struct.pack_into('<Q', raw, at, word | 1 << 46)
        self.refused(bytes(raw), 0, 'S kept bit disagrees')
        r.s[0][4] = 3
        raw = bytearray(r.to_bytes())
        self.assertEqual(struct.unpack_from('<3Q', raw, 512 + 24), (2, 2, 2))
        self.assertEqual(struct.unpack_from('<2Q', raw, at), (word | 3 << 46, r.header['start'] >> 32 | 3 << 32))
        struct.pack_into('<Q', raw, at, word | 1 << 47)
        self.refused(bytes(raw), 0, 'S kept bit disagrees')
        struct.pack_into('<Q', raw, at + 8, r.header['start'] >> 32)
        self.refused(bytes(raw), 0, 'unnecessary S extension')

    def test_linux_poll_refusals(self) -> None:
        hw, sw = linux_file(), linux_file(software_poll=True)
        def marks(raw: bytes, size: int, *flags: int) -> bytes:
            m = raw.index(struct.pack('<II', ord('M'), size))
            base = raw[m+8:m+8+M_BYTES]
            return (raw[:m+4] + struct.pack('<I', M_BYTES + 8 * len(flags)) + base
                    + struct.pack(f'<{len(flags)}Q', *flags) + raw[m+8+size:])
        self.refused(marks(sw, M_BYTES + 8), 0, '0 clock pairs')
        self.refused(marks(hw, M_BYTES, FLAG_SOFTWARE_POLL), 0, 'software_poll with card clock pairs')
        for flag in (0, 9):
            self.refused(marks(sw, M_BYTES + 8, flag), 0, 'unknown flags .* in Linux M block')
        self.refused(marks(sw, M_BYTES + 8, FLAG_SOFTWARE_POLL, 0), 0, 'M block')
        p_count = sw.index(struct.pack('<II', ord('M'), M_BYTES + 8)) + 8 + 10 * 8
        self.refused(sw[:p_count] + struct.pack('<Q', 1) + sw[p_count+8:], 0, 'incomplete S/R/X/K/P')
        # Move A's stamp from 10 us before wrap to one ns outside either end of its receive.
        before = struct.pack('<IH', (1 << 32) - 10000, 0xab80)
        early = struct.pack('<IH', (1 << 32) - 20001, 0xab80)
        after = struct.pack('<IH', 40001, 0xab80)
        self.refused(sw.replace(before, early, 1), 0, 'before the start of the receive')
        self.refused(sw.replace(before, after, 1), 0, 'arrived after the end of the round')

    def test_flush_totals_and_partial_bursts(self) -> None:
        r = by_hand([60000], [140000], [(0, 0, 0), (100000, 1, 0), (180000, 0, 1)])
        r.counters[5][1], r.r[2][3] = 1000, 998
        done, table, _ = run_program(self.program, r, 0, self.path)
        self.assertEqual(done.returncode, 0, done.stderr)
        with table.open() as f:
            rows = {row[0]: row[1] for row in csv.reader(f)}
        self.assertEqual([int(rows['check.' + k]) for k in ('entries_with_a_flush', 'flush_excess', 'flush_remainder',
                         'flushes_counted', 'partial_bursts')], [1, 997, 2, 1000, 0])
        r.r[2][3] = 980
        self.refused(r, 0, "20 of 1000 flushes came after the last entry")
        r.r[2][3], r.partial_bursts = 998, 1
        self.refused(r, 0, "1 partial bursts in 1000 flushes")
        r.partial_bursts = 2
        self.refused(r, 0, "2 partial bursts in 1000 flushes")

    def test_the_undamaged_ones_pass(self) -> None:
        for name in RECORDS:
            with self.subTest(name):
                record, unaligned = self.record(name)
                done, table, _ = run_program(self.program, record, unaligned, self.path)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertTrue(table.exists())

    def test_each_damage_is_refused(self) -> None:
        for name, (base, damage, reason) in damaged().items():
            with self.subTest(name):
                record, unaligned = self.record(base)
                damage(record)
                self.refused(record, unaligned, reason)

    def test_each_damage_of_the_loaders_file_is_refused(self) -> None:
        server = Server(taken())
        assert server.rec is not None and server.loader is not None
        for name, (damage, reason) in damaged_loader().items():
            with self.subTest(name):
                loader = copy.deepcopy(server.loader)
                left = damage(loader)
                self.refused(server.rec, server.unaligned(), reason, taken=left if isinstance(left, bytes) else loader.to_bytes())

    def test_another_number_of_shared_frames_is_refused(self) -> None:
        record, unaligned = self.record("load")
        self.refused(record, unaligned + 20, "don't end where a frame ends, 20 are expected")

    def test_bits_without_a_meaning_are_refused(self) -> None:
        record, unaligned = self.record("load")
        raw, at = record.to_bytes(), 256 + 23
        self.refused(record, unaligned, "section F .* has entries of", raw[:at] + b"\x80" + raw[at + 1:])

    def test_a_file_cut_off_or_with_a_tail_is_refused(self) -> None:
        record, unaligned = self.record("load")
        raw = record.to_bytes()
        for what, data, reason in (("cut", raw[:-1000], "cut off"), ("half", raw[:len(raw) // 2], "cut off"),
                                   ("no header", raw[:100], "less than a header"), ("tail", raw + b"\0" * 100, "follow the last section"),
                                   ("magic", b"X" + raw[1:], "doesn't start with"), ("empty", b"", "less than a header")):
            with self.subTest(what):
                self.refused(record, unaligned, reason, data)


def report(only: list[str]) -> None:
    with tempfile.TemporaryDirectory() as d:
        program = build_program(Path(d))
        for name, (make, contains) in CASES.items():
            if only and name not in only:
                continue
            began = time.time()
            try:
                o = compare(program, make(), Path(d))
            except AssertionError as e:
                print(f"{name:18} FAILED {str(e)[:600]}")
                continue
            worst = sorted(((v, k) for k, v in o.errors.items() if k in PARTS or k == "total"), reverse=True)[:4]
            print(f"{name:18} {o.requests:6} {time.time() - began:4.1f} s {'' if contains(o) else 'CONTENT MISSING '}"
                  + ", ".join(f"{k} {v:.1f}" for v, k in worst))


if __name__ == "__main__":
    if "--report" in sys.argv:
        report([a for a in sys.argv[1:] if a != "--report"])
    else:
        unittest.main()
