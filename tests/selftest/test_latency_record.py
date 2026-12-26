"""stackbench-latency-split against records of a made-up server that knows the truth about every request
(latency_record_sim.py), and against damaged ones, which it must refuse.

`python3 test_latency_record.py --report` prints each case's largest errors.
"""
from __future__ import annotations

from bisect import bisect_right
import copy
import csv
from dataclasses import dataclass
import os
from pathlib import Path
import random
import re
import shutil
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
    CARD_HZ, MS, PARTS, TSC_HZ, US, Frame, Loader, Record, Server, Setup, card_clock, spaced, steady)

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
    tools = os.environ.get("STACKBENCH_TRACE_TOOLS")
    if tools and (Path(tools) / "bin" / "stackbench-latency-split").is_file():
        return str(Path(tools) / "bin" / "stackbench-latency-split")
    rustc = shutil.which("rustc")
    assert rustc, "rustc is required when stackbench-latency-split isn't in STACKBENCH_TRACE_TOOLS"
    out = directory / "stackbench-latency-split"
    subprocess.run([rustc, "--edition", "2024", "-C", "opt-level=3", "-C", "codegen-units=1", "-C", "overflow-checks=on",
                    "-D", "warnings", str(TESTS_ROOT / "trace" / "stackbench_latency_split.rs"), "-o", str(out)], check=True)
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


def run_program(program: str, record: Record, unaligned: int, directory: Path,
                raw: bytes | None = None, taken: bytes | None = None) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    paths = [directory / name for name in ("record", "table.csv", "requests.csv", "taken")]
    for path in paths:
        path.unlink(missing_ok=True)
    paths[0].write_bytes(record.to_bytes() if raw is None else raw)
    argv = [program, "--unaligned", str(unaligned), "--requests", str(paths[2]), str(paths[0]), str(paths[1])]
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
    return max(w >> 48 & 0x3FFF for w in o.server.rec.r)


def without_read_or_write(o: Outcome) -> int:
    """Requests in the middle of a connection's buffer: their answer is kept, and the one's before was."""
    assert o.server.rec is not None
    kept: dict[int, int] = {}
    n = 0
    for w in o.server.rec.s:
        fd, is_kept = w >> 32 & 0x3FFF, w >> 46 & 1
        n += is_kept and kept.get(fd, 0)
        kept[fd] = is_kept
    return n


def rare(o: Outcome, kind: int, arg: int | None = None) -> int:
    assert o.server.rec is not None
    return sum(x[0] == kind and (arg is None or x[1] == arg) for x in o.server.rec.x)


def untold(o: Outcome) -> float:
    """Flushes without an entry of their own; what is allowed for held answers covers them."""
    n = o.check("flushes_counted") - o.check("entries_with_a_flush")
    assert n <= o.check("flushes_allowed_untold_for_held_answers")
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
    "idle seconds": (idle_seconds, lambda o: rare(o, 1) >= 1),
    "acks only": (acks_only, lambda o: rare(o, 1) >= 1),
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


def by_hand(arrivals: list[int], turns: list[int], rounds: list[tuple[int, int, int]], stops: list[tuple[int, int]] = []) -> Record:
    """By hand, a cycle and a tick are 1 ns, and all times count from the begin of the window of 2,000 us. Request i is the
    only one of connection i. Rounds: begin, frames taken, whether answers left at the begin."""
    ghz, start, place, n = 1_000_000_000, 7 << 40, 500, len(arrivals)
    def word(t: int) -> int:
        return (start + t) & 0xFFFFFFFF
    def table(octets: int) -> list[list[int]]:
        return [[3 + i, 1 + i, 1000, 1000 + octets, octets, octets] for i in range(n)]
    r = [word(t) | place + sum(frames for _, frames, _ in rounds[:i]) << 32 | taken << 48 | left << 63
         for i, (t, taken, left) in enumerate(rounds)]
    header = {"version": 2, "tsc_hz": ghz, "card_hz": ghz, "start": start, "end": start + 2_000_000, "count_from": start, "flags": 6,
              "max_data": 1448, "stop_threshold": 20_000, "place_start": place, "place_end": place + n}
    return Record(
        header, [[0, n], [0, 0], [0, 0], [0, n], [0, n], [0, 1]], [0] * 7,
        f=[word(t) + 5 | 1 + i << 32 | 1024 << 48 for i, t in enumerate(arrivals)],  # the card's clock is 5 ahead
        s=[word(t) | 3 + i << 32 | 24 << 48 for i, t in enumerate(turns)], r=r, conn_start=table(0), conn_end=table(24),
        pairs=[[start + t, start + t + 5, start + t] for t in (-1000, 1_000_000, 2_001_000)],
        stops=[(start + a, start + b) for a, b in stops],
        reading_times=[start, start + 2_000_000], readings=[[0, 0] for _ in range(18)] + [[0, 2_000_000]])


def stop_until_a_rounds_end(short_by: int) -> Record:
    """A round from 100 to 1,164 us: it works for 64 us, then the machine stands still until its end, or until `short_by`
    before it. In the stop, from 264 us on, 64 requests arrive, 1 us apart, and the round takes them all. Then their turns,
    2 us each, and at 1,292 us a round sends all answers."""
    us = 1000
    return by_hand([(264 + i) * us for i in range(64)], [(1164 + 2 * i) * us for i in range(64)],
                   [(0, 0, 0), (100 * us, 64, 0), (1292 * us, 0, 1)], [(164 * us, 1164 * us - short_by)])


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
                        for n in ("execution", "queueing", "waiting", "preemption"))
            fine = sum(float(table[f"share.{n}"][column]) for n in PARTS)
            self.assertAlmostEqual(whole, 1, places=5)
            self.assertAlmostEqual(fine, 1, places=5)

    def rows(self, record: Record, unaligned: int, taken: bytes | None = None) -> tuple[dict[str, str], list[dict[str, str]]]:
        """The table's first column, and the requests."""
        done, table, requests = run_program(self.program, record, unaligned, self.path, taken=taken)
        self.assertEqual(done.returncode, 0, done.stderr)
        with table.open() as f, requests.open() as g:
            return {row[0]: row[1] for row in csv.reader(f)}, list(csv.DictReader(g))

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
        first = {"preemption.cpu_taken": 5 + 10 + 3 + (5 + 8 + 5), "waiting.poll": 35, "execution.receive": 15,
                 "queueing.batching.later_requests": 15, "execution.own_turn": 7, "queueing.batching.answer_waits": 12}
        second = {"preemption.cpu_taken": 3 + 10 + 3 + (5 + 8 + 5), "waiting.poll": 35, "execution.receive": 15,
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

    def test_what_the_later_count_is_for(self) -> None:
        """Counted from the window's start, requests whose first copy has no entry seem to arrive with the second one."""
        server = Server(counted_later())
        record = server.rec
        assert record is not None
        known = {(r["fd"], r["end"]) for r in server.truth()}
        late, rows = self.rows(record, server.unaligned())
        wrong = [int(r["arrival"]) for r in rows if (int(r["fd"]), int(r["end"])) not in known]
        self.assertGreater(len(wrong), 100)
        self.assertLess(max(wrong), record.header["count_from"])
        record.header["count_from"] = record.header["start"]
        early, same = self.rows(record, server.unaligned())
        self.assertEqual(same, rows)
        self.assertEqual((early["requests"], early["check.requests_before_count_from"]), (str(len(rows)), "0"))
        self.assertNotEqual(early["p99_ns"], late["p99_ns"])
        self.assertEqual({k for k in early if k.startswith("check.") and early[k] != late[k]}, {"check.requests_before_count_from"})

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

    def test_the_expected_count_must_be_given(self) -> None:
        done = subprocess.run([self.program, "a", "b"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn("--unaligned", done.stderr)


class DefinitionTest(unittest.TestCase):
    def test_the_header_for_c_says_the_same(self) -> None:
        """The recorder and the program share latency_record.rs; C and C++ write by latency_record.h."""
        directory = Path(os.environ.get("STACKBENCH_LATENCY_RECORD") or TESTS_ROOT.parent / "deps" / "latency-record")
        rust = dict(re.findall(r"^pub const (\w+): \w+ = (?:Field\()?([\d, ]+)\)?;", (directory / "latency_record.rs").read_text(), re.M))
        header = re.findall(r"^#define SBL_(\w+) (.*)$", (directory / "latency_record.h").read_text(), re.M)
        self.assertTrue(header)
        for name, numbers in header:
            with self.subTest(name):
                self.assertEqual(numbers, rust.get(name))


    def test_the_loaders_header_says_the_same(self) -> None:
        """The program's numbers of stackbench-linux-record's file, as the compiler lays out linux_record.h."""
        fields = {"L_TAG": "lr_block, tag", "L_BYTES": "lr_block, bytes", "L_BEGIN": "lr_taken, begin", "L_END": "lr_taken, end",
                  "PAIR_BEFORE": "lr_clock, tsc_before", "PAIR_CARD": "lr_clock, monotonic_ns", "PAIR_AFTER": "lr_clock, tsc_after"}
        fields |= {f"L_{name}": f"lr_counters, {member}" for name, member in (
            ("TID", "tid"), ("CPU", "server_cpu"), ("PORT", "port"), ("FROM", "begin"), ("TO", "end"), ("WRITTEN", "cpu.head"),
            ("LOST", "cpu.lost"), ("RUNNING", "cpu.running"), ("UNMATCHED", "cpu.unmatched"), ("TOO_DEEP", "cpu.too_deep"),
            ("READ", "cpu.tail"))}
        numbers = {"L_PIECE_WORDS": "sizeof(struct lr_taken) / 8", "L_COUNTERS_WORDS": "sizeof(struct lr_counters) / 8",
                   "L_FRAMES_AT": "offsetof(struct lr_counters, rings) / 8", "L_INTERRUPT": "LR_IRQ", "L_THREAD": "LR_THREAD",
                   "L_SOFTIRQ": "LR_SOFTIRQ", "L_IDLE": "LR_IDLE"}
        lines = [f'printf("{name} %zu, %zu, %zu\\n", offsetof(struct {of}) / 8, offsetof(struct {of}) % 8 * 8, 8 * sizeof(((struct '
                 f'{of.split(", ")[0]} *)0)->{of.split(", ")[1]}));' for name, of in fields.items()]
        lines += [f'printf("{name} %zu\\n", (size_t)({value}));' for name, value in numbers.items()]
        lines += ['printf("L_KIND %zu, 0, 8\\n", offsetof(struct lr_taken, source) / 8);']  # the header's comment: bits 0-7
        cc = shutil.which("cc") or shutil.which("gcc")
        assert cc, "a C compiler is required to lay out linux_record.h"
        with tempfile.TemporaryDirectory() as d:
            source = '#include <stddef.h>\n#include <stdio.h>\n#include "linux_record.h"\nint main(void)\n{\n' + "\n".join(lines) + "\n}\n"
            subprocess.run([cc, "-Wall", "-Werror", f"-I{TESTS_ROOT / 'trace' / 'ebpf'}", "-x", "c", "-", "-o", f"{d}/layout"],
                           input=source, text=True, check=True)
            layout = subprocess.run([f"{d}/layout"], capture_output=True, text=True, check=True).stdout
        directory = Path(os.environ.get("STACKBENCH_LATENCY_RECORD") or TESTS_ROOT.parent / "deps" / "latency-record")
        rust = (TESTS_ROOT / "trace" / "stackbench_latency_split.rs").read_text() + (directory / "latency_record.rs").read_text()
        ours = dict(re.findall(r"^(?:pub )?const (L_\w+|PAIR_(?:BEFORE|CARD|AFTER)): \w+ = (?:Field\()?([\d, ]+)\)?;", rust, re.M))
        self.assertEqual(ours, dict(line.split(" ", 1) for line in layout.splitlines()))


# --- damaged records ---

def without_words(rec: Record, gone: set[int]) -> None:
    """Takes words out of F as if they had never been written: the places in R and X follow."""
    start = rec.header["place_start"]
    before = [0]
    for i in range(len(rec.f)):
        before.append(before[-1] + (i in gone))
    at = 0
    for i, w in enumerate(rec.r):
        at += ((w >> 32) - start - at) & 0xFFFF
        rec.r[i] = w & ~(0xFFFF << 32) | ((start + at - before[at]) & 0xFFFF) << 32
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
            words = (following >> 32) - (w >> 32) & 0xFFFF
            slots = [x >> 32 & 0xFFFF for x in r.f[at:at + words]]
            gone |= {at + i for i, slot in enumerate(slots) if slot in slots[i + 1:] and slot not in slots[:i]}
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
        s = [i for i, w in enumerate(r.s) if w >> 32 & 0x3FFF == fd][100:356]
        assert len(f) == len(s) == 256
        without_words(r, set(f))
        without_requests(r, set(s))
        count_down(r, 0, 256)
        count_down(r, 4, 256)

    def round_not_logged(r: Record) -> None:
        i = next(i for i, w in enumerate(r.r) if i > 20 and w >> 48 & 0x3FFF > 3)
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
        while r.r[-1] >> 48 & 0x3FFF == 0:
            r.r.pop()

    def clock_jumps(r: Record) -> None:
        for p in r.pairs[len(r.pairs) // 2:]:
            p[1] += CARD_HZ // 1_000_000

    def twice_in_order(r: Record) -> None:
        first = next(i for i in range(200, len(r.f)) if any(w >> 32 & 0xFFFF == r.f[i] >> 32 & 0xFFFF for w in r.f[i - 60:i]))
        same = next(w for w in reversed(r.f[:first]) if w >> 32 & 0xFFFF == r.f[first] >> 32 & 0xFFFF)
        r.f[first] = r.f[first] & 0xFFFFFFFFFFFF | same & 0xFFFF << 48

    def twice_in_order_long(r: Record) -> None:
        i = next(i for i, w in enumerate(r.f) if i > 200 and w >> 32 & 0xFFFF == 0xFFFF and r.f[i + 1] >> 48 & 1)
        r.f[i + 1] = r.f[i + 1] & ~0xFFFFFFFF | ((r.f[i + 1] & 0xFFFFFFFF) - (r.f[i] >> 48)) & 0xFFFFFFFF

    def old_clock_rule(r: Record) -> None:
        """A turn without a read behind a round: the mark writes the port's last clock value, the round's start."""
        times = {w & 0xFFFFFFFF for w in r.r}
        for i, w in enumerate(r.s):
            before = max((t for t in times if t < w & 0xFFFFFFFF), default=None)
            if before and i > 50 and before > r.s[i - 1] & 0xFFFFFFFF:
                r.s[i] = w & ~0xFFFFFFFF | before
                return
        raise AssertionError("no such turn")

    def late_stamp(r: Record) -> None:
        r.f[300] = r.f[300] & ~0xFFFFFFFF | (r.f[300] + 100 * CARD_HZ // 1_000_000) & 0xFFFFFFFF

    def fewer_frames_than_data(r: Record) -> None:
        i = next(i for i, w in enumerate(r.r) if i > 20 and w >> 48 & 0x3FFF == 1 and (r.r[i + 1] >> 32) - (w >> 32) & 0xFFFF == 1)
        r.r[i] &= ~(0x3FFF << 48)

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

    def told_by_the_round(r: Record) -> None:
        """The recorder looked at ntcp's count in rounds only: each S's bit is in the next R instead."""
        starts = [w & 0xFFFFFFFF for w in r.r]
        for i, w in enumerate(r.s):
            if w >> 47 & 1:
                r.s[i] = w & ~(1 << 47)
                following = bisect_right(starts, w & 0xFFFFFFFF)
                if following < len(starts):
                    r.r[following] |= 1 << 63

    def half_untold(r: Record) -> None:
        told = [(r.s, i, 47) for i, w in enumerate(r.s) if w >> 47 & 1] + [(r.r, i, 63) for i, w in enumerate(r.r) if w >> 63]
        for words, i, bit in told[::2]:
            words[i] &= ~(1 << bit)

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
        "a frame without a stamp": ("load", lambda r: r.f.__setitem__(99, r.f[99] >> 32 << 32), "has no stamp"),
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
        "a round at another place": ("load", lambda r: r.r.__setitem__(40, r.r[40] ^ 1 << 40), "another place of F|beyond the end|with data for it|after the end of the round"),
        "no answer ever left": ("load", lambda r: r.s.__setitem__(slice(None), [w & ~(1 << 47) for w in r.s])
                                or r.r.__setitem__(slice(None), [w & ~(1 << 63) for w in r.r]), "0 entries say that answers left"),
        "flushes of requests told by the next round": ("backlog", told_by_the_round, "20 entries say .* 364 flushes, and 0 rounds sent held"),
        "half of the flushes not told": ("load", half_untold, "entries say that answers left, .* and 0 rounds sent held"),
        "more flushes than counted": ("load", lambda r: r.counters[5].__setitem__(1, r.counters[5][0] + 3), "entries say that answers left"),
        "the recorder stopped early": ("busy end", stopped_early, "don't add up to the window"),
        "the window begins before the first round": ("load", window_from_zero, "outside the window|clock pair|first|begin"),
        "the card's clock jumps by 1 us": ("load", clock_jumps, "clock jumps"),
        "a pair of 12 us": ("load", lambda r: r.pairs.__setitem__(4, [r.pairs[4][0] - 6 * US, r.pairs[4][1], r.pairs[4][2] + 6 * US]), "ns wide"),
        "pairs that end before the window": ("load", wider_window, "don't cover the window"),
        "another rate than the card's": ("load", header(card_hz=1_000_000_000), "clock runs at"),
        "1.5 s without a pair": ("idle", lambda r: r.pairs.__setitem__(slice(20, 50), []), "without a clock pair"),
        "octets twice in order": ("load", twice_in_order, "accepted twice in order"),
        "octets twice in order, long entry": ("slow", twice_in_order_long, "accepted twice in order"),
        "the mark takes the round's time": ("backlog", old_clock_rule, "its mark took the round's time"),
        "an arrival behind its round": ("load", late_stamp, "after the end of the round that took it"),
        "no full time after a second": ("idle", lambda r: r.x.__setitem__(slice(None), []), "a full time is missing|after the end of the round"),
        "times out of order": ("load", lambda r: r.s.__setitem__(slice(80, 82), [r.s[81], r.s[80]]), "aren't in order|has no octets|ends at octet"),
        "a stop in which the server ran": ("load", lambda r: r.stops.append((r.header["start"] + MS, r.header["start"] + 2 * MS)),
                                          "said to have stood still"),
        "an entry in the unused section": ("load", lambda r: r.unused.append((1, 2, 1)), "section CPU taken has entries"),
        "the unused flag": ("load", header(flags=7), "unknown flags 0x7"),
        "an unknown slot": ("load", lambda r: r.f.__setitem__(70, r.f[70] | 0x7000 << 32), "isn't open"),
        "a round inside a call without its end": ("backlog", lambda r: r.x.__setitem__(slice(None), [x for x in r.x if x[0] != 2]),
                                                 "its end isn't recorded"),
        "an unknown rare entry": ("backlog", lambda r: r.x[0].__setitem__(0, 9), "unknown kind"),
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
    out |= {f"counter {i} goes back": ("load", lambda r, i=i: r.counters[i].reverse(), f"counter {i} goes back") for i in (0, 3, 4, 5)}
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
        "an unknown kind": (piece(3, (0, 0, 3)), "piece 3 has the unknown kind 4"),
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
    "held": lambda: load(19, hold=0.2, length=4 * MS), "lost": lost_frame, "even": even_octets, "busy end": busy_end,
    "openings": openings}


class DamageTest(Program):
    servers: dict[str, Server] = {}

    def record(self, name: str) -> tuple[Record, int]:
        if name not in self.servers:
            self.servers[name] = Server(RECORDS[name]())
        server = self.servers[name]
        assert server.rec is not None
        return copy.deepcopy(server.rec), server.unaligned()

    def refused(self, record: Record, unaligned: int, reason: str, raw: bytes | None = None, taken: bytes | None = None) -> None:
        done, table, requests = run_program(self.program, record, unaligned, self.path, raw, taken)
        self.assertEqual(done.returncode, INVALID, done.stderr or "it was accepted")
        self.assertRegex(done.stderr, "INVALID FILE: .*(" + reason + ")")
        self.assertFalse(table.exists() or requests.exists(), "a table was written")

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
