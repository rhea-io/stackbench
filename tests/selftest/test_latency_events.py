# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
"""stackbench-latency-events against recordings of ntcp: one worked out on paper, random ones and damaged ones."""
from __future__ import annotations

import csv
import io
import math
import os
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace as NS

SOURCE = Path(__file__).resolve().parents[2] / "launch" / "sniffer" / "events.cc"
PARTS = """execution.receive execution.read execution.turn execution.write queueing.earlier_requests
queueing.later_requests_same_connection queueing.later_requests_other_connections
queueing.frames_without_data queueing.freeing queueing.other waiting.poll preemption.stopped preemption.cpu_taken
queueing.answer_waits not_assigned.hand_over""".split()
RX, RD, TURN, WR, EARLIER, LATER_SAME, LATER, NO_DATA, FREEING, REST, POLL, STOPPED, TAKEN, WAITS, HAND_OVER = PARTS
ROUND, READ, WRITE = range(3)
RX_END, READ_IN, WRITE_OUT, REQUEST, EMPTY, FREE, TX_RESULT, EPOCH = 0, 1, 2, 3, 4, 5, 12, 19
FIRST_FD, EPOCH_US, NS_PER_TICK = 1022, 1_000_000_000, 10  # The slot field wraps after slot 1. 100 MHz.

call = lambda t, kind, slot, count: t & 0xffffffff | kind << 32 | (slot + FIRST_FD) % 1024 << 34 | count << 44
drive = lambda t, frames, arrived=0: t & 0xffffffff | ROUND << 32 | arrived << 34 | frames << 44
mark = lambda t, subtype, arg=0: t & 0xffffffff | 3 << 32 | subtype << 34 | arg << 40
sent = lambda packets: mark(0, TX_RESULT, packets | packets << 8)
request = lambda t, slot, replace: mark(t, REQUEST, (slot + FIRST_FD) % 1024 | replace << 10)


def write_files(root, r):
    """r.words, arrivals (TSC or None, slot, bytes), taken and gaps, all in TSC ticks."""
    start, stop = r.first - 10, r.last + 10
    unix = lambda t: EPOCH_US * 1000 + NS_PER_TICK * (t - r.window[0])
    card = lambda t: 3 * 2**48 + NS_PER_TICK * (t - r.wrap)  # Its low half is 0 then.
    head = struct.pack("<8sIIqqqqqqQQIIIHH", b"SBMARKS", r.version, 1, 10**9 // NS_PER_TICK, start, start, unix(start), stop,
                       unix(stop), sum(w >> 32 & 3 == ROUND for w in r.words), len(r.words), r.slots, FIRST_FD, 9 << 24, 0x1900, 1)
    writer = struct.pack("<IIIIQQQ", r.role, 1, 100, 100, len(r.words), r.first, r.last)
    (root / "marks").write_bytes(head + bytes(16 * r.slots) + writer + struct.pack(f"<{len(r.words)}Q", *r.words))
    stamps = [(call(card(t) if t else 0, 0, slot, n)) for t, slot, n in r.arrivals]
    (root / "arrivals").write_bytes(struct.pack(f"<8s8Q{len(stamps)}Q", b"SBARRIV", r.arrivals_version, len(stamps), start, card(start),
                                                unix(start), stop, card(stop), unix(stop), *stamps))
    (root / "sniff").write_bytes(struct.pack("<8s6Q", b"SBSNIFF", len(r.pairs), 0, 10**6, 25, 0, 0)
                                 + b"".join(struct.pack("<QQQ", t, card(t), 0) for t in r.pairs)
                                 + struct.pack("<Q", len(r.gaps)) + b"".join(struct.pack("<QQ", *g) for g in r.gaps))
    block = lambda tag, data: struct.pack("<II", ord(tag), len(data)) + data
    mono = lambda t: NS_PER_TICK * (t - r.taken_begin)
    counters = [100 | 1 << 32, 0, 0, mono(r.taken_end), len(r.taken), *[0] * 21, 100, *[0] * 8, len(r.taken), *[0] * 8207]
    (root / "taken").write_bytes(
        b"".join(block("K", struct.pack("<QQQ", t, mono(t), t)) for t in (r.taken_begin, r.taken_end))
        + block("T", b"".join(struct.pack("<QQII", mono(a), mono(b), kind, 0) for a, b, kind in r.taken))
        + block("C", struct.pack("<8243Q", *counters)))


def on_paper():
    """First the words that ntcp's recorder wrote in a unit test of its own, with the byte counts of real requests: connection 0
    with the GET R0. It arrives at 24, and the first word after its hand-over is at 80. The parts of its 56 ticks:
    24-30 other (the handshake's write), 30-35 receive of 4 frames, one of them R0's, 35-40 read, 40-50 turn, 50-55 receive of 2
    frames, one with the first byte of R1, 55-70 write, 70-80 perhaps handed over.
    After 2^32 ticks of waiting R1 (the rest of a GET) and the REPLACE R2 on connection 0 and the GETs S0 and S1 on connection 1,
    one read each. Ticks from the 100th of this part on:
    from  to  step            R1 R2 S0 S1    Arrivals: R1 10, S0 20, R2 30, S1 180. All are handed over by 310.
      .   50  waiting
     50   90  receive         10 10 10       and 10 for an ACK
     90   96  other: a receive inside the read that got nothing but sent an ACK
     96  110  read             7  7
    110  150  turn of R1      30             without freeing from 120 to 130
    150  170  turn of R2         20
    170  220  write, without  15 15          from 180 to 200:
    180  200  receive                  20
    220  230  read                   5  5
    230  270  turn of S0            30       without an interrupt from 240 to 250
    270  290  turn of S1               20
    290  310  write                 10 10    which also hands over the replies of R1 and R2, at a time nobody knows."""
    one, two = 5 << 32, 6 << 32
    at = two + 100
    words = [
        drive(one + 5, 2, 1), mark(one + 10, READ_IN), call(one + 15, READ, 0, 27), sent(2), call(one + 20, WRITE, 0, 9), sent(3),
        mark(one + 30, READ_IN), drive(one + 30, 4, 1), sent(1), mark(one + 35, RX_END), call(one + 40, READ, 0, 19),
        call(one + 50, WRITE, 0, 42), drive(one + 50, 2, 1), sent(1), mark(one + 55, RX_END), sent(2), call(one + 65, WRITE, 0, 27),
        mark(one + 70, EMPTY), sent(2), mark(one + 80, READ_IN), call(one + 81, READ, 0, 1), mark(one + 82, EMPTY), sent(1),
        mark(two + 50, EPOCH, 6), drive(two + 50, 3, 1), drive(two + 60, 1), sent(255), sent(45),
        mark(two + 70, READ_IN), call(two + 75, READ, 1, 27), call(two + 80, WRITE, 1, 9), sent(1), mark(two + 90, EMPTY),
        drive(at + 50, 4, 3), mark(at + 90, READ_IN), sent(1), mark(at + 96, RX_END), call(at + 110, READ, 0, 18 + 85),
        mark(at + 120, FREE, 0), mark(at + 130, FREE, 1), request(at + 150, 0, 1), call(at + 170, WRITE, 0, 69 + 4),
        drive(at + 180, 1, 1), mark(at + 200, RX_END), mark(at + 220, READ_IN), call(at + 230, READ, 1, 38), request(at + 270, 1, 0),
        call(at + 290, WRITE, 1, 138), sent(2), mark(at + 310, EMPTY)]
    arrivals = [(one - 5, 0, 27), (one + 24, 0, 19), (one + 45, 0, 1), (two + 20, 1, 27),
                (at + 10, 0, 18), (at + 20, 1, 19), (at + 30, 0, 85), (at + 180, 1, 19)]
    expected = {(0, 0): (24, 56, [1.25, 5, 10, 15, 0, 2.5, 0, 3.75 + 2.5, 0, 6, 0, 0, 0, 0, 10], 1),
                (0, 1): (at - one + 10, 300, [10, 7, 30, 15, 0, 10 + 7 + 20 + 15, 10 + 20, 10, 10, 6, 40, 0, 10, 60, 20], 2),
                (0, 2): (at - one + 30, 280, [10, 7, 20, 15, 20 + 7 + 30 + 15, 0, 20, 10, 10, 6, 20, 0, 10, 60, 20], 2),
                (1, 0): (at - one + 20, 290, [10, 5, 30, 10, 10 + 7 + 30 + 15, 20 + 5 + 20 + 10, 10 + 7 + 20 + 15, 10, 10, 6, 30, 0, 10, 0, 0], 2),
                (1, 1): (at - one + 180, 130, [20, 5, 20, 10, 20 + 5 + 30 + 10, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0], 2)}
    return NS(version=4, role=0, loss=0, slots=2, words=words, arrivals_version=1, arrivals=arrivals, first=one, last=at + 400,
              wrap=at + 20, window=(one, at + 300), pairs=[one - 1000, one + 1000, two, at + 9000], taken=[(at + 240, at + 250, 1)], taken_begin=one, taken_end=at + 1000, gaps=[],
              expected=expected, refusal="")


class Stop(Exception): """The recording ends."""


def simulate(seed):
    """A server that logs in every tick what it does and for whom. The sums over the ticks of a request are its parts."""
    rng, seen, jump, end = random.Random(seed), Counter(), 1900, 2500 + random.Random(seed).randint(6000, 24_000)
    some = lambda n=25: rng.randint(0, n)
    chance = lambda p: rng.random() < p
    base = (rng.randint(4, 9) << 32) + 2**56 - rng.randint(0, 30_000)  # An EPOCH doesn't hold it all. Its low half wraps in the
    tsc = lambda t: base + t - (t < jump) * 2**33                      # window, and the upper one jumps in the wait before it.
    log, words, arrivals, taken, gaps, staged, flying = [], [], [], [], [], [], []
    now = NS(word=0, kind=None, h2=[], write=None, step=(POLL, ()), held=False, stop_at=5000, waiting=[],
             fresh=[], brought=[], round=[math.inf], taken=0)
    conns = [NS(slot=s, requests=[], owner=[None] * 27, outs=[None] * 9, got=set(), came=[], read=0, wrote=0, started=0) for s in range(4)]
    for c in conns:  # What the clients send: whole requests and cut ones, some frames twice or in the wrong order, pure ACKs
        for number in range(rng.randint(30, 60)):
            q = NS(slot=c.slot, number=number, replace=some(1), start=len(c.owner), write=None, batch=None, group=None, done=False)
            c.owner += [q] * (85 if q.replace else 19)
            c.outs += [q] * ((3 if q.replace else 68) + 1)
            q.end, q.out, _ = len(c.owner), len(c.outs), c.requests.append(q)
        t, a = 2000 + some(600), 27
        frames = [[c.slot * 30, 0, 27]]
        while a < len(c.owner):
            b = rng.choice([c.owner[a].end, c.owner[min(a + 90, len(c.owner) - 1)].end, min(a + 1 + some(150), len(c.owner))])
            frames.append([t, a, b])
            frames += [[t + some(300), a, b]] * chance(.05) + [[t + some(), a, a]] * chance(.2)
            if chance(.05) and frames[-2][1] >= 27: frames[-1][0], frames[-2][0] = frames[-2][0], frames[-1][0]
            t, a = t + rng.choice([0, 20, 300, 900]), b
        flying += [(t, c, a, b) for t, a, b in frames]
    polled = [(*f, i) for i, f in enumerate(sorted(flying, key=lambda f: f[0]))] + [(math.inf, None, 0, 0, 0)]
    def word(make, *args):
        t = len(log)
        if t >= end and not now.held: raise Stop
        if (tsc(t) ^ tsc(now.word)) >> 32 and (now.kind == EMPTY or chance(.5)): words.append(mark(tsc(t), EPOCH, tsc(t) >> 32 & 0xffffff))
        words.append(make(tsc(t), *args))
        if now.write: now.write.end, now.write = t, None
        for batch in now.h2: batch.h2 = t
        now.word, now.kind, now.h2 = t, args[0] if make is mark else None, []
    def spend(label, shares=(), ticks=None):
        now.step = label, shares
        if len(log) == now.word and len(log) > now.stop_at:  # The machine stands still, and then the kernel has the CPU.
            seen["stop"] += 1
            gaps.append((len(log) - some(), len(log) + 12_000))
            taken.append((len(log) + 100, len(log) + 12_007, 1))
            log.extend([(STOPPED, ())] * 12_000 + [(TAKEN, ())] * 7)
            now.stop_at = len(log) + 20_000
        for _ in range(some() if ticks is None else ticks):
            if len(log) > 2000 and chance(.002):  # An interrupt with a softirq in it
                seen["interrupt"] += 1
                taken.extend([(len(log) + 1, len(log) + 5, 3), (len(log), len(log) + 9, 1)])
                log.extend([(TAKEN, ())] * 9)
            log.append((label, shares))
    def send():  # What waits, or just an ACK
        now.h2.append(NS(h1=now.word, h2=None))
        words.extend(map(sent, rng.choice([[1], [3], [255, 45]])))
        for q in staged: q.batch = now.h2[-1]
        staged.clear()
    def take(frames):
        for t, c, a, b, i in frames:  # Only what continues the stream counts, with all that waited for it.
            old = len(c.came)
            c.got.update(range(a, b))
            now.taken += 1  # Orders those with the same stamp.
            while len(c.came) in c.got: c.came.append((t, now.taken, now.round))
            if len(c.came) > old: now.fresh.append((None if i == 1 else tsc(t), c.slot, len(c.came) - old))  # 1: before its accept
            seen["hole filled"] += len(c.came) > max(b, old)
            new = {id(q): q for q in c.owner[old:len(c.came)] if q}.values()
            if new: now.brought.append(new)
    def receive():
        during = rng.choice([3, 3, 150])  # What comes while it polls, too. Or the card's clock is a little late.
        frames = [f for f in polled[:1 + some(7)] if f[0] <= len(log) + during]
        word(drive, len(frames))
        del polled[:len(frames)]
        stuck = [s for s in range(4) if len(log) > 2000 and chance(.05)]  # Connections whose output waits. So do their frames.
        take(now.waiting + [f for f in frames if f[1].slot not in stuck])
        now.waiting = [f for f in frames if f[1].slot in stuck]
        timed = sum(t is not None for t, *_ in now.fresh)
        if timed:  # The words of this drive, and of those before it that got no frame
            arrivals.extend(now.fresh)
            words[-1] |= len(now.fresh) << 34
            now.round[0], now.round, now.fresh = now.word, [math.inf], []
        seen["more words than frames"] += timed > len(frames)
        k, brought, now.brought = max(len(frames), timed), now.brought, []
        shares = [(q, 1 / k / len(new)) for new in brought for q in new] + [(None, 1 / k)] * (k - len(brought))
        spend(RX, shares, max(0, frames[-1][0] - len(log) - 3) + some())
        if staged and chance(.2): send(); spend(RX, shares)
    def inside(label, shares, made=()):  # A read or write with the receives in it. A write makes its packets after them.
        now.held = True
        while chance(.35):
            if chance(.5):
                seen["RX_END without ROUND"] += 1
                spend(REST); send(); spend(REST)
            elif polled[0][0] <= len(log):
                seen["receive in " + label] += 1
                spend(label, shares)
                receive()
                if chance(.3) and polled[0][0] <= len(log): receive()
            else: break
            word(mark, RX_END)
        staged.extend(made)
        spend(label, shares)
        if staged and chance(.4): send(); spend(label, shares)
    def write(c, n):
        takers = {id(q): q for q in c.outs[c.wrote:c.wrote + n] if q}.values()
        word(call, WRITE, c.slot, n)
        w, c.wrote = NS(end=None), c.wrote + n
        for q in takers: q.write, q.batch, q.done = w, None, q.out <= c.wrote
        inside(WR, [(q, 1 / len(takers)) for q in takers], takers)
        now.held, now.write = False, w  # The next word ends it.
    def serve(c):
        word(mark, READ_IN)
        shares = []
        inside(RD, shares)
        n = len(c.came) - c.read if chance(.7) or c.read < 27 else rng.randint(0, len(c.came) - c.read)
        word(call, READ, c.slot, n)
        now.held = False
        owners = {id(q): q for q in c.owner[c.read:c.read + n] if q}.values()
        shares += [(q, 1 / len(owners)) for q in owners]
        c.read += n
        if c.read == 27 and not c.wrote: spend(REST); return write(c, 9)
        group = [q for q in c.requests[c.started:] if q.end <= c.read]
        seen["several requests per read"] += len(group) > 1
        for q in group: q.read = len(group)
        seen["request over two reads"] += any(q.start < c.read - n for q in group)
        if not group: spend(REST)
        started = []
        for q in group:
            if started: word(lambda t, kind: request(t, c.slot, q.replace), REQUEST)
            started.append(q)
            q.group, c.started = started, c.started + 1
            spend(TURN, [(q, 1)], 4 + some())
            if chance(.2):
                seen["freeing"] += 1
                word(mark, FREE, 0); now.held = True; spend(FREEING); word(mark, FREE, 1); now.held = False
                spend(TURN, [(q, 1)])
            if q is group[-1] or chance(.2):
                if q.out - c.wrote > 20 and chance(.1): write(c, 10)
                write(c, q.out - c.wrote)

    try:
        while True:
            if now.waiting and chance(.5): seen["word after its drive"] += 1; take(now.waiting); now.waiting = []
            ready = [c for c in conns if len(c.came) > c.read]
            if polled[0][0] <= len(log): receive()
            elif ready and staged and chance(.3): send(); spend(*now.step)  # A poll that only sends, between two calls
            elif not ready:
                if now.kind != EMPTY: word(mark, EMPTY)
                if len(log) >= end: raise Stop  # A wait writes no more words.
                if staged or chance(.2): seen["poll only sends"] += 1; send()
                spend(POLL, (), max(0, min(polled[0][0], end) - len(log)) + some(5))
            for c in rng.sample(conns, 4):
                if len(c.came) > c.read and chance(.8): serve(c)
    except Stop: last = len(log)
    answered = lambda q: q.group and all(p.done for p in q.group)
    open_since = min((a[2][0] for c in conns for q, a in zip(c.owner, c.came) if q and not answered(q)), default=math.inf)
    window = 2500, last - rng.choice([0, 1000])
    for c in conns:
        for q in c.requests: q.arrival = (*c.came[q.end - 1][:2], q.number) if q.end <= len(c.came) else (math.inf,)
    expected = {}
    for q in (q for c in conns for q in c.requests):
        # Without a word after its hand-over nobody knows its end.
        if not (window[0] <= q.arrival[0] < window[1] and answered(q) and q.batch and q.batch.h2 and q.write.end <= open_since): continue
        parts, w = dict.fromkeys(PARTS, 0), q.write.end
        seen["handed over later"] += q.batch.h1 >= w
        for t in range(q.arrival[0], q.batch.h2):
            label, shares = log[t]
            if t >= w and label not in (STOPPED, TAKEN): label = WAITS if t < q.batch.h1 else HAND_OVER
            if t >= w or not shares: parts[REST if label in (RD, WR) else label] += 1
            else:
                for p, share in shares:
                    parts[NO_DATA if not p else label if p is q else EARLIER if p.arrival < q.arrival else
                          LATER_SAME if p.slot == q.slot else LATER] += share
        expected[q.slot, q.number] = q.arrival[0] - window[0], q.batch.h2 - q.arrival[0], list(parts.values()), q.read
    absolute = lambda pieces: [(tsc(a), tsc(b), *kind) for a, b, *kind in pieces]
    return NS(version=4, role=0, loss=0, slots=4, words=words, arrivals_version=1, arrivals=arrivals + now.fresh, first=tsc(0), last=tsc(last),
              wrap=tsc(4990), refusal="words in arrivals.bin" if now.fresh else "" if expected else "no request in the measurement window",
              window=tuple(map(tsc, window)), pairs=[tsc(-1000), tsc(jump - 1), tsc(jump), tsc(last + 9000)],
              taken=absolute(taken), taken_begin=tsc(2000), taken_end=tsc(len(log)) + 9, gaps=absolute(gaps), expected=expected, seen=seen)


class EventsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.root)
        cls.program = shutil.which("stackbench-latency-events") or str(cls.root / "program")
        if not shutil.which("stackbench-latency-events"):
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", SOURCE, "-o", cls.program],
                           check=True)

    def read(self, r):
        write_files(self.root, r)
        seconds = (r.window[1] - r.window[0]) * NS_PER_TICK / 1e9
        return subprocess.run([self.program, *(self.root / name for name in ("marks", "arrivals", "taken", "sniff")), str(EPOCH_US),
                               f"{seconds:.9f}", str(r.loss), self.root / "requests.csv"], capture_output=True, text=True, timeout=60)

    def check(self, r):
        run = self.read(r)
        if r.refusal: return self.assertIn(r.refusal, run.stderr)
        self.assertEqual(run.returncode, 0, run.stderr)
        got = {}
        for row in csv.DictReader(io.StringIO((self.root / "requests.csv").read_text())):
            arrival = int(row["arrival"])
            got[int(row["slot"]), int(row["request"])] = arrival, int(row["end"]) - arrival, [float(row[p]) for p in PARTS]
        self.assertEqual(got.keys(), r.expected.keys())
        for key, (arrival, total, parts, _) in r.expected.items():
            self.assertEqual(got[key][:2], (arrival, total), key)
            self.assertAlmostEqual(sum(parts), total, msg=key)
            for name, a, b in zip(PARTS, got[key][2], parts): self.assertAlmostEqual(a, b * NS_PER_TICK, 2, (key, name))
        totals = sorted(total for _, total, *_ in r.expected.values())
        ranked = lambda share: totals[math.ceil(len(totals) * share / 1000) - 1]
        *rows, last = csv.DictReader(io.StringIO(run.stdout))
        for i, (column, low, high) in enumerate([("mean_ns", 0, 1000), ("around_p50_mean_ns", 495, 505), ("around_p99_mean_ns", 989, 991)]):
            band = [[*parts, total, n] for _, total, parts, n in r.expected.values()
                    if (not low or ranked(low) <= total) and total <= ranked(high)]
            *values, sizes = zip(*band)
            reads = f"={100 * sum(n > 1 for n in sizes) / len(band):.2f}%/{sum(sizes) / len(band):.3f}"
            self.assertIn(reads, run.stderr.split("per read of a request:")[1].split()[i])
            for row, values in zip([*rows, last], values, strict=True):
                self.assertAlmostEqual(float(row[column]), sum(values) * NS_PER_TICK / len(band), 2)
            self.assertEqual(last["requests"].split("/")[i], str(len(band)))

    def test_on_paper(self):
        self.check(on_paper())

    def test_random(self):
        seen = Counter()
        for seed in range(4):
            with self.subTest(seed=seed):
                r = simulate(seed)
                seen += r.seen
                self.check(r)
        self.assertEqual(len(seen), 13, seen)

    def test_damaged(self):
        one, two, at = 5 << 32, 6 << 32, (6 << 32) + 100
        good = on_paper()
        words = lambda first, last, *new: {"words": [*good.words[:first], *new, *good.words[last:]]}
        arrival = lambda i, t, slot, n: {"arrivals": [*good.arrivals[:i], (t, slot, n), *good.arrivals[i + 1:]]}
        later = {"words": [drive(at + 50, 4, 2) if i == 33 else drive(at + 180, 1, 2) if i == 42 else w for i, w in enumerate(good.words)]}
        for message, change in [
                ("word 17: unknown kind", words(17, 18, mark(one + 70, WRITE_OUT))), ("word 1: READ without its READ_IN", words(1, 2)),
                ("word 3: READ_IN without its READ", words(2, 3)), ("READ without the RX_END", words(9, 10)),
                ("RX_END outside a read or write", words(34, 35)), ("neither got nor sent", words(35, 36)),
                ("FREE 0 without its FREE 1", words(39, 40)), ("FREE 1 without its FREE 0", words(38, 39)),
                ("the words end in", words(39, 50)), ("the words end in", words(49, 50, mark(at + 310, EPOCH, 6))),
                ("the time goes back", words(40, 41, request(at + 129, 0, 1))),
                ("not at the time of the EPOCH", words(24, 25, drive(two + 51, 3, 1))),
                ("EPOCH before the last word", words(23, 24, mark(two + 50, EPOCH, 4))),
                ("an EPOCH after", words(23, 23, mark(two + 50, EPOCH, 6))),
                ("after the end of the recording", words(49, 50, mark(at + 401, EMPTY))),
                ("after the end of the recording", words(33, 34, drive(two + 80, 4, 3))),  # Goes back in a wait: 2^32 ticks later
                ("REQUEST with unknown bits", words(40, 41, request(at + 150, 0, 1) | 1 << 51)),
                ("unknown slot 5", words(40, 41, request(at + 150, 5, 1))), ("73 reply bytes, neither", words(40, 41)),
                ("70 reply bytes, neither", words(41, 42, call(at + 170, WRITE, 0, 74))),
                ("answered before it was read", words(37, 38, call(at + 110, READ, 0, 18 + 84))),
                ("ROUND without frames", words(33, 34, drive(at + 50, 0, 3))),
                ("with a time, without packets", words(48, 49, sent(2) | 1)), ("with a time, without packets", words(48, 49, sent(0))),
                ("with a time, without packets", words(48, 49, mark(0, TX_RESULT, 2 | 1 << 8))),
                ("no TX_RESULT", {"words": [w for w in good.words if w >> 32 & 255 != 3 | TX_RESULT << 2 and w != mark(at + 96, RX_END)]}),
                ("more words than arrivals.bin", words(33, 34, drive(at + 50, 4, 4))), ("count 7 of 8 words", words(42, 43, drive(at + 180, 1))),
                ("slot 0 read it before it came", later | arrival(6, at + 211, 0, 85)),
                ("slot 0: read 150 bytes, but 149 arrived", arrival(6, at + 30, 0, 84)), ("arrival 6: unknown word", arrival(6, at + 30, 5, 85)),
                ("arrival 6: unknown word", arrival(6, at + 30, 0, 0)), ("arrival 3: without a time in the window", arrival(3, None, 1, 27)),
                ("1050 ns after the end of its receive", arrival(4, at + 195, 0, 18)), ("outside the clock pairs", arrival(4, at + 9001, 0, 18)),
                ("SBARRIV v1 header", {"arrivals_version": 2}), ("SBMARKS v4 header", {"version": 3}), ("v4 writer", {"role": 1}),
                ("1 frames were lost", {"loss": 1}), ("the words don't cover", {"first": one + 1}), ("pairs don't cover", {"pairs": [one - 1000, at + 399]}),
                ("taken.bin doesn't cover", {"taken_end": at + 299}), ("taken.bin ends before", {"taken_end": at + 305}),
                # No damage: a frame that waited for its connection's output, and whose next drive got no other,
                ("more_words_than_frames=1 requests_read_before_their_round=1", later),
                # a recording that ends in a receive, with a frame that came while it ran,
                ("requests=5 scored=5", words(50, 50, drive(at + 320, 1, 1)) | {"last": at + 900, "arrivals": [*good.arrivals, (at + 600, 0, 1)]}),
                # a wait that a timeout ended after its last poll sent something, and the next one,
                ("requests=5 scored=5", words(50, 50, mark(at + 320, EMPTY))),
                # and data from before the accept, which the words of a later and smaller round have
                ("without_time=1", {"window": (at, at + 300), "arrivals": [(None, 0, 27), *good.arrivals[1:]], "words": [
                    drive(one + 5, 2), *good.words[1:7], drive(one + 30, 1, 2), *good.words[8:]]})]:
            with self.subTest(message):
                self.assertIn(message, self.read(NS(**vars(good) | change)).stderr)
