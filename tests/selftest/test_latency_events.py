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
PARTS = """execution.receive execution.read execution.turn execution.write queueing.earlier_requests queueing.later_requests
queueing.frames_without_data queueing.freeing queueing.other waiting.poll preemption.stopped preemption.cpu_taken
queueing.answer_waits not_assigned.hand_over nic""".split()
RX, RD, TURN, WR, EARLIER, LATER, NO_DATA, FREEING, REST, POLL, STOPPED, TAKEN, WAITS, HAND_OVER, NIC = PARTS
ROUND, READ, WRITE = range(3)
RX_END, READ_IN, WRITE_OUT, REQUEST, EMPTY, FREE, TX_RESULT, EPOCH = 0, 1, 2, 3, 4, 5, 12, 19
SENT, SYN, OTHER, NEITHER = 1, 2, 8, 16
FIRST_FD, EPOCH_US, NS_PER_TICK = 1022, 1_000_000_000, 10  # The slot field wraps after slot 1. 100 MHz.


call = lambda t, kind, slot, count: t & 0xffffffff | kind << 32 | (slot + FIRST_FD if kind else 0) % 1024 << 34 | count << 44
mark = lambda t, subtype, arg=0: t & 0xffffffff | 3 << 32 | subtype << 34 | arg << 40
sent = lambda packets: mark(0, TX_RESULT, packets | packets << 8)
request = lambda t, slot, replace: mark(t, REQUEST, (slot + FIRST_FD) % 1024 | replace << 10)


def write_files(root, r):
    """r.words, frames (tsc, flags, slot or EtherType, sequence number, octets), taken and gaps, all in TSC ticks."""
    start, stop = r.first - 10, r.last + 10
    unix = lambda t: EPOCH_US * 1000 + NS_PER_TICK * (t - r.window[0])
    nic = lambda t: 3 * 2**48 - 50_000 + NS_PER_TICK * (t - start)  # The 48 bits of a record wrap.
    head = struct.pack("<8sIIqqqqqqQQIIIHH", b"SBMARKS", r.version, 1, 10**9 // NS_PER_TICK, start, start, unix(start), stop,
                       unix(stop), sum(w >> 32 & 3 == ROUND for w in r.words), len(r.words), r.slots, FIRST_FD, 9 << 24, 0x1900, 1)
    peers = b"".join(struct.pack("<IHHQ", s + 1 << 24, struct.unpack("<H", struct.pack(">H", 4000 + s))[0], 0, 2**64 - 1)
                     for s in range(r.slots))
    writer = struct.pack("<IIIIQQQ", r.role, 1, 100, 100, len(r.words), r.first, r.last)
    (root / "marks").write_bytes(head + peers + writer + struct.pack(f"<{len(r.words)}Q", *r.words))
    pairs = [start - 1000, *r.pairs, stop + 50_000]
    records = [struct.pack("<QIHBB", nic(t) % 2**48 | n << 48, seq, *((who, 0xff) if flags & OTHER else (4000 + who, who + 1)), flags)
               for t, flags, who, seq, n in sorted(r.frames, key=lambda f: f[0])]
    (root / "sniff").write_bytes(struct.pack("<8sQQQQQQ", b"SBSNIFF", len(pairs), len(records), 10**6, 25, r.errors, r.drops)
                                 + b"".join(struct.pack("<QQQ", t, nic(t), 0) for t in pairs) + b"".join(records)
                                 + struct.pack("<Q", len(r.gaps)) + b"".join(struct.pack("<QQ", *g) for g in r.gaps))
    block = lambda tag, data: struct.pack("<II", ord(tag), len(data)) + data
    begin, mono = r.taken_begin, lambda t: NS_PER_TICK * (t - r.taken_begin)
    counters = [100 | 1 << 32, 0, 0, mono(r.taken_end), len(r.taken), *[0] * 21, 100, *[0] * 8, len(r.taken), *[0] * 8207]
    (root / "taken").write_bytes(
        b"".join(block("K", struct.pack("<QQQ", t, mono(t), t)) for t in (begin, r.taken_end))
        + block("T", b"".join(struct.pack("<QQII", mono(a), mono(b), kind, 0) for a, b, kind in r.taken))
        + block("C", struct.pack("<8243Q", *counters)))


def on_paper():
    """First the words that ntcp's recorder wrote in a unit test of its own, with the byte counts of real requests: connection 0
    with the GET R0. It arrives at 24 and its last byte leaves at 90. The parts of its 66 ticks:
    24-30 other (the handshake's write), 30-35 receive of 4 frames, one of them R0's, 35-40 read, 40-50 turn, 50-55 receive of 2
    frames, one with the first byte of R1, 55-70 write, 70-80 perhaps handed over, 80-90 in the card.
    After 2^32 ticks of waiting R1 (the rest of a GET) and the REPLACE R2 on connection 0 and the GETs S0 and S1 on connection 1,
    one read each. Ticks from the 100th of this part on:
    from  to  step            R1 R2 S0 S1    Arrivals: R1 10, S0 20, R2 30, an ACK 40, S1 180. Departures: R1, R2 330, S0, S1 350.
      .   50  waiting
     50   90  receive         10 10 10       and 10 for the ACK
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
    words = [call(one + 5, ROUND, 0, 2)] + [
        mark(one + 10, READ_IN), call(one + 15, READ, 0, 27), sent(2), call(one + 20, WRITE, 0, 9), sent(3),
        mark(one + 30, READ_IN), call(one + 30, ROUND, 0, 4), sent(1), mark(one + 35, RX_END), call(one + 40, READ, 0, 19),
        call(one + 50, WRITE, 0, 42), call(one + 50, ROUND, 0, 2), sent(1), mark(one + 55, RX_END), sent(2), call(one + 65, WRITE, 0, 27),
        mark(one + 70, EMPTY), sent(2), mark(one + 80, READ_IN), call(one + 81, READ, 0, 1), mark(one + 82, EMPTY), sent(1),
        mark(two + 50, EPOCH, 6), call(two + 50, ROUND, 0, 3), call(two + 60, ROUND, 0, 1), sent(255), sent(45)] + [
        mark(two + 70, READ_IN), call(two + 75, READ, 1, 27), call(two + 80, WRITE, 1, 9), sent(1), mark(two + 90, EMPTY),
        call(at + 50, ROUND, 0, 4), mark(at + 90, READ_IN), sent(1), mark(at + 96, RX_END), call(at + 110, READ, 0, 18 + 85),
        mark(at + 120, FREE, 0), mark(at + 130, FREE, 1), request(at + 150, 0, 1), call(at + 170, WRITE, 0, 69 + 4),
        call(at + 180, ROUND, 0, 1), mark(at + 200, RX_END), mark(at + 220, READ_IN), call(at + 230, READ, 1, 38), request(at + 270, 1, 0),
        call(at + 290, WRITE, 1, 138), sent(2), mark(at + 310, EMPTY)]
    ack = lambda t, slot=0: (t, SENT, slot, 0, 0)
    frames = [(one + t, *f) for t, *f in [
        (-20, SYN, 0, 99, 0), (-15, SENT | SYN, 0, 499, 0), (-10, 0, 0, 100, 27), ack(13), (21, SENT, 0, 500, 9), ack(22), ack(23),
        (22, 0, 0, 127, 0), (24, 0, 0, 127, 19), (25, 0, 0, 127, 0), (26, 0, 0, 127, 0), ack(33), (45, 0, 0, 146, 1), (46, 0, 0, 147, 0), ack(56),
        (66, SENT, 0, 509, 42), ack(67), (90, SENT, 0, 551, 27), ack(91), ack(92)]]
    frames += [(two + 10, SYN, 1, 199, 0), (two + 20, 0, 1, 200, 27), (two + 30, 0, 0, 147, 0), (two + 55, 0, 0, 147, 0),
               (two + 65, SENT | SYN, 1, 599, 0)] + [ack(two + 65)] * 299 + [(two + 85, SENT, 1, 600, 9)]
    frames += [(at + t, *f) for t, *f in [
        (0, SENT | OTHER, 0x86dd, 0, 0), (10, 0, 0, 147, 18), (20, 0, 1, 227, 19), (30, 0, 0, 165, 85), (40, 0, 1, 246, 0), ack(95),
        (180, 0, 1, 246, 19), (330, SENT, 0, 578, 73), (350, SENT, 1, 609, 138), ack(360)]]  # The last one left after the last word.
    expected = {(0, 0): (24, 66, [1.25, 5, 10, 15, 0, 2.5, 3.75 + 2.5, 0, 6, 0, 0, 0, 0, 10, 10]),
                (0, 1): (10, 320, [10, 7, 30, 15, 0, 20 + 7 + 20 + 5 + 20 + 10, 10, 10, 6, 40, 0, 10, 60, 20, 20]),
                (0, 2): (30, 300, [10, 7, 20, 15, 20 + 7 + 30 + 5 + 10, 20, 10, 10, 6, 20, 0, 10, 60, 20, 20]),
                (1, 0): (20, 330, [10, 5, 30, 10, 10 + 7 + 30 + 15, 10 + 7 + 20 + 15 + 20 + 5 + 20 + 10, 10, 10, 6, 30, 0, 10, 0, 0, 40]),
                (1, 1): (180, 170, [20, 5, 20, 10, 20 + 5 + 30 + 10, 0, 0, 0, 0, 0, 0, 10, 0, 0, 40])}
    expected = {key: (a + (0 if key == (0, 0) else 2**32 + 100), *rest) for key, (a, *rest) in expected.items()}
    return NS(version=4, role=0, errors=0, drops=0, loss=0, slots=2, words=words, frames=frames, first=one, last=at + 400, window=(one, at + 300),
              pairs=[one + 1000, two], taken=[(at + 240, at + 250, 1)], taken_begin=one, taken_end=at + 1000, gaps=[], expected=expected)


class Stop(Exception): """The recording ends."""


def simulate(seed):
    """A server that logs in every tick what it does and for whom. The sums over the ticks of a request are its parts."""
    rng, seen, jump, end = random.Random(seed), Counter(), 1900, 2500 + random.Random(seed).randint(6000, 24_000)
    some = lambda n=25: rng.randint(0, n)
    chance = lambda p: rng.random() < p
    base = (rng.randint(4, 9) << 32) + 2**56 - rng.randint(0, 30_000)  # An EPOCH doesn't hold it all. Its low half wraps in the window,
    tsc = lambda t: base + t - (t < jump) * 2**33              # and the upper one jumps in the wait before it.
    log, words, taken, gaps, staged, left, flying = [], [], [], [], [], [], []
    now = NS(word=0, kind=None, h2=[], write=None, leave=0, step=(POLL, ()), held=False, latest=NS(end=0),
             nested=math.inf, stop_at=5000, taken_first=300)
    conns = [NS(slot=s, requests=[], owner=[None] * 27, outs=[None] * 9, arrived={}, prefix=0, read=0, wrote=0, started=0, left={})
             for s in range(4)]
    for c in conns:  # What the clients send: whole requests and cut ones, some frames twice or in the wrong order, pure ACKs
        for number in range(rng.randint(30, 60)):
            replace = some(1)
            q = NS(slot=c.slot, number=number, replace=replace, start=len(c.owner), write=None, group=None, done=False)
            c.owner += [q] * (85 if replace else 19)
            c.outs += [q] * ((3 if replace else 68) + (1 if number < 128 else 2))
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
    flying = [(*f, i) for i, f in enumerate(sorted(flying, key=lambda f: f[0]))]
    polled = flying + [(math.inf, None, 0, 0, len(flying))]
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
    def send():
        batch = NS(h1=now.word, h2=None)
        now.h2.append(batch)
        count = len(staged) + (now.taken_first if not left else 0)  # The first one also has what left before the recording.
        words.extend(sent(n) for n in [255] * (count // 255) + [count % 255])
        for c, a, b in staged: depart(batch, c, a, b)
        staged.clear()
    def depart(batch, c, a, b):
        now.leave = max(now.leave, len(log)) + 1 + some()
        left.append((now.leave, SENT, c.slot, 501 + a, b - a))
        for byte in range(a, b): c.left.setdefault(byte, (now.leave, batch))
    def receive():
        during = rng.choice([3, 3, 150])  # What comes while it polls, too. Or the card's clock is a little late.
        frames = [f for f in polled[:1 + some(7)] if f[0] <= len(log) + during]
        busy = max(0, frames[-1][0] - len(log) - 3) + some()
        word(call, ROUND, 0, len(frames) + (0 if frames[0][4] else 4))  # The first one also has the SYNs.
        del polled[:len(frames)]
        shares = []
        for t, c, a, b, i in frames:
            new = {id(c.owner[byte]): c.owner[byte] for byte in range(a, b) if byte not in c.arrived and byte >= 27}
            for byte in range(a, b): c.arrived.setdefault(byte, (t, i, now.word))
            while c.prefix in c.arrived: c.prefix += 1
            shares += [(q, 1 / len(frames) / len(new)) for q in new.values()] or [(None, 1 / len(frames))]
        spend(RX, shares, busy)
        if staged and chance(.2): send(); spend(RX, shares)
    def inside(label, shares):  # A read or write with the receives in it
        while chance(.35):
            if staged and chance(.5):
                seen["RX_END without ROUND"] += 1
                spend(REST); send(); spend(REST)
            elif polled[0][0] <= len(log):
                seen["receive in " + label] += 1
                spend(label, shares)
                now.nested = len(log)
                receive()
                if chance(.3) and polled[0][0] <= len(log): receive()
            else: break
            word(mark, RX_END)
            now.nested = math.inf
        spend(label, shares)
        if staged and chance(.4): send(); spend(label, shares)
    def write(c, n):
        takers = {id(q): q for q in c.outs[c.wrote:c.wrote + n] if q}.values()
        word(call, WRITE, c.slot, n)
        w = now.latest = NS(end=None)
        cut = c.wrote + (rng.randint(1, n - 1) if chance(.2) else n)
        staged.extend((c, a, b) for a, b in [(c.wrote, cut), (cut, c.wrote + n)] if a < b)
        if chance(.05): staged.append(staged[-1])  # Sent again
        c.wrote += n
        for q in takers: q.write, q.done = w, q.out <= c.wrote
        inside(WR, [(q, 1 / len(takers)) for q in takers])
        now.write = w  # The next word ends it.
    def serve(c):
        word(mark, READ_IN)
        now.held, shares = True, []
        inside(RD, shares)
        n = c.prefix - c.read if chance(.7) or c.read < 27 else rng.randint(0, c.prefix - c.read)
        word(call, READ, c.slot, n)
        now.held = False
        owners = {id(q): q for q in c.owner[c.read:c.read + n] if q}.values()
        shares += [(q, 1 / len(owners)) for q in owners]
        c.read += n
        if c.read == 27 and not c.wrote: spend(REST); return write(c, 9)
        group = [q for q in c.requests[c.started:] if q.end <= c.read]
        seen["several requests per read"] += len(group) > 1
        seen["request over two reads"] += any(q.start < c.read - n for q in group)
        if not group: spend(REST)
        started = []
        for q in group:
            if started: word(lambda t, kind: request(t, c.slot, q.replace), REQUEST)
            started.append(q)
            q.group, c.started = started, c.started + 1
            spend(TURN, [(q, 1)])
            if chance(.2):
                seen["freeing"] += 1
                word(mark, FREE, 0); now.held = True; spend(FREEING); word(mark, FREE, 1); now.held = False
                spend(TURN, [(q, 1)])
            if q is group[-1] or chance(.2):
                if q.out - c.wrote > 20 and chance(.1): write(c, 10)
                write(c, q.out - c.wrote)

    try:
        while True:
            ready = [c for c in conns if c.prefix > c.read]
            if polled[0][0] <= len(log): receive()
            elif ready and staged and chance(.3): send(); spend(*now.step)  # A poll that only sends, between two calls
            elif not ready:
                if now.kind != EMPTY: word(mark, EMPTY)
                if len(log) >= end: raise Stop  # A wait writes no more words.
                if chance(.2): staged.append((conns[0], conns[0].wrote, conns[0].wrote))
                if staged: seen["poll only sends"] += 1; send()
                spend(POLL, (), max(0, min(polled[0][0], end) - len(log)) + some(5))
            for c in rng.sample(conns, 4):
                if c.prefix > c.read and chance(.8): serve(c)
    except Stop: last = len(log)
    # Nothing is known after the last word, and a receive without an RX_END ends a write.
    if now.latest.end is None: now.latest.end = min(now.nested, now.word)
    for batch in now.h2: batch.h2 = last
    if gaps and gaps[-1][1] > now.word:  # No word ends this stop, so nobody can tell it from waiting. The kernel's part stays.
        log[now.word:gaps[-1][1]] = [("", ())] * 100 + [(TAKEN, ())] * 11_900
    for c, a, b in staged: depart(NS(h1=now.word, h2=math.inf), c, a, b)
    log += [("", ())] * (now.leave + 1)
    open_since = min((a[2] for c in conns for byte, a in c.arrived.items() if byte >= 27
                      and not (c.owner[byte].group and all(q.done for q in c.owner[byte].group))), default=math.inf)
    window = 2500, last - rng.choice([0, 1000])
    scored = {}
    for c in conns:
        arrival, leave, out = (0, 0), (0, None), 9
        for q in c.requests:
            # The last one of its bytes and of those before them, each way
            arrival = max(arrival, *(c.arrived.get(byte, (math.inf, 0))[:2] for byte in range(q.start, q.end)))
            q.arrival = *arrival, q.number
            if not (q.group and all(p.done for p in q.group) and q.write.end <= open_since): continue
            leave = max([leave, *(c.left[byte] for byte in range(out, q.out))], key=lambda x: x[0])
            (q.leave, q.batch), out = leave, q.out
            if window[0] <= q.arrival[0] < window[1]: scored[q.slot, q.number] = q
    expected = {}
    for key, q in scored.items():
        parts, a, d, w = dict.fromkeys(PARTS, 0), q.arrival[0], q.leave, q.write.end
        seen["handed over later"] += q.batch.h1 >= w
        for t in range(a, d):
            label, shares = log[t]
            if t >= w:
                if t >= max(w, q.batch.h2): label = NIC
                elif label not in (STOPPED, TAKEN): label = WAITS if t < q.batch.h1 else HAND_OVER
                parts[label] += 1
            elif not shares: parts[REST if label in (RD, WR) else label] += 1
            for p, share in shares if t < w else ():
                parts[NO_DATA if not p else label if p is q else EARLIER if p.arrival < q.arrival else LATER] += share
        expected[key] = a - window[0], d - a, list(parts.values())
    frames = [(t, flags, who, seq % 2**32, n) for t, flags, who, seq, n in
              [(-100, SYN, s, 100, 0) for s in range(4)] + [(-90, SENT | OTHER, 0x0806, 0, 0)] * 2 * (now.taken_first - 4)
              + [(-80, SENT | SYN, s, 500, 0) for s in range(4)] + left + [(t, SENT | OTHER, 0x86dd, 0, 0) for t in range(0, last, 999)]
              + [(t, NEITHER | OTHER, 0x86dd, 0, 0) for t in range(500, last, 999)]
              + [(t, 0, c.slot, 101 + a, b - a) for t, c, a, b, i in flying if i < polled[0][4] or t > last + 10]]
    absolute = lambda pieces: [(tsc(a), tsc(b), *kind) for a, b, *kind in pieces]
    return NS(version=4, role=0, errors=0, drops=0, loss=0, slots=4, words=words, frames=[(tsc(t), *f) for t, *f in frames], first=tsc(0),
              last=tsc(last), window=tuple(map(tsc, window)), pairs=[tsc(jump - 1), tsc(jump)], taken=absolute(taken),
              taken_begin=tsc(2000), taken_end=tsc(len(log)) + 9, gaps=absolute(gaps), expected=expected, seen=seen)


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
        return subprocess.run([self.program, *(self.root / name for name in ("marks", "sniff", "taken")), str(EPOCH_US), f"{seconds:.9f}",
                               str(r.loss), self.root / "requests.csv"], capture_output=True, text=True, timeout=60)

    def check(self, r):
        run = self.read(r)
        if not r.expected: return self.assertIn("no request in the measurement window", run.stderr)
        self.assertEqual(run.returncode, 0, run.stderr)
        got = {}
        for row in csv.DictReader(io.StringIO((self.root / "requests.csv").read_text())):
            got[int(row["slot"]), int(row["request"])] = (int(row["A"]), int(row["D"]) - int(row["A"]), [float(row[p]) for p in PARTS])
        self.assertEqual(got.keys(), r.expected.keys())
        for key, (arrival, total, parts) in r.expected.items():
            self.assertEqual(got[key][:2], (arrival, total), key)
            self.assertAlmostEqual(sum(parts), total, msg=key)
            for name, a, b in zip(PARTS, got[key][2], parts): self.assertAlmostEqual(a, b * NS_PER_TICK, 2, (key, name))
        totals = sorted(total for _, total, _ in r.expected.values())
        ranked = lambda share: totals[math.ceil(len(totals) * share / 1000) - 1]
        *rows, last = csv.DictReader(io.StringIO(run.stdout))
        for i, (column, low, high) in enumerate([("mean_ns", 0, 1000), ("around_p50_mean_ns", 495, 505), ("around_p99_mean_ns", 989, 991)]):
            band = [[*parts, total] for _, total, parts in r.expected.values() if (not low or ranked(low) <= total) and total <= ranked(high)]
            for row, values in zip([*rows, last], zip(*band), strict=True):
                self.assertAlmostEqual(float(row[column]), sum(values) * NS_PER_TICK / len(band), 2)
            self.assertEqual(last["requests"].split("/")[i], str(len(band)))

    def test_on_paper(self):
        r = on_paper()
        self.check(r)
        # Without any TX_RESULT nobody knows a hand-over, and the receive at 90 that only sent leaves no word.
        r.words = [w for w in r.words if w >> 32 & 255 != 3 | TX_RESULT << 2 and w != mark((6 << 32) + 196, RX_END)]
        unknown = {TAKEN: 0, WAITS: 0, HAND_OVER: 110, NIC: 0}
        for key, change in {(0, 0): {HAND_OVER: 20, NIC: 0}, (0, 1): {RD: 10, LATER: 85, REST: 0, **unknown},
                            (0, 2): {RD: 10, EARLIER: 75, REST: 0, **unknown},
                            (1, 0): {EARLIER: 65, LATER: 110, REST: 0, HAND_OVER: 40, NIC: 0}, (1, 1): {HAND_OVER: 40, NIC: 0}}.items():
            arrival, total, parts = r.expected[key]
            r.expected[key] = arrival, total, [*(dict(zip(PARTS, parts)) | change).values()]
        self.check(r)

    def test_random(self):
        seen = Counter()
        for seed in range(4):
            with self.subTest(seed=seed):
                r = simulate(seed)
                seen += r.seen
                self.check(r)
        self.assertEqual(len(seen), 10, seen)

    def test_damaged(self):
        one, two, at = 5 << 32, 6 << 32, (6 << 32) + 100
        for message, first, last, words in [  # The words from the first to before the last one are replaced.
                ("word 17: unknown kind", 17, 18, [mark(one + 70, WRITE_OUT)]), ("word 1: READ without its READ_IN", 1, 2, []),
                ("word 3: READ_IN without its READ", 2, 3, []), ("READ without the RX_END", 9, 10, []),
                ("RX_END outside a read or write", 34, 35, []), ("neither got nor sent", 35, 36, []),
                ("FREE 0 without its FREE 1", 39, 40, []), ("FREE 1 without its FREE 0", 38, 39, []),
                ("the words end in", 39, 50, []), ("the words end in", 49, 50, [mark(at + 310, EPOCH, 6)]),
                ("the time goes back", 40, 41, [request(at + 129, 0, 1)]),
                ("not at the time of the EPOCH", 24, 25, [call(two + 51, ROUND, 0, 3)]),
                ("EPOCH before the last word", 23, 24, [mark(two + 50, EPOCH, 4)]), ("an EPOCH after", 23, 23, [mark(two + 50, EPOCH, 6)]),
                ("after the end of the recording", 49, 50, [mark(at + 401, EMPTY)]),
                ("after the end of the recording", 33, 34, [call(two + 80, ROUND, 0, 4)]),  # Goes back in a wait: 2^32 ticks later
                ("REQUEST with unknown bits", 40, 41, [request(at + 150, 0, 1) | 1 << 51]), ("unknown slot 5", 40, 41, [request(at + 150, 5, 1)]),
                ("73 reply bytes, neither", 40, 41, []), ("70 reply bytes, neither", 41, 42, [call(at + 170, WRITE, 0, 74)]),
                ("answered before it was read", 37, 38, [call(at + 110, READ, 0, 18 + 84)]),
                ("without frames", 33, 34, [call(at + 50, ROUND, 0, 0)]), ("fewer received frames", 33, 34, [call(at + 50, ROUND, 0, 5)]),
                ("more received frames", 33, 34, [call(at + 50, ROUND, 0, 3)]), ("accepted packets", 48, 49, [sent(4)]),
                ("before its hand-over", 26, 27, []), ("before its hand-over", 31, 36, [*on_paper().words[32:35], sent(2)]), ("with a time or with refused", 48, 49, [sent(2) | 1]),
                ("with a time or with refused", 48, 49, [mark(0, TX_RESULT, 2 | 1 << 8)])]:
            with self.subTest(message, first=first):
                r = on_paper()
                r.words[first:last] = words
                self.assertIn(message, self.read(r).stderr)
        # 30 GETs in one frame, and their replies in one packet that the card cuts in two, with an ACK between. Then one more.
        long = {"slots": 2, "first": at, "last": at + 600, "window": (at, at + 590), "pairs": [], "taken": [], "taken_begin": at, "words": [
            call(at + 1, ROUND, 0, 2), mark(at + 2, READ_IN), call(at + 3, READ, 0, 27), call(at + 4, WRITE, 0, 9), sent(2), mark(at + 20, EMPTY),
            call(at + 100, ROUND, 0, 1), mark(at + 110, READ_IN), call(at + 120, READ, 0, 30 * 19),
            *[request(at + 120 + 10 * i, 0, 0) for i in range(1, 30)], call(at + 420, WRITE, 0, 30 * 69), sent(2), mark(at + 430, EMPTY),
            call(at + 500, ROUND, 0, 1), mark(at + 510, READ_IN), call(at + 520, READ, 0, 19), call(at + 530, WRITE, 0, 69), sent(1), mark(at + 540, EMPTY)],
            "frames": [(at + t, *f) for t, *f in [
                (-5, SYN, 0, 99, 0), (-3, 0, 0, 100, 27), (-2, SENT | SYN, 0, 499, 0), (15, SENT, 0, 500, 9), (90, 0, 0, 127, 570), (440, SENT, 0, 509, 1448), (440, SENT, 1, 0, 0),
                (441, SENT, 0, 1957, 622), (490, 0, 0, 697, 19), (535, SENT, 0, 2579, 69)]]}
        late = lambda old, new: {"frames": [(at + new, *f) if t == at + old else (t, *f) for t, *f in on_paper().frames]}
        for message, change in [
                ("ring_loss=1", {"loss": 1}), ("errors=1", {"errors": 1}), ("drops=1", {"drops": 1}), ("writer", {"role": 1}),
                ("header", {"version": 3}), ("words don't cover", {"first": one + 1}), ("taken.bin doesn't cover", {"taken_end": at + 299}),
                ("the clocks differ", late(10, 310) | {"window": (one, at + 390)}), ("before its hand-over", late(330, 180)),
                # No damage: a wait that a timeout ended after its last poll sent something, and the next one
                ("requests=5 scored=5", {"words": [*on_paper().words, mark(at + 320, EMPTY)]}),
                ("cut_by_card=1 sent_after_last_word=0", long), ("requests=31 scored=31", long),
                # an ARP request of the server, which the sniffer has twice,
                ("cut_by_card=0 sent_after_last_word=1", {"words": [sent(3) if i == 48 else w for i, w in enumerate(on_paper().words)],
                                                          "frames": [*on_paper().frames, *[(at + 305, SENT | OTHER, 0x0806, 0, 0)] * 2]}),
                # a packet from before the window that the words note too late,
                ("sent_noted_late=1", {"window": (at, at + 300), "words": [
                    sent(2) if i == 35 else w for i, w in enumerate(on_paper().words) if i != 31]}),
                # and an ARP request after the last poll
                ("received_after_last_poll=1", {"last": at + 900, "frames": [*on_paper().frames, (at + 500, OTHER | NEITHER, 0x0806, 0, 0)]})]:
            with self.subTest(message):
                self.assertIn(message, self.read(NS(**vars(on_paper()) | change)).stderr)
