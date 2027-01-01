"""A made-up server that writes a latency record (deps/latency-record) and knows the truth about every request.

It plays one CPU step by step: frames arrive at a card, a poll loop in ntcp's manner takes them in rounds, an application
in masstree's manner serves one request a turn, answers are staged and flushed. Two things come out of one play: the
record, written by the rules of the format, and a diary of every step with the frame or request it was for. The truth is
read off the diary by going through a request's life step by step, with none of the program's arithmetic (it has running
sums and shares of a round; here each frame has its own step). The packing below follows the format's description and
imports nothing from the program.

Times are TSC cycles. Python 3.10+ stdlib only.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import deque
from dataclasses import dataclass, field
from itertools import groupby
import math
import random
import struct
from typing import Callable, Iterable, Optional

TSC_HZ = 2_394_000_000
CARD_HZ = 156_250_000
US = TSC_HZ // 1_000_000
MS = 1000 * US
MAX_FRAME_DATA = 1448
FLAG_SOFTWARE_POLL = 8  # ntcp H_FLAGS or the optional 18th word of Linux M

PARTS = ("execution.receive", "execution.own_turn", "queueing.earlier_requests", "queueing.batching.later_requests",
         "queueing.batching.answer_waits", "queueing.frames_without_data", "queueing.system.freeing", "queueing.system.other",
         "sync.poll", "sync.missing_octets", "sync.answer_held_while_idle", "preemption.cpu_taken",
         "preemption.machine_stopped")
OWN_TURN, EARLIER, LATER = PARTS[1:4]


@dataclass(eq=False)
class Frame:
    arrival: int
    conn: int
    begin: int = 0  # place in the connection's stream; begin == end: no data
    end: int = 0
    slow: bool = False  # taken off the fast path although it is in order
    room: Optional[int] = None  # the stack has no room for octets from here on
    sent_as: tuple[int, ...] = ()  # ends of the frames that the client had sent before it sent them again as this one
    order: int = -1  # among all frames, by arrival
    cost: int = 0


@dataclass(eq=False)
class Request:
    conn: int
    fd: int
    begin: int
    end: int
    brought_by: list[Frame] = field(default_factory=list)  # the frames whose octets it is made of
    arrival: int = 0  # of its last octet to come
    key: tuple[int, int] = (0, 0)  # its place in the order of arrival: that octet's frame, then the order in the stream
    complete: int = 0  # arrival of the last octet up to its end
    readable: int = 0  # when the stack had them all
    round_start: int = 0
    work_start: int = 0
    work_end: int = 0
    written: int = 0  # end of the write that took the answer
    handed: Optional[int] = None
    flush: int = 0  # the flush that took the answer



@dataclass
class Connection:
    fd: int
    slot: int
    first: int
    accepted: int
    ends: deque[int] = field(default_factory=deque)  # of the requests not served yet
    owners: list[tuple[int, int, Frame]] = field(default_factory=list)  # accepted octets and who brought them
    early: dict[int, Frame] = field(default_factory=dict)  # octets behind a gap: whose copy of each came first
    newest: int = 0
    buffered: int = 0  # octets the application has read
    served: int = 0
    answered: int = 0  # octets of the answers written so far, each as long as its request
    holding: int = 0  # the last of these, which ntcp holds back
    kept: list[Request] = field(default_factory=list)
    ready: bool = False
    told: bool = False  # data came since its last read
    readable_at: list[tuple[int, int, int]] = field(default_factory=list)  # (accepted, when, start of the round)


@dataclass
class Record:
    """The sections as lists of words or tuples, so that a test can damage one thing."""
    header: dict[str, int]
    counters: list[list[int]]
    lost: list[int]
    flush_excess: int = 0  # not in the file: what the program must find
    partial_bursts: int = 0
    f: list[int] = field(default_factory=list)
    s: list[list[int]] = field(default_factory=list)  # full time, fd, flushes, end, octets left in the buffer
    r: list[list[int]] = field(default_factory=list)  # full time, place of F, frames, flushes
    x: list[list[int]] = field(default_factory=list)
    conn_start: list[list[int]] = field(default_factory=list)
    conn_end: list[list[int]] = field(default_factory=list)
    pairs: list[list[int]] = field(default_factory=list)
    stops: list[tuple[int, int]] = field(default_factory=list)
    unused: list[tuple[int, int, int]] = field(default_factory=list)  # the last section: always empty
    miscounted: list[list[int]] = field(default_factory=lambda: [[0, 0, 0] for _ in range(7)])  # F S R X P W, unused: produced, emptied, on disk
    reading_times: list[int] = field(default_factory=lambda: [0, 0])
    readings: list[list[int]] = field(default_factory=lambda: [[0, 0] for _ in range(19)])

    def request_words(self) -> list[int]:
        # A round or an empty turn also reports flushes, but only S advances the high half of the request clock.
        other = [(t, n) for t, _, _, n in self.r] + [(x[2], x[6]) for x in self.x if x[0] == 4]
        other.sort(reverse=True)
        high, seen = self.header["start"] >> 32, self.counters[5][0]
        words = []
        for t, fd, flushes, end, left in self.s:
            while other and other[-1][0] <= t:
                _, seen = other.pop()
            ext = left != 0 or t >> 32 != high or flushes != seen
            high, seen = t >> 32, flushes
            words.append(t & 0xFFFFFFFF | fd << 32 | (left != 0) << 46 | ext << 47 | (end & 0xFFFF) << 48)
            if ext:
                words.append(high | left << 32 | (flushes & 0xFFFF) << 48)
        return words

    def to_bytes(self) -> bytes:
        s = self.request_words()
        sections = [
            (struct.pack(f"<{len(self.f)}Q", *self.f), 8, len(self.f)),
            (struct.pack(f"<{len(s)}Q", *s), 8, len(s)),
            (b"".join(struct.pack("<QIHH", t, place & 0xFFFFFFFF, frames, flushes & 0xFFFF) for t, place, frames, flushes in self.r),
             16, len(self.r)),
            (b"".join(struct.pack("<IIQQQQQQQ", *x) for x in self.x), 64, len(self.x)),
            (b"".join(struct.pack("<IIIIQQQ", *c) for c in self.conn_start), 40, len(self.conn_start)),
            (b"".join(struct.pack("<IIIIQQQ", *c) for c in self.conn_end), 40, len(self.conn_end)),
            (b"".join(struct.pack("<QQQ", *p) for p in self.pairs), 24, len(self.pairs)),
            (b"".join(struct.pack("<QQ", *p) for p in self.stops), 16, len(self.stops)),
            (b"".join(struct.pack("<QQII", *p, 0) for p in self.unused), 24, len(self.unused)),
        ]
        h = self.header
        head = struct.pack("<8sIIQQQQIIQQQ", b"SBLATREC", h["version"], 4096, h["tsc_hz"], h["card_hz"], h["start"], h["end"],
                           h["flags"], h["max_data"], h["stop_threshold"], h["place_start"], h["place_end"])
        head += b"".join(struct.pack("<QQ", *c) for c in self.counters) + struct.pack("<7Q", *self.lost)
        head += struct.pack("<3Q", 0, 0, self.partial_bursts)
        body = bytearray()
        for data, size, count in sections:
            body += b"\0" * (-(4096 + len(body)) % 64)
            head += struct.pack("<QQII", 4096 + len(body), count, size, 0)
            body += data
        head = head.ljust(512, b"\0")
        for section, off in zip((self.f, s, self.r, self.x, self.pairs, self.stops, self.unused), self.miscounted):
            head += struct.pack("<3Q", *(len(section) + n for n in off))
        head = head.ljust(704, b"\0") + struct.pack("<IIQQQ", 7, 4321, *self.reading_times, h["count_from"])
        head += b"".join(struct.pack("<QQ", *row) for row in self.readings)
        active = 1_700_000_000_123_456_789
        head += struct.pack("<3Q", *(active + (h[k] - h["start"]) * 1_000_000_000 // h["tsc_hz"]
                                    for k in ("start", "count_from", "end")))
        return head.ljust(4096, b"\0") + bytes(body)


@dataclass
class Loader:
    """What stackbench-linux-record writes beside the record, times in ns of CLOCK_MONOTONIC."""
    pieces: list[tuple[int, int, int]]  # begin, end, kind: 1 interrupt, 2 thread, 3 softirqs, 5 idle; in the order of their ends
    clocks: list[tuple[int, int, int]]  # TSC, ns, TSC
    begin: int
    end: int
    tid: int = 4321
    cpu: int = 7
    port: int = 0
    running: int = 4321  # another one than tid: the loader wrote the last piece itself
    lost: int = 0
    unmatched: int = 1
    too_deep: int = 0
    frames: int = 0  # words of F
    written_off: int = 0  # the programs' count and the loader's, off the pieces in the file
    read_off: int = 0

    def to_bytes(self) -> bytes:
        def block(tag: bytes, data: bytes) -> bytes:
            return struct.pack("<4sI", tag, len(data)) + data
        # Above the kind stand the softirqs that ran in the piece, here NET_RX.
        pieces = [struct.pack("<QQII", begin, end, kind | (kind in (1, 3)) << 11, 99) for begin, end, kind in self.pieces]
        written, half = len(pieces) - (self.running != self.tid), len(pieces) // 2
        clocks = [block(b"K", struct.pack("<QQQ", *c)) for c in self.clocks]
        counters = struct.pack("<4I2Q", self.tid, self.cpu, self.port, 80, self.begin, self.end)
        counters += struct.pack("<2Q2I144xQ4I56xQ120x", written + self.written_off, self.lost, 0, 0, self.begin, self.running,
                                self.unmatched, self.too_deep, 1, written + self.read_off)
        counters += (bytes(256 * self.cpu) + struct.pack("<Q", self.frames)).ljust(256 * 256, b"\0")
        return b"".join([clocks[0], block(b"T", b"".join(pieces[:half])), *clocks[1:-1], block(b"T", b"".join(pieces[half:])),
                         clocks[-1], block(b"C", counters)])


def card_clock(start: int, base: int, ppm: float = 0.0, swing_ppm: float = 0.0, period_s: float = 1.0,
               hz: int = CARD_HZ) -> Callable[[int], int]:
    """The card's ticks at a TSC time: a constant deviation and one that swings."""
    def ticks(t: int) -> int:
        s = (t - start) / TSC_HZ
        swing = swing_ppm * 1e-6 * period_s / (2 * math.pi) * (1 - math.cos(2 * math.pi * s / period_s))
        return base + math.floor(hz * (s * (1 + ppm * 1e-6) + swing))
    return ticks


@dataclass
class Setup:
    """One made-up case."""
    frames: list[Frame]
    requests: dict[int, list[int]]  # connection: ends of its requests in the stream
    length: int
    start: int = 7 * (1 << 40) + 12345
    record_from: int = 0  # the recorder starts this long after `start`
    first_seq: Callable[[int], int] = lambda conn: 1000 + 77 * conn
    clock: Optional[Callable[[int], int]] = None
    pair_every: int = MS
    pair_width: int = 0
    pair_jitter: float = 0.0  # how far from the middle of a pair the card is read, as a share of the half width
    stops: list[tuple[int, int]] = field(default_factory=list)  # from `start`
    taken: Optional[list[tuple[int, int, int]]] = None  # pieces of the loader's file, with their kind; None: no such file
    frame_cost: Callable[[random.Random], int] = lambda rng: 250
    turn_cost: Callable[[random.Random], int] = lambda rng: rng.randrange(1200, 2600)
    freeing: Callable[[int], int] = lambda nth: 0  # cycles of freeing in the n-th turn
    hold: float = 0.0  # share of the writes that ntcp holds back
    reorder_in_round: bool = False  # the stack takes a burst's frames in another order than they came
    merge: bool = False  # the stack takes a connection's frames that follow each other in a burst in one go
    count_from: int = 0  # the header's H_COUNT_FROM, from the recorder's start
    openings: dict[int, tuple[int, int, int]] = field(default_factory=dict)  # conn: fd, slot, opened after (from start)
    closings: dict[int, int] = field(default_factory=dict)  # conn: closed after
    seed: int = 1


WRITE_COST = 700
EMPTY_ROUND = 180
EMPTY_TURN = 150
VISIBLE_AFTER = 1400  # from the card's stamp until the poll can find the frame
CALL_GAP = 200 * US


class Server:
    def __init__(self, setup: Setup) -> None:
        self.setup = setup
        self.rng = random.Random(setup.seed)
        self.t = setup.start
        self.limit = setup.start + setup.length
        # From edge to edge: a moment in which the machine stands still is that, whatever else claims it.
        pieces = setup.taken or []
        claims = {"preemption.machine_stopped": setup.stops, "preemption.cpu_taken": [p[:2] for p in pieces if p[2] != 5],
                  "sleep": [p[:2] for p in pieces if p[2] == 5]}
        edges = sorted({edge for spans in claims.values() for span in spans for edge in span})
        self.cuts = [(setup.start + a, setup.start + b, what) for a, b in zip(edges, edges[1:])
                     if (what := next((w for w, spans in claims.items() if any(x <= a and b <= y for x, y in spans)), None))]
        self.next_cut = 0
        self.clock = setup.clock or card_clock(setup.start, 5 << 34)
        frames = sorted(setup.frames, key=lambda f: f.arrival)
        for i, f in enumerate(frames):
            f.order = i
            f.arrival += setup.start
            assert i == 0 or f.arrival > frames[i - 1].arrival, "two frames at once"
        self.frames, self.next_frame = frames, 0
        self.conns: dict[int, Connection] = {}
        for c, ends in setup.requests.items():
            if c not in setup.openings:
                self.open(c, 3 + c, 3 * c + 1, ends)
        self.ready: deque[int] = deque()
        self.staged: list[Request] = []
        self.staged_writes = 0
        self.held: list[Request] = []
        self.burst: set[int] = set()  # connections of the last burst without an answer yet
        self.last_round = self.t
        self.turns = 0
        self.diary: list[tuple[int, int, str, object]] = []  # begin, end, what, whose
        self.done: list[Request] = []
        self.flushes = self.flushes_seen = 5
        self.data_frames, self.received, self.served = 11, 17, 23
        self.rec: Optional[Record] = None
        self.loader: Optional[Loader] = None
        self.unseen: set[int] = set()  # frames that waited behind a gap when the recorder began: they have no entry
        self.seen_again = 0  # octets of theirs that came once more while they waited: these copies have one
        self.repeated_in_order = 0  # entries that say "in order" of frames that brought nothing new
        self.place = 1000
        self.last_entry = ""
        self.play()

    # --- the machine ---

    def open(self, c: int, fd: int, slot: int, ends: Iterable[int]) -> None:
        self.conns[c] = Connection(fd, slot, self.setup.first_seq(c) & 0xFFFFFFFF, 0, deque(ends))

    def step(self, what: str, whose: object, cycles: int) -> None:
        """The CPU works for `cycles`, however long that takes with the stops in between."""
        while cycles:
            cut = self.cuts[self.next_cut] if self.next_cut < len(self.cuts) else None
            if cut and cut[0] <= self.t:
                self.leave_cut()
                continue
            run = min(cycles, cut[0] - self.t) if cut else cycles
            self.diary.append((self.t, self.t + run, what, whose))
            self.t += run
            cycles -= run

    def leave_cut(self) -> None:
        begin, end, what = self.cuts[self.next_cut]
        self.next_cut += 1
        if end > self.t:
            self.diary.append((self.t, end, what, None))
            self.t = end

    def poll_until(self, until: int) -> None:
        while self.t < until:
            cut = self.cuts[self.next_cut] if self.next_cut < len(self.cuts) else None
            if cut and cut[0] <= self.t:
                self.leave_cut()
                continue
            self.step("poll", None, min(until, cut[0] if cut else until) - self.t)

    # --- the recorder ---

    def rare(self, kind: int, arg: int, tsc: int, a: int = 0, b: int = 0, c: int = 0) -> None:
        if self.rec:
            self.rec.x.append([kind, arg, tsc, self.place, len(self.rec.s), len(self.rec.r), a, b, c])

    def flushed(self) -> int:
        assert self.rec is not None
        self.rec.flush_excess += max(0, self.flushes - self.flushes_seen - 1)
        self.flushes_seen = self.flushes
        return self.flushes

    def write_round(self, start: int, place: int, frames: int, inside: int) -> None:
        if not self.rec or (frames == 0 and self.last_entry == "poll" and self.flushes == self.flushes_seen):
            return
        self.rec.r.append([start, place, frames, self.flushed()])
        self.last_entry = "round" if frames else "poll"
        if inside:
            self.rare(2, inside, self.t)

    def write_request(self, c: Connection, start: int, end: int) -> None:
        self.served += 1
        if not self.rec:
            return
        self.rec.s.append([start, c.fd, self.flushed(), end, c.buffered - end])
        self.last_entry = "request"

    def write_empty_turn(self, c: Connection, start: int, wrote: bool) -> None:
        if self.rec:
            self.rare(4, c.fd | wrote << 16, start, self.flushed())
        self.last_entry = "turn"

    def write_words(self, *words: int) -> None:
        self.place += len(words)
        if self.rec:
            self.rec.f.extend(words)

    def log_frame(self, c: Connection, f: Frame, in_order: bool, following: int, alone: bool) -> None:
        """`following`: the octet that ntcp says it expects after the frame."""
        self.data_frames += 1
        stamp = self.clock(f.arrival) & 0xFFFFFFFF
        if in_order and alone and not f.slow and following == f.end:
            self.write_words(stamp | c.slot << 32 | (f.end - f.begin) << 48)
            return
        mark = 0 if f.room is None else 1 if f.room == f.begin else 2
        self.write_words(stamp | 0xFFFF << 32 | (f.end - f.begin) << 48,
                         (c.first + f.begin) & 0xFFFFFFFF | c.slot << 32 | in_order << 48 | mark << 50, (c.first + following) & 0xFFFFFFFF)

    def table(self) -> list[list[int]]:
        return [[c.fd, c.slot, c.first, (c.first + c.accepted) & 0xFFFFFFFF, c.buffered, c.served,
                 (c.first + max(c.early, default=c.accepted - 1) + 1) & 0xFFFFFFFF] for c in self.conns.values()]

    def begin_record(self) -> None:
        self.rec = Record({"version": 8, "tsc_hz": TSC_HZ, "card_hz": CARD_HZ, "start": self.t, "end": 0,
                           "count_from": self.t + self.setup.count_from,
                           "flags": 6, "max_data": MAX_FRAME_DATA, "stop_threshold": 20 * US,
                           "place_start": self.place, "place_end": 0}, self.counts(), [0] * 7, conn_start=self.table())
        self.unseen = {id(f) for c in self.conns.values() for f in c.early.values()}
        self.unknown = {(k, end) for k, c in self.conns.items() if c.early for last in [max(c.early)]
                        for begin, end in zip([c.served, *c.ends], c.ends) if c.accepted < end and begin <= last}
        self.flushes_seen = self.flushes
        self.last_entry = ""

    def counts(self) -> list[list[int]]:
        return [[n, n] for n in (self.data_frames, 0, 3, self.received, self.served, self.flushes)]

    def end_record(self) -> None:
        rec = self.rec
        assert rec is not None
        rec.header.update(end=self.t, place_end=self.place)
        rec.counters = [[a[0], b[0]] for a, b in zip(rec.counters, self.counts())]
        rec.conn_end = self.table()
        s = self.setup
        t = rec.header["start"] - s.pair_every
        while t < self.t + 2 * s.pair_every:
            half = s.pair_width // 2
            read = t + round(half * s.pair_jitter * self.rng.uniform(-1, 1))
            rec.pairs.append([t - half, self.clock(read), t + half])
            t += s.pair_every
        rec.stops = [(s.start + a, s.start + b) for a, b in s.stops if s.start + b > rec.header["start"] and s.start + a < self.t]
        rec.reading_times = [rec.header["start"] - 20 * US, self.t + 20 * US]
        ran = round((self.t - rec.header["start"]) / TSC_HZ * 1e9 * 0.97)
        rec.readings = [[row * 1000, row * 1000 + n] for row, n in enumerate([8, 1, 0, 0, 2, 1, 0, 3] + [0] * 8 + [1, 9000, ran])]
        if s.taken is not None:
            ns = card_clock(s.start, 987 * 10**12, ppm=50, hz=10**9)
            first, step = rec.header["start"] - MS, (self.t - rec.header["start"] + 2 * MS) // 4
            self.loader = Loader(
                [(ns(s.start + a), ns(s.start + b), kind) for a, b, kind in sorted(s.taken, key=lambda p: p[1])],
                [(t - 30, ns(t), t + 30) for t in range(first, first + 5 * step, step)], ns(first + 100), ns(self.t + MS // 2))

    # --- the stack ---

    def visible(self) -> Optional[int]:
        return self.frames[self.next_frame].arrival + VISIBLE_AFTER if self.next_frame < len(self.frames) else None

    def flush(self) -> None:
        self.flushes += 1
        for r in self.staged:
            r.handed, r.flush = self.t, self.flushes
        self.staged, self.staged_writes = [], 0

    def receive(self, inside: int = 0) -> int:
        """One round; its frames' connections become ready."""
        start, place = self.t, self.place
        self.last_round = start
        if self.held:
            for c in self.conns.values():
                c.holding = 0
            self.staged += self.held
            self.held = []
            self.staged_writes += 1
        if self.staged_writes:
            self.flush()
        total = 0
        self.burst = set()
        while True:
            burst = []
            while len(burst) < 64 and (v := self.visible()) is not None and v <= self.t:
                burst.append(self.frames[self.next_frame])
                self.next_frame += 1
            if self.setup.reorder_in_round:
                burst = self.swap_connections(burst)
            together = (lambda f: (f.conn, f.begin < f.end)) if self.setup.merge else id
            for _, frames in groupby(burst, together):
                run = list(frames)
                for f in run:
                    self.step("frame", f, f.cost or self.setup.frame_cost(self.rng))
                self.accept([f for f in run if f.begin < f.end], start)
            total += len(burst)
            if len(burst) < 64 or total >= 300:
                break
        self.received += total
        if total == 0 and self.ready:
            self.step("empty", None, EMPTY_ROUND)
        elif total == 0 and inside:
            self.step("empty round inside", None, EMPTY_ROUND)
        self.write_round(start, place, total, inside)
        return total

    @staticmethod
    def swap_connections(burst: list[Frame]) -> list[Frame]:
        """Neighbours change places unless they are of one connection."""
        out = list(burst)
        for i in range(0, len(out) - 1, 2):
            if out[i].conn != out[i + 1].conn:
                out[i], out[i + 1] = out[i + 1], out[i]
        return out

    def accept(self, run: list[Frame], round_start: int) -> None:
        """Frames with data of one connection that the stack takes in one go: mostly one."""
        if not run:
            return
        conn = run[0].conn
        c = self.conns[conn]
        was, waiting = c.accepted, bool(c.early)
        for f in run:
            end = f.end if f.room is None else f.room
            if f.begin > c.accepted:
                self.seen_again += sum(id(c.early.get(octet)) in self.unseen for octet in range(f.begin, f.end))
                for octet in range(f.begin, end):
                    c.early.setdefault(octet, f)
                continue
            while owner := c.early.pop(c.accepted, None) or (f if c.accepted < end else None):
                begin = c.owners.pop()[0] if c.owners and c.owners[-1][1:] == (c.accepted, owner) else c.accepted
                c.accepted = c.accepted + 1 if c.early or owner is not f else end
                c.owners.append((begin, c.accepted, owner))
        # ntcp tells of each frame what it would have expected after it, had the ones behind it not come yet; only the last
        # one's entry knows of the octets that had waited.
        following = was
        for f in run:
            in_order = f.begin == following
            if f is run[-1]:
                following = c.accepted
            elif f.begin <= following <= f.end:
                following = min(f.end, c.accepted)
            self.log_frame(c, f, in_order, following, len(run) == 1 and not waiting)
            self.repeated_in_order += in_order and all(owner is not f for _, _, owner in c.owners)
        if c.accepted > was:
            c.readable_at.append((c.accepted, self.t, round_start))
            self.burst.add(conn)
            c.told = True
            if not c.ready:
                c.ready = True
                self.ready.append(conn)

    def maybe_receive(self, call: int) -> None:
        if self.t - self.last_round >= CALL_GAP:
            self.receive(call)

    def write(self, c: Connection, conn: int, answers: list[Request]) -> None:
        self.step("write", answers, WRITE_COST)
        for r in answers:
            r.written = self.t
        self.burst.discard(conn)
        length = sum(r.end - r.begin for r in answers)
        c.answered += length
        if self.setup.hold and self.rng.random() < self.setup.hold:
            # What joins a held answer is written with it: the same start, more octets. The server's stream begins with the
            # number of the client's, so that a held answer looks like octets the client sent.
            c.holding += length
            self.write_words(0xFFFF << 32 | c.holding << 48,
                             (c.first + c.answered - c.holding) & 0xFFFFFFFF | c.slot << 32 | 1 << 49, 0)
            self.held += answers
            return
        self.staged += answers
        self.staged_writes += 1
        if self.staged_writes >= 8 or not self.burst:
            self.flush()

    # --- the application ---

    def turn(self, conn: int) -> None:
        c = self.conns[conn]
        c.ready = False
        self.turns += 1
        if not (c.ends and c.ends[0] <= c.buffered):  # no whole request in the buffer: read
            if c.kept:
                self.write_empty_turn(c, self.t, True)
                self.write(c, conn, c.kept)
                c.kept = []
            self.maybe_receive(1)
            c.told = False
            got = c.accepted > c.buffered
            c.buffered = c.accepted
            if not got or not (c.ends and c.ends[0] <= c.buffered):
                self.write_empty_turn(c, self.t, False)
                self.step("empty turn", None, EMPTY_TURN)
                if c.told and not c.ready:
                    c.ready = True
                    self.ready.append(conn)
                return
        end = c.ends.popleft()
        r = Request(conn, c.fd, c.served, end)
        r.brought_by = self.owners_of(c, r)
        r.arrival, r.key = max(f.arrival for f in r.brought_by), (max(f.order for f in r.brought_by), end)
        r.complete = c.newest
        _, r.readable, r.round_start = next(x for x in c.readable_at if x[0] >= end)
        c.readable_at = [x for x in c.readable_at if x[0] >= end]
        c.served = end
        kept = c.buffered > end
        r.work_start = self.t
        self.write_request(c, self.t, end)
        work = self.setup.turn_cost(self.rng)
        self.step("turn", r, work // 2)
        if freeing := self.setup.freeing(self.turns):
            begin = self.t
            self.step("freeing", None, freeing)
            self.rare(3, 0, begin, self.t)
        self.step("turn", r, work - work // 2)
        if kept:
            c.kept.append(r)
        else:
            self.maybe_receive(2)
            answers, c.kept = c.kept + [r], []
            self.write_own(c, conn, answers, r)
        r.work_end = self.t
        self.done.append(r)
        if (kept or c.told) and not c.ready:
            c.ready = True
            self.ready.append(conn)

    def write_own(self, c: Connection, conn: int, answers: list[Request], own: Request) -> None:
        """As `write`, and the write's time is the turn's request's."""
        at = len(self.diary)
        self.write(c, conn, answers)
        for i in range(at, len(self.diary)):
            begin, end, what, whose = self.diary[i]
            if what == "write":
                self.diary[i] = (begin, end, "turn", own)

    @staticmethod
    def owners_of(c: Connection, r: Request) -> list[Frame]:
        out: list[Frame] = []
        for begin, end, f in c.owners:
            if begin < r.end:
                c.newest = max(c.newest, f.arrival)
                if end > r.begin and f not in out:
                    out.append(f)
        c.owners = [o for o in c.owners if o[1] > r.end]
        return out

    def openings(self) -> None:
        s = self.setup
        for conn, after in list(s.closings.items()):
            c = self.conns.get(conn)
            if c and self.t >= s.start + after and not c.ends and not c.ready and not c.kept:
                fin = conn % 2  # the client's FIN has a number, but is no octet; the others end by a reset
                self.rare(6, c.fd | c.slot << 16, self.t, c.first | ((c.first + c.accepted + fin) & 0xFFFFFFFF) << 32, c.buffered, c.served)
                del self.conns[conn]
        for conn, (fd, slot, after) in list(s.openings.items()):
            if self.t >= s.start + after and conn not in self.conns and s.requests[conn] is not None:
                if any(c.fd == fd or c.slot == slot for c in self.conns.values()):
                    continue
                self.open(conn, fd, slot, s.requests[conn])
                del s.openings[conn]
                c = self.conns[conn]
                self.rare(5, fd | slot << 16, self.t, c.first | c.first << 32, 0, c.first)

    def play(self) -> None:
        begin_at = self.setup.start + self.setup.record_from
        while True:
            while self.next_cut < len(self.cuts) and self.cuts[self.next_cut][0] <= self.t:
                self.leave_cut()
            if self.t >= self.limit:
                break
            if not self.rec and self.t >= begin_at:
                self.begin_record()
            taken = self.receive()
            self.openings()
            if taken == 0 and not self.ready:
                v = self.visible()
                until = self.limit if v is None or v >= self.limit else max(v, self.t) + self.rng.randrange(1, 120)
                self.poll_until(until)
                continue
            for _ in range(len(self.ready)):
                self.turn(self.ready.popleft())
        self.end_record()

    # --- the truth ---

    def truth(self) -> list[dict[str, float]]:
        """Every request that both arrived and was answered while the recorder ran."""
        assert self.rec is not None
        start, end = self.rec.header["start"], self.rec.header["end"]
        begins = [d[0] for d in self.diary]
        out: list[dict[str, float]] = []
        for r in self.done:
            # No entry is left to tell of a flush after the last one.
            if r.handed is None or r.handed > end or r.flush > self.flushes_seen or r.work_start < start or r.arrival < start:
                continue
            if (r.conn, r.end) in self.unknown:
                continue
            key, own = r.key, set(map(id, r.brought_by))
            parts = dict.fromkeys(PARTS, 0)
            parts["sync.missing_octets"] = r.complete - r.arrival
            for i in range(max(0, bisect_right(begins, r.complete) - 1), len(self.diary)):
                begin, stop, what, whose = self.diary[i]
                if begin >= r.handed:
                    break
                cycles = min(stop, r.handed) - max(begin, r.complete)
                if cycles <= 0:
                    continue
                if what == "turn" and begin < r.written:  # most steps are: named here to save the call
                    assert isinstance(whose, Request)
                    name = OWN_TURN if whose is r else EARLIER if whose.key < key else LATER
                else:
                    name = self.name(what, whose, r, key, own, begin)
                parts[name] += cycles
            out.append({**parts, "fd": r.fd, "end": r.end, "arrival": r.arrival, "round": r.round_start,
                        "work_start": r.work_start, "work_end": r.work_end, "handed_over": r.handed})
        return out

    @staticmethod
    def name(what: str, whose: object, r: Request, key: tuple[int, int], own: set[int], begin: int) -> str:
        if what in ("preemption.machine_stopped", "preemption.cpu_taken"):
            return what
        if begin >= r.written:
            return "sync.answer_held_while_idle" if what in ("poll", "empty", "sleep") else "queueing.batching.answer_waits"
        if what == "freeing":
            return "queueing.system.freeing"
        if what in ("empty turn", "write"):  # a write outside a request's turn: of kept answers, nobody is served
            return "queueing.system.other"
        if what in ("poll", "sleep"):
            return "sync.poll"
        if what in ("empty", "empty round inside"):
            return "queueing.system.other" if r.readable <= begin else "sync.poll"
        assert what == "frame" and isinstance(whose, Frame), what
        if id(whose) in own:
            return "execution.receive"
        if whose.begin == whose.end:
            return "queueing.frames_without_data"
        return EARLIER if whose.order < key[0] else LATER

    def without_stamp(self) -> int:
        """Requests with an octet that no entry tells of."""
        assert self.rec is not None
        return sum((r.conn, r.end) in self.unknown for r in self.done if r.work_start >= self.rec.header["start"])

    def unaligned(self) -> int:
        """What the client knows: requests that don't end where the frame ended in which it first sent their last octet."""
        assert self.rec is not None
        start = self.rec.header["start"]
        accepted0 = {row[0]: row[4] + ((row[3] - row[2] - row[4] + (1 << 31)) % (1 << 32)) - (1 << 31) for row in self.rec.conn_start}
        return sum(1 for r in self.done if r.work_start >= start and r.end > accepted0.get(r.fd, 0)
                   and all(r.end not in (f.end, *f.sent_as) for f in r.brought_by))


# --- clients ---

def spaced(frames: list[Frame], gap: int = 70) -> list[Frame]:
    """In the order of their arrival, with at least the time of one small frame on the wire between them."""
    frames.sort(key=lambda f: f.arrival)
    last = -gap
    for f in frames:
        f.arrival = last = max(f.arrival, last + gap)
    return frames


def steady(rng: random.Random, connections: int, rate: float, begin: int, end: int, octets: Callable[[random.Random], int],
           acks: float = 0.0, places: Optional[dict[int, int]] = None) -> tuple[list[Frame], dict[int, list[int]]]:
    """Requests at random times on random connections, one a frame; `acks`: frames without data for each of them."""
    frames: list[Frame] = []
    ends: dict[int, list[int]] = {c: [] for c in range(connections)}
    at = places if places is not None else {}
    t = float(begin)
    while (t := t + rng.expovariate(rate / TSC_HZ)) < end:
        c, n = rng.randrange(connections), octets(rng)
        frames.append(Frame(int(t), c, at.get(c, 0), at.get(c, 0) + n))
        at[c] = at.get(c, 0) + n
        ends[c].append(at[c])
        if rng.random() < acks:
            frames.append(Frame(int(t + rng.uniform(0, 10 * US)), c))
    return frames, ends
