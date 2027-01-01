"""stackbench-latency-split against hand-made recordings of stackbench-linux-record (launch/record/linux_record.h), and
against damaged ones, which it must refuse."""
from __future__ import annotations

import csv
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import unittest

TESTS_ROOT = Path(__file__).resolve().parents[1]

FLAG_SOFTWARE_POLL = 8  # the optional 18th word of Linux M
PARTS = ("execution.receive", "execution.own_turn", "queueing.earlier_requests", "queueing.batching.later_requests",
         "queueing.batching.answer_waits", "queueing.frames_without_data", "queueing.system.freeing", "queueing.system.other",
         "sync.poll", "sync.missing_octets", "sync.answer_held_while_idle", "preemption.cpu_taken",
         "preemption.machine_stopped")
INVALID = 3
TIMES = ("arrival", "round", "work_start", "work_end", "handed_over")


def build_program(directory: Path) -> str:
    if program := shutil.which("stackbench-latency-split"):
        return program
    rustc = shutil.which("rustc")
    assert rustc, "rustc is required when stackbench-latency-split isn't on PATH"
    out = directory / "stackbench-latency-split"
    subprocess.run([rustc, "--edition", "2024", "-C", "opt-level=3", "-C", "codegen-units=1", "-C", "overflow-checks=on",
                    "-D", "warnings", str(TESTS_ROOT.parent / "launch" / "record" / "stackbench_latency_split.rs"), "-o", str(out)], check=True)
    return str(out)


def run_program(program: str, record: bytes, unaligned: int | None,
                directory: Path) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    paths = [directory / name for name in ("record", "table.csv", "requests.csv")]
    for path in paths:
        path.unlink(missing_ok=True)
    paths[0].write_bytes(record)
    argv = [program, "--requests", str(paths[2]), str(paths[0]), str(paths[1])]
    if unaligned is not None:
        argv += ["--unaligned", str(unaligned)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    return done, paths[1], paths[2]


class Program(unittest.TestCase):
    directory: tempfile.TemporaryDirectory[str]
    program: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.path = Path(cls.directory.name)
        cls.program = build_program(cls.path)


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
    def rows(self, record: bytes, unaligned: int | None) -> tuple[dict[str, str], list[dict[str, str]]]:
        """The table's first column, and the requests."""
        done, table, requests = run_program(self.program, record, unaligned, self.path)
        self.assertEqual(done.returncode, 0, done.stderr)
        with table.open() as f, requests.open() as g:
            return {row[0]: row[1] for row in csv.reader(f)}, list(csv.DictReader(g))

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
        names = ('active_start_unix_ns', 'counted_start_unix_ns', 'counted_end_unix_ns')
        nic = {'check.clock_pairs', 'check.clock_pair_half_width_max_ns', 'check.clock_pair_off_its_neighbours_max_ns',
               'check.card_clock_off_nominal_ppm'}
        for mode in ('nic_hw', 'software_poll'):
            raw = linux_file(software_poll=mode == 'software_poll')
            with self.subTest(mode=mode):
                done, table, _ = run_program(self.program, raw, 0, self.path)
                self.assertEqual(done.returncode, 0, done.stderr)
                with table.open() as f:
                    rows = list(csv.reader(f))
                self.assertCountEqual([r for r in rows if r[0].endswith('_unix_ns')],
                                      [[n, str(t), '', ''] for n, t in zip(names, LINUX_UTC)])
                self.assertEqual([r for r in rows if r[0] == 'evidence.arrival'], [['evidence.arrival', mode, '', '']])
                self.assertEqual(nic.intersection(r[0] for r in rows), nic if mode == 'nic_hw' else set())
            active, start, end = LINUX_UTC
            for bad in [(0, start, end), (start + 1, start, end), (active, start, start), (active, start, start - 1)]:
                with self.subTest(mode=mode, utc=bad):
                    data = raw.replace(struct.pack('<3Q', *LINUX_UTC), struct.pack('<3Q', *bad))
                    done, table, rows_path = run_program(self.program, data, 0, self.path)
                    self.assertEqual(done.returncode, INVALID, done.stderr)
                    self.assertIn('invalid UTC window', done.stderr)
                    self.assertFalse(table.exists() or rows_path.exists())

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

    def test_an_old_table_is_kept_and_named(self) -> None:
        (self.path / "old").write_bytes(linux_file())
        table = self.path / "old.csv"
        table.write_text("an older result")
        done = subprocess.run([self.program, "--unaligned", "0", str(self.path / "old"), str(table)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn("exists already", done.stderr)
        self.assertEqual(table.read_text(), "an older result")

    def test_without_client_count(self) -> None:
        for record, found, served in [(linux_file(admission='shutdown', gro=False), 2, 1006), (linux_file(), 0, 1005)]:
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
        self.assertLessEqual({'LINUX_VERSION', 'R_TSC', 'R_SEND_FD', 'R_SEND_COUNT', 'R_SEND_MORE', 'R_SEND', 'R_ADMISSION'},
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


class DamageTest(Program):
    def refused(self, record: bytes, unaligned: int, reason: str) -> None:
        done, table, requests = run_program(self.program, record, unaligned, self.path)
        self.assertEqual(done.returncode, INVALID, done.stderr or "it was accepted")
        self.assertRegex(done.stderr, "INVALID FILE: .*(" + reason + ")")
        self.assertFalse(table.exists() or requests.exists(), "a table was written")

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


if __name__ == "__main__":
    unittest.main()
