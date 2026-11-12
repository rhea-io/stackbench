"""ntcp-lab's capture reading over synthetic pcaps: runs of the server's segments as mlx5 puts
one aggregate on the wire, and those that break its rules (PSH or FIN before a run's last
segment, steps other than MSS), interleaved flows, what ends a run, a segment run's aggregates
(cut by IP ID and by the request's segment count, and every rule they must hold), and tcpdump's
argv, totals and `ethtool -k`."""
import ipaddress
import struct
import unittest

import selftest.support  # noqa: F401  (paths)

import ntcp_lab_capture as capture  # next to this file

SERVER, CLIENT, PORT = "198.18.0.1", "198.18.0.2", 7070
MSS = 1448
ACK, PSH, FIN, CWR = 0x10, 0x08, 0x01, 0x80
MAC = bytes.fromhex("525400510002525400510001")


def frame(seq, length, flags=ACK, sport=49152, ip_id=0, vlan=False, source=SERVER, destination=CLIENT):
    """An Ethernet frame of the server's TCP segment, its payload cut off as SNAPLEN does (headers
    only: the IP total length still counts it). TCP carries 12 octets of options (timestamps)."""
    tcp = struct.pack("!HHIIBBHHH", sport, PORT, seq % (1 << 32), 1, 8 << 4, flags, 65535, 0, 0) + bytes(12)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + length, ip_id, 0x4000, 64, 6, 0,
                     ipaddress.IPv4Address(source).packed, ipaddress.IPv4Address(destination).packed)
    ethertype = (struct.pack("!HHH", 0x8100, 7, 0x0800) if vlan else struct.pack("!H", 0x0800))
    return MAC + ethertype + ip + tcp, 14 + (4 if vlan else 0) + 20 + len(tcp) + length


def pcap(packets, nano=True, order="<", linktype=1):
    """A pcap file of packets [(timestamp ns, (frame, original length))]."""
    magic = 0xa1b23c4d if nano else 0xa1b2c3d4
    out = [struct.pack(f"{order}IHHiIII", magic, 2, 4, 0, 0, capture.SNAPLEN, linktype)]
    for ts, (data, length) in packets:
        fraction = ts % 1_000_000_000 if nano else ts % 1_000_000_000 // 1000
        out.append(struct.pack(f"{order}IIII", ts // 1_000_000_000, fraction, len(data), length) + data)
    return b"".join(out)


def aggregate(seq, total, start_ns, sport=49152, ip_id=100, psh_at=None, fin=False, step_ns=500, mss=MSS):
    """One aggregate's segments as mlx5 sends them: [(ts, frame)], `total` octets in MSS segments
    a step_ns apart, PSH (and FIN) on the last, or PSH on segment `psh_at` instead."""
    count = -(-total // mss)
    out = []
    for k in range(count):
        length = min(mss, total - k * mss)
        last = k == count - 1
        flags = ACK | (PSH if (k == psh_at if psh_at is not None else last) else 0) | (FIN if fin and last else 0)
        out.append((start_ns + k * step_ns, frame(seq + k * mss, length, flags, sport, ip_id + k)))
    return out


def requests(size, count, seq=1, sport=49152, start_ns=0, apart_ns=1_000_000, fin=False):
    """`count` requests of `size` octets of one flow, each one aggregate with PSH on its last
    segment (and FIN on the last request's, with fin), a round trip apart, IP IDs 100 apart."""
    out = []
    for k in range(count):
        out += aggregate(seq + k * size, size, start_ns + k * apart_ns, sport, ip_id=100 * k,
                         fin=fin and k == count - 1)
    return out


def aggregated(packets, size=16384, mtu=1500):
    read, partial = capture.read_pcap(pcap(packets))
    assert not partial
    segments, last = -(-size // MSS), size - (-(-size // MSS) - 1) * MSS
    return capture.aggregates(read, segments, last, MSS, mtu)


def analysed(packets, **kwargs):
    read, partial = capture.read_pcap(pcap(packets))
    assert not partial
    return capture.analyse(read, **kwargs)


class AnalyseTest(unittest.TestCase):
    def test_aggregates_with_psh_on_their_last_segment(self):
        packets = []
        for request in range(3):  # one 64 KiB request each, a round trip apart
            packets += aggregate(1 + request * 65536, 65536, request * 1_000_000, ip_id=request * 100)
        found = analysed(packets)
        self.assertEqual({k: found[k] for k in ("packets", "flows", "segments", "runs", "psh_not_last",
                                                "fin_not_last", "non_mss_steps", "psh_last", "last_without_psh",
                                                "ip_id_breaks", "messages", "unterminated", "lone_tails")},
                         dict(packets=138, flows=1, segments=138, runs=3, psh_not_last=0, fin_not_last=0,
                              non_mss_steps=0, psh_last=3, last_without_psh=0, ip_id_breaks=0, messages=3,
                              unterminated=0, lone_tails=0))
        self.assertEqual(found["mss"], [MSS])
        self.assertEqual(found["run_segments"], {"46": 3})
        self.assertEqual((found["message_segments"], found["message_runs"], found["message_bytes"]),
                         ({"46": 3}, {"1": 3}, {"65536": 3}))
        self.assertEqual(found["breaks"], dict(packet=0, sequence=0, message=2, gap=0))
        self.assertEqual(found["max_inner_gap_ns"], 500)
        self.assertEqual(capture.problems("r", dict(exit_status=0, stats=dict(dropped=0), analysis=found)), [])

    def test_psh_before_the_last_segment(self):
        found = analysed(aggregate(1, 65536, 0, psh_at=10) + aggregate(65537, 65536, 10 ** 6))
        self.assertEqual((found["psh_not_last"], found["psh_not_last_id_step"], found["runs"],
                          found["last_without_psh"]), (1, 1, 2, 1))
        self.assertEqual(found["examples"]["psh_not_last"],
                         [dict(flow=f"{SERVER}:49152>{CLIENT}:{PORT}", seq=1 + 10 * MSS, index=10, run_segments=46,
                               length=MSS, mss=MSS)])
        self.assertEqual(capture.problems("r", dict(exit_status=0, analysis=found)),
                         [f"r: capture: 1 segments with PSH before the last of their run "
                          f"(e.g. {found['examples']['psh_not_last'][:1]})"])

    def test_two_aggregates_back_to_back(self):
        """The first pushed, the second right after it with IP IDs of its own: one run, its PSH
        before the last segment, but at an IP ID break."""
        found = analysed(aggregate(1, 10 * MSS, 0) + aggregate(1 + 10 * MSS, 10 * MSS, 5000, ip_id=7))
        self.assertEqual((found["runs"], found["psh_not_last"], found["psh_not_last_id_step"], found["ip_id_breaks"]),
                         (1, 1, 0, 1))

    def test_fin_before_the_last_segment(self):
        packets = aggregate(1, 10 * MSS, 0)
        ts, (data, length) = packets[4]
        packets[4] = (ts, frame(1 + 4 * MSS, MSS, ACK | FIN, ip_id=104))
        found = analysed(packets)
        self.assertEqual((found["fin_not_last"], found["fin_not_last_id_step"], found["psh_not_last"], found["runs"]),
                         (1, 1, 0, 1))
        self.assertIn("1 segments with FIN before the last", capture.problems("r", dict(analysis=found))[0])

    def test_a_fin_on_the_last_segment_ends_its_message(self):
        found = analysed(aggregate(1, 3 * MSS, 0, fin=True))
        self.assertEqual((found["fin_last"], found["fin_not_last"], found["messages"]), (1, 0, 1))
        # a bare FIN right after the last data segment is that run's last
        found = analysed(aggregate(1, 3 * MSS, 0) + [(1500, frame(1 + 3 * MSS, 0, ACK | FIN, ip_id=103))])
        self.assertEqual((found["runs"], found["segments"], found["fin_last"], found["psh_not_last"]), (1, 4, 1, 1))

    def test_a_step_other_than_mss(self):
        packets = aggregate(1, 10 * MSS, 0)
        # segment 3 is 1000 octets and segment 4 starts where it ends: contiguous, not MSS
        packets[3] = (packets[3][0], frame(1 + 3 * MSS, 1000, ip_id=103))
        packets[4:] = [(ts, frame(1 + 3 * MSS + 1000 + k * MSS, MSS, ACK | (PSH if k == 5 else 0), ip_id=104 + k))
                       for k, (ts, _) in enumerate(packets[4:])]
        found = analysed(packets)
        self.assertEqual((found["non_mss_steps"], found["runs"], found["psh_not_last"]), (1, 1, 0))
        self.assertEqual(found["examples"]["non_mss_steps"][0]["length"], 1000)
        self.assertIn("1 segments not of MSS octets", capture.problems("r", dict(analysis=found))[0])

    def test_interleaved_flows_keep_their_runs(self):
        """Two queues' aggregates interleaved on the wire: each flow's run is whole."""
        a = aggregate(1, 20 * MSS, 0, sport=49152)
        b = aggregate(5001, 20 * MSS, 250, sport=49153, ip_id=900)
        packets = sorted(a + b, key=lambda p: p[0])
        found = analysed(packets)
        self.assertEqual((found["flows"], found["runs"], found["segments"], found["psh_not_last"], found["messages"]),
                         (2, 2, 40, 0, 2))
        self.assertEqual(found["run_segments"], {"20": 2})

    def test_what_ends_a_run(self):
        # a pure ACK of the flow between two contiguous segments: two runs
        first = aggregate(1, 4 * MSS, 0)
        ack = [(2100, frame(1 + 4 * MSS, 0, ACK, ip_id=500))]
        second = aggregate(1 + 4 * MSS, 2 * MSS, 2200, ip_id=104)
        found = analysed(first[:-1] + [(first[-1][0], frame(1 + 3 * MSS, MSS, ip_id=103))] + ack + second)
        self.assertEqual((found["runs"], found["breaks"]["packet"], found["psh_not_last"]), (2, 1, 0))
        self.assertEqual(found["message_runs"], {"2": 1})
        # the next segment a gap later: two runs, counted as split by the gap only
        found = analysed(aggregate(1, 4 * MSS, 0, psh_at=-1)
                         + aggregate(1 + 4 * MSS, 2 * MSS, 4 * 500 + capture.GAP_NS + 1, ip_id=104))
        self.assertEqual((found["runs"], found["breaks"]), (2, dict(packet=0, sequence=0, message=0, gap=1)))
        found = analysed(aggregate(1, 4 * MSS, 0, psh_at=-1)
                         + aggregate(1 + 4 * MSS, 2 * MSS, 3 * 500 + capture.GAP_NS, ip_id=104))
        self.assertEqual(found["runs"], 1)
        # a retransmission (sequence back): its own run
        found = analysed(aggregate(1, 4 * MSS, 0) + [(2500, frame(1 + MSS, MSS, ACK | PSH, ip_id=104))])
        self.assertEqual((found["runs"], found["breaks"]["sequence"]), (2, 1))
        # a SYN of the flow ends its run and joins none
        found = analysed([(0, frame(0, 0, 0x02))] + aggregate(1, 2 * MSS, 1000))
        self.assertEqual((found["runs"], found["segments"]), (1, 2))

    def test_sequence_wraps(self):
        start = (1 << 32) - 2 * MSS
        found = analysed(aggregate(start, 5 * MSS, 0))
        self.assertEqual((found["runs"], found["segments"], found["non_mss_steps"]), (1, 5, 0))

    def test_a_tail_sent_apart(self):
        """An aggregate of whole segments, then the short PSH tail after a gap: a lone tail."""
        found = analysed(aggregate(1, 45 * MSS, 0, psh_at=-1)
                         + [(10 ** 5, frame(1 + 45 * MSS, 376, ACK | PSH, ip_id=145))])
        self.assertEqual((found["runs"], found["messages"], found["lone_tails"], found["last_without_psh"]),
                         (2, 1, 1, 1))
        self.assertEqual(found["message_bytes"], {str(45 * MSS + 376): 1})

    def test_an_unterminated_run_at_the_end(self):
        found = analysed(aggregate(1, 4 * MSS, 0) + aggregate(1 + 4 * MSS, 3 * MSS, 10 ** 6, psh_at=-1))
        self.assertEqual((found["messages"], found["unterminated"]), (1, 1))

    def test_other_packets_and_cut_headers(self):
        data, length = frame(1, MSS)
        udp = data[:23] + b"\x11" + data[24:]
        found = analysed([(0, (udp, length)), (1, (data[:40], length)), (2, frame(1, MSS, ACK | PSH, vlan=True))])
        self.assertEqual((found["packets"], found["other"], found["short"], found["segments"]), (3, 1, 1, 1))


class AggregatesTest(unittest.TestCase):
    """A segment run read aggregate by aggregate: 16 KiB requests (12 segments, the last of 456
    octets) and 2000-octet ones (1448 + 552)."""
    KEYS = ("flags_not_ack", "psh_not_last", "fin_not_last", "non_mss_steps", "over_mtu", "split_messages",
            "wrong_count", "wrong_tail")

    def broken(self, found):
        return {key: found[key] for key in self.KEYS if found[key]}

    def test_requests_of_the_shape_pass(self):
        for size, segments, last in ((16384, 12, 456), (2000, 2, 552)):
            with self.subTest(size=size):
                found = aggregated([(0, frame(0, 0, 0x02))] + requests(size, 3), size)
                self.assertEqual(self.broken(found), {})
                self.assertEqual({k: found[k] for k in ("aggregates", "segments", "judged", "first_messages",
                                                        "retransmitted_messages", "bare_fins", "unterminated",
                                                        "expected_segments", "expected_last", "cwr_segments")},
                                 dict(aggregates=3, segments=3 * segments, judged=3, first_messages=0,
                                      retransmitted_messages=0, bare_fins=0, unterminated=0,
                                      expected_segments=segments, expected_last=last, cwr_segments=0))
                self.assertEqual(found["aggregate_segments"], {str(segments): 3})
                self.assertEqual(found["tail_gap_ns"], dict(median=500, max=500))
                self.assertEqual(capture.segment_problems("r", dict(exit_status=0, analysis=dict(segments=1),
                                                                    aggregates=found), shape=True), [])

    def test_psh_before_the_last_segment(self):
        packets = requests(16384, 3)
        ts, _ = packets[16]  # segment 4 of the second request
        packets[16] = (ts, frame(1 + 16384 + 4 * MSS, MSS, ACK | PSH, ip_id=104))
        found = aggregated(packets)
        self.assertEqual(self.broken(found), dict(flags_not_ack=1, psh_not_last=1))
        self.assertEqual(found["examples"]["flags_not_ack"],
                         [dict(flow=f"{SERVER}:49152>{CLIENT}:{PORT}", seq=1 + 16384 + 4 * MSS, index=4, segments=12,
                               length=MSS, flags=ACK | PSH)])
        problems = capture.segment_problems("r", dict(analysis=dict(segments=36), aggregates=found), shape=False)
        self.assertEqual(problems, [f"r: capture: 1 segments with flags other than ACK alone before the last of "
                                    f"their aggregate (PSH 1, FIN 0) (e.g. {found['examples']['flags_not_ack'][:1]})"])

    def test_fin_or_another_flag_before_the_last_segment(self):
        for flags, broken in ((ACK | FIN, dict(flags_not_ack=1, fin_not_last=1)), (ACK | CWR, dict(flags_not_ack=1)),
                              (ACK | PSH | FIN, dict(flags_not_ack=1, psh_not_last=1, fin_not_last=1))):
            with self.subTest(flags=flags):
                packets = requests(2000, 2)
                ts, _ = packets[0]
                packets[0] = (ts, frame(1, MSS, flags, ip_id=0))
                found = aggregated(packets, 2000)
                self.assertEqual(self.broken(found), broken)
                self.assertEqual(found["cwr_segments"], int(bool(flags & CWR)))

    def test_a_wrong_tail(self):
        # a 16 KiB request whose last segment is 500 octets: the sequence still steps by MSS
        packets = aggregate(1, 11 * MSS + 500, 0)
        found = aggregated(packets)
        self.assertEqual(self.broken(found), dict(wrong_tail=1))
        self.assertEqual(found["examples"]["wrong_tail"][0]["length"], 500)
        self.assertIn("1 aggregates of a message whose last segment is not the request's last octets",
                      capture.segment_problems("r", dict(analysis=dict(segments=12), aggregates=found), shape=True)[0])
        # off mlx5 the shape is not asked
        self.assertEqual(capture.segment_problems("r", dict(analysis=dict(segments=12), aggregates=found),
                                                  shape=False), [])

    def test_a_wrong_segment_count(self):
        """After a good request (a flow's first message may be split): a 16 KiB message of 11
        segments, one of 14 segments of 1260 (cut at the request's 12) and 2000 octets in three."""
        for size, packets, broken in (
                (16384, aggregate(1 + 16384, 10 * MSS + 456, 10 ** 6, ip_id=300), dict(wrong_count=1)),
                (16384, aggregate(1 + 16384, 16384, 10 ** 6, mss=1260, ip_id=300),
                 dict(non_mss_steps=12, split_messages=1)),
                (2000, [(10 ** 6, frame(2001, 1000, ip_id=7)), (10 ** 6 + 500, frame(3001, 500, ip_id=8)),
                        (10 ** 6 + 1000, frame(3501, 500, ACK | PSH, ip_id=9))],
                 dict(non_mss_steps=1, split_messages=1))):
            with self.subTest(size=size, broken=broken):
                found = aggregated(requests(size, 1) + packets, size)
                self.assertEqual((self.broken(found), found["judged"]), (broken, 2))
        found = aggregated(requests(16384, 1) + aggregate(1 + 16384, 10 * MSS + 456, 10 ** 6, ip_id=300))
        self.assertEqual(found["examples"]["wrong_count"],
                         [dict(flow=f"{SERVER}:49152>{CLIENT}:{PORT}", seq=1 + 16384 + 10 * MSS, index=10, segments=11,
                               length=456, flags=ACK | PSH, expected=12)])
        self.assertIn("1 aggregates of a message with a segment count other than the request's",
                      capture.segment_problems("r", dict(analysis=dict(segments=1), aggregates=found), shape=True)[0])

    def test_a_tail_sent_apart_is_a_split_message(self):
        """11 full segments as an aggregate, the 456-octet tail right after with an IP ID of its own:
        the run rule joins them, the IP ID cuts them, the message is not one aggregate."""
        apart = [(10 ** 6 + t, f) for t, f in aggregate(1 + 16384, 11 * MSS, 0, psh_at=-1, ip_id=300)]
        apart.append((10 ** 6 + 5600, frame(1 + 16384 + 11 * MSS, 456, ACK | PSH, ip_id=900)))
        packets = requests(16384, 1) + apart
        found = aggregated(packets)
        self.assertEqual(analysed(packets)["runs"], 2)
        self.assertEqual((found["aggregates"], found["cuts"]), (3, dict(ip_id=1, count=0)))
        self.assertEqual(self.broken(found), dict(split_messages=1))
        self.assertEqual(found["examples"]["split_messages"][0]["aggregates"], [11, 1])

    def test_back_to_back_aggregates_are_cut_apart(self):
        """Two requests' aggregates back to back, one run by the run rule: cut by IP ID (each its
        own numbering), or by the request's segment count (numbered on from each other)."""
        first, second = aggregate(1, 16384, 0, ip_id=100), aggregate(1 + 16384, 16384, 6000, ip_id=500)
        for packets, cuts in ((first + second, dict(ip_id=1, count=0)),
                              (first + aggregate(1 + 16384, 16384, 6000, ip_id=112), dict(ip_id=0, count=1))):
            with self.subTest(cuts=cuts):
                self.assertEqual(analysed(packets)["runs"], 1)
                found = aggregated(packets)
                self.assertEqual((found["aggregates"], found["cuts"], found["judged"]), (2, cuts, 2))
                self.assertEqual(self.broken(found), {})
        # the first one's PSH would be mid-run without the cut
        self.assertEqual(analysed(first + second)["psh_not_last"], 1)
        found = aggregated(aggregate(1, 2000, 0, ip_id=1) + aggregate(2001, 2000, 1000, ip_id=3), 2000)
        self.assertEqual((found["aggregates"], self.broken(found)), (2, {}))

    def test_a_flow_s_first_message_may_leave_under_the_initial_window(self):
        """10 segments, then the rest a round trip later: counted apart, not judged; a later
        message split so fails."""
        def initial_window(seq, start_ns, ip_id):
            return (aggregate(seq, 10 * MSS, start_ns, psh_at=-1, ip_id=ip_id)
                    + aggregate(seq + 10 * MSS, 16384 - 10 * MSS, start_ns + 10 ** 5, ip_id=ip_id + 10))

        found = aggregated([(0, frame(0, 0, 0x02))] + initial_window(1, 1000, 0)
                           + requests(16384, 2, seq=1 + 16384, start_ns=10 ** 6))
        self.assertEqual((found["first_messages"], found["judged"], self.broken(found)), (1, 2, {}))
        found = aggregated(requests(16384, 1) + initial_window(1 + 16384, 10 ** 6, 200))
        self.assertEqual((found["first_messages"], found["judged"], self.broken(found)),
                         (0, 2, dict(split_messages=1)))
        self.assertEqual(found["examples"]["split_messages"][0]["aggregates"], [10, 2])

    def test_retransmissions_bare_fins_and_open_messages_are_not_judged(self):
        packets = requests(2000, 2)
        # the second request again (a retransmission), then a bare FIN, then a request cut off
        packets += [(3 * 10 ** 6 + t, f) for t, f in aggregate(2001, 2000, 0, ip_id=300)]
        packets += [(4 * 10 ** 6, frame(4001, 0, ACK | FIN, ip_id=400))]
        packets += [(5 * 10 ** 6, frame(4002, MSS, ip_id=500))]
        found = aggregated(packets, 2000)
        self.assertEqual({k: found[k] for k in ("judged", "retransmitted_messages", "bare_fins", "unterminated")},
                         dict(judged=2, retransmitted_messages=1, bare_fins=1, unterminated=1))
        self.assertEqual(self.broken(found), {})

    def test_a_frame_above_the_mtu(self):
        found = aggregated(requests(2000, 1), 2000, mtu=1400)
        self.assertEqual(self.broken(found), dict(over_mtu=1))
        self.assertEqual(found["examples"]["over_mtu"][0]["ip_length"], 20 + 32 + MSS)
        self.assertIn("1 segments above the MTU", capture.segment_problems(
            "r", dict(analysis=dict(segments=2), aggregates=found), shape=False)[0])

    def test_nothing_to_judge_fails_only_where_the_shape_is_asked(self):
        found = aggregated([(0, frame(0, 0, 0x02))])
        record = dict(exit_status=0, analysis=dict(segments=0), aggregates=found)
        self.assertEqual(capture.segment_problems("r", record, shape=False),
                         ["r: capture: no data segment of the server's"])
        self.assertEqual(capture.segment_problems("r", record, shape=True),
                         ["r: capture: no data segment of the server's",
                          "r: capture: no message of one request to judge (0 aggregates)"])
        self.assertEqual(capture.segment_problems("r", None, shape=True), ["r: capture: not taken"])


class PcapTest(unittest.TestCase):
    def test_microsecond_nanosecond_and_big_endian_files(self):
        packets = [(1_500_000_123_456_789, frame(1, MSS))]
        for nano, order, ts in ((True, "<", 1_500_000_123_456_789), (False, "<", 1_500_000_123_456_000),
                                (True, ">", 1_500_000_123_456_789)):
            read, partial = capture.read_pcap(pcap(packets, nano, order))
            self.assertEqual((read, partial), ([(ts, *packets[0][1])], False))

    def test_a_partial_record_ends_the_file(self):
        data = pcap(aggregate(1, 3 * MSS, 0))
        read, partial = capture.read_pcap(data[:-10])
        self.assertEqual((len(read), partial), (2, True))
        read, partial = capture.read_pcap(data[:24 + 10])
        self.assertEqual((read, partial), ([], True))

    def test_refused_files(self):
        for data, message in ((b"", "no header"), (bytes(24), "not a pcap file"),
                              (pcap([], linktype=113), "link type 113, not Ethernet")):
            with self.subTest(message=message), self.assertRaisesRegex(capture.CaptureError, message):
                capture.read_pcap(data)


class ToolsTest(unittest.TestCase):
    def test_tcpdump_s_argv(self):
        self.assertEqual(capture.tcpdump("/r/bin/ntcp-lab-tcpdump", "enp0s4", SERVER, CLIENT, PORT, "/o/x.pcap"),
                         ["/r/bin/ntcp-lab-tcpdump", "-i", "enp0s4", "-n", "-Q", "in", "-s", "134", "-c", "50000",
                          "-B", "32768", "--immediate-mode", "--time-stamp-precision=nano", "-w", "/o/x.pcap",
                          f"tcp and src host {SERVER} and dst host {CLIENT} and dst port {PORT}"])

    def test_tcpdump_s_totals(self):
        text = ("tcpdump: listening on enp0s4, link-type EN10MB (Ethernet), snapshot length 134 bytes\n"
                "50000 packets captured\n61234 packets received by filter\n7 packets dropped by kernel\n")
        self.assertEqual(capture.stats(text), dict(captured=50000, received=61234, dropped=7))
        self.assertEqual(capture.stats("tcpdump: listening on enp0s4\n"),
                         dict(captured=None, received=None, dropped=None))

    def test_ethtool_k(self):
        text = ("Features for enp0s4:\nrx-checksumming: on\ngeneric-receive-offload: on\n"
                "large-receive-offload: off [fixed]\nrx-gro-hw: off [fixed]\nrx-gro-list: off\n")
        self.assertEqual(capture.offloads(text), {
            "generic-receive-offload": dict(on=True, fixed=False),
            "large-receive-offload": dict(on=False, fixed=True), "rx-gro-hw": dict(on=False, fixed=True)})
        self.assertEqual(capture.offloads("generic-receive-offload: off\n"),
                         {"generic-receive-offload": dict(on=False, fixed=False)})

    def test_capture_problems(self):
        self.assertEqual(capture.problems("r", None), ["r: capture: not taken"])
        self.assertEqual(capture.problems("r", dict(errors=["tcpdump did not capture in 15 s"], exit_status=1,
                                                    stats=dict(dropped=3))),
                         ["r: capture: tcpdump did not capture in 15 s", "r: capture: tcpdump exited with status 1",
                          "r: capture: tcpdump's socket dropped 3 packets"])
        self.assertEqual(capture.problems("r", dict(exit_status=0)), ["r: capture: not read"])
        found = analysed([])
        self.assertEqual(capture.problems("r", dict(exit_status=0, analysis=found)),
                         ["r: capture: no data segment of the server's"])


if __name__ == "__main__":
    unittest.main()
