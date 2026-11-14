"""ntcp-lab's guest side: the run matrix and its argument lists, every verdict rule (both
sides), the reading of dpdk_echo's, nstat's and ethtool's output, the driver (its runs, a run
it kills, SIGTERM, the peer snapshots it asks for), the echo peer on loopback, and whole cases
through the guest's real case phase with a fake dpdk_echo printing what dpdk_echo prints at
ntcp a405149, a fake `ip`, `nstat` and `ethtool` (a served case and its failures); the
segment runs' verdicts (t<k>_tso_psh, segmented against requests, their captures read aggregate
by aggregate) on mlx5 and the checks skipped elsewhere."""
from dataclasses import asdict
from fractions import Fraction
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from unittest import mock

from selftest.support import CLIENT_MAC, SERVER_MAC, FakeGuest, case_spec, guest_root

import case
from harness import plan as planning, plugins
import stacks

HERE = Path(__file__).resolve().parent
GUEST = case.load_plugin(HERE / "guest.py")
import ntcp_lab_capture as capture  # noqa: E402  (next to guest.py)
import ntcp_lab_driver as driver  # noqa: E402
import ntcp_lab_echo as echo  # noqa: E402
import ntcp_lab_runs as runs  # noqa: E402
import ntcp_lab_verdicts as verdicts  # noqa: E402
import test_capture  # noqa: E402  (its pcap builder)

HOST = plugins.load("ntcp-lab")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2])}
PROGRAM = "/nix/store/v/bin/dpdk_echo"
DEVICE = "0000:00:03.0,dv_flow_en=1"
NAMES = ["members1-none", "members1-rules", "members1-auto",
         "members2-none", "members2-rss", "members2-rules", "members2-auto", "members4-none", "members4-rss",
         "members4-rules", "members4-auto", "members4-rules-isolate", "per-address4",
         "members1-auto-64k", "members4-none-64k", "members4-rss-64k", "members4-rules-64k", "members4-auto-64k",
         "members4-rules-isolate-64k", "members1-auto-16k", "members1-auto-2000"]
TSO_NAMES = NAMES[13:]
SEGMENT_NAMES = NAMES[19:]
SIZES = {name: 16384 if name.endswith("-16k") else 2000 if name.endswith("-2000") else 65536 for name in TSO_NAMES}

# A fake dpdk_echo: checks the arguments every run shares, logs its argv to FAKE_LOG and
# prints what a working run prints at ntcp a405149 (METRIC lines on stdout in its order; EAL,
# PORT, RSS, STEERING, FLOW and MEMBER lines on stderr). auto chooses rules; none hands off
# (N-1)/N of what queue 0 receives (one frame a request; 48, 12 or 2 in a 64 KiB, 16 KiB or
# 2000-octet run), rss and rules nothing, the isolated run a tenth. Every queue offers TSO with
# PSH; a 16-octet run segments nothing, a 64 KiB run two aggregates a request, a 16 KiB or
# 2000-octet run one. FAKE_RUNS ({run name: {metrics, exit}}) changes a run's metrics (totals or
# t<k>_ ones) or exit status. It opens no socket.
FAKE_DPDK_ECHO = textwrap.dedent('''\
    import json, os, sys
    argv = sys.argv[1:]
    def values(flag):
        return [argv[i + 1] for i, a in enumerate(argv) if a == flag]
    with open(os.environ["FAKE_LOG"], "a") as log:
        log.write(json.dumps(argv) + "\\n")
    members, steering, ips, cpus = values("--members"), values("--steering"), values("--ip"), values("--cpu")
    isolate = "--isolate" in argv
    size = int((values("--request-size") or ["16"])[0])
    n = int(members[0]) if members else None
    if (values("--dev") != ["0000:00:03.0,dv_flow_en=1"] or values("--eal") != ["--in-memory"]
            or len(cpus) != (n or len(ips)) or values("--prefix") != ["24"] or isolate != bool(values("--neighbor"))
            or size not in (16, 65536, 16384, 2000)):
        print("dpdk_echo: fake: bad argv", argv, file=sys.stderr)
        sys.exit(3)
    name = (f"members{n}-{steering[0]}" + ("-isolate" if isolate else "")) if n else f"per-address{len(ips)}"
    name += {16: "", 65536: "-64k", 16384: "-16k", 2000: "-2000"}[size]
    change = json.loads(os.environ.get("FAKE_RUNS", "{}")).get(name, {})
    workers, requests = n or len(ips), 1600
    received = requests * {16: 1, 65536: 48, 16384: 12, 2000: 2}[size]
    metrics = dict(requests=requests, requests_per_second=160.0, sw_rtt_p50_ns=50000, sw_rtt_p99_ns=90000,
                   hw_rtt_samples=0, hw_rtt_missing=0, hw_rtt_negative=0, arp_sent=1, arp_received=1,
                   arp_resolution_failures=0, arp_requests_sent=1, arp_replies_sent=0)
    print(f"EAL -a 0000:00:03.0,dv_flow_en=1 --lcores=0@0 --in-memory", file=sys.stderr)
    print(f"PORT 0 mac=52:54:00:51:00:01 queues={workers} clock=Some(DeviceTicks {{ hz: 1000000000 }}) tso=true",
          file=sys.stderr)
    handed = 0
    if n:
        code = dict(none=1, rss=2, rules=3, auto=3)[steering[0]]
        handed = received * (n - 1) // n if code == 1 else received // 10 if isolate else 0
        print("RSS key=40 octets algorithm=Default tcp=true ipv4=true fragments=true reta entries per queue "
              + str([512 // n] * n), file=sys.stderr)
        print(["", "STEERING none (requested): ntcp's key, software handoff",
               "STEERING rss: the device's key and table",
               "STEERING rules: tagged ports by rule, other flows by the device's key and table"][code],
              file=sys.stderr)
        if code == 3:
            for k in range(n):
                print(f"FLOW {ips[0]} tcp dst port {0xc000 | k:#06x}/0xc00{n - 1} -> queue {k}", file=sys.stderr)
    else:
        for queue, ip in enumerate(ips):
            print(f"FLOW {ip} -> queue {queue}", file=sys.stderr)
    segmented = {16: 0, 65536: 2 * requests, 16384: requests, 2000: requests}[size]
    for k in range(workers if n else 0):
        print(f"MEMBER {k} connections={16 // n} handed_off={handed // n} handoffs_received={handed // n} "
              f"handoffs_dropped=0 tso=true segmented={segmented // n} segmentation_refused=0", file=sys.stderr)
    if n:
        metrics.update(handed_off=handed, handoffs_received=handed, handoffs_dropped=0, steering=code)
    metrics.update(echoed_bytes=requests * size, tso_queues=workers, segmented=segmented, segmentation_refused=0,
                   transmitted=received + segmented, received=received)
    for k in range(workers):
        metrics.update({f"t{k}_tso": 1, f"t{k}_tso_max_aggregate_len": 65535, f"t{k}_tso_psh": 1,
                        f"t{k}_connections": 16 // workers,
                        f"t{k}_requests": requests // workers, f"t{k}_echoed_bytes": requests // workers * size,
                        f"t{k}_segmented": segmented // workers, f"t{k}_segmentation_refused": 0,
                        f"t{k}_transmitted": (received + segmented) // workers, f"t{k}_received": received // workers,
                        f"t{k}_discarded": 0, f"t{k}_backend_backpressure": k, f"t{k}_arp_sent": 1,
                        f"t{k}_arp_received": 1, f"t{k}_handed_off": handed // workers,
                        f"t{k}_handoffs_received": handed // workers, f"t{k}_handoffs_dropped": 0,
                        f"t{k}_calibration_rejected": 0, f"t{k}_calibration_rate": "1.000000012",
                        f"t{k}_residual_rms_ns": "12.5", f"t{k}_max_residual_ns": "40.0", f"t{k}_inliers": 60,
                        f"t{k}_outliers": 0})
    metrics["errors"] = 0
    metrics.update(change.get("metrics", {}))
    for key, value in metrics.items():
        print(f"METRIC {key}={value}")
    sys.exit(change.get("exit", 0 if metrics["errors"] == 0 and metrics["requests"] != 0 else 1))
''')

# A fake `ip`: logs its argv to FAKE_IP_LOG and answers `-j link show dev D` with D's MAC and MTU 1500.
FAKE_IP = textwrap.dedent(f'''\
    import json, os, sys
    argv = sys.argv[1:]
    with open(os.environ["FAKE_IP_LOG"], "a") as log:
        log.write(json.dumps(argv) + "\\n")
    if "link" in argv and "show" in argv:
        dev = argv[argv.index("dev") + 1]
        print(json.dumps([dict(ifname=dev, mtu=1500,
                               address=dict(enp0s3="{SERVER_MAC}", enp0s4="{CLIENT_MAC}")[dev])]))
''')

# A fake `nstat -a -s -z` and `ethtool -S D`: log their argv to FAKE_PEER_LOG and print absolute
# counters as they do, which grow with every call of the same tool (TcpInCsumErrors by FAKE_CSUM).
# `ethtool -k D` prints the features of FAKE_OFFLOADS ({feature: state as -k prints it}) and
# `ethtool -K D feature on|off ...` changes them there, refusing (exit 1) to change a fixed one.
FAKE_PEER = textwrap.dedent('''\
    import json, os, sys
    argv = sys.argv[1:]
    with open(os.environ["FAKE_PEER_LOG"], "a") as log:
        log.write(json.dumps([os.path.basename(sys.argv[0]), *argv]) + "\\n")
    tool = os.path.basename(sys.argv[0])
    calls = sum(1 for line in open(os.environ["FAKE_PEER_LOG"]) if json.loads(line)[0] == tool)
    if tool == "nstat":
        assert argv == ["-a", "-s", "-z"], argv
        print("#kernel")
        for name, value in (("IpInReceives", 1000 * calls), ("TcpInCsumErrors", int(os.environ["FAKE_CSUM"]) * calls),
                            ("TcpRetransSegs", 3 * calls), ("IpExtInCsumErrors", 0), ("TcpExtTCPOFOQueue", calls),
                            ("TcpExtTCPDSACKRecv", 0), ("TcpExtTCPDSACKOldSent", 2 * calls)):
            print(f"{name:<32}{value:<19}0.0")
    elif argv[:1] == ["-k"]:
        assert argv == ["-k", "enp0s4"], argv
        print("Features for enp0s4:")
        for name, state in json.load(open(os.environ["FAKE_OFFLOADS"])).items():
            print(f"{name}: {state}")
    elif argv[:1] == ["-K"]:
        assert argv[1] == "enp0s4", argv
        state = json.load(open(os.environ["FAKE_OFFLOADS"]))
        for name, value in zip(argv[2::2], argv[3::2]):
            if state[name].endswith("[fixed]") and not state[name].startswith(value):
                print("Could not change any device features", file=sys.stderr)
                sys.exit(1)
            state[name] = value + (" [fixed]" if state[name].endswith("[fixed]") else "")
        json.dump(state, open(os.environ["FAKE_OFFLOADS"], "w"))
    else:
        assert argv == ["-S", "enp0s4"], argv
        print("NIC statistics:")
        for name, value in (("rx_packets", 100 * calls), ("rx_csum_none", calls), ("rx_wqe_err", 0),
                            ("rx0_csum_none", calls)):
            print(f"     {name}: {value}")
''')


# A fake tcpdump (the guest root's bin/ntcp-lab-tcpdump): logs its argv to FAKE_TCPDUMP_LOG, says it
# listens (unless FAKE_TCPDUMP is "silent"), copies to its -w file the pcap of FAKE_PCAPS ({name
# suffix of the run: path}) whose suffix ends the file's stem, waits for SIGTERM, then prints its
# totals as tcpdump does and exits 0.
FAKE_TCPDUMP = textwrap.dedent('''\
    import json, os, shutil, signal, sys, time
    argv = sys.argv[1:]
    with open(os.environ["FAKE_TCPDUMP_LOG"], "a") as log:
        log.write(json.dumps(argv) + "\\n")
    stopped = []
    signal.signal(signal.SIGTERM, lambda *_: stopped.append(1))
    if os.environ.get("FAKE_TCPDUMP") != "silent":
        print(f"tcpdump: listening on {argv[argv.index('-i') + 1]}, link-type EN10MB (Ethernet), "
              f"snapshot length {argv[argv.index('-s') + 1]} bytes", file=sys.stderr, flush=True)
    target = argv[argv.index("-w") + 1]
    stem = os.path.basename(target)[:-len(".pcap")]
    pcaps = json.loads(os.environ["FAKE_PCAPS"])
    shutil.copyfile([path for suffix, path in pcaps.items() if stem.endswith(suffix)][0], target)
    while not stopped:
        time.sleep(0.01)
    print("46 packets captured\\n50 packets received by filter\\n0 packets dropped by kernel", file=sys.stderr)
''')
# The client VF's features as the case's network step leaves them (GRO already off).
OFFLOADS = {"generic-receive-offload": "off", "large-receive-offload": "on", "rx-gro-hw": "off [fixed]",
            "rx-checksumming": "on"}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def matrix(cpus=range(9)):
    return runs.matrix(PROGRAM, "0000:00:03.0", "198.18.0.1", "198.18.0.2", 24, 7070, CLIENT_MAC, list(cpus),
                       10, 16)


class RunsTest(unittest.TestCase):
    COMMON = ["--prefix", "24", "--server", "198.18.0.2:7070", "--duration", "10", "--connections", "16"]

    def test_the_matrix_in_order(self):
        found = matrix()
        self.assertEqual([r["name"] for r in found], NAMES)
        self.assertEqual([(r["members"], r["steering"], r["isolate"], r["request_size"]) for r in found],
                         [(n, s, False, 16) for n in (1, 2, 4) for s in ("none", "rss", "rules", "auto")
                          if (n, s) != (1, "rss")]
                         + [(4, "rules", True, 16), (None, None, False, 16), (1, "auto", False, 65536)]
                         + [(4, s, False, 65536) for s in ("none", "rss", "rules", "auto")]
                         + [(4, "rules", True, 65536), (1, "auto", False, 16384), (1, "auto", False, 2000)])
        self.assertEqual([r[0] for r in runs.specs()], NAMES)

    def test_tso_runs_are_their_16_octet_runs_with_larger_requests(self):
        found = {r["name"]: r for r in matrix()}
        for name in TSO_NAMES:
            with self.subTest(name):
                tso, base = found[name], found[name.rsplit("-", 1)[0]]
                self.assertEqual(tso["argv"], base["argv"] + ["--request-size", str(SIZES[name])])
                self.assertEqual(tso["request_size"], SIZES[name])
                self.assertEqual({k: v for k, v in tso.items() if k not in ("name", "argv", "request_size")},
                                 {k: v for k, v in base.items() if k not in ("name", "argv", "request_size")})
        for run in found.values():
            self.assertEqual("--request-size" in run["argv"], run["name"] in TSO_NAMES)

    def test_the_segment_runs_shapes_at_mss_1448(self):
        """One aggregate a request where PSH joins it: 11 x 1448 + 456 and 1448 + 552."""
        self.assertEqual(runs.MSS, 1448)
        self.assertEqual({size: runs.shape(size) for size in runs.SEGMENT_RUNS}, {16384: (12, 456), 2000: (2, 552)})
        self.assertEqual(runs.shape(65536), (46, 376))
        self.assertEqual([runs.suffix(size) for size in (65536, 16384, 2000)], ["-64k", "-16k", "-2000"])

    def test_shared_address_argv(self):
        found = {r["name"]: r for r in matrix()}
        self.assertEqual(found["members1-rules"]["argv"],
                         [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", *self.COMMON,
                          "--cpu", "1", "--members", "1", "--steering", "rules"])
        self.assertEqual(found["members2-none"]["argv"],
                         [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", *self.COMMON,
                          "--cpu", "1", "--cpu", "2", "--members", "2", "--steering", "none"])
        self.assertEqual(found["members4-rss-64k"]["argv"],
                         [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", *self.COMMON,
                          "--cpu", "1", "--cpu", "2", "--cpu", "3", "--cpu", "4", "--members", "4",
                          "--steering", "rss", "--request-size", "65536"])
        self.assertEqual(found["members4-auto"]["argv"],
                         [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", *self.COMMON,
                          "--cpu", "1", "--cpu", "2", "--cpu", "3", "--cpu", "4", "--members", "4",
                          "--steering", "auto"])
        for run in found.values():
            if run["members"]:
                self.assertEqual((run["ips"], run["cpus"]), (["198.18.0.1"], list(range(1, run["members"] + 1))))
                tail = ["--members", str(run["members"]), "--steering", run["steering"]]
                tail += ["--request-size", str(run["request_size"])] if run["request_size"] != 16 else []
                self.assertEqual(run["argv"][-len(tail):], tail)
            self.assertNotIn("--cpu", run["argv"][:run["argv"].index("--connections")])
            self.assertEqual(run["isolate"], "--isolate" in run["argv"])
            self.assertEqual(run["isolate"], "--neighbor" in run["argv"])

    def test_isolate_names_the_peer_as_neighbor(self):
        found = {r["name"]: r for r in matrix()}
        isolated = [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", *self.COMMON,
                    "--cpu", "1", "--cpu", "2", "--cpu", "3", "--cpu", "4", "--isolate",
                    "--neighbor", f"198.18.0.2={CLIENT_MAC}", "--members", "4", "--steering", "rules"]
        self.assertEqual(found["members4-rules-isolate"]["argv"], isolated)
        self.assertEqual(found["members4-rules-isolate-64k"]["argv"], isolated + ["--request-size", "65536"])

    def test_per_address_mode(self):
        run = {r["name"]: r for r in matrix(cpus=[0, 3, 5, 6, 7, 8])}["per-address4"]
        self.assertEqual((run["members"], run["steering"], run["ips"], run["cpus"]),
                         (None, None, ["198.18.0.1", "198.18.0.3", "198.18.0.4", "198.18.0.5"], [3, 5, 6, 7]))
        # every --ip opens --connections: 4 addresses x 4, the 16 of every other run
        self.assertEqual(run["argv"],
                         [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", "--ip", "198.18.0.3",
                          "--ip", "198.18.0.4", "--ip", "198.18.0.5", *self.COMMON[:-1], "4",
                          "--cpu", "3", "--cpu", "5", "--cpu", "6", "--cpu", "7"])
        self.assertNotIn("--members", run["argv"])
        self.assertNotIn("--steering", run["argv"])

    def test_addresses_and_cpus(self):
        self.assertEqual(runs.further_addresses("10.0.0.2", "10.0.0.1", 24, 3), ["10.0.0.3", "10.0.0.4", "10.0.0.5"])
        with self.assertRaisesRegex(runs.RunError, "no 3 free addresses"):
            runs.further_addresses("10.0.0.1", "10.0.0.2", 30, 3)
        self.assertEqual(runs.address_connections(16, 4), 4)
        with self.assertRaisesRegex(runs.RunError, "18 connections do not split evenly over 4 addresses"):
            runs.address_connections(18, 4)
        self.assertEqual(runs.member_cpus([0, 1, 2], 2), [1, 2])
        self.assertEqual(runs.member_cpus([0, 1], 1), [1])
        with self.assertRaisesRegex(runs.RunError, "1 members need 2 server CPUs"):
            runs.member_cpus([0], 1)
        with self.assertRaisesRegex(runs.RunError, "4 members need 5 server CPUs"):
            runs.member_cpus([0, 1, 2, 3], 4)
        # the matrix asks for 5 server CPUs at most: 4 members (or addresses) and EAL's main lcore
        self.assertEqual(max(len(r["cpus"]) for r in matrix()), 4)
        with self.assertRaisesRegex(runs.RunError, "4 members need 5 server CPUs"):
            matrix(cpus=range(4))
        # the guest's ntcp server CPUs leave a main lcore beside four members
        self.assertEqual(runs.member_cpus(stacks.roles("ntcp", 1)["server"], 4), [1, 2, 3, 4])


def peer(**deltas):
    """A run's peer snapshots that both came, with these nstat deltas (checksum errors 0 by default)."""
    taken = dict(nstat=0, ethtool=0)
    return dict(probes=dict(before=taken, after=taken), nstat=dict(dict(TcpInCsumErrors=0, IpExtInCsumErrors=0),
                                                                    **deltas), ethtool={})


# The server VF's device record as the guest's identify() makes it: an mlx5 VF bound to mlx5_core.
MLX5 = dict(pci="0000:00:03.0", driver="mlx5_core", vendor="0x15b3", device="0x101e")


def run(name="members4-rss", members=4, steering="rss", isolate=False, exit_status=0, timed_out=False,
        code=..., request_size=16, peer=peer(), device=MLX5, capture=None, **changes):
    """A run requesting `steering`; `code` (default: the requested one's, rules for auto) is its METRIC steering.
    With request_size 65536, a good TSO run: 48 frames received and 2 aggregates segmented a request; with
    16384 or 2000 one aggregate a request. Every queue of a TSO run offers TSO with PSH (t<k>_tso_psh=1)."""
    ips = ["198.18.0.1"] if members else ["198.18.0.1", "198.18.0.3", "198.18.0.4", "198.18.0.5"]
    metrics = dict(requests=1600, errors=0)
    if members:
        metrics.update(handed_off=0, handoffs_received=0, handoffs_dropped=0,
                       steering=runs.STEERING_CODES.get(steering, 3) if code is ... else code)
    if request_size != 16:
        workers = members or len(ips)
        segmented = 3200 if request_size == 65536 else 1600
        metrics.update(echoed_bytes=1600 * request_size, tso_queues=workers, segmented=segmented,
                       segmentation_refused=0, received=1600 * 48)
        for k in range(workers):
            metrics.update({f"t{k}_tso": 1, f"t{k}_tso_psh": 1, f"t{k}_requests": 1600 // workers,
                            f"t{k}_segmented": segmented // workers})
    metrics.update(changes)
    metrics = {k: v for k, v in metrics.items() if v is not None}
    found = dict(name=name, members=members, steering=steering, isolate=isolate, request_size=request_size, ips=ips,
                 exit_status=exit_status, timed_out=timed_out, metrics=metrics, lines=verdicts.lines(""), peer=peer,
                 device=device)
    if capture is not None:
        found["capture"] = capture
    return found


def tso(name="members4-rss-64k", members=4, steering="rss", isolate=False, **changes):
    return run(name, members, steering, isolate, request_size=65536, **changes)


def segment_run(size=16384, **changes):
    """A good segment run (members1-auto-16k or -2000), its capture taken from `capture`, by default
    a good one: three requests of one flow, each one aggregate of the request's shape."""
    changes.setdefault("capture", good_capture(size))
    return run(f"members1-auto{runs.suffix(size)}", 1, "auto", request_size=size, **changes)


def good_capture(size, packets=None):
    """guest.py's record of a capture read as verdicts.capture() reads it, of `packets` (default: a
    flow's SYN and three requests of `size`, each one aggregate, a round trip apart)."""
    if packets is None:
        packets = [(0, test_capture.frame(0, 0, 0x02))] + test_capture.requests(size, 3)
    tmp = Path(tempfile.mkdtemp())
    try:
        (tmp / "x.pcap").write_bytes(test_capture.pcap(packets))
        return verdicts.capture(dict(pcap=str(tmp / "x.pcap"), argv=["tcpdump"], errors=[], exit_status=0,
                                     stats=dict(captured=len(packets), received=len(packets), dropped=0)),
                                size, 1500)
    finally:
        shutil.rmtree(tmp)


class VerdictTest(unittest.TestCase):
    # (description, run, a substring of the one problem or None: passes)
    TABLE = [
        ("a good rss run", run(), None),
        ("a non-zero exit", run(exit_status=1), "exited with status 1"),
        ("a killed run", run(exit_status=-9, timed_out=True), "did not finish in time"),
        ("errors", run(errors=2), "2 errors"),
        ("no requests", run(requests=0), "no request completed"),
        ("no requests metric", run(requests=None), "no METRIC requests"),
        ("dropped handoffs", run(handoffs_dropped=1), "1 handoffs dropped"),
        ("no handoffs_dropped metric", run(handoffs_dropped=None), "no METRIC handoffs_dropped"),
        ("rss reporting none", run(code=1), "steering=1 (none), not 2 (rss)"),
        ("rules reporting rss", run("members2-rules", 2, "rules", code=2), "steering=2 (rss), not 3 (rules)"),
        ("none reporting rules", run("members2-none", 2, "none", handed_off=800, code=3),
         "steering=3 (rules), not 1 (none)"),
        ("no steering metric", run(code=None), "no METRIC steering"),
        ("auto choosing none", run("members4-auto", 4, "auto", handed_off=1200, code=1), None),
        ("auto choosing rss with handoffs", run("members4-auto", 4, "auto", handed_off=1600, code=2), None),
        ("rss at 2%", run(handed_off=32), None),
        ("rss above 2%", run(handed_off=33), "handed off 33 packets for 1600 requests, above 2% under rss"),
        ("rules at 2%", run("members4-rules", 4, "rules", handed_off=32), None),
        ("rules above 2%", run("members4-rules", 4, "rules", handed_off=33), "above 2% under rules"),
        ("none, 4 members, at half of 3/4", run("members4-none", 4, "none", handed_off=600), None),
        ("none, 4 members, below half of 3/4", run("members4-none", 4, "none", handed_off=599),
         "below half of (4-1)/4 under none"),
        ("none, 2 members, at half of 1/2", run("members2-none", 2, "none", handed_off=400), None),
        ("none, 2 members, below half of 1/2", run("members2-none", 2, "none", handed_off=399),
         "below half of (2-1)/2 under none"),
        ("isolated rules handing off everything", run("members4-rules-isolate", 4, "rules", True, handed_off=1600),
         None),
        ("isolated rules handing off nothing", run("members4-rules-isolate", 4, "rules", True, handed_off=0), None),
        ("isolated rules reporting none", run("members4-rules-isolate", 4, "rules", True, code=1),
         "steering=1 (none), not 3 (rules)"),
        ("isolated rules dropping", run("members4-rules-isolate", 4, "rules", True, handoffs_dropped=5),
         "5 handoffs dropped"),
        ("a good per-address run", run("per-address4", None, None), None),
        ("per-address errors", run("per-address4", None, None, exit_status=1, errors=1),
         "per-address4: dpdk_echo exited with status 1"),
        ("one member under rules", run("members1-rules", 1, "rules"), None),
        ("one member under none", run("members1-none", 1, "none"), None),
        # 16-octet runs: what fails a TSO run is recorded only
        ("16 octets, no queue offering TSO", run(t0_tso=0, t1_tso=0, segmented=0, segmentation_refused=4), None),
        ("16 octets, peer checksum errors", run(peer=peer(TcpInCsumErrors=5, IpExtInCsumErrors=1)), None),
        ("16 octets, no peer snapshot", run(peer=dict(probes=dict(before=None, after=None), nstat=None, ethtool=None)),
         None),
        # TSO runs
        ("a good TSO rss run", tso(), None),
        ("a good TSO run of one member", tso("members1-auto-64k", 1, "auto", code=2), None),
        ("a good isolated TSO run handing off everything",
         tso("members4-rules-isolate-64k", 4, "rules", True, handed_off=76800), None),
        ("a TSO echo that differs", tso(exit_status=1, errors=1), "dpdk_echo exited with status 1"),
        ("TSO echoed bytes short of requests x 65536", tso(echoed_bytes=1600 * 65536 - 1),
         "echoed 104857599 bytes for 1600 requests of 65536 octets, not 104857600"),
        ("no echoed_bytes metric", tso(echoed_bytes=None), "no METRIC echoed_bytes"),
        ("a queue without TSO", tso(t2_tso=0), "worker 2's queue offers no TSO (t2_tso=0)"),
        ("no t3_tso metric", tso(t3_tso=None), "no METRIC t3_tso"),
        ("a worker that segmented nothing", tso(t1_segmented=0),
         "worker 1 completed 400 requests and segmented no aggregate"),
        ("a worker without requests that segmented nothing", tso(t1_requests=0, t1_segmented=0), None),
        ("no t0_segmented metric", tso(t0_segmented=None), "no METRIC t0_segmented"),
        ("refused segmentation", tso(segmentation_refused=2), "2 aggregates refused segmentation"),
        ("no segmentation_refused metric", tso(segmentation_refused=None), "no METRIC segmentation_refused"),
        ("peer TcpInCsumErrors", tso(peer=peer(TcpInCsumErrors=3)), "the peer counted 3 TcpInCsumErrors over the run"),
        ("peer IpExtInCsumErrors", tso(peer=peer(IpExtInCsumErrors=1)),
         "the peer counted 1 IpExtInCsumErrors over the run"),
        ("peer retransmissions are recorded only", tso(peer=peer(TcpRetransSegs=40, TcpExtTCPOFOQueue=9)), None),
        ("no peer nstat", tso(peer=dict(probes=dict(before=dict(nstat=0), after=None), nstat=None, ethtool=None)),
         "no peer nstat TcpInCsumErrors over the run (snapshots: {'before': {'nstat': 0}, 'after': None})"),
        ("a peer nstat without IpExtInCsumErrors", tso(peer=dict(peer(), nstat=dict(TcpInCsumErrors=0))),
         "no peer nstat IpExtInCsumErrors over the run"),
        ("TSO dropped handoffs", tso(handoffs_dropped=1), "1 handoffs dropped"),
        ("TSO rss at 2% of received", tso(handed_off=1536), None),
        ("TSO rss above 2% of received", tso(handed_off=1537),
         "handed off 1537 packets of 76800 received, above 2% under rss"),
        ("TSO rss above 2% of requests only", tso(handed_off=100), None),
        ("TSO rules above 2% of received", tso("members4-rules-64k", 4, "rules", handed_off=1537),
         "above 2% under rules"),
        ("TSO none at half of 3/4 of received", tso("members4-none-64k", 4, "none", handed_off=28800), None),
        ("TSO none below half of 3/4 of received", tso("members4-none-64k", 4, "none", handed_off=28799),
         "handed off 28799 packets of 76800 received, below half of (4-1)/4 under none"),
        ("TSO none above half of 3/4 of requests only", tso("members4-none-64k", 4, "none", handed_off=600),
         "below half of (4-1)/4 under none"),
        ("no received metric", tso(received=None), "no METRIC received"),
        # t<k>_tso_psh on mlx5, every TSO run
        ("a 64 KiB queue on mlx5 without PSH", tso(t1_tso_psh=0),
         "worker 1's queue on mlx5_pci takes no PSH in an aggregate (t1_tso_psh=0)"),
        ("a 64 KiB run on mlx5 without a t2_tso_psh metric", tso(t2_tso_psh=None), "no METRIC t2_tso_psh"),
        ("a queue without TSO is not asked for PSH", tso(t3_tso=0, t3_tso_psh=None),
         "worker 3's queue offers no TSO (t3_tso=0)"),
        ("off mlx5 no queue is asked for PSH", tso(t0_tso_psh=0, t1_tso_psh=None, device=dict(MLX5, vendor="0x8086",
                                                                                             driver="ice")), None),
        ("an unknown device is no mlx5", tso(t0_tso_psh=0, device=None), None),
        ("16 octets, no t0_tso_psh", run(t0_tso=1, t0_tso_psh=0), None),
        # the segment runs, their capture good by default
        ("a good 16 KiB run", segment_run(16384), None),
        ("a good 2000-octet run", segment_run(2000), None),
        ("a 16 KiB queue without PSH", segment_run(16384, t0_tso_psh=0), "t0_tso_psh=0"),
        ("a 16 KiB run without a t0_tso_psh metric", segment_run(16384, t0_tso_psh=None), "no METRIC t0_tso_psh"),
        ("2000 octets, segmented at 90% of requests", segment_run(2000, segmented=1440), None),
        ("2000 octets, segmented at 110% of requests", segment_run(2000, segmented=1760), None),
        ("2000 octets, segmented below 90% of requests", segment_run(2000, segmented=1439),
         "segmented 1439 aggregates for 1600 requests of 2000 octets, not within 10% of one each"),
        ("2000 octets, segmented above 110% of requests", segment_run(2000, segmented=1761),
         "segmented 1761 aggregates for 1600 requests of 2000 octets, not within 10% of one each"),
        ("2000 octets, nothing segmented", segment_run(2000, segmented=0, t0_segmented=0),
         "worker 0 completed 1600 requests and segmented no aggregate"),
        ("16 KiB, segmented far from requests is recorded only", segment_run(16384, segmented=2400), None),
        ("2000 octets off mlx5: no PSH, no aggregate, skipped",
         segment_run(2000, segmented=0, t0_segmented=0, t0_tso_psh=0, device=dict(MLX5, vendor="0x1af4",
                                                                                   driver="virtio-pci")), None),
        ("2000 octets off mlx5, peer checksum errors still fail",
         segment_run(2000, segmented=0, t0_segmented=0, device=None, peer=peer(IpExtInCsumErrors=2)),
         "the peer counted 2 IpExtInCsumErrors over the run"),
        ("a 16 KiB run whose capture was not taken", segment_run(16384, capture=None), "capture: not taken"),
        ("a 16 KiB run with refused segmentation", segment_run(16384, segmentation_refused=1),
         "1 aggregates refused segmentation"),
        ("a 2000-octet run that exited 1", segment_run(2000, exit_status=1, errors=1), "exited with status 1"),
    ]

    def test_each_rule(self):
        for description, value, expected in self.TABLE:
            with self.subTest(description):
                found = verdicts.problems(value)
                if expected is None:
                    self.assertEqual(found, [])
                else:
                    self.assertTrue(found and expected in found[0], found)
                    self.assertTrue(all(p.startswith(value["name"] + ": ") for p in found), found)

    def test_the_handoff_bounds_for_any_request_count(self):
        """AC-7's bounds, exactly, at request counts the table's 1600 does not divide: without --isolate
        handed_off above 2% of requests fails rss and rules, below half of (N-1)/N of them fails none;
        the isolated run is never judged by its handoffs."""
        for members in runs.MEMBERS:
            for requests in (1, 7, 49, 1601, 9999):
                above, below = Fraction(2, 100) * requests, Fraction(members - 1, members) / 2 * requests
                for handed in sorted({0, 1, int(above), int(above) + 1, int(below), int(below) + 1, requests}):
                    for steering, isolate, fails in (("rss", False, handed > above), ("rules", False, handed > above),
                                                     ("none", False, handed < below), ("rules", True, False)):
                        with self.subTest(members=members, requests=requests, handed=handed, steering=steering,
                                          isolate=isolate):
                            found = verdicts.problems(run(f"members{members}-{steering}", members, steering, isolate,
                                                          handed_off=handed, requests=requests))
                            self.assertEqual(bool(found), fails, found)

    def test_the_tso_handoff_bounds_are_taken_against_received(self):
        """A TSO run's bounds: 2% and half of (N-1)/N of METRIC received, whatever the requests."""
        for members in runs.MEMBERS:
            for received in (1, 7, 49, 76801, 99999):
                above, below = Fraction(2, 100) * received, Fraction(members - 1, members) / 2 * received
                for handed in sorted({0, 1, int(above), int(above) + 1, int(below), int(below) + 1, received}):
                    for steering, isolate, fails in (("rss", False, handed > above), ("rules", False, handed > above),
                                                     ("none", False, handed < below), ("rules", True, False)):
                        with self.subTest(members=members, received=received, handed=handed, steering=steering,
                                          isolate=isolate):
                            found = verdicts.problems(tso(f"members{members}-{steering}-64k", members, steering,
                                                          isolate, handed_off=handed, received=received))
                            self.assertEqual(bool(found), fails, found)

    def test_reading_the_output(self):
        stdout = "METRIC requests=1600\nMETRIC requests_per_second=160.5\nnoise\nMETRIC steering=3\nMETRIC x=a=b\n"
        self.assertEqual(verdicts.metrics(stdout), dict(requests=1600, requests_per_second=160.5, steering=3, x="a=b"))
        stderr = ("EAL -a x\nSTEERING rules: tagged\nFLOW 1.2.3.4 -> queue 0\nRSS key=40 octets\n"
                  "MEMBER 0 connections=8\nERROR worker 1: reset\nNOTE worker 0: clock\nEAL: probe\n"
                  "dpdk_echo: --steering rss: the reta has 3 entries\nSTEERINGX\n")
        found = verdicts.lines(stderr)
        self.assertEqual(found["STEERING"], ["STEERING rules: tagged"])
        self.assertEqual(found["FLOW"], ["FLOW 1.2.3.4 -> queue 0"])
        self.assertEqual(found["RSS"], ["RSS key=40 octets"])
        self.assertEqual((found["MEMBER"], found["ERROR"]), (["MEMBER 0 connections=8"], ["ERROR worker 1: reset"]))
        self.assertEqual(found["EAL"], ["EAL -a x"])
        self.assertEqual(found["fatal"], ["dpdk_echo: --steering rss: the reta has 3 entries"])

    def test_reading_dpdk_echo_s_tso_output(self):
        """The lines dpdk_echo prints at ntcp a405149 (crates/io/ntcp-io-dpdk/examples/dpdk_echo.rs)."""
        stdout = ("METRIC echoed_bytes=209715200\nMETRIC tso_queues=1\nMETRIC segmented=6400\n"
                  "METRIC segmentation_refused=0\nMETRIC transmitted=160000\nMETRIC received=150000\n"
                  "METRIC t0_tso=1\nMETRIC t0_tso_max_aggregate_len=65535\nMETRIC t0_tso_psh=1\n"
                  "METRIC t0_connections=16\n"
                  "METRIC t0_backend_backpressure=7\nMETRIC t0_calibration_rate=1.000000012\nMETRIC errors=0\n")
        found = verdicts.metrics(stdout)
        self.assertEqual(found, dict(echoed_bytes=209715200, tso_queues=1, segmented=6400, segmentation_refused=0,
                                     transmitted=160000, received=150000, t0_tso=1, t0_tso_max_aggregate_len=65535,
                                     t0_tso_psh=1, t0_connections=16, t0_backend_backpressure=7,
                                     t0_calibration_rate=1.000000012, errors=0))
        stderr = ("PORT 0 mac=52:54:00:51:00:01 queues=1 clock=Some(DeviceTicks { hz: 1000000000 }) tso=true\n"
                  "MEMBER 0 connections=16 handed_off=0 handoffs_received=0 handoffs_dropped=0 tso=true "
                  "segmented=6400 segmentation_refused=0\n")
        lines = verdicts.lines(stderr)
        self.assertEqual(len(lines["MEMBER"]), 1)
        self.assertEqual(verdicts.port_tso(dict(lines=lines)), "true")
        self.assertIsNone(verdicts.port_tso(dict(lines=verdicts.lines("PORT 0 mac=x queues=1 clock=None\n"))))
        reported = verdicts.segmentation(dict(run("members1-auto-64k", 1, "auto", request_size=65536,
                                                  peer=dict(peer(), ethtool=dict(rx_csum_none=2))),
                                              metrics=found, lines=lines))
        self.assertEqual(reported, dict(request_size=65536, port_tso="true", tso_queues=1, segmented=6400,
                                        segmentation_refused=0, segmented_per_request=None, backend_backpressure=7,
                                        requests=None, transmitted_per_request=None, received_per_request=None,
                                        peer_nstat=dict(TcpInCsumErrors=0, IpExtInCsumErrors=0),
                                        peer_ethtool=dict(rx_csum_none=2),
                                        capture=dict(problems=["members1-auto-64k: capture: not taken"],
                                                     fails=False),
                                        pmd="mlx5_pci", skipped=[], tso_psh=[1]))

    def test_reading_nstat_and_ethtool(self):
        nstat = ("#kernel\nIpInReceives                    2251               0.0\n"
                 "TcpInCsumErrors                 0                  0.0\nTcpExtTCPDSACKRecv              17   0.0\n"
                 "IpExtInCsumErrors 3\nnstat: something\n")
        self.assertEqual(verdicts.nstat(nstat),
                         dict(IpInReceives=2251, TcpInCsumErrors=0, TcpExtTCPDSACKRecv=17, IpExtInCsumErrors=3))
        ethtool = "NIC statistics:\n     rx_packets: 10\n     rx_csum_none: 4\n     rx0_wqe_err: 0\n"
        self.assertEqual(verdicts.ethtool(ethtool), dict(rx_packets=10, rx_csum_none=4, rx0_wqe_err=0))

    def test_the_peer_s_deltas(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        paths = {when: dict(done=str(tmp / f"{when}.json"), nstat=str(tmp / f"{when}.nstat"),
                            ethtool=str(tmp / f"{when}.ethtool")) for when in verdicts.SNAPSHOTS}
        self.assertEqual(verdicts.peer(paths), dict(probes=dict(before=None, after=None), nstat=None, ethtool=None))
        for when, base in (("before", 0), ("after", 10)):
            Path(paths[when]["nstat"]).write_text(
                f"#kernel\nIpInReceives {100 + base} 0.0\nTcpInCsumErrors {base // 10} 0.0\n"
                f"IpExtInCsumErrors 0 0.0\nTcpRetransSegs {base} 0.0\nTcpExtTCPOFOQueue 1 0.0\n"
                f"TcpExtTCPDSACKOldSent {2 * base} 0.0\nTcpExtTCPDSACKRecv 0 0.0\n")
            Path(paths[when]["ethtool"]).write_text(
                f"NIC statistics:\n     rx_packets: {base}\n     rx_csum_none: {base}\n     rx_wqe_err: 0\n"
                f"     rx3_csum_none: {base // 2}\n" + ("     tx_csum_none: 1\n" if base else ""))
        Path(paths["before"]["done"]).write_text(json.dumps(dict(nstat=0, ethtool=0)))
        Path(paths["after"]["done"]).write_text(json.dumps(dict(nstat=0, ethtool="command timed out")))
        found = verdicts.peer(paths)
        self.assertEqual(found, dict(probes=dict(before=dict(nstat=0, ethtool=0),
                                                 after=dict(nstat=0, ethtool="command timed out")),
                                     nstat=dict(IpExtInCsumErrors=0, TcpExtTCPDSACKOldSent=20, TcpExtTCPDSACKRecv=0,
                                                TcpExtTCPOFOQueue=0, TcpInCsumErrors=1, TcpRetransSegs=10),
                                     ethtool=None))
        Path(paths["after"]["done"]).write_text(json.dumps(dict(nstat=0, ethtool=0)))
        self.assertEqual(verdicts.peer(paths)["ethtool"], dict(rx3_csum_none=5, rx_csum_none=10, rx_wqe_err=0))

    def test_the_report(self):
        auto = dict(run("members2-auto", 2, "auto", code=2), lines=dict(verdicts.lines(""), STEERING=["S"]))
        reported = verdicts.report([run(), auto, run("members4-rules-isolate", 4, "rules", True, handed_off=400),
                                    run("per-address4", None, None)])
        self.assertEqual(reported["auto"], {"members2-auto": dict(steering=2, chosen="rss", lines=["S"])})
        self.assertEqual(reported["isolate"],
                         {"members4-rules-isolate": dict(handed_off=400, requests=1600, ratio=0.25)})
        self.assertEqual(list(reported["segmentation"]),
                         ["members4-rss", "members2-auto", "members4-rules-isolate", "per-address4"])
        self.assertEqual(verdicts.report([tso(t0_backend_backpressure=1, t1_backend_backpressure=0,
                                              t2_backend_backpressure=0, t3_backend_backpressure=5)])["segmentation"],
                         {"members4-rss-64k": dict(request_size=65536, port_tso=None, tso_queues=4, segmented=3200,
                                                   segmentation_refused=0, segmented_per_request=2.0,
                                                   backend_backpressure=6, requests=1600,
                                                   transmitted_per_request=None, received_per_request=48.0,
                                                   peer_nstat=dict(TcpInCsumErrors=0, IpExtInCsumErrors=0),
                                                   peer_ethtool={},
                                                   capture=dict(problems=["members4-rss-64k: capture: not taken"],
                                                                fails=False),
                                                   pmd="mlx5_pci", skipped=[], tso_psh=[1, 1, 1, 1])})
        self.assertIsNone(reported["segmentation"]["members4-rss"]["capture"])
        self.assertNotIn("pmd", reported["segmentation"]["members4-rss"])

    def test_capture_problems_fail_only_the_segment_runs(self):
        """A 64 KiB run's capture problems are recorded; a segment run's fail it (CAPTURE_FAILS)."""
        self.assertEqual(verdicts.CAPTURE_FAILS, {16384, 2000})
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        path = tmp / "x.pcap"
        path.write_bytes(test_capture.pcap(test_capture.aggregate(1, 65536, 0, psh_at=3)))
        taken = verdicts.capture(dict(pcap=str(path), argv=["tcpdump"], errors=[], exit_status=0,
                                      stats=dict(captured=46, received=46, dropped=0)), 65536, 1500)
        self.assertEqual((taken["partial"], taken["errors"], taken["analysis"]["psh_not_last"]), (False, [], 1))
        self.assertNotIn("aggregates", taken)
        bad = dict(tso(), capture=taken)
        expected = [f"members4-rss-64k: capture: 1 segments with PSH before the last of their run "
                    f"(e.g. {taken['analysis']['examples']['psh_not_last'][:1]})"]
        self.assertEqual(verdicts.problems(bad), [])
        self.assertEqual(verdicts.segmentation(bad)["capture"], dict(taken, problems=expected, fails=False))
        self.assertEqual(verdicts.problems(tso()), [])
        self.assertEqual(verdicts.problems(run()), [])
        # a 16 KiB request with PSH on its fourth segment fails its run, and is in its segmentation
        packets = test_capture.requests(16384, 2)
        packets[3] = (packets[3][0], test_capture.frame(1 + 3 * 1448, 1448, 0x18, ip_id=3))
        taken = good_capture(16384, packets)
        self.assertEqual(taken["aggregates"]["psh_not_last"], 1)
        bad = segment_run(16384, capture=taken)
        expected = [f"members1-auto-16k: capture: 1 segments with flags other than ACK alone before the last of "
                    f"their aggregate (PSH 1, FIN 0) (e.g. {taken['aggregates']['examples']['flags_not_ack'][:1]})"]
        self.assertEqual(verdicts.problems(bad), expected)
        self.assertEqual(verdicts.segmentation(bad)["capture"], dict(taken, problems=expected, fails=True))
        self.assertEqual(verdicts.problems(segment_run(16384, capture=None)), ["members1-auto-16k: capture: not taken"])
        # a pcap it cannot read
        path.write_bytes(b"nonsense")
        taken = verdicts.capture(dict(pcap=str(path), errors=["earlier"], exit_status=0), 2000, 1500)
        self.assertEqual((taken["analysis"], taken["aggregates"], taken["errors"]),
                         (None, None, ["earlier", f"{path}: a pcap file of 8 octets has no header"]))
        self.assertEqual(verdicts.problems(segment_run(2000, capture=taken)),
                         ["members1-auto-2000: capture: earlier",
                          f"members1-auto-2000: capture: {path}: a pcap file of 8 octets has no header"])
        self.assertIsNone(verdicts.capture(None, 2000, 1500))


class SegmentVerdictTest(unittest.TestCase):
    """The segment runs' verdicts over synthetic pcaps, and what off mlx5 skips."""

    def capture_of(self, size, packets):
        return good_capture(size, [(0, test_capture.frame(0, 0, 0x02))] + packets)

    def test_a_good_capture_passes(self):
        for size in (16384, 2000):
            with self.subTest(size=size):
                found = segment_run(size)
                self.assertEqual(verdicts.problems(found), [])
                reported = verdicts.segmentation(found)
                self.assertEqual((reported["pmd"], reported["skipped"], reported["tso_psh"]), ("mlx5_pci", [], [1]))
                self.assertEqual((reported["capture"]["fails"], reported["capture"]["problems"]), (True, []))
                self.assertEqual(reported["capture"]["aggregates"]["judged"], 3)

    def test_each_capture_rule_fails_the_run(self):
        frame, aggregate, requests = test_capture.frame, test_capture.aggregate, test_capture.requests
        fin_mid = requests(2000, 2)
        fin_mid[2] = (fin_mid[2][0], frame(2001, 1448, 0x11, ip_id=100))
        later = 10 ** 7
        for description, size, packets, expected in (
                ("PSH mid-aggregate", 16384,
                 requests(16384, 1) + [(later + t, frame(1 + 16384 + k * 1448, 1448 if k < 11 else 456,
                                                         0x10 | (0x08 if k in (5, 11) else 0), ip_id=300 + k))
                                       for k, (t, _) in enumerate(aggregate(0, 16384, 0))],
                 "1 segments with flags other than ACK alone before the last of their aggregate (PSH 1, FIN 0)"),
                ("FIN mid-aggregate", 2000, fin_mid,
                 "1 segments with flags other than ACK alone before the last of their aggregate (PSH 0, FIN 1)"),
                ("a wrong tail", 16384, requests(16384, 1) + aggregate(1 + 16384, 11 * 1448 + 400, later, ip_id=300),
                 "1 aggregates of a message whose last segment is not the request's last octets"),
                ("a wrong segment count", 16384,
                 requests(16384, 1) + aggregate(1 + 16384, 10 * 1448 + 456, later, ip_id=300),
                 "1 aggregates of a message with a segment count other than the request's"),
                ("a tail sent apart", 2000,
                 requests(2000, 1) + [(later, frame(2001, 1448, ip_id=300)),
                                      (later + 500, frame(2001 + 1448, 552, 0x18, ip_id=900))],
                 "1 messages of more than one aggregate"),
                ("a step other than MSS", 2000,
                 requests(2000, 1) + [(later, frame(2001, 1400, ip_id=300)),
                                      (later + 500, frame(3401, 600, 0x18, ip_id=301))],
                 "1 segments not of MSS octets before the last of their aggregate")):
            with self.subTest(description):
                found = verdicts.problems(segment_run(size, capture=self.capture_of(size, packets)))
                self.assertEqual(len(found), 1 + (description == "a step other than MSS"), found)
                self.assertTrue(found[0].startswith(f"members1-auto{runs.suffix(size)}: capture: {expected}"), found)
        # a frame of 1500 octets of payload: above the MTU, not of MSS, and the tail not the request's
        found = verdicts.problems(segment_run(2000, capture=self.capture_of(
            2000, requests(2000, 1) + aggregate(2001, 2000, later, mss=1500, ip_id=300))))
        self.assertEqual([p.split(" (e.g.")[0] for p in found], [
            "members1-auto-2000: capture: 1 segments not of MSS octets before the last of their aggregate",
            "members1-auto-2000: capture: 1 segments above the MTU",
            "members1-auto-2000: capture: 1 aggregates of a message whose last segment is not the request's last "
            "octets"])

    def test_back_to_back_aggregates_are_judged_one_by_one(self):
        """Two requests' aggregates in one run (as the run rule reads it), each pushed: both pass. The
        request a round trip before joins their run too (no gap cuts it): the IP ID cuts all three."""
        first = test_capture.aggregate(1, 16384, 10 ** 6, ip_id=100)
        second = test_capture.aggregate(1 + 16384, 16384, 10 ** 6 + 6000, ip_id=500)
        taken = self.capture_of(16384, test_capture.requests(16384, 1, seq=1 - 16384) + first + second)
        self.assertEqual(taken["analysis"]["psh_not_last"], 1)
        self.assertEqual((taken["aggregates"]["judged"], taken["aggregates"]["cuts"]), (3, dict(ip_id=2, count=0)))
        self.assertEqual(verdicts.problems(segment_run(16384, capture=taken)), [])

    def test_checksum_deltas_fail_a_segment_run(self):
        for counter in verdicts.CHECKSUM_ERRORS:
            with self.subTest(counter):
                self.assertEqual(verdicts.problems(segment_run(2000, peer=peer(**{counter: 1}))),
                                 [f"members1-auto-2000: the peer counted 1 {counter} over the run"])

    def test_segmented_against_requests_within_10_percent(self):
        for segmented, fails in ((1440, False), (1439, True), (1600, False), (1760, False), (1761, True), (0, True)):
            with self.subTest(segmented=segmented):
                found = verdicts.problems(segment_run(2000, segmented=segmented))
                self.assertEqual(found, [f"members1-auto-2000: segmented {segmented} aggregates for 1600 requests of "
                                         f"2000 octets, not within 10% of one each"] if fails else [])
        # recorded only at 16 KiB
        self.assertEqual(verdicts.problems(segment_run(16384, segmented=100)), [])

    def test_off_mlx5_the_mlx5_only_checks_are_skipped_and_recorded(self):
        """A non-mlx5 device: no PSH, so 2000 octets form no aggregate and 16 KiB leave as 11 + a
        scalar tail; t<k>_tso_psh, the shape and segmented are skipped, the rest still judged."""
        device = dict(MLX5, vendor="0x8086", driver="ice")
        split = test_capture.requests(16384, 1) + [
            (10 ** 7 + t, f) for t, f in test_capture.aggregate(1 + 16384, 11 * 1448, 0, psh_at=-1, ip_id=300)] + [
            (10 ** 7 + 5600, test_capture.frame(1 + 16384 + 11 * 1448, 456, 0x18, ip_id=900))]
        for size, changes in ((16384, dict(capture=self.capture_of(16384, split))),
                              (2000, dict(segmented=0, t0_segmented=0))):
            with self.subTest(size=size):
                found = segment_run(size, device=device, t0_tso_psh=0, **changes)
                self.assertEqual(verdicts.problems(found), [])
                reason = f"not mlx5 (device {device})"
                checks = ["tso_psh", "shape"] + (["segmented_requests", "segmented_workers"] if size == 2000 else [])
                self.assertEqual(verdicts.segmentation(found)["skipped"],
                                 [dict(check=check, reason=reason) for check in checks])
                self.assertIsNone(verdicts.segmentation(found)["pmd"])
                # the same run on mlx5 fails
                self.assertTrue(verdicts.problems(dict(found, device=MLX5)))
        # off mlx5 a PSH mid-aggregate still fails
        packets = test_capture.requests(2000, 2)
        packets[0] = (packets[0][0], test_capture.frame(1, 1448, 0x18, ip_id=0))
        found = segment_run(2000, device=device, capture=self.capture_of(2000, packets))
        self.assertIn("(PSH 1, FIN 0)", verdicts.problems(found)[0])
        # without a queue offering TSO the run fails on that, and records the skip
        found = segment_run(2000, t0_tso=0, t0_segmented=0, segmented=0)
        self.assertEqual(verdicts.problems(found), ["members1-auto-2000: worker 0's queue offers no TSO (t0_tso=0)"])
        self.assertEqual({s["reason"] for s in verdicts.skipped(found)}, {"no queue offers TSO"})
        self.assertEqual(verdicts.skipped(run()), [])

    def test_a_missing_tso_psh_metric(self):
        for found, expected in ((segment_run(16384, t0_tso_psh=None),
                                 ["members1-auto-16k: no METRIC t0_tso_psh (got None)"]),
                                (tso(t2_tso_psh=None), ["members4-rss-64k: no METRIC t2_tso_psh (got None)"]),
                                (segment_run(16384, t0_tso_psh=None, device=None), [])):
            with self.subTest(expected=expected):
                self.assertEqual(verdicts.problems(found), expected)

    def test_the_pmd_of_a_device_record(self):
        self.assertEqual(verdicts.pmd(MLX5), "mlx5_pci")
        for device in (None, {}, dict(MLX5, driver="vfio-pci"), dict(MLX5, vendor="0x8086")):
            self.assertIsNone(verdicts.pmd(device))

    def test_the_recorded_scalar_frames_per_request(self):
        found = verdicts.segmentation(segment_run(16384, t0_transmitted=1600 * 12 + 800))
        self.assertEqual(found["scalar_per_request"], [0.5])
        self.assertEqual(verdicts.segmentation(segment_run(2000, t0_transmitted=None))["scalar_per_request"], [None])
        self.assertNotIn("scalar_per_request", verdicts.segmentation(tso()))


class DriverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def plan(self, *commands, seconds=20, peer_seconds=0.1):
        runs_ = [dict(name=f"r{i}", argv=["/bin/sh", "-c", command], stdout=str(self.tmp / f"r{i}.out"),
                      stderr=str(self.tmp / f"r{i}.err"),
                      peer={when: dict(wanted=str(self.tmp / f"r{i}.{when}.wanted"),
                                       done=str(self.tmp / f"r{i}.{when}.done")) for when in verdicts.SNAPSHOTS})
                 for i, command in enumerate(commands)]
        plan = dict(ready=str(self.tmp / "ready"), status=str(self.tmp / "status.json"),
                    seconds=seconds, kill_seconds=5, peer_seconds=peer_seconds, runs=runs_)
        (self.tmp / "plan.json").write_text(json.dumps(plan))
        return [sys.executable, "-B", str(HERE / "ntcp_lab_driver.py"), "--plan", str(self.tmp / "plan.json")]

    def status(self):
        return json.loads((self.tmp / "status.json").read_text())

    def test_every_run_in_order(self):
        argv = self.plan("echo one; echo e1 >&2", "echo two; exit 3", "sleep 10", seconds=1)
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.tmp / "ready").is_file())
        self.assertEqual([(r["name"], r["exit_status"], r["timed_out"]) for r in self.status()],
                         [("r0", 0, False), ("r1", 3, False), ("r2", -signal.SIGKILL, True)])
        self.assertEqual(((self.tmp / "r0.out").read_text(), (self.tmp / "r0.err").read_text()), ("one\n", "e1\n"))
        self.assertEqual((self.tmp / "r1.out").read_text(), "two\n")
        self.assertLess(self.status()[2]["seconds"], 8)
        # nobody answered its snapshots: it asked for each and went on after peer_seconds
        self.assertEqual([r["peer"] for r in self.status()], [dict(before=False, after=False)] * 3)
        self.assertEqual(sorted(p.name for p in self.tmp.glob("*.wanted")),
                         sorted(f"r{i}.{when}.wanted" for i in range(3) for when in verdicts.SNAPSHOTS))

    def test_it_waits_for_each_snapshot_around_its_run(self):
        """Before a run the driver asks for a snapshot and waits for it; after the run, again. A snapshot's
        `done` written by the answering side (guest.py) lets it go on at once."""
        argv = self.plan("echo ran > ran; test -f r0.before.done", "true", peer_seconds=30)
        proc = subprocess.Popen(argv, cwd=self.tmp, stdout=subprocess.DEVNULL)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        order, end = [], time.monotonic() + 60
        for name in ("r0.before", "r0.after", "r1.before", "r1.after"):
            wanted, done = self.tmp / f"{name}.wanted", self.tmp / f"{name}.done"
            while not wanted.exists():
                self.assertLess(time.monotonic(), end)
                time.sleep(0.02)
            order.append((name, (self.tmp / "ran").exists()))
            time.sleep(0.2)
            # the driver waits: no run starts (r0) and no run follows (r1) before `done`
            self.assertEqual((self.tmp / "ran").exists(), name != "r0.before")
            self.assertEqual(proc.poll(), None)
            driver.save(done, dict(nstat=0))
        self.assertEqual(proc.wait(20), 0)
        self.assertEqual(order, [("r0.before", False), ("r0.after", True), ("r1.before", True), ("r1.after", True)])
        self.assertEqual([(r["name"], r["exit_status"], r["peer"]) for r in self.status()],
                         [("r0", 0, dict(before=True, after=True)), ("r1", 0, dict(before=True, after=True))])

    def test_sigterm_ends_the_running_run_and_the_matrix(self):
        proc = subprocess.Popen(self.plan("exec sleep 30", "echo never"), stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        end = time.monotonic() + 20
        while "r0:" not in (proc.stdout.readline() if (self.tmp / "ready").exists() else ""):
            self.assertLess(time.monotonic(), end)
        time.sleep(0.3)
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(20), driver.TERMINATED)
        self.assertEqual([(r["name"], r["exit_status"]) for r in self.status()], [("r0", -signal.SIGTERM)])
        self.assertFalse((self.tmp / "r1.out").exists())


class EchoTest(unittest.TestCase):
    def test_closed_loop_connections_get_every_request_back(self):
        port = free_port()
        peer = subprocess.Popen([sys.executable, "-B", str(HERE / "ntcp_lab_echo.py"), "--address", "127.0.0.1",
                                 "--port", str(port)], stdout=subprocess.PIPE, text=True)
        self.addCleanup(peer.stdout.close)
        self.addCleanup(lambda: peer.poll() is None and peer.kill())
        self.assertIn(echo.LISTENING, peer.stdout.readline())
        failures = []

        def connection(index):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                    for request in range(50):
                        data = struct.pack("<QQ", index * 1000 + request, 0)
                        sock.sendall(data)
                        back = b""
                        while len(back) < len(data):
                            chunk = sock.recv(len(data) - len(back))
                            if not chunk:
                                break
                            back += chunk
                        if back != data:
                            failures.append((index, request, back))
                            return
            except OSError as error:
                failures.append((index, error))

        threads = [threading.Thread(target=connection, args=(i,)) for i in range(32)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(failures, [])
        peer.send_signal(signal.SIGTERM)
        self.assertEqual(peer.wait(20), 0)
        self.assertIn(f"32 connections, {32 * 50 * 16} bytes echoed", peer.stdout.read())

    def test_64_kib_requests_come_back_whole(self):
        """A TSO run's connections: 16 closed-loop connections of 65536-octet requests, each echoed whole."""
        port, size = free_port(), runs.TSO_REQUEST_SIZE
        peer = subprocess.Popen([sys.executable, "-B", str(HERE / "ntcp_lab_echo.py"), "--address", "127.0.0.1",
                                 "--port", str(port)], stdout=subprocess.PIPE, text=True)
        self.addCleanup(peer.stdout.close)
        self.addCleanup(lambda: peer.poll() is None and peer.kill())
        self.assertIn(echo.LISTENING, peer.stdout.readline())
        failures = []

        def connection(index):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                    for request in range(20):
                        data = struct.pack("<QQ", index * 1000 + request, 0) + os.urandom(size - 16)
                        sock.sendall(data)
                        back = bytearray()
                        while len(back) < size and (chunk := sock.recv(size - len(back))):
                            back += chunk
                        if back != data:
                            failures.append((index, request, len(back)))
                            return
            except OSError as error:
                failures.append((index, error))

        threads = [threading.Thread(target=connection, args=(i,)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(failures, [])
        peer.send_signal(signal.SIGTERM)
        self.assertEqual(peer.wait(20), 0)
        self.assertIn(f"16 connections, {16 * 20 * size} bytes echoed", peer.stdout.read())

    def test_the_per_address_run_s_connections_at_once(self):
        """The per-address run's Networks each open --connections, all open at once, each Network from
        its own address: 4 x 4 closed-loop connections from four source addresses, the 16 every run opens."""
        config = HOST.guest_config(CASES["ntcp"], {})
        words = {r["name"]: r for r in runs.matrix(PROGRAM, "0000:00:03.0", "198.18.0.1", "198.18.0.2", 24, 7070,
                                                   CLIENT_MAC, list(range(9)), config["duration"],
                                                   config["connections"])}["per-address4"]["argv"]
        connections = int(words[words.index("--connections") + 1])
        sources = [f"127.0.0.{2 + i}" for i in range(words.count("--ip"))]
        total, requests = len(sources) * connections, 20
        self.assertEqual((len(sources), total), (runs.ADDRESSES, config["connections"]))
        port = free_port()
        peer = subprocess.Popen([sys.executable, "-B", str(HERE / "ntcp_lab_echo.py"), "--address", "127.0.0.1",
                                 "--port", str(port)], stdout=subprocess.PIPE, text=True)
        self.addCleanup(peer.stdout.close)
        self.addCleanup(lambda: peer.poll() is None and peer.kill())
        self.assertIn(echo.LISTENING, peer.stdout.readline())
        opened, failures = threading.Barrier(total), []

        def connection(source, index):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=10, source_address=(source, 0)) as sock:
                    opened.wait(10)
                    for request in range(requests):
                        data = struct.pack("<QQ", index * 1000 + request, 0)
                        sock.sendall(data)
                        back = b""
                        while len(back) < len(data) and (chunk := sock.recv(len(data) - len(back))):
                            back += chunk
                        if back != data:
                            failures.append((source, index, request, back))
                            return
            except (OSError, threading.BrokenBarrierError) as error:
                failures.append((source, index, repr(error)))

        threads = [threading.Thread(target=connection, args=(s, i)) for s in sources for i in range(connections)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(failures, [])
        peer.send_signal(signal.SIGTERM)
        self.assertEqual(peer.wait(20), 0)
        self.assertIn(f"{total} connections, {total * requests * 16} bytes echoed", peer.stdout.read())


class WholeCaseTest(unittest.TestCase):
    """The guest's real case phase with a fake dpdk_echo, `ip` and guest root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = self.tmp / "guest-root"
        (self.root / "bin").mkdir(parents=True)
        (self.root / "bin/ntcp-lab-python").write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")
        (self.root / "bin/ntcp-lab-tcpdump").write_text(f"#!{sys.executable}\n" + FAKE_TCPDUMP)
        self.variant = self.tmp / "variant"
        (self.variant / "bin").mkdir(parents=True)
        (self.variant / "bin/dpdk_echo").write_text(f"#!{sys.executable}\n" + FAKE_DPDK_ECHO)
        tools = self.tmp / "tools"
        tools.mkdir()
        (tools / "ip").write_text(f"#!{sys.executable}\n" + FAKE_IP)
        for name in ("nstat", "ethtool"):
            (tools / name).write_text(f"#!{sys.executable}\n" + FAKE_PEER)
        for path in (self.root / "bin/ntcp-lab-python", self.root / "bin/ntcp-lab-tcpdump",
                     self.variant / "bin/dpdk_echo", tools / "ip", tools / "nstat", tools / "ethtool"):
            path.chmod(0o755)
        self.tools = tools
        # what the fake tcpdump captures: three requests of one flow, each one aggregate with PSH on
        # its last segment, of each TSO run's size
        self.pcaps = {}
        for size in (65536, 16384, 2000):
            self.pcaps[runs.suffix(size)] = path = self.tmp / f"capture{runs.suffix(size)}.pcap"
            path.write_bytes(test_capture.pcap(test_capture.requests(size, 3)))
        self.pcap = self.pcaps["-64k"]

    def run_case(self, name, fake_runs=None, csum=0, offloads=None, tcpdump="ok", seconds=None, out=None):
        host_case = CASES[name]
        out = self.tmp / (out or name)
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[host_case.stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        config = HOST.guest_config(host_case, {})
        config["seconds"].update(run=20, kill=5, snapshot=20, matrix=240, **(seconds or {}))
        self.port = free_port()
        spec = case_spec(host_case.stack, host_case.owners, kind=host_case.kind, variant=host_case.variant.name,
                         ports=[self.port], config=config,
                         budget=dict(asdict(HOST.budget(host_case)), ready=20, client=240, refuse=20),
                         paths=dict(variant=str(self.variant), roots=dict(guest=str(self.root))))
        spec["case"].update(name=name, native_owners=host_case.native_owners)
        self.logs = dict(FAKE_LOG=out / "dpdk_echo.log", FAKE_IP_LOG=out / "ip.log", FAKE_PEER_LOG=out / "peer.log",
                         FAKE_TCPDUMP_LOG=out / "tcpdump.log")
        self.offloads = out / "offloads.json"
        self.offloads.write_text(json.dumps(offloads or OFFLOADS))
        fake = dict({k: str(v) for k, v in self.logs.items()}, FAKE_RUNS=json.dumps(fake_runs or {}),
                    FAKE_CSUM=str(csum), FAKE_OFFLOADS=str(self.offloads),
                    FAKE_PCAPS=json.dumps({k: str(v) for k, v in self.pcaps.items()}),
                    FAKE_TCPDUMP=tcpdump,
                    PATH=f"{self.tools}{os.pathsep}{os.environ.get('PATH', '')}")
        saved = {k: os.environ.get(k) for k in fake}
        os.environ.update(fake)
        try:
            runner = case.CaseRunner(spec, system, case.load_plugin(HERE / "guest.py"), out)
            return runner.run_case(400), out / "case"
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def logged(self, name):
        path = self.logs[name]
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_a_served_case_passes_with_its_artifacts(self):
        record, out = self.run_case("ntcp")
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual(record["server_kernel_inet_sockets"], 0)
        self.assertEqual(record["server"]["cpus"], stacks.roles("ntcp", 1)["server"])
        self.assertEqual(len(self.logged("FAKE_LOG")), len(NAMES))
        summary = json.loads((out / "ntcp-lab.json").read_text())
        self.assertTrue(summary["passed"])
        self.assertEqual([r["name"] for r in summary["runs"]], NAMES)
        self.assertEqual([r["argv"][1:] for r in summary["runs"]], self.logged("FAKE_LOG"))
        for index, entry in enumerate(summary["runs"]):
            self.assertEqual((entry["exit_status"], entry["problems"]), (0, []))
            self.assertEqual(entry["metrics"]["requests"], 1600)
            self.assertTrue(Path(entry["stdout"]).is_file() and Path(entry["stderr"]).is_file())
            self.assertEqual(Path(entry["stdout"]).parent, out / "runs")
            self.assertTrue(Path(entry["stdout"]).name.startswith(f"{index:02d}-{entry['name']}"))
            self.assertEqual(entry["request_size"], SIZES.get(entry["name"], 16))
            # the peer's snapshots, each probe's output beside the run's
            self.assertEqual(entry["peer"]["asked"], dict(before=True, after=True))
            self.assertEqual(entry["peer"]["probes"],
                             dict(before=dict(nstat=0, ethtool=0), after=dict(nstat=0, ethtool=0)))
            self.assertEqual(entry["peer"]["nstat"],
                             dict(IpExtInCsumErrors=0, TcpExtTCPDSACKOldSent=2, TcpExtTCPDSACKRecv=0,
                                  TcpExtTCPOFOQueue=1, TcpInCsumErrors=0, TcpRetransSegs=3))
            self.assertEqual(entry["peer"]["ethtool"], dict(rx0_csum_none=1, rx_csum_none=1, rx_wqe_err=0))
            for when in verdicts.SNAPSHOTS:
                for probe in ("nstat", "ethtool"):
                    self.assertTrue((out / "runs" / f"{index:02d}-{entry['name']}.{when}.{probe}").is_file())
        # prepare's offloads (-k, LRO off, -k) and nstat, then nstat and ethtool before and after every
        # run, in order, and the offloads' restore at stop
        offloads = [["ethtool", "-k", "enp0s4"], ["ethtool", "-K", "enp0s4", "large-receive-offload", "off"],
                    ["ethtool", "-k", "enp0s4"]]
        self.assertEqual(self.logged("FAKE_PEER_LOG"), offloads + [["nstat", "-a", "-s", "-z"]]
                         + [["nstat", "-a", "-s", "-z"], ["ethtool", "-S", "enp0s4"]] * 2 * len(NAMES)
                         + [["ethtool", "-K", "enp0s4", "large-receive-offload", "on"], ["ethtool", "-k", "enp0s4"]])
        before = {"generic-receive-offload": dict(on=False, fixed=False),
                  "large-receive-offload": dict(on=True, fixed=False), "rx-gro-hw": dict(on=False, fixed=True)}
        self.assertEqual(summary["peer_offloads"],
                         dict(before=before, off=["large-receive-offload"],
                              after=dict(before, **{"large-receive-offload": dict(on=False, fixed=False)}),
                              restored=before))
        self.assertEqual(json.loads(self.offloads.read_text()), OFFLOADS)
        for when in ("before", "after", "restored"):
            self.assertTrue((out / f"peer-offloads-{when}.txt").is_file())
        segmentation = summary["segmentation"]
        self.assertEqual(list(segmentation), NAMES)
        rss = dict(segmentation["members4-rss-64k"])
        taken = rss.pop("capture")
        self.assertEqual({k: rss.pop(k) for k in ("pmd", "skipped", "tso_psh")},
                         dict(pmd="mlx5_pci", skipped=[], tso_psh=[1, 1, 1, 1]))
        self.assertEqual(rss, dict(request_size=65536, port_tso="true", tso_queues=4, segmented=3200,
                                   segmentation_refused=0, segmented_per_request=2.0, backend_backpressure=6,
                                   requests=1600, transmitted_per_request=50.0, received_per_request=48.0,
                                   peer_nstat=summary["runs"][16]["peer"]["nstat"],
                                   peer_ethtool=dict(rx0_csum_none=1, rx_csum_none=1, rx_wqe_err=0)))
        # each TSO run's capture, from tcpdump on the client VF between its snapshots
        captured = self.logged("FAKE_TCPDUMP_LOG")
        self.assertEqual(len(captured), len(TSO_NAMES))
        for index, name in enumerate(NAMES):
            taken = segmentation[name]["capture"]
            self.assertNotIn("capture", summary["runs"][index])
            if name not in TSO_NAMES:
                self.assertIsNone(taken)
                self.assertNotIn("pmd", segmentation[name])
                continue
            size = SIZES[name]
            segments = runs.shape(size)[0]
            self.assertEqual((segmentation[name]["pmd"], segmentation[name]["skipped"]), ("mlx5_pci", []))
            self.assertEqual(segmentation[name]["tso_psh"], [1] * (1 if name.startswith("members1") else 4))
            pcap = out / "runs" / f"{index:02d}-{name}.pcap"
            self.assertEqual(pcap.read_bytes(), self.pcaps[runs.suffix(size)].read_bytes())
            self.assertEqual(pcap.stat().st_mode & 0o777, 0o644)
            argv = captured[TSO_NAMES.index(name)]
            self.assertEqual(argv, capture.tcpdump(str(self.root / "bin/ntcp-lab-tcpdump"), "enp0s4", "127.0.0.1",
                                                   case_spec()["network"]["client"], self.port, str(pcap))[1:])
            self.assertEqual(taken["argv"][-len(argv) - 1:], [str(self.root / "bin/ntcp-lab-tcpdump"), *argv])
            self.assertEqual({k: taken[k] for k in ("pcap", "errors", "exit_status", "bounded", "partial", "stats",
                                                    "problems", "fails")},
                             dict(pcap=str(pcap), errors=[], exit_status=0, bounded=False, partial=False,
                                  stats=dict(captured=46, received=50, dropped=0), problems=[],
                                  fails=name in SEGMENT_NAMES))
            self.assertEqual({k: taken["analysis"][k] for k in ("segments", "runs", "psh_not_last", "fin_not_last",
                                                                "non_mss_steps", "messages", "lone_tails")},
                             dict(segments=3 * segments, runs=3, psh_not_last=0, fin_not_last=0, non_mss_steps=0,
                                  messages=3, lone_tails=0))
            if name in SEGMENT_NAMES:
                self.assertEqual({k: taken["aggregates"][k] for k in ("aggregates", "judged", "mtu", "flags_not_ack",
                                                                      "wrong_count", "wrong_tail", "split_messages")},
                                 dict(aggregates=3, judged=3, mtu=1500, flags_not_ack=0, wrong_count=0, wrong_tail=0,
                                      split_messages=0))
                self.assertEqual(taken["aggregates"]["first_messages"], 0)
                # the fake's transmitted counts received + segmented frames: one beyond the segments a request
                self.assertEqual(segmentation[name]["scalar_per_request"], [1.0])
            else:
                self.assertNotIn("aggregates", taken)
        self.assertEqual({k: segmentation["members2-rss"][k] for k in ("segmented", "segmented_per_request")},
                         dict(segmented=0, segmented_per_request=0.0))
        self.assertEqual(record["fields"]["tso_runs"],
                         {name: dict(tso_queues=1 if name.startswith("members1") else 4,
                                     segmented=3200 if SIZES[name] == 65536 else 1600, segmentation_refused=0)
                          for name in TSO_NAMES})
        self.assertEqual(summary["device"], dict(pci="0000:00:03.0", driver="mlx5_core", vendor="0x15b3",
                                                 device=summary["device"]["device"], pmd="mlx5_pci"))
        self.assertEqual(summary["client_mtu"], 1500)
        found = {r["name"]: r for r in summary["runs"]}
        rules = found["members2-rules"]
        self.assertEqual(rules["lines"]["STEERING"], [
            "STEERING rules: tagged ports by rule, other flows by the device's key and table"])
        self.assertEqual(len(rules["lines"]["FLOW"]), 2)
        self.assertEqual(len(rules["lines"]["RSS"]), 1)
        self.assertEqual(len(rules["lines"]["MEMBER"]), 2)
        autos = {name: "rules" for name in ("members1-auto", "members2-auto", "members4-auto", "members1-auto-64k",
                                            "members4-auto-64k", "members1-auto-16k", "members1-auto-2000")}
        self.assertEqual({k: v["chosen"] for k, v in summary["auto"].items()}, autos)
        self.assertEqual(summary["isolate"], {"members4-rules-isolate": dict(handed_off=160, requests=1600, ratio=0.1),
                                              "members4-rules-isolate-64k": dict(handed_off=7680, requests=1600,
                                                                                 ratio=4.8)})
        self.assertEqual(record["fields"]["auto_steering"], autos)
        # what dpdk_echo's discarded counts since ntcp fb2ae25: every discard, received or to be sent
        self.assertEqual((record["fields"]["discarded_definition"], summary["discarded_definition"]),
                         ("drops.total", "drops.total"))
        isolated = found["members4-rules-isolate"]["argv"]
        self.assertEqual(isolated[isolated.index("--neighbor") + 1], f"{case_spec()['network']['client']}={CLIENT_MAC}")
        self.assertEqual(found["per-address4"]["ips"][0], "127.0.0.1")
        # the peer's neighbor entry for the server address on the client VF
        neighbors = [argv for argv in self.logged("FAKE_IP_LOG") if "neigh" in argv]
        self.assertEqual(neighbors, [["-n", case.CLIENT_NAMESPACE, "neigh", "replace", "127.0.0.1", "lladdr",
                                      SERVER_MAC, "dev", "enp0s4", "nud", "permanent"]])
        self.assertEqual(summary["peer"]["exit_status"], 0)
        self.assertIn("ntcp-lab echo: 0 connections", summary["peer"]["output"])

    def test_failures_are_reported(self):
        record, out = self.run_case("ntcp", {
            "members2-none": dict(exit=1, metrics=dict(errors=1)),
            "members4-rss": dict(metrics=dict(handed_off=100)),
            "members2-rules": dict(metrics=dict(steering=2)),
            "members4-none": dict(metrics=dict(handed_off=10)),
            "members4-auto": dict(metrics=dict(handoffs_dropped=3)),
            "members4-rules-isolate": dict(metrics=dict(handed_off=1600)),
            "per-address4": dict(metrics=dict(requests=0)),
            "members1-auto-64k": dict(metrics=dict(t0_tso=0)),
            "members4-none-64k": dict(metrics=dict(handed_off=600)),
            "members4-rss-64k": dict(metrics=dict(handed_off=100, segmentation_refused=7)),
            "members4-rules-64k": dict(metrics=dict(t3_segmented=0)),
            "members4-auto-64k": dict(exit=1, metrics=dict(errors=1, echoed_bytes=1599 * 65536))})
        self.assertFalse(record["passed"])
        problems = record["problems"]
        for expected in ("members2-none: dpdk_echo exited with status 1", "members2-none: 1 errors",
                         "members4-rss: handed off 100 packets for 1600 requests, above 2% under rss",
                         "members2-rules: METRIC steering=2 (rss), not 3 (rules)",
                         "members4-none: handed off 10 packets for 1600 requests, below half of (4-1)/4 under none",
                         "members4-auto: 3 handoffs dropped", "per-address4: no request completed",
                         "members1-auto-64k: worker 0's queue offers no TSO (t0_tso=0)",
                         "members4-none-64k: handed off 600 packets of 76800 received, below half of (4-1)/4",
                         "members4-rss-64k: 7 aggregates refused segmentation",
                         "members4-rules-64k: worker 3 completed 400 requests and segmented no aggregate",
                         "members4-auto-64k: dpdk_echo exited with status 1", "members4-auto-64k: 1 errors",
                         "members4-auto-64k: echoed 104792064 bytes for 1600 requests of 65536 octets"):
            self.assertTrue(any(p.startswith(expected) for p in problems), (expected, problems))
        self.assertFalse(any(p.startswith(("members4-rules-isolate", "members2-rss", "members2-auto",
                                           "members4-rss-64k: handed off")) for p in problems), problems)
        summary = json.loads((out / "ntcp-lab.json").read_text())
        self.assertEqual(summary["isolate"]["members4-rules-isolate"]["ratio"], 1.0)
        self.assertEqual(summary["problems"], [p for p in problems if p in summary["problems"]])

    def test_peer_checksum_errors_fail_only_the_tso_runs(self):
        record, out = self.run_case("ntcp", csum=1)
        self.assertFalse(record["passed"])
        self.assertEqual(record["problems"], [f"{name}: the peer counted 1 TcpInCsumErrors over the run"
                                              for name in TSO_NAMES])
        summary = json.loads((out / "ntcp-lab.json").read_text())
        self.assertEqual({r["name"]: r["peer"]["nstat"]["TcpInCsumErrors"] for r in summary["runs"]},
                         {name: 1 for name in NAMES})


    def test_capture_problems_fail_only_the_segment_runs(self):
        """A PSH mid-aggregate: recorded for the 64 KiB runs, failing the 16 KiB and 2000-octet ones."""
        for suffix, path in self.pcaps.items():
            size = {"-64k": 65536, "-16k": 16384, "-2000": 2000}[suffix]
            packets = test_capture.requests(size, 2)
            packets[0] = (packets[0][0], test_capture.frame(1, 1448, 0x18, ip_id=0))
            path.write_bytes(test_capture.pcap(packets))
        record, out = self.run_case("ntcp")
        self.assertFalse(record["passed"])
        self.assertEqual([p.split(" (e.g.")[0] for p in record["problems"]],
                         [f"{name}: capture: 1 segments with flags other than ACK alone before the last of their "
                          f"aggregate (PSH 1, FIN 0)" for name in SEGMENT_NAMES])
        summary = json.loads((out / "ntcp-lab.json").read_text())
        for name in TSO_NAMES:
            taken = summary["segmentation"][name]["capture"]
            self.assertEqual((taken["analysis"]["psh_not_last"], taken["fails"]), (1, name in SEGMENT_NAMES))
            if name not in SEGMENT_NAMES:
                self.assertEqual([p.split(" (e.g.")[0] for p in taken["problems"]],
                                 [f"{name}: capture: 1 segments with PSH before the last of their run"])

    def test_a_queue_without_psh_fails_every_tso_run_on_mlx5(self):
        record, out = self.run_case("ntcp", {name: dict(metrics=dict(t0_tso_psh=0)) for name in TSO_NAMES})
        self.assertFalse(record["passed"])
        self.assertEqual(record["problems"], [f"{name}: worker 0's queue on mlx5_pci takes no PSH in an aggregate "
                                              f"(t0_tso_psh=0)" for name in TSO_NAMES])

    def test_a_2000_octet_run_segmenting_too_few_fails(self):
        record, _ = self.run_case("ntcp", {"members1-auto-2000": dict(metrics=dict(segmented=1000))})
        self.assertEqual(record["problems"], ["members1-auto-2000: segmented 1000 aggregates for 1600 requests of "
                                              "2000 octets, not within 10% of one each"])

    def test_a_tcpdump_that_never_captures_is_recorded(self):
        """Recorded for every TSO run; it fails the segment runs."""
        record, out = self.run_case("ntcp", tcpdump="silent", seconds=dict(command=1))
        self.assertFalse(record["passed"])
        self.assertEqual([p.split(":")[0] for p in record["problems"]], SEGMENT_NAMES)
        self.assertTrue(all("tcpdump did not capture in 1 s" in p for p in record["problems"]), record["problems"])
        summary = json.loads((out / "ntcp-lab.json").read_text())
        for name in TSO_NAMES:
            taken = summary["segmentation"][name]["capture"]
            self.assertTrue(taken["errors"][0].startswith("tcpdump did not capture in 1 s (exit status None)"),
                            taken["errors"])
            self.assertEqual(taken["exit_status"], 0)
            self.assertEqual(taken["problems"][0], f"{name}: capture: {taken['errors'][0]}")

    def test_fixed_merging_offloads_fail_the_case(self):
        record, _ = self.run_case("ntcp", offloads=dict(OFFLOADS, **{"rx-gro-hw": "on [fixed]"}))
        self.assertFalse(record["passed"])
        self.assertIn("the client VF's ['rx-gro-hw'] are on and fixed", record["error"])
        self.assertEqual(self.logged("FAKE_LOG"), [])


class FakeEthtool:
    """A plugin Context's run() of `ethtool -k/-K` on `state` ({feature: state as -k prints it});
    `fail` names the -K value (on, off) that fails."""

    def __init__(self, tmp, state, fail=None, interface="enp0s4"):
        self.out, self.state, self.fail, self.client_interface = Path(tmp), dict(state), fail, interface
        self.config = dict(seconds=dict(command=5))
        self.ntcp_lab, self.calls = {}, []

    def client_argv(self, argv, cpus=None):
        return list(argv)

    def run(self, argv, name, seconds, env=None, check=False, stdout=None):
        self.calls.append(argv)
        assert argv[:1] == ["ethtool"] and argv[2] == self.client_interface, argv
        if argv[1] == "-k":
            Path(stdout).write_text("".join(f"{k}: {v}\n" for k, v in self.state.items()))
            return 0, ""
        if argv[4::2] == [self.fail] * len(argv[4::2]):
            raise RuntimeError(f"{name} failed (1)")
        for feature, value in zip(argv[3::2], argv[4::2]):
            self.state[feature] = value
        return 0, ""


class OffloadsTest(unittest.TestCase):
    """The client VF's merging offloads around the captures: off at prepare, recorded, restored once."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_off_and_restored(self):
        ctx = FakeEthtool(self.tmp, {"generic-receive-offload": "on", "large-receive-offload": "on",
                                     "rx-gro-hw": "off [fixed]"})
        GUEST.offloads_off(ctx)
        record = ctx.ntcp_lab["peer_offloads"]
        self.assertEqual(record["off"], ["generic-receive-offload", "large-receive-offload"])
        self.assertEqual(ctx.state, {"generic-receive-offload": "off", "large-receive-offload": "off",
                                     "rx-gro-hw": "off [fixed]"})
        self.assertFalse(any(state["on"] for state in record["after"].values()))
        GUEST.offloads_restore(ctx)
        self.assertEqual(ctx.state, {"generic-receive-offload": "on", "large-receive-offload": "on",
                                     "rx-gro-hw": "off [fixed]"})
        self.assertEqual(record["restored"], record["before"])
        calls = len(ctx.calls)
        GUEST.offloads_restore(ctx)  # once only
        self.assertEqual(len(ctx.calls), calls)
        self.assertEqual(ctx.calls[1], ["ethtool", "-K", "enp0s4", "generic-receive-offload", "off",
                                        "large-receive-offload", "off"])
        self.assertEqual(ctx.calls[3], ["ethtool", "-K", "enp0s4", "generic-receive-offload", "on",
                                        "large-receive-offload", "on"])

    def test_nothing_on_changes_nothing(self):
        ctx = FakeEthtool(self.tmp, {"generic-receive-offload": "off", "large-receive-offload": "off [fixed]"})
        GUEST.offloads_off(ctx)
        GUEST.offloads_restore(ctx)
        self.assertEqual([argv[1] for argv in ctx.calls], ["-k", "-k", "-k"])
        self.assertEqual(ctx.ntcp_lab["peer_offloads"]["off"], [])
        GUEST.offloads_restore(FakeEthtool(self.tmp, {}))  # no record: nothing to restore

    def test_a_failed_restore_is_retried_by_cleanup(self):
        ctx = FakeEthtool(self.tmp, {"generic-receive-offload": "on"}, fail="on")
        GUEST.offloads_off(ctx)
        with self.assertRaisesRegex(RuntimeError, "peer-offloads-restore failed"):
            GUEST.offloads_restore(ctx)
        self.assertIsNone(ctx.ntcp_lab["peer_offloads"]["restored"])
        ctx.fail = None
        GUEST.offloads_restore(ctx)
        self.assertEqual(ctx.state, {"generic-receive-offload": "on"})

    def test_refusals(self):
        for state, fail, message in (
                ({"large-receive-offload": "off"}, None, "lists no generic-receive-offload"),
                ({"generic-receive-offload": "on [fixed]"}, None, r"\['generic-receive-offload'\] are on and fixed"),
                ({"generic-receive-offload": "on"}, "off", "peer-offloads-off failed")):
            with self.subTest(message=message), self.assertRaisesRegex(RuntimeError, message):
                GUEST.offloads_off(FakeEthtool(self.tmp, state, fail))

    def test_an_offload_that_stays_on(self):
        ctx = FakeEthtool(self.tmp, {"generic-receive-offload": "on"})
        ctx.run = lambda argv, name, seconds, env=None, check=False, stdout=None: (
            Path(stdout).write_text("generic-receive-offload: on\n") if stdout else None, (0, ""))[1]
        with self.assertRaisesRegex(RuntimeError, r"\['generic-receive-offload'\] are still on"):
            GUEST.offloads_off(ctx)
        self.assertEqual(ctx.ntcp_lab["peer_offloads"]["off"], ["generic-receive-offload"])


if __name__ == "__main__":
    unittest.main()
