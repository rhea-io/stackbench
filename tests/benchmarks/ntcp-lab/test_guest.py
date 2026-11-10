"""ntcp-lab's guest side: the run matrix and its argument lists, every verdict rule (both
sides), the driver (its runs, a run it kills, SIGTERM, the refusal of two owners), the echo
peer on loopback, and whole cases through the guest's real case phase with a fake dpdk_echo
printing METRIC lines and a fake `ip` (a served case, its failures, the refusal)."""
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
from types import SimpleNamespace
import unittest

from selftest.support import CLIENT_MAC, SERVER_MAC, FakeGuest, case_spec, guest_root

import case
from harness import plan as planning, plugins
import stacks

HERE = Path(__file__).resolve().parent
GUEST = case.load_plugin(HERE / "guest.py")
import ntcp_lab_driver as driver  # noqa: E402  (next to guest.py)
import ntcp_lab_echo as echo  # noqa: E402
import ntcp_lab_runs as runs  # noqa: E402
import ntcp_lab_verdicts as verdicts  # noqa: E402

HOST = plugins.load("ntcp-lab")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2])}
PROGRAM = "/nix/store/v/bin/dpdk_echo"
DEVICE = "0000:00:03.0,dv_flow_en=1"
NAMES = ["members2-none", "members2-rss", "members2-rules", "members2-auto", "members4-none", "members4-rss",
         "members4-rules", "members4-auto", "members4-rules-isolate", "per-address4"]

# A fake dpdk_echo: checks the arguments every run shares, logs its argv to FAKE_LOG and
# prints what a working shared-address run prints (METRIC lines on stdout; STEERING, FLOW,
# RSS and MEMBER lines on stderr). auto chooses rules; none hands off (N-1)/N of the
# requests, rss and rules none, the isolated run a tenth. FAKE_RUNS ({run name: {metrics,
# exit}}) changes a run's metrics or exit status. It opens no socket.
FAKE_DPDK_ECHO = textwrap.dedent('''\
    import json, os, sys
    argv = sys.argv[1:]
    def values(flag):
        return [argv[i + 1] for i, a in enumerate(argv) if a == flag]
    with open(os.environ["FAKE_LOG"], "a") as log:
        log.write(json.dumps(argv) + "\\n")
    members, steering, ips, cpus = values("--members"), values("--steering"), values("--ip"), values("--cpu")
    isolate = "--isolate" in argv
    n = int(members[0]) if members else None
    if (values("--dev") != ["0000:00:03.0,dv_flow_en=1"] or values("--eal") != ["--in-memory"]
            or len(cpus) != (n or len(ips)) or values("--prefix") != ["24"] or isolate != bool(values("--neighbor"))):
        print("dpdk_echo: fake: bad argv", argv, file=sys.stderr)
        sys.exit(3)
    name = (f"members{n}-{steering[0]}" + ("-isolate" if isolate else "")) if n else f"per-address{len(ips)}"
    change = json.loads(os.environ.get("FAKE_RUNS", "{}")).get(name, {})
    requests = 1600
    metrics = dict(requests=requests, requests_per_second=160.0, errors=0, arp_sent=1, arp_received=1)
    print("EAL -a 0000:00:03.0,dv_flow_en=1 --lcores=0@0 --in-memory", file=sys.stderr)
    print("PORT 0 mac=52:54:00:51:00:01 queues=%d clock=None" % (n or len(ips)), file=sys.stderr)
    if n:
        code = dict(none=1, rss=2, rules=3, auto=3)[steering[0]]
        handed = requests * (n - 1) // n if code == 1 else requests // 10 if isolate else 0
        print("RSS key=40 octets algorithm=Default tcp=true ipv4=true fragments=true reta entries per queue "
              + str([512 // n] * n), file=sys.stderr)
        print(["", "STEERING none (requested): ntcp's key, software handoff",
               "STEERING rss: the device's key and table",
               "STEERING rules: tagged ports by rule, other flows by the device's key and table"][code],
              file=sys.stderr)
        if code == 3:
            for k in range(n):
                print(f"FLOW {ips[0]} tcp dst port {0xc000 | k:#06x}/0xc00{n - 1} -> queue {k}", file=sys.stderr)
        for k in range(n):
            print(f"MEMBER {k} connections=4 handed_off={handed // n} handoffs_received={handed // n} "
                  "handoffs_dropped=0", file=sys.stderr)
        metrics.update(handed_off=handed, handoffs_received=handed, handoffs_dropped=0, steering=code)
    else:
        for queue, ip in enumerate(ips):
            print(f"FLOW {ip} -> queue {queue}", file=sys.stderr)
    metrics.update(change.get("metrics", {}))
    for key, value in metrics.items():
        print(f"METRIC {key}={value}")
    sys.exit(change.get("exit", 0 if metrics["errors"] == 0 and metrics["requests"] != 0 else 1))
''')

# A fake `ip`: logs its argv to FAKE_IP_LOG and answers `-j link show dev D` with D's MAC.
FAKE_IP = textwrap.dedent(f'''\
    import json, os, sys
    argv = sys.argv[1:]
    with open(os.environ["FAKE_IP_LOG"], "a") as log:
        log.write(json.dumps(argv) + "\\n")
    if "link" in argv and "show" in argv:
        dev = argv[argv.index("dev") + 1]
        print(json.dumps([dict(ifname=dev, address=dict(enp0s3="{SERVER_MAC}", enp0s4="{CLIENT_MAC}")[dev])]))
''')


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
        self.assertEqual([(r["members"], r["steering"], r["isolate"]) for r in found],
                         [(n, s, False) for n in (2, 4) for s in ("none", "rss", "rules", "auto")]
                         + [(4, "rules", True), (None, None, False)])

    def test_shared_address_argv(self):
        found = {r["name"]: r for r in matrix()}
        self.assertEqual(found["members2-none"]["argv"],
                         [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", *self.COMMON,
                          "--cpu", "1", "--cpu", "2", "--members", "2", "--steering", "none"])
        self.assertEqual(found["members4-auto"]["argv"],
                         [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", *self.COMMON,
                          "--cpu", "1", "--cpu", "2", "--cpu", "3", "--cpu", "4", "--members", "4",
                          "--steering", "auto"])
        for run in found.values():
            if run["members"]:
                self.assertEqual((run["ips"], run["cpus"]), (["198.18.0.1"], list(range(1, run["members"] + 1))))
                self.assertEqual(run["argv"][-4:], ["--members", str(run["members"]), "--steering", run["steering"]])
            self.assertNotIn("--cpu", run["argv"][:run["argv"].index("--connections")])
            self.assertEqual(run["isolate"], "--isolate" in run["argv"])
            self.assertEqual(run["isolate"], "--neighbor" in run["argv"])

    def test_isolate_names_the_peer_as_neighbor(self):
        run = matrix()[8]
        self.assertEqual(run["argv"],
                         [PROGRAM, "--dev", DEVICE, "--eal", "--in-memory", "--ip", "198.18.0.1", *self.COMMON,
                          "--cpu", "1", "--cpu", "2", "--cpu", "3", "--cpu", "4", "--isolate",
                          "--neighbor", f"198.18.0.2={CLIENT_MAC}", "--members", "4", "--steering", "rules"])

    def test_per_address_mode(self):
        run = matrix(cpus=[0, 3, 5, 6, 7, 8])[9]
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
        with self.assertRaisesRegex(runs.RunError, "4 members need 5 server CPUs"):
            runs.member_cpus([0, 1, 2, 3], 4)
        # the guest's ntcp server CPUs leave a main lcore beside four members
        self.assertEqual(runs.member_cpus(stacks.roles("ntcp", 1)["server"], 4), [1, 2, 3, 4])


def run(name="members4-rss", members=4, steering="rss", isolate=False, exit_status=0, timed_out=False,
        code=..., **changes):
    """A run requesting `steering`; `code` (default: the requested one's, rules for auto) is its METRIC steering."""
    metrics = dict(requests=1600, errors=0)
    if members:
        metrics.update(handed_off=0, handoffs_received=0, handoffs_dropped=0,
                       steering=runs.STEERING_CODES.get(steering, 3) if code is ... else code)
    metrics.update(changes)
    metrics = {k: v for k, v in metrics.items() if v is not None}
    return dict(name=name, members=members, steering=steering, isolate=isolate, exit_status=exit_status,
                timed_out=timed_out, metrics=metrics, lines=verdicts.lines(""))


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

    def test_the_report(self):
        auto = dict(run("members2-auto", 2, "auto", code=2), lines=dict(verdicts.lines(""), STEERING=["S"]))
        reported = verdicts.report([run(), auto, run("members4-rules-isolate", 4, "rules", True, handed_off=400),
                                    run("per-address4", None, None)])
        self.assertEqual(reported["auto"], {"members2-auto": dict(steering=2, chosen="rss", lines=["S"])})
        self.assertEqual(reported["isolate"],
                         {"members4-rules-isolate": dict(handed_off=400, requests=1600, ratio=0.25)})


class DriverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def plan(self, owners, *commands, seconds=20):
        runs_ = [dict(name=f"r{i}", argv=["/bin/sh", "-c", command], stdout=str(self.tmp / f"r{i}.out"),
                      stderr=str(self.tmp / f"r{i}.err")) for i, command in enumerate(commands)]
        plan = dict(owners=owners, ready=str(self.tmp / "ready"), status=str(self.tmp / "status.json"),
                    seconds=seconds, kill_seconds=5, runs=runs_)
        (self.tmp / "plan.json").write_text(json.dumps(plan))
        return [sys.executable, "-B", str(HERE / "ntcp_lab_driver.py"), "--plan", str(self.tmp / "plan.json")]

    def status(self):
        return json.loads((self.tmp / "status.json").read_text())

    def test_two_owners_are_refused_before_the_marker(self):
        result = subprocess.run(self.plan(2, "echo ran > " + str(self.tmp / "ran")), capture_output=True, text=True,
                                timeout=30)
        self.assertEqual(result.returncode, driver.REFUSED)
        self.assertIn("ntcp-lab runs exactly one network owner", result.stderr)
        self.assertIn("2 owners", result.stderr)
        for name in ("ready", "status.json", "ran", "r0.out"):
            self.assertFalse((self.tmp / name).exists(), name)

    def test_every_run_in_order(self):
        argv = self.plan(1, "echo one; echo e1 >&2", "echo two; exit 3", "sleep 10", seconds=1)
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.tmp / "ready").is_file())
        self.assertEqual([(r["name"], r["exit_status"], r["timed_out"]) for r in self.status()],
                         [("r0", 0, False), ("r1", 3, False), ("r2", -signal.SIGKILL, True)])
        self.assertEqual(((self.tmp / "r0.out").read_text(), (self.tmp / "r0.err").read_text()), ("one\n", "e1\n"))
        self.assertEqual((self.tmp / "r1.out").read_text(), "two\n")
        self.assertLess(self.status()[2]["seconds"], 8)

    def test_sigterm_ends_the_running_run_and_the_matrix(self):
        proc = subprocess.Popen(self.plan(1, "exec sleep 30", "echo never"), stdout=subprocess.PIPE, text=True)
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

    def test_the_per_address_run_s_connections_at_once(self):
        """The per-address run's Networks each open --connections, all open at once, each Network from
        its own address: 4 x 4 closed-loop connections from four source addresses, the 16 every run opens."""
        config = HOST.guest_config(CASES["ntcp-1"], {})
        words = runs.matrix(PROGRAM, "0000:00:03.0", "198.18.0.1", "198.18.0.2", 24, 7070, CLIENT_MAC, list(range(9)),
                            config["duration"], config["connections"])[-1]["argv"]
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
        self.variant = self.tmp / "variant"
        (self.variant / "bin").mkdir(parents=True)
        (self.variant / "bin/dpdk_echo").write_text(f"#!{sys.executable}\n" + FAKE_DPDK_ECHO)
        tools = self.tmp / "tools"
        tools.mkdir()
        (tools / "ip").write_text(f"#!{sys.executable}\n" + FAKE_IP)
        for path in (self.root / "bin/ntcp-lab-python", self.variant / "bin/dpdk_echo", tools / "ip"):
            path.chmod(0o755)
        self.tools = tools

    def run_case(self, name, fake_runs=None):
        host_case = CASES[name]
        out = self.tmp / name
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[host_case.stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        config = HOST.guest_config(host_case, {})
        config["seconds"].update(run=20, kill=5, matrix=90)
        spec = case_spec(host_case.stack, host_case.owners, kind=host_case.kind, variant=host_case.variant.name,
                         ports=[free_port()], config=config,
                         budget=dict(asdict(HOST.budget(host_case)), ready=20, client=90, refuse=20),
                         paths=dict(variant=str(self.variant), roots=dict(guest=str(self.root))))
        spec["case"].update(name=name)
        self.logs = dict(FAKE_LOG=out / "dpdk_echo.log", FAKE_IP_LOG=out / "ip.log")
        fake = dict({k: str(v) for k, v in self.logs.items()}, FAKE_RUNS=json.dumps(fake_runs or {}),
                    PATH=f"{self.tools}{os.pathsep}{os.environ.get('PATH', '')}")
        saved = {k: os.environ.get(k) for k in fake}
        os.environ.update(fake)
        try:
            runner = case.CaseRunner(spec, system, case.load_plugin(HERE / "guest.py"), out)
            return runner.run_case(180), out / "case"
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
        record, out = self.run_case("ntcp-1")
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
        rules = summary["runs"][2]
        self.assertEqual(rules["lines"]["STEERING"], [
            "STEERING rules: tagged ports by rule, other flows by the device's key and table"])
        self.assertEqual(len(rules["lines"]["FLOW"]), 2)
        self.assertEqual(len(rules["lines"]["RSS"]), 1)
        self.assertEqual(len(rules["lines"]["MEMBER"]), 2)
        self.assertEqual({k: v["chosen"] for k, v in summary["auto"].items()},
                         {"members2-auto": "rules", "members4-auto": "rules"})
        self.assertEqual(summary["isolate"], {"members4-rules-isolate": dict(handed_off=160, requests=1600,
                                                                             ratio=0.1)})
        self.assertEqual(record["fields"]["auto_steering"], {"members2-auto": "rules", "members4-auto": "rules"})
        isolated = summary["runs"][8]["argv"]
        self.assertEqual(isolated[isolated.index("--neighbor") + 1], f"{case_spec()['network']['client']}={CLIENT_MAC}")
        self.assertEqual(summary["runs"][9]["ips"][0], "127.0.0.1")
        # the peer's neighbor entry for the server address on the client VF
        neighbors = [argv for argv in self.logged("FAKE_IP_LOG") if "neigh" in argv]
        self.assertEqual(neighbors, [["-n", case.CLIENT_NAMESPACE, "neigh", "replace", "127.0.0.1", "lladdr",
                                      SERVER_MAC, "dev", "enp0s4", "nud", "permanent"]])
        self.assertEqual(summary["peer"]["exit_status"], 0)
        self.assertIn("ntcp-lab echo: 0 connections", summary["peer"]["output"])

    def test_failures_are_reported(self):
        record, out = self.run_case("ntcp-1", {
            "members2-none": dict(exit=1, metrics=dict(errors=1)),
            "members4-rss": dict(metrics=dict(handed_off=100)),
            "members2-rules": dict(metrics=dict(steering=2)),
            "members4-none": dict(metrics=dict(handed_off=10)),
            "members4-auto": dict(metrics=dict(handoffs_dropped=3)),
            "members4-rules-isolate": dict(metrics=dict(handed_off=1600)),
            "per-address4": dict(metrics=dict(requests=0))})
        self.assertFalse(record["passed"])
        problems = record["problems"]
        for expected in ("members2-none: dpdk_echo exited with status 1", "members2-none: 1 errors",
                         "members4-rss: handed off 100 packets for 1600 requests, above 2% under rss",
                         "members2-rules: METRIC steering=2 (rss), not 3 (rules)",
                         "members4-none: handed off 10 packets for 1600 requests, below half of (4-1)/4 under none",
                         "members4-auto: 3 handoffs dropped", "per-address4: no request completed"):
            self.assertTrue(any(p.startswith(expected) for p in problems), (expected, problems))
        self.assertFalse(any(p.startswith(("members4-rules-isolate", "members2-rss", "members2-auto"))
                             for p in problems), problems)
        summary = json.loads((out / "ntcp-lab.json").read_text())
        self.assertEqual(summary["isolate"]["members4-rules-isolate"]["ratio"], 1.0)
        self.assertEqual(summary["problems"], [p for p in problems if p in summary["problems"]])

    def test_two_owners_are_refused_by_the_server(self):
        record, out = self.run_case("ntcp-2")
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, driver.REFUSED))
        self.assertIn("ntcp-lab runs exactly one network owner", record["diagnostic"])
        self.assertEqual(self.logged("FAKE_LOG"), [])
        refusal = json.loads((out / "ntcp-lab.json").read_text())["refusal"]
        self.assertEqual(refusal["problems"], [])
        # a diagnostic without the rule fails the refusal
        ctx = SimpleNamespace(out=self.tmp, ntcp_lab={})
        self.assertEqual(GUEST.refusal(ctx, dict(record, diagnostic="Segmentation fault")),
                         ["no 'ntcp-lab runs exactly one network owner' in the server's output"])


if __name__ == "__main__":
    unittest.main()
