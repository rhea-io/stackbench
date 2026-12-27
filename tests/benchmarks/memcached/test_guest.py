"""memcached's guest side: the client's text and binary protocol against a fake memcached (the gate,
a wrong answer, an idle owner, stock memcached, the preload), the verdicts, the measurement's preload
and Xylem workloads, and whole cases through the guest's real case phase with the fake memcached (a
gate, Nagle on, a refusal, a measurement with a fake Xylem, stock)."""
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from selftest import profile_toml
from selftest.support import FakeGuest, case_spec, guest_root

import case
import load
from harness import plan as planning, plugins
import stacks

HERE = Path(__file__).resolve().parent
GUEST = case.load_plugin(HERE / "guest.py")
guest_module = SimpleNamespace(**type(GUEST).server.__globals__)
import memcached_client as client  # noqa: E402  (next to guest.py)

HOST = plugins.load("memcached")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2, 4], everything=True)}

# A fake memcached: `-U 0 -l H -p P -t N -m M [-u root]`, N owners serving the accepted connections
# in turn (stats conns names them, stats owners counts them), each connection's protocol fixed by its first byte, the text
# and binary commands the gate sends answered as memcached does; FAKE_WRONG: a wrong value for
# gate:text:00042; FAKE_NAGLE: stats settings reports tcp_nodelay no; FAKE_ONE_OWNER: refuses more
# than one owner as memcached reports the stack executor's refusal; FAKE_STOCK: upstream memcached's
# stats, N threads but no owner in stats conns, no stats owners and no tcp_nodelay setting; exit 0 on
# SIGTERM.
FAKE_MEMCACHED = textwrap.dedent(f'''\
    import os, signal, socket, struct, sys, threading
    sys.path.insert(0, {str(HERE)!r})
    import memcached_client as mc
    args = sys.argv[1:]
    option = lambda name: args[args.index(name) + 1]
    owners, port, memory = int(option("-t")), int(option("-p")), int(option("-m"))
    if os.environ.get("FAKE_ONE_OWNER") and owners != 1:
        print("Can't create workers: Invalid argument", file=sys.stderr, flush=True)
        sys.exit(1)
    items, conns, lock = {{}}, {{}}, threading.Lock()
    accepted = [0] * owners
    stock = bool(os.environ.get("FAKE_STOCK"))
    settings = dict(tcp_nodelay="no" if os.environ.get("FAKE_NAGLE") else "yes", udpport=option("-U"),
                    tcpport=str(port), num_threads=str(owners), maxbytes=str(memory << 20),
                    binding_protocol="auto-negotiate")
    if stock:
        del settings["tcp_nodelay"]

    def counter(key, delta, up):
        flags, data = items[key]
        if not data.isdigit():
            return None
        number = (int(data) + delta) % (1 << 64) if up else max(0, int(data) - delta)
        items[key] = (flags, b"%d" % number)
        return number

    def stats(which, owner):
        if stock and which == b"owners":
            return b"ERROR\\r\\n"
        if stock and which == b"conns":
            found = {{"3:addr": f"tcp:127.0.0.1:{{port}}", "3:state": "conn_listening"}}
            for fd, (address, _) in conns.items():
                found.update({{f"{{fd}}:addr": address, f"{{fd}}:state": "conn_parse_cmd"}})
        elif which == b"settings":
            found = settings
        elif which == b"owners":
            found = dict(self=str(owner), **{{f"{{o}}:accepted": str(n) for o, n in enumerate(accepted)}})
        elif which == b"conns":
            found = {{}}
            for o in range(owners):
                found.update({{f"{{o}}:3:addr": f"tcp:127.0.0.1:{{port}}", f"{{o}}:3:state": "conn_listening",
                               f"{{o}}:3:owner": str(o)}})
            for fd, (address, o) in conns.items():
                found.update({{f"{{o}}:{{fd}}:addr": address, f"{{o}}:{{fd}}:state": "conn_parse_cmd",
                               f"{{o}}:{{fd}}:owner": str(o)}})
        else:
            found = dict(curr_items=str(len(items)), evictions="0", threads=str(owners))
        return b"".join(b"STAT %s %s\\r\\n" % (k.encode(), v.encode()) for k, v in found.items()) + b"END\\r\\n"

    def text(c):
        words = c.line().split(b" ")
        command = words[0]
        with lock:
            if command == b"version":
                return b"VERSION 1.6.39\\r\\n"
            if command == b"stats":
                return stats(words[1] if len(words) > 1 else b"", c.owner)
            if command in (b"set", b"add", b"replace"):
                data = c.exact(int(words[4]) + 2)[:-2]
                if (command == b"add") == (words[1] in items) and command != b"set":
                    return b"NOT_STORED\\r\\n"
                items[words[1]] = (int(words[2]), data)
                return b"STORED\\r\\n"
            if command == b"get":
                out = b""
                for key in words[1:]:
                    if key in items:
                        flags, data = items[key]
                        if os.environ.get("FAKE_WRONG") and key == b"gate:text:00042":
                            data = b"wrong"
                        out += b"VALUE %s %d %d\\r\\n%s\\r\\n" % (key, flags, len(data), data)
                return out + b"END\\r\\n"
            if command == b"delete":
                return b"DELETED\\r\\n" if items.pop(words[1], None) else b"NOT_FOUND\\r\\n"
            if command in (b"incr", b"decr"):
                if words[1] not in items:
                    return b"NOT_FOUND\\r\\n"
                number = counter(words[1], int(words[2]), command == b"incr")
                return mc.NON_NUMERIC + b"\\r\\n" if number is None else b"%d\\r\\n" % number
        return b"ERROR\\r\\n"

    def reply(opcode, status=0, key=b"", extras=b"", value=b""):
        return mc.HEADER.pack(mc.RESPONSE, opcode, len(key), len(extras), 0, status,
                              len(key) + len(extras) + len(value), 0, 0) + extras + key + value

    def binary(c):
        _, opcode, keylen, extlen, _, _, size, _, _ = mc.HEADER.unpack(c.exact(mc.HEADER.size))
        body = c.exact(size)
        extras, key, value = body[:extlen], body[extlen:extlen + keylen], body[extlen + keylen:]
        with lock:
            if opcode == mc.NOOP:
                return reply(opcode)
            if opcode in (mc.GET, mc.GETKQ):
                if key not in items:
                    return b"" if opcode == mc.GETKQ else reply(opcode, mc.KEY_ENOENT, value=b"Not found")
                flags, data = items[key]
                return reply(opcode, key=key if opcode == mc.GETKQ else b"", extras=struct.pack("!I", flags),
                             value=data)
            if opcode in (mc.SET, mc.ADD, mc.REPLACE):
                if opcode == mc.ADD and key in items:
                    return reply(opcode, mc.KEY_EEXISTS)
                if opcode == mc.REPLACE and key not in items:
                    return reply(opcode, mc.KEY_ENOENT)
                items[key] = (struct.unpack("!I", extras[:4])[0], value)
                return reply(opcode)
            if opcode == mc.DELETE:
                return reply(opcode, 0 if items.pop(key, None) else mc.KEY_ENOENT)
            if opcode in (mc.INCREMENT, mc.DECREMENT):
                delta, initial, expiration = struct.unpack("!QQI", extras)
                if key not in items:
                    if expiration == mc.NO_CREATE:
                        return reply(opcode, mc.KEY_ENOENT)
                    items[key] = (0, b"%d" % initial)
                    return reply(opcode, value=struct.pack("!Q", initial))
                number = counter(key, delta, opcode == mc.INCREMENT)
                if number is None:
                    return reply(opcode, mc.DELTA_BADVAL)
                return reply(opcode, value=struct.pack("!Q", number))
        return reply(opcode, 0x81)

    def serve(sock, owner):
        c = mc.Connection.__new__(mc.Connection)
        c.sock, c.buffer, c.owner = sock, bytearray(), owner
        address = "tcp:%s:%d" % sock.getpeername()[:2]
        with lock:
            conns[sock.fileno()] = (address, owner)
        try:
            c.fill()
            handle = binary if c.buffer[0] == mc.REQUEST else text
            while True:
                sock.sendall(handle(c))
        except (mc.ProtocolError, OSError):
            pass
        finally:
            with lock:
                conns.pop(sock.fileno(), None)
            sock.close()

    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    listener = socket.create_server((option("-l"), port))
    count = 0
    while True:
        sock, _ = listener.accept()
        with lock:
            accepted[count % owners] += 1
        threading.Thread(target=serve, args=(sock, count % owners), daemon=True).start()
        count += 1
''')

SEND_LAG = dict(sample_count=10, mean_us=3.0, p99_us=9.0, max_us=12.0, late_threshold_us=100.0)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def xylem_result(profile, throughput=100.0):
    group = profile["traffic_groups"][0]
    return {"experiment": dict(actual_load_loop_start_unix_us=1700000000000000,
                               actual_load_loop_end_unix_us=1700000030000000),
            "verdict": "pass", "validity": [], "thresholds": [],
            "global": dict(throughput_rps=throughput, latency=dict(p50_us=1, p99_us=2, p999_us=3, mean_us=2),
                           send_lag=SEND_LAG,
                           requests=dict(sent=10, completed=10, errors=0, timed_out=0, failed=0, late_sends=0,
                                         unsent=0, unsent_capped=False)),
            "traffic_groups": [dict(name=group["name"],
                                    dispatch=group["traffic_policy"].get("dispatch", "connection"))],
            "worker_threads": [{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                "window_run_ns": 0, "window_wait_ns": 0}
                               for g in profile["traffic_groups"] for t in g["threads"]]}


class FakeMemcached:
    def __init__(self, tmp, owners, env=None):
        self.port = free_port()
        script = Path(tmp) / "memcached.py"
        script.write_text(FAKE_MEMCACHED)
        self.proc = subprocess.Popen([sys.executable, str(script), "-U", "0", "-l", "127.0.0.1", "-p",
                                      str(self.port), "-t", str(owners), "-m", "64"],
                                     env={**os.environ, **(env or {})})
        end = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                if time.monotonic() > end:
                    raise

    def stop(self):
        self.proc.kill()
        self.proc.wait()


class ValuesTest(unittest.TestCase):
    def test_sizes_and_values(self):
        sizes = {client.size(i, g) for i in range(4096) for g in range(8)}
        self.assertEqual(min(sizes), 0)
        self.assertLessEqual(set(client.LARGE), sizes)
        self.assertEqual(max(sizes), 1000000)
        self.assertEqual(len(client.value(255, 0)), client.LARGE[0])
        self.assertEqual(client.value(5, 0), client.value(5, 0))
        self.assertNotEqual(client.value(5, 0), client.value(5, 2))
        self.assertTrue(any(b"\r\n" in client.value(i, 0) for i in range(100)))
        self.assertEqual(client.key(client.TEXT_PREFIX, 42), b"gate:text:00042")

    def test_encodings(self):
        self.assertEqual(client.store(b"set", b"k", 7, b"v\r\n"), b"set k 7 0 3\r\nv\r\n\r\n")
        request = client.bin_counter(client.INCREMENT, b"k", 5, 10, client.NO_CREATE)
        self.assertEqual(request[:2], b"\x80\x05")
        self.assertEqual(client.HEADER.unpack(request[:24])[2:4], (1, 20))
        self.assertEqual(len(request), 24 + 20 + 1)


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def server(self, owners, env=None):
        fake = FakeMemcached(self.tmp, owners, env)
        self.addCleanup(fake.stop)
        return fake.port

    def test_a_good_server(self):
        port = self.server(4)
        result = client.gate("127.0.0.1", port, 4, 300, 5)
        self.assertEqual(result["problems"], [])
        self.assertEqual(sorted(result["per_owner"]), ["0", "1", "2", "3"])
        self.assertEqual(result["connections"], dict(text=8, binary=8))
        phases = result["phases"]
        self.assertEqual(sorted(phases), sorted(PHASES))
        self.assertEqual((phases["set"]["requests"], phases["binary-get"]["requests"]), (300, 300))
        self.assertEqual(phases["counters"]["requests"], 12 * client.COUNTERS)
        self.assertEqual(phases["delete"]["requests"], 43)
        self.assertTrue(all(entry["mismatches"] == 0 for entry in phases.values()))
        self.assertEqual(result["settings"]["tcp_nodelay"], "yes")
        self.assertEqual(result["stats"]["curr_items"], "0")
        preload = client.preload("127.0.0.1", port, 3000, 64, 5, client.load_key)
        self.assertEqual((preload["inserted"], preload["problems"]), (3000, []))
        # a second preload finds every key: add does not store
        again = client.preload("127.0.0.1", port, 10, 64, 5, client.load_key)
        self.assertIn("answered b'NOT_STORED'", again["problems"][0])

    def test_a_wrong_answer(self):
        result = client.gate("127.0.0.1", self.server(2, dict(FAKE_WRONG="1")), 2, 100, 5)
        self.assertTrue(result["problems"][0].startswith("get: get gate:text:00042 answered [(b'gate:text:00042'"),
                        result["problems"])
        self.assertGreater(result["phases"]["get"]["mismatches"], 0)

    def test_an_owner_serving_nothing(self):
        result = client.gate("127.0.0.1", self.server(2), 3, 100, 5)
        self.assertEqual(result["problems"][:2],
                         [f"owners [2] served none of {client.MAX_CONNECTIONS} version connections",
                          f"owners [2] served none of {client.MAX_CONNECTIONS} noop connections"])

    def test_a_stock_server(self):
        port = self.server(2, dict(FAKE_STOCK="1"))
        result = client.gate("127.0.0.1", port, 2, 300, 5, stock=True)
        self.assertEqual((result["problems"], result["stock"], result["per_owner"]), ([], True, None))
        self.assertEqual(result["connections"], dict(text=client.MIN_CONNECTIONS, binary=client.MIN_CONNECTIONS))
        self.assertEqual(sorted(result["phases"]), sorted(PHASES))
        self.assertTrue(all(entry["mismatches"] == 0 for entry in result["phases"].values()))
        self.assertNotIn("tcp_nodelay", result["settings"])
        self.assertEqual((result["stats"]["curr_items"], result["stats"]["threads"]), ("0", "2"))
        # a port's gate finds no owner in stock memcached's stats conns
        result = client.gate("127.0.0.1", port, 2, 10, 5)
        self.assertTrue(result["problems"][0].startswith(
            f"stats conns names no owner of {client.MAX_CONNECTIONS} version connections, e.g. ['tcp:127.0.0.1:"),
            result["problems"])
        self.assertEqual(result["problems"][1],
                         f"owners [0, 1] served none of {client.MAX_CONNECTIONS} version connections")
        with self.assertRaisesRegex(client.ProtocolError, "stats owners answered"):
            connection = client.Connection("127.0.0.1", port, 5)
            self.addCleanup(connection.close)
            client.owners(connection)

    def test_no_server(self):
        result = client.gate("127.0.0.1", free_port(), 1, 100, 1)
        self.assertEqual(len(result["problems"]), 1)
        self.assertIn("ConnectionRefusedError", result["problems"][0])
        self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(free_port()), "--timeout", "1"]),
                         1)


PHASES = ["set", "get", "multi-get", "miss", "add", "add-get", "replace", "replace-get", "delete", "delete-again",
          "get-after-delete", "counters"]
PHASES += [f"binary-{phase}" for phase in PHASES] + ["cross", "delete-all"]
SETTINGS = dict(tcp_nodelay="yes", udpport="0", tcpport="11211", num_threads="2", maxbytes=str(1024 << 20))


class VerdictTest(unittest.TestCase):
    def test_gate(self):
        good = dict(keys=10, owners=2, per_owner={"0": dict(requests=3), "1": dict(requests=1)},
                    phases=dict(get=dict(requests=1, mismatches=0)), settings=SETTINGS, problems=[])
        problems = lambda gate, keys=10: guest_module.gate_problems(gate, 2, keys, 11211, 1024)  # noqa: E731
        self.assertEqual(problems(good), [])
        self.assertEqual(problems(None), ["no gate record"])
        self.assertEqual(problems(good, 11), ["the gate ran 10 keys on 2 owners, not 11 on 2"])
        idle = dict(good, per_owner={"0": dict(requests=3), "1": dict(requests=0), "None": dict(requests=2)})
        self.assertEqual(problems(idle), ["owners [0] answered gate requests, not all of 2"])
        self.assertEqual(problems(dict(good, problems=["x"])), ["x"])
        self.assertEqual(problems(dict(good, phases={})), ["the gate ran no phase"])
        self.assertEqual(problems(dict(good, settings=dict(SETTINGS, tcp_nodelay="no"))),
                         ["stats settings reports tcp_nodelay 'no', not 'yes'"])
        self.assertEqual(problems(dict(good, settings=dict(SETTINGS, udpport="11211", num_threads="1"))),
                         ["stats settings reports udpport '11211', not '0'",
                          "stats settings reports num_threads '1', not '2'"])
        self.assertEqual(problems(dict(good, settings=None)), ["no stats settings"])
        # stock: no owner named, no tcp_nodelay setting
        stock = dict(good, per_owner=None, settings={k: v for k, v in SETTINGS.items() if k != "tcp_nodelay"})
        problems = lambda gate: guest_module.gate_problems(gate, 2, 10, 11211, 1024, stock=True)  # noqa: E731
        self.assertEqual(problems(stock), [])
        self.assertEqual(problems(dict(stock, settings=dict(stock["settings"], num_threads="1"))),
                         ["stats settings reports num_threads '1', not '2'"])
        self.assertEqual(problems(dict(stock, owners=1)), ["the gate ran 10 keys on 1 owners, not 10 on 2"])
        self.assertEqual(problems(dict(stock, phases={})), ["the gate ran no phase"])
        self.assertEqual(guest_module.gate_problems(stock, 2, 10, 11211, 1024),
                         ["stats settings reports tcp_nodelay None, not 'yes'"])

    def test_preload(self):
        self.assertEqual(guest_module.preload_problems(dict(inserted=5, problems=[]), 5), [])
        self.assertEqual(guest_module.preload_problems(dict(inserted=4, problems=[]), 5),
                         ["the preload inserted 4 of 5 keys"])
        self.assertEqual(guest_module.preload_problems(None, 5), ["no preload record"])

    def test_refusal(self):
        refused = dict(exit_status=1, served=False, diagnostic="x\nCan't create workers: Invalid argument\n")
        self.assertEqual(guest_module.refusal_problems(refused, 2), [])
        self.assertEqual(len(guest_module.refusal_problems(dict(refused, exit_status=None, served=True,
                                                                diagnostic="ready"), 2)), 3)
        self.assertEqual(guest_module.refusal_problems(dict(refused, exit_status=0), 2),
                         ["memcached exited with status 0 with 2 owners"])

    def test_workloads(self):
        found = guest_module.workloads(1000, 64)
        self.assertEqual([w.name for w in found], list(HOST.load_workloads))
        text = load.profile("memcached", "198.18.0.1:11211", found[0], [9], 1, "closed-loop", None, 30, "/o.json")
        group = profile_toml.loads(text)["traffic_groups"][0]
        self.assertEqual(group["protocol"], "memcached-ascii")
        self.assertEqual(group["protocol_config"], dict(
            keys=dict(strategy="random", max=1000, value_size=64, prefix="key:"),
            operations=dict(strategy="weighted", commands=[dict(name="get", weight=0.95),
                                                           dict(name="set", weight=0.05)])))
        self.assertEqual((found[1].fields, found[1].config["operations"]["commands"][1]["weight"]),
                         (dict(get=0.5, set=0.5, value_size=64), 0.5))
        # the preload writes the keys Xylem reads
        self.assertEqual(client.load_key(999), b"key:999")


class MeasureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.points, self.windows, self.profiles, self.problems = [], [], [], []
        host_case = replace(CASES["linux-4"], measure=True)
        self.ctx = SimpleNamespace(work=self.tmp, out=self.tmp, paths={"roots": dict(guest=str(self.tmp),
                                                                                        load=str(self.tmp))},
                                   cpus={"peer": [9, 10, 11, 12]}, server_address="198.18.0.1",
                                   case=dict(owners=4), config=HOST.guest_config(host_case, {}),
                                   client_argv=lambda argv, cpus=None: argv, measure_results=self.results,
                                   record_measure_window=lambda name, start, end: self.windows.append(name),
                                   load_hook=None, memcached={})
        self.preload = dict(keys=100000, inserted=100000, problems=[])
        # the server's connections accepted per owner; per measured run (its window) the connections each
        # owner accepts (default: in turn from owner 0), and the owner each stats owners query lands on
        self.counts, self.queries = [0] * 4, []
        self.accepted = lambda window, concurrency: [concurrency // 4 + (o < concurrency % 4) for o in range(4)]
        self.query_owner = lambda query: query % 4
        self.owners_failure = None

    def results(self, **fields):
        self.points[:] = fields["points"]
        self.problems = fields.get("problems", [])

    def owners(self, argv, name, seconds, stdout):
        """memcached_client.py owners: stats owners on a connection of its own, accepted first."""
        self.queries.append((argv, name, seconds))
        owner = self.query_owner(len(self.queries) - 1)
        self.counts[owner] += 1
        if self.owners_failure is not None and self.owners_failure(name):
            return 1, "owners: ConnectionRefusedError: [Errno 111] Connection refused"
        Path(stdout).write_text(json.dumps({"self": owner, "owners": [dict(accepted=n) for n in self.counts]}))
        return 0, ""

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        if name == "preload":
            self.preload_argv = argv
            Path(argv[argv.index("--out") + 1], "preload.json").write_text(json.dumps(self.preload))
            return (1 if self.preload["problems"] else 0), "preload: problem"
        if "-owners-" in name:
            return self.owners(argv, name, seconds, stdout)
        profile = profile_toml.loads(Path(argv[-1]).read_text())
        self.profiles.append(profile)
        Path(profile["output"]["file"]).write_text(json.dumps(xylem_result(profile, 100.0 + len(self.profiles))))
        if name.endswith("-window"):
            group = profile["traffic_groups"][0]
            window = name.removesuffix("-window")
            for owner, count in enumerate(self.accepted(window, len(group["threads"]) * group["connections_per_thread"])):
                self.counts[owner] += count
        return 0, ""

    def run_measure(self):
        with patch.object(GUEST, "bounded", side_effect=self.bounded), \
                patch.object(load, "bounded", side_effect=self.bounded):
            return GUEST.measure(self.ctx)

    def test_preload_then_sweep(self):
        self.assertEqual(self.run_measure(), [])
        argv = self.preload_argv
        self.assertEqual([argv[argv.index(flag) + 1] for flag in ("--port", "--keys", "--value-size")],
                         ["11211", "100000", "64"])
        self.assertEqual(len(self.points), 10)
        self.assertEqual(len(self.profiles), 20)
        self.assertEqual([p["get"] for p in self.points], [0.95] * 5 + [0.5] * 5)
        self.assertEqual(self.windows[0], "get95-closed-loop-1")
        for profile in self.profiles:
            group = profile["traffic_groups"][0]
            self.assertEqual((group["protocol"], group["target"]), ("memcached-ascii", "198.18.0.1:11211"))
            self.assertEqual(group["protocol_config"]["keys"]["max"], 100000)
        self.assertEqual(self.ctx.memcached["preload"], self.preload)
        # each window placed by its connections per owner, from stats owners before and after its run
        self.assertEqual([p["placement"] for p in self.points[:5]], ["1-0-0-0", "2-2-2-2", "8-8-8-8", "32-32-32-32",
                                                                     "8-8-8-8"])
        self.assertEqual([name for _, name, _ in self.queries[:2]], ["get95-closed-loop-1-owners-beginning",
                                                                     "get95-closed-loop-1-owners-end"])
        argv, _, seconds = self.queries[0]
        self.assertEqual((argv[argv.index("--host") - 1], argv[argv.index("--port") + 1],
                          argv[argv.index("--timeout") + 1], seconds),
                         ("owners", "11211", str(self.ctx.config["seconds"]["request"]),
                          self.ctx.config["seconds"]["request"] + guest_module.OWNERS_GRACE_SECONDS))
        stats = self.points[0]["owner_stats"]
        # the end's query landed on owner 1: its own connection is not the run's
        self.assertEqual((stats["owners"], stats["query_owner"], stats["accepted"], stats["flags"]),
                         ({"0": dict(accepted=1), "1": dict(accepted=0), "2": dict(accepted=0),
                           "3": dict(accepted=0)}, 1, 1, []))

    def test_repetitions_are_grouped_by_their_connections_per_owner(self):
        # c=8: r1 and r3 on owners 3-2-2-1, r2 on 2-2-2-2; whichever owner the queries land on
        def accepted(window, concurrency):
            if "-closed-loop-8-" in window:
                return [2, 2, 2, 2] if window.endswith("-r2") else [1, 3, 2, 2]
            return [concurrency // 4 + (o < concurrency % 4) for o in range(4)]
        self.accepted, self.query_owner = accepted, lambda query: (query * 7) % 4
        self.ctx.config["measure"] = load.settings(3)
        self.assertEqual(self.run_measure(), [])
        eight = [p for p in self.points if p["window"].startswith("get95-closed-loop-8-")]
        self.assertEqual([p["placement"] for p in eight], ["3-2-2-1", "2-2-2-2", "3-2-2-1"])
        self.assertEqual(eight[0]["owner_stats"]["placement"]["accepted"], {"0": 1, "1": 3, "2": 2, "3": 2})
        self.assertTrue(all(p["owner_stats"]["flags"] == [] for p in self.points))

    def test_a_failed_query_fails_its_point_and_stops_the_sweep(self):
        self.owners_failure = lambda name: name == "get95-closed-loop-8-owners-end"
        problems = self.run_measure()
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith("get95-closed-loop-8: stats owners at the window's end exited with "
                                               "status 1: owners: ConnectionRefusedError"), problems)
        point = self.points[-1]
        self.assertEqual((point["window"], point["valid"], point["placement"] if "placement" in point else None,
                          point["owner_stats"]["owners"]), ("get95-closed-loop-8", False, None, None))

    def test_another_owner_count_or_a_count_that_went_back_is_a_problem(self):
        hook = guest_module.StatsOwners(lambda: ["owners"], 5)
        old = dict(self=0, owners=[dict(accepted=5), dict(accepted=5)])
        for new, problem in ((dict(self=1, owners=[dict(accepted=6), dict(accepted=4)]),
                              "stats owners: owner 1's accepted went back by 2"),
                             (dict(self=0, owners=[dict(accepted=6)] * 3),
                              "stats owners lists 2 owners at the window's beginning, 3 at its end")):
            with self.subTest(problem=problem), patch.object(hook, "query", return_value=(new, None)):
                fields, problems = hook.end(self.ctx, "w", (old, None))
                self.assertEqual((problems, fields["unknown"] is not None), ([problem], True))
                self.assertEqual(hook.complete(fields, dict(concurrency=1))[1], {})

    def test_stock_sweeps_without_stats_owners(self):
        self.ctx.config = HOST.guest_config(replace(CASES["stock-4"], measure=True), {})
        self.assertEqual(self.run_measure(), [])
        self.assertEqual((len(self.points), len(self.profiles), self.queries), (10, 20, []))
        self.assertFalse(any("owner_stats" in p or "placement" in p for p in self.points), self.points[0])

    def test_a_failed_preload_stops_before_load(self):
        self.preload = dict(keys=100000, inserted=7, problems=["add key:7 answered b'NOT_STORED'"])
        problems = self.run_measure()
        self.assertEqual(problems[1:], ["add key:7 answered b'NOT_STORED'"])
        self.assertIn("the preload exited with status 1", problems[0])
        self.assertEqual((self.profiles, self.problems), ([], problems))


class WholeCaseTest(unittest.TestCase):
    """The guest's real case phase with the fake memcached and guest root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = self.tmp / "guest-root"
        (self.root / "bin").mkdir(parents=True)
        python = self.root / "bin/memcached-test-python"
        python.write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")
        self.variant = self.tmp / "variant"
        (self.variant / "bin").mkdir(parents=True)
        (self.variant / "bin/memcached").write_text(f"#!{sys.executable}\n" + FAKE_MEMCACHED)
        for path in (python, self.variant / "bin/memcached"):
            path.chmod(0o755)
        self.load = self.tmp / "load"
        (self.load / "bin").mkdir(parents=True)
        (self.load / "bin/xylem").write_text(f"#!{sys.executable}\n" + textwrap.dedent(f'''\
            import json, sys
            sys.path.insert(0, {str(HERE.parents[1])!r})
            from selftest import profile_toml
            profile = profile_toml.loads(open(sys.argv[2]).read())
            group = profile["traffic_groups"][0]
            result = {{"experiment": {{"actual_load_loop_start_unix_us": 1700000000000000,
                                      "actual_load_loop_end_unix_us": 1700000030000000}},
                      "verdict": "pass", "validity": [], "thresholds": [],
                      "global": {{"throughput_rps": 100.0,
                                 "latency": {{"p50_us": 1, "p99_us": 2, "p999_us": 3, "mean_us": 2}},
                                 "send_lag": {json.dumps(SEND_LAG)},
                                 "requests": {{"sent": 10, "completed": 10, "errors": 0, "timed_out": 0,
                                              "failed": 0, "late_sends": 0, "unsent": 0,
                                              "unsent_capped": False}}}},
                      "traffic_groups": [{{"name": group["name"],
                                          "dispatch": group["traffic_policy"].get("dispatch", "connection")}}],
                      "worker_threads": [{{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                           "window_run_ns": 0, "window_wait_ns": 0}}
                                         for g in profile["traffic_groups"] for t in g["threads"]]}}
            open(profile["output"]["file"], "w").write(json.dumps(result))
        '''))
        (self.load / "bin/xylem").chmod(0o755)

    def run_case(self, name, env=None, measure=False):
        host_case = replace(CASES[name], measure=measure)
        out = self.tmp / name
        root = guest_root(out / "root")
        for size, count in stacks.HUGEPAGES[host_case.stack].items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        config = HOST.guest_config(host_case, {})
        config.update(port=free_port(), gate_keys=300, load_keys=2000)
        config["seconds"].update(request=5, gate=60, preload=60)
        spec = case_spec(host_case.stack, host_case.owners, kind=host_case.kind, variant=host_case.variant.name,
                         ports=HOST.ports, config=config,
                         budget=dict(asdict(HOST.budget(host_case)), ready=20, refuse=20),
                         paths=dict(variant=str(self.variant),
                                    roots=dict(guest=str(self.root), **({"load": str(self.load)} if measure else {}))))
        spec["case"].update(name=name, owners=host_case.owners, **({"measure": True} if measure else {}))
        saved = {k: os.environ.get(k) for k in (env or {})}
        os.environ.update(env or {})
        try:
            runner = case.CaseRunner(spec, system, case.load_plugin(HERE / "guest.py"), out)
            return runner.run_case(120), out / "case"
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_a_gate_passes_on_every_owner(self):
        record, out = self.run_case("linux-4")
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual(record["fields"]["tcp_nodelay"], "yes")
        memcached = json.loads((out / "memcached.json").read_text())
        self.assertEqual(memcached["stop"], dict(signal="SIGTERM", exit_status=0))
        argv = memcached["argv"]
        self.assertEqual(argv[1:6], ["-U", "0", "-l", "127.0.0.1", "-p"])
        self.assertEqual(argv[7:11], ["-t", "4", "-m", "1024"])
        self.assertEqual(argv[11:], ["-u", "root"] if os.geteuid() == 0 else [])
        self.assertEqual(memcached["settings"]["tcp_nodelay"], "yes")
        self.assertEqual(sorted(memcached["gate"]["per_owner"]), ["0", "1", "2", "3"])
        self.assertEqual(json.loads((out / "gate.json").read_text())["keys"], 300)
        self.assertFalse((out.parent / "measure.json").exists())

    def test_stock_passes_the_gate_without_owners(self):
        for owners in (1, 2, 4):
            with self.subTest(owners=owners):
                record, out = self.run_case(f"stock-{owners}", dict(FAKE_STOCK="1"))
                self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
                self.assertIsNone(record["fields"]["tcp_nodelay"])
                memcached = json.loads((out / "memcached.json").read_text())
                self.assertEqual(memcached["stop"], dict(signal="SIGTERM", exit_status=0))
                self.assertEqual(memcached["argv"][7:11], ["-t", str(owners), "-m", "1024"])
                gate = json.loads((out / "gate.json").read_text())
                self.assertEqual((gate["stock"], gate["owners"], gate["per_owner"], gate["problems"]),
                                 (True, owners, None, []))
        # a port's settings without tcp_nodelay fail its case
        record, _ = self.run_case("linux-2", dict(FAKE_STOCK="1"))
        self.assertFalse(record["passed"])
        self.assertIn("stats settings reports tcp_nodelay None, not 'yes'", record["problems"])

    def test_whole_stock_measure_case(self):
        record, out = self.run_case("stock-2", dict(FAKE_STOCK="1"), measure=True)
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual((len(result["windows"]), len(result["results"]["points"])), (10, 10))
        self.assertFalse(any("owner_stats" in point for point in result["results"]["points"]))

    def test_a_wrong_answer_fails_the_case(self):
        record, _ = self.run_case("linux-1", dict(FAKE_WRONG="1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("gate:text:00042" in p for p in record["problems"]), record["problems"])

    def test_nagle_on_fails_the_case(self):
        record, _ = self.run_case("linux-2", dict(FAKE_NAGLE="1"))
        self.assertFalse(record["passed"])
        self.assertEqual(record["fields"]["tcp_nodelay"], "no")
        self.assertIn("stats settings reports tcp_nodelay 'no', not 'yes'", record["problems"])

    def test_a_refusal(self):
        record, out = self.run_case("fstack-2", dict(FAKE_ONE_OWNER="1"))
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 1))
        self.assertEqual(json.loads((out / "memcached.json").read_text())["refusal"]["problems"], [])
        # a server that serves two owners fails the refusal case
        record, _ = self.run_case("demikernel-2")
        self.assertFalse(record["passed"])

    def test_whole_measure_case(self):
        record, out = self.run_case("linux-2", measure=True)
        self.assertTrue(record["passed"], json.dumps(record, indent=1)[-3000:])
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual((len(result["windows"]), len(result["results"]["points"])), (10, 10))
        self.assertEqual(json.loads((out / "preload.json").read_text())["inserted"], 2000)
        # the real client's stats owners at each window's boundaries: the fake Xylem opens no connection, so
        # neither owner accepted one of the run's (the end's own query taken off its owner)
        for point in result["results"]["points"]:
            stats = point["owner_stats"]
            self.assertEqual((point["placement"], stats["owners"]), ("0-0", {"0": dict(accepted=0),
                                                                              "1": dict(accepted=0)}))
            self.assertIn(stats["query_owner"], (0, 1))


if __name__ == "__main__":
    unittest.main()
