"""SPDK's guest side: the NVMe/TCP client's layouts against SPDK v23.05's structures, the client
against a fake target (the gate, a wrong read, reads completed by a CapsuleResp, a wrong namespace,
no target), spdk_nvmf_perf's output, the verdicts, the target's configuration, the measurement's
readback-compare run, Xylem workloads, placement and parity points, and whole cases through the
guest's real case phase with the fake target (a gate, a wrong read, a refusal, a measurement with a
fake Xylem and a fake spdk_nvmf_perf)."""
from dataclasses import asdict, replace
import json
import math
import os
from pathlib import Path
import re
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
from unittest.mock import patch

from selftest import profile_toml
from selftest.support import FakeGuest, case_spec, guest_root, reason

import case
import load
from harness import plan as planning, plugins
import stacks
from stacks import native as stack_native

HERE = Path(__file__).resolve().parent
GUEST = case.load_plugin(HERE / "guest.py")
guest_module = SimpleNamespace(**type(GUEST).server.__globals__)
import spdk_client as client  # noqa: E402  (next to guest.py)
import spdk_server  # noqa: E402
import spdk_windows as windows  # noqa: E402

HOST = plugins.load("spdk")
CASES = {c.name: c for c in planning.make_cases(HOST, HOST.variants, [1, 2, 4], everything=True)}
NQN = "nqn.2016-06.io.spdk:stackbench"

# A fake nvmf_tgt_userspace: `--owners N --rpc-socket S --config C` (the listener, namespace and
# subsystem from C), N owners named in turn by the accepted connections, each with a poll group
# counting its I/O queue pairs and completed I/O; NVMe/TCP as SPDK's target speaks it to the client:
# ICResp (MAXH2CDATA 64 KiB), Fabrics Connect, Property Get/Set (CSTS.RDY once CC.EN), Identify,
# writes in capsule or by R2T and reads by C2HData (a read over 8 KiB in two PDUs; the last with
# SUCCESS unless FAKE_NO_SUCCESS, then a CapsuleResp); JSON-RPC nvmf_get_subsystems,
# framework_get_reactors and nvmf_get_stats; SPDK_MUX_STATS rewritten (by a rename) every 0.1 s and on SIGINT.
# FAKE_STACK_LCORES: the stack's EAL lcores (refused if not N, as nvmf_main.c); FAKE_CORRUPT: every
# read returns a changed byte; FAKE_BLOCKS: the namespace's blocks; FAKE_ONE_OWNER: owner 0 accepts
# every connection; FAKE_REACTORS: the reactors framework_get_reactors names (reactor i runs poll group i);
# exit 0 on SIGINT, first logging "utcp: owner i ended" for each owner i not in FAKE_OWNER_ENDS_MISSING (a list) with
# FAKE_OWNER_ENDS, and, with FAKE_HOLD and connections open, first answering nothing more for FAKE_HOLD
# seconds while it keeps them open (a target that ends none of them before the client gives up). The
# RPC socket replaces a stale one, as SPDK's does. Installed as bin/nvmf_tgt it is stock's: a reactor per
# --lcores entry (no --owners), SPDK's posix sock required of its configuration, and none of
# nvmf_main.c's and utcp's lines (EAL, the ready line, buffers).
FAKE_TARGET = textwrap.dedent(f'''\
    import json, os, signal, socket, struct, sys, threading, time
    sys.path.insert(0, {str(HERE)!r})
    import spdk_client as c
    args = sys.argv[1:]
    value = lambda flag: args[args.index(flag) + 1]
    stock = os.path.basename(sys.argv[0]) == "nvmf_tgt"
    owners = len(value("--lcores").split(",")) if stock else int(value("--owners"))
    lcores = int(os.environ.get("FAKE_STACK_LCORES", owners))
    if lcores != owners:
        print("nvmf: EAL initialized by the stack: its lcores are the reactors", file=sys.stderr, flush=True)
        print(f"nvmf: {{owners}} owners requested, the stack's EAL runs {{lcores}} lcores", file=sys.stderr, flush=True)
        sys.exit(1)
    if not stock:
        print("nvmf: EAL initialized by SPDK", file=sys.stderr, flush=True)
    config = json.load(open(value("--config")))
    calls = {{call["method"]: call["params"] for s in config["subsystems"] for call in s["config"]}}
    sock = calls["sock_set_default_impl"]["impl_name"]
    if sock != ("posix" if stock else "utcp"):
        print(f"fake target: the {{sock}} sock", file=sys.stderr, flush=True)
        sys.exit(1)
    listen = calls["nvmf_subsystem_add_listener"]["listen_address"]
    nqn = calls["nvmf_create_subsystem"]["nqn"]
    malloc = calls["bdev_malloc_create"]
    blocks = int(os.environ.get("FAKE_BLOCKS", malloc["num_blocks"]))
    block_size = malloc["block_size"]
    in_capsule = calls["nvmf_create_transport"]["in_capsule_data_size"]
    lock, stopping = threading.Lock(), threading.Event()
    groups = [dict(name=f"nvmf_tgt_poll_group_{{i:03}}", admin_qpairs=0, io_qpairs=0, completed_nvme_io=0)
              for i in range(owners)]
    accepted = [0] * owners
    data, enabled = {{}}, set()

    def write_stats(path):
        while True:
            last = stopping.is_set()
            # the counts only once the file is open: a stalled disk would make them old ones with a new time
            with open(path + ".tmp", "w") as f, lock:
                f.write(json.dumps({{"owners": [{{"accepted": n}} for n in accepted]}}))
            os.rename(path + ".tmp", path)
            if last:
                os._exit(0)
            stopping.wait(0.1)

    def answer(request):
        method = request["method"]
        if method == "nvmf_get_subsystems":
            return [dict(nqn=nqn, listen_addresses=[dict(trtype="TCP", adrfam="IPv4", traddr=listen["traddr"],
                                                          trsvcid=listen["trsvcid"])])]
        if method == "framework_get_reactors":
            reactors = int(os.environ.get("FAKE_REACTORS", owners))
            return dict(tick_rate=1, reactors=[dict(lcore=i, lw_threads=[dict(name=g["name"]) for g in groups[i:i + 1]])
                                               for i in range(reactors)])
        if method == "nvmf_get_stats":
            with lock:
                return dict(tick_rate=1, poll_groups=[dict(g) for g in groups])
        raise KeyError(method)

    def rpc_server(server):
        while True:
            conn, _ = server.accept()
            with conn:
                request = json.loads(conn.recv(65536))
                try:
                    response = dict(jsonrpc="2.0", id=request["id"], result=answer(request))
                except KeyError as error:
                    response = dict(jsonrpc="2.0", id=request["id"], error=dict(code=-32601, message=str(error)))
                conn.sendall(json.dumps(response).encode())

    def receive(conn, size):
        out = b""
        while len(out) < size:
            chunk = conn.recv(size - len(out))
            if not chunk:
                raise EOFError
            out += chunk
        return out

    frozen = threading.Event()

    def pdu(conn):
        while frozen.is_set():
            time.sleep(0.05)
        head = receive(conn, 8)
        kind, flags, hlen, pdo, plen = c.COMMON.unpack(head)
        whole = head + receive(conn, plen - 8)
        return kind, flags, whole[:hlen], whole[pdo:] if pdo else b""

    def respond(conn, cid, dw0=0, status=0):
        cqe = struct.pack("<IIHHHH", dw0, 0, 0, 0, cid, status << 1)
        conn.sendall(c.common(c.CAPSULE_RESP, 0, 24, 0, 24) + cqe)

    live = []

    def serve(conn, owner):
        state = dict(qid=None, cc=0)
        live.append(conn)
        try:
            kind, _, _, _ = pdu(conn)
            assert kind == c.IC_REQ
            conn.sendall(c.common(c.IC_RESP, 0, 128, 0, 128) + struct.pack("<HBBI", 0, 0, 0, 65536) + bytes(112))
            while True:
                kind, flags, header, payload = pdu(conn)
                assert kind == c.CAPSULE_CMD, kind
                sqe = header[8:72]
                opcode, psdt, cid = struct.unpack_from("<BBH", sqe, 0)
                assert psdt == c.PSDT_SGL
                length, sgl_type = struct.unpack_from("<I", sqe, 32)[0], sqe[39]
                if opcode == c.OPC_FABRIC:
                    fctype = sqe[4]
                    if fctype == c.FCTYPE_CONNECT:
                        recfmt, qid, sqsize = struct.unpack_from("<HHH", sqe, 40)
                        assert sgl_type == c.SGL_IN_CAPSULE and len(payload) == 1024, (sgl_type, len(payload))
                        cntlid = struct.unpack_from("<H", payload, 16)[0]
                        subnqn = payload[256:512].rstrip(b"\\0").decode()
                        if subnqn != nqn or (qid == 0) != (cntlid == 0xFFFF):
                            respond(conn, cid, status=0x182)
                            continue
                        if qid > 0 and 1 not in enabled:
                            respond(conn, cid, status=0x182)
                            continue
                        state["qid"] = qid
                        with lock:
                            groups[owner]["admin_qpairs" if qid == 0 else "io_qpairs"] += 1
                        respond(conn, cid, dw0=1)
                    elif fctype == c.FCTYPE_PROPERTY_SET:
                        ofst, val = struct.unpack_from("<IQ", sqe, 44)
                        if ofst == c.CC and val & 1:
                            enabled.add(1)
                        respond(conn, cid)
                    elif fctype == c.FCTYPE_PROPERTY_GET:
                        ofst = struct.unpack_from("<I", sqe, 44)[0]
                        respond(conn, cid, dw0=1 if ofst == c.CSTS and 1 in enabled else 0)
                    continue
                if opcode == c.OPC_IDENTIFY:
                    page = bytearray(4096)
                    if struct.unpack_from("<I", sqe, 40)[0] == c.CNS_CONTROLLER:
                        page[77] = 5
                        struct.pack_into("<I", page, 1792, (in_capsule + 64) // 16)
                    else:
                        struct.pack_into("<Q", page, 0, blocks)
                        page[128 + 2] = block_size.bit_length() - 1
                    send_read(conn, cid, bytes(page))
                    continue
                slba = struct.unpack_from("<Q", sqe, 40)[0]
                nlb = struct.unpack_from("<H", sqe, 48)[0] + 1
                size = nlb * block_size
                if opcode == c.OPC_WRITE:
                    if sgl_type == c.SGL_IN_CAPSULE:
                        assert len(payload) == size <= in_capsule
                        body = payload
                    else:
                        assert sgl_type == c.SGL_TRANSPORT and length == size > in_capsule
                        conn.sendall(c.common(c.R2T, 0, 24, 0, 24) + struct.pack("<HHIII", cid, 7, 0, size, 0))
                        body = bytearray()
                        while len(body) < size:
                            kind, flags, header, chunk = pdu(conn)
                            assert kind == c.H2C_DATA
                            cccid, ttag, datao, datal = struct.unpack_from("<HHII", header, 8)
                            assert (cccid, ttag, datao) == (cid, 7, len(body)) and datal <= 65536
                            body += chunk[:datal]
                            assert bool(flags & c.LAST_PDU) == (len(body) == size)
                    for i in range(nlb):
                        data[slba + i] = bytes(body[i * block_size:(i + 1) * block_size])
                    with lock:
                        groups[owner]["completed_nvme_io"] += 1
                    respond(conn, cid)
                elif opcode == c.OPC_READ:
                    body = bytearray(b"".join(data.get(slba + i, bytes(block_size)) for i in range(nlb)))
                    if os.environ.get("FAKE_CORRUPT"):
                        body[size // 2] ^= 0xFF
                    with lock:
                        groups[owner]["completed_nvme_io"] += 1
                    send_read(conn, cid, bytes(body))
        except (EOFError, OSError):
            pass
        finally:
            live.remove(conn)
            conn.close()

    def send_read(conn, cid, body):
        parts = [body[:len(body) // 2], body[len(body) // 2:]] if len(body) > 8192 else [body]
        success = not os.environ.get("FAKE_NO_SUCCESS")
        offset = 0
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            flags = (c.LAST_PDU | (c.SUCCESS if success else 0)) if last else 0
            conn.sendall(c.common(c.C2H_DATA, flags, 24, 24, 24 + len(part))
                         + struct.pack("<HHIII", cid, 0, offset, len(part), 0) + part)
            offset += len(part)
        if not success:
            respond(conn, cid)

    if os.environ.get("SPDK_MUX_STATS"):
        threading.Thread(target=write_stats, args=(os.environ["SPDK_MUX_STATS"],), daemon=True).start()
    # before the TCP port opens, which is all that FakeTarget waits for
    rpc = socket.socket(socket.AF_UNIX)
    if os.path.exists(value("--rpc-socket")):
        os.unlink(value("--rpc-socket"))
    rpc.bind(value("--rpc-socket"))
    rpc.listen(8)
    threading.Thread(target=rpc_server, args=(rpc,), daemon=True).start()
    def interrupted(*_):
        if os.environ.get("FAKE_OWNER_ENDS"):
            missing = json.loads(os.environ.get("FAKE_OWNER_ENDS_MISSING", "[]"))
            for i in range(owners):
                if i not in missing:
                    print(f"utcp: owner {{i}} ended", file=sys.stderr, flush=True)
        if os.environ.get("FAKE_HOLD") and live:
            frozen.set()
            time.sleep(float(os.environ["FAKE_HOLD"]))
        stopping.set()  # write_stats() exits, if it runs
        if not os.environ.get("SPDK_MUX_STATS"):
            os._exit(0)

    signal.signal(signal.SIGINT, interrupted)
    listener = socket.create_server((listen["traddr"], int(listen["trsvcid"])))
    if not stock:
        print("[2026-11-12 00:00:00.000000] nvmf_main.c: 300:nvmf_tgt_started: *WARNING*: bench ready.",
              file=sys.stderr, flush=True)
    count = 0
    while True:
        conn, peer = listener.accept()
        owner = 0 if os.environ.get("FAKE_ONE_OWNER") else count % owners
        with lock:
            accepted[owner] += 1
        # utcp's line per queue pair (userspace_tcp.c utcp_sock_set_recvbuf), or SPDK's warning of a
        # refused SO_RCVBUF (FAKE_RCVBUF_REFUSED)
        if os.environ.get("FAKE_RCVBUF_REFUSED"):
            print("[2026-12-21 21:56:38.913312] tcp.c:2310:nvmf_tcp_icreq_handle: *WARNING*: Unable to allocate "
                  "enough memory for receive buffer on tqpair=0x7f152002c720 with size=33344", file=sys.stderr,
                  flush=True)
        elif not stock:
            print(f"utcp buffers: source port {{peer[1]}} owner {{owner}} requested 2097152 SO_RCVBUF 425984 "
                  f"(errno 0) SO_SNDBUF 425984 (errno 0)", file=sys.stderr, flush=True)
        threading.Thread(target=serve, args=(conn, owner), daemon=True).start()
        count += 1
''')

# SPDK's warning of a refused SO_RCVBUF, as in caladan-1's server log of 2026-12-21
REFUSED = ("[2026-12-21 21:56:38.913312] tcp.c:2310:nvmf_tcp_icreq_handle: *WARNING*: Unable to allocate enough memory "
           "for receive buffer on tqpair=0x7f152002c720 with size=33344\n")

# spdk_nvmf_perf's output, printed by nvmf_perf.c's own printf formats (print_periodic_performance,
# print_performance) from a C program with these values: two workers, then the Total row; the table
# twice, as nvmf_perf.c prints it (work_fn at the window's end, main once every worker returned), the
# second with a few more completions (as a real run on 127.0.0.1 printed 674095.33, then 674108.13 IOPS).
PERF_TABLE = (
    "========================================================\n"
    + " " * 115 + "Latency(us)\n"
    "Device Information                                                             :       IOPS      MiB/s    Average"
    "        min        max\n"
    "TCP (addr:198.18.0.1 subnqn:nqn.2016-06.io.spdk:stackbench) NSID 1 from core  0:  118302.13     462.12     135.21"
    "      41.07    2210.35\n"
    "TCP (addr:198.18.0.1 subnqn:nqn.2016-06.io.spdk:stackbench) NSID 1 from core  1:  116144.70     453.69     137.72"
    "      39.88    1990.02\n"
    "========================================================\n"
    "Total                                                                          :  234446.83     915.81     136.46"
    "      39.88    2210.35\n")
PERF_OUTPUT = ("Initialization complete. Launching workers.\n"
               "[warmup]    123456 IOPS,   482.25 MiB/s\r   234567 IOPS,   916.28 MiB/s\r"
               + PERF_TABLE.replace("118302.13     462.12", "118300.02     462.11")
               .replace("234446.83     915.81", "234444.72     915.80")
               + PERF_TABLE + "\n")

# A fake spdk_nvmf_perf: PERF_OUTPUT on its standard output, its argv in FAKE_PERF_ARGV (a file).
FAKE_PERF = textwrap.dedent(f'''\
    import json, os, sys
    if os.environ.get("FAKE_PERF_ARGV"):
        with open(os.environ["FAKE_PERF_ARGV"], "a") as f:
            f.write(json.dumps(sys.argv[1:]) + "\\n")
    sys.stdout.write({PERF_OUTPUT!r})
''')

SEND_LAG = dict(sample_count=10, mean_us=3.0, p99_us=9.0, max_us=12.0, late_threshold_us=100.0)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def xylem_result(profile, throughput=100.0, mean=2.0):
    group = profile["traffic_groups"][0]
    return {"experiment": dict(actual_load_loop_start_unix_us=1700000000000000,
                               actual_load_loop_end_unix_us=1700000030000000),
            "verdict": "pass", "validity": [], "thresholds": [],
            "global": dict(throughput_rps=throughput, latency=dict(p50_us=1, p99_us=2, p999_us=3, mean_us=mean),
                           send_lag=SEND_LAG,
                           requests=dict(sent=10, completed=10, errors=0, timed_out=0, failed=0, late_sends=0,
                                         unsent=0, unsent_capped=False)),
            "traffic_groups": [dict(name=group["name"],
                                    dispatch=group["traffic_policy"].get("dispatch", "connection"))],
            "worker_threads": [{"thread_id": t, "memory_policy": "none", "memory_nodes": [],
                                "window_run_ns": 0, "window_wait_ns": 0}
                               for g in profile["traffic_groups"] for t in g["threads"]]}


def target_files(tmp, port, blocks=4096):
    """A target configuration (spdk_server.target_config on loopback) and an RPC socket path in `tmp`."""
    config = HOST.guest_config(CASES["linux-1"], {})
    config.update(port=port, blocks=blocks)
    path = Path(tmp) / "config.json"
    path.write_text(json.dumps(spdk_server.target_config(config, "127.0.0.1")))
    return config, path


class FakeTarget:
    def __init__(self, tmp, owners, env=None, blocks=4096):
        self.port = free_port()
        self.config, config = target_files(tmp, self.port, blocks)
        script = Path(tmp) / "target.py"
        script.write_text(FAKE_TARGET)
        self.rpc = Path(tmp) / "rpc.sock"
        self.proc = subprocess.Popen([sys.executable, str(script), "--owners", str(owners), "--rpc-socket",
                                      str(self.rpc), "--config", str(config)], env={**os.environ, **(env or {})})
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


class LayoutTest(unittest.TestCase):
    """The client's PDUs and entries against SPDK v23.05's include/spdk/nvmf_spec.h and nvme_spec.h
    (offsets and sizes printed by a C program over those headers)."""

    def test_pdus(self):
        icreq = client.ic_req()
        self.assertEqual(len(icreq), 128)
        self.assertEqual(icreq[:16], bytes([0, 0, 128, 0, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        self.assertEqual((client.IC_REQ, client.IC_RESP, client.H2C_TERM_REQ, client.C2H_TERM_REQ,
                          client.CAPSULE_CMD, client.CAPSULE_RESP, client.H2C_DATA, client.C2H_DATA, client.R2T),
                         (0, 1, 2, 3, 4, 5, 6, 7, 9))
        self.assertEqual((client.HDGSTF, client.DDGSTF, client.LAST_PDU, client.SUCCESS), (1, 2, 4, 8))
        self.assertEqual((client.CMD_HLEN, client.RSP_HLEN, client.DATA_HLEN), (72, 24, 24))

    def test_entries(self):
        entry = client.sqe(client.OPC_WRITE, 0x1234, nsid=1, descriptor=client.sgl(client.SGL_TRANSPORT, 65536),
                           cdw10=0x89ABCDEF, cdw11=0x01, cdw12=15)
        self.assertEqual(len(entry), 64)
        self.assertEqual(struct.unpack_from("<BBHI", entry, 0), (1, 0x40, 0x1234, 1))
        # dptr at 24: address, length, 3 reserved, type << 4 | subtype (Transport Data Block, transport)
        self.assertEqual(struct.unpack_from("<QI", entry, 24), (0, 65536))
        self.assertEqual(entry[39], 0x5A)
        self.assertEqual(struct.unpack_from("<III", entry, 40), (0x89ABCDEF, 1, 15))
        self.assertEqual(client.sgl(client.SGL_IN_CAPSULE, 4096)[15], 0x01)
        connect = client.connect_command(7, 3, 16, client.sgl(client.SGL_IN_CAPSULE, 1024))
        self.assertEqual((connect[0], connect[4]), (0x7F, 1))
        self.assertEqual(struct.unpack_from("<HHHBxI", connect, 40), (0, 3, 15, 0, 0))
        data = client.connect_data(0xFFFF, NQN)
        self.assertEqual(len(data), 1024)
        self.assertEqual(struct.unpack_from("<H", data, 16)[0], 0xFFFF)
        self.assertEqual(data[256:256 + len(NQN)], NQN.encode())
        self.assertEqual(data[512:512 + len(client.HOSTNQN)], client.HOSTNQN.encode())
        get = client.property_command(9, client.CSTS, 4)
        self.assertEqual((get[4], get[40], struct.unpack_from("<I", get, 44)[0]), (4, 0, 0x1C))
        put = client.property_command(9, client.CC, 4, client.CC_ENABLE)
        self.assertEqual((put[4], struct.unpack_from("<IQ", put, 44)), (0, (0x14, 0x460001)))
        cqe = struct.pack("<IIHHHH", 0, 0, 0, 0, 1, (0x1 << 8 | 0x82) << 1 | 1)
        self.assertEqual(client.status_of(cqe), (1, 0x82))
        self.assertEqual((client.MDTS_AT, client.IOCCSZ_AT, client.FLBAS_AT, client.LBAF_AT), (77, 1792, 26, 128))

    def test_patterns_and_regions(self):
        self.assertEqual(len(client.pattern(0, 0, 0, 4096)), 4096)
        self.assertNotEqual(client.pattern(0, 0, 0, 4096), client.pattern(1, 0, 0, 4096))
        self.assertNotEqual(client.pattern(0, 0, 0, 4096), client.pattern(0, 1, 0, 4096))
        self.assertNotEqual(client.pattern(0, 0, 0, 4096), client.pattern(0, 0, 1, 4096))
        writes = client.plan(1, 2, 128, 4096, 262144, 4)
        self.assertEqual(writes[0][0], (1 * 4 + 2) * 128)
        self.assertEqual([size for _, size in writes], list(client.WRITES))
        self.assertLessEqual(writes[-1][0] + writes[-1][1] // 4096, (1 * 4 + 2 + 1) * 128)
        with self.assertRaises(client.NvmeError):
            client.plan(0, 0, 16, 4096, 262144, 1)


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def target(self, owners, env=None, blocks=4096):
        fake = FakeTarget(self.tmp, owners, env, blocks)
        self.addCleanup(fake.stop)
        return fake

    def run_integrity(self, fake, qpairs, attempt=0):
        return client.integrity("127.0.0.1", fake.port, NQN, qpairs, attempt, 4096, 4096, 128, 5)

    def test_a_good_target(self):
        fake = self.target(4)
        record = self.run_integrity(fake, 4)
        self.assertEqual(record["problems"], [])
        self.assertEqual((record["qpairs"], len(record["ports"]), record["mismatches"]), (4, 4, 0))
        self.assertEqual((record["writes"], record["reads"]), (4 * len(client.WRITES), 4 * len(client.WRITES)))
        self.assertEqual((record["in_capsule_writes"], record["r2t_writes"]), (4 * 8, 4 * 3))
        self.assertEqual((record["in_capsule"], record["mdts"], record["maxh2cdata"]), (4096, 5, 65536))
        self.assertEqual(record["namespace"], dict(blocks=4096, block_size=4096))
        stats = guest_module.rpc(fake.rpc, "nvmf_get_stats")
        self.assertEqual(guest_module.served_groups(stats), [0, 1, 2, 3])
        self.assertEqual(sum(g["io_qpairs"] for g in stats["poll_groups"]), 4)
        self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(fake.port), "--timeout", "2"]), 0)

    def test_reads_completed_by_a_capsule_response(self):
        record = self.run_integrity(self.target(1, dict(FAKE_NO_SUCCESS="1")), 2)
        self.assertEqual((record["problems"], record["mismatches"]), ([], 0))

    def test_a_wrong_read(self):
        record = self.run_integrity(self.target(2, dict(FAKE_CORRUPT="1")), 2)
        self.assertEqual(record["mismatches"], 2 * len(client.WRITES))
        self.assertEqual(record["problems"][0], "I/O queue 1: the read of 4096 bytes at LBA 0 differs from the write "
                                                "at byte 2048")

    def test_another_namespace(self):
        record = self.run_integrity(self.target(1, blocks=8192), 1)
        self.assertEqual(record["problems"], ["NvmeError: namespace 1 has 8192 blocks of 4096 bytes, not 4096 of 4096"])

    def run_active(self, fake, qpairs, timeout=5, seconds=30, stop=None):
        """An active run against `fake`, which `stop` ends once every queue read back a round."""
        ready = self.tmp / "active.ready"
        result = {}
        thread = threading.Thread(target=lambda: result.update(client.active(
            "127.0.0.1", fake.port, NQN, qpairs, 4096, 4096, 128, timeout, seconds, ready)))
        thread.start()
        end = time.monotonic() + 10
        while not ready.exists() and thread.is_alive():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.01)
        if stop:
            stop()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        return result

    def test_an_active_run_until_the_target_stops(self):
        fake = self.target(2, dict(FAKE_OWNER_ENDS="1"))
        record = self.run_active(fake, 2, stop=lambda: fake.proc.send_signal(signal.SIGINT))
        self.assertEqual((record["problems"], record["mismatches"]), ([], 0))
        self.assertTrue(all(end in ("closed", "reset") for end in record["ends"]), record["ends"])
        self.assertTrue(all(rounds >= 1 for rounds in record["rounds"]), record["rounds"])
        self.assertGreaterEqual(record["reads"], 2 * len(client.WRITES))

    def test_an_active_run_against_a_target_keeping_its_connections(self):
        # the target exits, a child holds its connections: no FIN, no reset, each queue times out
        fake = self.target(2, dict(FAKE_HOLD="3"))
        record = self.run_active(fake, 2, timeout=1, stop=lambda: fake.proc.send_signal(signal.SIGINT))
        self.assertEqual(record["ends"], [None, None])
        self.assertEqual(sorted(p.split(":")[0] for p in record["problems"]), ["I/O queue 1", "I/O queue 2"])
        self.assertTrue(all("timed out" in p for p in record["problems"]), record["problems"])

    def test_an_active_run_against_a_target_that_never_stops(self):
        record = self.run_active(self.target(1), 1, seconds=0.5)
        self.assertEqual(record["ends"], [None])
        self.assertEqual(record["problems"], ["I/O queue 1: the target kept the connection for 0.5 s"])

    def test_how_the_target_ended_a_connection(self):
        self.assertEqual(client.ending(ConnectionResetError()), "reset")
        self.assertEqual(client.ending(BrokenPipeError()), "reset")
        self.assertEqual(client.ending(client.NvmeError("the target closed the connection (0 of 8 bytes of a PDU)")),
                         "closed")
        self.assertEqual(client.ending(client.NvmeError("the target ended the connection: termination request, "
                                                        "FES 0x1")), "terminated")
        self.assertIsNone(client.ending(TimeoutError("timed out")))
        self.assertIsNone(client.ending(client.NvmeError("unexpected PDU type 3")))

    def test_no_target(self):
        record = client.integrity("127.0.0.1", free_port(), NQN, 1, 0, 4096, 4096, 128, 1)
        self.assertEqual(len(record["problems"]), 1)
        self.assertIn("ConnectionRefusedError", record["problems"][0])
        self.assertEqual(client.main(["probe", "--host", "127.0.0.1", "--port", str(free_port()), "--timeout", "1"]),
                         1)


# Run 20261113T230435Z-69368764a8f7's ix-1, ix-2 and ix-4 targets' logs (051-server.log): IX's
# buffered stdout left a partial line before the target's whole stderr line (IX_PARTIALS: those
# partial lines).
IX_EAL_LINES = (
    "CPU 00 | Thread 1054 | 2026-11-13T23:05:23.021599038 <4>: tcp_api_init_cpu: CPU 0 has 64511 ports available "
    "(507 nvmf: EAL initialized by the stack: its lcores are the reactors, SPDK's core and memory options do not apply",
    "[memory] populate mempool witnvmf: EAL initialized by the stack: its lcores are the reactors, SPDK's core and "
    "memory options do not apply",
    "CPU 03 | Threanvmf: EAL initialized by the stack: its lcores are the reactors, SPDK's core and memory options do "
    "not apply")
IX_PARTIALS = [line[:line.index("nvmf: EAL")] for line in IX_EAL_LINES]


class PerfTest(unittest.TestCase):
    def test_totals_after_a_partial_line(self):
        # every row and header after a partial line of another writer
        split = "".join(f"EAL: x{line}\n" for line in PERF_OUTPUT.split("\n") if line)
        self.assertEqual(guest_module.perf_totals(split), guest_module.perf_totals(PERF_OUTPUT))

    def test_totals(self):
        found = guest_module.perf_totals(PERF_OUTPUT)
        self.assertEqual(found["total"], dict(iops=234446.83, mib_s=915.81, mean_us=136.46, min_us=39.88,
                                              max_us=2210.35))
        # the last of the two tables alone: its Total, and each worker once
        self.assertEqual([w["core"] for w in found["workers"]], [0, 1])
        self.assertEqual(found["workers"][0]["iops"], 118302.13)
        self.assertEqual(found["workers"][1]["mean_us"], 137.72)
        self.assertEqual(found["tables"], 2)
        self.assertEqual(guest_module.perf_totals(PERF_TABLE)["tables"], 1)
        with self.assertRaisesRegex(ValueError, "no Total row"):
            guest_module.perf_totals(PERF_OUTPUT.split("Total")[0])

    def test_argv(self):
        config = HOST.guest_config(replace(CASES["linux-4"], measure=True), {})
        spec = guest_module.WORKLOADS["4k-randread"]
        # Xylem's load threads on the first LOAD_THREADS peer CPUs: 8 queues of 16, 2 on each of 4
        self.assertEqual(guest_module.LOAD_THREADS, 4)
        threads, queues, pending = guest_module.parity_shape(spec, 128, [9, 10, 11, 12])
        self.assertEqual((threads, queues, pending), ([9, 10, 11, 12], 2, 16))
        # spdk_nvmf_perf has as many queues on every worker: 8 over 7 threads do not split evenly
        with self.assertRaisesRegex(ValueError, r"8 I/O queues do not split evenly over 7 load threads"):
            guest_module.parity_shape(spec, 128, [9, 10, 11, 12, 13, 14, 15])
        argv = guest_module.perf_argv("/c/bin/spdk_nvmf_perf", config, spec, threads, queues, pending,
                                      "198.18.0.1", config["measure"])
        flag = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 1) if argv[i].startswith("-")}
        self.assertEqual((flag["--lcores"], flag["-q"], flag["-P"], flag["-o"], flag["-w"], flag["-t"], flag["-a"],
                          flag["-S"], flag["-s"]), ("0@9,1@10,2@11,3@12", "32", "2", "4096", "randread", "30", "10",
                                                    "posix", "1024"))
        self.assertEqual(flag["-r"], "trtype:TCP adrfam:IPv4 traddr:198.18.0.1 trsvcid:4420 "
                                     "subnqn:nqn.2016-06.io.spdk:stackbench")
        self.assertIn("--env-context=--no-huge --legacy-mem", argv)
        spec = guest_module.WORKLOADS["64k-write"]
        self.assertEqual(guest_module.parity_shape(spec, 128, [9, 10, 11, 12]), ([9, 10, 11, 12], 4, 8))
        self.assertEqual(guest_module.perf_pattern(spec), ["write"])
        self.assertEqual(guest_module.perf_pattern(dict(access="random", read_percent=70)), ["randrw", "-M", "70"])


class VerdictTest(unittest.TestCase):
    def attempt(self, **fields):
        return dict(dict(attempt=0, writes=11, reads=11, in_capsule_writes=8, r2t_writes=3, problems=[]), **fields)

    def test_gate(self):
        groups = [dict(name=f"g{i}") for i in range(2)]
        good = dict(attempts=[self.attempt()], poll_groups=groups, served=[0, 1], problems=[])
        self.assertEqual(guest_module.gate_problems(good, 2), [])
        self.assertEqual(guest_module.gate_problems(None, 2), ["no gate record"])
        self.assertEqual(guest_module.gate_problems(dict(good, served=[1]), 2),
                         ["poll groups [1] completed I/O, not all of 2 owners'"])
        self.assertEqual(guest_module.gate_problems(dict(good, poll_groups=groups[:1]), 2),
                         ["the target has 1 poll groups, not one per owner (2)"])
        self.assertEqual(guest_module.gate_problems(dict(good, attempts=[self.attempt(problems=["x"])]), 2),
                         ["attempt 0: x"])
        self.assertEqual(guest_module.gate_problems(dict(good, attempts=[]), 2), ["the gate ran no integrity run"])
        self.assertEqual(guest_module.gate_problems(dict(good, attempts=[self.attempt(reads=10)]), 2),
                         ["the gate did not read back every write"])
        self.assertEqual(guest_module.gate_problems(dict(good, attempts=[self.attempt(r2t_writes=0)]), 2),
                         ["the gate wrote no data in capsule or none by R2T"])

    def test_served_groups(self):
        stats = dict(poll_groups=[dict(io_qpairs=1, completed_nvme_io=4), dict(io_qpairs=0, completed_nvme_io=0),
                                  dict(io_qpairs=2, completed_nvme_io=0), dict(io_qpairs=1, completed_nvme_io=1)])
        self.assertEqual(guest_module.served_groups(stats), [0, 3])

    def test_refusal(self):
        for line in ("nvmf: 2 owners requested, the stack's EAL runs 1 lcores",
                     "[x] nvmf_main.c: 9:nvmf_tgt_started: *ERROR*: nvmf: 2 owners requested, SPDK runs 1 reactors",
                     "mux_workers_start: Invalid argument (22)"):
            refused = dict(exit_status=1, served=False, diagnostic=f"x\n{line}\n")
            self.assertEqual(guest_module.refusal_problems(refused, 2), [], line)
        self.assertEqual(len(guest_module.refusal_problems(dict(exit_status=None, served=True, diagnostic="ready"), 2)),
                         3)
        self.assertEqual(guest_module.refusal_problems(dict(exit_status=0, served=False, diagnostic="mux_workers_start: "
                                                            "x (1)"), 2), ["the target exited with status 0 with 2 owners"])

    def test_owner_ends(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "server.log"
            ctx = lambda stack, owners: SimpleNamespace(case=dict(stack=stack, owners=owners))
            log.write_text("nvmf: x\nutcp: owner 1 ended\nutcp: owner 0 ended\nnvmf: done\n")
            self.assertEqual(GUEST.owner_ends(ctx("ix", 2), log), ([0, 1], []))
            self.assertEqual(GUEST.owner_ends(ctx("ntcp", 2), log), ([0, 1], []))
            # stacks whose owners utcp does not end are not judged
            self.assertEqual(GUEST.owner_ends(ctx("linux", 2), log), (None, []))
            self.assertEqual(GUEST.owner_ends(ctx("ix", 4), log),
                             ([0, 1], ["the owners that logged their end (utcp: owner N ended) are [0, 1], not "
                                       "[0, 1, 2, 3]"]))
            log.write_text("utcp: owner 0 ended\nutcp: owner 0 ended\nutcp: owner 1 cannot end: Timer expired\n")
            self.assertEqual(GUEST.owner_ends(ctx("ix", 2), log)[1],
                             ["the owners that logged their end (utcp: owner N ended) are [0, 0], not [0, 1]"])

    def test_owner_ends_after_a_partial_line(self):
        # ix-1's log's end (IX_EAL_LINES' run): the rest of IX's stdout line after the target's end line
        tail_ix1 = ("accept one connection (source port: 59550) on thread 1054, index 0 \n"
                    "utcp: owner 0 ended\n"
                    "chunks in ring, total flow groups: 512)\n")
        # each end line after a partial line IX left in that run's logs (IX_PARTIALS)
        ends = [f"{partial}utcp: owner {owner} ended\n" for owner, partial in enumerate(IX_PARTIALS)]
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "server.log"
            ctx = lambda stack, owners: SimpleNamespace(case=dict(stack=stack, owners=owners))
            log.write_text(tail_ix1)
            self.assertEqual(GUEST.owner_ends(ctx("ix", 1), log), ([0], []))
            log.write_text("".join(ends) + "8040): try to listen on 4420, globally \n")
            self.assertEqual(GUEST.owner_ends(ctx("ix", 3), log), ([0, 1, 2], []))
            # a missing end still fails
            self.assertEqual(GUEST.owner_ends(ctx("ix", 4), log),
                             ([0, 1, 2], ["the owners that logged their end (utcp: owner N ended) are [0, 1, 2], not "
                                          "[0, 1, 2, 3]"]))
            # a duplicate still fails, the second one after a partial line too
            log.write_text("".join(ends) + IX_PARTIALS[0] + "utcp: owner 1 ended\n")
            self.assertEqual(GUEST.owner_ends(ctx("ix", 3), log)[1],
                             ["the owners that logged their end (utcp: owner N ended) are [0, 1, 1, 2], not "
                              "[0, 1, 2]"])
            # the marker up to its line's end only
            log.write_text("utcp: owner 0 ended\nCPU 03 | Threautcp: owner 1 ended early\n")
            self.assertEqual(GUEST.owner_ends(ctx("ix", 2), log)[0], [0])

    def test_eal_after_a_partial_line(self):
        for line in IX_EAL_LINES:
            text = f"CPU 03 | Thread 1072 | 2026-11-13T23:06:22.256621156 <4>: init: cpu 3\n{line}\n" \
                   "[2026-11-13 23:06:23.140353] app.c: 771:spdk_app_start: *NOTICE*: CPU core locks deactivated.\n"
            self.assertEqual(guest_module.eal_initializer(text), "initialized by the stack", line)
        self.assertEqual(guest_module.eal_initializer("x\nnvmf: EAL initialized by SPDK\n"), "initialized by SPDK")
        self.assertIsNone(guest_module.eal_initializer("nvmf: EAL init\nnvmf: done\n"))

    def test_refusal_after_a_partial_line(self):
        for line in ("nvmf: 2 owners requested, the stack's EAL runs 1 lcores",
                     "mux_workers_start: Invalid argument (22)"):
            refused = dict(exit_status=1, served=False, diagnostic=f"x\n{IX_PARTIALS[1]}{line}\nrest\n")
            self.assertEqual(guest_module.refusal_problems(refused, 2), [], line)


class ConfigTest(unittest.TestCase):
    def test_target_config(self):
        config = HOST.guest_config(CASES["ntcp-2"], {})
        target = spdk_server.target_config(config, "198.18.0.1")
        calls = {call["method"]: call["params"] for s in target["subsystems"] for call in s["config"]}
        self.assertEqual([s["subsystem"] for s in target["subsystems"]], ["iobuf", "sock", "bdev", "nvmf"])
        self.assertEqual(calls["sock_set_default_impl"], dict(impl_name="utcp"))
        self.assertEqual(calls["bdev_malloc_create"], dict(name="Malloc0", num_blocks=262144, block_size=4096))
        self.assertEqual(calls["nvmf_create_transport"]["trtype"], "TCP")
        self.assertEqual(calls["nvmf_subsystem_add_listener"]["listen_address"],
                         dict(trtype="TCP", adrfam="IPv4", traddr="198.18.0.1", trsvcid="4420"))
        self.assertEqual(calls["nvmf_subsystem_add_ns"], dict(nqn=NQN, namespace=dict(bdev_name="Malloc0", nsid=1)))
        # the launcher's request for its connections' buffers; the live tests' target keeps utcp's own
        self.assertNotIn("sock_impl_set_options", calls)
        asking = spdk_server.target_config(config | dict(socket_buffers=32 << 20), "198.18.0.1")["subsystems"]
        self.assertEqual(asking[1]["config"], [*target["subsystems"][1]["config"], dict(
            method="sock_impl_set_options", params=dict(impl_name="utcp", recv_buf_size=32 << 20, send_buf_size=32 << 20))])
        self.assertEqual([*asking[:1], *asking[2:]], [*target["subsystems"][:1], *target["subsystems"][2:]])
        self.assertEqual(spdk_server.lcores(4, [0, 1, 2, 3]), "0@0,1@1,2@2,3@3")
        self.assertEqual(spdk_server.lcores(2, [0]), "0@0,1@0")
        # stock: the same configuration on SPDK's posix sock
        stock = spdk_server.target_config(HOST.guest_config(CASES["stock-2"], {}), "198.18.0.1")
        linux = spdk_server.target_config(HOST.guest_config(CASES["linux-2"], {}), "198.18.0.1")
        self.assertEqual(stock["subsystems"][1], dict(subsystem="sock", config=[dict(
            method="sock_set_default_impl", params=dict(impl_name="posix"))]))
        self.assertEqual([s for i, s in enumerate(stock["subsystems"]) if i != 1],
                         [s for i, s in enumerate(linux["subsystems"]) if i != 1])

    def test_workloads(self):
        config = HOST.guest_config(replace(CASES["linux-4"], measure=True), {})
        found = guest_module.workloads(config)
        self.assertEqual([w.name for w in found], list(HOST.load_workloads))
        self.assertEqual([w.pending for w in found], [16, 16, 8])
        text = load.profile("spdk", "198.18.0.1:4420", found[2], [9, 10, 11, 12], 4, "closed-loop", None, 30, "/o.json",
                            found[2].pending)
        group = profile_toml.loads(text)["traffic_groups"][0]
        self.assertEqual((group["protocol"], group["connections_per_thread"], group["max_pending_per_connection"]),
                         ("nvme-tcp", 4, 8))
        self.assertEqual(group["protocol_config"], dict(subnqn=NQN, nsid=1, block_size=65536, read_percent=0,
                                                        access="sequential", lba_start=0, lba_count=262144,
                                                        verify=False))
        verify = guest_module.verify_workload(config)
        self.assertEqual((verify.config["verify"], verify.config["lba_count"], verify.config["read_percent"]),
                         (True, 4096, 50))
        # every workload's commands are whole LBAs of the namespace; a point of each sweep concurrency divides
        for spec in guest_module.WORKLOADS.values():
            self.assertEqual(spec["block_size"] % config["block_size"], 0)
            for _, concurrency in load.SWEEP:
                load.point_connections(concurrency, spec["pending"])


# `ss -tmieHn state established '( sport = :4420 )'` (iproute2 7.0.0, Linux 6.12) of a listener with
# SO_RCVBUF 212992 after 300000 bytes arrived and 100000 were read, in a network namespace on
# loopback; then the same without -e, two connections.
SS_WITH_INODES = '200000 0      127.0.0.1:4420 127.0.0.1:59280 ino:1376526463 sk:32006 cgroup:/user.slice/user-1000.slice/user@1000.service/orca_ptys_orca_daemon_e1e7d9c7_784c_40a4_8242_5d3cf5dcdcc3.slice/orca_pty_orca_daemon_e1e7d9c7_784c_40a4_8242_5d3cf5dcdcc3_26.scope <->\n\t skmem:(r268193,rb425984,t0,tb2626560,f2143,w0,o0,bl0,d1) ts sack cubic wscale:11,2 rto:201 rtt:0.016/0.008 ato:80 mss:32768 pmtu:65535 rcvmss:65483 advmss:65483 cwnd:10 bytes_received:300000 segs_out:5 segs_in:9 data_segs_in:7 send 163840000000bps lastsnd:212 lastrcv:211 lastack:206 pacing_rate 327680000000bps delivered:1 app_limited rcv_rtt:0.072 rcv_space:147497 rcv_ssthresh:347328 minrtt:0.016 snd_wnd:65536 rcv_wnd:122124\n'
SS_TWO = '200000 0      127.0.0.1:4420 127.0.0.1:38762\n\t skmem:(r268193,rb425984,t0,tb2626560,f2143,w0,o0,bl0,d1) cubic wscale:11,2 rto:201 rtt:0.014/0.007 ato:80 mss:32768 pmtu:65535 rcvmss:65483 advmss:65483 cwnd:10 bytes_received:300000 segs_out:5 segs_in:9 data_segs_in:7 send 187245714286bps lastsnd:204 lastrcv:204 lastack:200 pacing_rate 374491428568bps delivered:1 app_limited rcv_rtt:0.073 rcv_space:147497 rcv_ssthresh:347328 minrtt:0.014 snd_wnd:65536 rcv_wnd:122124\n300000 0      127.0.0.1:4420 127.0.0.1:38768\n\t skmem:(r301920,rb425984,t0,tb2626560,f1184,w0,o0,bl0,d1) cubic wscale:11,2 rto:201 rtt:0.005/0.002 ato:80 mss:32768 pmtu:65535 rcvmss:65483 advmss:65483 cwnd:10 bytes_received:300000 segs_out:5 segs_in:9 data_segs_in:7 send 524288000000bps lastsnd:208 lastrcv:208 lastack:204 pacing_rate 1048576000000bps delivered:1 app_limited rcv_rtt:0.063 rcv_space:147497 rcv_ssthresh:347328 minrtt:0.005 snd_wnd:65536 rcv_wnd:122124\n'


def tcp_frame(source, destination, source_port, destination_port, flags, window, wscale=None):
    """An Ethernet frame of an IPv4 TCP header (options: MSS, and Window Scale `wscale`)."""
    options = struct.pack("!BBH", 2, 4, 1460) + (struct.pack("!BBBB", 1, 3, 3, wscale) if wscale is not None else b"")
    tcp = struct.pack("!HHIIBBHHH", source_port, destination_port, 1, 1, (5 + len(options) // 4) << 4, flags,
                      window, 0, 0) + options
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, socket.inet_aton(source),
                     socket.inet_aton(destination))
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + tcp


def pcap(frames, cut=0):
    """A pcap file (microseconds, Ethernet) of `frames`, its last `cut` octets left off."""
    data = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(frames):
        data += struct.pack("<IIII", 1, i, len(frame), len(frame)) + frame
    return data[:len(data) - cut]


class WindowsTest(unittest.TestCase):
    """spdk_windows: ss's text, the scaling ratio, TCP_WINDOW_CLAMP through a duplicate descriptor, the
    capture's advertised windows; utcp's buffer lines."""

    def test_ss_on_real_text(self):
        [one] = windows.parse_ss(SS_WITH_INODES)
        self.assertEqual({k: one[k] for k in ("local", "peer_port", "rcv_space", "rcv_ssthresh", "rcv_wnd", "rb", "r",
                                               "wscale", "bytes_received")},
                         dict(local="127.0.0.1:4420", peer_port=59280, rcv_space=147497, rcv_ssthresh=347328,
                              rcv_wnd=122124, rb=425984, r=268193, wscale=dict(send=11, receive=2),
                              bytes_received=300000))
        self.assertEqual(one["ino"], 1376526463)
        self.assertAlmostEqual(one["ssthresh_per_rb"], 347328 / 425984)
        two = windows.parse_ss(SS_TWO)
        self.assertEqual([c["peer_port"] for c in two], [38762, 38768])
        self.assertEqual([(c["ino"], c["r"]) for c in two], [(None, 268193), (None, 301920)])
        # an ss without rcv_wnd (before iproute2 6.x) leaves it unknown
        self.assertIsNone(windows.parse_ss(SS_TWO.replace("rcv_wnd:122124", ""))[0]["rcv_wnd"])
        self.assertEqual(windows.parse_ss(""), [])
        for bad in ("\tskmem:(r1,rb2)\n", "0 0 127.0.0.1\n", "0 0 127.0.0.1 x:y:z\n"):
            with self.assertRaises(windows.ReadError, msg=bad):
                windows.parse_ss(bad)

    def test_ratio(self):
        # SO_RCVBUF 212992 at Linux's default ratio: a window clamp of half sk_rcvbuf
        self.assertEqual(windows.ratio(212992, 425984), dict(r=128.0, gap=0.0))
        # the loopback sample: the ratio measured again from its segments
        self.assertEqual(windows.ratio(419328, 425984), dict(r=252.0, gap=0.96875))
        self.assertIsNone(windows.ratio(None, 425984))
        self.assertIsNone(windows.ratio(212992, 0))
        self.assertEqual(windows.spread([3, None, 1, 2]), dict(median=2, min=1, max=3, count=3))
        self.assertIsNone(windows.spread([None]))

    def test_the_window_clamp_is_read_through_a_duplicate_of_the_holders_descriptor(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        client = socket.create_connection(listener.getsockname())
        self.addCleanup(client.close)
        server, _ = listener.accept()
        self.addCleanup(server.close)
        server.setsockopt(socket.IPPROTO_TCP, windows.TCP_WINDOW_CLAMP, 100000)
        want = server.getsockopt(socket.IPPROTO_TCP, windows.TCP_WINDOW_CLAMP)
        self.assertEqual(windows.window_clamp(os.fstat(server.fileno()).st_ino), (want, None))
        # the duplicate closed, the target's descriptor still works
        server.sendall(b"x")
        self.assertEqual(client.recv(1), b"x")
        # negative control: an inode no process holds
        value, why = windows.window_clamp(1)
        self.assertIsNone(value)
        self.assertIn("no process holds socket inode 1", why)

    def test_a_sample_adds_each_connections_clamp_and_ratio(self):
        ran = []

        def run(argv, **kwargs):
            ran.append(argv)
            return SimpleNamespace(returncode=0, stdout=SS_WITH_INODES, stderr="")
        found = windows.sample(4420, run=run, clamp=lambda ino: (212992, None))
        self.assertEqual(ran, [[*windows.SS, "( sport = :4420 )"]])
        [one] = found["connections"]
        self.assertEqual((found["error"], one["window_clamp"], one["ratio"]), (None, 212992, dict(r=128.0, gap=0.0)))
        failed = windows.sample(4420, run=lambda argv, **kw: SimpleNamespace(returncode=1, stdout="", stderr="no"))
        self.assertEqual((failed["connections"], failed["error"]), (None, "ss exited with status 1: no"))

    def test_the_capture_gives_each_connections_advertised_window(self):
        server, client = "198.18.0.1", "198.18.0.2"
        frames = [
            tcp_frame(server, client, 4420, 50000, 0x12, 65535, wscale=2),
            tcp_frame(server, client, 4420, 50000, 0x10, 50000),
            tcp_frame(server, client, 4420, 50000, 0x18, 53248),
            tcp_frame(server, client, 4420, 50000, 0x10, 52000),
            # a SYN-ACK without window scaling: windows unshifted
            tcp_frame(server, client, 4420, 50001, 0x12, 29200),
            tcp_frame(server, client, 4420, 50001, 0x10, 29200),
            # a connection whose SYN-ACK the capture missed
            tcp_frame(server, client, 4420, 50002, 0x10, 1000),
            # negative controls: another port's and another host's segments
            tcp_frame(server, client, 4421, 50000, 0x10, 1),
            tcp_frame(client, server, 4420, 50000, 0x10, 1),
        ]
        found = windows.advertised(windows.read_pcap(pcap(frames)), server, 4420)
        self.assertEqual(found, {
            "50000": dict(wscale=2, syn_ack_window=65535, segments=3, median=208000, max=212992),
            "50001": dict(wscale=0, syn_ack_window=29200, segments=1, median=29200, max=29200),
            "50002": dict(wscale=None, syn_ack_window=None, segments=0, median=None, max=None)})
        self.assertEqual(windows.capture_summary(found), dict(connections=3, with_syn_ack=2, median=118600.0,
                                                               max=212992, wscales=[0, 2]))
        # a record cut off as tcpdump was stopped is left out
        self.assertEqual(len(windows.read_pcap(pcap(frames, cut=3))), len(frames) - 1)
        with self.assertRaises(windows.ReadError):
            windows.read_pcap(b"\0" * 24)

    def test_utcp_buffer_lines(self):
        line = "utcp buffers: source port {} owner {} requested 2097152 SO_RCVBUF {} (errno {}) SO_SNDBUF 425984 (errno 0)"
        text = "\n".join([line.format(40000, 0, 425984, 0), "accept one connection", line.format(40001, 1, 425984, 0),
                          line.format(40002, 1, 131072, 0)]) + "\n"
        record = guest_module.socket_buffers(text, "linux")
        self.assertEqual(record["qpair"], dict(source_port=40000, owner=0, requested=2097152, so_rcvbuf=425984,
                                               so_rcvbuf_errno=0, so_sndbuf=425984, so_sndbuf_errno=0))
        self.assertEqual((record["qpairs"], record["sizes"], record["receive_buffer_warnings"]),
                         (3, {"425984/425984": 2, "131072/425984": 1}, 0))
        self.assertIn("sk_rcvbuf", record["sizes_are"])
        self.assertNotIn("effective", record)
        # a refused SO_RCVBUF: utcp's errno and SPDK's warning
        refused = line.format(40000, 0, -1, 92) + "\n" + REFUSED
        record = guest_module.socket_buffers(refused, "ntcp")
        self.assertEqual((record["qpair"]["so_rcvbuf_errno"], record["receive_buffer_warnings"]), (92, 1))
        self.assertIn("shim", record["sizes_are"])
        self.assertEqual(guest_module.socket_buffers("", "gvisor"),
                         dict(qpair=None, qpairs=0, sizes={}, receive_buffer_warnings=0,
                              sizes_are=guest_module.SIZES_UNCHECKED))
        # stock's posix sock logs no sizes; SPDK's warning still counts
        record = guest_module.socket_buffers(REFUSED, "linux", stock=True)
        self.assertEqual((record["qpairs"], record["receive_buffer_warnings"], record["sizes_are"]),
                         (0, 1, guest_module.SIZES_NOT_LOGGED))

    def test_ix_socket_buffers_are_its_constants(self):
        ix = dict(config=dict(mtu=1500), tcp=stack_native.ix_tcp())
        line = "utcp buffers: source port {} owner 0 requested 2097152 SO_RCVBUF {} (errno 0) SO_SNDBUF 65536 (errno 0)\n"
        record = guest_module.socket_buffers(line.format(40000, 2990080) + line.format(40001, 2990080), "ix", ix)
        self.assertEqual(record["sizes"], {"2990080/65536": 2})
        self.assertIn("whatever was asked for", record["sizes_are"])
        # 2048 segments of 1460 bytes to receive, 64 KiB to send
        self.assertEqual(record["effective"], dict(by="stacks/ix inc/lwip/lwipopts.h",
                                                   receive_window=2990080, receive_window_scale=7,
                                                   socket_send_buffer=65536, lwip_send_buffer=65536,
                                                   reported=dict(so_rcvbuf=2990080, so_sndbuf=65536),
                                                   logged_as_reported=True))
        record = guest_module.socket_buffers(line.format(40000, 1048576), "ix", ix)
        self.assertFalse(record["effective"]["logged_as_reported"])
        self.assertIsNone(guest_module.socket_buffers("", "ix", ix)["effective"]["logged_as_reported"])
        # IX's configuration on IX only
        with self.assertRaises(ValueError):
            guest_module.socket_buffers("", "ix")
        with self.assertRaises(ValueError):
            guest_module.socket_buffers("", "linux", ix)

    def test_ix_buffers_are_its_launchers_configurations_where_that_starts_it(self):
        with tempfile.TemporaryDirectory() as scratch:
            (Path(scratch) / "ix.cfg").write_text("mtu=9000\n")
            (Path(scratch) / "config.json").write_text('{"subsystems": []}')
            for stack, extras in (("ix", ["--socket-mux-extras", f"--config {scratch}/ix.cfg"]), ("linux", [])):
                with self.subTest(stack=stack):
                    ctx = SimpleNamespace(case=dict(stack=stack), spdk={},
                                          native=stack_native.Native(stack=stack, owners=1).to_json())
                    GUEST.launched(ctx, dict(argv=["nvmf_tgt_userspace", "--rpc-socket", f"{scratch}/rpc.sock", "--config",
                                                   f"{scratch}/config.json", *extras], env={}, cpus=[0]))
                    record = guest_module.socket_buffers("", stack, ctx.native["ix"])
                    self.assertEqual(record.get("effective", {}).get("receive_window"), 2990080 if extras else None)

    def test_a_refusal_is_judged_against_its_launchers_configurations_where_that_starts_it(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch)
            config = HOST.guest_config(CASES["linux-2"], {}) | dict(socket_buffers=32 << 20)
            (path / "config.json").write_text(json.dumps(spdk_server.target_config(config, "198.18.0.1")))
            (path / "mtcp.conf").write_text("rcvbuf = 33554432\nsndbuf = 33554432\n")
            (path / "fstack.ini").write_text("[freebsd.sysctl]\nkern.ipc.maxsockbuf=67108864\nnet.inet.tcp.recvspace=8192\n")
            def judge(stack, *extras):
                launched = guest_module.launched_buffers(stack, ["nvmf_tgt_userspace", "--config", f"{path}/config.json",
                                                                 *extras], {})
                record = guest_module.socket_buffers(REFUSED, stack, launched=launched)
                return record["effective"], guest_module.receive_buffer_problems(record, stack)
            effective, problems = judge("mtcp", "--socket-mux-extras", f"--mtcp-config {path}/mtcp.conf")
            self.assertEqual((effective["receive_buffer"], effective["requested"], problems), (32 << 20, [32 << 20], []))
            # one that keeps its own size whatever is asked for
            effective, problems = judge("caladan")
            self.assertEqual((effective["receive_buffer"], effective["requested"], problems), (0x1FFFF, [32 << 20], []))
            # F-Stack takes 32 MiB under its launcher's maxsockbuf: refusing it is a problem there
            extras = "--socket-mux-extras", f"--conf={path}/fstack.ini --proc-id=0 --proc-type=primary"
            effective, problems = judge("fstack", *extras)
            self.assertEqual((effective["maximum"], effective["requested"]), (59652323, [32 << 20]))
            self.assertEqual(len(problems), 2)
            self.assertIn("though fstack was asked for 33554432 bytes and takes up to 59652323", problems[1])
            # The shipped and bare settings both refuse 32 MiB but differ in initial receive space.
            (path / "fstack.ini").write_text("[freebsd.sysctl]\nkern.ipc.maxsockbuf=16777216\nnet.inet.tcp.recvspace=8192\n")
            effective, [problem] = judge("fstack", *extras)
            self.assertEqual((effective["maximum"], effective["receive_buffer"]), (14913080, 8192))
            self.assertIn("below the 33344", problem)
            (path / "fstack.ini").write_text("[freebsd.sysctl]\n")
            effective, problems = judge("fstack", *extras)
            self.assertEqual((effective["maximum"], effective["receive_buffer"], problems), (7456540, 65536, []))

    def test_demikernel_is_judged_by_the_authors_window_where_the_launcher_starts_it(self):
        with tempfile.TemporaryDirectory() as scratch:
            config = HOST.guest_config(CASES["linux-2"], {}) | dict(socket_buffers=32 << 20)
            (Path(scratch) / "config.json").write_text(json.dumps(spdk_server.target_config(config, "198.18.0.1")))
            native = stack_native.render("demikernel", stack_native.Server(
                address="198.18.0.1", peer="198.18.0.2", prefix=24, pci="0000:00:03.0", interface="enp0s3", application=[0],
                connections=16, buffers=32 << 20, mac="52:54:00:51:00:01"), Path(scratch), {}, 4420)
            self.assertNotRegex(Path(native.env["CONFIG_PATH"]).read_text(), "receive_window_size|window_scale|send_buffer_size")
            launched = guest_module.launched_buffers(
                "demikernel", ["nvmf_tgt_userspace", "--config", f"{scratch}/config.json"], native.env)
            self.assertEqual(launched, dict(requested=32 << 20))
            # what SPDK's transport asks for with commands of 4 KiB in the capsule, and of 128 KiB
            for size, problems in ((33344, 0), (1 << 20, 1)):
                record = guest_module.socket_buffers(REFUSED.replace("33344", str(size)), "demikernel", launched=launched)
                self.assertEqual((record["effective"]["receive_buffer"], record["effective"]["covers_request"]), (65535, not problems))
                self.assertIn("catnip.yaml naming neither", record["effective"]["by"])
                self.assertEqual(len(guest_module.receive_buffer_problems(record, "demikernel")), problems)

    def test_iip_keeps_its_own_window_whatever_its_launcher_asks_for(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "config.json"
            path.write_text('{"subsystems": []}')
            argv = ["nvmf_tgt_userspace", "--config", str(path)]
            launched = guest_module.launched_buffers("iip", argv, dict(IIP_SOCKET_BUFFERS="33554432"))
            self.assertEqual(launched, guest_module.launched_buffers("iip", argv, {}))
        # what SPDK's transport asks for with 4 KiB in a command, as launched, and with 128 KiB: iip's 1 MiB covers both
        for asked in (33344, 1 << 20):
            record, problems = self.judge_buffers(REFUSED.replace("33344", str(asked)), "iip", launched=launched)
            effective = record["effective"]
            self.assertEqual((effective["receive_buffer"], effective["refused_with"], effective["transport_requested"],
                              effective["covers_request"], problems), (1 << 20, "ENOPROTOOPT", [asked], True, []))
        # more than that isn't covered, and an iip that took the request would no longer be the one listed here
        self.assertEqual(len(self.judge_buffers(REFUSED.replace("33344", str(2 << 20)), "iip", launched=launched)[1]), 1)
        took = "utcp buffers: source port 1 owner 0 requested 33554432 SO_RCVBUF 33554504 (errno 0) SO_SNDBUF 33554432 (errno 0)\n"
        [problem] = self.judge_buffers(took, "iip", launched=launched)[1]
        self.assertIn("iip took SO_RCVBUF of 1 queue pairs", problem)

    def test_a_refusal_is_judged_against_a_fixed_receive_buffer(self):
        judge = self.judge_buffers
        # recorded with what sets the buffer, no problem
        record, problems = judge("accept one connection\n" + REFUSED * 2, "caladan")
        self.assertEqual(problems, [])
        self.assertEqual((record["qpairs"], record["receive_buffer_warnings"], record["sizes_are"]),
                         (0, 2, guest_module.SIZES_FIXED))
        self.assertEqual(record["effective"], dict(
            by=guest_module.FIXED_RECEIVE_BUFFERS["caladan"]["by"], receive_buffer=0x1FFFF, refused_with="ENOPROTOOPT",
            transport_requested=[33344], requested=[2 << 20], covers_request=True))
        # the transport's size counts, not utcp's 2 MiB: a buffer of exactly that size covers it, whatever utcp
        # asked for, and one a byte below fails and says so
        for stack, fixed in guest_module.FIXED_RECEIVE_BUFFERS.items():
            with self.subTest(stack=stack):
                size = fixed["size"]
                self.assertEqual(judge(REFUSED, stack)[1], [])
                record, problems = judge(REFUSED + REFUSED.replace("33344", str(size)), stack)
                self.assertEqual((record["effective"]["transport_requested"], record["effective"]["requested"], problems),
                                 ([33344, size], sorted({2 << 20, max(size, 2 << 20)}), []))
                record, problems = judge(REFUSED + REFUSED.replace("33344", str(size + 1)), stack)
                self.assertFalse(record["effective"]["covers_request"])
                self.assertEqual(len(problems), 1)
                self.assertIn(f"{stack}'s receive buffer of {size} bytes is below the {size + 1} SPDK's transport asked "
                              f"for: {fixed['by']}", problems[0])
        # no queue pair came so far: nothing to cover
        record, problems = judge("", "seastar")
        self.assertEqual((record["effective"]["requested"], record["effective"]["covers_request"], problems),
                         ([], None, []))
        # a stack that took the option has no fixed buffer any more
        took = "utcp buffers: source port 1 owner 0 requested 2097152 SO_RCVBUF 4194304 (errno 0) SO_SNDBUF -1 (errno 92)\n"
        self.assertRegex("\n".join(judge(took, "caladan")[1]), "caladan took SO_RCVBUF of 1 queue pairs")
        # a warning without its size: what was asked is unknown
        with self.assertRaisesRegex(ValueError, "1 warnings of a refused SO_RCVBUF, 0 name the size"):
            judge(guest_module.RECEIVE_BUFFER_WARNING + "\n", "caladan")

    def test_a_refusal_is_judged_against_a_receive_buffer_maximum(self):
        judge, capped = self.judge_buffers, guest_module.CAPPED_RECEIVE_BUFFERS
        took = "utcp buffers: source port 1 owner 0 requested 2097152 SO_RCVBUF 1048576 (errno 0) SO_SNDBUF 1048576 (errno 0)\n"
        self.assertEqual({stack: (kind["maximum"], kind["size"], kind["errno"]) for stack, kind in capped.items()},
                         dict(tas=(1 << 20, 64 << 10, "ENOMEM"), fstack=(14913080, 8192, "ENOBUFS")))
        for stack, kind in capped.items():
            with self.subTest(stack=stack):
                # A refusal of a size above the maximum is allowed only if the kept buffer suffices.
                request = max(kind["maximum"] + 1, 2 << 20)
                warning = REFUSED.replace("33344", str(kind["size"]))
                record, problems = judge(warning * 2, stack, launched=dict(requested=request))
                self.assertEqual(problems, [])
                self.assertEqual((record["receive_buffer_warnings"], record["sizes_are"]), (2, guest_module.SIZES_CAPPED))
                self.assertEqual(record["effective"], dict(
                    by=kind["by"], receive_buffer=kind["size"], refused_with=kind["errno"], transport_requested=[kind["size"]],
                    requested=[request], covers_request=True, maximum=kind["maximum"], maximum_by=kind["maximum_by"]))
                [problem] = judge(REFUSED.replace("33344", str(kind["size"] + 1)), stack, launched=dict(requested=request))[1]
                self.assertIn(f"{stack}'s receive buffer of {kind['size']} bytes is below the {kind['size'] + 1} SPDK's "
                              f"transport asked for", problem)
                # an SO_RCVBUF it took is its own, and logged
                record, problems = judge(took, stack)
                self.assertEqual((record["qpairs"], problems), (1, []))
                self.assertNotIn("effective", record)
                # a refusal of no more than the maximum: once that is 2 MiB, utcp's request is within it
                for maximum, refused in (((2 << 20) - 1, 0), (2 << 20, 1), (4 << 20, 1)):
                    with patch.dict(capped, {stack: dict(kind, maximum=maximum)}):
                        problems = judge(warning, stack)[1]
                    self.assertEqual(len(problems), refused, problems)
                    if refused:
                        self.assertIn(f"{stack} was asked for 2097152 bytes and takes up to {maximum}", problems[0])
                with self.assertRaisesRegex(ValueError, "1 warnings of a refused SO_RCVBUF, 0 name the size"):
                    judge(guest_module.RECEIVE_BUFFER_WARNING + "\n", stack)

    def test_a_refusal_everywhere_else_is_a_problem(self):
        judge = self.judge_buffers
        ix = dict(config=dict(mtu=1500), tcp=stack_native.ix_tcp())
        self.assertFalse(set(guest_module.FIXED_RECEIVE_BUFFERS) & set(guest_module.CAPPED_RECEIVE_BUFFERS))
        others = set(stacks.STACKS) - set(guest_module.FIXED_RECEIVE_BUFFERS) - set(guest_module.CAPPED_RECEIVE_BUFFERS)
        self.assertEqual(sorted(others), ["gvisor", "ix", "linux", "ntcp"])
        for stack in others:
            with self.subTest(stack=stack):
                record, problems = judge(REFUSED, stack, ix=ix if stack == "ix" else None)
                self.assertEqual(problems, ["SPDK warned 1 times that the sock refused SO_RCVBUF "
                                            "('Unable to allocate enough memory for receive buffer')"])
        self.assertEqual(len(judge(REFUSED, "linux", stock=True)[1]), 1)

    def judge_buffers(self, text, stack, **how):
        record = guest_module.socket_buffers(text, stack, **how)
        return record, guest_module.receive_buffer_problems(record, stack)

    def test_utcp_buffer_lines_after_a_partial_line(self):
        # each line after a partial line IX left in run 20261113T230435Z-69368764a8f7's logs (IX_PARTIALS)
        line = "utcp buffers: source port {} owner {} requested 2097152 SO_RCVBUF 425984 (errno 0) SO_SNDBUF 425984 (errno 0)"
        text = "".join(f"{partial}{line.format(40000 + owner, owner)}\n" for owner, partial in enumerate(IX_PARTIALS))
        lines = guest_module.buffer_lines(text)
        self.assertEqual([(found["source_port"], found["owner"]) for found in lines], [(40000, 0), (40001, 1), (40002, 2)])
        # the marker up to its line's end only
        self.assertEqual(guest_module.buffer_lines(line.format(40000, 0) + " more\n"), [])


# What sets each size of FIXED_RECEIVE_BUFFERS and CAPPED_RECEIVE_BUFFERS: the stack's source, and its line with
# the bytes.
BUFFER_SIZES = {"caladan": ("runtime/net/tcp.h", r"^#define TCP_DEFAULT_WIN\s+(\w+)$"),
                "seastar": ("include/seastar/net/tcp.hh", r"^ +size_t max_receive_buf_size = (\w+);$"),
                "vpp": ("src/vcl/vcl_cfg.c", r"^  vcl_cfg->rx_fifo_size = \((1 << \d+)\);$"),
                "iip": ("iip/main.c", r"^#define IIP_CONF_TCP_RX_BUF_CAPACITY\s+\((0x[0-9a-fA-F]+)\)$"),
                "demikernel": ("src/inetstack/config/tcp.rs", r"^ +receive_window_size: (0x\w+),$"),
                "mtcp": ("mtcp/src/core.c", r"RBManagerCreate\(mtcp, (CONFIG\.rcvbuf_size), "),
                "tas": ("tas/config.c", r"parse_int64\(optarg, &(c->tcp_rxbuf_len)\)"),
                "fstack": ("config.ini", r"^net\.inet\.tcp\.recvspace=(\d+)$")}
# And each maximum of CAPPED_RECEIVE_BUFFERS (F-Stack's of its constants).
BUFFER_MAXIMA = {"tas": ("lib/sockets/control.c", r"^    if \(res <= ([\d *]+)\) \{$"),
                 "fstack": ("freebsd/kern/uipc_sockbuf.c",
                            r"^#define\s+BUF_MAX_ADJ\(_sz\)\s+\(\(\(u_quad_t\)\(_sz\)\) \* (MCLBYTES / \(MSIZE \+ MCLBYTES\))\)$")}


def c_bytes(text):
    """The value of a C constant of factors, or of a shift ("1024 * 1024", "0x2000000", "1 << 20")."""
    base, _, shift = text.partition("<<")
    return math.prod(int(factor, 0) for factor in base.split("*")) << int(shift or 0)


def refuses_receive_buffer(source):
    """The errno with which the socket-mux adapter `source` (its text) refuses SO_RCVBUF, None where it has the
    option: it names SO_RCVBUF, or its mux_setsockopt has no refusal of its own for every option it does not
    name (a guard of the options it takes, or its last statement), as where it hands them to the stack. An option
    that no launcher's setting reaches (iip's buffer_option()) is none here."""
    source = re.sub(r"/\* Only with socket_buffers\..*?^}\n", "", source, flags=re.M | re.S)
    body = re.search(r"^int mux_setsockopt\([^)]*\)(?: try)?\s*(\{[^\n]*\}$|\{\n.*?^\})", source, re.M | re.S)
    assert body, "no mux_setsockopt"
    guard = re.search(r"if \((?:!\(level == |level != )[^;{}]*\)\s*(?:return fail|reject)\((E\w+)\);", body[1])
    last = re.search(r"(?:return fail\((E\w+)\);|errno = (E\w+);\s*return -1;)\s*\}$", body[1])
    if "SO_RCVBUF" in source or not (guard or last):
        return None
    return guard[1] if guard else last[1] or last[2]


@unittest.skipUnless((HERE.parents[2] / "frameworks/socket-mux/src").is_dir(),
                     "needs the checkout's frameworks/, stacks/ and benchmarks/ (the plugin's selftest derivation has them)")
class ReceiveBuffersSourceTest(unittest.TestCase):
    """FIXED_RECEIVE_BUFFERS is what the sources say: the stacks whose adapter has no SO_RCVBUF, the errno it
    refuses it with and the size and place of the buffer; an adapter that gains the option fails here. So is
    CAPPED_RECEIVE_BUFFERS: the maximum, the errno above it and the buffer kept."""
    ROOT = HERE.parents[2]

    def source(self, stack, name):
        return (self.ROOT / "stacks" / stack / name).read_text()

    def place(self, stack, name, line):
        """The one line of the stack's source `name` that matches `line`: how a record cites it, and its group."""
        lines = enumerate(self.source(stack, name).splitlines(), 1)
        [(number, found)] = [(i, m) for i, m in ((i, re.search(line, text)) for i, text in lines) if m]
        return f"(stacks/{stack} {name}:{number})", found[1]

    def configured(self, *names):
        """What stacks.native.configure() writes and passes for each of the stacks `names`, as one text."""
        texts = {}
        for stack in names:
            with tempfile.TemporaryDirectory() as scratch:
                native = stack_native.configure(stack, 1, scratch, dict(backendLibs=scratch, custom_dpdk=scratch), "enp0s3",
                                                4420, mac="52:54:00:51:00:01")
                texts[stack] = "\n".join([Path(name).read_text() for name in native.files] + native.args
                                         + (native.daemon.argv if native.daemon else []))
        return texts

    def adapter(self, stack):
        return (self.ROOT / "frameworks/socket-mux/src" / (stack + (".cc" if stack == "seastar" else ".c"))).read_text()

    def test_the_list_is_the_adapters_without_the_option(self):
        found = {stack: refuses_receive_buffer(self.adapter(stack)) for stack in stacks.STACKS}
        self.assertEqual({stack: errno for stack, errno in found.items() if errno},
                         {stack: fixed["errno"] for stack, fixed in guest_module.FIXED_RECEIVE_BUFFERS.items()})

    def test_an_adapter_that_gains_the_option_is_noticed(self):
        for stack, old, new in (
                ("caladan", "option == SO_RCVLOWAT)) &&", "option == SO_RCVLOWAT || option == SO_RCVBUF)) &&"),
                ("seastar", "option == SO_RCVLOWAT)) &&", "option == SO_RCVLOWAT || option == SO_RCVBUF)) &&"),
                ("iip", "if (level != SOL_SOCKET || option != SO_LINGER) return fail(ENOPROTOOPT);\n    if (!value) return",
                 "if (option != SO_LINGER) return iip_setsockopt(fd, level, option, value, len);\n    if (!value) return"),
                ("vpp", "    return fail(ENOPROTOOPT);\n}\nint mux_getsockopt", "    return attr(fd, opt, value, len);\n}\n"
                 "int mux_getsockopt"),
                ("demikernel", "    return fail(ENOPROTOOPT);\n}\nint mux_socket_process_error",
                 "    return demi_setsockopt(fd, level, opt, value, len);\n}\nint mux_socket_process_error"),
                ("mtcp", "    errno = ENOTSUP;\n    return -1;\n}\n\nint mux_remote_getsockname",
                 "    return mtcp_setsockopt(mtcp_context, sockfd, level, optname, optval, optlen);\n}\n\n"
                 "int mux_remote_getsockname")):
            with self.subTest(stack=stack):
                source = self.adapter(stack)
                self.assertEqual(source.count(old), 1)
                self.assertIsNotNone(refuses_receive_buffer(source))
                self.assertIsNone(refuses_receive_buffer(source.replace(old, new)))

    def test_the_sizes_are_the_sources_and_the_configurations(self):
        buffers = guest_module.FIXED_RECEIVE_BUFFERS | guest_module.CAPPED_RECEIVE_BUFFERS
        self.assertEqual(set(BUFFER_SIZES), set(buffers))
        configured = self.configured("mtcp", "vpp", "demikernel", "tas", "fstack")
        for stack, buffer in buffers.items():
            with self.subTest(stack=stack):
                place, value = self.place(stack, *BUFFER_SIZES[stack])
                self.assertIn(place, buffer["by"])
                if stack == "mtcp":
                    value = re.search(r"^rcvbuf = (\d+)$", configured[stack], re.M)[1]
                elif stack == "tas":
                    value = re.search(r"^--tcp-rxbuf-len=(\d+)$", configured[stack], re.M)[1]
                self.assertEqual(c_bytes(value), buffer["size"])
        # the defaults hold: the configurations set none
        self.assertNotIn("fifo-size", configured["vpp"])
        self.assertNotRegex(configured["demikernel"], "receive_window_size|window_scale")
        self.assertEqual(re.findall(r"^ +window_scale: (\d+),$", self.source("demikernel", BUFFER_SIZES["demikernel"][0]),
                                    re.M), ["0"])
        self.assertEqual(re.findall(r"^net\.inet\.tcp\.recvspace=(\d+)$", configured["fstack"], re.M), ["8192"])
        self.assertEqual(re.findall(r"^kern\.ipc\.maxsockbuf=(\d+)$", configured["fstack"], re.M), ["16777216"])

    def test_the_maxima_and_their_errnos_are_the_sources(self):
        capped = guest_module.CAPPED_RECEIVE_BUFFERS
        self.assertEqual(set(BUFFER_MAXIMA), set(capped))
        found = {stack: self.place(stack, *line) for stack, line in BUFFER_MAXIMA.items()}
        for stack, (place, _) in found.items():
            self.assertIn(place, capped[stack]["maximum_by"])
        # the option reaches the stack: the adapters hand it on
        self.assertIn("int rc = tas_setsockopt(sockfd, level, optname, optval, optlen);", self.adapter("tas"))
        self.assertRegex(self.adapter("fstack"), r"case SO_RCVBUF:[^}]*return sizeof\(int\);")
        self.assertIn(": ff_setsockopt(fd, level, opt, value, len);", self.adapter("fstack"))
        # TAS: one check for SO_RCVBUF and SO_SNDBUF
        self.assertEqual(c_bytes(found["tas"][1]), capped["tas"]["maximum"])
        control = self.source("tas", BUFFER_MAXIMA["tas"][0])
        option = re.search(r"\(optname == SO_RCVBUF \|\| optname == SO_SNDBUF\)\)\s*\{\s*if \(optlen < .*?\n  \} else if",
                           control[control.index("int tas_setsockopt("):], re.S)[0]
        self.assertEqual(re.search(r"if \(res <= [\d *]+\) \{\s*ret = 0;\s*\} else \{\s*errno = (E\w+);", option)[1],
                         capped["tas"]["errno"])
        # F-Stack: SO_RCVBUF and autotuning reserve through sbreserve_locked, which refuses above sb_max_adj
        param, sockbuf, tcp_input = (self.source("fstack", f"freebsd/{name}") for name in (
            "sys/param.h", "kern/uipc_sockbuf.c", "netinet/tcp_input.c"))
        msize = int(re.search(r"^#define\s+MSIZE\s+(\d+)\s", param, re.M)[1])
        self.assertRegex(param, r"(?m)^#define MCLBYTES\s+\(1 << MCLSHIFT\)\s")
        cluster = 1 << int(re.search(r"^#define MCLSHIFT\s+(\d+)\s", param, re.M)[1])
        sb_max = c_bytes(re.search(r"^#define\s+SB_MAX\s+\(([\d*]+)\)", self.source("fstack", "freebsd/sys/sockbuf.h"), re.M)[1])
        self.assertEqual(sb_max * cluster // (msize + cluster), 7456540)
        self.assertEqual(16777216 * cluster // (msize + cluster), capped["fstack"]["maximum"])
        self.assertRegex(sockbuf, r"if \(cc > BUF_MAX_ADJ\(buf_max\)\)\s*return \(false\);")
        self.assertRegex(sockbuf, r"return \(sbreserve_locked_limit\(so, which, cc, sb_max, td\)\);")
        self.assertEqual(re.search(r"if \(!sbreserve_locked\(so, wh, cc, curthread\)\)\s*error = (E\w+);", sockbuf)[1],
                         capped["fstack"]["errno"])
        self.assertRegex(tcp_input, r"if \(!sbreserve_locked\(so, SO_RCV,\s*newsize, NULL\)\)\s*"
                                    r"so->so_rcv\.sb_flags &= ~SB_AUTOSIZE;")
        self.assertRegex(tcp_input, r"(?m)^VNET_DEFINE\(int, tcp_do_autorcvbuf\) = 1;$")

    def test_utcp_asks_for_its_default_at_least(self):
        header = (self.ROOT / "benchmarks/spdk/src/userspace_tcp/sock_internal.h").read_text()
        size = re.search(r"^#define DEFAULT_SO_RCVBUF_SIZE \(([\d *]+)\)$", header, re.M)[1]
        self.assertEqual(c_bytes(size), guest_module.UTCP_RECEIVE_BUFFER)
        config = spdk_server.target_config(HOST.guest_config(CASES["linux-1"], {}), "198.18.0.1")
        self.assertNotIn("sock_impl_set_options", json.dumps(config))


class ReceiveWindowsTest(unittest.TestCase):
    """The hook with a fake tcpdump and a fake sampler, real processes."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = self.tmp / "root"
        (self.root / "bin").mkdir(parents=True)
        frames = [tcp_frame("198.18.0.1", "198.18.0.2", 4420, 50000, 0x12, 65535, wscale=2),
                  tcp_frame("198.18.0.1", "198.18.0.2", 4420, 50000, 0x10, 53248)]
        (self.tmp / "capture.pcap").write_bytes(pcap(frames))
        tcpdump = self.root / guest_module.TCPDUMP
        tcpdump.write_text(f"#!{sys.executable}\n" + textwrap.dedent(f'''\
            import shutil, sys, time
            print("listening on enp0s4", file=sys.stderr, flush=True)
            shutil.copy({str(self.tmp / "capture.pcap")!r}, sys.argv[sys.argv.index("-w") + 1])
            time.sleep(60)
        '''))
        tcpdump.chmod(0o755)
        samples = [dict(at=1.0, after_seconds=1.5, error=None, connections=windows.parse_ss(SS_TWO)),
                   dict(at=2.0, after_seconds=28.0, error="ss exited with status 1: x", connections=None)]
        for record, clamp in zip(samples[0]["connections"], (212992, 340787)):
            record.update(window_clamp=clamp, ratio=windows.ratio(clamp, record["rb"]))
        (self.tmp / "samples.json").write_text(json.dumps(dict(port=4420, samples=samples)))
        self.python = self.tmp / "python"
        self.python.write_text(f"#!{sys.executable}\n" + textwrap.dedent(f'''\
            import os, shutil, sys, time
            out = sys.argv[sys.argv.index("--out") + 1]
            shutil.copy({str(self.tmp / "samples.json")!r}, out + ".partial")
            os.replace(out + ".partial", out)  # window() goes on as soon as the file is there
            time.sleep(60)
        '''))
        self.python.chmod(0o755)
        self.log = self.tmp / "server.log"
        self.log.write_text("utcp buffers: source port 1 owner 0 requested 2097152 SO_RCVBUF 425984 (errno 0) "
                            "SO_SNDBUF 425984 (errno 0)\n")
        self.ctx = SimpleNamespace(work=self.tmp, server=SimpleNamespace(log=self.log), config=dict(
                                       port=4420, seconds=dict(kill=5)), server_address="198.18.0.1",
                                   client_interface="enp0s4", cpus=dict(observer=[16]), start=self.start,
                                   server_argv=lambda argv, cpus: (self.argvs.append((cpus, argv)), argv)[1],
                                   client_argv=lambda argv, cpus=None: (self.argvs.append((cpus, argv)), argv)[1],
                                   signal=lambda proc, sig: proc.send_signal(sig),
                                   wait=lambda proc, seconds: proc.wait(seconds))
        self.argvs, self.procs = [], []

    def start(self, argv, name):
        log = self.tmp / f"{name}.log"
        with log.open("wb") as out:
            proc = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT)
        self.procs.append(proc)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        return proc, log

    def window(self, hook, more_log=""):
        state = hook.begin(self.ctx, "w")
        sampler, deadline = state["sampler"], time.monotonic() + 10
        while sampler and sampler["proc"].poll() is None and not (self.tmp / "w-sockets.json").exists():
            self.assertLess(time.monotonic(), deadline, "the fake sampler wrote nothing")
            time.sleep(0.02)
        with self.log.open("a") as log:
            log.write(more_log)
        fields, problems = hook.end(self.ctx, "w", state)
        return hook.complete(fields, {}), problems

    def test_a_kernel_stacks_window(self):
        hook = guest_module.ReceiveWindows(self.root, str(self.python), True, 30)
        line = "utcp buffers: source port 2 owner 1 requested 2097152 SO_RCVBUF 425984 (errno 0) SO_SNDBUF 425984 (errno 0)\n"
        (fields, marks, deviations), problems = self.window(hook, line * 2)
        self.assertEqual((problems, marks, deviations), ([], {}, []))
        # the capture: on the observer CPU, the target's segments to the client
        capture = fields["capture"]
        self.assertEqual(capture["connections"], {"50000": dict(wscale=2, syn_ack_window=65535, segments=1,
                                                                 median=212992, max=212992)})
        self.assertEqual((capture["error"], capture["ended_by_itself"], capture["summary"]["max"]), (None, False, 212992))
        self.assertEqual([cpus for cpus, _ in self.argvs], [[16], "observer"])
        self.assertIn("tcp and src host 198.18.0.1 and src port 4420", self.argvs[0][1])
        self.assertEqual(self.argvs[1][1][1:3], ["-I", str(guest_module.WINDOWS)])
        self.assertEqual(self.argvs[1][1][-4:-1], ["1.5", "28.0", "--out"])
        # the sampler's samples and their spreads
        sockets = fields["sockets"]
        self.assertEqual([s["error"] for s in sockets["samples"]], [None, "ss exited with status 1: x"])
        early, late = sockets["summary"]
        self.assertEqual(early["connections"], 2)
        self.assertEqual((early["ratio"]["min"], early["ratio"]["max"]), (128.0, 340787 * 256 / 425984))
        self.assertAlmostEqual(early["gap"]["min"], 0.0)
        self.assertEqual(early["ssthresh_per_rb"]["count"], 2)
        self.assertEqual((late["connections"], late["ratio"]), (None, None))
        # only the window's queue pairs' buffer lines
        self.assertEqual(fields["buffers"], dict(qpairs=2, sizes={"425984/425984": 2}))
        self.assertTrue(all(proc.poll() is not None for proc in self.procs))

    def test_a_user_space_stacks_window_and_missing_tools_are_recorded_never_problems(self):
        (self.root / guest_module.TCPDUMP).unlink()
        hook = guest_module.ReceiveWindows(self.root, str(self.python), False, 30)
        (fields, _, _), problems = self.window(hook)
        self.assertEqual(problems, [])
        self.assertEqual(fields["capture"]["error"], f"the guest root has no {guest_module.TCPDUMP}")
        self.assertIsNone(fields["sockets"]["samples"])
        self.assertIn("not the kernel's", fields["sockets"]["unknown"])
        self.assertEqual(self.procs, [])
        # a sampler that never writes a sample: recorded, no problem
        self.python.write_text("#!/bin/sh\nexit 3\n")
        hook = guest_module.ReceiveWindows(self.root, str(self.python), True, 30)
        (fields, _, _), problems = self.window(hook)
        self.assertEqual((problems, fields["sockets"]["exit_status"], fields["sockets"]["samples"]), ([], 3, None))
        self.assertIn("no samples", fields["sockets"]["error"])


class SegmentCaptureTest(unittest.TestCase):
    """The opt-in segment capture with a fake tcpdump and ethtool output, real processes."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root, self.out = self.tmp / "root", self.tmp / "out"
        (self.root / "bin").mkdir(parents=True)
        self.out.mkdir()
        self.tcpdump(exit_after=None)
        self.argvs, self.procs, self.runs = [], [], []
        self.ctx = SimpleNamespace(out=self.out, config=dict(port=4420, seconds=dict(kill=5)),
                                   server_address="198.18.0.1", client_interface="enp0s4", cpus=dict(observer=[16]),
                                   start=self.start, run=self.fake_run,
                                   client_argv=lambda argv, cpus=None: (self.argvs.append((cpus, argv)), argv)[1],
                                   signal=lambda proc, sig: proc.send_signal(sig),
                                   wait=lambda proc, seconds: proc.wait(seconds))

    def tcpdump(self, exit_after, status=0, listening=True):
        """A fake tcpdump that writes its pcap, says that it listens (the test may stop it from then on),
        then sleeps, or exits `status` after `exit_after` s."""
        tcpdump = self.root / guest_module.TCPDUMP
        tcpdump.write_text(f"#!{sys.executable}\n" + textwrap.dedent(f'''\
            import signal, sys, time
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
            open(sys.argv[sys.argv.index("-w") + 1], "wb").write(b"pcap")
            if {listening!r}:
                print("listening on enp0s4", file=sys.stderr, flush=True)
            time.sleep({60 if exit_after is None else exit_after!r})
            sys.exit({status!r})
        '''))
        tcpdump.chmod(0o755)

    def start(self, argv, name):
        log = self.tmp / f"{name}.log"
        with log.open("wb") as out:
            proc = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT)
        self.procs.append(proc)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        return proc, log

    def fake_run(self, argv, name, seconds, check=False):
        self.runs.append((argv, name, seconds, check))
        return 0, ("Features for enp0s4:\ngeneric-receive-offload: on\nlarge-receive-offload: off [fixed]\n"
                   "rx-gro-hw: off\ntcp-segmentation-offload: on\n")

    def test_a_window_is_captured_both_ways_and_kept_with_the_offloads(self):
        hook = guest_module.SegmentCapture(self.root)
        state = hook.begin(self.ctx, "4k-randread-closed-loop-8")
        fields, problems = hook.end(self.ctx, "4k-randread-closed-loop-8", state)
        self.assertEqual(problems, [])
        argv = self.argvs[-1][1]
        self.assertEqual(self.argvs[-1][0], [16])
        self.assertEqual(argv[-1], "tcp and host 198.18.0.1 and port 4420")
        self.assertNotIn("-Q", argv)
        for flag, value in (("-s", "128"), ("-G", "5"), ("-W", "1"), ("-c", "400000"), ("-i", "enp0s4")):
            self.assertEqual(argv[argv.index(flag) + 1], value, flag)
        self.assertEqual(self.runs[0][0], ["ethtool", "-k", "enp0s4"])
        self.assertEqual(fields["pcap"], "4k-randread-closed-loop-8-segments.pcap")
        self.assertEqual((self.out / fields["pcap"]).read_bytes(), b"pcap")
        self.assertEqual((fields["bytes"], fields["exit_status"], fields["ended_by_itself"]), (4, 0, False))
        self.assertEqual(fields["offloads"], {"generic-receive-offload": dict(on=True, fixed=False),
                                              "large-receive-offload": dict(on=False, fixed=True),
                                              "rx-gro-hw": dict(on=False, fixed=False)})
        json.dumps(fields)

    def test_a_capture_that_ends_itself_is_kept_and_one_that_fails_is_a_problem(self):
        hook = guest_module.SegmentCapture(self.root)
        self.tcpdump(exit_after=0)
        state = hook.begin(self.ctx, "w")
        state["proc"].wait(10)
        fields, problems = hook.end(self.ctx, "w", state)
        self.assertEqual((problems, fields["ended_by_itself"], fields["exit_status"]), ([], True, 0))
        self.tcpdump(exit_after=0, status=2)
        state = hook.begin(self.ctx, "w2")
        state["proc"].wait(10)
        _, problems = hook.end(self.ctx, "w2", state)
        self.assertEqual(len(problems), 1)
        self.assertIn("tcpdump exited with status 2", problems[0])
        # one that never captures fails the window at once
        self.tcpdump(exit_after=0, status=1, listening=False)
        with self.assertRaisesRegex(RuntimeError, "segment capture did not start"):
            hook.begin(self.ctx, "w3")

    def test_workloads_are_all_or_those_chosen(self):
        config = dict(nqn="n", nsid=1, blocks=8, transport=dict(in_capsule_data_size=4096))
        self.assertEqual([w.name for w in guest_module.workloads(config)], list(guest_module.WORKLOADS))
        self.assertEqual([w.name for w in guest_module.workloads(dict(config, workloads=["4k-randread"]))],
                         ["4k-randread"])
        for bad in ([], ["read"]):
            with self.assertRaisesRegex(ValueError, "some of"):
                guest_module.workloads(dict(config, workloads=bad))


class MeasureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.fields, self.profiles, self.perf = {}, [], []
        host_case = replace(CASES["linux-4"], measure=True)
        self.ctx = SimpleNamespace(work=self.tmp, out=self.tmp,
                                   paths={"roots": dict(guest=str(self.tmp), load=str(self.tmp), client="/c")},
                                   cpus={"peer": [9, 10, 11, 12, 13, 14, 15]}, server_address="198.18.0.1",
                                   case=dict(owners=4, stack="linux"), config=HOST.guest_config(host_case, {}),
                                   client_argv=lambda argv, cpus=None: argv, measure_results=self.results,
                                   record_measure_window=lambda name, start, end: None,
                                   load_hook=None, spdk={}, spdk_rpc=self.tmp / "rpc.sock", server=None,
                                   server_argv=lambda argv, cpus: argv, start=self.refuse)
        self.verify_code = 0

    def results(self, **fields):
        self.fields.update(fields)

    def refuse(self, argv, name):
        raise OSError(f"{name}: no process starts here")

    def bounded(self, ctx, argv, name, seconds, stdout=None):
        if name.startswith("perf-"):
            self.perf.append(argv)
            Path(stdout).write_text(PERF_OUTPUT)
            # a polling worker: 990 of the run's 1000 ticks busy
            self.write_stat(self.ticks[0] + 990, self.ticks[1] + 10)
            return 0, ""
        profile = profile_toml.loads(Path(argv[-1]).read_text())
        self.profiles.append(profile)
        Path(profile["output"]["file"]).write_text(json.dumps(xylem_result(profile, 200000.0, 100.0)))
        return (self.verify_code if name == "verify" else 0), ""

    def write_stat(self, busy, idle):
        """The fake /proc/stat: `busy` ticks of user time and `idle` idle ones on every guest CPU so far."""
        self.ticks = busy, idle
        self.stat.write_text("cpu  0 0 0 0 0 0 0 0 0 0\n" + "".join(f"cpu{cpu} {busy} 0 0 {idle} 0 0 0 0 0 0\n"
                                                               for cpu in range(17)))

    def run_measure(self):
        self.stat = self.tmp / "stat"
        self.write_stat(0, 1000)
        with patch.object(GUEST, "bounded", side_effect=self.bounded), \
                patch.object(load, "bounded", side_effect=self.bounded), \
                patch.dict(type(GUEST).parity.__globals__, PROC_STAT=self.stat), \
                patch.object(guest_module.PollGroups, "read", return_value={"g0": dict(io_qpairs=1,
                                                                                         completed_nvme_io=5)}), \
                patch.dict(type(GUEST).measure.__globals__, rpc=self.rpc):
            return GUEST.measure(self.ctx)

    def rpc(self, path, method, params=None, timeout=10.0):
        if method != "framework_get_reactors":
            raise OSError(f"{method}: no target here")
        return dict(reactors=[dict(lcore=0, lw_threads=[dict(name="app_thread"), dict(name="g0")])])

    def test_verify_sweep_and_parity(self):
        self.assertEqual(self.run_measure(), [])
        verify = self.profiles[0]["traffic_groups"][0]
        self.assertEqual((verify["protocol_config"]["verify"], verify["threads"], verify["connections_per_thread"],
                          verify["max_pending_per_connection"]), (True, [9, 10, 11, 12], 2, 4))
        self.assertEqual(self.fields["verify"]["throughput_rps"], 200000.0)
        self.assertEqual(len(self.fields["points"]), 15)
        self.assertEqual(len(self.profiles), 1 + 30)
        for point in self.fields["points"]:
            self.assertEqual(point["poll_groups"], dict(groups={"g0": dict(io_qpairs=0, completed_nvme_io=0)}))
            # recorded only: no tcpdump in the guest root, no sampler started
            receive = point["receive_windows"]
            self.assertEqual(receive["capture"]["error"], f"the guest root has no {guest_module.TCPDUMP}")
            self.assertIn("no process starts here", receive["sockets"]["error"])
            self.assertTrue(point["valid"])
        # 4k at concurrency 128: 8 queues of depth 16 over 4 threads
        point = next(p for p in self.fields["points"] if p["window"] == "4k-randread-closed-loop-128")
        self.assertEqual((point["connections"], point["pending"]), (8, 16))
        self.assertEqual((point["load_threads"]["cpus"], point["load_threads"]["connections_per_thread"]), ([9, 10, 11, 12], [2] * 4))
        # every point's load threads on the first LOAD_THREADS peer CPUs only
        self.assertTrue(all(set(p["load_threads"]["cpus"]) <= {9, 10, 11, 12} for p in self.fields["points"]))
        parity = self.fields["parity"]
        self.assertEqual([p["workload"] for p in parity], list(HOST.load_workloads))
        first = parity[0]
        self.assertEqual((first["threads"], first["queues_per_thread"], first["pending"]), (4, 2, 16))
        # no Observer here: the Xylem point has no client_bound mark
        self.assertEqual(first["xylem"], dict(windows=["4k-randread-closed-loop-128"], throughput_rps=200000.0,
                                              mib_s=200000.0 * 4096 / 2 ** 20, mean_us=100.0,
                                              load_cpus=[9, 10, 11, 12], client_bound=[None], lower_bound=None))
        # perf on the Xylem point's load CPUs, busy by its polling, never marked client_bound
        self.assertEqual(first["client"], dict(cpus=[9, 10, 11, 12], bound=None, why=guest_module.PERF_POLLS,
                                               busy={str(cpu): 0.99 for cpu in (9, 10, 11, 12)}))
        self.assertEqual(parity[2]["client"]["cpus"], parity[2]["xylem"]["load_cpus"])
        self.assertEqual([p["write_data"] for p in self.fields["points"] if p["concurrency"] == 128],
                         [None, "in_capsule", "r2t"])
        self.assertEqual(self.fields["cpu_accounting"], guest_module.REACTORS_POLL)
        bounds = self.fields["client_bound"]
        self.assertEqual(len(bounds), 15)
        self.assertEqual({(b["mode"], b["lower_bound"]) for b in bounds}, {("closed-loop", None), ("poisson", None)})
        # where perf's queues were placed: each poll group over its run, with its reactor's lcore
        self.assertEqual(first["poll_groups"], {"g0": dict(io_qpairs=0, completed_nvme_io=0, lcore=0)})
        self.assertEqual(first["perf"]["total"]["iops"], 234446.83)
        self.assertAlmostEqual(first["ratio"]["iops"], 200000.0 / 234446.83)
        self.assertAlmostEqual(first["ratio"]["mean_latency"], 100.0 / 136.46)
        self.assertEqual(parity[2]["xylem"]["mib_s"], 200000.0 * 65536 / 2 ** 20)
        self.assertEqual([argv[argv.index("-w") + 1] for argv in self.perf], ["randread", "randwrite", "write"])
        self.assertEqual(self.fields["problems"], [])

    def test_client_bound_points_are_lower_bounds(self):
        def point(window, bound, valid=True):
            return dict(window=window, valid=valid, **({} if bound == "unmarked" else dict(client_bound=bound)))
        found = guest_module.client_bounds({
            ("4k-randread", "closed-loop", 128, None): [point("a-r1", False), point("a-r2", True)],
            ("4k-randread", "closed-loop", 8, None): [point("b-r1", False), point("b-r2", True, False)],
            ("4k-randread", "closed-loop", 1, None): [point("c", "unmarked")],
            ("4k-randread", "poisson", 32, "case-peak"): [point("d", "unmarked")]})
        self.assertEqual([(b["concurrency"], b["windows"], b["client_bound"], b["lower_bound"]) for b in found],
                         [(128, ["a-r1", "a-r2"], [False, True], True),
                          # an invalid repetition's mark counts for nothing
                          (8, ["b-r1", "b-r2"], [False, True], False),
                          (1, ["c"], [None], None), (32, ["d"], [None], None)])
        self.assertIn("arrival conformance", found[3]["why"])
        self.assertEqual(found[3]["rate_source"], "case-peak")
        self.assertEqual([guest_module.lower_bound(m) for m in ([], [None, False], [False, False], [None, True])],
                         [None, None, False, True])

    def test_busy_fractions(self):
        before = guest_module.cpu_ticks("cpu  9 9 9 9 9 9 9 9\ncpu9 10 0 10 70 10 0 0 0 0 0\ncpu10 0 0 0 5 0 0 0 0\n", [9, 10])
        after = guest_module.cpu_ticks("cpu9 40 0 20 90 20 10 10 10 0 0\ncpu10 0 0 0 5 0 0 0 0\n", [9, 10])
        # cpu9: 70 of 100 ticks neither idle nor iowait; cpu10: no tick
        self.assertEqual(guest_module.busy_fractions(before, after), {"9": 0.7, "10": None})
        with self.assertRaises(ValueError):
            guest_module.cpu_ticks("cpu9 0 0 0 0 0 0 0 0\n", [9, 11])

    def test_a_failed_readback_stops_before_the_sweep(self):
        self.verify_code = 3
        problems = self.run_measure()
        self.assertEqual(len(problems), 1)
        self.assertIn("readback-compare", problems[0])
        self.assertEqual((len(self.profiles), self.perf, self.fields["points"]), (1, [], []))

    def test_placement_counts_admin_queues(self):
        hook = guest_module.NvmeOwnerStats(self.tmp / "stats.json")
        fields = dict(owners={"0": dict(accepted=6), "1": dict(accepted=6)})
        # one admin queue per load thread of the point (its record's `load`)
        point = dict(connections=8, load_threads=load.load_threads([9, 10, 11, 12], 8))
        fields, marks, deviations = hook.complete(fields, point)
        self.assertEqual((fields["accepted"], fields["connections"], fields["flags"]), (12, 12, []))
        self.assertEqual((fields["io_connections"], fields["admin_connections"], marks), (8, 4, dict(placement="6-6")))
        fields, _, _ = hook.complete(dict(owners={"0": dict(accepted=3)}),
                                     dict(connections=8, load_threads=load.load_threads([9, 10], 8)))
        self.assertEqual(fields["flags"], ["3 connections accepted in the window, the point's run opened 10"])
        unknown = dict(owners=None, unknown="x")
        self.assertEqual(hook.complete(unknown, dict(connections=1)), (unknown, {}, []))

    def test_poll_groups(self):
        hook = guest_module.PollGroups(self.tmp / "rpc.sock", 1)
        with patch.object(hook, "read", side_effect=[{"a": dict(io_qpairs=1, completed_nvme_io=2)},
                                                     {"a": dict(io_qpairs=3, completed_nvme_io=9)}]):
            state = hook.begin(self.ctx, "w")
            self.assertEqual(hook.end(self.ctx, "w", state), (dict(groups={"a": dict(io_qpairs=2,
                                                                                     completed_nvme_io=7)}), []))
        fields, problems = hook.end(self.ctx, "w", {"a": {}})
        self.assertEqual(fields, dict(groups=None))
        self.assertIn("nvmf_get_stats", problems[0])


    def test_the_profiled_owner_holds_the_most_io_queues_now(self):
        # SPDK v23.05's framework_get_reactors and nvmf_get_stats: poll group k need not run on lcore k
        reactors = [dict(lcore=lcore, lw_threads=[dict(name="app_thread", id=1)] * (lcore == 0)
                         + [dict(name=f"nvmf_tgt_poll_group_{(lcore - 1) % 4}", id=lcore + 2)]) for lcore in range(4)]
        stats = dict(tick_rate=1, poll_groups=[dict(name=f"nvmf_tgt_poll_group_{g}", io_qpairs=9, current_io_qpairs=q,
                                                    completed_nvme_io=5) for g, q in enumerate((0, 1, 0, 1))])
        owner, choice = guest_module.qpair_owner(reactors, stats)
        # a tie: the lowest lcore (poll group 3 runs on lcore 0, poll group 1 on lcore 2)
        self.assertEqual((owner, choice["io_qpairs"]), (0, {"0": 1, "1": 0, "2": 1, "3": 0}))
        self.assertEqual((choice["by"], choice["poll_groups"]["nvmf_tgt_poll_group_1"]), ("current_io_qpairs", 2))
        stats["poll_groups"][0]["current_io_qpairs"] = 2
        self.assertEqual(guest_module.qpair_owner(reactors, stats)[0], 1)
        for group in stats["poll_groups"]:
            group["current_io_qpairs"] = 0
        with self.assertRaisesRegex(ValueError, "no poll group holds an I/O queue pair"):
            guest_module.qpair_owner(reactors, stats)
        with self.assertRaisesRegex(ValueError, "nvmf_tgt_poll_group_3' runs on no reactor"):
            guest_module.qpair_owner(reactors[1:], stats)

    def test_the_sweep_lets_a_profile_window_choose_the_owner_over_rpc(self):
        self.assertEqual(self.run_measure(), [])
        calls = []

        def answer(path, method, params=None, timeout=10.0):
            calls.append((path, method, timeout))
            if method == "framework_get_reactors":
                return dict(reactors=[dict(lcore=0, lw_threads=[dict(name="g0")])])
            return dict(poll_groups=[dict(name="g0", current_io_qpairs=2)])
        with patch.dict(type(GUEST).measure.__globals__, rpc=answer):
            self.assertEqual(self.ctx.profile_owner()[0], 0)
        seconds = self.ctx.config["seconds"]["rpc"]
        self.assertEqual(calls, [(self.tmp / "rpc.sock", "framework_get_reactors", seconds),
                                 (self.tmp / "rpc.sock", "nvmf_get_stats", seconds)])


class WholeCaseTest(unittest.TestCase):
    """The guest's real case phase with the fake target, perf and guest root."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = self.tmp / "guest-root"
        (self.root / "bin").mkdir(parents=True)
        python = self.root / "bin/spdk-test-python"
        python.write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")
        self.variant = self.tmp / "variant"
        (self.variant / "bin").mkdir(parents=True)
        (self.variant / "bin/nvmf_tgt_userspace").write_text(f"#!{sys.executable}\n" + FAKE_TARGET)
        # stock's
        (self.variant / "bin/nvmf_tgt").write_text(f"#!{sys.executable}\n" + FAKE_TARGET)
        self.client = self.tmp / "client"
        (self.client / "bin").mkdir(parents=True)
        (self.client / "bin/spdk_nvmf_perf").write_text(f"#!{sys.executable}\n" + FAKE_PERF)
        for path in (python, self.variant / "bin/nvmf_tgt_userspace", self.variant / "bin/nvmf_tgt",
                     self.client / "bin/spdk_nvmf_perf"):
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

    def run_case(self, name, env=None, measure=False, owner_ends=None, run="", fixed=None, capped=None):
        """The case through the guest's case phase, in a directory of its own (the case's name and
        `run`); `owner_ends`, `fixed` and `capped`, if given, replace the plugin's OWNER_ENDS,
        FIXED_RECEIVE_BUFFERS and CAPPED_RECEIVE_BUFFERS (the fake target's kernel sockets serve only a
        kernel-socket stack's case)."""
        host_case = replace(CASES[name], measure=measure)
        out = self.tmp / f"{name}{run}"
        root = guest_root(out / "root")
        own = HOST.hugepages(host_case)
        for size, count in stacks.hugepages(host_case.stack, own).items():
            (root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages").write_text(f"{count}\n")
        (out / "guest/logs").mkdir(parents=True)
        system = FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        config = HOST.guest_config(host_case, {})
        config.update(port=free_port(), blocks=4096)
        config["seconds"].update(request=5, attempt=30, gate=60)
        roots = dict(guest=str(self.root), **(dict(client=str(self.client), load=str(self.load)) if measure else {}))
        spec = case_spec(host_case.stack, host_case.owners, kind=host_case.kind, variant=host_case.variant.name,
                         ports=HOST.ports, config=config,
                         budget=dict(asdict(HOST.budget(host_case)), ready=20, refuse=20),
                         paths=dict(variant=str(self.variant), roots=roots))
        spec["plugin"]["hugepages"] = {str(size): count for size, count in own.items()}
        spec["case"].update(name=name, owners=host_case.owners, **({"measure": True} if measure else {}))
        saved = {k: os.environ.get(k) for k in (env or {})}
        os.environ.update(env or {})
        try:
            plugin = case.load_plugin(HERE / "guest.py")
            # the guest's /proc/stat is the fake root's
            type(plugin).parity.__globals__["PROC_STAT"] = root / "proc/stat"
            if owner_ends is not None:
                type(plugin).owner_ends.__globals__["OWNER_ENDS"] = owner_ends
            if fixed is not None:
                type(plugin).verdict.__globals__["FIXED_RECEIVE_BUFFERS"] = fixed
            if capped is not None:
                type(plugin).verdict.__globals__["CAPPED_RECEIVE_BUFFERS"] = capped
            runner = case.CaseRunner(spec, system, plugin, out)
            # this host's disk or CPUs can hold a fake's rewrite for seconds: only one that stopped is to fail
            with patch("load.OWNER_STATS_REWRITE_SECONDS", 30):
                return runner.run_case(300), out / "case"
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_a_gate_passes_on_every_owner(self):
        record, out = self.run_case("linux-4")
        self.assertTrue(record["passed"], reason(record))
        spdk = json.loads((out / "spdk.json").read_text())
        # stopped idle after the gate, started again, stopped under the active client's I/O
        self.assertEqual(spdk["idle_stop"], dict(signal="SIGINT", exit_status=0))
        self.assertEqual(spdk["stop"], dict(signal="SIGINT", exit_status=0))
        active = spdk["active_stop"]
        self.assertEqual((active["ready"], active["exit_status"], active["mismatches"]), (True, 0, 0))
        self.assertTrue(all(end in ("closed", "reset") for end in active["ends"]) and len(active["ends"]) == 4,
                        active)
        self.assertTrue(all(rounds >= 1 for rounds in active["rounds"]), active)
        self.assertEqual(len(list((out.parent / "guest/logs").glob("*-server.log"))), 2)
        self.assertTrue(json.loads((out / "active.json").read_text())["problems"] == [])
        self.assertEqual(spdk["argv"][1:5], ["--owners", "4", "--no-pci", "--mem-size"])
        self.assertEqual(spdk["argv"][spdk["argv"].index("--lcores") + 1], "0@0,1@1,2@2,3@3")
        self.assertNotIn("--socket-mux-extras", spdk["argv"])
        # its memory: 3 GiB of hugepages, reserved for it
        self.assertEqual(spdk["argv"][spdk["argv"].index("--huge-dir") + 1], "/dev/hugepages")
        self.assertFalse([word for word in spdk["argv"] if "no-huge" in word or "legacy-mem" in word])
        self.assertEqual(record["platform"]["hugepages"], {"2048": dict(count=1536, mount="/dev/hugepages")})
        self.assertEqual((spdk["reactors"], spdk["eal"]), ([0, 1, 2, 3], "initialized by SPDK"))
        gate = json.loads((out / "gate.json").read_text())
        self.assertEqual((gate["served"], gate["problems"]), ([0, 1, 2, 3], []))
        self.assertTrue(all(a["mismatches"] == 0 and a["qpairs"] == 4 for a in gate["attempts"]))
        self.assertEqual(json.loads((out / "config.json").read_text())["subsystems"][3]["subsystem"], "nvmf")
        self.assertFalse((out.parent / "measure.json").exists())
        # the fake target's statistics, kept: the probes' and the gate's connections
        kept = json.loads((out / "owner-stats.json").read_text())["owners"]
        self.assertTrue(len(kept) == 4 and all(o["accepted"] >= 1 for o in kept), kept)
        # the first accepted queue pair's socket buffers, in case.json and spdk.json, and every queue
        # pair's of both targets: the gate's and the active client's
        buffers = record["fields"]["socket_buffers"]
        self.assertEqual(buffers, spdk["socket_buffers"])
        self.assertEqual({k: buffers["qpair"][k] for k in ("requested", "so_rcvbuf", "so_sndbuf")},
                         dict(requested=2097152, so_rcvbuf=425984, so_sndbuf=425984))
        self.assertEqual(buffers["receive_buffer_warnings"], 0)
        logs = sorted((out.parent / "guest/logs").glob("*-server.log"))
        self.assertEqual(buffers["qpairs"], sum(len(guest_module.buffer_lines(log.read_text())) for log in logs))
        self.assertGreater(buffers["qpairs"], sum(o["accepted"] for o in kept))
        # the client VF's IRQs on the peer CPUs no load thread runs on, round robin, the async vector on all three
        irqs = record["client_irqs"]
        self.assertEqual((irqs["rule"], irqs["load"], irqs["cpus"]), ("peer-minus-load", [9, 10, 11, 12], [13, 14, 15]))
        self.assertEqual([(p["channel"], p["cpu"]) for p in irqs["pinned"].values()],
                         [(0, 13), (1, 14), (2, 15), (3, 13), (4, 14), (5, 15), (6, 13)])
        self.assertEqual([p["cpus"] for p in irqs["async"].values()], [[13, 14, 15]])
        self.assertEqual(irqs["applied"], irqs["after_client"])
        self.assertTrue(all(case.stack_platform.cpu_set(cpus) <= {13, 14, 15} for cpus in irqs["applied"].values()),
                        irqs["applied"])

    def test_stock_serves_with_its_reactors_on_the_linux_cases_cpus(self):
        record, out = self.run_case("stock-4")
        self.assertTrue(record["passed"], reason(record))
        spdk = json.loads((out / "spdk.json").read_text())
        # upstream's nvmf_tgt with SPDK's options only, its reactors as the Linux case's owners
        self.assertTrue(spdk["argv"][0].endswith("/bin/nvmf_tgt"), spdk["argv"])
        self.assertEqual(spdk["argv"][1:3], ["--no-pci", "--mem-size"])
        self.assertEqual(spdk["argv"][spdk["argv"].index("--lcores") + 1], "0@0,1@1,2@2,3@3")
        self.assertFalse({"--owners", "--socket-mux-extras"} & set(spdk["argv"]))
        self.assertEqual(spdk["env"], {})
        # ready without nvmf_main.c's lines: by its listener over RPC and the probe
        self.assertNotIn("eal", spdk)
        self.assertEqual(spdk["reactors"], [0, 1, 2, 3])
        gate = json.loads((out / "gate.json").read_text())
        self.assertEqual((gate["served"], gate["problems"]), ([0, 1, 2, 3], []))
        self.assertEqual((spdk["idle_stop"], spdk["stop"]), (dict(signal="SIGINT", exit_status=0),) * 2)
        active = spdk["active_stop"]
        self.assertEqual((active["ready"], active["exit_status"], active["mismatches"]), (True, 0, 0))
        self.assertEqual(json.loads((out / "config.json").read_text())["subsystems"][1]["config"][0]["params"],
                         dict(impl_name="posix"))
        self.assertFalse((out / "owner-stats.json").exists())
        self.assertEqual(record["fields"]["socket_buffers"]["qpairs"], 0)

    def test_a_stock_reactor_serving_nothing_fails_the_gate(self):
        record, _ = self.run_case("stock-2", dict(FAKE_ONE_OWNER="1"))
        self.assertFalse(record["passed"])
        self.assertIn("poll groups [0] completed I/O, not all of 2 owners'", record["problems"])

    def test_the_client_irqs_go_to_the_peer_cpus_without_a_load_thread(self):
        # peer less the load CPUs (Xylem's first LOAD_THREADS, the verify run's first VERIFY threads), not fixed CPUs
        self.assertEqual(GUEST.client_irq_cpus(list(range(9, 16))),
                         dict(rule=guest_module.CLIENT_IRQ_RULE, load=[9, 10, 11, 12], cpus=[13, 14, 15]))
        self.assertEqual(GUEST.client_irq_cpus([20, 21, 22, 23, 24])["cpus"], [24])
        # (negative control) no peer CPU left: refused loudly
        for peer in ([9, 10, 11, 12], [9, 10]):
            with self.assertRaisesRegex(ValueError, "runs no load thread"):
                GUEST.client_irq_cpus(peer)

    def test_a_refused_receive_buffer_fails_the_case(self):
        record, _ = self.run_case("linux-1", dict(FAKE_RCVBUF_REFUSED="1"))
        self.assertFalse(record["passed"])
        warned = [p for p in record["problems"] if "refused SO_RCVBUF" in p]
        self.assertEqual(len(warned), 1, record["problems"])
        self.assertIsNone(record["fields"]["socket_buffers"]["qpair"])

    def test_a_refusal_passes_only_if_the_buffer_kept_covers_the_transports_size(self):
        fixed, capped = guest_module.FIXED_RECEIVE_BUFFERS["demikernel"], guest_module.CAPPED_RECEIVE_BUFFERS["tas"]
        for run, tables, buffer, problem in (
                ("-fixed", dict(fixed=dict(linux=fixed)), 65535, None),
                ("-fixed-below", dict(fixed=dict(linux=dict(fixed, size=33343))), 33343,
                 "receive buffer of 33343 bytes is below the 33344 SPDK's transport asked for"),
                ("-capped", dict(capped=dict(linux=capped)), 64 << 10, None),
                ("-capped-within", dict(capped=dict(linux=dict(capped, maximum=2 << 20))), 64 << 10,
                 "linux was asked for 2097152 bytes and takes up to 2097152")):
            with self.subTest(run=run):
                record, _ = self.run_case("linux-1", dict(FAKE_RCVBUF_REFUSED="1"), run=run, **tables)
                buffers = record["fields"]["socket_buffers"]
                self.assertGreater(buffers["receive_buffer_warnings"], 0)
                self.assertEqual(buffers["effective"]["receive_buffer"], buffer)
                self.assertEqual((record["passed"], len(record["problems"])), (not problem, 1 if problem else 0),
                                 record["problems"])
                if problem:
                    self.assertIn(problem, record["problems"][0])

    def test_owners_ending_on_their_reactors(self):
        # as on ntcp and IX: every owner logs its end at both stops; one that does not fails the case
        ends = ("linux",)
        record, out = self.run_case("linux-2", dict(FAKE_OWNER_ENDS="1"), owner_ends=ends)
        self.assertTrue(record["passed"], reason(record))
        spdk = json.loads((out / "spdk.json").read_text())
        self.assertEqual((spdk["idle_stop"]["owners_ended"], spdk["stop"]["owners_ended"]), ([0, 1], [0, 1]))
        record, out = self.run_case("linux-2", dict(FAKE_OWNER_ENDS="1", FAKE_OWNER_ENDS_MISSING="[1]"),
                                    owner_ends=ends, run="-missing")
        self.assertFalse(record["passed"])
        self.assertEqual(record["problems"], ["idle stop: the owners that logged their end (utcp: owner N ended) are "
                                              "[0], not [0, 1]"])
        self.assertIsNone(json.loads((out / "spdk.json").read_text())["stop"])

    def test_a_target_ending_no_connection_on_sigint(self):
        # the active client's queues time out: the target answered nothing more after SIGINT and kept
        # its connections until the client gave up
        record, out = self.run_case("linux-1", dict(FAKE_HOLD="8"))
        self.assertFalse(record["passed"])
        self.assertEqual(record["problems"], ["active stop: I/O queue 1: TimeoutError: timed out"])
        active = json.loads((out / "spdk.json").read_text())["active_stop"]
        self.assertEqual((active["ends"], active["exit_status"]), ([None], 1))

    def test_a_wrong_read_fails_the_case(self):
        record, _ = self.run_case("linux-1", dict(FAKE_CORRUPT="1"))
        self.assertFalse(record["passed"])
        self.assertTrue(any("differs from the write" in p for p in record["problems"]), record["problems"])

    def test_an_owner_serving_nothing_fails_the_gate(self):
        record, out = self.run_case("linux-2", dict(FAKE_ONE_OWNER="1"))
        self.assertFalse(record["passed"])
        self.assertIn("poll groups [0] completed I/O, not all of 2 owners'", record["problems"])
        self.assertEqual(len(json.loads((out / "gate.json").read_text())["attempts"]), 16)

    def test_a_reactor_per_owner(self):
        record, out = self.run_case("linux-2", dict(FAKE_REACTORS="1"))
        self.assertFalse(record["passed"])
        self.assertIn("the target runs 1 reactors, not one per owner (2)", record["problems"])
        self.assertEqual(json.loads((out / "gate.json").read_text())["attempts"], [])

    def test_a_refusal(self):
        record, out = self.run_case("fstack-2", dict(FAKE_STACK_LCORES="1"))
        self.assertTrue(record["passed"], reason(record))
        self.assertEqual((record["refused"], record["served"], record["exit_status"]), (True, False, 1))
        self.assertEqual(json.loads((out / "spdk.json").read_text())["refusal"]["problems"], [])
        # a target that serves two owners fails the refusal case
        record, _ = self.run_case("demikernel-2")
        self.assertFalse(record["passed"])

    def test_whole_measure_case(self):
        record, out = self.run_case("linux-2", dict(FAKE_PERF_ARGV=str(self.tmp / "perf-argv")), measure=True)
        self.assertTrue(record["passed"], reason(record))
        result = json.loads((out.parent / "measure.json").read_text())
        self.assertEqual((len(result["windows"]), len(result["results"]["points"])), (15, 15))
        results = result["results"]
        self.assertEqual(results["verify"]["exit_status"], 0)
        for point in results["points"]:
            stats = point["owner_stats"]
            # the fake Xylem opens no connection; the fake target's poll groups answered every window
            self.assertEqual((point["placement"], stats["owners"]),
                             ("0-0", {"0": dict(accepted=0), "1": dict(accepted=0)}))
            self.assertEqual(sorted(point["poll_groups"]["groups"]), ["nvmf_tgt_poll_group_000",
                                                                      "nvmf_tgt_poll_group_001"])
        self.assertEqual([p["workload"] for p in results["parity"]], list(HOST.load_workloads))
        self.assertTrue(all(p["perf"]["total"]["iops"] == 234446.83 and p["ratio"] for p in results["parity"]))
        # each poll group over perf's run, with its reactor's lcore
        self.assertEqual({name: group["lcore"] for name, group in results["parity"][0]["poll_groups"].items()},
                         {"nvmf_tgt_poll_group_000": 0, "nvmf_tgt_poll_group_001": 1})
        # the fake root's CPUs never tick; the Observer marked every closed loop, the fake Xylem's CPUs idle
        self.assertTrue(all(set(p["client"]["busy"].values()) == {None} for p in results["parity"]))
        self.assertEqual({p["xylem"]["lower_bound"] for p in results["parity"]}, {False})
        self.assertEqual({b["lower_bound"] for b in results["client_bound"] if b["mode"] == "closed-loop"}, {False})
        self.assertIn("sk_rcvbuf", record["fields"]["socket_buffers"]["sizes_are"])
        argv = [json.loads(line) for line in (self.tmp / "perf-argv").read_text().splitlines()]
        self.assertEqual([a[a.index("-w") + 1] for a in argv], ["randread", "randwrite", "write"])
        self.assertTrue((out / "perf-64k-write.txt").read_text().startswith("Initialization complete."))

    def test_whole_stock_measure_case(self):
        record, out = self.run_case("stock-2", measure=True)
        self.assertTrue(record["passed"], reason(record))
        results = json.loads((out.parent / "measure.json").read_text())["results"]
        self.assertEqual(len(results["points"]), 15)
        for point in results["points"]:
            # no owners' statistics: every reactor's poll group answered every window
            self.assertNotIn("owner_stats", point)
            self.assertEqual(sorted(point["poll_groups"]["groups"]), ["nvmf_tgt_poll_group_000",
                                                                      "nvmf_tgt_poll_group_001"])
        self.assertTrue(all(p["perf"]["total"]["iops"] == 234446.83 and p["ratio"] for p in results["parity"]))


if __name__ == "__main__":
    unittest.main()
