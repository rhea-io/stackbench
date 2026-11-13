"""The SPDK plugin's NVMe/TCP initiator in the client namespace: a readiness probe (ICReq and ICResp),
the correctness gate's integrity run (one controller with its I/O queues, each writing distinct
data and reading it back) and the active stop's run (the same without pause until the target ends
the connections).

    spdk_client.py probe --host H --port P --timeout S
    spdk_client.py integrity --host H --port P --nqn NQN --qpairs N --attempt A --blocks B
                             --block-size 4096 --region-blocks R --timeout S --out FILE
    spdk_client.py active --host H --port P --nqn NQN --qpairs N --blocks B --block-size 4096
                          --region-blocks R --timeout S --seconds T --ready FILE --out FILE

NVMe/TCP 1.0 (TP 8000) without digests: an ICReq/ICResp exchange per connection, then capsules.
The admin queue connects (Fabrics Connect, QID 0, controller ID 0xFFFF), enables the controller
(CC.EN with I/O queue entry sizes 64 and 16 bytes) and waits for CSTS.RDY, then identifies the
controller (IOCCSZ: in-capsule data the I/O queues take) and namespace 1 (its size and LBA size);
each I/O queue connects with the controller ID. A write of at most the in-capsule size carries its
data in the capsule (an SGL Data Block descriptor, Offset subtype); a larger one names transport data
(an SGL Transport Data Block descriptor) and answers each R2T with H2CData PDUs of at most the
target's MAXH2CDATA. A read gets its data in C2HData PDUs and completes with a CapsuleResp, or with
the last C2HData's SUCCESS flag. One command at a time on each queue. Layouts and values as SPDK
v23.05's include/spdk/nvmf_spec.h and nvme_spec.h (test_guest checks them).

Each I/O queue of an integrity run writes, at its own region of the namespace (by attempt and
queue), WRITES of 4 KiB in-capsule, 64 KiB and 128 KiB writes by R2T, of data fixed by attempt,
queue and LBA, then reads each back and compares. An active run's I/O queues, a thread each, do the
same round after round (attempt = round), all in flight together, until the target closes or resets
their connections or ends them by a termination request. Standard library only.
"""
import argparse
import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

# PDU types and flags.
IC_REQ, IC_RESP, H2C_TERM_REQ, C2H_TERM_REQ = 0, 1, 2, 3
CAPSULE_CMD, CAPSULE_RESP, H2C_DATA, C2H_DATA, R2T = 4, 5, 6, 7, 9
HDGSTF, DDGSTF = 0x01, 0x02
LAST_PDU, SUCCESS = 0x04, 0x08
COMMON = struct.Struct("<BBBBI")              # type, flags, hlen, pdo, plen
IC_SIZE, CMD_HLEN, RSP_HLEN, DATA_HLEN = 128, 72, 24, 24
# NVMe commands and Fabrics commands.
OPC_WRITE, OPC_READ, OPC_IDENTIFY, OPC_FABRIC = 0x01, 0x02, 0x06, 0x7F
FCTYPE_PROPERTY_SET, FCTYPE_CONNECT, FCTYPE_PROPERTY_GET = 0x00, 0x01, 0x04
CNS_NAMESPACE, CNS_CONTROLLER = 0, 1
PSDT_SGL = 0x40                                # byte 1: PSDT 01b, SGL with a contiguous metadata pointer
SGL_IN_CAPSULE = (0x0 << 4) | 0x1              # Data Block, Offset
SGL_TRANSPORT = (0x5 << 4) | 0xA               # Transport Data Block, transport specific
CAP, CC, CSTS = 0x00, 0x14, 0x1C
CC_ENABLE = 1 | (6 << 16) | (4 << 20)          # EN, IOSQES 2^6, IOCQES 2^4
CONNECT_DATA = 1024
ADMIN_ENTRIES, IO_ENTRIES = 32, 16
HOSTNQN = "nqn.2014-08.org.nvmexpress:uuid:5f0b6a2c-73a1-4f43-9d1e-6b1f4c2a0001"
HOSTID = bytes.fromhex("5f0b6a2c73a14f439d1e6b1f4c2a0001")
DYNAMIC_CONTROLLER = 0xFFFF
IDENTIFY_SIZE = 4096
# Controller data: MDTS, IOCCSZ (16-byte units); namespace data: NSZE, FLBAS, LBAF.
MDTS_AT, IOCCSZ_AT, NSZE_AT, FLBAS_AT, LBAF_AT = 77, 1792, 0, 26, 128
READY_SECONDS = 10
# Each I/O queue's writes, in bytes, in order: in capsule, then by R2T.
WRITES = (4096,) * 8 + (65536,) * 2 + (131072,)


class NvmeError(Exception):
    pass


def require(value, message):
    if not value:
        raise NvmeError(message)


def common(kind, flags, hlen, pdo, plen):
    return COMMON.pack(kind, flags, hlen, pdo, plen)


def ic_req():
    """ICReq: PFV 0, HPDA 0, no digests, MAXR2T 0 (one R2T per command)."""
    return common(IC_REQ, 0, IC_SIZE, 0, IC_SIZE) + struct.pack("<HBBI", 0, 0, 0, 0) + bytes(IC_SIZE - 16)


def sgl(kind, length):
    """An SGL descriptor: address 0 (an in-capsule offset or none), length, type and subtype."""
    return struct.pack("<QI3xB", 0, length, kind)


def sqe(opcode, cid, nsid=0, descriptor=None, cdw10=0, cdw11=0, cdw12=0, fabric=None):
    """A 64-byte submission queue entry; `fabric` (fctype, its bytes from 40) makes a Fabrics command."""
    head = struct.pack("<BBH", opcode, PSDT_SGL, cid)
    if fabric is not None:
        fctype, specific = fabric
        body = struct.pack("<B19x", fctype) + (descriptor or bytes(16)) + specific
    else:
        body = struct.pack("<I16x", nsid) + (descriptor or bytes(16)) + struct.pack("<III", cdw10, cdw11, cdw12)
    entry = head + body
    return entry + bytes(64 - len(entry))


def connect_command(cid, qid, entries, descriptor):
    """Fabrics Connect: RECFMT 0, QID, SQSIZE (0's based), CATTR 0, KATO 0."""
    return sqe(OPC_FABRIC, cid, descriptor=descriptor,
               fabric=(FCTYPE_CONNECT, struct.pack("<HHHBxI", 0, qid, entries - 1, 0, 0)))


def connect_data(cntlid, subnqn, hostnqn=HOSTNQN):
    def nqn(text):
        raw = text.encode()
        require(len(raw) < 256, f"NQN {text!r} is too long")
        return raw + bytes(256 - len(raw))
    return HOSTID + struct.pack("<H", cntlid) + bytes(238) + nqn(subnqn) + nqn(hostnqn) + bytes(256)


def property_command(cid, offset, size, value=None):
    """Fabrics Property Get (value None) or Set of a 4- or 8-byte property."""
    attrib = 1 if size == 8 else 0
    if value is None:
        return sqe(OPC_FABRIC, cid, fabric=(FCTYPE_PROPERTY_GET, struct.pack("<B3xI", attrib, offset)))
    return sqe(OPC_FABRIC, cid, fabric=(FCTYPE_PROPERTY_SET, struct.pack("<B3xIQ", attrib, offset, value)))


def status_of(cqe):
    """(SCT, SC) of a completion queue entry's status field (phase bit dropped)."""
    status = struct.unpack_from("<H", cqe, 14)[0] >> 1
    return (status >> 8) & 0x7, status & 0xFF


def pattern(attempt, queue, lba, size):
    """The data of a write: fixed by attempt, queue and LBA, distinct in every 8 bytes."""
    words = size // 8
    seed = (attempt * 0x10001 + queue * 0x101 + 1) & 0xFFFFFFFF
    return b"".join(struct.pack("<II", seed, (lba * 512 + i) & 0xFFFFFFFF) for i in range(words))


class Queue:
    """One NVMe/TCP connection: a queue of a controller."""

    def __init__(self, host, port, timeout):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.local_port = self.sock.getsockname()[1]
        self.cid = 0
        self.cpda = 0
        self.maxh2cdata = 0

    def close(self):
        self.sock.close()

    def receive(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                raise NvmeError(f"the target closed the connection ({len(data)} of {size} bytes of a PDU)")
            data += chunk
        return bytes(data)

    def pdu(self):
        """(type, flags, header, data) of the next PDU; its data starts at its PDO."""
        head = self.receive(COMMON.size)
        kind, flags, hlen, pdo, plen = COMMON.unpack(head)
        require(plen >= hlen >= COMMON.size, f"PDU type {kind}: HLEN {hlen}, PLEN {plen}")
        rest = self.receive(plen - COMMON.size)
        whole = head + rest
        require(not flags & (HDGSTF | DDGSTF), f"PDU type {kind} carries a digest (flags {flags:#x})")
        if kind in (C2H_TERM_REQ, H2C_TERM_REQ):
            fes = struct.unpack_from("<H", whole, 8)[0]
            raise NvmeError(f"the target ended the connection: termination request, FES {fes:#x}")
        return kind, flags, whole[:hlen], whole[pdo:] if pdo else b""

    def handshake(self):
        self.sock.sendall(ic_req())
        kind, _, header, _ = self.pdu()
        require(kind == IC_RESP and len(header) == IC_SIZE, f"answered ICReq with PDU type {kind}")
        pfv, self.cpda, digests, self.maxh2cdata = struct.unpack_from("<HBBI", header, 8)
        require(pfv == 0 and digests == 0, f"ICResp PFV {pfv}, digests {digests:#x}")
        require(self.maxh2cdata >= 4096 and self.maxh2cdata % 4 == 0, f"ICResp MAXH2CDATA {self.maxh2cdata}")
        return dict(cpda=self.cpda, maxh2cdata=self.maxh2cdata)

    def offset(self, hlen):
        """The PDO of data after a header of `hlen` bytes, aligned as the target's CPDA asks."""
        unit = (self.cpda + 1) * 4
        return -(-hlen // unit) * unit

    def next_cid(self):
        self.cid = (self.cid + 1) & 0xFFFF
        return self.cid

    def command(self, build, write=None, in_capsule=0, read=0):
        """Submits the entry `build(cid, descriptor)` makes, with `write` data (in the capsule if
        it fits `in_capsule`, else by R2T) or `read` bytes to receive; returns (CQE, data read)."""
        cid = self.next_cid()
        if write is not None and len(write) <= in_capsule:
            entry = build(cid, sgl(SGL_IN_CAPSULE, len(write)))
            pdo = self.offset(CMD_HLEN)
            padding = bytes(pdo - CMD_HLEN)
            self.sock.sendall(common(CAPSULE_CMD, 0, CMD_HLEN, pdo, pdo + len(write)) + entry + padding + write)
        else:
            length = len(write) if write is not None else read
            entry = build(cid, sgl(SGL_TRANSPORT, length) if length else None)
            self.sock.sendall(common(CAPSULE_CMD, 0, CMD_HLEN, 0, CMD_HLEN) + entry)
        received = bytearray(read)
        filled = 0
        while True:
            kind, flags, header, data = self.pdu()
            if kind == CAPSULE_RESP:
                cqe = header[8:24]
                require(struct.unpack_from("<H", cqe, 12)[0] == cid, f"a completion for another command")
                return cqe, bytes(received)
            if kind == R2T:
                cccid, ttag, r2to, r2tl = struct.unpack_from("<HHII", header, 8)
                require(write is not None and cccid == cid and r2to + r2tl <= len(write),
                        f"R2T for command {cccid} at {r2to}+{r2tl}")
                sent = 0
                while sent < r2tl:
                    size = min(self.maxh2cdata, r2tl - sent)
                    pdo = self.offset(DATA_HLEN)
                    last = LAST_PDU if sent + size == r2tl else 0
                    self.sock.sendall(common(H2C_DATA, last, DATA_HLEN, pdo, pdo + size)
                                      + struct.pack("<HHIII", cid, ttag, r2to + sent, size, 0)
                                      + bytes(pdo - DATA_HLEN) + write[r2to + sent:r2to + sent + size])
                    sent += size
                continue
            if kind == C2H_DATA:
                cccid, _, datao, datal = struct.unpack_from("<HHII", header, 8)
                require(cccid == cid and datao + datal <= read and len(data) >= datal,
                        f"C2HData for command {cccid} at {datao}+{datal} of {read}")
                received[datao:datao + datal] = data[:datal]
                filled += datal
                if flags & SUCCESS:
                    require(flags & LAST_PDU and filled == read, f"C2HData SUCCESS before all {read} bytes")
                    return bytes(16), bytes(received)
                continue
            raise NvmeError(f"unexpected PDU type {kind}")

    def checked(self, build, what, **io):
        cqe, data = self.command(build, **io)
        sct, sc = status_of(cqe)
        require((sct, sc) == (0, 0), f"{what}: status SCT {sct:#x} SC {sc:#x}")
        return cqe, data


class Controller:
    """An admin queue and its controller's I/O queues."""

    def __init__(self, host, port, nqn, timeout):
        self.host, self.port, self.nqn, self.timeout = host, port, nqn, timeout
        self.admin = Queue(host, port, timeout)
        self.queues = []
        self.admin.handshake()
        data = connect_data(DYNAMIC_CONTROLLER, nqn)
        cqe, _ = self.admin.checked(lambda cid, d: connect_command(cid, 0, ADMIN_ENTRIES, d), "admin connect",
                                    write=data, in_capsule=8192)
        self.cntlid = struct.unpack_from("<H", cqe, 0)[0]
        self.admin.checked(lambda cid, d: property_command(cid, CC, 4, CC_ENABLE), "CC.EN")
        end = time.monotonic() + READY_SECONDS
        while True:
            cqe, _ = self.admin.checked(lambda cid, d: property_command(cid, CSTS, 4), "CSTS")
            if struct.unpack_from("<I", cqe, 0)[0] & 1:
                break
            require(time.monotonic() < end, f"CSTS.RDY not set within {READY_SECONDS} s")
            time.sleep(0.01)
        _, ctrlr = self.admin.checked(lambda cid, d: sqe(OPC_IDENTIFY, cid, descriptor=d, cdw10=CNS_CONTROLLER),
                                      "identify controller", read=IDENTIFY_SIZE)
        self.mdts = ctrlr[MDTS_AT]
        self.in_capsule = struct.unpack_from("<I", ctrlr, IOCCSZ_AT)[0] * 16 - 64
        _, ns = self.admin.checked(lambda cid, d: sqe(OPC_IDENTIFY, cid, nsid=1, descriptor=d, cdw10=CNS_NAMESPACE),
                                   "identify namespace 1", read=IDENTIFY_SIZE)
        self.blocks = struct.unpack_from("<Q", ns, NSZE_AT)[0]
        lbaf = ns[FLBAS_AT] & 0xF
        self.block_size = 1 << ns[LBAF_AT + 4 * lbaf + 2]

    def io_queue(self):
        queue = Queue(self.host, self.port, self.timeout)
        self.queues.append(queue)
        queue.handshake()
        data = connect_data(self.cntlid, self.nqn)
        queue.checked(lambda cid, d: connect_command(cid, len(self.queues), IO_ENTRIES, d),
                      f"I/O queue {len(self.queues)} connect", write=data, in_capsule=self.in_capsule)
        return queue

    def write(self, queue, lba, data):
        blocks = len(data) // self.block_size
        queue.checked(lambda cid, d: sqe(OPC_WRITE, cid, nsid=1, descriptor=d, cdw10=lba & 0xFFFFFFFF,
                                         cdw11=lba >> 32, cdw12=blocks - 1),
                      f"write of {len(data)} bytes at LBA {lba}", write=data, in_capsule=self.in_capsule)

    def read(self, queue, lba, size):
        blocks = size // self.block_size
        _, data = queue.checked(lambda cid, d: sqe(OPC_READ, cid, nsid=1, descriptor=d, cdw10=lba & 0xFFFFFFFF,
                                                   cdw11=lba >> 32, cdw12=blocks - 1),
                                f"read of {size} bytes at LBA {lba}", read=size)
        return data

    def close(self):
        for queue in [*self.queues, self.admin]:
            queue.close()


def probe(host, port, timeout):
    queue = Queue(host, port, timeout)
    try:
        return queue.handshake()
    finally:
        queue.close()


def plan(attempt, queue, region_blocks, block_size, blocks, queues):
    """(LBA, size) of each write of I/O queue `queue` of attempt `attempt`: its own region."""
    used = sum(WRITES) // block_size
    require(used <= region_blocks, f"the writes take {used} blocks, the region {region_blocks}")
    regions = blocks // region_blocks
    base = ((attempt * queues + queue) % regions) * region_blocks
    out, lba = [], base
    for size in WRITES:
        out.append((lba, size))
        lba += size // block_size
    return out


def integrity(host, port, nqn, qpairs, attempt, blocks, block_size, region_blocks, timeout):
    """One controller with `qpairs` I/O queues, each writing its region and reading it back."""
    record = dict(attempt=attempt, qpairs=qpairs, ports=[], writes=0, reads=0, bytes=0, mismatches=0,
                  in_capsule_writes=0, r2t_writes=0, problems=[])
    controller = None
    try:
        controller = Controller(host, port, nqn, timeout)
        record.update(cntlid=controller.cntlid, admin_port=controller.admin.local_port,
                      in_capsule=controller.in_capsule, mdts=controller.mdts,
                      maxh2cdata=controller.admin.maxh2cdata, namespace=dict(blocks=controller.blocks,
                                                                             block_size=controller.block_size))
        require((controller.blocks, controller.block_size) == (blocks, block_size),
                f"namespace 1 has {controller.blocks} blocks of {controller.block_size} bytes, not {blocks} of "
                f"{block_size}")
        queues = [controller.io_queue() for _ in range(qpairs)]
        record["ports"] = [queue.local_port for queue in queues]
        for index, queue in enumerate(queues):
            writes = plan(attempt, index, region_blocks, block_size, blocks, qpairs)
            for lba, size in writes:
                controller.write(queue, lba, pattern(attempt, index, lba, size))
                record["writes"] += 1
                record["bytes"] += size
                record["in_capsule_writes" if size <= controller.in_capsule else "r2t_writes"] += 1
            for lba, size in writes:
                data = controller.read(queue, lba, size)
                record["reads"] += 1
                if data != pattern(attempt, index, lba, size):
                    record["mismatches"] += 1
                    expected = pattern(attempt, index, lba, size)
                    at = next(i for i in range(size) if data[i] != expected[i])
                    record["problems"].append(f"I/O queue {index + 1}: the read of {size} bytes at LBA {lba} "
                                              f"differs from the write at byte {at}")
    except (OSError, NvmeError) as error:
        record["problems"].append(f"{type(error).__name__}: {error}")
    finally:
        if controller is not None:
            controller.close()
    return record


def ending(error):
    """How the target ended a connection whose I/O failed with `error`: "closed" (end of stream),
    "reset", "terminated" (a termination request), or None if the target did not end it."""
    if isinstance(error, (ConnectionResetError, BrokenPipeError)):
        return "reset"
    if isinstance(error, NvmeError):
        if str(error).startswith("the target closed the connection"):
            return "closed"
        if str(error).startswith("the target ended the connection: termination request"):
            return "terminated"
    return None


def active(host, port, nqn, qpairs, blocks, block_size, region_blocks, timeout, seconds, ready):
    """One controller with `qpairs` I/O queues, each writing its region and reading it back round
    after round, until the target ends its connection; `ready` is written once every queue read back
    its first round. A queue still running after `seconds`, an I/O that fails other than by the
    target ending the connection (as a timeout after `timeout` seconds) or a read that differs is a
    problem."""
    record = dict(qpairs=qpairs, rounds=[0] * qpairs, writes=0, reads=0, mismatches=0, ends=[None] * qpairs,
                  problems=[])
    lock = threading.Lock()
    deadline = time.monotonic() + seconds

    def run(controller, queue, index):
        try:
            while time.monotonic() < deadline:
                attempt = record["rounds"][index]
                writes = plan(attempt, index, region_blocks, block_size, blocks, qpairs)
                for lba, size in writes:
                    controller.write(queue, lba, pattern(attempt, index, lba, size))
                    with lock:
                        record["writes"] += 1
                for lba, size in writes:
                    data = controller.read(queue, lba, size)
                    with lock:
                        record["reads"] += 1
                        if data != pattern(attempt, index, lba, size):
                            record["mismatches"] += 1
                            record["problems"].append(f"I/O queue {index + 1}: round {attempt}: the read of {size} "
                                                      f"bytes at LBA {lba} differs from the write")
                with lock:
                    record["rounds"][index] += 1
                    if all(record["rounds"]) and not Path(ready).exists():
                        Path(ready).write_text("")
            with lock:
                record["problems"].append(f"I/O queue {index + 1}: the target kept the connection for {seconds} s")
        except (OSError, NvmeError) as error:
            end = ending(error)
            with lock:
                record["ends"][index] = end
                if end is None:
                    record["problems"].append(f"I/O queue {index + 1}: {type(error).__name__}: {error}")

    controller = None
    try:
        controller = Controller(host, port, nqn, timeout)
        require((controller.blocks, controller.block_size) == (blocks, block_size),
                f"namespace 1 has {controller.blocks} blocks of {controller.block_size} bytes, not {blocks} of "
                f"{block_size}")
        queues = [controller.io_queue() for _ in range(qpairs)]
        threads = [threading.Thread(target=run, args=(controller, queue, index)) for index, queue in enumerate(queues)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    except (OSError, NvmeError) as error:
        record["problems"].append(f"{type(error).__name__}: {error}")
    finally:
        if controller is not None:
            controller.close()
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("probe", "integrity", "active"))
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--nqn")
    parser.add_argument("--qpairs", type=int, default=1)
    parser.add_argument("--attempt", type=int, default=0)
    parser.add_argument("--blocks", type=int)
    parser.add_argument("--block-size", type=int, default=4096)
    parser.add_argument("--region-blocks", type=int, default=128)
    parser.add_argument("--seconds", type=float, default=60.0)
    parser.add_argument("--ready", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.command == "probe":
        try:
            print(json.dumps(probe(args.host, args.port, args.timeout)))
            return 0
        except (OSError, NvmeError) as error:
            print(f"probe: {type(error).__name__}: {error}", file=sys.stderr)
            return 1
    if args.command == "active":
        record = active(args.host, args.port, args.nqn, args.qpairs, args.blocks, args.block_size,
                        args.region_blocks, args.timeout, args.seconds, args.ready)
    else:
        record = integrity(args.host, args.port, args.nqn, args.qpairs, args.attempt, args.blocks,
                           args.block_size, args.region_blocks, args.timeout)
    args.out.write_text(json.dumps(record, indent=2) + "\n")
    return 1 if record["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
