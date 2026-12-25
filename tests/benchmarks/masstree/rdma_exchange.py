# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
"""rdma_exchange.py OUT: what a connection sends to mtd and the exact bytes it gets back, for the cases of
rdma-vm.sh, encoded by the live tests' client.

load      stores every key, once, on a fresh server
small     reads short values and what isn't there, requests of every length
large     reads values longer than a message, than mtd's output buffer and than all of a client's slots
"""
from pathlib import Path
import sys

import masstree_client as client

SMALL = {b"key:" + b"k" * i: b"%d:" % i + b"v" * (i * 7) for i in range(40)}
# mtd's buffers hold 20 KiB, a message 4 KiB, a client's 16 slots 64 KiB
LARGE = {b"large:%d" % size: bytes(ord("a") + i % 23 for i in range(size)) for size in (4088, 20480, 30000, 65000)}


def exchange(name, calls):
    """<calls>: (request, its answer), each without the sequence number, after the handshake."""
    requests = [client.pack([0, client.HANDSHAKE, {"core": -1, "maxkeylen": client.MAXKEYLEN}])]
    answers = [client.pack([0, client.HANDSHAKE + 1, True, 0, b"Bag"])]
    for seq, (request, answer) in enumerate(calls, 1):
        requests.append(client.pack([seq, *request]))
        answers.append(client.pack([seq, request[0] + 1, *answer]))
    # A connection has one handshake: <name>-again is what it can repeat after <name>
    for file, first in ((name, 0), (f"{name}-again", 1)):
        (Path(sys.argv[1]) / f"{file}.requests").write_bytes(b"".join(requests[first:]))
        (Path(sys.argv[1]) / f"{file}.answers").write_bytes(b"".join(answers[first:]))


exchange("load", [([client.REPLACE, key, value], [client.INSERTED]) for key, value in {**SMALL, **LARGE}.items()])
exchange("small", [([client.GET, key], [value]) for key, value in SMALL.items()]
         + [([client.GET, b"missing"], [b"missing"])])
exchange("large", [([client.GET, key], [value]) for key, value in LARGE.items()] * 2)
