#!/usr/bin/env python3
"""Check bounded cleanup without a coordinator; pass the built libevalsync.so."""
import ctypes
import sys
import time
import uuid

lib = ctypes.CDLL(sys.argv[1])
lib.evalsync_init.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_bool]
assert lib.evalsync_fini() == 0
for _ in range(2):
    experiment = ("cleanup-" + uuid.uuid4().hex).encode()
    assert lib.evalsync_init(experiment, b"worker", False) == 0
    assert lib.evalsync_ready() == 0
    assert lib.evalsync_measure_start() == 0
    assert lib.evalsync_stop() == 0
    start = time.monotonic()
    assert lib.evalsync_fini() == 0
    assert time.monotonic() - start < 3, "socket linger exceeded its bound"
    assert lib.evalsync_fini() == 0
    assert lib.evalsync_ready() == -1
print("PASS: bounded cleanup, idempotence and reinitialization")
