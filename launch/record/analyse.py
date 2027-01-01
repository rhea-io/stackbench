# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
import os
import shutil
import signal
import subprocess
import sys

_, split, recording, table, taken, *argv = sys.argv
scratch = os.path.dirname(recording)
os.makedirs(scratch, exist_ok=True)
mtd = subprocess.Popen(argv, close_fds=False)
# The runner signals the whole group. Only ignore SIGINT once mtd has started.
signal.signal(signal.SIGINT, signal.SIG_IGN)
try:
    if mtd.wait():
        sys.exit(1)
    # The ntcp floor emits its summary at shutdown and has no file to split.
    if "NTCP_MUX_CONFIG" in os.environ:
        sys.exit(0)
    sys.exit(subprocess.call([split, *(["--taken", taken] if taken else []), recording, table]))
finally:
    # Also after a refusal: nobody reads raw files on a server, and the next start needs the directory's name.
    shutil.rmtree(scratch, ignore_errors=True)
