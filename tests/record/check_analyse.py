# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "launch" / "record"))
from record import analyse

MTD = '''import signal, sys
assert signal.getsignal(signal.SIGINT) == signal.default_int_handler
signal.signal(signal.SIGINT, lambda *_: sys.exit(int(sys.argv[1])))
print("ready", flush=True)
signal.pause()
'''
for server_status, result, interruptions in [(0, 0, True), (0, 0, False), (0, 3, True), (1, 1, True), (0, -15, False)]:
    with TemporaryDirectory() as name:
        root, run = Path(name), Path(name) / "run"
        run.mkdir()
        raw, taken, split = (root / f for f in ("raw/latency.rec", "raw/taken.rec", "split"))
        raw.parent.mkdir()
        table = run / "latency.csv"
        files = [raw, taken] if interruptions else [raw]
        for path in files:
            path.touch()
        args = (["--taken", str(taken)] if interruptions else []) + [str(raw), str(table)]
        split.write_text(f'''#!{sys.executable}
import signal, sys
assert sys.argv[1:] == {args!r}
print("analysis", flush=True)
if {result} < 0: signal.pause()
if {result}: sys.exit({result})
with open(sys.argv[-1], "w") as f: f.write("table")
''')
        split.chmod(0o700)
        server = dict(argv=[sys.executable, "-c", MTD, str(server_status)])
        analyse(server, str(split), str(run), str(raw), interruptions)
        with subprocess.Popen(server["argv"], start_new_session=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            assert child.stdout.readline() == "ready\n"
            os.killpg(child.pid, signal.SIGINT)
            assert child.stdout.readline() == ("" if server_status else "analysis\n")
            if result < 0:
                os.killpg(child.pid, signal.SIGTERM)
            assert child.wait() == result
            assert not child.stderr.read()
            # Only a killed analysis leaves its files.
            assert all(path.exists() == (result < 0) for path in [raw.parent, *files])
            assert not table.exists() if result else table.read_text() == "table"
        print(server_status, result, interruptions, "ok")
