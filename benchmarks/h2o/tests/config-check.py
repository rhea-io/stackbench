#!/usr/bin/env python3
"""Hardware-free H2O config gates: BINARY [--restricted] [-- BACKEND_ARGS]."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

argv = sys.argv[1:]
split = argv.index("--") if "--" in argv else len(argv)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary")
parser.add_argument("--restricted", action="store_true", help="expect workers without native TLS / blocking capability")
args = parser.parse_args(argv[:split])
backend = argv[split + 1:]
env = {k: v for k, v in os.environ.items() if not k.startswith("EVALSYNC_")}
with tempfile.TemporaryDirectory() as directory:
    config = Path(directory) / "h2o.conf"
    base = f"""num-threads: 2
listen:
  host: 127.0.0.1
  port: 18080
hosts:
  default:
    paths:
      /:
        file.dir: {directory}
"""
    cases = [(base, None)]
    if args.restricted:
        cases += [
            (base.replace("  port: 18080", "  port: 18080\n  ssl:\n    certificate-file: missing\n    key-file: missing"), "native TLS worker capability"),
            (base.replace(f"file.dir: {directory}", "proxy.reverse.url: http://127.0.0.1:19090/"), "worker capability"),
            (base + "access-log: '|cat'\n", "worker capability"),
            (base + "crash-handler: cat\n", "worker capability"),
            (base + "temp-buffer-threshold: 1048576\n", "blocking worker capability"),
            (base.replace("host: 127.0.0.1", "host: '::1'"), "explicit IPv4"),
        ]
    for text, error in cases:
        config.write_text(text)
        result = subprocess.run([args.binary, "-t", "-c", str(config), "--", *backend],
                                env=env, capture_output=True, text=True, timeout=15)
        assert (result.returncode == 0) == (error is None), result.stderr
        if error:
            assert error in result.stderr, result.stderr
    print(f"PASS: {len(cases)} configuration checks; no worker runtime or network devices started")
