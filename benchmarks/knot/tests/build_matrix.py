#!/usr/bin/env python3
"""Build current Knot flake variants and emit identities without starting engines."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

BACKENDS = ("linux", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "iip",
            "fstack", "demikernel", "gvisor")
ROOT = Path(__file__).resolve().parents[3]
NIX = ["nix", "--extra-experimental-features", "nix-command flakes"]
IDENTITY = """p: {
  backend = p.backend;
  drvPath = p.drvPath;
  output = toString p;
  backendLibs = if p.backend == "linux" then null else toString p.backendLibs;
  custom_dpdk = toString p.custom_dpdk;
}"""


def require(value, message):
    if not value:
        raise ValueError(message)


def run(command, deadline, limit):
    remaining = min(limit, deadline - time.monotonic())
    require(remaining > 0, "matrix deadline exceeded")
    return subprocess.check_output(command, cwd=ROOT, text=True, timeout=remaining)


def build(backend, deadline, build_timeout):
    attribute = f".#benchmarks.knot.{backend}"
    identity = json.loads(run(NIX + ["eval", "--json", attribute, "--apply", IDENTITY], deadline, 120))
    require(identity["backend"] == backend, "evaluated backend mismatch")
    # Normal Nix substitution reuses cached dependencies, while derivation identity
    # follows the current checkout. Never use old result links or start a server.
    result = json.loads(run(NIX + ["build", "--no-link", "--print-build-logs", "--json", attribute],
                            deadline, build_timeout))
    require(len(result) == 1 and result[0]["drvPath"] == identity["drvPath"],
            "build/evaluation derivation mismatch (source changed during build?)")
    output = result[0]["outputs"]["out"]
    if isinstance(output, dict):
        output = output["path"]
    require(output == identity["output"], "unexpected build output")
    path = Path(output)
    executable = path / "bin/knot-bench"
    require(executable.is_file() and os.access(executable, os.X_OK), "missing executable")
    info = json.loads((path / "share/knot/build.json").read_text())
    provenance = json.loads((ROOT / "benchmarks/knot/source.json").read_text())
    require(info["schema_version"] == 1 and info["version"] == provenance["version"],
            "release metadata mismatch")
    require(info["release_sha256"] == provenance["release"]["sha256"], "release checksum mismatch")
    for key in ("backend", "backendLibs", "custom_dpdk"):
        require(info[key] == identity[key], f"installed {key} metadata mismatch")
    if backend != "linux":
        require(Path(identity["backendLibs"]).is_dir(), "missing native stack root")
    dpdk = Path(identity["custom_dpdk"])
    require((dpdk / "lib/pkgconfig/libdpdk.pc").is_file() or
            (dpdk / "lib64/pkgconfig/libdpdk.pc").is_file(), "missing matching DPDK root")
    symbols = {line.split()[-1] for line in
               run(["nm", "--defined-only", str(executable)], deadline, 60).splitlines() if line.split()}
    for symbol in ("kb_answer", "kb_backend", "knot_pkt_parse", "process_query_layer",
                   "mux_socket", "stack_workers_start"):
        require(symbol in symbols, f"missing real engine/transport symbol: {symbol}")
    notes = run(["readelf", "--notes", str(executable)], deadline, 60)
    build_id = re.search(r"Build ID: ([0-9a-f]+)", notes)
    with executable.open("rb") as binary:
        digest = hashlib.sha256()
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    identity.update(status="passed", attribute=attribute, executable=str(executable),
                    executable_sha256=digest.hexdigest(),
                    elf_build_id=build_id.group(1) if build_id else None,
                    version=info["version"], release_sha256=info["release_sha256"])
    return identity


def positive(value):
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--all", action="store_true")
    selection.add_argument("--backend", choices=BACKENDS, action="append")
    parser.add_argument("--output", type=Path, help="also save the JSON result")
    parser.add_argument("--build-timeout", type=positive, default=2700, help="seconds per backend")
    parser.add_argument("--timeout", type=positive, default=10800, help="seconds for the entire matrix")
    args = parser.parse_args()
    if args.output:
        target = args.output.resolve()
        require(target.is_relative_to(ROOT), "output must stay inside this worktree")
        # Artifacts belong in an ignored location, never in the source snapshot.
        subprocess.run(["git", "check-ignore", "--quiet", str(target)], cwd=ROOT, check=True)
    deadline = time.monotonic() + args.timeout
    backends = BACKENDS if args.all else tuple(dict.fromkeys(args.backend))
    records = []
    for backend in backends:
        print(f"Building Knot backend={backend}", file=sys.stderr, flush=True)
        try:
            record = build(backend, deadline, args.build_timeout)
            print(f"PASS {backend}: {record['executable']}", file=sys.stderr, flush=True)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            record = {"backend": backend, "status": "failed", "error": str(error)}
            print(f"FAIL {backend}: {error}", file=sys.stderr, flush=True)
        records.append(record)
    report = {"schema_version": 1, "builds": records,
              "passed": len(records) == len(backends) and all(r["status"] == "passed" for r in records)}
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(text)
    sys.stdout.write(text)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
