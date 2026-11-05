#!@python@/bin/python3 -I
"""Load TF Serving's gRPC Predict with MovieLens-100K ranking requests.

Every request scores one random user against --candidates random movie titles,
drawn deterministically from --seed out of the ML-100K archive in the Nix
store. ghz sends --requests of them over exactly --connections gRPC
connections with --concurrency workers; with --duration SECONDS it sends them
round-robin for that long instead, then waits for the requests in flight.
Prints one JSON object on stdout:
{"count", "errors", "rps", "latency_ms": {"p50", "p90", "p99", "p999"}}.
"""

import argparse
import base64
import json
import math
import os
import random
import subprocess
import sys
import tempfile
import zipfile

GHZ = "@ghz@/bin/ghz"
PROTOSET = "@protoset@"
DATASET = "@dataset@"
METHOD = "tensorflow.serving.PredictionService/Predict"
PERCENTILES = (("p50", 50), ("p90", 90), ("p99", 99), ("p999", 99.9))


def parse_args(argv):
    parser = argparse.ArgumentParser(prog="tfs-ranking-load", description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True, help="host:port of the gRPC server")
    parser.add_argument("--connections", type=int, default=1, help="gRPC connections (default 1)")
    parser.add_argument("--concurrency", type=int, default=1, help="concurrent workers (default 1)")
    parser.add_argument("--requests", type=int, default=1000, help="Predict requests to send (default 1000)")
    parser.add_argument("--candidates", type=int, default=1, help="movie titles scored per request (default 1)")
    parser.add_argument("--seed", type=int, default=0, help="seed for the request mix (default 0)")
    parser.add_argument("--model-name", default="ranking", help="model_spec.name (default ranking)")
    parser.add_argument("--signature-name", default="serving_default",
                        help="model_spec.signature_name (default serving_default)")
    parser.add_argument("--timeout", default="20s", help="per-request ghz timeout (default 20s)")
    parser.add_argument("--duration", type=int,
                        help="send for this many seconds, cycling through the --requests requests")
    args = parser.parse_args(argv)
    for name in ("connections", "concurrency", "requests", "candidates", "duration"):
        if getattr(args, name) is not None and getattr(args, name) < 1:
            parser.error(f"--{name} must be at least 1")
    if args.connections > args.concurrency:
        parser.error("--connections cannot exceed --concurrency")
    return args


def read_dataset():
    """Return the sorted user ids and movie titles of ML-100K."""
    with zipfile.ZipFile(DATASET) as zf:
        items = zf.read("ml-100k/u.item").decode("latin-1")
        data = zf.read("ml-100k/u.data").decode("ascii")
    titles = sorted({line.split("|")[1] for line in items.splitlines() if line})
    users = sorted({line.split("\t")[0] for line in data.splitlines() if line}, key=int)
    return users, titles


def string_tensor(values):
    return {
        "dtype": "DT_STRING",
        "tensor_shape": {"dim": [{"size": len(values)}]},
        "string_val": [base64.b64encode(v.encode("utf-8")).decode("ascii") for v in values],
    }


def make_requests(args, users, titles):
    rng = random.Random(args.seed)
    requests = []
    for _ in range(args.requests):
        user = rng.choice(users)
        movies = rng.sample(titles, args.candidates)
        requests.append({
            "model_spec": {"name": args.model_name, "signature_name": args.signature_name},
            "inputs": {
                "user_id": string_tensor([user] * args.candidates),
                "movie_title": string_tensor(movies),
            },
        })
    return requests


def percentile(sorted_values, pct):
    """Nearest-rank percentile of an ascending list."""
    if not sorted_values:
        return None
    rank = max(1, math.ceil(pct / 100 * len(sorted_values)))
    return sorted_values[rank - 1]


def summarize(report, requested):
    """<requested> is None for a --duration run, which has no request count."""
    count = int(report.get("count", 0))
    statuses = report.get("statusCodeDistribution") or {}
    # Every completed RPC whose status is not OK is an error, and so is every
    # requested RPC that ghz never completed.
    errors = count - int(statuses.get("OK", 0)) + max(0, (requested or 0) - count)
    latencies = sorted(d["latency"] / 1e6 for d in report.get("details") or [])
    return {
        "count": count,
        "errors": errors,
        "rps": float(report.get("rps", 0.0)),
        "latency_ms": {name: percentile(latencies, pct) for name, pct in PERCENTILES},
    }


def main(argv):
    args = parse_args(argv)
    users, titles = read_dataset()
    if args.candidates > len(titles):
        sys.exit(f"tfs-ranking-load: --candidates cannot exceed the {len(titles)} ML-100K titles")
    with tempfile.TemporaryDirectory(prefix="tfs-ranking-load-") as tmp:
        data_file = os.path.join(tmp, "requests.json")
        report_file = os.path.join(tmp, "report.json")
        with open(data_file, "w") as f:
            json.dump(make_requests(args, users, titles), f)
        command = [
            GHZ, "--insecure",
            "--protoset", PROTOSET,
            "--call", METHOD,
            "--data-file", data_file,
            "--disable-template-functions", "--disable-template-data",
            *(["--duration", f"{args.duration}s", "--duration-stop", "wait"] if args.duration
              else ["--total", str(args.requests)]),
            "--concurrency", str(args.concurrency),
            "--connections", str(args.connections),
            "--timeout", args.timeout,
            "--format", "json",
            "--output", report_file,
            args.target,
        ]
        # Keep stdout for the one JSON summary.
        status = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=sys.stderr).returncode
        if status != 0:
            sys.exit(f"tfs-ranking-load: ghz exited with status {status}")
        with open(report_file) as f:
            report = json.load(f)
    summary = summarize(report, None if args.duration else args.requests)
    if summary["errors"]:
        # What failed, for the caller's log: stdout keeps the one summary.
        print(json.dumps({key: report.get(key) for key in ("statusCodeDistribution", "errorDistribution")}),
              file=sys.stderr, flush=True)
    print(json.dumps(summary), flush=True)
    return 1 if summary["errors"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
