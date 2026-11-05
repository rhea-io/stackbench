"""Test tfs-ranking-load and predict.protoset against a fake PredictionService.

Usage: check_client.py LOAD PROTOSET MODEL_BASE_PATH ML_100K_ZIP FAKE_SERVER
"""

import base64
import json
import math
import os
import subprocess
import sys
import tempfile
import time
import zipfile

import numpy as np
import tensorflow as tf

METHOD = "tensorflow.serving.PredictionService/Predict"


def start_server(server, model, protoset, tmp):
    port_file = os.path.join(tmp, "port")
    peers_file = os.path.join(tmp, "peers")
    open(peers_file, "w").close()
    proc = subprocess.Popen([sys.executable, "-I", server, model, protoset, port_file, peers_file])
    deadline = time.monotonic() + 300
    while not os.path.exists(port_file):
        if proc.poll() is not None:
            sys.exit(f"fake server exited with status {proc.returncode}")
        if time.monotonic() > deadline:
            proc.kill()
            sys.exit("fake server did not start")
        time.sleep(0.2)
    with open(port_file) as f:
        port = int(f.read())
    return proc, f"127.0.0.1:{port}", peers_file


def peer_count(peers_file):
    with open(peers_file) as f:
        return sum(1 for line in f if line.strip())


def run_load(load, *args):
    print("+ tfs-ranking-load", *args, flush=True)
    result = subprocess.run([load, *args], stdout=subprocess.PIPE, text=True)
    print(result.stdout, end="", flush=True)
    return result


def check_summary(stdout, requests):
    summary = json.loads(stdout)  # fails unless stdout is exactly one JSON value
    assert stdout.count("\n") == 1 and stdout.endswith("\n"), repr(stdout)
    assert sorted(summary) == ["count", "errors", "latency_ms", "rps"], summary
    assert isinstance(summary["count"], int) and summary["count"] >= requests, summary
    assert isinstance(summary["errors"], int), summary
    assert summary["rps"] > 0, summary
    latency = summary["latency_ms"]
    assert sorted(latency) == ["p50", "p90", "p99", "p999"], latency
    values = [latency[k] for k in ("p50", "p90", "p99", "p999")]
    assert all(isinstance(v, (int, float)) and math.isfinite(v) and v > 0 for v in values), latency
    assert values == sorted(values), latency
    return summary


def check_load(load, target, peers_file, connections, concurrency, requests, candidates, seed):
    before = peer_count(peers_file)
    result = run_load(load, "--target", target, "--connections", str(connections),
                      "--concurrency", str(concurrency), "--requests", str(requests),
                      "--candidates", str(candidates), "--seed", str(seed))
    assert result.returncode == 0, result.returncode
    summary = check_summary(result.stdout, requests)
    assert summary["errors"] == 0, summary
    used = peer_count(peers_file) - before
    assert used == connections, f"{used} connections used, expected {connections}"


def check_duration(load, target, peers_file):
    # --duration sends for that long, cycling through --requests requests,
    # and waits for the requests in flight: no error at the end.
    before = peer_count(peers_file)
    started = time.monotonic()
    result = run_load(load, "--target", target, "--connections", "2", "--concurrency", "4",
                      "--requests", "10", "--duration", "3", "--seed", "3")
    elapsed = time.monotonic() - started
    assert result.returncode == 0, result.returncode
    summary = check_summary(result.stdout, 11)
    assert summary["errors"] == 0, summary
    assert elapsed >= 3, f"--duration 3 returned after {elapsed:.1f} s"
    used = peer_count(peers_file) - before
    assert used == 2, f"{used} connections used, expected 2"


def check_errors_counted(load, target):
    # Every RPC fails with NOT_FOUND for an unknown model name.
    result = run_load(load, "--target", target, "--connections", "1", "--concurrency", "2",
                      "--requests", "20", "--model-name", "no-such-model")
    assert result.returncode != 0, "non-OK RPCs must fail the run"
    summary = check_summary(result.stdout, 20)
    assert summary["errors"] == 20, summary


def check_invalid_arguments(load, target):
    cases = [
        ["--connections", "4", "--concurrency", "2"],
        ["--candidates", "0"],
        ["--requests", "0"],
        ["--duration", "0"],
        ["--candidates", "100000"],
    ]
    for args in cases:
        result = run_load(load, "--target", target, *args)
        assert result.returncode != 0 and result.stdout == "", (args, result)
    result = run_load(load, "--requests", "1")
    assert result.returncode != 0 and result.stdout == "", "missing --target must fail"


def check_grpcurl(protoset, model, archive, target):
    with zipfile.ZipFile(archive) as zf:
        items = zf.read("ml-100k/u.item").decode("latin-1").splitlines()
    titles = sorted({line.split("|")[1] for line in items if line})
    non_ascii = next(t for t in titles if not t.isascii())
    users = ["1", "42", "943", "500", "7"]
    movies = titles[:2] + [non_ascii, titles[-1], "Toy Story (1995)"]

    def tensor(values):
        return {"dtype": "DT_STRING", "tensor_shape": {"dim": [{"size": len(values)}]},
                "string_val": [base64.b64encode(v.encode()).decode() for v in values]}

    request = {"model_spec": {"name": "ranking", "signature_name": "serving_default"},
               "inputs": {"user_id": tensor(users), "movie_title": tensor(movies)}}
    print("+ grpcurl", METHOD, flush=True)
    result = subprocess.run(
        ["grpcurl", "-plaintext", "-protoset", protoset, "-d", "@", target, METHOD],
        input=json.dumps(request), stdout=subprocess.PIPE, text=True, check=True)
    print(result.stdout, end="", flush=True)
    rating = json.loads(result.stdout)["outputs"]["rating"]
    assert rating["dtype"] == "DT_FLOAT", rating
    assert [int(d["size"]) for d in rating["tensorShape"]["dim"]] == [len(users)], rating
    served = np.array(rating["floatVal"], dtype=np.float32)

    signature = tf.saved_model.load(f"{model}/1").signatures["serving_default"]
    expected = signature(user_id=tf.constant(users), movie_title=tf.constant(movies))["rating"].numpy()
    print(f"served {served.tolist()}\nin-process {expected.tolist()}", flush=True)
    np.testing.assert_allclose(served, expected, rtol=0, atol=1e-4)


def main(load, protoset, model, archive, server):
    with tempfile.TemporaryDirectory() as tmp:
        proc, target, peers_file = start_server(server, model, protoset, tmp)
        try:
            check_invalid_arguments(load, target)
            check_load(load, target, peers_file, 2, 4, 200, 1, 1)
            check_load(load, target, peers_file, 2, 4, 200, 10, 2)
            check_duration(load, target, peers_file)
            check_errors_counted(load, target)
            check_grpcurl(protoset, model, archive, target)
        finally:
            proc.terminate()
            proc.wait()
    print("client ok")


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    main(*sys.argv[1:])
