"""Smoke test of a TF Serving variant on the socket-mux EventEngine (IPv4 loopback).

Usage: check_smoke.py BACKEND SERVER MODEL_BASE_PATH LOAD PROTOSET ML_100K_ZIP

- TFS_ENGINE_OWNERS=0 makes SERVER exit non-zero within 120 s;
- with 2 owners and TFS_ENGINE_STATS, SERVER answers Predict on 127.0.0.1
  with the SavedModel's in-process ratings (within 1e-4) for 24 observed
  (user, movie) pairs and for one user against 10 movies;
- short tfs-ranking-load runs have no errors;
- its owner threads are tfs_owner_0 and tfs_owner_1, each on CPU
  TFS_ENGINE_CPU_BASE + k where two adjacent CPUs are the test's, else on the
  process's CPUs (TFS_ENGINE_CPU_BASE unset);
- the stats file names BACKEND and shows both owners accepting connections and
  moving bytes in both directions, and counts every connection the test made;
- SIGTERM ends the owners and the backend: SERVER exits 0 within 60 s, says so,
  and its last stats file holds the same.
"""

import base64
import json
import os
import random
import signal
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

import numpy as np
import tensorflow as tf

METHOD = "tensorflow.serving.PredictionService/Predict"
OWNERS = 2


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def server_command(server, port, model):
    return [server, f"--port={port}", "--rest_api_port=0", "--model_name=ranking",
            f"--model_base_path={model}"]


def check_zero_owners(server, model):
    env = dict(os.environ, TFS_ENGINE_OWNERS="0")
    print("+ TFS_ENGINE_OWNERS=0 tensorflow_model_server", flush=True)
    result = subprocess.run(server_command(server, free_port(), model), env=env, timeout=120,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(result.stdout, end="", flush=True)
    assert result.returncode != 0, "TFS_ENGINE_OWNERS=0 must not serve"
    assert "TFS_ENGINE_OWNERS" in result.stdout, "the engine must reject TFS_ENGINE_OWNERS=0"
    print(f"zero owners: exit status {result.returncode}", flush=True)


def owner_cpu_base():
    """The first of two adjacent CPUs of this process, or None: owner k may then run on base + k
    without leaving the test's CPUs."""
    ours = os.sched_getaffinity(0)
    return next((cpu for cpu in sorted(ours) if cpu + 1 in ours), None)


def check_owner_cpus(pid, base):
    """Each owner thread (comm tfs_owner_<k>) on CPU base + k, or on the process's CPUs without a base."""
    owners = {}
    for tid in os.listdir(f"/proc/{pid}/task"):
        try:
            with open(f"/proc/{pid}/task/{tid}/comm") as f:
                comm = f.read().rstrip("\n")
            if comm.startswith("tfs_owner_"):
                owners.setdefault(comm, []).append(os.sched_getaffinity(int(tid)))
        except (FileNotFoundError, ProcessLookupError):
            continue
    process = os.sched_getaffinity(pid)
    print(f"owner threads {sorted(owners)} (CPU base {base}): "
          f"{ {name: [sorted(cpus) for cpus in found] for name, found in sorted(owners.items())} }", flush=True)
    assert sorted(owners) == [f"tfs_owner_{k}" for k in range(OWNERS)], owners
    for k in range(OWNERS):
        found = owners[f"tfs_owner_{k}"]
        assert len(found) == 1, (k, found)
        assert found[0] == ({base + k} if base is not None else process), (k, found[0], base, process)


def read_dataset(archive):
    """Observed (user, title) pairs and the sorted titles of ML-100K."""
    with zipfile.ZipFile(archive) as zf:
        items = zf.read("ml-100k/u.item").decode("latin-1").splitlines()
        data = zf.read("ml-100k/u.data").decode("ascii").splitlines()
    title = {line.split("|")[0]: line.split("|")[1] for line in items if line}
    pairs = [(f[0], title[f[1]]) for f in (line.split("\t") for line in data if line)]
    return pairs, sorted(set(title.values()))


def string_tensor(values):
    return {"dtype": "DT_STRING", "tensor_shape": {"dim": [{"size": len(values)}]},
            "string_val": [base64.b64encode(v.encode()).decode() for v in values]}


def predict(protoset, target, users, movies):
    """Served ratings, or None if the server does not answer (yet)."""
    request = {"model_spec": {"name": "ranking", "signature_name": "serving_default"},
               "inputs": {"user_id": string_tensor(users), "movie_title": string_tensor(movies)}}
    result = subprocess.run(
        ["grpcurl", "-plaintext", "-protoset", protoset, "-d", "@", target, METHOD],
        input=json.dumps(request), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode != 0:
        return None
    rating = json.loads(result.stdout)["outputs"]["rating"]
    assert rating["dtype"] == "DT_FLOAT", rating
    return np.array(rating["floatVal"], dtype=np.float32)


def check_ratings(protoset, model, archive, target):
    """One Predict per call; returns the number of connections used."""
    pairs, titles = read_dataset(archive)
    rng = random.Random(1)
    observed = rng.sample(pairs, 24)
    queries = [([u for u, _ in observed[i:i + 3]], [m for _, m in observed[i:i + 3]])
               for i in range(0, len(observed), 3)]
    user = observed[0][0]
    queries.append(([user] * 10, rng.sample(titles, 10)))

    signature = tf.saved_model.load(f"{model}/1").signatures["serving_default"]
    for users, movies in queries:
        served = predict(protoset, target, users, movies)
        assert served is not None, f"Predict failed for {users} {movies}"
        expected = signature(user_id=tf.constant(users), movie_title=tf.constant(movies))["rating"].numpy()
        print(f"users {users}\nserved {served.tolist()}\nin-process {expected.tolist()}", flush=True)
        np.testing.assert_allclose(served, expected, rtol=0, atol=1e-4)
    return len(queries)


def run_load(load, target, connections, concurrency, requests, candidates, seed):
    args = ["--target", target, "--connections", str(connections), "--concurrency", str(concurrency),
            "--requests", str(requests), "--candidates", str(candidates), "--seed", str(seed)]
    print("+ tfs-ranking-load", *args, flush=True)
    result = subprocess.run([load, *args], stdout=subprocess.PIPE, text=True, timeout=600)
    print(result.stdout, end="", flush=True)
    summary = json.loads(result.stdout)
    assert result.returncode == 0 and summary["errors"] == 0, summary
    return connections


def check_stats(path, backend, connections):
    with open(path) as f:
        stats = json.load(f)
    print(f"stats {json.dumps(stats)}", flush=True)
    assert stats["backend"] == backend, stats
    owners = stats["owners"]
    assert len(owners) == OWNERS, stats
    for owner in owners:
        assert owner["accepted"] >= 1 and owner["received_bytes"] > 0 and owner["sent_bytes"] > 0, stats
    # Every connection the test made went through the owners.
    assert sum(o["accepted"] for o in owners) >= connections, (connections, stats)


def main(backend, server, model, load, protoset, archive):
    check_zero_owners(server, model)
    with tempfile.TemporaryDirectory() as tmp:
        stats = os.path.join(tmp, "stats.json")
        port = free_port()
        target = f"127.0.0.1:{port}"
        base = owner_cpu_base()
        env = dict(os.environ, TFS_ENGINE_OWNERS=str(OWNERS), TFS_ENGINE_STATS=stats)
        env.pop("TFS_ENGINE_CPU_BASE", None)
        if base is not None:
            env["TFS_ENGINE_CPU_BASE"] = str(base)
        log = open(os.path.join(tmp, "server.log"), "w+")
        proc = subprocess.Popen(server_command(server, port, model), env=env, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 300
            while predict(protoset, target, ["1"], ["Toy Story (1995)"]) is None:
                assert proc.poll() is None, f"server exited with status {proc.returncode}"
                assert time.monotonic() < deadline, "server did not answer within 300 s"
                time.sleep(1)
            check_owner_cpus(proc.pid, base)
            connections = 1
            connections += check_ratings(protoset, model, archive, target)
            connections += run_load(load, target, 8, 16, 2000, 1, 1)
            connections += run_load(load, target, 4, 8, 200, 10, 2)
            time.sleep(3)
            check_stats(stats, backend, connections)
            assert proc.poll() is None, f"server exited with status {proc.returncode}"
            # SIGTERM ends the owners, which write the stats file a last time,
            # and the backend; the process exits 0.
            proc.send_signal(signal.SIGTERM)
            status = proc.wait(60)
            assert status == 0, f"server exited with status {status} after SIGTERM"
            check_stats(stats, backend, connections)
            log.seek(0)
            assert "tfs-owner: SIGTERM: owners and backend ended\n" in log.readlines(), \
                "no end of the owners and the backend in the server log"
            print("SIGTERM: exit status 0", flush=True)
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(60)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            log.seek(0)
            print("--- server log (tail)", *log.readlines()[-20:], sep="", flush=True)
    print(f"{backend} smoke ok")


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit(__doc__)
    main(*sys.argv[1:])
