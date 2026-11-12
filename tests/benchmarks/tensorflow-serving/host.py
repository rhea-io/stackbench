"""TensorFlow Serving's host side: the stock binary (gRPC's own engine on kernel
sockets, one case with owners null) and one socket-mux variant per stack
(.#benchmarks.tensorflow-serving.<variant>), today's ranking workload (two
validation Predicts, the "one" and "ten" loads, the engine statistics and, with
--flamegraphs, one flamegraph per variant on its one-owner case), with --measure
the same two loads as Xylem's gRPC workloads swept by the harness's load layer,
its budgets and the build-identity checks of benchmarks/tensorflow-serving/tests/
runtime_matrix.py (build_variant, IDENTITY) before any VM boots.

    tests/run.py --benchmark tensorflow-serving --all --workers 1,2,4 [--flamegraphs] [--measure] --pf PF --out DIR

The guest side gets the workload and every bound through guest_config().
"""
import hashlib
import json
import os
from pathlib import Path

from harness import elf, load
from harness.plugin import Budget, HostPlugin, Variant, profile_seconds
import stacks

STOCK = "stock"
PORT = 8500
MODEL_NAME = "ranking"
# In the guest root (default.nix): the validation requests with the SavedModel's
# ratings, and each variant's identity as evaluated.
VALIDATION = "share/stackbench-plugin/validation.json"
BUILDS = "share/stackbench-plugin/builds.json"
EXECUTABLE = "bin/tensorflow_model_server"
PROTOSET = "share/tensorflow-serving/predict.protoset"
LOAD_CLIENT = "bin/tfs-ranking-load"
# The socket-mux variants keep the stack's runtime and DPDK under their owner core.
OWNER_CORE = (("backendLibs", ("ownerCore", "mux", "backendLibs")),
              ("custom_dpdk", ("ownerCore", "mux", "custom_dpdk")))

# The ranking loads (loads.json, which default.nix reads too): ghz's requests (the pool), candidates
# per request, connections, calls in flight and seed. Measure mode sends the same pools (the guest
# root's predict/<load>.bin) as Xylem's workloads of the same names.
SPECS = json.loads((Path(__file__).resolve().parent / "loads.json").read_text())
LOADS = {name: {key: value for key, value in spec.items() if key != "seed"} for name, spec in SPECS.items()}
LOAD_SEEDS = {name: spec["seed"] for name, spec in SPECS.items()}
# Xylem's gRPC calls in flight per connection: ghz's, its calls over its connections (4).
MEASURE_PENDING = {load["concurrency"] // load["connections"] for load in LOADS.values()}.pop()
assert all(load["concurrency"] == MEASURE_PENDING * load["connections"] for load in LOADS.values())
# The flamegraph run: a closed-loop one-candidate load for load_seconds, and perf
# from <delay> seconds into it for <seconds>.
FLAME = dict(event="cpu-clock", frequency=499, call_graph="dwarf", seconds=20, delay=10, load_seconds=45,
             connections=8, concurrency=32, candidates=1, pool=1000, seed=7, mmap="64M")
# gRPC's synchronous server answers RESOURCE_EXHAUSTED when its last poller takes a
# call without quota for another one; a thread holds its quota until it runs again
# while the client's next call is in flight: the quota covers the clients' calls in
# flight twice. A ceiling only. A case that measures also covers the load layer's
# largest closed loop (its open loops keep fewer calls in flight unless overloaded).
GRPC_MIN_THREADS = 2 * max(load["concurrency"] for load in (*LOADS.values(), FLAME))
MEASURE_GRPC_MIN_THREADS = max(GRPC_MIN_THREADS,
                               2 * max(concurrency for policy, concurrency in load.SWEEP if policy == load.CLOSED_LOOP))
# The engine rewrites its statistics file (by rename) every 500 ms.
STATS_REWRITES, STATS_WAIT_SECONDS = 2, 10
TOLERANCE = 1e-4
MIN_ACCEPTED = 18
# Every owner must accept a connection: the client phase's ~18 leave one of 4 owners on hashed
# flows without any about 2% of the time, so further connections, each one readiness Predict,
# follow until the statistics show every owner having accepted one, at most SPREAD_CONNECTIONS
# ((3/4)^32 ~ 1e-4 for an owner still missing).
SPREAD_CONNECTIONS = 32
MIN_BYTES = 440000
MIN_SAMPLES = 2000
MIN_MATCHES = 20

READY_SECONDS = 300          # the model's load and the stack's start
ATTEMPT_SECONDS = 15         # one grpcurl readiness Predict
REFUSAL_ATTEMPT_SECONDS = 6  # one while a refused server should exit
SPREAD_SECONDS = 6           # one spread Predict on the warm server
PREDICT_SECONDS = 60         # one validation Predict
LOAD_SECONDS = 600           # one validation load
REFUSAL_SECONDS = 120        # a refused server exits by itself
STOP_SECONDS = 30            # the server's exit after SIGTERM (then SIGKILL)
KILL_SECONDS = 10
QUERY_SECONDS = 15           # the client VF's counters

# Symbols of the engine, its main hook and socket-mux in every socket-mux variant,
# and per backend one prefix of its native API, defined or imported from the
# stack's library (benchmarks/tensorflow-serving/variant.nix adapterSymbols, as
# the linker names them).
ENGINE_SYMBOLS = ("tfs_engine_main", "__wrap_main", "mux_epoll_wait")
ADAPTER = {"linux": ("mux_epoll_wait",), "gvisor": ("gvisor_",), "ix": ("ix_",), "mtcp": ("mtcp_",),
           "tas": ("tas_",), "caladan": ("tcp_readv2", "tcp_dial_nonblocking", "tcp_qclose"),
           "seastar": ("_ZN7seastar",), "vpp": ("vppcom_",), "iip": ("iip_",), "fstack": ("ff_",),
           "demikernel": ("demi_",), "ntcp": ("ntcp_mux_",)}


def client_seconds(flamegraph):
    """The client phase: both validation Predicts, both loads, the spread connections
    with a statistics reading before each and after the last, the statistics and the
    counters; with a flamegraph its load (until perf starts, then until it ends) and
    the profile."""
    spread = SPREAD_CONNECTIONS * (SPREAD_SECONDS + STATS_WAIT_SECONDS) + STATS_WAIT_SECONDS
    seconds = 2 * PREDICT_SECONDS + sum(LOAD_SECONDS for _ in LOADS) + spread + STATS_WAIT_SECONDS + \
        2 * QUERY_SECONDS
    if flamegraph:
        seconds += FLAME["delay"] + profile_seconds(FLAME["seconds"]) + FLAME["load_seconds"] + 120 + KILL_SECONDS
    return seconds


def measure_seconds(case):
    """The load sweep of both loads with the case's repetitions and fixed open-loop rates."""
    return load.seconds(len(LOADS), repeats=case.measure_repeats, fixed=len(case.open_loop_rps),
                        at=dict(case.measure_repeats_at))


class BuildError(ValueError):
    pass


def require(value, message):
    if not value:
        raise BuildError(message)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as binary:
        for chunk in iter(lambda: binary.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_identity(case, built):
    """The built variant against its evaluated identity (the guest root's builds.json:
    backend, output, the owner core's backendLibs and custom_dpdk), its executable
    and its symbols (the engine, socket-mux and the backend's native API), and the
    model, client and validation roots."""
    name = case.variant.name
    output = Path(built["variant"])
    executable = output / EXECUTABLE
    require(executable.is_file() and os.access(executable, os.X_OK), f"{case.name}: {executable} is not an executable")
    root = Path(built["roots"]["guest"])
    identity = json.loads((root / BUILDS).read_text())[name]
    require(identity["path"] == str(output), f"{case.name}: built {output}, evaluated {identity['path']}")
    require(identity["backend"] == (None if name == STOCK else name),
            f"{case.name}: the evaluated backend is {identity['backend']!r}")
    passthru = built.get("passthru", {})
    for key in stacks.guest_roots(case.stack):
        require(passthru.get(key) == identity[key], f"{case.name}: {key} {passthru.get(key)} is not the owner "
                f"core's {identity[key]}")
        require(Path(passthru[key]).is_dir(), f"{case.name}: missing {key} {passthru[key]}")
    binary = elf.read(executable)
    symbols = binary.defined | binary.imported
    if name == STOCK:
        require("tfs_engine_main" not in binary.defined, f"{case.name}: the stock binary carries the engine")
    else:
        missing = [s for s in ENGINE_SYMBOLS if s not in binary.defined]
        require(not missing, f"{case.name}: not the socket-mux build, missing {missing}")
        require(any(s.startswith(ADAPTER[name]) for s in symbols),
                f"{case.name}: no {'|'.join(ADAPTER[name])} symbol of the {name} backend")
    model, client = Path(built["roots"]["model"]), Path(built["roots"]["client"])
    require((model / "1/saved_model.pb").is_file() and (model / "1/variables").is_dir(),
            f"{case.name}: {model} is not a model base path with version 1")
    require(os.access(client / LOAD_CLIENT, os.X_OK) and (client / PROTOSET).is_file(),
            f"{case.name}: {client} lacks {LOAD_CLIENT} or {PROTOSET}")
    requests = json.loads((root / VALIDATION).read_text())["requests"]
    require([r["name"] for r in requests] == ["observed-pairs", "one-user"],
            f"{case.name}: validation requests {[r['name'] for r in requests]}")
    return dict(variant=name, backend=identity["backend"], output=str(output), executable=str(executable),
                executable_sha256=sha256(executable), elf_build_id=binary.build_id,
                backendLibs=passthru.get("backendLibs"), custom_dpdk=passthru.get("custom_dpdk"),
                model=str(model), client=str(client))


class TensorflowServingPlugin(HostPlugin):
    name = "tensorflow-serving"
    attribute = ("tests", "benchmarks", "tensorflow-serving")
    guest_roots = ("guest", "model", "client")
    variants = (Variant(STOCK, "linux", ("benchmarks", "tensorflow-serving", STOCK), per_owner=False),
                *(Variant(stack, stack, ("benchmarks", "tensorflow-serving", stack), passthru=OWNER_CORE)
                  for stack in stacks.STACKS))
    ports = (PORT,)
    load_workloads = tuple(LOADS)

    def __init__(self):
        self.identities, self.verified = {}, {}

    def flamegraph(self, case):
        # each variant's one-owner case (stock: its only one)
        return case.kind == "serve" and case.owners in (None, 1)

    def measures(self, case):
        return case.kind == "serve"

    def case_roots(self, case):
        return self.guest_roots + (("load",) if case.measure else ())

    def budget(self, case):
        return Budget(ready=READY_SECONDS, client=client_seconds(case.flamegraphs),
                      stop=STOP_SECONDS + KILL_SECONDS, refuse=REFUSAL_SECONDS, prepare=10, verdict=60,
                      measure=measure_seconds(case))

    def check_build(self, case, built, commands):
        # both owner counts of a variant run the same build
        if built["variant"] not in self.verified:
            self.verified[built["variant"]] = build_identity(case, built)
        self.identities[case.name] = self.verified[built["variant"]]

    def guest_config(self, case, built):
        config = dict(model_name=MODEL_NAME, stock=case.variant.name == STOCK, loads=LOADS, load_seeds=LOAD_SEEDS,
                      flame=FLAME, grpc_min_threads=MEASURE_GRPC_MIN_THREADS if case.measure else GRPC_MIN_THREADS,
                      stats_rewrites=STATS_REWRITES,
                      tolerance=TOLERANCE, min_accepted=MIN_ACCEPTED, min_bytes=MIN_BYTES, min_samples=MIN_SAMPLES,
                      min_matches=MIN_MATCHES, spread_connections=SPREAD_CONNECTIONS,
                      seconds=dict(attempt=ATTEMPT_SECONDS, refusal_attempt=REFUSAL_ATTEMPT_SECONDS,
                                   predict=PREDICT_SECONDS, spread=SPREAD_SECONDS, load=LOAD_SECONDS, stats=STATS_WAIT_SECONDS,
                                   stop=STOP_SECONDS, kill=KILL_SECONDS),
                      build=self.identities.get(case.name))
        if case.measure:
            config.update(measure=load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                                dict(case.measure_repeats_at)),
                          measure_pending=MEASURE_PENDING)
        return config


PLUGIN = TensorflowServingPlugin()
