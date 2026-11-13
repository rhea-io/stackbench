"""TF Serving's guest side: tensorflow_model_server on the server VF, grpcurl and
tfs-ranking-load in the client namespace, perf through the framework's profile().

Moved from benchmarks/tensorflow-serving/tests/runtime_guest.py (TfsGuest) at
fd8ed93c: the same server command and thread counts (on the stack's `server` CPU
role: TF's pools, the engine's callback pool and the gRPC server stay there), with
owner k (thread tfs_owner_<k>) of a socket-mux variant on the stack's target CPU k
(the server VF's IRQ CPUs on Linux), as h2o, mtd, memcached, ClickHouse and
Manticore have theirs: TFS_ENGINE_CPU_BASE where the stack executor pins threads
(OWNER_PINNED; ntcp pins its owners itself, elsewhere the owners may run on any
server CPU); case.json's "tfs_threads" has each thread role's CPUs. Then: readiness Predict, validation Predicts, loads, engine statistics, client
VF window, flamegraph load and refusal record; before the engine statistics are
judged, readiness Predicts on further connections until every owner has accepted
one (spread()). Measure mode then sweeps the same
two loads as Xylem gRPC workloads through the harness's load layer (load.py):
each load's pool of PredictRequests (the guest root's predict/<load>.bin, those
tfs-ranking-load gives ghz) in turn, measure_pending calls in flight per
connection as ghz has. The helper next to this file, tfs_verdicts, holds the
verdicts; the guest root holds bin/tfs-grpcurl, the validation requests with the
SavedModel's ratings, the builds' identities and the measure's messages, the
`model` and `client` roots the model base path and the load client.
After the sweep, every point's observed server threads (observe.py's thread
records) are checked against those CPUs (pin_problems(); case.json's
"tfs_pins"): a thread allowed a CPU outside its role's, or a window without
every pinned owner's thread, is a problem of the case.
"""
import json
from pathlib import Path
from signal import SIGKILL, SIGTERM
import time

import load
from plugin import GuestPlugin, Server
import profiling
from stacks.platform import cpu_set

import tfs_verdicts as verdicts

METHOD = "tensorflow.serving.PredictionService/Predict"
EXECUTABLE = "bin/tensorflow_model_server"
PROGRAM = "tensorflow_model_server"
# In the guest root, the client root and the model root.
GRPCURL = "bin/tfs-grpcurl"
VALIDATION = "share/stackbench-plugin/validation.json"
PROTOSET = "share/tensorflow-serving/predict.protoset"
LOAD_CLIENT = "bin/tfs-ranking-load"
# Each load's gRPC-framed PredictRequests for Xylem's messages_file, in the guest root.
MESSAGES = "share/stackbench-plugin/predict/{}.bin"
# The readiness Predict: one user against one title (base64 in string_val).
READINESS_USER = "MQ=="
READINESS_TITLE = "VG95IFN0b3J5ICgxOTk1KQ=="
ATTEMPT_INTERVAL = 1.0
CONNECT_SECONDS = 3
# Stacks whose owner k runs on target CPU k alone: those whose stack executor pins threads
# (STACK_WORKER_THREAD_AFFINITY, through TFS_ENGINE_CPU_BASE) and ntcp, which pins its owners itself.
# Elsewhere the owners may run on any server CPU.
OWNER_PINNED = {"linux": "TFS_ENGINE_CPU_BASE", "tas": "TFS_ENGINE_CPU_BASE", "vpp": "TFS_ENGINE_CPU_BASE",
                "gvisor": "TFS_ENGINE_CPU_BASE", "ntcp": "ntcp"}
# The owner core's name of owner k's thread (engine/owner/owner.c run_owner()).
OWNER = "tfs_owner_{}"


def readiness_request(model_name):
    return dict(model_spec=dict(name=model_name, signature_name="serving_default"),
                inputs=dict(user_id=dict(dtype="DT_STRING", tensor_shape=dict(dim=[dict(size=1)]),
                                         string_val=[READINESS_USER]),
                            movie_title=dict(dtype="DT_STRING", tensor_shape=dict(dim=[dict(size=1)]),
                                             string_val=[READINESS_TITLE])))


def server_threads(cpus, owners, grpc_min_threads):
    """TF's intra- and inter-op pools and the engine's callback pool get one thread per
    server CPU left by the owners (none for the stock binary), the gRPC server at most
    four threads per server CPU but never fewer than grpc_min_threads."""
    compute = max(1, len(cpus) - owners)
    return compute, max(4 * len(cpus), grpc_min_threads)


def placement(stock, stack, owners, cpus):
    """The server's thread roles and their CPUs from the case's CPU roles `cpus`: case.json's
    "tfs_threads". Every role on the `server` CPUs; on socket-mux variants the owners' CPU base is
    the first target CPU, and owner k is on target CPU k where OWNER_PINNED (not in a case the stack
    must refuse, whose target CPUs are fewer than the owners asked for)."""
    server = list(cpus["server"])
    roles = dict(process=server, tf_intra_op=server, tf_inter_op=server, grpc=server, other=server)
    if stock:
        return dict(role="server", cpu_base=None, owners_pinned_by=None, cpus=dict(roles, owners=None, engine=None))
    target = list(cpus["target"])
    if target != list(range(target[0], target[0] + len(target))):
        raise ValueError(f"the owners' CPUs {target} are not consecutive")
    pinned = OWNER_PINNED.get(stack) if len(target) == owners else None
    return dict(role="server", cpu_base=target[0], owners_pinned_by=pinned,
                cpus=dict(roles, engine=server,
                          owners={OWNER.format(k): [cpu] for k, cpu in enumerate(target)} if pinned else None))


def pin_problems(points, record):
    """Each point's observed server threads (its "observe" threads: affinity at the window's end and,
    if it changed, at its beginning) against `record` (placement()): an owner thread allowed any CPU
    but its own where the owners are pinned, any other thread one outside the process's CPUs, a
    window without every pinned owner's thread or without thread records."""
    process, owners = set(record["cpus"]["process"]), record["cpus"]["owners"] or {}
    problems = []
    for point in points:
        window, observed = point["window"], point.get("observe")
        if not observed or not observed.get("threads"):
            problems.append(f"{window}: no {PROGRAM} thread was observed")
            continue
        seen = set()
        for row in observed["threads"]:
            seen.add(row["comm"])
            allowed = set(owners[row["comm"]]) if row["comm"] in owners else process
            for affinity in dict.fromkeys((row["affinity"], row.get("affinity_before", row["affinity"]))):
                if not cpu_set(affinity) <= allowed:
                    problems.append(f"{window}: {PROGRAM} thread {row['comm']} ({row['tid']}) may run on CPUs "
                                    f"{affinity}, not only {sorted(allowed)}")
        missing = [name for name in owners if name not in seen]
        if missing:
            problems.append(f"{window}: no {PROGRAM} thread {', '.join(missing)} was observed")
    return problems


def save(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, indent=2) + "\n")


def tail(path, size=2000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError:
        return ""


class TensorflowServing(GuestPlugin):
    def root(self, ctx, name):
        return Path(ctx.paths["roots"][name])

    def target(self, ctx):
        return f"{ctx.server_address}:{ctx.ports[0]}"

    def stats_file(self, ctx):
        return ctx.work / "stats.json"

    def save_record(self, ctx):
        save(ctx.out / "tfs.json", ctx.tfs)

    def prepare(self, ctx):
        ctx.tfs = dict(build=ctx.config.get("build"), attempts=0)
        ctx.tfs_last_attempt = 0.0

    def server(self, ctx):
        stock = ctx.config["stock"]
        compute, grpc = server_threads(ctx.cpus["server"], 0 if stock else ctx.case["native_owners"],
                                       ctx.config["grpc_min_threads"])
        argv = [f"{ctx.paths['variant']}/{EXECUTABLE}", f"--port={ctx.ports[0]}", "--rest_api_port=0",
                f"--model_name={ctx.config['model_name']}", f"--model_base_path={self.root(ctx, 'model')}",
                f"--tensorflow_intra_op_parallelism={compute}", f"--tensorflow_inter_op_parallelism={compute}",
                f"--grpc_max_threads={grpc}"]
        if ctx.native.get("args"):
            argv += ["--", *ctx.native["args"]]
        threads = placement(stock, ctx.case["stack"], ctx.case["owners"], ctx.cpus)
        env = {} if stock else dict(TFS_ENGINE_OWNERS=str(ctx.case["owners"]),
                                    TFS_ENGINE_STATS=str(self.stats_file(ctx)), TFS_ENGINE_THREADS=str(compute),
                                    TFS_ENGINE_CPU_BASE=str(threads["cpu_base"]))
        ctx.tfs.update(argv=argv, env=env, cpus=ctx.cpus["server"],
                       threads=dict(tf_intra_op=compute, tf_inter_op=compute,
                                    engine=None if stock else compute, grpc_max=grpc),
                       placement=threads)
        ctx.case_fields(tfs_threads=threads)
        return Server(argv, env=env, cpus=threads["role"])

    # -- Predict -----------------------------------------------------------

    def predict(self, ctx, name, request, seconds, keep=True):
        """One grpcurl Predict of <request> from the client namespace. Returns (served,
        grpcurl's exit status or None, response, grpcurl's errors). Every attempt stays
        in the scratch directory; a completed exchange (status 0 and a response) is
        kept as predict/<name>.request.json and .response.json."""
        ctx.tfs["attempts"] += 1
        attempts = ctx.work / "attempts"
        attempts.mkdir(exist_ok=True)
        stem = attempts / f"{ctx.tfs['attempts']:04d}-{name}"
        body = json.dumps(request, indent=1) + "\n"
        Path(f"{stem}.request.json").write_text(body)
        response_path = Path(f"{stem}.response.json")
        argv = ctx.client_argv([str(self.root(ctx, "guest") / GRPCURL), "-plaintext", "-protoset",
                                str(self.root(ctx, "client") / PROTOSET), "-connect-timeout", str(CONNECT_SECONDS),
                                "-max-time", str(seconds - CONNECT_SECONDS), "-d", body, self.target(ctx), METHOD])
        proc, log = ctx.start(argv, f"grpcurl-{name}", stdout=response_path)
        try:
            code = ctx.wait(proc, seconds + 5)
        except Exception:
            ctx.signal(proc, SIGKILL)
            ctx.wait(proc, ctx.config["seconds"]["kill"])
            code = None
        response = response_path.read_text(errors="replace")
        served = code == 0 and bool(response.strip())
        if served and keep:
            (ctx.out / "predict").mkdir(exist_ok=True)
            (ctx.out / "predict" / f"{name}.request.json").write_text(body)
            (ctx.out / "predict" / f"{name}.response.json").write_text(response)
        return served, code, response, tail(log, 1000)

    def ready(self, ctx):
        # at most one Predict a second
        wait = ctx.tfs_last_attempt + ATTEMPT_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ctx.tfs_last_attempt = time.monotonic()
        refuse = ctx.case["kind"] == "refuse"
        seconds = ctx.config["seconds"]["refusal_attempt" if refuse else "attempt"]
        request = readiness_request(ctx.config["model_name"])
        served, code, response, errors = self.predict(ctx, "readiness", request, seconds, keep=refuse)
        if refuse:
            with (ctx.out / "refusal.log").open("a") as log:
                if ctx.tfs["attempts"] == 1:
                    log.write("readiness Predict request: " + json.dumps(request) + "\n")
                log.write(f"attempt {ctx.tfs['attempts']}: grpcurl exit status {code}, "
                          f"{'served' if served else 'not served'}\n")
                for label, text in (("response", response), ("grpcurl", errors)):
                    if text.strip():
                        log.write(f"  {label}: " + text.strip().replace("\n", "\n    ") + "\n")
        return served

    # -- client phase ------------------------------------------------------

    def load_argv(self, ctx, load, seed, duration=None):
        return ctx.client_argv([str(self.root(ctx, "client") / LOAD_CLIENT), "--target", self.target(ctx),
                                "--requests", str(load["requests"]), "--candidates", str(load["candidates"]),
                                "--connections", str(load["connections"]),
                                "--concurrency", str(load["concurrency"]), "--seed", str(seed),
                                *(["--duration", str(duration)] if duration else [])])

    def load(self, ctx, name, load):
        output = ctx.out / "load" / f"{name}.json"
        output.parent.mkdir(exist_ok=True)
        code, errors = ctx.run(self.load_argv(ctx, load, ctx.config["load_seeds"][name]), f"load-{name}",
                               ctx.config["seconds"]["load"], stdout=output)
        summary = verdicts.read_json(output)
        problems = [f"load {name}: {p}" for p in verdicts.check_load(summary, load["requests"])]
        if code != 0:
            problems.append(f"load {name}: tfs-ranking-load exited with status {code}: {errors[-1000:]}")
        return summary, problems

    def client(self, ctx):
        r, config = ctx.tfs, ctx.config
        problems = []
        before = ctx.client_counters()
        validation = json.loads((self.root(ctx, "guest") / VALIDATION).read_text())["requests"]
        r["predict"] = []
        for item in validation:
            served, code, response, errors = self.predict(ctx, item["name"], item["request"],
                                                          config["seconds"]["predict"])
            entry = dict(name=item["name"], pairs=len(item["expected"]), served=served)
            if served:
                _, entry["max_difference"], found = verdicts.check_ratings(item["expected"], response,
                                                                           config["tolerance"])
            else:
                found = [f"Predict {item['name']} failed with status {code}: {(response or errors)[-500:]}"]
            entry["problems"] = found
            problems += found
            r["predict"].append(entry)
        ctx.case_fields(loads={name: dict(load) for name, load in config["loads"].items()})
        r["load_results"] = {}
        for name, load in config["loads"].items():
            r["load_results"][name], found = self.load(ctx, name, load)
            problems += found
        after_loads = ctx.client_counters()
        if ctx.server.proc.poll() is not None:
            problems.append(f"the server exited with status {ctx.server.proc.returncode} during the loads")
            return dict(problems=problems)
        if ctx.case["flamegraphs"]:
            problems += [f"flamegraph: {p}" for p in self.flamegraph(ctx)]
        if not config["stock"]:
            problems += self.spread(ctx)
        # The last client request has ended. The engine's statistics are taken once it
        # has rewritten them since, then the client VF's counters, which only grow:
        # both cover every client request, and the counters at least the statistics.
        stats = None
        if not config["stock"]:
            try:
                r["stats_wait_seconds"] = verdicts.await_rewrites(
                    lambda: verdicts.file_identity(self.stats_file(ctx)), config["stats_rewrites"],
                    config["seconds"]["stats"])
            except verdicts.StatsTimeout as error:
                problems.append(str(error))
            stats = verdicts.read_json(self.stats_file(ctx))
            if stats is not None:
                save(ctx.out / "stats.json", stats)
                r["stats_totals"] = verdicts.stats_totals(stats)
        after = ctx.client_counters()
        r["client_vf"] = verdicts.client_window(before, after, validation_loads=after_loads)
        if config["stock"]:
            problems += verdicts.check_client_vf(r["client_vf"], config["min_bytes"])
        else:
            problems += verdicts.check_stats(stats, ctx.case["variant"], ctx.case["owners"], r["client_vf"],
                                             config["min_accepted"], config["min_bytes"])
        if ctx.server.proc.poll() is not None:
            problems.append(f"the server exited with status {ctx.server.proc.returncode}")
        return dict(problems=problems)

    def spread(self, ctx):
        """Readiness Predicts, each on a connection of its own, until every owner has accepted a
        connection (tfs_verdicts.spread()), at most spread_connections; ctx.tfs["spread"]."""
        config = ctx.config

        def read_stats():
            verdicts.await_rewrites(lambda: verdicts.file_identity(self.stats_file(ctx)), config["stats_rewrites"],
                                    config["seconds"]["stats"])
            return verdicts.read_json(self.stats_file(ctx))

        def connect():
            served, code, response, errors = self.predict(ctx, "spread", readiness_request(config["model_name"]),
                                                          config["seconds"]["spread"], keep=False)
            return [] if served else [f"spread: Predict failed with status {code}: {(response or errors)[-500:]}"]

        try:
            ctx.tfs["spread"], problems = verdicts.spread(read_stats, ctx.case["owners"], connect,
                                                          config["spread_connections"])
        except verdicts.StatsTimeout as error:
            return [f"spread: {error}"]
        return problems

    def flamegraph(self, ctx):
        """perf over the server (and the stack's daemon) during a closed-loop
        one-candidate load; <variant>.{folded,svg,meta.json} under flamegraphs/."""
        f, variant = ctx.config["flame"], ctx.case["variant"]
        load = dict(requests=f["pool"], candidates=f["candidates"], connections=f["connections"],
                    concurrency=f["concurrency"])
        output = ctx.out / "load/flame.json"
        proc, log = ctx.start(self.load_argv(ctx, load, f["seed"], duration=f["load_seconds"]), "load-flame",
                              stdout=output)
        problems, record = [], None
        try:
            time.sleep(f["delay"])
            if proc.poll() is not None:
                return [f"the flamegraph load exited early ({proc.returncode}): {tail(log)}"]
            try:
                record = ctx.profile(variant, ctx.top / "flamegraphs",
                                     f"TensorFlow Serving {variant} ({f['event']} {f['frequency']} Hz, "
                                     f"{f['seconds']} s)", f["seconds"], PROGRAM, event=f["event"],
                                     frequency=f["frequency"], call_graph=f["call_graph"], mmap=f["mmap"])
            except Exception as error:
                problems.append(str(error))
            try:
                ctx.wait(proc, f["load_seconds"] + 120)
            except Exception:
                problems.append(f"the flamegraph load outlived {f['load_seconds'] + 120} s")
        finally:
            # no client request outlives the flamegraph, even a failed one
            if proc.poll() is None:
                ctx.signal(proc, SIGKILL)
                ctx.wait(proc, ctx.config["seconds"]["kill"])
        summary = verdicts.read_json(output)
        problems += [f"load: {p}" for p in verdicts.check_load(summary)]
        if record is None:
            return problems
        stacks_found = profiling.parse_folded(Path(record["folded"]).read_text(errors="replace"))
        analysis = profiling.analyze(stacks_found, verdicts.required_frames(ctx.case["stack"], ctx.config["stock"]))
        save(ctx.top / "flamegraphs" / f"{variant}.meta.json",
             verdicts.flame_meta(f, ctx.case["owners"], summary, record, analysis))
        found = verdicts.flame_problems(analysis, record, ctx.daemon is not None, ctx.config["min_samples"],
                                        ctx.config["min_matches"])
        ctx.tfs["flamegraph"] = dict(samples=analysis["samples"], matches=analysis["matches"],
                                     commands=record["commands"], problems=found)
        return problems + found

    def measure(self, ctx):
        """Xylem's sweep of each load: its pool of PredictRequests sent in turn on every load
        thread, up to measure_pending calls in flight per connection."""
        workloads = [load.Workload(name, "grpc",
                                   dict(call=METHOD, messages_file=str(self.root(ctx, "guest") / MESSAGES.format(name))),
                                   dict(load=name, candidates=spec["candidates"], pool=spec["requests"]),
                                   pending=ctx.config["measure_pending"])
                     for name, spec in ctx.config["loads"].items()]
        sweep = load.Sweep(ctx, "tensorflow-serving", ctx.ports[0])
        problems = sweep.sweep(workloads)
        if ctx.server.proc.poll() is not None:
            problems.append(f"the server exited with status {ctx.server.proc.returncode} during the measurement")
        pins = pin_problems(sweep.points, ctx.tfs["placement"])
        record = dict(points=len(sweep.points), problems=pins)
        ctx.measure_results(pins=record)
        ctx.case_fields(tfs_pins=record)
        return problems + pins

    # -- lifecycle and verdicts --------------------------------------------

    def stop(self, ctx):
        """SIGTERM, then SIGKILL after the stop budget. A socket-mux variant exits 0 within it: its owner
        core ends every owner on its thread, writes the stats file a last time and ends the backend
        (ntcp records every owner finished then), and exits nonzero if either fails. The stock binary
        has no SIGTERM handler (TF Serving's main never returns), so its exit status is recorded, not
        judged."""
        seconds = ctx.config["seconds"]
        try:
            code = ctx.stop_server(SIGTERM, seconds["stop"])
            signal = "SIGTERM"
        except Exception:
            code = ctx.stop_server(SIGKILL, seconds["kill"])
            signal = "SIGKILL"
        ctx.tfs["stop"] = dict(signal=signal, exit_status=code, output=ctx.server_output()[-2000:])
        if ctx.config["stock"]:
            return []
        if signal != "SIGTERM":
            return [f"{PROGRAM} did not exit within {seconds['stop']} s of SIGTERM"]
        return [] if code == 0 else [f"{PROGRAM} exited with status {code} on SIGTERM"]

    def verdict(self, ctx, result):
        ctx.tfs["problems"] = result["problems"]
        self.save_record(ctx)
        return result["problems"]

    def refusal(self, ctx, record):
        problems = verdicts.refusal_problems(record, ctx.case["stack"], ctx.case["owners"])
        ctx.tfs.update(refusal=dict(record, problems=problems))
        self.save_record(ctx)
        return problems


PLUGIN = TensorflowServing()
