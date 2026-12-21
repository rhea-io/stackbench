"""h2o's host side: the stock binary (.#benchmarks.h2o.stock, upstream h2o on
kernel sockets: num-threads event loops of its own, one case per owner count
as the linux variant's, on its CPUs) and one socket-mux build per stack
(.#benchmarks.h2o.<stack>, num-threads owners each running its own event loop
and listener), the static document set (.#tests.benchmarks.h2o.workload, a
root of every case), the budgets and the build-identity checks before any VM
boots.

    tests/run.py --benchmark h2o --all --workers 1,2,4 --pf PF --out DIR

The guest side gets every bound through guest_config(). Flamegraphs are off; a profile point
(--profile-point, load.Sweep) is budgeted.
"""
import hashlib
import json
import os
from pathlib import Path

from harness import elf, load
from harness.plugin import Budget, HostPlugin, Variant
import stacks

STOCK = "stock"
PORT = 8080
# In the guest root (default.nix): each variant's identity as evaluated and the client's interpreter.
BUILDS = "share/stackbench-plugin/builds.json"
TOOLS = ("bin/h2o-test-python",)
EXECUTABLE = "bin/h2o"
WORKLOAD = ("documents.json", "docs")

# The correctness gate (h2o_client.py): keep-alive connections all open at
# once, each fetching every document ROUNDS times, then one-request
# connections closed by the server.
CONNECTIONS, ROUNDS, CHURN, CHURN_CONCURRENCY = 8, 4, 200, 8

READY_SECONDS = 300         # h2o's and the stack's start
PROBE_SECONDS = 5           # one readiness GET
REQUEST_SECONDS = 60        # one request of the client
CLIENT_SECONDS = 600        # one run of the gate
QUERY_SECONDS = 15          # the client VF's counters
REFUSAL_SECONDS = 120       # a refused h2o exits by itself
STOP_SECONDS = 60           # h2o's exit after SIGTERM (then SIGKILL)
KILL_SECONDS = 10
# The load workloads of the measurement (guest.py's LOAD_DOCUMENTS).
LOAD_WORKLOADS = ("small", "16k")

# Symbols of socket-mux and the stack executor in every socket-mux variant, of
# which stock carries none, and per backend one prefix of its native API,
# defined or imported from the stack's library.
MUX_SYMBOLS = ("mux_epoll_wait", "stack_workers_start")
NOT_STOCK = ("mux_epoll_wait", "stack_workers_start", "stack_controller_run")
ADAPTER = {"linux": ("mux_epoll_wait",), "gvisor": ("gvisor_",), "ix": ("ix_",), "mtcp": ("mtcp_",),
           "tas": ("tas_",), "caladan": ("tcp_readv2", "tcp_dial_nonblocking", "tcp_qclose"),
           "seastar": ("_ZN7seastar",), "vpp": ("vppcom_",), "iip": ("iip_",),
           "fstack": ("ff_",), "demikernel": ("demi_",), "ntcp": ("ntcp_mux_",)}


def client_seconds():
    return CLIENT_SECONDS + 2 * QUERY_SECONDS + 2 * KILL_SECONDS


def measure_seconds(case):
    """The load documents' gate, then their load sweep with the case's load settings and profile points."""
    return CLIENT_SECONDS + KILL_SECONDS + load.seconds(len(LOAD_WORKLOADS), repeats=case.measure_repeats,
                                                        fixed=len(case.open_loop_rps),
                                                        at=dict(case.measure_repeats_at),
                                                        closed=case.measure_concurrencies,
                                                        points=case.measure_points,
                                                        timestamps=case.client_timestamps,
                                                        profile=len(load.profile_points(case.profile_point)))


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
    """The built variant against its evaluated identity (the guest root's
    builds.json: backend, output, the variant's backendLibs and custom_dpdk), its
    executable and its symbols (socket-mux, the stack executor and the backend's
    native API; none of them in stock), and the guest and workload roots."""
    name = case.variant.name
    output = Path(built["variant"])
    executable = output / EXECUTABLE
    require(executable.is_file() and os.access(executable, os.X_OK), f"{case.name}: {executable} is not an executable")
    root = Path(built["roots"]["guest"])
    identities = json.loads((root / BUILDS).read_text())
    require(name in identities, f"{case.name}: no evaluated identity of {name}")
    identity = identities[name]
    require(identity["path"] == str(output), f"{case.name}: built {output}, evaluated {identity['path']}")
    require(identity["backend"] == (None if name == STOCK else name),
            f"{case.name}: the evaluated backend is {identity['backend']!r}")
    passthru = built.get("passthru", {})
    for key in stacks.guest_roots(case.stack):
        require(passthru.get(key), f"{case.name}: the variant has no {key}")
        require(passthru[key] == identity.get(key), f"{case.name}: {key} {passthru[key]} is not the variant's "
                f"{identity.get(key)}")
        require(Path(passthru[key]).is_dir(), f"{case.name}: missing {key} {passthru[key]}")
    binary = elf.read(executable)
    symbols = binary.defined | binary.imported
    if name == STOCK:
        carried = [s for s in NOT_STOCK if s in symbols]
        require(not carried, f"{case.name}: the stock binary carries {carried}")
    else:
        missing = [s for s in MUX_SYMBOLS if s not in binary.defined]
        require(not missing, f"{case.name}: not the socket-mux build, missing {missing}")
        require(any(s.startswith(ADAPTER[name]) for s in symbols),
                f"{case.name}: no {'|'.join(ADAPTER[name])} symbol of the {name} backend")
    for tool in TOOLS:
        require(os.access(root / tool, os.X_OK), f"{case.name}: the guest root lacks {tool}")
    work = Path(built["roots"]["workload"])
    for file in WORKLOAD:
        require((work / file).exists(), f"{case.name}: the workload {work} lacks {file}")
    return dict(variant=name, backend=identity["backend"], output=str(output), executable=str(executable),
                executable_sha256=sha256(executable), elf_build_id=binary.build_id,
                backendLibs=passthru.get("backendLibs"), custom_dpdk=passthru.get("custom_dpdk"), workload=str(work))


class H2OPlugin(HostPlugin):
    name = "h2o"
    attribute = ("tests", "benchmarks", "h2o")
    guest_roots = ("guest", "workload")
    variants = (Variant(STOCK, "linux", ("benchmarks", "h2o", STOCK)),
                *(Variant(stack, stack, ("benchmarks", "h2o", stack)) for stack in stacks.STACKS))
    ports = (PORT,)
    load_workloads = LOAD_WORKLOADS
    # h2o's listen() on the load port (benchmarks/h2o/src/main.c: H2O_SOMAXCONN).
    listen_backlog = 65535
    # A profile point (--profile-point, load.Sweep) is budgeted; only stacks that pin their owners run one.
    profile_points = True

    def __init__(self):
        self.identities, self.verified = {}, {}

    def flamegraph(self, case):
        return False

    def measures(self, case):
        return case.kind == "serve"

    def case_roots(self, case):
        return self.guest_roots + (("load",) if case.measure else ())

    def budget(self, case):
        return Budget(ready=READY_SECONDS, client=client_seconds(), stop=STOP_SECONDS + KILL_SECONDS,
                      refuse=REFUSAL_SECONDS, prepare=10, verdict=60, measure=measure_seconds(case))

    def check_build(self, case, built, commands):
        # every owner count of a variant runs the same build
        if built["variant"] not in self.verified:
            self.verified[built["variant"]] = build_identity(case, built)
        self.identities[case.name] = self.verified[built["variant"]]

    def guest_config(self, case, built):
        config = dict(stock=case.variant.name == STOCK, port=PORT, connections=CONNECTIONS, rounds=ROUNDS, churn=CHURN,
                      churn_concurrency=CHURN_CONCURRENCY,
                      seconds=dict(probe=PROBE_SECONDS, request=REQUEST_SECONDS, client=CLIENT_SECONDS,
                                   stop=STOP_SECONDS, kill=KILL_SECONDS),
                      build=self.identities.get(case.name))
        if case.measure:
            config["measure"] = load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                              dict(case.measure_repeats_at), case.measure_concurrencies,
                                              case.open_loop_connections, case.measure_points,
                                              case.client_timestamps)
        return config


PLUGIN = H2OPlugin()
