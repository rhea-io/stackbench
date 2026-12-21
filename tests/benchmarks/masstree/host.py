"""Masstree's host side: the stock binary (.#benchmarks.masstree.stock: upstream mtd on kernel
sockets) and one variant per stack (.#benchmarks.masstree.<stack>: mtd on socket-mux, one worker per
owner), the correctness gate's and the load's key sets, the budgets and the build-identity checks
before any VM boots.

    tests/run.py --benchmark masstree --all --workers 1,2,4 --pf PF --out DIR

Stock has a case per owner count, as the linux variant (stack linux, the same CPU roles): its
--threads TCP threads are the owners its handshakes name. It has no latency-trace build. The guest
side gets every bound through guest_config(). Flamegraphs are off; a profile point (--profile-point,
load.Sweep) is budgeted.
"""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path

from harness import elf, load
from harness.plugin import Budget, HostPlugin, Variant
import stacks

STOCK = "stock"
PORT = 2117
# Upstream mtd's listen() on the load port (upstream.json's rev 92593a96, mtd.cc:799: `listen(s, 100)`);
# its accept loop reads each connection's handshake before the next accept.
STOCK_LISTEN_BACKLOG = 100
# In the guest root (default.nix): each variant's identity as evaluated and the client's interpreter.
BUILDS = "share/stackbench-plugin/builds.json"
BUILDS_TRACE = "share/stackbench-plugin/builds-trace.json"
TRACE_SYMBOL = "mux_trace_worker_init"
TOOLS = ("bin/masstree-test-python",)
EXECUTABLE = "bin/mtd"

# The gate's keys (masstree_client.gate) and the load's key set and value size (preload).
GATE_KEYS = 8192
LOAD_KEYS, VALUE_SIZE = 100_000, 64

READY_SECONDS = 120         # mtd's and the stack's start
PROBE_SECONDS = 5           # one handshake
REQUEST_SECONDS = 30        # one socket operation of the client
GATE_SECONDS = 300
PRELOAD_SECONDS = 300
REFUSAL_SECONDS = 120       # a refused mtd exits by itself
STOP_SECONDS = 30           # mtd's exit after SIGINT (then SIGKILL)
KILL_SECONDS = 10
# The load workloads of the measurement (guest.py's WORKLOADS).
LOAD_WORKLOADS = ("get95", "get50")

# Symbols of socket-mux and the stack executor in every variant, and per backend one prefix of
# its native API, defined or imported from the stack's library.
MUX_SYMBOLS = ("mux_epoll_wait", "stack_workers_start")
# Symbols of socket-mux and the stack executor stock carries none of, defined or imported.
NOT_STOCK = MUX_SYMBOLS + ("stack_controller_run",)
ADAPTER = {"linux": ("mux_epoll_wait",), "gvisor": ("gvisor_",), "ix": ("ix_",), "mtcp": ("mtcp_",),
           "tas": ("tas_",), "caladan": ("tcp_readv2", "tcp_dial_nonblocking", "tcp_qclose"),
           "seastar": ("_ZN7seastar",), "vpp": ("vppcom_",), "iip": ("iip_",),
           "fstack": ("ff_",),
           "demikernel": ("demi_",), "ntcp": ("ntcp_mux_",)}


def measure_seconds(case):
    """The preload, then the load sweep with the case's repetitions, fixed open-loop rates and profile points."""
    return PRELOAD_SECONDS + KILL_SECONDS + load.seconds(len(LOAD_WORKLOADS), repeats=case.measure_repeats,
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
    """The built variant against its evaluated identity (the guest root's builds.json: backend,
    output, the variant's backendLibs and custom_dpdk), its executable and its symbols (socket-mux,
    the stack executor and the backend's native API; none of them in stock), and the guest root's
    tools."""
    name = case.variant.name
    output = Path(built["variant"])
    executable = output / EXECUTABLE
    require(executable.is_file() and os.access(executable, os.X_OK), f"{case.name}: {executable} is not an executable")
    root = Path(built["roots"]["guest"])
    builds_path = BUILDS_TRACE if case.diagnostic == stacks.LATENCY_BREAKDOWN else BUILDS
    identities = json.loads((root / builds_path).read_text())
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
    if case.diagnostic == stacks.LATENCY_BREAKDOWN:
        require(TRACE_SYMBOL in binary.defined,
                f"{case.name}: not the latency-trace build, missing {TRACE_SYMBOL}")
    for tool in TOOLS:
        require(os.access(root / tool, os.X_OK), f"{case.name}: the guest root lacks {tool}")
    return dict(variant=name, backend=identity["backend"], output=str(output), executable=str(executable),
                executable_sha256=sha256(executable), elf_build_id=binary.build_id,
                backendLibs=passthru.get("backendLibs"), custom_dpdk=passthru.get("custom_dpdk"))


class MasstreePlugin(HostPlugin):
    name = "masstree"
    attribute = ("tests", "benchmarks", "masstree")
    guest_roots = ("guest",)
    variants = (Variant(STOCK, "linux", ("benchmarks", "masstree", STOCK), listen_backlog=STOCK_LISTEN_BACKLOG),) + \
        tuple(Variant(stack, stack, ("benchmarks", "masstree", stack)) for stack in stacks.STACKS)
    ports = (PORT,)
    load_workloads = LOAD_WORKLOADS
    # mtd's listen() on the load port (benchmarks/masstree/mtd.cc).
    listen_backlog = 4096
    profile_points = True
    supports_latency_breakdown = True

    def __init__(self):
        self.identities, self.verified = {}, {}

    def variant_for_diagnostic(self, variant, diagnostic):
        if diagnostic != stacks.LATENCY_BREAKDOWN:
            return variant
        require(variant.name != STOCK, f"--diagnostic {diagnostic}: {STOCK} has no latency-trace build")
        if variant.stack in ("linux", "ntcp", "caladan"):
            return replace(variant, attribute=("benchmarks-trace", "masstree", variant.stack))
        return variant

    def flamegraph(self, case):
        return False

    def measures(self, case):
        return case.kind == "serve"

    def case_roots(self, case):
        return self.guest_roots + (("load",) if case.measure else ()) + \
            ((load.TIMESTAMPS_ROOT,) if case.measure and case.client_timestamps == load.HARDWARE else ())

    def budget(self, case):
        return Budget(ready=READY_SECONDS, client=GATE_SECONDS + KILL_SECONDS, stop=STOP_SECONDS + KILL_SECONDS,
                      refuse=REFUSAL_SECONDS, prepare=10, verdict=30, measure=measure_seconds(case))

    def check_build(self, case, built, commands):
        # every owner count of a variant runs the same build
        if built["variant"] not in self.verified:
            self.verified[built["variant"]] = build_identity(case, built)
        self.identities[case.name] = self.verified[built["variant"]]

    def guest_config(self, case, built):
        config = dict(stock=case.variant.name == STOCK, port=PORT, gate_keys=GATE_KEYS, load_keys=LOAD_KEYS,
                      value_size=VALUE_SIZE,
                      seconds=dict(probe=PROBE_SECONDS, request=REQUEST_SECONDS, gate=GATE_SECONDS,
                                   preload=PRELOAD_SECONDS, stop=STOP_SECONDS, kill=KILL_SECONDS),
                      build=self.identities.get(case.name))
        if case.measure:
            config["measure"] = load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                              dict(case.measure_repeats_at), case.measure_concurrencies,
                                              case.open_loop_connections, case.measure_points,
                                              case.client_timestamps)
        return config


PLUGIN = MasstreePlugin()
