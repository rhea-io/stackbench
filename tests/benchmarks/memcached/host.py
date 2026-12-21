"""memcached's host side: the stock binary (.#benchmarks.memcached.stock: upstream memcached on
plain libevent and kernel sockets, one case per owner count with -t that count, placed as the Linux
case of it), one variant per stack (.#benchmarks.memcached.<stack>: memcached on libevent-mux, one
worker per owner), the correctness gate's and the load's key sets, the budgets and the
build-identity checks before any VM boots.

    tests/run.py --benchmark memcached --all --workers 1,2,4 --pf PF --out DIR

The guest side gets every bound through guest_config(). Flamegraphs are off.
"""
import hashlib
import json
import os
from pathlib import Path

from harness import elf, load
from harness.plugin import Budget, HostPlugin, Variant
import stacks

STOCK = "stock"
PORT = 11211
# The most memory memcached caches in (-m, MiB): no eviction of the gate's or the load's keys.
MEMORY_MB = 1024
# In the guest root (default.nix): each variant's identity as evaluated and the client's interpreter.
BUILDS = "share/stackbench-plugin/builds.json"
TOOLS = ("bin/memcached-test-python",)
# bin/memcached wraps the ELF executable (makeWrapper); stock's is the ELF executable.
EXECUTABLE, ELF = "bin/memcached", "bin/.memcached-wrapped"

# The gate's keys per protocol (memcached_client.gate) and the load's key set and value size (preload).
GATE_KEYS = 2048
LOAD_KEYS, VALUE_SIZE = 100_000, 64

READY_SECONDS = 120         # memcached's and the stack's start
PROBE_SECONDS = 5           # one version
REQUEST_SECONDS = 30        # one socket operation of the client
GATE_SECONDS = 300
PRELOAD_SECONDS = 300
REFUSAL_SECONDS = 120       # a refused memcached exits by itself
STOP_SECONDS = 30           # memcached's exit after SIGTERM (then SIGKILL)
KILL_SECONDS = 10
# The load workloads of the measurement (guest.py's WORKLOADS).
LOAD_WORKLOADS = ("get95", "get50")

# Symbols of libevent-mux and the stack executor in every variant, of which stock carries none,
# and per backend one prefix of its native API, defined or imported from the stack's library;
# Linux's are libc's, and its variant has no other backend's.
MUX_SYMBOLS = ("event_base_mux_listener", "lem_accept", "stack_workers_start")
NOT_STOCK = MUX_SYMBOLS + ("stack_controller_run",)
ADAPTER = {"linux": ("accept4",), "gvisor": ("gvisor_",), "ix": ("ix_",), "mtcp": ("mtcp_",),
           "tas": ("tas_",), "caladan": ("tcp_readv2", "tcp_dial_nonblocking", "tcp_qclose"),
           "seastar": ("_ZN7seastar",), "vpp": ("vppcom_",), "iip": ("iip_",),
           "fstack": ("ff_",), "demikernel": ("demi_",), "ntcp": ("ntcp_mux_",)}


def measure_seconds(case):
    """The preload, then the load sweep with the case's repetitions and fixed open-loop rates."""
    return PRELOAD_SECONDS + KILL_SECONDS + load.seconds(len(LOAD_WORKLOADS), repeats=case.measure_repeats,
                                                         fixed=len(case.open_loop_rps),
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
    """The built variant against its evaluated identity (the guest root's builds.json: backend,
    output, the variant's backendLibs and custom_dpdk), its executables and the ELF's symbols
    (libevent-mux, the stack executor and the backend's native API; none of them in stock), and
    the guest root's tools."""
    name = case.variant.name
    output = Path(built["variant"])
    executable, binary_path = output / EXECUTABLE, output / (EXECUTABLE if name == STOCK else ELF)
    for path in (executable, binary_path):
        require(path.is_file() and os.access(path, os.X_OK), f"{case.name}: {path} is not an executable")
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
    binary = elf.read(binary_path)
    symbols = binary.defined | binary.imported
    if name == STOCK:
        carried = [s for s in NOT_STOCK if s in symbols]
        require(not carried, f"{case.name}: the stock binary carries {carried}")
    else:
        missing = [s for s in MUX_SYMBOLS if s not in binary.defined]
        require(not missing, f"{case.name}: not the libevent-mux build, missing {missing}")
        require(any(s.startswith(ADAPTER[name]) for s in symbols),
                f"{case.name}: no {'|'.join(ADAPTER[name])} symbol of the {name} backend")
    if name == "linux":
        others = sorted({s for s in symbols for stack, prefixes in ADAPTER.items()
                         if stack != "linux" and s.startswith(prefixes)})
        require(not others, f"{case.name}: symbols {others[:5]} of another backend")
    for tool in TOOLS:
        require(os.access(root / tool, os.X_OK), f"{case.name}: the guest root lacks {tool}")
    return dict(variant=name, backend=identity["backend"], output=str(output), executable=str(executable),
                elf=str(binary_path), elf_sha256=sha256(binary_path), elf_build_id=binary.build_id,
                backendLibs=passthru.get("backendLibs"), custom_dpdk=passthru.get("custom_dpdk"))


class MemcachedPlugin(HostPlugin):
    name = "memcached"
    attribute = ("tests", "benchmarks", "memcached")
    guest_roots = ("guest",)
    variants = (Variant(STOCK, "linux", ("benchmarks", "memcached", STOCK)),
                *(Variant(stack, stack, ("benchmarks", "memcached", stack)) for stack in stacks.STACKS))
    ports = (PORT,)
    load_workloads = LOAD_WORKLOADS

    def __init__(self):
        self.identities, self.verified = {}, {}

    def flamegraph(self, case):
        return False

    def measures(self, case):
        return case.kind == "serve"

    def case_roots(self, case):
        return self.guest_roots + (("load",) if case.measure else ())

    def budget(self, case):
        return Budget(ready=READY_SECONDS, client=GATE_SECONDS + KILL_SECONDS, stop=STOP_SECONDS + KILL_SECONDS,
                      refuse=REFUSAL_SECONDS, prepare=10, verdict=30, measure=measure_seconds(case))

    def check_build(self, case, built, commands):
        # every owner count of a variant runs the same build
        if built["variant"] not in self.verified:
            self.verified[built["variant"]] = build_identity(case, built)
        self.identities[case.name] = self.verified[built["variant"]]

    def guest_config(self, case, built):
        config = dict(stock=case.variant.name == STOCK, port=PORT, memory_mb=MEMORY_MB, gate_keys=GATE_KEYS,
                      load_keys=LOAD_KEYS, value_size=VALUE_SIZE,
                      seconds=dict(probe=PROBE_SECONDS, request=REQUEST_SECONDS, gate=GATE_SECONDS,
                                   preload=PRELOAD_SECONDS, stop=STOP_SECONDS, kill=KILL_SECONDS),
                      build=self.identities.get(case.name))
        if case.measure:
            config["measure"] = load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                              dict(case.measure_repeats_at))
        return config


PLUGIN = MemcachedPlugin()
