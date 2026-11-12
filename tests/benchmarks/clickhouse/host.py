"""ClickHouse's host side: the stock binary (Poco's own listener on kernel sockets) and one
variant per stack (.#benchmarks.clickhouse.<stack>: the native protocol's listener on socket-mux
owners, benchmarks/clickhouse/native), the dataset's and the gate's size, the budgets and the
build-identity checks before any VM boots.

    tests/run.py --benchmark clickhouse --all --workers 1,2,4 --pf PF --out DIR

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
PORT = 9000
VERSION = "26.8.29.10"
# In the guest root (default.nix): each variant's identity as evaluated and the client's interpreter.
BUILDS = "share/stackbench-plugin/builds.json"
TOOLS = ("bin/clickhouse-test-python",)
# The multi-call binary and the server's name for it.
BINARY, EXECUTABLE = "bin/clickhouse", "bin/clickhouse-server"
SOURCE_IDENTITY = "nix-support/source-identity.json"

# The dataset's rows (clickhouse_client.setup()).
ROWS = 1_000_000

READY_SECONDS = 120         # clickhouse-server's and the stack's start
PROBE_SECONDS = 5           # one login and SELECT 1
REQUEST_SECONDS = 30        # one socket operation of the client
SETUP_SECONDS = 120
GATE_SECONDS = 300
REFUSAL_SECONDS = 120       # a refused clickhouse-server exits by itself
STOP_SECONDS = 60           # clickhouse-server's exit after SIGTERM (then SIGKILL)
KILL_SECONDS = 10
# The load workloads of the measurement (guest.py's workloads()).
LOAD_WORKLOADS = ("point", "aggregate")

# Symbols of socket-mux, the stack executor and the native owner core in every socket-mux
# variant, which stock carries none of, and per backend one prefix of its native API, defined or
# imported from the stack's library.
MUX_SYMBOLS = ("mux_epoll_wait", "stack_workers_start", "ch_net_create")
ADAPTER = {"linux": ("mux_epoll_wait",), "gvisor": ("gvisor_",), "ix": ("ix_",), "mtcp": ("mtcp_",),
           "tas": ("tas_",), "caladan": ("tcp_readv2", "tcp_dial_nonblocking", "tcp_qclose"),
           "seastar": ("_ZN7seastar",), "vpp": ("vppcom_",), "iip": ("iip_",),
           "fstack": ("ff_",),
           "demikernel": ("demi_",), "ntcp": ("ntcp_mux_",)}


def measure_seconds(case):
    """The load sweep with the case's repetitions and fixed open-loop rates (the dataset is the
    client phase's)."""
    return load.seconds(len(LOAD_WORKLOADS), repeats=case.measure_repeats, fixed=len(case.open_loop_rps),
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
    output, the variant's backendLibs and custom_dpdk), its source identity (version and backend;
    stock: the stock core), its executable and its symbols (socket-mux, the stack executor, the
    native owner core and the backend's native API; none of them in stock), and the guest root's
    tools."""
    name = case.variant.name
    output = Path(built["variant"])
    binary_path, executable = output / BINARY, output / EXECUTABLE
    require(binary_path.is_file() and os.access(binary_path, os.X_OK), f"{case.name}: {binary_path} is not an "
            f"executable")
    require(executable.resolve() == binary_path.resolve(), f"{case.name}: {executable} is not {binary_path}")
    root = Path(built["roots"]["guest"])
    identities = json.loads((root / BUILDS).read_text())
    require(name in identities, f"{case.name}: no evaluated identity of {name}")
    identity = identities[name]
    require(identity["path"] == str(output), f"{case.name}: built {output}, evaluated {identity['path']}")
    require(identity["backend"] == case.stack, f"{case.name}: the evaluated backend is {identity['backend']!r}")
    source = json.loads((output / SOURCE_IDENTITY).read_text())
    require(source.get("version") == VERSION, f"{case.name}: ClickHouse {source.get('version')}, not {VERSION}")
    require(source.get("backend") == case.stack, f"{case.name}: built for backend {source.get('backend')!r}")
    require(source.get("stockCore") is (name == STOCK), f"{case.name}: stockCore is {source.get('stockCore')!r}")
    passthru = built.get("passthru", {})
    for key in stacks.guest_roots(case.stack):
        require(passthru.get(key), f"{case.name}: the variant has no {key}")
        require(passthru[key] == identity.get(key), f"{case.name}: {key} {passthru[key]} is not the variant's "
                f"{identity.get(key)}")
        require(Path(passthru[key]).is_dir(), f"{case.name}: missing {key} {passthru[key]}")
    binary = elf.read(binary_path)
    symbols = binary.defined | binary.imported
    if name == STOCK:
        carried = [s for s in MUX_SYMBOLS if s in binary.defined]
        require(not carried, f"{case.name}: the stock binary carries {carried}")
    else:
        missing = [s for s in MUX_SYMBOLS if s not in binary.defined]
        require(not missing, f"{case.name}: not the socket-mux build, missing {missing}")
        require(any(s.startswith(ADAPTER[name]) for s in symbols),
                f"{case.name}: no {'|'.join(ADAPTER[name])} symbol of the {name} backend")
    for tool in TOOLS:
        require(os.access(root / tool, os.X_OK), f"{case.name}: the guest root lacks {tool}")
    return dict(variant=name, backend=identity["backend"], output=str(output), executable=str(executable),
                executable_sha256=sha256(binary_path), elf_build_id=binary.build_id, version=source["version"],
                backendLibs=passthru.get("backendLibs"), custom_dpdk=passthru.get("custom_dpdk"))


class ClickHousePlugin(HostPlugin):
    name = "clickhouse"
    attribute = ("tests", "benchmarks", "clickhouse")
    guest_roots = ("guest",)
    variants = (Variant(STOCK, "linux", ("benchmarks", "clickhouse", STOCK), per_owner=False),
                *(Variant(stack, stack, ("benchmarks", "clickhouse", stack)) for stack in stacks.STACKS))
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
        return Budget(ready=READY_SECONDS, client=SETUP_SECONDS + GATE_SECONDS + 2 * KILL_SECONDS,
                      stop=STOP_SECONDS + KILL_SECONDS, refuse=REFUSAL_SECONDS, prepare=10, verdict=30,
                      measure=measure_seconds(case))

    def check_build(self, case, built, commands):
        # every owner count of a variant runs the same build
        if built["variant"] not in self.verified:
            self.verified[built["variant"]] = build_identity(case, built)
        self.identities[case.name] = self.verified[built["variant"]]

    def guest_config(self, case, built):
        config = dict(stock=case.variant.name == STOCK, port=PORT, rows=ROWS, version=VERSION,
                      seconds=dict(probe=PROBE_SECONDS, request=REQUEST_SECONDS, setup=SETUP_SECONDS,
                                   gate=GATE_SECONDS, stop=STOP_SECONDS, kill=KILL_SECONDS),
                      build=self.identities.get(case.name))
        if case.measure:
            config["measure"] = load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                              dict(case.measure_repeats_at))
        return config


PLUGIN = ClickHousePlugin()
