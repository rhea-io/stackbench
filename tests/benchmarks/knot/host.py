"""Knot's host side: upstream knotd (.#benchmarks.knot.stock, on kernel sockets) and one
knot-bench variant per stack (.#benchmarks.knot.<stack>), today's DNS workload and
budgets, and the build-identity checks of benchmarks/knot/tests/build_matrix.py before
any VM boots.

    tests/run.py --benchmark knot --all --workers 1,2,4 --pf PF --out DIR

The stock cases (stock-<n>, one per owner count of the Linux stack, launched on its target
CPUs) run knotd with n TCP workers and knot-bench's limits mapped onto knotd's
(knot_zones.knotd()); knotd pins TCP worker k to CPU k itself, so only target CPUs 0..n-1
keep its workers on them (guest.py refuses others and judges where its threads run).
A serving case that measures (--measure) runs the gate, then the server again with
MEASURE_MAX_CLIENTS and MEASURE_IDLE_MS and the Xylem DNS load of LOAD_WORKLOADS
(guest.py, knot_load.py).
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re

from harness import elf, load
from harness.elf import elf_identity
from harness.plugin import Budget, HostPlugin, Variant
import stacks
from stacks import native

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "benchmarks/knot"
PORT = 5353
IDLE_MS = 700
MAX_CLIENTS = 16
# The churn: more short-lived connections than 65536 per owner (knot_client requires it), on
# Seastar (its old per-owner handle cap) and ntcp (its connection records recycled many times
# over: NTCP_MAX_CONNECTIONS per owner, compact TIME-WAIT).
CHURN_STACKS = ("seastar", "ntcp")
CHURN_SECONDS = 600
# The client closes each churn connection first, so Linux's own TIME-WAIT bounds its rate: the
# default ephemeral ports (32768-60999) once per 60 s. A churn gets CHURN_MARGIN times that long,
# at least CHURN_SECONDS.
CLIENT_PORTS, TIME_WAIT_SECONDS, CHURN_MARGIN = 60999 - 32768 + 1, 60, 1.25
# So a churn ends with the client's ports to the server in TIME-WAIT: before the measurement's
# load connects from them, it waits until this long passed since the client phase ended (Linux's
# TIME-WAIT and a margin for its timer).
CLIENT_TIME_WAIT_SECONDS = TIME_WAIT_SECONDS + 5
CLIENT_SECONDS = 120
# Diagnosis, opt-in: with this set to 1 on the host, the client phase runs under a headers-only
# capture of the client VF (guest.py).
CAPTURE_ENV = "STACKBENCH_KNOT_CAPTURE"
STOP_SECONDS = 20
# The measurement's launch: room for every connection of a sweep's point on one owner (ntcp
# admits stacks.native's NTCP_MAX_CONNECTIONS, 1024, per owner), never idle-closed within a run.
MEASURE_MAX_CLIENTS = 1024
MEASURE_IDLE_MS = 30000
MEASURE_READY_SECONDS = 90
PROBE_SECONDS = 30
SYNC_END_SECONDS = 10       # guest.py's: after the gate's exit, until the manager saw its end
# The load workloads of the measurement (knot_load.WORKLOADS).
LOAD_WORKLOADS = ("pairs", "wildcard")
# Symbols of the real engine and transport (build_matrix.py).
SYMBOLS = ("kb_answer", "kb_backend", "knot_pkt_parse", "process_query_layer", "mux_socket", "stack_workers_start")
STOCK = "stock"
KNOTD = "bin/knotd"
# knotd's own server (its .symtab) and libknot's packet parser (imported from libknot.so), and the symbols of
# knot-bench's engine, socket-mux and the stack executor, of which knotd carries none, defined or imported.
KNOTD_SYMBOLS = ("tcp_master", "udp_master", "server_init", "process_query_layer")
KNOTD_IMPORTS = ("knot_pkt_parse",)
NOT_STOCK = ("kb_answer", "kb_backend", "mux_socket", "mux_epoll_wait", "stack_workers_start", "stack_controller_run")


def churn(case):
    return 65536 * case.owners + 1024 if case.stack in CHURN_STACKS else 0


def churn_seconds(case):
    """The churn's deadline: CHURN_MARGIN times what the client's ports allow, at least CHURN_SECONDS."""
    bound = churn(case) * TIME_WAIT_SECONDS / CLIENT_PORTS
    return max(CHURN_SECONDS, 10 * math.ceil(CHURN_MARGIN * bound / 10))


def time_wait_seconds(case):
    """How long after a churn's client phase the measurement's load waits for the client's ports."""
    return CLIENT_TIME_WAIT_SECONDS if churn(case) else 0


def measure_seconds(case):
    """The gate's counter snapshot and stop, the measurement's launch, after a churn the client's
    TIME-WAIT, the probe, then the load sweep with the case's repetitions and fixed open-loop rates."""
    return (native.NTCP_SNAPSHOT_SECONDS + STOP_SECONDS + SYNC_END_SECONDS + MEASURE_READY_SECONDS
            + time_wait_seconds(case) + PROBE_SECONDS
            + load.seconds(len(LOAD_WORKLOADS), repeats=case.measure_repeats, fixed=len(case.open_loop_rps),
                           at=dict(case.measure_repeats_at)))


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


def pinned_source(component):
    """(version, upstream hash) of the Knot release `component` (benchmarks/knot) builds:
    default.nix's version and its upstream.json source's hash."""
    versions = re.findall(r'^\s*version = "([^"]+)";', (Path(component) / "default.nix").read_text(), re.M)
    require(len(versions) == 1, f"{component}/default.nix: not one Knot version but {versions}")
    sources = json.loads((Path(component) / "upstream.json").read_text())["sources"]
    require(len(sources) == 1, f"{component}/upstream.json: not one source but {len(sources)}")
    return versions[0], sources[0]["hash"]


def build_identity(case, built, source):
    """The installed build against the release `source` (benchmarks/knot, pinned_source) and
    the evaluated variant (its passthru backendLibs and custom_dpdk, when the stack has them)."""
    output = Path(built["variant"])
    executable = output / "bin/knot-bench"
    require(executable.is_file() and os.access(executable, os.X_OK), f"{case.name}: {executable} is not an executable")
    info = json.loads((output / "share/knot/build.json").read_text())
    version, upstream_hash = pinned_source(source)
    require(info.get("schema_version") == 2 and info.get("version") == version,
            f"{case.name}: release metadata schema {info.get('schema_version')!r} version {info.get('version')!r}, "
            f"expected schema 2 and default.nix's {version!r}")
    require(info.get("upstream_hash") == upstream_hash, f"{case.name}: upstream hash mismatch")
    require(info.get("backend") == case.variant.name, f"{case.name}: installed backend {info.get('backend')!r}")
    passthru = built.get("passthru", {})
    if "backendLibs" in passthru:
        require(info.get("backendLibs") == passthru["backendLibs"],
                f"{case.name}: installed backendLibs {info.get('backendLibs')} is not {passthru['backendLibs']}")
    else:
        require(info.get("backendLibs") is None, f"{case.name}: installed backendLibs {info.get('backendLibs')}")
    if "custom_dpdk" in passthru:
        require(info.get("custom_dpdk") == passthru["custom_dpdk"],
                f"{case.name}: installed custom_dpdk {info.get('custom_dpdk')} is not {passthru['custom_dpdk']}")
    if info.get("backendLibs") is not None:
        require(Path(info["backendLibs"]).is_dir(), f"{case.name}: missing native stack root {info['backendLibs']}")
    dpdk = Path(info.get("custom_dpdk") or "/nonexistent")
    require((dpdk / "lib/pkgconfig/libdpdk.pc").is_file() or (dpdk / "lib64/pkgconfig/libdpdk.pc").is_file(),
            f"{case.name}: missing matching DPDK root {dpdk}")
    symbols, build_id = elf_identity(executable)
    missing = [s for s in SYMBOLS if s not in symbols]
    require(not missing, f"{case.name}: missing real engine/transport symbols {missing}")
    # Recorded, as today: Nix's linker adds no build ID unless asked to.
    return dict(executable=str(executable), executable_sha256=sha256(executable), elf_build_id=build_id,
                version=info["version"], upstream_hash=info["upstream_hash"], backend=info["backend"],
                backendLibs=info.get("backendLibs"), custom_dpdk=info.get("custom_dpdk"))


def stock_identity(case, built, source):
    """The installed stock build (benchmarks/knot/stock.nix) against the release `source`
    (pinned_source): its build.json of no backend, and bin/knotd, which defines knotd's own server
    and carries no symbol of knot-bench, socket-mux or the stack executor (NOT_STOCK)."""
    output = Path(built["variant"])
    executable = output / KNOTD
    require(executable.is_file() and os.access(executable, os.X_OK), f"{case.name}: {executable} is not an executable")
    info = json.loads((output / "share/knot/build.json").read_text())
    version, upstream_hash = pinned_source(source)
    require(info.get("schema_version") == 2 and info.get("version") == version,
            f"{case.name}: release metadata schema {info.get('schema_version')!r} version {info.get('version')!r}, "
            f"expected schema 2 and default.nix's {version!r}")
    require(info.get("upstream_hash") == upstream_hash, f"{case.name}: upstream hash mismatch")
    backend = info.get("backend", "missing")
    require(backend is None, f"{case.name}: installed backend {backend!r}")
    binary = elf.read(executable)
    carried = [s for s in NOT_STOCK if s in binary.defined | binary.imported]
    require(not carried, f"{case.name}: the stock binary carries {carried}")
    missing = [s for s in KNOTD_SYMBOLS if s not in binary.defined]
    missing += [s for s in KNOTD_IMPORTS if s not in binary.defined | binary.imported]
    require(not missing, f"{case.name}: not knotd, missing {missing}")
    return dict(executable=str(executable), executable_sha256=sha256(executable), elf_build_id=binary.build_id,
                version=info["version"], upstream_hash=info["upstream_hash"], backend=None)


class KnotPlugin(HostPlugin):
    name = "knot"
    attribute = ("tests", "benchmarks", "knot")
    guest_roots = ("guest",)
    variants = (Variant(STOCK, "linux", ("benchmarks", "knot", STOCK)),
                *(Variant(stack, stack, ("benchmarks", "knot", stack)) for stack in stacks.STACKS))
    ports = (PORT,)
    load_workloads = LOAD_WORKLOADS

    def __init__(self):
        self.identities = {}

    def client_seconds(self, case):
        return CLIENT_SECONDS + (churn_seconds(case) if churn(case) else 0)

    def measures(self, case):
        return case.kind == "serve"

    def case_roots(self, case):
        return self.guest_roots + (("load",) if case.measure else ())

    def budget(self, case):
        return Budget(ready=90, client=self.client_seconds(case) + 30, stop=STOP_SECONDS + 20, refuse=30, prepare=30,
                      measure=measure_seconds(case))

    def check_build(self, case, built, commands):
        identity = stock_identity if case.variant.name == STOCK else build_identity
        self.identities[case.name] = identity(case, built, SOURCE)

    def guest_config(self, case, built):
        config = dict(stock=case.variant.name == STOCK, idle_ms=IDLE_MS, max_clients=MAX_CLIENTS, churn=churn(case),
                      churn_seconds=churn_seconds(case), client_seconds=self.client_seconds(case),
                      stop_seconds=STOP_SECONDS,
                      build=self.identities.get(case.name),
                      capture=os.environ.get(CAPTURE_ENV) == "1")
        if case.measure:
            config.update(measure=load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                                dict(case.measure_repeats_at)),
                          measure_limits=dict(max_clients=MEASURE_MAX_CLIENTS, idle_ms=MEASURE_IDLE_MS),
                          measure_seconds=dict(ready=MEASURE_READY_SECONDS, time_wait=time_wait_seconds(case),
                                               probe=PROBE_SECONDS))
        return config


PLUGIN = KnotPlugin()
