"""SPDK's host side: the stock target (.#benchmarks.spdk.stock: upstream's nvmf_tgt on SPDK's posix
sock, kernel TCP, one case per owner count with that many reactors on the Linux case's owner CPUs) and
one variant per stack (.#benchmarks.spdk.<stack>: nvmf_tgt_userspace, SPDK's NVMe-oF target with its
utcp sock implementation on socket-mux, one reactor per owner), the target's configuration and
memory, the correctness gate's and the load's bounds, the budgets and the build-identity checks
before any VM boots.

    tests/run.py --benchmark spdk --all --workers 1,2,4 --pf PF --out DIR

Measured cases also get the client root (.#benchmarks.spdk.linux: spdk_nvmf_perf, SPDK's own
initiator, for the parity points) and Xylem. The guest side gets every bound through guest_config().
Flamegraphs are off.
"""
import hashlib
import json
import os
from pathlib import Path

from harness import elf, load
from harness.plugin import Budget, HostPlugin, Variant
import stacks

STOCK = "stock"
PORT = 4420
NQN = "nqn.2016-06.io.spdk:stackbench"
SERIAL = "STACKBENCH0001"
# In the guest root (default.nix): each variant's identity as evaluated, the client's interpreter and
# the measured windows' tcpdump.
BUILDS = "share/stackbench-plugin/builds.json"
TOOLS = ("bin/spdk-test-python", "bin/spdk-tcpdump")
EXECUTABLE = "bin/nvmf_tgt_userspace"
STOCK_EXECUTABLE = "bin/nvmf_tgt"
# In the client root (the Linux variant): SPDK's initiator.
PERF = "bin/spdk_nvmf_perf"

# The namespace: one Malloc bdev of BLOCKS blocks of BLOCK_SIZE bytes (1 GiB), the range every
# workload addresses.
BLOCK_SIZE, BLOCKS = 4096, 262144
# The guest's memory (harness.vm.VMSpec.memory_gib) and SPDK's share of it, in hugepages on every
# stack: the namespace, iobuf's pools (SPDK's defaults: 8192 small of 8 KiB, 1024 large of 132 KiB),
# the transport's buffers and each queue pair's. Where SPDK initializes EAL itself (linux, gvisor,
# caladan and vpp: SPDK_EAL), it takes MEM_MIB of 2 MiB pages, reserved beside the stack's. Where the
# stack's library initialized EAL before SPDK (ntcp, iip, fstack, demikernel, IX, mTCP, Seastar and
# TAS's; nvmf_main.c prints which), SPDK allocates the same from that EAL's hugepages (the stack's
# reservation, stacks.HUGEPAGES) and its own --mem-size does not apply. spdk_nvmf_perf runs on
# PERF_MEM_MIB of anonymous 4 KiB pages.
GUEST_MIB = 32 * 1024
MEM_MIB = 3072
PERF_MEM_MIB = 1024
# spdk_server.py's, which the guest and the launchers have beside them.
SPDK_EAL, PAGE_KIB = ("linux", "gvisor", "caladan", "vpp"), 2048
IOBUF = dict(small_pool_count=8192, large_pool_count=1024)
# The TCP transport: queue depth and I/O queues per controller beyond every workload's (Xylem's
# controllers have a load thread's queues, spdk_nvmf_perf's one has all of them), 4 KiB in capsule,
# 128 KiB I/Os, digests off (the initiators ask for none).
TRANSPORT = dict(trtype="TCP", max_queue_depth=128, max_io_qpairs_per_ctrlr=64, in_capsule_data_size=4096,
                 max_io_size=131072, io_unit_size=131072, num_shared_buffers=511, buf_cache_size=32,
                 c2h_success=True)
# The gate: one controller per attempt with an I/O queue per owner, each writing (in capsule and by
# R2T) and reading back a region of its own (REGION_BLOCKS blocks), until every owner's poll group
# completed I/O, at most GATE_ATTEMPTS_PER_OWNER attempts per owner.
REGION_BLOCKS = 128
GATE_ATTEMPTS_PER_OWNER = 8

READY_SECONDS = 120         # EAL, the stack and the target's subsystems
PROBE_SECONDS = 5           # one ICReq/ICResp
REQUEST_SECONDS = 30        # one socket operation of the client
ATTEMPT_SECONDS = 60        # one integrity run
GATE_SECONDS = 600
REFUSAL_SECONDS = 120       # a refused target exits by itself
STOP_SECONDS = 30           # the target's exit after SIGINT (then SIGKILL)
KILL_SECONDS = 10
# A functional case's active stop: until every I/O queue of the active client read back a round, and
# how long the client keeps its I/O going before it gives up on the target ending its connections.
ACTIVE_SECONDS = 30
ACTIVE_LIMIT_SECONDS = 300
RPC_SECONDS = 10
# Xylem's readback-compare run before the sweep (protocol_config verify) and its range.
VERIFY_SECONDS, VERIFY_BLOCKS = 10, 4096
# Each parity run of spdk_nvmf_perf: its warmup and window are the load's; beyond them its EAL,
# connections and output.
PERF_GRACE_SECONDS = 60
# The closed-loop concurrency of each workload's parity point (load.SWEEP's).
PARITY_CONCURRENCY = 128
# The load workloads of the measurement (guest.py's WORKLOADS).
LOAD_WORKLOADS = ("4k-randread", "4k-randwrite", "64k-write")

# Symbols of socket-mux and the stack executor in every variant, of which stock carries none (nor
# utcp's sock), and per backend one prefix of its native API, defined or imported from the stack's
# library. Stock has SPDK's posix sock (file-local in v23.05 module/sock/posix/posix.c).
MUX_SYMBOLS = ("mux_epoll_wait", "stack_workers_start")
NOT_STOCK = MUX_SYMBOLS + ("utcp_sock_create",)
STOCK_SOCK = "posix_sock_create"
ADAPTER = {"linux": ("mux_epoll_wait",), "gvisor": ("gvisor_",), "ix": ("ix_",), "mtcp": ("mtcp_",),
           "tas": ("tas_",), "caladan": ("tcp_readv2", "tcp_dial_nonblocking", "tcp_qclose"),
           "seastar": ("_ZN7seastar",), "vpp": ("vppcom_",), "iip": ("iip_",),
           "fstack": ("ff_",),
           "demikernel": ("demi_",), "ntcp": ("ntcp_mux_",)}


# Diagnosis, opt-in, each a labelled diagnostic of its run (name it in --measure-window): with CAPTURE_ENV set to 1
# on the host, every measured window runs under a headers-only capture of the client VF, both directions, kept in
# the case's output (guest.py SegmentCapture); WORKLOADS_ENV, comma-separated names of LOAD_WORKLOADS, sweeps only
# those (and runs only their parity runs).
CAPTURE_ENV = "STACKBENCH_SPDK_CAPTURE"
WORKLOADS_ENV = "STACKBENCH_SPDK_WORKLOADS"


def chosen_workloads():
    """WORKLOADS_ENV's workloads, None where it is not set; refused unless each is of LOAD_WORKLOADS."""
    given = os.environ.get(WORKLOADS_ENV)
    if given is None:
        return None
    names = given.split(",")
    require(names and len(set(names)) == len(names) and all(name in LOAD_WORKLOADS for name in names),
            f"{WORKLOADS_ENV}={given!r}: distinct names of {', '.join(LOAD_WORKLOADS)}, comma-separated")
    return names


def parity_seconds():
    return load.WARMUP_SECONDS + load.WINDOW_SECONDS + PERF_GRACE_SECONDS


def measure_seconds(case):
    """Xylem's readback-compare run, the load sweep with the case's load settings and profile points, then
    one parity run per workload (those of WORKLOADS_ENV where it is set)."""
    count = len(chosen_workloads() or LOAD_WORKLOADS)
    return (VERIFY_SECONDS + load.GRACE_SECONDS
            + load.seconds(count, repeats=case.measure_repeats, fixed=len(case.open_loop_rps),
                           at=dict(case.measure_repeats_at), closed=case.measure_concurrencies,
                           points=case.measure_points, timestamps=case.client_timestamps,
                           profile=len(load.profile_points(case.profile_point)))
            + count * parity_seconds())


def own_pages(stack):
    """The hugepages SPDK's own EAL takes on `stack` beside the stack's: {size in KiB: count}."""
    return {PAGE_KIB: MEM_MIB * 1024 // PAGE_KIB} if stack in SPDK_EAL else {}


def memory(stack):
    """The guest memory budget of a case on `stack` (MiB)."""
    hugepages = sum(size * count for size, count in stacks.hugepages(stack, own_pages(stack)).items()) // 1024
    namespace = BLOCKS * BLOCK_SIZE >> 20
    return dict(guest_mib=GUEST_MIB, hugepages_mib=hugepages, namespace_mib=namespace,
                spdk_eal="SPDK's own" if stack in SPDK_EAL else "the stack's (--mem-size does not apply)",
                spdk_own_mib=MEM_MIB if stack in SPDK_EAL else 0, perf_mib=PERF_MEM_MIB,
                left_mib=GUEST_MIB - hugepages - PERF_MEM_MIB)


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
    the stack executor and the backend's native API; stock: none of them, SPDK's posix sock), the guest
    root's tools and, in a case that measures, the client root's spdk_nvmf_perf."""
    name = case.variant.name
    output = Path(built["variant"])
    executable = output / (STOCK_EXECUTABLE if name == STOCK else EXECUTABLE)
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
        require(STOCK_SOCK in binary.defined, f"{case.name}: the stock binary has no {STOCK_SOCK} (SPDK's posix sock)")
    else:
        missing = [s for s in MUX_SYMBOLS if s not in binary.defined]
        require(not missing, f"{case.name}: not the socket-mux build, missing {missing}")
        require(any(s.startswith(ADAPTER[name]) for s in symbols),
                f"{case.name}: no {'|'.join(ADAPTER[name])} symbol of the {name} backend")
    for tool in TOOLS:
        require(os.access(root / tool, os.X_OK), f"{case.name}: the guest root lacks {tool}")
    perf = None
    if case.measure:
        perf = Path(built["roots"]["client"]) / PERF
        require(perf.is_file() and os.access(perf, os.X_OK), f"{case.name}: the client root lacks {PERF}")
    return dict(variant=name, backend=identity["backend"], output=str(output), executable=str(executable),
                executable_sha256=sha256(executable), elf_build_id=binary.build_id,
                backendLibs=passthru.get("backendLibs"), custom_dpdk=passthru.get("custom_dpdk"),
                perf=str(perf) if perf else None)


class SpdkPlugin(HostPlugin):
    name = "spdk"
    attribute = ("tests", "benchmarks", "spdk")
    guest_roots = ("guest",)
    # Stock's reactors (its thread knob, guest.py) on the Linux case's owner CPUs of each count.
    variants = (Variant(STOCK, "linux", ("benchmarks", "spdk", STOCK)),
                *(Variant(stack, stack, ("benchmarks", "spdk", stack)) for stack in stacks.STACKS))
    ports = (PORT,)
    # The reactors run on EAL's lcores, the stack's where its library started EAL first (nvmf_main.c).
    requirements = (stacks.OWNERS_ON_EAL_LCORES,)
    load_workloads = LOAD_WORKLOADS
    # utcp's listen() on the load port (benchmarks/spdk/src/userspace_tcp/userspace_tcp.c utcp_sock_create),
    # as stock's posix sock's (SPDK v23.05 module/sock/posix/posix.c posix_sock_create).
    listen_backlog = 512
    # A profile point (--profile-point, load.Sweep) is budgeted; only stacks that pin their owners run one.
    profile_points = True

    def __init__(self):
        self.identities, self.verified = {}, {}

    def flamegraph(self, case):
        return False

    def measures(self, case):
        return case.kind == "serve"

    def case_roots(self, case):
        return self.guest_roots + (("client", "load") if case.measure else ())

    def budget(self, case):
        # a functional case's client phase also stops the idle target, starts it again and starts the
        # active client; its stop then waits for the active client's end too (guest.py)
        functional = case.kind == "serve" and not case.measure
        return Budget(ready=READY_SECONDS, client=GATE_SECONDS + RPC_SECONDS + KILL_SECONDS
                      + (STOP_SECONDS + KILL_SECONDS + READY_SECONDS + ACTIVE_SECONDS if functional else 0),
                      stop=STOP_SECONDS + KILL_SECONDS + (REQUEST_SECONDS + KILL_SECONDS if functional else 0),
                      refuse=REFUSAL_SECONDS, prepare=10, verdict=30, measure=measure_seconds(case))

    def check_build(self, case, built, commands):
        # every owner count of a variant runs the same build; the client root only measured cases
        key = (built["variant"], case.measure)
        if key not in self.verified:
            self.verified[key] = build_identity(case, built)
        self.identities[case.name] = self.verified[key]

    def hugepages(self, case):
        return own_pages(case.stack)

    def guest_config(self, case, built):
        config = dict(stock=case.variant.name == STOCK, port=PORT, nqn=NQN, serial=SERIAL, nsid=1, bdev="malloc",
                      block_size=BLOCK_SIZE, blocks=BLOCKS, mem_mib=MEM_MIB,
                      perf_mem_mib=PERF_MEM_MIB, iobuf=IOBUF, transport=TRANSPORT,
                      gate=dict(region_blocks=REGION_BLOCKS, attempts=GATE_ATTEMPTS_PER_OWNER * case.owners),
                      memory=memory(case.stack),
                      seconds=dict(probe=PROBE_SECONDS, request=REQUEST_SECONDS, attempt=ATTEMPT_SECONDS,
                                   gate=GATE_SECONDS, rpc=RPC_SECONDS, stop=STOP_SECONDS, kill=KILL_SECONDS,
                                   verify=VERIFY_SECONDS, perf_grace=PERF_GRACE_SECONDS, active=ACTIVE_SECONDS,
                                   active_limit=ACTIVE_LIMIT_SECONDS),
                      build=self.identities.get(case.name))
        if case.measure:
            config["measure"] = load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                              dict(case.measure_repeats_at), case.measure_concurrencies,
                                              case.open_loop_connections, case.measure_points,
                                              case.client_timestamps)
            config.update(verify_blocks=VERIFY_BLOCKS, parity_concurrency=PARITY_CONCURRENCY,
                          capture=os.environ.get(CAPTURE_ENV) == "1")
            chosen = chosen_workloads()
            if chosen is not None:
                config["workloads"] = chosen
        return config


PLUGIN = SpdkPlugin()
