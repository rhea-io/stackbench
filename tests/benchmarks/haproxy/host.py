"""HAProxy's host side: the stock binary (.#benchmarks.haproxy.stock, upstream
HAProxy on kernel sockets, one case per thread count on the Linux stack's
placement) and one variant per stack HAProxy supports
(.#benchmarks.haproxy.<stack>), today's proxy workload (25 traffic cases, the
lifecycle around them and a restart; the stock cases without the owners'
evidence, OWNER_CASES) and its budgets, the workload
requirement it declares, the measurement (Xylem's HTTP/1.1 keep-alive GETs
through HAProxy's load frontend to h2o in the client namespace, after a
calibration of h2o alone, guest.py measure()), and the build-identity and link
checks of
benchmarks/haproxy/tests/build_matrix.py before any VM boots (stock: the pinned
release without anything of socket-mux, stock_identity()).

    tests/run.py --benchmark haproxy --all --workers 1,2,4 --pf PF --out DIR
    tests/run.py --benchmark haproxy --backend stock,linux,ntcp --workers 4 --measure ...

The guest side gets the case plan and every bound through guest_config().
"""
import hashlib
import json
import os
from pathlib import Path
import re

from harness import elf, load
from harness.plugin import Budget, HostPlugin, Variant
import stacks
from stacks import native as stack_native

STOCK = "stock"
ROOT = Path(__file__).resolve().parents[3]
DEFAULT_NIX = ROOT / "benchmarks/haproxy/default.nix"
UPSTREAM_JSON = ROOT / "benchmarks/haproxy/upstream.json"
# Never offered as HAProxy proxy backends (benchmarks/haproxy/default.nix
# unsupportedBackends; its backendChecks reject them at evaluation).
UNSUPPORTED = ("iip",)
# In the guest root (default.nix): the release facts of the pinned source and
# each variant's known deviations, as evaluated.
RELEASE = "share/stackbench-plugin/release.json"
BUILDS = "share/stackbench-plugin/builds.json"

FRONTENDS = {"tcp": 8001, "tcp-refused": 8002, "http": 8080, "http-refused": 8081}
UPSTREAMS = {"tcp": 9001, "tcp-refused": 9002, "http": 9080, "http-refused": 9003}
# The measurement's HTTP/1.1 frontend, configured in measured cases only, to
# h2o's listener (haproxy_peer.haproxy_config <load>).
LOAD_FRONTEND = 8090
# The load workloads, each a GET of one of h2o's documents (guest.py LOAD_DOCUMENTS).
LOAD_WORKLOADS = ("small", "16k")
# One fetch of each load document before the sweep (haproxy_peer load-check).
LOAD_CHECK_SECONDS = 10
# Xylem's load threads on the first LOAD_THREADS peer CPUs only, not on every
# one as the other plugins' (load.Sweep cpus): the measurement's upstream needs
# the rest.
LOAD_THREADS = 4
# The measurement's upstream: h2o (the guest root's upstream.json, h2o-linux of
# the run's build type) in the client namespace on the peer address, with
# UPSTREAM_THREADS event-loop threads on the peer CPUs after Xylem's load
# threads (launch/stacks roles: peer CPUs 9-15, load threads 9-12, h2o 13-15).
UPSTREAM_PORT = 9090
UPSTREAM_THREADS = 3
UPSTREAM_VERSION_SECONDS = 5  # h2o --version
UPSTREAM_READY_SECONDS = 30  # h2o's start until it reports ready
UPSTREAM_STOP_SECONDS = 15   # h2o's exit after SIGTERM (then SIGKILL)
# The calibration before the sweep: per workload a closed loop of Xylem at this
# concurrency straight at h2o (a warmup and a measured window, of the sweep's
# lengths). HAProxy's closed-loop peak of a workload at UPSTREAM_BOUND or more of
# its calibration is an `upstream_bound` deviation of the case.
CALIBRATION_CONCURRENCY = 128
UPSTREAM_BOUND = 0.7

# (name, frontend mode, deadline in seconds), run in this order: the short
# cases first, among them the HTTP/1.1 reverse proxy and the owners' evidence,
# then the large transfers and the half-closes, the backpressure cases last.
# On loopback with the Linux variant a case takes 0.15 to 1 s, a slow-response
# half-close 4 s and about 0.2 s more, a slow reader about 3.4 s; each deadline
# is about twice that or more. A backpressure case takes 3 to 11 s there, 0.45 s
# for each MiB its sender's small buffer passes on before it blocks, and took
# 0.6 to 3.2 s on a VF.
CASES = (
    ("owners-served", "http", 8),
    ("http-keepalive-reuse", "http", 6),
    ("tcp-upstream-refused", "tcp", 6),
    ("tcp-upstream-reset", "tcp", 6),
    ("tcp-client-reset", "tcp", 6),
    ("http-upstream-refused", "http", 6),
    ("http-upstream-reset", "http", 6),
    ("http-client-reset", "http", 6),
    ("http-backend-close", "http", 6),
    ("http-large-bodies", "http", 10),
    ("http-concurrent-requests", "http", 10),
    ("tcp-large-fragmented", "tcp", 10),
    ("tcp-concurrent-clients", "tcp", 10),
    ("tcp-backend-half-close", "tcp", 8),
    ("tcp-client-half-close-first", "tcp", 10),
    ("tcp-client-half-close-during-response", "tcp", 10),
    ("http-client-half-close", "http", 12),
    ("tcp-client-half-close-slow-response", "tcp", 8),
    ("http-client-half-close-slow-response", "http", 8),
    ("tcp-client-half-close-slow-reader", "tcp", 7),
    ("http-client-half-close-slow-reader", "http", 7),
    ("tcp-backpressure-upload", "tcp", 16),
    ("tcp-backpressure-download", "tcp", 16),
    ("http-backpressure-upload", "http", 16),
    ("http-backpressure-download", "http", 16),
)
# Run on the restarted HAProxy only, after the release of the first one: one
# TCP exchange and one HTTP request.
RESTART_CASE = ("restart-exchange", "tcp+http", 6)
MIN_CASE_SECONDS = 5
# The owners' evidence, which the stock cases do not run: every owner answered
# a connection (x-owner, HAProxy's thread number). Upstream HAProxy's threads
# are no owners: they share one listener per frontend.
OWNER_CASES = ("owners-served",)

# The bounded waits of the guest side, in seconds; every check's budget is the
# sum of the waits it can make (budgets()).
CLIENT_GRACE = 3            # a client beyond its deadline: start-up, the 'end' request, its result
CONTROL_SECONDS = 5         # one upstream control request, all of it
QUERY_SECONDS = 3           # one guest query: the client VF counters
SIGNAL_WAIT = 3             # a kill: wait after SIGTERM, then after SIGKILL,
REAP_SECONDS = 2            # then to reap the process
KILL_SECONDS = 2 * SIGNAL_WAIT + REAP_SECONDS
UPSTREAM_START_SECONDS = 10  # the upstream answering on its control socket
UPSTREAM_EXIT_SECONDS = 10  # the upstream exiting once stopped (it joins its threads for 5 s)
SYNC_SECONDS = 20           # an evalsync manager listening (one per launch)
# HAProxy's evalsync readiness and measurement: the old matrix measured at most
# 4.1 s (TAS, its first launch included).
READY_SECONDS = 40
STOP_SECONDS = 15           # HAProxy's exit after SIGTERM or SIGINT ('hard-stop-after 10s')
EVALSYNC_END_SECONDS = 5    # evalsync's end of measurement and DONE after the exit
REJECT_SECONDS = 15         # the refused owners' exit
REFUSAL_SYNC_SECONDS = 3    # the refusal's evalsync manager, which must see no worker
STEP_SECONDS = 1            # a check's own work: process starts, /proc reads, a 0.5 s settle
# Diagnostic captures (haproxy_diagnostics.Diagnostics) never change a result;
# their time is held by the 'diagnostics' allowance, never by a check's.
GDB_SECONDS = 5             # one debugger run: attach, every thread's backtrace, detach
DEBUGGER_SIGNAL_WAIT = 1    # a debugger beyond it: wait after SIGTERM, then after SIGKILL, then reap
CAPTURE_SECONDS = STEP_SECONDS + GDB_SECONDS + 2 * DEBUGGER_SIGNAL_WAIT + REAP_SECONDS
STALL_SECONDS = 4           # the TAS slow path's once-a-second 'stats:' line missing this long: stalled
# Caladan's worker-TLS probe (bin/worker-tls-probe of
# frameworks.stack-executor.caladan.tests.worker-tls) on Caladan's runtime of
# two kthreads (launch/stacks probe_runtime) with an iokerneld of its own,
# stopped before the case's daemon starts: a worker migrates only between two
# kthreads on two cores.
TLS_KTHREADS = 2            # the probe's kthreads and cores
TLS_BORROWERS = 2           # its workers with a TLS block of their own
TLS_MIGRATIONS = 16         # the migrations it forces on each of them (it requires at least 8)
TLS_WAKERS = 4              # its plain workers, which wake a borrower only from another kthread
TLS_DEADLINE = 20           # its own deadline for the migrations
TLS_START_SECONDS = 5       # its runtime's start and registration with the iokernel
TLS_RELEASE_SECONDS = 5     # its wait for one donor's exit after the join
TLS_DAEMON_SECONDS = stack_native.DAEMON_READY_SECONDS  # its iokerneld until ready (launch/stacks)
# Stacks whose server keeps a status file of its owners' counters
# (launch/stacks native: ntcp's shim). HAProxy's restart starts a second
# server on it: the first launch's status is judged before the restart, and
# the restarted owners are asked for the case's counter snapshot again.
STATUS_STACKS = ("ntcp",)
STATUS_SECONDS = STEP_SECONDS + stack_native.NTCP_SNAPSHOT_SECONDS
# Around each client: its process start, the two VF counter queries and its result.
CASE_OVERHEAD = 1
# What one case can take beyond its slot at worst: both counter queries at
# their bound and a client that had to be killed.
CASE_TAIL = 2 * QUERY_SECONDS + KILL_SECONDS
# Stacks whose daemon's slow path is watched and captured (its 'stats:' line).
WATCHED = ("tas",)
# Stacks whose owners run on native TLS blocks of their own: the worker-TLS
# probe runs before the case's daemon, and the signal masks of the engine's
# kernel threads in HAProxy are checked after the traffic.
NATIVE_TLS = ("caladan",)

# The F-Stack and Demikernel owner limit as the build reports it
# (benchmarks/haproxy/default.nix fstackOwnerRule), under OWNER_TAG.
OWNER_TAG = "[socket-mux:owners]"
OWNER_RULE = "'nbthread' above 1 (the number of network owners this backend runs)"

# How each backend shows up in the binary (build_matrix.py LINKS). Dynamic
# engines: the NEEDED library, resolved through RUNPATH into backendLibs, must
# define every symbol with <prefix> that HAProxy imports. Static engines: the
# symbols are defined in the binary and in an archive of backendLibs. linux is
# socket-mux's own linux backend: its locality helpers are also defined by the
# epoll_uring backend, its global initialization is not.
LINKS = {
    "linux": dict(defined=("linux_init_global", "linux_init_perfect_locality", "create_perfect_locality_map",
                           "insert_locality_bpf_program"),
                  absent=("epoll_uring_init_global",)),
    "gvisor": dict(library="libgvisor_netstack.so", prefix="gvisor_",
                   undefined=("gvisor_init", "gvisor_socket", "gvisor_epoll_wait")),
    "tas": dict(archived=("tas_init", "tas_socket", "tas_epoll_wait", "flextcp_init")),
    "vpp": dict(library="libvppcom.so", prefix="vppcom_",
                undefined=("vppcom_app_create", "vppcom_session_create", "vppcom_epoll_wait",
                           "vppcom_worker_index")),
    "fstack": dict(archived=("ff_init", "ff_socket", "ff_epoll_wait", "ff_getmaxfd")),
    "seastar": dict(library="libseastar.so", prefix="_ZN7seastar", undefined=("_ZN7seastar12local_engineE",),
                    defined=("mux_seastar_error", "mux_seastar_worker_fini")),
    "mtcp": dict(archived=("mtcp_init_main", "mtcp_create_context", "mtcp_socket", "mtcp_epoll_wait",
                           "mtcp_shutdown", "mtcp_getconf")),
    "ix": dict(archived=("ix_init_global", "ix_init_thread", "ix_socket", "ix_epoll_wait", "ix_shutdown",
                         "ix_get_coreid")),
    "demikernel": dict(library="libdemikernel.so", prefix="demi_",
                       undefined=("demi_init", "demi_socket", "demi_shutdown", "demi_wait_next_n")),
    # the executor's per-worker native TLS blocks and its ordinary libc
    # wrappers, not the errno variant
    "caladan": dict(archived=("runtime_init", "thread_set_fsbase", "thread_yield", "tcp_shutdown"),
                    defined=("mux_caladan_run", "stack_exec_backend_tls_attach", "__wrap_malloc"),
                    absent=("__wrap___errno_location",)),
    # the shim's static archive (libntcp_mux.a), with socket-mux's adapter
    "ntcp": dict(archived=("ntcp_mux_init", "ntcp_mux_thread_init", "ntcp_mux_socket", "ntcp_mux_epoll_wait",
                           "ntcp_mux_setsockopt"),
                 defined=("mux_ntcp_owners", "mux_ntcp_worker_fini")),
}
# One marker per backend that no other variant may carry.
EXCLUSIVE = {"linux": ("defined", "linux_init_global"), "gvisor": ("needed", "libgvisor_netstack.so"),
             "tas": ("defined", "tas_socket"), "vpp": ("needed", "libvppcom.so"),
             "fstack": ("defined", "ff_socket"), "seastar": ("needed", "libseastar.so"),
             "mtcp": ("defined", "mtcp_socket"), "ix": ("defined", "ix_socket"),
             "demikernel": ("needed", "libdemikernel.so"), "caladan": ("defined", "thread_set_fsbase"),
             "ntcp": ("defined", "ntcp_mux_socket")}
# The socket-mux build of HAProxy: hook layer, validator, owners and poller.
SOCKET_MUX_SYMBOLS = ("mux_socket", "mux_epoll_wait", "mux_poller_attach_listener", "net_mux_owner_check",
                      "net_fd_range", "net_mux_controller_run", "socket_mux_check_config",
                      "socket_mux_run_owner", "stack_exec_backend_init")
SOCKET_MUX_STRINGS = (b"\0socket-mux\0", b"[socket-mux:%s]", b"[socket-mux:daemon]",
                      b"USE_EPOLL= USE_POLL= USE_LINUX_SPLICE=")
# What the socket-mux build installs beside its binary (default.nix buildInfo);
# stock has none.
BUILD_JSON = "share/haproxy/build.json"
# Libraries of the socket-mux build only: evalsync (its readiness) and DPDK.
SOCKET_MUX_LIBRARIES = ("libevalsync.so", "librte_")


def case_slot(seconds):
    """A case stalled to its deadline: its client's deadline and grace, and the guest's work around it."""
    return seconds + CLIENT_GRACE + CASE_OVERHEAD


def case_bound(seconds):
    """The most one case can take."""
    return case_slot(seconds) + CASE_TAIL


# The traffic phase: every case's slot, and twice the worst overrun of one
# case. The guest starts a case only with CASE_TAIL left beyond its slot, so
# the phase never exceeds this budget; and when every case stalls to its
# deadline, even after one case also overran, every later case still runs
# with its full deadline.
TRAFFIC_SECONDS = sum(case_slot(seconds) for _, _, seconds in CASES) + 2 * CASE_TAIL


def launch_bound():
    """One launch of HAProxy: its evalsync manager, its readiness, then its kill or the checks of the ready server."""
    return SYNC_SECONDS + READY_SECONDS + max(KILL_SECONDS, QUERY_SECONDS) + STEP_SECONDS


def stop_bound():
    """HAProxy's stop: its exit, its kill, evalsync's end."""
    return STOP_SECONDS + KILL_SECONDS + EVALSYNC_END_SECONDS + STEP_SECONDS


def tls_probe_wait():
    """The worker-TLS probe's run: its start, its deadline, the release of every borrower's donor."""
    return TLS_START_SECONDS + TLS_DEADLINE + TLS_BORROWERS * TLS_RELEASE_SECONDS


def tls_probe_bound():
    """The worker-TLS check: its iokerneld's readiness, the probe, its kill, the iokerneld's stop."""
    return STEP_SECONDS + TLS_DAEMON_SECONDS + tls_probe_wait() + 2 * KILL_SECONDS


def capture_allowance(stack):
    """The diagnostic captures one case may take: HAProxy at its first lifecycle
    timeout, and a watched daemon (TAS) at the first stall of its slow path and
    again at the first failing case or lifecycle timeout."""
    return dict(haproxy=1, **(dict(daemon=2) if stack in WATCHED else {}))


def checks(stack, kind="serve"):
    """Each check of a case in its order, with the most it can take ('diagnostics'
    holds the captures, no check's time)."""
    if kind == "refuse":
        return {"upstream-start": UPSTREAM_START_SECONDS + STEP_SECONDS,
                "unsupported-owners": REJECT_SECONDS + KILL_SECONDS + REFUSAL_SYNC_SECONDS + EVALSYNC_END_SECONDS
                + CONTROL_SECONDS + 2 * STEP_SECONDS,
                "upstream-stop": CONTROL_SECONDS + UPSTREAM_EXIT_SECONDS + STEP_SECONDS}
    phases = {}
    if stack in NATIVE_TLS:
        phases["worker-tls"] = tls_probe_bound()
    phases["upstream-start"] = UPSTREAM_START_SECONDS + STEP_SECONDS
    phases.update({"ready": launch_bound(), "traffic": TRAFFIC_SECONDS, "data-path": STEP_SECONDS})
    if stack in NATIVE_TLS:
        phases["kthread-signals"] = STEP_SECONDS
    phases.update({"stop": stop_bound(), "release": STEP_SECONDS})
    if stack in STATUS_STACKS:
        phases["first-launch-status"] = STEP_SECONDS
    phases.update({"restart": launch_bound(), "restart-exchange": case_bound(RESTART_CASE[2])})
    if stack in STATUS_STACKS:
        phases["restart-snapshot"] = STATUS_SECONDS
    phases.update({"restart-stop": stop_bound(), "restart-release": STEP_SECONDS,
                   "upstream-stop": CONTROL_SECONDS + UPSTREAM_EXIT_SECONDS + STEP_SECONDS})
    return phases


def calibration_seconds(workloads=len(LOAD_WORKLOADS)):
    """The calibration: each workload's warmup and window, each with Xylem's grace."""
    return workloads * (load.WARMUP_SECONDS + load.WINDOW_SECONDS + 2 * load.GRACE_SECONDS)


def measure_seconds(case):
    """h2o's start and version, the load check, the calibration, then the load sweep with the case's
    repetitions and fixed open-loop rates, and h2o's stop."""
    return (UPSTREAM_VERSION_SECONDS + UPSTREAM_READY_SECONDS + LOAD_CHECK_SECONDS + CLIENT_GRACE + KILL_SECONDS
            + calibration_seconds()
            + load.seconds(len(LOAD_WORKLOADS), repeats=case.measure_repeats, fixed=len(case.open_loop_rps),
                           at=dict(case.measure_repeats_at))
            + UPSTREAM_STOP_SECONDS + KILL_SECONDS)


def budget(stack, kind="serve", measure=0):
    """The case's plugin.Budget: the checks of each hook, the captures with the stop, `measure` seconds
    of measurement."""
    p = checks(stack, kind)
    captures = sum(capture_allowance(stack).values()) * CAPTURE_SECONDS
    if kind == "refuse":
        # refusal() runs the rejection's checks and stops the upstream within 'verdict'
        return Budget(prepare=p["upstream-start"] + SYNC_SECONDS, ready=1, client=1, stop=1,
                      refuse=REJECT_SECONDS + KILL_SECONDS,
                      verdict=p["unsupported-owners"] - REJECT_SECONDS - KILL_SECONDS + p["upstream-stop"])
    before = ("worker-tls", "upstream-start")
    after = ("kthread-signals", "stop", "release", "first-launch-status", "restart", "restart-exchange",
             "restart-snapshot", "restart-stop", "restart-release")
    return Budget(prepare=sum(p.get(k, 0) for k in before) + SYNC_SECONDS, ready=READY_SECONDS + STEP_SECONDS,
                  client=p["traffic"], stop=sum(p.get(k, 0) for k in after) + captures,
                  refuse=REJECT_SECONDS + KILL_SECONDS,
                  verdict=p["data-path"] + p["upstream-stop"] + STEP_SECONDS, measure=measure)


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


def pinned_source(default_nix, upstream_json):
    """(version, commit, upstream hash) of the HAProxy release pinned by
    benchmarks/haproxy/default.nix (its version) and upstream.json (the source of
    upstream/, which stock builds; its SRI hash as is)."""
    version = re.search(r'^\s*version = "([^"]+)";', Path(default_nix).read_text(), re.M)
    sources = json.loads(Path(upstream_json).read_text()).get("sources", [])
    sources = [source for source in sources if source.get("dir") == "upstream"]
    require(version and len(sources) == 1,
            f"cannot find the pinned HAProxy source in {default_nix} and {upstream_json}")
    source = sources[0]
    pinned = re.fullmatch(r"sha256-[A-Za-z0-9+/]{43}=", source.get("hash", ""))
    require(pinned and re.fullmatch(r"[0-9a-f]{40}", source.get("rev", "")),
            f"{upstream_json}: upstream/ has no full commit and sha256 hash")
    return version.group(1), source["rev"], source["hash"]


def check_link(backend, backend_libs, binary, libraries):
    """The backend's symbols and libraries in the binary (build_matrix.py check_link)."""
    spec = LINKS[backend]
    evidence = {}
    for symbol in spec.get("defined", ()) + spec.get("archived", ()):
        require(symbol in binary.defined, f"backend symbol {symbol} not defined in the binary")
    for symbol in spec.get("undefined", ()):
        require(symbol in binary.imported, f"backend symbol {symbol} not imported by the binary")
    for symbol in spec.get("absent", ()):
        require(symbol not in binary.defined, f"binary also carries {symbol}, not only the {backend} backend")
    roots = Path(backend_libs).resolve() if backend_libs else None
    if "library" in spec:
        names = [n for n in libraries if n == spec["library"] or n.startswith(spec["library"] + ".")]
        require(len(names) == 1, f"backend library {spec['library']} is not NEEDED")
        library = libraries[names[0]]
        require(roots is not None and library.is_relative_to(roots),
                f"{names[0]} resolves to {library}, outside backendLibs")
        exported = elf.read(library).exported
        wanted = {s for s in binary.imported if s.startswith(spec["prefix"])}
        missing = sorted(wanted - exported)
        require(not missing, f"{names[0]} does not define {missing[:3]}")
        evidence.update(library=str(library), imported_symbols=len(wanted))
    if "archived" in spec:
        archives = sorted({archive.resolve() for archive in roots.glob("lib*/*.a")})
        provided = set()
        for archive in archives:
            provided |= elf.archive_symbols(archive)
        missing = sorted(set(spec["archived"]) - provided)
        require(not missing, f"no backendLibs archive defines {missing}")
        evidence.update(archives=[str(a) for a in archives], symbols=list(spec["archived"]))
    if backend == "linux":
        require(backend_libs is None, "linux carries no native stack")
        evidence.update(symbols=list(spec["defined"]))
    for other, (kind, marker) in EXCLUSIVE.items():
        if other == backend:
            continue
        if kind == "defined":
            require(marker not in binary.defined, f"binary also carries the {other} backend ({marker})")
        else:
            require(not any(n == marker or n.startswith(marker + ".") for n in libraries),
                    f"binary also links the {other} backend ({marker})")
    return evidence


def build_identity(case, built, default_nix=None, upstream_json=None):
    """The installed build (build_matrix.py build(): executable, pinned source,
    build.json, embedded version, socket-mux build, backend link, dependencies)
    against benchmarks/haproxy/default.nix and upstream.json, the guest root's
    release facts and the evaluated variant (its passthru backendLibs and
    custom_dpdk, when the stack has them); the stock build's after the pinned
    source by stock_identity()."""
    backend = case.variant.name
    output = Path(built["variant"])
    executable = output / "bin/haproxy"
    require(executable.is_file() and os.access(executable, os.X_OK), f"{case.name}: {executable} is not an executable")
    version, rev, upstream_hash = pinned_source(default_nix or DEFAULT_NIX, upstream_json or UPSTREAM_JSON)
    root = Path(built["roots"]["guest"])
    release = json.loads((root / RELEASE).read_text())
    require(release["version"] == version and release.get("upstream_hash") == upstream_hash
            and rev.startswith(release["commit"]),
            f"{case.name}: the realised source {release} is not the one benchmarks/haproxy/default.nix and "
            f"upstream.json pin ({version}, {rev}, {upstream_hash})")
    if backend == STOCK:
        return stock_identity(case, output, executable, release, version, upstream_hash)
    require((output / BUILD_JSON).is_file(), f"{case.name}: {output} is not a socket-mux build: it installs no "
            f"{BUILD_JSON}")
    deviations = json.loads((root / BUILDS).read_text())[backend]["known_deviations"]
    passthru = built.get("passthru", {})
    info = json.loads((output / BUILD_JSON).read_text())
    require(info.get("schema_version") == 2,
            f"{case.name}: installed build.json has schema {info.get('schema_version')!r}, expected schema 2 "
            f"(upstream_hash: upstream.json's hash; schema 1 named the release by release_sha256)")
    backend_libs = passthru.get("backendLibs")
    expected = dict(schema_version=2, backend=backend, version=version, upstream_hash=upstream_hash,
                    backendLibs=backend_libs, custom_dpdk=passthru.get("custom_dpdk", info.get("custom_dpdk")),
                    known_deviations=deviations)
    require(info == expected, f"{case.name}: installed build.json {info} is not {expected}")
    data = executable.read_bytes()
    for text in (release["haproxy_version"], release["date"]):
        require(text.encode() + b"\0" in data, f"{case.name}: the binary does not embed {text!r}")
    binary = elf.parse(data, str(executable))
    missing = [s for s in SOCKET_MUX_SYMBOLS if s not in binary.defined]
    require(not missing, f"{case.name}: not the socket-mux build, missing {missing}")
    missing = [s.decode(errors="replace") for s in SOCKET_MUX_STRINGS if s not in data]
    require(not missing, f"{case.name}: not the socket-mux build, missing strings {missing}")
    defines = set(re.findall(rb"-DUSE_SOCKET_MUX -DUSE_([A-Z]+) -DSOCKET_MUX_USE_NOTIFICATION", data))
    require(defines == {backend.upper().encode()}, f"{case.name}: compiled for backends {sorted(defines)}")
    if 2 not in stacks.supported_owners(case.stack):
        require(OWNER_RULE.encode() in data, f"{case.name}: the binary lacks the owner rule {OWNER_RULE!r}")
    libraries = elf.resolve(executable, binary)
    try:
        evidence = check_link(backend, backend_libs, binary, libraries)
    except BuildError as error:
        raise BuildError(f"{case.name}: {error}") from None
    dpdk = Path(info["custom_dpdk"]).resolve()
    require((dpdk / "lib/pkgconfig/libdpdk.pc").is_file() or (dpdk / "lib64/pkgconfig/libdpdk.pc").is_file(),
            f"{case.name}: missing matching DPDK root {dpdk}")
    for name, library in libraries.items():
        require(not name.startswith("librte_") or library.is_relative_to(dpdk),
                f"{case.name}: {name} resolves to {library}, outside custom_dpdk")
    return dict(executable=str(executable), executable_sha256=sha256(executable), elf_build_id=binary.build_id,
                version=version, haproxy_version=release["haproxy_version"], upstream_hash=upstream_hash,
                backend=backend, backendLibs=backend_libs, custom_dpdk=info["custom_dpdk"],
                known_deviations=deviations, link=evidence)


def stock_identity(case, output, executable, release, version, upstream_hash):
    """The stock build, of the release build_identity() checked: it embeds the release and
    carries nothing of socket-mux: no build.json, none of its symbols, strings and backend
    defines, no backend's marker (EXCLUSIVE), no evalsync or DPDK library."""
    require(not (output / BUILD_JSON).exists(), f"{case.name}: {output} installs {BUILD_JSON}, as the socket-mux "
            f"build does")
    data = executable.read_bytes()
    for text in (release["haproxy_version"], release["date"]):
        require(text.encode() + b"\0" in data, f"{case.name}: the binary does not embed {text!r}")
    binary = elf.parse(data, str(executable))
    symbols = binary.defined | binary.imported
    carried = [s for s in SOCKET_MUX_SYMBOLS if s in symbols]
    require(not carried, f"{case.name}: the stock binary carries socket-mux symbols {carried}")
    carried = [s.decode(errors="replace") for s in SOCKET_MUX_STRINGS if s in data]
    require(not carried, f"{case.name}: the stock binary carries socket-mux strings {carried}")
    require(b"-DUSE_SOCKET_MUX" not in data, f"{case.name}: the stock binary was compiled with -DUSE_SOCKET_MUX")
    libraries = elf.resolve(executable, binary)
    for other, (kind, marker) in EXCLUSIVE.items():
        carried = marker in symbols if kind == "defined" else any(
            n == marker or n.startswith(marker + ".") for n in libraries)
        require(not carried, f"{case.name}: the stock binary carries the {other} backend ({marker})")
    carried = sorted(n for n in libraries if n.startswith(SOCKET_MUX_LIBRARIES))
    require(not carried, f"{case.name}: the stock binary links {carried}")
    return dict(executable=str(executable), executable_sha256=sha256(executable), elf_build_id=binary.build_id,
                version=version, haproxy_version=release["haproxy_version"], upstream_hash=upstream_hash,
                variant=STOCK, backend=None, libraries=sorted(libraries))


class HaproxyPlugin(HostPlugin):
    name = "haproxy"
    attribute = ("tests", "benchmarks", "haproxy")
    guest_roots = ("guest",)
    # stock: one case per thread count ('nbthread'), on the Linux stack's placement
    variants = (Variant(STOCK, "linux", ("benchmarks", "haproxy", STOCK)),
                *(Variant(stack, stack, ("benchmarks", "haproxy", stack)) for stack in stacks.STACKS
                  if stack not in UNSUPPORTED))
    ports = tuple(FRONTENDS.values())
    # The half-close cases need every stack's own half-close timers to fire well
    # inside their deadlines (haproxy_peer.SLOW_CASES, READER_CASES).
    requirements = (stacks.HALF_CLOSED_RECLAIMED,)
    load_workloads = LOAD_WORKLOADS

    def __init__(self):
        self.identities, self.verified = {}, {}

    def measures(self, case):
        return case.kind == "serve"

    def case_roots(self, case):
        # the worker-TLS probe of the native TLS check, Xylem of a measured case
        return (self.guest_roots + (("workerTls",) if case.stack in NATIVE_TLS and case.kind == "serve" else ())
                + (("load",) if case.measure else ()))

    def budget(self, case):
        return budget(case.stack, case.kind, measure_seconds(case) if case.measure else 0)

    def check_build(self, case, built, commands):
        # both owner counts of a variant run the same build
        if built["variant"] not in self.verified:
            self.verified[built["variant"]] = build_identity(case, built)
        self.identities[case.name] = self.verified[built["variant"]]

    def guest_config(self, case, built):
        stock = case.variant.name == STOCK
        return dict(stock=stock, cases=[dict(name=n, mode=m, seconds=s) for n, m, s in CASES
                                        if not (stock and n in OWNER_CASES)],
                    restart_case=dict(zip(("name", "mode", "seconds"), RESTART_CASE)),
                    frontends=dict(FRONTENDS), upstreams=dict(UPSTREAMS), checks=checks(case.stack, case.kind),
                    captures=capture_allowance(case.stack), watched=case.stack in WATCHED,
                    native_tls=case.stack in NATIVE_TLS, owner_tag=OWNER_TAG, owner_rule=OWNER_RULE,
                    timings=dict(
                        client_grace=CLIENT_GRACE, control=CONTROL_SECONDS, query=QUERY_SECONDS,
                        signal_wait=SIGNAL_WAIT, reap=REAP_SECONDS, upstream_start=UPSTREAM_START_SECONDS,
                        upstream_exit=UPSTREAM_EXIT_SECONDS, sync=SYNC_SECONDS, ready=READY_SECONDS,
                        stop=STOP_SECONDS, evalsync_end=EVALSYNC_END_SECONDS, reject=REJECT_SECONDS,
                        refusal_sync=REFUSAL_SYNC_SECONDS, min_case=MIN_CASE_SECONDS, case_tail=CASE_TAIL,
                        case_overhead=CASE_OVERHEAD, traffic=TRAFFIC_SECONDS, gdb=GDB_SECONDS,
                        debugger_signal_wait=DEBUGGER_SIGNAL_WAIT, stall=STALL_SECONDS,
                        tls_probe=tls_probe_wait()),
                    worker_tls=dict(kthreads=TLS_KTHREADS, borrowers=TLS_BORROWERS, migrations=TLS_MIGRATIONS,
                                    wakers=TLS_WAKERS, deadline=TLS_DEADLINE),
                    half_close_timers=stack_native.half_close_timers(case.stack, self.requirements),
                    build=self.identities.get(case.name),
                    **(dict(measure=load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                                  dict(case.measure_repeats_at)),
                            load=dict(frontend=LOAD_FRONTEND, workloads=list(LOAD_WORKLOADS),
                                      check=LOAD_CHECK_SECONDS, threads=LOAD_THREADS,
                                      upstream=dict(port=UPSTREAM_PORT, threads=UPSTREAM_THREADS,
                                                    version=UPSTREAM_VERSION_SECONDS, ready=UPSTREAM_READY_SECONDS,
                                                    stop=UPSTREAM_STOP_SECONDS),
                                      calibration=dict(concurrency=CALIBRATION_CONCURRENCY, bound=UPSTREAM_BOUND)))
                       if case.measure else {}))


PLUGIN = HaproxyPlugin()
