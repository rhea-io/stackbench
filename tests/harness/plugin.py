"""The one plugin interface: what a benchmark supplies to the framework.

A plugin lives in tests/benchmarks/<name>/ (the framework's own smoke plugin in
tests/smoke/):
    host.py      host side: PLUGIN, an instance of a HostPlugin subclass; it
                 imports harness.plugin, the framework's host helpers
                 (harness.elf), stacks and the standard library only
    guest.py     guest side: PLUGIN, an instance of a GuestPlugin subclass,
                 installed by default.nix at <guest root>/GUEST_MODULE (helper
                 modules it imports go next to it); imports `plugin` (this
                 file), `stacks` and the framework's `profiling`
    default.nix  tests.benchmarks.<name> ({ pkgs }): the guest root, the
                 variants' runtime tools and the plugin's client tools as
                 derivations (and optionally `selftest`, built by tests.selftest)
    test_*.py    the plugin's self-tests, run by .#tests.selftest from the
                 plugin's directory with launch/, tests/ and tests/stacks/ on PYTHONPATH
The framework owns hardware, VMs, guest images, stacks (launch/stacks/) and
owner rules; a plugin supplies only its variants, server command and
configuration, readiness probe, client phase and verdict.

Standard library only and no package imports: the agent derivation installs
this file in the guest as the top-level module `plugin`.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
import os
from signal import SIGTERM

# Where a plugin's guest root installs its guest-side module.
GUEST_MODULE = "share/stackbench-plugin/guest.py"
# Top-level names of --out that belong to the framework; plugins write elsewhere.
RESERVED_TOP = ("summary.json", "plan.json", "profile.json", "cases", "logs")
# Files of cases/<name>/ that belong to the framework.
RESERVED_CASE = ("case.json", "guest", "host", "vm")
# Fields of cases/<name>/case.json that belong to the framework; a plugin adds
# others with Context.case_fields().
RESERVED_FIELDS = ("name", "benchmark", "variant", "owners", "kind", "passed", "run", "roots", "build", "stack",
                   "native_owners", "guest", "server_vf", "client_vf", "server_kernel_inet_sockets", "timeouts",
                   "refused", "served", "exit_status", "diagnostic", "profile_point", "problems", "guest_error",
                   "guest_cleanup",
                   "guest_passed", "cleanup", "error", "traceback", "fetch_error", "fields", "launcher")
# Framework scripts a plugin runs with its own interpreter (Context.framework_script):
# the evalsync manager of one server launch (tests/guest/agent/evalsync_manager.py).
EVALSYNC_MANAGER = "evalsync_manager.py"
# The bounds of one Context.profile() beyond its sampling time: perf record's
# start and write-out, perf script's DWARF unwinding, each of inferno's two tools.
PROFILE_RECORD_GRACE_SECONDS = 120
PROFILE_SCRIPT_SECONDS = 1200
PROFILE_TOOL_SECONDS = 300


def profile_seconds(seconds):
    """The most one Context.profile() of `seconds` of sampling takes (for a plugin's budget)."""
    return seconds + PROFILE_RECORD_GRACE_SECONDS + PROFILE_SCRIPT_SECONDS + 2 * PROFILE_TOOL_SECONDS


# The bounds of one Context.profile_window() beyond its window: perf's stop (perf record ends by itself
# inside the window and writes its data; measured 2.5 s for 10 s of DWARF samples) and each of its seven
# steps after it (perf's header, its two reports, the sampled objects, gzip of the data; each 0.03-1.5 s on
# the build host for 10,000 samples of masstree-linux mtd; with --profile-counters misses also the misses'
# header and report). Their sum, PROFILE_WINDOW_SECONDS, is load.PROFILE_SECONDS.
PROFILE_WINDOW_STOP_SECONDS = 30
PROFILE_WINDOW_TOOL_SECONDS = 30
PROFILE_WINDOW_SECONDS = PROFILE_WINDOW_STOP_SECONDS + 7 * PROFILE_WINDOW_TOOL_SECONDS
# What a profile window may count beyond instructions and cycles (--profile-counters, the guest case's
# profile_counters): the front end's and the data side's misses (profiling.MISSES).
PROFILE_COUNTERS = ("misses",)


# ---------------------------------------------------------------------------
# Host side
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Variant:
    """A server build of the benchmark. `attribute` is its flake attribute path,
    e.g. ("benchmarks", "knot", "linux"); `stack` names its launch/stacks/ entry.
    A variant without owner counts (per_owner False, e.g. TF Serving's stock
    binary) has one case, named after it, with owners null. The stack decides
    which of the variant's passthru derivations its guest needs
    (stacks.guest_roots); `passthru` says where the variant keeps those it does
    not carry under their own name: ((name, attribute path in the variant), ...),
    e.g. (("backendLibs", ("ownerCore", "mux", "backendLibs")),).
    `listen_backlog` is the variant's own listen() backlog of the load port
    where its server's differs from the plugin's (HostPlugin.listen_backlog,
    e.g. a stock binary's); None: the plugin's."""
    name: str
    stack: str
    attribute: tuple
    per_owner: bool = True
    passthru: tuple = ()
    listen_backlog: int = None

    def passthru_path(self, name):
        return dict(self.passthru).get(name, (name,))


@dataclass(frozen=True)
class Budget:
    """Guest seconds of one case's plugin steps; the framework adds its own
    (lease, boot, platform, daemon, cleanup, fetch) and derives every timeout.
    `measure` bounds GuestPlugin.measure(), counted only in cases that measure."""
    ready: int
    client: int
    stop: int
    refuse: int
    prepare: int = 0
    verdict: int = 30
    measure: int = 0

    def seconds(self, kind, measure=False):
        steps = (self.prepare, self.refuse, self.verdict) if kind == "refuse" else \
            (self.prepare, self.ready, self.client, self.stop, self.verdict) + ((self.measure,) if measure else ())
        return sum(steps)


@dataclass(frozen=True)
class Case:
    """One case. A case that measures carries the run's load settings (load.settings(),
    load.seconds()): `measure_repeats` measured windows per load point, `measure_repeats_at`
    ((closed-loop concurrency, measured windows there instead), ...) and `open_loop_rps`,
    ((workload name, fixed open-loop rate), ...) of HostPlugin.load_workloads, and only where the
    run gives them (load.settings()): `measure_concurrencies`, the closed-loop concurrencies in place
    of the sweep's, `open_loop_connections`, every fixed-rate point's connections, and
    `measure_points`, load.FIXED for the fixed-rate points alone, and `client_timestamps`, Xylem's
    (load.TIMESTAMPS, whose diagnostic the case is of). `profile_point` is the run's --profile-point
    ("WORKLOAD:POINT", None without one; harness/measure.py profile_point()). `diagnostic` is the run's diagnostic
    (stacks.DIAGNOSTICS), None in a run without one. `launcher`: its server is started by its launcher
    (launch), not by the plugin's server() (run.py --launcher)."""
    benchmark: str
    name: str
    variant: Variant
    owners: int
    kind: str
    native_owners: int
    flamegraphs: bool = False
    measure: bool = False
    measure_repeats: int = 1
    open_loop_rps: tuple = ()
    measure_repeats_at: tuple = ()
    diagnostic: str = None
    measure_concurrencies: tuple = ()
    open_loop_connections: int = None
    measure_points: str = None
    client_timestamps: str = None
    profile_point: str = None
    launcher: bool = False

    @property
    def stack(self):
        return self.variant.stack


class HostPlugin:
    """Host side of a plugin. `attribute` is the flake attribute path of the
    plugin's own derivations (("tests", "benchmarks", name)); `guest_roots`
    names those delivered to every case's guest, the first of them holding
    GUEST_MODULE. `ports` are the server's listen ports (the first one goes
    into native configurations that name a port). `requirements` are the
    workload requirements of launch/stacks (stacks.REQUIREMENTS names) its
    workload has of every stack; each stack meets them with native settings
    of its own (stacks.native.REQUIRED_SETTINGS), never the plugin's.
    `load_workloads` names the load.Workloads its measure() sweeps, those
    --measure-open-loop-rps may give a fixed rate. `listen_backlog` is its
    server's listen() backlog of the load port where the plugin vouches for
    it: a plan that sets the load's connection counts itself
    (--measure-concurrency, --measure-open-loop-connections) needs it to
    judge every stack's connection limit (stacks.native.connection_limit();
    a variant's own where it declares one, Variant.listen_backlog),
    and the plugin then passes the case's load settings whole to
    load.settings() and load.seconds(); a plugin without refuses them. A plan
    of hardware client timestamps needs a plugin whose case_roots() deliver
    load.TIMESTAMPS_ROOT to its measured cases. `profile_points`: whether its
    measured cases may run a profile point (--profile-point; load.Sweep runs
    it), its Budget.measure counting it."""
    name = None
    attribute = ()
    guest_roots = ("guest",)
    variants = ()
    ports = ()
    requirements = ()
    load_workloads = ()
    listen_backlog = None
    profile_points = False
    supports_latency_breakdown = False

    def variant_for_diagnostic(self, variant, diagnostic):
        """Variant to build for `diagnostic` (stacks.DIAGNOSTICS, None: baseline);
        returns `variant` unchanged by default."""
        return variant

    def case_roots(self, case):
        """Attributes under `attribute` delivered to this case's guest."""
        return self.guest_roots

    def budget(self, case):
        raise NotImplementedError

    def flamegraph(self, case):
        """Whether this case records a flamegraph when the matrix asks for them
        (--flamegraphs): its guest then gets the framework's profiling tools and
        its Context.profile() runs. None by default."""
        return False

    def measures(self, case):
        """Whether this serving case measures when the matrix runs with --measure:
        its GuestPlugin.measure() then runs in a guest pinned to the run's host
        CPUs. False by default."""
        return False

    def check_build(self, case, built, commands):
        """Host-side build-identity checks before any VM boots; raise to refuse.
        built = {"variant": path, "passthru": {name: path}, "roots": {attribute: path}}."""

    def hugepages(self, case):
        """The hugepages the case's server takes itself, beside its stack's (stacks.HUGEPAGES): {size in KiB: count}."""
        return {}

    def guest_config(self, case, built):
        """JSON-able configuration handed to the guest side as ctx.config."""
        return {}


# ---------------------------------------------------------------------------
# Guest side
# ---------------------------------------------------------------------------

@dataclass
class Server:
    """The server proper; the framework prefixes the stack's namespace and the
    CPUs of the stack's role `cpus` (stacks.roles: "target", the owners, or
    "server", every CPU the server may use), and adds the stack's native
    environment to `env`."""
    argv: list
    env: dict = field(default_factory=dict)
    cwd: str = None
    cpus: str = "target"


class GuestPlugin:
    """Guest side of a plugin. Each hook gets the case's Context. A serving case:
    prepare, server, ready (polled until true), client (counters and kernel
    sockets sampled around it), measure (only in a case that measures), stop,
    verdict. A refusal case: prepare, server
    started with the requested owners, ready polled until the server exits
    (served = any true), refusal. In both, before_daemon runs before the
    stack's daemon starts and prepare after it. cleanup always runs."""

    def before_daemon(self, ctx):
        """Optional checks on the stack's platform before its daemon starts (ctx.daemon
        is None), e.g. a program on a runtime of its own (stacks.native.probe_runtime,
        started with ctx.start_daemon and stopped before this returns). Its time
        belongs to the prepare budget."""

    def client_irq_cpus(self, peer):
        """Where the client VF's IRQs go, of the `peer` CPUs (the case's network setup, before any other
        hook; no Context yet). None, the default, keeps them on the load: completion vector k on peer CPU k,
        the async vector on all of them. Otherwise dict(rule: its name, cpus: the peer CPUs the completion
        vectors go to round robin and the async vector to, and what else the rule took them from, recorded
        with them)."""
        return None

    def prepare(self, ctx):
        """Optional setup before the server, e.g. an upstream in the client namespace."""

    def server(self, ctx):
        raise NotImplementedError

    def launched(self, ctx, process):
        """What the client phase needs to know of a server its launcher started instead of server() (run.py
        --launcher): <process> is the application's entry of the launcher's output. Nothing by default."""

    def ready(self, ctx):
        """One bounded readiness probe from the client namespace."""
        raise NotImplementedError

    def client(self, ctx):
        """The client phase (ctx.client_argv); returns what verdict() judges."""
        raise NotImplementedError

    def measure(self, ctx):
        """The measurement of a case that measures (ctx.case["measure"]), after the
        client phase and its checks, before stop: each measured interval inside
        ctx.measure_window(name), the results through ctx.measure_results();
        load.sweep() runs a Xylem sweep. Returns problems; no measurement by default."""
        return []

    def stop(self, ctx):
        """Lifecycle after the client phase; by default SIGTERM and a clean exit."""
        code = ctx.stop_server(SIGTERM)
        return [] if code == 0 else [f"server exited with status {code} on SIGTERM"]

    def verdict(self, ctx, result):
        """Problems (strings; none: passed). Files go under ctx.out (cases/<name>/)
        or ctx.top (the top of --out, except RESERVED_TOP)."""
        return []

    def refusal(self, ctx, record):
        """Extra checks of a refusal case (record: refused, served, exit_status, diagnostic)."""
        return []

    def cleanup(self, ctx):
        pass


def base_environment(environ=None):
    """The guest's environment without any stack's native settings."""
    return {k: v for k, v in (os.environ if environ is None else environ).items()
            if not k.startswith(("EVALSYNC_", "LD_", "GVISOR_", "VCL_")) and k not in ("LIBOS", "CONFIG_PATH")}


class Context:
    """What a guest plugin sees of its case. Attributes:
        case      {benchmark, name, variant, stack, owners, native_owners, kind, flamegraphs}
        config    the host plugin's guest_config()
        paths     {"variant": path, "roots": {attribute: path}, "passthru": {name: path}}
        ports     the plugin's listen ports
        server_address, client_address, prefix
        server_interface, client_interface, client_namespace
        vfs       both VFs as the case identified them {server, client: {pci, driver, vendor,
                  device, interface, mac}}
        cpus      the stack's CPU roles {target, helper, peer, observer, server}
        native    the stack's native configuration {env, args, namespace, ...}
        daemon    the stack's running daemon (proc, log) once started, else None;
                  for diagnostics only (e.g. captures of a stuck daemon)
        budget    the case's plugin.Budget
        out       cases/<name>/ of --out; top: the top of --out; work: scratch
        server    the running server (proc, log) or None
        load_hook the load.StackHook (or list of them) of each measured window, or None
        profile_owner  None (a profile window samples owner 0), or a callable the profile window
                  calls once the window's connections are up: (owner it samples, a dict of how it
                  chose; profiling.WindowProfile `choose`)
    Commands go through start/run (owned, bounded, logged under cases/<name>/guest/logs);
    whatever is still running when the case ends is killed with its session.
    With case["flamegraphs"], profile() records a flamegraph of the server.
    With case["measure"], measure_window() and measure_results() record the
    measurement for cases/<name>/measure.json; with case["profile_point"] too,
    profile_window() profiles the load sweep's profile point (load.Sweep).
    """

    def __init__(self, runner, **values):
        self._runner = runner
        self.server = None
        self.load_hook = None
        self.profile_owner = None
        for key, value in values.items():
            setattr(self, key, value)

    def server_argv(self, argv, cpus="target"):
        """argv in the stack's namespace on the CPUs of the role `cpus`."""
        return self._runner.in_namespace(self.native.get("namespace"),
                                         self._runner.pinned(self.cpus[cpus], list(argv)))

    def client_argv(self, argv, cpus=None):
        """argv in the client namespace (on a bare-metal site: on its client node) on the peer CPUs (or
        `cpus` of them)."""
        return self._runner.client_argv(list(argv), cpus or self.cpus["peer"])

    def pinned(self, cpus, argv):
        """argv on `cpus` (CPU roles from launch/stacks), in no namespace."""
        return self._runner.pinned(cpus, list(argv))

    def framework_script(self, name):
        """The path of a framework script (e.g. EVALSYNC_MANAGER) next to the case phase."""
        return self._runner.framework_script(name)

    def client_counters(self):
        """The client VF's counters now: {rx_bytes, rx_packets, tx_bytes, tx_packets}."""
        return self._runner.counters()

    def start_daemon(self, daemon, name):
        """A stack daemon of launch/stacks (a stacks.native.Daemon, e.g. of probe_runtime())
        started on its CPUs and polled until ready; returns (proc, log path). The caller
        stops it (signal, wait); whatever still runs is killed at cleanup."""
        return self._runner.run_daemon(daemon, name)

    def environment(self, extra=None):
        """The server's environment: the guest's, the stack's native one and `extra`."""
        return {**base_environment(), **self.native.get("env", {}), **(extra or {})}

    def start(self, argv, name, env=None, cwd=None, stdout=None):
        """An owned process (killed with its session at cleanup); returns (proc, log path).
        With `stdout` (a path), its standard output goes there and only its errors to the log."""
        return self._runner.start(argv, name, env=env, cwd=cwd, stdout=stdout)

    def run(self, argv, name, seconds, env=None, check=False, stdout=None):
        """A bounded command; returns (exit status, output; with `stdout`, only its errors)."""
        return self._runner.run(argv, name, seconds, env=env, check=check, stdout=stdout)

    def case_fields(self, **fields):
        """JSON-able fields for cases/<name>/case.json beside the framework's (RESERVED_FIELDS)."""
        if self.case.get("measure") and "measurement_complete" in fields:
            raise ValueError("case.json fields ['measurement_complete'] belong to the framework")
        self._runner.case_fields(fields)

    def profile(self, name, directory, title, seconds, program, event="cpu-clock", frequency=499,
                call_graph="dwarf", mmap="64M"):
        """A flamegraph (only with case["flamegraphs"]): perf on the server's processes running
        `program` (an executable name) and on the stack's daemon, from the observer CPU for
        `seconds`, then perf script, inferno's collapse and flamegraph, written to
        <directory>/<name>.folded and .svg. Returns its record (profiling.Profiler.record);
        the plugin analyses the folded stacks (profiling.parse_folded, profiling.count)."""
        return self._runner.profile(name, directory, title, seconds, program, event=event, frequency=frequency,
                                    call_graph=call_graph, mmap=mmap)

    def profile_window(self, name):
        """perf on the stack's owners during the measure window `name` (only with case["profile_point"],
        whose stack pins owner k to target CPU k, stacks.PINNED_OWNERS): from the observer CPU, perf stat of
        instructions and cycles (with case["profile_counters"] misses, profiling.MISSES, the misses too) on
        every owner's CPU and a bounded perf record of call graphs on owner 0's
        (or profile_owner's choice's) inside the window's load loop, started now. Returns the running profiling.WindowProfile: stop() it
        right after the window's run, then
        report(start, end) with the load loop's CLOCK_REALTIME boundaries, which writes its files under
        cases/<name>/profile/<window>/ and returns its record (within PROFILE_WINDOW_SECONDS)."""
        return self._runner.profile_window(name)

    @contextmanager
    def measure_window(self, name):
        """A measure window (only with case["measure"]): its CLOCK_REALTIME start and end
        are recorded under `name`; the host reports its intrusion for each window."""
        with self._runner.measure_window(name):
            yield

    def record_measure_window(self, name, start, end):
        """Record externally measured CLOCK_REALTIME boundaries in seconds."""
        self._runner.record_measure_window(name, start, end)

    def measure_results(self, **fields):
        """JSON-able results of the measurement for cases/<name>/measure.json."""
        self._runner.measure_results(fields)

    def wait(self, proc, seconds):
        return self._runner.wait(proc, seconds)

    def signal(self, proc, sig):
        self._runner.signal(proc, sig)

    def stop_server(self, sig=SIGTERM, seconds=None):
        """Signal the server and wait for its exit (at most `seconds`, default the stop budget)."""
        return self._runner.stop_server(sig, seconds)

    def restart_server(self, sig=SIGTERM, seconds=None):
        """Stop the server (as stop_server) and start it again from the plugin's server(); returns the exit status."""
        return self._runner.restart_server(sig, seconds)

    def server_output(self):
        """The tail of the running server's output."""
        return self._runner.server_output()

    def remaining(self):
        return self._runner.remaining()
