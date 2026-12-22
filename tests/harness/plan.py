"""The matrix plan: cases, their roots (derivations), budgets and timeouts.

Cases are the plugin's variants (all, or --backend's) times the requested
owner counts; tests/stacks/ decides each case's kind (serve or refuse, or no
case for that count). A
case's roots are exactly the derivations its guest gets: the guest system and
agent of the kernel, the plugin's guest roots, the variant and the passthru
paths and framework derivations its stack needs, and the framework's profiling
tools if it records a flamegraph. The plan JSON depends only on
the checkout and the arguments (no host facts, no clock). With --measure the
serving cases the plugin measures (HostPlugin.measures) are marked, and the
plan records the run's window and host CPU map.

Every root comes from one build type's tree of the flake (buildTypes.<type>,
deps/libs/build-type): the run's --build-type, relwithdebinfo when it records
flamegraphs, else release. Each case records its variant's build record
(passthru.stackbenchVariantBuild: the type it was built for and each layer's
optimisation and debug info); cases of different build types are never compared.

A run may be of one diagnostic (--diagnostic NAME, stacks.DIAGNOSTICS): a
labelled change of a stack's native configuration, never a baseline. Its
selected variants must all be of the stacks the diagnostic applies to, and the
plan, every case, the manifest and summary.json carry its name ("diagnostic",
None in a run without one); cases of different diagnostics, or of one and of
none, are never compared (one_diagnostic()).

The plan records the run's `sources` (sources()): stackbench's commit (the
checkout's git HEAD, `dirty` where its tracked files differ from it) and the
ntcp flake input's locked revision and where it was taken from (flake.lock),
which every ntcp case's guest spec, case.json and guest case.json ("native")
carry as `ntcp_rev` and `ntcp_input` (e.g. "github:minhuw/ntcp", or
"git+file:///...?ref=BRANCH" for an unmerged local branch), beside the
ntcp-mux shim's store path and that commit as `ntcp_mux`;
summary.json carries the sources too. A checkout without either fails.

A run that measures may name profile points (--profile-point, measure.profile_points()):
every measured case runs each load point once more after its sweep, a labelled extra
window with perf on its owners (load.Sweep, profiling.WindowProfile), in a guest booted
with a virtual PMU and without the NMI watchdog (PROFILE_KERNEL_PARAMS) for perf's
hardware counters. The sweep's own windows stay without perf but run in that guest: the
plan, the measured cases, case.json, measure.json and summary.json carry the profile
points, and a run with one is never a baseline beside one without. Its plugin must budget
it (HostPlugin.profile_points), and its measured cases' stacks must pin owner k to target
CPU k (stacks.PINNED_OWNERS); with --flamegraphs it is refused (both attach perf, and
flamegraphs change the build type, a profile point keeps the run's).
"""
from dataclasses import asdict, dataclass, replace
import json
from pathlib import Path
import re

from . import load
from .nix import attribute
from .plugin import Budget, Case
from .process import require
import stacks
from stacks import native as stack_native

HOST_TOOLS = ("qemu", "squashfsTools", "utilLinux", "iproute2", "kmod")
# The guest's flamegraph tools (tests.profileTools), a root of the cases that record one.
PROFILE_TOOLS = "profileTools"
# The guest's latency-breakdown tracer tools (tests.traceTools), a root of latency-breakdown cases.
TRACE_TOOLS = "traceTools"
# evalsync's interpreter for the processes a launcher starts (tests.launchTools), a root of a launcher's cases.
LAUNCH_TOOLS = "launchTools"
# What a launcher's case tells it, by benchmark: the connections to serve, as an outside runner's cells have, and
# its application's settings beside the threads. These are the benchmarks whose cells may have a launcher
# (tests/launch). SPDK's gate reads back what it wrote, so its device must hold data.
LAUNCHERS = dict(masstree=dict(connections=256, app={}), memcached=dict(connections=256, app={}),
                 h2o=dict(connections=256, app={}), spdk=dict(connections=16, app=dict(bdev="malloc")))
GUEST_MEMORY_GIB = 32
# The run's build types (the flake's buildTypes), the default first; profiling needs debug info.
BUILD_TYPES = ("release", "relwithdebinfo")
PROFILING_BUILD_TYPE = "relwithdebinfo"
# The guest kernel parameters of a case with a profile point beside its stack's: its virtual PMU's
# counters stay free for perf (the guest kernel's hard lockup detector would hold one per CPU).
PROFILE_KERNEL_PARAMS = ("nmi_watchdog=0",)
BUILD_LAYER_KEYS = {"build_type", "opt", "debug", "source", "checked"}
# The flake input of ntcp's source (flake.nix), whose locked revision every ntcp case records.
NTCP_INPUT = "ntcp"
REVISION = re.compile(r"[0-9a-f]{40}")

# The framework's own seconds per case, beside the plugin's budget.
LEASE_SECONDS = 90          # admission, VF creation and binding
RELEASE_SECONDS = 90        # VF deletion and host verification
GUEST_SETUP_SECONDS = 180   # VF identity, network, stack platform
DAEMON_SECONDS = 60         # the stack's daemon until ready (tests/stacks/native.py)
GUEST_CLEANUP_SECONDS = 60  # the guest's cleanup
AGENT_MARGIN_SECONDS = 30
FETCH_SECONDS = 120
SHUTDOWN_SECONDS = 60
VM_CLOSE_SECONDS = 60
MATRIX_SECONDS = 120        # lock, admission, summary
MAX_PLUGIN_SECONDS = 3 * 3600
MAX_CASE_SECONDS = 4 * 3600


def parse_workers(text):
    try:
        workers = [int(part) for part in str(text).split(",")]
    except ValueError:
        workers = None
    require(workers and len(set(workers)) == len(workers) and all(n in stacks.REQUESTABLE for n in workers),
            f"--workers {text!r}: owner counts from {', '.join(map(str, stacks.REQUESTABLE))}, without repeats")
    return workers


def build_type(requested, flamegraphs=False):
    """The run's build type: --build-type, else relwithdebinfo for flamegraphs, else release;
    flamegraphs of a release build are refused."""
    require(requested is None or requested in BUILD_TYPES,
            f"--build-type {requested!r}: one of {', '.join(BUILD_TYPES)}")
    if flamegraphs:
        require(requested in (None, PROFILING_BUILD_TYPE),
                f"--flamegraphs profiles {PROFILING_BUILD_TYPE} builds (debug info); "
                f"--build-type {requested} has none")
        return PROFILING_BUILD_TYPE
    return requested or BUILD_TYPES[0]


def check_build_record(name, build, requested):
    """A variant's build record ({requested, layers: {layer: {build_type, opt, debug, source, checked}}}),
    built for the run's type."""
    require(isinstance(build, dict) and set(build) == {"requested", "layers"},
            f"{name}: the variant has no build record (passthru.stackbenchVariantBuild)")
    require(build["requested"] == requested,
            f"{name}: the variant was built {build['requested']}, the run is {requested}")
    layers = build["layers"]
    require(isinstance(layers, dict) and "app" in layers, f"{name}: the build record has no app layer")
    for layer, record in layers.items():
        require(isinstance(record, dict) and set(record) == BUILD_LAYER_KEYS,
                f"{name}: build record of layer {layer!r} is not {sorted(BUILD_LAYER_KEYS)}")
    return build


def one_build_type(builds, what="cases"):
    """The one build type of `builds` (build records, as case.json's "build"); records of
    different types, or none, are never compared."""
    types = {None if not isinstance(b, dict) else b.get("requested") for b in builds}
    require(types and None not in types, f"{what}: a case without a build record")
    require(len(types) == 1, f"{what} of different build types ({', '.join(sorted(types))}) are not comparable")
    return types.pop()


def one_diagnostic(diagnostics, what="cases"):
    """The one diagnostic of `diagnostics` (stacks.DIAGNOSTICS names, None: none, as case.json's
    "diagnostic"); cases of different diagnostics, or diagnostic cases and baseline ones, are
    never compared."""
    names = set(diagnostics)
    require(names, f"{what}: no cases")
    require(len(names) == 1, f"{what} of different diagnostics "
            f"({', '.join(sorted(name or 'none (baseline)' for name in names))}) are not comparable")
    return names.pop()


def diagnostic_label(name):
    """The line that marks the output of a run of the diagnostic `name` (None: no line)."""
    if name is None:
        return None
    return f"DIAGNOSTIC {name} (not a baseline): {stacks.DIAGNOSTICS[name]['what']}"


def select(plugin, everything, backends):
    """The selected variants in the plugin's order; unknown or unsupported names are refused by name."""
    if everything:
        return list(plugin.variants)
    names = list(dict.fromkeys(name for value in backends or () for name in value.split(",") if name))
    require(names, "select variants with --all or --backend")
    known = {v.name for v in plugin.variants}
    problems = []
    for name in names:
        if name in known:
            continue
        if name in stacks.STACKS:
            problems.append(f"benchmark {plugin.name} does not support stack {name!r}")
        else:
            problems.append(f"unknown stack or variant {name!r} for benchmark {plugin.name}")
    require(not problems, "; ".join(problems) + f" (variants: {', '.join(v.name for v in plugin.variants)})")
    return [v for v in plugin.variants if v.name in names]


def no_cases(variants, workers):
    """The (variant, owner count) pairs of `variants` (per-owner ones) and `workers` that make no case:
    counts the variant's stack neither serves nor must refuse (stacks.case_kind None)."""
    return [(variant, owners) for variant in variants if variant.per_owner for owners in workers
            if stacks.case_kind(variant.stack, owners) is None]


def no_case_text(variant, owners):
    stack = variant.stack
    return (f"{variant.name}-{owners} ({stack} serves {list(stacks.supported_owners(stack))} owners, "
            f"refuses {list(stacks.REFUSES[stack])})")


def refused(plugin, variants, workers):
    """The cases of `variants` and `workers` the plan refuses: those of each variant whose stack is not
    shown to meet a workload requirement of the plugin (stacks.native.UNMET), never run under-compliant.
    [dict(name=, variant=, owners=, requirements={requirement: why})], in the variants' order."""
    found = []
    for variant in variants:
        reasons = stack_native.unmet(variant.stack, plugin.requirements)
        if not reasons:
            continue
        counts = [n for n in workers if stacks.case_kind(variant.stack, n)] if variant.per_owner else [None]
        found += [dict(name=variant.name if owners is None else f"{variant.name}-{owners}", variant=variant.name,
                       owners=owners, requirements=reasons) for owners in counts]
    return found


def refused_text(case):
    return f"REFUSED {case['name']}: " + "; ".join(f"{name}: {why}" for name, why in case["requirements"].items())


def make_cases(plugin, variants, workers, flamegraphs=False, measure=False, repeats=1, open_loop_rps=None,
               repeats_at=None, diagnostic=None, everything=False, concurrencies=None, open_loop_connections=None,
               points=None, timestamps=None, profile_points=None, launcher=False):
    """The cases, each of the run's `diagnostic` (stacks.DIAGNOSTICS; a variant of a stack it does
    not apply to is refused); an owner count of `workers` a selected variant's stack neither serves
    nor must refuse (no_cases()) is refused, unless the selection is `everything` (--all), which
    has no case of it (the plan names them: plan_json "no_case"); a variant whose stack is not shown
    to meet the plugin's workload requirements has none either (the plan names them: refused());
    with `flamegraphs`, those the plugin profiles (HostPlugin.flamegraph) record one;
    with `measure`, the serving cases the plugin measures (HostPlugin.measures) measure, with the
    run's `repeats`, `repeats_at` ({closed-loop concurrency: repeats}) and fixed `open_loop_rps`
    ({workload: rate}) of their load sweep, and a plugin that measures none of them, or has not a
    workload of the rates (HostPlugin.load_workloads), is refused; and, only if given, the closed-loop
    `concurrencies` in place of the sweep's, the `open_loop_connections` of every fixed-rate point and
    the sweep's `points` (load.FIXED: the fixed-rate points alone), each refused where a selected stack's
    connection limit for the variant's listen backlog (load_connection_check()) does not admit them, and
    Xylem's client `timestamps` (load.TIMESTAMPS), which make the run their diagnostic
    (stacks.TIMESTAMP_DIAGNOSTICS: never with another, nor that one without them); with `profile_points`
    (measure.profile_points(): [{workload, point}]) every measured case runs them (Case.profile_point: them
    as "WORKLOAD:POINT[,...]"), a plugin that does not budget them (HostPlugin.profile_points), a measured
    case whose stack does not pin its owners (stacks.PINNED_OWNERS) and `flamegraphs` beside them are
    refused. With `launcher` every case's server is started by its launcher (tests/launch): a functional check
    alone, refused beside `measure`, `flamegraphs` and a diagnostic, and for a variant or an owner count no
    launcher starts (stock's, a refusal case's)."""
    rates, at = dict(open_loop_rps or {}), dict(repeats_at or {})
    require(measure or (repeats == 1 and not rates and not at and not concurrencies and open_loop_connections is None
                        and points is None and timestamps is None and not profile_points),
            "load repetitions, fixed open-loop rates, connections and points, closed-loop concurrencies and a "
            "profile point need --measure")
    if measure:
        try:
            load.settings(repeats, rates, at, concurrencies, open_loop_connections, points, timestamps)
        except ValueError as error:
            require(False, f"{plugin.name}: the load settings: {error}")
    point = None
    if profile_points:
        point = ",".join(f"{p['workload']}:{p['point']}" for p in profile_points)
        require(not flamegraphs, f"--profile-point {point} and --flamegraphs both attach perf; run them apart")
        require(plugin.profile_points, f"--profile-point {point}: {plugin.name} does not budget a profile point")
        for profile_point in profile_points:
            require(profile_point["workload"] in plugin.load_workloads,
                    f"--profile-point {point}: {plugin.name} has no load workload {profile_point['workload']!r} "
                    f"(workloads: {', '.join(plugin.load_workloads) or 'none'})")
    require(diagnostic is None or diagnostic in stacks.DIAGNOSTICS,
            f"--diagnostic {diagnostic!r}: one of {', '.join(stacks.DIAGNOSTICS)}")
    require(diagnostic is None or "timestamps" not in stacks.DIAGNOSTICS[diagnostic],
            f"the diagnostic {diagnostic} comes with --measure-client-timestamps alone")
    if timestamps is not None:
        require(diagnostic is None, f"--measure-client-timestamps {timestamps} is the diagnostic "
                f"{stacks.TIMESTAMP_DIAGNOSTICS.get(timestamps)}: it does not combine with --diagnostic {diagnostic}")
        diagnostic = stacks.TIMESTAMP_DIAGNOSTICS[timestamps]
    if diagnostic is not None:
        applies = stacks.DIAGNOSTICS[diagnostic]["stacks"]
        others = [v.name for v in variants if v.stack not in applies]
        require(not others, f"--diagnostic {diagnostic} changes {', '.join(applies)} only; "
                f"variants {', '.join(others)} are not of it (a diagnostic run has no baseline case)")
        if diagnostic == stacks.LATENCY_BREAKDOWN:
            require(plugin.supports_latency_breakdown,
                    f"--diagnostic {diagnostic}: {plugin.name} has no latency-trace build")
    unknown = [name for name in rates if name not in plugin.load_workloads]
    require(not unknown, f"--measure-open-loop-rps: {plugin.name} has no load workload "
            f"{', '.join(map(repr, unknown))} (workloads: {', '.join(plugin.load_workloads) or 'none'})")
    missing = no_cases(variants, workers)
    require(everything or not missing, f"{plugin.name}: no case of "
            + ", ".join(no_case_text(variant, owners) for variant, owners in missing)
            + ": select owner counts the stacks serve or must refuse")
    cases = []
    for variant in variants:
        if stack_native.unmet(variant.stack, plugin.requirements):  # refused()
            continue
        selected_variant = plugin.variant_for_diagnostic(variant, diagnostic)
        if not selected_variant.per_owner:
            cases.append(Case(plugin.name, selected_variant.name, selected_variant, None, "serve",
                              stacks.native_owners(selected_variant.stack, 1)))
            continue
        for owners in workers:
            kind = stacks.case_kind(selected_variant.stack, owners)
            if kind is None:  # neither served nor to be refused: no case
                continue
            cases.append(Case(plugin.name, f"{selected_variant.name}-{owners}", selected_variant, owners,
                              kind, stacks.native_owners(selected_variant.stack, owners)))
    require(cases, f"{plugin.name}: no selected variant serves or must refuse owner counts {workers}"
            + "".join(f"; {refused_text(case)}" for case in refused(plugin, variants, workers)))
    cases = [replace(case, flamegraphs=bool(flamegraphs and plugin.flamegraph(case)),
                     measure=bool(measure and case.kind == "serve" and plugin.measures(case)),
                     diagnostic=stacks.diagnostic(diagnostic, case.stack)) for case in cases]
    require(not measure or any(case.measure for case in cases), f"{plugin.name} measures no case")
    unpinned = [case.name for case in cases if case.measure and point and case.stack not in stacks.PINNED_OWNERS]
    require(not unpinned, f"--profile-point {point} profiles owner 0's CPU, but the stacks of "
            f"{', '.join(unpinned)} do not pin owner k to target CPU k (stacks that do: "
            f"{', '.join(stacks.PINNED_OWNERS)})")
    cases = [replace(case, measure_repeats=repeats, open_loop_rps=tuple(sorted(rates.items())),
                     measure_repeats_at=tuple(sorted(at.items())), measure_concurrencies=tuple(concurrencies or ()),
                     open_loop_connections=open_loop_connections, measure_points=points,
                     client_timestamps=timestamps, profile_point=point) if case.measure
             else case for case in cases]
    if launcher:
        require(not measure and not flamegraphs and diagnostic is None,
                "--launcher checks that a cell starts, serves and stops: not with --measure, --flamegraphs or "
                "--diagnostic")
        require(plugin.name in LAUNCHERS, f"--launcher: {plugin.name}'s cells have no launcher "
                f"(tests/launch: {', '.join(LAUNCHERS)})")
        others = [case.name for case in cases if case.kind != "serve" or case.variant.name != case.stack]
        require(not others, f"--launcher: no launcher starts {', '.join(others)}")
        cases = [replace(case, launcher=True) for case in cases]
    load_connection_check(plugin, cases)
    if timestamps == load.HARDWARE:
        missing = [case.name for case in cases if case.measure and load.TIMESTAMPS_ROOT not in plugin.case_roots(case)]
        require(not missing, f"{plugin.name} delivers no {load.TIMESTAMPS_ROOT} root (hwstamp_ctl) to "
                f"{', '.join(missing)}: --measure-client-timestamps hardware is refused")
    return cases


def load_connection_check(plugin, cases):
    """Refuses a run that sets the load's connection counts itself (Case.measure_concurrencies,
    Case.open_loop_connections) where the plugin vouches for no listen backlog (HostPlugin.listen_backlog)
    or a measured case's stack has no known connection limit for its variant's (Variant.listen_backlog,
    by default the plugin's), or one too low for its most connections: its largest closed-loop
    concurrency (a connection keeps one request in flight at least) and its fixed-rate connections
    rounded up over at most one load thread per peer CPU; a closed-loop profile point beyond the sweep's
    concurrencies (profile_beyond()) too."""
    measured = [case for case in cases if case.measure and (case.measure_concurrencies
                                                            or case.open_loop_connections is not None
                                                            or profile_beyond(case))]
    if not measured:
        return
    require(plugin.listen_backlog is not None, f"{plugin.name} vouches for no listen backlog of its load port: "
            "--measure-concurrency, --measure-open-loop-connections and closed-loop profile points beyond the sweep "
            "need it to judge the stacks' connection limits")
    for case in measured:
        backlog = plugin.listen_backlog if case.variant.listen_backlog is None else case.variant.listen_backlog
        found = stack_native.connection_limit(case.stack, backlog)
        require(found is not None, f"{case.name}: {case.stack} has no known connection limit: "
                "--measure-concurrency, --measure-open-loop-connections and closed-loop profile points beyond the "
                "sweep are refused")
        limit, why = found
        most = []
        if case.measure_points is None:
            most.append(max(load.concurrencies(case.measure_concurrencies)))
        most += [c for _, _, policy, c in load.profile_points(case.profile_point) if policy == load.CLOSED_LOOP]
        if case.open_loop_connections is not None:
            peers = len(stacks.roles(case.stack, case.native_owners)["peer"])
            most.append(case.open_loop_connections + peers - 1)
        require(max(most) <= limit, f"{case.name}: up to {max(most)} connections of a load point, beyond "
                f"{case.stack}'s {limit} ({why})")


def profile_beyond(case):
    """Whether a measured case's closed-loop profile points (Case.profile_point) reach a concurrency its
    sweep does not (in a run of fixed-rate points alone: any)."""
    sweep = () if case.measure_points == load.FIXED else load.concurrencies(case.measure_concurrencies)
    return any(policy == load.CLOSED_LOOP and c > max(sweep, default=0)
               for _, _, policy, c in load.profile_points(case.profile_point))


@dataclass(frozen=True)
class Timeouts:
    """Every bound of one case, derived from the plugin's budget and the framework's own steps."""
    plugin: int
    guest: int      # the guest's case phase until its cleanup
    agent: int      # the agent's run of the phase, cleanup included
    case: int       # the whole case on the host
    boot: int

    def to_json(self):
        return asdict(self) | dict(cleanup=GUEST_CLEANUP_SECONDS, fetch=FETCH_SECONDS, shutdown=SHUTDOWN_SECONDS,
                                   lease=LEASE_SECONDS, release=RELEASE_SECONDS)


def timeouts(case, budget, boot_seconds):
    require(isinstance(budget, Budget), f"{case.name}: the plugin's budget is not a plugin.Budget")
    values = asdict(budget)
    require(all(type(v) is int and v >= 0 for v in values.values()), f"{case.name}: budget seconds must be integers >= 0")
    needed = ("refuse",) if case.kind == "refuse" else ("ready", "client", "stop")
    require(all(values[k] > 0 for k in needed), f"{case.name}: budget {', '.join(needed)} must be positive")
    plugin = budget.seconds(case.kind, case.measure)
    require(plugin <= MAX_PLUGIN_SECONDS, f"{case.name}: the plugin's budget of {plugin} s exceeds {MAX_PLUGIN_SECONDS} s")
    guest = GUEST_SETUP_SECONDS + DAEMON_SECONDS + plugin
    agent = guest + GUEST_CLEANUP_SECONDS + AGENT_MARGIN_SECONDS
    total = (LEASE_SECONDS + boot_seconds + agent + FETCH_SECONDS + SHUTDOWN_SECONDS + VM_CLOSE_SECONDS
             + RELEASE_SECONDS)
    require(total <= MAX_CASE_SECONDS, f"{case.name}: {total} s per case exceed {MAX_CASE_SECONDS} s")
    return Timeouts(plugin=plugin, guest=guest, agent=agent, case=total, boot=boot_seconds)


def matrix_seconds(all_timeouts, requested=None):
    needed = MATRIX_SECONDS + sum(t.case for t in all_timeouts)
    require(requested is None or requested >= needed,
            f"the matrix needs {needed} s, --timeout gives {requested} s")
    return requested or needed


# ---------------------------------------------------------------------------
# Roots
# ---------------------------------------------------------------------------

def root_requests(plugin, cases, kernel):
    """{key: (flake attribute path, ((passthru name, attribute path in it), ...))} of every
    derivation the run uses, and per case the keys of its guest roots."""
    requests = {f"host.{tool}": (("tests", "hostTools", tool), ()) for tool in HOST_TOOLS}
    requests["guest.system"] = (("tests", "systems", kernel), ())
    requests["guest.agent"] = (("tests", "agent"), ())
    per_case = {}
    for case in cases:
        keys = ["guest.system", "guest.agent"]
        for name in stacks.framework_roots(case.stack):
            requests[f"framework.{name}"] = (("tests", name, kernel), ())
            keys.append(f"framework.{name}")
        if case.flamegraphs:
            requests[f"framework.{PROFILE_TOOLS}"] = (("tests", PROFILE_TOOLS), ())
            keys.append(f"framework.{PROFILE_TOOLS}")
        if case.diagnostic == stacks.LATENCY_BREAKDOWN:
            requests[f"framework.{TRACE_TOOLS}"] = (("tests", TRACE_TOOLS), ())
            keys.append(f"framework.{TRACE_TOOLS}")
        if case.launcher:
            requests[f"framework.{LAUNCH_TOOLS}"] = (("tests", LAUNCH_TOOLS), ())
            keys.append(f"framework.{LAUNCH_TOOLS}")
            # launch.<app>.<stack> of the variant benchmarks.<app>.<stack>
            requests[f"launcher.{case.variant.name}"] = (("launch", *case.variant.attribute[1:]), ())
            keys.append(f"launcher.{case.variant.name}")
        roots = plugin.case_roots(case)
        require(roots[:1] == plugin.guest_roots[:1], f"{case.name}: the plugin's guest module root must come first")
        for name in roots:
            requests[f"plugin.{attribute(name)}"] = (plugin.attribute + (name,), ())
            keys.append(f"plugin.{name}")
        requests[f"variant.{case.variant.name}"] = (case.variant.attribute, tuple(
            (name, case.variant.passthru_path(name)) for name in stacks.guest_roots(case.stack)))
        keys.append(f"variant.{case.variant.name}")
        per_case[case.name] = keys
    return requests, per_case


DESCRIBE = ("let d = v: { drv = v.drvPath; output = v.outputName; path = v.outPath; }; "
            "b = v: v.stackbenchVariantBuild or null; "
            "p = s: builtins.mapAttrs (_: d) (builtins.listToAttrs (builtins.filter (e: e.value != null) "
            "(map (n: { name = n; value = s.${n}; }) (builtins.attrNames s)))); in x: { ")


def selector(path):
    return "".join(f'."{attribute(part)}"' for part in path)


def describe_expression(requests):
    """--apply expression over one top-level flake attribute: {key: {drv, output, path, passthru}},
    variants with their build record as "build" (null without one); a passthru derivation the
    variant lacks (or that is null) is left out."""
    items = []
    for key, (path, passthru) in sorted(requests.items()):
        value = "(x" + selector(path[1:]) + ")"
        entries = " ".join(f'"{attribute(name)}" = (x{selector(path[1:] + tuple(inner))} or null);'
                           for name, inner in passthru)
        build = f" build = b {value};" if key.startswith("variant.") else ""
        items.append(f'"{key}" = d {value} // {{ passthru = p {{ {entries} }};{build} }};')
    return DESCRIBE + " ".join(items) + " }"


def evaluate(nix, requests, build_type, machine=None):
    """Evaluate the requests in the flake's tree of `build_type` (buildTypes.<type>; for a `machine`
    other than the build host, machines.<machine>.<type>: every DPDK built for that CPU), one
    evaluation per top-level attribute of it."""
    require(build_type in BUILD_TYPES, f"unknown build type {build_type!r}")
    groups = {}
    for key, (path, passthru) in requests.items():
        groups.setdefault(attribute(path[0]), {})[key] = (path, passthru)
    entries = {}
    for top, group in sorted(groups.items()):
        tree = f"buildTypes.{build_type}" if machine is None else f"machines.{attribute(machine)}.{build_type}"
        entries.update(nix.eval(f"{tree}.{top}", describe_expression(group)))
    require(set(entries) == set(requests), "evaluation did not describe every root")
    return entries


def flat_entries(entries):
    """{name: {drv, output, path}} including passthru entries as <key>.<name>."""
    flat = {}
    for key, entry in entries.items():
        flat[key] = {k: entry[k] for k in ("drv", "output", "path")}
        for name, sub in entry.get("passthru", {}).items():
            flat[f"{key}.{name}"] = sub
    return flat


def case_root_keys(entries, keys):
    out = []
    for key in keys:
        out.append(key)
        out += [f"{key}.{name}" for name in sorted(entries[key].get("passthru", {}))]
    return out


def sources(commands, root):
    """The run's sources from the checkout at `root`: stackbench's commit (git HEAD; `dirty` where
    the tracked files differ from it) and the ntcp flake input's locked revision and source (flake.lock's
    NTCP_INPUT, flake_input()). A commit or revision that is missing or not one fails, as does a source
    that is neither a github nor a git input."""
    _, head = commands.output(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"], "git-head")
    _, status = commands.output(["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
                                "git-status")
    commit = head.strip()
    require(REVISION.fullmatch(commit), f"stackbench's commit {commit!r} at {root} is not a git revision")
    path = Path(root) / "flake.lock"
    try:
        lock = json.loads(path.read_text())
        node = lock["nodes"][lock["root"]]["inputs"][NTCP_INPUT]
        locked = lock["nodes"][node]["locked"]
        rev = locked["rev"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        locked, rev = None, f"none ({type(error).__name__}: {error})"
    require(type(rev) is str and REVISION.fullmatch(rev), f"{path}: the {NTCP_INPUT} input's locked revision {rev!r} "
            f"is not a git revision")
    source = flake_input(locked)
    require(source is not None, f"{path}: the {NTCP_INPUT} input's locked source {locked!r} is neither a github nor "
            f"a git input")
    return dict(stackbench=dict(commit=commit, dirty=bool(status.strip())), ntcp=dict(rev=rev, input=source))


def flake_input(locked):
    """The flake reference, without its revision, of a flake.lock `locked` node: "github:OWNER/REPO" or
    "git+URL" with "?ref=REF" when it names one; None for any other type or a malformed node."""
    if not isinstance(locked, dict):
        return None
    fields = {key: locked.get(key) for key in ("type", "owner", "repo", "url", "ref")}
    if fields["type"] == "github" and all(isinstance(fields[k], str) and fields[k] for k in ("owner", "repo")):
        return f"github:{fields['owner']}/{fields['repo']}"
    if fields["type"] == "git" and isinstance(fields["url"], str) and fields["url"]:
        ref = fields["ref"]
        return f"git+{fields['url']}" + (f"?ref={ref}" if isinstance(ref, str) and ref else "")
    return None


def plan_json(plugin, kernel_version, workers, cases, entries, per_case, build_type, sources, measure=None,
              refused=(), no_case=()):
    """The plan of the run's `build_type` and `sources` (sources()); `measure` (the run's
    measure.settings()) only in a run that measures. Each case carries its variant's build record.
    `refused` are the cases it refuses (refused()), `no_case` the variants' owner counts of no case
    (no_case_text() of no_cases())."""
    flat = flat_entries(entries)
    host = sorted({flat[k]["drv"] for k in flat if k.startswith("host.")})
    listed = []
    for case in cases:
        roots = sorted({flat[k]["drv"] for k in case_root_keys(entries, per_case[case.name])})
        build = check_build_record(case.name, entries[f"variant.{case.variant.name}"].get("build"), build_type)
        listed.append(dict(name=case.name, variant=case.variant.name, owners=case.owners, kind=case.kind, roots=roots,
                           build=build, diagnostic=case.diagnostic) | (dict(measure=True) if case.measure else {})
                      | (dict(profile_point=case.profile_point) if case.profile_point else {})
                      | (dict(launcher=True) if case.launcher else {}))
    one_build_type([case["build"] for case in listed], f"{plugin.name}: the planned cases")
    diagnostic = one_diagnostic([case["diagnostic"] for case in listed], f"{plugin.name}: the planned cases")
    plan = dict(benchmark=plugin.name, kernel=kernel_version, workers=list(workers), build_type=build_type,
                diagnostic=diagnostic, sources=sources, host_roots=host, cases=listed, refused=list(refused),
                no_case=list(no_case))
    if measure:
        plan["measure"] = dict(window=measure["window"], vcpus=list(measure["vcpus"]), emulator=measure["emulator"],
                               repeats=measure["repeats"], open_loop_rps=dict(measure["open_loop_rps"]))
        if "repeats_at" in measure:
            plan["measure"]["repeats_at"] = {str(c): n for c, n in measure["repeats_at"].items()}
        for key in OWN_LOAD_SETTINGS:
            if key in measure:
                plan["measure"][key] = measure[key]
        if "profile_points" in measure:
            plan["measure"]["profile_points"] = [dict(point) for point in measure["profile_points"]]
        if "profile_counters" in measure:
            plan["measure"]["profile_counters"] = measure["profile_counters"]
    return plan


# The load settings a plan records only where the run gives them (measure.settings(), load.settings()).
OWN_LOAD_SETTINGS = ("concurrencies", "open_loop_connections", "points", "client_timestamps")


def time_plan(plan, all_timeouts, total, build_seconds, image_seconds, measure_seconds=None):
    """The plan as text; `measure_seconds` {case: seconds} of the measured cases in a run that measures."""
    lines = [f"plan: {plan['benchmark']} on guest kernel {plan['kernel']}, owners {','.join(map(str, plan['workers']))}, "
             f"{len(plan['cases'])} cases, build type {plan['build_type']}"
             + (f", DIAGNOSTIC {plan['diagnostic']}" if plan["diagnostic"] else "")]
    if plan["diagnostic"]:
        lines.append(diagnostic_label(plan["diagnostic"]))
    width = max([len(c["name"]) for c in plan["cases"]] + [4])
    lines.append(f"  {'case':<{width}}  {'variant':<12} owners  kind    plugin s  case s  roots")
    for case, t in zip(plan["cases"], all_timeouts):
        owners = "-" if case["owners"] is None else str(case["owners"])
        lines.append(f"  {case['name']:<{width}}  {case['variant']:<12} {owners:<6}  {case['kind']:<6}  "
                     f"{t.plugin:>8}  {t.case:>6}  {len(case['roots'])}")
    lines += [f"  {refused_text(case)}" for case in plan["refused"]]
    lines += [f"  no case: {text}" for text in plan["no_case"]]
    lines.append(f"time plan per case: lease {LEASE_SECONDS} + boot <= {all_timeouts[0].boot if all_timeouts else 0} + guest "
                 f"(setup {GUEST_SETUP_SECONDS} + daemon {DAEMON_SECONDS} + plugin + cleanup {GUEST_CLEANUP_SECONDS} "
                 f"+ margin {AGENT_MARGIN_SECONDS}) + fetch {FETCH_SECONDS} + shutdown {SHUTDOWN_SECONDS} "
                 f"+ VM cleanup {VM_CLOSE_SECONDS} + release {RELEASE_SECONDS} s")
    lines.append(f"privileged phase: at most {total} s ({MATRIX_SECONDS} s of it for the lock, admission and summary); "
                 f"before it each Nix evaluation or build at most {build_seconds} s, each store image {image_seconds} s")
    lines.append(f"host roots: {len(plan['host_roots'])}")
    own = {}
    for case in plan["cases"]:
        for layer, record in case["build"]["layers"].items():
            if record["build_type"] != plan["build_type"]:
                own.setdefault((layer, record["build_type"], record["opt"], record["debug"], record["source"]),
                               []).append(case["variant"])
    for (layer, kind, opt, debug, source), variants in sorted(own.items(), key=lambda item: item[0][:2]):
        lines.append(f"  build: {layer} of {','.join(dict.fromkeys(variants))} is {kind or 'its own'} "
                     f"({opt}, debug info {'yes' if debug else 'no'}): {source}")
    if plan.get("measure"):
        measure = plan["measure"]
        lines.append(f"measure: window {measure['window']}; vCPUs 0-{len(measure['vcpus']) - 1} on host CPUs "
                     f"{','.join(map(str, measure['vcpus']))}, emulator on host CPU {measure['emulator']}")
        if measure["repeats"] != 1 or measure["open_loop_rps"] or "repeats_at" in measure or \
                any(key in measure for key in OWN_LOAD_SETTINGS):
            rates = ",".join(f"{name}={int(rate) if float(rate).is_integer() else rate}"
                             for name, rate in measure["open_loop_rps"].items())
            at = "; ".join(f"{n} at closed-loop concurrency {c}" for c, n in measure.get("repeats_at", {}).items())
            lines.append(f"  load: {measure['repeats']} measured windows per point"
                         + (f" ({at})" if at else "")
                         + (f", fixed open-loop rates {rates}" if rates else "")
                         + (f" at {measure['open_loop_connections']} connections in every case"
                            if "open_loop_connections" in measure else ""))
            if "concurrencies" in measure:
                lines.append(f"  load: closed-loop concurrencies {','.join(map(str, measure['concurrencies']))}")
            if measure.get("points") == load.FIXED:
                lines.append("  load: the fixed-rate points alone (no closed loop, no case-peak Poisson point)")
            if "client_timestamps" in measure:
                lines.append(f"  load: Xylem's latencies from {measure['client_timestamps']} timestamps, split into "
                             "network_server_us and host_stack_us (DIAGNOSTIC: never compared with other runs)")
        if "profile_points" in measure:
            points = ",".join(f"{point['workload']}:{point['point']}" for point in measure["profile_points"])
            lines.append(f"  PROFILE POINT{'S' if len(measure['profile_points']) > 1 else ''} {points}: each once "
                         f"more after each measured case's sweep with perf on its owners; its guests boot with a "
                         f"virtual PMU ({', '.join(PROFILE_KERNEL_PARAMS)})")
        if "profile_counters" in measure:
            lines.append(f"  PROFILE COUNTERS {measure['profile_counters']}: front-end and data misses counted on "
                         "every owner CPU over each profile window's first half, then sampled per symbol (two "
                         "passes, no multiplexing)")
        for name, seconds in (measure_seconds or {}).items():
            lines.append(f"  {name} measures: measure {seconds} s (in its plugin s)")
    return "\n".join(lines)
