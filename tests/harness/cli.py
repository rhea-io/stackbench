"""Command line of tests/run.py."""
import argparse
import os
from pathlib import Path
import sys

from . import bare, boot, matrix, plan as planning
from .plugin import PROFILE_COUNTERS
from .privilege import invoking_user, load_manifest
from .process import Cancelled, Failure, cancellation, require
import stacks

ROOT = Path(__file__).resolve().parents[2]
# Manifest kinds the privileged phase executes, and nothing else.
EXECUTORS = {"boot": boot.execute, matrix.KIND: matrix.execute}


def positive(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def parser(root=ROOT):
    parser = argparse.ArgumentParser(prog="tests/run.py", description="Stackbench live test framework.")
    parser.add_argument("--execute-manifest", type=Path, help=argparse.SUPPRESS)
    group = parser.add_argument_group("matrix", "run.py --benchmark B (--all | --backend V ...) --workers 1,2 ...")
    group.add_argument("--benchmark", metavar="B", help="plugin: tests/benchmarks/<name>/ or the framework's smoke")
    selection = group.add_mutually_exclusive_group()
    selection.add_argument("--all", action="store_true", help="every variant of the benchmark")
    selection.add_argument("--backend", action="append", metavar="VARIANT", help="a variant (repeatable, or a,b)")
    group.add_argument("--workers", default="1,2", metavar="N,N", help="owner counts (default 1,2)")
    group.add_argument("--kernel", dest="matrix_kernel", metavar="K", help="entry of tests.kernels (default: tests.defaultKernel)")
    group.add_argument("--build-type", choices=planning.BUILD_TYPES,
                       help="the build type of every layer the run builds: release (-O3, no debug info) or "
                            "relwithdebinfo (-O2 with debug info); default release, relwithdebinfo with --flamegraphs")
    group.add_argument("--diagnostic", choices=tuple(n for n, d in stacks.DIAGNOSTICS.items() if "timestamps" not in d),
                       metavar="NAME", help="a labelled diagnostic run, never a baseline: "
                       + "; ".join(f"{name}: {d['what']}" for name, d in stacks.DIAGNOSTICS.items()
                                   if "timestamps" not in d))
    group.add_argument("--flamegraphs", action="store_true",
                       help="ask the plugin for flamegraphs (of a relwithdebinfo build)")
    group.add_argument("--measure", action="store_true",
                       help="measure the cases the plugin measures, in guests pinned to host CPUs")
    group.add_argument("--measure-window", metavar="ID", help="with --measure (required): the lab's LAB BUSY window")
    group.add_argument("--measure-cpus", metavar="LIST",
                       help="with --measure: host CPUs of vCPUs 0-16, comma-separated (default 2,4,...,34)")
    group.add_argument("--emulator-cpu", metavar="N",
                       help="with --measure: host CPU of QEMU's other threads (default 36)")
    group.add_argument("--measure-repeats", metavar="N",
                       help="with --measure: measured windows of each load point, after one warmup (default 1)")
    group.add_argument("--measure-repeats-at", metavar="CONCURRENCY=N,...",
                       help="with --measure: N measured windows of the closed-loop points at CONCURRENCY instead")
    group.add_argument("--measure-open-loop-rps", metavar="W=RPS,...",
                       help="with --measure: per load workload W, a Poisson point at RPS after the sweep's own")
    group.add_argument("--measure-concurrency", metavar="C,...",
                       help="with --measure: the closed-loop concurrencies of the sweep instead of its own (1,8,32,128)")
    group.add_argument("--measure-open-loop-connections", metavar="N",
                       help="with --measure-open-loop-rps: N connections at every fixed rate, in every case, "
                            "instead of each case's Little's-law sizing")
    group.add_argument("--measure-points", choices=("fixed",),
                       help="with --measure-open-loop-rps and --measure-open-loop-connections: run the fixed-rate "
                            "points alone (no closed loop, no case-peak Poisson point)")
    group.add_argument("--measure-client-timestamps", choices=tuple(stacks.TIMESTAMP_DIAGNOSTICS),
                       help="with --measure: a labelled diagnostic run whose Xylem takes every latency from the "
                            "client NIC's (hardware) or kernel's timestamps and splits it into network_server_us "
                            "and host_stack_us; never compared with other runs")
    group.add_argument("--profile-point", metavar="W:POINT[,W:POINT...]",
                       help="with --measure: after each measured case's sweep, run load workload W's POINT (fixed: "
                            "its --measure-open-loop-rps point; closed-loop-C: its closed loop at concurrency C, "
                            "also with --measure-points fixed) once more as a labelled extra window with perf on "
                            "the stack's owner 0 CPU, or the owner its plugin chooses (call graphs), and every owner CPU "
                            "(instructions, cycles), "
                            "each point in order; its guests boot with a virtual PMU")
    group.add_argument("--profile-counters", choices=PROFILE_COUNTERS,
                       help="with --profile-point: misses, in two passes of each profile window, none "
                            "multiplexed: perf stat also counts the front end's (L1-icache-load-misses, "
                            "iTLB-load-misses, branch-misses) and the data side's misses (L1-dcache-load-misses, "
                            "LLC-load-misses or, where the guest's PMU lacks it, mem_load_retired.l3_miss, named so) "
                            "on every owner CPU over the window's first half (around the cycles record), then a perf "
                            "record samples them per symbol on every owner CPU; an interval not counted all of "
                            "the time, or an event the guest cannot count, fails the case")
    group.add_argument("--launcher", action="store_true",
                       help="start each case's server as its launcher's output says (launch.<benchmark>.<stack>, "
                            "tests/launch) instead of from the plugin's server(): a quick check that the cell "
                            "starts, answers the plugin's client phase and stops, nothing else")
    group.add_argument("--plan", action="store_true", help="print the plan and the time plan, run nothing")
    group.add_argument("--json", action="store_true", help="with --plan: the plan as JSON")
    group.add_argument("--pf", metavar="PF", help="the SR-IOV PF (interface name or PCI address) whose VFs the cases lease")
    group.add_argument("--site", type=Path, metavar="FILE",
                       help="run on a bare-metal site instead of VMs: its JSON (tests/harness/bare.py)")
    group.add_argument("--state", dest="matrix_state", metavar="DIR", type=Path, default=root / ".cache/stackbench-tests",
                       help="state directory: run manifests, store images, hugetlbfs mounts")
    group.add_argument("--out", dest="matrix_out", metavar="DIR", type=Path, help="results directory (new or empty)")
    group.add_argument("--timeout", dest="matrix_timeout", metavar="S", type=positive,
                       help="the whole privileged phase (default: derived from the cases' budgets)")
    group.add_argument("--boot-timeout", dest="matrix_boot_timeout", metavar="S", type=positive, default=300,
                       help="per case, until the guest agent answers")
    group.add_argument("--build-timeout", dest="matrix_build_timeout", metavar="S", type=positive, default=7200,
                       help="each Nix evaluation or build")
    group.add_argument("--image-timeout", dest="matrix_image_timeout", metavar="S", type=positive, default=1800,
                       help="each store image")
    group.add_argument("--build-cores", dest="matrix_build_cores", metavar="N", type=positive, default=min(16, os.cpu_count() or 1))
    commands = parser.add_subparsers(dest="command")
    boot_parser = commands.add_parser("boot", help="boot the guest, load and unload Caladan's modules, report")
    boot_parser.add_argument("--kernel", help="entry of tests.kernels (default: tests.defaultKernel)")
    boot_parser.add_argument("--out", type=Path, required=True, help="results directory (new or empty)")
    boot_parser.add_argument("--state", type=Path, default=root / ".cache/stackbench-tests",
                             help="state directory: run manifests, store images, hugetlbfs mounts")
    boot_parser.add_argument("--timeout", type=positive, default=900, help="whole privileged phase")
    boot_parser.add_argument("--boot-timeout", type=positive, default=300, help="until the guest agent answers")
    boot_parser.add_argument("--phase-timeout", type=positive, default=120, help="the guest's module phase")
    boot_parser.add_argument("--build-timeout", type=positive, default=7200, help="each Nix evaluation or build")
    boot_parser.add_argument("--image-timeout", type=positive, default=1800, help="building the store image")
    boot_parser.add_argument("--build-cores", type=positive, default=min(16, os.cpu_count() or 1))
    return parser


def matrix_args(args):
    """The matrix's arguments under their own names (the boot subcommand shares some)."""
    return argparse.Namespace(benchmark=args.benchmark, all=args.all, backend=args.backend, workers=args.workers,
                              kernel=args.matrix_kernel, build_type=args.build_type, diagnostic=args.diagnostic,
                              flamegraphs=args.flamegraphs,
                              measure=args.measure,
                              measure_window=args.measure_window, measure_cpus=args.measure_cpus,
                              emulator_cpu=args.emulator_cpu, measure_repeats=args.measure_repeats,
                              measure_open_loop_rps=args.measure_open_loop_rps,
                              measure_repeats_at=args.measure_repeats_at,
                              measure_concurrency=args.measure_concurrency,
                              measure_open_loop_connections=args.measure_open_loop_connections,
                              measure_points=args.measure_points,
                              measure_client_timestamps=args.measure_client_timestamps, profile_point=args.profile_point,
                              profile_counters=args.profile_counters,
                              launcher=args.launcher, plan=args.plan, json=args.json,
                              pf=args.pf, site=args.site, state=args.matrix_state, out=args.matrix_out, timeout=args.matrix_timeout,
                              boot_timeout=args.matrix_boot_timeout, build_timeout=args.matrix_build_timeout,
                              image_timeout=args.matrix_image_timeout, build_cores=args.matrix_build_cores)


def execute_manifest(path):
    require(os.geteuid() == 0, "--execute-manifest is the privileged phase; it runs only under sudo")
    uid, gid = invoking_user()
    manifest = load_manifest(path, EXECUTORS, uid)
    with cancellation(manifest["timeout"]):
        return EXECUTORS[manifest["kind"]](manifest, uid, gid)


def main(argv=None, root=ROOT):
    args = parser(root).parse_args(argv)
    try:
        if args.execute_manifest:
            return execute_manifest(args.execute_manifest)
        if args.command == "boot":
            with cancellation():
                return boot.prepare(args, root)
        if args.benchmark and args.site:
            require(not args.launcher, "--launcher runs in a guest, not on a --site")
            with cancellation():
                return bare.prepare(matrix_args(args), root)
        if args.benchmark:
            with cancellation():
                return matrix.prepare(matrix_args(args), root)
        parser(root).print_usage(sys.stderr)
        return 2
    except (Failure, OSError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    except Cancelled as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
