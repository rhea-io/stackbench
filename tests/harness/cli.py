"""Command line of tests/run.py."""
import argparse
import os
from pathlib import Path
import sys

from . import boot
from .privilege import invoking_user, load_manifest
from .process import Cancelled, Failure, cancellation, require

ROOT = Path(__file__).resolve().parents[2]
# Manifest kinds the privileged phase executes, and nothing else.
EXECUTORS = {"boot": boot.execute}


def positive(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def parser(root=ROOT):
    parser = argparse.ArgumentParser(prog="tests/run.py", description="Stackbench live test framework.")
    parser.add_argument("--execute-manifest", type=Path, help=argparse.SUPPRESS)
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
        parser(root).print_usage(sys.stderr)
        return 2
    except (Failure, OSError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    except Cancelled as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
