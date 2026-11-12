"""Check a build's compile commands against the optimisation and debug-info flags its
build record names; exit 1 naming every compile that differs.

check-compile-commands.py --opt=-O3 --debug no [--exclude REGEX] compile_commands.json...

--opt takes its value after "=": argparse reads a separate "-O3" as an option of its own.

Each compile's optimisation is its last -O option and its debug info its last -g option
(-g0 none); the compiler wrapper's NIX_CFLAGS_COMPILE, which comes before the command's
own options, counts too. A compile without an -O option of its own is an error: the wrapper's
fortify hardening would supply -O2. Assembly sources are left out. Standard library only.
"""
import argparse
import json
import os
import re
import shlex
import sys

ASSEMBLY = (".s", ".S", ".asm", ".nasm")
OPT = r"-O([0-3sgz]|fast)?"


def options(entry):
    if "arguments" in entry:
        return list(entry["arguments"])
    return shlex.split(entry["command"])


def effective(tokens, before):
    opt = next((t for t in reversed(tokens) if re.fullmatch(OPT, t)), None)
    debug = None
    for token in before + tokens:
        if re.fullmatch(r"-g(gdb[1-3]?|dwarf(-[2-5])?|[1-3]|line-tables-only)?", token):
            debug = True
        elif token == "-g0":
            debug = False
    return opt, bool(debug)


def level(value):
    if not re.fullmatch(OPT, value):
        raise argparse.ArgumentTypeError(f"{value!r} is no C compiler optimisation option (-O0..3, s, g, z, fast)")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--opt", type=level, required=True)
    parser.add_argument("--debug", choices=("yes", "no"), required=True)
    parser.add_argument("--exclude", action="append", default=[], help="sources (regex) left out")
    parser.add_argument("files", nargs="+")
    args = parser.parse_args(argv)
    want = (args.opt, args.debug == "yes")
    before = shlex.split(os.environ.get("NIX_CFLAGS_COMPILE", ""))
    checked, skipped, wrong = 0, 0, []
    for path in args.files:
        with open(path) as f:
            entries = json.load(f)
        for entry in entries:
            source = entry["file"]
            if source.endswith(ASSEMBLY) or any(re.search(e, source) for e in args.exclude):
                skipped += 1
                continue
            got = effective(options(entry), before)
            checked += 1
            if got[0] is None:
                wrong.append(f"{source}: no -O option (the wrapper's fortify -O2 would apply)")
            elif got != want:
                wrong.append(f"{source}: {got[0]}, debug info {'yes' if got[1] else 'no'}")
    if not checked:
        wrong.append("no compile commands to check")
    if wrong:
        print(f"build flags: expected {args.opt}, debug info {args.debug}; {len(wrong)} of {checked} compiles differ:",
              file=sys.stderr)
        for line in wrong[:50]:
            print(f"  {line}", file=sys.stderr)
        return 1
    print(f"build flags: {checked} compiles at {args.opt}, debug info {args.debug} ({skipped} left out)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
