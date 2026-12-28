"""Which compiler built each C and C++ part of the programs: compiler_gate.py ROOTS.json, no build needed.

ROOTS.json: { "sets": { "gcc" | "clang": { "<label>": "<program's .drv>" } }, "nixpkgs": ["<name>" | "<.drv>", ...] }

Both sets must contain exactly the public variants of the five table programs, in both build types.
For every derivation of ours, its name and the labels reaching it must agree between the two walks.

The walk goes from a program's .drv to its inputs. A derivation compiled through the wrapper with the
build rule's hook (deps/libs/native) is ours: every compiler wrapper it takes must be the set's. One compiled
through another wrapper is nixpkgs' and must be listed by name, without its version, or by its .drv if one
of ours has that name, and compiled by GCC in either set, as nixpkgs does; the walk ends there.

Not seen, as only .drv files are read: what is inside a listed nixpkgs package, such as an object of GCC's in
one of its archives; code compiled at run time; a compiler that a build finds other than by its inputs.
"""
from collections import Counter, defaultdict
import functools
import json
import re
import sys

HOOK = "-no-hardening-cc-hook.sh"
INPUT = re.compile(r'\("(/nix/store/[^"]+\.drv)",\[([^\]]*)\]')
OUTPUT = re.compile(r'\("out","([^"]*)"')
FIXED = re.compile(r'Derive\(\[\("out","[^"]*","[^"]+"')

# Independent of the flake's exports so losing a variant from both sets also fails.
FIXED_STACKS = "caladan demikernel fstack gvisor iip ix mtcp seastar tas".split()
COMMON = ["default", "linux", "stock", "ntcp", "vpp", *FIXED_STACKS, *(s + "-fixed" for s in FIXED_STACKS)]
EXTRA = {
    "masstree": ["lyco", "epoll_uring", "rdma", "ntcp-rx-poll-window"],
    "memcached": [],
    "h2o": ["lyco"],
    "knot": [],
    "spdk": ["lyco"],
}
LABELS = {f"{build}.{app}.{variant}" for build in ("release", "relwithdebinfo")
          for app, extra in EXTRA.items() for variant in COMMON + extra}


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SystemExit(f"compiler gate: duplicate key {key}")
        result[key] = value
    return result


def check_coverage(sets):
    if sets.keys() != {"gcc", "clang"}:
        raise SystemExit(f"compiler gate: expected gcc and clang, got {sorted(sets)}")
    for compiler, programs in sets.items():
        if programs.keys() != LABELS:
            raise SystemExit(f"compiler gate: {compiler} missing {sorted(LABELS - programs.keys())}, "
                             f"extra {sorted(programs.keys() - LABELS)}")
        roots = {}
        for label, path in programs.items():
            if label.endswith(".default"):
                linux = label.removesuffix("default") + "linux"
                if path != programs[linux]:
                    raise SystemExit(f"compiler gate: {compiler} {label} must alias {linux}")
            elif path in roots:
                raise SystemExit(f"compiler gate: {compiler} duplicate variant {label} and {roots[path]}: {path}")
            else:
                roots[path] = label


@functools.lru_cache(None)
def read(path):
    with open(path) as file:
        text = file.read()
    # GCC's "lib" output is its runtime libraries (libgcc_s, libstdc++), which Clang's programs take as well.
    inputs = [i for i, outputs in INPUT.findall(text) if not (outputs == '"lib"' and re.match(r"gcc-[0-9.]+$", name(i)))]
    return inputs, HOOK in text, bool(FIXED.match(text))


def name(path):
    return path[len("/nix/store/") + 33:-len(".drv")]


def kind(path):
    found = re.search(r"(gcc|clang)-wrapper-[0-9.]+$", name(path))
    return found and found.group(1)


def is_stdenv(path):
    return "stdenv-linux" in name(path)


@functools.lru_cache(None)
def hands_out(stdenv):
    """The compiler wrapper a stdenv gives its builds; stdenvNoCC's .drv names one, too, but gives none."""
    with open(stdenv) as file:
        given = re.search(r'\("defaultNativeBuildInputs","([^"]*)"\)', file.read()).group(1).split()
    found = []
    for path in filter(kind, read(stdenv)[0]):
        with open(path) as file:
            if OUTPUT.search(file.read()).group(1) in given:
                found.append(path)
    return found


@functools.lru_cache(None)
def wrappers(path):
    """The compiler wrappers among a derivation's inputs and its stdenv's."""
    inputs = read(path)[0]
    return {w for i in inputs for w in (hands_out(i) if is_stdenv(i) else [i]) if kind(w)}


def main():
    with open(sys.argv[1]) as file:
        gate = json.load(file, object_pairs_hook=unique_keys)
    check_coverage(gate["sets"])
    errors, used, own, walks = {}, set(), set(), {}
    print(__doc__)
    for compiler, programs in gate["sets"].items():
        ours = defaultdict(list)
        for label, root in programs.items():
            seen, todo = set(), [root]
            while todo:
                path = todo.pop()
                if path in seen or kind(path) or is_stdenv(path) or read(path)[2]:
                    continue
                seen.add(path)
                taken = wrappers(path)
                if any(read(w)[1] for w in taken):
                    ours[path].append(label)
                    wrong = sorted(name(w) + ("" if read(w)[1] else " (missing hook)")
                                   for w in taken if kind(w) != compiler or not read(w)[1])
                    if wrong:
                        errors.setdefault((compiler, path, f"compiled by {' '.join(wrong)}"), []).append(label)
                elif taken:
                    package = re.sub(r"-[0-9].*", "", name(path))
                    listed = path if path in gate["nixpkgs"] else package
                    used.add(listed)
                    if listed not in gate["nixpkgs"]:
                        errors.setdefault((compiler, path, "not by the build rule's compiler, nor listed as nixpkgs'"), []).append(label)
                    # rust-bindgen-hook takes Clang for its headers and compiles nothing.
                    other = sorted(name(w) for w in taken if kind(w) != "gcc")
                    if other and package != "rust-bindgen-hook":
                        errors.setdefault((compiler, path, f"nixpkgs' package, but compiled by {' '.join(other)}"), []).append(label)
                    continue
                todo += read(path)[0]
            if root not in ours:
                errors.setdefault((compiler, root, "program lacks the build rule's compiler wrapper"), []).append(label)
        # Include multiplicity and sharing. Several fixed and ordinary builds have the same name.
        walks[compiler] = Counter((name(p), tuple(sorted(labels))) for p, labels in ours.items())
        own |= {re.sub(r"-[0-9].*", "", name(p)) for p in ours}
        print(f"{compiler}: {len(programs)} programs, {len(ours)} derivations of ours")
        print("  programs:", *sorted(programs))
        print("  ours:", *sorted({name(p) for p in ours}))
    print("nixpkgs':", *sorted(used))
    for (compiler, path, why), labels in sorted(errors.items()):
        print(f"FAIL {compiler} set: {path}: {why}; in {len(labels)} programs, as {labels[0]}")
    for package in sorted(own.intersection(gate["nixpkgs"])):
        print(f"FAIL {package} is listed as nixpkgs' by name, but one of ours has that name")
        errors[package] = []
    for compiler, other in (("gcc", "clang"), ("clang", "gcc")):
        for (package, labels), count in sorted((walks[compiler] - walks[other]).items()):
            print(f"FAIL {compiler} traversal: {count} unmatched {package} in {len(labels)} programs:", *labels)
    sys.exit(bool(errors) or walks["gcc"] != walks["clang"])


if __name__ == "__main__":
    main()
