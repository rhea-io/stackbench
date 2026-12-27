"""Which compiler built each C and C++ part of the programs: compiler_gate.py ROOTS.json, no build needed.

ROOTS.json: { "sets": { "gcc" | "clang": { "<label>": "<program's .drv>" } }, "nixpkgs": ["<name>" | "<.drv>", ...] }

The walk goes from a program's .drv to its inputs. A derivation compiled through the wrapper with the
build rule's hook (deps/libs/native) is ours: every compiler wrapper it takes must be the set's. One compiled
through another wrapper is nixpkgs' and must be listed by name, without its version, or by its .drv if one
of ours has that name, and compiled by GCC in either set, as nixpkgs does; the walk ends there.

Not seen, as only .drv files are read: what is inside a listed nixpkgs package, such as an object of GCC's in
one of its archives; code compiled at run time; a compiler that a build finds other than by its inputs.
"""
import functools
import json
import re
import sys

HOOK = "-no-hardening-cc-hook.sh"
INPUT = re.compile(r'\("(/nix/store/[^"]+\.drv)",\[([^\]]*)\]')
OUTPUT = re.compile(r'\("out","([^"]*)"')
FIXED = re.compile(r'Derive\(\[\("out","[^"]*","[^"]+"')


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
        gate = json.load(file)
    errors, used, own = {}, set(), set()
    print(__doc__)
    for compiler, programs in gate["sets"].items():
        if not programs:
            raise SystemExit(f"compiler gate: the {compiler} set has no programs")
        ours = set()
        for label, root in programs.items():
            seen, todo = set(), [root]
            while todo:
                path = todo.pop()
                if path in seen or kind(path) or is_stdenv(path) or read(path)[2]:
                    continue
                seen.add(path)
                taken = wrappers(path)
                if any(read(w)[1] for w in taken):
                    ours.add(path)
                    wrong = sorted(name(w) for w in taken if kind(w) != compiler)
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
    sys.exit(bool(errors))


main()
