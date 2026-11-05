"""Derive the relink kit's replay environment from the one Bazel's actions had.

Usage: replay-env.py TOOLCHAIN_GRAPH BINARY KIT RECORD SHARE

TOOLCHAIN_GRAPH is an exportReferencesGraph file of the compiler wrapper, so
it lists the toolchain's closure. BINARY is the output holding the Bazel-built
binary, KIT and RECORD the link and record outputs of relink-kit.py. SHARE
receives link-env and compile-env: RECORD's environments without what ties
them to Bazel's build, so the kit runs outside a Nix build and refers to
nothing but the toolchain and BINARY:

  - the purity filter of the compiler and linker wrappers (NIX_ENFORCE_PURITY)
    takes every path outside the store, the build directory (NIX_BUILD_TOP)
    and the temporary directory as impure: it fails the link of a caller's
    output and drops a caller's include directories;
  - the build's settings that no wrapper reads go;
  - PATH and the include and library search directories keep only the
    toolchain's entries. The others (Python, libtool, ...) come from the build
    tools of the derivation that ran Bazel, which the recorded commands do not
    use: the link names its libraries, which the toolchain provides, and the
    binary's run path names no other directory.

Any other variable, or a flag that names another store path, fails.
"""
import os
import re
import sys

# Read by the Nix compiler and linker wrappers or the tools they run.
KEEP = re.compile(
    r"NIX_CFLAGS_COMPILE|NIX_LDFLAGS|NIX_HARDENING_ENABLE|NIX_ENFORCE_NO_NATIVE|NIX_STORE"
    r"|NIX_(CC|BINTOOLS)_WRAPPER_TARGET_HOST_\w+"
    r"|PATH|PWD|SOURCE_DATE_EPOCH|ZERO_AR_DATE"
)
# NIX_ENFORCE_PURITY and NIX_BUILD_TOP are the purity filter and the sandbox
# directory it admits; the rest are build settings no wrapper reads.
DROP = re.compile(
    r"NIX_ENFORCE_PURITY|NIX_BUILD_TOP|NIX_BUILD_CORES|NIX_LOG_FD|NIX_SSL_CERT_FILE"
    r"|NIX_CC|NIX_BINTOOLS"
)
# Search-directory options: alone, followed by the directory, or joined to it.
SEARCH = ("-isystem", "-idirafter", "-I", "-L")

STORE_PATH = re.compile(r"/nix/store/[0-9a-z]{32}-[^/\s:=,]*")


def store_paths(text):
    return set(STORE_PATH.findall(text))


def read_args(path):
    with open(path, "rb") as f:
        return [e.decode() for e in f.read().split(b"\0") if e]


def trim_flags(name, value, allowed, dropped):
    words, kept, i = value.split(), [], 0
    while i < len(words):
        n = 2 if words[i] in SEARCH and i + 1 < len(words) else 1
        group, i = words[i:i + n], i + n
        foreign = store_paths(" ".join(group)) - allowed
        if not foreign:
            kept.extend(group)
        elif n == 2 or group[0].startswith(SEARCH):
            dropped.append(f"{name}: {' '.join(group)}")
        else:
            raise SystemExit(f"replay-env: {name} names {sorted(foreign)} in {group}")
    return " ".join(kept)


def trim(env, allowed):
    out, dropped = {}, []
    for key, value in env.items():
        if DROP.fullmatch(key):
            dropped.append(key)
        elif not KEEP.fullmatch(key):
            raise SystemExit(f"replay-env: unclassified variable {key}={value[:160]}")
        elif key == "PATH":
            entries = value.split(":")
            keep = [e for e in entries if store_paths(e) and store_paths(e) <= allowed]
            dropped.extend(f"PATH: {e}" for e in entries if e not in keep)
            out[key] = ":".join(keep)
        elif key in ("NIX_CFLAGS_COMPILE", "NIX_LDFLAGS"):
            out[key] = trim_flags(key, value, allowed, dropped)
        else:
            out[key] = value
    foreign = store_paths("\n".join(out.values())) - allowed
    if foreign:
        raise SystemExit(f"replay-env: the trimmed environment names {sorted(foreign)}")
    return out, dropped


def main(graph, binary, kit, record, share):
    with open(graph) as f:
        toolchain = {line.strip() for line in f if line.startswith("/nix/store/")}
    # The recorded link names its driver and linker by store path; they must be
    # the toolchain whose closure the environment is trimmed to.
    command = read_args(os.path.join(kit, "share", "link-head"))
    with open(os.path.join(kit, "share", "link-cc")) as f:
        command.append(f.read().strip())
    foreign = store_paths("\n".join(command)) - toolchain
    if foreign:
        raise SystemExit(f"replay-env: the recorded link uses {sorted(foreign)} outside the toolchain")

    allowed = toolchain | {binary}
    os.makedirs(share, exist_ok=True)
    for name in ("link-env", "compile-env"):
        env = dict(e.split("=", 1) for e in read_args(os.path.join(record, name)))
        out, dropped = trim(env, allowed)
        with open(os.path.join(share, name), "wb") as f:
            for key in sorted(out):
                f.write(f"{key}={out[key]}".encode() + b"\0")
        for entry in dropped:
            print(f"replay-env: {name}: dropped {entry}")
        for key in sorted(out):
            print(f"replay-env: {name}: {key}={out[key]}")


if __name__ == "__main__":
    main(*sys.argv[1:])
