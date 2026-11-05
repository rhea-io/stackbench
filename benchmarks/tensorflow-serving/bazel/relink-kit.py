"""Assemble the TensorFlow Serving relink kit from Bazel's action graph.

Usage: relink-kit.py EXECROOT LINK_AQUERY COMPILE_AQUERY BAZEL_ENV KIT RECORD

LINK_AQUERY is `bazel aquery --output=jsonproto --include_param_files` of the
binary's CppLink action, COMPILE_AQUERY the same for the C++ compile actions
of a source that includes gRPC, abseil and protobuf headers (Bazel compiles it
once PIC and once not; both must agree on the ABI flags). BAZEL_ENV is the
NUL-separated environment Bazel ran with. KIT receives:

  root/<exec path>   copies of every input the link command reads (objects,
                     archives, linker scripts, the linkstamp object); the
                     toolchain's own inputs and the inlined params file are
                     left out
  share/link-head    NUL-separated link arguments before the recorded inputs,
                     without "-o OUTPUT"
  share/link-tail    NUL-separated link arguments from the first recorded input
  share/link-cc      the linker driver Bazel ran
  cxxflags           one compiler flag per line
  include/           gRPC, abseil and protobuf headers

RECORD receives the environment the actions ran in, as Bazel's build had it
(its PATH names Bazel and every build tool, so it is kept apart from KIT):

  link-env           NUL-separated NAME=VALUE environment of the link action
  compile-env        the same for the compile actions
"""
import json
import os
import re
import shutil
import sys


class Graph:
    def __init__(self, path):
        with open(path) as f:
            data = json.load(f)
        self.fragments = {f["id"]: f for f in data.get("pathFragments", [])}
        self.artifacts = {a["id"]: a["pathFragmentId"] for a in data.get("artifacts", [])}
        self.depsets = {d["id"]: d for d in data.get("depSetOfFiles", [])}
        self.actions = data.get("actions", [])

    def path(self, fragment):
        parts = []
        while fragment:
            node = self.fragments[fragment]
            parts.append(node["label"])
            fragment = node.get("parentId", 0)
        return "/".join(reversed(parts))

    def inputs(self, action):
        seen, paths, stack = set(), [], list(action.get("inputDepSetIds", []))
        while stack:
            key = stack.pop()
            if key in seen:
                continue
            seen.add(key)
            node = self.depsets[key]
            paths.extend(self.path(self.artifacts[a]) for a in node.get("directArtifactIds", []))
            stack.extend(node.get("transitiveDepSetIds", []))
        return sorted(set(paths))

    def argv(self, action):
        params = {p["execPath"]: p["arguments"] for p in action.get("paramFiles", [])}
        argv = []
        for arg in action["arguments"]:
            if arg.startswith("@") and arg[1:] in params:
                argv.extend(params[arg[1:]])
            elif arg.startswith("@"):
                raise SystemExit(f"relink-kit: params file {arg} missing from aquery output")
            else:
                argv.append(arg)
        return argv

    def env(self, action, inherited):
        env = dict(inherited)
        env.update((v["key"], v["value"]) for v in action.get("environmentVariables", []))
        return env

    def single(self, mnemonic):
        found = [a for a in self.actions if a["mnemonic"] == mnemonic]
        if len(found) != 1:
            raise SystemExit(f"relink-kit: expected one {mnemonic} action, found {len(found)}")
        return found[0]


def write_args(path, args):
    with open(path, "wb") as f:
        for arg in args:
            f.write(arg.encode() + b"\0")


# nixpkgs' Bazel (enableNixHacks) does not clear the environment of the
# processes it spawns: an action runs with Bazel's own environment, overlaid by
# the variables aquery records for it. Of the inherited variables, these are
# the ones the Nix compiler and linker wrappers (NIX_*), clang and ld read. The
# rest (the derivation's attributes and phases, CC/AR names for build systems,
# Python and Perl paths) reach no tool of the link or compile; the temporary
# directory is the caller's.
TOOLCHAIN_ENV = re.compile(
    r"NIX_\w*|PATH|SOURCE_DATE_EPOCH|ZERO_AR_DATE|LANG|LC_\w+"
    r"|CPATH|C_INCLUDE_PATH|CPLUS_INCLUDE_PATH|OBJC_INCLUDE_PATH"
    r"|LIBRARY_PATH|COMPILER_PATH|GCC_EXEC_PREFIX|LD_LIBRARY_PATH|LD_RUN_PATH"
)


def read_env(path):
    with open(path, "rb") as f:
        entries = [e.decode() for e in f.read().split(b"\0") if e]
    env = dict(e.split("=", 1) for e in entries if "=" in e)
    return {k: v for k, v in env.items() if TOOLCHAIN_ENV.fullmatch(k)}


def write_env(path, env):
    write_args(path, [f"{k}={v}" for k, v in sorted(env.items())])
    for key in sorted(env):
        print(f"relink-kit: {os.path.basename(path)}: {key}={env[key][:160]}")


def referenced(inputs, argv):
    """The inputs the command line names, alone or as an option's value."""
    names = set(inputs)
    found = set()
    for arg in argv:
        if arg in names:
            found.add(arg)
            continue
        for token in arg.replace("=", ",").split(","):
            if token in names:
                found.add(token)
    return sorted(found)


def copy_inputs(execroot, inputs, root):
    for rel in inputs:
        src = os.path.join(execroot, rel)
        if not os.path.lexists(src):
            raise SystemExit(f"relink-kit: link input {rel} is missing from the execroot")
        dst = os.path.join(root, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.isdir(src):
            shutil.copytree(src, dst, symlinks=False)
        else:
            shutil.copy(src, dst)


def link_kit(execroot, graph, inherited, kit, record):
    action = graph.single("CppLink")
    argv = graph.argv(action)
    inputs = graph.inputs(action)
    build_top = os.path.realpath(os.path.join(execroot, "..", ".."))
    for arg in argv:
        if build_top in arg or "/execroot/" in arg:
            raise SystemExit(f"relink-kit: link argument refers into the Bazel tree: {arg}")

    cc, args = argv[0], argv[1:]
    out = args.index("-o")
    del args[out:out + 2]

    # PRE arguments go right before the first recorded input, including the
    # archive-grouping options that open it.
    names = set(inputs)
    first = next(i for i, a in enumerate(args) if a in names)
    while first > 0 and args[first - 1] in ("-Wl,--start-lib", "-Wl,-whole-archive", "-Wl,--whole-archive"):
        first -= 1

    copy_inputs(execroot, referenced(inputs, args), os.path.join(kit, "root"))
    share = os.path.join(kit, "share")
    os.makedirs(share, exist_ok=True)
    write_args(os.path.join(share, "link-head"), args[:first])
    write_args(os.path.join(share, "link-tail"), args[first:])
    with open(os.path.join(share, "link-cc"), "w") as f:
        f.write(cc + "\n")
    write_env(os.path.join(record, "link-env"), graph.env(action, inherited))
    return cc


# Bazel's reproducibility defines; they redefine builtins and affect no ABI.
REDACTED = ("-D__DATE__=", "-D__TIMESTAMP__=", "-D__TIME__=")


def abi_flags(argv):
    flags, i = [], 1
    while i < len(argv):
        arg = argv[i]
        if arg in ("-D", "-U"):
            flags.append(arg + argv[i + 1])
            i += 2
            continue
        if arg.startswith(("-D", "-U", "-std=", "-m")) or arg in ("-fno-exceptions", "-fno-rtti"):
            flags.append(arg)
        i += 1
    return [f for f in flags if not f.startswith(REDACTED)]


def compile_flags(graph, inherited, kit, record):
    actions = [a for a in graph.actions if a["mnemonic"] == "CppCompile"]
    if not actions:
        raise SystemExit("relink-kit: no CppCompile action in the compile aquery")
    argvs = [graph.argv(a) for a in actions]
    envs = [graph.env(a, inherited) for a in actions]
    flags = abi_flags(argvs[0])
    for argv, env in zip(argvs[1:], envs[1:]):
        if abi_flags(argv) != flags or argv[0] != argvs[0][0]:
            raise SystemExit("relink-kit: the compile actions disagree on compiler or ABI flags")
        if env != envs[0]:
            raise SystemExit("relink-kit: the compile actions disagree on their environment")
    if "-D_GLIBCXX_USE_CXX11_ABI=0" not in flags:
        raise SystemExit("relink-kit: the compile action lacks -D_GLIBCXX_USE_CXX11_ABI=0")
    with open(os.path.join(kit, "cxxflags"), "w") as f:
        for flag in flags:
            f.write(flag + "\n")
    write_env(os.path.join(record, "compile-env"), envs[0])
    return argvs[0][0]


def copy_headers(execroot, kit):
    include = os.path.join(kit, "include")
    trees = [
        ("external/com_github_grpc_grpc/include/grpc", "grpc"),
        ("external/com_github_grpc_grpc/include/grpcpp", "grpcpp"),
        ("external/com_google_absl/absl", "absl"),
        ("external/com_google_protobuf/src/google", "google"),
    ]
    for src, dst in trees:
        src = os.path.join(execroot, src)
        if not os.path.isdir(src):
            raise SystemExit(f"relink-kit: missing header tree {src}")
        for dirpath, _, files in os.walk(src, followlinks=True):
            for name in files:
                if name.endswith((".h", ".inc")):
                    rel = os.path.relpath(os.path.join(dirpath, name), src)
                    target = os.path.join(include, dst, rel)
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    shutil.copy(os.path.join(dirpath, name), target)


def main(execroot, link_aquery, compile_aquery, bazel_env, kit, record):
    inherited = read_env(bazel_env)
    os.makedirs(record, exist_ok=True)
    link_cc = link_kit(execroot, Graph(link_aquery), inherited, kit, record)
    compile_cc = compile_flags(Graph(compile_aquery), inherited, kit, record)
    if os.path.realpath(link_cc) != os.path.realpath(compile_cc):
        raise SystemExit(f"relink-kit: link driver {link_cc} differs from compiler {compile_cc}")
    copy_headers(execroot, kit)


if __name__ == "__main__":
    main(*sys.argv[1:])
