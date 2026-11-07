"""Unprivileged Nix evaluation and builds of this checkout's flake.

A plan names derivations as {"drv", "output", "path"} (tests/default.nix `describe`);
builds realise exactly `drv^output` and must produce `path`.
"""
import json
import re

from .process import require

NIX = ("nix", "--extra-experimental-features", "nix-command flakes")
STORE = "/nix/store"
ATTRIBUTE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_'-]*$")
STORE_PATH = re.compile(r"^/nix/store/[0-9a-z]{32}-[A-Za-z0-9+._?=-]+$")


def attribute(name):
    require(isinstance(name, str) and ATTRIBUTE.match(name), f"invalid attribute name {name!r}")
    return name


def store_path(path, what="store path"):
    require(isinstance(path, str) and STORE_PATH.match(path), f"{what} is not a store path: {path!r}")
    return path


def select_kernel(kernels, requested):
    """(name, version) of the requested entry of tests.kernels."""
    require(isinstance(kernels, dict) and kernels, "tests.kernels is not a non-empty attribute set")
    require(all(isinstance(k, str) and isinstance(v, str) for k, v in kernels.items()),
            "tests.kernels must map kernel names to versions")
    require(requested in kernels, f"unknown kernel {requested!r}; tests.kernels has {', '.join(sorted(kernels))}")
    return attribute(requested), kernels[requested]


def pick(name):
    """--apply expression selecting one attribute."""
    return f'x: x."{attribute(name)}"'


def eval_argv(flake, attr, apply=None):
    argv = [*NIX, "eval", "--json", f"{flake}#{attr}"]
    return argv + ["--apply", apply] if apply else argv


def validate_plan(plan):
    """{group: {name: {drv, output, path}}} with store paths everywhere."""
    require(isinstance(plan, dict) and plan, "empty plan")
    for group, roots in plan.items():
        require(isinstance(roots, dict) and roots, f"plan group {group!r} is empty")
        for name, entry in roots.items():
            require(isinstance(entry, dict) and set(entry) == {"drv", "output", "path"}, f"plan entry {group}.{name}")
            store_path(entry["drv"], f"{group}.{name} derivation")
            require(entry["drv"].endswith(".drv"), f"{group}.{name} is not a derivation")
            attribute(entry["output"])
            store_path(entry["path"], f"{group}.{name} output")
    return plan


def build_argv(plan, cores, max_jobs=4):
    installables = sorted({f"{e['drv']}^{e['output']}" for roots in plan.values() for e in roots.values()})
    return [*NIX, "build", "--no-link", "--json", "--cores", str(cores), "--max-jobs", str(max_jobs), *installables]


def check_build(plan, text):
    """Map each plan entry to its realised path; every output must be the planned one."""
    built = {}
    for item in json.loads(text):
        for output, path in item["outputs"].items():
            built[(item["drvPath"], output)] = path
    paths = {}
    for group, roots in plan.items():
        paths[group] = {}
        for name, entry in roots.items():
            path = built.get((entry["drv"], entry["output"]))
            require(path == entry["path"], f"{group}.{name}: built {path!r}, planned {entry['path']!r}")
            paths[group][name] = path
    return paths


def closure_argv(paths):
    return [*NIX, "path-info", "--recursive", *sorted(paths)]


def parse_closure(text, roots):
    paths = sorted(set(text.split()))
    for path in paths:
        store_path(path, "closure member")
    require(set(roots) <= set(paths), "closure lacks a root")
    return paths


class Nix:
    def __init__(self, commands, flake, cores, timeout):
        self.cmd, self.flake, self.cores, self.timeout = commands, flake, cores, timeout

    def eval(self, attr, apply=None):
        _, text = self.cmd.output(eval_argv(self.flake, attr, apply), "nix-eval", self.timeout)
        return json.loads(text)

    def build(self, plan):
        _, text = self.cmd.output(build_argv(validate_plan(plan), self.cores), "nix-build", self.timeout)
        return check_build(plan, text)

    def closure(self, roots):
        _, text = self.cmd.output(closure_argv(roots), "nix-closure", self.timeout)
        return parse_closure(text, roots)
