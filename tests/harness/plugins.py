"""Finding and loading plugins: tests/benchmarks/<name>/host.py, and the framework's tests/smoke/host.py."""
import importlib.util
from pathlib import Path

from .nix import attribute
from .plugin import HostPlugin, Variant
from .process import require
import stacks

TESTS = Path(__file__).resolve().parents[1]
SMOKE = "smoke"


def plugin_files(root=TESTS):
    files = {SMOKE: Path(root) / "smoke/host.py"}
    benchmarks = Path(root) / "benchmarks"
    if benchmarks.is_dir():
        files.update({p.parent.name: p for p in sorted(benchmarks.glob("*/host.py"))})
    return {name: path for name, path in files.items() if path.is_file()}


def validate(plugin, name):
    require(isinstance(plugin, HostPlugin), f"plugin {name}: PLUGIN is not a plugin.HostPlugin")
    require(plugin.name == name, f"plugin {name}: PLUGIN.name is {plugin.name!r}")
    require(isinstance(plugin.attribute, tuple) and plugin.attribute, f"plugin {name}: no flake attribute")
    for part in plugin.attribute:
        attribute(part)
    require(isinstance(plugin.guest_roots, tuple) and plugin.guest_roots, f"plugin {name}: no guest roots")
    for root in plugin.guest_roots:
        attribute(root)
    require(all(type(p) is int and 0 < p < 65536 for p in plugin.ports), f"plugin {name}: invalid ports")
    require(isinstance(plugin.requirements, tuple), f"plugin {name}: requirements are not a tuple")
    stacks.requirements(plugin.requirements)
    names = [v.name for v in plugin.variants]
    require(names and len(set(names)) == len(names), f"plugin {name}: empty or duplicate variants {names}")
    for variant in plugin.variants:
        require(isinstance(variant, Variant), f"plugin {name}: variant {variant!r} is not a plugin.Variant")
        attribute(variant.name)
        stacks.known(variant.stack)
        require(isinstance(variant.attribute, tuple) and variant.attribute, f"variant {variant.name}: no attribute")
        for part in variant.attribute:
            attribute(part)
        require(isinstance(variant.passthru, tuple), f"variant {variant.name}: passthru is not a tuple")
        for entry in variant.passthru:
            require(isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[1], tuple) and entry[1],
                    f"variant {variant.name}: passthru entry {entry!r} is not (name, attribute path)")
            for part in (entry[0], *entry[1]):
                attribute(part)
    return plugin


def load(name, root=TESTS):
    files = plugin_files(root)
    require(name in files, f"unknown benchmark {name!r}; benchmarks: {', '.join(sorted(files))}")
    path = files[name]
    spec = importlib.util.spec_from_file_location(f"stackbench_plugin_{name.replace('-', '_')}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return validate(getattr(module, "PLUGIN", None), name)
