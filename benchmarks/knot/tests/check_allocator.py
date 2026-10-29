#!/usr/bin/env python3
"""Check that native Knot code keeps libc allocation, including private Seastar builds."""
from pathlib import Path
import re
import subprocess
import sys

binary, engine, core = sys.argv[1:4]
private = "--private-seastar" in sys.argv[4:]


def symbols(*args):
    return subprocess.check_output(["nm", *args], text=True).splitlines()


allocators = {"malloc", "free", "calloc", "realloc", "aligned_alloc", "posix_memalign"}
for artifact in (engine, core):
    names = {line.split()[-1].split("@")[0] for line in symbols("-u", artifact) if line.split()}
    assert not any(name.startswith("sb_seastar_") for name in names), artifact
    assert "free" in names and ("malloc" in names or "calloc" in names), artifact
# F-Stack keeps FreeBSD's different allocator ABI local to its archive. Local
# symbols cannot interpose Knot/libc calls; check externally visible definitions.
global_names = {line.split()[-1].split("@")[0]
                for line in symbols("-g", "--defined-only", binary) if line.split()}
assert not allocators.intersection(global_names), "binary interposes native libc allocation"
undefined = {line.split()[-1] for line in symbols("-u", binary) if line.split()}
for name in ("malloc", "free", "calloc"):
    assert any(symbol.startswith(name + "@GLIBC_") for symbol in undefined), name
if private:
    native = Path(sys.argv[sys.argv.index("--private-seastar") + 1]) / "lib/libseastar.so"
    exported = {line.split()[-1].split("@")[0]
                for line in symbols("-D", "--defined-only", str(native)) if line.split()}
    assert {"sb_seastar_malloc", "sb_seastar_free"}.issubset(exported), "private allocator pair missing"
    assert not allocators.intersection(exported), "Seastar DSO interposes native libc allocation"
    assert any(name.startswith("sb_seastar_") for name in undefined), "adapter omits private allocator references"
    # Resolve the selected DSO without loading it or initializing any backend.
    dynamic = subprocess.check_output(["readelf", "--dynamic", "--wide", binary], text=True)
    assert re.search(r"\(NEEDED\).*\[libseastar\.so\]", dynamic), "native Seastar DSO not linked"
    search = re.findall(r"\((?:RPATH|RUNPATH)\).*\[([^]]+)\]", dynamic)
    linked = next((Path(directory) / native.name for paths in search for directory in paths.split(":")
                   if (Path(directory) / native.name).is_file()), None)
    assert linked and linked.resolve() == native.resolve(), "linked Seastar DSO differs from selected native stack"
    dynamic = subprocess.check_output(["readelf", "--dyn-syms", "--wide", binary], text=True)
    for line in dynamic.splitlines():
        if line.split() and line.split()[-1].split("@")[0] in allocators:
            assert " UND " in line, "native allocator was exported by the executable"
print("PASS libc malloc/free binding" + (" and private Seastar allocation pair" if private else ""))
