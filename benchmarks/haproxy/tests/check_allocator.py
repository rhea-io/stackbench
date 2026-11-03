#!/usr/bin/env python3
"""Build check: HAProxy keeps the C library's allocator on managed workers.

    check_allocator.py <haproxy> <object>... [--private-seastar <seastar package>]

HAProxy's objects call malloc/free, never Seastar's private allocator; the
binary neither defines nor exports an allocator, binds malloc, calloc and free
to glibc, and links the executor's libc wrappers (--wrap). With
--private-seastar, the selected libseastar.so exports only its renamed
allocator, which the adapter references, and is the one the binary loads.
Static inspection only, nothing is run.
"""
from pathlib import Path
import re
import subprocess
import sys

args = sys.argv[1:]
private = None
if "--private-seastar" in args:
    at = args.index("--private-seastar")
    private = Path(args[at + 1])
    del args[at:at + 2]
binary, objects = args[0], args[1:]
if not objects:
    sys.exit(__doc__)


def symbols(*argv):
    return subprocess.check_output(["nm", *argv], text=True).splitlines()


def names(lines):
    return {line.split()[-1].split("@")[0] for line in lines if line.split()}


allocators = {"malloc", "free", "calloc", "realloc", "aligned_alloc", "posix_memalign"}
used = set()
for obj in objects:
    undefined = names(symbols("-u", obj))
    assert not any(name.startswith("sb_seastar_") for name in undefined), obj + " uses the private allocator"
    used |= undefined
assert "free" in used and ("malloc" in used or "calloc" in used), "HAProxy's objects never allocate"

defined = names(symbols("-g", "--defined-only", binary))
assert not allocators.intersection(defined), "the binary interposes the C library's allocator"
for name in ("__wrap_malloc", "__wrap_free"):
    assert name in defined, "the executor's libc wrappers are not linked (%s)" % name
undefined = {line.split()[-1] for line in symbols("-u", binary) if line.split()}
for name in ("malloc", "free", "calloc"):
    assert any(symbol.startswith(name + "@GLIBC_") for symbol in undefined), name + " is not glibc's"

if private:
    native = private / "lib/libseastar.so"
    exported = names(symbols("-D", "--defined-only", str(native)))
    assert {"sb_seastar_malloc", "sb_seastar_free"}.issubset(exported), "private allocator pair missing"
    assert not allocators.intersection(exported), "Seastar interposes the C library's allocator"
    assert any(name.startswith("sb_seastar_") for name in undefined), "the adapter omits the private allocator"
    dynamic = subprocess.check_output(["readelf", "--dynamic", "--wide", binary], text=True)
    assert re.search(r"\(NEEDED\).*\[libseastar\.so\]", dynamic), "Seastar is not linked"
    search = re.findall(r"\((?:RPATH|RUNPATH)\).*\[([^]]+)\]", dynamic)
    linked = next((Path(directory) / native.name for paths in search for directory in paths.split(":")
                   if (Path(directory) / native.name).is_file()), None)
    assert linked and linked.resolve() == native.resolve(), "the binary loads another Seastar"
    dynamic = subprocess.check_output(["readelf", "--dyn-syms", "--wide", binary], text=True)
    for line in dynamic.splitlines():
        if line.split() and line.split()[-1].split("@")[0] in allocators:
            assert " UND " in line, "the binary exports an allocator"
print("PASS HAProxy objects (%d) and binary keep glibc malloc/free behind the executor's wrappers%s"
      % (len(objects), " and Seastar's allocator stays private" if private else ""))
