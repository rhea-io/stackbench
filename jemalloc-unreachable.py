"""Identify Clang C definitions reduced to unreachable in the debug jemalloc."""

from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess
import sys

from elftools.elf.elffile import ELFFile


def definitions(text):
    """Map each definition in Clang's textual IR to whether its sole instruction is unreachable."""
    result = {}
    lines = iter(text.splitlines())
    for header in lines:
        if not header.startswith("define "):
            continue
        match = re.fullmatch(r"define [^@]*@([\w.$-]+)\(.*\).*\{", header)
        if not match or match[1] in result:
            raise ValueError(f"invalid or duplicate IR definition: {header}")
        code = []
        for raw in lines:
            line = raw.partition(";")[0].strip()
            if line == "}":
                break
            if not line or re.fullmatch(r"[\w.$-]+:", line):
                continue
            if re.match(r"(?:#dbg_|(?:tail )?call void @llvm\.dbg\.)(?:value|declare|assign|label)\(", line):
                continue
            code.append(line)
        else:
            raise ValueError(f"unterminated IR definition: {header}")
        if not code:
            raise ValueError(f"empty IR definition: {header}")
        result[match[1]] = len(code) == 1 and re.fullmatch(r"unreachable(?:, !dbg !\d+)?", code[0]) is not None
    return result


def function_sizes(path):
    sizes = defaultdict(list)
    with path.open("rb") as file:
        for symbol in ELFFile(file).get_section_by_name(".symtab").iter_symbols():
            if symbol["st_info"]["type"] == "STT_FUNC" and isinstance(symbol["st_shndx"], int):
                sizes[symbol.name].append(symbol["st_size"])
    return sizes


def evidence(lib):
    library = (lib / "libjemalloc.so.2").resolve(strict=True)
    archive = lib / "libjemalloc_pic.a"
    sources = [Path(s) for s in Path("ir-sources").read_text().split()]
    if not sources or any(source.suffix != ".c" for source in sources):
        raise ValueError("expected a nonempty list of C sources in ir-sources")
    cpp = [Path(s).name for s in Path("ir-cpp-members").read_text().split()]
    members = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
    objects = [source.with_suffix(".pic.o") for source in sources]
    if len(members) != len(set(members)) or [obj.name for obj in objects] + cpp != members:
        raise ValueError(f"missing, ambiguous or unexpected PIC members in {archive}")

    linked = function_sizes(library)
    counts = Counter()
    functions = {}
    for obj in objects:
        if obj.read_bytes() != subprocess.check_output(["ar", "p", archive, obj.name]):
            raise ValueError(f"{obj} differs from {archive}({obj.name})")
        symbols = function_sizes(obj)
        ir = definitions(obj.with_suffix(".ll").read_text())
        if ir.keys() != symbols.keys():
            raise ValueError(f"{obj}: IR and PIC definitions differ: {ir.keys() ^ symbols.keys()}")
        counts.update(ir.keys())
        for name, only in ir.items():
            if not only:
                continue
            sizes = symbols[name]
            if len(sizes) != 1 or not sizes[0] or linked.get(name) != sizes:
                raise ValueError(f"{name}: expected one matching size in {obj} {sizes} and {library} {linked.get(name)}")
            functions[name] = sizes[0]
    # Unrelated static functions may legitimately share a name across translation units.
    ambiguous = [name for name in functions if counts[name] != 1]
    if ambiguous:
        raise ValueError(f"ambiguous definitions in {archive}: {ambiguous}")
    return {"library": str(library), "functions": functions}


if __name__ == "__main__":
    print(json.dumps(evidence(Path(sys.argv[1])), sort_keys=True))
