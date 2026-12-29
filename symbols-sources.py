"""Check the twin's share/rhea/sources against the ELFs compared by text-identity.py.

symbols-sources.py TWIN TEXT-IDENTITY RUNTIME MOVES takes the store paths of the runtime closure
and the pairs of ordinary and shifted paths used to install headers (flake.nix, withSources).
"""
import collections
import os
from pathlib import Path
import re
import sys

from elftools.elf.elffile import ELFFile


def source_name(program, base, index):
    """Before DWARF 5 files count from 1 and directory 0 means the compilation directory."""
    old = program["version"] < 5
    files = program["file_entry"]
    if not 0 <= index - old < len(files):
        raise ValueError(f"invalid DWARF file index {index}")
    entry = files[index - old]
    directories = program["include_directory"]
    directory = b""
    if not os.path.isabs(entry.name) and not (old and entry.dir_index == 0):
        if not 0 <= entry.dir_index - old < len(directories):
            raise ValueError(f"invalid DWARF directory index {entry.dir_index}")
        directory = directories[entry.dir_index - old]
        if entry.dir_index == 0 and directory == base:
            directory = b""
    return os.path.normpath(os.path.join(base, directory, entry.name)).decode()


def last_lines(path, *, nasm=False):
    """The files that the line tables of the ELF <path> have lines of: {name: the last line}."""
    found, tables = collections.Counter(), {}
    with open(path, "rb") as file:
        dwarf = ELFFile(file).get_dwarf_info(relocate_dwarf_sections=False)
        for unit in dwarf.iter_CUs():
            top = unit.get_top_DIE().attributes
            if "DW_AT_stmt_list" not in top:
                continue
            if nasm and not ("DW_AT_producer" in top and top["DW_AT_producer"].value.startswith(b"NASM ")):
                continue
            program = dwarf.line_program_for_CU(unit)
            offset = top["DW_AT_stmt_list"].value
            if offset not in tables:
                # pyelftools caches all decoded rows. Keep just the maxima and apply each
                # unit's own compilation directory even when it shares a line program.
                last = tables[offset] = collections.Counter()
                entries = program.get_entries()
                for entry in entries:
                    if entry.state and not entry.state.end_sequence and entry.state.line > 0:
                        last[entry.state.file] = max(last[entry.state.file], entry.state.line)
                entries.clear()
            base = top["DW_AT_comp_dir"].value if "DW_AT_comp_dir" in top else b""
            for index, line in tables[offset].items():
                name = source_name(program, base, index)
                found[name] = max(found[name], line)
    return found


def nasm_aliases(names, directory):
    """Intel IPsec MB's NASM names files relative to lib but records lib/<ISA> as comp_dir."""
    root = Path(directory)
    for name in names:
        isa, folder, filename = Path(name).relative_to("/build/source/lib").parts
        source = root / folder / filename
        if source.suffix not in (".asm", ".inc") or not source.is_file():
            raise ValueError(f"{name}: expected a NASM input at {source}")
        alias = root / isa / folder / filename
        alias.parent.mkdir(exist_ok=True)
        alias.symlink_to(os.path.relpath(source, alias.parent))


def look_up(root, name):
    """The files that <name> is in the components below <root>: {component: file}."""
    below = name.removeprefix("/build/").lstrip("/")
    if ".." in Path(below).parts:
        raise ValueError(f"{name} escapes the component")
    return {path.name: path / below for path in root.iterdir() if (path / below).is_file()}


def compared(twin, identity, runtime):
    """The executable in this symlinkJoin and its stack, DPDK and loaded libraries."""
    packages = {Path(line) for line in Path(runtime).read_text().splitlines()}
    elves, programs = [], []
    for line in Path(identity).read_text().splitlines():
        if not line.startswith("same ") or line.startswith("same debug build of "):
            continue
        match = re.fullmatch(r"same (\S+) (/\S+) (/\S+) \.text=\S+.*", line)
        if not match:
            raise ValueError(f"malformed text-identity record: {line}")
        label, measured, path = match.groups()
        elf = Path(path).resolve(strict=True)
        # Check.pair compares direct inputs even when both paths resolve to the same ELF.
        direct = label.startswith(("bin/", "stack/", "dpdk/lib/"))
        if (path == measured and not direct) or not packages.intersection(elf.parents):
            raise ValueError(f"{path} is not a compared ELF of {twin}")
        if label.startswith("bin/"):
            if Path(label).parent != Path("bin") or (Path(twin) / label).resolve(strict=True) != elf:
                raise ValueError(f"{path} is not {twin}/{label}")
            programs.append(elf)
        elves.append(elf)
    if len(programs) != 1:
        raise ValueError(f"expected one compared program of {twin}, got {len(programs)}")
    return elves


def check_headers(root, moves):
    """A moved package's headers are available under the new name only, from the original tree."""
    pairs = (line.split() for line in Path(moves).read_text().splitlines())
    shifted = {Path(old): Path(new) for old, new in pairs}
    linked = collections.Counter()
    for link in root.glob("*/nix/store/*"):
        package = link.readlink()
        expected = shifted.get(package, package)
        if link.name != expected.name:
            raise ValueError(f"stale header path {link}, expected {expected.name}")
        linked[package] += 1
    for old, new in shifted.items():
        if old == new:
            raise ValueError(f"stale header path for moved package {old}")
        if (old / "include").is_dir() and linked[old] != 1:
            raise ValueError(f"expected one header path for {new} pointing to {old}")


def main(twin, identity, runtime, moves):
    root = Path(twin, "share/rhea/sources")
    found, missing, failures = collections.defaultdict(set), set(), set()
    check_headers(root, moves)
    for elf in compared(twin, identity, runtime):
        lines = last_lines(elf)
        if not lines:
            failures.add(f"{elf}: no source lines")
        for name, last in lines.items():
            files = look_up(root, name)
            texts = {path.read_bytes() for path in files.values()}
            if len(texts) > 1:
                failures.add(f"{name} in {elf}: another text in each of {' '.join(files)}")
            # rustc attributes some standard library macro lines to the file using the macro.
            rust_library = re.fullmatch(r"/rustc/[0-9a-f]{40}/library/.+\.rs", name)
            if any(not text.strip() or (not rust_library and last > len(text.splitlines())) for text in texts):
                failures.add(f"{name} in {elf}: line {last} is beyond the end of {' '.join(files)}'s")
            for component in files:
                found[component].add(name)
            if not files:
                missing.add(name)
                failures.add(f"{name} in {elf}: missing source")
    for component, names in sorted(found.items()):
        print(f"found {len(names)} {component}")
    print(f"missing {len(missing)}", *sorted(missing), sep="\n  ")
    print(*sorted(failures), sep="\n", file=sys.stderr)
    return bool(failures)


if __name__ == "__main__":
    try:
        if sys.argv[1] == "nasm":
            sys.exit(nasm_aliases(last_lines(sys.argv[2], nasm=True), sys.argv[3]))
        sys.exit(main(*sys.argv[1:]))
    except (ValueError, OSError) as error:
        sys.exit(str(error))
