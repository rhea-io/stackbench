"""How much of what a twin's line tables name (flake.nix, benchmarks-symbols) is in its share/rhea/sources.

symbols-sources.py TWIN TEXT-IDENTITY reads the files that have lines in the ELFs of text-identity.py's output, looks each
up as flake.nix (withSources) says, and prints the number found in each component and the name of each that is missing.
Exit status 1: a name with two texts, or a file that ends before a line that a table has of it, so not what was compiled.
"""
import collections
import os
from pathlib import Path
import re
import sys

from elftools.elf.elffile import ELFFile


def last_lines(path):
    """The files that the line tables of the ELF <path> have lines of: {name: the last line}."""
    found, seen = collections.Counter(), set()
    with open(path, "rb") as file:
        dwarf = ELFFile(file).get_dwarf_info(relocate_dwarf_sections=False)
        for unit in dwarf.iter_CUs():
            top = unit.get_top_DIE().attributes
            if "DW_AT_stmt_list" not in top or top["DW_AT_stmt_list"].value in seen:
                continue
            seen.add(top["DW_AT_stmt_list"].value)
            program, last = dwarf.line_program_for_CU(unit), collections.Counter()
            for entry in program.get_entries():
                if entry.state and not entry.state.end_sequence:
                    last[entry.state.file] = max(last[entry.state.file], entry.state.line)
            base = top["DW_AT_comp_dir"].value if "DW_AT_comp_dir" in top else b""
            # Before DWARF 5, directory 0 is the unit's and files count from 1.
            old = program["version"] < 5
            directories = [base] * old + list(program["include_directory"])
            for index, line in last.items():
                entry = program["file_entry"][index - old]
                name = os.path.normpath(os.path.join(base, directories[entry.dir_index], entry.name)).decode()
                found[name] = max(found[name], line)
    return found


def look_up(root, name):
    """The files that <name> is in the components below <root>: {component: file}."""
    below = name.removeprefix("/build/").lstrip("/")
    return {path.name: path / below for path in root.iterdir() if (path / below).is_file()}


def main(twin, identity):
    root = Path(twin, "share/rhea/sources")
    found, missing, failures = collections.defaultdict(set), set(), set()
    for elf in re.findall(r"^same .* (/nix/store/\S+) \.text=", Path(identity).read_text(), re.M):
        for name, last in last_lines(elf).items():
            files = look_up(root, name)
            texts = {path.read_bytes() for path in files.values()}
            if len(texts) > 1:
                failures.add(f"{name} in {elf}: another text in each of {' '.join(files)}")
            # (rustc has some lines of the standard library's macros in the file that uses them)
            if any(last > len(text.splitlines()) for text in texts) and not name.startswith("/rustc/"):
                failures.add(f"{name} in {elf}: line {last} is beyond the end of {' '.join(files)}'s")
            for component in files:
                found[component].add(name)
            if not files:
                missing.add(name)
    for component, names in sorted(found.items()):
        print(f"found {len(names)} {component}")
    print(f"missing {len(missing)}", *sorted(missing), sep="\n  ")
    print(*sorted(failures), sep="\n", file=sys.stderr)
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
