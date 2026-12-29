"""Check the effect of the requested layout on the application ELF compared by text-identity.py."""
import json
from pathlib import Path
import re
import runpy
import sys

from elftools.elf.elffile import ELFFile


def text(path):
    with path.open("rb") as file:
        elf = ELFFile(file)
        section = elf.get_section_by_name(".text")
        index = elf.get_section_index(".text")
        table = elf.get_section_by_name(".symtab")
        symbols = table.iter_symbols() if table is not None else ()
        first = min((symbol["st_value"] for symbol in symbols if symbol["st_shndx"] == index
                     and symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_size"]), default=None)
        if first is None:
            sys.exit(f"layouts: {path} has no sized .text function in .symtab")
        return section["sh_size"], first - section["sh_addr"]


def check(tool, key, program, kit, ordinary, shifted):
    # The first gap alone can coincide for two keys. hasLayout checks every link's number independently.
    # A zero gap is possible too, but the program's .text must grow even then.
    relative = Path("bin", f".{program}-wrapped")
    if not (Path(ordinary) / relative).exists():
        relative = Path("bin", program)
    item = json.loads(Path(kit, "links.json").read_text())[str(relative)]
    if not item["sections"][0][-1]:
        sys.exit(f"layouts: no function in the first input section of {relative}")
    order = runpy.run_path(tool)["script"](item, f"{key} {program}", "")
    gap = int(re.search(r"^\. \+= (\d+);$", order, re.M)[1])
    size, first = text(Path(ordinary) / relative)
    moved, start = text(Path(shifted) / relative)
    if moved <= size or start - first != gap:
        sys.exit(f"layouts: {relative} layout {key} grew by {moved - size} bytes, "
                 f"first function moved by {start - first}, expected {gap}")


if __name__ == "__main__":
    check(*sys.argv[1:])
