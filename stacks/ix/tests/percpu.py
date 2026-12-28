# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT
"""percpu.py PROGRAM SOURCES: every variable that IX's sources define with DEFINE_PERCPU lies in PROGRAM's .percpu
section. A variable elsewhere is one for all CPUs, and neither the compiler nor the linker says so (dp/ix.ld)."""
from pathlib import Path
import re
import sys

from elftools.elf.elffile import ELFFile

program, sources = sys.argv[1:]
names = {name for path in Path(sources).rglob("*.c")
         for name in re.findall(r"^(?:static )?DEFINE_PERCPU\(.*,\s*(\w+)(?:\[\w+\])?\);", path.read_text(), re.M)}
with open(program, "rb") as file:
    elf = ELFFile(file)
    symbols = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"] == "STT_OBJECT"]
    bounds = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()
              if s.name in ("__percpu_start", "__percpu_end")}
    found = [(s.name, elf.get_section(s["st_shndx"]).name, s["st_value"] + s["st_size"]) for s in symbols if s.name in names]
wrong = [entry for entry in found if entry[1] != ".percpu" or entry[2] > bounds["__percpu_end"]]
if wrong or not found:
    sys.exit(f"per-CPU variables outside .percpu, which ends at {bounds['__percpu_end']:#x}: {wrong or 'none found'}")
print(f"{len(found)} per-CPU variables in .percpu, which ends at {bounds['__percpu_end']:#x}")
