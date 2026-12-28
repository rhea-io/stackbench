# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT
"""percpu.py PROGRAM checks IX's per-CPU offsets in a whole-archive link (dp/ix.ld)."""
import sys

from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile

# Active DEFINE_PERCPU variables in dp/CMakeLists.txt order. It omits kstats.c,
# and inc/ix/config.h disables CONFIG_STATS and CONFIG_PRINT_CONNECTION_COUNT.
EXPECTED = {
    "cp_cmd",
    "cpu_numa_node", "cpu_id", "cpu_nr", "runlist",
    "fg_offset", "local_mbuf_queue", "remote_mbuf_queue", "remote_timers_list", "remote_timer_pos", "migration_info",
    "eth_num_queues", "eth_rxqs", "eth_txqs", "metrics_acc", "eth_rx_refused",
    "page_refs",
    "usys_arr", "usys_iomap", "syscall_cookie", "idle_cycles",
    "timer_wheel_cpu",
    "utimers",
    "outbound_port_cursor",
    "tcp_input_pcb",
    "tcp_cpu_lists",
}

if len(sys.argv) != 2:
    sys.exit("usage: percpu.py PROGRAM")
with open(sys.argv[1], "rb") as file:
    elf = ELFFile(file)
    sections = [(i, s) for i, s in enumerate(elf.iter_sections()) if s.name == ".percpu"]
    if len(sections) != 1:
        sys.exit(f"expected one .percpu section, found {len(sections)}")
    index, section = sections[0]
    size = section["sh_size"]
    if section["sh_addr"] != 0 or not size or section["sh_flags"] & SH_FLAGS.SHF_ALLOC:
        sys.exit(".percpu must start at zero, be nonempty and have SHF_ALLOC clear")

    symtab = elf.get_section_by_name(".symtab")
    if symtab is None:
        sys.exit("missing .symtab")
    bounds = {"__percpu_start": 0, "__percpu_end": size}
    missing = EXPECTED | bounds.keys()
    for symbol in symtab.iter_symbols():
        name = symbol.name
        is_object = symbol["st_info"]["type"] == "STT_OBJECT"
        in_percpu = symbol["st_shndx"] == index
        if in_percpu and is_object and name not in EXPECTED:
            sys.exit(f"unexpected object in .percpu: {name}")
        if name not in EXPECTED and name not in bounds:
            continue
        if not in_percpu:
            sys.exit(f"{name} is not defined in .percpu")
        if name not in missing:
            sys.exit(f"duplicate symbol: {name}")
        missing.remove(name)
        offset = symbol["st_value"]
        if name in bounds:
            if offset != bounds[name]:
                sys.exit(f"{name} is {offset:#x}, expected {bounds[name]:#x}")
        elif not is_object or not 0 <= offset < offset + symbol["st_size"] <= size:
            sys.exit(f"{name} must be a nonempty object entirely within .percpu")
    if missing:
        sys.exit(f"missing per-CPU symbols: {', '.join(sorted(missing))}")
print(f"{len(EXPECTED)} per-CPU variables in .percpu, which ends at {size:#x}")
