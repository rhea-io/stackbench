"""Whether a benchmark's twin with debug information (flake.nix, benchmarks-symbols) resolves what perf recorded on the
measured build: every executable section of what runs has the same name, address, size and bytes in both builds, and
the twin's code has line tables. Any difference is exit status 1, named by file, section and function.

Compared, pair by pair: the program (the ELF behind a wrapper in bin/), every ELF of the stack's package (libraries,
daemons, plugins), every shared object of its DPDK (EAL opens the PMDs by path), what a wrapper preloads, and every
shared object these need (DT_NEEDED, transitively, resolved the loader's way). A line of the output each:

  same LABEL MEASURED TWIN .text=SHA256 lines=PERCENT   two files, the same code; the share of the functions' bytes
                                                        that the twin's line tables cover
  shared LABEL FILE                                     one store file on both sides, not built by either

Function symbols must agree in name, address and size, including aliases. Intel IPsec MB strips the measured library
on install, so only its exports can be checked. Data, other symbols, .eh_frame, .comment and notes can differ.
A store path in data has another hash of the same length in the twin. A different length would move what follows it.

What this cannot see is a failure too, not a match: an executable segment without a section of code (a file without
section headers), a wrapper it cannot read, a DPDK that is loaded but is not the one whose drivers are compared.

Ordinary and numbered twins must match every executable byte, including store paths in instructions. Numbered
layouts also reject identical code containing eight consecutive hash bytes from a replaced path that occur in no
current hash. The application and the Demikernel debug donor have separate sets of runtime paths for this check.

Demikernel can graft .debug_* sections from a separate debug build (debugBuild) onto the measured library. Only
when comparing that library with its donor do we mask and report a change in an operand's displacement into a data
section, and only if the change equals the section's move.

Line tables: each ELF and each object in a static library that the twin's build made itself has a .debug_line, but for
objects assembled from a source of its own language (nasm, yasm) and the Rust toolchain's compiler_builtins, which are
listed. Check source rows against the compilation units and sized functions, including the exact entry of main() in
executables and demi_socket() in Demikernel. A relink must keep the ordinary twin's source rows within each function.
Some code (startup files, some Rust libraries) legitimately has no lines.

`text-identity.py test` runs the tests below instead, on this interpreter's own ELF.
"""
import bisect
import collections
import copy
from functools import cached_property
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import runpy
import struct
import sys
import tempfile
import unittest

from elftools.dwarf.enums import ENUM_DW_LANG
from elftools.dwarf.ranges import BaseAddressEntry
from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_DT_FLAGS_1

# Nix installs the scripts as separate store files. Local fixtures run them side by side.
sources = os.environ.get("symbolsSources", str(Path(__file__).with_name("symbols-sources.py")))
source_name = runpy.run_path(sources)["source_name"]

EXECINSTR, ALLOC, PF_X = 0x4, 0x2, 0x1
IPSEC_MB = re.compile(r"/nix/store/[0-9a-z]{32}-intel-ipsec-mb-1\.5/lib/libIPSec_MB\.so\.1\.5\.0")
HASH = len("/nix/store/")
NAME = HASH + 32
# Objects without a line table in a static library: their source's language has none (an ELF's file symbol names it), or
# they came with the Rust toolchain, whose compiler_builtins also has compiler-rt's C functions, this one among them.
NO_LINES = re.compile(r"\.(asm|s)$|^compiler_builtins-")
COMPILER_RT = "-absvdi2.o"
C_LANGUAGES = {value for name, value in ENUM_DW_LANG.items() if re.fullmatch(r"DW_LANG_C[0-9]*", name)}
CXX_LANGUAGES = {value for name, value in ENUM_DW_LANG.items() if name.startswith("DW_LANG_C_plus_plus")}


def is_elf(path):
    with open(path, "rb") as file:
        head = file.read(18)
    return head[:4] == b"\x7fELF" and struct.unpack_from("<H", head, 16)[0] in (2, 3)  # ET_EXEC, ET_DYN


def range_list(unit, offset):
    """Absolute intervals of a CU or a subprogram, relative to the CU's base by default."""
    attrs = unit.get_top_DIE().attributes
    base = attrs["DW_AT_low_pc"].value if "DW_AT_low_pc" in attrs else 0
    # Go can describe earlier code by a negative offset encoded modulo the address size.
    mask = (1 << (8 * unit["address_size"])) - 1
    for entry in unit.dwarfinfo.range_lists().get_range_list_at_offset(offset, unit):
        if isinstance(entry, BaseAddressEntry):
            base = entry.base_address
        else:
            origin = 0 if entry.is_absolute else base
            yield (origin + entry.begin_offset) & mask, (origin + entry.end_offset) & mask


def die_ranges(unit, die):
    attrs = die.attributes
    if "DW_AT_ranges" in attrs:
        return list(range_list(unit, attrs["DW_AT_ranges"].value))
    if "DW_AT_low_pc" in attrs and "DW_AT_high_pc" in attrs:
        start, high = attrs["DW_AT_low_pc"].value, attrs["DW_AT_high_pc"]
        return [(start, high.value if high.form.startswith("DW_FORM_addr") else start + high.value)]


def subprogram_ranges(units):
    for unit in units:
        for die in unit.iter_DIEs():
            if die.tag == "DW_TAG_subprogram" and (ranges := die_ranges(unit, die)) is not None:
                yield die, ranges


def split_fragments(units, row_starts):
    """Ranges of split subprograms with a source row at a sibling's entry."""
    for _, ranges in subprogram_ranges(units):
        parts = [(a, b) for a, b in ranges if 1 < a < b]
        if len(parts) > 1 and any(a in row_starts for a, _ in parts):
            yield from parts


def matches_linkage(unit, die, name, *, required):
    """Check the subprogram, its declaration and abstract instance, without guessing from short names."""
    seen, pending = set(), [die]
    while pending:
        die = pending.pop()
        if die.tag != "DW_TAG_subprogram" or die.cu is not unit or die.offset in seen:
            return False
        seen.add(die.offset)
        for key in ("DW_AT_linkage_name", "DW_AT_MIPS_linkage_name"):
            if key in die.attributes:
                if die.attributes[key].value != name:
                    return False
                required = False
        for key in ("DW_AT_abstract_origin", "DW_AT_specification"):
            if key in die.attributes:
                pending.append(die.get_DIE_from_attribute(key))
    return not required


def resumes_unwind(unit, die, end):
    """The split function itself must call _Unwind_Resume at the very end of the cold fragment."""
    calls = [child for child in die.iter_children() if child.tag == "DW_TAG_call_site"
             and "DW_AT_call_return_pc" in child.attributes and child.attributes["DW_AT_call_return_pc"].value == end]
    if len(calls) != 1 or calls[0].cu is not unit or "DW_AT_call_origin" not in calls[0].attributes:
        return False
    if not calls[0].attributes["DW_AT_call_return_pc"].form.startswith("DW_FORM_addr"):
        return False
    origin = calls[0].get_DIE_from_attribute("DW_AT_call_origin")
    return matches_linkage(unit, origin, b"_Unwind_Resume", required=True)


def cleanup_prefix(unit, die, start, end):
    """Allow no earlier calls, or GCC's zero target followed by one known cleanup helper."""
    complete = die.attributes.get("DW_AT_call_all_calls")
    if not complete or not complete.value:
        return False
    # A deallocation can be nested under several inlined functions covering the whole fragment.
    scopes, earlier = [die], {}
    while scopes:
        scope = scopes.pop()
        for child in scope.iter_children():
            if child.tag in ("DW_TAG_inlined_subroutine", "DW_TAG_lexical_block",
                             "DW_TAG_try_block", "DW_TAG_catch_block"):
                scopes.append(child)
            if child.tag != "DW_TAG_call_site":
                continue
            pc = child.attributes.get("DW_AT_call_return_pc")
            if not pc or not pc.form.startswith("DW_FORM_addr") or child.cu is not unit:
                return False
            if pc.value == end and scope is not die:
                return False
            if start < pc.value < end:
                if pc.value in earlier or "DW_AT_call_tail_call" in child.attributes:
                    return False
                earlier[pc.value] = child
    if not earlier:
        return True
    if len(earlier) != 2:
        return False
    marker, helper = (earlier[pc] for pc in sorted(earlier))
    # GCC emits a DW_OP_lit0 target before the helper, at the end of vzeroupper.
    target = marker.attributes.get("DW_AT_call_target")
    if (not target or target.value != [0x30] or "DW_AT_call_origin" in marker.attributes
            or "DW_AT_call_target" in helper.attributes or "DW_AT_call_origin" not in helper.attributes):
        return False
    origin = helper.get_DIE_from_attribute("DW_AT_call_origin")
    # GCC's artificial C++ guard declaration has only a name. Sized delete has a linkage name.
    name, artificial = origin.attributes.get("DW_AT_name"), origin.attributes.get("DW_AT_artificial")
    if name and name.value == b"__cxa_guard_abort" and artificial and artificial.value:
        return matches_linkage(unit, origin, name.value, required=False)
    return matches_linkage(unit, origin, b"_ZdlPvm", required=True)


def gcc_cleanups(units, ranges, symbols, row_starts, gaps):
    """Prove only exact hot/cold pairs in a single GCC C++ CU, before collapsing any symbol aliases."""
    if not gaps or len(units) != 1:
        return
    unit, = units
    attrs = unit.get_top_DIE().attributes
    language, producer = attrs.get("DW_AT_language"), attrs.get("DW_AT_producer")
    if not (language and language.value in CXX_LANGUAGES and producer and re.match(rb"GNU C\+\+\d* ", producer.value)):
        return
    subprograms = None
    for start, (end, name) in gaps.items():
        # A terminal unwind alone says nothing about earlier logic. Bound the entire fragment
        # by the largest independently checked GCC cleanup, including its argument setup.
        if end - start > 24:
            continue
        base = name.removesuffix(".cold")
        matches = [(a, a + n) for a, n, symbol in symbols if symbol == base and n]
        if not base or len(matches) != 1:
            continue
        hot, = matches
        if hot[0] not in row_starts:
            continue
        parts = [(start, end), hot]
        if not all(any(a <= low and high <= b for a, b in ranges) for low, high in parts):
            continue
        # Reject aliases (even unsized ones), nested functions and overlaps from the left.
        if any(sum(a < high and (a >= low or a + n > low) for a, n, _ in symbols) != 1 for low, high in parts):
            continue
        if subprograms is None:
            subprograms = list(subprogram_ranges(units))
        owners = [(die, spans) for die, spans in subprograms
                  if any(a < high and low < b for a, b in spans for low, high in parts)]
        if len(owners) != 1 or sorted(owners[0][1]) != sorted(parts):
            continue
        die, _ = owners[0]
        # GCC can omit linkage names for local C++ entities, including lambdas.
        if (matches_linkage(unit, die, base.encode(), required=False) and resumes_unwind(unit, die, end)
                and cleanup_prefix(unit, die, start, end)):
            yield (start, end), hot


def gcc_dispatch(code, start, init, model, clones):
    """GCC 14.3 x86-64 dispatch, including the CPU tests, all branches and all six linked operands."""
    # The linker relaxed the CPU model load to mov imm32. The call and four LEAs are PC-relative.
    at = 0
    for instructions, target in (("4883ec08 e8", init), ("48c7c0", model),
                                 ("f6400e01 740c 488d05", clones["bmi"]),
                                 ("4883c408 c3 83780402 7509 488d05", clones["arch_core2"]),
                                 ("ebec 83780401 7509 488d05", clones["arch_atom"]),
                                 ("ebdd 488d05", clones["default"])):
        prefix = bytes.fromhex(instructions)
        if not code.startswith(prefix, at):
            return False
        at += len(prefix) + 4
        operand, = struct.unpack_from("<i", code, at - 4)
        if operand + (0 if target is model else start + at) != target["st_value"]:
            return False
    return code[at:] == b"\xeb\xd4"


def gcc_symbols(binary, text):
    """Index uncollapsed symbols only for an otherwise plausible out-of-CU dispatch."""
    symbols, extents = collections.defaultdict(list), []
    for table in (".symtab", ".dynsym"):
        section = binary.get_section_by_name(table)
        if section:
            for symbol in section.iter_symbols():
                if table == ".symtab":
                    symbols[symbol.name].append(symbol)
                extents.append((symbol["st_value"], symbol["st_size"]))
    index = binary.get_section_index(".text")

    def unique(name, bind, *types, hidden=False):
        if len(symbols[name]) != 1:
            return None
        s, = symbols[name]
        info, a, n = s["st_info"], s["st_value"], s["st_size"]
        if (info["bind"] != bind or info["type"] not in types or not n or
                s["st_other"]["visibility"] != ("STV_HIDDEN" if hidden else "STV_DEFAULT")):
            return None
        if info["type"] == "STT_OBJECT":
            if not isinstance(s["st_shndx"], int) or not 0 < s["st_shndx"] < binary.num_sections() or n != 16:
                return None
            section = binary.get_section(s["st_shndx"])
            if section["sh_flags"] & (ALLOC | EXECINSTR) != ALLOC:
                return None
        elif s["st_shndx"] == index:
            section = text
        else:
            return None
        if 0 <= a - section["sh_addr"] <= section["sh_size"] - n:
            return s

    return unique, extents


Resolver = collections.namedtuple("Resolver", "error unit span clones")


def gcc_resolvers(elf, units, ranges, program, bounds, outside):
    """Prove the single closing-brace row GCC emits outside its CU for a target_clones resolver."""
    if len(units) != 1 or not ranges or program["version"] != 5:
        return
    unit, = units
    attrs = unit.get_top_DIE().attributes
    language, producer = attrs.get("DW_AT_language"), attrs.get("DW_AT_producer")
    if not (language and language.value == ENUM_DW_LANG["DW_LANG_C99"] and producer
            and producer.value.startswith(b"GNU C99 14.3.0 ") and "DW_AT_name" in attrs and "DW_AT_comp_dir" in attrs):
        return
    markers = [(i, rows[0], rows[1].address) for i, rows in outside if len(rows) == 2
               and rows[1].address - rows[0].address == 73 and rows[0].is_stmt and not rows[0].discriminator
               and not (rows[0].basic_block or rows[0].prologue_end or rows[0].epilogue_begin)
               and all(r.file == 1 and r.column == 1 and r.line == rows[0].line for r in rows)]
    if not markers or len(program["file_entry"]) < 2:
        return
    binary, text = elf.elf, elf.sections.get(".text")
    if (binary["e_machine"] != "EM_X86_64" or binary.elfclass != 64 or not binary.little_endian
            or binary["e_ident"]["EI_OSABI"] not in ("ELFOSABI_LINUX", "ELFOSABI_SYSV")
            or binary["e_type"] != "ET_EXEC" or not text or not text["sh_flags"] & ALLOC):
        return
    directory = attrs["DW_AT_comp_dir"].value
    primary = os.path.normpath(os.path.join(directory, attrs["DW_AT_name"].value)).decode()
    if source_name(program, directory, 1) != primary:
        return
    # Replay only this candidate's bounded rows. No out-of-CU row can supply the maximum or a clone entry.
    rows = list(elf.line_rows(program, [], bounds=bounds))
    last = max((line for _, _, _, line, _ in rows), default=0)
    entries = {a for a, _, index, _, _ in rows if index == 1}
    # A genuine epilogue row must start on the clone's final one-byte RET, before any alignment padding.
    returns = {a + 1: line for a, _, index, line, column in rows if index == 1 and column == 1}
    base, code = text["sh_addr"], text.data()
    unique, extents = gcc_symbols(binary, text)
    init = unique("__cpu_indicator_init", "STB_GLOBAL", "STT_FUNC", hidden=True)
    model = unique("__cpu_model", "STB_GLOBAL", "STT_OBJECT", hidden=True)
    if not init or not model:
        return

    def overlaps(low, high):
        # Include zero-sized labels and functions beginning to the left.
        return sum(a < high and (a >= low or a + n > low) for a, n in extents)

    # All dispatchers use the CU's last closing brace. Prove it from the clones independently
    # of whether the dispatcher for that final definition has a line sequence of its own.
    dies = {spans[0]: die for die, spans in subprogram_ranges(units) if len(spans) == 1}
    families, terminal = {}, {}
    for pc, size, symbol in elf.function_symbols:
        if (pc, pc + size) not in dies or not re.fullmatch(r"[A-Za-z_]\w*\.default", symbol, re.ASCII):
            continue
        name = symbol.removesuffix(".default")
        clones = {suffix: unique(f"{name}.{suffix}", "STB_LOCAL", "STT_FUNC")
                  for suffix in ("default", "bmi", "arch_core2", "arch_atom")}
        if not all(clones.values()):
            continue
        parts = [(s["st_value"], s["st_value"] + s["st_size"]) for s in clones.values()]
        if any(overlaps(a, b) != 1 for a, b in parts):
            continue
        origins, epilogues = set(), set()
        for a, b in parts:
            die = dies.get((a, b))
            if (not die or "DW_AT_abstract_origin" not in die.attributes or a not in entries or b not in returns
                    or code[b - base - 1] != 0xc3 or not any(x <= a and b <= y for x, y in ranges)):
                break
            origin = die.get_DIE_from_attribute("DW_AT_abstract_origin")
            decl = origin.attributes
            if (not matches_linkage(unit, die, name.encode(), required=False) or "DW_AT_name" in die.attributes
                    or "DW_AT_declaration" in decl or "DW_AT_declaration" in die.attributes
                    or not {"DW_AT_name", "DW_AT_decl_file", "DW_AT_decl_line"} <= decl.keys()
                    or decl["DW_AT_name"].value != name.encode() or decl["DW_AT_decl_file"].value != 1
                    or not 0 < decl["DW_AT_decl_line"].value < returns[b]):
                break
            origins.add(origin.offset)
            epilogues.add(returns[b])
        else:
            if len(origins) == len(epilogues) == 1:
                owners = {part: dies[part] for part in parts}
                families[name] = clones, owners
                if last in epilogues:
                    terminal.update(owners)
    if not terminal:
        return
    for name, (clones, owners) in families.items():
        resolver = unique(name + ".resolver", "STB_WEAK", "STT_FUNC")
        alias = unique(name, "STB_GLOBAL", "STT_LOOS", "STT_GNU_IFUNC")
        if not resolver or not alias:
            continue
        for i, marker, end in markers:
            start = marker.address
            if (marker.line == last and overlaps(start, end) == 2
                    and all((s["st_value"], s["st_size"]) == (start, end - start) for s in (resolver, alias))
                    and gcc_dispatch(code[start - base:end - base], start, init, model, clones)):
                yield Resolver(i, unit, (start, end), owners | terminal)


def gcc_resolver_conflicts(candidates, sequences, empty, claims):
    """A disjoint stub has no owner. Each clone has exactly its own CU and concrete DIE."""
    owners = {}
    for candidate in candidates:
        owners[candidate.span] = None
        owners.update(candidate.clones)
    conflicts = {(a, b) for (a, b), owner in owners.items() if sum(x < b and a < y for x, y in sequences) != 1
                 or any(a <= pc <= b for pc in empty)
                 or sum(x < b and a < y for ranges in claims for x, y in ranges) != int(owner is not None)}
    dwarf = candidates[0].unit.dwarfinfo
    aranges = dwarf.get_aranges()
    if aranges:
        for entry in aranges.entries:
            for (a, b), owner in owners.items():
                if (entry.begin_addr < b and a < entry.begin_addr + entry.length
                        and (not owner or entry.info_offset != owner.cu.cu_offset)):
                    conflicts.add((a, b))
    # Only scan other DIEs once a dispatch and its source clones have been proved. Include CUs without lines.
    for unit in dwarf.iter_CUs():
        for die in unit.iter_DIEs():
            for low, high in die_ranges(unit, die) or ():
                for (a, b), owner in owners.items():
                    if low < b and a < high and (not owner or die not in (owner, owner.cu.get_top_DIE())):
                        conflicts.add((a, b))
    return conflicts


def go_stub(units, program, start, end, name):
    """Go's line-free assembly stub has an exact, autogenerated subprogram declaration."""
    files = program["file_entry"]
    for unit in units:
        attrs = unit.get_top_DIE().attributes
        language, producer = attrs.get("DW_AT_language"), attrs.get("DW_AT_producer")
        if not (language and language.value == ENUM_DW_LANG["DW_LANG_Go"] and
                producer and producer.value.startswith(b"Go cmd/compile ")):
            continue
        for die in unit.iter_DIEs():
            attrs = die.attributes
            if die.tag != "DW_TAG_subprogram" or not {"DW_AT_name", "DW_AT_low_pc", "DW_AT_high_pc",
                                                      "DW_AT_decl_file", "DW_AT_decl_line"} <= attrs.keys():
                continue
            if attrs["DW_AT_name"].value != name.encode() or attrs["DW_AT_low_pc"].value != start:
                continue
            high = attrs["DW_AT_high_pc"]
            limit = high.value if high.form.startswith("DW_FORM_addr") else start + high.value
            index = attrs["DW_AT_decl_file"].value - int(program["version"] < 5)
            if (limit == end and attrs["DW_AT_decl_line"].value == 1 and
                    0 <= index < len(files) and files[index].name == b"<autogenerated>"):
                return True
    return False


class Elf:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.sections = {}
        for section in self.elf.iter_sections():
            if section["sh_flags"] & EXECINSTR and section["sh_type"] != "SHT_NOBITS":
                assert section.name not in self.sections, f"two sections {section.name}"
                self.sections[section.name] = section

    def unseen(self):
        """The addresses of its executable segments that no section of code is in."""
        return [segment["p_vaddr"] for segment in self.elf.iter_segments("PT_LOAD") if segment["p_flags"] & PF_X
                and not any(0 <= section["sh_addr"] - segment["p_vaddr"] < segment["p_memsz"]
                            for section in self.sections.values())]

    def debug_sections(self):
        """The exact bytes objcopy must graft, independent of section order."""
        found = {}
        for section in self.elf.iter_sections():
            if section.name.startswith(".debug_"):
                assert section.name not in found, f"two sections {section.name}"
                start = section["sh_offset"]
                found[section.name] = self.data[start:start + section["sh_size"]]
        return found

    @cached_property
    def function_symbols(self):
        return self.function_symbols_in(".symtab")

    def function_symbols_in(self, section):
        table = self.elf.get_section_by_name(section)
        if not table:
            return []
        types = {"STT_FUNC", "STT_GNU_IFUNC"}
        # pyelftools 0.32 calls GNU IFUNC (type 10) STT_LOOS. Linux linkers can leave the ABI at System V.
        if self.elf["e_ident"]["EI_OSABI"] in ("ELFOSABI_LINUX", "ELFOSABI_SYSV"):
            types.add("STT_LOOS")
        return [(s["st_value"], s["st_size"], s.name) for s in table.iter_symbols()
                if s["st_info"]["type"] in types and s["st_shndx"] != "SHN_UNDEF"
                and (section != ".dynsym" or (s["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK")
                                              and s["st_other"]["visibility"] in ("STV_DEFAULT", "STV_PROTECTED")))]

    def functions(self, required=()):
        """One extent per entry, with a stable name independent of symbol order."""
        found, names = {}, {}
        for address, size, name in self.function_symbols:
            if size:
                found[address] = max(found.get(address, (0, "")), (size, name))
            # A required alias may be shorter or have no size of its own.
            if name in required:
                names[address] = min(names.get(address, name), name)
        return sorted((a, size, names.get(a, name)) for a, (size, name) in found.items())

    def dynamic(self):
        """Its DT_NEEDED, and the directories the loader takes from it."""
        section = self.elf.get_section_by_name(".dynamic")
        tags = list(section.iter_tags()) if section else []
        needed = [tag.needed for tag in tags if tag.entry.d_tag == "DT_NEEDED"]
        paths = [getattr(tag, name) for name in ("runpath", "rpath") for tag in tags if hasattr(tag, name)]
        origin = [part for path in paths for part in path.split(":") if part]
        return needed, origin

    def interpreter(self):
        return next((segment.get_interp_name() for segment in self.elf.iter_segments("PT_INTERP")), None)

    def executable(self):
        if self.elf["e_type"] == "ET_EXEC" or self.interpreter():
            return True
        # Static PIE has no interpreter. A DSO can also have a nonzero entry point.
        dynamic = self.elf.get_section_by_name(".dynamic")
        return dynamic is not None and any(tag.entry.d_val & ENUM_DT_FLAGS_1["DF_1_PIE"]
                                           for tag in dynamic.iter_tags("DT_FLAGS_1"))

    def line_programs(self):
        for ranges, directories, program, _ in self.line_tables():
            yield (ranges, directories), program

    def line_tables(self):
        """Count each line program once, keeping every CU's ranges and base directory."""
        dwarf = self.elf.get_dwarf_info(relocate_dwarf_sections=False)
        tables = {}
        declared = collections.defaultdict(list)
        for unit in dwarf.iter_CUs():
            attrs = unit.get_top_DIE().attributes
            stmt = attrs.get("DW_AT_stmt_list")
            if not stmt:
                continue
            units, directories = tables.setdefault(stmt.value, ([], set()))
            units.append(unit)
            directories.add(attrs["DW_AT_comp_dir"].value if "DW_AT_comp_dir" in attrs else b"")
            if "DW_AT_ranges" not in attrs and "DW_AT_high_pc" not in attrs:
                continue
            # An explicit list can be empty or contain only discarded code. Keep that
            # distinct from a line program for which no CU declares any bounds.
            ranges = declared[stmt.value]
            if "DW_AT_ranges" in attrs:
                ranges.extend(range_list(unit, attrs["DW_AT_ranges"].value))
            else:
                base = attrs["DW_AT_low_pc"].value if "DW_AT_low_pc" in attrs else 0
                mask = (1 << (8 * unit["address_size"])) - 1
                high = attrs["DW_AT_high_pc"]
                absolute = high.form.startswith("DW_FORM_addr")
                ranges.append((base, (high.value if absolute else base + high.value) & mask))
        for stmt, (units, directories) in tables.items():
            ranges = sorted((a, b) for a, b in declared[stmt] if 1 < a < b) if stmt in declared else None
            # Decode a copy so pyelftools' cache doesn't retain every decoded row of a large executable.
            yield ranges, directories, copy.copy(dwarf.line_program_for_CU(units[0])), units

    def line_spans(self):
        """The bytes of each source row up to the next row in the same line program sequence."""
        for _, program in self.line_programs():
            for low, high, *_ in self.line_rows(program, []):
                yield low, high

    @staticmethod
    def line_rows(program, sequences, errors=None, bounds=None, empty=None, outside=None):
        """Credit positive rows only once their entire sequence has been checked."""
        entries = program.get_entries()
        first = int(program["version"] < 5)
        files = program["file_entry"]
        tombstones = (0, 1, (1 << (8 * program.structs.address_size)) - 1)
        if errors is None:
            errors = []
        pending = []
        for entry in entries:
            row = entry.state
            if not row:
                continue
            pending.append(row)
            if not row.end_sequence:
                continue
            rows, pending = pending, []
            low, high = rows[0].address, row.address
            if low in tombstones:
                continue
            if any(a.address > b.address for a, b in itertools.pairwise(rows)):
                errors.append(f"line sequence at {low:#x} has decreasing addresses")
                continue
            # A final zero-width row can sit exactly at the start of an otherwise line-free fragment.
            if empty is not None and (low == high or rows[-2].address == high):
                empty.add(high)
            # Ignore zero-width rows, but keep Go's bare end marker for a line-free assembly stub.
            if low == high and len(rows) > 1:
                continue
            if bounds is not None and not bounds.contains(low, high):
                if outside is not None:
                    outside.append((len(errors), rows))
                errors.append(f"line sequence {low:#x}..{high:#x} outside its compilation unit")
                continue
            sequences.append((low, high))
            for a, b in itertools.pairwise(rows):
                if a.address < b.address and a.line > 0 and 0 <= a.file - first < len(files):
                    yield a.address, b.address, a.file, a.line, a.column
        if pending and pending[0].address not in tombstones:
            errors.append(f"unterminated line sequence at {pending[0].address:#x}")


def load(path):
    return Elf(Path(path).read_bytes())


def program(package, name):
    """The ELF of <package>/bin/<name>; the library directories and the preloaded objects its wrapper puts first, if it
    is one (makeWrapper's script, the ELF beside it)."""
    path = Path(package, "bin", name)
    wrapped = path.with_name(f".{name}-wrapped")
    if is_elf(path):
        assert not wrapped.exists(), f"{path}: a compiled wrapper of {wrapped}"
        return str(path), [], []
    lines = path.read_text().splitlines()
    assert any(line.startswith("exec ") and str(wrapped) in line for line in lines) and is_elf(wrapped), \
        f"{path}: neither an ELF nor a wrapper of {wrapped}"
    first = {variable: list(dict.fromkeys(part for line in lines
                                          if line.removeprefix("export ").startswith(f"{variable}=")
                                          for part in re.findall(r"/nix/store/[^':\s]+", line)))
             for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD")}
    for variable, paths in first.items():
        assert len(paths) < 2, f"{path}: {variable} has several paths, whose order is not read here: {' '.join(paths)}"
    return str(wrapped), first["LD_LIBRARY_PATH"], first["LD_PRELOAD"]


def elves(root, below=""):
    """The ELF programs and shared objects in <root>/<below>: {path below root: path}. A link to one in <root> is left
    out, one to another package's is its file."""
    found = {}
    for path in sorted(Path(root, below).rglob("*")):
        target = path.resolve()
        if path.is_symlink() and Path(root).resolve() in target.parents:
            continue
        assert not (path.is_symlink() and path.is_dir()), f"{path}: a link to a directory of another package"
        if path.is_file() and is_elf(path):
            found[str(path.relative_to(root))] = str(target)
    return found


def other_dpdk(loaded, dpdk):
    """The EALs among the files <loaded> that are not the package <dpdk>'s: EAL opens the drivers of its own build."""
    return sorted(path for path in loaded if os.path.basename(path).startswith("librte_eal.so")
                  and Path(dpdk) not in Path(path).parents)


def first_difference(ours, theirs, start):
    """The offset from <start> on at which two byte strings of one length differ, or None."""
    step = 4096
    for offset in range(start, len(ours), step):
        if ours[offset:offset + step] != theirs[offset:offset + step]:
            for at in range(offset, len(ours)):
                if ours[at] != theirs[at]:
                    return at
    return None


class StorePaths:
    def __init__(self, sides=((), ()), replaced=None):
        self.sides = [set(map(os.fsencode, paths)) for paths in sides]
        self.numbered = replaced is not None
        self.stale = {}
        if not self.numbered:
            return
        replaced = set(map(os.fsencode, replaced))
        assert len(self.sides) == 2 and all(self.sides) and replaced, "incomplete layout paths"
        runtime = set.union(*self.sides)
        assert not runtime & replaced, f"unshifted layout paths: {sorted(runtime & replaced)}"

        # One 4-byte immediate could be unrelated. Eight consecutive hash characters carry 40 bits.
        # Shorter fragments in identical code, or ones shared with a current path, are inconclusive.
        def pieces(path):
            return (path[i:i + 8] for i in range(HASH, NAME - 7))

        self.stale = {piece: path for path in sorted(replaced) for piece in pieces(path)}
        for path in runtime:
            for piece in pieces(path):
                self.stale.pop(piece, None)

    @classmethod
    def layout(cls, layouts, group):
        # The application and the debug donor have separate links, but neither may name any replaced output.
        return cls([layout[group] for layout in layouts], [path for layout in layouts for path in layout["replaced"]])

    def leaks(self, elf, side):
        if not self.stale:
            return
        for name, section in elf.sections.items():
            data = section.data()
            for run in re.finditer(rb"[0-9a-z]{8,}", data):
                for at in range(run.start(), run.end() - 7):
                    path = self.stale.get(data[at:at + 8])
                    if path:
                        yield f"{name}: {side} contains part of unshifted {path.decode()} at {section['sh_addr'] + at:#x}"
                        return


def moved_operand(ours, theirs, at, address, moves):
    """The end of the 32-bit displacement that covers the difference at <at>, and which moved section it reaches."""
    for start in range(max(0, at - 3), at + 1):
        if start + 4 > len(ours):
            break
        measured, debug = (struct.unpack_from("<i", data, start)[0] for data in (ours, theirs))
        for name, low, high, move in moves:
            # the instruction ends behind the displacement or behind an immediate of 1, 2 or 4 bytes
            if debug - measured == move and any(low <= address + start + 4 + immediate + measured <= high
                                                for immediate in (0, 1, 2, 4)):
                return start + 4, f"displacements into {name}, which the debug build has {move:+#x} away"
    return None


def last_data_offset(section, other):
    """The last offset that can name data in both sections or point just past both."""
    if any(s["sh_flags"] & (ALLOC | EXECINSTR) != ALLOC for s in (section, other)):
        return None
    size, other_size = section["sh_size"], other["sh_size"]
    if not size or not other_size:
        return None
    # GCC's register_tm_clones takes the address of __TMC_END__ just past .data.
    return size if size == other_size else min(size, other_size) - 1


def moved_sections(measured, debug):
    """The data sections of one name at another address in the debug build: [(name, low, high, move)]."""
    found = []
    for section in measured.elf.iter_sections():
        other = debug.elf.get_section_by_name(section.name) if section.name else None
        if other is None or section["sh_addr"] == other["sh_addr"]:
            continue
        last = last_data_offset(section, other)
        if last is not None:
            low = section["sh_addr"]
            found.append((section.name, low, low + last, other["sh_addr"] - low))
    return found


def compare(measured, twin, known=StorePaths(), debug_build=False):
    """Executable section differences and counts of any data displacements masked for the debug donor."""
    differences, masked = [], collections.Counter()
    for elf, side in ((measured, "measured build"), (twin, "twin")):
        differences += [f"the {side}'s executable segment at {address:#x} has no section of code"
                        for address in elf.unseen()]
        differences.extend(known.leaks(elf, side))
    for name in measured.sections.keys() ^ twin.sections.keys():
        differences.append(f"{name}: only in the {'measured build' if name in measured.sections else 'twin'}")
    if list(measured.sections) != list(twin.sections) and not differences:
        differences.append(f"order of the sections: {' '.join(measured.sections)}; the twin's "
                           f"{' '.join(twin.sections)}")
    moves = moved_sections(measured, twin) if debug_build else []
    for name in (name for name in measured.sections if name in twin.sections):
        ours, theirs = measured.sections[name], twin.sections[name]
        for field, what in (("sh_addr", "address"), ("sh_size", "size")):
            if ours[field] != theirs[field]:
                differences.append(f"{name}: {what} {ours[field]:#x}, the twin's {theirs[field]:#x}")
        if ours["sh_size"] != theirs["sh_size"]:
            continue
        address, ours, theirs = ours["sh_addr"], ours.data(), theirs.data()
        at = first_difference(ours, theirs, 0)
        while at is not None:
            found = moved_operand(ours, theirs, at, address, moves) if moves else None
            if not found:
                count = sum(a != b for a, b in zip(ours, theirs))
                functions = twin.functions()
                place = bisect.bisect_right(functions, (address + at, float("inf"))) - 1
                where = f" ({functions[place][2]}+{address + at - functions[place][0]:#x})" \
                    if place >= 0 and address + at < functions[place][0] + functions[place][1] else ""
                window = slice(max(0, at - 4), at + 12)
                differences.append(f"{name}: {count} of {len(ours)} bytes differ, the first unmasked one at "
                                   f"{address + at:#x}{where}: {ours[window].hex(' ')}; the twin's "
                                   f"{theirs[window].hex(' ')}")
                break
            end, reason = found
            masked[f"{name}: {reason}"] += 1
            at = first_difference(ours, theirs, end)
    return differences, masked


def function_differences(measured, twin, allow_stripped=False):
    """Compare every (address, size, name), including shorter and zero-sized aliases, independent of table order."""
    def first(symbols):
        address, size, name = min(symbols)
        return f"{name} at {address:#x} (size {size:#x})"

    table = ".symtab"
    ours, theirs = set(measured.function_symbols), set(twin.function_symbols)
    if not theirs:
        return ["the twin has no function symbols in .symtab"]
    if not ours:
        if not allow_stripped or measured.elf.get_section_by_name(table) is not None:
            return ["the measured build has no function symbols in .symtab"]
        # intel-ipsec-mb uses install -s on the measured side only (flake.nix, ipsecMbLineTables).
        table = ".dynsym"
        ours, exports = (set(elf.function_symbols_in(table)) for elf in (measured, twin))
        if not any(size for _, size, _ in ours):
            return ["the stripped measured build has no sized function exports in .dynsym"]
        if missing := exports - theirs:
            return [f"the twin's .symtab lacks exported function {first(missing)}"]
        theirs = exports
    return [f"{table}: function {first(only)} only in the {side}"
            for side, only in (("measured build", ours - theirs), ("twin", theirs - ours)) if only]


def ordinary_path(path, references):
    """Undo only a configured root move, on the numbered side of a DWARF comparison."""
    matches = [ordinary + path[len(shifted):] for shifted, ordinary in references
               if path == shifted or path.startswith(shifted + "/")]
    if len(matches) > 1:
        raise ValueError(f"ambiguous line references for {path}: {matches}")
    return matches[0] if matches else None


def line_file(program, directories, index, references):
    names = {source_name(program, base, index) for base in directories}
    if len(names) != 1:
        raise ValueError(f"ambiguous DWARF source for file {index}: {sorted(names)}")
    name, = names
    # Only the numbered side gets references. A moved header must already have its numbered
    # spelling here, or leaving the ordinary name untouched would give it the same fingerprint.
    if any(name == old or name.startswith(old + "/") for _, old in references):
        raise ValueError(f"unshifted DWARF source in numbered layout: {name}")
    return (ordinary_path(name, references) or name).encode() + b"\0"


class LineBounds:
    """Union of one line program's declared ranges, with gaps occupied by sized functions."""

    def __init__(self, ranges, starts, furthest):
        self.intervals, self.gaps = [], []
        for low, high in ranges:
            if self.intervals:
                left, right = self.intervals[-1]
                if low <= right:
                    self.intervals[-1] = left, max(right, high)
                    continue
                # GCC can span alignment padding (e.g. mlx5), but not other code.
                i = bisect.bisect_left(starts, low)
                if i and furthest[i - 1] > right:
                    self.gaps.append(right)
            self.intervals.append((low, high))

    def contains(self, low, high):
        # The exclusive end (including a bare end marker) may be a right boundary.
        last = bisect.bisect_left(self.intervals, (high,)) - 1
        if last < 0 or high > self.intervals[last][1]:
            return False
        if low == high:
            return True
        first = bisect.bisect_left(self.intervals, (low + 1,)) - 1
        return first >= 0 and low < self.intervals[first][1] and (
            bisect.bisect_left(self.gaps, low) == bisect.bisect_left(self.gaps, high))


def unreachable_ranges(symbols, proof):
    """Match the compiler's C functions before aliases are collapsed into one extent per entry."""
    for name, size in proof.items():
        matches = [(a, n) for a, n, symbol in symbols if symbol == name]
        if len(matches) != 1 or matches[0][1] != size:
            raise ValueError(f"jemallocUnreachable: expected one {name} of size {size}, found {matches}")
        start, _ = matches[0]
        end = start + size
        for a, n, symbol in symbols:
            if symbol != name and a < end and (a >= start or a + n > start):
                raise ValueError(f"jemallocUnreachable: {symbol} overlaps {name} at {start:#x}")
        yield start, end, name


class FunctionLines:
    """Keep coverage and optional per-function evidence without retaining all the decoded rows."""

    def __init__(self, elf, functions, fingerprint, references=(), unreachable=()):
        self.entries, self.expected, self.spans, self.errors = set(), set(), [], []
        self.unreachable, self.cleanups, self.resolvers = set(), {}, {}
        claims, all_sequences, empty, owners = [], [], set(), {}
        candidates, rejected = [], []
        starts = [a for a, _, _ in functions]
        addresses = set(starts)
        ends = {a + size for a, size, _ in functions}
        furthest = list(itertools.accumulate((a + size for a, size, _ in functions), max))
        code = [(s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in elf.sections.values()]
        hashes = [hashlib.sha256() for _ in functions] if fingerprint else []
        missing = []
        for ranges, directories, program, units in elf.line_tables():
            sequences, names, row_starts, spans, outside = [], {}, [], [], []
            bounds = LineBounds(ranges, starts, furthest) if ranges is not None else None
            rows = elf.line_rows(program, sequences, self.errors, bounds, empty, outside)
            for low, high, index, line, column in rows:
                row_starts.append(low)
                if low in addresses:
                    self.entries.add(low)
                if hashes:
                    i = bisect.bisect_right(starts, low) - 1
                    if i >= 0 and low < starts[i] + functions[i][1]:
                        # Filler changes absolute PCs and the gap to the next function.
                        if index not in names:
                            names[index] = line_file(program, directories, index, references)
                        hashes[i].update(struct.pack("<QQQQ", low - starts[i], min(high - starts[i], functions[i][1]),
                                                     line, column) + names[index])
                if spans and low == spans[-1][1]:
                    spans[-1][1] = high
                else:
                    spans.append([low, high])
            self.spans.extend(spans)
            all_sequences.extend(sequences)
            if outside:
                rejected.extend((seq[0].address, seq[-1].address) for _, seq in outside)
                candidates.extend(gcc_resolvers(elf, units, ranges, program, bounds, outside))

            # A cold fragment can start late. Its sequence must still end on an independent boundary.
            # Go splits one range into functions, GCC can span multiple ranges with a single sequence.
            boundaries = {b for _, b in ranges or ()}
            sequences.sort()
            for low, high in sequences:
                if not any(a <= low and high <= b for a, b in code):
                    self.errors.append(f"line sequence {low:#x}..{high:#x} outside executable sections")
                elif high not in boundaries and high not in ends:
                    self.errors.append(f"line sequence {low:#x}..{high:#x} ends between function boundaries")
            # A proved prologue can inherit a preceding row, but cannot have one of its own.
            # Excuse only the statement list claiming this whole function, including its end.
            row_starts.sort()
            line_free = set()
            for start, end, name in unreachable:
                i = bisect.bisect_left(row_starts, start)
                if i < len(row_starts) and row_starts[i] < end:
                    raise ValueError(f"jemallocUnreachable: source line starts inside {name}")
                if not any(a <= start and end <= b for a, b in ranges or ()):
                    continue
                if len(units) != 1 or start in self.unreachable:
                    raise ValueError(f"jemallocUnreachable: ambiguous compilation unit for {name}")
                attrs = units[0].get_top_DIE().attributes
                language, producer = attrs.get("DW_AT_language"), attrs.get("DW_AT_producer")
                if not (language and language.value in C_LANGUAGES and
                        producer and producer.value.startswith(b"clang ")):
                    raise ValueError(f"jemallocUnreachable: expected Clang C for {name}")
                self.unreachable.add(start)
                line_free.add(end)
            if bounds is None:
                continue
            claims.append(ranges)
            # A later, nested sequence may end earlier than the enclosing one.
            reached = list(itertools.accumulate((b for _, b in sequences), max))
            unreached = set()
            for high in (boundaries & ends) - line_free:
                i = bisect.bisect_right(sequences, (high, high)) - 1
                if i < 0 or reached[i] < high:
                    unreached.add(high)

            # A row in a different statement list cannot satisfy this program's claims.
            bare = {a for a, b in sequences if a == b}
            fragments, gaps, absent = None, {}, {}
            for low, high in bounds.intervals:
                for start, size, name in functions[bisect.bisect_left(starts, low):bisect.bisect_left(starts, high)]:
                    self.expected.add(start)
                    end = start + size
                    i = bisect.bisect_left(row_starts, start)
                    if end in line_free or (i < len(row_starts) and row_starts[i] < end):
                        continue
                    i = bisect.bisect_left(sequences, (end,)) - 1
                    if i < 0 or reached[i] <= start:
                        # Go can mark only the end of a stub, with no sequence covering its bytes.
                        if end in bare and go_stub(units, program, start, end, name):
                            continue
                        if name.endswith(".cold"):
                            gaps[start] = end, name
                    if end in unreached:
                        continue
                    # With no row starting inside, a span covering the whole fragment must
                    # come from one earlier row. Only then walk the CU's subprogram DIEs.
                    if name.endswith(".cold") and any(a < start and end <= b for a, b in spans):
                        if fragments is None:
                            fragments = set(split_fragments(units, set(row_starts)))
                        if (start, end) in fragments:
                            continue
                    absent[start] = name
            for (start, end), hot in gcc_cleanups(units, ranges, elf.function_symbols, row_starts, gaps):
                unreached.discard(end)
                absent.pop(start, None)
                self.cleanups[start] = end - start
                owners[start] = ranges, hot
            self.errors.extend(f"no line sequence reaches function end {high:#x} in its compilation unit"
                               for high in sorted(unreached))
            missing.extend(f"no source line starts inside {name} at {start:#x} in its compilation unit"
                           for start, name in absent.items())
        # Other statement lists can precede or follow the owner. Even their zero-line sequences conflict.
        for start, (owner, hot) in owners.items():
            end = start + self.cleanups[start]
            if (any(a < end and start < b for a, b in all_sequences) or any(start <= pc <= end for pc in empty)
                    or any(a < high and low < b for ranges in claims if ranges is not owner
                           for a, b in ranges for low, high in ((start, end), hot))):
                self.errors.append(f"conflicting sequence or CU for GCC exception cleanup at {start:#x}")
                self.entries.discard(start)
        if candidates:
            conflicts = gcc_resolver_conflicts(candidates, all_sequences + rejected, empty, claims)
            proved = set()
            for candidate in candidates:
                start, end = candidate.span
                self.entries.discard(start)
                if candidate.span not in conflicts and conflicts.isdisjoint(candidate.clones):
                    self.resolvers[start] = end - start
                    proved.add(candidate.error)
            # Remove just the original bounds errors for proved sequences. They never supplied spans or entries.
            self.errors = [error for i, error in enumerate(self.errors) if i not in proved]
        for start, _, name in unreachable:
            if start not in self.unreachable:
                raise ValueError(f"jemallocUnreachable: no compilation unit for {name}")
        self.errors.extend(missing)
        self.signatures = [(size, name, h.digest(), start in self.cleanups, start in self.resolvers)
                           for (start, size, name), h in zip(functions, hashes)]


def coverage(elf, required=(), reference=None, line_references=(), unreachable=None, *, cleanups=None, resolvers=None):
    """The share of function bytes with a source line, functions with none, and failures of correspondence."""
    functions = elf.functions(required)
    if not functions:
        return 0, [], ["the twin has no sized function symbols"]
    lines = elf.elf.get_section_by_name(".debug_line")
    if not lines or not lines["sh_size"]:
        return 0, [], ["the twin has no line table"]

    proved = list(unreachable_ranges(elf.function_symbols, unreachable)) if unreachable else ()
    rows = FunctionLines(elf, functions, reference is not None, line_references, proved)
    merged = []
    for low, high in sorted(rows.spans):
        if merged and low <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], high)
        else:
            merged.append([low, high])

    ends = [high for _, high in merged]
    covered, total, without = 0, 0, []
    text = elf.sections.get(".text")
    expected = code = startup = 0
    for address, size, name in functions:
        total += size
        index = bisect.bisect_right(ends, address)
        count = 0
        while index < len(merged) and merged[index][0] < address + size:
            low, high = merged[index]
            count += min(high, address + size) - max(low, address)
            index += 1
        if address in rows.unreachable or address in rows.cleanups or address in rows.resolvers:
            count = 0  # Never credit carried or conflicting spans to a line-free function.
        covered += count
        if not count:
            without.append((size, name))
        # Count every sized function claimed by a unit, including ones with no rows. A linked
        # dependency can lack DWARF altogether (e.g. libelf in DPDK BPF). Never count padding.
        if address in rows.expected or count:
            expected += 1
            code += size
        elif address == elf.elf["e_entry"]:
            startup = size  # line-free CRT startup can dwarf a tiny main
    differences = rows.errors[:5]
    if not rows.entries:
        differences.append("no source line starts at any function entry")
    elif not text or not any(0 <= pc - text["sh_addr"] < text["sh_size"] for pc in rows.entries):
        differences.append("no source line starts at a .text function entry")
    for name in required:
        addresses = {address for address, _, symbol in elf.function_symbols if symbol == name}
        if not addresses or not addresses <= rows.entries:
            differences.append(f"no source line at the entry of {name}()")
    # Require a majority by both measures within DWARF. Also bound missing units across the
    # whole ELF: at least one in five entries and a third of the bytes, even with static dependencies.
    entries = len(rows.entries)
    count = len(functions) - bool(startup)
    if 2 * entries <= expected or 2 * covered <= code or 5 * entries < count or 3 * covered < total - startup:
        differences.append(f"insufficient source lines: {entries}/{count} function entries, "
                           f"{covered}/{total - startup} function bytes ({expected} functions, {code} bytes in units)")
    if reference is not None:
        original = load(reference)
        ordinary = FunctionLines(original, original.functions(required), True)
        differences.extend(f"{reference}: {error}" for error in ordinary.errors[:5])
        want = ordinary.signatures
        if want != rows.signatures:
            first = next((a[1] for a, b in zip(want, rows.signatures) if a != b), "function count")
            differences.append(f"function-relative source lines differ from {reference} at {first}")
    if cleanups is not None:
        cleanups.update(rows.cleanups)
    if resolvers is not None:
        resolvers.update(rows.resolvers)
    return covered / total, [name for _, name in sorted(without, reverse=True)], differences


def members(path):
    """The members of the static library <path>: (name, data)."""
    data = Path(path).read_bytes()
    assert data[:8] == b"!<arch>\n", f"{path} is no archive (or a thin one)"
    at, names = 8, b""
    while at < len(data):
        name, size = data[at:at + 16].decode().rstrip(), int(data[at + 48:at + 58])
        body = data[at + 60:at + 60 + size]
        at += 60 + size + size % 2
        if name == "//":
            names = body
        elif name not in ("/", "/SYM64/"):
            if name[0] == "/":
                name = names[int(name[1:]):].split(b"/\n", 1)[0].decode()
            yield name.rstrip("/"), body


def layers(inputs):
    """The build inputs <inputs> and what they propagate, transitively."""
    found, todo = [], list(inputs)
    while todo:
        path = todo.pop()
        if path not in found:
            found.append(path)
            propagated = Path(path, "nix-support/propagated-build-inputs")
            todo += propagated.read_text().split() if propagated.is_file() else []
    return found


def static_libraries(packages):
    return {os.path.realpath(path) for package in packages for path in Path(package).rglob("*.a")}


def objects_without_lines(path):
    """The objects of the static library <path> with code and no line table: those that must have one, the rest."""
    missing, excused = [], []
    objects = [(name, data) for name, data in members(path) if data[:4] == b"\x7fELF"]
    # cc-rs names an object <hash of its source's directory>-<file>.o
    compiler_rt = tuple(name.removesuffix(COMPILER_RT) + "-" for name, _ in objects if name.endswith(COMPILER_RT))
    for name, data in objects:
        elf = Elf(data)
        lines = elf.elf.get_section_by_name(".debug_line")
        if any(section["sh_size"] for section in elf.sections.values()) and not (lines and lines["sh_size"]):
            table = elf.elf.get_section_by_name(".symtab")
            sources = [symbol.name for symbol in table.iter_symbols() if symbol["st_info"]["type"] == "STT_FILE"]
            known = name.startswith(compiler_rt) or any(NO_LINES.search(source) for source in [name, *sources])
            (excused if known else missing).append(name)
    return missing, excused


def layout_moves(layout, providers):
    """Match the relinks on one side to the package graph, excluding fixed runtime inputs."""
    runtime, ordinary = layout["runtime"], layout["ordinary"]
    if any(len(set(roots)) != len(roots) for roots in (runtime, ordinary, providers)):
        raise ValueError("ambiguous roots in layoutPaths or dependencyPairs")
    moved = {(root, old) for root, old in zip(runtime, ordinary, strict=True) if root != old}
    different = set(providers).symmetric_difference(root for root, _ in moved)
    if different:
        raise ValueError(f"dependencyPairs disagree with layoutPaths: {sorted(different)}")
    # Additional outputs and the debug donor are also replaced, but have no runtime pair.
    unknown = {old for _, old in moved} - set(layout["replaced"])
    if unknown:
        raise ValueError(f"ordinary outputs not replaced on this side: {sorted(unknown)}")
    return moved


def jemalloc_unreachable(given, dependencies):
    """The Clang Masstree build supplies proof for one exact debug dependency."""
    def unique(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("jemallocUnreachable: duplicate key")
        return fields

    with open(given["jemallocUnreachable"]) as file:
        proof = json.load(file, object_pairs_hook=unique)
    if not isinstance(proof, dict) or proof.keys() != {"library", "functions"}:
        raise ValueError("jemallocUnreachable: expected library and functions")
    library, functions = proof["library"], proof["functions"]
    if (given["program"] != "mtd" or not isinstance(library, str) or library != os.path.realpath(library)
            or library not in {root + "/lib/libjemalloc.so.2" for _, root in dependencies.values()}):
        raise ValueError(f"jemallocUnreachable: expected Masstree's debug dependency, got {library}")
    if not isinstance(functions, dict) or not functions:
        raise ValueError("jemallocUnreachable: expected a nonempty function map")
    for name, size in functions.items():
        if not re.fullmatch(r"[A-Za-z_]\w*", name, re.ASCII) or type(size) is not int or size <= 0:
            raise ValueError(f"jemallocUnreachable: invalid C function or size: {name} {size}")
    return {library: functions}


class Check:
    def __init__(self, given):
        self.given, self.failures, self.seen = given, [], set()
        self.compared = self.shared = 0
        self.programs = [program(given[f"{side}App"], given["program"]) for side in ("measured", "twin")]
        # Where a shared object without a path of its own finds its libraries: as the program does.
        self.fallback = []
        for path, first, _ in self.programs:
            elf = load(path)
            _, paths = elf.dynamic()
            interpreter = elf.interpreter()
            if interpreter:
                paths.append(os.path.dirname(interpreter))
            self.fallback.append((first, paths))
        inputs = [given[f"{side}Inputs"].split() for side in ("measured", "twin")]
        self.archives = [layers(paths) for paths in inputs]
        providers = json.loads(given.get("dependencyPairs", "[]"))
        self.replaced = set()
        self.dpdk_inputs = {}
        self.line_references = ()
        self.donor_paths = None
        if given["layoutPaths"]:
            self.line_references = json.loads(given.get("lineReferences") or "[]")
            # A pair of shifted roots cannot stand for the same ordinary source tree.
            if any(len(set(roots)) != len(roots) for roots in zip(*self.line_references)):
                raise ValueError("ambiguous roots in lineReferences")
            layouts = json.loads(given["layoutPaths"])
            self.replaced = {root for layout in layouts for root in layout["replaced"]}
            if not providers:
                raise ValueError("missing dependencyPairs for numbered layout")
            measured_roots, twin_roots = zip(*providers, strict=True)
            layout_moves(layouts[0], measured_roots)
            moved = layout_moves(layouts[1], twin_roots)
            different = moved.symmetric_difference(map(tuple, self.line_references))
            if different:
                raise ValueError(f"lineReferences disagree with layoutPaths: {sorted(different)}")
            self.known = StorePaths.layout(layouts, "runtime")
            if given.get("debugBuild"):
                self.donor_paths = StorePaths.layout(layouts, "donorRuntime")
                assert (given["measuredStack"] in layouts[0]["donorRuntime"] and given["twinStack"] in layouts[1]["runtime"]
                        and given["debugBuild"] in layouts[1]["donorRuntime"]), "wrong layout paths for debugBuild"
        else:
            self.known = StorePaths([[given[f"{side}App"], *inputs]
                                     for side, inputs in zip(("measured", "twin"), self.archives)])
            if given.get("debugBuild"):
                measured, donor = map(set, json.loads(given["donorInputs"]))
                # DPDK propagates its separately built dependencies as well as shared system libraries.
                ours, theirs = (set(layers([given[key]])) for key in ("measuredDpdk", "twinDpdk"))
                if (measured != {given["measuredStack"], given["measuredDpdk"]} | (ours - theirs)
                        or donor != {given["debugBuild"], given["twinDpdk"]} | (theirs - ours)
                        or measured & donor or given["twinStack"] in measured | donor):
                    raise ValueError(f"wrong ordinary inputs for debugBuild: {sorted(measured)}, {sorted(donor)}")
                self.donor_paths = StorePaths([measured, donor])

        # Only the explicit input lists correspond by position. Propagation and joins can change
        # the order or omit a provider entirely, so take their pairs from the package graph.
        pairs = [*zip(*inputs, strict=True), *providers]
        pairs += [(given["measured" + key], given["twin" + key]) for key in ("Stack", "Dpdk")
                  if given.get("measured" + key) and given.get("twin" + key)]
        self.dependencies = {}
        for measured, twin in pairs:
            if measured != twin:
                for root in (measured, twin):
                    if self.dependencies.setdefault(root, (measured, twin)) != (measured, twin):
                        raise ValueError(f"ambiguous dependency pair for {root}")

        self.unreachable = jemalloc_unreachable(given, self.dependencies) if "jemallocUnreachable" in given else {}
        if given["layoutPaths"] and any(layout.get("fixedDpdkInputs") for layout in layouts):
            self.fixed_dpdk = given["measuredDpdk"], given["twinDpdk"]
            shifts = [dict(zip(layout["ordinary"], layout["runtime"], strict=True)) for layout in layouts]
            if any(shift.get(root) != root for shift, root in zip(shifts, self.fixed_dpdk)):
                raise ValueError("fixed DPDK does not match layoutPaths")
            # Both versions identify the same input. Only DPDK's own links require the ordinary pair.
            for ordinary in zip(*(layout["fixedDpdkInputs"] for layout in layouts), strict=True):
                numbered = tuple(shift[root] for shift, root in zip(shifts, ordinary))
                if self.dependencies.get(numbered[0]) != numbered:
                    raise ValueError(f"unpaired fixed DPDK inputs: {ordinary}")
                for root in (*ordinary, *numbered):
                    self.dpdk_inputs[root] = ordinary

    def fail(self, label, measured, twin, reasons):
        self.failures.append("\n  ".join([f"{label}: {len(reasons)} difference(s)", f"measured {measured}",
                                          f"twin {twin}", *reasons]))

    def report(self, masked):
        for reason, count in masked.items():
            print(f"masked {count} {reason}")

    def dependency_error(self, measured, twin, requester=None):
        """A dependency from either side of a paired input must resolve to the corresponding file on both."""
        fixed = self.dpdk_inputs and requester and all(
            path.startswith(root + "/") for path, root in zip(requester, self.fixed_dpdk, strict=True))
        for path in (measured, twin):
            for root in (path, *map(str, Path(path).parents)):
                if fixed and root in self.dpdk_inputs:
                    pair = self.dpdk_inputs[root]
                elif root in self.replaced:
                    return f"dependency resolves to an unshifted package: {root}"
                else:
                    pair = self.dependencies.get(root)
                if pair:
                    expected = tuple(package + path[len(root):] for package in pair)
                    if (measured, twin) != expected:
                        return f"expected dependency pair {expected[0]} and {expected[1]}"
        return None

    def pair(self, label, measured, twin, requester=None, *, direct=False):
        """Compare one pair and return its DT_NEEDED entries with the requesting files."""
        # Both DT_NEEDED and LD_PRELOAD arrive here as real paths, including ones already seen directly.
        if not direct and (error := self.dependency_error(measured, twin, requester)):
            self.fail(label, measured, twin, [error])
            return []
        if (measured, twin) in self.seen:
            return []
        self.seen.add((measured, twin))
        both = ours, theirs = load(measured), load(twin)
        if measured == twin and not direct:
            self.failures.extend(self.known.leaks(ours, measured))
            self.shared += 1
            print(f"shared {label} {measured}")
        else:
            self.compared += 1
            differences, _ = compare(ours, theirs, self.known)
            ipsec = label == "libIPSec_MB.so.1" and all(IPSEC_MB.fullmatch(str(p)) for p in (measured, twin))
            differences.extend(function_differences(ours, theirs, allow_stripped=ipsec))
            required = []
            if twin == self.programs[1][0] or theirs.executable():
                required.append("main")
            if os.path.basename(twin) == "libdemikernel.so":
                required.append("demi_socket")
            reference = ordinary_path(twin, self.line_references)
            if self.known.numbered and twin == self.programs[1][0] and not reference:
                differences.append("no ordinary line reference for the numbered program")
            proof = self.unreachable.pop(twin, None) if not direct else None
            cleanups, resolvers = {}, {}
            share, without, missing = coverage(theirs, required, reference, self.line_references, proof,
                                               cleanups=cleanups, resolvers=resolvers)
            differences.extend(missing)
            if differences:
                self.fail(label, measured, twin, differences)
            else:
                text = hashlib.sha256(ours.sections[".text"].data()).hexdigest() if ".text" in ours.sections else "none"
                print(f"same {label} {measured} {twin} .text={text} lines={100 * share:.1f}%")
                if without:
                    print(f"  {len(without)} functions without lines, the largest: {' '.join(without[:8])}")
                if proof:
                    print(f"  {len(proof)} unreachable jemalloc C functions counted as uncovered")
                if cleanups:
                    print(f"  GCC C++ exception cleanups: {len(cleanups)} fragments, "
                          f"{sum(cleanups.values())} bytes uncovered")
                if resolvers:
                    print(f"  GCC target_clones: {len(resolvers)} resolvers, {sum(resolvers.values())} bytes uncovered")
        paths = measured, twin
        return [(*edge, paths) for edge in self.needed(label, both, paths)]

    def needed(self, label, both, paths):
        """What the two Elfs <both>, the files <paths>, need: [(name, measured, twin)]."""
        found, names = [], [elf.dynamic()[0] for elf in both]
        if names[0] != names[1]:
            self.fail(label, *paths, [f"DT_NEEDED {' '.join(names[0])}; the twin's {' '.join(names[1])}"])
        for name in (name for name in names[0] if name in names[1]):
            sides = []
            for elf, path, (first, last) in zip(both, paths, self.fallback):
                own = [part.replace("$ORIGIN", os.path.dirname(path)) for part in elf.dynamic()[1]]
                candidates = [os.path.join(directory, name) for directory in [*first, *own, *last]]
                sides.append(next((os.path.realpath(path) for path in candidates if os.path.exists(path)), None))
            if None in sides:
                self.fail(label, *paths, [f"needs {name}, which resolves to {sides[0]}; the twin's to {sides[1]}"])
            else:
                found.append((name, *sides))
        return found

    def donors(self, measured, twins):
        """Match each donated ELF to the stack pair that uses its debug sections."""
        root = self.given["debugBuild"]
        if not root and "lib/libdemikernel.so" not in measured and "lib/libdemikernel.so" not in twins:
            return
        donors = elves(root) if root else {}
        if not donors or donors.keys() != measured.keys() or donors.keys() != twins.keys():
            self.failures.append(f"debugBuild {root or '(missing)'}: expected matching nonempty ELF sets, "
                                 f"measured {sorted(measured)}, twin {sorted(twins)}, donor {sorted(donors)}")
            return
        for name, path in donors.items():
            library, graft = measured[name], twins[name]
            if path in (library, graft):
                self.failures.append(f"debugBuild {path}: expected a separate donor for {name}")
                continue
            donor = load(path)
            differences, masked = compare(load(library), donor, self.donor_paths,
                                          debug_build=name == "lib/libdemikernel.so")
            want, got = donor.debug_sections(), load(graft).debug_sections()
            if not want.get(".debug_line"):
                differences.append("the donor has no line table")
            for section in sorted(want.keys() | got.keys()):
                if want.get(section) != got.get(section):
                    differences.append(f"{section}: graft in {graft} differs from donor")
            if differences:
                self.fail(f"debug build of {name}", library, path, differences)
            else:
                print(f"same debug build of {name} {library} {path}")
                self.report(masked)

    def run(self):
        given = self.given
        (measured, _, preloads), (twin, _, twin_preloads) = self.programs
        direct = [(os.path.relpath(twin, given["twinApp"]), measured, twin)]
        assert len(preloads) == len(twin_preloads), "the wrappers preload different objects"
        todo = [(os.path.basename(path), os.path.realpath(path), os.path.realpath(other))
                for path, other in zip(preloads, twin_preloads)]
        for what, below in (("Stack", ""), ("Dpdk", "lib")):
            roots = [given[f"{side}{what}"] for side in ("measured", "twin")]
            assert bool(roots[0]) == bool(roots[1]), f"{what}: only one build has it"
            ours, theirs = (elves(root, below) if root else {} for root in roots)
            if what == "Stack":
                self.donors(ours, theirs)
            if ours.keys() != theirs.keys():
                self.fail(what, *roots, [f"ELF files: only measured {sorted(ours.keys() - theirs.keys())}, only the "
                                         f"twin's {sorted(theirs.keys() - ours.keys())}"])
            direct += [(f"{what.lower()}/{name}", ours[name], theirs[name]) for name in ours if name in theirs]
        # Check the supplied program, stack and drivers even if both paths resolve to the same file.
        for pair in direct:
            todo += self.pair(*pair, direct=True)
        while todo:
            todo += self.pair(*todo.pop(0))
        for library in self.unreachable:
            self.failures.append(f"jemallocUnreachable: debug dependency not compared: {library}")
        for side, loaded in zip(("measured", "twin"), zip(*self.seen)):
            dpdk = given[f"{side}Dpdk"]
            self.failures += [f"{path}: loaded, but the drivers compared are those of {dpdk or 'no DPDK'}"
                              for path in other_dpdk(loaded, dpdk)]

        built = static_libraries(self.archives[1]) - static_libraries(self.archives[0])
        for path in sorted(built):
            missing, excused = objects_without_lines(path)
            if missing:
                self.failures.append(f"{path}: {len(missing)} objects without a line table: {' '.join(missing[:20])}")
            if excused:
                print(f"static {path}: {len(excused)} objects without lines: {' '.join(sorted(set(excused))[:8])}")
        print(f"{self.compared} pairs of ELF files compared, {self.shared} files shared, {len(built)} static libraries "
              "of the twin's build")
        return self.failures


class Tests(unittest.TestCase):
    OWN = Path("/proc/self/exe")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def package(self, script):
        """A package whose bin/app is <script>, the wrapper of an ELF."""
        (self.root / "bin").mkdir()
        (self.root / "bin/.app-wrapped").write_bytes(self.OWN.read_bytes())
        (self.root / "bin/app").write_bytes(script if isinstance(script, bytes) else
                                            f'{script}\nexec "{self.root}/bin/.app-wrapped" "$@"\n'.encode())
        return program(str(self.root), "app")

    def changed(self, headers):
        """This interpreter's ELF, and a copy with one other byte of code, both with or without section headers."""
        ours = bytearray(self.OWN.read_bytes())
        at = Elf(bytes(ours)).sections[".text"]["sh_offset"] + 5
        if not headers:
            ours[0x28:0x30], ours[0x3a:0x40] = bytes(8), bytes(6)  # e_shoff; e_shentsize, e_shnum, e_shstrndx
        theirs = bytearray(ours)
        theirs[at] ^= 0xff
        return Elf(bytes(ours)), Elf(bytes(theirs))

    def test_one_byte_of_code(self):
        ours, theirs = self.changed(headers=True)
        self.assertEqual(compare(ours, ours), ([], {}))
        self.assertRegex(compare(ours, theirs)[0][0], r"^\.text: 1 of \d+ bytes differ")

    def test_code_without_section_headers(self):
        differences, _ = compare(*self.changed(headers=False))
        self.assertEqual(["no section of code" in line for line in differences], [True, True])

    def immediate(self, path, size=8):
        """Two pieces of a path in .text, with the whole path elsewhere in the file."""
        path = os.fsencode(path)
        pieces = b"".join(b"\x48\xb8" + path[i:i + size] for i in (HASH, HASH + size))
        data = bytearray(self.OWN.read_bytes())
        text = Elf(bytes(data)).sections[".text"]
        start = text["sh_offset"]
        self.assertLessEqual(len(pieces), text["sh_size"])
        data[start:start + len(pieces)] = pieces
        return Elf(bytes(data) + b"\0" + path + b"\0")

    def test_layout_paths_and_archives(self):
        self.package("")
        measured, twin, old, debug = [f"/nix/store/{digit * 16}-plugin" for digit in ("12", "34", "56", "78")]
        # The propagated archive input and its relinked runtime path have separate roles.
        support = self.root / "nix-support"
        support.mkdir()
        (support / "propagated-build-inputs").write_text(debug)
        check = Check(dict(program="app", measuredApp=self.root, twinApp=self.root,
                           measuredInputs=old, twinInputs=str(self.root), dependencyPairs=json.dumps([[measured, twin]]),
                           lineReferences=json.dumps([[twin, debug]]),
                           layoutPaths=json.dumps([dict(runtime=[measured], ordinary=[old], replaced=[old]),
                                                   dict(runtime=[twin], ordinary=[debug], replaced=[debug])])))
        self.assertIn(debug, check.archives[1])
        self.assertEqual(check.known.sides, [{measured.encode()}, {twin.encode()}])

    def test_store_paths_in_code(self):
        measured, twin, old = [f"/nix/store/{digit * 32}-plugin" for digit in "123"]
        ours, theirs = self.immediate(measured), self.immediate(twin)
        for replaced in (None, [old]):
            paths = StorePaths(([measured], [twin]), replaced)
            for donor in (False, True):
                with self.subTest(numbered=paths.numbered, donor=donor):
                    differences, masked = compare(ours, theirs, paths, debug_build=donor)
                    self.assertRegex("\n".join(differences), r"^\.text: 16 of \d+ bytes differ")
                    self.assertFalse(masked)

    def test_identical_unshifted_pieces(self):
        measured, twin, old = [f"/nix/store/{digit * 32}-plugin" for digit in "123"]
        known = StorePaths(([measured], [twin]), [old])
        stale = self.immediate(old)
        self.assertIn("unshifted " + old, compare(stale, stale, known)[0][0])
        short = self.immediate(old, 4)
        self.assertEqual(compare(short, short, known), ([], {}))
        with self.assertRaisesRegex(AssertionError, "unshifted layout paths"):
            StorePaths(([measured], [old]), [old])

    def test_wrapper(self):
        _, libraries, preloads = self.package("LD_PRELOAD=$LD_PRELOAD'/nix/store/a/lib/p.so'\n"
                                              "export LD_LIBRARY_PATH='/nix/store/b/lib'")
        self.assertEqual((libraries, preloads), (["/nix/store/b/lib"], ["/nix/store/a/lib/p.so"]))

    def test_wrapper_with_several_paths(self):
        with self.assertRaisesRegex(AssertionError, "several paths"):
            self.package("LD_LIBRARY_PATH='/nix/store/a/lib:/nix/store/b/lib'")

    def test_compiled_wrapper(self):
        with self.assertRaisesRegex(AssertionError, "a compiled wrapper"):
            self.package(self.OWN.read_bytes())

    def test_links(self):
        for package in ("one", "two"):
            (self.root / package).mkdir()
            (self.root / package / "a.so").write_bytes(self.OWN.read_bytes())
        (self.root / "one/a.so.1").symlink_to("a.so")
        (self.root / "one/b.so").symlink_to(self.root / "two/a.so")
        one = str(self.root / "one")
        self.assertEqual(elves(one), {"a.so": f"{one}/a.so", "b.so": f"{self.root}/two/a.so"})
        (self.root / "one/drivers").symlink_to(self.root / "two")
        with self.assertRaisesRegex(AssertionError, "another package"):
            elves(one)

    def test_unmoved_layout_paths(self):
        dpdk, debug_dpdk = [f"/nix/store/{digit * 32}-dpdk-26.03" for digit in "12"]
        jemalloc, debug_jemalloc = [f"/nix/store/{digit * 32}-jemalloc-5.3.0" for digit in "34"]
        old, debug = [f"/nix/store/{digit * 32}-socket-mux-ntcp" for digit in "56"]
        paths = StorePaths.layout([dict(runtime=[dpdk, jemalloc], replaced=[old]),
                                   dict(runtime=[debug_jemalloc, debug_dpdk], replaced=[debug])], "runtime")
        self.assertEqual(paths.sides, [{dpdk.encode(), jemalloc.encode()},
                                       {debug_dpdk.encode(), debug_jemalloc.encode()}])

    def test_donor_data_offsets(self):
        data = dict(sh_flags=ALLOC, sh_size=8)
        self.assertEqual(last_data_offset(data, data), 8)
        for other, last in ((dict(data, sh_flags=0), None), (dict(data, sh_flags=ALLOC | EXECINSTR), None),
                            (dict(data, sh_size=0), None), (dict(data, sh_size=1), 0), (dict(data, sh_size=4), 3)):
            with self.subTest(other=other):
                self.assertEqual(last_data_offset(data, other), last)
                self.assertEqual(last_data_offset(other, data), last)

    def test_donor_layout_paths(self):
        self.package("")
        measured, graft, donor, old, debug, old_donor = [f"/nix/store/{digit * 32}-demikernel-1.5.13" for digit in "123450"]
        dpdk, debug_dpdk, replaced, old_dpdk = [f"/nix/store/{digit * 32}-dpdk" for digit in "6789"]
        layouts = [dict(runtime=[measured, dpdk], donorRuntime=[measured, dpdk], ordinary=[old, replaced],
                        replaced=[old, replaced]),
                   dict(runtime=[graft, debug_dpdk], donorRuntime=[donor, debug_dpdk], ordinary=[debug, old_dpdk],
                        replaced=[debug, old_dpdk, old_donor])]
        given = dict(program="app", measuredApp=self.root, twinApp=self.root, measuredInputs="", twinInputs="",
                     measuredStack=measured, twinStack=graft, debugBuild=donor, layoutPaths=json.dumps(layouts),
                     dependencyPairs=json.dumps([[measured, graft], [dpdk, debug_dpdk]]),
                     lineReferences=json.dumps([[graft, debug], [debug_dpdk, old_dpdk]]))
        check = Check(given)
        for paths, right in ((check.known, graft), (check.donor_paths, donor)):
            with self.subTest(right=right):
                self.assertEqual(paths.sides, [{measured.encode(), dpdk.encode()},
                                               {right.encode(), debug_dpdk.encode()}])
                for stale in (debug, replaced):
                    self.assertIn("unshifted " + stale, next(paths.leaks(self.immediate(stale), "twin")))
        with self.assertRaisesRegex(AssertionError, "wrong layout paths"):
            Check(dict(given, twinStack=donor, debugBuild=graft))
        layouts[1]["donorRuntime"].append(debug)
        with self.assertRaisesRegex(AssertionError, "unshifted layout paths"):
            Check(dict(given, layoutPaths=json.dumps(layouts)))

    def test_other_dpdk(self):
        loaded = ["/nix/store/a-dpdk/lib/librte_eal.so.25.2", "/nix/store/b/lib/libc.so.6"]
        self.assertEqual(other_dpdk(loaded, "/nix/store/a-dpdk"), [])
        for dpdk in ("/nix/store/b-dpdk", ""):
            self.assertEqual(other_dpdk(loaded, dpdk), loaded[:1])


if __name__ == "__main__":
    if sys.argv[1:] == ["test"]:
        unittest.main(argv=sys.argv[:1])
    failures = Check(os.environ).run()
    if failures:
        sys.exit("\n".join(failures))
