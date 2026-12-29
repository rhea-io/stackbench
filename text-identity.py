"""Whether a benchmark's twin with debug information (flake.nix, benchmarks-symbols) resolves what perf recorded on the
measured build: every executable section of what runs has the same name, address, size and bytes in both builds, and
the twin's code has line tables. Any difference is exit status 1, named by file, section and function.

Compared, pair by pair: the program (the ELF behind a wrapper in bin/), every ELF of the stack's package (libraries,
daemons, plugins), every shared object of its DPDK (EAL opens the PMDs by path), what a wrapper preloads, and every
shared object these need (DT_NEEDED, transitively, resolved the loader's way). A line of the output each:

  same LABEL MEASURED TWIN .text=SHA256 lines=PERCENT   two files, the same code; the share of the functions' bytes
                                                        that the twin's line tables cover
  shared LABEL FILE                                     one store file on both sides, not built by either

Not compared, because the builds may differ in it: data, symbols, .eh_frame, .comment, notes. A store path in data has
another hash of the same length in the twin; one of another length would move what follows it, and with that addresses.

What this cannot see is a failure too, not a match: an executable segment without a section of code (a file without
section headers), a wrapper it cannot read, a DPDK that is loaded but is not the one whose drivers are compared.

Two differences in the bytes of an executable section are masked, and each is reported (`masked`), nothing else:
  - a store path fragment in instructions at the same offset in an unambiguous pair of measured and twin paths.
    Four or more hash bytes suffice. At either edge, a word with only one to three hash bytes requires both full
    hashes of that pair in order across nearby four-byte words. Up to 15 identical bytes may separate successive
    words. Only the fragment covering the difference is masked.
    Numbered layouts pair the paths that move with the relink and the inputs intentionally fixed across layouts
    (ntcp's static DPDK and Masstree's jemalloc). The Demikernel donor check pairs only the measured and donor
    libraries and their own dependencies. Both checks reject even identical code containing eight consecutive
    hash bytes from a replaced path that occur in no current hash.
  - only between the measured library and the debug build of `debugBuild` (flake.nix demikernelWithDebugInfo), whose
    .debug_* sections alone are the twin's: the displacement of an operand in a data section that the debug build has at
    another address, off by exactly that section's move.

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

from elftools.dwarf.ranges import BaseAddressEntry
from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_DT_FLAGS_1

# Nix installs the scripts as separate store files. Local fixtures run them side by side.
sources = os.environ.get("symbolsSources", str(Path(__file__).with_name("symbols-sources.py")))
source_name = runpy.run_path(sources)["source_name"]

EXECINSTR, ALLOC, PF_X = 0x4, 0x2, 0x1
STORE_PATH = re.compile(rb"/nix/store/[0-9a-z]{32}-[0-9A-Za-z+._?=-]+")
HASH = len("/nix/store/")
NAME = HASH + 32
# Objects without a line table in a static library: their source's language has none (an ELF's file symbol names it), or
# they came with the Rust toolchain, whose compiler_builtins also has compiler-rt's C functions, this one among them.
NO_LINES = re.compile(r"\.(asm|s)$|^compiler_builtins-")
COMPILER_RT = "-absvdi2.o"


def is_elf(path):
    with open(path, "rb") as file:
        head = file.read(18)
    return head[:4] == b"\x7fELF" and struct.unpack_from("<H", head, 16)[0] in (2, 3)  # ET_EXEC, ET_DYN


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
        table = self.elf.get_section_by_name(".symtab")
        if not table:
            return []
        types = {"STT_FUNC", "STT_GNU_IFUNC"}
        # pyelftools 0.32 calls GNU IFUNC (type 10) STT_LOOS. Linux linkers can leave the ABI at System V.
        if self.elf["e_ident"]["EI_OSABI"] in ("ELFOSABI_LINUX", "ELFOSABI_SYSV"):
            types.add("STT_LOOS")
        return [(s["st_value"], s["st_size"], s.name) for s in table.iter_symbols()
                if s["st_info"]["type"] in types and s["st_shndx"] != "SHN_UNDEF"]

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
        """Count each line program once, keeping every CU's ranges and base directory."""
        dwarf = self.elf.get_dwarf_info(relocate_dwarf_sections=False)
        tables = {}
        declared = collections.defaultdict(list)
        for unit in dwarf.iter_CUs():
            attrs = unit.get_top_DIE().attributes
            stmt = attrs.get("DW_AT_stmt_list")
            if not stmt:
                continue
            _, directories = tables.setdefault(stmt.value, (unit, set()))
            directories.add(attrs["DW_AT_comp_dir"].value if "DW_AT_comp_dir" in attrs else b"")
            if "DW_AT_ranges" not in attrs and "DW_AT_high_pc" not in attrs:
                continue
            # An explicit list can be empty or contain only discarded code. Keep that
            # distinct from a line program for which no CU declares any bounds.
            ranges = declared[stmt.value]
            base = attrs["DW_AT_low_pc"].value if "DW_AT_low_pc" in attrs else 0
            # Go can describe earlier code by a negative offset encoded modulo the address size.
            mask = (1 << (8 * unit["address_size"])) - 1
            if "DW_AT_ranges" in attrs:
                for entry in dwarf.range_lists().get_range_list_at_offset(attrs["DW_AT_ranges"].value, unit):
                    if isinstance(entry, BaseAddressEntry):
                        base = entry.base_address
                    else:
                        offset = 0 if entry.is_absolute else base
                        ranges.append(((offset + entry.begin_offset) & mask, (offset + entry.end_offset) & mask))
            else:
                high = attrs["DW_AT_high_pc"]
                absolute = high.form.startswith("DW_FORM_addr")
                ranges.append((base, (high.value if absolute else base + high.value) & mask))
        for stmt, (unit, directories) in tables.items():
            ranges = sorted((a, b) for a, b in declared[stmt] if 1 < a < b) if stmt in declared else None
            # Decode a copy so pyelftools' cache doesn't retain every decoded row of a large executable.
            yield (ranges, directories), copy.copy(dwarf.line_program_for_CU(unit))

    def line_spans(self):
        """The bytes of each source row up to the next row in the same line program sequence."""
        for _, program in self.line_programs():
            for low, high, *_ in self.line_rows(program, []):
                yield low, high

    @staticmethod
    def line_rows(program, sequences, errors=None, bounds=None):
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
            # Ignore zero-width rows, but keep Go's bare end marker for a line-free assembly stub.
            if low == high and len(rows) > 1:
                continue
            if bounds is not None and not bounds.contains(low, high):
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

    def pairs(self, measured, twin):
        def unique(paths):
            found = {}
            for path in paths:
                name = path[NAME:]
                found[name] = None if name in found else path
            return found

        # A string elsewhere in the ELF (including DWARF) cannot authorise a layout path.
        ours, theirs = (unique(paths if self.numbered else paths.union(STORE_PATH.findall(elf.data)))
                        for paths, elf in zip(self.sides, (measured, twin), strict=True))
        return [(path, theirs[name]) for name, path in sorted(ours.items())
                if path and theirs.get(name) and path != theirs[name]]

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


def store_path_piece(ours, theirs, at, paths):
    """The end of the piece of a store path in instructions that covers the difference at <at>, and what it is."""
    def complete_hash(measured, twin, place, start):
        # A word straddling '/' or '-' has only 1–3 hash bytes. Check the whole hash of this pair
        # in order, four bytes at a time (two words in movabs, four in a 16-byte literal). Allow up to
        # 15 identical instruction bytes between words. Only the original word is masked here.
        if not STORE_PATH.fullmatch(measured) or not STORE_PATH.fullmatch(twin):
            return False
        direction = 1 if place < HASH else -1
        for _ in range((NAME - HASH) // 4):
            place += direction * 4
            left, right = measured[place:place + 4], twin[place:place + 4]
            for gap in range(16):
                offset = start + direction * (4 + gap)
                if not 0 <= offset <= len(ours) - len(left):
                    return False
                if ours.startswith(left, offset) and theirs.startswith(right, offset):
                    start = offset
                    break
                skip = offset if direction > 0 else offset + 3
                if ours[skip] != theirs[skip]:
                    return False
            else:
                return False
        return True

    for length in (32, 16, 8, 4, 3):
        for start in range(max(0, at - length + 1), min(at, len(ours) - length) + 1):
            piece, other = ours[start:start + length], theirs[start:start + length]
            for measured, twin in paths:
                place = measured.find(piece)
                while place >= 0 and twin[place:place + length] != other:
                    place = measured.find(piece, place + 1)
                if place < 0:
                    continue
                # For a one-letter name the last word may have only three path bytes: "h-x".
                if length == 3 and not (place == NAME - 1 and place + length == len(measured)):
                    continue
                overlap = min(place + length, NAME) - max(place, HASH)
                if overlap >= 4 or (length <= 4 and overlap > 0 and complete_hash(measured, twin, place, start)):
                    return start + length, (f"pieces of {measured.decode()} in instructions, of {twin.decode()} in the "
                                            "twin's")
    return None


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


def moved_sections(measured, debug):
    """The data sections of one name at another address in the debug build: [(name, low, high, move)]."""
    found = []
    for section in measured.elf.iter_sections():
        other = debug.elf.get_section_by_name(section.name) if section.name else None
        if other and section["sh_flags"] & ALLOC and section["sh_addr"] != other["sh_addr"]:
            low = section["sh_addr"]
            found.append((section.name, low, low + section["sh_size"], other["sh_addr"] - low))
    return found


def compare(measured, twin, known=StorePaths(), debug_build=False):
    """What differs between the executable sections of two Elfs, a line each, and what was masked ({reason: count}).
    <known>: store paths the code of either may name although no string in the file does, as the compiler put all of it
    into instructions."""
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
    paths = moves = None
    for name in (name for name in measured.sections if name in twin.sections):
        ours, theirs = measured.sections[name], twin.sections[name]
        for field, what in (("sh_addr", "address"), ("sh_size", "size")):
            if ours[field] != theirs[field]:
                differences.append(f"{name}: {what} {ours[field]:#x}, the twin's {theirs[field]:#x}")
        if ours["sh_size"] != theirs["sh_size"]:
            continue
        address, ours, theirs = ours["sh_addr"], ours.data(), theirs.data()
        at = first_difference(ours, theirs, 0)
        if at is not None and paths is None:
            paths = known.pairs(measured, twin)
            moves = moved_sections(measured, twin) if debug_build else []
        while at is not None:
            found = store_path_piece(ours, theirs, at, paths) or moved_operand(ours, theirs, at, address, moves)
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


class FunctionLines:
    """Keep coverage and optional per-function evidence without retaining all the decoded rows."""

    def __init__(self, elf, functions, fingerprint, references=()):
        self.entries, self.expected, self.spans, self.errors = set(), set(), [], []
        starts = [a for a, _, _ in functions]
        addresses = set(starts)
        ends = {a + size for a, size, _ in functions}
        furthest = list(itertools.accumulate((a + size for a, size, _ in functions), max))
        code = [(s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in elf.sections.values()]
        hashes = [hashlib.sha256() for _ in functions] if fingerprint else []
        for (ranges, directories), program in elf.line_programs():
            sequences, names = [], {}
            bounds = LineBounds(ranges, starts, furthest) if ranges is not None else None
            for low, high, index, line, column in elf.line_rows(program, sequences, self.errors, bounds):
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
                if self.spans and low == self.spans[-1][1]:
                    self.spans[-1][1] = high
                else:
                    self.spans.append([low, high])

            # A cold fragment can start late. Its sequence must still end on an independent boundary.
            # Go splits one range into functions, GCC can span multiple ranges with a single sequence.
            boundaries = {b for _, b in ranges or ()}
            sequences.sort()
            for low, high in sequences:
                if not any(a <= low and high <= b for a, b in code):
                    self.errors.append(f"line sequence {low:#x}..{high:#x} outside executable sections")
                elif high not in boundaries and high not in ends:
                    self.errors.append(f"line sequence {low:#x}..{high:#x} ends between function boundaries")
            if bounds is None:
                continue
            for low, high in bounds.intervals:
                self.expected.update(starts[bisect.bisect_left(starts, low):bisect.bisect_left(starts, high)])
            # A later, nested sequence may end earlier than the enclosing one.
            reached = list(itertools.accumulate((b for _, b in sequences), max))
            for high in sorted(boundaries & ends):
                i = bisect.bisect_right(sequences, (high, high)) - 1
                if i < 0 or reached[i] < high:
                    self.errors.append(f"no line sequence reaches function end {high:#x} in its compilation unit")
        self.signatures = [(size, name, h.digest()) for (_, size, name), h in zip(functions, hashes)]


def coverage(elf, required=(), reference=None, line_references=()):
    """The share of function bytes with a source line, functions with none, and failures of correspondence."""
    functions = elf.functions(required)
    if not functions:
        return 0, [], ["the twin has no sized function symbols"]
    lines = elf.elf.get_section_by_name(".debug_line")
    if not lines or not lines["sh_size"]:
        return 0, [], ["the twin has no line table"]

    rows = FunctionLines(elf, functions, reference is not None, line_references)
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
        want = FunctionLines(original, original.functions(required), True).signatures
        if want != rows.signatures:
            first = next((a[1] for a, b in zip(want, rows.signatures) if a != b), "function count")
            differences.append(f"function-relative source lines differ from {reference} at {first}")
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
        # Only the explicit input lists correspond by position. Propagation and joins can change
        # the order or omit a provider entirely, so take their pairs from the package graph.
        pairs = [*zip(*inputs, strict=True), *json.loads(given.get("dependencyPairs", "[]"))]
        pairs += [(given["measured" + key], given["twin" + key]) for key in ("Stack", "Dpdk")
                  if given.get("measured" + key) and given.get("twin" + key)]
        self.dependencies = {}
        for measured, twin in pairs:
            if measured != twin:
                for root in (measured, twin):
                    if self.dependencies.setdefault(root, (measured, twin)) != (measured, twin):
                        raise ValueError(f"ambiguous dependency pair for {root}")
        self.replaced = set()
        self.line_references = ()
        if given["layoutPaths"]:
            self.line_references = json.loads(given.get("lineReferences") or "[]")
            # A pair of shifted roots cannot stand for the same ordinary source tree.
            if any(len(set(roots)) != len(roots) for roots in zip(*self.line_references)):
                raise ValueError("ambiguous roots in lineReferences")
            layouts = json.loads(given["layoutPaths"])
            self.replaced = {root for layout in layouts for root in layout["replaced"]}
            twin = layouts[1]
            moved = {(root, old) for root, old in zip(twin["runtime"], twin["ordinary"], strict=True) if root != old}
            different = moved.symmetric_difference(map(tuple, self.line_references))
            if different:
                raise ValueError(f"lineReferences disagree with layoutPaths: {sorted(different)}")
            self.known = StorePaths.layout(layouts, "runtime")
            self.donor_paths = None
            if given.get("debugBuild"):
                self.donor_paths = StorePaths.layout(layouts, "donorRuntime")
                assert (given["measuredStack"] in layouts[0]["donorRuntime"] and given["twinStack"] in layouts[1]["runtime"]
                        and given["debugBuild"] in layouts[1]["donorRuntime"]), "wrong layout paths for debugBuild"
        else:
            self.known = StorePaths([[given[f"{side}App"], *inputs]
                                     for side, inputs in zip(("measured", "twin"), self.archives)])
            self.donor_paths = self.known

    def fail(self, label, measured, twin, reasons):
        self.failures.append("\n  ".join([f"{label}: {len(reasons)} difference(s)", f"measured {measured}",
                                          f"twin {twin}", *reasons]))

    def report(self, masked):
        for reason, count in masked.items():
            print(f"masked {count} {reason}")

    def dependency_error(self, measured, twin):
        """A dependency from either side of a paired input must resolve to the corresponding file on both."""
        for path in (measured, twin):
            for root in (path, *map(str, Path(path).parents)):
                if root in self.replaced:
                    return f"dependency resolves to an unshifted package: {root}"
                pair = self.dependencies.get(root)
                if pair:
                    expected = tuple(package + path[len(root):] for package in pair)
                    if (measured, twin) != expected:
                        return f"expected dependency pair {expected[0]} and {expected[1]}"
        return None

    def pair(self, label, measured, twin, direct=False):
        """Compares one pair, and returns what both need: [(name, measured, twin)]."""
        # Both DT_NEEDED and LD_PRELOAD arrive here as real paths, including ones already seen directly.
        if not direct and (error := self.dependency_error(measured, twin)):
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
            differences, masked = compare(ours, theirs, self.known)
            required = []
            if twin == self.programs[1][0] or theirs.executable():
                required.append("main")
            if os.path.basename(twin) == "libdemikernel.so":
                required.append("demi_socket")
            reference = ordinary_path(twin, self.line_references)
            if self.known.numbered and twin == self.programs[1][0] and not reference:
                differences.append("no ordinary line reference for the numbered program")
            share, without, missing = coverage(theirs, required, reference, self.line_references)
            differences.extend(missing)
            if differences:
                self.fail(label, measured, twin, differences)
            else:
                text = hashlib.sha256(ours.sections[".text"].data()).hexdigest() if ".text" in ours.sections else "none"
                print(f"same {label} {measured} {twin} .text={text} lines={100 * share:.1f}%")
                self.report(masked)
                if without:
                    print(f"  {len(without)} functions without lines, the largest: {' '.join(without[:8])}")
        return self.needed(label, both, (measured, twin))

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
            differences, masked = compare(load(library), donor, self.donor_paths, debug_build=True)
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

    def immediate_elf(self, pieces, path=b""):
        data = bytearray(self.OWN.read_bytes())
        text = Elf(bytes(data)).sections[".text"]
        start = text["sh_offset"]
        self.assertLessEqual(len(pieces), text["sh_size"])
        data[start:start + len(pieces)] = pieces
        return Elf(bytes(data) + b"\0" + path + b"\0")

    def immediate(self, path, size=8, offset=0):
        """Two pieces of a path in .text, with the whole path elsewhere in the file as a decoy."""
        path = os.fsencode(path)
        pieces = b"".join(b"\x48\xb8" + path[i:i + size] for i in (HASH + offset, HASH + offset + size))
        return self.immediate_elf(pieces, path)

    def packed_path(self, path, size=8, prefix=0):
        """Copy a string to (%rdi) with movl, movabs and a store, or movdqu via an inline 16-byte literal."""
        string = b"x" * prefix + path + b"/lib\0"
        code = b""
        for offset in range(0, len(string), size):
            chunk = string[offset:offset + size].ljust(size, b"\0")
            disp = bytes([offset])
            if size == 4:
                code += b"\xc7\x47" + disp + chunk
            elif size == 8:
                code += b"\x48\xb8" + chunk + b"\x48\x89\x47" + disp
            else:
                code += b"\xf3\x0f\x6f\x05\x02\0\0\0\xeb\x10" + chunk + b"\xf3\x0f\x7f\x47" + disp
        return code

    UNMOVED = (b"/nix/store/1r4l0ml67smnxb4abbym0mhl3m8bfzg6-jemalloc-5.3.0",
               b"/nix/store/4kdgd688iyd0anzjrs4hchazbzcm68xb-jemalloc-5.3.0")
    SHIFTED = (b"/nix/store/0y0a237sanqm3l1q0j1pn9wr6xzi7nbm-dpdk-25.11",
               b"/nix/store/387myfsb6jygi5l26gp2jzld5646z9ph-dpdk-25.11")
    REPLACED = (b"/nix/store/42pzy4ahwk8p41hwfmz2nldgvsdws8q1-dpdk-25.11",
                b"/nix/store/9g2b8fcf4y04ijvfzaa7bkjf01nr7m0k-dpdk-25.11")

    def test_packed_store_paths(self):
        layout = StorePaths(zip(self.UNMOVED, self.SHIFTED), self.REPLACED)
        for size in (4, 8, 16):
            for prefix in range(size):
                for what, paths, known in (("ordinary", self.UNMOVED, StorePaths()), ("unmoved", self.UNMOVED, layout),
                                           ("shifted", self.SHIFTED, layout), ("stale", self.REPLACED, layout)):
                    with self.subTest(size=size, prefix=prefix, what=what):
                        code = [self.immediate_elf(self.packed_path(path, size, prefix), path) for path in paths]
                        differences, masked = compare(*code, known)
                        if what == "stale":
                            self.assertTrue(differences)
                            self.assertFalse(masked)
                        else:
                            self.assertEqual(differences, [])
                            self.assertTrue(masked)

    def test_repeated_words_and_short_name(self):
        # A measured word can occur at several offsets with a different twin word at each.
        paths = [b"/nix/store/" + value + b"-x" for value in (b"1" * 32, b"23456789" * 4)]
        for prefix in range(4):
            with self.subTest(prefix=prefix):
                code = [self.immediate_elf(self.packed_path(path, 4, prefix), path) for path in paths]
                self.assertEqual(compare(*code)[0], [])
        self.assertIsNone(store_path_piece(b"1-x/", b"9-x/", 0, [paths]))

    def test_isolated_hash_edges(self):
        truncated = [(b"/nix/store/a", b"/nix/store/b")]
        self.assertIsNone(store_path_piece(b"re/a" + bytes(64), b"re/b" + bytes(64), 3, truncated))
        paths = [self.UNMOVED]
        for count in (1, 2, 3):
            for start in (HASH + count - 4, NAME - count):
                with self.subTest(count=count, start=start):
                    left, right = (b"\xc7\x47\x04" + path[start:start + 4] for path in paths[0])
                    at = first_difference(left, right, 0)
                    self.assertIsNone(store_path_piece(left, right, at, paths))
                    # A separate, valid copy elsewhere in this section cannot vouch for the fragment.
                    copies = [self.packed_path(path) for path in self.UNMOVED]
                    if start < HASH:
                        left, right = left + copies[0], right + copies[1]
                    else:
                        left, right = copies[0] + left, copies[1] + right
                        at += len(copies[0])
                    self.assertIsNone(store_path_piece(left, right, at, paths))

    def test_wrong_packed_store_paths(self):
        measured, twin = self.UNMOVED
        other, debug = self.SHIFTED
        pack = self.packed_path
        for replaced in (None, self.REPLACED):
            known = StorePaths(zip(self.UNMOVED, self.SHIFTED), replaced)
            for what, left, right in (
                    ("stale", pack(self.REPLACED[0]), pack(debug)),
                    ("reversed", pack(twin), pack(measured)),
                    ("swapped shifts", pack(debug), pack(other)),
                    ("crossed", pack(measured), pack(debug)),
                    ("mixed", pack(measured[:24] + other[24:32] + measured[32:]),
                     pack(twin[:24] + debug[24:32] + twin[32:])),
                    ("swapped", pack(measured), pack(twin[:16] + twin[24:32] + twin[16:24] + twin[32:])),
                    ("store opcode", pack(measured), pack(twin).replace(b"\x48\x89\x47\x18", b"\x49\x89\x47\x18"))):
                with self.subTest(what=what, numbered=known.numbered):
                    differences, _ = compare(self.immediate_elf(left), self.immediate_elf(right), known)
                    self.assertTrue(differences)

    def test_layout_path_pieces(self):
        self.package("")
        measured, twin, old, debug, wrong = [f"/nix/store/{digit * 16}-plugin" for digit in ("12", "34", "56", "78", "90")]
        # A propagated archive input is absent from the relink's nix-support/. Its shifted counterpart
        # is known only from the layout map. The ELF also names the path that supplied the immediate.
        support = self.root / "nix-support"
        support.mkdir()
        (support / "propagated-build-inputs").write_text(debug)
        check = Check(dict(program="app", measuredApp=self.root, twinApp=self.root,
                           measuredInputs=old, twinInputs=str(self.root), lineReferences=json.dumps([[twin, debug]]),
                           layoutPaths=json.dumps([dict(runtime=[measured], ordinary=[old], replaced=[old]),
                                                   dict(runtime=[twin], ordinary=[debug], replaced=[debug])])))
        self.assertIn(debug, check.archives[1])
        for size in (4, 8, 16):
            code = {path: self.immediate(path, size) for path in (measured, twin, old, debug, wrong)}
            differences, masked = compare(code[measured], code[twin], check.known)
            self.assertEqual(differences, [])
            self.assertEqual(sum(masked.values()), 2)
            for left, right in ((old, debug), (old, twin), (measured, debug), (twin, measured),
                                (measured, wrong), (wrong, twin)):
                with self.subTest(size=size, left=left, right=right):
                    differences, masked = compare(code[left], code[right], check.known)
                    self.assertTrue(differences)
                    self.assertFalse(masked)
        self.assertTrue(compare(self.immediate(measured), self.immediate(twin, offset=1), check.known)[0])

    def test_identical_unshifted_pieces(self):
        measured, twin, old = [f"/nix/store/{digit * 32}-plugin" for digit in "123"]
        known = StorePaths(([measured], [twin]), [old])
        stale = self.immediate(old)
        self.assertIn("unshifted " + old, compare(stale, stale, known)[0][0])
        short = self.immediate(old, 4)
        self.assertEqual(compare(short, short, known), ([], {}))
        with self.assertRaisesRegex(AssertionError, "unshifted layout paths"):
            StorePaths(([measured], [old]), [old])

    def test_ambiguous_path_pairs(self):
        measured, twin, other, old = [f"/nix/store/{digit * 32}-plugin" for digit in "1234"]
        ours, theirs = self.immediate(measured), self.immediate(twin)
        self.assertFalse(compare(ours, theirs)[0])  # ordinary, one path of this name per ELF
        for sides in (([measured, other], [twin]), ([measured], [twin, other])):
            for replaced in (None, [old]):
                differences, masked = compare(ours, theirs, StorePaths(sides, replaced))
                self.assertTrue(differences)
                self.assertFalse(masked)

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
        # Neither the order of the lists nor extra paths in the files can supply a correspondence.
        self.assertCountEqual(paths.pairs(self.immediate(old), self.immediate(debug)), [
            (dpdk.encode(), debug_dpdk.encode()), (jemalloc.encode(), debug_jemalloc.encode())])
        for left, right in ((dpdk, debug_dpdk), (jemalloc, debug_jemalloc)):
            self.assertFalse(compare(self.immediate(left), self.immediate(right), paths)[0])
        for left, right in ((debug_dpdk, dpdk), (debug_jemalloc, jemalloc), (dpdk, debug_jemalloc), (old, debug)):
            with self.subTest(left=left, right=right):
                differences, masked = compare(self.immediate(left), self.immediate(right), paths)
                self.assertTrue(differences)
                self.assertFalse(masked)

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
                     lineReferences=json.dumps([[graft, debug], [debug_dpdk, old_dpdk]]))
        check = Check(given)
        for paths, right, wrong in ((check.known, graft, donor), (check.donor_paths, donor, graft)):
            with self.subTest(right=right):
                self.assertCountEqual(paths.pairs(self.immediate(measured), self.immediate(wrong)), [
                    (measured.encode(), right.encode()), (dpdk.encode(), debug_dpdk.encode())])
                self.assertFalse(compare(self.immediate(measured), self.immediate(right), paths)[0])
                differences, masked = compare(self.immediate(measured), self.immediate(wrong), paths)
                self.assertTrue(differences)
                self.assertFalse(masked)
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
