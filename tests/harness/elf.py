"""A pure-Python reader of the ELF64 little-endian files and ar archives a plugin's
build-identity checks inspect on the host (plugin.HostPlugin.check_build): no
binutils on the host, nothing is run.

Standard library only.
"""
from dataclasses import dataclass, field
from pathlib import Path
import struct

SHT_SYMTAB, SHT_DYNAMIC, SHT_NOTE, SHT_DYNSYM = 2, 6, 7, 11
DT_NEEDED, DT_RPATH, DT_RUNPATH = 1, 15, 29
NT_GNU_BUILD_ID = 3


class ElfError(ValueError):
    pass


def require(value, message):
    if not value:
        raise ElfError(message)


@dataclass
class Elf:
    """defined: named, defined symbols of .symtab and .dynsym; exported: those of
    .dynsym; imported: undefined symbols of .dynsym; needed and runpath: DT_NEEDED
    and DT_RUNPATH (or DT_RPATH) entries; build_id: the GNU build ID or None."""
    defined: set = field(default_factory=set)
    exported: set = field(default_factory=set)
    imported: set = field(default_factory=set)
    needed: list = field(default_factory=list)
    runpath: list = field(default_factory=list)
    build_id: str = None


def string(data, base, end, offset):
    stop = data.index(b"\0", base + offset, end)
    return data[base + offset:stop].decode(errors="replace")


def parse(data, what="data"):
    """The Elf of an ELF64 little-endian image."""
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, f"{what} is not a little-endian ELF64 file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    found = Elf()
    for _, kind, _, _, offset, size, link, _, _, entsize in sections:
        if kind in (SHT_SYMTAB, SHT_DYNSYM):
            strings = sections[link]
            base, end = strings[4], strings[4] + strings[5]
            for at in range(offset, offset + size, entsize or 24):
                st_name, _, _, st_shndx = struct.unpack_from("<IBBH", data, at)
                if not st_name:
                    continue
                name = string(data, base, end, st_name)
                if st_shndx:  # defined (not SHN_UNDEF)
                    found.defined.add(name)
                    if kind == SHT_DYNSYM:
                        found.exported.add(name)
                elif kind == SHT_DYNSYM:
                    found.imported.add(name)
        elif kind == SHT_DYNAMIC:
            strings = sections[link]
            base, end = strings[4], strings[4] + strings[5]
            for at in range(offset, offset + size, entsize or 16):
                tag, value = struct.unpack_from("<qQ", data, at)
                if tag == DT_NEEDED:
                    found.needed.append(string(data, base, end, value))
                elif tag in (DT_RPATH, DT_RUNPATH):
                    found.runpath += [entry for entry in string(data, base, end, value).split(":") if entry]
        elif kind == SHT_NOTE:
            at = offset
            while at + 12 <= offset + size:
                namesz, descsz, note = struct.unpack_from("<III", data, at)
                owner = data[at + 12:at + 12 + namesz].rstrip(b"\0")
                desc = at + 12 + (namesz + 3) // 4 * 4
                if owner == b"GNU" and note == NT_GNU_BUILD_ID:
                    found.build_id = data[desc:desc + descsz].hex()
                at = desc + (descsz + 3) // 4 * 4
    return found


def read(path):
    return parse(Path(path).read_bytes(), str(path))


def elf_identity(path):
    """(defined symbol names of .symtab and .dynsym, GNU build ID or None) of an ELF64 little-endian file."""
    found = read(path)
    return found.defined, found.build_id


def resolve(path, found):
    """{NEEDED name: resolved path} through RUNPATH ($ORIGIN expanded), as the loader
    would, without running it: every library must come from RUNPATH."""
    origin = str(Path(path).parent)
    runpath = [entry.replace("$ORIGIN", origin) for entry in found.runpath]
    libraries = {}
    for name in found.needed:
        hits = [Path(entry) / name for entry in runpath if (Path(entry) / name).exists()]
        require(hits, f"NEEDED {name} not found in RUNPATH")
        libraries[name] = hits[0].resolve()
    return libraries


def archive_symbols(path):
    """The global symbols an ar archive's index (its '/' member) says it defines."""
    data = Path(path).read_bytes()
    require(data[:8] == b"!<arch>\n", f"{path} is not an ar archive")
    at = 8
    while at + 60 <= len(data):
        header = data[at:at + 60]
        name, size = header[:16].decode(errors="replace").rstrip(), int(header[48:58])
        body = data[at + 60:at + 60 + size]
        if name in ("/", "/SYM64/"):
            width = 8 if name == "/SYM64/" else 4
            count = int.from_bytes(body[:width], "big")
            names = body[width + count * width:].split(b"\0")[:count]
            return {n.decode(errors="replace") for n in names}
        at += 60 + size + size % 2
    return set()


__all__ = ["Elf", "ElfError", "archive_symbols", "elf_identity", "parse", "read", "resolve"]
