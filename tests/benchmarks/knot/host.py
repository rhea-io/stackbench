"""Knot's host side: one variant per stack (.#benchmarks.knot.<stack>), today's DNS
workload and budgets, and the build-identity checks of
benchmarks/knot/tests/build_matrix.py before any VM boots.

    tests/run.py --benchmark knot --all --workers 1,2 --pf PF --out DIR
"""
import hashlib
import json
import os
from pathlib import Path
import struct

from harness.plugin import Budget, HostPlugin, Variant
import stacks

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "benchmarks/knot/source.json"
PORT = 5353
IDLE_MS = 700
MAX_CLIENTS = 16
# Seastar's churn: more connections than its old per-owner handle cap.
CHURN_STACKS = ("seastar",)
CHURN_SECONDS = 600
CLIENT_SECONDS = 120
STOP_SECONDS = 20
# Symbols of the real engine and transport (build_matrix.py).
SYMBOLS = ("kb_answer", "kb_backend", "knot_pkt_parse", "process_query_layer", "mux_socket", "stack_workers_start")


def churn(case):
    return 65536 * case.owners + 1024 if case.stack in CHURN_STACKS else 0


class BuildError(ValueError):
    pass


def require(value, message):
    if not value:
        raise BuildError(message)


def elf_identity(path):
    """(defined symbol names of .symtab and .dynsym, GNU build ID or None) of an ELF64 little-endian file."""
    data = Path(path).read_bytes()
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, f"{path} is not a little-endian ELF64 file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    symbols, build_id = set(), None
    for name, kind, _, _, offset, size, link, _, _, entsize in sections:
        if kind in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            strings = sections[link]
            base, end = strings[4], strings[4] + strings[5]
            for at in range(offset, offset + size, entsize or 24):
                st_name, _, _, st_shndx = struct.unpack_from("<IBBH", data, at)
                if st_name and st_shndx:  # named and defined (not SHN_UNDEF)
                    stop = data.index(b"\0", base + st_name, end)
                    symbols.add(data[base + st_name:stop].decode(errors="replace"))
        elif kind == 7:  # SHT_NOTE
            at = offset
            while at + 12 <= offset + size:
                namesz, descsz, note = struct.unpack_from("<III", data, at)
                owner = data[at + 12:at + 12 + namesz].rstrip(b"\0")
                desc = at + 12 + (namesz + 3) // 4 * 4
                if owner == b"GNU" and note == 3:  # NT_GNU_BUILD_ID
                    build_id = data[desc:desc + descsz].hex()
                at = desc + (descsz + 3) // 4 * 4
    return symbols, build_id


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as binary:
        for chunk in iter(lambda: binary.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_identity(case, built, source):
    """The installed build against benchmarks/knot/source.json and the evaluated
    variant (its passthru backendLibs and custom_dpdk, when the stack has them)."""
    output = Path(built["variant"])
    executable = output / "bin/knot-bench"
    require(executable.is_file() and os.access(executable, os.X_OK), f"{case.name}: {executable} is not an executable")
    info = json.loads((output / "share/knot/build.json").read_text())
    provenance = json.loads(Path(source).read_text())
    require(info.get("schema_version") == 1 and info.get("version") == provenance["version"],
            f"{case.name}: release metadata {info.get('version')!r}, source.json has {provenance['version']!r}")
    require(info.get("release_sha256") == provenance["release"]["sha256"], f"{case.name}: release checksum mismatch")
    require(info.get("backend") == case.variant.name, f"{case.name}: installed backend {info.get('backend')!r}")
    passthru = built.get("passthru", {})
    if "backendLibs" in passthru:
        require(info.get("backendLibs") == passthru["backendLibs"],
                f"{case.name}: installed backendLibs {info.get('backendLibs')} is not {passthru['backendLibs']}")
    else:
        require(info.get("backendLibs") is None, f"{case.name}: installed backendLibs {info.get('backendLibs')}")
    if "custom_dpdk" in passthru:
        require(info.get("custom_dpdk") == passthru["custom_dpdk"],
                f"{case.name}: installed custom_dpdk {info.get('custom_dpdk')} is not {passthru['custom_dpdk']}")
    if info.get("backendLibs") is not None:
        require(Path(info["backendLibs"]).is_dir(), f"{case.name}: missing native stack root {info['backendLibs']}")
    dpdk = Path(info.get("custom_dpdk") or "/nonexistent")
    require((dpdk / "lib/pkgconfig/libdpdk.pc").is_file() or (dpdk / "lib64/pkgconfig/libdpdk.pc").is_file(),
            f"{case.name}: missing matching DPDK root {dpdk}")
    symbols, build_id = elf_identity(executable)
    missing = [s for s in SYMBOLS if s not in symbols]
    require(not missing, f"{case.name}: missing real engine/transport symbols {missing}")
    # Recorded, as today: Nix's linker adds no build ID unless asked to.
    return dict(executable=str(executable), executable_sha256=sha256(executable), elf_build_id=build_id,
                version=info["version"], release_sha256=info["release_sha256"], backend=info["backend"],
                backendLibs=info.get("backendLibs"), custom_dpdk=info.get("custom_dpdk"))


class KnotPlugin(HostPlugin):
    name = "knot"
    attribute = ("tests", "benchmarks", "knot")
    guest_roots = ("guest",)
    variants = tuple(Variant(stack, stack, ("benchmarks", "knot", stack)) for stack in stacks.STACKS)
    ports = (PORT,)

    def __init__(self):
        self.identities = {}

    def client_seconds(self, case):
        return CLIENT_SECONDS + (CHURN_SECONDS if churn(case) else 0)

    def budget(self, case):
        return Budget(ready=90, client=self.client_seconds(case) + 30, stop=STOP_SECONDS + 20, refuse=30, prepare=30)

    def stack_options(self, case):
        # TAS is ready with exactly one fast-path thread per owner.
        return {"tas_ready": "exact"}

    def check_build(self, case, built, commands):
        self.identities[case.name] = build_identity(case, built, SOURCE)

    def guest_config(self, case, built):
        return dict(idle_ms=IDLE_MS, max_clients=MAX_CLIENTS, churn=churn(case), churn_seconds=CHURN_SECONDS,
                    client_seconds=self.client_seconds(case), stop_seconds=STOP_SECONDS,
                    build=self.identities.get(case.name))


PLUGIN = KnotPlugin()
