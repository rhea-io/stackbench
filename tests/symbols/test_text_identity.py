"""Focused ELF fixtures for text-identity.py. Run with pyelftools, a C compiler and GNU objcopy."""
import contextlib
import io
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
import unittest

identity = runpy.run_path(str(Path(__file__).resolve().parents[2] / "text-identity.py"))
load = identity["load"]


def compile_elf(path, source, *flags):
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([os.environ.get("CC", "gcc"), "-O2", "-gdwarf-5", "-x", "c", "-", "-o", path, *flags],
                   check=True, text=True, input=source)


def objcopy(source, dest, *args):
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["objcopy", *args, source, dest], check=True)


class Identity(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.given = {"program": "app", "debugBuild": "", "layoutPaths": ""}
        for side in ("measured", "twin"):
            for key in ("App", "Stack"):
                self.given[side + key] = str(self.root / (side + key))
            self.given[side + "Dpdk"] = self.given[side + "Inputs"] = ""
        self.build("App", "bin/app", "int main(void) { return 0; }")

    def build(self, package, name, source, *flags):
        twin = Path(self.given["twin" + package], name)
        compile_elf(twin, source, *flags)
        objcopy(twin, Path(self.given["measured" + package], name), "--strip-debug")
        return twin

    def check(self, error=None):
        with contextlib.redirect_stdout(io.StringIO()):
            failures = identity["Check"](self.given).run()
        if error is None:
            self.assertEqual(failures, [])
        else:
            self.assertIn(error, "\n".join(failures))

    def donor(self):
        name = "lib/libdemikernel.so"
        graft = self.build("Stack", name, "int demi_socket(void) { return 1; }", "-shared", "-fPIC")
        donor = self.root / "donor" / name
        self.given["debugBuild"] = str(self.root / "donor")
        donor.parent.mkdir(parents=True)
        shutil.copyfile(graft, donor)
        return donor, graft

    def test_donor_association(self):
        donor, _ = self.donor()
        self.check()
        donor.rename(donor.with_name("unrelated.so"))
        self.check("expected matching nonempty ELF sets")
        donor.with_name("unrelated.so").unlink()
        self.check("expected matching nonempty ELF sets")
        self.given["debugBuild"] = ""
        self.check("expected matching nonempty ELF sets")
        self.given["debugBuild"] = self.given["twinStack"]
        self.check("expected a separate donor")

    def test_donor_code_and_suffixed_sections(self):
        donor, graft = self.donor()
        extra = self.root / "extra"
        extra.write_bytes(b"123")
        section = f".debug_alt.1-2={extra}"
        objcopy(graft, donor, "--add-section", section)
        self.check(".debug_alt.1-2: graft")
        shutil.copyfile(donor, graft)
        self.check()
        extra.write_bytes(b"124")
        objcopy(graft, donor, "--update-section", section)
        self.check(".debug_alt.1-2: graft")
        code = bytearray(graft.read_bytes())
        code[load(graft).sections[".text"]["sh_offset"]] ^= 1
        donor.write_bytes(code)
        self.check(".text: 1 of")

    def test_stripped_symbols_with_line_table(self):
        path = self.build("Stack", "lib/stack.so", "int f(void) { return 1; }", "-shared", "-fPIC")
        objcopy(path, self.root / "stripped", "--strip-all", "--keep-section=.debug_*")
        (self.root / "stripped").replace(path)
        self.assertTrue(load(path).debug_sections()[".debug_line"])
        self.check("no sized function symbols")
        self.given["measuredStack"] = self.given["twinStack"]
        self.check("no sized function symbols")

    def test_only_positive_rows_in_each_sequence_count(self):
        path = self.build("Stack", "lib/stack.so", "int f(void) { return 42; }", "-shared", "-nostdlib", "-fPIC")
        elf = load(path)
        (start, size, _), = elf.functions()
        self.assertGreaterEqual(size, 5)
        dwarf = elf.elf.get_dwarf_info()
        program = dwarf.line_program_for_CU(next(dwarf.iter_CUs()))
        data = bytearray(elf.debug_sections()[".debug_line"][:program.program_start_offset])

        def row(offset, delta):
            # DW_LNE_set_address, DW_LNS_set_file (DWARF 5), DW_LNS_advance_line, DW_LNS_copy.
            return b"\x00\x09\x02" + struct.pack("<Q", start + offset) + b"\x04\x00\x03" + bytes([delta & 0x7f, 1])

        end = b"\x00\x01\x01"  # DW_LNE_end_sequence at the current PC
        # Positive rows at [0, 1) and [4, 5), line zero at [1, 3), no sequence at [3, 4).
        data += row(0, 0) + row(1, -1) + row(3, 1) + end + row(4, 0) + row(5, 0) + end
        struct.pack_into("<I", data, 0, len(data) - 4)
        (self.root / "lines").write_bytes(data)
        changed = self.root / "changed"
        objcopy(path, changed, "--update-section", f".debug_line={self.root / 'lines'}")
        self.assertEqual(identity["coverage"](load(changed), ["f"]), (2 / size, [], []))

    def test_line_program_moved_without_changing_cu(self):
        for package, name, symbol, flags in (("Stack", "lib/stack.so", "f", ["-shared", "-fPIC"]),
                                             ("Stack", "bin/daemon", "main", []), ("App", "bin/app", "main", [])):
            with self.subTest(name=name):
                source = f"int {symbol}(void) {{ return 0; }}"
                if symbol == "main":
                    source += "\nint helper(void) { return 42; }"
                path = self.build(package, name, source, "-ffunction-sections", *flags)
                self.check()
                elf = load(path)
                address, = [pc for pc, _, fn in elf.functions() if fn == symbol]
                # Move only DW_LNE_set_address. The CU's low_pc and the code stay put.
                opcode = b"\x00\x09\x02" + struct.pack("<Q", address)
                section = elf.elf.get_section_by_name(".debug_line")
                pos = section["sh_offset"] + section.data().index(opcode) + 3
                changed = bytearray(elf.data)
                struct.pack_into("<Q", changed, pos, 0x70000000)
                path.write_bytes(changed)
                if symbol == "main":
                    # A real row in another function alone must not satisfy the executable check.
                    self.assertEqual(identity["coverage"](load(path), ["helper"])[2], [])
                self.check("entry of main()" if symbol == "main" else "no source line starts at any function entry")
                path.write_bytes(elf.data)


if __name__ == "__main__":
    unittest.main()
