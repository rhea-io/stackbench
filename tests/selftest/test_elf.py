"""The host-side ELF and ar reader of the build-identity checks (harness/elf.py)."""
from pathlib import Path
import shutil
import tempfile
import unittest

from selftest.support import ar_archive, elf_image
from harness import elf


class ElfTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_symbols_libraries_and_the_build_id(self):
        path = self.tmp / "a.out"
        path.write_bytes(elf_image(defined=("main", "mux_socket"), exported=("api",), imported=("vppcom_x",),
                                   needed=("libvppcom.so", "libc.so.6"), runpath="$ORIGIN/../lib:/nix/store/x/lib",
                                   build_id=b"\xab\xcd" * 10))
        found = elf.read(path)
        self.assertEqual(found.defined, {"main", "mux_socket", "api"})
        self.assertEqual(found.exported, {"api"})
        self.assertEqual(found.imported, {"vppcom_x"})
        self.assertEqual(found.needed, ["libvppcom.so", "libc.so.6"])
        self.assertEqual(found.runpath, ["$ORIGIN/../lib", "/nix/store/x/lib"])
        self.assertEqual(found.build_id, "abcd" * 10)
        self.assertEqual(elf.elf_identity(path), (found.defined, found.build_id))
        path.write_bytes(elf_image(defined=("x",), build_id=None))
        self.assertIsNone(elf.read(path).build_id)
        path.write_bytes(b"#!/bin/sh\n")
        with self.assertRaisesRegex(ValueError, "not a little-endian ELF64"):
            elf.read(path)

    def test_needed_libraries_resolve_through_runpath_only(self):
        (self.tmp / "bin").mkdir()
        (self.tmp / "lib").mkdir()
        (self.tmp / "lib/libvppcom.so").write_bytes(b"")
        path = self.tmp / "bin/haproxy"
        path.write_bytes(elf_image(needed=("libvppcom.so",), runpath="$ORIGIN/../lib"))
        self.assertEqual(elf.resolve(path, elf.read(path)), {"libvppcom.so": (self.tmp / "lib/libvppcom.so").resolve()})
        path.write_bytes(elf_image(needed=("libvppcom.so",), runpath="/nonexistent"))
        with self.assertRaisesRegex(ValueError, "NEEDED libvppcom.so not found in RUNPATH"):
            elf.resolve(path, elf.read(path))

    def test_archive_index(self):
        path = self.tmp / "libx.a"
        path.write_bytes(ar_archive(["ff_init", "ff_socket"], members=(("a.o", b"odd"), ("b.o", b"even"))))
        self.assertEqual(elf.archive_symbols(path), {"ff_init", "ff_socket"})
        path.write_bytes(b"!<arch>\n")
        self.assertEqual(elf.archive_symbols(path), set())
        path.write_bytes(b"not an archive")
        with self.assertRaisesRegex(ValueError, "not an ar archive"):
            elf.archive_symbols(path)


if __name__ == "__main__":
    unittest.main()
