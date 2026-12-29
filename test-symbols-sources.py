"""Local tests for symbols-sources.py with cc and pyelftools."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest


sources = runpy.run_path(str(Path(__file__).with_name("symbols-sources.py")))


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.twin = self.root / "bundle"
        self.src = self.twin / "share/rhea/sources"
        self.c = self.src / "app/source/app.c"
        self.c.parent.mkdir(parents=True)
        self.c.write_text('int main(void) {\n    return 0;\n}\n')
        self.elf = self.root / "runtime/bin/app"
        self.elf.parent.mkdir(parents=True)
        (self.twin / "bin").mkdir()
        (self.twin / "bin/app").symlink_to(self.elf)
        self.runtime = self.root / "runtime-paths"
        self.runtime.write_text(f"{self.elf.parent.parent}\n")
        self.identity = self.root / "identity"
        self.row = f"same bin/app /measured/bin/app {self.elf} .text=abc lines=100.0%\n"
        self.identity.write_text(self.row)
        self.moves = self.root / "moves"
        self.moves.touch()

    def compile(self, *flags, output=None):
        subprocess.run(["cc", *flags, "-fdebug-prefix-map=" + str(self.c.parent) + "=/build/source",
                        self.c, "-o", output or self.elf], check=True)

    def check(self, error=None):
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
            failed = sources["main"](self.twin, self.identity, self.runtime, self.moves)
        self.assertEqual(failed, bool(error), err.getvalue())
        if error:
            self.assertIn(error, err.getvalue())

    def test_dwarf_paths(self):
        entry = SimpleNamespace(name=b"app.c", dir_index=0)
        program = dict(version=4, include_directory=[b"inc"], file_entry=[entry])
        name = sources["source_name"]
        self.assertEqual(name(program, b"src", 1), "src/app.c")
        with self.assertRaisesRegex(ValueError, "file index"):
            name(program, b"src", 0)
        program.update(version=5, include_directory=[b"src", b"inc"])
        self.assertEqual(name(program, b"src", 0), "src/app.c")
        entry.dir_index = 1
        self.assertEqual(name(program, b"src", 0), "src/inc/app.c")
        entry.dir_index = 2
        with self.assertRaisesRegex(ValueError, "directory index"):
            name(program, b"src", 0)
        with self.assertRaisesRegex(ValueError, "escapes"):
            sources["look_up"](self.src, "../app/source/app.c")

    def test_nasm_links_only_named_files(self):
        lib = self.src / "intel-ipsec-mb/source/lib"
        for arch in ("avx2_t2", "avx2_t1", "include"):
            (lib / arch).mkdir(parents=True)
        names = ["avx2_t2/main.asm", "avx2_t1/other.asm", "include/cet.inc"]
        for name in [*names, "avx2_t1/unrelated.asm"]:
            (lib / name).write_text(name)
        prefix = "/build/source/lib/avx2_t2/"
        sources["nasm_aliases"]([prefix + name for name in names], lib)
        for name in names:
            self.assertEqual((lib / "avx2_t2" / name).resolve(strict=True), lib / name)
        self.assertFalse((lib / "avx2_t2/avx2_t1/unrelated.asm").exists())
        self.assertFalse((lib / "avx2_t2/avx2_t2/avx2_t2").exists())
        with self.assertRaisesRegex(ValueError, "NASM input"):
            sources["nasm_aliases"]([prefix + "include/absent.inc"], lib)

    def test_source_contents(self):
        for version in (4, 5):
            self.compile(f"-gdwarf-{version}")
            self.check()
        other = self.src / "another/source/app.c"
        other.parent.mkdir(parents=True)
        other.write_text("different\n" * 3)
        self.check("another text")
        other.unlink()
        for text in ("", "\n\n\n", "too short\n"):
            self.c.write_text(text)
            self.check("beyond the end")
        self.c.unlink()
        self.check("missing source")

    def test_no_lines(self):
        self.compile("-g0")
        self.check("no source lines")
        self.c.write_text('#line 0 "/build/source/app.c"\nint main(void) { return 0; }\n')
        self.compile("-g")
        self.check("no source lines")

    def test_direct_comparisons(self):
        self.compile("-g")
        runtime = self.elf.parent.parent
        daemon, driver = runtime / "stack/bin/daemon", runtime / "dpdk/lib/driver.so"
        wrapped = self.root / "measured/bin/.app-wrapped"
        for path in (daemon, driver, wrapped):
            path.parent.mkdir(parents=True)
        daemon.write_bytes(self.elf.read_bytes())
        self.compile("-g", "-shared", "-fPIC", output=driver)
        wrapped.write_bytes(self.elf.read_bytes())
        wrapped.with_name("app").write_text(f'exec "{wrapped}" "$@"\n')
        check = runpy.run_path(str(Path(__file__).with_name("text-identity.py")))["Check"]
        for measured in (runtime, wrapped.parent.parent):
            given = dict(program="app", debugBuild="", layoutPaths="", measuredApp=str(measured), twinApp=str(runtime))
            for side in ("measured", "twin"):
                given[side + "Stack"] = str(runtime / "stack")
                given[side + "Dpdk"] = str(runtime / "dpdk")
                given[side + "Inputs"] = ""
            with self.identity.open("w") as report, redirect_stdout(report):
                self.assertEqual(check(given).run(), [])
            self.assertEqual(sources["compared"](self.twin, self.identity, self.runtime), [self.elf, daemon, driver])
            self.check()

    def test_wrong_report(self):
        self.compile("-g")
        self.identity.write_text(self.row + f"same lib.so {self.elf} {self.elf} .text=abc\n")
        with self.assertRaisesRegex(ValueError, "not a compared ELF"):
            self.check()
        for report in ("", "shared bin/app /unrelated\n", "same bin/app malformed\n"):
            self.identity.write_text(report)
            with self.assertRaises(ValueError):
                self.check()
        other = self.root / "other"
        other.write_bytes(self.elf.read_bytes())
        self.identity.write_text(self.row + f"same lib.so /measured/lib.so {other} .text=abc\n")
        with self.assertRaisesRegex(ValueError, "not a compared ELF"):
            self.check()
        self.identity.write_text(self.row.replace(str(self.elf), str(other)))
        self.runtime.write_text(f"{self.root}\n")
        with self.assertRaisesRegex(ValueError, "is not .*bin/app"):
            self.check()

    def test_rust_sources(self):
        for name in (f"/rustc/{'a' * 40}/library/core/src/lib.rs", "/rust/deps/libc-0.2.169/src/lib.rs",
                     "/build/source/target/release/build/demikernel-dpdk-bindings-abc/out/bindings.rs"):
            path = self.src / "rust" / name.removeprefix("/build").lstrip("/")
            path.parent.mkdir(parents=True)
            self.c.write_text(f'#line 1 "{name}"\nint main(void) {{ return 0; }}\n')
            self.compile("-g")
            self.check("missing source")
            path.write_bytes(b"")
            self.check("beyond the end")
            path.write_text("fn main() {}\n")
            self.check()

    def test_header_names(self):
        old, new = self.root / "ordinary-dpdk", self.root / "shifted-dpdk"
        self.moves.write_text(f"{old} {new}\n")
        header = old / "include/rte.h"
        header.parent.mkdir(parents=True)
        header.write_text("int main(void) { return 0; }\n")
        store = self.src / "dpdk/nix/store"
        store.mkdir(parents=True)
        alias = store / new.name
        alias.symlink_to(old)
        for package in (new.name, old.name, "another-dpdk"):
            self.c.write_text(f'#line 1 "/nix/store/{package}/include/rte.h"\n' + header.read_text())
            self.compile("-g")
            self.check(None if package == new.name else "missing source")
        for stale in (store / old.name, store / "another-dpdk"):
            stale.symlink_to(old)
            with self.assertRaisesRegex(ValueError, "stale header"):
                self.check()
            stale.unlink()
        alias.unlink()
        with self.assertRaisesRegex(ValueError, "header path"):
            self.check()
        alias.symlink_to(self.root)
        with self.assertRaisesRegex(ValueError, "header path"):
            self.check()
        alias.unlink()
        (store / old.name).symlink_to(old)
        self.moves.write_text(f"{old} {old}\n")
        with self.assertRaisesRegex(ValueError, "stale header"):
            self.check()


if __name__ == "__main__":
    unittest.main()
