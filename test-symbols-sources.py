"""Local tests for symbols-sources.py with cc and pyelftools."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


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
        (self.twin / "lib").mkdir()
        self.runtime = self.root / "runtime-paths"
        self.runtime.write_text(f"{self.elf.parent.parent}\n")
        self.identity = self.root / "identity"
        self.program = self.program_row("app")
        self.measured, self.sync, self.librow = self.library("libevalsync.so")
        self.link = self.twin / "lib" / self.sync.name
        self.link.symlink_to(self.sync)
        self.row = self.program + self.librow
        self.identity.write_text(self.row)
        self.moves = self.root / "moves"
        self.moves.touch()

    def compile(self, *flags, output=None, source=None):
        subprocess.run(["cc", *flags, "-fdebug-prefix-map=" + str(self.c.parent) + "=/build/source",
                        source or self.c, "-o", output or self.elf], check=True)

    def program_row(self, name):
        elf = self.elf.with_name(name)
        (self.twin / "bin" / name).symlink_to(elf)
        return f"same bin/{name} /measured/bin/{name} {elf} .text=abc lines=100.0%\n"

    def library(self, name):
        source = self.c.with_name("lib.c")
        source.write_text("int f(void) { return 0; }\n")
        debug = self.root / "runtime/shifted/lib" / name
        measured = self.root / "measured/lib" / name
        for path in (debug, measured):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.compile("-g", "-shared", "-fPIC", f"-Wl,-soname,{name}", source=source, output=debug)
        measured.write_bytes(debug.read_bytes())
        return measured, debug, f"same {name} {measured} {debug} .text=abc lines=100.0%\n"

    def compared(self, report):
        self.identity.write_text(report)
        return sources["compared"](self.twin, self.identity, self.runtime)

    def check(self, error=None):
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
            failed = sources["main"](self.twin, self.identity, self.runtime, self.moves)
        self.assertEqual(failed, bool(error), err.getvalue())
        if error:
            self.assertIn(error, err.getvalue())

    def test_dwarf_source_directories(self):
        files = [SimpleNamespace(name=b"app.c", dir_index=0),
                 SimpleNamespace(name=b"app.h", dir_index=1),
                 SimpleNamespace(name=b"api.h", dir_index=2),
                 SimpleNamespace(name=b"/lib/util.c", dir_index=0)]
        name = sources["source_name"]
        for version in (2, 3, 4, 5):
            with self.subTest(version=version):
                directories = [b"../inc", b"/usr/include"]
                if version == 5:
                    directories.insert(0, b"./src/build")
                program = dict(version=version, include_directory=directories, file_entry=files)
                first = 0 if version == 5 else 1
                paths = [name(program, b"src/build", first + i) for i in range(len(files))]
                self.assertEqual(paths, ["src/build/app.c", "src/inc/app.h", "/usr/include/api.h", "/lib/util.c"])

    def test_dwarf_paths(self):
        entry = SimpleNamespace(name=b"app.c", dir_index=0)
        program = dict(version=4, include_directory=[b"inc"], file_entry=[entry])
        name = sources["source_name"]
        self.assertEqual(name(program, b"src", 1), "src/app.c")
        with self.assertRaisesRegex(ValueError, "file index"):
            name(program, b"src", 0)
        program.update(version=5, include_directory=[b"src", b"inc"])
        self.assertEqual(name(program, b"src", 0), "src/app.c")
        self.assertEqual(name(program, b"", 0), "src/app.c")
        entry.dir_index = 1
        self.assertEqual(name(program, b"src", 0), "src/inc/app.c")
        entry.dir_index = 2
        with self.assertRaisesRegex(ValueError, "directory index"):
            name(program, b"src", 0)
        with self.assertRaisesRegex(ValueError, "escapes"):
            sources["look_up"](self.src, "../app/source/app.c")

    def go_lines(self, *units, build=b"path\tstackbench.local/gvisor/bridge\n", library="libgvisor_netstack.so"):
        # Minimal pyelftools programs, one file per unit. Preserve each unit until last_lines
        # has decided whether its rows can share a source path.
        class Program(dict):
            def get_entries(self):
                return [SimpleNamespace(state=SimpleNamespace(file=0, line=line, end_sequence=False))
                        for line in self["lines"]]

        def unit(offset, name=b"<autogenerated>", lines=(1,), directory=b".", package=b"main",
                 producer=b"Go cmd/compile go1.27.4; -shared regabi", language=22):
            top = dict(DW_AT_stmt_list=offset, DW_AT_name=package, DW_AT_language=language,
                       DW_AT_comp_dir=directory, DW_AT_producer=producer)
            die = SimpleNamespace(attributes={k: SimpleNamespace(value=v) for k, v in top.items()})
            program = Program(version=5, include_directory=[directory], lines=lines,
                              file_entry=[SimpleNamespace(name=name, dir_index=0)])
            return SimpleNamespace(cu_offset=offset, get_top_DIE=lambda: die, program=program)

        elf = self.root / library
        elf.touch()
        last_lines = sources["last_lines"]
        reader = Mock()
        reader.get_section_by_name.return_value.data.return_value = build
        dwarf = reader.get_dwarf_info.return_value
        dwarf.iter_CUs.return_value = [unit(i, **spec) for i, spec in enumerate(units)]
        dwarf.line_program_for_CU.side_effect = lambda u: u.program
        with patch.dict(last_lines.__globals__, ELFFile=lambda file: reader), redirect_stdout(StringIO()) as report:
            return last_lines(elf), report.getvalue()

    def test_go_synthetic_position(self):
        lines, report = self.go_lines({}, dict(name=b"bridge.go", lines=(7,)))
        self.assertEqual(lines, {"bridge.go": 7})
        self.assertIn("Go <autogenerated>:1 compilation units=1", report)
        for unit in [dict(lines=(1, 2)), dict(language=29), dict(producer=b"GNU C17 14.3.0"),
                     dict(producer=b"Go cmd/compile go1.27.40; -shared regabi"), dict(name=b"./<autogenerated>"),
                     dict(directory=b"/build/source"), dict(name=b"/build/<autogenerated>"), dict(name=b"<other>")]:
            with self.subTest(unit=unit):
                lines, report = self.go_lines(unit)
                self.assertTrue(lines)
                self.assertFalse(report)
        self.assertEqual(self.go_lines({}, dict(lines=(2,)))[0], {"<autogenerated>": 2})
        for other in [dict(build=b"path\tother/bridge\n"), dict(library="other.so")]:
            self.assertEqual(self.go_lines({}, **other), ({"<autogenerated>": 1}, ""))

    def test_cgo_unit_paths(self):
        go = dict(name=b"_cgo_gotypes.go", lines=(150, 484))
        self.assertEqual(self.go_lines(go)[0], {"_cgo_gotypes.go": 484})
        for package in (b"net", b"runtime/cgo"):
            with self.assertRaisesRegex(ValueError, "outside the Go bridge"):
                self.go_lines(go, dict(go, package=package))
        for name in (b"/build/_cgo_gotypes.go", b"/_cgo_gotypes.go"):
            with self.assertRaisesRegex(ValueError, f"{name.decode()} outside the Go bridge"):
                self.go_lines(dict(go, name=name))
        prologs = [b"main/abi", b"net/cgo_resnew", b"net/cgo_unix_cgo", b"net/cgo_unix_cgo_res"]
        for file, dirs in [(b"_cgo_export.c", [b"main", b"net"]), (b"cgo-gcc-prolog", prologs)]:
            unit = dict(name=file, lines=(46,), directory=b"/tmp/go-build", language=29, producer=b"GNU C17 14.3.0")
            with self.assertRaisesRegex(ValueError, "ambiguous cgo source"):
                self.go_lines(unit, unit)
            lines, _ = self.go_lines(*(dict(unit, directory=b"/build/cgo/" + d) for d in dirs))
            self.assertEqual(lines, {f"/build/cgo/{d.decode()}/{file.decode()}": 46 for d in dirs})

    def test_cgo_packaged_paths(self):
        for key in ("cgo/main/_cgo_export.c", "cgo/main/abi/cgo-gcc-prolog"):
            source = self.src / "gvisor-cgo" / key
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text("int bridge(void);\n")
            build = "/build/" + key
            gcc = dict(name=build.encode(), producer=b"GNU C17 14.3.0", language=29)
            self.assertEqual(sources["look_up"](self.src, build), {"gvisor-cgo": source})
            for name in (key, "/" + key):
                clang = dict(name=name.encode(), producer=b"clang version 19.1.7", language=29)
                self.assertEqual(self.go_lines(clang)[0], {name: 1})
                self.assertEqual(sources["look_up"](self.src, name), {"gvisor-cgo": source})
                with self.assertRaisesRegex(ValueError, "ambiguous cgo source") as raised:
                    self.go_lines(gcc, clang)
                self.assertIn(f" {build} ", str(raised.exception))
                self.assertIn(f" {name} ", str(raised.exception))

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

    def test_library_link(self):
        self.compile("-g")
        self.assertEqual(self.compared(self.row), [self.elf, self.sync])
        ordinary = self.root / "runtime/ordinary/lib" / self.sync.name
        ordinary.parent.mkdir(parents=True)
        ordinary.write_bytes(self.sync.read_bytes())
        with self.subTest("two providers"), self.assertRaises(ValueError):
            self.compared(self.row + self.librow.replace(str(self.sync), str(ordinary)))
        self.link.unlink()
        with self.subTest("missing"), self.assertRaises((ValueError, OSError)):
            self.compared(self.row)
        self.link.symlink_to(self.root / "missing")
        with self.subTest("dangling"), self.assertRaises((ValueError, OSError)):
            self.compared(self.row)
        self.link.unlink()
        self.link.write_bytes(self.sync.read_bytes())
        with self.subTest("regular file"), self.assertRaises(ValueError):
            self.compared(self.row)
        for target in (ordinary, self.measured):
            self.link.unlink()
            self.link.symlink_to(target)
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.compared(self.row)

    def test_library_provider(self):
        self.compile("-g")
        self.sync.write_text("not an ELF")
        with self.subTest("text"), self.assertRaises(ValueError):
            self.compared(self.row)
        self.sync.unlink()
        self.sync.mkdir()
        with self.subTest("directory"), self.assertRaises(ValueError):
            self.compared(self.row)

    def test_library_record(self):
        self.compile("-g")
        for record in ("", f"shared {self.sync.name} {self.sync}\n", self.librow * 2,
                       self.librow.replace("same libevalsync.so ", "same other.so ")):
            with self.subTest(record=record), self.assertRaises(ValueError):
                self.compared(self.program + record)
        self.measured.unlink()
        self.measured.symlink_to(self.sync)
        with self.assertRaisesRegex(ValueError, "measured library"):
            self.compared(self.row)

    def test_program_libraries(self):
        _, jemalloc, row = self.library("libjemalloc.so.2")
        shared = f"shared {jemalloc.name} {jemalloc}\n"
        link = self.twin / "lib" / jemalloc.name
        for name in ("h2o", ".memcached-wrapped", "mtd", ".mtd-wrapped"):
            elf = self.elf.with_name(name)
            self.compile("-g", output=elf)
            report = self.program_row(name) + self.librow
            if name in ("mtd", ".mtd-wrapped"):
                for label in (f"bin/{name}", f"bin/./{name}"):
                    with self.subTest(label=label, missing=jemalloc.name), self.assertRaises((ValueError, OSError)):
                        self.compared(report.replace(f"same bin/{name} ", f"same {label} ") + row)
                link.symlink_to(jemalloc)
                with self.subTest(name=name, shared=jemalloc.name), self.assertRaises(ValueError):
                    self.compared(report + shared)
                report += row
                self.assertEqual(self.compared(report), [elf, self.sync, jemalloc])
            else:
                report += shared
                self.assertEqual(self.compared(report), [elf, self.sync])
            self.link.unlink()
            with self.subTest(name=name, missing=self.sync.name), self.assertRaises((ValueError, OSError)):
                self.compared(report)
            self.link.symlink_to(self.sync)
            link.unlink(missing_ok=True)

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
                comparison = check(given)
                comparison.pair(self.sync.name, str(self.measured), str(self.sync))
                self.assertEqual(comparison.run(), [])
            self.assertEqual(sources["compared"](self.twin, self.identity, self.runtime),
                             [self.sync, self.elf, daemon, driver])
            self.check()

    def test_wrong_report(self):
        self.compile("-g")
        self.identity.write_text(self.row + f"same lib.so {self.elf} {self.elf} .text=abc\n")
        with self.assertRaisesRegex(ValueError, "not a compared ELF"):
            self.check()
        for report in ("", self.librow, "shared bin/app /unrelated\n" + self.librow,
                       self.row + "same bin/app malformed\n"):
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
