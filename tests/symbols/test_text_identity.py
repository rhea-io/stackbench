"""Focused ELF fixtures for text-identity.py. Run with pyelftools, a C compiler and GNU objcopy."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

identity = runpy.run_path(str(Path(__file__).resolve().parents[2] / "text-identity.py"))
load = identity["load"]


def compile_elf(path, source, *flags):
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([os.environ.get("CC", "gcc"), "-O2", "-gdwarf-5", "-x", "c", "-", "-o", path, *flags],
                   check=True, text=True, input=source)


def objcopy(source, dest, *args):
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["objcopy", *args, source, dest], check=True)


class Dependencies(unittest.TestCase):
    measured, twin, shared = [f"/nix/store/{digit * 32}-jemalloc-5.3.0" for digit in "123"]
    name = "libjemalloc.so.2"

    def setUp(self):
        # Only the loader search paths need an ELF. Use the running interpreter.
        exe = Path("/proc/self/exe").resolve()
        self.given = dict(program=exe.name, measuredApp=str(exe.parents[1]), twinApp=str(exe.parents[1]),
                          measuredInputs=self.measured, twinInputs=self.twin, layoutPaths="", debugBuild="",
                          measuredStack="", twinStack="", measuredDpdk="", twinDpdk="")

    def test_needed_input(self):
        check = identity["Check"](self.given)
        ours, theirs, other = [f"{root}/lib/{self.name}" for root in (self.measured, self.twin, self.shared)]
        self.assertIsNone(check.dependency_error(ours, theirs))
        for m, t in ((ours, ours), (theirs, theirs), (theirs, ours), (ours, other), (other, theirs),
                     (ours, f"{self.twin}/other/{self.name}")):
            with self.subTest(measured=m, twin=t):
                parents = [SimpleNamespace(dynamic=lambda p=p: ([self.name], [os.path.dirname(p)])) for p in (m, t)]
                with patch("os.path.exists", return_value=True):
                    pair, = check.needed("app", parents, ("measured", "twin"))
                self.assertEqual(pair, (self.name, m, t))
                check.pair(*pair)
                self.assertIn(f"expected dependency pair {ours} and {theirs}", check.failures.pop())
        self.assertEqual(check.shared, 0)

    def test_shared_inputs_and_external_libraries(self):
        self.given.update(measuredInputs=f"{self.measured} {self.shared}", twinInputs=f"{self.twin} {self.shared}")
        check = identity["Check"](self.given)
        for path in (f"{self.shared}/lib/{self.name}", f"{self.measured}-dev/lib/{self.name}",
                     f"/nix/store/{'4' * 32}-glibc/lib/libc.so.6"):
            self.assertIsNone(check.dependency_error(path, path))

    def test_preload_from_joined_package(self):
        left, right = [f"/nix/store/{digit * 32}-evalsync-cpp-0.1.0" for digit in "45"]
        self.given["dependencyPairs"] = json.dumps([[left, right]])
        check = identity["Check"](self.given)
        lib = left + "/lib/libevalsync.so"
        app = check.programs[0][0]
        check.programs = [(app, [], [lib]), (app, [], [lib])]
        check.seen.update([(app, app), (lib, lib)])  # A direct comparison cannot excuse a wrong preload.
        with contextlib.redirect_stdout(io.StringIO()):
            failure, = check.run()
        self.assertIn(right + "/lib/libevalsync.so", failure)

    def test_numbered_dependencies(self):
        left, right, old, debug = [f"/nix/store/{digit * 32}-intel-ipsec-mb-1.5" for digit in "4567"]
        layouts = [dict(runtime=[left, self.measured], ordinary=[old, self.measured], replaced=[old]),
                   dict(runtime=[right, self.twin], ordinary=[debug, self.twin], replaced=[debug])]
        self.given.update(dependencyPairs=json.dumps([[left, right]]), lineReferences=json.dumps([[right, debug]]),
                          layoutPaths=json.dumps(layouts))
        check = identity["Check"](self.given)
        lib = "/lib/libIPSec_MB.so.1.5.0"
        self.assertIsNone(check.dependency_error(left + lib, right + lib))
        self.assertIn("expected dependency pair", check.dependency_error(left + lib, left + lib))
        self.assertIn("unshifted package", check.dependency_error(old + lib, debug + lib))
        fixed = f"{self.measured}/lib/{self.name}"
        self.assertIn("expected dependency pair", check.dependency_error(fixed, fixed))

    def test_numbered_provider_sources(self):
        # Nix pairs the providers before adding the fixed runtime inputs. Each layout and the
        # line references can list them in a different order, including a provider behind a join.
        app, debug_app, old_app, ordinary_app = [f"/nix/store/{digit * 32}-app" for digit in "1234"]
        lib, debug_lib, old_lib, ordinary_lib = [f"/nix/store/{digit * 32}-evalsync" for digit in "5678"]
        layouts = [dict(runtime=[app, lib, self.measured], ordinary=[old_app, old_lib, self.measured],
                        replaced=[old_app, old_lib]),
                   dict(runtime=[debug_lib, self.twin, debug_app], ordinary=[ordinary_lib, self.twin, ordinary_app],
                        replaced=[ordinary_app, ordinary_lib, ordinary_lib + "-dev"])]
        self.given.update(dependencyPairs=json.dumps([[app, debug_app], [lib, debug_lib]]),
                          layoutPaths=json.dumps(layouts),
                          lineReferences=json.dumps([[debug_app, ordinary_app], [debug_lib, ordinary_lib]]))
        references = identity["Check"](self.given).line_references
        for root, original in ((debug_app, ordinary_app), (debug_lib, ordinary_lib), (self.twin, self.twin)):
            with self.subTest(root=root):
                entry = SimpleNamespace(name=b"api.h", dir_index=0)
                program = dict(version=5, file_entry=[entry], include_directory=[f"{root}/include".encode()])
                self.assertEqual(identity["line_file"](program, {b"/build"}, 0, references),
                                 f"{original}/include/api.h\0".encode())
        self.assertIsNone(identity["ordinary_path"](self.twin + "/lib/" + self.name, references))

    def test_fixed_dpdk_dependencies(self):
        dpdk = [f"/nix/store/{digit * 32}-dpdk-26.03" for digit in "45"]
        left, right, old, debug = [f"/nix/store/{digit * 32}-intel-ipsec-mb-1.5" for digit in "6789"]
        layouts = [dict(runtime=[root, driver], ordinary=[original, driver], replaced=[original, extra],
                        fixedDpdkInputs=[original])
                   for root, original, driver, extra in zip((left, right), (old, debug), dpdk, (self.measured, self.twin))]
        self.given.update(measuredDpdk=dpdk[0], twinDpdk=dpdk[1], dependencyPairs=json.dumps([[left, right]]),
                          layoutPaths=json.dumps(layouts), lineReferences=json.dumps([[right, debug]]))
        check = identity["Check"](self.given)
        drivers = tuple(root + "/lib/driver.so" for root in dpdk)
        app = tuple(path for path, _, _ in check.programs)
        lib = "/lib/libIPSec_MB.so.1.5.0"
        numbered, ordinary = (left + lib, right + lib), (old + lib, debug + lib)
        # Both providers have already been compared. Check every new requester before skipping the files.
        check.seen.update([numbered, ordinary])
        check.pair("ipsec", *numbered, app)
        check.pair("ipsec", *ordinary, drivers)
        self.assertFalse(check.failures)
        for requester, paths in ((app, ordinary), (None, ordinary), (drivers, numbered),
                                 ((drivers[0], app[1]), ordinary), ((app[0], drivers[1]), ordinary),
                                 ((dpdk[0] + "-dev/lib/driver.so", drivers[1]), ordinary),
                                 (drivers, ordinary[::-1]), (drivers, (old + lib, right + lib)),
                                 (drivers, (old + lib, debug + "/other" + lib)),
                                 (drivers, (self.measured + lib, self.twin + lib))):
            with self.subTest(requester=requester, paths=paths):
                check.seen.add(paths)
                check.pair("ipsec", *paths, requester)
                self.assertEqual(len(check.failures), 1)
                check.failures.clear()

    def test_jemalloc_proof_names_one_debug_dependency(self):
        library = f"{self.twin}/lib/{self.name}"
        check = identity["Check"](self.given)
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "proof.json")
            given = dict(self.given, program="mtd", jemallocUnreachable=str(path))

            def read(target, functions):
                path.write_text(f'{{"library": "{target}", "functions": {functions}}}')
                return identity["jemalloc_unreachable"](given, check.dependencies)

            good = '{"je_prof_try_log": 4}'
            self.assertEqual(read(library, good), {library: {"je_prof_try_log": 4}})
            for target in (f"{self.measured}/lib/{self.name}", f"{self.shared}/lib/{self.name}",
                           f"{self.twin}/lib/./{self.name}", self.name):
                with self.subTest(target=target), self.assertRaisesRegex(ValueError, "debug dependency"):
                    read(target, good)
            for bad in ('{"f": 4, "f": 4}', '{"f": true}', '{"f": 0}', '{"f": 4.0}', '{"": 4}', '[]', '{}'):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "jemallocUnreachable"):
                    read(library, bad)
            given["program"] = "other"
            with self.assertRaisesRegex(ValueError, "Masstree"):
                read(library, good)

    def test_conflicting_dependency_pairs(self):
        self.given["dependencyPairs"] = json.dumps([[self.measured, self.shared]])
        with self.assertRaisesRegex(ValueError, "ambiguous dependency pair"):
            identity["Check"](self.given)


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

    def donor_inputs(self):
        self.given["debugBuild"] = str(self.root / "donor")
        inputs = []
        for side, library in (("measured", "measuredStack"), ("twin", "debugBuild")):
            dpdk = self.root / (side + "Dpdk")
            ipsec = self.root / (side + "Ipsec")
            (dpdk / "nix-support").mkdir(parents=True)
            (dpdk / "nix-support/propagated-build-inputs").write_text(f"{ipsec} {self.root}/shared")
            self.given[side + "Dpdk"] = str(dpdk)
            inputs.append([self.given[library], str(dpdk), str(ipsec)])
        self.given["donorInputs"] = json.dumps(inputs)

    def test_ordinary_donor_inputs(self):
        self.donor_inputs()
        self.given.update(measuredInputs=self.given["measuredStack"], twinInputs=self.given["twinStack"])
        measured, donor = json.loads(self.given["donorInputs"])
        check = identity["Check"](self.given)
        self.assertIsNot(check.donor_paths, check.known)
        for wrong in (
            [donor, measured],
            [measured, [self.given["twinStack"], *donor[1:]]],
            [measured, [*donor, self.given["twinApp"]]],
            [measured[:-1], donor],
            [measured, [donor[0], measured[1], donor[2]]],
            [measured, [*donor[:2], measured[2]]],
        ):
            with self.subTest(inputs=wrong), self.assertRaisesRegex(ValueError, "ordinary inputs for debugBuild"):
                identity["Check"](dict(self.given, donorInputs=json.dumps(wrong)))

    def donor(self):
        name = "lib/libdemikernel.so"
        graft = self.build("Stack", name, "int demi_socket(void) { return 1; }", "-shared", "-fPIC")
        donor = self.root / "donor" / name
        self.donor_inputs()
        donor.parent.mkdir(parents=True)
        shutil.copyfile(graft, donor)
        return donor, graft

    def test_donor_association(self):
        donor, graft = self.donor()
        self.check()
        donor.rename(donor.with_name("unrelated.so"))
        self.check("expected matching nonempty ELF sets")
        donor.with_name("unrelated.so").unlink()
        self.check("expected matching nonempty ELF sets")
        donor.symlink_to(graft)
        self.check("expected a separate donor")
        self.given["debugBuild"] = ""
        self.check("expected matching nonempty ELF sets")
        self.given["debugBuild"] = self.given["twinStack"]
        with self.assertRaisesRegex(ValueError, "ordinary inputs for debugBuild"):
            self.check()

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

    def test_pair_checks_every_function_name(self):
        paths = [Path(self.given[side + "Stack"], "lib/stack.so") for side in ("measured", "twin")]
        source = 'int target(void) { return 1; }\nint %s(void) __attribute__((alias("target")));'
        for path, alias in zip(paths, ("before", "after")):
            compile_elf(path, source % alias, *self.SHARED)
        ours, theirs = map(load, paths)
        self.assertEqual(identity["compare"](ours, theirs)[0], [])
        self.assertEqual(ours.functions(), theirs.functions())
        self.assertEqual(identity["coverage"](theirs)[2], [])
        check = identity["Check"](self.given)
        check.pair("stack/lib/stack.so", *map(str, paths), direct=True)
        failure, = check.failures
        self.assertIn(f"stack/lib/stack.so: 2 difference(s)\n  measured {paths[0]}\n  twin {paths[1]}", failure)
        for alias in ("before", "after"):
            self.assertIn(f".symtab: function {alias} at ", failure)

    def test_function_sizes(self):
        short, long = self.root / "short", self.root / "long"
        compile_elf(short, "int f(void) { return 1; }", *self.SHARED)
        compile_elf(long, "int f(void) { volatile int n = 1; return n; }", *self.SHARED)
        ours, theirs = load(short), load(long)
        (a, size, name), = ours.function_symbols
        (b, other, alias), = theirs.function_symbols
        self.assertEqual((a, name), (b, alias))
        self.assertLess(size, other)
        errors = identity["function_differences"](ours, theirs)
        self.assertIn(f"size {size:#x}", errors[0])
        self.assertIn(f"size {other:#x}", errors[1])

    IFUNC = '''static int impl(void) { return 1; }
static int (*resolve(void))(void) { return impl; }
int dispatch(void) __attribute__((ifunc("resolve")));'''

    def test_stripped_function_exports(self):
        def library(name, *flags):
            path = self.root / name
            compile_elf(path, self.IFUNC, *self.SHARED, *flags)
            return load(path)

        differences = identity["function_differences"]
        measured, twin = library("measured", "-s"), library("twin")
        self.assertEqual([name for _, _, name in measured.function_symbols_in(".dynsym")], ["dispatch"])
        self.assertEqual(differences(measured, twin, allow_stripped=True), [])
        self.assertIn("measured build has no function symbols", differences(measured, twin)[0])
        self.assertIn("twin has no function symbols", differences(twin, measured, allow_stripped=True)[0])
        hidden = library("hidden", "-s", "-fvisibility=hidden")
        self.assertIn("no sized function exports", differences(hidden, twin, allow_stripped=True)[0])
        other = library("other", "-Ddispatch=another")
        self.assertIn(".dynsym: function dispatch", differences(measured, other, allow_stripped=True)[0])
        unaccounted = SimpleNamespace(function_symbols=other.function_symbols,
                                      function_symbols_in=twin.function_symbols_in)
        errors = differences(measured, unaccounted, allow_stripped=True)
        self.assertIn(".symtab lacks exported function dispatch", errors[0])
        # A matching SONAME label on an unrelated pair cannot authorize a stripped build.
        check = identity["Check"](self.given)
        check.pair("libIPSec_MB.so.1", str(self.root / "measured"), str(self.root / "twin"))
        self.assertIn("measured build has no function symbols", check.failures[0])

    def test_function_aliases(self):
        def build(name, reverse=False, first=1, last=2):
            aliases = [("shorter", 1), ("whole", 2), ("other", 2), ("main", 0), ("demi_socket", 1)]
            if reverse:
                aliases.reverse()
            labels = "\n".join(f".type {n},@function\n{n}:\n.size {n},{size}" for n, size in aliases)
            asm = f''' .file 1 "aliases.c"
 .text
 .globl main, demi_socket
{labels}
 .loc 1 {first} 1
 nop
 .type unsized,@function
unsized:
 .loc 1 {last} 1
 ret
 .type tail,@function
tail:
 .loc 1 3 1
 ret
 .size tail, .-tail
 .section .note.GNU-stack,"",@progbits
'''
            path = self.root / name
            subprocess.run([os.environ.get("CC", "gcc"), "-gdwarf-5", "-x", "assembler", "-nostdlib", "-shared",
                            "-o", path, "-"], input=asm, text=True, check=True)
            return path

        def order(elf):
            return [s.name for s in elf.elf.get_section_by_name(".symtab").iter_symbols()
                    if s["st_info"]["type"] == "STT_FUNC"]

        ordinary = build("ordinary")
        original, reordered = load(ordinary), load(build("reordered", reverse=True))
        self.assertNotEqual(order(original), order(reordered))
        self.assertEqual(identity["function_differences"](original, reordered), [])
        for name in ("shorter", "main", "unsized"):
            subset = SimpleNamespace(function_symbols=[s for s in original.function_symbols if s[2] != name])
            self.assertIn(f"function {name} at ", identity["function_differences"](original, subset)[0])
        for required in ([], ["main"], ["demi_socket"], ["main", "demi_socket"]):
            with self.subTest(required=required):
                functions = original.functions(required)
                self.assertEqual([size for _, size, _ in functions], [2, 1])
                self.assertEqual(reordered.functions(required), functions)
                self.assertEqual(identity["coverage"](reordered, required, ordinary), (1, [], []))
        # A zero-sized name without a sized peer cannot claim a row inside another function.
        self.assertEqual(identity["coverage"](original, ["unsized"])[2], ["no source line at the entry of unsized()"])
        # A line change past the shorter alias still changes the function's signature.
        changed = load(build("changed", last=4))
        errors = identity["coverage"](changed, reference=ordinary)[2]
        self.assertIn("function-relative source lines differ", "\n".join(errors))
        missing = load(build("missing", first=0))
        share, _, errors = identity["coverage"](missing, ["main", "demi_socket"])
        self.assertEqual(share, 2 / 3)
        for name in ("main", "demi_socket"):
            self.assertIn(f"no source line at the entry of {name}()", errors)

    def test_gnu_ifunc(self):
        path = self.build("Stack", "lib/stack.so", self.IFUNC, *self.SHARED)
        elf = load(path)
        self.assertEqual(len(elf.functions()), 2)
        self.assertEqual(identity["coverage"](elf, ["resolve", "dispatch"]), (1, [], []))
        # The IFUNC alone still supplies the resolver's extent.
        objcopy(path, self.root / "stripped", "--strip-symbol", "resolve")
        stripped = load(self.root / "stripped")
        self.assertEqual(stripped.functions(), elf.functions(["dispatch"]))
        self.assertEqual(identity["coverage"](stripped, ["dispatch"]), (1, [], []))
        # Type 10 is OS-specific. Linux can also use the default System V ABI.
        for abi, present in ((0, True), (6, False)):  # System V, Solaris
            data = bytearray(stripped.data)
            data[7] = abi  # EI_OSABI
            names = {name for _, _, name in identity["Elf"](data).functions()}
            self.assertEqual("dispatch" in names, present)

    def test_static_main_program(self):
        for mode in ("-static", "-static-pie"):
            with self.subTest(mode=mode):
                path = self.build("App", "bin/app", "int main(void) { return 0; }", "-nostdlib", "-Wl,-e,main", mode)
                elf = load(path)
                self.assertIsNone(elf.interpreter())
                self.assertEqual(elf.elf["e_type"], "ET_EXEC" if mode == "-static" else "ET_DYN")
                self.assertEqual(identity["Check"](self.given).fallback, [([], elf.dynamic()[1])] * 2)
                self.check()
                objcopy(path, self.root / "changed", "--redefine-sym", "main=other")
                (self.root / "changed").replace(path)
                self.check("entry of main()")

    def test_daemon_main_and_shared_object_entry(self):
        # All four have a nonzero entry point and a main without lines. Only the DSO may omit those rows.
        # Keep the assembly stub outside the C compilation unit's claimed address range.
        source = self.GRID + r'''
asm(".pushsection .text.main, \"ax\"; .globl main; .type main,@function; main: ret; .size main, .-main; .popsection");
'''
        for mode in ("-static-pie", "-pie", "-no-pie", "-shared"):
            with self.subTest(mode=mode):
                path = self.build("Stack", "bin/daemon", source, "-nostdlib", "-Wl,-e,main", mode)
                elf = load(path)
                self.assertTrue(elf.elf["e_entry"])
                self.assertEqual(elf.elf["e_type"], "ET_EXEC" if mode == "-no-pie" else "ET_DYN")
                self.assertEqual(bool(elf.interpreter()), mode == "-pie")
                self.assertEqual(identity["coverage"](elf)[1:], (["main"], []))
                self.check(None if mode == "-shared" else "entry of main()")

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
        share, without, failures = identity["coverage"](load(changed), ["f"])
        self.assertEqual((share, without), (2 / size, []))
        self.assertIn("insufficient source lines", "\n".join(failures))
        self.assertNotIn("entry of f()", "\n".join(failures))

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
                    failures = identity["coverage"](load(path), ["helper"])[2]
                    self.assertNotIn("entry of helper()", "\n".join(failures))
                    self.assertIn("outside its compilation unit", "\n".join(failures))
                self.check("entry of main()" if symbol == "main" else "no source line starts at any function entry")
                path.write_bytes(elf.data)

    # One sequence for each of ten same-sized functions on the layout's 16-byte grid.
    GRID = "\n".join(f"__attribute__((aligned(16))) int fn{i}(void) {{ return {i + 1}; }}" for i in range(10))
    SHARED = ("-ffunction-sections", "-shared", "-fPIC", "-nostdlib")

    def move_grid(self, path, move):
        elf = load(path)
        grid = sorted(pc for pc, _, name in elf.functions() if name.startswith("fn"))
        self.assertEqual(grid, list(range(grid[0], grid[0] + 160, 16)))
        section = elf.elf.get_section_by_name(".debug_line")
        data = bytearray(elf.data)
        for address in grid:
            opcode = b"\x00\x09\x02" + struct.pack("<Q", address)
            pos = section["sh_offset"] + section.data().index(opcode) + 3
            struct.pack_into("<Q", data, pos, move(address, grid))
        path.write_bytes(data)
        return elf

    def test_empty_line_sequence_and_cu_range(self):
        path = self.build("Stack", "lib/stack.so", self.GRID, *self.SHARED)
        elf = load(path)
        pc = elf.functions()[0][0] - 2
        sections = elf.debug_sections()
        # GCC emits empty ranges in jemalloc, with several rows at that same address.
        # Insert DW_RLE_start_length before DW_RLE_end_of_list in the only CU.
        ranges = bytearray(sections[".debug_rnglists"])
        self.assertEqual(ranges[-1], 0)
        ranges[-1:-1] = b"\x07" + struct.pack("<Q", pc) + b"\x00"
        struct.pack_into("<I", ranges, 0, len(ranges) - 4)
        (self.root / "ranges").write_bytes(ranges)
        for width in (0, 1):
            with self.subTest(width=width):
                lines = bytearray(sections[".debug_line"])
                # Set address and file, copy twice, advance the PC and end the sequence.
                lines += b"\x00\x09\x02" + struct.pack("<Q", pc) + b"\x04\x00\x01\x01"
                lines += b"\x02" + bytes([width]) + b"\x00\x01\x01"
                struct.pack_into("<I", lines, 0, len(lines) - 4)
                (self.root / "lines").write_bytes(lines)
                changed = self.root / "changed"
                objcopy(path, changed, "--update-section", f".debug_rnglists={self.root / 'ranges'}",
                        "--update-section", f".debug_line={self.root / 'lines'}")
                errors = [f"line sequence {pc:#x}..{pc + 1:#x} outside its compilation unit"] if width else []
                self.assertEqual(identity["coverage"](load(changed), reference=path), (1, [], errors))

    def test_line_free_stub_has_only_an_end_marker(self):
        path = self.build("Stack", "lib/stack.so", self.GRID, *self.SHARED)
        elf = load(path)
        _, program = next(elf.line_programs())
        data = bytearray(elf.debug_sections()[".debug_line"][:program.program_start_offset])
        functions = elf.functions()
        for pc, size, _ in functions[:-1]:
            # Set address, file zero, emit, advance by size and end the sequence.
            data += b"\x00\x09\x02" + struct.pack("<Q", pc) + b"\x04\x00\x01\x02" + bytes([size]) + b"\x00\x01\x01"
        pc, size, stub = functions[-1]
        data += b"\x00\x09\x02" + struct.pack("<Q", pc + size) + b"\x00\x01\x01"
        struct.pack_into("<I", data, 0, len(data) - 4)
        (self.root / "lines").write_bytes(data)
        objcopy(path, self.root / "changed", "--update-section", f".debug_line={self.root / 'lines'}")
        changed = load(self.root / "changed")
        # A bare marker cannot excuse a missing source row in this GCC function.
        missing = f"no source line starts inside {stub} at {pc:#x} in its compilation unit"
        self.assertEqual(identity["coverage"](changed), (0.9, [stub], [missing]))
        self.assertEqual(identity["coverage"](changed, [stub])[2],
                         [missing, f"no source line at the entry of {stub}()"])

        # An empty source sequence at the same PC cannot stand in for the missing function's rows.
        data[-3:-3] = b"\x01"  # DW_LNS_copy before the end marker
        struct.pack_into("<I", data, 0, len(data) - 4)
        (self.root / "lines").write_bytes(data)
        objcopy(path, self.root / "changed", "--update-section", f".debug_line={self.root / 'lines'}")
        error = f"no line sequence reaches function end {pc + size:#x} in its compilation unit"
        self.assertEqual(identity["coverage"](load(self.root / "changed")), (0.9, [stub], [error]))

    def test_displaced_shared_library_with_nine_surviving_entries(self):
        path = self.build("Stack", "lib/stack.so", self.GRID, *self.SHARED)
        self.check()
        original = self.move_grid(path, lambda pc, _: pc + 16)
        self.assertEqual(identity["coverage"](original), (1, [], []))
        moved = load(path)
        starts = {pc for pc, _, _ in moved.functions()}
        rows = {low for low, _ in moved.line_spans()}
        self.assertEqual(len(starts & rows), 9)
        share, without, _ = identity["coverage"](moved)
        self.assertEqual((share, len(without)), (0.9, 1))
        self.check("line sequence")

    def test_entire_dwarf_from_adjacent_layout(self):
        path = self.build("Stack", "lib/stack.so", self.GRID, *self.SHARED, "-Wl,-Ttext=0x5000")
        other = self.root / "other.so"
        compile_elf(other, self.GRID, *self.SHARED, "-Wl,-Ttext=0x5010")
        self.check()
        self.assertEqual(identity["coverage"](load(other)), (1, [], []))
        # The CU ranges still agree with the rows when all of DWARF comes from the wrong layout.
        args = []
        for section, data in load(other).debug_sections().items():
            (self.root / section).write_bytes(data)
            args += ["--update-section", f"{section}={self.root / section}"]
        objcopy(path, self.root / "graft", *args)
        (self.root / "graft").replace(path)
        self.assertEqual(identity["coverage"](load(path))[0], 0.9)
        self.check("outside executable sections")

    def test_most_sequences_missing_with_required_entry_intact(self):
        for package, name in (("App", "bin/app"), ("Stack", "bin/daemon"), ("Stack", "lib/libdemikernel.so")):
            with self.subTest(name=name):
                library = name.endswith(".so")
                symbol = "demi_socket" if library else "main"
                source = self.GRID + f"\nint {symbol}(void) {{ return 42; }}"
                path = self.build(package, name, source, *(self.SHARED if library else ["-ffunction-sections"]))
                if library:
                    self.donor_inputs()
                    donor = self.root / "donor" / name
                    shutil.copytree(self.given["twinStack"], self.given["debugBuild"])
                self.check()
                original = self.move_grid(path, lambda pc, _: 0)
                if library:
                    shutil.copyfile(path, donor)  # donor/graft agreement alone cannot validate the rows
                _, without, failures = identity["coverage"](load(path), [symbol])
                self.assertTrue({f"fn{i}" for i in range(10)} <= set(without))
                self.assertNotIn(f"entry of {symbol}()", "\n".join(failures))
                self.check("insufficient source lines")
                path.write_bytes(original.data)

    def test_uninstrumented_dependency_and_lost_units(self):
        # Same-sized functions without any CU, as with a statically linked dependency.
        extra = self.root / "extra.o"
        compile_elf(self.root / "full.o", self.GRID, "-c", "-fPIC")
        objcopy(self.root / "full.o", extra, "--strip-debug")
        source = self.GRID.replace("fn", "local")
        path = self.build("Stack", "lib/stack.so", source, *self.SHARED, "-x", "none", extra)
        self.assertEqual(identity["coverage"](load(path))[0], 0.5)
        self.check()
        self.build("Stack", "lib/stack.so", source.splitlines()[0], *self.SHARED, "-x", "none", extra)
        self.check("insufficient source lines")

    def numbered(self, app, *references, fixed=()):
        pairs = [[self.given["twinApp"], str(app)], *references]
        runtime, ordinary = zip(*pairs)
        self.given["lineReferences"] = json.dumps(pairs)
        measured = {self.given["twin" + key]: self.given["measured" + key] for key in ("App", "Stack", "Dpdk")}
        providers = [measured.get(root, str(self.root / f"provider-{i}")) for i, root in enumerate(runtime)]
        self.given["dependencyPairs"] = json.dumps(list(zip(providers, runtime)))
        old = [str(self.root / f"old-{i}") for i in range(len(providers))]
        self.given["layoutPaths"] = json.dumps([
            dict(runtime=providers, ordinary=old, replaced=old),
            dict(runtime=[*runtime, *fixed], ordinary=[*ordinary, *fixed], replaced=ordinary)])

    def test_numbered_library_references(self):
        ordinary = self.root / "ordinary"
        shutil.copytree(self.given["twinApp"], ordinary / "app")
        for side in ("measured", "twin"):
            self.given[side + "Dpdk"] = str(self.root / (side + "Dpdk"))
        # Identical libraries at the same relative path cannot expose a swapped root by their rows.
        moved = []
        for package in ("Stack", "Dpdk"):
            self.build(package, "lib/driver.so", self.GRID, *self.SHARED)
            root = self.given["twin" + package]
            shutil.copytree(root, ordinary / package)
            moved.append((root, str(ordinary / package)))
        moved.append((str(self.root / "other"), str(ordinary / "other")))
        self.numbered(ordinary / "app", *moved)
        pairs = json.loads(self.given["lineReferences"])
        self.given["lineReferences"] = json.dumps(pairs[::-1])
        self.check()
        for root, _ in moved:
            with self.subTest(omitted=root), self.assertRaisesRegex(ValueError, "lineReferences"):
                self.given["lineReferences"] = json.dumps([pair for pair in pairs if pair[0] != root])
                self.check()
        pairs[1][1], pairs[2][1] = pairs[2][1], pairs[1][1]
        self.given["lineReferences"] = json.dumps(pairs)
        with self.assertRaisesRegex(ValueError, "lineReferences"):
            self.check()

    def test_numbered_fixed_inputs(self):
        ordinary = self.root / "ordinary"
        shutil.copytree(self.given["twinApp"], ordinary)
        name = "libjemalloc.so.2"
        for side in ("measured", "twin"):
            self.given[side + "Dpdk"] = str(self.root / (side + "-static-dpdk"))
            self.given[side + "Jemalloc"] = str(self.root / (side + "-jemalloc"))
            stack = Path(self.given[side + "Stack"])
            stack.mkdir()
            (stack / name).symlink_to(Path(self.given[side + "Jemalloc"], name))
        self.build("Jemalloc", name, self.GRID, *self.SHARED)
        jemalloc = self.given["twinJemalloc"]
        self.numbered(ordinary, fixed=[jemalloc, self.given["twinDpdk"]])
        self.check()
        pairs = json.loads(self.given["lineReferences"])
        self.given["lineReferences"] = json.dumps([*pairs, [jemalloc, jemalloc]])
        with self.assertRaisesRegex(ValueError, "lineReferences"):
            self.check()

    def same_basename(self, package, root, *, swap=False, version=5, cwd=None):
        # Same six-byte spans, line and column. Only the file registers change.
        asm = f''' .file 1 "{root}/left/same.c"
 .file 2 "{root}/right/same.c"
 .text
 .globl main, helper
 .type main,@function
main:
 .loc {2 if swap else 1} 2 5
 mov $0, %eax
 ret
 .size main, .-main
 .type helper,@function
helper:
 .loc {1 if swap else 2} 2 5
 mov $1, %eax
 ret
 .size helper, .-helper
 .section .note.GNU-stack,"",@progbits
'''
        path = Path(package, "bin/app")
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([os.environ.get("CC", "gcc"), f"-gdwarf-{version}", "-x", "assembler", "-nostdlib", "-pie",
                        "-Wl,-e,main", "-o", path, "-"], input=asm, text=True, check=True, cwd=cwd)
        return path

    def test_numbered_same_basename(self):
        ordinary = self.root / "ordinary"
        self.numbered(ordinary)
        for version in (2, 3, 4, 5):
            with self.subTest(version=version):
                original = self.same_basename(ordinary, "/build/source", version=version)
                objcopy(original, Path(self.given["measuredApp"], "bin/app"), "--strip-debug")
                self.same_basename(self.given["twinApp"], "/build/source", version=version)
                self.check()
                path = self.same_basename(self.given["twinApp"], "/build/source", swap=True, version=version)
                elf = load(path)
                _, program = next(elf.line_programs())
                self.assertEqual(program["version"], version)
                left, right = program["file_entry"][-2:]
                self.assertEqual((left.name, right.name), (b"same.c", b"same.c"))
                self.assertNotEqual(left.dir_index, right.dir_index)
                self.assertEqual(identity["coverage"](elf, ["main", "helper"]), (1, [], []))
                self.check(f"function-relative source lines differ from {original} at main")

    def test_numbered_source_roots(self):
        ordinary = self.root / "ordinary"
        old, shifted, other = [f"/nix/store/{digit * 32}-headers" for digit in "567"]
        self.numbered(ordinary, (shifted, old))
        for before, after, matches in (
                (old, shifted, True), (old, shifted + "/src/..", True), (other, other, True), (old, other, False),
                (old + "-dev", shifted + "-dev", False), (old + "/src", shifted + "/include", False),
                (shifted, old, False), ("/build/cgo/net", "/build/cgo/main", False)):
            with self.subTest(before=before, after=after):
                original = self.same_basename(ordinary, before)
                objcopy(original, Path(self.given["measuredApp"], "bin/app"), "--strip-debug")
                self.same_basename(self.given["twinApp"], after)
                if after == old:
                    with self.assertRaisesRegex(ValueError, "unshifted DWARF source"):
                        self.check()
                else:
                    self.check(None if matches else "function-relative source lines differ")
        for pairs in ([(shifted, old), (shifted, other)], [(shifted, old), (other, old)]):
            self.numbered(ordinary, *pairs)
            with self.assertRaisesRegex(ValueError, "ambiguous roots"):
                self.check()

    def test_source_paths_in_file_entries(self):
        # A Go or Rust path can be in the name itself. Absolute names override the CU's base.
        for name in (b"gvisor.dev/gvisor/pkg/tcpip/stack/stack.go", b"<autogenerated>", b"_cgo_gotypes.go",
                     b"/build/cgo/net/_cgo_export.c", b"/rustc/" + b"a" * 40 + b"/library/core/src/lib.rs",
                     b"/build/source/target/release/build/crate/out/bindings.rs"):
            with self.subTest(name=name):
                entry = SimpleNamespace(name=name, dir_index=0)
                program = dict(version=5, file_entry=[entry], include_directory=[b"."])
                directories = {b"/build/a", b"/build/b"} if name.startswith(b"/") else {b"."}
                self.assertEqual(identity["line_file"](program, directories, 0, ()), name + b"\0")

    def test_relative_source_directories(self):
        ordinary = self.root / "ordinary"
        self.numbered(ordinary)
        original = self.same_basename(ordinary, "source", cwd=self.root)
        objcopy(original, Path(self.given["measuredApp"], "bin/app"), "--strip-debug")
        twin = self.given["twinApp"]
        self.same_basename(twin, str(self.root / "source"))
        self.check()
        self.same_basename(twin, "source", cwd=ordinary)
        with self.assertRaisesRegex(ValueError, "unshifted DWARF source"):
            self.check()
        path = self.same_basename(twin, "source", cwd=Path(self.given["measuredApp"]))
        self.check("function-relative source lines differ")
        _, program = next(load(path).line_programs())
        with self.assertRaisesRegex(ValueError, "ambiguous DWARF source"):
            identity["line_file"](program, {b"/build/a", b"/build/b"}, 1, ())

    def test_numbered_function_rows_even_at_full_coverage(self):
        name = "lib/stack.so"
        ordinary = self.root / "ordinary"
        compile_elf(ordinary / name, self.GRID, *self.SHARED)
        path = self.build("Stack", name, self.GRID, *self.SHARED, "-Wl,-Ttext=0x5000")
        self.assertNotEqual(load(path).functions(), load(ordinary / name).functions())
        shutil.copytree(self.given["twinApp"], ordinary / "app")
        self.numbered(ordinary / "app", (self.given["twinStack"], str(ordinary)))
        self.check()
        # Exchange two equal-sized sequences. Every entry, byte and boundary still matches.
        self.move_grid(path, lambda pc, grid: {grid[3]: grid[4], grid[4]: grid[3]}.get(pc, pc))
        self.assertEqual(identity["coverage"](load(path)), (1, [], []))
        self.check("function-relative source lines differ")


class GccResolvers(unittest.TestCase):
    # As in SPDK's math.c, both dispatchers get the last closing brace as their only row.
    SOURCE = '''#define CLONES __attribute__((target_clones("bmi", "arch=core2", "arch=atom", "default")))
CLONES unsigned log32(unsigned x)
{
    if (!x) return 0;
    return 31u - __builtin_clz(x);
}
CLONES unsigned long log64(unsigned long x)
{
    if (!x) return 0;
    return 63u - __builtin_clzll(x);
}
'''

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        # Resolve GCC's CPU references locally without pulling in libgcc's uninstrumented code.
        cpu = self.root / "cpu.o"
        compile_elf(cpu, "unsigned __cpu_model[4]; int __cpu_indicator_init(void) { return 0; }",
                    "-c", "-fvisibility=hidden")
        self.flags = ("-O3", "-std=gnu99", "-march=broadwell", "-fPIC", "-g", "-no-pie", "-nostdlib",
                      "-Wl,-e,__cpu_indicator_init", "-x", "none", cpu)
        self.path = self.root / "ordinary"
        compile_elf(self.path, self.SOURCE, *self.flags)
        self.elf = load(self.path)
        self.start, = [pc for pc, _, name in self.elf.function_symbols if name == "log64.resolver"]

    def test_generated_bytes_remain_uncovered(self):
        functions = self.elf.functions()
        missing = ["log64.resolver", "log32.resolver"]
        generated = {pc: size for pc, size, name in functions if name in missing}
        self.assertEqual(list(generated.values()), [73, 73])
        covered = sum(size for _, size, name in functions if name not in missing)
        self.assertEqual(identity["coverage"](self.elf), (covered / (covered + 146), missing, []))
        rows = identity["FunctionLines"](self.elf, functions, False)
        self.assertEqual(rows.resolvers, generated)
        self.assertEqual(rows.entries, {pc for pc, _, name in functions if name not in missing})
        for start, size in generated.items():
            self.assertFalse(any(low < start + size and start < high for low, high in rows.spans))
        for name in ("log64", "log64.resolver"):
            self.assertEqual(identity["coverage"](self.elf, [name])[2], [f"no source line at the entry of {name}()"])

    def test_numbered_resolver_proof(self):
        path = self.root / "numbered"
        compile_elf(path, self.SOURCE, "-Wl,-Ttext=0x501000", *self.flags)
        moved, proof = load(path), {}
        self.assertEqual(identity["coverage"](moved, reference=self.path, resolvers=proof)[2], [])
        self.assertEqual(proof, {pc: 73 for pc, _, name in moved.functions() if name.endswith(".resolver")})
        self.assertNotIn(self.start, proof)
        # All function names, sizes and line rows still agree. Only the ordinary proof is lost.
        bad = self.root / "weakened"
        objcopy(self.path, bad, "--weaken-symbol=log64")
        errors = identity["coverage"](moved, reference=bad)[2]
        self.assertIn(f"function-relative source lines differ from {bad} at log64.resolver", errors)

    def assert_rejected(self, elf):
        rows = identity["FunctionLines"](elf, elf.functions(), False)
        self.assertIn(f"{self.start:#x}", "\n".join(rows.errors))
        self.assertNotIn(self.start, rows.resolvers)
        self.assertNotIn(self.start, rows.entries)

    def test_exact_aliases_and_owned_clones(self):
        table = self.elf.elf.get_section_by_name(".symtab")
        offsets = {s.name: table["sh_offset"] + i * table["sh_entsize"] for i, s in enumerate(table.iter_symbols())}
        info, size = 4, 16  # Elf64_Sym.st_info and st_size
        for name, field, value in (("log64", info, 0x12),  # GLOBAL FUNC in place of IFUNC
                                   ("log64.resolver", info, 0x12),  # GLOBAL in place of WEAK
                                   ("log64", size, 72)):
            with self.subTest(name=name, field=field):
                data = bytearray(self.elf.data)
                data[offsets[name] + field] = value
                self.assert_rejected(identity["Elf"](data))
        strings = self.elf.elf.get_section_by_name(".debug_str")
        data = bytearray(self.elf.data)
        data[strings["sh_offset"] + strings.data().index(b"log64\0")] = ord("x")  # Wrong abstract origin.
        self.assert_rejected(identity["Elf"](data))
        text = self.elf.sections[".text"]
        data = bytearray(self.elf.data)
        data[text["sh_offset"] + self.start - text["sh_addr"] + 0x19] ^= 1  # LEA misses the BMI clone by one.
        self.assert_rejected(identity["Elf"](data))

    def test_conflicting_cu(self):
        # Make the CPU object's address table claim just one byte inside the resolver.
        ranges = self.elf.elf.get_section_by_name(".debug_aranges")
        cpu, = [pc for pc, _, name in self.elf.functions() if name == "__cpu_indicator_init"]
        offset = ranges["sh_offset"] + ranges.data().index(struct.pack("<Q", cpu))
        data = bytearray(self.elf.data)
        struct.pack_into("<QQ", data, offset, self.start + 1, 1)
        self.assert_rejected(identity["Elf"](data))

    def test_exact_single_trailing_row(self):
        tables = list(self.elf.line_tables())
        _, _, program, _ = tables[0]
        entries = [e for e in program.get_entries() if e.state]
        row, end = entries[-4].state, entries[-3].state
        self.assertEqual((row.address, end.address), (self.start, self.start + 73))
        self.assertEqual(row.line, len(self.SOURCE.splitlines()))
        # A real clone row with the same file and column, at the earlier closing brace.
        line = next(n for a, _, file, n, col in self.elf.line_rows(program, [])
                    if a < self.start and (file, col) == (row.file, row.column) and n != row.line)
        with patch.object(self.elf, "line_tables", return_value=tables):
            with patch.object(end, "address", end.address + 1):  # One byte of alignment padding.
                self.assert_rejected(self.elf)
            with patch.object(row, "line", line), patch.object(end, "line", line):
                self.assert_rejected(self.elf)
            extra = copy.deepcopy(entries[-4])
            extra.state.address += 1
            with patch.object(program, "get_entries", return_value=entries[:-3] + [extra] + entries[-3:]):
                self.assert_rejected(self.elf)
            with patch.object(program, "get_entries", return_value=entries + entries[-4:-2]):  # Duplicate sequence.
                self.assert_rejected(self.elf)


class FunctionClaims(unittest.TestCase):
    class Elf(identity["Elf"]):
        sections = {".text": {"sh_addr": 10, "sh_size": 50}}

        def __init__(self, units):
            dwarf = SimpleNamespace(iter_CUs=lambda: units, line_program_for_CU=lambda unit: unit.program)
            self.elf = SimpleNamespace(get_dwarf_info=lambda **kwargs: dwarf,
                                       get_section_by_name=lambda _: {"sh_size": 1})

        @property
        def function_symbols(self):
            return [(10, 10, "first"), (20, 10, "parse.cold"), (30, 10, "middle"), (40, 10, "parse"), (50, 10, "last")]

    class Record(dict):
        pass

    def unit(self, *sequences, stmt=0, low=10, high=60, parts=None):
        """Each sequence ends in a marker. A (PC, line) pair overrides the default positive line."""
        entries = []
        for sequence in sequences:
            for i, row in enumerate(sequence):
                pc, line = row if isinstance(row, tuple) else (row, 1)
                state = SimpleNamespace(address=pc, file=0, line=line, column=0, end_sequence=i == len(sequence) - 1)
                entries.append(SimpleNamespace(state=state))
        program = self.Record(version=5, file_entry=[None])
        program.structs = SimpleNamespace(address_size=8)
        program.get_entries = lambda: entries
        unit = self.Record(address_size=8)
        unit.program = program
        attrs = dict(DW_AT_stmt_list=SimpleNamespace(value=stmt), DW_AT_low_pc=SimpleNamespace(value=low),
                     DW_AT_high_pc=SimpleNamespace(value=high - low, form="DW_FORM_data8"))
        unit.get_top_DIE = lambda: SimpleNamespace(attributes=attrs)
        if parts is not None:
            die = SimpleNamespace(tag="DW_TAG_subprogram", attributes={"DW_AT_ranges": SimpleNamespace(value=0)})
            unit.iter_DIEs = lambda: [die]
            ranges = [SimpleNamespace(is_absolute=False, begin_offset=a - low, end_offset=b - low) for a, b in parts]
            lists = SimpleNamespace(get_range_list_at_offset=lambda offset, cu: ranges)
            unit.dwarfinfo = SimpleNamespace(range_lists=lambda: lists)
        return unit

    def coverage(self, *units, required=()):
        return identity["coverage"](self.Elf(units), required)

    def test_one_missing_interior_row_despite_high_coverage(self):
        for sequences, share in (([(10, 20, 40, 50, 60)], 1), ([(10, 20, 30), (40, 50, 60)], 0.8),
                                 ([(10, 20, 30, (30, 0), 40, 50, 60)], 0.8)):
            with self.subTest(sequences=sequences):
                covered, _, failures = self.coverage(self.unit(*sequences))
                self.assertEqual(covered, share)
                self.assertEqual(failures, ["no source line starts inside middle at 0x1e in its compilation unit"])
        late = self.unit((40, 50, 60), (10, 20, 39, 40))
        self.assertEqual(self.coverage(late), (1, [], []))
        self.assertEqual(self.coverage(late, required=["middle"])[2], ["no source line at the entry of middle()"])

    def clang_unit(self, *sequences, **kwargs):
        unit = self.unit(*sequences, **kwargs)
        attrs = unit.get_top_DIE().attributes
        attrs["DW_AT_language"] = SimpleNamespace(value=identity["ENUM_DW_LANG"]["DW_LANG_C11"])
        attrs["DW_AT_producer"] = SimpleNamespace(value=b"clang version 19.1.7")
        return unit

    def test_unreachable_functions_remain_uncovered(self):
        proof = {"middle": 10, "last": 10}
        # Middle inherits the preceding row or is in a gap. No sequence reaches the last end.
        for sequences in ([(10, 20, 40, 50)], [(10, 20, 30), (40, 50)]):
            with self.subTest(sequences=sequences):
                elf = self.Elf([self.clang_unit(*sequences)])
                self.assertEqual(identity["coverage"](elf)[2], [
                    "no line sequence reaches function end 0x3c in its compilation unit",
                    "no source line starts inside middle at 0x1e in its compilation unit"])
                self.assertEqual(identity["coverage"](elf, unreachable=proof), (0.6, ["middle", "last"], []))
                required = identity["coverage"](elf, ["middle"], unreachable=proof)
                self.assertEqual(required[2], ["no source line at the entry of middle()"])
                self.assertIn("inside middle", identity["coverage"](elf, unreachable={"last": 10})[2][0])
                self.assertIn("function end 0x3c", identity["coverage"](elf, unreachable={"middle": 10})[2][0])
        elf = self.Elf([self.clang_unit((10, 20, 50))])
        share, missing, errors = identity["coverage"](elf, unreachable={**proof, "parse": 10})
        self.assertEqual((share, missing), (0.4, ["parse", "middle", "last"]))
        self.assertEqual(errors, ["insufficient source lines: 2/5 function entries, 20/50 function bytes "
                                  "(5 functions, 50 bytes in units)"])

    def test_unreachable_does_not_excuse_other_claims_or_invalid_sequences(self):
        unit = self.clang_unit((10, 20, 30, 40, 50), (50, 48, 60))
        other = self.unit(low=55, stmt=1)
        errors = identity["coverage"](self.Elf([unit, other]), unreachable={"last": 10})[2]
        self.assertEqual(errors, ["line sequence at 0x32 has decreasing addresses",
                                  "no line sequence reaches function end 0x3c in its compilation unit"])

    def test_unreachable_requires_unique_line_free_c_function(self):
        unit = self.clang_unit((10, 20, 40, 50, 60))
        elf = self.Elf([unit])
        for name, size in (("unknown", 10), ("middle", 9), ("first", 10)):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "jemallocUnreachable"):
                identity["coverage"](elf, unreachable={name: size})
        for extra in ((30, 10, "middle"), (60, 10, "middle"), (30, 0, "alias"), (29, 2, "overlap")):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "jemallocUnreachable"):
                list(identity["unreachable_ranges"]([*elf.function_symbols, extra], {"middle": 10}))
        other = self.clang_unit(stmt=1, low=30, high=40)
        with self.assertRaisesRegex(ValueError, "ambiguous compilation unit"):
            identity["coverage"](self.Elf([unit, other]), unreachable={"middle": 10})
        with self.assertRaisesRegex(ValueError, "no compilation unit"):
            identity["coverage"](self.Elf([other]), unreachable={"last": 10})
        for field, value in (("DW_AT_language", identity["ENUM_DW_LANG"]["DW_LANG_C_plus_plus"]),
                             ("DW_AT_producer", b"GNU C")):
            unit = self.clang_unit((10, 20, 40, 50, 60))
            unit.get_top_DIE().attributes[field].value = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "expected Clang C"):
                identity["coverage"](self.Elf([unit]), unreachable={"middle": 10})

    def test_each_statement_list_must_supply_its_own_rows(self):
        clean = self.unit((10, 20, 30, 40, 50, 60))
        missing = self.unit((10, 20, 40, 50, 60), stmt=1)
        error = "no source line starts inside middle at 0x1e in its compilation unit"
        for units in ((clean, missing), (missing, clean)):
            self.assertEqual(self.coverage(*units), (1, [], [error]))
        # Two CUs sharing one statement list jointly claim the grid.
        first = self.unit((10, 20, 40, 50, 60), high=30)
        second = self.unit(low=30)
        self.assertEqual(self.coverage(first, second), (1, [], [error]))

    def test_carried_cold_fragment_needs_its_exact_split_and_sibling_entry(self):
        parts = [(20, 30), (40, 50)]
        rows = (10, 30, 40, 50, 60)
        self.assertEqual(self.coverage(self.unit(rows, parts=parts)), (1, [], []))
        for sequence, ranges in ((rows, []), (rows, parts[:1]), (rows, [(20, 31), (40, 50)]),
                                 ((10, 30, 41, 50, 60), parts), ((10, (29, 0), 30, 40, 50, 60), parts)):
            with self.subTest(sequence=sequence, ranges=ranges):
                clean = self.unit((10, 20, 30, 40, 50, 60), stmt=1)
                failures = self.coverage(clean, self.unit(sequence, parts=ranges))[2]
                self.assertEqual(failures, ["no source line starts inside parse.cold at 0x14 in its compilation unit"])

    def cleanup_unit(self, *sequences, parts=((40, 50), (20, 30))):
        unit = self.unit(*sequences, parts=parts)
        attrs = unit.get_top_DIE().attributes
        attrs["DW_AT_language"] = SimpleNamespace(value=identity["ENUM_DW_LANG"]["DW_LANG_C_plus_plus_14"])
        attrs["DW_AT_producer"] = SimpleNamespace(value=b"GNU C++23 14.3.0 -g -O3")

        def declaration(offset, name, linkage):
            attrs = dict(DW_AT_name=SimpleNamespace(value=name), DW_AT_linkage_name=SimpleNamespace(value=linkage),
                         DW_AT_declaration=SimpleNamespace(value=True), DW_AT_external=SimpleNamespace(value=True))
            return SimpleNamespace(tag="DW_TAG_subprogram", offset=offset, cu=unit, attributes=attrs)

        spec = declaration(16, b"parse", b"parse")
        origin = declaration(32, b"__builtin_unwind_resume", b"_Unwind_Resume")
        split, = unit.iter_DIEs()
        split.cu, split.offset = unit, 48
        split.attributes["DW_AT_call_all_calls"] = SimpleNamespace(value=True)
        site = SimpleNamespace(tag="DW_TAG_call_site", cu=unit, offset=64, attributes={
            "DW_AT_call_return_pc": SimpleNamespace(value=30, form="DW_FORM_addr")})
        targets = {die.offset: die for die in (spec, origin)}
        for die, key, target in ((split, "DW_AT_specification", spec), (site, "DW_AT_call_origin", origin)):
            die.attributes[key] = SimpleNamespace(value=target.offset, form="DW_FORM_ref4")
            die.get_DIE_from_attribute = lambda key, d=die: targets[d.attributes[key].value]
        split.iter_children = lambda: [site]
        unit.iter_DIEs = lambda: [spec, origin, split, site]
        return unit

    def test_gcc_cleanup_remains_uncovered_in_gap_and_at_range_end(self):
        gap = self.cleanup_unit((10, 20), (30, 40, 50, 60))
        # A local lambda's specification can have only a short name. The ELF still pairs the two symbols.
        spec = gap.iter_DIEs()[0]
        del spec.attributes["DW_AT_linkage_name"]
        spec.attributes["DW_AT_name"].value = b"_M_manager"
        # This CU claims just the split function. No sequence reaches its cold range end.
        end = self.cleanup_unit((40, 50))
        attrs = end.get_top_DIE().attributes
        del attrs["DW_AT_high_pc"]
        attrs["DW_AT_ranges"] = SimpleNamespace(value=0)
        others = [self.unit((a, a + 10), low=a, high=a + 10, stmt=a) for a in (10, 30, 50)]
        for location, units in (("gap", [gap]), ("end", [end, *others])):
            with self.subTest(location=location):
                elf = self.Elf(units)
                self.assertEqual(identity["coverage"](elf), (0.8, ["parse.cold"], []))
                rows = identity["FunctionLines"](elf, elf.functions(), False)
                self.assertEqual(rows.cleanups, {20: 10})
                self.assertEqual(rows.expected, {10, 20, 30, 40, 50})
                self.assertEqual(rows.entries, {10, 30, 40, 50})
        del end.iter_DIEs()[-1].attributes["DW_AT_call_origin"]
        self.assertEqual(self.coverage(end, *others)[2], [
            "no line sequence reaches function end 0x1e in its compilation unit"])

    def assert_cold_gap(self, *units, name="parse.cold"):
        self.assertIn(f"no source line starts inside {name} at 0x14 in its compilation unit", self.coverage(*units)[2])

    def test_gcc_cleanup_requires_complete_call_records(self):
        unit = self.cleanup_unit((10, 20), (30, 40, 50, 60))
        _, _, split, _ = unit.iter_DIEs()
        split.attributes["DW_AT_call_all_calls"].value = False
        self.assert_cold_gap(unit)
        del split.attributes["DW_AT_call_all_calls"]
        self.assert_cold_gap(unit)

    @contextlib.contextmanager
    def sized_cleanup(self, size):
        end = 20 + size
        unit = self.cleanup_unit((10, 20), (end, 50, 60), parts=((50, 60), (20, end)))
        _, _, split, terminal = unit.iter_DIEs()
        terminal.attributes["DW_AT_call_return_pc"].value = end
        symbols = [(10, 10, "first"), (20, size, "parse.cold"), (end, 50 - end, "middle"), (50, 10, "parse")]
        with patch.object(self.Elf, "function_symbols", symbols):
            yield unit, split, terminal

    def test_gcc_cleanup_limits_fragment_size(self):
        with self.sized_cleanup(24) as (unit, _, _):
            self.assertEqual(self.coverage(unit), (26 / 50, ["parse.cold"], []))
        with self.sized_cleanup(25) as (unit, _, _):
            self.assert_cold_gap(unit)

    def test_gcc_cleanup_checks_earlier_calls_even_inside_inline_scopes(self):
        def call(pc, **attrs):
            attrs["DW_AT_call_return_pc"] = SimpleNamespace(value=pc, form="DW_FORM_addr")
            return SimpleNamespace(tag="DW_TAG_call_site", cu=unit, attributes=attrs)

        with self.sized_cleanup(24) as (unit, split, terminal):
            marker = call(31, DW_AT_call_target=SimpleNamespace(value=[0x30]))
            origin = SimpleNamespace(tag="DW_TAG_subprogram", cu=unit, offset=80,
                                     attributes={"DW_AT_linkage_name": SimpleNamespace(value=b"_ZdlPvm")})
            helper = call(36, DW_AT_call_origin=SimpleNamespace(value=origin.offset))
            helper.get_DIE_from_attribute = lambda key: origin
            calls = [marker, helper]
            block = SimpleNamespace(tag="DW_TAG_lexical_block", iter_children=lambda: calls)
            inline = SimpleNamespace(tag="DW_TAG_inlined_subroutine", iter_children=lambda: [block])
            split.iter_children = lambda: [inline, terminal]
            self.assertEqual(self.coverage(unit), (26 / 50, ["parse.cold"], []))
            with patch.object(origin.attributes["DW_AT_linkage_name"], "value", b"other"):
                self.assert_cold_gap(unit)
            with patch.object(marker.attributes["DW_AT_call_target"], "value", [0x31]):
                self.assert_cold_gap(unit)
            for pc in (38, 36, 44):
                with self.subTest(extra=pc):
                    calls = [marker, helper, call(pc)]
                    self.assert_cold_gap(unit)
            calls = [helper]
            self.assert_cold_gap(unit)

        with self.sized_cleanup(19) as (unit, split, terminal):
            # GCC's artificial guard abort has only a name. Reject a conflicting explicit linkage.
            origin = SimpleNamespace(tag="DW_TAG_subprogram", cu=unit, offset=80, attributes=dict(
                DW_AT_name=SimpleNamespace(value=b"__cxa_guard_abort"), DW_AT_artificial=SimpleNamespace(value=True)))
            marker = call(26, DW_AT_call_target=SimpleNamespace(value=[0x30]))
            helper = call(31, DW_AT_call_origin=SimpleNamespace(value=origin.offset))
            helper.get_DIE_from_attribute = lambda key: origin
            split.iter_children = lambda: [marker, helper, terminal]
            self.assertEqual(self.coverage(unit), (31 / 50, ["parse.cold"], []))
            origin.attributes["DW_AT_linkage_name"] = SimpleNamespace(value=b"other")
            self.assert_cold_gap(unit)

    def test_gcc_cleanup_requires_direct_unwind_call_at_cold_end(self):
        unit = self.cleanup_unit((10, 20), (30, 40, 50, 60))
        spec, origin, split, site = unit.iter_DIEs()
        cu = unit.get_top_DIE()
        for die, field, wrong in ((cu, "DW_AT_producer", b"clang version 19.1.7"),
                                  (cu, "DW_AT_language", identity["ENUM_DW_LANG"]["DW_LANG_C11"]),
                                  (site, "DW_AT_call_return_pc", 29), (site, "DW_AT_call_origin", spec.offset),
                                  (origin, "DW_AT_linkage_name", b"__cxa_guard_abort")):
            with self.subTest(field=field, value=wrong), patch.object(die.attributes[field], "value", wrong):
                self.assert_cold_gap(unit)
            with self.subTest(missing=field), patch.dict(die.attributes):
                del die.attributes[field]
                self.assert_cold_gap(unit)
        with patch.object(cu.attributes["DW_AT_producer"], "value", b"GNU C11 14.3.0 -g -O3"):
            self.assert_cold_gap(unit)
        with patch.object(site, "tag", "DW_TAG_inlined_subroutine"):
            self.assert_cold_gap(unit)
        with patch.object(split, "iter_children", return_value=[]):  # The site is still in the CU.
            self.assert_cold_gap(unit)
        origin.attributes["DW_AT_name"].value = b"_Unwind_Resume"
        origin.attributes["DW_AT_linkage_name"].value = b"__cxa_guard_abort"
        self.assert_cold_gap(unit)
        del origin.attributes["DW_AT_linkage_name"]
        self.assert_cold_gap(unit)

    def test_gcc_cleanup_requires_unique_exact_split_and_local_hot_entry(self):
        sequences = (10, 20), (30, 40, 50, 60)
        for parts in ([], [(20, 30)], [(40, 49), (20, 30)], [(40, 50), (21, 30)], [(30, 40), (20, 30)]):
            with self.subTest(parts=parts):
                self.assert_cold_gap(self.cleanup_unit(*sequences, parts=parts))
        unit = self.cleanup_unit(*sequences)
        self.assert_cold_gap(unit, self.unit(low=50, parts=[(50, 60)]))  # Two CUs share the statement list.
        first, cold, middle, hot, last = self.Elf([unit]).function_symbols
        for pair in (((20, 10, "ordinary"), hot), (cold, (40, 10, "other")), (cold, (40, 0, "parse")),
                     (cold, cold, hot), (cold, hot, hot)):
            symbols = [first, middle, last, *pair]
            with self.subTest(pair=pair), patch.object(self.Elf, "function_symbols", symbols):
                self.assert_cold_gap(unit, name=pair[0][2])
        other = self.unit((40, 50), stmt=1, low=40, high=50)
        late = self.cleanup_unit((10, 20), (30, (40, 0), 41, 50, 60))
        self.assert_cold_gap(other, late)
        self.assert_cold_gap(self.cleanup_unit((10, (29, 0), 30, 40, 50, 60)))  # Partial inherited coverage.
        self.assertEqual(self.coverage(self.cleanup_unit((10, 30, 40, 50, 60))), (1, [], []))

    def test_gcc_cleanup_rejects_two_split_owners_in_one_unit(self):
        unit = self.cleanup_unit((10, 20), (30, 40, 50, 60))
        spec, origin, split, site = unit.iter_DIEs()
        # Both DIEs claim the same ranges and each has its own terminal call.
        second, call = copy.copy(split), copy.copy(site)
        second.offset, call.offset = 80, 96
        second.iter_children = lambda: [call]
        unit.iter_DIEs = lambda: [spec, origin, split, site, second, call]
        self.assert_cold_gap(unit)

    def test_gcc_cleanup_uses_the_positive_width_row_at_the_hot_entry(self):
        # GCC emits two rows at the thread pool manager's entry, both for std_function.h:267.
        for line in (267, 0):
            with self.subTest(line=line):
                unit = self.cleanup_unit((10, 20), (30, 40), ((40, 267), (40, line), 41, 50, 60))
                rows = self.Elf.line_rows(unit.program, [])
                self.assertEqual([(a, b, n) for a, b, _, n, _ in rows if a == 40], [(40, 41, 267)] if line else [])
                if line:
                    self.assertEqual(self.coverage(unit, required=["parse"]), (0.8, ["parse.cold"], []))
                else:
                    self.assert_cold_gap(unit)
                    self.assertIn("no source line at the entry of parse()", self.coverage(unit, required=["parse"])[2])

    def test_gcc_cleanup_rejects_other_claims_and_sequences_in_either_order(self):
        owner = self.cleanup_unit((10, 20), (30, 40, 50, 60))

        def check(other):
            for units in ((owner, other), (other, owner)):
                self.assertEqual(self.coverage(*units, required=["parse.cold"]), (0.8, ["parse.cold"], [
                    "conflicting sequence or CU for GCC exception cleanup at 0x14",
                    "no source line at the entry of parse.cold()"]))

        # A range alone conflicts with either half of the split, even without a row or a function entry.
        for pc in (21, 41):
            with self.subTest(claim=pc):
                check(self.unit(stmt=1, low=pc, high=pc + 1))
        # No CU ranges here. Include a bare marker, an empty sequence and a final zero-width row.
        for sequence in ((20, 30), ((20, 0), 30), (20,), (30, 30), (10, 20, 20)):
            with self.subTest(sequence=sequence):
                other = self.unit(sequence, stmt=1)
                del other.get_top_DIE().attributes["DW_AT_high_pc"]
                check(other)

    def test_gcc_cleanup_signature_and_ordinary_errors(self):
        def fixture(*extra, proved=True):
            unit = self.cleanup_unit((10, 20), (30, 40, 50, 60), *extra)
            unit.program.update(file_entry=[SimpleNamespace(name=b"parse.cc", dir_index=0)],
                                include_directory=[b"/build"])
            if not proved:
                del unit.iter_DIEs()[-1].attributes["DW_AT_call_origin"]
            return self.Elf([unit])

        def compare(ordinary):
            coverage = identity["coverage"]
            with patch.dict(coverage.__globals__, load=lambda path: ordinary):
                return coverage(twin, reference="ordinary")

        twin = fixture()
        ordinary = fixture(*[(pc, pc - 1) for pc in range(11, 17)])
        errors = [f"ordinary: line sequence at {pc:#x} has decreasing addresses" for pc in range(11, 16)]
        self.assertEqual(compare(ordinary), (0.8, ["parse.cold"], errors))

        # Identical line rows and hashes. Only the ordinary cleanup proof is missing.
        ordinary = fixture(proved=False)
        valid = identity["FunctionLines"](twin, twin.functions(), True).signatures
        invalid = identity["FunctionLines"](ordinary, ordinary.functions(), True).signatures
        self.assertEqual([s[:3] for s in valid], [s[:3] for s in invalid])
        self.assertEqual([s[3] for s in valid], [False, True, False, False, False])
        self.assertEqual([s[3] for s in invalid], [False] * 5)
        self.assertEqual(compare(ordinary), (0.8, ["parse.cold"], [
            "ordinary: no source line starts inside parse.cold at 0x14 in its compilation unit",
            "function-relative source lines differ from ordinary at parse.cold"]))

    def test_gcc_cleanup_does_not_excuse_required_entries_or_missing_functions(self):
        unit = self.cleanup_unit((10, 20), (40, 50))
        share, missing, errors = self.coverage(unit, required=["parse.cold"])
        self.assertEqual((share, missing), (0.4, ["parse.cold", "middle", "last"]))
        self.assertIn("no source line at the entry of parse.cold()", errors)
        self.assertIn("no source line starts inside middle at 0x1e in its compilation unit", errors)
        self.assertIn("no line sequence reaches function end 0x3c in its compilation unit", errors)
        self.assertIn("insufficient source lines: 2/5 function entries, 20/50 function bytes "
                      "(5 functions, 50 bytes in units)", errors)

    def test_missing_range_end_keeps_its_boundary_diagnostic(self):
        error = "no line sequence reaches function end 0x3c in its compilation unit"
        self.assertEqual(self.coverage(self.unit((10, 20, 30, 40, 50))), (0.8, ["last"], [error]))

    def go_unit(self, *sequences, stmt=0):
        unit = self.unit(*sequences, stmt=stmt)
        attrs = unit.get_top_DIE().attributes
        attrs["DW_AT_language"] = SimpleNamespace(value=22)  # DW_LANG_Go
        attrs["DW_AT_producer"] = SimpleNamespace(value=b"Go cmd/compile go1.27")
        unit.program["file_entry"] = [SimpleNamespace(name=b"stub.go"), SimpleNamespace(name=b"<autogenerated>")]
        sub = dict(DW_AT_name=SimpleNamespace(value=b"middle"), DW_AT_low_pc=SimpleNamespace(value=30),
                   DW_AT_high_pc=SimpleNamespace(value=10, form="DW_FORM_udata"),
                   DW_AT_decl_file=SimpleNamespace(value=1), DW_AT_decl_line=SimpleNamespace(value=1))
        unit.iter_DIEs = lambda: [SimpleNamespace(tag="DW_TAG_subprogram", attributes=sub)]
        return unit

    def test_only_a_bare_end_can_mark_a_line_free_stub(self):
        before, after = (10, 20, 30), (40, 50, 60)
        stub = self.go_unit(before, (40,), after)
        self.assertEqual(self.coverage(stub), (0.8, ["middle"], []))
        self.assertEqual(self.coverage(stub, required=["middle"])[2], ["no source line at the entry of middle()"])
        for sequences in ((before, (30,), after), (before, (40, 40), after), ((10, 20, 40), (40,), after)):
            with self.subTest(sequences=sequences):
                self.assertIn("inside middle", "\n".join(self.coverage(self.go_unit(*sequences))[2]))

    def test_bare_end_requires_go_provenance_in_the_claiming_program(self):
        sequences = ((10, 20, 30), (40,), (40, 50, 60))
        other = self.go_unit((10, 20, 30, 40, 50, 60), stmt=1)
        for field, value in (("DW_AT_language", 2), ("DW_AT_producer", b"GNU C"), ("DW_AT_name", b"other"),
                             ("DW_AT_low_pc", 31), ("DW_AT_high_pc", 9),
                             ("DW_AT_decl_file", 0), ("DW_AT_decl_line", 2)):
            with self.subTest(field=field):
                unit = self.go_unit(*sequences)
                attrs = unit.get_top_DIE().attributes | unit.iter_DIEs()[0].attributes
                attrs[field].value = value
                self.assertIn("inside middle", "\n".join(self.coverage(other, unit)[2]))


class LineSequences(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "grid.so"
        compile_elf(self.path, Identity.GRID, *Identity.SHARED)
        elf = load(self.path)
        self.grid = [(pc, pc + size) for pc, size, _ in elf.functions()]
        _, program = next(elf.line_programs())
        self.header = elf.debug_sections()[".debug_line"][4:program.program_start_offset]

    def table(self, units, sequences):
        """One DWARF 5 statement list. Each sequence ends in the marker's PC, or None if missing."""
        def block(data):
            return struct.pack("<I", len(data)) + data

        # Each CU has stmt_list 0, a distinct comp_dir and either ranges, low_pc
        # plus a constant high_pc, or no address attributes.
        abbrev = b""
        for code, attrs in enumerate((b"\x55\x17", b"\x11\x01\x12\x07", b""), 1):
            abbrev += bytes([code, 0x11, 0, 0x10, 0x17, 0x1b, 8]) + attrs + b"\0\0"
        info = b""
        ranges = struct.pack("<HBBI", 5, 8, 0, 0)
        for i, unit in enumerate(units):
            if isinstance(unit, list):
                code, attrs = 1, struct.pack("<I", 4 + len(ranges))
                ranges += b"".join(b"\x06" + struct.pack("<QQ", a, b) for a, b in unit) + b"\0"
            elif unit is not None:
                code, attrs = 2, struct.pack("<QQ", *unit)
            else:
                code, attrs = 3, b""
            info += block(struct.pack("<HBBIBI", 5, 1, 8, 0, code, 0) + f"/cu{i}\0".encode() + attrs)
        lines = self.header
        for sequence in sequences:
            for i, pc in enumerate(sequence):
                if pc is not None:
                    lines += b"\x00\x09\x02" + struct.pack("<Q", pc)  # DW_LNE_set_address
                    lines += b"\x00\x01\x01" if i == len(sequence) - 1 else b"\x04\x00\x01"  # end or copy
        args = []
        for section, data in ((".debug_abbrev", abbrev + b"\0"), (".debug_info", info),
                              (".debug_rnglists", block(ranges)), (".debug_line", block(lines))):
            path = self.root / section
            path.write_bytes(data)
            args += ["--update-section", f"{section}={path}"]
        objcopy(self.path, self.root / "changed", *args)
        return load(self.root / "changed")

    def test_shared_statement_list(self):
        first, second = self.grid[::2], self.grid[1::2]
        for units in ([first, second], [second, first], [[], self.grid], [self.grid, []], [None, self.grid]):
            with self.subTest(units=units):
                elf = self.table(units, self.grid)
                ((ranges, directories), _), = elf.line_programs()
                self.assertEqual((ranges, directories), (self.grid, {b"/cu0", b"/cu1"}))
                self.assertEqual(identity["coverage"](elf), (1, [], []))
                missing = self.table(units, self.grid[:-1])
                self.assertIn("no line sequence reaches function end", "\n".join(identity["coverage"](missing)[2]))

    def test_empty_discarded_and_absent_ranges(self):
        a, b = self.grid[0]
        maximum = (1 << 64) - 1
        for unit in ([], [(a, a)], [(0, b)], [(1, b)], (a, 0), (maximum, 32)):
            with self.subTest(unit=unit):
                elf = self.table([unit], [(a, b)])
                ((ranges, _), _), = elf.line_programs()
                self.assertEqual(ranges, [])
                rows = identity["FunctionLines"](elf, elf.functions(), False)
                self.assertEqual(rows.spans, [])
                self.assertIn("outside its compilation unit", "\n".join(rows.errors))
        for unit in (None, (a, b - a)):
            elf = self.table([unit], [(0, b), (1, b), (maximum,), (a, a, b, b)])
            rows = identity["FunctionLines"](elf, elf.functions(), False)
            self.assertEqual((rows.spans, rows.errors), ([[a, b]], []))

    def test_sequence_crossing_padding_or_another_function(self):
        (a, b), (c, d), (e, f) = self.grid[:3]
        # GCC can use one sequence for two ranges with alignment padding in between.
        elf = self.table([self.grid[:2]], [(a, c, d)])
        rows = identity["FunctionLines"](elf, elf.functions(), False)
        self.assertEqual((rows.entries, rows.errors), ({a, c}, []))
        disjoint = [(a, b), (e, f)]
        for ranges, sequence in ((disjoint, (b, e, f)), (disjoint, (c, e, f)), (disjoint, (a, c, e, f)),
                                 (disjoint, (a, e)), ([(a, b - 1), (c, d)], (a, c, d))):
            with self.subTest(sequence=sequence):
                elf = self.table([ranges], [sequence])
                rows = identity["FunctionLines"](elf, elf.functions(), False)
                self.assertEqual(rows.spans, [])
                self.assertIn("outside its compilation unit", "\n".join(rows.errors))

    def test_invalid_sequence_never_credits_earlier_rows(self):
        a, b = self.grid[-1]
        prefix = self.grid[:-1]
        clean = self.table([None], prefix)
        expected = identity["FunctionLines"](clean, clean.functions(), True)
        for tail, error in (((a, b, a), "decreasing"), ((a, b, a, b), "decreasing"), ((a, b, None), "unterminated")):
            with self.subTest(tail=tail):
                elf = self.table([None], [*prefix, tail])
                rows = identity["FunctionLines"](elf, elf.functions(), True)
                self.assertIn(error, "\n".join(rows.errors))
                self.assertEqual(rows.spans, expected.spans)
                self.assertEqual(rows.entries, expected.entries)
                self.assertEqual(rows.signatures, expected.signatures)
                self.assertEqual(identity["coverage"](elf)[0], 0.9)

    def test_nested_ranges_and_sequences(self):
        (a, b), (c, d) = self.grid[:2]
        for inner in ((b,), (a + 1, b)):
            with self.subTest(inner=inner):
                elf = self.table([[(a, d), (a + 1, b)]], [(a, c, d), inner])
                rows = identity["FunctionLines"](elf, elf.functions(), False)
                self.assertEqual((rows.entries, rows.expected, rows.errors), ({a, c}, {a, c}, []))


if __name__ == "__main__":
    unittest.main()
