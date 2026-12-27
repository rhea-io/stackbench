"""Knot's host plugin: its variants and cases, budgets, guest configuration and the
build-identity checks before any VM boots (moved from benchmarks/knot/tests/build_matrix.py)."""
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

import selftest.support  # noqa: F401  (paths)
from harness import load, plan as planning, plugins
from harness.plugin import RESERVED_CASE
from stacks import native

sys.path.insert(0, str(Path(__file__).resolve().parent))
import knot_load  # noqa: E402  (next to host.py)

TWELVE = ["linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "iip", "fstack", "demikernel", "ntcp"]
UPSTREAM_HASH = "sha256-" + "A" * 43 + "="
SYMBOLS = ("kb_answer", "kb_backend", "knot_pkt_parse", "process_query_layer", "mux_socket", "stack_workers_start")
# knotd's own server, defined, and libknot's parser, imported from libknot.so
KNOTD_SYMBOLS = ("tcp_master", "udp_master", "server_init", "process_query_layer")


def elf(path, symbols, build_id=b"\x12\x34\x56\x78" * 5, undefined=(), dynamic=False):
    """A minimal ELF64 little-endian file: .symtab/.strtab (with `dynamic`, .dynsym/.dynstr) with
    `symbols` defined (and `undefined` ones), a GNU build-ID note unless build_id is None, and .shstrtab."""
    strtab = b"\0"
    entries = [bytes(24)]
    for name, defined in [(s, True) for s in symbols] + [(s, False) for s in undefined]:
        entries.append(struct.pack("<IBBHQQ", len(strtab), 0x12, 0, 1 if defined else 0, 0x1000, 0))
        strtab += name.encode() + b"\0"
    symtab = b"".join(entries)
    note = b"" if build_id is None else struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id
    shstrtab = b"\0.symtab\0.strtab\0.note.gnu.build-id\0.shstrtab\0"
    body, offsets = b"", []
    for blob in (symtab, strtab, note, shstrtab):
        offsets.append(64 + len(body))
        body += blob + bytes(-len(blob) % 8)
    shoff = 64 + len(body)
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 5, 4)
    sections = [bytes(64),
                struct.pack("<IIQQQQIIQQ", 1, 11 if dynamic else 2, 0, 0, offsets[0], len(symtab), 2, 1, 8, 24),
                struct.pack("<IIQQQQIIQQ", 9, 3, 0, 0, offsets[1], len(strtab), 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 17, 7, 0, 0, offsets[2], len(note), 0, 0, 4, 0),
                struct.pack("<IIQQQQIIQQ", 36, 3, 0, 0, offsets[3], len(shstrtab), 0, 0, 1, 0)]
    Path(path).write_bytes(header + body + b"".join(sections))


class HostModule:
    def __init__(self, values):
        self.__dict__.update(values)


class PlanTest(unittest.TestCase):
    def setUp(self):
        self.knot = plugins.load("knot")

    def test_stock_and_one_variant_per_stack_and_their_owner_counts(self):
        stock, *variants = self.knot.variants
        self.assertEqual([v.name for v in variants], TWELVE)
        self.assertTrue(all(v.stack == v.name and v.attribute == ("benchmarks", "knot", v.name) and v.per_owner
                            for v in variants))
        # stock: knotd on the Linux stack, a case per owner count of its
        self.assertEqual((stock.name, stock.stack, stock.attribute, stock.per_owner, stock.passthru),
                         ("stock", "linux", ("benchmarks", "knot", "stock"), True, ()))
        cases = planning.make_cases(self.knot, self.knot.variants, [1, 2])
        self.assertEqual(len(cases), 26)
        self.assertEqual([(c.name, c.stack, c.owners, c.kind) for c in cases[:2]],
                         [("stock-1", "linux", 1, "serve"), ("stock-2", "linux", 2, "serve")])
        refusals = sorted(c.name for c in cases if c.kind == "refuse")
        self.assertEqual(refusals, ["demikernel-2", "fstack-2"])
        self.assertTrue(all(c.native_owners == 1 for c in cases if c.kind == "refuse"))
        # four owners: Linux's (stock's too), IX's and ntcp's (launch/stacks), each serving with its owners
        four = [c for c in planning.make_cases(self.knot, self.knot.variants, [4], everything=True)]
        self.assertEqual([(c.name, c.kind, c.native_owners) for c in four], [("stock-4", "serve", 4),
                                                                              ("linux-4", "serve", 4),
                                                                              ("ix-4", "serve", 4),
                                                                              ("ntcp-4", "serve", 4)])
        self.assertEqual(self.knot.ports, (5353,))
        self.assertEqual(self.knot.guest_roots, ("guest",))

    def test_unknown_and_unsupported_selections_are_refused_by_name(self):
        with self.assertRaisesRegex(Exception, "no-such-stack"):
            planning.select(self.knot, False, ["no-such-stack"])
        self.assertEqual([v.name for v in planning.select(self.knot, False, ["ntcp"])], ["ntcp"])
        self.assertEqual([v.name for v in planning.select(self.knot, False, ["stock"])], ["stock"])

    def test_the_client_capture_is_opt_in(self):
        case = next(c for c in planning.make_cases(self.knot, self.knot.variants, [1]) if c.name == "ntcp-1")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("STACKBENCH_KNOT_CAPTURE", None)
            self.assertFalse(self.knot.guest_config(case, {})["capture"])
        with patch.dict(os.environ, {"STACKBENCH_KNOT_CAPTURE": "1"}):
            self.assertTrue(self.knot.guest_config(case, {})["capture"])

    def test_budgets_and_guest_configuration_carry_todays_workload(self):
        cases = {c.name: c for c in planning.make_cases(self.knot, self.knot.variants, [1, 2, 4], everything=True)}
        for case in cases.values():
            budget = self.knot.budget(case)
            seconds = budget.seconds(case.kind)
            # Today's limit per case was 1200 s.
            self.assertLessEqual(seconds, 1200, case.name)
            planning.timeouts(case, budget, 300)
            config = self.knot.guest_config(case, {})
            self.assertEqual((config["idle_ms"], config["max_clients"]), (700, 16))
            self.assertEqual(config["stock"], case.variant.name == "stock", case.name)
            self.assertLessEqual(config["client_seconds"], budget.client)
            self.assertLessEqual(config["stop_seconds"], budget.stop)
            churn = 65536 * case.owners + 1024 if case.stack in ("seastar", "ntcp") else 0
            self.assertEqual(config["churn"], churn, case.name)
            self.assertNotIn("measure", config)
            if churn:
                self.assertGreaterEqual(config["client_seconds"], config["churn_seconds"] + 120)
                # within its deadline at the rate the client's ports allow (Linux's TIME-WAIT), with room
                self.assertLessEqual(1.2 * churn * 60 / (60999 - 32768 + 1), config["churn_seconds"], case.name)
        self.assertEqual({name: self.knot.guest_config(cases[name], {})["churn_seconds"]
                          for name in ("seastar-2", "ntcp-1", "ntcp-2", "ntcp-4")},
                         {"seastar-2": 600, "ntcp-1": 600, "ntcp-2": 600, "ntcp-4": 700})
        # no workload requirement: every stack keeps its own defaults (launch/stacks)
        self.assertEqual(self.knot.requirements, ())
        self.assertNotIn("server.json", RESERVED_CASE)
        self.assertNotIn("client.json", RESERVED_CASE)


class MeasureTest(unittest.TestCase):
    def setUp(self):
        self.knot = plugins.load("knot")
        self.cases = {c.name: c for c in planning.make_cases(self.knot, self.knot.variants, [1, 2, 4], everything=True)}
        self.host = HostModule(type(self.knot).budget.__globals__)

    def test_serving_cases_measure_with_the_load_root(self):
        self.assertEqual(self.knot.load_workloads, tuple(knot_load.WORKLOADS))
        for name, case in self.cases.items():
            self.assertEqual(self.knot.measures(case), case.kind == "serve", name)
            self.assertEqual(self.knot.case_roots(case), ("guest",))
            self.assertEqual(self.knot.case_roots(replace(case, measure=True)), ("guest", "load"))

    def test_the_measure_budget_and_settings_follow_the_cases_repetitions(self):
        plain = replace(self.cases["ntcp-4"], measure=True)
        repeated = replace(plain, measure_repeats=3, measure_repeats_at=((8, 8),), open_loop_rps=(("pairs", 5e4),))
        for case in (plain, repeated):
            with self.subTest(repeats=case.measure_repeats):
                budget = self.knot.budget(case)
                sweep = load.seconds(2, repeats=case.measure_repeats, fixed=len(case.open_loop_rps),
                                     at=dict(case.measure_repeats_at))
                # ntcp-4 churns: its load waits out the client's TIME-WAIT (60 s and a margin)
                self.assertEqual(budget.measure, 5 + 20 + 10 + 90 + 65 + 30 + sweep)
                self.assertEqual(budget.seconds("serve", measure=True), budget.seconds("serve") + budget.measure)
                config = self.knot.guest_config(case, {})
                self.assertEqual(config["measure"], load.settings(case.measure_repeats, dict(case.open_loop_rps),
                                                                  dict(case.measure_repeats_at)))
                self.assertEqual(config["measure_limits"], dict(max_clients=1024, idle_ms=30000))
                self.assertEqual(config["measure_seconds"], dict(ready=90, time_wait=65, probe=30))
                # the gate keeps its own limits
                self.assertEqual((config["idle_ms"], config["max_clients"]), (700, 16))
        self.assertEqual(self.knot.guest_config(repeated, {})["measure"]["repeats_at"], {"8": 8})
        # without a churn, nothing to wait for
        linux = replace(self.cases["linux-4"], measure=True)
        self.assertEqual(self.knot.guest_config(linux, {})["measure_seconds"], dict(ready=90, time_wait=0, probe=30))
        self.assertEqual(self.knot.budget(linux).measure, 5 + 20 + 10 + 90 + 30 + load.seconds(2))

    def test_one_owner_holds_every_connection_of_a_point(self):
        # a closed loop's connections (pending 1: one each), all on one owner, within its limit
        self.assertGreaterEqual(self.host.MEASURE_MAX_CLIENTS, max(load.CLOSED_LOOP_CONCURRENCIES))
        # ntcp admits that many per owner
        self.assertEqual(self.host.MEASURE_MAX_CLIENTS, native.NTCP_MAX_CONNECTIONS)


class BuildIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.knot = plugins.load("knot")
        # The loaded host.py's globals (plugins.load does not register it as a module).
        self.host = HostModule(type(self.knot).budget.__globals__)
        # A benchmarks/knot of its own: default.nix's version, upstream.json's source.
        self.source = self.tmp / "knot"
        self.source.mkdir()
        (self.source / "default.nix").write_text('let\n  version = "3.6.2";\nin\n{ }\n')
        (self.source / "upstream.json").write_text(json.dumps(dict(sources=[dict(dir="upstream", hash=UPSTREAM_HASH)])))
        self.cases = {c.name: c for c in planning.make_cases(self.knot, self.knot.variants, [1, 2])}
        self.dpdk = self.tmp / "dpdk"
        (self.dpdk / "lib/pkgconfig").mkdir(parents=True)
        (self.dpdk / "lib/pkgconfig/libdpdk.pc").write_text("")
        self.libs = self.tmp / "backendLibs"
        self.libs.mkdir()

    def variant(self, stack, symbols=SYMBOLS, build_id=b"\x01" * 20, **changes):
        backend = stack
        output = self.tmp / f"knot-{backend}-{len(list(self.tmp.iterdir()))}"
        (output / "bin").mkdir(parents=True)
        (output / "share/knot").mkdir(parents=True)
        elf(output / "bin/knot-bench", symbols, build_id, undefined=("memcpy",))
        os.chmod(output / "bin/knot-bench", 0o755)
        info = dict(schema_version=2, backend=backend, version="3.6.2", upstream_hash=UPSTREAM_HASH,
                    backendLibs=None if backend == "linux" else str(self.libs), custom_dpdk=str(self.dpdk))
        info.update(changes)
        (output / "share/knot/build.json").write_text(json.dumps(info))
        return output

    def built(self, output, backend):
        passthru = {} if backend == "linux" else dict(backendLibs=str(self.libs), custom_dpdk=str(self.dpdk))
        return dict(variant=str(output), passthru=passthru, roots={"guest": "/nix/store/guest"}, framework={})

    def check(self, name, output):
        case = self.cases[name]
        return self.host.build_identity(case, self.built(output, case.stack), self.source)

    def test_elf_reader_finds_defined_symbols_and_the_build_id(self):
        path = self.tmp / "a.out"
        elf(path, ("defined_one", "defined_two"), b"\xab\xcd" * 10, undefined=("undefined_one",))
        symbols, build_id = self.host.elf_identity(path)
        self.assertEqual(symbols, {"defined_one", "defined_two"})
        self.assertEqual(build_id, "abcd" * 10)
        elf(path, ("x",), None)
        self.assertIsNone(self.host.elf_identity(path)[1])
        path.write_bytes(b"#!/bin/sh\n")
        with self.assertRaisesRegex(ValueError, "not a little-endian ELF64"):
            self.host.elf_identity(path)

    def test_a_matching_build_passes_with_its_identity(self):
        for name in ("linux-1", "seastar-2", "fstack-2"):
            with self.subTest(case=name):
                backend = self.cases[name].stack
                identity = self.check(name, self.variant(backend))
                self.assertEqual(identity["backend"], backend)
                self.assertEqual(identity["elf_build_id"], "01" * 20)
                self.assertEqual(identity["version"], "3.6.2")
                self.assertEqual(len(identity["executable_sha256"]), 64)

    def test_check_build_records_the_identity_for_the_guest(self):
        case = self.cases["iip-1"]
        output = self.variant("iip")
        globals_ = type(self.knot).budget.__globals__
        original = globals_["SOURCE"]
        globals_["SOURCE"] = self.source
        self.addCleanup(globals_.__setitem__, "SOURCE", original)
        plugin = type(self.knot)()
        plugin.check_build(case, self.built(output, "iip"), commands=None)
        self.assertEqual(plugin.guest_config(case, {})["build"]["executable"], str(output / "bin/knot-bench"))

    def test_identity_mismatches_are_refused_before_any_vm(self):
        other = self.tmp / "other"
        other.mkdir()
        for name, changes, message in (
                ("linux-1", dict(version="3.6.1"), "release metadata"),
                ("linux-1", dict(schema_version=1), "release metadata"),
                ("linux-1", dict(upstream_hash="sha256-" + "B" * 43 + "="), "upstream hash mismatch"),
                ("tas-1", dict(backend="linux"), "installed backend"),
                ("tas-1", dict(backendLibs=str(other)), "installed backendLibs"),
                ("linux-2", dict(backendLibs=str(self.libs)), "installed backendLibs"),
                ("vpp-2", dict(custom_dpdk=str(other)), "installed custom_dpdk"),
                ("linux-1", dict(custom_dpdk=str(other)), "missing matching DPDK root")):
            with self.subTest(case=name, changes=changes):
                with self.assertRaisesRegex(ValueError, message):
                    self.check(name, self.variant(self.cases[name].stack, **changes))

    def test_the_release_is_default_nixs_version_and_upstream_jsons_hash(self):
        self.assertEqual(self.host.pinned_source(self.source), ("3.6.2", UPSTREAM_HASH))
        # a second version in default.nix is ambiguous
        (self.source / "default.nix").write_text('  version = "3.6.2";\n  version = "3.6.1";\n')
        with self.assertRaisesRegex(ValueError, "not one Knot version"):
            self.host.pinned_source(self.source)

    def stock(self, symbols=KNOTD_SYMBOLS, imported=("knot_pkt_parse",), **changes):
        """A stock output: bin/knotd (a dynamic executable importing `imported`) and its build.json."""
        output = self.tmp / f"knot-stock-{len(list(self.tmp.iterdir()))}"
        (output / "bin").mkdir(parents=True)
        (output / "share/knot").mkdir(parents=True)
        elf(output / "bin/knotd", symbols, b"\x02" * 20, undefined=imported, dynamic=True)
        os.chmod(output / "bin/knotd", 0o755)
        info = dict(schema_version=2, backend=None, version="3.6.2", upstream_hash=UPSTREAM_HASH)
        info.update(changes)
        (output / "share/knot/build.json").write_text(json.dumps(info))
        return output

    def check_stock(self, output, name="stock-2"):
        built = dict(variant=str(output), passthru={}, roots={"guest": "/nix/store/guest"}, framework={})
        return self.host.stock_identity(self.cases[name], built, self.source)

    def test_the_stock_build_is_knotd_of_the_pinned_release(self):
        output = self.stock()
        identity = self.check_stock(output)
        self.assertEqual(identity, dict(executable=str(output / "bin/knotd"),
                                        executable_sha256=identity["executable_sha256"], elf_build_id="02" * 20,
                                        version="3.6.2", upstream_hash=UPSTREAM_HASH, backend=None))
        self.assertEqual(len(identity["executable_sha256"]), 64)
        # check_build takes the stock check for a stock case, and hands its identity to the guest
        globals_ = type(self.knot).budget.__globals__
        original = globals_["SOURCE"]
        globals_["SOURCE"] = self.source
        self.addCleanup(globals_.__setitem__, "SOURCE", original)
        plugin = type(self.knot)()
        built = dict(variant=str(output), passthru={}, roots={"guest": "/nix/store/guest"}, framework={})
        plugin.check_build(self.cases["stock-1"], built, commands=None)
        self.assertEqual(plugin.guest_config(self.cases["stock-1"], {})["build"]["executable"],
                         str(output / "bin/knotd"))

    def test_a_socket_mux_build_is_refused_as_stock(self):
        # knot-bench's output: no knotd
        with self.assertRaisesRegex(ValueError, "bin/knotd is not an executable"):
            self.check_stock(self.variant("linux"))
        # a knotd of socket-mux or the stack executor, its symbols defined or imported
        for symbols, imported, carried in ((KNOTD_SYMBOLS + ("mux_epoll_wait",), ("knot_pkt_parse",), "mux_epoll_wait"),
                                           (KNOTD_SYMBOLS, ("knot_pkt_parse", "mux_socket"), "mux_socket"),
                                           (KNOTD_SYMBOLS + ("kb_answer",), ("knot_pkt_parse",), "kb_answer"),
                                           (KNOTD_SYMBOLS, ("stack_controller_run",), "stack_controller_run")):
            with self.subTest(carried=carried), \
                 self.assertRaisesRegex(ValueError, rf"stock binary carries \['{carried}'\]"):
                self.check_stock(self.stock(symbols, imported))
        # a socket-mux backend's build.json
        with self.assertRaisesRegex(ValueError, "installed backend 'linux'"):
            self.check_stock(self.stock(backend="linux"))

    def test_another_release_or_program_is_refused_as_stock(self):
        for changes, message in ((dict(version="3.6.1"), "release metadata"),
                                 (dict(schema_version=1), "release metadata"),
                                 (dict(upstream_hash="sha256-" + "B" * 43 + "="), "upstream hash mismatch")):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, message):
                self.check_stock(self.stock(**changes))
        info = self.stock()
        (info / "share/knot/build.json").write_text(json.dumps(dict(schema_version=2, version="3.6.2",
                                                                    upstream_hash=UPSTREAM_HASH)))
        with self.assertRaisesRegex(ValueError, "installed backend 'missing'"):
            self.check_stock(info)
        with self.assertRaisesRegex(ValueError, r"not knotd, missing \['tcp_master'\]"):
            self.check_stock(self.stock(symbols=KNOTD_SYMBOLS[1:]))
        with self.assertRaisesRegex(ValueError, r"not knotd, missing \['knot_pkt_parse'\]"):
            self.check_stock(self.stock(imported=()))

    def test_missing_symbols_or_executable_are_refused_and_a_missing_build_id_is_recorded(self):
        with self.assertRaisesRegex(ValueError, r"missing real engine/transport symbols \['mux_socket'\]"):
            self.check("mtcp-1", self.variant("mtcp", symbols=[s for s in SYMBOLS if s != "mux_socket"]))
        self.assertIsNone(self.check("mtcp-1", self.variant("mtcp", build_id=None))["elf_build_id"])
        output = self.variant("ix")
        os.chmod(output / "bin/knot-bench", 0o644)
        with self.assertRaisesRegex(ValueError, "is not an executable"):
            self.check("ix-1", output)


if __name__ == "__main__":
    unittest.main()
